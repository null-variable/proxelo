package nginx

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// listen is one parsed listen directive.
type listen struct {
	addr       string
	ssl, http2 bool
	// quic is nginx's UDP listen for HTTP/3; here it is the same
	// listener's http3 flag.
	quic          bool
	defaultServer bool
	reusePort     bool
	backlog       uint32
	// rcvbuf= and sndbuf=; nil without either.
	socket        *model.SocketBuffers
	udp           bool
	proxyProtocol bool
	soKeepalive   string
	dualStack     bool
	opts          model.ListenOptions
}

func parseListen(a []string) (listen, string) {
	var l listen
	if len(a) == 0 {
		return l, "needs an address"
	}
	addr := a[0]
	if strings.HasPrefix(addr, "unix:") {
		return l, "unix sockets are not supported"
	}
	switch {
	case !strings.Contains(addr, ":") && !strings.Contains(addr, "."):
		// A port alone.
		addr = "0.0.0.0:" + addr
	case strings.HasPrefix(addr, "[") && !strings.Contains(addr, "]:"):
		addr += ":80"
	case strings.Contains(addr, "."), strings.HasPrefix(addr, "*:"):
		addr = strings.Replace(hostPort(addr, "80"), "*:", "0.0.0.0:", 1)
	}
	if strings.HasPrefix(addr, "*:") {
		addr = "0.0.0.0" + addr[1:]
	}
	l.addr = addr
	var notes []string
	for _, x := range a[1:] {
		k, v, _ := strings.Cut(x, "=")
		switch k {
		case "ssl":
			l.ssl = true
		case "http2":
			l.http2 = true
		case "default_server", "default":
			l.defaultServer = true
		case "reuseport":
			l.reusePort = true
		case "backlog":
			l.backlog = atou(v)
		case "rcvbuf", "sndbuf":
			if l.socket == nil {
				l.socket = &model.SocketBuffers{}
			}
			if k == "rcvbuf" {
				l.socket.Rcvbuf = v
			} else {
				l.socket.Sndbuf = v
			}
		case "udp":
			l.udp = true
		case "quic":
			l.quic, l.ssl = true, true
		case "proxy_protocol":
			l.proxyProtocol = true
		case "so_keepalive":
			if ka, ok := soKeepalive(v); ok {
				l.soKeepalive = ka
			} else {
				notes = append(notes, "so_keepalive="+v+" is not valid")
			}
		case "ipv6only":
			l.dualStack = v == "off"
		case "fastopen":
			if n, err := strconv.ParseUint(v, 10, 32); err == nil {
				l.opts.FastOpen = uint32(n)
			} else {
				notes = append(notes, "fastopen="+v+" is not valid")
			}
		case "deferred":
			l.opts.Deferred = true
		case "multipath":
			l.opts.Multipath = true
		case "bind":
			// Every listen socket is bound to its own address already.
		case "accept_filter", "setfib":
			notes = append(notes, k+" ignored: FreeBSD only")
		default:
			notes = append(notes, k+" ignored")
		}
	}
	return l, strings.Join(notes, "; ")
}

// soKeepalive converts nginx so_keepalive's value: on, off, or
// [keepidle]:[keepintvl]:[keepcnt] with nginx times.
func soKeepalive(v string) (string, bool) {
	switch v {
	case "on", "off":
		return v, true
	}
	parts := strings.Split(v, ":")
	if len(parts) != 3 {
		return "", false
	}
	for i := range 2 {
		if parts[i] != "" {
			parts[i] = duration(parts[i])
		}
	}
	out := strings.Join(parts, ":")
	if _, err := model.ParseSoKeepalive(out); err != "" {
		return "", false
	}
	return out, true
}

// listener returns the listener for an address, creating it. nginx sets
// socket options on one listen per address; the first one seen wins here.
func (c *converter) listener(l listen) *model.Listener {
	if x, ok := c.listeners[l.addr]; ok {
		if l.ssl && x.Spec.TLS == nil {
			x.Spec.TLS = &model.ListenerTLS{}
		}
		x.Spec.HTTP2 = x.Spec.HTTP2 || l.http2 && x.Spec.TLS != nil
		x.Spec.HTTP3 = x.Spec.HTTP3 || l.quic
		// The TCP and QUIC sockets are one listener here, and either
		// listen may carry reuseport.
		x.Spec.ReusePort = x.Spec.ReusePort || l.reusePort
		return x
	}
	x := &model.Listener{Meta: meta(model.ListenerKind, c.name("listeners", l.addr))}
	x.Spec.Address = l.addr
	x.Spec.ReusePort = l.reusePort
	x.Spec.Backlog = l.backlog
	x.Spec.Socket = l.socket
	x.Spec.ProxyProtocol = l.proxyProtocol
	x.Spec.SoKeepalive = l.soKeepalive
	x.Spec.DualStack = l.dualStack && strings.HasPrefix(l.addr, "[")
	x.Spec.ListenOptions = l.opts
	if l.ssl {
		x.Spec.TLS = &model.ListenerTLS{}
		x.Spec.HTTP2 = l.http2
		x.Spec.HTTP3 = l.quic
	}
	c.listeners[l.addr] = x
	c.cfg.Listeners = append(c.cfg.Listeners, x)
	return x
}

func (c *converter) certByID(id string) *model.Certificate {
	for _, ct := range c.cfg.Certificates {
		if ct.ID == id {
			return ct
		}
	}
	panic("unknown certificate " + id)
}

// certificate makes a certificate from files in the upload.
func (c *converter) certificate(cert, key string) (string, string) {
	k := [2]string{cert, key}
	if id, ok := c.certs[k]; ok {
		return id, ""
	}
	chain, ok1 := c.lookupFile(cert)
	pk, ok2 := c.lookupFile(key)
	if !ok1 || !ok2 {
		return "", "certificate files are not in the upload; upload them to the certificate"
	}
	base := cert[strings.LastIndex(cert, "/")+1:]
	ct := &model.Certificate{Meta: meta(model.CertificateKind, c.name("certificates", strings.TrimSuffix(base, ".pem")))}
	ct.Spec = model.CertificateSpec{Source: model.CertUpload, ChainPEM: chain, KeyPEM: pk}
	c.certs[k] = ct.ID
	c.cfg.Certificates = append(c.cfg.Certificates, ct)
	return ct.ID, ""
}

// srv is the state of one server block being converted.
type srv struct {
	site *model.Site
	// Named locations by name ("@x") to route ID.
	named map[string]string
	// Routes whose error pages or try_files name a location to resolve.
	pending []func()
	// Where this server's routes start in the configuration's.
	firstRoute int
	// TLS settings for its listeners.
	tls       model.ListenerTLS
	tlsSet    bool
	cert, key string
	// ssl_stapling_file contents (DER).
	ocsp string
}

// serverTLS takes an ssl_* directive of a server, or of http for the
// servers to inherit, and returns whether it was one.
func (c *converter) serverTLS(e *Directive, s *srv) bool {
	a := e.Args
	switch e.Name {
	case "ssl_certificate":
		s.cert = firstArg(a)
	case "ssl_certificate_key":
		s.key = firstArg(a)
	case "ssl_stapling_file":
		if der, ok := c.lookupFile(firstArg(a)); ok {
			s.ocsp = der
			c.note(e, importer.Converted, "")
		} else {
			c.note(e, importer.ConvertedWithNote, "the response file is not in the upload")
		}
	case "ssl_protocols", "ssl_ciphers", "ssl_prefer_server_ciphers", "ssl_ecdh_curve", "ssl_session_tickets",
		"ssl_session_cache", "ssl_dhparam", "ssl_verify_client", "ssl_client_certificate", "ssl_verify_depth",
		"ssl_session_timeout", "ssl_stapling", "ssl_stapling_verify", "ssl_trusted_certificate", "ssl_conf_command",
		"ssl_session_ticket_key", "ssl_crl", "ssl_stapling_responder", "ssl_ocsp", "ssl_ocsp_responder",
		"ssl_ocsp_cache", "ssl_certificate_compression", "ssl_early_data", "ssl_ech_file":
		c.tlsDirective(e, &s.tls)
		s.tlsSet = true
	default:
		return false
	}
	return true
}

// inheritTLS gives s the http level's ssl_* settings it does not set
// itself, as nginx merges each of them from http into server.
func (c *converter) inheritTLS(s *srv) {
	h := &c.httpTLS
	if s.cert == "" {
		s.cert = h.cert
	}
	if s.key == "" {
		s.key = h.key
	}
	if s.ocsp == "" {
		s.ocsp = h.ocsp
	}
	if !h.tlsSet {
		return
	}
	// mergeTLS would turn a bare ssl_client_certificate into a required
	// check; the server's own ssl_verify_client decides that later.
	if s.tls.ClientAuth == nil && h.tls.ClientAuth != nil {
		ca := *h.tls.ClientAuth
		s.tls.ClientAuth = &ca
	}
	mergeTLS(&s.tls, h.tls)
	s.tlsSet = true
}

func (c *converter) server(d *Directive, sc scope) {
	site := &model.Site{}
	s := &srv{site: site, named: map[string]string{}, firstRoute: len(c.cfg.Routes)}
	var locations []*Directive
	var listens []listen
	names := []string{}
	// valid_referers server_names takes all the server's names, wherever
	// server_name is.
	sc.serverNames = nil
	for _, e := range d.Block {
		if e.Name == "server_name" {
			sc.serverNames = append(sc.serverNames, e.Args...)
		}
	}
	for _, e := range d.Block {
		a := e.Args
		switch e.Name {
		case "listen":
			l, note := parseListen(a)
			if l.addr == "" {
				c.note(e, importer.Unsupported, note)
				continue
			}
			listens = append(listens, l)
			c.noteOr(e, note)
		case "server_name":
			// "_" is an ordinary name to nginx: Host: _ selects it and it is
			// $server_name when first. "" takes requests without a Host.
			names = append(names, a...)
			c.note(e, importer.Converted, "")
		case "location":
			locations = append(locations, e)
		case "ssl_reject_handshake":
			site.Spec.RejectHandshake = firstArg(a) == "on"
			c.note(e, importer.Converted, "")
		case "ssl":
			c.note(e, importer.ConvertedWithNote, "use listen ... ssl")
			for i := range listens {
				listens[i].ssl = true
			}
		case "return":
			r, ok := returnAction(a)
			if !ok {
				c.note(e, importer.Unsupported, "")
				continue
			}
			if r.Status == 301 && strings.HasPrefix(r.Text, "https://$host$request_uri") || strings.HasPrefix(r.Text, "https://$server_name$request_uri") {
				site.Spec.RedirectHTTPToHTTPS = true
				c.note(e, importer.Replaced, "redirectHttpToHttps")
				continue
			}
			site.Spec.Return = r
			c.note(e, importer.Converted, "")
		case "rewrite":
			rw, ok := rewrite(a)
			if !ok {
				c.note(e, importer.Unsupported, "")
				continue
			}
			site.Spec.Rewrite = append(site.Spec.Rewrite, rw)
			c.note(e, importer.Converted, "")
		case "if", "set", "break":
			if rw, ok := c.rewriteStep(e, nil); ok {
				site.Spec.Rewrite = append(site.Spec.Rewrite, rw)
			}
		default:
			if !c.serverTLS(e, s) && !c.common(e, &sc) {
				c.note(e, importer.Unsupported, "")
			}
		}
	}
	c.inheritTLS(s)
	if len(listens) == 0 {
		// nginx: listen *:80 (or 8000 when not root).
		listens = []listen{{addr: "0.0.0.0:80"}}
	}
	// http2 and http3, here or inherited from http: HTTP/3 is on for quic
	// listens unless off.
	for i := range listens {
		if sc.h2 != nil && *sc.h2 {
			listens[i].http2 = true
		}
		if sc.h3 != nil && !*sc.h3 {
			listens[i].quic = false
		}
	}
	label := "default"
	if len(names) > 0 && names[0] != "_" && names[0] != "" {
		label = names[0]
	}
	site.Meta = meta(model.SiteKind, c.name("sites", label))
	if s.cert != "" {
		id, note := c.certificate(s.cert, s.key)
		if id != "" {
			site.Spec.Certificates = []string{id}
			if len(sc.sslPasswords) > 0 {
				c.certByID(id).Spec.KeyPasswords = slices.Clone(sc.sslPasswords)
			}
			if s.ocsp != "" {
				c.certByID(id).Spec.OCSPResponse = base64.StdEncoding.EncodeToString([]byte(s.ocsp))
			}
		} else {
			c.note(d, importer.ConvertedWithNote, note)
		}
	}
	c.finishTLS(d, &s.tls)
	for _, l := range listens {
		lst := c.listener(l)
		if lst.Spec.TLS != nil && s.tlsSet {
			mergeTLS(lst.Spec.TLS, s.tls)
		}
		// nginx reads heads with the default server's settings; the first
		// server seen sets them here, as with socket options.
		if !reflect.ValueOf(sc.head).IsZero() && lst.Spec.RequestHead == nil && (l.defaultServer || lst.Spec.DefaultSite == "") {
			h := sc.head
			lst.Spec.RequestHead = &h
		}
		if sc.h2Streams != 0 && lst.Spec.HTTP2 && lst.Spec.HTTP2MaxStreams == 0 && (l.defaultServer || lst.Spec.DefaultSite == "") {
			lst.Spec.HTTP2MaxStreams = sc.h2Streams
		}
		// QUIC runs with the settings of its own socket's default server:
		// the first with a quic listen, whatever TCP's default is.
		if l.quic && (l.defaultServer || !c.quicSeen[l.addr]) {
			c.quicSeen[l.addr] = true
			lst.Spec.QUIC = nil
			if sc.quic != (model.QUIC{}) {
				q := sc.quic
				lst.Spec.QUIC = &q
			}
		}
		if l.defaultServer || lst.Spec.DefaultSite == "" {
			lst.Spec.DefaultSite = site.ID
		}
		if lst.Spec.TLS != nil && lst.Spec.TLS.DefaultCertificate == "" && len(site.Spec.Certificates) > 0 {
			lst.Spec.TLS.DefaultCertificate = site.Spec.Certificates[0]
		}
		site.Spec.Listeners = appendUnique(site.Spec.Listeners, lst.ID)
	}
	for _, n := range names {
		site.Spec.Hostnames = append(site.Spec.Hostnames, hostMatch(n))
	}
	site.Spec.ErrorPages = sc.errorPages
	site.Spec.HTTP = s.http(sc)
	if p := c.realIPPolicy(sc.realIP); p != "" {
		site.Spec.Policies = append(site.Spec.Policies, p)
	}
	// The site carries the http level's policies, then the server level's;
	// routes add theirs.
	site.Spec.Policies = append(site.Spec.Policies, c.httpPolicies...)
	site.Spec.Policies = append(site.Spec.Policies, c.scopePolicies(&sc, c.httpScope)...)
	// The http level's auth_request too: its URI is served by this server.
	c.authPolicy(s, &site.Spec.Policies, sc, scope{})
	site.Spec.BodyEarlyRead = slices.Clone(sc.earlyRead)
	for _, l := range locations {
		if id := c.location(s, l, sc); id != "" {
			site.Spec.Routes = append(site.Spec.Routes, id)
		}
	}
	// A request no location matches is served from the server's root, so
	// without a location / one is added.
	if site.Spec.Return == nil && !slices.ContainsFunc(locations, func(l *Directive) bool {
		return len(l.Args) == 1 && l.Args[0] == "/" || len(l.Args) == 2 && l.Args[0] == "^~" && l.Args[1] == "/"
	}) {
		r := c.newRoute(fmt.Sprintf("%s-root", site.Name), model.PathMatch{Type: model.PathPrefix, Value: "/"})
		r.Spec.Action = c.staticAction(sc)
		r.Spec.Mirror = mirror(sc)
		site.Spec.Routes = append(site.Spec.Routes, r.ID)
	}
	for _, f := range s.pending {
		f()
	}
	for i := range site.Spec.ErrorPages {
		s.resolveNamed(&site.Spec.ErrorPages[i].Route)
	}
	c.cfg.Sites = append(c.cfg.Sites, site)
	c.note(d, importer.Converted, "")
}

// http is the core settings sc sets, nil for none; a post_action's named
// location is resolved once the server is converted.
func (s *srv) http(sc scope) *model.HTTPSettings {
	if reflect.ValueOf(sc.http).IsZero() {
		return nil
	}
	h := sc.http
	// The copy is this level's: inner levels inherit the "@name" form.
	if p := h.PostAction; p != nil && p.Route != "" {
		cp := *p
		h.PostAction = &cp
		s.pending = append(s.pending, func() { s.resolveNamed(&cp.Route) })
	}
	return &h
}

func (s *srv) resolveNamed(ref *string) {
	if strings.HasPrefix(*ref, "@") {
		*ref = s.named[*ref]
	}
}

func appendUnique(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}

func hostMatch(n string) model.HostMatch {
	n = strings.ToLower(n)
	switch {
	case strings.HasPrefix(n, "~"):
		return model.HostMatch{Type: model.HostRegex, Value: n[1:]}
	case strings.HasPrefix(n, "*.") || strings.HasSuffix(n, ".*") || strings.HasPrefix(n, "."):
		return model.HostMatch{Type: model.HostWildcard, Value: n}
	}
	return model.HostMatch{Type: model.HostExact, Value: n}
}

func (c *converter) tlsDirective(e *Directive, t *model.ListenerTLS) {
	a := e.Args
	switch e.Name {
	case "ssl_protocols":
		t.MinVersion, t.MaxVersion = tlsVersionRange(a)
		c.note(e, importer.Converted, "")
	case "ssl_ciphers":
		t.Ciphers = firstArg(a)
		c.note(e, importer.Converted, "")
	case "ssl_prefer_server_ciphers":
		t.PreferServerCiphers = firstArg(a) == "on"
		c.note(e, importer.Converted, "")
	case "ssl_ecdh_curve":
		if v := firstArg(a); v != "auto" {
			t.Groups = v
		}
		c.note(e, importer.Converted, "")
	case "ssl_session_tickets":
		t.NoSessionTickets = firstArg(a) == "off"
		c.note(e, importer.Converted, "")
	case "ssl_session_cache":
		// nginx: off, none, builtin[:size] and shared:name:size, the shared
		// cache used when both are given.
		t.SessionCacheName, t.SessionCacheSize = "", 0
		builtin := uint32(0)
		for _, x := range a {
			if v, ok := strings.CutPrefix(x, "builtin"); ok {
				builtin = 20480
				if n, ok := strings.CutPrefix(v, ":"); ok {
					builtin = atou(n)
				}
			} else if v, ok := strings.CutPrefix(x, "shared:"); ok {
				// About 4000 sessions per megabyte, nginx's estimate.
				name, size, _ := strings.Cut(v, ":")
				if b, err := model.ParseSize(size); err == nil && name != "" {
					t.SessionCacheName, t.SessionCacheSize = name, uint32(max(b/256, 1))
				}
			}
		}
		if t.SessionCacheName == "" {
			t.SessionCacheSize = builtin
		}
		c.note(e, importer.Converted, "")
	case "ssl_early_data":
		t.EarlyData = firstArg(a) == "on"
		c.note(e, importer.Converted, "")
	case "ssl_ech_file":
		pem, ok := c.lookupFile(firstArg(a))
		if !ok {
			c.note(e, importer.ConvertedWithNote, "the ECH file is not in the upload")
			return
		}
		t.ECHKeys = append(t.ECHKeys, pem)
		c.note(e, importer.Converted, "")
	case "ssl_dhparam":
		if pem, ok := c.lookupFile(firstArg(a)); ok {
			t.DHParams = pem
			c.note(e, importer.Converted, "")
		} else {
			c.note(e, importer.ConvertedWithNote, "the DH file is not in the upload")
		}
	case "ssl_verify_client":
		mode := map[string]model.ClientAuthMode{"on": model.ClientAuthRequire, "optional": model.ClientAuthOptional, "optional_no_ca": model.ClientAuthOptionalNoCA}[firstArg(a)]
		if mode == "" {
			t.ClientAuth = nil
		} else {
			if t.ClientAuth == nil {
				t.ClientAuth = &model.ClientAuth{}
			}
			t.ClientAuth.Mode = mode
		}
		c.note(e, importer.Converted, "")
	case "ssl_client_certificate", "ssl_trusted_certificate":
		pem, ok := c.lookupFile(firstArg(a))
		if !ok {
			c.note(e, importer.ConvertedWithNote, "the CA file is not in the upload")
			return
		}
		if t.ClientAuth == nil {
			t.ClientAuth = &model.ClientAuth{Mode: model.ClientAuthRequire}
		}
		if e.Name == "ssl_trusted_certificate" {
			t.ClientAuth.Trusted = pem
			// nginx finds the stapled certificate's issuer and checks the
			// responses with it too.
			c.draft(t).stapling.Trusted = pem
		} else {
			t.ClientAuth.CA = pem
		}
		c.note(e, importer.Converted, "")
	case "ssl_verify_depth":
		if t.ClientAuth == nil {
			t.ClientAuth = &model.ClientAuth{}
		}
		t.ClientAuth.Depth = atou(firstArg(a))
		c.note(e, importer.Converted, "")
	case "ssl_session_timeout":
		t.SessionTimeout = duration(firstArg(a))
		c.note(e, importer.Converted, "")
	case "ssl_session_ticket_key":
		key, ok := c.lookupFile(firstArg(a))
		switch {
		case !ok:
			c.note(e, importer.ConvertedWithNote, "the key file is not in the upload")
		case len(key) != 48 && len(key) != 80:
			c.note(e, importer.Unsupported, "a key file has 48 or 80 bytes")
		default:
			t.SessionTicketKeys = append(t.SessionTicketKeys, base64.StdEncoding.EncodeToString([]byte(key)))
			c.note(e, importer.Converted, "")
		}
	case "ssl_crl":
		pem, ok := c.lookupFile(firstArg(a))
		if !ok {
			c.note(e, importer.ConvertedWithNote, "the CRL file is not in the upload")
			return
		}
		if t.ClientAuth == nil {
			t.ClientAuth = &model.ClientAuth{}
		}
		t.ClientAuth.CRL = pem
		c.note(e, importer.Converted, "")
	case "ssl_stapling":
		c.draft(t).staplingOn = firstArg(a) == "on"
		c.note(e, importer.Converted, "")
	case "ssl_stapling_responder":
		c.draft(t).stapling.Responder = firstArg(a)
		c.note(e, importer.Converted, "")
	case "ssl_stapling_verify":
		c.draft(t).stapling.Verify = firstArg(a) == "on"
		c.note(e, importer.Converted, "")
	case "ssl_ocsp":
		v := firstArg(a)
		c.draft(t).ocspOn = v == "on" || v == "leaf"
		c.draft(t).ocsp.Leaf = v == "leaf"
		c.note(e, importer.Converted, "")
	case "ssl_ocsp_responder":
		c.draft(t).ocsp.Responder = firstArg(a)
		c.note(e, importer.Converted, "")
	case "ssl_ocsp_cache":
		v := firstArg(a)
		if v == "off" {
			c.draft(t).ocsp.Cache, c.draft(t).ocsp.CacheSize = "", 0
			c.note(e, importer.Converted, "")
			return
		}
		name, size, ok := strings.Cut(strings.TrimPrefix(v, "shared:"), ":")
		b, err := model.ParseSize(size)
		if !strings.HasPrefix(v, "shared:") || !ok || err != nil {
			c.note(e, importer.Unsupported, "want off or shared:name:size")
			return
		}
		// nginx keeps about 4000 answers per megabyte.
		c.draft(t).ocsp.Cache, c.draft(t).ocsp.CacheSize = name, uint32(max(b/256, 1))
		c.note(e, importer.Converted, "")
	case "ssl_certificate_compression":
		t.CertificateCompression = firstArg(a) == "on"
		c.note(e, importer.Converted, "")
	case "ssl_conf_command":
		if len(a) != 2 {
			c.note(e, importer.Unsupported, "needs a name and a value")
			return
		}
		t.ConfCommands = append(t.ConfCommands, model.ConfCommand{Name: a[0], Value: a[1]})
		c.note(e, importer.Converted, "")
	default:
		c.note(e, importer.Unsupported, "")
	}
}

// tlsDraft holds what ssl_stapling* and ssl_ocsp* set while a server block
// is read: they take effect only when ssl_stapling or ssl_ocsp is on, which
// may come after them.
type tlsDraft struct {
	stapling   model.Stapling
	staplingOn bool
	ocsp       model.ClientOCSP
	ocspOn     bool
}

func (c *converter) draft(t *model.ListenerTLS) *tlsDraft {
	d := c.tlsDrafts[t]
	if d == nil {
		d = &tlsDraft{}
		c.tlsDrafts[t] = d
	}
	return d
}

// finishTLS applies the draft of t, warning about ssl_ocsp without a
// client certificate check, which nginx needs.
func (c *converter) finishTLS(d *Directive, t *model.ListenerTLS) {
	dr := c.tlsDrafts[t]
	delete(c.tlsDrafts, t)
	if dr == nil {
		return
	}
	if dr.staplingOn {
		st := dr.stapling
		t.Stapling = &st
	}
	if dr.ocspOn {
		if t.ClientAuth == nil {
			c.note(d, importer.ConvertedWithNote, "ssl_ocsp is ignored without ssl_verify_client")
			return
		}
		o := dr.ocsp
		t.ClientAuth.OCSP = &o
	}
}

// mergeTLS copies settings a server sets onto its listener: nginx takes
// them from the default server of the address, which the first server here
// approximates.
func mergeTLS(dst *model.ListenerTLS, src model.ListenerTLS) {
	if dst.MinVersion == "" && dst.MaxVersion == "" {
		dst.MinVersion, dst.MaxVersion = src.MinVersion, src.MaxVersion
	}
	set := func(d *string, s string) {
		if *d == "" {
			*d = s
		}
	}
	set(&dst.Ciphers, src.Ciphers)
	set(&dst.Ciphersuites, src.Ciphersuites)
	set(&dst.Groups, src.Groups)
	set(&dst.DHParams, src.DHParams)
	dst.PreferServerCiphers = dst.PreferServerCiphers || src.PreferServerCiphers
	dst.NoSessionTickets = dst.NoSessionTickets || src.NoSessionTickets
	if dst.SessionCacheSize == 0 {
		dst.SessionCacheSize = src.SessionCacheSize
	}
	set(&dst.SessionTimeout, src.SessionTimeout)
	if len(dst.SessionTicketKeys) == 0 {
		dst.SessionTicketKeys = src.SessionTicketKeys
	}
	if len(dst.ConfCommands) == 0 {
		dst.ConfCommands = src.ConfCommands
	}
	dst.CertificateCompression = dst.CertificateCompression || src.CertificateCompression
	if dst.Stapling == nil {
		dst.Stapling = src.Stapling
	}
	dst.EarlyData = dst.EarlyData || src.EarlyData
	if len(dst.ECHKeys) == 0 {
		dst.ECHKeys = src.ECHKeys
	}
	if dst.SessionCacheName == "" {
		dst.SessionCacheName = src.SessionCacheName
	}
	if dst.ClientAuth == nil && src.ClientAuth != nil {
		ca := *src.ClientAuth
		if ca.Mode == "" {
			ca.Mode = model.ClientAuthRequire
		}
		dst.ClientAuth = &ca
	}
}

func returnAction(a []string) (*model.ReturnAction, bool) {
	switch len(a) {
	case 1:
		if n, err := strconv.ParseUint(a[0], 10, 32); err == nil {
			return &model.ReturnAction{Status: uint32(n)}, true
		}
		// return URL: 302.
		return &model.ReturnAction{Status: 302, Text: a[0]}, true
	case 2:
		n, err := strconv.ParseUint(a[0], 10, 32)
		if err != nil {
			return nil, false
		}
		return &model.ReturnAction{Status: uint32(n), Text: a[1]}, true
	}
	return nil, false
}

// rewriteStep converts nginx if, set and break, noting each directive.
// block converts the other directives of an if in a location into a route
// with the if's settings, returning its ID; it is nil in a server block,
// where an if holds only rewrite module directives.
func (c *converter) rewriteStep(e *Directive, block func([]*Directive) string) (model.Rewrite, bool) {
	a := e.Args
	switch e.Name {
	case "set":
		if len(a) != 2 || !strings.HasPrefix(a[0], "$") {
			c.note(e, importer.Unsupported, "")
			return model.Rewrite{}, false
		}
		c.note(e, importer.Converted, "")
		return model.Rewrite{Set: &model.RewriteSet{Variable: a[0][1:], Value: a[1]}}, true
	case "break":
		c.note(e, importer.Converted, "")
		return model.Rewrite{Break: true}, true
	}
	cond, ok := ifCondition(a)
	if !ok {
		c.note(e, importer.Unsupported, "")
		c.skipAll(e.Block, importer.Unsupported, "inside an unsupported if")
		return model.Rewrite{}, false
	}
	var rest []*Directive
	for _, d := range e.Block {
		switch d.Name {
		case "if", "set", "break":
			if rw, ok := c.rewriteStep(d, block); ok {
				cond.Then = append(cond.Then, rw)
			}
		case "rewrite":
			rw, ok := rewrite(d.Args)
			if !ok {
				c.note(d, importer.Unsupported, "")
				continue
			}
			cond.Then = append(cond.Then, rw)
			c.note(d, importer.Converted, "")
		case "return":
			rv, ok := returnAction(d.Args)
			if !ok {
				c.note(d, importer.Unsupported, "")
				continue
			}
			cond.Then = append(cond.Then, model.Rewrite{Return: rv})
			c.note(d, importer.Converted, "")
		default:
			if block == nil || !ifDirective(d.Name) {
				c.note(d, importer.Unsupported, "not allowed inside if, or not supported there")
				c.skipAll(d.Block, importer.Unsupported, "inside if")
				continue
			}
			rest = append(rest, d)
		}
	}
	if len(rest) > 0 {
		cond.Route = block(rest)
	}
	c.note(e, importer.Converted, "")
	return model.Rewrite{If: &cond}, true
}

// ifDirective reports whether nginx allows directive name inside an if in
// a location (NGX_HTTP_LIF_CONF) and the importer converts it there; the
// rewrite module's are handled by rewriteStep.
func ifDirective(name string) bool {
	switch name {
	case "proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "memcached_pass", "tunnel_pass",
		"add_header", "add_trailer", "add_header_inherit", "add_trailer_inherit", "expires", "root", "error_page", "access_log", "gzip", "limit_rate", "limit_rate_after",
		"charset", "source_charset", "override_charset", "ssi", "sendfile", "post_action", "rewrite_log", "uninitialized_variable_warn":
		return true
	}
	return false
}

// ifCondition reads nginx if's parenthesized condition: a variable, a
// comparison, a regex match or a file test.
func ifCondition(a []string) (model.RewriteIf, bool) {
	if len(a) == 0 || !strings.HasPrefix(a[0], "(") || !strings.HasSuffix(a[len(a)-1], ")") {
		return model.RewriteIf{}, false
	}
	// "(" and ")" may stand alone or touch the first and last words; a
	// quoted empty operand stays.
	words := slices.Clone(a)
	if words[0] = words[0][1:]; words[0] == "" {
		words = words[1:]
	}
	if len(words) > 0 {
		last := len(words) - 1
		if words[last] = strings.TrimSuffix(words[last], ")"); words[last] == "" {
			words = words[:last]
		}
	}
	switch len(words) {
	case 1:
		return model.RewriteIf{Value: words[0]}, strings.HasPrefix(words[0], "$")
	case 2:
		op := model.RewriteOp(words[0])
		switch op {
		case model.IfFile, model.IfNoFile, model.IfDir, model.IfNoDir, model.IfExists, model.IfNoExists, model.IfExec, model.IfNoExec:
			return model.RewriteIf{Value: words[1], Op: op}, true
		}
	case 3:
		op := model.RewriteOp(words[1])
		switch op {
		case model.IfEqual, model.IfNotEqual, model.IfRegex, model.IfRegexCI, model.IfNoRegex, model.IfNoRegexCI:
			return model.RewriteIf{Value: words[0], Op: op, Operand: words[2]}, strings.HasPrefix(words[0], "$")
		}
	}
	return model.RewriteIf{}, false
}

func rewrite(a []string) (model.Rewrite, bool) {
	if len(a) < 2 || len(a) > 3 {
		return model.Rewrite{}, false
	}
	rw := model.Rewrite{Regex: a[0], Replacement: a[1]}
	if len(a) == 3 {
		switch a[2] {
		case "last", "break", "redirect", "permanent":
			rw.Flag = model.RewriteFlag(a[2])
		default:
			return rw, false
		}
	}
	return rw, true
}

func (c *converter) newRoute(name string, m model.PathMatch) *model.Route {
	r := &model.Route{Meta: meta(model.RouteKind, c.name("routes", name))}
	r.Spec.Match.Path = m
	c.cfg.Routes = append(c.cfg.Routes, r)
	return r
}

func mirror(sc scope) *model.Mirror {
	if len(sc.mirror) == 0 {
		return nil
	}
	return &model.Mirror{URIs: slices.Clone(sc.mirror), NoRequestBody: sc.mirrorNoBody}
}

func (c *converter) staticAction(sc scope) model.Action {
	root := sc.root
	if root == "" {
		root = "/usr/share/nginx/html"
	}
	index := sc.index
	if index == nil {
		// nginx's default index.
		index = []string{"index.html"}
	}
	st := &model.StaticAction{Root: root, Index: index, RandomIndex: sc.randomIndex, FLV: sc.flv}
	if sc.mp4On {
		m := sc.mp4
		st.MP4 = &m
	}
	if sc.autoindexOn {
		ai := sc.autoindex
		st.Autoindex = &ai
	}
	if d := sc.dav; d != nil && len(d.Methods) > 0 {
		dv := *d
		st.DAV = &dv
	}
	return model.Action{Type: model.ActionStatic, Static: st}
}

// pathMatch reads location's modifier and pattern.
func pathMatch(a []string) (model.PathMatch, string, bool) {
	switch len(a) {
	case 1:
		if strings.HasPrefix(a[0], "@") {
			return model.PathMatch{}, a[0], true
		}
		return model.PathMatch{Type: model.PathPrefix, Value: a[0]}, "", true
	case 2:
		switch a[0] {
		case "=":
			return model.PathMatch{Type: model.PathExact, Value: a[1]}, "", true
		case "^~":
			return model.PathMatch{Type: model.PathPrefixPriority, Value: a[1]}, "", true
		case "~":
			return model.PathMatch{Type: model.PathRegex, Value: a[1]}, "", true
		case "~*":
			return model.PathMatch{Type: model.PathRegexCI, Value: a[1]}, "", true
		}
	}
	return model.PathMatch{}, "", false
}

// location converts a location and its nested ones, returning the route ID,
// or "" for a named location.
func (c *converter) location(s *srv, d *Directive, parentScope scope) string {
	m, named, ok := pathMatch(d.Args)
	if !ok {
		c.note(d, importer.Unsupported, "unknown location modifier")
		return ""
	}
	sc := parentScope.clone()
	// A route carries the core settings its location sets; compile
	// inherits the rest from the enclosing route and the site.
	sc.http = model.HTTPSettings{}
	// flv and mp4 set the location's handler, which nested locations do
	// not inherit; the mp4_* settings they do.
	sc.flv, sc.mp4On = false, false
	label := m.Value
	if named != "" {
		label = named[1:]
	}
	r := c.newRoute(s.site.Name+"-"+label, m)
	if named != "" {
		r.Spec.Match.Path = model.PathMatch{Type: model.PathPrefix, Value: "/"}
		s.named[named] = r.ID
	}
	var children []*Directive
	var action *model.Action
	var tryFiles []string
	var proxyPass, fastcgiPass, uwsgiPass, scgiPass, grpcPass, memcachedPass, tunnelPass *Directive
	memcachedKey := ""
	for _, e := range d.Block {
		if e.Name == "memcached_key" {
			memcachedKey = firstArg(e.Args)
		}
	}
	stubStatus, emptyGif := false, false
	// if blocks converted so far, to name their routes.
	ifs := 0
	var limit *Directive
	for _, e := range d.Block {
		a := e.Args
		switch e.Name {
		case "location":
			children = append(children, e)
		case "proxy_pass":
			proxyPass = e
		case "fastcgi_pass":
			fastcgiPass = e
		case "uwsgi_pass":
			uwsgiPass = e
		case "scgi_pass":
			scgiPass = e
		case "grpc_pass":
			grpcPass = e
		case "tunnel_pass":
			tunnelPass = e
		case "memcached_pass":
			memcachedPass = e
		case "stub_status":
			stubStatus = true
			c.note(e, importer.Converted, "")
		case "empty_gif":
			emptyGif = true
			c.note(e, importer.Converted, "")
		case "try_files":
			tryFiles = a
			c.note(e, importer.Converted, "")
		case "return":
			rv, ok := returnAction(a)
			if !ok {
				c.note(e, importer.Unsupported, "")
				continue
			}
			// nginx return runs among the rewrite module directives: after
			// one of them, a break or rewrite can skip it, so it stays a step
			// and the location keeps its content handler.
			if len(r.Spec.Rewrite) > 0 {
				r.Spec.Rewrite = append(r.Spec.Rewrite, model.Rewrite{Return: rv})
			} else if action == nil {
				action = &model.Action{Type: model.ActionReturn, Return: rv}
			}
			c.note(e, importer.Converted, "")
		case "rewrite":
			rw, ok := rewrite(a)
			if !ok {
				c.note(e, importer.Unsupported, "")
				continue
			}
			r.Spec.Rewrite = append(r.Spec.Rewrite, rw)
			c.note(e, importer.Converted, "")
		case "internal":
			r.Spec.Internal = true
			c.note(e, importer.Converted, "")
		case "if", "set", "break":
			ifs++
			n := ifs
			if rw, ok := c.rewriteStep(e, func(body []*Directive) string {
				return c.ifBlock(s, body, sc, r, fmt.Sprintf("if-%d", n), memcachedKey)
			}); ok {
				r.Spec.Rewrite = append(r.Spec.Rewrite, rw)
			}
		case "limit_except":
			limit = e
		case "alias":
			sc.alias = firstArg(a)
			c.note(e, importer.Converted, "")
		case "memcached_key":
			c.note(e, importer.Converted, "")
		default:
			if !c.common(e, &sc) {
				c.note(e, importer.Unsupported, "")
			}
		}
	}
	if action != nil && (len(r.Spec.Rewrite) > 0 || limit != nil || stubStatus || emptyGif || slices.ContainsFunc(d.Block, isPass)) {
		// The return runs before the directives after it and the content
		// handler, which stays the location's, and a limit_except does not
		// inherit it: it is the first step.
		r.Spec.Rewrite = slices.Insert(r.Spec.Rewrite, 0, model.Rewrite{Return: action.Return})
		action = nil
	}
	if limit != nil {
		if len(r.Spec.Rewrite) > 0 || slices.ContainsFunc(limit.Block, isPass) {
			c.limitExceptRoute(s, limit, r, sc, memcachedKey)
		} else {
			c.limitExcept(limit, r, sc)
		}
	}
	switch {
	case stubStatus:
		action = &model.Action{Type: model.ActionStubStatus}
	case emptyGif:
		action = &model.Action{Type: model.ActionEmptyGif}
	case proxyPass != nil:
		action = c.proxyPass(proxyPass, sc, r)
	case fastcgiPass != nil:
		action = c.gatewayPass(fastcgiPass, model.GatewayFastCGI, sc)
	case uwsgiPass != nil:
		action = c.gatewayPass(uwsgiPass, model.GatewayUwsgi, sc)
	case scgiPass != nil:
		action = c.gatewayPass(scgiPass, model.GatewaySCGI, sc)
	case grpcPass != nil:
		action = c.grpcPass(grpcPass, sc)
	case tunnelPass != nil:
		action = c.tunnelPass(tunnelPass, sc)
	case memcachedPass != nil:
		action = c.memcachedPass(memcachedPass, memcachedKey, sc)
	}
	if action == nil {
		a := c.staticAction(sc)
		if sc.alias != "" {
			a.Static.Root, a.Static.Alias = sc.alias, true
		}
		if tryFiles != nil {
			tf := &model.TryFiles{}
			last := tryFiles[len(tryFiles)-1]
			tf.Files = tryFiles[:len(tryFiles)-1]
			switch {
			case strings.HasPrefix(last, "="):
				tf.Status = atou(last[1:])
			case strings.HasPrefix(last, "@"):
				tf.Route = last
				s.pending = append(s.pending, func() { s.resolveNamed(&tf.Route) })
			default:
				tf.URI = last
			}
			a.Static.TryFiles = tf
		}
		action = &a
	}
	r.Spec.Action = *action
	r.Spec.Mirror = mirror(sc)
	r.Spec.HTTP = s.http(sc)
	if len(sc.errorPages) > 0 && sc.set["error_page"] {
		r.Spec.ErrorPages = sc.errorPages
		for i := range r.Spec.ErrorPages {
			ep := &r.Spec.ErrorPages[i]
			s.pending = append(s.pending, func() { s.resolveNamed(&ep.Route) })
		}
	}
	// Policies: what this location sets over its parent.
	r.Spec.Policies = c.scopePolicies(&sc, parentScope)
	if m, ok := actionModule(r.Spec.Action); ok {
		if id := c.cachePolicy(&sc, m); id != "" {
			r.Spec.Policies = append(r.Spec.Policies, id)
		}
	}
	c.authPolicy(s, &r.Spec.Policies, sc, parentScope)
	for _, ch := range children {
		if m.Type != model.PathPrefix && m.Type != model.PathPrefixPriority {
			c.note(ch, importer.Unsupported, "nested locations only under prefix locations")
			continue
		}
		if id := c.location(s, ch, sc); id != "" {
			r.Spec.Children = append(r.Spec.Children, id)
		}
	}
	c.note(d, importer.Converted, "")
	if named != "" {
		// Reached only from error_page and try_files.
		return ""
	}
	return r.ID
}

// ifBlock converts the directives of an if in location d other than the
// rewrite module's into a route with the if's settings, returning its ID.
// As in nginx the if inherits the location's settings; a *_pass inside it
// becomes its action, otherwise it takes the location's (a static one with
// the if's root). label tells the location's blocks apart.
func (c *converter) ifBlock(s *srv, body []*Directive, parent scope, loc *model.Route, label, memcachedKey string) string {
	sc := parent.clone()
	sc.http = model.HTTPSettings{}
	r := c.newRoute(loc.Name+"-"+label, loc.Spec.Match.Path)
	var pass *Directive
	for _, e := range body {
		if isPass(e) {
			pass = e
		} else if !c.common(e, &sc) {
			c.note(e, importer.Unsupported, "")
		}
	}
	var action *model.Action
	// nginx: a *_pass inside if or limit_except cannot have a URI part.
	if pass != nil && pass.Name == "proxy_pass" && passHasURI(firstArg(pass.Args)) {
		c.note(pass, importer.Unsupported, "a URI part is not allowed inside if or limit_except")
		pass = nil
	}
	if pass != nil {
		switch pass.Name {
		case "proxy_pass":
			action = c.proxyPass(pass, sc, r)
		case "fastcgi_pass":
			action = c.gatewayPass(pass, model.GatewayFastCGI, sc)
		case "uwsgi_pass":
			action = c.gatewayPass(pass, model.GatewayUwsgi, sc)
		case "scgi_pass":
			action = c.gatewayPass(pass, model.GatewaySCGI, sc)
		case "grpc_pass":
			action = c.grpcPass(pass, sc)
		case "memcached_pass":
			action = c.memcachedPass(pass, memcachedKey, sc)
		case "tunnel_pass":
			action = c.tunnelPass(pass, sc)
		}
	}
	r.Spec.HTTP = s.http(sc)
	if len(sc.errorPages) > 0 && sc.set["error_page"] {
		r.Spec.ErrorPages = sc.errorPages
		for i := range r.Spec.ErrorPages {
			ep := &r.Spec.ErrorPages[i]
			s.pending = append(s.pending, func() { s.resolveNamed(&ep.Route) })
		}
	}
	r.Spec.Policies = c.scopePolicies(&sc, parent)
	if action != nil {
		if m, ok := actionModule(*action); ok {
			if id := c.cachePolicy(&sc, m); id != "" {
				r.Spec.Policies = append(r.Spec.Policies, id)
			}
		}
	}
	// The location's action is known once the location is converted.
	s.pending = append(s.pending, func() {
		switch {
		case action != nil:
			r.Spec.Action = *action
		case loc.Spec.Action.Type == model.ActionStatic && sc.root != parent.root:
			a := c.staticAction(sc)
			if t := loc.Spec.Action.Static; t != nil {
				a.Static.TryFiles, a.Static.Index = t.TryFiles, t.Index
			}
			r.Spec.Action = a
		default:
			r.Spec.Action = loc.Spec.Action
		}
	})
	return r.ID
}

// isPass reports whether e is a *_pass directive.
func isPass(e *Directive) bool {
	switch e.Name {
	case "proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "memcached_pass", "tunnel_pass":
		return true
	}
	return false
}

func regexpQuote(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\.+*?()|[]{}^$`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// passUpstream finds the upstream of a *_pass target, making a one-target
// upstream for a literal address.
// passUpstream finds or makes the upstream of a pass directive's target.
// A TLS scheme gives it TLS with ssl's settings; ssl may be nil.
func (c *converter) passUpstream(d *Directive, ssl *upstreamTLS, schemes ...string) (string, bool) {
	target := firstArg(d.Args)
	tls := ssl != nil && ssl.on
	for _, sch := range schemes {
		if sch != "" && strings.HasPrefix(target, sch) {
			tls = strings.HasSuffix(sch, "s://") || sch == "suwsgi://"
			target = strings.TrimPrefix(target, sch)
		}
	}
	if strings.Contains(target, "$") {
		c.note(d, importer.Unsupported, "a target with variables is only for proxy_pass")
		return "", false
	}
	host := target
	socket, _, unix := unixTarget(target)
	if unix {
		if tls {
			c.note(d, importer.Unsupported, "TLS to a unix socket is not supported")
			return "", false
		}
		host = socket
	} else if i := strings.Index(host, "/"); i >= 0 {
		host = host[:i]
	}
	id, ok := c.upstreams[host]
	named := ok
	if !ok {
		port := "80"
		if tls {
			port = "443"
		}
		addr := socket
		if !unix {
			addr = hostPort(host, port)
		}
		u := &model.Upstream{Meta: meta(model.UpstreamKind, c.name("upstreams", strings.TrimPrefix(host, "unix:")))}
		u.Spec.Targets = []model.Target{{Address: addr}}
		id = u.ID
		c.upstreams[host] = id
		c.cfg.Upstreams = append(c.cfg.Upstreams, u)
	}
	note := ""
	if tls {
		// A named upstream's TLS name defaults to the upstream's own.
		name := host
		if named {
			name = ""
		}
		id, note = c.withUpstreamTLS(id, name, ssl)
	}
	c.noteOr(d, note)
	return id, true
}

// unixTarget splits an nginx unix:/path target, with an optional ":/uri"
// after the path as proxy_pass http://unix:/path:/uri writes it, into the
// unix:/path address and the URI part.
func unixTarget(target string) (socket, uri string, ok bool) {
	path, ok := strings.CutPrefix(target, "unix:")
	if !ok {
		return "", "", false
	}
	if i := strings.IndexByte(path, ':'); i >= 0 {
		path, uri = path[:i], path[i+1:]
	}
	return "unix:" + path, uri, true
}

// proxyBase is the upstream settings of module m at sc.
func (c *converter) proxyBase(up string, sc scope, m upstreamModule) model.ProxyAction {
	u := sc.up[m]
	p := model.ProxyAction{
		Upstream: up, Timeouts: u.timeouts, InterceptErrors: u.intercept,
		PassHeaders: slices.Clone(u.passHeaders), HideHeaders: slices.Clone(u.hideHeaders),
		LimitRate: u.limitRate, Bind: u.bind, BindTransparent: u.bindTransp,
		NextUpstreamTimeout: u.nextTimeout, SocketKeepalive: u.socketKeep, Socket: u.socket,
		PassTrailers: u.passTrailers,
	}
	if len(u.nextUpstream) > 0 || u.nextTries != 0 {
		on := []string{}
		next := u.nextUpstream
		if next == nil {
			next = []string{"error", "timeout"}
		}
		for _, x := range next {
			if x != "off" && x != "invalid_header" {
				on = append(on, x)
			}
		}
		p.Retry = &model.Retry{On: on, Tries: u.nextTries}
	}
	if b := u.buffering; b != (model.ProxyBuffering{}) {
		p.Buffering = &b
	}
	if u.storeOn && sc.alias != "" {
		c.note(u.storeDir, importer.Unsupported, "on with alias; give the path instead")
	} else if path := storePath(u, sc); path != "" {
		p.Store = &model.UpstreamStore{Path: path, Access: u.storeAccess}
	}
	return p
}

// storePath is the path template of *_store at sc. "on" maps the request
// URI to a file under the location's root, as nginx does.
func storePath(u upstreamSettings, sc scope) string {
	switch {
	case !u.storeOn:
		return u.storePath
	case sc.root == "":
		return "/usr/share/nginx/html$uri"
	default:
		return strings.TrimSuffix(sc.root, "/") + "$uri"
	}
}

// proxyPass converts proxy_pass. A URI part replaces the location prefix,
// which becomes a rewrite.
func (c *converter) proxyPass(d *Directive, sc scope, r *model.Route) *model.Action {
	target := firstArg(d.Args)
	if strings.Contains(target, "$") {
		return c.variablePass(d, sc)
	}
	up, ok := c.passUpstream(d, &sc.up[modProxy].ssl, "http://", "https://")
	if !ok {
		return nil
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	if _, uri, ok := unixTarget(rest); ok {
		// http://unix:/path:/uri: the URI part follows the socket's colon.
		rest = "localhost" + uri
	}
	// nginx's default proxy_redirect maps the proxy_pass URL as written,
	// with "/" for no URI part, to the location prefix or "/".
	redirects := sc.redirects
	if redirects == nil || (redirects.Default && !redirects.Off) {
		pattern, replacement := target, "/"
		if !strings.Contains(rest, "/") {
			pattern += "/"
		} else if m := r.Spec.Match.Path; m.Type != model.PathRegex && m.Type != model.PathRegexCI {
			replacement = m.Value
		}
		rules := []model.HeaderRewrite{{Pattern: pattern, Replacement: replacement}}
		if redirects != nil {
			rules = append(rules, redirects.Rules...)
		}
		redirects = &model.Redirects{Rules: rules}
	}
	if i := strings.Index(rest, "/"); i >= 0 {
		uri := rest[i:]
		m := r.Spec.Match.Path
		if m.Type == model.PathPrefix || m.Type == model.PathPrefixPriority || m.Type == model.PathExact {
			if u, err := url.PathUnescape(uri); err == nil {
				uri = u
			}
			r.Spec.Rewrite = append(r.Spec.Rewrite, model.Rewrite{Regex: "^" + regexpQuote(m.Value) + "(.*)$", Replacement: uri + "$1", Flag: model.RewriteBreak})
			note := "the URI part became a rewrite of the location prefix"
			if u := sc.up[modProxy]; u.storeOn || u.storePath != "" {
				note += "; the store path sees the rewritten $uri"
			}
			c.note(d, importer.ConvertedWithNote, note)
		} else {
			c.note(d, importer.Unsupported, "a URI part in a regex location is not allowed")
		}
	}
	p := c.proxyBase(up, sc, modProxy)
	p.Redirects = redirects
	if cs := sc.cookies; len(cs.Domains) > 0 || len(cs.Paths) > 0 || len(cs.Flags) > 0 {
		p.Cookies = &cs
	}
	if rq := sc.request; rq != (model.UpstreamRequest{}) {
		p.Request = &rq
	}
	return &model.Action{Type: model.ActionProxy, Proxy: &p}
}

// variablePass converts proxy_pass with variables: the target is expanded
// per request and resolved with the level's resolver through a dynamic
// upstream. The scheme must be written out; it picks the upstream's TLS.
func (c *converter) variablePass(d *Directive, sc scope) *model.Action {
	target := firstArg(d.Args)
	tls := false
	switch {
	case strings.HasPrefix(target, "https://"):
		tls = true
	case strings.HasPrefix(target, "http://"):
	default:
		// nginx checks the scheme per request and answers 500.
		c.note(d, importer.Unsupported, "the scheme of a target with variables must be http:// or https://")
		return nil
	}
	_, rest, _ := strings.Cut(target, "://")
	if host, _, _ := strings.Cut(rest, "/"); strings.HasPrefix(host, "unix:") {
		c.note(d, importer.Unsupported, "unix sockets are not supported")
		return nil
	}
	notes := []string{}
	if sc.redirects != nil && sc.redirects.Default && !sc.redirects.Off {
		// nginx refuses the configuration.
		notes = append(notes, "proxy_redirect default does not apply to a target with variables")
	}
	if sc.resolver == nil {
		notes = append(notes, "without a resolver only upstream names and IP addresses work, as in nginx")
	}
	id, note := c.dynamicUpstream(sc.resolver, tls, &sc.up[modProxy].ssl)
	if note != "" {
		notes = append(notes, note)
	}
	if len(notes) == 0 {
		c.note(d, importer.Converted, "")
	} else {
		c.note(d, importer.ConvertedWithNote, strings.Join(notes, "; "))
	}
	p := c.proxyBase(id, sc, modProxy)
	p.Target = rest
	if r := sc.redirects; r != nil && !r.Off && len(r.Rules) > 0 {
		p.Redirects = &model.Redirects{Rules: slices.Clone(r.Rules)}
	} else if r != nil && r.Off {
		p.Redirects = &model.Redirects{Off: true}
	}
	if cs := sc.cookies; len(cs.Domains) > 0 || len(cs.Paths) > 0 || len(cs.Flags) > 0 {
		p.Cookies = &cs
	}
	if rq := sc.request; rq != (model.UpstreamRequest{}) {
		p.Request = &rq
	}
	return &model.Action{Type: model.ActionProxy, Proxy: &p}
}

// passHasURI reports whether a proxy_pass target has a URI part. nginx does
// not look for one in a target with variables.
func passHasURI(target string) bool {
	if strings.Contains(target, "$") {
		return false
	}
	_, rest, _ := strings.Cut(target, "://")
	if sock, ok := strings.CutPrefix(rest, "unix:"); ok {
		return strings.Contains(sock, ":")
	}
	return strings.Contains(rest, "/")
}

func (c *converter) grpcPass(d *Directive, sc scope) *model.Action {
	up, ok := c.passUpstream(d, &sc.up[modGrpc].ssl, "grpc://", "grpcs://")
	if !ok {
		return nil
	}
	return &model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: c.proxyBase(up, sc, modGrpc)}}
}

func (c *converter) memcachedPass(d *Directive, key string, sc scope) *model.Action {
	up, ok := c.passUpstream(d, nil, "")
	if !ok {
		return nil
	}
	return &model.Action{Type: model.ActionMemcached, Memcached: &model.MemcachedAction{
		ProxyAction: c.proxyBase(up, sc, modMemcached), Key: key, GzipFlag: sc.up[modMemcached].gzipFlag,
	}}
}

// tunnelPass converts tunnel_pass: without an argument the target is
// $host:$request_port, the host the CONNECT names; one with variables goes
// through the resolver's dynamic upstream, as proxy_pass with variables.
func (c *converter) tunnelPass(d *Directive, sc scope) *model.Action {
	target := "$host:$request_port"
	if len(d.Args) > 0 {
		target = d.Args[0]
	}
	var p model.ProxyAction
	if strings.Contains(target, "$") {
		id, _ := c.dynamicUpstream(sc.resolver, false, nil)
		p = c.proxyBase(id, sc, modTunnel)
		p.Target = target
		if sc.resolver == nil {
			c.note(d, importer.ConvertedWithNote, "without a resolver only upstream names and IP addresses work, as in nginx")
		} else {
			c.note(d, importer.Converted, "")
		}
	} else {
		up, ok := c.passUpstream(d, nil, "")
		if !ok {
			return nil
		}
		p = c.proxyBase(up, sc, modTunnel)
	}
	if p.Retry != nil {
		// tunnel_next_upstream takes error, timeout and off only.
		p.Retry.On = slices.DeleteFunc(p.Retry.On, func(on string) bool { return on != "error" && on != "timeout" })
	}
	return &model.Action{Type: model.ActionTunnel, Tunnel: &p}
}

// dynamicUpstream is the dynamic upstream of resolver r, made once per
// distinct resolver, with TLS ssl when tls.
func (c *converter) dynamicUpstream(r *model.Resolver, tls bool, ssl *upstreamTLS) (string, string) {
	key := ""
	if r != nil {
		key = fmt.Sprintf("%q %s %s %s %s", r.Servers, r.Valid, r.Timeout, onOffText(r.IPv4), onOffText(r.IPv6))
	}
	id, ok := c.dynamics[key]
	if !ok {
		u := &model.Upstream{Meta: meta(model.UpstreamKind, c.name("upstreams", "dynamic"))}
		u.Spec.Dynamic = true
		if r != nil {
			cp := *r
			cp.Servers = slices.Clone(r.Servers)
			u.Spec.Resolver = &cp
		}
		id = u.ID
		c.dynamics[key] = id
		c.cfg.Upstreams = append(c.cfg.Upstreams, u)
	}
	if !tls {
		return id, ""
	}
	return c.withUpstreamTLS(id, "", ssl)
}

// onOffText is an optional switch as text.
func onOffText(b *bool) string {
	if b == nil {
		return "-"
	}
	return strconv.FormatBool(*b)
}

// actionModule is the upstream module whose cache applies to action a.
func actionModule(a model.Action) (upstreamModule, bool) {
	switch {
	case a.Type == model.ActionProxy:
		return modProxy, true
	case a.Type == model.ActionGateway && a.Gateway != nil:
		return gatewayModules[a.Gateway.Protocol], true
	}
	return 0, false
}

var gatewayModules = map[model.GatewayProtocol]upstreamModule{
	model.GatewayFastCGI: modFastCGI, model.GatewayUwsgi: modUwsgi, model.GatewaySCGI: modSCGI,
}

func (c *converter) gatewayPass(d *Directive, proto model.GatewayProtocol, sc scope) *model.Action {
	// uwsgis:// is uwsgi over TLS; the other gateways have no scheme.
	schemes := []string{""}
	var ssl *upstreamTLS
	if proto == model.GatewayUwsgi {
		schemes = []string{"uwsgi://", "suwsgi://"}
		ssl = &sc.up[modUwsgi].ssl
	}
	up, ok := c.passUpstream(d, ssl, schemes...)
	if !ok {
		return nil
	}
	g := &model.GatewayAction{Protocol: proto, ProxyAction: c.proxyBase(up, sc, gatewayModules[proto]), DocumentRoot: sc.root}
	if proto == model.GatewayFastCGI {
		g.Index, g.SplitPathInfo = sc.gatewayIndex, sc.splitPath
		g.CatchStderr = slices.Clone(sc.up[modFastCGI].catchStderr)
	}
	if proto == model.GatewayUwsgi {
		g.UwsgiString = sc.up[modUwsgi].uwsgiString
	}
	// The standard params are included by default; listed params that
	// repeat a standard value are dropped so overrides stand out.
	std := map[string]string{}
	for _, p := range defaultParams(proto) {
		std[p.Name] = p.Value
	}
	for _, p := range sc.fastcgi {
		if v, ok := std[p.Name]; ok && v == p.Value {
			continue
		}
		g.Params = append(g.Params, p)
	}
	return &model.Action{Type: model.ActionGateway, Gateway: g}
}

// authPolicy attaches what sc's auth_request changes over its parent's to
// policies, once the server's locations are converted.
func (c *converter) authPolicy(s *srv, policies *[]string, sc, parent scope) {
	if sc.authRequest == parent.authRequest && (sc.authRequest == "" || slices.Equal(sc.authSets, parent.authSets)) {
		return
	}
	s.pending = append(s.pending, func() {
		*policies = append(*policies, c.forwardAuth(s, sc))
	})
}

// forwardAuth returns the forwardAuth policy of sc's auth_request: the
// location serving its URI must proxy to an upstream. When it does not, the
// check cannot succeed, so that nothing nginx guards is served unguarded.
func (c *converter) forwardAuth(s *srv, sc scope) string {
	uri := sc.authRequest
	if uri == "" {
		return c.authPolicyFor("fa:off", "auth-off", model.ForwardAuthPolicy{Enabled: &off})
	}
	var check *model.Route
	for _, x := range c.cfg.Routes[s.firstRoute:] {
		switch p := x.Spec.Match.Path; p.Type {
		case model.PathExact:
			if p.Value == uri && (check == nil || check.Spec.Match.Path.Type != model.PathExact) {
				check = x
			}
		case model.PathPrefix, model.PathPrefixPriority:
			if strings.HasPrefix(uri, p.Value) && (check == nil ||
				check.Spec.Match.Path.Type != model.PathExact && len(p.Value) > len(check.Spec.Match.Path.Value)) {
				check = x
			}
		}
	}
	f := model.ForwardAuthPolicy{URI: uri, Sets: sc.authSets}
	key := "fa:none"
	if check != nil && check.Spec.Action.Proxy != nil {
		key = "fa:" + check.ID
		f.Upstream = check.Spec.Action.Proxy.Upstream
		// The subrequest goes upstream with the URI the check location's
		// proxy_pass gives it.
		for _, rw := range check.Spec.Rewrite {
			if rw.Regex == "" {
				continue
			}
			if re, err := regexp.Compile(rw.Regex); err == nil && re.MatchString(f.URI) {
				f.URI = re.ReplaceAllString(f.URI, strings.ReplaceAll(rw.Replacement, "$1", "${1}"))
			}
		}
	} else {
		// Nothing listens on port 1.
		id, ok := c.upstreams["fa:none"]
		if !ok {
			u := &model.Upstream{Meta: meta(model.UpstreamKind, c.name("upstreams", "auth-unavailable"))}
			u.Spec.Targets = []model.Target{{Address: "127.0.0.1:1"}}
			c.cfg.Upstreams = append(c.cfg.Upstreams, u)
			id = u.ID
			c.upstreams["fa:none"] = id
		}
		f.Upstream = id
		d := sc.authDirective
		for i := range c.report.Entries {
			if e := &c.report.Entries[i]; e.File == d.File && e.Line == d.Line && e.Directive == d.Name {
				e.Class = importer.Unsupported
				e.Note = "the location of " + uri + " does not proxy to an upstream; requests get 500 until the forwardAuth policy has one"
			}
		}
	}
	return c.authPolicyFor(fmt.Sprintf("%s:%s:%q", key, uri, sc.authSets), "auth-"+strings.Trim(uri, "/"), f)
}

func (c *converter) authPolicyFor(key, name string, f model.ForwardAuthPolicy) string {
	id, ok := c.policies[key]
	if !ok {
		p := &model.Policy{Meta: meta(model.PolicyKind, c.name("policies", name))}
		p.Spec = model.PolicySpec{Type: model.PolicyForwardAuth, ForwardAuth: &f}
		c.cfg.Policies = append(c.cfg.Policies, p)
		id = p.ID
		c.policies[key] = id
	}
	return id
}

// limitExceptRoute converts a limit_except that changes more than access:
// the methods it does not list take a route with the block's settings, and
// the location's rewrite directives, which nginx does not pass on to the
// block, run for the listed ones only.
func (c *converter) limitExceptRoute(s *srv, d *Directive, r *model.Route, sc scope, memcachedKey string) {
	var methods []string
	for _, m := range d.Args {
		m = strings.ToUpper(m)
		methods = append(methods, regexpQuote(m))
		if m == "GET" {
			methods = append(methods, "HEAD")
		}
	}
	listed := "^(" + strings.Join(methods, "|") + ")$"
	steps := []model.Rewrite{{If: &model.RewriteIf{
		Value: "$request_method", Op: model.IfNoRegex, Operand: listed,
		Route: c.ifBlock(s, d.Block, sc, r, "limit-except", memcachedKey),
	}}}
	if len(r.Spec.Rewrite) > 0 {
		steps = append(steps, model.Rewrite{If: &model.RewriteIf{
			Value: "$request_method", Op: model.IfRegex, Operand: listed,
			Then: r.Spec.Rewrite,
		}})
	}
	r.Spec.Rewrite = steps
	c.note(d, importer.Converted, "")
}

// limitExcept converts nginx limit_except: the access directives of its
// block become policies for the methods it does not list.
func (c *converter) limitExcept(d *Directive, r *model.Route, parent scope) {
	inner := parent.clone()
	// The block starts from the location's access settings, as nginx's
	// nested location does; only what it sets is attached.
	for _, e := range d.Block {
		switch e.Name {
		case "allow", "deny", "auth_basic", "auth_basic_user_file", "auth_jwt", "auth_jwt_key_file",
			"limit_req", "limit_conn":
			if !c.common(e, &inner) {
				c.note(e, importer.Unsupported, "")
			}
		default:
			c.note(e, importer.Unsupported, "only access directives are converted inside limit_except")
		}
	}
	methods := make([]string, 0, len(d.Args))
	for _, m := range d.Args {
		methods = append(methods, strings.ToUpper(m))
	}
	pols := c.scopePolicies(&inner, scope{})
	// Only access policies apply inside limitExcept.
	pols = slices.DeleteFunc(pols, func(id string) bool {
		for _, p := range c.cfg.Policies {
			if p.ID == id {
				switch p.Spec.Type {
				case model.PolicyIPAccess, model.PolicyBasicAuth, model.PolicyJWT, model.PolicyRateLimit, model.PolicyConnLimit:
					return false
				}
			}
		}
		return true
	})
	r.Spec.LimitExcept = &model.LimitExcept{Methods: methods, Policies: pols}
	c.note(d, importer.Converted, "")
}

// tlsVersionRange is the lowest and highest of nginx *ssl_protocols names.
func tlsVersionRange(a []string) (lo, hi string) {
	for _, p := range a {
		v := map[string]string{"TLSv1": "1.0", "TLSv1.1": "1.1", "TLSv1.2": "1.2", "TLSv1.3": "1.3"}[p]
		if v == "" {
			continue
		}
		if lo == "" || v < lo {
			lo = v
		}
		if v > hi {
			hi = v
		}
	}
	return lo, hi
}

// passwordFile reads an nginx ssl_password_file: one password per line, a
// trailing CR dropped and empty lines skipped.
func (c *converter) passwordFile(d *Directive) []string {
	body, ok := c.lookupFile(firstArg(d.Args))
	if !ok {
		c.note(d, importer.ConvertedWithNote, "the password file is not in the upload")
		return nil
	}
	var out []string
	for line := range strings.SplitSeq(body, "\n") {
		if line = strings.TrimSuffix(line, "\r"); line != "" {
			out = append(out, line)
		}
	}
	c.note(d, importer.Converted, "")
	return out
}

// upstreamSSL reads one *_ssl_* directive (rest has no module prefix) into
// t; family is the module prefix, for directives a level resets.
func (c *converter) upstreamSSL(d *Directive, s *scope, family, rest string, t *upstreamTLS) {
	a := d.Args
	file := func(dst *string) {
		if pem, ok := c.lookupFile(firstArg(a)); ok {
			*dst = pem
			c.note(d, importer.Converted, "")
		} else {
			c.note(d, importer.ConvertedWithNote, "the file is not in the upload")
		}
	}
	switch rest {
	case "ssl_server_name":
		t.tls.SNI = firstArg(a) == "on"
	case "ssl_name":
		if strings.Contains(firstArg(a), "$") {
			c.note(d, importer.Unsupported, "a name with variables is not supported; the default is the upstream's name")
			return
		}
		t.tls.ServerName = firstArg(a)
	case "ssl_verify":
		t.tls.Verify = firstArg(a) == "on"
	case "ssl_verify_depth":
		t.tls.Depth = atou(firstArg(a))
	case "ssl_trusted_certificate":
		file(&t.tls.CA)
		return
	case "ssl_crl":
		file(&t.tls.CRL)
		return
	case "ssl_protocols":
		t.tls.MinVersion, t.tls.MaxVersion = tlsVersionRange(a)
	case "ssl_ciphers":
		t.tls.Ciphers = firstArg(a)
	case "ssl_session_reuse":
		t.tls.NoSessionReuse = firstArg(a) == "off"
	case "ssl_certificate":
		t.cert = firstArg(a)
	case "ssl_certificate_key":
		t.key = firstArg(a)
	case "ssl_password_file":
		t.passwords = c.passwordFile(d)
		return
	case "ssl_conf_command":
		if len(a) != 2 {
			c.note(d, importer.Unsupported, "needs a name and a value")
			return
		}
		t.tls.ConfCommands = append(slices.Clip(fresh(s, family+"ssl_conf_command", t.tls.ConfCommands)), model.ConfCommand{Name: a[0], Value: a[1]})
	case "ssl_alpn":
		t.tls.ALPN = slices.Clone(a)
	case "ssl":
		t.on = firstArg(a) == "on"
	case "ssl_certificate_cache":
		c.note(d, importer.Replaced, "certificates are read once per snapshot")
		return
	}
	c.note(d, importer.Converted, "")
}

// withUpstreamTLS returns the upstream to pass to for id with the TLS
// settings t, host being the default name of an upstream made from a pass
// target. nginx keeps *_ssl_* per location, not per upstream, so passes to
// one upstream with different settings get a copy each, the first keeping
// the upstream itself.
func (c *converter) withUpstreamTLS(id, host string, t *upstreamTLS) (string, string) {
	var u *model.Upstream
	for _, x := range c.cfg.Upstreams {
		if x.ID == id {
			u = x
		}
	}
	if u == nil {
		return id, ""
	}
	tls := model.UpstreamTLS{}
	if t != nil {
		tls = t.tls
		tls.ALPN = slices.Clone(tls.ALPN)
		tls.ConfCommands = slices.Clone(tls.ConfCommands)
	}
	if tls.ServerName == "" && host != "" {
		tls.ServerName = strings.Split(host, ":")[0]
	}
	note := ""
	if t != nil && t.cert != "" {
		if cid, n := c.certificate(t.cert, t.key); cid != "" {
			tls.Certificate = cid
			if len(t.passwords) > 0 {
				c.certByID(cid).Spec.KeyPasswords = slices.Clone(t.passwords)
			}
		} else {
			note = n
		}
	}
	variants := c.upTLS[id]
	for _, v := range variants {
		if reflect.DeepEqual(v.tls, tls) {
			return v.id, note
		}
	}
	use := u
	if len(variants) > 0 {
		cp := *u
		cp.Meta = meta(model.UpstreamKind, c.name("upstreams", u.Name+"-tls"))
		cp.Spec.Targets = slices.Clone(u.Spec.Targets)
		cp.Spec.Host = upstreamHostOf(u)
		c.cfg.Upstreams = append(c.cfg.Upstreams, &cp)
		use = &cp
		if note == "" {
			note = "a copy of upstream " + u.Name + " with this location's TLS settings"
		}
	}
	use.Spec.TLS = &tls
	c.upTLS[id] = append(variants, tlsVariant{use.ID, tls})
	return use.ID, note
}

// upstreamHostOf is the Host requests to u carry.
func upstreamHostOf(u *model.Upstream) string {
	if u.Spec.Host != "" {
		return u.Spec.Host
	}
	return u.Name
}
