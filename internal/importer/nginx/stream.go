package nginx

import (
	"encoding/base64"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// stream converts a stream block: upstreams, maps and servers.
func (c *converter) stream(st *Directive) {
	c.note(st, importer.Converted, "")
	var log *model.AccessLogPolicy
	var rules []model.IPRule
	var servers []*Directive
	// map $ssl_preread_server_name $x { name upstream; ... } is how nginx
	// routes by SNI; such maps become stream routes.
	sniMaps := map[string]*Directive{}
	var geoip geoipBlock
	for _, d := range st.Block {
		if c.geoipDirective(&geoip, d, true) {
			continue
		}
		switch d.Name {
		case "upstream":
			c.upstream(d, blockResolver(st))
		case "log_format":
			c.logFormat(d)
		case "limit_conn_zone":
			c.limitConnZone(d)
		case "map":
			if len(d.Args) == 2 && d.Args[0] == "$ssl_preread_server_name" {
				sniMaps[d.Args[1]] = d
				continue
			}
			c.lookup(d)
		case "geo", "split_clients":
			c.lookup(d)
		}
	}
	c.geoipLookups(&geoip, true)
	for _, d := range st.Block {
		switch d.Name {
		case "upstream", "log_format", "limit_conn_zone", "map", "geo", "split_clients", "geoip_country",
			"geoip_org", "geoip_city":
		case "server":
			servers = append(servers, d)
		case "access_log":
			if firstArg(d.Args) != "off" {
				log = c.streamLog(d)
			}
			c.note(d, importer.Converted, "")
		case "allow", "deny":
			rules = append(rules, model.IPRule{Action: d.Name, From: firstArg(d.Args)})
			c.note(d, importer.Converted, "")
		case "error_log", "open_log_file_cache":
			c.note(d, importer.Replaced, "the proxy logs errors to stderr and keeps access log files open")
		case "proxy_timeout", "proxy_connect_timeout", "preread_timeout", "tcp_nodelay", "proxy_buffer_size",
			"proxy_bind", "proxy_upload_rate", "proxy_download_rate", "proxy_requests", "proxy_half_close":
			c.note(d, importer.ConvertedWithNote, "set it on each stream")
		case "resolver", "resolver_timeout":
			c.note(d, importer.Converted, "")
		default:
			c.note(d, importer.Unsupported, "")
		}
	}
	for _, d := range servers {
		c.streamServer(d, log, rules, sniMaps, blockResolver(st))
	}
	for _, m := range sniMaps {
		c.note(m, importer.Replaced, "routes of the streams that use it")
	}
}

func (c *converter) streamLog(d *Directive) *model.AccessLogPolicy {
	l := &model.AccessLogPolicy{Path: firstArg(d.Args)}
	// The stream format is required: access_log path format [params].
	if len(d.Args) > 1 {
		if f, ok := c.formats[d.Args[1]]; ok {
			l.Format, l.EscapeJSON, l.EscapeNone = f.format, f.json, f.none
		}
		logParams(l, d.Args[2:])
	}
	return l
}

func (c *converter) streamServer(d *Directive, log *model.AccessLogPolicy, rules []model.IPRule, sniMaps map[string]*Directive, res *model.Resolver) {
	var listens []listen
	sp := model.StreamSpec{}
	var tls model.ListenerTLS
	// ssl_stapling_file contents (DER).
	var ocsp string
	cert, key := "", ""
	var limits []limitConn
	var passwords []string
	// proxy_ssl*: TLS to the upstream, applied after every directive is
	// read, as nginx merges the whole server block first.
	ssl := upstreamTLS{}
	sslScope := scope{set: map[string]bool{}}
	var pass *Directive
	for _, e := range d.Block {
		if strings.HasPrefix(e.Name, "proxy_ssl") {
			c.upstreamSSL(e, &sslScope, "proxy_", strings.TrimPrefix(e.Name, "proxy_"), &ssl)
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
		case "proxy_pass":
			target := firstArg(a)
			if m, ok := sniMaps[target]; ok {
				c.sniRoutes(m, &sp)
				c.note(e, importer.Converted, "")
				continue
			}
			pass = e
		case "ssl_preread":
			sp.SSLPreread = firstArg(a) == "on"
			c.note(e, importer.Converted, "")
		case "proxy_protocol":
			v := firstArg(a)
			sp.ProxyProtocol = v == "on" || v == "v2"
			sp.ProxyProtocolV2 = v == "v2"
			c.note(e, importer.Converted, "")
		case "proxy_protocol_timeout":
			sp.ProxyProtocolTimeout = duration(firstArg(a))
			c.note(e, importer.Converted, "")
		case "set_real_ip_from":
			if firstArg(a) == "unix:" {
				c.note(e, importer.Replaced, unixRealIP)
				continue
			}
			sp.RealIPFrom = append(sp.RealIPFrom, firstArg(a))
			c.note(e, importer.Converted, "")
		case "proxy_timeout":
			sp.Timeout = duration(firstArg(a))
			c.note(e, importer.Converted, "")
		case "proxy_connect_timeout":
			sp.ConnectTimeout = duration(firstArg(a))
			c.note(e, importer.Converted, "")
		case "proxy_responses":
			n := atou(firstArg(a))
			sp.Responses = &n
			c.note(e, importer.Converted, "")
		case "proxy_next_upstream":
			sp.NoNextUpstream = firstArg(a) == "off"
			c.note(e, importer.Converted, "")
		case "proxy_next_upstream_tries":
			sp.Tries = atou(firstArg(a))
			c.note(e, importer.Converted, "")
		case "proxy_next_upstream_timeout":
			sp.NextUpstreamTimeout = zeroOff(duration(firstArg(a)))
			c.note(e, importer.Converted, "")
		case "proxy_socket_keepalive":
			sp.SocketKeepalive = firstArg(a) == "on"
			c.note(e, importer.Converted, "")
		case "proxy_socket_rcvbuf", "proxy_socket_sndbuf":
			sp.Socket = socketBuffer(sp.Socket, e.Name, firstArg(a))
			c.note(e, importer.Converted, "")
		case "proxy_bind":
			switch {
			case len(a) > 2 || len(a) == 2 && a[1] != "transparent":
				c.note(e, importer.Unsupported, "takes an address and optionally transparent")
			case firstArg(a) == "off":
				sp.Bind, sp.BindTransparent = "", false
				c.note(e, importer.Converted, "")
			default:
				sp.Bind, sp.BindTransparent = firstArg(a), len(a) == 2
				c.note(e, importer.Converted, "")
			}
		case "proxy_upload_rate", "proxy_download_rate":
			v := firstArg(a)
			if v == "0" {
				v = ""
			}
			if e.Name == "proxy_upload_rate" {
				sp.UploadRate = v
			} else {
				sp.DownloadRate = v
			}
			c.note(e, importer.Converted, "")
		case "proxy_requests":
			sp.Requests = atou(firstArg(a))
			c.note(e, importer.Converted, "")
		case "proxy_half_close":
			sp.HalfClose = firstArg(a) == "on"
			c.note(e, importer.Converted, "")
		case "set":
			if len(a) != 2 || !strings.HasPrefix(a[0], "$") {
				c.note(e, importer.Unsupported, "needs a $variable and a value")
				continue
			}
			sp.Sets = append(sp.Sets, model.RewriteSet{Variable: a[0][1:], Value: a[1]})
			c.note(e, importer.Converted, "")
		case "return":
			v := firstArg(a)
			sp.Return = &v
			c.note(e, importer.Converted, "")
		case "pass":
			sp.Pass = firstArg(a)
			c.note(e, importer.Converted, "")
		case "allow", "deny":
			rules = append(rules[:len(rules):len(rules)], model.IPRule{Action: e.Name, From: firstArg(a)})
			c.note(e, importer.Converted, "")
		case "limit_conn":
			if _, ok := c.connZones[firstArg(a)]; !ok {
				c.note(e, importer.Unsupported, "zone is not defined")
				continue
			}
			limits = append(limits, limitConn{firstArg(a), atou(a[len(a)-1])})
			c.note(e, importer.Converted, "")
		case "access_log":
			if firstArg(a) == "off" {
				log = nil
			} else {
				log = c.streamLog(e)
			}
			c.note(e, importer.Converted, "")
		case "ssl_certificate":
			cert = firstArg(a)
			c.note(e, importer.Converted, "")
		case "ssl_certificate_key":
			key = firstArg(a)
			c.note(e, importer.Converted, "")
		case "ssl_protocols", "ssl_ciphers", "ssl_prefer_server_ciphers", "ssl_ecdh_curve", "ssl_session_tickets",
			"ssl_session_cache", "ssl_dhparam", "ssl_verify_client", "ssl_client_certificate", "ssl_verify_depth", "ssl_conf_command",
			"ssl_session_timeout", "ssl_session_ticket_key", "ssl_crl", "ssl_stapling", "ssl_stapling_verify", "ssl_trusted_certificate",
			"ssl_stapling_responder", "ssl_ocsp", "ssl_ocsp_responder", "ssl_ocsp_cache", "ssl_certificate_compression",
			"ssl_ech_file":
			c.tlsDirective(e, &tls)
		case "ssl_alpn":
			sp.ALPN = slices.Clone(a)
			c.note(e, importer.Converted, "")
		case "ssl_reject_handshake":
			sp.RejectHandshake = firstArg(a) == "on"
			c.note(e, importer.Converted, "")
		case "ssl_stapling_file":
			if der, ok := c.lookupFile(firstArg(a)); ok {
				ocsp = der
				c.note(e, importer.Converted, "")
			} else {
				c.note(e, importer.ConvertedWithNote, "the response file is not in the upload")
			}
		case "error_log", "open_log_file_cache":
			c.note(e, importer.Replaced, "the proxy logs errors to stderr and keeps access log files open")
		case "ssl_password_file":
			passwords = c.passwordFile(e)
		case "ssl_certificate_cache":
			c.note(e, importer.Replaced, "certificates are read once per snapshot")
		case "resolver", "resolver_timeout":
			res = levelResolver(res, e)
			c.note(e, importer.Replaced, "only for proxy_pass with variables; upstream resolve targets use the stream block's resolver or their own")
		case "tcp_nodelay", "proxy_buffer_size", "preread_buffer_size", "preread_timeout",
			"proxy_downstream_buffer", "proxy_upstream_buffer", "variables_hash_max_size", "variables_hash_bucket_size",
			"server_names_hash_max_size", "server_names_hash_bucket_size", "map_hash_max_size", "map_hash_bucket_size":
			c.note(e, importer.Replaced, "fixed in the proxy")
		default:
			if !strings.HasPrefix(e.Name, "proxy_ssl") {
				c.note(e, importer.Unsupported, "")
			}
		}
	}
	if (sp.Return != nil || sp.Pass != "") && (pass != nil || len(sp.Routes) > 0) {
		// nginx refuses two content handlers in one server.
		for _, e := range d.Block {
			if e.Name == "proxy_pass" {
				c.note(e, importer.Unsupported, "a server with return or pass cannot also proxy_pass")
			}
		}
		pass, sp.Routes = nil, nil
	}
	switch {
	case pass != nil && strings.Contains(firstArg(pass.Args), "$"):
		target := firstArg(pass.Args)
		note := ""
		if res == nil {
			note = "without a resolver only upstream names and IP addresses work, as in nginx"
		}
		if strings.HasPrefix(target, "unix:") {
			c.note(pass, importer.Unsupported, "unix sockets are not supported")
			break
		}
		up, tlsNote := c.dynamicUpstream(res, ssl.on, &ssl)
		if tlsNote != "" {
			note = strings.TrimPrefix(note+"; "+tlsNote, "; ")
		}
		if note == "" {
			c.note(pass, importer.Converted, "")
		} else {
			c.note(pass, importer.ConvertedWithNote, note)
		}
		sp.Routes = append(sp.Routes, model.StreamRoute{Upstream: up, Target: target})
	case pass != nil:
		if up, ok := c.passUpstream(pass, &ssl, ""); ok {
			sp.Routes = append(sp.Routes, model.StreamRoute{Upstream: up})
		}
	}
	label := "stream"
	if len(listens) > 0 {
		label = listens[0].addr
	}
	c.finishTLS(d, &tls)
	for _, l := range listens {
		s := &model.Stream{Meta: meta(model.StreamKind, c.name("streams", label)), Spec: sp}
		s.Spec.Address = l.addr
		s.Spec.ReusePort, s.Spec.Backlog = l.reusePort, l.backlog
		s.Spec.ListenSocket = l.socket
		s.Spec.AcceptProxyProtocol = l.proxyProtocol && !l.udp
		s.Spec.SoKeepalive = l.soKeepalive
		s.Spec.DualStack = l.dualStack && strings.HasPrefix(l.addr, "[")
		if !l.udp {
			s.Spec.ListenOptions = l.opts
		}
		if !s.Spec.AcceptProxyProtocol {
			s.Spec.RealIPFrom = nil
		}
		if l.udp {
			s.Spec.Protocol = model.StreamUDP
			s.Spec.HalfClose = false
			if s.Spec.Pass != "" {
				c.note(d, importer.ConvertedWithNote, "pass is only for TCP; the UDP listen "+l.addr+" is dropped")
				continue
			}
		} else if s.Spec.Responses != nil || s.Spec.Requests != 0 {
			s.Spec.Requests = 0
			s.Spec.Responses = nil
		}
		if !l.ssl {
			s.Spec.ALPN, s.Spec.RejectHandshake = nil, false
		}
		if l.ssl {
			t := tls
			if sp.RejectHandshake && cert == "" {
				// No certificate is needed to refuse every handshake.
			} else if id, note := c.certificate(cert, key); id != "" {
				t.DefaultCertificate = id
				if len(passwords) > 0 {
					c.certByID(id).Spec.KeyPasswords = slices.Clone(passwords)
				}
				if ocsp != "" {
					c.certByID(id).Spec.OCSPResponse = base64.StdEncoding.EncodeToString([]byte(ocsp))
				}
			} else {
				c.note(d, importer.ConvertedWithNote, note)
			}
			s.Spec.TLS = &t
		}
		if len(rules) > 0 {
			s.Spec.Policies = append(s.Spec.Policies, c.policy("ip-access", model.PolicySpec{Type: model.PolicyIPAccess, IPAccess: &model.IPAccessPolicy{Rules: rules}}))
		}
		for _, lc := range limits {
			z := *c.connZones[lc.zone]
			z.Max = lc.max
			s.Spec.Policies = append(s.Spec.Policies, c.policy("conn-"+lc.zone, model.PolicySpec{Type: model.PolicyConnLimit, ConnLimit: &z}))
		}
		if log != nil {
			l := *log
			s.Spec.Policies = append(s.Spec.Policies, c.policy("log-"+strings.Trim(l.Path, "/"), model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: &l}))
		}
		c.cfg.Streams = append(c.cfg.Streams, s)
	}
	c.note(d, importer.Converted, "")
}

// sniRoutes turns map $ssl_preread_server_name $x { name upstream; }
// into stream routes; "default" is the catch-all, last.
func (c *converter) sniRoutes(m *Directive, sp *model.StreamSpec) {
	var def string
	hostnames := false
	for _, e := range m.Block {
		if e.Name == "hostnames" {
			hostnames = true
		}
	}
	for _, e := range m.Block {
		if len(e.Args) != 1 {
			continue
		}
		up, ok := c.upstreams[e.Args[0]]
		if !ok {
			c.note(e, importer.Unsupported, "map value "+e.Args[0]+" is not an upstream")
			continue
		}
		if e.Name == "default" {
			def = up
			continue
		}
		var h model.HostMatch
		switch {
		case strings.HasPrefix(e.Name, "~"):
			h = model.HostMatch{Type: model.HostRegex, Value: strings.TrimPrefix(strings.TrimPrefix(e.Name, "~*"), "~")}
		case hostnames:
			h = hostMatch(e.Name)
		default:
			h = model.HostMatch{Type: model.HostExact, Value: strings.ToLower(e.Name)}
		}
		sp.Routes = append(sp.Routes, model.StreamRoute{ServerNames: []model.HostMatch{h}, Upstream: up})
	}
	if def != "" {
		sp.Routes = append(sp.Routes, model.StreamRoute{Upstream: def})
	}
}
