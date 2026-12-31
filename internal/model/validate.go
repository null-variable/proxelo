package model

import (
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// FieldError points at the field that is invalid, for example
// "spec.match.path.value".
type FieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (e FieldError) Error() string { return e.Path + ": " + e.Message }

// FieldErrors is a non-empty list of field errors.
type FieldErrors []FieldError

func (es FieldErrors) Error() string {
	msgs := make([]string, len(es))
	for i, e := range es {
		msgs[i] = e.Error()
	}
	return strings.Join(msgs, "; ")
}

// Err returns nil for an empty list so callers can return it as an error.
func (es FieldErrors) Err() error {
	if len(es) == 0 {
		return nil
	}
	return es
}

func (es *FieldErrors) add(path, format string, args ...any) {
	*es = append(*es, FieldError{Path: path, Message: fmt.Sprintf(format, args...)})
}

// Prefixed returns es with prefix + "." prepended to every path.
func (es FieldErrors) Prefixed(prefix string) FieldErrors {
	out := make(FieldErrors, len(es))
	for i, e := range es {
		out[i] = FieldError{Path: prefix + "." + e.Path, Message: e.Message}
	}
	return out
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Validate checks the fields of r on their own. References between resources
// are checked when the configuration is compiled.
func Validate(r Resource) FieldErrors {
	var es FieldErrors
	m := r.Common()
	if !nameRE.MatchString(m.Name) {
		es.add("name", "must be 1-63 lowercase letters, digits or '-', starting and ending with a letter or digit")
	}
	for k := range m.Labels {
		if k == "" {
			es.add("labels", "keys must not be empty")
		}
	}
	if m.Group != "" && !strings.HasPrefix(m.Group, "grp_") {
		es.add("group", "must be a group ID")
	}
	for i, g := range m.SharedWith {
		switch {
		case !strings.HasPrefix(g, "grp_"):
			es.add(fmt.Sprintf("sharedWith[%d]", i), "must be a group ID")
		case g == m.Group:
			es.add(fmt.Sprintf("sharedWith[%d]", i), "is the owning group")
		case slices.Contains(m.SharedWith[:i], g):
			es.add(fmt.Sprintf("sharedWith[%d]", i), "is listed twice")
		}
	}
	if len(m.SharedWith) > 0 && m.Group == "" {
		es.add("sharedWith", "needs an owning group")
	}
	switch r := r.(type) {
	case *Listener:
		r.Spec.validate(&es)
	case *Site:
		r.Spec.validate(&es)
	case *Route:
		r.Spec.validate(&es)
	case *Upstream:
		r.Spec.validate(&es)
	case *Certificate:
		r.Spec.validate(&es)
	case *Policy:
		r.Spec.validate(&es)
	case *Lookup:
		r.Spec.validate(&es, r.VariableName())
	case *Stream:
		r.Spec.validate(&es)
	case *Mail:
		r.Spec.validate(&es)
	}
	return es
}

// TLSVersions maps ListenerTLS.MinVersion values.
var TLSVersions = []string{"1.0", "1.1", "1.2", "1.3"}

func (s *ListenerSpec) validate(es *FieldErrors) {
	checkNodes(es, s.Nodes)
	if err := checkHostPort(s.Address); err != "" {
		es.add("spec.address", "%s", err)
	}
	s.Socket.validate(es, "spec.socket")
	if s.DestinationStream != "" && !s.ProxyProtocol {
		es.add("spec.destinationStream", "requires proxyProtocol")
	}
	if s.Waypoint != "" && !s.ProxyProtocol {
		es.add("spec.waypoint", "requires proxyProtocol")
	}
	if s.Waypoint == "" && (s.WorkloadSite != "" || s.WorkloadStream != "") {
		es.add("spec.waypoint", "is required with workloadSite and workloadStream")
	}
	if s.Passthrough != "" && s.TLS == nil {
		es.add("spec.passthrough", "requires tls")
	}
	if t := s.TLS; t != nil {
		checkTLSVersions(es, "spec.tls", t.MinVersion, t.MaxVersion)
		if t.DHParams != "" {
			checkPEM(es, "spec.tls.dhParams", t.DHParams, "DH PARAMETERS")
		}
		if a := t.ClientAuth; a != nil {
			switch a.Mode {
			case ClientAuthRequire, ClientAuthOptional:
				if a.CA == "" && a.Trusted == "" {
					es.add("spec.tls.clientAuth.ca", "or trusted is required unless mode is optional_no_ca")
				}
			case ClientAuthOptionalNoCA:
			default:
				es.add("spec.tls.clientAuth.mode", "must be require, optional or optional_no_ca")
			}
			if a.Reject && a.Mode == ClientAuthOptionalNoCA {
				es.add("spec.tls.clientAuth.reject", "conflicts with optional_no_ca")
			}
			if a.CA != "" {
				checkPEM(es, "spec.tls.clientAuth.ca", a.CA, "CERTIFICATE")
			}
			if a.Trusted != "" {
				checkPEM(es, "spec.tls.clientAuth.trusted", a.Trusted, "CERTIFICATE")
			}
			if a.CRL != "" {
				checkPEM(es, "spec.tls.clientAuth.crl", a.CRL, "X509 CRL")
			}
			if o := a.OCSP; o != nil {
				if a.Mode == ClientAuthOptionalNoCA {
					es.add("spec.tls.clientAuth.ocsp", "conflicts with optional_no_ca")
				}
				checkResponder(es, "spec.tls.clientAuth.ocsp.responder", o.Responder)
				if o.Cache != "" && o.CacheSize == 0 {
					es.add("spec.tls.clientAuth.ocsp.cacheSize", "required with cache")
				}
				if o.Cache == "" && o.CacheSize != 0 {
					es.add("spec.tls.clientAuth.ocsp.cache", "required with cacheSize")
				}
			}
		}
		if t.SessionCacheName != "" && t.SessionCacheSize == 0 {
			es.add("spec.tls.sessionCacheSize", "required with sessionCacheName")
		}
		for i, n := range t.SeparateNames {
			if n != "" && !IsHostname(strings.TrimPrefix(n, "*.")) {
				es.add(fmt.Sprintf("spec.tls.separateNames[%d]", i), `must be a lowercase hostname, "*.name" or ""`)
			}
		}
		for i, k := range t.ECHKeys {
			if !strings.Contains(k, "-----BEGIN ECHCONFIG-----") || !strings.Contains(k, "-----BEGIN PRIVATE KEY-----") {
				es.add(fmt.Sprintf("spec.tls.echKeys[%d]", i), "must be PEM with a PRIVATE KEY and an ECHCONFIG")
			}
		}
		if st := t.Stapling; st != nil {
			if t.CertificateCompression {
				es.add("spec.tls.stapling", "conflicts with certificateCompression")
			}
			checkResponder(es, "spec.tls.stapling.responder", st.Responder)
			if st.Trusted != "" {
				checkPEM(es, "spec.tls.stapling.trusted", st.Trusted, "CERTIFICATE")
			}
		}
		checkDuration(es, "spec.tls.sessionTimeout", t.SessionTimeout)
		if d, err := time.ParseDuration(t.SessionTimeout); err == nil && d%time.Second != 0 {
			es.add("spec.tls.sessionTimeout", "must be whole seconds")
		}
		for i, k := range t.SessionTicketKeys {
			if b, err := base64.StdEncoding.DecodeString(k); err != nil || (len(b) != 48 && len(b) != 80) {
				es.add(fmt.Sprintf("spec.tls.sessionTicketKeys[%d]", i), "must be base64 of 48 or 80 bytes")
			}
		}
		checkConfCommands(es, "spec.tls.confCommands", t.ConfCommands)
	}
	if s.HTTP2 && s.TLS == nil {
		es.add("spec.http2", "requires tls")
	}
	if s.HTTP3 && s.TLS == nil {
		es.add("spec.http3", "requires tls")
	}
	if s.HTTP2MaxStreams != 0 && !s.HTTP2 {
		es.add("spec.http2MaxStreams", "requires http2")
	}
	if q := s.QUIC; q != nil {
		if !s.HTTP3 {
			es.add("spec.quic", "requires http3")
		}
		// nginx: a nonzero size.
		if n, err := ParseSize(q.StreamBufferSize); q.StreamBufferSize != "" && (err != nil || n == 0) {
			es.add("spec.quic.streamBufferSize", "must be a nonzero size such as \"64k\"")
		}
		if _, err := base64.StdEncoding.DecodeString(q.HostKey); err != nil {
			es.add("spec.quic.hostKey", "must be base64 of a key file's bytes")
		}
	}
	s.RequestHead.validate(es, "spec.requestHead")
	if _, err := ParseSoKeepalive(s.SoKeepalive); err != "" {
		es.add("spec.soKeepalive", "%s", err)
	}
	if s.DualStack && !isIPv6Host(s.Address) {
		es.add("spec.dualStack", "only for an IPv6 address")
	}
}

func (s *StreamSpec) validate(es *FieldErrors) {
	checkNodes(es, s.Nodes)
	s.Socket.validate(es, "spec.socket")
	s.ListenSocket.validate(es, "spec.listenSocket")
	if s.Address == "" {
		if s.Protocol == StreamUDP {
			es.add("spec.address", "is required with udp")
		}
	} else if err := checkHostPort(s.Address); err != "" {
		es.add("spec.address", "%s", err)
	}
	switch s.Protocol {
	case "", StreamTCP:
	case StreamUDP:
		if s.TLS != nil || s.SSLPreread || s.ProxyProtocol || s.AcceptProxyProtocol {
			es.add("spec.protocol", "tls, sslPreread, proxyProtocol and acceptProxyProtocol need tcp")
		}
	default:
		es.add("spec.protocol", "must be tcp or udp")
	}
	if s.ProxyProtocolV2 && !s.ProxyProtocol {
		es.add("spec.proxyProtocolV2", "needs proxyProtocol")
	}
	if s.Protocol != StreamUDP && s.Responses != nil {
		es.add("spec.responses", "only for udp")
	}
	checkDuration(es, "spec.proxyProtocolTimeout", s.ProxyProtocolTimeout)
	if len(s.RealIPFrom) > 0 && !s.AcceptProxyProtocol {
		es.add("spec.realIpFrom", "needs acceptProxyProtocol")
	}
	for i, f := range s.RealIPFrom {
		if !validCIDR(f) {
			es.add(fmt.Sprintf("spec.realIpFrom[%d]", i), "must be a CIDR or an address")
		}
	}
	if _, err := ParseSoKeepalive(s.SoKeepalive); err != "" {
		es.add("spec.soKeepalive", "%s", err)
	}
	if s.DualStack && !isIPv6Host(s.Address) {
		es.add("spec.dualStack", "only for an IPv6 address")
	}
	if s.Protocol == StreamUDP && s.ListenOptions != (ListenOptions{}) {
		es.add("spec.protocol", "fastOpen, deferred and multipath need tcp")
	}
	if s.TLS == nil && (len(s.ALPN) > 0 || s.RejectHandshake) {
		es.add("spec.tls", "required with alpn or rejectHandshake")
	}
	for i, p := range s.ALPN {
		if p == "" || len(p) > 255 {
			es.add(fmt.Sprintf("spec.alpn[%d]", i), "must have 1 to 255 bytes")
		}
	}
	if t := s.TLS; t != nil {
		if t.EarlyData {
			es.add("spec.tls.earlyData", "only for listeners")
		}
		if len(t.SeparateNames) > 0 {
			es.add("spec.tls.separateNames", "only for listeners")
		}
		if t.DefaultCertificate == "" && !s.RejectHandshake {
			es.add("spec.tls.defaultCertificate", "required unless rejectHandshake is set")
		}
		if s.SSLPreread {
			es.add("spec.sslPreread", "conflicts with tls")
		}
		(&ListenerSpec{Address: s.Address, TLS: t}).validate(es)
	}
	content := s.Return != nil || s.Pass != ""
	switch {
	case s.Return != nil && s.Pass != "":
		es.add("spec.pass", "conflicts with return")
	case content && len(s.Routes) > 0:
		es.add("spec.routes", "must be empty with return or pass")
	case !content && len(s.Routes) == 0:
		es.add("spec.routes", "at least one route is required without return or pass")
	}
	if s.Pass != "" && s.Protocol == StreamUDP {
		es.add("spec.pass", "only for tcp")
	}
	// return sends raw bytes: line breaks are allowed.
	checkOneLine(es, "spec.pass", s.Pass)
	checkOneLine(es, "spec.bind", s.Bind)
	if s.BindTransparent && s.Bind == "" {
		es.add("spec.bindTransparent", "needs bind")
	}
	for _, r := range []struct{ path, v string }{{"spec.uploadRate", s.UploadRate}, {"spec.downloadRate", s.DownloadRate}} {
		if r.v == "" {
			continue
		}
		if strings.Contains(r.v, "$") {
			checkOneLine(es, r.path, r.v)
		} else if _, err := ParseSize(r.v); err != nil || strings.ContainsAny(r.v, "gG") {
			// nginx sizes stop at m.
			es.add(r.path, "must be a size such as \"10k\" or \"1m\"")
		}
	}
	if s.Requests != 0 && s.Protocol != StreamUDP {
		es.add("spec.requests", "only for udp")
	}
	if s.HalfClose && s.Protocol == StreamUDP {
		es.add("spec.halfClose", "only for tcp")
	}
	for i, set := range s.Sets {
		p := fmt.Sprintf("spec.sets[%d]", i)
		if !variableRE.MatchString(set.Variable) {
			es.add(p+".variable", "must be 1-63 lowercase letters, digits or '_'")
		}
		checkOneLine(es, p+".value", set.Value)
	}
	for i, r := range s.Routes {
		if r.Upstream == "" {
			es.add(fmt.Sprintf("spec.routes[%d].upstream", i), "required")
		}
		checkOneLine(es, fmt.Sprintf("spec.routes[%d].target", i), r.Target)
		for j, h := range r.ServerNames {
			h.validate(es, fmt.Sprintf("spec.routes[%d].serverNames[%d]", i, j))
		}
		for j, d := range r.Destinations {
			if !isDestination(d) {
				es.add(fmt.Sprintf("spec.routes[%d].destinations[%d]", i, j), "must be ip:port or ip/bits:port")
			}
		}
		if len(r.Policies) > 0 && s.Protocol == StreamUDP {
			es.add(fmt.Sprintf("spec.routes[%d].policies", i), "only for tcp")
		}
		r.IstioMetrics.validate(es, fmt.Sprintf("spec.routes[%d].istioMetrics", i))
		if r.DirectResponse != nil && s.Protocol == StreamUDP {
			es.add(fmt.Sprintf("spec.routes[%d].directResponse", i), "only for tcp")
		}
		for j := range r.Authorizations {
			r.Authorizations[j].validate(es, fmt.Sprintf("spec.routes[%d].authorizations[%d]", i, j))
		}
		if len(r.ServerNames) > 0 && len(r.Destinations) == 0 && s.TLS == nil && !s.SSLPreread {
			es.add(fmt.Sprintf("spec.routes[%d].serverNames", i), "need tls or sslPreread")
		}
		if t := r.TLS; t != nil {
			p := fmt.Sprintf("spec.routes[%d].tls", i)
			if !s.SSLPreread {
				es.add(p, "needs sslPreread")
			}
			if t.EarlyData {
				es.add(p+".earlyData", "only for listeners")
			}
			if len(t.SeparateNames) > 0 {
				es.add(p+".separateNames", "only for listeners")
			}
			if t.DefaultCertificate == "" {
				es.add(p+".defaultCertificate", "required")
			}
			var sub FieldErrors
			(&ListenerSpec{Address: "0.0.0.0:443", TLS: t}).validate(&sub)
			for _, e := range sub {
				es.add(p+strings.TrimPrefix(e.Path, "spec.tls"), "%s", e.Message)
			}
		}
	}
	checkDuration(es, "spec.connectTimeout", s.ConnectTimeout)
	checkDuration(es, "spec.nextUpstreamTimeout", s.NextUpstreamTimeout)
	checkDuration(es, "spec.timeout", s.Timeout)
}

func (s *MailSpec) validate(es *FieldErrors) {
	checkNodes(es, s.Nodes)
	if err := checkHostPort(s.Address); err != "" {
		es.add("spec.address", "%s", err)
	}
	if !slices.Contains(MailProtocols, s.Protocol) {
		es.add("spec.protocol", "must be pop3, imap or smtp")
	}
	smtp := s.Protocol == MailSMTP
	switch s.StartTLS {
	case "", MailStartTLSOn, MailStartTLSOnly:
	default:
		es.add("spec.startTls", "must be on or only")
	}
	if (s.SSL || s.StartTLS != "") && s.TLS == nil {
		es.add("spec.tls", "required with ssl or startTls")
	}
	if s.SSL && s.StartTLS != "" {
		es.add("spec.startTls", "conflicts with ssl")
	}
	if t := s.TLS; t != nil {
		if t.EarlyData {
			es.add("spec.tls.earlyData", "only for listeners")
		}
		if len(t.SeparateNames) > 0 {
			es.add("spec.tls.separateNames", "only for listeners")
		}
		if t.DefaultCertificate == "" {
			es.add("spec.tls.defaultCertificate", "required")
		}
		(&ListenerSpec{Address: s.Address, TLS: t}).validate(es)
	}
	checkOneLine(es, "spec.serverName", s.ServerName)
	if s.AuthHTTP == "" {
		es.add("spec.authHttp", "required")
	} else if !mailAuthURL.MatchString(s.AuthHTTP) {
		es.add("spec.authHttp", "must be http://host[:port][/path] or host[:port][/path]")
	}
	for i, h := range s.AuthHTTPHeaders {
		p := fmt.Sprintf("spec.authHttpHeaders[%d]", i)
		if !headerNameRE.MatchString(h.Name) {
			es.add(p+".name", "must be a header name")
		}
		checkHeaderValue(es, p+".value", h.Value)
		if h.Always {
			es.add(p+".always", "only for response headers")
		}
	}
	for i, c := range s.Capabilities {
		checkOneLine(es, fmt.Sprintf("spec.capabilities[%d]", i), c)
		if c == "" {
			es.add(fmt.Sprintf("spec.capabilities[%d]", i), "must not be empty")
		}
	}
	for i, m := range s.AuthMethods {
		p := fmt.Sprintf("spec.authMethods[%d]", i)
		switch {
		case !slices.Contains(MailAuthMethods, m):
			es.add(p, "must be one of %s", strings.Join(MailAuthMethods, ", "))
		case m == "apop" && s.Protocol != MailPOP3:
			es.add(p, "apop is only for pop3")
		case m == "none" && !smtp:
			es.add(p, "none is only for smtp")
		}
	}
	if s.ClientBuffer != "" && s.Protocol == MailPOP3 {
		es.add("spec.clientBuffer", "not for pop3")
	}
	checkSizeField(es, "spec.clientBuffer", s.ClientBuffer)
	checkSizeField(es, "spec.proxyBuffer", s.ProxyBuffer)
	if s.GreetingDelay != "" && !smtp {
		es.add("spec.greetingDelay", "only for smtp")
	}
	if !smtp && (s.NoXClient || s.SMTPAuth || s.Resolver != nil) {
		es.add("spec.protocol", "noXclient, smtpAuth and resolver are only for smtp")
	}
	for _, d := range []struct{ path, v string }{
		{"spec.authHttpTimeout", s.AuthHTTPTimeout}, {"spec.greetingDelay", s.GreetingDelay},
		{"spec.timeout", s.Timeout}, {"spec.proxyTimeout", s.ProxyTimeout},
	} {
		checkDuration(es, d.path, d.v)
	}
	if len(s.RealIPFrom) > 0 && !s.AcceptProxyProtocol {
		es.add("spec.realIpFrom", "needs acceptProxyProtocol")
	}
	for i, f := range s.RealIPFrom {
		if !validCIDR(f) {
			es.add(fmt.Sprintf("spec.realIpFrom[%d]", i), "must be a CIDR or an address")
		}
	}
	if _, err := ParseSoKeepalive(s.SoKeepalive); err != "" {
		es.add("spec.soKeepalive", "%s", err)
	}
	if s.DualStack && !isIPv6Host(s.Address) {
		es.add("spec.dualStack", "only for an IPv6 address")
	}
	s.Resolver.validate(es, "spec.resolver")
}

// mailAuthURL is the form nginx auth_http takes; https is not supported.
var mailAuthURL = regexp.MustCompile(`^(http://)?([^/\s:@]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(/\S*)?$`)

// checkConfCommands checks the form of OpenSSL configuration commands;
// OpenSSL judges the names and values when the proxy builds the context.
func checkConfCommands(es *FieldErrors, path string, list []ConfCommand) {
	for i, c := range list {
		p := fmt.Sprintf("%s[%d]", path, i)
		if c.Name == "" {
			es.add(p+".name", "is required")
		}
		if strings.ContainsRune(c.Name, 0) || strings.ContainsRune(c.Value, 0) {
			es.add(p, "must not contain NUL")
		}
	}
}

// checkResponder checks an OCSP responder URL: http:// with a host, as
// nginx requires.
func checkResponder(es *FieldErrors, path, url string) {
	if url == "" {
		return
	}
	rest, ok := strings.CutPrefix(strings.ToLower(url), "http://")
	host, _, _ := strings.Cut(rest, "/")
	switch {
	case !ok:
		es.add(path, "must start with http://")
	case host == "" || strings.ContainsAny(host, " ?#@"):
		es.add(path, "must have a host")
	}
}

func checkTLSVersions(es *FieldErrors, path, lo, hi string) {
	for _, v := range [][2]string{{"minVersion", lo}, {"maxVersion", hi}} {
		if v[1] != "" && !slices.Contains(TLSVersions, v[1]) {
			es.add(path+"."+v[0], "must be one of %s", strings.Join(TLSVersions, ", "))
		}
	}
	if lo != "" && hi != "" && slices.Index(TLSVersions, lo) > slices.Index(TLSVersions, hi) {
		es.add(path+".maxVersion", "must not be below minVersion")
	}
}

// checkPEM requires at least one PEM block, all of type kind.
func checkPEM(es *FieldErrors, path, v, kind string) {
	rest := []byte(v)
	n := 0
	for {
		b, r := pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != kind {
			es.add(path, "has a %s block; want %s", b.Type, kind)
			return
		}
		n++
		rest = r
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		es.add(path, "must be PEM %s blocks", kind)
	}
}

// WAF modes.
const (
	WAFDetect = "detect"
	WAFBlock  = "block"
)

// Phases of a wasm policy.
const (
	WasmAuthn = "authn"
	WasmAuthz = "authz"
)

// IsModuleHash reports whether s is a SHA-256 in lowercase hex.
func IsModuleHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func checkSizeField(es *FieldErrors, path, v string) {
	if v == "" {
		return
	}
	if n, err := ParseSize(v); err != nil || n == 0 {
		es.add(path, "must be a size such as \"1m\"")
	}
}

// checkProbeTime checks a TCP keepalive time: Linux takes 1 to 32767 seconds.
func checkProbeTime(es *FieldErrors, path, v string) {
	if v == "" {
		return
	}
	if d, err := time.ParseDuration(v); err != nil || d%time.Second != 0 || d < time.Second || d > 32767*time.Second {
		es.add(path, "must be 1 to 32767 whole seconds, such as \"60s\"")
	}
}

func checkDuration(es *FieldErrors, path, v string) {
	if v == "" {
		return
	}
	d, err := time.ParseDuration(v)
	switch {
	case err != nil:
		es.add(path, "must be a duration such as \"5s\"")
	case d <= 0 || d%time.Millisecond != 0:
		es.add(path, "must be a positive whole number of milliseconds")
	case d > time.Duration(math.MaxUint32)*time.Millisecond:
		es.add(path, "is too long")
	}
}

func (s *CertificateSpec) validate(es *FieldErrors) {
	switch s.Source {
	case "", CertUpload:
		if s.ChainPEM == "" {
			es.add("spec.chainPem", "is required")
		}
		if s.KeyPEM == "" {
			es.add("spec.keyPem", "is required")
		}
		if len(s.Domains) > 0 {
			es.add("spec.domains", "only for source %q", CertACME)
		}
		if s.DNS != nil {
			es.add("spec.dns", "only for source %q", CertACME)
		}
		if s.ChainPEM != "" && s.KeyPEM != "" {
			if _, err := ParseCertificate(s.ChainPEM, s.KeyPEM, s.KeyPasswords); err != nil {
				es.add("spec.chainPem", "%v", err)
			}
		}
		if s.OCSPResponse != "" {
			if _, err := base64.StdEncoding.DecodeString(s.OCSPResponse); err != nil {
				es.add("spec.ocspResponse", "must be base64 DER")
			}
		}
	case CertACME:
		if len(s.Domains) == 0 {
			es.add("spec.domains", "at least one domain is required")
		}
		for i, d := range s.Domains {
			name, wild := strings.CutPrefix(d, "*.")
			switch {
			case !IsHostname(name) || strings.HasPrefix(name, "."):
				es.add(fmt.Sprintf("spec.domains[%d]", i), "must be a lowercase hostname or *.hostname")
			case wild && s.DNS == nil:
				es.add(fmt.Sprintf("spec.domains[%d]", i), "a wildcard needs dns: only DNS-01 issues wildcards")
			}
		}
		if d := s.DNS; d != nil {
			d.Validate(es)
		}
	default:
		es.add("spec.source", "must be %q or %q", CertUpload, CertACME)
	}
}

func (s *PolicySpec) validate(es *FieldErrors) {
	set := map[PolicyType]bool{
		PolicyHeaders:     s.Headers != nil,
		PolicyAccessLog:   s.AccessLog != nil,
		PolicyRateLimit:   s.RateLimit != nil,
		PolicyConnLimit:   s.ConnLimit != nil,
		PolicyBandwidth:   s.Bandwidth != nil,
		PolicyIPAccess:    s.IPAccess != nil,
		PolicyBasicAuth:   s.BasicAuth != nil,
		PolicyForwardAuth: s.ForwardAuth != nil,
		PolicyJWT:         s.JWT != nil,
		PolicyOIDC:        s.OIDC != nil,
		PolicyRealIP:      s.RealIP != nil,
		PolicyCompression: s.Compression != nil,
		PolicyCache:       s.Cache != nil,
		PolicyWasm:        s.Wasm != nil,
		PolicyWAF:         s.WAF != nil,
		PolicyFilters:     s.Filters != nil,
		PolicyTracing:     s.Tracing != nil,

		PolicyGlobalRateLimit:   s.GlobalRateLimit != nil,
		PolicyCORS:              s.CORS != nil,
		PolicyAuthorization:     s.Authorization != nil,
		PolicyAdmission:         s.Admission != nil,
		PolicyExternalProcessor: s.ExternalProcessor != nil,
		PolicyDecompression:     s.Decompression != nil,
	}
	for _, t := range slices.Sorted(maps.Keys(set)) {
		if set[t] && t != s.Type {
			es.add("spec."+string(t), "must be empty when type is %q", s.Type)
		}
	}
	if _, known := set[s.Type]; !known {
		es.add("spec.type", "must be one of %s", quotedList(slices.Sorted(maps.Keys(set))))
		return
	}
	if !set[s.Type] {
		es.add("spec."+string(s.Type), "is required when type is %q", s.Type)
		return
	}
	switch s.Type {
	case PolicyHeaders:
		s.Headers.Response.validate(es, "spec.headers.response")
		s.Headers.Request.validate(es, "spec.headers.request")
		s.Headers.Trailers.validate(es, "spec.headers.trailers")
		if s.Headers.Request.Always {
			es.add("spec.headers.request.always", "applies to responses only")
		}
		for i, h := range s.Headers.Request.Add {
			if h.Always {
				es.add(fmt.Sprintf("spec.headers.request.add[%d].always", i), "applies to responses only")
			}
		}
		if len(s.Headers.Trailers.Remove) > 0 {
			es.add("spec.headers.trailers.remove", "trailers can only be set or added")
		}
	case PolicyAccessLog:
		l := s.AccessLog
		if l.Path != "stdout" && l.Path != "stderr" && !strings.HasPrefix(l.Path, "/") {
			es.add("spec.accessLog.path", "must be stdout, stderr or an absolute path")
		}
		if strings.Contains(l.Format, "\n") {
			es.add("spec.accessLog.format", "must be one line")
		}
		if l.EscapeNone && (l.EscapeJSON || l.Format == "json") {
			es.add("spec.accessLog.escapeNone", "must be false with JSON escaping")
		}
		if l.Buffer != "" {
			if n, err := ParseSize(l.Buffer); err != nil || n == 0 || n > math.MaxUint32 {
				es.add("spec.accessLog.buffer", "must be a size such as \"32k\"")
			}
		}
		if l.Flush != "" {
			checkDuration(es, "spec.accessLog.flush", l.Flush)
			if l.Buffer == "" {
				es.add("spec.accessLog.flush", "needs buffer")
			}
		}
		if l.Expr != "" {
			if err := CheckLogExpr(l.Expr); err != nil {
				es.add("spec.accessLog.expr", "%v", err)
			}
		}
		if l.Interval != "" {
			checkDuration(es, "spec.accessLog.interval", l.Interval)
		}
		if l.Gzip > 9 {
			es.add("spec.accessLog.gzip", "must be 1 to 9")
		}
	case PolicyRateLimit:
		r := s.RateLimit
		if _, err := ParseRate(r.Rate); err != nil {
			es.add("spec.rateLimit.rate", "%s", err)
		}
		if r.NoDelay && r.Delay != 0 {
			es.add("spec.rateLimit.delay", "must be empty with noDelay")
		}
		if r.Delay > r.Burst {
			es.add("spec.rateLimit.delay", "must not exceed burst")
		}
		checkLimitStatus(es, "spec.rateLimit.status", r.Status)
		checkOneLine(es, "spec.rateLimit.key", r.Key)
	case PolicyConnLimit:
		c := s.ConnLimit
		if c.Max == 0 {
			es.add("spec.connLimit.max", "must be positive")
		}
		checkLimitStatus(es, "spec.connLimit.status", c.Status)
		checkOneLine(es, "spec.connLimit.key", c.Key)
		checkDuration(es, "spec.connLimit.delay", c.Delay)
	case PolicyAdmission:
		a := s.Admission
		checkDuration(es, "spec.admission.window", a.Window)
		if a.Threshold != "" {
			if n, ok := ParsePercent(a.Threshold); !ok || n == 0 || n > 10_000 {
				es.add("spec.admission.threshold", "must be a percentage above 0%% such as \"95%%\"")
			}
		}
		if a.MaxRejection != "" {
			if n, ok := ParsePercent(a.MaxRejection); !ok || n > 10_000 {
				es.add("spec.admission.maxRejection", "must be a percentage such as \"80%%\"")
			}
		}
		// NaN is neither.
		if a.Aggression != 0 && !(a.Aggression >= 1 && a.Aggression <= math.MaxFloat64) {
			es.add("spec.admission.aggression", "must be at least 1")
		}
		for i, r := range a.HTTPSuccess {
			if r.First < 100 || r.Last > 599 || r.First > r.Last {
				es.add(fmt.Sprintf("spec.admission.httpSuccess[%d]", i), "must be a range within 100-599")
			}
		}
		for i, c := range a.GRPCSuccess {
			if c > 16 {
				es.add(fmt.Sprintf("spec.admission.grpcSuccess[%d]", i), "must be at most 16")
			}
		}
	case PolicyBandwidth:
		b := s.Bandwidth
		if n, err := ParseSize(b.Rate); err != nil || n == 0 {
			es.add("spec.bandwidth.rate", "must be a positive size such as \"100k\"")
		}
		if b.After != "" {
			if _, err := ParseSize(b.After); err != nil {
				es.add("spec.bandwidth.after", "must be a size such as \"500k\"")
			}
		}
		switch b.Shared {
		case "":
		case "request", "response", "both":
			if b.After != "" {
				es.add("spec.bandwidth.after", "must be empty with shared")
			}
		default:
			es.add("spec.bandwidth.shared", "must be one of request, response, both")
		}
	case PolicyIPAccess:
		if len(s.IPAccess.Rules) == 0 {
			es.add("spec.ipAccess.rules", "at least one rule is required")
		}
		for i, r := range s.IPAccess.Rules {
			p := fmt.Sprintf("spec.ipAccess.rules[%d]", i)
			if r.Action != "allow" && r.Action != "deny" {
				es.add(p+".action", "must be \"allow\" or \"deny\"")
			}
			if r.From != "all" && !validCIDR(r.From) {
				es.add(p+".from", "must be a CIDR, an address or \"all\"")
			}
		}
	case PolicyBasicAuth:
		b := s.BasicAuth
		if b.Enabled != nil && !*b.Enabled {
			break
		}
		if b.Realm == "" {
			es.add("spec.basicAuth.realm", "is required")
		}
		checkOneLine(es, "spec.basicAuth.realm", b.Realm)
		if len(b.Users) == 0 {
			es.add("spec.basicAuth.users", "at least one user is required")
		}
		seen := map[string]bool{}
		for i, u := range b.Users {
			p := fmt.Sprintf("spec.basicAuth.users[%d]", i)
			if u.Name == "" || strings.ContainsAny(u.Name, ":\r\n") {
				es.add(p+".name", "must be non-empty without a colon")
			}
			if seen[u.Name] {
				es.add(p+".name", "duplicate user %q", u.Name)
			}
			seen[u.Name] = true
			if !knownPasswordHash(u.Hash) {
				es.add(p+".hash", "must be a bcrypt, $apr1$, $1$, $5$, $6$, $argon2id$, {SHA}, {SSHA} or {SCRYPT} hash")
			}
		}
	case PolicyGlobalRateLimit:
		g := s.GlobalRateLimit
		if g.Upstream == "" {
			es.add("spec.globalRateLimit.upstream", "is required")
		}
		if g.Domain == "" {
			es.add("spec.globalRateLimit.domain", "is required")
		}
		checkOneLine(es, "spec.globalRateLimit.domain", g.Domain)
		if len(g.Descriptors) == 0 {
			es.add("spec.globalRateLimit.descriptors", "needs at least one")
		}
		for i, d := range g.Descriptors {
			at := fmt.Sprintf("spec.globalRateLimit.descriptors[%d]", i)
			if len(d) == 0 {
				es.add(at, "needs at least one entry")
			}
			for j, e := range d {
				if e.Key == "" {
					es.add(fmt.Sprintf("%s[%d].key", at, j), "is required")
				}
				checkOneLine(es, fmt.Sprintf("%s[%d].key", at, j), e.Key)
				checkOneLine(es, fmt.Sprintf("%s[%d].value", at, j), e.Value)
			}
		}
		checkDuration(es, "spec.globalRateLimit.timeout", g.Timeout)
		if g.Status != 0 && (g.Status < 400 || g.Status > 599) {
			es.add("spec.globalRateLimit.status", "must be 400 to 599")
		}
	case PolicyForwardAuth:
		f := s.ForwardAuth
		if f.Enabled != nil && !*f.Enabled {
			break
		}
		if f.Upstream == "" {
			es.add("spec.forwardAuth.upstream", "is required")
		}
		if f.URI != "" && !strings.HasPrefix(f.URI, "/") && !strings.HasPrefix(f.URI, "$request_uri") {
			es.add("spec.forwardAuth.uri", "must start with / or $request_uri")
		}
		checkOneLine(es, "spec.forwardAuth.uri", f.URI)
		checkDuration(es, "spec.forwardAuth.timeout", f.Timeout)
		checkLimitStatus(es, "spec.forwardAuth.statusOnError", f.StatusOnError)
		for i, h := range f.CopyHeaders {
			checkHeaderName(es, fmt.Sprintf("spec.forwardAuth.copyHeaders[%d]", i), h)
		}
		if f.GRPC {
			for _, x := range []struct {
				field string
				set   bool
			}{{"uri", f.URI != ""}, {"copyHeaders", len(f.CopyHeaders) > 0}, {"original", f.Original}, {"passDenial", f.PassDenial}, {"sets", len(f.Sets) > 0}} {
				if x.set {
					es.add("spec.forwardAuth."+x.field, "does not apply with grpc")
				}
			}
		}
		if len(f.RequestHeaders) > 0 && !f.LimitHeaders {
			es.add("spec.forwardAuth.requestHeaders", "needs limitHeaders")
		}
		for i, h := range f.RequestHeaders {
			if !headerNameRE.MatchString(h) {
				es.add(fmt.Sprintf("spec.forwardAuth.requestHeaders[%d]", i), "must be a header name")
			}
		}
		checkSizeField(es, "spec.forwardAuth.maxBody", f.MaxBody)
		for i, set := range f.Sets {
			if !variableRE.MatchString(set.Variable) {
				es.add(fmt.Sprintf("spec.forwardAuth.sets[%d].variable", i), "must be 1-63 lowercase letters, digits or '_'")
			}
		}
	case PolicyExternalProcessor:
		e := s.ExternalProcessor
		if e.Upstream == "" {
			es.add("spec.externalProcessor.upstream", "is required")
		}
		checkDuration(es, "spec.externalProcessor.timeout", e.Timeout)
		checkLimitStatus(es, "spec.externalProcessor.statusOnError", e.StatusOnError)
		checkSizeField(es, "spec.externalProcessor.maxBody", e.MaxBody)
		checkDuration(es, "spec.externalProcessor.maxTimeout", e.MaxTimeout)
		if len(e.AllowedModes) > 0 && !e.AllowModeOverride {
			es.add("spec.externalProcessor.allowedModes", "needs allowModeOverride")
		}
		if e.StreamRequestBody && !e.RequestBody {
			es.add("spec.externalProcessor.streamRequestBody", "needs requestBody")
		}
		if e.StreamResponseBody && !e.ResponseBody {
			es.add("spec.externalProcessor.streamResponseBody", "needs responseBody")
		}
		for i, m := range e.AllowedModes {
			if m.StreamRequestBody && !m.RequestBody || m.StreamResponseBody && !m.ResponseBody {
				es.add(fmt.Sprintf("spec.externalProcessor.allowedModes[%d]", i), "streams a body it does not send")
			}
		}
		for _, f := range []struct {
			name string
			l    []string
		}{{"forwardHeaders", e.ForwardHeaders}, {"withheldHeaders", e.WithheldHeaders},
			{"forwardMetadata", e.ForwardMetadata}, {"receiveMetadata", e.ReceiveMetadata}} {
			for i, v := range f.l {
				if v == "" {
					es.add(fmt.Sprintf("spec.externalProcessor.%s[%d]", f.name, i), "must not be empty")
				}
			}
		}
		for _, f := range []struct {
			name string
			l    []ProcessorAttribute
		}{{"requestAttributes", e.RequestAttributes}, {"responseAttributes", e.ResponseAttributes}} {
			for i, a := range f.l {
				if a.Name == "" {
					es.add(fmt.Sprintf("spec.externalProcessor.%s[%d].name", f.name, i), "is required")
				}
			}
		}
	case PolicyWasm:
		w := s.Wasm
		if !IsModuleHash(w.Module) {
			es.add("spec.wasm.module", "must be the SHA-256 of a module in lowercase hex")
		}
		checkOneLine(es, "spec.wasm.pluginName", w.PluginName)
		checkSizeField(es, "spec.wasm.maxBody", w.MaxBody)
		checkSizeField(es, "spec.wasm.maxMemory", w.MaxMemory)
		checkDuration(es, "spec.wasm.timeout", w.Timeout)
		if w.Phase != "" && w.Phase != WasmAuthn && w.Phase != WasmAuthz {
			es.add("spec.wasm.phase", "must be %q or %q", WasmAuthn, WasmAuthz)
		}
		for name, id := range w.Upstreams {
			if name == "" || id == "" {
				es.add("spec.wasm.upstreams", "%q: needs a name and an upstream", name)
			}
		}
		for name, v := range w.Env {
			if name == "" || strings.ContainsAny(name, "=\x00") || strings.Contains(v, "\x00") {
				es.add("spec.wasm.env", "%q: a name must not be empty or contain =, and neither it nor the value a NUL", name)
			}
		}
		for _, name := range w.HostEnv {
			if name == "" || strings.ContainsAny(name, "=\x00") {
				es.add("spec.wasm.hostEnv", "%q: a name must not be empty or contain = or a NUL", name)
			} else if name == "PROXELO_NODE_TOKEN" {
				es.add("spec.wasm.hostEnv", "%s is the proxy's credential", name)
			}
		}
	case PolicyWAF:
		w := s.WAF
		if !IsModuleHash(w.Module) {
			es.add("spec.waf.module", "must be the SHA-256 of a module in lowercase hex")
		}
		if w.Mode != "" && w.Mode != WAFDetect && w.Mode != WAFBlock {
			es.add("spec.waf.mode", "must be %q or %q", WAFDetect, WAFBlock)
		}
		if w.Paranoia > 4 {
			es.add("spec.waf.paranoia", "must be 1 to 4")
		}
		if w.NoCRS && (w.Paranoia != 0 || w.AnomalyThreshold != 0) {
			es.add("spec.waf.noCrs", "paranoia and anomalyThreshold need the Core Rule Set")
		}
		for i, rl := range w.Rules {
			if strings.TrimSpace(rl) == "" || strings.ContainsAny(rl, "\r\n") {
				es.add(fmt.Sprintf("spec.waf.rules[%d]", i), "must be one non-empty line")
			}
		}
		for i, e := range w.Exceptions {
			at := fmt.Sprintf("spec.waf.exceptions[%d]", i)
			if e.Rule == 0 {
				es.add(at+".rule", "is required")
			}
			if e.Path != "" && (!strings.HasPrefix(e.Path, "/") || strings.ContainsAny(e.Path, "\"' \t\r\n")) {
				es.add(at+".path", "must be a path without quotes or spaces")
			}
			checkOneLine(es, at+".note", e.Note)
		}
		checkSizeField(es, "spec.waf.maxBody", w.MaxBody)
		if w.Phase != "" && w.Phase != WasmAuthn && w.Phase != WasmAuthz {
			es.add("spec.waf.phase", "must be %q or %q", WasmAuthn, WasmAuthz)
		}
		if d := w.Denial; d != nil {
			if d.Status != 0 && (d.Status < 400 || d.Status > 599) {
				es.add("spec.waf.denial.status", "must be 400 to 599")
			}
			checkOneLine(es, "spec.waf.denial.contentType", d.ContentType)
		}
	case PolicyJWT:
		j := s.JWT
		if j.Enabled != nil && !*j.Enabled {
			break
		}
		checkOneLine(es, "spec.jwt.realm", j.Realm)
		checkOneLine(es, "spec.jwt.token", j.Token)
		if j.JWKS == "" && j.JWKSURL == "" && len(j.Rules) == 0 {
			es.add("spec.jwt.jwks", "jwks or jwksUrl is required")
		}
		for i, r := range j.Rules {
			checkJWTRule(es, fmt.Sprintf("spec.jwt.rules[%d]", i), r)
		}
		if j.JWKS != "" {
			if err := checkJWKS(j.JWKS); err != nil {
				es.add("spec.jwt.jwks", "%s", err)
			}
		}
		if j.JWKSURL != "" && !httpURL(j.JWKSURL) {
			es.add("spec.jwt.jwksUrl", "must be an http or https URL")
		}
		checkDuration(es, "spec.jwt.keyCache", j.KeyCache)
		checkDuration(es, "spec.jwt.leeway", j.Leeway)
		checkOneLine(es, "spec.jwt.issuer", j.Issuer)
	case PolicyOIDC:
		o := s.OIDC
		if o.Enabled != nil && !*o.Enabled {
			break
		}
		if !httpURL(o.Issuer) {
			es.add("spec.oidc.issuer", "must be an http or https URL")
		}
		if o.ClientID == "" {
			es.add("spec.oidc.clientId", "is required")
		}
		checkOneLine(es, "spec.oidc.clientId", o.ClientID)
		checkOneLine(es, "spec.oidc.clientSecret", o.ClientSecret)
		if o.RedirectURI != "" && !strings.HasPrefix(o.RedirectURI, "/") && !httpURL(o.RedirectURI) {
			es.add("spec.oidc.redirectUri", "must be a path or an http or https URL")
		}
		if strings.Contains(o.RedirectURI, "?") {
			es.add("spec.oidc.redirectUri", "must not have a query")
		}
		for i, sc := range o.Scopes {
			if sc == "" || strings.ContainsAny(sc, " \t\r\n\"\\") {
				es.add(fmt.Sprintf("spec.oidc.scopes[%d]", i), "must be one word")
			}
		}
		if o.Cookie != "" && !headerNameRE.MatchString(o.Cookie) {
			es.add("spec.oidc.cookie", "must be a cookie name")
		}
		checkDuration(es, "spec.oidc.sessionTimeout", o.SessionTimeout)
		if o.LogoutURI != "" && !strings.HasPrefix(o.LogoutURI, "/") {
			es.add("spec.oidc.logoutUri", "must start with /")
		}
		checkOneLine(es, "spec.oidc.logoutUri", o.LogoutURI)
		checkOneLine(es, "spec.oidc.postLogoutUri", o.PostLogoutURI)
	case PolicyRealIP:
		r := s.RealIP
		if len(r.From) == 0 {
			es.add("spec.realIp.from", "at least one trusted address is required")
		}
		for i, f := range r.From {
			if !validCIDR(f) {
				es.add(fmt.Sprintf("spec.realIp.from[%d]", i), "must be a CIDR or an address")
			}
		}
		for i, f := range r.ForwardedFrom {
			if !validCIDR(f) {
				es.add(fmt.Sprintf("spec.realIp.forwardedFrom[%d]", i), "must be a CIDR or an address")
			}
		}
		if r.ForwardedHop > 0 && len(r.ForwardedFrom) > 0 {
			es.add("spec.realIp.forwardedFrom", "conflicts with forwardedHop")
		}
		if r.Header != "" && r.Header != RealIPProxyProtocol && !headerNameRE.MatchString(r.Header) {
			es.add("spec.realIp.header", "must be a header name or %q", RealIPProxyProtocol)
		}
	case PolicyCompression:
		s.Compression.validate(es)
	case PolicyDecompression:
		s.Decompression.validate(es)
	case PolicyFilters:
		s.Filters.validate(es)
	case PolicyTracing:
		t := s.Tracing
		if u, err := url.Parse(t.Endpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			es.add("spec.tracing.endpoint", "must be an http or https URL")
		}
		for _, f := range []struct{ field, v string }{
			{"sampling", t.Sampling}, {"overallSampling", t.OverallSampling}, {"clientSampling", t.ClientSampling},
		} {
			if bp, ok := ParsePercent(f.v); f.v != "" && (!ok || bp > 10_000) {
				es.add("spec.tracing."+f.field, "must be a percentage such as %q", "10%")
			}
		}
		checkOneLine(es, "spec.tracing.serviceName", t.ServiceName)
		for i, h := range t.Headers {
			if h.Name == "" || strings.ContainsAny(h.Name, ": \r\n") || strings.ContainsAny(h.Value, "\r\n") {
				es.add(fmt.Sprintf("spec.tracing.headers[%d]", i), "must be a header name and a one-line value")
			}
		}
		for i, a := range t.Attributes {
			if a.Name == "" {
				es.add(fmt.Sprintf("spec.tracing.attributes[%d].name", i), "must be set")
			}
		}
	case PolicyCache:
		s.Cache.validate(es)
	case PolicyCORS:
		s.CORS.validate(es)
	case PolicyAuthorization:
		s.Authorization.validate(es, "spec.authorization")
	}
}

func (a *AuthorizationPolicy) validate(es *FieldErrors, at string) {
	if len(a.Deny) == 0 && len(a.Allow) == 0 {
		es.add(at, "needs allow or deny")
	}
	for _, l := range []struct {
		field string
		exprs []string
	}{{"deny", a.Deny}, {"allow", a.Allow}} {
		for i, e := range l.exprs {
			if err := CheckAuthExpr(e); err != nil {
				es.add(fmt.Sprintf("%s.%s[%d]", at, l.field, i), "%s", err)
			}
		}
	}
}

// corsOriginRE is the Gateway API's CORSOrigin, with IPv6 addresses.
var corsOriginRE = regexp.MustCompile(`^https?://((\*\.)?([a-zA-Z0-9-]+\.)*[a-zA-Z0-9-]+|\*|\[[0-9a-fA-F:.]+\])(:([0-9]{1,5}))?$`)

func (c *CORSPolicy) validate(es *FieldErrors) {
	if len(c.AllowOrigins) == 0 && (c.Enabled == nil || *c.Enabled) {
		es.add("spec.cors.allowOrigins", "is required")
	}
	list := func(field string, vs []string, ok func(string) bool, want string) {
		for i, v := range vs {
			at := fmt.Sprintf("spec.cors.%s[%d]", field, i)
			switch {
			case v == "*" && len(vs) > 1:
				es.add(at, "%q must be the only entry", "*")
			case v != "*" && !ok(v):
				es.add(at, "must be %s or %q", want, "*")
			}
		}
	}
	list("allowOrigins", c.AllowOrigins, func(o string) bool {
		m := corsOriginRE.FindStringSubmatch(o)
		if m == nil {
			return false
		}
		port, err := strconv.Atoi(cmp.Or(m[len(m)-1], "1"))
		return err == nil && port > 0 && port < 65536
	}, "an origin such as \"https://example.com\" or \"https://*.example.com\"")
	list("allowMethods", c.AllowMethods, methodRE.MatchString, "an uppercase method")
	list("allowHeaders", c.AllowHeaders, headerNameRE.MatchString, "a header name")
	list("exposeHeaders", c.ExposeHeaders, headerNameRE.MatchString, "a header name")
	checkDuration(es, "spec.cors.maxAge", c.MaxAge)
}

func (f *FiltersPolicy) validate(es *FieldErrors) {
	if f.Sub == nil && f.SSI == nil && f.Addition == nil && f.Userid == nil && f.Charset == nil && f.Image == nil && f.XSLT == nil {
		es.add("spec.filters", "needs sub, ssi, addition, userid, charset, image or xslt")
	}
	if i := f.Image; i != nil {
		i.validate(es)
	}
	if x := f.XSLT; x != nil {
		x.validate(es)
	}
	if c := f.Charset; c != nil {
		c.validate(es)
	}
	if s := f.Sub; s != nil {
		checkMediaTypes(es, "spec.filters.sub.types", s.Types)
		if len(s.Pairs) > 255 {
			es.add("spec.filters.sub.pairs", "at most 255 pairs")
		}
		for i, p := range s.Pairs {
			if p.Match == "" {
				es.add(fmt.Sprintf("spec.filters.sub.pairs[%d].match", i), "must not be empty")
			}
		}
	}
	if u := f.Userid; u != nil {
		u.validate(es)
	}
	if s := f.SSI; s != nil {
		checkMediaTypes(es, "spec.filters.ssi.types", s.Types)
	}
	if a := f.Addition; a != nil {
		checkMediaTypes(es, "spec.filters.addition.types", a.Types)
		checkPath(es, "spec.filters.addition.before", a.Before)
		checkPath(es, "spec.filters.addition.after", a.After)
	}
}

func (i *ImageFilter) validate(es *FieldErrors) {
	sized := i.Mode == ImageResize || i.Mode == ImageCrop
	switch i.Mode {
	case ImageOff, ImageTest, ImageSize, ImageRotate, ImageResize, ImageCrop:
	default:
		es.add("spec.filters.image.mode", "must be off, test, size, rotate, resize or crop")
		return
	}
	// nginx rejects at load time what has no variables and cannot work.
	fixed := func(v string) bool { return !strings.Contains(v, "$") }
	for _, f := range []struct{ path, v string }{{"width", i.Width}, {"height", i.Height}} {
		switch {
		case !sized && f.v != "":
			es.add("spec.filters.image."+f.path, "only for resize and crop")
		case sized && f.v == "":
			es.add("spec.filters.image."+f.path, "required for resize and crop")
		case sized && fixed(f.v) && f.v != "-" && imageValue(f.v) == 0:
			es.add("spec.filters.image."+f.path, "must be a positive number, \"-\" or variables")
		}
	}
	switch {
	case i.Angle == "" && i.Mode == ImageRotate:
		es.add("spec.filters.image.angle", "required for rotate")
	case i.Angle != "" && !sized && i.Mode != ImageRotate:
		es.add("spec.filters.image.angle", "only for rotate, resize and crop")
	case i.Angle != "" && fixed(i.Angle) && i.Angle != "90" && i.Angle != "180" && i.Angle != "270":
		es.add("spec.filters.image.angle", "must be 90, 180, 270 or variables")
	}
	// Any sharpen works: what is not a number is none.
	for _, f := range []struct{ path, v string }{{"jpegQuality", i.JPEGQuality}, {"webpQuality", i.WebPQuality}} {
		if f.v != "" && fixed(f.v) && imageValue(f.v) == 0 {
			es.add("spec.filters.image."+f.path, "must be a positive number or variables")
		}
	}
	// A buffer of 0 refuses every image, as in nginx.
	if _, err := ParseSize(i.Buffer); i.Buffer != "" && err != nil {
		es.add("spec.filters.image.buffer", "must be a size such as \"1m\"")
	}
}

// imageValue is nginx ngx_http_image_filter_value for a fixed value: a
// positive number, or 0.
func imageValue(v string) uint64 {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 || strings.ContainsAny(v, "+-") {
		return 0
	}
	return uint64(n)
}

func (u *UseridFilter) validate(es *FieldErrors) {
	switch u.Mode {
	case UseridLog, UseridV1, UseridOn, UseridOff:
	default:
		es.add("spec.filters.userid.mode", "must be log, v1, on or off")
	}
	for _, f := range []struct{ path, v string }{
		{"spec.filters.userid.name", u.Name}, {"spec.filters.userid.domain", u.Domain},
		{"spec.filters.userid.path", u.Path}, {"spec.filters.userid.p3p", u.P3P},
	} {
		if strings.ContainsFunc(f.v, func(r rune) bool { return r < ' ' || r == 0x7f || r == ';' }) {
			es.add(f.path, "must not have control characters or \";\"")
		}
	}
	if u.Expires != "max" {
		checkSeconds(es, "spec.filters.userid.expires", u.Expires)
	}
	switch u.SameSite {
	case "", "strict", "lax", "none":
	default:
		es.add("spec.filters.userid.sameSite", "must be strict, lax or none")
	}
	if m := u.Mark; m != "" && (len(m) != 1 || !(m[0] == '=' || m[0] >= '0' && m[0] <= '9' || m[0] >= 'A' && m[0] <= 'Z' || m[0] >= 'a' && m[0] <= 'z')) {
		es.add("spec.filters.userid.mark", "must be one letter, digit or \"=\"")
	}
}

func (c *CharsetFilter) validate(es *FieldErrors) {
	const p = "spec.filters.charset"
	for _, f := range []struct{ path, v string }{{p + ".charset", c.Charset}, {p + ".source", c.Source}} {
		if strings.ContainsFunc(f.v, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == ';' || r == '"' || r == '$' }) {
			es.add(f.path, "must be a charset name such as \"windows-1251\"")
		}
	}
	if c.Charset == "" {
		es.add(p+".charset", "is required; \"off\" turns it off")
	}
	checkMediaTypes(es, p+".types", c.Types)
	recode := c.Source != "" && c.Charset != "off" && !strings.EqualFold(c.Source, c.Charset)
	m := c.Map
	switch {
	case m == nil:
		if recode {
			es.add(p+".map", "is required to recode from %q to %q", c.Source, c.Charset)
		}
		return
	case !recode:
		es.add(p+".map", "is only used when source and charset differ")
	case !(strings.EqualFold(m.From, c.Source) && strings.EqualFold(m.To, c.Charset) ||
		strings.EqualFold(m.From, c.Charset) && strings.EqualFold(m.To, c.Source)):
		es.add(p+".map", "must map between %q and %q", c.Source, c.Charset)
	}
	if strings.EqualFold(m.From, "utf-8") {
		es.add(p+".map.from", "must not be utf-8; put utf-8 in to")
	}
	utf8To := strings.EqualFold(m.To, "utf-8")
	for k, v := range m.Bytes {
		if _, err := strconv.ParseUint(k, 16, 8); err != nil || len(k) != 2 {
			es.add(p+".map.bytes["+k+"]", "the key must be a byte as two hex digits")
			continue
		}
		raw, err := hex.DecodeString(v)
		switch {
		case err != nil || len(raw) == 0:
			es.add(p+".map.bytes["+k+"]", "must be hex bytes")
		case !utf8To && len(raw) != 1:
			es.add(p+".map.bytes["+k+"]", "must be one byte as two hex digits")
		case utf8To:
			if r, n := utf8.DecodeRune(raw); r == utf8.RuneError || n != len(raw) || r > 0xffff {
				es.add(p+".map.bytes["+k+"]", "must be one UTF-8 character up to U+FFFF")
			}
		}
	}
}

// checkMediaTypes checks media types such as "text/css", or "*".
func (x *XSLTFilter) validate(es *FieldErrors) {
	if len(x.Sheets) == 0 {
		es.add("spec.filters.xslt.sheets", "required")
	}
	for i, s := range x.Sheets {
		if !strings.HasPrefix(s.Path, "/") {
			es.add(fmt.Sprintf("spec.filters.xslt.sheets[%d].path", i), "must be an absolute path")
		}
	}
	for i, p := range x.Params {
		if p.Name == "" {
			es.add(fmt.Sprintf("spec.filters.xslt.params[%d].name", i), "required")
		}
	}
	checkMediaTypes(es, "spec.filters.xslt.types", x.Types)
	if x.Entities != "" && !strings.HasPrefix(x.Entities, "/") {
		es.add("spec.filters.xslt.entities", "must be an absolute path")
	}
}

func checkMediaTypes(es *FieldErrors, path string, ts []string) {
	for i, t := range ts {
		if t != "*" && (!strings.Contains(t, "/") || strings.ContainsAny(t, " ;,\r\n")) {
			es.add(fmt.Sprintf("%s[%d]", path, i), "must be a media type such as \"text/css\" or \"*\"")
		}
	}
}

// checkPath checks an optional absolute request path without a query.
func checkPath(es *FieldErrors, path, v string) {
	if v != "" && (!strings.HasPrefix(v, "/") || strings.ContainsAny(v, " ?#\x00\r\n")) {
		es.add(path, "must be a path such as \"/footer.html\"")
	}
}

func (c *CachePolicy) validate(es *FieldErrors) {
	for _, part := range strings.Split(c.Path, "/") {
		if part == "." || part == ".." {
			es.add("spec.cache.path", "must not have . or .. parts")
			break
		}
	}
	if strings.ContainsAny(c.Path, "\x00\n") {
		es.add("spec.cache.path", "must be one line")
	}
	if len(c.Levels) > 3 {
		es.add("spec.cache.levels", "at most three levels")
	}
	for i, l := range c.Levels {
		if l != 1 && l != 2 {
			es.add(fmt.Sprintf("spec.cache.levels[%d]", i), "must be 1 or 2")
		}
	}
	if c.MaxSize != "" {
		if _, err := ParseSize(c.MaxSize); err != nil {
			es.add("spec.cache.maxSize", "must be a size such as \"1g\"")
		}
	}
	checkSeconds(es, "spec.cache.inactive", c.Inactive)
	if c.Slice != "" {
		if n, err := ParseSize(c.Slice); err != nil || n == 0 {
			es.add("spec.cache.slice", "must be a positive size such as \"1m\"")
		} else if c.Key != "" && !strings.Contains(c.Key, "$slice_range") {
			es.add("spec.cache.key", "must include $slice_range with slice")
		}
	}
	checkOneLine(es, "spec.cache.key", c.Key)
	for i, v := range c.Valid {
		p := fmt.Sprintf("spec.cache.valid[%d]", i)
		if v.Time == "" {
			es.add(p+".time", "is required")
		}
		checkSeconds(es, p+".time", v.Time)
		for j, s := range v.Statuses {
			if s == "any" && len(v.Statuses) == 1 {
				continue
			}
			if n, err := strconv.Atoi(s); err != nil || n < 100 || n > 599 {
				es.add(fmt.Sprintf("%s.statuses[%d]", p, j), "must be a status 100-599, or \"any\" alone")
			}
		}
	}
	for i, m := range c.Methods {
		if m == "" || strings.ToUpper(m) != m || strings.ContainsAny(m, " \t\r\n") {
			es.add(fmt.Sprintf("spec.cache.methods[%d]", i), "must be an uppercase method")
		}
	}
	for _, e := range []struct{ path, src string }{{"spec.cache.bypass", c.Bypass}, {"spec.cache.noStore", c.NoStore}} {
		if e.src == "" {
			continue
		}
		if err := CheckExpr(e.src); err != nil {
			es.add(e.path, "%s", err)
		}
	}
	for _, l := range []struct {
		path string
		when []string
	}{{"spec.cache.bypassWhen", c.BypassWhen}, {"spec.cache.noStoreWhen", c.NoStoreWhen}} {
		for i, t := range l.when {
			if t == "" {
				es.add(fmt.Sprintf("%s[%d]", l.path, i), "required")
			}
		}
	}
	checkDuration(es, "spec.cache.lockTimeout", c.LockTimeout)
	for i, u := range c.UseStale {
		if !slices.Contains(CacheUseStale, u) {
			es.add(fmt.Sprintf("spec.cache.useStale[%d]", i), "must be one of %s", strings.Join(CacheUseStale, ", "))
		}
	}
	if c.BackgroundUpdate && !slices.Contains(c.UseStale, "updating") {
		es.add("spec.cache.backgroundUpdate", "needs useStale \"updating\"")
	}
	for i, h := range c.Ignore {
		if !slices.ContainsFunc(CacheIgnore, func(v string) bool { return strings.EqualFold(v, h) }) {
			es.add(fmt.Sprintf("spec.cache.ignore[%d]", i), "must be one of %s", strings.Join(CacheIgnore, ", "))
		}
	}
}

// checkSeconds reports v unless it is empty or a positive whole number of
// seconds that fits 32 bits.
func checkSeconds(es *FieldErrors, path, v string) {
	if v == "" {
		return
	}
	d, err := time.ParseDuration(v)
	switch {
	case err != nil:
		es.add(path, "must be a duration such as \"10m\"")
	case d <= 0 || d%time.Second != 0:
		es.add(path, "must be a positive whole number of seconds")
	case d > time.Duration(math.MaxUint32)*time.Second:
		es.add(path, "is too long")
	}
}

// CompressionEncodings are the dynamic encodings by token.
var CompressionEncodings = []string{"gzip", "br", "zstd"}

// CompressionProxied are the gzip_proxied flags.
var CompressionProxied = []string{"expired", "no-cache", "no-store", "private", "no_last_modified", "no_etag", "auth", "any"}

func (d *DecompressionPolicy) validate(es *FieldErrors) {
	if len(d.Decoders) == 0 {
		es.add("spec.decompression.decoders", "is required")
	}
	seen := map[string]bool{}
	for i, c := range d.Decoders {
		p := fmt.Sprintf("spec.decompression.decoders[%d]", i)
		if !slices.Contains(CompressionEncodings, c.Encoding) {
			es.add(p+".encoding", "must be one of %s", strings.Join(CompressionEncodings, ", "))
		}
		if seen[c.Encoding] {
			es.add(p+".encoding", "duplicate encoding %q", c.Encoding)
		}
		seen[c.Encoding] = true
		if !c.Request && !c.Response {
			es.add(p, "needs request or response")
		}
		if c.Advertise && !c.Response {
			es.add(p+".advertise", "needs response")
		}
	}
}

func (c *CompressionPolicy) validate(es *FieldErrors) {
	seen := map[string]bool{}
	for i, e := range c.Encodings {
		p := fmt.Sprintf("spec.compression.encodings[%d]", i)
		if !slices.Contains(CompressionEncodings, e) {
			es.add(p, "must be one of %s", strings.Join(CompressionEncodings, ", "))
		}
		if seen[e] {
			es.add(p, "duplicate encoding %q", e)
		}
		seen[e] = true
	}
	checkMediaTypes(es, "spec.compression.types", c.Types)
	if c.MinLength != "" {
		if n, err := ParseSize(c.MinLength); err != nil || n > math.MaxUint32 {
			es.add("spec.compression.minLength", "must be a size such as \"1k\"")
		}
	}
	if c.GzipLevel > 9 {
		es.add("spec.compression.gzipLevel", "must be 1-9")
	}
	if c.BrotliLevel != nil && *c.BrotliLevel > 11 {
		es.add("spec.compression.brotliLevel", "must be 0-11")
	}
	if c.ZstdLevel > 22 {
		es.add("spec.compression.zstdLevel", "must be 1-22")
	}
	for i, f := range c.Proxied {
		if !slices.Contains(CompressionProxied, f) {
			es.add(fmt.Sprintf("spec.compression.proxied[%d]", i), "must be one of %s", strings.Join(CompressionProxied, ", "))
		}
	}
	switch c.Static {
	case "", "on", "always":
	default:
		es.add("spec.compression.static", "must be \"on\" or \"always\"")
	}
	checkOneLine(es, "spec.compression.disable", c.Disable)
	if len(c.Encodings) == 0 && c.Static == "" && !c.Gunzip {
		es.add("spec.compression", "needs encodings, static or gunzip")
	}
}

var variableRE = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)

func (s *LookupSpec) validate(es *FieldErrors, variable string) {
	if !variableRE.MatchString(variable) {
		es.add("spec.variable", "must be 1-63 lowercase letters, digits or '_'")
	}
	checkOneLine(es, "spec.source", s.Source)
	set := map[LookupType]bool{LookupMap: s.Map != nil, LookupGeo: s.Geo != nil, LookupSplit: s.Split != nil, LookupJSON: s.JSON != nil, LookupGeoIP: s.GeoIP != nil}
	for _, t := range []LookupType{LookupMap, LookupGeo, LookupSplit, LookupJSON, LookupGeoIP} {
		if set[t] && t != s.Type {
			es.add("spec."+string(t), "must be empty when type is %q", s.Type)
		}
	}
	if _, known := set[s.Type]; !known {
		es.add("spec.type", "must be %q, %q, %q, %q or %q", LookupMap, LookupGeo, LookupSplit, LookupJSON, LookupGeoIP)
		return
	}
	if !set[s.Type] {
		es.add("spec."+string(s.Type), "is required when type is %q", s.Type)
		return
	}
	if s.Type != LookupGeo && s.Type != LookupGeoIP && s.Source == "" {
		es.add("spec.source", "is required for %s", s.Type)
	}
	switch s.Type {
	case LookupGeoIP:
		if !strings.HasPrefix(s.GeoIP.Path, "/") {
			es.add("spec.geoip.path", "must be an absolute path")
		}
		checkOneLine(es, "spec.geoip.path", s.GeoIP.Path)
		if !slices.Contains(GeoIPFields, s.GeoIP.Field) {
			es.add("spec.geoip.field", "must be one of %v", GeoIPFields)
		}
		for i, px := range s.GeoIP.Proxies {
			if _, ok := ParseNetwork(px); !ok {
				es.add(fmt.Sprintf("spec.geoip.proxies[%d]", i), "must be a CIDR or an address")
			}
		}
		if s.GeoIP.ProxyRecursive && len(s.GeoIP.Proxies) == 0 {
			es.add("spec.geoip.proxyRecursive", "requires proxies")
		}
	case LookupMap:
		checkOneLine(es, "spec.map.default", s.Map.Default)
		exact := map[string]bool{}
		for i, e := range s.Map.Entries {
			p := fmt.Sprintf("spec.map.entries[%d]", i)
			switch e.Match {
			case "", MapExact:
				k := strings.ToLower(e.Key)
				if exact[k] {
					es.add(p+".key", "duplicate key %q", e.Key)
				}
				exact[k] = true
			case MapRegex, MapRegexCI:
				if e.Key == "" {
					es.add(p+".key", "must not be empty")
				}
			default:
				es.add(p+".match", "must be %q, %q or %q", MapExact, MapRegex, MapRegexCI)
			}
			checkOneLine(es, p+".key", e.Key)
			checkOneLine(es, p+".value", e.Value)
		}
	case LookupGeo:
		checkOneLine(es, "spec.geo.default", s.Geo.Default)
		seen := map[string]bool{}
		ranges := geoRanges{}
		for i, e := range s.Geo.Entries {
			p := fmt.Sprintf("spec.geo.entries[%d]", i)
			key := ""
			if s.Geo.Ranges {
				lo, hi, ok := ParseRange(e.Network)
				if !ok {
					es.add(p+".network", "must be a range of IPv4 addresses such as \"10.0.0.0-10.0.0.255\"")
				}
				key = lo.String() + "-" + hi.String()
				if ok {
					a, b := binary.BigEndian.Uint32(lo.AsSlice()), binary.BigEndian.Uint32(hi.AsSlice())
					if e.Delete {
						ranges.remove(a, b)
					} else if !ranges.add(a, b) {
						es.add(p+".network", "partly overlaps an earlier range")
					}
				}
			} else if n, ok := ParseNetwork(e.Network); ok {
				key = n.String()
			} else {
				es.add(p+".network", "must be a CIDR or an address")
			}
			switch {
			case e.Delete && e.Value != "":
				es.add(p+".value", "is not used with delete")
			case e.Delete:
				delete(seen, key)
			case seen[key]:
				es.add(p+".network", "duplicate network %s", key)
			default:
				seen[key] = true
			}
			checkOneLine(es, p+".value", e.Value)
		}
		for i, px := range s.Geo.Proxies {
			if _, ok := ParseNetwork(px); !ok {
				es.add(fmt.Sprintf("spec.geo.proxies[%d]", i), "must be a CIDR or an address")
			}
		}
		if s.Geo.ProxyRecursive && len(s.Geo.Proxies) == 0 {
			es.add("spec.geo.proxyRecursive", "requires proxies")
		}
	case LookupSplit:
		if len(s.Split.Buckets) == 0 {
			es.add("spec.split.buckets", "at least one bucket is required")
		}
		var sum uint64
		for i, b := range s.Split.Buckets {
			p := fmt.Sprintf("spec.split.buckets[%d]", i)
			if b.Percent == "*" {
				if i != len(s.Split.Buckets)-1 {
					es.add(p+".percent", "\"*\" must be the last bucket")
				}
			} else if n, ok := ParsePercent(b.Percent); !ok || n == 0 {
				es.add(p+".percent", "must be a percentage such as \"20%%\" or \"0.5%%\", or \"*\"")
			} else {
				sum += uint64(n)
			}
			checkOneLine(es, p+".value", b.Value)
		}
		if sum > 10000 {
			es.add("spec.split.buckets", "percentages must not exceed 100%%")
		}
	case LookupJSON:
		if _, err := ParseJSONPath(s.JSON.Path); err != nil {
			es.add("spec.json.path", "%s", err)
		}
		if s.JSON.MaxDepth < 0 || s.JSON.MaxDepth > 256 {
			es.add("spec.json.maxDepth", "must be 1-256, or 0 for 32")
		}
	}
}

// BrowserNames are the browsers modern_browser knows.
var BrowserNames = []string{"opera", "msie", "gecko", "safari", "konqueror"}

// JSONStep is one step of a json path: Key, or Index when IsIndex.
type JSONStep struct {
	Key     string
	Index   uint32
	IsIndex bool
}

// ParseJSONPath parses a json_set path as nginx does: keys separated by
// '.', [N] for an array element, ["key"] for a key with JSON escapes. A
// path must not be empty or start with '.' or '$', and '.' must be
// followed by a key.
func ParseJSONPath(path string) ([]JSONStep, error) {
	if path == "" {
		return nil, errors.New("must not be empty")
	}
	invalid := fmt.Errorf("%q is not a valid path", path)
	var steps []JSONStep
	i := 0
	for i < len(path) {
		switch c := path[i]; {
		case c == '[':
			end := strings.IndexByte(path[i:], ']')
			if i+1 < len(path) && path[i+1] == '"' {
				// The closing quote is the first one not escaped.
				j := i + 2
				for j < len(path) && path[j] != '"' {
					if path[j] == '\\' {
						j++
					}
					j++
				}
				if j+1 >= len(path) || path[j+1] != ']' {
					return nil, invalid
				}
				key, ok := unescapeJSON(path[i+2 : j])
				if !ok {
					return nil, invalid
				}
				steps = append(steps, JSONStep{Key: key})
				i = j + 2
			} else {
				if end < 0 {
					return nil, invalid
				}
				digits := path[i+1 : i+end]
				n, err := strconv.ParseUint(digits, 10, 32)
				if err != nil {
					return nil, invalid
				}
				steps = append(steps, JSONStep{Index: uint32(n), IsIndex: true})
				i += end + 1
			}
			if i < len(path) && path[i] != '.' && path[i] != '[' {
				return nil, invalid
			}
		case c == '.' && i > 0:
			// After a key or a bracket: a key must follow.
			if i+1 == len(path) || path[i+1] == '[' {
				return nil, invalid
			}
			i++
			fallthrough
		default:
			if path[i] == '.' || path[i] == '$' {
				return nil, invalid
			}
			end := strings.IndexAny(path[i:], ".[")
			if end < 0 {
				end = len(path) - i
			}
			steps = append(steps, JSONStep{Key: path[i : i+end]})
			i += end
		}
	}
	return steps, nil
}

// unescapeJSON resolves the escapes of JSON string text s as nginx's
// ngx_json_unescape_string: surrogates must pair, other bytes pass.
func unescapeJSON(s string) (string, bool) {
	var b strings.Builder
	hex := func(h string) (rune, bool) {
		n, err := strconv.ParseUint(h, 16, 16)
		return rune(n), err == nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i == len(s) {
			return "", false
		}
		switch s[i] {
		case '"', '\\', '/':
			b.WriteByte(s[i])
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'u':
			if i+5 > len(s) {
				return "", false
			}
			r, ok := hex(s[i+1 : i+5])
			if !ok || (r >= 0xdc00 && r <= 0xdfff) {
				return "", false
			}
			i += 4
			if r >= 0xd800 && r <= 0xdbff {
				if i+7 > len(s) || s[i+1:i+3] != `\u` {
					return "", false
				}
				lo, ok := hex(s[i+3 : i+7])
				if !ok || lo < 0xdc00 || lo > 0xdfff {
					return "", false
				}
				r = 0x10000 + (r-0xd800)<<10 + (lo - 0xdc00)
				i += 6
			}
			b.WriteRune(r)
		default:
			return "", false
		}
	}
	return b.String(), true
}

// ParseNetwork parses a CIDR or a single address, masked.
func ParseNetwork(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

// ParseRange parses an nginx geo range, "start-end" IPv4 addresses with
// start not after end.
func ParseRange(s string) (netip.Addr, netip.Addr, bool) {
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return netip.Addr{}, netip.Addr{}, false
	}
	lo, err1 := netip.ParseAddr(a)
	hi, err2 := netip.ParseAddr(b)
	if err1 != nil || err2 != nil || !lo.Is4() || !hi.Is4() || hi.Less(lo) {
		return netip.Addr{}, netip.Addr{}, false
	}
	return lo, hi, true
}

// geoRanges checks ranges as nginx ngx_http_geo_add_range adds them, one
// 64k block at a time: per block the disjoint pieces in order. A range
// equal to a piece or inside one is fine (it replaces or splits it); any
// other overlap is nginx's error.
type geoRanges map[uint32][][2]uint32

// blocks calls f with each block of lo..hi and the part in it.
func blocks(lo, hi uint32, f func(h, s, e uint32) bool) bool {
	for n := lo; ; n = (n + 0x10000) &^ 0xffff {
		h, s, e := n>>16, n&0xffff, uint32(0xffff)
		if n|0xffff > hi {
			e = hi & 0xffff
		}
		if !f(h, s, e) {
			return false
		}
		if h == 0xffff || (n+0x10000)&^0xffff > hi {
			return true
		}
	}
}

func (g geoRanges) add(lo, hi uint32) bool {
	return blocks(lo, hi, func(h, s, e uint32) bool {
		l := g[h]
		for i := len(l) - 1; i >= 0; i-- {
			r := l[i]
			if e < r[0] {
				continue
			}
			switch {
			case s > r[1]:
				l = slices.Insert(l, i+1, [2]uint32{s, e})
			case s == r[0] && e == r[1]:
			case s > r[0] && e < r[1]:
				l[i][1] = s - 1
				l = slices.Insert(l, i+1, [2]uint32{s, e}, [2]uint32{e + 1, r[1]})
			case s == r[0] && e < r[1]:
				l[i] = [2]uint32{s, e}
				l = slices.Insert(l, i+1, [2]uint32{e + 1, r[1]})
			case s > r[0] && e == r[1]:
				l[i][1] = s - 1
				l = slices.Insert(l, i+1, [2]uint32{s, e})
			default:
				return false
			}
			g[h] = l
			return true
		}
		g[h] = slices.Insert(l, 0, [2]uint32{s, e})
		return true
	})
}

func (g geoRanges) remove(lo, hi uint32) {
	blocks(lo, hi, func(h, s, e uint32) bool {
		if i := slices.Index(g[h], [2]uint32{s, e}); i >= 0 {
			g[h] = slices.Delete(g[h], i, i+1)
		}
		return true
	})
}

// ParsePercent parses "20%" or "0.25%" into basis points, two decimals as
// nginx split_clients.
func ParsePercent(s string) (uint32, bool) {
	n, ok := strings.CutSuffix(s, "%")
	if !ok || n == "" {
		return 0, false
	}
	whole, frac, _ := strings.Cut(n, ".")
	if len(frac) > 2 || whole == "" {
		return 0, false
	}
	frac += strings.Repeat("0", 2-len(frac))
	w, err1 := strconv.ParseUint(whole, 10, 32)
	f, err2 := strconv.ParseUint(frac, 10, 32)
	if err1 != nil || err2 != nil || w > 100 {
		return 0, false
	}
	return uint32(w*100 + f), true
}

func quotedList(ts []PolicyType) string {
	q := make([]string, len(ts))
	for i, t := range ts {
		q[i] = strconv.Quote(string(t))
	}
	return strings.Join(q, ", ")
}

func checkLimitStatus(es *FieldErrors, path string, s uint32) {
	if s != 0 && (s < 400 || s > 599) {
		es.add(path, "must be 400-599")
	}
}

// httpURL reports whether s is an absolute http or https URL with a host.
func httpURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil && u.Fragment == ""
}

// checkJWKS reports whether s is a JSON Web Key Set or a single key.
func checkJWKS(s string) error {
	var set struct {
		Keys []map[string]any `json:"keys"`
		Kty  string           `json:"kty"`
	}
	if err := json.Unmarshal([]byte(s), &set); err != nil {
		return fmt.Errorf("is not JSON: %v", err)
	}
	if len(set.Keys) == 0 && set.Kty == "" {
		return errors.New("has no keys")
	}
	for i, k := range set.Keys {
		if _, ok := k["kty"].(string); !ok {
			return fmt.Errorf("keys[%d] has no kty", i)
		}
	}
	return nil
}

func checkOneLine(es *FieldErrors, path, v string) {
	if strings.ContainsAny(v, "\r\n\x00") {
		es.add(path, "must be one line")
	}
}

func validCIDR(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

func knownPasswordHash(h string) bool {
	for _, p := range []string{"$2a$", "$2b$", "$2y$", "$apr1$", "$1$", "$5$", "$6$", "$argon2id$", "{SHA}", "{SSHA}", "{SCRYPT}", "{PLAIN}"} {
		if strings.HasPrefix(h, p) && len(h) > len(p) {
			return true
		}
	}
	return false
}

// ParseRate parses an nginx rate, "Nr/s" or "Nr/m", into requests per 1000
// seconds.
func ParseRate(s string) (uint64, error) {
	n, unit, ok := strings.Cut(s, "r/")
	v, err := strconv.ParseUint(n, 10, 32)
	if !ok || err != nil || v == 0 {
		return 0, fmt.Errorf("must be a rate such as \"10r/s\" or \"30r/m\"")
	}
	switch unit {
	case "s":
		return v * 1000, nil
	case "m":
		return v * 1000 / 60, nil
	}
	return 0, fmt.Errorf("must be a rate such as \"10r/s\" or \"30r/m\"")
}

func (b *SocketBuffers) validate(es *FieldErrors, path string) {
	if b == nil {
		return
	}
	for name, v := range map[string]string{"rcvbuf": b.Rcvbuf, "sndbuf": b.Sndbuf} {
		if v == "" {
			continue
		}
		if n, err := ParseSize(v); err != nil || n == 0 || n > math.MaxInt32 {
			es.add(path+"."+name, "must be a size from 1 to 2g")
		}
	}
}

// ParseSize parses an nginx size: bytes, or with a k or m suffix.
func ParseSize(s string) (uint64, error) {
	mult := uint64(1)
	switch {
	case strings.HasSuffix(s, "k"), strings.HasSuffix(s, "K"):
		mult, s = 1024, s[:len(s)-1]
	case strings.HasSuffix(s, "m"), strings.HasSuffix(s, "M"):
		mult, s = 1024*1024, s[:len(s)-1]
	case strings.HasSuffix(s, "g"), strings.HasSuffix(s, "G"):
		mult, s = 1024*1024*1024, s[:len(s)-1]
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v > math.MaxUint64/mult {
		return 0, fmt.Errorf("bad size %q", s)
	}
	return v * mult, nil
}

var headerNameRE = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// Headers a policy may not change: framing and connection management are the
// proxy's.
// ReservedHeaders are hop-by-hop and framing headers the proxy sets itself.
var ReservedHeaders = []string{"connection", "content-length", "transfer-encoding", "keep-alive", "upgrade", "te", "trailer", "proxy-connection"}

func checkJWTRule(es *FieldErrors, path string, r JWTRule) {
	if r.JWKS != "" {
		if err := checkJWKS(r.JWKS); err != nil {
			es.add(path+".jwks", "%s", err)
		}
	}
	if r.JWKSURL != "" && !httpURL(r.JWKSURL) {
		es.add(path+".jwksUrl", "must be an http or https URL")
	}
	checkDuration(es, path+".keyCache", r.KeyCache)
	checkDuration(es, path+".leeway", r.Leeway)
	for i, h := range r.Headers {
		checkHeaderName(es, fmt.Sprintf("%s.headers[%d].name", path, i), h.Name)
	}
	if r.PayloadHeader != "" {
		checkHeaderName(es, path+".payloadHeader", r.PayloadHeader)
	}
	for i, h := range r.ClaimHeaders {
		checkHeaderName(es, fmt.Sprintf("%s.claimHeaders[%d].header", path, i), h.Header)
		if h.Claim == "" {
			es.add(fmt.Sprintf("%s.claimHeaders[%d].claim", path, i), "is required")
		}
	}
}

func checkHeaderName(es *FieldErrors, path, name string) {
	switch {
	case !headerNameRE.MatchString(name):
		es.add(path, "must be a header name")
	case slices.Contains(ReservedHeaders, strings.ToLower(name)):
		es.add(path, "%q is managed by the proxy", name)
	}
}

func checkHeaderValue(es *FieldErrors, path, v string) {
	if strings.ContainsAny(v, "\r\n\x00") {
		es.add(path, "must not contain CR, LF or NUL")
	}
}

// Check tells what the proxy would refuse.
func (o *HeaderOps) Check() error {
	es := &FieldErrors{}
	o.validate(es, "headers")
	return es.Err()
}

func (o *HeaderOps) validate(es *FieldErrors, path string) {
	for _, name := range slices.Sorted(maps.Keys(o.Set)) {
		p := fmt.Sprintf("%s.set[%s]", path, name)
		checkHeaderName(es, p, name)
		checkHeaderValue(es, p, o.Set[name])
	}
	for i, h := range o.Add {
		p := fmt.Sprintf("%s.add[%d]", path, i)
		checkHeaderName(es, p+".name", h.Name)
		checkHeaderValue(es, p+".value", h.Value)
		if h.When != "" && h.When != HeaderAbsent && h.When != HeaderPresent {
			es.add(p+".when", "must be %q or %q", HeaderAbsent, HeaderPresent)
		}
	}
	for i, n := range o.Remove {
		checkHeaderName(es, fmt.Sprintf("%s.remove[%d]", path, i), n)
	}
}

func (h HostMatch) validate(es *FieldErrors, p string) {
	switch h.Type {
	case HostExact:
		// "" is nginx's empty server_name: requests without a Host.
		if h.Value != "" && !IsHostname(h.Value) {
			es.add(p+".value", "must be a lowercase hostname or empty")
		}
	case HostWildcard:
		if !isWildcard(h.Value) {
			es.add(p+".value", `must be "*.name", "name.*" or ".name" with a lowercase hostname`)
		}
	case HostRegex:
		// The pattern grammar is PCRE2's; the proxy checks it when it
		// loads the snapshot.
		if h.Value == "" {
			es.add(p+".value", "must not be empty")
		}
	default:
		es.add(p+".type", "must be %q, %q or %q", HostExact, HostWildcard, HostRegex)
	}
}

// isDestination accepts ip:port and ip/bits:port, IPv6 addresses in
// brackets.
func isDestination(d string) bool {
	if _, err := netip.ParseAddrPort(d); err == nil {
		return true
	}
	net, port, ok := cutLast(d, ":")
	ip, bits, block := strings.Cut(net, "/")
	if !ok || !block {
		return false
	}
	if a, err := netip.ParseAddrPort(ip + ":" + port); err != nil || a.Addr().Zone() != "" {
		return false
	}
	_, err := netip.ParsePrefix(strings.Trim(ip, "[]") + "/" + bits)
	return err == nil
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func (s *SiteSpec) validate(es *FieldErrors) {
	if len(s.Listeners) == 0 {
		es.add("spec.listeners", "at least one listener is required")
	}
	checkIDs(es, "spec.listeners", s.Listeners)
	for i, h := range s.Hostnames {
		h.validate(es, fmt.Sprintf("spec.hostnames[%d]", i))
	}
	for i, d := range s.Destinations {
		if !isDestination(d) {
			es.add(fmt.Sprintf("spec.destinations[%d]", i), "must be ip:port or ip/bits:port")
		}
	}
	if s.SourceNamespace != "" && len(s.Destinations) == 0 {
		es.add("spec.sourceNamespace", "requires destinations")
	}
	checkIDs(es, "spec.connectionPolicies", s.ConnectionPolicies)
	s.RequestHead.validate(es, "spec.requestHead")
	s.LocalReplies.validate(es, "spec.localReplies")
	s.ProxyStatus.validate(es, "spec.proxyStatus")
	s.IstioMetrics.validate(es, "spec.istioMetrics")
	checkIDs(es, "spec.routes", s.Routes)
	checkIDs(es, "spec.moreAccessLogs", s.MoreAccessLogs)
	checkRewrites(es, "spec.rewrite", s.Rewrite)
	checkNoIfRoutes(es, "spec.rewrite", s.Rewrite)
	if s.Return != nil {
		s.Return.validate(es, "spec.return")
	}
	checkErrorPages(es, "spec.errorPages", s.ErrorPages)
	checkIDs(es, "spec.certificates", s.Certificates)
	checkIDs(es, "spec.policies", s.Policies)
	// A service may be asked twice, around another one.
	for i, id := range s.PreRouting {
		if id == "" {
			es.add(fmt.Sprintf("spec.preRouting[%d]", i), "must not be empty")
		}
	}
	s.HTTP.validate(es, "spec.http")
	for i, t := range s.BodyEarlyRead {
		if t == "" {
			es.add(fmt.Sprintf("spec.bodyEarlyRead[%d]", i), "must not be empty")
		}
	}
}

func (h *HTTPSettings) validate(es *FieldErrors, path string) {
	if h == nil {
		return
	}
	if v := h.MaxBodySize; v != "" {
		if _, err := ParseSize(v); err != nil {
			es.add(path+".maxBodySize", "must be a size such as \"1m\"")
		}
	}
	checkDuration(es, path+".bodyTimeout", h.BodyTimeout)
	checkDuration(es, path+".sendTimeout", h.SendTimeout)
	checkDuration(es, path+".flushTimeout", h.FlushTimeout)
	checkDuration(es, path+".authDelay", h.AuthDelay)
	if err := CheckExpires(h.Expires); err != "" {
		es.add(path+".expires", "%s", err)
	}
	if h.KeepaliveTimeout != "0s" && h.KeepaliveTimeout != "0" {
		checkDuration(es, path+".keepaliveTimeout", h.KeepaliveTimeout)
	}
	if v := h.KeepaliveHeader; v != "" {
		if d, err := time.ParseDuration(v); err != nil || d <= 0 || d%time.Second != 0 || d > time.Duration(math.MaxUint32)*time.Second {
			es.add(path+".keepaliveHeader", "must be a whole number of seconds such as \"60s\"")
		}
	}
	checkDuration(es, path+".keepaliveTime", h.KeepaliveTime)
	checkDuration(es, path+".lingeringTime", h.LingeringTime)
	checkDuration(es, path+".lingeringTimeout", h.LingeringTimeout)
	checkDuration(es, path+".keepaliveMinTimeout", h.KeepaliveMinTimeout)
	switch h.LingeringClose {
	case "", "on", "off", "always":
	default:
		es.add(path+".lingeringClose", "must be on, off or always")
	}
	if p := h.PostAction; p != nil {
		switch {
		case (p.URI == "") == (p.Route == ""):
			es.add(path+".postAction", "exactly one of uri or route")
		case p.URI != "" && !strings.HasPrefix(p.URI, "/"):
			es.add(path+".postAction.uri", "must start with /")
		}
	}
	for i, t := range h.EarlyHints {
		if t == "" {
			es.add(fmt.Sprintf("%s.earlyHints[%d]", path, i), "must not be empty")
		}
	}
	switch h.BodyInFile {
	case "", "on", "clean", "off":
	default:
		es.add(path+".bodyInFile", "must be on, clean or off")
	}
	if d := h.DisableSymlinks; d != nil {
		switch d.Mode {
		case "on", "if_not_owner":
		case "off":
			if d.From != "" {
				es.add(path+".disableSymlinks.from", "is not used with off")
			}
		default:
			es.add(path+".disableSymlinks.mode", "must be on, if_not_owner or off")
		}
	}
	if r := h.ValidReferers; r != nil {
		r.validate(es, path+".validReferers")
	}
	if b := h.Browsers; b != nil {
		for i, m := range b.Modern {
			p := fmt.Sprintf("%s.browsers.modern[%d]", path, i)
			if !slices.Contains(BrowserNames, m.Name) {
				es.add(p+".name", "must be opera, msie, gecko, safari or konqueror")
			}
			if v, ok := BrowserVersion(m.Version); !ok || v > math.MaxUint32 {
				es.add(p+".version", "must be a version such as \"9.0\"")
			}
		}
		for i, a := range b.Ancient {
			if a == "" {
				es.add(fmt.Sprintf("%s.browsers.ancient[%d]", path, i), "must not be empty")
			}
			checkOneLine(es, fmt.Sprintf("%s.browsers.ancient[%d]", path, i), a)
		}
		if b.ModernValue != nil {
			checkOneLine(es, path+".browsers.modernValue", *b.ModernValue)
		}
		if b.AncientValue != nil {
			checkOneLine(es, path+".browsers.ancientValue", *b.AncientValue)
		}
	}
	if l := h.SecureLink; l != nil {
		if l.Secret != "" && (l.Link != "" || l.MD5 != "") {
			es.add(path+".secureLink.secret", "cannot be mixed with link and md5")
		}
	}
	for i, b := range h.KeepaliveDisable {
		switch b {
		case "none", "msie6", "safari":
			if b == "none" && len(h.KeepaliveDisable) > 1 {
				es.add(fmt.Sprintf("%s.keepaliveDisable[%d]", path, i), "none stands alone")
			}
		default:
			es.add(fmt.Sprintf("%s.keepaliveDisable[%d]", path, i), "must be none, msie6 or safari")
		}
	}
	switch h.ServerTokens {
	case "", "on", "off", "build":
	default:
		es.add(path+".serverTokens", "must be on, off or build")
	}
	switch h.IfModifiedSince {
	case "", "off", "exact", "before":
	default:
		es.add(path+".ifModifiedSince", "must be off, exact or before")
	}
	if h.DefaultType != "" && !mediaTypeRE.MatchString(h.DefaultType) {
		es.add(path+".defaultType", "must be a media type")
	}
	for ext, t := range h.Types {
		if ext == "" || strings.ContainsAny(ext, "/. \t") || ext != strings.ToLower(ext) {
			es.add(fmt.Sprintf("%s.types[%s]", path, ext), "must be a lowercase extension without a dot")
		}
		if !mediaTypeRE.MatchString(t) {
			es.add(fmt.Sprintf("%s.types[%s]", path, ext), "must be a media type")
		}
	}
}

// mediaTypeRE is a type/subtype with optional parameters.
var mediaTypeRE = regexp.MustCompile(`^[!#$%&'*+.^_\x60|~0-9A-Za-z-]+/[!#$%&'*+.^_\x60|~0-9A-Za-z-]+(;.*)?$`)

func (h *RequestHead) validate(es *FieldErrors, path string) {
	if h == nil {
		return
	}
	for _, f := range []struct{ name, v string }{{"bufferSize", h.BufferSize}, {"maxSize", h.MaxSize}, {"lineSize", h.LineSize}} {
		if f.v == "" {
			continue
		}
		if n, err := ParseSize(f.v); err != nil || n == 0 || n > math.MaxUint32 {
			es.add(path+"."+f.name, "must be a size such as \"8k\"")
		}
	}
	checkDuration(es, path+".timeout", h.Timeout)
	checkDuration(es, path+".requestTimeout", h.RequestTimeout)
	switch h.EscapedSlashes {
	case "", "decode", "redirect", "reject":
	default:
		es.add(path+".escapedSlashes", "must be \"decode\", \"redirect\" or \"reject\"")
	}
	if strings.ContainsFunc(h.ForwardedClientCertBy, func(r rune) bool { return r <= ' ' || r >= 0x7f || strings.ContainsRune(`;,="`, r) }) {
		es.add(path+".forwardedClientCertBy", "must be a URI without spaces, quotes, \";\", \",\" and \"=\"")
	}
	if h.KeepClientCertExpr != "" {
		if err := CheckAuthExpr(h.KeepClientCertExpr); err != nil {
			es.add(path+".keepClientCertExpr", "%v", err)
		}
	}
	switch h.Scheme {
	case "", "http", "https":
	default:
		es.add(path+".scheme", "must be \"http\" or \"https\"")
	}
	for i := range h.EarlyHeaders {
		h.EarlyHeaders[i].validate(es, fmt.Sprintf("%s.earlyHeaders[%d]", path, i))
	}
	switch h.StripHostPort {
	case "", "any", "matching":
	default:
		es.add(path+".stripHostPort", "must be \"any\" or \"matching\"")
	}
}

func checkRewrites(es *FieldErrors, path string, rs []Rewrite) {
	for i, r := range rs {
		p := fmt.Sprintf("%s[%d]", path, i)
		steps := 0
		for _, set := range []bool{r.If != nil, r.Set != nil, r.Break, r.Return != nil} {
			if set {
				steps++
			}
		}
		rule := r.Regex != "" || r.Replacement != "" || r.Flag != ""
		switch {
		case steps > 1 || steps == 1 && rule:
			es.add(p, "must be a rewrite (regex, replacement, flag) or one of if, set, break and return")
			continue
		case r.If != nil:
			checkRewriteIf(es, p+".if", r.If)
			continue
		case r.Set != nil:
			if !variableRE.MatchString(r.Set.Variable) {
				es.add(p+".set.variable", "must be 1-63 lowercase letters, digits or '_'")
			}
			// Several lines are fine, as in nginx: a header value drops CR
			// and LF, a log escapes them and a body takes them as written.
			continue
		case r.Return != nil:
			r.Return.validate(es, p+".return")
			continue
		case r.Break:
			continue
		}
		// PCRE2 grammar is checked by the proxy when it loads the snapshot.
		if r.Regex == "" {
			es.add(p+".regex", "must not be empty")
		}
		if r.Replacement == "" {
			es.add(p+".replacement", "must not be empty")
		}
		switch r.Flag {
		case RewriteNext, RewriteLast, RewriteBreak, RewriteRedirect, RewritePermanent:
		default:
			es.add(p+".flag", "must be empty, %q, %q, %q or %q", RewriteLast, RewriteBreak, RewriteRedirect, RewritePermanent)
		}
	}
}

func checkRewriteIf(es *FieldErrors, path string, c *RewriteIf) {
	if c.Value == "" {
		es.add(path+".value", "must not be empty")
	}
	checkOneLine(es, path+".value", c.Value)
	switch c.Op {
	case IfTrue, IfFile, IfNoFile, IfDir, IfNoDir, IfExists, IfNoExists, IfExec, IfNoExec:
		if c.Operand != "" {
			es.add(path+".operand", "must be empty for op %q", c.Op)
		}
	case IfEqual, IfNotEqual:
		checkOneLine(es, path+".operand", c.Operand)
	case IfRegex, IfRegexCI, IfNoRegex, IfNoRegexCI:
		if c.Operand == "" {
			es.add(path+".operand", "must not be empty")
		}
	default:
		es.add(path+".op", "must be empty, =, !=, ~, ~*, !~, !~*, -f, !-f, -d, !-d, -e, !-e, -x or !-x")
	}
	checkRewrites(es, path+".then", c.Then)
}

// checkNoIfRoutes rejects if blocks with settings (RewriteIf.Route), which
// only a route's rewrites may have.
func checkNoIfRoutes(es *FieldErrors, path string, rs []Rewrite) {
	for i, r := range rs {
		if r.If == nil {
			continue
		}
		p := fmt.Sprintf("%s[%d].if", path, i)
		if r.If.Route != "" {
			es.add(p+".route", "only in a route's rewrite")
		}
		checkNoIfRoutes(es, p+".then", r.If.Then)
	}
}

func checkErrorPages(es *FieldErrors, path string, eps []ErrorPage) {
	for i, e := range eps {
		p := fmt.Sprintf("%s[%d]", path, i)
		if len(e.Codes) == 0 {
			es.add(p+".codes", "at least one code is required")
		}
		for j, c := range e.Codes {
			// nginx error_page accepts 300-599.
			if c < 300 || c > 599 {
				es.add(fmt.Sprintf("%s.codes[%d]", p, j), "must be 300-599")
			}
		}
		switch {
		case (e.URI == "") == (e.Route == ""):
			es.add(p, "exactly one of uri and route is required")
		case e.URI != "" && !isTarget(e.URI):
			es.add(p+".uri", "must start with '/', '$', \"http://\" or \"https://\"")
		}
		if e.Status != nil && *e.Status != 0 && (*e.Status < 100 || *e.Status > 999) {
			es.add(p+".status", "must be 0 or 100-999")
		}
	}
}

// isTarget accepts a path, an absolute http(s) URL, or a template whose
// first variable supplies either.
func isTarget(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "$") ||
		strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func (r *ReturnAction) validate(es *FieldErrors, path string) {
	if r.Status > 999 {
		es.add(path+".status", "must be 0-999")
	}
	if isRedirect(r.Status) && r.Text == "" {
		es.add(path+".text", "is required for a redirect")
	}
}

func isRedirect(status uint32) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

func checkIDs(es *FieldErrors, path string, ids []string) {
	seen := make(map[string]bool, len(ids))
	for i, id := range ids {
		switch {
		case id == "":
			es.add(fmt.Sprintf("%s[%d]", path, i), "must not be empty")
		case seen[id]:
			es.add(fmt.Sprintf("%s[%d]", path, i), "duplicate %q", id)
		}
		seen[id] = true
	}
}

func (s *RouteSpec) validate(es *FieldErrors) {
	p := s.Match.Path
	switch p.Type {
	case PathExact, PathPrefix, PathPrefixPriority:
		if !strings.HasPrefix(p.Value, "/") {
			es.add("spec.match.path.value", "must start with '/'")
		}
	case PathRegex, PathRegexCI:
		// PCRE2 grammar is checked by the proxy when it loads the snapshot.
		if p.Value == "" {
			es.add("spec.match.path.value", "must not be empty")
		}
	default:
		es.add("spec.match.path.type", "must be one of %q, %q, %q, %q, %q",
			PathExact, PathPrefix, PathPrefixPriority, PathRegex, PathRegexCI)
	}

	s.Match.validateConditions(es)
	checkRewrites(es, "spec.rewrite", s.Rewrite)
	checkIDs(es, "spec.children", s.Children)
	if len(s.Children) > 0 && p.Type != PathPrefix && p.Type != PathPrefixPriority {
		es.add("spec.children", "only prefix and prefixPriority routes can have children")
	}
	checkErrorPages(es, "spec.errorPages", s.ErrorPages)
	checkIDs(es, "spec.policies", s.Policies)
	s.HTTP.validate(es, "spec.http")
	if f := s.Fault; f != nil {
		if f.Delay == nil && f.Abort == nil {
			es.add("spec.fault", "needs delay or abort")
		}
		if d := f.Delay; d != nil {
			if d.Duration == "" {
				es.add("spec.fault.delay.duration", "is required")
			}
			checkDuration(es, "spec.fault.delay.duration", d.Duration)
			if _, ok := ParsePercent(d.Percent); d.Percent != "" && !ok {
				es.add("spec.fault.delay.percent", "must be a percentage such as 20%% or 0.5%%")
			}
		}
		if a := f.Abort; a != nil {
			if a.Status < 400 || a.Status > 599 {
				es.add("spec.fault.abort.status", "must be 400 to 599")
			}
			if _, ok := ParsePercent(a.Percent); a.Percent != "" && !ok {
				es.add("spec.fault.abort.percent", "must be a percentage such as 20%% or 0.5%%")
			}
		}
	}
	if m := s.Mirror; m != nil {
		if len(m.URIs) == 0 && len(m.Routes) == 0 {
			es.add("spec.mirror", "at least one path or route is required")
		}
		for i, mr := range m.Routes {
			p := fmt.Sprintf("spec.mirror.routes[%d]", i)
			if mr.Route == "" {
				es.add(p+".route", "must not be empty")
			}
			if _, ok := ParsePercent(mr.Percent); mr.Percent != "" && !ok {
				es.add(p+".percent", "must be a percentage such as 20%% or 0.5%%")
			}
		}
		for i, u := range m.URIs {
			p := fmt.Sprintf("spec.mirror.uris[%d]", i)
			if u == "" {
				es.add(p, "must not be empty")
			}
			checkPath(es, p, u)
		}
	}

	if l := s.LimitExcept; l != nil {
		if len(l.Methods) == 0 {
			es.add("spec.limitExcept.methods", "at least one method is required")
		}
		for i, m := range l.Methods {
			if !methodRE.MatchString(m) {
				es.add(fmt.Sprintf("spec.limitExcept.methods[%d]", i), "must be an uppercase method name")
			}
		}
	}

	a := s.Action
	for _, o := range []struct {
		t   ActionType
		set bool
	}{
		{ActionStatic, a.Static != nil}, {ActionProxy, a.Proxy != nil}, {ActionReturn, a.Return != nil},
		{ActionGateway, a.Gateway != nil}, {ActionMemcached, a.Memcached != nil}, {ActionGrpc, a.Grpc != nil},
		{ActionTunnel, a.Tunnel != nil},
	} {
		if o.set && o.t != a.Type {
			es.add("spec.action."+string(o.t), "must be empty when type is %q", a.Type)
		}
	}
	switch a.Type {
	case ActionStatic:
		if a.Static == nil {
			es.add("spec.action.static", "is required when type is %q", a.Type)
			return
		}
		if !strings.HasPrefix(a.Static.Root, "/") {
			es.add("spec.action.static.root", "must be an absolute path")
		}
		if a.Static.Alias && s.Match.Path.Type == "" {
			es.add("spec.action.static.alias", "needs a path match")
		}
		for i, idx := range a.Static.Index {
			if idx == "" || strings.Contains(idx, "/") {
				es.add(fmt.Sprintf("spec.action.static.index[%d]", i), "must be a file name")
			}
		}
		if t := a.Static.TryFiles; t != nil {
			t.validate(es, "spec.action.static.tryFiles")
		}
		if v := a.Static.Slashes; v != "" && v != SlashesCanonical && v != SlashesAny {
			es.add("spec.action.static.slashes", "must be canonical or any")
		}
		if ai := a.Static.Autoindex; ai != nil {
			switch ai.Format {
			case "", AutoindexHTML, AutoindexJSON, AutoindexJSONP, AutoindexXML:
			default:
				es.add("spec.action.static.autoindex.format", "must be html, json, jsonp or xml")
			}
		}
		if m := a.Static.MP4; m != nil {
			for _, f := range []struct{ field, v string }{{"bufferSize", m.BufferSize}, {"maxBufferSize", m.MaxBufferSize}} {
				if f.v == "" {
					continue
				}
				if n, err := ParseSize(f.v); err != nil || n == 0 || n > math.MaxUint32 {
					es.add("spec.action.static.mp4."+f.field, "must be a size from 1 to 4g-1, such as 512k")
				}
			}
		}
		if d := a.Static.DAV; d != nil {
			if len(d.Methods) == 0 {
				es.add("spec.action.static.dav.methods", "at least one method is required")
			}
			for i, m := range d.Methods {
				if !slices.Contains(DAVMethods, m) {
					es.add(fmt.Sprintf("spec.action.static.dav.methods[%d]", i), "must be one of %s", strings.Join(DAVMethods, ", "))
				}
			}
			if d.Access != "" {
				if v, err := strconv.ParseUint(d.Access, 8, 32); err != nil || v > 0o777 {
					es.add("spec.action.static.dav.access", "must be octal permission bits such as 0644")
				}
			}
		}
	case ActionProxy:
		if a.Proxy == nil {
			es.add("spec.action.proxy", "is required when type is %q", a.Type)
			return
		}
		a.Proxy.validate(es, "spec.action.proxy")
	case ActionGrpc:
		if a.Grpc == nil {
			es.add("spec.action.grpc", "is required when type is %q", a.Type)
			return
		}
		a.Grpc.validate(es, "spec.action.grpc")
		if t := a.Grpc.Transcoder; t != nil {
			t.validate(es, "spec.action.grpc.transcoder")
		}
		// Unlike a gateway's or memcached's its target may be per request.
		noTarget := a.Grpc.ProxyAction
		noTarget.Target = ""
		noTarget.onlyProxy(es, "spec.action.grpc")
		a.Grpc.onlyProxyOrGateway(es, "spec.action.grpc")
		if a.Grpc.LimitRate != "" {
			es.add("spec.action.grpc.limitRate", "is not supported for grpc")
		}
		if a.Grpc.Buffering != nil {
			es.add("spec.action.grpc.buffering", "is not supported for grpc")
		}
	case ActionTunnel:
		if a.Tunnel == nil {
			es.add("spec.action.tunnel", "is required when type is %q", a.Type)
			return
		}
		t := a.Tunnel
		t.validate(es, "spec.action.tunnel")
		t.onlyProxyOrGateway(es, "spec.action.tunnel")
		for _, f := range []struct {
			name string
			set  bool
		}{
			{"redirects", t.Redirects != nil}, {"cookies", t.Cookies != nil}, {"request", t.Request != nil},
			{"passTrailers", t.PassTrailers}, {"interceptErrors", t.InterceptErrors},
			{"passHeaders", len(t.PassHeaders) > 0}, {"hideHeaders", len(t.HideHeaders) > 0},
			{"limitRate", t.LimitRate != ""}, {"buffering", t.Buffering != nil},
		} {
			if f.set {
				es.add("spec.action.tunnel."+f.name, "is not supported for tunnel")
			}
		}
		if r := t.Retry; r != nil {
			for i, on := range r.On {
				if on != "error" && on != "timeout" {
					es.add(fmt.Sprintf("spec.action.tunnel.retry.on[%d]", i), "must be error or timeout for tunnel")
				}
			}
		}
	case ActionMemcached:
		if a.Memcached == nil {
			es.add("spec.action.memcached", "is required when type is %q", a.Type)
			return
		}
		a.Memcached.ProxyAction.validate(es, "spec.action.memcached")
		a.Memcached.onlyProxy(es, "spec.action.memcached")
		a.Memcached.onlyProxyOrGateway(es, "spec.action.memcached")
		if a.Memcached.InterceptErrors {
			es.add("spec.action.memcached.interceptErrors", "is not supported for memcached")
		}
		if len(a.Memcached.PassHeaders) > 0 {
			es.add("spec.action.memcached.passHeaders", "is not supported for memcached")
		}
		if a.Memcached.LimitRate != "" {
			es.add("spec.action.memcached.limitRate", "is not supported for memcached")
		}
		if a.Memcached.Buffering != nil {
			es.add("spec.action.memcached.buffering", "is not supported for memcached")
		}
		if len(a.Memcached.HideHeaders) > 0 {
			es.add("spec.action.memcached.hideHeaders", "is not supported for memcached")
		}
	case ActionGateway:
		if a.Gateway == nil {
			es.add("spec.action.gateway", "is required when type is %q", a.Type)
			return
		}
		a.Gateway.validate(es, "spec.action.gateway")
	case ActionStubStatus, ActionEmptyGif:
	case ActionReturn:
		if a.Return == nil {
			es.add("spec.action.return", "is required when type is %q", a.Type)
			return
		}
		a.Return.validate(es, "spec.action.return")
	default:
		es.add("spec.action.type", "must be one of %q, %q, %q, %q, %q, %q, %q, %q, %q",
			ActionStatic, ActionProxy, ActionReturn, ActionGateway, ActionMemcached, ActionGrpc, ActionStubStatus, ActionEmptyGif, ActionTunnel)
	}
}

func (p *ProxyAction) validate(es *FieldErrors, path string) {
	if p.Upstream == "" {
		es.add(path+".upstream", "is required")
	}
	checkOneLine(es, path+".target", p.Target)
	if p.Target != "" && p.Redirects != nil && p.Redirects.Default {
		es.add(path+".redirects.default", "cannot be used with a target")
	}
	p.Socket.validate(es, path+".socket")
	p.Store.validate(es, path+".store")
	t := p.Timeouts
	checkDuration(es, path+".timeouts.connect", t.Connect)
	checkDuration(es, path+".timeouts.send", t.Send)
	checkDuration(es, path+".timeouts.read", t.Read)
	checkDuration(es, path+".timeouts.response", t.Response)
	checkDuration(es, path+".timeouts.request", t.Request)
	if r := p.Retry; r != nil {
		for i, on := range r.On {
			if _, ok := RetryConditions[on]; !ok {
				es.add(fmt.Sprintf("%s.retry.on[%d]", path, i), "unknown condition %q", on)
			}
		}
		checkDuration(es, path+".retry.backoff", r.Backoff)
		checkDuration(es, path+".retry.maxBackoff", r.MaxBackoff)
		checkDuration(es, path+".retry.hedge", r.Hedge)
		if r.Backoff != "" && r.Tries == 0 {
			es.add(path+".retry.tries", "is required with backoff")
		}
		if r.MaxBackoff != "" && r.Backoff == "" {
			es.add(path+".retry.maxBackoff", "requires backoff")
		}
	}
	if r := p.Redirects; r != nil {
		if r.Off && (r.Default || len(r.Rules) > 0) {
			es.add(path+".redirects.off", "conflicts with default and rules")
		}
		checkHeaderRewrites(es, path+".redirects.rules", r.Rules)
	}
	for i, h := range p.PassHeaders {
		l := strings.ToLower(h)
		if !slices.Contains(PassableHeaders, l) && !(len(l) > len("x-accel-") && strings.HasPrefix(l, "x-accel-") && headerNameRE.MatchString(l)) {
			es.add(fmt.Sprintf("%s.passHeaders[%d]", path, i), "must be Date, Server, X-Pad or X-Accel-*, which are hidden by default")
		}
	}
	if p.LimitRate != "" {
		if n, err := ParseSize(p.LimitRate); err != nil || n == 0 {
			es.add(path+".limitRate", "must be a size such as \"100k\"")
		}
	}
	if p.BindTransparent && p.Bind == "" {
		es.add(path+".bindTransparent", "needs bind")
	}
	if p.Bind != "" && !strings.Contains(p.Bind, "$") {
		if _, err := netip.ParseAddr(p.Bind); err != nil {
			if _, err := netip.ParseAddrPort(p.Bind); err != nil {
				es.add(path+".bind", "must be an IP address, with an optional port, or a template")
			}
		}
	}
	checkDuration(es, path+".nextUpstreamTimeout", p.NextUpstreamTimeout)
	if r := p.Request; r != nil && r.Method != "" && !strings.Contains(r.Method, "$") && !headerNameRE.MatchString(r.Method) {
		es.add(path+".request.method", "must be an HTTP method or a template")
	}
	if c := p.Cookies; c != nil {
		checkHeaderRewrites(es, path+".cookies.domains", c.Domains)
		checkHeaderRewrites(es, path+".cookies.paths", c.Paths)
		for i, f := range c.Flags {
			fp := fmt.Sprintf("%s.cookies.flags[%d]", path, i)
			// An empty regex matches every cookie.
			if f.Cookie == "" && !f.Regex {
				es.add(fp+".cookie", "is required unless regex")
			}
			if len(f.Flags) == 0 {
				es.add(fp+".flags", "at least one flag is required")
			}
			for j, v := range f.Flags {
				if !strings.Contains(v, "$") && !slices.Contains(CookieFlagNames, strings.ToLower(v)) {
					es.add(fmt.Sprintf("%s.flags[%d]", fp, j), "must be one of %s", strings.Join(CookieFlagNames, ", "))
				}
			}
		}
	}
}

// CookieFlagNames are the values of CookieFlags.Flags.
var CookieFlagNames = []string{"secure", "nosecure", "httponly", "nohttponly", "samesite=strict", "samesite=lax", "samesite=none", "nosamesite"}

func checkHeaderRewrites(es *FieldErrors, path string, rs []HeaderRewrite) {
	for i, r := range rs {
		p := fmt.Sprintf("%s[%d]", path, i)
		switch r.Match {
		case "", RewritePrefix, RewriteRegex, RewriteRegexCI:
		default:
			es.add(p+".match", "must be %q, %q or %q", RewritePrefix, RewriteRegex, RewriteRegexCI)
		}
		// PCRE2 grammar is checked by the proxy when it loads the snapshot.
		if r.Pattern == "" {
			es.add(p+".pattern", "must not be empty")
		}
	}
}

// onlyProxy rejects the settings that only proxy actions have.
func (p *ProxyAction) onlyProxy(es *FieldErrors, path string) {
	if p.Target != "" {
		es.add(path+".target", "only for proxy actions")
	}
	if p.Redirects != nil {
		es.add(path+".redirects", "only for proxy actions")
	}
	if p.Cookies != nil {
		es.add(path+".cookies", "only for proxy actions")
	}
	if p.Request != nil {
		es.add(path+".request", "only for proxy actions")
	}
	if p.PassTrailers {
		es.add(path+".passTrailers", "only for proxy actions")
	}
}

// onlyProxyOrGateway rejects the settings grpc and memcached actions lack.
func (p *ProxyAction) onlyProxyOrGateway(es *FieldErrors, path string) {
	if p.Store != nil {
		es.add(path+".store", "only for proxy and gateway actions")
	}
}

func (s *UpstreamStore) validate(es *FieldErrors, path string) {
	if s == nil {
		return
	}
	if s.Path == "" {
		es.add(path+".path", "is required")
	}
	if s.Access != "" {
		if v, err := strconv.ParseUint(s.Access, 8, 32); err != nil || v > 0o777 {
			es.add(path+".access", "must be octal permission bits such as 0644")
		}
	}
}

// PassableHeaders are the upstream response headers the proxy hides by
// default, besides X-Accel-*.
var PassableHeaders = []string{"date", "server", "x-pad"}

// gatewayParamRE is a CGI-style param name.
var gatewayParamRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,255}$`)

func (g *GatewayAction) validate(es *FieldErrors, path string) {
	switch g.Protocol {
	case GatewayFastCGI, GatewayUwsgi, GatewaySCGI:
	default:
		es.add(path+".protocol", "must be one of %q, %q, %q", GatewayFastCGI, GatewayUwsgi, GatewaySCGI)
	}
	g.ProxyAction.validate(es, path)
	g.onlyProxy(es, path)
	if len(g.CatchStderr) > 0 && g.Protocol != GatewayFastCGI {
		es.add(path+".catchStderr", "only for fastcgi")
	}
	if g.UwsgiString != "" && g.Protocol != GatewayUwsgi {
		es.add(path+".uwsgiString", "only for uwsgi")
	}
	for i, s := range g.CatchStderr {
		if s == "" {
			es.add(fmt.Sprintf("%s.catchStderr[%d]", path, i), "must not be empty")
		}
	}
	for i, p := range g.Params {
		if !gatewayParamRE.MatchString(p.Name) {
			es.add(fmt.Sprintf("%s.params[%d].name", path, i), "must be letters, digits, '_', '.' or '-'")
		}
	}
	if g.DocumentRoot != "" && !strings.HasPrefix(g.DocumentRoot, "/") {
		es.add(path+".documentRoot", "must be an absolute path")
	}
	if strings.Contains(g.Index, "/") {
		es.add(path+".index", "must be a file name")
	}
	if g.SplitPathInfo != "" && strings.Count(g.SplitPathInfo, "(")-strings.Count(g.SplitPathInfo, `\(`) < 2 {
		es.add(path+".splitPathInfo", "needs two groups: the script name and the path info")
	}
}

func (t *TryFiles) validate(es *FieldErrors, path string) {
	if len(t.Files) == 0 {
		es.add(path+".files", "at least one file is required")
	}
	for i, f := range t.Files {
		if f == "" {
			es.add(fmt.Sprintf("%s.files[%d]", path, i), "must not be empty")
		}
	}
	n := 0
	for _, ok := range []bool{t.URI != "", t.Status != 0, t.Route != ""} {
		if ok {
			n++
		}
	}
	switch {
	case n != 1:
		es.add(path, "exactly one of uri, status and route is required")
	case t.URI != "" && !strings.HasPrefix(t.URI, "/") && !strings.HasPrefix(t.URI, "$"):
		es.add(path+".uri", "must start with '/' or '$'")
	case t.Status != 0 && (t.Status < 100 || t.Status > 999):
		es.add(path+".status", "must be 100-999")
	}
}

func (d *Discovery) validate(es *FieldErrors) {
	switch d.Provider {
	case DiscoveryDocker:
		if d.Endpoint != "" && !strings.HasPrefix(d.Endpoint, "unix:///") && !httpURL(d.Endpoint) {
			es.add("spec.discovery.endpoint", "must be unix:///path or an http or https URL")
		}
		if _, err := strconv.ParseUint(d.Port, 10, 16); err != nil || d.Port == "0" {
			es.add("spec.discovery.port", "must be the container port")
		}
		if len(d.Selector) == 0 {
			es.add("spec.discovery.selector", "at least one label is required")
		}
	case DiscoveryKubernetes:
		if d.Endpoint != "" && !httpURL(d.Endpoint) {
			es.add("spec.discovery.endpoint", "must be an http or https URL")
		}
		if len(d.Selector) == 0 || strings.Count(d.Selector[0], "/") != 1 || strings.HasPrefix(d.Selector[0], "/") || strings.HasSuffix(d.Selector[0], "/") {
			es.add("spec.discovery.selector", "must start with namespace/service")
		} else if slices.ContainsFunc(d.Selector[1:], func(l string) bool { return strings.Index(l, "=") < 1 || strings.Contains(l, ",") }) {
			es.add("spec.discovery.selector", "pod labels after namespace/service must be key=value")
		}
	case DiscoveryConsul:
		if d.Endpoint != "" && !httpURL(d.Endpoint) {
			es.add("spec.discovery.endpoint", "must be an http or https URL")
		}
		if len(d.Selector) != 1 || d.Selector[0] == "" {
			es.add("spec.discovery.selector", "must be one service name")
		}
		if d.Port != "" {
			if _, err := strconv.ParseUint(d.Port, 10, 16); err != nil || d.Port == "0" {
				es.add("spec.discovery.port", "must be a port number")
			}
		}
	default:
		es.add("spec.discovery.provider", "must be %q, %q or %q", DiscoveryDocker, DiscoveryKubernetes, DiscoveryConsul)
	}
	if d.Provider != DiscoveryDocker && d.Network != "" {
		es.add("spec.discovery.network", "is only for docker")
	}
	if d.Provider == DiscoveryDocker && (d.Tag != "" || d.Token != "") {
		es.add("spec.discovery.tag", "tag and token are not for docker")
	}
	for i, s := range d.Selector {
		checkOneLine(es, fmt.Sprintf("spec.discovery.selector[%d]", i), s)
	}
	checkOneLine(es, "spec.discovery.token", d.Token)
	checkDuration(es, "spec.discovery.interval", d.Interval)
}

// hostLabelRE is one label of a DNS host name.
var hostLabelRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// nameServer reports whether s names a name server as nginx resolver
// does: an IP address or a host name, with an optional port. The proxy
// looks a host name up with the system resolver.
func nameServer(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParseAddrPort(s); err == nil {
		return true
	}
	host := s
	if h, p, ok := strings.Cut(s, ":"); ok {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return false
		}
		host = h
	}
	if host == "" || len(host) > 253 {
		return false
	}
	for l := range strings.SplitSeq(host, ".") {
		if !hostLabelRE.MatchString(l) {
			return false
		}
	}
	return true
}

func (r *Resolver) validate(es *FieldErrors, path string) {
	if r == nil {
		return
	}
	if len(r.Servers) == 0 {
		es.add(path+".servers", "at least one is required")
	}
	for i, a := range r.Servers {
		if !nameServer(a) {
			es.add(fmt.Sprintf("%s.servers[%d]", path, i), "must be an address or host name, with an optional port")
		}
	}
	checkDuration(es, path+".valid", r.Valid)
	checkDuration(es, path+".timeout", r.Timeout)
	if r.IPv4 != nil && !*r.IPv4 && r.IPv6 != nil && !*r.IPv6 {
		es.add(path, "ipv4 and ipv6 cannot both be off")
	}
}

func (s *UpstreamSpec) validate(es *FieldErrors) {
	if s.Host != "" && strings.ContainsAny(s.Host, " /\t\r\n") {
		es.add("spec.host", "must be a host, with an optional port")
	}
	switch {
	case s.Dynamic && (len(s.Targets) > 0 || s.Discovery != nil || s.Sticky != nil):
		es.add("spec.dynamic", "conflicts with targets, discovery and sticky")
	case len(s.Targets) == 0 && s.Discovery == nil && !s.Dynamic:
		es.add("spec.targets", "at least one target is required without discovery or dynamic")
	}
	if s.SystemResolver && (!s.Dynamic || s.Resolver != nil) {
		es.add("spec.systemResolver", "needs dynamic, without resolver")
	}
	if d := s.Discovery; d != nil {
		d.validate(es)
	}
	if t := s.TLS; t != nil {
		checkTLSVersions(es, "spec.tls", t.MinVersion, t.MaxVersion)
		if t.CA != "" {
			checkPEM(es, "spec.tls.ca", t.CA, "CERTIFICATE")
		}
		if t.CRL != "" {
			checkPEM(es, "spec.tls.crl", t.CRL, "X509 CRL")
			if !t.Verify {
				es.add("spec.tls.crl", "needs verify")
			}
		}
		if t.ServerName != "" && strings.ContainsAny(t.ServerName, " /:") {
			es.add("spec.tls.serverName", "must be a host name")
		}
		if !t.Verify && len(t.VerifyDNSNames)+len(t.VerifyURIs) > 0 {
			es.add("spec.tls.verify", "required with verifyDnsNames and verifyUris")
		}
		for i, n := range t.VerifyDNSNames {
			if !IsHostname(strings.TrimPrefix(n, "*.")) {
				es.add(fmt.Sprintf("spec.tls.verifyDnsNames[%d]", i), `must be a lowercase hostname or "*.name"`)
			}
		}
		for i, u := range t.VerifyURIs {
			if v, err := url.Parse(u); err != nil || v.Scheme == "" {
				es.add(fmt.Sprintf("spec.tls.verifyUris[%d]", i), "must be an absolute URI")
			}
		}
		for i, p := range t.ALPN {
			if p == "" || len(p) > 255 {
				es.add(fmt.Sprintf("spec.tls.alpn[%d]", i), "must have 1 to 255 bytes")
			}
		}
		checkConfCommands(es, "spec.tls.confCommands", t.ConfCommands)
	}
	s.Resolver.validate(es, "spec.resolver")
	primary := 0
	for i, t := range s.Targets {
		p := fmt.Sprintf("spec.targets[%d]", i)
		if path, ok := strings.CutPrefix(t.Address, "unix:"); ok {
			if !strings.HasPrefix(path, "/") {
				es.add(p+".address", "a unix socket path must be absolute")
			}
			if t.Resolve {
				es.add(p+".resolve", "does not apply to a unix socket")
			}
		} else if err := checkHostPort(t.Address); err != "" {
			es.add(p+".address", "%s", err)
		}
		if !t.Backup {
			primary++
		}
		if t.Backup && hashing(s.Balancing.Algorithm) {
			// nginx: hash, ip_hash and random do not take backup servers.
			es.add(p+".backup", "is not supported with %s balancing", s.Balancing.Algorithm)
		}
		checkDuration(es, p+".slowStart", t.SlowStart)
		checkDuration(es, p+".resolveInterval", t.ResolveInterval)
		if t.ResolveInterval != "" && !t.Resolve {
			es.add(p+".resolveInterval", "requires resolve")
		}
		if t.Route != "" && (s.Sticky == nil || s.Sticky.Type != StickyRoute) {
			es.add(p+".route", "requires route sticky sessions")
		}
	}
	if len(s.Targets) > 0 && primary == 0 {
		es.add("spec.targets", "at least one target must not be a backup")
	}
	switch s.Balancing.Algorithm {
	case "", RoundRobin, LeastConn, IPHash, Random, RandomTwo, LeastTime:
		if s.Balancing.Key != "" {
			es.add("spec.balancing.key", "is only used by hash and hash_consistent")
		}
	case Hash, HashConsistent:
		if s.Balancing.Key == "" {
			es.add("spec.balancing.key", "is required for %s", s.Balancing.Algorithm)
		}
	default:
		es.add("spec.balancing.algorithm", "must be one of %s", strings.Join([]string{
			string(RoundRobin), string(LeastConn), string(IPHash), string(Hash),
			string(HashConsistent), string(Random), string(RandomTwo), string(LeastTime)}, ", "))
	}
	if s.Balancing.Algorithm == LeastTime {
		switch s.Balancing.Metric {
		case "", MetricHeader, MetricFirstByte, MetricLastByte, MetricConnect:
		default:
			es.add("spec.balancing.metric", "must be one of header, first_byte, last_byte, connect")
		}
	} else if s.Balancing.Metric != "" || s.Balancing.Inflight {
		es.add("spec.balancing", "metric and inflight are only used by least_time")
	}
	checkDuration(es, "spec.passiveHealth.failTimeout", s.PassiveHealth.FailTimeout)
	checkDuration(es, "spec.keepalive.timeout", s.Keepalive.Timeout)
	checkDuration(es, "spec.keepalive.maxAge", s.Keepalive.MaxAge)
	checkDuration(es, "spec.queue.timeout", s.Queue.Timeout)
	if s.Queue.Timeout != "" && s.Queue.Size == 0 {
		es.add("spec.queue.timeout", "requires size")
	}
	if s.Queue.Size > 0 && !slices.ContainsFunc(s.Targets, func(t Target) bool { return t.MaxConns > 0 }) {
		es.add("spec.queue.size", "requires a target with maxConns")
	}
	if s.ProxyProtocol > 2 {
		es.add("spec.proxyProtocol", "must be 1 or 2")
	}
	if k := s.TCPKeepalive; k != nil {
		checkProbeTime(es, "spec.tcpKeepalive.time", k.Time)
		checkProbeTime(es, "spec.tcpKeepalive.interval", k.Interval)
		if k.Probes > 127 {
			es.add("spec.tcpKeepalive.probes", "must be at most 127")
		}
	}
	if w := s.Warmup; w != nil {
		if w.Duration == "" {
			es.add("spec.warmup.duration", "is required")
		}
		checkDuration(es, "spec.warmup.duration", w.Duration)
		if w.Aggression < 0 {
			es.add("spec.warmup.aggression", "must not be negative")
		}
		if p := w.MinPercent; p != nil && !(*p >= 0 && *p <= 100) {
			es.add("spec.warmup.minPercent", "must be 0 to 100")
		}
		switch s.Balancing.Algorithm {
		case "", RoundRobin, LeastConn:
		default:
			es.add("spec.warmup", "requires round_robin or least_conn balancing")
		}
	}
	if l := s.LocalityFailover; l != nil {
		if !s.PreferZone {
			es.add("spec.localityFailover", "requires preferZone")
		}
		if len(l.Regions) == 0 {
			es.add("spec.localityFailover.regions", "is required")
		}
	}
	if c := s.CircuitBreaker; c != nil {
		if c.MaxRequests == 0 && c.MaxRetries == 0 && c.RetryBudget == nil && c.Adaptive == nil && c.MaxConnections == 0 {
			es.add("spec.circuitBreaker", "needs maxRequests, maxRetries, retryBudget, adaptive or maxConnections")
		}
		if a := c.Adaptive; a != nil {
			checkDuration(es, "spec.circuitBreaker.adaptive.interval", a.Interval)
			checkDuration(es, "spec.circuitBreaker.adaptive.minRttWindow", a.MinRTTWindow)
			checkDuration(es, "spec.circuitBreaker.adaptive.fixedMinRtt", a.FixedMinRTT)
			checkLimitStatus(es, "spec.circuitBreaker.adaptive.status", a.Status)
			if a.Percentile > 100 {
				es.add("spec.circuitBreaker.adaptive.percentile", "must be at most 100")
			}
			lo, hi := cmp.Or(a.MinLimit, 3), cmp.Or(a.MaxLimit, 1000)
			if lo > hi {
				es.add("spec.circuitBreaker.adaptive.minLimit", "must not exceed maxLimit (%d)", hi)
			}
		}
		if b := c.RetryBudget; b != nil {
			if b.Percent == 0 || b.Percent > 100 {
				es.add("spec.circuitBreaker.retryBudget.percent", "must be 1 to 100")
			}
			if c.MaxRetries != 0 {
				es.add("spec.circuitBreaker.maxRetries", "conflicts with retryBudget")
			}
		}
	}
	if o := s.OutlierDetection; o != nil {
		if o.ConsecutiveErrors == 0 && o.ConsecutiveGatewayErrors == 0 && o.SuccessRate == nil && o.FailurePercentage == nil {
			es.add("spec.outlierDetection", "needs consecutiveErrors, consecutiveGatewayErrors, successRate or failurePercentage")
		}
		checkDuration(es, "spec.outlierDetection.interval", o.Interval)
		if r := o.SuccessRate; r != nil && r.StdevFactor != "" {
			if _, ok := StdevMillis(r.StdevFactor); !ok {
				es.add("spec.outlierDetection.successRate.stdevFactor", "must be a positive number with up to three decimals")
			}
		}
		if f := o.FailurePercentage; f != nil && f.Threshold > 100 {
			es.add("spec.outlierDetection.failurePercentage.threshold", "must be at most 100")
		}
		checkDuration(es, "spec.outlierDetection.baseEjectionTime", o.BaseEjectionTime)
		checkDuration(es, "spec.outlierDetection.maxEjectionTime", o.MaxEjectionTime)
		if o.MaxEjectionPercent > 100 {
			es.add("spec.outlierDetection.maxEjectionPercent", "must be at most 100")
		}
	}
	if h := s.HealthCheck; h != nil {
		switch h.Type {
		case "", HealthHTTP:
		case HealthTCP:
			if h.Path != "" || h.Host != "" || len(h.Statuses) > 0 || h.Body != "" {
				es.add("spec.healthCheck", "path, host, statuses and body apply to http checks")
			}
		default:
			es.add("spec.healthCheck.type", "must be %q or %q", HealthHTTP, HealthTCP)
		}
		checkDuration(es, "spec.healthCheck.interval", h.Interval)
		checkDuration(es, "spec.healthCheck.timeout", h.Timeout)
		if h.Path != "" && !strings.HasPrefix(h.Path, "/") {
			es.add("spec.healthCheck.path", "must start with /")
		}
		for i, st := range h.Statuses {
			if _, _, ok := ParseStatusRange(st); !ok {
				es.add(fmt.Sprintf("spec.healthCheck.statuses[%d]", i), "must be a status such as 200 or a range such as 200-399")
			}
		}
		if h.Port > 65535 {
			es.add("spec.healthCheck.port", "must be 1-65535")
		}
	}
	if st := s.Sticky; st != nil {
		switch st.Type {
		case StickyCookie:
			if st.Cookie != "" && !headerNameRE.MatchString(st.Cookie) {
				es.add("spec.sticky.cookie", "must be a cookie name")
			}
			checkDuration(es, "spec.sticky.maxAge", st.MaxAge)
			switch st.SameSite {
			case "", "strict", "lax", "none":
			default:
				es.add("spec.sticky.sameSite", "must be strict, lax or none")
			}
			if len(st.Route) > 0 {
				es.add("spec.sticky.route", "applies to route sticky sessions")
			}
		case StickyLearn:
			if len(st.Lookup) == 0 {
				es.add("spec.sticky.lookup", "at least one variable is required")
			}
			if len(st.Create) == 0 {
				es.add("spec.sticky.create", "at least one variable is required")
			}
			if st.Zone == "" {
				es.add("spec.sticky.zone", "is required")
			} else if n, err := ParseSize(st.Zone); err != nil || n < StickyZoneMin {
				es.add("spec.sticky.zone", "must be a size of at least \"32k\"")
			}
			checkDuration(es, "spec.sticky.timeout", st.Timeout)
			if len(st.Route) > 0 {
				es.add("spec.sticky.route", "applies to route sticky sessions")
			}
		case StickyRoute:
			if len(st.Route) == 0 {
				es.add("spec.sticky.route", "at least one variable is required")
			}
			if !slices.ContainsFunc(s.Targets, func(t Target) bool { return t.Route != "" }) {
				es.add("spec.targets", "route sticky sessions need a target with a route")
			}
		default:
			es.add("spec.sticky.type", "must be %q, %q or %q", StickyCookie, StickyRoute, StickyLearn)
		}
	}
}

// StickyZoneMin is the smallest sticky learn zone, nginx's eight 4k pages.
const StickyZoneMin = 32 << 10

// StickySessions is how many sessions a sticky learn zone of `size` bytes
// holds, at nginx's density of about 8000 per megabyte.
func StickySessions(size uint64) uint32 {
	return uint32(min(size*8000/(1<<20), math.MaxUint32))
}

func hashing(a Algorithm) bool {
	switch a {
	case IPHash, Hash, HashConsistent, Random, RandomTwo:
		return true
	}
	return false
}

// ParseStatusRange parses "200" or "200-399".
func ParseStatusRange(s string) (from, to uint32, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	if !isRange {
		b = a
	}
	x, err1 := strconv.ParseUint(a, 10, 32)
	y, err2 := strconv.ParseUint(b, 10, 32)
	if err1 != nil || err2 != nil || x < 100 || y > 999 || x > y {
		return 0, 0, false
	}
	return uint32(x), uint32(y), true
}

// checkHostPort returns a message if addr is not host:port with a numeric port.
// RealIPProxyProtocol is the realIp header that takes the PROXY protocol
// source (nginx real_ip_header proxy_protocol).
const RealIPProxyProtocol = "proxy_protocol"

// SoKeepalive is a parsed soKeepalive: On false turns keepalive off; zero
// durations and count keep the system's.
type SoKeepalive struct {
	On             bool
	Idle, Interval time.Duration
	Count          uint32
}

// ParseSoKeepalive reads nginx's so_keepalive value. Empty is nil.
func ParseSoKeepalive(v string) (*SoKeepalive, string) {
	switch v {
	case "":
		return nil, ""
	case "on":
		return &SoKeepalive{On: true}, ""
	case "off":
		return &SoKeepalive{}, ""
	}
	parts := strings.Split(v, ":")
	if len(parts) != 3 {
		return nil, `must be "on", "off" or "[idle]:[interval]:[count]"`
	}
	k := &SoKeepalive{On: true}
	for i, p := range parts[:2] {
		if p == "" {
			continue
		}
		d, err := time.ParseDuration(p)
		if err != nil || d < time.Second || d%time.Second != 0 {
			return nil, "idle and interval must be whole seconds such as \"30m\""
		}
		if i == 0 {
			k.Idle = d
		} else {
			k.Interval = d
		}
	}
	if parts[2] != "" {
		n, err := strconv.ParseUint(parts[2], 10, 32)
		if err != nil || n == 0 {
			return nil, "count must be a positive number"
		}
		k.Count = uint32(n)
	}
	return k, ""
}

// isIPv6Host is whether host:port has an IPv6 host.
func isIPv6Host(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Is6()
}

func checkHostPort(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "must be host:port"
	}
	if host == "" {
		return "host must not be empty"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "port must be 1-65535"
	}
	return ""
}

// IsHostname reports whether s is a lowercase DNS name.
func IsHostname(s string) bool {
	return s != "" && s == strings.ToLower(s) && !strings.ContainsAny(s, " \t/:*")
}

// isWildcard accepts the nginx server_name wildcard forms: one "*" as the
// whole first or last label, or a leading dot.
func isWildcard(s string) bool {
	switch {
	case strings.HasPrefix(s, "*."):
		return IsHostname(s[2:])
	case strings.HasSuffix(s, ".*"):
		return IsHostname(s[:len(s)-2])
	case strings.HasPrefix(s, "."):
		return IsHostname(s[1:])
	}
	return false
}

var methodRE = regexp.MustCompile(`^[A-Z]+$`)

func (m *Match) validateConditions(es *FieldErrors) {
	for i, method := range m.Methods {
		if !methodRE.MatchString(method) {
			es.add(fmt.Sprintf("spec.match.methods[%d]", i), "must be an uppercase method name")
		}
	}
	checkValueMatches(es, "spec.match.headers", m.Headers)
	checkValueMatches(es, "spec.match.query", m.Query)
	if m.Expr != "" {
		if err := CheckExpr(m.Expr); err != nil {
			es.add("spec.match.expr", "%v", err)
		}
	}
}

func checkValueMatches(es *FieldErrors, path string, ms []ValueMatch) {
	for i, v := range ms {
		p := fmt.Sprintf("%s[%d]", path, i)
		if v.Name == "" {
			es.add(p+".name", "is required")
		}
		switch v.Op {
		case OpPresent, OpAbsent:
			if v.Value != "" {
				es.add(p+".value", "must be empty for op %q", v.Op)
			}
		case OpEquals, OpPrefix, OpSuffix, OpContains:
		case OpRegex:
			if v.Value == "" {
				es.add(p+".value", "must not be empty")
			}
		default:
			es.add(p+".op", "must be one of %q, %q, %q, %q, %q, %q, %q",
				OpPresent, OpAbsent, OpEquals, OpPrefix, OpSuffix, OpContains, OpRegex)
		}
	}
}

// CheckExpires reports what is wrong with an nginx expires value, or "".
// A value with variables is checked when it is used.
func CheckExpires(v string) string {
	if v == "" || strings.Contains(v, "$") {
		return ""
	}
	rest, modified := strings.CutPrefix(v, "modified ")
	if !modified {
		switch rest {
		case "epoch", "max", "off":
			return ""
		}
	}
	daily := false
	switch {
	case strings.HasPrefix(rest, "@"):
		if modified {
			return `daily time cannot be used with "modified"`
		}
		daily, rest = true, rest[1:]
	case strings.HasPrefix(rest, "+"), strings.HasPrefix(rest, "-"):
		rest = rest[1:]
	}
	t, ok := parseNginxSeconds(rest)
	if !ok {
		return `must be a time such as "1h", "-1", "@15h30m", "modified 1d", epoch, max or off`
	}
	if daily && t > 24*60*60 {
		return "daily time value must be less than 24 hours"
	}
	return ""
}

// parseNginxSeconds is nginx's ngx_parse_time in seconds: units y, M, w,
// d, h, m and s in that order, each at most once; a bare number is seconds.
func parseNginxSeconds(v string) (int64, bool) {
	units := []struct {
		u     byte
		scale int64
	}{{'y', 365 * 86400}, {'M', 30 * 86400}, {'w', 7 * 86400}, {'d', 86400}, {'h', 3600}, {'m', 60}, {'s', 1}}
	var total, value int64
	step, valid := -1, false
	for i := 0; i < len(v); {
		c := v[i]
		i++
		if c >= '0' && c <= '9' {
			if value > (math.MaxInt64-9)/10 {
				return 0, false
			}
			value = value*10 + int64(c-'0')
			valid = true
			continue
		}
		at, scale := -1, int64(1)
		if c == ' ' {
			if step >= 6 {
				return 0, false
			}
			at = 7
		} else {
			if c == 'm' && i < len(v) && v[i] == 's' {
				return 0, false
			}
			for j, u := range units {
				if u.u == c {
					at, scale = j, u.scale
				}
			}
			if at < 0 || step >= at {
				return 0, false
			}
		}
		step = at
		if value > math.MaxInt64/scale || total > math.MaxInt64-value*scale {
			return 0, false
		}
		total += value * scale
		value = 0
		for i < len(v) && v[i] == ' ' {
			i++
		}
	}
	return total + value, valid
}

func (r *Referers) validate(es *FieldErrors, path string) {
	seen := map[string]bool{}
	for i, h := range r.Hosts {
		name, _, _ := strings.Cut(h, "/")
		p := fmt.Sprintf("%s.hosts[%d]", path, i)
		// nginx: "conflicting parameter", even with different paths.
		key := strings.ToLower(name)
		switch {
		case seen[key]:
			es.add(p, "repeats the host %q", name)
		case name == "" || strings.Contains(name, ":"):
			es.add(p, "must be a host name, optionally followed by a path")
		case strings.Contains(strings.TrimSuffix(strings.TrimPrefix(name, "*."), ".*"), "*"):
			es.add(p, "may have a wildcard only as its first or last label")
		}
		seen[key] = true
	}
	for i, x := range r.Regex {
		if x == "" {
			es.add(fmt.Sprintf("%s.regex[%d]", path, i), "must not be empty")
		}
	}
	for i, x := range r.HostRegex {
		if x == "" {
			es.add(fmt.Sprintf("%s.hostRegex[%d]", path, i), "must not be empty")
		}
	}
	if (r.None || r.Blocked) && len(r.Hosts)+len(r.Regex)+len(r.HostRegex) == 0 {
		es.add(path, "none and blocked need a valid referer")
	}
}

// checkNodes checks the node IDs a listener, stream or mail server names.
func checkNodes(es *FieldErrors, nodes []string) {
	for i, n := range nodes {
		p := fmt.Sprintf("spec.nodes[%d]", i)
		switch {
		case n == "" || strings.TrimSpace(n) != n:
			es.add(p, "must be a node ID without surrounding spaces")
		case slices.Contains(nodes[:i], n):
			es.add(p, "%q is listed twice", n)
		}
	}
}

// Validate checks d's provider and the settings it needs.
func (d *ACMEDNS) Validate(es *FieldErrors) {
	need := func(field, v string) {
		if v == "" {
			es.add("spec.dns."+field, "is required for %s", d.Provider)
		}
	}
	switch d.Provider {
	case DNSCloudflare, DNSDigitalOcean, DNSDeSEC, DNSGandi, DNSDuckDNS, DNSLinode, DNSHetzner:
		need("apiToken", d.APIToken)
	case DNSPorkbun, DNSGoDaddy:
		need("apiKey", d.APIKey)
		need("apiSecret", d.APISecret)
	case DNSNamecheap:
		need("apiKey", d.APIKey)
		need("apiUser", d.APIUser)
		need("clientIp", d.ClientIP)
		if ip, err := netip.ParseAddr(d.ClientIP); d.ClientIP != "" && (err != nil || !ip.Is4()) {
			es.add("spec.dns.clientIp", "must be an IPv4 address")
		}
	case DNSRoute53:
		need("accessKeyId", d.AccessKeyID)
		need("secretAccessKey", d.SecretAccessKey)
	case DNSRFC2136:
		need("server", d.Server)
		need("tsigKeyName", d.TSIGKeyName)
		need("tsigSecret", d.TSIGSecret)
		if d.Server != "" {
			if _, port, err := net.SplitHostPort(d.Server); err != nil || port == "" {
				es.add("spec.dns.server", "must be host:port")
			}
		}
		if d.TSIGAlgorithm != "" && !slices.Contains(TSIGAlgorithms, d.TSIGAlgorithm) {
			es.add("spec.dns.tsigAlgorithm", "must be one of %s", strings.Join(TSIGAlgorithms, ", "))
		}
		if d.TSIGSecret != "" {
			if _, err := base64.StdEncoding.DecodeString(d.TSIGSecret); err != nil {
				es.add("spec.dns.tsigSecret", "must be base64")
			}
		}
	default:
		es.add("spec.dns.provider", "must be one of cloudflare, route53, digitalocean, gandi, godaddy, porkbun, desec, duckdns, rfc2136, namecheap, linode, hetzner")
	}
	if d.Zone != "" && !IsHostname(d.Zone) {
		es.add("spec.dns.zone", "must be a lowercase hostname")
	}
}
