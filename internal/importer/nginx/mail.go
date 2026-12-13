package nginx

import (
	"net"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// mailDefaultPorts is how nginx picks a server's protocol from its listen
// port when protocol is not set.
var mailDefaultPorts = map[string]model.MailProtocol{
	"110": model.MailPOP3, "995": model.MailPOP3,
	"143": model.MailIMAP, "993": model.MailIMAP,
	"25": model.MailSMTP, "465": model.MailSMTP, "587": model.MailSMTP,
}

// mailLevel is what a mail or server block sets; a server starts from its
// mail block's, as nginx merges them.
type mailLevel struct {
	spec          model.MailSpec
	tls           model.ListenerTLS
	cert, key     string
	passwords     []string
	caps          map[model.MailProtocol][]string
	auth          map[model.MailProtocol][]string
	buffers       map[model.MailProtocol]string
	resolverTimes string
}

func (l mailLevel) clone() mailLevel {
	out := l
	out.spec.AuthHTTPHeaders = slices.Clone(l.spec.AuthHTTPHeaders)
	out.spec.RealIPFrom = slices.Clone(l.spec.RealIPFrom)
	out.passwords = slices.Clone(l.passwords)
	out.caps, out.auth, out.buffers = cloneMap(l.caps), cloneMap(l.auth), cloneMap(l.buffers)
	if l.spec.Resolver != nil {
		r := *l.spec.Resolver
		out.spec.Resolver = &r
	}
	return out
}

func cloneMap[V any](m map[model.MailProtocol]V) map[model.MailProtocol]V {
	out := make(map[model.MailProtocol]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (c *converter) mail(b *Directive) {
	c.note(b, importer.Converted, "")
	lvl := mailLevel{caps: map[model.MailProtocol][]string{}, auth: map[model.MailProtocol][]string{}, buffers: map[model.MailProtocol]string{}}
	var servers []*Directive
	for _, d := range b.Block {
		if d.Name == "server" {
			servers = append(servers, d)
			continue
		}
		c.mailDirective(d, &lvl)
	}
	for _, d := range servers {
		c.mailServer(d, lvl.clone())
	}
}

// mailDirective applies one directive that a mail block and its servers
// both take.
func (c *converter) mailDirective(e *Directive, l *mailLevel) {
	a := e.Args
	sp := &l.spec
	v := firstArg(a)
	on := v == "on"
	ok := func() { c.note(e, importer.Converted, "") }
	switch e.Name {
	case "server_name":
		sp.ServerName = v
		ok()
	case "auth_http":
		sp.AuthHTTP = v
		ok()
	case "auth_http_timeout":
		sp.AuthHTTPTimeout = duration(v)
		ok()
	case "auth_http_header":
		if len(a) != 2 {
			c.note(e, importer.Unsupported, "needs a name and a value")
			return
		}
		sp.AuthHTTPHeaders = append(sp.AuthHTTPHeaders, model.HeaderValue{Name: a[0], Value: a[1]})
		ok()
	case "auth_http_pass_client_cert":
		sp.AuthHTTPPassClientCert = on
		ok()
	case "timeout":
		sp.Timeout = duration(v)
		ok()
	case "max_errors":
		sp.MaxErrors = atou(v)
		ok()
	case "proxy":
		// nginx parses it and never reads it: proxying is always on.
		c.note(e, importer.Replaced, "mail servers always proxy")
	case "proxy_buffer":
		sp.ProxyBuffer = v
		ok()
	case "proxy_timeout":
		sp.ProxyTimeout = duration(v)
		ok()
	case "proxy_pass_error_message":
		sp.PassErrorMessage = on
		ok()
	case "xclient":
		sp.NoXClient = v == "off"
		ok()
	case "proxy_smtp_auth":
		sp.SMTPAuth = on
		ok()
	case "proxy_protocol":
		sp.ProxyProtocol = on
		ok()
	case "set_real_ip_from":
		if v == "unix:" {
			c.note(e, importer.Replaced, unixRealIP)
			return
		}
		sp.RealIPFrom = append(sp.RealIPFrom, v)
		ok()
	case "resolver":
		if v == "off" {
			sp.Resolver = nil
			ok()
			return
		}
		sp.Resolver = levelResolver(sp.Resolver, e)
		if note := resolverNote(a); note != "" {
			c.note(e, importer.ConvertedWithNote, note)
		} else {
			ok()
		}
	case "resolver_timeout":
		l.resolverTimes = duration(v)
		ok()
	case "smtp_greeting_delay":
		sp.GreetingDelay = zeroOff(duration(v))
		ok()
	case "pop3_capabilities", "imap_capabilities", "smtp_capabilities":
		l.caps[mailProtocolOf(e.Name)] = slices.Clone(a)
		ok()
	case "pop3_auth", "imap_auth", "smtp_auth":
		l.auth[mailProtocolOf(e.Name)] = slices.Clone(a)
		ok()
	case "imap_client_buffer", "smtp_client_buffer":
		l.buffers[mailProtocolOf(e.Name)] = v
		ok()
	case "starttls":
		switch v {
		case "on":
			sp.StartTLS = model.MailStartTLSOn
		case "only":
			sp.StartTLS = model.MailStartTLSOnly
		default:
			sp.StartTLS = ""
		}
		ok()
	case "ssl_certificate":
		l.cert = v
		ok()
	case "ssl_certificate_key":
		l.key = v
		ok()
	case "ssl_password_file":
		l.passwords = c.passwordFile(e)
	case "ssl_protocols", "ssl_ciphers", "ssl_prefer_server_ciphers", "ssl_ecdh_curve", "ssl_session_tickets",
		"ssl_session_cache", "ssl_dhparam", "ssl_verify_client", "ssl_client_certificate", "ssl_verify_depth",
		"ssl_conf_command", "ssl_session_timeout", "ssl_session_ticket_key", "ssl_crl", "ssl_trusted_certificate",
		"ssl_certificate_compression":
		c.tlsDirective(e, &l.tls)
	case "error_log":
		c.note(e, importer.Replaced, "the proxy logs errors to stderr")
	default:
		c.note(e, importer.Unsupported, "")
	}
}

// mailProtocolOf is the protocol of a pop3_*, imap_* or smtp_* directive.
func mailProtocolOf(name string) model.MailProtocol {
	p, _, _ := strings.Cut(name, "_")
	return model.MailProtocol(p)
}

func (c *converter) mailServer(d *Directive, lvl mailLevel) {
	var listens []listen
	var protocol model.MailProtocol
	for _, e := range d.Block {
		switch e.Name {
		case "listen":
			l, note := parseListen(e.Args)
			if l.addr == "" || l.udp {
				if note == "" {
					note = "mail listens on TCP only"
				}
				c.note(e, importer.Unsupported, note)
				continue
			}
			listens = append(listens, l)
			c.noteOr(e, note)
		case "protocol":
			protocol = model.MailProtocol(firstArg(e.Args))
			c.note(e, importer.Converted, "")
		default:
			c.mailDirective(e, &lvl)
		}
	}
	if len(listens) == 0 {
		c.note(d, importer.Unsupported, "a mail server needs a listen")
		return
	}
	if protocol == "" {
		// nginx: from the first listen's port.
		_, port, _ := net.SplitHostPort(listens[0].addr)
		protocol = mailDefaultPorts[port]
	}
	if protocol == "" {
		c.note(d, importer.Unsupported, "protocol is not set and the port names none")
		return
	}
	sp := lvl.spec
	sp.Protocol = protocol
	sp.Capabilities = lvl.caps[protocol]
	sp.AuthMethods = mailAuthMethods(lvl.auth[protocol])
	sp.ClientBuffer = lvl.buffers[protocol]
	if protocol != model.MailSMTP {
		sp.GreetingDelay, sp.NoXClient, sp.SMTPAuth, sp.Resolver = "", false, false, nil
	}
	if sp.Resolver != nil && lvl.resolverTimes != "" {
		sp.Resolver.Timeout = lvl.resolverTimes
	}
	c.finishTLS(d, &lvl.tls)
	var certID string
	needTLS := sp.StartTLS != "" || slices.ContainsFunc(listens, func(l listen) bool { return l.ssl })
	if needTLS {
		id, note := c.certificate(lvl.cert, lvl.key)
		if id == "" {
			c.note(d, importer.Unsupported, note)
			return
		}
		certID = id
		if len(lvl.passwords) > 0 {
			c.certByID(id).Spec.KeyPasswords = slices.Clone(lvl.passwords)
		}
	}
	for _, l := range listens {
		m := &model.Mail{Meta: meta(model.MailKind, c.name("mails", l.addr)), Spec: sp}
		m.Spec.Address = l.addr
		m.Spec.ReusePort, m.Spec.Backlog = l.reusePort, l.backlog
		m.Spec.AcceptProxyProtocol = l.proxyProtocol
		m.Spec.SoKeepalive = l.soKeepalive
		m.Spec.DualStack = l.dualStack && strings.HasPrefix(l.addr, "[")
		m.Spec.SSL = l.ssl
		if l.ssl {
			// nginx offers no STARTTLS on a TLS listen.
			m.Spec.StartTLS = ""
		}
		if !m.Spec.AcceptProxyProtocol {
			m.Spec.RealIPFrom = nil
		}
		if m.Spec.SSL || m.Spec.StartTLS != "" {
			t := lvl.tls
			t.DefaultCertificate = certID
			m.Spec.TLS = &t
		}
		c.cfg.Mails = append(c.cfg.Mails, m)
	}
	c.note(d, importer.Converted, "")
}

// mailAuthMethods turns nginx's pop3_auth/imap_auth/smtp_auth values into
// the model's; nginx's default stays empty.
func mailAuthMethods(a []string) []string {
	var out []string
	for _, m := range a {
		m = strings.ToLower(m)
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}
