package compile

import (
	"fmt"

	snapshotv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/snapshot/v1"
	"google.golang.org/protobuf/proto"

	"github.com/null-variable/proxelo/internal/model"
)

var mailProtocols = map[model.MailProtocol]snapshotv1.Mail_Protocol{
	model.MailPOP3: snapshotv1.Mail_PROTOCOL_POP3,
	model.MailIMAP: snapshotv1.Mail_PROTOCOL_IMAP,
	model.MailSMTP: snapshotv1.Mail_PROTOCOL_SMTP,
}

var mailAuthMethods = map[string]snapshotv1.Mail_AuthMethod{
	"plain":    snapshotv1.Mail_AUTH_METHOD_PLAIN,
	"login":    snapshotv1.Mail_AUTH_METHOD_LOGIN,
	"apop":     snapshotv1.Mail_AUTH_METHOD_APOP,
	"cram-md5": snapshotv1.Mail_AUTH_METHOD_CRAM_MD5,
	"external": snapshotv1.Mail_AUTH_METHOD_EXTERNAL,
	"none":     snapshotv1.Mail_AUTH_METHOD_NONE,
}

var mailStartTLS = map[model.MailStartTLS]snapshotv1.Mail_StartTls{
	model.MailStartTLSOn:   snapshotv1.Mail_START_TLS_ON,
	model.MailStartTLSOnly: snapshotv1.Mail_START_TLS_ONLY,
}

// mails compiles the mail proxies. taken holds the TCP addresses of
// listeners and streams, which a mail server cannot share.
func (c *compiler) mails(items []*model.Mail, taken map[string]string, cert func(path, id string) (uint32, bool)) []*snapshotv1.Mail {
	var out []*snapshotv1.Mail
	for _, m := range items {
		base := fmt.Sprintf("mails[%s].spec", m.ID)
		sp := m.Spec
		if other, ok := taken[sp.Address]; ok {
			c.add(base+".address", "%s is bound to %s", other, sp.Address)
		}
		taken[sp.Address] = "mail " + m.ID
		o := &snapshotv1.Mail{
			Id: m.ID, Address: sp.Address, ReusePort: sp.ReusePort, Backlog: sp.Backlog,
			DualStack: sp.DualStack, SoKeepalive: soKeepalive(sp.SoKeepalive),
			Protocol: mailProtocols[sp.Protocol], Ssl: sp.SSL, Starttls: mailStartTLS[sp.StartTLS],
			ServerName: sp.ServerName, AuthHttp: sp.AuthHTTP, AuthHttpTimeoutMs: millis(sp.AuthHTTPTimeout),
			AuthHttpPassClientCert: sp.AuthHTTPPassClientCert, Capabilities: sp.Capabilities,
			ClientBuffer: uint32(size(sp.ClientBuffer)), GreetingDelayMs: millis(sp.GreetingDelay),
			TimeoutMs: millis(sp.Timeout), MaxErrors: sp.MaxErrors, ProxyBuffer: uint32(size(sp.ProxyBuffer)),
			ProxyTimeoutMs: millis(sp.ProxyTimeout), PassErrorMessage: sp.PassErrorMessage,
			NoXclient: sp.NoXClient, SmtpAuth: sp.SMTPAuth, ProxyProtocol: sp.ProxyProtocol,
			AcceptProxyProtocol: sp.AcceptProxyProtocol, RealIpFrom: sp.RealIPFrom,
			Resolver: resolverIR(sp.Resolver),
		}
		for _, h := range sp.AuthHTTPHeaders {
			o.AuthHttpHeaders = append(o.AuthHttpHeaders, &snapshotv1.HeaderValue{Name: h.Name, Value: h.Value})
		}
		for _, a := range sp.AuthMethods {
			o.AuthMethods = append(o.AuthMethods, mailAuthMethods[a])
		}
		if t := sp.TLS; t != nil {
			o.Tls = listenerTLS(t)
			if i, ok := cert(base+".tls.defaultCertificate", t.DefaultCertificate); ok {
				o.Tls.DefaultCertificate = proto.Uint32(i)
			}
		}
		out = append(out, o)
	}
	return out
}

// resolverIR compiles a validated resolver.
func resolverIR(r *model.Resolver) *snapshotv1.Resolver {
	if r == nil {
		return nil
	}
	return &snapshotv1.Resolver{
		Servers:   r.Servers,
		ValidMs:   millis(r.Valid),
		NoIpv4:    r.IPv4 != nil && !*r.IPv4,
		NoIpv6:    r.IPv6 != nil && !*r.IPv6,
		TimeoutMs: millis(r.Timeout),
	}
}
