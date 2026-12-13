package nginx

import (
	"slices"
	"testing"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// A mail block: its settings reach every server, a server's override
// them, the protocol comes from the port when it is not set, and
// protocol-specific directives land only on servers of that protocol.
func TestMail(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
mail {
    server_name mx.test;
    auth_http 127.0.0.1:9000/auth;
    auth_http_header X-Key secret;
    proxy on;
    proxy_pass_error_message on;
    imap_capabilities IMAP4rev1 IDLE;
    smtp_auth login plain none;
    xclient off;
    resolver 127.0.0.1;
    resolver_timeout 5s;
    ssl_certificate /etc/nginx/c.pem;
    ssl_certificate_key /etc/nginx/k.pem;
    server { listen 127.0.0.1:110; pop3_auth plain apop; max_errors 3; }
    server { listen 127.0.0.1:1143; protocol imap; starttls only; imap_client_buffer 8k; }
    server { listen 127.0.0.1:465 ssl; smtp_greeting_delay 1s; proxy_smtp_auth on; }
    server { listen 127.0.0.1:9999; }
}`,
		"/etc/nginx/c.pem": testFile(t, "cert.pem"),
		"/etc/nginx/k.pem": testFile(t, "key.pem"),
	})
	if len(cfg.Mails) != 3 {
		t.Fatalf("mails %d", len(cfg.Mails))
	}
	pop, imap, smtp := cfg.Mails[0].Spec, cfg.Mails[1].Spec, cfg.Mails[2].Spec
	if pop.Protocol != model.MailPOP3 || pop.ServerName != "mx.test" || pop.AuthHTTP != "127.0.0.1:9000/auth" ||
		!pop.PassErrorMessage || pop.MaxErrors != 3 || !slices.Equal(pop.AuthMethods, []string{"plain", "apop"}) ||
		len(pop.AuthHTTPHeaders) != 1 || pop.AuthHTTPHeaders[0].Value != "secret" ||
		pop.Resolver != nil || pop.NoXClient || pop.TLS != nil || pop.Capabilities != nil {
		t.Errorf("pop3: %+v", pop)
	}
	if imap.Protocol != model.MailIMAP || imap.StartTLS != model.MailStartTLSOnly || imap.ClientBuffer != "8k" ||
		!slices.Equal(imap.Capabilities, []string{"IMAP4rev1", "IDLE"}) || imap.TLS == nil || imap.TLS.DefaultCertificate == "" ||
		imap.AuthMethods != nil {
		t.Errorf("imap: %+v", imap)
	}
	if smtp.Protocol != model.MailSMTP || !smtp.SSL || smtp.GreetingDelay != "1s" || !smtp.SMTPAuth || !smtp.NoXClient ||
		!slices.Equal(smtp.AuthMethods, []string{"login", "plain", "none"}) ||
		smtp.Resolver == nil || smtp.Resolver.Timeout != "5s" || smtp.TLS == nil {
		t.Errorf("smtp: %+v", smtp)
	}
	var unsupported []string
	for _, e := range rep.Entries {
		if e.Class == importer.Unsupported {
			unsupported = append(unsupported, e.Directive)
		}
		if e.Directive == "proxy" && e.Class != importer.Replaced {
			t.Errorf("proxy: %+v", e)
		}
	}
	if !slices.Equal(unsupported, []string{"server"}) {
		t.Errorf("unsupported: %v", unsupported)
	}
}

// A TLS listen offers no STARTTLS even when the block asks for it, and a
// server's additions do not leak into the next server.
func TestMailServersAreIndependent(t *testing.T) {
	cfg, _ := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
mail {
    auth_http 127.0.0.1:9000/auth;
    starttls on;
    set_real_ip_from 10.0.0.1;
    ssl_certificate /etc/nginx/c.pem;
    ssl_certificate_key /etc/nginx/k.pem;
    server { listen 127.0.0.1:993 ssl proxy_protocol; set_real_ip_from 10.0.0.2; auth_http_header X-A a; imap_capabilities IDLE; resolver 127.0.0.1; }
    server { listen 127.0.0.1:143 proxy_protocol; }
}`,
		"/etc/nginx/c.pem": testFile(t, "cert.pem"),
		"/etc/nginx/k.pem": testFile(t, "key.pem"),
	})
	if len(cfg.Mails) != 2 {
		t.Fatalf("mails %d", len(cfg.Mails))
	}
	a, b := cfg.Mails[0].Spec, cfg.Mails[1].Spec
	if !a.SSL || a.StartTLS != "" || !slices.Equal(a.RealIPFrom, []string{"10.0.0.1", "10.0.0.2"}) || len(a.AuthHTTPHeaders) != 1 {
		t.Errorf("ssl server: %+v", a)
	}
	if b.SSL || b.StartTLS != model.MailStartTLSOn || !slices.Equal(b.RealIPFrom, []string{"10.0.0.1"}) || len(b.AuthHTTPHeaders) != 0 ||
		b.Capabilities != nil {
		t.Errorf("plain server: %+v", b)
	}
}
