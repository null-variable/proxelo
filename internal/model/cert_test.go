package model

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSecretsRedactedAndKept(t *testing.T) {
	stored := &Policy{Spec: PolicySpec{Type: PolicyOIDC, OIDC: &OIDCPolicy{Issuer: "https://idp", ClientID: "a", ClientSecret: "s"}}}
	shown := Redacted(stored).(*Policy)
	if shown.Spec.OIDC.ClientSecret != "" || stored.Spec.OIDC.ClientSecret != "s" {
		t.Fatalf("redacted %q, stored %q", shown.Spec.OIDC.ClientSecret, stored.Spec.OIDC.ClientSecret)
	}
	KeepSecrets(shown, stored)
	if shown.Spec.OIDC.ClientSecret != "s" {
		t.Errorf("kept %q", shown.Spec.OIDC.ClientSecret)
	}
	cert := &Certificate{Spec: CertificateSpec{KeyPEM: "k", KeyPasswords: []string{"p"}}}
	back := Redacted(cert).(*Certificate)
	if back.Spec.KeyPEM != "" || back.Spec.KeyPasswords != nil {
		t.Fatalf("shown %+v", back.Spec)
	}
	KeepSecrets(back, cert)
	if back.Spec.KeyPEM != "k" || len(back.Spec.KeyPasswords) != 1 || back.Spec.KeyPasswords[0] != "p" {
		t.Errorf("kept %+v", back.Spec)
	}
	for _, r := range []Resource{
		&Listener{Spec: ListenerSpec{TLS: &ListenerTLS{SessionTicketKeys: []string{"t"}, ECHKeys: []string{"e"}}}},
		&Stream{Spec: StreamSpec{TLS: &ListenerTLS{SessionTicketKeys: []string{"t"}, ECHKeys: []string{"e"}}}},
		&Listener{Spec: ListenerSpec{TLS: &ListenerTLS{ECHKeys: []string{"e"}}}},
	} {
		shown := Redacted(r)
		tls := func(r Resource) *ListenerTLS {
			if l, ok := r.(*Listener); ok {
				return l.Spec.TLS
			}
			return r.(*Stream).Spec.TLS
		}
		tickets := len(tls(r).SessionTicketKeys)
		if len(tls(shown).SessionTicketKeys) != 0 || len(tls(shown).ECHKeys) != 0 || len(tls(r).ECHKeys) != 1 {
			t.Fatalf("%T: shown %+v, stored %+v", r, tls(shown), tls(r))
		}
		KeepSecrets(shown, r)
		if got := tls(shown); len(got.SessionTicketKeys) != tickets || len(got.ECHKeys) != 1 || got.ECHKeys[0] != "e" {
			t.Errorf("%T kept %+v", r, got)
		}
	}
}

func TestInlineSecretsRedactedAndKept(t *testing.T) {
	link := func() *HTTPSettings { return &HTTPSettings{SecureLink: &SecureLink{Secret: "s3cr3t"}} }
	for _, r := range []Resource{
		&Listener{Spec: ListenerSpec{QUIC: &QUIC{HostKey: "s3cr3t"}}},
		&Upstream{Spec: UpstreamSpec{Discovery: &Discovery{Provider: "consul", Endpoint: "http://a", Token: "s3cr3t"}}},
		&Site{Spec: SiteSpec{HTTP: link()}},
		&Route{Spec: RouteSpec{HTTP: link()}},
	} {
		has := func(r Resource) bool {
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			return strings.Contains(string(b), "s3cr3t")
		}
		shown := Redacted(r)
		if has(shown) || !has(r) {
			t.Errorf("%T: shown %v, stored %v", r, has(shown), has(r))
		}
		KeepSecrets(shown, r)
		if !has(shown) {
			t.Errorf("%T: secret not kept", r)
		}
	}
	// A new endpoint must not be sent the old one's token.
	moved := &Upstream{Spec: UpstreamSpec{Discovery: &Discovery{Provider: "consul", Endpoint: "http://b"}}}
	KeepSecrets(moved, &Upstream{Spec: UpstreamSpec{Discovery: &Discovery{Provider: "consul", Endpoint: "http://a", Token: "s3cr3t"}}})
	if moved.Spec.Discovery.Token != "" {
		t.Error("token kept for another endpoint")
	}
}

// Encrypted keys, PKCS#8 (PBES2 with AES) and traditional (3DES), open
// with the first password that fits, as nginx ssl_password_file.
func TestEncryptedKeys(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile("testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	chain := read("enc.crt")
	if _, err := ParseCertificate(chain, read("enc.key"), nil); err != nil {
		t.Fatalf("plain: %v", err)
	}
	for _, k := range []string{"enc.p8.key", "enc.trad.key"} {
		key := read(k)
		if _, err := ParseCertificate(chain, key, nil); err == nil || !strings.Contains(err.Error(), "password is required") {
			t.Errorf("%s without passwords: %v", k, err)
		}
		if _, err := ParseCertificate(chain, key, []string{"nope"}); err == nil || !strings.Contains(err.Error(), "no password opens it") {
			t.Errorf("%s with a wrong password: %v", k, err)
		}
		for _, pw := range [][]string{{"nope", "pw2"}, {"pw2", "nope"}} {
			st, err := ParseCertificate(chain, key, pw)
			if err != nil || st.Subject != "enc.test" {
				t.Errorf("%s %v: %v %+v", k, pw, err, st)
			}
		}
	}
	// The spec validates with its passwords.
	es := Validate(&Certificate{Meta: Meta{ID: "crt_a", Name: "a"}, Spec: CertificateSpec{ChainPEM: chain, KeyPEM: read("enc.p8.key"), KeyPasswords: []string{"pw2"}}})
	if len(es) != 0 {
		t.Errorf("valid: %v", es)
	}
}
