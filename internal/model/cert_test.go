package model

import "testing"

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
	cert := &Certificate{Spec: CertificateSpec{KeyPEM: "k"}}
	back := Redacted(cert).(*Certificate)
	KeepSecrets(back, cert)
	if back.Spec.KeyPEM != "k" {
		t.Errorf("key %q", back.Spec.KeyPEM)
	}
	for _, r := range []Resource{
		&Listener{Spec: ListenerSpec{TLS: &ListenerTLS{SessionTicketKeys: []string{"t"}}}},
		&Stream{Spec: StreamSpec{TLS: &ListenerTLS{SessionTicketKeys: []string{"t"}}}},
	} {
		shown := Redacted(r)
		tls := func(r Resource) *ListenerTLS {
			if l, ok := r.(*Listener); ok {
				return l.Spec.TLS
			}
			return r.(*Stream).Spec.TLS
		}
		if len(tls(shown).SessionTicketKeys) != 0 || len(tls(r).SessionTicketKeys) != 1 {
			t.Fatalf("%T: shown %v, stored %v", r, tls(shown).SessionTicketKeys, tls(r).SessionTicketKeys)
		}
		KeepSecrets(shown, r)
		if got := tls(shown).SessionTicketKeys; len(got) != 1 || got[0] != "t" {
			t.Errorf("%T kept %v", r, got)
		}
	}
}
