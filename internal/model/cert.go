package model

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
)

// RetryConditions maps Retry.On values to their nginx names.
var RetryConditions = map[string]bool{
	"error": true, "timeout": true, "http_500": true, "http_502": true, "http_503": true,
	"http_504": true, "http_403": true, "http_404": true, "http_429": true, "non_idempotent": true,
}

// ParseCertificate checks that chainPEM holds certificates whose first one
// matches keyPEM, opened with the first of passwords that works when it is
// encrypted, and returns what the API shows about it.
func ParseCertificate(chainPEM, keyPEM string, passwords []string) (CertStatus, error) {
	key, err := decryptKey([]byte(keyPEM), passwords)
	if err != nil {
		return CertStatus{}, fmt.Errorf("key: %w", err)
	}
	pair, err := tls.X509KeyPair([]byte(chainPEM), key)
	if err != nil {
		return CertStatus{}, fmt.Errorf("certificate and key: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return CertStatus{}, errors.New("no certificate")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return CertStatus{}, err
	}
	if _, ok := pair.PrivateKey.(crypto.Signer); !ok {
		return CertStatus{}, errors.New("unsupported private key")
	}
	return CertStatus{
		Subject:  leaf.Subject.CommonName,
		DNSNames: slices.Clone(leaf.DNSNames),
		NotAfter: leaf.NotAfter.UTC(),
	}, nil
}

// Prepare sets the fields the control plane derives from r before it is
// stored: the status of an uploaded certificate.
func Prepare(r Resource) {
	if c, ok := r.(*Certificate); ok && c.Spec.Source != CertACME {
		st, err := ParseCertificate(c.Spec.ChainPEM, c.Spec.KeyPEM, c.Spec.KeyPasswords)
		if err != nil {
			st.Error = err.Error()
		}
		c.Spec.Status = st
	}
}

// SecretFields are the JSON names of fields the API never returns.
var SecretFields = []string{"keyPem", "keyPasswords", "clientSecret", "sessionTicketKeys", "echKeys", "apiToken", "apiKey", "apiSecret", "secretAccessKey", "tsigSecret", "token", "secret", "hostKey"}

// Redacted returns r as the API shows it: private keys and client secrets
// are never returned.
func Redacted(r Resource) Resource {
	switch v := r.(type) {
	case *Certificate:
		if v.Spec.KeyPEM != "" || len(v.Spec.KeyPasswords) > 0 || v.Spec.DNS != nil {
			out := *v
			out.Spec.KeyPEM, out.Spec.KeyPasswords = "", nil
			if d := v.Spec.DNS; d != nil {
				dc := *d
				for _, f := range dc.Secrets() {
					*f = ""
				}
				out.Spec.DNS = &dc
			}
			return &out
		}
	case *Policy:
		if o := v.Spec.OIDC; o != nil && o.ClientSecret != "" {
			out := *v
			oc := *o
			oc.ClientSecret = ""
			out.Spec.OIDC = &oc
			return &out
		}
	case *Listener:
		t, q := redactedTLS(v.Spec.TLS), v.Spec.QUIC
		if t != nil || q != nil && q.HostKey != "" {
			out := *v
			if t != nil {
				out.Spec.TLS = t
			}
			if q != nil {
				qc := *q
				qc.HostKey = ""
				out.Spec.QUIC = &qc
			}
			return &out
		}
	case *Upstream:
		if d := v.Spec.Discovery; d != nil && d.Token != "" {
			out := *v
			dc := *d
			dc.Token = ""
			out.Spec.Discovery = &dc
			return &out
		}
	case *Site:
		if h := redactedHTTP(v.Spec.HTTP); h != nil {
			out := *v
			out.Spec.HTTP = h
			return &out
		}
	case *Route:
		if h := redactedHTTP(v.Spec.HTTP); h != nil {
			out := *v
			out.Spec.HTTP = h
			return &out
		}
	case *Stream:
		if t := redactedTLS(v.Spec.TLS); t != nil {
			out := *v
			out.Spec.TLS = t
			return &out
		}
	case *Mail:
		if t := redactedTLS(v.Spec.TLS); t != nil {
			out := *v
			out.Spec.TLS = t
			return &out
		}
	}
	return r
}

// KeepSecrets fills the secret fields r leaves empty from cur, the stored
// version, so a resource read back from the API can be written again.
func KeepSecrets(r, cur Resource) {
	switch v := r.(type) {
	case *Certificate:
		c, ok := cur.(*Certificate)
		if ok && v.Spec.KeyPEM == "" {
			v.Spec.KeyPEM = c.Spec.KeyPEM
			if len(v.Spec.KeyPasswords) == 0 {
				v.Spec.KeyPasswords = c.Spec.KeyPasswords
			}
		}
		if ok && v.Spec.DNS != nil && c.Spec.DNS != nil && c.Spec.DNS.Provider == v.Spec.DNS.Provider {
			old := c.Spec.DNS.Secrets()
			for i, f := range v.Spec.DNS.Secrets() {
				if *f == "" {
					*f = *old[i]
				}
			}
		}
	case *Policy:
		if c, ok := cur.(*Policy); ok && v.Spec.OIDC != nil && v.Spec.OIDC.ClientSecret == "" && c.Spec.OIDC != nil {
			v.Spec.OIDC.ClientSecret = c.Spec.OIDC.ClientSecret
		}
	case *Listener:
		if c, ok := cur.(*Listener); ok {
			keepTicketKeys(v.Spec.TLS, c.Spec.TLS)
			if v.Spec.QUIC != nil && v.Spec.QUIC.HostKey == "" && c.Spec.QUIC != nil {
				v.Spec.QUIC.HostKey = c.Spec.QUIC.HostKey
			}
		}
	case *Upstream:
		// The token stays with the registry it was given for.
		if c, ok := cur.(*Upstream); ok {
			d, o := v.Spec.Discovery, c.Spec.Discovery
			if d != nil && o != nil && d.Token == "" && d.Provider == o.Provider && d.Endpoint == o.Endpoint {
				d.Token = o.Token
			}
		}
	case *Site:
		if c, ok := cur.(*Site); ok {
			keepLinkSecret(v.Spec.HTTP, c.Spec.HTTP)
		}
	case *Route:
		if c, ok := cur.(*Route); ok {
			keepLinkSecret(v.Spec.HTTP, c.Spec.HTTP)
		}
	case *Stream:
		if c, ok := cur.(*Stream); ok {
			keepTicketKeys(v.Spec.TLS, c.Spec.TLS)
		}
	case *Mail:
		if c, ok := cur.(*Mail); ok {
			keepTicketKeys(v.Spec.TLS, c.Spec.TLS)
		}
	}
}

// redactedTLS is t without its session ticket and ECH keys, or nil when it
// has none.
func redactedTLS(t *ListenerTLS) *ListenerTLS {
	if t == nil || len(t.SessionTicketKeys) == 0 && len(t.ECHKeys) == 0 {
		return nil
	}
	tc := *t
	tc.SessionTicketKeys, tc.ECHKeys = nil, nil
	return &tc
}

// redactedHTTP is h without its secure_link secret, or nil when it has none.
func redactedHTTP(h *HTTPSettings) *HTTPSettings {
	if h == nil || h.SecureLink == nil || h.SecureLink.Secret == "" {
		return nil
	}
	hc, l := *h, *h.SecureLink
	l.Secret = ""
	hc.SecureLink = &l
	return &hc
}

func keepLinkSecret(h, cur *HTTPSettings) {
	if h == nil || h.SecureLink == nil || cur == nil || cur.SecureLink == nil {
		return
	}
	if l := h.SecureLink; l.Secret == "" && l.Link == "" && l.MD5 == "" {
		l.Secret = cur.SecureLink.Secret
	}
}

func keepTicketKeys(t, cur *ListenerTLS) {
	if t == nil || cur == nil {
		return
	}
	if len(t.SessionTicketKeys) == 0 {
		t.SessionTicketKeys = cur.SessionTicketKeys
	}
	if len(t.ECHKeys) == 0 {
		t.ECHKeys = cur.ECHKeys
	}
}
