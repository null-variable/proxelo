package kube

import (
	"cmp"
	"fmt"
	"reflect"

	"github.com/null-variable/proxelo/internal/model"
)

// gatewayTLS is a Gateway's spec.tls: the client certificate shown to
// backends, and the check of the clients' own on HTTPS listeners.
type gatewayTLS struct {
	Backend *struct {
		ClientCertificateRef *objectRef `json:"clientCertificateRef,omitempty"`
	} `json:"backend,omitempty"`
	Frontend *struct {
		Default frontendTLS `json:"default"`
		PerPort []struct {
			Port int32       `json:"port"`
			TLS  frontendTLS `json:"tls"`
		} `json:"perPort,omitempty"`
	} `json:"frontend,omitempty"`
}

type frontendTLS struct {
	Validation *frontendValidation `json:"validation,omitempty"`
}

type frontendValidation struct {
	CACertificateRefs []objectRef `json:"caCertificateRefs"`
	Mode              string      `json:"mode,omitempty"`
}

const allowInsecureFallback = "AllowInsecureFallback"

// in is the namespace r names, else ns, and r within it.
func (r objectRef) in(ns string) (string, localRef) {
	l := localRef{Name: r.Name}
	if r.Namespace != nil {
		ns = *r.Namespace
	}
	if r.Group != nil {
		l.Group = *r.Group
	}
	if r.Kind != nil {
		l.Kind = *r.Kind
	}
	return ns, l
}

// validations are every client certificate check t has.
func (t *gatewayTLS) validations() []*frontendValidation {
	if t == nil || t.Frontend == nil {
		return nil
	}
	var out []*frontendValidation
	if v := t.Frontend.Default.Validation; v != nil {
		out = append(out, v)
	}
	for _, p := range t.Frontend.PerPort {
		if v := p.TLS.Validation; v != nil {
			out = append(out, v)
		}
	}
	return out
}

// insecure reports whether any of t's checks lets unchecked clients in.
func (t *gatewayTLS) insecure() bool {
	for _, v := range t.validations() {
		if v.Mode == allowInsecureFallback {
			return true
		}
	}
	return false
}

// validation is the check for HTTPS listeners on port: the port's own
// settings, even when they have none, before the default.
func (t *gatewayTLS) validation(port int32) *frontendValidation {
	if t == nil || t.Frontend == nil {
		return nil
	}
	for _, p := range t.Frontend.PerPort {
		if p.Port == port {
			return p.TLS.Validation
		}
	}
	return t.Frontend.Default.Validation
}

// clientAuth is the client certificate check of g's HTTPS listeners on
// port, nil for none. refs is the first CA that cannot be used; the others
// still count, and without any accepted is a problem too.
func (b *builder) clientAuth(g *gateway, port int32) (auth *model.ClientAuth, refs, accepted problem) {
	v := g.Spec.TLS.validation(port)
	if v == nil {
		return nil, refs, accepted
	}
	// Chains through intermediates are fine, unlike with nginx's default.
	auth = &model.ClientAuth{Mode: model.ClientAuthRequire, Reject: true, Depth: 9}
	switch v.Mode {
	case "", "AllowValidOnly":
	case allowInsecureFallback:
		auth.Mode, auth.Reject = model.ClientAuthOptionalNoCA, false
	default:
		return nil, refs, problem{"UnsupportedValue", fmt.Sprintf("frontend validation mode %s is not supported", v.Mode)}
	}
	for _, r := range v.CACertificateRefs {
		ca, p := b.frontendCA(g, r)
		if !p.ok() && refs.ok() {
			refs = p
		}
		auth.CA += ca
	}
	if auth.CA == "" {
		return nil, refs, problem{"NoValidCACertificate", cmp.Or(refs.message, "needs caCertificateRefs")}
	}
	return auth, refs, accepted
}

func (b *builder) frontendCA(g *gateway, r objectRef) (string, problem) {
	ns, l := r.in(g.Metadata.Namespace)
	if l.trustBundle() {
		return b.caCertificates("", l)
	}
	if l.Group != "" || l.Kind != "ConfigMap" {
		return "", problem{"InvalidCACertificateKind", fmt.Sprintf("caCertificateRefs take ConfigMaps and ClusterTrustBundles, not %s", cmp.Or(l.Kind, "an empty kind"))}
	}
	if ns != g.Metadata.Namespace && !b.granted(gatewayGroup, "Gateway", g.Metadata.Namespace, "", "ConfigMap", ns, l.Name) {
		return "", problem{"RefNotPermitted", fmt.Sprintf("no ReferenceGrant in %s allows ConfigMap %s", ns, l.Name)}
	}
	return b.caCertificates(ns, l)
}

// httpsListener is the listener on g's port with its client certificate
// check. A port has one check, so whoever has the port first keeps it and a
// listener asking for another is refused rather than served without it.
func (b *builder) httpsListener(g *gateway, port int32, auth *model.ClientAuth) (*model.Listener, problem) {
	before := len(b.listeners)
	l, ok := b.listener(b.gatewayPool(g), port, true)
	if !ok {
		return nil, problem{"PortUnavailable", fmt.Sprintf("port %d is used with another protocol", port)}
	}
	if len(b.listeners) > before {
		l.Spec.TLS.ClientAuth = auth
	} else if !reflect.DeepEqual(l.Spec.TLS.ClientAuth, auth) {
		return nil, problem{"PortUnavailable", fmt.Sprintf("port %d is used with another client certificate validation", port)}
	}
	return l, problem{}
}

// backendCertificate resolves the client certificate g shows to the
// backends reached over TLS. Without a usable one they are sent none.
func (b *builder) backendCertificate(g *gateway) problem {
	if !g.Spec.TLS.showsCertificate() {
		return problem{}
	}
	c, p := b.gatewayCert(owner{"Gateway", g.Metadata}, *g.Spec.TLS.Backend.ClientCertificateRef, "InvalidClientCertificateRef")
	if p.ok() {
		b.clientCerts[g.Metadata.key()] = c.ID
	}
	return p
}

func (t *gatewayTLS) showsCertificate() bool {
	return t != nil && t.Backend != nil && t.Backend.ClientCertificateRef != nil
}
