package kube

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

const backendTLSPoliciesPath = "/apis/gateway.networking.k8s.io/v1/backendtlspolicies"

// configMapsPath is only watched: the few ConfigMaps the policies and
// Gateways name are read one by one.
const configMapsPath = "/api/v1/configmaps"

type configMap struct {
	Metadata objectMeta        `json:"metadata"`
	Data     map[string]string `json:"data"`
}

// clusterTrustBundle is CA certificates for the whole cluster. The API is
// beta, and off unless the cluster turns it on.
type clusterTrustBundle struct {
	Spec struct {
		TrustBundle string `json:"trustBundle"`
	} `json:"spec"`
}

const trustBundlesPath = "/apis/certificates.k8s.io/v1beta1/clustertrustbundles"

// trustBundle reports whether r names a ClusterTrustBundle.
func (r localRef) trustBundle() bool {
	return r.Group == "certificates.k8s.io" && r.Kind == "ClusterTrustBundle"
}

type policyTarget struct {
	Group       string  `json:"group"`
	Kind        string  `json:"kind"`
	Name        string  `json:"name"`
	SectionName *string `json:"sectionName,omitempty"`
}

type localRef struct {
	Group string `json:"group"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
}

type backendTLSPolicy struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		TargetRefs []policyTarget `json:"targetRefs"`
		Validation struct {
			CACertificateRefs       []localRef `json:"caCertificateRefs,omitempty"`
			WellKnownCACertificates *string    `json:"wellKnownCACertificates,omitempty"`
			Hostname                string     `json:"hostname"`
			SubjectAltNames         []struct {
				Type     string `json:"type"`
				Hostname string `json:"hostname,omitempty"`
				URI      string `json:"uri,omitempty"`
			} `json:"subjectAltNames,omitempty"`
		} `json:"validation"`
	} `json:"spec"`
	Status struct {
		Ancestors []policyAncestor `json:"ancestors,omitempty"`
	} `json:"status"`
}

type policyAncestor struct {
	AncestorRef    parentRef   `json:"ancestorRef"`
	ControllerName string      `json:"controllerName"`
	Conditions     []condition `json:"conditions"`
}

// policyUse is what a sync decided about one BackendTLSPolicy.
type policyUse struct {
	tls *model.UpstreamTLS // nil when accepted is not ok
	// refs is about the CA references, accepted about the whole policy.
	refs, accepted problem
	// conflicts has every Gateway sending to the policy's targets, with
	// the target another policy took from it, if any.
	conflicts map[string]problem
}

// secure has the backends a BackendTLSPolicy targets reached over TLS as it
// says. A policy that cannot be used is a problem: the backend must not be
// sent to without the checks it asks for.
func (b *builder) secure(bs []backend) problem {
	var first problem
	for i := range bs {
		be := &bs[i]
		if be.invalid {
			continue
		}
		port := ""
		for _, p := range b.w.services[be.ns+"/"+be.name].Spec.Ports {
			if p.Port == be.port {
				port = p.Name
			}
		}
		pol := b.policyOf(be.ns, be.name, port)
		if pol == nil {
			continue
		}
		be.policy = pol.Metadata.key()
		if u := b.policyUse(pol); !u.accepted.ok() {
			be.invalid = true
			if first.ok() {
				first = problem{"InvalidBackendTLSPolicy", fmt.Sprintf("BackendTLSPolicy %s: %s", be.policy, u.accepted.message)}
			}
		}
	}
	return first
}

// policyOf is the policy for a Service port: one naming the port before one
// for the whole Service, then the oldest. The others for the same target are
// in conflict.
func (b *builder) policyOf(ns, svc, port string) *backendTLSPolicy {
	var named, whole *backendTLSPolicy
	take := func(first **backendTLSPolicy, p *backendTLSPolicy, target string) {
		c := problem{}
		if *first == nil {
			*first = p
		} else if *first != p {
			c = problem{"Conflicted", fmt.Sprintf("BackendTLSPolicy %s already targets %s", (*first).Metadata.key(), target)}
		}
		if b.gateway == nil {
			return
		}
		u, gw := b.policyUse(p), b.gateway.Metadata.key()
		if old, ok := u.conflicts[gw]; !ok || old.ok() {
			u.conflicts[gw] = c
		}
	}
	for _, p := range sortedRoutes(b.w.backendTLS, func(p *backendTLSPolicy) objectMeta { return p.Metadata }) {
		if p.Metadata.Namespace != ns {
			continue
		}
		for _, t := range p.Spec.TargetRefs {
			if t.Group != "" || t.Kind != "Service" || t.Name != svc {
				continue
			}
			switch {
			case t.SectionName == nil:
				take(&whole, p, "Service "+svc)
			case *t.SectionName == port && port != "":
				take(&named, p, "port "+port+" of Service "+svc)
			}
		}
	}
	if named != nil {
		return named
	}
	return whole
}

func (b *builder) policyUse(p *backendTLSPolicy) *policyUse {
	key := p.Metadata.key()
	if u, ok := b.policyUses[key]; ok {
		return u
	}
	u := &policyUse{conflicts: map[string]problem{}}
	b.policyUses[key] = u
	v := p.Spec.Validation
	// Chains through intermediates are fine, unlike with nginx's default.
	t := &model.UpstreamTLS{ServerName: strings.ToLower(v.Hostname), SNI: true, Verify: true, Depth: 9}
	for _, n := range v.SubjectAltNames {
		switch n.Type {
		case "Hostname":
			t.VerifyDNSNames = append(t.VerifyDNSNames, strings.ToLower(n.Hostname))
		case "URI":
			t.VerifyURIs = append(t.VerifyURIs, n.URI)
		default:
			u.accepted = problem{"Invalid", fmt.Sprintf("subjectAltNames type %s is not supported", n.Type)}
			return u
		}
	}
	switch {
	case len(v.CACertificateRefs) > 0:
		for _, r := range v.CACertificateRefs {
			ca, pr := b.caCertificates(p.Metadata.Namespace, r)
			if !pr.ok() {
				if u.refs.ok() {
					u.refs = pr
				}
				continue
			}
			t.CA += ca
		}
		if t.CA == "" {
			u.accepted = problem{"NoValidCACertificate", u.refs.message}
			return u
		}
	case v.WellKnownCACertificates == nil || *v.WellKnownCACertificates != "System":
		// An empty CA is the system's store.
		u.accepted = problem{"NoValidCACertificate", "needs caCertificateRefs or wellKnownCACertificates System"}
		return u
	}
	u.tls = t
	return u
}

// caCertificates are the PEM certificates in ca.crt of a ConfigMap in ns, or
// of a ClusterTrustBundle.
func (b *builder) caCertificates(ns string, r localRef) (string, problem) {
	var data, from string
	switch {
	case r.trustBundle():
		tb, ok := b.w.trustBundles[r.Name]
		if !ok {
			return "", problem{"InvalidCACertificateRef", fmt.Sprintf("ClusterTrustBundle %s not found", r.Name)}
		}
		data, from = tb.Spec.TrustBundle, "ClusterTrustBundle "+r.Name
	case r.Group == "" && r.Kind == "ConfigMap":
		cm, ok := b.w.configMaps[ns+"/"+r.Name]
		if !ok {
			return "", problem{"InvalidCACertificateRef", fmt.Sprintf("ConfigMap %s/%s not found", ns, r.Name)}
		}
		data, from = cm.Data["ca.crt"], fmt.Sprintf("ca.crt of ConfigMap %s/%s", ns, r.Name)
	default:
		return "", problem{"InvalidKind", fmt.Sprintf("caCertificateRefs take ConfigMaps and ClusterTrustBundles, not %s", cmp.Or(r.Kind, "an empty kind"))}
	}
	var out bytes.Buffer
	for rest := []byte(data); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", problem{"InvalidCACertificateRef", fmt.Sprintf("%s: %v", from, err)}
		}
		pem.Encode(&out, &pem.Block{Type: block.Type, Bytes: block.Bytes})
	}
	if out.Len() == 0 {
		return "", problem{"InvalidCACertificateRef", fmt.Sprintf("%s has no certificate", from)}
	}
	return out.String(), problem{}
}

// readBackendTLS reads the policies, and the ConfigMaps and
// ClusterTrustBundles they and our Gateways name.
func (k *Controller) readBackendTLS(ctx context.Context, w *world) error {
	var err error
	if w.backendTLS, err = list[backendTLSPolicy](ctx, k.c, backendTLSPoliciesPath); err != nil {
		return err
	}
	w.configMaps = map[string]configMap{}
	w.trustBundles = map[string]clusterTrustBundle{}
	read := func(ns string, r localRef) error {
		if r.trustBundle() {
			if _, ok := w.trustBundles[r.Name]; ok {
				return nil
			}
			var tb clusterTrustBundle
			err := k.c.get(ctx, trustBundlesPath+"/"+r.Name, &tb)
			if errors.Is(err, errNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			w.trustBundles[r.Name] = tb
			return nil
		}
		key := ns + "/" + r.Name
		if _, ok := w.configMaps[key]; ok || r.Group != "" || r.Kind != "ConfigMap" {
			return nil
		}
		var cm configMap
		err := k.c.get(ctx, fmt.Sprintf("/api/v1/namespaces/%s/configmaps/%s", ns, r.Name), &cm)
		if errors.Is(err, errNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		w.configMaps[key] = cm
		return nil
	}
	for _, p := range w.backendTLS {
		for _, r := range p.Spec.Validation.CACertificateRefs {
			if err := read(p.Metadata.Namespace, r); err != nil {
				return err
			}
		}
	}
	gws, _ := ourGateways(w)
	for _, g := range gws {
		for _, v := range g.Spec.TLS.validations() {
			for _, r := range v.CACertificateRefs {
				if err := read(r.in(g.Metadata.Namespace)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// policyStatus writes the status of every BackendTLSPolicy, one ancestor per
// Gateway of ours that sends to its targets.
func (k *Controller) policyStatus(ctx context.Context, w *world, uses map[string]*policyUse) error {
	var errs []error
	for _, p := range w.backendTLS {
		// Ancestors of other controllers stay.
		ancestors := []policyAncestor{}
		var ours []policyAncestor
		for _, a := range p.Status.Ancestors {
			if a.ControllerName == GatewayController {
				ours = append(ours, a)
			} else {
				ancestors = append(ancestors, a)
			}
		}
		if u := uses[p.Metadata.key()]; u != nil {
			gws := make([]string, 0, len(u.conflicts))
			for gw := range u.conflicts {
				gws = append(gws, gw)
			}
			slices.Sort(gws)
			for _, gw := range gws {
				ns, name, _ := strings.Cut(gw, "/")
				group, kind := gatewayGroup, "Gateway"
				ref := parentRef{Group: &group, Kind: &kind, Namespace: &ns, Name: name}
				var prev []condition
				for _, a := range ours {
					if mustJSON(a.AncestorRef) == mustJSON(ref) {
						prev = a.Conditions
					}
				}
				accepted := u.accepted
				if accepted.ok() {
					accepted = u.conflicts[gw]
				}
				gen := p.Metadata.Generation
				ancestors = append(ancestors, policyAncestor{AncestorRef: ref, ControllerName: GatewayController, Conditions: []condition{
					condOf("Accepted", accepted, "Accepted", gen, prev),
					condOf("ResolvedRefs", u.refs, "ResolvedRefs", gen, prev),
				}})
			}
		}
		// The API takes 16.
		ancestors = ancestors[:min(len(ancestors), 16)]
		if len(ancestors) == len(p.Status.Ancestors) && (len(ancestors) == 0 || mustJSON(ancestors) == mustJSON(p.Status.Ancestors)) {
			continue
		}
		path := fmt.Sprintf("/apis/gateway.networking.k8s.io/v1/namespaces/%s/backendtlspolicies/%s", p.Metadata.Namespace, p.Metadata.Name)
		if err := k.c.patchStatus(ctx, path, map[string]any{"ancestors": ancestors}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
