package kube

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"github.com/null-variable/proxelo/internal/model"
)

// Proxelo's own policies, attached to Gateways and HTTPRoutes of their
// namespace with targetRefs.
const (
	proxeloGroup         = "proxelo.io"
	proxeloAPI           = "/apis/proxelo.io/v1alpha1/"
	listenerPoliciesPath = proxeloAPI + "listenerpolicies"
	wafPoliciesPath      = proxeloAPI + "wafpolicies"
	oidcPoliciesPath     = proxeloAPI + "oidcpolicies"
	luaPoliciesPath      = proxeloAPI + "luapolicies"
)

// corazaModule is what a WAFPolicy without a module runs, coraza-proxy-wasm
// 0.6.0.
const corazaModule = "oci://ghcr.io/corazawaf/coraza-proxy-wasm:0.6.0@sha256:d66f944831428ea27039207fa4019bea55f9ea0a876d7b0dc8cc7c9e385fa4b1"

type nativeObject[S any] struct {
	Metadata objectMeta `json:"metadata"`
	Spec     S          `json:"spec"`
	Status   struct {
		Ancestors []policyAncestor `json:"ancestors,omitempty"`
	} `json:"status"`
}

type secretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key,omitempty"`
}

type listenerPolicy = nativeObject[struct {
	TargetRefs []policyTarget `json:"targetRefs"`
	HTTP3      bool           `json:"http3,omitempty"`
	ECH        *struct {
		SecretRefs []secretKeyRef `json:"secretRefs"`
	} `json:"ech,omitempty"`
}]

type wafPolicy = nativeObject[struct {
	TargetRefs []policyTarget `json:"targetRefs"`
	Module     *struct {
		URL             string `json:"url"`
		SHA256          string `json:"sha256,omitempty"`
		ImagePullSecret string `json:"imagePullSecret,omitempty"`
	} `json:"module,omitempty"`
	Mode             string               `json:"mode,omitempty"`
	CoreRuleSet      *bool                `json:"coreRuleSet,omitempty"`
	Paranoia         uint32               `json:"paranoia,omitempty"`
	AnomalyThreshold uint32               `json:"anomalyThreshold,omitempty"`
	Rules            []string             `json:"rules,omitempty"`
	Exceptions       []model.WAFException `json:"exceptions,omitempty"`
	RequestBody      *bool                `json:"requestBody,omitempty"`
	MaxBody          string               `json:"maxBody,omitempty"`
	Denial           *model.WAFDenial     `json:"denial,omitempty"`
}]

type oidcPolicy = nativeObject[struct {
	TargetRefs      []policyTarget `json:"targetRefs"`
	Issuer          string         `json:"issuer"`
	ClientID        string         `json:"clientID"`
	ClientSecretRef secretKeyRef   `json:"clientSecretRef"`
	RedirectURI     string         `json:"redirectURI,omitempty"`
	Scopes          []string       `json:"scopes,omitempty"`
	Cookie          string         `json:"cookie,omitempty"`
	SessionTimeout  string         `json:"sessionTimeout,omitempty"`
	LogoutURI       string         `json:"logoutURI,omitempty"`
	PostLogoutURI   string         `json:"postLogoutURI,omitempty"`
}]

type luaPolicyObject = nativeObject[struct {
	TargetRefs []policyTarget `json:"targetRefs"`
	Script     string         `json:"script"`
	Backends   []struct {
		Name       string `json:"name"`
		BackendRef struct {
			Name string `json:"name"`
			Port int32  `json:"port"`
		} `json:"backendRef"`
	} `json:"backends,omitempty"`
}]

// nativePolicy is what a sync decided about one of them.
type nativePolicy struct {
	kind, path string
	meta       objectMeta
	targets    []policyTarget
	status     []policyAncestor
	// id is the model's policy; "" when it cannot be had, and then what the
	// policy applies to answers 500.
	id             string
	accepted, refs problem
	// problems are those of each target.
	problems []problem
}

func (p *nativePolicy) source() string { return p.kind + "/" + p.meta.key() }

// readPolicies reads the policies and the Secrets they name, which are not
// of the type that is watched: the periodic sync sees them change.
func (k *Controller) readPolicies(ctx context.Context, w *world) error {
	var err error
	if w.listenerPolicies, err = list[listenerPolicy](ctx, k.c, listenerPoliciesPath); err != nil {
		return err
	}
	if w.wafPolicies, err = list[wafPolicy](ctx, k.c, wafPoliciesPath); err != nil {
		return err
	}
	if w.oidcPolicies, err = list[oidcPolicy](ctx, k.c, oidcPoliciesPath); err != nil {
		return err
	}
	if w.luaPolicies, err = list[luaPolicyObject](ctx, k.c, luaPoliciesPath); err != nil {
		return err
	}
	w.policySecrets = map[string]secret{}
	read := func(ns, name string) error {
		if _, ok := w.policySecrets[ns+"/"+name]; ok {
			return nil
		}
		var s secret
		err := k.c.get(ctx, fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", ns, url.PathEscape(name)), &s)
		if errors.Is(err, errNotFound) {
			return nil
		}
		if err == nil {
			w.policySecrets[ns+"/"+name] = s
		}
		return err
	}
	for _, p := range w.listenerPolicies {
		if p.Spec.ECH == nil {
			continue
		}
		for _, r := range p.Spec.ECH.SecretRefs {
			if err := read(p.Metadata.Namespace, r.Name); err != nil {
				return err
			}
		}
	}
	for _, p := range w.oidcPolicies {
		if err := read(p.Metadata.Namespace, p.Spec.ClientSecretRef.Name); err != nil {
			return err
		}
	}
	return nil
}

// secretValue is what r names in ns.
func (w *world) secretValue(ns string, r secretKeyRef, key string) (string, problem) {
	key = cmp.Or(r.Key, key)
	s, ok := w.policySecrets[ns+"/"+r.Name]
	if !ok {
		return "", problem{"InvalidSecretRef", fmt.Sprintf("Secret %s/%s not found", ns, r.Name)}
	}
	if len(s.Data[key]) == 0 {
		return "", problem{"InvalidSecretRef", fmt.Sprintf("Secret %s/%s has no %s", ns, r.Name, key)}
	}
	return string(s.Data[key]), problem{}
}

// nativePolicies makes the model's policies of the WAFPolicies, OIDCPolicies
// and LuaPolicies, in the order they run in.
func (b *builder) nativePolicies() {
	add := func(kind, path string, m objectMeta, targets []policyTarget, status []policyAncestor) *nativePolicy {
		p := &nativePolicy{kind: kind, path: path, meta: m, targets: targets, status: status}
		for _, t := range targets {
			p.problems = append(p.problems, b.targetProblem(m.Namespace, t))
		}
		b.native = append(b.native, p)
		return p
	}
	use := func(p *nativePolicy, spec model.PolicySpec) {
		pol := &model.Policy{Meta: meta(model.PolicyKind, p.meta.Namespace+"-"+p.meta.Name, "policy/"+p.source()), Spec: spec}
		if es := model.Validate(pol); len(es) > 0 {
			p.accepted = problem{"Invalid", es.Err().Error()}
			return
		}
		b.policies[pol.ID] = pol
		b.from(pol.ID, p.source())
		p.id = pol.ID
	}
	for _, o := range sortedRoutes(b.w.wafPolicies, func(p *wafPolicy) objectMeta { return p.Metadata }) {
		p, s := add("WAFPolicy", wafPoliciesPath, o.Metadata, o.Spec.TargetRefs, o.Status.Ancestors), o.Spec
		plugin := &wasmPlugin{Metadata: o.Metadata}
		plugin.Spec.URL = corazaModule
		if m := s.Module; m != nil {
			plugin.Spec.URL, plugin.Spec.SHA256, plugin.Spec.ImagePullSecret = m.URL, m.SHA256, m.ImagePullSecret
		}
		mod, err := b.wasmModule(plugin, model.WasmPolicy{})
		if err != nil {
			p.refs = problem{"ModuleUnavailable", err.Error()}
		}
		if mod == nil {
			continue
		}
		waf := &model.WAFPolicy{
			Module: mod.Module, Mode: model.WAFBlock, NoCRS: s.CoreRuleSet != nil && !*s.CoreRuleSet, Paranoia: s.Paranoia,
			AnomalyThreshold: s.AnomalyThreshold, Rules: s.Rules, Exceptions: s.Exceptions,
			RequestBody: s.RequestBody == nil || *s.RequestBody, MaxBody: s.MaxBody, Denial: s.Denial,
			// Before users sign in and scripts change the request.
			Phase: model.WasmAuthn,
		}
		if s.Mode == "Detect" {
			waf.Mode = model.WAFDetect
		}
		use(p, model.PolicySpec{Type: model.PolicyWAF, WAF: waf})
	}
	claimed := map[string]string{}
	for _, o := range sortedRoutes(b.w.oidcPolicies, func(p *oidcPolicy) objectMeta { return p.Metadata }) {
		p, s := add("OIDCPolicy", oidcPoliciesPath, o.Metadata, o.Spec.TargetRefs, o.Status.Ancestors), o.Spec
		// A request signs in once: the oldest policy of a target has it.
		for i, t := range p.targets {
			key := p.meta.Namespace + "/" + mustJSON(t)
			if other, ok := claimed[key]; ok && p.problems[i].ok() {
				p.problems[i] = problem{"Conflicted", "OIDCPolicy " + other + " has this target"}
			} else if !ok {
				claimed[key] = p.meta.Name
			}
		}
		var clientSecret string
		if clientSecret, p.refs = b.w.secretValue(p.meta.Namespace, s.ClientSecretRef, "client-secret"); !p.refs.ok() {
			continue
		}
		use(p, model.PolicySpec{Type: model.PolicyOIDC, OIDC: &model.OIDCPolicy{
			Issuer: s.Issuer, ClientID: s.ClientID, ClientSecret: clientSecret, RedirectURI: s.RedirectURI, Scopes: s.Scopes,
			Cookie: s.Cookie, SessionTimeout: s.SessionTimeout, LogoutURI: s.LogoutURI, PostLogoutURI: s.PostLogoutURI,
		}})
	}
	for _, o := range sortedRoutes(b.w.luaPolicies, func(p *luaPolicyObject) objectMeta { return p.Metadata }) {
		p, s := add("LuaPolicy", luaPoliciesPath, o.Metadata, o.Spec.TargetRefs, o.Status.Ancestors), o.Spec
		code, _, err := envoyLua(map[string]any{"inline_code": s.Script})
		if err != nil || code == "" {
			p.accepted = problem{"Invalid", "script: " + cmp.Or(err, errors.New("is empty")).Error()}
			continue
		}
		ups := map[string]string{}
		for _, be := range s.Backends {
			var ref backendRef
			ref.Name, ref.Port = be.BackendRef.Name, &be.BackendRef.Port
			bs, bad := b.backends(o.Metadata, p.kind, []backendRef{ref})
			if bad.ok() {
				bad = b.secure(bs)
			}
			if bad.ok() {
				var msg string
				if ups[be.Name], msg = b.upstream(bs, p.source()); msg != "" {
					bad = problem{"BackendNotFound", msg}
				}
			}
			if !bad.ok() && p.refs.ok() {
				p.refs = problem{bad.reason, fmt.Sprintf("backend %s: %s", be.Name, bad.message)}
			}
		}
		if !p.refs.ok() {
			continue
		}
		sha, err := b.luaModule()
		if err != nil {
			p.refs = problem{"ModuleUnavailable", err.Error()}
			continue
		}
		use(p, model.PolicySpec{Type: model.PolicyWasm, Wasm: luaPolicy(sha, code, ups)})
	}
}

// targetProblem is why a policy in ns cannot apply to t.
func (b *builder) targetProblem(ns string, t policyTarget) problem {
	if t.Group != gatewayGroup {
		return problem{"Invalid", "targets must be of " + gatewayGroup}
	}
	switch t.Kind {
	case "Gateway":
		gws, _ := ourGateways(b.w)
		i := slices.IndexFunc(gws, func(g *gateway) bool { return g.Metadata.Namespace == ns && g.Metadata.Name == t.Name })
		if i < 0 {
			return problem{"TargetNotFound", fmt.Sprintf("Proxelo has no Gateway %s/%s", ns, t.Name)}
		}
		if isWaypoint(gws[i]) {
			return problem{"Invalid", "waypoints take Istio's policies"}
		}
		if t.SectionName != nil && !slices.ContainsFunc(gws[i].Spec.Listeners, func(l gatewayListener) bool { return l.Name == *t.SectionName }) {
			return problem{"TargetNotFound", fmt.Sprintf("Gateway %s/%s has no listener %s", ns, t.Name, *t.SectionName)}
		}
	case "HTTPRoute":
		if !slices.ContainsFunc(b.w.routes, func(r httpRoute) bool { return r.Metadata.Namespace == ns && r.Metadata.Name == t.Name }) {
			return problem{"TargetNotFound", fmt.Sprintf("there is no HTTPRoute %s/%s", ns, t.Name)}
		}
	default:
		return problem{"Invalid", "targets must be Gateways or HTTPRoutes"}
	}
	return problem{}
}

// reach is how close p's target t is to the routes of kind and m on a: 0 not
// at all, 1 the Gateway, 2 the listener, 3 the route itself.
func reach(p *nativePolicy, t policyTarget, a acceptedListener, kind string, m objectMeta) int {
	switch {
	case t.Kind == "Gateway" && a.gw != nil && a.gw.Metadata.Namespace == p.meta.Namespace && a.gw.Metadata.Name == t.Name:
		if t.SectionName == nil {
			return 1
		}
		if a.set == nil && a.spec.Name == *t.SectionName {
			return 2
		}
	case t.Kind == "HTTPRoute" && kind == t.Kind && m.Namespace == p.meta.Namespace && m.Name == t.Name:
		return 3
	}
	return 0
}

// routeGuards are the native policies of the routes being added.
type routeGuards struct {
	ids []string
	// broken: one of them cannot be used.
	broken bool
}

func (b *builder) guardsOf(a acceptedListener, kind string, m objectMeta) routeGuards {
	var g routeGuards
	for _, k := range []string{"WAFPolicy", "OIDCPolicy", "LuaPolicy"} {
		for level := 1; level <= 3; level++ {
			for _, p := range b.native {
				if p.kind != k {
					continue
				}
				for i, t := range p.targets {
					if !p.problems[i].ok() || reach(p, t, a, kind, m) != level {
						continue
					}
					if p.id == "" {
						g.broken = true
					} else if !slices.Contains(g.ids, p.id) {
						g.ids = append(g.ids, p.id)
					}
				}
			}
		}
	}
	return g
}

// apply has spec's requests pass the policies, or refused when one of them
// cannot be used.
func (g routeGuards) apply(b *builder, spec model.RouteSpec) model.RouteSpec {
	if g.broken {
		return b.refuse(spec)
	}
	if len(g.ids) > 0 {
		spec.Policies = slices.Concat(g.ids, spec.Policies)
	}
	return spec
}

// refuse answers 500 without looking at the request.
func (b *builder) refuse(spec model.RouteSpec) model.RouteSpec {
	spec = b.unavailable(spec)
	spec.Policies, spec.Rewrite = nil, nil
	return spec
}

// listenerPolicies applies the ListenerPolicies to the ports of listeners.
// Listeners on one port share these settings.
func (b *builder) listenerPolicies(listeners []acceptedListener) {
	owner := map[string]*nativePolicy{}
	for _, o := range sortedRoutes(b.w.listenerPolicies, func(p *listenerPolicy) objectMeta { return p.Metadata }) {
		p := &nativePolicy{kind: "ListenerPolicy", path: listenerPoliciesPath, meta: o.Metadata, targets: o.Spec.TargetRefs, status: o.Status.Ancestors}
		b.native = append(b.native, p)
		var keys []string
		if e := o.Spec.ECH; e != nil {
			for _, r := range e.SecretRefs {
				pem, bad := b.w.secretValue(p.meta.Namespace, r, "ech.pem")
				if !bad.ok() {
					p.refs = bad
					continue
				}
				keys = append(keys, pem)
			}
		}
		for _, t := range p.targets {
			bad := b.targetProblem(p.meta.Namespace, t)
			if bad.ok() && t.Kind != "Gateway" {
				bad = problem{"Invalid", "a ListenerPolicy applies to Gateways"}
			}
			https := false
			for _, a := range listeners {
				if !bad.ok() || a.l == nil || a.l.Spec.TLS == nil || reach(p, t, a, "", objectMeta{}) == 0 {
					continue
				}
				https = true
				if first := owner[a.l.ID]; first == p {
					continue
				} else if first != nil {
					bad = problem{"Conflicted", fmt.Sprintf("ListenerPolicy %s has port %d", first.meta.key(), a.spec.Port)}
					continue
				}
				old, oldTLS := a.l.Spec, *a.l.Spec.TLS
				before := len(model.Validate(a.l))
				a.l.Spec.HTTP3, a.l.Spec.TLS.ECHKeys = o.Spec.HTTP3, keys
				if es := model.Validate(a.l); len(es) > before {
					a.l.Spec = old
					*a.l.Spec.TLS = oldTLS
					p.accepted = problem{"Invalid", es.Err().Error()}
					continue
				}
				owner[a.l.ID] = p
				b.from(a.l.ID, p.source())
				if o.Spec.HTTP3 {
					key := a.gw.Metadata.key()
					b.http3[key] = append(b.http3[key], gatewayListener{Port: a.spec.Port, Protocol: "UDP"})
				}
			}
			if bad.ok() && !https {
				bad = problem{"Invalid", "the target has no HTTPS listener that is accepted"}
			}
			p.problems = append(p.problems, bad)
		}
	}
}

// nativeStatus writes the status of the native policies, one ancestor per
// target.
func (k *Controller) nativeStatus(ctx context.Context, ps []*nativePolicy) error {
	var errs []error
	for _, p := range ps {
		var ancestors []policyAncestor
		for i, t := range p.targets {
			group, kind, ns := t.Group, t.Kind, p.meta.Namespace
			ref := parentRef{Group: &group, Kind: &kind, Namespace: &ns, Name: t.Name, SectionName: t.SectionName}
			var prev []condition
			for _, a := range p.status {
				if mustJSON(a.AncestorRef) == mustJSON(ref) {
					prev = a.Conditions
				}
			}
			accepted := p.accepted
			if accepted.ok() {
				accepted = p.problems[i]
			}
			gen := p.meta.Generation
			ancestors = append(ancestors, policyAncestor{AncestorRef: ref, ControllerName: GatewayController, Conditions: []condition{
				condOf("Accepted", accepted, "Accepted", gen, prev),
				condOf("ResolvedRefs", p.refs, "ResolvedRefs", gen, prev),
			}})
		}
		if mustJSON(ancestors) == mustJSON(p.status) {
			continue
		}
		path := fmt.Sprintf("%snamespaces/%s/%s/%s", proxeloAPI, p.meta.Namespace, p.path[len(proxeloAPI):], p.meta.Name)
		if err := k.c.patchStatus(ctx, path, map[string]any{"ancestors": ancestors}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
