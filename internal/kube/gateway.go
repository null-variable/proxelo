package kube

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

// GatewayController is the GatewayClass controllerName Proxelo answers to.
const GatewayController = "proxelo.io/gateway-controller"

const gatewayGroup = "gateway.networking.k8s.io"

// gatewayResult is what a sync decided about one Gateway, for its status.
type gatewayResult struct {
	accepted  bool
	reason    string // when not accepted
	listeners []listenerResult
}

type listenerResult struct {
	name     string
	attached int32
	// Problems: a reason and message for Accepted, ResolvedRefs and
	// Programmed false.
	accepted, refs, programmed problem
	kinds                      []routeGroupKind
}

type problem struct {
	reason, message string
}

func (p problem) ok() bool { return p.reason == "" }

// routeResult is what a sync decided about one HTTPRoute per parent.
type routeResult struct {
	parent   parentRef
	accepted problem // reason "" when accepted
	refs     problem // reason "" when every backend resolved
}

// gatewayListener is a Gateway listener the builder accepted, with the
// proxelo listener it runs on.
type acceptedListener struct {
	gw   *gateway
	spec gatewayListener
	l    *model.Listener
	res  *listenerResult
	cert *model.Certificate
}

// ourGateways are the Gateways whose class names Proxelo's controller.
func ourGateways(w *world) ([]*gateway, map[string]bool) {
	classes := map[string]bool{}
	for _, c := range w.gatewayClasses {
		if c.Spec.ControllerName == GatewayController {
			classes[c.Metadata.Name] = true
		}
	}
	var out []*gateway
	for i := range w.gateways {
		if classes[w.gateways[i].Spec.GatewayClassName] {
			out = append(out, &w.gateways[i])
		}
	}
	slices.SortStableFunc(out, func(a, c *gateway) int {
		if d := a.Metadata.CreationTimestamp.Compare(c.Metadata.CreationTimestamp); d != 0 {
			return d
		}
		return strings.Compare(a.Metadata.key(), c.Metadata.key())
	})
	return out, classes
}

// gateways adds the listeners of Proxelo's Gateways and the HTTPRoutes
// attached to them.
func (b *builder) gateways() (map[string]*gatewayResult, map[string][]routeResult) {
	gws, _ := ourGateways(b.w)
	gwResults := map[string]*gatewayResult{}
	var accepted []acceptedListener
	for _, g := range gws {
		res := &gatewayResult{accepted: true}
		gwResults[g.Metadata.key()] = res
		for _, ls := range g.Spec.Listeners {
			lr := listenerResult{name: ls.Name}
			lr.kinds = []routeGroupKind{{Group: gatewayGroup, Kind: "HTTPRoute"}}
			if ls.AllowedRoutes != nil && len(ls.AllowedRoutes.Kinds) > 0 {
				lr.kinds = nil
				for _, k := range ls.AllowedRoutes.Kinds {
					if k.Kind == "HTTPRoute" && (k.Group == nil || *k.Group == gatewayGroup) {
						lr.kinds = append(lr.kinds, routeGroupKind{Group: gatewayGroup, Kind: "HTTPRoute"})
					}
				}
				if len(lr.kinds) == 0 {
					lr.refs = problem{"InvalidRouteKinds", "only HTTPRoute is supported"}
				}
			}
			var cert *model.Certificate
			tls := false
			switch ls.Protocol {
			case "HTTP":
			case "HTTPS":
				tls = true
				if ls.TLS == nil || (ls.TLS.Mode != "" && ls.TLS.Mode != "Terminate") {
					lr.accepted = problem{"UnsupportedValue", "HTTPS listeners need tls.mode Terminate"}
					break
				}
				if len(ls.TLS.CertificateRefs) == 0 {
					lr.refs = problem{"InvalidCertificateRef", "an HTTPS listener needs a certificateRef"}
					break
				}
				ref := ls.TLS.CertificateRefs[0]
				if (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Secret") {
					lr.refs = problem{"InvalidCertificateRef", "certificateRefs must be Secrets"}
					break
				}
				ns := g.Metadata.Namespace
				if ref.Namespace != nil && *ref.Namespace != ns {
					if !b.granted(gatewayGroup, "Gateway", ns, "", "Secret", *ref.Namespace, ref.Name) {
						lr.refs = problem{"RefNotPermitted", fmt.Sprintf("no ReferenceGrant in %s allows Secret %s", *ref.Namespace, ref.Name)}
						break
					}
					ns = *ref.Namespace
				}
				c, err := b.cert(ns, ref.Name, "Gateway/"+g.Metadata.key())
				if err != "" {
					lr.refs = problem{"InvalidCertificateRef", err}
					break
				}
				cert = c
			default:
				lr.accepted = problem{"UnsupportedProtocol", fmt.Sprintf("protocol %s is not supported; use HTTP or HTTPS", ls.Protocol)}
			}
			if lr.accepted.ok() && lr.refs.ok() {
				l, ok := b.listener(ls.Port, tls)
				if !ok {
					lr.accepted = problem{"PortUnavailable", fmt.Sprintf("port %d is used with the other protocol", ls.Port)}
				} else {
					accepted = append(accepted, acceptedListener{gw: g, spec: ls, l: l, cert: cert})
				}
			}
			if !lr.accepted.ok() || !lr.refs.ok() {
				lr.programmed = problem{"Invalid", "the listener is not programmed"}
			}
			res.listeners = append(res.listeners, lr)
		}
	}
	// Bind results to the accepted listeners now the slice is complete.
	for i := range accepted {
		res := gwResults[accepted[i].gw.Metadata.key()]
		for j := range res.listeners {
			if res.listeners[j].name == accepted[i].spec.Name {
				accepted[i].res = &res.listeners[j]
			}
		}
	}
	return gwResults, b.httpRoutes(accepted)
}

// granted reports whether a ReferenceGrant in toNS lets fromKind objects
// in fromNS refer to the toKind object named name.
func (b *builder) granted(fromGroup, fromKind, fromNS, toGroup, toKind, toNS, name string) bool {
	for _, g := range b.w.grants {
		if g.Metadata.Namespace != toNS {
			continue
		}
		from := slices.ContainsFunc(g.Spec.From, func(f struct {
			Group     string `json:"group"`
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
		}) bool {
			return f.Group == fromGroup && f.Kind == fromKind && f.Namespace == fromNS
		})
		to := slices.ContainsFunc(g.Spec.To, func(t struct {
			Group string  `json:"group"`
			Kind  string  `json:"kind"`
			Name  *string `json:"name,omitempty"`
		}) bool {
			return t.Group == toGroup && t.Kind == toKind && (t.Name == nil || *t.Name == name)
		})
		if from && to {
			return true
		}
	}
	return false
}

// allows reports whether a listener takes routes from namespace ns.
func (b *builder) allows(a acceptedListener, ns string) bool {
	from := "Same"
	var sel map[string]string
	if ar := a.spec.AllowedRoutes; ar != nil && ar.Namespaces != nil {
		from = cmp.Or(ar.Namespaces.From, "Same")
		if ar.Namespaces.Selector != nil {
			sel = ar.Namespaces.Selector.MatchLabels
		}
	}
	switch from {
	case "All":
		return true
	case "Selector":
		n, ok := b.w.namespaces[ns]
		if !ok {
			return false
		}
		for k, v := range sel {
			if n.Metadata.Labels[k] != v {
				return false
			}
		}
		return true
	}
	return ns == a.gw.Metadata.Namespace
}

// hostnames intersects a route's hostnames with a listener's: nil when
// none match, [""] for every host.
func hostnames(listener *string, route []string) []string {
	if len(route) == 0 {
		if listener == nil || *listener == "" {
			return []string{""}
		}
		return []string{*listener}
	}
	if listener == nil || *listener == "" {
		return route
	}
	l := *listener
	var out []string
	for _, h := range route {
		switch {
		case h == l, wildMatch(l, h):
			out = append(out, h)
		case wildMatch(h, l):
			out = append(out, l)
		}
	}
	return out
}

// wildMatch reports whether the wildcard pattern "*.x" covers host.
func wildMatch(pattern, host string) bool {
	suffix, ok := strings.CutPrefix(pattern, "*")
	return ok && strings.HasSuffix(host, suffix) && len(host) > len(suffix) && !strings.HasPrefix(host, "*")
}

func (b *builder) httpRoutes(listeners []acceptedListener) map[string][]routeResult {
	routes := slices.Clone(b.w.routes)
	slices.SortStableFunc(routes, func(a, c httpRoute) int {
		if d := a.Metadata.CreationTimestamp.Compare(c.Metadata.CreationTimestamp); d != 0 {
			return d
		}
		return strings.Compare(a.Metadata.key(), c.Metadata.key())
	})
	results := map[string][]routeResult{}
	for i := range routes {
		hr := &routes[i]
		ns := hr.Metadata.Namespace
		source := "HTTPRoute/" + hr.Metadata.key()
		for _, pr := range hr.Spec.ParentRefs {
			if (pr.Group != nil && *pr.Group != gatewayGroup) || (pr.Kind != nil && *pr.Kind != "Gateway") {
				continue
			}
			gwNS := ns
			if pr.Namespace != nil {
				gwNS = *pr.Namespace
			}
			var mine []acceptedListener
			gwFound := false
			for _, a := range listeners {
				if a.gw.Metadata.Namespace != gwNS || a.gw.Metadata.Name != pr.Name {
					continue
				}
				gwFound = true
				if pr.SectionName != nil && *pr.SectionName != a.spec.Name {
					continue
				}
				if pr.Port != nil && *pr.Port != a.spec.Port {
					continue
				}
				mine = append(mine, a)
			}
			if !gwFound && !b.ourGateway(gwNS, pr.Name) {
				continue // another controller's Gateway
			}
			rr := routeResult{parent: pr}
			if gwNS != ns {
				pr.Namespace = &gwNS
			}
			attached := 0
			for _, a := range mine {
				if !b.allows(a, ns) {
					continue
				}
				hosts := hostnames(a.spec.Hostname, hr.Spec.Hostnames)
				if len(hosts) == 0 {
					continue
				}
				attached++
				a.res.attached++
				for _, h := range hosts {
					s := b.site(a.l, h)
					if a.cert != nil {
						b.addCert(a.l, s, a.cert)
					}
					if p := b.rules(s, hr, source); !p.ok() && rr.refs.ok() {
						rr.refs = p
					}
				}
			}
			switch {
			case len(mine) == 0:
				rr.accepted = problem{"NoMatchingParent", "no accepted listener of the Gateway matches the parentRef"}
			case attached == 0 && !slices.ContainsFunc(mine, func(a acceptedListener) bool { return b.allows(a, ns) }):
				rr.accepted = problem{"NotAllowedByListeners", "the Gateway's listeners do not allow routes from this namespace"}
			case attached == 0:
				rr.accepted = problem{"NoMatchingListenerHostname", "no listener hostname matches the route's hostnames"}
			}
			results[hr.Metadata.key()] = append(results[hr.Metadata.key()], rr)
		}
	}
	return results
}

func (b *builder) ourGateway(ns, name string) bool {
	gws, _ := ourGateways(b.w)
	return slices.ContainsFunc(gws, func(g *gateway) bool { return g.Metadata.Namespace == ns && g.Metadata.Name == name })
}

// rules adds the rules of hr to s and returns the first backend problem.
func (b *builder) rules(s *siteBuild, hr *httpRoute, source string) problem {
	var first problem
	for ri, rule := range hr.Spec.Rules {
		spec, p := b.ruleSpec(hr, rule, source)
		if !p.ok() && first.ok() {
			first = p
		}
		matches := rule.Matches
		if len(matches) == 0 {
			matches = []httpRouteMatch{{}}
		}
		for mi, m := range matches {
			for _, match := range b.match(m) {
				b.route(s, match, spec, fmt.Sprintf("%s/%d/%d", source, ri, mi), source)
			}
		}
	}
	return first
}

// match converts an HTTPRoute match; a path prefix gives two routes, as
// for Ingress.
func (b *builder) match(m httpRouteMatch) []model.Match {
	kind, value := "PathPrefix", "/"
	if m.Path != nil {
		if m.Path.Type != nil {
			kind = *m.Path.Type
		}
		if m.Path.Value != nil {
			value = *m.Path.Value
		}
	}
	var base model.Match
	if m.Method != nil {
		base.Methods = []string{*m.Method}
	}
	for _, h := range m.Headers {
		base.Headers = append(base.Headers, valueMatchOf(h))
	}
	for _, q := range m.QueryParams {
		base.Query = append(base.Query, valueMatchOf(q))
	}
	var out []model.Match
	pk := map[string]string{"Exact": "Exact", "PathPrefix": "Prefix", "RegularExpression": "RegularExpression"}[kind]
	for _, p := range pathMatches(cmp.Or(pk, "Prefix"), value) {
		m := base
		m.Path = p
		out = append(out, m)
	}
	return out
}

func valueMatchOf(v valueMatch) model.ValueMatch {
	if v.Type != nil && *v.Type == "RegularExpression" {
		return model.ValueMatch{Name: v.Name, Op: model.OpRegex, Value: v.Value}
	}
	return model.ValueMatch{Name: v.Name, Op: model.OpEquals, Value: v.Value}
}

// ruleSpec converts a rule's filters and backends into a route spec.
func (b *builder) ruleSpec(hr *httpRoute, rule httpRouteRule, source string) (model.RouteSpec, problem) {
	ns := hr.Metadata.Namespace
	var spec model.RouteSpec
	var policyOps model.HeadersPolicy
	hasHeaders := false
	for _, f := range rule.Filters {
		switch f.Type {
		case "RequestHeaderModifier":
			if f.RequestHeaderModifier != nil {
				policyOps.Request = headerOps(*f.RequestHeaderModifier)
				hasHeaders = true
			}
		case "ResponseHeaderModifier":
			if f.ResponseHeaderModifier != nil {
				policyOps.Response = headerOps(*f.ResponseHeaderModifier)
				hasHeaders = true
			}
		case "RequestRedirect":
			r := f.RequestRedirect
			if r == nil {
				continue
			}
			scheme := "$scheme"
			if r.Scheme != nil {
				scheme = *r.Scheme
			}
			host := "$host"
			if r.Hostname != nil {
				host = *r.Hostname
			}
			// Without a port the redirect has none, so a scheme change
			// lands on the scheme's well-known port.
			if r.Port != nil {
				host += ":" + strconv.Itoa(int(*r.Port))
			}
			path := "$request_uri"
			if r.Path != nil && r.Path.ReplaceFullPath != nil {
				path = *r.Path.ReplaceFullPath + "$is_args$args"
			}
			code := 302
			if r.StatusCode != nil {
				code = *r.StatusCode
			}
			spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: uint32(code), Text: scheme + "://" + host + path}}
		case "URLRewrite":
			u := f.URLRewrite
			if u == nil {
				continue
			}
			if u.Hostname != nil {
				if policyOps.Request.Set == nil {
					policyOps.Request.Set = map[string]string{}
				}
				policyOps.Request.Set["Host"] = *u.Hostname
				hasHeaders = true
			}
			if u.Path != nil && u.Path.ReplaceFullPath != nil {
				spec.Rewrite = append(spec.Rewrite, model.Rewrite{Regex: "^.*$", Replacement: *u.Path.ReplaceFullPath, Flag: model.RewriteBreak})
			}
		default:
			return spec, problem{"UnsupportedValue", "filter " + f.Type + " is not supported"}
		}
	}
	if hasHeaders {
		pol := &model.Policy{Meta: meta(model.PolicyKind, hr.Metadata.Name+"-headers", "policy/"+source+fmt.Sprint(policyOps)), Spec: model.PolicySpec{Type: model.PolicyHeaders, Headers: &policyOps}}
		if es := model.Validate(pol); len(es) > 0 {
			return spec, problem{"UnsupportedValue", es.Err().Error()}
		}
		b.policies[pol.ID] = pol
		b.from(pol.ID, source)
		spec.Policies = []string{pol.ID}
	}
	if spec.Action.Type == model.ActionReturn {
		return spec, problem{}
	}
	var bs []backend
	for _, ref := range rule.BackendRefs {
		if (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Service") {
			return b.unavailable(spec), problem{"InvalidKind", "backendRefs must be Services"}
		}
		bns := ns
		if ref.Namespace != nil && *ref.Namespace != ns {
			if !b.granted(gatewayGroup, "HTTPRoute", ns, "", "Service", *ref.Namespace, ref.Name) {
				return b.unavailable(spec), problem{"RefNotPermitted", fmt.Sprintf("no ReferenceGrant in %s allows Service %s", *ref.Namespace, ref.Name)}
			}
			bns = *ref.Namespace
		}
		if ref.Port == nil {
			return b.unavailable(spec), problem{"UnsupportedValue", "backendRefs need a port"}
		}
		if _, ok := b.w.services[bns+"/"+ref.Name]; !ok {
			return b.unavailable(spec), problem{"BackendNotFound", fmt.Sprintf("Service %s/%s not found", bns, ref.Name)}
		}
		w := int32(1)
		if ref.Weight != nil {
			w = *ref.Weight
		}
		bs = append(bs, backend{ns: bns, name: ref.Name, port: *ref.Port, weight: w})
	}
	if len(bs) == 0 {
		return b.unavailable(spec), problem{}
	}
	if len(bs) > 1 && !slices.ContainsFunc(bs, func(x backend) bool { return x.weight > 0 }) {
		return b.unavailable(spec), problem{}
	}
	up, err := b.upstream(bs, source)
	if err != "" {
		return b.unavailable(spec), problem{"BackendNotFound", err}
	}
	spec.Action = model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: up}}
	return spec, problem{}
}

// unavailable answers 500, as the Gateway API asks for a rule without a
// usable backend.
func (b *builder) unavailable(spec model.RouteSpec) model.RouteSpec {
	spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 500}}
	return spec
}

func headerOps(m headerModifier) model.HeaderOps {
	var o model.HeaderOps
	for _, s := range m.Set {
		if o.Set == nil {
			o.Set = map[string]string{}
		}
		o.Set[s.Name] = s.Value
	}
	for _, a := range m.Add {
		o.Add = append(o.Add, model.HeaderValue{Name: a.Name, Value: a.Value})
	}
	o.Remove = m.Remove
	return o
}
