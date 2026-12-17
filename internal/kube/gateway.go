package kube

import (
	"cmp"
	"fmt"
	"regexp"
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

// routeResult is what a sync decided about one route per parent.
type routeResult struct {
	parent   parentRef
	accepted problem // reason "" when accepted
	refs     problem // reason "" when every backend resolved
}

// acceptedListener is a Gateway listener the builder accepted, with the
// proxelo listener or stream it runs on.
type acceptedListener struct {
	gw     *gateway
	spec   gatewayListener
	l      *model.Listener // HTTP and HTTPS
	stream *streamBuild    // TLS passthrough, TCP and UDP
	res    *listenerResult
	cert   *model.Certificate
	// inert listeners have unresolved references: routes attach to them
	// and are counted, as the Gateway API asks, but nothing serves.
	inert bool
}

// protocolKinds are the route kinds each listener protocol takes.
var protocolKinds = map[string][]string{
	"HTTP":  {"HTTPRoute", "GRPCRoute"}, // gRPC over h2c
	"HTTPS": {"HTTPRoute", "GRPCRoute"},
	"TLS":   {"TLSRoute"},
	"TCP":   {"TCPRoute"},
	"UDP":   {"UDPRoute"},
}

func (a acceptedListener) takes(kind string) bool {
	return slices.ContainsFunc(a.res.kinds, func(k routeGroupKind) bool { return k.Kind == kind })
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
	slices.SortStableFunc(out, func(a, c *gateway) int { return olderFirst(a.Metadata, c.Metadata) })
	return out, classes
}

// olderFirst orders objects by creation, then by key: the older object
// keeps what two of them claim.
func olderFirst(a, c objectMeta) int {
	if d := a.CreationTimestamp.Compare(c.CreationTimestamp); d != 0 {
		return d
	}
	return strings.Compare(a.key(), c.key())
}

// gateways adds the listeners of Proxelo's Gateways and the routes
// attached to them. Route results are keyed "Kind/namespace/name".
func (b *builder) gateways() (map[string]*gatewayResult, map[string][]routeResult) {
	gws, _ := ourGateways(b.w)
	gwResults := map[string]*gatewayResult{}
	var accepted []acceptedListener
	for _, g := range gws {
		res := &gatewayResult{accepted: true}
		gwResults[g.Metadata.key()] = res
		for _, ls := range g.Spec.Listeners {
			lr, a, ok := b.gatewayListener(g, ls)
			if ok {
				accepted = append(accepted, a)
			} else if lr.accepted.ok() && len(lr.kinds) > 0 {
				a.inert = true
				accepted = append(accepted, a)
			}
			if !ok {
				lr.programmed = problem{"Invalid", "the listener is not programmed"}
			}
			res.listeners = append(res.listeners, lr)
		}
	}
	// Bind results to the accepted listeners now the slices are complete.
	for i := range accepted {
		res := gwResults[accepted[i].gw.Metadata.key()]
		for j := range res.listeners {
			if res.listeners[j].name == accepted[i].spec.Name {
				accepted[i].res = &res.listeners[j]
			}
		}
	}
	results := map[string][]routeResult{}
	b.httpRoutes(accepted, results)
	b.grpcRoutes(accepted, results)
	b.l4Routes("TLSRoute", b.w.tlsRoutes, accepted, results)
	b.l4Routes("TCPRoute", b.w.tcpRoutes, accepted, results)
	b.l4Routes("UDPRoute", b.w.udpRoutes, accepted, results)
	return gwResults, results
}

// gatewayListener checks one Gateway listener and makes what it runs on.
func (b *builder) gatewayListener(g *gateway, ls gatewayListener) (listenerResult, acceptedListener, bool) {
	lr := listenerResult{name: ls.Name}
	supported, known := protocolKinds[ls.Protocol]
	if !known {
		lr.accepted = problem{"UnsupportedProtocol", fmt.Sprintf("protocol %s is not supported; use HTTP, HTTPS, TLS, TCP or UDP", ls.Protocol)}
		return lr, acceptedListener{}, false
	}
	for _, k := range supported {
		lr.kinds = append(lr.kinds, routeGroupKind{Group: gatewayGroup, Kind: k})
	}
	if ls.AllowedRoutes != nil && len(ls.AllowedRoutes.Kinds) > 0 {
		// Any kind it cannot take makes ResolvedRefs false; the listener
		// still serves the kinds it can.
		lr.kinds = nil
		for _, k := range ls.AllowedRoutes.Kinds {
			if slices.Contains(supported, k.Kind) && (k.Group == nil || *k.Group == gatewayGroup) {
				lr.kinds = append(lr.kinds, routeGroupKind{Group: gatewayGroup, Kind: k.Kind})
			} else {
				lr.refs = problem{"InvalidRouteKinds", fmt.Sprintf("a %s listener takes %s", ls.Protocol, strings.Join(supported, " and "))}
			}
		}
		if len(lr.kinds) == 0 {
			return lr, acceptedListener{}, false
		}
	}
	a := acceptedListener{gw: g, spec: ls}
	switch ls.Protocol {
	case "HTTP", "HTTPS":
		tls := ls.Protocol == "HTTPS"
		if tls {
			if ls.TLS == nil || (ls.TLS.Mode != "" && ls.TLS.Mode != "Terminate") {
				lr.accepted = problem{"UnsupportedValue", "HTTPS listeners need tls.mode Terminate"}
				return lr, a, false
			}
			c, p := b.listenerCert(g, ls)
			if !p.ok() {
				lr.refs = p
				return lr, a, false
			}
			a.cert = c
		}
		l, ok := b.listener(ls.Port, tls)
		if !ok {
			lr.accepted = problem{"PortUnavailable", fmt.Sprintf("port %d is used with another protocol", ls.Port)}
			return lr, a, false
		}
		a.l = l
	case "TLS":
		if ls.TLS == nil || ls.TLS.Mode != "Passthrough" {
			lr.accepted = problem{"UnsupportedValue", "TLS listeners need tls.mode Passthrough; use HTTPS to terminate TLS"}
			return lr, a, false
		}
		fallthrough
	default:
		st, ok := b.stream(ls.Port, strings.ToLower(ls.Protocol))
		if !ok {
			lr.accepted = problem{"PortUnavailable", fmt.Sprintf("port %d is used with another protocol", ls.Port)}
			return lr, a, false
		}
		a.stream = st
	}
	return lr, a, true
}

// listenerCert is the certificate of an HTTPS listener's first
// certificateRef.
func (b *builder) listenerCert(g *gateway, ls gatewayListener) (*model.Certificate, problem) {
	if len(ls.TLS.CertificateRefs) == 0 {
		return nil, problem{"InvalidCertificateRef", "an HTTPS listener needs a certificateRef"}
	}
	ref := ls.TLS.CertificateRefs[0]
	if (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Secret") {
		return nil, problem{"InvalidCertificateRef", "certificateRefs must be Secrets"}
	}
	ns := g.Metadata.Namespace
	if ref.Namespace != nil && *ref.Namespace != ns {
		if !b.granted(gatewayGroup, "Gateway", ns, "", "Secret", *ref.Namespace, ref.Name) {
			return nil, problem{"RefNotPermitted", fmt.Sprintf("no ReferenceGrant in %s allows Secret %s", *ref.Namespace, ref.Name)}
		}
		ns = *ref.Namespace
	}
	c, err := b.cert(ns, ref.Name, "Gateway/"+g.Metadata.key())
	if err != "" {
		return nil, problem{"InvalidCertificateRef", err}
	}
	return c, problem{}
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
	// Several route wildcards can narrow to the listener's one name.
	slices.Sort(out)
	return slices.Compact(out)
}

// isolate drops the hosts a more specific listener on the same port
// claims (listener isolation): a request for abc.foo.example.com is only
// routed by the routes of a listener for that name, even when a listener
// for *.example.com or without a hostname takes routes naming it.
func isolate(a acceptedListener, hosts []string, listeners []acceptedListener) []string {
	mine := ""
	if a.spec.Hostname != nil {
		mine = *a.spec.Hostname
	}
	var out []string
	for _, h := range hosts {
		taken := false
		for _, o := range listeners {
			if o.l != a.l || o.spec.Hostname == nil || *o.spec.Hostname == "" || *o.spec.Hostname == mine {
				continue
			}
			oh := *o.spec.Hostname
			if specificity(oh) > specificity(mine) && (oh == h || wildMatch(oh, h)) {
				taken = true
				break
			}
		}
		if !taken {
			out = append(out, h)
		}
	}
	return out
}

// specificity ranks listener hostnames: none, then wildcards by length,
// then exact names.
func specificity(h string) int {
	switch {
	case h == "":
		return 0
	case strings.HasPrefix(h, "*."):
		return 1 + len(h)
	}
	return 1 << 20
}

// wildMatch reports whether the wildcard pattern "*.x" covers host.
func wildMatch(pattern, host string) bool {
	suffix, ok := strings.CutPrefix(pattern, "*")
	return ok && strings.HasSuffix(host, suffix) && len(host) > len(suffix) && !strings.HasPrefix(host, "*")
}

// attach finds the accepted listeners a route of kind is a child of and
// calls add with each and the hostnames it serves there (nil for an L4
// route without hostnames); add returns a backend problem. refs are the
// route's backendRefs per rule, checked on listeners that serve nothing.
// It returns the route's result per parentRef of Proxelo's Gateways.
func (b *builder) attach(kind string, m objectMeta, parents []parentRef, routeHosts []string, refs [][]backendRef, listeners []acceptedListener, add func(a acceptedListener, hosts []string) problem) []routeResult {
	check := func() problem {
		for _, r := range refs {
			if _, p := b.backends(m, kind, r); !p.ok() {
				return p
			}
		}
		return problem{}
	}
	ns := m.Namespace
	var out []routeResult
	for _, pr := range parents {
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
		attached, allowed := 0, 0
		for _, a := range mine {
			if !a.takes(kind) || !b.allows(a, ns) {
				continue
			}
			allowed++
			var hosts []string
			if kind != "TCPRoute" && kind != "UDPRoute" {
				if hosts = hostnames(a.spec.Hostname, routeHosts); len(hosts) == 0 {
					continue
				}
				if a.l != nil {
					hosts = isolate(a, hosts, listeners)
				}
			}
			attached++
			a.res.attached++
			if a.inert {
				// Nothing serves here, but the route's own references
				// are still reported.
				if p := check(); !p.ok() && rr.refs.ok() {
					rr.refs = p
				}
				continue
			}
			if p := add(a, hosts); !p.ok() && rr.refs.ok() {
				rr.refs = p
			}
		}
		switch {
		case len(mine) == 0:
			rr.accepted = problem{"NoMatchingParent", "no accepted listener of the Gateway matches the parentRef"}
		case allowed == 0:
			rr.accepted = problem{"NotAllowedByListeners", fmt.Sprintf("the Gateway's listeners do not take %ss from this namespace", kind)}
		case attached == 0:
			rr.accepted = problem{"NoMatchingListenerHostname", "no listener hostname matches the route's hostnames"}
		}
		out = append(out, rr)
	}
	return out
}

func ruleRefs[R any](rules []R, refs func(R) []backendRef) [][]backendRef {
	out := make([][]backendRef, len(rules))
	for i, r := range rules {
		out[i] = refs(r)
	}
	return out
}

func sortedRoutes[T any](items []T, meta func(*T) objectMeta) []*T {
	out := make([]*T, len(items))
	for i := range items {
		out[i] = &items[i]
	}
	slices.SortStableFunc(out, func(a, c *T) int { return olderFirst(meta(a), meta(c)) })
	return out
}

func (b *builder) httpRoutes(listeners []acceptedListener, results map[string][]routeResult) {
	for _, hr := range sortedRoutes(b.w.routes, func(r *httpRoute) objectMeta { return r.Metadata }) {
		source := "HTTPRoute/" + hr.Metadata.key()
		rs := b.attach("HTTPRoute", hr.Metadata, hr.Spec.ParentRefs, hr.Spec.Hostnames, ruleRefs(hr.Spec.Rules, func(r httpRouteRule) []backendRef { return r.BackendRefs }), listeners, func(a acceptedListener, hosts []string) problem {
			var first problem
			for _, h := range hosts {
				s := b.site(a.l, h)
				if a.cert != nil {
					b.addCert(a.l, s, a.cert)
				}
				if p := b.rules(s, hr, source); !p.ok() && first.ok() {
					first = p
				}
			}
			return first
		})
		if rs != nil {
			results[source] = rs
		}
	}
}

// grpcRoutes adds GRPCRoutes as gRPC routes: a method match is a path
// match on /service/method.
func (b *builder) grpcRoutes(listeners []acceptedListener, results map[string][]routeResult) {
	for _, gr := range sortedRoutes(b.w.grpcRoutes, func(r *grpcRoute) objectMeta { return r.Metadata }) {
		source := "GRPCRoute/" + gr.Metadata.key()
		rs := b.attach("GRPCRoute", gr.Metadata, gr.Spec.ParentRefs, gr.Spec.Hostnames, ruleRefs(gr.Spec.Rules, func(r grpcRule) []backendRef { return r.BackendRefs }), listeners, func(a acceptedListener, hosts []string) problem {
			var first problem
			for _, h := range hosts {
				s := b.site(a.l, h)
				if a.cert != nil {
					b.addCert(a.l, s, a.cert)
				}
				for ri, rule := range gr.Spec.Rules {
					spec, p := b.grpcRuleSpec(gr.Metadata, rule.Filters, rule.BackendRefs, source)
					if !p.ok() && first.ok() {
						first = p
					}
					matches := rule.Matches
					if len(matches) == 0 {
						matches = append(matches, struct {
							Method *struct {
								Type    *string `json:"type,omitempty"`
								Service *string `json:"service,omitempty"`
								Method  *string `json:"method,omitempty"`
							} `json:"method,omitempty"`
							Headers []valueMatch `json:"headers,omitempty"`
						}{})
					}
					for mi, m := range matches {
						var match model.Match
						match.Path = model.PathMatch{Type: model.PathPrefix, Value: "/"}
						if mm := m.Method; mm != nil {
							match.Path = grpcPath(mm.Type, mm.Service, mm.Method)
						}
						for _, h := range m.Headers {
							match.Headers = append(match.Headers, valueMatchOf(h))
						}
						b.route(s, match, spec, fmt.Sprintf("%s/%d/%d", source, ri, mi), source)
					}
				}
			}
			return first
		})
		if rs != nil {
			results[source] = rs
		}
	}
}

// grpcPath is the path match of a GRPCRoute method match.
func grpcPath(typ, service, method *string) model.PathMatch {
	svc, m := "", ""
	if service != nil {
		svc = *service
	}
	if method != nil {
		m = *method
	}
	if typ != nil && *typ == "RegularExpression" {
		return model.PathMatch{Type: model.PathRegex, Value: "^/" + cmp.Or(svc, "[^/]+") + "/" + cmp.Or(m, "[^/]+") + "$"}
	}
	switch {
	case svc != "" && m != "":
		return model.PathMatch{Type: model.PathExact, Value: "/" + svc + "/" + m}
	case svc != "":
		return model.PathMatch{Type: model.PathPrefix, Value: "/" + svc + "/"}
	case m != "":
		return model.PathMatch{Type: model.PathRegex, Value: "^/[^/]+/" + regexp.QuoteMeta(m) + "$"}
	}
	return model.PathMatch{Type: model.PathPrefix, Value: "/"}
}

// grpcRuleSpec is ruleSpec for a GRPCRoute rule: header modifiers only,
// and the backends spoken to with gRPC.
func (b *builder) grpcRuleSpec(m objectMeta, filters []httpFilter, refs []backendRef, source string) (model.RouteSpec, problem) {
	for _, f := range filters {
		if f.Type != "RequestHeaderModifier" && f.Type != "ResponseHeaderModifier" {
			return b.unavailable(model.RouteSpec{}), problem{"UnsupportedValue", "filter " + f.Type + " is not supported on GRPCRoute"}
		}
	}
	spec, p := b.ruleSpec(m, "GRPCRoute", httpRouteRule{Filters: filters, BackendRefs: refs}, source)
	if spec.Action.Type == model.ActionProxy {
		spec.Action = model.Action{Type: model.ActionGrpc, Grpc: spec.Action.Proxy}
	}
	return spec, p
}

// l4Routes adds TLSRoutes (by SNI name on a passthrough stream), TCPRoutes
// and UDPRoutes (the whole stream) as stream routes.
func (b *builder) l4Routes(kind string, routes []l4Route, listeners []acceptedListener, results map[string][]routeResult) {
	for _, r := range sortedRoutes(routes, func(r *l4Route) objectMeta { return r.Metadata }) {
		source := kind + "/" + r.Metadata.key()
		rs := b.attach(kind, r.Metadata, r.Spec.ParentRefs, r.Spec.Hostnames, ruleRefs(r.Spec.Rules, func(r l4Rule) []backendRef { return r.BackendRefs }), listeners, func(a acceptedListener, hosts []string) problem {
			if len(r.Spec.Rules) == 0 {
				return problem{}
			}
			// One rule: the Gateway API leaves more to the implementation.
			bs, p := b.backends(r.Metadata, kind, r.Spec.Rules[0].BackendRefs)
			if !p.ok() {
				return p
			}
			if len(bs) == 0 {
				return problem{}
			}
			up, err := b.upstream(bs, source)
			if err != "" {
				return problem{"BackendNotFound", err}
			}
			if !b.streamRoute(a.stream, hosts, up, source) {
				return problem{"Conflicted", "an older route already serves these names on this port"}
			}
			return problem{}
		})
		if rs != nil {
			results[source] = rs
		}
	}
}

func (b *builder) ourGateway(ns, name string) bool {
	gws, _ := ourGateways(b.w)
	return slices.ContainsFunc(gws, func(g *gateway) bool { return g.Metadata.Namespace == ns && g.Metadata.Name == name })
}

// rules adds the rules of hr to s and returns the first backend problem.
func (b *builder) rules(s *siteBuild, hr *httpRoute, source string) problem {
	var first problem
	for ri, rule := range hr.Spec.Rules {
		spec, p := b.ruleSpec(hr.Metadata, "HTTPRoute", rule, source)
		if !p.ok() && first.ok() {
			first = p
		}
		matches := rule.Matches
		if len(matches) == 0 {
			matches = []httpRouteMatch{{}}
		}
		for mi, m := range matches {
			spec := spec
			if p := replacePrefix(rule, m, &spec); !p.ok() && first.ok() {
				first = p
			}
			for _, match := range b.match(m) {
				b.route(s, match, spec, fmt.Sprintf("%s/%d/%d", source, ri, mi), source)
			}
		}
	}
	return first
}

// replacePrefix applies a ReplacePrefixMatch of the rule's URLRewrite or
// RequestRedirect, which depends on the match's path prefix, to spec.
func replacePrefix(rule httpRouteRule, m httpRouteMatch, spec *model.RouteSpec) problem {
	var with *string
	redirect := false
	for _, f := range rule.Filters {
		switch {
		case f.Type == "URLRewrite" && f.URLRewrite != nil && f.URLRewrite.Path != nil:
			with = f.URLRewrite.Path.ReplacePrefixMatch
		case f.Type == "RequestRedirect" && f.RequestRedirect != nil && f.RequestRedirect.Path != nil:
			with, redirect = f.RequestRedirect.Path.ReplacePrefixMatch, true
		}
	}
	if with == nil {
		return problem{}
	}
	prefix := "/"
	if m.Path != nil && m.Path.Value != nil {
		prefix = *m.Path.Value
	}
	if m.Path != nil && m.Path.Type != nil && *m.Path.Type != "PathPrefix" {
		return problem{"UnsupportedValue", "replacePrefixMatch needs a PathPrefix match"}
	}
	// What follows the prefix ($1) keeps its leading "/", so /foo/bar
	// with prefix /foo and replacement /xyz becomes /xyz/bar; an empty
	// rest leaves the replacement, or "/" for an empty one.
	regex := "^" + regexp.QuoteMeta(strings.TrimRight(prefix, "/")) + "(/.*)?$"
	repl := strings.TrimRight(*with, "/")
	if !redirect {
		spec.Rewrite = append(spec.Rewrite,
			model.Rewrite{Regex: regex, Replacement: repl + "$1", Flag: model.RewriteBreak})
		if repl == "" {
			// "/foo" with nothing left: the path is "/".
			spec.Rewrite = append([]model.Rewrite{{Regex: "^" + regexp.QuoteMeta(strings.TrimRight(prefix, "/")) + "/?$", Replacement: "/", Flag: model.RewriteBreak}}, spec.Rewrite...)
		}
		return problem{}
	}
	// The redirect's Location is the return text with the path
	// replaced; the rest of it (scheme, host, port) stays.
	ret := spec.Action.Return
	if ret == nil {
		return problem{}
	}
	base := strings.TrimSuffix(ret.Text, "$request_uri")
	flag := model.RewriteRedirect
	if ret.Status == 301 {
		flag = model.RewritePermanent
	}
	path := repl + "$1"
	if repl == "" {
		path = "$1"
	}
	rw := model.Rewrite{Regex: regex, Replacement: base + path, Flag: flag}
	if repl == "" {
		spec.Rewrite = append(spec.Rewrite, model.Rewrite{Regex: "^" + regexp.QuoteMeta(strings.TrimRight(prefix, "/")) + "/?$", Replacement: base + "/", Flag: flag})
	}
	spec.Rewrite = append(spec.Rewrite, rw)
	return problem{}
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
func (b *builder) ruleSpec(m objectMeta, kind string, rule httpRouteRule, source string) (model.RouteSpec, problem) {
	var spec model.RouteSpec
	var policyOps model.HeadersPolicy
	hasHeaders := false
	for _, f := range rule.Filters {
		switch f.Type {
		case "RequestHeaderModifier":
			if f.RequestHeaderModifier != nil {
				mergeOps(&policyOps.Request, headerOps(*f.RequestHeaderModifier))
				hasHeaders = true
			}
		case "ResponseHeaderModifier":
			if f.ResponseHeaderModifier != nil {
				mergeOps(&policyOps.Response, headerOps(*f.ResponseHeaderModifier))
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
		pol := &model.Policy{Meta: meta(model.PolicyKind, m.Name+"-headers", "policy/"+source+fmt.Sprint(policyOps)), Spec: model.PolicySpec{Type: model.PolicyHeaders, Headers: &policyOps}}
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
	bs, p := b.backends(m, kind, rule.BackendRefs)
	if !p.ok() {
		return b.unavailable(spec), p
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

// backends resolves a route's backendRefs to Service ports.
func (b *builder) backends(m objectMeta, kind string, refs []backendRef) ([]backend, problem) {
	ns := m.Namespace
	var bs []backend
	for _, ref := range refs {
		if (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Service") {
			return nil, problem{"InvalidKind", "backendRefs must be Services"}
		}
		bns := ns
		if ref.Namespace != nil && *ref.Namespace != ns {
			if !b.granted(gatewayGroup, kind, ns, "", "Service", *ref.Namespace, ref.Name) {
				return nil, problem{"RefNotPermitted", fmt.Sprintf("no ReferenceGrant in %s allows Service %s", *ref.Namespace, ref.Name)}
			}
			bns = *ref.Namespace
		}
		if ref.Port == nil {
			return nil, problem{"UnsupportedValue", "backendRefs need a port"}
		}
		if _, ok := b.w.services[bns+"/"+ref.Name]; !ok {
			return nil, problem{"BackendNotFound", fmt.Sprintf("Service %s/%s not found", bns, ref.Name)}
		}
		w := int32(1)
		if ref.Weight != nil {
			w = *ref.Weight
		}
		bs = append(bs, backend{ns: bns, name: ref.Name, port: *ref.Port, weight: w})
	}
	return bs, problem{}
}

// unavailable answers 500, as the Gateway API asks for a rule without a
// usable backend.
func (b *builder) unavailable(spec model.RouteSpec) model.RouteSpec {
	spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 500}}
	return spec
}

// mergeOps adds the operations of o to dst; filters of one rule combine
// (a URLRewrite hostname and a RequestHeaderModifier both set request
// headers).
func mergeOps(dst *model.HeaderOps, o model.HeaderOps) {
	for k, v := range o.Set {
		if dst.Set == nil {
			dst.Set = map[string]string{}
		}
		dst.Set[k] = v
	}
	dst.Add = append(dst.Add, o.Add...)
	dst.Remove = append(dst.Remove, o.Remove...)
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
