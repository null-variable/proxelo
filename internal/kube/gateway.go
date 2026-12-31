package kube

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/null-variable/proxelo/internal/model"
)

// GatewayController is the GatewayClass controllerName Proxelo answers to.
const GatewayController = "proxelo.io/gateway-controller"

const gatewayGroup = "gateway.networking.k8s.io"

// gatewayResult is what a sync decided about one Gateway, for its status.
type gatewayResult struct {
	// Why the Gateway is not accepted; reason "" when it is.
	invalid problem
	// Why tls.backend.clientCertificateRef cannot be used.
	clientCert problem
	listeners  []*listenerResult
	// Accepted listeners of its ListenerSets.
	extra []gatewayListener
}

// rejected is why the Gateway is not accepted: its own problem, or that
// none of its listeners is.
func (r *gatewayResult) rejected() problem {
	if !r.invalid.ok() {
		return r.invalid
	}
	if len(r.extra) == 0 && !slices.ContainsFunc(r.listeners, func(l *listenerResult) bool { return l.accepted.ok() }) {
		return problem{"ListenersNotValid", "no listener is accepted; see their conditions"}
	}
	return problem{}
}

// staticAddresses are the IP addresses a Gateway asks for; an address
// with an empty value asks for one assigned as usual, which is what no
// address does too. Any other type makes the Gateway not accepted.
func staticAddresses(g *gateway) ([]string, problem) {
	var ips []string
	for _, a := range g.Spec.Addresses {
		if a.Type != nil && *a.Type != "IPAddress" {
			return nil, problem{"UnsupportedAddress", fmt.Sprintf("address type %s is not supported; use IPAddress", *a.Type)}
		}
		if a.Routability != "" && a.Routability != routableCluster {
			return nil, problem{"UnsupportedAddress", fmt.Sprintf("routability %s is not supported; use Cluster or none", a.Routability)}
		}
		if a.Routability != g.Spec.Addresses[0].Routability {
			return nil, problem{"UnsupportedAddress", "addresses of different routability are not supported"}
		}
		if a.Value == "" {
			continue
		}
		if _, err := netip.ParseAddr(a.Value); err != nil {
			return nil, problem{"UnsupportedAddress", fmt.Sprintf("%q is not an IP address", a.Value)}
		}
		ips = append(ips, a.Value)
	}
	return ips, problem{}
}

// routableCluster is the routability of a cluster IP.
const routableCluster = "Cluster"

// clusterOnly reports whether g asks to be reached only in the cluster.
func clusterOnly(g *gateway) bool {
	return len(g.Spec.Addresses) > 0 && g.Spec.Addresses[0].Routability == routableCluster
}

// unbound is the first of a Gateway's static addresses it was not given,
// as the problem keeping it from being programmed.
func unbound(static []string, got []gatewayAddress) problem {
	for _, ip := range static {
		if !slices.ContainsFunc(got, func(a gatewayAddress) bool { return a.Type == "IPAddress" && a.Value == ip }) {
			return problem{"AddressNotUsable", fmt.Sprintf("the Gateway did not get address %s", ip)}
		}
	}
	return problem{}
}

type listenerResult struct {
	name     string
	attached int32
	// Problems: a reason and message for Accepted, ResolvedRefs and
	// Programmed false.
	accepted, refs, programmed problem
	// Set when a listener before it on the Gateway has its port or name.
	conflict problem
	kinds    []routeGroupKind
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
	set    *listenerSet // nil: one of the Gateway's own
	spec   gatewayListener
	l      *model.Listener // HTTP and HTTPS
	stream *streamBuild    // TLS, TCP and UDP
	res    *listenerResult
	cert   *model.Certificate
	// auth are the policies of its filters, asked before routing.
	auth []string
	// mesh is the Service port served, for a route attached to a Service.
	mesh *meshPort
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
		res := &gatewayResult{}
		gwResults[g.Metadata.key()] = res
		_, p := staticAddresses(g)
		if p.ok() && clusterOnly(g) && b.gatewayPool(g) == "" {
			p = problem{"UnsupportedAddress", "routability Cluster needs proxies of the Gateway's own; this one runs on shared ones"}
		}
		if !p.ok() {
			res.invalid = p
			b.listenerSets(g, res, nil)
			continue
		}
		// Proxelo takes no parameters for a Gateway's infrastructure.
		if inf := g.Spec.Infrastructure; inf != nil && inf.ParametersRef != nil {
			pr := inf.ParametersRef
			res.invalid = problem{"InvalidParameters", fmt.Sprintf("parametersRef %s/%s %s is not supported", pr.Group, pr.Kind, pr.Name)}
			b.listenerSets(g, res, nil)
			continue
		}
		res.clientCert = b.backendCertificate(g)
		var taken claims
		add := func(set *listenerSet, ls gatewayListener) *listenerResult {
			lr, a := b.addListener(g, set, ls, &taken)
			if a != nil {
				accepted = append(accepted, *a)
			}
			return lr
		}
		for _, ls := range g.Spec.Listeners {
			res.listeners = append(res.listeners, add(nil, ls))
		}
		b.listenerSets(g, res, add)
	}
	separateNames(accepted)
	b.nativePolicies()
	b.listenerPolicies(accepted)
	results := map[string][]routeResult{}
	b.httpRoutes(accepted, results)
	b.grpcRoutes(accepted, results)
	// TLSRoutes go before TCPRoutes on a Service's port (GEP-1294).
	b.l4Routes("TLSRoute", b.w.tlsRoutes, accepted, results)
	b.l4Routes("TCPRoute", b.w.tcpRoutes, accepted, results)
	b.meshServices(accepted)
	b.l4Routes("UDPRoute", b.w.udpRoutes, accepted, results)
	return gwResults, results
}

// separateNames has each HTTPS port answer 421 to a request for a hostname
// another Gateway listener on it serves than the one the connection's SNI
// name chose: browsers reuse a connection for every name its certificate
// covers.
func separateNames(listeners []acceptedListener) {
	for _, a := range listeners {
		if a.inert || a.l == nil || a.l.Spec.TLS == nil {
			continue
		}
		name := ""
		if a.spec.Hostname != nil {
			name = *a.spec.Hostname
		}
		if t := a.l.Spec.TLS; !slices.Contains(t.SeparateNames, name) {
			t.SeparateNames = append(t.SeparateNames, name)
		}
	}
	for _, a := range listeners {
		if a.l == nil || a.l.Spec.TLS == nil {
			continue
		}
		// A lone catch-all has nothing to tell apart.
		if t := a.l.Spec.TLS; len(t.SeparateNames) == 1 && t.SeparateNames[0] == "" {
			t.SeparateNames = nil
		}
	}
}

// addListener is gatewayListener with the result routes count on. The
// listener is nil when routes cannot attach to it.
func (b *builder) addListener(g *gateway, set *listenerSet, ls gatewayListener, taken *claims) (*listenerResult, *acceptedListener) {
	lr, a, ok := b.gatewayListener(g, set, ls, taken)
	if !ok {
		lr.programmed = problem{"Invalid", "the listener is not programmed"}
		if !lr.conflict.ok() {
			lr.accepted, lr.programmed = lr.conflict, lr.conflict
		}
		if !lr.accepted.ok() || len(lr.kinds) == 0 {
			return &lr, nil
		}
		a.inert = true
	}
	a.res = &lr
	return &lr, &a
}

// gatewayListener checks one listener of a Gateway or of a ListenerSet on it
// and makes what it runs on.
func (b *builder) gatewayListener(g *gateway, set *listenerSet, ls gatewayListener, taken *claims) (listenerResult, acceptedListener, bool) {
	lr := listenerResult{name: ls.Name}
	if ls.Protocol == proxyListener {
		// Routes attach to the Services behind it, not to the listener.
		lr.kinds = []routeGroupKind{}
		a := acceptedListener{gw: g, set: set, spec: ls}
		if set != nil {
			lr.accepted = problem{"UnsupportedProtocol", "protocol " + proxyListener + " is for the Gateway's own listeners"}
			return lr, a, false
		}
		if lr.conflict = taken.claim(ls); !lr.conflict.ok() {
			return lr, a, false
		}
		if a.l, lr.accepted = b.waypointListener(g, ls); lr.accepted.ok() {
			lr.programmed = b.waypointBinding(g, ls.Port)
		}
		return lr, a, lr.accepted.ok()
	}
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
	a := acceptedListener{gw: g, set: set, spec: ls}
	if lr.conflict = taken.claim(ls); !lr.conflict.ok() {
		return lr, a, false
	}
	switch ls.Protocol {
	case "HTTP", "HTTPS":
		// Serving without them could let in what they are to refuse.
		if ls.Filters != nil {
			b.gateway = g
			o := a.owner()
			for _, f := range ls.Filters.Requests {
				if f.Type != "ExternalAuth" || f.ExternalAuth == nil {
					lr.accepted = problem{"UnsupportedValue", fmt.Sprintf("listener filter %s is not supported", f.Type)}
					return lr, a, false
				}
				id, p := b.externalAuth(o.meta, o.kind, f.ExternalAuth, o.kind+"/"+o.meta.key())
				if p.reason == "UnsupportedValue" {
					lr.accepted = p
					return lr, a, false
				}
				if !p.ok() {
					lr.refs = p
					return lr, a, false
				}
				a.auth = append(a.auth, id)
			}
		}
		tls := ls.Protocol == "HTTPS"
		if tls {
			if ls.TLS == nil || (ls.TLS.Mode != "" && ls.TLS.Mode != "Terminate") {
				lr.accepted = problem{"UnsupportedValue", "HTTPS listeners need tls.mode Terminate"}
				return lr, a, false
			}
			c, p := b.listenerCert(a.owner(), ls)
			if !p.ok() {
				lr.refs = p
				return lr, a, false
			}
			a.cert = c
			auth, refs, accepted := b.clientAuth(g, ls.Port)
			if lr.refs.ok() {
				lr.refs = refs
			}
			if accepted.ok() {
				a.l, accepted = b.httpsListener(g, ls.Port, auth)
			}
			lr.accepted = accepted
			return lr, a, accepted.ok()
		}
		l, ok := b.listener(b.gatewayPool(g), ls.Port, false)
		if !ok {
			lr.accepted = problem{"PortUnavailable", fmt.Sprintf("port %d is used with another protocol", ls.Port)}
			return lr, a, false
		}
		a.l = l
	case "TLS":
		if ls.TLS == nil {
			// Not accepted, so it takes no route kind.
			lr.kinds = nil
			lr.accepted = problem{"UnsupportedValue", "TLS listeners need tls"}
			return lr, a, false
		}
		if ls.TLS.Mode != "Passthrough" {
			c, p := b.listenerCert(a.owner(), ls)
			if !p.ok() {
				lr.refs = p
				return lr, a, false
			}
			a.cert = c
		}
		fallthrough
	default:
		st, ok := b.stream(b.gatewayPool(g), ls.Port, strings.ToLower(ls.Protocol))
		if !ok {
			lr.accepted = problem{"PortUnavailable", fmt.Sprintf("port %d is used with another protocol", ls.Port)}
			return lr, a, false
		}
		a.stream = st
	}
	return lr, a, true
}

// guard has auth asked before the site's routes are chosen. Gateways sharing
// proxies can share a site: every listener's filters then run.
func (s *siteBuild) guard(auth []string) {
	key := strings.Join(auth, ",")
	if key == "" || s.guards[key] {
		return
	}
	if s.guards == nil {
		s.guards = map[string]bool{}
	}
	s.guards[key] = true
	s.site.Spec.PreRouting = append(s.site.Spec.PreRouting, auth...)
}

// listenerCert is the certificate of the first certificateRef of a
// listener that terminates TLS.
func (b *builder) listenerCert(o owner, ls gatewayListener) (*model.Certificate, problem) {
	if len(ls.TLS.CertificateRefs) == 0 {
		return nil, problem{"InvalidCertificateRef", "a listener that terminates TLS needs a certificateRef"}
	}
	return b.gatewayCert(o, ls.TLS.CertificateRefs[0], "InvalidCertificateRef")
}

// gatewayCert is the certificate in the Secret o's ref names; invalid is
// the reason when there is none to use.
func (b *builder) gatewayCert(o owner, ref objectRef, invalid string) (*model.Certificate, problem) {
	if (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Secret") {
		return nil, problem{invalid, "certificates must be Secrets"}
	}
	ns := o.meta.Namespace
	if ref.Namespace != nil && *ref.Namespace != ns {
		if !b.granted(gatewayGroup, o.kind, ns, "", "Secret", *ref.Namespace, ref.Name) {
			return nil, problem{"RefNotPermitted", fmt.Sprintf("no ReferenceGrant in %s allows Secret %s", *ref.Namespace, ref.Name)}
		}
		ns = *ref.Namespace
	}
	c, err := b.cert(ns, ref.Name, o.kind+"/"+o.meta.key())
	if err != "" {
		return nil, problem{invalid, err}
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
	var from *fromNamespaces
	if a.spec.AllowedRoutes != nil {
		from = a.spec.AllowedRoutes.Namespaces
	}
	return b.selects(from, "Same", ns, a.owner().meta.Namespace)
}

// selects reports whether f, whose from defaults to def, takes namespace ns
// for an object in own.
func (b *builder) selects(f *fromNamespaces, def, ns, own string) bool {
	from := def
	if f != nil {
		from = cmp.Or(f.From, def)
	}
	switch from {
	case "All":
		return true
	case "Same":
		return ns == own
	case "Selector":
		n, ok := b.w.namespaces[ns]
		return ok && f.Selector.matches(n.Metadata.Labels)
	}
	return false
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
	return exactRank
}

// exactRank is the specificity of an exact name, above every wildcard's.
const exactRank = 1 << 20

// originRank is the specificity of the hostname in route that host was
// narrowed from (hostnames): the most specific one covering it, 0 for a route
// without hostnames.
func originRank(route []string, host string) int {
	rank := 0
	for _, h := range route {
		if h == host || wildMatch(h, host) {
			rank = max(rank, specificity(h))
		}
	}
	return rank
}

// wildMatch reports whether the wildcard pattern "*.x" covers host, a
// name or a narrower wildcard ("*.example.com" under "*.com").
func wildMatch(pattern, host string) bool {
	suffix, ok := strings.CutPrefix(pattern, "*")
	return ok && strings.HasSuffix(host, suffix) && len(host) > len(suffix) && host != pattern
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
		parentKind := "Gateway"
		if pr.Kind != nil {
			parentKind = *pr.Kind
		}
		if pr.Group != nil && (*pr.Group == "" && parentKind == "Service" || *pr.Group == istioNetworking && parentKind == "ServiceEntry") && kind != "UDPRoute" {
			if rr, ok := b.serviceParent(kind, m, pr, listeners, add); ok {
				out = append(out, rr)
			}
			continue
		}
		if (pr.Group != nil && *pr.Group != gatewayGroup) || (parentKind != "Gateway" && parentKind != "ListenerSet") {
			continue
		}
		gwNS := ns
		if pr.Namespace != nil {
			gwNS = *pr.Namespace
		}
		var mine []acceptedListener
		gwFound := false
		for _, a := range listeners {
			if o := a.owner(); o.kind != parentKind || o.meta.Namespace != gwNS || o.meta.Name != pr.Name {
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
		if !gwFound && !b.ourParent(parentKind, gwNS, pr.Name) {
			continue // another controller's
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
			b.gateway = a.gw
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
			rr.accepted = problem{"NoMatchingParent", fmt.Sprintf("no accepted listener of the %s matches the parentRef", parentKind)}
		case allowed == 0:
			rr.accepted = problem{"NotAllowedByListeners", fmt.Sprintf("the %s's listeners do not take %ss from this namespace", parentKind, kind)}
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
		rs := b.attach("HTTPRoute", hr.Metadata, hr.Spec.ParentRefs, hr.Spec.Hostnames, ruleRefs(hr.Spec.Rules, func(r httpRouteRule) []backendRef { return plainRefs(r.BackendRefs) }), listeners, func(a acceptedListener, hosts []string) problem {
			var first problem
			b.guards = b.guardsOf(a, "HTTPRoute", hr.Metadata)
			defer func() { b.guards = routeGuards{} }()
			for _, h := range hosts {
				s := b.routeSite(a, h)
				s.guard(a.auth)
				if a.cert != nil {
					b.addCert(a.l, s, a.cert)
				}
				if p := b.rules(s, hr, a.gw.Metadata, redirectPort(a.spec), originRank(hr.Spec.Hostnames, h), source); !p.ok() && first.ok() {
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
			b.guards = b.guardsOf(a, "GRPCRoute", gr.Metadata)
			defer func() { b.guards = routeGuards{} }()
			for _, h := range hosts {
				s := b.routeSite(a, h)
				s.guard(a.auth)
				if a.cert != nil {
					b.addCert(a.l, s, a.cert)
				}
				for ri, rule := range gr.Spec.Rules {
					spec, p := b.grpcRuleSpec(gr.Metadata, rule.Filters, rule.BackendRefs, source)
					if !p.ok() && first.ok() {
						first = p
					}
					if p := limitBody(&spec, gr.Metadata, a.gw.Metadata); !p.ok() && first.ok() {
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
						b.route(s, match, spec, originRank(gr.Spec.Hostnames, h), fmt.Sprintf("%s/%d/%d", source, ri, mi), source)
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

// grpcRuleSpec is ruleSpec for a GRPCRoute rule: header modifiers and
// mirrors only, and the backends spoken to with gRPC.
func (b *builder) grpcRuleSpec(m objectMeta, filters []httpFilter, refs []backendRef, source string) (model.RouteSpec, problem) {
	for _, f := range filters {
		if f.Type != "RequestHeaderModifier" && f.Type != "ResponseHeaderModifier" && f.Type != "RequestMirror" {
			return b.unavailable(model.RouteSpec{}), problem{"UnsupportedValue", "filter " + f.Type + " is not supported on GRPCRoute"}
		}
	}
	hrefs := make([]httpBackendRef, len(refs))
	for i, r := range refs {
		hrefs[i].backendRef = r
	}
	return b.ruleSpec(m, "GRPCRoute", httpRouteRule{Filters: filters, BackendRefs: hrefs}, 0, source)
}

// l4Routes adds TLSRoutes (by SNI name, with TLS passed through or
// terminated as their listener's mode says), TCPRoutes and UDPRoutes (the
// whole stream) as stream routes.
func (b *builder) l4Routes(kind string, routes []l4Route, listeners []acceptedListener, results map[string][]routeResult) {
	for _, r := range sortedRoutes(routes, func(r *l4Route) objectMeta { return r.Metadata }) {
		source := kind + "/" + r.Metadata.key()
		rs := b.attach(kind, r.Metadata, r.Spec.ParentRefs, r.Spec.Hostnames, ruleRefs(r.Spec.Rules, func(r l4Rule) []backendRef { return r.BackendRefs }), listeners, func(a acceptedListener, hosts []string) problem {
			if len(r.Spec.Rules) == 0 {
				return problem{}
			}
			// One rule: the Gateway API leaves more to the implementation.
			bs, p := b.backends(r.Metadata, kind, r.Spec.Rules[0].BackendRefs)
			if a.mesh != nil {
				if !b.meshRoute(a, r.Spec.Hostnames, bs, source) {
					return problem{"Conflicted", "another route already serves this port of the Service"}
				}
				return p
			}
			if !p.ok() {
				return p
			}
			if len(bs) == 0 {
				return problem{}
			}
			// Passed-through TLS is the client's own, and UDP has none.
			if a.cert != nil || kind == "TCPRoute" {
				if p := b.secure(bs); !p.ok() {
					return p
				}
			}
			up, err := b.upstream(bs, source)
			if err != "" {
				return problem{"BackendNotFound", err}
			}
			if !b.streamRoute(a.stream, hosts, r.Spec.Hostnames, up, a.cert, source) {
				return problem{"Conflicted", "an older route already serves these names on this port"}
			}
			return problem{}
		})
		if rs != nil {
			results[source] = rs
		}
	}
}

// ourParent reports whether a route's parent is a Gateway of ours or a
// ListenerSet on one.
func (b *builder) ourParent(kind, ns, name string) bool {
	if kind == "ListenerSet" {
		return b.sets[ns+"/"+name] != nil
	}
	gws, _ := ourGateways(b.w)
	return slices.ContainsFunc(gws, func(g *gateway) bool { return g.Metadata.Namespace == ns && g.Metadata.Name == name })
}

// rules adds the rules of hr, attached to gw, to s and returns the first
// problem.
func (b *builder) rules(s *siteBuild, hr *httpRoute, gw objectMeta, port int32, rank int, source string) problem {
	var first problem
	for ri, rule := range hr.Spec.Rules {
		spec, p := b.ruleSpec(hr.Metadata, "HTTPRoute", rule, port, source)
		if !p.ok() && first.ok() {
			first = p
		}
		if p := limitBody(&spec, hr.Metadata, gw); !p.ok() && first.ok() {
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
			if p := b.backendRewrites(rule, m, &spec); !p.ok() {
				spec = b.unavailable(spec)
				spec.Rewrite = nil
				if first.ok() {
					first = p
				}
			}
			for _, match := range b.match(m) {
				b.route(s, match, spec, rank, fmt.Sprintf("%s/%d/%d", source, ri, mi), source)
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
	base, flag := "", model.RewriteBreak
	if redirect {
		// The redirect's Location is the return text with the path
		// replaced; the rest of it (scheme, host, port) stays.
		ret := spec.Action.Return
		if ret == nil {
			return problem{}
		}
		base, flag = strings.TrimSuffix(ret.Text, "$request_uri"), model.RewriteRedirect
		if ret.Status == 301 {
			flag = model.RewritePermanent
		}
	}
	rws, p := prefixRewrites(*with, m, base, flag)
	spec.Rewrite = slices.Concat(spec.Rewrite, rws)
	return p
}

// prefixRewrites replace the path prefix of m by with, after base.
func prefixRewrites(with string, m httpRouteMatch, base string, flag model.RewriteFlag) ([]model.Rewrite, problem) {
	prefix := "/"
	if m.Path != nil && m.Path.Value != nil {
		prefix = *m.Path.Value
	}
	if m.Path != nil && m.Path.Type != nil && *m.Path.Type != "PathPrefix" {
		return nil, problem{"UnsupportedValue", "replacePrefixMatch needs a PathPrefix match"}
	}
	// What follows the prefix ($1) keeps its leading "/", so /foo/bar
	// with prefix /foo and replacement /xyz becomes /xyz/bar; an empty
	// rest leaves the replacement, or "/" for an empty one.
	at := "^" + regexp.QuoteMeta(strings.TrimRight(prefix, "/"))
	repl := strings.TrimRight(with, "/")
	var rws []model.Rewrite
	if repl == "" {
		// "/foo" with nothing left: the path is "/".
		rws = append(rws, model.Rewrite{Regex: at + "/?$", Replacement: base + "/", Flag: flag})
	}
	return append(rws, model.Rewrite{Regex: at + "(/.*)?$", Replacement: base + repl + "$1", Flag: flag}), problem{}
}

// backendRewrites applies the path of the URLRewrite filters on the rule's
// backendRefs to spec: a single backend's to the route, those of several
// to the if block of their branch. They end the rewrites, so the rule's own
// path rewrite gives way to them.
func (b *builder) backendRewrites(rule httpRouteRule, m httpRouteMatch, spec *model.RouteSpec) problem {
	if spec.Action.Type == model.ActionReturn {
		return problem{}
	}
	rewrites := func(filters []httpFilter) ([]model.Rewrite, problem) {
		for _, f := range filters {
			if f.Type != "URLRewrite" || f.URLRewrite == nil || f.URLRewrite.Path == nil {
				continue
			}
			switch path := f.URLRewrite.Path; {
			case path.ReplaceFullPath != nil:
				return []model.Rewrite{{Regex: "^.*$", Replacement: *path.ReplaceFullPath, Flag: model.RewriteBreak}}, problem{}
			case path.ReplacePrefixMatch != nil:
				return prefixRewrites(*path.ReplacePrefixMatch, m, "", model.RewriteBreak)
			}
		}
		return nil, problem{}
	}
	if len(rule.BackendRefs) == 1 {
		rws, p := rewrites(rule.BackendRefs[0].Filters)
		spec.Rewrite = slices.Concat(rws, spec.Rewrite)
		return p
	}
	// The matches of a rule share its if blocks: change copies.
	spec.Rewrite = slices.Clone(spec.Rewrite)
	for i, rw := range spec.Rewrite {
		if rw.If == nil {
			continue
		}
		n, err := strconv.Atoi(rw.If.Operand)
		if _, ok := b.pending[rw.If.Route]; !ok || err != nil {
			continue
		}
		rws, p := rewrites(rule.BackendRefs[n].Filters)
		if !p.ok() {
			return p
		}
		f := *rw.If
		f.Then = rws
		spec.Rewrite[i].If = &f
	}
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
// redirectPort is the port a RequestRedirect without scheme or port keeps:
// the listener's, or 0 where it is the well-known port of its scheme.
func redirectPort(ls gatewayListener) int32 {
	if (ls.Protocol == "HTTP" && ls.Port == 80) || (ls.Protocol == "HTTPS" && ls.Port == 443) {
		return 0
	}
	return ls.Port
}

// ruleSpec is a rule's route. port is the one a RequestRedirect that
// names neither scheme nor port keeps (0 for none).
func (b *builder) ruleSpec(m objectMeta, kind string, rule httpRouteRule, port int32, source string) (model.RouteSpec, problem) {
	var spec model.RouteSpec
	var policyOps model.HeadersPolicy
	var cors *model.CORSPolicy
	var auth *externalAuth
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
			// Without a port, a scheme change lands on the scheme's
			// well-known port and no change keeps the listener's.
			switch {
			case r.Port != nil:
				host += ":" + strconv.Itoa(int(*r.Port))
			case r.Scheme == nil && port != 0:
				host += ":" + strconv.Itoa(int(port))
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
		case "CORS":
			c := f.CORS
			if c == nil || len(c.AllowOrigins) == 0 {
				continue
			}
			cors = &model.CORSPolicy{
				AllowOrigins: c.AllowOrigins, AllowMethods: c.AllowMethods, AllowHeaders: c.AllowHeaders, ExposeHeaders: c.ExposeHeaders,
				AllowCredentials: c.AllowCredentials != nil && *c.AllowCredentials,
				// The API's default, for a server without defaulting.
				MaxAge: fmt.Sprintf("%ds", cmp.Or(c.MaxAge, 5)),
			}
		case "ExternalAuth":
			if f.ExternalAuth == nil {
				return b.unavailable(spec), problem{"UnsupportedValue", "filter ExternalAuth has no externalAuth"}
			}
			auth = f.ExternalAuth
		case "RequestMirror":
			// Added once the rule's header policy is known.
		default:
			return spec, problem{"UnsupportedValue", "filter " + f.Type + " is not supported"}
		}
	}
	// The filters of a single backend apply like the rule's; several
	// backends with filters each get their own branch below.
	if len(rule.BackendRefs) == 1 {
		ops, p := backendOps(rule.BackendRefs[0].Filters)
		if !p.ok() {
			return b.unavailable(spec), p
		}
		if len(rule.BackendRefs[0].Filters) > 0 {
			mergeOps(&policyOps.Request, ops.Request)
			mergeOps(&policyOps.Response, ops.Response)
			hasHeaders = true
		}
	}
	if hasHeaders {
		id, p := b.headerPolicy(m, policyOps, source)
		if !p.ok() {
			return spec, p
		}
		spec.Policies = []string{id}
	}
	if cors != nil {
		id, p := b.policy(m, "cors", model.PolicySpec{Type: model.PolicyCORS, CORS: cors}, *cors, source)
		if !p.ok() {
			return b.unavailable(spec), p
		}
		spec.Policies = append(spec.Policies, id)
	}
	if spec.Action.Type == model.ActionReturn {
		return spec, problem{}
	}
	if auth != nil {
		// After the redirect: that is answered without asking.
		id, p := b.externalAuth(m, kind, auth, source)
		if !p.ok() {
			return b.unavailable(spec), p
		}
		spec.Policies = append(spec.Policies, id)
	}
	grpc := kind == "GRPCRoute"
	for i, f := range rule.Filters {
		if f.Type != "RequestMirror" || f.RequestMirror == nil {
			continue
		}
		if p := b.mirror(m, kind, i, f, grpc, &spec, source); !p.ok() {
			return b.unavailable(spec), p
		}
	}
	bs, refs := b.backends(m, kind, plainRefs(rule.BackendRefs))
	if p := b.secure(bs); refs.ok() {
		refs = p
	}
	if !slices.ContainsFunc(bs, func(x backend) bool { return !x.invalid && (x.weight > 0 || len(bs) == 1) }) {
		return b.unavailable(spec), refs
	}
	var opts proxyOpts
	if t := rule.Timeouts; t != nil {
		var p problem
		if opts.timeouts.Request, p = gatewayDuration(t.Request); !p.ok() {
			return b.unavailable(spec), p
		}
		if opts.timeouts.Response, p = gatewayDuration(t.BackendRequest); !p.ok() {
			return b.unavailable(spec), p
		}
	}
	if r := rule.Retry; r != nil {
		var p problem
		if opts.retry, p = gatewayRetry(r); !p.ok() {
			return b.unavailable(spec), p
		}
	}
	filtered := slices.ContainsFunc(rule.BackendRefs, func(r httpBackendRef) bool { return len(r.Filters) > 0 })
	mixed := slices.ContainsFunc(bs, func(x backend) bool { return x.invalid || x.h2c != bs[0].h2c || x.policy != bs[0].policy })
	// Several Services share an upstream by their cluster IPs, which a
	// waypoint cannot send to.
	if len(bs) > 1 && (filtered || mixed || b.meshed()) {
		spec, p := b.branches(m, rule, bs, grpc, opts, spec, source)
		if p.ok() {
			p = refs
		}
		return spec, p
	}
	act, p := b.proxyTo(bs, grpc, opts, source)
	if !p.ok() {
		return b.unavailable(spec), p
	}
	spec.Action = act
	return spec, problem{}
}

// headerPolicy makes the headers policy of ops and returns its ID.
func (b *builder) headerPolicy(m objectMeta, ops model.HeadersPolicy, source string) (string, problem) {
	return b.policy(m, "headers", model.PolicySpec{Type: model.PolicyHeaders, Headers: &ops}, ops, source)
}

// policy adds a policy named after m and name, one for each distinct v of
// the source.
func (b *builder) policy(m objectMeta, name string, spec model.PolicySpec, v any, source string) (string, problem) {
	pol := &model.Policy{Meta: meta(model.PolicyKind, m.Name+"-"+name, "policy/"+source+fmt.Sprint(v)), Spec: spec}
	if es := model.Validate(pol); len(es) > 0 {
		return "", problem{"UnsupportedValue", es.Err().Error()}
	}
	b.policies[pol.ID] = pol
	b.from(pol.ID, source)
	return pol.ID, problem{}
}

// backendOps converts the filters of one backendRef, which may modify
// headers and rewrite the URL; backendRewrites takes the path.
func backendOps(filters []httpFilter) (model.HeadersPolicy, problem) {
	var ops model.HeadersPolicy
	for _, f := range filters {
		switch {
		case f.Type == "RequestHeaderModifier" && f.RequestHeaderModifier != nil:
			mergeOps(&ops.Request, headerOps(*f.RequestHeaderModifier))
		case f.Type == "ResponseHeaderModifier" && f.ResponseHeaderModifier != nil:
			mergeOps(&ops.Response, headerOps(*f.ResponseHeaderModifier))
		case f.Type == "URLRewrite" && f.URLRewrite != nil:
			if h := f.URLRewrite.Hostname; h != nil {
				mergeOps(&ops.Request, model.HeaderOps{Set: map[string]string{"Host": *h}})
			}
		default:
			return ops, problem{"UnsupportedValue", "backendRef filter " + f.Type + " is not supported"}
		}
	}
	return ops, problem{}
}

// proxyTo is the action sending requests to bs: gRPC for GRPCRoutes and
// Service ports with appProtocol kubernetes.io/h2c, both HTTP/2 without
// TLS, else HTTP/1.1. GRPCRoutes take gRPC-Web too.
func (b *builder) proxyTo(bs []backend, grpc bool, o proxyOpts, source string) (model.Action, problem) {
	up, err := b.upstream(bs, source)
	if err != "" {
		return model.Action{}, problem{"BackendNotFound", err}
	}
	pa := &model.ProxyAction{Upstream: up, Target: b.dynamicTarget(bs[0]), Timeouts: o.timeouts, Retry: o.retry}
	h2 := grpc || bs[0].h2c
	if t, _ := b.policyFor(bs[0]); len(bs) == 1 && t != nil && t.ConnectionPool != nil {
		if s := t.ConnectionPool.TCP; s != nil {
			// upstream reported a value that is no duration.
			pa.Timeouts.Connect, _ = gatewayDuration(s.ConnectTimeout)
		}
		if h := t.ConnectionPool.HTTP; h != nil && h.H2UpgradePolicy == "UPGRADE" {
			h2 = true
		}
	}
	if h2 {
		return model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: *pa, Web: grpc}}, problem{}
	}
	pa.Buffering = unbuffered()
	return model.Action{Type: model.ActionProxy, Proxy: pa}, problem{}
}

// unbuffered has responses go on as they arrive, as other gateways do: one
// that takes its time, such as server-sent events, would wait here otherwise.
func unbuffered() *model.ProxyBuffering {
	off := false
	return &model.ProxyBuffering{Response: &off}
}

// proxyOpts are a rule's settings of the requests to its backends.
type proxyOpts struct {
	timeouts model.ProxyTimeouts
	retry    *model.Retry
}

// gatewayRetry is an HTTPRoute rule's retry (experimental): connection
// errors and timeouts, the listed statuses that proxelo can retry, at most
// attempts more tries, with the backoff as the first wait, 25ms as Envoy's
// by default; a retry may go to the same endpoint. Without attempts a
// request retries once.
func gatewayRetry(r *httpRouteRetry) (*model.Retry, problem) {
	rt := &model.Retry{On: []string{"error", "timeout"}, Tries: 2, Backoff: "25ms"}
	if r.Attempts != nil {
		if *r.Attempts < 0 {
			return nil, problem{"UnsupportedValue", "retry attempts must not be negative"}
		}
		rt.Tries = uint32(*r.Attempts) + 1
	}
	for _, c := range r.Codes {
		on := fmt.Sprintf("http_%d", c)
		if _, ok := model.RetryConditions[on]; !ok {
			return nil, problem{"UnsupportedValue", fmt.Sprintf("retry code %d is not supported; use 403, 404, 429, 500, 502, 503 or 504", c)}
		}
		if !slices.Contains(rt.On, on) {
			rt.On = append(rt.On, on)
		}
	}
	if r.Backoff != nil {
		d, p := gatewayDuration(r.Backoff)
		if !p.ok() {
			return nil, p
		}
		if d != "" {
			rt.Backoff = d
		}
	}
	if rt.Tries == 1 {
		// attempts: 0 turns retries off.
		rt.On, rt.Backoff = nil, ""
	}
	return rt, problem{}
}

// branches sends each request to one of the weighted backends bs, picked
// by a split of $request_id, through a branch route per backend with that
// backend's filters and protocol. The branches are if blocks of the rule's
// routes, which route() gives each placement its own copy of.
func (b *builder) branches(m objectMeta, rule httpRouteRule, bs []backend, grpc bool, t proxyOpts, spec model.RouteSpec, source string) (model.RouteSpec, problem) {
	var total int64
	for _, be := range bs {
		total += int64(be.weight)
	}
	key := fmt.Sprintf("%s/%v", source, bs)
	lk := &model.Lookup{Meta: meta(model.LookupKind, m.Name+"-split", "lookup/"+key)}
	lk.Spec = model.LookupSpec{Type: model.LookupSplit, Variable: "k8s_split_" + hash(key, 12), Source: "$request_id", Split: &model.SplitClients{}}
	var ifs []model.Rewrite
	last := -1
	for i, be := range bs {
		if be.weight > 0 {
			last = i
		}
	}
	for i, be := range bs {
		if be.weight == 0 {
			continue
		}
		act := b.unavailable(model.RouteSpec{}).Action
		if !be.invalid {
			var p problem
			if act, p = b.proxyTo([]backend{be}, grpc, t, source); !p.ok() {
				return b.unavailable(spec), p
			}
		}
		branch := model.RouteSpec{Action: act}
		ops, p := backendOps(rule.BackendRefs[i].Filters)
		if !p.ok() {
			return b.unavailable(spec), p
		}
		if len(rule.BackendRefs[i].Filters) > 0 {
			id, p := b.headerPolicy(m, ops, source)
			if !p.ok() {
				return b.unavailable(spec), p
			}
			branch.Policies = []string{id}
		}
		if i == 0 || spec.Action.Type == "" {
			spec.Action = act
		}
		bp := int64(be.weight) * 10000 / total
		percent := fmt.Sprintf("%d.%02d%%", bp/100, bp%100)
		if i == last {
			percent = "*"
		} else if bp == 0 {
			continue
		}
		v := strconv.Itoa(i)
		lk.Spec.Split.Buckets = append(lk.Spec.Split.Buckets, model.SplitBucket{Percent: percent, Value: v})
		placeholder := fmt.Sprintf("branch/%s/%d", key, i)
		b.pending[placeholder] = branch
		ifs = append(ifs, model.Rewrite{If: &model.RewriteIf{Value: "$" + lk.Spec.Variable, Op: model.IfEqual, Operand: v, Route: placeholder}})
	}
	if es := model.Validate(lk); len(es) > 0 {
		return b.unavailable(spec), problem{"UnsupportedValue", es.Err().Error()}
	}
	b.lookups[lk.ID] = lk
	b.from(lk.ID, source)
	// Before the rule's own rewrites, which may end with a break.
	spec.Rewrite = append(ifs, spec.Rewrite...)
	return spec, problem{}
}

// authControlHeaders are those the Gateway API forbids copying from an
// authorization response, besides model.ReservedHeaders.
var authControlHeaders = []string{"http2-settings", "expect", "host", "authority", ":authority", "proxy-authenticate", "proxy-authorization"}

// externalAuth makes the forwardAuth policy of an ExternalAuth filter and
// returns its ID.
func (b *builder) externalAuth(m objectMeta, kind string, a *externalAuth, source string) (string, problem) {
	f := model.ForwardAuthPolicy{}
	switch {
	case a.Protocol == "GRPC":
		f.GRPC = true
		if a.GRPC != nil && len(a.GRPC.AllowedHeaders) > 0 {
			f.LimitHeaders, f.RequestHeaders = true, a.GRPC.AllowedHeaders
		}
	case a.Protocol == "HTTP":
		f.LimitHeaders, f.Original, f.PassDenial = true, true, true
		f.URI = "$request_uri"
		if h := a.HTTP; h != nil {
			f.RequestHeaders, f.CopyHeaders = h.AllowedHeaders, h.AllowedResponseHeaders
			// The path may hold "$", which would start a variable.
			f.URI = strings.ReplaceAll(strings.Trim(h.Path, "/"), "$", "%24") + f.URI
		}
		if !strings.HasPrefix(f.URI, "$") {
			f.URI = "/" + f.URI
		}
		for _, h := range f.CopyHeaders {
			if slices.Contains(authControlHeaders, strings.ToLower(h)) {
				return "", problem{"UnsupportedValue", fmt.Sprintf("externalAuth allowedResponseHeaders must not have %q", h)}
			}
		}
	default:
		return "", problem{"UnsupportedValue", fmt.Sprintf("externalAuth protocol %q is not supported", a.Protocol)}
	}
	if a.ForwardBody != nil && a.ForwardBody.MaxSize > 0 {
		f.MaxBody = strconv.Itoa(int(a.ForwardBody.MaxSize))
	}
	bs, p := b.backends(m, kind, []backendRef{a.BackendRef})
	if p.ok() {
		p = b.secure(bs)
	}
	if !p.ok() {
		return "", p
	}
	if b.dynamicTarget(bs[0]) != "" {
		return "", problem{"UnsupportedValue", "externalAuth needs a backend with endpoints of its own"}
	}
	up, err := b.upstream(bs, source)
	if err != "" {
		return "", problem{"BackendNotFound", err}
	}
	f.Upstream = up
	return b.policy(m, "auth", model.PolicySpec{Type: model.PolicyForwardAuth, ForwardAuth: &f}, f, source)
}

// mirror adds the RequestMirror filter f (the i-th of the rule) to spec:
// a copy of each request, or of a share of them, goes to its backend
// through a route of its own with the rule's header policy.
func (b *builder) mirror(m objectMeta, kind string, i int, f httpFilter, grpc bool, spec *model.RouteSpec, source string) problem {
	rm := f.RequestMirror
	bs, p := b.backends(m, kind, []backendRef{rm.BackendRef})
	if p.ok() {
		p = b.secure(bs)
	}
	if !p.ok() {
		return p
	}
	bp := int32(10000)
	switch {
	case rm.Percent != nil:
		bp = *rm.Percent * 100
	case rm.Fraction != nil:
		d := int32(100)
		if rm.Fraction.Denominator != nil {
			d = *rm.Fraction.Denominator
		}
		if d <= 0 || rm.Fraction.Numerator < 0 || rm.Fraction.Numerator > d {
			return problem{"UnsupportedValue", "requestMirror fraction must be between 0 and 1"}
		}
		bp = int32(int64(rm.Fraction.Numerator) * 10000 / int64(d))
	}
	if bp <= 0 {
		return problem{}
	}
	act, p := b.proxyTo(bs, grpc, proxyOpts{}, source)
	if !p.ok() {
		return p
	}
	ms := model.RouteSpec{Action: act, Policies: spec.Policies}
	// As JSON: printed, the action would be its address, another each sync.
	sig, err := json.Marshal(ms)
	if err != nil {
		return problem{"UnsupportedValue", err.Error()}
	}
	id, p := b.extraRoute(m.Name+"-mirror", fmt.Sprintf("mirror/%s/%d/%s", source, i, sig), ms, source)
	if !p.ok() {
		return p
	}
	if spec.Mirror == nil {
		spec.Mirror = &model.Mirror{}
	}
	mr := model.MirrorRoute{Route: id}
	if bp < 10000 {
		mr.Percent = fmt.Sprintf("%d.%02d%%", bp/100, bp%100)
	}
	spec.Mirror.Routes = append(spec.Mirror.Routes, mr)
	return problem{}
}

// gatewayDuration converts a Gateway API duration; "0s" turns the timeout
// off, which is no limit.
func gatewayDuration(d *string) (string, problem) {
	if d == nil {
		return "", problem{}
	}
	v, err := time.ParseDuration(*d)
	if err != nil || v < 0 {
		return "", problem{"UnsupportedValue", fmt.Sprintf("timeout %q is not a duration", *d)}
	}
	if v == 0 {
		return "", problem{}
	}
	return v.String(), problem{}
}

// backends resolves a route's backendRefs to Service ports, one for each
// ref; the problem is that of the first invalid one.
func (b *builder) backends(m objectMeta, kind string, refs []backendRef) ([]backend, problem) {
	var bs []backend
	var first problem
	for _, ref := range refs {
		be, p := b.backend(m, kind, ref)
		if !p.ok() {
			be.invalid = true
			if first.ok() {
				first = p
			}
		}
		be.weight = 1
		if ref.Weight != nil {
			be.weight = *ref.Weight
		}
		bs = append(bs, be)
	}
	return bs, first
}

func (b *builder) backend(m objectMeta, kind string, ref backendRef) (backend, problem) {
	be := backend{ns: m.Namespace, name: ref.Name, podLabels: ref.podLabels, subset: ref.subset}
	if b.meshed() && ref.Group != nil && *ref.Group == istioNetworking && ref.Kind != nil && *ref.Kind == "Hostname" {
		// Istio's way to name a ServiceEntry's host.
		key, ok := b.hostKey(ref.Name, m.Namespace)
		if !ok {
			return be, problem{"BackendNotFound", fmt.Sprintf("no Service or ServiceEntry has host %s", ref.Name)}
		}
		ns, name, _ := strings.Cut(key, "/")
		ref.Group, ref.Kind, ref.Namespace, ref.Name = nil, nil, &ns, name
		be.name = name
	}
	if (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Service") {
		return be, problem{"InvalidKind", "backendRefs must be Services"}
	}
	if ref.Namespace != nil && *ref.Namespace != m.Namespace {
		be.ns = *ref.Namespace
		// Routes of a mesh need no grant (GEP-1294): their clients reach
		// the Service without the route too.
		if !b.meshed() && !b.granted(gatewayGroup, kind, m.Namespace, "", "Service", be.ns, ref.Name) {
			return be, problem{"RefNotPermitted", fmt.Sprintf("no ReferenceGrant in %s allows Service %s", be.ns, ref.Name)}
		}
	}
	if ref.Port == nil {
		return be, problem{"UnsupportedValue", "backendRefs need a port"}
	}
	be.port = *ref.Port
	svc, ok := b.w.services[be.ns+"/"+be.name]
	if !ok {
		return be, problem{"BackendNotFound", fmt.Sprintf("Service %s/%s not found", be.ns, be.name)}
	}
	for _, sp := range svc.Spec.Ports {
		if sp.Port == be.port {
			be.h2c = sp.AppProtocol == "kubernetes.io/h2c" || b.meshed() && meshH2C(sp.Name, sp.AppProtocol)
		}
	}
	return be, problem{}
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

func plainRefs(refs []httpBackendRef) []backendRef {
	out := make([]backendRef, len(refs))
	for i, r := range refs {
		out[i] = r.backendRef
	}
	return out
}
