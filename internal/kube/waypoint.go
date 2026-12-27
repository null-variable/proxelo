package kube

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

// proxyListener is the protocol of the listener that makes a Gateway an
// Istio ambient waypoint: ztunnel ends the mesh's mTLS and hands each
// connection over behind a PROXY protocol header, which names the Service
// address the client asked for and the client's identity.
const proxyListener = "istio.io/PROXY"

const (
	// waypointNamespaceLabel is the namespace of the waypoint waypointLabel
	// names, when not the Service's own.
	waypointNamespaceLabel = "istio.io/use-waypoint-namespace"
	// dataplaneLabel set to "ambient" on a pod has ztunnel take its traffic.
	dataplaneLabel = "istio.io/dataplane-mode"
	// hbonePort is where ztunnel takes a waypoint's connections.
	hbonePort = 15008
)

// meshPort is a port of a Service a waypoint serves, for the clients of
// namespace from ("": every client).
type meshPort struct {
	svc  service
	port int32
	from string
}

// isWaypoint reports whether g has a listener for ztunnel.
func isWaypoint(g *gateway) bool {
	return slices.ContainsFunc(g.Spec.Listeners, func(l gatewayListener) bool { return l.Protocol == proxyListener })
}

// meshed reports whether the routes being added are a waypoint's. It sends
// to endpoints only: a cluster IP would lead back to a waypoint.
func (b *builder) meshed() bool {
	return b.gateway != nil && isWaypoint(b.gateway)
}

// waypointListener makes the listener ztunnel connects to. It is on the
// loopback address, where ztunnel connects from inside the pod: anyone else
// could claim any identity in the header.
func (b *builder) waypointListener(g *gateway, ls gatewayListener) (*model.Listener, problem) {
	pool := b.gatewayPool(g)
	if pool == "" {
		return nil, problem{"UnsupportedProtocol", "protocol " + proxyListener + " needs proxies of the Gateway's own; this one runs on shared ones"}
	}
	if ls.Filters != nil {
		return nil, problem{"UnsupportedValue", "a " + proxyListener + " listener takes no filters"}
	}
	l, ok := b.listener(pool, ls.Port, false)
	if !ok {
		return nil, problem{"PortUnavailable", fmt.Sprintf("port %d is used with another protocol", ls.Port)}
	}
	// ztunnel uses the family of the pod's address, the cluster's first.
	host := "127.0.0.1"
	if strings.Contains(b.w.services["default/kubernetes"].Spec.ClusterIP, ":") {
		host = "::1"
	}
	l.Spec.Address = netJoin(host, ls.Port)
	l.Spec.ProxyProtocol = true
	return l, problem{}
}

// waypointOf is the "namespace/name" of the waypoint a Service uses, by its
// own label or else its namespace's; "" for none.
func (b *builder) waypointOf(svc service) string {
	labels := svc.Metadata.Labels
	if _, ok := labels[waypointLabel]; !ok {
		labels = b.w.namespaces[svc.Metadata.Namespace].Metadata.Labels
	}
	w := labels[waypointLabel]
	if w == "" || w == "none" {
		return ""
	}
	return cmp.Or(labels[waypointNamespaceLabel], svc.Metadata.Namespace) + "/" + w
}

// waypoint finds the listener of the waypoint of ours that svc uses. As in
// istiod, the listener's allowedRoutes say from which namespaces Services may.
func (b *builder) waypoint(svc service, listeners []acceptedListener) (acceptedListener, bool) {
	w := b.waypointOf(svc)
	if w == "" || len(svc.addresses()) == 0 {
		return acceptedListener{}, false
	}
	for _, a := range listeners {
		if a.spec.Protocol == proxyListener && a.gw.Metadata.key() == w && b.allows(a, svc.Metadata.Namespace) {
			return a, true
		}
	}
	return acceptedListener{}, false
}

// serviceParent attaches a route to the Service its parentRef names, when a
// waypoint of ours serves it; false leaves the parentRef to other
// controllers. A route from another namespace than the Service's is for the
// clients of its own namespace only.
func (b *builder) serviceParent(m objectMeta, pr parentRef, listeners []acceptedListener, add func(a acceptedListener, hosts []string) problem) (routeResult, bool) {
	ns := m.Namespace
	if pr.Namespace != nil {
		ns = *pr.Namespace
	}
	svc, ok := b.w.services[ns+"/"+pr.Name]
	if !ok {
		return routeResult{}, false
	}
	w, ok := b.waypoint(svc, listeners)
	if !ok {
		return routeResult{}, false
	}
	from := ""
	if m.Namespace != ns {
		from = m.Namespace
	}
	rr := routeResult{parent: pr}
	b.gateway = w.gw
	attached := false
	for _, p := range svc.Spec.Ports {
		if !tcpPort(p.Protocol) || (pr.Port != nil && *pr.Port != p.Port) || (pr.SectionName != nil && *pr.SectionName != p.Name) {
			continue
		}
		attached = true
		a := w
		a.mesh = &meshPort{svc: svc, port: p.Port, from: from}
		a.spec = gatewayListener{Name: p.Name, Protocol: "HTTP", Port: p.Port}
		// The Service is the host: a route's hostnames do not apply.
		if p := add(a, []string{""}); !p.ok() && rr.refs.ok() {
			rr.refs = p
		}
	}
	if !attached {
		rr.accepted = problem{"NoMatchingParent", "no TCP port of the Service matches the parentRef"}
	}
	return rr, true
}

// routeSite is the site routes on a for host go to.
func (b *builder) routeSite(a acceptedListener, host string) *siteBuild {
	if a.mesh != nil {
		return b.meshSite(a.l, *a.mesh)
	}
	return b.site(a.l, host)
}

func meshSiteKey(l *model.Listener, p meshPort) string {
	return fmt.Sprintf("%s\x00service/%s:%d\x00%s", l.ID, p.svc.Metadata.key(), p.port, p.from)
}

// meshSite returns the site of a Service's port on l.
func (b *builder) meshSite(l *model.Listener, p meshPort) *siteBuild {
	key := meshSiteKey(l, p)
	if s, ok := b.sites[key]; ok {
		return s
	}
	s := &model.Site{Meta: meta(model.SiteKind, fmt.Sprintf("%s-%s-%d", p.svc.Metadata.Namespace, p.svc.Metadata.Name, p.port), "site/"+key),
		Spec: model.SiteSpec{Listeners: []string{l.ID}, SourceNamespace: p.from, Policies: b.meshPolicies()}}
	for _, ip := range p.svc.addresses() {
		s.Spec.Destinations = append(s.Spec.Destinations, netJoin(ip, p.port))
	}
	sb := &siteBuild{site: s, routes: map[string]bool{}}
	b.sites[key] = sb
	return sb
}

// meshPolicies are those of every Service's site. The X-Forwarded headers
// stay as sent: they tell of the client outside, not of this hop.
func (b *builder) meshPolicies() []string {
	host := &model.Policy{Meta: meta(model.PolicyKind, "mesh-host", "policy/mesh-host"), Spec: model.PolicySpec{
		Type: model.PolicyHeaders, Headers: &model.HeadersPolicy{Request: model.HeaderOps{Set: map[string]string{"Host": "$http_host"}}},
	}}
	client := &model.Policy{Meta: meta(model.PolicyKind, "mesh-client", "policy/mesh-client"), Spec: model.PolicySpec{
		Type: model.PolicyRealIP, RealIP: &model.RealIPPolicy{From: []string{"127.0.0.1", "::1"}, Header: model.RealIPProxyProtocol},
	}}
	b.policies[host.ID], b.policies[client.ID] = host, client
	return []string{host.ID, client.ID}
}

// meshServices passes the requests for Services no route of their own
// namespace is attached to on to their endpoints.
func (b *builder) meshServices(listeners []acceptedListener) {
	for _, svc := range sortedValues(b.w.services) {
		w, ok := b.waypoint(svc, listeners)
		if !ok {
			continue
		}
		b.gateway = w.gw
		source := "Service/" + svc.Metadata.key()
		for _, p := range svc.Spec.Ports {
			mp := meshPort{svc: svc, port: p.Port}
			if _, routed := b.sites[meshSiteKey(w.l, mp)]; routed || !tcpPort(p.Protocol) {
				continue
			}
			s := b.meshSite(w.l, mp)
			bs := []backend{{ns: svc.Metadata.Namespace, name: svc.Metadata.Name, port: p.Port, weight: 1, h2c: meshH2C(p.Name, p.AppProtocol)}}
			spec := b.unavailable(model.RouteSpec{})
			if b.secure(bs).ok() {
				if act, prob := b.proxyTo(bs, false, proxyOpts{}, source); prob.ok() {
					spec.Action = act
				}
			}
			b.route(s, model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}}, spec, 0, source, source)
		}
	}
}

// meshH2C reports whether a Service port speaks HTTP/2 without TLS, by its
// appProtocol or, as Istio reads it, the start of its name.
func meshH2C(name, appProtocol string) bool {
	if appProtocol == "" {
		appProtocol, _, _ = strings.Cut(name, "-")
	}
	switch strings.ToLower(appProtocol) {
	case "kubernetes.io/h2c", "grpc", "http2":
		return true
	}
	return false
}

func tcpPort(protocol string) bool { return protocol == "" || protocol == "TCP" }

// addresses are the cluster IPs of s, none for a headless Service.
func (s service) addresses() []string {
	ips := s.Spec.ClusterIPs
	if len(ips) == 0 {
		ips = []string{s.Spec.ClusterIP}
	}
	return slices.DeleteFunc(slices.Clone(ips), func(ip string) bool { return ip == "" || ip == "None" })
}
