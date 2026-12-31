package kube

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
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
	// canaryLabel names a second waypoint, for the share of connections an
	// annotation gives it.
	canaryLabel          = "istio.io/use-waypoint-canary"
	canaryNamespaceLabel = "istio.io/use-waypoint-canary-namespace"
	// dataplaneLabel set to "ambient" on a pod has ztunnel take its traffic.
	dataplaneLabel = "istio.io/dataplane-mode"
	// dnsCaptureAnnotation set to "false" on a pod keeps ztunnel from
	// answering its DNS queries. It would give a waypoint the addresses of
	// ServiceEntries, which lead back to the waypoint.
	dnsCaptureAnnotation = "ambient.istio.io/dns-capture"
	// hbonePort is where ztunnel takes a waypoint's connections.
	hbonePort = 15008
	// waypointForLabel on a Gateway says what istiod sends through the
	// waypoint: "service" (the default), "workload" for connections to pod
	// addresses, as those of headless Services are, or "all".
	waypointForLabel = "istio.io/waypoint-for"
	// headlessSlicesPath lists the EndpointSlices of headless Services.
	headlessSlicesPath = "/apis/discovery.k8s.io/v1/endpointslices?labelSelector=service.kubernetes.io%2Fheadless"
)

type endpointSlice struct {
	Metadata  objectMeta `json:"metadata"`
	Endpoints []struct {
		Addresses []string `json:"addresses"`
	} `json:"endpoints"`
	Ports []struct {
		Name string `json:"name"`
		Port int32  `json:"port"`
	} `json:"ports"`
}

// meshPort is a port of a Service a waypoint serves, for the clients of
// namespace from ("": every client).
type meshPort struct {
	svc  service
	port int32
	from string
	// pod is the one address of a headless Service it is for; "": all.
	pod string
	// workloads is set, and svc empty, for the addresses of the pods behind
	// the waypoint.
	workloads bool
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
	l.Spec.RequestHead = b.meshHead(g)
	return l, problem{}
}

// inboundBindingAnnotation tells istiod, and so ztunnel, where in the pod a
// waypoint takes its connections.
const inboundBindingAnnotation = "ambient.istio.io/waypoint-inbound-binding"

// waypointBinding is the problem of a waypoint whose listener on port ztunnel
// does not find. As in istiod the Gateway's annotation goes before that of its
// class. Without a port in it ztunnel connects to the Service's.
func (b *builder) waypointBinding(g *gateway, port int32) problem {
	got, ok := g.Metadata.Annotations[inboundBindingAnnotation]
	if !ok {
		for _, c := range b.w.gatewayClasses {
			if c.Metadata.Name == g.Spec.GatewayClassName {
				got = c.Metadata.Annotations[inboundBindingAnnotation]
			}
		}
	}
	if want := fmt.Sprintf("PROXY/%d", port); got != want {
		return problem{"Invalid", fmt.Sprintf("ztunnel does not connect to this listener: the Gateway needs the annotation %s: %s, not %q", inboundBindingAnnotation, want, got)}
	}
	return problem{}
}

// meshHead is how waypoint g reads request heads: as Envoy, not nginx, with
// any name HTTP allows and up to 60 KiB, in one header too. Paths are
// normalized as the mesh's configuration says. What a client says of its
// certificate is dropped, as in Istio's waypoints, or replaced when g asks
// for the client's identity there.
func (b *builder) meshHead(g *gateway) *model.RequestHead {
	h := &model.RequestHead{Underscores: true, TokenNames: true, MaxSize: "60k", LineSize: "60k", DropForwardedClientCert: true}
	if clientIdentity(g) {
		h.ForwardedClientCertBy = fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", cmp.Or(b.w.mesh.TrustDomain, "cluster.local"), g.Metadata.Namespace, infraName(g))
	}
	mode := b.w.mesh.PathNormalization.Normalization
	h.NormalizePath = mode != "NONE"
	h.GenerateRequestID = !b.w.mesh.DefaultConfig.ProxyHeaders.RequestID.Disabled
	if mode == "DECODE_AND_MERGE_SLASHES" {
		h.EscapedSlashes = "decode"
	}
	mergeSlashes(h, h.EscapedSlashes != "" || mode == "MERGE_SLASHES")
	return h
}

// clientIdentityAnnotation asks a waypoint to tell the identity of clients in
// X-Forwarded-Client-Cert.
const clientIdentityAnnotation = "ambient.istio.io/xfcc-include-client-identity"

// clientIdentity reports whether g has it: among the annotations of its
// infrastructure, or its own without any there, as istiod gives them to pods.
func clientIdentity(g *gateway) bool {
	if g == nil {
		return false
	}
	a := g.Metadata.Annotations
	if inf := g.Spec.Infrastructure; inf != nil && inf.Annotations != nil {
		a = inf.Annotations
	}
	return strings.EqualFold(a[clientIdentityAnnotation], "true")
}

// mergeSlashes has h merge slashes both to match paths and to send them on,
// or neither.
func mergeSlashes(h *model.RequestHead, on bool) {
	h.MergeSlashes, h.MergeTargetSlashes = &on, on
}

// waypointOf is the "namespace/name" of the waypoint a Service uses, by its
// own label or else its namespace's; "" for none.
func (b *builder) waypointOf(svc service) string {
	labels := svc.Metadata.Labels
	if _, ok := labels[waypointLabel]; !ok {
		labels = b.w.namespaces[svc.Metadata.Namespace].Metadata.Labels
	}
	return waypointIn(labels, svc.Metadata.Namespace)
}

// waypointIn is the "namespace/name" of the waypoint the labels of an object
// in ns name; "" for none.
func waypointIn(labels map[string]string, ns string) string {
	w := labels[waypointLabel]
	if w == "" || w == "none" {
		return ""
	}
	return cmp.Or(labels[waypointNamespaceLabel], ns) + "/" + w
}

// canaryOf is the "namespace/name" of the waypoint ztunnel sends a share of
// the connections to svc to; "" for none. The namespace's counts only for a
// Service without a waypoint label of its own.
func (b *builder) canaryOf(svc service) string {
	labels := svc.Metadata.Labels
	if _, ok := labels[waypointLabel]; !ok && labels[canaryLabel] == "" {
		labels = b.w.namespaces[svc.Metadata.Namespace].Metadata.Labels
	}
	w := labels[canaryLabel]
	if w == "" || w == "none" || b.waypointOf(svc) == "" {
		return ""
	}
	return cmp.Or(labels[canaryNamespaceLabel], svc.Metadata.Namespace) + "/" + w
}

// waypoints finds the listeners of the waypoints of ours that svc uses: its
// own and its canary, whatever share that has. As in istiod, a listener's
// allowedRoutes say from which namespaces Services may.
func (b *builder) waypoints(svc service, listeners []acceptedListener) []acceptedListener {
	var out []acceptedListener
	w, canary := b.waypointOf(svc), b.canaryOf(svc)
	if w == "" {
		return nil
	}
	for _, a := range listeners {
		if key := a.gw.Metadata.key(); a.spec.Protocol == proxyListener && (key == w || key == canary) && b.allows(a, svc.Metadata.Namespace) && (len(svc.addresses()) > 0 || svc.Spec.ClusterIP == "None" && forWorkloads(a.gw)) {
			out = append(out, a)
		}
	}
	return out
}

// serviceParent attaches a route to the Service, or the hosts of the
// ServiceEntry, its parentRef names, when a
// waypoint of ours serves it; false leaves the parentRef to other
// controllers. A route from another namespace than the Service's is for the
// clients of its own namespace only.
func (b *builder) serviceParent(kind string, m objectMeta, pr parentRef, listeners []acceptedListener, add func(a acceptedListener, hosts []string) problem) (routeResult, bool) {
	ns := m.Namespace
	if pr.Namespace != nil {
		ns = *pr.Namespace
	}
	var svcs []service
	if pr.Kind != nil && *pr.Kind == "ServiceEntry" {
		// Each host is a Service of its own.
		for _, s := range sortedValues(b.w.services) {
			if s.entry != nil && s.entry.name == pr.Name && s.Metadata.Namespace == ns {
				svcs = append(svcs, s)
			}
		}
	} else if s, ok := b.w.services[ns+"/"+pr.Name]; ok {
		svcs = append(svcs, s)
	}
	from := ""
	if m.Namespace != ns {
		from = m.Namespace
	}
	rr := routeResult{parent: pr}
	l4 := kind == "TLSRoute" || kind == "TCPRoute"
	served, attached := false, false
	type use struct {
		svc service
		w   acceptedListener
	}
	var uses []use
	for _, svc := range svcs {
		for _, w := range b.waypoints(svc, listeners) {
			uses = append(uses, use{svc, w})
		}
	}
	for _, u := range uses {
		svc, w := u.svc, u.w
		served = true
		if l4 && from != "" {
			// A connection does not say its client's namespace here.
			rr.accepted = problem{"UnsupportedValue", "a " + kind + " must be in the namespace of its Service"}
			return rr, true
		}
		b.gateway = w.gw
		for _, p := range svc.Spec.Ports {
			if meshHTTP(p.Name, p.AppProtocol, p.Port) == l4 || !tcpPort(p.Protocol) || (pr.Port != nil && *pr.Port != p.Port) || (pr.SectionName != nil && *pr.SectionName != p.Name) {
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
	}
	if !served {
		return routeResult{}, false
	}
	if !attached {
		rr.accepted = problem{"NoMatchingParent", "no HTTP port of the Service matches the parentRef"}
		if l4 {
			rr.accepted.message = "no TCP port of the Service without HTTP matches the parentRef"
		}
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
	if p.workloads {
		return l.ID + "\x00workloads"
	}
	return fmt.Sprintf("%s\x00service/%s:%d\x00%s%s", l.ID, p.svc.Metadata.key(), p.port, p.from, p.pod)
}

// meshSite returns the site of a Service's port on l.
func (b *builder) meshSite(l *model.Listener, p meshPort) *siteBuild {
	key := meshSiteKey(l, p)
	if s, ok := b.sites[key]; ok {
		return s
	}
	s := &model.Site{Meta: meta(model.SiteKind, fmt.Sprintf("%s-%s-%d", p.svc.Metadata.Namespace, p.svc.Metadata.Name, p.port), "site/"+key),
		Spec: model.SiteSpec{Listeners: []string{l.ID}, SourceNamespace: p.from, Policies: b.meshPolicies()}}
	if p.workloads {
		s.Meta = meta(model.SiteKind, l.Name+"-workloads", "site/"+key)
	} else if s.Spec.Destinations = []string{p.pod}; p.pod == "" {
		s.Spec.Destinations = b.destinations(p.svc, p.port)
	}
	if p.svc.entry.dynamicDNS() {
		// As in Istio only names the host covers are looked up.
		s.Spec.Rewrite = []model.Rewrite{{If: &model.RewriteIf{Value: "$host", Op: model.IfNoRegexCI, Operand: wildcardRegex(p.svc.Metadata.Name),
			Then: []model.Rewrite{{Return: &model.ReturnAction{Status: 404}}}}}}
	}
	s.Spec.Policies = append(s.Spec.Policies, b.telemetryPolicies(b.gateway, p.svc, s.Name, key)...)
	if j := b.authentication(b.gateway, p.svc); j != nil {
		pol := &model.Policy{Meta: meta(model.PolicyKind, "mesh-jwt-"+s.Name, "policy/jwt/"+key), Spec: model.PolicySpec{Type: model.PolicyJWT, JWT: j}}
		b.policies[pol.ID] = pol
		s.Spec.Policies = append(s.Spec.Policies, pol.ID)
	}
	if z := b.authorization(b.gateway, p.svc, false); z != nil {
		pol := &model.Policy{Meta: meta(model.PolicyKind, "mesh-authz-"+s.Name, "policy/authz/"+key), Spec: model.PolicySpec{Type: model.PolicyAuthorization, Authorization: z}}
		b.policies[pol.ID] = pol
		s.Spec.Policies = append(s.Spec.Policies, pol.ID)
	}
	s.Spec.Policies = append(s.Spec.Policies, b.wasmPolicies(b.gateway, p.svc, p.port, false)...)
	s.Spec.ConnectionPolicies = b.envoyConnPolicies(b.gateway, p.svc, p.port, true).policies
	ef := b.envoyFilters(b.gateway, p.svc, p.port)
	traced := false
	for _, id := range s.Spec.Policies {
		spec := &b.policies[id].Spec
		if l := spec.AccessLog; l != nil {
			ef.events.apply(l)
		}
		if spec.Tracing != nil {
			spec.Tracing, traced = ef.trace.apply(spec.Tracing), true
		}
	}
	if t := ef.trace.apply(nil); t != nil && !traced {
		pol := &model.Policy{Meta: meta(model.PolicyKind, "mesh-trace-"+s.Name, "policy/trace/"+key), Spec: model.PolicySpec{Type: model.PolicyTracing, Tracing: t}}
		b.policies[pol.ID] = pol
		s.Spec.Policies = append(s.Spec.Policies, pol.ID)
	}
	for i, l := range ef.logs {
		ef.events.apply(l)
		n := strconv.Itoa(i)
		pol := &model.Policy{Meta: meta(model.PolicyKind, "mesh-log"+n+"-"+s.Name, "policy/log"+n+"/"+key), Spec: model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: l}}
		b.policies[pol.ID] = pol
		s.Spec.MoreAccessLogs = append(s.Spec.MoreAccessLogs, pol.ID)
	}
	s.Spec.Policies = append(s.Spec.Policies, ef.policies...)
	// Unlike nginx, a mesh limits no request body by itself; "0" is no limit.
	ef.http.MaxBodySize = strconv.FormatUint(ef.maxBody, 10)
	// Nor does it end requests that stand still, as Istio sets its waypoints.
	idle := cmp.Or(ef.streamIdle, longestTimeout.String())
	ef.http.BodyTimeout, ef.http.SendTimeout = idle, idle
	if ef.streamMax != "" {
		ef.head = cmp.Or(ef.head, b.meshHead(b.gateway))
	}
	s.Spec.HTTP, s.Spec.RequestHead = &ef.http, ef.head
	s.Spec.LocalReplies, s.Spec.ProxyStatus = ef.replies, ef.proxyStatus
	s.Spec.IstioMetrics = b.istioMetrics(b.gateway, p.svc)
	// Retries and alerts of a mesh look for the status Istio's waypoint gives.
	s.Spec.EnvoyFailureStatus = true
	sb := &siteBuild{site: s, routes: map[string]bool{}, fault: ef.fault,
		transcoder: ef.transcoder, grpcWeb: ef.grpcWeb, http1Bridge: ef.http1Bridge, sticky: ef.sticky, stickyFrom: ef.stickyFrom,
		adaptive: ef.adaptive, adaptiveFrom: ef.adaptiveFrom, idle: idle, connect: b.w.mesh.connectTimeout(), longest: ef.streamMax}
	b.sites[key] = sb
	return sb
}

// meshPolicies are those of every Service's site. The X-Forwarded headers
// stay as sent: they tell of the client outside, not of this hop. Only a
// missing X-Forwarded-Proto is added, and the last address of X-Forwarded-For
// is the client, as in Istio's waypoints.
func (b *builder) meshPolicies() []string {
	host := &model.Policy{Meta: meta(model.PolicyKind, "mesh-host", "policy/mesh-host"), Spec: model.PolicySpec{
		Type: model.PolicyHeaders, Headers: &model.HeadersPolicy{Request: model.HeaderOps{
			Set: map[string]string{"Host": "$http_host"},
			Add: []model.HeaderValue{{Name: "X-Forwarded-Proto", Value: "$scheme", When: model.HeaderAbsent}},
		}},
	}}
	client := &model.Policy{Meta: meta(model.PolicyKind, "mesh-client", "policy/mesh-client"), Spec: model.PolicySpec{
		Type: model.PolicyRealIP, RealIP: envoyIdentity{}.client(),
	}}
	b.policies[host.ID], b.policies[client.ID] = host, client
	return []string{host.ID, client.ID}
}

// meshServices passes the requests for Services no route of their own
// namespace is attached to on to their endpoints, those of a headless
// Service to the pod the client chose.
func (b *builder) meshServices(listeners []acceptedListener) {
	for _, svc := range sortedValues(b.w.services) {
		for _, w := range b.waypoints(svc, listeners) {
			b.meshService(w, svc)
		}
	}
	for _, w := range listeners {
		if w.spec.Protocol == proxyListener && w.l != nil && forWorkloads(w.gw) {
			b.meshWorkloads(w)
		}
	}
}

// podWaypoints are the waypoints that take connections to pod addresses, by
// "namespace/name", each with the namespaces whose pods may use it, and the
// one each namespace's label names for its pods.
type podWaypoints struct {
	namespaces map[string][]string
	defaults   map[string]string
}

// of is the waypoint of p, by its own label or else its namespace's; "" for
// none.
func (w podWaypoints) of(p *pod) string {
	ns := p.Metadata.Namespace
	key := w.defaults[ns]
	if _, ok := p.Metadata.Labels[waypointLabel]; ok {
		key = waypointIn(p.Metadata.Labels, ns)
	}
	if !slices.Contains(w.namespaces[key], ns) {
		return ""
	}
	return key
}

// meshWorkloads has w take the connections to the addresses of the pods
// behind it and pass them on to the address called. Only policies for the
// waypoint itself apply: there is no Service.
func (b *builder) meshWorkloads(w acceptedListener) {
	b.gateway = w.gw
	key := w.gw.Metadata.key()
	source := "Gateway/" + key
	if b.pods.namespaces == nil {
		b.pods = podWaypoints{namespaces: map[string][]string{}, defaults: map[string]string{}}
		for name, ns := range b.w.namespaces {
			if d := waypointIn(ns.Metadata.Labels, name); d != "" {
				b.pods.defaults[name] = d
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(b.w.namespaces)) {
		if b.allows(w, name) && !slices.Contains(b.pods.namespaces[key], name) {
			b.pods.namespaces[key] = append(b.pods.namespaces[key], name)
		}
	}

	up := &model.Upstream{Meta: meta(model.UpstreamKind, "workloads", "upstream/workloads"), Spec: model.UpstreamSpec{Dynamic: true}}
	up.Spec.Keepalive.Idle = 32
	up.Spec.PassiveHealth.MaxFails = new(uint32)
	b.upstreams[up.ID] = up
	b.from(up.ID, source)
	const addr, port = "$proxy_protocol_server_addr", "$proxy_protocol_server_port"
	target := b.lookup("workload-address", model.LookupSpec{Type: model.LookupMap, Source: addr, Map: &model.MapTable{
		Entries: []model.MapEntry{{Match: model.MapRegex, Key: ":", Value: "[" + addr + "]:" + port}},
		Default: addr + ":" + port,
	}})

	w.l.Spec.Waypoint = key
	s := b.meshSite(w.l, meshPort{workloads: true})
	// One address has nothing to stick to.
	s.longest, s.sticky = "", nil
	w.l.Spec.WorkloadSite = s.site.ID
	pa := model.ProxyAction{Upstream: up.ID, Target: target}
	h2 := "workloads/" + w.l.ID
	b.pending[h2] = model.RouteSpec{Action: model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: pa}}}
	pa.Buffering = unbuffered()
	b.route(s, model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}}, model.RouteSpec{
		Action: model.Action{Type: model.ActionProxy, Proxy: &pa},
		// The pod is spoken to as the client speaks.
		Rewrite: []model.Rewrite{{If: &model.RewriteIf{Value: "$server_protocol", Op: model.IfEqual, Operand: "HTTP/2.0", Route: h2}}},
	}, 0, source, source)

	r := model.StreamRoute{Upstream: up.ID, Target: target, IstioMetrics: b.istioMetrics(w.gw, service{})}
	if z := b.authorization(w.gw, service{}, true); z != nil {
		r.Authorizations = []model.AuthorizationPolicy{*z}
	}
	conn := b.envoyConnPolicies(w.gw, service{}, 0, false)
	r.DirectResponse = conn.answer
	r.Policies = append(conn.policies, b.wasmPolicies(w.gw, service{}, 0, true)...)
	skey := "workloads/" + w.l.ID
	st := &streamBuild{names: map[string]int{}, sources: []string{source}, st: &model.Stream{Meta: meta(model.StreamKind, w.l.Name+"-workloads", "stream/"+skey), Spec: model.StreamSpec{
		Protocol: model.StreamTCP, Nodes: w.l.Spec.Nodes, ConnectTimeout: b.w.mesh.connectTimeout(), Routes: []model.StreamRoute{r},
	}}}
	b.streams[skey] = st
	w.l.Spec.WorkloadStream = st.st.ID
	b.from(st.st.ID, source)
}

// meshService does so for one of the waypoints of svc.
func (b *builder) meshService(w acceptedListener, svc service) {
	b.gateway = w.gw
	source := "Service/" + svc.Metadata.key()
	if e := svc.entry; e != nil {
		key := svc.Metadata.Namespace + "/" + e.name
		source = "ServiceEntry/" + key
		if e.problems != "" && !strings.Contains(b.seProblems[key], e.problems) {
			b.seProblems[key] = strings.Trim(b.seProblems[key]+"; "+e.problems, "; ")
		}
	}
	for _, p := range svc.Spec.Ports {
		if !tcpPort(p.Protocol) {
			continue
		}
		http := meshHTTP(p.Name, p.AppProtocol, p.Port)
		if _, routed := b.sites[meshSiteKey(w.l, meshPort{svc: svc, port: p.Port})]; http && routed {
			continue
		}
		if http && b.virtualRoutes(w, svc, p.Port) {
			continue
		}
		pods := []string{""}
		if svc.Spec.ClusterIP == "None" {
			pods = b.destinations(svc, p.Port)
		}
		for _, pod := range pods {
			if !http {
				b.meshStream(w, svc, p.Port, pod, source)
				continue
			}
			s := b.meshSite(w.l, meshPort{svc: svc, port: p.Port, pod: pod})
			// istiod's default route turns max_stream_duration off.
			s.longest = ""
			bs := []backend{{ns: svc.Metadata.Namespace, name: svc.Metadata.Name, port: p.Port, weight: 1, h2c: meshH2C(p.Name, p.AppProtocol), pod: pod}}
			spec := b.unavailable(model.RouteSpec{})
			if b.secure(bs).ok() {
				if act, prob := b.proxyTo(bs, false, proxyOpts{}, source); prob.ok() {
					spec.Action = act
				}
			}
			b.route(s, model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}}, spec, 0, source+pod, source)
		}
	}
}

// meshStream relays the connections to a port of svc that is not HTTP to
// its endpoints, as they are.
func (b *builder) meshStream(w acceptedListener, svc service, port int32, pod, source string) {
	routes := b.meshL4[meshSiteKey(w.l, meshPort{svc: svc, port: port})]
	if n := len(routes); n == 0 || routes[n-1].name != "" {
		rest := meshRoute{bs: []backend{{ns: svc.Metadata.Namespace, name: svc.Metadata.Name, port: port, weight: 1, pod: pod}}, source: source}
		if v, from, ok := b.virtualStream(w.gw, svc, port); ok {
			rest.bs, rest.source = v, from
		}
		if svc.entry.dynamicDNS() {
			rest.name = svc.Metadata.Name
		}
		routes = append(slices.Clone(routes), rest)
	}
	for _, r := range routes {
		b.meshStreamRoute(w, svc, port, pod, r)
	}
}

// meshRoute is what a TLSRoute or TCPRoute does with the connections to a
// port of a Service: those that ask for name, or all for "".
type meshRoute struct {
	name   string
	bs     []backend
	source string
}

// meshRoute adds a route for the Service's port a is for, by name; false when
// others have all its names. The most specific name goes first.
func (b *builder) meshRoute(a acceptedListener, names []string, bs []backend, source string) bool {
	key := meshSiteKey(a.l, *a.mesh)
	bs = slices.DeleteFunc(bs, func(be backend) bool { return be.weight == 0 })
	if len(names) == 0 {
		names = []string{""}
	}
	added := false
	for _, n := range names {
		if !slices.ContainsFunc(b.meshL4[key], func(r meshRoute) bool { return r.name == n }) {
			b.meshL4[key] = append(b.meshL4[key], meshRoute{n, bs, source})
			added = true
		}
	}
	slices.SortStableFunc(b.meshL4[key], func(x, y meshRoute) int {
		wild := func(n string) int {
			if n == "" || strings.HasPrefix(n, "*.") {
				return 1
			}
			return 0
		}
		return cmp.Or(wild(x.name)-wild(y.name), len(y.name)-len(x.name))
	})
	return added
}

func (b *builder) meshStreamRoute(w acceptedListener, svc service, port int32, pod string, mr meshRoute) {
	source := mr.source
	r, ok := b.streamTo(mr.bs, source)
	if !ok {
		return
	}
	key := "mesh/" + w.l.ID
	st := b.streams[key]
	if st == nil {
		st = &streamBuild{names: map[string]int{}, st: &model.Stream{Meta: meta(model.StreamKind, "mesh-"+w.l.Name, "stream/"+key), Spec: model.StreamSpec{
			Protocol: model.StreamTCP, Nodes: w.l.Spec.Nodes, ConnectTimeout: b.w.mesh.connectTimeout(),
		}}}
		b.streams[key] = st
		w.l.Spec.DestinationStream = st.st.ID
	}
	if r.Destinations = []string{pod}; pod == "" {
		r.Destinations = b.destinations(svc, port)
	}
	if n := mr.name; strings.HasPrefix(n, "*.") {
		r.ServerNames = []model.HostMatch{{Type: model.HostWildcard, Value: n}}
	} else if n != "" {
		r.ServerNames = []model.HostMatch{{Type: model.HostExact, Value: n}}
	}

	if z := b.authorization(w.gw, svc, true); z != nil {
		r.Authorizations = []model.AuthorizationPolicy{*z}
	}
	conn := b.envoyConnPolicies(w.gw, svc, port, false)
	r.DirectResponse = conn.answer
	r.IstioMetrics = b.istioMetrics(w.gw, svc)
	r.Policies = append(conn.policies, b.wasmPolicies(w.gw, svc, port, true)...)
	st.st.Spec.Routes = append(st.st.Spec.Routes, r)
	st.sources = append(st.sources, source)
	b.from(st.st.ID, source)
}

// streamTo is a stream route to bs, by weight: a split lookup names the
// upstream of each connection. A backend that cannot be used closes its
// share; false when none can.
func (b *builder) streamTo(bs []backend, source string) (model.StreamRoute, bool) {
	var total int64
	names, usable := make([]string, len(bs)), ""
	for i, be := range bs {
		total += int64(be.weight)
		if be.invalid {
			continue
		}
		// TLS to the endpoints is the client's own, or a DestinationRule's.
		be.l4, be.weight = true, 1
		id, err := b.upstream([]backend{be}, source)
		if err != "" {
			continue
		}
		target := b.dynamicTarget(be)
		if target != "" && len(bs) > 1 {
			// The split names upstreams, and this one needs a target too.
			continue
		}
		if len(bs) == 1 {
			return model.StreamRoute{Upstream: id, Target: target}, true
		}
		names[i], usable = b.upstreams[id].Name, id
	}
	if usable == "" {
		return model.StreamRoute{}, false
	}
	key := fmt.Sprintf("%s/%v", source, bs)
	lk := &model.Lookup{Meta: meta(model.LookupKind, "tcp-split", "lookup/"+key)}
	lk.Spec = model.LookupSpec{Type: model.LookupSplit, Variable: "k8s_split_" + hash(key, 12), Source: "$request_id", Split: &model.SplitClients{}}
	for i, be := range bs {
		bp := int64(be.weight) * 10000 / total
		percent := fmt.Sprintf("%d.%02d%%", bp/100, bp%100)
		if i == len(bs)-1 {
			percent = "*"
		} else if bp == 0 {
			continue
		}
		lk.Spec.Split.Buckets = append(lk.Spec.Split.Buckets, model.SplitBucket{Percent: percent, Value: cmp.Or(names[i], "-")})
	}
	b.lookups[lk.ID] = lk
	// A target needs an upstream without fixed ones; each name is that of
	// another upstream.
	dyn := &model.Upstream{Meta: meta(model.UpstreamKind, "tcp-split", "upstream/tcp-split"), Spec: model.UpstreamSpec{Dynamic: true}}
	b.upstreams[dyn.ID] = dyn
	b.from(dyn.ID, source)
	return model.StreamRoute{Upstream: dyn.ID, Target: "$" + lk.Spec.Variable}, true
}

// forWorkloads reports whether istiod sends connections to pod addresses
// through waypoint g.
func forWorkloads(g *gateway) bool {
	v := g.Metadata.Labels[waypointForLabel]
	return v == "workload" || v == "all"
}

// destinations are the ip:port connections to a port of svc have: its
// cluster IPs, or its pods' addresses when it is headless.
func (b *builder) destinations(svc service, port int32) []string {
	var out []string
	for _, ip := range svc.addresses() {
		out = append(out, addressPort(ip, port))
	}
	if svc.Spec.ClusterIP != "None" {
		return out
	}
	name := ""
	for _, p := range svc.Spec.Ports {
		if p.Port == port && tcpPort(p.Protocol) {
			name = p.Name
		}
	}
	for _, s := range b.w.headless {
		if s.Metadata.Namespace != svc.Metadata.Namespace || s.Metadata.Labels["kubernetes.io/service-name"] != svc.Metadata.Name {
			continue
		}
		for _, p := range s.Ports {
			if p.Name != name {
				continue
			}
			for _, e := range s.Endpoints {
				for _, ip := range e.Addresses {
					out = append(out, netJoin(ip, p.Port))
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// meshHTTP reports whether a Service port speaks HTTP. As in Istio its
// appProtocol says so, or the start of its name, or a port number known for
// a protocol whose server speaks first; everything else is taken for HTTP.
func meshHTTP(name, appProtocol string, port int32) bool {
	p := strings.ToLower(appProtocol)
	if p == "" {
		p, _, _ = strings.Cut(strings.ToLower(name), "-")
	}
	switch p {
	case "tcp", "tls", "https", "mongo", "mysql", "redis", "postgres", "postgresql", "kubernetes.io/wss":
		return false
	case "http", "http2", "grpc", "grpc-web", "kubernetes.io/h2c", "kubernetes.io/ws":
		return true
	}
	return !slices.Contains([]int32{25, 465, 587, 3306, 5432, 6379, 9042, 27017}, port)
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
