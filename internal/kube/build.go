package kube

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/null-variable/proxelo/internal/model"
)

// ManagedLabel marks resources the controller owns; it replaces them on
// every sync and deletes those no object asks for any more.
const ManagedLabel = "proxelo.io/managed-by"

// managedBy is ManagedLabel's value.
const managedBy = "kubernetes"

// Owned reports whether the controller manages r.
func Owned(r model.Resource) bool { return r.Common().Labels[ManagedLabel] == managedBy }

// world is what the controller read from the API server in one sync.
type world struct {
	ingressClasses []ingressClass
	ingresses      []ingress
	gatewayClasses []gatewayClass
	gateways       []gateway
	listenerSets   []listenerSet
	routes         []httpRoute
	grpcRoutes     []grpcRoute
	tlsRoutes      []l4Route
	tcpRoutes      []l4Route
	udpRoutes      []l4Route
	grants         []referenceGrant
	backendTLS     []backendTLSPolicy
	authorization  []authorizationPolicy
	authentication []requestAuthentication
	// Istio's, which waypoints apply.
	virtualServices  []virtualService
	destinationRules []destinationRule
	serviceEntries   []serviceEntry
	// entryHosts are the keys in services of each ServiceEntry host.
	entryHosts  map[string][]string
	telemetries []telemetry
	wasmPlugins []wasmPlugin
	// Proxelo's own policies, and the Secrets they name.
	listenerPolicies []listenerPolicy
	wafPolicies      []wafPolicy
	oidcPolicies     []oidcPolicy
	luaPolicies      []luaPolicyObject
	policySecrets    map[string]secret
	envoyFilters     []envoyFilter
	// mesh is istiod's configuration, empty without it.
	mesh meshConfig
	// regions is the region of each zone the nodes are in.
	regions map[string]string
	// cluster is the cluster's name in the mesh.
	cluster string
	// headless are the endpoints of headless Services.
	headless []endpointSlice
	// configMaps are those the policies and our Gateways name.
	configMaps map[string]configMap
	// trustBundles are the ClusterTrustBundles they name.
	trustBundles map[string]clusterTrustBundle
	namespaces   map[string]namespace
	services     map[string]service
	secrets      map[string]secret
	// publish is the proxies' Service, whose load balancer addresses go
	// into Ingress and Gateway status; nil when not set.
	publish *service
	// The Deployments of Gateways' own proxies.
	deployments []deployment
}

// builder turns the objects into resources.
type builder struct {
	w          *world
	listenHost string
	// sharedNodes are the node IDs that serve Ingresses, and Gateways
	// without proxies of their own; nil: every node.
	sharedNodes []string
	// gatewayPool is the node pool of a Gateway's own proxies; "" when it
	// runs on the shared ones.
	gatewayPool func(*gateway) string

	listeners map[string]*model.Listener // by pool and port
	streams   map[string]*streamBuild    // by pool, protocol and port
	meshL4    map[string][]meshRoute     // by meshSiteKey
	sites     map[string]*siteBuild      // by listener ID and host
	upstreams map[string]*model.Upstream // by ID
	certs     map[string]*model.Certificate
	policies  map[string]*model.Policy
	lookups   map[string]*model.Lookup
	routes    []*model.Route
	// extra are routes outside every site's list: mirror targets and the
	// branches of rules with per-backend settings, reached by ID.
	extra map[string]bool
	// pending are branch routes by placeholder ID, which route() makes
	// for each route of the rule.
	pending   map[string]model.RouteSpec
	pods      podWaypoints
	forwarded string // ID of the forwarded-headers policy
	// gateway is the one whose routes are being added; nil for Ingresses.
	gateway *gateway
	// policyUses are the BackendTLSPolicies looked at, by "namespace/name".
	policyUses map[string]*policyUse
	// clientCerts are the certificate IDs Gateways show to backends, by
	// Gateway "namespace/name".
	clientCerts map[string]string
	// sets is what became of each ListenerSet of our Gateways, by
	// "namespace/name".
	sets map[string]*listenerSetResult

	// vsProblems are what could not be converted of each VirtualService, by
	// "namespace/name".
	vsProblems map[string]string
	// drProblems are the same of each DestinationRule.
	drProblems map[string]string
	// seProblems are the same of each ServiceEntry a waypoint serves.
	seProblems map[string]string
	// raProblems are the same of each RequestAuthentication.
	raProblems map[string]string
	// telProblems are the same of each Telemetry.
	telProblems map[string]string
	// wasmProblems are the same of each WasmPlugin.
	wasmProblems map[string]string
	// efProblems are the same of each EnvoyFilter.
	efProblems map[string]string
	// wasmModule completes a plugin's policy with its module. While that
	// cannot be had, it returns the error, with the policy the plugin ran
	// with before, if any.
	wasmModule func(*wasmPlugin, model.WasmPolicy) (*model.WasmPolicy, error)
	// luaModule stores the plugin that runs Lua filters and returns its
	// SHA-256.
	luaModule func() (string, error)
	// native are Proxelo's own policies, and guards those of the routes
	// being added.
	native []*nativePolicy
	guards routeGuards
	// http3 are the UDP ports of each Gateway, by "namespace/name".
	http3 map[string][]gatewayListener

	// sources names the objects behind each resource, so an error the
	// compiler reports on a resource reaches their status.
	sources map[string][]string
}

type streamBuild struct {
	st *model.Stream
	// names already routed ("" for every session) with the rank of the
	// hostname each came from (originRank), and the source of each route, in
	// the order added.
	names   map[string]int
	sources []string
}

type siteBuild struct {
	site   *model.Site
	routes map[string]bool // match signatures already routed
	// guards are the listener filters PreRouting has.
	guards map[string]bool
	// fault is for the routes without their own, from EnvoyFilters.
	fault *model.Fault
	// transcoder is for the gRPC routes, from EnvoyFilters.
	transcoder *model.GrpcTranscoder
	// grpcWeb has the gRPC routes take gRPC-Web, from EnvoyFilters.
	grpcWeb bool
	// http1Bridge is for the gRPC routes, from EnvoyFilters.
	http1Bridge *model.GrpcHTTP1Bridge
	// sticky is the session cookie stickyFrom asks for.
	sticky     *model.Sticky
	stickyFrom *envoyFilter
	// adaptive is the limit on requests in progress adaptiveFrom asks for.
	adaptive     *model.AdaptiveConcurrency
	adaptiveFrom *envoyFilter
	// idle is how long a request may wait for its upstream to read or send
	// more. Empty: the proxy's default.
	idle string
	// connect is how long connecting to an endpoint may take where no
	// DestinationRule says. Empty: the proxy's default.
	connect string
	// longest is how long a request may take in all. Empty: any time.
	longest string
}

// transcode gives a gRPC action the site's transcoder, gRPC-Web and HTTP/1
// bridge.
func (s *siteBuild) transcode(a *model.Action) {
	if (s.transcoder != nil || s.grpcWeb || s.http1Bridge != nil) && a.Type == model.ActionGrpc {
		g := *a.Grpc
		g.Transcoder, g.Web, g.HTTP1Bridge = s.transcoder, g.Web || s.grpcWeb, s.http1Bridge
		a.Grpc = &g
	}
}

// idleTimeouts gives a proxying action the site's idle timeout. It is the
// request's, not a try's: one that ran into it is not sent again. The time to
// connect is the site's too, unless the action has its own.
func (s *siteBuild) idleTimeouts(a *model.Action) {
	if s.idle == "" {
		return
	}
	// Others may share the action.
	if a.Proxy != nil {
		p := *a.Proxy
		p.Timeouts.Send, p.Timeouts.Read, p.NextUpstreamTimeout = s.idle, s.idle, s.idle
		p.Timeouts.Connect = cmp.Or(p.Timeouts.Connect, s.connect)
		a.Proxy = &p
	}
	if a.Grpc != nil {
		g := *a.Grpc
		g.Timeouts.Send, g.Timeouts.Read, g.NextUpstreamTimeout = s.idle, s.idle, s.idle
		g.Timeouts.Connect = cmp.Or(g.Timeouts.Connect, s.connect)
		a.Grpc = &g
	}
}

// limitRequests gives a proxying action, and the bodies of the site's
// requests, the site's time limit where theirs is not shorter: past it the
// client gets 504, or 408 while its body is not whole.
func (s *siteBuild) limitRequests(a *model.Action) {
	if s.longest == "" {
		return
	}
	limit := func(t *string) {
		longest, _ := time.ParseDuration(s.longest)
		if d, err := time.ParseDuration(*t); err != nil || d == 0 || d > longest {
			*t = s.longest
		}
	}
	if s.site.Spec.RequestHead != nil {
		limit(&s.site.Spec.RequestHead.RequestTimeout)
	}
	// Others may share the action.
	if a.Proxy != nil {
		p := *a.Proxy
		limit(&p.Timeouts.Request)
		a.Proxy = &p
	}
	if a.Grpc != nil {
		g := *a.Grpc
		limit(&g.Timeouts.Request)
		a.Grpc = &g
	}
}

func newBuilder(w *world, listenHost string) *builder {
	b := &builder{
		w: w, listenHost: listenHost, gatewayPool: func(*gateway) string { return "" },
		listeners: map[string]*model.Listener{}, sites: map[string]*siteBuild{}, streams: map[string]*streamBuild{}, meshL4: map[string][]meshRoute{},
		upstreams: map[string]*model.Upstream{}, certs: map[string]*model.Certificate{},
		policies: map[string]*model.Policy{}, lookups: map[string]*model.Lookup{},
		extra: map[string]bool{}, pending: map[string]model.RouteSpec{}, sources: map[string][]string{}, policyUses: map[string]*policyUse{}, clientCerts: map[string]string{}, sets: map[string]*listenerSetResult{}, vsProblems: map[string]string{}, drProblems: map[string]string{}, seProblems: map[string]string{}, raProblems: map[string]string{}, telProblems: map[string]string{}, wasmProblems: map[string]string{}, efProblems: map[string]string{}, http3: map[string][]gatewayListener{},
	}
	pol := &model.Policy{Meta: meta(model.PolicyKind, "forwarded", "policy/forwarded"), Spec: model.PolicySpec{
		Type: model.PolicyHeaders,
		Headers: &model.HeadersPolicy{Request: model.HeaderOps{Set: map[string]string{
			// The client's Host as sent, port included, as the Gateway
			// API asks; $host would drop the port.
			"Host":              "$http_host",
			"X-Real-IP":         "$remote_addr",
			"X-Forwarded-For":   "$proxy_add_x_forwarded_for",
			"X-Forwarded-Proto": "$scheme",
			"X-Forwarded-Host":  "$host",
			"X-Forwarded-Port":  "$server_port",
		}}},
	}}
	b.policies[pol.ID] = pol
	b.forwarded = pol.ID
	w.entryHosts = map[string][]string{}
	w.addEntries()
	return b
}

// config returns the resources built so far.
func (b *builder) config() model.Config {
	// Without a default site the proxy hands unknown hosts to the first
	// one, which would be some application; they get a 404 instead.
	for _, l := range b.listeners {
		if l.Spec.DefaultSite == "" {
			s := b.site(l, "")
			s.site.Spec.Return = &model.ReturnAction{Status: 404}
		}
	}
	// Within one path the proxy takes the first route whose conditions
	// hold. The Gateway API ranks a method match first, then more header
	// matches, then more query matches; ties keep the older route and rule
	// order they were added in.
	byID := make(map[string]*model.Route, len(b.routes))
	for _, r := range b.routes {
		byID[r.ID] = r
	}
	for _, s := range b.sites {
		// Tiers 0, 1, 2, ... in place of the ranks.
		var tiers []uint32
		for _, id := range s.site.Spec.Routes {
			tiers = append(tiers, byID[id].Spec.Tier)
		}
		slices.Sort(tiers)
		tiers = slices.Compact(tiers)
		for _, id := range s.site.Spec.Routes {
			r := byID[id]
			r.Spec.Tier = uint32(slices.Index(tiers, r.Spec.Tier))
		}
		slices.SortStableFunc(s.site.Spec.Routes, func(x, y string) int {
			mx, my := byID[x].Spec.Match, byID[y].Spec.Match
			return cmp.Or(
				cmp.Compare(len(my.Methods), len(mx.Methods)),
				cmp.Compare(len(my.Headers), len(mx.Headers)),
				cmp.Compare(len(my.Query), len(mx.Query)),
			)
		})
	}
	// A passthrough stream on an HTTPS listener's port gives up its own
	// address: the listener hands it the connections whose SNI it routes.
	for key, l := range b.listeners {
		pool, port := splitKey(key)
		if st, ok := b.streams[portKey(pool, "tcp/"+port)]; ok && l.Spec.TLS != nil && len(st.st.Spec.Routes) > 0 {
			l.Spec.Passthrough = st.st.ID
			st.st.Spec.Address = ""
		}
	}
	var c model.Config
	for _, l := range sortedValues(b.listeners) {
		c.Listeners = append(c.Listeners, l)
	}
	for _, s := range sortedValues(b.sites) {
		c.Sites = append(c.Sites, s.site)
	}
	for _, st := range sortedValues(b.streams) {
		if len(st.st.Spec.Routes) == 0 {
			if st.st.Spec.Address == "" {
				continue
			}
			// An accepted listener whose routes all failed still holds its
			// port: sessions are closed rather than refused.
			empty := ""
			st.st.Spec.Return = &empty
		}
		c.Streams = append(c.Streams, st.st)
	}
	for _, u := range sortedValues(b.upstreams) {
		c.Upstreams = append(c.Upstreams, u)
	}
	for _, ct := range sortedValues(b.certs) {
		c.Certificates = append(c.Certificates, ct)
	}
	for _, p := range sortedValues(b.policies) {
		c.Policies = append(c.Policies, p)
	}
	for _, l := range sortedValues(b.lookups) {
		c.Lookups = append(c.Lookups, l)
	}
	c.Routes = b.routes
	return c
}

// hash is a short stable digest of key.
func hash(key string, n int) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])[:n]
}

var unsafeName = regexp.MustCompile(`[^a-z0-9-]+`)

// meta is the metadata of a managed resource whose identity is key: the
// same key gives the same ID and name on every sync.
func meta(k model.Kind, readable, key string) model.Meta {
	n := unsafeName.ReplaceAllString(strings.ToLower(readable), "-")
	n = strings.Trim(n, "-")
	if len(n) > 45 {
		n = strings.Trim(n[:45], "-")
	}
	name := "k8s-" + n + "-" + hash(k.Plural+"\x00"+key, 8)
	if n == "" {
		name = "k8s-" + hash(k.Plural+"\x00"+key, 8)
	}
	return model.Meta{
		ID:     k.IDPrefix + "_K8S" + strings.ToUpper(hash(k.Plural+"\x00"+key, 20)),
		Name:   name,
		Labels: map[string]string{ManagedLabel: managedBy},
	}
}

// managedID finds the managed resource IDs in compiler error text.
var managedID = regexp.MustCompile(`\b(?:lst|site|rt|up|cert|pol|st)_K8S[0-9A-F]{20}\b`)

func (b *builder) from(id, source string) {
	if !slices.Contains(b.sources[id], source) {
		b.sources[id] = append(b.sources[id], source)
	}
}

// portKey keys what binds a port: the port alone on the shared proxies,
// "pool|port" on a Gateway's own.
func portKey(pool, port string) string {
	if pool == "" {
		return port
	}
	return pool + "|" + port
}

func splitKey(key string) (pool, port string) {
	if p, rest, ok := strings.Cut(key, "|"); ok {
		return p, rest
	}
	return "", key
}

// nodes are the node IDs that bind what pool serves.
func (b *builder) nodes(pool string) []string {
	if pool == "" {
		return b.sharedNodes
	}
	return []string{pool}
}

// readable prefixes a resource name with the pool it binds on.
func readablePool(pool, s string) string {
	if pool == "" {
		return s
	}
	return pool + "-" + s
}

// listener returns the listener on port of pool ("": the shared proxies),
// made plain or with TLS; ok is false when the port is already taken with
// the other kind.
func (b *builder) listener(pool string, port int32, tls bool) (*model.Listener, bool) {
	key := portKey(pool, strconv.Itoa(int(port)))
	if l, ok := b.listeners[key]; ok {
		return l, (l.Spec.TLS != nil) == tls
	}
	// HTTPS shares its port with TLS listeners, told apart by SNI.
	if st, ok := b.streams[portKey(pool, "tcp/"+strconv.Itoa(int(port)))]; ok && !(tls && st.st.Spec.SSLPreread) {
		return nil, false
	}
	kind := "http"
	if tls {
		kind = "https"
	}
	l := &model.Listener{Meta: meta(model.ListenerKind, readablePool(pool, fmt.Sprintf("%s-%d", kind, port)), "listener/"+key),
		Spec: model.ListenerSpec{Address: netJoin(b.listenHost, port), Nodes: b.nodes(pool)}}
	if tls {
		l.Spec.TLS = &model.ListenerTLS{}
		l.Spec.HTTP2 = true
	}
	b.listeners[key] = l
	return l, true
}

// stream returns the stream on port for protocol "tls" (routed by
// SNI), "tcp" or "udp"; ok is false when the port is taken otherwise.
func (b *builder) stream(pool string, port int32, protocol string) (*streamBuild, bool) {
	p := strconv.Itoa(int(port))
	// TCP streams and listeners share the TCP port space; UDP has its own.
	net := "tcp"
	if protocol == "udp" {
		net = "udp"
	} else if l, ok := b.listeners[portKey(pool, p)]; ok && !(protocol == "tls" && l.Spec.TLS != nil) {
		return nil, false
	}
	key := portKey(pool, net+"/"+p)
	if st, ok := b.streams[key]; ok {
		return st, st.st.Spec.SSLPreread == (protocol == "tls")
	}
	spec := model.StreamSpec{Address: netJoin(b.listenHost, port), Nodes: b.nodes(pool), Protocol: model.StreamTCP, SSLPreread: protocol == "tls"}
	if net == "udp" {
		spec.Protocol = model.StreamUDP
	}
	st := &streamBuild{st: &model.Stream{Meta: meta(model.StreamKind, readablePool(pool, fmt.Sprintf("%s-%d", protocol, port)), "stream/"+key), Spec: spec}, names: map[string]int{}}
	b.streams[key] = st
	return st, true
}

// streamRoute routes the SNI names hosts (nil: every session) on st to
// upstream up; with cert TLS terminates here. route are the hostnames the
// route itself has: of two routes for a name, the one whose own hostname is
// more specific gets it. With equally specific ones the older route keeps the
// name and streamRoute reports false.
func (b *builder) streamRoute(st *streamBuild, hosts, route []string, up string, cert *model.Certificate, source string) bool {
	keys := hosts
	if len(keys) == 0 {
		keys = []string{""}
	}
	for _, h := range keys {
		if rank, ok := st.names[h]; ok && rank == originRank(route, h) {
			return false
		}
	}
	keys = slices.DeleteFunc(slices.Clone(keys), func(h string) bool {
		rank, ok := st.names[h]
		return ok && rank > originRank(route, h)
	})
	if len(keys) == 0 {
		return true
	}
	r := model.StreamRoute{Upstream: up}
	if cert != nil {
		r.TLS = &model.ListenerTLS{DefaultCertificate: cert.ID}
	}
	for _, h := range keys {
		if _, ok := st.names[h]; ok {
			st.release(h)
		}
		st.names[h] = originRank(route, h)
		switch {
		case h == "":
		case strings.HasPrefix(h, "*."):
			r.ServerNames = append(r.ServerNames, model.HostMatch{Type: model.HostWildcard, Value: h})
		default:
			r.ServerNames = append(r.ServerNames, model.HostMatch{Type: model.HostExact, Value: h})
		}
	}
	// Named routes before the catch-all, which matches every session.
	if len(r.ServerNames) > 0 {
		i := slices.IndexFunc(st.st.Spec.Routes, func(x model.StreamRoute) bool { return len(x.ServerNames) == 0 })
		if i >= 0 {
			st.st.Spec.Routes = slices.Insert(st.st.Spec.Routes, i, r)
			st.sources = slices.Insert(st.sources, i, source)
			b.from(st.st.ID, source)
			return true
		}
	}
	st.st.Spec.Routes = append(st.st.Spec.Routes, r)
	st.sources = append(st.sources, source)
	b.from(st.st.ID, source)
	return true
}

// release takes the name h from the route that has it, and drops the route
// when it was its last.
func (st *streamBuild) release(h string) {
	rs := st.st.Spec.Routes
	for i := range rs {
		n := slices.IndexFunc(rs[i].ServerNames, func(m model.HostMatch) bool { return m.Value == h })
		if n < 0 {
			continue
		}
		rs[i].ServerNames = slices.Delete(rs[i].ServerNames, n, n+1)
		if len(rs[i].ServerNames) == 0 {
			st.st.Spec.Routes = slices.Delete(rs, i, i+1)
			st.sources = slices.Delete(st.sources, i, i+1)
		}
		return
	}
}

func netJoin(host string, port int32) string {
	if strings.Contains(host, ":") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// site returns the site of host ("" for requests no other site takes) on
// listener l.
func (b *builder) site(l *model.Listener, host string) *siteBuild {
	key := l.ID + "\x00" + host
	if s, ok := b.sites[key]; ok {
		return s
	}
	readable := host
	if host == "" {
		readable = "default"
	}
	readable = strings.ReplaceAll(readable, "*", "wildcard")
	s := &model.Site{Meta: meta(model.SiteKind, readable+"-"+strings.TrimPrefix(l.Name, "k8s-"), "site/"+key),
		Spec: model.SiteSpec{Listeners: []string{l.ID}, Policies: []string{b.forwarded}}}
	switch {
	case host == "":
		l.Spec.DefaultSite = s.ID
	case strings.HasPrefix(host, "*."):
		s.Spec.Hostnames = []model.HostMatch{{Type: model.HostWildcard, Value: host}}
	default:
		s.Spec.Hostnames = []model.HostMatch{{Type: model.HostExact, Value: host}}
	}
	sb := &siteBuild{site: s, routes: map[string]bool{}}
	b.sites[key] = sb
	return sb
}

// cert makes a certificate of a kubernetes.io/tls Secret.
func (b *builder) cert(ns, name, source string) (*model.Certificate, string) {
	sec, ok := b.w.secrets[ns+"/"+name]
	if !ok {
		return nil, fmt.Sprintf("Secret %s/%s not found", ns, name)
	}
	crt, key := string(sec.Data["tls.crt"]), string(sec.Data["tls.key"])
	if crt == "" || key == "" {
		return nil, fmt.Sprintf("Secret %s/%s has no tls.crt and tls.key", ns, name)
	}
	m := meta(model.CertificateKind, ns+"-"+name, "cert/"+ns+"/"+name)
	if c, ok := b.certs[m.ID]; ok {
		b.from(c.ID, source)
		return c, ""
	}
	c := &model.Certificate{Meta: m, Spec: model.CertificateSpec{Source: model.CertUpload, ChainPEM: crt, KeyPEM: key}}
	if es := model.Validate(c); len(es) > 0 {
		return nil, fmt.Sprintf("Secret %s/%s: %v", ns, name, es.Err())
	}
	model.Prepare(c)
	if c.Spec.Status.Error != "" {
		return nil, fmt.Sprintf("Secret %s/%s: %s", ns, name, c.Spec.Status.Error)
	}
	b.certs[c.ID] = c
	b.from(c.ID, source)
	return c, ""
}

// addCert offers c on s and makes the first certificate of a listener its
// default.
func (b *builder) addCert(l *model.Listener, s *siteBuild, c *model.Certificate) {
	if len(s.site.Spec.Certificates) == 0 {
		s.site.Spec.Certificates = []string{c.ID}
	}
	if l.Spec.TLS.DefaultCertificate == "" || c.ID < l.Spec.TLS.DefaultCertificate {
		l.Spec.TLS.DefaultCertificate = c.ID
	}
}

// backend is one Service port a route sends to.
type backend struct {
	ns, name string
	port     int32 // the Service port
	weight   int32
	// The Service port's appProtocol is kubernetes.io/h2c: HTTP/2
	// without TLS.
	h2c bool
	// The BackendTLSPolicy to reach it with, "namespace/name" (secure).
	policy string
	// pod is the ip:port of the one endpoint to send to; "": any.
	pod string
	// podLabels ("key=value") are those its pods must have; none: any.
	podLabels []string
	// subset is the DestinationRule subset they are of; "": none.
	subset string
	// l4 has connections relayed to it, not requests.
	l4 bool
	// invalid backends cannot be sent to: their share of the requests gets
	// a 500.
	invalid bool
}

// upstream makes the upstream for backends: the Service's ready endpoints
// for one backend, the Services' cluster IPs by weight for several, which
// must share their BackendTLSPolicy.
func (b *builder) upstream(bs []backend, source string) (string, string) {
	keys := make([]string, len(bs))
	for i, be := range bs {
		keys[i] = fmt.Sprintf("%s/%s:%d=%d%s", be.ns, be.name, be.port, be.weight, be.pod)
		if len(be.podLabels) > 0 {
			keys[i] += "{" + strings.Join(be.podLabels, ",") + "}"
		}
		if be.subset != "" {
			keys[i] += "@" + be.subset
		}
		if be.policy != bs[0].policy {
			return "", "backends with different BackendTLSPolicies cannot be mixed here"
		}
	}
	key := "upstream/" + strings.Join(keys, ",")
	cert := ""
	if bs[0].policy != "" {
		key += "|tls=" + bs[0].policy
		if b.gateway != nil {
			cert = b.clientCerts[b.gateway.Metadata.key()]
		}
		if cert != "" {
			key += "|cert=" + cert
		}
	}
	if b.meshed() {
		key += "|mesh"
	}
	var policy *trafficPolicy
	var rule *destinationRule
	if len(bs) == 1 {
		if policy, rule = b.policyFor(bs[0]); policy != nil {
			raw, _ := json.Marshal(policy)
			key += fmt.Sprintf("|rule=%s/%t/%s", b.gateway.Metadata.Namespace, bs[0].l4, raw)
		}
	}
	readable := fmt.Sprintf("%s-%s-%d", bs[0].ns, bs[0].name, bs[0].port)
	m := meta(model.UpstreamKind, readable, key)
	if u, ok := b.upstreams[m.ID]; ok {
		b.from(u.ID, source)
		return u.ID, ""
	}
	u := &model.Upstream{Meta: m}
	if b.meshed() {
		// As Envoy: connections are used again, and only outlierDetection
		// takes targets out. With "Connection: close" a server that answers
		// before it read the body closes at once, and ztunnel then loses the
		// answer.
		u.Spec.Keepalive.Idle = 32
		u.Spec.PassiveHealth.MaxFails = new(uint32)
		u.Spec.TCPKeepalive = keepaliveOf(b.w.mesh.TCPKeepalive, func(_ string, v *string) string {
			d, _ := gatewayDuration(v) // istiod checks its configuration
			return d
		})
	}
	if p := bs[0].policy; p != "" {
		tls := *b.policyUses[p].tls
		tls.Certificate = cert
		u.Spec.TLS = &tls
	}
	for _, be := range bs {
		svc, ok := b.w.services[be.ns+"/"+be.name]
		if !ok {
			return "", fmt.Sprintf("Service %s/%s not found", be.ns, be.name)
		}
		if svc.entry != nil {
			if err := entryTargets(&u.Spec, svc, be); err != "" {
				return "", err
			}
			continue
		}
		var portName string
		found := false
		for _, p := range svc.Spec.Ports {
			if p.Port == be.port {
				portName, found = p.Name, true
			}
		}
		if svc.Spec.Type == "ExternalName" {
			u.Spec.Targets = append(u.Spec.Targets, model.Target{Address: netJoin(svc.Spec.ExternalName, be.port), Weight: uint32(max(be.weight, 1)), Down: be.weight == 0, Service: be.ns + "/" + be.name})
			continue
		}
		if !found {
			return "", fmt.Sprintf("Service %s/%s has no port %d", be.ns, be.name, be.port)
		}
		if be.pod != "" {
			u.Spec.Targets = append(u.Spec.Targets, model.Target{Address: be.pod, Weight: 1, Service: be.ns + "/" + be.name})
			continue
		}
		if len(bs) == 1 && !b.serviceUpstream(svc) {
			u.Spec.Discovery = &model.Discovery{Provider: model.DiscoveryKubernetes, Selector: append([]string{be.ns + "/" + be.name}, be.podLabels...), Port: portName, Interval: "5s"}
			switch svc.Spec.TrafficDistribution {
			case "PreferClose", "PreferSameZone":
				u.Spec.PreferZone = true
			}
			continue
		}
		if svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == "None" {
			return "", fmt.Sprintf("Service %s/%s is headless, which weighted backends cannot use", be.ns, be.name)
		}
		u.Spec.Targets = append(u.Spec.Targets, model.Target{Address: netJoin(svc.Spec.ClusterIP, be.port), Weight: uint32(max(be.weight, 1)), Down: be.weight == 0, Service: be.ns + "/" + be.name})
	}
	if len(u.Spec.Targets) > 0 && !slices.ContainsFunc(u.Spec.Targets, func(t model.Target) bool { return !t.Down }) {
		return "", "every backend has weight 0"
	}
	if policy != nil {
		if err := b.applyPolicy(&u.Spec, bs[0], policy, rule); err != "" {
			return "", err
		}
		if u.Spec.Dynamic && u.Spec.Sticky != nil {
			b.warnRule(rule, "trafficPolicy: a consistentHash cookie does not apply to a ServiceEntry with resolution DYNAMIC_DNS")
			u.Spec.Sticky = nil
		}
	}
	if es := model.Validate(u); len(es) > 0 {
		if rule != nil {
			b.warnRule(rule, es.Err().Error())
		}
		return "", es.Err().Error()
	}
	b.upstreams[u.ID] = u
	b.from(u.ID, source)
	return u.ID, ""
}

// maxBodyAnnotation on an HTTPRoute, GRPCRoute, Ingress or Gateway is the
// size of its request bodies at most, "0" for no limit. A route's goes
// before its Gateway's.
const maxBodyAnnotation = "proxelo.io/max-body-size"

// limitBody sets the first size the objects' annotations give on spec.
func limitBody(spec *model.RouteSpec, objects ...objectMeta) problem {
	for _, m := range objects {
		v := m.Annotations[maxBodyAnnotation]
		if v == "" {
			continue
		}
		if _, err := model.ParseSize(v); err != nil {
			return problem{"UnsupportedValue", fmt.Sprintf("annotation %s of %s: %q is not a size", maxBodyAnnotation, m.key(), v)}
		}
		h := model.HTTPSettings{}
		if spec.HTTP != nil {
			h = *spec.HTTP
		}
		h.MaxBodySize = v
		spec.HTTP = &h
		return problem{}
	}
	return problem{}
}

// serviceUpstreamAnnotation set to "true" on a Service sends to its
// cluster IP rather than its endpoints (ingress-nginx service-upstream).
const serviceUpstreamAnnotation = "proxelo.io/service-upstream"

// waypointLabel on a Service or its namespace puts an Istio ambient
// waypoint in front of it, which only traffic to the cluster IP passes.
const waypointLabel = "istio.io/use-waypoint"

// serviceUpstream reports whether a Service is reached at its cluster IP:
// when its annotation asks, or when an Istio waypoint must see the
// traffic. The proxies then balance per connection only through the
// cluster's own load balancing; health checks and sticky sessions see one
// target.
func (b *builder) serviceUpstream(svc service) bool {
	if svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == "None" || b.meshed() {
		return false
	}
	if v, ok := svc.Metadata.Annotations[serviceUpstreamAnnotation]; ok {
		return v == "true"
	}
	return b.waypointOf(svc) != ""
}

// pathMatch is one route path: Kubernetes prefixes match whole path
// elements, so "/a" is the exact path and everything under "/a/".
func pathMatches(kind, value string) []model.PathMatch {
	switch kind {
	case "Exact":
		return []model.PathMatch{{Type: model.PathExact, Value: value}}
	case "RegularExpression":
		return []model.PathMatch{{Type: model.PathRegex, Value: "^(?:" + value + ")$"}}
	case "ImplementationSpecific":
		return []model.PathMatch{{Type: model.PathPrefix, Value: cmp.Or(value, "/")}}
	}
	v := strings.TrimRight(value, "/")
	if v == "" {
		return []model.PathMatch{{Type: model.PathPrefix, Value: "/"}}
	}
	return []model.PathMatch{{Type: model.PathExact, Value: v}, {Type: model.PathPrefix, Value: v + "/"}}
}

// extraRoute adds a route no site lists, reached by its ID, and returns
// the ID; the same spec and key give the same route.
func (b *builder) extraRoute(readable, key string, spec model.RouteSpec, source string) (string, problem) {
	if spec.Match.Path.Value == "" {
		spec.Match.Path = model.PathMatch{Type: model.PathPrefix, Value: "/"}
	}
	r := &model.Route{Meta: meta(model.RouteKind, readable, "route/"+key), Spec: spec}
	if !b.extra[r.ID] {
		if es := model.Validate(r); len(es) > 0 {
			return "", problem{"UnsupportedValue", es.Err().Error()}
		}
		b.extra[r.ID] = true
		b.routes = append(b.routes, r)
	}
	b.from(r.ID, source)
	return r.ID, problem{}
}

// route adds a route to s unless one with the same match is there: the
// first object to claim a match keeps it.
//
// rank is the originRank of the site's host: routes of a higher one are
// searched first.
func (b *builder) route(s *siteBuild, m model.Match, spec model.RouteSpec, rank int, key, source string) bool {
	spec = b.guards.apply(b, spec)
	spec.Tier = uint32(exactRank - rank)
	sig := fmt.Sprintf("%d|%v|%v|%v|%v|%s", spec.Tier, m.Path, m.Methods, m.Headers, m.Query, m.Expr)
	if s.routes[sig] {
		return false
	}
	s.routes[sig] = true
	spec.Match = m
	if spec.Fault == nil {
		spec.Fault = s.fault
	}
	s.transcode(&spec.Action)
	s.idleTimeouts(&spec.Action)
	s.limitRequests(&spec.Action)
	b.ownUpstream(s, &spec.Action, source)
	rkey := "route/" + s.site.ID + "/" + sig + "/" + key
	// An if block's route belongs to one route: each gets its own copy.
	if slices.ContainsFunc(spec.Rewrite, func(rw model.Rewrite) bool { return rw.If != nil && b.pending[rw.If.Route].Action.Type != "" }) {
		spec.Rewrite = slices.Clone(spec.Rewrite)
		for i, rw := range spec.Rewrite {
			if rw.If == nil {
				continue
			}
			branch, ok := b.pending[rw.If.Route]
			if !ok {
				continue
			}
			if branch.Fault == nil {
				branch.Fault = s.fault
			}
			s.transcode(&branch.Action)
			s.idleTimeouts(&branch.Action)
			s.limitRequests(&branch.Action)
			b.ownUpstream(s, &branch.Action, source)
			id, p := b.extraRoute(strings.TrimPrefix(s.site.Name, "k8s-")+"-branch", rw.If.Route+"/"+rkey, branch, source)
			if !p.ok() {
				return false
			}
			f := *rw.If
			f.Route = id
			spec.Rewrite[i].If = &f
		}
	}
	r := &model.Route{Meta: meta(model.RouteKind, strings.TrimPrefix(s.site.Name, "k8s-")+m.Path.Value, rkey), Spec: spec}
	if es := model.Validate(r); len(es) > 0 {
		return false
	}
	s.site.Spec.Routes = append(s.site.Spec.Routes, r.ID)
	b.routes = append(b.routes, r)
	b.from(r.ID, source)
	b.from(s.site.ID, source)
	return true
}

func sortedValues[T any](m map[string]T) []T {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]T, len(keys))
	for i, k := range keys {
		out[i] = m[k]
	}
	return out
}

// drop removes the resources in bad and what depends on them.
func (b *builder) drop(bad map[string]bool) {
	// A route must not outlive the service that guards it.
	for id, p := range b.policies {
		if f := p.Spec.ForwardAuth; f != nil && bad[f.Upstream] {
			bad[id] = true
		}
	}
	// Nor may a site: it answers 500, as a wider site could let its
	// requests in.
	for _, s := range b.sites {
		if sp := &s.site.Spec; slices.ContainsFunc(sp.PreRouting, func(p string) bool { return bad[p] }) {
			for _, id := range sp.Routes {
				bad[id] = true
			}
			sp.PreRouting = nil
			sp.Return = &model.ReturnAction{Status: 500}
		}
	}
	// Without its firewall or sign-in a route refuses its requests: left out,
	// a wider route could take them.
	for _, p := range b.native {
		if p.id == "" || !bad[p.id] {
			continue
		}
		for _, r := range b.routes {
			if slices.Contains(r.Spec.Policies, p.id) {
				r.Spec = b.refuse(r.Spec)
			}
		}
	}
	b.routes = slices.DeleteFunc(b.routes, func(r *model.Route) bool {
		up, _ := r.Spec.Action.Upstream()
		return bad[r.ID] || bad[up] || slices.ContainsFunc(r.Spec.Policies, func(p string) bool { return bad[p] })
	})
	keep := map[string]bool{}
	for _, r := range b.routes {
		keep[r.ID] = true
	}
	for k, s := range b.sites {
		if bad[s.site.ID] {
			delete(b.sites, k)
			continue
		}
		s.site.Spec.Routes = slices.DeleteFunc(s.site.Spec.Routes, func(id string) bool { return !keep[id] })
		s.site.Spec.Listeners = slices.DeleteFunc(s.site.Spec.Listeners, func(id string) bool { return bad[id] })
		s.site.Spec.Certificates = slices.DeleteFunc(s.site.Spec.Certificates, func(id string) bool { return bad[id] })
	}
	for k, l := range b.listeners {
		if bad[l.ID] {
			delete(b.listeners, k)
			continue
		}
		if l.Spec.TLS != nil && bad[l.Spec.TLS.DefaultCertificate] {
			l.Spec.TLS.DefaultCertificate = ""
		}
		if bad[l.Spec.DefaultSite] {
			l.Spec.DefaultSite = ""
		}
	}
	for k, st := range b.streams {
		if bad[st.st.ID] {
			delete(b.streams, k)
			continue
		}
		for i := len(st.st.Spec.Routes) - 1; i >= 0; i-- {
			if r := st.st.Spec.Routes[i]; bad[r.Upstream] || r.TLS != nil && bad[r.TLS.DefaultCertificate] ||
				slices.ContainsFunc(r.Policies, func(p string) bool { return bad[p] }) {
				st.st.Spec.Routes = slices.Delete(st.st.Spec.Routes, i, i+1)
				st.sources = slices.Delete(st.sources, i, i+1)
			}
		}
	}
	for id := range bad {
		delete(b.upstreams, id)
		delete(b.certs, id)
		delete(b.policies, id)
	}
	b.prune()
}

// prune drops sites without listeners, TLS listeners without a
// certificate and the sites only they served.
func (b *builder) prune() {
	gone := map[string]bool{}
	for k, l := range b.listeners {
		if l.Spec.TLS != nil && l.Spec.TLS.DefaultCertificate == "" {
			delete(b.listeners, k)
			gone[l.ID] = true
		}
	}
	for k, s := range b.sites {
		s.site.Spec.Listeners = slices.DeleteFunc(s.site.Spec.Listeners, func(id string) bool { return gone[id] })
		if len(s.site.Spec.Listeners) == 0 {
			delete(b.sites, k)
		}
	}
	for _, l := range b.listeners {
		if l.Spec.DefaultSite != "" && !slices.ContainsFunc(slices.Collect(maps.Values(b.sites)), func(s *siteBuild) bool { return s.site.ID == l.Spec.DefaultSite }) {
			l.Spec.DefaultSite = ""
		}
	}
}

// size counts the resources built, so a pass that drops none shows.
func (b *builder) size() int {
	n := 0
	for _, st := range b.streams {
		n += 1 + len(st.st.Spec.Routes)
	}
	return n + len(b.listeners) + len(b.sites) + len(b.routes) + len(b.upstreams) + len(b.certs) + len(b.policies)
}
