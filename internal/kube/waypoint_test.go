package kube

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

// TestWaypoint: a Gateway with an istio.io/PROXY listener serves the
// Services that use it, by their cluster IPs: with the routes attached to
// them, those of a client's namespace apart, or else straight to their
// endpoints.
func TestWaypoint(t *testing.T) {
	ctx := context.Background()
	api, k, st, _ := setup(t)
	tokens := map[string]string{}
	k.cfg.GatewayProxies = &GatewayProxies{
		Image: "proxy:test", Control: "node.svc:9444", Fingerprint: "fp", ServiceType: "LoadBalancer", Replicas: 1,
		Token: func(_ context.Context, pool string) (string, error) {
			tokens[pool] = "tok-" + pool
			return tokens[pool], nil
		},
		Valid: func(_ context.Context, tok, pool string) bool { return tokens[pool] == tok },
		Pools: func(context.Context) ([]string, error) { return keys(tokens), nil },
		Drop:  func(context.Context, string) error { return nil },
	}
	route := func(ns, name, parent, from string) any {
		return obj(t, `{"metadata":{"namespace":"`+ns+`","name":"`+name+`","generation":1},"spec":{
			"parentRefs":[{"group":"","kind":"Service",`+parent+`}],"hostnames":["ignored.example.com"],
			"rules":[{"filters":[{"type":"RequestHeaderModifier","requestHeaderModifier":{"set":[{"name":"x-from","value":"`+from+`"}]}}],
				"backendRefs":[{"name":"api","namespace":"shop","port":8080}]}]}}`)
	}
	api.mu.Lock()
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"wp","uid":"uid-wp","generation":1},"spec":{"gatewayClassName":"proxelo","listeners":[
			{"name":"mesh","port":15088,"protocol":"istio.io/PROXY"}]}}`),
	}
	api.objects["/api/v1/namespaces"] = []any{
		obj(t, `{"metadata":{"name":"shop","labels":{"istio.io/use-waypoint":"wp"}}}`),
		obj(t, `{"metadata":{"name":"other","labels":{"istio.io/use-waypoint":"wp","istio.io/use-waypoint-namespace":"shop"}}}`),
	}
	api.objects["/api/v1/services"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"api"},"spec":{"clusterIP":"10.0.0.10","clusterIPs":["10.0.0.10","fd00::10"],"ports":[
			{"name":"http","port":8080},{"name":"grpc-x","port":9090},{"name":"dns","port":53,"protocol":"UDP"}]}}`),
		obj(t, `{"metadata":{"namespace":"shop","name":"out","labels":{"istio.io/use-waypoint":"none"}},"spec":{"clusterIP":"10.0.0.13","ports":[{"port":80}]}}`),
		obj(t, `{"metadata":{"namespace":"shop","name":"headless"},"spec":{"clusterIP":"None","ports":[{"port":80}]}}`),
		// The listener takes Services of its own namespace only.
		obj(t, `{"metadata":{"namespace":"other","name":"web"},"spec":{"clusterIP":"10.0.0.12","ports":[{"port":80}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1/httproutes"] = []any{
		route("shop", "producer", `"name":"api","port":8080`, "producer"),
		route("other", "consumer", `"name":"api","namespace":"shop","port":8080`, "consumer"),
		route("shop", "no-port", `"name":"api","port":1`, "none"),
		route("shop", "unmeshed", `"name":"out"`, "none"),
	}
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, err := st.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}

	var l *model.Listener
	for _, x := range head.Listeners {
		if strings.HasSuffix(x.Spec.Address, ":15088") {
			l = x
		}
	}
	if l == nil || l.Spec.Address != "127.0.0.1:15088" || !l.Spec.ProxyProtocol || l.Spec.TLS != nil {
		t.Fatalf("waypoint listener %+v", l)
	}
	routes := map[string]*model.Route{}
	for _, r := range head.Routes {
		routes[r.ID] = r
	}
	ups := map[string]*model.Upstream{}
	for _, u := range head.Upstreams {
		ups[u.ID] = u
	}
	got := map[string]*model.Site{}
	for _, s := range head.Sites {
		if !slices.Contains(s.Spec.Listeners, l.ID) || s.ID == l.Spec.DefaultSite {
			continue
		}
		got[strings.Join(s.Spec.Destinations, ",")+"<"+s.Spec.SourceNamespace] = s
		if len(s.Spec.Hostnames) != 0 {
			t.Errorf("site %s has hostnames %v", s.Name, s.Spec.Hostnames)
		}
		for _, id := range s.Spec.Routes {
			act := routes[id].Spec.Action
			up := ""
			switch {
			case act.Proxy != nil && strings.Contains(s.Name, "8080"):
				up = act.Proxy.Upstream
			case act.Grpc != nil && strings.Contains(s.Name, "9090"): // HTTP/2, by the port's name
				up = act.Grpc.Upstream
			}
			// Requests may stand still, as in Istio's waypoints.
			for _, pa := range []*model.ProxyAction{act.Proxy, grpcProxy(&act)} {
				if want := longestTimeout.String(); pa != nil && (pa.Timeouts.Connect != "10s" || pa.Timeouts.Read != want || pa.Timeouts.Send != want || pa.NextUpstreamTimeout != want) {
					t.Errorf("site %s has timeouts %+v", s.Name, pa.Timeouts)
				}
			}
			// A cluster IP would lead back to the waypoint.
			if u := ups[up]; u == nil || u.Spec.Discovery == nil || len(u.Spec.Targets) != 0 {
				t.Errorf("site %s sends to %+v", s.Name, u)
			}
		}
	}
	names := keys(got)
	slices.Sort(names)
	const http, grpc = "10.0.0.10:8080,[fd00::10]:8080<", "10.0.0.10:9090,[fd00::10]:9090<"
	if want := []string{http, http + "other", grpc}; !slices.Equal(names, want) {
		t.Fatalf("sites %q, want %q", names, want)
	}
	if n := len(got[grpc].Spec.Routes); n != 1 {
		t.Errorf("the port without a route of its own has %d routes", n)
	}

	status := func(ns, name string) string {
		api.mu.Lock()
		defer api.mu.Unlock()
		return fmt.Sprint(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/"+ns+"/httproutes/"+name+"/status"])
	}
	// The consumer's route needs no ReferenceGrant.
	for _, r := range [][2]string{{"shop", "producer"}, {"other", "consumer"}} {
		if s := status(r[0], r[1]); !strings.Contains(s, "kind:Service") || !strings.Contains(s, "reason:Accepted") || !strings.Contains(s, "reason:ResolvedRefs") {
			t.Errorf("%s status %s", r[1], s)
		}
	}
	if s := status("shop", "no-port"); !strings.Contains(s, "NoMatchingParent") {
		t.Errorf("no-port status %s", s)
	}
	if s := status("shop", "unmeshed"); strings.Contains(s, "Accepted") {
		t.Errorf("a route of a Service without our waypoint got the status %s", s)
	}

	// ztunnel takes the pod's traffic and the Service is not public.
	api.mu.Lock()
	dep := fmt.Sprint(api.applies["/apis/apps/v1/namespaces/shop/deployments/proxelo-wp"])
	svc := fmt.Sprint(api.applies["/api/v1/namespaces/shop/services/proxelo-wp"])
	api.mu.Unlock()
	if !strings.Contains(dep, "istio.io/dataplane-mode:ambient") {
		t.Errorf("deployment %s", dep)
	}
	if !strings.Contains(dep, "ambient.istio.io/dns-capture:false") {
		t.Errorf("ztunnel answers the waypoint's DNS queries: %s", dep)
	}
	if !strings.Contains(svc, "type:ClusterIP") || !strings.Contains(svc, "port:15008") {
		t.Errorf("service %s", svc)
	}
}

// TestWaypointShared: shared proxies cannot be a waypoint.
func TestWaypointShared(t *testing.T) {
	g := &gateway{}
	g.Metadata.Namespace, g.Metadata.Name = "shop", "wp"
	b := newBuilder(&world{services: map[string]service{}, namespaces: map[string]namespace{}}, "0.0.0.0")
	lr, a := b.addListener(g, nil, gatewayListener{Name: "mesh", Port: 15088, Protocol: proxyListener}, &claims{})
	if lr.accepted.reason != "UnsupportedProtocol" || a != nil || len(b.listeners) != 0 {
		t.Errorf("%+v, %+v", lr, a)
	}
}

// TestWaypointBinding: a listener that ztunnel does not find is no working one.
func TestWaypointBinding(t *testing.T) {
	ptr := func(s string) *string { return &s }
	for _, c := range []struct {
		gateway, class *string
		ok             bool
	}{
		{ptr("PROXY/15088"), nil, true},
		{nil, ptr("PROXY/15088"), true},
		{ptr("PROXY/15088"), ptr("NONE"), true},
		{nil, nil, false},
		{ptr("PROXY"), ptr("PROXY/15088"), false},
		{ptr("PROXY/15008"), nil, false},
		{ptr("NONE/15088"), nil, false},
	} {
		notes := func(v *string) map[string]string {
			if v == nil {
				return nil
			}
			return map[string]string{inboundBindingAnnotation: *v}
		}
		g, gc := &gateway{}, gatewayClass{}
		g.Spec.GatewayClassName, gc.Metadata.Name = "proxelo", "proxelo"
		g.Metadata.Annotations, gc.Metadata.Annotations = notes(c.gateway), notes(c.class)
		b := &builder{w: &world{gatewayClasses: []gatewayClass{gc}}}
		if p := b.waypointBinding(g, 15088); p.ok() != c.ok {
			t.Errorf("%v, %v: %+v", g.Metadata.Annotations, gc.Metadata.Annotations, p)
		}
	}
}

// TestMeshConnectTimeout: the mesh's, unless a DestinationRule has its own.
func TestMeshConnectTimeout(t *testing.T) {
	for conf, want := range map[string]string{
		"{}": "10s", "connectTimeout: 3s": "3s", "connectTimeout: 0s": "10s", "connectTimeout: soon": "10s",
	} {
		m, err := parseMeshConfig(conf)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.connectTimeout(); got != want {
			t.Errorf("%s: %s, want %s", conf, got, want)
		}
	}
	s := &siteBuild{idle: "1h", connect: "10s"}
	for own, want := range map[string]string{"": "10s", "2s": "2s"} {
		p := model.ProxyAction{Timeouts: model.ProxyTimeouts{Connect: own}}
		a, g := model.Action{Proxy: &p}, model.Action{Grpc: &model.GrpcAction{ProxyAction: p}}
		s.idleTimeouts(&a)
		s.idleTimeouts(&g)
		if a.Proxy.Timeouts.Connect != want || g.Grpc.Timeouts.Connect != want || p.Timeouts.Connect != own {
			t.Errorf("%q: %+v, %+v", own, a.Proxy.Timeouts, g.Grpc.Timeouts)
		}
	}
}

// TestMeshRequestID: requests get an ID unless the mesh turns that off.
func TestMeshRequestID(t *testing.T) {
	for conf, want := range map[string]bool{
		"{}": true,
		"defaultConfig: {proxyHeaders: {requestId: {disabled: true}}}": false,
	} {
		m, err := parseMeshConfig(conf)
		if err != nil {
			t.Fatal(err)
		}
		if got := (&builder{w: &world{mesh: m}}).meshHead(nil).GenerateRequestID; got != want {
			t.Errorf("%s: %v", conf, got)
		}
	}
}

// TestMeshClientCert: clients cannot say what their certificate is; the
// waypoint tells their identity when its Gateway asks for it.
func TestMeshClientCert(t *testing.T) {
	for _, c := range []struct{ gateway, mesh, by string }{
		{`{}`, `{}`, ""},
		{`{"metadata":{"annotations":{"` + clientIdentityAnnotation + `":"True"}}}`, `{}`, "spiffe://cluster.local/ns/shop/sa/proxelo-wp"},
		{`{"spec":{"infrastructure":{"annotations":{"` + clientIdentityAnnotation + `":"true"}}}}`, `trustDomain: corp`, "spiffe://corp/ns/shop/sa/proxelo-wp"},
		{`{"metadata":{"annotations":{"` + clientIdentityAnnotation + `":"true"}},"spec":{"infrastructure":{"annotations":{"a":"b"}}}}`, `{}`, ""},
		{`{"metadata":{"annotations":{"` + clientIdentityAnnotation + `":"false"}}}`, `{}`, ""},
	} {
		m, err := parseMeshConfig(c.mesh)
		if err != nil {
			t.Fatal(err)
		}
		g := &gateway{}
		if err := json.Unmarshal([]byte(c.gateway), g); err != nil {
			t.Fatal(err)
		}
		g.Metadata.Namespace, g.Metadata.Name = "shop", "wp"
		h := (&builder{w: &world{mesh: m}}).meshHead(g)
		if h.ForwardedClientCertBy != c.by || !h.DropForwardedClientCert {
			t.Errorf("%s: %+v", c.gateway, h)
		}
	}
}

// TestMeshIdentity: the Server and X-Forwarded-Port headers of the mesh's
// proxyHeaders, with and without an EnvoyFilter.
func TestMeshIdentity(t *testing.T) {
	forwarded := []model.HeaderValue{{Name: "X-Forwarded-Port", Value: "80", When: "absent"}}
	for conf, want := range map[string]*model.HeadersPolicy{
		"":                                      nil,
		"server: {value: mesh}":                 {Response: model.HeaderOps{Always: true, Set: map[string]string{"Server": "mesh"}}},
		"server: {disabled: true, value: mesh}": {Response: model.HeaderOps{Always: true, Set: map[string]string{"Server": "$upstream_http_server"}}},
		"xForwardedPort: {enabled: true}":       {Request: model.HeaderOps{Add: forwarded}, Response: model.HeaderOps{Always: true}},
	} {
		m, err := parseMeshConfig("defaultConfig: {proxyHeaders: {" + conf + "}}")
		if err != nil {
			t.Fatal(err)
		}
		b, g, svc := envoyBuilder(t)
		b.w.mesh = m
		r := b.envoyFilters(g, svc, 80)
		if want == nil {
			if len(r.policies) != 0 {
				t.Errorf("%s: %v", conf, r.policies)
			}
			continue
		}
		if len(r.policies) != 1 || !reflect.DeepEqual(b.policies[r.policies[0]].Spec.Headers, want) {
			t.Errorf("%s: policies %v", conf, r.policies)
		}
		checkPolicies(t, b)
	}
}

// TestMeshPaths: istiod's pathNormalization, BASE unless set.
func TestMeshPaths(t *testing.T) {
	for conf, want := range map[string][3]bool{
		"{}": {true, false, false},
		"pathNormalization: {normalization: NONE}":                     {false, false, false},
		"pathNormalization: {normalization: MERGE_SLASHES}":            {true, true, false},
		"pathNormalization: {normalization: DECODE_AND_MERGE_SLASHES}": {true, true, true},
	} {
		m, err := parseMeshConfig(conf)
		if err != nil {
			t.Fatal(err)
		}
		h := (&builder{w: &world{mesh: m}}).meshHead(nil)
		if got := [3]bool{h.NormalizePath, h.MergeTargetSlashes, h.EscapedSlashes == "decode"}; got != want || *h.MergeSlashes != want[1] {
			t.Errorf("%s: %+v", conf, h)
		}
	}
}

// l4World is a Service "db" with a TCP and an HTTP port behind waypoint "wp",
// others to route to, and what more adds.
func l4World(t *testing.T, more func(*world)) (*builder, map[string][]routeResult) {
	t.Helper()
	w := &world{services: map[string]service{}, namespaces: map[string]namespace{
		"shop": {Metadata: objectMeta{Name: "shop", Labels: map[string]string{waypointLabel: "wp"}}},
	}}
	for i, n := range []string{"db", "one", "two"} {
		w.services["shop/"+n] = decoded[service](t, fmt.Sprintf(`{"metadata":{"namespace":"shop","name":%q},"spec":{"clusterIP":"10.0.0.%d",
			"ports":[{"name":"tcp-a","port":9000},{"name":"http","port":80}]}}`, n, i+1))
	}
	more(w)
	b := newBuilder(w, "0.0.0.0")
	var ls []acceptedListener
	for _, n := range []string{"wp", "next"} {
		g := &gateway{}
		g.Metadata.Namespace, g.Metadata.Name = "shop", n
		g.Spec.Listeners = []gatewayListener{{Name: "mesh", Port: 15088, Protocol: proxyListener}}
		ls = append(ls, acceptedListener{gw: g, l: &model.Listener{Meta: meta(model.ListenerKind, n, "listener/"+n)}, spec: g.Spec.Listeners[0]})
	}
	results := map[string][]routeResult{}
	b.l4Routes("TLSRoute", w.tlsRoutes, ls, results)
	b.l4Routes("TCPRoute", w.tcpRoutes, ls, results)
	b.meshServices(ls)
	return b, results
}

// l4To lists the routes for 10.0.0.1:9000 on a waypoint as "name source".
func l4To(b *builder, waypoint string) []string {
	var out []string
	for key, st := range b.streams {
		for i, r := range st.st.Spec.Routes {
			if !strings.HasSuffix(key, b.listenerID(waypoint)) || !slices.Contains(r.Destinations, "10.0.0.1:9000") {
				continue
			}
			name := "*"
			if len(r.ServerNames) > 0 {
				name = r.ServerNames[0].Value
			}
			out = append(out, name+" "+st.sources[i])
		}
	}
	return out
}

func (b *builder) listenerID(name string) string {
	return meta(model.ListenerKind, name, "listener/"+name).ID
}

func l4RouteOn(t *testing.T, ns, name, parent, hosts, to string) l4Route {
	t.Helper()
	return decoded[l4Route](t, fmt.Sprintf(`{"metadata":{"namespace":%q,"name":%q},"spec":{"parentRefs":[{"group":"","kind":"Service","namespace":"shop",%s}],
		"hostnames":[%s],"rules":[{"backendRefs":[{"name":%q,"namespace":"shop","port":9000}]}]}}`, ns, name, parent, hosts, to))
}

// TestWaypointL4Routes: TLSRoutes and TCPRoutes on a Service take the
// connections to its ports without HTTP, the most specific name first.
func TestWaypointL4Routes(t *testing.T) {
	b, res := l4World(t, func(w *world) {
		w.tlsRoutes = []l4Route{
			l4RouteOn(t, "shop", "a-wild", `"name":"db"`, `"*.example.com"`, "one"),
			l4RouteOn(t, "shop", "b-exact", `"name":"db","port":9000`, `"a.example.com"`, "two"),
			l4RouteOn(t, "shop", "c-taken", `"name":"db"`, `"a.example.com"`, "one"),
		}
		w.tcpRoutes = []l4Route{
			l4RouteOn(t, "shop", "rest", `"name":"db"`, "", "one"),
			l4RouteOn(t, "shop", "http", `"name":"db","port":80`, "", "one"),
			l4RouteOn(t, "far", "far", `"name":"db"`, "", "one"),
		}
	})
	want := []string{"a.example.com TLSRoute/shop/b-exact", "*.example.com TLSRoute/shop/a-wild", "* TCPRoute/shop/rest"}
	if got := l4To(b, "wp"); !slices.Equal(got, want) {
		t.Errorf("routes %q, want %q", got, want)
	}
	for src, reason := range map[string]string{
		"TLSRoute/shop/b-exact": "", "TLSRoute/shop/c-taken": "Conflicted", "TCPRoute/shop/rest": "",
		"TCPRoute/shop/http": "NoMatchingParent", "TCPRoute/far/far": "UnsupportedValue",
	} {
		if r := res[src]; len(r) != 1 || r[0].accepted.reason+r[0].refs.reason != reason {
			t.Errorf("%s: %+v, want %q", src, r, reason)
		}
	}
}

// TestWaypointCanary: the canary waypoint of a Service serves it as its own
// waypoint does, by the labels of the Service or else of its namespace.
func TestWaypointCanary(t *testing.T) {
	for _, c := range []struct {
		name    string
		svc, ns map[string]string
		want    bool
	}{
		{"none", nil, nil, false},
		{"service", map[string]string{canaryLabel: "next"}, nil, true},
		{"namespace", nil, map[string]string{canaryLabel: "next"}, true},
		{"own waypoint", map[string]string{waypointLabel: "wp"}, map[string]string{canaryLabel: "next"}, false},
		{"without a waypoint", map[string]string{waypointLabel: "none", canaryLabel: "next"}, nil, false},
	} {
		b, _ := l4World(t, func(w *world) {
			s := w.services["shop/db"]
			s.Metadata.Labels = c.svc
			w.services["shop/db"] = s
			for k, v := range c.ns {
				w.namespaces["shop"].Metadata.Labels[k] = v
			}
		})
		if got := len(l4To(b, "next")) == 1; got != c.want {
			t.Errorf("%s: served by the canary: %v", c.name, got)
		}
	}
}

// TestWaypointWorkloads: a waypoint for workloads takes connections to the
// addresses of the pods bound to it, under the policies of the Gateway only.
func TestWaypointWorkloads(t *testing.T) {
	l := &model.Listener{Meta: meta(model.ListenerKind, "wp", "listener/wp"), Spec: model.ListenerSpec{Address: "127.0.0.1:15088", ProxyProtocol: true}}
	build := func(kind string) *builder {
		w := &world{services: map[string]service{}, namespaces: map[string]namespace{
			"shop": {Metadata: objectMeta{Name: "shop", Labels: map[string]string{waypointLabel: "wp"}}},
			"far":  {Metadata: objectMeta{Name: "far", Labels: map[string]string{waypointLabel: "wp", waypointNamespaceLabel: "shop"}}},
		}}
		for _, target := range []string{`"kind":"Service","group":"","name":"db"`, `"kind":"Gateway","group":"gateway.networking.k8s.io","name":"wp"`} {
			w.authorization = append(w.authorization, decoded[authorizationPolicy](t, fmt.Sprintf(`{"metadata":{"namespace":"shop","name":"p"},
				"spec":{"action":"DENY","targetRefs":[{%s}],"rules":[{"to":[{"operation":{"ports":["9000"]}}]}]}}`, target)))
		}
		b := newBuilder(w, "0.0.0.0")
		g := &gateway{}
		g.Metadata = objectMeta{Namespace: "shop", Name: "wp", Labels: map[string]string{waypointForLabel: kind}}
		g.Spec.Listeners = []gatewayListener{{Name: "mesh", Port: 15088, Protocol: proxyListener}}
		l.Spec.Waypoint, l.Spec.WorkloadSite, l.Spec.WorkloadStream = "", "", ""
		b.meshServices([]acceptedListener{{gw: g, l: l, spec: g.Spec.Listeners[0]}})
		return b
	}
	if build("service"); l.Spec.Waypoint != "" {
		t.Errorf("a waypoint for services takes workloads: %+v", l.Spec)
	}
	b := build("all")
	if l.Spec.Waypoint != "shop/wp" || l.Spec.WorkloadSite == "" || l.Spec.WorkloadStream == "" {
		t.Fatalf("listener %+v", l.Spec)
	}
	for _, s := range b.sites {
		if es := model.Validate(s.site); len(es) > 0 || len(s.site.Spec.Routes) != 1 {
			t.Errorf("site %+v: %v", s.site.Spec, es)
		}
	}
	for _, p := range b.policies {
		if z := p.Spec.Authorization; z != nil && len(z.Deny) != 1 {
			t.Errorf("site denies %q", z.Deny)
		}
	}
	for _, st := range b.streams {
		if es := model.Validate(st.st); len(es) > 0 {
			t.Error(es)
		}
		if r := st.st.Spec.Routes; len(r) != 1 || len(r[0].Authorizations) != 1 || len(r[0].Authorizations[0].Deny) != 1 {
			t.Errorf("stream routes %+v", r)
		}
	}
	for _, c := range []struct{ ns, labels, want string }{
		{"shop", `{}`, "shop/wp"},
		{"shop", `{"istio.io/use-waypoint":"none"}`, ""},
		{"shop", `{"istio.io/use-waypoint":"other"}`, ""},
		{"far", `{}`, ""},
		{"none", `{"istio.io/use-waypoint":"wp","istio.io/use-waypoint-namespace":"shop"}`, ""},
	} {
		p := decoded[pod](t, fmt.Sprintf(`{"metadata":{"namespace":%q,"labels":%s}}`, c.ns, c.labels))
		if got := b.pods.of(&p); got != c.want {
			t.Errorf("pod in %s with %s: %q, want %q", c.ns, c.labels, got, c.want)
		}
	}
}
