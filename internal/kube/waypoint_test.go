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
