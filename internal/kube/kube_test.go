package kube

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/null-variable/proxelo/internal/deploy"
	"github.com/null-variable/proxelo/internal/distrib"
	"github.com/null-variable/proxelo/internal/model"
	"github.com/null-variable/proxelo/internal/store"
)

// fakeAPI serves collections from a map of path to JSON items and records
// status patches.
type fakeAPI struct {
	mu      sync.Mutex
	objects map[string][]any
	addr    string
	patches map[string]map[string]any
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test" {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodPatch {
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		if r.Header.Get("Content-Type") != "application/merge-patch+json" {
			http.Error(w, "bad type", http.StatusUnsupportedMediaType)
			return
		}
		f.patches[r.URL.Path] = body
		w.Write([]byte("{}"))
		return
	}
	items, ok := f.objects[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"items": items})
}

func obj(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("%v: %s", err, s)
	}
	return v
}

type nopPub struct{ n int }

func (p *nopPub) Publish([]byte) error { p.n++; return nil }
func (p *nopPub) Traffic(time.Time, time.Time, uint64) distrib.Traffic {
	return distrib.Traffic{}
}

func readFile(t *testing.T, n string) string {
	t.Helper()
	b, err := os.ReadFile("../importer/nginx/testdata/" + n)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func setup(t *testing.T) (*fakeAPI, *Controller, *store.Store, *nopPub) {
	t.Helper()
	crt, key := readFile(t, "cert.pem"), readFile(t, "key.pem")
	tlsSecret := func(ns, name string) any {
		return map[string]any{
			"metadata": map[string]any{"namespace": ns, "name": name},
			"type":     "kubernetes.io/tls",
			"data":     map[string]any{"tls.crt": []byte(crt), "tls.key": []byte(key)},
		}
	}
	ts := func(sec int) string { return time.Unix(int64(1_800_000_000+sec), 0).UTC().Format(time.RFC3339) }
	api := &fakeAPI{patches: map[string]map[string]any{}, objects: map[string][]any{
		"/apis/networking.k8s.io/v1/ingressclasses": {
			obj(t, `{"metadata":{"name":"proxelo","annotations":{"ingressclass.kubernetes.io/is-default-class":"true"}},"spec":{"controller":"proxelo.io/ingress-controller"}}`),
			obj(t, `{"metadata":{"name":"nginx"},"spec":{"controller":"k8s.io/ingress-nginx"}}`),
		},
		"/apis/networking.k8s.io/v1/ingresses": {
			obj(t, `{"metadata":{"namespace":"shop","name":"web","generation":1,"creationTimestamp":"`+ts(1)+`"},"spec":{"ingressClassName":"proxelo",
				"tls":[{"hosts":["shop.example.com"],"secretName":"shop-tls"}],
				"rules":[{"host":"shop.example.com","http":{"paths":[
					{"path":"/api","pathType":"Prefix","backend":{"service":{"name":"api","port":{"name":"http"}}}},
					{"path":"/","pathType":"Prefix","backend":{"service":{"name":"web","port":{"number":80}}}}]}}]}}`),
			// No class: the default class, Proxelo's. It repeats a path of
			// the older Ingress, which keeps it.
			obj(t, `{"metadata":{"namespace":"shop","name":"late","creationTimestamp":"`+ts(2)+`"},"spec":{
				"rules":[{"host":"shop.example.com","http":{"paths":[{"path":"/api","pathType":"Prefix","backend":{"service":{"name":"web","port":{"number":80}}}}]}}]}}`),
			obj(t, `{"metadata":{"namespace":"shop","name":"other","creationTimestamp":"`+ts(3)+`"},"spec":{"ingressClassName":"nginx",
				"rules":[{"host":"nginx.example.com","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"web","port":{"number":80}}}}]}}]}}`),
		},
		"/apis/gateway.networking.k8s.io/v1/gatewayclasses": {
			obj(t, `{"metadata":{"name":"proxelo","generation":1},"spec":{"controllerName":"proxelo.io/gateway-controller"}}`),
		},
		"/apis/gateway.networking.k8s.io/v1/gateways": {
			obj(t, `{"metadata":{"namespace":"infra","name":"gw","generation":2,"creationTimestamp":"`+ts(1)+`"},"spec":{"gatewayClassName":"proxelo","listeners":[
				{"name":"http","port":8080,"protocol":"HTTP","allowedRoutes":{"namespaces":{"from":"All"}}},
				{"name":"https","port":8443,"protocol":"HTTPS","hostname":"*.example.org","tls":{"certificateRefs":[{"name":"org-tls"}]},"allowedRoutes":{"namespaces":{"from":"Selector","selector":{"matchLabels":{"team":"a"}}}}},
				{"name":"tcp","port":9000,"protocol":"TCP"}]}}`),
		},
		"/apis/gateway.networking.k8s.io/v1/httproutes": {
			obj(t, `{"metadata":{"namespace":"shop","name":"split","generation":3,"creationTimestamp":"`+ts(1)+`"},"spec":{
				"parentRefs":[{"name":"gw","namespace":"infra"}],"hostnames":["app.example.org"],
				"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/v2"},"headers":[{"name":"x-canary","value":"1"}]}],
					"filters":[{"type":"RequestHeaderModifier","requestHeaderModifier":{"set":[{"name":"x-from","value":"gw"}]}}],
					"backendRefs":[{"name":"api","port":8080,"weight":90},{"name":"web","port":80,"weight":10}]},
					{"backendRefs":[{"name":"web","namespace":"other","port":80}]}]}}`),
			obj(t, `{"metadata":{"namespace":"shop","name":"elsewhere"},"spec":{"parentRefs":[{"name":"theirs"}],"rules":[{"backendRefs":[{"name":"web","port":80}]}]}}`),
		},
		"/apis/gateway.networking.k8s.io/v1beta1/referencegrants": {},
		"/api/v1/namespaces": {
			obj(t, `{"metadata":{"name":"shop","labels":{"team":"a"}}}`),
			obj(t, `{"metadata":{"name":"infra"}}`),
			obj(t, `{"metadata":{"name":"other"}}`),
		},
		"/api/v1/services": {
			obj(t, `{"metadata":{"namespace":"shop","name":"api"},"spec":{"clusterIP":"10.0.0.10","ports":[{"name":"http","port":8080}]}}`),
			obj(t, `{"metadata":{"namespace":"shop","name":"web"},"spec":{"clusterIP":"10.0.0.11","ports":[{"port":80}]}}`),
			obj(t, `{"metadata":{"namespace":"other","name":"web"},"spec":{"clusterIP":"10.0.0.12","ports":[{"port":80}]}}`),
			obj(t, `{"metadata":{"namespace":"proxelo","name":"proxy"},"spec":{"type":"LoadBalancer"},"status":{"loadBalancer":{"ingress":[{"ip":"203.0.113.7"}]}}}`),
		},
		"/api/v1/secrets": {tlsSecret("shop", "shop-tls"), tlsSecret("infra", "org-tls")},
	}}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	api.addr = srv.URL

	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	pub := &nopPub{}
	log := slog.New(slog.DiscardHandler)
	dep := deploy.New(st, pub, nil, deploy.DefaultGuard, log)
	k := New(NewClient(srv.URL, "test"), Config{ListenHost: "0.0.0.0", HTTPPort: 80, HTTPSPort: 443, PublishService: "proxelo/proxy", Interval: time.Hour}, st, dep, log)
	return api, k, st, pub
}

func TestSync(t *testing.T) {
	ctx := context.Background()
	api, k, st, pub := setup(t)
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, err := st.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pub.n != 1 {
		t.Fatalf("published %d revisions", pub.n)
	}
	addrs := map[string]*model.Listener{}
	for _, l := range head.Listeners {
		if !Owned(l) {
			t.Errorf("listener %s is not marked managed", l.ID)
		}
		addrs[l.Spec.Address] = l
	}
	for _, a := range []string{"0.0.0.0:80", "0.0.0.0:443", "0.0.0.0:8080", "0.0.0.0:8443"} {
		if addrs[a] == nil {
			t.Errorf("no listener on %s; have %v", a, keys(addrs))
		}
	}
	if addrs["0.0.0.0:9000"] != nil {
		t.Error("the TCP listener became a listener")
	}
	for a, l := range addrs {
		var def *model.Site
		for _, s := range head.Sites {
			if s.ID == l.Spec.DefaultSite {
				def = s
			}
		}
		if def == nil || def.Spec.Return == nil || def.Spec.Return.Status != 404 || len(def.Spec.Hostnames) != 0 {
			t.Errorf("%s: unknown hosts go to %+v", a, def)
		}
	}
	if l := addrs["0.0.0.0:443"]; l != nil && (l.Spec.TLS == nil || l.Spec.TLS.DefaultCertificate == "" || !l.Spec.HTTP2) {
		t.Errorf("443: %+v", l.Spec)
	}

	sites := map[string]*model.Site{}
	for _, s := range head.Sites {
		for _, h := range s.Spec.Hostnames {
			sites[h.Value+"@"+s.Spec.Listeners[0]] = s
		}
	}
	routes := map[string]*model.Route{}
	for _, r := range head.Routes {
		routes[r.ID] = r
	}
	ups := map[string]*model.Upstream{}
	for _, u := range head.Upstreams {
		ups[u.ID] = u
	}
	shop := sites["shop.example.com@"+addrs["0.0.0.0:443"].ID]
	if shop == nil || len(shop.Spec.Certificates) != 1 {
		t.Fatalf("shop site on 443: %+v", shop)
	}
	// /api is Exact /api and Prefix /api/ to the api Service by its named
	// port through EndpointSlices; / is the web Service.
	var paths []string
	for _, id := range shop.Spec.Routes {
		r := routes[id]
		u := ups[r.Spec.Action.Proxy.Upstream]
		d := u.Spec.Discovery
		paths = append(paths, string(r.Spec.Match.Path.Type)+" "+r.Spec.Match.Path.Value+" -> "+d.Selector[0]+":"+d.Port)
		if d.Endpoint != api.url() || d.Token != "test" {
			t.Errorf("discovery reaches %q with %q", d.Endpoint, d.Token)
		}
	}
	slices.Sort(paths)
	if want := []string{"exact /api -> shop/api:http", "prefix / -> shop/web:", "prefix /api/ -> shop/api:http"}; !slices.Equal(paths, want) {
		t.Errorf("shop routes = %q", paths)
	}
	if sites["nginx.example.com@"+addrs["0.0.0.0:80"].ID] != nil {
		t.Error("another class's Ingress was served")
	}

	// The HTTPRoute attaches to both listeners: 8080 takes every namespace,
	// 8443 takes team=a, which shop is, and *.example.org covers its host.
	for _, port := range []string{"8080", "8443"} {
		s := sites["app.example.org@"+addrs["0.0.0.0:"+port].ID]
		if s == nil {
			t.Fatalf("no app.example.org site on %s", port)
		}
		var canary *model.Route
		for _, id := range s.Spec.Routes {
			if r := routes[id]; len(r.Spec.Match.Headers) > 0 && r.Spec.Match.Path.Value == "/v2" {
				canary = r
			}
		}
		if canary == nil || len(canary.Spec.Policies) != 1 {
			t.Fatalf("%s: canary route %+v", port, canary)
		}
		u := ups[canary.Spec.Action.Proxy.Upstream]
		if len(u.Spec.Targets) != 2 || u.Spec.Targets[0].Address != "10.0.0.10:8080" || u.Spec.Targets[0].Weight != 90 || u.Spec.Targets[1].Weight != 10 {
			t.Errorf("%s: weighted targets %+v", port, u.Spec.Targets)
		}
		// The second rule names a Service in another namespace without a
		// ReferenceGrant: it answers 500.
		found := false
		for _, id := range s.Spec.Routes {
			if r := routes[id]; r.Spec.Action.Type == model.ActionReturn && r.Spec.Action.Return.Status == 500 {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no 500 route for the refused backend", port)
		}
	}

	// Status.
	ing := api.patches["/apis/networking.k8s.io/v1/namespaces/shop/ingresses/web/status"]
	if lb := mustJSON(ing["status"]); !strings.Contains(lb, "203.0.113.7") {
		t.Errorf("ingress status = %s", lb)
	}
	if api.patches["/apis/networking.k8s.io/v1/namespaces/shop/ingresses/other/status"] != nil {
		t.Error("another class's Ingress got a status")
	}
	gc := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/gatewayclasses/proxelo/status"])
	if !strings.Contains(gc, `"status":"True","type":"Accepted"`) {
		t.Errorf("gatewayclass status = %s", gc)
	}
	gw := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/gw/status"])
	for _, want := range []string{`"value":"203.0.113.7"`, `"attachedRoutes":1`, `"reason":"UnsupportedProtocol"`, `"observedGeneration":2`} {
		if !strings.Contains(gw, want) {
			t.Errorf("gateway status lacks %s: %s", want, gw)
		}
	}
	hr := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes/split/status"])
	for _, want := range []string{`"controllerName":"proxelo.io/gateway-controller"`, `"status":"True","type":"Accepted"`, `"reason":"RefNotPermitted"`} {
		if !strings.Contains(hr, want) {
			t.Errorf("route status lacks %s: %s", want, hr)
		}
	}
	if api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes/elsewhere/status"] != nil {
		t.Error("a route of another controller's Gateway got a status")
	}

	// Nothing changed: no new revision.
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if pub.n != 1 {
		t.Fatalf("an unchanged cluster made revision %d", pub.n)
	}

	// Resources made by hand stay; deleted objects take theirs along.
	cs, _ := st.CreateChangeSet(ctx, "owner", "hand")
	mine := &model.Listener{Meta: model.Meta{Name: "mine"}, Spec: model.ListenerSpec{Address: "127.0.0.1:9999"}}
	if err := st.Create(ctx, cs.ID, model.ListenerKind, mine); err != nil {
		t.Fatal(err)
	}
	if _, err := k.dep.Apply(ctx, cs.ID, "owner", 0); err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	api.objects["/apis/networking.k8s.io/v1/ingresses"] = nil
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = nil
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, _ = st.Head(ctx)
	if len(head.Listeners) != 1 || head.Listeners[0].Name != "mine" || len(head.Sites)+len(head.Routes)+len(head.Upstreams)+len(head.Certificates) != 0 {
		t.Errorf("after deleting the objects: %d listeners (%v), %d sites, %d routes, %d upstreams, %d certificates",
			len(head.Listeners), head.Listeners[0].Name, len(head.Sites), len(head.Routes), len(head.Upstreams), len(head.Certificates))
	}
}

// A resource the compiler rejects is left out, the rest applies and the
// object behind it hears why.
func TestSyncLeavesOutWhatFails(t *testing.T) {
	ctx := context.Background()
	api, k, st, _ := setup(t)
	api.mu.Lock()
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = nil
	api.objects["/apis/networking.k8s.io/v1/ingresses"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"web"},"spec":{"rules":[{"host":"a.example.com","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"web","port":{"number":80}}}}]}}]}}`),
		obj(t, `{"metadata":{"namespace":"shop","name":"bad"},"spec":{"rules":[{"host":"b.example.com","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"missing","port":{"number":80}}}}]}}]}}`),
	}
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, _ := st.Head(ctx)
	var hosts []string
	for _, s := range head.Sites {
		for _, h := range s.Spec.Hostnames {
			hosts = append(hosts, h.Value)
		}
	}
	if !slices.Equal(hosts, []string{"a.example.com"}) {
		t.Errorf("hosts = %v", hosts)
	}
}

func keys[T any](m map[string]T) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (f *fakeAPI) url() string { return f.addr }

// A managed listener the compiler rejects (its port is taken by one made by
// hand) is left out with what hangs on it; the rest applies and the
// Ingress hears why.
func TestSyncBlamesCompileErrors(t *testing.T) {
	ctx := context.Background()
	api, k, st, _ := setup(t)
	cs, _ := st.CreateChangeSet(ctx, "owner", "hand")
	mine := &model.Listener{Meta: model.Meta{Name: "mine"}, Spec: model.ListenerSpec{Address: "0.0.0.0:80"}}
	if err := st.Create(ctx, cs.ID, model.ListenerKind, mine); err != nil {
		t.Fatal(err)
	}
	if _, err := k.dep.Apply(ctx, cs.ID, "owner", 0); err != nil {
		t.Fatal(err)
	}
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, _ := st.Head(ctx)
	var addrs []string
	for _, l := range head.Listeners {
		addrs = append(addrs, l.Spec.Address)
	}
	slices.Sort(addrs)
	if want := []string{"0.0.0.0:443", "0.0.0.0:80", "0.0.0.0:8080", "0.0.0.0:8443"}; !slices.Equal(addrs, want) {
		t.Errorf("listeners = %v", addrs)
	}
	_ = api
}
