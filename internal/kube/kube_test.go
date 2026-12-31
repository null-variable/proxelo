package kube

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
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
	posts   []postRec
	puts    []postRec
	secret  map[string]any
	patches map[string]map[string]any
	// Server-side applies by path, and deletes.
	applies map[string]map[string]any
	deletes []string
	// Applies to these paths are refused as invalid (422).
	refuse map[string]bool
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test" {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodPut || r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/secrets") {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.puts = append(f.puts, postRec{r.Method + " " + r.URL.Path, body})
		f.secret = body
		w.Write([]byte("{}"))
		return
	}
	if r.Method == http.MethodGet && (strings.Contains(r.URL.Path, "/configmaps/") || strings.HasPrefix(r.URL.Path, trustBundlesPath+"/")) {
		items := f.objects[r.URL.Path]
		if len(items) == 0 {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(items[0])
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/") {
		if items := f.objects[r.URL.Path]; len(items) > 0 {
			json.NewEncoder(w).Encode(items[0])
			return
		}
		if f.secret == nil {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(f.secret)
		return
	}
	if r.Method == http.MethodPost {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.posts = append(f.posts, postRec{r.URL.Path, body})
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte("{}"))
		return
	}
	if r.Method == http.MethodPatch && r.Header.Get("Content-Type") == "application/apply-patch+yaml" {
		if r.URL.Query().Get("fieldManager") != "proxelo" {
			http.Error(w, "no field manager", http.StatusBadRequest)
			return
		}
		if f.refuse[r.URL.Path] {
			http.Error(w, `{"message":"provided IP is already allocated"}`, http.StatusUnprocessableEntity)
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if f.applies == nil {
			f.applies = map[string]map[string]any{}
		}
		f.applies[r.URL.Path] = body
		w.Write([]byte("{}"))
		return
	}
	if r.Method == http.MethodDelete {
		f.deletes = append(f.deletes, r.URL.Path)
		w.Write([]byte("{}"))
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

type postRec struct {
	path string
	body map[string]any
}

func obj(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("%v: %s", err, s)
	}
	return v
}

type nopPub struct {
	mu sync.Mutex
	n  int
}

func (p *nopPub) Publish([]byte) error { p.mu.Lock(); p.n++; p.mu.Unlock(); return nil }

func (p *nopPub) published() int { p.mu.Lock(); defer p.mu.Unlock(); return p.n }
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
				{"name":"sctp","port":9000,"protocol":"SCTP"}]}}`),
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
			obj(t, `{"metadata":{"namespace":"shop","name":"web"},"spec":{"clusterIP":"10.0.0.11","ports":[{"port":80}],"trafficDistribution":"PreferClose"}}`),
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
		t.Error("the SCTP listener became a listener")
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
		// web asks for PreferClose; api does not.
		if u.Spec.PreferZone != (d.Selector[0] == "shop/web") {
			t.Errorf("%s: preferZone %v", d.Selector[0], u.Spec.PreferZone)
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
		if a, b := u.Spec.Targets[0].Service, u.Spec.Targets[1].Service; a != "shop/api" || b != "shop/web" {
			t.Errorf("%s: target services %q %q", port, a, b)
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

// TLS, TCP and UDP listeners become streams; GRPCRoutes become
// gRPC routes on an HTTPS listener.
func TestStreamsAndGRPC(t *testing.T) {
	ctx := context.Background()
	api, k, st, _ := setup(t)
	api.mu.Lock()
	api.objects["/apis/networking.k8s.io/v1/ingresses"] = nil
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"l4","generation":1},"spec":{"gatewayClassName":"proxelo","listeners":[
			{"name":"pass","port":8443,"protocol":"TLS","tls":{"mode":"Passthrough"}},
			{"name":"db","port":5432,"protocol":"TCP"},
			{"name":"dns","port":5353,"protocol":"UDP"},
			{"name":"grpc","port":9443,"protocol":"HTTPS","tls":{"certificateRefs":[{"name":"shop-tls"}]}},
			{"name":"bad","port":8444,"protocol":"TLS"},
			{"name":"nocert","port":8446,"protocol":"TLS","tls":{"mode":"Terminate"}},
			{"name":"term","port":8443,"protocol":"TLS","hostname":"term.example.com","tls":{"mode":"Terminate","certificateRefs":[{"name":"shop-tls"}]}},
			{"name":"gone","port":8445,"protocol":"TLS","tls":{"mode":"Passthrough"}},
			{"name":"web","port":8443,"protocol":"HTTPS","tls":{"certificateRefs":[{"name":"shop-tls"}]}}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1alpha2/tlsroutes"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"a","creationTimestamp":"2027-01-01T00:00:00Z"},"spec":{"parentRefs":[{"name":"l4","sectionName":"pass"}],"hostnames":["a.example.com","*.b.example.com"],"rules":[{"backendRefs":[{"name":"api","port":8080}]}]}}`),
		obj(t, `{"metadata":{"namespace":"shop","name":"rest","creationTimestamp":"2027-01-01T00:00:01Z"},"spec":{"parentRefs":[{"name":"l4","sectionName":"pass"}],"rules":[{"backendRefs":[{"name":"web","port":80}]}]}}`),
		obj(t, `{"metadata":{"namespace":"shop","name":"term","creationTimestamp":"2027-01-01T00:00:03Z"},"spec":{"parentRefs":[{"name":"l4","sectionName":"term"}],"rules":[{"backendRefs":[{"name":"api","port":8080}]}]}}`),
		// Its only backend does not exist: the port stays bound and closes
		// sessions.
		obj(t, `{"metadata":{"namespace":"shop","name":"nobackend"},"spec":{"parentRefs":[{"name":"l4","sectionName":"gone"}],"rules":[{"backendRefs":[{"name":"nonexistent","port":443}]}]}}`),
		obj(t, `{"metadata":{"namespace":"shop","name":"dup","creationTimestamp":"2027-01-01T00:00:02Z"},"spec":{"parentRefs":[{"name":"l4","sectionName":"pass"}],"hostnames":["a.example.com"],"rules":[{"backendRefs":[{"name":"web","port":80}]}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1alpha2/tcproutes"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"db"},"spec":{"parentRefs":[{"name":"l4","sectionName":"db"}],"rules":[{"backendRefs":[{"name":"api","port":8080}]}]}}`),
		// A TCPRoute on the UDP listener is not taken.
		obj(t, `{"metadata":{"namespace":"shop","name":"wrong"},"spec":{"parentRefs":[{"name":"l4","sectionName":"dns"}],"rules":[{"backendRefs":[{"name":"api","port":8080}]}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1alpha2/udproutes"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"dns"},"spec":{"parentRefs":[{"name":"l4","sectionName":"dns"}],"rules":[{"backendRefs":[{"name":"web","port":80}]}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1/httproutes"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"site"},"spec":{"parentRefs":[{"name":"l4","sectionName":"web"}],"hostnames":["www.example.com"],"rules":[{"backendRefs":[{"name":"web","port":80}]}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1/grpcroutes"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"rpc"},"spec":{"parentRefs":[{"name":"l4","sectionName":"grpc"}],"hostnames":["rpc.example.com"],"rules":[
			{"matches":[{"method":{"service":"shop.Cart","method":"Add"}}],"backendRefs":[{"name":"api","port":8080}]},
			{"matches":[{"method":{"service":"shop.Cart"}}],"backendRefs":[{"name":"web","port":80}]}]}}`),
	}
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, _ := st.Head(ctx)
	ups := map[string]string{}
	for _, u := range head.Upstreams {
		ups[u.ID] = u.Spec.Discovery.Selector[0] + ":" + u.Spec.Discovery.Port
	}
	streams := map[string]*model.Stream{}
	for _, s := range head.Streams {
		streams[s.Spec.Address] = s
		if !Owned(s) {
			t.Errorf("stream %s not managed", s.ID)
		}
	}
	if len(streams) != 4 {
		t.Fatalf("streams = %v", keys(streams))
	}
	if s := streams["0.0.0.0:8445"]; s == nil || len(s.Spec.Routes) != 0 || s.Spec.Return == nil || *s.Spec.Return != "" {
		t.Errorf("stream without a route = %+v", s)
	}
	// The passthrough stream shares 8443 with the HTTPS listener, which
	// hands it the connections it routes by SNI.
	pass := streams[""]
	if pass == nil || !pass.Spec.SSLPreread || pass.Spec.Protocol != model.StreamTCP {
		t.Fatalf("passthrough = %+v; streams %q", pass, keys(streams))
	}
	var shared *model.Listener
	for _, l := range head.Listeners {
		if l.Spec.Address == "0.0.0.0:8443" {
			shared = l
		}
	}
	if shared == nil || shared.Spec.TLS == nil || shared.Spec.Passthrough != pass.ID {
		t.Errorf("listener on 8443 = %+v", shared)
	}
	var got []string
	for _, r := range pass.Spec.Routes {
		var names []string
		for _, n := range r.ServerNames {
			names = append(names, n.Value)
		}
		line := strings.Join(names, ",") + " -> " + ups[r.Upstream]
		if r.TLS != nil {
			i := slices.IndexFunc(head.Certificates, func(c *model.Certificate) bool { return c.ID == r.TLS.DefaultCertificate })
			if i < 0 {
				t.Errorf("no certificate %q", r.TLS.DefaultCertificate)
			}
			line += " terminated"
		}
		got = append(got, line)
	}
	// Named routes come first; the duplicate name stays with the older
	// route. Only the Terminate listener's route has a certificate.
	if want := []string{"a.example.com,*.b.example.com -> shop/api:http", "term.example.com -> shop/api:http terminated", " -> shop/web:"}; !slices.Equal(got, want) {
		t.Errorf("passthrough routes = %q", got)
	}
	if s := streams["0.0.0.0:5432"]; s == nil || s.Spec.SSLPreread || len(s.Spec.Routes) != 1 || ups[s.Spec.Routes[0].Upstream] != "shop/api:http" {
		t.Errorf("tcp = %+v", s)
	}
	if s := streams["0.0.0.0:5353"]; s == nil || s.Spec.Protocol != model.StreamUDP || len(s.Spec.Routes) != 1 {
		t.Errorf("udp = %+v", s)
	}

	var grpc []string
	for _, r := range head.Routes {
		if r.Spec.Action.Type == model.ActionGrpc {
			if !r.Spec.Action.Grpc.Web {
				t.Errorf("%s does not take gRPC-Web", r.Spec.Match.Path.Value)
			}
			grpc = append(grpc, string(r.Spec.Match.Path.Type)+" "+r.Spec.Match.Path.Value+" -> "+ups[r.Spec.Action.Grpc.Upstream])
		}
	}
	slices.Sort(grpc)
	if want := []string{"exact /shop.Cart/Add -> shop/api:http", "prefix /shop.Cart/ -> shop/web:"}; !slices.Equal(grpc, want) {
		t.Errorf("grpc routes = %q", grpc)
	}

	gw := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways/l4/status"])
	if !strings.Contains(gw, "TLS listeners need tls") {
		t.Errorf("bad TLS listener not reported: %s", gw)
	}
	if !strings.Contains(gw, "a listener that terminates TLS needs a certificateRef") {
		t.Errorf("TLS listener without a certificate not reported: %s", gw)
	}
	dup := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1alpha2/namespaces/shop/tlsroutes/dup/status"])
	if !strings.Contains(dup, `"reason":"Conflicted"`) {
		t.Errorf("dup status = %s", dup)
	}
	wrong := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1alpha2/namespaces/shop/tcproutes/wrong/status"])
	if !strings.Contains(wrong, `"reason":"NotAllowedByListeners"`) {
		t.Errorf("wrong status = %s", wrong)
	}
	if rpc := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/grpcroutes/rpc/status"]); !strings.Contains(rpc, `"reason":"Accepted","status":"True"`) {
		t.Errorf("grpc status = %s", rpc)
	}
}

// TestGatewayRejected: a Gateway with no accepted listener or with a
// parametersRef is not accepted and gets no listener of its own;
// conditions of types other controllers set stay as they are; a TLS
// listener that is not accepted takes no route kind.
func TestGatewayRejected(t *testing.T) {
	ctx := context.Background()
	api, k, st, _ := setup(t)
	api.mu.Lock()
	api.objects["/apis/networking.k8s.io/v1/ingresses"] = nil
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"bad","generation":1},"spec":{"gatewayClassName":"proxelo","listeners":[
			{"name":"invalid","port":1111,"protocol":"INVALID"},
			{"name":"term","port":8443,"protocol":"TLS"}]},
			"status":{"conditions":[{"type":"example.com/Other","status":"True","reason":"Seeded","observedGeneration":1,"lastTransitionTime":"2026-01-01T00:00:00Z"}],
			"listeners":[{"name":"term","attachedRoutes":0,"supportedKinds":[],"conditions":[{"type":"example.com/Other","status":"True","reason":"Seeded","observedGeneration":1,"lastTransitionTime":"2026-01-01T00:00:00Z"}]}]}}`),
		obj(t, `{"metadata":{"namespace":"shop","name":"params","generation":1},"spec":{"gatewayClassName":"proxelo",
			"infrastructure":{"parametersRef":{"group":"invalid.io","kind":"InvalidParameters","name":"invalid"}},
			"listeners":[{"name":"http","port":8081,"protocol":"HTTP"}]}}`),
	}
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	status := func(name string) gatewayStatus {
		var patch struct{ Status gatewayStatus }
		if err := json.Unmarshal([]byte(mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways/"+name+"/status"])), &patch); err != nil {
			t.Fatal(err)
		}
		return patch.Status
	}
	conds := func(cs []condition) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Type+"="+c.Status+"/"+c.Reason)
		}
		return strings.Join(out, " ")
	}
	bad := status("bad")
	if got := conds(bad.Conditions); got != "Accepted=False/ListenersNotValid Programmed=False/Invalid example.com/Other=True/Seeded" {
		t.Errorf("bad = %s", got)
	}
	for _, l := range bad.Listeners {
		if len(l.SupportedKinds) != 0 || l.Conditions[0].Status != "False" {
			t.Errorf("listener %s: kinds %v, %s", l.Name, l.SupportedKinds, conds(l.Conditions))
		}
		if l.Name == "term" && !strings.HasSuffix(conds(l.Conditions), "example.com/Other=True/Seeded") {
			t.Errorf("term lost the foreign condition: %s", conds(l.Conditions))
		}
	}
	if got := conds(status("params").Conditions); got != "Accepted=False/InvalidParameters Programmed=False/Invalid" {
		t.Errorf("params = %s", got)
	}
	head, err := st.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range head.Listeners {
		if strings.Contains(l.Spec.Address, ":8081") {
			t.Errorf("the rejected Gateway got listener %s", l.Spec.Address)
		}
	}
}

// TestListenerProblems: a listener with problems leaves the Gateway
// Accepted and Programmed, reports why, and still counts its routes.
func TestListenerProblems(t *testing.T) {
	ctx := context.Background()
	api, k, st, _ := setup(t)
	api.mu.Lock()
	api.objects["/apis/networking.k8s.io/v1/ingresses"] = nil
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"gw","generation":1},"spec":{"gatewayClassName":"proxelo","listeners":[
			{"name":"mixed","port":80,"protocol":"HTTP","allowedRoutes":{"kinds":[{"kind":"InvalidRoute"},{"kind":"HTTPRoute"}]}},
			{"name":"nocert","port":443,"protocol":"HTTPS","tls":{"certificateRefs":[{"name":"missing"}]}}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1/httproutes"] = []any{
		// Rules in the wrong order for the proxy's first match: the one
		// with more header matches must come first.
		obj(t, `{"metadata":{"namespace":"shop","name":"web"},"spec":{"parentRefs":[{"name":"gw","sectionName":"mixed"}],"hostnames":["web.example.com"],"rules":[
			{"backendRefs":[{"name":"web","port":80}]},
			{"matches":[{"headers":[{"name":"version","value":"two"}]}],"backendRefs":[{"name":"web","port":80}]},
			{"matches":[{"headers":[{"name":"version","value":"two"},{"name":"color","value":"orange"}]}],"backendRefs":[{"name":"web","port":80}]},
			{"matches":[{"method":"POST"}],"backendRefs":[{"name":"web","port":80}]}]}}`),
		obj(t, `{"metadata":{"namespace":"shop","name":"secure"},"spec":{"parentRefs":[{"name":"gw","sectionName":"nocert"}],"rules":[{"backendRefs":[{"name":"missing","port":80}]}]}}`),
	}
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	var patch struct{ Status gatewayStatus }
	if err := json.Unmarshal([]byte(mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways/gw/status"])), &patch); err != nil {
		t.Fatal(err)
	}
	gw := patch.Status
	conds := func(cs []condition) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Type+"="+c.Status+"/"+c.Reason)
		}
		return strings.Join(out, " ")
	}
	if got := conds(gw.Conditions); got != "Accepted=True/ListenersNotValid Programmed=True/Programmed" {
		t.Errorf("gateway = %s", got)
	}
	want := map[string]string{
		// The valid kind is still taken and its route served.
		"mixed": "Accepted=True/Accepted ResolvedRefs=False/InvalidRouteKinds Programmed=True/Programmed Conflicted=False/NoConflicts kinds=[HTTPRoute] attached=1",
		// Not served, but the route is attached.
		"nocert": "Accepted=True/Accepted ResolvedRefs=False/InvalidCertificateRef Programmed=False/Invalid Conflicted=False/NoConflicts kinds=[HTTPRoute GRPCRoute] attached=1",
	}
	for _, l := range gw.Listeners {
		var kinds []string
		for _, k := range l.SupportedKinds {
			kinds = append(kinds, k.Kind)
		}
		if got := fmt.Sprintf("%s kinds=%v attached=%d", conds(l.Conditions), kinds, l.AttachedRoutes); got != want[l.Name] {
			t.Errorf("listener %s = %s", l.Name, got)
		}
	}
	// The route on the listener that serves nothing still reports its
	// unresolved backend.
	if hr := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes/secure/status"]); !strings.Contains(hr, `"reason":"BackendNotFound","status":"False","type":"ResolvedRefs"`) {
		t.Errorf("secure status = %s", hr)
	}
	head, _ := st.Head(ctx)
	var hosts []string
	for _, s := range head.Sites {
		for _, h := range s.Spec.Hostnames {
			hosts = append(hosts, h.Value)
		}
	}
	if !slices.Equal(hosts, []string{"web.example.com"}) {
		t.Errorf("served hosts = %v", hosts)
	}
	routes := map[string]*model.Route{}
	for _, r := range head.Routes {
		routes[r.ID] = r
	}
	var order []string
	for _, s := range head.Sites {
		for _, id := range s.Spec.Routes {
			m := routes[id].Spec.Match
			order = append(order, fmt.Sprintf("m%d h%d", len(m.Methods), len(m.Headers)))
		}
	}
	if want := []string{"m1 h0", "m0 h2", "m0 h1", "m0 h0"}; !slices.Equal(order, want) {
		t.Errorf("route order = %v, want %v", order, want)
	}
	for _, p := range head.Policies {
		if h := p.Spec.Headers; h != nil && h.Request.Set["Host"] != "$http_host" {
			t.Errorf("Host forwarded as %q", h.Request.Set["Host"])
		}
	}
	for _, l := range head.Listeners {
		if strings.HasSuffix(l.Spec.Address, ":443") {
			t.Errorf("listener without a certificate serves: %+v", l.Spec)
		}
	}
}

func TestWatch(t *testing.T) {
	var gotRV []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("watch") != "1" || q.Get("allowWatchBookmarks") != "true" {
			http.Error(w, "not a watch", 400)
			return
		}
		gotRV = append(gotRV, q.Get("resourceVersion"))
		switch r.URL.Path {
		case "/missing":
			http.NotFound(w, r)
		case "/gone":
			fmt.Fprintln(w, `{"type":"ERROR","object":{"kind":"Status","code":410}}`)
		default:
			fmt.Fprintln(w, `{"type":"ADDED","object":{"metadata":{"resourceVersion":"5"}}}`)
			fmt.Fprintln(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"7"}}}`)
			fmt.Fprintln(w, `{"type":"MODIFIED","object":{"metadata":{"resourceVersion":"9"}}}`)
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "t")
	ctx := context.Background()
	n := 0
	rv, err := c.watch(ctx, "/things?fieldSelector=x", "3", func() { n++ })
	if err != nil || rv != "9" || n != 2 {
		t.Fatalf("watch = %q, %v, %d changes", rv, err, n)
	}
	if gotRV[0] != "3" {
		t.Errorf("sent resourceVersion %q", gotRV[0])
	}
	if _, err := c.watch(ctx, "/gone", "1", func() {}); !errors.Is(err, errGone) {
		t.Errorf("gone: %v", err)
	}
	if _, err := c.watch(ctx, "/missing", "", func() {}); !errors.Is(err, errNotFound) {
		t.Errorf("missing: %v", err)
	}
}

// Run syncs again soon after a watch reports a change.
func TestRunSyncsOnChange(t *testing.T) {
	api, k, _, pub := setup(t)
	changes := make(chan struct{}, 1)
	watchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "" {
			api.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/apis/networking.k8s.io/v1/ingresses" {
			<-r.Context().Done()
			return
		}
		w.(http.Flusher).Flush()
		select {
		case <-changes:
			fmt.Fprintln(w, `{"type":"MODIFIED","object":{"metadata":{"resourceVersion":"2"}}}`)
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
		}
		<-r.Context().Done()
	}))
	defer watchSrv.Close()
	api.addr = watchSrv.URL
	k.c = NewClient(watchSrv.URL, "test")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go k.Run(ctx)
	waitRev := func(n int) {
		t.Helper()
		for range 100 {
			if pub.published() >= n {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("no revision %d", n)
	}
	waitRev(1)
	api.mu.Lock()
	api.objects["/apis/networking.k8s.io/v1/ingresses"] = nil
	api.mu.Unlock()
	changes <- struct{}{}
	// The interval is an hour: only the watch can bring this sync.
	waitRev(2)
}

// An Ingress that is not converted whole gets one Warning Event per
// generation.
func TestIngressEvents(t *testing.T) {
	ctx := context.Background()
	api, k, _, _ := setup(t)
	api.mu.Lock()
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = nil
	api.objects["/apis/networking.k8s.io/v1/ingresses"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"bad","uid":"u1","generation":1},"spec":{"rules":[{"host":"b.example.com","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"missing","port":{"number":80}}}}]}}]}}`),
	}
	api.mu.Unlock()
	for range 2 {
		if err := k.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(api.posts) != 1 {
		t.Fatalf("%d events", len(api.posts))
	}
	ev := api.posts[0]
	reg, _ := ev.body["regarding"].(map[string]any)
	if md := ev.body["metadata"].(map[string]any); md["generateName"] != "bad-" {
		t.Errorf("generateName %v", md["generateName"])
	}
	if ev.path != "/apis/events.k8s.io/v1/namespaces/shop/events" || ev.body["type"] != "Warning" || !strings.Contains(ev.body["note"].(string), "Service shop/missing not found") || reg["uid"] != "u1" || reg["kind"] != "Ingress" {
		t.Errorf("event = %s %v", ev.path, ev.body)
	}
	// A new generation with the same problem reports again.
	api.mu.Lock()
	api.objects["/apis/networking.k8s.io/v1/ingresses"][0].(map[string]any)["metadata"].(map[string]any)["generation"] = 2
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(api.posts) != 2 {
		t.Errorf("%d events after a new generation", len(api.posts))
	}
}

// The node Secret is created, left alone while valid, and rewritten with a
// new token when the old one stops working or the fingerprint changes.
func TestEnsureNodeSecret(t *testing.T) {
	ctx := context.Background()
	api, k, _, _ := setup(t)
	valid := "id1.s1"
	made := 0
	ns := NodeSecret{Namespace: "proxelo", Name: "node", Fingerprint: "ab",
		Token: func(context.Context) (string, error) {
			made++
			valid = fmt.Sprintf("id%d.s", made+1)
			return valid, nil
		},
		Valid: func(_ context.Context, tok string) bool { return tok == valid },
	}
	for range 2 {
		if err := k.EnsureNodeSecret(ctx, ns); err != nil {
			t.Fatal(err)
		}
	}
	if len(api.puts) != 1 || api.puts[0].path != "POST /api/v1/namespaces/proxelo/secrets" || made != 1 {
		t.Fatalf("writes %v, %d tokens", api.puts, made)
	}
	// JSON []byte is base64; the fake keeps what was sent.
	data := api.secret["data"].(map[string]any)
	if data["token"] != base64.StdEncoding.EncodeToString([]byte("id2.s")) || data["fingerprint"] != base64.StdEncoding.EncodeToString([]byte("ab")) {
		t.Errorf("data = %v", data)
	}
	// The token was deleted in the console: a new one is made.
	valid = "other"
	if err := k.EnsureNodeSecret(ctx, ns); err != nil {
		t.Fatal(err)
	}
	if made != 2 || len(api.puts) != 2 || api.puts[1].path != "PUT /api/v1/namespaces/proxelo/secrets/node" {
		t.Fatalf("after revoke: %d tokens, writes %v", made, api.puts)
	}
	// A new fingerprint keeps the valid token.
	ns.Fingerprint = "cd"
	if err := k.EnsureNodeSecret(ctx, ns); err != nil {
		t.Fatal(err)
	}
	if made != 2 || len(api.puts) != 3 {
		t.Errorf("fingerprint change: %d tokens, %d writes", made, len(api.puts))
	}
}

// TestReplacePrefix checks ReplacePrefixMatch against the Gateway API's
// table, through the rewrite rule it becomes.
func TestReplacePrefix(t *testing.T) {
	str := func(s string) *string { return &s }
	for _, c := range []struct{ prefix, with, path, want string }{
		{"/foo", "/xyz", "/foo/bar", "/xyz/bar"},
		{"/foo", "/xyz/", "/foo/bar", "/xyz/bar"},
		{"/foo/", "/xyz", "/foo/bar", "/xyz/bar"},
		{"/foo", "/xyz", "/foo", "/xyz"},
		{"/foo", "/xyz", "/foo/", "/xyz/"},
		{"/foo", "", "/foo/bar", "/bar"},
		{"/foo", "", "/foo/", "/"},
		{"/foo", "", "/foo", "/"},
		{"/foo", "/", "/foo/", "/"},
		{"/foo", "/", "/foo", "/"},
	} {
		rule := httpRouteRule{Filters: []httpFilter{{Type: "URLRewrite"}}}
		rule.Filters[0].URLRewrite = &struct {
			Hostname *string       `json:"hostname,omitempty"`
			Path     *pathModifier `json:"path,omitempty"`
		}{Path: &pathModifier{Type: "ReplacePrefixMatch", ReplacePrefixMatch: str(c.with)}}
		m := httpRouteMatch{Path: &struct {
			Type  *string `json:"type,omitempty"`
			Value *string `json:"value,omitempty"`
		}{Type: str("PathPrefix"), Value: str(c.prefix)}}
		var spec model.RouteSpec
		if p := replacePrefix(rule, m, &spec); !p.ok() {
			t.Fatal(p)
		}
		got := c.path
		for _, rw := range spec.Rewrite {
			re := regexp.MustCompile(rw.Regex)
			if sm := re.FindStringSubmatch(got); sm != nil {
				rest := ""
				if len(sm) > 1 {
					rest = sm[1]
				}
				got = strings.ReplaceAll(rw.Replacement, "$1", rest)
				break
			}
		}
		if got != c.want {
			t.Errorf("%s with %q on %s = %s, want %s", c.prefix, c.with, c.path, got, c.want)
		}
	}
}

func TestIsolate(t *testing.T) {
	l := &model.Listener{}
	str := func(s string) *string { return &s }
	mk := func(h *string) acceptedListener { return acceptedListener{l: l, spec: gatewayListener{Hostname: h}} }
	all := []acceptedListener{mk(nil), mk(str("*.example.com")), mk(str("*.foo.example.com")), mk(str("abc.foo.example.com"))}
	hosts := []string{"bar.com", "*.example.com", "x.example.com", "x.foo.example.com", "abc.foo.example.com"}
	// Each listener keeps the names no more specific one claims.
	for i, want := range [][]string{
		{"bar.com"},
		{"*.example.com", "x.example.com"},
		// The route's *.example.com narrows to the listener's wildcard.
		{"*.foo.example.com", "x.foo.example.com"},
		{"abc.foo.example.com"},
	} {
		if got := isolate(all[i], hostnames(all[i].spec.Hostname, hosts), all); !slices.Equal(got, want) {
			t.Errorf("listener %d: %v, want %v", i, got, want)
		}
	}
}

// TestGatewayBackendFeatures covers h2c backends, backendRef filters,
// request mirrors and rule timeouts, down to the revision they make.
func TestGatewayBackendFeatures(t *testing.T) {
	ctx := context.Background()
	api, k, st, _ := setup(t)
	api.mu.Lock()
	api.objects["/apis/networking.k8s.io/v1/ingresses"] = nil
	api.objects["/api/v1/services"] = append(api.objects["/api/v1/services"],
		obj(t, `{"metadata":{"namespace":"shop","name":"h2"},"spec":{"clusterIP":"10.0.0.13","ports":[{"name":"h2c","port":8081,"appProtocol":"kubernetes.io/h2c"}]}}`))
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"gw","generation":1},"spec":{"gatewayClassName":"proxelo","listeners":[{"name":"http","port":80,"protocol":"HTTP"}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1/httproutes"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"web"},"spec":{"parentRefs":[{"name":"gw"}],"hostnames":["web.example.com"],"rules":[
			{"matches":[{"path":{"type":"PathPrefix","value":"/h2"}}],"backendRefs":[{"name":"h2","port":8081}]},
			{"matches":[{"path":{"type":"PathPrefix","value":"/split"}}],"backendRefs":[
				{"name":"web","port":80,"weight":1,"filters":[{"type":"RequestHeaderModifier","requestHeaderModifier":{"set":[{"name":"Backend","value":"web"}]}}]},
				{"name":"api","port":8080,"weight":3,"filters":[{"type":"RequestHeaderModifier","requestHeaderModifier":{"set":[{"name":"Backend","value":"api"}]}}]}]},
			{"matches":[{"path":{"type":"PathPrefix","value":"/mirror"}}],"filters":[
				{"type":"RequestMirror","requestMirror":{"backendRef":{"name":"api","port":8080}}},
				{"type":"RequestMirror","requestMirror":{"backendRef":{"name":"h2","port":8081},"fraction":{"numerator":25,"denominator":50}}}],
				"backendRefs":[{"name":"web","port":80}]},
			{"matches":[{"path":{"type":"PathPrefix","value":"/slow"}}],"timeouts":{"request":"500ms","backendRequest":"250ms"},"backendRefs":[{"name":"web","port":80}]},
			{"matches":[{"path":{"type":"PathPrefix","value":"/unlimited"}}],"timeouts":{"request":"0s"},"backendRefs":[{"name":"web","port":80}]},
			{"matches":[{"path":{"type":"PathPrefix","value":"/retry"}}],"retry":{"codes":[503,502,503],"attempts":3,"backoff":"100ms"},"backendRefs":[{"name":"web","port":80}]},
			{"matches":[{"path":{"type":"PathPrefix","value":"/once"}}],"retry":{},"backendRefs":[{"name":"web","port":80}]},
			{"matches":[{"path":{"type":"PathPrefix","value":"/never"}}],"retry":{"attempts":0},"backendRefs":[{"name":"web","port":80}]}]}}`),
	}
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if s := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes/web/status"]); !strings.Contains(s, `"reason":"ResolvedRefs"`) || strings.Contains(s, `"status":"False"`) {
		t.Fatalf("route status = %s", s)
	}
	head, _ := st.Head(ctx)
	byID := map[string]*model.Route{}
	for _, r := range head.Routes {
		byID[r.ID] = r
	}
	ups := map[string]*model.Upstream{}
	for _, u := range head.Upstreams {
		ups[u.ID] = u
	}
	pols := map[string]*model.Policy{}
	for _, p := range head.Policies {
		pols[p.ID] = p
	}
	svc := func(a model.Action) string {
		id, _ := a.Upstream()
		return ups[id].Spec.Discovery.Selector[0]
	}
	listed := map[string]*model.Route{}
	for _, s := range head.Sites {
		for _, id := range s.Spec.Routes {
			r := byID[id]
			listed[r.Spec.Match.Path.Value] = r
		}
	}
	// h2c: HTTP/2 without TLS, which the grpc action speaks.
	if r := listed["/h2"]; r.Spec.Action.Type != model.ActionGrpc || r.Spec.Action.Grpc.Web || svc(r.Spec.Action) != "shop/h2" {
		t.Errorf("/h2 = %+v", r.Spec.Action)
	}
	// Filtered weighted backends: a split by $request_id picks a branch
	// with that backend's headers.
	split := listed["/split"]
	if len(head.Lookups) != 1 || head.Lookups[0].Spec.Source != "$request_id" {
		t.Fatalf("lookups = %+v", head.Lookups)
	}
	lk := head.Lookups[0].Spec
	if b := lk.Split.Buckets; len(b) != 2 || b[0].Percent != "25.00%" || b[0].Value != "0" || b[1].Percent != "*" || b[1].Value != "1" {
		t.Errorf("buckets = %+v", lk.Split.Buckets)
	}
	var branches []string
	for _, rw := range split.Spec.Rewrite {
		if rw.If == nil || rw.If.Value != "$"+lk.Variable {
			continue
		}
		br := byID[rw.If.Route]
		if br == nil {
			t.Fatalf("branch %s missing", rw.If.Route)
		}
		h := pols[br.Spec.Policies[0]].Spec.Headers.Request.Set["Backend"]
		branches = append(branches, rw.If.Operand+"="+svc(br.Spec.Action)+"/"+h)
	}
	if want := []string{"0=shop/web/web", "1=shop/api/api"}; !slices.Equal(branches, want) {
		t.Errorf("branches = %v, want %v", branches, want)
	}
	// Mirrors: routes of their own, all of the requests or a share.
	mr := listed["/mirror"].Spec.Mirror
	if mr == nil || len(mr.Routes) != 2 {
		t.Fatalf("mirror = %+v", mr)
	}
	if to := byID[mr.Routes[0].Route]; mr.Routes[0].Percent != "" || to.Spec.Action.Type != model.ActionProxy || svc(to.Spec.Action) != "shop/api" {
		t.Errorf("mirror 0 = %+v", mr.Routes[0])
	}
	if to := byID[mr.Routes[1].Route]; mr.Routes[1].Percent != "50.00%" || to.Spec.Action.Type != model.ActionGrpc {
		t.Errorf("mirror 1 = %+v", mr.Routes[1])
	}
	if bf := listed["/slow"].Spec.Action.Proxy.Buffering; bf == nil || bf.Response == nil || *bf.Response || bf.Request != nil {
		t.Errorf("buffering = %+v", bf)
	}
	if tm := listed["/slow"].Spec.Action.Proxy.Timeouts; tm.Request != "500ms" || tm.Response != "250ms" {
		t.Errorf("timeouts = %+v", tm)
	}
	if tm := listed["/unlimited"].Spec.Action.Proxy.Timeouts; tm != (model.ProxyTimeouts{}) {
		t.Errorf("0s timeouts = %+v", tm)
	}
	// Retries: the listed codes, attempts more tries and the backoff.
	retries := map[string]string{
		"/retry": "[error timeout http_503 http_502] 4 100ms",
		"/once":  "[error timeout] 2 25ms",
		"/never": "[] 1 ",
		"/slow":  "<nil>",
	}
	for path, want := range retries {
		got := "<nil>"
		if r := listed[path].Spec.Action.Proxy.Retry; r != nil {
			got = fmt.Sprintf("%v %d %s", r.On, r.Tries, r.Backoff)
		}
		if got != want {
			t.Errorf("%s retry = %s, want %s", path, got, want)
		}
	}
}

func TestRedirectKeepsListenerPort(t *testing.T) {
	b := &builder{}
	redirect := func(f string, port int32) string {
		var rule httpRouteRule
		if err := json.Unmarshal([]byte(`{"filters":[{"type":"RequestRedirect","requestRedirect":`+f+`}]}`), &rule); err != nil {
			t.Fatal(err)
		}
		spec, p := b.ruleSpec(objectMeta{}, "HTTPRoute", rule, port, "test")
		if !p.ok() {
			t.Fatal(p)
		}
		return spec.Action.Return.Text
	}
	for _, c := range []struct {
		filter string
		port   int32
		want   string
	}{
		{`{}`, 8080, "$scheme://$host:8080$request_uri"},
		{`{}`, 0, "$scheme://$host$request_uri"},
		{`{"scheme":"https"}`, 8080, "https://$host$request_uri"},
		{`{"port":8443}`, 8080, "$scheme://$host:8443$request_uri"},
		{`{"hostname":"example.org"}`, 8080, "$scheme://example.org:8080$request_uri"},
	} {
		if got := redirect(c.filter, c.port); got != c.want {
			t.Errorf("%s on %d = %q, want %q", c.filter, c.port, got, c.want)
		}
	}
	for _, c := range []struct {
		protocol string
		port     int32
		want     int32
	}{{"HTTP", 80, 0}, {"HTTPS", 443, 0}, {"HTTP", 8080, 8080}, {"HTTP", 443, 443}, {"HTTPS", 80, 80}} {
		if got := redirectPort(gatewayListener{Protocol: c.protocol, Port: c.port}); got != c.want {
			t.Errorf("redirectPort(%s %d) = %d, want %d", c.protocol, c.port, got, c.want)
		}
	}
}

// TestGatewayProxies: with GatewayProxies each Gateway gets a Deployment,
// Service, Secret and ServiceAccount of its own, labeled for it and
// carrying spec.infrastructure; its listeners bind only on its pool while
// Ingresses keep the shared proxies; status follows the Gateway's
// Service and Deployment; a Gateway that goes away has its objects and
// pool removed.
func TestGatewayProxies(t *testing.T) {
	ctx := context.Background()
	api, k, st, _ := setup(t)
	tokens := map[string]string{}
	dropped := []string{}
	k.cfg.SharedNodes = []string{"px"}
	k.cfg.GatewayProxies = &GatewayProxies{
		Image: "proxy:test", Control: "node.svc:9444", Fingerprint: "fp", ServiceType: "LoadBalancer", Replicas: 2, Args: []string{"--drain", "20"},
		Token: func(_ context.Context, pool string) (string, error) {
			tokens[pool] = "tok-" + pool
			return tokens[pool], nil
		},
		Valid: func(_ context.Context, tok, pool string) bool { return tokens[pool] == tok },
		Pools: func(context.Context) ([]string, error) { return append(keys(tokens), "k8s-gw-stale-0123456789"), nil },
		Drop: func(_ context.Context, pool string) error {
			dropped = append(dropped, pool)
			return nil
		},
	}
	api.mu.Lock()
	gw := api.objects["/apis/gateway.networking.k8s.io/v1/gateways"][0].(map[string]any)
	gw["metadata"].(map[string]any)["uid"] = "uid-gw"
	gw["spec"].(map[string]any)["infrastructure"] = map[string]any{"labels": map[string]any{"team": "a"}, "annotations": map[string]any{"note": "x"}}
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	g := &gateway{}
	g.Metadata.Namespace, g.Metadata.Name = "infra", "gw"
	pool := gatewayPool(g)
	if !strings.HasPrefix(pool, "k8s-gw-gw-") {
		t.Fatalf("pool %q", pool)
	}

	// The objects, applied in the Gateway's namespace.
	api.mu.Lock()
	dep := api.applies["/apis/apps/v1/namespaces/infra/deployments/proxelo-gw"]
	svc := api.applies["/api/v1/namespaces/infra/services/proxelo-gw"]
	sec := api.applies["/api/v1/namespaces/infra/secrets/proxelo-gw"]
	sa := api.applies["/api/v1/namespaces/infra/serviceaccounts/proxelo-gw"]
	api.mu.Unlock()
	if dep == nil || svc == nil || sec == nil || sa == nil {
		t.Fatalf("applied %v", keys(api.applies))
	}
	meta := dep["metadata"].(map[string]any)
	labels := meta["labels"].(map[string]any)
	if labels["gateway.networking.k8s.io/gateway-name"] != "gw" || labels["team"] != "a" || meta["annotations"].(map[string]any)["note"] != "x" {
		t.Errorf("deployment metadata %v", meta)
	}
	if or := meta["ownerReferences"].([]any)[0].(map[string]any); or["uid"] != "uid-gw" || or["kind"] != "Gateway" {
		t.Errorf("owner %v", or)
	}
	spec := dep["spec"].(map[string]any)
	pod := spec["template"].(map[string]any)
	if pod["metadata"].(map[string]any)["labels"].(map[string]any)["team"] != "a" {
		t.Errorf("pod labels %v", pod["metadata"])
	}
	c := pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	args := fmt.Sprint(c["args"])
	if spec["replicas"].(float64) != 2 || c["image"] != "proxy:test" || !strings.Contains(args, "--node-id "+pool+"/$(POD_NAME)") || !strings.Contains(args, "--control node.svc:9444") || !strings.HasSuffix(args, "--drain 20]") {
		t.Errorf("deployment spec: replicas %v image %v args %s", spec["replicas"], c["image"], args)
	}
	if stop, grace := fmt.Sprint(c["lifecycle"]), pod["spec"].(map[string]any)["terminationGracePeriodSeconds"]; stop != "map[preStop:map[sleep:map[seconds:5]]]" || grace != 30.0 {
		t.Errorf("stops with %s in %v seconds", stop, grace)
	}
	if env := fmt.Sprint(c["env"]); !strings.Contains(env, "PROXELO_ZONE") || !strings.Contains(env, "topology.kubernetes.io/zone") {
		t.Errorf("proxy env %s", env)
	}
	// Listeners 8080/TCP and 8443/TCP; SCTP is not served.
	if got := fmt.Sprint(svc["spec"].(map[string]any)["ports"]); !strings.Contains(got, "port:8080") || !strings.Contains(got, "port:8443") || strings.Contains(got, "9000") {
		t.Errorf("service ports %s", got)
	}
	if d := sec["data"].(map[string]any); d["token"] != base64.StdEncoding.EncodeToString([]byte("tok-"+pool)) {
		t.Errorf("secret data %v", d)
	}

	// The Gateway's listeners bind on its pool; the Ingress ports on the
	// shared proxies.
	head, err := st.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range head.Listeners {
		want := "[px]"
		if strings.HasSuffix(l.Spec.Address, ":8080") || strings.HasSuffix(l.Spec.Address, ":8443") {
			want = "[" + pool + "]"
		}
		if fmt.Sprint(l.Spec.Nodes) != want {
			t.Errorf("listener %s nodes %v, want %s", l.Spec.Address, l.Spec.Nodes, want)
		}
	}
	if len(dropped) != 1 || dropped[0] != "k8s-gw-stale-0123456789" {
		t.Errorf("dropped pools %v", dropped)
	}

	// No Service address yet: not programmed.
	progOf := func() map[string]any {
		api.mu.Lock()
		defer api.mu.Unlock()
		p := api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/gw/status"]
		for _, c := range p["status"].(map[string]any)["conditions"].([]any) {
			if c.(map[string]any)["type"] == "Programmed" {
				return c.(map[string]any)
			}
		}
		return nil
	}
	if p := progOf(); p["status"] != "False" || p["reason"] != "AddressNotAssigned" {
		t.Errorf("programmed %v", p)
	}
	// An address and an available proxy: programmed, with the address.
	api.mu.Lock()
	api.objects["/api/v1/services"] = append(api.objects["/api/v1/services"], obj(t, `{"metadata":{"namespace":"infra","name":"proxelo-gw"},"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.50"},"status":{"loadBalancer":{"ingress":[{"ip":"198.51.100.9"}]}}}`))
	api.objects["/apis/apps/v1/deployments"] = []any{obj(t, `{"metadata":{"namespace":"infra","name":"proxelo-gw","labels":{"proxelo.io/managed-by":"kubernetes"}},"status":{"availableReplicas":1}}`)}
	api.applies = nil
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if p := progOf(); p["status"] != "True" {
		t.Errorf("programmed %v", p)
	}
	api.mu.Lock()
	st0 := api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/gw/status"]["status"].(map[string]any)
	if got := fmt.Sprint(st0["addresses"]); got != "[map[type:IPAddress value:198.51.100.9]]" {
		t.Errorf("addresses %s", got)
	}
	// Unchanged objects are not applied again.
	if len(api.applies) != 0 {
		t.Errorf("reapplied %v", keys(api.applies))
	}
	// The Gateway leaves Proxelo's class: its objects and pool go.
	gw["spec"].(map[string]any)["gatewayClassName"] = "other"
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if !slices.Contains(api.deletes, "/apis/apps/v1/namespaces/infra/deployments/proxelo-gw") || !slices.Contains(api.deletes, "/api/v1/namespaces/infra/secrets/proxelo-gw") {
		t.Errorf("deleted %v", api.deletes)
	}
	if !slices.Contains(dropped, pool) {
		t.Errorf("dropped pools %v", dropped)
	}
}

func TestGatewayStaticAddresses(t *testing.T) {
	ctx := context.Background()
	api, k, _, _ := setup(t)
	k.cfg.GatewayProxies = &GatewayProxies{
		Image: "proxy:test", Control: "node.svc:9444", Fingerprint: "fp", ServiceType: "ClusterIP", Replicas: 1,
		Token: func(_ context.Context, pool string) (string, error) { return "tok", nil },
		Valid: func(context.Context, string, string) bool { return true },
		Pools: func(context.Context) ([]string, error) { return nil, nil },
		Drop:  func(context.Context, string) error { return nil },
	}
	const statusPath = "/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/gw/status"
	const svcPath = "/api/v1/namespaces/infra/services/proxelo-gw"
	sync := func(addrs string) (acc, prog map[string]any) {
		t.Helper()
		api.mu.Lock()
		gw := api.objects["/apis/gateway.networking.k8s.io/v1/gateways"][0].(map[string]any)
		gw["spec"].(map[string]any)["addresses"] = obj(t, addrs)
		api.mu.Unlock()
		if err := k.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		api.mu.Lock()
		defer api.mu.Unlock()
		for _, c := range api.patches[statusPath]["status"].(map[string]any)["conditions"].([]any) {
			switch c := c.(map[string]any); c["type"] {
			case "Accepted":
				acc = c
			case "Programmed":
				prog = c
			}
		}
		return acc, prog
	}

	// A type other than IPAddress: not accepted, and nothing is made.
	acc, _ := sync(`[{"type":"test/fake-invalid-type","value":"x"},{"value":"10.0.0.9"}]`)
	if acc["status"] != "False" || acc["reason"] != "UnsupportedAddress" {
		t.Errorf("accepted %v", acc)
	}
	if acc, _ := sync(`[{"type":"IPAddress","value":"gw.example"}]`); acc["reason"] != "UnsupportedAddress" {
		t.Errorf("accepted %v", acc)
	}
	api.mu.Lock()
	if len(api.applies) != 0 {
		t.Errorf("applied %v", keys(api.applies))
	}
	// The API server refuses the cluster IP: accepted, not programmed.
	api.refuse = map[string]bool{svcPath: true}
	api.mu.Unlock()
	acc, prog := sync(`[{"type":"IPAddress","value":"10.0.0.9"}]`)
	if acc["status"] != "True" || prog["status"] != "False" || prog["reason"] != "AddressNotUsable" {
		t.Errorf("accepted %v, programmed %v", acc, prog)
	}

	// A usable one becomes the Service's cluster IP and the status
	// address.
	api.mu.Lock()
	api.refuse = nil
	api.mu.Unlock()
	sync(`[{"value":"10.0.0.50"}]`)
	api.mu.Lock()
	if ip := api.applies[svcPath]["spec"].(map[string]any)["clusterIP"]; ip != "10.0.0.50" {
		t.Errorf("service cluster IP %v", ip)
	}
	api.objects["/api/v1/services"] = append(api.objects["/api/v1/services"], obj(t, `{"metadata":{"namespace":"infra","name":"proxelo-gw"},"spec":{"type":"ClusterIP","clusterIP":"10.0.0.50"}}`))
	api.objects["/apis/apps/v1/deployments"] = []any{obj(t, `{"metadata":{"namespace":"infra","name":"proxelo-gw","labels":{"proxelo.io/managed-by":"kubernetes"}},"status":{"availableReplicas":1}}`)}
	api.mu.Unlock()
	if _, prog := sync(`[{"value":"10.0.0.50"}]`); prog["status"] != "True" {
		t.Errorf("programmed %v", prog)
	}
	api.mu.Lock()
	if got := fmt.Sprint(api.patches[statusPath]["status"].(map[string]any)["addresses"]); got != "[map[type:IPAddress value:10.0.0.50]]" {
		t.Errorf("addresses %s", got)
	}
	api.mu.Unlock()

	// Another address: the Service is made anew, and until it has the
	// address the Gateway is not programmed.
	if _, prog := sync(`[{"value":"10.0.0.51"}]`); prog["status"] != "False" || prog["reason"] != "AddressNotUsable" {
		t.Errorf("programmed %v", prog)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if !slices.Contains(api.deletes, svcPath) {
		t.Errorf("deleted %v", api.deletes)
	}
	// An empty value asks for an address assigned as usual.
	api.deletes = nil
	api.mu.Unlock()
	if _, prog := sync(`[{"type":"IPAddress"}]`); prog["status"] != "True" {
		t.Errorf("programmed %v", prog)
	}
	api.mu.Lock()
	if len(api.deletes) != 0 {
		t.Errorf("deleted %v", api.deletes)
	}
}

// TestGatewayRoutability: Cluster makes the Gateway's Service a cluster IP
// one, whatever the type for the others, and is refused on shared proxies.
func TestGatewayRoutability(t *testing.T) {
	ctx := context.Background()
	const statusPath = "/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/gw/status"
	const svcPath = "/api/v1/namespaces/infra/services/proxelo-gw"
	for _, own := range []bool{true, false} {
		api, k, _, _ := setup(t)
		if own {
			k.cfg.GatewayProxies = &GatewayProxies{
				Image: "proxy:test", Control: "node.svc:9444", Fingerprint: "fp", ServiceType: "LoadBalancer", Replicas: 1,
				Token: func(_ context.Context, pool string) (string, error) { return "tok", nil },
				Valid: func(context.Context, string, string) bool { return true },
				Pools: func(context.Context) ([]string, error) { return nil, nil },
				Drop:  func(context.Context, string) error { return nil },
			}
		}
		sync := func(addrs string) string {
			t.Helper()
			api.mu.Lock()
			api.objects["/apis/gateway.networking.k8s.io/v1/gateways"][0].(map[string]any)["spec"].(map[string]any)["addresses"] = obj(t, addrs)
			api.mu.Unlock()
			if err := k.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			api.mu.Lock()
			defer api.mu.Unlock()
			return mustJSON(api.patches[statusPath])
		}
		const refused = `"reason":"UnsupportedAddress","status":"False","type":"Accepted"`
		if !own {
			if st := sync(`[{"routability":"Cluster"}]`); !strings.Contains(st, refused) {
				t.Errorf("shared proxies: %s", st)
			}
			continue
		}
		for _, addrs := range []string{`[{"routability":"example.com/vpc"}]`, `[{"routability":"Cluster"},{"value":"10.0.0.9"}]`} {
			if st := sync(addrs); !strings.Contains(st, refused) {
				t.Errorf("%s: %s", addrs, st)
			}
		}
		if len(api.applies) != 0 {
			t.Errorf("applied %v", keys(api.applies))
		}
		api.objects["/api/v1/services"] = append(api.objects["/api/v1/services"], obj(t, `{"metadata":{"namespace":"infra","name":"proxelo-gw"},
			"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.50"},"status":{"loadBalancer":{"ingress":[{"ip":"198.51.100.9"}]}}}`))
		api.objects["/apis/apps/v1/deployments"] = []any{obj(t, `{"metadata":{"namespace":"infra","name":"proxelo-gw","labels":{"proxelo.io/managed-by":"kubernetes"}},"status":{"availableReplicas":1}}`)}
		st := sync(`[{"routability":"Cluster","value":"10.0.0.50"}]`)
		if !strings.Contains(st, `"addresses":[{"routability":"Cluster","type":"IPAddress","value":"10.0.0.50"}]`) {
			t.Errorf("status %s", st)
		}
		if spec := api.applies[svcPath]["spec"].(map[string]any); spec["type"] != "ClusterIP" || spec["clusterIP"] != "10.0.0.50" || spec["loadBalancerIP"] != nil {
			t.Errorf("service %v", spec)
		}
		if st := sync(`[]`); !strings.Contains(st, `"addresses":[{"type":"IPAddress","value":"198.51.100.9"}]`) {
			t.Errorf("status without addresses %s", st)
		}
		if spec := api.applies[svcPath]["spec"].(map[string]any); spec["type"] != "LoadBalancer" {
			t.Errorf("service %v", spec)
		}
	}
}

// TestListenerFilters: a listener with a filter that is not supported is
// refused, not served without it; the Gateway's others serve.
func TestListenerFilters(t *testing.T) {
	ctx := context.Background()
	api, k, st, _ := setup(t)
	api.mu.Lock()
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{obj(t, `{"metadata":{"namespace":"shop","name":"lf"},"spec":{"gatewayClassName":"proxelo","listeners":[
		{"name":"auth","port":9601,"protocol":"HTTP","filters":{"requests":[{"type":"ExtensionRef"}]}},
		{"name":"plain","port":9602,"protocol":"HTTP","filters":{}}]}}`)}
	api.mu.Unlock()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, err := st.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ports := map[string]bool{}
	for _, l := range head.Listeners {
		ports[l.Spec.Address[strings.LastIndex(l.Spec.Address, ":")+1:]] = true
	}
	if ports["9601"] || !ports["9602"] {
		t.Errorf("listeners on %v", ports)
	}
	s := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways/lf/status"])
	if !strings.Contains(s, `"message":"listener filter ExtensionRef is not supported"`) {
		t.Errorf("status %s", s)
	}
}

// TestListenerExternalAuth: a listener's ExternalAuth filters guard its sites
// in order; one that cannot be resolved leaves the listener serving nothing,
// and losing a service later closes the site.
func TestListenerExternalAuth(t *testing.T) {
	var svc service
	if err := json.Unmarshal([]byte(`{"metadata":{"namespace":"shop","name":"auth"},"spec":{"clusterIP":"10.0.0.9","ports":[{"port":9000}]}}`), &svc); err != nil {
		t.Fatal(err)
	}
	add := func(filters string) (*builder, *listenerResult, *acceptedListener) {
		b := newBuilder(&world{services: map[string]service{"shop/auth": svc}}, "0.0.0.0")
		b.gatewayPool = func(*gateway) string { return "" }
		var ls gatewayListener
		if err := json.Unmarshal([]byte(`{"name":"http","port":80,"protocol":"HTTP","filters":{"requests":[`+filters+`]}}`), &ls); err != nil {
			t.Fatal(err)
		}
		lr, a := b.addListener(&gateway{Metadata: objectMeta{Namespace: "shop", Name: "gw"}}, nil, ls, &claims{})
		return b, lr, a
	}
	auth := func(protocol, name string) string {
		return `{"type":"ExternalAuth","externalAuth":{"protocol":"` + protocol + `","backendRef":{"name":"` + name + `","port":9000}}}`
	}
	b, lr, a := add(auth("GRPC", "auth") + "," + auth("HTTP", "auth"))
	if !lr.accepted.ok() || !lr.refs.ok() || a == nil || a.inert || len(a.auth) != 2 {
		t.Fatalf("result %+v, listener %+v", lr, a)
	}
	s := b.site(a.l, "a.example.com")
	s.guard(a.auth)
	s.guard(a.auth) // another route on the site
	if !slices.Equal(s.site.Spec.PreRouting, a.auth) || !b.policies[a.auth[0]].Spec.ForwardAuth.GRPC || b.policies[a.auth[1]].Spec.ForwardAuth.GRPC {
		t.Errorf("preRouting = %v, want %v", s.site.Spec.PreRouting, a.auth)
	}
	b.route(s, model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}}, b.unavailable(model.RouteSpec{}), 0, "k", "test")
	if len(s.site.Spec.Routes) != 1 {
		t.Fatalf("routes = %v", s.site.Spec.Routes)
	}
	b.drop(map[string]bool{b.policies[a.auth[0]].Spec.ForwardAuth.Upstream: true})
	if sp := s.site.Spec; len(sp.Routes) != 0 || sp.PreRouting != nil || sp.Return == nil || sp.Return.Status != 500 || len(b.routes) != 0 {
		t.Errorf("site without its service = %+v", sp)
	}

	if _, lr, a := add(auth("GRPC", "gone")); lr.refs.reason != "BackendNotFound" || lr.programmed.ok() || a == nil || !a.inert || a.l != nil {
		t.Errorf("missing service: %+v, %+v", lr, a)
	}
	if _, lr, a := add(auth("OTHER", "auth")); lr.accepted.reason != "UnsupportedValue" || a != nil {
		t.Errorf("unknown protocol: %+v, %+v", lr, a)
	}
}

func TestServiceUpstream(t *testing.T) {
	w := &world{
		services: map[string]service{},
		namespaces: map[string]namespace{
			"mesh":  {Metadata: objectMeta{Name: "mesh", Labels: map[string]string{"istio.io/use-waypoint": "waypoint"}}},
			"plain": {Metadata: objectMeta{Name: "plain"}},
		},
	}
	add := func(ns, name, clusterIP string, labels, annotations map[string]string) {
		s := service{Metadata: objectMeta{Namespace: ns, Name: name, Labels: labels, Annotations: annotations}}
		s.Spec.ClusterIP = clusterIP
		s.Spec.Ports = append(s.Spec.Ports, servicePort{Name: "http", Port: 80})
		w.services[ns+"/"+name] = s
	}
	add("plain", "eps", "10.0.0.1", nil, nil)
	add("plain", "annotated", "10.0.0.2", nil, map[string]string{"proxelo.io/service-upstream": "true"})
	add("plain", "waypoint", "10.0.0.3", map[string]string{"istio.io/use-waypoint": "wp"}, nil)
	add("mesh", "inherits", "10.0.0.4", nil, nil)
	add("mesh", "opted-out", "10.0.0.5", map[string]string{"istio.io/use-waypoint": "none"}, nil)
	add("mesh", "forced-off", "10.0.0.6", nil, map[string]string{"proxelo.io/service-upstream": "false"})
	add("mesh", "headless", "None", nil, nil)
	b := newBuilder(w, "0.0.0.0")
	for name, want := range map[string]string{
		"plain/eps": "", "plain/annotated": "10.0.0.2:80", "plain/waypoint": "10.0.0.3:80",
		"mesh/inherits": "10.0.0.4:80", "mesh/opted-out": "", "mesh/forced-off": "", "mesh/headless": "",
	} {
		ns, n, _ := strings.Cut(name, "/")
		id, err := b.upstream([]backend{{ns: ns, name: n, port: 80, weight: 1}}, "test")
		if err != "" {
			t.Fatalf("%s: %s", name, err)
		}
		u := b.upstreams[id]
		got := ""
		if len(u.Spec.Targets) > 0 {
			got = u.Spec.Targets[0].Address
		}
		if got != want || (want == "") != (u.Spec.Discovery != nil) {
			t.Errorf("%s: targets %v discovery %v, want %q", name, u.Spec.Targets, u.Spec.Discovery, want)
		}
	}
}

// TestSeparateNames: an HTTPS port tells its listeners' names apart; one
// without any, plain HTTP and listeners that serve nothing do not count.
func TestSeparateNames(t *testing.T) {
	https := func() *model.Listener { return &model.Listener{Spec: model.ListenerSpec{TLS: &model.ListenerTLS{}}} }
	on := func(l *model.Listener, name string, inert bool) acceptedListener {
		return acceptedListener{l: l, inert: inert, spec: gatewayListener{Hostname: &name}}
	}
	many, lone, plain := https(), https(), &model.Listener{}
	separateNames([]acceptedListener{
		{l: many}, on(many, "a.example.com", false), on(many, "*.example.com", false), on(many, "a.example.com", false),
		on(many, "inert.example.com", true), {l: lone}, on(plain, "a.example.com", false), {},
	})
	if got, want := many.Spec.TLS.SeparateNames, []string{"", "a.example.com", "*.example.com"}; !slices.Equal(got, want) {
		t.Errorf("names = %q, want %q", got, want)
	}
	if got := lone.Spec.TLS.SeparateNames; got != nil {
		t.Errorf("a lone catch-all has names %q", got)
	}
}

// TestOriginRank: a name a listener narrowed ranks by the hostname the route
// itself has.
func TestOriginRank(t *testing.T) {
	const h = "abc.example.com"
	order := [][]string{nil, {"*.com"}, {"*.example.com", "*.com"}, {h, "*.com"}}
	for i := 1; i < len(order); i++ {
		if lo, hi := originRank(order[i-1], h), originRank(order[i], h); lo >= hi {
			t.Errorf("%v ranks %d, %v ranks %d", order[i-1], lo, order[i], hi)
		}
	}
	if got := originRank([]string{"other.example.com"}, h); got != 0 {
		t.Errorf("a name that does not cover the host ranks %d", got)
	}
}

// TestStreamRouteRank: of two TLSRoutes for a name the more specific hostname
// gets it, whichever came first; the older one keeps it on a tie.
func TestStreamRouteRank(t *testing.T) {
	const h = "abc.example.com"
	type add struct {
		hosts, route []string
		up           string
		ok           bool
	}
	for name, c := range map[string]struct {
		adds []add
		want map[string]string
	}{
		"exact over an older wildcard": {
			[]add{{[]string{h}, []string{"*.example.com"}, "old", true}, {[]string{h}, []string{h}, "new", true}},
			map[string]string{h: "new"},
		},
		"wildcard after an exact name": {
			[]add{{[]string{h}, []string{h}, "old", true}, {[]string{h}, []string{"*.example.com"}, "new", true}},
			map[string]string{h: "old"},
		},
		"tie": {
			[]add{{[]string{h}, []string{h}, "old", true}, {[]string{h}, []string{h}, "new", false}},
			map[string]string{h: "old"},
		},
		"the other names stay": {
			[]add{{[]string{h, "x.org"}, []string{"*.example.com", "x.org"}, "old", true}, {[]string{h}, []string{h}, "new", true}},
			map[string]string{h: "new", "x.org": "old"},
		},
	} {
		b := newBuilder(&world{}, "0.0.0.0")
		st, ok := b.stream("", 443, "tls")
		if !ok {
			t.Fatal("no stream")
		}
		for _, a := range c.adds {
			if got := b.streamRoute(st, a.hosts, a.route, a.up, nil, a.up); got != a.ok {
				t.Errorf("%s: %s = %v, want %v", name, a.up, got, a.ok)
			}
		}
		got := map[string]string{}
		for i, r := range st.st.Spec.Routes {
			if len(r.ServerNames) == 0 {
				t.Errorf("%s: %s takes every name", name, r.Upstream)
			}
			if st.sources[i] != r.Upstream {
				t.Errorf("%s: source of %s = %s", name, r.Upstream, st.sources[i])
			}
			for _, n := range r.ServerNames {
				got[n.Value] = r.Upstream
			}
		}
		if !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// TestBackendURLRewrite: a URLRewrite on a backendRef rewrites the route of
// a single backend, and only its own branch among several.
func TestBackendURLRewrite(t *testing.T) {
	var svc service
	if err := json.Unmarshal([]byte(`{"metadata":{"namespace":"shop","name":"web"},"spec":{"clusterIP":"10.0.0.9","ports":[{"port":80}]}}`), &svc); err != nil {
		t.Fatal(err)
	}
	build := func(rule string) (*builder, []*model.Route, problem) {
		t.Helper()
		b := newBuilder(&world{services: map[string]service{"shop/web": svc}}, "0.0.0.0")
		hr := httpRoute{Metadata: objectMeta{Namespace: "shop", Name: "r"}}
		var r httpRouteRule
		if err := json.Unmarshal([]byte(rule), &r); err != nil {
			t.Fatal(err)
		}
		hr.Spec.Rules = []httpRouteRule{r}
		s := &siteBuild{site: &model.Site{Meta: meta(model.SiteKind, "s", "s")}, routes: map[string]bool{}}
		p := b.rules(s, &hr, objectMeta{}, 0, 0, "test")
		var out []*model.Route
		for _, r := range b.routes {
			if slices.Contains(s.site.Spec.Routes, r.ID) {
				out = append(out, r)
			}
		}
		return b, out, p
	}
	ref := func(rewrite string) string {
		return `{"name":"web","port":80,"filters":[{"type":"URLRewrite","urlRewrite":` + rewrite + `}]}`
	}
	matches := `{"matches":[{"path":{"type":"PathPrefix","value":"/a"}},{"path":{"type":"PathPrefix","value":"/b"}}],`

	b, routes, p := build(matches + `"filters":[{"type":"URLRewrite","urlRewrite":{"path":{"type":"ReplaceFullPath","replaceFullPath":"/rule"}}}],
		"backendRefs":[` + ref(`{"hostname":"in.example","path":{"type":"ReplacePrefixMatch","replacePrefixMatch":"/x"}}`) + `]}`)
	if !p.ok() || len(routes) != 4 {
		t.Fatalf("single: %d routes, %v", len(routes), p)
	}
	for _, r := range routes {
		prefix := r.Spec.Match.Path.Value[:2]
		// The backend's comes before the rule's and ends the rewrites.
		if rw := r.Spec.Rewrite; len(rw) != 2 || rw[0].Regex != "^"+prefix+"(/.*)?$" || rw[0].Replacement != "/x$1" || rw[0].Flag != model.RewriteBreak || rw[1].Replacement != "/rule" {
			t.Errorf("%s: rewrite = %+v", r.Spec.Match.Path.Value, rw)
		}
		if h := b.policies[r.Spec.Policies[0]].Spec.Headers.Request.Set["Host"]; h != "in.example" {
			t.Errorf("host = %q", h)
		}
	}

	_, routes, p = build(matches + `"backendRefs":[` + ref(`{"path":{"type":"ReplaceFullPath","replaceFullPath":"/full"}}`) + `,` +
		ref(`{"path":{"type":"ReplacePrefixMatch","replacePrefixMatch":"/"}}`) + `,{"name":"web","port":80}]}`)
	if !p.ok() || len(routes) != 4 {
		t.Fatalf("weighted: %d routes, %v", len(routes), p)
	}
	for _, r := range routes {
		prefix, rw := r.Spec.Match.Path.Value[:2], r.Spec.Rewrite
		if len(rw) != 3 {
			t.Fatalf("rewrite = %+v", rw)
		}
		if then := rw[0].If.Then; len(then) != 1 || then[0].Replacement != "/full" {
			t.Errorf("branch 0 = %+v", then)
		}
		if then := rw[1].If.Then; len(then) != 2 || then[0].Regex != "^"+prefix+"/?$" || then[0].Replacement != "/" || then[1].Regex != "^"+prefix+"(/.*)?$" || then[1].Replacement != "$1" {
			t.Errorf("branch 1 = %+v", then)
		}
		if then := rw[2].If.Then; len(then) != 0 {
			t.Errorf("branch 2 = %+v", then)
		}
	}

	// A prefix to replace needs a prefix match; the rule answers 500.
	_, routes, p = build(`{"matches":[{"path":{"type":"Exact","value":"/a"}}],"backendRefs":[` + ref(`{"path":{"type":"ReplacePrefixMatch","replacePrefixMatch":"/x"}}`) + `]}`)
	if p.ok() || len(routes) != 1 || routes[0].Spec.Action.Return == nil || routes[0].Spec.Action.Return.Status != 500 {
		t.Errorf("exact: %+v, %v", routes, p)
	}
}

// TestCORSFilter: a rule's CORS filter becomes a cors policy of its route,
// next to its headers policy.
func TestCORSFilter(t *testing.T) {
	b := &builder{policies: map[string]*model.Policy{}, sources: map[string][]string{}}
	var rule httpRouteRule
	if err := json.Unmarshal([]byte(`{"filters":[
		{"type":"CORS","cors":{"allowOrigins":["https://*.bar.com"],"allowMethods":["GET"],"allowCredentials":true}},
		{"type":"ResponseHeaderModifier","responseHeaderModifier":{"set":[{"name":"x-a","value":"b"}]}},
		{"type":"RequestRedirect","requestRedirect":{}}]}`), &rule); err != nil {
		t.Fatal(err)
	}
	spec, p := b.ruleSpec(objectMeta{Name: "web"}, "HTTPRoute", rule, 0, "test")
	if !p.ok() || len(spec.Policies) != 2 {
		t.Fatalf("spec = %+v, %v", spec, p)
	}
	c := b.policies[spec.Policies[1]].Spec.CORS
	if c == nil || c.AllowOrigins[0] != "https://*.bar.com" || !c.AllowCredentials || c.MaxAge != "5s" {
		t.Errorf("cors = %+v", c)
	}
}

// TestExternalAuthFilter: a rule's ExternalAuth filter becomes a forwardAuth
// policy of its route, and the rule answers 500 when it cannot.
func TestExternalAuthFilter(t *testing.T) {
	var svc service
	if err := json.Unmarshal([]byte(`{"metadata":{"namespace":"shop","name":"auth"},"spec":{"clusterIP":"10.0.0.9","ports":[{"port":9000}]}}`), &svc); err != nil {
		t.Fatal(err)
	}
	build := func(filter string) (*builder, model.RouteSpec, problem) {
		b := &builder{
			w: &world{services: map[string]service{"shop/auth": svc}}, policies: map[string]*model.Policy{},
			upstreams: map[string]*model.Upstream{}, sources: map[string][]string{},
		}
		var rule httpRouteRule
		if err := json.Unmarshal([]byte(`{"backendRefs":[{"name":"auth","port":9000}],"filters":[{"type":"ExternalAuth","externalAuth":`+filter+`}]}`), &rule); err != nil {
			t.Fatal(err)
		}
		spec, p := b.ruleSpec(objectMeta{Namespace: "shop", Name: "web"}, "HTTPRoute", rule, 0, "test")
		return b, spec, p
	}
	policy := func(filter string) *model.ForwardAuthPolicy {
		t.Helper()
		b, spec, p := build(filter)
		if !p.ok() || len(spec.Policies) != 1 {
			t.Fatalf("%s: spec = %+v, %v", filter, spec, p)
		}
		return b.policies[spec.Policies[0]].Spec.ForwardAuth
	}
	f := policy(`{"protocol":"HTTP","backendRef":{"name":"auth","port":9000},"http":{"path":"/a$b/","allowedHeaders":["x-t"],"allowedResponseHeaders":["x-user"]},"forwardBody":{"maxSize":1024}}`)
	if f.GRPC || !f.Original || !f.PassDenial || !f.LimitHeaders || f.URI != "/a%24b$request_uri" || f.MaxBody != "1024" ||
		!slices.Equal(f.RequestHeaders, []string{"x-t"}) || !slices.Equal(f.CopyHeaders, []string{"x-user"}) {
		t.Errorf("http = %+v", f)
	}
	if f := policy(`{"protocol":"HTTP","backendRef":{"name":"auth","port":9000},"http":{}}`); f.URI != "$request_uri" || !f.LimitHeaders {
		t.Errorf("http defaults = %+v", f)
	}
	// Without a list a gRPC service gets every header.
	if f := policy(`{"protocol":"GRPC","backendRef":{"name":"auth","port":9000},"grpc":{}}`); !f.GRPC || f.LimitHeaders || f.URI != "" {
		t.Errorf("grpc = %+v", f)
	}
	for _, bad := range []string{
		`{"protocol":"HTTP","backendRef":{"name":"gone","port":9000},"http":{}}`,
		`{"protocol":"HTTP","backendRef":{"name":"auth","port":9000},"http":{"allowedResponseHeaders":["Host"]}}`,
		`{"protocol":"HTTP","backendRef":{"name":"auth","port":9000},"http":{"allowedResponseHeaders":["Transfer-Encoding"]}}`,
	} {
		if _, spec, p := build(bad); p.ok() || spec.Action.Return == nil || spec.Action.Return.Status != 500 {
			t.Errorf("%s: spec = %+v, %v", bad, spec, p)
		}
	}
}

// TestLabelSelector: matchLabels and matchExpressions must all hold.
func TestLabelSelector(t *testing.T) {
	labels := map[string]string{"team": "a", "env": "prod"}
	for sel, want := range map[string]bool{
		`null`:                         false,
		`{}`:                           true,
		`{"matchLabels":{"team":"a"}}`: true,
		`{"matchLabels":{"team":"b"}}`: false,
		`{"matchLabels":{"none":""}}`:  false,
		`{"matchExpressions":[{"key":"team","operator":"In","values":["a","b"]}]}`:                           true,
		`{"matchExpressions":[{"key":"team","operator":"In","values":["b"]}]}`:                               false,
		`{"matchExpressions":[{"key":"team","operator":"NotIn","values":["a"]}]}`:                            false,
		`{"matchExpressions":[{"key":"none","operator":"NotIn","values":["a"]}]}`:                            true,
		`{"matchExpressions":[{"key":"none","operator":"Exists"}]}`:                                          false,
		`{"matchExpressions":[{"key":"team","operator":"Exists"},{"key":"none","operator":"DoesNotExist"}]}`: true,
		`{"matchExpressions":[{"key":"team","operator":"Other"}]}`:                                           false,
		`{"matchLabels":{"team":"a"},"matchExpressions":[{"key":"env","operator":"DoesNotExist"}]}`:          false,
	} {
		var s *labelSelector
		if err := json.Unmarshal([]byte(sel), &s); err != nil {
			t.Fatal(err)
		}
		if got := s.matches(labels); got != want {
			t.Errorf("%s: %v", sel, got)
		}
	}
}

// TestInvalidBackendShare: a backendRef that does not resolve takes its own
// share of the requests to a 500, none with weight 0, and is reported.
func TestInvalidBackendShare(t *testing.T) {
	w := &world{services: map[string]service{}, namespaces: map[string]namespace{}}
	for _, name := range []string{"a", "b"} {
		s := service{Metadata: objectMeta{Namespace: "shop", Name: name}}
		s.Spec.ClusterIP = "10.0.0.1"
		s.Spec.Ports = []servicePort{{Port: 80}}
		w.services["shop/"+name] = s
	}
	for _, c := range []struct{ refs, want string }{
		{`{"name":"a","port":80,"weight":70},{"name":"b","port":80,"weight":30},{"name":"gone","port":80,"weight":0}`, "70.00%=proxy *=proxy"},
		{`{"name":"a","port":80,"weight":3},{"name":"gone","port":80,"weight":1}`, "75.00%=proxy *=return"},
		{`{"name":"gone","port":80,"weight":1},{"name":"a","port":80,"weight":0}`, "return"},
		{`{"name":"gone","port":80}`, "return"},
	} {
		var rule httpRouteRule
		if err := json.Unmarshal([]byte(`{"backendRefs":[`+c.refs+`]}`), &rule); err != nil {
			t.Fatal(err)
		}
		b := newBuilder(w, "0.0.0.0")
		spec, p := b.ruleSpec(objectMeta{Namespace: "shop", Name: "r"}, "HTTPRoute", rule, 80, "test")
		if p.reason != "BackendNotFound" {
			t.Errorf("%s: problem %+v", c.refs, p)
		}
		got := []string{}
		for _, lk := range b.lookups {
			for i, bk := range lk.Spec.Split.Buckets {
				got = append(got, bk.Percent+"="+string(b.pending[spec.Rewrite[i].If.Route].Action.Type))
			}
		}
		if len(b.lookups) == 0 {
			got = append(got, string(spec.Action.Type))
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: %s, want %s", c.refs, s, c.want)
		}
	}
}

func TestLimitBody(t *testing.T) {
	with := func(name, size string) objectMeta {
		m := objectMeta{Namespace: "shop", Name: name}
		if size != "" {
			m.Annotations = map[string]string{"proxelo.io/max-body-size": size}
		}
		return m
	}
	for _, c := range []struct{ route, gw, want, problem string }{
		{"", "", "", ""},
		{"", "50m", "50m", ""},
		{"0", "50m", "0", ""},
		{"big", "50m", "", "shop/r"},
		{"", "big", "", "shop/g"},
	} {
		shared := &model.HTTPSettings{SendTimeout: "5s"}
		spec := model.RouteSpec{HTTP: shared}
		p := limitBody(&spec, with("r", c.route), with("g", c.gw))
		if spec.HTTP.MaxBodySize != c.want || spec.HTTP.SendTimeout != "5s" || shared.MaxBodySize != "" {
			t.Errorf("%+v: HTTP %+v, shared %+v", c, spec.HTTP, shared)
		}
		if p.ok() != (c.problem == "") || !strings.Contains(p.message, c.problem) {
			t.Errorf("%+v: problem %+v", c, p)
		}
	}
}
