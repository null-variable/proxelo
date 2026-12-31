package kube

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

// entries builds what a waypoint makes of the ServiceEntries and whatever
// more adds to the world.
func entries(t *testing.T, more func(*world), ses ...string) *builder {
	t.Helper()
	w := &world{services: map[string]service{}, namespaces: map[string]namespace{
		"shop": {Metadata: objectMeta{Name: "shop", Labels: map[string]string{waypointLabel: "wp"}}},
	}}
	for _, s := range ses {
		w.serviceEntries = append(w.serviceEntries, decoded[serviceEntry](t, s))
	}
	if more != nil {
		more(w)
	}
	g := &gateway{}
	g.Metadata.Namespace, g.Metadata.Name = "shop", "wp"
	g.Spec.Listeners = []gatewayListener{{Name: "mesh", Port: 15088, Protocol: proxyListener}}
	b := newBuilder(w, "0.0.0.0")
	l := &model.Listener{Meta: meta(model.ListenerKind, "mesh", "listener/mesh")}
	b.meshServices([]acceptedListener{{gw: g, l: l, spec: g.Spec.Listeners[0]}})
	return b
}

func decoded[T any](t *testing.T, s string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func entry(name, spec, status string) string {
	return fmt.Sprintf(`{"metadata":{"namespace":"shop","name":%q},"spec":{%s},"status":{%s}}`, name, spec, status)
}

// served is the site for destination to, and the action of its one route.
func served(t *testing.T, b *builder, to string) (*model.Site, *model.Action) {
	t.Helper()
	for _, s := range b.sites {
		if !slices.Contains(s.site.Spec.Destinations, to) {
			continue
		}
		for _, r := range b.routes {
			if slices.Contains(s.site.Spec.Routes, r.ID) {
				return s.site, &r.Spec.Action
			}
		}
	}
	t.Fatalf("nothing serves %s", to)
	return nil, nil
}

func TestServiceEntryEndpoints(t *testing.T) {
	b := entries(t, nil,
		entry("static", `"hosts":["static.example.com"],"addresses":["10.1.0.1"],"resolution":"STATIC",
			"ports":[{"number":80,"name":"http","protocol":"HTTP","targetPort":8080},{"number":53,"name":"dns","protocol":"UDP"}],
			"endpoints":[{"address":"10.2.0.1","weight":3,"locality":"r/z1"},{"address":"10.2.0.2","ports":{"http":9090}}]`, ""),
		entry("dns", `"hosts":["one.example.com","two.example.com"],"resolution":"DNS","ports":[{"number":80,"name":"http","protocol":"HTTP"}]`,
			`"addresses":[{"value":"240.240.0.1","host":"one.example.com"},{"value":"2001:2::1","host":"one.example.com"},{"value":"240.240.0.2","host":"two.example.com"}]`))
	targets := func(to string) string {
		_, act := served(t, b, to)
		var out []string
		for _, x := range b.upstreams[act.Proxy.Upstream].Spec.Targets {
			out = append(out, fmt.Sprintf("%s*%d %t %s %s", x.Address, x.Weight, x.Resolve, x.Zone, x.Service))
		}
		return strings.Join(out, ", ")
	}
	for to, want := range map[string]string{
		"10.1.0.1:80":    "10.2.0.1:8080*3 false z1 shop/static.example.com, 10.2.0.2:9090*1 false  shop/static.example.com",
		"[2001:2::1]:80": "one.example.com:80*1 true  shop/one.example.com",
		"240.240.0.2:80": "two.example.com:80*1 true  shop/two.example.com",
	} {
		if got := targets(to); got != want {
			t.Errorf("%s: %q, want %q", to, got, want)
		}
	}
	if s, _ := served(t, b, "240.240.0.1:80"); s.Spec.IstioMetrics != nil && s.Spec.IstioMetrics.Service != "one.example.com" {
		t.Errorf("metrics of %s", s.Spec.IstioMetrics.Service)
	}
	if len(b.sites) != 3 || len(b.seProblems) != 0 {
		t.Errorf("%d sites, problems %v", len(b.sites), b.seProblems)
	}
}

func TestServiceEntryDynamic(t *testing.T) {
	b := entries(t, nil,
		entry("none", `"hosts":["none.example.com"],"resolution":"NONE","addresses":["240.99.0.0/24","fd00::/64","10.9.0.1/32"],
			"ports":[{"number":8080,"name":"http","protocol":"HTTP","targetPort":80}]`, ""),
		entry("wild", `"hosts":["*.wild.example.com"],"resolution":"DYNAMIC_DNS",
			"ports":[{"number":80,"name":"http","protocol":"HTTP"},{"number":90,"name":"grpc","protocol":"GRPC"},{"number":443,"name":"tls","protocol":"TLS"}]`,
			`"addresses":[{"value":"240.240.0.3","host":"*.wild.example.com"}]`))
	table := func(target string) *model.LookupSpec {
		for _, l := range b.lookups {
			if strings.Contains(target, "${"+l.Spec.Variable+"}") {
				return &l.Spec
			}
		}
		t.Fatalf("target %q has no lookup", target)
		return nil
	}

	s, act := served(t, b, "240.99.0.0/24:8080")
	if want := []string{"240.99.0.0/24:8080", "[fd00::]/64:8080", "10.9.0.1:8080"}; !slices.Equal(s.Spec.Destinations, want) {
		t.Errorf("destinations %q", s.Spec.Destinations)
	}
	if es := model.Validate(s); es != nil {
		t.Errorf("site: %v", es)
	}
	// ztunnel would lead its connections back to the waypoint.
	if act.Return == nil || act.Return.Status != 500 || !strings.Contains(b.seProblems["shop/none"], "resolution NONE") {
		t.Errorf("action %+v, problems %v", act, b.seProblems)
	}

	s, act = served(t, b, "240.240.0.3:80")
	u := b.upstreams[act.Proxy.Upstream].Spec
	m := table(act.Proxy.Target)
	if !u.Dynamic || !u.SystemResolver || m.Source != "$host" || m.Map.Default != "" || m.Map.Entries[0].Value != "$host:80" {
		t.Errorf("upstream %+v, lookup %+v", u, m.Map)
	}
	if rw := s.Spec.Rewrite; len(rw) != 1 || rw[0].If.Then[0].Return.Status != 404 || rw[0].If.Operand != m.Map.Entries[0].Key {
		t.Errorf("rewrite %+v", rw)
	}
	if _, act = served(t, b, "240.240.0.3:90"); act.Grpc == nil || act.Grpc.Target == "" {
		t.Errorf("grpc port: %+v", act)
	}

	if len(b.streams) != 1 {
		t.Fatalf("%d streams", len(b.streams))
	}
	for _, st := range b.streams {
		if es := model.Validate(st.st); es != nil {
			t.Errorf("stream: %v", es)
		}
		r := st.st.Spec.Routes[0]
		if len(r.ServerNames) != 1 || r.ServerNames[0].Value != "*.wild.example.com" || table(r.Target).Source != "$ssl_preread_server_name" ||
			!slices.Equal(r.Destinations, []string{"240.240.0.3:443"}) {
			t.Errorf("stream route %+v", r)
		}
	}
}

// TestServiceEntryPolicies: what applies to a Service applies to a host.
func TestServiceEntryPolicies(t *testing.T) {
	const spec = `"hosts":["api.example.com"],"addresses":["10.1.0.1"],"resolution":"STATIC","ports":[{"number":80,"name":"http","protocol":"HTTP"}],
		"endpoints":[{"address":"10.2.0.1","labels":{"version":"v1"}},{"address":"10.2.0.2","labels":{"version":"v2"}}]`
	b := entries(t, func(w *world) {
		w.virtualServices = []virtualService{decoded[virtualService](t, `{"metadata":{"namespace":"shop","name":"vs"},"spec":{"hosts":["api.example.com"],
			"http":[{"route":[{"destination":{"host":"api.example.com","subset":"v2"}}]}]}}`)}
		w.destinationRules = []destinationRule{decoded[destinationRule](t, `{"metadata":{"namespace":"shop","name":"dr"},"spec":{"host":"*.example.com",
			"trafficPolicy":{"tls":{"mode":"SIMPLE"}},"subsets":[{"name":"v2","labels":{"version":"v2"}}]}}`)}
		w.authorization = []authorizationPolicy{decoded[authorizationPolicy](t, `{"metadata":{"namespace":"shop","name":"az"},"spec":{
			"targetRefs":[{"group":"networking.istio.io","kind":"ServiceEntry","name":"api"}],"rules":[{"to":[{"operation":{"methods":["GET"]}}]}]}}`)}
	}, entry("api", spec, ""))
	s, act := served(t, b, "10.1.0.1:80")
	u := b.upstreams[act.Proxy.Upstream].Spec
	if len(u.Targets) != 1 || u.Targets[0].Address != "10.2.0.2:80" || u.TLS == nil || u.TLS.ServerName != "api.example.com" {
		t.Errorf("upstream %+v", u)
	}
	if !slices.ContainsFunc(s.Spec.Policies, func(id string) bool { return b.policies[id].Spec.Authorization != nil }) {
		t.Error("the AuthorizationPolicy does not apply")
	}
	if len(b.vsProblems)+len(b.drProblems) != 0 {
		t.Errorf("problems %v %v", b.vsProblems, b.drProblems)
	}
}

func TestServiceEntryProblems(t *testing.T) {
	b := entries(t, nil,
		entry("selector", `"hosts":["a.example.com"],"addresses":["10.1.0.1"],"resolution":"STATIC","workloadSelector":{"labels":{"app":"a"}},"ports":[{"number":80,"name":"http","protocol":"HTTP"}]`, ""),
		entry("exact", `"hosts":["b.example.com"],"addresses":["10.1.0.2"],"resolution":"DYNAMIC_DNS","ports":[{"number":80,"name":"http","protocol":"HTTP"}]`, ""))
	if !strings.Contains(b.seProblems["shop/selector"], "workloadSelector") || !strings.Contains(b.seProblems["shop/exact"], "wildcard") {
		t.Errorf("problems %v", b.seProblems)
	}
	if _, act := served(t, b, "10.1.0.1:80"); act.Return == nil || act.Return.Status != 500 {
		t.Errorf("no endpoints: %+v", act)
	}
}
