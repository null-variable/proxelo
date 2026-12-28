package kube

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

func envoyBuilder(t *testing.T, patches ...string) (*builder, *gateway, service) {
	t.Helper()
	b, _ := virtual(t)
	var f envoyFilter
	if err := json.Unmarshal([]byte(`{"metadata":{"namespace":"shop","name":"f"},"spec":{`+toAPI+`,"configPatches":[`+strings.Join(patches, ",")+`]}}`), &f); err != nil {
		t.Fatal(err)
	}
	b.w.envoyFilters = []envoyFilter{f}
	return b, b.gateway, b.w.services["shop/api"]
}

func envoyHTTPFilter(typ, conf string) string {
	return `{"applyTo":"HTTP_FILTER","match":{"context":"SIDECAR_INBOUND","listener":{"filterChain":{"filter":{"name":"envoy.filters.network.http_connection_manager","subFilter":{"name":"envoy.filters.http.router"}}}}},
		"patch":{"operation":"INSERT_BEFORE","value":{"name":"x","typed_config":{"@type":"type.googleapis.com/` + typ + `"` + conf + `}}}}`
}

const allRequests = `{"default_value":{"numerator":100,"denominator":"HUNDRED"}}`

func TestEnvoyFilterHeaders(t *testing.T) {
	b, g, svc := envoyBuilder(t,
		`{"applyTo":"VIRTUAL_HOST","match":{"context":"SIDECAR_INBOUND"},"patch":{"operation":"MERGE","value":{
			"request_headers_to_add":[{"header":{"key":"x-a","value":"1"}}],
			"responseHeadersToAdd":[{"header":{"key":"x-b","value":"2"},"appendAction":"OVERWRITE_IF_EXISTS_OR_ADD"}],
			"response_headers_to_remove":["server"]}}}`,
		`{"applyTo":"VIRTUAL_HOST","match":{"routeConfiguration":{"vhost":{"name":"inbound|http|81"}}},"patch":{"operation":"MERGE","value":{
			"request_headers_to_add":[{"header":{"key":"x-81","value":"1"}}]}}}`,
		`{"applyTo":"VIRTUAL_HOST","match":{"context":"GATEWAY"},"patch":{"operation":"MERGE","value":{"nonsense":1}}}`)
	r := b.envoyFilters(g, svc, 80)
	if len(r.policies) != 1 {
		t.Fatalf("policies = %v, problems %v", r.policies, b.efProblems)
	}
	h := b.policies[r.policies[0]].Spec.Headers
	if len(h.Request.Add) != 1 || h.Request.Add[0].Name != "x-a" || h.Response.Set["x-b"] != "2" || !h.Response.Always || len(h.Response.Remove) != 1 {
		t.Errorf("headers = %+v", h)
	}
	if r := b.envoyFilters(g, svc, 81); len(b.policies[r.policies[0]].Spec.Headers.Request.Add) != 2 {
		t.Error("the patch of port 81 is missing there")
	}
	if len(b.efProblems) != 0 {
		t.Errorf("problems = %v", b.efProblems)
	}
	checkPolicies(t, b)
}

func TestEnvoyFilterRateLimit(t *testing.T) {
	bucket := func(max, fill, every string) string {
		return `"token_bucket":{"max_tokens":` + max + `,"tokens_per_fill":` + fill + `,"fill_interval":"` + every + `"}`
	}
	on := `,"filter_enabled":` + allRequests
	for _, c := range []struct {
		name, conf, rate string
		burst            uint32
		dry              bool
		problem          string
	}{
		{"per minute", bucket("10", "10", "60s") + on + `,"filter_enforced":` + allRequests, "10r/m", 9, false, ""},
		{"per second", bucket("5", "100", "10s") + on + `,"filter_enforced":` + allRequests, "10r/s", 4, false, ""},
		{"not enforced", bucket("5", "5", "1s") + on, "5r/s", 4, true, ""},
		{"not enabled", bucket("5", "5", "1s"), "", 0, false, ""},
		{"too slow", bucket("1", "1", "3600s") + on, "", 0, false, "no whole number"},
		{"descriptors", bucket("5", "5", "1s") + on + `,"descriptors":[]`, "", 0, false, "descriptors not supported"},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(localLimitType, `,"stat_prefix":"x",`+c.conf))
		r := b.envoyFilters(g, svc, 80)
		if !strings.Contains(b.efProblems["shop/f"], c.problem) || (c.problem == "") != (len(b.efProblems) == 0) {
			t.Errorf("%s: problems = %v", c.name, b.efProblems)
		}
		if c.rate == "" {
			if len(r.policies) != 0 {
				t.Errorf("%s: policies = %v", c.name, r.policies)
			}
			continue
		}
		if len(r.policies) != 1 {
			t.Errorf("%s: policies = %v", c.name, r.policies)
			continue
		}
		if l := b.policies[r.policies[0]].Spec.RateLimit; l.Rate != c.rate || l.Burst != c.burst || l.DryRun != c.dry || l.Status != 429 || !l.NoDelay {
			t.Errorf("%s: %+v", c.name, l)
		}
		checkPolicies(t, b)
	}
}

// Settings of a route take the place of the filter's, and are nothing
// without the filter.
func TestEnvoyFilterRouteRateLimit(t *testing.T) {
	route := `{"applyTo":"HTTP_ROUTE","match":{"routeConfiguration":{"vhost":{"name":"inbound|http|80","route":{"action":"ANY"}}}},"patch":{"operation":"MERGE","value":{
		"typed_per_filter_config":{"envoy.filters.http.local_ratelimit":{"@type":"type.googleapis.com/udpa.type.v1.TypedStruct","type_url":"type.googleapis.com/` + localLimitType + `",
		"value":{"stat_prefix":"x","token_bucket":{"max_tokens":3,"tokens_per_fill":3,"fill_interval":"1s"},"filter_enabled":` + allRequests + `,"filter_enforced":` + allRequests + `}}}}}}`
	b, g, svc := envoyBuilder(t, envoyHTTPFilter(localLimitType, `,"stat_prefix":"x"`), route)
	r := b.envoyFilters(g, svc, 80)
	if len(r.policies) != 1 || b.policies[r.policies[0]].Spec.RateLimit.Rate != "3r/s" {
		t.Errorf("policies = %v, problems %v", r.policies, b.efProblems)
	}
	b, g, svc = envoyBuilder(t, route)
	if r := b.envoyFilters(g, svc, 80); len(r.policies) != 0 {
		t.Errorf("without the filter: %v", r.policies)
	}
}

func TestEnvoyFilterFault(t *testing.T) {
	b, g, svc := envoyBuilder(t, envoyHTTPFilter(faultFilterType, `,"abort":{"http_status":503,"percentage":{"numerator":5000,"denominator":"TEN_THOUSAND"}},"delay":{"fixed_delay":"2s"}`))
	f := b.envoyFilters(g, svc, 80).fault
	// Without a percentage nothing is delayed.
	if f == nil || f.Delay != nil || f.Abort == nil || *f.Abort != (model.FaultAbort{Status: 503, Percent: "50.00%"}) {
		t.Fatalf("fault = %+v, problems %v", f, b.efProblems)
	}
	// It reaches the routes of the site.
	l := &model.Listener{Meta: meta(model.ListenerKind, "mesh2", "listener/mesh2")}
	s := b.meshSite(l, meshPort{svc: svc, port: 80})
	n := len(b.routes)
	if !b.route(s, model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}}, b.unavailable(model.RouteSpec{}), 0, "k", "s") {
		t.Fatal("no route")
	}
	if got := b.routes[n].Spec.Fault; got == nil || got.Abort == nil {
		t.Errorf("route fault = %+v", got)
	}
}

func TestEnvoyFilterProblems(t *testing.T) {
	for want, patch := range map[string]string{
		"applyTo CLUSTER":      `{"applyTo":"CLUSTER","patch":{"operation":"MERGE","value":{}}}`,
		"filters.http.x.v3.X":  envoyHTTPFilter("envoy.extensions.filters.http.x.v3.X", ""),
		"% or $":               `{"applyTo":"VIRTUAL_HOST","patch":{"operation":"MERGE","value":{"request_headers_to_add":[{"header":{"key":"a","value":"%PROTOCOL%"}}]}}}`,
		"match.proxy":          `{"applyTo":"VIRTUAL_HOST","match":{"proxy":{"proxyVersion":"^1"}},"patch":{"operation":"MERGE","value":{}}}`,
		"operation REMOVE":     `{"applyTo":"HTTP_FILTER","patch":{"operation":"REMOVE"}}`,
		"retry_policy not sup": `{"applyTo":"VIRTUAL_HOST","patch":{"operation":"MERGE","value":{"retry_policy":{}}}}`,
	} {
		b, g, svc := envoyBuilder(t, patch)
		if r := b.envoyFilters(g, svc, 80); len(r.policies) != 0 || !strings.Contains(b.efProblems["shop/f"], want) {
			t.Errorf("want %q: policies %v, problems %v", want, r.policies, b.efProblems)
		}
	}
}

func TestEnvoyFilterLua(t *testing.T) {
	lua := func(code string) string {
		c, _ := json.Marshal(code)
		return envoyHTTPFilter(luaFilterType, `,"inlineCode":`+string(c))
	}
	one := "function envoy_on_request(h) h:headers():add('a', '1') end"
	two := "function envoy_on_request(h) h:logInfo(h:body():length()) end"
	first := strings.Replace(lua("-- first"), "INSERT_BEFORE", "INSERT_FIRST", 1)
	first = strings.Replace(first, `,"subFilter":{"name":"envoy.filters.http.router"}`, "", 1)
	b, g, svc := envoyBuilder(t, lua(one), lua(two), first, lua("function ("))
	b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
	r := b.envoyFilters(g, svc, 80)
	if len(r.policies) != 3 {
		t.Fatalf("policies = %v, problems %v", r.policies, b.efProblems)
	}
	for i, want := range []string{"-- first", one, two} {
		w := b.policies[r.policies[i]].Spec.Wasm
		if w.Configuration != want || w.RequestBody != (want == two) || !w.FailLate || w.FailOpen {
			t.Errorf("%d: %+v", i, w)
		}
	}
	if p := b.efProblems["shop/f"]; !strings.Contains(p, "configPatches[3]: lua: ") {
		t.Errorf("problems = %q", p)
	}
	checkPolicies(t, b)
}
