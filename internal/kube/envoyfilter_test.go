package kube

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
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

func TestEnvoyFilterHeaderVariables(t *testing.T) {
	b, g, svc := envoyBuilder(t, `{"applyTo":"VIRTUAL_HOST","patch":{"operation":"MERGE","value":{"request_headers_to_add":[
		{"header":{"key":"x-a","value":"100%% %REQ(X-User-Id)% %PROTOCOL% %DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"}}]}}}`)
	r := b.envoyFilters(g, svc, 80)
	if len(r.policies) != 1 || len(b.efProblems) != 0 {
		t.Fatalf("policies = %v, problems %v", r.policies, b.efProblems)
	}
	want := "100% ${http_x_user_id} ${server_protocol} ${remote_addr}"
	if got := b.policies[r.policies[0]].Spec.Headers.Request.Add[0].Value; got != want {
		t.Errorf("value = %q, want %q", got, want)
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
		{"no entries", bucket("5", "5", "1s") + on + `,"descriptors":[{}]`, "", 0, false, "needs entries"},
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
		"does nothing on a waypoint": `{"applyTo":"CLUSTER","patch":{"operation":"MERGE","value":{}}}`,
		"filters.http.x.v3.X":        envoyHTTPFilter("envoy.extensions.filters.http.x.v3.X", ""),
		"%NOPE% is not":              `{"applyTo":"VIRTUAL_HOST","patch":{"operation":"MERGE","value":{"request_headers_to_add":[{"header":{"key":"a","value":"%NOPE%"}}]}}}`,
		"%REQ(a):3% is not":          `{"applyTo":"VIRTUAL_HOST","patch":{"operation":"MERGE","value":{"request_headers_to_add":[{"header":{"key":"a","value":"%REQ(a):3%"}}]}}}`,
		"match.proxy":                `{"applyTo":"VIRTUAL_HOST","match":{"proxy":{"proxyVersion":"^1"}},"patch":{"operation":"MERGE","value":{}}}`,
		"REMOVE needs":               `{"applyTo":"HTTP_FILTER","patch":{"operation":"REMOVE"}}`,
		"no HTTP filter a.b":         `{"applyTo":"HTTP_FILTER","match":{"listener":{"filterChain":{"filter":{"subFilter":{"name":"a.b"}}}}},"patch":{"operation":"REMOVE"}}`,
		"retry_policy not sup":       `{"applyTo":"VIRTUAL_HOST","patch":{"operation":"MERGE","value":{"retry_policy":{}}}}`,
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

func TestEnvoyFilterLuaMetadata(t *testing.T) {
	route := func(applyTo, metadata string) string {
		return `{"applyTo":"` + applyTo + `","patch":{"operation":"MERGE","value":{"metadata":` + metadata + `}}}`
	}
	filter := func(name string) string {
		return `{"applyTo":"HTTP_FILTER","patch":{"operation":"ADD","value":{"name":"` + name + `","typed_config":{"@type":"type.googleapis.com/` + luaFilterType + `","inline_code":"-- ` + name + `"}}}}`
	}
	b, g, svc := envoyBuilder(t, filter("mine"), filter("other"),
		route("HTTP_ROUTE", `{"filterMetadata":{"mine":{"old":1},"envoy.filters.http.lua":{"any":true}}}`),
		route("HTTP_ROUTE", `{"filter_metadata":{"mine":{"fooBar":{"aB":[1,"x"]}}}}`),
		route("VIRTUAL_HOST", `{"filter_metadata":{"mine":{"no":1}}}`),
		route("HTTP_ROUTE", `{"typed_filter_metadata":{}}`))
	b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
	r := b.envoyFilters(g, svc, 80)
	got := map[string]string{}
	for _, id := range r.policies {
		w := b.policies[id].Spec.Wasm
		got[w.Configuration] = w.VMConfiguration
	}
	if len(got) != 2 || got["-- mine"] != `{"fooBar":{"aB":[1,"x"]}}` || got["-- other"] != `{"any":true}` {
		t.Errorf("metadata = %v", got)
	}
	for _, want := range []string{"configPatches[4]: metadata not supported", "configPatches[5]: metadata: typed_filter_metadata not supported"} {
		if p := b.efProblems["shop/f"]; !strings.Contains(p, want) {
			t.Errorf("problems lack %q: %s", want, p)
		}
	}
	checkPolicies(t, b)
}

func TestEnvoyFilterOperations(t *testing.T) {
	op := func(op, sub, name, code string) string {
		value := ""
		if name != "" {
			c, _ := json.Marshal(code)
			value = `,"value":{"name":"` + name + `","typed_config":{"@type":"type.googleapis.com/` + luaFilterType + `","inline_code":` + string(c) + `}}`
		}
		return `{"applyTo":"HTTP_FILTER","match":{"listener":{"name":"main_internal","filterChain":{"filter":{"subFilter":{"name":"` + sub + `"}}}}},"patch":{"operation":"` + op + `"` + value + `}}`
	}
	b, g, svc := envoyBuilder(t,
		op("MERGE", "c", "c", "-- merged"),
		op("INSERT_BEFORE", routerFilter, "a", "-- a"),
		op("INSERT_BEFORE", routerFilter, "b", "-- b"),
		op("INSERT_AFTER", "a", "c", "-- c"),
		op("INSERT_BEFORE", "a", "d", "-- d"),
		op("REPLACE", "b", "e", "-- e"),
		op("REMOVE", "d", "", ""))
	b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
	r := b.envoyFilters(g, svc, 80)
	var got []string
	for _, id := range r.policies {
		got = append(got, b.policies[id].Spec.Wasm.Configuration)
	}
	if s := strings.Join(got, ","); s != "-- a,-- merged,-- e" || len(b.efProblems) != 0 {
		t.Errorf("scripts = %q, problems %v", s, b.efProblems)
	}

	other := strings.Replace(op("ADD", "", "a", "-- a"), "main_internal", "virtualInbound", 1)
	b, g, svc = envoyBuilder(t, other)
	if r := b.envoyFilters(g, svc, 80); len(r.policies) != 0 || len(b.efProblems) != 0 {
		t.Errorf("another listener: %v, problems %v", r.policies, b.efProblems)
	}
}

const testRates = `{"applyTo":"VIRTUAL_HOST","patch":{"operation":"MERGE","value":{"rate_limits":[{"actions":[
	{"request_headers":{"header_name":":path","descriptor_key":"PATH"}},{"remote_address":{}}]}]}}}`

func TestEnvoyFilterDescriptors(t *testing.T) {
	bucket := `"token_bucket":{"max_tokens":3,"tokens_per_fill":3,"fill_interval":"1s"}`
	b, g, svc := envoyBuilder(t, testRates, envoyHTTPFilter(localLimitType, `,`+bucket+`,"filter_enabled":`+allRequests+`,"filter_enforced":`+allRequests+`,
		"descriptors":[{"entries":[{"key":"PATH","value":"/a.b"},{"key":"remote_address"}],`+bucket+`},{"entries":[{"key":"other","value":"x"}],`+bucket+`}]`))
	r := b.envoyFilters(g, svc, 80)
	if len(r.policies) != 2 || len(b.efProblems) != 0 {
		t.Fatalf("policies = %v, problems %v", r.policies, b.efProblems)
	}
	if k := b.policies[r.policies[0]].Spec.RateLimit.Key; k != "all" {
		t.Errorf("key of the site = %q", k)
	}
	key := b.policies[r.policies[1]].Spec.RateLimit.Key
	tables := map[string]*model.Lookup{}
	for _, l := range b.lookups {
		tables["${"+l.Spec.Variable+"}"] = l
	}
	last := tables[key]
	if last == nil || last.Spec.Map.Default != "" || last.Spec.Map.Entries[0].Value != "all/${remote_addr}" {
		t.Fatalf("key %q = %+v", key, last)
	}
	for v, l := range tables {
		if l.Spec.Source == "${request_uri}" && (!strings.Contains(last.Spec.Source, v) || l.Spec.Map.Entries[0].Key != `^/a\.b$`) {
			t.Errorf("path = %+v", l.Spec)
		}
	}
	checkPolicies(t, b)
}

func TestEnvoyFilterGlobalRateLimit(t *testing.T) {
	cluster := `{"applyTo":"CLUSTER","match":{"context":"SIDECAR_OUTBOUND","cluster":{"service":"x"}},"patch":{"operation":"ADD","value":{
		"name":"limits","type":"STRICT_DNS","connect_timeout":"10s","lb_policy":"ROUND_ROBIN","http2_protocol_options":{},
		"load_assignment":{"cluster_name":"limits","endpoints":[{"lb_endpoints":[{"endpoint":{"address":{"socket_address":{"address":"HOST","port_value":80}}}}]}]}}}}`
	filter := func(name string) string {
		return envoyHTTPFilter(globalLimitType, `,"domain":"d","failure_mode_deny":true,"timeout":"0.25s",
			"rate_limit_service":{"grpc_service":{"envoy_grpc":{"cluster_name":"`+name+`"}},"transport_api_version":"V3"}`)
	}
	for _, c := range []struct{ host, name, problem string }{
		{"api.shop.svc.cluster.local", "limits", ""},
		{"limits.example.com", "limits", ""},
		{"x.example.com", "outbound|80||api.shop.svc.cluster.local", ""},
		{"x.example.com", "nope", "no cluster nope"},
	} {
		b, g, svc := envoyBuilder(t, filter(c.name), strings.Replace(cluster, "HOST", c.host, 1), testRates)
		r := b.envoyFilters(g, svc, 80)
		if c.problem != "" {
			if len(r.policies) != 0 || !strings.Contains(b.efProblems["shop/f"], c.problem) {
				t.Errorf("%+v: %v, problems %v", c, r.policies, b.efProblems)
			}
			continue
		}
		if len(r.policies) != 1 || len(b.efProblems) != 0 {
			t.Errorf("%+v: %v, problems %v", c, r.policies, b.efProblems)
			continue
		}
		l := b.policies[r.policies[0]].Spec.GlobalRateLimit
		if b.upstreams[l.Upstream] == nil || l.Domain != "d" || l.Timeout != "250ms" || !l.FailureModeDeny || len(l.Descriptors) != 1 || len(l.Descriptors[0]) != 2 ||
			l.Descriptors[0][0] != (model.RateLimitEntry{Key: "PATH", Value: "${request_uri}"}) {
			t.Errorf("%+v: %+v", c, l)
		}
		checkPolicies(t, b)
	}
}

func TestEnvoyFilterLuaCalls(t *testing.T) {
	cluster := `{"applyTo":"CLUSTER","match":{"context":"SIDECAR_OUTBOUND"},"patch":{"operation":"ADD","value":{
		"name":"auth","type":"STRICT_DNS",
		"load_assignment":{"cluster_name":"auth","endpoints":[{"lb_endpoints":[{"endpoint":{"address":{"socket_address":{"address":"auth.example.com","port_value":80}}}}]}]}}}}`
	code, _ := json.Marshal(`
local istio = "outbound|80||api.shop.svc.cluster.local"
function envoy_on_request(h)
  h:httpCall("auth", {}, "", 1)
  h:httpCall(istio, {}, "", 1)
  h:httpCall("outbound|80||gone.shop.svc.cluster.local", {}, "", 1)
end`)
	b, g, svc := envoyBuilder(t, envoyHTTPFilter(luaFilterType, `,"inlineCode":`+string(code)), cluster)
	b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
	r := b.envoyFilters(g, svc, 80)
	if len(r.policies) != 1 {
		t.Fatalf("policies = %v, problems %v", r.policies, b.efProblems)
	}
	ups := b.policies[r.policies[0]].Spec.Wasm.Upstreams
	if len(ups) != 2 || b.upstreams[ups["auth"]] == nil || b.upstreams[ups["outbound|80||api.shop.svc.cluster.local"]] == nil {
		t.Errorf("upstreams = %v", ups)
	}
	if p := b.efProblems["shop/f"]; !strings.Contains(p, "gone.shop") {
		t.Errorf("problems = %q", p)
	}
	checkPolicies(t, b)
}

func TestJSONStrings(t *testing.T) {
	got := jsonStrings([]byte(`{"a":["x",{"b":"y"}],"n":1}`))
	slices.Sort(got)
	if !slices.Equal(got, []string{"x", "y"}) {
		t.Errorf("strings = %v", got)
	}
}

func TestEnvoyFilterLuaBodies(t *testing.T) {
	for code, want := range map[string][2]bool{
		"function envoy_on_request(h) h:headers() end":  {false, false},
		"function envoy_on_request(h) h:body() end":     {true, false},
		"function envoy_on_response(h) h:body() end":    {false, true},
		"function envoy_on_response(h) h:headers() end": {false, false},
	} {
		inline, _ := json.Marshal(code)
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(luaFilterType, `,"inlineCode":`+string(inline)))
		b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
		r := b.envoyFilters(g, svc, 80)
		if len(r.policies) != 1 {
			t.Fatalf("%s: policies = %v, problems %v", code, r.policies, b.efProblems)
		}
		w := b.policies[r.policies[0]].Spec.Wasm
		if got := [2]bool{w.RequestBody, w.ResponseBody}; got != want {
			t.Errorf("%s: bodies = %v, want %v", code, got, want)
		}
	}
}

func TestEnvoyFilterAppendActions(t *testing.T) {
	b, g, svc := envoyBuilder(t, `{"applyTo":"VIRTUAL_HOST","patch":{"operation":"MERGE","value":{"request_headers_to_add":[
		{"header":{"key":"x-a","value":"$5"},"append_action":"ADD_IF_ABSENT"},
		{"header":{"key":"x-b","value":"2"},"append_action":"OVERWRITE_IF_EXISTS"}]}}}`)
	r := b.envoyFilters(g, svc, 80)
	if len(r.policies) != 1 {
		t.Fatalf("policies = %v, problems %v", r.policies, b.efProblems)
	}
	want := []model.HeaderValue{{Name: "x-a", Value: "$$5", When: model.HeaderAbsent}, {Name: "x-b", Value: "2", When: model.HeaderPresent}}
	if got := b.policies[r.policies[0]].Spec.Headers.Request.Add; !slices.Equal(got, want) {
		t.Errorf("add = %+v", got)
	}
	checkPolicies(t, b)
}

func TestEnvoyClusterEndpoints(t *testing.T) {
	at := func(host, more string) string {
		return `{"endpoint":{"address":{"socket_address":{"address":"` + host + `","port_value":80}}}` + more + `}`
	}
	cluster := func(policy, endpoints string) map[string]any {
		var v map[string]any
		if err := json.Unmarshal([]byte(`{"name":"c","lb_policy":"`+policy+`","load_assignment":{"endpoints":[`+endpoints+`]}}`), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	two := `{"lb_endpoints":[` + at("a.example.com", `,"load_balancing_weight":3`) + `,` + at("api.shop.svc.cluster.local", "") + `]}`
	b, _, _ := envoyBuilder(t)
	name, c, err := envoyCluster(cluster("LEAST_REQUEST", two+`,{"priority":1,"lb_endpoints":[`+at("b.example.com", "")+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	id, err := b.envoyUpstream(name, map[string]envoyAdded{name: c}, "shop")
	if err != nil {
		t.Fatal(err)
	}
	u := b.upstreams[id].Spec
	want := []model.Target{
		{Address: "a.example.com:80", Weight: 3},
		{Address: "api.shop.svc.cluster.local:80", Weight: 1},
		{Address: "b.example.com:80", Weight: 1, Backup: true},
	}
	if !reflect.DeepEqual(u.Targets, want) || u.Balancing.Algorithm != model.LeastConn {
		t.Errorf("upstream = %+v", u)
	}
	for _, policy := range []string{"RANDOM", "RING_HASH", "MAGLEV"} {
		if _, c, err := envoyCluster(cluster(policy, two)); err != nil || c.balance != model.Random {
			t.Errorf("%s: balance %q, %v", policy, c.balance, err)
		}
	}
	for _, bad := range []map[string]any{
		cluster("CLUSTER_PROVIDED", two),
		cluster("", `{"priority":1,"lb_endpoints":[`+at("a", "")+`]}`),
		cluster("", `{"priority":2,"lb_endpoints":[`+at("a", "")+`]}`),
		cluster("", ""),
	} {
		if _, _, err := envoyCluster(bad); err == nil {
			t.Errorf("%v is accepted", bad)
		}
	}
}

func TestEnvoyFilterExtAuthz(t *testing.T) {
	const cluster = `"outbound|80||api.shop.svc.cluster.local"`
	grpc := `"grpc_service":{"envoy_grpc":{"cluster_name":` + cluster + `},"timeout":"0.5s"}`
	http := `"http_service":{"path_prefix":"/check","server_uri":{"uri":"http://x","cluster":` + cluster + `,"timeout":"1s"},
		"authorization_request":{"allowed_headers":{"patterns":[{"exact":"cookie"}]}},
		"authorization_response":{"allowed_upstream_headers":{"patterns":[{"exact":"x-user"}]}}}`
	for _, c := range []struct {
		name, conf string
		want       *model.ForwardAuthPolicy
		deny       bool
	}{
		{"grpc", grpc + `,"with_request_body":{"max_request_bytes":1024}`,
			&model.ForwardAuthPolicy{GRPC: true, Timeout: "500ms", MaxBody: "1024", StatusOnError: 403}, false},
		{"status", grpc + `,"status_on_error":{"code":503}`,
			&model.ForwardAuthPolicy{GRPC: true, Timeout: "500ms", StatusOnError: 503}, false},
		{"status that is none", grpc + `,"status_on_error":{"code":"x"}`, nil, true},
		{"http", http + `,"failure_mode_allow":true`,
			&model.ForwardAuthPolicy{URI: "/check$request_uri", Timeout: "1000ms", LimitHeaders: true, Original: true, PassDenial: true,
				RequestHeaders: []string{"cookie"}, CopyHeaders: []string{"x-user"}, FailureModeAllow: true, StatusOnError: 403}, false},
		{"unknown field", grpc + `,"deny_at_disable":{}`, nil, true},
		{"partial body", grpc + `,"with_request_body":{"max_request_bytes":9,"allow_partial_message":true}`, nil, true},
		{"no cluster", `"grpc_service":{"envoy_grpc":{"cluster_name":"none"}}`, nil, true},
		{"no cluster, open", `"grpc_service":{"envoy_grpc":{"cluster_name":"none"}},"failure_mode_allow":true`, nil, false},
		{"no service", `"stat_prefix":"x"`, nil, true},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(extAuthzType, ","+c.conf))
		var got *model.ForwardAuthPolicy
		deny := false
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			switch p := b.policies[id].Spec; p.Type {
			case model.PolicyForwardAuth:
				got = p.ForwardAuth
			case model.PolicyAuthorization:
				deny = slices.Equal(p.Authorization.Deny, []string{"true"})
			}
		}
		if got != nil {
			if b.upstreams[got.Upstream] == nil {
				t.Errorf("%s: no upstream", c.name)
			}
			got.Upstream = ""
		}
		if !reflect.DeepEqual(got, c.want) || deny != c.deny {
			t.Errorf("%s: %+v, deny %t", c.name, got, deny)
		}
		if problem := b.efProblems["shop/f"]; (problem == "") != (c.want != nil) {
			t.Errorf("%s: problem %q", c.name, problem)
		}
	}
}

func TestEnvoyFilterCompressor(t *testing.T) {
	filter := func(lib, more, common string) string {
		return envoyHTTPFilter(compressorType, `,"compressor_library":{"name":"l","typed_config":{"@type":"type.googleapis.com/envoy.extensions.compression.`+
			lib+`"`+more+`}},"response_direction_config":{"common_config":{`+common+`}}`)
	}
	const common = `"min_content_length":100,"content_type":["text/plain"]`
	b, g, svc := envoyBuilder(t,
		filter("brotli.compressor.v3.Brotli", `,"quality":4`, common),
		filter("gzip.compressor.v3.Gzip", `,"compression_level":"BEST_COMPRESSION"`, common),
		filter("zstd.compressor.v3.Zstd", ``, `"min_content_length":5`))
	var got *model.CompressionPolicy
	for _, id := range b.envoyFilters(g, svc, 80).policies {
		if c := b.policies[id].Spec.Compression; c != nil {
			got = c
		}
	}
	if got == nil || !slices.Equal(got.Encodings, []string{"br", "gzip"}) || got.GzipLevel != 9 || *got.BrotliLevel != 4 ||
		got.MinLength != "100" || !slices.Equal(got.Types, []string{"text/plain"}) {
		t.Errorf("compression = %+v", got)
	}
	if problem := b.efProblems["shop/f"]; !strings.Contains(problem, "configPatches[2]: compressor: several") {
		t.Errorf("problem = %q", problem)
	}
}

func TestEnvoyFilterDecompressor(t *testing.T) {
	filter := func(lib, more, rest string) string {
		return envoyHTTPFilter(decompressorType, `,"decompressor_library":{"name":"l","typed_config":{"@type":"type.googleapis.com/envoy.extensions.compression.`+
			lib+`"`+more+`}}`+rest)
	}
	const (
		gzip = "gzip.decompressor.v3.Gzip"
		off  = `"common_config":{"enabled":{"default_value":false,"runtime_key":"a"}}`
	)
	for _, c := range []struct {
		name    string
		filters []string
		want    []model.Decoder
		problem string
	}{
		{"defaults", []string{filter(gzip, `,"window_bits":15,"chunk_size":4096`, "")},
			[]model.Decoder{{Encoding: "gzip", Request: true, Response: true, Advertise: true, MaxRatio: 100}}, ""},
		{"directions", []string{
			filter("brotli.decompressor.v3.Brotli", "", `,"request_direction_config":{"advertise_accept_encoding":false,"common_config":{"ignore_no_transform_header":true}}`),
			filter("zstd.decompressor.v3.Zstd", "", `,"response_direction_config":{`+off+`}`),
			filter(gzip, "", `,"request_direction_config":{`+off+`},"response_direction_config":{"common_config":{"ignore_no_transform_header":true}}`),
		}, []model.Decoder{
			{Encoding: "br", Request: true, Response: true, RequestNoTransform: true, MaxRatio: 100},
			{Encoding: "zstd", Request: true, MaxRatio: 100},
			{Encoding: "gzip", Response: true, ResponseNoTransform: true, Advertise: true, MaxRatio: 100},
		}, ""},
		{"off", []string{filter(gzip, "", `,"request_direction_config":{`+off+`},"response_direction_config":{`+off+`}`)}, nil, ""},
		{"twice", []string{filter(gzip, "", ""), filter(gzip, "", "")},
			[]model.Decoder{{Encoding: "gzip", Request: true, Response: true, Advertise: true, MaxRatio: 100}}, "configPatches[1]: a second gzip"},
		{"ratio", []string{filter(gzip, `,"max_inflate_ratio":10`, "")},
			[]model.Decoder{{Encoding: "gzip", Request: true, Response: true, Advertise: true, MaxRatio: 10}}, ""},
		{"no ratio", []string{filter(gzip, `,"max_inflate_ratio":0`, "")}, nil, "max_inflate_ratio"},
		{"dictionary", []string{filter("zstd.decompressor.v3.Zstd", `,"dictionaries":[{"inline_string":"a"}]`, "")}, nil, "dictionaries"},
		{"library", []string{filter("gzip.compressor.v3.Gzip", "", "")}, nil, "decompressor_library"},
	} {
		b, g, svc := envoyBuilder(t, c.filters...)
		var got []model.Decoder
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			if d := b.policies[id].Spec.Decompression; d != nil {
				got = d.Decoders
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: decoders = %+v", c.name, got)
		}
		if p := b.efProblems["shop/f"]; (p == "") != (c.problem == "") || !strings.Contains(p, c.problem) {
			t.Errorf("%s: problem %q", c.name, p)
		}
	}
}

func TestEnvoyCORS(t *testing.T) {
	conf := func(s string) map[string]any {
		var v map[string]any
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	got, err := envoyCORS(conf(`{"allow_origin_string_match":[{"exact":"https://a.example.com"}],"allow_methods":"GET, PUT","allow_headers":"x-a,x-b","max_age":"600","allow_credentials":true}`))
	want := &model.CORSPolicy{AllowOrigins: []string{"https://a.example.com"}, AllowMethods: []string{"GET", "PUT"},
		AllowHeaders: []string{"x-a", "x-b"}, MaxAge: "600s", AllowCredentials: true}
	if err != nil || got.MaxAge != want.MaxAge || !slices.Equal(got.AllowOrigins, want.AllowOrigins) ||
		!slices.Equal(got.AllowMethods, want.AllowMethods) || !slices.Equal(got.AllowHeaders, want.AllowHeaders) || !got.AllowCredentials {
		t.Errorf("cors = %+v, %v", got, err)
	}
	for _, bad := range []string{`{"allow_origin_string_match":[{"prefix":"https://"}]}`, `{"max_age":"x"}`, `{"shadow_enabled":{}}`} {
		if _, err := envoyCORS(conf(bad)); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
}

func TestEnvoyHeaderMutation(t *testing.T) {
	b, g, svc := envoyBuilder(t, envoyHTTPFilter(headerFilterType, `,"mutations":{
		"request_mutations":[{"remove":"x-a"},{"append":{"header":{"key":"X-A","value":"1"}}},{"append":{"header":{"key":"x-b","value":"2"},"append_action":"OVERWRITE_IF_EXISTS_OR_ADD"}}],
		"response_mutations":[{"append":{"header":{"key":"x-c","value":"3"}}},{"remove":"x-c"}]}`))
	var req, resp []model.HeaderOps
	for _, id := range b.envoyFilters(g, svc, 80).policies {
		h := b.policies[id].Spec.Headers
		if o := h.Request; len(o.Remove)+len(o.Add)+len(o.Set) > 0 {
			req = append(req, o)
		} else {
			resp = append(resp, h.Response)
		}
	}
	if len(req) != 2 || !slices.Equal(req[0].Remove, []string{"x-a"}) || len(req[1].Add) != 1 || req[1].Add[0].Value != "1" || req[1].Set["x-b"] != "2" {
		t.Errorf("request = %+v", req)
	}
	if len(resp) != 2 || len(resp[0].Add) != 1 || !resp[0].Add[0].Always || !slices.Equal(resp[1].Remove, []string{"x-c"}) {
		t.Errorf("response = %+v", resp)
	}
	if p := b.efProblems["shop/f"]; p != "" {
		t.Errorf("problem = %q", p)
	}
	for _, bad := range []string{`"query_parameter_mutations":[{}]`, `"request_mutations":[{"remove_on_match":{}}]`, `"request_mutations":[{}]`} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(headerFilterType, `,"mutations":{`+bad+`}`))
		if got := b.envoyFilters(g, svc, 80); len(got.policies) != 0 || b.efProblems["shop/f"] == "" {
			t.Errorf("%s: policies %v, problem %q", bad, got.policies, b.efProblems["shop/f"])
		}
	}
}

func TestEnvoyBandwidth(t *testing.T) {
	for _, c := range []struct {
		conf, rate, shared, problem string
	}{
		{`,"enable_mode":"REQUEST_AND_RESPONSE","limit_kbps":500,"fill_interval":"0.1s"`, "500k", "both", ""},
		{`,"enable_mode":"REQUEST","limit_kbps":"64"`, "64k", "request", ""},
		{`,"enable_mode":"RESPONSE","limit_kbps":1,"enable_response_trailers":true`, "1k", "response", "enable_response_trailers"},
		{`,"limit_kbps":1`, "", "", ""},
		{`,"enable_mode":"RESPONSE","limit_kbps":1,"runtime_enabled":{"default_value":false}`, "", "", ""},
		{`,"enable_mode":"RESPONSE"`, "", "", "limit_kbps is required"},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(bandwidthType, c.conf))
		var rate, shared string
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			if p := b.policies[id].Spec.Bandwidth; p != nil {
				rate, shared = p.Rate, p.Shared
			}
		}
		if rate != c.rate || shared != c.shared {
			t.Errorf("%s: rate %q shared %q", c.conf, rate, shared)
		}
		if got := b.efProblems["shop/f"]; (got == "") != (c.problem == "") || !strings.Contains(got, c.problem) {
			t.Errorf("%s: problem %q", c.conf, got)
		}
	}
}

func TestEnvoyAdaptive(t *testing.T) {
	const limit = `"concurrency_limit_params":{"concurrency_update_interval":"0.1s"`
	gradient := func(s string) string { return `,"gradient_controller_config":{` + s + `}` }
	for _, c := range []struct {
		conf    string
		want    *model.AdaptiveConcurrency
		problem string
	}{
		{gradient(limit + `},"min_rtt_calc_params":{"interval":"60s","request_count":50}`),
			&model.AdaptiveConcurrency{Interval: "0.1s", MinRTTWindow: "60s", Percentile: 50, TolerancePercent: 25}, ""},
		{gradient(limit+`,"max_concurrency_limit":200},"sample_aggregate_percentile":{"value":90},
			"min_rtt_calc_params":{"fixed_value":"0.02s","min_concurrency":5,"buffer":{"value":10},"jitter":{"value":10}}`) +
			`,"enabled":{"default_value":true,"runtime_key":"a"},"concurrency_limit_exceeded_status":{"code":429}`,
			&model.AdaptiveConcurrency{Interval: "0.1s", FixedMinRTT: "0.02s", Percentile: 90, TolerancePercent: 10, MinLimit: 5, MaxLimit: 200, Status: 429}, ""},
		{gradient(limit+`},"min_rtt_calc_params":{"interval":"60s"}`) + `,"concurrency_limit_exceeded_status":{"code":200}`,
			&model.AdaptiveConcurrency{Interval: "0.1s", MinRTTWindow: "60s", Percentile: 50, TolerancePercent: 25}, ""},
		{gradient(limit+`}`) + `,"enabled":{"default_value":false}`, nil, ""},
		{gradient(limit + `}`), nil, "min_rtt_calc_params.interval"},
		{"", nil, "gradient_controller_config is required"},
		{gradient(limit + `},"min_rtt_calc_params":{"interval":"60s","buffer":{"value":0}}`), nil, "buffer 0%"},
		{gradient(limit + `,"max_concurrency_limit":2},"min_rtt_calc_params":{"interval":"60s"}`), nil, "minLimit"},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(adaptiveType, c.conf))
		if got := b.envoyFilters(g, svc, 80).adaptive; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v", c.conf, got)
		}
		if p := b.efProblems["shop/f"]; (p == "") != (c.problem == "") || !strings.Contains(p, c.problem) {
			t.Errorf("%s: problem %q", c.conf, p)
		}
	}
}

func TestEnvoyAdmission(t *testing.T) {
	const criteria = `,"success_criteria":{}`
	for _, c := range []struct {
		conf    string
		want    *model.AdmissionPolicy
		problem string
	}{
		{criteria, &model.AdmissionPolicy{}, ""},
		{`,"enabled":{"default_value":true,"runtime_key":"a"},"sampling_window":"10s","aggression":{"default_value":1.5},
			"sr_threshold":{"default_value":{"value":99.5}},"rps_threshold":{"default_value":5},"max_rejection_probability":{"default_value":{"value":0}},
			"success_criteria":{"http_criteria":{"http_success_status":[{"start":100,"end":400},{"start":404,"end":405}]},"grpc_criteria":{"grpc_success_status":[0,1]}}`,
			&model.AdmissionPolicy{
				Window: "10s", Threshold: "99.50%", Aggression: 1.5, MinRPS: 5, MaxRejection: "0.00%",
				HTTPSuccess: []model.StatusRange{{First: 100, Last: 399}, {First: 404, Last: 404}}, GRPCSuccess: []uint32{0, 1},
			}, ""},
		{criteria + `,"aggression":{"default_value":0.5}`, &model.AdmissionPolicy{Aggression: 1}, ""},
		{criteria + `,"enabled":{"default_value":false}`, nil, ""},
		{"", nil, "success_criteria is required"},
		{criteria + `,"sr_threshold":{"default_value":{"value":0.5}}`, nil, "sr_threshold"},
		{`,"success_criteria":{"http_criteria":{"http_success_status":[{"start":200,"end":200}]}}`, nil, "[200, 200)"},
		{`,"success_criteria":{"grpc_criteria":{"grpc_success_status":[17]}}`, nil, "grpcSuccess[0]"},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(admissionType, c.conf))
		var got *model.AdmissionPolicy
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			got = cmp.Or(b.policies[id].Spec.Admission, got)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v", c.conf, got)
		}
		if p := b.efProblems["shop/f"]; (p == "") != (c.problem == "") || !strings.Contains(p, c.problem) {
			t.Errorf("%s: problem %q", c.conf, p)
		}
	}
	b, g, svc := envoyBuilder(t, envoyHTTPFilter(admissionType, criteria), envoyHTTPFilter(admissionType, criteria))
	if got := b.envoyFilters(g, svc, 80); len(got.policies) != 1 || !strings.Contains(b.efProblems["shop/f"], "a second admission_control") {
		t.Errorf("policies %v, problem %q", got.policies, b.efProblems["shop/f"])
	}
}

func TestEnvoyBuffer(t *testing.T) {
	b, g, svc := envoyBuilder(t, envoyHTTPFilter(bufferFilterType, `,"max_request_bytes":2048`), envoyHTTPFilter(bufferFilterType, `,"max_request_bytes":1024`))
	if got := b.envoyFilters(g, svc, 80).maxBody; got != 1024 {
		t.Errorf("maxBody = %d", got)
	}
	b, g, svc = envoyBuilder(t, envoyHTTPFilter(bufferFilterType, ""))
	if got := b.envoyFilters(g, svc, 80).maxBody; got != 0 || !strings.Contains(b.efProblems["shop/f"], "max_request_bytes") {
		t.Errorf("maxBody = %d, problem %q", got, b.efProblems["shop/f"])
	}
	for _, c := range []struct {
		conf, problem string
		want          uint64
	}{
		{`,"max_request_bytes":1024`, "", 1024},
		{`,"max_request_bytes":10000000`, "", 10000000},
		{`,"max_request_bytes":"5000000000"`, "", 5000000000},
		{`,"max_request_bytes":0`, "", 0},
		{"", "", 0},
		{`,"max_request_bytes":-1`, "-1 is not supported", 0},
		{`,"other":1`, "other", 0},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(bodyLimitType, c.conf))
		got := b.envoyFilters(g, svc, 80).maxBody
		if p := b.efProblems["shop/f"]; got != c.want || !strings.Contains(p, c.problem) || (c.problem == "") != (p == "") {
			t.Errorf("%s: maxBody = %d, problem %q", c.conf, got, p)
		}
	}
}

func TestEnvoyBasicAuth(t *testing.T) {
	const sha = "{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M="
	for _, c := range []struct {
		conf, realm, header string
		deny                bool
	}{
		{`"users":{"inlineString":"# users\nann:` + sha + `\n"},"realm":"a$b","forwardUsernameHeader":"x-user"`, "a$b", "x-user", false},
		{`"users":{"inlineString":"ann:` + sha + `"}`, "http://api.shop", "", false},
		{`"users":{"inlineString":"ann:$apr1$x$y"}`, "", "", true},
		{`"users":{"filename":"/etc/users"}`, "", "", true},
		{`"users":{"inlineString":""}`, "", "", true},
		{`"users":{"inlineString":"ann:` + sha + `"},"allow_missing":true`, "", "", true},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(basicAuthType, ","+c.conf))
		var got *model.BasicAuthPolicy
		header, deny := "", false
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			switch p := b.policies[id].Spec; p.Type {
			case model.PolicyBasicAuth:
				got = p.BasicAuth
			case model.PolicyAuthorization:
				deny = slices.Equal(p.Authorization.Deny, []string{"true"})
			case model.PolicyHeaders:
				for k, v := range p.Headers.Request.Set {
					if v == "$remote_user" {
						header = k
					}
				}
			}
		}
		if deny != c.deny || header != c.header || (got != nil) == c.deny {
			t.Errorf("%s: policy %+v, header %q, deny %v, problem %q", c.conf, got, header, deny, b.efProblems["shop/f"])
			continue
		}
		if got != nil && (got.Realm != c.realm || len(got.Users) != 1 || got.Users[0] != (model.BasicUser{Name: "ann", Hash: sha})) {
			t.Errorf("%s: %+v", c.conf, got)
		}
	}
}

func TestEnvoyConnectionLimit(t *testing.T) {
	patch := func(op, match, conf string) string {
		return `{"applyTo":"NETWORK_FILTER","match":{"context":"SIDECAR_INBOUND"` + match + `},"patch":{"operation":"` + op + `","value":{"name":"limit",
			"typed_config":{"@type":"type.googleapis.com/` + connLimitType + `","stat_prefix":"x"` + conf + `}}}}`
	}
	before := func(filter string) string {
		return `,"listener":{"filterChain":{"filter":{"name":"` + filter + `"}}}`
	}
	chain := func(name string) string { return `,"listener":{"filterChain":{"name":"` + name + `"}}` }
	limit := func(n uint32, delay string) *model.ConnLimitPolicy {
		return &model.ConnLimitPolicy{Key: "connections", Max: n, Delay: delay}
	}
	for _, c := range []struct {
		name, patch string
		http, tcp   *model.ConnLimitPolicy
		problem     string
	}{
		{"every chain", patch("INSERT_FIRST", "", `,"max_connections":5`), limit(5, ""), limit(5, ""), ""},
		{"quoted, delay", patch("INSERT_BEFORE", "", `,"maxConnections":"7","delay":"0.5s"`), limit(7, "500ms"), limit(7, "500ms"), ""},
		{"before HTTP", patch("INSERT_BEFORE", before(hcmFilter), `,"max_connections":5`), limit(5, ""), nil, ""},
		{"before TCP", patch("INSERT_BEFORE", before(tcpProxyFilter), `,"max_connections":5`), nil, limit(5, ""), ""},
		{"TCP chain", patch("INSERT_FIRST", chain("inbound-vip|80|tcp|api.shop.svc.cluster.local"), `,"max_connections":5`), nil, limit(5, ""), ""},
		{"another port", patch("INSERT_FIRST", chain("inbound-vip|81|http|api.shop.svc.cluster.local"), `,"max_connections":5`), nil, nil, ""},
		{"off", patch("INSERT_FIRST", "", `,"max_connections":5,"runtime_enabled":{"default_value":false,"runtime_key":"k"}`), nil, nil, ""},
		{"no limit", patch("INSERT_FIRST", "", ``), nil, nil, "max_connections must be at least 1"},
		{"bad delay", patch("INSERT_FIRST", "", `,"max_connections":5,"delay":"-1s"`), nil, nil, "delay"},
		{"another filter", strings.Replace(patch("INSERT_FIRST", "", ``), connLimitType, "x.Other", 1), nil, nil, `network filter "x.Other" is not supported`},
	} {
		b, g, svc := envoyBuilder(t, c.patch)
		for http, want := range map[bool]*model.ConnLimitPolicy{true: c.http, false: c.tcp} {
			var got *model.ConnLimitPolicy
			if ids := b.envoyConnPolicies(g, svc, 80, http).policies; len(ids) == 1 {
				got = b.policies[ids[0]].Spec.ConnLimit
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s, http %v: %+v, want %+v", c.name, http, got, want)
			}
		}
		// The HTTP filters have nothing to say of it.
		b.envoyFilters(g, svc, 80)
		if p := b.efProblems["shop/f"]; !strings.Contains(p, c.problem) || (c.problem == "") != (p == "") {
			t.Errorf("%s: problems %q", c.name, p)
		}
		checkPolicies(t, b)
	}

	// The last one inserted comes first, and each port counts its own.
	b, g, svc := envoyBuilder(t, patch("INSERT_FIRST", "", `,"max_connections":1`), patch("INSERT_FIRST", "", `,"max_connections":2`))
	ids := b.envoyConnPolicies(g, svc, 80, true).policies
	if len(ids) != 2 || b.policies[ids[0]].Spec.ConnLimit.Max != 2 || slices.Contains(ids, b.envoyConnPolicies(g, svc, 81, true).policies[0]) {
		t.Errorf("policies = %v", ids)
	}
}

func TestEnvoyConnectionPolicies(t *testing.T) {
	patch := func(typ, conf string) string {
		return `{"applyTo":"NETWORK_FILTER","patch":{"operation":"INSERT_FIRST","value":{"name":"x",
			"typed_config":{"@type":"type.googleapis.com/` + typ + `","stat_prefix":"x",` + conf + `}}}}`
	}
	rbac := func(permission, principal string) string {
		return patch(connRBACType, `"rules":{"action":"DENY","policies":{"p":{"permissions":[`+permission+`],"principals":[`+principal+`]}}}`)
	}
	rate := func(rest string) string {
		return patch(connRateType, `"token_bucket":{"max_tokens":3,"tokens_per_fill":2,"fill_interval":"1s"}`+rest)
	}
	bucket := &model.PolicySpec{Type: model.PolicyRateLimit, RateLimit: &model.RateLimitPolicy{Key: "all", Rate: "2r/s", Burst: 2, NoDelay: true, Status: 429}}
	deny := func(e string) *model.PolicySpec {
		return &model.PolicySpec{Type: model.PolicyAuthorization, Authorization: &model.AuthorizationPolicy{Deny: []string{e}}}
	}
	const all = `{"any":true}`
	for _, c := range []struct {
		name, patch string
		want        *model.PolicySpec
		problem     string
	}{
		{"rate", rate(""), bucket, ""},
		{"rate off", rate(`,"runtime_enabled":{"default_value":false}`), nil, ""},
		{"no bucket", patch(connRateType, `"share_key":"a"`), nil, "token_bucket is missing"},
		{"rbac", rbac(`{"destination_port":80}`, all), deny("(auth.destination_port == 80) && (true)"), ""},
		{"rbac with a header", rbac(`{"not_rule":{"header":{"name":"a","present_match":true}}}`, all), deny("true"), "header is not supported on connections"},
		{"rbac with delay_deny", patch(connRBACType, `"delay_deny":"1s"`), deny("true"), "delay_deny"},
		{"rbac shadow", patch(connRBACType, `"shadow_rules":{"action":"DENY"}`), nil, ""},
	} {
		b, g, svc := envoyBuilder(t, c.patch)
		for _, http := range []bool{true, false} {
			var got *model.PolicySpec
			if ids := b.envoyConnPolicies(g, svc, 80, http).policies; len(ids) == 1 {
				got = &b.policies[ids[0]].Spec
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s, http %v: %+v, want %+v", c.name, http, got, c.want)
			}
		}
		if p := b.efProblems["shop/f"]; !strings.Contains(p, c.problem) || (c.problem == "") != (p == "") {
			t.Errorf("%s: problems %q", c.name, p)
		}
		checkPolicies(t, b)
	}

	// Bandwidth each way, and an answer, only where nothing is HTTP.
	bandwidth := func(rate, shared string) model.PolicySpec {
		return model.PolicySpec{Type: model.PolicyBandwidth, Bandwidth: &model.BandwidthPolicy{Rate: rate, Shared: shared}}
	}
	answer := func(s string) *string { return &s }
	for _, c := range []struct {
		name, typ, conf string
		want            []model.PolicySpec
		answer          *string
		problem         string
	}{
		{"both ways", connBandwidthType, `"read_limit_kbps":"8","write_limit_kbps":16`, []model.PolicySpec{bandwidth("8k", "request"), bandwidth("16k", "response")}, nil, ""},
		{"one way", connBandwidthType, `"write_limit_kbps":16,"fill_interval":"0.1s"`, []model.PolicySpec{bandwidth("16k", "response")}, nil, ""},
		{"off", connBandwidthType, `"write_limit_kbps":16,"runtime_enabled":{"default_value":false}`, nil, nil, ""},
		{"blocked", connBandwidthType, `"read_limit_kbps":0`, nil, nil, "read_limit_kbps 0 is not supported"},
		{"text", directResponseType, `"response":{"inline_string":"hi\n"}`, nil, answer("hi\n"), ""},
		{"bytes", directResponseType, `"response":{"inline_bytes":"aGk="}`, nil, answer("hi"), ""},
		{"nothing", directResponseType, ``, nil, answer(""), ""},
		{"binary", directResponseType, `"response":{"inline_bytes":"/w=="}`, nil, nil, "UTF-8"},
		{"file", directResponseType, `"response":{"filename":"/x"}`, nil, nil, "filename"},
	} {
		conf := map[string]any{}
		if err := json.Unmarshal([]byte("{"+c.conf+"}"), &conf); err != nil {
			t.Fatal(err)
		}
		conf["@type"] = "type.googleapis.com/" + c.typ
		value := map[string]any{"typed_config": conf}
		got, err := envoyNetworkFilter(value, false)
		if !reflect.DeepEqual(got.specs, c.want) || !reflect.DeepEqual(got.answer, c.answer) {
			t.Errorf("%s: %+v", c.name, got)
		}
		if (err == nil) != (c.problem == "") || err != nil && !strings.Contains(err.Error(), c.problem) {
			t.Errorf("%s: error %v", c.name, err)
		}
		if got, err := envoyNetworkFilter(value, true); err == nil || got.specs != nil || got.answer != nil {
			t.Errorf("%s on HTTP: %+v, %v", c.name, got, err)
		}
	}
	both, bg, bsvc := envoyBuilder(t, patch(connBandwidthType, `"read_limit_kbps":8,"write_limit_kbps":16`))
	if ids := both.envoyConnPolicies(bg, bsvc, 80, false).policies; len(ids) != 2 || ids[0] == ids[1] {
		t.Errorf("both ways: policies %v", ids)
	}
	checkPolicies(t, both)

	// The client of a connection, whatever the filter calls it.
	b, g, svc := envoyBuilder(t, rbac(all, `{"or_ids":{"ids":[{"remote_ip":{"address_prefix":"10.0.0.0","prefix_len":8}}]}}`))
	ids := b.envoyConnPolicies(g, svc, 80, true).policies
	if e := b.policies[ids[0]].Spec.Authorization.Deny[0]; !strings.Contains(e, "auth.source_ip") || strings.Contains(e, "remote_addr") {
		t.Errorf("remote_ip: %s", e)
	}

	// Only a share_key has ports share a bucket.
	for share, same := range map[string]bool{"": false, `,"share_key":"k"`: true} {
		b, g, svc := envoyBuilder(t, rate(share))
		if a, z := b.envoyConnPolicies(g, svc, 80, true).policies, b.envoyConnPolicies(g, svc, 81, true).policies; slices.Equal(a, z) != same {
			t.Errorf("share %q: %v and %v", share, a, z)
		}
		checkPolicies(t, b)
	}
}

// hcmPatch is a patch of the HTTP connection manager with conf.
func hcmPatch(op, conf string) string {
	return `{"applyTo":"NETWORK_FILTER","match":{"context":"SIDECAR_INBOUND","listener":{"filterChain":{"filter":{"name":"` + hcmFilter + `"}}}},
		"patch":{"operation":"` + op + `","value":{"name":"` + hcmFilter + `","typed_config":{"@type":"type.googleapis.com/` + hcmType + `",` + conf + `}}}}`
}

func TestEnvoyConnectionManager(t *testing.T) {

	b, g, svc := envoyBuilder(t,
		hcmPatch("MERGE", `"serverName":"first","common_http_protocol_options":{"idle_timeout":"30s","max_connection_duration":"600s"}`),
		hcmPatch("MERGE", `"server_name":"100% $mine","common_http_protocol_options":{"max_requests_per_connection":5}`))
	r := b.envoyFilters(g, svc, 80)
	if len(r.policies) != 1 || len(b.efProblems) != 0 {
		t.Fatalf("policies = %v, problems %v", r.policies, b.efProblems)
	}
	if h := r.http; h.KeepaliveTimeout != "30s" || h.KeepaliveTime != "10m0s" || h.KeepaliveRequests != 5 {
		t.Errorf("http = %+v", h)
	}
	want, err := b.envoyValue("100%% $mine")
	if err != nil {
		t.Fatal(err)
	}
	if o := b.policies[r.policies[0]].Spec.Headers.Response; o.Set["Server"] != want || !o.Always {
		t.Errorf("response = %+v, want %q", o, want)
	}

	b, g, svc = envoyBuilder(t, hcmPatch("MERGE", `"common_http_protocol_options":{"idle_timeout":"0s","max_requests_per_connection":0}`))
	if h := b.envoyFilters(g, svc, 80).http; h.KeepaliveTimeout != "1193h2m47.295s" || h.KeepaliveRequests != 1<<32-1 {
		t.Errorf("without limits: %+v, problems %v", h, b.efProblems)
	}

	// How heads are read, on top of what every Service has.
	head := func(change func(h *model.RequestHead)) *model.RequestHead {
		h := (&builder{w: &world{}}).meshHead(nil)
		change(h)
		return h
	}
	for conf, want := range map[string]*model.RequestHead{
		`"server_name":"x"`: nil,
		`"max_request_headers_kb":96,"common_http_protocol_options":{"max_headers_count":5}`: head(func(h *model.RequestHead) {
			h.MaxSize, h.LineSize, h.MaxHeaders = "96k", "96k", 5
		}),
		`"normalize_path":false,"merge_slashes":true,"path_with_escaped_slashes_action":"UNESCAPE_AND_FORWARD"`: head(func(h *model.RequestHead) {
			h.NormalizePath, h.EscapedSlashes = false, "decode"
			mergeSlashes(h, true)
		}),
		`"path_with_escaped_slashes_action":"UNESCAPE_AND_REDIRECT"`: head(func(h *model.RequestHead) {
			h.EscapedSlashes = "redirect"
		}),
		`"path_with_escaped_slashes_action":"REJECT_REQUEST"`: head(func(h *model.RequestHead) {
			h.EscapedSlashes = "reject"
		}),
		`"strip_trailing_host_dot":true,"strip_any_host_port":true`: head(func(h *model.RequestHead) {
			h.StripHostDot, h.StripHostPort = true, "any"
		}),
		`"strip_matching_host_port":true,"strip_any_host_port":false`: head(func(h *model.RequestHead) {
			h.StripHostPort = "matching"
		}),
		`"request_timeout":"5s"`: head(func(h *model.RequestHead) {
			h.RequestTimeout = "5s"
		}),
		`"generate_request_id":false`: head(func(h *model.RequestHead) {
			h.GenerateRequestID = false
		}),
		`"forward_client_cert_details":"ALWAYS_FORWARD_ONLY"`: head(func(h *model.RequestHead) {
			h.DropForwardedClientCert = false
		}),
		`"forward_client_cert_details":"APPEND_FORWARD"`: head(func(*model.RequestHead) {}),
		`"forward_client_cert_details":"SANITIZE"`:       nil,
		`"scheme_header_transformation":{"scheme_to_overwrite":"https"}`: head(func(h *model.RequestHead) {
			h.Scheme = "https"
		}),
		`"scheme_header_transformation":{"match_upstream":true}`: nil,
		`"early_header_mutation_extensions":[{"name":"e","typed_config":{"@type":"type.googleapis.com/envoy.extensions.http.early_header_mutation.header_mutation.v3.HeaderMutation","mutations":[{"remove":"X-A"},{"append":{"header":{"key":"X-B","value":"%REQ(X-A)%"},"append_action":"OVERWRITE_IF_EXISTS_OR_ADD"}},{"remove":"X-B"}]}},{"name":"e","typed_config":{"@type":"type.googleapis.com/envoy.extensions.http.early_header_mutation.header_mutation.v3.HeaderMutation","mutations":[{"append":{"header":{"key":"X-C","value":"1"},"append_action":"ADD_IF_ABSENT"}}]}}]`: head(func(h *model.RequestHead) {
			h.EarlyHeaders = []model.HeaderOps{
				{Remove: []string{"X-A"}, Set: map[string]string{"X-B": "${http_x_a}"}},
				{Remove: []string{"X-B"}},
				{Add: []model.HeaderValue{{Name: "X-C", Value: "1", When: model.HeaderAbsent}}},
			}
		}),
		`"early_header_mutation_extensions":[]`: nil,
		`"http_protocol_options":{"allow_chunked_length":true}`: head(func(h *model.RequestHead) {
			h.AllowChunkedLength = true
		}),
		`"http_protocol_options":{"accept_http_10":true,"allow_absolute_url":true},"upgrade_configs":[{"upgrade_type":"foo"}],"codec_type":"AUTO"`: nil,
		`"request_headers_timeout":"5s"`: head(func(h *model.RequestHead) {
			h.Timeout = "5s"
		}),
		`"common_http_protocol_options":{"headers_with_underscores_action":"DROP_HEADER"}`: head(func(h *model.RequestHead) {
			h.Underscores = false
		}),
		`"common_http_protocol_options":{"headers_with_underscores_action":"REJECT_REQUEST"}`: head(func(h *model.RequestHead) {
			h.Underscores, h.IgnoreInvalidHeaders = false, new(bool)
		}),
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		if got := b.envoyFilters(g, svc, 80).head; !reflect.DeepEqual(got, want) || len(b.efProblems) != 0 {
			t.Errorf("%s: head = %+v, problems %v", conf, got, b.efProblems)
		}
	}

	for conf, want := range map[string]string{
		`"server_name":"x"`:           "",
		`"stream_idle_timeout":"90s"`: "1m30s",
		`"stream_idle_timeout":"0s"`:  longestTimeout.String(),
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		if got := b.envoyFilters(g, svc, 80).streamIdle; got != want || len(b.efProblems) != 0 {
			t.Errorf("%s: idle = %q, problems %v", conf, got, b.efProblems)
		}
	}

	b, g, svc = envoyBuilder(t, hcmPatch("MERGE", `"always_set_request_id_in_response":true,"preserve_external_request_id":true`))
	r = b.envoyFilters(g, svc, 80)
	if len(r.policies) != 1 || len(b.efProblems) != 0 {
		t.Fatalf("policies %v, problems %v", r.policies, b.efProblems)
	}
	if o := b.policies[r.policies[0]].Spec.Headers.Response; o.Set["X-Request-Id"] != "$http_x_request_id" || !o.Always {
		t.Errorf("response = %+v", o)
	}

	upstream := map[string]string{"Server": "$upstream_http_server"}
	via := []model.HeaderValue{{Name: "Via", Value: "1.1 wp"}}
	for conf, want := range map[string]model.HeadersPolicy{
		`"server_header_transformation":"PASS_THROUGH","server_name":"x"`: {Response: model.HeaderOps{Always: true, Set: upstream}},
		`"server_header_transformation":"APPEND_IF_ABSENT","server_name":"x"`: {Response: model.HeaderOps{Always: true, Set: upstream,
			Add: []model.HeaderValue{{Name: "Server", Value: "x", When: "absent"}}}},
		`"append_x_forwarded_port":true`: {
			Request:  model.HeaderOps{Add: []model.HeaderValue{{Name: "X-Forwarded-Port", Value: "80", When: "absent"}}},
			Response: model.HeaderOps{Always: true}},
		`"use_remote_address":true,"xff_num_trusted_hops":1,"skip_xff_append":true,"append_x_forwarded_port":true`: {
			Request:  model.HeaderOps{Add: []model.HeaderValue{{Name: "X-Forwarded-Port", Value: "80", When: "absent"}}},
			Response: model.HeaderOps{Always: true}},
		`"via":"1.1 wp"`: {Request: model.HeaderOps{Add: via}, Response: model.HeaderOps{Always: true, Add: via}},
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		r := b.envoyFilters(g, svc, 80)
		if len(r.policies) != 1 || len(b.efProblems) != 0 {
			t.Errorf("%s: policies %v, problems %v", conf, r.policies, b.efProblems)
			continue
		}
		if got := b.policies[r.policies[0]].Spec.Headers; !reflect.DeepEqual(*got, want) {
			t.Errorf("%s: %+v", conf, *got)
		}
		checkPolicies(t, b)
	}

	appended := []model.HeaderValue{{Name: "X-Forwarded-For", Value: "$proxy_protocol_addr", When: "absent"},
		{Name: "X-Forwarded-For", Value: "$http_x_forwarded_for,$proxy_protocol_addr", When: "present"}}
	xff := func(conf string) string {
		return `"original_ip_detection_extensions":[{"name":"xff","typed_config":{"@type":"type.googleapis.com/` + xffDetectionType + `"` + conf + `}}]`
	}
	for _, c := range []struct {
		conf string
		hop  uint32
		from []string
		set  map[string]string
		add  []model.HeaderValue
	}{
		{conf: `"use_remote_address":true`, set: map[string]string{"X-Forwarded-Proto": "$scheme"}, add: appended},
		{conf: `"use_remote_address":true,"append_x_forwarded_port":true,"skip_xff_append":true`,
			set: map[string]string{"X-Forwarded-Proto": "$scheme", "X-Forwarded-Port": "80"}},
		{conf: `"use_remote_address":true,"xff_num_trusted_hops":2`, hop: 2, add: appended},
		{conf: `"use_remote_address":false,"xff_num_trusted_hops":2`, hop: 3},
		{conf: xff(`,"xff_num_trusted_hops":1`), hop: 2},
		{conf: xff(`,"skip_xff_append":false,"xff_trusted_cidrs":{"cidrs":[{"address_prefix":"10.1.0.0","prefix_len":8},{"address_prefix":"fd00::","prefix_len":8}]}`),
			from: []string{"10.0.0.0/8", "fd00::/8"}, add: appended},
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", c.conf))
		r := b.envoyFilters(g, svc, 80)
		if len(b.efProblems) != 0 {
			t.Errorf("%s: problems %v", c.conf, b.efProblems)
		}
		client, ops := envoyIdentity{}.client(), model.HeaderOps{}
		for _, id := range r.policies {
			if p := b.policies[id].Spec; p.RealIP != nil {
				client = p.RealIP
			} else {
				ops = p.Headers.Request
			}
		}
		if client.ForwardedHop != c.hop || !slices.Equal(client.ForwardedFrom, c.from) {
			t.Errorf("%s: client %+v", c.conf, *client)
		}
		if !maps.Equal(ops.Set, c.set) || !slices.Equal(ops.Add, c.add) {
			t.Errorf("%s: request %+v", c.conf, ops)
		}
		checkPolicies(t, b)
	}

	for want, patch := range map[string]string{
		"cannot be mixed":                  hcmPatch("MERGE", xff("")+`,"use_remote_address":true`),
		"only one of xff_num":              hcmPatch("MERGE", xff(`,"xff_num_trusted_hops":1,"xff_trusted_cidrs":{}`)),
		"prefix length":                    hcmPatch("MERGE", xff(`,"xff_trusted_cidrs":{"cidrs":[{"address_prefix":"10.0.0.0","prefix_len":33}]}`)),
		"\"a.B\" is not supported":         hcmPatch("MERGE", `"original_ip_detection_extensions":[{"typed_config":{"@type":"type.googleapis.com/a.B"}}]`),
		"operation REMOVE":                 hcmPatch("REMOVE", `"server_name":"x"`),
		"needs a server_name":              hcmPatch("MERGE", `"server_header_transformation":"APPEND_IF_ABSENT"`),
		"transformation X is":              hcmPatch("MERGE", `"server_header_transformation":"X"`),
		"max_headers_count 0":              hcmPatch("MERGE", `"common_http_protocol_options":{"max_headers_count":0}`),
		"max_request_headers_kb":           hcmPatch("MERGE", `"max_request_headers_kb":9000`),
		"path_with_escaped_slashes_action": hcmPatch("MERGE", `"path_with_escaped_slashes_action":"DROP"`),
		"only one of strip_":               hcmPatch("MERGE", `"strip_matching_host_port":true,"strip_any_host_port":true`),
		"request_timeout \"-1s\"":          hcmPatch("MERGE", `"request_timeout":"-1s"`),
		"stream_idle_timeout":              hcmPatch("MERGE", `"stream_idle_timeout":"-1s"`),
		"max_stream_duration":              hcmPatch("MERGE", `"common_http_protocol_options":{"max_stream_duration":"-5s"}`),
		"max_connection_duratio":           hcmPatch("MERGE", `"common_http_protocol_options":{"max_connection_duration":"0s"}`),
		"network filter":                   strings.Replace(hcmPatch("MERGE", `"server_name":"x"`), hcmType, "a.B", 1),
	} {
		b, g, svc := envoyBuilder(t, patch)
		if r := b.envoyFilters(g, svc, 80); len(r.policies) != 0 || r.http.KeepaliveTime != "" || !strings.Contains(b.efProblems["shop/f"], want) {
			t.Errorf("want %q: policies %v, problems %v", want, r.policies, b.efProblems)
		}
	}
}

func TestEnvoyRBAC(t *testing.T) {
	const anyone = `"principals":[{"any":true}]`
	rules := func(action, policy string) string {
		return `,"rules":{"action":"` + action + `","policies":{"p":{` + policy + `}}}`
	}
	perm := func(p string) string { return rules("DENY", `"permissions":[`+p+`],`+anyone) }
	for _, c := range []struct {
		name, conf  string
		allow, deny []string
		problem     string
	}{
		{"path", perm(`{"urlPath":{"path":{"prefix":"/a.b"}}}`), nil,
			[]string{`(auth.request_path.matches("^(?:(?s)/a\\.b.*)$")) && (true)`}, ""},
		{"and, not", perm(`{"and_rules":{"rules":[{"destination_port":80},{"not_rule":{"header":{"name":"X-A","present_match":true}}}]}}`), nil,
			[]string{`((auth.destination_port == 80 && !(("x-a" in request.headers)))) && (true)`}, ""},
		{"inverted", perm(`{"header":{"name":"x-a","string_match":{"exact":"1"},"invert_match":true}}`), nil,
			[]string{`(("x-a" in request.headers && !(request.headers["x-a"].matches("^(?:(?s)1)$")))) && (true)`}, ""},
		{"identity", rules("ALLOW", `"permissions":[{"any":true}],"principals":[{"filter_state":{"key":"io.istio.peer_principal","string_match":{"suffix":"/sa/a"}}},
			{"remote_ip":{"address_prefix":"10.1.2.3","prefix_len":8}}]`),
			[]string{`(true) && ((auth.principal != "" && auth.principal.matches("^(?:(?s).*/sa/a)$")) || (request.remote_addr != "" && cidr("10.0.0.0/8").containsIP(ip(request.remote_addr))))`}, nil, ""},
		{"nothing allowed", `,"rules":{}`, []string{"false"}, nil, ""},
		{"no rules", `,"shadow_rules":{"action":"DENY"}`, nil, nil, ""},
		{"log", rules("LOG", `"permissions":[{"any":true}],`+anyone), nil, nil, ""},
		{"matcher", `,"matcher":{}`, nil, []string{"true"}, "matcher not supported"},
		{"metadata", perm(`{"metadata":{}}`), nil, []string{"true"}, "metadata is not supported"},
		{"condition", rules("ALLOW", `"permissions":[{"any":true}],`+anyone+`,"condition":{}`), nil, []string{"true"}, "condition not supported"},
		{"no principals", rules("ALLOW", `"permissions":[{"any":true}]`), nil, []string{"true"}, "principals: a list is empty"},
		{"regex", perm(`{"url_path":{"path":{"safe_regex":{"regex":"("}}}}`), nil, []string{"true"}, "is not valid"},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(rbacFilterType, c.conf))
		var allow, deny []string
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			z := b.policies[id].Spec.Authorization
			allow, deny = append(allow, z.Allow...), append(deny, z.Deny...)
		}
		if !slices.Equal(allow, c.allow) || !slices.Equal(deny, c.deny) {
			t.Errorf("%s: allow %q, deny %q", c.name, allow, deny)
		}
		if got := b.efProblems["shop/f"]; !strings.Contains(got, c.problem) || (c.problem == "") != (got == "") {
			t.Errorf("%s: problems %q", c.name, got)
		}
	}
}

func TestEnvoyJWT(t *testing.T) {
	const (
		one = `"one":{"issuer":"a","remote_jwks":{"http_uri":{"uri":"https://a.example/jwks","cluster":"x","timeout":"5s"}},"fromHeaders":[{"name":"x-t","valuePrefix":"T "}],"payload_in_metadata":"p"}`
		two = `"two":{"issuer":"b","audiences":["w"],"forward":true,"clock_skew_seconds":5,"remote_jwks":{"http_uri":{"uri":"https://b.example/jwks"},"cache_duration":"60s"}}`
	)
	conf := func(requires string) string {
		return `,"providers":{` + one + `,` + two + `},"rules":[{"match":{"prefix":"/"},"requires":` + requires + `}]`
	}
	for _, c := range []struct {
		name, conf string
		// Issuers, each with "!" when required.
		want      string
		preflight bool
		problem   string
	}{
		{"one", conf(`{"provider_name":"one"}`), "a!", true, ""},
		{"bypass", conf(`{"provider_name":"one"}`) + `,"bypass_cors_preflight":true`, "a!", false, ""},
		{"all", conf(`{"requires_all":{"requirements":[{"provider_name":"one"},{"provider_name":"two"}]}}`), "a! b!", true, ""},
		{"any or none", conf(`{"requires_any":{"requirements":[{"provider_name":"two"},{"allow_missing":{}}]}}`), "b", false, ""},
		{"allow missing", conf(`{"allow_missing":{}}`), "a b", false, ""},
		{"named", `,"providers":{` + one + `},"requirement_map":{"r":{"provider_name":"one"}},"rules":[{"match":{"prefix":"/"},"requirement_name":"r"}]`, "a!", true, ""},
		{"names", strings.NewReplacer(`"one"`, `"myOne"`, `"r"`, `"needOne"`).Replace(
			`,"providers":{` + one + `},"requirementMap":{"r":{"providerName":"one"}},"rules":[{"match":{"prefix":"/"},"requirementName":"r"}]`), "a!", true, ""},
		{"no rules", `,"providers":{` + one + `}`, "", false, ""},
		{"either", conf(`{"requires_any":{"requirements":[{"provider_name":"one"},{"provider_name":"two"}]}}`), "deny", false, "needs allow_missing"},
		{"failed", conf(`{"allow_missing_or_failed":{}}`), "deny", false, "allow_missing_or_failed] is not supported"},
		{"unknown", conf(`{"provider_name":"three"}`), "deny", false, "there is no provider three"},
		{"path", strings.Replace(conf(`{"provider_name":"one"}`), `"prefix":"/"`, `"prefix":"/a"`, 1), "deny", false, "only one rule"},
		{"subjects", strings.Replace(conf(`{"provider_name":"one"}`), `"issuer":"a"`, `"issuer":"a","subjects":{}`, 1), "deny", false, "subjects not supported"},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(jwtFilterType, c.conf))
		var got []string
		preflight := false
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			p := b.policies[id].Spec
			if z := p.Authorization; z != nil {
				if preflight = z.Deny[0] == preflightExpr; !preflight {
					got = append(got, "deny")
				}
				continue
			}
			for _, r := range p.JWT.Rules {
				if r.Required {
					r.Issuer += "!"
				}
				got = append(got, r.Issuer)
			}
		}
		if strings.Join(got, " ") != c.want || preflight != c.preflight {
			t.Errorf("%s: %v, preflight %t", c.name, got, preflight)
		}
		if got := b.efProblems["shop/f"]; !strings.Contains(got, c.problem) || (c.problem == "") != (got == "") {
			t.Errorf("%s: problems %q", c.name, got)
		}
	}
	r, _, err := envoyJWT(map[string]any{})
	if r != nil || err != nil {
		t.Errorf("empty: %v, %v", r, err)
	}
}

func TestSnakeKeys(t *testing.T) {
	var got, want any
	for v, s := range map[*any]string{
		&got: `{"aB":[{"cD":1}],"keyValues":{"POD_NAME":"x"},"providers":{"myOne":{"fromHeaders":2}},
			"configuration":{"@type":"type.googleapis.com/google.protobuf.Struct","value":{"myKey":3}}}`,
		&want: `{"a_b":[{"c_d":1}],"key_values":{"POD_NAME":"x"},"providers":{"myOne":{"from_headers":2}},
			"configuration":{"@type":"type.googleapis.com/google.protobuf.Struct","value":{"myKey":3}}}`,
	} {
		if err := json.Unmarshal([]byte(s), v); err != nil {
			t.Fatal(err)
		}
	}
	if got = snakeKeys(got); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestEnvoyWasm(t *testing.T) {
	sha := strings.Repeat("b", 64)
	wasm := func(more string) string {
		return envoyHTTPFilter(wasmFilterType, `,"config":{"root_id":"r"`+more+`,"vm_config":{"runtime":"envoy.wasm.runtime.v8",
			"code":{"remote":{"http_uri":{"uri":"https://a.example/p.wasm","cluster":"x","timeout":"5s"},"sha256":"`+sha+`"}},
			"environment_variables":{"host_env_keys":["POD_NAME","PROXELO_NODE_TOKEN"],"key_values":{"MODE":"on"}}}}`)
	}
	lua := envoyHTTPFilter(luaFilterType, `,"inline_code":"function envoy_on_request(h) end"`)
	const conf = `,"configuration":{"@type":"type.googleapis.com/google.protobuf.Struct","value":{"myKey":"outbound|80||api.shop.svc.cluster.local"}}`
	b, g, svc := envoyBuilder(t, wasm(conf), lua)
	b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
	uids := map[string]bool{}
	b.wasmModule = func(p *wasmPlugin, w model.WasmPolicy) (*model.WasmPolicy, error) {
		if p.Spec.URL != "https://a.example/p.wasm" || p.Spec.SHA256 != sha {
			t.Errorf("module %+v", p.Spec)
		}
		uids[p.Metadata.UID] = true
		w.Module = sha
		return &w, nil
	}
	var got []*model.WasmPolicy
	for _, id := range b.envoyFilters(g, svc, 80).policies {
		got = append(got, b.policies[id].Spec.Wasm)
	}
	// Each goes before the router, so in the order of the patches.
	if len(got) != 2 || got[0] == nil || got[1] == nil || got[0].Module != sha || got[1].Module == sha {
		t.Fatalf("policies = %+v, problems %v", got, b.efProblems)
	}
	w := got[0]
	if w.PluginName != "r" || w.Configuration != `{"myKey":"outbound|80||api.shop.svc.cluster.local"}` || w.FailOpen ||
		!reflect.DeepEqual(w.Env, map[string]string{"MODE": "on"}) || !slices.Equal(w.HostEnv, []string{"POD_NAME"}) || len(w.Upstreams) != 1 {
		t.Errorf("policy = %+v", w)
	}
	if p := b.efProblems["shop/f"]; !strings.Contains(p, "PROXELO_NODE_TOKEN") || len(b.wasmProblems) != 0 {
		t.Errorf("problems = %q, %v", p, b.wasmProblems)
	}

	b, g, svc = envoyBuilder(t, wasm(""), wasm(""))
	uids = map[string]bool{}
	b.wasmModule = func(p *wasmPlugin, _ model.WasmPolicy) (*model.WasmPolicy, error) {
		uids[p.Metadata.UID] = true
		return nil, errFetching
	}
	b.envoyFilters(g, svc, 80)
	if len(uids) != 2 {
		t.Errorf("two filters share a module: %v", uids)
	}

	for name, c := range map[string]struct {
		patch, problem string
		deny           bool
	}{
		"fetching":       {wasm(""), "being fetched", true},
		"fetching, open": {wasm(`,"failure_policy":"FAIL_OPEN"`), "being fetched", false},
		"local":          {strings.Replace(wasm(""), `"remote"`, `"local"`, 1), "local not supported", true},
		"local, open":    {strings.Replace(wasm(`,"fail_open":true`), `"remote"`, `"local"`, 1), "local not supported", false},
		"built in":       {strings.Replace(wasm(""), "runtime.v8", "runtime.null", 1), "built into Envoy", true},
		"configuration":  {wasm(`,"configuration":{"@type":"a/b.C"}`), "b.C is not supported", true},
	} {
		b, g, svc := envoyBuilder(t, c.patch)
		b.wasmModule = func(*wasmPlugin, model.WasmPolicy) (*model.WasmPolicy, error) { return nil, errFetching }
		deny := false
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			z := b.policies[id].Spec.Authorization
			deny = deny || z != nil && slices.Equal(z.Deny, []string{"true"})
		}
		if deny != c.deny || !strings.Contains(b.efProblems["shop/f"], c.problem) {
			t.Errorf("%s: deny %t, problems %v", name, deny, b.efProblems)
		}
	}
}

func TestEnvoyTranscoder(t *testing.T) {
	opts := &descriptorpb.MethodOptions{}
	proto.SetExtension(opts, annotations.E_Http, &annotations.HttpRule{Pattern: &annotations.HttpRule_Get{Get: "/v1/c"}})
	file := protodesc.ToFileDescriptorProto(annotations.File_google_api_annotations_proto)
	set, err := proto.Marshal(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{
		protodesc.ToFileDescriptorProto(descriptorpb.File_google_protobuf_descriptor_proto),
		protodesc.ToFileDescriptorProto(annotations.File_google_api_http_proto), file,
		{
			Name: proto.String("a.proto"), Package: proto.String("a"), Syntax: proto.String("proto3"),
			Dependency:  []string{"google/api/annotations.proto"},
			MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String("M")}},
			Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("B"), Method: []*descriptorpb.MethodDescriptorProto{{
				Name: proto.String("C"), InputType: proto.String(".a.M"), OutputType: proto.String(".a.M"), Options: opts,
			}}}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	bin := base64.StdEncoding.EncodeToString(set)
	base := `,"proto_descriptor_bin":"` + bin + `","services":["a.B"]`
	for _, c := range []struct {
		conf    string
		want    *model.GrpcTranscoder
		problem string
	}{
		{base, &model.GrpcTranscoder{PassUnmatched: true, OmitDefaults: true, Stream: "array", PlainErrors: true, StrictQuery: true}, ""},
		{base + `,"convertGrpcStatus":true,"ignoredQueryParameters":["key"],"autoMapping":true,"matchIncomingRequestRoute":true,
			"printOptions":{"alwaysPrintPrimitiveFields":true,"alwaysPrintEnumsAsInts":true,"preserveProtoFieldNames":true,"streamNewlineDelimited":true,"addWhitespace":true},
			"requestValidationOptions":{"rejectUnknownMethod":true,"rejectUnknownQueryParameters":true}`,
			&model.GrpcTranscoder{EnumsAsInts: true, ProtoNames: true, Stream: "lines", StrictQuery: true, IgnoredQuery: []string{"key"}, AutoMapping: true}, ""},
		{base + `,"ignoreUnknownQueryParameters":true,"printOptions":{"streamNewlineDelimited":true,"streamSseStyleDelimited":true}`,
			&model.GrpcTranscoder{PassUnmatched: true, OmitDefaults: true, Stream: "events", PlainErrors: true}, ""},
		{base + `,"requestValidationOptions":{"rejectUnknownMethod":true}`, nil, "must be the same"},
		{base + `,"captureUnknownQueryParameters":true`, nil, "capture_unknown_query_parameters not supported"},
		{`,"proto_descriptor":"/etc/x.pb","services":["a.B"]`, nil, "proto_descriptor not supported"},
		{`,"proto_descriptor_bin":"` + bin + `","services":["a.X"]`, nil, "no service"},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(transcoderType, c.conf))
		got := b.envoyFilters(g, svc, 80).transcoder
		if c.want != nil {
			c.want.Descriptors, c.want.Services = bin, []string{"a.B"}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%.80s: got %+v, want %+v", strings.TrimPrefix(c.conf, base), got, c.want)
		}
		if p := b.efProblems["shop/f"]; !strings.Contains(p, c.problem) || c.problem == "" && p != "" {
			t.Errorf("%.80s: problem %q, want %q", strings.TrimPrefix(c.conf, base), p, c.problem)
		}
	}
}

// Only gRPC routes get the site's transcoder.
func TestSiteLimitsRequests(t *testing.T) {
	b, g, svc := envoyBuilder(t, hcmPatch("MERGE", `"common_http_protocol_options":{"max_stream_duration":"5s"}`))
	got := b.envoyFilters(g, svc, 80)
	if got.streamMax != "5s" || len(b.efProblems) != 0 {
		t.Fatalf("limit %q, problems %v", got.streamMax, b.efProblems)
	}
	for own, want := range map[string]string{"": "5s", "0s": "5s", "3s": "3s", "1m": "5s"} {
		s := &siteBuild{longest: got.streamMax, site: &model.Site{Spec: model.SiteSpec{RequestHead: &model.RequestHead{RequestTimeout: own}}}}
		shared := &model.ProxyAction{Timeouts: model.ProxyTimeouts{Request: own}}
		a := model.Action{Type: model.ActionProxy, Proxy: shared}
		s.limitRequests(&a)
		if a.Proxy.Timeouts.Request != want || s.site.Spec.RequestHead.RequestTimeout != want || shared.Timeouts.Request != own {
			t.Errorf("%q: action %+v, head %+v, shared %+v", own, a.Proxy.Timeouts, s.site.Spec.RequestHead, shared.Timeouts)
		}
	}
}

func TestSiteTranscoder(t *testing.T) {
	s := &siteBuild{transcoder: &model.GrpcTranscoder{}}
	grpc := &model.GrpcAction{}
	a := model.Action{Type: model.ActionGrpc, Grpc: grpc}
	s.transcode(&a)
	if a.Grpc.Transcoder != s.transcoder || grpc.Transcoder != nil {
		t.Errorf("action %+v, shared %+v", a.Grpc, grpc)
	}
	a = model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{}}
	s.transcode(&a)
	if a.Grpc != nil {
		t.Errorf("proxy action %+v", a)
	}
}

// The scripts of csrf, api_key_auth and health_check, or why there are none.
func TestEnvoyFilterScripts(t *testing.T) {
	for _, c := range []struct{ name, typ, conf, want, problem string }{
		{"csrf", csrfFilterType, `,"filter_enabled":` + allRequests + `,"additional_origins":[{"suffix":".example.com"}]`, `string.sub(origin, -12) == ".example.com"`, ""},
		{"csrf off", csrfFilterType, `,"filter_enabled":{"default_value":{"numerator":0}}`, "", ""},
		{"csrf unknown", csrfFilterType, `,"additional_origins":[{"custom":{}}]`, "deny", "additional_origins"},
		{"keys", apiKeyType, `,"credentials":[{"key":"k\"1","client":"one"}],"key_sources":[{"header":"Authorization"},{"query":"key"}]`, `["k\0341"] = "one"`, ""},
		{"keys without a source", apiKeyType, `,"credentials":[{"key":"k","client":"one"}]`, "deny", "key_sources is empty"},
		{"keys twice", apiKeyType, `,"credentials":[{"key":"k","client":"a"},{"key":"k","client":"b"}],"key_sources":[{"query":"key"}]`, "deny", "given twice"},
		{"health", healthFilterType, `,"pass_through_mode":false,"headers":[{"name":":path","string_match":{"exact":"/healthz"}}]`, `hs:get(":path") == "/healthz"`, ""},
		{"health passes", healthFilterType, `,"pass_through_mode":true`, "", ""},
		{"metadata", toMetadataType, `,"request_rules":[{"header":"X-Id","on_header_present":{"key":"id","regex_value_rewrite":{"pattern":{"regex":"^(a+)$"},"substitution":"\\1$"}},"remove":true}]`,
			`{name = "x-id", cookie = false, remove = true, present = {ns = "envoy.filters.http.header_to_metadata", key = "id", value = "", number = false, base64 = false, regex = "^(a+)$", to = "${1}$$"}}`, ""},
		{"metadata without rules", toMetadataType, `,"stat_prefix":"a"`, "", ""},
		{"metadata without a value", toMetadataType, `,"request_rules":[{"header":"a","on_header_missing":{"key":"k"}}]`, "", "on_header_missing needs a value"},
		{"metadata of protobuf", toMetadataType, `,"request_rules":[{"header":"a","on_header_present":{"key":"k","type":"PROTOBUF_VALUE"}}]`, "", "PROTOBUF_VALUE"},
		{"metadata group", toMetadataType, `,"request_rules":[{"header":"a","on_header_present":{"key":"k","regex_value_rewrite":{"pattern":{"regex":"a"},"substitution":"\\1"}}}]`, "", "substitution"},
		{"set metadata", setMetadataType, `,"metadata_namespace":"a","value":{"k":1},"metadata":[{"metadata_namespace":"b","value":{"x":["y"]}}]`,
			`setMetadata("[{\034ns\034:\034a\034,\034overwrite\034:true,\034value\034:{\034k\034:1}},{\034ns\034:\034b\034,\034overwrite\034:false,\034value\034:{\034x\034:[\034y\034]}}]")`, ""},
		{"set nothing", setMetadataType, ``, "", ""},
		{"set typed", setMetadataType, `,"metadata":[{"metadata_namespace":"b","typed_value":{}}]`, "", "typed_value"},
		{"json", jsonMetadataType, `,"response_rules":{"rules":[{"selectors":[{"key":"a"}],"on_present":{"key":"k","type":"STRING"},"on_error":{"key":"k","value":null}}],"allow_empty_content_type":true,"allow_content_types_regex":{"regex":"a|b"}}`,
			"local allowed = true\n  if t ~= \"\" then allowed = t == \"application/json\" or regexFullMatch(t, \"^(?:a|b)$\") end", ""},
		{"json null", jsonMetadataType, `,"request_rules":{"rules":[{"selectors":[{"key":"a"}],"on_missing":{"key":"k","value":null}}]}`, `\034value\034:null`, ""},
		{"json without a value", jsonMetadataType, `,"request_rules":{"rules":[{"selectors":[{"key":"a"}],"on_missing":{"key":"k"}}]}`, "", "on_missing needs a value"},
		{"json without selectors", jsonMetadataType, `,"request_rules":{"rules":[{"on_present":{"key":"k"}}]}`, "", "needs selectors"},
		{"cdn", cdnLoopType, `,"cdn_id":"cdn.example:80","max_allowed_occurrences":2`, `local id, max = "cdn.example:80", 2`, ""},
		{"cdn id", cdnLoopType, `,"cdn_id":"a b"`, "", "cdn_id"},
		{"tags", ipTaggingType, `,"ip_tags":[{"ip_tag_name":"a","ip_list":[{"address_prefix":"10.1.2.3","prefix_len":8}]}],"ip_tag_header":{"header":"X-Tags"}`,
			`[\03410.0.0.0/8\034]}]"), "x-tags", false, true`, ""},
		{"tags of internal requests", ipTaggingType, `,"request_type":"INTERNAL","ip_tags":[{"ip_tag_name":"a"}]`, "", "request_type INTERNAL"},
		{"tags with a bad prefix", ipTaggingType, `,"ip_tags":[{"ip_tag_name":"a","ip_list":[{"address_prefix":"10.0.0.0","prefix_len":33}]}]`, "", "prefix"},
		{"health clusters", healthFilterType, `,"pass_through_mode":false,"cluster_min_healthy_percentages":{}`, "", "cluster_min_healthy_percentages"},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(c.typ, c.conf))
		b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
		got := ""
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			if p := b.policies[id].Spec; p.Wasm != nil {
				got = p.Wasm.Configuration
				if _, _, err := envoyLua(map[string]any{"inline_code": got}); err != nil {
					t.Errorf("%s: %v", c.name, err)
				}
			} else {
				got = "deny"
			}
		}
		if !strings.Contains(got, c.want) || (c.want == "") != (got == "") {
			t.Errorf("%s: %s", c.name, got)
		}
		if p := b.efProblems["shop/f"]; !strings.Contains(p, c.problem) || (c.problem == "") != (p == "") {
			t.Errorf("%s: problems %q", c.name, p)
		}
	}
}

func TestEarlyHeadersRefused(t *testing.T) {
	ext := func(typ, conf string) string {
		return `"early_header_mutation_extensions":[{"name":"e","typed_config":{"@type":"x/` + typ + `",` + conf + `}}]`
	}
	set := func(key, value string) string {
		return ext(earlyHeaderType, `"mutations":[{"append":{"header":{"key":"`+key+`","value":"`+value+`"}}}]`)
	}
	for want, conf := range map[string]string{
		"must be a header name":         set(":path", "/x"),
		"is managed by the proxy":       set("Connection", "close"),
		"%RESPONSE_FLAGS% is not":       set("X-A", "%RESPONSE_FLAGS%"),
		`"x.Other" is not supported`:    ext("x.Other", `"mutations":[]`),
		"formatters not supported":      ext(earlyHeaderType, `"formatters":[{}]`),
		"a mutation needs remove or ap": ext(earlyHeaderType, `"mutations":[{}]`),
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		r := b.envoyFilters(g, svc, 80)
		if p := b.efProblems["shop/f"]; r.head != nil || !strings.Contains(p, "early_header_mutation_extensions: ") || !strings.Contains(p, want) {
			t.Errorf("want %q: %+v, problems %v", want, r.head, b.efProblems)
		}
	}
}

func TestConnectionProtocol(t *testing.T) {
	for conf, want := range map[string]model.HTTPSettings{
		`"delayed_close_timeout":"2s"`: {LingeringClose: "on", LingeringTime: "2s", LingeringTimeout: "2s"},
		`"delayed_close_timeout":"0s"`: {LingeringClose: "off"},
		`"http_protocol_options":{"header_key_format":{"stateful_formatter":{"name":"p","typed_config":{"@type":"x/envoy.extensions.http.header_formatters.preserve_case.v3.PreserveCaseFormatterConfig"}}}}`: {},
		`"set_current_client_cert_details":{"uri":true},"http1_safe_max_connection_duration":true`:                                                                                                            {},
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		h := b.envoyFilters(g, svc, 80).http
		got := model.HTTPSettings{LingeringClose: h.LingeringClose, LingeringTime: h.LingeringTime, LingeringTimeout: h.LingeringTimeout}
		if len(b.efProblems) != 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, problems %v", conf, got, b.efProblems)
		}
	}
	for conf, want := range map[string]string{
		`"delayed_close_timeout":"-1s"`:                                          "delayed_close_timeout",
		`"codec_type":"HTTP2"`:                                                   "codec_type HTTP2",
		`"http_protocol_options":{"allow_absolute_url":false}`:                   "allow_absolute_url",
		`"http_protocol_options":{"enable_trailers":true}`:                       "enable_trailers",
		`"http_protocol_options":{"header_key_format":{"proper_case_words":{}}}`: "header_key_format",
		`"upgrade_configs":[{"upgrade_type":"WebSocket"}]`:                       "already",
		`"upgrade_configs":[{"upgrade_type":"foo","filters":[{}]}]`:              "filters",
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		b.envoyFilters(g, svc, 80)
		if p := b.efProblems["shop/f"]; !strings.Contains(p, "http_connection_manager: ") || !strings.Contains(p, want) {
			t.Errorf("%s: want %q, problems %v", conf, want, b.efProblems)
		}
	}
}
