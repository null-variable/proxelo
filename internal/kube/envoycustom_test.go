package kube

import (
	"strings"
	"testing"

	lua "github.com/yuin/gopher-lua"
)

// customHost stands in for the Lua module: run gives what a script answers.
const customHost = `
local meta = {}
local function stream(headers)
  local hs = {get = function(_, n) return headers[n] end}
  local dyn = {
    get = function(_, ns) return meta[ns] end,
    set = function(_, ns, k, v) meta[ns] = meta[ns] or {}; meta[ns][k] = v end,
  }
  local info = {dynamicMetadata = function() return dyn end, protocol = function() return "HTTP/1.1" end}
  return {
    headers = function() return hs end,
    streamInfo = function() return info end,
    respond = function(_, out, text) answer = {out, text}; error("responded") end,
  }
end
function run(request, response)
  meta, answer = {}, nil
  envoy_on_request(stream(request))
  local ok, err = pcall(envoy_on_response, stream(response))
  if not answer then return ok and "passed" or tostring(err) end
  local lines = {}
  for k, v in pairs(answer[1]) do
    lines[#lines + 1] = k .. ": " .. (type(v) == "table" and table.concat(v, "|") or v)
  end
  table.sort(lines)
  return table.concat(lines, "\n") .. "\n\n" .. answer[2]
end
`

func TestEnvoyCustomResponse(t *testing.T) {
	input := func(kind, more string) string {
		return `"input":{"name":"i","typed_config":{"@type":"type.googleapis.com/envoy.type.matcher.v3.` + kind + `"` + more + `}}`
	}
	action := func(conf string) string {
		return `{"action":{"name":"a","typed_config":{"@type":"type.googleapis.com/` + localResponseType + `"` + conf + `}}}`
	}
	when := func(in, match, on string) string {
		return `{"predicate":{"single_predicate":{` + in + `,"value_match":` + match + `}},"on_match":` + on + `}`
	}
	list := func(ms ...string) string { return `{"matcher_list":{"matchers":[` + strings.Join(ms, ",") + `]}}` }
	conf := func(m string) string { return `,"custom_response_matcher":` + m }
	class, code := input("HttpResponseStatusCodeClassMatchInput", ""), input("HttpResponseStatusCodeMatchInput", "")
	accept := input("HttpRequestHeaderMatchInput", `,"header_name":"Accept"`)
	kind := input("HttpResponseHeaderMatchInput", `,"header_name":"X-Kind"`)
	text := func(s string) string { return `,"body":{"inline_string":"` + s + `"}` }
	always := func(c string) string { return conf(`{"on_no_match":` + action(c) + `}`) }

	const plain = "content-type: text/plain\n\n"
	for _, c := range []struct{ name, conf, request, response, want string }{
		{"no match", conf(list(when(class, `{"exact":"4xx"}`, action(text("a"))))), "", `[":status"]="200"`, "passed"},
		{"class", conf(list(when(class, `{"exact":"4xx"}`, action(`,"status_code":499`+text("the body"))))), "", `[":status"]="404"`, ":status: 499\n" + plain + "the body"},
		{"first match", conf(list(when(code, `{"prefix":"50"}`, action(text("a"))), when(class, `{"exact":"5xx"}`, action(text("b"))))),
			"", `[":status"]="502"`, ":status: 502\n" + plain + "a"},
		{"a nested matcher without a match goes on",
			conf(list(when(class, `{"exact":"5xx"}`, `{"matcher":`+list(when(accept, `{"contains":"json"}`, action(text("json"))))+`}`), when(class, `{"exact":"5xx"}`, action(text("text"))))),
			`accept="text/html"`, `[":status"]="500"`, ":status: 500\n" + plain + "text"},
		{"request header", conf(list(when(accept, `{"contains":"json"}`, action(text("json"))))), `accept="application/json"`, `[":status"]="500"`, ":status: 500\n" + plain + "json"},
		{"missing header", conf(list(when(kind, `{"prefix":"a"}`, action(text("a"))))), "", `[":status"]="500"`, "passed"},
		{"and, or, not", conf(`{"matcher_list":{"matchers":[{"predicate":{"and_matcher":{"predicate":[
			{"or_matcher":{"predicate":[{"single_predicate":{` + code + `,"value_match":{"exact":"500"}}},{"single_predicate":{` + code + `,"value_match":{"exact":"503"}}}]}},
			{"not_matcher":{"single_predicate":{` + kind + `,"value_match":{"exact":"raw"}}}}]}},"on_match":` + action(text("x")) + `}]}}`),
			"", `[":status"]="503"`, ":status: 503\n" + plain + "x"},
		{"exact map", conf(`{"matcher_tree":{` + kind + `,"exact_match_map":{"map":{"aB":` + action(text("yes")) + `}}}}`), "", `[":status"]="200", ["x-kind"]="aB"`, ":status: 200\n" + plain + "yes"},
		{"longest prefix", conf(`{"matcher_tree":{` + code + `,"prefix_match_map":{"map":{"4":` + action(text("4")) + `,"40":` + action(text("40")) + `}}}}`), "", `[":status"]="404"`, ":status: 404\n" + plain + "40"},
		{"no answer has no type", always(""), "", `[":status"]="404"`, ":status: 404\n\n"},
		{"headers", always(text("a") + `,"response_headers_to_add":[{"header":{"key":"X-A","value":"1"}},{"header":{"key":"x-a","value":"%RESPONSE_CODE%"}},
			{"header":{"key":"x-b","value":"1"},"append_action":"OVERWRITE_IF_EXISTS"},{"header":{"key":"Content-Type","value":"text/html"},"append":false}]`),
			"", `[":status"]="404"`, ":status: 404\ncontent-type: text/html\nx-a: 1|404\n\na"},
		{"text format", always(text("in") + `,"body_format":{"text_format_source":{"inline_string":"100%% %LOCAL_REPLY_BODY% %REQ(X-No?:path)% %RESP(x-kind)% %REQ(x-no)% %PROTOCOL%"}}`),
			`[":path"]="/p"`, `[":status"]="404", ["x-kind"]="k"`, ":status: 404\n" + plain + "100% in /p k - HTTP/1.1"},
		{"json format", always(text(`a \"b\"\n`) + `,"body_format":{"json_format":{"statusCode":"%RESPONSE_CODE%","m":"%LOCAL_REPLY_BODY%","no":"%REQ(x-no)%","s":"code %RESPONSE_CODE%","l":[1,true,null,"<"],"o":{}}}`),
			"", `[":status"]="404"`, ":status: 404\n" + plain + `{"l":[1,true,null,"<"],"m":"a \"b\"\u000a","no":null,"o":{},"s":"code 404","statusCode":404}` + "\n"},
		{"grpc", always(`,"status_code":503` + text("50% é")), `["content-type"]="application/grpc+proto"`, `[":status"]="404"`,
			":status: 200\ncontent-type: application/grpc\ngrpc-message: 50%25 %C3%A9\ngrpc-status: 14\n\n"},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(customResponseType, c.conf))
		b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
		script := ""
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			if w := b.policies[id].Spec.Wasm; w != nil {
				script = w.Configuration
				if w.RequestBody || w.ResponseBody {
					t.Errorf("%s: asks for bodies", c.name)
				}
			}
		}
		if p := b.efProblems["shop/f"]; p != "" || script == "" {
			t.Errorf("%s: problem %q, script %q", c.name, p, script)
			continue
		}
		l := lua.NewState()
		if err := l.DoString(script + customHost + "result = run({" + c.request + "}, {" + c.response + "})"); err != nil {
			t.Errorf("%s: %v\n%s", c.name, err, script)
		} else if got := l.GetGlobal("result").String(); got != c.want {
			t.Errorf("%s: got\n%s\nwant\n%s", c.name, got, c.want)
		}
		l.Close()
	}

	for want, c := range map[string]string{
		"redirect_policy":  conf(`{"on_no_match":{"action":{"name":"a","typed_config":{"@type":"type.googleapis.com/envoy.extensions.http.custom_response.redirect_policy.v3.RedirectPolicy"}}}}`),
		"keep_matching":    conf(`{"on_no_match":{"keep_matching":true}}`),
		"QueryParam":       conf(list(when(input("HttpRequestQueryParamMatchInput", ""), `{"exact":"a"}`, action("")))),
		"header_name":      conf(list(when(input("HttpRequestHeaderMatchInput", ""), `{"exact":"a"}`, action("")))),
		"%DURATION%":       always(`,"body_format":{"text_format":"%DURATION%"}`),
		"stray %":          always(`,"body_format":{"text_format":"5% off"}`),
		"%REQ(a):3%":       always(`,"body_format":{"text_format":"%REQ(a):3%"}`),
		"header x: %REQ%":  always(`,"response_headers_to_add":[{"header":{"key":"x","value":"%REQ(a)%"}}]`),
		`header ":status"`: always(`,"response_headers_to_add":[{"header":{"key":":status","value":"1"}}]`),
		"status_code 101":  always(`,"status_code":101`),
		"filename":         always(`,"body":{"filename":"/a"}`),
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(customResponseType, c))
		if got := b.envoyFilters(g, svc, 80); len(got.policies) != 0 || !strings.Contains(b.efProblems["shop/f"], want) {
			t.Errorf("%s: policies %v, problem %q", want, got.policies, b.efProblems["shop/f"])
		}
	}

	// A route's matcher goes first, and the filter's follows.
	b, g, svc := envoyBuilder(t, envoyHTTPFilter(customResponseType, always(text("filter"))),
		`{"applyTo":"HTTP_ROUTE","patch":{"operation":"MERGE","value":{"typed_per_filter_config":{"c":{"@type":"type.googleapis.com/`+customResponseType+`"`+
			conf(list(when(code, `{"exact":"404"}`, action(text("route")))))+`}}}}}`)
	b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
	for _, id := range b.envoyFilters(g, svc, 80).policies {
		l := lua.NewState()
		defer l.Close()
		if err := l.DoString(b.policies[id].Spec.Wasm.Configuration + customHost + `result = run({}, {[":status"]="404"}) .. run({}, {[":status"]="500"})`); err != nil {
			t.Fatal(err)
		}
		if got := l.GetGlobal("result").String(); !strings.Contains(got, "route") || !strings.HasSuffix(got, "filter") {
			t.Errorf("route and filter: %q", got)
		}
	}
	if p := b.efProblems["shop/f"]; p != "" {
		t.Errorf("route: problem %q", p)
	}
}
