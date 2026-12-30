package kube

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	lua "github.com/yuin/gopher-lua"
)

// transformHost stands in for the Lua module: run gives the headers and the
// body a script leaves.
const transformHost = `
function run(name, headers, text)
  local hs = {
    get = function(_, n) return headers[string.lower(n)] end,
    add = function(_, n, v) n = string.lower(n); headers[n] = (headers[n] and headers[n] .. "|" or "") .. v end,
    replace = function(_, n, v) headers[string.lower(n)] = v end,
    remove = function(_, n) headers[string.lower(n)] = nil end,
  }
  local b = text and {
    length = function() return #text end,
    getBytes = function() return text end,
    setBytes = function(_, new) text = new end,
  }
  _G[name]({
    headers = function() return hs end,
    body = function() return b end,
    streamInfo = function() return {protocol = function() return "HTTP/1.1" end} end,
  })
  headers["content-type"] = headers["content-type"] ~= "application/json" and headers["content-type"] or nil
  local lines = {}
  for k, v in pairs(headers) do lines[#lines + 1] = k .. "=" .. v end
  table.sort(lines)
  return table.concat(lines, " ") .. " " .. tostring(text)
end
`

// transformJSON is what the module has for these scripts.
func transformJSON(l *lua.LState) {
	object := func(s string) (m map[string]any) {
		_ = json.Unmarshal([]byte(s), &m)
		return m
	}
	l.SetGlobal("jsonObject", l.NewFunction(func(l *lua.LState) int {
		doc := object(l.CheckString(1))
		if doc == nil {
			return 0
		}
		l.Push(l.NewFunction(func(l *lua.LState) int {
			var v any = doc
			for i := 2; i <= l.GetTop(); i++ {
				m, _ := v.(map[string]any)
				v = m[l.CheckString(i)]
			}
			if v == nil {
				return 0
			}
			s, ok := v.(string)
			if !ok || l.ToBool(1) {
				s, _ = plainJSON(v)
			}
			l.Push(lua.LString(s))
			return 1
		}))
		return 1
	}))
	l.SetGlobal("mergeJSON", l.NewFunction(func(l *lua.LState) int {
		a, b := object(l.CheckString(1)), object(l.CheckString(2))
		if b == nil {
			return 0
		}
		maps.Copy(a, b)
		s, _ := plainJSON(a)
		l.Push(lua.LString(s))
		return 1
	}))
}

func TestEnvoyTransform(t *testing.T) {
	request := func(s string) string { return `,"request_transformation":{` + s + `}` }
	response := func(s string) string { return `,"response_transformation":{` + s + `}` }
	body := func(format, more string) string {
		return `"body_transformation":{"body_format":{` + format + `}` + more + `}`
	}
	const isJSON = `["content-type"]="application/json"`
	const user = `{"user":{"id":7,"name":"a\"b"},"n":null}`
	for _, c := range []struct{ name, conf, side, headers, body, want string }{
		{"headers", request(`"headers_mutations":[{"append":{"header":{"key":"X-User","value":"%REQUEST_BODY(user:id)%/%REQUEST_BODY(user:name)%"}}},
			{"append":{"header":{"key":"x-none","value":"%REQUEST_BODY(n)%%REQUEST_BODY(user:no:no)%"}}},{"remove":"x-old"},
			{"append":{"header":{"key":"x-a","value":"2"},"append_action":"ADD_IF_ABSENT"}},{"append":{"header":{"key":"x-b","value":"2"},"append_action":"OVERWRITE_IF_EXISTS"}},
			{"append":{"header":{"key":":path","value":"/%REQ(x-a)%"},"append_action":"OVERWRITE_IF_EXISTS_OR_ADD"}}]`),
			"request", isJSON + `,["x-old"]="1",["x-a"]="1",[":path"]="/"`, user, `:path=/1 x-a=1 x-user=7/a"b ` + user},
		{"merge", request(body(`"json_format":{"id":"%REQUEST_BODY(user:id)%","user":"%REQUEST_BODY(user:name)%","no":"%REQUEST_BODY(no)%","s":"n %REQUEST_BODY(user:id)%"}`, "")),
			"request", isJSON, `{"keep":[1],"user":{"id":7,"name":"a\"b"}}`, ` {"id":7,"keep":[1],"no":null,"s":"n 7","user":"a\"b"}`},
		{"replace", response(body(`"text_format":"%RESPONSE_CODE% %RESPONSE_BODY(a)% %RESPONSE_BODY(b)%","content_type":"text/plain"`, `,"action":"REPLACE"`)),
			"response", isJSON + `,[":status"]="200"`, `{"a":{"x":[1]}}`, `:status=200 content-type=text/plain 200 {"x":[1]} -`},
		{"a new body that is not JSON changes nothing", request(`"headers_mutations":[{"append":{"header":{"key":"x-a","value":"1"}}}],` + body(`"text_format":"no"`, "")),
			"request", isJSON, `{}`, ` {}`},
		{"not an object", request(body(`"text_format":"new"`, `,"action":"REPLACE"`)), "request", isJSON, `[1]`, ` [1]`},
		{"another type", request(body(`"text_format":"new"`, `,"action":"REPLACE"`)), "request", `["content-type"]="text/plain"`, `{}`, `content-type=text/plain {}`},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(transformType, c.conf))
		b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
		script := ""
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			if w := b.policies[id].Spec.Wasm; w != nil {
				script = w.Configuration
				if w.RequestBody != (c.side == "request") || w.ResponseBody != (c.side == "response") {
					t.Errorf("%s: bodies %v, %v", c.name, w.RequestBody, w.ResponseBody)
				}
			}
		}
		if p := b.efProblems["shop/f"]; p != "" || script == "" {
			t.Errorf("%s: problem %q, script %q", c.name, p, script)
			continue
		}
		l := lua.NewState()
		transformJSON(l)
		text, _ := plainJSON(c.body)
		if err := l.DoString(script + transformHost + `result = run("envoy_on_` + c.side + `", {` + c.headers + `}, ` + luaString(c.body) + ")"); err != nil {
			t.Errorf("%s: %v\n%s", c.name, err, script)
		} else if got := l.GetGlobal("result").String(); got != c.want {
			t.Errorf("%s of %s: got\n%s\nwant\n%s", c.name, text, got, c.want)
		}
		l.Close()
	}

	for want, conf := range map[string]string{
		"clear_route_cache":       `,"clear_route_cache":true`,
		"%REQUEST_BODY(a)%":       response(body(`"text_format":"%REQUEST_BODY(a)%"`, "")),
		"%REQUEST_BODY()%":        request(body(`"text_format":"%REQUEST_BODY%"`, "")),
		"%REQ(a)%":                response(body(`"json_format":{"a":"%REQ(a)%"}`, "")),
		"needs a body_format":     request(`"body_transformation":{}`),
		"cannot be removed":       request(`"headers_mutations":[{"remove":":path"}]`),
		"can only be overwritten": request(`"headers_mutations":[{"append":{"header":{"key":":path","value":"/"}}}]`),
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(transformType, conf))
		b.envoyFilters(g, svc, 80)
		if p := b.efProblems["shop/f"]; !strings.Contains(p, "transform: ") || !strings.Contains(p, want) {
			t.Errorf("%s: problem %q", want, p)
		}
	}
}

func TestEnvoyTransformOnRoute(t *testing.T) {
	conf := func(v string) string {
		return `,"request_transformation":{"headers_mutations":[{"append":{"header":{"key":"x-a","value":"` + v + `"}}}]}`
	}
	b, g, svc := envoyBuilder(t, envoyHTTPFilter(transformType, conf("filter"))+
		`,{"applyTo":"HTTP_ROUTE","patch":{"operation":"MERGE","value":{"typed_per_filter_config":{"t":{"@type":"type.googleapis.com/`+transformType+`"`+conf("route")+`}}}}}`)
	b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
	for _, id := range b.envoyFilters(g, svc, 80).policies {
		if w := b.policies[id].Spec.Wasm; w != nil && (!strings.Contains(w.Configuration, "route") || strings.Contains(w.Configuration, "filter")) {
			t.Errorf("script %s", w.Configuration)
		}
	}
	if p := b.efProblems["shop/f"]; p != "" {
		t.Errorf("problem %q", p)
	}
}
