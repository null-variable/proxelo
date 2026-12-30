package main

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func parsed(t *testing.T, s string) (m map[string]any) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMerged(t *testing.T) {
	with := parsed(t, `{"a":2,"o":{"y":2},"l":[2],"s":{"z":1},"e":[]}`)
	got := merged(parsed(t, `{"a":1,"o":{"x":1},"l":[1],"s":"was"}`), with)
	if s := asJSON(got); s != `{"a":2,"e":[],"l":[1,2],"o":{"x":1,"y":2},"s":{"z":1}}` {
		t.Errorf("got %s", s)
	}
	// The configuration serves the next request too.
	merged(merged(map[string]any{}, with), parsed(t, `{"o":{"y":3},"l":[3]}`))
	if s := asJSON(with); s != `{"a":2,"e":[],"l":[2],"o":{"y":2},"s":{"z":1}}` {
		t.Errorf("changed: %s", s)
	}
}

func asJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestSetMetadata(t *testing.T) {
	host := start(t, `
local set = setMetadata('[{"ns":"a","value":{"k":"1"}},{"ns":"a","value":{"k":"2"}},{"ns":"a","overwrite":true,"value":{"j":"3"}}]')
function envoy_on_request(h)
  set()
  local m = h:streamInfo():dynamicMetadata():get("a")
  h:headers():add("x-got", m.k .. m.j)
end`)
	id := host.InitializeHttpContext()
	host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true)
	if got := values(host.GetCurrentRequestHeaders(id), "x-got"); got != "13" {
		t.Errorf("got %q; %v", got, host.GetErrorLogs())
	}
}

func TestJSONToMetadata(t *testing.T) {
	rule := func(typ string) string {
		return `[{"keys":["a","b"],"present":{"ns":"n","key":"k","type":"` + typ + `"},"missing":{"ns":"n","key":"k","value":"missing"},"error":{"ns":"n","key":"k","value":"error"}}]`
	}
	for _, c := range []struct{ rules, body, want string }{
		{rule("STRING"), `{"a":{"b":"v"}}`, "string v"},
		{rule("STRING"), `{"a":{"b":9007199254740993}}`, "string 9007199254740993"},
		{rule("STRING"), `{"a":{"b":1.5}}`, "string 1.500000"},
		{rule("STRING"), `{"a":{"b":true}}`, "string 1"},
		{rule("STRING"), `{"a":{"b":""}}`, "nil nil"},
		{rule("STRING"), `{"a":{"b":"` + strings.Repeat("x", maxValue+1) + `"}}`, "string missing"},
		{rule("NUMBER"), `{"a":{"b":" 12 "}}`, "number 12"},
		{rule("NUMBER"), `{"a":{"b":"inf"}}`, "string missing"},
		{rule("NUMBER"), `{"a":{"b":false}}`, "number 0"},
		{rule(""), `{"a":{"b":true}}`, "boolean true"},
		{rule(""), `{"a":{"b":""}}`, "string "},
		{rule(""), `{"a":{"b":null}}`, "string missing"},
		{rule(""), `{"a":{"b":{}}}`, "string missing"},
		{rule(""), `{"a":[]}`, "string missing"},
		{rule(""), `"text"`, "string missing"},
		{rule(""), `{"a":`, "string error"},
		{rule(""), `{} {}`, "string error"},
		{`[{"keys":["a"],"present":{"ns":"n","key":"k","value":{"x":1}}}]`, `{"a":[]}`, "table table"},
		{`[{"keys":["a"],"present":{"ns":"old","key":"k","preserve":true}}]`, `{"a":1}`, "nil nil kept"},
		{`[{"keys":["a"],"present":{"ns":"old","key":"k"}}]`, `{"a":1}`, "nil nil 1"},
	} {
		t.Run("", func(t *testing.T) {
			host := start(t, `
local apply = jsonToMetadata(`+strconv.Quote(c.rules)+`)
function envoy_on_request(h)
  local m = h:streamInfo():dynamicMetadata()
  m:set("old", "k", "kept")
  apply(h:body():getBytes(0, h:body():length()))
  local v = (m:get("n") or {}).k
  local s = type(v) == "table" and "table" or tostring(v)
  h:headers():add("x-got", type(v) .. " " .. s .. " " .. tostring(m:get("old").k))
end`)
			id := host.InitializeHttpContext()
			host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, false)
			host.CallOnRequestBody(id, []byte(c.body), true)
			want := c.want
			if !strings.Contains(c.rules, "old") {
				want += " kept"
			}
			if got := values(host.GetCurrentRequestHeaders(id), "x-got"); got != want {
				t.Errorf("%.80s: %q, want %q; %v", c.body, got, want, host.GetErrorLogs())
			}
		})
	}
}

func TestCDNLoopCount(t *testing.T) {
	for h, want := range map[string]string{
		"": "0", "cdn": "1", "other, cdn;a=b , ,cdn; c=\"x,cdn\\\"\";d=e": "2", "cdn:80": "0", "[::1]:80,cdn": "1", ",,": "0",
		"cdn cdn": "nil", "cdn;a": "nil", "cdn;a=\"b": "nil", "(": "nil", "cdn:x": "nil", "[::1": "nil",
	} {
		t.Run("", func(t *testing.T) {
			host := start(t, `
function envoy_on_request(h) h:headers():add("x-got", tostring(cdnLoopCount(`+strconv.Quote(h)+`, "cdn"))) end`)
			id := host.InitializeHttpContext()
			host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true)
			if got := values(host.GetCurrentRequestHeaders(id), "x-got"); got != want {
				t.Errorf("%q: %q, want %q; %v", h, got, want, host.GetErrorLogs())
			}
		})
	}
}

func TestIPTagger(t *testing.T) {
	for a, want := range map[string]string{"10.1.2.3:80": "ten,one", "10.2.0.1": "ten", "[fd00::1]:80": "six", "[::ffff:10.2.0.1]:80": "ten", "192.0.2.1:1": ""} {
		t.Run("", func(t *testing.T) {
			host := start(t, `
local tags = ipTagger('[{"name":"ten","prefixes":["10.0.0.0/8"]},{"name":"one","prefixes":["10.1.0.0/16","10.1.2.0/24"]},{"name":"six","prefixes":["fd00::/8"]}]')
function envoy_on_request(h) h:headers():add("x-got", "<" .. tags() .. ">") end`)
			if err := host.SetProperty([]string{"source", "address"}, []byte(a)); err != nil {
				t.Fatal(err)
			}
			id := host.InitializeHttpContext()
			host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true)
			if got := values(host.GetCurrentRequestHeaders(id), "x-got"); got != "<"+want+">" {
				t.Errorf("%s: %q, want %q; %v", a, got, want, host.GetErrorLogs())
			}
		})
	}
}

func TestJSONObject(t *testing.T) {
	for _, c := range []struct{ call, want string }{
		{`jsonObject('{"a":{"b":"x"}}')(false, "a", "b")`, "x"},
		{`jsonObject('{"a":{"b":"x"}}')(true, "a", "b")`, `"x"`},
		{`jsonObject('{"a":[9007199254740993,"<"]}')(false, "a")`, `[9007199254740993,"<"]`},
		{`jsonObject('{"a":null}')(true, "a")`, "nil"},
		{`jsonObject('{"a":1}')(true, "a", "b")`, "nil"},
		{`jsonObject('[1]')`, "nil"},
		{`jsonObject('{} {}')`, "nil"},
		{`jsonObject('null')`, "nil"},
		{`mergeJSON('{"a":{"x":1},"b":2}', '{"a":{"y":1}}')`, `{"a":{"y":1},"b":2}`},
		{`mergeJSON('{}', 'no')`, "nil"},
	} {
		t.Run("", func(t *testing.T) {
			host := start(t, `
function envoy_on_request(h)
  local got = `+c.call+`
  h:headers():add("x-got", tostring(got))
end`)
			id := host.InitializeHttpContext()
			host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true)
			if got := values(host.GetCurrentRequestHeaders(id), "x-got"); got != c.want {
				t.Errorf("%s = %q; %v", c.call, got, host.GetErrorLogs())
			}
		})
	}
}
