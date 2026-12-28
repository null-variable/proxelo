package main

import (
	"strings"
	"testing"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/proxytest"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"
)

func start(t *testing.T, script string) proxytest.HostEmulator {
	t.Helper()
	host, reset := proxytest.NewHostEmulator(proxytest.NewEmulatorOption().WithVMContext(&vm{}).WithPluginConfiguration([]byte(script)))
	t.Cleanup(reset)
	if s := host.StartPlugin(); s != types.OnPluginStartStatusOK {
		t.Fatalf("start: %v, %v", s, host.GetCriticalLogs())
	}
	return host
}

func values(hs [][2]string, name string) string {
	var out []string
	for _, h := range hs {
		if h[0] == name {
			out = append(out, h[1])
		}
	}
	return strings.Join(out, "|")
}

func TestHeaders(t *testing.T) {
	host := start(t, `
function envoy_on_request(h)
  h:headers():add("x-lua-inbound", "hello world")
  h:headers():replace("x-one", h:headers():get("X-One") .. "!")
  h:headers():remove("x-gone")
  h:headers():remove("x-never")
  local n = 0
  for k, v in pairs(h:headers()) do n = n + 1 end
  for k, v in pairs({a = 1}) do n = n + 100 * v end
  h:headers():add("x-count", tostring(n))
  h:headers():add("x-none", tostring(h:headers():get("nope")))
  h:headers():add("x-libs", tostring(io) .. tostring(os.execute) .. tostring(loadfile) .. type(os.time()))
  h:streamInfo():dynamicMetadata():set("ns", "k", "kept")
end
function envoy_on_response(h)
  h:headers():add("x-back", h:streamInfo():dynamicMetadata():get("ns")["k"] .. h:headers():get(":status"))
end`)
	id := host.InitializeHttpContext()
	if a := host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}, {"x-one", "1"}, {"x-gone", "1"}}, true); a != types.ActionContinue {
		t.Errorf("action = %v", a)
	}
	hs := host.GetCurrentRequestHeaders(id)
	for name, want := range map[string]string{
		"x-lua-inbound": "hello world", "x-one": "1!", "x-gone": "", "x-count": "103", "x-none": "nil", "x-libs": "nilnilnilnumber",
	} {
		if got := values(hs, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	host.CallOnResponseHeaders(id, [][2]string{{":status", "200"}}, false)
	if got := values(host.GetCurrentResponseHeaders(id), "x-back"); got != "kept200" {
		t.Errorf("x-back = %q; %v", got, host.GetErrorLogs())
	}
}

func TestRespond(t *testing.T) {
	host := start(t, `
function envoy_on_request(h)
  pcall(function() h:respond({[":status"] = "403", ["x-why"] = {"a", "b"}}, "no") end)
end`)
	id := host.InitializeHttpContext()
	if a := host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true); a != types.ActionPause {
		t.Errorf("action = %v", a)
	}
	r := host.GetSentLocalResponse(id)
	if r == nil || r.StatusCode != 403 || string(r.Data) != "no" || values(r.Headers, "x-why") != "a|b" {
		t.Errorf("response = %+v", r)
	}
}

func TestBody(t *testing.T) {
	host := start(t, `
function envoy_on_request(h)
  local b = h:body()
  if b == nil then h:headers():add("x-body", "none") return end
  h:headers():add("x-body", b:length() .. b:getBytes(1, 2))
end`)
	id := host.InitializeHttpContext()
	host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, false)
	host.CallOnRequestBody(id, []byte("abcd"), true)
	if got := values(host.GetCurrentRequestHeaders(id), "x-body"); got != "4bc" {
		t.Errorf("x-body = %q; %v", got, host.GetErrorLogs())
	}
	id = host.InitializeHttpContext()
	host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true)
	if got := values(host.GetCurrentRequestHeaders(id), "x-body"); got != "none" {
		t.Errorf("without a body: %q", got)
	}
}

// A failing script lets the request go on, and the next one run.
func TestSetBytes(t *testing.T) {
	host := start(t, `
function envoy_on_request(h)
  h:body():setBytes("longer than it was")
end
function envoy_on_response(h)
  local b = h:body()
  if b == nil then h:headers():add("x-body", "none") return end
  local n = b:setBytes("<" .. b:getBytes(0, b:length()) .. ">")
  h:headers():add("x-body", n .. h:body():getBytes(0, n))
end`)
	id := host.InitializeHttpContext()
	host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, false)
	host.CallOnRequestBody(id, []byte("abcd"), true)
	if got := string(host.GetCurrentRequestBody(id)); got != "longer than it was" {
		t.Errorf("request body = %q; %v", got, host.GetErrorLogs())
	}
	host.CallOnResponseHeaders(id, [][2]string{{":status", "200"}}, false)
	host.CallOnResponseBody(id, []byte("ef"), true)
	if got := string(host.GetCurrentResponseBody(id)); got != "<ef>" {
		t.Errorf("response body = %q; %v", got, host.GetErrorLogs())
	}
	if got := values(host.GetCurrentResponseHeaders(id), "x-body"); got != "4<ef>" {
		t.Errorf("x-body = %q", got)
	}
	id = host.InitializeHttpContext()
	host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true)
	host.CallOnResponseHeaders(id, [][2]string{{":status", "204"}}, true)
	if got := values(host.GetCurrentResponseHeaders(id), "x-body"); got != "none" {
		t.Errorf("without a body: %q", got)
	}
}

func TestError(t *testing.T) {
	host := start(t, `
function envoy_on_request(h)
  if h:headers():get("x-bad") then h:httpCall("c", {}, "", 1) end
  h:headers():add("x-ran", "1")
end`)
	id := host.InitializeHttpContext()
	if a := host.CallOnRequestHeaders(id, [][2]string{{"x-bad", "1"}}, true); a != types.ActionContinue {
		t.Errorf("action = %v", a)
	}
	if logs := strings.Join(host.GetErrorLogs(), " "); !strings.Contains(logs, "must include ':method'") {
		t.Errorf("logs = %q", logs)
	}
	id = host.InitializeHttpContext()
	host.CallOnRequestHeaders(id, [][2]string{{"x", "1"}}, true)
	if values(host.GetCurrentRequestHeaders(id), "x-ran") != "1" {
		t.Error("the next request did not run")
	}
}

func TestBadScript(t *testing.T) {
	host, reset := proxytest.NewHostEmulator(proxytest.NewEmulatorOption().WithVMContext(&vm{}).WithPluginConfiguration([]byte("function (")))
	defer reset()
	if s := host.StartPlugin(); s != types.OnPluginStartStatusFailed {
		t.Errorf("start: %v", s)
	}
}

func TestHTTPCall(t *testing.T) {
	host := start(t, `
local to = {[":method"] = "POST", [":path"] = "/check", [":authority"] = "auth", ["x-two"] = {"a", "b"}}
function envoy_on_request(h)
  local hs, b = h:httpCall("auth", to, "ask", 500)
  h:headers():add("x-first", hs[":status"] .. hs["x-dup"] .. b)
  -- An error after the wait is caught too, and one call may follow another.
  local ok, err = pcall(function(n)
    local hs, b = h:httpCall("auth", to, nil, 500, {return_duplicate_headers = true})
    h:headers():add("x-second", n .. hs["x-dup"][1] .. hs["x-dup"][2] .. #b)
    error("late", 0)
  end, "n")
  h:headers():add("x-caught", tostring(ok) .. err)
  h:httpCall("auth", to, "log", 500, true)
  h:headers():add("x-args", tostring(select(2, pcall(h.httpCall, h, "auth", {}, "", 1))))
end
function envoy_on_response(h)
  local hs, b = h:httpCall("auth", to, "", 500)
  if hs[":status"] == "503" then h:respond({[":status"] = 418}, b) end
end`)
	id := host.InitializeHttpContext()
	if a := host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true); a != types.ActionPause {
		t.Fatalf("action = %v", a)
	}
	last := func(n int) proxytest.HttpCalloutAttribute {
		t.Helper()
		cs := host.GetCalloutAttributesFromContext(id)
		if len(cs) != n {
			t.Fatalf("%d calls, want %d: %v", len(cs), n, host.GetErrorLogs())
		}
		return cs[n-1]
	}
	c := last(1)
	if c.Upstream != "auth" || string(c.Body) != "ask" || values(c.Headers, "x-two") != "a|b" || values(c.Headers, ":path") != "/check" {
		t.Errorf("call = %+v", c)
	}
	answer := [][2]string{{":status", "200"}, {"x-dup", "1"}, {"x-dup", "2"}}
	host.CallOnHttpCallResponse(c.CalloutID, answer, nil, []byte("yes"))
	if a := host.GetCurrentHttpStreamAction(id); a != types.ActionPause {
		t.Errorf("action between the calls = %v", a)
	}
	host.CallOnHttpCallResponse(last(2).CalloutID, answer, nil, []byte("four"))
	if a := host.GetCurrentHttpStreamAction(id); a != types.ActionContinue {
		t.Errorf("action = %v", a)
	}
	hs := host.GetCurrentRequestHeaders(id)
	for name, want := range map[string]string{"x-first": "2002yes", "x-second": "n124", "x-caught": "falselate"} {
		if got := values(hs, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if got := values(hs, "x-args"); !strings.Contains(got, "must include ':method'") {
		t.Errorf("x-args = %q", got)
	}
	if c := last(3); string(c.Body) != "log" {
		t.Errorf("asynchronous call = %+v", c)
	}

	if a := host.CallOnResponseHeaders(id, [][2]string{{":status", "200"}}, true); a != types.ActionPause {
		t.Fatalf("response action = %v", a)
	}
	host.CallOnHttpCallResponse(last(4).CalloutID, nil, nil, nil)
	if r := host.GetSentLocalResponse(id); r == nil || r.StatusCode != 418 || string(r.Data) != "upstream failure" {
		t.Errorf("response = %+v", r)
	}
	if logs := host.GetErrorLogs(); len(logs) != 0 {
		t.Errorf("logs = %v", logs)
	}
}

func TestUnexpectedYield(t *testing.T) {
	host := start(t, `function envoy_on_request(h) coroutine.yield() end`)
	id := host.InitializeHttpContext()
	if a := host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true); a != types.ActionContinue {
		t.Errorf("action = %v", a)
	}
	if logs := host.GetErrorLogs(); len(logs) != 1 || !strings.Contains(logs[0], "unexpected yield") {
		t.Errorf("logs = %v", logs)
	}
}
