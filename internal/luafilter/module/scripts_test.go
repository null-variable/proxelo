package main

import (
	"testing"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/proxytest"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"
)

func TestRegexFullMatch(t *testing.T) {
	host, reset := proxytest.NewHostEmulator(proxytest.NewEmulatorOption().WithVMContext(&vm{}).WithPluginConfiguration([]byte(`
function envoy_on_request(h)
  local v = h:headers():get("x-v")
  h:headers():add("x-got", tostring(regexFullMatch(v, "^(?:a+b)$")) .. tostring(pcall(regexFullMatch, v, "(")))
end`)))
	defer reset()
	if s := host.StartPlugin(); s != types.OnPluginStartStatusOK {
		t.Fatalf("start: %v, %v", s, host.GetCriticalLogs())
	}
	for v, want := range map[string]string{"aab": "truefalse", "aabc": "falsefalse"} {
		id := host.InitializeHttpContext()
		host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}, {"x-v", v}}, true)
		if got := values(host.GetCurrentRequestHeaders(id), "x-got"); got != want {
			t.Errorf("%s: %q, want %q; %v", v, got, want, host.GetErrorLogs())
		}
	}
}

func TestRegexReplaceAndBase64(t *testing.T) {
	host := start(t, `
function envoy_on_request(h)
  local hs = h:headers()
  hs:add("x-got", regexReplace("/a/b", "^/([^/]+)/(.*)$", "${2}-${1}$$") .. regexReplace("no", "x", "y"))
  hs:add("x-decoded", tostring(base64Decode("aGk=")) .. tostring(base64Decode("?")))
end`)
	id := host.InitializeHttpContext()
	host.CallOnRequestHeaders(id, [][2]string{{":path", "/"}}, true)
	hs := host.GetCurrentRequestHeaders(id)
	if got := values(hs, "x-got") + " " + values(hs, "x-decoded"); got != "b-a$no hinil" {
		t.Errorf("got %q; %v", got, host.GetErrorLogs())
	}
}
