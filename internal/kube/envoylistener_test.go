package kube

import (
	"slices"
	"strings"
	"testing"
)

func TestEnvoyFilterListener(t *testing.T) {
	patch := func(op, match, value string) string {
		return `{"applyTo":"LISTENER","match":{"context":"SIDECAR_INBOUND"` + match + `},"patch":{"operation":"` + op + `","value":` + value + `}}`
	}
	buffer := `{"perConnectionBufferLimitBytes":32768}`
	for name, c := range map[string]struct{ patch, problem string }{
		"buffer limit":   {patch("MERGE", "", buffer), ""},
		"by name":        {patch("MERGE", `,"listener":{"name":"main_internal"}`, buffer), ""},
		"other listener": {patch("REMOVE", `,"listener":{"name":"virtualInbound"}`, `{}`), ""},
		"by port":        {patch("MERGE", `,"listener":{"portNumber":80}`, buffer), "its listener has no port"},
		"remove":         {patch("REMOVE", "", `{}`), "operation REMOVE of LISTENER is not supported"},
		"add":            {patch("ADD", "", `{"name":"mine"}`), "operation ADD of LISTENER is not supported"},
		"socket option":  {patch("MERGE", "", `{"socketOptions":[{"level":"1"}]}`), "Envoy refuses socket_options"},
		"backlog":        {patch("MERGE", "", `{"tcpBacklogSize":1}`), "Envoy refuses tcp_backlog_size"},
		"no access log":  {patch("MERGE", "", `{"accessLog":[]}`), ""},
		"filtered log":   {patch("MERGE", "", `{"accessLog":[{"name":"f","filter":{"notHealthCheckFilter":{}}}]}`), "filter is not supported"},
		"unknown log":    {patch("MERGE", "", `{"accessLog":[{"name":"f"}]}`), "access_log[0]"},
		"rename":         {patch("MERGE", "", `{"name":"mine"}`), "another name"},
	} {
		for _, http := range []bool{true, false} {
			b, g, svc := envoyBuilder(t, c.patch)
			if got := b.envoyConnPolicies(g, svc, 80, http); len(got.policies) != 0 || got.answer != nil {
				t.Errorf("%s: %+v", name, got)
			}
			got := b.efProblems["shop/f"]
			if c.problem == "" && got != "" || !strings.Contains(got, c.problem) {
				t.Errorf("%s: problem %q, want %q", name, got, c.problem)
			}
		}
		// Told once, not by the HTTP filters again.
		b, g, svc := envoyBuilder(t, c.patch)
		if b.envoyFilters(g, svc, 80); b.efProblems["shop/f"] != "" {
			t.Errorf("%s: %q", name, b.efProblems["shop/f"])
		}
	}
}

// TestEnvoyFilterListenerLog: the access logs of a listener have a line for
// each connection, HTTP or not.
func TestEnvoyFilterListenerLog(t *testing.T) {
	log := func(op, path string) string {
		return `{"applyTo":"LISTENER","match":{"context":"SIDECAR_INBOUND"},"patch":{"operation":"` + op + `","value":{"accessLog":[{"name":"f",
			"typedConfig":{"@type":"type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog","path":"` + path + `",
			"logFormat":{"textFormatSource":{"inlineString":"conn %DOWNSTREAM_REMOTE_ADDRESS% %DOWNSTREAM_LOCAL_ADDRESS%\n"}}}}]}}}`
	}
	for _, c := range []struct{ patches, want string }{
		{log("MERGE", "/a"), "/a"},
		{log("MERGE", "/a") + "," + log("MERGE", "/b"), "/b /a"},
		{log("MERGE", "/a") + "," + log("MERGE_AND_REPLACE_LIST", "/b"), "/b"},
	} {
		for _, http := range []bool{true, false} {
			b, g, svc := envoyBuilder(t, c.patches)
			var paths []string
			for _, id := range b.envoyConnPolicies(g, svc, 80, http).policies {
				l := b.policies[id].Spec.AccessLog
				if l == nil || l.Format != "conn ${proxy_protocol_addr}:${proxy_protocol_port} ${proxy_protocol_server_addr}:${proxy_protocol_server_port}" {
					t.Fatalf("%+v", b.policies[id].Spec)
				}
				paths = append(paths, l.Path)
			}
			if got := strings.Join(paths, " "); got != c.want || b.efProblems["shop/f"] != "" {
				t.Errorf("logs %q, want %q, problem %q", got, c.want, b.efProblems["shop/f"])
			}
		}
	}
}

// TestEnvoyFilterListenerFilter: a rate limit on the listener is one bucket
// for every port, HTTP or not.
func TestEnvoyFilterListenerFilter(t *testing.T) {
	patch := func(op, match, value string) string {
		return `{"applyTo":"LISTENER_FILTER","match":{"context":"SIDECAR_INBOUND"` + match + `},"patch":{"operation":"` + op + `","value":` + value + `}}`
	}
	limit := func(more string) string {
		return `{"name":"rate","typedConfig":{"@type":"type.googleapis.com/envoy.extensions.filters.listener.local_ratelimit.v3.LocalRateLimit",
			"statPrefix":"x","tokenBucket":{"maxTokens":3,"tokensPerFill":3,"fillInterval":"60s"}` + more + `}}`
	}
	beside := func(name string) string {
		return `,"listener":{"listenerFilter":"envoy.filters.listener.` + name + `"}`
	}
	for name, c := range map[string]struct {
		patch, problem string
		limited        bool
	}{
		"add":            {patch("ADD", "", limit("")), "", true},
		"first":          {patch("INSERT_FIRST", "", limit("")), "", true},
		"after one":      {patch("INSERT_AFTER", beside("original_dst"), limit("")), "", true},
		"before none":    {patch("INSERT_BEFORE", beside("proxy_protocol"), limit("")), "", false},
		"beside TLS":     {patch("INSERT_AFTER", beside("tls_inspector"), limit("")), "TLS inspector", false},
		"other listener": {patch("ADD", `,"listener":{"name":"virtualInbound"}`, limit("")), "", false},
		"by port":        {patch("ADD", `,"listener":{"portNumber":80}`, limit("")), "its listener has no port", false},
		"off":            {patch("ADD", "", limit(`,"runtimeEnabled":{"defaultValue":false}`)), "", false},
		"share key":      {patch("ADD", "", limit(`,"shareKey":"a"`)), "share_key", false},
		"remove":         {patch("REMOVE", beside("http_inspector"), `{}`), "operation REMOVE of LISTENER_FILTER is not supported", false},
		"another filter": {patch("ADD", "", `{"name":"a","typedConfig":{"@type":"type.googleapis.com/a.B"}}`), `listener filter "a.B" is not supported`, false},
		"disabled":       {patch("ADD", "", `{"name":"a","filterDisabled":{"anyMatch":true}}`), "filter_disabled", false},
	} {
		b, g, svc := envoyBuilder(t, c.patch)
		web, tcp := b.envoyConnPolicies(g, svc, 80, true).policies, b.envoyConnPolicies(g, svc, 81, false).policies
		if !slices.Equal(web, tcp) || (len(web) == 1) != c.limited {
			t.Errorf("%s: policies %v and %v", name, web, tcp)
		}
		got := b.efProblems["shop/f"]
		if c.problem == "" && got != "" || !strings.Contains(got, c.problem) {
			t.Errorf("%s: problem %q, want %q", name, got, c.problem)
		}
	}
}

func TestEnvoyFilterFilterChain(t *testing.T) {
	patch := func(op, match, value string) string {
		return `{"applyTo":"FILTER_CHAIN","match":{"context":"SIDECAR_INBOUND"` + match + `},"patch":{"operation":"` + op + `","value":` + value + `}}`
	}
	socket := `{"transportSocket":{"name":"tls"}}`
	for name, c := range map[string]struct{ patch, problem string }{
		"timeout":     {patch("MERGE", "", `{"transportSocketConnectTimeout":"3s"}`), ""},
		"socket":      {patch("MERGE", "", socket), "transport_socket"},
		"other chain": {patch("MERGE", `,"listener":{"filterChain":{"name":"mine"}}`, socket), ""},
		"by filter":   {patch("MERGE", `,"listener":{"filterChain":{"filter":{"name":"mine"}}}`, socket), "transport_socket"},
		"filters":     {patch("MERGE", "", `{"filters":[]}`), "filters"},
		"remove":      {patch("REMOVE", "", `{}`), "operation REMOVE of FILTER_CHAIN is not supported"},
		"add":         {patch("ADD", "", `{"name":"mine"}`), "operation ADD of FILTER_CHAIN is not supported"},
	} {
		b, g, svc := envoyBuilder(t, c.patch)
		if got := b.envoyConnPolicies(g, svc, 80, true); len(got.policies) != 0 || got.answer != nil {
			t.Errorf("%s: %+v", name, got)
		}
		got := b.efProblems["shop/f"]
		if c.problem == "" && got != "" || !strings.Contains(got, c.problem) {
			t.Errorf("%s: problem %q, want %q", name, got, c.problem)
		}
	}
}
