package kube

import (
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
