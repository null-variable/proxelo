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
		"access log":     {patch("MERGE", "", `{"accessLog":[]}`), "access_log"},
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
