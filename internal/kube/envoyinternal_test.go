package kube

import (
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

// lookupOf is the table behind a variable of b.
func lookupOf(t *testing.T, b *builder, variable string) model.LookupSpec {
	t.Helper()
	for _, l := range b.lookups {
		if "${"+l.Spec.Variable+"}" == variable {
			return l.Spec
		}
	}
	t.Fatalf("no lookup for %q", variable)
	return model.LookupSpec{}
}

func TestEnvoyInternalAddresses(t *testing.T) {
	const ten = `"internal_address_config":{"cidr_ranges":[{"address_prefix":"10.0.0.0","prefix_len":8}]}`
	early := func(conf string) (*builder, map[string]string) {
		t.Helper()
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		b.gateway = g
		h := b.envoyFilters(g, svc, 80).head
		if len(b.efProblems) != 0 || h == nil || len(h.EarlyHeaders) != 1 {
			t.Fatalf("%s: head %+v, problems %v", conf, h, b.efProblems)
		}
		return b, h.EarlyHeaders[0].Set
	}

	b, set := early(ten)
	mark := lookupOf(t, b, set["X-Envoy-Internal"])
	if e := mark.Map.Entries; len(e) != 1 || e[0].Key != "1" || e[0].Value != "true" || mark.Map.Default != "" {
		t.Errorf("X-Envoy-Internal from %+v", mark.Map)
	}
	geo := lookupOf(t, b, mark.Source)
	if geo.Type != model.LookupGeo || geo.Source != "${http_x_forwarded_for}" || geo.Geo.Default != "" ||
		len(geo.Geo.Entries) != 2 || geo.Geo.Entries[1] != (model.GeoEntry{Network: "10.0.0.0/8", Value: "1"}) {
		t.Errorf("networks %+v of %q", geo.Geo, geo.Source)
	}
	if v := lookupOf(t, b, set["X-Envoy-Max-Retries"]).Map.Entries[0].Value; v != "${http_x_envoy_max_retries}" {
		t.Errorf("X-Envoy-Max-Retries %q", v)
	}
	if _, ok := set["X-Envoy-Original-Path"]; ok {
		t.Error("a request not from the edge loses X-Envoy-Original-Path")
	}

	// The connection's address counts at the edge.
	b, set = early(ten + `,"use_remote_address":true`)
	geo = lookupOf(t, b, lookupOf(t, b, set["X-Envoy-Internal"]).Source)
	if src := lookupOf(t, b, geo.Source); src.Source != "${http_x_forwarded_for}" || src.Map.Entries[0].Value != "${proxy_protocol_addr}" {
		t.Errorf("address from %+v", src)
	}
	if _, ok := set["X-Envoy-Original-Path"]; !ok {
		t.Error("a request from the edge keeps X-Envoy-Original-Path")
	}

	// Past trusted hops, and without networks, no request is internal.
	for _, conf := range []string{ten + `,"xff_num_trusted_hops":1`, `"internal_address_config":{"unix_sockets":true}`} {
		_, set = early(conf)
		if v, ok := set["X-Envoy-Internal"]; !ok || v != "" {
			t.Errorf("%s: X-Envoy-Internal %q %v", conf, v, ok)
		}
	}
}

func TestEnvoyUserAgent(t *testing.T) {
	b, g, svc := envoyBuilder(t, hcmPatch("MERGE", `"add_user_agent":true`))
	b.gateway = g
	h := b.envoyFilters(g, svc, 80).head
	if h == nil || len(h.EarlyHeaders) != 1 {
		t.Fatalf("head %+v, problems %v", h, b.efProblems)
	}
	name := infraName(g) + "." + g.Metadata.Namespace
	set := h.EarlyHeaders[0].Set
	if set["X-Envoy-Downstream-Service-Cluster"] != name {
		t.Errorf("cluster %q, want %q", set["X-Envoy-Downstream-Service-Cluster"], name)
	}
	if m := lookupOf(t, b, set["User-Agent"]).Map; m.Entries[0].Value != name || m.Default != "${http_user_agent}" {
		t.Errorf("User-Agent from %+v", m)
	}
}

func TestEnvoyLastConnectionFields(t *testing.T) {
	for _, conf := range []string{`"http3_protocol_options":{}`, `"represent_ipv4_remote_address_as_ipv4_mapped_ipv6":true`,
		`"path_normalization_options":{}`, `"add_proxy_protocol_connection_state":false`} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		if b.envoyFilters(g, svc, 80); len(b.efProblems) != 0 {
			t.Errorf("%s: %v", conf, b.efProblems)
		}
	}
	b, g, svc := envoyBuilder(t, hcmPatch("MERGE", `"stream_flush_timeout":"7s"`))
	if got := b.envoyFilters(g, svc, 80).http.FlushTimeout; got != "7s" || len(b.efProblems) != 0 {
		t.Errorf("flush timeout %q, problems %v", got, b.efProblems)
	}
	for conf, want := range map[string]string{
		`"typed_header_validation_config":{"name":"a"}`:                         "needs a build with header validators",
		`"drain_timeout":"3s"`:                                                  "drain_timeout has no effect",
		`"drain_timeout":"x"`:                                                   `drain_timeout "x" is not supported`,
		`"drain_timeout_jitter":{"value":101}`:                                  "is not a percentage",
		`"stream_flush_timeout":"x"`:                                            "stream_flush_timeout",
		`"internal_address_config":{"cidr_ranges":[{"address_prefix":"nope"}]}`: "internal_address_config",
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		if b.envoyFilters(g, svc, 80); !strings.Contains(b.efProblems["shop/f"], want) {
			t.Errorf("%s: problems %v, want %q", conf, b.efProblems, want)
		}
	}
}
