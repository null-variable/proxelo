package kube

import (
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

func TestEnvoyTracing(t *testing.T) {
	const conf = `"tracing":{"client_sampling":{"value":50},"random_sampling":{"value":12.5},"overall_sampling":{"value":80},` +
		`"max_path_tag_length":64,"no_context_propagation":true,"custom_tags":[{"tag":"a","literal":{"value":"x"}},` +
		`{"tag":"b","request_header":{"name":"X-Team","default_value":"none"}},{"tag":"c","value":"%PROTOCOL%"}],` +
		`"provider":{"name":"otel","typed_config":{"@type":"type.googleapis.com/envoy.config.trace.v3.OpenTelemetryConfig",` +
		`"service_name":"way","http_service":{"http_uri":{"uri":"http://any/v1/traces","cluster":"outbound|4318||otel.obs.svc.cluster.local","timeout":"1s"},` +
		`"request_headers_to_add":[{"header":{"key":"x-key","value":"k"}}]}}}}`
	b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
	r := b.envoyFilters(g, svc, 80)
	if p := b.efProblems["shop/f"]; p != "" {
		t.Fatal(p)
	}
	got := r.trace.apply(nil)
	if got == nil || got.Endpoint != "http://otel.obs.svc.cluster.local:4318/v1/traces" || got.ServiceName != "way" ||
		got.ClientSampling != "50.00%" || got.Sampling != "12.50%" || got.OverallSampling != "80.00%" ||
		got.MaxPathLength != 64 || !got.NoPropagation || len(got.Headers) != 1 || got.Headers[0].Name != "x-key" {
		t.Fatalf("%+v", got)
	}
	want := []model.SpanAttribute{{Name: "a", Default: "x"}, {Name: "b", Value: "${http_x_team}", Default: "none"}, {Name: "c", Value: "${server_protocol}"}}
	if len(got.Attributes) != len(want) {
		t.Fatalf("%+v", got.Attributes)
	}
	for i := range want {
		if got.Attributes[i] != want[i] {
			t.Errorf("%+v, want %+v", got.Attributes[i], want[i])
		}
	}
}

func TestEnvoyTracingOverTelemetry(t *testing.T) {
	base := &model.TracingPolicy{Endpoint: "http://c:4318/", ServiceName: "s", Sampling: "1.00%", Attributes: []model.SpanAttribute{{Name: "a", Value: "$host"}}}
	b, g, svc := envoyBuilder(t, hcmPatch("MERGE", `"tracing":{"random_sampling":{"value":0},"custom_tags":[{"tag":"b","literal":{"value":"y"}}]}`))
	r := b.envoyFilters(g, svc, 80)
	got := r.trace.apply(base)
	if got.Endpoint != base.Endpoint || got.Sampling != "1.00%" || got.ClientSampling != "100%" || got.MaxPathLength != 256 || len(got.Attributes) != 2 {
		t.Errorf("%+v", got)
	}
	if len(base.Attributes) != 1 || base.ClientSampling != "" {
		t.Errorf("base changed: %+v", base)
	}
	// Without a provider there is nowhere to send spans.
	if p := r.trace.apply(nil); p != nil {
		t.Errorf("%+v", p)
	}
}

func TestEnvoyTracingProblems(t *testing.T) {
	for conf, want := range map[string]string{
		`"random_sampling":{"value":101}`:                    "random_sampling 101 is not a percentage",
		`"spawn_upstream_span":true`:                         "spawn_upstream_span",
		`"custom_tags":[{"tag":"m","metadata":{"kind":{}}}]`: "metadata",
		`"provider":{"typed_config":{"@type":"type.googleapis.com/envoy.config.trace.v3.ZipkinConfig"}}`: "ZipkinConfig",
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", `"tracing":{`+conf+`}`))
		if r := b.envoyFilters(g, svc, 80); r.trace != nil || !strings.Contains(b.efProblems["shop/f"], want) {
			t.Errorf("want %q: %+v, problems %v", want, r.trace, b.efProblems)
		}
	}
}
