package kube

import (
	"reflect"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

func TestEnvoyExtProc(t *testing.T) {
	const service = `,"grpc_service":{"envoy_grpc":{"cluster_name":"outbound|80||api.shop.svc.cluster.local"},"timeout":"1s"}`
	for _, c := range []struct {
		conf    string
		want    *model.ExternalProcessorPolicy
		problem string
		deny    bool
	}{
		{service, &model.ExternalProcessorPolicy{Timeout: "200ms"}, "", false},
		{service + `,"message_timeout":"1.5s","failure_mode_allow":true,"status_on_error":{"code":503},"processing_mode":{
			"request_header_mode":"SKIP","request_body_mode":"BUFFERED","response_body_mode":"BUFFERED",
			"request_trailer_mode":"SKIP","response_trailer_mode":"SEND"}`,
			&model.ExternalProcessorPolicy{Timeout: "1500ms", FailOpen: true, StatusOnError: 503, SkipRequestHeaders: true,
				RequestBody: true, ResponseBody: true, ResponseTrailers: true}, "", false},
		{service + `,"processing_mode":{"request_header_mode":"SKIP","response_header_mode":"SKIP"}`, nil, "", false},
		{service + `,"processing_mode":{"request_body_mode":"STREAMED","response_body_mode":"STREAMED"}`,
			&model.ExternalProcessorPolicy{Timeout: "200ms", RequestBody: true, ResponseBody: true, StreamRequestBody: true, StreamResponseBody: true}, "", false},
		{service + `,"processing_mode":{"request_body_mode":"BUFFERED_PARTIAL"}`, nil, "request_body_mode BUFFERED_PARTIAL", true},
		{service + `,"processing_mode":{"request_header_mode":"SKIP","response_header_mode":"SKIP","request_trailer_mode":"SEND"}`,
			&model.ExternalProcessorPolicy{Timeout: "200ms", SkipRequestHeaders: true, SkipResponseHeaders: true, RequestTrailers: true}, "", false},
		{service + `,"max_message_timeout":"2s","disable_immediate_response":true,"allow_mode_override":true,
			"allowed_override_modes":[{"request_body_mode":"BUFFERED","response_header_mode":"SKIP"}]`,
			&model.ExternalProcessorPolicy{Timeout: "200ms", MaxTimeout: "2000ms", DisableImmediateResponse: true, AllowModeOverride: true,
				AllowedModes: []model.ProcessingMode{{RequestBody: true, SkipResponseHeaders: true}}}, "", false},
		{service + `,"allow_mode_override":true,"allowed_override_modes":[{"response_body_mode":"STREAMED"}]`,
			&model.ExternalProcessorPolicy{Timeout: "200ms", AllowModeOverride: true,
				AllowedModes: []model.ProcessingMode{{ResponseBody: true, StreamResponseBody: true}}}, "", false},
		{service + `,"allow_mode_override":true,"allowed_override_modes":[{"request_body_mode":"FULL_DUPLEX_STREAMED"}]`, nil, "allowed_override_modes[0].request_body_mode FULL_DUPLEX_STREAMED", true},
		{service + `,"forward_rules":{"allowed_headers":{"patterns":[{"prefix":"x-"},{"exact":":path"}]},
			"disallowed_headers":{"patterns":[{"safe_regex":{"regex":"x-a|x-b"}}]}}`,
			&model.ExternalProcessorPolicy{Timeout: "200ms", ForwardHeaders: []string{"^(?:(?s)x-.*)$", "^(?:(?s):path)$"},
				WithheldHeaders: []string{"^(?:x-a|x-b)$"}}, "", false},
		{service + `,"forward_rules":{"allowed_headers":{"patterns":[{"prefix":""}]}}`, nil, "forward_rules.allowed_headers: prefix is empty", true},
		{service + `,"request_attributes":["request.path","source.port","request.headers['x-a']"],"response_attributes":["response.code"]`,
			&model.ExternalProcessorPolicy{Timeout: "200ms", RequestAttributes: []model.ProcessorAttribute{
				{Name: "request.path", Value: "${request_uri}"}, {Name: "source.port", Value: "${remote_port}", Number: true},
				{Name: "request.headers['x-a']", Value: "${http_x_a}"}},
				ResponseAttributes: []model.ProcessorAttribute{{Name: "response.code", Value: "${upstream_status}", Number: true}}}, "", false},
		{service + `,"request_attributes":["response.code"]`, nil, `request_attributes: "response.code"`, true},
		{service + `,"processing_mode":{"request_body_mode":"FULL_DUPLEX_STREAMED"},"failure_mode_allow":true`, nil, "request_body_mode FULL_DUPLEX_STREAMED", false},
		{service + `,"mutation_rules":{"allow_all_routing":true,"disallow_is_error":true,"disallow_expression":{"regex":"x-no-.*"}}`,
			&model.ExternalProcessorPolicy{Timeout: "200ms", MutationRules: &model.HeaderMutationRules{
				AllowAllRouting: true, DisallowIsError: true, DisallowExpression: "^(?:x-no-.*)$"}}, "", false},
		{service + `,"mutation_rules":{"allow_expression":{"regex":"("}}`, nil, "mutation_rules: allow_expression", true},
		{service + `,"observability_mode":true`, nil, "observability_mode", true},
		{service + `,"metadata_options":{"forwarding_namespaces":{"untyped":["envoy.lb"]}}`,
			&model.ExternalProcessorPolicy{Timeout: "200ms", ForwardMetadata: []string{"envoy.lb"}}, "", false},
		{service + `,"metadata_options":{"cluster_metadata_forwarding_namespaces":{}}`, nil, "metadata_options: ", true},
		{service + `,"status_on_error":{"code":200}`, nil, "statusOnError", true},
		{"", nil, "cluster_name", true},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(extProcType, c.conf))
		var got *model.ExternalProcessorPolicy
		deny := false
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			switch p := b.policies[id].Spec; p.Type {
			case model.PolicyExternalProcessor:
				got = p.ExternalProcessor
			case model.PolicyAuthorization:
				deny = true
			}
		}
		if got != nil {
			if b.upstreams[got.Upstream] == nil {
				t.Errorf("%s: no upstream %q", c.conf, got.Upstream)
			}
			got.Upstream = ""
		}
		if !reflect.DeepEqual(got, c.want) || deny != c.deny {
			t.Errorf("%s: %+v, deny %v", c.conf, got, deny)
		}
		if p := b.efProblems["shop/f"]; (p == "") != (c.problem == "") || !strings.Contains(p, c.problem) {
			t.Errorf("%s: problem %q", c.conf, p)
		}
	}
}

func TestEnvoyExtProcOnRoute(t *testing.T) {
	const cluster = `"grpc_service":{"envoy_grpc":{"cluster_name":"outbound|80||api.shop.svc.cluster.local"}}`
	for _, c := range []struct {
		filter, route string
		want          *model.ExternalProcessorPolicy
		problem       string
		deny          bool
	}{
		{cluster, `"disabled":true`, nil, "", false},
		{cluster + `,"message_timeout":"1s","processing_mode":{"request_body_mode":"BUFFERED"}`,
			`"overrides":{"failure_mode_allow":true,"processing_mode":{"response_body_mode":"STREAMED"}}`,
			&model.ExternalProcessorPolicy{Timeout: "1000ms", FailOpen: true, ResponseBody: true, StreamResponseBody: true}, "", false},
		// The filter's own service may be missing.
		{`"message_timeout":"1s"`, `"overrides":{` + cluster + `}`, &model.ExternalProcessorPolicy{Timeout: "1000ms"}, "", false},
		{cluster + `,"metadata_options":{"forwarding_namespaces":{"untyped":["a"]},"receiving_namespaces":{"untyped":["b"]}}`,
			`"overrides":{"metadata_options":{"receiving_namespaces":{"untyped":["c","d"]}}}`,
			&model.ExternalProcessorPolicy{Timeout: "200ms", ForwardMetadata: []string{"a"}, ReceiveMetadata: []string{"c", "d"}}, "", false},
		{cluster, `"overrides":{"metadata_options":{"forwarding_namespaces":{"typed":["a"]}}}`, nil, "metadata_options: forwarding_namespaces: ", true},
		{cluster, `"overrides":{"emit_client_span":true}`, nil, "ExtProcPerRoute: overrides: ", true},
		{cluster + `,"failure_mode_allow":true`, `"overrides":{"emit_client_span":true}`, nil, "emit_client_span", false},
		{cluster + `,"failure_mode_allow":true`, `"overrides":{"failure_mode_allow":false,"processing_mode":{"request_body_mode":"X"}}`,
			nil, "request_body_mode X", true},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(extProcType, ","+c.filter)+
			`,{"applyTo":"HTTP_ROUTE","patch":{"operation":"MERGE","value":{"typed_per_filter_config":{"envoy.filters.http.ext_proc":{"@type":"type.googleapis.com/`+
			extProcRouteType+`",`+c.route+`}}}}}`)
		var got *model.ExternalProcessorPolicy
		deny := false
		for _, id := range b.envoyFilters(g, svc, 80).policies {
			switch p := b.policies[id].Spec; p.Type {
			case model.PolicyExternalProcessor:
				got = p.ExternalProcessor
			case model.PolicyAuthorization:
				deny = true
			}
		}
		if got != nil {
			if b.upstreams[got.Upstream] == nil {
				t.Errorf("%s: no upstream %q", c.route, got.Upstream)
			}
			got.Upstream = ""
		}
		if !reflect.DeepEqual(got, c.want) || deny != c.deny {
			t.Errorf("%s: %+v, deny %v", c.route, got, deny)
		}
		if p := b.efProblems["shop/f"]; (p == "") != (c.problem == "") || !strings.Contains(p, c.problem) {
			t.Errorf("%s: problem %q", c.route, p)
		}
	}
}
