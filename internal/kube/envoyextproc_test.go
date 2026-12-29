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
		{service + `,"processing_mode":{"request_body_mode":"STREAMED"}`, nil, "request_body_mode STREAMED", true},
		{service + `,"processing_mode":{"request_trailer_mode":"SEND"}`, nil, "request_trailer_mode SEND", true},
		{service + `,"processing_mode":{"request_body_mode":"STREAMED"},"failure_mode_allow":true`, nil, "request_body_mode STREAMED", false},
		{service + `,"mutation_rules":{"allow_all_routing":true}`, nil, "mutation_rules", true},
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
