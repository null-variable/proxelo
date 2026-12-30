package kube

import (
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

func TestEnvoyProxyStatus(t *testing.T) {
	for conf, want := range map[string]model.ProxyStatus{
		`"proxy_status_config":{}`:                                                                   {Name: "istio-envoy"},
		`"proxy_status_config":{},"server_name":"x"`:                                                 {Name: "x"},
		`"proxy_status_config":{"literal_proxy_name":"wp"},"server_name":"x"`:                        {Name: "wp"},
		`"proxy_status_config":{"remove_details":true,"remove_connection_termination_details":true}`: {Name: "istio-envoy", NoDetails: true},
		`"proxy_status_config":{"remove_response_flags":true,"set_recommended_response_code":true}`:  {Name: "istio-envoy", NoFlags: true, RecommendedStatus: true},
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		r := b.envoyFilters(g, svc, 80)
		if r.proxyStatus == nil || *r.proxyStatus != want || len(b.efProblems) != 0 {
			t.Errorf("%s: %+v, problems %v", conf, r.proxyStatus, b.efProblems)
		}
	}
	for want, conf := range map[string]string{
		"proxy_status_config: use_node_id not": `"proxy_status_config":{"use_node_id":true}`,
		"proxyStatus.name":                     `"proxy_status_config":{"literal_proxy_name":"a\nb"}`,
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		if r := b.envoyFilters(g, svc, 80); r.proxyStatus != nil || !strings.Contains(b.efProblems["shop/f"], want) {
			t.Errorf("want %q: %+v, problems %v", want, r.proxyStatus, b.efProblems)
		}
	}
	b, g, svc := envoyBuilder(t, hcmPatch("MERGE", `"server_name":"x"`))
	if r := b.envoyFilters(g, svc, 80); r.proxyStatus != nil {
		t.Errorf("without a config: %+v", r.proxyStatus)
	}

	old := &model.ProxyStatus{Name: "a", NoDetails: true}
	got, err := envoyProxyStatus(map[string]any{"remove_details": false, "remove_response_flags": true}, old)
	if err != nil || *got != (model.ProxyStatus{Name: "a", NoDetails: true, NoFlags: true}) || old.NoFlags {
		t.Errorf("merged %+v into %+v, %v", got, old, err)
	}
}
