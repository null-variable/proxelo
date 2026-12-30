package kube

import (
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

func fileLogConf(filter, conf string) string {
	if filter != "" {
		filter = `"filter":{` + filter + `},`
	}
	return `"access_log":[{` + filter + `"name":"f","typed_config":{"@type":"type.googleapis.com/` + fileLogType + `",` + conf + `}}]`
}

func TestEnvoyAccessLog(t *testing.T) {
	b, g, svc := envoyBuilder(t,
		hcmPatch("MERGE", fileLogConf(`"status_code_filter":{"comparison":{"op":"GE","value":{"default_value":500}}}`,
			`"path":"/dev/stdout","log_format":{"text_format":"%RESPONSE_CODE% %REQ(:PATH)%\n"}`)+
			`,"access_log_options":{"flush_access_log_on_new_request":true,"access_log_flush_interval":"10s"}`),
		hcmPatch("MERGE", fileLogConf("", `"path":"/tmp/a.log","log_format":{"json_format":{"userAgent":"%REQ(USER-AGENT)%"}}`)+
			`,"accessLogOptions":{"flushLogOnTunnelSuccessfullyEstablished":true}`))
	r := b.envoyFilters(g, svc, 80)
	if len(b.efProblems) != 0 || len(r.logs) != 2 {
		t.Fatalf("%d logs, problems %v", len(r.logs), b.efProblems)
	}
	if l := r.logs[0]; l.Path != "stdout" || l.Format != "${status} ${request_uri}" || l.Expr != "response.code >= 500" {
		t.Errorf("text: %+v", l)
	}
	if l := r.logs[1]; l.Path != "/tmp/a.log" || !l.EscapeJSON || l.Format != `{"userAgent":"${http_user_agent}"}` || l.Expr != "" {
		t.Errorf("json: %+v", l)
	}
	if want := (envoyLogEvents{onRequest: true, onUpgrade: true, interval: "10s"}); r.events != want {
		t.Errorf("events %+v", r.events)
	}
}

func TestEnvoyAccessLogProblems(t *testing.T) {
	for want, conf := range map[string]string{
		"is not absolute":           fileLogConf("", `"path":"a.log"`),
		"omit_empty_values":         fileLogConf("", `"path":"/a","log_format":{"omit_empty_values":true}`),
		"flag XX is not supported":  fileLogConf(`"response_flag_filter":{"flags":["XX"]}`, `"path":"/a"`),
		"metadata_filter: is not":   fileLogConf(`"metadata_filter":{}`, `"path":"/a"`),
		"use_independent":           fileLogConf(`"runtime_filter":{"runtime_key":"a","use_independent_randomness":true}`, `"path":"/a"`),
		"access_log_flush_interval": `"access_log_options":{"access_log_flush_interval":"0s"}`,
		`access log "x.Y" is not`:   `"access_log":[{"typed_config":{"@type":"a/x.Y"}}]`,
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		if r := b.envoyFilters(g, svc, 80); len(r.logs) != 0 || !strings.Contains(b.efProblems["shop/f"], want) {
			t.Errorf("want %q: %d logs, problems %v", want, len(r.logs), b.efProblems)
		}
	}
}

func TestLogFilterExpr(t *testing.T) {
	for _, c := range []struct {
		kind string
		conf map[string]any
		want string
	}{
		{"duration_filter", map[string]any{"comparison": map[string]any{"op": "GE", "value": map[string]any{"default_value": 5.0}}}, "response.duration_ms >= 5"},
		{"response_flag_filter", map[string]any{}, `response.flag != ""`},
		{"response_flag_filter", map[string]any{"flags": []any{"UH", "NR"}}, `response.flag in ["UH", "NR"]`},
		{"grpc_status_filter", map[string]any{"statuses": []any{"INTERNAL", 14.0}, "exclude": true}, "!(" + grpcStatus + " in [13, 14])"},
		{"log_type_filter", map[string]any{"types": []any{"DownstreamEnd", 4.0, "TcpPeriodic"}}, `(response.event in ["end", "start"])`},
		{"runtime_filter", map[string]any{"percent_sampled": map[string]any{"numerator": 50.0}},
			`("x-request-id" in request.headers && request.headers["x-request-id"] < "80000000")`},
		{"runtime_filter", map[string]any{"percent_sampled": map[string]any{"numerator": 100.0}}, "true"},
		{"traceable_filter", map[string]any{}, forcedTrace},
		{"not_health_check_filter", map[string]any{}, "!" + healthChecked},
	} {
		got, err := logFilterExpr(map[string]any{c.kind: c.conf})
		if err != nil || got != c.want {
			t.Errorf("%s: %s, %v; want %s", c.kind, got, err, c.want)
		}
		if err := model.CheckLogExpr(got); err != nil {
			t.Errorf("%s: %v", c.kind, err)
		}
	}
}

func TestHealthChecked(t *testing.T) {
	out := envoyResult{logs: []*model.AccessLogPolicy{{Expr: "!" + healthChecked}}}
	conf := map[string]any{"headers": []any{map[string]any{"name": ":path", "string_match": map[string]any{"exact": "/healthz"}}}}
	if err := out.setHealthChecked([]map[string]any{conf}); err != nil {
		t.Fatal(err)
	}
	e := out.logs[0].Expr
	if strings.Contains(e, healthChecked) || !strings.Contains(e, "healthz") {
		t.Errorf("expr %s", e)
	}
	if err := model.CheckLogExpr(e); err != nil {
		t.Error(err)
	}
}
