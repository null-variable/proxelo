package kube

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

const testMesh = `
extensionProviders:
- name: text
  envoyFileAccessLog: {path: /dev/stderr, logFormat: {text: "%REQ(X-A?X-B)% %RESPONSE_CODE% 100%% %ROUTE_NAME%\n"}}
- name: labels
  envoyFileAccessLog: {path: /dev/stdout, logFormat: {labels: {code: "%RESPONSE_CODE%", ua: "a \"%REQ(User-Agent)%\"", in: {ms: "%DURATION%"}}}}
- name: otel
  opentelemetry: {service: ns/otel.obs.svc.cluster.local, port: 4318, http: {path: /v1/traces, headers: [{name: k, value: v}]}}
- name: grpc
  opentelemetry: {service: otel.obs.svc.cluster.local, port: 4317}
`

func telemetryBuilder(t *testing.T, mesh string, ts ...string) (*builder, service) {
	t.Helper()
	b, _ := virtual(t)
	var err error
	if b.w.mesh, err = parseMeshConfig(mesh); err != nil {
		t.Fatal(err)
	}
	for _, s := range ts {
		var x telemetry
		if err := json.Unmarshal([]byte(s), &x); err != nil {
			t.Fatal(err)
		}
		b.w.telemetries = append(b.w.telemetries, x)
	}
	return b, b.w.services["shop/api"]
}

func checkPolicies(t *testing.T, b *builder) {
	t.Helper()
	for _, p := range b.policies {
		if es := model.Validate(p); len(es) > 0 {
			t.Errorf("%s: %v", p.Name, es.Err())
		}
	}
	for _, l := range b.lookups {
		if es := model.Validate(l); len(es) > 0 {
			t.Errorf("%s: %v", l.Name, es.Err())
		}
	}
}

func TestTelemetryLog(t *testing.T) {
	const root = `{"metadata":{"namespace":"istio-system","name":"root"},"spec":{"accessLogging":[{"providers":[{"name":"envoy"}]}]}}`
	for _, c := range []struct {
		name, mesh string
		ts         []string
		path, expr string
		format     string
		problem    string
	}{
		{name: "nothing configured", mesh: testMesh},
		{name: "mesh file", mesh: "accessLogFile: /dev/stdout\n", path: "stdout", format: "${request_method} ${request_uri}"},
		{name: "mesh JSON", mesh: "accessLogFile: /dev/stdout\naccessLogEncoding: JSON\n", path: "stdout", format: `"response_code":${status}`},
		{name: "default provider", mesh: "defaultProviders: {accessLogging: [envoy]}\n", path: "stdout", format: "${upstream_addr}"},
		{name: "root", mesh: testMesh, ts: []string{root}, path: "stdout", format: "${http_x_forwarded_for}"},
		{name: "namespace turns off", mesh: testMesh, ts: []string{root,
			`{"metadata":{"namespace":"shop","name":"off"},"spec":{"accessLogging":[{"disabled":true}]}}`}},
		{name: "another namespace", mesh: testMesh, ts: []string{root,
			`{"metadata":{"namespace":"other","name":"off"},"spec":{"accessLogging":[{"disabled":true}]}}`}, path: "stdout"},
		{name: "client side only", mesh: testMesh, ts: []string{
			`{"metadata":{"namespace":"shop","name":"t"},"spec":{"accessLogging":[{"match":{"mode":"CLIENT"},"providers":[{"name":"envoy"}]}]}}`}},
		{name: "service replaces the provider", mesh: testMesh, ts: []string{root,
			`{"metadata":{"namespace":"shop","name":"t"},"spec":{"targetRefs":[{"kind":"Service","name":"api"}],"accessLogging":[{"providers":[{"name":"text"}]}]}}`},
			path: "stderr", format: "} ${status} 100% -", problem: "%ROUTE_NAME%"},
		{name: "labels", mesh: testMesh, ts: []string{
			`{"metadata":{"namespace":"shop","name":"t"},"spec":{"accessLogging":[{"providers":[{"name":"labels"}]}]}}`},
			path: "stdout", format: `"ua":"a \"${http_user_agent}\""}`},
		{name: "filter", mesh: testMesh, ts: []string{root,
			`{"metadata":{"namespace":"shop","name":"t"},"spec":{"accessLogging":[{"filter":{"expression":"response.code >= 400 && request.url_path != '/request.path'"}}]}}`},
			path: "stdout", expr: "response.code >= 400 && request.path != '/request.path'"},
		{name: "unknown filter", mesh: testMesh, ts: []string{root,
			`{"metadata":{"namespace":"shop","name":"t"},"spec":{"accessLogging":[{"filter":{"expression":"connection.mtls"}}]}}`},
			path: "stdout", problem: "every request is logged"},
		{name: "unknown provider", mesh: testMesh, ts: []string{
			`{"metadata":{"namespace":"shop","name":"t"},"spec":{"accessLogging":[{"providers":[{"name":"otel"}]}]}}`},
			problem: "is not an envoyFileAccessLog"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, svc := telemetryBuilder(t, c.mesh, c.ts...)
			ids := b.telemetryPolicies(b.gateway, svc, "s", "k")
			if p := b.telProblems["shop/t"]; !strings.Contains(p, c.problem) || (c.problem == "" && p != "") {
				t.Errorf("problem %q", p)
			}
			if c.path == "" {
				if len(ids) != 0 {
					t.Errorf("%+v", b.policies[ids[0]].Spec.AccessLog)
				}
				return
			}
			if len(ids) != 1 {
				t.Fatalf("%d policies", len(ids))
			}
			l := b.policies[ids[0]].Spec.AccessLog
			if l.Path != c.path || l.Expr != c.expr || !strings.Contains(l.Format, c.format) {
				t.Errorf("%+v", l)
			}
			checkPolicies(t, b)
		})
	}
}

func TestTelemetryTrace(t *testing.T) {
	b, svc := telemetryBuilder(t, testMesh+"defaultConfig: {tracing: {sampling: 5}}\n",
		`{"metadata":{"namespace":"istio-system","name":"root"},"spec":{"tracing":[{"providers":[{"name":"otel"}]}]}}`)
	p := b.telemetryTrace(b.telemetries(b.gateway, svc), svc)
	if p == nil || p.Endpoint != "http://otel.obs.svc.cluster.local:4318/v1/traces" || p.Sampling != "5.00%" ||
		p.ServiceName != "api.shop.svc.cluster.local" || len(p.Headers) != 1 {
		t.Fatalf("%+v", p)
	}

	b, svc = telemetryBuilder(t, testMesh, `{"metadata":{"namespace":"shop","name":"t"},"spec":{"metrics":[{}],"tracing":[{"providers":[{"name":"otel"}],
		"randomSamplingPercentage":100,"customTags":{"a":{"literal":{"value":"$5"}},"b":{"header":{"name":"X-B","defaultValue":"none"}},
		"c":{"environment":{"name":"C","defaultValue":"d"}},"d":{"formatter":{"value":"%REQ(:METHOD)%"}},"e":{"environment":{"name":"E"}}}}]}}`)
	b.telemetryPolicies(b.gateway, svc, "s", "k")
	checkPolicies(t, b)
	p = b.telemetryTrace(b.telemetries(b.gateway, svc), svc)
	want := []model.SpanAttribute{{Name: "a", Default: "$5"}, {Name: "b", Value: "${http_x_b}", Default: "none"}, {Name: "c", Default: "d"}, {Name: "d", Value: "${request_method}"}}
	if p.Sampling != "100.00%" || len(p.Attributes) != len(want) {
		t.Fatalf("%+v", p)
	}
	for i := range want {
		if p.Attributes[i] != want[i] {
			t.Errorf("%+v, want %+v", p.Attributes[i], want[i])
		}
	}
	for _, s := range []string{"metrics", "tag c"} {
		if !strings.Contains(b.telProblems["shop/t"], s) {
			t.Errorf("problems %q", b.telProblems["shop/t"])
		}
	}

	for _, s := range []string{
		`{"metadata":{"namespace":"shop","name":"t"},"spec":{"tracing":[{"providers":[{"name":"otel"}],"disableSpanReporting":true}]}}`,
		`{"metadata":{"namespace":"shop","name":"t"},"spec":{"tracing":[{"providers":[{"name":"grpc"}]}]}}`,
		`{"metadata":{"namespace":"shop","name":"t"},"spec":{"tracing":[{"match":{"mode":"CLIENT"},"providers":[{"name":"otel"}]}]}}`,
	} {
		b, svc := telemetryBuilder(t, testMesh, s)
		if p := b.telemetryTrace(b.telemetries(b.gateway, svc), svc); p != nil {
			t.Errorf("%s: %+v", s, p)
		}
	}
}
