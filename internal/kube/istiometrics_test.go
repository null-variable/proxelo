package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	distribv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/distrib/v1"

	"github.com/null-variable/proxelo/internal/model"
)

func TestIstioMetrics(t *testing.T) {
	const mesh = "defaultProviders:\n  metrics:\n  - prometheus\n"
	get := func(mesh string, telemetries ...string) (*model.IstioMetrics, *builder) {
		t.Helper()
		b, svc := telemetryBuilder(t, mesh, telemetries...)
		return b.istioMetrics(b.gateway, svc), b
	}
	m, _ := get(mesh)
	if m == nil || len(m.Overrides) != 0 || !strings.HasSuffix(m.Service, ".svc.cluster.local") {
		t.Fatalf("without a Telemetry: %+v", m)
	}
	if m, _ := get(""); m != nil {
		t.Errorf("without a provider: %+v", m)
	}
	// As Istio's TestCustomizeMetrics.
	m, b := get(mesh, `{"metadata":{"namespace":"shop","name":"t"},"spec":{"metrics":[{"providers":[{"name":"prometheus"}],"overrides":[
		{"match":{"metric":"REQUEST_COUNT"},"tagOverrides":{"custom_dimension":{"value":"'test'"},"source_principal":{"operation":"REMOVE"}}},
		{"match":{"metric":"RESPONSE_SIZE"},"disabled":true},
		{"match":{"metric":"REQUEST_SIZE","mode":"CLIENT"},"disabled":true}]}]}}`)
	want := []model.IstioMetricOverride{
		{Metric: "requests_total", Labels: []model.IstioMetricLabel{{Name: "custom_dimension", Value: "test"}}, RemovedLabels: []string{"source_principal"}},
		{Metric: "response_bytes", Drop: true},
	}
	if m == nil || !reflect.DeepEqual(m.Overrides, want) || len(b.telProblems) != 0 {
		t.Errorf("overrides %+v; %v", m, b.telProblems)
	}
	if m, _ := get(mesh, `{"metadata":{"namespace":"shop","name":"t"},"spec":{"metrics":[{"overrides":[{"disabled":true}]}]}}`); m != nil {
		t.Errorf("all disabled: %+v", m)
	}
	// The root namespace turns all off, the Service's namespace one on.
	m, _ = get(mesh, `{"metadata":{"namespace":"istio-system","name":"r"},"spec":{"metrics":[{"overrides":[{"disabled":true}]}]}}`,
		`{"metadata":{"namespace":"shop","name":"t"},"spec":{"metrics":[{"overrides":[{"match":{"metric":"REQUEST_COUNT"},"disabled":false}]}]}}`)
	if m == nil || len(m.Overrides) != 0 {
		t.Errorf("on again: %+v", m)
	}
	if m, _ := get(mesh, `{"metadata":{"namespace":"shop","name":"t"},"spec":{"metrics":[{"providers":[{"name":"other"}]}]}}`); m != nil {
		t.Errorf("another provider: %+v", m)
	}
	_, b = get(mesh, `{"metadata":{"namespace":"shop","name":"t"},"spec":{"metrics":[{"overrides":[{"tagOverrides":{"a":{"value":"xds.node.id"},"b-c":{"value":"'x'"}}}]}]}}`)
	for _, s := range []string{"tag a", "tag b-c"} {
		if !strings.Contains(b.telProblems["shop/t"], s) {
			t.Errorf("no problem about %s: %v", s, b.telProblems)
		}
	}
}

func TestMetricValue(t *testing.T) {
	for in, want := range map[string]string{
		`'test'`:                                "test",
		`"a$b"`:                                 "a$$b",
		`'it\'s "x"'`:                           `it's "x"`,
		`request.method`:                        "${request_method}",
		`request.headers['x-team']`:             "${http_x_team}",
		`request.host + ":" + string(8080)`:     "${http_host}:8080",
		`string(destination.port)`:              "${proxy_protocol_server_port}",
		`'a+b' + response.headers["x-powered"]`: "a+b${sent_http_x_powered}",
		`xds.node.id`:                           "",
		`has(request.host) ? 'a' : 'b'`:         "",
		``:                                      "",
	} {
		got, ok := metricValue(in)
		if ok != (want != "") || ok && got != want {
			t.Errorf("%s = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func podOf(t *testing.T, s string) *pod {
	t.Helper()
	var p pod
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

// The names Istio's own waypoint 1.32.2 gave, and istiod's rules.
func TestWorkload(t *testing.T) {
	w := podOf(t, `{"metadata":{"name":"odd1","namespace":"n","labels":{"app":"appname","version":"v7","app.kubernetes.io/name":"k8sname","app.kubernetes.io/version":"k8sver"}}}`).workload("cluster.local", "Kubernetes")
	if w.Name != "odd1" || w.App != "k8sname" || w.Version != "k8sver" || w.CanonicalName != "k8sname" || w.CanonicalRevision != "k8sver" ||
		w.Principal != "spiffe://cluster.local/ns/n/sa/default" || w.Cluster != "Kubernetes" {
		t.Errorf("odd1: %v", w)
	}
	if w := podOf(t, `{"metadata":{"name":"odd2","namespace":"n"}}`).workload("cluster.local", ""); w.App != "odd2" || w.Version != "latest" {
		t.Errorf("odd2: %v", w)
	}
	for want, meta := range map[string]string{
		"who":    `"labels":{"pod-template-hash":"6f5f"},"ownerReferences":[{"kind":"ReplicaSet","name":"who-6f5f","controller":true}]`,
		"roll":   `"labels":{"rollouts-pod-template-hash":"77"},"ownerReferences":[{"kind":"ReplicaSet","name":"roll-77","controller":true}]`,
		"cron":   `"ownerReferences":[{"kind":"Job","name":"cron-28912345","controller":true}]`,
		"job":    `"ownerReferences":[{"kind":"Job","name":"job","controller":true}]`,
		"db":     `"ownerReferences":[{"kind":"StatefulSet","name":"db","controller":true}]`,
		"named":  `"labels":{"service.istio.io/workload-name":"named"}`,
		"x-abcd": `"ownerReferences":[{"kind":"Node","name":"n"}]`,
	} {
		if got := podOf(t, `{"metadata":{"name":"x-abcd","generateName":"x-",`+meta+`}}`).workloadName(); got != want {
			t.Errorf("%s: %s", want, got)
		}
	}
}

func TestWorkloadsFollowed(t *testing.T) {
	const item = `{"metadata":{"name":"%n","namespace":"n","resourceVersion":"%v"},"spec":{%s},"status":{"phase":"%p","podIPs":[{"ip":"%i"}]}}`
	of := func(name, version, spec, phase, ip string) string {
		return strings.NewReplacer("%n", name, "%v", version, "%s", spec, "%p", phase, "%i", ip).Replace(item)
	}
	next := make(chan string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case q.Get("watch") != "":
			w.(http.Flusher).Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case s := <-next:
					w.Write([]byte(s))
					w.(http.Flusher).Flush()
				}
			}
		case q.Get("continue") == "":
			w.Write([]byte(`{"metadata":{"resourceVersion":"5","continue":"more"},"items":[` + of("a", "1", "", "Running", "10.0.0.1") + "," +
				of("host", "1", `"hostNetwork":true`, "Running", "10.0.0.9") + `]}`))
		default:
			w.Write([]byte(`{"metadata":{"resourceVersion":"5"},"items":[` + of("b", "2", "", "Running", "10.0.0.2") + "," + of("done", "2", "", "Succeeded", "10.0.0.3") + `]}`))
		}
	}))
	defer srv.Close()
	got := make(chan map[string]*distribv1.Workload, 10)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	w := newWorkloads(NewClient(srv.URL, ""), func(_ []string, m map[string]*distribv1.Workload) { got <- m }, func(err error) { t.Error(err) })
	w.serve(ctx, nil, "cluster.local", "Kubernetes", podWaypoints{})
	select {
	case m := <-got:
		t.Fatalf("sent without a waypoint: %v", m)
	case <-time.After(300 * time.Millisecond):
	}
	w.serve(ctx, []string{"gw-a"}, "cluster.local", "Kubernetes", podWaypoints{})
	names := func() string {
		t.Helper()
		select {
		case m := <-got:
			var out []string
			for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9"} {
				if p := m[ip]; p != nil {
					out = append(out, p.Name)
				}
			}
			return strings.Join(out, " ")
		case <-time.After(5 * time.Second):
			t.Fatal("nothing sent")
			return ""
		}
	}
	if s := names(); s != "a b" {
		t.Fatalf("listed: %s", s)
	}
	next <- `{"type":"DELETED","object":` + of("a", "6", "", "Running", "10.0.0.1") + `}{"type":"ADDED","object":` + of("c", "7", "", "Running", "10.0.0.3") + `}`
	if s := names(); s != "b c" {
		t.Fatalf("after changes: %s", s)
	}
}
