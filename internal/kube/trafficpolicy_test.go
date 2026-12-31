package kube

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

// reached is the upstream of port 80 of shop/api, or of a subset of it,
// behind a waypoint in shop with one DestinationRule of the given spec.
func reached(t *testing.T, spec, subset string, l4 bool) (*builder, *model.UpstreamSpec, string) {
	t.Helper()
	b, _ := virtual(t)
	var dr destinationRule
	if err := json.Unmarshal([]byte(`{"metadata":{"namespace":"shop","name":"dr"},"spec":`+spec+`}`), &dr); err != nil {
		t.Fatal(err)
	}
	b.w.destinationRules = []destinationRule{dr}
	id, err := b.upstream([]backend{{ns: "shop", name: "api", port: 80, weight: 1, subset: subset, l4: l4}}, "test")
	if err != "" {
		return b, nil, err
	}
	return b, &b.upstreams[id].Spec, ""
}

func TestTrafficPolicy(t *testing.T) {
	b, u, err := reached(t, `{"host":"api","trafficPolicy":{
		"connectionPool":{"tcp":{"connectTimeout":"2s","maxConnectionDuration":"60s"},"http":{"http2MaxRequests":7,"maxRequestsPerConnection":3,"idleTimeout":"9s"}},
		"loadBalancer":{"consistentHash":{"httpHeaderName":"X-User"}},
		"outlierDetection":{"consecutiveGatewayErrors":4,"baseEjectionTime":"15s","maxEjectionPercent":50},
		"retryBudget":{"percent":25}}}`, "", false)
	if err != "" || len(b.drProblems) != 0 {
		t.Fatalf("%s, problems %v", err, b.drProblems)
	}
	if c := u.CircuitBreaker; c == nil || c.MaxRequests != 7 || c.RetryBudget == nil || c.RetryBudget.Percent != 25 {
		t.Errorf("circuit breaker %+v", c)
	}
	if u.Keepalive.MaxRequests != 3 || u.Keepalive.Timeout != "9s" || u.Keepalive.MaxAge != "1m0s" {
		t.Errorf("keepalive %+v", u.Keepalive)
	}
	if f := u.PassiveHealth.MaxFails; u.Keepalive.Idle == 0 || f == nil || *f != 0 {
		t.Errorf("idle connections %d, max fails %v", u.Keepalive.Idle, f)
	}
	if u.Balancing.Algorithm != model.HashConsistent || u.Balancing.Key != "$http_x_user" {
		t.Errorf("balancing %+v", u.Balancing)
	}
	if o := u.OutlierDetection; o == nil || o.ConsecutiveErrors != 5 || o.ConsecutiveGatewayErrors != 4 || o.BaseEjectionTime != "15s" || o.MaxEjectionPercent != 50 {
		t.Errorf("outlier detection %+v", o)
	}
	act, p := b.proxyTo([]backend{{ns: "shop", name: "api", port: 80, weight: 1}}, false, proxyOpts{}, "test")
	if !p.ok() || act.Proxy == nil || act.Proxy.Timeouts.Connect != "2s" {
		t.Errorf("action %+v, %v", act, p)
	}
}

func TestTrafficPolicyMerge(t *testing.T) {
	const spec = `{"host":"api","trafficPolicy":{"loadBalancer":{"simple":"RANDOM"},"connectionPool":{"http":{"http2MaxRequests":5}},
		"portLevelSettings":[{"port":{"number":81},"loadBalancer":{"simple":"ROUND_ROBIN"}}]},
		"subsets":[{"name":"v1","trafficPolicy":{"loadBalancer":{"simple":"LEAST_REQUEST"}}},
		{"name":"v2","trafficPolicy":{"portLevelSettings":[{"port":{"number":80},"loadBalancer":{"simple":"ROUND_ROBIN"}}]}}]}`
	for subset, want := range map[string]struct {
		algorithm model.Algorithm
		limited   bool
	}{
		"":   {model.Random, true},
		"v1": {model.LeastConn, true},
		// Settings of a port replace the others whole.
		"v2": {model.RoundRobin, false},
	} {
		_, u, err := reached(t, spec, subset, false)
		if err != "" {
			t.Fatal(err)
		}
		if u.Balancing.Algorithm != want.algorithm || (u.CircuitBreaker != nil) != want.limited {
			t.Errorf("subset %q: %+v, %+v", subset, u.Balancing, u.CircuitBreaker)
		}
	}
}

func TestTrafficPolicyTLS(t *testing.T) {
	_, u, err := reached(t, `{"host":"*.shop.svc.cluster.local","trafficPolicy":{"tls":{"mode":"SIMPLE","sni":"API.example.com","subjectAltNames":["api.example.com","spiffe://x/y"]}}}`, "", false)
	if err != "" || u.TLS == nil || !u.TLS.Verify || u.TLS.ServerName != "api.example.com" || len(u.TLS.VerifyDNSNames) != 1 || len(u.TLS.VerifyURIs) != 1 {
		t.Fatalf("%s: %+v", err, u)
	}
	if _, u, err = reached(t, `{"host":"api","trafficPolicy":{"tls":{"mode":"ISTIO_MUTUAL"}}}`, "", false); err != "" || u.TLS != nil {
		t.Errorf("ISTIO_MUTUAL: %s, %+v", err, u)
	}
	// Never sent without the TLS asked for.
	b, _, err := reached(t, `{"host":"api","trafficPolicy":{"tls":{"mode":"MUTUAL","credentialName":"none"}}}`, "", false)
	if err == "" || b.drProblems["shop/dr"] == "" {
		t.Errorf("MUTUAL without its Secret: %q, %v", err, b.drProblems)
	}
}

func TestTrafficPolicyStreamAndProblems(t *testing.T) {
	b, u, err := reached(t, `{"host":"api","trafficPolicy":{"proxyProtocol":{"version":"V2"},"connectionPool":{"tcp":{"maxConnections":3},"http":{"http2MaxRequests":5}},
		"loadBalancer":{"consistentHash":{"useSourceIp":true}}}}`, "", true)
	if err != "" || u.Balancing.Key != "$remote_addr" || u.ProxyProtocol != 2 || len(b.drProblems) != 0 {
		t.Errorf("%s: %+v, problems %v", err, u, b.drProblems)
	}
	if c := u.CircuitBreaker; c == nil || c.MaxConnections != 3 || c.MaxRequests != 0 {
		t.Errorf("circuit breaker %+v", c)
	}
	b, u, _ = reached(t, `{"host":"api","trafficPolicy":{"loadBalancer":{"simple":"RANDOM","warmup":{"duration":"10s"},"localityLbSetting":{"failover":[{"from":"a","to":"b"}],"failoverPriority":["x"]}}}}`, "", false)
	if u.Warmup != nil || u.PreferZone {
		t.Errorf("%+v", u)
	}
	for _, w := range []string{"warmup", "failoverPriority", "needs outlierDetection"} {
		if !strings.Contains(b.drProblems["shop/dr"], w) {
			t.Errorf("no problem about %s: %v", w, b.drProblems)
		}
	}
}

func TestTrafficPolicyConnections(t *testing.T) {
	b, _ := virtual(t)
	var dr destinationRule
	if err := json.Unmarshal([]byte(`{"metadata":{"namespace":"shop","name":"dr"},"spec":{"host":"api","trafficPolicy":{
		"connectionPool":{"tcp":{"tcpKeepalive":{"probes":4,"time":"30s"}}},"outlierDetection":{},
		"loadBalancer":{"warmup":{"duration":"20s","aggression":2,"minimumPercent":0},"localityLbSetting":{"failover":[{"from":"kr","to":"jp"}]}}}}}`), &dr); err != nil {
		t.Fatal(err)
	}
	interval := "5s"
	b.w.mesh.TCPKeepalive = &tcpKeepalive{Probes: 9, Interval: &interval}
	b.w.regions = map[string]string{"kr-a": "kr", "jp-a": "jp"}
	up := func() *model.UpstreamSpec {
		id, err := b.upstream([]backend{{ns: "shop", name: "api", port: 80, weight: 1}}, "test")
		if err != "" {
			t.Fatal(err)
		}
		return &b.upstreams[id].Spec
	}
	if k := up().TCPKeepalive; k == nil || *k != (model.TCPKeepalive{Probes: 9, Interval: "5s"}) {
		t.Errorf("the mesh's keepalive %+v", k)
	}
	b.w.destinationRules = []destinationRule{dr}
	u := up()
	if len(b.drProblems) != 0 {
		t.Errorf("problems %v", b.drProblems)
	}
	if k := u.TCPKeepalive; k == nil || *k != (model.TCPKeepalive{Probes: 4, Time: "30s", Interval: "5s"}) {
		t.Errorf("keepalive %+v", k)
	}
	if w := u.Warmup; w == nil || w.Duration != "20s" || w.Aggression != 2 || w.MinPercent == nil || *w.MinPercent != 0 {
		t.Errorf("warmup %+v", w)
	}
	if l := u.LocalityFailover; !u.PreferZone || l == nil || l.Regions["jp-a"] != "jp" || l.Failover["kr"] != "jp" {
		t.Errorf("locality %+v", l)
	}
}

func TestEntryLocality(t *testing.T) {
	for in, want := range map[string][2]string{"": {"", ""}, "kr": {"kr", "kr"}, "kr/a": {"kr", "a"}, "kr/a/r1": {"kr", "a"}} {
		if region, zone := entryLocality(in); [2]string{region, zone} != want {
			t.Errorf("%q: %q %q", in, region, zone)
		}
	}
}

func TestReadCredentials(t *testing.T) {
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path]++
		if r.URL.Path != "/api/v1/namespaces/shop/secrets/up-cacert" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"metadata":{"namespace":"shop","name":"up-cacert"},"type":"Opaque","data":{"cacert":"Q0E="}}`))
	}))
	defer srv.Close()
	b, _ := virtual(t)
	w := b.w
	w.gatewayClasses = []gatewayClass{{Metadata: objectMeta{Name: "proxelo"}}}
	w.gatewayClasses[0].Spec.ControllerName = GatewayController
	g := gateway{Metadata: objectMeta{Namespace: "shop", Name: "wp"}}
	g.Spec.GatewayClassName = "proxelo"
	g.Spec.Listeners = []gatewayListener{{Name: "mesh", Protocol: proxyListener}}
	w.gateways = []gateway{g}
	w.secrets = map[string]secret{}
	if err := json.Unmarshal([]byte(`[{"spec":{"host":"api","subsets":[{"name":"v1","trafficPolicy":{"portLevelSettings":[{"port":{"number":80},"tls":{"mode":"SIMPLE","credentialName":"up"}}]}}]}}]`), &w.destinationRules); err != nil {
		t.Fatal(err)
	}
	k := &Controller{c: &Client{base: srv.URL, http: srv.Client()}}
	if err := k.readCredentials(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	if got := string(w.secrets["shop/up-cacert"].Data["ca.crt"]); got != "CA" || len(w.secrets) != 1 || len(asked) != 2 {
		t.Errorf("ca %q, %d Secrets, asked %v", got, len(w.secrets), asked)
	}
}
