package kube

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

// virtual builds the routes the VirtualServices give port 80 of shop/api,
// in the order they are tried.
func virtual(t *testing.T, vss ...string) (*builder, []*model.Route) {
	t.Helper()
	w := &world{services: map[string]service{}, namespaces: map[string]namespace{}}
	for _, s := range []string{
		`{"metadata":{"namespace":"shop","name":"api"},"spec":{"clusterIP":"10.0.0.10","ports":[{"name":"http","port":80},{"name":"tcp-db","port":5432}]}}`,
		`{"metadata":{"namespace":"shop","name":"web"},"spec":{"clusterIP":"10.0.0.11","ports":[{"name":"http","port":8080}]}}`,
	} {
		var svc service
		if err := json.Unmarshal([]byte(s), &svc); err != nil {
			t.Fatal(err)
		}
		w.services[svc.Metadata.key()] = svc
	}
	var dr destinationRule
	if err := json.Unmarshal([]byte(`{"metadata":{"namespace":"shop","name":"api"},"spec":{"host":"api","subsets":[
		{"name":"v1","labels":{"version":"v1"}},{"name":"v2","labels":{"version":"v2","app":"api"}}]}}`), &dr); err != nil {
		t.Fatal(err)
	}
	w.destinationRules = []destinationRule{dr}
	for _, s := range vss {
		var vs virtualService
		if err := json.Unmarshal([]byte(s), &vs); err != nil {
			t.Fatal(err)
		}
		w.virtualServices = append(w.virtualServices, vs)
	}
	g := &gateway{}
	g.Metadata.Namespace, g.Metadata.Name = "shop", "wp"
	g.Spec.Listeners = []gatewayListener{{Name: "mesh", Port: 15088, Protocol: proxyListener}}
	b := newBuilder(w, "0.0.0.0")
	b.gateway = g
	if !b.meshed() {
		t.Fatal("the Gateway is no waypoint")
	}
	l := &model.Listener{Meta: meta(model.ListenerKind, "mesh", "listener/mesh")}
	b.virtualRoutes(acceptedListener{gw: g, l: l}, w.services["shop/api"], 80)
	out := slices.Clone(b.routes)
	out = slices.DeleteFunc(out, func(r *model.Route) bool { return b.extra[r.ID] })
	slices.SortStableFunc(out, func(x, y *model.Route) int { return int(x.Spec.Tier) - int(y.Spec.Tier) })
	return b, out
}

func vsOf(rules string) string {
	return `{"metadata":{"namespace":"shop","name":"vs"},"spec":{"hosts":["api"],"http":[` + rules + `]}}`
}

func TestVirtualServiceSubsets(t *testing.T) {
	b, rs := virtual(t, vsOf(`{"match":[{"headers":{"x-user":{"exact":"a"}}},{"uri":{"prefix":"/v2"}}],"route":[{"destination":{"host":"api","subset":"v2"}}],"timeout":"3s","retries":{"attempts":2,"retryOn":"gateway-error"}},
		{"route":[{"destination":{"host":"api.shop.svc.cluster.local","subset":"v1"}}]}`))
	if len(b.vsProblems) != 0 || len(rs) != 3 {
		t.Fatalf("%d routes, problems %v", len(rs), b.vsProblems)
	}
	// Order beats specificity: each match has a tier of its own.
	if rs[0].Spec.Match.Headers[0].Value != "a" || rs[1].Spec.Match.Path.Value != "/v2" || rs[0].Spec.Tier == rs[1].Spec.Tier {
		t.Errorf("order %+v, %+v", rs[0].Spec.Match, rs[1].Spec.Match)
	}
	for i, want := range [][]string{{"shop/api", "app=api", "version=v2"}, {"shop/api", "app=api", "version=v2"}, {"shop/api", "version=v1"}} {
		p := rs[i].Spec.Action.Proxy
		if p == nil {
			t.Fatalf("route %d: %+v", i, rs[i].Spec.Action)
		}
		if d := b.upstreams[p.Upstream].Spec.Discovery; d == nil || !slices.Equal(d.Selector, want) {
			t.Errorf("route %d: %+v, want %v", i, d, want)
		}
	}
	if p := rs[0].Spec.Action.Proxy; p.Timeouts.Request != "3s" || p.Retry == nil || p.Retry.Tries != 3 {
		t.Errorf("timeouts %+v, retry %+v", p.Timeouts, p.Retry)
	}
}

// Weighted destinations are routes of their own, which need the rule's
// timeouts and faults too.
func TestVirtualServiceWeights(t *testing.T) {
	b, rs := virtual(t, vsOf(`{"route":[{"destination":{"host":"api","subset":"v1"},"weight":90},{"destination":{"host":"web"},"weight":10}],
		"timeout":"2s","fault":{"abort":{"httpStatus":503,"percentage":{"value":50}}}}`))
	if len(b.vsProblems) != 0 || len(rs) != 1 {
		t.Fatalf("%d routes, problems %v", len(rs), b.vsProblems)
	}
	n := 0
	for _, r := range b.routes {
		if !b.extra[r.ID] {
			continue
		}
		n++
		if p := r.Spec.Action.Proxy; p == nil || p.Timeouts.Request != "2s" {
			t.Errorf("branch action %+v", r.Spec.Action)
		}
		if f := r.Spec.Fault; f == nil || f.Abort == nil || f.Abort.Status != 503 || f.Abort.Percent != "50.00%" {
			t.Errorf("branch fault %+v", f)
		}
	}
	if n != 2 {
		t.Errorf("%d branches", n)
	}
}

func TestVirtualServiceRewrites(t *testing.T) {
	for name, c := range map[string]struct{ rule, path, want string }{
		"prefix":       {`{"match":[{"uri":{"prefix":"/old/"}}],"rewrite":{"uri":"/new/"},"route":[{"destination":{"host":"api"}}]}`, "/old/x", "/new/x"},
		"exact":        {`{"match":[{"uri":{"exact":"/old"}}],"rewrite":{"uri":"/new"},"route":[{"destination":{"host":"api"}}]}`, "/old", "/new"},
		"ignored case": {`{"match":[{"uri":{"prefix":"/old"},"ignoreUriCase":true}],"rewrite":{"uri":"/new"},"route":[{"destination":{"host":"api"}}]}`, "/OLD/x", "/new/x"},
		"regex":        {`{"rewrite":{"uriRegexRewrite":{"match":"/service/([^/]+)(/.*)","rewrite":"\\2/instance/\\1"}},"route":[{"destination":{"host":"api"}}]}`, "/service/foo/v1", "/v1/instance/foo"},
	} {
		b, rs := virtual(t, vsOf(c.rule))
		if len(b.vsProblems) != 0 || len(rs) != 1 || len(rs[0].Spec.Rewrite) != 1 {
			t.Errorf("%s: %d routes, problems %v", name, len(rs), b.vsProblems)
			continue
		}
		rw := rs[0].Spec.Rewrite[0]
		if strings.Contains(rw.Replacement, "${") {
			t.Errorf("%s: %s: the proxy takes captures as $1 only", name, rw.Replacement)
		}
		to := regexp.MustCompile(`\$(\d)`).ReplaceAllString(rw.Replacement, "$${$1}")
		if got := regexp.MustCompile(rw.Regex).ReplaceAllString(c.path, to); got != c.want {
			t.Errorf("%s: %s, want %s (%+v)", name, got, c.want, rw)
		}
	}
}

func TestVirtualServiceAnswers(t *testing.T) {
	for name, c := range map[string]struct {
		rule   string
		status uint32
		text   string
	}{
		"redirect":        {`{"redirect":{"uri":"/there","authority":"example.com"}}`, 301, "$scheme://example.com/there$is_args$args"},
		"redirect scheme": {`{"redirect":{"scheme":"https","redirectCode":308}}`, 308, "https://$host$request_uri"},
		"response":        {`{"directResponse":{"status":418,"body":{"string":"tea"}}}`, 418, "tea"},
		// What cannot be converted fails closed.
		"no subset":    {`{"route":[{"destination":{"host":"api","subset":"v9"}}]}`, 500, ""},
		"outside host": {`{"route":[{"destination":{"host":"example.com"}}]}`, 500, ""},
	} {
		b, rs := virtual(t, vsOf(c.rule))
		if len(rs) != 1 || rs[0].Spec.Action.Return == nil {
			t.Errorf("%s: %d routes", name, len(rs))
			continue
		}
		if r := rs[0].Spec.Action.Return; r.Status != c.status || r.Text != c.text {
			t.Errorf("%s: %+v", name, r)
		}
		if (c.status == 500) != (b.vsProblems["shop/vs"] != "") {
			t.Errorf("%s: problems %v", name, b.vsProblems)
		}
	}
}

func TestVirtualServiceApplies(t *testing.T) {
	to := `"http":[{"route":[{"destination":{"host":"api"}}]}]`
	for name, c := range map[string]struct {
		vs   string
		want int
	}{
		"full name":        {`{"metadata":{"namespace":"shop","name":"a"},"spec":{"hosts":["api.shop.svc.cluster.local"],` + to + `}}`, 1},
		"wildcard":         {`{"metadata":{"namespace":"shop","name":"a"},"spec":{"hosts":["*.shop.svc.cluster.local"],` + to + `}}`, 1},
		"other host":       {`{"metadata":{"namespace":"shop","name":"a"},"spec":{"hosts":["web"],` + to + `}}`, 0},
		"other namespace":  {`{"metadata":{"namespace":"else","name":"a"},"spec":{"hosts":["api.shop.svc.cluster.local"],` + to + `}}`, 0},
		"ingress gateways": {`{"metadata":{"namespace":"shop","name":"a"},"spec":{"hosts":["api"],"gateways":["gw"],` + to + `}}`, 0},
		"mesh too":         {`{"metadata":{"namespace":"shop","name":"a"},"spec":{"hosts":["api"],"gateways":["gw","mesh"],` + to + `}}`, 1},
		"other port":       {vsOf(`{"match":[{"port":81}],"route":[{"destination":{"host":"api"}}]}`), 0},
		"source labels":    {vsOf(`{"match":[{"sourceLabels":{"app":"x"}}],"route":[{"destination":{"host":"api"}}]}`), 0},
	} {
		if _, rs := virtual(t, c.vs); len(rs) != c.want {
			t.Errorf("%s: %d routes, want %d", name, len(rs), c.want)
		}
	}
}

func TestVirtualServiceDelegate(t *testing.T) {
	b, rs := virtual(t, vsOf(`{"match":[{"uri":{"prefix":"/shop"}}],"timeout":"4s","delegate":{"name":"d"}}`),
		`{"metadata":{"namespace":"shop","name":"d"},"spec":{"http":[{"match":[{"uri":{"exact":"/shop/cart"}}],"route":[{"destination":{"host":"web"}}]}]}}`)
	if len(rs) != 1 || len(b.vsProblems) != 0 {
		t.Fatalf("%d routes, problems %v", len(rs), b.vsProblems)
	}
	r := rs[0].Spec
	if r.Match.Path.Type != model.PathExact || r.Match.Path.Value != "/shop/cart" || !strings.Contains(r.Match.Expr, `startsWith("/shop")`) || r.Action.Proxy.Timeouts.Request != "4s" {
		t.Errorf("%+v", r)
	}
}

func TestVirtualServiceTCP(t *testing.T) {
	b, _ := virtual(t, `{"metadata":{"namespace":"shop","name":"vs"},"spec":{"hosts":["api"],"tcp":[
		{"match":[{"port":5432}],"route":[{"destination":{"host":"api","subset":"v2"}}]},
		{"match":[{"port":6000}],"route":[{"destination":{"host":"api","subset":"v1"},"weight":25},{"destination":{"host":"gone"},"weight":25},{"destination":{"host":"api","subset":"v2"},"weight":50},{"destination":{"host":"web"},"weight":0}]}]}}`)
	svc := b.w.services["shop/api"]
	six := svc.Spec.Ports[1]
	six.Name, six.Port = "tcp-six", 6000
	svc.Spec.Ports = append(svc.Spec.Ports, six)
	b.w.services["shop/api"] = svc
	bs, source, ok := b.virtualStream(b.gateway, svc, 5432)
	if !ok || len(bs) != 1 || bs[0].invalid || bs[0].port != 5432 || !slices.Equal(bs[0].podLabels, []string{"app=api", "version=v2"}) {
		t.Fatalf("%+v", bs)
	}
	if r, ok := b.streamTo(bs, source); !ok || r.Target != "" || b.upstreams[r.Upstream] == nil {
		t.Errorf("one destination: %+v", r)
	}

	bs, source, ok = b.virtualStream(b.gateway, svc, 6000)
	if !ok || len(bs) != 3 || !bs[1].invalid || b.vsProblems["shop/vs"] == "" {
		t.Fatalf("%+v, %v", bs, b.vsProblems)
	}
	r, ok := b.streamTo(bs, source)
	if !ok || !b.upstreams[r.Upstream].Spec.Dynamic || len(b.lookups) != 1 {
		t.Fatalf("%+v, lookups %v", r, b.lookups)
	}
	names := map[string]bool{}
	for _, u := range b.upstreams {
		names[u.Name] = true
	}
	for _, lk := range b.lookups {
		bk := lk.Spec.Split.Buckets
		if r.Target != "$"+lk.Spec.Variable || len(bk) != 3 || bk[0].Percent != "25.00%" || bk[1].Percent != "25.00%" || bk[2].Percent != "*" {
			t.Fatalf("%+v, %+v", r, bk)
		}
		// The share of the unknown destination goes nowhere.
		if !names[bk[0].Value] || bk[1].Value != "-" || !names[bk[2].Value] || bk[0].Value == bk[2].Value {
			t.Errorf("%+v", bk)
		}
		if es := model.Validate(lk); len(es) > 0 {
			t.Error(es.Err())
		}
	}
	if _, ok := b.streamTo([]backend{{invalid: true, weight: 1}, {invalid: true, weight: 1}}, source); ok {
		t.Error("a route without a usable destination")
	}
}
