package kube

import (
	"reflect"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

func TestEnvoySession(t *testing.T) {
	filter := func(cookie, more string) string {
		return `,"session_state":{"name":"c","typed_config":{"@type":"type.googleapis.com/` + cookieStateType + `","cookie":{` + cookie + `}}}` + more
	}
	for _, c := range []struct {
		conf, problem string
		want          *model.Sticky
	}{
		{filter(`"name":"s","ttl":"90.5s","path":"/","attributes":[{"name":"SameSite","value":"Lax"},{"name":"Secure"}]`, ""), "",
			&model.Sticky{Type: model.StickyCookie, Cookie: "s", MaxAge: "90s", HTTPOnly: true, Secure: true, SameSite: "lax"}},
		{filter(`"name":"s","ttl":"0s"`, ""), "", &model.Sticky{Type: model.StickyCookie, Cookie: "s", HTTPOnly: true}},
		{"", "", nil},
		{filter(`"name":"s"`, `,"strict":true`), "strict", nil},
		{filter(`"name":"s","path":"/a"`, ""), "path /a", nil},
		{filter(`"ttl":"1s"`, ""), "needs a name", nil},
		{`,"session_state":{"typed_config":{"@type":"type.googleapis.com/a.Header"}}`, "a.Header", nil},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(sessionType, c.conf))
		if got := b.envoyFilters(g, svc, 80).sticky; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v", c.conf, got)
		}
		if p := b.efProblems["shop/f"]; !strings.Contains(p, c.problem) || (c.problem == "") != (p == "") {
			t.Errorf("%s: problems %q", c.conf, p)
		}
	}
	conf := map[string]any{"strict": true}
	if st, err := envoySession(conf, map[string]any{"disabled": true}); st != nil || err != nil {
		t.Errorf("disabled: %+v, %v", st, err)
	}
	if st, err := envoySession(conf, map[string]any{"stateful_session": map[string]any{}}); st != nil || err != nil {
		t.Errorf("a route's own: %+v, %v", st, err)
	}
}

func TestEnvoyHTTP1Bridge(t *testing.T) {
	for _, c := range []struct {
		conf, problem string
		want          *model.GrpcHTTP1Bridge
	}{
		{"", "", &model.GrpcHTTP1Bridge{}},
		{`,"upgrade_protobuf_to_grpc":true,"ignore_query_parameters":true`, "", &model.GrpcHTTP1Bridge{UpgradeProtobuf: true, IgnoreQuery: true}},
		{`,"other":1`, "other", nil},
	} {
		b, g, svc := envoyBuilder(t, envoyHTTPFilter(http1BridgeType, c.conf))
		got := b.envoyFilters(g, svc, 80).http1Bridge
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v", c.conf, got)
		}
		if p := b.efProblems["shop/f"]; !strings.Contains(p, c.problem) || (c.problem == "") != (p == "") {
			t.Errorf("%s: problems %q", c.conf, p)
		}
		a := model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{}}
		(&siteBuild{http1Bridge: got}).transcode(&a)
		if a.Grpc.HTTP1Bridge != got {
			t.Errorf("%s: action %+v", c.conf, a.Grpc)
		}
	}
}

// The site gets an upstream of its own; the shared one stays as it is.
func TestOwnUpstream(t *testing.T) {
	b, _, _ := envoyBuilder(t, envoyHTTPFilter(grpcWebType, ""))
	up := func(id string, targets ...model.Target) {
		b.upstreams[id] = &model.Upstream{Meta: model.Meta{ID: id, Name: id}, Spec: model.UpstreamSpec{Targets: targets}}
	}
	up("one", model.Target{Address: "10.0.0.1:80", Weight: 1})
	up("two", model.Target{Address: "10.0.0.1:80", Weight: 1}, model.Target{Address: "10.0.0.2:80", Weight: 1})
	s := &siteBuild{site: &model.Site{Meta: model.Meta{ID: "site"}}, grpcWeb: true,
		sticky: &model.Sticky{Type: model.StickyCookie, Cookie: "s"}, stickyFrom: &envoyFilter{}}
	shared := &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "one"}}
	a := model.Action{Type: model.ActionGrpc, Grpc: shared}
	s.transcode(&a)
	b.ownUpstream(s, &a, "test")
	if u := b.upstreams[a.Grpc.Upstream]; a.Grpc.Upstream == "one" || u == nil || u.Spec.Sticky != s.sticky || !a.Grpc.Web {
		t.Errorf("action %+v, upstream %+v", a.Grpc, u)
	}
	if shared.Upstream != "one" || shared.Web || b.upstreams["one"].Spec.Sticky != nil {
		t.Errorf("the shared ones changed: %+v", shared)
	}
	a = model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "two"}}
	b.ownUpstream(s, &a, "test")
	if a.Proxy.Upstream != "two" || !strings.Contains(b.efProblems[s.stickyFrom.Metadata.key()], "weighted") {
		t.Errorf("weighted: %+v, %v", a.Proxy, b.efProblems)
	}
	// The limit applies to weighted backends too, beside the shared
	// upstream's other limits.
	b.upstreams["two"].Spec.CircuitBreaker = &model.CircuitBreaker{MaxRequests: 7}
	s.adaptive = &model.AdaptiveConcurrency{Percentile: 50}
	b.ownUpstream(s, &a, "test")
	u := b.upstreams[a.Proxy.Upstream]
	if c := u.Spec.CircuitBreaker; a.Proxy.Upstream == "two" || c == nil || c.MaxRequests != 7 || c.Adaptive != s.adaptive || u.Spec.Sticky != nil {
		t.Errorf("adaptive: %+v, %+v", a.Proxy, u)
	}
	if b.upstreams["two"].Spec.CircuitBreaker.Adaptive != nil {
		t.Error("the shared upstream changed")
	}
}
