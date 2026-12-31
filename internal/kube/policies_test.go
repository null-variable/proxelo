package kube

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

// nativeSetup is setup with one Gateway of an HTTPS listener, the HTTPRoutes
// open and app on it, and the policies given by collection.
func nativeSetup(t *testing.T, policies map[string][]string) (*fakeAPI, *Controller, func() model.Config) {
	t.Helper()
	api, k, st, _ := setup(t)
	k.wasm.fetch = func(context.Context, string, string, []byte) ([]byte, error) {
		return []byte("\x00asm\x01\x00\x00\x00"), nil
	}
	api.objects["/apis/networking.k8s.io/v1/ingresses"] = nil
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{obj(t, `{"metadata":{"namespace":"shop","name":"gw","generation":1},"spec":{"gatewayClassName":"proxelo","listeners":[
		{"name":"https","port":8443,"protocol":"HTTPS","tls":{"certificateRefs":[{"name":"shop-tls"}]}}]}}`)}
	route := func(name string) any {
		return obj(t, fmt.Sprintf(`{"metadata":{"namespace":"shop","name":%q,"generation":1},"spec":{"parentRefs":[{"name":"gw"}],"hostnames":["%s.example.com"],
			"rules":[{"backendRefs":[{"name":"web","port":80}]}]}}`, name, name))
	}
	api.objects["/apis/gateway.networking.k8s.io/v1/httproutes"] = []any{route("open"), route("app")}
	api.objects["/api/v1/namespaces/shop/secrets/oidc"] = []any{obj(t, `{"metadata":{"namespace":"shop","name":"oidc"},"data":{"client-secret":"czNjcmV0"}}`)}
	api.objects["/api/v1/namespaces/shop/secrets/ech"] = []any{map[string]any{"metadata": map[string]any{"namespace": "shop", "name": "ech"},
		"data": map[string]any{"ech.pem": []byte(readFile(t, "ech.pem"))}}}
	for path, items := range policies {
		for _, s := range items {
			api.objects[path] = append(api.objects[path], obj(t, s))
		}
	}
	return api, k, func() model.Config {
		t.Helper()
		if err := k.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		head, err := st.Head(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
}

const (
	onGateway = `"targetRefs":[{"group":"gateway.networking.k8s.io","kind":"Gateway","name":"gw"}]`
	onApp     = `"targetRefs":[{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"app"}]`
)

func native(name, spec string) string {
	return fmt.Sprintf(`{"metadata":{"namespace":"shop","name":%q,"generation":4},"spec":{%s}}`, name, spec)
}

// guarded are the types of the native policies of the route of host, in
// order, and the status it answers itself.
func guardedBy(t *testing.T, cfg model.Config, host string) (types []model.PolicyType, status uint32) {
	t.Helper()
	for _, s := range cfg.Sites {
		if len(s.Spec.Hostnames) != 1 || s.Spec.Hostnames[0].Value != host {
			continue
		}
		if len(s.Spec.Routes) != 1 {
			t.Fatalf("%s has %d routes", host, len(s.Spec.Routes))
		}
		for _, r := range cfg.Routes {
			if r.ID != s.Spec.Routes[0] {
				continue
			}
			for _, id := range r.Spec.Policies {
				i := slices.IndexFunc(cfg.Policies, func(p *model.Policy) bool { return p.ID == id })
				types = append(types, cfg.Policies[i].Spec.Type)
			}
			if a := r.Spec.Action.Return; a != nil {
				status = a.Status
			}
			return types, status
		}
	}
	t.Fatalf("no route for %s", host)
	return nil, 0
}

// policyCond is the condition typ of target i in the status written.
func policyCond(t *testing.T, api *fakeAPI, plural, name string, i int, typ string) (status, message string) {
	t.Helper()
	p := api.patches[proxeloAPI+"namespaces/shop/"+plural+"/"+name+"/status"]
	if p == nil {
		p = api.patches[proxeloAPI+"namespaces/shop/"+plural+"/"+name]
	}
	st, _ := p["status"].(map[string]any)
	as, _ := st["ancestors"].([]any)
	if i >= len(as) {
		t.Fatalf("%s %s: no ancestor %d in %v; patched %v", plural, name, i, p, keys(api.patches))
	}
	for _, c := range as[i].(map[string]any)["conditions"].([]any) {
		if c := c.(map[string]any); c["type"] == typ {
			return c["status"].(string), c["message"].(string)
		}
	}
	t.Fatalf("%s %s: no condition %s", plural, name, typ)
	return "", ""
}

// TestNativePolicies: the milestone of issue 41. A Gateway-wide firewall
// guards every route, before the sign-in and script of the one route that
// has them; the HTTPS port gets HTTP/3 and the Secret's ECH keys.
func TestNativePolicies(t *testing.T) {
	api, _, sync := nativeSetup(t, map[string][]string{
		wafPoliciesPath:      {native("waf", onGateway+`,"paranoia":2,"exceptions":[{"rule":942100,"path":"/search"}],"denial":{"status":406,"body":"no"}`)},
		oidcPoliciesPath:     {native("login", onApp+`,"issuer":"https://id.example.com","clientID":"app","clientSecretRef":{"name":"oidc"}`)},
		luaPoliciesPath:      {native("hook", onApp+`,"script":"function envoy_on_request(h) h:httpCall(\"api\", {}, \"\", 100) end","backends":[{"name":"api","backendRef":{"name":"api","port":8080}}]`)},
		listenerPoliciesPath: {native("edge", onGateway+`,"http3":true,"ech":{"secretRefs":[{"name":"ech"}]}`)},
	})
	cfg := sync()
	if got, _ := guardedBy(t, cfg, "open.example.com"); !slices.Equal(got, []model.PolicyType{model.PolicyWAF}) {
		t.Errorf("open: %v", got)
	}
	if got, _ := guardedBy(t, cfg, "app.example.com"); !slices.Equal(got, []model.PolicyType{model.PolicyWAF, model.PolicyOIDC, model.PolicyWasm}) {
		t.Errorf("app: %v", got)
	}
	for _, p := range cfg.Policies {
		switch s := p.Spec; s.Type {
		case model.PolicyWAF:
			if w := s.WAF; w.Mode != model.WAFBlock || w.Phase != model.WasmAuthn || !w.RequestBody || w.FailOpen || w.Paranoia != 2 || len(w.Exceptions) != 1 || w.Denial.Status != 406 {
				t.Errorf("waf: %+v", w)
			}
		case model.PolicyOIDC:
			if s.OIDC.ClientSecret != "s3cret" {
				t.Errorf("client secret %q", s.OIDC.ClientSecret)
			}
		case model.PolicyWasm:
			if len(s.Wasm.Upstreams) != 1 || s.Wasm.Upstreams["api"] == "" {
				t.Errorf("lua calls %v", s.Wasm.Upstreams)
			}
		}
	}
	var tls *model.Listener
	for _, l := range cfg.Listeners {
		if l.Spec.Address == "0.0.0.0:8443" {
			tls = l
		}
	}
	if tls == nil || !tls.Spec.HTTP3 || len(tls.Spec.TLS.ECHKeys) != 1 {
		t.Errorf("listener: %+v", tls)
	}
	for plural, name := range map[string]string{"wafpolicies": "waf", "oidcpolicies": "login", "luapolicies": "hook", "listenerpolicies": "edge"} {
		for _, typ := range []string{"Accepted", "ResolvedRefs"} {
			if s, m := policyCond(t, api, plural, name, 0, typ); s != "True" {
				t.Errorf("%s: %s is %s: %s", name, typ, s, m)
			}
		}
	}

	// The Secret is read again with each sync; one that is gone is told.
	api.mu.Lock()
	delete(api.objects, "/api/v1/namespaces/shop/secrets/ech")
	api.mu.Unlock()
	cfg = sync()
	if s, m := policyCond(t, api, "listenerpolicies", "edge", 0, "ResolvedRefs"); s != "False" || !strings.Contains(m, "shop/ech not found") {
		t.Errorf("without the Secret: %s %s", s, m)
	}
}

// TestNativePoliciesFailClosed: a route whose policy cannot be used answers
// 500, and the policy's status says why.
func TestNativePoliciesFailClosed(t *testing.T) {
	const login = `,"issuer":"https://id.example.com","clientID":"app","clientSecretRef":{"name":"oidc"}`
	for name, tc := range map[string]struct {
		path, plural, spec string
		fetch              error
		cond, message      string
		open               uint32
	}{
		"no secret":     {oidcPoliciesPath, "oidcpolicies", onApp + strings.Replace(login, `"oidc"`, `"gone"`, 1), nil, "ResolvedRefs", "shop/gone not found", 0},
		"no key":        {oidcPoliciesPath, "oidcpolicies", onApp + strings.Replace(login, `"oidc"`, `"oidc","key":"x"`, 1), nil, "ResolvedRefs", "has no x", 0},
		"bad issuer":    {oidcPoliciesPath, "oidcpolicies", onApp + strings.Replace(login, "https://", "", 1), nil, "Accepted", "issuer", 0},
		"no module":     {wafPoliciesPath, "wafpolicies", onGateway, errors.New("registry is down"), "ResolvedRefs", "registry is down", 500},
		"bad exception": {wafPoliciesPath, "wafpolicies", onGateway + `,"exceptions":[{"rule":1,"path":"/a b"}]`, nil, "Accepted", "exceptions[0]", 500},
		"bad script":    {luaPoliciesPath, "luapolicies", onApp + `,"script":"function ("`, nil, "Accepted", "script", 0},
		"no backend":    {luaPoliciesPath, "luapolicies", onApp + `,"script":"x = 1","backends":[{"name":"a","backendRef":{"name":"gone","port":1}}]`, nil, "ResolvedRefs", "backend a", 0},
	} {
		t.Run(name, func(t *testing.T) {
			api, k, sync := nativeSetup(t, map[string][]string{tc.path: {native("p", tc.spec)}})
			if tc.fetch != nil {
				k.wasm.fetch = func(context.Context, string, string, []byte) ([]byte, error) { return nil, tc.fetch }
			}
			cfg := sync()
			if _, got := guardedBy(t, cfg, "app.example.com"); got != 500 {
				t.Errorf("app answers %d", got)
			}
			if _, got := guardedBy(t, cfg, "open.example.com"); got != tc.open {
				t.Errorf("open answers %d, want %d", got, tc.open)
			}
			if s, m := policyCond(t, api, tc.plural, "p", 0, tc.cond); s != "False" || !strings.Contains(m, tc.message) {
				t.Errorf("%s is %s: %s", tc.cond, s, m)
			}
		})
	}
}

// TestNativePolicyTargets: a target that is not there, or that an older
// OIDCPolicy has, is told, and the others still apply.
func TestNativePolicyTargets(t *testing.T) {
	const login = `,"issuer":"https://id.example.com","clientID":"app","clientSecretRef":{"name":"oidc"}`
	const gone = `"targetRefs":[{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"gone"},{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"app"}]`
	api, _, sync := nativeSetup(t, map[string][]string{
		oidcPoliciesPath: {native("a", gone+login), native("b", onApp+login)},
		wafPoliciesPath:  {native("w", `"targetRefs":[{"group":"gateway.networking.k8s.io","kind":"Gateway","name":"gw","sectionName":"nope"}]`)},
	})
	cfg := sync()
	if got, _ := guardedBy(t, cfg, "app.example.com"); !slices.Equal(got, []model.PolicyType{model.PolicyOIDC}) {
		t.Errorf("app: %v", got)
	}
	for _, c := range []struct {
		plural, name string
		target       int
		want, says   string
	}{
		{"oidcpolicies", "a", 0, "False", "no HTTPRoute shop/gone"},
		{"oidcpolicies", "a", 1, "True", ""},
		{"oidcpolicies", "b", 0, "False", "OIDCPolicy a has this target"},
		{"wafpolicies", "w", 0, "False", "no listener nope"},
	} {
		if s, m := policyCond(t, api, c.plural, c.name, c.target, "Accepted"); s != c.want || !strings.Contains(m, c.says) {
			t.Errorf("%s %d: %s %s", c.name, c.target, s, m)
		}
	}
}
