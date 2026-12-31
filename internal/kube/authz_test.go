package kube

import (
	"encoding/json"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"

	"github.com/null-variable/proxelo/internal/model"
)

// TestAuthorization evaluates what AuthorizationPolicies become for a few
// requests, with the library the expressions are checked with.
func TestAuthorization(t *testing.T) {
	env, err := cel.NewEnv(cel.Variable("request", cel.DynType), cel.Variable("auth", cel.DynType), ext.Network())
	if err != nil {
		t.Fatal(err)
	}
	type req struct {
		principal, method, path, host, src, client string
		port                                       int
		headers                                    map[string]string
		claims                                     map[string]any
	}
	web := req{principal: "spiffe://cluster.local/ns/shop/sa/web", method: "GET", path: "/api/items", host: "api.shop:8080", src: "10.1.2.3", client: "192.0.2.7", port: 8080}
	with := func(f func(*req)) req { r := web; f(&r); return r }
	pass := func(z *model.AuthorizationPolicy, r req) bool {
		h := map[string]string{"host": r.host}
		for k, v := range r.headers {
			h[k] = v
		}
		vars := map[string]any{
			"request": map[string]any{"method": r.method, "path": "/rewritten", "remote_addr": r.client, "headers": h},
			"auth": map[string]any{"principal": r.principal, "source_ip": r.src, "destination_ip": "10.0.0.10", "destination_port": r.port,
				"server_name": "", "request_path": r.path, "claims": r.claims},
		}
		holds := func(e string) (bool, bool) {
			if err := model.CheckAuthExpr(e); err != nil {
				t.Fatalf("%s: %v", e, err)
			}
			ast, iss := env.Compile(e)
			if iss.Err() != nil {
				t.Fatalf("%s: %v", e, iss.Err())
			}
			p, err := env.Program(ast)
			if err != nil {
				t.Fatal(err)
			}
			v, _, err := p.Eval(vars)
			if err != nil {
				return false, false
			}
			b, ok := v.Value().(bool)
			return b, ok
		}
		for _, e := range z.Deny {
			if b, ok := holds(e); b || !ok {
				return false
			}
		}
		for _, e := range z.Allow {
			if b, _ := holds(e); b {
				return true
			}
		}
		return len(z.Allow) == 0
	}
	other := with(func(r *req) { r.principal = "spiffe://cluster.local/ns/shop/sa/website" })
	none := with(func(r *req) { r.principal = "" })
	in := func(domain string) req {
		return with(func(r *req) { r.principal = "spiffe://" + domain + "/ns/shop/sa/web" })
	}
	moved := meshConfig{TrustDomain: "new", TrustDomainAliases: []string{"old"}}
	for name, c := range map[string]struct {
		spec     string
		yes, no  []req
		tcp, nil bool
		mesh     meshConfig
	}{
		// cluster.local stands for the mesh's trust domain and its aliases.
		"renamed domain": {spec: `{"rules":[{"from":[{"source":{"principals":["cluster.local/ns/shop/sa/web"]}}]}]}`, mesh: moved,
			yes: []req{in("new"), in("old")}, no: []req{in("far"), web}},
		"deny in a renamed domain": {spec: `{"action":"DENY","rules":[{"when":[{"key":"source.principal","values":["old/ns/shop/sa/web"]}]}]}`, mesh: moved,
			yes: []req{in("far")}, no: []req{in("new"), in("old")}},
		"foreign domain": {spec: `{"rules":[{"from":[{"source":{"principals":["far/ns/shop/sa/web"]}}]}]}`, mesh: moved,
			yes: []req{in("far")}, no: []req{in("new"), in("old")}},
		"any domain": {spec: `{"rules":[{"from":[{"source":{"principals":["*/ns/shop/sa/web"]}}]}]}`, mesh: moved,
			yes: []req{in("new"), in("far")}, no: []req{none}},
		"trust domains": {spec: `{"rules":[{"from":[{"source":{"trustDomains":["new"]}}]}]}`, mesh: moved,
			yes: []req{in("new"), in("old")}, no: []req{in("far")}},
		"principal": {spec: `{"rules":[{"from":[{"source":{"principals":["cluster.local/ns/shop/sa/web"]}}]}]}`, yes: []req{web}, no: []req{other, none}},
		"account":   {spec: `{"rules":[{"from":[{"source":{"serviceAccounts":["web"]}}]}]}`, yes: []req{web}, no: []req{other, none}},
		"namespace": {spec: `{"rules":[{"from":[{"source":{"namespaces":["sh*"]}}]}]}`, yes: []req{web, other}, no: []req{none, with(func(r *req) { r.principal = "spiffe://cluster.local/ns/x/sa/web" })}},
		"not":       {spec: `{"action":"DENY","rules":[{"from":[{"source":{"notNamespaces":["shop"]}}]}]}`, yes: []req{web}, no: []req{none}},
		"operation": {spec: `{"rules":[{"to":[{"operation":{"methods":["GET"],"paths":["/api/*"],"notPaths":["/api/secret"]}}]}]}`,
			yes: []req{web}, no: []req{with(func(r *req) { r.method = "POST" }), with(func(r *req) { r.path = "/api/secret" }), with(func(r *req) { r.path = "/other" })}},
		"template": {spec: `{"rules":[{"to":[{"operation":{"paths":["/api/{*}/x"]}}]}]}`,
			yes: []req{with(func(r *req) { r.path = "/api/1/x" })}, no: []req{with(func(r *req) { r.path = "/api/1/2/x" })}},
		"host": {spec: `{"rules":[{"to":[{"operation":{"hosts":["API.shop:*"]}}]}]}`, yes: []req{web}, no: []req{with(func(r *req) { r.host = "x" })}},
		"port": {spec: `{"rules":[{"to":[{"operation":{"ports":["8080"]}}]}]}`, yes: []req{web}, no: []req{with(func(r *req) { r.port = 81 })}},
		"addresses": {spec: `{"rules":[{"from":[{"source":{"ipBlocks":["10.1.0.0/16"],"remoteIpBlocks":["192.0.2.7"]}}]}]}`,
			yes: []req{web}, no: []req{with(func(r *req) { r.src = "10.2.0.1" }), with(func(r *req) { r.client = "192.0.2.8" }), with(func(r *req) { r.src = "fd00::1" })}},
		"when": {spec: `{"rules":[{"when":[{"key":"request.headers[X-Team]","values":["a*"]}]}]}`,
			yes: []req{with(func(r *req) { r.headers = map[string]string{"x-team": "abc"} })}, no: []req{web}},
		// A header that is missing does not make a DENY rule fail closed.
		"deny when": {spec: `{"action":"DENY","rules":[{"when":[{"key":"request.headers[x-team]","values":["a"]}]}]}`,
			yes: []req{web}, no: []req{with(func(r *req) { r.headers = map[string]string{"x-team": "a"} })}},
		"claims": {spec: `{"rules":[{"when":[{"key":"request.auth.claims[groups]","values":["dev"]}],"from":[{"source":{"requestPrincipals":["https://id/*"]}}]}]}`,
			yes: []req{with(func(r *req) {
				r.claims = map[string]any{"iss": "https://id", "sub": "u", "groups": []any{"ops", "dev"}}
			})}, no: []req{web, with(func(r *req) { r.claims = map[string]any{"iss": "https://id", "sub": "u", "groups": "ops"} })}},
		"allow nothing": {spec: `{}`, no: []req{web}},
		"deny all":      {spec: `{"action":"DENY","rules":[{}]}`, no: []req{web}},
		// On a TCP port ALLOW rules about HTTP let nothing pass, and DENY
		// rules deny whatever the rest of them matches.
		"tcp allow": {spec: `{"rules":[{"to":[{"operation":{"methods":["GET"]}}]}]}`, tcp: true, no: []req{web}},
		"tcp deny":  {spec: `{"action":"DENY","rules":[{"to":[{"operation":{"methods":["GET"],"ports":["8080"]}}]}]}`, tcp: true, no: []req{web}, yes: []req{with(func(r *req) { r.port = 81 })}},
		"bad value": {spec: `{"rules":[{"from":[{"source":{"ipBlocks":["x"]}}]}]}`, no: []req{web}},
		"audit":     {spec: `{"action":"AUDIT","rules":[{}]}`, nil: true},
	} {
		var p authorizationPolicy
		if err := json.Unmarshal([]byte(c.spec), &p.Spec); err != nil {
			t.Fatal(err)
		}
		p.Metadata.Namespace = "shop"
		p.Spec.TargetRefs = []istioTargetRef{{Kind: "Service", Name: "api"}}
		g, svc := &gateway{}, service{}
		svc.Metadata.Namespace, svc.Metadata.Name = "shop", "api"
		z := newBuilder(&world{authorization: []authorizationPolicy{p}, mesh: c.mesh}, "").authorization(g, svc, c.tcp)
		if (z == nil) != c.nil {
			t.Errorf("%s: %+v", name, z)
		}
		if z == nil {
			continue
		}
		for _, r := range c.yes {
			if !pass(z, r) {
				t.Errorf("%s: denied %+v by %+v", name, r, z)
			}
		}
		for _, r := range c.no {
			if pass(z, r) {
				t.Errorf("%s: allowed %+v by %+v", name, r, z)
			}
		}
	}
}
