package kube

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

// TestBackendTLSPolicy: a policy's Service is reached over TLS checked as it
// says; one that cannot be used makes its rule answer 500; the older of two
// for a target wins, one naming the port before one for the whole Service;
// status goes to our Gateways that use a policy, beside other controllers'.
func TestBackendTLSPolicy(t *testing.T) {
	api, k, st, _ := setup(t)
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))

	policy := func(name, second, svc, section, validation string) any {
		if section != "" {
			section = `,"sectionName":"` + section + `"`
		}
		return obj(t, fmt.Sprintf(`{"metadata":{"namespace":"shop","name":%q,"generation":3,"creationTimestamp":"2027-01-01T00:00:%sZ"},
			"spec":{"targetRefs":[{"group":"","kind":"Service","name":%q%s}],"validation":%s}}`, name, second, svc, section, validation))
	}
	cm := func(name, rest string) string {
		return `{"caCertificateRefs":[{"group":"","kind":"ConfigMap","name":"` + name + `"}],"hostname":"abc.example.com"` + rest + `}`
	}
	bundle := func(name string) string {
		return `{"caCertificateRefs":[{"group":"certificates.k8s.io","kind":"ClusterTrustBundle","name":"` + name + `"}],"hostname":"abc.example.com"}`
	}
	foreign := policy("ok", "00", "ok", "", cm("ca", `,"subjectAltNames":[{"type":"Hostname","hostname":"def.example.com"},{"type":"URI","uri":"spiffe://a/b"}]`)).(map[string]any)
	foreign["status"] = obj(t, `{"ancestors":[{"ancestorRef":{"name":"other"},"controllerName":"example.com/other","conditions":[]}]}`)

	api.mu.Lock()
	services := []string{"ok", "system", "port", "missing", "empty", "kind", "none", "plain", "bundle", "nobundle", "badbundle"}
	rules := ""
	for i, s := range services {
		api.objects["/api/v1/services"] = append(api.objects["/api/v1/services"],
			obj(t, fmt.Sprintf(`{"metadata":{"namespace":"shop","name":%q},"spec":{"clusterIP":"10.0.1.%d","ports":[{"name":"tls","port":443}]}}`, s, i+1)))
		rules += fmt.Sprintf(`{"matches":[{"path":{"type":"Exact","value":"/%s"}}],"backendRefs":[{"name":%q,"port":443}]},`, s, s)
	}
	// Weighted backends with policies of their own get a branch each.
	rules += `{"matches":[{"path":{"type":"Exact","value":"/mixed"}}],"backendRefs":[{"name":"ok","port":443},{"name":"plain","port":443}]}`
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"gw"},"spec":{"gatewayClassName":"proxelo","listeners":[{"name":"http","port":80,"protocol":"HTTP"}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1/httproutes"] = []any{
		obj(t, `{"metadata":{"namespace":"shop","name":"r"},"spec":{"parentRefs":[{"name":"gw"}],"hostnames":["btls.example.com"],"rules":[`+rules+`]}}`),
	}
	api.objects["/api/v1/namespaces/shop/configmaps/ca"] = []any{map[string]any{"metadata": map[string]any{"namespace": "shop", "name": "ca"}, "data": map[string]any{"ca.crt": ca}}}
	api.objects["/api/v1/namespaces/shop/configmaps/empty"] = []any{obj(t, `{"metadata":{"namespace":"shop","name":"empty"}}`)}
	api.objects[trustBundlesPath+"/roots"] = []any{map[string]any{"metadata": map[string]any{"name": "roots"}, "spec": map[string]any{"trustBundle": ca}}}
	api.objects[trustBundlesPath+"/bad"] = []any{obj(t, `{"metadata":{"name":"bad"},"spec":{"trustBundle":"not PEM"}}`)}
	api.objects[backendTLSPoliciesPath] = []any{
		policy("bundle", "00", "bundle", "", bundle("roots")),
		policy("nobundle", "00", "nobundle", "", bundle("nope")),
		policy("badbundle", "00", "badbundle", "", bundle("bad")),
		foreign,
		policy("late", "01", "ok", "", cm("ca", "")),
		policy("system", "00", "system", "", `{"wellKnownCACertificates":"System","hostname":"sys.example.com"}`),
		policy("whole", "00", "port", "", cm("ca", "")),
		policy("named", "05", "port", "tls", `{"wellKnownCACertificates":"System","hostname":"named.example.com"}`),
		policy("missing", "00", "missing", "", cm("nope", "")),
		policy("empty", "00", "empty", "", cm("empty", "")),
		policy("kind", "00", "kind", "", `{"caCertificateRefs":[{"group":"","kind":"Secret","name":"ca"}],"hostname":"abc.example.com"}`),
		policy("none", "00", "none", "", `{"hostname":"abc.example.com"}`),
		policy("unused", "00", "nobody", "", cm("ca", "")),
	}
	api.mu.Unlock()

	ctx := context.Background()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, _ := st.Head(ctx)
	ups := map[string]*model.Upstream{}
	for _, u := range head.Upstreams {
		ups[u.ID] = u
	}
	routes := map[string]*model.Route{}
	byID := map[string]*model.Route{}
	for _, r := range head.Routes {
		byID[r.ID] = r
		if v := r.Spec.Match.Path.Value; v != "/" {
			routes[v] = r
		}
	}
	tlsOf := func(path string) *model.UpstreamTLS {
		t.Helper()
		r := routes[path]
		if r == nil || r.Spec.Action.Proxy == nil {
			t.Fatalf("%s does not proxy: %+v", path, r)
		}
		return ups[r.Spec.Action.Proxy.Upstream].Spec.TLS
	}
	if got := tlsOf("/ok"); got == nil || !got.Verify || !got.SNI || got.ServerName != "abc.example.com" || got.CA != ca ||
		!slices.Equal(got.VerifyDNSNames, []string{"def.example.com"}) || !slices.Equal(got.VerifyURIs, []string{"spiffe://a/b"}) {
		t.Errorf("ok: %+v", got)
	}
	if got := tlsOf("/system"); got == nil || !got.Verify || got.CA != "" || got.ServerName != "sys.example.com" {
		t.Errorf("system: %+v", got)
	}
	if got := tlsOf("/bundle"); got == nil || !got.Verify || got.CA != ca {
		t.Errorf("bundle: %+v", got)
	}
	if got := tlsOf("/port"); got == nil || got.ServerName != "named.example.com" {
		t.Errorf("port: %+v", got)
	}
	if got := tlsOf("/plain"); got != nil {
		t.Errorf("plain: %+v", got)
	}
	for _, p := range []string{"/missing", "/empty", "/kind", "/none", "/nobundle", "/badbundle"} {
		if r := routes[p]; r == nil || r.Spec.Action.Return == nil || r.Spec.Action.Return.Status != 500 {
			t.Errorf("%s with an unusable policy: %+v", p, r)
		}
	}
	branches := map[bool]int{}
	for _, rw := range routes["/mixed"].Spec.Rewrite {
		if rw.If != nil {
			branches[ups[byID[rw.If.Route].Spec.Action.Proxy.Upstream].Spec.TLS != nil]++
		}
	}
	if branches[true] != 1 || branches[false] != 1 {
		t.Errorf("mixed branches with TLS and without: %v", branches)
	}

	for name, want := range map[string][2]string{
		"ok": {"Accepted", "ResolvedRefs"}, "late": {"Conflicted", "ResolvedRefs"}, "system": {"Accepted", "ResolvedRefs"},
		"whole": {"Accepted", "ResolvedRefs"}, "named": {"Accepted", "ResolvedRefs"},
		"missing": {"NoValidCACertificate", "InvalidCACertificateRef"}, "empty": {"NoValidCACertificate", "InvalidCACertificateRef"},
		"kind": {"NoValidCACertificate", "InvalidKind"}, "none": {"NoValidCACertificate", "ResolvedRefs"},
		"bundle": {"Accepted", "ResolvedRefs"}, "nobundle": {"NoValidCACertificate", "InvalidCACertificateRef"},
		"badbundle": {"NoValidCACertificate", "InvalidCACertificateRef"},
	} {
		p := mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/backendtlspolicies/"+name+"/status"])
		for i, typ := range []string{"Accepted", "ResolvedRefs"} {
			status := "False"
			if want[i] == typ {
				status = "True"
			}
			if !strings.Contains(p, `"reason":"`+want[i]+`","status":"`+status+`","type":"`+typ+`"`) {
				t.Errorf("%s: no %s %s (%s) in %s", name, typ, status, want[i], p)
			}
		}
		if !strings.Contains(p, `"observedGeneration":3`) || strings.Contains(p, "example.com/other") != (name == "ok") {
			t.Errorf("%s: %s", name, p)
		}
	}
	if p, ok := api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/backendtlspolicies/unused/status"]; ok {
		t.Errorf("a policy no Gateway uses got a status: %v", p)
	}
}
