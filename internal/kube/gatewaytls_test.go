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

// TestGatewayTLS: a Gateway's client certificate is shown to the backends it
// reaches over TLS and to no other Gateway's; its HTTPS listeners check
// client certificates by port, and one whose check cannot be used, or that
// differs from what its port already has, does not serve.
func TestGatewayTLS(t *testing.T) {
	api, k, st, _ := setup(t)
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	secret := map[string]any{"metadata": map[string]any{"namespace": "shop", "name": "pair"}, "type": "kubernetes.io/tls",
		"data": map[string]any{"tls.crt": []byte(readFile(t, "cert.pem")), "tls.key": []byte(readFile(t, "key.pem"))}}

	gw := func(name, second, listeners, tls string) any {
		return obj(t, fmt.Sprintf(`{"metadata":{"namespace":"shop","name":%q,"creationTimestamp":"2027-01-01T00:00:%sZ"},
			"spec":{"gatewayClassName":"proxelo","listeners":[%s],"tls":%s}}`, name, second, listeners, tls))
	}
	https := func(port int) string {
		return fmt.Sprintf(`{"name":"p%d","port":%d,"protocol":"HTTPS","tls":{"certificateRefs":[{"name":"pair"}]}}`, port, port)
	}
	plain := `{"name":"http","port":80,"protocol":"HTTP"}`
	check := func(kind, name, rest string) string {
		return `{"validation":{"caCertificateRefs":[{"group":"","kind":"` + kind + `","name":"` + name + `"` + rest + `}]}}`
	}
	route := func(gw string) any {
		return obj(t, fmt.Sprintf(`{"metadata":{"namespace":"shop","name":%q},"spec":{"parentRefs":[{"name":%q}],"hostnames":["%s.example.com"],
			"rules":[{"backendRefs":[{"name":"tls","port":443}]}]}}`, gw, gw, gw))
	}

	api.mu.Lock()
	api.objects["/api/v1/secrets"] = append(api.objects["/api/v1/secrets"], secret)
	api.objects["/api/v1/services"] = append(api.objects["/api/v1/services"],
		obj(t, `{"metadata":{"namespace":"shop","name":"tls"},"spec":{"clusterIP":"10.0.1.1","ports":[{"port":443}]}}`))
	api.objects["/api/v1/namespaces/shop/configmaps/ca"] = []any{map[string]any{"metadata": map[string]any{"namespace": "shop", "name": "ca"}, "data": map[string]any{"ca.crt": ca}}}
	api.objects[trustBundlesPath+"/roots"] = []any{map[string]any{"metadata": map[string]any{"name": "roots"}, "spec": map[string]any{"trustBundle": ca}}}
	api.objects[backendTLSPoliciesPath] = []any{obj(t, `{"metadata":{"namespace":"shop","name":"p"},"spec":{"targetRefs":[{"group":"","kind":"Service","name":"tls"}],
		"validation":{"wellKnownCACertificates":"System","hostname":"abc.example.com"}}}`)}
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{
		gw("shows", "00", plain, `{"backend":{"clientCertificateRef":{"name":"pair"}}}`),
		gw("silent", "01", plain, `{}`),
		gw("nosecret", "02", plain, `{"backend":{"clientCertificateRef":{"name":"nope"}}}`),
		gw("nogrant", "03", plain, `{"backend":{"clientCertificateRef":{"name":"pair","namespace":"infra"}}}`),
		gw("front", "04", https(9443)+","+https(9444)+","+https(9445)+","+https(9446)+","+https(9447)+","+https(9448)+","+https(9449),
			`{"frontend":{"default":`+check("ConfigMap", "ca", "")+`,"perPort":[
				{"port":9444,"tls":{"validation":{"mode":"AllowInsecureFallback","caCertificateRefs":[{"group":"","kind":"ConfigMap","name":"ca"}]}}},
				{"port":9445,"tls":`+check("ConfigMap", "nope", "")+`},
				{"port":9446,"tls":`+check("Secret", "ca", "")+`},
				{"port":9447,"tls":`+check("ConfigMap", "ca", `,"namespace":"infra"`)+`},
				{"port":9448,"tls":{}},
				{"port":9449,"tls":{"validation":{"caCertificateRefs":[{"group":"certificates.k8s.io","kind":"ClusterTrustBundle","name":"roots"}]}}}]}}`),
		gw("later", "05", https(9443), `{}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1/httproutes"] = []any{route("shows"), route("silent"), route("nosecret"), route("front")}
	api.mu.Unlock()

	ctx := context.Background()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, _ := st.Head(ctx)

	certs := map[string]string{}
	for _, s := range head.Sites {
		for _, r := range head.Routes {
			if !slices.Contains(s.Spec.Routes, r.ID) || r.Spec.Action.Proxy == nil {
				continue
			}
			for _, u := range head.Upstreams {
				if u.ID == r.Spec.Action.Proxy.Upstream && u.Spec.TLS != nil {
					certs[fmt.Sprint(s.Spec.Hostnames)] = u.Spec.TLS.Certificate
				}
			}
		}
	}
	shown := 0
	for h, c := range certs {
		if (c != "") != strings.Contains(h, "shows.") {
			t.Errorf("%s shows certificate %q", h, c)
		}
		if c != "" {
			shown++
		}
	}
	if len(certs) != 4 || shown != 1 {
		t.Errorf("certificates by hostname: %v", certs)
	}

	auth := map[string]*model.ClientAuth{}
	for _, l := range head.Listeners {
		if l.Spec.TLS != nil {
			auth[l.Spec.Address[strings.LastIndex(l.Spec.Address, ":")+1:]] = l.Spec.TLS.ClientAuth
		}
	}
	if a := auth["9443"]; a == nil || a.Mode != model.ClientAuthRequire || !a.Reject || a.CA != ca {
		t.Errorf("default: %+v", a)
	}
	if a := auth["9449"]; a == nil || a.Mode != model.ClientAuthRequire || a.CA != ca {
		t.Errorf("trust bundle: %+v", a)
	}
	if a := auth["9444"]; a == nil || a.Mode != model.ClientAuthOptionalNoCA || a.Reject || a.CA != ca {
		t.Errorf("insecure fallback: %+v", a)
	}
	for _, p := range []string{"9445", "9446", "9447"} {
		if a, ok := auth[p]; ok {
			t.Errorf("port %s serves without a usable CA: %+v", p, a)
		}
	}
	if a, ok := auth["9448"]; !ok || a != nil {
		t.Errorf("a port's empty settings replace the default: %v %+v", ok, a)
	}

	status := func(name string) string {
		return mustJSON(api.patches["/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways/"+name+"/status"])
	}
	has := func(name, typ, st, reason string, want bool) {
		t.Helper()
		if s := status(name); strings.Contains(s, `"reason":"`+reason+`","status":"`+st+`","type":"`+typ+`"`) != want {
			t.Errorf("%s: %s %s (%s), want %v, in %s", name, typ, st, reason, want, s)
		}
	}
	has("shows", "ResolvedRefs", "True", "ResolvedRefs", true)
	has("nosecret", "ResolvedRefs", "False", "InvalidClientCertificateRef", true)
	has("nosecret", "Accepted", "True", "Accepted", true)
	has("nogrant", "ResolvedRefs", "False", "RefNotPermitted", true)
	has("front", "InsecureFrontendValidationMode", "True", "ConfigurationChanged", true)
	has("shows", "InsecureFrontendValidationMode", "True", "ConfigurationChanged", false)
	for _, reason := range []string{"InvalidCACertificateRef", "InvalidCACertificateKind", "RefNotPermitted"} {
		has("front", "ResolvedRefs", "False", reason, true)
	}
	has("front", "Accepted", "False", "NoValidCACertificate", true)
	has("later", "Accepted", "False", "PortUnavailable", true)
}
