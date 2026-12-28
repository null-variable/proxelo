package kube

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/null-variable/proxelo/internal/model"
	"github.com/null-variable/proxelo/internal/store"
)

func parseWasmPlugin(t *testing.T, s string) wasmPlugin {
	t.Helper()
	var p wasmPlugin
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func wasmBuilder(t *testing.T, ps ...string) (*builder, *gateway, service) {
	t.Helper()
	b, _ := virtual(t)
	for _, s := range ps {
		b.w.wasmPlugins = append(b.w.wasmPlugins, parseWasmPlugin(t, s))
	}
	b.wasmModule = func(_ *wasmPlugin, w model.WasmPolicy) (*model.WasmPolicy, error) {
		w.Module = strings.Repeat("ab", 32)
		return &w, nil
	}
	g := &gateway{Metadata: objectMeta{Namespace: "shop", Name: "wp"}}
	return b, g, b.w.services["shop/api"]
}

const toAPI = `"targetRefs":[{"kind":"Service","name":"api"}]`

func TestWasmPluginOrder(t *testing.T) {
	b, g, svc := wasmBuilder(t,
		`{"metadata":{"namespace":"shop","name":"last"},"spec":{`+toAPI+`}}`,
		`{"metadata":{"namespace":"shop","name":"stats"},"spec":{`+toAPI+`,"phase":"STATS"}}`,
		`{"metadata":{"namespace":"shop","name":"none"},"spec":{`+toAPI+`,"phase":"AUTHN"}}`,
		`{"metadata":{"namespace":"shop","name":"low"},"spec":{`+toAPI+`,"phase":"AUTHN","priority":-5}}`,
		`{"metadata":{"namespace":"shop","name":"high"},"spec":{`+toAPI+`,"phase":"AUTHN","priority":7}}`,
		`{"metadata":{"namespace":"shop","name":"authz"},"spec":{"targetRefs":[{"group":"gateway.networking.k8s.io","kind":"Gateway","name":"wp"}],"phase":"AUTHZ"}}`,
		`{"metadata":{"namespace":"shop","name":"port"},"spec":{`+toAPI+`,"match":[{"ports":[{"number":81}]}]}}`,
		`{"metadata":{"namespace":"shop","name":"client"},"spec":{`+toAPI+`,"match":[{"mode":"CLIENT"}]}}`,
		`{"metadata":{"namespace":"shop","name":"tcp"},"spec":{`+toAPI+`,"type":"NETWORK"}}`,
		`{"metadata":{"namespace":"shop","name":"web"},"spec":{"targetRefs":[{"kind":"Service","name":"web"}]}}`,
		`{"metadata":{"namespace":"shop","name":"all"},"spec":{}}`,
		`{"metadata":{"namespace":"other","name":"api"},"spec":{`+toAPI+`}}`,
	)
	names := func(port int32, network bool) string {
		var out []string
		for _, id := range b.wasmPolicies(g, svc, port, network) {
			// The name ends in a hash.
			n := strings.TrimPrefix(b.policies[id].Name, "k8s-mesh-wasm-shop-")
			out = append(out, n[:strings.LastIndex(n, "-")])
		}
		return strings.Join(out, " ")
	}
	if got, want := names(80, false), "high low none authz stats last"; got != want {
		t.Errorf("port 80: %q, want %q", got, want)
	}
	if got, want := names(81, false), "high low none authz stats last port"; got != want {
		t.Errorf("port 81: %q, want %q", got, want)
	}
	if got, want := names(80, true), "tcp"; got != want {
		t.Errorf("not HTTP: %q, want %q", got, want)
	}
	if len(b.wasmProblems) != 0 {
		t.Errorf("problems = %v", b.wasmProblems)
	}
	checkPolicies(t, b)
}

func TestWasmPluginSpec(t *testing.T) {
	b, g, svc := wasmBuilder(t, `{"metadata":{"namespace":"shop","name":"p","annotations":{"proxelo.io/wasm-request-body":"2m"}},"spec":{`+toAPI+`,
		"phase":"AUTHZ","pluginName":"root","failStrategy":"FAIL_OPEN","verificationKey":"k","pluginConfig":{"a": [1, "x"]},
		"vmConfig":{"env":[{"name":"A","value":"1"},{"name":"H","valueFrom":"HOST"},{"name":"PROXELO_NODE_TOKEN","valueFrom":"HOST"}]}}}`)
	ids := b.wasmPolicies(g, svc, 80, false)
	if len(ids) != 1 {
		t.Fatalf("policies = %v", ids)
	}
	w := b.policies[ids[0]].Spec.Wasm
	if w.PluginName != "root" || !w.FailLate || w.Phase != model.WasmAuthz || !w.FailOpen || w.Configuration != `{"a":[1,"x"]}` ||
		len(w.Env) != 1 || w.Env["A"] != "1" || len(w.HostEnv) != 1 || w.HostEnv[0] != "H" || !w.RequestBody || w.MaxBody != "2m" {
		t.Errorf("wasm = %+v", w)
	}
	for _, want := range []string{"env PROXELO_NODE_TOKEN", "verificationKey"} {
		if !strings.Contains(b.wasmProblems["shop/p"], want) {
			t.Errorf("problems lack %q: %v", want, b.wasmProblems)
		}
	}
	checkPolicies(t, b)
}

// A plugin without its module denies requests, unless it fails open.
func TestWasmPluginMissingModule(t *testing.T) {
	b, g, svc := wasmBuilder(t,
		`{"metadata":{"namespace":"shop","name":"closed"},"spec":{`+toAPI+`}}`,
		`{"metadata":{"namespace":"shop","name":"open"},"spec":{`+toAPI+`,"failStrategy":"FAIL_OPEN"}}`)
	b.wasmModule = func(*wasmPlugin, model.WasmPolicy) (*model.WasmPolicy, error) { return nil, errFetching }
	ids := b.wasmPolicies(g, svc, 80, false)
	if len(ids) != 1 {
		t.Fatalf("policies = %v", ids)
	}
	if z := b.policies[ids[0]].Spec.Authorization; z == nil || !slices.Equal(z.Deny, []string{"true"}) {
		t.Errorf("policy = %+v", b.policies[ids[0]].Spec)
	}
	if len(b.wasmProblems) != 2 {
		t.Errorf("problems = %v", b.wasmProblems)
	}
	checkPolicies(t, b)
}

func TestWasmModuleKey(t *testing.T) {
	key := func(gen int, ns, spec string) string {
		p := parseWasmPlugin(t, fmt.Sprintf(`{"metadata":{"uid":"u","namespace":%q,"name":"p","generation":%d},"spec":{%s}}`, ns, gen, spec))
		return p.moduleKey()
	}
	for _, c := range []struct {
		spec    string
		refetch bool
	}{
		{`"url":"oci://r/a:v1"`, false},
		{`"url":"r/a:latest"`, true},
		{`"url":"https://r/a:latest"`, false},
		{`"url":"r/a:latest","imagePullPolicy":"IfNotPresent"`, false},
		{`"url":"https://r/a.wasm","imagePullPolicy":"Always"`, true},
	} {
		if got := key(1, "a", c.spec) != key(2, "a", c.spec); got != c.refetch {
			t.Errorf("%s: fetched again %v", c.spec, got)
		}
	}
	if s := `"url":"r/a:v1","imagePullSecret":"s"`; key(1, "a", s) == key(1, "b", s) {
		t.Error("a module pulled with a Secret is shared between namespaces")
	}
}

func tarOf(t *testing.T, file string, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	w := tar.NewWriter(z)
	for _, f := range []struct {
		name string
		b    []byte
	}{{file, b}, {"other", []byte("other")}} {
		if err := w.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f.b))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(f.b); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(w.Close(), z.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestWasmFetchHTTP(t *testing.T) {
	mod := append(slices.Clone(wasmMagic), 1, 0, 0, 0)
	packed := tarOf(t, "x.wasm", mod)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a.wasm":
			w.Write(mod)
		case "/a.tar.gz":
			w.Header().Set("Content-Type", "application/gzip")
			w.Write(packed)
		case "/page":
			io.WriteString(w, "<html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := &wasmFetcher{transport: http.DefaultTransport}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	for _, c := range []struct{ path, sum, err string }{
		{"/a.wasm", "", ""},
		{"/a.wasm", sum(mod), ""},
		{"/a.wasm", sum(packed), "sha256 is"},
		{"/a.tar.gz", sum(packed), ""},
		{"/page", "", "not a WebAssembly"},
		{"/none", "", "404"},
	} {
		b, err := f.fetch(t.Context(), srv.URL+c.path, c.sum, nil)
		if c.err == "" && (err != nil || !bytes.Equal(b, mod)) || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s %s: %q, %v", c.path, c.sum, b, err)
		}
	}
	if _, err := f.fetch(t.Context(), "file:///etc/passwd", "", nil); err == nil {
		t.Error("file URL accepted")
	}
	if _, err := newWasmFetcher().fetch(t.Context(), srv.URL+"/a.wasm", "", nil); err == nil || !strings.Contains(err.Error(), "not fetched from") {
		t.Errorf("loopback: %v", err)
	}
}

func TestRefuseLocal(t *testing.T) {
	for addr, ok := range map[string]bool{
		"10.0.0.1:80": true, "192.0.2.1:443": true, "[2001:db8::1]:443": true,
		"127.0.0.1:80": false, "[::1]:80": false, "[::ffff:127.0.0.1]:80": false, "0.0.0.0:80": false,
		"169.254.169.254:80": false, "[fe80::1%eth0]:80": false, "[fd00:ec2::254]:80": false, "100.100.100.200:80": false,
	} {
		if err := refuseLocal("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

func TestWasmFetchImage(t *testing.T) {
	mod := append(slices.Clone(wasmMagic), 1, 0, 0, 0)
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != want {
			w.Header().Set("WWW-Authenticate", `Basic realm="r"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		reg.ServeHTTP(w, r)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	conf := []byte(fmt.Sprintf(`{"auths":{"https://%s/v1/":{"username":"u","password":"p"}}}`, host))
	auth, err := registryAuth(conf, host)
	if err != nil {
		t.Fatal(err)
	}
	push := func(tag string, layers ...v1.Layer) string {
		img, err := mutate.AppendLayers(empty.Image, layers...)
		if err != nil {
			t.Fatal(err)
		}
		ref, err := name.ParseReference(host + "/" + tag)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(ref, img, remote.WithAuth(auth)); err != nil {
			t.Fatal(err)
		}
		d, err := img.Digest()
		if err != nil {
			t.Fatal(err)
		}
		return d.Hex
	}
	digest := push("artifact:v1", static.NewLayer([]byte("{}"), "application/json"), static.NewLayer(mod, wasmLayer))
	push("image:v1", static.NewLayer(tarOf(t, "./plugin.wasm", mod), types.DockerLayer))
	push("empty:v1", static.NewLayer(tarOf(t, "readme", mod), types.OCILayer))

	f := &wasmFetcher{transport: http.DefaultTransport}
	for _, c := range []struct {
		url, sum string
		conf     []byte
		ok       bool
	}{
		{"oci://" + host + "/artifact:v1", "", conf, true},
		{host + "/artifact:v1", digest, conf, true},
		{host + "/artifact@sha256:" + digest, "", conf, true},
		{host + "/artifact:v1", strings.Repeat("0", 64), conf, false},
		{host + "/image:v1", "", conf, true},
		{host + "/empty:v1", "", conf, false},
		{host + "/artifact:v1", "", nil, false},
		{host + "/artifact:v1", "", []byte(`{"auths":{"other":{"username":"u","password":"p"}}}`), false},
		{host + "/artifact:v1", "", []byte(`{`), false},
	} {
		b, err := f.fetch(t.Context(), c.url, c.sum, c.conf)
		if c.ok != (err == nil && bytes.Equal(b, mod)) {
			t.Errorf("%s %s %s: %q, %v", c.url, c.sum, c.conf, b, err)
		}
	}
}

// Modules are fetched once, also across restarts; a changed plugin keeps
// running as it was until its new module is there.
func TestWasmModules(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fetched := make(chan string, 10)
	newModules := func() *wasmModules {
		return &wasmModules{st: st, kick: func() {}, entries: map[string]*wasmEntry{}, last: map[string]model.WasmPolicy{},
			fetch: func(_ context.Context, url, _ string, _ []byte) ([]byte, error) {
				fetched <- url
				if strings.Contains(url, "bad") {
					return nil, errors.New("no such module")
				}
				return []byte(url), nil
			}}
	}
	plugin := func(url string) *wasmPlugin {
		p := parseWasmPlugin(t, `{"metadata":{"uid":"u","namespace":"a","name":"p"},"spec":{"url":"`+url+`"}}`)
		return &p
	}
	run := func(m *wasmModules, url, conf string) (*model.WasmPolicy, error) {
		get, end := m.session(t.Context())
		defer end()
		return get(plugin(url), model.WasmPolicy{Configuration: conf})
	}
	m := newModules()
	first, err := run(m, "https://h/one", "1")
	if err != nil || first.Module == "" || first.Configuration != "1" {
		t.Fatalf("first = %+v, %v", first, err)
	}
	if w, err := run(m, "https://h/one", "2"); err != nil || w.Module != first.Module || w.Configuration != "2" {
		t.Errorf("new configuration: %+v, %v", w, err)
	}
	if w, err := run(m, "https://u:secret@h/bad", "3"); err == nil || w == nil || w.Module != first.Module || w.Configuration != "2" {
		t.Errorf("failed change: %+v, %v", w, err)
	} else if strings.Contains(err.Error(), "secret") {
		t.Errorf("password in %q", err)
	}
	if w, err := run(newModules(), "https://h/one", "1"); err != nil || w.Module != first.Module {
		t.Errorf("after a restart: %+v, %v", w, err)
	}
	if w, err := run(newModules(), "https://h/bad", "1"); err == nil || w != nil {
		t.Errorf("never fetched: %+v, %v", w, err)
	}
	if len(fetched) != 3 {
		t.Errorf("%d downloads, want 3", len(fetched))
	}
	_, end := m.session(t.Context())
	end()
	if len(m.entries) != 0 || len(m.last) != 0 {
		t.Errorf("left over: %v %v", m.entries, m.last)
	}
}

func TestTrafficExtensions(t *testing.T) {
	b, g, svc := wasmBuilder(t,
		`{"metadata":{"namespace":"shop","name":"p"},"spec":{`+toAPI+`,"priority":5}}`)
	b.luaModule = func() (string, error) { return strings.Repeat("cd", 32), nil }
	for _, s := range []string{
		`{"metadata":{"namespace":"shop","name":"p"},"spec":{` + toAPI + `,"priority":9,"wasm":{"url":"oci://r/m:1","pluginName":"root","failStrategy":"FAIL_OPEN","pluginConfig":{"a":1}}}}`,
		`{"metadata":{"namespace":"shop","name":"l"},"spec":{` + toAPI + `,"phase":"AUTHN","lua":{"inlineCode":"function envoy_on_response(h) h:body() end"}}}`,
		`{"metadata":{"namespace":"shop","name":"port"},"spec":{` + toAPI + `,"match":[{"ports":[{"number":81}]}],"lua":{"inlineCode":"x = 1"}}}`,
		`{"metadata":{"namespace":"shop","name":"bad"},"spec":{` + toAPI + `,"lua":{"inlineCode":"function ("}}}`,
	} {
		var e trafficExtension
		if err := json.Unmarshal([]byte(s), &e); err != nil {
			t.Fatal(err)
		}
		b.w.wasmPlugins = append(b.w.wasmPlugins, e.wasmPlugin)
	}
	ids := b.wasmPolicies(g, svc, 80, false)
	if len(ids) != 3 {
		t.Fatalf("policies = %v, problems %v", ids, b.wasmProblems)
	}
	if w := b.policies[ids[0]].Spec.Wasm; w.Phase != model.WasmAuthn || w.Module != strings.Repeat("cd", 32) || !w.ResponseBody {
		t.Errorf("lua = %+v", w)
	}
	if w := b.policies[ids[1]].Spec.Wasm; w.PluginName != "root" || !w.FailOpen || w.Configuration != `{"a":1}` {
		t.Errorf("wasm = %+v", w)
	}
	if len(b.wasmProblems) != 1 || !strings.Contains(b.wasmProblems["extension/shop/bad"], "lua") {
		t.Errorf("problems = %v", b.wasmProblems)
	}
	checkPolicies(t, b)
}
