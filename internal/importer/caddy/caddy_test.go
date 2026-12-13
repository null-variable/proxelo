package caddy

import (
	"archive/tar"
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/compile"
	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// convert parses and converts files, and checks that every resource is
// valid and that the result compiles.
func convert(t *testing.T, src string) (model.Config, importer.Report) {
	t.Helper()
	return convertFiles(t, Files{DefaultPath: src}, DefaultPath)
}

func convertFiles(t *testing.T, files Files, main string) (model.Config, importer.Report) {
	t.Helper()
	tree, err := Parse(main, files[main])
	if err != nil {
		t.Fatal(err)
	}
	cfg, rep := Convert(tree, files, Env(files, main))
	for _, k := range model.Kinds {
		for _, r := range cfg.Of(k) {
			if es := model.Validate(r); len(es) > 0 {
				t.Errorf("%s %s: %v", k.Plural, r.Common().Name, es)
			}
		}
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
	return cfg, rep
}

func classes(rep importer.Report) map[string]importer.Class {
	out := map[string]importer.Class{}
	for _, e := range rep.Entries {
		out[e.Directive] = e.Class
	}
	return out
}

func site(cfg model.Config, host string) *model.Site {
	for _, s := range cfg.Sites {
		for _, h := range s.Spec.Hostnames {
			if h.Value == host {
				return s
			}
		}
	}
	return nil
}

func route(cfg model.Config, id string) *model.Route {
	for _, r := range cfg.Routes {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func policies(cfg model.Config, ids []string) map[model.PolicyType]*model.Policy {
	out := map[model.PolicyType]*model.Policy{}
	for _, p := range cfg.Policies {
		if slices.Contains(ids, p.ID) {
			out[p.Spec.Type] = p
		}
	}
	return out
}

func TestLex(t *testing.T) {
	toks, err := lex("f", "a \"b \\\"c\" `d e` # x\nf \\\n g <<EOF\n  h\n  i\n  EOF\nj")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tk := range toks {
		got = append(got, tk.text)
	}
	want := []string{"a", `b "c`, "d e", "f", "g", "h\ni", "j"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	if toks[4].first || !toks[6].first || toks[6].line != 7 {
		t.Errorf("continuation and heredoc lines: %+v", toks)
	}
}

func TestParse(t *testing.T) {
	tree, err := Parse("f", `{
	email a@b.c
}
(snip) {
	header X-A a
}
a.example, b.example {
	route /x { respond 1 }
	import snip
}
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(tree) != 3 || tree[0].Name != "" || tree[1].Name != "(snip)" || tree[2].Name != "a.example," {
		t.Fatalf("%+v", tree)
	}
	s := tree[2]
	if !slices.Equal(s.Args, []string{"b.example"}) || len(s.Block) != 2 || len(s.Block[0].Block) != 1 {
		t.Fatalf("site: %+v", s)
	}
	for _, bad := range []string{"a {", "}", `a { "x }`} {
		if _, err := Parse("f", bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

const serverCaddyfile = `{
    order rate_limit before reverse_proxy
}

(general) {
    rate_limit {
        window 1s
        maximum 10
    }
}

*.cth.kr {
    root * /usr/share/caddy
    file_server
    tls {
        dns cloudflare {env.CF_API_KEY}
    }
}

gitlab.cth.kr {
    import general
    reverse_proxy gitlab:80
}

proven.asia {
    import general
    reverse_proxy pws:9000
}
`

// TestServerCaddyfile converts the Caddyfile Proxelo replaced on
// bypass.cth.kr: wildcard sites with Cloudflare DNS-01, proxies with a
// rate-limit snippet.
func TestServerCaddyfile(t *testing.T) {
	cfg, rep := convertFiles(t, Files{"/etc/caddy/.env": "CF_API_KEY='cf-token'\n", DefaultPath: serverCaddyfile}, DefaultPath)
	if n := rep.Counts[importer.Unsupported]; n != 0 {
		t.Errorf("unsupported: %+v", rep.Entries)
	}
	if len(cfg.Listeners) != 2 || len(cfg.Sites) != 3 || len(cfg.Upstreams) != 2 {
		t.Fatalf("listeners %d sites %d upstreams %d", len(cfg.Listeners), len(cfg.Sites), len(cfg.Upstreams))
	}
	var tlsL *model.Listener
	for _, l := range cfg.Listeners {
		if l.Spec.TLS != nil {
			tlsL = l
		}
	}
	if tlsL == nil || tlsL.Spec.Address != "0.0.0.0:443" || !tlsL.Spec.HTTP2 || tlsL.Spec.TLS.DefaultCertificate == "" {
		t.Fatalf("tls listener: %+v", tlsL)
	}
	wild := site(cfg, "*.cth.kr")
	if wild == nil || !wild.Spec.RedirectHTTPToHTTPS || len(wild.Spec.Listeners) != 2 {
		t.Fatalf("wildcard site: %+v", wild)
	}
	r := route(cfg, wild.Spec.Routes[0])
	if r.Spec.Action.Type != model.ActionStatic || r.Spec.Action.Static.Root != "/usr/share/caddy" {
		t.Errorf("file_server: %+v", r.Spec.Action)
	}
	// gitlab.cth.kr is under *.cth.kr: one certificate covers both, as
	// Caddy would use the wildcard one.
	gl := site(cfg, "gitlab.cth.kr")
	if gl.Spec.Certificates[0] != wild.Spec.Certificates[0] {
		t.Errorf("gitlab certificate %v, wildcard %v", gl.Spec.Certificates, wild.Spec.Certificates)
	}
	var wc, pa *model.Certificate
	for _, c := range cfg.Certificates {
		switch {
		case slices.Contains(c.Spec.Domains, "*.cth.kr"):
			wc = c
		case slices.Contains(c.Spec.Domains, "proven.asia"):
			pa = c
		}
	}
	if len(cfg.Certificates) != 2 || wc == nil || wc.Spec.DNS == nil || wc.Spec.DNS.APIToken != "cf-token" || pa == nil || pa.Spec.DNS != nil {
		t.Fatalf("certificates: %+v", cfg.Certificates)
	}
	p := route(cfg, gl.Spec.Routes[0])
	if p.Spec.Action.Type != model.ActionProxy || p.Spec.Action.Proxy.Redirects == nil || !p.Spec.Action.Proxy.Redirects.Off {
		t.Fatalf("proxy: %+v", p.Spec.Action)
	}
	var up *model.Upstream
	for _, u := range cfg.Upstreams {
		if u.ID == p.Spec.Action.Proxy.Upstream {
			up = u
		}
	}
	if up.Spec.Targets[0].Address != "gitlab:80" {
		t.Errorf("upstream: %+v", up.Spec)
	}
	ps := policies(cfg, gl.Spec.Policies)
	h := ps[model.PolicyHeaders]
	if h == nil || h.Spec.Headers.Request.Set["Host"] != "$host" || h.Spec.Headers.Request.Set["X-Forwarded-For"] != "$proxy_add_x_forwarded_for" {
		t.Errorf("proxy headers: %+v", h)
	}
	rl := ps[model.PolicyRateLimit]
	if rl == nil || rl.Spec.RateLimit.Rate != "10r/s" || rl.Spec.RateLimit.Burst != 9 || !rl.Spec.RateLimit.NoDelay || rl.Spec.RateLimit.Status != 429 {
		t.Errorf("rate limit: %+v", rl)
	}
	// The snippet's policy is shared, not copied per site.
	if pp := policies(cfg, site(cfg, "proven.asia").Spec.Policies)[model.PolicyRateLimit]; pp == nil || pp.ID != rl.ID {
		t.Errorf("shared rate policy: %+v", pp)
	}
	cl := classes(rep)
	if cl["order"] != importer.Replaced || cl["dns"] != importer.Converted || cl["reverse_proxy"] != importer.ConvertedWithNote {
		t.Errorf("classes: %v", cl)
	}
}

// TestWildcardWithoutToken: without the token's value the wildcard site
// gets no certificate and the report says so; other names still get one.
func TestWildcardWithoutToken(t *testing.T) {
	cfg, rep := convert(t, serverCaddyfile)
	wild := site(cfg, "*.cth.kr")
	if len(wild.Spec.Certificates) != 0 {
		t.Errorf("wildcard certificate without a token: %v", wild.Spec.Certificates)
	}
	if gl := site(cfg, "gitlab.cth.kr"); len(gl.Spec.Certificates) != 1 {
		t.Errorf("gitlab: %v", gl.Spec.Certificates)
	}
	var notes []string
	for _, e := range rep.Entries {
		if e.Directive == "*.cth.kr" && e.Class == importer.Unsupported || e.Directive == "dns" && e.Class == importer.ConvertedWithNote {
			notes = append(notes, e.Note)
		}
	}
	if len(notes) != 2 || !strings.Contains(notes[0], "CF_API_KEY") {
		t.Errorf("notes: %q", notes)
	}
}

func TestAddressesAndRedirects(t *testing.T) {
	cfg, _ := convert(t, `
http://plain.example {
	respond "hi"
}
:8080 {
	respond /health 204
}
localhost {
	respond ok
}
https://a.example:8443, b.example {
	redir https://c.example{uri} permanent
}
`)
	plain := site(cfg, "plain.example")
	if plain.Spec.RedirectHTTPToHTTPS || len(plain.Spec.Certificates) != 0 || len(plain.Spec.Listeners) != 1 {
		t.Errorf("plain: %+v", plain.Spec)
	}
	var port *model.Site
	for _, s := range cfg.Sites {
		if s.Name == "port-8080" {
			port = s
		}
	}
	if port == nil || len(port.Spec.Hostnames) != 0 {
		t.Fatalf("port site: %+v", cfg.Sites)
	}
	// A path-only handler leaves the rest to Caddy's empty 200.
	if len(port.Spec.Routes) != 1 {
		t.Fatalf("port routes: %v", port.Spec.Routes)
	}
	r := route(cfg, port.Spec.Routes[0])
	if r.Spec.Match.Path != (model.PathMatch{Type: model.PathExact, Value: "/health"}) || r.Spec.Action.Return.Status != 204 {
		t.Errorf("health: %+v", r.Spec)
	}
	// localhost is served on plain HTTP: no public certificate.
	if lh := site(cfg, "localhost"); len(lh.Spec.Certificates) != 0 {
		t.Errorf("localhost: %+v", lh.Spec)
	}
	ab := site(cfg, "a.example")
	if ab == nil || site(cfg, "b.example") != ab || len(ab.Spec.Certificates) != 1 {
		t.Fatalf("a/b: %+v", ab)
	}
	ret := route(cfg, ab.Spec.Routes[0]).Spec.Action.Return
	if ret.Status != 301 || ret.Text != "https://c.example$request_uri" {
		t.Errorf("redir: %+v", ret)
	}
	addrs := map[string]bool{}
	for _, l := range cfg.Listeners {
		addrs[l.Spec.Address] = l.Spec.TLS != nil
	}
	if !addrs["0.0.0.0:8443"] || !addrs["0.0.0.0:443"] || addrs["0.0.0.0:80"] || addrs["0.0.0.0:8080"] {
		t.Errorf("listeners: %v", addrs)
	}
}

func TestHandlesAndMatchers(t *testing.T) {
	cfg, rep := convert(t, `app.example {
	encode zstd gzip
	header {
		Strict-Transport-Security "max-age=31536000"
		-Server
	}
	@api {
		path /api/*
		method GET POST
	}
	handle @api {
		reverse_proxy 10.0.0.1:8080 10.0.0.2:8080 {
			lb_policy least_conn
			header_up X-Real-IP {remote_host}
			health_uri /healthz
		}
	}
	handle_path /static/* {
		root * /srv/static
		file_server
	}
	handle {
		root * /srv/app
		try_files {path} /index.html
		file_server
	}
	basic_auth /admin/* {
		bob $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG
	}
}
`)
	s := site(cfg, "app.example")
	ps := policies(cfg, s.Spec.Policies)
	if g := ps[model.PolicyCompression]; g == nil || !slices.Equal(g.Spec.Compression.Encodings, []string{"zstd", "gzip"}) {
		t.Errorf("encode: %+v", g)
	}
	h := ps[model.PolicyHeaders].Spec.Headers
	if h.Response.Set["Strict-Transport-Security"] != "max-age=31536000" || !slices.Contains(h.Response.Remove, "Server") {
		t.Errorf("header: %+v", h.Response)
	}
	var api, static, rest, apiRest *model.Route
	for _, id := range s.Spec.Routes {
		r := route(cfg, id)
		switch {
		case r.Spec.Match.Path.Value == "/api/" && len(r.Spec.Match.Methods) > 0:
			api = r
		case r.Spec.Match.Path.Value == "/api/":
			apiRest = r
		case r.Spec.Match.Path.Value == "/static/":
			static = r
		case r.Spec.Match.Path.Value == "/":
			rest = r
		}
	}
	if api == nil || !slices.Equal(api.Spec.Match.Methods, []string{"GET", "POST"}) || api.Spec.Action.Type != model.ActionProxy {
		t.Fatalf("api: %+v", api)
	}
	if apiRest == nil || apiRest.Spec.Action.Return.Status != 200 {
		t.Errorf("other methods on /api/: %+v", apiRest)
	}
	var up *model.Upstream
	for _, u := range cfg.Upstreams {
		if u.ID == api.Spec.Action.Proxy.Upstream {
			up = u
		}
	}
	if len(up.Spec.Targets) != 2 || up.Spec.Balancing.Algorithm != model.LeastConn || up.Spec.HealthCheck == nil || up.Spec.HealthCheck.Path != "/healthz" {
		t.Errorf("upstream: %+v", up.Spec)
	}
	if ah := policies(cfg, api.Spec.Policies)[model.PolicyHeaders]; ah == nil || ah.Spec.Headers.Request.Set["X-Real-IP"] != "$remote_addr" || ah.Spec.Headers.Request.Set["Host"] != "$host" {
		t.Errorf("header_up: %+v", ah)
	}
	if static == nil || static.Spec.Action.Static.Root != "/srv/static" || len(static.Spec.Rewrite) != 1 {
		t.Fatalf("handle_path: %+v", static)
	}
	if rest == nil || rest.Spec.Action.Type != model.ActionStatic || rest.Spec.Action.Static.TryFiles == nil || rest.Spec.Action.Static.TryFiles.URI != "/index.html" || rest.Spec.Action.Static.Root != "/srv/app" {
		t.Fatalf("handle: %+v", rest)
	}
	cl := classes(rep)
	if cl["basic_auth"] != importer.Unsupported || policies(cfg, s.Spec.Policies)[model.PolicyBasicAuth] != nil {
		t.Errorf("basic_auth with a matcher: %v", cl["basic_auth"])
	}
}

func TestSiteWideBasicAuthAndLog(t *testing.T) {
	cfg, rep := convert(t, `secure.example {
	basic_auth {
		alice $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG
	}
	log {
		output file /var/log/caddy/secure.log
		format json
	}
	reverse_proxy https://backend.internal {
		transport http {
			tls_insecure_skip_verify
		}
	}
}
`)
	if rep.Counts[importer.Unsupported] != 0 {
		t.Errorf("unsupported: %+v", rep.Entries)
	}
	s := site(cfg, "secure.example")
	ps := policies(cfg, s.Spec.Policies)
	if b := ps[model.PolicyBasicAuth]; b == nil || b.Spec.BasicAuth.Users[0].Name != "alice" {
		t.Errorf("basic_auth: %+v", b)
	}
	if l := ps[model.PolicyAccessLog]; l == nil || l.Spec.AccessLog.Path != "/var/log/caddy/secure.log" || l.Spec.AccessLog.Format != "json" {
		t.Errorf("log: %+v", l)
	}
	up := cfg.Upstreams[0]
	if up.Spec.Targets[0].Address != "backend.internal:443" || up.Spec.TLS == nil || up.Spec.TLS.Verify || up.Spec.TLS.ServerName != "backend.internal" {
		t.Errorf("https upstream: %+v", up.Spec)
	}
}

func TestUnsupportedIsReported(t *testing.T) {
	_, rep := convert(t, `x.example {
	php_fastcgi unix//run/php/php-fpm.sock
	forward_auth authelia:9091 {
		uri /api/verify
	}
	reverse_proxy {http.request.header.X-Backend}
}
`)
	cl := classes(rep)
	for _, d := range []string{"php_fastcgi", "forward_auth", "uri", "reverse_proxy"} {
		if cl[d] != importer.Unsupported {
			t.Errorf("%s: %v", d, cl[d])
		}
	}
}

func TestImportsFromArchive(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range map[string]string{
		"etc/caddy/Caddyfile":           "import sites/*.caddy\n",
		"etc/caddy/sites/a.caddy":       "a.example {\n\timport common a\n\treverse_proxy app:3000\n}\n(common) {\n\theader X-Site {args[0]}\n}\n",
		"etc/caddy/sites/notes.txt":     "not a site",
		"etc/caddy/certs/b.example.pem": "x",
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	files, main, err := Load(buf.Bytes())
	if err != nil || main != "/etc/caddy/Caddyfile" {
		t.Fatalf("load: %q %v", main, err)
	}
	cfg, rep := convertFiles(t, files, main)
	if rep.Counts[importer.Unsupported] != 0 {
		t.Errorf("unsupported: %+v", rep.Entries)
	}
	s := site(cfg, "a.example")
	if s == nil {
		t.Fatalf("sites: %+v", cfg.Sites)
	}
	h := policies(cfg, s.Spec.Policies)[model.PolicyHeaders]
	if h == nil || h.Spec.Headers.Response.Set["X-Site"] != "a" {
		t.Errorf("snippet args: %+v", h)
	}
	if _, _, err := Load([]byte("a.example {\n}\n")); err != nil {
		t.Error(err)
	}
}

func TestSingleSiteWithoutBraces(t *testing.T) {
	cfg, _ := convert(t, "localhost:2015\n\nrespond \"hello\"\n")
	if len(cfg.Sites) != 1 || len(cfg.Routes) != 1 || !strings.Contains(route(cfg, cfg.Sites[0].Spec.Routes[0]).Spec.Action.Return.Text, "hello") {
		t.Fatalf("%+v %+v", cfg.Sites, cfg.Routes)
	}
}

func TestRateOf(t *testing.T) {
	for _, c := range []struct{ events, window, want string }{
		{"10", "1s", "10r/s"}, {"100", "1m", "100r/m"}, {"2", "5s", "24r/m"}, {"60", "1m", "60r/m"},
	} {
		if got, ok := rateOf(c.events, c.window); !ok || got != c.want {
			t.Errorf("%s/%s = %q %v", c.events, c.window, got, ok)
		}
	}
	if _, ok := rateOf("1", "100ms"); ok {
		t.Error("sub-second window accepted")
	}
}

// TestOnlySiteWithoutCertificate: a TLS listener whose sites have no
// certificate yet still compiles.
func TestOnlySiteWithoutCertificate(t *testing.T) {
	cfg, _ := convert(t, "*.example.com {\n\ttls {\n\t\tdns cloudflare {env.CF}\n\t}\n\trespond ok\n}\n")
	if len(cfg.Certificates) != 0 {
		t.Errorf("certificates: %+v", cfg.Certificates)
	}
}

// TestUnconvertedHandlerFallsThrough: a handler that does not convert
// leaves its requests to the next one in directive order.
func TestUnconvertedHandlerFallsThrough(t *testing.T) {
	cfg, rep := convert(t, "www.example.com {\n\troot * /srv\n\tfile_server\n\tphp_fastcgi app:9000\n}\n")
	cl := classes(rep)
	if cl["php_fastcgi"] != importer.Unsupported || cl["file_server"] != importer.Converted {
		t.Errorf("classes: %v", cl)
	}
	s := site(cfg, "www.example.com")
	if len(s.Spec.Routes) != 1 || route(cfg, s.Spec.Routes[0]).Spec.Action.Type != model.ActionStatic {
		t.Errorf("routes: %v", s.Spec.Routes)
	}
}
