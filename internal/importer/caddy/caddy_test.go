package caddy

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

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
	if cl["order"] != importer.Replaced || cl["dns"] != importer.Converted || cl["reverse_proxy"] != importer.Converted {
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
	// basic_auth /admin/* guards a copy of the catch-all route limited to
	// /admin/, and nothing else.
	if cl := classes(rep); cl["basic_auth"] != importer.Converted || policies(cfg, s.Spec.Policies)[model.PolicyBasicAuth] != nil {
		t.Errorf("basic_auth with a matcher: %v", cl["basic_auth"])
	}
	var admin *model.Route
	for _, id := range s.Spec.Routes {
		r := route(cfg, id)
		guarded := policies(cfg, r.Spec.Policies)[model.PolicyBasicAuth] != nil
		if r.Spec.Match.Path == (model.PathMatch{Type: model.PathPrefixPriority, Value: "/admin/"}) {
			admin = r
		} else if guarded {
			t.Errorf("route %s is guarded", r.Spec.Match.Path.Value)
		}
	}
	if admin == nil || policies(cfg, admin.Spec.Policies)[model.PolicyBasicAuth] == nil || admin.Spec.Action.Static == nil || admin.Spec.Action.Static.Root != "/srv/app" {
		t.Errorf("admin: %+v", admin)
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
	php_fastcgi unix/run/php/php-fpm.sock
	reverse_proxy {http.request.header.X-Backend} 10.0.0.1:80
	templates
}
`)
	cl := classes(rep)
	for _, d := range []string{"php_fastcgi", "reverse_proxy", "templates"} {
		if cl[d] != importer.Unsupported {
			t.Errorf("%s: %v", d, cl[d])
		}
	}
}

func upstreamOf(cfg model.Config, id string) *model.Upstream {
	for _, u := range cfg.Upstreams {
		if u.ID == id {
			return u
		}
	}
	return nil
}

func TestPHPFastCGI(t *testing.T) {
	cfg, rep := convert(t, `php.example {
	root * /var/www/html
	php_fastcgi php:9000 {
		env APP_ENV production
	}
	file_server
}
`)
	cl := classes(rep)
	if cl["php_fastcgi"] != importer.Converted || cl["env"] != importer.Converted || cl["file_server"] != importer.Replaced {
		t.Errorf("classes: %v", cl)
	}
	s := site(cfg, "php.example")
	if len(s.Spec.Routes) != 1 {
		t.Fatalf("routes: %v", s.Spec.Routes)
	}
	r := route(cfg, s.Spec.Routes[0])
	st := r.Spec.Action.Static
	if st == nil || st.Root != "/var/www/html" || st.Index[0] != "index.php" || st.TryFiles == nil || st.TryFiles.URI != "/index.php" || !slices.Equal(st.TryFiles.Files, []string{"$uri", "$uri/"}) {
		t.Fatalf("static: %+v", r.Spec.Action)
	}
	if len(r.Spec.Children) != 1 {
		t.Fatalf("children: %v", r.Spec.Children)
	}
	php := route(cfg, r.Spec.Children[0])
	g := php.Spec.Action.Gateway
	if php.Spec.Match.Path.Type != model.PathRegex || g == nil || g.Protocol != model.GatewayFastCGI || g.DocumentRoot != "/var/www/html" || g.Index != "index.php" {
		t.Fatalf("php: %+v %+v", php.Spec.Match, php.Spec.Action)
	}
	if len(g.Params) != 1 || g.Params[0] != (model.GatewayParam{Name: "APP_ENV", Value: "production"}) {
		t.Errorf("params: %+v", g.Params)
	}
	if u := upstreamOf(cfg, g.Upstream); u.Spec.Targets[0].Address != "php:9000" {
		t.Errorf("upstream: %+v", u.Spec)
	}
	// Without a root nothing is known to run.
	_, rep = convert(t, "x.example {\n\tphp_fastcgi app:9000\n}\n")
	if classes(rep)["php_fastcgi"] != importer.Unsupported {
		t.Errorf("no root: %v", classes(rep))
	}
}

func TestForwardAuth(t *testing.T) {
	cfg, rep := convert(t, `app.example {
	forward_auth authelia:9091 {
		uri /api/verify?rd=https://auth.example/
		copy_headers Remote-User Remote-Groups
	}
	reverse_proxy app:8080
}
`)
	cl := classes(rep)
	if cl["forward_auth"] != importer.Converted || cl["uri"] != importer.Converted || cl["copy_headers"] != importer.Converted {
		t.Errorf("classes: %v", cl)
	}
	f := policies(cfg, site(cfg, "app.example").Spec.Policies)[model.PolicyForwardAuth]
	if f == nil || !f.Spec.ForwardAuth.PassDenial || f.Spec.ForwardAuth.URI != "/api/verify?rd=https://auth.example/" || !slices.Equal(f.Spec.ForwardAuth.CopyHeaders, []string{"Remote-User", "Remote-Groups"}) {
		t.Fatalf("forward auth: %+v", f)
	}
	if u := upstreamOf(cfg, f.Spec.ForwardAuth.Upstream); u.Spec.Targets[0].Address != "authelia:9091" {
		t.Errorf("upstream: %+v", u.Spec)
	}
}

func TestMatchersAsConditions(t *testing.T) {
	cfg, rep := convert(t, `m.example {
	@internal {
		remote_ip 10.0.0.0/8 192.168.1.5
		not path /public/*
	}
	@v2 {
		path /api/*
		query version=2
		host api.m.example
	}
	@re path_regexp ^/u/[0-9]+$
	respond @internal "inside" 200
	reverse_proxy @v2 h2c://grpc:50051
	respond @re "user" 200
	handle {
		respond "rest" 200
	}
}
`)
	if n := rep.Counts[importer.Unsupported]; n != 0 {
		t.Fatalf("unsupported: %+v", rep.Entries)
	}
	byText := map[string]*model.Route{}
	var v2 *model.Route
	for _, id := range site(cfg, "m.example").Spec.Routes {
		r := route(cfg, id)
		if r.Spec.Action.Return != nil {
			byText[r.Spec.Action.Return.Text] = r
		}
		if r.Spec.Action.Type == model.ActionGrpc {
			v2 = r
		}
	}
	in := byText["inside"]
	if in == nil || !strings.Contains(in.Spec.Match.Expr, `cidr("10.0.0.0/8").containsIP(ip(request.remote_addr))`) || !strings.Contains(in.Spec.Match.Expr, `cidr("192.168.1.5/32")`) || !strings.Contains(in.Spec.Match.Expr, `!(request.path.startsWith("/public/"))`) {
		t.Errorf("internal: %+v", in)
	}
	if v2 == nil || v2.Spec.Match.Path.Value != "/api/" || len(v2.Spec.Match.Query) != 1 || v2.Spec.Match.Query[0] != (model.ValueMatch{Name: "version", Op: model.OpEquals, Value: "2"}) || v2.Spec.Match.Expr != `request.host == "api.m.example"` {
		t.Errorf("v2: %+v", v2)
	}
	if re := byText["user"]; re == nil || re.Spec.Match.Path != (model.PathMatch{Type: model.PathRegex, Value: "^/u/[0-9]+$"}) {
		t.Errorf("path_regexp: %+v", re)
	}
	_, rep = convert(t, "x.example {\n\t@f file /index.html\n\trespond @f 200\n}\n")
	if classes(rep)["respond"] != importer.Unsupported {
		t.Errorf("file matcher: %v", classes(rep))
	}
}

func TestReverseProxyExtras(t *testing.T) {
	cfg, rep := convert(t, `p.example {
	reverse_proxy /dyn/* {http.request.header.X-Upstream}
	reverse_proxy 10.0.0.1:80 10.0.0.2:80 {
		lb_policy cookie srv
		method POST
		rewrite /internal{uri}
		trusted_proxies private_ranges
	}
}
`)
	if n := rep.Counts[importer.Unsupported]; n != 0 {
		t.Fatalf("unsupported: %+v", rep.Entries)
	}
	var dyn, sticky *model.Route
	for _, id := range site(cfg, "p.example").Spec.Routes {
		r := route(cfg, id)
		if r.Spec.Match.Path.Value == "/dyn/" {
			dyn = r
		} else {
			sticky = r
		}
	}
	if p := dyn.Spec.Action.Proxy; p == nil || p.Target != "${http_x_upstream}" || !upstreamOf(cfg, p.Upstream).Spec.Dynamic {
		t.Errorf("dynamic: %+v", dyn.Spec.Action)
	}
	p := sticky.Spec.Action.Proxy
	u := upstreamOf(cfg, p.Upstream)
	if u.Spec.Sticky == nil || u.Spec.Sticky.Cookie != "srv" || p.Request == nil || p.Request.Method != "POST" {
		t.Errorf("sticky: %+v %+v", u.Spec, p)
	}
	if len(sticky.Spec.Rewrite) != 1 || sticky.Spec.Rewrite[0].Replacement != "/internal$request_uri" {
		t.Errorf("rewrite: %+v", sticky.Spec.Rewrite)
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
	cfg, rep := convert(t, "www.example.com {\n\troot * /srv\n\tfile_server\n\tphp_fastcgi unix/run/php.sock\n}\n")
	cl := classes(rep)
	if cl["php_fastcgi"] != importer.Unsupported || cl["file_server"] != importer.Converted {
		t.Errorf("classes: %v", cl)
	}
	s := site(cfg, "www.example.com")
	if len(s.Spec.Routes) != 1 || route(cfg, s.Spec.Routes[0]).Spec.Action.Type != model.ActionStatic {
		t.Errorf("routes: %v", s.Spec.Routes)
	}
}

func TestSiteDirectives(t *testing.T) {
	chain, key := selfSigned(t)
	files := Files{
		DefaultPath:         "",
		"/etc/caddy/ca.pem": chain,
		"/etc/caddy/cl.pem": chain,
		"/etc/caddy/cl.key": key,
	}
	files[DefaultPath] = `s.example {
	bind 10.0.0.5
	request_body {
		max_size 10MB
	}
	vars tier gold
	map {path} {vars.section} {
		~^/docs/ docs
		/ home
		default other
	}
	tls {
		protocols tls1.2 tls1.3
		ciphers TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_AES_128_GCM_SHA256
		curves x25519 secp256r1
		client_auth {
			mode verify_if_given
			trusted_ca_cert_file ca.pem
		}
	}
	skip_log /health
	handle_errors 404 {
		respond "missing {err.status_code}" 404
	}
	redir /old https://new.example html
	file_server {
		root /srv
		hide .git secret.txt
		precompressed gzip
	}
	reverse_proxy /api/* 10.0.0.9:80 {
		transport http {
			keepalive 30s
			keepalive_idle_conns 8
			tls_client_auth cl.pem cl.key
		}
	}
	header /assets/* Cache-Control "max-age=3600"
}
`
	cfg, rep := convertFiles(t, files, DefaultPath)
	var bad []string
	for _, e := range rep.Entries {
		if e.Class == importer.Unsupported {
			bad = append(bad, e.Directive+": "+e.Note)
		}
	}
	if len(bad) != 0 {
		t.Errorf("unsupported: %q", bad)
	}
	s := site(cfg, "s.example")
	if len(s.Spec.Listeners) == 0 {
		t.Fatal("no listeners")
	}
	for _, id := range s.Spec.Listeners {
		for _, l := range cfg.Listeners {
			if l.ID == id && !strings.HasPrefix(l.Spec.Address, "10.0.0.5:") {
				t.Errorf("listener %s", l.Spec.Address)
			}
		}
	}
	for _, l := range cfg.Listeners {
		if strings.HasPrefix(l.Spec.Address, "0.0.0.0:") {
			t.Errorf("unbound listener left: %s", l.Spec.Address)
		}
		if lt := l.Spec.TLS; lt != nil {
			if lt.MinVersion != "1.2" || lt.MaxVersion != "1.3" || lt.Ciphers != "ECDHE-RSA-AES128-GCM-SHA256" || lt.Ciphersuites != "TLS_AES_128_GCM_SHA256" || lt.Groups != "X25519:prime256v1" {
				t.Errorf("tls: %+v", lt)
			}
			if ca := lt.ClientAuth; ca == nil || ca.Mode != model.ClientAuthOptional || ca.CA != chain {
				t.Errorf("client auth: %+v", lt.ClientAuth)
			}
		}
	}
	if s.Spec.HTTP == nil || s.Spec.HTTP.MaxBodySize != "10000000" {
		t.Errorf("request_body: %+v", s.Spec.HTTP)
	}
	if len(s.Spec.Rewrite) != 1 || s.Spec.Rewrite[0].Set == nil || *s.Spec.Rewrite[0].Set != (model.RewriteSet{Variable: "tier", Value: "gold"}) {
		t.Errorf("vars: %+v", s.Spec.Rewrite)
	}
	if len(cfg.Lookups) != 1 || cfg.Lookups[0].Spec.Variable != "section" || cfg.Lookups[0].Spec.Source != "$uri" || cfg.Lookups[0].Spec.Map.Default != "other" || cfg.Lookups[0].Spec.Map.Entries[0].Match != model.MapRegex {
		t.Errorf("map: %+v", cfg.Lookups)
	}
	if len(s.Spec.ErrorPages) != 1 || s.Spec.ErrorPages[0].Codes[0] != 404 {
		t.Fatalf("handle_errors: %+v", s.Spec.ErrorPages)
	}
	eh := route(cfg, s.Spec.ErrorPages[0].Route)
	if eh.Spec.Internal || eh.Spec.Action.Return == nil || eh.Spec.Action.Return.Text != "missing $status" {
		t.Errorf("error route: %+v", eh.Spec)
	}
	var old, files2, api, assets, health *model.Route
	for _, id := range s.Spec.Routes {
		r := route(cfg, id)
		switch r.Spec.Match.Path.Value {
		case "/old":
			old = r
		case "/":
			files2 = r
		case "/api/":
			api = r
		case "/assets/":
			assets = r
		case "/health":
			health = r
			if l := policies(cfg, r.Spec.Policies)[model.PolicyAccessLog]; l == nil || l.Spec.AccessLog.Enabled == nil || *l.Spec.AccessLog.Enabled {
				t.Errorf("skip_log /health: %+v", r.Spec.Policies)
			}
		}
	}
	if health == nil {
		t.Error("no /health route")
	}
	if old == nil || old.Spec.Action.Return.Status != 200 || !strings.Contains(old.Spec.Action.Return.Text, "https://new.example") {
		t.Errorf("redir html: %+v", old)
	}
	if files2 == nil || len(files2.Spec.Rewrite) != 1 || files2.Spec.Rewrite[0].If == nil || !strings.Contains(files2.Spec.Rewrite[0].If.Operand, `\.git|secret\.txt`) {
		t.Errorf("hide: %+v", files2)
	}
	if g := policies(cfg, files2.Spec.Policies)[model.PolicyCompression]; g == nil || g.Spec.Compression.Static != "on" {
		t.Errorf("precompressed: %+v", g)
	}
	u := upstreamOf(cfg, api.Spec.Action.Proxy.Upstream)
	if u.Spec.Keepalive != (model.Keepalive{Idle: 8, Timeout: "30s"}) || u.Spec.TLS == nil || u.Spec.TLS.Certificate == "" {
		t.Errorf("transport: %+v", u.Spec)
	}
	// header /assets/* applies to a copy of the file route for /assets/.
	if assets == nil || assets.Spec.Action.Static == nil {
		t.Fatalf("assets: %+v", assets)
	}
	if h := policies(cfg, assets.Spec.Policies)[model.PolicyHeaders]; h == nil || h.Spec.Headers.Response.Set["Cache-Control"] != "max-age=3600" {
		t.Errorf("scoped header: %+v", assets.Spec.Policies)
	}
	if h := policies(cfg, files2.Spec.Policies)[model.PolicyHeaders]; h != nil && h.Spec.Headers.Response.Set["Cache-Control"] != "" {
		t.Errorf("scoped header leaked to /")
	}
}

// selfSigned is a self-signed certificate and its key, as PEM.
func selfSigned(t *testing.T) (string, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func TestHumanSize(t *testing.T) {
	for in, want := range map[string]string{"10mb": "10000000", "1mib": "1m", "512kib": "512k", "1gib": "1g", "100": "100", "1.5kib": "1536"} {
		if got, err := humanSize(in); err != nil || got != want {
			t.Errorf("%s = %q %v, want %q", in, got, err, want)
		}
	}
	if _, err := humanSize("5tb"); err == nil {
		t.Error("tb accepted")
	}
}

// TestScopedPolicyOnNestedRoute: basic_auth /admin/* over php_fastcgi
// copies its route and the .php child for /admin/.
func TestScopedPolicyOnNestedRoute(t *testing.T) {
	cfg, rep := convert(t, `p.example {
	root * /var/www
	basic_auth /admin/* {
		bob $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG
	}
	php_fastcgi php:9000
}
`)
	if n := rep.Counts[importer.Unsupported]; n != 0 {
		t.Fatalf("unsupported: %+v", rep.Entries)
	}
	var admin *model.Route
	for _, id := range site(cfg, "p.example").Spec.Routes {
		if r := route(cfg, id); r.Spec.Match.Path.Value == "/admin/" {
			admin = r
		}
	}
	if admin == nil || policies(cfg, admin.Spec.Policies)[model.PolicyBasicAuth] == nil || len(admin.Spec.Children) != 1 {
		t.Fatalf("admin: %+v", admin)
	}
	if ch := route(cfg, admin.Spec.Children[0]); ch.Spec.Action.Gateway == nil {
		t.Errorf("child: %+v", ch.Spec)
	}
}

// TestDNSProviders: Caddy's DNS modules become the certificate's provider
// with their credentials; acme_dns is the default of sites without one.
func TestDNSProviders(t *testing.T) {
	files := Files{
		DefaultPath: `{
	acme_dns porkbun {
		api_key {env.PB_KEY}
		api_secret_key {env.PB_SECRET}
	}
}
*.a.example {
	respond a
}
*.b.example {
	tls {
		dns route53 {
			access_key_id AKID
			secret_access_key {env.AWS_SECRET}
			region eu-west-1
			hosted_zone_id Z123
		}
	}
	respond b
}
*.c.example {
	tls {
		dns rfc2136 {
			server ns1.c.example
			key_name acme
			key_alg hmac-sha512.
			key c2VjcmV0
		}
	}
	respond c
}
*.d.example {
	tls {
		dns godaddy {env.GD}
	}
	respond d
}
*.e.example {
	tls {
		dns ovh {
			application_key x
		}
	}
	respond e
}
*.f.example {
	tls {
		dns namecheap {
			api_key nk
			user me
			client_ip 192.0.2.1
		}
	}
	respond f
}
*.g.example {
	tls {
		dns linode {
			api_token lt
		}
	}
	respond g
}
*.h.example {
	tls {
		dns hetzner ht
	}
	respond h
}
`,
		"/etc/caddy/.env": "PB_KEY=pk\nPB_SECRET=ps\nAWS_SECRET=sk\nGD=key:sec\n",
	}
	cfg, rep := convertFiles(t, files, DefaultPath)
	byDomain := map[string]*model.ACMEDNS{}
	for _, c := range cfg.Certificates {
		byDomain[c.Spec.Domains[0]] = c.Spec.DNS
	}
	want := map[string]model.ACMEDNS{
		"*.a.example": {Provider: model.DNSPorkbun, APIKey: "pk", APISecret: "ps"},
		"*.b.example": {Provider: model.DNSRoute53, AccessKeyID: "AKID", SecretAccessKey: "sk", Region: "eu-west-1"},
		"*.c.example": {Provider: model.DNSRFC2136, Server: "ns1.c.example:53", TSIGKeyName: "acme", TSIGAlgorithm: "hmac-sha512", TSIGSecret: "c2VjcmV0"},
		"*.d.example": {Provider: model.DNSGoDaddy, APIKey: "key", APISecret: "sec"},
		"*.f.example": {Provider: model.DNSNamecheap, APIKey: "nk", APIUser: "me", ClientIP: "192.0.2.1"},
		"*.g.example": {Provider: model.DNSLinode, APIToken: "lt"},
		"*.h.example": {Provider: model.DNSHetzner, APIToken: "ht"},
	}
	for dom, w := range want {
		if got := byDomain[dom]; got == nil || *got != w {
			t.Errorf("%s: %+v", dom, got)
		}
	}
	if _, ok := byDomain["*.e.example"]; ok {
		t.Error("ovh made a certificate")
	}
	notes := map[string]importer.Class{}
	for _, e := range rep.Entries {
		notes[e.Directive+" "+first(strings.Fields(e.Note))] = e.Class
	}
	if notes["dns DNS"] != importer.Unsupported || notes["hosted_zone_id the"] != importer.Replaced || notes["acme_dns "] != importer.Converted {
		t.Errorf("report: %+v", rep.Entries)
	}
}

// TestImportFromArchivedDirectory: an archive of /etc/caddy holds sites/ at
// its top, and the Caddyfile imports /etc/caddy/sites/*; a pattern or file
// left out of the upload is reported.
func TestImportFromArchivedDirectory(t *testing.T) {
	cfg, rep := convertFiles(t, Files{
		"/Caddyfile":     "import /etc/caddy/sites/*\nimport /etc/caddy/extra/*\nimport /etc/caddy/missing.caddy\n",
		"/sites/a.caddy": "a.example {\n\trespond a\n}\n",
		"/sites/b.caddy": "b.example {\n\trespond b\n}\n",
	}, "/Caddyfile")
	if len(cfg.Sites) != 2 {
		t.Fatalf("sites: %d", len(cfg.Sites))
	}
	var got []string
	for _, e := range rep.Entries {
		if e.Directive == "import" {
			got = append(got, string(e.Class))
		}
	}
	if want := "converted convertedWithNote unsupported"; strings.Join(got, " ") != want {
		t.Errorf("import classes %v, want %s", got, want)
	}
}

func TestUnixSocketTargets(t *testing.T) {
	cfg, rep := convert(t, `u.example {
	root * /srv
	handle /api/* {
		reverse_proxy unix//run/app.sock
	}
	handle /auth/* {
		forward_auth unix//run/auth.sock {
			uri /check
		}
		respond ok
	}
	handle {
		php_fastcgi unix//run/php/php-fpm.sock
	}
}
`)
	if rep.Counts[importer.Unsupported] != 0 {
		t.Errorf("unsupported: %+v", rep.Entries)
	}
	got := map[string]bool{}
	for _, u := range cfg.Upstreams {
		for _, tg := range u.Spec.Targets {
			got[tg.Address] = true
		}
	}
	for _, want := range []string{"unix:/run/app.sock", "unix:/run/auth.sock", "unix:/run/php/php-fpm.sock"} {
		if !got[want] {
			t.Errorf("no target %s in %v", want, got)
		}
	}
	_, rep = convert(t, "x.example {\n\treverse_proxy https://unix//run/app.sock\n}\n")
	if cl := classes(rep); cl["reverse_proxy"] != importer.Unsupported {
		t.Errorf("TLS to a unix socket: %v", cl)
	}
}

func TestTLSInternal(t *testing.T) {
	cfg, rep := convert(t, "app.example, 10.0.0.5 {\n\ttls internal\n\trespond ok\n}\n")
	if cl := classes(rep); cl["tls"] != importer.ConvertedWithNote {
		t.Errorf("classes: %v", cl)
	}
	s := site(cfg, "app.example")
	if len(s.Spec.Certificates) != 1 || len(cfg.Certificates) != 1 || cfg.Certificates[0].ID != s.Spec.Certificates[0] {
		t.Fatalf("certificates: %v %v", s.Spec.Certificates, cfg.Certificates)
	}
	ct := cfg.Certificates[0].Spec
	if ct.Source != model.CertUpload {
		t.Errorf("source = %s", ct.Source)
	}
	pair, err := tls.X509KeyPair([]byte(ct.ChainPEM), []byte(ct.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.VerifyHostname("app.example") != nil || leaf.VerifyHostname("10.0.0.5") != nil {
		t.Errorf("names: %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
}

func TestCaddyGaps(t *testing.T) {
	cfg, rep := convert(t, `&(api) {
	reverse_proxy 10.0.0.9:8080
}

g.example {
	root * /srv
	push
	tracing
	handle /api/* {
		invoke api
	}
	handle /v2/* {
		invoke api
	}
	@missing not file
	rewrite @missing /index.html
	try_files {path} /index.html {
		policy first_exist
	}
	basic_auth scrypt {
		bob c2VjcmV0a2V5 c2FsdA==
	}
	file_server
}
`)
	cl := classes(rep)
	for d, want := range map[string]importer.Class{
		"invoke":     importer.Converted,
		"push":       importer.Replaced,
		"tracing":    importer.Replaced,
		"rewrite":    importer.Converted,
		"try_files":  importer.Converted,
		"basic_auth": importer.Converted,
	} {
		if cl[d] != want {
			t.Errorf("%s: %v, want %v (%+v)", d, cl[d], want, rep.Entries)
		}
	}
	// One named route, two invokes: one upstream, its line reported once.
	n := 0
	for _, e := range rep.Entries {
		if e.Directive == "reverse_proxy" {
			n++
		}
	}
	if n != 1 || len(cfg.Upstreams) != 1 || cfg.Upstreams[0].Spec.Targets[0].Address != "10.0.0.9:8080" {
		t.Errorf("reverse_proxy entries %d, upstreams %+v", n, cfg.Upstreams)
	}
	proxied := 0
	for _, r := range cfg.Routes {
		if r.Spec.Action.Type == model.ActionProxy {
			proxied++
		}
	}
	if proxied != 2 {
		t.Errorf("proxy routes = %d", proxied)
	}
	s := site(cfg, "g.example")
	var noFile *model.RewriteIf
	for _, rw := range s.Spec.Rewrite {
		if rw.If != nil && rw.If.Op == model.IfNoFile {
			noFile = rw.If
		}
	}
	if noFile == nil || noFile.Value != "/srv$uri" || len(noFile.Then) != 1 || noFile.Then[0].Replacement != "/index.html" {
		t.Errorf("not file test: %+v", noFile)
	}
	b := policies(cfg, s.Spec.Policies)[model.PolicyBasicAuth]
	if b == nil || b.Spec.BasicAuth.Users[0].Hash != "{SCRYPT}c2FsdA==$c2VjcmV0a2V5" {
		t.Errorf("basic_auth: %+v", b)
	}
}

// TestRetriesAndUnhealthy covers lb_try_interval with lb_retries and
// lb_try_duration, and the passive health options that map to outlier
// detection and the circuit breaker.
func TestRetriesAndUnhealthy(t *testing.T) {
	cfg, rep := convert(t, `a.example {
	reverse_proxy /retries/* 10.0.0.1:80 10.0.0.2:80 {
		lb_retries 2
		lb_try_interval 500ms
	}
	reverse_proxy /duration/* 10.0.0.3:80 {
		lb_try_duration 5s
	}
	reverse_proxy 10.0.0.4:80 10.0.0.5:80 {
		fail_duration 30s
		max_fails 3
		unhealthy_status 502 503
		unhealthy_request_count 200
	}
}
`)
	cl := classes(rep)
	for d, want := range map[string]importer.Class{
		"lb_try_interval":         importer.Converted,
		"lb_retries":              importer.Converted,
		"lb_try_duration":         importer.Converted,
		"unhealthy_status":        importer.Converted,
		"unhealthy_request_count": importer.ConvertedWithNote,
	} {
		if cl[d] != want {
			t.Errorf("%s: %v, want %v", d, cl[d], want)
		}
	}
	retries := map[string]string{}
	for _, r := range cfg.Routes {
		if p := r.Spec.Action.Proxy; p != nil && p.Retry != nil {
			retries[r.Spec.Match.Path.Value] = fmt.Sprintf("%v %d %s %s %s", p.Retry.On, p.Retry.Tries, p.Retry.Backoff, p.Retry.MaxBackoff, p.NextUpstreamTimeout)
		}
	}
	for path, want := range map[string]string{
		"/retries/":  "[error timeout] 3 500ms 500ms ",
		"/duration/": "[error timeout] 21 250ms 250ms 5s",
	} {
		if retries[path] != want {
			t.Errorf("%s retry = %q, want %q", path, retries[path], want)
		}
	}
	var od *model.OutlierDetection
	var cb *model.CircuitBreaker
	for _, u := range cfg.Upstreams {
		if u.Spec.OutlierDetection != nil {
			od, cb = u.Spec.OutlierDetection, u.Spec.CircuitBreaker
		}
	}
	if od == nil || od.ConsecutiveGatewayErrors != 3 || od.ConsecutiveErrors != 0 || od.BaseEjectionTime != "30s" || od.MaxEjectionTime != "30s" || od.MaxEjectionPercent != 100 {
		t.Errorf("outlier detection = %+v", od)
	}
	if cb == nil || cb.MaxRequests != 200 {
		t.Errorf("circuit breaker = %+v", cb)
	}
	for _, u := range cfg.Upstreams {
		if es := model.Validate(u); es != nil {
			t.Errorf("%s: %v", u.ID, es)
		}
	}
	for _, r := range cfg.Routes {
		if es := model.Validate(r); es != nil {
			t.Errorf("%s: %v", r.ID, es)
		}
	}
}

// 4294967496 is 200 in 32 bits: a status out of range must not wrap.
func TestRespondStatusOutOfRange(t *testing.T) {
	for _, status := range []string{"4294967496", "-1"} {
		if r, ok := respond([]string{"a", status}); ok {
			t.Errorf("%s = %+v", status, r)
		}
	}
	if r, ok := respond([]string{"a", "404"}); !ok || r.Status != 404 || r.Text != "a" {
		t.Errorf("404 = %+v", r)
	}
}
