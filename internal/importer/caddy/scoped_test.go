package caddy

import (
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

const bob = "bob $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG"

// routesAt are the site's top-level routes on a path, in order.
func routesAt(cfg model.Config, path string) []*model.Route {
	var out []*model.Route
	for _, id := range cfg.Sites[0].Spec.Routes {
		if r := route(cfg, id); r.Spec.Match.Path.Value == path {
			out = append(out, r)
		}
	}
	return out
}

func hasAuth(cfg model.Config, r *model.Route) bool {
	return policies(cfg, r.Spec.Policies)[model.PolicyBasicAuth] != nil
}

func noneUnsupported(t *testing.T, rep importer.Report) {
	t.Helper()
	for _, e := range rep.Entries {
		if e.Class == importer.Unsupported {
			t.Errorf("%s (line %d) is unsupported: %s", e.Directive, e.Line, e.Note)
		}
	}
}

// TestPolicyUnderAnyMatcher: a policy limited by a matcher that is not a
// plain path guards the requests the matcher takes, on every route.
func TestPolicyUnderAnyMatcher(t *testing.T) {
	for name, c := range map[string]struct{ matcher, want string }{
		"pattern": {"path_regexp ^/secret", `request.path.matches("^/secret")`},
		"method":  {"method POST", `request.method == "POST"`},
		"both":    {"{\n path /a/*\n method PUT\n}", `request.path.startsWith("/a/")`},
		"not":     {"not path /open/*", `!((request.path.startsWith("/open/")))`},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, rep := convert(t, "a.com {\n@m "+c.matcher+"\nbasic_auth @m {\n"+bob+"\n}\nreverse_proxy /api/* api:80\nreverse_proxy app:80\n}\n")
			noneUnsupported(t, rep)
			for _, path := range []string{"/", "/api/"} {
				rs := routesAt(cfg, path)
				if len(rs) != 2 {
					t.Fatalf("%d routes on %s, want the guarded one and the plain one", len(rs), path)
				}
				if !hasAuth(cfg, rs[0]) || !strings.Contains(rs[0].Spec.Match.Expr, c.want) {
					t.Errorf("%s: first route: auth %v, condition %q", path, hasAuth(cfg, rs[0]), rs[0].Spec.Match.Expr)
				}
				if hasAuth(cfg, rs[1]) || rs[1].Spec.Match.HasConditions() {
					t.Errorf("%s: the other requests are limited too: %+v", path, rs[1].Spec.Match)
				}
			}
		})
	}
}

// TestPathPolicyReachesPatternRoutes: a regex route takes requests on the
// policy's path before the prefix route does, so it is guarded as well.
func TestPathPolicyReachesPatternRoutes(t *testing.T) {
	cfg, _ := convert(t, "a.com {\n@php path_regexp \\.php$\nbasic_auth /admin/* {\n"+bob+"\n}\nreverse_proxy @php php:80\nreverse_proxy app:80\n}\n")
	rs := routesAt(cfg, `\.php$`)
	if len(rs) != 2 || !hasAuth(cfg, rs[0]) || !strings.Contains(rs[0].Spec.Match.Expr, "/admin/") || hasAuth(cfg, rs[1]) {
		t.Fatalf("pattern routes: %d", len(rs))
	}
	if rs := routesAt(cfg, "/admin/"); len(rs) != 1 || !hasAuth(cfg, rs[0]) {
		t.Fatalf("routes on /admin/: %d", len(rs))
	}
}

// TestNestedRewrites: a rewrite in a handle block changes its requests only.
func TestNestedRewrites(t *testing.T) {
	cfg, _ := convert(t, `a.com {
	handle /api/* {
		uri strip_prefix /api
		rewrite * /v1{uri}
		reverse_proxy app:80
	}
	handle_errors {
		rewrite * /{err.status_code}.html
		file_server
	}
	root * /srv
	file_server
}
`)
	if rw := cfg.Sites[0].Spec.Rewrite; len(rw) > 0 {
		t.Errorf("the whole site is rewritten: %+v", rw)
	}
	rw := routesAt(cfg, "/api/")[0].Spec.Rewrite
	if len(rw) != 3 || rw[1].Flag != model.RewriteNext || !rw[2].Break {
		t.Errorf("the handle's rewrites: %+v", rw)
	}
	page := route(cfg, cfg.Sites[0].Spec.ErrorPages[0].Route)
	if st := cfg.Sites[0].Spec.ErrorPages[0].Status; st != nil {
		t.Errorf("a file for an error is sent with status %d, not the error's", *st)
	}
	if len(page.Spec.Rewrite) != 2 || page.Spec.Rewrite[0].Replacement != "/$status.html" {
		t.Errorf("the error route's rewrites: %+v", page.Spec.Rewrite)
	}
}

// TestHandlePathNested: matchers inside handle_path see the path without
// the prefix, and so do the handlers.
func TestHandlePathNested(t *testing.T) {
	cfg, rep := convert(t, `a.com {
	handle_path /api/* {
		reverse_proxy /x/* one:80
		reverse_proxy two:80
	}
	handle /b/* {
		respond /other "never"
		respond "b"
	}
}
`)
	noneUnsupported(t, rep)
	r := routesAt(cfg, "/api/")[0]
	var paths []string
	for _, id := range r.Spec.Children {
		ch := route(cfg, id)
		paths = append(paths, ch.Spec.Match.Path.Value)
		if len(ch.Spec.Rewrite) != 2 || !ch.Spec.Rewrite[1].Break {
			t.Errorf("%s keeps the prefix: %+v", ch.Spec.Match.Path.Value, ch.Spec.Rewrite)
		}
	}
	if !slices.Equal(paths, []string{"/api/x/", "/api/"}) {
		t.Errorf("children on %v", paths)
	}
	if n := len(routesAt(cfg, "/b/")[0].Spec.Children); n != 1 {
		t.Errorf("%d children under /b/, want the one that can match", n)
	}
}

// TestDirectiveOrder: a directive earlier in Caddy's order answers all its
// requests, also those on a later one's longer path.
func TestDirectiveOrder(t *testing.T) {
	cfg, rep := convert(t, "a.com {\nreverse_proxy /x/* app:80\nrespond \"hi\"\n}\n")
	if classes(rep)["reverse_proxy"] != importer.Unsupported || len(cfg.Sites[0].Spec.Routes) != 1 {
		t.Errorf("reverse_proxy is %s, %d routes", classes(rep)["reverse_proxy"], len(cfg.Sites[0].Spec.Routes))
	}
	cfg, rep = convert(t, "a.com {\nredir /old/* /new\nreverse_proxy /x/* app:80\nfile_server\nroot * /srv\n}\n")
	noneUnsupported(t, rep)
	if len(cfg.Sites[0].Spec.Routes) != 3 {
		t.Errorf("%d routes, want 3", len(cfg.Sites[0].Spec.Routes))
	}
}

func TestIntercept(t *testing.T) {
	cfg, rep := convert(t, `a.com {
	root * /srv
	reverse_proxy /own/* own:80 {
		@gone status 410
		handle_response @gone {
			respond "gone" 410
		}
	}
	reverse_proxy app:80
	intercept {
		@bad status 404 5xx
		handle_response @bad {
			rewrite * /sorry.html
			file_server
		}
	}
}
`)
	noneUnsupported(t, rep)
	check := func(path string, codes int, first uint32) {
		t.Helper()
		r := routesAt(cfg, path)[0]
		if !r.Spec.Action.Proxy.InterceptErrors || len(r.Spec.ErrorPages) != 1 || len(r.Spec.ErrorPages[0].Codes) != codes || r.Spec.ErrorPages[0].Status == nil || r.Spec.ErrorPages[0].Codes[0] != first {
			t.Errorf("%s: intercept %v, pages %+v", path, r.Spec.Action.Proxy.InterceptErrors, r.Spec.ErrorPages)
		}
	}
	check("/own/", 1, 410)
	check("/", 101, 404)

	// Without a status, or with one that has no error page, it is reported.
	_, rep = convert(t, "a.com {\nreverse_proxy app:80 {\n@ok status 200\nhandle_response @ok {\nrespond \"x\"\n}\n}\n}\n")
	if classes(rep)["handle_response"] != importer.Unsupported {
		t.Errorf("handle_response on 200 is %s", classes(rep)["handle_response"])
	}
}

func TestMethodAndTLS(t *testing.T) {
	cfg, rep := convert(t, "a.com {\nreverse_proxy app:80\nmethod post\ntls {\non_demand\n}\ntemplates\nacme_server\nfs x\n}\n")
	if req := routesAt(cfg, "/")[0].Spec.Action.Proxy.Request; req == nil || req.Method != "POST" {
		t.Errorf("upstream request %+v", req)
	}
	cl := classes(rep)
	if cl["on_demand"] != importer.ConvertedWithNote || cl["method"] != importer.ConvertedWithNote {
		t.Errorf("classes %v", cl)
	}
	for _, e := range rep.Entries {
		if (e.Directive == "templates" || e.Directive == "acme_server" || e.Directive == "fs") && (e.Class != importer.Unsupported || e.Note == "") {
			t.Errorf("%s: %s %q", e.Directive, e.Class, e.Note)
		}
	}
}

// TestRewriteMatchers: a rewrite runs under every condition of its matcher,
// and a file matcher takes the first file there is.
func TestRewriteMatchers(t *testing.T) {
	cfg, rep := convert(t, `a.com {
	root * /srv
	@post {
		path /a/* /b
		method POST PUT
		header X-Kind *new*
		query v=1
	}
	rewrite @post /in
	@page file {
		root /pages
		try_files {path}.html {path}/ /index.html
	}
	rewrite @page {http.matchers.file.relative}
	file_server
}
`)
	noneUnsupported(t, rep)
	rw := cfg.Sites[0].Spec.Rewrite
	var conds []string
	step := rw[0]
	for step.If != nil {
		conds = append(conds, step.If.Value+" "+string(step.If.Op)+" "+step.If.Operand)
		step = step.If.Then[0]
	}
	want := []string{`$uri ~ (?:^/a/)|(?:^/b$)`, `$request_method ~ ^(?:POST|PUT)$`, `${http_x_kind} ~ new`, `${arg_v} = 1`}
	if !slices.Equal(conds, want) || step.Replacement != "/in" {
		t.Errorf("conditions %q then %+v", conds, step)
	}
	// Reset, three tests from last to first, then the rewrite.
	if len(rw) != 6 || rw[1].Set == nil || rw[2].If.Value != "/pages/index.html" || rw[3].If.Op != model.IfDir || rw[4].If.Value != "/pages$uri.html" {
		t.Fatalf("file steps %+v", rw)
	}
	if last := rw[5].If; last.Value != "$file_match" || last.Then[0].Replacement != "$file_match" {
		t.Errorf("file rewrite %+v", last)
	}
}

func TestCanonicalURIs(t *testing.T) {
	cfg, rep := convert(t, `http://a.test {
	root * /srv
	handle /raw/* {
		file_server {
			disable_canonical_uris
		}
	}
	handle {
		file_server
	}
	handle_errors {
		respond "failed"
	}
}
`)
	for _, e := range rep.Entries {
		if e.Directive == "disable_canonical_uris" && e.Class != importer.Converted {
			t.Errorf("disable_canonical_uris: %s %s", e.Class, e.Note)
		}
	}
	got := map[model.Slashes]int{}
	for _, r := range cfg.Routes {
		if r.Spec.Action.Static != nil {
			got[r.Spec.Action.Static.Slashes]++
		}
	}
	if len(got) != 2 || got[model.SlashesAny] != 1 || got[model.SlashesCanonical] != 1 {
		t.Errorf("slashes: %v", got)
	}
	spec := cfg.Sites[0].Spec
	if spec.HTTP == nil || spec.HTTP.AbsoluteRedirect == nil || *spec.HTTP.AbsoluteRedirect {
		t.Errorf("redirects are not relative: %+v", spec.HTTP)
	}
	if len(spec.ErrorPages) != 1 || !spec.ErrorPages[0].KeepStatus {
		t.Errorf("error pages: %+v", spec.ErrorPages)
	}
}

func TestHide(t *testing.T) {
	cfg, _ := convert(t, `http://a.test {
	root * /srv
	file_server {
		hide index.html .env /srv/private
	}
}
`)
	if len(cfg.Routes) != 1 {
		t.Fatalf("routes %+v", cfg.Routes)
	}
	spec := cfg.Routes[0].Spec
	if got := spec.Action.Static.Index; !slices.Equal(got, []string{"index.txt"}) {
		t.Errorf("a hidden index is served: %v", got)
	}
	var got []string
	for _, rw := range spec.Rewrite {
		if rw.If != nil {
			got = append(got, rw.If.Value+" "+rw.If.Operand)
		}
	}
	want := []string{`$uri (^|/)(index\.html|\.env)(/|$)`, `$request_filename ^(/srv/private)(/|$)`}
	if !slices.Equal(got, want) {
		t.Errorf("conditions %q", got)
	}
}
