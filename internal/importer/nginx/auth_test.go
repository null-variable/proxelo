package nginx

import (
	"maps"
	"strings"
	"testing"

	snapshotv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/snapshot/v1"

	"github.com/null-variable/proxelo/internal/compile"
	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// guards converts a server with body and returns the access checks of each
// location's route by path, "" for none.
func guards(t *testing.T, http, body string) (map[string]string, *snapshotv1.Snapshot, []importer.Entry) {
	t.Helper()
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": "events {}\nhttp {\n" + http + "\nserver { listen 80;\n" + body + "\n} }",
		"/etc/nginx/users":      "a:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n",
		"/etc/nginx/empty":      "# nobody\n",
		"/etc/nginx/keys":       `{"keys":[{"kty":"oct","k":"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"}]}`,
	})
	for _, p := range cfg.Policies {
		if es := model.Validate(p); es != nil {
			t.Errorf("policy %s: %v", p.Name, es)
		}
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	var walk func([]*snapshotv1.Route)
	walk = func(rs []*snapshotv1.Route) {
		for _, r := range rs {
			var on []string
			if a := r.Access; a != nil {
				if a.BasicAuth != nil {
					on = append(on, "basic")
				}
				if a.Jwt != nil {
					on = append(on, "jwt")
				}
				if a.ForwardAuth != nil {
					on = append(on, "request")
				}
			}
			got[r.Path.GetValue()] = strings.Join(on, " ")
			walk(r.Children)
		}
	}
	for _, s := range snap.Sites {
		walk(s.Routes)
	}
	return got, snap, rep.Entries
}

// TestAuthInheritance: a check set on an outer level guards the inner ones
// until one turns it off, as in nginx.
func TestAuthInheritance(t *testing.T) {
	const (
		pass  = "proxy_pass http://10.0.0.1;"
		check = "location = /check { internal; proxy_pass http://10.0.0.2/auth; }"
	)
	for name, tt := range map[string]struct {
		http, body string
		want       map[string]string
	}{
		"request in http": {
			"auth_request /check;",
			"location / { " + pass + " } location /open/ { auth_request off; " + pass + " } " + check,
			map[string]string{"/": "request", "/open/": ""},
		},
		"request in server": {
			"",
			"auth_request /check; location / { " + pass + " location /in/ { " + pass + " } location /out/ { auth_request off; " + pass + " } } " + check,
			map[string]string{"/": "request", "/in/": "request", "/out/": ""},
		},
		"request in location": {
			"",
			"location / { auth_request /check; " + pass + " location /in/ { " + pass + " } location /out/ { auth_request off; " + pass + " } } " + check,
			map[string]string{"/": "request", "/in/": "request", "/out/": ""},
		},
		"request to a prefix location": {
			"",
			"location / { auth_request /auth/check; " + pass + " } location /auth/ { auth_request off; " + pass + " }",
			map[string]string{"/": "request", "/auth/": ""},
		},
		"request without an upstream": {
			"",
			"location / { auth_request /check; " + pass + " } location = /check { return 204; }",
			map[string]string{"/": "request"},
		},
		"basic": {
			"",
			"auth_basic r; auth_basic_user_file /etc/nginx/users; location / { " + pass + " } location /open/ { auth_basic off; " + pass + " location /open/in/ { auth_basic r; " + pass + " } }",
			map[string]string{"/": "basic", "/open/": "", "/open/in/": "basic"},
		},
		"basic without its file": {
			"",
			"location / { auth_basic r; auth_basic_user_file /etc/nginx/missing; " + pass + " } location /e/ { auth_basic r; auth_basic_user_file /etc/nginx/empty; " + pass + " }",
			map[string]string{"/": "basic", "/e/": "basic"},
		},
		"jwt": {
			"",
			"auth_jwt r; auth_jwt_key_file /etc/nginx/keys; location / { " + pass + " } location /open/ { auth_jwt off; " + pass + " }",
			map[string]string{"/": "jwt", "/open/": ""},
		},
		"jwt without its keys": {
			"",
			"location / { auth_jwt r; auth_jwt_key_file /etc/nginx/missing; " + pass + " }",
			map[string]string{"/": "jwt"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, _, entries := guards(t, tt.http, tt.body)
			maps.DeleteFunc(got, func(p, _ string) bool { _, ok := tt.want[p]; return !ok })
			if !maps.Equal(got, tt.want) {
				t.Errorf("guards = %v, want %v", got, tt.want)
			}
			for _, e := range entries {
				if e.Directive == "auth_request" && name == "request without an upstream" && e.Class != importer.Unsupported {
					t.Errorf("auth_request = %s %s", e.Class, e.Note)
				}
			}
		})
	}
}

// TestAuthRequestSet: the variables are set from the check's answer; a
// level's own list replaces the inherited one.
func TestAuthRequestSet(t *testing.T) {
	_, snap, entries := guards(t, "", `
  auth_request /check;
  auth_request_set $user $upstream_http_x_user;
  auth_request_set $code $upstream_status;
  location / { proxy_set_header X-User $user; proxy_pass http://10.0.0.1; }
  location /own/ { auth_request_set $who $upstream_http_x_who; proxy_pass http://10.0.0.1; }
  location = /check { internal; proxy_pass http://10.0.0.2/auth; }`)
	sets := map[string]string{}
	for _, r := range snap.Sites[0].Routes {
		f := r.Access.GetForwardAuth()
		if f == nil {
			continue
		}
		if f.Uri != "/auth" {
			t.Errorf("%s: uri = %q", r.Path.GetValue(), f.Uri)
		}
		var l []string
		for _, s := range f.Sets {
			l = append(l, s.Name+"="+s.Value)
		}
		sets[r.Path.GetValue()] = strings.Join(l, " ")
	}
	if sets["/"] != "user=$upstream_http_x_user code=$upstream_status" || sets["/own/"] != "who=$upstream_http_x_who" {
		t.Errorf("sets = %v", sets)
	}
	for _, e := range entries {
		if e.Directive == "auth_request_set" && e.Class != importer.Converted {
			t.Errorf("auth_request_set = %s %s", e.Class, e.Note)
		}
	}
}
