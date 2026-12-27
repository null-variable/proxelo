package api

import (
	"net/http"
	"net/http/cookiejar"
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/distrib"
	"github.com/null-variable/proxelo/internal/store"
	"github.com/null-variable/proxelo/internal/topology"
)

// login creates an account with role and returns a client signed in as it.
func (c *client) login(name, role string) *client {
	c.t.Helper()
	wantStatus(c.t, c.do("POST", "/api/v1/users", map[string]any{"name": name, "password": name + "-password-1", "role": role}, nil, nil), http.StatusCreated)
	jar, _ := cookiejar.New(nil)
	u := &client{t: c.t, srv: c.srv, st: c.st, d: c.d, http: &http.Client{Jar: jar}}
	var out struct {
		CSRF string `json:"csrfToken"`
	}
	wantStatus(c.t, u.do("POST", "/api/v1/auth/login", map[string]any{"name": name, "password": name + "-password-1"}, nil, &out), http.StatusOK)
	u.csrf = out.CSRF
	return u
}

func TestGroups(t *testing.T) {
	c := newClient(t)
	var shop, pay store.Group
	wantStatus(t, c.do("POST", "/api/v1/groups", map[string]any{"name": "shop", "domains": []string{"shop.example"}}, nil, &shop), http.StatusCreated)
	// A subgroup stays inside its parent's domains.
	wantStatus(t, c.do("POST", "/api/v1/groups", map[string]any{"name": "pay", "parent": shop.ID, "domains": []string{"pay.other.example"}}, nil, nil), http.StatusUnprocessableEntity)
	wantStatus(t, c.do("POST", "/api/v1/groups", map[string]any{"name": "pay", "parent": shop.ID, "domains": []string{"pay.shop.example"}}, nil, &pay), http.StatusCreated)

	c.begin("infra")
	lst := c.create("listeners", map[string]any{"name": "http", "spec": map[string]any{"address": "0.0.0.0:8080"}})
	other := c.create("upstreams", map[string]any{"name": "other", "spec": map[string]any{"targets": []any{map[string]any{"address": "127.0.0.1:9001"}}}})
	c.apply("direct")

	// A guest with editor on shop works in pay through inheritance.
	ann := c.login("ann", "guest")
	wantStatus(t, c.do("PUT", "/api/v1/groups/"+shop.ID+"/members", map[string]any{"user": "ann", "role": "editor"}, nil, nil), http.StatusOK)
	var me struct {
		GroupRoles map[string]string `json:"groupRoles"`
	}
	wantStatus(t, ann.do("GET", "/api/v1/auth/me", nil, nil, &me), http.StatusOK)
	if me.GroupRoles[pay.ID] != "editor" {
		t.Fatalf("groupRoles = %v", me.GroupRoles)
	}

	ann.begin("pay site")
	up := ann.create("upstreams", map[string]any{"name": "pay", "group": pay.ID, "spec": map[string]any{"targets": []any{map[string]any{"address": "127.0.0.1:9000"}}}})
	site := func(host string) map[string]any {
		return map[string]any{"name": "pay", "group": pay.ID, "spec": map[string]any{"listeners": []string{lst}, "hostnames": []any{map[string]any{"type": "exact", "value": host}}}}
	}
	// Hostnames outside the group's domains are refused.
	wantStatus(t, ann.do("POST", "/api/v1/sites"+ann.q(), site("evil.example"), nil, nil), http.StatusUnprocessableEntity)
	// Destinations would serve any Host.
	anyHost := site("pay.shop.example")
	anyHost["spec"].(map[string]any)["destinations"] = []string{"10.0.0.1:80"}
	wantStatus(t, ann.do("POST", "/api/v1/sites"+ann.q(), anyHost, nil, nil), http.StatusUnprocessableEntity)
	ann.create("sites", site("pay.shop.example"))
	// Ungrouped resources need an instance role.
	wantStatus(t, ann.do("POST", "/api/v1/upstreams"+ann.q(), map[string]any{"name": "loose", "spec": map[string]any{"targets": []any{map[string]any{"address": "127.0.0.1:1"}}}}, nil, nil), http.StatusForbidden)
	// Routes cannot point at upstreams outside the member's groups.
	wantStatus(t, ann.do("POST", "/api/v1/routes"+ann.q(), map[string]any{"name": "steal", "group": pay.ID, "spec": map[string]any{
		"match": map[string]any{"path": map[string]any{"type": "prefix", "value": "/"}}, "action": map[string]any{"type": "proxy", "proxy": map[string]any{"upstream": other}},
	}}, nil, nil), http.StatusUnprocessableEntity)
	// Editors cannot apply.
	wantStatus(t, ann.do("POST", "/api/v1/changesets/"+ann.cs+"/apply", map[string]any{"mode": "direct"}, nil, nil), http.StatusForbidden)

	// Ann sees the shared listener and her group, not the other upstream.
	var ups struct {
		Items []struct{ ID string } `json:"items"`
	}
	wantStatus(t, ann.do("GET", "/api/v1/upstreams"+ann.q(), nil, nil, &ups), http.StatusOK)
	if len(ups.Items) != 1 || ups.Items[0].ID != up {
		t.Fatalf("upstreams = %+v", ups.Items)
	}
	wantStatus(t, ann.do("GET", "/api/v1/upstreams/"+other, nil, nil, nil), http.StatusNotFound)
	var g topology.Graph
	wantStatus(t, ann.do("GET", "/api/v1/topology"+ann.q(), nil, nil, &g), http.StatusOK)
	kinds := map[string]int{}
	for _, n := range g.Nodes {
		kinds[n.Kind]++
	}
	if kinds["listeners"] != 1 || kinds["sites"] != 1 || kinds["upstreams"] != 1 || kinds["targets"] != 1 {
		t.Fatalf("topology nodes = %v", kinds)
	}

	// An operator in the group applies and confirms; nobody grants above
	// their own role.
	wantStatus(t, ann.do("PUT", "/api/v1/groups/"+pay.ID+"/members", map[string]any{"user": "ann", "role": "operator"}, nil, nil), http.StatusForbidden)
	wantStatus(t, c.do("PUT", "/api/v1/groups/"+pay.ID+"/members", map[string]any{"user": "ann", "role": "operator"}, nil, nil), http.StatusOK)
	var applied applied
	wantStatus(t, ann.do("POST", "/api/v1/changesets/"+ann.cs+"/apply", map[string]any{"mode": "confirm"}, nil, &applied), http.StatusCreated)
	wantStatus(t, ann.do("POST", "/api/v1/revisions/"+itoa(int(applied.Revision.Revision))+"/confirm", nil, nil, nil), http.StatusOK)

	// Ann sees her revision, not the infrastructure one; an unrelated
	// change set stays hidden.
	var revs struct {
		Items []store.Revision `json:"items"`
	}
	wantStatus(t, ann.do("GET", "/api/v1/revisions", nil, nil, &revs), http.StatusOK)
	if len(revs.Items) != 1 || revs.Items[0].Revision != applied.Revision.Revision || len(revs.Items[0].Groups) != 1 || revs.Items[0].Groups[0] != pay.ID {
		t.Fatalf("revisions = %+v", revs.Items)
	}
	wantStatus(t, ann.do("GET", "/api/v1/revisions/1", nil, nil, nil), http.StatusNotFound)
	c.begin("private")
	c.create("upstreams", map[string]any{"name": "secret", "spec": map[string]any{"targets": []any{map[string]any{"address": "127.0.0.1:9002"}}}})
	var css struct {
		Items []store.ChangeSet `json:"items"`
	}
	wantStatus(t, ann.do("GET", "/api/v1/changesets", nil, nil, &css), http.StatusOK)
	if len(css.Items) != 0 {
		t.Fatalf("changesets = %+v", css.Items)
	}
	wantStatus(t, ann.do("GET", "/api/v1/changesets/"+c.cs, nil, nil, nil), http.StatusNotFound)

	// Traffic on the topology: the site's count reaches the listener edge,
	// the route's the site edge.
	var g2 topology.Graph
	wantStatus(t, ann.do("GET", "/api/v1/topology", nil, nil, &g2), http.StatusOK)
	var siteID string
	for _, n := range g2.Nodes {
		if n.Kind == "sites" {
			siteID = n.ID
		}
	}
	c.d.resources = map[distrib.ResourceKey]distrib.Count{
		{Kind: "sites", ID: siteID}: {Requests: 10, Errors: 2},
	}
	wantStatus(t, ann.do("GET", "/api/v1/topology?traffic=5m", nil, nil, &g2), http.StatusOK)
	for _, e := range g2.Edges {
		if e.Field == "spec.listeners" && (e.Traffic == nil || e.Traffic.Requests != 10 || e.Traffic.Errors != 2) {
			t.Fatalf("listener edge traffic = %+v", e.Traffic)
		}
	}
	wantStatus(t, ann.do("GET", "/api/v1/topology?traffic=1h", nil, nil, nil), http.StatusBadRequest)

	// A group in use cannot be deleted.
	wantStatus(t, c.do("DELETE", "/api/v1/groups/"+pay.ID, nil, nil, nil), http.StatusConflict)

	resp := c.do("GET", "/api/v1/topology?format=mermaid", nil, nil, nil)
	wantStatus(t, resp, http.StatusOK)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/vnd.mermaid") {
		t.Fatalf("content type %q", ct)
	}
}

// Moving a site into a group takes its routes and upstreams along unless
// another site uses them; byDomain finds the sites inside the group's
// domains. Listeners never move.
func TestGroupAdopt(t *testing.T) {
	c := newClient(t)
	var cth store.Group
	wantStatus(t, c.do("POST", "/api/v1/groups", map[string]any{"name": "cth", "domains": []string{"cth.kr"}}, nil, &cth), http.StatusCreated)

	c.begin("sites")
	lst := c.create("listeners", map[string]any{"name": "https", "spec": map[string]any{"address": "0.0.0.0:8443"}})
	upstream := func(name string) string {
		return c.create("upstreams", map[string]any{"name": name, "spec": map[string]any{"targets": []any{map[string]any{"address": "127.0.0.1:9000"}}}})
	}
	route := func(name, up string) string {
		return c.create("routes", map[string]any{"name": name, "spec": map[string]any{
			"match":  map[string]any{"path": map[string]any{"type": "prefix", "value": "/"}},
			"action": map[string]any{"type": "proxy", "proxy": map[string]any{"upstream": up}},
		}})
	}
	site := func(name, host string, routes ...string) string {
		return c.create("sites", map[string]any{"name": name, "spec": map[string]any{
			"listeners": []string{lst}, "routes": routes,
			"hostnames": []any{map[string]any{"type": "exact", "value": host}},
		}})
	}
	gitlabUp, sharedUp := upstream("gitlab"), upstream("shared")
	gitlabRt, bibleRt, shopRt := route("gitlab", gitlabUp), route("bible", sharedUp), route("shop", sharedUp)
	gitlab := site("gitlab", "gitlab.cth.kr", gitlabRt)
	bible := site("bible", "bible.cth.kr", bibleRt)
	shop := site("shop", "shop.example", shopRt)
	c.apply("direct")

	c.begin("adopt")
	var plan adoptPlan
	wantStatus(t, c.do("POST", "/api/v1/groups/"+cth.ID+"/adopt"+c.q(), map[string]any{"byDomain": true}, nil, &plan), http.StatusOK)
	ids := func(rs []adoptRef) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.ID)
		}
		slices.Sort(out)
		return out
	}
	want := []string{gitlab, bible, gitlabRt, bibleRt, gitlabUp}
	slices.Sort(want)
	if got := ids(plan.Moved); !slices.Equal(got, want) {
		t.Fatalf("moved = %v, want %v", plan.Moved, want)
	}
	if len(plan.Shared) != 1 || plan.Shared[0].ID != sharedUp || !slices.Equal(plan.Shared[0].UsedBy, []string{"shop"}) {
		t.Fatalf("shared = %+v", plan.Shared)
	}
	group := func(kind, id string) string {
		var r struct {
			Group string `json:"group"`
		}
		wantStatus(t, c.do("GET", "/api/v1/"+kind+"/"+id+c.q(), nil, nil, &r), http.StatusOK)
		return r.Group
	}
	for kind, id := range map[string]string{"sites": gitlab, "routes": bibleRt, "upstreams": gitlabUp} {
		if g := group(kind, id); g != cth.ID {
			t.Fatalf("%s %s group = %q", kind, id, g)
		}
	}
	for kind, id := range map[string]string{"sites": shop, "upstreams": sharedUp, "listeners": lst} {
		if g := group(kind, id); g != "" {
			t.Fatalf("%s %s group = %q", kind, id, g)
		}
	}
	c.apply("direct")

	// Nothing left inside the domains.
	c.begin("again")
	wantStatus(t, c.do("POST", "/api/v1/groups/"+cth.ID+"/adopt"+c.q(), map[string]any{"byDomain": true}, nil, nil), http.StatusUnprocessableEntity)
}

// sharedWith lets another group's members read a resource and use it from
// their own, while only the owning group edits it.
func TestSharedWith(t *testing.T) {
	c := newClient(t)
	var core, team store.Group
	wantStatus(t, c.do("POST", "/api/v1/groups", map[string]any{"name": "core"}, nil, &core), http.StatusCreated)
	wantStatus(t, c.do("POST", "/api/v1/groups", map[string]any{"name": "team"}, nil, &team), http.StatusCreated)
	bob := c.login("bob", "guest")
	wantStatus(t, c.do("PUT", "/api/v1/groups/"+team.ID+"/members", map[string]any{"user": "bob", "role": "editor"}, nil, nil), http.StatusOK)

	c.begin("shared upstream")
	wantStatus(t, c.do("POST", "/api/v1/upstreams"+c.q(), map[string]any{"name": "bad", "sharedWith": []string{team.ID}, "spec": map[string]any{"targets": []any{map[string]any{"address": "127.0.0.1:9000"}}}}, nil, nil), http.StatusUnprocessableEntity)
	up := c.create("upstreams", map[string]any{"name": "auth", "group": core.ID, "sharedWith": []string{team.ID}, "spec": map[string]any{"targets": []any{map[string]any{"address": "127.0.0.1:9000"}}}})
	private := c.create("upstreams", map[string]any{"name": "db", "group": core.ID, "spec": map[string]any{"targets": []any{map[string]any{"address": "127.0.0.1:9001"}}}})
	c.apply("direct")

	wantStatus(t, bob.do("GET", "/api/v1/upstreams/"+up, nil, nil, nil), http.StatusOK)
	wantStatus(t, bob.do("GET", "/api/v1/upstreams/"+private, nil, nil, nil), http.StatusNotFound)

	bob.begin("team route")
	// Reading is not editing.
	wantStatus(t, bob.do("PATCH", "/api/v1/upstreams/"+up+bob.q(), map[string]any{"description": "mine"}, nil, nil), http.StatusForbidden)
	route := func(upstream string) map[string]any {
		return map[string]any{"name": "login", "group": team.ID, "spec": map[string]any{
			"match":  map[string]any{"path": map[string]any{"type": "prefix", "value": "/"}},
			"action": map[string]any{"type": "proxy", "proxy": map[string]any{"upstream": upstream}},
		}}
	}
	wantStatus(t, bob.do("POST", "/api/v1/routes"+bob.q(), route(private), nil, nil), http.StatusUnprocessableEntity)
	wantStatus(t, bob.do("POST", "/api/v1/routes"+bob.q(), route(up), nil, nil), http.StatusCreated)

	// A group something is shared with cannot be deleted.
	wantStatus(t, c.do("DELETE", "/api/v1/groups/"+team.ID, nil, nil, nil), http.StatusConflict)
}

// TestGuestReach pins what the reference promises a guest: its account
// always, its groups' resources with a group role, never instance-wide views.
func TestGuestReach(t *testing.T) {
	c := newClient(t)
	var shop store.Group
	wantStatus(t, c.do("POST", "/api/v1/groups", map[string]any{"name": "shop"}, nil, &shop), http.StatusCreated)
	member := c.login("ann", "guest")
	wantStatus(t, c.do("PUT", "/api/v1/groups/"+shop.ID+"/members", map[string]any{"user": "ann", "role": "viewer"}, nil, nil), http.StatusOK)
	lone := c.login("bob", "guest")
	for _, tc := range []struct {
		path         string
		member, lone int
	}{
		{"/api/v1/auth/me", 200, 200},
		{"/api/v1/auth/tokens", 200, 200},
		{"/api/v1/groups", 200, 200},
		{"/api/v1/sites", 200, 403},
		{"/api/v1/listeners", 200, 403},
		{"/api/v1/topology", 200, 403},
		{"/api/v1/changesets", 200, 403},
		{"/api/v1/revisions", 200, 403},
		{"/api/v1/nodes", 403, 403},
		{"/api/v1/nodes/known", 403, 403},
		{"/api/v1/traffic", 403, 403},
		{"/api/v1/wasm", 403, 403},
		{"/api/v1/discovery", 403, 403},
		{"/api/v1/export", 403, 403},
	} {
		if got := member.do("GET", tc.path, nil, nil, nil).StatusCode; got != tc.member {
			t.Errorf("member GET %s = %d, want %d", tc.path, got, tc.member)
		}
		if got := lone.do("GET", tc.path, nil, nil, nil).StatusCode; got != tc.lone {
			t.Errorf("lone GET %s = %d, want %d", tc.path, got, tc.lone)
		}
	}
	wantStatus(t, member.do("POST", "/api/v1/simulate", map[string]any{}, nil, nil), http.StatusForbidden)
}
