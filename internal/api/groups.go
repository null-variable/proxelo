package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/null-variable/proxelo/internal/auth"
	"github.com/null-variable/proxelo/internal/distrib"
	"github.com/null-variable/proxelo/internal/model"
	"github.com/null-variable/proxelo/internal/store"
	"github.com/null-variable/proxelo/internal/topology"
)

// groups lists the groups the caller can see and the caller's effective
// role in each.
func (a *api) groups(w http.ResponseWriter, r *http.Request, ac *access) {
	writeJSON(w, http.StatusOK, map[string]any{"items": ac.visibleGroups(), "roles": ac.groupRoles()})
}

type groupBody struct {
	Name        string    `json:"name"`
	Parent      string    `json:"parent"`
	Description string    `json:"description"`
	Domains     *[]string `json:"domains"`
}

// checkDomains validates domain names and keeps them inside the bound the
// parent group sets.
func (ac *access) checkDomains(parent string, ds []string) error {
	var es model.FieldErrors
	bound := ac.domains(parent)
	for i, d := range ds {
		p := "domains[" + itoa(i) + "]"
		switch {
		case !model.IsHostname(d):
			es = append(es, model.FieldError{Path: p, Message: "must be a lowercase hostname"})
		case bound != nil && !within(d, bound):
			es = append(es, model.FieldError{Path: p, Message: "must be inside the parent group's domains"})
		}
	}
	return es.Err()
}

// manageParent fails unless the caller may create, move bounds of, or
// delete a child of parent: an admin of parent, or an instance admin for
// top-level groups.
func (ac *access) manageParent(parent string) error {
	return ac.requireIn(parent, auth.Admin)
}

func (a *api) createGroup(w http.ResponseWriter, r *http.Request, ac *access) {
	var req groupBody
	if err := a.decode(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	if !nameOK(req.Name) {
		a.fail(w, model.FieldErrors{{Path: "name", Message: "must be 1-64 lowercase letters, digits, '.', '_' or '-'"}})
		return
	}
	if req.Parent != "" && ac.groups[req.Parent] == nil {
		a.fail(w, model.FieldErrors{{Path: "parent", Message: "no such group"}})
		return
	}
	if err := ac.manageParent(req.Parent); err != nil {
		a.fail(w, err)
		return
	}
	g := &store.Group{Name: req.Name, Parent: req.Parent, Description: req.Description}
	if req.Domains != nil {
		g.Domains = *req.Domains
	}
	if err := ac.checkDomains(g.Parent, g.Domains); err != nil {
		a.fail(w, err)
		return
	}
	if err := a.st.CreateGroup(r.Context(), g); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "group.create", g.ID, map[string]any{"name": g.Name, "parent": g.Parent, "domains": g.Domains})
	writeJSON(w, http.StatusCreated, g)
}

func (a *api) loadGroup(w http.ResponseWriter, r *http.Request, ac *access) (*store.Group, bool) {
	g := ac.groups[r.PathValue("id")]
	if g == nil || !ac.in(g.ID).Allows(auth.Viewer) {
		a.fail(w, store.ErrNotFound)
		return nil, false
	}
	return g, true
}

// updateGroup renames a group or changes its description (group admins)
// or its domains (admins of the parent, so a group cannot widen its own
// bound).
func (a *api) updateGroup(w http.ResponseWriter, r *http.Request, ac *access) {
	var req groupBody
	if err := a.decode(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	g, ok := a.loadGroup(w, r, ac)
	if !ok {
		return
	}
	if req.Parent != "" && req.Parent != g.Parent {
		a.fail(w, model.FieldErrors{{Path: "parent", Message: "groups cannot move"}})
		return
	}
	if err := ac.requireIn(g.ID, auth.Admin); err != nil {
		a.fail(w, err)
		return
	}
	next := *g
	if req.Name != "" {
		if !nameOK(req.Name) {
			a.fail(w, model.FieldErrors{{Path: "name", Message: "must be 1-64 lowercase letters, digits, '.', '_' or '-'"}})
			return
		}
		next.Name = req.Name
	}
	next.Description = req.Description
	if req.Domains != nil {
		if err := ac.manageParent(g.Parent); err != nil {
			a.fail(w, err)
			return
		}
		if err := ac.checkDomains(g.Parent, *req.Domains); err != nil {
			a.fail(w, err)
			return
		}
		next.Domains = *req.Domains
	}
	if err := a.st.UpdateGroup(r.Context(), &next); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "group.update", g.ID, map[string]any{"name": next.Name, "domains": next.Domains})
	writeJSON(w, http.StatusOK, next)
}

func (a *api) deleteGroup(w http.ResponseWriter, r *http.Request, ac *access) {
	g, ok := a.loadGroup(w, r, ac)
	if !ok {
		return
	}
	if err := ac.manageParent(g.Parent); err != nil {
		a.fail(w, err)
		return
	}
	if err := a.st.DeleteGroup(r.Context(), g.ID); err != nil {
		if errors.Is(err, store.ErrGroupInUse) {
			err = httpError{status: http.StatusConflict, msg: err.Error()}
		}
		a.fail(w, err)
		return
	}
	a.audit(r, "group.delete", g.ID, map[string]any{"name": g.Name})
	w.WriteHeader(http.StatusNoContent)
}

// setMember adds a user by name to a group or changes their role there.
// Group admins manage members; nobody grants more than they hold.
func (a *api) setMember(w http.ResponseWriter, r *http.Request, ac *access) {
	var req struct {
		User string `json:"user"`
		Role string `json:"role"`
	}
	if err := a.decode(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	g, ok := a.loadGroup(w, r, ac)
	if !ok {
		return
	}
	if err := ac.requireIn(g.ID, auth.Admin); err != nil {
		a.fail(w, err)
		return
	}
	role, err := auth.ParseGroupRole(req.Role)
	if err != nil {
		a.fail(w, model.FieldErrors{{Path: "role", Message: err.Error()}})
		return
	}
	if !ac.in(g.ID).Allows(role) {
		a.fail(w, httpError{status: http.StatusForbidden, msg: "cannot grant a role above your own"})
		return
	}
	u, err := a.st.UserByName(r.Context(), req.User)
	if errors.Is(err, store.ErrNotFound) {
		a.fail(w, model.FieldErrors{{Path: "user", Message: "no such user"}})
		return
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	if err := a.st.SetMember(r.Context(), g.ID, u.ID, string(role)); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "group.member", g.ID, map[string]any{"user": u.ID, "name": u.Name, "role": role})
	writeJSON(w, http.StatusOK, store.Member{User: u.ID, Role: string(role)})
}

func (a *api) removeMember(w http.ResponseWriter, r *http.Request, ac *access) {
	g, ok := a.loadGroup(w, r, ac)
	if !ok {
		return
	}
	user := r.PathValue("user")
	if user != ac.p.user.ID {
		if err := ac.requireIn(g.ID, auth.Admin); err != nil {
			a.fail(w, err)
			return
		}
	}
	if err := a.st.RemoveMember(r.Context(), g.ID, user); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "group.member.remove", g.ID, map[string]any{"user": user})
	w.WriteHeader(http.StatusNoContent)
}

// directory lists account names and IDs, for picking group members.
func (a *api) directory(w http.ResponseWriter, r *http.Request, ac *access) {
	us, err := a.st.Users(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	type entry struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	out := make([]entry, len(us))
	for i, u := range us {
		out[i] = entry{u.ID, u.Name}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// topology returns the request-flow graph of the head, or of change set
// ?changeset as it would apply, with the resources the caller can read.
// ?format=mermaid or dot returns a diagram source instead of JSON;
// ?traffic=<window> (up to 15m) adds what proxies handled per node and edge.
// Targets a proxy reports down are marked.
func (a *api) topology(w http.ResponseWriter, r *http.Request, ac *access) {
	cfg, err := a.st.View(r.Context(), changeSetParam(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	g := topology.Build(cfg, ac.canRead)
	// Health is that of the running configuration.
	if changeSetParam(r) == "" {
		reports := map[[2]string]string{}
		for _, n := range a.d.Nodes() {
			for _, u := range n.Unhealthy {
				why := n.NodeID + ": " + cmp.Or(u.Error, "down")
				if prev, ok := reports[[2]string{u.UpstreamID, u.Address}]; ok {
					why = prev + "; " + why
				}
				reports[[2]string{u.UpstreamID, u.Address}] = why
			}
		}
		topology.MarkUnhealthy(&g, func(up, addr string) (string, bool) {
			why, ok := reports[[2]string{up, addr}]
			return why, ok
		})
	}
	if v := r.URL.Query().Get("traffic"); v != "" {
		window, err := time.ParseDuration(v)
		if err != nil || window <= 0 || window > 15*time.Minute {
			a.fail(w, badRequest("traffic must be a duration up to 15m"))
			return
		}
		now := time.Now()
		counts := a.d.ResourceTraffic(now.Add(-window), now)
		topology.AddTraffic(&g, func(kind, key string) (topology.Traffic, bool) {
			c, ok := counts[distrib.ResourceKey{Kind: kind, ID: key}]
			return topology.Traffic{Requests: c.Requests, Errors: c.Errors}, ok
		})
	}
	switch f := r.URL.Query().Get("format"); f {
	case "", "json":
		writeJSON(w, http.StatusOK, g)
	case "mermaid":
		w.Header().Set("Content-Type", "text/vnd.mermaid; charset=utf-8")
		w.Write([]byte(topology.Mermaid(g)))
	case "dot":
		w.Header().Set("Content-Type", "text/vnd.graphviz; charset=utf-8")
		w.Write([]byte(topology.DOT(g)))
	default:
		a.fail(w, badRequest("format must be json, mermaid or dot"))
	}
}

// adoptBody moves resources into a group in a change set.
type adoptBody struct {
	// Resources to move; "kind/id" or a bare ID.
	Resources []string `json:"resources"`
	// Sites whose hostnames lie inside the group's domains, found by the
	// server; with Resources empty, every such site.
	ByDomain bool `json:"byDomain"`
}

// adoptPlan is what adopt moved and what it left out.
type adoptPlan struct {
	Moved []adoptRef `json:"moved"`
	// Referenced by resources outside the move, so left where they are;
	// sharedWith the group gives its members read access instead.
	Shared []adoptRef `json:"shared"`
}

type adoptRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
	// The resources outside the move that use it, for Shared.
	UsedBy []string `json:"usedBy,omitempty"`
}

// adopt moves resources into group {id} in change set ?changeset=, with
// what they reference that nothing else does: a site brings its routes and
// their child routes, upstreams and policies. Resources another site or
// route still references stay put and are reported as shared. Listeners
// and certificates are infrastructure and never move. Nothing is applied;
// the change set is reviewed and applied as usual.
func (a *api) adopt(w http.ResponseWriter, r *http.Request, ac *access) {
	g, ok := a.loadGroup(w, r, ac)
	if !ok {
		return
	}
	cs, err := writeChangeSet(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	var req adoptBody
	if err := a.decode(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	if err := ac.requireIn(g.ID, auth.Editor); err != nil {
		a.fail(w, err)
		return
	}
	cfg, err := a.st.View(r.Context(), cs)
	if err != nil {
		a.fail(w, err)
		return
	}
	all := map[string]model.Resource{}
	kinds := map[string]model.Kind{}
	for _, k := range model.Kinds {
		for _, res := range cfg.Of(k) {
			all[res.Common().ID] = res
			kinds[res.Common().ID] = k
		}
	}
	var roots []string
	for _, ref := range req.Resources {
		id := ref
		if i := strings.LastIndexByte(ref, '/'); i >= 0 {
			id = ref[i+1:]
		}
		if all[id] == nil || !ac.canRead(kinds[id].Plural, all[id]) {
			a.fail(w, model.FieldErrors{{Path: "resources", Message: "no such resource " + ref}})
			return
		}
		roots = append(roots, id)
	}
	if req.ByDomain {
		ds := ac.domains(g.ID)
		if ds == nil {
			a.fail(w, model.FieldErrors{{Path: "byDomain", Message: "group " + g.Name + " has no domains"}})
			return
		}
		for _, s := range cfg.Sites {
			if s.Group != g.ID && len(s.Spec.Hostnames) > 0 && ac.canRead(model.SiteKind.Plural, s) && hostsWithin(s.Spec.Hostnames, ds) {
				roots = append(roots, s.ID)
			}
		}
	}
	if len(roots) == 0 {
		a.fail(w, model.FieldErrors{{Path: "resources", Message: "nothing to move"}})
		return
	}
	plan := planAdoption(all, kinds, roots)
	for _, ref := range plan.Moved {
		cur := all[ref.ID]
		if cur.Common().Group == g.ID {
			continue
		}
		next := kinds[ref.ID].New()
		b, err := json.Marshal(cur)
		if err == nil {
			err = json.Unmarshal(b, next)
		}
		if err != nil {
			a.fail(w, err)
			return
		}
		model.KeepSecrets(next, cur)
		m := next.Common()
		m.Group = g.ID
		m.SharedWith = slices.DeleteFunc(m.SharedWith, func(s string) bool { return s == g.ID })
		if err := a.mayWrite(r, ac, cs, cur, next); err != nil {
			a.fail(w, fmt.Errorf("%s %s: %w", ref.Kind, ref.Name, err))
			return
		}
		if err := a.st.Update(r.Context(), cs, kinds[ref.ID], ref.ID, cur.Common().ResourceVersion, next); err != nil {
			a.fail(w, err)
			return
		}
	}
	a.audit(r, "group.adopt", g.ID, map[string]any{"changeset": cs, "moved": len(plan.Moved), "shared": len(plan.Shared)})
	writeJSON(w, http.StatusOK, plan)
}

// hostsWithin reports whether every hostname lies inside ds.
func hostsWithin(hs []model.HostMatch, ds []string) bool {
	for _, h := range hs {
		v := strings.TrimPrefix(strings.TrimPrefix(h.Value, "*"), ".")
		if h.Type == model.HostRegex || !within(v, ds) {
			return false
		}
	}
	return true
}

// cascades are the kinds a move takes along; listeners and certificates
// are shared infrastructure and stay ungrouped.
var cascades = map[string]bool{
	model.RouteKind.Plural: true, model.UpstreamKind.Plural: true, model.PolicyKind.Plural: true, model.LookupKind.Plural: true,
}

// planAdoption returns roots and everything they reach through references
// of cascading kinds, minus what a resource outside that set also
// references: those are shared, and so is what only they reach.
func planAdoption(all map[string]model.Resource, kinds map[string]model.Kind, roots []string) adoptPlan {
	users := map[string][]string{}
	for id, res := range all {
		for _, ref := range model.Refs(res) {
			if !slices.Contains(users[ref.ID], id) {
				users[ref.ID] = append(users[ref.ID], id)
			}
		}
	}
	in := map[string]bool{}
	for _, id := range roots {
		in[id] = true
	}
	// Reach: everything the roots reference, transitively, of cascading kinds.
	queue := slices.Clone(roots)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, ref := range model.Refs(all[id]) {
			if all[ref.ID] != nil && cascades[ref.Kind] && !in[ref.ID] {
				in[ref.ID] = true
				queue = append(queue, ref.ID)
			}
		}
	}
	// Drop what an outsider references until nothing changes: a resource
	// left behind keeps what it references out too.
	var shared []adoptRef
	for changed := true; changed; {
		changed = false
		for id := range in {
			if slices.Contains(roots, id) {
				continue
			}
			var out []string
			for _, u := range users[id] {
				if !in[u] {
					out = append(out, all[u].Common().Name)
				}
			}
			if len(out) > 0 {
				delete(in, id)
				slices.Sort(out)
				shared = append(shared, adoptRef{Kind: kinds[id].Plural, ID: id, Name: all[id].Common().Name, UsedBy: out})
				changed = true
			}
		}
	}
	var moved []adoptRef
	for id := range in {
		moved = append(moved, adoptRef{Kind: kinds[id].Plural, ID: id, Name: all[id].Common().Name})
	}
	order := func(x, y adoptRef) int {
		return cmp.Or(strings.Compare(x.Kind, y.Kind), strings.Compare(x.Name, y.Name))
	}
	slices.SortFunc(moved, order)
	slices.SortFunc(shared, order)
	return adoptPlan{Moved: moved, Shared: shared}
}
