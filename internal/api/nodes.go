package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/auth"
	"github.com/null-variable/proxelo/internal/distrib"
	"github.com/null-variable/proxelo/internal/store"
)

// NodePort describes where proxies on other hosts connect, for the join
// command shown with a new node token.
type NodePort struct {
	// Address the control plane listens on, as given to -node-listen.
	Listen string `json:"listen"`
	// SHA-256 of the node port certificate, pinned by proxies.
	Fingerprint string `json:"fingerprint"`
}

// NodeAuth checks a node token presented on the node port.
func NodeAuth(st *store.Store) distrib.NodeAuth {
	return func(ctx context.Context, id, secret string) (string, error) {
		t, err := st.NodeToken(ctx, id)
		if errors.Is(err, store.ErrNotFound) || err == nil && !distrib.CheckSecret(secret, t.Hash) {
			return "", distrib.ErrBadNodeToken
		}
		if err != nil {
			return "", err
		}
		if err := st.NodeTokenUsed(ctx, t); err != nil {
			return "", err
		}
		return t.Name, nil
	}
}

func (a *api) nodeTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := a.st.NodeTokens(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ts, "nodePort": a.nodePort})
}

// createNodeToken lets one more proxy connect from another host. The secret
// is shown once.
func (a *api) createNodeToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := a.decode(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	if !nameOK(req.Name) {
		a.fail(w, httpError{status: http.StatusUnprocessableEntity, msg: "name: must be 1-64 lowercase letters, digits, '.', '_' or '-'"})
		return
	}
	key := auth.Secret(32)
	t := &store.NodeToken{ID: "node_" + auth.Secret(9), Name: req.Name, Hash: auth.Hash(key)}
	if err := a.st.CreateNodeToken(r.Context(), t); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "node.token.create", t.ID, map[string]any{"name": t.Name})
	writeJSON(w, http.StatusCreated, map[string]any{"token": t, "secret": t.ID + "." + key, "nodePort": a.nodePort})
}

// deleteNodeToken revokes a node token and drops the node's connection; the
// proxy keeps serving its last snapshot.
func (a *api) deleteNodeToken(w http.ResponseWriter, r *http.Request) {
	t, err := a.st.DeleteNodeToken(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	if a.disconnect != nil {
		a.disconnect(t.Name)
	}
	a.audit(r, "node.token.delete", t.ID, map[string]any{"name": t.Name})
	w.WriteHeader(http.StatusNoContent)
}

// knownNodes are the node IDs that ever connected, have a token or are
// connected now: what a listener's nodes are checked against.
func (a *api) knownNodes(r *http.Request) ([]string, error) {
	known, err := a.st.KnownNodes(r.Context())
	if err != nil {
		return nil, err
	}
	for _, n := range a.d.Nodes() {
		known = append(known, n.NodeID)
	}
	// Pool members "<name>/<member>" make their pool known: listeners name
	// the pool.
	for _, id := range known {
		if p := distrib.PoolOf(id); p != id {
			known = append(known, p)
		}
	}
	slices.Sort(known)
	return slices.Compact(known), nil
}

// knownNodesList answers GET /nodes/known, for the console's node picker.
func (a *api) knownNodesList(w http.ResponseWriter, r *http.Request) {
	known, err := a.knownNodes(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	if known == nil {
		known = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": known})
}

// forgetNode drops a node ID that no longer connects from the known list.
func (a *api) forgetNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.st.ForgetNode(r.Context(), id); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "node.forget", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

// ReplaceNodeToken makes a new token for node name, deleting an existing
// one (and dropping its connections through disconnect), and returns it
// as "<id>.<secret>". The Kubernetes controller keeps its pool's token so.
func ReplaceNodeToken(ctx context.Context, st *store.Store, name string, disconnect func(string)) (string, error) {
	if !nameOK(name) {
		return "", fmt.Errorf("node name %q: must be 1-64 lowercase letters, digits, '.', '_' or '-'", name)
	}
	ts, err := st.NodeTokens(ctx)
	if err != nil {
		return "", err
	}
	for _, t := range ts {
		if t.Name == name {
			if _, err := st.DeleteNodeToken(ctx, t.ID); err != nil {
				return "", err
			}
			disconnect(name)
		}
	}
	key := auth.Secret(32)
	t := &store.NodeToken{ID: "node_" + auth.Secret(9), Name: name, Hash: auth.Hash(key)}
	if err := st.CreateNodeToken(ctx, t); err != nil {
		return "", err
	}
	if _, err := st.Audit(ctx, "kubernetes", "node.token.create", t.ID, map[string]any{"name": name}); err != nil {
		return "", err
	}
	return t.ID + "." + key, nil
}

// NodeTokenValid reports whether tok ("<id>.<secret>") is a current token
// for node name, without recording a use.
func NodeTokenValid(ctx context.Context, st *store.Store, tok, name string) bool {
	id, secret, ok := strings.Cut(tok, ".")
	if !ok {
		return false
	}
	t, err := st.NodeToken(ctx, id)
	return err == nil && t.Name == name && distrib.CheckSecret(secret, t.Hash)
}

// NodeTokenNames are the node names that have a token.
func NodeTokenNames(ctx context.Context, st *store.Store) ([]string, error) {
	ts, err := st.NodeTokens(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, t := range ts {
		out = append(out, t.Name)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// DropNodeTokens deletes the tokens of node name and drops its
// connections; the Kubernetes controller does so for a Gateway's pool once
// the Gateway is gone.
func DropNodeTokens(ctx context.Context, st *store.Store, name string, disconnect func(string)) error {
	ts, err := st.NodeTokens(ctx)
	if err != nil {
		return err
	}
	for _, t := range ts {
		if t.Name != name {
			continue
		}
		if _, err := st.DeleteNodeToken(ctx, t.ID); err != nil {
			return err
		}
		if _, err := st.Audit(ctx, "kubernetes", "node.token.delete", t.ID, map[string]any{"name": name}); err != nil {
			return err
		}
	}
	disconnect(name)
	// Its members, "<name>/<pod>", are not coming back.
	known, err := st.KnownNodes(ctx)
	if err != nil {
		return err
	}
	for _, id := range known {
		if distrib.InPool(id, name) {
			if err := st.ForgetNode(ctx, id); err != nil {
				return err
			}
		}
	}
	return nil
}
