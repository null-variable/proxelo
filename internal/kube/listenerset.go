package kube

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

const listenerSetsPath = "/apis/gateway.networking.k8s.io/v1/listenersets"

// listenerSet adds listeners to a Gateway that allows it.
type listenerSet struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		ParentRef parentRef         `json:"parentRef"`
		Listeners []gatewayListener `json:"listeners"`
	} `json:"spec"`
	Status listenerSetStatus `json:"status"`
}

type listenerSetStatus struct {
	Conditions []condition      `json:"conditions,omitempty"`
	Listeners  []listenerStatus `json:"listeners,omitempty"`
}

// parent is the "namespace/name" of the Gateway s is for, "" when its
// parentRef names something else.
func (s *listenerSet) parent() string {
	p := s.Spec.ParentRef
	if (p.Group != nil && *p.Group != gatewayGroup) || (p.Kind != nil && *p.Kind != "Gateway") {
		return ""
	}
	ns := s.Metadata.Namespace
	if p.Namespace != nil {
		ns = *p.Namespace
	}
	return ns + "/" + p.Name
}

// listenerSetResult is what a sync decided about one ListenerSet.
type listenerSetResult struct {
	gateway string // "namespace/name"
	// Why none of its listeners counts; reason "" when they do.
	invalid   problem
	listeners []*listenerResult
}

// rejected is why the ListenerSet is not accepted: its own problem, or that
// none of its listeners serves.
func (r *listenerSetResult) rejected() problem {
	if !r.invalid.ok() {
		return r.invalid
	}
	if !slices.ContainsFunc(r.listeners, func(l *listenerResult) bool { return l.programmed.ok() }) {
		return problem{"ListenersNotValid", "no listener is valid; see their conditions"}
	}
	return problem{}
}

// owner is the object a listener is written in: its namespace is the one
// references and allowedRoutes start from.
type owner struct {
	kind string
	meta objectMeta
}

func (a acceptedListener) owner() owner {
	if a.set != nil {
		return owner{"ListenerSet", a.set.Metadata}
	}
	return owner{"Gateway", a.gw.Metadata}
}

// claims are the listeners a Gateway has so far, its own before those of its
// ListenerSets: a later one cannot have what an earlier one does.
type claims []gatewayListener

// claim adds ls, or is the conflict that keeps it out.
func (c *claims) claim(ls gatewayListener) problem {
	name := func(l gatewayListener) string {
		if l.Hostname == nil {
			return ""
		}
		return *l.Hostname
	}
	// HTTPS and TLS listeners share a port, told apart by SNI name.
	shared := func(protocol string) string {
		if protocol == "TLS" {
			return "HTTPS"
		}
		return protocol
	}
	for _, o := range *c {
		if o.Port != ls.Port || (o.Protocol == "UDP") != (ls.Protocol == "UDP") {
			continue
		}
		if shared(o.Protocol) != shared(ls.Protocol) {
			return problem{"ProtocolConflict", fmt.Sprintf("port %d is used with another protocol on the Gateway", ls.Port)}
		}
		if o.Protocol == ls.Protocol && name(o) == name(ls) {
			return problem{"HostnameConflict", fmt.Sprintf("port %d already has a listener for this hostname on the Gateway", ls.Port)}
		}
	}
	*c = append(*c, ls)
	return problem{}
}

// listenerSets adds the listeners of g's ListenerSets, oldest first, with
// add.
func (b *builder) listenerSets(g *gateway, res *gatewayResult, add func(*listenerSet, gatewayListener) *listenerResult) {
	var allowed *fromNamespaces
	if a := g.Spec.AllowedListeners; a != nil {
		allowed = a.Namespaces
	}
	for _, s := range sortedRoutes(b.w.listenerSets, func(s *listenerSet) objectMeta { return s.Metadata }) {
		if s.parent() != g.Metadata.key() {
			continue
		}
		r := &listenerSetResult{gateway: g.Metadata.key()}
		b.sets[s.Metadata.key()] = r
		if !b.selects(allowed, "None", s.Metadata.Namespace, g.Metadata.Namespace) {
			r.invalid = problem{"NotAllowed", "the Gateway's allowedListeners do not take ListenerSets from this namespace"}
			continue
		}
		if !res.invalid.ok() {
			r.invalid = problem{"ParentNotAccepted", "the Gateway is not accepted"}
			continue
		}
		for _, ls := range s.Spec.Listeners {
			lr := add(s, ls)
			r.listeners = append(r.listeners, lr)
			if lr.accepted.ok() {
				res.extra = append(res.extra, ls)
			}
		}
	}
}

// listenerSetStatus writes the status of the ListenerSets of our Gateways;
// programmed is each Gateway's own state.
func (k *Controller) listenerSetStatus(ctx context.Context, w *world, sets map[string]*listenerSetResult, gws map[string]*gatewayResult, programmed map[string]problem) error {
	var errs []error
	for _, s := range w.listenerSets {
		r := sets[s.Metadata.key()]
		if r == nil {
			continue
		}
		gen, prev := s.Metadata.Generation, s.Status.Conditions
		rejected := r.rejected()
		if gw := gws[r.gateway]; r.invalid.ok() && !gw.rejected().ok() {
			rejected = problem{"ParentNotAccepted", "the Gateway is not accepted"}
		}
		var st listenerSetStatus
		var allOK bool
		st.Listeners, allOK = listenerStatuses(r.listeners, s.Status.Listeners, gen)
		acc := condOf("Accepted", rejected, "Accepted", gen, prev)
		if rejected.ok() && !allOK {
			acc = cond("Accepted", true, "ListenersNotValid", "some listeners have problems; see their conditions", gen, prev)
		}
		prog := rejected
		if p := programmed[r.gateway]; prog.ok() && !p.ok() {
			prog = problem{"Pending", "the Gateway is not programmed"}
		}
		st.Conditions = append([]condition{acc, condOf("Programmed", prog, "Programmed", gen, prev)}, foreign(prev, gatewayCondTypes)...)
		if sameGatewayStatus(gatewayStatus{Conditions: prev, Listeners: s.Status.Listeners}, gatewayStatus{Conditions: st.Conditions, Listeners: st.Listeners}) {
			continue
		}
		path := fmt.Sprintf("/apis/gateway.networking.k8s.io/v1/namespaces/%s/listenersets/%s", s.Metadata.Namespace, s.Metadata.Name)
		// A merge patch keeps a list left out.
		if err := k.c.patchStatus(ctx, path, map[string]any{"conditions": st.Conditions, "listeners": st.Listeners}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// listenerStatuses are the statuses for listeners, and whether none has a
// problem.
func listenerStatuses(rs []*listenerResult, before []listenerStatus, gen int64) ([]listenerStatus, bool) {
	var out []listenerStatus
	allOK := true
	for _, l := range rs {
		prev := listenerConds(before, l.name)
		ls := listenerStatus{Name: l.name, SupportedKinds: l.kinds, AttachedRoutes: l.attached}
		if ls.SupportedKinds == nil {
			ls.SupportedKinds = []routeGroupKind{}
		}
		conflicted := cond("Conflicted", false, "NoConflicts", "", gen, prev)
		if !l.conflict.ok() {
			conflicted = cond("Conflicted", true, l.conflict.reason, l.conflict.message, gen, prev)
		}
		ls.Conditions = append([]condition{
			condOf("Accepted", l.accepted, "Accepted", gen, prev),
			condOf("ResolvedRefs", l.refs, "ResolvedRefs", gen, prev),
			condOf("Programmed", l.programmed, "Programmed", gen, prev),
			conflicted,
		}, foreign(prev, listenerCondTypes)...)
		allOK = allOK && l.accepted.ok() && l.refs.ok() && l.programmed.ok()
		out = append(out, ls)
	}
	return out, allOK
}
