package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/null-variable/proxelo/internal/compile"
	"github.com/null-variable/proxelo/internal/deploy"
	"github.com/null-variable/proxelo/internal/model"
	"github.com/null-variable/proxelo/internal/store"
)

// Actor names the controller in revisions and the audit log.
const Actor = "kubernetes"

// Config sets up the controller.
type Config struct {
	// Address listeners bind, such as "0.0.0.0".
	ListenHost string
	// Ports Ingresses serve on.
	HTTPPort, HTTPSPort int32
	// "namespace/name" of the proxies' Service; its load balancer
	// addresses are published in Ingress and Gateway status. Empty: none.
	PublishService string
	// How often the API is read.
	Interval time.Duration
}

// Controller keeps the managed resources in line with the cluster.
type Controller struct {
	c   *Client
	cfg Config
	st  *store.Store
	dep *deploy.Manager
	log *slog.Logger

	// last is the managed configuration last applied, to skip no-op syncs.
	last string
}

func New(c *Client, cfg Config, st *store.Store, dep *deploy.Manager, log *slog.Logger) *Controller {
	return &Controller{c: c, cfg: cfg, st: st, dep: dep, log: log.With("component", "kubernetes")}
}

// Run syncs every interval until ctx ends.
func (k *Controller) Run(ctx context.Context) {
	t := time.NewTicker(k.cfg.Interval)
	defer t.Stop()
	for {
		if err := k.Sync(ctx); err != nil && ctx.Err() == nil {
			k.log.Error("sync", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// read fetches what the controller looks at.
func (k *Controller) read(ctx context.Context) (*world, error) {
	w := &world{namespaces: map[string]namespace{}, services: map[string]service{}, secrets: map[string]secret{}}
	var err error
	if w.ingressClasses, err = list[ingressClass](ctx, k.c, "/apis/networking.k8s.io/v1/ingressclasses"); err != nil {
		return nil, err
	}
	if w.ingresses, err = list[ingress](ctx, k.c, "/apis/networking.k8s.io/v1/ingresses"); err != nil {
		return nil, err
	}
	gw := "/apis/gateway.networking.k8s.io/v1"
	if w.gatewayClasses, err = list[gatewayClass](ctx, k.c, gw+"/gatewayclasses"); err != nil {
		return nil, err
	}
	if w.gateways, err = list[gateway](ctx, k.c, gw+"/gateways"); err != nil {
		return nil, err
	}
	if w.routes, err = list[httpRoute](ctx, k.c, gw+"/httproutes"); err != nil {
		return nil, err
	}
	if w.grants, err = list[referenceGrant](ctx, k.c, "/apis/gateway.networking.k8s.io/v1beta1/referencegrants"); err != nil {
		return nil, err
	}
	nss, err := list[namespace](ctx, k.c, "/api/v1/namespaces")
	if err != nil {
		return nil, err
	}
	for _, n := range nss {
		w.namespaces[n.Metadata.Name] = n
	}
	svcs, err := list[service](ctx, k.c, "/api/v1/services")
	if err != nil {
		return nil, err
	}
	for _, s := range svcs {
		w.services[s.Metadata.key()] = s
	}
	// Only TLS Secrets, by field selector, so others are never read.
	secs, err := list[secret](ctx, k.c, "/api/v1/secrets?fieldSelector=type%3Dkubernetes.io%2Ftls")
	if err != nil {
		return nil, err
	}
	for _, s := range secs {
		w.secrets[s.Metadata.key()] = s
	}
	if p := k.cfg.PublishService; p != "" {
		if s, ok := w.services[p]; ok {
			w.publish = &s
		}
	}
	return w, nil
}

// Sync reads the cluster, applies the managed resources when they changed
// and writes the status of every object it handles.
func (k *Controller) Sync(ctx context.Context) error {
	w, err := k.read(ctx)
	if err != nil {
		return err
	}
	b := newBuilder(w, k.cfg.ListenHost)
	ingProblems := b.ingresses(k.cfg.HTTPPort, k.cfg.HTTPSPort)
	gwResults, routeResults := b.gateways()
	b.prune()
	k.discovery(b)

	// What the compiler rejects is left out, with the objects behind it
	// told why; the rest still applies.
	broken := map[string]string{}
	cfg, err := k.fit(ctx, b)
	// Leaving something out can uncover the next error; each pass drops at
	// least one resource, or stops.
	for err != nil {
		var fe model.FieldErrors
		if !errors.As(err, &fe) {
			return err
		}
		before := b.size()
		for src, msg := range k.blame(b, fe) {
			broken[src] = strings.Trim(broken[src]+"; "+msg, "; ")
		}
		if b.size() == before {
			return fmt.Errorf("cannot leave out what fails: %w", err)
		}
		cfg, err = k.fit(ctx, b)
	}
	if err := k.apply(ctx, cfg); err != nil {
		return err
	}
	for src, msg := range broken {
		kind, key, _ := strings.Cut(src, "/")
		switch kind {
		case "Ingress":
			ingProblems[key] = strings.Trim(ingProblems[key]+"; "+msg, "; ")
		case "HTTPRoute":
			for i := range routeResults[key] {
				routeResults[key][i].refs = problem{"Invalid", msg}
			}
		case "Gateway":
			if r := gwResults[key]; r != nil {
				r.accepted, r.reason = false, msg
			}
		}
	}
	return k.status(ctx, w, ingProblems, gwResults, routeResults)
}

// discovery points upstreams found by EndpointSlices at the API server the
// controller uses.
func (k *Controller) discovery(b *builder) {
	for _, u := range b.upstreams {
		if d := u.Spec.Discovery; d != nil {
			d.Endpoint, d.Token = k.c.Endpoint(), k.c.Token()
		}
	}
}

// fit is the full configuration with the managed resources replaced,
// checked by the compiler.
func (k *Controller) fit(ctx context.Context, b *builder) (model.Config, error) {
	head, err := k.st.Head(ctx)
	if err != nil {
		return model.Config{}, err
	}
	managed := b.config()
	var full model.Config
	for _, kind := range model.Kinds {
		for _, r := range head.Of(kind) {
			if !Owned(r) {
				full.Add(r)
			}
		}
		for _, r := range managed.Of(kind) {
			full.Add(r)
		}
	}
	if _, err := compile.Compile(full, 1); err != nil {
		return managed, err
	}
	return managed, nil
}

// blame drops the managed resources the errors name, and returns a message
// per object behind them. An error on a resource the controller does not
// own is reported but cannot be fixed here.
func (k *Controller) blame(b *builder, fe model.FieldErrors) map[string]string {
	bad := map[string]bool{}
	out := map[string]string{}
	for _, e := range fe {
		ids := managedID.FindAllString(e.Path+" "+e.Message, -1)
		for _, id := range ids {
			bad[id] = true
			for _, src := range b.sources[id] {
				msg := e.Path + ": " + e.Message
				if !strings.Contains(out[src], msg) {
					out[src] = strings.Trim(out[src]+"; "+msg, "; ")
				}
			}
		}
		if len(ids) == 0 {
			k.log.Warn("configuration error outside managed resources", "path", e.Path, "error", e.Message)
		}
	}
	b.drop(bad)
	return out
}

// apply replaces the managed resources with cfg as the next revision, unless
// that is what the head holds.
func (k *Controller) apply(ctx context.Context, cfg model.Config) error {
	sig := signature(cfg)
	head, err := k.st.Head(ctx)
	if err != nil {
		return err
	}
	var cur model.Config
	for _, kind := range model.Kinds {
		for _, r := range head.Of(kind) {
			if Owned(r) {
				cur.Add(r)
			}
		}
	}
	if signature(cur) == sig {
		k.last = sig
		return nil
	}
	cs, err := k.st.CreateChangeSet(ctx, Actor, "Kubernetes: Ingresses and Gateways")
	if err != nil {
		return err
	}
	if err := k.st.Replace(ctx, cs.ID, cfg, Owned); err != nil {
		k.st.DeleteChangeSet(ctx, cs.ID)
		return err
	}
	rev, err := k.dep.Apply(ctx, cs.ID, Actor, 0)
	if err != nil {
		k.st.DeleteChangeSet(ctx, cs.ID)
		if errors.Is(err, store.ErrPending) {
			k.log.Info("waiting for the pending revision", "err", err)
			return nil
		}
		return err
	}
	k.last = sig
	k.st.Audit(ctx, Actor, "kubernetes.apply", fmt.Sprint(rev.Revision), map[string]any{"revision": rev.Revision})
	k.log.Info("applied", "revision", rev.Revision)
	return nil
}

// signature is a comparable form of the managed resources, without the
// fields the store or the compiler sets.
func signature(cfg model.Config) string {
	var parts []string
	for _, kind := range model.Kinds {
		for _, r := range cfg.Of(kind) {
			raw := mustJSON(r)
			var v map[string]any
			json.Unmarshal([]byte(raw), &v)
			delete(v, "resourceVersion")
			delete(v, "createdAt")
			delete(v, "updatedAt")
			if spec, ok := v["spec"].(map[string]any); ok && kind.Plural == model.CertificateKind.Plural {
				delete(spec, "status")
			}
			parts = append(parts, kind.Plural+" "+mustJSON(v))
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, "\n")
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// addresses are the load balancer addresses of the proxies' Service.
func (k *Controller) addresses(w *world) []lbIngress {
	if w.publish == nil {
		return nil
	}
	return w.publish.Status.LoadBalancer.Ingress
}

func now() time.Time { return time.Now().UTC().Truncate(time.Second) }

func cond(typ string, ok bool, reason, msg string, gen int64, prev []condition) condition {
	st := "True"
	if !ok {
		st = "False"
	}
	c := condition{Type: typ, Status: st, Reason: reason, Message: msg, ObservedGeneration: gen, LastTransitionTime: now()}
	// The transition time stays while the status does.
	for _, p := range prev {
		if p.Type == typ && p.Status == st {
			c.LastTransitionTime = p.LastTransitionTime
		}
	}
	return c
}

// status writes what the sync decided into the objects' status, where it
// changed.
func (k *Controller) status(ctx context.Context, w *world, ing map[string]string, gws map[string]*gatewayResult, routes map[string][]routeResult) error {
	var errs []error
	addrs := k.addresses(w)
	for _, in := range w.ingresses {
		problems, ours := ing[in.Metadata.key()]
		if !ours {
			continue
		}
		if problems != "" {
			k.log.Warn("ingress", "ingress", in.Metadata.key(), "problems", problems)
		}
		if addrs == nil || slices.Equal(in.Status.LoadBalancer.Ingress, addrs) {
			continue
		}
		path := fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/ingresses/%s", in.Metadata.Namespace, in.Metadata.Name)
		if err := k.c.patchStatus(ctx, path, map[string]any{"loadBalancer": loadBalancerStatus{Ingress: addrs}}); err != nil {
			errs = append(errs, err)
		}
	}

	// GatewayClasses: accepted.
	for _, gc := range w.gatewayClasses {
		if gc.Spec.ControllerName != GatewayController {
			continue
		}
		c := cond("Accepted", true, "Accepted", "handled by Proxelo", gc.Metadata.Generation, gc.Status.Conditions)
		if hasCond(gc.Status.Conditions, c) {
			continue
		}
		if err := k.c.patchStatus(ctx, "/apis/gateway.networking.k8s.io/v1/gatewayclasses/"+gc.Metadata.Name, map[string]any{"conditions": []condition{c}}); err != nil {
			errs = append(errs, err)
		}
	}

	for _, g := range w.gateways {
		r, ok := gws[g.Metadata.key()]
		if !ok {
			continue
		}
		gen := g.Metadata.Generation
		var st gatewayStatus
		for _, a := range addrs {
			if a.IP != "" {
				st.Addresses = append(st.Addresses, gatewayAddress{Type: "IPAddress", Value: a.IP})
			} else if a.Hostname != "" {
				st.Addresses = append(st.Addresses, gatewayAddress{Type: "Hostname", Value: a.Hostname})
			}
		}
		allOK := r.accepted
		for _, l := range r.listeners {
			prev := listenerConds(g.Status.Listeners, l.name)
			ls := listenerStatus{Name: l.name, SupportedKinds: l.kinds, AttachedRoutes: l.attached}
			if ls.SupportedKinds == nil {
				ls.SupportedKinds = []routeGroupKind{}
			}
			ls.Conditions = []condition{
				condOf("Accepted", l.accepted, "Accepted", gen, prev),
				condOf("ResolvedRefs", l.refs, "ResolvedRefs", gen, prev),
				condOf("Programmed", l.programmed, "Programmed", gen, prev),
				cond("Conflicted", false, "NoConflicts", "", gen, prev),
			}
			allOK = allOK && l.accepted.ok() && l.refs.ok()
			st.Listeners = append(st.Listeners, ls)
		}
		acc := problem{}
		if !r.accepted {
			acc = problem{"Invalid", r.reason}
		}
		prog := problem{}
		if !allOK {
			prog = problem{"Invalid", "some listeners are not programmed"}
		}
		if len(addrs) == 0 && k.cfg.PublishService != "" {
			prog = problem{"AddressNotAssigned", "the Service " + k.cfg.PublishService + " has no load balancer address yet"}
		}
		st.Conditions = []condition{
			condOf("Accepted", acc, "Accepted", gen, g.Status.Conditions),
			condOf("Programmed", prog, "Programmed", gen, g.Status.Conditions),
		}
		if sameGatewayStatus(g.Status, st) {
			continue
		}
		path := fmt.Sprintf("/apis/gateway.networking.k8s.io/v1/namespaces/%s/gateways/%s", g.Metadata.Namespace, g.Metadata.Name)
		if err := k.c.patchStatus(ctx, path, st); err != nil {
			errs = append(errs, err)
		}
	}

	for _, hr := range w.routes {
		rs, ok := routes[hr.Metadata.key()]
		if !ok {
			continue
		}
		gen := hr.Metadata.Generation
		// Parents other controllers handle stay.
		var parents []routeParentStatus
		for _, p := range hr.Status.Parents {
			if p.ControllerName != GatewayController {
				parents = append(parents, p)
			}
		}
		for _, r := range rs {
			prev := parentConds(hr.Status.Parents, r.parent)
			parents = append(parents, routeParentStatus{
				ParentRef: r.parent, ControllerName: GatewayController,
				Conditions: []condition{
					condOf("Accepted", r.accepted, "Accepted", gen, prev),
					condOf("ResolvedRefs", r.refs, "ResolvedRefs", gen, prev),
				},
			})
		}
		if mustJSON(parents) == mustJSON(hr.Status.Parents) {
			continue
		}
		path := fmt.Sprintf("/apis/gateway.networking.k8s.io/v1/namespaces/%s/httproutes/%s", hr.Metadata.Namespace, hr.Metadata.Name)
		if err := k.c.patchStatus(ctx, path, map[string]any{"parents": parents}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func condOf(typ string, p problem, okReason string, gen int64, prev []condition) condition {
	if p.ok() {
		return cond(typ, true, okReason, "", gen, prev)
	}
	return cond(typ, false, p.reason, p.message, gen, prev)
}

func hasCond(cs []condition, c condition) bool {
	return slices.ContainsFunc(cs, func(o condition) bool {
		return o.Type == c.Type && o.Status == c.Status && o.Reason == c.Reason && o.ObservedGeneration == c.ObservedGeneration
	})
}

func listenerConds(ls []listenerStatus, name string) []condition {
	for _, l := range ls {
		if l.Name == name {
			return l.Conditions
		}
	}
	return nil
}

func parentConds(ps []routeParentStatus, ref parentRef) []condition {
	for _, p := range ps {
		if p.ControllerName == GatewayController && mustJSON(p.ParentRef) == mustJSON(ref) {
			return p.Conditions
		}
	}
	return nil
}

// sameGatewayStatus compares statuses ignoring transition times.
func sameGatewayStatus(a, b gatewayStatus) bool {
	strip := func(s gatewayStatus) string {
		s.Conditions = stripTimes(s.Conditions)
		ls := slices.Clone(s.Listeners)
		for i := range ls {
			ls[i].Conditions = stripTimes(ls[i].Conditions)
		}
		s.Listeners = ls
		return mustJSON(s)
	}
	return strip(a) == strip(b)
}

func stripTimes(cs []condition) []condition {
	out := slices.Clone(cs)
	for i := range out {
		out[i].LastTransitionTime = time.Time{}
	}
	return out
}

// ParseService checks a "namespace/name" Service reference.
func ParseService(s string) error {
	ns, name, ok := strings.Cut(s, "/")
	if s != "" && (!ok || ns == "" || name == "") {
		return fmt.Errorf("%q must be namespace/name", s)
	}
	return nil
}
