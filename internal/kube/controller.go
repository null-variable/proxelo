package kube

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	distribv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/distrib/v1"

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
	// How often the API is read even without a change a watch reported.
	Interval time.Duration
	// Node IDs of the proxies that serve Ingresses; nil: every proxy. Set
	// with GatewayProxies, whose proxies must not bind them.
	SharedNodes []string
	// GatewayProxies, when set, runs each Gateway on proxies of its own.
	GatewayProxies *GatewayProxies
	// Workloads takes the cluster's pods by address, for the metrics of the
	// waypoints in pools. Nil: they are not followed.
	Workloads func(pools []string, workloads map[string]*distribv1.Workload)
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
	// reported holds the problems already sent as an Event, per object
	// UID and generation, so each is reported once.
	reported map[string]string
	// With GatewayProxies: the objects applied per Deployment key, and
	// the node token of each pool.
	infraApplied map[string]applied
	poolTokens   map[string]string

	// wake asks Run for a sync.
	wake      chan struct{}
	wasm      *wasmModules
	workloads *workloads
}

func New(c *Client, cfg Config, st *store.Store, dep *deploy.Manager, log *slog.Logger) *Controller {
	k := &Controller{c: c, cfg: cfg, st: st, dep: dep, log: log.With("component", "kubernetes"), reported: map[string]string{},
		infraApplied: map[string]applied{}, poolTokens: map[string]string{}, wake: make(chan struct{}, 1)}
	k.workloads = newWorkloads(c, cfg.Workloads, func(err error) {
		k.log.Warn("pods cannot be followed; metrics lack their names", "err", err)
	})
	k.wasm = &wasmModules{c: c, st: st, fetch: newWasmFetcher().fetch, kick: k.kick, entries: map[string]*wasmEntry{}, last: map[string]model.WasmPolicy{}}
	return k
}

// kick asks Run for a sync.
func (k *Controller) kick() {
	select {
	case k.wake <- struct{}{}:
	default:
	}
}

// paths are the collections watched: those always read and, with
// GatewayProxies, the Gateways' Deployments.
func (k *Controller) paths() []string {
	if k.cfg.GatewayProxies == nil {
		return collections
	}
	return append(slices.Clone(collections), deploymentsPath)
}

// collections are what the controller reads; a watch on each wakes a sync.
var collections = []string{
	"/apis/networking.k8s.io/v1/ingressclasses",
	"/apis/networking.k8s.io/v1/ingresses",
	"/apis/gateway.networking.k8s.io/v1/gatewayclasses",
	"/apis/gateway.networking.k8s.io/v1/gateways",
	"/apis/gateway.networking.k8s.io/v1/httproutes",
	"/apis/gateway.networking.k8s.io/v1/grpcroutes",
	"/apis/gateway.networking.k8s.io/v1alpha2/tlsroutes",
	"/apis/gateway.networking.k8s.io/v1alpha2/tcproutes",
	"/apis/gateway.networking.k8s.io/v1alpha2/udproutes",
	"/apis/gateway.networking.k8s.io/v1beta1/referencegrants",
	"/api/v1/namespaces",
	"/api/v1/services",
	// Only TLS Secrets, by field selector, so others are never read.
	"/api/v1/secrets?fieldSelector=type%3Dkubernetes.io%2Ftls",
	backendTLSPoliciesPath,
	configMapsPath,
	trustBundlesPath,
	listenerSetsPath,
	authorizationPoliciesPath,
	requestAuthenticationsPath,
	telemetriesPath,
	wasmPluginsPath,
	trafficExtensionsPath,
	envoyFiltersPath,
	listenerPoliciesPath,
	wafPoliciesPath,
	oidcPoliciesPath,
	luaPoliciesPath,
	virtualServicesPath,
	destinationRulesPath,
	serviceEntriesPath,
	headlessSlicesPath,
}

// Run syncs on every change a watch reports, at most once per settle
// period, and every Interval regardless, until ctx ends.
func (k *Controller) Run(ctx context.Context) {
	for _, path := range k.paths() {
		go k.watchLoop(ctx, path, k.kick)
	}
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
		case <-k.wake:
			// Let a burst of changes, such as kubectl apply of several
			// objects, land in one revision.
			select {
			case <-ctx.Done():
				return
			case <-time.After(settle):
			}
		}
	}
}

// settle is how long a sync waits after the first change it was woken for.
const settle = 300 * time.Millisecond

// watchLoop keeps a watch on path open, calling kick on every change; a
// missing API (CRDs not installed) is retried slowly.
func (k *Controller) watchLoop(ctx context.Context, path string, kick func()) {
	rv := ""
	fails := 0
	for ctx.Err() == nil {
		next, err := k.c.watch(ctx, path, rv, kick)
		switch {
		case err == nil:
			rv, fails = next, 0
			continue
		case errors.Is(err, errGone):
			// Start over from now; the periodic sync covers the gap.
			rv = ""
			kick()
			continue
		case errors.Is(err, errNotFound):
			fails = 0
			wait(ctx, time.Minute)
			continue
		}
		if ctx.Err() != nil {
			return
		}
		fails++
		if fails == 3 {
			k.log.Warn("watch failing; syncing every interval meanwhile", "path", path, "err", err)
		}
		rv = next
		wait(ctx, min(time.Duration(fails)*time.Second, 30*time.Second))
	}
}

func wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// read fetches what the controller looks at.
func (k *Controller) read(ctx context.Context) (*world, error) {
	w := &world{namespaces: map[string]namespace{}, services: map[string]service{}, secrets: map[string]secret{}}
	var err error
	c := collections
	if w.ingressClasses, err = list[ingressClass](ctx, k.c, c[0]); err != nil {
		return nil, err
	}
	if w.ingresses, err = list[ingress](ctx, k.c, c[1]); err != nil {
		return nil, err
	}
	if w.gatewayClasses, err = list[gatewayClass](ctx, k.c, c[2]); err != nil {
		return nil, err
	}
	if w.gateways, err = list[gateway](ctx, k.c, c[3]); err != nil {
		return nil, err
	}
	if w.routes, err = list[httpRoute](ctx, k.c, c[4]); err != nil {
		return nil, err
	}
	if w.grpcRoutes, err = list[grpcRoute](ctx, k.c, c[5]); err != nil {
		return nil, err
	}
	if w.tlsRoutes, err = list[l4Route](ctx, k.c, c[6]); err != nil {
		return nil, err
	}
	if w.tcpRoutes, err = list[l4Route](ctx, k.c, c[7]); err != nil {
		return nil, err
	}
	if w.udpRoutes, err = list[l4Route](ctx, k.c, c[8]); err != nil {
		return nil, err
	}
	if w.grants, err = list[referenceGrant](ctx, k.c, c[9]); err != nil {
		return nil, err
	}
	nss, err := list[namespace](ctx, k.c, c[10])
	if err != nil {
		return nil, err
	}
	for _, n := range nss {
		w.namespaces[n.Metadata.Name] = n
	}
	svcs, err := list[service](ctx, k.c, c[11])
	if err != nil {
		return nil, err
	}
	for _, s := range svcs {
		w.services[s.Metadata.key()] = s
	}
	secs, err := list[secret](ctx, k.c, c[12])
	if err != nil {
		return nil, err
	}
	for _, s := range secs {
		w.secrets[s.Metadata.key()] = s
	}
	if w.listenerSets, err = list[listenerSet](ctx, k.c, listenerSetsPath); err != nil {
		return nil, err
	}
	if w.authorization, err = list[authorizationPolicy](ctx, k.c, authorizationPoliciesPath); err != nil {
		return nil, err
	}
	if w.authentication, err = list[requestAuthentication](ctx, k.c, requestAuthenticationsPath); err != nil {
		return nil, err
	}
	if w.virtualServices, err = list[virtualService](ctx, k.c, virtualServicesPath); err != nil {
		return nil, err
	}
	if w.destinationRules, err = list[destinationRule](ctx, k.c, destinationRulesPath); err != nil {
		return nil, err
	}
	if w.serviceEntries, err = list[serviceEntry](ctx, k.c, serviceEntriesPath); err != nil {
		return nil, err
	}
	if w.telemetries, err = list[telemetry](ctx, k.c, telemetriesPath); err != nil {
		return nil, err
	}
	if w.wasmPlugins, err = list[wasmPlugin](ctx, k.c, wasmPluginsPath); err != nil {
		return nil, err
	}
	extensions, err := list[trafficExtension](ctx, k.c, trafficExtensionsPath)
	if err != nil {
		return nil, err
	}
	for _, e := range extensions {
		w.wasmPlugins = append(w.wasmPlugins, e.wasmPlugin)
	}
	if w.envoyFilters, err = list[envoyFilter](ctx, k.c, envoyFiltersPath); err != nil {
		return nil, err
	}
	if len(w.destinationRules) > 0 {
		// Only the order of targets needs these, so a chart from before that
		// lets nodes be read must not stop the rest.
		nodes, err := list[node](ctx, k.c, "/api/v1/nodes")
		if err != nil {
			k.log.Warn("nodes cannot be read; DestinationRules do not order other zones by region", "err", err)
		}
		w.regions = map[string]string{}
		for _, n := range nodes {
			if zone, region := n.Metadata.Labels["topology.kubernetes.io/zone"], n.Metadata.Labels["topology.kubernetes.io/region"]; zone != "" && region != "" {
				w.regions[zone] = region
			}
		}
	}
	var istio configMap
	if err := k.c.get(ctx, istioConfigPath, &istio); err != nil && !errors.Is(err, errNotFound) {
		return nil, err
	}
	if w.mesh, err = parseMeshConfig(istio.Data["mesh"]); err != nil {
		k.log.Warn("istiod's configuration cannot be read", "err", err)
	}
	var injector configMap
	if err := k.c.get(ctx, istioInjectorPath, &injector); err != nil && !errors.Is(err, errNotFound) {
		return nil, err
	}
	w.cluster = istioCluster(injector.Data["values"])
	if w.headless, err = list[endpointSlice](ctx, k.c, headlessSlicesPath); err != nil {
		return nil, err
	}
	if err := k.readBackendTLS(ctx, w); err != nil {
		return nil, err
	}
	if err := k.readCredentials(ctx, w); err != nil {
		return nil, err
	}
	if err := k.readPolicies(ctx, w); err != nil {
		return nil, err
	}
	if p := k.cfg.PublishService; p != "" {
		if s, ok := w.services[p]; ok {
			w.publish = &s
		}
	}
	if k.cfg.GatewayProxies != nil {
		if w.deployments, err = list[deployment](ctx, k.c, deploymentsPath); err != nil {
			return nil, err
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
	b.sharedNodes = k.cfg.SharedNodes
	if k.cfg.GatewayProxies != nil {
		b.gatewayPool = gatewayPool
	}
	var endWasm func()
	b.wasmModule, endWasm = k.wasm.session(ctx)
	defer endWasm()
	b.luaModule = func() (string, error) { return k.wasm.lua(ctx) }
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
		case "HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute":
			for i := range routeResults[src] {
				routeResults[src][i].refs = problem{"Invalid", msg}
			}
		case "VirtualService":
			b.vsProblems[key] = strings.Trim(b.vsProblems[key]+"; "+msg, "; ")
		case "DestinationRule":
			b.drProblems[key] = strings.Trim(b.drProblems[key]+"; "+msg, "; ")
		case "ServiceEntry":
			b.seProblems[key] = strings.Trim(b.seProblems[key]+"; "+msg, "; ")
		case "Gateway":
			if r := gwResults[key]; r != nil {
				r.invalid = problem{"Invalid", msg}
			}
		case "ListenerPolicy", "WAFPolicy", "OIDCPolicy", "LuaPolicy":
			for _, p := range b.native {
				if p.source() == src {
					p.accepted = problem{"Invalid", msg}
				}
			}
		case "ListenerSet":
			if r := b.sets[key]; r != nil {
				r.invalid = problem{"Invalid", msg}
			}
		}
	}
	var infra map[string]infraResult
	if k.cfg.GatewayProxies != nil {
		infra = k.infra(ctx, w, gwResults, b.http3)
		var pools []string
		for i := range w.gateways {
			g := &w.gateways[i]
			if r, ok := gwResults[g.Metadata.key()]; ok && r.rejected().ok() && isWaypoint(g) {
				pools = append(pools, gatewayPool(g))
			}
		}
		slices.Sort(pools)
		k.workloads.serve(ctx, pools, cmp.Or(w.mesh.TrustDomain, "cluster.local"), w.cluster, b.pods)
	}
	return errors.Join(k.nativeStatus(ctx, b.native), k.status(ctx, w, ingProblems, b.vsProblems, b.drProblems, b.seProblems, b.raProblems, b.telProblems, b.wasmProblems, b.efProblems, gwResults, b.sets, infra, routeResults), k.policyStatus(ctx, w, b.policyUses))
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
func (k *Controller) status(ctx context.Context, w *world, ing, vss, drs, ses, ras, tels, wasms, efs map[string]string, gws map[string]*gatewayResult, sets map[string]*listenerSetResult, infra map[string]infraResult, routes map[string][]routeResult) error {
	var errs []error
	addrs := k.addresses(w)
	seen := map[string]bool{}
	defer func() {
		for key := range k.reported {
			if !seen[key] {
				delete(k.reported, key)
			}
		}
	}()
	for _, in := range w.ingresses {
		problems, ours := ing[in.Metadata.key()]
		if !ours {
			continue
		}
		if problems != "" {
			seen[fmt.Sprintf("%s/%d", in.Metadata.UID, in.Metadata.Generation)] = true
			k.event(ctx, in.Metadata, "Ingress", "networking.k8s.io/v1", problems)
		}
		if addrs == nil || slices.Equal(in.Status.LoadBalancer.Ingress, addrs) {
			continue
		}
		path := fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/ingresses/%s", in.Metadata.Namespace, in.Metadata.Name)
		if err := k.c.patchStatus(ctx, path, map[string]any{"loadBalancer": loadBalancerStatus{Ingress: addrs}}); err != nil {
			errs = append(errs, err)
		}
	}

	// VirtualServices' own status is istiod's.
	for _, vs := range w.virtualServices {
		if problems := vss[vs.Metadata.key()]; problems != "" {
			seen[fmt.Sprintf("%s/%d", vs.Metadata.UID, vs.Metadata.Generation)] = true
			k.event(ctx, vs.Metadata, "VirtualService", "networking.istio.io/v1", problems)
		}
	}

	for _, d := range w.destinationRules {
		if problems := drs[d.Metadata.key()]; problems != "" {
			seen[fmt.Sprintf("%s/%d", d.Metadata.UID, d.Metadata.Generation)] = true
			k.event(ctx, d.Metadata, "DestinationRule", "networking.istio.io/v1", problems)
		}
	}

	for _, s := range w.serviceEntries {
		if problems := ses[s.Metadata.key()]; problems != "" {
			seen[fmt.Sprintf("%s/%d", s.Metadata.UID, s.Metadata.Generation)] = true
			k.event(ctx, s.Metadata, "ServiceEntry", "networking.istio.io/v1", problems)
		}
	}

	for _, r := range w.authentication {
		if problems := ras[r.Metadata.key()]; problems != "" {
			seen[fmt.Sprintf("%s/%d", r.Metadata.UID, r.Metadata.Generation)] = true
			k.event(ctx, r.Metadata, "RequestAuthentication", "security.istio.io/v1", problems)
		}
	}

	for _, p := range w.wasmPlugins {
		if problems := wasms[p.key()]; problems != "" {
			seen[fmt.Sprintf("%s/%d", p.Metadata.UID, p.Metadata.Generation)] = true
			k.event(ctx, p.Metadata, p.kind(), "extensions.istio.io/v1alpha1", problems)
		}
	}

	for _, f := range w.envoyFilters {
		if problems := efs[f.Metadata.key()]; problems != "" {
			seen[fmt.Sprintf("%s/%d", f.Metadata.UID, f.Metadata.Generation)] = true
			k.event(ctx, f.Metadata, "EnvoyFilter", "networking.istio.io/v1alpha3", problems)
		}
	}

	for _, t := range w.telemetries {
		if problems := tels[t.Metadata.key()]; problems != "" {
			seen[fmt.Sprintf("%s/%d", t.Metadata.UID, t.Metadata.Generation)] = true
			k.event(ctx, t.Metadata, "Telemetry", "telemetry.istio.io/v1", problems)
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

	programmed := map[string]problem{}
	for _, g := range w.gateways {
		r, ok := gws[g.Metadata.key()]
		if !ok {
			continue
		}
		gen := g.Metadata.Generation
		var st gatewayStatus
		ir, ownProxies := infra[g.Metadata.key()]
		if ownProxies {
			st.Addresses = ir.addresses
		} else {
			for _, a := range addrs {
				if a.IP != "" {
					st.Addresses = append(st.Addresses, gatewayAddress{Type: "IPAddress", Value: a.IP})
				} else if a.Hostname != "" {
					st.Addresses = append(st.Addresses, gatewayAddress{Type: "Hostname", Value: a.Hostname})
				}
			}
		}
		rejected := r.rejected()
		var allOK bool
		st.Listeners, allOK = listenerStatuses(r.listeners, g.Status.Listeners, gen)
		attached := int32(0)
		for _, s := range sets {
			if s.gateway == g.Metadata.key() && s.rejected().ok() && rejected.ok() {
				attached++
			}
		}
		// Older CRDs drop the field, so it is written only once it counts.
		if attached > 0 || g.Status.AttachedListenerSets != nil {
			st.AttachedListenerSets = &attached
		}
		// A listener with problems does not stop the Gateway: it stays
		// Accepted (reason ListenersNotValid) and Programmed with the rest.
		acc := cond("Accepted", true, "Accepted", "", gen, g.Status.Conditions)
		switch {
		case !rejected.ok():
			acc = condOf("Accepted", rejected, "Accepted", gen, g.Status.Conditions)
		case !allOK:
			acc = cond("Accepted", true, "ListenersNotValid", "some listeners have problems; see their conditions", gen, g.Status.Conditions)
		}
		prog := problem{}
		if !rejected.ok() {
			prog = problem{"Invalid", rejected.message}
		}
		switch {
		case ownProxies:
			if prog.ok() {
				prog = ir.problem
			}
		case len(addrs) == 0 && k.cfg.PublishService != "":
			prog = problem{"AddressNotAssigned", "the Service " + k.cfg.PublishService + " has no load balancer address yet"}
		}
		if static, _ := staticAddresses(&g); prog.ok() && len(static) > 0 {
			prog = unbound(static, st.Addresses)
		}
		if prog.ok() && isWaypoint(&g) {
			// kubectl get shows this condition, not the listener's.
			for _, l := range r.listeners {
				prog = cmp.Or(prog, l.programmed)
			}
		}
		programmed[g.Metadata.key()] = prog
		st.Conditions = []condition{
			acc,
			condOf("Programmed", prog, "Programmed", gen, g.Status.Conditions),
		}
		if g.Spec.TLS.showsCertificate() {
			st.Conditions = append(st.Conditions, condOf("ResolvedRefs", r.clientCert, "ResolvedRefs", gen, g.Status.Conditions))
		}
		if g.Spec.TLS.insecure() {
			st.Conditions = append(st.Conditions, cond("InsecureFrontendValidationMode", true, "ConfigurationChanged",
				"clients without a valid certificate are let in (AllowInsecureFallback)", gen, g.Status.Conditions))
		}
		st.Conditions = append(st.Conditions, foreign(g.Status.Conditions, gatewayCondTypes)...)
		if sameGatewayStatus(g.Status, st) {
			continue
		}
		path := fmt.Sprintf("/apis/gateway.networking.k8s.io/v1/namespaces/%s/gateways/%s", g.Metadata.Namespace, g.Metadata.Name)
		if err := k.c.patchStatus(ctx, path, st); err != nil {
			errs = append(errs, err)
		}
	}

	if err := k.listenerSetStatus(ctx, w, sets, gws, programmed); err != nil {
		errs = append(errs, err)
	}

	type routeObj struct {
		kind, path string
		meta       objectMeta
		parents    []routeParentStatus
	}
	var objs []routeObj
	add := func(kind, collection string, m objectMeta, st routeStatus) {
		objs = append(objs, routeObj{kind, fmt.Sprintf("/apis/gateway.networking.k8s.io/%s/namespaces/%s/%s/%s", collection, m.Namespace, strings.ToLower(kind)+"s", m.Name), m, st.Parents})
	}
	for _, r := range w.routes {
		add("HTTPRoute", "v1", r.Metadata, r.Status)
	}
	for _, r := range w.grpcRoutes {
		add("GRPCRoute", "v1", r.Metadata, r.Status)
	}
	for _, r := range w.tlsRoutes {
		add("TLSRoute", "v1alpha2", r.Metadata, r.Status)
	}
	for _, r := range w.tcpRoutes {
		add("TCPRoute", "v1alpha2", r.Metadata, r.Status)
	}
	for _, r := range w.udpRoutes {
		add("UDPRoute", "v1alpha2", r.Metadata, r.Status)
	}
	for _, o := range objs {
		rs, ok := routes[o.kind+"/"+o.meta.key()]
		if !ok {
			continue
		}
		gen := o.meta.Generation
		// Parents other controllers handle stay.
		var parents []routeParentStatus
		for _, p := range o.parents {
			if p.ControllerName != GatewayController {
				parents = append(parents, p)
			}
		}
		for _, r := range rs {
			prev := parentConds(o.parents, r.parent)
			parents = append(parents, routeParentStatus{
				ParentRef: r.parent, ControllerName: GatewayController,
				Conditions: []condition{
					condOf("Accepted", r.accepted, "Accepted", gen, prev),
					condOf("ResolvedRefs", r.refs, "ResolvedRefs", gen, prev),
				},
			})
		}
		if mustJSON(parents) == mustJSON(o.parents) {
			continue
		}
		if err := k.c.patchStatus(ctx, o.path, map[string]any{"parents": parents}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// The condition types Proxelo writes on Gateways and their listeners;
// others belong to other controllers and are kept as they are.
var (
	gatewayCondTypes  = []string{"Accepted", "Programmed", "ResolvedRefs", "InsecureFrontendValidationMode"}
	listenerCondTypes = []string{"Accepted", "ResolvedRefs", "Programmed", "Conflicted"}
)

// foreign are the conditions in cs whose type is not one of ours.
func foreign(cs []condition, ours []string) []condition {
	var out []condition
	for _, c := range cs {
		if !slices.Contains(ours, c.Type) {
			out = append(out, c)
		}
	}
	return out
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

// event records a Warning Event on an object for problems, once per
// object generation and message; kubectl describe shows it.
func (k *Controller) event(ctx context.Context, m objectMeta, kind, apiVersion, problems string) {
	key := fmt.Sprintf("%s/%d", m.UID, m.Generation)
	if k.reported[key] == problems {
		return
	}
	k.log.Warn("not converted whole", "kind", kind, "object", m.key(), "problems", problems)
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z07:00")
	ev := map[string]any{
		"apiVersion":          "events.k8s.io/v1",
		"kind":                "Event",
		"metadata":            map[string]any{"generateName": m.Name + "-", "namespace": m.Namespace},
		"eventTime":           now,
		"type":                "Warning",
		"reason":              "NotConverted",
		"action":              "Sync",
		"note":                truncate(problems, 1024),
		"regarding":           map[string]any{"apiVersion": apiVersion, "kind": kind, "namespace": m.Namespace, "name": m.Name, "uid": m.UID},
		"reportingController": IngressController,
		"reportingInstance":   "proxelo",
	}
	// Reported once either way: a failure is logged, not retried each sync.
	k.reported[key] = problems
	if err := k.c.post(ctx, "/apis/events.k8s.io/v1/namespaces/"+m.Namespace+"/events", ev); err != nil {
		k.log.Error("event", "object", m.key(), "err", err)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// NodeSecret is a Secret the controller keeps holding a node token and
// the node port's certificate fingerprint, so proxy pods elsewhere in the
// cluster join the control plane (as members of the token's pool).
type NodeSecret struct {
	Namespace, Name string
	// Token makes a node token: "<id>.<secret>". Called when the Secret
	// lacks one the control plane accepts.
	Token func(ctx context.Context) (string, error)
	// Valid reports whether a token is still accepted.
	Valid func(ctx context.Context, token string) bool
	// Fingerprint of the node port certificate.
	Fingerprint string
}

// EnsureNodeSecret creates or updates the node Secret until it holds a
// valid token and the current fingerprint.
func (k *Controller) EnsureNodeSecret(ctx context.Context, ns NodeSecret) error {
	path := fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", ns.Namespace, ns.Name)
	var cur secret
	err := k.c.get(ctx, path, &cur)
	if err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	exists := err == nil
	tok := string(cur.Data["token"])
	if exists && string(cur.Data["fingerprint"]) == ns.Fingerprint && tok != "" && ns.Valid(ctx, tok) {
		return nil
	}
	if tok == "" || !ns.Valid(ctx, tok) {
		if tok, err = ns.Token(ctx); err != nil {
			return err
		}
	}
	body := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": ns.Name, "namespace": ns.Namespace, "labels": map[string]string{ManagedLabel: managedBy}},
		"type":       "Opaque",
		"data":       map[string][]byte{"token": []byte(tok), "fingerprint": []byte(ns.Fingerprint)},
	}
	b, _ := json.Marshal(body)
	if exists {
		err = k.c.do(ctx, http.MethodPut, path, "application/json", b, nil)
	} else {
		err = k.c.do(ctx, http.MethodPost, fmt.Sprintf("/api/v1/namespaces/%s/secrets", ns.Namespace), "application/json", b, nil)
	}
	if err == nil {
		k.log.Info("node secret written", "secret", ns.Namespace+"/"+ns.Name)
	}
	return err
}

// KeepNodeSecret runs EnsureNodeSecret now and every minute until ctx ends,
// so a deleted Secret or token comes back.
func (k *Controller) KeepNodeSecret(ctx context.Context, ns NodeSecret) {
	for {
		if err := k.EnsureNodeSecret(ctx, ns); err != nil && ctx.Err() == nil {
			k.log.Error("node secret", "secret", ns.Namespace+"/"+ns.Name, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
