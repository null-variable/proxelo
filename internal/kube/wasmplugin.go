package kube

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/null-variable/proxelo/internal/luafilter"
	"github.com/null-variable/proxelo/internal/model"
	"github.com/null-variable/proxelo/internal/store"
)

// wasmPluginsPath lists Istio's WasmPlugins, which a waypoint runs.
const wasmPluginsPath = "/apis/extensions.istio.io/v1alpha1/wasmplugins"

// trafficExtensionsPath lists the TrafficExtensions, which take the place of
// WasmPlugins and have Lua scripts too.
const trafficExtensionsPath = "/apis/extensions.istio.io/v1alpha1/trafficextensions"

// These annotations on a WasmPlugin buffer request and response bodies up to
// their value, such as "1m", and hand them to the plugin. With both, the
// larger holds for both.
const (
	requestBodyAnnotation  = "proxelo.io/wasm-request-body"
	responseBodyAnnotation = "proxelo.io/wasm-response-body"
)

// trafficExtension is read as the WasmPlugin it would be.
type trafficExtension struct{ wasmPlugin }

func (e *trafficExtension) UnmarshalJSON(raw []byte) error {
	var inner struct {
		Spec struct {
			Wasm json.RawMessage `json:"wasm"`
			Lua  *struct {
				InlineCode string `json:"inlineCode"`
			} `json:"lua"`
		} `json:"spec"`
	}
	// What is around the two has the names it has in a WasmPlugin.
	if err := json.Unmarshal(raw, &e.wasmPlugin); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &inner); err != nil {
		return err
	}
	e.extension = true
	if inner.Spec.Lua != nil {
		e.lua = &inner.Spec.Lua.InlineCode
		return nil
	}
	if len(inner.Spec.Wasm) == 0 {
		return nil
	}
	return json.Unmarshal(inner.Spec.Wasm, &e.Spec)
}

type wasmPlugin struct {
	// extension: it is a TrafficExtension, with a script if lua is set.
	extension bool
	lua       *string
	// envoy is the EnvoyFilter it is a filter of, if any.
	envoy *envoyFilter

	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		TargetRef       *istioTargetRef  `json:"targetRef,omitempty"`
		TargetRefs      []istioTargetRef `json:"targetRefs,omitempty"`
		URL             string           `json:"url"`
		SHA256          string           `json:"sha256,omitempty"`
		ImagePullPolicy string           `json:"imagePullPolicy,omitempty"`
		ImagePullSecret string           `json:"imagePullSecret,omitempty"`
		VerificationKey string           `json:"verificationKey,omitempty"`
		PluginConfig    json.RawMessage  `json:"pluginConfig,omitempty"`
		PluginName      string           `json:"pluginName,omitempty"`
		FailStrategy    string           `json:"failStrategy,omitempty"`
		Phase           string           `json:"phase,omitempty"`
		Priority        *int32           `json:"priority,omitempty"`
		Type            string           `json:"type,omitempty"`
		Match           []struct {
			Mode  string `json:"mode,omitempty"`
			Ports []struct {
				Number int32 `json:"number"`
			} `json:"ports,omitempty"`
		} `json:"match,omitempty"`
		VMConfig struct {
			Env []struct {
				Name      string `json:"name"`
				Value     string `json:"value,omitempty"`
				ValueFrom string `json:"valueFrom,omitempty"`
			} `json:"env,omitempty"`
		} `json:"vmConfig"`
	} `json:"spec"`
}

// matches reports whether p takes in requests to port. A waypoint is on
// the server's side.
func (p *wasmPlugin) matches(port int32) bool {
	if len(p.Spec.Match) == 0 {
		return true
	}
	for _, m := range p.Spec.Match {
		if m.Mode == "CLIENT" {
			continue
		}
		if len(m.Ports) == 0 {
			return true
		}
		for _, n := range m.Ports {
			if n.Number == port {
				return true
			}
		}
	}
	return false
}

// rank orders the phases as they run.
func (p *wasmPlugin) rank() int {
	switch p.Spec.Phase {
	case "AUTHN":
		return 0
	case "AUTHZ":
		return 1
	case "STATS":
		return 2
	}
	return 3
}

// moduleKey names the module p asks for. A module that can change behind
// its URL is fetched again when p changes. One pulled with a Secret is only
// for those who name that Secret.
func (p *wasmPlugin) moduleKey() string {
	key := p.Spec.URL
	if p.Spec.SHA256 != "" {
		key += " sha256:" + p.Spec.SHA256
	}
	if p.Spec.ImagePullSecret != "" {
		key += " secret:" + p.Metadata.Namespace + "/" + p.Spec.ImagePullSecret
	}
	image := !strings.Contains(p.Spec.URL, "://") || strings.HasPrefix(p.Spec.URL, "oci://")
	if p.Spec.ImagePullPolicy == "Always" || p.Spec.ImagePullPolicy != "IfNotPresent" && image && strings.HasSuffix(p.Spec.URL, ":latest") {
		key += fmt.Sprintf(" for:%s/%d", p.Metadata.UID, p.Metadata.Generation)
	}
	return key
}

func (p *wasmPlugin) kind() string {
	if p.extension {
		return "TrafficExtension"
	}
	return "WasmPlugin"
}

// key tells p from the others, a WasmPlugin and a TrafficExtension of one
// name too.
func (p *wasmPlugin) key() string {
	if p.extension {
		return "extension/" + p.Metadata.key()
	}
	return p.Metadata.key()
}

// warnWasm keeps a problem of a WasmPlugin for its Event.
func (b *builder) warnWasm(p *wasmPlugin, msg string) {
	if p.envoy != nil {
		b.warnEnvoy(p.envoy, "wasm: "+msg)
		return
	}
	key := p.key()
	if !strings.Contains(b.wasmProblems[key], msg) {
		b.wasmProblems[key] = strings.Trim(b.wasmProblems[key]+"; "+msg, "; ")
	}
}

// wasmPolicies are the plugins of svc's site for port, in the order they
// run: by phase, then the highest priority first, then the oldest. As in
// istiod, ports that are not HTTP run those of type NETWORK, others the rest.
func (b *builder) wasmPolicies(g *gateway, svc service, port int32, network bool) []string {
	var ps []*wasmPlugin
	for _, p := range sortedRoutes(b.w.wasmPlugins, func(p *wasmPlugin) objectMeta { return p.Metadata }) {
		if (p.Spec.Type == "NETWORK") != network || !p.matches(port) ||
			!b.targets(p.Metadata.Namespace, p.Spec.TargetRef, p.Spec.TargetRefs, g, svc) {
			continue
		}
		ps = append(ps, p)
	}
	slices.SortStableFunc(ps, func(a, c *wasmPlugin) int {
		if d := cmp.Compare(a.rank(), c.rank()); d != 0 {
			return d
		}
		switch pa, pc := a.Spec.Priority, c.Spec.Priority; {
		case pa == nil && pc == nil:
			return 0
		case pa == nil:
			return 1
		case pc == nil:
			return -1
		default:
			return cmp.Compare(*pc, *pa)
		}
	})
	var out []string
	for _, p := range ps {
		if id := b.wasmPolicy(p); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// wasmPolicy is the policy that runs p. Without its module, requests are
// denied, or pass when p fails open: then it is "".
func (b *builder) wasmPolicy(p *wasmPlugin) string {
	key := p.key()
	name := p.Metadata.Namespace + "-" + p.Metadata.Name
	if p.extension {
		name = "extension-" + name
	}
	spec := b.wasmSpec(p)
	if p.lua != nil {
		return b.luaExtension(p, name, spec.Phase)
	}
	w, err := b.wasmModule(p, spec)
	if err != nil {
		b.warnWasm(p, err.Error())
	}
	var pol *model.Policy
	switch {
	case w != nil:
		// Not from w: it may be the last that ran, and its upstreams gone.
		run := *w
		var problems []string
		run.Upstreams, problems = b.envoyUpstreams(jsonStrings(p.Spec.PluginConfig), nil, p.Metadata.Namespace)
		for _, problem := range problems {
			b.warnWasm(p, "pluginConfig: "+problem)
		}
		w = &run
		pol = &model.Policy{Meta: meta(model.PolicyKind, "mesh-wasm-"+name, "policy/wasm/"+key), Spec: model.PolicySpec{Type: model.PolicyWasm, Wasm: w}}
	case spec.FailOpen:
		return ""
	default:
		pol = &model.Policy{Meta: meta(model.PolicyKind, "mesh-wasm-deny-"+name, "policy/wasm-deny/"+key), Spec: model.PolicySpec{
			Type: model.PolicyAuthorization, Authorization: &model.AuthorizationPolicy{Deny: []string{"true"}},
		}}
	}
	b.policies[pol.ID] = pol
	return pol.ID
}

// luaExtension is the policy that runs p's script. As with an EnvoyFilter,
// one that does not compile is left out.
func (b *builder) luaExtension(p *wasmPlugin, name, phase string) string {
	code, names, err := envoyLua(map[string]any{"inline_code": *p.lua})
	if err == nil && code == "" {
		return ""
	}
	var sha string
	if err == nil {
		sha, err = b.luaModule()
	}
	if err != nil {
		b.warnWasm(p, err.Error())
		return ""
	}
	ups, problems := b.envoyUpstreams(names, nil, p.Metadata.Namespace)
	for _, problem := range problems {
		b.warnWasm(p, "lua: "+problem)
	}
	w := luaPolicy(sha, code, ups)
	w.Phase = phase
	pol := &model.Policy{Meta: meta(model.PolicyKind, "mesh-wasm-"+name, "policy/wasm/"+p.key()), Spec: model.PolicySpec{Type: model.PolicyWasm, Wasm: w}}
	b.policies[pol.ID] = pol
	return pol.ID
}

// jsonStrings are the string values in raw.
func jsonStrings(raw []byte) []string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case []any:
			for _, e := range v {
				walk(e)
			}
		case map[string]any:
			for _, e := range v {
				walk(e)
			}
		}
	}
	walk(v)
	return out
}

// wasmSpec is p's policy, but for the module.
func (b *builder) wasmSpec(p *wasmPlugin) model.WasmPolicy {
	w := model.WasmPolicy{
		PluginName: p.Spec.PluginName,
		// One plugin must not hold up everyone's configuration.
		FailLate: true,
		// FAIL_RELOAD is FAIL_CLOSE here: a failed instance is never used
		// again in either case.
		FailOpen: p.Spec.FailStrategy == "FAIL_OPEN",
	}
	switch p.Spec.Phase {
	case "AUTHN":
		w.Phase = model.WasmAuthn
	case "AUTHZ":
		w.Phase = model.WasmAuthz
	}
	var conf bytes.Buffer
	if len(p.Spec.PluginConfig) > 0 && json.Compact(&conf, p.Spec.PluginConfig) == nil {
		if s := conf.String(); s != "{}" && s != "null" {
			w.Configuration = s
		}
	}
	for _, e := range p.Spec.VMConfig.Env {
		if e.ValueFrom == "HOST" {
			if e.Name == "PROXELO_NODE_TOKEN" {
				b.warnWasm(p, "vmConfig.env "+e.Name+": the proxy's credential is not given to plugins")
				continue
			}
			w.HostEnv = append(w.HostEnv, e.Name)
			continue
		}
		if w.Env == nil {
			w.Env = map[string]string{}
		}
		w.Env[e.Name] = e.Value
	}
	most := int64(0)
	for name, on := range map[string]*bool{
		requestBodyAnnotation: &w.RequestBody, responseBodyAnnotation: &w.ResponseBody,
	} {
		v := p.Metadata.Annotations[name]
		if v == "" {
			continue
		}
		n, err := model.ParseSize(v)
		if err != nil || n == 0 {
			b.warnWasm(p, fmt.Sprintf("annotation %s: %q is not a size", name, v))
			continue
		}
		if *on = true; int64(n) > most {
			most, w.MaxBody = int64(n), v
		}
	}
	if p.Spec.VerificationKey != "" {
		b.warnWasm(p, "verificationKey: signatures are not verified")
	}
	return w
}

const (
	// wasmWait is how long one sync waits for modules it has not seen.
	wasmWait = 5 * time.Second
	// wasmTimeout bounds one download.
	wasmTimeout = 2 * time.Minute
	// wasmRetryMax bounds the time between attempts.
	wasmRetryMax = 5 * time.Minute
)

var errFetching = errors.New("the module is being fetched")

// wasmModules fetches the modules WasmPlugins name, in the background, and
// stores them.
type wasmModules struct {
	c     *Client
	st    *store.Store
	fetch func(ctx context.Context, url, sum string, dockerConfig []byte) ([]byte, error)
	// kick asks for a sync.
	kick func()

	mu      sync.Mutex
	entries map[string]*wasmEntry
	// last is the policy each plugin last ran with, by UID. It stays
	// until the module of a changed plugin is there.
	last map[string]model.WasmPolicy
}

type wasmEntry struct {
	// tried is closed after the first attempt.
	tried  chan struct{}
	cancel context.CancelFunc
	sha    string
	err    error
}

// session returns what a builder asks for modules during one sync, and a
// function that ends it, dropping what no plugin asked for.
func (m *wasmModules) session(ctx context.Context) (get func(*wasmPlugin, model.WasmPolicy) (*model.WasmPolicy, error), end func()) {
	wait, stop := context.WithTimeout(ctx, wasmWait)
	used, uids := map[string]bool{}, map[string]bool{}
	get = func(p *wasmPlugin, spec model.WasmPolicy) (*model.WasmPolicy, error) {
		key, uid := p.moduleKey(), p.Metadata.UID
		used[key], uids[uid] = true, true
		m.mu.Lock()
		e := m.entries[key]
		if e == nil {
			e = m.start(ctx, key, p)
		}
		m.mu.Unlock()
		select {
		case <-e.tried:
		case <-wait.Done():
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if e.sha != "" {
			spec.Module = e.sha
			m.last[uid] = spec
			return &spec, nil
		}
		err := cmp.Or(e.err, errFetching)
		if old, ok := m.last[uid]; ok {
			return &old, err
		}
		return nil, err
	}
	end = func() {
		stop()
		m.mu.Lock()
		defer m.mu.Unlock()
		for key, e := range m.entries {
			if !used[key] {
				e.cancel()
				delete(m.entries, key)
			}
		}
		for uid := range m.last {
			if !uids[uid] {
				delete(m.last, uid)
			}
		}
	}
	return get, end
}

// start fetches the module of p until it is there; m.mu is held.
func (m *wasmModules) start(ctx context.Context, key string, p *wasmPlugin) *wasmEntry {
	ctx, cancel := context.WithCancel(ctx)
	e := &wasmEntry{tried: make(chan struct{}), cancel: cancel}
	m.entries[key] = e
	src, ns := p.Spec, p.Metadata.Namespace
	go func() {
		defer cancel()
		for delay := 5 * time.Second; ; delay = min(2*delay, wasmRetryMax) {
			sha, err := m.load(ctx, key, ns, src.URL, src.SHA256, src.ImagePullSecret)
			if ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			first := e.err == nil
			changed := first || err == nil || e.err.Error() != err.Error()
			if e.sha = sha; err != nil {
				e.err = fmt.Errorf("url %s: %w", redactURL(src.URL), err)
			}
			if first {
				close(e.tried)
			}
			m.mu.Unlock()
			if changed {
				m.kick()
			}
			if err == nil {
				return
			}
			wait(ctx, delay)
		}
	}()
	return e
}

// redactURL leaves out a password in u.
func redactURL(u string) string {
	if p, err := url.Parse(u); err == nil {
		return p.Redacted()
	}
	return "(invalid)"
}

// load returns the hash of the module, from the store when a run before
// this one fetched it.
func (m *wasmModules) load(ctx context.Context, key, ns, rawURL, sum, pullSecret string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, wasmTimeout)
	defer cancel()
	name := "WasmPlugin " + hash(key, 20)
	known, err := m.st.WasmModules(ctx)
	if err != nil {
		return "", err
	}
	for _, k := range known {
		if k.Name == name {
			return k.SHA256, nil
		}
	}
	var dockerConfig []byte
	if pullSecret != "" {
		var s secret
		err := m.c.get(ctx, fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", ns, url.PathEscape(pullSecret)), &s)
		if err != nil {
			return "", fmt.Errorf("imagePullSecret %s: %w", pullSecret, err)
		}
		if dockerConfig = s.Data[".dockerconfigjson"]; len(dockerConfig) == 0 {
			return "", fmt.Errorf("imagePullSecret %s has no .dockerconfigjson", pullSecret)
		}
	}
	b, err := m.fetch(ctx, rawURL, sum, dockerConfig)
	if err != nil {
		return "", err
	}
	mod, err := m.st.PutWasm(ctx, name, b)
	if err != nil {
		return "", err
	}
	return mod.SHA256, nil
}

// lua stores the plugin that runs Envoy's Lua filters, unless it is there,
// and returns its SHA-256.
func (m *wasmModules) lua(ctx context.Context) (string, error) {
	b, err := luafilter.Module()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	sha := hex.EncodeToString(sum[:])
	stored, err := m.st.WasmModules(ctx)
	if err != nil {
		return "", err
	}
	if slices.ContainsFunc(stored, func(w *store.WasmModule) bool { return w.SHA256 == sha }) {
		return sha, nil
	}
	_, err = m.st.PutWasm(ctx, "envoy-lua", b)
	return sha, err
}
