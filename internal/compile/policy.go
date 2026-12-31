package compile

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	snapshotv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/snapshot/v1"
	"google.golang.org/protobuf/proto"

	"github.com/null-variable/proxelo/internal/model"
)

// Policy inheritance: the site's policies apply to every
// route, a route adds its own to its parent's, and inheritPolicies: false
// starts over. Headers policies merge by header name with the closest one
// winning; one accessLog policy applies, the closest. The proxy receives the
// result per route and knows nothing of policies.

// Built-in log formats (nginx log_format). "main" is the format nginx ships
// in its default nginx.conf.
var logFormats = map[string]string{
	"":         `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`,
	"combined": `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`,
	"main":     `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_x_forwarded_for"`,
	"json": `{"time":"$time_iso8601","remote_addr":"$remote_addr","request_id":"$request_id","method":"$request_method",` +
		`"uri":"$request_uri","protocol":"$server_protocol","status":$status,"bytes_sent":$bytes_sent,` +
		`"request_time":$request_time,"host":"$host","referer":"$http_referer","user_agent":"$http_user_agent",` +
		`"upstream_addr":"$upstream_addr","upstream_status":"$upstream_status","upstream_response_time":"$upstream_response_time"}`,
}

type logKey struct {
	path, format, cond, expr string
	json, none               bool
	buffer, flushMs          uint32
	gzip                     uint32
	onRequest, onUpgrade     bool
	intervalMs               uint32
}

// resolvePolicies returns the enabled policies listed at path, in order.
// realIp policies apply before the route is chosen, so only a site may list
// them.
func (st *site) resolvePolicies(path string, ids []string) []*model.Policy {
	var out []*model.Policy
	route := strings.HasPrefix(path, "routes[")
	for i, id := range ids {
		at := fmt.Sprintf("%s[%d]", path, i)
		if pi, ok := st.policies.resolve(st.c, at, "policy", id); ok {
			p := st.policies.items[pi]
			if route && p.Spec.Type == model.PolicyRealIP {
				st.c.add(at, "realIp policy %q applies to sites only", id)
				continue
			}
			out = append(out, p)
		}
	}
	return out
}

// effect is what a list of policies, outermost first, comes to.
type effect struct {
	response  *snapshotv1.HeaderOps
	request   *snapshotv1.HeaderOps
	trailers  []*snapshotv1.HeaderValue
	log       *uint32
	tracer    *uint32
	access    *snapshotv1.Access
	bandwidth *snapshotv1.Bandwidth
	shared    []*snapshotv1.SharedBandwidth
	admission *uint32
	cors      *snapshotv1.Cors
}

// zones are the limit zones of the snapshot, one per policy, by policy ID.
type zones struct {
	rate      map[string]uint32
	conn      map[string]uint32
	bandwidth map[string]uint32
	admission map[string]uint32
	cache     map[string]uint32
	// Module index by SHA-256.
	wasm map[string]uint32
}

// The default key of limit policies, nginx's usual $binary_remote_addr.
const defaultLimitKey = "$binary_remote_addr"

// headerSet merges header operations by lowercase name; later wins.
type headerSet struct {
	// By lowercase name.
	set    map[string]headerEntry
	add    []*snapshotv1.HeaderValue
	remove map[string]bool
}

type headerEntry struct {
	name   string
	value  string
	always bool
}

func newHeaderSet() *headerSet {
	return &headerSet{set: map[string]headerEntry{}, remove: map[string]bool{}}
}

func (h *headerSet) apply(o model.HeaderOps) {
	if o.Replace {
		clear(h.set)
		h.add = nil
	}
	for _, name := range slices.Sorted(maps.Keys(o.Set)) {
		k := strings.ToLower(name)
		delete(h.remove, k)
		h.add = slices.DeleteFunc(h.add, func(v *snapshotv1.HeaderValue) bool { return strings.ToLower(v.Name) == k })
		h.set[k] = headerEntry{name, o.Set[name], o.Always}
	}
	for _, name := range o.Remove {
		k := strings.ToLower(name)
		delete(h.set, k)
		h.add = slices.DeleteFunc(h.add, func(v *snapshotv1.HeaderValue) bool { return strings.ToLower(v.Name) == k })
		h.remove[k] = true
	}
	for _, a := range o.Add {
		v := &snapshotv1.HeaderValue{Name: a.Name, Value: a.Value, Always: o.Always || a.Always}
		switch a.When {
		case model.HeaderAbsent:
			v.When = snapshotv1.HeaderValue_WHEN_ABSENT
		case model.HeaderPresent:
			v.When = snapshotv1.HeaderValue_WHEN_PRESENT
		}
		h.add = append(h.add, v)
	}
}

func (h *headerSet) ops() *snapshotv1.HeaderOps {
	if len(h.set) == 0 && len(h.add) == 0 && len(h.remove) == 0 {
		return nil
	}
	out := &snapshotv1.HeaderOps{}
	for _, v := range h.add {
		// Set drops the original, which this one takes the place of.
		if v.When == snapshotv1.HeaderValue_WHEN_PRESENT {
			out.Set = append(out.Set, v)
		} else {
			out.Add = append(out.Add, v)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(h.set)) {
		e := h.set[k]
		out.Set = append(out.Set, &snapshotv1.HeaderValue{Name: e.name, Value: e.value, Always: e.always})
	}
	// A set header replaces the original anyway; a removal is only needed
	// for names that are not set.
	for _, k := range slices.Sorted(maps.Keys(h.remove)) {
		out.Remove = append(out.Remove, k)
	}
	return out
}

// effective folds a full policy list, outermost first.
func (st *site) effective(all []*model.Policy) effect {
	resp, req, trail := newHeaderSet(), newHeaderSet(), newHeaderSet()
	var e effect
	var log *model.AccessLogPolicy
	var tracing *model.TracingPolicy
	a := &snapshotv1.Access{}
	for _, p := range all {
		switch p.Spec.Type {
		case model.PolicyHeaders:
			if h := p.Spec.Headers; h != nil {
				resp.apply(h.Response)
				req.apply(h.Request)
				trail.apply(h.Trailers)
			}
		case model.PolicyAccessLog:
			log = p.Spec.AccessLog
		case model.PolicyTracing:
			tracing = p.Spec.Tracing
		case model.PolicyCORS:
			e.cors = cors(p.Spec.CORS)
		case model.PolicyAuthorization:
			if z := p.Spec.Authorization; z != nil {
				a.Authorizations = append(a.Authorizations, &snapshotv1.Authorization{Deny: z.Deny, Allow: z.Allow})
			}
		case model.PolicyRateLimit:
			if i, ok := st.rateZone(p); ok && !slices.Contains(a.RateLimits, i) {
				a.RateLimits = append(a.RateLimits, i)
			}
		case model.PolicyConnLimit:
			if i, ok := st.connZone(p); ok && !slices.Contains(a.ConnLimits, i) {
				a.ConnLimits = append(a.ConnLimits, i)
			}
		case model.PolicyBandwidth:
			if b := p.Spec.Bandwidth; b != nil {
				rate, _ := model.ParseSize(b.Rate)
				if b.Shared != "" {
					zone := st.bandwidthZone(p.ID, rate)
					if !slices.ContainsFunc(e.shared, func(s *snapshotv1.SharedBandwidth) bool { return s.Zone == zone }) {
						e.shared = append(e.shared, &snapshotv1.SharedBandwidth{
							Zone: zone, Request: b.Shared != "response", Response: b.Shared != "request",
						})
					}
					continue
				}
				after, _ := model.ParseSize(b.After)
				e.bandwidth = &snapshotv1.Bandwidth{Rate: rate, After: after}
			}
		case model.PolicyAdmission:
			if p.Spec.Admission != nil {
				i := st.admissionZone(p)
				e.admission = &i
			}
		case model.PolicyIPAccess:
			if p.Spec.IPAccess.Replace {
				a.Rules = nil
			}
			a.Rules = append(a.Rules, accessRules(p.Spec.IPAccess)...)
		case model.PolicyBasicAuth:
			b := p.Spec.BasicAuth
			if b != nil && b.Enabled != nil && !*b.Enabled {
				a.BasicAuth = nil
				continue
			}
			if b != nil {
				ba := &snapshotv1.BasicAuth{Realm: b.Realm}
				for _, u := range b.Users {
					ba.Users = append(ba.Users, &snapshotv1.BasicUser{Name: u.Name, Hash: u.Hash})
				}
				a.BasicAuth = ba
			}
		case model.PolicyForwardAuth:
			a.ForwardAuth = st.forwardAuth(p)
		case model.PolicyGlobalRateLimit:
			a.GlobalRateLimit = st.globalRateLimit(p)
		case model.PolicyJWT:
			j := p.Spec.JWT
			if j != nil && j.Enabled != nil && !*j.Enabled {
				a.Jwt, a.JwtRules = nil, nil
				continue
			}
			a.Jwt, a.JwtRules = nil, nil
			if j != nil && len(j.Rules) > 0 {
				a.JwtRules = jwtRules(j)
				continue
			}
			if j != nil {
				a.Jwt = &snapshotv1.Jwt{
					Realm: j.Realm, Token: j.Token, Jwks: []byte(j.JWKS), JwksUrl: j.JWKSURL,
					KeyCacheS: seconds(j.KeyCache), Issuer: j.Issuer, Audiences: j.Audiences, LeewayS: seconds(j.Leeway),
				}
			}
		case model.PolicyWasm, model.PolicyWAF, model.PolicyExternalProcessor:
			if f := st.wasmFilter(p); f != nil {
				a.Wasm = append(a.Wasm, f)
			}
		case model.PolicyOIDC:
			o := p.Spec.OIDC
			if o != nil && o.Enabled != nil && !*o.Enabled {
				a.Oidc = nil
				continue
			}
			if o != nil {
				a.Oidc = &snapshotv1.Oidc{
					Issuer: o.Issuer, ClientId: o.ClientID, ClientSecret: o.ClientSecret, RedirectUri: o.RedirectURI,
					Scopes: o.Scopes, Cookie: o.Cookie, SessionTimeoutS: seconds(o.SessionTimeout),
					LogoutUri: o.LogoutURI, PostLogoutUri: o.PostLogoutURI,
				}
			}
		}
	}
	if proto.Size(a) > 0 {
		e.access = a
	}
	e.response, e.request = resp.ops(), req.ops()
	if t := trail.ops(); t != nil {
		e.trailers = append(t.Set, t.Add...)
	}
	if log != nil && (log.Enabled == nil || *log.Enabled) {
		e.log = proto.Uint32(st.accessLog(log))
	}
	if tracing != nil && (tracing.Enabled == nil || *tracing.Enabled) {
		e.tracer = proto.Uint32(st.tracer(tracing))
	}
	return e
}

func cors(c *model.CORSPolicy) *snapshotv1.Cors {
	if c == nil || (c.Enabled != nil && !*c.Enabled) {
		return nil
	}
	return &snapshotv1.Cors{
		AllowOrigins: c.AllowOrigins, AllowMethods: c.AllowMethods, AllowHeaders: c.AllowHeaders,
		ExposeHeaders: c.ExposeHeaders, AllowCredentials: c.AllowCredentials, MaxAgeS: seconds(c.MaxAge),
	}
}

// tracer returns the index of the snapshot tracer for t, adding it on first
// use; policies with the same settings share one.
func (st *site) tracer(t *model.TracingPolicy) uint32 {
	sample := uint32(10_000)
	if t.Sampling != "" {
		sample, _ = model.ParsePercent(t.Sampling)
	}
	want := &snapshotv1.Tracer{
		Endpoint: t.Endpoint, ServiceName: t.ServiceName, SampleBasisPoints: sample,
		NoPropagation: t.NoPropagation, MaxPath: t.MaxPathLength,
	}
	if v, ok := model.ParsePercent(t.OverallSampling); ok && t.OverallSampling != "" {
		want.OverallBasisPoints = proto.Uint32(v)
	}
	if v, ok := model.ParsePercent(t.ClientSampling); ok && t.ClientSampling != "" {
		want.ClientBasisPoints = proto.Uint32(v)
	}
	for _, h := range t.Headers {
		want.Headers = append(want.Headers, &snapshotv1.HeaderValue{Name: h.Name, Value: h.Value})
	}
	for _, a := range t.Attributes {
		want.Attributes = append(want.Attributes, &snapshotv1.SpanAttribute{Name: a.Name, Value: a.Value, Default: a.Default})
	}
	for i, have := range st.snap.Tracers {
		if proto.Equal(have, want) {
			return uint32(i)
		}
	}
	st.snap.Tracers = append(st.snap.Tracers, want)
	return uint32(len(st.snap.Tracers) - 1)
}

// rateZone returns the index of p's rate zone, adding it on first use.
func (st *site) rateZone(p *model.Policy) (uint32, bool) {
	r := p.Spec.RateLimit
	if r == nil {
		return 0, false
	}
	if i, ok := st.zones.rate[p.ID]; ok {
		return i, true
	}
	rate, err := model.ParseRate(r.Rate)
	if err != nil {
		return 0, false // reported by model.Validate
	}
	z := &snapshotv1.RateZone{
		Id: p.ID, Key: cmp.Or(r.Key, defaultLimitKey), RateMilli: rate, Burst: r.Burst, Delay: r.Delay,
		Status: r.Status, DryRun: r.DryRun, MaxKeys: r.MaxKeys,
	}
	if r.NoDelay {
		z.Delay = r.Burst
	}
	i := uint32(len(st.snap.RateZones))
	st.snap.RateZones = append(st.snap.RateZones, z)
	st.zones.rate[p.ID] = i
	return i, true
}

// bandwidthZone returns the index of the shared rate of policy id, adding it
// on first use.
func (st *site) bandwidthZone(id string, rate uint64) uint32 {
	if i, ok := st.zones.bandwidth[id]; ok {
		return i
	}
	i := uint32(len(st.snap.BandwidthZones))
	st.snap.BandwidthZones = append(st.snap.BandwidthZones, &snapshotv1.BandwidthZone{Id: id, Rate: rate})
	st.zones.bandwidth[id] = i
	return i
}

// admissionZone returns the index of p's admission zone, adding it on first
// use. The defaults are Envoy's.
func (st *site) admissionZone(p *model.Policy) uint32 {
	if i, ok := st.zones.admission[p.ID]; ok {
		return i
	}
	a := p.Spec.Admission
	z := &snapshotv1.AdmissionZone{
		Id:          p.ID,
		WindowMs:    millis(cmp.Or(a.Window, "30s")),
		Aggression:  cmp.Or(a.Aggression, 1),
		MinRps:      a.MinRPS,
		GrpcSuccess: a.GRPCSuccess,
	}
	z.ThresholdBp, _ = model.ParsePercent(cmp.Or(a.Threshold, "95%"))
	z.MaxRejectionBp, _ = model.ParsePercent(cmp.Or(a.MaxRejection, "80%"))
	for _, r := range a.HTTPSuccess {
		z.HttpSuccess = append(z.HttpSuccess, &snapshotv1.AdmissionZone_StatusRange{First: r.First, Last: r.Last})
	}
	if len(z.HttpSuccess) == 0 {
		z.HttpSuccess = []*snapshotv1.AdmissionZone_StatusRange{{First: 100, Last: 499}}
	}
	if len(z.GrpcSuccess) == 0 {
		z.GrpcSuccess = []uint32{0, 1, 2, 3, 5, 6, 7, 9, 11, 12, 16}
	}
	i := uint32(len(st.snap.AdmissionZones))
	st.snap.AdmissionZones = append(st.snap.AdmissionZones, z)
	st.zones.admission[p.ID] = i
	return i
}

// connZone returns the index of p's connection zone, adding it on first use.
func (st *site) connZone(p *model.Policy) (uint32, bool) {
	c := p.Spec.ConnLimit
	if c == nil {
		return 0, false
	}
	if i, ok := st.zones.conn[p.ID]; ok {
		return i, true
	}
	i := uint32(len(st.snap.ConnZones))
	st.snap.ConnZones = append(st.snap.ConnZones, &snapshotv1.ConnZone{
		Id: p.ID, Key: cmp.Or(c.Key, defaultLimitKey), Max: c.Max, Status: c.Status, DryRun: c.DryRun, MaxKeys: c.MaxKeys,
		DelayMs: millis(c.Delay),
	})
	st.zones.conn[p.ID] = i
	return i, true
}

func (st *site) globalRateLimit(p *model.Policy) *snapshotv1.GlobalRateLimit {
	g := p.Spec.GlobalRateLimit
	if g == nil {
		return nil
	}
	ui, ok := st.upstreams.resolve(st.c, fmt.Sprintf("policies[%s].spec.globalRateLimit.upstream", p.ID), "upstream", g.Upstream)
	if !ok {
		return nil
	}
	out := &snapshotv1.GlobalRateLimit{
		Upstream: ui, Domain: g.Domain, TimeoutMs: millis(g.Timeout),
		FailureModeDeny: g.FailureModeDeny, Status: g.Status,
	}
	for _, d := range g.Descriptors {
		ds := &snapshotv1.RateLimitDescriptor{}
		for _, e := range d {
			ds.Entries = append(ds.Entries, &snapshotv1.RateLimitEntry{Key: e.Key, Value: e.Value})
		}
		out.Descriptors = append(out.Descriptors, ds)
	}
	return out
}

func (st *site) forwardAuth(p *model.Policy) *snapshotv1.ForwardAuth {
	f := p.Spec.ForwardAuth
	if f == nil || f.Enabled != nil && !*f.Enabled {
		return nil
	}
	ui, ok := st.upstreams.resolve(st.c, fmt.Sprintf("policies[%s].spec.forwardAuth.upstream", p.ID), "upstream", f.Upstream)
	if !ok {
		return nil
	}
	out := &snapshotv1.ForwardAuth{
		Upstream: ui, Uri: cmp.Or(f.URI, "/"), TimeoutMs: millis(f.Timeout),
		Grpc: f.GRPC, LimitHeaders: f.LimitHeaders, FailureModeAllow: f.FailureModeAllow,
		Original: f.Original, PassDenial: f.PassDenial, StatusOnError: f.StatusOnError,
	}
	if f.MaxBody != "" {
		out.MaxBody, _ = model.ParseSize(f.MaxBody)
	}
	for _, h := range f.CopyHeaders {
		out.CopyHeaders = append(out.CopyHeaders, strings.ToLower(h))
	}
	for _, h := range f.RequestHeaders {
		out.RequestHeaders = append(out.RequestHeaders, strings.ToLower(h))
	}
	for _, set := range f.Sets {
		if !slices.Contains(st.snap.Variables, set.Variable) {
			st.snap.Variables = append(st.snap.Variables, set.Variable)
		}
		out.Sets = append(out.Sets, &snapshotv1.RewriteSet{Name: set.Variable, Value: set.Value})
	}
	return out
}

// realIP returns the realIp setting of the site's policies: the last one.
func realIP(pols []*model.Policy) *snapshotv1.RealIp {
	var out *snapshotv1.RealIp
	for _, p := range pols {
		if r := p.Spec.RealIP; p.Spec.Type == model.PolicyRealIP && r != nil {
			out = &snapshotv1.RealIp{From: r.From, Header: strings.ToLower(cmp.Or(r.Header, "X-Real-IP")), Recursive: r.Recursive,
				ForwardedHop: r.ForwardedHop, ForwardedFrom: r.ForwardedFrom}
		}
	}
	return out
}

// checkLogBuffers reports access log policies that write one file with
// different buffer, flush or gzip settings: nginx gives a file one buffer.
func checkLogBuffers(c *compiler, policies index[*model.Policy]) {
	type mode struct{ buffer, flush, gzip string }
	first := map[string]struct {
		id string
		m  mode
	}{}
	for _, p := range policies.items {
		l := p.Spec.AccessLog
		if p.Spec.Type != model.PolicyAccessLog || l == nil || (l.Enabled != nil && !*l.Enabled) {
			continue
		}
		m := mode{l.Buffer, l.Flush, strconv.FormatUint(uint64(l.Gzip), 10)}
		if b, err := model.ParseSize(l.Buffer); err == nil {
			m.buffer = strconv.FormatUint(b, 10)
		}
		if d, err := time.ParseDuration(l.Flush); err == nil {
			m.flush = d.String()
		}
		f, ok := first[l.Path]
		if !ok {
			first[l.Path] = struct {
				id string
				m  mode
			}{p.ID, m}
			continue
		}
		if f.m != m {
			c.add("policies["+p.ID+"].spec.accessLog", "writes %s like policy %q but with other buffer, flush or gzip settings", l.Path, f.id)
		}
	}
}

// accessLog returns the index of the snapshot access log for l, adding it on
// first use.
func (st *site) accessLog(l *model.AccessLogPolicy) uint32 {
	format, builtin := logFormats[l.Format]
	if !builtin {
		format = l.Format
	}
	var buffer uint64
	if l.Buffer != "" {
		buffer, _ = model.ParseSize(l.Buffer)
	}
	k := logKey{l.Path, format, l.If, l.Expr, l.EscapeJSON || l.Format == "json", l.EscapeNone, uint32(buffer), millis(l.Flush), l.Gzip,
		l.OnRequest, l.OnUpgrade, millis(l.Interval)}
	if i, ok := st.logs[k]; ok {
		return i
	}
	i := uint32(len(st.snap.AccessLogs))
	st.snap.AccessLogs = append(st.snap.AccessLogs, &snapshotv1.AccessLog{
		Path: k.path, Format: k.format, EscapeJson: k.json, EscapeNone: k.none, Condition: k.cond, Expr: k.expr,
		BufferSize: k.buffer, FlushMs: k.flushMs, GzipLevel: k.gzip,
		OnRequest: k.onRequest, OnUpgrade: k.onUpgrade, IntervalMs: k.intervalMs,
	})
	st.logs[k] = i
	return i
}

// routePolicies is the policy list a route sees: its parent's plus its own,
// or only its own when it does not inherit.
func routePolicies(parent []*model.Policy, own []*model.Policy, inherit *bool) []*model.Policy {
	if inherit != nil && !*inherit {
		return own
	}
	return append(slices.Clip(parent), own...)
}

// cache compiles the closest cache policy of pols, adding its zone on first
// use.
func (st *site) cache(pols []*model.Policy) *snapshotv1.Cache {
	var p *model.Policy
	for _, q := range pols {
		if q.Spec.Type == model.PolicyCache && q.Spec.Cache != nil {
			p = q
		}
	}
	if p == nil || (p.Spec.Cache.Enabled != nil && !*p.Spec.Cache.Enabled) {
		return nil
	}
	c := p.Spec.Cache
	zi, ok := st.zones.cache[p.ID]
	if !ok {
		levels := c.Levels
		if levels == nil {
			levels = []uint32{1, 2}
		}
		size, _ := model.ParseSize(c.MaxSize)
		zi = uint32(len(st.snap.CacheZones))
		st.snap.CacheZones = append(st.snap.CacheZones, &snapshotv1.CacheZone{
			Id: p.ID, Path: cmp.Or(c.Path, p.ID), Levels: levels, MaxSize: size,
			MaxEntries: c.MaxEntries, InactiveS: seconds(c.Inactive),
		})
		st.zones.cache[p.ID] = zi
	}
	out := &snapshotv1.Cache{
		Zone: zi, Key: c.Key, Methods: c.Methods, MinUses: c.MinUses, Bypass: c.Bypass, NoStore: c.NoStore,
		BypassWhen: c.BypassWhen, NoStoreWhen: c.NoStoreWhen,
		Lock: c.Lock, LockTimeoutMs: millis(c.LockTimeout), BackgroundUpdate: c.BackgroundUpdate,
		Revalidate: c.Revalidate, KeepHead: c.KeepHead,
	}
	out.Slice, _ = model.ParseSize(c.Slice)
	for _, v := range c.Valid {
		cv := &snapshotv1.CacheValid{Seconds: seconds(v.Time)}
		for _, s := range v.Statuses {
			if s == "any" {
				cv.Any = true
				continue
			}
			n, _ := strconv.ParseUint(s, 10, 32)
			cv.Statuses = append(cv.Statuses, uint32(n))
		}
		out.Valid = append(out.Valid, cv)
	}
	for _, u := range c.UseStale {
		out.UseStale = append(out.UseStale, useStale[u])
	}
	for _, h := range c.Ignore {
		out.Ignore = append(out.Ignore, cacheIgnore[strings.ToLower(h)])
	}
	return out
}

var useStale = map[string]snapshotv1.Cache_UseStale{
	"error":    snapshotv1.Cache_USE_STALE_ERROR,
	"timeout":  snapshotv1.Cache_USE_STALE_TIMEOUT,
	"updating": snapshotv1.Cache_USE_STALE_UPDATING,
	"http_500": snapshotv1.Cache_USE_STALE_HTTP_500,
	"http_502": snapshotv1.Cache_USE_STALE_HTTP_502,
	"http_503": snapshotv1.Cache_USE_STALE_HTTP_503,
	"http_504": snapshotv1.Cache_USE_STALE_HTTP_504,
	"http_403": snapshotv1.Cache_USE_STALE_HTTP_403,
	"http_404": snapshotv1.Cache_USE_STALE_HTTP_404,
	"http_429": snapshotv1.Cache_USE_STALE_HTTP_429,
}

var cacheIgnore = map[string]snapshotv1.Cache_Ignore{
	"x-accel-expires": snapshotv1.Cache_IGNORE_X_ACCEL_EXPIRES,
	"expires":         snapshotv1.Cache_IGNORE_EXPIRES,
	"cache-control":   snapshotv1.Cache_IGNORE_CACHE_CONTROL,
	"set-cookie":      snapshotv1.Cache_IGNORE_SET_COOKIE,
	"vary":            snapshotv1.Cache_IGNORE_VARY,
}

// seconds is a validated duration in whole seconds; 0 when empty.
func seconds(d string) uint32 {
	v, err := time.ParseDuration(d)
	if err != nil {
		return 0 // empty, or reported by model.Validate
	}
	return uint32(v / time.Second)
}

// wasmModule returns the index of module sha, adding it on first use.
func (st *site) wasmModule(sha string) uint32 {
	if i, ok := st.zones.wasm[sha]; ok {
		return i
	}
	i := uint32(len(st.snap.WasmModules))
	st.snap.WasmModules = append(st.snap.WasmModules, &snapshotv1.WasmModule{Sha256: sha})
	st.zones.wasm[sha] = i
	return i
}

// wasmFilter compiles a wasm, waf or externalProcessor policy.
func (st *site) wasmFilter(p *model.Policy) *snapshotv1.WasmFilter {
	size := func(s string) uint64 {
		n, _ := model.ParseSize(s)
		return n
	}
	if e := p.Spec.ExternalProcessor; p.Spec.Type == model.PolicyExternalProcessor && e != nil {
		ui, ok := st.upstreams.resolve(st.c, fmt.Sprintf("policies[%s].spec.externalProcessor.upstream", p.ID), "upstream", e.Upstream)
		if !ok {
			return nil
		}
		attributes := func(l []model.ProcessorAttribute) []*snapshotv1.ExternalProcessor_Attribute {
			var out []*snapshotv1.ExternalProcessor_Attribute
			for _, a := range l {
				out = append(out, &snapshotv1.ExternalProcessor_Attribute{Name: a.Name, Value: a.Value, Number: a.Number})
			}
			return out
		}
		var rules *snapshotv1.ExternalProcessor_MutationRules
		if r := e.MutationRules; r != nil {
			rules = &snapshotv1.ExternalProcessor_MutationRules{
				AllowAllRouting: r.AllowAllRouting, AllowEnvoy: r.AllowEnvoy, DisallowSystem: r.DisallowSystem, DisallowAll: r.DisallowAll,
				AllowExpression: r.AllowExpression, DisallowExpression: r.DisallowExpression, DisallowIsError: r.DisallowIsError,
			}
		}
		bodyMode := func(stream bool) snapshotv1.ExternalProcessor_BodyMode {
			if stream {
				return snapshotv1.ExternalProcessor_BODY_MODE_STREAMED
			}
			return snapshotv1.ExternalProcessor_BODY_MODE_UNSPECIFIED
		}
		var modes []*snapshotv1.ExternalProcessor_Mode
		for _, m := range e.AllowedModes {
			modes = append(modes, &snapshotv1.ExternalProcessor_Mode{
				SkipRequestHeaders: m.SkipRequestHeaders, SkipResponseHeaders: m.SkipResponseHeaders,
				RequestBody: m.RequestBody, ResponseBody: m.ResponseBody,
				RequestBodyMode: bodyMode(m.StreamRequestBody), ResponseBodyMode: bodyMode(m.StreamResponseBody),
				RequestTrailers: m.RequestTrailers, ResponseTrailers: m.ResponseTrailers,
			})
		}
		return &snapshotv1.WasmFilter{
			Name: p.Name, FailOpen: e.FailOpen, TimeoutMs: cmp.Or(millis(e.Timeout), 200),
			RequestBody: e.RequestBody, ResponseBody: e.ResponseBody, MaxBody: size(e.MaxBody),
			External: &snapshotv1.ExternalProcessor{
				Upstream: ui, SkipRequestHeaders: e.SkipRequestHeaders, SkipResponseHeaders: e.SkipResponseHeaders,
				RequestBodyMode: bodyMode(e.StreamRequestBody), ResponseBodyMode: bodyMode(e.StreamResponseBody),
				RequestTrailers: e.RequestTrailers, ResponseTrailers: e.ResponseTrailers, StatusOnError: e.StatusOnError,
				MutationRules: rules, ForwardHeaders: e.ForwardHeaders, WithheldHeaders: e.WithheldHeaders,
				RequestAttributes: attributes(e.RequestAttributes), ResponseAttributes: attributes(e.ResponseAttributes),
				MaxTimeoutMs: millis(e.MaxTimeout), DisableImmediateResponse: e.DisableImmediateResponse,
				AllowModeOverride: e.AllowModeOverride, AllowedModes: modes,
				ForwardMetadata: e.ForwardMetadata, ReceiveMetadata: e.ReceiveMetadata,
			},
		}
	}
	if w := p.Spec.Wasm; p.Spec.Type == model.PolicyWasm && w != nil {
		var env []string
		for _, name := range slices.Sorted(maps.Keys(w.Env)) {
			env = append(env, name+"="+w.Env[name])
		}
		phase := wasmPhase(w.Phase)
		var clusters []*snapshotv1.WasmFilter_Cluster
		for _, name := range slices.Sorted(maps.Keys(w.Upstreams)) {
			at := fmt.Sprintf("policies[%s].spec.wasm.upstreams[%s]", p.ID, name)
			if ui, ok := st.upstreams.resolve(st.c, at, "upstream", w.Upstreams[name]); ok {
				clusters = append(clusters, &snapshotv1.WasmFilter_Cluster{Name: name, Upstream: ui})
			}
		}
		return &snapshotv1.WasmFilter{
			Module: st.wasmModule(w.Module), Name: cmp.Or(w.PluginName, p.Name),
			RootId: w.PluginName, Environment: env, HostEnvironment: w.HostEnv, Phase: phase, FailLate: w.FailLate,
			Configuration: []byte(w.Configuration), VmConfiguration: []byte(w.VMConfiguration),
			FailOpen: w.FailOpen, RequestBody: w.RequestBody, ResponseBody: w.ResponseBody, MaxBody: size(w.MaxBody),
			MaxMemory: size(w.MaxMemory), TimeoutMs: millis(w.Timeout), Clusters: clusters,
		}
	}
	if w := p.Spec.WAF; p.Spec.Type == model.PolicyWAF && w != nil {
		var denial *snapshotv1.WasmDenial
		if d := w.Denial; d != nil {
			denial = &snapshotv1.WasmDenial{Status: d.Status, ContentType: cmp.Or(d.ContentType, "text/plain"), Body: []byte(d.Body)}
		}
		return &snapshotv1.WasmFilter{
			Denial: denial,
			Module: st.wasmModule(w.Module), Name: p.Name, Configuration: corazaConfig(w),
			FailOpen: w.FailOpen, RequestBody: w.RequestBody, MaxBody: size(w.MaxBody), Phase: wasmPhase(w.Phase),
		}
	}
	return nil
}

func wasmPhase(p string) snapshotv1.WasmFilter_Phase {
	switch p {
	case model.WasmAuthn:
		return snapshotv1.WasmFilter_PHASE_AUTHN
	case model.WasmAuthz:
		return snapshotv1.WasmFilter_PHASE_AUTHZ
	}
	return snapshotv1.WasmFilter_PHASE_UNSPECIFIED
}

// wafExceptionID is the first rule ID of the path exceptions.
const wafExceptionID = 9_990_000

// corazaConfig is the coraza-proxy-wasm plugin configuration of w: the
// recommended settings, the mode, the Core Rule Set with its paranoia
// level and threshold, then the exceptions and rules.
func corazaConfig(w *model.WAFPolicy) []byte {
	engine := "DetectionOnly"
	if w.Mode == model.WAFBlock {
		engine = "On"
	}
	body := "Off"
	if w.RequestBody {
		body = "On"
	}
	d := []string{
		"Include @recommended-conf",
		"SecRuleEngine " + engine,
		"SecRequestBodyAccess " + body,
		// Response bodies are not given to filters.
		"SecResponseBodyAccess Off",
	}
	// Exceptions under a path turn the rule off before it runs.
	for i, e := range w.Exceptions {
		if e.Path != "" {
			d = append(d, fmt.Sprintf(`SecRule REQUEST_FILENAME "@beginsWith %s" "id:%d,phase:1,pass,nolog,ctl:ruleRemoveById=%d"`, e.Path, wafExceptionID+i, e.Rule))
		}
	}
	if !w.NoCRS {
		d = append(d, "Include @crs-setup-conf")
		if w.Paranoia > 0 {
			d = append(d, fmt.Sprintf(`SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"`, w.Paranoia))
		}
		if w.AnomalyThreshold > 0 {
			d = append(d, fmt.Sprintf(`SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d"`, w.AnomalyThreshold))
		}
		d = append(d, "Include @owasp_crs/*.conf")
	}
	d = append(d, w.Rules...)
	for _, e := range w.Exceptions {
		if e.Path == "" {
			d = append(d, fmt.Sprintf("SecRuleRemoveById %d", e.Rule))
		}
	}
	b, _ := json.Marshal(map[string]any{
		"directives_map":     map[string][]string{"default": d},
		"default_directives": "default",
	})
	return b
}

// accessSettings adds the route's satisfy, auth_delay and limit_except to
// its access.
func (st *site) accessSettings(r *model.Route, out *snapshotv1.Route, h model.HTTPSettings) {
	add := func(a *snapshotv1.Access) {
		a.SatisfyAny = h.SatisfyAny != nil && *h.SatisfyAny
		a.AuthDelayMs = millis(h.AuthDelay)
	}
	if l := r.Spec.LimitExcept; l != nil {
		at := fmt.Sprintf("routes[%s].spec.limitExcept.policies", r.ID)
		pols := st.resolvePolicies(at, l.Policies)
		for i, p := range pols {
			switch p.Spec.Type {
			case model.PolicyIPAccess, model.PolicyBasicAuth, model.PolicyJWT, model.PolicyOIDC, model.PolicyForwardAuth, model.PolicyGlobalRateLimit,
				model.PolicyAuthorization, model.PolicyRateLimit, model.PolicyConnLimit, model.PolicyWasm, model.PolicyWAF, model.PolicyExternalProcessor:
			default:
				st.c.add(fmt.Sprintf("%s[%d]", at, i), "%s policy %q does not apply inside limitExcept", p.Spec.Type, p.ID)
			}
		}
		inner := st.effective(pols).access
		if inner == nil {
			inner = &snapshotv1.Access{}
		}
		add(inner)
		if out.Access == nil {
			out.Access = &snapshotv1.Access{}
		}
		methods := make([]string, len(l.Methods))
		for i, m := range l.Methods {
			methods[i] = strings.ToUpper(m)
		}
		out.Access.LimitExcept = &snapshotv1.LimitExcept{Methods: methods, Access: inner}
	}
	if out.Access != nil {
		add(out.Access)
	}
}

func jwtRules(j *model.JWTPolicy) []*snapshotv1.JwtRule {
	var out []*snapshotv1.JwtRule
	for _, r := range j.Rules {
		o := &snapshotv1.JwtRule{
			Jwt: &snapshotv1.Jwt{
				Realm: j.Realm, Jwks: []byte(r.JWKS), JwksUrl: r.JWKSURL, KeyCacheS: seconds(r.KeyCache),
				Issuer: r.Issuer, Audiences: r.Audiences, LeewayS: seconds(r.Leeway),
			},
			Params: r.Params, Cookies: r.Cookies, Required: r.Required, Forward: r.Forward,
			PayloadHeader: r.PayloadHeader, SpaceDelimitedClaims: r.SpaceDelimitedClaims,
		}
		for _, h := range r.Headers {
			o.Headers = append(o.Headers, &snapshotv1.JwtHeaderPlace{Name: h.Name, Prefix: h.Prefix})
		}
		for _, h := range r.ClaimHeaders {
			o.ClaimHeaders = append(o.ClaimHeaders, &snapshotv1.JwtClaimHeader{Header: h.Header, Claim: h.Claim})
		}
		out = append(out, o)
	}
	return out
}
