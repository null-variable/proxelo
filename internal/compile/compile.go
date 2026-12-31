// Package compile turns user resources into the snapshot served by proxies.
//
// The compiler is where references between resources are resolved and
// checked. It skips disabled resources and orders everything by ID so the
// same resources always produce the same snapshot bytes and hash.
package compile

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	snapshotv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/snapshot/v1"
	"google.golang.org/protobuf/proto"

	"github.com/null-variable/proxelo/internal/model"
)

// Compile resolves IDs to indexes and returns a snapshot with its hash set.
// All errors found are returned together, with paths such as
// "routes[rt_x].spec.action.proxy.upstream".
func Compile(cfg model.Config, revision uint64) (*snapshotv1.Snapshot, error) {
	c := compiler{}
	snap := c.compile(cfg, revision)
	if err := c.errs.Err(); err != nil {
		return nil, err
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(snap)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	snap.Hash = sum[:]
	return snap, nil
}

type compiler struct {
	errs model.FieldErrors
}

func (c *compiler) add(path, format string, args ...any) {
	c.errs = append(c.errs, model.FieldError{Path: path, Message: fmt.Sprintf(format, args...)})
}

// index holds the enabled resources of one kind in snapshot order and
// remembers which IDs exist but are disabled.
type index[T model.Resource] struct {
	items    []T
	pos      map[string]uint32
	disabled map[string]bool
}

func newIndex[T model.Resource](c *compiler, kind string, all []T) index[T] {
	ix := index[T]{pos: map[string]uint32{}, disabled: map[string]bool{}}
	seen := map[string]bool{}
	for _, r := range all {
		m := r.Common()
		if seen[m.ID] {
			c.add(fmt.Sprintf("%s[%s]", kind, m.ID), "duplicate id")
			continue
		}
		seen[m.ID] = true
		if errs := model.Validate(r); len(errs) > 0 {
			c.errs = append(c.errs, errs.Prefixed(fmt.Sprintf("%s[%s]", kind, m.ID))...)
		}
		if !m.IsEnabled() {
			ix.disabled[m.ID] = true
			continue
		}
		ix.items = append(ix.items, r)
	}
	slices.SortFunc(ix.items, func(a, b T) int { return cmp.Compare(a.Common().ID, b.Common().ID) })
	for i, r := range ix.items {
		ix.pos[r.Common().ID] = uint32(i)
	}
	return ix
}

// resolve returns the index of id. A reference to a missing or disabled
// resource is an error.
func (ix index[T]) resolve(c *compiler, path, kind, id string) (uint32, bool) {
	if i, ok := ix.pos[id]; ok {
		return i, true
	}
	if ix.disabled[id] {
		c.add(path, "%s %q is disabled", kind, id)
	} else {
		c.add(path, "unknown %s %q", kind, id)
	}
	return 0, false
}

func (c *compiler) compile(cfg model.Config, revision uint64) *snapshotv1.Snapshot {
	listeners := newIndex(c, "listeners", cfg.Listeners)
	sites := newIndex(c, "sites", cfg.Sites)
	routes := newIndex(c, "routes", cfg.Routes)
	upstreams := newIndex(c, "upstreams", cfg.Upstreams)
	certs := newIndex(c, "certificates", cfg.Certificates)
	policies := newIndex(c, "policies", cfg.Policies)
	checkLogBuffers(c, policies)

	snap := &snapshotv1.Snapshot{Revision: revision}
	snap.Lookups = c.lookups(newIndex(c, "lookups", cfg.Lookups))

	// Certificates not issued yet (ACME) have no chain and are left out;
	// references to them are dropped until they are.
	certPos := map[string]uint32{}
	for _, ct := range certs.items {
		if ct.Spec.ChainPEM == "" || ct.Spec.KeyPEM == "" {
			continue
		}
		certPos[ct.ID] = uint32(len(snap.Certificates))
		ocsp, _ := base64.StdEncoding.DecodeString(ct.Spec.OCSPResponse)
		snap.Certificates = append(snap.Certificates, &snapshotv1.Certificate{
			Id: ct.ID, ChainPem: ct.Spec.ChainPEM, KeyPem: ct.Spec.KeyPEM, OcspResponse: ocsp,
			KeyPasswords: ct.Spec.KeyPasswords,
		})
	}
	cert := func(path, id string) (uint32, bool) {
		if _, ok := certs.resolve(c, path, "certificate", id); !ok {
			return 0, false
		}
		i, ok := certPos[id]
		return i, ok
	}

	for _, l := range listeners.items {
		base := fmt.Sprintf("listeners[%s].spec", l.ID)
		out := &snapshotv1.Listener{Id: l.ID, Address: l.Spec.Address, Nodes: l.Spec.Nodes, ReusePort: l.Spec.ReusePort, Backlog: l.Spec.Backlog, Socket: socketBuffers(l.Spec.Socket), Http2: l.Spec.HTTP2, Http2MaxConcurrentStreams: l.Spec.HTTP2MaxStreams, Http3: l.Spec.HTTP3,
			ProxyProtocol: l.Spec.ProxyProtocol, SoKeepalive: soKeepalive(l.Spec.SoKeepalive), DualStack: l.Spec.DualStack,
			FastOpen: l.Spec.FastOpen, Deferred: l.Spec.Deferred, Multipath: l.Spec.Multipath}
		out.Head = requestHead(l.Spec.RequestHead)
		out.Quic = quic(l.Spec.QUIC)
		if id := l.Spec.DefaultSite; id != "" {
			if i, ok := sites.resolve(c, base+".defaultSite", "site", id); ok {
				out.DefaultSite = proto.Uint32(i)
			}
		}
		if t := l.Spec.TLS; t != nil {
			out.Tls = listenerTLS(t)
			if id := t.DefaultCertificate; id != "" {
				if i, ok := cert(base+".tls.defaultCertificate", id); ok {
					out.Tls.DefaultCertificate = proto.Uint32(i)
				}
			}
		}
		snap.Listeners = append(snap.Listeners, out)
	}
	logs := map[logKey]uint32{}
	zs := zones{rate: map[string]uint32{}, conn: map[string]uint32{}, bandwidth: map[string]uint32{}, admission: map[string]uint32{}, cache: map[string]uint32{}, wasm: map[string]uint32{}}

	// Hostnames must be unique per listener, as nginx server_name selection
	// would otherwise depend on declaration order.
	type hostKey struct {
		listener uint32
		kind     model.HostMatchType
		host     string
	}
	hostOwner := map[hostKey]string{}
	workloadSites := map[string]bool{}
	for _, l := range listeners.items {
		workloadSites[l.Spec.WorkloadSite] = true
	}

	for _, s := range sites.items {
		base := fmt.Sprintf("sites[%s].spec", s.ID)
		out := &snapshotv1.Site{Id: s.ID}
		for i, id := range s.Spec.Listeners {
			// A disabled listener drops out of the site like a commented-out listen.
			if listeners.disabled[id] {
				continue
			}
			if li, ok := listeners.resolve(c, fmt.Sprintf("%s.listeners[%d]", base, i), "listener", id); ok {
				out.Listeners = append(out.Listeners, li)
			}
		}
		for i, h := range s.Spec.Hostnames {
			for _, li := range out.Listeners {
				k := hostKey{li, h.Type, h.Value}
				if other, dup := hostOwner[k]; dup && other != s.ID {
					c.add(fmt.Sprintf("%s.hostnames[%d]", base, i), "%q is already served by site %q on listener %q",
						h.Value, other, listeners.items[li].ID)
				}
				hostOwner[k] = s.ID
			}
			if kind, ok := hostKinds[h.Type]; ok {
				out.Hostnames = append(out.Hostnames, &snapshotv1.HostMatch{Kind: kind, Value: h.Value})
			}
		}
		for i, id := range s.Spec.Certificates {
			if ci, ok := cert(fmt.Sprintf("%s.certificates[%d]", base, i), id); ok {
				out.Certificates = append(out.Certificates, ci)
			}
		}
		out.Destinations = s.Spec.Destinations
		out.SourceNamespace = s.Spec.SourceNamespace
		out.Head = requestHead(s.Spec.RequestHead)
		out.LocalReplies = localReplies(s.Spec.LocalReplies)
		out.IstioMetrics = istioMetrics(s.Spec.IstioMetrics)
		out.EnvoyFailureStatus = s.Spec.EnvoyFailureStatus
		if p := s.Spec.ProxyStatus; p != nil {
			out.ProxyStatus = &snapshotv1.ProxyStatus{Name: p.Name, NoDetails: p.NoDetails, NoFlags: p.NoFlags,
				RecommendedStatus: p.RecommendedStatus}
		}
		if len(s.Spec.Destinations) == 0 && !workloadSites[s.ID] {
			if len(s.Spec.ConnectionPolicies) > 0 {
				c.add(base+".connectionPolicies", "requires destinations, or a listener with this workloadSite")
			}
			if s.Spec.RequestHead != nil {
				c.add(base+".requestHead", "requires destinations, or a listener with this workloadSite")
			}
		}
		if len(s.Spec.Destinations) > 0 {
			for i, id := range s.Spec.Listeners {
				if li, ok := listeners.pos[id]; ok && !listeners.items[li].Spec.ProxyProtocol {
					c.add(fmt.Sprintf("%s.listeners[%d]", base, i), "destinations need a listener with proxyProtocol")
				}
			}
		}
		out.RedirectHttps = s.Spec.RedirectHTTPToHTTPS
		out.RejectHandshake = s.Spec.RejectHandshake
		out.BodyEarlyRead = s.Spec.BodyEarlyRead
		st := &site{
			c: c, out: out, routes: routes, upstreams: upstreams, policies: policies,
			snap: snap, logs: logs, zones: zs,
			named: map[string]uint32{}, placed: map[string]string{},
		}
		for i, id := range s.Spec.ConnectionPolicies {
			at := fmt.Sprintf("%s.connectionPolicies[%d]", base, i)
			pi, ok := policies.resolve(c, at, "policy", id)
			if !ok {
				continue
			}
			switch p := policies.items[pi]; p.Spec.Type {
			case model.PolicyRateLimit:
				if zi, ok := st.rateZone(p); ok && !slices.Contains(out.ConnRateLimits, zi) {
					out.ConnRateLimits = append(out.ConnRateLimits, zi)
				}
			case model.PolicyConnLimit:
				if zi, ok := st.connZone(p); ok && !slices.Contains(out.ConnLimits, zi) {
					out.ConnLimits = append(out.ConnLimits, zi)
				}
			case model.PolicyAuthorization:
				if z := p.Spec.Authorization; z != nil {
					out.ConnAuthorizations = append(out.ConnAuthorizations, &snapshotv1.Authorization{Deny: z.Deny, Allow: z.Allow})
				}
			case model.PolicyAccessLog:
				if li, ok := st.connectionLog(at, p); ok {
					out.ConnAccessLogs = append(out.ConnAccessLogs, li)
				}
			default:
				c.add(at, "%s policy %q does not apply to connections", p.Spec.Type, id)
			}
		}
		st.sitePolicies = st.resolvePolicies(base+".policies", s.Spec.Policies)
		for i, p := range st.resolvePolicies(base+".preRouting", s.Spec.PreRouting) {
			if p.Spec.Type != model.PolicyForwardAuth {
				c.add(fmt.Sprintf("%s.preRouting[%d]", base, i), "%s policy %q does not apply before routing; use forwardAuth", p.Spec.Type, p.ID)
				continue
			}
			if f := p.Spec.ForwardAuth; f != nil && len(f.Sets) > 0 {
				c.add(fmt.Sprintf("%s.preRouting[%d]", base, i), "policy %q has sets, which do not apply before routing", p.ID)
				continue
			}
			if f := st.forwardAuth(p); f != nil {
				out.ForwardAuths = append(out.ForwardAuths, f)
			}
		}
		eff := st.effective(st.sitePolicies)
		out.ResponseHeaders, out.ResponseTrailers = eff.response, eff.trailers
		out.AccessLog, out.Tracer = eff.log, eff.tracer
		for i, p := range st.resolvePolicies(base+".moreAccessLogs", s.Spec.MoreAccessLogs) {
			l := p.Spec.AccessLog
			if p.Spec.Type != model.PolicyAccessLog || l == nil {
				c.add(fmt.Sprintf("%s.moreAccessLogs[%d]", base, i), "%s policy %q is not an accessLog", p.Spec.Type, p.ID)
				continue
			}
			if l.Enabled == nil || *l.Enabled {
				out.MoreAccessLogs = append(out.MoreAccessLogs, st.accessLog(l))
			}
		}
		out.RealIp = realIP(st.sitePolicies)
		out.Compression = compression(st.sitePolicies)
		out.Filters = filters(st.sitePolicies)
		out.Rewrites = st.rewrites(base+".rewrite", s.Spec.Rewrite, nil)
		if r := s.Spec.Return; r != nil {
			out.Return = &snapshotv1.ReturnAction{Status: r.Status, Text: r.Text}
		}
		out.ErrorPages = st.errorPages(base+".errorPages", s.Spec.ErrorPages)
		siteHTTP := s.Spec.HTTP.Merge(model.HTTPSettings{})
		out.Http = httpSettings(siteHTTP)
		st.http = siteHTTP
		out.PostAction = st.postAction(siteHTTP.PostAction)
		out.Routes = st.level(base+".routes", "", s.Spec.Routes, out.ErrorPages, nil, st.sitePolicies, siteHTTP)
		snap.Sites = append(snap.Sites, out)
	}

	for _, u := range upstreams.items {
		sp := u.Spec
		out := &snapshotv1.Upstream{
			Id:                 u.ID,
			Balancing:          snapshotv1.Upstream_BALANCING_ROUND_ROBIN,
			KeepaliveIdle:      sp.Keepalive.Idle,
			KeepaliveTimeoutMs: millis(sp.Keepalive.Timeout),
			KeepaliveRequests:  sp.Keepalive.MaxRequests,
			// nginx proxy_pass http://<upstream name> sends the name as Host.
			Host: upstreamHost(u),
			// nginx defaults: max_fails=1 fail_timeout=10s.
			MaxFails:      1,
			FailTimeoutMs: 10_000,
		}
		if b, ok := balancing[sp.Balancing.Algorithm]; ok {
			out.Balancing = b
		}
		out.HashKey = sp.Balancing.Key
		if sp.Balancing.Algorithm == model.LeastTime {
			out.LeastTime = &snapshotv1.LeastTime{
				Metric:   timeMetric[sp.Balancing.Metric],
				Inflight: sp.Balancing.Inflight,
			}
		}
		out.KeepaliveTimeMs = millis(sp.Keepalive.MaxAge)
		out.QueueSize = sp.Queue.Size
		out.QueueTimeoutMs = millis(sp.Queue.Timeout)
		if t := sp.TLS; t != nil {
			out.Tls = &snapshotv1.UpstreamTls{
				ServerName:     t.ServerName,
				Sni:            t.SNI,
				Verify:         t.Verify,
				Ca:             t.CA,
				Depth:          t.Depth,
				MinVersion:     tlsVersions[t.MinVersion],
				MaxVersion:     tlsVersions[t.MaxVersion],
				Ciphers:        t.Ciphers,
				Ciphersuites:   t.Ciphersuites,
				Crl:            t.CRL,
				NoSessionReuse: t.NoSessionReuse,
				Alpn:           t.ALPN,
				ConfCommands:   confCommands(t.ConfCommands),
				VerifyDnsNames: t.VerifyDNSNames,
				VerifyUris:     t.VerifyURIs,
			}
			if id := t.Certificate; id != "" {
				if i, ok := cert(fmt.Sprintf("upstreams[%s].spec.tls.certificate", u.ID), id); ok {
					out.Tls.Certificate = proto.Uint32(i)
				}
			}
		}
		if h := sp.HealthCheck; h != nil {
			hc := &snapshotv1.HealthCheck{
				Kind:       snapshotv1.HealthCheck_KIND_HTTP,
				IntervalMs: millis(h.Interval),
				TimeoutMs:  millis(h.Timeout),
				Fails:      h.Fails,
				Passes:     h.Passes,
				Path:       h.Path,
				Host:       h.Host,
				Body:       h.Body,
				Port:       h.Port,
			}
			if h.Type == model.HealthTCP {
				hc.Kind = snapshotv1.HealthCheck_KIND_TCP
			}
			if hc.Host == "" {
				hc.Host = upstreamHost(u)
			}
			for _, st := range h.Statuses {
				from, to, _ := model.ParseStatusRange(st)
				hc.Statuses = append(hc.Statuses, &snapshotv1.StatusRange{From: from, To: to})
			}
			out.HealthCheck = hc
		}
		if st := sp.Sticky; st != nil {
			out.Sticky = &snapshotv1.Sticky{
				Kind:     snapshotv1.Sticky_KIND_COOKIE,
				Cookie:   st.Cookie,
				MaxAgeS:  millis(st.MaxAge) / 1000,
				Path:     st.Path,
				Domain:   st.Domain,
				HttpOnly: st.HTTPOnly,
				Secure:   st.Secure,
				SameSite: st.SameSite,
				Route:    st.Route,
			}
			switch st.Type {
			case model.StickyRoute:
				out.Sticky.Kind = snapshotv1.Sticky_KIND_ROUTE
			case model.StickyLearn:
				zone, _ := model.ParseSize(st.Zone)
				out.Sticky = &snapshotv1.Sticky{
					Kind:             snapshotv1.Sticky_KIND_LEARN,
					Lookup:           st.Lookup,
					Create:           st.Create,
					TimeoutMs:        cmp.Or(millis(st.Timeout), 600_000),
					LearnAfterHeader: st.Header,
					MaxSessions:      model.StickySessions(zone),
				}
			}
		}
		if m := sp.PassiveHealth.MaxFails; m != nil {
			out.MaxFails = *m
		}
		if c := sp.CircuitBreaker; c != nil {
			out.CircuitBreaker = &snapshotv1.CircuitBreaker{MaxRequests: c.MaxRequests, MaxRetries: c.MaxRetries, MaxConnections: c.MaxConnections}
			if b := c.RetryBudget; b != nil {
				out.CircuitBreaker.RetryBudgetPercent = b.Percent
				out.CircuitBreaker.MinRetryConcurrency = b.MinConcurrency
			}
			if a := c.Adaptive; a != nil {
				out.CircuitBreaker.Adaptive = &snapshotv1.AdaptiveConcurrency{
					IntervalMs: millis(a.Interval), MinRttWindowMs: millis(a.MinRTTWindow), Percentile: a.Percentile,
					MinLimit: a.MinLimit, MaxLimit: a.MaxLimit, TolerancePercent: a.TolerancePercent,
					FixedMinRttMs: millis(a.FixedMinRTT), Status: a.Status,
				}
			}
		}
		if o := sp.OutlierDetection; o != nil {
			out.OutlierDetection = &snapshotv1.OutlierDetection{
				ConsecutiveErrors: o.ConsecutiveErrors, ConsecutiveGatewayErrors: o.ConsecutiveGatewayErrors,
				BaseEjectionMs: millis(o.BaseEjectionTime), MaxEjectionMs: millis(o.MaxEjectionTime),
				MaxEjectionPercent: o.MaxEjectionPercent, IntervalMs: millis(o.Interval),
			}
			if r := o.SuccessRate; r != nil {
				f, _ := model.StdevMillis(r.StdevFactor)
				out.OutlierDetection.SuccessRate = &snapshotv1.OutlierSuccessRate{
					MinimumHosts: r.MinimumHosts, RequestVolume: r.RequestVolume, StdevFactor: f,
				}
			}
			if f := o.FailurePercentage; f != nil {
				out.OutlierDetection.FailurePercentage = &snapshotv1.OutlierFailurePercentage{
					Threshold: f.Threshold, MinimumHosts: f.MinimumHosts, RequestVolume: f.RequestVolume,
				}
			}
		}
		if v := millis(sp.PassiveHealth.FailTimeout); v != 0 {
			out.FailTimeoutMs = v
		}
		for _, t := range sp.Targets {
			w := t.Weight
			if w == 0 {
				w = 1
			}
			out.Targets = append(out.Targets, &snapshotv1.Target{
				Address: t.Address, Weight: w, Backup: t.Backup, Down: t.Down, MaxConns: t.MaxConns,
				SlowStartMs: millis(t.SlowStart), Resolve: t.Resolve,
				ResolveIntervalMs: millis(t.ResolveInterval), Route: t.Route, Zone: t.Zone, Service: t.Service,
			})
		}
		out.Discovered = sp.Discovery != nil
		if d := sp.Discovery; d != nil && d.Provider == model.DiscoveryKubernetes && len(d.Selector) > 0 {
			out.DiscoveredService = d.Selector[0]
		}
		out.PreferZone = sp.PreferZone
		if l := sp.LocalityFailover; l != nil {
			out.LocalityFailover = &snapshotv1.LocalityFailover{Regions: l.Regions, Failover: l.Failover}
		}
		if w := sp.Warmup; w != nil {
			out.Warmup = &snapshotv1.Warmup{DurationMs: millis(w.Duration), Aggression: w.Aggression, MinPercent: w.MinPercent}
		}
		if k := sp.TCPKeepalive; k != nil {
			out.TcpKeepalive = &snapshotv1.UpstreamKeepalive{TimeS: seconds(k.Time), IntervalS: seconds(k.Interval), Probes: k.Probes}
		}
		out.ProxyProtocol = sp.ProxyProtocol
		out.Dynamic, out.SystemResolver = sp.Dynamic, sp.SystemResolver
		out.Resolver = resolverIR(sp.Resolver)
		snap.Upstreams = append(snap.Upstreams, out)
	}
	// TCP addresses: a listener, TCP stream and mail server each need
	// theirs on the nodes they run on. UDP streams bind separately.
	tcp := &bound{c: c}
	for _, l := range listeners.items {
		tcp.claim(fmt.Sprintf("listeners[%s].spec.address", l.ID), "listener "+l.ID, l.Spec.Address, l.Spec.Nodes)
	}
	udp := &bound{c: c}
	streamIx := newIndex(c, "streams", cfg.Streams)
	streams := streamIx.items
	for _, st := range streams {
		b := tcp
		if st.Spec.Protocol == model.StreamUDP {
			b = udp
		}
		if st.Spec.Address != "" {
			b.claim(fmt.Sprintf("streams[%s].spec.address", st.ID), "stream "+st.ID, st.Spec.Address, st.Spec.Nodes)
		}
	}
	(&site{c: c, upstreams: upstreams, policies: policies, snap: snap, logs: logs, zones: zs}).
		streams(streams, cert)
	workloadStreams := map[string]bool{}
	for _, l := range listeners.items {
		workloadStreams[l.Spec.WorkloadStream] = true
	}
	for _, st := range streams {
		// Routes by destination are for a listener's destinationStream.
		meshed := len(st.Spec.Routes) > 0 && !slices.ContainsFunc(st.Spec.Routes, func(r model.StreamRoute) bool { return len(r.Destinations) == 0 })
		if st.Spec.Address == "" && st.Spec.Protocol != model.StreamUDP && !st.Spec.SSLPreread && !meshed && !workloadStreams[st.ID] {
			c.add(fmt.Sprintf("streams[%s].spec.address", st.ID), "is required unless a tcp stream serves a listener's passthrough, with sslPreread, its destinationStream, with destinations on every route, or its workloadStream")
		}
	}
	// Streams compile in index order, so an index is also their position.
	for i, l := range listeners.items {
		if id := l.Spec.DestinationStream; id != "" {
			path := fmt.Sprintf("listeners[%s].spec.destinationStream", l.ID)
			if si, ok := streamIx.resolve(c, path, "stream", id); ok {
				if streams[si].Spec.Protocol == model.StreamUDP {
					c.add(path, "stream %q must be tcp", id)
				} else {
					snap.Listeners[i].DestinationStream = proto.Uint32(si)
				}
			}
		}
		snap.Listeners[i].Waypoint = l.Spec.Waypoint
		if id := l.Spec.WorkloadSite; id != "" {
			if si, ok := sites.resolve(c, fmt.Sprintf("listeners[%s].spec.workloadSite", l.ID), "site", id); ok {
				snap.Listeners[i].WorkloadSite = proto.Uint32(si)
			}
		}
		if id := l.Spec.WorkloadStream; id != "" {
			path := fmt.Sprintf("listeners[%s].spec.workloadStream", l.ID)
			if si, ok := streamIx.resolve(c, path, "stream", id); ok {
				if streams[si].Spec.Protocol == model.StreamUDP {
					c.add(path, "stream %q must be tcp", id)
				} else {
					snap.Listeners[i].WorkloadStream = proto.Uint32(si)
				}
			}
		}
		id := l.Spec.Passthrough
		if id == "" {
			continue
		}
		path := fmt.Sprintf("listeners[%s].spec.passthrough", l.ID)
		si, ok := streamIx.resolve(c, path, "stream", id)
		if !ok {
			continue
		}
		if st := streams[si]; st.Spec.Protocol == model.StreamUDP || !st.Spec.SSLPreread {
			c.add(path, "stream %q must be tcp with sslPreread", id)
			continue
		}
		snap.Listeners[i].Passthrough = proto.Uint32(si)
	}
	mails := newIndex(c, "mails", cfg.Mails).items
	for _, m := range mails {
		tcp.claim(fmt.Sprintf("mails[%s].spec.address", m.ID), "mail "+m.ID, m.Spec.Address, m.Spec.Nodes)
	}
	snap.Mails = c.mails(mails, cert)
	// set may overwrite a lookup (map, geo, ...), as in nginx; such a name
	// stays a lookup instead of becoming a set variable.
	snap.Variables = slices.DeleteFunc(snap.Variables, func(v string) bool {
		return slices.ContainsFunc(snap.Lookups, func(l *snapshotv1.Lookup) bool { return l.Name == v })
	})
	return snap
}

var tlsVersions = map[string]snapshotv1.ListenerTls_Version{
	"":    snapshotv1.ListenerTls_VERSION_UNSPECIFIED,
	"1.0": snapshotv1.ListenerTls_VERSION_TLS1_0,
	"1.1": snapshotv1.ListenerTls_VERSION_TLS1_1,
	"1.2": snapshotv1.ListenerTls_VERSION_TLS1_2,
	"1.3": snapshotv1.ListenerTls_VERSION_TLS1_3,
}

func confCommands(list []model.ConfCommand) []*snapshotv1.ConfCommand {
	var out []*snapshotv1.ConfCommand
	for _, c := range list {
		out = append(out, &snapshotv1.ConfCommand{Name: c.Name, Value: c.Value})
	}
	return out
}

func listenerTLS(t *model.ListenerTLS) *snapshotv1.ListenerTls {
	out := &snapshotv1.ListenerTls{
		MinVersion:             tlsVersions[t.MinVersion],
		MaxVersion:             tlsVersions[t.MaxVersion],
		Ciphers:                t.Ciphers,
		Ciphersuites:           t.Ciphersuites,
		PreferServerCiphers:    t.PreferServerCiphers,
		Groups:                 t.Groups,
		NoSessionTickets:       t.NoSessionTickets,
		SessionCacheSize:       t.SessionCacheSize,
		DhParams:               t.DHParams,
		SessionTimeoutS:        seconds(t.SessionTimeout),
		ConfCommands:           confCommands(t.ConfCommands),
		CertificateCompression: t.CertificateCompression,
		EarlyData:              t.EarlyData,
		EchKeys:                slices.Clone(t.ECHKeys),
		SessionCacheName:       t.SessionCacheName,
		SeparateNames:          slices.Clone(t.SeparateNames),
	}
	if s := t.Stapling; s != nil {
		out.Stapling = &snapshotv1.Stapling{Responder: s.Responder, Verify: s.Verify, Trusted: s.Trusted}
	}
	for _, k := range t.SessionTicketKeys {
		// Validation checked the encoding and size.
		b, _ := base64.StdEncoding.DecodeString(k)
		out.SessionTicketKeys = append(out.SessionTicketKeys, b)
	}
	if a := t.ClientAuth; a != nil {
		out.ClientAuth = &snapshotv1.ClientAuth{Mode: clientAuthModes[a.Mode], Ca: a.CA, Trusted: a.Trusted, Depth: a.Depth, Crl: a.CRL, Reject: a.Reject}
		if o := a.OCSP; o != nil {
			out.ClientAuth.Ocsp = &snapshotv1.ClientOcsp{Leaf: o.Leaf, Responder: o.Responder, Cache: o.Cache, CacheSize: o.CacheSize}
		}
	}
	return out
}

var clientAuthModes = map[model.ClientAuthMode]snapshotv1.ClientAuth_Mode{
	model.ClientAuthRequire:      snapshotv1.ClientAuth_MODE_REQUIRE,
	model.ClientAuthOptional:     snapshotv1.ClientAuth_MODE_OPTIONAL,
	model.ClientAuthOptionalNoCA: snapshotv1.ClientAuth_MODE_OPTIONAL_NO_CA,
}

// millis converts a validated duration; empty is 0.
var balancing = map[model.Algorithm]snapshotv1.Upstream_Balancing{
	model.RoundRobin:     snapshotv1.Upstream_BALANCING_ROUND_ROBIN,
	model.LeastConn:      snapshotv1.Upstream_BALANCING_LEAST_CONN,
	model.IPHash:         snapshotv1.Upstream_BALANCING_IP_HASH,
	model.Hash:           snapshotv1.Upstream_BALANCING_HASH,
	model.HashConsistent: snapshotv1.Upstream_BALANCING_HASH_CONSISTENT,
	model.Random:         snapshotv1.Upstream_BALANCING_RANDOM,
	model.RandomTwo:      snapshotv1.Upstream_BALANCING_RANDOM_TWO,
	model.LeastTime:      snapshotv1.Upstream_BALANCING_LEAST_TIME,
}

// timeMetric maps least_time metrics; header and first_byte are both the
// response's first byte, the default.
var timeMetric = map[model.TimeMetric]snapshotv1.LeastTime_Metric{
	model.MetricLastByte: snapshotv1.LeastTime_METRIC_LAST_BYTE,
	model.MetricConnect:  snapshotv1.LeastTime_METRIC_CONNECT,
}

// leastTimeIn reports a least_time metric the upstream's user does not
// measure: streams have no header, HTTP no first_byte or connect.
func leastTimeIn(c *compiler, path string, u *model.Upstream, stream bool) {
	b := u.Spec.Balancing
	if b.Algorithm != model.LeastTime {
		return
	}
	switch {
	case stream && b.Metric == model.MetricHeader:
		c.add(path, "upstream %q measures header, which streams do not have", u.ID)
	case !stream && (b.Metric == model.MetricFirstByte || b.Metric == model.MetricConnect):
		c.add(path, "upstream %q measures %s, which HTTP routes do not use", u.ID, b.Metric)
	}
}

// requestHead is the snapshot form of a listener's head settings; nil
// for nginx's defaults.
// earlyHeaders keeps the order of the changes.
func earlyHeaders(all []model.HeaderOps) []*snapshotv1.HeaderOps {
	var out []*snapshotv1.HeaderOps
	for _, o := range all {
		h := newHeaderSet()
		h.apply(o)
		out = append(out, h.ops())
	}
	return out
}

func http2Settings(h *model.HTTP2Settings) *snapshotv1.Http2Settings {
	if h == nil {
		return nil
	}
	return &snapshotv1.Http2Settings{
		MaxConcurrentStreams: h.MaxConcurrentStreams,
		StreamWindow:         h.StreamWindow,
		ConnectionWindow:     h.ConnectionWindow,
		PingIntervalMs:       millis(h.PingInterval),
		PingTimeoutMs:        millis(h.PingTimeout),
	}
}

func requestHead(h *model.RequestHead) *snapshotv1.RequestHead {
	if h == nil {
		return nil
	}
	return &snapshotv1.RequestHead{
		BufferSize:               uint32(size(h.BufferSize)),
		MaxSize:                  uint32(size(h.MaxSize)),
		LineSize:                 uint32(size(h.LineSize)),
		MaxHeaders:               h.MaxHeaders,
		TimeoutMs:                millis(h.Timeout),
		Underscores:              h.Underscores,
		TokenNames:               h.TokenNames,
		NormalizePath:            h.NormalizePath,
		MergeTargetSlashes:       h.MergeTargetSlashes,
		UnescapeSlashes:          h.EscapedSlashes == "decode" || h.EscapedSlashes == "redirect",
		RedirectUnescapedSlashes: h.EscapedSlashes == "redirect",
		RejectEscapedSlashes:     h.EscapedSlashes == "reject",
		GenerateRequestId:        h.GenerateRequestID,
		DropForwardedClientCert:  h.DropForwardedClientCert,
		KeepClientCertExpr:       h.KeepClientCertExpr,
		ForwardedClientCertBy:    h.ForwardedClientCertBy,
		Scheme:                   h.Scheme,
		EarlyHeaders:             earlyHeaders(h.EarlyHeaders),
		AllowChunkedLength:       h.AllowChunkedLength,
		RefusedUpgrades:          h.RefusedUpgrades,
		ForwardExpect:            h.ForwardExpect,
		HttpsPorts:               h.HTTPSPorts,
		HttpPorts:                h.HTTPPorts,
		KeepInvalid:              h.KeepInvalid,
		Http2:                    http2Settings(h.HTTP2),
		StripHostDot:             h.StripHostDot,
		StripHostPort:            h.StripHostPort == "any",
		StripMatchingHostPort:    h.StripHostPort == "matching",
		RequestTimeoutMs:         millis(h.RequestTimeout),
		StrictNames:              h.IgnoreInvalidHeaders != nil && !*h.IgnoreInvalidHeaders,
		KeepSlashes:              h.MergeSlashes != nil && !*h.MergeSlashes,
	}
}

func secureLink(l *model.SecureLink) *snapshotv1.SecureLink {
	if l == nil || (l.Secret == "" && (l.Link == "" || l.MD5 == "")) {
		return nil
	}
	return &snapshotv1.SecureLink{Link: l.Link, Md5: l.MD5, Secret: l.Secret}
}

var bodyInFile = map[string]snapshotv1.BodyInFile{
	"on": snapshotv1.BodyInFile_BODY_IN_FILE_ON, "clean": snapshotv1.BodyInFile_BODY_IN_FILE_CLEAN,
}

func disableSymlinks(d *model.DisableSymlinks) *snapshotv1.DisableSymlinks {
	if d == nil || d.Mode == "off" {
		return nil
	}
	mode := snapshotv1.DisableSymlinks_MODE_ON
	if d.Mode == "if_not_owner" {
		mode = snapshotv1.DisableSymlinks_MODE_IF_NOT_OWNER
	}
	return &snapshotv1.DisableSymlinks{Mode: mode, From: d.From}
}

func referers(r *model.Referers) *snapshotv1.Referers {
	if r == nil {
		return nil
	}
	return &snapshotv1.Referers{None: r.None, Blocked: r.Blocked, Hosts: r.Hosts, Regex: r.Regex, HostRegex: r.HostRegex}
}

// httpSettings is the snapshot form of resolved core settings; nil when
// everything is nginx's default.
func httpSettings(h model.HTTPSettings) *snapshotv1.Http {
	if reflect.ValueOf(h).IsZero() {
		return nil
	}
	off := func(b *bool) bool { return b != nil && !*b }
	on := func(b *bool) bool { return b != nil && *b }
	out := &snapshotv1.Http{
		BodyTimeoutMs:        millis(h.BodyTimeout),
		SendTimeoutMs:        millis(h.SendTimeout),
		FlushTimeoutMs:       millis(h.FlushTimeout),
		KeepaliveRequests:    h.KeepaliveRequests,
		KeepaliveTimeMs:      millis(h.KeepaliveTime),
		ServerTokens:         serverTokens[h.ServerTokens],
		NoPortInRedirect:     off(h.PortInRedirect),
		ServerNameInRedirect: on(h.ServerNameInRedirect),
		RelativeRedirect:     off(h.AbsoluteRedirect),
		NoMsiePadding:        off(h.MSIEPadding),
		MsieRefresh:          on(h.MSIERefresh),
		NoEtag:               off(h.ETag),
		IfModifiedSince:      ifModifiedSince[h.IfModifiedSince],
		MaxRanges:            h.MaxRanges,
		DefaultType:          h.DefaultType,
		Types:                h.Types,
		TypesOnly:            on(h.TypesOnly),
		RecursiveErrorPages:  on(h.RecursiveErrorPages),
		Expires:              h.Expires,

		LingeringClose:          lingeringClose[h.LingeringClose],
		LingeringTimeMs:         millis(h.LingeringTime),
		LingeringTimeoutMs:      millis(h.LingeringTimeout),
		ResetTimedoutConnection: on(h.ResetTimedoutConnection),
		KeepaliveMinTimeoutMs:   millis(h.KeepaliveMinTimeout),
		ValidReferers:           referers(h.ValidReferers),
		DisableSymlinks:         disableSymlinks(h.DisableSymlinks),
		SecureLink:              secureLink(h.SecureLink),
		BodyInFile:              bodyInFile[h.BodyInFile],
		EarlyHints:              h.EarlyHints,
		Browsers:                browsers(h.Browsers),
	}
	switch h.MaxBodySize {
	case "":
	case "0":
		out.MaxBody = math.MaxUint64
	default:
		out.MaxBody = size(h.MaxBodySize)
	}
	switch h.KeepaliveTimeout {
	case "0", "0s":
		out.NoKeepalive = true
	default:
		out.KeepaliveTimeoutMs = millis(h.KeepaliveTimeout)
	}
	if h.KeepaliveHeader != "" {
		out.KeepaliveHeaderS = millis(h.KeepaliveHeader) / 1000
	}
	for _, b := range h.KeepaliveDisable {
		out.KeepaliveDisable = append(out.KeepaliveDisable, keepaliveDisable[b])
	}
	return out
}

var serverTokens = map[string]snapshotv1.ServerTokens{
	"on":    snapshotv1.ServerTokens_SERVER_TOKENS_ON,
	"off":   snapshotv1.ServerTokens_SERVER_TOKENS_OFF,
	"build": snapshotv1.ServerTokens_SERVER_TOKENS_BUILD,
}

var lingeringClose = map[string]snapshotv1.LingeringClose{
	"on":     snapshotv1.LingeringClose_LINGERING_CLOSE_ON,
	"off":    snapshotv1.LingeringClose_LINGERING_CLOSE_OFF,
	"always": snapshotv1.LingeringClose_LINGERING_CLOSE_ALWAYS,
}

var ifModifiedSince = map[string]snapshotv1.IfModifiedSince{
	"off":    snapshotv1.IfModifiedSince_IF_MODIFIED_SINCE_OFF,
	"exact":  snapshotv1.IfModifiedSince_IF_MODIFIED_SINCE_EXACT,
	"before": snapshotv1.IfModifiedSince_IF_MODIFIED_SINCE_BEFORE,
}

var keepaliveDisable = map[string]snapshotv1.KeepaliveDisable{
	"none":   snapshotv1.KeepaliveDisable_KEEPALIVE_DISABLE_NONE,
	"msie6":  snapshotv1.KeepaliveDisable_KEEPALIVE_DISABLE_MSIE6,
	"safari": snapshotv1.KeepaliveDisable_KEEPALIVE_DISABLE_SAFARI,
}

// quic is a listener's QUIC settings; validation checked the size and key.
func quic(q *model.QUIC) *snapshotv1.Quic {
	if q == nil {
		return nil
	}
	size, _ := model.ParseSize(q.StreamBufferSize)
	key, _ := base64.StdEncoding.DecodeString(q.HostKey)
	return &snapshotv1.Quic{Hq: q.HQ, StreamBufferSize: size, Retry: q.Retry, Gso: q.GSO, HostKey: key}
}

func socketBuffers(b *model.SocketBuffers) *snapshotv1.SocketBuffers {
	if b == nil || (b.Rcvbuf == "" && b.Sndbuf == "") {
		return nil
	}
	return &snapshotv1.SocketBuffers{Rcvbuf: uint32(size(b.Rcvbuf)), Sndbuf: uint32(size(b.Sndbuf))}
}

// size is a model size; validated already.
func size(v string) uint64 {
	if v == "" {
		return 0
	}
	n, _ := model.ParseSize(v)
	return n
}

func millis(d string) uint32 {
	if d == "" {
		return 0
	}
	v, err := time.ParseDuration(d)
	if err != nil {
		return 0 // reported by model.Validate
	}
	return uint32(v / time.Millisecond)
}

var hostKinds = map[model.HostMatchType]snapshotv1.HostMatch_Kind{
	model.HostExact:    snapshotv1.HostMatch_KIND_EXACT,
	model.HostWildcard: snapshotv1.HostMatch_KIND_WILDCARD,
	model.HostRegex:    snapshotv1.HostMatch_KIND_REGEX,
}

var pathKinds = map[model.PathMatchType]snapshotv1.PathMatch_Kind{
	model.PathExact:          snapshotv1.PathMatch_KIND_EXACT,
	model.PathPrefix:         snapshotv1.PathMatch_KIND_PREFIX,
	model.PathPrefixPriority: snapshotv1.PathMatch_KIND_PREFIX_PRIORITY,
	model.PathRegex:          snapshotv1.PathMatch_KIND_REGEX,
	model.PathRegexCI:        snapshotv1.PathMatch_KIND_REGEX_CI,
}

type pathKey struct {
	tier  uint32
	kind  model.PathMatchType
	value string
}

// site compiles the route tree of one site. Routes are referenced by ID, so
// a route can be a top-level route of several sites; within one site it may
// appear only once in the tree.
type site struct {
	c         *compiler
	out       *snapshotv1.Site
	routes    index[*model.Route]
	upstreams index[*model.Upstream]
	policies  index[*model.Policy]
	snap      *snapshotv1.Snapshot
	logs      map[logKey]uint32
	zones     zones
	// The site's own policies, which every route starts from.
	sitePolicies []*model.Policy
	// Route ID to index in out.NamedRoutes.
	named map[string]uint32
	// Route ID to the path of the reference that placed it in the tree.
	placed map[string]string
	// The site's core HTTP settings, where named routes start from.
	http model.HTTPSettings
}

// level compiles sibling routes. parent is the prefix of the enclosing route,
// or "" at the top level. inherited are the error pages of the enclosing
// route or site. ancestors guards against cycles.
func (st *site) level(path, parent string, ids []string, inherited []*snapshotv1.ErrorPage, ancestors []string, pols []*model.Policy, http model.HTTPSettings) []*snapshotv1.Route {
	c := st.c
	var out []*snapshotv1.Route
	paths := map[pathKey]string{}
	for i, id := range ids {
		ref := fmt.Sprintf("%s[%d]", path, i)
		if st.routes.disabled[id] {
			continue
		}
		ri, ok := st.routes.resolve(c, ref, "route", id)
		if !ok {
			continue
		}
		if slices.Contains(ancestors, id) {
			c.add(ref, "route %q contains itself", id)
			continue
		}
		if other, dup := st.placed[id]; dup {
			c.add(ref, "route %q is already used at %s", id, other)
			continue
		}
		st.placed[id] = ref
		r := st.routes.items[ri]
		m := r.Spec.Match.Path
		k := pathKey{kind: m.Type, value: m.Value}
		// nginx rejects "location /a" next to "location ^~ /a".
		if k.kind == model.PathPrefixPriority {
			k.kind = model.PathPrefix
		}
		k.tier = r.Spec.Tier
		if k.tier != 0 && len(ancestors) > 0 {
			c.add(ref, "route %q has a tier, which only a site's top-level routes take", id)
		}
		// Routes sharing a path are told apart by their conditions; only
		// one of them may have none.
		if !r.Spec.Match.HasConditions() {
			if other, dup := paths[k]; dup {
				c.add(ref, "route %q has the same path match as route %q and neither has conditions", id, other)
			}
			paths[k] = id
		}
		// nginx: "location X is outside location Y".
		switch m.Type {
		case model.PathExact, model.PathPrefix, model.PathPrefixPriority:
			if parent != "" && !strings.HasPrefix(m.Value, parent) {
				c.add(ref, "route %q path %q is outside its parent prefix %q", id, m.Value, parent)
			}
		}
		own := routePolicies(pols, st.resolvePolicies(fmt.Sprintf("routes[%s].spec.policies", id), r.Spec.Policies), r.Spec.InheritPolicies)
		route := st.route(r, own)
		if route == nil {
			continue
		}
		route.Tier = r.Spec.Tier
		merged := r.Spec.HTTP.Merge(http)
		route.Http = httpSettings(merged)
		route.PostAction = st.postAction(merged.PostAction)
		st.accessSettings(r, route, merged)
		if len(route.ErrorPages) == 0 {
			route.ErrorPages = inherited
		}
		route.Rewrites = st.rewrites(fmt.Sprintf("routes[%s].spec.rewrite", id), r.Spec.Rewrite, &enclosing{route, own, merged})
		if len(r.Spec.Children) > 0 {
			route.Children = st.level(fmt.Sprintf("routes[%s].spec.children", id), m.Value,
				r.Spec.Children, route.ErrorPages, append(ancestors, id), own, merged)
		}
		out = append(out, route)
	}
	return out
}

// namedRoute returns the index of route id in Site.named_routes, compiling it
// on first use.
func (st *site) namedRoute(path, id string) (uint32, bool) {
	if i, ok := st.named[id]; ok {
		return i, true
	}
	ri, ok := st.routes.resolve(st.c, path, "route", id)
	if !ok {
		return 0, false
	}
	i := uint32(len(st.out.NamedRoutes))
	st.named[id] = i
	// Reserve the slot first: the route may refer to itself or to other
	// named routes.
	st.out.NamedRoutes = append(st.out.NamedRoutes, nil)
	nr := st.routes.items[ri]
	// A named route is reached from the site, so it starts from the site's
	// policies.
	pols := routePolicies(st.sitePolicies,
		st.resolvePolicies(fmt.Sprintf("routes[%s].spec.policies", id), nr.Spec.Policies), nr.Spec.InheritPolicies)
	route := st.route(nr, pols)
	if route == nil {
		// Keep indexes valid; the compile fails anyway.
		route = &snapshotv1.Route{}
	} else {
		if len(route.ErrorPages) == 0 {
			route.ErrorPages = st.out.ErrorPages
		}
		merged := nr.Spec.HTTP.Merge(st.http)
		route.Http = httpSettings(merged)
		route.PostAction = st.postAction(merged.PostAction)
		st.accessSettings(nr, route, merged)
		route.Rewrites = st.rewrites(fmt.Sprintf("routes[%s].spec.rewrite", id), nr.Spec.Rewrite, &enclosing{route, pols, merged})
	}
	st.out.NamedRoutes[i] = route
	return i, true
}

var rewriteFlags = map[model.RewriteFlag]snapshotv1.Rewrite_Flag{
	model.RewriteNext:      snapshotv1.Rewrite_FLAG_UNSPECIFIED,
	model.RewriteLast:      snapshotv1.Rewrite_FLAG_LAST,
	model.RewriteBreak:     snapshotv1.Rewrite_FLAG_BREAK,
	model.RewriteRedirect:  snapshotv1.Rewrite_FLAG_REDIRECT,
	model.RewritePermanent: snapshotv1.Rewrite_FLAG_PERMANENT,
}

var rewriteOps = map[model.RewriteOp]struct {
	op               snapshotv1.RewriteIf_Op
	negate, caseless bool
}{
	model.IfTrue:      {op: snapshotv1.RewriteIf_OP_UNSPECIFIED},
	model.IfEqual:     {op: snapshotv1.RewriteIf_OP_EQUAL},
	model.IfNotEqual:  {op: snapshotv1.RewriteIf_OP_EQUAL, negate: true},
	model.IfRegex:     {op: snapshotv1.RewriteIf_OP_REGEX},
	model.IfRegexCI:   {op: snapshotv1.RewriteIf_OP_REGEX, caseless: true},
	model.IfNoRegex:   {op: snapshotv1.RewriteIf_OP_REGEX, negate: true},
	model.IfNoRegexCI: {op: snapshotv1.RewriteIf_OP_REGEX, negate: true, caseless: true},
	model.IfFile:      {op: snapshotv1.RewriteIf_OP_FILE},
	model.IfNoFile:    {op: snapshotv1.RewriteIf_OP_FILE, negate: true},
	model.IfDir:       {op: snapshotv1.RewriteIf_OP_DIRECTORY},
	model.IfNoDir:     {op: snapshotv1.RewriteIf_OP_DIRECTORY, negate: true},
	model.IfExists:    {op: snapshotv1.RewriteIf_OP_EXISTS},
	model.IfNoExists:  {op: snapshotv1.RewriteIf_OP_EXISTS, negate: true},
	model.IfExec:      {op: snapshotv1.RewriteIf_OP_EXECUTABLE},
	model.IfNoExec:    {op: snapshotv1.RewriteIf_OP_EXECUTABLE, negate: true},
}

// enclosing is what an if block's settings inherit: those of the route
// whose rewrites hold the if.
type enclosing struct {
	route *snapshotv1.Route
	pols  []*model.Policy
	http  model.HTTPSettings
}

// rewrites compiles rewrite module directives; set variables are added to
// the snapshot's. in is the route holding them, nil for a site's.
func (st *site) rewrites(path string, rs []model.Rewrite, in *enclosing) []*snapshotv1.Rewrite {
	var out []*snapshotv1.Rewrite
	for i, r := range rs {
		rw := &snapshotv1.Rewrite{Regex: r.Regex, Replacement: r.Replacement, Flag: rewriteFlags[r.Flag]}
		switch {
		case r.If != nil:
			p := fmt.Sprintf("%s[%d].if", path, i)
			o := rewriteOps[r.If.Op]
			ri := &snapshotv1.RewriteIf{
				Op: o.op, Value: r.If.Value, Operand: r.If.Operand, Negate: o.negate, Caseless: o.caseless,
				Then: st.rewrites(p+".then", r.If.Then, in),
			}
			if r.If.Route != "" && in != nil {
				if n, ok := st.ifRoute(p+".route", r.If.Route, in); ok {
					ri.Route = &n
				}
			}
			rw.Step = &snapshotv1.Rewrite_If{If: ri}
		case r.Set != nil:
			if !slices.Contains(st.snap.Variables, r.Set.Variable) {
				st.snap.Variables = append(st.snap.Variables, r.Set.Variable)
			}
			rw.Step = &snapshotv1.Rewrite_Set{Set: &snapshotv1.RewriteSet{Name: r.Set.Variable, Value: r.Set.Value}}
		case r.Break:
			rw.Step = &snapshotv1.Rewrite_Break{Break: true}
		case r.Return != nil:
			rw.Step = &snapshotv1.Rewrite_Return{Return: &snapshotv1.ReturnAction{Status: r.Return.Status, Text: r.Return.Text}}
		}
		out = append(out, rw)
	}
	return out
}

// ifRoute compiles route id as the settings of an if block in the route
// in, returning its index in Site.named_routes. Like a child it adds its
// policies to the enclosing route's and inherits its error pages and HTTP
// settings.
func (st *site) ifRoute(path, id string, in *enclosing) (uint32, bool) {
	c := st.c
	ri, ok := st.routes.resolve(c, path, "route", id)
	if !ok {
		return 0, false
	}
	if other, dup := st.placed[id]; dup {
		c.add(path, "route %q is already used at %s", id, other)
		return 0, false
	}
	st.placed[id] = path
	r := st.routes.items[ri]
	if len(r.Spec.Rewrite) > 0 || len(r.Spec.Children) > 0 {
		c.add(path, "route %q holds an if block's settings and cannot have rewrite steps or children", id)
		return 0, false
	}
	own := routePolicies(in.pols, st.resolvePolicies(fmt.Sprintf("routes[%s].spec.policies", id), r.Spec.Policies), r.Spec.InheritPolicies)
	route := st.route(r, own)
	if route == nil {
		return 0, false
	}
	merged := r.Spec.HTTP.Merge(in.http)
	route.Http = httpSettings(merged)
	route.PostAction = st.postAction(merged.PostAction)
	st.accessSettings(r, route, merged)
	if len(route.ErrorPages) == 0 {
		route.ErrorPages = in.route.ErrorPages
	}
	i := uint32(len(st.out.NamedRoutes))
	st.out.NamedRoutes = append(st.out.NamedRoutes, route)
	return i, true
}

// postAction compiles a merged post_action; a route target becomes a named
// route.
func (st *site) postAction(p *model.PostAction) *snapshotv1.PostAction {
	switch {
	case p == nil:
		return nil
	case p.URI != "":
		return &snapshotv1.PostAction{Target: &snapshotv1.PostAction_Uri{Uri: p.URI}}
	}
	n, ok := st.namedRoute("http.postAction.route", p.Route)
	if !ok {
		return nil
	}
	return &snapshotv1.PostAction{Target: &snapshotv1.PostAction_Named{Named: n}}
}

func (st *site) errorPages(path string, eps []model.ErrorPage) []*snapshotv1.ErrorPage {
	var out []*snapshotv1.ErrorPage
	for i, e := range eps {
		ep := &snapshotv1.ErrorPage{Codes: e.Codes, Status: e.Status, KeepStatus: e.KeepStatus}
		switch {
		case e.URI != "":
			ep.Target = &snapshotv1.ErrorPage_Uri{Uri: e.URI}
		case e.Route != "":
			n, ok := st.namedRoute(fmt.Sprintf("%s[%d].route", path, i), e.Route)
			if !ok {
				continue
			}
			ep.Target = &snapshotv1.ErrorPage_Named{Named: n}
		default:
			continue // reported by model.Validate
		}
		out = append(out, ep)
	}
	return out
}

// route compiles r without its children. pols are the policies that apply to
// it, outermost first.
func (st *site) route(r *model.Route, pols []*model.Policy) *snapshotv1.Route {
	m := r.Spec.Match
	out := &snapshotv1.Route{
		Id:      r.ID,
		Path:    &snapshotv1.PathMatch{Value: m.Path.Value},
		Methods: m.Methods,
		Headers: valueMatches(m.Headers),
		Query:   valueMatches(m.Query),
		Expr:    m.Expr,
	}
	kind, ok := pathKinds[m.Path.Type]
	if !ok {
		return nil // reported by model.Validate
	}
	out.Path.Kind = kind
	out.ErrorPages = st.errorPages(fmt.Sprintf("routes[%s].spec.errorPages", r.ID), r.Spec.ErrorPages)
	eff := st.effective(pols)
	out.ResponseHeaders, out.RequestHeaders, out.AccessLog = eff.response, eff.request, eff.log
	out.Tracer, out.Cors = eff.tracer, eff.cors
	out.ResponseTrailers = eff.trailers
	out.Access, out.Bandwidth, out.SharedBandwidths, out.Admission = eff.access, eff.bandwidth, eff.shared, eff.admission
	out.Compression = compression(pols)
	out.Decompressors = decompressors(pols)
	out.Filters = filters(pols)
	out.Internal = r.Spec.Internal
	if m := r.Spec.Mirror; m != nil {
		out.Mirror = &snapshotv1.Mirror{Uris: m.URIs, RequestBody: !m.NoRequestBody}
		for i, mr := range m.Routes {
			n, ok := st.namedRoute(fmt.Sprintf("routes[%s].spec.mirror.routes[%d].route", r.ID, i), mr.Route)
			if !ok {
				continue
			}
			to := &snapshotv1.MirrorRoute{Named: n}
			if bp, ok := model.ParsePercent(mr.Percent); ok {
				to.BasisPoints = &bp
			}
			out.Mirror.Routes = append(out.Mirror.Routes, to)
		}
	}

	if f := r.Spec.Fault; f != nil {
		out.Fault = &snapshotv1.Fault{}
		if d := f.Delay; d != nil {
			out.Fault.DelayMs, out.Fault.DelayBasisPoints = millis(d.Duration), share(d.Percent)
		}
		if a := f.Abort; a != nil {
			out.Fault.AbortStatus, out.Fault.AbortBasisPoints = a.Status, share(a.Percent)
		}
	}

	a := r.Spec.Action
	switch {
	case a.Type == model.ActionStatic && a.Static != nil:
		sa := &snapshotv1.StaticAction{Root: a.Static.Root, Index: a.Static.Index, RandomIndex: a.Static.RandomIndex, Flv: a.Static.FLV}
		switch a.Static.Slashes {
		case model.SlashesCanonical:
			sa.Slashes = snapshotv1.StaticAction_SLASHES_CANONICAL
		case model.SlashesAny:
			sa.Slashes = snapshotv1.StaticAction_SLASHES_ANY
		}
		if a.Static.Alias {
			if m.Path.Type == model.PathRegex || m.Path.Type == model.PathRegexCI {
				sa.AliasRegex = true
			} else {
				sa.Alias = uint32(len(m.Path.Value))
			}
		}
		if ai := a.Static.Autoindex; ai != nil {
			sa.Autoindex = &snapshotv1.Autoindex{
				Format: map[model.AutoindexFormat]snapshotv1.Autoindex_Format{
					model.AutoindexJSON: snapshotv1.Autoindex_FORMAT_JSON, model.AutoindexJSONP: snapshotv1.Autoindex_FORMAT_JSONP, model.AutoindexXML: snapshotv1.Autoindex_FORMAT_XML,
				}[ai.Format],
				Localtime:       ai.LocalTime,
				ApproximateSize: ai.ApproximateSize,
			}
		}
		if m := a.Static.MP4; m != nil {
			buffer, _ := model.ParseSize(m.BufferSize)
			maxBuffer, _ := model.ParseSize(m.MaxBufferSize)
			sa.Mp4 = &snapshotv1.Mp4{BufferSize: uint32(buffer), MaxBufferSize: uint32(maxBuffer), StartKeyFrame: m.StartKeyFrame}
		}
		if d := a.Static.DAV; d != nil {
			access, _ := strconv.ParseUint(d.Access, 8, 32)
			sa.Dav = &snapshotv1.Dav{
				Put: slices.Contains(d.Methods, "put"), Delete: slices.Contains(d.Methods, "delete"), Mkcol: slices.Contains(d.Methods, "mkcol"),
				Copy: slices.Contains(d.Methods, "copy"), Move: slices.Contains(d.Methods, "move"),
				CreateFullPutPath: d.CreateFullPutPath, MinDeleteDepth: d.MinDeleteDepth, Access: uint32(access),
			}
		}
		if t := a.Static.TryFiles; t != nil {
			tf := &snapshotv1.TryFiles{Files: t.Files}
			switch {
			case t.URI != "":
				tf.Fallback = &snapshotv1.TryFiles_Uri{Uri: t.URI}
			case t.Status != 0:
				tf.Fallback = &snapshotv1.TryFiles_Status{Status: t.Status}
			case t.Route != "":
				n, ok := st.namedRoute(fmt.Sprintf("routes[%s].spec.action.static.tryFiles.route", r.ID), t.Route)
				if !ok {
					return nil
				}
				tf.Fallback = &snapshotv1.TryFiles_Named{Named: n}
			}
			sa.TryFiles = tf
		}
		out.Action = &snapshotv1.Action{Kind: &snapshotv1.Action_Static{Static: sa}}
	case a.Type == model.ActionStubStatus:
		out.Action = &snapshotv1.Action{Kind: &snapshotv1.Action_StubStatus{StubStatus: &snapshotv1.StubStatusAction{}}}
	case a.Type == model.ActionEmptyGif:
		out.Action = &snapshotv1.Action{Kind: &snapshotv1.Action_EmptyGif{EmptyGif: &snapshotv1.EmptyGifAction{}}}
	case a.Type == model.ActionReturn && a.Return != nil:
		out.Action = &snapshotv1.Action{Kind: &snapshotv1.Action_Return{Return: &snapshotv1.ReturnAction{
			Status: a.Return.Status, Text: a.Return.Text,
		}}}
	case a.Type == model.ActionProxy && a.Proxy != nil:
		pa := st.proxyAction(r.ID, "proxy", a.Proxy)
		if pa == nil {
			return nil
		}
		out.Action = &snapshotv1.Action{Kind: &snapshotv1.Action_Proxy{Proxy: pa}}
		out.Cache = st.cache(pols)
	case a.Type == model.ActionGrpc && a.Grpc != nil:
		pa := st.proxyAction(r.ID, "grpc", &a.Grpc.ProxyAction)
		if pa == nil {
			return nil
		}
		g := &snapshotv1.GrpcAction{Proxy: pa, Web: a.Grpc.Web}
		if h := a.Grpc.HTTP1Bridge; h != nil {
			g.Http1Bridge = &snapshotv1.GrpcHttp1Bridge{UpgradeProtobuf: h.UpgradeProtobuf, IgnoreQuery: h.IgnoreQuery}
		}
		if t := a.Grpc.Transcoder; t != nil {
			// Validated.
			b, _ := base64.StdEncoding.DecodeString(t.Descriptors)
			g.Transcoder = &snapshotv1.GrpcTranscoder{
				Descriptors: b, Services: t.Services, PassUnmatched: t.PassUnmatched,
				OmitDefaults: t.OmitDefaults, EnumsAsInts: t.EnumsAsInts, ProtoNames: t.ProtoNames,
				PlainErrors: t.PlainErrors, StrictQuery: t.StrictQuery, IgnoredQuery: t.IgnoredQuery,
				AutoMapping: t.AutoMapping,
				Stream: map[string]snapshotv1.TranscoderStream{
					model.TranscoderArray:  snapshotv1.TranscoderStream_TRANSCODER_STREAM_ARRAY,
					model.TranscoderLines:  snapshotv1.TranscoderStream_TRANSCODER_STREAM_LINES,
					model.TranscoderEvents: snapshotv1.TranscoderStream_TRANSCODER_STREAM_EVENTS,
				}[t.Stream],
			}
		}
		out.Action = &snapshotv1.Action{Kind: &snapshotv1.Action_Grpc{Grpc: g}}
	case a.Type == model.ActionTunnel && a.Tunnel != nil:
		pa := st.proxyAction(r.ID, "tunnel", a.Tunnel)
		if pa == nil {
			return nil
		}
		out.Action = &snapshotv1.Action{Kind: &snapshotv1.Action_Tunnel{Tunnel: &snapshotv1.TunnelAction{Proxy: pa}}}
	case a.Type == model.ActionMemcached && a.Memcached != nil:
		pa := st.proxyAction(r.ID, "memcached", &a.Memcached.ProxyAction)
		if pa == nil {
			return nil
		}
		out.Action = &snapshotv1.Action{Kind: &snapshotv1.Action_Memcached{Memcached: &snapshotv1.MemcachedAction{
			Proxy: pa, Key: a.Memcached.Key, GzipFlag: a.Memcached.GzipFlag,
		}}}
	case a.Type == model.ActionGateway && a.Gateway != nil:
		pa := st.proxyAction(r.ID, "gateway", &a.Gateway.ProxyAction)
		if pa == nil {
			return nil
		}
		out.Action = &snapshotv1.Action{Kind: &snapshotv1.Action_Gateway{Gateway: gateway(a.Gateway, pa)}}
		if c := st.cache(pols); c != nil {
			// A gateway passes HEAD on as HEAD; there is no slicing.
			c.KeepHead, c.Slice = true, 0
			out.Cache = c
		}
	default:
		return nil // reported by model.Validate
	}
	return out
}

// proxyAction compiles the upstream settings of an action named kind.
func (st *site) proxyAction(routeID, kind string, p *model.ProxyAction) *snapshotv1.ProxyAction {
	path := fmt.Sprintf("routes[%s].spec.action.%s.upstream", routeID, kind)
	ui, ok := st.upstreams.resolve(st.c, path, "upstream", p.Upstream)
	if !ok {
		return nil
	}
	leastTimeIn(st.c, path, st.upstreams.items[ui], false)
	dynamicIn(st.c, path, st.upstreams.items[ui], p.Target)
	pa := &snapshotv1.ProxyAction{
		Upstream:          ui,
		Target:            p.Target,
		ConnectTimeoutMs:  millis(p.Timeouts.Connect),
		SendTimeoutMs:     millis(p.Timeouts.Send),
		ReadTimeoutMs:     millis(p.Timeouts.Read),
		ResponseTimeoutMs: millis(p.Timeouts.Response),
		RequestTimeoutMs:  millis(p.Timeouts.Request),
	}
	if rt := p.Retry; rt != nil {
		pa.NextUpstreamTries = rt.Tries
		pa.RetryBackoffMs = millis(rt.Backoff)
		pa.RetryMaxBackoffMs = millis(rt.MaxBackoff)
		pa.HedgeDelayMs = millis(rt.Hedge)
		if len(rt.On) == 0 {
			pa.NextUpstream = []snapshotv1.NextUpstream{snapshotv1.NextUpstream_NEXT_UPSTREAM_OFF}
		}
		for _, on := range rt.On {
			pa.NextUpstream = append(pa.NextUpstream, nextUpstream[on])
		}
	}
	pa.InterceptErrors = p.InterceptErrors
	for _, h := range p.PassHeaders {
		pa.PassHeaders = append(pa.PassHeaders, strings.ToLower(h))
	}
	for _, h := range p.HideHeaders {
		pa.HideHeaders = append(pa.HideHeaders, strings.ToLower(h))
	}
	pa.PassTrailers = p.PassTrailers
	pa.LimitRate, _ = model.ParseSize(p.LimitRate)
	pa.Bind = p.Bind
	pa.BindTransparent = p.BindTransparent
	pa.NextUpstreamTimeoutMs = millis(p.NextUpstreamTimeout)
	pa.SocketKeepalive = p.SocketKeepalive
	pa.Socket = socketBuffers(p.Socket)
	if s := p.Store; s != nil {
		access, _ := strconv.ParseUint(s.Access, 8, 32)
		pa.Store = &snapshotv1.UpstreamStore{Path: s.Path, Access: uint32(access)}
	}
	if b := p.Buffering; b != nil {
		pa.NoBuffering = b.Response != nil && !*b.Response
		pa.NoRequestBuffering = b.Request != nil && !*b.Request
		pa.IgnoreClientAbort = b.IgnoreClientAbort
		pa.ForceRanges = b.ForceRanges
	}
	if r := p.Request; r != nil {
		pa.Method, pa.Body = r.Method, r.Body
		pa.NoRequestHeaders, pa.NoRequestBody = r.NoHeaders, r.NoBody
	}
	if kind == "proxy" {
		u := st.upstreams.items[ui]
		pa.Redirects = redirects(p.Redirects, u)
		if c := p.Cookies; c != nil {
			pa.CookieDomains = headerRewrites(c.Domains, snapshotv1.HeaderRewrite_KIND_DOMAIN)
			pa.CookiePaths = headerRewrites(c.Paths, snapshotv1.HeaderRewrite_KIND_UNSPECIFIED)
			for _, f := range c.Flags {
				pa.CookieFlags = append(pa.CookieFlags, &snapshotv1.CookieFlags{Cookie: f.Cookie, Regex: f.Regex, Flags: f.Flags})
			}
		}
	}
	return pa
}

// redirects compiles proxy_redirect for upstream u. nginx's default rule
// for proxy_pass http://<name> maps "http://<name>/" to "/".
func redirects(r *model.Redirects, u *model.Upstream) []*snapshotv1.HeaderRewrite {
	if r != nil && r.Off {
		return nil
	}
	var out []*snapshotv1.HeaderRewrite
	// nginx has no default rule for proxy_pass with variables.
	if (r == nil || r.Default) && !u.Spec.Dynamic {
		scheme := "http://"
		if u.Spec.TLS != nil {
			scheme = "https://"
		}
		out = append(out, &snapshotv1.HeaderRewrite{Pattern: scheme + upstreamHost(u) + "/", Replacement: "/"})
	}
	if r != nil {
		out = append(out, headerRewrites(r.Rules, snapshotv1.HeaderRewrite_KIND_UNSPECIFIED)...)
	}
	return out
}

// headerRewrites compiles rules whose plain match is literal.
func headerRewrites(rs []model.HeaderRewrite, literal snapshotv1.HeaderRewrite_Kind) []*snapshotv1.HeaderRewrite {
	var out []*snapshotv1.HeaderRewrite
	for _, r := range rs {
		kind := literal
		switch r.Match {
		case model.RewriteRegex:
			kind = snapshotv1.HeaderRewrite_KIND_REGEX
			// A cookie domain regex is caseless in nginx.
			if literal == snapshotv1.HeaderRewrite_KIND_DOMAIN {
				kind = snapshotv1.HeaderRewrite_KIND_REGEX_CASELESS
			}
		case model.RewriteRegexCI:
			kind = snapshotv1.HeaderRewrite_KIND_REGEX_CASELESS
		}
		out = append(out, &snapshotv1.HeaderRewrite{Kind: kind, Pattern: r.Pattern, Replacement: r.Replacement})
	}
	return out
}

var nextUpstream = map[string]snapshotv1.NextUpstream{
	"error":          snapshotv1.NextUpstream_NEXT_UPSTREAM_ERROR,
	"timeout":        snapshotv1.NextUpstream_NEXT_UPSTREAM_TIMEOUT,
	"http_500":       snapshotv1.NextUpstream_NEXT_UPSTREAM_HTTP_500,
	"http_502":       snapshotv1.NextUpstream_NEXT_UPSTREAM_HTTP_502,
	"http_503":       snapshotv1.NextUpstream_NEXT_UPSTREAM_HTTP_503,
	"http_504":       snapshotv1.NextUpstream_NEXT_UPSTREAM_HTTP_504,
	"http_403":       snapshotv1.NextUpstream_NEXT_UPSTREAM_HTTP_403,
	"http_404":       snapshotv1.NextUpstream_NEXT_UPSTREAM_HTTP_404,
	"http_429":       snapshotv1.NextUpstream_NEXT_UPSTREAM_HTTP_429,
	"non_idempotent": snapshotv1.NextUpstream_NEXT_UPSTREAM_NON_IDEMPOTENT,
}

var matchOps = map[model.MatchOp]snapshotv1.ValueMatch_Op{
	model.OpPresent:  snapshotv1.ValueMatch_OP_PRESENT,
	model.OpAbsent:   snapshotv1.ValueMatch_OP_ABSENT,
	model.OpEquals:   snapshotv1.ValueMatch_OP_EQUALS,
	model.OpPrefix:   snapshotv1.ValueMatch_OP_PREFIX,
	model.OpSuffix:   snapshotv1.ValueMatch_OP_SUFFIX,
	model.OpContains: snapshotv1.ValueMatch_OP_CONTAINS,
	model.OpRegex:    snapshotv1.ValueMatch_OP_REGEX,
}

func valueMatches(ms []model.ValueMatch) []*snapshotv1.ValueMatch {
	var out []*snapshotv1.ValueMatch
	for _, m := range ms {
		out = append(out, &snapshotv1.ValueMatch{Name: m.Name, Op: matchOps[m.Op], Value: m.Value})
	}
	return out
}

// dynamicIn checks that a route has a target exactly when its upstream u is
// dynamic.
func dynamicIn(c *compiler, path string, u *model.Upstream, target string) {
	switch {
	case target != "" && !u.Spec.Dynamic:
		c.add(path, "upstream %q is not dynamic, which a target needs", u.ID)
	case target == "" && u.Spec.Dynamic:
		c.add(path, "upstream %q is dynamic and needs a target", u.ID)
	}
}

// upstreamHost is the name requests to u carry as Host.
func upstreamHost(u *model.Upstream) string {
	if u.Spec.Host != "" {
		return u.Spec.Host
	}
	return u.Name
}

// bound tracks which nodes have bound each address so far.
type bound struct {
	c *compiler
	// by address: who holds it, and for which nodes (nil: every node).
	held map[string][]holder
}

type holder struct {
	what  string
	nodes []string
}

// claim records that what binds addr on nodes (empty: every node), and
// reports the first earlier claim on a node they share.
func (b *bound) claim(path, what, addr string, nodes []string) {
	if b.held == nil {
		b.held = map[string][]holder{}
	}
	for _, h := range b.held[addr] {
		if len(h.nodes) == 0 || len(nodes) == 0 || slices.ContainsFunc(nodes, func(n string) bool { return slices.Contains(h.nodes, n) }) {
			b.c.add(path, "%s is bound to %s on the same node; give them different nodes", h.what, addr)
			return
		}
	}
	b.held[addr] = append(b.held[addr], holder{what, nodes})
}

// share is a percentage in basis points; empty is every request.
func share(percent string) uint32 {
	if percent == "" {
		return 10_000
	}
	bp, _ := model.ParsePercent(percent)
	return bp
}

func localReplies(l *model.LocalReplies) *snapshotv1.LocalReplies {
	if l == nil {
		return nil
	}
	return &snapshotv1.LocalReplies{Mappers: localReplyMappers(l.Mappers), Format: localReplyFormat(l.Format),
		Custom: localReplyMappers(l.Custom)}
}

func localReplyMappers(ms []model.LocalReplyMapper) []*snapshotv1.LocalReplyMapper {
	var out []*snapshotv1.LocalReplyMapper
	for _, m := range ms {
		h := newHeaderSet()
		h.apply(m.Headers)
		out = append(out, &snapshotv1.LocalReplyMapper{
			Expr: m.Expr, Status: m.Status, Body: m.Body, Format: localReplyFormat(m.Format), Headers: h.ops()})
	}
	return out
}

func localReplyFormat(f *model.LocalReplyFormat) *snapshotv1.LocalReplyFormat {
	if f == nil {
		return nil
	}
	return &snapshotv1.LocalReplyFormat{Text: f.Text, EscapeJson: f.EscapeJSON, OmitEmpty: f.OmitEmpty, ContentType: f.ContentType}
}
