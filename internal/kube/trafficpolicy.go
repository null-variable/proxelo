package kube

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

// rulesOf are the DestinationRules for svc: as in istiod, those of the first
// namespace that has any, the waypoint's, the Service's, then the root one;
// those naming the Service before those with a wildcard, then the oldest
// first.
func (b *builder) rulesOf(svc service) []*destinationRule {
	if svc.Metadata.Name == "" {
		return nil
	}
	spaces := []string{svc.Metadata.Namespace, istioRootNamespace}
	if b.gateway != nil {
		spaces = append([]string{b.gateway.Metadata.Namespace}, spaces...)
	}
	rules := sortedRoutes(b.w.destinationRules, func(d *destinationRule) objectMeta { return d.Metadata })
	for _, ns := range spaces {
		var exact, wild []*destinationRule
		for _, d := range rules {
			if d.Metadata.Namespace != ns || !istioHostMatches(d.Spec.Host, ns, svc) {
				continue
			}
			if strings.HasPrefix(d.Spec.Host, "*") {
				wild = append(wild, d)
			} else {
				exact = append(exact, d)
			}
		}
		if len(exact) > 0 {
			return exact
		}
		if len(wild) > 0 {
			return wild
		}
	}
	return nil
}

// policyFor is the trafficPolicy be is reached with and the rule it is from;
// nil when no rule has one.
func (b *builder) policyFor(be backend) (*trafficPolicy, *destinationRule) {
	if !b.meshed() {
		return nil, nil
	}
	var whole, subset *trafficPolicy
	var from *destinationRule
	for _, d := range b.rulesOf(b.w.services[be.ns+"/"+be.name]) {
		if whole == nil && d.Spec.TrafficPolicy != nil {
			whole = d.Spec.TrafficPolicy
			if from == nil {
				from = d
			}
		}
		for _, s := range d.Spec.Subsets {
			if be.subset != "" && s.Name == be.subset && subset == nil && s.TrafficPolicy != nil {
				subset, from = s.TrafficPolicy, d
			}
		}
	}
	return subsetPolicy(whole, subset, be.port), from
}

// trafficPolicy is how a DestinationRule has a Service reached.
type trafficPolicy struct {
	trafficSettings
	PortLevelSettings []struct {
		Port struct {
			Number int32 `json:"number"`
		} `json:"port"`
		trafficSettings
	} `json:"portLevelSettings,omitempty"`
	ProxyProtocol *struct {
		Version string `json:"version,omitempty"`
	} `json:"proxyProtocol,omitempty"`
	RetryBudget *struct {
		Percent             *float64 `json:"percent,omitempty"`
		MinRetryConcurrency uint32   `json:"minRetryConcurrency,omitempty"`
	} `json:"retryBudget,omitempty"`
	Tunnel *struct{} `json:"tunnel,omitempty"`
}

// trafficSettings are those a port can have of its own.
type trafficSettings struct {
	ConnectionPool   *connectionPool   `json:"connectionPool,omitempty"`
	LoadBalancer     *loadBalancer     `json:"loadBalancer,omitempty"`
	OutlierDetection *outlierDetection `json:"outlierDetection,omitempty"`
	TLS              *clientTLS        `json:"tls,omitempty"`
}

type connectionPool struct {
	TCP *struct {
		MaxConnections        int32         `json:"maxConnections,omitempty"`
		ConnectTimeout        *string       `json:"connectTimeout,omitempty"`
		IdleTimeout           *string       `json:"idleTimeout,omitempty"`
		MaxConnectionDuration *string       `json:"maxConnectionDuration,omitempty"`
		TCPKeepalive          *tcpKeepalive `json:"tcpKeepalive,omitempty"`
	} `json:"tcp,omitempty"`
	HTTP *struct {
		HTTP1MaxPendingRequests  int32     `json:"http1MaxPendingRequests,omitempty"`
		HTTP2MaxRequests         int32     `json:"http2MaxRequests,omitempty"`
		MaxRequestsPerConnection int32     `json:"maxRequestsPerConnection,omitempty"`
		MaxRetries               int32     `json:"maxRetries,omitempty"`
		IdleTimeout              *string   `json:"idleTimeout,omitempty"`
		H2UpgradePolicy          string    `json:"h2UpgradePolicy,omitempty"`
		UseClientProtocol        bool      `json:"useClientProtocol,omitempty"`
		MaxConcurrentStreams     int32     `json:"maxConcurrentStreams,omitempty"`
		HTTP2KeepAlive           *struct{} `json:"http2KeepAlive,omitempty"`
	} `json:"http,omitempty"`
}

type loadBalancer struct {
	Simple         string `json:"simple,omitempty"`
	ConsistentHash *struct {
		HTTPHeaderName         string `json:"httpHeaderName,omitempty"`
		HTTPQueryParameterName string `json:"httpQueryParameterName,omitempty"`
		UseSourceIP            bool   `json:"useSourceIp,omitempty"`
		HTTPCookie             *struct {
			Name       string  `json:"name"`
			Path       string  `json:"path,omitempty"`
			TTL        *string `json:"ttl,omitempty"`
			Attributes []struct {
				Name  string `json:"name"`
				Value string `json:"value,omitempty"`
			} `json:"attributes,omitempty"`
		} `json:"httpCookie,omitempty"`
	} `json:"consistentHash,omitempty"`
	LocalityLBSetting  *localitySetting `json:"localityLbSetting,omitempty"`
	ZoneAwareLBSetting *localitySetting `json:"zoneAwareLbSetting,omitempty"`
	BackendUtilization *struct{}        `json:"backendUtilization,omitempty"`
	Warmup             *warmup          `json:"warmup,omitempty"`
	// Deprecated for warmup, which goes before it.
	WarmupDurationSecs *string `json:"warmupDurationSecs,omitempty"`
}

type warmup struct {
	Duration       *string  `json:"duration,omitempty"`
	MinimumPercent *float64 `json:"minimumPercent,omitempty"`
	Aggression     *float64 `json:"aggression,omitempty"`
}

type tcpKeepalive struct {
	Probes   uint32  `json:"probes,omitempty"`
	Time     *string `json:"time,omitempty"`
	Interval *string `json:"interval,omitempty"`
}

// over is k with what it leaves out taken from base, as istiod does with
// the mesh's.
func (k *tcpKeepalive) over(base *tcpKeepalive) *tcpKeepalive {
	if k == nil || base == nil {
		return cmp.Or(k, base)
	}
	return &tcpKeepalive{Probes: cmp.Or(k.Probes, base.Probes), Time: cmp.Or(k.Time, base.Time), Interval: cmp.Or(k.Interval, base.Interval)}
}

type localitySetting struct {
	Enabled    *bool      `json:"enabled,omitempty"`
	Distribute []struct{} `json:"distribute,omitempty"`
	Failover   []struct {
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"failover,omitempty"`
	FailoverPriority []string `json:"failoverPriority,omitempty"`
}

type outlierDetection struct {
	// Deprecated, and ignored by istiod.
	ConsecutiveErrors              int32    `json:"consecutiveErrors,omitempty"`
	Consecutive5xxErrors           *uint32  `json:"consecutive5xxErrors,omitempty"`
	ConsecutiveGatewayErrors       *uint32  `json:"consecutiveGatewayErrors,omitempty"`
	ConsecutiveLocalOriginFailures *uint32  `json:"consecutiveLocalOriginFailures,omitempty"`
	FailurePercentageThreshold     *uint32  `json:"failurePercentageThreshold,omitempty"`
	Interval                       *string  `json:"interval,omitempty"`
	BaseEjectionTime               *string  `json:"baseEjectionTime,omitempty"`
	MaxEjectionPercent             int32    `json:"maxEjectionPercent,omitempty"`
	MinHealthPercent               int32    `json:"minHealthPercent,omitempty"`
	SplitExternalLocalOriginErrors bool     `json:"splitExternalLocalOriginErrors,omitempty"`
	HTTPErrorCodes                 []uint32 `json:"outlierDetectionHttpErrorCodes,omitempty"`
}

type clientTLS struct {
	Mode               string   `json:"mode,omitempty"`
	SNI                string   `json:"sni,omitempty"`
	CredentialName     string   `json:"credentialName,omitempty"`
	CACredentialName   string   `json:"caCertCredentialName,omitempty"`
	ClientCertificate  string   `json:"clientCertificate,omitempty"`
	PrivateKey         string   `json:"privateKey,omitempty"`
	CACertificates     string   `json:"caCertificates,omitempty"`
	CACRL              string   `json:"caCrl,omitempty"`
	SubjectAltNames    []string `json:"subjectAltNames,omitempty"`
	InsecureSkipVerify *bool    `json:"insecureSkipVerify,omitempty"`
}

// forPort is the policy for a Service port: the settings of the port
// replace the others whole, those it leaves out too. The second result
// reports whether the port has settings.
func (t *trafficPolicy) forPort(port int32) (*trafficPolicy, bool) {
	if t == nil {
		return nil, false
	}
	for _, p := range t.PortLevelSettings {
		if p.Port.Number == port {
			return &trafficPolicy{trafficSettings: p.trafficSettings}, true
		}
	}
	return t, false
}

// subsetPolicy is the policy for a port of a subset: what the subset sets
// goes before what the whole rule does.
func subsetPolicy(whole, subset *trafficPolicy, port int32) *trafficPolicy {
	whole, _ = whole.forPort(port)
	if subset == nil {
		return whole
	}
	subset, own := subset.forPort(port)
	if whole == nil {
		return subset
	}
	out := *whole
	if subset.ConnectionPool != nil || own {
		out.ConnectionPool = subset.ConnectionPool
	}
	if subset.OutlierDetection != nil || own {
		out.OutlierDetection = subset.OutlierDetection
	}
	if subset.LoadBalancer != nil || own {
		out.LoadBalancer = subset.LoadBalancer
	}
	if subset.TLS != nil || own {
		out.TLS = subset.TLS
	}
	if subset.Tunnel != nil {
		out.Tunnel = subset.Tunnel
	}
	if subset.ProxyProtocol != nil {
		out.ProxyProtocol = subset.ProxyProtocol
	}
	if subset.RetryBudget != nil {
		out.RetryBudget = subset.RetryBudget
	}
	return &out
}

// warnRule keeps a problem of a DestinationRule for its Event.
func (b *builder) warnRule(d *destinationRule, msg string) {
	key := d.Metadata.key()
	if !strings.Contains(b.drProblems[key], msg) {
		b.drProblems[key] = strings.Trim(b.drProblems[key]+"; "+msg, "; ")
	}
}

// variableName is what the names of $cookie_, $arg_ and, with its dashes
// replaced, $http_ variables take.
var variableName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// applyPolicy sets on u, the upstream of be, what t of d says. What cannot
// be followed is reported on d; the error is for TLS that cannot be set up,
// as be must not be sent to without it.
func (b *builder) applyPolicy(u *model.UpstreamSpec, be backend, t *trafficPolicy, d *destinationRule) string {
	warn := func(format string, a ...any) { b.warnRule(d, "trafficPolicy: "+fmt.Sprintf(format, a...)) }
	duration := func(field string, v *string) string {
		out, p := gatewayDuration(v)
		if !p.ok() {
			warn("%s: %s", field, p.message)
		}
		return out
	}
	if t.Tunnel != nil {
		warn("tunnel is not supported")
	}
	if p := t.ProxyProtocol; p != nil {
		switch p.Version {
		case "", "V1":
			u.ProxyProtocol = 1
		case "V2":
			u.ProxyProtocol = 2
		default:
			warn("proxyProtocol version %s is not supported", p.Version)
		}
	}
	var circuit model.CircuitBreaker
	if c := t.ConnectionPool; c != nil {
		if h := c.HTTP; h != nil && !be.l4 {
			circuit.MaxRequests = uint32(max(h.HTTP2MaxRequests, 0))
			circuit.MaxRetries = uint32(max(h.MaxRetries, 0))
			u.Keepalive.MaxRequests = uint32(max(h.MaxRequestsPerConnection, 0))
			u.Keepalive.Timeout = duration("http.idleTimeout", h.IdleTimeout)
			if h.HTTP1MaxPendingRequests > 0 {
				warn("http1MaxPendingRequests is not supported")
			}
			if h.UseClientProtocol {
				warn("useClientProtocol is not supported")
			}
			if h.MaxConcurrentStreams > 0 {
				warn("maxConcurrentStreams is not supported")
			}
			if h.HTTP2KeepAlive != nil {
				warn("http2KeepAlive is not supported")
			}
		}
		if s := c.TCP; s != nil {
			circuit.MaxConnections = uint32(max(s.MaxConnections, 0))
			if s.TCPKeepalive != nil {
				u.TCPKeepalive = keepaliveOf(s.TCPKeepalive.over(b.w.mesh.TCPKeepalive), duration)
			}
			if be.l4 {
				if s.ConnectTimeout != nil || s.IdleTimeout != nil || s.MaxConnectionDuration != nil {
					warn("connectTimeout, idleTimeout and maxConnectionDuration apply to HTTP ports only")
				}
			} else {
				duration("tcp.connectTimeout", s.ConnectTimeout)
				u.Keepalive.MaxAge = duration("tcp.maxConnectionDuration", s.MaxConnectionDuration)
				if u.Keepalive.Timeout == "" {
					u.Keepalive.Timeout = duration("tcp.idleTimeout", s.IdleTimeout)
				}
			}
		}
	}
	if r := t.RetryBudget; r != nil && !be.l4 {
		percent := 20.0
		if r.Percent != nil {
			percent = *r.Percent
		}
		circuit.MaxRetries = 0
		circuit.RetryBudget = &model.RetryBudget{Percent: uint32(min(max(math.Round(percent), 1), 100)), MinConcurrency: r.MinRetryConcurrency}
	}
	if circuit != (model.CircuitBreaker{}) {
		u.CircuitBreaker = &circuit
	}
	b.applyBalancing(u, be, t, warn, duration)
	if o := t.OutlierDetection; o != nil {
		// Envoy's defaults: 5 errors in a row, gateway errors not counted.
		od := model.OutlierDetection{ConsecutiveErrors: 5, MaxEjectionPercent: uint32(max(o.MaxEjectionPercent, 0)),
			Interval: duration("interval", o.Interval), BaseEjectionTime: duration("baseEjectionTime", o.BaseEjectionTime)}
		if o.Consecutive5xxErrors != nil {
			od.ConsecutiveErrors = *o.Consecutive5xxErrors
		}
		if o.ConsecutiveGatewayErrors != nil {
			od.ConsecutiveGatewayErrors = *o.ConsecutiveGatewayErrors
		}
		if f := o.FailurePercentageThreshold; f != nil && *f > 0 {
			od.FailurePercentage = &model.OutlierFailurePercentage{Threshold: *f}
		}
		if od.ConsecutiveErrors != 0 || od.ConsecutiveGatewayErrors != 0 || od.FailurePercentage != nil {
			u.OutlierDetection = &od
		}
		if o.SplitExternalLocalOriginErrors {
			warn("splitExternalLocalOriginErrors is not supported")
		}
		if o.MinHealthPercent > 0 {
			warn("minHealthPercent is not supported")
		}
		if len(o.HTTPErrorCodes) > 0 {
			warn("outlierDetectionHttpErrorCodes is not supported")
		}
	}
	// A BackendTLSPolicy goes before the rule's TLS.
	if t.TLS == nil || u.TLS != nil {
		return ""
	}
	tls, err := b.ruleTLS(t.TLS, be)
	if err != "" {
		b.warnRule(d, "trafficPolicy: "+err)
		return err
	}
	u.TLS = tls
	return ""
}

// regions is the region of each zone of the nodes and of be's endpoints.
func (b *builder) regions(be backend) map[string]string {
	out := maps.Clone(b.w.regions)
	if out == nil {
		out = map[string]string{}
	}
	if e := b.w.services[be.ns+"/"+be.name].entry; e != nil {
		for _, p := range e.endpoints {
			if region, zone := entryLocality(p.Locality); zone != "" {
				out[zone] = region
			}
		}
	}
	return out
}

// keepaliveOf is k for an upstream; nil for nil.
func keepaliveOf(k *tcpKeepalive, duration func(string, *string) string) *model.TCPKeepalive {
	if k == nil {
		return nil
	}
	return &model.TCPKeepalive{Probes: k.Probes, Time: duration("tcpKeepalive.time", k.Time), Interval: duration("tcpKeepalive.interval", k.Interval)}
}

func (b *builder) applyBalancing(u *model.UpstreamSpec, be backend, t *trafficPolicy, warn func(string, ...any), duration func(string, *string) string) {
	l := t.LoadBalancer
	if l == nil {
		l = &loadBalancer{}
	}
	// As in Istio, endpoints nearby go first only when outlier detection
	// tells when to leave them.
	local := t.OutlierDetection != nil
	// The rule's setting replaces the mesh's whole.
	set := cmp.Or(l.LocalityLBSetting, l.ZoneAwareLBSetting, b.w.mesh.LocalityLBSetting)
	failover := map[string]string{}
	if set != nil {
		if set.Enabled != nil && !*set.Enabled {
			local = false
		} else {
			if len(set.Distribute)+len(set.FailoverPriority) > 0 {
				warn("locality distribute and failoverPriority are not supported")
			}
			if len(set.Failover) > 0 && !local {
				warn("locality failover needs outlierDetection")
			}
			for _, f := range set.Failover {
				failover[f.From] = f.To
			}
		}
	}
	u.PreferZone = u.PreferZone || local
	if u.PreferZone {
		if regions := b.regions(be); len(regions) > 0 {
			u.LocalityFailover = &model.LocalityFailover{Regions: regions, Failover: failover}
		} else if len(failover) > 0 {
			warn("locality failover: no node or endpoint has a region")
		}
	}
	// As in Istio, for round robin and least request only.
	if l.ConsistentHash == nil && l.Simple != "RANDOM" && l.Simple != "PASSTHROUGH" {
		if w := l.Warmup; w != nil {
			if d := duration("warmup.duration", w.Duration); d != "" {
				u.Warmup = &model.Warmup{Duration: d, MinPercent: w.MinimumPercent}
				if w.Aggression != nil {
					u.Warmup.Aggression = *w.Aggression
				}
			}
		} else if d := duration("warmupDurationSecs", l.WarmupDurationSecs); d != "" {
			u.Warmup = &model.Warmup{Duration: d}
		}
	} else if l.Warmup != nil || l.WarmupDurationSecs != nil {
		warn("warmup applies to ROUND_ROBIN and LEAST_REQUEST only")
	}
	if l.BackendUtilization != nil {
		warn("backendUtilization is not supported")
	}
	h := l.ConsistentHash
	if h == nil {
		switch l.Simple {
		case "", "UNSPECIFIED":
		case "ROUND_ROBIN":
			u.Balancing.Algorithm = model.RoundRobin
		case "LEAST_REQUEST", "LEAST_CONN":
			u.Balancing.Algorithm = model.LeastConn
		case "RANDOM":
			u.Balancing.Algorithm = model.Random
		default:
			warn("load balancer %s is not supported", l.Simple)
		}
		return
	}
	key := ""
	switch {
	case h.UseSourceIP:
		key = "$remote_addr"
	case be.l4:
		// Connections have no headers to hash.
		return
	case h.HTTPHeaderName != "":
		if n := strings.ReplaceAll(strings.ToLower(h.HTTPHeaderName), "-", "_"); variableName.MatchString(n) {
			key = "$http_" + n
		}
	case h.HTTPQueryParameterName != "":
		if variableName.MatchString(h.HTTPQueryParameterName) {
			key = "$arg_" + h.HTTPQueryParameterName
		}
	case h.HTTPCookie != nil && h.HTTPCookie.TTL != nil:
		// The proxy makes the cookie when the client has none.
		c := h.HTTPCookie
		st := &model.Sticky{Type: model.StickyCookie, Cookie: c.Name, Path: c.Path, MaxAge: duration("httpCookie.ttl", c.TTL)}
		for _, a := range c.Attributes {
			switch strings.ToLower(a.Name) {
			case "domain":
				st.Domain = a.Value
			case "httponly":
				st.HTTPOnly = true
			case "secure":
				st.Secure = true
			case "samesite":
				st.SameSite = strings.ToLower(a.Value)
			default:
				warn("cookie attribute %s is not supported", a.Name)
			}
		}
		u.Sticky = st
		return
	case h.HTTPCookie != nil:
		if variableName.MatchString(h.HTTPCookie.Name) {
			key = "$cookie_" + h.HTTPCookie.Name
		}
	default:
		return
	}
	if key == "" {
		warn("consistentHash takes names of letters, digits and _")
		return
	}
	u.Balancing = model.Balancing{Algorithm: model.HashConsistent, Key: key}
}

// ruleTLS is the TLS a DestinationRule asks for; nil for none. Secrets are
// of the waypoint's namespace, as in istiod.
func (b *builder) ruleTLS(c *clientTLS, be backend) (*model.UpstreamTLS, string) {
	switch c.Mode {
	case "", "DISABLE", "ISTIO_MUTUAL":
		// ztunnel has the mesh's own TLS.
		return nil, ""
	case "SIMPLE", "MUTUAL":
	default:
		return nil, fmt.Sprintf("tls mode %s is not supported", c.Mode)
	}
	if c.CACRL != "" || c.ClientCertificate != "" || c.PrivateKey != "" || c.CACertificates != "" && c.CACertificates != "system" {
		return nil, "tls takes certificates from credentialName, not from files"
	}
	name := strings.ToLower(c.SNI)
	if name == "" {
		// Empty for the name each request is sent to.
		if svc := b.w.services[be.ns+"/"+be.name]; !svc.entry.dynamicDNS() {
			name = svc.hostname()
		}
	}
	t := &model.UpstreamTLS{ServerName: name, SNI: true, Depth: 9, Verify: c.InsecureSkipVerify == nil || !*c.InsecureSkipVerify}
	if t.Verify {
		for _, n := range c.SubjectAltNames {
			if strings.Contains(n, "://") {
				t.VerifyURIs = append(t.VerifyURIs, n)
			} else {
				t.VerifyDNSNames = append(t.VerifyDNSNames, strings.ToLower(n))
			}
		}
	}
	ns := b.gateway.Metadata.Namespace
	if c.Mode == "MUTUAL" {
		if c.CredentialName == "" {
			return nil, "tls mode MUTUAL needs credentialName"
		}
		crt, err := b.cert(ns, c.CredentialName, "Gateway/"+b.gateway.Metadata.key())
		if err != "" {
			return nil, err
		}
		t.Certificate = crt.ID
	}
	if ca := cmp.Or(c.CACredentialName, c.CredentialName); ca != "" && t.Verify {
		sec, ok := b.w.secrets[ns+"/"+ca+caSuffix]
		if !ok {
			sec, ok = b.w.secrets[ns+"/"+ca]
		}
		if !ok {
			return nil, fmt.Sprintf("no Secret %s/%s", ns, ca)
		}
		t.CA = string(sec.Data["ca.crt"])
		if t.CA == "" {
			return nil, fmt.Sprintf("Secret %s/%s has no ca.crt", ns, ca)
		}
	}
	return t, ""
}

// caSuffix ends the name of a Secret with only the CA of a credentialName.
const caSuffix = "-cacert"

// tls are the TLS settings anywhere in the policy.
func (t *trafficPolicy) tls() []*clientTLS {
	if t == nil {
		return nil
	}
	out := []*clientTLS{t.TLS}
	for _, p := range t.PortLevelSettings {
		out = append(out, p.TLS)
	}
	return slices.DeleteFunc(out, func(c *clientTLS) bool { return c == nil })
}

// readCredentials adds the Secrets DestinationRules name to w.secrets. Those
// with only a CA are not of type kubernetes.io/tls, the only ones listed.
// Like istiod, it looks in the namespace of the waypoint.
func (k *Controller) readCredentials(ctx context.Context, w *world) error {
	names := map[string]bool{}
	for _, d := range w.destinationRules {
		all := d.Spec.TrafficPolicy.tls()
		for _, s := range d.Spec.Subsets {
			all = append(all, s.TrafficPolicy.tls()...)
		}
		for _, c := range all {
			for _, n := range []string{c.CredentialName, c.CACredentialName} {
				if n != "" {
					names[n], names[n+caSuffix] = true, true
				}
			}
		}
	}
	gws, _ := ourGateways(w)
	for _, g := range gws {
		if !isWaypoint(g) {
			continue
		}
		for n := range names {
			key := g.Metadata.Namespace + "/" + n
			if _, ok := w.secrets[key]; ok {
				continue
			}
			var s secret
			err := k.c.get(ctx, fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", g.Metadata.Namespace, url.PathEscape(n)), &s)
			if errors.Is(err, errNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			w.secrets[key] = s.renamed()
		}
	}
	return nil
}

// renamed gives the data of a Secret with Istio's generic keys those of a
// kubernetes.io/tls one.
func (s secret) renamed() secret {
	data := maps.Clone(s.Data)
	for from, to := range map[string]string{"cert": "tls.crt", "key": "tls.key", "cacert": "ca.crt"} {
		if v := data[from]; len(v) > 0 {
			data[to] = v
		}
	}
	s.Data = data
	return s
}
