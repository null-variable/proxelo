package kube

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/null-variable/proxelo/internal/model"
)

// telemetriesPath lists Istio's Telemetries, whose access logs and traces a
// waypoint writes.
const telemetriesPath = "/apis/telemetry.istio.io/v1/telemetries"

// istioConfigPath is istiod's own configuration, which has the providers
// Telemetries name.
const istioConfigPath = "/api/v1/namespaces/" + istioRootNamespace + "/configmaps/istio"

// istioInjectorPath has Istio's Helm values, for the cluster's name.
const istioInjectorPath = "/api/v1/namespaces/" + istioRootNamespace + "/configmaps/istio-sidecar-injector"

// istioCluster is the cluster's name in those values, or istiod's default.
func istioCluster(values string) string {
	var v struct {
		Global struct {
			MultiCluster struct {
				ClusterName string `json:"clusterName"`
			} `json:"multiCluster"`
		} `json:"global"`
	}
	_ = json.Unmarshal([]byte(values), &v)
	return cmp.Or(v.Global.MultiCluster.ClusterName, "Kubernetes")
}

type telemetry struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Selector *struct {
			MatchLabels map[string]string `json:"matchLabels,omitempty"`
		} `json:"selector,omitempty"`
		TargetRef     *istioTargetRef    `json:"targetRef,omitempty"`
		TargetRefs    []istioTargetRef   `json:"targetRefs,omitempty"`
		AccessLogging []telemetryLogging `json:"accessLogging,omitempty"`
		Tracing       []telemetryTracing `json:"tracing,omitempty"`
		Metrics       []telemetryMetrics `json:"metrics,omitempty"`
	} `json:"spec"`
}

type telemetryProvider struct {
	Name string `json:"name"`
}

type telemetryMatch struct {
	Mode string `json:"mode,omitempty"`
}

// server reports whether m takes in what a waypoint does, which is the
// server's side in Istio.
func (m *telemetryMatch) server() bool { return m == nil || m.Mode != "CLIENT" }

type telemetryLogging struct {
	Match     *telemetryMatch     `json:"match,omitempty"`
	Providers []telemetryProvider `json:"providers,omitempty"`
	Disabled  bool                `json:"disabled,omitempty"`
	Filter    *struct {
		Expression string `json:"expression"`
	} `json:"filter,omitempty"`
}

type telemetryTracing struct {
	Match                     *telemetryMatch         `json:"match,omitempty"`
	Providers                 []telemetryProvider     `json:"providers,omitempty"`
	RandomSamplingPercentage  *float64                `json:"randomSamplingPercentage,omitempty"`
	DisableSpanReporting      *bool                   `json:"disableSpanReporting,omitempty"`
	DisableContextPropagation bool                    `json:"disableContextPropagation,omitempty"`
	CustomTags                map[string]telemetryTag `json:"customTags,omitempty"`
}

type telemetryTag struct {
	Literal *struct {
		Value string `json:"value"`
	} `json:"literal,omitempty"`
	Environment *struct {
		Name         string `json:"name"`
		DefaultValue string `json:"defaultValue,omitempty"`
	} `json:"environment,omitempty"`
	Header *struct {
		Name         string `json:"name"`
		DefaultValue string `json:"defaultValue,omitempty"`
	} `json:"header,omitempty"`
	Formatter *struct {
		Value string `json:"value"`
	} `json:"formatter,omitempty"`
}

// meshConfig is what of istiod's configuration waypoints need.
type meshConfig struct {
	TrustDomain string `json:"trustDomain"`
	// TrustDomainAliases are other names of TrustDomain in policies.
	TrustDomainAliases []string `json:"trustDomainAliases"`
	ConnectTimeout     string   `json:"connectTimeout"`
	// Of connections to targets, where no DestinationRule says otherwise.
	TCPKeepalive      *tcpKeepalive    `json:"tcpKeepalive"`
	LocalityLBSetting *localitySetting `json:"localityLbSetting"`
	PathNormalization struct {
		Normalization string `json:"normalization"`
	} `json:"pathNormalization"`
	AccessLogFile      string               `json:"accessLogFile"`
	AccessLogFormat    string               `json:"accessLogFormat"`
	AccessLogEncoding  string               `json:"accessLogEncoding"`
	ExtensionProviders []*extensionProvider `json:"extensionProviders"`
	DefaultProviders   struct {
		AccessLogging []string `json:"accessLogging"`
		Tracing       []string `json:"tracing"`
		Metrics       []string `json:"metrics"`
	} `json:"defaultProviders"`
	DefaultConfig struct {
		ProxyHeaders struct {
			RequestID struct {
				Disabled bool `json:"disabled"`
			} `json:"requestId"`
			Server struct {
				Disabled bool   `json:"disabled"`
				Value    string `json:"value"`
			} `json:"server"`
			ForwardedPort struct {
				Enabled bool `json:"enabled"`
			} `json:"xForwardedPort"`
		} `json:"proxyHeaders"`
		Tracing struct {
			Sampling float64 `json:"sampling"`
		} `json:"tracing"`
	} `json:"defaultConfig"`
}

type extensionProvider struct {
	Name               string `json:"name"`
	EnvoyFileAccessLog *struct {
		Path      string `json:"path"`
		LogFormat struct {
			Text   string         `json:"text"`
			Labels map[string]any `json:"labels"`
		} `json:"logFormat"`
	} `json:"envoyFileAccessLog"`
	OpenTelemetry *struct {
		Service string `json:"service"`
		Port    int32  `json:"port"`
		HTTP    *struct {
			Path    string `json:"path"`
			Headers []struct {
				Name    string `json:"name"`
				Value   string `json:"value"`
				EnvName string `json:"envName"`
			} `json:"headers"`
		} `json:"http"`
	} `json:"opentelemetry"`
}

// parseMeshConfig reads the mesh key of istiod's ConfigMap.
func parseMeshConfig(src string) (meshConfig, error) {
	var out meshConfig
	var tree map[string]any
	if err := yaml.Unmarshal([]byte(src), &tree); err != nil {
		return out, err
	}
	b, err := json.Marshal(tree)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}

// connectTimeout is how long connecting to an endpoint may take, 10s by
// default as in istiod.
func (m *meshConfig) connectTimeout() string {
	d, err := time.ParseDuration(m.ConnectTimeout)
	if err != nil || d < time.Millisecond || d > longestTimeout {
		d = 10 * time.Second
	}
	return d.String()
}

func (m *meshConfig) provider(name string) *extensionProvider {
	for _, p := range m.ExtensionProviders {
		if strings.EqualFold(p.Name, name) {
			return p
		}
	}
	if name != "envoy" {
		return nil
	}
	// Istio's own.
	var p extensionProvider
	_ = json.Unmarshal([]byte(`{"name":"envoy","envoyFileAccessLog":{"path":"/dev/stdout"}}`), &p)
	return &p
}

// telemetries are those for svc behind g, the closest last: of the root
// namespace, of the Service's, then those with a targetRef.
func (b *builder) telemetries(g *gateway, svc service) []*telemetry {
	all := sortedRoutes(b.w.telemetries, func(t *telemetry) objectMeta { return t.Metadata })
	attached := func(t *telemetry) bool { return t.Spec.TargetRef != nil || len(t.Spec.TargetRefs) > 0 }
	ns := cmp.Or(svc.Metadata.Namespace, g.Metadata.Namespace)
	var out []*telemetry
	wide := []string{istioRootNamespace}
	if ns != istioRootNamespace {
		wide = append(wide, ns)
	}
	for _, ns := range wide {
		if i := slices.IndexFunc(all, func(t *telemetry) bool {
			return t.Metadata.Namespace == ns && !attached(t) && (t.Spec.Selector == nil || len(t.Spec.Selector.MatchLabels) == 0)
		}); i >= 0 {
			out = append(out, all[i])
		}
	}
	for _, own := range []bool{false, true} {
		for _, t := range all {
			if attached(t) && (t.Metadata.Namespace == ns) == own && b.targets(t.Metadata.Namespace, t.Spec.TargetRef, t.Spec.TargetRefs, g, svc) {
				out = append(out, t)
			}
		}
	}
	return out
}

// warnTelemetry keeps a problem of a Telemetry for its Event.
func (b *builder) warnTelemetry(t *telemetry, msg string) {
	if t == nil {
		return
	}
	key := t.Metadata.key()
	if !strings.Contains(b.telProblems[key], msg) {
		b.telProblems[key] = strings.Trim(b.telProblems[key]+"; "+msg, "; ")
	}
}

func (b *builder) telemetryWarner(t *telemetry) func(string) {
	return func(msg string) { b.warnTelemetry(t, msg) }
}

// telemetryPolicies are the access log and tracing of svc's site.
func (b *builder) telemetryPolicies(g *gateway, svc service, name, key string) []string {
	var out []string
	add := func(kind string, spec model.PolicySpec) {
		p := &model.Policy{Meta: meta(model.PolicyKind, "mesh-"+kind+"-"+name, "policy/"+kind+"/"+key), Spec: spec}
		b.policies[p.ID] = p
		out = append(out, p.ID)
	}
	ts := b.telemetries(g, svc)
	if l := b.telemetryLog(ts); l != nil {
		add("log", model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: l})
	}
	if t := b.telemetryTrace(ts, svc); t != nil {
		add("trace", model.PolicySpec{Type: model.PolicyTracing, Tracing: t})
	}
	return out
}

// telemetryLog merges the access logs of ts as istiod does; nil when there
// is none.
func (b *builder) telemetryLog(ts []*telemetry) *model.AccessLogPolicy {
	type use struct {
		filter string
		from   *telemetry
	}
	mc := &b.w.mesh
	names := mc.DefaultProviders.AccessLogging
	any := false
	for _, t := range ts {
		var own []string
		for _, l := range t.Spec.AccessLogging {
			any = true
			if l.Match.server() {
				own = append(own, providerNames(l.Providers)...)
			}
		}
		if len(own) > 0 {
			names = own
		}
	}
	if !any && len(names) == 0 {
		if mc.AccessLogFile == "" {
			return nil
		}
		format := strings.TrimSpace(mc.AccessLogFormat)
		if mc.AccessLogEncoding == "JSON" {
			labels := istioLogLabels
			if format != "" {
				labels = nil
				if json.Unmarshal([]byte(format), &labels) != nil {
					labels = istioLogLabels
				}
			}
			return b.fileLog(mc.AccessLogFile, "", labels, nil)
		}
		return b.fileLog(mc.AccessLogFile, format, nil, nil)
	}
	on := map[string]use{}
	if !any {
		for _, n := range names {
			on[n] = use{}
		}
	}
	parent := mc.DefaultProviders.AccessLogging
	for _, t := range ts {
		for _, l := range t.Spec.AccessLogging {
			if len(l.Providers) > 0 {
				parent = providerNames(l.Providers)
			}
			for _, n := range parent {
				if !slices.Contains(names, n) || !l.Match.server() {
					continue
				}
				if l.Disabled {
					delete(on, n)
					continue
				}
				u := use{from: t}
				if l.Filter != nil {
					u.filter = l.Filter.Expression
				}
				on[n] = u
			}
		}
	}
	var out *model.AccessLogPolicy
	for _, n := range slices.Sorted(maps.Keys(on)) {
		u := on[n]
		p := mc.provider(n)
		if p == nil || p.EnvoyFileAccessLog == nil {
			b.warnTelemetry(u.from, fmt.Sprintf("access log provider %q is not an envoyFileAccessLog", n))
			continue
		}
		if out != nil {
			b.warnTelemetry(u.from, fmt.Sprintf("access log provider %q: a request is logged once", n))
			continue
		}
		f := p.EnvoyFileAccessLog
		out = b.fileLog(f.Path, f.LogFormat.Text, f.LogFormat.Labels, b.telemetryWarner(u.from))
		if u.filter != "" {
			expr := logFilter(u.filter)
			if err := model.CheckLogExpr(expr); err != nil {
				b.warnTelemetry(u.from, fmt.Sprintf("every request is logged: filter %q: %v", u.filter, err))
			} else {
				out.Expr = expr
			}
		}
	}
	return out
}

func providerNames(ps []telemetryProvider) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Name
	}
	return out
}

// filterWords are the strings of a CEL expression, which stay, and the
// attributes of Envoy's request that have other names here.
var filterWords = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\brequest\.(?:path|url_path|useragent|referer|id)\b`)

func logFilter(expr string) string {
	return filterWords.ReplaceAllStringFunc(expr, func(s string) string {
		switch s {
		case "request.path":
			return "request.uri"
		case "request.url_path":
			return "request.path"
		case "request.useragent":
			return `request.headers["user-agent"]`
		case "request.referer":
			return `request.headers["referer"]`
		case "request.id":
			return `request.headers["x-request-id"]`
		}
		return s
	})
}

// istioLogText and istioLogLabels are the formats of Istio's logs that name
// none.
const istioLogText = `[%START_TIME%] "%REQ(:METHOD)% %REQ(X-ENVOY-ORIGINAL-PATH?:PATH)% %PROTOCOL%" %RESPONSE_CODE% %RESPONSE_FLAGS% ` +
	`%RESPONSE_CODE_DETAILS% %CONNECTION_TERMINATION_DETAILS% "%UPSTREAM_TRANSPORT_FAILURE_REASON%" %BYTES_RECEIVED% %BYTES_SENT% ` +
	`%DURATION% %RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)% "%REQ(X-FORWARDED-FOR)%" "%REQ(USER-AGENT)%" "%REQ(X-REQUEST-ID)%" ` +
	`"%REQ(:AUTHORITY)%" "%UPSTREAM_HOST%" %UPSTREAM_CLUSTER_RAW% %UPSTREAM_LOCAL_ADDRESS% %DOWNSTREAM_LOCAL_ADDRESS% ` +
	`%DOWNSTREAM_REMOTE_ADDRESS% %REQUESTED_SERVER_NAME% %ROUTE_NAME%`

var istioLogLabels = map[string]any{
	"start_time": "%START_TIME%", "route_name": "%ROUTE_NAME%", "method": "%REQ(:METHOD)%",
	"path": "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%", "protocol": "%PROTOCOL%", "response_code": "%RESPONSE_CODE%",
	"response_flags": "%RESPONSE_FLAGS%", "response_code_details": "%RESPONSE_CODE_DETAILS%",
	"connection_termination_details": "%CONNECTION_TERMINATION_DETAILS%", "bytes_received": "%BYTES_RECEIVED%",
	"bytes_sent": "%BYTES_SENT%", "duration": "%DURATION%", "upstream_service_time": "%RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)%",
	"x_forwarded_for": "%REQ(X-FORWARDED-FOR)%", "user_agent": "%REQ(USER-AGENT)%", "request_id": "%REQ(X-REQUEST-ID)%",
	"authority": "%REQ(:AUTHORITY)%", "upstream_host": "%UPSTREAM_HOST%", "upstream_cluster": "%UPSTREAM_CLUSTER_RAW%",
	"upstream_local_address": "%UPSTREAM_LOCAL_ADDRESS%", "downstream_local_address": "%DOWNSTREAM_LOCAL_ADDRESS%",
	"downstream_remote_address": "%DOWNSTREAM_REMOTE_ADDRESS%", "requested_server_name": "%REQUESTED_SERVER_NAME%",
	"upstream_transport_failure_reason": "%UPSTREAM_TRANSPORT_FAILURE_REASON%",
}

// fileLog is Envoy's file access log to path: JSON of labels when there are
// any, else a line of text, Istio's when empty.
func (b *builder) fileLog(path, text string, labels map[string]any, warn func(string)) *model.AccessLogPolicy {
	out := &model.AccessLogPolicy{Path: path}
	switch path {
	case "/dev/stdout":
		out.Path = "stdout"
	case "/dev/stderr":
		out.Path = "stderr"
	}
	if len(labels) > 0 {
		out.Format, out.EscapeJSON = b.logJSON(labels, warn), true
		return out
	}
	text = strings.TrimRight(text, "\r\n")
	if text == "" {
		// What of its own format has no counterpart is no news.
		text, warn = istioLogText, nil
	}
	out.Format = b.logText(strings.NewReplacer("\r", "", "\n", " ").Replace(text), warn)
	return out
}

// logNumbers are the operators whose value alone is a JSON number.
var logNumbers = []string{"%RESPONSE_CODE%", "%BYTES_RECEIVED%", "%BYTES_SENT%", "%DURATION%"}

func (b *builder) logJSON(v any, warn func(string)) string {
	switch v := v.(type) {
	case map[string]any:
		var fields []string
		for _, k := range slices.Sorted(maps.Keys(v)) {
			name, _ := json.Marshal(strings.ReplaceAll(k, "$", ""))
			fields = append(fields, string(name)+":"+b.logJSON(v[k], warn))
		}
		return "{" + strings.Join(fields, ",") + "}"
	case []any:
		var items []string
		for _, e := range v {
			items = append(items, b.logJSON(e, warn))
		}
		return "[" + strings.Join(items, ",") + "]"
	case string:
		if slices.Contains(logNumbers, v) {
			return b.logText(v, warn)
		}
		// Quoted first: no operator has a character JSON escapes.
		var quoted strings.Builder
		enc := json.NewEncoder(&quoted)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		return b.logText(strings.TrimSpace(quoted.String()), warn)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

var logOperator = regexp.MustCompile(`%%|%([A-Z_0-9]+)(?:\(([^)]*)\))?(?::[0-9]+)?%`)

// logText is an Envoy format as a template. What has no counterpart is "-",
// Envoy's own word for no value.
func (b *builder) logText(format string, warn func(string)) string {
	format = strings.ReplaceAll(format, "$", "$$")
	return logOperator.ReplaceAllStringFunc(format, func(op string) string {
		if op == "%%" {
			return "%"
		}
		m := logOperator.FindStringSubmatch(op)
		if v := b.logVariable(m[1], m[2]); v != "" {
			return v
		}
		if warn != nil {
			warn(op + " is always \"-\"")
		}
		return "-"
	})
}

func (b *builder) logVariable(op, arg string) string {
	switch op {
	case "START_TIME":
		return "${time_iso8601}"
	case "PROTOCOL":
		return "${server_protocol}"
	case "RESPONSE_CODE":
		return "${status}"
	case "BYTES_RECEIVED":
		return "${request_length}"
	case "BYTES_SENT":
		return "${body_bytes_sent}"
	case "DURATION":
		return b.millis("request_time")
	case "UPSTREAM_HOST":
		return "${upstream_addr}"
	// A waypoint's own socket is the one ambient hands it connections on: where
	// they went and came from is in their PROXY header.
	case "DOWNSTREAM_LOCAL_ADDRESS":
		return "${proxy_protocol_server_addr}:${proxy_protocol_server_port}"
	case "DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT":
		return "${proxy_protocol_server_addr}"
	case "DOWNSTREAM_LOCAL_PORT":
		return "${proxy_protocol_server_port}"
	case "DOWNSTREAM_REMOTE_ADDRESS":
		return "${remote_addr}:${remote_port}"
	case "DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT":
		return "${remote_addr}"
	case "DOWNSTREAM_DIRECT_REMOTE_ADDRESS":
		return "${proxy_protocol_addr}:${proxy_protocol_port}"
	case "DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT":
		return "${proxy_protocol_addr}"
	case "REQUESTED_SERVER_NAME":
		return "${ssl_server_name}"
	case "HOSTNAME":
		return "${hostname}"
	case "REQ":
		first, second, _ := strings.Cut(arg, "?")
		a, z := requestVariable(first), requestVariable(second)
		if a == "" || z == "" || strings.HasPrefix(strings.ToLower(first), "x-envoy-") {
			return cmp.Or(z, a)
		}
		return b.logLookup(a, model.MapTable{Entries: []model.MapEntry{{Key: "", Value: z}}, Default: a})
	case "RESP":
		first, _, _ := strings.Cut(arg, "?")
		if strings.EqualFold(first, "x-envoy-upstream-service-time") {
			return b.millis("upstream_response_time")
		}
		if n := headerVariable(first); n != "" {
			return "${sent_http_" + n + "}"
		}
	}
	return ""
}

func requestVariable(h string) string {
	switch strings.ToLower(h) {
	case ":method":
		return "${request_method}"
	case ":path":
		return "${request_uri}"
	case ":authority":
		return "${http_host}"
	case ":scheme":
		return "${scheme}"
	}
	if n := headerVariable(h); n != "" {
		return "${http_" + n + "}"
	}
	return ""
}

var headerWord = regexp.MustCompile(`^[a-z0-9_]+$`)

func headerVariable(h string) string {
	n := strings.ReplaceAll(strings.ToLower(h), "-", "_")
	if !headerWord.MatchString(n) {
		return ""
	}
	return n
}

// millis is the variable's seconds, such as 0.012, as Envoy's milliseconds.
func (b *builder) millis(variable string) string {
	return b.logLookup("${"+variable+"}", model.MapTable{Entries: []model.MapEntry{
		{Match: model.MapRegex, Key: `(?:^|[ ,])0\.0{0,2}([0-9]+)$`, Value: "$1"},
		{Match: model.MapRegex, Key: `(?:^|[ ,])([0-9]+)\.([0-9]{3})$`, Value: "$1$2"},
	}})
}

func (b *builder) logLookup(source string, t model.MapTable) string {
	return b.lookup(fmt.Sprintf("%s/%v", source, t), model.LookupSpec{Type: model.LookupMap, Source: source, Map: &t})
}

// within is "1" when source is an address in one of the networks, else empty.
func (b *builder) within(source string, networks []string) string {
	// What is no address looks up as this one.
	t := model.GeoTable{Entries: []model.GeoEntry{{Network: "255.255.255.255/32"}}}
	for _, n := range networks {
		if n != "255.255.255.255/32" {
			t.Entries = append(t.Entries, model.GeoEntry{Network: n, Value: "1"})
		}
	}
	return b.lookup(fmt.Sprintf("geo/%s/%v", source, t), model.LookupSpec{Type: model.LookupGeo, Source: source, Geo: &t})
}

func (b *builder) lookup(key string, spec model.LookupSpec) string {
	spec.Variable = "k8s_log_" + hash(key, 12)
	lk := &model.Lookup{Meta: meta(model.LookupKind, "mesh-log", "lookup/log/"+key), Spec: spec}
	b.lookups[lk.ID] = lk
	return "${" + lk.Spec.Variable + "}"
}

// telemetryTrace merges the tracing of ts as istiod does; nil when there is
// none.
func (b *builder) telemetryTrace(ts []*telemetry, svc service) *model.TracingPolicy {
	mc := &b.w.mesh
	var name string
	if d := mc.DefaultProviders.Tracing; len(d) > 0 {
		name = d[0]
	}
	// PILOT_TRACE_SAMPLING's default.
	sampling := cmp.Or(mc.DefaultConfig.Tracing.Sampling, 1)
	off, detached := false, false
	var tags map[string]telemetryTag
	var from *telemetry
	for _, t := range ts {
		for _, r := range t.Spec.Tracing {
			if !r.Match.server() {
				continue
			}
			from = t
			if len(r.Providers) > 0 {
				name = r.Providers[0].Name
			}
			if r.DisableSpanReporting != nil {
				off = *r.DisableSpanReporting
			}
			if r.CustomTags != nil {
				tags = r.CustomTags
			}
			if r.RandomSamplingPercentage != nil {
				sampling = *r.RandomSamplingPercentage
			}
			if r.DisableContextPropagation {
				detached = true
			}
		}
	}
	if name == "" || off {
		return nil
	}
	p := mc.provider(name)
	if p == nil || p.OpenTelemetry == nil || p.OpenTelemetry.HTTP == nil {
		b.warnTelemetry(from, fmt.Sprintf("tracing provider %q is not an opentelemetry one with http", name))
		return nil
	}
	o := p.OpenTelemetry
	host := o.Service
	if _, h, ok := strings.Cut(host, "/"); ok {
		host = h
	}
	out := &model.TracingPolicy{
		Endpoint:      fmt.Sprintf("http://%s:%d/%s", host, o.Port, strings.TrimPrefix(o.HTTP.Path, "/")),
		ServiceName:   svc.hostname(),
		Sampling:      strconv.FormatFloat(min(max(sampling, 0), 100), 'f', 2, 64) + "%",
		NoPropagation: detached,
	}
	for _, h := range o.HTTP.Headers {
		if h.EnvName != "" {
			b.warnTelemetry(from, fmt.Sprintf("tracing header %s: envName is of istiod's own environment", h.Name))
			continue
		}
		out.Headers = append(out.Headers, model.HeaderValue{Name: h.Name, Value: h.Value})
	}
	for _, k := range slices.Sorted(maps.Keys(tags)) {
		a := model.SpanAttribute{Name: k}
		switch t := tags[k]; {
		case t.Literal != nil:
			a.Default = t.Literal.Value
		case t.Header != nil:
			a.Value, a.Default = requestVariable(t.Header.Name), t.Header.DefaultValue
		case t.Formatter != nil:
			a.Value = b.logText(t.Formatter.Value, b.telemetryWarner(from))
		case t.Environment != nil:
			b.warnTelemetry(from, fmt.Sprintf("tag %s: the proxy's environment is not read, only defaultValue", k))
			a.Default = t.Environment.DefaultValue
		}
		if a.Value != "" || a.Default != "" {
			out.Attributes = append(out.Attributes, a)
		}
	}
	return out
}
