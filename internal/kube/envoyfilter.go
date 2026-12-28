package kube

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/parse"

	"github.com/null-variable/proxelo/internal/model"
)

// envoyFiltersPath lists Istio's EnvoyFilters. There is no Envoy here: the
// patches that have an equivalent are converted, the others reported.
const envoyFiltersPath = "/apis/networking.istio.io/v1alpha3/envoyfilters"

const (
	hcmFilter       = "envoy.filters.network.http_connection_manager"
	routerFilter    = "envoy.filters.http.router"
	localLimitType  = "envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit"
	faultFilterType = "envoy.extensions.filters.http.fault.v3.HTTPFault"
	luaFilterType   = "envoy.extensions.filters.http.lua.v3.Lua"
)

type envoyFilter struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		TargetRefs    []istioTargetRef `json:"targetRefs,omitempty"`
		Priority      int32            `json:"priority,omitempty"`
		ConfigPatches []envoyPatch     `json:"configPatches,omitempty"`
	} `json:"spec"`
}

type envoyPatch struct {
	ApplyTo string `json:"applyTo"`
	Match   struct {
		Context  string          `json:"context,omitempty"`
		Proxy    json.RawMessage `json:"proxy,omitempty"`
		Listener *struct {
			Name        string `json:"name,omitempty"`
			PortNumber  uint32 `json:"portNumber,omitempty"`
			FilterChain *struct {
				Name                 string `json:"name,omitempty"`
				SNI                  string `json:"sni,omitempty"`
				TransportProtocol    string `json:"transportProtocol,omitempty"`
				ApplicationProtocols string `json:"applicationProtocols,omitempty"`
				DestinationPort      uint32 `json:"destinationPort,omitempty"`
				Filter               *struct {
					Name      string `json:"name,omitempty"`
					SubFilter *struct {
						Name string `json:"name,omitempty"`
					} `json:"subFilter,omitempty"`
				} `json:"filter,omitempty"`
			} `json:"filterChain,omitempty"`
		} `json:"listener,omitempty"`
		RouteConfiguration *struct {
			PortNumber uint32 `json:"portNumber,omitempty"`
			PortName   string `json:"portName,omitempty"`
			Gateway    string `json:"gateway,omitempty"`
			Name       string `json:"name,omitempty"`
			Vhost      *struct {
				Name       string `json:"name,omitempty"`
				DomainName string `json:"domainName,omitempty"`
				Route      *struct {
					Name   string `json:"name,omitempty"`
					Action string `json:"action,omitempty"`
				} `json:"route,omitempty"`
			} `json:"vhost,omitempty"`
		} `json:"routeConfiguration,omitempty"`
	} `json:"match"`
	Patch struct {
		Operation string         `json:"operation,omitempty"`
		Value     map[string]any `json:"value,omitempty"`
	} `json:"patch"`
}

// envoyResult is what the EnvoyFilters of one site come to.
type envoyResult struct {
	policies []string
	fault    *model.Fault
}

func (b *builder) warnEnvoy(f *envoyFilter, msg string) {
	key := f.Metadata.key()
	if !strings.Contains(b.efProblems[key], msg) {
		b.efProblems[key] = strings.Trim(b.efProblems[key]+"; "+msg, "; ")
	}
}

// envoyFilters converts the EnvoyFilters for svc's site for port, in the
// order istiod applies them: the lowest priority first, then those of the
// root namespace, then the oldest.
func (b *builder) envoyFilters(g *gateway, svc service, port int32) envoyResult {
	var fs []*envoyFilter
	for _, f := range sortedRoutes(b.w.envoyFilters, func(f *envoyFilter) objectMeta { return f.Metadata }) {
		// A waypoint takes only those with targetRefs.
		if len(f.Spec.TargetRefs) > 0 && b.targets(f.Metadata.Namespace, nil, f.Spec.TargetRefs, g, svc) {
			fs = append(fs, f)
		}
	}
	root := func(f *envoyFilter) int {
		if f.Metadata.Namespace == istioRootNamespace {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(fs, func(a, c *envoyFilter) int {
		return cmp.Or(cmp.Compare(a.Spec.Priority, c.Spec.Priority), cmp.Compare(root(a), root(c)))
	})

	var out envoyResult
	var headers model.HeadersPolicy
	// A route's local_ratelimit settings replace those of the filter, and
	// do nothing without it.
	type limit struct {
		from *envoyFilter
		conf map[string]any
	}
	var limits []limit
	var routeLimit *limit
	type script struct {
		from *envoyFilter
		code string
	}
	var scripts []script
	for _, f := range fs {
		for i := range f.Spec.ConfigPatches {
			p := &f.Spec.ConfigPatches[i]
			on, err := p.matches(port)
			if err != nil {
				b.warnEnvoy(f, fmt.Sprintf("configPatches[%d]: %v", i, err))
				continue
			}
			if !on {
				continue
			}
			value, _ := snakeKeys(p.Patch.Value).(map[string]any)
			warn := func(err error) {
				if err != nil {
					b.warnEnvoy(f, fmt.Sprintf("configPatches[%d]: %v", i, err))
				}
			}
			if p.ApplyTo != "HTTP_FILTER" {
				if c, ok := value["typed_per_filter_config"].(map[string]any); ok {
					for name, v := range c {
						if typ, conf := typedConfig(v); typ == localLimitType {
							routeLimit = &limit{f, conf}
						} else {
							warn(fmt.Errorf("typed_per_filter_config of %s is not supported", name))
						}
					}
				}
				warn(envoyHeaders(value, &headers))
				continue
			}
			switch typ, conf := typedConfig(value["typed_config"]); typ {
			case localLimitType:
				limits = append(limits, limit{f, conf})
			case luaFilterType:
				code, err := envoyLua(conf)
				warn(err)
				if err == nil && code != "" {
					// Without a filter to go before, it goes first.
					at := 0
					if p.Patch.Operation == "ADD" || p.subFilter() == routerFilter {
						at = len(scripts)
					}
					scripts = slices.Insert(scripts, at, script{f, code})
				}
			case faultFilterType:
				fault, err := envoyFault(conf)
				warn(err)
				if err == nil && fault != nil {
					out.fault = fault
				}
			default:
				warn(fmt.Errorf("HTTP filter %s is not supported", cmp.Or(typ, fmt.Sprint(value["name"]))))
			}
		}
	}

	key := fmt.Sprintf("%s:%d", svc.Metadata.key(), port)
	name := strings.ReplaceAll(key, "/", "-")
	add := func(kind string, spec model.PolicySpec) error {
		pol := &model.Policy{Meta: meta(model.PolicyKind, "mesh-envoy-"+kind+"-"+name, "policy/envoy-"+kind+"/"+g.Metadata.key()+"/"+key), Spec: spec}
		if es := model.Validate(pol); len(es) > 0 {
			return es.Err()
		}
		b.policies[pol.ID] = pol
		out.policies = append(out.policies, pol.ID)
		return nil
	}
	for i, l := range limits {
		if routeLimit != nil {
			l = *routeLimit
		}
		r, err := envoyRateLimit(l.conf)
		if err == nil && r != nil {
			err = add("limit"+strconv.Itoa(i), model.PolicySpec{Type: model.PolicyRateLimit, RateLimit: r})
		}
		if err != nil {
			b.warnEnvoy(l.from, "local_ratelimit: "+err.Error())
		}
	}
	for i, s := range scripts {
		sha, err := b.luaModule()
		if err == nil {
			err = add("lua"+strconv.Itoa(i), model.PolicySpec{Type: model.PolicyWasm, Wasm: &model.WasmPolicy{
				Module: sha, Configuration: s.code, FailLate: true, RequestBody: strings.Contains(s.code, "body"),
			}})
		}
		if err != nil {
			b.warnEnvoy(s.from, "lua: "+err.Error())
		}
	}
	if h := headers; len(h.Request.Set)+len(h.Request.Add)+len(h.Request.Remove)+len(h.Response.Set)+len(h.Response.Add)+len(h.Response.Remove) > 0 {
		if err := add("headers", model.PolicySpec{Type: model.PolicyHeaders, Headers: &h}); err != nil {
			for _, f := range fs {
				b.warnEnvoy(f, "headers: "+err.Error())
			}
		}
	}
	return out
}

// matches reports whether p applies to a waypoint's HTTP traffic to port.
// An error says what of p has no equivalent.
func (p *envoyPatch) matches(port int32) (bool, error) {
	m := &p.Match
	// A waypoint is patched as an inbound sidecar.
	switch m.Context {
	case "", "ANY", "SIDECAR_INBOUND":
	default:
		return false, nil
	}
	if len(m.Proxy) > 0 && string(m.Proxy) != "null" && string(m.Proxy) != "{}" {
		return false, fmt.Errorf("match.proxy is not supported")
	}
	op := p.Patch.Operation
	switch p.ApplyTo {
	case "HTTP_FILTER":
		sub := ""
		if l := m.Listener; l != nil {
			if l.Name != "" || l.PortNumber != 0 {
				return false, fmt.Errorf("a listener match by name or port is not supported")
			}
			if c := l.FilterChain; c != nil {
				if c.Name != "" || c.SNI != "" || c.TransportProtocol != "" || c.ApplicationProtocols != "" || c.DestinationPort != 0 {
					return false, fmt.Errorf("a filterChain match is only supported by filter")
				}
				if c.Filter != nil {
					if c.Filter.Name != "" && c.Filter.Name != hcmFilter {
						return false, nil
					}
					if c.Filter.SubFilter != nil {
						sub = c.Filter.SubFilter.Name
					}
				}
			}
		}
		switch {
		case op == "ADD", op == "INSERT_FIRST", op == "INSERT_BEFORE" && (sub == "" || sub == routerFilter):
			return true, nil
		case op == "INSERT_BEFORE", op == "INSERT_AFTER":
			return false, fmt.Errorf("%s is only supported as INSERT_BEFORE %s", op, routerFilter)
		}
		return false, fmt.Errorf("operation %s of HTTP_FILTER is not supported", op)
	case "ROUTE_CONFIGURATION", "VIRTUAL_HOST", "HTTP_ROUTE":
		if op != "MERGE" {
			return false, fmt.Errorf("operation %s of %s is not supported", op, p.ApplyTo)
		}
		r := m.RouteConfiguration
		if r == nil {
			return true, nil
		}
		if r.PortNumber != 0 || r.PortName != "" || r.Gateway != "" || r.Name != "" {
			return false, fmt.Errorf("a routeConfiguration match is only supported by vhost name")
		}
		if v := r.Vhost; v != nil {
			if v.DomainName != "" || v.Route != nil && (v.Route.Name != "" || v.Route.Action != "" && v.Route.Action != "ANY") {
				return false, fmt.Errorf("a routeConfiguration match is only supported by vhost name")
			}
			return v.Name == "" || v.Name == fmt.Sprintf("inbound|http|%d", port), nil
		}
		return true, nil
	}
	return false, fmt.Errorf("applyTo %s is not supported", p.ApplyTo)
}

// subFilter is the HTTP filter p is placed by.
func (p *envoyPatch) subFilter() string {
	if l := p.Match.Listener; l != nil && l.FilterChain != nil && l.FilterChain.Filter != nil && l.FilterChain.Filter.SubFilter != nil {
		return l.FilterChain.Filter.SubFilter.Name
	}
	return ""
}

// snakeKeys names the fields of v as the proto does: protobuf JSON takes
// both request_headers_to_add and requestHeadersToAdd.
func snakeKeys(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			// Names of filters and types are no fields.
			if !strings.ContainsAny(k, ".@/-") {
				var s strings.Builder
				for _, r := range k {
					if unicode.IsUpper(r) {
						s.WriteByte('_')
					}
					s.WriteRune(unicode.ToLower(r))
				}
				k = s.String()
			}
			out[k] = snakeKeys(e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = snakeKeys(e)
		}
		return out
	}
	return v
}

// typedConfig is the message name and the fields of an Any, also one
// wrapped in a TypedStruct.
func typedConfig(v any) (string, map[string]any) {
	m, _ := v.(map[string]any)
	typ, _ := m["@type"].(string)
	if strings.HasSuffix(typ, ".TypedStruct") {
		typ, _ = m["type_url"].(string)
		m, _ = m["value"].(map[string]any)
	}
	m = maps.Clone(m)
	delete(m, "@type")
	return typ[strings.LastIndex(typ, "/")+1:], m
}

// only fails when m has a field that is not one of names.
func only(m map[string]any, names ...string) error {
	var other []string
	for k := range m {
		if !slices.Contains(names, k) {
			other = append(other, k)
		}
	}
	if len(other) == 0 {
		return nil
	}
	slices.Sort(other)
	return fmt.Errorf("%s not supported", strings.Join(other, ", "))
}

// decode reads v, parsed JSON, into out.
func decode(v, out any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

type envoyHeader struct {
	Header struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"header"`
	Append       *bool  `json:"append"`
	AppendAction string `json:"append_action"`
}

// envoyHeaders adds the header changes of a route patch to h.
func envoyHeaders(value map[string]any, h *model.HeadersPolicy) error {
	if err := only(value, "typed_per_filter_config", "request_headers_to_add", "request_headers_to_remove",
		"response_headers_to_add", "response_headers_to_remove"); err != nil {
		return err
	}
	for _, d := range []struct {
		prefix string
		ops    *model.HeaderOps
		resp   bool
	}{{"request", &h.Request, false}, {"response", &h.Response, true}} {
		var add []envoyHeader
		var remove []string
		if err := decode(value[d.prefix+"_headers_to_add"], &add); err != nil {
			return fmt.Errorf("%s_headers_to_add: %w", d.prefix, err)
		}
		if err := decode(value[d.prefix+"_headers_to_remove"], &remove); err != nil {
			return fmt.Errorf("%s_headers_to_remove: %w", d.prefix, err)
		}
		for _, a := range add {
			k, v := a.Header.Key, a.Header.Value
			// Neither Envoy's %VARIABLES% nor a literal '$' has a template.
			if strings.ContainsAny(v, "%$") {
				return fmt.Errorf("header %s: values with %% or $ are not supported", k)
			}
			if v == "" {
				continue // Envoy leaves out empty values
			}
			action := a.AppendAction
			if a.Append != nil && !*a.Append {
				action = "OVERWRITE_IF_EXISTS_OR_ADD"
			}
			switch action {
			case "", "APPEND_IF_EXISTS_OR_ADD":
				d.ops.Add = append(d.ops.Add, model.HeaderValue{Name: k, Value: v, Always: d.resp})
			case "OVERWRITE_IF_EXISTS_OR_ADD":
				if d.ops.Set == nil {
					d.ops.Set = map[string]string{}
				}
				d.ops.Set[k] = v
				d.ops.Always = d.resp
			default:
				return fmt.Errorf("header %s: append_action %s is not supported", k, action)
			}
		}
		d.ops.Remove = append(d.ops.Remove, remove...)
	}
	return nil
}

type envoyFraction struct {
	Numerator   uint32 `json:"numerator"`
	Denominator string `json:"denominator"`
}

// percent of requests f stands for; none when it is not set.
func (f *envoyFraction) percent() float64 {
	if f == nil {
		return 0
	}
	per := 100.0
	switch f.Denominator {
	case "TEN_THOUSAND":
		per = 10_000
	case "MILLION":
		per = 1_000_000
	}
	return min(float64(f.Numerator)*100/per, 100)
}

// envoyRateLimit is a local_ratelimit filter: one bucket for the site. Nil
// when the filter is not enabled, which is its default.
func envoyRateLimit(conf map[string]any) (*model.RateLimitPolicy, error) {
	if err := only(conf, "stat_prefix", "token_bucket", "filter_enabled", "filter_enforced", "status"); err != nil {
		return nil, err
	}
	type runtime struct {
		Default *envoyFraction `json:"default_value"`
	}
	var c struct {
		Bucket *struct {
			Max      uint32  `json:"max_tokens"`
			PerFill  *uint32 `json:"tokens_per_fill"`
			Interval string  `json:"fill_interval"`
		} `json:"token_bucket"`
		Enabled  runtime `json:"filter_enabled"`
		Enforced runtime `json:"filter_enforced"`
		Status   struct {
			Code any `json:"code"`
		} `json:"status"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, err
	}
	on, enforced := c.Enabled.Default.percent(), c.Enforced.Default.percent()
	if c.Bucket == nil || on == 0 {
		return nil, nil
	}
	if on != 100 || enforced != 0 && enforced != 100 {
		return nil, fmt.Errorf("filter_enabled and filter_enforced are only supported for all requests or none")
	}
	every, err := time.ParseDuration(c.Bucket.Interval)
	if err != nil || every <= 0 {
		return nil, fmt.Errorf("fill_interval %q is not a duration", c.Bucket.Interval)
	}
	if c.Bucket.Max == 0 {
		return nil, fmt.Errorf("max_tokens must not be 0")
	}
	fill := uint32(1)
	if c.Bucket.PerFill != nil {
		fill = *c.Bucket.PerFill
	}
	r := &model.RateLimitPolicy{Key: "all", Burst: c.Bucket.Max - 1, NoDelay: true, Status: 429, DryRun: enforced == 0}
	// Whole requests per second or minute are what a rate can be.
	perSecond := float64(fill) / every.Seconds()
	switch perMinute := perSecond * 60; {
	case perSecond >= 1 && perSecond == float64(uint32(perSecond)):
		r.Rate = fmt.Sprintf("%dr/s", uint32(perSecond))
	case perMinute >= 1 && perMinute == float64(uint32(perMinute)):
		r.Rate = fmt.Sprintf("%dr/m", uint32(perMinute))
	default:
		return nil, fmt.Errorf("%d tokens every %s is no whole number per second or minute", fill, c.Bucket.Interval)
	}
	switch code := c.Status.Code.(type) {
	case nil:
	case float64:
		// Envoy raises statuses below 400 to 429.
		if code >= 400 {
			r.Status = uint32(code)
		}
	default:
		return nil, fmt.Errorf("status.code must be a number")
	}
	return r, nil
}

// envoyFault is a fault filter; nil when it does nothing.
func envoyFault(conf map[string]any) (*model.Fault, error) {
	if err := only(conf, "delay", "abort"); err != nil {
		return nil, fmt.Errorf("fault: %w", err)
	}
	for _, k := range []string{"delay", "abort"} {
		m, _ := conf[k].(map[string]any)
		if err := only(m, "fixed_delay", "http_status", "percentage"); err != nil {
			return nil, fmt.Errorf("fault %s: %w", k, err)
		}
	}
	var c struct {
		Delay *struct {
			Fixed   string         `json:"fixed_delay"`
			Percent *envoyFraction `json:"percentage"`
		} `json:"delay"`
		Abort *struct {
			Status  uint32         `json:"http_status"`
			Percent *envoyFraction `json:"percentage"`
		} `json:"abort"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, fmt.Errorf("fault: %w", err)
	}
	percent := func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) + "%" }
	var out model.Fault
	if d := c.Delay; d != nil && d.Percent.percent() > 0 {
		if v, err := time.ParseDuration(d.Fixed); err != nil || v <= 0 {
			return nil, fmt.Errorf("fault delay needs fixed_delay")
		}
		out.Delay = &model.FaultDelay{Duration: d.Fixed, Percent: percent(d.Percent.percent())}
	}
	if a := c.Abort; a != nil && a.Percent.percent() > 0 {
		if a.Status < 400 || a.Status > 599 {
			return nil, fmt.Errorf("fault abort needs an http_status of 400 to 599")
		}
		out.Abort = &model.FaultAbort{Status: a.Status, Percent: percent(a.Percent.percent())}
	}
	if out.Delay == nil && out.Abort == nil {
		return nil, nil
	}
	return &out, nil
}

// envoyLua is the script of a Lua filter. One that does not compile is left
// out: Envoy would refuse it too.
func envoyLua(conf map[string]any) (string, error) {
	if err := only(conf, "inline_code", "default_source_code", "stat_prefix"); err != nil {
		return "", fmt.Errorf("lua: %w", err)
	}
	var c struct {
		Inline  string `json:"inline_code"`
		Default struct {
			Inline string `json:"inline_string"`
			Bytes  []byte `json:"inline_bytes"`
		} `json:"default_source_code"`
	}
	if err := decode(conf, &c); err != nil {
		return "", fmt.Errorf("lua: %w", err)
	}
	code := cmp.Or(c.Default.Inline, string(c.Default.Bytes), c.Inline)
	if code == "" {
		if len(conf) > 0 && conf["default_source_code"] != nil {
			return "", fmt.Errorf("lua: default_source_code is only supported inline")
		}
		return "", nil
	}
	tree, err := parse.Parse(strings.NewReader(code), "script")
	if err == nil {
		_, err = lua.Compile(tree, "script")
	}
	if err != nil {
		return "", fmt.Errorf("lua: %w", err)
	}
	return code, nil
}
