package kube

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"time"

	"github.com/null-variable/proxelo/internal/model"
)

// envoyExtProc is the policy of an ext_proc filter, nil when it sends the
// service nothing.
func (b *builder) envoyExtProc(conf map[string]any, clusters map[string]envoyAdded, ns string) (*model.ExternalProcessorPolicy, error) {
	fail := func(err error) (*model.ExternalProcessorPolicy, error) { return nil, fmt.Errorf("ext_proc: %w", err) }
	// The route is chosen already, so clearing its cache does nothing, and
	// deferred_close_timeout is for observability_mode.
	if err := only(conf, "grpc_service", "failure_mode_allow", "processing_mode", "message_timeout", "stat_prefix",
		"status_on_error", "disable_clear_route_cache", "route_cache_action", "deferred_close_timeout", "mutation_rules",
		"forward_rules", "request_attributes", "response_attributes", "max_message_timeout", "disable_immediate_response",
		"allow_mode_override", "allowed_override_modes", "metadata_options"); err != nil {
		return fail(err)
	}
	service, _ := conf["grpc_service"].(map[string]any)
	if err := only(service, "envoy_grpc", "timeout"); err != nil {
		return fail(fmt.Errorf("grpc_service: %w", err))
	}
	var c struct {
		GRPC struct {
			Envoy struct {
				Cluster string `json:"cluster_name"`
			} `json:"envoy_grpc"`
		} `json:"grpc_service"`
		Open       bool          `json:"failure_mode_allow"`
		Mode       extProcMode   `json:"processing_mode"`
		Override   bool          `json:"allow_mode_override"`
		Modes      []extProcMode `json:"allowed_override_modes"`
		MaxTimeout string        `json:"max_message_timeout"`
		NoAnswer   bool          `json:"disable_immediate_response"`
		Request    []string      `json:"request_attributes"`
		Response   []string      `json:"response_attributes"`
		Forward    struct {
			Allowed    envoyMatchers `json:"allowed_headers"`
			Disallowed envoyMatchers `json:"disallowed_headers"`
		} `json:"forward_rules"`
		Timeout string      `json:"message_timeout"`
		Status  envoyStatus `json:"status_on_error"`
	}
	if err := decode(conf, &c); err != nil {
		return fail(err)
	}
	p := &model.ExternalProcessorPolicy{FailOpen: c.Open}
	mode, err := c.Mode.mode()
	if err != nil {
		return fail(fmt.Errorf("processing_mode.%w", err))
	}
	p.SkipRequestHeaders, p.SkipResponseHeaders = mode.SkipRequestHeaders, mode.SkipResponseHeaders
	p.RequestBody, p.ResponseBody = mode.RequestBody, mode.ResponseBody
	p.StreamRequestBody, p.StreamResponseBody = mode.StreamRequestBody, mode.StreamResponseBody
	p.RequestTrailers, p.ResponseTrailers = mode.RequestTrailers, mode.ResponseTrailers
	if p.SkipRequestHeaders && p.SkipResponseHeaders && !p.RequestBody && !p.ResponseBody && !p.RequestTrailers && !p.ResponseTrailers {
		return nil, nil
	}
	if p.StatusOnError, err = c.Status.code(); err != nil {
		return fail(err)
	}
	// Envoy's default is 200ms.
	d, err := time.ParseDuration(cmp.Or(c.Timeout, "200ms"))
	if err != nil || d < time.Millisecond {
		return fail(fmt.Errorf("message_timeout %q is not supported", c.Timeout))
	}
	p.Timeout = fmt.Sprintf("%dms", d.Milliseconds())
	if c.MaxTimeout != "" {
		d, err := time.ParseDuration(c.MaxTimeout)
		if err != nil || d < 0 {
			return fail(fmt.Errorf("max_message_timeout %q is not supported", c.MaxTimeout))
		}
		if d >= time.Millisecond {
			p.MaxTimeout = fmt.Sprintf("%dms", d.Milliseconds())
		}
	}
	p.DisableImmediateResponse = c.NoAnswer
	if p.AllowModeOverride = c.Override; c.Override {
		for i, m := range c.Modes {
			mode, err := m.mode()
			if err != nil {
				return fail(fmt.Errorf("allowed_override_modes[%d].%w", i, err))
			}
			p.AllowedModes = append(p.AllowedModes, mode)
		}
	}
	if m, ok := conf["mutation_rules"].(map[string]any); ok {
		if p.MutationRules, err = envoyMutationRules(m); err != nil {
			return fail(fmt.Errorf("mutation_rules: %w", err))
		}
	}
	if p.ForwardHeaders, err = c.Forward.Allowed.names(); err != nil {
		return fail(fmt.Errorf("forward_rules.allowed_headers: %w", err))
	}
	if p.WithheldHeaders, err = c.Forward.Disallowed.names(); err != nil {
		return fail(fmt.Errorf("forward_rules.disallowed_headers: %w", err))
	}
	if p.RequestAttributes, err = extProcAttributes(c.Request, false); err != nil {
		return fail(fmt.Errorf("request_attributes: %w", err))
	}
	if p.ResponseAttributes, err = extProcAttributes(c.Response, true); err != nil {
		return fail(fmt.Errorf("response_attributes: %w", err))
	}
	options, _ := conf["metadata_options"].(map[string]any)
	if p.ForwardMetadata, p.ReceiveMetadata, err = extProcMetadata(options); err != nil {
		return fail(fmt.Errorf("metadata_options: %w", err))
	}
	if c.GRPC.Envoy.Cluster == "" {
		return fail(fmt.Errorf("grpc_service needs envoy_grpc with a cluster_name"))
	}
	if p.Upstream, err = b.envoyUpstream(c.GRPC.Envoy.Cluster, clusters, ns); err != nil {
		return fail(err)
	}
	return p, nil
}

// extProcOnRoute is the filter's configuration with what the route's
// ExtProcPerRoute overrides, nil when that disables the filter. With an error
// it is the filter's own.
func extProcOnRoute(conf, route map[string]any) (map[string]any, error) {
	fail := func(err error) (map[string]any, error) { return conf, fmt.Errorf("ExtProcPerRoute: %w", err) }
	if err := only(route, "disabled", "overrides"); err != nil {
		return fail(err)
	}
	if route["disabled"] == true {
		return nil, nil
	}
	overrides, _ := route["overrides"].(map[string]any)
	if err := only(overrides, "processing_mode", "grpc_service", "failure_mode_allow", "metadata_options"); err != nil {
		return fail(fmt.Errorf("overrides: %w", err))
	}
	out := maps.Clone(conf)
	maps.Copy(out, overrides)
	// Each list of namespaces is overridden by itself.
	if own, ok := conf["metadata_options"].(map[string]any); ok {
		options := maps.Clone(own)
		if o, ok := overrides["metadata_options"].(map[string]any); ok {
			maps.Copy(options, o)
		}
		out["metadata_options"] = options
	}
	return out, nil
}

// extProcMetadata reads MetadataOptions. Filters here have no typed metadata
// and clusters none at all.
func extProcMetadata(options map[string]any) (forward, receive []string, err error) {
	if err := only(options, "forwarding_namespaces", "receiving_namespaces"); err != nil {
		return nil, nil, err
	}
	for _, f := range []struct {
		name string
		out  *[]string
	}{{"forwarding_namespaces", &forward}, {"receiving_namespaces", &receive}} {
		l, _ := options[f.name].(map[string]any)
		if err := only(l, "untyped"); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f.name, err)
		}
		var c struct {
			Untyped []string `json:"untyped"`
		}
		if err := decode(l, &c); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f.name, err)
		}
		*f.out = c.Untyped
	}
	return forward, receive, nil
}

// extProcMode is a ProcessingMode.
type extProcMode struct {
	RequestHeaders   string `json:"request_header_mode"`
	ResponseHeaders  string `json:"response_header_mode"`
	RequestBody      string `json:"request_body_mode"`
	ResponseBody     string `json:"response_body_mode"`
	RequestTrailers  string `json:"request_trailer_mode"`
	ResponseTrailers string `json:"response_trailer_mode"`
}

func (c extProcMode) mode() (model.ProcessingMode, error) {
	var out model.ProcessingMode
	for _, m := range []struct {
		value        *string
		stream, body *bool
	}{
		{&c.RequestBody, &out.StreamRequestBody, &out.RequestBody},
		{&c.ResponseBody, &out.StreamResponseBody, &out.ResponseBody},
	} {
		if *m.value == "STREAMED" {
			*m.stream, *m.value = true, "BUFFERED"
		}
	}
	for _, m := range []struct {
		name, value, on, off string
		out                  *bool
	}{
		{"request_header_mode", c.RequestHeaders, "SKIP", "SEND", &out.SkipRequestHeaders},
		{"response_header_mode", c.ResponseHeaders, "SKIP", "SEND", &out.SkipResponseHeaders},
		{"request_body_mode", c.RequestBody, "BUFFERED", "NONE", &out.RequestBody},
		{"response_body_mode", c.ResponseBody, "BUFFERED", "NONE", &out.ResponseBody},
		{"request_trailer_mode", c.RequestTrailers, "SEND", "SKIP", &out.RequestTrailers},
		{"response_trailer_mode", c.ResponseTrailers, "SEND", "SKIP", &out.ResponseTrailers},
	} {
		switch m.value {
		case "", "DEFAULT", m.off:
		case m.on:
			*m.out = true
		default:
			return out, fmt.Errorf("%s %s is not supported", m.name, m.value)
		}
	}
	return out, nil
}

// envoyMutationRules is a HeaderMutationRules.
func envoyMutationRules(m map[string]any) (*model.HeaderMutationRules, error) {
	if err := only(m, "allow_all_routing", "allow_envoy", "disallow_system", "disallow_all", "allow_expression",
		"disallow_expression", "disallow_is_error"); err != nil {
		return nil, err
	}
	var c struct {
		Routing  bool           `json:"allow_all_routing"`
		Envoy    bool           `json:"allow_envoy"`
		System   bool           `json:"disallow_system"`
		All      bool           `json:"disallow_all"`
		Allow    map[string]any `json:"allow_expression"`
		Disallow map[string]any `json:"disallow_expression"`
		Error    bool           `json:"disallow_is_error"`
	}
	if err := decode(m, &c); err != nil {
		return nil, err
	}
	out := &model.HeaderMutationRules{AllowAllRouting: c.Routing, AllowEnvoy: c.Envoy, DisallowSystem: c.System,
		DisallowAll: c.All, DisallowIsError: c.Error}
	for _, e := range []struct {
		name string
		re   map[string]any
		out  *string
	}{{"allow_expression", c.Allow, &out.AllowExpression}, {"disallow_expression", c.Disallow, &out.DisallowExpression}} {
		if e.re == nil {
			continue
		}
		re, err := envoyPattern(map[string]any{"safe_regex": e.re})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.name, err)
		}
		*e.out = wholeName(re)
	}
	return out, nil
}

// names are patterns of whole header names.
func (m *envoyMatchers) names() ([]string, error) {
	var out []string
	for _, p := range m.Patterns {
		re, err := envoyPattern(p)
		if err != nil {
			return nil, err
		}
		out = append(out, wholeName(re))
	}
	return out, nil
}

func wholeName(re string) string { return "^(?:" + re + ")$" }

var attributeHeader = regexp.MustCompile(`^(request|response)\.headers\[(?:'([^']+)'|"([^"]+)")\]$`)

// extProcAttributes are CEL expressions that name one attribute each.
func extProcAttributes(names []string, response bool) ([]model.ProcessorAttribute, error) {
	var out []model.ProcessorAttribute
	for _, n := range names {
		a := model.ProcessorAttribute{Name: n}
		switch n {
		case "request.path":
			a.Value = "${request_uri}"
		case "request.host":
			a.Value = "${http_host}"
		case "request.scheme":
			a.Value = "${scheme}"
		case "request.method":
			a.Value = "${request_method}"
		case "request.query":
			a.Value = "${args}"
		case "request.referer":
			a.Value = "${http_referer}"
		case "request.useragent":
			a.Value = "${http_user_agent}"
		case "request.id":
			a.Value = "${http_x_request_id}"
		case "source.address":
			a.Value = "${remote_addr}:${remote_port}"
		case "source.port":
			a.Value, a.Number = "${remote_port}", true
		case "destination.address":
			a.Value = "${proxy_protocol_server_addr}:${proxy_protocol_server_port}"
		case "destination.port":
			a.Value, a.Number = "${proxy_protocol_server_port}", true
		case "connection.requested_server_name":
			a.Value = "${ssl_server_name}"
		case "response.code":
			if response {
				a.Value, a.Number = "${upstream_status}", true
			}
		default:
			if m := attributeHeader.FindStringSubmatch(n); m != nil {
				name := cmp.Or(m[2], m[3])
				if m[1] == "request" {
					a.Value = requestVariable(name)
				} else if h := headerVariable(name); response && h != "" {
					a.Value = "${upstream_http_" + h + "}"
				}
			}
		}
		if a.Value == "" {
			return nil, fmt.Errorf("%q is not supported", n)
		}
		out = append(out, a)
	}
	return out, nil
}

// envoyStatus is the status_on_error of a filter.
type envoyStatus struct {
	Code any `json:"code"`
}

// code is the status, 0 when none is set.
func (s envoyStatus) code() (uint32, error) {
	switch code := s.Code.(type) {
	case nil:
		return 0, nil
	case float64:
		return uint32(code), nil
	}
	return 0, fmt.Errorf("status_on_error.code must be a number")
}
