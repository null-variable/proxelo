package kube

import (
	"cmp"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

const otelTracerType = "envoy.config.trace.v3.OpenTelemetryConfig"

// envoyTrace is what patches of the connection manager say of its tracing.
type envoyTrace struct {
	// Empty: that of the Telemetry resources.
	endpoint, service string
	headers           []model.HeaderValue
	// In percent; nil: not said.
	client, random, overall *float64
	maxPath                 *uint32
	detached                bool
	tags                    []model.SpanAttribute
}

// envoyTracing reads a Tracing of a connection manager. What its tags name
// that the proxy does not know goes to warn.
func (b *builder) envoyTracing(v any, warn func(string)) (*envoyTrace, error) {
	conf, ok := v.(map[string]any)
	if !ok {
		return nil, nil
	}
	if err := only(conf, "client_sampling", "random_sampling", "overall_sampling", "max_path_tag_length", "custom_tags",
		"provider", "no_context_propagation"); err != nil {
		return nil, err
	}
	type share struct {
		Value float64 `json:"value"`
	}
	var c struct {
		Client   *share           `json:"client_sampling"`
		Random   *share           `json:"random_sampling"`
		Overall  *share           `json:"overall_sampling"`
		MaxPath  *uint32          `json:"max_path_tag_length"`
		Tags     []map[string]any `json:"custom_tags"`
		Detached bool             `json:"no_context_propagation"`
		Provider map[string]any   `json:"provider"`
	}
	if err := decode(conf, &c); err != nil {
		return nil, err
	}
	out := &envoyTrace{maxPath: c.MaxPath, detached: c.Detached}
	for _, s := range []struct {
		name string
		from *share
		to   **float64
	}{{"client_sampling", c.Client, &out.client}, {"random_sampling", c.Random, &out.random}, {"overall_sampling", c.Overall, &out.overall}} {
		if s.from == nil {
			continue
		}
		if s.from.Value < 0 || s.from.Value > 100 {
			return nil, fmt.Errorf("%s %v is not a percentage", s.name, s.from.Value)
		}
		*s.to = &s.from.Value
	}
	if n := c.MaxPath; n != nil && *n == 0 {
		return nil, fmt.Errorf("max_path_tag_length 0 is not supported")
	}
	for i, t := range c.Tags {
		a, err := b.envoyTag(t, warn)
		if err != nil {
			return nil, fmt.Errorf("custom_tags[%d]: %w", i, err)
		}
		if a.Value != "" || a.Default != "" {
			out.tags = append(out.tags, a)
		}
	}
	if c.Provider != nil {
		if err := out.provider(c.Provider); err != nil {
			return nil, fmt.Errorf("provider: %w", err)
		}
	}
	return out, nil
}

// envoyTag is a CustomTag.
func (b *builder) envoyTag(m map[string]any, warn func(string)) (model.SpanAttribute, error) {
	var a model.SpanAttribute
	if err := only(m, "tag", "literal", "environment", "request_header", "value"); err != nil {
		return a, err
	}
	var c struct {
		Tag     string `json:"tag"`
		Literal *struct {
			Value string `json:"value"`
		} `json:"literal"`
		Environment *struct {
			Default string `json:"default_value"`
		} `json:"environment"`
		Header *struct {
			Name    string `json:"name"`
			Default string `json:"default_value"`
		} `json:"request_header"`
		Value string `json:"value"`
	}
	if err := decode(m, &c); err != nil {
		return a, err
	}
	if a.Name = c.Tag; a.Name == "" {
		return a, fmt.Errorf("needs a tag")
	}
	switch {
	case c.Literal != nil:
		a.Default = c.Literal.Value
	case c.Header != nil:
		a.Value, a.Default = requestVariable(c.Header.Name), c.Header.Default
	case c.Environment != nil:
		warn(fmt.Sprintf("tag %s: the proxy's environment is not read, only default_value", c.Tag))
		a.Default = c.Environment.Default
	default:
		a.Value = b.logText(c.Value, warn)
	}
	return a, nil
}

// provider reads where spans go: an OpenTelemetry collector over HTTP.
func (t *envoyTrace) provider(m map[string]any) error {
	if err := only(m, "name", "typed_config"); err != nil {
		return err
	}
	typ, conf := typedConfig(m["typed_config"])
	if typ != otelTracerType {
		return fmt.Errorf("%q is not supported", typ)
	}
	if err := only(conf, "http_service", "service_name"); err != nil {
		return err
	}
	service, _ := conf["http_service"].(map[string]any)
	uri, _ := service["http_uri"].(map[string]any)
	if err := cmp.Or(only(service, "http_uri", "request_headers_to_add"), only(uri, "uri", "cluster", "timeout")); err != nil {
		return fmt.Errorf("http_service: %w", err)
	}
	var c struct {
		Name string `json:"service_name"`
		HTTP struct {
			URI struct {
				URI     string `json:"uri"`
				Cluster string `json:"cluster"`
			} `json:"http_uri"`
			Headers []struct {
				Header struct {
					Key   string `json:"key"`
					Value string `json:"value"`
				} `json:"header"`
			} `json:"request_headers_to_add"`
		} `json:"http_service"`
	}
	if err := decode(conf, &c); err != nil {
		return err
	}
	u, err := url.Parse(c.HTTP.URI.URI)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("uri %q is not an http or https URL", c.HTTP.URI.URI)
	}
	// Envoy connects to the cluster, whatever host the URI names.
	if p := strings.Split(c.HTTP.URI.Cluster, "|"); len(p) == 4 && p[0] == "outbound" {
		port, err := strconv.ParseUint(p[1], 10, 16)
		if err != nil {
			return fmt.Errorf("cluster %q is not supported", c.HTTP.URI.Cluster)
		}
		u.Host = netJoin(p[3], int32(port))
	}
	t.endpoint, t.service = u.String(), cmp.Or(c.Name, "unknown_service:envoy")
	for _, h := range c.HTTP.Headers {
		t.headers = append(t.headers, model.HeaderValue{Name: h.Header.Key, Value: h.Header.Value})
	}
	return nil
}

// merge puts what a later patch says over t.
func (t *envoyTrace) merge(next *envoyTrace) *envoyTrace {
	if t == nil || next == nil {
		return cmp.Or(next, t)
	}
	out := *t
	if next.endpoint != "" {
		out.endpoint, out.service, out.headers = next.endpoint, next.service, next.headers
	}
	out.client, out.random = mergeShare(t.client, next.client), mergeShare(t.random, next.random)
	out.overall = mergeShare(t.overall, next.overall)
	out.maxPath = cmp.Or(next.maxPath, t.maxPath)
	out.detached = t.detached || next.detached
	// Merging a list appends to it.
	out.tags = append(out.tags[:len(out.tags):len(out.tags)], next.tags...)
	return &out
}

// mergeShare is next over v. Merging a zero changes nothing.
func mergeShare(v, next *float64) *float64 {
	if next == nil || v != nil && *next == 0 {
		return v
	}
	return next
}

// apply is base, the tracing of the Telemetry resources, with t over it; nil
// when nothing says where spans go.
func (t *envoyTrace) apply(base *model.TracingPolicy) *model.TracingPolicy {
	if t == nil {
		return base
	}
	var out model.TracingPolicy
	switch {
	case base != nil:
		out = *base
	case t.endpoint == "":
		return nil
	}
	if t.endpoint != "" {
		out.Endpoint, out.ServiceName, out.Headers = t.endpoint, t.service, t.headers
	}
	for _, s := range []struct {
		to   *string
		from *float64
	}{{&out.ClientSampling, t.client}, {&out.Sampling, t.random}, {&out.OverallSampling, t.overall}} {
		// Those istiod sets are never zero, which merging would not change.
		if s.from != nil && (base == nil || *s.from != 0) {
			*s.to = strconv.FormatFloat(*s.from, 'f', 2, 64) + "%"
		}
	}
	out.ClientSampling = cmp.Or(out.ClientSampling, "100%")
	if out.MaxPathLength == 0 {
		out.MaxPathLength = 256
	}
	if t.maxPath != nil {
		out.MaxPathLength = *t.maxPath
	}
	out.NoPropagation = out.NoPropagation || t.detached
	out.Attributes = append(out.Attributes[:len(out.Attributes):len(out.Attributes)], t.tags...)
	return &out
}
