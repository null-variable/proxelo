package kube

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

type telemetryMetrics struct {
	Providers []telemetryProvider `json:"providers,omitempty"`
	Overrides []struct {
		Match *struct {
			Metric       string `json:"metric,omitempty"`
			CustomMetric string `json:"customMetric,omitempty"`
			Mode         string `json:"mode,omitempty"`
		} `json:"match,omitempty"`
		Disabled     *bool `json:"disabled,omitempty"`
		TagOverrides map[string]struct {
			Operation string `json:"operation,omitempty"`
			Value     string `json:"value,omitempty"`
		} `json:"tagOverrides,omitempty"`
	} `json:"overrides,omitempty"`
}

// istioMetricNames are the metrics a Telemetry can name.
var istioMetricNames = map[string]string{
	"REQUEST_COUNT":          "requests_total",
	"REQUEST_DURATION":       "request_duration_milliseconds",
	"REQUEST_SIZE":           "request_bytes",
	"RESPONSE_SIZE":          "response_bytes",
	"TCP_OPENED_CONNECTIONS": "tcp_connections_opened_total",
	"TCP_CLOSED_CONNECTIONS": "tcp_connections_closed_total",
	"TCP_SENT_BYTES":         "tcp_sent_bytes_total",
	"TCP_RECEIVED_BYTES":     "tcp_received_bytes_total",
	"GRPC_REQUEST_MESSAGES":  "request_messages_total",
	"GRPC_RESPONSE_MESSAGES": "response_messages_total",
}

// prometheusProvider is the name of Istio's built-in provider.
const prometheusProvider = "prometheus"

// istioMetrics merges the metrics of the Telemetries for svc behind g as
// istiod does; nil when Prometheus gets none.
func (b *builder) istioMetrics(g *gateway, svc service) *model.IstioMetrics {
	type tag struct {
		remove bool
		value  string
	}
	type override struct {
		disabled bool
		tags     map[string]tag
	}
	providers := b.w.mesh.DefaultProviders.Metrics
	merged := map[string]*override{}
	var parent []string
	off := false
	ts := b.telemetries(g, svc)
	// The closest that names providers decides which there are.
	for _, t := range ts {
		for _, m := range t.Spec.Metrics {
			if n := providerNames(m.Providers); len(n) > 0 {
				providers = n
			}
		}
	}
	if !slices.Contains(providers, prometheusProvider) {
		return nil
	}
	parent = b.w.mesh.DefaultProviders.Metrics
	for _, t := range ts {
		for _, m := range t.Spec.Metrics {
			if n := providerNames(m.Providers); len(n) > 0 {
				parent = n
			}
			if !slices.Contains(parent, prometheusProvider) {
				continue
			}
			for _, o := range m.Overrides {
				names := slices.Collect(maps.Values(istioMetricNames))
				if o.Match != nil {
					if o.Match.Mode == "CLIENT" {
						continue
					}
					switch {
					case o.Match.CustomMetric != "":
						b.warnTelemetry(t, "metrics: customMetric "+o.Match.CustomMetric+" is not supported")
						continue
					case o.Match.Metric != "" && o.Match.Metric != "ALL_METRICS":
						n, ok := istioMetricNames[o.Match.Metric]
						if !ok {
							b.warnTelemetry(t, "metrics: unknown metric "+o.Match.Metric)
							continue
						}
						names = []string{n}
					}
				}
				all := len(names) > 1
				if all && o.Disabled != nil && *o.Disabled {
					off = true
					continue
				}
				off = false
				tags := map[string]tag{}
				for name, v := range o.TagOverrides {
					if v.Operation == "REMOVE" {
						tags[name] = tag{remove: true}
						continue
					}
					if !model.MetricLabelName(name) {
						b.warnTelemetry(t, "metrics: tag "+name+" is not a label name")
						continue
					}
					value, ok := metricValue(v.Value)
					if !ok {
						b.warnTelemetry(t, "metrics: the value of tag "+name+" is not supported")
						continue
					}
					tags[name] = tag{value: value}
				}
				for _, n := range names {
					m := merged[n]
					if m == nil {
						m = &override{tags: map[string]tag{}}
						merged[n] = m
					}
					if o.Disabled != nil {
						m.disabled = *o.Disabled
					}
					maps.Copy(m.tags, tags)
				}
			}
		}
	}
	if off {
		return nil
	}
	out := &model.IstioMetrics{
		Service:     svc.Metadata.Name + "." + svc.Metadata.Namespace + ".svc.cluster.local",
		ServiceName: svc.Metadata.Name, ServiceNamespace: svc.Metadata.Namespace,
	}
	for _, n := range slices.Sorted(maps.Keys(merged)) {
		m := merged[n]
		o := model.IstioMetricOverride{Metric: n, Drop: m.disabled}
		for _, name := range slices.Sorted(maps.Keys(m.tags)) {
			if t := m.tags[name]; t.remove {
				o.RemovedLabels = append(o.RemovedLabels, name)
			} else {
				o.Labels = append(o.Labels, model.IstioMetricLabel{Name: name, Value: t.value})
			}
		}
		if o.Drop || len(o.Labels)+len(o.RemovedLabels) > 0 {
			out.Overrides = append(out.Overrides, o)
		}
	}
	return out
}

// metricAttributes are Envoy's attributes with a variable of the same value.
var metricAttributes = map[string]string{
	"request.method":      "${request_method}",
	"request.host":        "${http_host}",
	"request.path":        "${request_uri}",
	"request.scheme":      "${scheme}",
	"request.protocol":    "${server_protocol}",
	"request.useragent":   "${http_user_agent}",
	"request.referer":     "${http_referer}",
	"request.id":          "${http_x_request_id}",
	"response.code":       "${status}",
	"upstream.address":    "${upstream_addr}",
	"source.address":      "${proxy_protocol_addr}:${proxy_protocol_port}",
	"source.port":         "${proxy_protocol_port}",
	"connection.id":       "${connection}",
	"destination.port":    "${proxy_protocol_server_port}",
	"destination.address": "${proxy_protocol_server_addr}:${proxy_protocol_server_port}",
}

var metricHeader = regexp.MustCompile(`^(request|response)\.headers\[(?:'([^']+)'|"([^"]+)")\]$`)

// metricValue is the CEL expression of a tag as a template: a string, an
// attribute, a header, or several of them joined with +.
func metricValue(expr string) (string, bool) {
	var out strings.Builder
	for _, term := range splitTerms(expr) {
		term = strings.TrimSpace(term)
		if inner, ok := strings.CutPrefix(term, "string("); ok && strings.HasSuffix(inner, ")") {
			term = strings.TrimSpace(strings.TrimSuffix(inner, ")"))
		}
		if v, ok := metricAttributes[term]; ok {
			out.WriteString(v)
			continue
		}
		if m := metricHeader.FindStringSubmatch(term); m != nil {
			n := headerVariable(m[2] + m[3])
			if n == "" {
				return "", false
			}
			out.WriteString(map[string]string{"request": "${http_", "response": "${sent_http_"}[m[1]] + n + "}")
			continue
		}
		s, ok := celString(term)
		if !ok {
			return "", false
		}
		out.WriteString(strings.ReplaceAll(s, "$", "$$"))
	}
	return out.String(), out.Len() > 0
}

// splitTerms cuts expr at each + outside a string.
func splitTerms(expr string) []string {
	var out []string
	var quote byte
	from := 0
	for i := 0; i < len(expr); i++ {
		switch c := expr[i]; {
		case quote != 0 && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '+':
			out = append(out, expr[from:i])
			from = i + 1
		}
	}
	return append(out, expr[from:])
}

// celString is the value of a CEL string literal, or of a number.
func celString(s string) (string, bool) {
	if _, err := strconv.ParseInt(s, 10, 64); err == nil {
		return s, true
	}
	if len(s) < 2 || s[0] != s[len(s)-1] || s[0] != '\'' && s[0] != '"' {
		return "", false
	}
	q, in := s[:1], s[1:len(s)-1]
	if !strings.Contains(in, `\`) {
		return in, !strings.Contains(in, q)
	}
	if q == "'" {
		in = strings.ReplaceAll(strings.ReplaceAll(in, `\'`, `'`), `"`, `\"`)
	}
	v, err := strconv.Unquote(`"` + in + `"`)
	return v, err == nil
}
