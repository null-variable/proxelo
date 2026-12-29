package kube

import (
	"cmp"
	"fmt"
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
		"status_on_error", "disable_clear_route_cache", "route_cache_action", "deferred_close_timeout"); err != nil {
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
		Open bool `json:"failure_mode_allow"`
		Mode struct {
			RequestHeaders   string `json:"request_header_mode"`
			ResponseHeaders  string `json:"response_header_mode"`
			RequestBody      string `json:"request_body_mode"`
			ResponseBody     string `json:"response_body_mode"`
			RequestTrailers  string `json:"request_trailer_mode"`
			ResponseTrailers string `json:"response_trailer_mode"`
		} `json:"processing_mode"`
		Timeout string `json:"message_timeout"`
		Status  struct {
			Code any `json:"code"`
		} `json:"status_on_error"`
	}
	if err := decode(conf, &c); err != nil {
		return fail(err)
	}
	p := &model.ExternalProcessorPolicy{FailOpen: c.Open}
	for _, m := range []struct {
		name, value, on, off string
		out                  *bool
	}{
		{"request_header_mode", c.Mode.RequestHeaders, "SKIP", "SEND", &p.SkipRequestHeaders},
		{"response_header_mode", c.Mode.ResponseHeaders, "SKIP", "SEND", &p.SkipResponseHeaders},
		{"request_body_mode", c.Mode.RequestBody, "BUFFERED", "NONE", &p.RequestBody},
		{"response_body_mode", c.Mode.ResponseBody, "BUFFERED", "NONE", &p.ResponseBody},
		{"request_trailer_mode", c.Mode.RequestTrailers, "", "SKIP", nil},
		{"response_trailer_mode", c.Mode.ResponseTrailers, "SEND", "SKIP", &p.ResponseTrailers},
	} {
		switch m.value {
		case "", "DEFAULT", m.off:
		case m.on:
			*m.out = true
		default:
			return fail(fmt.Errorf("processing_mode.%s %s is not supported", m.name, m.value))
		}
	}
	if p.SkipRequestHeaders && p.SkipResponseHeaders && !p.RequestBody && !p.ResponseBody && !p.ResponseTrailers {
		return nil, nil
	}
	switch code := c.Status.Code.(type) {
	case nil:
	case float64:
		p.StatusOnError = uint32(code)
	default:
		return fail(fmt.Errorf("status_on_error.code must be a number"))
	}
	// Envoy's default is 200ms.
	d, err := time.ParseDuration(cmp.Or(c.Timeout, "200ms"))
	if err != nil || d < time.Millisecond {
		return fail(fmt.Errorf("message_timeout %q is not supported", c.Timeout))
	}
	p.Timeout = fmt.Sprintf("%dms", d.Milliseconds())
	if c.GRPC.Envoy.Cluster == "" {
		return fail(fmt.Errorf("grpc_service needs envoy_grpc with a cluster_name"))
	}
	if p.Upstream, err = b.envoyUpstream(c.GRPC.Envoy.Cluster, clusters, ns); err != nil {
		return fail(err)
	}
	return p, nil
}
