package kube

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/null-variable/proxelo/internal/model"
)

const (
	fileLogType   = "envoy.extensions.access_loggers.file.v3.FileAccessLog"
	stdoutLogType = "envoy.extensions.access_loggers.stream.v3.StdoutAccessLog"
	stderrLogType = "envoy.extensions.access_loggers.stream.v3.StderrAccessLog"
)

// envoyLogText is Envoy's own format, of logs that name none.
const envoyLogText = `[%START_TIME%] "%REQ(:METHOD)% %REQ(X-ENVOY-ORIGINAL-PATH?:PATH)% %PROTOCOL%" %RESPONSE_CODE% %RESPONSE_FLAGS% ` +
	`%BYTES_RECEIVED% %BYTES_SENT% %DURATION% %RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)% "%REQ(X-FORWARDED-FOR)%" "%REQ(USER-AGENT)%" ` +
	`"%REQ(X-REQUEST-ID)%" "%REQ(:AUTHORITY)%" "%UPSTREAM_HOST%"`

// envoyLogEvents are the lines a connection manager's logs have besides the
// one after each request.
type envoyLogEvents struct {
	onRequest, onUpgrade bool
	interval             string
}

func (e envoyLogEvents) apply(l *model.AccessLogPolicy) {
	l.OnRequest, l.OnUpgrade, l.Interval = e.onRequest, e.onUpgrade, e.interval
}

// envoyLogOptions merges the access_log_options of conf, or the older fields
// for them, into e.
func envoyLogOptions(conf map[string]any, e *envoyLogEvents) error {
	options, _ := conf["access_log_options"].(map[string]any)
	if err := only(options, "access_log_flush_interval", "flush_access_log_on_new_request",
		"flush_log_on_tunnel_successfully_established"); err != nil {
		return fmt.Errorf("access_log_options: %w", err)
	}
	for _, m := range []map[string]any{conf, options} {
		var c struct {
			Interval *string `json:"access_log_flush_interval"`
			Request  bool    `json:"flush_access_log_on_new_request"`
			Tunnel   bool    `json:"flush_log_on_tunnel_successfully_established"`
		}
		if err := decode(m, &c); err != nil {
			return err
		}
		if c.Interval != nil {
			d, err := time.ParseDuration(*c.Interval)
			if err != nil || d < time.Millisecond || d > longestTimeout {
				return fmt.Errorf("access_log_flush_interval %q is not supported", *c.Interval)
			}
			e.interval = d.String()
		}
		e.onRequest, e.onUpgrade = e.onRequest || c.Request, e.onUpgrade || c.Tunnel
	}
	return nil
}

// envoyAccessLog is an AccessLog of a connection manager. What its format
// names that the proxy does not know goes to warn.
func (b *builder) envoyAccessLog(m map[string]any, warn func(string)) (*model.AccessLogPolicy, error) {
	if err := only(m, "name", "filter", "typed_config"); err != nil {
		return nil, err
	}
	typ, conf := typedConfig(m["typed_config"])
	path := ""
	switch typ {
	case fileLogType:
		path, _ = conf["path"].(string)
		if !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("path %q is not absolute", path)
		}
	case stdoutLogType:
		path = "/dev/stdout"
	case stderrLogType:
		path = "/dev/stderr"
	default:
		return nil, fmt.Errorf("access log %q is not supported", typ)
	}
	if err := only(conf, "path", "format", "json_format", "typed_json_format", "log_format"); err != nil {
		return nil, err
	}
	f, _ := conf["log_format"].(map[string]any)
	if err := only(f, "text_format", "text_format_source", "json_format", "omit_empty_values", "content_type"); err != nil {
		return nil, fmt.Errorf("log_format: %w", err)
	}
	if omit, _ := f["omit_empty_values"].(bool); omit {
		return nil, fmt.Errorf("log_format: omit_empty_values is not supported")
	}
	text, _ := conf["format"].(string)
	if t, _ := f["text_format"].(string); t != "" {
		text = t
	}
	if src, ok := f["text_format_source"]; ok {
		var err error
		if text, err = envoyInline(src, "text_format_source"); err != nil {
			return nil, err
		}
	}
	var labels map[string]any
	for _, v := range []any{conf["json_format"], conf["typed_json_format"], f["json_format"]} {
		if l, ok := v.(map[string]any); ok {
			labels = l
		}
	}
	if text == "" {
		text = envoyLogText
		if len(labels) == 0 {
			// What of its own format has no counterpart is no news.
			warn = nil
		}
	}
	out := b.fileLog(path, text, labels, warn)
	if v, ok := m["filter"]; ok {
		var err error
		if out.Expr, err = logFilterExpr(v); err == nil {
			err = model.CheckLogExpr(out.Expr)
		}
		if err != nil {
			return nil, fmt.Errorf("filter: %w", err)
		}
	}
	return out, nil
}

// healthChecked stands for the requests a health_check filter takes, which
// are known only after all patches were read. No request is one without such
// a filter, and none has this method.
const healthChecked = `(request.method == "health_check filter")`

// setHealthChecked puts what the health_check filters with confs take into
// the expressions of out.
func (out *envoyResult) setHealthChecked(confs []map[string]any) error {
	var each []string
	for _, conf := range confs {
		all := []string{"true"}
		hs, _ := conf["headers"].([]any)
		for _, v := range hs {
			h, _ := v.(map[string]any)
			e, err := rbacHeader(h)
			if err != nil {
				return fmt.Errorf("health_check: %w", err)
			}
			all = append(all, e)
		}
		each = append(each, "("+strings.Join(all, " && ")+")")
	}
	if len(each) == 0 {
		return nil
	}
	e := "(" + strings.Join(each, " || ") + ")"
	for _, l := range out.logs {
		l.Expr = strings.ReplaceAll(l.Expr, healthChecked, e)
	}
	if out.replies != nil {
		for i := range out.replies.Mappers {
			m := &out.replies.Mappers[i]
			m.Expr = strings.ReplaceAll(m.Expr, healthChecked, e)
		}
	}
	return nil
}

// forcedTrace holds for the requests a service asked to trace: by the reason
// in their ID, or else by the header, which a client's own ID overrides.
const forcedTrace = `(("x-request-id" in request.headers && request.headers["x-request-id"].matches("^.{14}a")) || ` +
	`("x-envoy-force-trace" in request.headers && !("x-client-trace-id" in request.headers) && ` +
	`!("x-request-id" in request.headers && request.headers["x-request-id"].matches("^.{14}[9b]"))))`

// grpcStatus is the status of an answer, by its HTTP status when it has none.
const grpcStatus = `(response.grpc_status >= 0 ? response.grpc_status : response.code == 400 ? 13 : response.code == 401 ? 16 : ` +
	`response.code == 403 ? 7 : response.code == 404 ? 12 : response.code in [429, 502, 503, 504] ? 14 : 2)`

var grpcStatusNames = []string{"OK", "CANCELED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS",
	"PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL",
	"UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"}

// logFlags are the response flags the proxy has.
var logFlags = []string{"NR", "UH", "UF", "UC", "UT", "UO", "RL", "RLSE", "FI"}

// logTypes are the names and numbers of the AccessLogTypes a connection
// manager has, and what the proxy calls them.
var logTypes = map[string]string{
	"NotSet": "", "0": "", "DownstreamStart": "start", "4": "start", "DownstreamPeriodic": "periodic", "5": "periodic",
	"DownstreamEnd": "end", "6": "end", "DownstreamTunnelSuccessfullyEstablished": "upgrade", "10": "upgrade",
}

// logCompare writes a ComparisonFilter of subject.
func logCompare(subject string, o map[string]any) (string, error) {
	var c struct {
		Comparison struct {
			Op    string `json:"op"`
			Value struct {
				// Without a runtime this is the value.
				Default uint32 `json:"default_value"`
			} `json:"value"`
		} `json:"comparison"`
	}
	if err := decode(o, &c); err != nil {
		return "", err
	}
	op, ok := map[string]string{"": "==", "EQ": "==", "GE": ">=", "LE": "<=", "NE": "!="}[c.Comparison.Op]
	if !ok {
		return "", fmt.Errorf("op %s is not supported", c.Comparison.Op)
	}
	return subject + " " + op + " " + strconv.FormatUint(uint64(c.Comparison.Value.Default), 10), nil
}

// logFilterExpr writes an AccessLogFilter, of an access log or of a local
// reply.
func logFilterExpr(v any) (string, error) {
	m, _ := v.(map[string]any)
	if len(m) != 1 {
		return "", fmt.Errorf("needs one kind of filter")
	}
	for kind, v := range m {
		o, _ := v.(map[string]any)
		e, err := logFilterKind(kind, o)
		if err != nil {
			return "", fmt.Errorf("%s: %w", kind, err)
		}
		return e, nil
	}
	return "", nil
}

func logFilterKind(kind string, o map[string]any) (string, error) {
	quoted := func(vs []string) string {
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = strconv.Quote(v)
		}
		return "[" + strings.Join(out, ", ") + "]"
	}
	not := func(e string, on bool) string {
		if on {
			return "!(" + e + ")"
		}
		return "(" + e + ")"
	}
	switch kind {
	case "status_code_filter":
		return logCompare("response.code", o)
	case "duration_filter":
		return logCompare("response.duration_ms", o)
	case "not_health_check_filter":
		return "!" + healthChecked, nil
	case "traceable_filter":
		return forcedTrace, nil
	case "runtime_filter":
		if err := only(o, "runtime_key", "percent_sampled"); err != nil {
			return "", err
		}
		var c struct {
			Percent *envoyFraction `json:"percent_sampled"`
		}
		if err := decode(o, &c); err != nil {
			return "", err
		}
		// The ID starts with random hexadecimal digits, so this share of the
		// IDs sorts before the limit. Every proxy picks the same requests.
		limit := uint64(math.Round(c.Percent.percent() / 100 * (1 << 32)))
		if limit >= 1<<32 {
			return "true", nil
		}
		return fmt.Sprintf(`("x-request-id" in request.headers && request.headers["x-request-id"] < "%08x")`, limit), nil
	case "header_filter":
		if err := only(o, "header"); err != nil {
			return "", err
		}
		h, _ := o["header"].(map[string]any)
		return rbacHeader(h)
	case "response_flag_filter":
		var c struct {
			Flags []string `json:"flags"`
		}
		if err := decode(o, &c); err != nil {
			return "", err
		}
		if len(c.Flags) == 0 {
			return `response.flag != ""`, nil
		}
		for _, f := range c.Flags {
			if !slices.Contains(logFlags, f) {
				return "", fmt.Errorf("flag %s is not supported", f)
			}
		}
		return "response.flag in " + quoted(c.Flags), nil
	case "grpc_status_filter":
		var c struct {
			Statuses []any `json:"statuses"`
			Exclude  bool  `json:"exclude"`
		}
		if err := decode(o, &c); err != nil {
			return "", err
		}
		var codes []string
		for _, s := range c.Statuses {
			n := -1
			switch s := s.(type) {
			case string:
				n = slices.Index(grpcStatusNames, s)
			case float64:
				n = int(s)
			}
			if n < 0 || n >= len(grpcStatusNames) {
				return "", fmt.Errorf("status %v is not supported", s)
			}
			codes = append(codes, strconv.Itoa(n))
		}
		return not(grpcStatus+" in ["+strings.Join(codes, ", ")+"]", c.Exclude), nil
	case "log_type_filter":
		var c struct {
			Types   []any `json:"types"`
			Exclude bool  `json:"exclude"`
		}
		if err := decode(o, &c); err != nil {
			return "", err
		}
		// The other types are of TCP, UDP and upstream logs.
		var events []string
		for _, t := range c.Types {
			if e, ok := logTypes[fmt.Sprint(t)]; ok {
				events = append(events, e)
			}
		}
		return not("response.event in "+quoted(events), c.Exclude), nil
	case "and_filter", "or_filter":
		if err := only(o, "filters"); err != nil {
			return "", err
		}
		list, _ := o["filters"].([]any)
		if len(list) < 2 {
			return "", fmt.Errorf("needs two filters")
		}
		var all []string
		for _, f := range list {
			e, err := logFilterExpr(f)
			if err != nil {
				return "", err
			}
			all = append(all, "("+e+")")
		}
		return strings.Join(all, map[string]string{"and_filter": " && ", "or_filter": " || "}[kind]), nil
	case "extension_filter":
		typ, conf := typedConfig(o["typed_config"])
		if typ != celFilterType {
			return "", fmt.Errorf("extension %q is not supported", typ)
		}
		if err := only(conf, "expression"); err != nil {
			return "", err
		}
		e, _ := conf["expression"].(string)
		return logFilter(e), nil
	}
	return "", fmt.Errorf("is not supported")
}
