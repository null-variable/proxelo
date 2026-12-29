package kube

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

const celFilterType = "envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter"

// envoyLocalReply is a local_reply_config merged into old: mappers go after
// those there, as messages merge.
func (b *builder) envoyLocalReply(conf map[string]any, old *model.LocalReplies) (*model.LocalReplies, error) {
	if err := only(conf, "mappers", "body_format"); err != nil {
		return nil, err
	}
	out := &model.LocalReplies{}
	if old != nil {
		out.Mappers, out.Format = slices.Clone(old.Mappers), old.Format
	}
	mappers, _ := conf["mappers"].([]any)
	for i, v := range mappers {
		m, _ := v.(map[string]any)
		r, err := b.envoyReplyMapper(m)
		if err != nil {
			return nil, fmt.Errorf("mappers[%d]: %w", i, err)
		}
		out.Mappers = append(out.Mappers, r)
	}
	if f, ok := conf["body_format"].(map[string]any); ok {
		var err error
		if out.Format, err = b.envoyReplyFormat(f); err != nil {
			return nil, fmt.Errorf("body_format: %w", err)
		}
	}
	return out, out.Check()
}

func (b *builder) envoyReplyMapper(m map[string]any) (out model.LocalReplyMapper, err error) {
	if err = only(m, "filter", "status_code", "body", "body_format_override", "headers_to_add"); err != nil {
		return out, err
	}
	var c struct {
		Status  *uint32       `json:"status_code"`
		Headers []envoyHeader `json:"headers_to_add"`
	}
	if err = decode(m, &c); err != nil {
		return out, err
	}
	if out.Expr, err = replyFilter(m["filter"]); err != nil {
		return out, fmt.Errorf("filter: %w", err)
	}
	if c.Status != nil {
		if *c.Status < 200 || *c.Status > 599 {
			return out, fmt.Errorf("status_code %d is not supported", *c.Status)
		}
		out.Status = *c.Status
	}
	if v, ok := m["body"]; ok {
		text, err := envoyInline(v, "body")
		if err != nil {
			return out, err
		}
		out.Body = &text
	}
	if f, ok := m["body_format_override"].(map[string]any); ok {
		if out.Format, err = b.envoyReplyFormat(f); err != nil {
			return out, fmt.Errorf("body_format_override: %w", err)
		}
	}
	for _, h := range c.Headers {
		if strings.HasPrefix(h.Header.Key, ":") {
			return out, fmt.Errorf("header %q cannot be set", h.Header.Key)
		}
		if err = b.envoyHeaderOp(h, &out.Headers, true); err != nil {
			return out, err
		}
	}
	return out, nil
}

// replyFilter writes an AccessLogFilter of a local reply.
func replyFilter(v any) (string, error) {
	m, _ := v.(map[string]any)
	if len(m) != 1 {
		return "", fmt.Errorf("needs one kind of filter")
	}
	for kind, v := range m {
		o, _ := v.(map[string]any)
		switch kind {
		case "status_code_filter":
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
			return "response.code " + op + " " + strconv.FormatUint(uint64(c.Comparison.Value.Default), 10), nil
		case "header_filter":
			if err := only(o, "header"); err != nil {
				return "", err
			}
			h, _ := o["header"].(map[string]any)
			return rbacHeader(h)
		case "and_filter", "or_filter":
			if err := only(o, "filters"); err != nil {
				return "", err
			}
			list, _ := o["filters"].([]any)
			if len(list) < 2 {
				return "", fmt.Errorf("%s needs two filters", kind)
			}
			var all []string
			for _, f := range list {
				e, err := replyFilter(f)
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
		return "", fmt.Errorf("%s is not supported", kind)
	}
	return "", nil
}

func (b *builder) envoyReplyFormat(f map[string]any) (*model.LocalReplyFormat, error) {
	if err := only(f, "text_format", "text_format_source", "json_format", "omit_empty_values", "content_type"); err != nil {
		return nil, err
	}
	if omit, _ := f["omit_empty_values"].(bool); omit {
		return nil, fmt.Errorf("omit_empty_values is not supported")
	}
	out := &model.LocalReplyFormat{}
	out.ContentType, _ = f["content_type"].(string)
	var err error
	if j, ok := f["json_format"]; ok {
		out.EscapeJSON = true
		out.Text, err = b.replyJSON(j)
		out.Text += "\n"
		return out, err
	}
	text, _ := f["text_format"].(string)
	if src, ok := f["text_format_source"]; ok {
		if text, err = envoyInline(src, "text_format_source"); err != nil {
			return nil, err
		}
	}
	out.Text, err = b.replyText(text)
	return out, err
}

// replyText is envoyValue that also knows the body so far.
func (b *builder) replyText(s string) (string, error) {
	parts := strings.Split(s, "%LOCAL_REPLY_BODY%")
	for i, p := range parts {
		var err error
		if parts[i], err = b.envoyValue(p); err != nil {
			return "", err
		}
	}
	return strings.Join(parts, "${local_reply_body}"), nil
}

// replyJSON writes a JSON value whose strings are formats. Numbers of the
// request stay numbers.
func (b *builder) replyJSON(v any) (string, error) {
	switch v := v.(type) {
	case map[string]any:
		var fields []string
		for _, k := range slices.Sorted(maps.Keys(v)) {
			name, err := plainJSON(k)
			if err != nil {
				return "", err
			}
			e, err := b.replyJSON(v[k])
			if err != nil {
				return "", err
			}
			fields = append(fields, strings.ReplaceAll(name, "$", "$$")+":"+e)
		}
		return "{" + strings.Join(fields, ",") + "}", nil
	case []any:
		var items []string
		for _, i := range v {
			e, err := b.replyJSON(i)
			if err != nil {
				return "", err
			}
			items = append(items, e)
		}
		return "[" + strings.Join(items, ",") + "]", nil
	case string:
		if slices.Contains(logNumbers, v) {
			return b.replyText(v)
		}
		// Quoted first: no operator has a character JSON escapes.
		q, err := plainJSON(v)
		if err != nil {
			return "", err
		}
		return b.replyText(q)
	}
	out, err := json.Marshal(v)
	return string(out), err
}
