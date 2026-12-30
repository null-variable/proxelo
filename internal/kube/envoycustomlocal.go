package kube

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

// customReplies are the matchers of a custom_response filter for the
// responses the proxy makes itself, which the filter's script does not see.
// envoyCustomResponse has checked them.
func (b *builder) customReplies(conf, route map[string]any) ([]model.LocalReplyMapper, error) {
	var out []model.LocalReplyMapper
	for _, m := range []map[string]any{route, conf} {
		if m["custom_response_matcher"] == nil {
			continue
		}
		if err := b.customMatcher(m["custom_response_matcher"], nil, &out); err != nil {
			return nil, fmt.Errorf("custom_response: %w", err)
		}
	}
	return out, (&model.LocalReplies{Custom: out}).Check()
}

// customMatcher adds the answers of an xDS matcher in the order Envoy tries
// them, each with all conditions on the way to it.
func (b *builder) customMatcher(v any, conds []string, out *[]model.LocalReplyMapper) error {
	m, _ := v.(map[string]any)
	branch := func(cond string, on any) error {
		o, _ := on.(map[string]any)
		all := conds
		if cond != "" {
			all = append(slices.Clone(conds), cond)
		}
		if o["matcher"] != nil {
			return b.customMatcher(o["matcher"], all, out)
		}
		action, _ := o["action"].(map[string]any)
		_, conf := typedConfig(action["typed_config"])
		r, err := b.customReply(conf)
		r.Expr = cmp.Or(strings.Join(all, " && "), "true")
		*out = append(*out, r)
		return err
	}
	list, _ := m["matcher_list"].(map[string]any)
	matchers, _ := list["matchers"].([]any)
	for _, e := range matchers {
		f, _ := e.(map[string]any)
		cond, err := customCondition(f["predicate"])
		if err == nil {
			err = branch(cond, f["on_match"])
		}
		if err != nil {
			return err
		}
	}
	if tree, ok := m["matcher_tree"].(map[string]any); ok {
		in, has, err := customSubject(tree["input"])
		if err != nil {
			return err
		}
		for _, kind := range []string{"exact", "prefix"} {
			mm, _ := tree[kind+"_match_map"].(map[string]any)
			entries, _ := mm["map"].(map[string]any)
			keys := slices.Sorted(maps.Keys(entries))
			// The longest prefix comes first.
			slices.SortStableFunc(keys, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
			for _, k := range keys {
				cond := in + " == " + strconv.Quote(k)
				if kind == "prefix" {
					cond = regexTerm(in, "(?s)"+regexp.QuoteMeta(k)+".*")
				}
				if err := branch("("+has+" && "+cond+")", entries[k]); err != nil {
					return err
				}
			}
		}
	}
	if m["on_no_match"] != nil {
		return branch("", m["on_no_match"])
	}
	return nil
}

func customCondition(v any) (string, error) {
	m, _ := v.(map[string]any)
	if n, ok := m["not_matcher"]; ok {
		e, err := customCondition(n)
		return "!" + e, err
	}
	for kind, op := range map[string]string{"or_matcher": " || ", "and_matcher": " && "} {
		l, ok := m[kind].(map[string]any)
		if !ok {
			continue
		}
		ps, _ := l["predicate"].([]any)
		var all []string
		for _, p := range ps {
			e, err := customCondition(p)
			if err != nil {
				return "", err
			}
			all = append(all, e)
		}
		return "(" + strings.Join(all, op) + ")", nil
	}
	s, _ := m["single_predicate"].(map[string]any)
	in, has, err := customSubject(s["input"])
	if err != nil {
		return "", err
	}
	e, err := envoyString(in, s["value_match"])
	return "(" + has + " && " + e + ")", err
}

// customSubject writes the value a matcher looks at and whether there is one.
func customSubject(v any) (subject, has string, err error) {
	m, _ := v.(map[string]any)
	typ, conf := typedConfig(m["typed_config"])
	name, _ := conf["header_name"].(string)
	switch strings.TrimPrefix(typ, "envoy.type.matcher.v3.") {
	case "HttpResponseStatusCodeMatchInput":
		return "string(response.code)", "true", nil
	case "HttpResponseStatusCodeClassMatchInput":
		return `(string(response.code / 100) + "xx")`, "true", nil
	case "HttpResponseLocalReplyMatchInput":
		return `"true"`, "true", nil
	case "HttpResponseHeaderMatchInput":
		q := strconv.Quote(strings.ToLower(name))
		return "response.headers[" + q + "]", q + " in response.headers", nil
	case "HttpRequestHeaderMatchInput":
		return headerSubject(name)
	}
	return "", "", fmt.Errorf("input %q is not supported", typ)
}

// customReply is a LocalResponsePolicy.
func (b *builder) customReply(conf map[string]any) (out model.LocalReplyMapper, err error) {
	var p struct {
		Status  uint32        `json:"status_code"`
		Headers []envoyHeader `json:"response_headers_to_add"`
	}
	if err := decode(conf, &p); err != nil {
		return out, err
	}
	out.Status = p.Status
	f, formatted := conf["body_format"].(map[string]any)
	if formatted {
		if out.Format, err = b.envoyReplyFormat(f); err != nil {
			return out, fmt.Errorf("body_format: %w", err)
		}
		// Envoy takes no notice of content_type here.
		out.Format.ContentType = "text/plain"
	}
	// Only a format sees the body there was.
	if conf["body"] != nil || !formatted {
		text, err := envoyInline(conf["body"], "body")
		if err != nil {
			return out, err
		}
		out.Body = &text
	}
	headers, err := customHeaders(p.Headers)
	if err != nil {
		return out, err
	}
	for _, h := range headers {
		for i, v := range h.values {
			if v, err = b.envoyValue(v); err != nil {
				return out, fmt.Errorf("header %s: %w", h.name, err)
			}
			if i > 0 {
				out.Headers.Add = append(out.Headers.Add, model.HeaderValue{Name: h.name, Value: v, Always: true})
				continue
			}
			if out.Headers.Set == nil {
				out.Headers.Set, out.Headers.Always = map[string]string{}, true
			}
			out.Headers.Set[h.name] = v
		}
	}
	return out, nil
}
