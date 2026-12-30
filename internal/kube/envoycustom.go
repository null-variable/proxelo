package kube

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

const (
	customResponseType = "envoy.extensions.filters.http.custom_response.v3.CustomResponse"
	localResponseType  = "envoy.extensions.http.custom_response.local_response_policy.v3.LocalResponsePolicy"
)

// customScript answers in place of the upstream with what pick chooses. The
// request's headers it needs wait in the metadata, as a script keeps nothing.
const customScript = `
local ns = "envoy.filters.http.custom_response"
local grpc = {["400"] = 13, ["401"] = 16, ["403"] = 7, ["404"] = 12, ["429"] = 14, ["502"] = 14, ["503"] = 14, ["504"] = 14}
function envoy_on_request(h)
  local hs, meta = h:headers(), h:streamInfo():dynamicMetadata()
  for _, n in ipairs(names) do
    local v = hs:get(n)
    if v then meta:set(ns, n, v) end
  end
end
function envoy_on_response(h)
  local hs, info = h:headers(), h:streamInfo()
  local req, code = info:dynamicMetadata():get(ns) or {}, hs:get(":status")
  local n = pick(hs, req, code)
  if not n then return end
  local status, out, text = answers[n](hs, req, code, info:protocol())
  local t = req["content-type"] or ""
  if t == "application/grpc" or string.sub(t, 1, 17) == "application/grpc+" then
    out["grpc-status"] = out["grpc-status"] or tostring(grpc[status] or 2)
    if text ~= "" then
      out["grpc-message"] = string.gsub(text, "[^ -$&-~]", function(c) return string.format("%%%02X", string.byte(c)) end)
    end
    status, text, out["content-type"] = "200", "", "application/grpc"
  elseif text == "" then
    out["content-type"] = nil
  else
    out["content-type"] = out["content-type"] or "text/plain"
  end
  out[":status"] = status
  h:respond(out, text)
end
`

// customJSON writes v as a JSON string, or null.
const customJSON = `local function quote(v)
  if v == nil then return "null" end
  return '"' .. string.gsub(v, '[%c"\\]', function(c)
    if c == '"' or c == "\\" then return "\\" .. c end
    return string.format("\\u%04x", string.byte(c))
  end) .. '"'
end
`

// customResponse collects the script of a custom_response filter.
type customResponse struct {
	names   map[string]bool // request headers it reads
	answers []string
	// side is "request" or "response" for the formats of a transform filter.
	side string
}

// envoyCustomResponse writes a custom_response filter. The route's matcher
// goes before the filter's own.
func envoyCustomResponse(conf, route map[string]any) (string, error) {
	c := &customResponse{names: map[string]bool{"content-type": true}}
	var pick strings.Builder
	for _, m := range []map[string]any{route, conf} {
		if err := only(m, "custom_response_matcher"); err != nil {
			return "", fmt.Errorf("custom_response: %w", err)
		}
		if m["custom_response_matcher"] == nil {
			continue
		}
		code, err := c.matcher(m["custom_response_matcher"])
		if err != nil {
			return "", fmt.Errorf("custom_response: %w", err)
		}
		pick.WriteString(code)
	}
	if len(c.answers) == 0 {
		return "", nil
	}
	var names []string
	for _, n := range slices.Sorted(maps.Keys(c.names)) {
		names = append(names, luaString(n))
	}
	code := customJSON + "local names = {" + strings.Join(names, ", ") + "}\n" +
		"local function pick(hs, req, code)\n" + pick.String() + "end\n" +
		"local answers = {\n" + strings.Join(c.answers, "") + "}" + customScript
	// Only the user's strings can hold the word that asks for bodies, which
	// this script does not read.
	return strings.ReplaceAll(code, "body", `\098ody`), nil
}

// matcher writes statements that return the number of the answer an xDS
// matcher picks. Without a match they fall through, as Envoy goes on.
func (c *customResponse) matcher(v any) (string, error) {
	m, _ := v.(map[string]any)
	if err := only(m, "matcher_list", "matcher_tree", "on_no_match"); err != nil {
		return "", err
	}
	var out strings.Builder
	branch := func(cond string, on any) error {
		then, err := c.onMatch(on)
		if err == nil {
			fmt.Fprintf(&out, "if %s then\n%send\n", cond, then)
		}
		return err
	}
	list, _ := m["matcher_list"].(map[string]any)
	if err := only(list, "matchers"); err != nil {
		return "", err
	}
	matchers, _ := list["matchers"].([]any)
	for _, e := range matchers {
		f, _ := e.(map[string]any)
		if err := only(f, "predicate", "on_match"); err != nil {
			return "", err
		}
		cond, err := c.predicate(f["predicate"])
		if err == nil {
			err = branch(cond, f["on_match"])
		}
		if err != nil {
			return "", err
		}
	}
	if tree, ok := m["matcher_tree"].(map[string]any); ok {
		if err := only(tree, "input", "exact_match_map", "prefix_match_map"); err != nil {
			return "", fmt.Errorf("matcher_tree: %w", err)
		}
		in, err := c.input(tree["input"])
		if err != nil {
			return "", err
		}
		for _, kind := range []string{"exact", "prefix"} {
			mm, _ := tree[kind+"_match_map"].(map[string]any)
			entries, _ := mm["map"].(map[string]any)
			keys := slices.Sorted(maps.Keys(entries))
			// The longest prefix comes first.
			slices.SortStableFunc(keys, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
			for _, k := range keys {
				cond := fmt.Sprintf("%s == %s", in, luaString(k))
				if kind == "prefix" {
					cond = fmt.Sprintf("%s ~= nil and string.sub(%s, 1, %d) == %s", in, in, len(k), luaString(k))
				}
				if err := branch(cond, entries[k]); err != nil {
					return "", err
				}
			}
		}
	}
	if m["on_no_match"] != nil {
		if err := branch("true", m["on_no_match"]); err != nil {
			return "", err
		}
	}
	return out.String(), nil
}

func (c *customResponse) onMatch(v any) (string, error) {
	m, _ := v.(map[string]any)
	if err := only(m, "action", "matcher"); err != nil {
		return "", err
	}
	if m["matcher"] != nil {
		return c.matcher(m["matcher"])
	}
	action, _ := m["action"].(map[string]any)
	typ, conf := typedConfig(action["typed_config"])
	if typ != localResponseType {
		return "", fmt.Errorf("action %q is not supported", typ)
	}
	if err := c.answer(conf); err != nil {
		return "", err
	}
	return fmt.Sprintf("return %d\n", len(c.answers)), nil
}

// predicate writes a condition.
func (c *customResponse) predicate(v any) (string, error) {
	m, _ := v.(map[string]any)
	if err := only(m, "single_predicate", "or_matcher", "and_matcher", "not_matcher"); err != nil {
		return "", err
	}
	if len(m) != 1 {
		return "", fmt.Errorf("a predicate needs one kind of match")
	}
	if n, ok := m["not_matcher"]; ok {
		e, err := c.predicate(n)
		return "(not " + e + ")", err
	}
	for kind, op := range map[string]string{"or_matcher": " or ", "and_matcher": " and "} {
		l, ok := m[kind].(map[string]any)
		if !ok {
			continue
		}
		ps, _ := l["predicate"].([]any)
		if len(ps) == 0 {
			return "", fmt.Errorf("%s is empty", kind)
		}
		var all []string
		for _, p := range ps {
			e, err := c.predicate(p)
			if err != nil {
				return "", err
			}
			all = append(all, e)
		}
		return "(" + strings.Join(all, op) + ")", nil
	}
	s, _ := m["single_predicate"].(map[string]any)
	if err := only(s, "input", "value_match"); err != nil {
		return "", err
	}
	in, err := c.input(s["input"])
	if err != nil {
		return "", err
	}
	e, err := luaMatch(in, s["value_match"])
	return "(" + in + " ~= nil and " + e + ")", err
}

// input writes the value a matcher looks at.
func (c *customResponse) input(v any) (string, error) {
	m, _ := v.(map[string]any)
	typ, conf := typedConfig(m["typed_config"])
	name, _ := conf["header_name"].(string)
	name = strings.ToLower(name)
	kind := strings.TrimPrefix(typ, "envoy.type.matcher.v3.")
	switch kind {
	case "HttpResponseStatusCodeMatchInput":
		return "code", nil
	case "HttpResponseStatusCodeClassMatchInput":
		return `(string.sub(code, 1, 1) .. "xx")`, nil
	case "HttpResponseLocalReplyMatchInput":
		return `"false"`, nil // the script sees only what upstreams answer
	case "HttpResponseHeaderMatchInput", "HttpRequestHeaderMatchInput":
		if name == "" {
			return "", fmt.Errorf("%s needs header_name", kind)
		}
		if kind == "HttpResponseHeaderMatchInput" {
			return "hs:get(" + luaString(name) + ")", nil
		}
		return c.request(name), nil
	}
	return "", fmt.Errorf("input %q is not supported", typ)
}

func (c *customResponse) request(name string) string {
	c.names[name] = true
	return "req[" + luaString(name) + "]"
}

// answer adds a LocalResponsePolicy to the answers.
func (c *customResponse) answer(conf map[string]any) error {
	// The details only go to Envoy's own log.
	if err := only(conf, "body", "body_format", "status_code", "response_headers_to_add",
		"preserve_response_code_details", "response_code_details"); err != nil {
		return err
	}
	var p struct {
		Status  *uint32       `json:"status_code"`
		Headers []envoyHeader `json:"response_headers_to_add"`
	}
	if err := decode(conf, &p); err != nil {
		return err
	}
	status := "code"
	if p.Status != nil {
		if *p.Status < 200 || *p.Status > 599 {
			return fmt.Errorf("status_code %d is not supported", *p.Status)
		}
		status = fmt.Sprintf(`"%d"`, *p.Status)
	}
	local, err := envoyInline(conf["body"], "body")
	if err != nil {
		return err
	}
	text := luaString(local)
	if f, ok := conf["body_format"].(map[string]any); ok {
		if text, err = c.format(f, text); err != nil {
			return fmt.Errorf("body_format: %w", err)
		}
	}
	headers, err := customHeaders(p.Headers)
	if err != nil {
		return err
	}
	var hs []string
	for _, h := range headers {
		var vs []string
		for _, v := range h.values {
			ts, err := envoyTokens(v)
			if err != nil {
				return fmt.Errorf("header %s: %w", h.name, err)
			}
			for _, t := range ts {
				if t.op != "" && t.op != "RESPONSE_CODE" && t.op != "PROTOCOL" {
					return fmt.Errorf("header %s: %%%s%% is not supported", h.name, t.op)
				}
			}
			if v, err = c.text(ts, "", `""`); err != nil {
				return err
			}
			vs = append(vs, v)
		}
		v := vs[0]
		if len(vs) > 1 {
			v = "{" + strings.Join(vs, ", ") + "}"
		}
		hs = append(hs, "["+luaString(h.name)+"] = "+v)
	}
	c.answers = append(c.answers, fmt.Sprintf("function(hs, req, code, protocol) return %s, {%s}, %s end,\n",
		status, strings.Join(hs, ", "), text))
	return nil
}

type customHeader struct {
	name   string
	values []string
}

// customHeaders are what response_headers_to_add makes of a response that has
// none yet.
func customHeaders(hs []envoyHeader) ([]customHeader, error) {
	values, order := map[string][]string{}, []string{}
	for _, h := range hs {
		k, v := strings.ToLower(h.Header.Key), h.Header.Value
		if k == "" || k[0] == ':' {
			return nil, fmt.Errorf("header %q cannot be set", k)
		}
		if v == "" {
			continue // Envoy leaves out empty values
		}
		action, had := h.AppendAction, values[k] != nil
		if h.Append != nil && !*h.Append {
			action = "OVERWRITE_IF_EXISTS_OR_ADD"
		}
		switch action {
		case "", "APPEND_IF_EXISTS_OR_ADD":
			values[k] = append(values[k], v)
		case "OVERWRITE_IF_EXISTS_OR_ADD":
			values[k] = []string{v}
		case "ADD_IF_ABSENT":
			if !had {
				values[k] = []string{v}
			}
		case "OVERWRITE_IF_EXISTS":
			if had {
				values[k] = []string{v}
			}
		default:
			return nil, fmt.Errorf("header %s: append_action %s is not supported", k, action)
		}
		if !had && values[k] != nil {
			order = append(order, k)
		}
	}
	var out []customHeader
	for _, k := range order {
		out = append(out, customHeader{k, values[k]})
	}
	return out, nil
}

// envoyInline is the text of a DataSource.
func envoyInline(v any, what string) (string, error) {
	m, _ := v.(map[string]any)
	if err := only(m, "inline_string", "inline_bytes"); err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	var d struct {
		Inline string `json:"inline_string"`
		Bytes  []byte `json:"inline_bytes"`
	}
	if err := decode(m, &d); err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	return cmp.Or(d.Inline, string(d.Bytes)), nil
}

// envoyToken is an %OPERATOR(arg)% of a format string, or the text between.
type envoyToken struct{ text, op, arg string }

func envoyTokens(s string) ([]envoyToken, error) {
	var out []envoyToken
	text := func(t string) error {
		if strings.Contains(t, "%") {
			return fmt.Errorf("%q has a stray %%", s)
		}
		if t != "" {
			out = append(out, envoyToken{text: t})
		}
		return nil
	}
	at := 0
	for _, m := range logOperator.FindAllStringSubmatchIndex(s, -1) {
		if err := text(s[at:m[0]]); err != nil {
			return nil, err
		}
		at = m[1]
		whole := s[m[0]:m[1]]
		if whole == "%%" {
			out = append(out, envoyToken{text: "%"})
			continue
		}
		t := envoyToken{op: s[m[2]:m[3]]}
		want := "%" + t.op + "%"
		if m[4] >= 0 {
			t.arg = s[m[4]:m[5]]
			want = "%" + t.op + "(" + t.arg + ")%"
		}
		if whole != want {
			return nil, fmt.Errorf("%s is not supported", whole)
		}
		out = append(out, t)
	}
	return out, text(s[at:])
}

// value writes what an operator stands for, which may be nil. local is what
// %LOCAL_REPLY_BODY% is.
func (c *customResponse) value(t envoyToken, local string) (string, error) {
	if c.side != "" {
		return c.transformed(t, false)
	}
	switch {
	case t.op == "RESPONSE_CODE" && t.arg == "":
		return "code", nil
	case t.op == "PROTOCOL" && t.arg == "":
		return "protocol", nil
	case t.op == "LOCAL_REPLY_BODY" && t.arg == "":
		return local, nil
	case (t.op == "REQ" || t.op == "RESP") && t.arg != "":
		var or []string
		for _, n := range strings.SplitN(strings.ToLower(t.arg), "?", 2) {
			if t.op == "REQ" {
				or = append(or, c.request(n))
			} else {
				or = append(or, "hs:get("+luaString(n)+")")
			}
		}
		return "(" + strings.Join(or, " or ") + ")", nil
	}
	return "", fmt.Errorf("%%%s%% is not supported", t.op)
}

// text writes the tokens as one string, with none for a missing value.
func (c *customResponse) text(ts []envoyToken, local, none string) (string, error) {
	parts := []string{`""`}
	for _, t := range ts {
		if t.op == "" {
			parts = append(parts, luaString(t.text))
			continue
		}
		v, err := c.value(t, local)
		if err != nil {
			return "", err
		}
		parts = append(parts, "("+v+" or "+none+")")
	}
	return strings.Join(parts, " .. "), nil
}

// format writes a SubstitutionFormatString.
func (c *customResponse) format(f map[string]any, local string) (string, error) {
	// Envoy takes no notice of content_type here.
	if err := only(f, "text_format", "text_format_source", "json_format", "omit_empty_values", "content_type"); err != nil {
		return "", err
	}
	omit, _ := f["omit_empty_values"].(bool)
	if j, ok := f["json_format"]; ok {
		if omit {
			return "", fmt.Errorf("omit_empty_values is not supported with json_format")
		}
		e, err := c.json(j, local)
		return e + ` .. "\n"`, err
	}
	s, _ := f["text_format"].(string)
	if src, ok := f["text_format_source"]; ok {
		var err error
		if s, err = envoyInline(src, "text_format_source"); err != nil {
			return "", err
		}
	}
	ts, err := envoyTokens(s)
	if err != nil {
		return "", err
	}
	none := `"-"`
	if omit {
		none = `""`
	}
	return c.text(ts, local, none)
}

// json writes a JSON value whose strings are formats. One that is a single
// operator keeps the operator's type.
func (c *customResponse) json(v any, local string) (string, error) {
	switch v := v.(type) {
	case map[string]any:
		parts := []string{`"{"`}
		for i, k := range slices.Sorted(maps.Keys(v)) {
			key, err := plainJSON(k)
			if err != nil {
				return "", err
			}
			if i > 0 {
				key = "," + key
			}
			e, err := c.json(v[k], local)
			if err != nil {
				return "", err
			}
			parts = append(parts, luaString(key+":"), e)
		}
		return strings.Join(append(parts, `"}"`), " .. "), nil
	case []any:
		parts := []string{`"["`}
		for i, e := range v {
			if i > 0 {
				parts = append(parts, `","`)
			}
			s, err := c.json(e, local)
			if err != nil {
				return "", err
			}
			parts = append(parts, s)
		}
		return strings.Join(append(parts, `"]"`), " .. "), nil
	case string:
		ts, err := envoyTokens(v)
		if err != nil {
			return "", err
		}
		if len(ts) == 1 && c.side != "" && strings.HasSuffix(ts[0].op, "_BODY") {
			e, err := c.transformed(ts[0], true)
			return "(" + e + ` or "null")`, err
		}
		if len(ts) == 1 && ts[0].op != "" {
			e, err := c.value(ts[0], local)
			if ts[0].op == "RESPONSE_CODE" {
				return e, err
			}
			return "quote(" + e + ")", err
		}
		e, err := c.text(ts, local, `"-"`)
		return "quote(" + e + ")", err
	}
	s, err := plainJSON(v)
	return luaString(s), err
}

func plainJSON(v any) (string, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n"), err
}
