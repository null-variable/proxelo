package kube

import (
	"fmt"
	"strings"
)

const transformType = "envoy.extensions.filters.http.transform.v3.TransformConfig"

// envoyTransform writes a transform filter; "" when it does nothing.
func envoyTransform(conf map[string]any) (string, error) {
	fail := func(err error) (string, error) { return "", fmt.Errorf("transform: %w", err) }
	if err := only(conf, "request_transformation", "response_transformation", "clear_cluster_cache", "clear_route_cache"); err != nil {
		return fail(err)
	}
	for _, k := range []string{"clear_cluster_cache", "clear_route_cache"} {
		if conf[k] == true {
			return fail(fmt.Errorf("%s is not supported", k))
		}
	}
	var b strings.Builder
	for _, side := range []string{"request", "response"} {
		m, ok := conf[side+"_transformation"].(map[string]any)
		if !ok {
			continue
		}
		code, err := transformation(m, side)
		if err != nil {
			return fail(fmt.Errorf("%s_transformation: %w", side, err))
		}
		b.WriteString(code)
	}
	if b.Len() == 0 {
		return "", nil
	}
	return customJSON + b.String(), nil
}

// transformation writes the function for one side. As in Envoy only JSON
// objects change, and nothing does when the new body cannot be merged.
func transformation(m map[string]any, side string) (string, error) {
	if err := only(m, "headers_mutations", "body_transformation"); err != nil {
		return "", err
	}
	c := &customResponse{side: side}
	headers, err := c.mutations(m["headers_mutations"])
	if err != nil {
		return "", fmt.Errorf("headers_mutations: %w", err)
	}
	var before, after string
	if v, ok := m["body_transformation"]; ok {
		t, _ := v.(map[string]any)
		if err := only(t, "body_format", "action"); err != nil {
			return "", fmt.Errorf("body_transformation: %w", err)
		}
		f, ok := t["body_format"].(map[string]any)
		if !ok {
			return "", fmt.Errorf("body_transformation needs a body_format")
		}
		e, err := c.format(f, "")
		if err != nil {
			return "", fmt.Errorf("body_format: %w", err)
		}
		before = "  local new = " + e + "\n"
		switch t["action"] {
		case nil, "MERGE", 0.0:
			before += "  new = mergeJSON(was, new)\n  if not new then return end\n"
		case "REPLACE", 1.0:
		default:
			return "", fmt.Errorf("action %v is not supported", t["action"])
		}
		after = "  b:setBytes(new)\n"
		if t, _ := f["content_type"].(string); t != "" {
			after += "  hs:replace(\"content-type\", " + luaString(t) + ")\n"
		}
	}
	return fmt.Sprintf(`function envoy_on_%s(h)
  local hs = h:headers()
  if not string.find(hs:get("content-type") or "", "application/json", 1, true) then return end
  local b = h:body()
  if not b then return end
  local was = b:getBytes(0, b:length())
  local doc = jsonObject(was)
  if not doc then return end
  local code, protocol, v = hs:get(":status"), h:streamInfo():protocol()
%s%s%send
`, side, before, headers, after), nil
}

// mutations writes HeaderMutations, which apply in order.
func (c *customResponse) mutations(v any) (string, error) {
	var ms []map[string]any
	if err := decode(v, &ms); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, m := range ms {
		if err := only(m, "remove", "append"); err != nil {
			return "", err
		}
		if n, _ := m["remove"].(string); n != "" {
			if n[0] == ':' || strings.EqualFold(n, "host") {
				return "", fmt.Errorf("header %q cannot be removed", n)
			}
			fmt.Fprintf(&b, "  hs:remove(%s)\n", luaString(n))
			continue
		}
		var a envoyHeader
		if err := decode(m["append"], &a); err != nil {
			return "", err
		}
		k := a.Header.Key
		if k == "" {
			return "", fmt.Errorf("a mutation needs remove or append")
		}
		ts, err := envoyTokens(a.Header.Value)
		if err != nil {
			return "", err
		}
		e, err := c.text(ts, "", `""`)
		if err != nil {
			return "", err
		}
		action := a.AppendAction
		if a.Append != nil && !*a.Append {
			action = "OVERWRITE_IF_EXISTS_OR_ADD"
		}
		do, ok := map[string]string{
			"":                           "hs:add(%s, v)",
			"APPEND_IF_EXISTS_OR_ADD":    "hs:add(%s, v)",
			"ADD_IF_ABSENT":              "if not hs:get(%[1]s) then hs:add(%[1]s, v) end",
			"OVERWRITE_IF_EXISTS_OR_ADD": "hs:replace(%s, v)",
			"OVERWRITE_IF_EXISTS":        "if hs:get(%[1]s) then hs:replace(%[1]s, v) end",
		}[action]
		if !ok {
			return "", fmt.Errorf("header %s: append_action %s is not supported", k, action)
		}
		if k[0] == ':' && !strings.HasPrefix(action, "OVERWRITE") {
			return "", fmt.Errorf("header %s can only be overwritten", k)
		}
		// Envoy leaves out empty values.
		fmt.Fprintf(&b, "  v = %s\n  if v ~= \"\" then %s end\n", e, fmt.Sprintf(do, luaString(k)))
	}
	return b.String(), nil
}

// transformed writes what an operator of a transform filter stands for, which
// may be nil: in JSON when typed.
func (c *customResponse) transformed(t envoyToken, typed bool) (string, error) {
	response := c.side == "response"
	switch {
	case t.op == strings.ToUpper(c.side)+"_BODY" && t.arg != "":
		e := fmt.Sprintf("doc(%t", typed)
		for _, k := range strings.Split(t.arg, ":") {
			e += ", " + luaString(k)
		}
		return e + ")", nil
	case t.op == "PROTOCOL" && t.arg == "":
		return "protocol", nil
	case t.op == "RESPONSE_CODE" && t.arg == "" && response:
		return "code", nil
	case t.arg != "" && (t.op == "REQ" && !response || t.op == "RESP" && response):
		var or []string
		for _, n := range strings.SplitN(strings.ToLower(t.arg), "?", 2) {
			or = append(or, "hs:get("+luaString(n)+")")
		}
		return "(" + strings.Join(or, " or ") + ")", nil
	}
	return "", fmt.Errorf("%%%s(%s)%% is not supported here", t.op, t.arg)
}
