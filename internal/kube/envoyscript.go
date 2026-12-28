package kube

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Envoy filters that only look at a request's headers run as scripts in the
// Lua module, in their place among the user's own.
const (
	csrfFilterType   = "envoy.extensions.filters.http.csrf.v3.CsrfPolicy"
	apiKeyType       = "envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth"
	apiKeyRouteType  = "envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute"
	healthFilterType = "envoy.extensions.filters.http.health_check.v3.HealthCheck"
)

// guarded runs check, which returns a status and body to refuse with. An
// error in it refuses the request too.
const guarded = `
function envoy_on_request(h)
  local ok, status, body = pcall(check, h)
  if not ok then
    h:logErr(tostring(status))
    status, body = 500, ""
  end
  if status then h:respond({[":status"] = tostring(status), ["content-type"] = "text/plain"}, body) end
end
`

// luaString writes s as a Lua literal.
func luaString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := range len(s) {
		if c := s[i]; c < ' ' || c > '~' || c == '"' || c == '\\' {
			fmt.Fprintf(&b, "\\%03d", c)
		} else {
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// luaMatch writes a StringMatcher of the Lua expression subject.
func luaMatch(subject string, v any) (string, error) {
	m, _ := v.(map[string]any)
	if err := only(m, "exact", "prefix", "suffix", "contains", "safe_regex", "ignore_case"); err != nil {
		return "", err
	}
	if r, ok := m["safe_regex"].(map[string]any); ok {
		re, _ := r["regex"].(string)
		if _, err := regexp.Compile(re); err != nil || re == "" {
			return "", fmt.Errorf("safe_regex %q is not valid", re)
		}
		return fmt.Sprintf("regexFullMatch(%s, %s)", subject, luaString("^(?:"+re+")$")), nil
	}
	fold, _ := m["ignore_case"].(bool)
	for _, k := range []string{"exact", "prefix", "suffix", "contains"} {
		s, ok := m[k].(string)
		if !ok {
			continue
		}
		if s == "" && k != "exact" {
			return "", fmt.Errorf("%s is empty", k)
		}
		if fold {
			subject, s = "string.lower("+subject+")", strings.ToLower(s)
		}
		q, n := luaString(s), len(s)
		switch k {
		case "exact":
			return fmt.Sprintf("(%s == %s)", subject, q), nil
		case "prefix":
			return fmt.Sprintf("(string.sub(%s, 1, %d) == %s)", subject, n, q), nil
		case "suffix":
			return fmt.Sprintf("(string.sub(%s, -%d) == %s)", subject, n, q), nil
		}
		return fmt.Sprintf("(string.find(%s, %s, 1, true) ~= nil)", subject, q), nil
	}
	return "", fmt.Errorf("a string match needs exact, prefix, suffix, contains or safe_regex")
}

// luaHeader writes a HeaderMatcher of the headers in hs.
func luaHeader(v any) (string, error) {
	o, _ := v.(map[string]any)
	name, _ := o["name"].(string)
	if name == "" {
		return "", fmt.Errorf("a header needs a name")
	}
	subject := "hs:get(" + luaString(strings.ToLower(name)) + ")"
	invert, _ := o["invert_match"].(bool)
	present, e, kinds := true, "", 0
	for k, v := range o {
		var err error
		switch k {
		case "name", "invert_match":
			continue
		case "present_match":
			present, _ = v.(bool)
		case "string_match":
			e, err = luaMatch(subject, v)
		case "safe_regex_match":
			e, err = luaMatch(subject, map[string]any{"safe_regex": v})
		case "exact_match", "prefix_match", "suffix_match", "contains_match":
			e, err = luaMatch(subject, map[string]any{strings.TrimSuffix(k, "_match"): v})
		default:
			err = fmt.Errorf("%s is not supported", k)
		}
		if err != nil {
			return "", fmt.Errorf("header %s: %w", name, err)
		}
		kinds++
	}
	if kinds > 1 {
		return "", fmt.Errorf("header %s has several matches", name)
	}
	if e == "" {
		if present == invert {
			return "(" + subject + " == nil)", nil
		}
		return "(" + subject + " ~= nil)", nil
	}
	if invert {
		e = "not " + e
	}
	return "(" + subject + " ~= nil and " + e + ")", nil
}

// envoyCSRF writes a csrf filter; "" when it is off.
func envoyCSRF(conf map[string]any) (string, error) {
	if err := only(conf, "filter_enabled", "shadow_enabled", "additional_origins"); err != nil {
		return "", fmt.Errorf("csrf: %w", err)
	}
	var c struct {
		Enabled *struct {
			Default *envoyFraction `json:"default_value"`
		} `json:"filter_enabled"`
		Origins []any `json:"additional_origins"`
	}
	if err := decode(conf, &c); err != nil {
		return "", fmt.Errorf("csrf: %w", err)
	}
	percent := 100.0
	if c.Enabled != nil && c.Enabled.Default != nil {
		percent = c.Enabled.Default.percent()
	}
	if percent == 0 {
		return "", nil
	}
	allowed := []string{"origin == target"}
	for _, o := range c.Origins {
		e, err := luaMatch("origin", o)
		if err != nil {
			return "", fmt.Errorf("csrf: additional_origins: %w", err)
		}
		allowed = append(allowed, e)
	}
	return `local changes = {POST = true, PUT = true, DELETE = true, PATCH = true}
local function hostport(v)
  if not v then return "" end
  local rest = string.match(v, "^%a[%w+.-]*://(.*)$") or v
  return string.match(rest, "^[^/?#]*")
end
local function check(h)
  local hs = h:headers()
  if not changes[hs:get(":method")] then return end
  if math.random() * 100 >= ` + strconv.FormatFloat(percent, 'f', -1, 64) + ` then return end
  local origin, target = hs:get("origin"), hs:get(":authority")
  if origin == nil or origin == "" or origin == "null" then origin = hs:get("referer") end
  origin = hostport(origin)
  if origin ~= "" and (` + strings.Join(allowed, " or ") + `) then return end
  return 403, "Invalid origin"
end
` + guarded, nil
}

type envoyKeys struct {
	Credentials []struct {
		Key    string `json:"key"`
		Client string `json:"client"`
	} `json:"credentials"`
	Sources []struct {
		Header string `json:"header"`
		Query  string `json:"query"`
		Cookie string `json:"cookie"`
	} `json:"key_sources"`
	Allowed    []string `json:"allowed_clients"`
	Forwarding *struct {
		Header string `json:"header"`
		Hide   bool   `json:"hide_credentials"`
	} `json:"forwarding"`
}

// envoyAPIKeys writes an api_key_auth filter with the route's settings,
// which go before the filter's own.
func envoyAPIKeys(conf, route map[string]any) (string, error) {
	var c, r envoyKeys
	for _, m := range []struct {
		conf map[string]any
		out  *envoyKeys
	}{{conf, &c}, {route, &r}} {
		names := []string{"credentials", "key_sources", "forwarding"}
		if m.out == &r {
			names = append(names, "allowed_clients")
		}
		if err := only(m.conf, names...); err != nil {
			return "", fmt.Errorf("api_key_auth: %w", err)
		}
		if f, _ := m.conf["forwarding"].(map[string]any); f != nil {
			if err := only(f, "header", "hide_credentials"); err != nil {
				return "", fmt.Errorf("api_key_auth: forwarding: %w", err)
			}
		}
		if err := decode(m.conf, m.out); err != nil {
			return "", fmt.Errorf("api_key_auth: %w", err)
		}
	}
	if len(r.Credentials) > 0 {
		c.Credentials = r.Credentials
	}
	if len(r.Sources) > 0 {
		c.Sources = r.Sources
	}
	if r.Forwarding != nil {
		c.Forwarding = r.Forwarding
	}
	if len(c.Sources) == 0 {
		return "", fmt.Errorf("api_key_auth: key_sources is empty")
	}
	var b strings.Builder
	b.WriteString("local clients = {")
	seen := map[string]bool{}
	for _, k := range c.Credentials {
		if k.Key == "" || seen[k.Key] {
			return "", fmt.Errorf("api_key_auth: a key is empty or given twice")
		}
		seen[k.Key] = true
		fmt.Fprintf(&b, "[%s] = %s, ", luaString(k.Key), luaString(k.Client))
	}
	b.WriteString("}\nlocal sources = {")
	for _, s := range c.Sources {
		switch {
		case s.Header != "":
			fmt.Fprintf(&b, `{"header", %s}, `, luaString(strings.ToLower(s.Header)))
		case s.Query != "":
			fmt.Fprintf(&b, `{"query", %s}, `, luaString(s.Query))
		case s.Cookie != "":
			fmt.Fprintf(&b, `{"cookie", %s}, `, luaString(s.Cookie))
		default:
			return "", fmt.Errorf("api_key_auth: a key source needs header, query or cookie")
		}
	}
	b.WriteString("}\nlocal allowed = ")
	if len(r.Allowed) == 0 {
		b.WriteString("nil")
	} else {
		b.WriteString("{")
		for _, a := range slices.Compact(slices.Sorted(slices.Values(r.Allowed))) {
			fmt.Fprintf(&b, "[%s] = true, ", luaString(a))
		}
		b.WriteString("}")
	}
	header, hide := "", false
	if c.Forwarding != nil {
		header, hide = strings.ToLower(c.Forwarding.Header), c.Forwarding.Hide
	}
	fmt.Fprintf(&b, "\nlocal forward, hide = %s, %t\n", luaString(header), hide)
	return b.String() + apiKeyScript + guarded, nil
}

const apiKeyScript = `
local function decoded(s)
  return (string.gsub(s, "%%(%x%x)", function(x) return string.char(tonumber(x, 16)) end))
end
-- parts splits s and calls f with each part's name and value; the parts f
-- returns true for stay.
local function parts(s, sep, f)
  local kept = {}
  for p in string.gmatch(s, "[^" .. sep .. "]+") do
    local k, v = string.match(p, "^%s*([^=]*)=(.*)$")
    if f(k or p, v or "") then kept[#kept + 1] = p end
  end
  return kept
end
local function find(hs, kind, name)
  local got
  local function first(k, v)
    if not got and k == name then got = v end
  end
  if kind == "header" then
    got = hs:getAtIndex(name, 0)
    if got and string.sub(got, 1, 7) == "Bearer " then got = string.sub(got, 8) end
  elseif kind == "query" then
    local q = string.match(hs:get(":path"), "%?(.*)$")
    if q then parts(q, "&", function(k, v) first(decoded(k), decoded(v)) end) end
  else
    parts(hs:get("cookie") or "", ";", function(k, v)
      first(k, string.match(v, '^"(.*)"%s*$') or string.match(v, "^(.-)%s*$"))
    end)
  end
  return got
end
local function strip(hs, kind, name)
  if kind == "header" then
    hs:remove(name)
  elseif kind == "query" then
    local path, q = string.match(hs:get(":path"), "^([^?]*)%?(.*)$")
    if not path then return end
    local kept = parts(q, "&", function(k) return decoded(k) ~= name end)
    if #kept > 0 then path = path .. "?" .. table.concat(kept, "&") end
    hs:replace(":path", path)
  elseif hs:get("cookie") then
    local kept = parts(hs:get("cookie"), ";", function(k) return k ~= name end)
    hs:remove("cookie")
    if #kept > 0 then hs:add("cookie", (string.gsub(table.concat(kept, ";"), "^%s+", ""))) end
  end
end
local function check(h)
  local hs, key = h:headers(), nil
  for _, s in ipairs(sources) do
    key = find(hs, s[1], s[2])
    if key and key ~= "" then break end
  end
  local client = key and clients[key]
  if not client then return 401, "Client authentication failed." end
  if allowed and not allowed[client] then return 403, "Client is forbidden." end
  if hide then
    for _, s in ipairs(sources) do strip(hs, s[1], s[2]) end
  end
  if forward ~= "" then hs:replace(forward, client) end
end
`

// envoyHealth writes a health_check filter; "" when it lets all through.
func envoyHealth(conf map[string]any) (string, error) {
	if err := only(conf, "pass_through_mode", "headers"); err != nil {
		return "", fmt.Errorf("health_check: %w", err)
	}
	if pass, ok := conf["pass_through_mode"].(bool); !ok {
		return "", fmt.Errorf("health_check: pass_through_mode is required")
	} else if pass {
		return "", nil
	}
	all := []string{"true"}
	hs, _ := conf["headers"].([]any)
	for _, m := range hs {
		e, err := luaHeader(m)
		if err != nil {
			return "", fmt.Errorf("health_check: %w", err)
		}
		all = append(all, e)
	}
	return `function envoy_on_request(h)
  local hs = h:headers()
  if ` + strings.Join(all, " and ") + ` then h:respond({[":status"] = "200"}, "") end
end
`, nil
}
