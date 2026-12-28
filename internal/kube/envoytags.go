package kube

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Envoy filters whose work is in functions of the Lua module.
const (
	setMetadataType  = "envoy.extensions.filters.http.set_metadata.v3.Config"
	jsonMetadataType = "envoy.extensions.filters.http.json_to_metadata.v3.JsonToMetadata"
	cdnLoopType      = "envoy.extensions.filters.http.cdn_loop.v3.CdnLoopConfig"
	ipTaggingType    = "envoy.extensions.filters.http.ip_tagging.v3.IPTagging"
)

// luaJSON writes v as a Lua literal of its JSON.
func luaJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	return luaString(string(raw)), err
}

// envoySetMetadata writes a set_metadata filter; "" when it sets nothing. A
// route's entries come after the filter's.
func envoySetMetadata(conf, route map[string]any) (string, error) {
	type entry struct {
		Namespace string         `json:"ns"`
		Overwrite bool           `json:"overwrite"`
		Value     map[string]any `json:"value"`
	}
	var out []entry
	for _, c := range []map[string]any{conf, route} {
		if err := only(c, "metadata_namespace", "value", "metadata"); err != nil {
			return "", fmt.Errorf("set_metadata: %w", err)
		}
		ns, _ := c["metadata_namespace"].(string)
		if v, ok := c["value"].(map[string]any); ok && ns != "" {
			out = append(out, entry{ns, true, v})
		}
		list, _ := c["metadata"].([]any)
		for _, e := range list {
			m, _ := e.(map[string]any)
			if err := only(m, "metadata_namespace", "allow_overwrite", "value"); err != nil {
				return "", fmt.Errorf("set_metadata: %w", err)
			}
			ns, _ := m["metadata_namespace"].(string)
			v, ok := m["value"].(map[string]any)
			if ns == "" || !ok {
				return "", fmt.Errorf("set_metadata: an entry needs metadata_namespace and value")
			}
			over, _ := m["allow_overwrite"].(bool)
			out = append(out, entry{ns, over, v})
		}
	}
	if len(out) == 0 {
		return "", nil
	}
	lit, err := luaJSON(out)
	if err != nil {
		return "", fmt.Errorf("set_metadata: %w", err)
	}
	return "local set = setMetadata(" + lit + ")\nfunction envoy_on_request(h) set() end\n", nil
}

type envoyJSONTarget struct {
	Namespace string          `json:"ns"`
	Key       string          `json:"key"`
	Type      string          `json:"type,omitempty"`
	Value     json.RawMessage `json:"value,omitempty"`
	Preserve  bool            `json:"preserve,omitempty"`
}

// jsonTarget reads the key-value pair a rule has under name, nil without one.
func jsonTarget(rule map[string]any, name string) (*envoyJSONTarget, error) {
	m, ok := rule[name].(map[string]any)
	if !ok {
		return nil, nil
	}
	if err := only(m, "metadata_namespace", "key", "value", "type", "preserve_existing_metadata_value"); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var in struct {
		Namespace string          `json:"metadata_namespace"`
		Key       string          `json:"key"`
		Value     json.RawMessage `json:"value"`
		Type      string          `json:"type"`
		Preserve  bool            `json:"preserve_existing_metadata_value"`
	}
	if err := decode(m, &in); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	switch {
	case in.Key == "":
		return nil, fmt.Errorf("%s needs a key", name)
	case in.Value == nil && name != "on_present":
		return nil, fmt.Errorf("%s needs a value", name)
	case in.Type != "" && in.Type != "PROTOBUF_VALUE" && in.Type != "STRING" && in.Type != "NUMBER":
		return nil, fmt.Errorf("%s: type %s is not supported", name, in.Type)
	}
	return &envoyJSONTarget{cmp.Or(in.Namespace, "envoy.filters.http.json_to_metadata"), in.Key, in.Type, in.Value, in.Preserve}, nil
}

// envoyJSONMetadata writes a json_to_metadata filter; "" without rules.
func envoyJSONMetadata(conf map[string]any) (string, error) {
	out, err := jsonRules(conf)
	if err != nil {
		return "", fmt.Errorf("json_to_metadata: %w", err)
	}
	return out, nil
}

func jsonRules(conf map[string]any) (string, error) {
	if err := only(conf, "request_rules", "response_rules"); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, side := range []string{"request", "response"} {
		m, _ := conf[side+"_rules"].(map[string]any)
		if err := only(m, "rules", "allow_content_types", "allow_empty_content_type", "allow_content_types_regex"); err != nil {
			return "", err
		}
		type rule struct {
			Keys    []string         `json:"keys"`
			Present *envoyJSONTarget `json:"present,omitempty"`
			Missing *envoyJSONTarget `json:"missing,omitempty"`
			Error   *envoyJSONTarget `json:"error,omitempty"`
		}
		var rules []rule
		list, _ := m["rules"].([]any)
		for _, v := range list {
			in, _ := v.(map[string]any)
			if err := only(in, "selectors", "on_present", "on_missing", "on_error"); err != nil {
				return "", err
			}
			var r rule
			selectors, _ := in["selectors"].([]any)
			for _, s := range selectors {
				o, _ := s.(map[string]any)
				k, _ := o["key"].(string)
				if k == "" {
					return "", fmt.Errorf("a selector needs a key")
				}
				r.Keys = append(r.Keys, k)
			}
			for _, t := range []struct {
				name string
				out  **envoyJSONTarget
			}{{"on_present", &r.Present}, {"on_missing", &r.Missing}, {"on_error", &r.Error}} {
				var err error
				if *t.out, err = jsonTarget(in, t.name); err != nil {
					return "", err
				}
			}
			if len(r.Keys) == 0 || r.Present == nil && r.Missing == nil {
				return "", fmt.Errorf("a rule needs selectors, and on_present or on_missing")
			}
			rules = append(rules, r)
		}
		if len(rules) == 0 {
			continue
		}
		lit, err := luaJSON(rules)
		if err != nil {
			return "", err
		}
		var types struct {
			Allow []string `json:"allow_content_types"`
			Empty bool     `json:"allow_empty_content_type"`
			Regex *struct {
				Regex string `json:"regex"`
			} `json:"allow_content_types_regex"`
		}
		if err := decode(m, &types); err != nil {
			return "", err
		}
		if len(types.Allow) == 0 {
			types.Allow = []string{"application/json"}
		}
		allow := []string{}
		for _, t := range types.Allow {
			allow = append(allow, "t == "+luaString(t))
		}
		if types.Regex != nil {
			if _, err := regexp.Compile(types.Regex.Regex); err != nil || types.Regex.Regex == "" {
				return "", fmt.Errorf("allow_content_types_regex %q is not valid", types.Regex.Regex)
			}
			allow = append(allow, "regexFullMatch(t, "+luaString("^(?:"+types.Regex.Regex+")$")+")")
		}
		fmt.Fprintf(&b, `local %[1]s = jsonToMetadata(%[2]s)
function envoy_on_%[1]s(h)
  local t = h:headers():get("content-type") or ""
  local allowed = %[3]t
  if t ~= "" then allowed = %[4]s end
  if not allowed then return %[1]s(nil, true) end
  local b = h:body()
  %[1]s(b and b:getBytes(0, b:length()))
end
`, side, lit, types.Empty, strings.Join(allow, " or "))
	}
	return b.String(), nil
}

var cdnID = regexp.MustCompile("^(?:\\[[0-9A-Fa-f:.]*\\]|[-0-9A-Za-z!#$%&'*+.^_`|~]+)(?::[0-9]*)?$")

// envoyCDNLoop writes a cdn_loop filter.
func envoyCDNLoop(conf map[string]any) (string, error) {
	if err := only(conf, "cdn_id", "max_allowed_occurrences"); err != nil {
		return "", fmt.Errorf("cdn_loop: %w", err)
	}
	var c struct {
		ID  string `json:"cdn_id"`
		Max uint32 `json:"max_allowed_occurrences"`
	}
	if err := decode(conf, &c); err != nil {
		return "", fmt.Errorf("cdn_loop: %w", err)
	}
	if !cdnID.MatchString(c.ID) {
		return "", fmt.Errorf("cdn_loop: cdn_id %q is not valid", c.ID)
	}
	return fmt.Sprintf(`local id, max = %s, %d
local function check(h)
  local hs = h:headers()
  local was = hs:get("cdn-loop") or ""
  local n = cdnLoopCount(was, id)
  if not n then return 400, "Invalid CDN-Loop header in request." end
  if n > max then return 502, "The server has detected a loop between CDNs." end
  hs:replace("cdn-loop", was == "" and id or was .. "," .. id)
end
`, luaString(c.ID), c.Max) + guarded, nil
}

// envoyIPTagging writes an ip_tagging filter. The first one drops the
// x-envoy-ip-tags a client sent.
func envoyIPTagging(conf map[string]any, first bool) (string, error) {
	out, err := ipTags(conf, first)
	if err != nil {
		return "", fmt.Errorf("ip_tagging: %w", err)
	}
	return out, nil
}

func ipTags(conf map[string]any, first bool) (string, error) {
	if err := only(conf, "request_type", "ip_tags", "ip_tag_header", "stat_prefix"); err != nil {
		return "", err
	}
	if t, ok := conf["request_type"]; ok && t != "BOTH" {
		return "", fmt.Errorf("request_type %v is not supported", t)
	}
	type tag struct {
		Name     string         `json:"name"`
		Prefixes []netip.Prefix `json:"prefixes"`
	}
	var tags []tag
	list, _ := conf["ip_tags"].([]any)
	for _, v := range list {
		var in struct {
			Name string `json:"ip_tag_name"`
			List []struct {
				Address string `json:"address_prefix"`
				Len     int    `json:"prefix_len"`
			} `json:"ip_list"`
		}
		if err := decode(v, &in); err != nil {
			return "", err
		}
		if in.Name == "" {
			return "", fmt.Errorf("a tag needs ip_tag_name")
		}
		t := tag{Name: in.Name}
		for _, c := range in.List {
			a, err := netip.ParseAddr(c.Address)
			if err != nil {
				return "", err
			}
			p, err := a.Prefix(c.Len)
			if err != nil {
				return "", err
			}
			t.Prefixes = append(t.Prefixes, p)
		}
		tags = append(tags, t)
	}
	if len(tags) == 0 {
		return "", fmt.Errorf("ip_tags is empty")
	}
	name, appends := "x-envoy-ip-tags", true
	if v, ok := conf["ip_tag_header"].(map[string]any); ok {
		if err := only(v, "header", "action"); err != nil {
			return "", fmt.Errorf("ip_tag_header: %w", err)
		}
		if name, _ = v["header"].(string); name == "" {
			return "", fmt.Errorf("ip_tag_header needs a header")
		}
		switch v["action"] {
		case nil, "SANITIZE":
			appends = false
		case "APPEND_IF_EXISTS_OR_ADD":
		default:
			return "", fmt.Errorf("ip_tag_header: action %v is not supported", v["action"])
		}
	}
	lit, err := luaJSON(tags)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`local tags, name, appends, first = ipTagger(%s), %s, %t, %t
function envoy_on_request(h)
  local hs = h:headers()
  if first then hs:remove("x-envoy-ip-tags") end
  local got, was = tags(), appends and hs:get(name) or ""
  if got ~= "" then
    hs:replace(name, was == "" and got or was .. "," .. got)
  elseif not appends then
    hs:remove(name)
  end
end
`, lit, luaString(strings.ToLower(name)), appends, first), nil
}
