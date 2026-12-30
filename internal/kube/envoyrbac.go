package kube

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

// peerPrincipalKey is the filter state in which Istio keeps the client's
// identity on a waypoint, where the connection itself has no TLS.
const peerPrincipalKey = "io.istio.peer_principal"

// envoyRBAC is the authorization policy of an rbac filter; nil when it
// enforces nothing. Shadow rules only count.
func envoyRBAC(conf map[string]any) (*model.AuthorizationPolicy, error) {
	fail := func(err error) (*model.AuthorizationPolicy, error) { return nil, fmt.Errorf("rbac: %w", err) }
	if err := only(conf, "rules", "rules_stat_prefix", "shadow_rules", "shadow_matcher", "shadow_rules_stat_prefix",
		"track_per_rule_stats"); err != nil {
		return fail(err)
	}
	if conf["rules"] == nil {
		return nil, nil
	}
	rules, ok := conf["rules"].(map[string]any)
	if !ok {
		return fail(fmt.Errorf("rules is not an object"))
	}
	if err := only(rules, "action", "policies"); err != nil {
		return fail(err)
	}
	policies, ok := rules["policies"].(map[string]any)
	if !ok && rules["policies"] != nil {
		return fail(fmt.Errorf("policies is not an object"))
	}
	var or []string
	for _, name := range slices.Sorted(maps.Keys(policies)) {
		e, err := rbacPolicy(policies[name])
		if err != nil {
			return fail(fmt.Errorf("policy %s: %w", name, err))
		}
		or = append(or, e)
	}
	switch action := rules["action"]; action {
	case nil, "ALLOW", float64(0):
		if len(or) == 0 {
			or = []string{"false"}
		}
		return &model.AuthorizationPolicy{Allow: or}, nil
	case "DENY", float64(1):
		if len(or) == 0 {
			return nil, nil
		}
		return &model.AuthorizationPolicy{Deny: or}, nil
	case "LOG", float64(2):
		return nil, nil
	default:
		return fail(fmt.Errorf("action %v is not supported", action))
	}
}

// envoyConnRBAC is envoyRBAC for the network filter, which knows only the
// connection.
func envoyConnRBAC(conf map[string]any) (*model.AuthorizationPolicy, error) {
	conf = maps.Clone(conf)
	switch conf["enforcement_type"] {
	case nil, "ONE_TIME_ON_FIRST_BYTE", float64(0):
	default:
		// The rules see nothing that changes with the data.
		if conf["enforcement_type"] != "CONTINUOUS" && conf["enforcement_type"] != float64(1) {
			return nil, fmt.Errorf("rbac: enforcement_type %v is not supported", conf["enforcement_type"])
		}
	}
	delete(conf, "enforcement_type")
	delete(conf, "stat_prefix")
	rules, _ := conf["rules"].(map[string]any)
	policies, _ := rules["policies"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(policies)) {
		p, _ := policies[name].(map[string]any)
		for _, k := range []string{"permissions", "principals"} {
			if err := connTerms(p[k]); err != nil {
				return nil, fmt.Errorf("rbac: policy %s: %s: %w", name, k, err)
			}
		}
	}
	return envoyRBAC(conf)
}

// connTerms refuses the terms of v that need a request, and has remote_ip
// mean the connection's client.
func connTerms(v any) error {
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			if err := connTerms(e); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, k := range []string{"header", "url_path"} {
			if v[k] != nil {
				return fmt.Errorf("%s is not supported on connections", k)
			}
		}
		if ip := v["remote_ip"]; ip != nil {
			delete(v, "remote_ip")
			v["source_ip"] = ip
		}
		for _, e := range v {
			if err := connTerms(e); err != nil {
				return err
			}
		}
	}
	return nil
}

func rbacPolicy(v any) (string, error) {
	p, ok := v.(map[string]any)
	if !ok {
		return "", fmt.Errorf("not an object")
	}
	if err := only(p, "permissions", "principals"); err != nil {
		return "", err
	}
	permission, err := rbacList(p["permissions"], "||")
	if err != nil {
		return "", fmt.Errorf("permissions: %w", err)
	}
	principal, err := rbacList(p["principals"], "||")
	if err != nil {
		return "", fmt.Errorf("principals: %w", err)
	}
	return permission + " && " + principal, nil
}

func rbacList(v any, op string) (string, error) {
	vs, _ := v.([]any)
	if len(vs) == 0 {
		return "", fmt.Errorf("a list is empty")
	}
	var out []string
	for _, v := range vs {
		e, err := rbacTerm(v)
		if err != nil {
			return "", err
		}
		out = append(out, e)
	}
	return "(" + strings.Join(out, " "+op+" ") + ")", nil
}

// rbacTerm writes a Permission or a Principal as CEL; their fields do not
// clash.
func rbacTerm(v any) (string, error) {
	m, _ := v.(map[string]any)
	if len(m) != 1 {
		return "", fmt.Errorf("a rule needs exactly one field")
	}
	var kind string
	for k := range m {
		kind = k
	}
	arg := m[kind]
	o, _ := arg.(map[string]any)
	switch kind {
	case "any":
		if arg != true {
			return "", fmt.Errorf("any must be true")
		}
		return "true", nil
	case "and_rules", "or_rules", "and_ids", "or_ids":
		op, list := "||", "rules"
		if strings.HasPrefix(kind, "and") {
			op = "&&"
		}
		if strings.HasSuffix(kind, "ids") {
			list = "ids"
		}
		return rbacList(o[list], op)
	case "not_rule", "not_id":
		e, err := rbacTerm(arg)
		return "!(" + e + ")", err
	case "header":
		return rbacHeader(o)
	case "url_path":
		if err := only(o, "path"); err != nil {
			return "", err
		}
		return envoyString("auth.request_path", o["path"])
	case "requested_server_name":
		return envoyString("auth.server_name", arg)
	case "destination_port":
		return rbacPorts(arg, nil)
	case "destination_port_range":
		if err := only(o, "start", "end"); err != nil {
			return "", err
		}
		return rbacPorts(cmp.Or(o["start"], any(float64(0))), cmp.Or(o["end"], any(float64(0))))
	case "destination_ip":
		return rbacIP("auth.destination_ip", o)
	case "source_ip", "direct_remote_ip":
		return rbacIP("auth.source_ip", o)
	case "remote_ip":
		return rbacIP("request.remote_addr", o)
	case "filter_state":
		if err := only(o, "key", "string_match"); err != nil {
			return "", err
		}
		if o["key"] != peerPrincipalKey {
			return "", fmt.Errorf("filter_state %v is not supported", o["key"])
		}
		e, err := envoyString("auth.principal", o["string_match"])
		return `(auth.principal != "" && ` + e + ")", err
	}
	return "", fmt.Errorf("%s is not supported", kind)
}

// rbacPorts matches the port from, or those from it up to but not end.
func rbacPorts(from, end any) (string, error) {
	port := func(v any, most float64) (int, error) {
		n, ok := v.(float64)
		if !ok || n < 0 || n > most || n != float64(int(n)) {
			return 0, fmt.Errorf("%v is not a port", v)
		}
		return int(n), nil
	}
	a, err := port(from, 65535)
	if err != nil {
		return "", err
	}
	if end == nil {
		return fmt.Sprintf("auth.destination_port == %d", a), nil
	}
	z, err := port(end, 65536)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("(auth.destination_port >= %d && auth.destination_port < %d)", a, z), nil
}

func rbacIP(subject string, o map[string]any) (string, error) {
	p, err := envoyCIDR(o)
	if err != nil {
		return "", err
	}
	return ipTerm(subject)(p), nil
}

// envoyCIDR reads a CidrRange.
func envoyCIDR(o map[string]any) (string, error) {
	if err := only(o, "address_prefix", "prefix_len"); err != nil {
		return "", err
	}
	addr, _ := o["address_prefix"].(string)
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "", fmt.Errorf("address_prefix %q is not an address", addr)
	}
	// Without a length Envoy takes 0: every address.
	n, ok := o["prefix_len"].(float64)
	if !ok && o["prefix_len"] != nil || n != float64(int(n)) {
		return "", fmt.Errorf("prefix_len %v is not a length", o["prefix_len"])
	}
	p, err := a.Prefix(int(n))
	if err != nil {
		return "", err
	}
	return p.String(), nil
}

// rbacHeader writes a HeaderMatcher. As in Envoy a header that is missing
// does not match, whether inverted or not, but for present_match.
func rbacHeader(o map[string]any) (string, error) {
	name, _ := o["name"].(string)
	if name == "" {
		return "", fmt.Errorf("a header needs a name")
	}
	subject, has, err := headerSubject(name)
	if err != nil {
		return "", err
	}
	invert, _ := o["invert_match"].(bool)
	match := map[string]any{}
	for k, v := range o {
		if k != "name" && k != "invert_match" {
			match[k] = v
		}
	}
	if len(match) > 1 {
		return "", fmt.Errorf("header %s: %s together are not supported", name, strings.Join(slices.Sorted(maps.Keys(match)), ", "))
	}
	present := true
	var e string
	for k, v := range match {
		switch k {
		case "present_match":
			present, _ = v.(bool)
		case "string_match":
			e, err = envoyString(subject, v)
		case "safe_regex_match":
			e, err = envoyString(subject, map[string]any{"safe_regex": v})
		case "exact_match", "prefix_match", "suffix_match", "contains_match":
			e, err = envoyString(subject, map[string]any{strings.TrimSuffix(k, "_match"): v})
		default:
			err = fmt.Errorf("%s is not supported", k)
		}
	}
	if err != nil {
		return "", fmt.Errorf("header %s: %w", name, err)
	}
	if e == "" {
		if present == invert {
			return "!(" + has + ")", nil
		}
		return "(" + has + ")", nil
	}
	if invert {
		e = "!(" + e + ")"
	}
	return "(" + has + " && " + e + ")", nil
}

// headerSubject writes the value of a request header and whether there is one.
func headerSubject(name string) (subject, has string, err error) {
	switch name = strings.ToLower(name); name {
	case ":method":
		return "request.method", "true", nil
	case ":path":
		return "request.uri", "true", nil
	case ":authority":
		name = "host"
	}
	if strings.HasPrefix(name, ":") {
		return "", "", fmt.Errorf("header %s is not supported", name)
	}
	q := strconv.Quote(name)
	return "request.headers[" + q + "]", q + " in request.headers", nil
}

// envoyString writes a StringMatcher of subject.
func envoyString(subject string, v any) (string, error) {
	re, err := envoyPattern(v)
	if err != nil {
		return "", err
	}
	return regexTerm(subject, re), nil
}

// envoyPattern is what a StringMatcher matches, as a regular expression of
// the whole string.
func envoyPattern(v any) (string, error) {
	m, _ := v.(map[string]any)
	if err := only(m, "exact", "prefix", "suffix", "contains", "safe_regex", "ignore_case"); err != nil {
		return "", err
	}
	fold, _ := m["ignore_case"].(bool)
	if r, ok := m["safe_regex"].(map[string]any); ok {
		re, _ := r["regex"].(string)
		if _, err := regexp.Compile(re); err != nil || re == "" {
			return "", fmt.Errorf("safe_regex %q is not valid", re)
		}
		return re, nil
	}
	for _, k := range []string{"exact", "prefix", "suffix", "contains"} {
		s, ok := m[k].(string)
		if !ok {
			continue
		}
		if s == "" && k != "exact" {
			return "", fmt.Errorf("%s is empty", k)
		}
		before, after := "", ""
		if k == "suffix" || k == "contains" {
			before = ".*"
		}
		if k == "prefix" || k == "contains" {
			after = ".*"
		}
		flags := "(?s)"
		if fold {
			flags = "(?is)"
		}
		return flags + before + regexp.QuoteMeta(s) + after, nil
	}
	return "", fmt.Errorf("a string match needs exact, prefix, suffix, contains or safe_regex")
}
