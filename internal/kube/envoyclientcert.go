package kube

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

const clientCertConfigType = hcmType + ".ForwardClientCertConfig"

// certRule writes a CEL expression that is true for requests whose
// X-Forwarded-Client-Cert stays; rest decides for those it says nothing of.
type certRule func(rest string) string

// clientCertMatcher converts a forward_client_cert_matcher.
func clientCertMatcher(v any) (certRule, error) {
	m, _ := v.(map[string]any)
	if err := only(m, "matcher_list", "matcher_tree", "on_no_match"); err != nil {
		return nil, err
	}
	var rules []certRule
	branch := func(cond string, on any) error {
		then, err := clientCertOnMatch(on)
		if err == nil {
			rules = append(rules, func(rest string) string {
				return "(" + cond + " ? " + then(rest) + " : " + rest + ")"
			})
		}
		return err
	}
	list, _ := m["matcher_list"].(map[string]any)
	if err := only(list, "matchers"); err != nil {
		return nil, err
	}
	matchers, _ := list["matchers"].([]any)
	for _, e := range matchers {
		f, _ := e.(map[string]any)
		if err := only(f, "predicate", "on_match"); err != nil {
			return nil, err
		}
		cond, err := certPredicate(f["predicate"])
		if err == nil {
			err = branch(cond, f["on_match"])
		}
		if err != nil {
			return nil, err
		}
	}
	if tree, ok := m["matcher_tree"].(map[string]any); ok {
		if err := only(tree, "input", "exact_match_map", "prefix_match_map"); err != nil {
			return nil, fmt.Errorf("matcher_tree: %w", err)
		}
		subject, has, err := certInput(tree["input"])
		if err != nil {
			return nil, err
		}
		for kind, format := range map[string]string{"exact": "(%s && %s == %s)", "prefix": "(%s && %s.startsWith(%s))"} {
			mm, _ := tree[kind+"_match_map"].(map[string]any)
			entries, _ := mm["map"].(map[string]any)
			keys := slices.Sorted(maps.Keys(entries))
			// The longest prefix comes first.
			slices.SortStableFunc(keys, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
			for _, k := range keys {
				if err := branch(fmt.Sprintf(format, has, subject, strconv.Quote(k)), entries[k]); err != nil {
					return nil, err
				}
			}
		}
	}
	if on := m["on_no_match"]; on != nil {
		last, err := clientCertOnMatch(on)
		if err != nil {
			return nil, err
		}
		rules = append(rules, last)
	}
	return func(rest string) string {
		for _, r := range slices.Backward(rules) {
			rest = r(rest)
		}
		return rest
	}, nil
}

func clientCertOnMatch(v any) (certRule, error) {
	m, _ := v.(map[string]any)
	if err := only(m, "action", "matcher"); err != nil {
		return nil, err
	}
	if m["matcher"] != nil {
		return clientCertMatcher(m["matcher"])
	}
	action, _ := m["action"].(map[string]any)
	typ, conf := typedConfig(action["typed_config"])
	if typ != clientCertConfigType {
		return nil, fmt.Errorf("action %q is not supported", typ)
	}
	// Details are those of the certificate of an mTLS connection, which a
	// waypoint's have none of.
	if err := only(conf, "forward_client_cert_details", "set_current_client_cert_details"); err != nil {
		return nil, err
	}
	details, _ := conf["forward_client_cert_details"].(string)
	if err := checkClientCertDetails(details); err != nil {
		return nil, err
	}
	keep := strconv.FormatBool(details == "ALWAYS_FORWARD_ONLY")
	return func(string) string { return keep }, nil
}

func checkClientCertDetails(d string) error {
	switch d {
	case "", "SANITIZE", "FORWARD_ONLY", "APPEND_FORWARD", "SANITIZE_SET", "ALWAYS_FORWARD_ONLY":
		return nil
	}
	return fmt.Errorf("forward_client_cert_details %s is not supported", d)
}

// certPredicate writes a condition.
func certPredicate(v any) (string, error) {
	m, _ := v.(map[string]any)
	if err := only(m, "single_predicate", "or_matcher", "and_matcher", "not_matcher"); err != nil {
		return "", err
	}
	if len(m) != 1 {
		return "", fmt.Errorf("a predicate needs one kind of match")
	}
	if n, ok := m["not_matcher"]; ok {
		e, err := certPredicate(n)
		return "!" + e, err
	}
	for kind, op := range map[string]string{"or_matcher": " || ", "and_matcher": " && "} {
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
			e, err := certPredicate(p)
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
	subject, has, err := certInput(s["input"])
	if err != nil {
		return "", err
	}
	e, err := envoyString(subject, s["value_match"])
	return "(" + has + " && " + e + ")", err
}

// certInput writes the value a matcher looks at and whether there is one.
func certInput(v any) (subject, has string, err error) {
	m, _ := v.(map[string]any)
	typ, conf := typedConfig(m["typed_config"])
	const network = "envoy.extensions.matching.common_inputs.network.v3."
	switch typ {
	case "envoy.type.matcher.v3.HttpRequestHeaderMatchInput":
		name, _ := conf["header_name"].(string)
		if name == "" {
			return "", "", fmt.Errorf("HttpRequestHeaderMatchInput needs header_name")
		}
		return headerSubject(name)
	case network + "DestinationIPInput":
		return "auth.destination_ip", "true", nil
	case network + "DestinationPortInput":
		return "string(auth.destination_port)", "true", nil
	case network + "SourceIPInput", network + "DirectSourceIPInput":
		return "auth.source_ip", "true", nil
	case network + "ServerNameInput":
		return "auth.server_name", `auth.server_name != ""`, nil
	}
	return "", "", fmt.Errorf("input %q is not supported", typ)
}
