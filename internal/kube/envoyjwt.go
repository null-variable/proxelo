package kube

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/null-variable/proxelo/internal/model"
)

// preflightExpr holds for CORS preflights, which the proxy's token rules let
// pass. Envoy's do only with bypass_cors_preflight.
const preflightExpr = `request.method == "OPTIONS" && "origin" in request.headers && "access-control-request-method" in request.headers`

type envoyJWTProvider struct {
	Issuer    string   `json:"issuer"`
	Audiences []string `json:"audiences"`
	Forward   bool     `json:"forward"`
	Headers   []struct {
		Name   string `json:"name"`
		Prefix string `json:"value_prefix"`
	} `json:"from_headers"`
	Params  []string `json:"from_params"`
	Cookies []string `json:"from_cookies"`
	Payload string   `json:"forward_payload_header"`
	Skew    uint32   `json:"clock_skew_seconds"`
	Claims  []struct {
		Header string `json:"header_name"`
		Claim  string `json:"claim_name"`
	} `json:"claim_to_headers"`
	Local *struct {
		Inline string `json:"inline_string"`
		Bytes  []byte `json:"inline_bytes"`
	} `json:"local_jwks"`
	Remote *struct {
		HTTP struct {
			URI string `json:"uri"`
		} `json:"http_uri"`
		Cache string `json:"cache_duration"`
	} `json:"remote_jwks"`
}

// envoyJWT is the token policy of a jwt_authn filter, nil when it asks for
// nothing, and whether CORS preflights are to be refused.
func envoyJWT(conf map[string]any) (*model.JWTPolicy, bool, error) {
	fail := func(err error) (*model.JWTPolicy, bool, error) {
		return nil, false, fmt.Errorf("jwt_authn: %w", err)
	}
	if err := only(conf, "providers", "rules", "bypass_cors_preflight", "requirement_map", "stat_prefix"); err != nil {
		return fail(err)
	}
	providers, _ := conf["providers"].(map[string]any)
	named, _ := conf["requirement_map"].(map[string]any)
	rules, _ := conf["rules"].([]any)
	if len(rules) == 0 {
		return nil, false, nil
	}
	rule, _ := rules[0].(map[string]any)
	match, _ := rule["match"].(map[string]any)
	if len(rules) > 1 || len(match) != 1 || match["prefix"] != "/" {
		return fail(fmt.Errorf("only one rule, for the prefix /, is supported"))
	}
	if err := only(rule, "match", "requires", "requirement_name"); err != nil {
		return fail(err)
	}
	requires := rule["requires"]
	if name, ok := rule["requirement_name"].(string); ok {
		if requires = named[name]; requires == nil {
			return fail(fmt.Errorf("there is no requirement %s", name))
		}
	}
	r, _ := requires.(map[string]any)
	if len(r) == 0 {
		return nil, false, nil
	}
	need, required, err := envoyRequirement(r, providers)
	if err != nil {
		return fail(err)
	}
	var out model.JWTPolicy
	for _, n := range need {
		m, ok := providers[n.provider].(map[string]any)
		if !ok {
			return fail(fmt.Errorf("there is no provider %s", n.provider))
		}
		rule, err := envoyProvider(m)
		if err != nil {
			return fail(fmt.Errorf("provider %s: %w", n.provider, err))
		}
		if n.audiences != nil {
			rule.Audiences = n.audiences
		}
		rule.Required = required
		out.Rules = append(out.Rules, rule)
	}
	if len(out.Rules) == 0 {
		return fail(fmt.Errorf("there are no providers"))
	}
	bypass, _ := conf["bypass_cors_preflight"].(bool)
	return &out, required && !bypass, nil
}

type envoyNeed struct {
	provider  string
	audiences []string
}

// envoyRequirement is the providers r names, and whether all of them must
// find a token. Otherwise a request may have none, or one that any takes.
func envoyRequirement(r, providers map[string]any) ([]envoyNeed, bool, error) {
	one := func(r map[string]any) (envoyNeed, bool, error) {
		if len(r) != 1 {
			return envoyNeed{}, false, nil
		}
		if n, ok := r["provider_name"].(string); ok {
			return envoyNeed{provider: n}, true, nil
		}
		p, ok := r["provider_and_audiences"].(map[string]any)
		if !ok {
			return envoyNeed{}, false, nil
		}
		n := envoyNeed{}
		n.provider, _ = p["provider_name"].(string)
		return n, true, cmp.Or(only(p, "provider_name", "audiences"), decode(p["audiences"], &n.audiences))
	}
	if n, ok, err := one(r); ok || err != nil {
		return []envoyNeed{n}, true, err
	}
	if len(r) == 1 && r["allow_missing"] != nil {
		var all []envoyNeed
		for _, name := range slices.Sorted(maps.Keys(providers)) {
			all = append(all, envoyNeed{provider: name})
		}
		return all, false, nil
	}
	list, kind := r["requires_all"], "requires_all"
	if list == nil {
		list, kind = r["requires_any"], "requires_any"
	}
	if len(r) != 1 || list == nil {
		return nil, false, fmt.Errorf("requires %v is not supported", slices.Sorted(maps.Keys(r)))
	}
	l, _ := list.(map[string]any)
	each, _ := l["requirements"].([]any)
	var out []envoyNeed
	missing := false
	for _, v := range each {
		m, _ := v.(map[string]any)
		if len(m) == 1 && m["allow_missing"] != nil {
			missing = true
			continue
		}
		n, ok, err := one(m)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return nil, false, fmt.Errorf("%s takes providers and allow_missing only", kind)
		}
		out = append(out, n)
	}
	switch {
	case len(out) == 0:
		return nil, false, fmt.Errorf("%s names no provider", kind)
	case kind == "requires_all" && missing:
		return nil, false, fmt.Errorf("requires_all with allow_missing is not supported")
	case kind == "requires_any" && !missing && len(out) > 1:
		return nil, false, fmt.Errorf("requires_any of several providers needs allow_missing")
	}
	return out, !missing, nil
}

func envoyProvider(m map[string]any) (model.JWTRule, error) {
	var out model.JWTRule
	// What goes to metadata nothing here reads; the caches are the proxy's.
	if err := only(m, "issuer", "audiences", "forward", "from_headers", "from_params", "from_cookies",
		"forward_payload_header", "clock_skew_seconds", "claim_to_headers", "local_jwks", "remote_jwks",
		"payload_in_metadata", "header_in_metadata", "normalize_payload_in_metadata", "jwt_cache_config",
		"clear_route_cache"); err != nil {
		return out, err
	}
	var p envoyJWTProvider
	if err := decode(m, &p); err != nil {
		return out, err
	}
	out = model.JWTRule{
		Issuer: p.Issuer, Audiences: p.Audiences, Forward: p.Forward,
		Params: p.Params, Cookies: p.Cookies, PayloadHeader: p.Payload,
		Leeway: fmt.Sprintf("%ds", cmp.Or(p.Skew, 60)),
	}
	for _, h := range p.Headers {
		out.Headers = append(out.Headers, model.JWTHeader{Name: h.Name, Prefix: h.Prefix})
	}
	for _, c := range p.Claims {
		out.ClaimHeaders = append(out.ClaimHeaders, model.JWTClaimHeader{Header: c.Header, Claim: c.Claim})
	}
	switch {
	case p.Local != nil:
		if out.JWKS = cmp.Or(p.Local.Inline, string(p.Local.Bytes)); out.JWKS == "" {
			return out, fmt.Errorf("local_jwks takes inline_string and inline_bytes only")
		}
	case p.Remote != nil:
		if out.JWKSURL = p.Remote.HTTP.URI; out.JWKSURL == "" {
			return out, fmt.Errorf("remote_jwks needs a uri")
		}
		d, err := time.ParseDuration(cmp.Or(p.Remote.Cache, "600s"))
		if err != nil {
			return out, fmt.Errorf("cache_duration %q is not a duration", p.Remote.Cache)
		}
		out.KeyCache = d.String()
	default:
		return out, fmt.Errorf("local_jwks or remote_jwks is needed")
	}
	if es := checkRule(out); len(es) > 0 {
		return out, es.Err()
	}
	return out, nil
}
