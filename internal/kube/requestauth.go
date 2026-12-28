package kube

import (
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

// requestAuthenticationsPath lists Istio's RequestAuthentications, which a
// waypoint enforces like AuthorizationPolicies.
const requestAuthenticationsPath = "/apis/security.istio.io/v1/requestauthentications"

type requestAuthentication struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		TargetRef  *istioTargetRef  `json:"targetRef,omitempty"`
		TargetRefs []istioTargetRef `json:"targetRefs,omitempty"`
		JWTRules   []istioJWTRule   `json:"jwtRules,omitempty"`
	} `json:"spec"`
}

type istioJWTRule struct {
	Issuer                string                 `json:"issuer"`
	Audiences             []string               `json:"audiences,omitempty"`
	JWKSURI               string                 `json:"jwksUri,omitempty"`
	JWKSURI2              string                 `json:"jwks_uri,omitempty"`
	JWKS                  string                 `json:"jwks,omitempty"`
	FromHeaders           []model.JWTHeader      `json:"fromHeaders,omitempty"`
	FromParams            []string               `json:"fromParams,omitempty"`
	FromCookies           []string               `json:"fromCookies,omitempty"`
	OutputPayloadToHeader string                 `json:"outputPayloadToHeader,omitempty"`
	OutputClaimToHeaders  []model.JWTClaimHeader `json:"outputClaimToHeaders,omitempty"`
	ForwardOriginalToken  bool                   `json:"forwardOriginalToken,omitempty"`
	SpaceDelimitedClaims  []string               `json:"spaceDelimitedClaims,omitempty"`
	Presence              string                 `json:"presence,omitempty"`
}

// authentication are the tokens the RequestAuthentications for svc behind g
// take; nil when there are none.
func (b *builder) authentication(g *gateway, svc service) *model.JWTPolicy {
	var out model.JWTPolicy
	for _, p := range sortedRoutes(b.w.authentication, func(p *requestAuthentication) objectMeta { return p.Metadata }) {
		if !b.targets(p.Metadata.Namespace, p.Spec.TargetRef, p.Spec.TargetRefs, g, svc) {
			continue
		}
		for _, r := range p.Spec.JWTRules {
			rule := r.model()
			if es := checkRule(rule); len(es) > 0 {
				key := p.Metadata.key()
				msg := "issuer " + r.Issuer + ": no token is valid: " + es.Err().Error()
				if !strings.Contains(b.raProblems[key], msg) {
					b.raProblems[key] = strings.Trim(b.raProblems[key]+"; "+msg, "; ")
				}
				// Without keys the rule still refuses what it finds.
				rule = model.JWTRule{Issuer: r.Issuer, Headers: r.FromHeaders, Params: r.FromParams, Cookies: r.FromCookies, Required: rule.Required}
				if len(checkRule(rule)) > 0 {
					rule.Headers = nil
				}
			}
			out.Rules = append(out.Rules, rule)
		}
	}
	if len(out.Rules) == 0 {
		return nil
	}
	return &out
}

func checkRule(r model.JWTRule) model.FieldErrors {
	return model.Validate(&model.Policy{Meta: meta(model.PolicyKind, "check", "check"), Spec: model.PolicySpec{
		Type: model.PolicyJWT, JWT: &model.JWTPolicy{Rules: []model.JWTRule{r}}}})
}

func (r istioJWTRule) model() model.JWTRule {
	out := model.JWTRule{
		Issuer: r.Issuer, Audiences: r.Audiences, JWKS: r.JWKS, JWKSURL: r.JWKSURI + r.JWKSURI2,
		// Envoy's clock skew, and how long it keeps keys in Istio.
		Leeway: "1m", KeyCache: "5m",
		Headers: r.FromHeaders, Params: r.FromParams, Cookies: r.FromCookies,
		Required: r.Presence == "REQUIRED", Forward: r.ForwardOriginalToken,
		PayloadHeader: r.OutputPayloadToHeader, ClaimHeaders: r.OutputClaimToHeaders,
		SpaceDelimitedClaims: append([]string{"permission", "scope"}, r.SpaceDelimitedClaims...),
	}
	if out.JWKS == "" && out.JWKSURL == "" {
		out.JWKSURL = strings.TrimSuffix(r.Issuer, "/") + "/.well-known/openid-configuration"
	}
	return out
}
