package kube

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

func TestRequestAuthentication(t *testing.T) {
	b, _ := virtual(t)
	if err := json.Unmarshal([]byte(`[
		{"metadata":{"namespace":"shop","name":"a"},"spec":{"targetRefs":[{"kind":"Service","name":"api"}],"jwtRules":[
			{"issuer":"https://id.example.com/","audiences":["x"],"fromHeaders":[{"name":"x-jwt","prefix":"JWT "}],"presence":"REQUIRED",
			 "outputClaimToHeaders":[{"header":"x-sub","claim":"sub"}],"spaceDelimitedClaims":["roles"]},
			{"issuer":"bad","jwks":"{nope","fromHeaders":[{"name":"x-b"}],"fromCookies":["c"]}]}},
		{"metadata":{"namespace":"shop","name":"other"},"spec":{"targetRefs":[{"kind":"Service","name":"web"}],"jwtRules":[{"issuer":"o"}]}},
		{"metadata":{"namespace":"shop","name":"ztunnel"},"spec":{"jwtRules":[{"issuer":"z"}]}}]`), &b.w.authentication); err != nil {
		t.Fatal(err)
	}
	g := &gateway{Metadata: objectMeta{Namespace: "shop", Name: "wp"}}
	svc := service{Metadata: objectMeta{Namespace: "shop", Name: "api"}}
	got := b.authentication(g, svc)
	want := &model.JWTPolicy{Rules: []model.JWTRule{
		{Issuer: "https://id.example.com/", Audiences: []string{"x"}, JWKSURL: "https://id.example.com/.well-known/openid-configuration", Leeway: "1m", KeyCache: "5m",
			Headers: []model.JWTHeader{{Name: "x-jwt", Prefix: "JWT "}}, Required: true,
			ClaimHeaders: []model.JWTClaimHeader{{Header: "x-sub", Claim: "sub"}}, SpaceDelimitedClaims: []string{"permission", "scope", "roles"}},
		// Still refuses the tokens it finds, having no keys.
		{Issuer: "bad", Headers: []model.JWTHeader{{Name: "x-b"}}, Cookies: []string{"c"}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if len(b.raProblems) != 1 || b.raProblems["shop/a"] == "" {
		t.Errorf("problems %v", b.raProblems)
	}
	if b.authentication(g, service{Metadata: objectMeta{Namespace: "shop", Name: "none"}}) != nil {
		t.Error("a policy for a Service it does not target")
	}
}
