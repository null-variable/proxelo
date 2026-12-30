package kube

import (
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

func TestEnvoyClientCertMatcher(t *testing.T) {
	act := func(details string) string {
		return `{"action":{"name":"a","typed_config":{"@type":"type.googleapis.com/` + clientCertConfigType + `","forward_client_cert_details":"` + details + `","set_current_client_cert_details":{"uri":true}}}}`
	}
	header := func(name string) string {
		return `"input":{"name":"i","typed_config":{"@type":"type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput","header_name":"` + name + `"}}`
	}
	port := `"input":{"name":"i","typed_config":{"@type":"type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationPortInput"}}`
	single := func(input, match string) string {
		return `{"single_predicate":{` + input + `,"value_match":{` + match + `}}}`
	}
	list := func(pred, on string) string {
		return `"matcher_list":{"matchers":[{"predicate":` + pred + `,"on_match":` + on + `}]}`
	}
	hcm := func(m string) string { return `"forward_client_cert_matcher":{` + m + `}` }
	a := single(header("X-A"), `"exact":"1"`)
	const isA = `("x-a" in request.headers && request.headers["x-a"].matches("^(?:(?s)1)$"))`
	for conf, want := range map[string]string{
		hcm(list(a, act("ALWAYS_FORWARD_ONLY"))): "(" + isA + " ? true : false)",
		// Without a match the fixed setting holds.
		hcm(list(a, act("SANITIZE"))) + `,"forward_client_cert_details":"ALWAYS_FORWARD_ONLY"`: "(" + isA + " ? false : true)",
		hcm(list(a, act("APPEND_FORWARD")) + `,"on_no_match":` + act("ALWAYS_FORWARD_ONLY")):   "(" + isA + " ? false : true)",
		hcm(list(`{"not_matcher":`+a+`}`, `{"matcher":{"on_no_match":`+act("ALWAYS_FORWARD_ONLY")+`}}`)): "(!" + isA +
			" ? true : false)",
		hcm(list(`{"or_matcher":{"predicate":[`+a+`,`+a+`]}}`, act("ALWAYS_FORWARD_ONLY"))):                                                                 "((" + isA + " || " + isA + ") ? true : false)",
		hcm(`"matcher_tree":{` + port + `,"exact_match_map":{"map":{"80":` + act("ALWAYS_FORWARD_ONLY") + `}}}`):                                            `((true && string(auth.destination_port) == "80") ? true : false)`,
		hcm(`"matcher_tree":{` + header(":path") + `,"prefix_match_map":{"map":{"/a":` + act("ALWAYS_FORWARD_ONLY") + `,"/a/b":` + act("SANITIZE") + `}}}`): `((true && request.uri.startsWith("/a/b")) ? false : ((true && request.uri.startsWith("/a")) ? true : false))`,
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", conf))
		h := b.envoyFilters(g, svc, 80).head
		if len(b.efProblems) != 0 || h == nil {
			t.Errorf("%s: head %v, problems %v", conf, h, b.efProblems)
			continue
		}
		if h.KeepClientCertExpr != want {
			t.Errorf("%s:\n got %s\nwant %s", conf, h.KeepClientCertExpr, want)
		}
		if err := model.CheckAuthExpr(h.KeepClientCertExpr); err != nil {
			t.Errorf("%s: %v", h.KeepClientCertExpr, err)
		}
	}
	for want, m := range map[string]string{
		`action "a.B" is not`:                 list(a, `{"action":{"typed_config":{"@type":"type.googleapis.com/a.B"}}}`),
		`input "" is not`:                     list(single(`"input":{}`, `"exact":"1"`), act("SANITIZE")),
		"needs header_name":                   list(single(header(""), `"exact":"1"`), act("SANITIZE")),
		"details X is not":                    list(a, act("X")),
		"and_matcher is empty":                list(`{"and_matcher":{}}`, act("SANITIZE")),
		"a predicate needs one kind of match": list(`{}`, act("SANITIZE")),
	} {
		b, g, svc := envoyBuilder(t, hcmPatch("MERGE", hcm(m)))
		if h := b.envoyFilters(g, svc, 80).head; h != nil || !strings.Contains(b.efProblems["shop/f"], want) {
			t.Errorf("want %q: head %v, problems %v", want, h, b.efProblems)
		}
	}
}
