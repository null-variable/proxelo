package kube

import (
	"reflect"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

// The matchers of custom_response also apply to the proxy's own responses.
func TestEnvoyCustomReplies(t *testing.T) {
	input := func(kind, more string) string {
		return `"input":{"name":"i","typed_config":{"@type":"type.googleapis.com/envoy.type.matcher.v3.` + kind + `"` + more + `}}`
	}
	action := func(conf string) string {
		return `{"action":{"name":"a","typed_config":{"@type":"type.googleapis.com/` + localResponseType + `"` + conf + `}}}`
	}
	when := func(in, match, on string) string {
		return `{"predicate":{"single_predicate":{` + in + `,"value_match":` + match + `}},"on_match":` + on + `}`
	}
	list := func(ms ...string) string { return `{"matcher_list":{"matchers":[` + strings.Join(ms, ",") + `]}}` }
	conf := func(m string) string { return `,"custom_response_matcher":` + m }
	class, local := input("HttpResponseStatusCodeClassMatchInput", ""), input("HttpResponseLocalReplyMatchInput", "")
	kind := input("HttpResponseHeaderMatchInput", `,"header_name":"X-Kind"`)
	accept := input("HttpRequestHeaderMatchInput", `,"header_name":"Accept"`)

	b, g, svc := envoyBuilder(t,
		hcmPatch("MERGE", `"local_reply_config":{"body_format":{"text_format":"%REQ(x-no)%","omit_empty_values":true}}`),
		envoyHTTPFilter(customResponseType, conf(list(
			when(class, `{"exact":"5xx"}`, `{"matcher":`+list(when(local, `{"exact":"true"}`,
				action(`,"status_code":499,"body":{"inline_string":"own"},"response_headers_to_add":[{"header":{"key":"X-A","value":"1"}},{"header":{"key":"x-a","value":"%RESPONSE_CODE%"}}]`)))+`}`),
			`{"predicate":{"not_matcher":{"single_predicate":{`+accept+`,"value_match":{"prefix":"text"}}}},"on_match":`+
				action(`,"body_format":{"json_format":{"m":"%LOCAL_REPLY_BODY%"},"content_type":"a/b"}`)+`}`))),
		`{"applyTo":"HTTP_ROUTE","patch":{"operation":"MERGE","value":{"typed_per_filter_config":{"c":{"@type":"type.googleapis.com/`+customResponseType+`"`+
			conf(`{"matcher_tree":{`+kind+`,"exact_match_map":{"map":{"k":`+action("")+`}}}}`)+`}}}}}`)
	b.luaModule = func() (string, error) { return strings.Repeat("a", 64), nil }
	r := b.envoyFilters(g, svc, 80)
	if len(b.efProblems) != 0 || r.replies == nil {
		t.Fatalf("replies %v, problems %v", r.replies, b.efProblems)
	}
	empty, own := "", "own"
	want := &model.LocalReplies{
		Format: &model.LocalReplyFormat{Text: "${http_x_no}", OmitEmpty: true},
		Custom: []model.LocalReplyMapper{
			{Expr: `("x-kind" in response.headers && response.headers["x-kind"] == "k")`, Body: &empty},
			{Expr: `(true && (string(response.code / 100) + "xx").matches("^(?:(?s)5xx)$")) && (true && "true".matches("^(?:(?s)true)$"))`,
				Status: 499, Body: &own, Headers: model.HeaderOps{Set: map[string]string{"x-a": "1"}, Always: true,
					Add: []model.HeaderValue{{Name: "x-a", Value: "${status}", Always: true}}}},
			{Expr: `!("accept" in request.headers && request.headers["accept"].matches("^(?:(?s)text.*)$"))`,
				Format: &model.LocalReplyFormat{Text: `{"m":"${local_reply_body}"}` + "\n", EscapeJSON: true, ContentType: "text/plain"}},
		},
	}
	if !reflect.DeepEqual(r.replies, want) {
		t.Errorf("got  %+v %+v\nwant %+v %+v", r.replies.Custom, r.replies.Format, want.Custom, want.Format)
	}
}
