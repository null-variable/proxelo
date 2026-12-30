package kube

import (
	"reflect"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/model"
)

func TestEnvoyLocalReply(t *testing.T) {
	conf := func(s string) string { return hcmPatch("MERGE", `"local_reply_config":{`+s+`}`) }
	code := func(op, v string) string {
		return `"filter":{"status_code_filter":{"comparison":{` + op + `"value":{"default_value":` + v + `,"runtime_key":"k"}}}}`
	}
	b, g, svc := envoyBuilder(t,
		conf(`"mappers":[{`+code(`"op":"GE",`, "500")+`,"status_code":503,"body":{"inline_string":""},
			"headers_to_add":[{"header":{"key":"x-a","value":"%RESPONSE_CODE%"},"append_action":"OVERWRITE_IF_EXISTS_OR_ADD"}]}],
			"body_format":{"text_format":"$1 %LOCAL_REPLY_BODY% %REQ(:path)%\n"}`),
		conf(`"mappers":[{"filter":{"and_filter":{"filters":[{"header_filter":{"header":{"name":"X-B","present_match":true}}},
			{"or_filter":{"filters":[{`+code("", "404")[len(`"filter":{`):]+`,{"extension_filter":{"name":"cel","typed_config":{
			"@type":"type.googleapis.com/`+celFilterType+`","expression":"request.url_path == '/x'"}}}]}}]}},
			"body_format_override":{"json_format":{"statusCode":"%RESPONSE_CODE%","m$":"%LOCAL_REPLY_BODY%","l":[1,null,"a \"%PROTOCOL%\""]},"content_type":"application/problem+json"}}]`))
	r := b.envoyFilters(g, svc, 80)
	if len(b.efProblems) != 0 {
		t.Fatalf("problems %v", b.efProblems)
	}
	empty := ""
	want := &model.LocalReplies{
		Mappers: []model.LocalReplyMapper{
			{Expr: "response.code >= 500", Status: 503, Body: &empty,
				Headers: model.HeaderOps{Set: map[string]string{"x-a": "${status}"}, Always: true}},
			{Expr: `(("x-b" in request.headers)) && ((response.code == 404) || (request.path == '/x'))`,
				Format: &model.LocalReplyFormat{EscapeJSON: true, ContentType: "application/problem+json",
					Text: `{"l":[1,null,"a \"${server_protocol}\""],"m$$":"${local_reply_body}","statusCode":${status}}` + "\n"}},
		},
		Format: &model.LocalReplyFormat{Text: "$$1 ${local_reply_body} ${request_uri}\n"},
	}
	if !reflect.DeepEqual(r.replies, want) {
		t.Errorf("got  %+v %+v\nwant %+v %+v", r.replies.Mappers, r.replies.Format, want.Mappers, want.Format)
	}

	for want, bad := range map[string]string{
		"needs one kind":               `"mappers":[{"status_code":500}]`,
		"metadata_filter":              `"mappers":[{"filter":{"metadata_filter":{}}}]`,
		"needs two filters":            `"mappers":[{"filter":{"and_filter":{"filters":[]}}}]`,
		"status_code 100":              `"mappers":[{` + code("", "500") + `,"status_code":100}]`,
		"filename not":                 `"mappers":[{` + code("", "500") + `,"body":{"filename":"/x"}}]`,
		"is managed by the proxy":      `"mappers":[{` + code("", "500") + `,"headers_to_add":[{"header":{"key":"content-length","value":"1"}}]}]`,
		"\":status\" cannot":           `"mappers":[{` + code("", "500") + `,"headers_to_add":[{"header":{"key":":status","value":"1"}}]}]`,
		"%RESPONSE_FLAGS%":             `"body_format":{"text_format":"%RESPONSE_FLAGS%"}`,
		"omit_empty_values":            `"body_format":{"json_format":{"a":"b"},"omit_empty_values":true}`,
		"mappers[0].expr":              `"mappers":[{"filter":{"extension_filter":{"typed_config":{"@type":"x/` + celFilterType + `","expression":"1 +"}}}}]`,
		"local_reply_config: x not su": `"x":1`,
	} {
		b, g, svc := envoyBuilder(t, conf(bad))
		if r := b.envoyFilters(g, svc, 80); r.replies != nil || !strings.Contains(b.efProblems["shop/f"], want) {
			t.Errorf("want %q: %+v, problems %v", want, r.replies, b.efProblems)
		}
	}
}
