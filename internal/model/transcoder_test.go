package model_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/null-variable/proxelo/internal/model"
)

// descriptors is a set with a service t.S whose method M has rule.
func descriptors(t *testing.T, rule *annotations.HttpRule, clientStream, imports bool) string {
	t.Helper()
	opts := &descriptorpb.MethodOptions{}
	if rule != nil {
		proto.SetExtension(opts, annotations.E_Http, rule)
	}
	field := func(name string, n int32, typ descriptorpb.FieldDescriptorProto_Type, ref string, list bool) *descriptorpb.FieldDescriptorProto {
		f := &descriptorpb.FieldDescriptorProto{Name: &name, Number: &n, Type: &typ, Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum()}
		if ref != "" {
			f.TypeName = &ref
		}
		if list {
			f.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
		}
		return f
	}
	str, msg := descriptorpb.FieldDescriptorProto_TYPE_STRING, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE
	set := &descriptorpb.FileDescriptorSet{}
	if imports {
		set.File = append(set.File,
			protodesc.ToFileDescriptorProto(descriptorpb.File_google_protobuf_descriptor_proto),
			protodesc.ToFileDescriptorProto(timestamppb.File_google_protobuf_timestamp_proto),
			protodesc.ToFileDescriptorProto(annotations.File_google_api_http_proto),
			protodesc.ToFileDescriptorProto(annotations.File_google_api_annotations_proto))
	}
	set.File = append(set.File, &descriptorpb.FileDescriptorProto{
		Name: proto.String("t.proto"), Package: proto.String("t"), Syntax: proto.String("proto3"),
		Dependency: []string{"google/api/annotations.proto", "google/protobuf/timestamp.proto"},
		MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String("Req"), Field: []*descriptorpb.FieldDescriptorProto{
			field("name", 1, str, "", false), field("tags", 2, str, "", true),
			field("sub", 3, msg, ".t.Req", false), field("at", 4, msg, ".google.protobuf.Timestamp", false),
		}}},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("S"), Method: []*descriptorpb.MethodDescriptorProto{{
			Name: proto.String("M"), InputType: proto.String(".t.Req"), OutputType: proto.String(".t.Req"),
			Options: opts, ClientStreaming: &clientStream,
		}}}},
	})
	b, err := proto.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func get(path string) *annotations.HttpRule {
	return &annotations.HttpRule{Pattern: &annotations.HttpRule_Get{Get: path}}
}

func transcoderErrors(tr *model.GrpcTranscoder) string {
	r := &model.Route{Meta: model.Meta{ID: "rt_x", Name: "x"}, Spec: model.RouteSpec{
		Match:  model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}},
		Action: model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "up_x"}, Transcoder: tr}},
	}}
	if es := model.Validate(r); es != nil {
		return es.Error()
	}
	return ""
}

func TestGrpcTranscoder(t *testing.T) {
	for path, want := range map[string]string{
		"/":                          "",
		"/v1/{name}":                 "",
		"/v1/{name=a/*/b/**}":        "",
		"/v1/{sub.sub.name=a/*}/b:c": "",
		"/v1/{at}/*":                 "",
		"v1":                         "does not start with a slash",
		"/v1/":                       "empty segment",
		"/v1//a":                     "empty segment",
		"/v1/a*":                     "bad segment",
		"/v1/{name":                  "unclosed brace",
		"/v1/{name}x":                "a variable is a whole segment",
		"/v1/{nope}":                 "not a single-valued field",
		"/v1/{tags}":                 "not a single-valued field",
		"/v1/{sub}":                  "not a single-valued field",
		"/v1/{name.x}":               "not a single-valued field",
		"/v1/**/a":                   "** must be last",
		"/v1/a:":                     "bad verb",
		"/v1/a:b/c":                  "bad verb",
	} {
		got := transcoderErrors(&model.GrpcTranscoder{Descriptors: descriptors(t, get(path), false, true)})
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}

	body := get("/a")
	body.Body = "nope"
	more := get("/a")
	more.AdditionalBindings = []*annotations.HttpRule{get("b")}
	good := descriptors(t, get("/a"), false, true)
	for want, tr := range map[string]*model.GrpcTranscoder{
		"descriptors: must be base64":                                     {Descriptors: "!"},
		"descriptors: must be a FileDescriptorSet":                        {Descriptors: "/w=="},
		"must have every import":                                          {Descriptors: descriptors(t, get("/a"), false, false)},
		"no method has a google.api.http option":                          {Descriptors: descriptors(t, nil, false, true)},
		"client streaming has no HTTP form":                               {Descriptors: descriptors(t, get("/a"), true, true)},
		"the rule has no pattern":                                         {Descriptors: descriptors(t, &annotations.HttpRule{}, false, true)},
		`t.Req has no field "nope"`:                                       {Descriptors: descriptors(t, body, false, true)},
		`t.S.M: path "b"`:                                                 {Descriptors: descriptors(t, more, false, true)},
		`spec.action.grpc.transcoder.services[1]: no service "t.Missing"`: {Descriptors: good, Services: []string{"t.S", "t.Missing"}},
	} {
		if got := transcoderErrors(tr); !strings.Contains(got, want) {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if got := transcoderErrors(&model.GrpcTranscoder{Descriptors: good, Services: []string{"t.S"}}); got != "" {
		t.Error(got)
	}
}
