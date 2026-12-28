package model

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// GrpcTranscoder answers HTTP requests with JSON from gRPC methods, by
// their google.api.http options.
type GrpcTranscoder struct {
	// The services' FileDescriptorSet with its imports, in base64 (protoc
	// --include_imports --descriptor_set_out).
	Descriptors string `json:"descriptors"`
	// Full names of the services to serve, such as "library.v1.Library".
	// Empty: all in descriptors.
	Services []string `json:"services,omitempty"`
	// PassUnmatched sends a request no option matches on as it came instead
	// of answering 404.
	PassUnmatched bool `json:"passUnmatched,omitempty"`
	// OmitDefaults leaves fields with default values out of the JSON.
	OmitDefaults bool `json:"omitDefaults,omitempty"`
	// EnumsAsInts prints enums as numbers instead of names.
	EnumsAsInts bool `json:"enumsAsInts,omitempty"`
	// ProtoNames prints field names as in the proto instead of
	// lowerCamelCase.
	ProtoNames bool `json:"protoNames,omitempty"`
	// Stream is how a server stream's messages are sent: empty for lines of
	// {"result": ...} and a last {"error": ...}, "array" for one JSON array,
	// "lines" for a line each, "events" for server-sent events.
	Stream string `json:"stream,omitempty"`
	// PlainErrors answers gRPC errors with an empty body and their
	// grpc-status and grpc-message headers instead of JSON.
	PlainErrors bool `json:"plainErrors,omitempty"`
	// StrictQuery refuses query parameters that are neither a field of the
	// message nor in IgnoredQuery: 400, or as PassUnmatched.
	StrictQuery  bool     `json:"strictQuery,omitempty"`
	IgnoredQuery []string `json:"ignoredQuery,omitempty"`
	// AutoMapping serves methods without the option as
	// POST /package.Service/Method with the message as the body.
	AutoMapping bool `json:"autoMapping,omitempty"`
}

// The values of GrpcTranscoder.Stream.
const (
	TranscoderArray  = "array"
	TranscoderLines  = "lines"
	TranscoderEvents = "events"
)

// Check validates t outside of a route.
func (t *GrpcTranscoder) Check() error {
	var es FieldErrors
	t.validate(&es, "transcoder")
	if len(es) > 0 {
		return es.Err()
	}
	return nil
}

// validate accepts what the proxy does (crates/snapshot/src/transcode.rs).
func (t *GrpcTranscoder) validate(es *FieldErrors, path string) {
	switch t.Stream {
	case "", TranscoderArray, TranscoderLines, TranscoderEvents:
	default:
		es.add(path+".stream", "must be array, lines or events")
	}
	if len(t.IgnoredQuery) > 0 && !t.StrictQuery {
		es.add(path+".ignoredQuery", "needs strictQuery")
	}
	b, err := base64.StdEncoding.DecodeString(t.Descriptors)
	if err != nil {
		es.add(path+".descriptors", "must be base64: %v", err)
		return
	}
	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(b, &set); err != nil {
		es.add(path+".descriptors", "must be a FileDescriptorSet: %v", err)
		return
	}
	files, err := protodesc.NewFiles(&set)
	if err != nil {
		es.add(path+".descriptors", "must have every import (protoc --include_imports): %v", err)
		return
	}
	var services []protoreflect.ServiceDescriptor
	for i, name := range t.Services {
		d, _ := files.FindDescriptorByName(protoreflect.FullName(name))
		s, ok := d.(protoreflect.ServiceDescriptor)
		if !ok {
			es.add(fmt.Sprintf("%s.services[%d]", path, i), "no service %q in descriptors", name)
			return
		}
		services = append(services, s)
	}
	if len(t.Services) == 0 {
		services = allServices(files)
	}
	rules := 0
	for _, s := range services {
		for i := range s.Methods().Len() {
			m := s.Methods().Get(i)
			rule, _ := proto.GetExtension(m.Options(), annotations.E_Http).(*annotations.HttpRule)
			if rule == nil {
				if t.AutoMapping && !m.IsStreamingClient() {
					rules++
				}
				continue
			}
			for _, r := range append([]*annotations.HttpRule{rule}, rule.GetAdditionalBindings()...) {
				rules++
				if err := checkHTTPRule(m, r); err != nil {
					es.add(path+".descriptors", "%s: %v", m.FullName(), err)
				}
			}
		}
	}
	if rules == 0 {
		es.add(path+".descriptors", "no method has a google.api.http option")
	}
}

func allServices(files *protoregistry.Files) []protoreflect.ServiceDescriptor {
	var out []protoreflect.ServiceDescriptor
	files.RangeFiles(func(f protoreflect.FileDescriptor) bool {
		for i := range f.Services().Len() {
			out = append(out, f.Services().Get(i))
		}
		return true
	})
	return out
}

func checkHTTPRule(m protoreflect.MethodDescriptor, r *annotations.HttpRule) error {
	if m.IsStreamingClient() {
		return errors.New("client streaming has no HTTP form")
	}
	var template string
	switch p := r.GetPattern().(type) {
	case *annotations.HttpRule_Get:
		template = p.Get
	case *annotations.HttpRule_Put:
		template = p.Put
	case *annotations.HttpRule_Post:
		template = p.Post
	case *annotations.HttpRule_Delete:
		template = p.Delete
	case *annotations.HttpRule_Patch:
		template = p.Patch
	case *annotations.HttpRule_Custom:
		template = p.Custom.GetPath()
	default:
		return errors.New("the rule has no pattern")
	}
	if err := checkPathTemplate(template, m.Input()); err != nil {
		return fmt.Errorf("path %q: %w", template, err)
	}
	if b := r.GetBody(); b != "" && b != "*" && m.Input().Fields().ByName(protoreflect.Name(b)) == nil {
		return fmt.Errorf("%s has no field %q", m.Input().FullName(), b)
	}
	if b := r.GetResponseBody(); b != "" && m.Output().Fields().ByName(protoreflect.Name(b)) == nil {
		return fmt.Errorf("%s has no field %q", m.Output().FullName(), b)
	}
	return nil
}

// checkPathTemplate checks a template such as /v1/{name=shelves/*}/books:verb.
func checkPathTemplate(template string, input protoreflect.MessageDescriptor) error {
	rest, ok := strings.CutPrefix(template, "/")
	if !ok {
		return errors.New("does not start with a slash")
	}
	var segments []string
	add := func(s string) error {
		switch {
		case s == "":
			return errors.New("empty segment")
		case s != "*" && s != "**" && strings.ContainsAny(s, "{}*="):
			return errors.New("bad segment")
		}
		segments = append(segments, s)
		return nil
	}
	for rest != "" {
		if v, ok := strings.CutPrefix(rest, "{"); ok {
			v, after, ok := strings.Cut(v, "}")
			if !ok {
				return errors.New("unclosed brace")
			}
			name, pattern, ok := strings.Cut(v, "=")
			if !ok {
				pattern = "*"
			}
			if !singleValued(input, name) {
				return fmt.Errorf("%q is not a single-valued field", name)
			}
			for s := range strings.SplitSeq(pattern, "/") {
				if err := add(s); err != nil {
					return err
				}
			}
			rest = after
		} else {
			end := strings.IndexAny(rest, "/:")
			if end < 0 {
				end = len(rest)
			}
			if err := add(rest[:end]); err != nil {
				return err
			}
			rest = rest[end:]
		}
		if verb, ok := strings.CutPrefix(rest, ":"); ok {
			if verb == "" || strings.ContainsAny(verb, "/{}*") {
				return errors.New("bad verb")
			}
			break
		}
		if rest == "" {
			break
		}
		if rest, ok = strings.CutPrefix(rest, "/"); !ok {
			return errors.New("a variable is a whole segment")
		}
		if rest == "" {
			return errors.New("empty segment")
		}
	}
	if i := slices.Index(segments, "**"); i >= 0 && i != len(segments)-1 {
		return errors.New("** must be last")
	}
	return nil
}

// pathMessages are the messages with a JSON form of one value.
var pathMessages = []protoreflect.FullName{
	"google.protobuf.Timestamp", "google.protobuf.Duration", "google.protobuf.FieldMask",
	"google.protobuf.StringValue", "google.protobuf.BytesValue", "google.protobuf.BoolValue",
	"google.protobuf.Int32Value", "google.protobuf.Int64Value",
	"google.protobuf.UInt32Value", "google.protobuf.UInt64Value",
	"google.protobuf.FloatValue", "google.protobuf.DoubleValue",
}

// singleValued reports whether the dotted name is a field that one value
// of a path sets.
func singleValued(m protoreflect.MessageDescriptor, name string) bool {
	var f protoreflect.FieldDescriptor
	for part := range strings.SplitSeq(name, ".") {
		if m == nil {
			return false
		}
		if f = m.Fields().ByName(protoreflect.Name(part)); f == nil {
			f = m.Fields().ByJSONName(part)
		}
		if f == nil {
			return false
		}
		m = nil
		if !f.IsList() && !f.IsMap() {
			m = f.Message()
		}
	}
	return !f.IsList() && !f.IsMap() && (f.Message() == nil || slices.Contains(pathMessages, f.Message().FullName()))
}
