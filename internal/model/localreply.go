package model

import "fmt"

// LocalReplies change the responses the proxy makes itself: error pages,
// redirects, return texts and the answers of filters, not an upstream's
// (Envoy local_reply_config).
type LocalReplies struct {
	// The first whose expr is true changes the response.
	Mappers []LocalReplyMapper `json:"mappers,omitempty"`
	// The body of every such response, unless its mapper has a format. Nil:
	// the body stays.
	Format *LocalReplyFormat `json:"format,omitempty"`
	// Run over the response mappers and format left, whose headers are
	// response.headers. The first whose expr is true puts a new response in
	// its place, which mappers and format then change once more (Envoy's
	// custom_response filter).
	Custom []LocalReplyMapper `json:"custom,omitempty"`
}

type LocalReplyMapper struct {
	// CEL expression over request and response, whose code is the status
	// before any change and whose size is 0.
	Expr string `json:"expr"`
	// 200 to 599. Zero: the status stays.
	Status uint32 `json:"status,omitempty"`
	// Text in place of the body, before the format. Nil: the body stays.
	Body   *string           `json:"body,omitempty"`
	Format *LocalReplyFormat `json:"format,omitempty"`
	// They go with every status.
	Headers HeaderOps `json:"headers,omitzero"`
}

type LocalReplyFormat struct {
	// Template of the body. $local_reply_body is the body so far; for an
	// error page of the proxy it is the reason phrase of the status. Unset
	// values are "-".
	Text string `json:"text"`
	// Escape values for JSON.
	EscapeJSON bool `json:"escapeJson,omitempty"`
	// Unset values are empty instead of "-". Not with escapeJson.
	OmitEmpty bool `json:"omitEmpty,omitempty"`
	// Empty: "text/plain", or "application/json" with escapeJson.
	ContentType string `json:"contentType,omitempty"`
}

// Check tells what the proxy would refuse.
func (l *LocalReplies) Check() error {
	es := &FieldErrors{}
	l.validate(es, "localReplies")
	return es.Err()
}

func (l *LocalReplies) validate(es *FieldErrors, path string) {
	if l == nil {
		return
	}
	validateReplyMappers(es, path+".mappers", l.Mappers)
	validateReplyMappers(es, path+".custom", l.Custom)
	l.Format.validate(es, path+".format")
}

func validateReplyMappers(es *FieldErrors, path string, ms []LocalReplyMapper) {
	for i, m := range ms {
		p := fmt.Sprintf("%s[%d]", path, i)
		if err := CheckLogExpr(m.Expr); err != nil {
			es.add(p+".expr", "%s", err)
		}
		if m.Status != 0 && (m.Status < 200 || m.Status > 599) {
			es.add(p+".status", "must be 200 to 599")
		}
		m.Format.validate(es, p+".format")
		m.Headers.validate(es, p+".headers")
	}
}

func (f *LocalReplyFormat) validate(es *FieldErrors, path string) {
	if f == nil {
		return
	}
	if f.OmitEmpty && f.EscapeJSON {
		es.add(path+".omitEmpty", "cannot be used with escapeJson")
	}
	for _, c := range f.ContentType {
		if c < ' ' || c == 0x7f {
			es.add(path+".contentType", "must be a header value")
			return
		}
	}
}
