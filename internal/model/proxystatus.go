package model

import "strings"

// ProxyStatus is what the Proxy-Status header says of a failed request
// (Envoy proxy_status_config).
type ProxyStatus struct {
	// Name of the proxy at the start of the header.
	Name string `json:"name"`
	// Leave out the details parameter.
	NoDetails bool `json:"noDetails,omitempty"`
	// Leave out Envoy's response flags, such as UF, at the end of the details.
	NoFlags bool `json:"noFlags,omitempty"`
	// Answer with the status RFC 9209 recommends for the error.
	RecommendedStatus bool `json:"recommendedStatus,omitempty"`
}

func (p *ProxyStatus) validate(es *FieldErrors, path string) {
	if p == nil {
		return
	}
	if p.Name == "" || strings.ContainsFunc(p.Name, func(c rune) bool { return c < ' ' || c == 0x7f }) {
		es.add(path+".name", "must be a header value")
	}
}

// Check tells what the proxy would refuse.
func (p *ProxyStatus) Check() error {
	es := &FieldErrors{}
	p.validate(es, "proxyStatus")
	return es.Err()
}
