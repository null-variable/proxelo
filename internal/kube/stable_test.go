package kube

import (
	"slices"
	"testing"
)

// The same objects give the same IDs each sync: others would make a new
// revision every time.
func TestStableIDs(t *testing.T) {
	ids := func() []string {
		b, _ := virtual(t, vsOf(`{"match":[{"uri":{"prefix":"/m"}}],"route":[{"destination":{"host":"api"}}],"mirror":{"host":"web"},"timeout":"1s"},
			{"route":[{"destination":{"host":"api","subset":"v1"},"weight":1,"headers":{"request":{"set":{"a":"1","b":"2"}}}},{"destination":{"host":"web"},"weight":1}],
			 "corsPolicy":{"allowOrigins":[{"exact":"https://a.example"}],"allowCredentials":true},"retries":{"attempts":1},"fault":{"delay":{"fixedDelay":"1s","percentage":{"value":1}}}}`))
		out := slices.Concat(keys(b.policies), keys(b.upstreams), keys(b.lookups))
		for _, r := range b.routes {
			out = append(out, r.ID)
		}
		slices.Sort(out)
		return out
	}
	first := ids()
	for range 5 {
		if again := ids(); !slices.Equal(first, again) {
			t.Fatalf("IDs change:\n%v\n%v", first, again)
		}
	}
}
