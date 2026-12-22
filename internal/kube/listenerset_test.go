package kube

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestListenerSets: a Gateway takes the ListenerSets its allowedListeners
// name, after its own listeners and oldest first; what an earlier listener
// has is refused to a later one; routes attach to the parent they name and
// to no other; certificates need a grant for the ListenerSet itself.
func TestListenerSets(t *testing.T) {
	api, k, st, _ := setup(t)
	http := func(name, host string, port int) string {
		return fmt.Sprintf(`{"name":%q,"hostname":%q,"port":%d,"protocol":"HTTP","allowedRoutes":{"namespaces":{"from":"All"}}}`, name, host, port)
	}
	set := func(ns, name, second, gw, listeners string) any {
		return obj(t, fmt.Sprintf(`{"metadata":{"namespace":%q,"name":%q,"generation":4,"creationTimestamp":"2027-01-01T00:00:%sZ"},
			"spec":{"parentRef":{"name":%q,"namespace":"infra"},"listeners":[%s]}}`, ns, name, second, gw, listeners))
	}
	route := func(name, kind, parentNS, parent, section, path string) any {
		return obj(t, fmt.Sprintf(`{"metadata":{"namespace":"shop","name":%q},"spec":{"parentRefs":[{"kind":%q,"group":"gateway.networking.k8s.io","namespace":%q,"name":%q%s}],
			"rules":[{"matches":[{"path":{"type":"Exact","value":%q}}],"backendRefs":[{"name":"web","port":80}]}]}}`, name, kind, parentNS, parent, section, path))
	}

	api.mu.Lock()
	api.objects["/apis/gateway.networking.k8s.io/v1/gateways"] = []any{
		obj(t, `{"metadata":{"namespace":"infra","name":"open"},"spec":{"gatewayClassName":"proxelo","listeners":[`+http("own", "own.example.com", 80)+`],
			"allowedListeners":{"namespaces":{"from":"Selector","selector":{"matchLabels":{"team":"a"}}}}}}`),
		obj(t, `{"metadata":{"namespace":"infra","name":"closed"},"spec":{"gatewayClassName":"proxelo","listeners":[`+http("own", "closed.example.com", 80)+`]}}`),
	}
	api.objects[listenerSetsPath] = []any{
		// Listed first, but younger.
		set("shop", "late", "09", "open", http("dup", "first.example.com", 80)),
		set("shop", "first", "01", "open", http("a", "first.example.com", 80)+","+http("b", "own.example.com", 80)+
			`,{"name":"tcp","port":80,"protocol":"TCP"},`+http("c", "other.example.com", 8081)),
		set("shop", "cert", "02", "open", `{"name":"tls","port":443,"protocol":"HTTPS","tls":{"certificateRefs":[{"name":"org-tls","namespace":"infra"}]}}`),
		set("other", "stranger", "00", "open", http("x", "stranger.example.com", 80)),
		set("shop", "refused", "00", "closed", http("x", "refused.example.com", 80)),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1beta1/referencegrants"] = []any{
		// For Gateways, which does not cover ListenerSets.
		obj(t, `{"metadata":{"namespace":"infra","name":"g"},"spec":{"from":[{"group":"gateway.networking.k8s.io","kind":"Gateway","namespace":"shop"}],"to":[{"group":"","kind":"Secret"}]}}`),
	}
	api.objects["/apis/gateway.networking.k8s.io/v1/httproutes"] = []any{
		route("set", "ListenerSet", "shop", "first", "", "/set"),
		route("gw", "Gateway", "infra", "open", "", "/gw"),
		route("cross", "Gateway", "infra", "open", `,"sectionName":"a"`, "/cross"),
		route("refused", "ListenerSet", "shop", "refused", "", "/refused"),
	}
	api.mu.Unlock()

	ctx := context.Background()
	if err := k.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	head, _ := st.Head(ctx)
	paths := map[string]string{}
	for _, r := range head.Routes {
		paths[r.ID] = r.Spec.Match.Path.Value
	}
	got := map[string][]string{}
	for _, s := range head.Sites {
		for _, id := range s.Spec.Routes {
			if p := paths[id]; p != "" {
				h := fmt.Sprint(s.Spec.Hostnames)
				if !slices.Contains(got[p], h) {
					got[p] = append(got[p], h)
				}
			}
		}
	}
	serves := func(path string, hosts ...string) {
		t.Helper()
		ok := len(got[path]) == len(hosts)
		for _, h := range hosts {
			ok = ok && slices.ContainsFunc(got[path], func(s string) bool { return strings.Contains(s, h) })
		}
		if !ok {
			t.Errorf("%s is served on %v, want %v", path, got[path], hosts)
		}
	}
	serves("/set", "first.example.com", "other.example.com")
	serves("/gw", "own.example.com")
	serves("/cross")
	serves("/refused")

	const base = "/apis/gateway.networking.k8s.io/v1/namespaces/"
	has := func(path string, wants ...string) {
		t.Helper()
		s := mustJSON(api.patches[base+path+"/status"])
		for _, w := range wants {
			if !strings.Contains(s, w) {
				t.Errorf("%s: no %s in %s", path, w, s)
			}
		}
	}
	cond := func(typ, status, reason string) string {
		return `"reason":"` + reason + `","status":"` + status + `","type":"` + typ + `"`
	}
	has("shop/listenersets/first", cond("Accepted", "True", "ListenersNotValid"), cond("Programmed", "True", "Programmed"),
		cond("Conflicted", "True", "HostnameConflict"), cond("Conflicted", "True", "ProtocolConflict"), `"attachedRoutes":1`, `"observedGeneration":4`)
	has("shop/listenersets/late", cond("Accepted", "False", "ListenersNotValid"), cond("Conflicted", "True", "HostnameConflict"))
	has("shop/listenersets/cert", cond("Accepted", "False", "ListenersNotValid"), cond("ResolvedRefs", "False", "RefNotPermitted"))
	has("other/listenersets/stranger", cond("Accepted", "False", "NotAllowed"), cond("Programmed", "False", "NotAllowed"))
	has("shop/listenersets/refused", cond("Accepted", "False", "NotAllowed"))
	has("infra/gateways/open", `"attachedListenerSets":1`, cond("Accepted", "True", "Accepted"))
	has("shop/httproutes/set", cond("Accepted", "True", "Accepted"), `"kind":"ListenerSet"`)
	has("shop/httproutes/cross", cond("Accepted", "False", "NoMatchingParent"))
	has("shop/httproutes/refused", cond("Accepted", "False", "NoMatchingParent"))
}
