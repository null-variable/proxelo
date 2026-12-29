package kube

import (
	"fmt"
	"strings"
	"time"

	"github.com/null-variable/proxelo/internal/model"
)

const (
	grpcWebType      = "envoy.extensions.filters.http.grpc_web.v3.GrpcWeb"
	http1BridgeType  = "envoy.extensions.filters.http.grpc_http1_bridge.v3.Config"
	sessionType      = "envoy.extensions.filters.http.stateful_session.v3.StatefulSession"
	sessionRouteType = "envoy.extensions.filters.http.stateful_session.v3.StatefulSessionPerRoute"
	cookieStateType  = "envoy.extensions.http.stateful_session.cookie.v3.CookieBasedSessionState"
)

func envoyHTTP1Bridge(conf map[string]any) (*model.GrpcHTTP1Bridge, error) {
	if err := only(conf, "upgrade_protobuf_to_grpc", "ignore_query_parameters"); err != nil {
		return nil, fmt.Errorf("grpc_http1_bridge: %w", err)
	}
	var in struct {
		Upgrade     bool `json:"upgrade_protobuf_to_grpc"`
		IgnoreQuery bool `json:"ignore_query_parameters"`
	}
	if err := decode(conf, &in); err != nil {
		return nil, fmt.Errorf("grpc_http1_bridge: %w", err)
	}
	return &model.GrpcHTTP1Bridge{UpgradeProtobuf: in.Upgrade, IgnoreQuery: in.IgnoreQuery}, nil
}

// envoySession is the session cookie of a stateful_session filter, or of a
// route's settings, which replace the filter's; nil for none.
func envoySession(conf, route map[string]any) (*model.Sticky, error) {
	st, err := sessionCookie(conf, route)
	if err != nil {
		return nil, fmt.Errorf("stateful_session: %w", err)
	}
	return st, nil
}

func sessionCookie(conf, route map[string]any) (*model.Sticky, error) {
	if err := only(route, "disabled", "stateful_session"); err != nil {
		return nil, err
	}
	if off, _ := route["disabled"].(bool); off {
		return nil, nil
	}
	if own, ok := route["stateful_session"].(map[string]any); ok {
		conf = own
	}
	if err := only(conf, "session_state", "strict", "stat_prefix", "status_on_strict_destination_not_found"); err != nil {
		return nil, err
	}
	if strict, _ := conf["strict"].(bool); strict {
		return nil, fmt.Errorf("strict is not supported")
	}
	state, ok := conf["session_state"].(map[string]any)
	if !ok {
		return nil, nil
	}
	typ, c := typedConfig(state["typed_config"])
	if typ != cookieStateType {
		return nil, fmt.Errorf("session state %s is not supported", typ)
	}
	cookie, _ := c["cookie"].(map[string]any)
	if err := only(cookie, "name", "ttl", "path", "attributes"); err != nil {
		return nil, fmt.Errorf("cookie: %w", err)
	}
	var in struct {
		Name       string `json:"name"`
		TTL        string `json:"ttl"`
		Path       string `json:"path"`
		Attributes []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"attributes"`
	}
	if err := decode(cookie, &in); err != nil {
		return nil, fmt.Errorf("cookie: %w", err)
	}
	if in.Name == "" {
		return nil, fmt.Errorf("cookie needs a name")
	}
	if in.Path != "" && in.Path != "/" {
		return nil, fmt.Errorf("cookie path %s is not supported", in.Path)
	}
	st := &model.Sticky{Type: model.StickyCookie, Cookie: in.Name, HTTPOnly: true}
	if in.TTL != "" {
		d, err := time.ParseDuration(in.TTL)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("cookie ttl %q is not valid", in.TTL)
		}
		if s := int64(d / time.Second); s > 0 {
			st.MaxAge = fmt.Sprintf("%ds", s)
		}
	}
	for _, a := range in.Attributes {
		switch strings.ToLower(a.Name) {
		case "domain":
			st.Domain = a.Value
		case "httponly":
		case "secure":
			st.Secure = true
		case "samesite":
			st.SameSite = strings.ToLower(a.Value)
		default:
			return nil, fmt.Errorf("cookie attribute %s is not supported", a.Name)
		}
	}
	return st, nil
}

// ownUpstream sends a's requests to an upstream of the site's own when
// EnvoyFilters ask for a session cookie or a limit on requests in progress.
// Other sites may share the one a has.
func (b *builder) ownUpstream(s *siteBuild, a *model.Action, source string) {
	if s.sticky == nil && s.adaptive == nil {
		return
	}
	var pa *model.ProxyAction
	switch {
	case a.Type == model.ActionGrpc && a.Grpc != nil:
		g := *a.Grpc
		a.Grpc, pa = &g, &g.ProxyAction
	case a.Type == model.ActionProxy && a.Proxy != nil:
		p := *a.Proxy
		a.Proxy, pa = &p, &p
	default:
		return
	}
	shared := b.upstreams[pa.Upstream]
	if shared == nil {
		return
	}
	u := &model.Upstream{Meta: meta(model.UpstreamKind, shared.Name, "upstream/envoy/"+s.site.ID+"/"+shared.ID), Spec: shared.Spec}
	changed := false
	if s.adaptive != nil {
		var c model.CircuitBreaker
		if u.Spec.CircuitBreaker != nil {
			c = *u.Spec.CircuitBreaker
		}
		c.Adaptive = s.adaptive
		u.Spec.CircuitBreaker, changed = &c, true
	}
	if s.sticky != nil {
		if shared.Spec.Discovery == nil && len(shared.Spec.Targets) > 1 {
			b.warnEnvoy(s.stickyFrom, "stateful_session: weighted backends are not supported")
		} else {
			before := u.Spec.Sticky
			u.Spec.Sticky = s.sticky
			if es := model.Validate(u); len(es) > 0 {
				b.warnEnvoy(s.stickyFrom, "stateful_session: "+es.Err().Error())
				u.Spec.Sticky = before
			} else {
				changed = true
			}
		}
	}
	if !changed {
		return
	}
	b.upstreams[u.ID] = u
	b.from(u.ID, source)
	pa.Upstream = u.ID
}
