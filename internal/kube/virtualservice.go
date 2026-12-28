package kube

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/null-variable/proxelo/internal/model"
)

// Istio's VirtualServices and the subsets of its DestinationRules, which a
// waypoint applies to the Services it serves.
const (
	virtualServicesPath  = "/apis/networking.istio.io/v1/virtualservices"
	destinationRulesPath = "/apis/networking.istio.io/v1/destinationrules"
)

type virtualService struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Hosts    []string `json:"hosts,omitempty"`
		Gateways []string `json:"gateways,omitempty"`
		HTTP     []vsHTTP `json:"http,omitempty"`
		TCP      []struct {
			Match []vsL4Match `json:"match,omitempty"`
			Route []vsRoute   `json:"route,omitempty"`
		} `json:"tcp,omitempty"`
	} `json:"spec"`
}

type vsL4Match struct {
	Port         int32             `json:"port,omitempty"`
	Gateways     []string          `json:"gateways,omitempty"`
	SourceLabels map[string]string `json:"sourceLabels,omitempty"`
}

type vsHTTP struct {
	Match    []vsMatch `json:"match,omitempty"`
	Route    []vsRoute `json:"route,omitempty"`
	Redirect *struct {
		URI           string `json:"uri,omitempty"`
		PrefixRewrite string `json:"prefixRewrite,omitempty"`
		Authority     string `json:"authority,omitempty"`
		Port          int32  `json:"port,omitempty"`
		DerivePort    string `json:"derivePort,omitempty"`
		Scheme        string `json:"scheme,omitempty"`
		RedirectCode  int    `json:"redirectCode,omitempty"`
	} `json:"redirect,omitempty"`
	DirectResponse *struct {
		Status int `json:"status"`
		Body   *struct {
			String string `json:"string,omitempty"`
			Bytes  string `json:"bytes,omitempty"`
		} `json:"body,omitempty"`
	} `json:"directResponse,omitempty"`
	Delegate *struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace,omitempty"`
	} `json:"delegate,omitempty"`
	Rewrite *struct {
		URI       string `json:"uri,omitempty"`
		Authority string `json:"authority,omitempty"`
		Regex     *struct {
			Match   string `json:"match"`
			Rewrite string `json:"rewrite"`
		} `json:"uriRegexRewrite,omitempty"`
	} `json:"rewrite,omitempty"`
	Timeout *string `json:"timeout,omitempty"`
	Retries *struct {
		Attempts      int     `json:"attempts,omitempty"`
		PerTryTimeout *string `json:"perTryTimeout,omitempty"`
		RetryOn       string  `json:"retryOn,omitempty"`
		Backoff       *string `json:"backoff,omitempty"`
	} `json:"retries,omitempty"`
	Fault *struct {
		Delay *struct {
			FixedDelay string     `json:"fixedDelay,omitempty"`
			Percent    int32      `json:"percent,omitempty"`
			Percentage *vsPercent `json:"percentage,omitempty"`
		} `json:"delay,omitempty"`
		Abort *struct {
			HTTPStatus uint32     `json:"httpStatus,omitempty"`
			Percentage *vsPercent `json:"percentage,omitempty"`
		} `json:"abort,omitempty"`
	} `json:"fault,omitempty"`
	Mirror           *vsDestination `json:"mirror,omitempty"`
	MirrorPercent    *float64       `json:"mirrorPercent,omitempty"`
	MirrorPercentage *vsPercent     `json:"mirrorPercentage,omitempty"`
	Mirrors          []struct {
		Destination *vsDestination `json:"destination,omitempty"`
		Percentage  *vsPercent     `json:"percentage,omitempty"`
	} `json:"mirrors,omitempty"`
	CORS *struct {
		AllowOrigin      []string   `json:"allowOrigin,omitempty"`
		AllowOrigins     []vsString `json:"allowOrigins,omitempty"`
		AllowMethods     []string   `json:"allowMethods,omitempty"`
		AllowHeaders     []string   `json:"allowHeaders,omitempty"`
		ExposeHeaders    []string   `json:"exposeHeaders,omitempty"`
		MaxAge           *string    `json:"maxAge,omitempty"`
		AllowCredentials *bool      `json:"allowCredentials,omitempty"`
	} `json:"corsPolicy,omitempty"`
	Headers *vsHeaders `json:"headers,omitempty"`
}

type vsPercent struct {
	Value float64 `json:"value"`
}

type vsString struct {
	Exact  *string `json:"exact,omitempty"`
	Prefix *string `json:"prefix,omitempty"`
	Regex  *string `json:"regex,omitempty"`
}

type vsMatch struct {
	URI             *vsString           `json:"uri,omitempty"`
	Scheme          *vsString           `json:"scheme,omitempty"`
	Method          *vsString           `json:"method,omitempty"`
	Authority       *vsString           `json:"authority,omitempty"`
	Headers         map[string]vsString `json:"headers,omitempty"`
	WithoutHeaders  map[string]vsString `json:"withoutHeaders,omitempty"`
	QueryParams     map[string]vsString `json:"queryParams,omitempty"`
	Port            int32               `json:"port,omitempty"`
	IgnoreURICase   bool                `json:"ignoreUriCase,omitempty"`
	Gateways        []string            `json:"gateways,omitempty"`
	SourceLabels    map[string]string   `json:"sourceLabels,omitempty"`
	SourceNamespace string              `json:"sourceNamespace,omitempty"`
}

type vsDestination struct {
	Host   string `json:"host"`
	Subset string `json:"subset,omitempty"`
	Port   *struct {
		Number int32 `json:"number"`
	} `json:"port,omitempty"`
}

type vsRoute struct {
	Destination vsDestination `json:"destination"`
	Weight      int32         `json:"weight,omitempty"`
	Headers     *vsHeaders    `json:"headers,omitempty"`
}

type vsHeaders struct {
	Request  *vsHeaderOps `json:"request,omitempty"`
	Response *vsHeaderOps `json:"response,omitempty"`
}

type vsHeaderOps struct {
	Set    map[string]string `json:"set,omitempty"`
	Add    map[string]string `json:"add,omitempty"`
	Remove []string          `json:"remove,omitempty"`
}

type destinationRule struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Host          string         `json:"host"`
		TrafficPolicy *trafficPolicy `json:"trafficPolicy,omitempty"`
		Subsets       []struct {
			Name          string            `json:"name"`
			Labels        map[string]string `json:"labels,omitempty"`
			TrafficPolicy *trafficPolicy    `json:"trafficPolicy,omitempty"`
		} `json:"subsets,omitempty"`
	} `json:"spec"`
}

// istioHost is the Service a host in an object of namespace ns names: a
// name without dots is of that namespace, any other fully qualified.
func istioHost(host, ns string) (string, bool) {
	parts := strings.Split(strings.ToLower(host), ".")
	switch {
	case len(parts) == 1 && host != "" && host != "*":
		return ns + "/" + parts[0], true
	case len(parts) > 2 && parts[2] == "svc":
		return parts[1] + "/" + parts[0], true
	}
	return "", false
}

// istioHostMatches reports whether host, which may start with "*", covers
// svc.
func istioHostMatches(host, ns string, svc service) bool {
	if rest, ok := strings.CutPrefix(host, "*"); ok {
		full := svc.Metadata.Name + "." + svc.Metadata.Namespace + ".svc.cluster.local"
		return strings.HasSuffix(full, strings.ToLower(rest))
	}
	key, ok := istioHost(host, ns)
	return ok && key == svc.Metadata.key()
}

func inMesh(gateways []string) bool {
	return len(gateways) == 0 || slices.Contains(gateways, "mesh")
}

// virtualServices are those for svc behind g, oldest first. As in istiod,
// they are of the Service's namespace or the waypoint's.
func (b *builder) virtualServices(g *gateway, svc service) []*virtualService {
	var out []*virtualService
	for _, vs := range sortedRoutes(b.w.virtualServices, func(v *virtualService) objectMeta { return v.Metadata }) {
		ns := vs.Metadata.Namespace
		if (ns == g.Metadata.Namespace || ns == svc.Metadata.Namespace) && inMesh(vs.Spec.Gateways) &&
			slices.ContainsFunc(vs.Spec.Hosts, func(h string) bool { return istioHostMatches(h, ns, svc) }) {
			out = append(out, vs)
		}
	}
	return out
}

// destination is the Service port d names, of an object in namespace ns;
// port is the one the client called.
func (b *builder) destination(d vsDestination, ns string, port int32) (backendRef, problem) {
	var ref backendRef
	key, ok := istioHost(d.Host, ns)
	if !ok {
		return ref, problem{"UnsupportedValue", fmt.Sprintf("destination host %q is not a Kubernetes Service", d.Host)}
	}
	svcNS, name, _ := strings.Cut(key, "/")
	ref.Name, ref.Namespace = name, &svcNS
	if d.Port != nil {
		port = d.Port.Number
	} else if svc, ok := b.w.services[key]; ok && len(svc.Spec.Ports) == 1 {
		port = svc.Spec.Ports[0].Port
	}
	ref.Port = &port
	if d.Subset == "" {
		return ref, problem{}
	}
	for _, dr := range b.rulesOf(b.w.services[key]) {
		for _, s := range dr.Spec.Subsets {
			if s.Name == d.Subset {
				ref.subset = s.Name
				for k, v := range s.Labels {
					ref.podLabels = append(ref.podLabels, k+"="+v)
				}
				slices.Sort(ref.podLabels)
				return ref, problem{}
			}
		}
	}
	return ref, problem{"BackendNotFound", fmt.Sprintf("no DestinationRule has subset %q of %s", d.Subset, d.Host)}
}

// vsRule is a rule of a VirtualService with the matches it is tried with.
type vsRule struct {
	vsHTTP
	ns      string
	matches []vsCond
}

// vsCond is one match; the path is what a prefix rewrite replaces.
type vsCond struct {
	match model.Match
	path  *vsString
	fold  bool
}

// vsRules are the rules of vs for the clients of port, delegates in place.
func (b *builder) vsRules(vs *virtualService, g *gateway, port int32) []vsRule {
	var out []vsRule
	for _, h := range vs.Spec.HTTP {
		conds := vsConds(h.Match, g, port)
		if len(conds) == 0 {
			continue
		}
		if h.Delegate == nil {
			out = append(out, vsRule{h, vs.Metadata.Namespace, conds})
			continue
		}
		ns := h.Delegate.Namespace
		if ns == "" {
			ns = vs.Metadata.Namespace
		}
		for i := range b.w.virtualServices {
			d := &b.w.virtualServices[i]
			// A delegate has no hosts, and delegates no further.
			if d.Metadata.Namespace != ns || d.Metadata.Name != h.Delegate.Name || len(d.Spec.Hosts) > 0 {
				continue
			}
			for _, dh := range d.Spec.HTTP {
				if dh.Delegate != nil {
					continue
				}
				var both []vsCond
				for _, x := range conds {
					for _, y := range vsConds(dh.Match, g, port) {
						if c, ok := x.and(y); ok {
							both = append(both, c)
						}
					}
				}
				if len(both) > 0 {
					out = append(out, vsRule{dh.inherit(h), ns, both})
				}
			}
		}
	}
	return out
}

// inherit fills what a delegate's rule leaves out from the one that
// delegates to it.
func (h vsHTTP) inherit(root vsHTTP) vsHTTP {
	if h.Rewrite == nil {
		h.Rewrite = root.Rewrite
	}
	if h.Timeout == nil {
		h.Timeout = root.Timeout
	}
	if h.Retries == nil {
		h.Retries = root.Retries
	}
	if h.Fault == nil {
		h.Fault = root.Fault
	}
	if h.Mirror == nil {
		h.Mirror, h.MirrorPercent, h.MirrorPercentage = root.Mirror, root.MirrorPercent, root.MirrorPercentage
	}
	if len(h.Mirrors) == 0 {
		h.Mirrors = root.Mirrors
	}
	if h.CORS == nil {
		h.CORS = root.CORS
	}
	if h.Headers == nil {
		h.Headers = root.Headers
	}
	return h
}

// and is the match both hold for; false when no request can.
func (c vsCond) and(d vsCond) (vsCond, bool) {
	out := d
	if d.path == nil {
		out.path, out.fold, out.match.Path = c.path, c.fold, c.match.Path
	} else if c.path != nil {
		out.match.Expr = andExpr(out.match.Expr, vsTerm("request.path", *c.path, c.fold))
	}
	if m := c.match.Methods; len(m) > 0 {
		if n := out.match.Methods; len(n) > 0 && n[0] != m[0] {
			return out, false
		}
		out.match.Methods = m
	}
	out.match.Headers = slices.Concat(c.match.Headers, out.match.Headers)
	out.match.Query = slices.Concat(c.match.Query, out.match.Query)
	out.match.Expr = andExpr(c.match.Expr, out.match.Expr)
	return out, true
}

func andExpr(x, y string) string {
	if x == "" || y == "" {
		return x + y
	}
	return "(" + x + ") && (" + y + ")"
}

// vsConds are the matches that can hold for a client of port behind g.
func vsConds(ms []vsMatch, g *gateway, port int32) []vsCond {
	if len(ms) == 0 {
		ms = []vsMatch{{}}
	}
	var out []vsCond
	for _, m := range ms {
		// As in istiod a waypoint knows no labels of the source, and takes
		// sourceNamespace for its own namespace.
		if (m.Port != 0 && m.Port != port) || !inMesh(m.Gateways) || len(m.SourceLabels) > 0 ||
			(m.SourceNamespace != "" && m.SourceNamespace != g.Metadata.Namespace) {
			continue
		}
		c := vsCond{path: m.URI, fold: m.IgnoreURICase, match: model.Match{Path: vsPath(m.URI, m.IgnoreURICase)}}
		if m.Method != nil {
			if e := m.Method.Exact; e != nil {
				c.match.Methods = []string{*e}
			} else {
				c.match.Expr = vsTerm("request.method", *m.Method, false)
			}
		}
		if m.Scheme != nil {
			c.match.Expr = andExpr(c.match.Expr, vsTerm("request.scheme", *m.Scheme, false))
		}
		if m.Authority != nil {
			c.match.Headers = append(c.match.Headers, vsValue("host", *m.Authority))
		}
		claims := false
		for _, n := range sortedKeys(m.Headers) {
			claims = claims || strings.HasPrefix(n, "@")
			c.match.Headers = append(c.match.Headers, vsValue(n, m.Headers[n]))
		}
		for _, n := range sortedKeys(m.WithoutHeaders) {
			claims = claims || strings.HasPrefix(n, "@")
			h := strconv.Quote(strings.ToLower(n))
			c.match.Expr = andExpr(c.match.Expr, fmt.Sprintf("!(%s in request.headers && %s)", h, vsTerm("request.headers["+h+"]", m.WithoutHeaders[n], false)))
		}
		for _, n := range sortedKeys(m.QueryParams) {
			c.match.Query = append(c.match.Query, vsValue(n, m.QueryParams[n]))
		}
		// Routing by JWT claims ("@request.auth.claims") is for gateways.
		if !claims {
			out = append(out, c)
		}
	}
	return out
}

func sortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func vsPath(u *vsString, fold bool) model.PathMatch {
	kind := model.PathRegex
	if fold {
		kind = model.PathRegexCI
	}
	switch {
	case u == nil:
	case u.Exact != nil && fold:
		return model.PathMatch{Type: kind, Value: "^" + regexp.QuoteMeta(*u.Exact) + "$"}
	case u.Exact != nil:
		return model.PathMatch{Type: model.PathExact, Value: *u.Exact}
	case u.Prefix != nil && fold:
		return model.PathMatch{Type: kind, Value: "^" + regexp.QuoteMeta(*u.Prefix)}
	case u.Prefix != nil:
		return model.PathMatch{Type: model.PathPrefix, Value: *u.Prefix}
	case u.Regex != nil:
		return model.PathMatch{Type: model.PathRegex, Value: "^(?:" + *u.Regex + ")$"}
	}
	return model.PathMatch{Type: model.PathPrefix, Value: "/"}
}

// vsValue matches a header or query argument; an empty match is for its
// presence.
func vsValue(name string, v vsString) model.ValueMatch {
	switch {
	case v.Exact != nil:
		return model.ValueMatch{Name: name, Op: model.OpEquals, Value: *v.Exact}
	case v.Prefix != nil:
		return model.ValueMatch{Name: name, Op: model.OpPrefix, Value: *v.Prefix}
	case v.Regex != nil:
		return model.ValueMatch{Name: name, Op: model.OpRegex, Value: "^(?:" + *v.Regex + ")$"}
	}
	return model.ValueMatch{Name: name, Op: model.OpPresent}
}

// vsTerm is v as CEL.
func vsTerm(subject string, v vsString, fold bool) string {
	switch {
	case fold && v.Exact != nil:
		return regexTerm(subject, "(?i)"+regexp.QuoteMeta(*v.Exact))
	case fold && v.Prefix != nil:
		return regexTerm(subject, "(?is)"+regexp.QuoteMeta(*v.Prefix)+".*")
	case v.Exact != nil:
		return subject + " == " + strconv.Quote(*v.Exact)
	case v.Prefix != nil:
		return fmt.Sprintf("%s.startsWith(%s)", subject, strconv.Quote(*v.Prefix))
	case v.Regex != nil:
		return regexTerm(subject, *v.Regex)
	}
	return "true"
}

// virtualRoutes adds the rules of the VirtualServices for port of svc to
// its site; false when there are none. The first rule that matches a
// request is the one it gets, and without one it gets a 404.
func (b *builder) virtualRoutes(w acceptedListener, svc service, port int32) bool {
	added := 0
	for _, vs := range b.virtualServices(w.gw, svc) {
		source := "VirtualService/" + vs.Metadata.key()
		for _, r := range b.vsRules(vs, w.gw, port) {
			for _, c := range r.matches {
				spec, p := b.vsSpec(vs, r, c, port, source)
				if !p.ok() {
					b.warn(vs, p)
				}
				s := b.meshSite(w.l, meshPort{svc: svc, port: port})
				key := fmt.Sprintf("%s/%d", source, added)
				if !b.route(s, c.match, spec, exactRank-added, key, source) {
					b.warn(vs, problem{"UnsupportedValue", "a rule cannot be converted; its requests get a 500"})
					b.route(s, c.match, b.unavailable(model.RouteSpec{}), exactRank-added, key, source)
				}
				added++
			}
		}
	}
	return added > 0
}

// vsSpec is the route of rule r for the requests of c.
func (b *builder) vsSpec(vs *virtualService, r vsRule, c vsCond, port int32, source string) (model.RouteSpec, problem) {
	fail := func(format string, a ...any) (model.RouteSpec, problem) {
		return b.unavailable(model.RouteSpec{}), problem{"UnsupportedValue", fmt.Sprintf(format, a...)}
	}
	var rule httpRouteRule
	rule.Filters = r.Headers.filters()
	if d := r.CORS; d != nil {
		f := httpFilter{Type: "CORS"}
		origins := slices.Clone(d.AllowOrigin)
		for _, o := range d.AllowOrigins {
			if o.Exact == nil {
				return fail("corsPolicy takes exact allowOrigins only")
			}
			origins = append(origins, *o.Exact)
		}
		age := time.Duration(0)
		if d.MaxAge != nil {
			age, _ = time.ParseDuration(*d.MaxAge)
		}
		f.CORS = &corsFilter{AllowOrigins: origins, AllowMethods: d.AllowMethods, AllowHeaders: d.AllowHeaders, ExposeHeaders: d.ExposeHeaders, AllowCredentials: d.AllowCredentials, MaxAge: int32(age.Seconds())}
		rule.Filters = append(rule.Filters, f)
	}
	var spec model.RouteSpec
	var p problem
	switch {
	case r.Redirect != nil:
		d := r.Redirect
		code := d.RedirectCode
		if code == 0 {
			code = 301
		}
		scheme, host := "$scheme", "$http_host"
		if d.Scheme != "" {
			scheme = d.Scheme
		}
		to := d.Port
		if d.DerivePort == "FROM_REQUEST_PORT" {
			to = port
		}
		if d.Scheme != "" || to != 0 {
			host = "$host"
		}
		if d.Authority != "" {
			host = d.Authority
		}
		if to != 0 && !(to == 80 && d.Scheme != "https") && !(to == 443 && d.Scheme == "https") {
			host += ":" + strconv.Itoa(int(to))
		}
		if strings.Contains(d.URI+d.PrefixRewrite+d.Authority, "$") {
			return fail("a redirect cannot have $")
		}
		base := scheme + "://" + host
		if spec, p = b.ruleSpec(vs.Metadata, "VirtualService", rule, 0, source); !p.ok() && p.reason != "" {
			return b.unavailable(spec), p
		}
		text := base + "$request_uri"
		if d.URI != "" {
			text = base + d.URI
			if !strings.Contains(d.URI, "?") {
				text += "$is_args$args"
			}
		}
		if d.PrefixRewrite != "" {
			flag := map[int]model.RewriteFlag{301: model.RewritePermanent, 302: model.RewriteRedirect}[code]
			if flag == "" {
				return fail("prefixRewrite needs redirectCode 301 or 302")
			}
			spec.Rewrite = []model.Rewrite{c.rewrite(base+d.PrefixRewrite, flag)}
		}
		spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: uint32(code), Text: text}}
		return spec, problem{}
	case r.DirectResponse != nil:
		d := r.DirectResponse
		body := ""
		if d.Body != nil {
			body = d.Body.String
			if d.Body.Bytes != "" {
				raw, err := base64.StdEncoding.DecodeString(d.Body.Bytes)
				if err != nil {
					return fail("directResponse body: %s", err)
				}
				body = string(raw)
			}
		}
		if strings.Contains(body, "$") {
			return fail("a directResponse body cannot have $")
		}
		if spec, p = b.ruleSpec(vs.Metadata, "VirtualService", rule, 0, source); !p.ok() {
			return b.unavailable(spec), p
		}
		spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: uint32(d.Status), Text: body}}
	default:
		for _, d := range r.Route {
			ref, p := b.destination(d.Destination, r.ns, port)
			if !p.ok() {
				return b.unavailable(spec), p
			}
			weight := d.Weight
			if len(r.Route) == 1 {
				weight = 1
			}
			ref.Weight = &weight
			rule.BackendRefs = append(rule.BackendRefs, httpBackendRef{backendRef: ref, Filters: d.Headers.filters()})
		}
		mirror := func(d vsDestination, percent float64) problem {
			ref, p := b.destination(d, r.ns, port)
			if p.ok() {
				rule.Filters = append(rule.Filters, mirrorFilter(ref, percent))
			}
			return p
		}
		if d := r.Mirror; d != nil {
			percent := 100.0
			if r.MirrorPercentage != nil {
				percent = r.MirrorPercentage.Value
			} else if r.MirrorPercent != nil {
				percent = *r.MirrorPercent
			}
			if p := mirror(*d, percent); !p.ok() {
				return b.unavailable(spec), p
			}
		}
		for _, m := range r.Mirrors {
			percent := 100.0
			if m.Percentage != nil {
				percent = m.Percentage.Value
			}
			if m.Destination == nil {
				continue
			}
			if p := mirror(*m.Destination, percent); !p.ok() {
				return b.unavailable(spec), p
			}
		}
		if rw := r.Rewrite; rw != nil && rw.Authority != "" {
			rule.Filters = append(rule.Filters, (&vsHeaders{Request: &vsHeaderOps{Set: map[string]string{"Host": rw.Authority}}}).filters()...)
		}
		if spec, p = b.ruleSpec(vs.Metadata, "VirtualService", rule, 0, source); !p.ok() {
			return b.unavailable(spec), p
		}
		if p := r.options(b, &spec); !p.ok() {
			return b.unavailable(spec), p
		}
		if rw := r.Rewrite; rw != nil {
			switch {
			case strings.Contains(rw.URI, "$"):
				return fail("a rewrite cannot have $")
			case rw.Regex != nil:
				step, p := regexRewrite(rw.Regex.Match, rw.Regex.Rewrite)
				if !p.ok() {
					return b.unavailable(spec), p
				}
				spec.Rewrite = append(spec.Rewrite, step)
			case rw.URI != "":
				spec.Rewrite = append(spec.Rewrite, c.rewrite(rw.URI, model.RewriteBreak))
			}
		}
	}
	if p := r.fault(b, &spec); !p.ok() {
		return b.unavailable(spec), p
	}
	return spec, problem{}
}

// mirrorFilter copies percent of the requests to ref.
func mirrorFilter(ref backendRef, percent float64) httpFilter {
	of := int32(10000)
	return httpFilter{Type: "RequestMirror", RequestMirror: &requestMirror{BackendRef: ref, Fraction: &mirrorFraction{Numerator: int32(percent * 100), Denominator: &of}}}
}

// warn keeps a problem of a VirtualService for its Event.
func (b *builder) warn(vs *virtualService, p problem) {
	key := vs.Metadata.key()
	if !strings.Contains(b.vsProblems[key], p.message) {
		b.vsProblems[key] = strings.Trim(b.vsProblems[key]+"; "+p.message, "; ")
	}
}

// virtualStream is where the VirtualServices send the connections to a port
// of svc that is not HTTP; false when none says.
func (b *builder) virtualStream(g *gateway, svc service, port int32) (backend, string, bool) {
	for _, vs := range b.virtualServices(g, svc) {
		for _, r := range vs.Spec.TCP {
			if len(r.Match) > 0 && !slices.ContainsFunc(r.Match, func(m vsL4Match) bool {
				return (m.Port == 0 || m.Port == port) && inMesh(m.Gateways) && len(m.SourceLabels) == 0
			}) {
				continue
			}
			source := "VirtualService/" + vs.Metadata.key()
			to := r.Route
			if len(to) > 1 {
				to = slices.DeleteFunc(slices.Clone(to), func(d vsRoute) bool { return d.Weight == 0 })
			}
			if len(to) != 1 {
				b.warn(vs, problem{"UnsupportedValue", "a tcp rule takes one destination; its connections are closed"})
				return backend{invalid: true}, source, true
			}
			ref, p := b.destination(to[0].Destination, vs.Metadata.Namespace, port)
			var be backend
			if p.ok() {
				be, p = b.backend(vs.Metadata, "VirtualService", ref)
			}
			if !p.ok() {
				b.warn(vs, p)
				be.invalid = true
			}
			be.weight = 1
			return be, source, true
		}
	}
	return backend{}, "", false
}

// rewrite replaces what c matched of the path, its prefix or all of it.
func (c vsCond) rewrite(to string, flag model.RewriteFlag) model.Rewrite {
	prefix := "/"
	switch {
	case c.path == nil:
	case c.path.Prefix != nil:
		prefix = *c.path.Prefix
	default:
		return model.Rewrite{Regex: "^.*$", Replacement: to, Flag: flag}
	}
	re := regexp.QuoteMeta(prefix)
	if c.fold {
		re = "(?i:" + re + ")"
	}
	return model.Rewrite{Regex: "^" + re + "(.*)$", Replacement: to + "$1", Flag: flag}
}

var backref = regexp.MustCompile(`\\([0-9])`)

// regexRewrite replaces the first match of re in the path; \1 is a group.
func regexRewrite(re, to string) (model.Rewrite, problem) {
	c, err := regexp.Compile(re)
	if err != nil {
		return model.Rewrite{}, problem{"UnsupportedValue", "uriRegexRewrite: " + err.Error()}
	}
	// Group 1 is what comes before the match, 2 the match itself.
	last := c.NumSubexp() + 3
	if last > 9 || strings.Contains(to, "$") {
		return model.Rewrite{}, problem{"UnsupportedValue", "uriRegexRewrite takes at most 6 groups and no $"}
	}
	to = backref.ReplaceAllStringFunc(to, func(m string) string { return "$" + strconv.Itoa(int(m[1]-'0')+2) })
	return model.Rewrite{Regex: "^(.*?)(" + re + ")(.*)$", Replacement: "$1" + to + "$" + strconv.Itoa(last), Flag: model.RewriteBreak}, problem{}
}

// options sets the timeouts and retries of the rule on every action of
// spec, those of weighted destinations included.
func (r vsRule) options(b *builder, spec *model.RouteSpec) problem {
	var t model.ProxyTimeouts
	var retry *model.Retry
	var p problem
	if t.Request, p = gatewayDuration(r.Timeout); !p.ok() {
		return p
	}
	if x := r.Retries; x != nil {
		if t.Response, p = gatewayDuration(x.PerTryTimeout); !p.ok() {
			return p
		}
		n := max(x.Attempts, 0)
		if retry, p = gatewayRetry(&httpRouteRetry{Attempts: &n, Backoff: x.Backoff, Codes: retryCodes(x.RetryOn)}); !p.ok() {
			return p
		}
	}
	set := func(a *model.Action) {
		for _, pa := range []*model.ProxyAction{a.Proxy, grpcProxy(a)} {
			if pa != nil {
				pa.Timeouts, pa.Retry = t, retry
			}
		}
	}
	set(&spec.Action)
	for _, rw := range spec.Rewrite {
		if rw.If != nil {
			if br, ok := b.pending[rw.If.Route]; ok {
				set(&br.Action)
			}
		}
	}
	return problem{}
}

func grpcProxy(a *model.Action) *model.ProxyAction {
	if a.Grpc == nil {
		return nil
	}
	return &a.Grpc.ProxyAction
}

// retryCodes are the statuses among Envoy's retry_on that can be retried;
// connection errors always are.
func retryCodes(on string) []int {
	var out []int
	for _, c := range strings.Split(on, ",") {
		switch c = strings.TrimSpace(c); c {
		case "5xx":
			out = append(out, 500, 502, 503, 504)
		case "gateway-error":
			out = append(out, 502, 503, 504)
		default:
			if _, ok := model.RetryConditions["http_"+c]; ok {
				n, _ := strconv.Atoi(c)
				out = append(out, n)
			}
		}
	}
	return out
}

// fault sets the faults of the rule on spec, and on the routes of weighted
// destinations: the proxy takes those of the route that answers.
func (r vsRule) fault(b *builder, spec *model.RouteSpec) problem {
	if r.Fault == nil {
		return problem{}
	}
	var f model.Fault
	percent := func(v float64) string { return strconv.FormatFloat(min(v, 100), 'f', 2, 64) + "%" }
	if d := r.Fault.Delay; d != nil {
		v := float64(d.Percent)
		if d.Percentage != nil {
			v = d.Percentage.Value
		}
		if d.FixedDelay == "" {
			return problem{"UnsupportedValue", "fault delay needs fixedDelay"}
		}
		if v > 0 {
			f.Delay = &model.FaultDelay{Duration: d.FixedDelay, Percent: percent(v)}
		}
	}
	// Without a percentage istiod aborts nothing.
	if a := r.Fault.Abort; a != nil && a.Percentage != nil && a.Percentage.Value > 0 {
		if a.HTTPStatus < 400 || a.HTTPStatus > 599 {
			return problem{"UnsupportedValue", "fault abort needs an httpStatus of 400 to 599"}
		}
		f.Abort = &model.FaultAbort{Status: a.HTTPStatus, Percent: percent(a.Percentage.Value)}
	}
	if f.Delay != nil || f.Abort != nil {
		spec.Fault = &f
		for _, rw := range spec.Rewrite {
			if rw.If == nil {
				continue
			}
			if br, ok := b.pending[rw.If.Route]; ok {
				br.Fault = &f
				b.pending[rw.If.Route] = br
			}
		}
	}
	return problem{}
}

// filters are h as the filters of an HTTPRoute.
func (h *vsHeaders) filters() []httpFilter {
	if h == nil {
		return nil
	}
	ops := func(o *vsHeaderOps) *headerModifier {
		m := &headerModifier{Remove: o.Remove}
		for _, k := range sortedKeys(o.Set) {
			name := k
			if strings.EqualFold(k, "host") || k == ":authority" {
				name = "Host"
			}
			m.Set = append(m.Set, nameValue{name, o.Set[k]})
		}
		for _, k := range sortedKeys(o.Add) {
			m.Add = append(m.Add, nameValue{k, o.Add[k]})
		}
		return m
	}
	var out []httpFilter
	if h.Request != nil {
		out = append(out, httpFilter{Type: "RequestHeaderModifier", RequestHeaderModifier: ops(h.Request)})
	}
	if h.Response != nil {
		out = append(out, httpFilter{Type: "ResponseHeaderModifier", ResponseHeaderModifier: ops(h.Response)})
	}
	return out
}
