package kube

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/model"
)

// authorizationPoliciesPath lists Istio's AuthorizationPolicies, which a
// waypoint enforces.
const authorizationPoliciesPath = "/apis/security.istio.io/v1/authorizationpolicies"

// istioRootNamespace is where policies for every waypoint are.
const istioRootNamespace = "istio-system"

type authorizationPolicy struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		TargetRef  *istioTargetRef  `json:"targetRef,omitempty"`
		TargetRefs []istioTargetRef `json:"targetRefs,omitempty"`
		Action     string           `json:"action,omitempty"`
		Rules      []authzRule      `json:"rules,omitempty"`
	} `json:"spec"`
}

type istioTargetRef struct {
	Group     string `json:"group,omitempty"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

type authzRule struct {
	From []struct {
		Source authzSource `json:"source"`
	} `json:"from,omitempty"`
	To []struct {
		Operation authzOperation `json:"operation"`
	} `json:"to,omitempty"`
	When []struct {
		Key       string   `json:"key"`
		Values    []string `json:"values,omitempty"`
		NotValues []string `json:"notValues,omitempty"`
	} `json:"when,omitempty"`
}

type authzSource struct {
	Principals           []string `json:"principals,omitempty"`
	NotPrincipals        []string `json:"notPrincipals,omitempty"`
	RequestPrincipals    []string `json:"requestPrincipals,omitempty"`
	NotRequestPrincipals []string `json:"notRequestPrincipals,omitempty"`
	Namespaces           []string `json:"namespaces,omitempty"`
	NotNamespaces        []string `json:"notNamespaces,omitempty"`
	ServiceAccounts      []string `json:"serviceAccounts,omitempty"`
	NotServiceAccounts   []string `json:"notServiceAccounts,omitempty"`
	TrustDomains         []string `json:"trustDomains,omitempty"`
	NotTrustDomains      []string `json:"notTrustDomains,omitempty"`
	IPBlocks             []string `json:"ipBlocks,omitempty"`
	NotIPBlocks          []string `json:"notIpBlocks,omitempty"`
	RemoteIPBlocks       []string `json:"remoteIpBlocks,omitempty"`
	NotRemoteIPBlocks    []string `json:"notRemoteIpBlocks,omitempty"`
}

type authzOperation struct {
	Hosts      []string `json:"hosts,omitempty"`
	NotHosts   []string `json:"notHosts,omitempty"`
	Ports      []string `json:"ports,omitempty"`
	NotPorts   []string `json:"notPorts,omitempty"`
	Methods    []string `json:"methods,omitempty"`
	NotMethods []string `json:"notMethods,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	NotPaths   []string `json:"notPaths,omitempty"`
}

// targets reports whether refs attach a policy of namespace ns to waypoint
// g or to svc behind it. As in istiod, a waypoint takes no policy without a
// targetRef: ztunnel enforces those.
func (b *builder) targets(ns string, ref *istioTargetRef, refs []istioTargetRef, g *gateway, svc service) bool {
	if len(refs) == 0 && ref != nil {
		refs = []istioTargetRef{*ref}
	}
	return slices.ContainsFunc(refs, func(r istioTargetRef) bool {
		if r.Namespace != "" && r.Namespace != ns {
			return false
		}
		switch {
		case r.Kind == "Service" && (r.Group == "" || r.Group == "core"):
			return svc.Metadata.Namespace == ns && svc.Metadata.Name == r.Name
		case r.Kind == "ServiceEntry" && r.Group == istioNetworking:
			return svc.entry != nil && svc.Metadata.Namespace == ns && svc.entry.name == r.Name
		case r.Kind == "Gateway" && r.Group == "gateway.networking.k8s.io":
			return g.Metadata.Namespace == ns && g.Metadata.Name == r.Name
		case r.Kind == "GatewayClass" && r.Group == "gateway.networking.k8s.io":
			return ns == istioRootNamespace && (r.Name == g.Spec.GatewayClassName || r.Name == "istio-waypoint")
		}
		return false
	})
}

// authorization is what the AuthorizationPolicies for svc behind g let pass;
// nil when there are none. tcp leaves out what only HTTP has.
func (b *builder) authorization(g *gateway, svc service, tcp bool) *model.AuthorizationPolicy {
	var out model.AuthorizationPolicy
	allows := false
	domains := append([]string{cmp.Or(b.w.mesh.TrustDomain, "cluster.local")}, b.w.mesh.TrustDomainAliases...)
	for _, p := range b.w.authorization {
		if !b.targets(p.Metadata.Namespace, p.Spec.TargetRef, p.Spec.TargetRefs, g, svc) {
			continue
		}
		switch p.Spec.Action {
		case "", "ALLOW":
			allows = true
			for _, r := range p.Spec.Rules {
				if e, ok := (authzTerms{ns: p.Metadata.Namespace, domains: domains, tcp: tcp, strict: true}).rule(r); ok {
					out.Allow = append(out.Allow, e)
				}
			}
		case "AUDIT":
		default:
			// DENY; and CUSTOM, whose provider is in istiod's own
			// configuration: Istio too denies when it does not know one.
			for _, r := range p.Spec.Rules {
				if e, ok := (authzTerms{ns: p.Metadata.Namespace, domains: domains, tcp: tcp}).rule(r); ok {
					out.Deny = append(out.Deny, e)
				}
			}
		}
	}
	// ALLOW policies none of whose rules can hold let nothing pass.
	if allows && len(out.Allow) == 0 {
		out.Allow = []string{"false"}
	}
	if len(out.Allow) == 0 && len(out.Deny) == 0 {
		return nil
	}
	return &out
}

// authzTerms writes the rules of a policy of namespace ns as CEL. A
// condition that cannot be written drops the whole rule when strict (ALLOW:
// less is allowed) and only itself otherwise (DENY: more is denied), as
// istiod does.
type authzTerms struct {
	ns string
	// domains are the mesh's trust domain and its aliases.
	domains []string
	tcp     bool
	strict  bool
}

// term writes that one value holds; "" when it cannot.
type term func(value string) string

func (t authzTerms) rule(r authzRule) (string, bool) {
	all := []string{}
	ok := true
	add := func(to *[]string, f term, values, notValues []string) {
		any := func(vs []string) string {
			var or []string
			for _, v := range vs {
				if e := f(v); e != "" {
					or = append(or, e)
				} else if t.strict {
					ok = false
				}
			}
			if len(or) == 0 {
				return ""
			}
			return "(" + strings.Join(or, " || ") + ")"
		}
		if e := any(values); e != "" {
			*to = append(*to, e)
		}
		if e := any(notValues); e != "" {
			*to = append(*to, "!"+e)
		}
	}
	// One of several alternatives, each a conjunction.
	alternatives := func(n int, each func(i int, to *[]string)) {
		if n == 0 {
			return
		}
		var or []string
		for i := range n {
			var and []string
			each(i, &and)
			if len(and) == 0 {
				and = []string{"true"}
			}
			or = append(or, "("+strings.Join(and, " && ")+")")
		}
		all = append(all, "("+strings.Join(or, " || ")+")")
	}
	alternatives(len(r.From), func(i int, to *[]string) {
		s := r.From[i].Source
		add(to, t.principal, s.Principals, s.NotPrincipals)
		add(to, t.http(requestPrincipalTerm), s.RequestPrincipals, s.NotRequestPrincipals)
		add(to, namespaceTerm, s.Namespaces, s.NotNamespaces)
		add(to, t.serviceAccount, s.ServiceAccounts, s.NotServiceAccounts)
		add(to, t.trustDomain, s.TrustDomains, s.NotTrustDomains)
		add(to, ipTerm("auth.source_ip"), s.IPBlocks, s.NotIPBlocks)
		add(to, ipTerm("request.remote_addr"), s.RemoteIPBlocks, s.NotRemoteIPBlocks)
	})
	alternatives(len(r.To), func(i int, to *[]string) {
		o := r.To[i].Operation
		add(to, t.http(hostTerm), o.Hosts, o.NotHosts)
		add(to, portTerm, o.Ports, o.NotPorts)
		add(to, t.http(matchTerm("request.method")), o.Methods, o.NotMethods)
		add(to, t.http(pathTerm), o.Paths, o.NotPaths)
	})
	for _, w := range r.When {
		f := t.condition(w.Key)
		if f == nil {
			// An unknown attribute drops the rule of either kind in
			// istiod; for DENY it is safer to ignore the condition.
			f = func(string) string { return "" }
		}
		add(&all, f, w.Values, w.NotValues)
	}
	if !ok {
		return "", false
	}
	if len(all) == 0 {
		return "true", true
	}
	return strings.Join(all, " && "), true
}

// http leaves f out for a TCP port.
func (t authzTerms) http(f term) term {
	if t.tcp {
		return func(string) string { return "" }
	}
	return f
}

func (t authzTerms) condition(key string) term {
	name, arg, _ := strings.Cut(key, "[")
	arg = strings.TrimSuffix(arg, "]")
	switch name {
	case "request.headers":
		if strings.EqualFold(arg, "host") || arg == ":authority" {
			return t.http(hostTerm)
		}
		if arg == ":method" {
			return t.http(matchTerm("request.method"))
		}
		h := strconv.Quote(strings.ToLower(arg))
		return t.http(func(v string) string {
			return fmt.Sprintf("(%s in request.headers && %s)", h, matchTerm("request.headers["+h+"]")(v))
		})
	case "source.ip":
		return ipTerm("auth.source_ip")
	case "remote.ip":
		return ipTerm("request.remote_addr")
	case "source.namespace":
		return namespaceTerm
	case "source.principal":
		return t.principal
	case "source.serviceAccount":
		return t.serviceAccount
	case "source.trustDomain":
		return t.trustDomain
	case "request.auth.principal":
		return t.http(requestPrincipalTerm)
	case "request.auth.audiences":
		return t.http(claimTerm("aud"))
	case "request.auth.presenter":
		return t.http(claimTerm("azp"))
	case "request.auth.claims":
		return t.http(claimTerm(strings.Split(arg, "][")...))
	case "destination.ip":
		return ipTerm("auth.destination_ip")
	case "destination.port":
		return portTerm
	case "connection.sni":
		return matchTerm("auth.server_name")
	}
	return nil
}

// matchTerm is Istio's match of a string: exact, "prefix*", "*suffix" or
// "*" for any that is not empty.
func matchTerm(subject string) term {
	return func(v string) string {
		switch {
		case v == "*":
			return subject + ` != ""`
		case strings.HasPrefix(v, "*"):
			return fmt.Sprintf("%s.endsWith(%s)", subject, strconv.Quote(v[1:]))
		case strings.HasSuffix(v, "*"):
			return fmt.Sprintf("%s.startsWith(%s)", subject, strconv.Quote(v[:len(v)-1]))
		}
		return subject + " == " + strconv.Quote(v)
	}
}

// regexTerm has all of subject match re.
func regexTerm(subject, re string) string {
	return fmt.Sprintf("%s.matches(%s)", subject, strconv.Quote("^(?:"+re+")$"))
}

// principal matches v in each of the mesh's trust domains when it names one of
// them, or cluster.local, which stands for them all.
func (t authzTerms) principal(v string) string {
	domain, rest, _ := strings.Cut(v, "/")
	if strings.Count(v, "/") != 4 || domain == "*" || domain != "cluster.local" && !slices.ContainsFunc(t.domains, func(d string) bool {
		return globs(d, domain) || globs(domain, d)
	}) {
		return principalTerm(v)
	}
	var or []string
	for _, d := range t.domains {
		p := d + "/" + rest
		if strings.HasPrefix(domain, "*") && globs(domain, d) {
			p = v
		}
		if e := principalTerm(p); !slices.Contains(or, e) {
			or = append(or, e)
		}
	}
	return anyOf(or)
}

// trustDomain matches all of the mesh's trust domains when v is one.
func (t authzTerms) trustDomain(v string) string {
	if !slices.Contains(t.domains, v) {
		return trustDomainTerm(v)
	}
	var or []string
	for _, d := range t.domains {
		or = append(or, trustDomainTerm(d))
	}
	return anyOf(or)
}

func anyOf(or []string) string {
	if len(or) == 1 {
		return or[0]
	}
	return "(" + strings.Join(or, " || ") + ")"
}

// globs reports whether v is pattern, which may have a "*" at either end.
func globs(pattern, v string) bool {
	if p, ok := strings.CutPrefix(pattern, "*"); ok && strings.HasSuffix(v, p) {
		return true
	}
	p, ok := strings.CutSuffix(pattern, "*")
	return pattern == v || ok && strings.HasPrefix(v, p)
}

func principalTerm(v string) string {
	if !strings.HasPrefix(v, "*") {
		v = "spiffe://" + v
	}
	return matchTerm("auth.principal")(v)
}

func namespaceTerm(v string) string {
	return regexTerm("auth.principal", ".*/ns/"+globRE(v, ".*")+"/.*")
}

func trustDomainTerm(v string) string {
	if v == "*" {
		return `auth.principal != ""`
	}
	return regexTerm("auth.principal", "spiffe://"+globRE(v, "[^/]*")+"/.*")
}

// globRE is v as a regex, with star for each "*".
func globRE(v, star string) string {
	parts := strings.Split(v, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return strings.Join(parts, star)
}

// serviceAccount takes "name", of the policy's namespace, or
// "namespace/name".
func (t authzTerms) serviceAccount(v string) string {
	ns, sa, ok := strings.Cut(v, "/")
	if !ok {
		ns, sa = t.ns, v
	}
	return regexTerm("auth.principal", fmt.Sprintf("spiffe://.+/ns/%s/(?:.+/|)sa/%s(?:/.+)?", regexp.QuoteMeta(ns), regexp.QuoteMeta(sa)))
}

func ipTerm(subject string) term {
	return func(v string) string {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			a, err := netip.ParseAddr(v)
			if err != nil {
				return ""
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		return fmt.Sprintf(`(%s != "" && cidr(%q).containsIP(ip(%s)))`, subject, p.Masked().String(), subject)
	}
}

func portTerm(v string) string {
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("auth.destination_port == %d", n)
}

// hostTerm compares the Host as sent, port included, whatever its case.
func hostTerm(v string) string {
	const host = `request.headers["host"]`
	switch {
	case v == "*":
		return `("host" in request.headers)`
	case strings.HasPrefix(v, "*"):
		return fmt.Sprintf(`("host" in request.headers && %s)`, regexTerm(host, "(?is).*"+regexp.QuoteMeta(v[1:])))
	case strings.HasSuffix(v, "*"):
		return fmt.Sprintf(`("host" in request.headers && %s)`, regexTerm(host, "(?is)"+regexp.QuoteMeta(v[:len(v)-1])+".*"))
	}
	return fmt.Sprintf(`("host" in request.headers && %s)`, regexTerm(host, "(?i)"+regexp.QuoteMeta(v)))
}

// pathTerm takes "{*}" for one segment and "{**}" for any number too.
func pathTerm(v string) string {
	if !strings.Contains(v, "{*}") && !strings.Contains(v, "{**}") {
		return matchTerm("auth.request_path")(v)
	}
	re := strings.NewReplacer(`\{\*\}`, "[^/]+", `\{\*\*\}`, ".*").Replace(regexp.QuoteMeta(v))
	return regexTerm("auth.request_path", re)
}

// claimTerm matches a claim of the request's token, a string or a list of
// them, at the path names.
func claimTerm(names ...string) term {
	at, has := "auth.claims", []string{}
	for _, n := range names {
		q := strconv.Quote(n)
		has = append(has, q+" in "+at)
		at += "[" + q + "]"
	}
	return func(v string) string {
		return fmt.Sprintf("(%s && (type(%s) == list ? %s.exists(c, %s) : %s))",
			strings.Join(has, " && "), at, at, matchTerm("string(c)")(v), matchTerm("string("+at+")")(v))
	}
}

// requestPrincipalTerm matches "<iss>/<sub>" of the request's token.
func requestPrincipalTerm(v string) string {
	iss, sub := v, ""
	i := strings.LastIndex(v, "/")
	if i >= 0 {
		iss, sub = v[:i], v[i+1:]
	}
	switch {
	case v == "*":
		iss, sub = "*", "*"
	case i < 0 && strings.HasPrefix(v, "*"):
		iss, sub = "*", v
	case i < 0 && strings.HasSuffix(v, "*"):
		sub = "*"
	}
	return "(" + claimTerm("iss")(iss) + " && " + claimTerm("sub")(sub) + ")"
}
