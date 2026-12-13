package caddy

import (
	"fmt"
	"maps"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// Convert turns a parsed Caddyfile into resources with fresh IDs. The
// report classifies every directive; Unsupported entries mean the
// conversion is partial.
//
// Caddy behaviors carried over by default: every site gets automatic HTTPS
// (an ACME certificate for its names, HTTP redirected to HTTPS), and
// reverse_proxy passes the client's Host and sets X-Forwarded-For,
// X-Forwarded-Proto and X-Forwarded-Host.
//
// env holds the values of Caddy's {env.NAME} and {$NAME} placeholders,
// such as a DNS provider token.
func Convert(tree []*Directive, files Files, env map[string]string) (model.Config, importer.Report) {
	c := &converter{
		env:       env,
		files:     files,
		names:     importer.Names{},
		listeners: map[string]*model.Listener{},
		upstreams: map[string]string{},
		policies:  map[string]string{},
		snippets:  map[string]*Directive{},
		named:     map[string]*Directive{},
	}
	c.report.Counts = map[importer.Class]int{}
	var sites []*Directive
	for _, d := range tree {
		switch {
		case d.Name == "":
			c.global(d)
		case strings.HasPrefix(d.Name, "(") && strings.HasSuffix(d.Name, ")"):
			c.snippets[strings.TrimSuffix(strings.TrimPrefix(d.Name, "("), ")")] = d
		case d.Name == "import":
			// A top-level import brings in site blocks or snippets.
			for _, e := range c.expand(d) {
				if strings.HasPrefix(e.Name, "(") {
					c.snippets[strings.Trim(e.Name, "()")] = e
				} else {
					sites = append(sites, e)
				}
			}
		default:
			sites = append(sites, d)
		}
	}
	// A Caddyfile without braces is one site: its first line is the
	// address and the rest its directives.
	if len(sites) > 0 && !sites[0].IsBlock && looksLikeAddress(sites[0].Name) && len(tree) > 1 && !slices.ContainsFunc(sites[1:], func(d *Directive) bool { return d.IsBlock && looksLikeAddress(d.Name) }) {
		first := sites[0]
		first.Block, first.IsBlock = sites[1:], true
		sites = sites[:1]
	}
	for _, d := range sites {
		c.site(d)
	}
	c.finish()
	return c.cfg, c.report
}

type converter struct {
	env    map[string]string
	files  Files
	cfg    model.Config
	report importer.Report
	names  importer.Names
	// Global options.
	email     string
	httpPort  string
	httpsPort string
	autoHTTPS string
	// Listener address to listener.
	listeners map[string]*model.Listener
	// Upstream key (targets and TLS) to ID.
	upstreams map[string]string
	// Policy key to ID, one policy per identical spec.
	policies map[string]string
	snippets map[string]*Directive
	// Named matchers of the site being converted.
	named map[string]*Directive
	// ACME certificate per sorted domain list.
	acme []*model.Certificate
	// Sites served on the HTTPS listener, to make one ACME certificate
	// cover their names.
	httpsSites []*httpsSite
	// The first imported nesting, to stop import cycles.
	importing []string
}

type httpsSite struct {
	d     *Directive
	site  *model.Site
	names []string
	// A tls block's settings: the DNS provider token and an uploaded
	// certificate; "internal" leaves the site without a certificate.
	dns  *model.ACMEDNS
	cert string
	// No certificate is made: internal, or a DNS challenge without a token.
	internal bool
}

// expandEnv replaces {env.NAME} and {$NAME[:default]} with values from
// env; missing names the first placeholder without a value.
func (c *converter) expandEnv(s string) (string, string) {
	missing := ""
	out := envRE.ReplaceAllStringFunc(s, func(p string) string {
		m := envRE.FindStringSubmatch(p)
		name := m[1] + m[2]
		if v, ok := c.env[name]; ok {
			return v
		}
		if m[3] != "" {
			return m[3][1:]
		}
		if missing == "" {
			missing = name
		}
		return ""
	})
	return out, missing
}

var envRE = regexp.MustCompile(`\{env\.([A-Za-z_][A-Za-z0-9_]*)\}|\{\$([A-Za-z_][A-Za-z0-9_]*)(:[^}]*)?\}`)

func (c *converter) note(d *Directive, class importer.Class, note string) {
	c.report.Add(importer.Entry{File: d.File, Line: d.Line, Directive: d.Name, Class: class, Note: note})
}

func (c *converter) skipAll(ds []*Directive, class importer.Class, note string) {
	for _, d := range ds {
		c.note(d, class, note)
		c.skipAll(d.Block, class, note)
	}
}

func meta(k model.Kind, name string) model.Meta {
	return model.Meta{ID: k.NewID(), Name: name}
}

func (c *converter) global(d *Directive) {
	c.note(d, importer.Converted, "")
	for _, e := range d.Block {
		switch e.Name {
		case "email":
			c.email = first(e.Args)
			c.note(e, importer.Replaced, "set PROXELO_ACME_EMAIL (--acme-email) on the control plane")
		case "http_port":
			c.httpPort = first(e.Args)
			c.note(e, importer.Converted, "")
		case "https_port":
			c.httpsPort = first(e.Args)
			c.note(e, importer.Converted, "")
		case "auto_https":
			c.autoHTTPS = first(e.Args)
			switch c.autoHTTPS {
			case "off", "disable_redirects", "disable_certs", "ignore_loaded_certs":
				c.note(e, importer.Converted, "")
			default:
				c.note(e, importer.Unsupported, "")
			}
		case "order":
			c.note(e, importer.Replaced, "directives run in Proxelo's fixed order")
		case "admin", "debug", "grace_period", "shutdown_delay", "storage", "storage_clean_interval", "persist_config", "log", "servers", "renew_interval", "ocsp_interval", "skip_install_trust", "local_certs", "pki", "default_bind", "default_sni", "fallback_sni":
			c.note(e, importer.Replaced, "Proxelo's control plane manages this itself")
			c.skipAll(e.Block, importer.Replaced, "Proxelo's control plane manages this itself")
		case "acme_dns":
			c.note(e, importer.ConvertedWithNote, "certificates get the provider; set its token on each certificate")
		case "acme_ca", "acme_ca_root", "acme_eab", "cert_issuer", "on_demand_tls", "key_type", "preferred_chains":
			c.note(e, importer.Replaced, "the control plane issues from its --acme-directory")
			c.skipAll(e.Block, importer.Replaced, "the control plane issues from its --acme-directory")
		default:
			c.note(e, importer.Unsupported, "")
			c.skipAll(e.Block, importer.Unsupported, "")
		}
	}
}

// expand resolves an import directive: a snippet, or files by path or
// glob, relative to the importing file. args fill {args[N]}.
func (c *converter) expand(d *Directive) []*Directive {
	name := first(d.Args)
	args := d.Args[min(1, len(d.Args)):]
	if s, ok := c.snippets[name]; ok {
		c.note(d, importer.Converted, "")
		return substitute(s.Block, args)
	}
	pattern := name
	if !path.IsAbs(pattern) {
		pattern = path.Join(path.Dir(d.File), pattern)
	}
	var matched []string
	for p := range c.files {
		if ok, _ := path.Match(pattern, p); ok {
			matched = append(matched, p)
		}
	}
	slices.Sort(matched)
	if len(matched) == 0 {
		if strings.ContainsAny(pattern, "*?[") {
			c.note(d, importer.Converted, "the pattern matches no file")
		} else {
			c.note(d, importer.Unsupported, "no snippet or file "+name+" in the upload")
		}
		return nil
	}
	var out []*Directive
	for _, p := range matched {
		if slices.Contains(c.importing, p) {
			c.note(d, importer.Unsupported, "import cycle through "+p)
			continue
		}
		tree, err := Parse(p, c.files[p])
		if err != nil {
			c.note(d, importer.Unsupported, err.Error())
			continue
		}
		c.importing = append(c.importing, p)
		for _, e := range tree {
			if strings.HasPrefix(e.Name, "(") {
				c.snippets[strings.Trim(e.Name, "()")] = e
				continue
			}
			out = append(out, e)
		}
		c.importing = c.importing[:len(c.importing)-1]
	}
	c.note(d, importer.Converted, "")
	return substitute(out, args)
}

var argRE = regexp.MustCompile(`\{args(?:\[(\d+)\]|\.(\d+)|\[(\d*):(\d*)\])\}`)

// substitute copies ds with {args[N]} (and {args[:]} slices) replaced.
func substitute(ds []*Directive, args []string) []*Directive {
	sub := func(s string) []string {
		if !strings.Contains(s, "{args") {
			return []string{s}
		}
		if m := argRE.FindStringSubmatch(s); m != nil && m[0] == s && (m[3] != "" || m[4] != "" || strings.Contains(s, ":")) {
			lo, hi := 0, len(args)
			if m[3] != "" {
				lo, _ = strconv.Atoi(m[3])
			}
			if m[4] != "" {
				hi, _ = strconv.Atoi(m[4])
			}
			lo, hi = min(lo, len(args)), min(max(hi, lo), len(args))
			return slices.Clone(args[lo:hi])
		}
		return []string{argRE.ReplaceAllStringFunc(s, func(x string) string {
			m := argRE.FindStringSubmatch(x)
			n, err := strconv.Atoi(m[1] + m[2])
			if err != nil || n >= len(args) {
				return ""
			}
			return args[n]
		})}
	}
	out := make([]*Directive, 0, len(ds))
	for _, d := range ds {
		cp := *d
		cp.Args = nil
		for _, a := range d.Args {
			cp.Args = append(cp.Args, sub(a)...)
		}
		if n := sub(d.Name); len(n) == 1 {
			cp.Name = n[0]
		}
		cp.Block = substitute(d.Block, args)
		out = append(out, &cp)
	}
	return out
}

// inline replaces import directives in a block with what they bring in.
func (c *converter) inline(ds []*Directive) []*Directive {
	var out []*Directive
	for _, d := range ds {
		if d.Name == "import" {
			out = append(out, c.inline(c.expand(d))...)
			continue
		}
		out = append(out, d)
	}
	return out
}

func first(a []string) string {
	if len(a) == 0 {
		return ""
	}
	return a[0]
}

// address is one parsed site address.
type address struct {
	scheme string
	host   string
	port   string
	path   string
}

func looksLikeAddress(s string) bool {
	return strings.Contains(s, ".") || strings.Contains(s, ":") || s == "localhost" || strings.HasPrefix(s, "http")
}

// parseAddress reads a site address such as "example.com",
// "http://example.com:8080/api/*", ":443" or "*.example.com".
func parseAddress(s string) (address, error) {
	var a address
	if sch, rest, ok := strings.Cut(s, "://"); ok {
		a.scheme, s = sch, rest
		if sch != "http" && sch != "https" {
			return a, fmt.Errorf("scheme %s is not supported", sch)
		}
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		a.path, s = s[i:], s[:i]
	}
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return a, fmt.Errorf("bad address %q", s)
		}
		a.host, s = s[1:end], s[end+1:]
		if p, ok := strings.CutPrefix(s, ":"); ok {
			a.port = p
		}
	} else if h, p, ok := strings.Cut(s, ":"); ok {
		a.host, a.port = h, p
	} else {
		a.host = s
	}
	a.host = strings.ToLower(a.host)
	if strings.HasPrefix(a.host, "{") {
		return a, fmt.Errorf("placeholder addresses are not supported")
	}
	if a.port != "" {
		if n, err := strconv.Atoi(a.port); err != nil || n < 1 || n > 65535 {
			return a, fmt.Errorf("bad port %q", a.port)
		}
	}
	return a, nil
}

// isIP is a literal address, for which no certificate is issued.
func isIP(h string) bool { return net.ParseIP(h) != nil }

// listener returns the listener for a port, creating it.
func (c *converter) listener(port string, tls bool) *model.Listener {
	addr := "0.0.0.0:" + port
	if l, ok := c.listeners[addr]; ok {
		if tls && l.Spec.TLS == nil {
			l.Spec.TLS = &model.ListenerTLS{}
			l.Spec.HTTP2 = true
		}
		return l
	}
	l := &model.Listener{Meta: meta(model.ListenerKind, c.names.Unique("listeners", addr))}
	l.Spec.Address = addr
	if tls {
		// Caddy serves HTTP/2 on TLS listeners by default.
		l.Spec.TLS = &model.ListenerTLS{}
		l.Spec.HTTP2 = true
	}
	c.listeners[addr] = l
	c.cfg.Listeners = append(c.cfg.Listeners, l)
	return l
}

func (c *converter) ports() (string, string) {
	h, s := c.httpPort, c.httpsPort
	if h == "" {
		h = "80"
	}
	if s == "" {
		s = "443"
	}
	return h, s
}

// site converts one site block. Addresses with different schemes or ports
// share the block's routes; each listener gets the site.
func (c *converter) site(d *Directive) {
	addrs := slices.Clone(d.Args)
	addrs = append([]string{d.Name}, addrs...)
	var list []address
	for _, raw := range addrs {
		for _, a := range strings.Split(raw, ",") {
			if a = strings.TrimSpace(a); a == "" {
				continue
			}
			ad, err := parseAddress(a)
			if err != nil {
				c.note(d, importer.Unsupported, err.Error())
				c.skipAll(d.Block, importer.Unsupported, "the site is not converted")
				return
			}
			list = append(list, ad)
		}
	}
	if len(list) == 0 {
		c.note(d, importer.Unsupported, "no address")
		return
	}
	httpPort, httpsPort := c.ports()
	site := &model.Site{}
	label := list[0].host
	if label == "" {
		label = "port-" + list[0].port
	}
	site.Meta = meta(model.SiteKind, c.names.Unique("sites", label))
	s := &siteState{site: site}
	var names []string
	https, plain := false, false
	sitePath := ""
	for _, a := range list {
		if a.path != "" && sitePath == "" {
			sitePath = a.path
		}
		port := a.port
		isHTTPS := a.scheme == "https" || a.scheme == "" && (port == httpsPort || port == "" && a.host != "" && c.autoHTTPS != "off" && !isLocal(a.host))
		if a.scheme == "http" || port == httpPort {
			isHTTPS = false
		}
		if port == "" {
			if isHTTPS {
				port = httpsPort
			} else {
				port = httpPort
			}
		}
		if isHTTPS {
			https = true
		} else {
			plain = true
		}
		l := c.listener(port, isHTTPS)
		site.Spec.Listeners = appendUnique(site.Spec.Listeners, l.ID)
		if a.host != "" {
			names = appendUnique(names, a.host)
		}
		if isHTTPS && a.port == "" && c.autoHTTPS != "off" && c.autoHTTPS != "disable_redirects" && a.host != "" {
			// Caddy redirects HTTP to HTTPS for the names it serves.
			hl := c.listener(httpPort, false)
			site.Spec.Listeners = appendUnique(site.Spec.Listeners, hl.ID)
			site.Spec.RedirectHTTPToHTTPS = true
		}
	}
	if plain && https && site.Spec.RedirectHTTPToHTTPS {
		// An explicit http:// address serves plain HTTP; no redirect.
		site.Spec.RedirectHTTPToHTTPS = false
	}
	for _, n := range names {
		site.Spec.Hostnames = append(site.Spec.Hostnames, hostMatch(n))
	}
	c.note(d, importer.Converted, "")
	if sitePath != "" {
		c.note(d, importer.ConvertedWithNote, "the address path "+sitePath+" became a route match")
	}
	c.named = map[string]*Directive{}
	body := c.inline(d.Block)
	s.scope = scope{headers: defaultProxyHeaders()}
	c.block(s, body, &s.scope, &s.routes, sitePath)
	if len(s.routes) == 0 && site.Spec.Return == nil {
		// Caddy answers 200 with an empty body when nothing handles a
		// request.
		r := c.route(site.Name, model.PathMatch{Type: model.PathPrefix, Value: "/"})
		r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200}}
		s.routes = append(s.routes, r.ID)
	}
	site.Spec.Routes = s.routes
	site.Spec.Policies = append(site.Spec.Policies, c.scopePolicies(&s.scope, true)...)
	if https {
		hs := &httpsSite{site: site, names: names, dns: s.dns, cert: s.cert, internal: s.internal, d: d}
		c.httpsSites = append(c.httpsSites, hs)
	}
	c.cfg.Sites = append(c.cfg.Sites, site)
}

func isLocal(h string) bool {
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") || isIP(h)
}

func appendUnique(xs []string, x string) []string {
	if slices.Contains(xs, x) {
		return xs
	}
	return append(xs, x)
}

func hostMatch(n string) model.HostMatch {
	if strings.HasPrefix(n, "*.") {
		return model.HostMatch{Type: model.HostWildcard, Value: n}
	}
	return model.HostMatch{Type: model.HostExact, Value: n}
}

// siteState is one site block being converted.
type siteState struct {
	site   *model.Site
	scope  scope
	routes []string
	// tls block settings; dnsWanted is a DNS challenge, dns nil when its
	// token is missing.
	dnsWanted bool
	dns       *model.ACMEDNS
	cert      string
	internal  bool
}

// scope is the settings a block sets for the routes in it.
type scope struct {
	// Request headers reverse_proxy sends, Caddy's defaults first.
	headers  map[string]string
	removed  []string
	response model.HeaderOps
	encode   *model.CompressionPolicy
	basic    *model.BasicAuthPolicy
	rate     []*model.RateLimitPolicy
	log      *model.AccessLogPolicy
	logOff   bool
	root     string
	// Set by this block, so a route attaches its own policies.
	set map[string]bool
}

func (s *scope) clone() scope {
	cp := *s
	cp.headers = maps.Clone(s.headers)
	cp.removed = slices.Clone(s.removed)
	cp.response.Set = maps.Clone(s.response.Set)
	cp.response.Add = slices.Clone(s.response.Add)
	cp.response.Remove = slices.Clone(s.response.Remove)
	cp.rate = slices.Clone(s.rate)
	cp.set = nil
	return cp
}

func (s *scope) mark(k string) {
	if s.set == nil {
		s.set = map[string]bool{}
	}
	s.set[k] = true
}

// defaultProxyHeaders is what Caddy's reverse_proxy sends: the client's
// Host and the X-Forwarded-* set.
func defaultProxyHeaders() map[string]string {
	return map[string]string{
		"Host":              "$host",
		"X-Forwarded-For":   "$proxy_add_x_forwarded_for",
		"X-Forwarded-Proto": "$scheme",
		"X-Forwarded-Host":  "$host",
	}
}

// scopePolicies is the policies a scope adds: all of them at the site
// level, only those its block set for a route.
func (c *converter) scopePolicies(s *scope, site bool) []string {
	var out []string
	if site || s.set["headers"] || s.set["proxyHeaders"] {
		h := &model.HeadersPolicy{}
		if site || s.set["headers"] {
			h.Response = s.response
		}
		if site || s.set["proxyHeaders"] {
			h.Request.Set = maps.Clone(s.headers)
			h.Request.Remove = slices.Clone(s.removed)
		}
		if !reflectEmpty(h) {
			out = append(out, c.policy("headers", model.PolicySpec{Type: model.PolicyHeaders, Headers: h}))
		}
	}
	if s.encode != nil && (site || s.set["encode"]) {
		g := *s.encode
		out = append(out, c.policy("compression", model.PolicySpec{Type: model.PolicyCompression, Compression: &g}))
	}
	if s.basic != nil && (site || s.set["basic"]) {
		b := *s.basic
		out = append(out, c.policy("basic-auth", model.PolicySpec{Type: model.PolicyBasicAuth, BasicAuth: &b}))
	}
	if site || s.set["rate"] {
		for _, r := range s.rate {
			z := *r
			out = append(out, c.policy("rate-limit", model.PolicySpec{Type: model.PolicyRateLimit, RateLimit: &z}))
		}
	}
	if site || s.set["log"] {
		switch {
		case s.log != nil:
			l := *s.log
			out = append(out, c.policy("log", model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: &l}))
		case s.logOff && !site:
			off := false
			out = append(out, c.policy("log-off", model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: &model.AccessLogPolicy{Path: "stdout", Enabled: &off}}))
		}
	}
	return out
}

func reflectEmpty(h *model.HeadersPolicy) bool {
	empty := func(o model.HeaderOps) bool {
		return len(o.Set) == 0 && len(o.Add) == 0 && len(o.Remove) == 0
	}
	return empty(h.Response) && empty(h.Request) && empty(h.Trailers)
}

// policy returns the ID of a policy with spec, one per identical spec.
func (c *converter) policy(name string, spec model.PolicySpec) string {
	key := fmt.Sprintf("%s:%+v%+v%+v%+v%+v", spec.Type, spec.Headers, spec.Compression, spec.BasicAuth, spec.RateLimit, spec.AccessLog)
	if id, ok := c.policies[key]; ok {
		return id
	}
	p := &model.Policy{Meta: meta(model.PolicyKind, c.names.Unique("policies", name)), Spec: spec}
	c.cfg.Policies = append(c.cfg.Policies, p)
	c.policies[key] = p.ID
	return p.ID
}

func (c *converter) route(name string, m model.PathMatch) *model.Route {
	r := &model.Route{Meta: meta(model.RouteKind, c.names.Unique("routes", name))}
	r.Spec.Match.Path = m
	c.cfg.Routes = append(c.cfg.Routes, r)
	return r
}

// handler is a directive that answers requests, with the matcher it
// applies to.
type handler struct {
	d     *Directive
	match matcher
	sc    scope
	// try_files merged into a file_server on the same matcher.
	tryFiles *Directive
}

// directiveOrder is Caddy's order of handling directives in a block; the
// first in this order takes requests two of them match.
var directiveOrder = []string{
	"redir", "try_files", "handle", "handle_path", "route", "abort", "error", "respond", "static_response",
	"reverse_proxy", "php_fastcgi", "file_server",
}

// matcher is a request matcher a route can express.
type matcher struct {
	path    model.PathMatch
	methods []string
	headers []model.ValueMatch
	// Additional paths of a path matcher with several, each its own route.
	more []model.PathMatch
	// Strip this prefix before the handler (handle_path).
	strip string
	none  bool
}

// handling are the directives that take a matcher: each becomes a route.
var handling = map[string]bool{
	"respond": true, "static_response": true, "reverse_proxy": true, "file_server": true, "abort": true, "error": true,
	"php_fastcgi": true, "redir": true, "handle": true, "handle_path": true, "route": true, "try_files": true,
}

// block converts the directives of a site block or a handle block into
// routes appended to routes. prefix limits them to a site address path.
func (c *converter) block(s *siteState, body []*Directive, sc *scope, routes *[]string, prefix string) {
	var handlers []handler
	var rewrites []model.Rewrite
	// Named matchers first: Caddy defines them anywhere in the block.
	for _, d := range body {
		if strings.HasPrefix(d.Name, "@") {
			c.named[d.Name] = d
			c.note(d, importer.Converted, "")
		}
	}
	for _, d := range body {
		if strings.HasPrefix(d.Name, "@") {
			continue
		}
		args := d.Args
		var m matcher
		// A matcher other than "*" limits the directive to some requests,
		// which only handling directives support here.
		scoped := len(args) > 0 && (strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "@"))
		if scoped && !handling[d.Name] {
			c.note(d, importer.Unsupported, "a matcher on "+d.Name+" is not supported")
			c.skipAll(d.Block, importer.Unsupported, "")
			continue
		}
		if len(args) > 0 && (strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "@") || args[0] == "*") {
			var note string
			m, note = c.matcher(args[0])
			if m.none {
				c.note(d, importer.Unsupported, note)
				c.skipAll(d.Block, importer.Unsupported, "")
				continue
			}
			args = args[1:]
		}
		switch d.Name {
		case "tls":
			c.tls(s, d)
		case "encode":
			sc.encode = encode(args)
			sc.mark("encode")
			c.note(d, importer.Converted, "")
			for _, e := range d.Block {
				switch e.Name {
				case "gzip", "zstd", "br":
					c.note(e, importer.Converted, "")
				case "minimum_length":
					sc.encode.MinLength = first(e.Args)
					c.note(e, importer.Converted, "")
				default:
					c.note(e, importer.Unsupported, "")
				}
			}
			for _, e := range d.Block {
				if e.Name == "gzip" || e.Name == "zstd" || e.Name == "br" {
					sc.encode.Encodings = appendUnique(sc.encode.Encodings, e.Name)
					if e.Name == "gzip" && len(e.Args) > 0 {
						if n, err := strconv.Atoi(e.Args[0]); err == nil && n >= 1 && n <= 9 {
							sc.encode.GzipLevel = uint32(n)
						}
					}
				}
			}
		case "header":
			c.header(d, args, sc)
		case "basic_auth", "basicauth":
			c.basicAuth(d, args, sc)
		case "rate_limit":
			c.rateLimit(d, sc)
		case "log":
			c.log(d, sc)
		case "root":
			if len(args) > 0 {
				sc.root = args[0]
				c.note(d, importer.Converted, "")
			} else {
				c.note(d, importer.Unsupported, "needs a path")
			}
		case "redir":
			c.redir(d, args, m, &handlers, sc)
		case "rewrite", "uri":
			if rw, ok := c.rewrite(d, args); ok {
				rewrites = append(rewrites, rw...)
			}
		case "respond", "reverse_proxy", "file_server", "abort", "error", "php_fastcgi", "static_response":
			handlers = append(handlers, handler{d: d, match: m, sc: sc.clone()})
		case "handle", "handle_path", "route":
			if d.Name == "handle_path" {
				if m.path.Value == "" {
					c.note(d, importer.Unsupported, "needs a path matcher")
					c.skipAll(d.Block, importer.Unsupported, "")
					continue
				}
				m.strip = strings.TrimSuffix(strings.TrimSuffix(m.path.Value, "*"), "/")
			}
			handlers = append(handlers, handler{d: d, match: m, sc: sc.clone()})
		case "request_header":
			c.requestHeader(d, args, sc)
		case "try_files":
			handlers = append(handlers, handler{d: d, match: m, sc: sc.clone()})
		case "import":
			c.note(d, importer.Unsupported, "nested import")
		case "bind":
			c.note(d, importer.Unsupported, "listeners bind every address; set the listener address instead")
		case "templates", "push", "map", "vars", "method", "forward_auth", "skip_log", "log_skip", "invoke", "metrics", "tracing", "intercept", "handle_errors", "acme_server", "fs":
			c.note(d, importer.Unsupported, "")
			c.skipAll(d.Block, importer.Unsupported, "")
		default:
			c.note(d, importer.Unsupported, "")
			c.skipAll(d.Block, importer.Unsupported, "")
		}
	}
	if len(rewrites) > 0 {
		s.site.Spec.Rewrite = append(s.site.Spec.Rewrite, rewrites...)
	}
	c.handlers(s, handlers, routes, prefix)
}

func matchKey(m matcher) string {
	return fmt.Sprintf("%v%v%v%v", m.path, m.more, m.methods, m.headers)
}

// handlers turns the handling directives into routes, in Caddy's
// directive order: of two handlers matching the same requests the first
// in that order takes them. A try_files goes with the file_server on its
// matcher.
func (c *converter) handlers(s *siteState, hs []handler, routes *[]string, prefix string) {
	slices.SortStableFunc(hs, func(a, b handler) int {
		return slices.Index(directiveOrder, a.d.Name) - slices.Index(directiveOrder, b.d.Name)
	})
	for i := 0; i < len(hs); i++ {
		if hs[i].d.Name != "try_files" {
			continue
		}
		j := slices.IndexFunc(hs, func(h handler) bool { return h.d.Name == "file_server" && matchKey(h.match) == matchKey(hs[i].match) })
		if j >= 0 {
			hs[j].tryFiles = hs[i].d
			hs = slices.Delete(hs, i, i+1)
			i--
		}
	}
	seen := map[string]bool{}
	for _, h := range hs {
		m := h.match
		if prefix != "" && m.path.Value == "" {
			m.path = pathMatch(prefix)
		}
		if m.path.Value == "" {
			m.path = model.PathMatch{Type: model.PathPrefix, Value: "/"}
		}
		key := matchKey(matcher{path: m.path, more: m.more, methods: m.methods, headers: m.headers})
		if seen[key] {
			c.note(h.d, importer.Unsupported, "another handler takes the same requests first")
			c.skipAll(h.d.Block, importer.Unsupported, "")
			continue
		}
		taken := false
		for i, p := range append([]model.PathMatch{m.path}, m.more...) {
			r := c.route(routeName(s.site.Name, p), p)
			r.Spec.Match.Methods = m.methods
			r.Spec.Match.Headers = m.headers
			if m.strip != "" {
				r.Spec.Rewrite = append(r.Spec.Rewrite, model.Rewrite{Regex: "^" + regexp.QuoteMeta(m.strip) + "/?(.*)$", Replacement: "/$1", Flag: model.RewriteBreak})
			}
			inner := h.sc
			if ok := c.action(s, h.d, r, &inner, i == 0); !ok {
				c.cfg.Routes = slices.DeleteFunc(c.cfg.Routes, func(x *model.Route) bool { return x == r })
				continue
			}
			if h.tryFiles != nil && !c.tryFiles(h.tryFiles, r, i == 0) {
				c.cfg.Routes = slices.DeleteFunc(c.cfg.Routes, func(x *model.Route) bool { return x == r })
				continue
			}
			r.Spec.Policies = append(r.Spec.Policies, c.scopePolicies(&inner, false)...)
			*routes = append(*routes, r.ID)
			taken = true
		}
		// A handler that did not convert leaves its requests to the next.
		seen[key] = taken
	}
	// A route with a method or header condition needs a plain route on the
	// same path for the requests it does not take: Caddy answers those
	// with an empty 200.
	for _, h := range hs {
		m := h.match
		if len(m.methods) == 0 && len(m.headers) == 0 {
			continue
		}
		p := m.path
		if p.Value == "" {
			p = model.PathMatch{Type: model.PathPrefix, Value: "/"}
		}
		key := matchKey(matcher{path: p, more: m.more})
		if seen[key] {
			continue
		}
		seen[key] = true
		r := c.route(routeName(s.site.Name, p)+"-rest", p)
		r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200}}
		*routes = append(*routes, r.ID)
	}
}

func routeName(site string, p model.PathMatch) string {
	v := strings.Trim(p.Value, "/^$*")
	if v == "" {
		return site + "-root"
	}
	return site + "-" + v
}

// pathMatch converts a Caddy path matcher: "/x" exact, "/x*" prefix,
// "*.ext" suffix; other wildcards become a regex.
func pathMatch(p string) model.PathMatch {
	switch {
	case p == "*" || p == "/*":
		return model.PathMatch{Type: model.PathPrefix, Value: "/"}
	case strings.HasPrefix(p, "*") && !strings.Contains(p[1:], "*"):
		return model.PathMatch{Type: model.PathRegex, Value: regexp.QuoteMeta(p[1:]) + "$"}
	case strings.HasSuffix(p, "*") && !strings.Contains(p[:len(p)-1], "*"):
		// Caddy picks handlers by directive order, not by regex first as
		// nginx does: a prefix route keeps its requests from regex ones.
		return model.PathMatch{Type: model.PathPrefixPriority, Value: p[:len(p)-1]}
	case !strings.Contains(p, "*"):
		return model.PathMatch{Type: model.PathExact, Value: p}
	}
	parts := strings.Split(p, "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	return model.PathMatch{Type: model.PathRegex, Value: "^" + strings.Join(parts, ".*") + "$"}
}

// matcher reads an inline path matcher or a named one. Paths, methods
// and header conditions are supported.
func (c *converter) matcher(tok string) (matcher, string) {
	if !strings.HasPrefix(tok, "@") {
		return matcher{path: pathMatch(tok)}, ""
	}
	d, ok := c.named[tok]
	if !ok {
		return matcher{none: true}, "matcher " + tok + " is not defined"
	}
	var m matcher
	var lines []*Directive
	if d.IsBlock {
		lines = d.Block
	} else if len(d.Args) > 0 {
		lines = []*Directive{{Name: d.Args[0], Args: d.Args[1:], File: d.File, Line: d.Line}}
	}
	for _, e := range lines {
		switch e.Name {
		case "path":
			for i, p := range e.Args {
				if i == 0 && m.path.Value == "" {
					m.path = pathMatch(p)
				} else {
					m.more = append(m.more, pathMatch(p))
				}
			}
		case "method":
			for _, x := range e.Args {
				m.methods = append(m.methods, strings.ToUpper(x))
			}
		case "header":
			if len(e.Args) == 0 {
				return matcher{none: true}, "header matcher needs a field"
			}
			name, neg := strings.CutPrefix(e.Args[0], "!")
			switch {
			case len(e.Args) == 1 && neg:
				m.headers = append(m.headers, model.ValueMatch{Name: name, Op: model.OpAbsent})
			case len(e.Args) == 1:
				m.headers = append(m.headers, model.ValueMatch{Name: name, Op: model.OpPresent})
			case neg:
				return matcher{none: true}, "a negated header value is not supported"
			default:
				v := e.Args[1]
				switch {
				case v == "*":
					m.headers = append(m.headers, model.ValueMatch{Name: name, Op: model.OpPresent})
				case strings.HasPrefix(v, "*") && strings.HasSuffix(v, "*") && len(v) > 1:
					m.headers = append(m.headers, model.ValueMatch{Name: name, Op: model.OpContains, Value: strings.Trim(v, "*")})
				case strings.HasSuffix(v, "*"):
					m.headers = append(m.headers, model.ValueMatch{Name: name, Op: model.OpPrefix, Value: strings.TrimSuffix(v, "*")})
				case strings.HasPrefix(v, "*"):
					m.headers = append(m.headers, model.ValueMatch{Name: name, Op: model.OpSuffix, Value: strings.TrimPrefix(v, "*")})
				default:
					m.headers = append(m.headers, model.ValueMatch{Name: name, Op: model.OpEquals, Value: v})
				}
			}
		default:
			return matcher{none: true}, "the " + e.Name + " matcher of " + tok + " is not supported"
		}
	}
	return m, ""
}

// action sets r's action from h's directive. own is false for the extra
// routes of a matcher with several paths, whose directives are reported
// once.
func (c *converter) action(s *siteState, d *Directive, r *model.Route, sc *scope, own bool) bool {
	note := func(class importer.Class, n string) {
		if own {
			c.note(d, class, n)
		}
	}
	args := d.Args
	if len(args) > 0 && (strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "@") || args[0] == "*") {
		args = args[1:]
	}
	switch d.Name {
	case "respond", "static_response":
		ret, ok := respond(args)
		if !ok {
			note(importer.Unsupported, "")
			return false
		}
		for _, e := range d.Block {
			switch e.Name {
			case "body":
				ret.Text = strings.Join(e.Args, " ")
				if own {
					c.note(e, importer.Converted, "")
				}
			case "close":
				ret.Status = 444
				if own {
					c.note(e, importer.Converted, "")
				}
			default:
				if own {
					c.note(e, importer.Unsupported, "")
				}
			}
		}
		r.Spec.Action = model.Action{Type: model.ActionReturn, Return: ret}
		note(importer.Converted, "")
	case "abort":
		r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 444}}
		note(importer.Converted, "")
	case "error":
		code := uint32(500)
		for _, a := range args {
			if n, err := strconv.Atoi(a); err == nil && n >= 400 && n <= 599 {
				code = uint32(n)
			}
		}
		r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: code}}
		note(importer.ConvertedWithNote, "the error page is the proxy's own")
	case "redir":
		to, code := args[0], uint32(302)
		if len(args) > 1 {
			switch args[1] {
			case "permanent":
				code = 301
			case "temporary":
				code = 302
			case "html":
				code = 200
			default:
				if n, err := strconv.Atoi(args[1]); err == nil && n >= 300 && n <= 399 {
					code = uint32(n)
				}
			}
		}
		if code == 200 {
			note(importer.Unsupported, "html redirects are not supported")
			return false
		}
		r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: code, Text: placeholders(to)}}
		note(importer.Converted, "")
	case "file_server":
		c.fileServer(d, r, sc, own)
	case "try_files":
		note(importer.Unsupported, "try_files is converted with a file_server on the same matcher")
		return false
	case "reverse_proxy":
		return c.reverseProxy(s, d, args, r, sc, own)
	case "php_fastcgi":
		note(importer.Unsupported, "use a gateway route with fastcgi")
		return false
	case "handle", "handle_path", "route":
		// A nested block: its routes become children of r when it is a
		// prefix route, otherwise the first handler of the block is r's.
		var inner []string
		saved := c.named
		c.named = maps.Clone(c.named)
		c.block(s, c.inline(d.Block), sc, &inner, "")
		c.named = saved
		note(importer.Converted, "")
		if len(inner) == 0 {
			r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200}}
			return true
		}
		if len(inner) == 1 {
			// One route: take it over, keeping r's match.
			idx := slices.IndexFunc(c.cfg.Routes, func(x *model.Route) bool { return x.ID == inner[0] })
			in := c.cfg.Routes[idx]
			if in.Spec.Match.Path == (model.PathMatch{Type: model.PathPrefix, Value: "/"}) && len(in.Spec.Match.Methods) == 0 && len(in.Spec.Match.Headers) == 0 {
				r.Spec.Action = in.Spec.Action
				r.Spec.Rewrite = append(r.Spec.Rewrite, in.Spec.Rewrite...)
				r.Spec.Policies = append(r.Spec.Policies, in.Spec.Policies...)
				c.cfg.Routes = slices.Delete(c.cfg.Routes, idx, idx+1)
				return true
			}
		}
		if r.Spec.Match.Path.Type != model.PathPrefix {
			note(importer.Unsupported, "nested routes need a prefix matcher")
			return false
		}
		base := r.Spec.Match.Path.Value
		for _, id := range inner {
			in := c.cfg.Routes[slices.IndexFunc(c.cfg.Routes, func(x *model.Route) bool { return x.ID == id })]
			p := in.Spec.Match.Path
			if p.Type == model.PathPrefix || p.Type == model.PathExact {
				if !strings.HasPrefix(p.Value, base) {
					// Caddy matches the full path inside handle; one outside the
					// prefix never matches.
					if p.Value == "/" {
						in.Spec.Match.Path.Value = base
					}
				}
			}
		}
		r.Spec.Children = inner
		r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200}}
	default:
		note(importer.Unsupported, "")
		return false
	}
	return true
}

// tryFiles adds a try_files to the static route r of its file_server.
// The last file is the fallback, as Caddy rewrites to it.
func (c *converter) tryFiles(d *Directive, r *model.Route, own bool) bool {
	args := d.Args
	if len(args) > 0 && (strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "@") || args[0] == "*") {
		args = args[1:]
	}
	tf := &model.TryFiles{}
	for _, f := range args {
		if n, ok := strings.CutPrefix(f, "="); ok {
			if v, err := strconv.Atoi(n); err == nil && v >= 100 && v <= 599 {
				tf.Status = uint32(v)
				continue
			}
		}
		tf.Files = append(tf.Files, placeholders(f))
	}
	for _, e := range d.Block {
		if own {
			c.note(e, importer.Unsupported, "")
		}
	}
	if tf.Status == 0 {
		if len(tf.Files) < 2 {
			if own {
				c.note(d, importer.Unsupported, "needs a fallback file")
			}
			return true
		}
		tf.URI = tf.Files[len(tf.Files)-1]
		tf.Files = tf.Files[:len(tf.Files)-1]
	}
	r.Spec.Action.Static.TryFiles = tf
	if own {
		c.note(d, importer.Converted, "")
	}
	return true
}

// respond reads respond's [<status>|<body> [<status>]] arguments.
func respond(a []string) (*model.ReturnAction, bool) {
	ret := &model.ReturnAction{Status: 200}
	switch len(a) {
	case 0:
	case 1:
		if n, err := strconv.Atoi(a[0]); err == nil && len(a[0]) == 3 {
			ret.Status = uint32(n)
		} else {
			ret.Text = placeholders(a[0])
		}
	case 2:
		n, err := strconv.Atoi(a[1])
		if err != nil {
			return nil, false
		}
		ret.Text, ret.Status = placeholders(a[0]), uint32(n)
	default:
		return nil, false
	}
	if ret.Status >= 300 && ret.Status < 400 && ret.Text == "" {
		return nil, false
	}
	return ret, true
}

func (c *converter) staticAction(sc *scope) model.Action {
	root := sc.root
	if root == "" {
		root = "."
	}
	return model.Action{Type: model.ActionStatic, Static: &model.StaticAction{Root: placeholders(root), Index: []string{"index.html", "index.txt"}}}
}

func (c *converter) fileServer(d *Directive, r *model.Route, sc *scope, own bool) {
	a := c.staticAction(sc)
	var notes []string
	if sc.root == "" {
		notes = append(notes, "no root; files are served from the proxy's working directory")
	}
	args := d.Args
	if len(args) > 0 && (strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "@") || args[0] == "*") {
		args = args[1:]
	}
	for _, x := range args {
		if x == "browse" {
			a.Static.Autoindex = &model.Autoindex{}
		}
	}
	for _, e := range d.Block {
		ok := true
		switch e.Name {
		case "root":
			a.Static.Root = placeholders(first(e.Args))
		case "browse":
			a.Static.Autoindex = &model.Autoindex{}
		case "index":
			a.Static.Index = slices.Clone(e.Args)
		case "hide", "precompressed", "disable_canonical_uris", "pass_thru", "status", "fs":
			ok = false
		default:
			ok = false
		}
		if own {
			if ok {
				c.note(e, importer.Converted, "")
			} else {
				c.note(e, importer.Unsupported, "")
			}
		}
	}
	if !path.IsAbs(a.Static.Root) && !strings.HasPrefix(a.Static.Root, "$") {
		notes = append(notes, "a relative root needs an absolute path")
	}
	r.Spec.Action = a
	if own {
		if len(notes) > 0 {
			c.note(d, importer.ConvertedWithNote, strings.Join(notes, "; "))
		} else {
			c.note(d, importer.Converted, "")
		}
	}
}

// reverseProxy converts reverse_proxy: its targets become an upstream,
// shared by proxies to the same targets with the same settings.
func (c *converter) reverseProxy(s *siteState, d *Directive, args []string, r *model.Route, sc *scope, own bool) bool {
	note := func(e *Directive, class importer.Class, n string) {
		if own {
			c.note(e, class, n)
		}
	}
	u := model.UpstreamSpec{}
	var tls *model.UpstreamTLS
	scheme := ""
	addTarget := func(t string) bool {
		sch, rest, ok := strings.Cut(t, "://")
		if !ok {
			rest, sch = t, ""
		}
		switch sch {
		case "", "http", "h2c":
		case "https":
			tls = &model.UpstreamTLS{Verify: true, SNI: true}
		default:
			note(d, importer.Unsupported, "scheme "+sch+" is not supported")
			return false
		}
		if scheme == "" {
			scheme = sch
		}
		if strings.HasPrefix(rest, "unix/") {
			note(d, importer.Unsupported, "unix sockets are not supported")
			return false
		}
		if strings.HasPrefix(rest, "{") {
			note(d, importer.Unsupported, "a target with placeholders is not supported")
			return false
		}
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest = rest[:i]
		}
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host = rest
			port = "80"
			if sch == "https" {
				port = "443"
			}
		}
		if host == "" {
			host = "localhost"
		}
		u.Targets = append(u.Targets, model.Target{Address: net.JoinHostPort(host, port)})
		return true
	}
	for _, t := range args {
		if !addTarget(t) {
			return false
		}
	}
	hs := sc.clone()
	pa := model.ProxyAction{}
	var notes []string
	for _, e := range d.Block {
		ok, n := true, ""
		switch e.Name {
		case "to":
			for _, t := range e.Args {
				if !addTarget(t) {
					return false
				}
			}
		case "lb_policy":
			switch first(e.Args) {
			case "round_robin", "":
				u.Balancing.Algorithm = model.RoundRobin
			case "least_conn":
				u.Balancing.Algorithm = model.LeastConn
			case "ip_hash", "client_ip_hash":
				u.Balancing.Algorithm = model.IPHash
			case "random":
				u.Balancing.Algorithm = model.Random
			case "uri_hash":
				u.Balancing.Algorithm, u.Balancing.Key = model.Hash, "$request_uri"
			case "header":
				if len(e.Args) < 2 {
					ok = false
				} else {
					u.Balancing.Algorithm, u.Balancing.Key = model.Hash, "$http_"+strings.ReplaceAll(strings.ToLower(e.Args[1]), "-", "_")
				}
			case "first":
				// Caddy tries the targets in order; all but the first are
				// backups here.
				u.Balancing.Algorithm = model.RoundRobin
				n = "the targets after the first are backups"
			default:
				ok = false
			}
		case "lb_try_duration":
			pa.NextUpstreamTimeout = first(e.Args)
		case "lb_retries":
			if v, err := strconv.Atoi(first(e.Args)); err == nil {
				pa.Retry = &model.Retry{On: []string{"error", "timeout"}, Tries: uint32(v + 1)}
			} else {
				ok = false
			}
		case "fail_duration":
			u.PassiveHealth.FailTimeout = first(e.Args)
		case "max_fails":
			if v, err := strconv.Atoi(first(e.Args)); err == nil {
				f := uint32(v)
				u.PassiveHealth.MaxFails = &f
			} else {
				ok = false
			}
		case "health_uri", "health_path":
			c.health(&u).Path = first(e.Args)
		case "health_interval":
			c.health(&u).Interval = first(e.Args)
		case "health_timeout":
			c.health(&u).Timeout = first(e.Args)
		case "health_status":
			st := strings.ReplaceAll(first(e.Args), "xx", "00")
			if len(st) == 3 && strings.HasSuffix(first(e.Args), "xx") {
				lo, _ := strconv.Atoi(st)
				st = fmt.Sprintf("%d-%d", lo, lo+99)
			}
			c.health(&u).Statuses = []string{st}
		case "health_body":
			c.health(&u).Body = first(e.Args)
		case "health_port":
			if v, err := strconv.Atoi(first(e.Args)); err == nil {
				c.health(&u).Port = uint32(v)
			} else {
				ok = false
			}
		case "health_fails":
			if v, err := strconv.Atoi(first(e.Args)); err == nil {
				c.health(&u).Fails = uint32(v)
			}
		case "health_passes":
			if v, err := strconv.Atoi(first(e.Args)); err == nil {
				c.health(&u).Passes = uint32(v)
			}
		case "health_headers":
			for _, h := range e.Block {
				if strings.EqualFold(h.Name, "Host") {
					c.health(&u).Host = first(h.Args)
				} else {
					note(h, importer.Unsupported, "only Host is sent with health checks")
				}
			}
		case "header_up":
			if !proxyHeader(e.Args, hs.headers, &hs.removed) {
				ok = false
			}
			hs.mark("proxyHeaders")
		case "header_down":
			if !responseHeader(e.Args, &hs.response) {
				ok = false
			}
			hs.mark("headers")
		case "flush_interval":
			if first(e.Args) == "-1" {
				off := false
				pa.Buffering = &model.ProxyBuffering{Response: &off}
			} else {
				n = "only -1 (no buffering) is carried over"
			}
		case "request_buffers", "response_buffers":
			// Proxelo buffers request bodies by default, like nginx.
			n = "Proxelo's buffering applies"
		case "transport":
			ok = c.transport(e, &tls, &pa, own)
		case "trusted_proxies":
			n = "use a realIp policy for the site"
			ok = false
		case "dynamic", "lb_retry_match", "handle_response", "replace_status", "copy_response", "copy_response_headers", "method", "rewrite", "unhealthy_status", "unhealthy_latency", "unhealthy_request_count", "max_conns_per_host", "stream_timeout", "stream_close_delay", "verbose_logs":
			ok = false
		default:
			ok = false
		}
		switch {
		case !ok:
			note(e, importer.Unsupported, n)
			if own {
				c.skipAll(e.Block, importer.Unsupported, "")
			}
		case n != "":
			note(e, importer.ConvertedWithNote, n)
		default:
			note(e, importer.Converted, "")
		}
	}
	if len(u.Targets) == 0 {
		note(d, importer.Unsupported, "no upstream")
		return false
	}
	if c.firstPolicy(d) {
		for i := range u.Targets[1:] {
			u.Targets[i+1].Backup = true
		}
	}
	u.TLS = tls
	if tls != nil && tls.ServerName == "" {
		host, _, _ := net.SplitHostPort(u.Targets[0].Address)
		if net.ParseIP(host) == nil {
			tls.ServerName = host
		}
	}
	pa.Upstream = c.upstream(u)
	// Caddy passes upstream redirects through as they are.
	pa.Redirects = &model.Redirects{Off: true}
	r.Spec.Action = model.Action{Type: model.ActionProxy, Proxy: &pa}
	// The headers the proxy sends are the block's, with header_up applied.
	sc.headers, sc.removed = hs.headers, hs.removed
	sc.response = hs.response
	if hs.set["proxyHeaders"] {
		sc.mark("proxyHeaders")
	}
	if hs.set["headers"] {
		sc.mark("headers")
	}
	notes = append(notes, "WebSocket and other Upgrade requests are not proxied")
	if own {
		c.note(d, importer.ConvertedWithNote, strings.Join(notes, "; "))
	}
	return true
}

func (c *converter) firstPolicy(d *Directive) bool {
	for _, e := range d.Block {
		if e.Name == "lb_policy" && first(e.Args) == "first" {
			return true
		}
	}
	return false
}

func (c *converter) health(u *model.UpstreamSpec) *model.HealthCheck {
	if u.HealthCheck == nil {
		u.HealthCheck = &model.HealthCheck{Type: model.HealthHTTP}
	}
	return u.HealthCheck
}

// transport reads reverse_proxy's transport http block.
func (c *converter) transport(e *Directive, tls **model.UpstreamTLS, pa *model.ProxyAction, own bool) bool {
	if first(e.Args) != "http" {
		return false
	}
	ensure := func() *model.UpstreamTLS {
		if *tls == nil {
			*tls = &model.UpstreamTLS{Verify: true, SNI: true}
		}
		return *tls
	}
	for _, t := range e.Block {
		ok := true
		switch t.Name {
		case "tls":
			ensure()
		case "tls_insecure_skip_verify":
			ensure().Verify = false
		case "tls_server_name":
			ensure().ServerName = first(t.Args)
		case "dial_timeout":
			pa.Timeouts.Connect = first(t.Args)
		case "read_timeout", "response_header_timeout":
			pa.Timeouts.Read = first(t.Args)
		case "write_timeout":
			pa.Timeouts.Send = first(t.Args)
		case "tls_trusted_ca_certs":
			var pems []string
			for _, f := range t.Args {
				if p, found := c.files[c.abs(t.File, f)]; found {
					pems = append(pems, p)
				} else {
					ok = false
				}
			}
			ensure().CA = strings.Join(pems, "\n")
		case "keepalive", "keepalive_idle_conns", "keepalive_idle_conns_per_host", "versions", "compression", "max_conns_per_host", "read_buffer", "write_buffer", "max_response_header":
			ok = false
		default:
			ok = false
		}
		if own {
			if ok {
				c.note(t, importer.Converted, "")
			} else {
				c.note(t, importer.Unsupported, "")
			}
		}
	}
	return true
}

func (c *converter) abs(from, p string) string {
	if path.IsAbs(p) {
		return path.Clean(p)
	}
	return path.Join(path.Dir(from), p)
}

// upstream returns the upstream for spec, one per identical spec.
func (c *converter) upstream(spec model.UpstreamSpec) string {
	key := fmt.Sprintf("%+v%+v%+v%+v%+v", spec.Targets, spec.TLS, spec.Balancing, spec.PassiveHealth, spec.HealthCheck)
	if id, ok := c.upstreams[key]; ok {
		return id
	}
	name := spec.Targets[0].Address
	if h, _, err := net.SplitHostPort(name); err == nil {
		name = h
	}
	u := &model.Upstream{Meta: meta(model.UpstreamKind, c.names.Unique("upstreams", name)), Spec: spec}
	c.cfg.Upstreams = append(c.cfg.Upstreams, u)
	c.upstreams[key] = u.ID
	return u.ID
}

// proxyHeader applies a header_up or request_header line to the request
// headers sent upstream: "Name value", "+Name value", "-Name".
func proxyHeader(a []string, h map[string]string, removed *[]string) bool {
	if len(a) == 0 {
		return false
	}
	name := a[0]
	switch {
	case strings.HasPrefix(name, "-"):
		n := name[1:]
		delete(h, http(n, h))
		*removed = appendUnique(*removed, n)
		return true
	case len(a) < 2:
		return false
	case len(a) > 2:
		// Substring replacement: header_up Name search replace.
		return false
	}
	name = strings.TrimPrefix(name, "+")
	delete(h, http(name, h))
	h[name] = placeholders(a[1])
	return true
}

// http finds a header name in h case-insensitively.
func http(name string, h map[string]string) string {
	for k := range h {
		if strings.EqualFold(k, name) {
			return k
		}
	}
	return name
}

// responseHeader applies a header or header_down line to the response.
func responseHeader(a []string, o *model.HeaderOps) bool {
	if len(a) == 0 {
		return false
	}
	name := a[0]
	defer func() { o.Always = true }()
	switch {
	case strings.HasPrefix(name, "-"):
		o.Remove = appendUnique(o.Remove, name[1:])
		return true
	case len(a) == 1:
		return false
	case len(a) > 2:
		return false
	case strings.HasPrefix(name, "+"):
		o.Add = append(o.Add, model.HeaderValue{Name: name[1:], Value: placeholders(a[1])})
		return true
	case strings.HasPrefix(name, "?"):
		// Set only when the response has none: not expressible; set it.
		if o.Set == nil {
			o.Set = map[string]string{}
		}
		o.Set[name[1:]] = placeholders(a[1])
		return true
	}
	if o.Set == nil {
		o.Set = map[string]string{}
	}
	o.Set[name] = placeholders(a[1])
	return true
}

func (c *converter) header(d *Directive, args []string, sc *scope) {
	ok := true
	if len(args) > 0 {
		ok = responseHeader(args, &sc.response)
		if ok && strings.HasPrefix(args[0], "?") {
			c.note(d, importer.ConvertedWithNote, "the header is always set, not only when missing")
			sc.mark("headers")
			return
		}
	}
	for _, e := range d.Block {
		if e.Name == "defer" {
			c.note(e, importer.Replaced, "headers apply to the final response")
			continue
		}
		if responseHeader(append([]string{e.Name}, e.Args...), &sc.response) {
			c.note(e, importer.Converted, "")
		} else {
			c.note(e, importer.Unsupported, "")
		}
	}
	sc.mark("headers")
	if ok {
		c.note(d, importer.Converted, "")
	} else {
		c.note(d, importer.Unsupported, "")
	}
}

func (c *converter) requestHeader(d *Directive, args []string, sc *scope) {
	if proxyHeader(args, sc.headers, &sc.removed) {
		sc.mark("proxyHeaders")
		c.note(d, importer.ConvertedWithNote, "applies to requests sent upstream")
	} else {
		c.note(d, importer.Unsupported, "")
	}
}

func (c *converter) basicAuth(d *Directive, args []string, sc *scope) {
	b := &model.BasicAuthPolicy{Realm: "restricted"}
	for i, a := range args {
		switch {
		case i == 0 && (a == "bcrypt" || a == "scrypt"):
			if a == "scrypt" {
				c.note(d, importer.Unsupported, "scrypt hashes are not supported")
				c.skipAll(d.Block, importer.Unsupported, "")
				return
			}
		default:
			b.Realm = a
		}
	}
	for _, e := range d.Block {
		if len(e.Args) != 1 {
			c.note(e, importer.Unsupported, "needs a user and a hash")
			continue
		}
		b.Users = append(b.Users, model.BasicUser{Name: e.Name, Hash: e.Args[0]})
		c.note(e, importer.Converted, "")
	}
	if len(b.Users) == 0 {
		c.note(d, importer.Unsupported, "no users")
		return
	}
	sc.basic = b
	sc.mark("basic")
	c.note(d, importer.Converted, "")
}

// rateLimit converts the mholt/caddy-ratelimit plugin: each zone's events
// per window becomes a request rate per key.
func (c *converter) rateLimit(d *Directive, sc *scope) {
	var zones []*Directive
	for _, e := range d.Block {
		switch e.Name {
		case "zone":
			zones = append(zones, e)
		default:
			// Without zone blocks the plugin's settings are one zone.
			if e.Name == "window" || e.Name == "events" || e.Name == "maximum" || e.Name == "key" {
				continue
			}
			c.note(e, importer.Unsupported, "")
			c.skipAll(e.Block, importer.Unsupported, "")
		}
	}
	if len(zones) == 0 {
		zones = []*Directive{d}
	} else {
		c.note(d, importer.Converted, "")
	}
	for _, z := range zones {
		key, window, events := "", "", ""
		var lines []*Directive
		for _, e := range z.Block {
			switch e.Name {
			case "key":
				key = first(e.Args)
				lines = append(lines, e)
			case "window":
				window = first(e.Args)
				lines = append(lines, e)
			case "events", "maximum":
				events = first(e.Args)
				lines = append(lines, e)
			case "zone":
			default:
				if z != d {
					c.note(e, importer.Unsupported, "")
					c.skipAll(e.Block, importer.Unsupported, "")
				}
			}
		}
		rate, ok := rateOf(events, window)
		if !ok {
			c.note(z, importer.Unsupported, "needs events and a window of whole seconds or minutes")
			for _, e := range lines {
				c.note(e, importer.Unsupported, "")
			}
			continue
		}
		rl := &model.RateLimitPolicy{Rate: rate, Status: 429}
		switch key {
		case "", "{remote_host}", "{http.request.remote.host}", "{client_ip}":
		case "static":
			rl.Key = "static"
		default:
			rl.Key = placeholders(key)
		}
		n, _ := strconv.Atoi(events)
		// A sliding window allows the whole window's events at once.
		if n > 1 {
			rl.Burst = uint32(n - 1)
			rl.NoDelay = true
		}
		sc.rate = append(sc.rate, rl)
		c.note(z, importer.ConvertedWithNote, "a leaky bucket of "+rate+" with a burst of the window's events")
		for _, e := range lines {
			c.note(e, importer.Converted, "")
		}
	}
	sc.mark("rate")
}

// rateOf is events per window as "Nr/s" or "Nr/m".
func rateOf(events, window string) (string, bool) {
	n, err := strconv.Atoi(events)
	if err != nil || n <= 0 {
		return "", false
	}
	w, err := parseDuration(window)
	if err != nil || w <= 0 {
		return "", false
	}
	switch {
	case w%60 == 0 && n%(w/60) == 0:
		return fmt.Sprintf("%dr/m", n/(w/60)), true
	case n%w == 0:
		return fmt.Sprintf("%dr/s", n/w), true
	case (n*60)%w == 0:
		return fmt.Sprintf("%dr/m", n*60/w), true
	}
	return "", false
}

// parseDuration is a Caddy duration in whole seconds.
func parseDuration(s string) (int, error) {
	units := []struct {
		suf string
		mul int
	}{{"ms", 0}, {"s", 1}, {"m", 60}, {"h", 3600}, {"d", 86400}}
	for _, u := range units {
		if v, ok := strings.CutSuffix(s, u.suf); ok {
			if u.mul == 0 {
				return 0, fmt.Errorf("sub-second")
			}
			n, err := strconv.Atoi(v)
			return n * u.mul, err
		}
	}
	return 0, fmt.Errorf("bad duration %q", s)
}

func (c *converter) log(d *Directive, sc *scope) {
	// Caddy writes access logs as JSON to stderr by default.
	l := &model.AccessLogPolicy{Path: "stderr", Format: "json"}
	ok := true
	for _, e := range d.Block {
		switch e.Name {
		case "output":
			switch first(e.Args) {
			case "stdout", "stderr":
				l.Path = first(e.Args)
				c.note(e, importer.Converted, "")
			case "file":
				p := e.Args[min(1, len(e.Args)-1)]
				if path.IsAbs(p) {
					l.Path = p
					c.note(e, importer.Converted, "")
				} else {
					c.note(e, importer.Unsupported, "needs an absolute path")
				}
				for _, x := range e.Block {
					c.note(x, importer.Replaced, "rotate the file outside the proxy")
				}
			case "discard":
				sc.logOff = true
				ok = false
				c.note(e, importer.Converted, "")
			default:
				c.note(e, importer.Unsupported, "")
			}
		case "format":
			switch first(e.Args) {
			case "json":
				l.Format = "json"
				c.note(e, importer.Converted, "")
			case "console":
				l.Format = "combined"
				c.note(e, importer.ConvertedWithNote, "the combined format")
			default:
				c.note(e, importer.Unsupported, "")
			}
			c.skipAll(e.Block, importer.Unsupported, "")
		default:
			c.note(e, importer.Unsupported, "")
			c.skipAll(e.Block, importer.Unsupported, "")
		}
	}
	if ok {
		sc.log = l
	} else {
		sc.log = nil
	}
	sc.mark("log")
	c.note(d, importer.Converted, "")
}

func (c *converter) redir(d *Directive, args []string, m matcher, hs *[]handler, sc *scope) {
	if len(args) == 0 {
		c.note(d, importer.Unsupported, "needs a target")
		return
	}
	*hs = append(*hs, handler{d: d, match: m, sc: sc.clone()})
}

// rewrite converts rewrite and uri directives into site rewrites.
func (c *converter) rewrite(d *Directive, args []string) ([]model.Rewrite, bool) {
	if d.Name == "rewrite" {
		if len(args) != 1 {
			c.note(d, importer.Unsupported, "")
			return nil, false
		}
		to := placeholders(args[0])
		c.note(d, importer.Converted, "")
		return []model.Rewrite{{Regex: "^.*$", Replacement: to, Flag: model.RewriteLast}}, true
	}
	if len(args) < 2 {
		c.note(d, importer.Unsupported, "")
		return nil, false
	}
	var rw model.Rewrite
	switch args[0] {
	case "strip_prefix":
		rw = model.Rewrite{Regex: "^" + regexp.QuoteMeta(strings.TrimSuffix(args[1], "/")) + "/?(.*)$", Replacement: "/$1"}
	case "strip_suffix":
		rw = model.Rewrite{Regex: "^(.*)" + regexp.QuoteMeta(args[1]) + "$", Replacement: "$1"}
	case "replace":
		if len(args) < 3 {
			c.note(d, importer.Unsupported, "")
			return nil, false
		}
		rw = model.Rewrite{Regex: "^(.*?)" + regexp.QuoteMeta(args[1]) + "(.*)$", Replacement: "$1" + args[2] + "$2"}
	case "path_regexp":
		if len(args) < 3 {
			c.note(d, importer.Unsupported, "")
			return nil, false
		}
		rw = model.Rewrite{Regex: args[1], Replacement: args[2]}
	default:
		c.note(d, importer.Unsupported, "")
		return nil, false
	}
	c.note(d, importer.Converted, "")
	return []model.Rewrite{rw}, true
}

func encode(args []string) *model.CompressionPolicy {
	g := &model.CompressionPolicy{MinLength: "512", Vary: true, Types: encodeTypes}
	for _, a := range args {
		switch a {
		case "gzip", "zstd", "br":
			g.Encodings = appendUnique(g.Encodings, a)
		}
	}
	if len(args) == 0 {
		g.Encodings = []string{"zstd", "gzip"}
	}
	return g
}

// encodeTypes are the media types Caddy's encode compresses by default
// besides text/html.
var encodeTypes = []string{
	"application/json", "application/javascript", "application/xml", "application/atom+xml", "application/rss+xml",
	"application/wasm", "application/x-javascript", "application/xhtml+xml", "image/svg+xml",
	"text/css", "text/javascript", "text/plain", "text/xml", "text/csv", "text/markdown",
}

// tls reads a site's tls directive.
func (c *converter) tls(s *siteState, d *Directive) {
	a := d.Args
	switch {
	case len(a) == 1 && a[0] == "internal":
		s.internal = true
		c.note(d, importer.Unsupported, "internal certificates are not issued; upload one")
	case len(a) == 2:
		chain, ok1 := c.files[c.abs(d.File, a[0])]
		key, ok2 := c.files[c.abs(d.File, a[1])]
		if !ok1 || !ok2 {
			c.note(d, importer.ConvertedWithNote, "the certificate files are not in the upload; the site gets an ACME certificate")
			break
		}
		ct := &model.Certificate{Meta: meta(model.CertificateKind, c.names.Unique("certificates", path.Base(a[0])))}
		ct.Spec = model.CertificateSpec{Source: model.CertUpload, ChainPEM: chain, KeyPEM: key}
		c.cfg.Certificates = append(c.cfg.Certificates, ct)
		s.cert = ct.ID
		c.note(d, importer.Converted, "")
	case len(a) == 1 && strings.Contains(a[0], "@"):
		c.note(d, importer.Replaced, "set PROXELO_ACME_EMAIL (--acme-email) on the control plane")
	case len(a) == 0:
		c.note(d, importer.Converted, "")
	default:
		c.note(d, importer.Unsupported, "")
	}
	for _, e := range d.Block {
		switch e.Name {
		case "dns":
			if first(e.Args) != "cloudflare" {
				c.note(e, importer.Unsupported, "only the cloudflare DNS provider is supported")
				c.skipAll(e.Block, importer.Unsupported, "")
				continue
			}
			tok := ""
			if len(e.Args) > 1 {
				tok = e.Args[1]
			}
			for _, x := range e.Block {
				if x.Name == "api_token" {
					tok = first(x.Args)
					c.note(x, importer.Converted, "")
				} else {
					c.note(x, importer.Unsupported, "only api_token is supported")
				}
			}
			tok, missing := c.expandEnv(tok)
			s.dnsWanted = true
			switch {
			case missing != "":
				c.note(e, importer.ConvertedWithNote, "$"+missing+" is not in the upload's .env; names are issued over HTTP-01, wildcards not at all")
			case tok == "":
				c.note(e, importer.ConvertedWithNote, "no API token; names are issued over HTTP-01, wildcards not at all")
			default:
				s.dns = &model.ACMEDNS{Provider: model.DNSCloudflare, APIToken: tok}
				c.note(e, importer.Converted, "")
			}
		case "protocols", "ciphers", "curves", "alpn", "client_auth", "issuer", "get_certificate", "on_demand", "ca", "ca_root", "key_type", "propagation_delay", "propagation_timeout", "resolvers", "eab", "dns_ttl", "dns_challenge_override_domain", "load", "insecure_secrets_log":
			c.note(e, importer.Unsupported, "")
			c.skipAll(e.Block, importer.Unsupported, "")
		default:
			c.note(e, importer.Unsupported, "")
			c.skipAll(e.Block, importer.Unsupported, "")
		}
	}
}

// finish gives each HTTPS site a certificate: its uploaded one, or an
// ACME certificate for its names. A site whose names a wildcard site
// already covers shares that site's certificate, as Caddy's would.
func (c *converter) finish() {
	if c.autoHTTPS == "disable_certs" {
		return
	}
	type acmeCert struct {
		cert    *model.Certificate
		domains []string
	}
	var certs []*acmeCert
	covers := func(domains []string, n string) bool {
		for _, d := range domains {
			if d == n {
				return true
			}
			if base, ok := strings.CutPrefix(d, "*."); ok {
				if rest, ok := strings.CutSuffix(n, "."+base); ok && rest != "" && !strings.Contains(rest, ".") {
					return true
				}
			}
		}
		return false
	}
	for _, hs := range c.httpsSites {
		if hs.cert != "" {
			hs.site.Spec.Certificates = []string{hs.cert}
			continue
		}
		var domains []string
		for _, n := range hs.names {
			if !isIP(n) && n != "localhost" {
				domains = append(domains, n)
			}
		}
		if len(domains) == 0 || hs.internal {
			continue
		}
		var found *acmeCert
		for _, ac := range certs {
			if !slices.ContainsFunc(domains, func(n string) bool { return !covers(ac.domains, n) }) {
				found = ac
				break
			}
		}
		if found == nil {
			if hs.dns == nil && slices.ContainsFunc(domains, func(d string) bool { return strings.HasPrefix(d, "*.") }) {
				c.note(hs.d, importer.Unsupported, "a wildcard certificate needs a Cloudflare DNS token; add the certificate after the import")
				continue
			}
			ct := &model.Certificate{Meta: meta(model.CertificateKind, c.names.Unique("certificates", domains[0]))}
			ct.Spec = model.CertificateSpec{Source: model.CertACME, Domains: domains, DNS: hs.dns}
			c.cfg.Certificates = append(c.cfg.Certificates, ct)
			found = &acmeCert{cert: ct, domains: domains}
			certs = append(certs, found)
		}
		hs.site.Spec.Certificates = []string{found.cert.ID}
	}
	// Each TLS listener's default certificate is the first site's.
	for _, l := range c.cfg.Listeners {
		if l.Spec.TLS == nil {
			continue
		}
		for _, s := range c.cfg.Sites {
			if slices.Contains(s.Spec.Listeners, l.ID) && len(s.Spec.Certificates) > 0 {
				l.Spec.TLS.DefaultCertificate = s.Spec.Certificates[0]
				break
			}
		}
	}
}

// placeholderRE matches Caddy placeholders such as {host} and
// {http.request.uri.path}.
var placeholderRE = regexp.MustCompile(`\{[a-zA-Z0-9_.\-\[\]:>]+\}`)

// placeholders translates the Caddy placeholders that have an nginx
// variable; others are left as written.
func placeholders(s string) string {
	return placeholderRE.ReplaceAllStringFunc(s, func(p string) string {
		name := p[1 : len(p)-1]
		if v, ok := placeholderVars[name]; ok {
			return v
		}
		for _, pre := range []string{"http.request.header.", "header."} {
			if h, ok := strings.CutPrefix(name, pre); ok {
				return "${http_" + strings.ReplaceAll(strings.ToLower(h), "-", "_") + "}"
			}
		}
		for _, pre := range []string{"http.request.uri.query.", "query."} {
			if q, ok := strings.CutPrefix(name, pre); ok {
				return "${arg_" + q + "}"
			}
		}
		for _, pre := range []string{"http.request.cookie.", "cookie."} {
			if q, ok := strings.CutPrefix(name, pre); ok {
				return "${cookie_" + q + "}"
			}
		}
		return p
	})
}

var placeholderVars = map[string]string{
	"host":                                 "$host",
	"hostport":                             "$http_host",
	"http.request.host":                    "$host",
	"http.request.hostport":                "$http_host",
	"uri":                                  "$request_uri",
	"http.request.uri":                     "$request_uri",
	"path":                                 "$uri",
	"http.request.uri.path":                "$uri",
	"query":                                "$args",
	"http.request.uri.query":               "$args",
	"method":                               "$request_method",
	"http.request.method":                  "$request_method",
	"scheme":                               "$scheme",
	"http.request.scheme":                  "$scheme",
	"remote_host":                          "$remote_addr",
	"remote":                               "$remote_addr",
	"client_ip":                            "$remote_addr",
	"http.request.remote.host":             "$remote_addr",
	"remote_port":                          "$remote_port",
	"http.request.remote.port":             "$remote_port",
	"http.request.port":                    "$server_port",
	"port":                                 "$server_port",
	"http.request.proto":                   "$server_protocol",
	"http.request.tls.server_name":         "$ssl_server_name",
	"http.request.uuid":                    "$request_id",
	"http.reverse_proxy.upstream.hostport": "$upstream_addr",
	"upstream_hostport":                    "$upstream_addr",
}
