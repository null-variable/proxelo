package caddy

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"maps"
	"math"
	"math/big"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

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
		pages:       map[*Directive][]model.ErrorPage{},
		env:         env,
		files:       files,
		names:       importer.Names{},
		listeners:   map[string]*model.Listener{},
		upstreams:   map[string]string{},
		policies:    map[string]string{},
		snippets:    map[string]*Directive{},
		named:       map[string]*Directive{},
		namedRoutes: map[string]*Directive{},
		invoked:     map[string]bool{},
	}
	c.report.Counts = map[importer.Class]int{}
	if len(tree) > 0 {
		c.main = tree[0].File
	}
	var sites []*Directive
	for _, d := range tree {
		switch {
		case d.Name == "":
			c.global(d)
		case strings.HasPrefix(d.Name, "(") && strings.HasSuffix(d.Name, ")"):
			c.snippets[strings.TrimSuffix(strings.TrimPrefix(d.Name, "("), ")")] = d
		case strings.HasPrefix(d.Name, "&(") && strings.HasSuffix(d.Name, ")"):
			c.namedRoutes[strings.TrimSuffix(strings.TrimPrefix(d.Name, "&("), ")")] = d
			c.note(d, importer.Converted, "")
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
	// Error pages made from a directive's handle_response blocks.
	pages map[*Directive][]model.ErrorPage
	env   map[string]string
	files Files
	// Path of the main Caddyfile.
	main   string
	cfg    model.Config
	report importer.Report
	names  importer.Names
	// Global options.
	email     string
	httpPort  string
	httpsPort string
	autoHTTPS string
	// acme_dns: the DNS-01 provider of sites without their own.
	acmeDNS *model.ACMEDNS
	// Listener address to listener.
	listeners map[string]*model.Listener
	// Upstream key (targets and TLS) to ID.
	upstreams map[string]string
	// Policy key to ID, one policy per identical spec.
	policies map[string]string
	snippets map[string]*Directive
	// Named routes &(name), and those already invoked.
	namedRoutes map[string]*Directive
	invoked     map[string]bool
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
	// certificate; "internal" gets a self-signed one.
	dns  *model.ACMEDNS
	cert string
	// tls internal: a self-signed certificate instead of ACME.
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
			c.acmeDNS = c.dnsProvider(e)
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
	if len(matched) == 0 && path.IsAbs(name) {
		// An archive of the Caddy directory has /etc/caddy/sites/* at
		// its top.
		matched = importer.Rebase(c.files, pattern, path.Dir(c.main))
	}
	slices.Sort(matched)
	if len(matched) == 0 {
		if strings.ContainsAny(pattern, "*?[") {
			c.note(d, importer.ConvertedWithNote, "the pattern matches no file in the upload; upload an archive of the Caddy directory if it should")
		} else {
			c.note(d, importer.Unsupported, "no snippet or file "+name+" in the upload; upload an archive of the Caddy directory")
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
	return c.listenerAt("0.0.0.0:"+port, tls)
}

// listenerAt returns the listener for an address, creating it.
func (c *converter) listenerAt(addr string, tls bool) *model.Listener {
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
	c.block(s, body, &s.scope, &s.routes, sitePath, false)
	if len(s.routes) == 0 && site.Spec.Return == nil {
		// Caddy answers 200 with an empty body when nothing handles a
		// request.
		r := c.route(site.Name, model.PathMatch{Type: model.PathPrefix, Value: "/"})
		r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200}}
		s.routes = append(s.routes, r.ID)
	}
	site.Spec.Routes = s.routes
	site.Spec.Policies = append(site.Spec.Policies, c.scopePolicies(&s.scope, true)...)
	// Caddy sends a Location as it is written, a path included.
	site.Spec.HTTP = &model.HTTPSettings{MaxBodySize: s.scope.maxBody, AbsoluteRedirect: new(bool)}
	if https {
		dns := s.dns
		if !s.dnsWanted {
			dns = c.acmeDNS
		}
		hs := &httpsSite{site: site, names: names, dns: dns, cert: s.cert, internal: s.internal, d: d}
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
	auth     *model.ForwardAuthPolicy
	rate     []*model.RateLimitPolicy
	log      *model.AccessLogPolicy
	logOff   bool
	root     string
	// method: what upstreams get in place of the request's own.
	method string
	// intercept: pages for upstream answers.
	intercept []model.ErrorPage
	// request_body max_size.
	maxBody string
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
	if s.auth != nil && (site || s.set["auth"]) {
		f := *s.auth
		out = append(out, c.policy("forward-auth", model.PolicySpec{Type: model.PolicyForwardAuth, ForwardAuth: &f}))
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
	key := fmt.Sprintf("%s:%+v%+v%+v%+v%+v%+v", spec.Type, spec.Headers, spec.Compression, spec.BasicAuth, spec.RateLimit, spec.AccessLog, spec.ForwardAuth)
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
	"reverse_proxy", "php_fastcgi", "invoke", "file_server",
}

// answers are the directives that answer every request they get.
var answers = map[string]bool{"redir": true, "abort": true, "error": true, "respond": true, "static_response": true, "reverse_proxy": true}

// matcher is a request matcher a route can express.
type matcher struct {
	path    model.PathMatch
	methods []string
	headers []model.ValueMatch
	query   []model.ValueMatch
	// CEL conditions, all of which must hold.
	expr []string
	// Additional paths of a path matcher with several, each its own route.
	more []model.PathMatch
	// Strip this prefix before the handler (handle_path).
	strip string
	none  bool
	// file matcher: one of the files under the root, templates, must exist
	// (or, with fileNot, none may).
	files   []string
	fileNot bool
	// The matcher's own root; empty is the block's.
	fileRoot string
}

// hasFile reports a file condition, which only some directives take.
func (m matcher) hasFile() bool { return len(m.files) > 0 }

// handling are the directives that take a matcher: each becomes a route.
var handling = map[string]bool{
	"respond": true, "static_response": true, "reverse_proxy": true, "file_server": true, "abort": true, "error": true,
	"php_fastcgi": true, "redir": true, "handle": true, "handle_path": true, "route": true, "try_files": true,
	"invoke": true,
	// Not handlers, but a matcher puts them under a condition.
	"rewrite": true, "uri": true,
}

// block converts the directives of a site block or a handle block into
// routes appended to routes. prefix limits them to a site address path.
func (c *converter) block(s *siteState, body []*Directive, sc *scope, routes *[]string, prefix string, nested bool) {
	var handlers []handler
	var rewrites []model.Rewrite
	var condRewrites []condRewrite
	var rewriteAt *Directive
	var scoped []scopedDirective
	// Named matchers first: Caddy defines them anywhere in the block.
	for _, d := range body {
		if strings.HasPrefix(d.Name, "@") {
			c.named[d.Name] = d
			c.note(d, importer.Converted, "")
		}
	}
	// Handlers take the scope as it is when they are read; Caddy runs root
	// and method before them wherever they are written.
	for _, d := range body {
		if len(d.Args) == 1 || len(d.Args) == 2 && d.Args[0] == "*" {
			switch v := d.Args[len(d.Args)-1]; d.Name {
			case "root":
				sc.root = v
			case "method":
				sc.method = strings.ToUpper(v)
			}
		}
		if d.Name == "intercept" && (len(d.Args) == 0 || d.Args[0] == "*") {
			sc.intercept = c.responses(s, d)
			if len(sc.intercept) > 0 {
				c.note(d, importer.ConvertedWithNote, responsesNote)
			} else {
				c.note(d, importer.Unsupported, "nothing in it converts")
			}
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
		if len(args) > 0 && (strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "@")) && !handling[d.Name] {
			if !scopable[d.Name] {
				c.note(d, importer.Unsupported, "a matcher on "+d.Name+" is not supported")
				c.skipAll(d.Block, importer.Unsupported, "")
				continue
			}
			sd := scopedDirective{d: d}
			m, note := c.matcher(args[0])
			if note == "" && !m.none {
				plain := len(m.methods) == 0 && len(m.headers) == 0 && len(m.query) == 0 && len(m.expr) == 0 && !m.hasFile() && m.path.Value != ""
				for _, p := range append([]model.PathMatch{m.path}, m.more...) {
					plain = plain && p.Type != model.PathRegex
				}
				if plain {
					sd.paths = append([]model.PathMatch{m.path}, m.more...)
				}
				sd.expr, note = c.matcherExpr(args[0])
			}
			if m.none || note != "" {
				c.note(d, importer.Unsupported, note)
				c.skipAll(d.Block, importer.Unsupported, "")
				continue
			}
			// The directive sets a scope of its own whose policies go on
			// the routes for the matcher's requests.
			sd.sc = sc.clone()
			c.policyDirective(d, args[1:], &sd.sc)
			scoped = append(scoped, sd)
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
			c.encode(d, args, sc)
		case "header":
			c.header(d, args, sc)
		case "basic_auth", "basicauth":
			c.basicAuth(d, args, sc)
		case "rate_limit":
			c.rateLimit(d, sc)
		case "forward_auth":
			c.forwardAuth(d, args, sc)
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
				rewriteAt = d
				conds, note := rewriteCond(m)
				if note != "" {
					c.report.Entries[len(c.report.Entries)-1].Class = importer.Unsupported
					c.report.Entries[len(c.report.Entries)-1].Note = note
					c.report.Counts[importer.Converted]--
					c.report.Counts[importer.Unsupported]++
				} else if len(conds) > 0 || m.hasFile() {
					condRewrites = append(condRewrites, condRewrite{d: d, conds: conds, m: m, steps: rw})
				} else {
					rewrites = append(rewrites, rw...)
				}
			}
		case "respond", "reverse_proxy", "file_server", "abort", "error", "php_fastcgi", "static_response", "invoke":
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
			c.bind(s, d, args)
		case "request_body":
			c.requestBody(d, sc)
		case "vars":
			c.vars(d, args, &rewrites)
		case "map":
			c.caddyMap(d, args)
		case "skip_log", "log_skip":
			sc.logOff = true
			sc.log = nil
			sc.mark("log")
			c.note(d, importer.Converted, "")
		case "handle_errors":
			c.handleErrors(s, d, args)
		case "metrics":
			c.note(d, importer.Replaced, "the proxy serves Prometheus metrics on its --metrics address")
			c.skipAll(d.Block, importer.Replaced, "")
		case "push":
			c.note(d, importer.Replaced, "browsers dropped HTTP/2 server push; use 103 Early Hints or preload links")
			c.skipAll(d.Block, importer.Replaced, "")
		case "tracing":
			c.note(d, importer.Replaced, "the proxy passes traceparent through; metrics are on its --metrics address")
			c.skipAll(d.Block, importer.Replaced, "")
		case "method":
			if len(args) == 1 {
				c.note(d, importer.ConvertedWithNote, "changes the method sent by reverse_proxy; other handlers and matchers see the client's")
			} else {
				c.note(d, importer.Unsupported, "needs a method")
			}
		case "intercept":
			if len(args) > 0 {
				c.note(d, importer.Unsupported, "a matcher on intercept is not supported")
				c.skipAll(d.Block, importer.Unsupported, "")
			}
		case "templates":
			c.note(d, importer.Unsupported, "Go templates do not run in the proxy; a filters policy with ssi includes files and variables, a wasm policy runs code")
			c.skipAll(d.Block, importer.Unsupported, "")
		case "acme_server":
			c.note(d, importer.Unsupported, "Proxelo is not a certificate authority; run one such as step-ca and proxy to it")
			c.skipAll(d.Block, importer.Unsupported, "")
		case "fs":
			c.note(d, importer.Unsupported, "files are served from the proxy's disk; mount the file system there")
			c.skipAll(d.Block, importer.Unsupported, "")
		default:
			c.note(d, importer.Unsupported, "")
			c.skipAll(d.Block, importer.Unsupported, "")
		}
	}
	// Rewrites under a matcher run when it holds; a file test needs the
	// block's root, known only now.
	for _, fr := range condRewrites {
		if fr.m.hasFile() && fr.m.fileRoot == "" && sc.root == "" {
			c.note(fr.d, importer.Unsupported, "a file matcher needs a root")
			continue
		}
		rewrites = append(rewrites, fr.rewrites(sc.root)...)
	}
	if len(rewrites) > 0 && !nested {
		s.site.Spec.Rewrite = append(s.site.Spec.Rewrite, rewrites...)
	}
	start := len(*routes)
	c.handlers(s, handlers, routes, prefix)
	if len(rewrites) > 0 && nested {
		// They change only this block's requests, once a route took them.
		for _, id := range (*routes)[start:] {
			r := c.byID(id)
			r.Spec.Rewrite = stay(slices.Concat(rewrites, r.Spec.Rewrite))
			if p := r.Spec.Match.Path; p.Value != "/" {
				c.note(rewriteAt, importer.ConvertedWithNote, "path matchers after it in the block see the path before the rewrite")
			}
		}
	}
	for _, sd := range scoped {
		c.scope(sd, routes, start)
	}
}

// stay makes rewrite steps all run and keep the request in its route.
func stay(steps []model.Rewrite) []model.Rewrite {
	var plain func([]model.Rewrite) []model.Rewrite
	plain = func(in []model.Rewrite) []model.Rewrite {
		var out []model.Rewrite
		for _, r := range in {
			if r.Break {
				continue
			}
			if r.Flag == model.RewriteLast || r.Flag == model.RewriteBreak {
				r.Flag = model.RewriteNext
			}
			if r.If != nil {
				cond := *r.If
				cond.Then = plain(cond.Then)
				r.If = &cond
			}
			out = append(out, r)
		}
		return out
	}
	return append(plain(steps), model.Rewrite{Break: true})
}

// scopable are the directives that take a path matcher by limiting their
// policies to the routes for it.
var scopable = map[string]bool{"header": true, "basic_auth": true, "basicauth": true, "forward_auth": true, "request_header": true, "encode": true, "skip_log": true, "log_skip": true}

// scopedDirective is a policy directive limited to some requests: those on
// paths or, without paths, those the CEL condition expr holds for. expr is
// set for both.
type scopedDirective struct {
	d     *Directive
	paths []model.PathMatch
	expr  string
	sc    scope
}

// matcherExpr is a matcher as one CEL condition; note says why it cannot be.
func (c *converter) matcherExpr(tok string) (expr, note string) {
	lines := []*Directive{{Name: "path", Args: []string{tok}}}
	if d := c.named[tok]; d != nil {
		lines = matcherLines(d)
	}
	var parts []string
	for _, e := range lines {
		inner, neg := []*Directive{e}, e.Name == "not"
		if neg {
			inner = e.Block
			if len(e.Args) > 0 {
				inner = []*Directive{{Name: e.Args[0], Args: e.Args[1:], File: e.File, Line: e.Line, Block: e.Block}}
			}
		}
		var all []string
		for _, x := range inner {
			p, note := condition(x)
			if note != "" {
				return "", "the " + x.Name + " matcher does not limit a policy: " + note
			}
			all = append(all, "("+p+")")
		}
		if len(all) == 0 {
			return "", "an empty matcher"
		}
		p := strings.Join(all, " && ")
		if neg {
			p = "!(" + p + ")"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, " && "), ""
}

// policyDirective applies a directive that sets policies to sc.
func (c *converter) policyDirective(d *Directive, args []string, sc *scope) {
	switch d.Name {
	case "header":
		c.header(d, args, sc)
	case "basic_auth", "basicauth":
		c.basicAuth(d, args, sc)
	case "forward_auth":
		c.forwardAuth(d, args, sc)
	case "request_header":
		c.requestHeader(d, args, sc)
	case "encode":
		c.encode(d, args, sc)
	case "skip_log", "log_skip":
		sc.logOff = true
		sc.log = nil
		sc.mark("log")
		c.note(d, importer.Converted, "")
	}
}

// scope puts sd's policies on the block's routes (from start on) under
// one of its paths, and on a copy, limited to the path, of each route
// that takes more than it.
func (c *converter) scope(sd scopedDirective, routes *[]string, start int) {
	pols := c.scopePolicies(&sd.sc, false)
	if len(pols) == 0 {
		return
	}
	under := func(p, scope model.PathMatch) bool {
		switch scope.Type {
		case model.PathExact:
			return p.Type == model.PathExact && p.Value == scope.Value
		case model.PathPrefix, model.PathPrefixPriority:
			return (p.Type == model.PathExact || p.Type == model.PathPrefix || p.Type == model.PathPrefixPriority) && strings.HasPrefix(p.Value, scope.Value)
		}
		return p == scope
	}
	covers := func(p, scope model.PathMatch) bool {
		return (p.Type == model.PathPrefix || p.Type == model.PathPrefixPriority) && strings.HasPrefix(scope.Value, p.Value) && p.Value != scope.Value
	}
	// limited puts before each route a copy with the policies for the
	// requests the condition holds for: of the routes on one path the
	// first whose conditions hold is taken.
	limited := func(want func(*model.Route) bool) {
		for i := start; i < len(*routes); i++ {
			r := c.byID((*routes)[i])
			if !want(r) {
				continue
			}
			cp := c.copyRoute(r, r.Spec.Match.Path)
			if e := cp.Spec.Match.Expr; e != "" {
				cp.Spec.Match.Expr = "(" + e + ") && " + sd.expr
			} else {
				cp.Spec.Match.Expr = sd.expr
			}
			cp.Spec.Policies = append(cp.Spec.Policies, pols...)
			*routes = slices.Insert(*routes, i, cp.ID)
			i++
		}
	}
	if len(sd.paths) == 0 {
		limited(func(*model.Route) bool { return true })
		return
	}
	// A regex route takes requests on the paths from the prefix routes.
	limited(func(r *model.Route) bool { return r.Spec.Match.Path.Type == model.PathRegex })
	ids := slices.Clone((*routes)[start:])
	for _, path := range sd.paths {
		exact := false
		for _, id := range ids {
			r := c.byID(id)
			if under(r.Spec.Match.Path, path) {
				r.Spec.Policies = append(r.Spec.Policies, pols...)
				exact = exact || r.Spec.Match.Path.Value == path.Value && !r.Spec.Match.HasConditions()
			}
		}
		if exact {
			continue
		}
		// Copy the routes that take requests on path for it, most
		// specific first, each with its conditions.
		var best *model.Route
		for _, id := range ids {
			r := c.byID(id)
			if covers(r.Spec.Match.Path, path) && (best == nil || len(r.Spec.Match.Path.Value) > len(best.Spec.Match.Path.Value)) {
				best = r
			}
		}
		if best == nil {
			continue
		}
		for _, id := range ids {
			r := c.byID(id)
			if r.Spec.Match.Path != best.Spec.Match.Path {
				continue
			}
			cp := c.copyRoute(r, path)
			cp.Spec.Policies = append(cp.Spec.Policies, pols...)
			*routes = append(*routes, cp.ID)
		}
	}
}

// copyRoute adds a copy of r matching path, with copies of its children:
// a route is placed once.
func (c *converter) copyRoute(r *model.Route, path model.PathMatch) *model.Route {
	cp := c.route(routeName(r.Name, path), path)
	spec := r.Spec
	spec.Match.Path = path
	spec.Rewrite = slices.Clone(r.Spec.Rewrite)
	spec.Policies = slices.Clone(r.Spec.Policies)
	spec.Children = nil
	for _, id := range r.Spec.Children {
		ch := c.byID(id)
		p := ch.Spec.Match.Path
		switch p.Type {
		case model.PathExact, model.PathPrefix, model.PathPrefixPriority:
			// A child outside the copy's prefix takes none of its requests.
			if !strings.HasPrefix(p.Value, path.Value) {
				if !strings.HasPrefix(path.Value, p.Value) || p.Type == model.PathExact {
					continue
				}
				p.Value = path.Value
			}
		}
		spec.Children = append(spec.Children, c.copyRoute(ch, p).ID)
	}
	cp.Spec = spec
	return cp
}

func (c *converter) byID(id string) *model.Route {
	return c.cfg.Routes[slices.IndexFunc(c.cfg.Routes, func(x *model.Route) bool { return x.ID == id })]
}

// requestBody converts request_body: max_size becomes the largest body
// accepted (413 above it).
func (c *converter) requestBody(d *Directive, sc *scope) {
	ok := false
	for _, e := range d.Block {
		if e.Name != "max_size" {
			c.note(e, importer.Unsupported, "")
			continue
		}
		v := strings.ToLower(first(e.Args))
		size, err := humanSize(v)
		if err != nil {
			c.note(e, importer.Unsupported, err.Error())
			continue
		}
		sc.maxBody = size
		sc.mark("body")
		ok = true
		c.note(e, importer.Converted, "")
	}
	if ok {
		c.note(d, importer.Converted, "")
	} else {
		c.note(d, importer.Unsupported, "needs max_size")
	}
}

// humanSize turns a Caddy size ("10MB", "1GiB", "512kb") into a size such
// as "10m"; decimal units are rounded up to whole binary ones.
func humanSize(v string) (string, error) {
	i := strings.IndexFunc(v, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	num, unit := v, ""
	if i >= 0 {
		num, unit = v[:i], strings.TrimSpace(v[i:])
	}
	f, err := strconv.ParseFloat(num, 64)
	if err != nil || f < 0 {
		return "", fmt.Errorf("bad size %q", v)
	}
	mult := map[string]float64{"": 1, "b": 1, "k": 1e3, "kb": 1e3, "kib": 1 << 10, "m": 1e6, "mb": 1e6, "mib": 1 << 20, "g": 1e9, "gb": 1e9, "gib": 1 << 30}[unit]
	if mult == 0 {
		return "", fmt.Errorf("bad size unit %q", unit)
	}
	n := uint64(math.Ceil(f * mult))
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return strconv.FormatUint(n>>30, 10) + "g", nil
	case n >= 1<<20 && n%(1<<20) == 0:
		return strconv.FormatUint(n>>20, 10) + "m", nil
	case n >= 1<<10 && n%(1<<10) == 0:
		return strconv.FormatUint(n>>10, 10) + "k", nil
	}
	return strconv.FormatUint(n, 10), nil
}

// vars converts vars: each name and value becomes a set rewrite at the
// site, so {vars.name} and {http.vars.name} read $name.
func (c *converter) vars(d *Directive, args []string, rewrites *[]model.Rewrite) {
	pairs := [][]string{}
	if len(args) > 0 {
		pairs = append(pairs, args)
	}
	for _, e := range d.Block {
		pairs = append(pairs, append([]string{e.Name}, e.Args...))
	}
	ok := len(pairs) > 0
	for _, p := range pairs {
		if len(p) != 2 || !varName.MatchString(p[0]) {
			ok = false
			continue
		}
		*rewrites = append(*rewrites, model.Rewrite{Set: &model.RewriteSet{Variable: p[0], Value: placeholders(p[1])}})
	}
	if ok {
		c.note(d, importer.Converted, "")
	} else {
		c.note(d, importer.Unsupported, "needs names of lowercase letters, digits and _, each with one value")
	}
	for _, e := range d.Block {
		c.note(e, importer.Converted, "")
	}
}

var varName = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)

// caddyMap converts map: a lookup per destination over the source, its
// entries exact keys or ~regex ones, with default.
func (c *converter) caddyMap(d *Directive, args []string) {
	if len(args) < 2 {
		c.note(d, importer.Unsupported, "needs a source and destinations")
		c.skipAll(d.Block, importer.Unsupported, "")
		return
	}
	src := placeholders(args[0])
	var dests []string
	for _, a := range args[1:] {
		v := strings.TrimSuffix(strings.TrimPrefix(a, "{"), "}")
		v = strings.TrimPrefix(strings.TrimPrefix(v, "http.vars."), "vars.")
		if !varName.MatchString(v) {
			c.note(d, importer.Unsupported, "a destination must be a plain name, not "+a)
			c.skipAll(d.Block, importer.Unsupported, "")
			return
		}
		dests = append(dests, v)
	}
	tables := make([]*model.MapTable, len(dests))
	for i := range tables {
		tables[i] = &model.MapTable{}
	}
	for _, e := range d.Block {
		vals := e.Args
		if len(vals) == 0 || len(vals) > len(dests) {
			c.note(e, importer.Unsupported, "needs one output per destination")
			continue
		}
		for i, v := range vals {
			if v == "-" {
				continue
			}
			v = placeholders(v)
			switch {
			case e.Name == "default":
				tables[i].Default = v
			case strings.HasPrefix(e.Name, "~"):
				tables[i].Entries = append(tables[i].Entries, model.MapEntry{Match: model.MapRegex, Key: e.Name[1:], Value: v})
			default:
				tables[i].Entries = append(tables[i].Entries, model.MapEntry{Key: e.Name, Value: v})
			}
		}
		c.note(e, importer.Converted, "")
	}
	for i, v := range dests {
		l := &model.Lookup{Meta: meta(model.LookupKind, c.names.Unique("lookups", strings.ReplaceAll(v, "_", "-")))}
		l.Spec = model.LookupSpec{Type: model.LookupMap, Variable: v, Source: src, Map: tables[i]}
		c.cfg.Lookups = append(c.cfg.Lookups, l)
	}
	c.note(d, importer.ConvertedWithNote, "a lookup per destination; read it as {vars.NAME}")
}

// handleErrors converts handle_errors: the codes it takes (all 4xx and 5xx
// without any) go to a route of the site, which its block's handler
// answers. Inside it {err.status_code} is $status.
func (c *converter) handleErrors(s *siteState, d *Directive, args []string) {
	var codes []uint32
	for _, a := range args {
		switch {
		case len(a) == 3 && strings.HasSuffix(a, "xx") && (a[0] == '4' || a[0] == '5'):
			lo := uint32(a[0]-'0') * 100
			for n := lo; n < lo+100; n++ {
				codes = append(codes, n)
			}
		default:
			n, err := strconv.Atoi(a)
			if err != nil || n < 300 || n > 599 {
				c.note(d, importer.Unsupported, "bad status "+a)
				c.skipAll(d.Block, importer.Unsupported, "")
				return
			}
			codes = append(codes, uint32(n))
		}
	}
	if len(codes) == 0 {
		for n := uint32(400); n < 600; n++ {
			codes = append(codes, n)
		}
	}
	id := c.errorRoute(s, d)
	if id == "" {
		c.note(d, importer.Unsupported, "nothing in the block handles the errors")
		return
	}
	s.site.Spec.ErrorPages = append(s.site.Spec.ErrorPages, model.ErrorPage{Codes: codes, Route: id, Status: c.pageStatus(id), KeepStatus: true})
	c.note(d, importer.Converted, "")
}

// errorRoute makes the named route that d's block answers errors with; ""
// when nothing in it handles them.
func (c *converter) errorRoute(s *siteState, d *Directive) string {
	var inner []string
	saved := c.named
	c.named = maps.Clone(c.named)
	sc := s.scope.clone()
	sc.intercept = nil
	c.block(s, c.inline(d.Block), &sc, &inner, "", true)
	c.named = saved
	if len(inner) == 0 {
		return ""
	}
	// The block's routes become a named route: the first is the handler,
	// the others are reached as its children.
	h := c.route(s.site.Name+"-errors", model.PathMatch{Type: model.PathPrefix, Value: "/"})
	h.Spec.Children = inner
	h.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200}}
	if len(inner) == 1 {
		in := c.byID(inner[0])
		if in.Spec.Match.Path == (model.PathMatch{Type: model.PathPrefix, Value: "/"}) && !in.Spec.Match.HasConditions() {
			h.Spec = in.Spec
			c.cfg.Routes = slices.DeleteFunc(c.cfg.Routes, func(x *model.Route) bool { return x == in })
		}
	}
	return h.ID
}

// pageStatus is the status of handle_errors' answers: files keep the
// error's (nil), as Caddy's file_server does there; a respond or an
// upstream decides its own (0).
func (c *converter) pageStatus(id string) *uint32 {
	r := c.byID(id)
	files := r.Spec.Action.Type == model.ActionStatic
	for _, ch := range r.Spec.Children {
		files = files || c.pageStatus(ch) == nil
	}
	if files {
		return nil
	}
	return new(uint32)
}

const responsesNote = "the proxy's own errors with these statuses are answered the same way; handle_errors does not apply on these routes"

// responses converts the handle_response blocks of an intercept or
// reverse_proxy: error pages for the statuses their matchers name.
func (c *converter) responses(s *siteState, d *Directive) []model.ErrorPage {
	if pages, ok := c.pages[d]; ok {
		return pages
	}
	codes := map[string][]uint32{}
	for _, e := range d.Block {
		if !strings.HasPrefix(e.Name, "@") {
			continue
		}
		lines := matcherLines(e)
		if len(lines) == 1 && lines[0].Name == "status" {
			codes[e.Name] = statuses(lines[0].Args)
		}
		if len(codes[e.Name]) > 0 {
			c.note(e, importer.Converted, "")
		} else {
			c.note(e, importer.Unsupported, "only statuses from 300 to 599 pick a response")
		}
	}
	var pages []model.ErrorPage
	for _, e := range d.Block {
		if e.Name != "handle_response" {
			if d.Name == "intercept" && !strings.HasPrefix(e.Name, "@") {
				c.note(e, importer.Unsupported, "")
				c.skipAll(e.Block, importer.Unsupported, "")
			}
			continue
		}
		cs := codes[first(e.Args)]
		if len(cs) == 0 {
			c.note(e, importer.Unsupported, "needs a matcher of statuses from 300 to 599")
			c.skipAll(e.Block, importer.Unsupported, "")
			continue
		}
		id := c.errorRoute(s, e)
		if id == "" {
			c.note(e, importer.Unsupported, "nothing in the block answers")
			continue
		}
		// The handler's own status, 200 for a file.
		pages = append(pages, model.ErrorPage{Codes: cs, Route: id, Status: new(uint32)})
		c.note(e, importer.Converted, "")
	}
	c.pages[d] = pages
	return pages
}

// statuses reads "404" and "5xx"; nil when one is not from 300 to 599.
func statuses(args []string) []uint32 {
	var out []uint32
	for _, a := range args {
		lo, hi := a, a
		if x, ok := strings.CutSuffix(a, "xx"); ok {
			lo, hi = x+"00", x+"99"
		}
		n, err := strconv.ParseUint(lo, 10, 32)
		m, err2 := strconv.ParseUint(hi, 10, 32)
		if err != nil || err2 != nil || n < 300 || m > 599 {
			return nil
		}
		for ; n <= m; n++ {
			out = append(out, uint32(n))
		}
	}
	return out
}

// bind converts bind: the site's listeners bind the address instead of
// every address, one listener per address and port.
func (c *converter) bind(s *siteState, d *Directive, args []string) {
	if len(args) == 0 {
		c.note(d, importer.Unsupported, "needs an address")
		return
	}
	var ls []string
	for _, id := range s.site.Spec.Listeners {
		l := c.listenerByID(id)
		_, port, _ := net.SplitHostPort(l.Spec.Address)
		for _, a := range args {
			a = strings.TrimPrefix(strings.TrimPrefix(a, "tcp/"), "tcp4/")
			a = strings.TrimPrefix(a, "tcp6/")
			if strings.Contains(a, "/") || net.ParseIP(strings.Trim(a, "[]")) == nil {
				c.note(d, importer.Unsupported, "only IP addresses are supported, not "+a)
				return
			}
			b := c.listenerAt(net.JoinHostPort(strings.Trim(a, "[]"), port), l.Spec.TLS != nil)
			ls = appendUnique(ls, b.ID)
		}
	}
	s.site.Spec.Listeners = ls
	c.note(d, importer.Converted, "")
}

func (c *converter) listenerByID(id string) *model.Listener {
	return c.cfg.Listeners[slices.IndexFunc(c.cfg.Listeners, func(l *model.Listener) bool { return l.ID == id })]
}

// encode reads an encode directive into sc.
func (c *converter) encode(d *Directive, args []string, sc *scope) {
	sc.encode = encode(args)
	sc.mark("encode")
	c.note(d, importer.Converted, "")
	for _, e := range d.Block {
		switch e.Name {
		case "gzip", "zstd", "br":
			sc.encode.Encodings = appendUnique(sc.encode.Encodings, e.Name)
			if e.Name == "gzip" && len(e.Args) > 0 {
				if n, err := strconv.Atoi(e.Args[0]); err == nil && n >= 1 && n <= 9 {
					sc.encode.GzipLevel = uint32(n)
				}
			}
			c.note(e, importer.Converted, "")
		case "minimum_length":
			sc.encode.MinLength = first(e.Args)
			c.note(e, importer.Converted, "")
		default:
			c.note(e, importer.Unsupported, "")
		}
	}
}

func matchKey(m matcher) string {
	return fmt.Sprintf("%v%v%v%v%v%v", m.path, m.more, m.methods, m.headers, m.query, m.expr)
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
	seen, php := map[string]bool{}, map[string]bool{}
	// The first route per match key and the index of its handler, for the
	// file-matched handlers before it.
	firstRoute, firstAt := map[string]string{}, map[string]int{}
	// The prefixes earlier directives answer every request on. Routes go
	// by the longest path, but in Caddy a later directive gets none of
	// them, however long its path; one directive's own go longest first.
	type answered struct{ name, prefix string }
	var all []answered
	shadowed := func(h handler, p model.PathMatch) bool {
		return p.Type != model.PathRegex && slices.ContainsFunc(all, func(a answered) bool {
			return a.name != h.d.Name && strings.HasPrefix(p.Value, a.prefix)
		})
	}
	var fileHs []int
	for hi, h := range hs {
		if h.match.hasFile() {
			fileHs = append(fileHs, hi)
			continue
		}
		m := h.match
		if prefix != "" && m.path.Value == "" {
			m.path = pathMatch(prefix)
		}
		if m.path.Value == "" {
			m.path = model.PathMatch{Type: model.PathPrefix, Value: "/"}
		}
		key := matchKey(matcher{path: m.path, more: m.more, methods: m.methods, headers: m.headers, query: m.query, expr: m.expr})
		if seen[key] && h.d.Name == "file_server" && php[key] {
			c.note(h.d, importer.Replaced, "php_fastcgi's route serves the files")
			c.skipAll(h.d.Block, importer.Replaced, "php_fastcgi's route serves the files")
			continue
		}
		if seen[key] || slices.ContainsFunc(append([]model.PathMatch{m.path}, m.more...), func(p model.PathMatch) bool { return shadowed(h, p) }) {
			c.note(h.d, importer.Unsupported, "another handler takes the same requests first")
			c.skipAll(h.d.Block, importer.Unsupported, "")
			continue
		}
		taken := false
		for i, p := range append([]model.PathMatch{m.path}, m.more...) {
			r := c.route(routeName(s.site.Name, p), p)
			r.Spec.Match.Methods = m.methods
			r.Spec.Match.Headers = m.headers
			r.Spec.Match.Query = m.query
			r.Spec.Match.Expr = strings.Join(m.expr, " && ")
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
			if inner.maxBody != "" && inner.set["body"] {
				r.Spec.HTTP = &model.HTTPSettings{MaxBodySize: inner.maxBody}
			}
			*routes = append(*routes, r.ID)
			if i == 0 {
				if _, ok := firstRoute[key]; !ok {
					firstRoute[key], firstAt[key] = r.ID, hi
				}
			}
			taken = true
		}
		// A handler that did not convert leaves its requests to the next.
		seen[key] = taken
		if taken && answers[h.d.Name] && len(m.methods)+len(m.headers)+len(m.query)+len(m.expr) == 0 {
			for _, p := range append([]model.PathMatch{m.path}, m.more...) {
				if p.Type == model.PathPrefix || p.Type == model.PathPrefixPriority {
					all = append(all, answered{h.d.Name, p.Value})
				}
			}
		}
		php[key] = taken && h.d.Name == "php_fastcgi"
	}
	for _, hi := range fileHs {
		c.fileHandler(s, hs[hi], hi, routes, prefix, firstRoute, firstAt, seen)
	}
	// A route with a method or header condition needs a plain route on the
	// same path for the requests it does not take: Caddy answers those
	// with an empty 200.
	for _, h := range hs {
		m := h.match
		if len(m.methods) == 0 && len(m.headers) == 0 && len(m.query) == 0 && len(m.expr) == 0 {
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

// matcherLines are the matchers of a named one: "@x { ... }" has one per
// line, "@x file { ... }" is one with its options.
func matcherLines(d *Directive) []*Directive {
	if len(d.Args) == 0 {
		return d.Block
	}
	return []*Directive{{Name: d.Args[0], Args: d.Args[1:], Block: d.Block, IsBlock: d.IsBlock, File: d.File, Line: d.Line}}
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
	for _, e := range matcherLines(d) {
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
		case "query":
			seen := map[string]bool{}
			for _, a := range e.Args {
				k, v, ok := strings.Cut(a, "=")
				if !ok || seen[k] {
					return matcher{none: true}, "a query matcher needs key=value, each key once"
				}
				seen[k] = true
				if v == "*" {
					m.query = append(m.query, model.ValueMatch{Name: k, Op: model.OpPresent})
				} else {
					m.query = append(m.query, model.ValueMatch{Name: k, Op: model.OpEquals, Value: v})
				}
			}
		case "path_regexp":
			re := e.Args[len(e.Args)-1:]
			if len(re) == 0 {
				return matcher{none: true}, "path_regexp needs a pattern"
			}
			if m.path.Value == "" {
				m.path = model.PathMatch{Type: model.PathRegex, Value: re[0]}
			} else {
				m.expr = append(m.expr, "request.path.matches("+strconv.Quote(re[0])+")")
			}
		case "header_regexp":
			a := e.Args
			if len(a) == 3 {
				a = a[1:]
			}
			if len(a) != 2 {
				return matcher{none: true}, "header_regexp needs a field and a pattern"
			}
			m.headers = append(m.headers, model.ValueMatch{Name: a[0], Op: model.OpRegex, Value: a[1]})
		case "file":
			files, root, note := fileMatch(e)
			if note != "" || m.hasFile() {
				return matcher{none: true}, cmp.Or(note, "one file matcher")
			}
			m.files, m.fileRoot = files, root
		case "not":
			inner := e.Block
			if len(e.Args) > 0 {
				inner = []*Directive{{Name: e.Args[0], Args: e.Args[1:], File: e.File, Line: e.Line, Block: e.Block}}
				if e.Args[0] == "file" {
					inner[0].Block = nil
				}
			}
			if len(inner) == 1 && inner[0].Name == "file" {
				files, root, note := fileMatch(inner[0])
				if note != "" || m.hasFile() {
					return matcher{none: true}, cmp.Or(note, "one file matcher")
				}
				m.files, m.fileRoot, m.fileNot = files, root, true
				continue
			}
			var parts []string
			for _, x := range inner {
				p, note := condition(x)
				if note != "" {
					return matcher{none: true}, note
				}
				parts = append(parts, p)
			}
			if len(parts) == 0 {
				return matcher{none: true}, "an empty not matcher"
			}
			m.expr = append(m.expr, "!("+strings.Join(parts, " && ")+")")
		default:
			p, note := condition(e)
			if note != "" {
				return matcher{none: true}, "the " + e.Name + " matcher of " + tok + " is not supported: " + note
			}
			m.expr = append(m.expr, p)
		}
	}
	return m, ""
}

// privateRanges are Caddy's private_ranges.
var privateRanges = []string{"192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.1/8", "fd00::/8", "::1/128"}

// condition is a CEL condition over request for one matcher line: what a
// route match has no field for, or any matcher inside not. note says why
// it cannot be one.
func condition(e *Directive) (string, string) {
	q := strconv.Quote
	either := func(parts []string) string {
		if len(parts) == 1 {
			return parts[0]
		}
		return "(" + strings.Join(parts, " || ") + ")"
	}
	if len(e.Args) == 0 {
		return "", e.Name + " needs a value"
	}
	var parts []string
	switch e.Name {
	case "path":
		for _, p := range e.Args {
			switch pm := pathMatch(p); pm.Type {
			case model.PathExact:
				parts = append(parts, "request.path == "+q(pm.Value))
			case model.PathPrefix, model.PathPrefixPriority:
				parts = append(parts, "request.path.startsWith("+q(pm.Value)+")")
			default:
				parts = append(parts, "request.path.matches("+q(pm.Value)+")")
			}
		}
	case "path_regexp":
		parts = append(parts, "request.path.matches("+q(e.Args[len(e.Args)-1])+")")
	case "method":
		for _, x := range e.Args {
			parts = append(parts, "request.method == "+q(strings.ToUpper(x)))
		}
	case "host":
		for _, h := range e.Args {
			h = strings.ToLower(h)
			if rest, ok := strings.CutPrefix(h, "*."); ok {
				parts = append(parts, "request.host.endsWith("+q("."+rest)+")")
			} else if strings.Contains(h, "*") {
				return "", "only a leading *. wildcard"
			} else {
				parts = append(parts, "request.host == "+q(h))
			}
		}
	case "remote_ip", "client_ip":
		for _, a := range e.Args {
			switch {
			case a == "forwarded":
				return "", "forwarded reads X-Forwarded-For; use a realIp policy and client_ip"
			case a == "private_ranges":
				for _, r := range privateRanges {
					parts = append(parts, "cidr("+q(r)+").containsIP(ip(request.remote_addr))")
				}
			case strings.Contains(a, "/"):
				if _, _, err := net.ParseCIDR(a); err != nil {
					return "", "bad range " + a
				}
				parts = append(parts, "cidr("+q(a)+").containsIP(ip(request.remote_addr))")
			default:
				ip := net.ParseIP(a)
				if ip == nil {
					return "", "bad address " + a
				}
				bits := "/128"
				if ip.To4() != nil {
					bits = "/32"
				}
				parts = append(parts, "cidr("+q(a+bits)+").containsIP(ip(request.remote_addr))")
			}
		}
	case "protocol":
		switch p := strings.ToLower(e.Args[0]); p {
		case "http", "https":
			parts = append(parts, "request.scheme == "+q(p))
		default:
			return "", "only http and https"
		}
	case "header":
		name := strings.ToLower(strings.TrimPrefix(e.Args[0], "!"))
		switch {
		case len(e.Args) == 1 && strings.HasPrefix(e.Args[0], "!"):
			parts = append(parts, "!("+q(name)+" in request.headers)")
		case len(e.Args) == 1 || e.Args[1] == "*":
			parts = append(parts, q(name)+" in request.headers")
		default:
			for _, v := range e.Args[1:] {
				parts = append(parts, q(name)+" in request.headers && request.headers["+q(name)+"] == "+q(v))
			}
		}
	case "query":
		for _, a := range e.Args {
			k, v, ok := strings.Cut(a, "=")
			if !ok {
				return "", "query needs key=value"
			}
			if v == "*" {
				parts = append(parts, q(k)+" in request.query")
			} else {
				parts = append(parts, q(k)+" in request.query && request.query["+q(k)+"] == "+q(v))
			}
		}
	default:
		return "", "not supported"
	}
	return either(parts), ""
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
			// Caddy answers 200 with a page that refreshes to the target.
			u := placeholders(to)
			r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200,
				Text: `<!DOCTYPE html><html><head><title>Redirecting...</title><script>window.location.replace("` + u + `");</script><meta http-equiv="refresh" content="0; URL='` + u + `'"></head><body>Redirecting to <a href="` + u + `">` + u + `</a>...</body></html>` + "\n"}}
			r.Spec.Policies = append(r.Spec.Policies, c.policy("html", model.PolicySpec{Type: model.PolicyHeaders, Headers: &model.HeadersPolicy{Response: model.HeaderOps{Set: map[string]string{"Content-Type": "text/html; charset=utf-8"}}}}))
			note(importer.ConvertedWithNote, "the target is not HTML-escaped")
			return true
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
		return c.phpFastCGI(d, args, r, sc, own)
	case "invoke":
		return c.invoke(s, d, args, r, sc, own)
	case "handle", "handle_path", "route":
		// A nested block: its routes become children of r when it is a
		// prefix route, otherwise the first handler of the block is r's.
		var inner []string
		saved := c.named
		c.named = maps.Clone(c.named)
		c.block(s, c.inline(d.Block), sc, &inner, "", true)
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
			if in.Spec.Match.Path == (model.PathMatch{Type: model.PathPrefix, Value: "/"}) && !in.Spec.Match.HasConditions() && len(in.Spec.Children) == 0 {
				r.Spec.Action = in.Spec.Action
				if len(in.Spec.Rewrite) > 0 {
					r.Spec.Rewrite = stay(append(r.Spec.Rewrite, in.Spec.Rewrite...))
				}
				r.Spec.ErrorPages = in.Spec.ErrorPages
				r.Spec.Policies = append(r.Spec.Policies, in.Spec.Policies...)
				c.cfg.Routes = slices.Delete(c.cfg.Routes, idx, idx+1)
				return true
			}
		}
		if t := r.Spec.Match.Path.Type; t != model.PathPrefix && t != model.PathPrefixPriority {
			note(importer.Unsupported, "nested routes need a prefix matcher")
			return false
		}
		base := r.Spec.Match.Path.Value
		strip := ""
		if d.Name == "handle_path" {
			strip = strings.TrimSuffix(base, "/")
		}
		inner = slices.DeleteFunc(inner, func(id string) bool {
			in := c.byID(id)
			p := &in.Spec.Match.Path
			if strip != "" {
				// Matchers inside see the path without the prefix.
				if p.Type == model.PathRegex {
					in.Spec.Match.Path = model.PathMatch{}
					note(importer.Unsupported, "a pattern inside handle_path is not supported")
				} else {
					p.Value = strip + p.Value
				}
				in.Spec.Rewrite = stay(append(slices.Clone(r.Spec.Rewrite), in.Spec.Rewrite...))
			}
			switch {
			case p.Type == model.PathRegex || strings.HasPrefix(p.Value, base):
				return false
			case p.Type != model.PathExact && p.Value != "" && strings.HasPrefix(base, p.Value):
				p.Value = base
				return false
			}
			// It never matches: Caddy tests the full path inside handle.
			c.cfg.Routes = slices.DeleteFunc(c.cfg.Routes, func(x *model.Route) bool { return x == in })
			return true
		})
		r.Spec.Children = inner
		r.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200}}
	default:
		note(importer.Unsupported, "")
		return false
	}
	return true
}

// phpFastCGI converts php_fastcgi: Caddy's expansion is a route that
// sends a directory without index.php a redirect to its slash form,
// tries the file, then {path}/index.php, then index.php, and passes .php
// scripts to FastCGI with SCRIPT_FILENAME under the root. Here a static
// route on r's match does the trying and a .php regex child the passing.
func (c *converter) phpFastCGI(d *Directive, args []string, r *model.Route, sc *scope, own bool) bool {
	note := func(e *Directive, class importer.Class, n string) {
		if own {
			c.note(e, class, n)
		}
	}
	if sc.root == "" || !path.IsAbs(sc.root) {
		note(d, importer.Unsupported, "needs an absolute root")
		return false
	}
	u := model.UpstreamSpec{}
	for _, t := range args {
		addr, ok := fastcgiTarget(t)
		if !ok {
			note(d, importer.Unsupported, "the target "+t+" is not a host:port or unix socket")
			return false
		}
		u.Targets = append(u.Targets, model.Target{Address: addr})
	}
	g := model.GatewayAction{Protocol: model.GatewayFastCGI, DocumentRoot: placeholders(sc.root), SplitPathInfo: `^(.+?\.php)(/.*)$`, Index: "index.php"}
	index := []string{"index.php", "index.html", "index.txt"}
	// A file try_files finds is served by this static route, so a script
	// is never among the files tried: a directory goes through "$uri/" and
	// the index, which redirects internally to the script route.
	tryFiles := []string{"$uri", "$uri/", "/index.php"}
	var notes []string
	for _, e := range d.Block {
		ok, n := true, ""
		switch e.Name {
		case "to":
			for _, t := range e.Args {
				addr, good := fastcgiTarget(t)
				if !good {
					ok, n = false, "the target "+t+" is not a host:port or unix socket"
					break
				}
				u.Targets = append(u.Targets, model.Target{Address: addr})
			}
		case "root":
			if !path.IsAbs(first(e.Args)) {
				ok, n = false, "needs an absolute path"
			} else {
				g.DocumentRoot = placeholders(first(e.Args))
			}
		case "env":
			if len(e.Args) != 2 {
				ok = false
			} else {
				g.Params = append(g.Params, model.GatewayParam{Name: e.Args[0], Value: placeholders(e.Args[1])})
			}
		case "index":
			if first(e.Args) == "off" {
				index, tryFiles = []string{"index.html", "index.txt"}, nil
				g.Index = ""
			} else {
				g.Index = first(e.Args)
				index[0] = g.Index
				tryFiles = []string{"$uri", "$uri/", "/" + g.Index}
			}
		case "try_files":
			tryFiles = nil
			for i, f := range e.Args {
				f = placeholders(f)
				if !strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "$") {
					// Caddy resolves a relative file against the root.
					f = "/" + f
				}
				if i < len(e.Args)-1 && strings.HasSuffix(f, ".php") {
					dir, file := path.Split(f)
					if file != g.Index && file != "index.php" {
						ok, n = false, "a script before the last file would be served as a file"
						break
					}
					f = dir
				}
				tryFiles = append(tryFiles, f)
			}
		case "split":
			if len(e.Args) != 1 || e.Args[0] != ".php" {
				ok, n = false, "only .php"
			}
		case "dial_timeout":
			g.Timeouts.Connect = first(e.Args)
		case "read_timeout":
			g.Timeouts.Read = first(e.Args)
		case "write_timeout":
			g.Timeouts.Send = first(e.Args)
		default:
			ok = false
		}
		if ok {
			note(e, importer.Converted, "")
		} else {
			note(e, importer.Unsupported, n)
		}
	}
	if len(u.Targets) == 0 {
		note(d, importer.Unsupported, "no upstream")
		return false
	}
	g.Upstream = c.upstream(u)
	php := c.route(r.Name+"-php", model.PathMatch{Type: model.PathRegex, Value: `\.php(/|$)`})
	php.Spec.Action = model.Action{Type: model.ActionGateway, Gateway: &g}
	static := model.StaticAction{Root: g.DocumentRoot, Index: index}
	if len(tryFiles) > 1 {
		static.TryFiles = &model.TryFiles{Files: tryFiles[:len(tryFiles)-1], URI: tryFiles[len(tryFiles)-1]}
	}
	r.Spec.Action = model.Action{Type: model.ActionStatic, Static: &static}
	if r.Spec.Match.Path.Type == model.PathPrefix || r.Spec.Match.Path.Type == model.PathPrefixPriority {
		r.Spec.Children = append(r.Spec.Children, php.ID)
	} else {
		notes = append(notes, "scripts are passed only under a prefix matcher")
		c.cfg.Routes = slices.DeleteFunc(c.cfg.Routes, func(x *model.Route) bool { return x == php })
	}
	if own {
		if len(notes) > 0 {
			c.note(d, importer.ConvertedWithNote, strings.Join(notes, "; "))
		} else {
			c.note(d, importer.Converted, "")
		}
	}
	return true
}

// fastcgiTarget is a php_fastcgi target as host:port, Caddy's default
// port being 9000, or unix:/path.
func fastcgiTarget(t string) (string, bool) {
	t = strings.TrimPrefix(t, "fastcgi://")
	if sock, ok := unixSocket(t); ok {
		return sock, sock != ""
	}
	if strings.HasPrefix(t, "{") || t == "" {
		return "", false
	}
	if _, _, err := net.SplitHostPort(t); err == nil {
		return t, true
	}
	return net.JoinHostPort(t, "9000"), true
}

// unixSocket converts Caddy's unix//path dial address to unix:/path; ok
// says it is one, and an empty result that its path is not absolute.
func unixSocket(addr string) (string, bool) {
	path, ok := strings.CutPrefix(addr, "unix/")
	if !ok {
		return "", false
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "{") {
		return "", true
	}
	return "unix:" + path, true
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
		f = placeholders(f)
		if !strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "$") {
			// Caddy resolves a relative file against the root.
			f = "/" + f
		}
		tf.Files = append(tf.Files, f)
	}
	for _, e := range d.Block {
		if !own {
			continue
		}
		switch {
		case e.Name == "policy" && first(e.Args) == "first_exist":
			c.note(e, importer.Converted, "")
		case e.Name == "policy" && first(e.Args) == "first_exist_fallback":
			c.note(e, importer.ConvertedWithNote, "the last file is the fallback either way")
		case e.Name == "policy":
			c.note(e, importer.Unsupported, "only first_exist: the proxy does not compare file sizes or times")
		default:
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
		if n, err := strconv.ParseUint(a[0], 10, 32); err == nil && len(a[0]) == 3 {
			ret.Status = uint32(n)
		} else {
			ret.Text = placeholders(a[0])
		}
	case 2:
		n, err := strconv.ParseUint(a[1], 10, 32)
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
	return model.Action{Type: model.ActionStatic, Static: &model.StaticAction{Root: placeholders(root), Index: []string{"index.html", "index.txt"}, Slashes: model.SlashesCanonical}}
}

func cloneEncode(e *model.CompressionPolicy) *model.CompressionPolicy {
	if e == nil {
		return &model.CompressionPolicy{}
	}
	cp := *e
	return &cp
}

func (c *converter) fileServer(d *Directive, r *model.Route, sc *scope, own bool) {
	a := c.staticAction(sc)
	var notes []string
	var hidden []string
	status := uint32(0)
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
		case "precompressed":
			// gzip_static serves file.gz; br and zstd siblings are not
			// looked for.
			for _, x := range e.Args {
				if x != "gzip" && x != "br" && x != "zstd" {
					ok = false
				}
			}
			if ok {
				sc.encode = cloneEncode(sc.encode)
				sc.encode.Static = "on"
				sc.mark("encode")
				if len(e.Args) == 0 || slices.ContainsFunc(e.Args, func(x string) bool { return x != "gzip" }) {
					notes = append(notes, "only .gz siblings are served")
				}
			}
		case "hide":
			// Caddy hides these names from listings and requests.
			for _, h := range e.Args {
				if strings.ContainsAny(h, "*?[") {
					ok = false
				}
			}
			if ok && len(e.Args) > 0 {
				hidden = append(hidden, e.Args...)
			}
		case "status":
			if n, err := strconv.Atoi(first(e.Args)); err == nil && n >= 200 && n <= 599 {
				status = uint32(n)
			} else {
				ok = false
			}
		case "disable_canonical_uris":
			a.Static.Slashes = model.SlashesAny
		case "pass_thru", "fs":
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
	if len(hidden) > 0 {
		// A request naming a hidden file or directory gets 404. As in
		// Caddy, an absolute path is one of the file system.
		var names, files []string
		for _, h := range hidden {
			if path.IsAbs(h) {
				h = path.Clean(h)
				files = append(files, regexp.QuoteMeta(h))
			} else {
				names = append(names, regexp.QuoteMeta(strings.Trim(h, "/")))
			}
			// An index file is served without its name in the request.
			a.Static.Index = slices.DeleteFunc(a.Static.Index, func(x string) bool {
				if x != path.Base(h) {
					return false
				}
				if path.IsAbs(h) {
					notes = append(notes, x+" is no index file in any directory, not only where it is hidden")
				}
				return true
			})
		}
		hide := func(value, operand string) {
			r.Spec.Rewrite = append(r.Spec.Rewrite, model.Rewrite{If: &model.RewriteIf{Value: value, Op: model.IfRegex, Operand: operand,
				Then: []model.Rewrite{{Return: &model.ReturnAction{Status: 404}}}}})
		}
		if len(names) > 0 {
			hide("$uri", "(^|/)("+strings.Join(names, "|")+")(/|$)")
		}
		if len(files) > 0 {
			hide("$request_filename", "^("+strings.Join(files, "|")+")(/|$)")
		}
		if a.Static.Autoindex != nil {
			notes = append(notes, "listings still show the names of hidden files")
		}
	}
	if status != 0 {
		notes = append(notes, "status is not carried over: files are served with 200")
	}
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
	// Caddy keeps 32 idle connections per host for 2 minutes.
	u := model.UpstreamSpec{Keepalive: caddyKeepalive}
	var tls *model.UpstreamTLS
	h2c := false
	dynamic := ""
	addTarget := func(t string) bool {
		sch, rest, ok := strings.Cut(t, "://")
		if !ok {
			rest, sch = t, ""
		}
		switch sch {
		case "", "http":
		case "h2c":
			h2c = true
		case "https":
			tls = &model.UpstreamTLS{Verify: true, SNI: true}
		default:
			note(d, importer.Unsupported, "scheme "+sch+" is not supported")
			return false
		}
		if sock, ok := unixSocket(rest); ok {
			if tls != nil || sock == "" {
				note(d, importer.Unsupported, "the target "+t+" is not a unix socket path or is over TLS")
				return false
			}
			u.Targets = append(u.Targets, model.Target{Address: sock})
			return true
		}
		if strings.Contains(rest, "{") {
			// A target from the request: the dynamic upstream resolves
			// it per request.
			if dynamic != "" || len(u.Targets) > 0 {
				note(d, importer.Unsupported, "a target with placeholders must be the only one")
				return false
			}
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				rest = rest[:i]
			}
			dynamic = placeholders(rest)
			if placeholderRE.MatchString(strings.ReplaceAll(dynamic, "${", "$")) {
				note(d, importer.Unsupported, "the placeholder in "+t+" has no Proxelo variable")
				return false
			}
			return true
		}
		if dynamic != "" {
			note(d, importer.Unsupported, "a target with placeholders must be the only one")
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
	upURI := ""
	var notes []string
	// lb_try_interval; whether lb_retries set the tries.
	tryInterval, retries := "", false
	var unhealthy struct {
		statuses []string
		count    uint32
	}
	if pages := c.responses(s, d); len(pages) > 0 {
		sc.intercept = pages
		notes = append(notes, responsesNote)
	}
	for _, e := range d.Block {
		ok, n := true, ""
		if strings.HasPrefix(e.Name, "@") {
			continue
		}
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
			case "cookie":
				// Caddy names the cookie lb (the second argument) and keys
				// its value with an HMAC secret; here it is a target route.
				name := "lb"
				if len(e.Args) > 1 {
					name = e.Args[1]
				}
				u.Sticky = &model.Sticky{Type: model.StickyCookie, Cookie: name, HTTPOnly: true}
				n = "clients with Caddy's cookie are balanced again once"
			case "query":
				if len(e.Args) < 2 {
					ok = false
				} else {
					u.Balancing.Algorithm, u.Balancing.Key = model.Hash, "$arg_"+e.Args[1]
				}
			default:
				ok = false
			}
		case "lb_try_duration":
			pa.NextUpstreamTimeout = first(e.Args)
			if pa.Retry == nil {
				// Caddy retries connection failures until the duration
				// ends, waiting lb_try_interval (250ms) between tries.
				pa.Retry = &model.Retry{On: []string{"error", "timeout"}}
			}
		case "lb_try_interval":
			tryInterval = first(e.Args)
		case "lb_retries":
			if v, err := strconv.Atoi(first(e.Args)); err == nil {
				pa.Retry = &model.Retry{On: []string{"error", "timeout"}, Tries: uint32(v + 1)}
				retries = true
			} else {
				ok = false
			}
		case "fail_duration":
			u.PassiveHealth.FailTimeout = first(e.Args)
		case "max_fails":
			if v, err := strconv.ParseUint(first(e.Args), 10, 32); err == nil {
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
			if v, err := strconv.ParseUint(first(e.Args), 10, 32); err == nil {
				c.health(&u).Port = uint32(v)
			} else {
				ok = false
			}
		case "health_fails":
			if v, err := strconv.ParseUint(first(e.Args), 10, 32); err == nil {
				c.health(&u).Fails = uint32(v)
			}
		case "health_passes":
			if v, err := strconv.ParseUint(first(e.Args), 10, 32); err == nil {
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
			ok = c.transport(e, &tls, &pa, &u, &h2c, own)
		case "trusted_proxies":
			// Caddy appends to X-Forwarded-For only from trusted proxies;
			// this proxy appends always, as nginx's $proxy_add_x_forwarded_for.
			n = "X-Forwarded-For is always appended; a realIp policy decides who the client is"
		case "method":
			if len(e.Args) != 1 {
				ok = false
			} else {
				pa.Request = &model.UpstreamRequest{Method: strings.ToUpper(e.Args[0])}
			}
		case "rewrite":
			// The target URI of the request sent upstream.
			if len(e.Args) != 1 {
				ok = false
			} else {
				upURI = placeholders(e.Args[0])
			}
		case "verbose_logs":
			n = "Proxelo logs upstream errors itself"
		case "unhealthy_status":
			// Caddy counts these responses as failures of the passive
			// health check; here a run of them takes the target out.
			for _, a := range e.Args {
				if len(a) != 3 || a[0] != '5' || strings.Trim(a[1:], "0123456789") != "" {
					ok = false
					n = "only 5xx statuses can mark a target unhealthy"
				}
			}
			if ok {
				unhealthy.statuses = e.Args
			}
		case "unhealthy_request_count":
			if v, err := strconv.ParseUint(first(e.Args), 10, 32); err == nil && v > 0 {
				u.CircuitBreaker = &model.CircuitBreaker{MaxRequests: uint32(v)}
				n = "requests over the count get 503 rather than another target"
			} else {
				ok = false
			}
		case "handle_response":
			// Reported by responses.
			continue
		case "dynamic", "lb_retry_match", "replace_status", "copy_response", "copy_response_headers", "unhealthy_latency", "max_conns_per_host", "stream_timeout", "stream_close_delay":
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
	if pa.Retry != nil && pa.Retry.Backoff == "" {
		// Caddy waits lb_try_interval, 250ms by default, before each retry
		// and may pick the same target again.
		iv := cmp.Or(tryInterval, "250ms")
		ivd, err := time.ParseDuration(iv)
		if err == nil && ivd > 0 {
			pa.Retry.Backoff, pa.Retry.MaxBackoff = iv, iv
			if !retries {
				// lb_try_duration alone: as many tries as fit in it.
				total, _ := time.ParseDuration(pa.NextUpstreamTimeout)
				pa.Retry.Tries = uint32(min(total/ivd, 1000)) + 1
			}
		}
	} else if tryInterval != "" {
		notes = append(notes, "lb_try_interval applies only with lb_retries or lb_try_duration")
	}
	if len(unhealthy.statuses) > 0 {
		switch {
		case u.PassiveHealth.FailTimeout == "":
			notes = append(notes, "unhealthy_status has no effect without fail_duration, as in Caddy")
		default:
			gateway := !slices.ContainsFunc(unhealthy.statuses, func(s string) bool { return s != "502" && s != "503" && s != "504" })
			n := uint32(1)
			if m := u.PassiveHealth.MaxFails; m != nil && *m > 0 {
				n = *m
			}
			od := &model.OutlierDetection{BaseEjectionTime: u.PassiveHealth.FailTimeout, MaxEjectionTime: u.PassiveHealth.FailTimeout, MaxEjectionPercent: 100}
			if gateway {
				od.ConsecutiveGatewayErrors = n
				notes = append(notes, "unhealthy_status counts 502, 503 and 504 together with connection failures, in a row")
			} else {
				od.ConsecutiveErrors = n
				notes = append(notes, "unhealthy_status counts every 5xx and connection failure, in a row")
			}
			u.OutlierDetection = od
		}
	}
	if dynamic != "" {
		if u.Sticky != nil || u.HealthCheck != nil || u.Balancing != (model.Balancing{}) {
			notes = append(notes, "balancing and health checks do not apply to a target from the request")
		}
		ds := model.UpstreamSpec{Dynamic: true, TLS: tls, Keepalive: u.Keepalive}
		pa.Upstream = c.upstream(ds)
		pa.Target = dynamic
		notes = append(notes, "the target is resolved with the system resolver; only IP addresses and upstream names work without a resolver")
	} else if len(u.Targets) == 0 {
		note(d, importer.Unsupported, "no upstream")
		return false
	}
	if upURI != "" {
		// The request goes upstream with this URI; routing is unchanged.
		r.Spec.Rewrite = append(r.Spec.Rewrite, model.Rewrite{Regex: "^.*$", Replacement: upURI, Flag: model.RewriteBreak})
	}
	if dynamic != "" {
		return c.finishProxy(d, r, sc, hs, pa, h2c, notes, own)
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
	return c.finishProxy(d, r, sc, hs, pa, h2c, notes, own)
}

// finishProxy sets r's proxy action and takes over the headers of the
// reverse_proxy block.
func (c *converter) finishProxy(d *Directive, r *model.Route, sc *scope, hs scope, pa model.ProxyAction, h2c bool, notes []string, own bool) bool {
	// Caddy passes upstream redirects through as they are.
	pa.Redirects = &model.Redirects{Off: true}
	if sc.method != "" && pa.Request == nil {
		pa.Request = &model.UpstreamRequest{Method: sc.method}
	}
	if h2c {
		if pa.Target != "" || pa.Request != nil {
			c.note(d, importer.Unsupported, "an h2c target with placeholders or a method is not supported")
			return false
		}
		// HTTP/2 without TLS: the grpc action speaks it to any backend.
		g := model.ProxyAction{Upstream: pa.Upstream, Timeouts: pa.Timeouts, Retry: pa.Retry, NextUpstreamTimeout: pa.NextUpstreamTimeout}
		r.Spec.Action = model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: g}}
	} else {
		r.Spec.Action = model.Action{Type: model.ActionProxy, Proxy: &pa}
	}
	if len(sc.intercept) > 0 {
		r.Spec.ErrorPages = sc.intercept
		if h2c {
			r.Spec.Action.Grpc.InterceptErrors = true
		} else {
			pa.InterceptErrors = true
		}
	}
	// The headers the proxy sends are the block's, with header_up applied.
	sc.headers, sc.removed = hs.headers, hs.removed
	sc.response = hs.response
	if hs.set["proxyHeaders"] {
		sc.mark("proxyHeaders")
	}
	if hs.set["headers"] {
		sc.mark("headers")
	}
	if own {
		if len(notes) > 0 {
			c.note(d, importer.ConvertedWithNote, strings.Join(notes, "; "))
		} else {
			c.note(d, importer.Converted, "")
		}
	}
	return true
}

var caddyKeepalive = model.Keepalive{Idle: 32, Timeout: "2m"}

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
func (c *converter) transport(e *Directive, tls **model.UpstreamTLS, pa *model.ProxyAction, u *model.UpstreamSpec, h2c *bool, own bool) bool {
	if first(e.Args) != "http" {
		return false
	}
	idle, kaTimeout := &u.Keepalive.Idle, &u.Keepalive.Timeout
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
		case "keepalive":
			if first(t.Args) == "off" {
				u.Keepalive = model.Keepalive{}
			} else {
				*kaTimeout = first(t.Args)
			}
		case "keepalive_idle_conns", "keepalive_idle_conns_per_host":
			if v, err := strconv.ParseUint(first(t.Args), 10, 32); err == nil {
				*idle = uint32(v)
			} else {
				ok = false
			}
		case "versions":
			for _, v := range t.Args {
				switch v {
				case "1.1", "2":
				case "h2c":
					*h2c = true
				default:
					ok = false
				}
			}
		case "tls_client_auth":
			if len(t.Args) == 2 {
				chain, ok1 := c.files[c.abs(t.File, t.Args[0])]
				key, ok2 := c.files[c.abs(t.File, t.Args[1])]
				if ok1 && ok2 {
					ct := &model.Certificate{Meta: meta(model.CertificateKind, c.names.Unique("certificates", path.Base(t.Args[0])))}
					ct.Spec = model.CertificateSpec{Source: model.CertUpload, ChainPEM: chain, KeyPEM: key}
					c.cfg.Certificates = append(c.cfg.Certificates, ct)
					ensure().Certificate = ct.ID
					break
				}
			}
			ok = false
		case "compression", "max_conns_per_host", "read_buffer", "write_buffer", "max_response_header":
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
	key := fmt.Sprintf("%+v%+v%+v%+v%+v%+v%v%+v", spec.Targets, spec.TLS, spec.Balancing, spec.PassiveHealth, spec.HealthCheck, spec.Sticky, spec.Dynamic, spec.Keepalive)
	if id, ok := c.upstreams[key]; ok {
		return id
	}
	name := "dynamic"
	if len(spec.Targets) > 0 {
		name = spec.Targets[0].Address
	}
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
	scrypt := false
	for i, a := range args {
		switch {
		case i == 0 && (a == "bcrypt" || a == "argon2id" || a == "scrypt"):
			scrypt = a == "scrypt"
		default:
			b.Realm = a
		}
	}
	for _, e := range d.Block {
		switch {
		case scrypt && len(e.Args) == 2:
			// <user> <base64 key> <base64 salt>, with Caddy's default
			// parameters.
			b.Users = append(b.Users, model.BasicUser{Name: e.Name, Hash: "{SCRYPT}" + e.Args[1] + "$" + e.Args[0]})
			c.note(e, importer.Converted, "")
		case scrypt:
			c.note(e, importer.Unsupported, "needs a user, a hash and a salt")
		case len(e.Args) == 1:
			b.Users = append(b.Users, model.BasicUser{Name: e.Name, Hash: e.Args[0]})
			c.note(e, importer.Converted, "")
		default:
			c.note(e, importer.Unsupported, "needs a user and a hash")
		}
	}
	if len(b.Users) == 0 {
		c.note(d, importer.Unsupported, "no users")
		return
	}
	sc.basic = b
	sc.mark("basic")
	c.note(d, importer.Converted, "")
}

// forwardAuth converts forward_auth: each request is checked with a GET to
// uri on the upstreams first, sending the client's headers and
// X-Forwarded-Method, -Proto, -Host and -Uri; a 2xx lets it through with
// copy_headers added, and any other answer is the client's.
func (c *converter) forwardAuth(d *Directive, args []string, sc *scope) {
	u := model.UpstreamSpec{}
	var tls *model.UpstreamTLS
	addTarget := func(t string) bool {
		sch, rest, ok := strings.Cut(t, "://")
		if !ok {
			sch, rest = "", t
		}
		switch sch {
		case "", "http":
		case "https":
			tls = &model.UpstreamTLS{Verify: true, SNI: true}
		default:
			return false
		}
		if sock, ok := unixSocket(rest); ok {
			if tls != nil || sock == "" {
				return false
			}
			u.Targets = append(u.Targets, model.Target{Address: sock})
			return true
		}
		if strings.HasPrefix(rest, "{") {
			return false
		}
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest = rest[:i]
		}
		if _, _, err := net.SplitHostPort(rest); err != nil {
			port := "80"
			if sch == "https" {
				port = "443"
			}
			rest = net.JoinHostPort(rest, port)
		}
		u.Targets = append(u.Targets, model.Target{Address: rest})
		return true
	}
	for _, t := range args {
		if !addTarget(t) {
			c.note(d, importer.Unsupported, "the target "+t+" is not a host:port or unix socket")
			c.skipAll(d.Block, importer.Unsupported, "")
			return
		}
	}
	f := &model.ForwardAuthPolicy{PassDenial: true}
	for _, e := range d.Block {
		ok, n := true, ""
		switch e.Name {
		case "to":
			for _, t := range e.Args {
				ok = ok && addTarget(t)
			}
		case "uri":
			f.URI = placeholders(first(e.Args))
		case "copy_headers":
			names := slices.Clone(e.Args)
			for _, x := range e.Block {
				names = append(names, x.Name)
				c.note(x, importer.Converted, "")
			}
			for _, h := range names {
				if strings.Contains(h, ">") {
					ok, n = false, "renaming a copied header is not supported"
					break
				}
				f.CopyHeaders = append(f.CopyHeaders, h)
			}
		case "transport":
			ok = false
		default:
			ok = false
		}
		if ok {
			c.note(e, importer.Converted, "")
		} else {
			c.note(e, importer.Unsupported, n)
			c.skipAll(e.Block, importer.Unsupported, "")
		}
	}
	if len(u.Targets) == 0 {
		c.note(d, importer.Unsupported, "no upstream")
		return
	}
	u.TLS = tls
	f.Upstream = c.upstream(u)
	sc.auth = f
	sc.mark("auth")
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
			for _, x := range e.Block {
				c.note(x, importer.Replaced, "Proxelo's json format has its own fields")
				c.skipAll(x.Block, importer.Replaced, "")
			}
		case "level":
			c.note(e, importer.Replaced, "access logs have no level")
		case "hostnames", "no_hostname":
			c.note(e, importer.Replaced, "the log applies to the block it is in")
		case "sampling":
			c.note(e, importer.Unsupported, "every request is logged")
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
		c.note(d, importer.ConvertedWithNote, "a self-signed certificate for the site's names replaces Caddy's local CA; clients must trust it")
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
			s.dnsWanted = true
			s.dns = c.dnsProvider(e)
		case "protocols", "ciphers", "curves", "client_auth":
			c.tlsOption(s, e)
		case "alpn":
			c.note(e, importer.Replaced, "listeners offer h2 and http/1.1")
		case "issuer", "ca", "ca_root", "key_type", "eab", "propagation_delay", "propagation_timeout", "resolvers", "dns_ttl", "dns_challenge_override_domain":
			c.note(e, importer.Replaced, "the control plane issues from its --acme-directory")
			c.skipAll(e.Block, importer.Replaced, "")
		case "on_demand":
			c.note(e, importer.ConvertedWithNote, "certificates are issued when the site is applied, for the names it lists; names it does not list get none")
			c.skipAll(e.Block, importer.Replaced, "")
		case "get_certificate", "load":
			c.note(e, importer.Unsupported, "upload the certificate, or let the control plane issue it")
			c.skipAll(e.Block, importer.Unsupported, "")
		case "insecure_secrets_log":
			c.note(e, importer.Unsupported, "")
			c.skipAll(e.Block, importer.Unsupported, "")
		default:
			c.note(e, importer.Unsupported, "")
			c.skipAll(e.Block, importer.Unsupported, "")
		}
	}
}

// caddyDNS maps a Caddy DNS module's options, inline arguments first, to
// the model's fields.
var caddyDNS = map[string]struct {
	provider model.DNSProvider
	args     []string
	opts     map[string]string
}{
	"cloudflare":   {model.DNSCloudflare, []string{"apiToken"}, map[string]string{"api_token": "apiToken"}},
	"route53":      {model.DNSRoute53, nil, map[string]string{"access_key_id": "accessKeyId", "secret_access_key": "secretAccessKey", "region": "region", "hosted_zone_id": ""}},
	"digitalocean": {model.DNSDigitalOcean, []string{"apiToken"}, map[string]string{"auth_token": "apiToken", "api_token": "apiToken"}},
	"gandi":        {model.DNSGandi, []string{"apiToken"}, map[string]string{"bearer_token": "apiToken"}},
	"godaddy":      {model.DNSGoDaddy, []string{"apiToken"}, map[string]string{"api_token": "apiToken"}},
	"porkbun":      {model.DNSPorkbun, nil, map[string]string{"api_key": "apiKey", "api_secret_key": "apiSecret"}},
	"desec":        {model.DNSDeSEC, []string{"apiToken"}, map[string]string{"token": "apiToken"}},
	"duckdns":      {model.DNSDuckDNS, []string{"apiToken"}, map[string]string{"api_token": "apiToken"}},
	"namecheap":    {model.DNSNamecheap, nil, map[string]string{"api_key": "apiKey", "user": "apiUser", "client_ip": "clientIp"}},
	"linode":       {model.DNSLinode, []string{"apiToken"}, map[string]string{"api_token": "apiToken"}},
	"hetzner":      {model.DNSHetzner, []string{"apiToken"}, map[string]string{"api_token": "apiToken"}},
	"rfc2136":      {model.DNSRFC2136, nil, map[string]string{"server": "server", "key_name": "tsigKeyName", "key_alg": "tsigAlgorithm", "key": "tsigSecret"}},
}

// dnsProvider converts a `dns <provider> ...` directive (tls block or
// acme_dns). Nil: not convertible, or credentials are missing; the report
// says which.
func (c *converter) dnsProvider(e *Directive) *model.ACMEDNS {
	name := first(e.Args)
	m, ok := caddyDNS[name]
	if !ok {
		c.note(e, importer.Unsupported, "DNS provider "+name+" is not supported; certificates for its names are issued over HTTP-01, wildcards not at all")
		c.skipAll(e.Block, importer.Unsupported, "")
		return nil
	}
	vals := map[string]string{}
	for i, a := range e.Args[1:] {
		if i < len(m.args) {
			vals[m.args[i]] = a
		}
	}
	for _, x := range e.Block {
		field, ok := m.opts[x.Name]
		switch {
		case !ok:
			c.note(x, importer.Unsupported, "")
		case field == "":
			c.note(x, importer.Replaced, "the zone is found from the names")
		default:
			vals[field] = first(x.Args)
			c.note(x, importer.Converted, "")
		}
	}
	missing := ""
	for k, v := range vals {
		v, miss := c.expandEnv(v)
		vals[k] = v
		if miss != "" && missing == "" {
			missing = miss
		}
	}
	d := &model.ACMEDNS{Provider: m.provider, APIToken: vals["apiToken"], APIKey: vals["apiKey"], APISecret: vals["apiSecret"],
		APIUser: vals["apiUser"], ClientIP: vals["clientIp"],
		AccessKeyID: vals["accessKeyId"], SecretAccessKey: vals["secretAccessKey"], Region: vals["region"],
		Server: vals["server"], TSIGKeyName: vals["tsigKeyName"], TSIGAlgorithm: strings.TrimSuffix(strings.ToLower(vals["tsigAlgorithm"]), "."), TSIGSecret: vals["tsigSecret"]}
	if m.provider == model.DNSGoDaddy {
		// Caddy's godaddy token is "key:secret".
		d.APIKey, d.APISecret, _ = strings.Cut(d.APIToken, ":")
		d.APIToken = ""
	}
	if d.Server != "" {
		if _, _, err := net.SplitHostPort(d.Server); err != nil {
			d.Server = net.JoinHostPort(d.Server, "53")
		}
	}
	var es model.FieldErrors
	d.Validate(&es)
	switch {
	case missing != "":
		c.note(e, importer.ConvertedWithNote, "$"+missing+" is not in the upload's .env; names are issued over HTTP-01, wildcards not at all")
		return nil
	case len(es) > 0:
		c.note(e, importer.ConvertedWithNote, es[0].Path+" "+es[0].Message+"; names are issued over HTTP-01, wildcards not at all")
		return nil
	}
	c.note(e, importer.Converted, "")
	return d
}

// tlsOption applies a tls block option to the TLS listeners of the site,
// which every site on them shares.
func (c *converter) tlsOption(s *siteState, e *Directive) {
	var apply func(t *model.ListenerTLS)
	n := "applies to every site on the site's TLS listeners"
	switch e.Name {
	case "protocols":
		ver := map[string]string{"tls1.0": "1.0", "tls1.1": "1.1", "tls1.2": "1.2", "tls1.3": "1.3"}
		lo, ok1 := ver[first(e.Args)]
		hi, ok2 := "", true
		if len(e.Args) > 1 {
			hi, ok2 = ver[e.Args[1]]
		}
		if !ok1 || !ok2 || len(e.Args) > 2 {
			c.note(e, importer.Unsupported, "takes tls1.0 to tls1.3, a minimum and optionally a maximum")
			return
		}
		apply = func(t *model.ListenerTLS) { t.MinVersion, t.MaxVersion = lo, hi }
	case "ciphers":
		var tls12, tls13 []string
		for _, a := range e.Args {
			name, ok := cipherNames[a]
			switch {
			case ok:
				tls12 = append(tls12, name)
			case strings.HasPrefix(a, "TLS_AES_") || strings.HasPrefix(a, "TLS_CHACHA20_"):
				tls13 = append(tls13, a)
			default:
				c.note(e, importer.Unsupported, "unknown cipher suite "+a)
				return
			}
		}
		apply = func(t *model.ListenerTLS) {
			t.Ciphers = strings.Join(tls12, ":")
			t.Ciphersuites = strings.Join(tls13, ":")
		}
	case "curves":
		var gs []string
		for _, a := range e.Args {
			g, ok := curveNames[a]
			if !ok {
				c.note(e, importer.Unsupported, "unknown curve "+a)
				return
			}
			gs = append(gs, g)
		}
		apply = func(t *model.ListenerTLS) { t.Groups = strings.Join(gs, ":") }
	case "client_auth":
		ca := &model.ClientAuth{Mode: model.ClientAuthRequire}
		var pems []string
		for _, x := range e.Block {
			ok := true
			switch x.Name {
			case "mode":
				switch first(x.Args) {
				case "require_and_verify":
				case "verify_if_given":
					ca.Mode = model.ClientAuthOptional
				case "request", "require":
					// Asked for but not verified: nginx's optional_no_ca.
					ca.Mode = model.ClientAuthOptionalNoCA
					if first(x.Args) == "require" {
						n += "; a client without a certificate is not refused"
					}
				default:
					ok = false
				}
			case "trusted_ca_cert_file", "trust_pool":
				file := first(x.Args)
				if x.Name == "trust_pool" {
					if first(x.Args) != "file" || len(x.Args) < 2 {
						ok = false
						break
					}
					file = x.Args[1]
				}
				if pem, found := c.files[c.abs(x.File, file)]; found {
					pems = append(pems, pem)
				} else {
					ok = false
				}
			case "trusted_ca_cert":
				pems = append(pems, "-----BEGIN CERTIFICATE-----\n"+first(x.Args)+"\n-----END CERTIFICATE-----\n")
			default:
				ok = false
			}
			if ok {
				c.note(x, importer.Converted, "")
			} else {
				c.note(x, importer.Unsupported, "")
				c.skipAll(x.Block, importer.Unsupported, "")
			}
		}
		ca.CA = strings.Join(pems, "")
		if ca.CA == "" && ca.Mode != model.ClientAuthOptionalNoCA {
			c.note(e, importer.Unsupported, "no trusted CA in the upload")
			return
		}
		apply = func(t *model.ListenerTLS) { t.ClientAuth = ca }
	}
	applied := false
	for _, id := range s.site.Spec.Listeners {
		if l := c.listenerByID(id); l.Spec.TLS != nil {
			apply(l.Spec.TLS)
			applied = true
		}
	}
	if !applied {
		c.note(e, importer.Unsupported, "the site has no TLS listener")
		return
	}
	c.note(e, importer.ConvertedWithNote, n)
}

// cipherNames are Caddy's (Go's) TLS 1.2 cipher suite names with
// OpenSSL's.
var cipherNames = map[string]string{
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256":       "ECDHE-ECDSA-AES128-GCM-SHA256",
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384":       "ECDHE-ECDSA-AES256-GCM-SHA384",
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":         "ECDHE-RSA-AES128-GCM-SHA256",
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384":         "ECDHE-RSA-AES256-GCM-SHA384",
	"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": "ECDHE-ECDSA-CHACHA20-POLY1305",
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256":   "ECDHE-RSA-CHACHA20-POLY1305",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA":          "ECDHE-ECDSA-AES128-SHA",
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA":          "ECDHE-ECDSA-AES256-SHA",
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA":            "ECDHE-RSA-AES128-SHA",
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA":            "ECDHE-RSA-AES256-SHA",
	"TLS_RSA_WITH_AES_128_GCM_SHA256":               "AES128-GCM-SHA256",
	"TLS_RSA_WITH_AES_256_GCM_SHA384":               "AES256-GCM-SHA384",
	"TLS_RSA_WITH_AES_128_CBC_SHA":                  "AES128-SHA",
	"TLS_RSA_WITH_AES_256_CBC_SHA":                  "AES256-SHA",
}

// curveNames are Caddy's curve names with OpenSSL's group names.
var curveNames = map[string]string{
	"x25519": "X25519", "secp256r1": "prime256v1", "secp384r1": "secp384r1", "secp521r1": "secp521r1",
	"x25519mlkem768": "X25519MLKEM768",
}

// finish gives each HTTPS site a certificate: its uploaded one, or an
// ACME certificate for its names. A site whose names a wildcard site
// already covers shares that site's certificate, as Caddy's would.
func (c *converter) finish() {
	// Listeners bind left without sites are dropped.
	c.cfg.Listeners = slices.DeleteFunc(c.cfg.Listeners, func(l *model.Listener) bool {
		return !slices.ContainsFunc(c.cfg.Sites, func(s *model.Site) bool { return slices.Contains(s.Spec.Listeners, l.ID) })
	})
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
		if hs.internal {
			c.selfSigned(hs)
			continue
		}
		var domains []string
		for _, n := range hs.names {
			if !isIP(n) && n != "localhost" {
				domains = append(domains, n)
			}
		}
		if len(domains) == 0 {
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
				c.note(hs.d, importer.Unsupported, "a wildcard certificate needs a DNS provider with its credentials; add the certificate after the import")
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
		for _, pre := range []string{"http.vars.", "vars."} {
			if v, ok := strings.CutPrefix(name, pre); ok && varName.MatchString(v) {
				return "${" + v + "}"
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
	"err.status_code":                      "$status",
	"http.error.status_code":               "$status",
}

// invoke runs a named route &(name): its directives handle r's requests
// as a route block in its place would. Caddy shares one handler chain
// between the invokes to save memory; each invoke here gets its own
// routes.
func (c *converter) invoke(s *siteState, d *Directive, args []string, r *model.Route, sc *scope, own bool) bool {
	if len(args) != 1 {
		if own {
			c.note(d, importer.Unsupported, "needs a route name")
		}
		return false
	}
	nr, ok := c.namedRoutes[args[0]]
	if !ok {
		if own {
			c.note(d, importer.Unsupported, "no named route &("+args[0]+")")
		}
		return false
	}
	if own {
		c.note(d, importer.Converted, "")
	}
	// The named route's lines are reported once, at its definition.
	if c.invoked[args[0]] {
		saved := c.report
		c.report = importer.Report{Counts: map[importer.Class]int{}}
		defer func() { c.report = saved }()
	}
	c.invoked[args[0]] = true
	return c.action(s, &Directive{Name: "route", Block: nr.Block, IsBlock: true, File: nr.File, Line: nr.Line}, r, sc, false)
}

// fileMatch reads a file matcher: the files it looks for, relative to the
// root, are {path} or its try_files entries, and the root its own if it
// names one. The first that exists matches; Caddy's other policies compare
// sizes and times, which the proxy does not.
func fileMatch(e *Directive) (files []string, root, note string) {
	files = e.Args
	for _, x := range e.Block {
		switch x.Name {
		case "try_files":
			files = append(slices.Clone(files), x.Args...)
		case "root":
			root = first(x.Args)
			if !path.IsAbs(root) {
				return nil, "", "a file matcher's root must be an absolute path"
			}
		case "try_policy":
			if first(x.Args) != "first_exist" {
				return nil, "", "only try_policy first_exist"
			}
		default:
			return nil, "", "file matcher option " + x.Name + " is not supported"
		}
	}
	if len(files) == 0 {
		return []string{"$uri"}, root, ""
	}
	out := make([]string, len(files))
	for i, f := range files {
		if strings.HasPrefix(f, "=") || strings.ContainsAny(f, "*?[") {
			return nil, "", "a file matcher takes plain file names, not " + f
		}
		f = placeholders(f)
		if !strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "$") {
			f = "/" + f
		}
		out[i] = f
	}
	return out, root, ""
}

// fileMatchVar is the variable holding the file a file matcher found.
const fileMatchVar = "file_match"

// fileTest is the rewrite condition of a file matcher, whose own root goes
// before root, and the steps that must run before it: with several files
// they look for each.
func fileTest(m matcher, root string) ([]model.Rewrite, *model.RewriteIf) {
	root = strings.TrimSuffix(placeholders(cmp.Or(m.fileRoot, root)), "/")
	// A name ending in "/" is a directory.
	test := func(f string) *model.RewriteIf {
		if d, ok := strings.CutSuffix(f, "/"); ok {
			return &model.RewriteIf{Value: root + d, Op: model.IfDir}
		}
		return &model.RewriteIf{Value: root + f, Op: model.IfFile}
	}
	if len(m.files) == 1 {
		cond := test(m.files[0])
		if m.fileNot {
			cond.Op = "!" + cond.Op
		}
		return nil, cond
	}
	set := func(v string) model.Rewrite {
		return model.Rewrite{Set: &model.RewriteSet{Variable: fileMatchVar, Value: v}}
	}
	// Last to first, so the first that exists stays.
	steps := []model.Rewrite{set("")}
	for _, f := range slices.Backward(m.files) {
		cond := test(f)
		cond.Then = []model.Rewrite{set(f)}
		steps = append(steps, model.Rewrite{If: cond})
	}
	op := model.IfNotEqual
	if m.fileNot {
		op = model.IfEqual
	}
	return steps, &model.RewriteIf{Value: "$" + fileMatchVar, Op: op}
}

// condRewrite is a rewrite under a matcher.
type condRewrite struct {
	d     *Directive
	conds []*model.RewriteIf
	m     matcher
	steps []model.Rewrite
}

// rewrites are the steps of fr: its conditions inside each other, a file
// test under root last.
func (fr condRewrite) rewrites(root string) []model.Rewrite {
	steps := fr.steps
	if fr.m.hasFile() {
		before, cond := fileTest(fr.m, root)
		// Caddy names the file found; with one file it is that one.
		name := "$" + fileMatchVar
		if len(fr.m.files) == 1 {
			name = fr.m.files[0]
		}
		cond.Then = slices.Clone(steps)
		for i := range cond.Then {
			cond.Then[i].Replacement = fileMatchRE.ReplaceAllLiteralString(cond.Then[i].Replacement, name)
		}
		steps = append(before, model.Rewrite{If: cond})
	}
	for _, cond := range slices.Backward(fr.conds) {
		cond.Then = steps
		steps = []model.Rewrite{{If: cond}}
	}
	return steps
}

// fileMatchRE matches the placeholders for the file a file matcher found.
var fileMatchRE = regexp.MustCompile(`\{(http\.matchers\.file|file_match)\.relative\}`)

// rewriteCond is the conditions a rewrite's matcher puts it under, all of
// which must hold; a file test is not among them. note says why the
// matcher cannot be some.
func rewriteCond(m matcher) (conds []*model.RewriteIf, note string) {
	if len(m.expr) > 0 {
		return nil, "a rewrite takes path, method, header, query and file matchers here"
	}
	var paths []string
	if m.path.Value != "" {
		for _, p := range append([]model.PathMatch{m.path}, m.more...) {
			switch p.Type {
			case model.PathExact:
				paths = append(paths, "^"+regexp.QuoteMeta(p.Value)+"$")
			case model.PathPrefix, model.PathPrefixPriority:
				paths = append(paths, "^"+regexp.QuoteMeta(p.Value))
			case model.PathRegex:
				paths = append(paths, p.Value)
			default:
				return nil, "this path matcher is not supported on a rewrite"
			}
		}
	}
	// "^/" takes every path.
	if len(paths) > 0 && !slices.Contains(paths, "^/") {
		re := paths[0]
		if len(paths) > 1 {
			re = "(?:" + strings.Join(paths, ")|(?:") + ")"
		}
		conds = append(conds, &model.RewriteIf{Value: "$uri", Op: model.IfRegex, Operand: re})
	}
	if len(m.methods) > 0 {
		conds = append(conds, &model.RewriteIf{Value: "$request_method", Op: model.IfRegex, Operand: "^(?:" + strings.Join(m.methods, "|") + ")$"})
	}
	value := func(v model.ValueMatch, name string) bool {
		if !varName.MatchString(name) {
			return false
		}
		cond := &model.RewriteIf{Value: "${" + name + "}", Op: model.IfRegex}
		switch quoted := regexp.QuoteMeta(v.Value); v.Op {
		case model.OpEquals:
			// The operand is a template.
			if strings.Contains(v.Value, "$") {
				return false
			}
			cond.Op, cond.Operand = model.IfEqual, v.Value
		case model.OpPresent:
			cond.Op = model.IfNotEqual
		case model.OpAbsent:
			cond.Op = model.IfEqual
		case model.OpContains:
			cond.Operand = quoted
		case model.OpPrefix:
			cond.Operand = "^" + quoted
		case model.OpSuffix:
			cond.Operand = quoted + "$"
		case model.OpRegex:
			cond.Operand = v.Value
		default:
			return false
		}
		conds = append(conds, cond)
		return true
	}
	for _, h := range m.headers {
		if !value(h, "http_"+strings.ReplaceAll(strings.ToLower(h.Name), "-", "_")) {
			return nil, "the header matcher on " + h.Name + " is not supported on a rewrite"
		}
	}
	for _, q := range m.query {
		if !value(q, "arg_"+q.Name) {
			return nil, "the query matcher on " + q.Name + " is not supported on a rewrite"
		}
	}
	return conds, ""
}

// fileHandler converts a handler whose matcher tests a file. Caddy falls
// through to the next handler when the test fails; here the next handler's
// route (an empty 200 without one) tests the file first and, when it
// holds, takes the handler's settings and action from an if route.
func (c *converter) fileHandler(s *siteState, h handler, hi int, routes *[]string, prefix string, firstRoute map[string]string, firstAt map[string]int, seen map[string]bool) {
	m := h.match
	if len(m.more) > 0 || len(m.methods) > 0 || len(m.headers) > 0 || len(m.query) > 0 || len(m.expr) > 0 {
		c.note(h.d, importer.Unsupported, "a file matcher takes only a path besides")
		c.skipAll(h.d.Block, importer.Unsupported, "")
		return
	}
	if h.sc.root == "" && m.fileRoot == "" {
		c.note(h.d, importer.Unsupported, "a file matcher needs a root")
		c.skipAll(h.d.Block, importer.Unsupported, "")
		return
	}
	if prefix != "" && m.path.Value == "" {
		m.path = pathMatch(prefix)
	}
	if m.path.Value == "" {
		m.path = model.PathMatch{Type: model.PathPrefix, Value: "/"}
	}
	key := matchKey(matcher{path: m.path})
	if at, ok := firstAt[key]; ok && at < hi {
		c.note(h.d, importer.Unsupported, "another handler takes the same requests first")
		c.skipAll(h.d.Block, importer.Unsupported, "")
		return
	}
	in := c.route(routeName(s.site.Name, m.path)+"-file", m.path)
	inner := h.sc
	if !c.action(s, h.d, in, &inner, true) {
		c.cfg.Routes = slices.DeleteFunc(c.cfg.Routes, func(x *model.Route) bool { return x == in })
		return
	}
	if len(in.Spec.Rewrite) > 0 || len(in.Spec.Children) > 0 {
		c.cfg.Routes = slices.DeleteFunc(c.cfg.Routes, func(x *model.Route) bool { return x == in })
		c.report.Entries[len(c.report.Entries)-1].Class = importer.Unsupported
		c.report.Entries[len(c.report.Entries)-1].Note = "a handler under a file matcher must be one handler without rewrites"
		return
	}
	in.Spec.Policies = append(in.Spec.Policies, c.scopePolicies(&inner, false)...)
	id, ok := firstRoute[key]
	var base *model.Route
	if ok {
		base = c.byID(id)
	} else {
		// Caddy answers 200 with an empty body when nothing else handles it.
		base = c.route(routeName(s.site.Name, m.path), m.path)
		base.Spec.Action = model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200}}
		*routes = append(*routes, base.ID)
		firstRoute[key], firstAt[key], seen[key] = base.ID, hi, true
	}
	steps, cond := fileTest(m, h.sc.root)
	cond.Route = in.ID
	base.Spec.Rewrite = slices.Concat(steps, []model.Rewrite{{If: cond}}, base.Spec.Rewrite)
}

// selfSigned gives a tls internal site an ECDSA P-256 certificate for its
// names, valid for a year, in place of one from Caddy's local CA.
func (c *converter) selfSigned(hs *httpsSite) {
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "proxelo internal"},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range hs.names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if n != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	if len(tmpl.DNSNames) == 0 && len(tmpl.IPAddresses) == 0 {
		tmpl.DNSNames = []string{"localhost"}
	}
	tmpl.Subject.CommonName = cmp.Or(first(tmpl.DNSNames), tmpl.Subject.CommonName)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	key, err2 := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil || err2 != nil {
		c.note(hs.d, importer.Unsupported, "no self-signed certificate could be made")
		return
	}
	tmpl.SerialNumber = serial
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	keyDER, err2 := x509.MarshalPKCS8PrivateKey(key)
	if err != nil || err2 != nil {
		c.note(hs.d, importer.Unsupported, "no self-signed certificate could be made")
		return
	}
	ct := &model.Certificate{Meta: meta(model.CertificateKind, c.names.Unique("certificates", tmpl.Subject.CommonName+"-internal"))}
	ct.Spec = model.CertificateSpec{
		Source:   model.CertUpload,
		ChainPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}
	c.cfg.Certificates = append(c.cfg.Certificates, ct)
	hs.site.Spec.Certificates = []string{ct.ID}
}
