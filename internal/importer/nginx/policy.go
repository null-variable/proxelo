package nginx

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/compile"
	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

func defaultParams(p model.GatewayProtocol) []model.GatewayParam { return compile.DefaultParams(p) }

// policy returns the ID of a policy with spec, sharing one per identical
// spec.
func (c *converter) policy(name string, spec model.PolicySpec) string {
	key := fmt.Sprintf("%#v", spec)
	if spec.Filters != nil {
		b, _ := json.Marshal(spec)
		key = string(b)
	}
	if spec.Headers != nil || spec.BasicAuth != nil || spec.Compression != nil || spec.IPAccess != nil || spec.AccessLog != nil || spec.RealIP != nil || spec.JWT != nil || spec.OIDC != nil {
		key = fmt.Sprintf("%s:%+v%+v%+v%+v%+v%+v%+v%+v", spec.Type, spec.Headers, spec.BasicAuth, spec.Compression, spec.IPAccess, spec.AccessLog, spec.RealIP, spec.JWT, spec.OIDC)
	}
	if id, ok := c.policies[key]; ok {
		return id
	}
	p := &model.Policy{Meta: meta(model.PolicyKind, c.name("policies", name)), Spec: spec}
	c.cfg.Policies = append(c.cfg.Policies, p)
	c.policies[key] = p.ID
	return p.ID
}

func (c *converter) realIPPolicy(r *model.RealIPPolicy) string {
	if r == nil || len(r.From) == 0 {
		return ""
	}
	return c.policy("real-ip", model.PolicySpec{Type: model.PolicyRealIP, RealIP: r})
}

// scopePolicies returns the policies a level adds over its parent. A route
// inherits its parent's policies, so only what changed is attached; a
// family the level resets in nginx terms (an array directive set here)
// replaces the parent's: add_header and proxy_set_header set here drop the
// inherited ones (HeaderOps.Replace).
// add_header and add_trailer follow add_header_inherit and
// add_trailer_inherit; s keeps the lists that result, which nested levels
// inherit.
func (c *converter) scopePolicies(s *scope, parent scope) []string {
	var out []string
	var hset, tset bool
	s.addHeader, hset = inherit(s.addHeader, parent.addHeader, s.set["add_header"], s.headerInherit)
	s.addTrailer, tset = inherit(s.addTrailer, parent.addTrailer, s.set["add_trailer"], s.trailerInherit)
	if hset || tset || s.set["proxy_set_header"] {
		h := &model.HeadersPolicy{}
		if hset {
			h.Response = headerOps(s.addHeader, len(parent.addHeader) > 0)
		}
		if tset {
			h.Trailers = trailerOps(s.addTrailer, len(parent.addTrailer) > 0)
		}
		if s.set["proxy_set_header"] {
			for _, x := range s.setHeader {
				if h.Request.Set == nil {
					h.Request.Set = map[string]string{}
				}
				h.Request.Set[x.name] = x.value
			}
			h.Request.Replace = len(parent.setHeader) > 0
		}
		out = append(out, c.policy("headers", model.PolicySpec{Type: model.PolicyHeaders, Headers: h}))
	}
	// headers-more, after add_header: the level's own, or all of them when
	// the level's add_header dropped the inherited response headers.
	replaced := hset && len(parent.addHeader) > 0
	if s.set["more_headers"] || replaced && len(s.moreSet) > 0 {
		from := len(parent.moreSet)
		if replaced {
			from = 0
		}
		m := &model.HeadersPolicy{}
		m.Response.Set = map[string]string{}
		for _, x := range s.moreSet[from:] {
			m.Response.Set[x.name] = x.value
		}
		m.Response.Always = len(m.Response.Set) > 0
		if len(m.Response.Set) == 0 {
			m.Response.Set = nil
		}
		m.Response.Remove = slices.Clone(s.moreClear[len(parent.moreClear):])
		if m.Response.Set != nil || m.Response.Remove != nil {
			out = append(out, c.policy("more-headers", model.PolicySpec{Type: model.PolicyHeaders, Headers: m}))
		}
	}
	if s.set["access"] && len(s.rules) > 0 {
		ip := &model.IPAccessPolicy{Rules: s.rules, Replace: len(parent.rules) > 0}
		out = append(out, c.policy("ip-access", model.PolicySpec{Type: model.PolicyIPAccess, IPAccess: ip}))
	}
	if s.set["limit_req"] {
		for _, l := range s.limitReq {
			z := *c.reqZones[l.zone]
			z.Burst, z.Delay, z.NoDelay = l.burst, l.delay, l.nodelay
			z.Status, z.DryRun = s.reqStatus, s.reqDry
			out = append(out, c.policy("rate-"+l.zone, model.PolicySpec{Type: model.PolicyRateLimit, RateLimit: &z}))
		}
	}
	if s.set["limit_conn"] {
		for _, l := range s.limitConn {
			z := *c.connZones[l.zone]
			z.Max = l.max
			z.Status, z.DryRun = s.connStatus, s.connDry
			out = append(out, c.policy("conn-"+l.zone, model.PolicySpec{Type: model.PolicyConnLimit, ConnLimit: &z}))
		}
	}
	if s.basicRealm != "" && len(s.basicUsers) > 0 && (s.basicRealm != parent.basicRealm || !slices.Equal(s.basicUsers, parent.basicUsers)) {
		out = append(out, c.policy("basic-auth", model.PolicySpec{Type: model.PolicyBasicAuth, BasicAuth: &model.BasicAuthPolicy{Realm: s.basicRealm, Users: s.basicUsers}}))
	}
	if s.jwtRealm != "" && (s.jwt.JWKS != "" || s.jwt.JWKSURL != "") && (s.jwtRealm != parent.jwtRealm || fmt.Sprintf("%+v", s.jwt) != fmt.Sprintf("%+v", parent.jwt)) {
		j := s.jwt
		j.Realm = s.jwtRealm
		out = append(out, c.policy("jwt", model.PolicySpec{Type: model.PolicyJWT, JWT: &j}))
	}
	if s.oidc != "" && s.oidc != parent.oidc {
		o := *c.oidcProviders[s.oidc]
		out = append(out, c.policy("oidc-"+s.oidc, model.PolicySpec{Type: model.PolicyOIDC, OIDC: &o}))
	}
	if s.accessLog != nil && (parent.accessLog == nil || *s.accessLog != *parent.accessLog) {
		l := *s.accessLog
		out = append(out, c.policy("log-"+strings.Trim(l.Path, "/"), model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: &l}))
	} else if s.logOff && !parent.logOff {
		off := false
		out = append(out, c.policy("log-off", model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: &model.AccessLogPolicy{Path: "stdout", Enabled: &off}}))
	}
	if s.gzip != nil && (parent.gzip == nil || fmt.Sprintf("%+v", *s.gzip) != fmt.Sprintf("%+v", *parent.gzip)) {
		g := *s.gzip
		out = append(out, c.policy("compression", model.PolicySpec{Type: model.PolicyCompression, Compression: &g}))
	}
	if f, ok := c.filtersPolicy(*s, parent); ok {
		out = append(out, c.policy("filters", model.PolicySpec{Type: model.PolicyFilters, Filters: f}))
	}
	if s.rate != "" && (s.rate != parent.rate || s.after != parent.after) && s.rate != "0" {
		out = append(out, c.policy("bandwidth", model.PolicySpec{Type: model.PolicyBandwidth, Bandwidth: &model.BandwidthPolicy{Rate: s.rate, After: s.after}}))
	}
	return out
}

// filtersPolicy is the filters a level changes over its parent: an ssi or
// addition filter set (or turned off) here.
func (c *converter) filtersPolicy(s, parent scope) (*model.FiltersPolicy, bool) {
	f := &model.FiltersPolicy{}
	if !same(s.sub, parent.sub) && (len(s.sub.Pairs) > 0 || len(parent.sub.Pairs) > 0) {
		sub := s.sub
		f.Sub = &sub
	}
	if !same(s.userid, parent.userid) && (s.userid.Mode != "" || parent.userid.Mode != "") {
		u := s.userid
		if u.Mode == "" {
			u.Mode = model.UseridOff
		}
		f.Userid = &u
	}
	if s.ssiOn != parent.ssiOn || s.ssiOn && !same(s.ssi, parent.ssi) {
		ssi := s.ssi
		if !s.ssiOn {
			off := false
			ssi = model.SSIFilter{Enabled: &off}
		}
		f.SSI = &ssi
	}
	if !same(s.charset, parent.charset) {
		cs := c.charsetFilter(s)
		f.Charset = &cs
	}
	if !same(s.addition, parent.addition) {
		a := s.addition
		f.Addition = &a
	}
	if !same(s.image, parent.image) {
		i := s.image
		if i.Mode == "" {
			i.Mode = model.ImageOff
		}
		f.Image = &i
	}
	// nginx has no way to turn inherited stylesheets off, so a level only
	// ever adds or changes them.
	if len(s.xslt.Sheets) > 0 && !same(s.xslt, parent.xslt) {
		x := s.xslt
		f.XSLT = &x
	}
	return f, f.Sub != nil || f.SSI != nil || f.Addition != nil || f.Userid != nil || f.Charset != nil || f.Image != nil || f.XSLT != nil
}

// same reports whether two settings read the same, pointers by value.
func same(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// oidcProvider reads an nginx Plus oidc_provider block.
func (c *converter) oidcProvider(d *Directive) {
	if len(d.Args) != 1 {
		c.note(d, importer.Unsupported, "needs a name")
		return
	}
	o := &model.OIDCPolicy{}
	for _, x := range d.Block {
		a := x.Args
		v := ""
		if len(a) > 0 {
			v = a[0]
		}
		switch x.Name {
		case "issuer":
			o.Issuer = v
		case "client_id":
			o.ClientID = v
		case "client_secret":
			o.ClientSecret = v
		case "redirect_uri":
			o.RedirectURI = v
		case "scope":
			o.Scopes = slices.Clone(a)
		case "cookie_name":
			o.Cookie = v
		case "session_timeout":
			o.SessionTimeout = duration(v)
		case "logout_uri":
			o.LogoutURI = v
		case "post_logout_uri":
			o.PostLogoutURI = v
		default:
			c.note(x, importer.Unsupported, "")
			continue
		}
		c.note(x, importer.Converted, "")
	}
	if strings.Contains(o.ClientSecret, "$") {
		c.note(d, importer.ConvertedWithNote, "client_secret from a variable; set it in the oidc policy")
		o.ClientSecret = ""
	} else {
		c.note(d, importer.Converted, "")
	}
	if c.oidcProviders == nil {
		c.oidcProviders = map[string]*model.OIDCPolicy{}
	}
	c.oidcProviders[d.Args[0]] = o
}

// cachePath reads proxy_cache_path into a zone the cache policies of its
// proxy_cache directives start from.
func (c *converter) cachePath(d *Directive) {
	if len(d.Args) < 2 {
		c.note(d, importer.Unsupported, "needs a path and keys_zone=")
		return
	}
	z := &model.CachePolicy{Path: d.Args[0]}
	name := ""
	var notes []string
	for _, x := range d.Args[1:] {
		k, v, _ := strings.Cut(x, "=")
		switch k {
		case "keys_zone":
			// The zone size is memory for keys: about 8000 per megabyte.
			n, size, _ := strings.Cut(v, ":")
			name = n
			if b, err := model.ParseSize(size); err == nil && b > 0 {
				z.MaxEntries = uint32(min(b/1024*8, 1<<31))
			}
		case "levels":
			for l := range strings.SplitSeq(v, ":") {
				z.Levels = append(z.Levels, atou(l))
			}
		case "max_size":
			z.MaxSize = v
		case "inactive":
			z.Inactive = duration(v)
		case "use_temp_path", "manager_files", "manager_sleep", "manager_threshold", "loader_files", "loader_sleep",
			"loader_threshold", "min_free":
			notes = append(notes, k+" is managed by the proxy")
		default:
			notes = append(notes, k+" not supported")
		}
	}
	if name == "" {
		c.note(d, importer.Unsupported, "needs keys_zone=")
		return
	}
	c.cacheZones[name] = z
	c.noteOr(d, strings.Join(notes, "; "))
}

// cacheDirective reads proxy_cache and the proxy_cache_* settings into s.
// cacheDirective reads a *_cache directive of an upstream module, rest
// being its name without the module prefix.
func (c *converter) cacheDirective(d *Directive, u *upstreamSettings, rest string) {
	a := d.Args
	k := &u.cache
	note := ""
	switch rest {
	case "cache":
		switch {
		case firstArg(a) == "off":
			u.cacheZone = ""
		case c.cacheZones[firstArg(a)] == nil:
			c.note(d, importer.Unsupported, "zone "+firstArg(a)+" not defined, or named by a variable")
			return
		default:
			// As in nginx, a level's cache turns off the inherited store.
			u.cacheZone, u.storeOn, u.storePath = firstArg(a), false, ""
		}
	case "cache_key":
		k.Key = firstArg(a)
	case "cache_valid":
		v := model.CacheValid{}
		for i, x := range a {
			if i == len(a)-1 {
				v.Time = duration(x)
			} else {
				v.Statuses = append(v.Statuses, x)
			}
		}
		k.Valid = append(k.Valid, v)
	case "cache_methods":
		k.Methods = nil
		for _, m := range a {
			k.Methods = append(k.Methods, strings.ToUpper(m))
		}
		if !slices.Contains(k.Methods, "HEAD") {
			k.Methods = append(k.Methods, "HEAD")
		}
		if !slices.Contains(k.Methods, "GET") {
			k.Methods = append(k.Methods, "GET")
		}
	case "cache_min_uses":
		k.MinUses = atou(firstArg(a))
	case "cache_bypass", "no_cache":
		expr := varsExpr(a)
		if expr == "" {
			c.note(d, importer.Unsupported, "only $arg_, $http_, $cookie_ and request variables such as $request_method become conditions")
			return
		}
		if rest == "cache_bypass" {
			k.Bypass = expr
		} else {
			k.NoStore = expr
		}
		note = "becomes a CEL condition: set when the variables are non-empty"
	case "cache_lock":
		k.Lock = firstArg(a) == "on"
	case "cache_lock_timeout":
		k.LockTimeout = duration(firstArg(a))
	case "cache_use_stale":
		k.UseStale = nil
		for _, x := range a {
			switch {
			case x == "off":
			case x == "invalid_header":
				note = "invalid_header counts as error"
				if !slices.Contains(k.UseStale, "error") {
					k.UseStale = append(k.UseStale, "error")
				}
			case slices.Contains(model.CacheUseStale, x):
				k.UseStale = append(k.UseStale, x)
			default:
				note = x + " not supported"
			}
		}
	case "cache_background_update":
		k.BackgroundUpdate = firstArg(a) == "on"
	case "cache_revalidate":
		k.Revalidate = firstArg(a) == "on"
	case "cache_convert_head":
		k.KeepHead = firstArg(a) == "off"
	case "ignore_headers":
		k.Ignore = nil
		for _, x := range a {
			if slices.ContainsFunc(model.CacheIgnore, func(v string) bool { return strings.EqualFold(v, x) }) {
				k.Ignore = append(k.Ignore, x)
			} else {
				note = x + " not supported"
			}
		}
	}
	c.noteOr(d, note)
}

// cachePolicy is the cache policy of a route passing to upstream module m
// with settings s: "" for none, or one turning off a cache it inherits.
// nginx keeps each module's cache apart, so it is decided where the module
// is known; sc.cacheIn records it for nested locations.
func (c *converter) cachePolicy(s *scope, m upstreamModule) string {
	id := c.moduleCache(s.up[m])
	if id == "" && s.cacheIn != "" {
		off := false
		id = c.policy("cache-off", model.PolicySpec{Type: model.PolicyCache, Cache: &model.CachePolicy{Enabled: &off}})
	}
	if id == s.cacheIn {
		return ""
	}
	s.cacheIn = id
	return id
}

func (c *converter) moduleCache(u upstreamSettings) string {
	if u.cacheZone == "" {
		return ""
	}
	p := cloneCache(*c.cacheZones[u.cacheZone])
	k := u.cache
	p.Key, p.Valid, p.Methods, p.MinUses, p.Bypass, p.NoStore = k.Key, k.Valid, k.Methods, k.MinUses, k.Bypass, k.NoStore
	p.Lock, p.LockTimeout, p.UseStale, p.BackgroundUpdate = k.Lock, k.LockTimeout, k.UseStale, k.BackgroundUpdate
	p.Revalidate, p.KeepHead, p.Ignore, p.Slice = k.Revalidate, k.KeepHead, k.Ignore, k.Slice
	if p.BackgroundUpdate && !slices.Contains(p.UseStale, "updating") {
		p.BackgroundUpdate = false
	}
	return c.policy("cache-"+u.cacheZone, model.PolicySpec{Type: model.PolicyCache, Cache: &p})
}

var cookieName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// requestFields are the variables a CEL condition reads from request.
var requestFields = map[string]string{
	"request_method": "method", "uri": "path", "document_uri": "path", "request_uri": "uri", "args": "args",
	"query_string": "args", "host": "host", "scheme": "scheme", "remote_addr": "remote_addr",
}

// varsExpr turns proxy_cache_bypass variables into a CEL condition that
// holds when any is non-empty and not "0", as nginx tests them.
func varsExpr(vars []string) string {
	var parts []string
	for _, v := range vars {
		name, ok := strings.CutPrefix(v, "$")
		if !ok {
			return ""
		}
		var m, k string
		switch {
		case strings.HasPrefix(name, "arg_"):
			m, k = "request.query", name[4:]
		case strings.HasPrefix(name, "http_"):
			m, k = "request.headers", strings.ReplaceAll(name[5:], "_", "-")
		case strings.HasPrefix(name, "cookie_") && cookieName.MatchString(name[7:]):
			// The cookie's value from the Cookie header: present, not
			// empty and not "0".
			parts = append(parts, fmt.Sprintf(`("cookie" in request.headers && request.headers["cookie"].matches(%q))`,
				`(^|;\s*)`+regexp.QuoteMeta(name[7:])+`=([^0;]|0[^;])`))
			continue
		default:
			field, ok := requestFields[name]
			if !ok {
				return ""
			}
			parts = append(parts, fmt.Sprintf(`(request.%[1]s != "" && request.%[1]s != "0")`, field))
			continue
		}
		parts = append(parts, fmt.Sprintf(`(%[2]q in %[1]s && %[1]s[%[2]q] != "" && %[1]s[%[2]q] != "0")`, m, k))
	}
	return strings.Join(parts, " || ")
}

// inherit is nginx's merge of an add_header or add_trailer list (own, set
// at this level) with the parent's by add_header_inherit or
// add_trailer_inherit (mode "" for on): the effective list, and whether it
// differs from the parent's so the level needs its own.
func inherit(own, parent []header, set bool, mode string) ([]header, bool) {
	switch {
	case mode == "off" && !set:
		return nil, len(parent) > 0
	case mode == "merge" && set:
		return append(slices.Clip(own), parent...), true
	}
	return own, set
}

// headerOps is a headers policy's response operations for the add_header
// list hs, dropping the outer ones when replace. As in nginx they go beside
// the upstream's headers of the same name, also when the value is empty and
// nothing is added; only Last-Modified and ETag replace.
func headerOps(hs []header, replace bool) model.HeaderOps {
	o := model.HeaderOps{Replace: replace}
	for _, x := range hs {
		name := map[string]string{"last-modified": "Last-Modified", "etag": "ETag"}[strings.ToLower(x.name)]
		if name != "" {
			if o.Set == nil {
				o.Set = map[string]string{}
			}
			o.Set[name] = x.value
			o.Always = o.Always || x.always
		} else {
			o.Add = append(o.Add, model.HeaderValue{Name: x.name, Value: x.value, Always: x.always})
		}
	}
	return o
}

// trailerOps is a headers policy's trailer operations for the add_trailer
// list hs: added in order, as nginx sends them.
func trailerOps(hs []header, replace bool) model.HeaderOps {
	o := model.HeaderOps{Replace: replace}
	for _, x := range hs {
		o.Add = append(o.Add, model.HeaderValue{Name: x.name, Value: x.value, Always: x.always})
	}
	return o
}
