package nginx

import (
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// converter holds what one conversion has made so far. Files the
// configuration names (certificates, user files) are read from the upload.
type converter struct {
	files  Files
	cfg    model.Config
	report importer.Report
	// The http block's scope and the policies it sets, which every site
	// starts with.
	httpScope    scope
	httpPolicies []string
	// The http level's ssl_* settings, which servers inherit.
	httpTLS srv
	// Upstream name to ID.
	upstreams map[string]string
	// Listener address to ID.
	listeners map[string]*model.Listener
	// Addresses whose QUIC socket has its default server already.
	quicSeen map[string]bool
	// Unfinished ssl_stapling and ssl_ocsp settings of the TLS being read.
	tlsDrafts map[*model.ListenerTLS]*tlsDraft
	// Certificate (cert, key path) to ID.
	certs map[[2]string]string
	// Names taken per kind, for unique resource names.
	names importer.Names
	// Zones by name (limit_req_zone, limit_conn_zone).
	reqZones  map[string]*model.RateLimitPolicy
	connZones map[string]*model.ConnLimitPolicy
	// proxy_cache_path zones by name.
	cacheZones map[string]*model.CachePolicy
	// oidc_provider blocks by name.
	oidcProviders map[string]*model.OIDCPolicy
	// Policies made per zone and settings, to share one per zone.
	policies map[string]string
	// Log formats by name.
	formats map[string]logFormat
	// charset_map blocks.
	charsetMaps []*model.CharsetMap
	// Upstream ID to the copies passes with TLS made of it, the first
	// being the upstream itself.
	upTLS map[string][]tlsVariant
	// Dynamic upstreams of proxy_pass with variables by resolver and TLS.
	dynamics map[string]string
}

type tlsVariant struct {
	id  string
	tls model.UpstreamTLS
}

type logFormat struct {
	format     string
	json, none bool
}

// Convert turns a parsed configuration into resources. Resources get fresh
// IDs. The report classifies every directive; a nil error with Unsupported
// entries means the conversion is partial.
func Convert(tree []*Directive, files Files) (model.Config, importer.Report) {
	c := &converter{
		files:      files,
		upstreams:  map[string]string{},
		listeners:  map[string]*model.Listener{},
		quicSeen:   map[string]bool{},
		tlsDrafts:  map[*model.ListenerTLS]*tlsDraft{},
		certs:      map[[2]string]string{},
		upTLS:      map[string][]tlsVariant{},
		dynamics:   map[string]string{},
		names:      importer.Names{},
		reqZones:   map[string]*model.RateLimitPolicy{},
		connZones:  map[string]*model.ConnLimitPolicy{},
		cacheZones: map[string]*model.CachePolicy{},
		policies:   map[string]string{},
		formats:    map[string]logFormat{},
	}
	c.report.Counts = map[importer.Class]int{}
	for _, d := range tree {
		switch d.Name {
		case "http":
			c.http(d)
		case "stream":
			c.stream(d)
		case "events":
			c.note(d, importer.Replaced, "the proxy sizes its event loop itself")
			for _, e := range d.Block {
				switch e.Name {
				case "worker_connections":
					c.note(e, importer.Replaced, "proxelo-proxy run --connections limits client connections for the whole process")
				case "debug_connection":
					c.note(e, importer.Replaced, "the proxy has no debug log")
				default:
					c.note(e, importer.Replaced, "the proxy sizes its event loop itself")
					c.skipAll(e.Block, importer.Replaced, "the proxy sizes its event loop itself")
				}
			}
		case "load_module":
			if builtinModules[path.Base(firstArg(d.Args))] {
				c.note(d, importer.Replaced, "the proxy has this module built in")
			} else {
				c.note(d, importer.Unsupported, "third-party C modules are not loaded; port the logic to a WASM plugin")
			}
		case "worker_processes", "worker_cpu_affinity", "worker_rlimit_nofile", "worker_priority",
			"user", "pid", "daemon", "master_process", "lock_file",
			"working_directory", "env", "thread_pool", "pcre_jit", "timer_resolution", "ssl_engine",
			"worker_rlimit_core", "debug_points":
			c.note(d, importer.Replaced, "process settings belong to the proxelo up service and the systemd unit")
		case "worker_shutdown_timeout":
			c.note(d, importer.Replaced, "proxelo-proxy run --drain sets how long open connections may finish")
		case "error_log":
			c.note(d, importer.Replaced, "the proxy logs errors to stderr")
		case "mail":
			c.mail(d)
		default:
			c.note(d, importer.Unsupported, "")
		}
	}
	return c.cfg, c.report
}

func (c *converter) note(d *Directive, class importer.Class, note string) {
	c.report.Add(importer.Entry{File: d.File, Line: d.Line, Directive: d.Name, Class: class, Note: note})
}

func (c *converter) skipAll(ds []*Directive, class importer.Class, note string) {
	for _, d := range ds {
		c.note(d, class, note)
		c.skipAll(d.Block, class, note)
	}
}

// name returns a unique resource name for kind based on s.
func (c *converter) name(kind, s string) string { return c.names.Unique(kind, s) }

func meta(k model.Kind, name string) model.Meta {
	return model.Meta{ID: k.NewID(), Name: name}
}

// scope is the inherited settings of an http, server or location block.
// nginx array directives (add_header, proxy_set_header, error_page,
// allow/deny, limit_req, ...) are inherited only when a level sets none
// of its own; each family is a list that replaces the parent's.
type scope struct {
	root, alias string
	index       []string
	// Content handlers of static locations.
	autoindexOn bool
	autoindex   model.Autoindex
	randomIndex bool
	dav         *model.DAV
	flv         bool
	// mp4 in this location, and the mp4_* settings that apply.
	mp4On bool
	mp4   model.MP4
	// ssi on|off and the ssi_* settings; add_before_body, add_after_body
	// and addition_types; mirror (nil: off) and mirror_request_body off.
	ssiOn  bool
	ssi    model.SSIFilter
	sub    model.SubFilter
	userid model.UseridFilter
	// charset, source_charset, override_charset and charset_types.
	charset  model.CharsetFilter
	addition model.AdditionFilter
	// image_filter and its settings, which inherit as in nginx: the mode
	// with its sizes and angle, the rest one by one.
	image        model.ImageFilter
	xslt         model.XSLTFilter
	imageSet     bool
	mirror       []string
	mirrorNoBody bool
	// Core HTTP settings set at this level, and how request heads are read
	// (server level and above).
	http model.HTTPSettings
	// secure_link, secure_link_md5 and secure_link_secret as inherited;
	// http.SecureLink is set where one of them appears.
	secureLink model.SecureLink
	// client_body_early_read predicates; a server's replace the http's.
	earlyRead []string
	head      model.RequestHead
	// http2_max_concurrent_streams (server level and above).
	h2Streams uint32
	// http2 and http3 on|off (server level and above); nil when not set.
	// http2 on turns HTTP/2 on for the server's TLS listens, http3 off
	// drops HTTP/3 from its quic listens.
	h2, h3 *bool
	// http3_hq, http3_stream_buffer_size and the quic_* settings (server
	// level and above).
	quic model.QUIC
	// The server's server_name arguments, for valid_referers server_names.
	serverNames []string
	// add_header and add_trailer as set at this level or inherited
	// (headers and trailers); *Inherit are add_header_inherit and
	// add_trailer_inherit, "" for on.
	addHeader  []header
	addTrailer []header
	// more_set_headers and more_clear_headers (headers-more) of this level
	// and the enclosing ones, outermost first: unlike add_header they add
	// to the inherited ones.
	moreSet                       []header
	moreClear                     []string
	headerInherit, trailerInherit string
	setHeader                     []header
	errorPages                    []model.ErrorPage
	rules                         []model.IPRule
	limitReq                      []limitReq
	limitConn                     []limitConn
	// limit_req_status, limit_req_dry_run and the limit_conn twins.
	reqStatus, connStatus uint32
	reqDry, connDry       bool
	basicRealm            string
	basicUsers            []model.BasicUser
	// auth_jwt: realm "" for off; jwt the auth_jwt_* settings.
	jwtRealm string
	jwt      model.JWTPolicy
	// auth_oidc: the provider name, "" for off.
	oidc string
	// auth_request: the check's URI, "" for off, and its directive.
	authRequest   string
	authDirective *Directive
	authSets      []model.RewriteSet
	accessLog     *model.AccessLogPolicy
	logOff        bool
	gzip          *model.CompressionPolicy
	rate, after   string
	// The settings of each upstream module (proxy_*, fastcgi_*, ...),
	// which nginx keeps apart.
	up [numModules]upstreamSettings
	// ssl_password_file lines, for the server's certificate.
	sslPasswords []string
	// The cache policy routes here inherit from enclosing locations.
	cacheIn string
	// resolver and resolver_timeout, for proxy_pass with variables; nil
	// when unset.
	resolver *model.Resolver
	// proxy_redirect, nil when unset; proxy_cookie_*.
	redirects *model.Redirects
	cookies   model.CookieEdits
	// proxy_method, proxy_set_body, proxy_pass_request_headers and
	// proxy_pass_request_body.
	request      model.UpstreamRequest
	fastcgi      []model.GatewayParam
	gatewayIndex string
	splitPath    string
	realIP       *model.RealIPPolicy
	// Array families this level set, so the first of each drops the
	// inherited list.
	set map[string]bool
}

// upstreamModule is a module passing requests upstream; its directives
// share a prefix such as "fastcgi_".
type upstreamModule int

const (
	modProxy upstreamModule = iota
	modFastCGI
	modUwsgi
	modSCGI
	modGrpc
	modMemcached
	modTunnel
	numModules
)

var modulePrefixes = [numModules]string{"proxy_", "fastcgi_", "uwsgi_", "scgi_", "grpc_", "memcached_", "tunnel_"}

// moduleOf splits an upstream module directive into its module and the
// name without the prefix.
func moduleOf(name string) (upstreamModule, string, bool) {
	for m, p := range modulePrefixes {
		if rest, ok := strings.CutPrefix(name, p); ok {
			return upstreamModule(m), rest, true
		}
	}
	return 0, "", false
}

// upstreamSettings are the settings an upstream module keeps per level.
type upstreamSettings struct {
	timeouts     model.ProxyTimeouts
	nextUpstream []string
	nextTries    uint32
	nextTimeout  string
	socketKeep   bool
	// *_socket_rcvbuf and *_socket_sndbuf; nil without either.
	socket    *model.SocketBuffers
	intercept bool
	// proxy_pass_trailers.
	passTrailers bool
	passHeaders  []string
	hideHeaders  []string
	limitRate    string
	bind         string
	bindTransp   bool
	buffering    model.ProxyBuffering
	// *_cache: the zone name, "" for off; cache the *_cache_* settings,
	// which apply only with a zone.
	cacheZone string
	cache     model.CachePolicy
	// fastcgi_catch_stderr.
	catchStderr []string
	// uwsgi_string.
	uwsgiString string
	// memcached_gzip_flag.
	gzipFlag uint32
	// *_store: on saves under the root of the request's location, a path
	// template otherwise; the zero value is off.
	storeOn bool
	// The *_store directive, for notes on how it converted.
	storeDir    *Directive
	storePath   string
	storeAccess string
	// *_ssl_*: TLS to the upstream (proxy, grpc and uwsgi).
	ssl upstreamTLS
}

// upstreamTLS is the *_ssl_* settings of a level, applied to an upstream
// passed to with TLS (https://, grpcs://, suwsgi:// or stream proxy_ssl).
type upstreamTLS struct {
	tls model.UpstreamTLS
	// stream proxy_ssl.
	on bool
	// *_ssl_certificate and *_ssl_certificate_key paths.
	cert, key string
	// *_ssl_password_file lines.
	passwords []string
}

type header struct {
	name, value string
	always      bool
}

type limitReq struct {
	zone         string
	burst, delay uint32
	nodelay      bool
}

type limitConn struct {
	zone string
	max  uint32
}

func (s scope) clone() scope {
	out := s
	out.set = map[string]bool{}
	out.imageSet = false
	if s.gzip != nil {
		g := *s.gzip
		out.gzip = &g
	}
	for i := range out.up {
		out.up[i].cache = cloneCache(s.up[i].cache)
	}
	if s.dav != nil {
		d := *s.dav
		d.Methods = slices.Clone(d.Methods)
		out.dav = &d
	}
	out.jwt.Audiences = slices.Clone(s.jwt.Audiences)
	out.ssi.Types = slices.Clone(s.ssi.Types)
	out.sub.Types = slices.Clone(s.sub.Types)
	out.charset.Types = slices.Clone(s.charset.Types)
	out.sub.Pairs = slices.Clone(s.sub.Pairs)
	if v := s.userid.Service; v != nil {
		n := *v
		out.userid.Service = &n
	}
	out.addition.Types = slices.Clone(s.addition.Types)
	out.mirror = slices.Clone(s.mirror)
	return out
}

func cloneCache(c model.CachePolicy) model.CachePolicy {
	c.Levels = slices.Clone(c.Levels)
	c.Valid = slices.Clone(c.Valid)
	c.Methods = slices.Clone(c.Methods)
	c.UseStale = slices.Clone(c.UseStale)
	c.Ignore = slices.Clone(c.Ignore)
	return c
}

func (c *converter) http(h *Directive) {
	c.note(h, importer.Converted, "")
	top := scope{set: map[string]bool{}}
	// nginx's default_type, where Proxelo's is application/octet-stream.
	top.http.DefaultType = "text/plain"
	var servers []*Directive
	var geoip geoipBlock
	// Zones, formats and upstreams first: servers refer to them.
	for _, d := range h.Block {
		if c.geoipDirective(&geoip, d, false) {
			continue
		}
		switch d.Name {
		case "upstream":
			c.upstream(d, blockResolver(h))
		case "log_format":
			c.logFormat(d)
		case "limit_req_zone":
			c.limitReqZone(d)
		case "limit_conn_zone":
			c.limitConnZone(d)
		case "proxy_cache_path", "fastcgi_cache_path", "uwsgi_cache_path", "scgi_cache_path":
			c.cachePath(d)
		case "oidc_provider":
			c.oidcProvider(d)
		case "charset_map":
			c.charsetMap(d)
		case "map", "geo", "split_clients":
			c.lookup(d)
		case "json_set":
			c.jsonSet(d, h)
		case "json_max_depth":
			c.note(d, importer.Converted, "")
		}
	}
	c.geoipLookups(&geoip, false)
	for _, d := range h.Block {
		switch d.Name {
		case "upstream", "log_format", "limit_req_zone", "limit_conn_zone", "proxy_cache_path", "fastcgi_cache_path",
			"uwsgi_cache_path", "scgi_cache_path", "oidc_provider", "charset_map", "map", "geo", "split_clients",
			"json_set", "json_max_depth", "geoip_country", "geoip_org", "geoip_city", "geoip_proxy",
			"geoip_proxy_recursive":
		case "server":
			servers = append(servers, d)
		case "resolver", "resolver_timeout":
			// blockResolver hands it to the upstreams.
			top.resolver = levelResolver(top.resolver, d)
			c.note(d, importer.Converted, "")
		default:
			if !c.serverTLS(d, &c.httpTLS) && !c.common(d, &top) {
				c.note(d, importer.Unsupported, "")
			}
		}
	}
	c.finishTLS(h, &c.httpTLS.tls)
	// nginx picks the first server of a listen socket as its default unless
	// one says default_server; the converter does the same.
	// The http level's policies, made once and shared by every site.
	c.httpPolicies = c.scopePolicies(&top, scope{})
	c.httpScope = top
	for _, s := range servers {
		c.server(s, top.clone())
	}
}

// common handles directives valid in http, server and location. It reports
// the directive and returns whether it knew it.
// unixRealIP is the note for set_real_ip_from unix:, which trusts clients
// on UNIX-domain sockets; proxelo listens on TCP and UDP only.
const unixRealIP = "proxelo has no UNIX-domain listeners, so no client comes from one"

func (c *converter) common(d *Directive, s *scope) bool {
	a := d.Args
	arg := func(i int) string {
		if i < len(a) {
			return a[i]
		}
		return ""
	}
	if m, rest, ok := moduleOf(d.Name); ok {
		if handled, done := c.upstreamDirective(d, s, m, rest); done {
			return handled
		}
	}
	switch d.Name {
	case "ssl_password_file":
		s.sslPasswords = c.passwordFile(d)
		return true
	case "ssl_certificate_cache":
		c.note(d, importer.Replaced, "certificates are read once per snapshot")
		return true
	case "root":
		s.root, s.alias = arg(0), ""
	case "alias":
		s.alias = arg(0)
	case "index":
		s.index = slices.Clone(a)
	case "autoindex", "autoindex_format", "autoindex_localtime", "autoindex_exact_size":
		ai := &s.autoindex
		switch d.Name {
		case "autoindex":
			s.autoindexOn = arg(0) == "on"
		case "autoindex_format":
			ai.Format = model.AutoindexFormat(arg(0))
			if ai.Format == model.AutoindexHTML {
				ai.Format = ""
			}
		case "autoindex_localtime":
			ai.LocalTime = arg(0) == "on"
		case "autoindex_exact_size":
			ai.ApproximateSize = arg(0) == "off"
		}
	case "ssi":
		s.ssiOn = arg(0) == "on"
	case "ssi_silent_errors":
		s.ssi.SilentErrors = arg(0) == "on"
	case "ssi_types":
		s.ssi.Types = mediaTypes(a)
	case "ssi_value_length":
		s.ssi.ValueLength = atou(arg(0))
	case "ssi_last_modified":
		s.ssi.LastModified = arg(0) == "on"
	case "ssi_min_file_chunk", "ssi_ignore_recycled_buffers":
		c.note(d, importer.Replaced, "buffers are handled by the proxy")
		return true
	case "charset", "source_charset":
		if strings.Contains(arg(0), "$") {
			c.note(d, importer.Unsupported, "a charset from a variable")
			return true
		}
		if d.Name == "charset" {
			s.charset.Charset = arg(0)
		} else {
			s.charset.Source = arg(0)
		}
	case "override_charset":
		s.charset.Override = arg(0) == "on"
	case "charset_types":
		// Unlike the other *_types, an empty list means nginx's default
		// here, so text/html stays when it is the only type.
		s.charset.Types = mediaTypes(a)
		if len(s.charset.Types) == 0 {
			s.charset.Types = []string{"text/html"}
		}
	case "sub_filter":
		s.sub.Pairs = append(slices.Clip(fresh(s, "sub_filter", s.sub.Pairs)), model.SubPair{Match: arg(0), Replacement: arg(1)})
	case "sub_filter_once":
		s.sub.All = arg(0) == "off"
	case "sub_filter_types":
		s.sub.Types = mediaTypes(a)
	case "sub_filter_last_modified":
		s.sub.LastModified = arg(0) == "on"
	case "userid":
		s.userid.Mode = model.UseridMode(arg(0))
	case "userid_name":
		s.userid.Name = arg(0)
	case "userid_domain":
		s.userid.Domain = noneEmpty(arg(0))
	case "userid_path":
		s.userid.Path = arg(0)
	case "userid_p3p":
		s.userid.P3P = noneEmpty(arg(0))
	case "userid_expires":
		switch arg(0) {
		case "off":
			s.userid.Expires = ""
		case "max":
			s.userid.Expires = "max"
		default:
			s.userid.Expires = duration(arg(0))
		}
	case "userid_service":
		n := atou(arg(0))
		s.userid.Service = &n
	case "userid_mark":
		s.userid.Mark = arg(0)
		if s.userid.Mark == "off" {
			s.userid.Mark = ""
		}
	case "userid_flags":
		u := &s.userid
		u.Secure, u.HTTPOnly, u.SameSite = false, false, ""
		for _, f := range a {
			switch {
			case f == "secure":
				u.Secure = true
			case f == "httponly":
				u.HTTPOnly = true
			case strings.HasPrefix(f, "samesite="):
				u.SameSite = f[len("samesite="):]
			}
		}
	case "add_before_body":
		s.addition.Before = arg(0)
	case "add_after_body":
		s.addition.After = arg(0)
	case "addition_types":
		s.addition.Types = mediaTypes(a)
	case "mirror":
		if arg(0) == "off" {
			s.mirror = nil
		} else {
			s.mirror = append(slices.Clip(fresh(s, "mirror", s.mirror)), arg(0))
		}
	case "mirror_request_body":
		s.mirrorNoBody = arg(0) == "off"
	case "random_index":
		s.randomIndex = arg(0) == "on"
	case "flv":
		s.flv = true
	case "image_filter_jpeg_quality":
		s.image.JPEGQuality = arg(0)
	case "image_filter_webp_quality":
		s.image.WebPQuality = arg(0)
	case "image_filter_sharpen":
		s.image.Sharpen = arg(0)
	case "image_filter_transparency":
		s.image.NoTransparency = arg(0) == "off"
	case "image_filter_interlace":
		s.image.Interlace = arg(0) == "on"
	case "image_filter_buffer":
		s.image.Buffer = arg(0)
	case "mp4":
		s.mp4On = true
	case "mp4_buffer_size":
		s.mp4.BufferSize = arg(0)
	case "mp4_max_buffer_size":
		s.mp4.MaxBufferSize = arg(0)
	case "mp4_start_key_frame":
		s.mp4.StartKeyFrame = arg(0) == "on"
	case "dav_methods", "create_full_put_path", "min_delete_depth", "dav_access":
		if s.dav == nil {
			s.dav = &model.DAV{}
		}
		dv := s.dav
		switch d.Name {
		case "dav_methods":
			dv.Methods = nil
			if arg(0) != "off" {
				for _, m := range a {
					dv.Methods = append(dv.Methods, strings.ToLower(m))
				}
			}
		case "create_full_put_path":
			dv.CreateFullPutPath = arg(0) == "on"
		case "min_delete_depth":
			dv.MinDeleteDepth = atou(arg(0))
		case "dav_access":
			acc, ok := davAccess(a)
			if !ok {
				c.note(d, importer.Unsupported, "could not read the permissions")
				return true
			}
			dv.Access = acc
		}
	case "add_header":
		s.addHeader = append(slices.Clip(fresh(s, "add_header", s.addHeader)), header{arg(0), arg(1), arg(2) == "always"})
	case "more_set_headers", "more_clear_headers":
		return c.moreHeaders(d, s)
	case "add_trailer":
		s.addTrailer = append(slices.Clip(fresh(s, "add_trailer", s.addTrailer)), header{arg(0), arg(1), arg(2) == "always"})
	case "add_header_inherit", "add_trailer_inherit":
		v := arg(0)
		if v == "on" {
			v = ""
		}
		if d.Name == "add_header_inherit" {
			s.headerInherit = v
		} else {
			s.trailerInherit = v
		}
	case "proxy_set_header", "grpc_set_header":
		if slices.Contains(model.ReservedHeaders, strings.ToLower(arg(0))) {
			c.note(d, importer.Replaced, arg(0)+" is set by the proxy")
			return true
		}
		// One list for both: a location passes to one of them.
		s.setHeader = append(slices.Clip(fresh(s, "proxy_set_header", s.setHeader)), header{name: arg(0), value: arg(1)})
	case "error_page":
		ep, ok := errorPage(a)
		if !ok {
			c.note(d, importer.Unsupported, "could not read the codes and target")
			return true
		}
		s.errorPages = append(slices.Clip(fresh(s, "error_page", s.errorPages)), ep)
	case "allow", "deny":
		s.rules = append(slices.Clip(fresh(s, "access", s.rules)), model.IPRule{Action: d.Name, From: arg(0)})
	case "limit_req":
		lr := limitReq{}
		for _, x := range a {
			switch {
			case strings.HasPrefix(x, "zone="):
				lr.zone = x[5:]
			case strings.HasPrefix(x, "burst="):
				lr.burst = atou(x[6:])
			case strings.HasPrefix(x, "delay="):
				lr.delay = atou(x[6:])
			case x == "nodelay":
				lr.nodelay = true
			}
		}
		if _, ok := c.reqZones[lr.zone]; !ok {
			c.note(d, importer.Unsupported, "zone "+lr.zone+" is not defined")
			return true
		}
		s.limitReq = append(slices.Clip(fresh(s, "limit_req", s.limitReq)), lr)
	case "limit_conn":
		if _, ok := c.connZones[arg(0)]; !ok {
			c.note(d, importer.Unsupported, "zone "+arg(0)+" is not defined")
			return true
		}
		s.limitConn = append(slices.Clip(fresh(s, "limit_conn", s.limitConn)), limitConn{arg(0), atou(arg(1))})
	case "limit_req_status":
		s.reqStatus = atou(arg(0))
		c.limitNote(d, s, "limit_req")
		return true
	case "limit_conn_status":
		s.connStatus = atou(arg(0))
		c.limitNote(d, s, "limit_conn")
		return true
	case "limit_req_dry_run":
		s.reqDry = arg(0) == "on"
		c.limitNote(d, s, "limit_req")
		return true
	case "limit_conn_dry_run":
		s.connDry = arg(0) == "on"
		c.limitNote(d, s, "limit_conn")
		return true
	case "limit_req_log_level", "limit_conn_log_level":
		c.note(d, importer.Replaced, "rejections are not written to an error log; the access log has their status")
		return true
	case "auth_basic":
		if arg(0) == "off" {
			s.basicRealm = ""
		} else {
			s.basicRealm = arg(0)
		}
	case "auth_basic_user_file":
		users, err := c.htpasswd(arg(0))
		if err != "" {
			s.basicUsers = lockedUsers
			c.note(d, importer.ConvertedWithNote, err+"; everyone gets 401 until the users are in the basicAuth policy")
			return true
		}
		if len(users) == 0 {
			users = lockedUsers
		}
		s.basicUsers = users
	case "auth_jwt":
		if arg(0) == "off" {
			s.jwtRealm = ""
		} else {
			s.jwtRealm = arg(0)
			if arg(1) != "" {
				tok, ok := strings.CutPrefix(arg(1), "token=")
				if !ok {
					c.note(d, importer.Unsupported, "expected token=$variable")
					return true
				}
				s.jwt.Token = tok
			}
		}
	case "auth_jwt_key_file":
		src, ok := c.lookupFile(arg(0))
		if !ok {
			c.note(d, importer.ConvertedWithNote, "key file "+arg(0)+" is not in the upload; everyone gets 401 until the keys are in the jwt policy")
			return true
		}
		s.jwt.JWKS = src
	case "auth_jwt_key_request":
		c.note(d, importer.ConvertedWithNote, "set jwt.jwksUrl to the URL the location fetches; until then everyone gets 401")
		return true
	case "auth_jwt_key_cache":
		s.jwt.KeyCache = duration(arg(0))
	case "auth_jwt_leeway":
		s.jwt.Leeway = duration(arg(0))
	case "auth_jwt_require", "auth_jwt_claim_set", "auth_jwt_header_set":
		c.note(d, importer.Replaced, "claims are variables $jwt_claim_<name>; issuer and audiences are jwt policy settings")
		return true
	case "auth_jwt_type":
		if arg(0) != "" && arg(0) != "signed" {
			c.note(d, importer.Unsupported, "only signed tokens (JWS) are verified")
			return true
		}
	case "auth_oidc":
		if arg(0) == "off" {
			s.oidc = ""
		} else if _, ok := c.oidcProviders[arg(0)]; ok {
			s.oidc = arg(0)
		} else {
			c.note(d, importer.Unsupported, "oidc_provider "+arg(0)+" is not defined")
			return true
		}
	case "auth_request":
		if arg(0) == "off" {
			s.authRequest = ""
		} else {
			s.authRequest, s.authDirective = arg(0), d
		}
		c.note(d, importer.ConvertedWithNote, "the check location's proxy_pass becomes a forwardAuth policy")
		return true
	case "auth_request_set":
		if len(a) != 2 || !strings.HasPrefix(a[0], "$") {
			c.note(d, importer.Unsupported, "")
			return true
		}
		s.authSets = append(slices.Clip(fresh(s, "auth_request_set", s.authSets)), model.RewriteSet{Variable: a[0][1:], Value: a[1]})
	case "access_log":
		if arg(0) == "off" {
			s.logOff, s.accessLog = true, nil
			break
		}
		l := &model.AccessLogPolicy{Path: arg(0)}
		// The format is optional before the parameters.
		opts := 1
		if len(a) > 1 && !strings.Contains(a[1], "=") {
			opts = 2
		}
		if opts == 1 {
			// combined
		} else if f, ok := c.formats[arg(1)]; ok {
			l.Format, l.EscapeJSON, l.EscapeNone = f.format, f.json, f.none
		} else if arg(1) != "" && arg(1) != "combined" {
			c.note(d, importer.ConvertedWithNote, "log format "+arg(1)+" is not defined; combined is used")
			s.accessLog, s.logOff = l, false
			return true
		}
		if !strings.HasPrefix(l.Path, "/") && l.Path != "stdout" && l.Path != "stderr" {
			l.Path = "/var/log/nginx/" + l.Path
			s.accessLog, s.logOff = l, false
			c.note(d, importer.ConvertedWithNote, "relative path resolved against /var/log/nginx")
			return true
		}
		logParams(l, a[min(len(a), opts):])
		s.accessLog, s.logOff = l, false
	case "gzip":
		if arg(0) == "on" {
			if s.gzip == nil {
				s.gzip = &model.CompressionPolicy{}
			}
			if !slices.Contains(s.gzip.Encodings, "gzip") {
				s.gzip.Encodings = nginxEncodings(append(slices.Clone(s.gzip.Encodings), "gzip"))
			}
		} else if s.gzip != nil {
			s.gzip.Encodings = slices.DeleteFunc(slices.Clone(s.gzip.Encodings), func(e string) bool { return e == "gzip" })
		}
	case "gzip_types", "gzip_min_length", "gzip_comp_level", "gzip_proxied", "gzip_vary", "gzip_static", "gunzip", "gzip_http_version", "gzip_disable":
		if s.gzip == nil {
			s.gzip = &model.CompressionPolicy{}
		}
		g := s.gzip
		switch d.Name {
		case "gzip_types":
			g.Types = slices.Clone(a)
		case "gzip_min_length":
			g.MinLength = arg(0)
		case "gzip_comp_level":
			g.GzipLevel = atou(arg(0))
		case "gzip_proxied":
			g.Proxied = slices.DeleteFunc(slices.Clone(a), func(x string) bool { return x == "off" })
		case "gzip_vary":
			g.Vary = arg(0) == "on"
		case "gzip_static":
			g.Static = map[string]string{"on": "on", "always": "always"}[arg(0)]
		case "gunzip":
			g.Gunzip = arg(0) == "on"
		case "gzip_http_version":
			g.HTTP10 = arg(0) == "1.0"
		case "gzip_disable":
			// msie6 is nginx's built-in test; the rest are regexes.
			var res []string
			for _, v := range a {
				if v == "msie6" {
					g.DisableMSIE6 = true
				} else {
					res = append(res, v)
				}
			}
			g.Disable = strings.Join(res, "|")
		}
	case "brotli", "zstd":
		// ngx_brotli and zstd-nginx-module: more dynamic encodings of the
		// one compression policy.
		enc := map[string]string{"brotli": "br", "zstd": "zstd"}[d.Name]
		if arg(0) == "on" {
			if s.gzip == nil {
				s.gzip = &model.CompressionPolicy{}
			}
			if !slices.Contains(s.gzip.Encodings, enc) {
				s.gzip.Encodings = nginxEncodings(append(slices.Clone(s.gzip.Encodings), enc))
			}
		} else if s.gzip != nil {
			s.gzip.Encodings = slices.DeleteFunc(slices.Clone(s.gzip.Encodings), func(e string) bool { return e == enc })
		}
	case "brotli_comp_level", "zstd_comp_level":
		if s.gzip == nil {
			s.gzip = &model.CompressionPolicy{}
		}
		if d.Name == "zstd_comp_level" {
			s.gzip.ZstdLevel = atou(arg(0))
		} else {
			l := atou(arg(0))
			s.gzip.BrotliLevel = &l
		}
	case "brotli_types", "zstd_types", "brotli_min_length", "zstd_min_length":
		// One policy holds one list of types and one minimum length for
		// every encoding; gzip's are kept when they differ.
		if s.gzip == nil {
			s.gzip = &model.CompressionPolicy{}
		}
		g := s.gzip
		if strings.HasSuffix(d.Name, "_types") {
			if g.Types == nil {
				g.Types = slices.Clone(d.Args)
			} else if !slices.Equal(g.Types, d.Args) {
				c.note(d, importer.ConvertedWithNote, "gzip_types applies to every encoding")
				return true
			}
		} else if g.MinLength == "" {
			g.MinLength = arg(0)
		} else if g.MinLength != arg(0) {
			c.note(d, importer.ConvertedWithNote, "gzip_min_length applies to every encoding")
			return true
		}
	case "brotli_static", "zstd_static":
		c.note(d, importer.Unsupported, "precompressed .br and .zst files are not served; gzip_static is")
		return true
	case "brotli_buffers", "brotli_window", "zstd_buffers":
		c.note(d, importer.Replaced, "buffers are sized by the proxy")
		return true
	case "gzip_buffers", "gzip_window", "gzip_hash":
		c.note(d, importer.Replaced, "buffers are sized by the proxy")
		return true
	case "slice":
		if arg(0) == "0" {
			s.up[modProxy].cache.Slice = ""
		} else {
			s.up[modProxy].cache.Slice = arg(0)
		}
		c.note(d, importer.Converted, "")
		return true
	case "limit_rate":
		s.rate = arg(0)
	case "limit_rate_after":
		s.after = arg(0)
	case "proxy_method":
		s.request.Method = arg(0)
	case "proxy_set_body":
		b := arg(0)
		s.request.Body = &b
	case "proxy_pass_request_headers":
		s.request.NoHeaders = arg(0) == "off"
	case "proxy_pass_request_body":
		s.request.NoBody = arg(0) == "off"
	case "proxy_redirect":
		r := s.redirects
		if r == nil || !s.set["proxy_redirect"] {
			r = &model.Redirects{}
		}
		s.set["proxy_redirect"] = true
		r = &model.Redirects{Off: r.Off, Default: r.Default, Rules: slices.Clip(r.Rules)}
		switch {
		case len(a) == 1 && a[0] == "off":
			r.Off = true
		case len(a) == 1 && a[0] == "default":
			r.Default = true
		case len(a) == 2:
			r.Rules = append(r.Rules, headerRewrite(a[0], a[1], true))
		default:
			c.note(d, importer.Unsupported, "")
			return true
		}
		// Rules without "default" drop the default rule, as in nginx.
		s.redirects = r
	case "proxy_cookie_domain", "proxy_cookie_path":
		list := &s.cookies.Domains
		if d.Name == "proxy_cookie_path" {
			list = &s.cookies.Paths
		}
		*list = slices.Clip(fresh(s, d.Name, *list))
		switch {
		case len(a) == 1 && a[0] == "off":
			*list = nil
		case len(a) == 2:
			// A domain regex is ~ only, caseless.
			*list = append(*list, headerRewrite(a[0], a[1], d.Name == "proxy_cookie_path"))
		default:
			c.note(d, importer.Unsupported, "")
			return true
		}
	case "proxy_cookie_flags":
		s.cookies.Flags = slices.Clip(fresh(s, d.Name, s.cookies.Flags))
		switch {
		case len(a) == 1 && a[0] == "off":
			s.cookies.Flags = nil
		case len(a) >= 2:
			f := model.CookieFlags{Cookie: a[0], Flags: a[1:]}
			if strings.HasPrefix(a[0], "~") {
				f.Cookie, f.Regex = a[0][1:], true
			}
			s.cookies.Flags = append(s.cookies.Flags, f)
		default:
			c.note(d, importer.Unsupported, "")
			return true
		}
	case "fastcgi_param", "uwsgi_param", "scgi_param":
		p := model.GatewayParam{Name: arg(0), Value: arg(1), IfNotEmpty: arg(2) == "if_not_empty"}
		s.fastcgi = append(slices.Clip(fresh(s, "param", s.fastcgi)), p)
	case "fastcgi_index":
		s.gatewayIndex = arg(0)
	case "fastcgi_split_path_info":
		s.splitPath = arg(0)
	case "set_real_ip_from":
		if arg(0) == "unix:" {
			c.note(d, importer.Replaced, unixRealIP)
			return true
		}
		if s.realIP == nil {
			s.realIP = &model.RealIPPolicy{}
		}
		r := *s.realIP
		r.From = append(slices.Clip(r.From), arg(0))
		s.realIP = &r
	case "real_ip_header":
		if s.realIP == nil {
			s.realIP = &model.RealIPPolicy{}
		}
		r := *s.realIP
		r.Header = arg(0)
		s.realIP = &r
	case "real_ip_recursive":
		if s.realIP == nil {
			s.realIP = &model.RealIPPolicy{}
		}
		r := *s.realIP
		r.Recursive = arg(0) == "on"
		s.realIP = &r
	case "satisfy":
		any := arg(0) == "any"
		s.http.SatisfyAny = &any
	case "auth_delay":
		s.http.AuthDelay = duration(arg(0))
	case "expires":
		s.http.Expires = strings.Join(a, " ")
	case "client_max_body_size":
		s.http.MaxBodySize = strings.ToLower(arg(0))
	case "client_body_timeout":
		s.http.BodyTimeout = duration(arg(0))
	case "send_timeout":
		s.http.SendTimeout = duration(arg(0))
	case "keepalive_timeout":
		s.http.KeepaliveTimeout = duration(arg(0))
		if s.http.KeepaliveTimeout == "0" {
			s.http.KeepaliveTimeout = "0s"
		}
		if len(a) > 1 {
			s.http.KeepaliveHeader = duration(arg(1))
		}
	case "keepalive_requests":
		s.http.KeepaliveRequests = atou(arg(0))
	case "keepalive_time":
		s.http.KeepaliveTime = duration(arg(0))
	case "keepalive_min_timeout":
		s.http.KeepaliveMinTimeout = duration(arg(0))
	case "lingering_close":
		s.http.LingeringClose = arg(0)
	case "lingering_time":
		s.http.LingeringTime = duration(arg(0))
	case "lingering_timeout":
		s.http.LingeringTimeout = duration(arg(0))
	case "reset_timedout_connection":
		s.http.ResetTimedoutConnection = onOff(arg(0))
	case "disable_symlinks":
		ds := &model.DisableSymlinks{Mode: arg(0)}
		for _, x := range a[1:] {
			from, ok := strings.CutPrefix(x, "from=")
			if !ok || ds.Mode == "off" {
				c.note(d, importer.Unsupported, "could not read "+x)
				return true
			}
			ds.From = from
		}
		s.http.DisableSymlinks = ds
	case "keepalive_disable":
		s.http.KeepaliveDisable = slices.Clone(a)
	case "server_tokens":
		s.http.ServerTokens = arg(0)
	case "port_in_redirect":
		s.http.PortInRedirect = onOff(arg(0))
	case "server_name_in_redirect":
		s.http.ServerNameInRedirect = onOff(arg(0))
	case "absolute_redirect":
		s.http.AbsoluteRedirect = onOff(arg(0))
	case "msie_padding":
		s.http.MSIEPadding = onOff(arg(0))
	case "etag":
		s.http.ETag = onOff(arg(0))
	case "if_modified_since":
		s.http.IfModifiedSince = arg(0)
	case "max_ranges":
		n := atou(arg(0))
		s.http.MaxRanges = &n
	case "default_type":
		s.http.DefaultType = arg(0)
	case "recursive_error_pages":
		s.http.RecursiveErrorPages = onOff(arg(0))
	case "client_header_buffer_size":
		s.head.BufferSize = strings.ToLower(arg(0))
	case "valid_referers":
		s.http.ValidReferers = c.validReferers(d, s)
		return true
	case "msie_refresh":
		s.http.MSIERefresh = onOff(arg(0))
	case "client_body_in_file_only":
		s.http.BodyInFile = arg(0)
	case "post_action":
		// A named location is resolved once the server is converted.
		switch v := arg(0); {
		case strings.HasPrefix(v, "@"):
			s.http.PostAction = &model.PostAction{Route: v}
		case strings.HasPrefix(v, "/"):
			s.http.PostAction = &model.PostAction{URI: v}
		default:
			c.note(d, importer.Unsupported, "not a path or a named location")
			return true
		}
	case "early_hints":
		// Several directives add up within one level; a level's replace
		// the inherited ones.
		s.http.EarlyHints = append(slices.Clip(fresh(s, "early_hints", s.http.EarlyHints)), a...)
	case "client_body_early_read":
		// Several directives add up within one level.
		s.earlyRead = append(slices.Clip(fresh(s, "client_body_early_read", s.earlyRead)), a...)
	case "secure_link", "secure_link_md5", "secure_link_secret":
		c.secureLink(d, s)
		return true
	case "image_filter":
		c.imageFilter(d, s)
		return true
	case "xslt_stylesheet", "xslt_param", "xslt_string_param", "xslt_types",
		"xml_entities", "xml_external_entities", "xslt_last_modified":
		c.xslt(d, s)
		return true
	case "modern_browser", "ancient_browser", "modern_browser_value", "ancient_browser_value":
		c.browser(d, s)
		return true
	case "http2_max_concurrent_streams":
		s.h2Streams = atou(arg(0))
		c.note(d, importer.Converted, "")
		return true
	case "http2":
		s.h2 = onOff(arg(0))
		c.note(d, importer.Converted, "")
		return true
	case "http3":
		s.h3 = onOff(arg(0))
		c.note(d, importer.Converted, "")
		return true
	case "http3_hq":
		s.quic.HQ = arg(0) == "on"
		c.note(d, importer.Converted, "")
		return true
	case "quic_retry":
		s.quic.Retry = arg(0) == "on"
		c.note(d, importer.Converted, "")
		return true
	case "quic_gso":
		s.quic.GSO = arg(0) == "on"
		c.note(d, importer.Converted, "")
		return true
	case "http3_stream_buffer_size":
		if n, err := model.ParseSize(arg(0)); err != nil || n == 0 {
			c.note(d, importer.Unsupported, "takes a nonzero size")
			return true
		}
		s.quic.StreamBufferSize = arg(0)
		c.note(d, importer.Converted, "")
		return true
	case "quic_host_key":
		key, ok := c.lookupFile(arg(0))
		switch {
		case !ok:
			c.note(d, importer.ConvertedWithNote, "the key file is not in the upload; the key is random")
		case key == "":
			c.note(d, importer.Unsupported, "the key file is empty")
		default:
			s.quic.HostKey = base64.StdEncoding.EncodeToString([]byte(key))
			c.note(d, importer.Converted, "")
		}
		return true
	case "http2_push", "http2_push_preload", "http2_max_concurrent_pushes":
		c.note(d, importer.Replaced, "obsolete in nginx; server push is not supported")
		return true
	case "http2_recv_timeout", "http2_idle_timeout", "http2_max_requests":
		c.note(d, importer.Replaced, "obsolete in nginx; client_header_timeout, keepalive_timeout and keepalive_requests apply")
		return true
	case "large_client_header_buffers":
		// n buffers of size: each line fits one, the head n of them.
		if n, err := model.ParseSize(strings.ToLower(arg(1))); err == nil {
			s.head.MaxSize = strconv.FormatUint(uint64(atou(arg(0)))*n, 10)
			s.head.LineSize = strconv.FormatUint(n, 10)
		}
	case "client_header_timeout":
		s.head.Timeout = duration(arg(0))
	case "max_headers":
		s.head.MaxHeaders = atou(arg(0))
	case "underscores_in_headers":
		s.head.Underscores = arg(0) == "on"
	case "ignore_invalid_headers":
		s.head.IgnoreInvalidHeaders = onOff(arg(0))
	case "merge_slashes":
		s.head.MergeSlashes = onOff(arg(0))
	case "sendfile", "tcp_nopush", "tcp_nodelay", "client_body_buffer_size", "types_hash_max_size", "types_hash_bucket_size", "server_names_hash_bucket_size",
		"server_names_hash_max_size", "proxy_buffer_size", "proxy_buffers", "proxy_busy_buffers_size",
		"open_file_cache", "open_file_cache_valid", "open_file_cache_min_uses", "open_file_cache_errors",
		"output_buffers", "postpone_output", "fastcgi_buffers", "fastcgi_buffer_size", "proxy_temp_path", "client_body_temp_path",
		"fastcgi_temp_path", "uwsgi_temp_path", "scgi_temp_path", "proxy_max_temp_file_size", "aio", "directio",
		"ssl_buffer_size", "variables_hash_max_size", "variables_hash_bucket_size", "map_hash_bucket_size", "map_hash_max_size",

		"proxy_http_version", "chunked_transfer_encoding",
		"aio_write", "read_ahead", "directio_alignment", "sendfile_max_chunk", "open_file_cache_events",
		"client_body_in_single_buffer", "connection_pool_size", "request_pool_size", "subrequest_output_buffer_size",
		"postpone_gzipping", "gzip_no_buffer", "proxy_headers_hash_max_size", "proxy_headers_hash_bucket_size",
		"referer_hash_max_size", "referer_hash_bucket_size", "proxy_temp_file_write_size",
		"fastcgi_busy_buffers_size", "fastcgi_max_temp_file_size", "fastcgi_temp_file_write_size",
		"uwsgi_buffers", "uwsgi_buffer_size", "uwsgi_busy_buffers_size", "uwsgi_max_temp_file_size", "uwsgi_temp_file_write_size",
		"scgi_buffers", "scgi_buffer_size", "scgi_busy_buffers_size", "scgi_max_temp_file_size", "scgi_temp_file_write_size",
		"grpc_buffer_size", "memcached_buffer_size", "tunnel_buffer_size", "http2_recv_buffer_size", "http2_pool_size", "http2_chunk_size",
		"http2_body_preread_size", "http2_streams_index_size", "http2_max_field_size", "http2_max_header_size":
		c.note(d, importer.Replaced, "the proxy uses fixed buffers, timeouts and HTTP/1.1 upstream connections")
		return true
	case "send_lowat":
		c.note(d, importer.Replaced, lowatNote)
		return true
	case "resolver", "resolver_timeout":
		// In server and location nginx uses it only for proxy_pass and
		// tunnel_pass with variables, whose dynamic upstream gets it.
		s.resolver = levelResolver(s.resolver, d)
		c.note(d, importer.Replaced, "only for proxy_pass and tunnel_pass with variables; upstream resolve targets use the http or upstream resolver")
		return true
	case "error_log", "log_not_found", "open_log_file_cache":
		c.note(d, importer.Replaced, "the proxy logs errors to stderr and keeps access log files open")
		return true
	case "log_subrequest":
		if arg(0) == "on" {
			c.note(d, importer.Replaced, "the proxy does not log subrequests")
		}
		return true
	case "include":
		if strings.HasSuffix(firstArg(a), "mime.types") {
			c.note(d, importer.Replaced, "the proxy has nginx's mime.types built in")
		} else if strings.ContainsAny(firstArg(a), "*?[") {
			c.note(d, importer.ConvertedWithNote, "the pattern matches no file in the upload; upload nginx -T output or an archive of the configuration directory if it should")
		} else {
			c.note(d, importer.Unsupported, "include target not in the upload; upload nginx -T output or an archive of the configuration directory")
		}
		return true
	case "types":
		// An include of mime.types inside is the built-in table; the
		// listed types then come first.
		t := map[string]string{}
		only := true
		for _, e := range d.Block {
			if e.Name == "include" && strings.HasSuffix(firstArg(e.Args), "mime.types") {
				only = false
				continue
			}
			for _, ext := range e.Args {
				t[strings.ToLower(ext)] = e.Name
			}
		}
		s.http.Types = t
		s.http.TypesOnly = &only
	default:
		return false
	}
	c.note(d, importer.Converted, "")
	return true
}

// onOff reads an nginx on/off flag.
func onOff(v string) *bool {
	b := v == "on"
	return &b
}

// headerRewrite reads a proxy_redirect or proxy_cookie_* pattern: "~" is a
// regex, "~*" (when caseCI) a caseless one.
func headerRewrite(pattern, replacement string, caseCI bool) model.HeaderRewrite {
	r := model.HeaderRewrite{Pattern: pattern, Replacement: replacement}
	switch {
	case caseCI && strings.HasPrefix(pattern, "~*"):
		r.Match, r.Pattern = model.RewriteRegexCI, pattern[2:]
	case strings.HasPrefix(pattern, "~"):
		r.Match, r.Pattern = model.RewriteRegex, pattern[1:]
	}
	return r
}

// builtinModules are the dynamic modules of nginx's packages whose
// directives the proxy implements itself.
var builtinModules = map[string]bool{
	"ngx_http_image_filter_module.so": true,
	"ngx_http_geoip_module.so":        true,
	"ngx_stream_geoip_module.so":      true,
	"ngx_http_xslt_filter_module.so":  true,
}

// moreHeaders reads headers-more's more_set_headers ('Name: value', for
// every status) and more_clear_headers (names, "*" suffix for a prefix).
// The -s and -t filters are not converted.
func (c *converter) moreHeaders(d *Directive, s *scope) bool {
	var specs []string
	for i := 0; i < len(d.Args); i++ {
		if d.Args[i] == "-s" || d.Args[i] == "-t" {
			c.note(d, importer.Unsupported, "the -s and -t filters are not converted")
			return true
		}
		specs = append(specs, d.Args[i])
	}
	if len(specs) == 0 {
		c.note(d, importer.Unsupported, "needs a header")
		return true
	}
	var set []header
	var clear []string
	for _, x := range specs {
		name, value, _ := strings.Cut(x, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		switch {
		case name == "" || strings.ContainsAny(name, " \t*"):
			c.note(d, importer.Unsupported, "wildcard and malformed header names are not converted")
			return true
		case strings.EqualFold(name, "date"):
			c.note(d, importer.ConvertedWithNote, name+" is always sent by the proxy")
			continue
		case d.Name == "more_clear_headers" || value == "":
			clear = append(clear, name)
		default:
			set = append(set, header{name: name, value: value, always: true})
		}
	}
	if len(set) == 0 && len(clear) == 0 {
		return true
	}
	s.moreSet = append(slices.Clip(s.moreSet), set...)
	s.moreClear = append(slices.Clip(s.moreClear), clear...)
	s.set["more_headers"] = true
	c.note(d, importer.Converted, "")
	return true
}

// nginxEncodings puts encodings in the order nginx prefers them in, whatever
// the order of the directives: the zstd filter runs first, then brotli's,
// and gzip leaves an encoded response alone.
func nginxEncodings(on []string) []string {
	return slices.DeleteFunc([]string{"zstd", "br", "gzip"}, func(e string) bool { return !slices.Contains(on, e) })
}

// fresh returns cur, or nil on the level's first directive of family: a
// level that sets any directive of an array family replaces the inherited
// list, as in nginx.
func fresh[T any](s *scope, family string, cur []T) []T {
	if s.set[family] {
		return cur
	}
	s.set[family] = true
	return nil
}

// davAccess reads nginx dav_access ("user:rw group:r all:r") as octal
// permission bits.
func davAccess(a []string) (string, bool) {
	var mode uint32
	for _, x := range a {
		who, perm, ok := strings.Cut(x, ":")
		if !ok {
			return "", false
		}
		var bits uint32
		switch perm {
		case "r":
			bits = 4
		case "w":
			bits = 2
		case "rw":
			bits = 6
		default:
			return "", false
		}
		switch who {
		case "user":
			mode |= bits << 6
		case "group":
			mode |= bits << 3
		case "all":
			mode |= bits
		default:
			return "", false
		}
	}
	return fmt.Sprintf("0%o", mode), true
}

// charsetMap reads an nginx charset_map block.
func (c *converter) charsetMap(d *Directive) {
	if len(d.Args) != 2 {
		c.note(d, importer.Unsupported, "needs two charsets")
		return
	}
	m := &model.CharsetMap{From: d.Args[0], To: d.Args[1], Bytes: map[string]string{}}
	for _, e := range d.Block {
		if len(e.Args) != 1 {
			c.note(e, importer.Unsupported, "needs a byte and its value")
			continue
		}
		m.Bytes[strings.ToUpper(e.Name)] = strings.ToUpper(e.Args[0])
	}
	c.charsetMaps = append(c.charsetMaps, m)
	c.note(d, importer.Converted, "")
}

// charsetFilter is the charset filter of s with the charset_map it needs.
func (c *converter) charsetFilter(s scope) model.CharsetFilter {
	f := s.charset
	if f.Charset == "" {
		f.Charset = "off"
	}
	if f.Source == "" || f.Charset == "off" || strings.EqualFold(f.Source, f.Charset) {
		return f
	}
	for _, m := range c.charsetMaps {
		if strings.EqualFold(m.From, f.Source) && strings.EqualFold(m.To, f.Charset) || strings.EqualFold(m.From, f.Charset) && strings.EqualFold(m.To, f.Source) {
			f.Map = m
		}
	}
	return f
}

// noneEmpty reads nginx's "none" as unset.
func noneEmpty(v string) string {
	if v == "none" {
		return ""
	}
	return v
}

// mediaTypes reads a *_types list; nginx always adds text/html, so it is
// dropped here, and "*" stands alone.
func mediaTypes(a []string) []string {
	if slices.Contains(a, "*") {
		return []string{"*"}
	}
	var out []string
	for _, t := range a {
		if t = strings.ToLower(t); t != "text/html" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func atou(s string) uint32 {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// duration converts an nginx time ("60", "30s", "1m", "500ms", "1h") to a Go
// duration string. Unreadable values are returned as is for validation to
// report.
// zeroOff is nginx's 0 for "no limit": empty.
func zeroOff(d string) string {
	if strings.TrimLeft(d, "0") == "s" || strings.TrimLeft(d, "0") == "ms" {
		return ""
	}
	return d
}

// logParams sets access_log's if=, buffer=, flush= and gzip on l.
func logParams(l *model.AccessLogPolicy, params []string) {
	for _, x := range params {
		k, v, _ := strings.Cut(x, "=")
		switch k {
		case "if":
			l.If = v
		case "buffer":
			l.Buffer = v
		case "flush":
			l.Flush = duration(v)
		case "gzip":
			// gzip alone is level 1, nginx's Z_BEST_SPEED.
			l.Gzip = 1
			if v != "" {
				l.Gzip = atou(v)
			}
		}
	}
}

func duration(v string) string {
	if v == "" {
		return ""
	}
	if _, err := strconv.Atoi(v); err == nil {
		return v + "s"
	}
	units := map[string]string{"ms": "ms", "s": "s", "m": "m", "h": "h", "d": "h", "w": "h"}
	var b strings.Builder
	rest := v
	for rest != "" {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		j := i
		for j < len(rest) && (rest[j] < '0' || rest[j] > '9') {
			j++
		}
		n, u := rest[:i], rest[i:j]
		rest = rest[j:]
		gu, ok := units[u]
		if !ok || n == "" {
			return v
		}
		switch u {
		case "d":
			x, _ := strconv.Atoi(n)
			n = strconv.Itoa(x * 24)
		case "w":
			x, _ := strconv.Atoi(n)
			n = strconv.Itoa(x * 24 * 7)
		}
		b.WriteString(n + gu)
	}
	return b.String()
}

// errorPage reads "error_page code ... [=[response]] uri".
func errorPage(a []string) (model.ErrorPage, bool) {
	if len(a) < 2 {
		return model.ErrorPage{}, false
	}
	var ep model.ErrorPage
	target := a[len(a)-1]
	for _, x := range a[:len(a)-1] {
		if strings.HasPrefix(x, "=") {
			n := uint32(0)
			if x != "=" {
				n = atou(x[1:])
				if n == 0 {
					return ep, false
				}
			}
			ep.Status = &n
			continue
		}
		code := atou(x)
		if code < 300 || code > 599 {
			return ep, false
		}
		ep.Codes = append(ep.Codes, code)
	}
	if len(ep.Codes) == 0 {
		return ep, false
	}
	if strings.HasPrefix(target, "@") {
		// Resolved to the named route's ID by the server.
		ep.Route = target
	} else {
		ep.URI = target
	}
	return ep, true
}

func (c *converter) htpasswd(file string) ([]model.BasicUser, string) {
	src, ok := c.lookupFile(file)
	if !ok {
		return nil, "user file " + file + " is not in the upload"
	}
	var out []model.BasicUser
	for line := range strings.SplitSeq(src, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, hash, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		// Comment fields after a second colon are not part of the hash.
		if h, _, ok := strings.Cut(hash, ":"); ok {
			hash = h
		}
		out = append(out, model.BasicUser{Name: name, Hash: hash})
	}
	return out, ""
}

// lookupFile finds a file the configuration names, by its path or, for an
// upload rooted elsewhere, by its name relative to a common suffix.
func (c *converter) lookupFile(name string) (string, bool) {
	if s, ok := c.files[name]; ok {
		return s, true
	}
	for n, s := range c.files {
		if strings.HasSuffix(name, "/"+n) || strings.HasSuffix(n, "/"+strings.TrimPrefix(name, "/")) {
			return s, true
		}
	}
	return "", false
}

func (c *converter) logFormat(d *Directive) {
	if len(d.Args) < 2 {
		c.note(d, importer.Unsupported, "needs a name and a format")
		return
	}
	f := logFormat{}
	parts := d.Args[1:]
	if strings.HasPrefix(parts[0], "escape=") {
		f.json, f.none = parts[0] == "escape=json", parts[0] == "escape=none"
		parts = parts[1:]
	}
	f.format = strings.Join(parts, "")
	c.formats[d.Args[0]] = f
	c.note(d, importer.Converted, "")
}

func (c *converter) limitReqZone(d *Directive) {
	z := &model.RateLimitPolicy{}
	var name string
	for i, x := range d.Args {
		switch {
		case i == 0:
			z.Key = x
		case strings.HasPrefix(x, "zone="):
			name, _, _ = strings.Cut(x[5:], ":")
		case strings.HasPrefix(x, "rate="):
			z.Rate = x[5:]
		}
	}
	if name == "" || z.Rate == "" {
		c.note(d, importer.Unsupported, "needs zone= and rate=")
		return
	}
	c.reqZones[name] = z
	c.note(d, importer.ConvertedWithNote, "becomes a rateLimit policy per limit_req; the zone size is a key count (maxKeys)")
}

func (c *converter) limitConnZone(d *Directive) {
	if len(d.Args) < 2 || !strings.HasPrefix(d.Args[1], "zone=") {
		c.note(d, importer.Unsupported, "needs a key and zone=")
		return
	}
	name, _, _ := strings.Cut(d.Args[1][5:], ":")
	c.connZones[name] = &model.ConnLimitPolicy{Key: d.Args[0]}
	c.note(d, importer.ConvertedWithNote, "becomes a connLimit policy per limit_conn; the zone size is a key count (maxKeys)")
}

var mapVar = regexp.MustCompile(`^\$[a-z0-9_]+$`)

// addLookup adds a lookup for $variable.
func (c *converter) addLookup(spec model.LookupSpec, variable string) {
	v := strings.TrimPrefix(variable, "$")
	l := &model.Lookup{Meta: meta(model.LookupKind, c.name("lookups", v)), Spec: spec}
	if strings.ReplaceAll(l.Name, "-", "_") != v {
		l.Spec.Variable = v
	}
	c.cfg.Lookups = append(c.cfg.Lookups, l)
}

func (c *converter) lookup(d *Directive) {
	add := c.addLookup
	switch d.Name {
	case "map":
		if len(d.Args) != 2 || !mapVar.MatchString(d.Args[1]) {
			c.note(d, importer.Unsupported, "needs a source and a $variable")
			return
		}
		t := &model.MapTable{}
		note := ""
		for _, e := range d.Block {
			key := e.Name
			if len(e.Args) != 1 {
				switch key {
				case "hostnames":
					t.Hostnames = true
					continue
				case "volatile":
					continue
				}
				note = "entries with other than one value were skipped"
				continue
			}
			val := e.Args[0]
			switch {
			case key == "default":
				t.Default = val
			case key == "include":
				note = "include inside map is not followed"
			case strings.HasPrefix(key, "~*"):
				t.Entries = append(t.Entries, model.MapEntry{Match: model.MapRegexCI, Key: key[2:], Value: val})
			case strings.HasPrefix(key, "~"):
				t.Entries = append(t.Entries, model.MapEntry{Match: model.MapRegex, Key: key[1:], Value: val})
			default:
				t.Entries = append(t.Entries, model.MapEntry{Key: strings.TrimPrefix(key, "\\"), Value: val})
			}
		}
		add(model.LookupSpec{Type: model.LookupMap, Source: d.Args[0], Map: t}, d.Args[1])
		c.noteOr(d, note)
	case "geo":
		src, v := "", ""
		switch len(d.Args) {
		case 1:
			v = d.Args[0]
		case 2:
			src, v = d.Args[0], d.Args[1]
		}
		if !mapVar.MatchString(v) {
			c.note(d, importer.Unsupported, "needs a $variable")
			return
		}
		t := &model.GeoTable{}
		note := ""
		for _, e := range d.Block {
			// include is expanded by the parser.
			switch {
			case len(e.Args) == 0 && e.Name == "ranges":
				t.Ranges = true
			case len(e.Args) == 0 && e.Name == "proxy_recursive":
				t.ProxyRecursive = true
			case len(e.Args) == 0 && e.Name == "volatile":
			case len(e.Args) != 1:
				note = "entries with other than one value were skipped"
			case e.Name == "default":
				t.Default = e.Args[0]
			case e.Name == "proxy":
				t.Proxies = append(t.Proxies, e.Args[0])
			case e.Name == "delete":
				t.Entries = append(t.Entries, model.GeoEntry{Network: e.Args[0], Delete: true})
			default:
				t.Entries = append(t.Entries, model.GeoEntry{Network: e.Name, Value: e.Args[0]})
			}
		}
		if t.ProxyRecursive && len(t.Proxies) == 0 {
			// nginx ignores it without proxies.
			t.ProxyRecursive = false
		}
		add(model.LookupSpec{Type: model.LookupGeo, Source: src, Geo: t}, v)
		c.noteOr(d, note)
	case "split_clients":
		if len(d.Args) != 2 || !mapVar.MatchString(d.Args[1]) {
			c.note(d, importer.Unsupported, "needs a source and a $variable")
			return
		}
		t := &model.SplitClients{}
		for _, e := range d.Block {
			v := ""
			if len(e.Args) > 0 {
				v = e.Args[0]
			}
			t.Buckets = append(t.Buckets, model.SplitBucket{Percent: e.Name, Value: v})
		}
		add(model.LookupSpec{Type: model.LookupSplit, Source: d.Args[0], Split: t}, d.Args[1])
		c.note(d, importer.Converted, "")
	}
}

// jsonSet converts json_set into a json lookup with the http block's
// json_max_depth.
func (c *converter) jsonSet(d *Directive, h *Directive) {
	if len(d.Args) != 3 || !mapVar.MatchString(d.Args[0]) || !mapVar.MatchString(d.Args[1]) {
		c.note(d, importer.Unsupported, "needs a $variable, a $source and a path")
		return
	}
	if _, err := model.ParseJSONPath(d.Args[2]); err != nil {
		c.note(d, importer.Unsupported, "path "+err.Error())
		return
	}
	j := &model.JSONPath{Path: d.Args[2]}
	for _, m := range h.Block {
		if m.Name == "json_max_depth" && len(m.Args) == 1 {
			j.MaxDepth, _ = strconv.Atoi(m.Args[0])
		}
	}
	c.addLookup(model.LookupSpec{Type: model.LookupJSON, Source: d.Args[1], JSON: j}, d.Args[0])
	c.note(d, importer.Converted, "")
}

func (c *converter) noteOr(d *Directive, note string) {
	if note != "" {
		c.note(d, importer.ConvertedWithNote, note)
	} else {
		c.note(d, importer.Converted, "")
	}
}

// upstream converts an upstream block. Servers are host:port or unix:/path.
// blockResolver is the resolver and resolver_timeout of an http or stream
// block, which its upstreams inherit; nil without a resolver.
func blockResolver(b *Directive) *model.Resolver {
	var r *model.Resolver
	timeout := ""
	for _, d := range b.Block {
		switch d.Name {
		case "resolver":
			r = resolver(d.Args)
		case "resolver_timeout":
			timeout = duration(firstArg(d.Args))
		}
	}
	if r != nil && r.Timeout == "" {
		r.Timeout = timeout
	}
	return r
}

// levelResolver is the resolver of a level after resolver or
// resolver_timeout d, starting from the enclosing level's r, which is not
// changed. A level's resolver keeps the timeout set at that level.
func levelResolver(r *model.Resolver, d *Directive) *model.Resolver {
	out := &model.Resolver{}
	if r != nil {
		*out = *r
	}
	if d.Name == "resolver_timeout" {
		out.Timeout = duration(firstArg(d.Args))
		return out
	}
	n := resolver(d.Args)
	n.Timeout = out.Timeout
	return n
}

// resolverNote is what of resolver's arguments is not carried over.
func resolverNote(a []string) string {
	for _, x := range a {
		if strings.HasPrefix(x, "status_zone=") {
			return "status_zone is not carried over"
		}
	}
	return ""
}

// resolver converts nginx resolver arguments: addresses, then valid=,
// ipv4= and ipv6=. status_zone= is not carried over.
func resolver(a []string) *model.Resolver {
	r := &model.Resolver{}
	for _, x := range a {
		k, v, ok := strings.Cut(x, "=")
		switch {
		case ok && k == "valid":
			r.Valid = duration(v)
		case ok && k == "ipv4":
			r.IPv4 = onOff(v)
		case ok && k == "ipv6":
			r.IPv6 = onOff(v)
		case ok:
		default:
			r.Servers = append(r.Servers, x)
		}
	}
	return r
}

func (c *converter) upstream(d *Directive, inherited *model.Resolver) {
	if len(d.Args) != 1 {
		c.note(d, importer.Unsupported, "needs a name")
		return
	}
	u := &model.Upstream{Meta: meta(model.UpstreamKind, c.name("upstreams", d.Args[0]))}
	sp := &u.Spec
	notes := []string{}
	for _, e := range d.Block {
		a := e.Args
		switch e.Name {
		case "server":
			if len(a) == 0 {
				c.note(e, importer.Unsupported, "needs an address")
				continue
			}
			t := model.Target{Address: hostPort(a[0], "80")}
			if strings.HasPrefix(a[0], "unix:") {
				t.Address = a[0]
			}
			for _, x := range a[1:] {
				k, v, _ := strings.Cut(x, "=")
				switch k {
				case "weight":
					t.Weight = atou(v)
				case "max_conns":
					t.MaxConns = atou(v)
				case "backup":
					t.Backup = true
				case "down":
					t.Down = true
				case "slow_start":
					t.SlowStart = duration(v)
				case "resolve":
					t.Resolve = true
				case "route":
					t.Route = v
				case "max_fails":
					n := atou(v)
					sp.PassiveHealth.MaxFails = &n
				case "fail_timeout":
					sp.PassiveHealth.FailTimeout = duration(v)
				default:
					notes = append(notes, "server parameter "+k+" ignored")
				}
			}
			sp.Targets = append(sp.Targets, t)
			c.note(e, importer.Converted, "")
		case "least_conn":
			sp.Balancing.Algorithm = model.LeastConn
			c.note(e, importer.Converted, "")
		case "least_time":
			// nginx takes one of header or last_byte in http and connect,
			// first_byte or last_byte in stream, then optionally inflight.
			sp.Balancing = model.Balancing{Algorithm: model.LeastTime, Metric: model.TimeMetric(firstArg(a))}
			if len(a) > 1 && a[1] == "inflight" {
				sp.Balancing.Inflight = true
			}
			c.note(e, importer.Converted, "")
		case "ip_hash":
			sp.Balancing.Algorithm = model.IPHash
			c.note(e, importer.Converted, "")
		case "hash":
			sp.Balancing = model.Balancing{Algorithm: model.Hash, Key: firstArg(a)}
			if len(a) > 1 && a[1] == "consistent" {
				sp.Balancing.Algorithm = model.HashConsistent
			}
			c.note(e, importer.Converted, "")
		case "random":
			sp.Balancing.Algorithm = model.Random
			if len(a) > 0 && a[0] == "two" {
				sp.Balancing.Algorithm = model.RandomTwo
			}
			c.note(e, importer.Converted, "")
		case "keepalive":
			sp.Keepalive.Idle = atou(firstArg(a))
			c.note(e, importer.Converted, "")
		case "keepalive_timeout":
			sp.Keepalive.Timeout = duration(firstArg(a))
			c.note(e, importer.Converted, "")
		case "keepalive_requests":
			sp.Keepalive.MaxRequests = atou(firstArg(a))
			c.note(e, importer.Converted, "")
		case "keepalive_time":
			sp.Keepalive.MaxAge = duration(firstArg(a))
			c.note(e, importer.Converted, "")
		case "queue":
			sp.Queue.Size = atou(firstArg(a))
			for _, x := range a[1:] {
				if v, ok := strings.CutPrefix(x, "timeout="); ok {
					sp.Queue.Timeout = duration(v)
				}
			}
			c.note(e, importer.Converted, "")
		case "zone":
			c.note(e, importer.Replaced, "upstream state is kept by the proxy")
		case "resolver":
			timeout := ""
			if sp.Resolver != nil {
				timeout = sp.Resolver.Timeout
			}
			sp.Resolver = resolver(a)
			sp.Resolver.Timeout = timeout
			c.noteOr(e, resolverNote(a))
		case "resolver_timeout":
			if sp.Resolver == nil {
				sp.Resolver = &model.Resolver{}
			}
			sp.Resolver.Timeout = duration(firstArg(a))
			c.note(e, importer.Converted, "")
		case "sticky":
			st, note := sticky(a)
			if st == nil {
				c.note(e, importer.Unsupported, note)
				continue
			}
			sp.Sticky = st
			c.noteOr(e, note)
		default:
			c.note(e, importer.Unsupported, "")
		}
	}
	// The upstream's own resolver, else the block's; its timeout falls
	// back to the block's (nginx 1.27.3).
	switch r := sp.Resolver; {
	case r == nil:
		sp.Resolver = inherited
	case len(r.Servers) == 0 && inherited != nil:
		t := r.Timeout
		cp := *inherited
		sp.Resolver = &cp
		sp.Resolver.Timeout = t
	case len(r.Servers) == 0:
		// resolver_timeout alone.
		sp.Resolver = nil
	case r.Timeout == "" && inherited != nil:
		r.Timeout = inherited.Timeout
	}
	if !slices.ContainsFunc(sp.Targets, func(t model.Target) bool { return t.Resolve }) {
		sp.Resolver = nil
	}
	c.upstreams[d.Args[0]] = u.ID
	c.cfg.Upstreams = append(c.cfg.Upstreams, u)
	if len(notes) > 0 {
		c.note(d, importer.ConvertedWithNote, strings.Join(notes, "; "))
	} else {
		c.note(d, importer.Converted, "")
	}
}

func firstArg(a []string) string {
	if len(a) == 0 {
		return ""
	}
	return a[0]
}

func sticky(a []string) (*model.Sticky, string) {
	if len(a) == 0 {
		return nil, "needs a method"
	}
	switch a[0] {
	case "cookie":
		if len(a) < 2 {
			return nil, "needs a cookie name"
		}
		st := &model.Sticky{Type: model.StickyCookie, Cookie: a[1]}
		for _, x := range a[2:] {
			k, v, _ := strings.Cut(x, "=")
			switch k {
			case "expires":
				if v != "max" {
					st.MaxAge = duration(v)
				}
			case "path":
				st.Path = v
			case "domain":
				st.Domain = v
			case "httponly":
				st.HTTPOnly = true
			case "secure":
				st.Secure = true
			case "samesite":
				st.SameSite = v
			}
		}
		return st, ""
	case "route":
		return &model.Sticky{Type: model.StickyRoute, Route: a[1:]}, ""
	case "learn":
		st := &model.Sticky{Type: model.StickyLearn}
		for _, x := range a[1:] {
			k, v, _ := strings.Cut(x, "=")
			switch k {
			case "create":
				st.Create = append(st.Create, v)
			case "lookup":
				st.Lookup = append(st.Lookup, v)
			case "zone":
				// zone=name:size; the zone is the upstream's own.
				_, st.Zone, _ = strings.Cut(v, ":")
			case "timeout":
				st.Timeout = duration(v)
			case "header":
				st.Header = true
			}
		}
		return st, ""
	}
	return nil, "sticky " + a[0] + " is not supported"
}

// hostPort adds the default port to an address without one.
func hostPort(addr, port string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if strings.Count(addr, ":") > 1 && !strings.HasPrefix(addr, "[") {
		return "[" + addr + "]:" + port
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port)
}

// limitNote reports a limit_*_status or _dry_run: it reaches the policies of
// the limits this level declares (or later, nested ones), not inherited ones.
func (c *converter) limitNote(d *Directive, s *scope, family string) {
	if s.set[family] {
		c.note(d, importer.Converted, "")
	} else {
		c.note(d, importer.ConvertedWithNote, "applies to "+family+" in this block and nested ones; repeat "+family+" here for the inherited limits")
	}
}

// upstreamDirective reads the settings an upstream module keeps apart,
// rest being the directive name without the module prefix. done is false
// for directives it does not handle; handled is what common returns.
// lowatNote explains send_lowat and *_send_lowat: nginx sets SO_SNDLOWAT only
// on FreeBSD and macOS and ignores it on Linux.
const lowatNote = "SO_SNDLOWAT is not set: Linux nginx ignores it too, and it does not change responses"

// socketBuffer returns cur with the size of a *socket_rcvbuf or
// *socket_sndbuf directive (named by its suffix) set, copying it so an
// enclosing level keeps its own.
func socketBuffer(cur *model.SocketBuffers, name, v string) *model.SocketBuffers {
	b := model.SocketBuffers{}
	if cur != nil {
		b = *cur
	}
	if strings.HasSuffix(name, "rcvbuf") {
		b.Rcvbuf = v
	} else {
		b.Sndbuf = v
	}
	return &b
}

func (c *converter) upstreamDirective(d *Directive, s *scope, m upstreamModule, rest string) (handled, done bool) {
	a := d.Args
	arg := func(i int) string {
		if i < len(a) {
			return a[i]
		}
		return ""
	}
	u := &s.up[m]
	family := modulePrefixes[m]
	gateway := m == modFastCGI || m == modUwsgi || m == modSCGI
	switch rest {
	case "connect_timeout":
		u.timeouts.Connect = duration(arg(0))
	case "send_timeout":
		u.timeouts.Send = duration(arg(0))
	case "read_timeout":
		u.timeouts.Read = duration(arg(0))
	case "next_upstream":
		u.nextUpstream = slices.Clone(a)
	case "next_upstream_tries":
		u.nextTries = atou(arg(0))
	case "next_upstream_timeout":
		u.nextTimeout = zeroOff(duration(arg(0)))
	case "send_lowat":
		if m != modProxy && m != modFastCGI && m != modTunnel {
			return false, true
		}
		c.note(d, importer.Replaced, lowatNote)
		return true, true
	case "socket_rcvbuf", "socket_sndbuf":
		u.socket = socketBuffer(u.socket, rest, arg(0))
	case "socket_keepalive":
		u.socketKeep = arg(0) == "on"
	case "gzip_flag":
		if m != modMemcached {
			return false, true
		}
		u.gzipFlag = atou(arg(0))
	case "pass_trailers":
		if m != modProxy {
			return false, true
		}
		u.passTrailers = arg(0) == "on"
	case "intercept_errors":
		if m == modMemcached {
			return false, true
		}
		u.intercept = arg(0) == "on"
	case "pass_header":
		if m == modMemcached {
			return false, true
		}
		u.passHeaders = append(slices.Clip(fresh(s, family+"pass_header", u.passHeaders)), arg(0))
	case "hide_header":
		if m == modMemcached {
			return false, true
		}
		u.hideHeaders = append(slices.Clip(fresh(s, family+"hide_header", u.hideHeaders)), arg(0))
	case "limit_rate":
		if m == modGrpc || m == modMemcached {
			return false, true
		}
		if arg(0) == "0" {
			u.limitRate = ""
		} else {
			u.limitRate = arg(0)
		}
	case "bind":
		switch {
		case len(a) > 2 || len(a) == 2 && a[1] != "transparent":
			c.note(d, importer.Unsupported, "takes an address and optionally transparent")
			return true, true
		case arg(0) == "off":
			u.bind, u.bindTransp = "", false
		default:
			u.bindTransp = len(a) == 2
			u.bind = arg(0)
		}
	case "buffering", "request_buffering", "ignore_client_abort", "force_ranges":
		if m != modProxy && !gateway {
			return false, true
		}
		switch rest {
		case "buffering":
			u.buffering.Response = onOff(arg(0))
		case "request_buffering":
			u.buffering.Request = onOff(arg(0))
		case "ignore_client_abort":
			u.buffering.IgnoreClientAbort = arg(0) == "on"
		case "force_ranges":
			u.buffering.ForceRanges = arg(0) == "on"
		}
	case "store", "store_access":
		if m != modProxy && !gateway {
			return false, true
		}
		if rest == "store_access" {
			acc, ok := davAccess(a)
			if !ok {
				c.note(d, importer.Unsupported, "could not read the permissions")
				return true, true
			}
			u.storeAccess = acc
			break
		}
		u.storeOn, u.storePath, u.storeDir = arg(0) == "on", "", d
		if arg(0) != "on" && arg(0) != "off" {
			u.storePath = arg(0)
		}
		if arg(0) != "off" {
			// As in nginx, a level's store turns off the inherited cache.
			u.cacheZone = ""
		}
	case "string":
		if m != modUwsgi {
			return false, true
		}
		u.uwsgiString = arg(0)
	case "catch_stderr":
		if m != modFastCGI {
			return false, true
		}
		u.catchStderr = append(slices.Clip(fresh(s, family+"catch_stderr", u.catchStderr)), arg(0))
	case "cache", "cache_key", "cache_valid", "cache_methods", "cache_min_uses", "cache_bypass", "no_cache",
		"cache_lock", "cache_lock_timeout", "cache_use_stale", "cache_background_update", "cache_revalidate",
		"cache_convert_head", "ignore_headers":
		if m == modGrpc && rest == "ignore_headers" {
			// grpc has no cache, and proxelo acts on no X-Accel-* header a
			// grpc response could carry.
			c.note(d, importer.Replaced, "X-Accel-Redirect, X-Accel-Limit-Rate and X-Accel-Charset are always ignored")
			return true, true
		}
		if m != modProxy && !gateway || rest == "cache_convert_head" && m != modProxy {
			return false, true
		}
		c.cacheDirective(d, u, rest)
		return true, true
	case "keep_conn", "pass_request_body":
		if !gateway {
			return false, false
		}
		if arg(0) != map[string]string{"keep_conn": "off", "pass_request_body": "on"}[rest] {
			c.note(d, importer.Unsupported, "only the default, "+map[string]string{"keep_conn": "off", "pass_request_body": "on"}[rest])
			return true, true
		}
		c.note(d, importer.Replaced, "the default")
		return true, true
	case "ssl_server_name", "ssl_name", "ssl_verify", "ssl_verify_depth", "ssl_trusted_certificate", "ssl_crl",
		"ssl_protocols", "ssl_ciphers", "ssl_session_reuse", "ssl_certificate", "ssl_certificate_key",
		"ssl_password_file", "ssl_conf_command", "ssl_certificate_cache":
		if m != modProxy && m != modGrpc && m != modUwsgi {
			return false, true
		}
		c.upstreamSSL(d, s, family, rest, &u.ssl)
		return true, true
	case "cache_lock_age", "cache_max_range_offset":
		if m != modProxy && !gateway {
			return false, true
		}
		c.note(d, importer.Replaced, "the lock lasts as long as the request that holds it; ranges are served from whole entries")
		return true, true
	default:
		return false, false
	}
	c.note(d, importer.Converted, "")
	return true, true
}

// validReferers converts nginx valid_referers. server_names stands for the
// server's names: plain and wildcard ones as hosts, regex ones (~) as host
// patterns. Several valid_referers in one block add up, as in nginx.
// secureLink reads secure_link, secure_link_md5 and secure_link_secret. As in
// nginx, a level's secret replaces the inherited link and md5, and a level's
// link or md5 drops the inherited secret and keeps the other of the pair.
func (c *converter) secureLink(d *Directive, s *scope) {
	l := s.secureLink
	arg := firstArg(d.Args)
	switch d.Name {
	case "secure_link_secret":
		l = model.SecureLink{Secret: arg}
	case "secure_link":
		l.Secret, l.Link = "", arg
	case "secure_link_md5":
		l.Secret, l.MD5 = "", arg
	}
	s.secureLink = l
	s.http.SecureLink = &l
	c.note(d, importer.Converted, "")
}

// browser converts the browser module's directives; within a level they
// add up. Compile merges a level's groups over the enclosing ones.
// imageFilter reads image_filter. A level that has one starts its mode,
// sizes and angle afresh (nginx merges them as one); rotate after resize
// or crop at the same level keeps that mode and rotates too.
func (c *converter) imageFilter(d *Directive, s *scope) {
	a := d.Args
	if !(len(a) == 1 && (a[0] == "off" || a[0] == "test" || a[0] == "size") || len(a) == 2 && a[0] == "rotate" || len(a) == 3 && (a[0] == "resize" || a[0] == "crop")) {
		c.note(d, importer.Unsupported, "takes off, test, size, rotate with an angle, or resize or crop with a width and height")
		return
	}
	// The first image_filter of a level replaces the inherited one.
	if !s.imageSet {
		s.imageSet = true
		s.image.Mode, s.image.Width, s.image.Height, s.image.Angle = "", "", "", ""
	}
	switch {
	case len(a) == 1:
		s.image.Mode = model.ImageMode(a[0])
	case len(a) == 2:
		if s.image.Mode != model.ImageResize && s.image.Mode != model.ImageCrop {
			s.image.Mode = model.ImageRotate
		}
		s.image.Angle = a[1]
	default:
		s.image.Mode = model.ImageMode(a[0])
		s.image.Width, s.image.Height = a[1], a[2]
	}
	c.note(d, importer.Converted, "")
}

func (c *converter) browser(d *Directive, s *scope) {
	b := &model.Browsers{}
	if s.http.Browsers != nil {
		cp := *s.http.Browsers
		b = &cp
	}
	switch d.Name {
	case "modern_browser":
		switch {
		case len(d.Args) == 1 && d.Args[0] == "unlisted":
			b.ModernUnlisted = true
		case len(d.Args) == 2:
			name := strings.ToLower(d.Args[0])
			if v, ok := model.BrowserVersion(d.Args[1]); !ok || v > math.MaxUint32 || !slices.Contains(model.BrowserNames, name) {
				c.note(d, importer.Unsupported, "needs a known browser and a version")
				return
			}
			b.Modern = append(slices.Clip(b.Modern), model.ModernBrowser{Name: name, Version: d.Args[1]})
		default:
			c.note(d, importer.Unsupported, "needs a browser and a version, or unlisted")
			return
		}
	case "ancient_browser":
		for _, a := range d.Args {
			if a == "netscape4" {
				b.Netscape4 = true
			} else {
				b.Ancient = append(slices.Clip(b.Ancient), a)
			}
		}
	case "modern_browser_value":
		v := firstArg(d.Args)
		b.ModernValue = &v
	case "ancient_browser_value":
		v := firstArg(d.Args)
		b.AncientValue = &v
	}
	s.http.Browsers = b
	c.note(d, importer.Converted, "")
}

func (c *converter) validReferers(d *Directive, s *scope) *model.Referers {
	// Several in one block add up; the first replaces an inherited list.
	r := &model.Referers{}
	if s.http.ValidReferers != nil && s.set["valid_referers"] {
		cp := *s.http.ValidReferers
		r = &cp
	}
	s.set["valid_referers"] = true
	for _, a := range d.Args {
		switch {
		case a == "none":
			r.None = true
		case a == "blocked":
			r.Blocked = true
		case a == "server_names":
			for _, n := range s.serverNames {
				switch {
				case n == "" || n == "_":
				case strings.HasPrefix(n, "~"):
					r.HostRegex = append(r.HostRegex, n[1:])
				default:
					r.Hosts = append(r.Hosts, n)
				}
			}
		case strings.HasPrefix(a, "~"):
			r.Regex = append(r.Regex, a[1:])
		default:
			r.Hosts = append(r.Hosts, a)
		}
	}
	c.note(d, importer.Converted, "")
	return r
}
