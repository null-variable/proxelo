package nginx

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	snapshotv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/snapshot/v1"
	"github.com/null-variable/proxelo/internal/importer"

	"github.com/null-variable/proxelo/internal/compile"
	"github.com/null-variable/proxelo/internal/model"
)

func convert(t *testing.T, files Files) (model.Config, importer.Report) {
	t.Helper()
	tree, err := Parse(files, "/etc/nginx/nginx.conf")
	if err != nil {
		t.Fatal(err)
	}
	cfg, rep := Convert(tree, files)
	for _, k := range model.Kinds {
		for _, r := range cfg.Of(k) {
			if es := model.Validate(r); es != nil {
				t.Errorf("%s %s: %v", k.Plural, r.Common().Name, es)
			}
		}
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
	return cfg, rep
}

func TestLexEscapes(t *testing.T) {
	toks, err := lex("f", `return 200 "a\n\"b\"" ~\.php$;`)
	if err != nil {
		t.Fatal(err)
	}
	if got := toks[2].text; got != "a\n\"b\"" {
		t.Errorf("quoted: %q", got)
	}
	if got := toks[3].text; got != `~\.php$` {
		t.Errorf("bare: %q", got)
	}
}

func TestIncludeAndInheritance(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    proxy_set_header X-A a;
    include conf.d/*.conf;
}`,
		"/etc/nginx/conf.d/a.conf": `upstream app { server 127.0.0.1:8080; }
server {
    listen 80;
    server_name example.com;
    location / { proxy_pass http://app; }
    location /b/ {
        proxy_set_header X-B b;
        proxy_pass http://app;
    }
}`,
	})
	if len(cfg.Sites) != 1 || len(cfg.Routes) != 2 || len(cfg.Upstreams) != 1 {
		t.Fatalf("sites %d routes %d upstreams %d", len(cfg.Sites), len(cfg.Routes), len(cfg.Upstreams))
	}
	if rep.Counts[importer.Unsupported] != 0 {
		t.Errorf("unsupported: %+v", rep.Entries)
	}
	// proxy_set_header in /b/ drops the inherited X-A, as in nginx.
	var b *model.Route
	for _, r := range cfg.Routes {
		if r.Spec.Match.Path.Value == "/b/" {
			b = r
		}
	}
	if b == nil || len(b.Spec.Policies) == 0 {
		t.Fatal("/b/ has no headers policy")
	}
	for _, p := range cfg.Policies {
		if p.ID == b.Spec.Policies[0] {
			set := p.Spec.Headers.Request.Set
			if _, ok := set["X-A"]; ok || set["X-B"] != "b" {
				t.Errorf("headers: %v", set)
			}
		}
	}
}

func TestStreamPreread(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
stream {
    upstream a { server 127.0.0.1:1; }
    upstream b { server 127.0.0.1:2; }
    map $ssl_preread_server_name $up {
        a.example.com a;
        default b;
    }
    server { listen 443; ssl_preread on; proxy_pass $up; }
}`})
	if len(cfg.Streams) != 1 {
		t.Fatalf("streams %d", len(cfg.Streams))
	}
	s := cfg.Streams[0].Spec
	if !s.SSLPreread || len(s.Routes) != 2 || len(s.Routes[0].ServerNames) != 1 || len(s.Routes[1].ServerNames) != 0 {
		t.Errorf("stream: %+v", s)
	}
}

func TestLoadModule(t *testing.T) {
	_, rep := convert(t, Files{"/etc/nginx/nginx.conf": "load_module modules/x.so;\nload_module /usr/lib/nginx/modules/ngx_http_xslt_filter_module.so;\nload_module modules/ngx_http_geoip_module.so;\nevents {}\n"})
	// A third-party module is not loaded; the packaged ones the proxy
	// implements are built in.
	if rep.Counts[importer.Unsupported] != 1 || rep.Entries[0].Line != 1 || rep.Entries[1].Class != importer.Replaced || rep.Entries[2].Class != importer.Replaced {
		t.Errorf("report: %+v", rep)
	}
}

// A single nginx.conf, without nginx -T's headers, is the main file; what
// it includes is reported missing.
func TestLoadSingleFile(t *testing.T) {
	files, main, err := Load([]byte("include /etc/nginx/mime.types;\nevents {}\n"))
	if err != nil || main != "/etc/nginx/nginx.conf" || len(files) != 1 {
		t.Fatalf("%v %q %q", err, main, files)
	}
	if _, err := Parse(files, main); err != nil {
		t.Fatal(err)
	}
}

// Settings a common Kubernetes edge nginx.conf puts at the http level: http2
// and http3 for every server, brotli and zstd beside gzip, headers-more, a
// map a named fallback overwrites with set, and a resolver by name.
func TestHTTPLevelEdgeSettings(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    more_clear_headers Server X-Powered-By Date;
    resolver kube-dns.kube-system.svc.cluster.local valid=30s;
    http2 on;
    http3 on;
    gzip on; gzip_min_length 1; gzip_types text/css;
    brotli on; brotli_comp_level 6; brotli_min_length 1; brotli_types text/css;
    zstd on; zstd_comp_level 3; zstd_types text/plain;
    map $host $upstream_host { default $host; }
    map $host $sub { ~^(?<s>.+)\.old\.example$ $s.new.example; }
    proxy_set_header Host $upstream_host;
    server {
        listen 443 ssl; listen 443 quic reuseport;
        ssl_certificate /c.pem; ssl_certificate_key /k.pem;
        location / {
            set $gw gw.svc.cluster.local;
            proxy_pass http://$gw:80;
        }
        location @fallback {
            set $upstream_host example.com;
            more_set_headers 'Cache-Control: no-store';
            proxy_pass http://gw.svc.cluster.local:80;
        }
    }
}`})
	for _, e := range rep.Entries {
		if e.Class == importer.Unsupported {
			t.Errorf("unsupported: %+v", e)
		}
	}
	l := cfg.Listeners[0]
	if !l.Spec.HTTP2 || !l.Spec.HTTP3 {
		t.Errorf("listener = %+v", l.Spec)
	}
	var comp *model.CompressionPolicy
	var more []*model.HeadersPolicy
	for _, p := range cfg.Policies {
		switch {
		case p.Spec.Compression != nil:
			comp = p.Spec.Compression
		case strings.HasPrefix(p.Name, "more-headers"):
			more = append(more, p.Spec.Headers)
		}
	}
	if comp == nil || !slices.Equal(comp.Encodings, []string{"zstd", "br", "gzip"}) ||
		comp.BrotliLevel == nil || *comp.BrotliLevel != 6 || comp.ZstdLevel != 3 || comp.MinLength != "1" {
		t.Errorf("compression = %+v", comp)
	}
	if len(more) != 2 || !slices.Equal(more[0].Response.Remove, []string{"Server", "X-Powered-By"}) ||
		more[1].Response.Set["Cache-Control"] != "no-store" || !more[1].Response.Always {
		t.Errorf("more headers = %+v", more)
	}
	// Date is always sent, and the report says so. zstd_types differing from gzip_types is noted.
	notes := map[string]string{}
	for _, e := range rep.Entries {
		if e.Class == importer.ConvertedWithNote {
			notes[e.Directive] = e.Note
		}
	}
	if !strings.Contains(notes["more_clear_headers"], "Date") || !strings.Contains(notes["zstd_types"], "gzip_types") {
		t.Errorf("notes = %v", notes)
	}
	if u := cfg.Upstreams[0].Spec.Resolver; u == nil || u.Servers[0] != "kube-dns.kube-system.svc.cluster.local" {
		t.Errorf("resolver = %+v", u)
	}
}

func TestSplitDump(t *testing.T) {
	files, main, err := Load([]byte("# configuration file /etc/nginx/nginx.conf:\nevents {}\n\n# configuration file /etc/nginx/x.conf:\nserver {}\n"))
	if err != nil || main != "/etc/nginx/nginx.conf" || files["/etc/nginx/x.conf"] != "server {}\n" {
		t.Errorf("%v %q %q", err, main, files)
	}
}

func TestProxyCache(t *testing.T) {
	cfg, _ := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    proxy_cache_path /var/cache/nginx levels=1:2 keys_zone=micro:10m max_size=1g inactive=1h;
    upstream app { server 127.0.0.1:8080; }
    server {
        listen 80;
        proxy_cache micro;
        proxy_cache_valid 200 302 1s;
        proxy_cache_valid any 1m;
        proxy_cache_lock on;
        proxy_cache_use_stale updating error;
        proxy_cache_background_update on;
        proxy_cache_bypass $http_pragma $arg_nocache;
        location / { proxy_pass http://app; }
        location /live/ {
            proxy_cache off;
            proxy_pass http://app;
        }
    }
}`,
	})
	// The server's cache goes to the routes that proxy; /live/ has none.
	var cache *model.CachePolicy
	for _, p := range cfg.Policies {
		if c := p.Spec.Cache; c != nil {
			if c.Enabled != nil || cache != nil {
				t.Fatalf("policies: %+v", cfg.Policies)
			}
			cache = c
		}
	}
	if cache == nil {
		t.Fatalf("policies: %+v", cfg.Policies)
	}
	if cache.Path != "/var/cache/nginx" || cache.MaxSize != "1g" || cache.Inactive != "1h" || cache.MaxEntries != 81920 ||
		len(cache.Valid) != 2 || cache.Valid[0].Time != "1s" || !cache.Lock || !cache.BackgroundUpdate {
		t.Errorf("cache: %+v", cache)
	}
	if want := []string{"$http_pragma", "$arg_nocache"}; !slices.Equal(cache.BypassWhen, want) {
		t.Errorf("bypassWhen: %q", cache.BypassWhen)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	cached := 0
	for _, r := range snap.GetSites()[0].GetRoutes() {
		if r.GetCache() != nil {
			cached++
		}
	}
	if cached != 1 || len(snap.GetCacheZones()) != 1 {
		t.Errorf("cached routes %d, zones %v", cached, snap.GetCacheZones())
	}
}

func TestListenQuic(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    server { listen 443 ssl; listen 443 quic reuseport; server_name a.example.com; }
    server { listen 8443 quic; http3 off; server_name b.example.com; }
}`})
	got := map[string]bool{}
	for _, l := range cfg.Listeners {
		got[l.Spec.Address] = l.Spec.HTTP3
		if l.Spec.TLS == nil {
			t.Errorf("%s: no tls", l.Spec.Address)
		}
	}
	if !got["0.0.0.0:443"] || got["0.0.0.0:8443"] {
		t.Errorf("http3: %v", got)
	}
}

func TestServerNameUnderscoreAndEmpty(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    server { listen 80 default_server; server_name _; }
    server { listen 80; server_name "" a.example.com; }
}`})
	got := map[string][]model.HostMatch{}
	for _, s := range cfg.Sites {
		got[s.Name] = s.Spec.Hostnames
	}
	want := map[string][]model.HostMatch{
		"default":   {{Type: model.HostExact, Value: "_"}},
		"default-2": {{Type: model.HostExact, Value: ""}, {Type: model.HostExact, Value: "a.example.com"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("hostnames = %v", got)
	}
}

// TestQuicSettingsAfterTCP: the quic listen need not come first, nor its
// server be the default of the TCP socket.
func TestQuicSettingsAfterTCP(t *testing.T) {
	const quic = "http3_hq on; quic_retry on; quic_gso on;"
	all := model.QUIC{HQ: true, Retry: true, GSO: true}
	for name, tc := range map[string]struct {
		conf string
		want *model.QUIC
	}{
		"ssl listen first": {`server { listen 443 ssl; listen 443 quic reuseport; server_name a.test; ` + quic + ` }`, &all},
		"another default server": {`server { listen 443 ssl default_server; server_name _; ssl_reject_handshake on; }
			server { listen 443 ssl; listen 443 quic reuseport; server_name a.test; ` + quic + ` }`, &all},
		"http level": {quic + ` server { listen 443 ssl; server_name z.test; }
			server { listen 443 quic reuseport; server_name a.test; }`, &all},
		"first quic server wins": {`server { listen 443 quic reuseport; server_name a.test; }
			server { listen 443 quic; server_name b.test; ` + quic + ` }`, nil},
		"default quic server wins": {`server { listen 443 quic reuseport; server_name a.test; quic_retry on; }
			server { listen 443 quic default_server; server_name b.test; ` + quic + ` }`, &all},
	} {
		cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": "events {}\nhttp { " + tc.conf + " }"})
		if len(cfg.Listeners) != 1 {
			t.Fatalf("%s: %d listeners", name, len(cfg.Listeners))
		}
		l := cfg.Listeners[0].Spec
		if !l.HTTP3 || !l.ReusePort {
			t.Errorf("%s: http3 %v reusePort %v", name, l.HTTP3, l.ReusePort)
		}
		if (l.QUIC == nil) != (tc.want == nil) || l.QUIC != nil && *l.QUIC != *tc.want {
			t.Errorf("%s: quic = %+v", name, l.QUIC)
		}
	}
}

func TestQuicSettings(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    server {
        listen 443 quic; listen 443 ssl; listen 8080; server_name a.example.com;
        http3_hq on; quic_retry on; quic_gso on;
        http3_stream_buffer_size 10k; quic_host_key /etc/nginx/hk;
    }
    server { listen 8443 quic; quic_host_key /etc/nginx/none; http3_stream_buffer_size 0; }
    server { listen 9443 quic; quic_host_key /etc/nginx/empty; }
}`, "/etc/nginx/hk": "key\x00bytes", "/etc/nginx/empty": ""})
	got := map[string]*model.QUIC{}
	for _, l := range cfg.Listeners {
		got[l.Spec.Address] = l.Spec.QUIC
	}
	want := model.QUIC{HQ: true, Retry: true, GSO: true, StreamBufferSize: "10k", HostKey: "a2V5AGJ5dGVz"}
	if q := got["0.0.0.0:443"]; q == nil || *q != want {
		t.Errorf("443 = %+v", q)
	}
	if q := got["0.0.0.0:8080"]; q != nil {
		t.Errorf("8080 = %+v", q)
	}
	if q := got["0.0.0.0:8443"]; q != nil && *q != (model.QUIC{}) {
		t.Errorf("8443 = %+v", q)
	}
	type at struct {
		line int
		d    string
	}
	classes := map[at]importer.Class{}
	for _, e := range rep.Entries {
		classes[at{e.Line, e.Directive}] = e.Class
	}
	for k, c := range map[at]importer.Class{
		{6, "quic_host_key"}: importer.Converted, {6, "http3_stream_buffer_size"}: importer.Converted,
		{8, "quic_host_key"}: importer.ConvertedWithNote, {8, "http3_stream_buffer_size"}: importer.Unsupported,
		{9, "quic_host_key"}: importer.Unsupported,
	} {
		if classes[k] != c {
			t.Errorf("%v: %s, want %s", k, classes[k], c)
		}
	}
}

func TestAuthJWTAndOIDC(t *testing.T) {
	cfg, _ := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    oidc_provider idp {
        issuer https://login.example.com/realms/a;
        client_id app;
        client_secret s3cret;
        logout_uri /logout;
    }
    server {
        listen 80;
        server_name example.com;
        location /api/ {
            auth_jwt "api" token=$cookie_auth;
            auth_jwt_key_file /etc/nginx/keys.json;
            auth_jwt_leeway 30;
            return 200;
        }
        location /app/ {
            auth_oidc idp;
            return 200;
        }
    }
}`,
		"/etc/nginx/keys.json": `{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}`,
	})
	var jwt, oidc *model.Policy
	for _, p := range cfg.Policies {
		switch p.Spec.Type {
		case model.PolicyJWT:
			jwt = p
		case model.PolicyOIDC:
			oidc = p
		}
	}
	if jwt == nil || jwt.Spec.JWT.Realm != "api" || jwt.Spec.JWT.Token != "$cookie_auth" || jwt.Spec.JWT.Leeway != "30s" || jwt.Spec.JWT.JWKS == "" {
		t.Errorf("jwt: %+v", jwt)
	}
	if oidc == nil || oidc.Spec.OIDC.Issuer != "https://login.example.com/realms/a" || oidc.Spec.OIDC.ClientSecret != "s3cret" || oidc.Spec.OIDC.LogoutURI != "/logout" {
		t.Errorf("oidc: %+v", oidc)
	}
}

func TestStaticHandlers(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    autoindex_exact_size off;
    server {
        listen 80;
        root /srv;
        location /files/ { autoindex on; autoindex_format json; autoindex_localtime on; }
        location /pick/ { random_index on; }
        location /up/ { dav_methods PUT DELETE; create_full_put_path on; dav_access user:rw group:r; min_delete_depth 2; }
        location /video/ { flv; }
        location /off/ { autoindex off; dav_methods off; }
    }
}`})
	by := map[string]*model.StaticAction{}
	for _, r := range cfg.Routes {
		if r.Spec.Action.Static != nil {
			by[r.Spec.Match.Path.Value] = r.Spec.Action.Static
		}
	}
	if a := by["/files/"].Autoindex; a == nil || a.Format != model.AutoindexJSON || !a.LocalTime || !a.ApproximateSize {
		t.Errorf("autoindex: %+v", a)
	}
	if !by["/pick/"].RandomIndex || !by["/video/"].FLV {
		t.Errorf("random_index or flv: %+v %+v", by["/pick/"], by["/video/"])
	}
	d := by["/up/"].DAV
	if d == nil || !slices.Equal(d.Methods, []string{"put", "delete"}) || !d.CreateFullPutPath || d.Access != "0640" || d.MinDeleteDepth != 2 {
		t.Errorf("dav: %+v", d)
	}
	if o := by["/off/"]; o.Autoindex != nil || o.DAV != nil {
		t.Errorf("off: %+v", o)
	}
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Directive, "autoindex") || strings.HasPrefix(e.Directive, "dav_") || e.Directive == "flv" || e.Directive == "random_index" {
			if e.Class != importer.Converted {
				t.Errorf("%s: %s", e.Directive, e.Class)
			}
		}
	}
}

func TestSubrequestFilters(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    ssi on;
    ssi_types text/plain TEXT/HTML;
    server {
        listen 80;
        root /srv;
        add_after_body /footer.html;
        location /plain/ { ssi off; add_after_body ""; }
        location /quiet/ { ssi_silent_errors on; ssi_value_length 1024; ssi_min_file_chunk 2k; }
        location /api/ { mirror /copy; mirror /copy2; mirror_request_body off; }
        location /copy { internal; }
    }
}`})
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	site := snap.GetSites()[0]
	if f := site.GetFilters(); !slices.Equal(f.GetSsi().GetTypes(), []string{"text/plain"}) || f.GetAddition().GetAfter() != "/footer.html" {
		t.Errorf("site filters: %v", f)
	}
	by := map[string]*snapshotv1.Route{}
	for _, r := range site.GetRoutes() {
		by[r.GetPath().GetValue()] = r
	}
	if f := by["/plain/"].GetFilters(); f != nil {
		t.Errorf("plain: %v", f)
	}
	if s := by["/quiet/"].GetFilters().GetSsi(); !s.GetSilentErrors() || s.GetValueLength() != 1024 || by["/quiet/"].GetFilters().GetAddition() == nil {
		t.Errorf("quiet: %v", by["/quiet/"].GetFilters())
	}
	if m := by["/api/"].GetMirror(); !slices.Equal(m.GetUris(), []string{"/copy", "/copy2"}) || m.GetRequestBody() {
		t.Errorf("mirror: %v", m)
	}
	if !by["/copy"].GetInternal() || by["/api/"].GetInternal() || by["/copy"].GetMirror() != nil {
		t.Errorf("internal: %v %v", by["/copy"], by["/api/"])
	}
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Directive, "ssi") || strings.HasPrefix(e.Directive, "mirror") || e.Directive == "add_after_body" || e.Directive == "internal" {
			if e.Class != importer.Converted && e.Directive != "ssi_min_file_chunk" {
				t.Errorf("%s: %s", e.Directive, e.Class)
			}
		}
	}
}

func TestSubAndUseridFilters(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    sub_filter_types text/css;
    userid on;
    userid_name vid;
    userid_expires 365d;
    userid_flags secure samesite=lax;
    server {
        listen 80;
        root /srv;
        sub_filter 'http://old' 'https://$host';
        sub_filter_once off;
        location /one/ { sub_filter a b; userid_domain none; userid_mark A; }
        location /plain/ { userid off; }
        location /forever/ { userid_expires max; userid_service 7; }
    }
}`})
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	site := snap.GetSites()[0]
	f := site.GetFilters()
	if s := f.GetSub(); len(s.GetPairs()) != 1 || s.GetPairs()[0].GetReplacement() != "https://$host" || !s.GetAll() || !slices.Equal(s.GetTypes(), []string{"text/css"}) {
		t.Errorf("site sub: %v", s)
	}
	if u := f.GetUserid(); u.GetMode() != snapshotv1.Userid_MODE_ON || u.GetName() != "vid" || u.GetExpiresS() != 365*86400 || !u.GetSecure() || u.GetSameSite() != "lax" {
		t.Errorf("site userid: %v", u)
	}
	by := map[string]*snapshotv1.Filters{}
	for _, r := range site.GetRoutes() {
		by[r.GetPath().GetValue()] = r.GetFilters()
	}
	// sub_filter pairs are an array directive: the location's replace the server's.
	if p := by["/one/"].GetSub().GetPairs(); len(p) != 1 || p[0].GetMatch() != "a" || by["/one/"].GetUserid().GetMark() != "A" {
		t.Errorf("one: %v", by["/one/"])
	}
	if by["/plain/"].GetUserid() != nil || by["/plain/"].GetSub() == nil {
		t.Errorf("plain: %v", by["/plain/"])
	}
	if u := by["/forever/"].GetUserid(); !u.GetExpiresMax() || u.GetService() != 7 || u.GetName() != "vid" {
		t.Errorf("forever: %v", u)
	}
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Directive, "sub_filter") || strings.HasPrefix(e.Directive, "userid") {
			if e.Class != importer.Converted {
				t.Errorf("%s: %s", e.Directive, e.Class)
			}
		}
	}
}

func TestCharsetFilter(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    charset_map koi8-r windows-1251 {
        C1 E1;
        41 61;
    }
    charset_map windows-1251 utf-8 {
        C0 D090;
        E0 D0B0;
    }
    server {
        listen 80;
        root /srv;
        charset utf-8;
        location /koi/ { charset windows-1251; source_charset koi8-r; charset_types text/css; }
        location /win/ { source_charset windows-1251; override_charset on; }
        location /off/ { charset off; }
        location /html/ { charset_types text/html; }
    }
}`})
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	site := snap.GetSites()[0]
	if c := site.GetFilters().GetCharset(); c.GetCharset() != "utf-8" || c.GetRecode() != nil || len(c.GetTypes()) != 6 {
		t.Errorf("site: %v", c)
	}
	by := map[string]*snapshotv1.Charset{}
	for _, r := range site.GetRoutes() {
		by[r.GetPath().GetValue()] = r.GetFilters().GetCharset()
	}
	if k := by["/koi/"]; k.GetTable()[0xC1] != 0xE1 || k.GetTable()[0xC2] != '?' || k.GetTable()['A'] != 'a' || k.GetTable()['B'] != 'B' || !slices.Equal(k.GetTypes(), []string{"text/html", "text/css"}) {
		t.Errorf("koi: %v", k)
	}
	if w := by["/win/"]; w.GetToUtf8().GetCodePoints()[0xC0] != 0x410 || w.GetToUtf8().GetCodePoints()[0xE0] != 0x430 || !w.GetOverride() {
		t.Errorf("win: %v", w)
	}
	if by["/off/"] != nil || !slices.Equal(by["/html/"].GetTypes(), []string{"text/html"}) {
		t.Errorf("off or html: %v %v", by["/off/"], by["/html/"])
	}
	for _, e := range rep.Entries {
		if strings.Contains(e.Directive, "charset") && e.Class != importer.Converted {
			t.Errorf("%s: %s", e.Directive, e.Class)
		}
	}
}

func TestProxyEdits(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 127.0.0.1:9000; }
    proxy_cookie_path /app/ /;
    proxy_intercept_errors on;
    server {
        listen 80;
        location /plain/ { proxy_pass http://app; }
        location /uri/ { proxy_pass http://app/inner/; }
        location /rules/ {
            proxy_redirect default;
            proxy_redirect ~*^http://(.*)\.internal/ http://$1.example.com/;
            proxy_cookie_domain ~\.internal$ example.com;
            proxy_cookie_flags ~ secure samesite=strict;
            proxy_pass http://app;
        }
        location /off/ { proxy_redirect off; proxy_cookie_path off; proxy_intercept_errors off; proxy_pass http://app; }
    }
}`})
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Directive, "proxy_redirect") || strings.HasPrefix(e.Directive, "proxy_cookie") || strings.HasPrefix(e.Directive, "proxy_intercept") {
			if e.Class != importer.Converted {
				t.Errorf("%s: %s %s", e.Directive, e.Class, e.Note)
			}
		}
	}
	by := map[string]*model.ProxyAction{}
	for _, r := range cfg.Routes {
		by[r.Spec.Match.Path.Value] = r.Spec.Action.Proxy
	}
	if p := by["/plain/"]; p.Redirects == nil || len(p.Redirects.Rules) != 1 || p.Redirects.Rules[0].Pattern != "http://app/" || p.Redirects.Rules[0].Replacement != "/" || !p.InterceptErrors {
		t.Errorf("plain: %+v", p.Redirects)
	}
	if p := by["/plain/"]; p.Cookies == nil || p.Cookies.Paths[0].Pattern != "/app/" {
		t.Errorf("plain cookies: %+v", p.Cookies)
	}
	if r := by["/uri/"].Redirects; r.Rules[0].Pattern != "http://app/inner/" || r.Rules[0].Replacement != "/uri/" {
		t.Errorf("uri: %+v", r)
	}
	r := by["/rules/"].Redirects
	if len(r.Rules) != 2 || r.Rules[1].Match != model.RewriteRegexCI || r.Rules[1].Pattern != `^http://(.*)\.internal/` {
		t.Errorf("rules: %+v", r)
	}
	c := by["/rules/"].Cookies
	if c.Domains[0].Match != model.RewriteRegex || c.Flags[0].Cookie != "" || !c.Flags[0].Regex || len(c.Paths) != 1 {
		t.Errorf("rules cookies: %+v", c)
	}
	if p := by["/off/"]; !p.Redirects.Off || p.Cookies != nil || p.InterceptErrors {
		t.Errorf("off: %+v %+v %v", p.Redirects, p.Cookies, p.InterceptErrors)
	}
	if _, err := compile.Compile(cfg, 1); err == nil {
		t.Log("compiled")
	} else {
		t.Error(err)
	}
}

func TestProxyRequestEdits(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 127.0.0.1:9000; }
    proxy_pass_header Server;
    proxy_bind 10.0.0.1;
    server {
        listen 80;
        proxy_limit_rate 100k;
        location /plain/ { proxy_pass http://app; }
        location /req/ {
            proxy_pass_header X-Accel-Redirect;
            proxy_method $arg_m;
            proxy_set_body "a=$arg_a";
            proxy_pass_request_headers off;
            proxy_pass_request_body off;
            proxy_bind off;
            proxy_limit_rate 0;
            proxy_pass http://app;
        }
        location /cgi/ { fastcgi_pass app; fastcgi_bind $arg_ip; fastcgi_limit_rate 1m; }
        location /mc/ { memcached_pass app; memcached_bind 10.0.0.2; }
        location /grpc/ { grpc_pass grpc://app; grpc_pass_header X-Accel-Buffering; grpc_bind 10.0.0.3; }
        location /tr/ { proxy_bind $remote_addr opaque; proxy_pass http://app; }
    }
}`})
	// By directive and line.
	class := map[string]importer.Class{}
	for _, e := range rep.Entries {
		class[fmt.Sprintf("%s:%d", e.Directive, e.Line)] = e.Class
	}
	for d, want := range map[string]importer.Class{
		"proxy_pass_header:4":           importer.Converted,
		"proxy_method:12":               importer.Converted,
		"proxy_pass_request_headers:14": importer.Converted,
		"fastcgi_bind:20":               importer.Converted,
		"proxy_bind:23":                 importer.Unsupported,
	} {
		if class[d] != want {
			t.Errorf("%s: %s, want %s", d, class[d], want)
		}
	}
	act := map[string]*model.Action{}
	for _, r := range cfg.Routes {
		act[r.Spec.Match.Path.Value] = &r.Spec.Action
	}
	if p := act["/plain/"].Proxy; !slices.Equal(p.PassHeaders, []string{"Server"}) || p.Bind != "10.0.0.1" || p.LimitRate != "100k" || p.Request != nil {
		t.Errorf("plain: %+v", p)
	}
	p := act["/req/"].Proxy
	want := model.UpstreamRequest{Method: "$arg_m", NoHeaders: true, NoBody: true}
	if p.Request == nil || p.Request.Body == nil || *p.Request.Body != "a=$arg_a" {
		t.Fatalf("req: %+v", p.Request)
	}
	if got := *p.Request; got.Method != want.Method || got.NoHeaders != want.NoHeaders || got.NoBody != want.NoBody {
		t.Errorf("req: %+v", got)
	}
	// The level's first pass_header drops the inherited list.
	if !slices.Equal(p.PassHeaders, []string{"X-Accel-Redirect"}) || p.Bind != "" || p.LimitRate != "" {
		t.Errorf("req: %+v", p)
	}
	if g := act["/cgi/"].Gateway; g.Bind != "$arg_ip" || g.LimitRate != "1m" {
		t.Errorf("cgi: %+v", g.ProxyAction)
	}
	if m := act["/mc/"].Memcached; m.Bind != "10.0.0.2" || m.PassHeaders != nil || m.LimitRate != "" {
		t.Errorf("mc: %+v", m.ProxyAction)
	}
	if g := act["/grpc/"].Grpc; !slices.Equal(g.PassHeaders, []string{"X-Accel-Buffering"}) || g.Bind != "10.0.0.3" || g.LimitRate != "" {
		t.Errorf("grpc: %+v", g)
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Error(err)
	}
}

func TestCoreHTTPSettings(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    include mime.types;
    client_max_body_size 10M;
    keepalive_timeout 30 25;
    server_tokens off;
    lingering_close always;
    lingering_time 10s;
    lingering_timeout 2s;
    reset_timedout_connection on;
    keepalive_min_timeout 1s;
    large_client_header_buffers 4 16k;
    underscores_in_headers on;
    max_headers 2000;
    gzip on;
    gzip_disable msie6 "Lynx/";
    server {
        listen 80;
        merge_slashes off;
        client_header_timeout 10s;
        port_in_redirect off;
        location / { root /srv; etag off; max_ranges 0; }
        location /up/ {
            root /srv;
            client_max_body_size 0;
            keepalive_timeout 0;
            if_modified_since before;
            types { text/x-a a; }
            default_type text/plain;
            recursive_error_pages on;
        }
    }
}`})
	for _, e := range rep.Entries {
		if e.Class == importer.Unsupported {
			t.Errorf("unsupported %s:%d %s", e.Directive, e.Line, e.Note)
		}
	}
	h := cfg.Sites[0].Spec.HTTP
	if h == nil || h.MaxBodySize != "10m" || h.KeepaliveTimeout != "30s" || h.KeepaliveHeader != "25s" || h.ServerTokens != "off" ||
		h.PortInRedirect == nil || *h.PortInRedirect || h.LingeringClose != "always" || h.LingeringTime != "10s" ||
		h.LingeringTimeout != "2s" || h.ResetTimedoutConnection == nil || !*h.ResetTimedoutConnection || h.KeepaliveMinTimeout != "1s" {
		t.Fatalf("site http = %+v", h)
	}
	head := cfg.Listeners[0].Spec.RequestHead
	if head == nil || head.MaxSize != "65536" || head.LineSize != "16384" || head.MaxHeaders != 2000 || !head.Underscores || head.Timeout != "10s" || head.MergeSlashes == nil || *head.MergeSlashes {
		t.Errorf("head = %+v", head)
	}
	for _, e := range rep.Entries {
		if (e.Directive == "large_client_header_buffers" || e.Directive == "max_headers" || e.Directive == "gzip_disable") && e.Class != importer.Converted {
			t.Errorf("%s: %s %s", e.Directive, e.Class, e.Note)
		}
	}
	gzipped := false
	for _, p := range cfg.Policies {
		if c := p.Spec.Compression; c != nil {
			gzipped = true
			if !c.DisableMSIE6 || c.Disable != "Lynx/" {
				t.Errorf("compression = %+v", c)
			}
		}
	}
	if !gzipped {
		t.Error("no compression policy")
	}
	routes := map[string]*model.HTTPSettings{}
	for _, r := range cfg.Routes {
		routes[r.Spec.Match.Path.Value] = r.Spec.HTTP
	}
	if r := routes["/"]; r == nil || r.ETag == nil || *r.ETag || r.MaxRanges == nil || *r.MaxRanges != 0 || r.MaxBodySize != "" {
		t.Errorf("/ = %+v", r)
	}
	if r := routes["/up/"]; r == nil || r.MaxBodySize != "0" || r.KeepaliveTimeout != "0s" || r.IfModifiedSince != "before" ||
		r.Types["a"] != "text/x-a" || r.TypesOnly == nil || !*r.TypesOnly || r.DefaultType != "text/plain" || !*r.RecursiveErrorPages {
		t.Errorf("/up/ = %+v", r)
	}
	for _, x := range []model.Resource{cfg.Sites[0], cfg.Listeners[0], cfg.Routes[0], cfg.Routes[1]} {
		if es := model.Validate(x); es != nil {
			t.Errorf("%s: %v", x.Common().ID, es)
		}
	}
}

func TestRewriteIfSetBreak(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    server {
        listen 80;
        set $who anon;
        if ($http_user_agent ~* "^curl/(\d+)") { return 403 "curl $1"; }
        location / {
            root /srv;
            if (!-e $request_filename) {
                set $who "missing";
                rewrite ^/(.*)$ /index.php?q=$1 last;
            }
            if ($arg_debug) { break; }
            if ($who != "anon") { add_header X-A 1; }
        }
    }
}`})
	for _, e := range rep.Entries {
		if e.Class == importer.Unsupported {
			t.Errorf("unsupported %s:%d %s", e.Directive, e.Line, e.Note)
		}
	}
	site := cfg.Sites[0].Spec.Rewrite
	if len(site) != 2 || site[0].Set == nil || site[0].Set.Variable != "who" || site[0].Set.Value != "anon" {
		t.Fatalf("site rewrites = %+v", site)
	}
	if c := site[1].If; c == nil || c.Value != "$http_user_agent" || c.Op != model.IfRegexCI || c.Operand != `^curl/(\d+)` ||
		len(c.Then) != 1 || c.Then[0].Return == nil || c.Then[0].Return.Status != 403 || c.Then[0].Return.Text != "curl $1" {
		t.Errorf("site if = %+v", c)
	}
	var rw []model.Rewrite
	for _, r := range cfg.Routes {
		if r.Spec.Match.Path.Value == "/" && len(r.Spec.Rewrite) > 0 {
			rw = r.Spec.Rewrite
		}
	}
	if len(rw) != 3 {
		t.Fatalf("route rewrites = %+v", rw)
	}
	if c := rw[0].If; c == nil || c.Op != model.IfNoExists || c.Value != "$request_filename" || len(c.Then) != 2 ||
		c.Then[0].Set == nil || c.Then[0].Set.Value != "missing" || c.Then[1].Regex != "^/(.*)$" || c.Then[1].Flag != model.RewriteLast {
		t.Errorf("file if = %+v", c)
	}
	if c := rw[1].If; c == nil || c.Op != model.IfTrue || c.Value != "$arg_debug" || len(c.Then) != 1 || !c.Then[0].Break {
		t.Errorf("truth if = %+v", c)
	}
	// add_header inside the if becomes the if's settings.
	if c := rw[2].If; c == nil || c.Op != model.IfNotEqual || c.Operand != "anon" || len(c.Then) != 0 || c.Route == "" {
		t.Errorf("!= if = %+v", c)
	}
	if es := model.Validate(cfg.Sites[0]); es != nil {
		t.Errorf("site: %v", es)
	}
	for _, r := range cfg.Routes {
		if es := model.Validate(r); es != nil {
			t.Errorf("%s: %v", r.ID, es)
		}
	}
}

func TestIfCondition(t *testing.T) {
	for _, bad := range [][]string{{"$a"}, {"(a)"}, {"($a", "~"}, {"(-q", "$a)"}, {"(a", "=", "b)"}, {"($a", "<", "b)"}} {
		if _, ok := ifCondition(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	c, ok := ifCondition([]string{"($a", "=", "", ")"})
	if !ok || c.Op != model.IfEqual || c.Operand != "" {
		t.Errorf("empty operand: %+v %v", c, ok)
	}
}

func TestProxyBufferingAndTimeouts(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 10.0.0.1:8080; }
    proxy_next_upstream_timeout 5s;
    server {
        listen 80;
        location /a/ {
            proxy_buffering off;
            proxy_request_buffering off;
            proxy_ignore_client_abort on;
            proxy_force_ranges on;
            proxy_socket_keepalive on;
            proxy_pass http://app;
        }
        location /b/ { proxy_next_upstream_timeout 0; proxy_pass http://app; }
        location /cgi/ { fastcgi_ignore_client_abort on; fastcgi_next_upstream_timeout 2s; fastcgi_pass app; }
        location /g/ { grpc_socket_keepalive on; grpc_pass grpc://app; }
    }
}
stream {
    upstream db { server 10.0.0.2:5432; }
    server { listen 5432; proxy_next_upstream_timeout 3s; proxy_socket_keepalive on; proxy_pass db; }
}`})
	for _, e := range rep.Entries {
		if e.Class != importer.Converted && strings.Contains(e.Directive, "_") &&
			(strings.HasSuffix(e.Directive, "buffering") || strings.HasSuffix(e.Directive, "abort") ||
				strings.HasSuffix(e.Directive, "ranges") || strings.HasSuffix(e.Directive, "keepalive") ||
				strings.HasSuffix(e.Directive, "upstream_timeout")) {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	byPath := map[string]model.Action{}
	for _, r := range cfg.Routes {
		byPath[r.Spec.Match.Path.Value] = r.Spec.Action
		if es := model.Validate(r); es != nil {
			t.Errorf("%s: %v", r.Spec.Match.Path.Value, es)
		}
	}
	a := byPath["/a/"].Proxy
	if a == nil || a.Buffering == nil || a.Buffering.Response == nil || *a.Buffering.Response || a.Buffering.Request == nil ||
		*a.Buffering.Request || !a.Buffering.IgnoreClientAbort || !a.Buffering.ForceRanges || !a.SocketKeepalive ||
		a.NextUpstreamTimeout != "5s" {
		t.Errorf("/a/ = %+v %+v", a, a.Buffering)
	}
	if b := byPath["/b/"].Proxy; b == nil || b.NextUpstreamTimeout != "" || b.Buffering != nil {
		t.Errorf("/b/ = %+v", b)
	}
	if g := byPath["/cgi/"].Gateway; g == nil || g.Buffering == nil || !g.Buffering.IgnoreClientAbort || g.NextUpstreamTimeout != "2s" {
		t.Errorf("/cgi/ = %+v", g)
	}
	if g := byPath["/g/"].Grpc; g == nil || !g.SocketKeepalive || g.Buffering != nil {
		t.Errorf("/g/ = %+v", g)
	}
	if s := cfg.Streams[0].Spec; s.NextUpstreamTimeout != "3s" || !s.SocketKeepalive {
		t.Errorf("stream = %+v", s)
	}
}

func TestListenProxyProtocolKeepalive(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    server {
        listen 80 proxy_protocol so_keepalive=30m::10 setfib=1;
        listen [::]:8080 ipv6only=off so_keepalive=off;
        set_real_ip_from 10.0.0.0/8;
        real_ip_header proxy_protocol;
        location / { return 200 "$proxy_protocol_addr"; }
    }
}
stream {
    upstream db { server 10.0.0.2:5432; }
    server {
        listen 5432 proxy_protocol so_keepalive=on;
        proxy_protocol_timeout 5s;
        set_real_ip_from 192.0.2.0/24;
        proxy_pass db;
    }
}`})
	byAddr := map[string]model.ListenerSpec{}
	for _, l := range cfg.Listeners {
		byAddr[l.Spec.Address] = l.Spec
		if es := model.Validate(l); es != nil {
			t.Errorf("%s: %v", l.Spec.Address, es)
		}
	}
	if l := byAddr["0.0.0.0:80"]; !l.ProxyProtocol || l.SoKeepalive != "30m::10" || l.DualStack {
		t.Errorf(":80 = %+v", l)
	}
	if l := byAddr["[::]:8080"]; l.ProxyProtocol || l.SoKeepalive != "off" || !l.DualStack {
		t.Errorf("[::]:8080 = %+v", l)
	}
	var realIP *model.RealIPPolicy
	for _, p := range cfg.Policies {
		if p.Spec.RealIP != nil {
			realIP = p.Spec.RealIP
			if es := model.Validate(p); es != nil {
				t.Errorf("policy: %v", es)
			}
		}
	}
	if realIP == nil || realIP.Header != "proxy_protocol" {
		t.Errorf("realIp = %+v", realIP)
	}
	s := cfg.Streams[0]
	if es := model.Validate(s); es != nil {
		t.Errorf("stream: %v", es)
	}
	if sp := s.Spec; !sp.AcceptProxyProtocol || sp.ProxyProtocolTimeout != "5s" || sp.SoKeepalive != "on" ||
		len(sp.RealIPFrom) != 1 || sp.RealIPFrom[0] != "192.0.2.0/24" {
		t.Errorf("stream = %+v", sp)
	}
	for _, e := range rep.Entries {
		if e.Directive == "listen" && e.Line == 4 && !strings.Contains(e.Note, "setfib ignored") {
			t.Errorf("listen :80 note = %q", e.Note)
		}
		if (e.Directive == "set_real_ip_from" || e.Directive == "proxy_protocol_timeout") && e.Class != importer.Converted {
			t.Errorf("%s:%d %s", e.Directive, e.Line, e.Class)
		}
	}
}

func TestAliasLimitExceptSatisfy(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    server {
        listen 80;
        satisfy any;
        auth_delay 1s;
        location /files/ { alias /srv/docs/; }
        location ~ ^/re/(.*)$ { alias /srv/docs/$1; }
        location /admin/ {
            limit_except GET {
                allow 10.0.0.0/8;
                deny all;
                auth_basic "admin";
                auth_basic_user_file /etc/nginx/htpasswd;
                proxy_pass http://x;
            }
            return 200 ok;
        }
    }
}`,
		"/etc/nginx/htpasswd": "alice:{PLAIN}secret\n",
	})
	routes := map[string]*model.Route{}
	for _, r := range cfg.Routes {
		routes[r.Spec.Match.Path.Value] = r
		if es := model.Validate(r); es != nil {
			t.Errorf("%s: %v", r.Spec.Match.Path.Value, es)
		}
	}
	if st := routes["/files/"].Spec.Action.Static; st == nil || !st.Alias || st.Root != "/srv/docs/" || len(routes["/files/"].Spec.Rewrite) != 0 {
		t.Errorf("/files/ = %+v", routes["/files/"].Spec)
	}
	if st := routes["^/re/(.*)$"].Spec.Action.Static; st == nil || !st.Alias || st.Root != "/srv/docs/$1" {
		t.Errorf("regex alias = %+v", routes["^/re/(.*)$"].Spec)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range snap.GetSites() {
		for _, r := range s.GetRoutes() {
			st := r.GetAction().GetStatic()
			switch r.GetPath().GetValue() {
			case "^/re/(.*)$":
				if !st.GetAliasRegex() || st.GetAlias() != 0 {
					t.Errorf("regex alias compiled to %v", st)
				}
			case "/files/":
				if st.GetAliasRegex() || st.GetAlias() != 7 {
					t.Errorf("prefix alias compiled to %v", st)
				}
			}
		}
	}
	// The *_pass and the return beside it make the block a route of its own
	// for the methods it does not list.
	var admin, block *model.Route
	for _, r := range cfg.Routes {
		if r.Spec.Match.Path.Value != "/admin/" {
			continue
		}
		if len(r.Spec.Rewrite) > 0 {
			admin = r
		} else {
			block = r
		}
	}
	if admin == nil || block == nil || len(admin.Spec.Rewrite) != 2 {
		t.Fatalf("/admin/ = %+v, block %+v", admin, block)
	}
	other, listed := admin.Spec.Rewrite[0].If, admin.Spec.Rewrite[1].If
	if other == nil || other.Op != model.IfNoRegex || other.Operand != "^(GET|HEAD)$" || other.Route != block.ID {
		t.Errorf("other methods: %+v", other)
	}
	if listed == nil || listed.Op != model.IfRegex || len(listed.Then) != 1 || listed.Then[0].Return == nil {
		t.Errorf("listed methods: %+v", listed)
	}
	if block.Spec.Action.Type != model.ActionProxy {
		t.Errorf("block action = %+v", block.Spec.Action)
	}
	types := map[model.PolicyType]bool{}
	for _, p := range cfg.Policies {
		if slices.Contains(block.Spec.Policies, p.ID) {
			types[p.Spec.Type] = true
		}
	}
	if !types[model.PolicyIPAccess] || !types[model.PolicyBasicAuth] {
		t.Errorf("limit_except policies = %v", types)
	}
	if h := cfg.Sites[0].Spec.HTTP; h == nil || h.SatisfyAny == nil || !*h.SatisfyAny || h.AuthDelay != "1s" {
		t.Errorf("site http = %+v", h)
	}
	class := map[string]importer.Class{}
	for _, e := range rep.Entries {
		class[fmt.Sprintf("%s:%d", e.Directive, e.Line)] = e.Class
	}
	for k, want := range map[string]importer.Class{
		"alias:7": importer.Converted, "alias:8": importer.Converted, "limit_except:10": importer.Converted,
		"allow:11": importer.Converted, "auth_basic_user_file:14": importer.Converted, "proxy_pass:15": importer.Converted,
		"satisfy:5": importer.Converted, "auth_delay:6": importer.Converted,
	} {
		if class[k] != want {
			t.Errorf("%s = %s, want %s", k, class[k], want)
		}
	}
}

func TestExpires(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    expires 1h;
    server {
        listen 80;
        location /static/ { expires modified 1d; root /srv; }
        location /api/ { expires off; return 200 ok; }
        location / { root /srv; }
    }
}`,
	})
	routes := map[string]*model.Route{}
	for _, r := range cfg.Routes {
		routes[r.Spec.Match.Path.Value] = r
		if es := model.Validate(r); es != nil {
			t.Errorf("%s: %v", r.Spec.Match.Path.Value, es)
		}
	}
	if h := cfg.Sites[0].Spec.HTTP; h == nil || h.Expires != "1h" {
		t.Errorf("site http = %+v", h)
	}
	for path, want := range map[string]string{"/static/": "modified 1d", "/api/": "off", "/": ""} {
		h := routes[path].Spec.HTTP
		if got := ""; h != nil {
			got = h.Expires
			if got != want {
				t.Errorf("%s expires = %q, want %q", path, got, want)
			}
		} else if want != "" {
			t.Errorf("%s expires unset, want %q", path, want)
		}
	}
	for _, e := range rep.Entries {
		if e.Directive == "expires" && e.Class != importer.Converted {
			t.Errorf("expires:%d = %s", e.Line, e.Class)
		}
	}
}

func TestIfBlockSettings(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    upstream api { server 10.0.0.1:80; }
    server {
        listen 80;
        location / {
            root /srv/www;
            if ($http_x_api) {
                add_header X-Api yes;
                proxy_pass http://api;
            }
            if ($arg_old) {
                root /srv/old;
                expires 1d;
                post_action /track;
            }
            if ($arg_x) {
                deny all;
            }
        }
    }
}`,
	})
	byName := map[string]*model.Route{}
	for _, r := range cfg.Routes {
		byName[r.Name] = r
		if es := model.Validate(r); es != nil {
			t.Errorf("%s: %v", r.Name, es)
		}
	}
	loc := byName["default"]
	for _, r := range cfg.Routes {
		if r.Spec.Match.Path.Value == "/" && len(r.Spec.Rewrite) > 0 {
			loc = r
		}
	}
	if loc == nil || len(loc.Spec.Rewrite) != 3 {
		t.Fatalf("location = %+v", loc)
	}
	ifRoute := func(i int) *model.Route {
		id := loc.Spec.Rewrite[i].If.Route
		for _, r := range cfg.Routes {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("if %d route %q not found", i, id)
		return nil
	}
	api := ifRoute(0)
	if api.Spec.Action.Type != model.ActionProxy || len(api.Spec.Policies) != 1 {
		t.Errorf("api if = %+v", api.Spec)
	}
	old := ifRoute(1)
	if st := old.Spec.Action.Static; st == nil || st.Root != "/srv/old" || old.Spec.HTTP == nil || old.Spec.HTTP.Expires != "1d" ||
		old.Spec.HTTP.PostAction == nil || old.Spec.HTTP.PostAction.URI != "/track" {
		t.Errorf("old if = %+v", old.Spec)
	}
	if r := loc.Spec.Rewrite[2].If.Route; r != "" {
		t.Errorf("deny inside if made route %q", r)
	}
	for _, rt := range cfg.Sites[0].Spec.Routes {
		if rt == api.ID || rt == old.ID {
			t.Errorf("if route %s listed on the site", rt)
		}
	}
	class := map[string]importer.Class{}
	for _, e := range rep.Entries {
		class[fmt.Sprintf("%s:%d", e.Directive, e.Line)] = e.Class
	}
	for k, want := range map[string]importer.Class{
		"if:8": importer.Converted, "add_header:9": importer.Converted, "proxy_pass:10": importer.Converted,
		"root:13": importer.Converted, "expires:14": importer.Converted, "post_action:15": importer.Converted, "deny:18": importer.Unsupported,
	} {
		if class[k] != want {
			t.Errorf("%s = %s, want %s", k, class[k], want)
		}
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Errorf("compile: %v", err)
	}
}

func TestTLSSessionsStaplingReject(t *testing.T) {
	key := strings.Repeat("k", 80)
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    server {
        listen 443 ssl default_server;
        ssl_reject_handshake on;
    }
    server {
        listen 443 ssl;
        server_name example.com;
        ssl_certificate /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_session_timeout 10m;
        ssl_session_ticket_key /etc/nginx/ticket.key;
        ssl_verify_client optional;
        ssl_client_certificate /etc/nginx/ca.pem;
        ssl_crl /etc/nginx/ca.crl;
        ssl_trusted_certificate /etc/nginx/c.pem;
        ssl_stapling on;
        ssl_stapling_file /etc/nginx/ocsp.der;
        return 200 ok;
    }
}`,
		"/etc/nginx/c.pem":      testdata(t, "cert.pem"),
		"/etc/nginx/k.pem":      testdata(t, "key.pem"),
		"/etc/nginx/ca.pem":     testdata(t, "ca.pem"),
		"/etc/nginx/ca.crl":     testdata(t, "ca.crl"),
		"/etc/nginx/ticket.key": key,
		"/etc/nginx/ocsp.der":   testdata(t, "ocsp.der"),
	})
	l := cfg.Listeners[0].Spec.TLS
	if l.SessionTimeout != "10m" || len(l.SessionTicketKeys) != 1 || l.SessionTicketKeys[0] != base64.StdEncoding.EncodeToString([]byte(key)) {
		t.Errorf("tls = %+v", l)
	}
	if l.ClientAuth == nil || !strings.Contains(l.ClientAuth.CRL, "X509 CRL") ||
		l.ClientAuth.CA != testdata(t, "ca.pem") || l.ClientAuth.Trusted != testdata(t, "cert.pem") {
		t.Errorf("clientAuth = %+v", l.ClientAuth)
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
	var reject, other *model.Site
	for _, s := range cfg.Sites {
		if s.Spec.RejectHandshake {
			reject = s
		} else {
			other = s
		}
	}
	if reject == nil || other == nil || cfg.Listeners[0].Spec.DefaultSite != reject.ID {
		t.Fatalf("sites = %+v", cfg.Sites)
	}
	if got := cfg.Certificates[0].Spec.OCSPResponse; got != base64.StdEncoding.EncodeToString([]byte(testdata(t, "ocsp.der"))) {
		t.Errorf("ocsp = %q", got)
	}
	class := map[string]importer.Class{}
	for _, e := range rep.Entries {
		class[e.Directive] = e.Class
	}
	for d, want := range map[string]importer.Class{
		"ssl_reject_handshake": importer.Converted, "ssl_session_timeout": importer.Converted, "ssl_session_ticket_key": importer.Converted,
		"ssl_crl": importer.Converted, "ssl_stapling_file": importer.Converted, "ssl_stapling": importer.Converted,
		"ssl_trusted_certificate": importer.Converted,
	} {
		if class[d] != want {
			t.Errorf("%s = %s, want %s", d, class[d], want)
		}
	}
}

// nginx servers inherit ssl_certificate and the other ssl_* settings from
// http; a server's own setting wins.
func TestHTTPLevelTLS(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    ssl_certificate /etc/nginx/cert.pem;
    ssl_certificate_key /etc/nginx/key.pem;
    ssl_protocols TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    server {
        listen 443 ssl;
        server_name a.example;
    }
    server {
        listen 8443 ssl;
        server_name b.example;
        ssl_protocols TLSv1.2;
    }
}
`,
		"/etc/nginx/cert.pem": testdata(t, "cert.pem"),
		"/etc/nginx/key.pem":  testdata(t, "key.pem"),
	})
	for _, e := range rep.Entries {
		if e.Class == importer.Unsupported {
			t.Errorf("unsupported %s:%d", e.Directive, e.Line)
		}
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("certificates = %d", len(cfg.Certificates))
	}
	for _, s := range cfg.Sites {
		if len(s.Spec.Certificates) != 1 || s.Spec.Certificates[0] != cfg.Certificates[0].ID {
			t.Errorf("site %s certificates = %v", s.Name, s.Spec.Certificates)
		}
	}
	want := map[string]string{"127.0.0.1:443": "1.3", "0.0.0.0:443": "1.3", "0.0.0.0:8443": "1.2"}
	for _, l := range cfg.Listeners {
		tls := l.Spec.TLS
		if tls == nil {
			t.Fatalf("listener %s has no tls", l.Spec.Address)
		}
		if v, ok := want[l.Spec.Address]; ok && tls.MinVersion != v {
			t.Errorf("listener %s minVersion = %q, want %q", l.Spec.Address, tls.MinVersion, v)
		}
		if tls.SessionCacheName != "SSL" || tls.SessionCacheSize == 0 {
			t.Errorf("listener %s session cache = %q %d", l.Spec.Address, tls.SessionCacheName, tls.SessionCacheSize)
		}
	}
}

func testdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestStreamTLSSessions(t *testing.T) {
	cfg, _ := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
stream {
    server {
        listen 8443 ssl;
        ssl_certificate /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_session_timeout 2m;
        ssl_stapling_file /etc/nginx/ocsp.der;
        proxy_pass 127.0.0.1:9000;
    }
}`,
		"/etc/nginx/c.pem":    testdata(t, "cert.pem"),
		"/etc/nginx/k.pem":    testdata(t, "key.pem"),
		"/etc/nginx/ocsp.der": testdata(t, "ocsp.der"),
	})
	if tls := cfg.Streams[0].Spec.TLS; tls == nil || tls.SessionTimeout != "2m" {
		t.Errorf("stream tls = %+v", tls)
	}
	if cfg.Certificates[0].Spec.OCSPResponse == "" {
		t.Error("stapling file not attached")
	}
}

func TestGatewayModuleSettings(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    fastcgi_cache_path /var/cache/fcgi keys_zone=php:1m;
    upstream app { server 10.0.0.1:9000; }
    proxy_hide_header X-Proxy-Only;
    proxy_cache_path /var/cache/p keys_zone=p:1m;
    proxy_cache p;
    server {
        listen 80;
        fastcgi_hide_header X-Powered-By;
        fastcgi_cache php;
        fastcgi_cache_key $request_uri;
        fastcgi_cache_valid 200 1m;
        fastcgi_ignore_headers Cache-Control Expires;
        location /php/ {
            fastcgi_buffering off;
            fastcgi_request_buffering off;
            fastcgi_force_ranges on;
            fastcgi_catch_stderr "PHP Fatal";
            fastcgi_next_upstream_tries 2;
            fastcgi_read_timeout 5s;
            fastcgi_pass app;
        }
        location /u/ { uwsgi_hide_header X-U; uwsgi_cache off; uwsgi_pass app; }
        location /p/ { proxy_pass http://app; }
        location /nocache/ { fastcgi_cache off; fastcgi_pass app; }
    }
}`})
	for _, e := range rep.Entries {
		if e.Class == importer.Unsupported {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	byPath := map[string]*model.Route{}
	for _, r := range cfg.Routes {
		byPath[r.Spec.Match.Path.Value] = r
		if es := model.Validate(r); es != nil {
			t.Errorf("%s: %v", r.Spec.Match.Path.Value, es)
		}
	}
	cacheOf := func(r *model.Route) *model.CachePolicy {
		for _, id := range r.Spec.Policies {
			for _, p := range cfg.Policies {
				if p.ID == id && p.Spec.Cache != nil {
					return p.Spec.Cache
				}
			}
		}
		return nil
	}
	g := byPath["/php/"].Spec.Action.Gateway
	if g == nil || !slices.Equal(g.HideHeaders, []string{"X-Powered-By"}) || g.Buffering == nil ||
		g.Buffering.Response == nil || *g.Buffering.Response || g.Buffering.Request == nil || *g.Buffering.Request ||
		!g.Buffering.ForceRanges || !slices.Equal(g.CatchStderr, []string{"PHP Fatal"}) ||
		g.Retry == nil || g.Retry.Tries != 2 || !slices.Equal(g.Retry.On, []string{"error", "timeout"}) || g.Timeouts.Read != "5s" {
		t.Errorf("/php/ = %+v", g)
	}
	if c := cacheOf(byPath["/php/"]); c == nil || c.Path != "/var/cache/fcgi" || c.Key != "$request_uri" ||
		len(c.Valid) != 1 || !slices.Equal(c.Ignore, []string{"Cache-Control", "Expires"}) {
		t.Errorf("/php/ cache = %+v", c)
	}
	if u := byPath["/u/"].Spec.Action.Gateway; u == nil || !slices.Equal(u.HideHeaders, []string{"X-U"}) || u.Buffering != nil {
		t.Errorf("/u/ = %+v", u)
	}
	if c := cacheOf(byPath["/u/"]); c != nil {
		t.Errorf("/u/ cache = %+v", c)
	}
	if p := byPath["/p/"].Spec.Action.Proxy; p == nil || !slices.Equal(p.HideHeaders, []string{"X-Proxy-Only"}) {
		t.Errorf("/p/ = %+v", p)
	}
	if c := cacheOf(byPath["/p/"]); c == nil || c.Path != "/var/cache/p" {
		t.Errorf("/p/ cache = %+v", c)
	}
	if c := cacheOf(byPath["/nocache/"]); c != nil {
		t.Errorf("/nocache/ cache = %+v", c)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snap.GetSites()[0].GetRoutes() {
		ga := r.GetAction().GetGateway()
		if ga == nil || r.GetCache() == nil {
			continue
		}
		if !r.GetCache().GetKeepHead() || !slices.Equal(ga.GetCatchStderr(), []string{"PHP Fatal"}) ||
			!slices.Equal(ga.GetProxy().GetHideHeaders(), []string{"x-powered-by"}) || !ga.GetProxy().GetNoBuffering() {
			t.Errorf("snapshot route %v", r)
		}
	}
}

func TestAccessLogParams(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    log_format raw escape=none '$request_uri';
    server {
        listen 80;
        location /a/ { access_log /var/log/a.log raw if=$loggable; }
        location /b/ { access_log /var/log/b.log if=$arg_log; }
        location /c/ { access_log /var/log/c.log combined buffer=32k flush=5s; }
        location /d/ { access_log /var/log/d.log.gz combined gzip; }
        location /e/ { access_log /var/log/e.log.gz combined gzip=6 buffer=8k; }
    }
}`})
	logs := map[string]*model.AccessLogPolicy{}
	for _, p := range cfg.Policies {
		if l := p.Spec.AccessLog; l != nil {
			logs[l.Path] = l
		}
	}
	if l := logs["/var/log/a.log"]; l == nil || l.Format != "$request_uri" || !l.EscapeNone || l.If != "$loggable" {
		t.Errorf("a = %+v", l)
	}
	if l := logs["/var/log/b.log"]; l == nil || l.Format != "" || l.If != "$arg_log" {
		t.Errorf("b = %+v", l)
	}
	if l := logs["/var/log/c.log"]; l == nil || l.If != "" || l.Buffer != "32k" || l.Flush != "5s" || l.Gzip != 0 {
		t.Errorf("c = %+v", l)
	}
	if l := logs["/var/log/d.log.gz"]; l == nil || l.Gzip != 1 || l.Buffer != "" {
		t.Errorf("d = %+v", l)
	}
	if l := logs["/var/log/e.log.gz"]; l == nil || l.Gzip != 6 || l.Buffer != "8k" {
		t.Errorf("e = %+v", l)
	}
	for _, e := range rep.Entries {
		switch {
		case e.Directive == "log_format" && e.Class != importer.Converted,
			e.Directive == "access_log" && e.Class != importer.Converted:
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, l := range snap.GetAccessLogs() {
		switch l.GetPath() {
		case "/var/log/a.log":
			if l.GetEscapeNone() && l.GetCondition() == "$loggable" {
				found++
			}
		case "/var/log/c.log":
			if l.GetBufferSize() == 32<<10 && l.GetFlushMs() == 5000 && l.GetGzipLevel() == 0 {
				found++
			}
		case "/var/log/e.log.gz":
			if l.GetBufferSize() == 8<<10 && l.GetGzipLevel() == 6 {
				found++
			}
		}
	}
	if found != 3 {
		t.Errorf("snapshot logs = %v", snap.GetAccessLogs())
	}
}

func TestUpstreamResolver(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    resolver 10.0.0.53 valid=30s ipv6=off;
    resolver_timeout 5s;
    upstream a { zone z 64k; server a.internal:80 resolve; }
    upstream b { zone z 64k; resolver [::1]:5353 status_zone=x; server b.internal:80 resolve; }
    upstream c { zone z 64k; resolver_timeout 2s; server c.internal:80 resolve; }
    upstream d { server 127.0.0.1:80; }
    server {
        listen 80;
        resolver 8.8.8.8;
        location /a/ { proxy_pass http://a; }
        location /b/ { proxy_pass http://b; }
        location /c/ { proxy_pass http://c; }
        location /d/ { proxy_pass http://d; }
    }
}
stream {
    resolver 10.0.0.54;
    upstream s { zone y 64k; server s.internal:9 resolve; }
    server { listen 9000; proxy_pass s; }
}`})
	ups := map[string]*model.Upstream{}
	for _, u := range cfg.Upstreams {
		ups[u.Name] = u
	}
	off := false
	want := map[string]*model.Resolver{
		"a": {Servers: []string{"10.0.0.53"}, Valid: "30s", IPv6: &off, Timeout: "5s"},
		"b": {Servers: []string{"[::1]:5353"}, Timeout: "5s"},
		"c": {Servers: []string{"10.0.0.53"}, Valid: "30s", IPv6: &off, Timeout: "2s"},
		"d": nil,
		"s": {Servers: []string{"10.0.0.54"}},
	}
	for name, w := range want {
		u := ups[name]
		if u == nil || !reflect.DeepEqual(u.Spec.Resolver, w) {
			t.Errorf("%s resolver = %+v, want %+v", name, u.Spec.Resolver, w)
		}
		if es := model.Validate(u); es != nil {
			t.Errorf("%s: %v", name, es)
		}
	}
	for _, e := range rep.Entries {
		switch {
		case e.Directive == "resolver" && e.Line == 6 && (e.Class != importer.ConvertedWithNote || !strings.Contains(e.Note, "status_zone")),
			e.Directive == "resolver" && e.Line == 11 && e.Class != importer.Replaced,
			(e.Directive == "resolver" || e.Directive == "resolver_timeout") && (e.Line < 6 || e.Line == 7 || e.Line == 19) && e.Class != importer.Converted:
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range snap.GetUpstreams() {
		if u.GetId() == ups["a"].ID {
			r := u.GetResolver()
			if !slices.Equal(r.GetServers(), []string{"10.0.0.53"}) || r.GetValidMs() != 30000 || !r.GetNoIpv6() || r.GetNoIpv4() || r.GetTimeoutMs() != 5000 {
				t.Errorf("snapshot resolver = %v", r)
			}
		}
	}
}

func TestStubStatusRefererHTTP2(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    valid_referers none *.example.com;
    server {
        listen 80;
        server_name other.test;
        valid_referers server_names;
        location / { return 200; }
    }
    server {
        listen 443 ssl;
        http2 on;
        http2_max_concurrent_streams 32;
        http2_push_preload on;
        http2_idle_timeout 1m;
        server_name example.com ~^img\d+\.example\.net$;
        ssl_certificate /etc/nginx/cert.pem;
        ssl_certificate_key /etc/nginx/key.pem;
        location = /basic_status { stub_status; }
        location /img/ {
            valid_referers blocked server_names;
            valid_referers ~\.google\.;
            if ($invalid_referer) { return 403; }
        }
        location / { return 200; }
    }
}`, "/etc/nginx/cert.pem": testdata(t, "cert.pem"), "/etc/nginx/key.pem": testdata(t, "key.pem")})
	routes := map[string]*model.Route{}
	for _, r := range cfg.Routes {
		routes[r.Spec.Match.Path.Value] = r
	}
	if a := routes["/basic_status"].Spec.Action; a.Type != model.ActionStubStatus {
		t.Errorf("stub_status action = %+v", a)
	}
	img := routes["/img/"].Spec.HTTP
	want := &model.Referers{Blocked: true, Hosts: []string{"example.com"}, HostRegex: []string{`^img\d+\.example\.net$`}, Regex: []string{`\.google\.`}}
	if img == nil || !reflect.DeepEqual(img.ValidReferers, want) {
		t.Errorf("location referers = %+v", img)
	}
	// The http one is inherited; a server's or location's replaces it.
	sites := map[string]*model.Site{}
	for _, x := range cfg.Sites {
		sites[x.Spec.Hostnames[0].Value] = x
	}
	if h := sites["example.com"].Spec.HTTP; h == nil || !reflect.DeepEqual(h.ValidReferers, &model.Referers{None: true, Hosts: []string{"*.example.com"}}) {
		t.Errorf("site = %+v", h)
	}
	if h := sites["other.test"].Spec.HTTP; h == nil || !reflect.DeepEqual(h.ValidReferers, &model.Referers{Hosts: []string{"other.test"}}) {
		t.Errorf("other site = %+v", h)
	}
	for _, l := range cfg.Listeners {
		if want := map[bool]uint32{true: 32, false: 0}[l.Spec.HTTP2]; l.Spec.HTTP2MaxStreams != want {
			t.Errorf("%s http2MaxStreams = %d", l.Spec.Address, l.Spec.HTTP2MaxStreams)
		}
	}
	for _, e := range rep.Entries {
		switch e.Directive {
		case "http2_push_preload", "http2_idle_timeout":
			if e.Class != importer.Replaced {
				t.Errorf("%s: %s", e.Directive, e.Class)
			}
		case "stub_status", "valid_referers", "http2_max_concurrent_streams":
			if e.Class != importer.Converted {
				t.Errorf("%s: %s %s", e.Directive, e.Class, e.Note)
			}
		}
	}
}

func TestTrailersAndInherit(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `
events {}
http {
    add_header X-Http h;
    add_trailer X-Http t;
    upstream app { server 127.0.0.1:8080; }
    server {
        listen 80;
        server_name example.com;
        location /inherit/ { return 200; }
        location /own/ { add_trailer X-Own o always; return 200; }
        location /merge/ {
            add_header_inherit merge;
            add_trailer_inherit merge;
            add_header X-Loc l;
            add_trailer X-Loc l;
            add_trailer X-Loc m;
            return 200;
        }
        location /off/ { add_header_inherit off; add_trailer_inherit off; return 200; }
        location /p/ { proxy_pass_trailers on; proxy_pass http://app; }
        location /g/ { grpc_pass_trailers on; grpc_pass grpc://app; }
    }
}`})
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	trailers := map[string]string{}
	headers := map[string]string{}
	for _, s := range snap.GetSites() {
		var walk func(rs []*snapshotv1.Route)
		walk = func(rs []*snapshotv1.Route) {
			for _, r := range rs {
				var ts, hs []string
				for _, h := range r.GetResponseTrailers() {
					ts = append(ts, fmt.Sprintf("%s=%s/%v", h.GetName(), h.GetValue(), h.GetAlways()))
				}
				for _, h := range append(r.GetResponseHeaders().GetSet(), r.GetResponseHeaders().GetAdd()...) {
					hs = append(hs, h.GetName()+"="+h.GetValue())
				}
				slices.Sort(hs)
				p := r.GetPath().GetValue()
				trailers[p], headers[p] = strings.Join(ts, " "), strings.Join(hs, " ")
				if p == "/p/" && !r.GetAction().GetProxy().GetPassTrailers() {
					t.Errorf("/p/ pass_trailers = %v", r.GetAction().GetProxy())
				}
			}
		}
		walk(s.GetRoutes())
	}
	wantT := map[string]string{
		"/inherit/": "X-Http=t/false",
		"/own/":     "X-Own=o/true",
		"/merge/":   "X-Loc=l/false X-Loc=m/false X-Http=t/false",
		"/off/":     "",
	}
	wantH := map[string]string{
		"/inherit/": "X-Http=h",
		"/own/":     "X-Http=h",
		"/merge/":   "X-Http=h X-Loc=l",
		"/off/":     "",
	}
	for p, w := range wantT {
		if trailers[p] != w {
			t.Errorf("%s trailers = %q, want %q", p, trailers[p], w)
		}
		if headers[p] != wantH[p] {
			t.Errorf("%s headers = %q, want %q", p, headers[p], wantH[p])
		}
	}
	for _, e := range rep.Entries {
		want := importer.Converted
		if e.Directive == "grpc_pass_trailers" {
			want = importer.Unsupported
		}
		if strings.Contains(e.Directive, "trailer") || strings.HasSuffix(e.Directive, "_inherit") {
			if e.Class != want {
				t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
			}
		}
	}
}

// allow and deny at a level replace the inherited rules, as in nginx.
func TestAccessRulesReplaceInherited(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `
events {}
http {
    deny all;
    server {
        listen 80;
        server_name example.com;
        allow 127.0.0.1;
        location / { return 200; }
        location /in/ { return 200; }
        location /own/ { deny 10.0.0.1; return 200; }
    }
}`})
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range snap.GetSites()[0].GetRoutes() {
		var rules []string
		for _, x := range r.GetAccess().GetRules() {
			rules = append(rules, fmt.Sprintf("%v %v", x.GetAllow(), x.GetCidr()))
		}
		got[r.GetPath().GetValue()] = strings.Join(rules, "; ")
	}
	want := map[string]string{
		"/":     "true 127.0.0.1",
		"/in/":  "true 127.0.0.1",
		"/own/": "false 10.0.0.1",
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s rules = %q, want %q", p, got[p], w)
		}
	}
}

func TestDisableSymlinksAndProcessDirectives(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `
user www-data;
worker_shutdown_timeout 10s;
working_directory /tmp;
env TZ;
lock_file /run/nginx.lock;
debug_points abort;
events { worker_connections 1024; debug_connection 127.0.0.1; }
http {
    disable_symlinks if_not_owner from=$document_root;
    limit_req_log_level warn;
    server {
        listen 80;
        server_name example.com;
        root /srv/www;
        location / { }
        location /strict/ { disable_symlinks on; }
        location /open/ { disable_symlinks off; }
    }
}`})
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	site := snap.GetSites()[0]
	if d := site.GetHttp().GetDisableSymlinks(); d.GetMode() != snapshotv1.DisableSymlinks_MODE_IF_NOT_OWNER || d.GetFrom() != "$document_root" {
		t.Errorf("site disable_symlinks = %v", d)
	}
	for _, r := range site.GetRoutes() {
		d := r.GetHttp().GetDisableSymlinks()
		switch r.GetPath().GetValue() {
		case "/":
			if d.GetMode() != snapshotv1.DisableSymlinks_MODE_IF_NOT_OWNER {
				t.Errorf("/ = %v", d)
			}
		case "/strict/":
			if d.GetMode() != snapshotv1.DisableSymlinks_MODE_ON || d.GetFrom() != "" {
				t.Errorf("/strict/ = %v", d)
			}
		case "/open/":
			if d != nil {
				t.Errorf("/open/ = %v", d)
			}
		}
	}
	for _, e := range rep.Entries {
		want := importer.Replaced
		if e.Directive == "disable_symlinks" || e.Directive == "http" || e.Directive == "server" ||
			e.Directive == "listen" || e.Directive == "server_name" || e.Directive == "root" || e.Directive == "location" {
			want = importer.Converted
		}
		if e.Class != want {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
}

func TestEmptyGifSecureLinkMsieRefresh(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream mc { server 127.0.0.1:11211; }
    secure_link $arg_md5,$arg_e;
    secure_link_md5 "$arg_e$uri k";
    msie_refresh on;
    memcached_gzip_flag 2;
    server {
        listen 80;
        location /gif { empty_gif; }
        location /md5 { secure_link_md5 "$uri x"; return 200 $secure_link; }
        location /secret { secure_link_secret s; msie_refresh off; return 200 $secure_link; }
        location /back { secure_link_secret s; location /back/in { secure_link $arg_h; return 200; } }
        location /mc { memcached_next_upstream_tries 3; memcached_pass mc; }
    }
}`})
	for _, e := range rep.Entries {
		if e.Class != importer.Converted && e.Directive != "events" {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		link, md5, secret string
		refresh           bool
	}
	wants := map[string]want{
		"/gif":     {"$arg_md5,$arg_e", "$arg_e$uri k", "", true},
		"/md5":     {"$arg_md5,$arg_e", "$uri x", "", true},
		"/secret":  {"", "", "s", false},
		"/back/in": {"$arg_h", "", "", true},
	}
	for _, r := range snap.GetSites()[0].GetRoutes() {
		p := r.GetPath().GetValue()
		h := r.GetHttp()
		if w, ok := wants[p]; ok {
			l := h.GetSecureLink()
			if l.GetLink() != w.link || l.GetMd5() != w.md5 || l.GetSecret() != w.secret || h.GetMsieRefresh() != w.refresh {
				t.Errorf("%s: %v refresh=%v", p, l, h.GetMsieRefresh())
			}
		}
		switch p {
		case "/gif":
			if r.GetAction().GetEmptyGif() == nil {
				t.Errorf("/gif action = %v", r.GetAction())
			}
		case "/mc":
			m := r.GetAction().GetMemcached()
			if m.GetGzipFlag() != 2 || m.GetProxy().GetNextUpstreamTries() != 3 {
				t.Errorf("/mc = %v", m)
			}
		}
	}
}

func TestSocketBuffers(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 127.0.0.1:9000; }
    proxy_socket_rcvbuf 64k;
    server {
        listen 80 rcvbuf=32k sndbuf=16k;
        location / { proxy_socket_sndbuf 128k; proxy_pass http://app; }
        location /cgi/ { fastcgi_socket_rcvbuf 8k; fastcgi_pass app; }
        location /plain/ { proxy_pass http://app; }
    }
}
stream {
    upstream db { server 127.0.0.1:5432; }
    server { listen 5432 sndbuf=1m; proxy_socket_rcvbuf 256k; proxy_pass db; }
}`})
	for _, e := range rep.Entries {
		if e.Class != importer.Converted && e.Directive != "events" {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	if s := cfg.Listeners[0].Spec.Socket; s == nil || *s != (model.SocketBuffers{Rcvbuf: "32k", Sndbuf: "16k"}) {
		t.Errorf("listener socket = %+v", s)
	}
	for _, r := range cfg.Routes {
		a := r.Spec.Action
		var got *model.SocketBuffers
		switch {
		case a.Proxy != nil:
			got = a.Proxy.Socket
		case a.Gateway != nil:
			got = a.Gateway.Socket
		}
		want := map[string]model.SocketBuffers{
			"/":       {Rcvbuf: "64k", Sndbuf: "128k"},
			"/cgi/":   {Rcvbuf: "8k"},
			"/plain/": {Rcvbuf: "64k"},
		}[r.Spec.Match.Path.Value]
		if got == nil || *got != want {
			t.Errorf("%s socket = %+v, want %+v", r.Spec.Match.Path.Value, got, want)
		}
	}
	st := cfg.Streams[0].Spec
	if st.ListenSocket == nil || *st.ListenSocket != (model.SocketBuffers{Sndbuf: "1m"}) || st.Socket == nil || *st.Socket != (model.SocketBuffers{Rcvbuf: "256k"}) {
		t.Errorf("stream = %+v %+v", st.ListenSocket, st.Socket)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if s := snap.GetListeners()[0].GetSocket(); s.GetRcvbuf() != 32768 || s.GetSndbuf() != 16384 {
		t.Errorf("snapshot listener = %v", s)
	}
	ss := snap.GetStreams()[0]
	if ss.GetSocket().GetSndbuf() != 1<<20 || ss.GetUpstreamSocket().GetRcvbuf() != 256<<10 {
		t.Errorf("snapshot stream = %v %v", ss.GetSocket(), ss.GetUpstreamSocket())
	}
	for _, r := range snap.GetSites()[0].GetRoutes() {
		if r.GetPath().GetValue() == "/" {
			if s := r.GetAction().GetProxy().GetSocket(); s.GetRcvbuf() != 64<<10 || s.GetSndbuf() != 128<<10 {
				t.Errorf("snapshot / = %v", s)
			}
		}
	}
}

func TestUpstreamStore(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 127.0.0.1:9000; }
    proxy_cache_path /var/cache/x keys_zone=z:1m;
    proxy_store_access user:rw group:r all:r;
    server {
        listen 80;
        root /srv/www/;
        proxy_store on;
        location /on/ { proxy_pass http://app; }
        location /path/ { proxy_store /data$uri; proxy_pass http://app; }
        location /off/ { proxy_store off; proxy_pass http://app; }
        location /cached/ { proxy_cache z; proxy_pass http://app; }
        location /alias/ { alias /srv/a/; proxy_pass http://app; }
        location /cgi/ { fastcgi_store on; fastcgi_store_access user:rw; fastcgi_pass app; }
        location /mc/ { memcached_pass app; }
        location /bad/ { proxy_store_access user:x; proxy_pass http://app; }
        location /uri/ { proxy_pass http://app/x/; }
        location /c2/ { proxy_cache z; location /c2/s/ { proxy_store on; proxy_pass http://app; } }
    }
}`})
	class := map[string]importer.Class{}
	notes := map[string]string{}
	for _, e := range rep.Entries {
		k := fmt.Sprintf("%s:%d", e.Directive, e.Line)
		class[k], notes[k] = e.Class, notes[k]+e.Note
	}
	for d, want := range map[string]importer.Class{
		"proxy_store_access:5":    importer.Converted,
		"proxy_store:11":          importer.Converted,
		"proxy_store:12":          importer.Converted,
		"fastcgi_store:15":        importer.Converted,
		"fastcgi_store_access:15": importer.Converted,
		"proxy_store_access:17":   importer.Unsupported,
	} {
		if class[d] != want {
			t.Errorf("%s: %s, want %s", d, class[d], want)
		}
	}
	act := map[string]*model.Action{}
	for _, r := range cfg.Routes {
		act[r.Spec.Match.Path.Value] = &r.Spec.Action
	}
	for path, want := range map[string]*model.UpstreamStore{
		"/on/":     {Path: "/srv/www$uri", Access: "0644"},
		"/path/":   {Path: "/data$uri", Access: "0644"},
		"/off/":    nil,
		"/cached/": nil,
		"/alias/":  nil,
		"/bad/":    {Path: "/srv/www$uri", Access: "0644"},
	} {
		got := act[path].Proxy.Store
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("%s store = %+v, want %+v", path, got, want)
		}
	}
	if g := act["/cgi/"].Gateway.Store; g == nil || *g != (model.UpstreamStore{Path: "/srv/www$uri", Access: "0600"}) {
		t.Errorf("cgi store = %+v", g)
	}
	// A level's store turns off the inherited cache.
	for _, r := range cfg.Routes {
		if r.Spec.Match.Path.Value == "/c2/s/" && (len(r.Spec.Policies) > 0 || r.Spec.Action.Proxy.Store == nil) {
			t.Errorf("/c2/s/ policies %v, store %+v", r.Spec.Policies, r.Spec.Action.Proxy.Store)
		}
	}
	if m := act["/mc/"].Memcached.Store; m != nil {
		t.Errorf("memcached store = %+v", m)
	}
	// on with alias cannot be a template: reported where it is set.
	found := false
	for _, e := range rep.Entries {
		if e.Directive == "proxy_store" && e.Class == importer.Unsupported && strings.Contains(e.Note, "alias") {
			found = true
		}
	}
	if !found {
		t.Error("proxy_store on with alias not reported")
	}
	if !strings.Contains(notes["proxy_pass:18"], "store path") {
		t.Errorf("proxy_pass:18 note = %q", notes["proxy_pass:18"])
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snap.GetSites()[0].GetRoutes() {
		if r.GetPath().GetValue() == "/on/" {
			if s := r.GetAction().GetProxy().GetStore(); s.GetPath() != "/srv/www$uri" || s.GetAccess() != 0o644 {
				t.Errorf("compiled /on/ store = %v", s)
			}
		}
	}
}

func TestBodyInFileAndEarlyRead(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 127.0.0.1:9000; }
    client_body_early_read $http_x_a;
    client_body_in_file_only clean;
    server {
        listen 80;
        client_body_early_read $arg_e;
        client_body_early_read $http_x_b $cookie_c;
        location /a/ { client_body_in_file_only on; proxy_pass http://app; }
        location /b/ { proxy_pass http://app; }
    }
    server { listen 81; location / { client_body_in_file_only off; return 200 $request_body; } }
}`})
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Directive, "client_body") && e.Class != importer.Converted {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	early := map[string][]string{}
	for _, s := range cfg.Sites {
		early[s.Spec.Listeners[0]] = s.Spec.BodyEarlyRead
		if s.Spec.HTTP == nil || s.Spec.HTTP.BodyInFile != "clean" {
			t.Errorf("site %s http = %+v", s.Name, s.Spec.HTTP)
		}
	}
	got := [][]string{}
	for _, v := range early {
		got = append(got, v)
	}
	slices.SortFunc(got, func(a, b []string) int { return len(a) - len(b) })
	if len(got) != 2 || !slices.Equal(got[0], []string{"$http_x_a"}) || !slices.Equal(got[1], []string{"$arg_e", "$http_x_b", "$cookie_c"}) {
		t.Errorf("early read = %v", got)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range snap.GetSites() {
		if s.GetHttp().GetBodyInFile() != snapshotv1.BodyInFile_BODY_IN_FILE_CLEAN {
			t.Errorf("site body_in_file = %v", s.GetHttp().GetBodyInFile())
		}
		for _, r := range s.GetRoutes() {
			want := snapshotv1.BodyInFile_BODY_IN_FILE_CLEAN
			switch r.GetPath().GetValue() {
			case "/a/":
				want = snapshotv1.BodyInFile_BODY_IN_FILE_ON
			case "/":
				if len(s.GetBodyEarlyRead()) == 1 {
					want = snapshotv1.BodyInFile_BODY_IN_FILE_UNSPECIFIED
				}
			}
			if r.GetHttp().GetBodyInFile() != want {
				t.Errorf("%s body_in_file = %v, want %v", r.GetPath().GetValue(), r.GetHttp().GetBodyInFile(), want)
			}
		}
	}
}

func TestEarlyHints(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 127.0.0.1:9000; }
    early_hints $http2;
    server {
        listen 80;
        location /a/ { proxy_pass http://app; }
        location /b/ { early_hints $arg_h; early_hints $http3; proxy_pass http://app; }
    }
    server {
        listen 81;
        early_hints $arg_s;
        location /c/ { proxy_pass http://app; }
    }
}`})
	if h := cfg.Sites[1].Spec.HTTP; h == nil || !slices.Equal(h.EarlyHints, []string{"$arg_s"}) {
		t.Errorf("server early_hints = %+v", h)
	}
	for _, e := range rep.Entries {
		if e.Directive == "early_hints" && e.Class != importer.Converted {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"/a/": {"$http2"}, "/b/": {"$arg_h", "$http3"}}
	for _, r := range snap.GetSites()[0].GetRoutes() {
		if w, ok := want[r.GetPath().GetValue()]; ok && !slices.Equal(r.GetHttp().GetEarlyHints(), w) {
			t.Errorf("%s early_hints = %v, want %v", r.GetPath().GetValue(), r.GetHttp().GetEarlyHints(), w)
		}
	}
}

func TestPostAction(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 127.0.0.1:9000; }
    post_action /track;
    server {
        listen 80;
        location /a/ { proxy_pass http://app; }
        location /b/ {
            post_action @log;
            proxy_pass http://app;
            location /b/in/ { proxy_pass http://app; }
        }
        location /track { proxy_pass http://app; }
        location @log { proxy_pass http://app; }
        location /c/ { post_action x; proxy_pass http://app; }
    }
}`})
	var unsupported int
	for _, e := range rep.Entries {
		if e.Directive == "post_action" && e.Class != importer.Converted {
			unsupported++
		}
	}
	if unsupported != 1 {
		t.Errorf("unsupported post_action = %d, want 1 (post_action x)", unsupported)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	site := snap.GetSites()[0]
	if got := site.GetPostAction().GetUri(); got != "/track" {
		t.Errorf("site post_action = %q, want /track", got)
	}
	for _, r := range site.GetRoutes() {
		p := r.GetPostAction()
		switch r.GetPath().GetValue() {
		case "/a/", "/c/":
			if p.GetUri() != "/track" {
				t.Errorf("%s post_action = %v, want /track", r.GetPath().GetValue(), p)
			}
		case "/b/", "/b/in/":
			n, ok := p.GetTarget().(*snapshotv1.PostAction_Named)
			if !ok {
				t.Fatalf("/b/ post_action = %v, want a named route", p)
			}
			if a := site.GetNamedRoutes()[n.Named].GetAction().GetProxy(); a == nil {
				t.Errorf("/b/ named route = %v, want the @log proxy", site.GetNamedRoutes()[n.Named])
			}
		}
	}
}

// An http-level post_action names a location in each server.
func TestPostActionPerServer(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream one { server 127.0.0.1:9001; }
    upstream two { server 127.0.0.1:9002; }
    post_action @log;
    server { listen 81; location @log { proxy_pass http://one; } }
    server { listen 82; location @log { proxy_pass http://two; } }
}`})
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	var ups []uint32
	for _, s := range snap.GetSites() {
		n, ok := s.GetPostAction().GetTarget().(*snapshotv1.PostAction_Named)
		if !ok {
			t.Fatalf("site post_action = %v, want a named route", s.GetPostAction())
		}
		ups = append(ups, s.GetNamedRoutes()[n.Named].GetAction().GetProxy().GetUpstream())
	}
	if len(ups) != 2 || ups[0] == ups[1] {
		t.Errorf("post_action upstreams = %v, want each server's own", ups)
	}
}

func TestLeastTime(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream a { least_time header; server 127.0.0.1:1; }
    upstream b { least_time last_byte inflight; server 127.0.0.1:2; }
    server { listen 80; location /a/ { proxy_pass http://a; } location /b/ { proxy_pass http://b; } }
}
stream {
    upstream s { least_time connect inflight; server 127.0.0.1:3; }
    server { listen 9000; proxy_pass s; }
}`})
	want := map[string]model.Balancing{
		"a": {Algorithm: model.LeastTime, Metric: model.MetricHeader},
		"b": {Algorithm: model.LeastTime, Metric: model.MetricLastByte, Inflight: true},
		"s": {Algorithm: model.LeastTime, Metric: model.MetricConnect, Inflight: true},
	}
	for _, u := range cfg.Upstreams {
		if w, ok := want[u.Name]; ok {
			if u.Spec.Balancing != w {
				t.Errorf("%s: %+v", u.Name, u.Spec.Balancing)
			}
			delete(want, u.Name)
		}
	}
	if len(want) > 0 {
		t.Errorf("missing %v", want)
	}
	for _, e := range rep.Entries {
		if e.Directive == "least_time" && e.Class != importer.Converted {
			t.Errorf("%s: %s", e.Directive, e.Class)
		}
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
}

func TestGeoRangesDeleteProxy(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    geo $r {
        ranges;
        default far;
        include /etc/nginx/ranges.conf;
        delete 127.0.0.1-127.0.0.1;
    }
    geo $x {
        proxy 10.0.0.0/8;
        proxy 127.0.0.1;
        proxy_recursive;
        default far;
        10.0.0.0/8 ten;
        10.1.0.0/16 one;
        delete 10.1.0.0/16;
    }
    server { listen 80; location / { return 200 "$r $x"; } }
}`, "/etc/nginx/ranges.conf": "10.0.0.0-10.0.0.255 ten;\n127.0.0.1-127.0.0.1 lo;\n"})
	for _, e := range rep.Entries {
		if e.Directive == "geo" && e.Class != importer.Converted {
			t.Errorf("geo: %s %s", e.Class, e.Note)
		}
	}
	geo := map[string]*model.GeoTable{}
	for _, l := range cfg.Lookups {
		geo[l.Name] = l.Spec.Geo
	}
	r := geo["r"]
	if r == nil || !r.Ranges || r.Default != "far" || len(r.Entries) != 3 || r.Entries[0].Network != "10.0.0.0-10.0.0.255" ||
		!r.Entries[2].Delete || r.Entries[2].Network != "127.0.0.1-127.0.0.1" {
		t.Errorf("r = %+v", r)
	}
	x := geo["x"]
	if x == nil || x.Ranges || !x.ProxyRecursive || !slices.Equal(x.Proxies, []string{"10.0.0.0/8", "127.0.0.1"}) ||
		len(x.Entries) != 3 || !x.Entries[2].Delete {
		t.Errorf("x = %+v", x)
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
}

func TestStreamAccessLogParams(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
stream {
    log_format basic '$remote_addr $status';
    access_log /var/log/s.log.gz basic gzip=4 buffer=16k flush=2s if=$x;
    server { listen 9000; proxy_pass 127.0.0.1:9001; }
}`})
	var l *model.AccessLogPolicy
	for _, p := range cfg.Policies {
		if p.Spec.AccessLog != nil {
			l = p.Spec.AccessLog
		}
	}
	if l == nil || l.Format != "$remote_addr $status" || l.Gzip != 4 || l.Buffer != "16k" || l.Flush != "2s" || l.If != "$x" {
		t.Fatalf("log = %+v", l)
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
}

func TestStickyLearn(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app {
        server 127.0.0.1:9001;
        server 127.0.0.1:9002;
        sticky learn create=$upstream_cookie_sid create=$upstream_http_x_sid
                     lookup=$cookie_sid zone=sessions:1m timeout=1h header;
    }
    server { listen 80; location / { proxy_pass http://app; } }
}`})
	st := cfg.Upstreams[0].Spec.Sticky
	if st == nil || st.Type != model.StickyLearn || st.Zone != "1m" || st.Timeout != "1h" || !st.Header ||
		len(st.Create) != 2 || st.Create[1] != "$upstream_http_x_sid" || len(st.Lookup) != 1 {
		t.Fatalf("sticky = %+v", st)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	s := snap.GetUpstreams()[0].GetSticky()
	if s.GetKind() != snapshotv1.Sticky_KIND_LEARN || s.GetTimeoutMs() != 3_600_000 || !s.GetLearnAfterHeader() ||
		s.GetMaxSessions() != 8000 || s.GetLookup()[0] != "$cookie_sid" || len(s.GetCreate()) != 2 {
		t.Fatalf("snapshot sticky = %v", s)
	}
}

func TestUpstreamTLSSchemes(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 127.0.0.1:9001; }
    upstream plain { server 127.0.0.1:9002; }
    server {
        listen 80;
        location /g/ { grpc_pass grpcs://app; }
        location /u/ { uwsgi_pass suwsgi://uw.internal:9003; }
        location /p/ { uwsgi_pass uwsgi://plain; }
    }
}`})
	tls := map[string]*model.UpstreamTLS{}
	for _, u := range cfg.Upstreams {
		tls[u.Name] = u.Spec.TLS
	}
	if tls["app"] == nil || tls["plain"] != nil {
		t.Fatalf("tls = %v", tls)
	}
	var uw *model.Upstream
	for _, u := range cfg.Upstreams {
		if len(u.Spec.Targets) == 1 && u.Spec.Targets[0].Address == "uw.internal:9003" {
			uw = u
		}
	}
	if uw == nil || uw.Spec.TLS == nil || uw.Spec.TLS.ServerName != "uw.internal" {
		t.Fatalf("suwsgi upstream = %+v", uw)
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
}

// proxy_ssl_*, grpc_ssl_* and uwsgi_ssl_* give the upstream a TLS pass
// goes to their settings, inherited by level as nginx's; the client
// certificate's key opens with *_ssl_password_file.
func TestUpstreamTLSDirectives(t *testing.T) {
	files := Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    upstream api { server 127.0.0.1:9001; }
    upstream rpc { server 127.0.0.1:9002; }
    upstream uw { server 127.0.0.1:9003; }
    proxy_ssl_verify on;
    proxy_ssl_trusted_certificate /etc/nginx/ca.pem;
    proxy_ssl_conf_command Options PrioritizeChaCha;
    server {
        listen 80;
        proxy_ssl_protocols TLSv1.2 TLSv1.3;
        proxy_ssl_name api.internal;
        location /api/ {
            proxy_ssl_server_name on;
            proxy_ssl_session_reuse off;
            proxy_ssl_conf_command MaxProtocol TLSv1.2;
            proxy_ssl_certificate /etc/nginx/client.pem;
            proxy_ssl_certificate_key /etc/nginx/client.key;
            proxy_ssl_password_file /etc/nginx/pw;
            proxy_ssl_certificate_cache max=10;
            proxy_pass https://api;
        }
        location /plain/ { proxy_pass http://api; }
        location /rpc/ {
            grpc_ssl_verify on;
            grpc_ssl_verify_depth 3;
            grpc_ssl_crl /etc/nginx/crl.pem;
            grpc_ssl_ciphers HIGH;
            grpc_ssl_name rpc.internal;
            grpc_pass grpcs://rpc;
        }
        location /uw/ {
            uwsgi_ssl_server_name on;
            uwsgi_ssl_protocols TLSv1.3;
            uwsgi_pass suwsgi://uw;
        }
        location /direct/ {
            proxy_pass https://direct.example:8443;
        }
    }
    server {
        listen 81;
        location / { proxy_pass https://other.example; }
    }
}
stream {
    upstream db { server 127.0.0.1:5432; }
    server {
        listen 15432;
        proxy_ssl on;
        proxy_ssl_alpn postgresql x;
        proxy_ssl_server_name on;
        proxy_ssl_conf_command MinProtocol TLSv1.3;
        proxy_pass db;
    }
    server {
        listen 15433;
        proxy_ssl_alpn ignored;
        proxy_pass db;
    }
}`,
		"/etc/nginx/ca.pem":     testFile(t, "ca.pem"),
		"/etc/nginx/crl.pem":    testFile(t, "crl.pem"),
		"/etc/nginx/client.pem": testFile(t, "enc.crt"),
		"/etc/nginx/client.key": testFile(t, "enc.p8.key"),
		"/etc/nginx/pw":         "first\r\n\npw2\n",
	}
	cfg, rep := convert(t, files)
	for _, e := range rep.Entries {
		if strings.Contains(e.Directive, "ssl") && e.Class != importer.Converted && e.Class != importer.Replaced {
			t.Errorf("%s: %s %q", e.Directive, e.Class, e.Note)
		}
	}
	ups := map[string]*model.Upstream{}
	for _, u := range cfg.Upstreams {
		ups[u.Name] = u
	}
	api := ups["api"].Spec.TLS
	// The location's conf command replaces the inherited one, as nginx's
	// array merge does.
	if api == nil || !api.Verify || api.CA != testFile(t, "ca.pem") || api.MinVersion != "1.2" || api.MaxVersion != "1.3" ||
		api.ServerName != "api.internal" || !api.SNI || !api.NoSessionReuse || api.Certificate == "" ||
		fmt.Sprint(api.ConfCommands) != "[{MaxProtocol TLSv1.2}]" {
		t.Fatalf("api tls = %+v", api)
	}
	var cert *model.Certificate
	for _, c := range cfg.Certificates {
		if c.ID == api.Certificate {
			cert = c
		}
	}
	if cert == nil || cert.Spec.ChainPEM != testFile(t, "enc.crt") || fmt.Sprint(cert.Spec.KeyPasswords) != "[first pw2]" {
		t.Errorf("client certificate = %+v", cert)
	}
	rpc := ups["rpc"].Spec.TLS
	if rpc == nil || !rpc.Verify || rpc.Depth != 3 || rpc.CRL != testFile(t, "crl.pem") || rpc.Ciphers != "HIGH" || rpc.ServerName != "rpc.internal" ||
		rpc.CA != "" || len(rpc.ConfCommands) != 0 {
		t.Errorf("rpc tls = %+v", rpc)
	}
	uw := ups["uw"].Spec.TLS
	if uw == nil || !uw.SNI || uw.MinVersion != "1.3" || uw.Verify {
		t.Errorf("uw tls = %+v", uw)
	}
	var direct *model.Upstream
	for _, u := range cfg.Upstreams {
		if len(u.Spec.Targets) == 1 && u.Spec.Targets[0].Address == "direct.example:8443" {
			direct = u
		}
	}
	// The server's proxy_ssl_name applies here too, as in nginx.
	if direct == nil || direct.Spec.TLS == nil || direct.Spec.TLS.ServerName != "api.internal" || !direct.Spec.TLS.Verify {
		t.Errorf("direct = %+v", direct)
	}
	// Without proxy_ssl_name the target's host is the name.
	var other *model.Upstream
	for _, u := range cfg.Upstreams {
		if len(u.Spec.Targets) == 1 && u.Spec.Targets[0].Address == "other.example:443" {
			other = u
		}
	}
	if other == nil || other.Spec.TLS == nil || other.Spec.TLS.ServerName != "other.example" {
		t.Errorf("other = %+v", other)
	}
	db := ups["db"].Spec.TLS
	if db == nil || fmt.Sprint(db.ALPN) != "[postgresql x]" || !db.SNI || fmt.Sprint(db.ConfCommands) != "[{MinProtocol TLSv1.3}]" {
		t.Errorf("db tls = %+v", db)
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
}

// ssl_password_file opens a server's encrypted certificate key; nginx's
// ssl_conf_command keeps every command in order.
func TestServerPasswordFileAndConfCommands(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    ssl_password_file /etc/nginx/pw;
    server {
        listen 443 ssl;
        ssl_certificate /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_conf_command Options PrioritizeChaCha;
        ssl_conf_command Ciphersuites TLS_CHACHA20_POLY1305_SHA256;
        ssl_certificate_cache max=1;
    }
}
stream {
    server {
        listen 9443 ssl;
        ssl_certificate /etc/nginx/s.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_password_file /etc/nginx/pw2;
        proxy_pass 127.0.0.1:9000;
    }
}`,
		"/etc/nginx/c.pem": testFile(t, "enc.crt"),
		"/etc/nginx/s.pem": testFile(t, "enc.crt"),
		"/etc/nginx/k.pem": testFile(t, "enc.p8.key"),
		"/etc/nginx/pw":    "a\npw2\n",
		"/etc/nginx/pw2":   "pw2",
	})
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Directive, "ssl") && e.Class != importer.Converted && e.Class != importer.Replaced {
			t.Errorf("%s: %s %q", e.Directive, e.Class, e.Note)
		}
	}
	pws := map[string]string{}
	for _, c := range cfg.Certificates {
		pws[c.Name] = fmt.Sprint(c.Spec.KeyPasswords)
	}
	if len(pws) != 2 || pws["c"] != "[a pw2]" || pws["s"] != "[pw2]" {
		t.Errorf("certificate passwords = %v", pws)
	}
	l := cfg.Listeners[0].Spec.TLS
	if fmt.Sprint(l.ConfCommands) != "[{Options PrioritizeChaCha} {Ciphersuites TLS_CHACHA20_POLY1305_SHA256}]" || l.Ciphersuites != "" {
		t.Errorf("listener tls = %+v", l)
	}
}

func testFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// nginx keeps *_ssl_* per location: passes to one upstream with different
// TLS settings get a copy of it each, sending the original's name as Host.
func TestUpstreamTLSPerLocation(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream api { server 127.0.0.1:9001; keepalive 4; }
    server {
        listen 80;
        location /a/ { proxy_ssl_verify off; proxy_pass https://api; }
        location /b/ { proxy_ssl_server_name on; proxy_pass https://api; }
        location /c/ { proxy_pass https://api; }
        location /d/ { proxy_ssl_server_name on; proxy_pass https://api; }
    }
}
stream {
    upstream db { server 127.0.0.1:5432; }
    server { listen 15433; proxy_ssl_alpn x; proxy_pass db; }
}`})
	notes := map[int]string{}
	for _, e := range rep.Entries {
		if e.Directive == "proxy_pass" {
			notes[e.Line] = string(e.Class) + " " + e.Note
		}
	}
	if notes[6] != "converted " || !strings.Contains(notes[7], "a copy of upstream api") || notes[8] != "converted " || notes[9] != "converted " {
		t.Errorf("notes = %v", notes)
	}
	ups := map[string]*model.Upstream{}
	for _, u := range cfg.Upstreams {
		ups[u.Name] = u
	}
	api, cp := ups["api"], ups["api-tls"]
	if len(ups) != 3 || api.Spec.TLS == nil || api.Spec.TLS.SNI || api.Spec.Host != "" {
		t.Fatalf("upstreams = %v, api = %+v", ups, api)
	}
	if cp == nil || cp.Spec.TLS == nil || !cp.Spec.TLS.SNI || cp.Spec.Host != "api" ||
		cp.Spec.Keepalive != api.Spec.Keepalive || fmt.Sprint(cp.Spec.Targets) != fmt.Sprint(api.Spec.Targets) {
		t.Errorf("copy = %+v", cp)
	}
	byPath := map[string]string{}
	for _, r := range cfg.Routes {
		if r.Spec.Action.Proxy != nil {
			byPath[r.Spec.Match.Path.Value] = r.Spec.Action.Proxy.Upstream
		}
	}
	if byPath["/a/"] != api.ID || byPath["/b/"] != cp.ID || byPath["/c/"] != api.ID || byPath["/d/"] != cp.ID {
		t.Errorf("routes = %v", byPath)
	}
	// proxy_ssl is off: no TLS, whatever else is set.
	if ups["db"].Spec.TLS != nil {
		t.Errorf("db tls = %+v", ups["db"].Spec.TLS)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range snap.GetUpstreams() {
		if u.GetId() == cp.ID && u.GetHost() != "api" {
			t.Errorf("copy host = %q", u.GetHost())
		}
	}
}

// Stream return, set, pass, proxy_bind, the rates, proxy_requests and
// proxy_half_close convert to the stream.
func TestStreamContentAndProxyExtras(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    server { listen 127.0.0.1:8080; return 200 ok; }
}
stream {
    upstream db { server 127.0.0.1:5432; }
    server {
        listen 9000;
        set $who $remote_addr;
        return "hi $who\n";
    }
    server {
        listen 9001;
        pass 127.0.0.1:8080;
    }
    server {
        listen 9002;
        listen 9002 udp deferred;
        proxy_bind $remote_addr;
        proxy_upload_rate 10k;
        proxy_download_rate $rate;
        proxy_half_close on;
        proxy_requests 3;
        proxy_responses 1;
        proxy_pass db;
    }
    map $ssl_preread_server_name $route { default db; }
    server {
        listen 9005;
        ssl_preread on;
        proxy_pass $route;
        pass 127.0.0.1:8080;
    }
    server {
        listen 9004;
        proxy_bind 10.0.0.9;
        proxy_bind off;
        proxy_pass db;
    }
    server {
        listen 9003;
        proxy_bind 10.0.0.1 sideways;
        proxy_upload_rate 0;
        proxy_pass db;
        return x;
    }
}`})
	notes := map[string]string{}
	for _, e := range rep.Entries {
		if e.Class != importer.Converted {
			notes[e.Directive] = string(e.Class) + " " + e.Note
		}
	}
	if !strings.Contains(notes["proxy_bind"], "optionally transparent") || !strings.Contains(notes["proxy_pass"], "cannot also proxy_pass") {
		t.Errorf("notes = %v", notes)
	}
	byAddr := map[string]model.StreamSpec{}
	for _, s := range cfg.Streams {
		byAddr[string(s.Spec.Protocol)+s.Spec.Address] = s.Spec
	}
	ret := byAddr["0.0.0.0:9000"]
	if ret.Return == nil || *ret.Return != "hi $who\n" || len(ret.Routes) != 0 ||
		fmt.Sprint(ret.Sets) != "[{who $remote_addr}]" {
		t.Errorf("return stream = %+v", ret)
	}
	if p := byAddr["0.0.0.0:9001"]; p.Pass != "127.0.0.1:8080" || len(p.Routes) != 0 {
		t.Errorf("pass stream = %+v", p)
	}
	tcp, udp := byAddr["0.0.0.0:9002"], byAddr["udp0.0.0.0:9002"]
	if tcp.Bind != "$remote_addr" || tcp.UploadRate != "10k" || tcp.DownloadRate != "$rate" || !tcp.HalfClose ||
		tcp.Requests != 0 || tcp.Responses != nil {
		t.Errorf("tcp stream = %+v", tcp)
	}
	if udp.Requests != 3 || udp.Responses == nil || *udp.Responses != 1 || udp.HalfClose || udp.Bind != "$remote_addr" {
		t.Errorf("udp stream = %+v", udp)
	}
	if o := byAddr["0.0.0.0:9003"]; o.Bind != "" || o.UploadRate != "" || o.Return == nil || len(o.Routes) != 0 {
		t.Errorf("other stream = %+v", o)
	}
	if o := byAddr["0.0.0.0:9005"]; o.Pass == "" || len(o.Routes) != 0 {
		t.Errorf("sni map with pass = %+v", o)
	}
	if o := byAddr["0.0.0.0:9004"]; o.Bind != "" || len(o.Routes) != 1 {
		t.Errorf("bind off stream = %+v", o)
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
}

// listen fastopen=, deferred and multipath, grpc_bind, grpc_ignore_headers,
// uwsgi_string and stream ssl_alpn and ssl_reject_handshake convert.
func TestSmallDirectives(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/ca.pem": testFile(t, "ca.pem"),
		"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 127.0.0.1:9000; }
    server {
        listen 8080 fastopen=256 deferred multipath bind accept_filter=httpready;
        location /g { grpc_bind 127.0.0.1; grpc_ignore_headers X-Accel-Redirect; grpc_pass app; }
        location /u { uwsgi_string "extra"; uwsgi_pass app; }
        location /f { uwsgi_string "x"; fastcgi_pass app; }
        location /s { scgi_string "x"; scgi_pass app; }
        set_real_ip_from unix:;
    }
}
stream {
    upstream db { server 127.0.0.1:5432; }
    server {
        listen 9000 ssl fastopen=5;
        listen 9002 udp deferred;
        ssl_alpn b a;
        ssl_reject_handshake on;
        proxy_pass db;
    }
    server {
        listen 9001 deferred;
        set_real_ip_from unix:;
        ssl_alpn x;
        proxy_pass db;
    }
}`})
	notes := map[string]string{}
	for _, e := range rep.Entries {
		notes[e.Directive] += string(e.Class) + " " + e.Note + ";"
	}
	if !strings.Contains(notes["listen"], "accept_filter ignored") || strings.Contains(notes["listen"], "bind") ||
		strings.Contains(notes["grpc_bind"], string(importer.Unsupported)) || !strings.Contains(notes["grpc_ignore_headers"], string(importer.Replaced)) ||
		!strings.Contains(notes["uwsgi_string"], string(importer.Converted)) || !strings.Contains(notes["scgi_string"], string(importer.Unsupported)) ||
		strings.Contains(notes["server"], "certificate") ||
		notes["set_real_ip_from"] != strings.Repeat(string(importer.Replaced)+" "+unixRealIP+";", 2) {
		t.Errorf("notes = %v", notes)
	}
	l := cfg.Listeners[0].Spec
	if l.ListenOptions != (model.ListenOptions{FastOpen: 256, Deferred: true, Multipath: true}) {
		t.Errorf("listener = %+v", l.ListenOptions)
	}
	actions := map[string]model.Action{}
	for _, r := range cfg.Routes {
		actions[r.Spec.Match.Path.Value] = r.Spec.Action
	}
	if a := actions["/g"]; a.Grpc == nil || a.Grpc.Bind != "127.0.0.1" {
		t.Errorf("grpc = %+v", a.Grpc)
	}
	if a := actions["/u"]; a.Gateway == nil || a.Gateway.UwsgiString != "extra" {
		t.Errorf("uwsgi = %+v", a.Gateway)
	}
	if a := actions["/f"]; a.Gateway == nil || a.Gateway.UwsgiString != "" {
		t.Errorf("fastcgi = %+v", a.Gateway)
	}
	byAddr := map[string]model.StreamSpec{}
	for _, s := range cfg.Streams {
		byAddr[string(s.Spec.Protocol)+s.Spec.Address] = s.Spec
	}
	tls, udp, plain := byAddr["0.0.0.0:9000"], byAddr["udp0.0.0.0:9002"], byAddr["0.0.0.0:9001"]
	if tls.TLS == nil || tls.TLS.DefaultCertificate != "" || !tls.RejectHandshake ||
		fmt.Sprint(tls.ALPN) != "[b a]" || tls.FastOpen != 5 {
		t.Errorf("tls stream = %+v", tls)
	}
	if udp.TLS != nil || udp.RejectHandshake || udp.ALPN != nil || udp.ListenOptions != (model.ListenOptions{}) {
		t.Errorf("udp stream = %+v", udp)
	}
	if plain.ALPN != nil || !plain.Deferred || plain.RealIPFrom != nil {
		t.Errorf("plain stream = %+v", plain)
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
}

func TestOCSPDirectives(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/c.pem":  testFile(t, "cert.pem"),
		"/etc/nginx/k.pem":  testFile(t, "key.pem"),
		"/etc/nginx/ca.pem": testFile(t, "ca.pem"),
		"/etc/nginx/nginx.conf": `events {}
http {
    server {
        listen 443 ssl;
        server_name a.test;
        ssl_certificate /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_stapling_responder http://ocsp.test:8080/x;
        ssl_stapling_verify on;
        ssl_stapling on;
        ssl_trusted_certificate /etc/nginx/ca.pem;
        ssl_verify_client on;
        ssl_client_certificate /etc/nginx/ca.pem;
        ssl_ocsp leaf;
        ssl_ocsp_responder http://ocsp.test/;
        ssl_ocsp_cache shared:one:1m;
        return 200 ok;
    }
    server {
        listen 444 ssl;
        server_name b.test;
        ssl_certificate /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_stapling_verify on;
        ssl_ocsp on;
        ssl_ocsp_cache shared:bad;
        ssl_ocsp_cache shared:bad:lots;
        ssl_certificate_compression on;
        return 200 ok;
    }
}
stream {
    server {
        listen 9000 ssl;
        ssl_certificate /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_verify_client optional;
        ssl_client_certificate /etc/nginx/ca.pem;
        ssl_ocsp on;
        ssl_ocsp_cache shared:two:1m;
        ssl_ocsp_cache off;
        ssl_stapling on;
        ssl_certificate_compression off;
        return ok;
    }
}`})
	tls := map[string]*model.ListenerTLS{}
	for _, l := range cfg.Listeners {
		tls[l.Spec.Address] = l.Spec.TLS
	}
	a := tls["0.0.0.0:443"]
	if s := a.Stapling; s == nil || s.Responder != "http://ocsp.test:8080/x" || !s.Verify || s.Trusted != testFile(t, "ca.pem") {
		t.Errorf("stapling = %+v", a.Stapling)
	}
	if o := a.ClientAuth.OCSP; o == nil || *o != (model.ClientOCSP{Leaf: true, Responder: "http://ocsp.test/", Cache: "one", CacheSize: 4096}) {
		t.Errorf("ocsp = %+v", a.ClientAuth.OCSP)
	}
	// ssl_stapling_verify alone stapled nothing; ssl_ocsp without
	// ssl_verify_client is noted and dropped.
	b := tls["0.0.0.0:444"]
	if b.Stapling != nil || b.ClientAuth != nil || !b.CertificateCompression {
		t.Errorf("b = %+v", b)
	}
	s := cfg.Streams[0].Spec.TLS
	if s.Stapling == nil || s.ClientAuth.OCSP == nil || s.ClientAuth.OCSP.Leaf || s.ClientAuth.OCSP.Cache != "" || s.CertificateCompression {
		t.Errorf("stream tls = %+v", s)
	}
	notes := map[string]string{}
	for _, e := range rep.Entries {
		notes[e.Directive] += string(e.Class) + " " + e.Note + ";"
	}
	if strings.Count(notes["ssl_ocsp_cache"], string(importer.Unsupported)) != 2 || !strings.Contains(notes["return"]+notes["server"], "ssl_ocsp is ignored without ssl_verify_client") {
		t.Errorf("notes = %v", notes)
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
}

func TestEarlyDataECHAndSharedSessionCache(t *testing.T) {
	ech := testFile(t, "ech.pem")
	cfg, rep := convert(t, Files{
		"/etc/nginx/c.pem":   testFile(t, "cert.pem"),
		"/etc/nginx/k.pem":   testFile(t, "key.pem"),
		"/etc/nginx/ech.pem": ech,
		"/etc/nginx/nginx.conf": `events {}
http {
    server {
        listen 443 ssl;
        server_name a.test;
        ssl_certificate /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_early_data on;
        ssl_ech_file /etc/nginx/ech.pem;
        ssl_ech_file /etc/nginx/missing.pem;
        ssl_session_cache builtin:1000 shared:SSL:1m;
        return 200 ok;
    }
    server {
        listen 444 ssl;
        server_name b.test;
        ssl_certificate /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_session_cache builtin;
        return 200 ok;
    }
}
stream {
    server {
        listen 9000 ssl;
        ssl_certificate /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        ssl_session_cache shared:SSL:1m;
        ssl_session_cache off;
        ssl_ech_file /etc/nginx/ech.pem;
        return ok;
    }
}`})
	tls := map[string]*model.ListenerTLS{}
	for _, l := range cfg.Listeners {
		tls[l.Spec.Address] = l.Spec.TLS
	}
	a := tls["0.0.0.0:443"]
	if !a.EarlyData || len(a.ECHKeys) != 1 || a.ECHKeys[0] != ech || a.SessionCacheName != "SSL" || a.SessionCacheSize != 4096 {
		t.Errorf("a = %+v", a)
	}
	if b := tls["0.0.0.0:444"]; b.EarlyData || b.SessionCacheName != "" || b.SessionCacheSize != 20480 {
		t.Errorf("b = %+v", b)
	}
	if s := cfg.Streams[0].Spec.TLS; s.SessionCacheName != "" || s.SessionCacheSize != 0 || len(s.ECHKeys) != 1 {
		t.Errorf("stream = %+v", s)
	}
	notes := map[string]string{}
	for _, e := range rep.Entries {
		notes[e.Directive] += string(e.Class) + " " + e.Note + ";"
	}
	if !strings.Contains(notes["ssl_ech_file"], "not in the upload") {
		t.Errorf("notes = %v", notes["ssl_ech_file"])
	}
	if _, err := compile.Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
}

// proxy_pass with variables goes to a dynamic upstream per resolver and
// TLS, with the target as written after the scheme; resolver in server and
// location is that level's.
func TestProxyPassWithVariables(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    resolver 10.0.0.53;
    upstream app { server 10.0.0.1:80; }
    server {
        listen 80;
        location /a { proxy_pass http://$http_x_host; }
        location /b { proxy_pass http://$host:8080/x$request_uri; }
        location /c { resolver 10.0.0.54 valid=5s; resolver_timeout 2s; proxy_pass https://$host; }
        location /d { proxy_redirect default; proxy_pass ftp://$host; }
        location /e { proxy_redirect off; proxy_pass http://$host; }
        location /g { resolver_timeout 3s; resolver 10.0.0.53; proxy_redirect http://a/ /; proxy_pass http://$host; }
        location /f { proxy_pass http://app; }
    }
}
stream {
    server {
        listen 9000;
        resolver 10.0.0.55;
        proxy_pass $host:9000;
    }
    server {
        listen 9001;
        proxy_pass app.test:$server_port;
    }
}`})
	notes := map[string]string{}
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Directive, "proxy_pass") || strings.HasPrefix(e.Directive, "resolver") {
			notes[fmt.Sprint(e.Directive, e.Line)] = string(e.Class) + " " + e.Note
		}
	}
	want := map[string]string{
		"resolver3":    "converted ",
		"proxy_pass7":  "converted ",
		"proxy_pass8":  "converted ",
		"resolver9":    "replaced only for proxy_pass and tunnel_pass with variables; upstream resolve targets use the http or upstream resolver",
		"proxy_pass9":  "converted ",
		"proxy_pass10": "unsupported the scheme of a target with variables must be http:// or https://",
		"proxy_pass11": "converted ",
		"resolver19":   "replaced only for proxy_pass with variables; upstream resolve targets use the stream block's resolver or their own",
		"proxy_pass20": "converted ",
		"proxy_pass24": "convertedWithNote without a resolver only upstream names and IP addresses work, as in nginx",
	}
	for k, w := range want {
		if notes[k] != w {
			t.Errorf("%s: %q, want %q", k, notes[k], w)
		}
	}
	ups := map[string]*model.Upstream{}
	byID := map[string]*model.Upstream{}
	for _, u := range cfg.Upstreams {
		ups[u.Name] = u
		byID[u.ID] = u
	}
	route := map[string]*model.ProxyAction{}
	for _, r := range cfg.Routes {
		if p := r.Spec.Action.Proxy; p != nil {
			route[r.Spec.Match.Path.Value] = p
		}
	}
	a, b, c, e := route["/a"], route["/b"], route["/c"], route["/e"]
	if a.Target != "$http_x_host" || b.Target != "$host:8080/x$request_uri" || c.Target != "$host" || route["/d"] != nil {
		t.Fatalf("routes = %+v", route)
	}
	if a.Upstream != b.Upstream || a.Upstream != e.Upstream || a.Redirects != nil || e.Redirects == nil || !e.Redirects.Off {
		t.Errorf("a = %+v, e = %+v", a, e)
	}
	g := route["/g"]
	if g.Redirects == nil || g.Redirects.Off || g.Redirects.Default || len(g.Redirects.Rules) != 1 || g.Redirects.Rules[0].Pattern != "http://a/" ||
		!reflect.DeepEqual(byID[g.Upstream].Spec.Resolver, &model.Resolver{Servers: []string{"10.0.0.53"}, Timeout: "3s"}) {
		t.Errorf("g = %+v, resolver = %+v", g, byID[g.Upstream].Spec.Resolver)
	}
	da, dc := byID[a.Upstream], byID[c.Upstream]
	if !da.Spec.Dynamic || !reflect.DeepEqual(da.Spec.Resolver, &model.Resolver{Servers: []string{"10.0.0.53"}}) || da.Spec.TLS != nil {
		t.Errorf("dynamic = %+v", da.Spec)
	}
	if !dc.Spec.Dynamic || dc.Spec.TLS == nil ||
		!reflect.DeepEqual(dc.Spec.Resolver, &model.Resolver{Servers: []string{"10.0.0.54"}, Valid: "5s", Timeout: "2s"}) {
		t.Errorf("tls dynamic = %+v", dc.Spec)
	}
	if ups["app"].Spec.Dynamic || route["/f"].Target != "" {
		t.Errorf("fixed = %+v %+v", ups["app"].Spec, route["/f"])
	}
	var targets []string
	for _, s := range cfg.Streams {
		r := s.Spec.Routes[0]
		u := byID[r.Upstream]
		targets = append(targets, fmt.Sprintf("%s %v %v", r.Target, u.Spec.Dynamic, u.Spec.Resolver))
	}
	streams := []string{"$host:9000 true &{[10.0.0.55]  <nil> <nil> }", "app.test:$server_port true <nil>"}
	if !reflect.DeepEqual(targets, streams) {
		t.Errorf("streams = %q", targets)
	}
}

// Without a resolver, proxy_pass with variables still converts, noted.
func TestProxyPassWithVariablesNoResolver(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    server {
        listen 80;
        location / { proxy_pass http://$host; }
    }
}`})
	for _, e := range rep.Entries {
		if e.Directive == "proxy_pass" && (e.Class != importer.ConvertedWithNote || !strings.Contains(e.Note, "without a resolver")) {
			t.Errorf("%s %s", e.Class, e.Note)
		}
	}
	if u := cfg.Upstreams[0]; !u.Spec.Dynamic || u.Spec.Resolver != nil {
		t.Errorf("upstream = %+v", u.Spec)
	}
}

func TestTunnelPass(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream backend { server 127.0.0.1:9000; }
    server {
        listen 80;
        resolver 127.0.0.53 valid=30s;
        tunnel_connect_timeout 5s;
        tunnel_next_upstream error timeout off;
        location / {
            tunnel_pass;
            tunnel_read_timeout 1m;
            tunnel_send_lowat 4k;
            tunnel_buffer_size 8k;
            tunnel_bind 127.0.0.1;
            tunnel_socket_keepalive on;
            tunnel_socket_rcvbuf 64k;
            tunnel_next_upstream error timeout;
            tunnel_next_upstream_tries 2;
            tunnel_next_upstream_timeout 10s;
        }
        location /fixed { tunnel_pass backend; tunnel_bind 127.0.0.1 transparent; }
        location /unix { tunnel_pass unix:/tmp/s; }
    }
    server {
        listen 81;
        location /x { tunnel_pass $http_x_target; tunnel_next_upstream error http_502; }
    }
}`})
	byPath := map[string]*model.Route{}
	for _, r := range cfg.Routes {
		if _, ok := byPath[r.Spec.Match.Path.Value]; !ok {
			byPath[r.Spec.Match.Path.Value] = r
		}
	}
	a := byPath["/"].Spec.Action
	if a.Type != model.ActionTunnel || a.Tunnel == nil {
		t.Fatalf("/ action = %+v", a)
	}
	p := a.Tunnel
	if p.Target != "$host:$request_port" {
		t.Errorf("target = %q", p.Target)
	}
	var up *model.Upstream
	for _, u := range cfg.Upstreams {
		if u.ID == p.Upstream {
			up = u
		}
	}
	if up == nil || !up.Spec.Dynamic || up.Spec.Resolver == nil || up.Spec.Resolver.Valid != "30s" {
		t.Errorf("upstream = %+v", up)
	}
	if p.Timeouts.Connect != "5s" || p.Timeouts.Read != "1m" || p.Bind != "127.0.0.1" || !p.SocketKeepalive ||
		p.Socket == nil || p.Socket.Rcvbuf != "64k" || p.NextUpstreamTimeout != "10s" {
		t.Errorf("tunnel = %+v", p)
	}
	if p.Retry == nil || !slices.Equal(p.Retry.On, []string{"error", "timeout"}) || p.Retry.Tries != 2 {
		t.Errorf("retry = %+v", p.Retry)
	}
	var other *model.ProxyAction
	for _, r := range cfg.Routes {
		if r.Spec.Action.Type == model.ActionTunnel && r.Spec.Action.Tunnel.Target == "$http_x_target" {
			other = r.Spec.Action.Tunnel
		}
	}
	// No resolver there, so another dynamic upstream; http_502 is not a
	// tunnel condition.
	if other == nil || other.Upstream == p.Upstream || other.Retry == nil || !slices.Equal(other.Retry.On, []string{"error"}) {
		t.Errorf("listen 81 tunnel = %+v", other)
	}
	f := byPath["/fixed"].Spec.Action
	if f.Type != model.ActionTunnel || f.Tunnel.Target != "" || f.Tunnel.Upstream == p.Upstream {
		t.Errorf("/fixed = %+v", f.Tunnel)
	}
	unix := ""
	if u := byPath["/unix"]; u != nil && u.Spec.Action.Type == model.ActionTunnel {
		for _, up := range cfg.Upstreams {
			if up.ID == u.Spec.Action.Tunnel.Upstream {
				unix = up.Spec.Targets[0].Address
			}
		}
	}
	if unix != "unix:/tmp/s" {
		t.Errorf("/unix target = %q", unix)
	}
	want := map[string]string{
		"tunnel_pass:10":             "converted ",
		"tunnel_send_lowat:12":       "replaced SO_SNDLOWAT",
		"tunnel_buffer_size:13":      "replaced the proxy uses fixed buffers",
		"tunnel_bind:21":             "converted ",
		"tunnel_pass:21":             "converted ",
		"tunnel_pass:22":             "converted ",
		"tunnel_next_upstream:8":     "converted ",
		"tunnel_connect_timeout:7":   "converted ",
		"tunnel_socket_keepalive:15": "converted ",
		"tunnel_pass:26":             "convertedWithNote without a resolver",
	}
	for _, e := range rep.Entries {
		k := fmt.Sprintf("%s:%d", e.Directive, e.Line)
		if w, ok := want[k]; ok {
			if got := string(e.Class) + " " + e.Note; !strings.HasPrefix(got, w) {
				t.Errorf("%s: %q, want prefix %q", k, got, w)
			}
			delete(want, k)
		}
	}
	for k := range want {
		t.Errorf("no report entry for %s", k)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	tunnels := 0
	for _, st := range snap.Sites {
		for _, r := range st.Routes {
			if r.GetAction().GetTunnel() != nil {
				tunnels++
			}
		}
	}
	if tunnels != 4 {
		t.Errorf("tunnels in the snapshot = %d", tunnels)
	}
}

func TestJSONSetAndBrowsers(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    json_set $user_name $request_body user.name;
    json_set $first_role $http_x_json "roles[0]";
    json_set $bad $http_x_json a.;
    json_max_depth 8;
    modern_browser gecko 27.0;
    modern_browser_value yes;
    server {
        listen 80;
        location / { return 200 "$user_name"; }
        location /b {
            modern_browser msie 9.0.1;
            modern_browser Safari 600;
            ancient_browser Lynx;
            ancient_browser Links netscape4;
            ancient_browser_value old;
            return 200 "$modern_browser";
        }
        location /u { modern_browser unlisted; return 200 "$ancient_browser"; }
        location /x { modern_browser chrome 1; modern_browser gecko 4295; modern_browser; }
    }
}`})
	notes := map[string]string{}
	for _, e := range rep.Entries {
		notes[fmt.Sprintf("%s:%d", e.Directive, e.Line)] += string(e.Class) + " " + e.Note + "|"
	}
	for k, w := range map[string]string{
		"json_set:3":               "converted |",
		"json_set:4":               "converted |",
		"json_set:5":               "unsupported path \"a.\" is not a valid path|",
		"json_max_depth:6":         "converted |",
		"modern_browser:7":         "converted |",
		"modern_browser:13":        "converted |",
		"modern_browser:14":        "converted |",
		"ancient_browser:15":       "converted |",
		"ancient_browser_value:17": "converted |",
		"modern_browser:20":        "converted |",
		"modern_browser:21":        "unsupported needs a known browser and a version|unsupported needs a known browser and a version|unsupported needs a browser and a version, or unlisted|",
	} {
		if notes[k] != w {
			t.Errorf("%s: %q, want %q", k, notes[k], w)
		}
	}
	var lookups []string
	for _, l := range cfg.Lookups {
		if l.Spec.Type == model.LookupJSON {
			lookups = append(lookups, fmt.Sprintf("%s %s %s %d", l.VariableName(), l.Spec.Source, l.Spec.JSON.Path, l.Spec.JSON.MaxDepth))
		}
	}
	if w := []string{"user_name $request_body user.name 8", "first_role $http_x_json roles[0] 8"}; !slices.Equal(lookups, w) {
		t.Errorf("lookups %q, want %q", lookups, w)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]*snapshotv1.Browsers{}
	for _, st := range snap.Sites {
		for _, r := range st.Routes {
			p := r.GetPath().GetValue()
			if _, ok := byPath[p]; !ok {
				byPath[p] = r.GetHttp().GetBrowsers()
			}
		}
	}
	got := func(p string) string {
		b := byPath[p]
		var m []string
		for _, x := range b.GetModern() {
			m = append(m, fmt.Sprintf("%s=%d", x.GetName(), x.GetVersion()))
		}
		return fmt.Sprintf("%v %v %v %v %q %q", m, b.GetModernUnlisted(), b.GetAncient(), b.GetNetscape4(), b.GetModernValue(), b.GetAncientValue())
	}
	for p, w := range map[string]string{
		"/":  `[NAME_GECKO=27000000] false [] false "yes" ""`,
		"/b": `[NAME_MSIE=9000100 NAME_SAFARI=600000000] false [Lynx Links] true "yes" "old"`,
		"/u": `[] true [] false "yes" ""`,
		"/x": `[NAME_GECKO=27000000] false [] false "yes" ""`,
	} {
		if g := got(p); g != w {
			t.Errorf("%s: %s, want %s", p, g, w)
		}
	}
	if byPath["/"].AncientValue != nil {
		t.Error("/ has an ancient value")
	}
}

func TestImageFilter(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    image_filter_buffer 2m;
    image_filter_jpeg_quality 50;
    server {
        listen 80;
        root /srv;
        image_filter resize 100 $arg_h;
        image_filter_webp_quality 60;
        location /r/ {
            image_filter rotate 90;
            image_filter_sharpen abc;
            image_filter_transparency off;
            image_filter_interlace on;
        }
        location /c/ {
            image_filter crop 10 20;
            image_filter rotate 180;
            location /c/in/ { image_filter_jpeg_quality 80; }
        }
        location /cr/ {
            image_filter rotate 270;
            image_filter crop 1 2;
        }
        location /s/ { image_filter size; }
        location /off/ { image_filter off; }
        location /bad/ { image_filter resize 1; }
    }
}`})
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Directive, "image_filter") && e.Class != importer.Converted && e.Line != 27 {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
		if e.Line == 27 && e.Directive == "image_filter" && e.Class != importer.Unsupported {
			t.Errorf("bad: %s", e.Class)
		}
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	site := snap.GetSites()[0]
	if i := site.GetFilters().GetImage(); i.GetMode() != snapshotv1.ImageFilter_MODE_RESIZE || i.GetHeight() != "$arg_h" || i.GetBufferSize() != 2<<20 || i.GetJpegQuality() != "50" || i.GetWebpQuality() != "60" {
		t.Errorf("site image = %v", i)
	}
	got := map[string]string{}
	routes := site.GetRoutes()
	for len(routes) > 0 {
		r := routes[0]
		routes = append(routes[1:], r.GetChildren()...)
		i := r.GetFilters().GetImage()
		got[r.GetPath().GetValue()] = fmt.Sprintf("%v %s %s %s %s %s %v %v %d", i.GetMode(), i.GetWidth(), i.GetHeight(), i.GetAngle(), i.GetJpegQuality(), i.GetSharpen(), i.GetNoTransparency(), i.GetInterlace(), i.GetBufferSize())
	}
	// image_filter replaces the level's mode and size; a rotate after a
	// resize or crop keeps that mode and turns it too.
	for p, w := range map[string]string{
		"/r/":    "MODE_ROTATE   90 50 abc true true 2097152",
		"/c/":    "MODE_CROP 10 20 180 50  false false 2097152",
		"/c/in/": "MODE_CROP 10 20 180 80  false false 2097152",
		"/cr/":   "MODE_CROP 1 2 270 50  false false 2097152",
		"/s/":    "MODE_SIZE    50  false false 2097152",
		"/off/":  "MODE_UNSPECIFIED      false false 0",
		"/bad/":  "MODE_RESIZE 100 $arg_h  50  false false 2097152",
	} {
		if got[p] != w {
			t.Errorf("%s: %q, want %q", p, got[p], w)
		}
	}
}

func TestMP4(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    mp4_buffer_size 1m;
    server {
        listen 80;
        root /srv;
        mp4_start_key_frame on;
        location /v/ {
            mp4;
            flv;
            mp4_max_buffer_size 20m;
            location /v/inner/ { }
        }
        location /plain/ { }
        location /off/ { mp4; mp4_start_key_frame off; }
    }
}`})
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Directive, "mp4") && e.Class != importer.Converted {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	got := map[string]string{}
	for _, r := range cfg.Routes {
		if st := r.Spec.Action.Static; st != nil {
			got[r.Spec.Match.Path.Value] = fmt.Sprintf("%+v %v", st.MP4, st.FLV)
		}
	}
	for p, w := range map[string]string{
		"/v/":       "&{BufferSize:1m MaxBufferSize:20m StartKeyFrame:true} true",
		"/v/inner/": "<nil> false",
		"/plain/":   "<nil> false",
		"/off/":     "&{BufferSize:1m MaxBufferSize: StartKeyFrame:false} false",
	} {
		if got[p] != w {
			t.Errorf("%s: %s, want %s", p, got[p], w)
		}
	}
}

func TestStreamProxyProtocolVersion(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
stream {
    upstream db { server 127.0.0.1:5432; }
    server { listen 9000; proxy_protocol on; proxy_pass db; }
    server { listen 9001; proxy_protocol v2; proxy_pass db; }
    server { listen 9002; proxy_protocol off; proxy_pass db; }
}`})
	got := ""
	for _, s := range cfg.Streams {
		got += fmt.Sprintf("%s=%t/%t ", s.Spec.Address, s.Spec.ProxyProtocol, s.Spec.ProxyProtocolV2)
	}
	if got != "0.0.0.0:9000=true/false 0.0.0.0:9001=true/true 0.0.0.0:9002=false/false " {
		t.Errorf("streams: %s", got)
	}
}

func TestBindTransparent(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 10.0.0.2; }
    server {
        listen 80;
        location /a/ { proxy_bind $remote_addr transparent; proxy_pass http://app; }
        location /b/ { proxy_bind 10.0.0.1; proxy_pass http://app; }
        location /c/ { fastcgi_bind $remote_addr transparent; fastcgi_pass app; }
        location /d/ { tunnel_pass app; tunnel_bind $remote_addr transparent; }
    }
}
stream {
    upstream db { server 10.0.0.3:5432; }
    server { listen 9001; proxy_bind $remote_addr transparent; proxy_pass db; }
    server { listen 9002; proxy_bind 10.0.0.1; proxy_pass db; }
}`})
	for _, e := range rep.Entries {
		if strings.HasSuffix(e.Directive, "_bind") && e.Class != importer.Converted {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	got := map[string]string{}
	for _, r := range cfg.Routes {
		a := r.Spec.Action
		switch {
		case a.Proxy != nil:
			got[r.Spec.Match.Path.Value] = fmt.Sprintf("%s %v", a.Proxy.Bind, a.Proxy.BindTransparent)
		case a.Gateway != nil:
			got[r.Spec.Match.Path.Value] = fmt.Sprintf("%s %v", a.Gateway.Bind, a.Gateway.BindTransparent)
		case a.Tunnel != nil:
			got[r.Spec.Match.Path.Value] = fmt.Sprintf("%s %v", a.Tunnel.Bind, a.Tunnel.BindTransparent)
		}
	}
	for _, s := range cfg.Streams {
		got[s.Spec.Address] = fmt.Sprintf("%s %v", s.Spec.Bind, s.Spec.BindTransparent)
	}
	for k, w := range map[string]string{
		"/a/": "$remote_addr true", "/b/": "10.0.0.1 false", "/c/": "$remote_addr true", "/d/": "$remote_addr true",
		"0.0.0.0:9001": "$remote_addr true", "0.0.0.0:9002": "10.0.0.1 false",
	} {
		if got[k] != w {
			t.Errorf("%s = %q, want %q", k, got[k], w)
		}
	}
}

// TestCacheConditions: the arguments stay templates, so set and map
// variables and the upstream's headers work as in nginx.
func TestCacheConditions(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    proxy_cache_path /var/cache/nginx keys_zone=c:1m;
    map $http_cookie $logged_in { default 0; ~session 1; }
    server {
        listen 80;
        location / {
            set $skip 0;
            if ($request_method = POST) { set $skip 1; }
            proxy_cache c;
            proxy_cache_bypass $skip $logged_in;
            proxy_no_cache $skip $upstream_http_x_private;
            proxy_pass http://10.0.0.1;
        }
    }
}`,
	})
	var cache *model.CachePolicy
	for _, p := range cfg.Policies {
		if p.Spec.Cache != nil {
			cache = p.Spec.Cache
		}
		if es := model.Validate(p); es != nil {
			t.Errorf("%s: %v", p.Name, es)
		}
	}
	if cache == nil || !slices.Equal(cache.BypassWhen, []string{"$skip", "$logged_in"}) ||
		!slices.Equal(cache.NoStoreWhen, []string{"$skip", "$upstream_http_x_private"}) {
		t.Fatalf("cache = %+v", cache)
	}
	for _, e := range rep.Entries {
		if (e.Directive == "proxy_cache_bypass" || e.Directive == "proxy_no_cache") && e.Class != importer.Converted {
			t.Errorf("%s = %s %s", e.Directive, e.Class, e.Note)
		}
	}
}

func TestPassHasURI(t *testing.T) {
	for target, want := range map[string]bool{
		"http://app":                 false,
		"http://app/":                true,
		"https://app/x":              true,
		"http://unix:/run/a.sock":    false,
		"http://unix:/run/a.sock:/x": true,
		"http://$backend/x":          false,
	} {
		if got := passHasURI(target); got != want {
			t.Errorf("%s = %v", target, got)
		}
	}
}

// TestPassInsideIf: every *_pass nginx allows inside if becomes the
// action of the if's route.
func TestPassInsideIf(t *testing.T) {
	cfg, rep := convert(t, Files{
		"/etc/nginx/nginx.conf": `events {}
http {
    upstream app { server 10.0.0.1:80; }
    server {
        listen 80;
        location / {
            memcached_key $uri;
            if ($http_x_grpc) { grpc_pass grpc://app; }
            if ($http_x_mem) { memcached_pass app; }
            if ($http_x_tunnel) { tunnel_pass app; }
            proxy_pass http://app;
        }
    }
}`,
	})
	got := map[model.ActionType]*model.Route{}
	for _, r := range cfg.Routes {
		got[r.Spec.Action.Type] = r
		if es := model.Validate(r); es != nil {
			t.Errorf("%s: %v", r.Name, es)
		}
	}
	for _, want := range []model.ActionType{model.ActionProxy, model.ActionGrpc, model.ActionMemcached, model.ActionTunnel} {
		if got[want] == nil {
			t.Errorf("no %s route", want)
		}
	}
	if m := got[model.ActionMemcached]; m != nil && m.Spec.Action.Memcached.Key != "$uri" {
		t.Errorf("memcached = %+v", m.Spec.Action.Memcached)
	}
	for _, e := range rep.Entries {
		if strings.HasSuffix(e.Directive, "_pass") && e.Class != importer.Converted {
			t.Errorf("%s = %s %s", e.Directive, e.Class, e.Note)
		}
	}
}

// TestDebianLayoutArchive: an archive of /etc/nginx with sites-enabled
// symlinks into sites-available converts only the enabled sites; an
// include whose files the upload lacks is reported.
func TestDebianLayoutArchive(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	file := func(name, body string) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	file("./nginx.conf", "events {}\nhttp {\n\tinclude /etc/nginx/conf.d/*.conf;\n\tinclude /etc/nginx/sites-enabled/*;\n\tinclude /etc/nginx/modules-enabled/*.conf;\n}\n")
	file("./conf.d/c.conf", "server { listen 80; server_name c.test; return 200 c; }\n")
	file("./sites-available/a", "server { listen 80; server_name a.test; return 200 a; }\n")
	file("./sites-available/off", "server { listen 80; server_name off.test; return 200 off; }\n")
	_ = tw.WriteHeader(&tar.Header{Name: "./sites-enabled/a", Linkname: "/etc/nginx/sites-available/a", Typeflag: tar.TypeSymlink})
	_ = tw.Close()
	_ = gz.Close()
	files, main, err := Load(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	tree, err := Parse(files, main)
	if err != nil {
		t.Fatal(err)
	}
	cfg, rep := Convert(tree, files)
	var names []string
	for _, s := range cfg.Sites {
		names = append(names, s.Name)
	}
	slices.Sort(names)
	if strings.Join(names, ",") != "a-test,c-test" {
		t.Errorf("sites %v", names)
	}
	for _, e := range rep.Entries {
		if e.Directive == "include" && (e.Class != importer.ConvertedWithNote || !strings.Contains(e.Note, "matches no file")) {
			t.Errorf("include entry %+v", e)
		}
	}
}

func TestUnixSocketTargets(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    upstream app {
        server unix:/run/app.sock weight=2;
        server 127.0.0.1:8080 backup;
    }
    server {
        listen 80;
        location / { proxy_pass http://app; }
        location /direct/ { proxy_pass http://unix:/run/direct.sock:/v1/; }
        location ~ \.php$ { fastcgi_pass unix:/run/php/php-fpm.sock; }
    }
}`})
	if rep.Counts[importer.Unsupported] != 0 {
		t.Errorf("unsupported: %+v", rep.Entries)
	}
	got := map[string]model.Target{}
	for _, u := range cfg.Upstreams {
		for _, tg := range u.Spec.Targets {
			got[tg.Address] = tg
		}
	}
	if got["unix:/run/app.sock"].Weight != 2 || !got["127.0.0.1:8080"].Backup {
		t.Errorf("upstream app: %v", got)
	}
	for _, want := range []string{"unix:/run/direct.sock", "unix:/run/php/php-fpm.sock"} {
		if _, ok := got[want]; !ok {
			t.Errorf("no target %s in %v", want, got)
		}
	}
	for _, r := range cfg.Routes {
		if r.Spec.Match.Path.Value != "/direct/" {
			continue
		}
		if len(r.Spec.Rewrite) != 1 || r.Spec.Rewrite[0].Replacement != "/v1/$1" {
			t.Errorf("/direct/ rewrite: %+v", r.Spec.Rewrite)
		}
	}
}

// add_header goes beside the upstream's header, so a value that expands to
// nothing leaves that one alone; only Last-Modified and ETag replace.
func TestAddHeaderKeepsUpstreamHeaders(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `http {
    map $upstream_http_cross_origin_opener_policy $coop { default ""; "" same-origin; }
    server {
        listen 80;
        location / {
            add_header Cross-Origin-Opener-Policy $coop always;
            add_header X-A 1;
            add_header ETag "";
            proxy_pass http://127.0.0.1:8080;
        }
    }
}`})
	var got *model.HeaderOps
	for _, p := range cfg.Policies {
		if p.Spec.Headers != nil {
			got = &p.Spec.Headers.Response
		}
	}
	if got == nil || len(got.Add) != 2 || got.Add[0].Name != "Cross-Origin-Opener-Policy" || !got.Add[0].Always ||
		got.Add[1].Name != "X-A" || got.Add[1].Always {
		t.Fatalf("response = %+v", got)
	}
	if v, ok := got.Set["ETag"]; !ok || v != "" || len(got.Set) != 1 {
		t.Errorf("set = %+v", got.Set)
	}
}

// The preferred encoding is nginx's, not the order of the directives.
func TestEncodingOrder(t *testing.T) {
	cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": `http {
    gzip on;
    brotli on;
    zstd on;
    server { listen 80; location / { return 200 a; } location /b/ { zstd off; return 200 b; } }
}`})
	var got []string
	for _, p := range cfg.Policies {
		if p.Spec.Compression != nil {
			got = append(got, strings.Join(p.Spec.Compression.Encodings, " "))
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"br gzip", "zstd br gzip"}) {
		t.Errorf("encodings = %q", got)
	}
}

// Without default_type nginx sends text/plain, not Proxelo's
// application/octet-stream; a configured one wins.
func TestDefaultTypeIsNginxs(t *testing.T) {
	for conf, want := range map[string]string{
		"":                                       "text/plain",
		"default_type application/octet-stream;": "application/octet-stream",
	} {
		cfg, _ := convert(t, Files{"/etc/nginx/nginx.conf": "http { " + conf + ` server { listen 80; location / { return 200 a; } } }`})
		if h := cfg.Sites[0].Spec.HTTP; h == nil || h.DefaultType != want {
			t.Errorf("%q: http = %+v, want %s", conf, h, want)
		}
	}
}

// 4294967496 is 200 in 32 bits: a status out of range must not wrap.
func TestReturnStatusOutOfRange(t *testing.T) {
	if r, ok := returnAction([]string{"4294967496", "a"}); ok {
		t.Errorf("status and text = %+v", r)
	}
	if r, _ := returnAction([]string{"4294967496"}); r == nil || r.Status != 302 {
		t.Errorf("status only = %+v", r)
	}
	if r, ok := returnAction([]string{"404", "a"}); !ok || r.Status != 404 || r.Text != "a" {
		t.Errorf("404 = %+v", r)
	}
}
