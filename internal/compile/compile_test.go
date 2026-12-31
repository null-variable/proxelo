package compile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	snapshotv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/snapshot/v1"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/null-variable/proxelo/internal/model"
)

var update = flag.Bool("update", false, "rewrite golden files")

func meta(id, name string) model.Meta { return model.Meta{ID: id, Name: name} }

func validConfig() model.Config {
	return model.Config{
		Listeners: []*model.Listener{{Meta: meta("lst_http", "http"), Spec: model.ListenerSpec{Address: "0.0.0.0:80", DefaultSite: "site_web"}}},
		Sites: []*model.Site{{Meta: meta("site_web", "web"), Spec: model.SiteSpec{
			Listeners: []string{"lst_http"},
			Hostnames: []model.HostMatch{{Type: model.HostExact, Value: "example.com"}},
			Routes:    []string{"rt_api", "rt_root"},
		}}},
		Routes: []*model.Route{
			{Meta: meta("rt_api", "api"), Spec: model.RouteSpec{
				Match:  model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/api/"}},
				Action: model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "up_api"}},
			}},
			{Meta: meta("rt_root", "root"), Spec: model.RouteSpec{
				Match:  model.Match{Path: model.PathMatch{Type: model.PathExact, Value: "/"}},
				Action: model.Action{Type: model.ActionStatic, Static: &model.StaticAction{Root: "/srv/www"}},
			}},
		},
		Upstreams: []*model.Upstream{{Meta: meta("up_api", "api"), Spec: model.UpstreamSpec{Targets: []model.Target{{Address: "10.0.0.1:8080"}}}}},
	}
}

func TestCompileResolvesReferences(t *testing.T) {
	snap, err := Compile(validConfig(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if snap.GetRevision() != 3 {
		t.Fatalf("revision = %d", snap.GetRevision())
	}
	if got := snap.GetListeners()[0].GetDefaultSite(); got != 0 {
		t.Fatalf("default site = %d", got)
	}
	r := snap.GetSites()[0].GetRoutes()
	if r[0].GetPath().GetKind() != snapshotv1.PathMatch_KIND_PREFIX || r[0].GetAction().GetProxy().GetUpstream() != 0 {
		t.Fatalf("route 0 = %v", r[0])
	}
	if r[1].GetPath().GetKind() != snapshotv1.PathMatch_KIND_EXACT || r[1].GetAction().GetStatic().GetRoot() != "/srv/www" {
		t.Fatalf("route 1 = %v", r[1])
	}
	if w := snap.GetUpstreams()[0].GetTargets()[0].GetWeight(); w != 1 {
		t.Fatalf("default weight = %d", w)
	}
}

func TestCompileMatchKinds(t *testing.T) {
	c := validConfig()
	c.Sites[0].Spec.Hostnames = []model.HostMatch{
		{Type: model.HostExact, Value: "example.com"},
		{Type: model.HostWildcard, Value: "*.example.com"},
		{Type: model.HostRegex, Value: `^(www\.)?example\.net$`},
	}
	c.Routes[0].Spec.Match.Path = model.PathMatch{Type: model.PathPrefixPriority, Value: "/static/"}
	c.Routes[1].Spec.Match.Path = model.PathMatch{Type: model.PathRegexCI, Value: `\.(png|jpg)$`}
	snap, err := Compile(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	hosts := snap.GetSites()[0].GetHostnames()
	wantHosts := []snapshotv1.HostMatch_Kind{snapshotv1.HostMatch_KIND_EXACT, snapshotv1.HostMatch_KIND_WILDCARD, snapshotv1.HostMatch_KIND_REGEX}
	for i, k := range wantHosts {
		if hosts[i].GetKind() != k || hosts[i].GetValue() != c.Sites[0].Spec.Hostnames[i].Value {
			t.Fatalf("hostnames[%d] = %v", i, hosts[i])
		}
	}
	r := snap.GetSites()[0].GetRoutes()
	if r[0].GetPath().GetKind() != snapshotv1.PathMatch_KIND_PREFIX_PRIORITY || r[1].GetPath().GetKind() != snapshotv1.PathMatch_KIND_REGEX_CI {
		t.Fatalf("routes = %v", r)
	}
}

func TestHashCoversSnapshotWithoutHash(t *testing.T) {
	snap, err := Compile(validConfig(), 1)
	if err != nil {
		t.Fatal(err)
	}
	c := proto.Clone(snap).(*snapshotv1.Snapshot)
	c.Hash = nil
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if !bytes.Equal(snap.GetHash(), sum[:]) {
		t.Fatal("hash does not match serialized snapshot")
	}
}

func TestOutputIndependentOfInputOrder(t *testing.T) {
	a := validConfig()
	a.Upstreams = append(a.Upstreams, &model.Upstream{Meta: meta("up_b", "b"), Spec: model.UpstreamSpec{Targets: []model.Target{{Address: "10.0.0.2:80"}}}})
	b := validConfig()
	b.Upstreams = append([]*model.Upstream{{Meta: meta("up_b", "b"), Spec: model.UpstreamSpec{Targets: []model.Target{{Address: "10.0.0.2:80"}}}}}, b.Upstreams...)
	b.Routes[0], b.Routes[1] = b.Routes[1], b.Routes[0]
	sa, err := Compile(a, 1)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := Compile(b, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sa.GetHash(), sb.GetHash()) {
		t.Fatal("hash depends on input order")
	}
}

func TestDisabledResources(t *testing.T) {
	off := false

	cfg := validConfig()
	cfg.Routes[1].Enabled = &off
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(snap.GetSites()[0].GetRoutes()); n != 1 {
		t.Fatalf("routes = %d, want disabled route dropped", n)
	}

	cfg = validConfig()
	cfg.Upstreams[0].Enabled = &off
	_, err = Compile(cfg, 1)
	wantPaths(t, err, "routes[rt_api].spec.action.proxy.upstream")
	if !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("err = %v, want it to say the upstream is disabled", err)
	}
}

func TestCompileErrors(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*model.Config)
		paths  []string
	}{
		{"unknown default site", func(c *model.Config) { c.Listeners[0].Spec.DefaultSite = "nope" }, []string{"listeners[lst_http].spec.defaultSite"}},
		{"unknown listener", func(c *model.Config) { c.Sites[0].Spec.Listeners = []string{"nope"} }, []string{"sites[site_web].spec.listeners[0]"}},
		{"unknown route", func(c *model.Config) { c.Sites[0].Spec.Routes[1] = "nope" }, []string{"sites[site_web].spec.routes[1]"}},
		{"unknown upstream", func(c *model.Config) { c.Routes[0].Spec.Action.Proxy.Upstream = "nope" }, []string{"routes[rt_api].spec.action.proxy.upstream"}},
		{"bad path type", func(c *model.Config) { c.Routes[0].Spec.Match.Path.Type = "glob" }, []string{"routes[rt_api].spec.match.path.type"}},
		{"empty regex", func(c *model.Config) {
			c.Routes[0].Spec.Match.Path = model.PathMatch{Type: model.PathRegex}
		}, []string{"routes[rt_api].spec.match.path.value"}},
		{"prefix priority duplicates prefix", func(c *model.Config) {
			c.Routes[1].Spec.Match.Path = c.Routes[0].Spec.Match.Path
			c.Routes[1].Spec.Match.Path.Type = model.PathPrefixPriority
		}, []string{"sites[site_web].spec.routes[1]"}},
		{"bad wildcard", func(c *model.Config) {
			c.Sites[0].Spec.Hostnames = []model.HostMatch{{Type: model.HostWildcard, Value: "a.*.com"}}
		}, []string{"sites[site_web].spec.hostnames[0].value"}},
		{"uppercase exact host", func(c *model.Config) {
			c.Sites[0].Spec.Hostnames = []model.HostMatch{{Type: model.HostExact, Value: ""}, {Type: model.HostExact, Value: "A.com"}}
		}, []string{"sites[site_web].spec.hostnames[1].value"}},
		{"bad host type", func(c *model.Config) {
			c.Sites[0].Spec.Hostnames = []model.HostMatch{{Type: "glob", Value: "a.com"}}
		}, []string{"sites[site_web].spec.hostnames[0].type"}},
		{"action type mismatch", func(c *model.Config) { c.Routes[1].Spec.Action.Type = model.ActionProxy }, []string{"routes[rt_root].spec.action.static", "routes[rt_root].spec.action.proxy"}},
		{"empty upstream", func(c *model.Config) { c.Upstreams[0].Spec.Targets = nil }, []string{"upstreams[up_api].spec.targets"}},
		{"duplicate id", func(c *model.Config) { c.Sites = append(c.Sites, c.Sites[0]) }, []string{"sites[site_web]"}},
		{"same path twice in a site", func(c *model.Config) {
			c.Routes[1].Spec.Match.Path = c.Routes[0].Spec.Match.Path
		}, []string{"sites[site_web].spec.routes[1]"}},
		{"hostname served twice on a listener", func(c *model.Config) {
			s := *c.Sites[0]
			s.Meta = meta("site_other", "other")
			s.Spec.Routes = nil
			c.Sites = append(c.Sites, &s)
		}, []string{"sites[site_web].spec.hostnames[0]"}},
		{"errors are collected", func(c *model.Config) {
			c.Listeners[0].Spec.DefaultSite = "nope"
			c.Upstreams[0].Spec.Targets[0].Address = "no-port"
		}, []string{"listeners[lst_http].spec.defaultSite", "upstreams[up_api].spec.targets[0].address"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.mutate(&cfg)
			_, err := Compile(cfg, 1)
			wantPaths(t, err, tc.paths...)
		})
	}
}

func wantPaths(t *testing.T, err error, paths ...string) {
	t.Helper()
	var fe model.FieldErrors
	if !errors.As(err, &fe) {
		t.Fatalf("err = %v, want model.FieldErrors", err)
	}
	got := map[string]bool{}
	for _, e := range fe {
		got[e.Path] = true
	}
	for _, p := range paths {
		if !got[p] {
			t.Fatalf("errors %v do not include path %q", fe, p)
		}
	}
	if len(got) != len(paths) {
		t.Fatalf("errors = %v, want only paths %v", fe, paths)
	}
}

// TestGolden compiles every testdata/*.json resource file and compares the
// snapshot with testdata/*.golden. Run with -update to rewrite them.
func TestGolden(t *testing.T) {
	files, err := filepath.Glob("testdata/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no golden inputs")
	}
	for _, in := range files {
		t.Run(filepath.Base(in), func(t *testing.T) {
			raw, err := os.ReadFile(in)
			if err != nil {
				t.Fatal(err)
			}
			var cfg model.Config
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			snap, err := Compile(cfg, 1)
			if err != nil {
				t.Fatal(err)
			}
			got := goldenText(t, snap)
			out := strings.TrimSuffix(in, ".json") + ".golden"
			if *update {
				if err := os.WriteFile(out, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("snapshot differs from %s (run go test -update)\ngot:\n%s", out, got)
			}
		})
	}
}

// goldenText renders snap as indented JSON. protojson output is deliberately
// unstable in whitespace, so it is re-indented with encoding/json.
func goldenText(t *testing.T, snap *snapshotv1.Snapshot) []byte {
	t.Helper()
	b, err := protojson.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		t.Fatal(err)
	}
	buf.WriteByte('\n')
	return buf.Bytes()
}

func TestCompileUpstreamFeatures(t *testing.T) {
	cfg := validConfig()
	cfg.Upstreams[0].Spec = model.UpstreamSpec{
		Targets: []model.Target{
			{Address: "10.0.0.1:8080", MaxConns: 10, SlowStart: "30s", Route: "a", Zone: "z1", Service: "shop/web"},
			{Address: "api.internal:8080", Resolve: true, ResolveInterval: "10s", Down: true},
		},
		Balancing:   model.Balancing{Algorithm: model.HashConsistent, Key: "$request_uri"},
		HealthCheck: &model.HealthCheck{Path: "/healthz", Statuses: []string{"200", "300-399"}, Fails: 3},
		PreferZone:  true,
		Sticky:      &model.Sticky{Type: model.StickyRoute, Route: []string{"$cookie_route"}},
		Queue:       model.Queue{Size: 50, Timeout: "5s"},
		Keepalive:   model.Keepalive{MaxAge: "10m"},
	}
	if es := model.Validate(cfg.Upstreams[0]); len(es) > 0 {
		t.Fatal(es)
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	u := snap.GetUpstreams()[0]
	if u.GetBalancing() != snapshotv1.Upstream_BALANCING_HASH_CONSISTENT || u.GetHashKey() != "$request_uri" {
		t.Fatalf("balancing = %v %q", u.GetBalancing(), u.GetHashKey())
	}
	if u.GetQueueSize() != 50 || u.GetQueueTimeoutMs() != 5000 || u.GetKeepaliveTimeMs() != 600_000 {
		t.Fatalf("queue/keepalive = %v", u)
	}
	h := u.GetHealthCheck()
	if h.GetKind() != snapshotv1.HealthCheck_KIND_HTTP || h.GetPath() != "/healthz" || h.GetHost() != "api" || h.GetFails() != 3 ||
		len(h.GetStatuses()) != 2 || h.GetStatuses()[1].GetFrom() != 300 || h.GetStatuses()[1].GetTo() != 399 {
		t.Fatalf("health check = %v", h)
	}
	if s := u.GetSticky(); s.GetKind() != snapshotv1.Sticky_KIND_ROUTE || s.GetRoute()[0] != "$cookie_route" {
		t.Fatalf("sticky = %v", s)
	}
	t0, t1 := u.GetTargets()[0], u.GetTargets()[1]
	if t0.GetMaxConns() != 10 || t0.GetSlowStartMs() != 30_000 || t0.GetRoute() != "a" || t0.GetZone() != "z1" || t0.GetService() != "shop/web" || !u.GetPreferZone() {
		t.Fatalf("target 0 = %v", t0)
	}
	if !t1.GetResolve() || t1.GetResolveIntervalMs() != 10_000 || !t1.GetDown() {
		t.Fatalf("target 1 = %v", t1)
	}
}

func TestCompileLeastTime(t *testing.T) {
	cfg := validConfig()
	up := cfg.Upstreams[0]
	up.Spec.Balancing = model.Balancing{Algorithm: model.LeastTime, Metric: model.MetricLastByte, Inflight: true}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	u := snap.GetUpstreams()[0]
	if u.GetBalancing() != snapshotv1.Upstream_BALANCING_LEAST_TIME || u.GetLeastTime().GetMetric() != snapshotv1.LeastTime_METRIC_LAST_BYTE || !u.GetLeastTime().GetInflight() {
		t.Fatalf("least_time = %v %v", u.GetBalancing(), u.GetLeastTime())
	}
	up.Spec.Balancing = model.Balancing{Algorithm: model.LeastTime}
	snap, err = Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if lt := snap.GetUpstreams()[0].GetLeastTime(); lt == nil || lt.GetMetric() != snapshotv1.LeastTime_METRIC_UNSPECIFIED || lt.GetInflight() {
		t.Fatalf("default least_time = %v", lt)
	}
	// HTTP routes have no connect or first_byte metric.
	up.Spec.Balancing.Metric = model.MetricConnect
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "which HTTP routes do not use") {
		t.Fatalf("connect on http: %v", err)
	}
	// Streams have no header.
	up.Spec.Balancing.Metric = model.MetricHeader
	cfg.Sites = nil
	cfg.Listeners = nil
	cfg.Routes = nil
	cfg.Streams = []*model.Stream{{Meta: meta("str_x", "x"), Spec: model.StreamSpec{
		Address: "0.0.0.0:9", Routes: []model.StreamRoute{{Upstream: up.ID}},
	}}}
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "streams do not have") {
		t.Fatalf("header on stream: %v", err)
	}
	up.Spec.Balancing.Metric = model.MetricConnect
	snap, err = Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if m := snap.GetUpstreams()[0].GetLeastTime().GetMetric(); m != snapshotv1.LeastTime_METRIC_CONNECT {
		t.Fatalf("stream metric = %v", m)
	}
}

func TestValidateUpstreamFeatures(t *testing.T) {
	off := false
	bad := []model.UpstreamSpec{
		{Targets: []model.Target{{Address: "a:1"}}, Balancing: model.Balancing{Algorithm: model.Hash}},
		{Targets: []model.Target{{Address: "a:1"}, {Address: "b:1", Backup: true}}, Balancing: model.Balancing{Algorithm: model.IPHash}},
		{Targets: []model.Target{{Address: "a:1"}}, Queue: model.Queue{Size: 5}},
		{Targets: []model.Target{{Address: "a:1", Route: "x"}}},
		{Targets: []model.Target{{Address: "a:1"}}, Sticky: &model.Sticky{Type: model.StickyRoute, Route: []string{"$cookie_r"}}},
		{Targets: []model.Target{{Address: "a:1"}}, HealthCheck: &model.HealthCheck{Statuses: []string{"399-200"}}},
		{Targets: []model.Target{{Address: "a:1"}}, HealthCheck: &model.HealthCheck{Type: model.HealthTCP, Path: "/"}},
		{Targets: []model.Target{{Address: "a:1", Resolve: true}}, Resolver: &model.Resolver{}},
		{Targets: []model.Target{{Address: "a:1", Resolve: true}}, Resolver: &model.Resolver{Servers: []string{"dns..local"}}},
		{Targets: []model.Target{{Address: "a:1", Resolve: true}}, Resolver: &model.Resolver{Servers: []string{"dns.local:0"}}},
		{Targets: []model.Target{{Address: "a:1", Resolve: true}}, Resolver: &model.Resolver{Servers: []string{"10.0.0.53"}, Timeout: "soon"}},
		{Targets: []model.Target{{Address: "a:1", Resolve: true}}, Resolver: &model.Resolver{Servers: []string{"10.0.0.53"}, IPv4: &off, IPv6: &off}},
		{Targets: []model.Target{{Address: "a:1"}}, Balancing: model.Balancing{Algorithm: model.LeastTime, Metric: "fastest"}},
		{Targets: []model.Target{{Address: "a:1"}}, Balancing: model.Balancing{Algorithm: model.LeastTime, Key: "$uri"}},
		{Targets: []model.Target{{Address: "a:1"}}, Balancing: model.Balancing{Algorithm: model.LeastConn, Metric: model.MetricHeader}},
		{Targets: []model.Target{{Address: "a:1"}}, Balancing: model.Balancing{Inflight: true}},
	}
	ok := &model.Upstream{Meta: model.Meta{ID: "up_x", Name: "x"}, Spec: model.UpstreamSpec{
		Targets:  []model.Target{{Address: "a:1", Resolve: true}},
		Resolver: &model.Resolver{Servers: []string{"10.0.0.53", "[::1]:5353", "kube-dns.kube-system.svc.cluster.local", "dns:5353"}, Valid: "10s", Timeout: "2s", IPv6: &off},
	}}
	if es := model.Validate(ok); es != nil {
		t.Errorf("resolver: %v", es)
	}
	for i, sp := range bad {
		u := &model.Upstream{Meta: model.Meta{ID: "up_x", Name: "x"}, Spec: sp}
		if es := model.Validate(u); len(es) == 0 {
			t.Errorf("case %d: no error", i)
		}
	}
}

func TestCompileAccessPolicies(t *testing.T) {
	cfg := validConfig()
	pol := func(id string, spec model.PolicySpec) *model.Policy {
		return &model.Policy{Meta: meta(id, strings.TrimPrefix(id, "pol_")), Spec: spec}
	}
	cfg.Policies = []*model.Policy{
		pol("pol_rate", model.PolicySpec{Type: model.PolicyRateLimit, RateLimit: &model.RateLimitPolicy{Rate: "30r/m", Burst: 5, NoDelay: true, Status: 429}}),
		pol("pol_conn", model.PolicySpec{Type: model.PolicyConnLimit, ConnLimit: &model.ConnLimitPolicy{Key: "$server_name", Max: 10}}),
		pol("pol_deny", model.PolicySpec{Type: model.PolicyIPAccess, IPAccess: &model.IPAccessPolicy{Rules: []model.IPRule{
			{Action: "allow", From: "10.0.0.0/8"}, {Action: "deny", From: "all"},
		}}}),
		pol("pol_auth", model.PolicySpec{Type: model.PolicyBasicAuth, BasicAuth: &model.BasicAuthPolicy{Realm: "admin", Users: []model.BasicUser{
			{Name: "alice", Hash: "$apr1$abcdefgh$h9FWgUz3n9YxylKLlR5SQ/"},
		}}}),
		pol("pol_fwd", model.PolicySpec{Type: model.PolicyForwardAuth, ForwardAuth: &model.ForwardAuthPolicy{
			Upstream: "up_api", URI: "/check", Timeout: "2s", CopyHeaders: []string{"X-User"},
			LimitHeaders: true, RequestHeaders: []string{"X-Token"}, MaxBody: "1k", FailureModeAllow: true, Original: true, PassDenial: true, StatusOnError: 403,
		}}),
		pol("pol_bw", model.PolicySpec{Type: model.PolicyBandwidth, Bandwidth: &model.BandwidthPolicy{Rate: "100k", After: "1m"}}),
		pol("pol_share", model.PolicySpec{Type: model.PolicyBandwidth, Bandwidth: &model.BandwidthPolicy{Rate: "1m", Shared: "request"}}),
		pol("pol_real", model.PolicySpec{Type: model.PolicyRealIP, RealIP: &model.RealIPPolicy{From: []string{"10.0.0.0/8"}, Header: "X-Forwarded-For", Recursive: true}}),
		pol("pol_adm", model.PolicySpec{Type: model.PolicyAdmission, Admission: &model.AdmissionPolicy{}}),
		pol("pol_adm2", model.PolicySpec{Type: model.PolicyAdmission, Admission: &model.AdmissionPolicy{
			Window: "10s", Threshold: "99.5%", Aggression: 1.5, MinRPS: 5, MaxRejection: "0%",
			HTTPSuccess: []model.StatusRange{{First: 200, Last: 299}}, GRPCSuccess: []uint32{0},
		}}),
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_real", "pol_rate", "pol_deny", "pol_adm"}
	cfg.Routes[0].Spec.Policies = []string{"pol_rate", "pol_conn", "pol_auth", "pol_fwd", "pol_bw", "pol_share", "pol_adm2"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.GetRateZones()) != 1 || len(snap.GetConnZones()) != 1 {
		t.Fatalf("zones = %v %v", snap.GetRateZones(), snap.GetConnZones())
	}
	rz := snap.GetRateZones()[0]
	if rz.GetKey() != "$binary_remote_addr" || rz.GetRateMilli() != 500 || rz.GetBurst() != 5 || rz.GetDelay() != 5 || rz.GetStatus() != 429 {
		t.Fatalf("rate zone = %v", rz)
	}
	site := snap.GetSites()[0]
	if ri := site.GetRealIp(); ri.GetHeader() != "x-forwarded-for" || !ri.GetRecursive() || ri.GetFrom()[0] != "10.0.0.0/8" {
		t.Fatalf("real ip = %v", ri)
	}
	var api, root *snapshotv1.Route
	for _, r := range site.GetRoutes() {
		switch r.GetId() {
		case "rt_api":
			api = r
		case "rt_root":
			root = r
		}
	}
	a := api.GetAccess()
	// The site's rate limit and the route's are the same zone, listed once.
	if len(a.GetRateLimits()) != 1 || len(a.GetConnLimits()) != 1 || len(a.GetRules()) != 2 || a.GetRules()[1].GetCidr() != "" || a.GetRules()[1].GetAllow() {
		t.Fatalf("access = %v", a)
	}
	if a.GetBasicAuth().GetRealm() != "admin" || a.GetForwardAuth().GetUri() != "/check" || a.GetForwardAuth().GetTimeoutMs() != 2000 ||
		a.GetForwardAuth().GetCopyHeaders()[0] != "x-user" {
		t.Fatalf("auth = %v", a)
	}
	if f := a.GetForwardAuth(); f.GetGrpc() || !f.GetLimitHeaders() || f.GetRequestHeaders()[0] != "x-token" || f.GetMaxBody() != 1024 ||
		!f.GetFailureModeAllow() || !f.GetOriginal() || !f.GetPassDenial() || f.GetStatusOnError() != 403 {
		t.Fatalf("forward auth = %v", f)
	}
	if b := api.GetBandwidth(); b.GetRate() != 100*1024 || b.GetAfter() != 1024*1024 {
		t.Fatalf("bandwidth = %v", b)
	}
	if z := snap.GetBandwidthZones(); len(z) != 1 || z[0].GetId() != "pol_share" || z[0].GetRate() != 1024*1024 {
		t.Fatalf("bandwidth zones = %v", z)
	}
	if s := api.GetSharedBandwidths(); len(s) != 1 || s[0].GetZone() != 0 || !s[0].GetRequest() || s[0].GetResponse() {
		t.Fatalf("shared bandwidths = %v", s)
	}
	// The route's policy instead of the site's.
	zone := func(r *snapshotv1.Route) *snapshotv1.AdmissionZone {
		if r.Admission == nil {
			t.Fatalf("%s has no admission zone", r.GetId())
		}
		return snap.GetAdmissionZones()[r.GetAdmission()]
	}
	if z := zone(api); z.GetId() != "pol_adm2" || z.GetWindowMs() != 10_000 || z.GetThresholdBp() != 9950 || z.GetAggression() != 1.5 ||
		z.GetMinRps() != 5 || z.GetMaxRejectionBp() != 0 || z.GetHttpSuccess()[0].GetLast() != 299 || len(z.GetGrpcSuccess()) != 1 {
		t.Fatalf("admission = %v", z)
	}
	if z := zone(root); z.GetId() != "pol_adm" || z.GetWindowMs() != 30_000 || z.GetThresholdBp() != 9500 || z.GetAggression() != 1 ||
		z.GetMaxRejectionBp() != 8000 || z.GetHttpSuccess()[0].GetLast() != 499 || len(z.GetGrpcSuccess()) != 11 {
		t.Fatalf("default admission = %v", z)
	}
	if ra := root.GetAccess(); len(ra.GetRules()) != 2 || ra.GetBasicAuth() != nil || root.GetBandwidth() != nil {
		t.Fatalf("root access = %v", ra)
	}

	// Before routing: in order, a service twice if asked for, and only
	// forwardAuth.
	cfg.Sites[0].Spec.PreRouting = []string{"pol_fwd", "pol_fwd"}
	snap, err = Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if f := snap.Sites[0].GetForwardAuths(); len(f) != 2 || f[0].GetUri() != "/check" {
		t.Fatalf("site forward auths = %v", f)
	}
	cfg.Sites[0].Spec.PreRouting = []string{"pol_fwd", "pol_real"}
	_, err = Compile(cfg, 1)
	wantPaths(t, err, "sites["+cfg.Sites[0].ID+"].spec.preRouting[1]")
	cfg.Sites[0].Spec.PreRouting = nil

	cfg.Routes[1].Spec.Policies = []string{"pol_real"}
	_, err = Compile(cfg, 1)
	wantPaths(t, err, "routes[rt_root].spec.policies[0]")
}

func TestValidateAccessPolicies(t *testing.T) {
	bad := []model.PolicySpec{
		{Type: model.PolicyRateLimit, RateLimit: &model.RateLimitPolicy{Rate: "10r/h"}},
		{Type: model.PolicyRateLimit, RateLimit: &model.RateLimitPolicy{Rate: "10r/s", Burst: 1, Delay: 2}},
		{Type: model.PolicyConnLimit, ConnLimit: &model.ConnLimitPolicy{}},
		{Type: model.PolicyBandwidth, Bandwidth: &model.BandwidthPolicy{Rate: "0"}},
		{Type: model.PolicyAdmission, Admission: &model.AdmissionPolicy{Threshold: "0%"}},
		{Type: model.PolicyAdmission, Admission: &model.AdmissionPolicy{MaxRejection: "100.5%"}},
		{Type: model.PolicyAdmission, Admission: &model.AdmissionPolicy{Aggression: 0.5}},
		{Type: model.PolicyAdmission, Admission: &model.AdmissionPolicy{Window: "0s"}},
		{Type: model.PolicyAdmission, Admission: &model.AdmissionPolicy{HTTPSuccess: []model.StatusRange{{First: 300, Last: 200}}}},
		{Type: model.PolicyAdmission, Admission: &model.AdmissionPolicy{GRPCSuccess: []uint32{17}}},
		{Type: model.PolicyBandwidth, Bandwidth: &model.BandwidthPolicy{Rate: "1k", Shared: "all"}},
		{Type: model.PolicyBandwidth, Bandwidth: &model.BandwidthPolicy{Rate: "1k", After: "1k", Shared: "both"}},
		{Type: model.PolicyIPAccess, IPAccess: &model.IPAccessPolicy{Rules: []model.IPRule{{Action: "allow", From: "10.0.0.0/33"}}}},
		{Type: model.PolicyBasicAuth, BasicAuth: &model.BasicAuthPolicy{Realm: "r", Users: []model.BasicUser{{Name: "a", Hash: "plain"}}}},
		{Type: model.PolicyForwardAuth, ForwardAuth: &model.ForwardAuthPolicy{Upstream: "up_a", URI: "check"}},
		{Type: model.PolicyForwardAuth, ForwardAuth: &model.ForwardAuthPolicy{Upstream: "up_a", GRPC: true, URI: "/check"}},
		{Type: model.PolicyForwardAuth, ForwardAuth: &model.ForwardAuthPolicy{Upstream: "up_a", RequestHeaders: []string{"x-a"}}},
		{Type: model.PolicyForwardAuth, ForwardAuth: &model.ForwardAuthPolicy{Upstream: "up_a", MaxBody: "big"}},
		{Type: model.PolicyForwardAuth, ForwardAuth: &model.ForwardAuthPolicy{Upstream: "up_a", StatusOnError: 200}},
		{Type: model.PolicyRealIP, RealIP: &model.RealIPPolicy{}},
		{Type: model.PolicyRealIP, IPAccess: &model.IPAccessPolicy{}},
		{Type: "nope"},
	}
	for i, sp := range bad {
		if es := model.Validate(&model.Policy{Meta: meta("pol_x", "x"), Spec: sp}); len(es) == 0 {
			t.Errorf("case %d: no error", i)
		}
	}
	if r, err := model.ParseRate("30r/m"); err != nil || r != 500 {
		t.Errorf("ParseRate = %d %v", r, err)
	}
	if n, err := model.ParseSize("2m"); err != nil || n != 2<<20 {
		t.Errorf("ParseSize = %d %v", n, err)
	}
}

func TestCompileLookupsAndCompression(t *testing.T) {
	cfg := validConfig()
	cfg.Lookups = []*model.Lookup{
		// backend sorts before country, which it uses: the compiled order must swap them.
		{Meta: meta("lk_backend", "backend"), Spec: model.LookupSpec{Type: model.LookupMap, Source: "$country", Map: &model.MapTable{
			Entries: []model.MapEntry{{Key: "kr", Value: "seoul"}, {Match: model.MapRegexCI, Key: "^u", Value: "us-$1"}},
			Default: "any",
		}}},
		{Meta: meta("lk_country", "country"), Spec: model.LookupSpec{Type: model.LookupGeo, Geo: &model.GeoTable{
			Entries: []model.GeoEntry{{Network: "10.1.2.3/8", Value: "kr"}, {Network: "::1", Value: "lo"}},
		}}},
		{Meta: meta("lk_ab", "ab-test"), Spec: model.LookupSpec{Type: model.LookupSplit, Source: "$remote_addr", Split: &model.SplitClients{
			Buckets: []model.SplitBucket{{Percent: "0.5%", Value: "a"}, {Percent: "*", Value: "b"}},
		}}},
	}
	br := uint32(4)
	cfg.Policies = []*model.Policy{
		{Meta: meta("pol_gz", "gz"), Spec: model.PolicySpec{Type: model.PolicyCompression, Compression: &model.CompressionPolicy{
			Encodings: []string{"zstd", "gzip"}, Types: []string{"text/css"}, Proxied: []string{"any"}, Static: "on", DisableMSIE6: true,
		}}},
		{Meta: meta("pol_br", "br"), Spec: model.PolicySpec{Type: model.PolicyCompression, Compression: &model.CompressionPolicy{
			Encodings: []string{"br"}, MinLength: "1k", BrotliLevel: &br, Vary: true,
		}}},
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_gz"}
	cfg.Routes[0].Spec.Policies = []string{"pol_br"}
	for _, r := range cfg.Lookups {
		if es := model.Validate(r); len(es) > 0 {
			t.Fatalf("%s: %v", r.ID, es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, l := range snap.GetLookups() {
		names = append(names, l.GetName())
	}
	if strings.Join(names, ",") != "ab_test,country,backend" {
		t.Fatalf("lookups = %v", names)
	}
	g := snap.GetLookups()[1]
	if g.GetSource() != "$remote_addr" || g.GetGeo().GetEntries()[0].GetCidr() != "10.0.0.0/8" || g.GetGeo().GetEntries()[1].GetCidr() != "::1/128" {
		t.Fatalf("geo = %v", g)
	}
	if e := snap.GetLookups()[2].GetMap().GetEntries(); e[0].GetKind() != snapshotv1.LookupMapEntry_KIND_EXACT || e[1].GetKind() != snapshotv1.LookupMapEntry_KIND_REGEX_CI {
		t.Fatalf("map = %v", e)
	}
	if p := snap.GetLookups()[0].GetSplit().GetParts(); p[0].GetBasisPoints() != 50 || p[1].GetBasisPoints() != 0 {
		t.Fatalf("split = %v", p)
	}
	site := snap.GetSites()[0]
	if c := site.GetCompression(); c.GetMinLength() != 20 || c.GetEncodings()[0] != snapshotv1.Compression_ENCODING_ZSTD || !c.GetDisableMsie6() ||
		c.GetStatic() != snapshotv1.Compression_STATIC_ON || c.GetProxied()[0] != snapshotv1.Compression_PROXIED_ANY {
		t.Fatalf("site compression = %v", c)
	}
	for _, r := range site.GetRoutes() {
		c := r.GetCompression()
		switch r.GetId() {
		case "rt_api":
			// The closest policy wins whole.
			if c.GetMinLength() != 1024 || c.GetBrotliLevel() != 4 || !c.GetVary() || c.GetStatic() != snapshotv1.Compression_STATIC_UNSPECIFIED {
				t.Fatalf("api compression = %v", c)
			}
		case "rt_root":
			if c.GetEncodings()[1] != snapshotv1.Compression_ENCODING_GZIP {
				t.Fatalf("root compression = %v", c)
			}
		}
	}

	cfg.Lookups[1].Spec.Source = "$backend"
	_, err = Compile(cfg, 1)
	wantPaths(t, err, "lookups[lk_backend].spec")
	cfg.Lookups[1].Spec.Source = ""
	cfg.Lookups[2].Spec.Variable = "country"
	_, err = Compile(cfg, 1)
	wantPaths(t, err, "lookups[lk_country].spec.variable")
}

func TestCompileGeoRangesAndProxy(t *testing.T) {
	cfg := validConfig()
	cfg.Lookups = []*model.Lookup{{Meta: meta("lk_g", "g"), Spec: model.LookupSpec{Type: model.LookupGeo, Geo: &model.GeoTable{
		Ranges: true, Default: "d", Proxies: []string{"10.0.0.1", "10.1.0.0/16"}, ProxyRecursive: true,
		Entries: []model.GeoEntry{{Network: "10.0.0.0-10.0.0.255", Value: "a"}, {Network: "10.0.0.0-10.0.0.255", Delete: true}},
	}}}}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	g := snap.GetLookups()[0].GetGeo()
	if !g.GetRanges() || !g.GetProxyRecursive() || strings.Join(g.GetProxies(), ",") != "10.0.0.1/32,10.1.0.0/16" ||
		g.GetEntries()[0].GetCidr() != "10.0.0.0-10.0.0.255" || g.GetEntries()[0].GetDelete() || !g.GetEntries()[1].GetDelete() {
		t.Fatalf("geo = %v", g)
	}
}

func TestValidateLookupsAndCompression(t *testing.T) {
	bad := []model.LookupSpec{
		{Type: model.LookupMap, Map: &model.MapTable{}},
		{Type: model.LookupMap, Source: "$host", Map: &model.MapTable{Entries: []model.MapEntry{{Key: "A"}, {Key: "a"}}}},
		{Type: model.LookupMap, Source: "$host", Map: &model.MapTable{Entries: []model.MapEntry{{Match: "glob", Key: "a"}}}},
		{Type: model.LookupGeo, Geo: &model.GeoTable{Entries: []model.GeoEntry{{Network: "10.0.0.0/33"}}}},
		{Type: model.LookupGeo, Geo: &model.GeoTable{Ranges: true, Entries: []model.GeoEntry{{Network: "10.0.0.0/8"}}}},
		{Type: model.LookupGeo, Geo: &model.GeoTable{Ranges: true, Entries: []model.GeoEntry{{Network: "10.0.0.9-10.0.0.1"}}}},
		{Type: model.LookupGeo, Geo: &model.GeoTable{Ranges: true, Entries: []model.GeoEntry{{Network: "::1-::2"}}}},
		{Type: model.LookupGeo, Geo: &model.GeoTable{Ranges: true, Entries: []model.GeoEntry{
			{Network: "10.0.0.0-10.0.0.100", Value: "a"}, {Network: "10.0.0.50-10.0.0.200", Value: "b"}}}},
		{Type: model.LookupGeo, Geo: &model.GeoTable{Entries: []model.GeoEntry{{Network: "10.0.0.0/8", Value: "a", Delete: true}}}},
		// The overlap is in the second block only.
		{Type: model.LookupGeo, Geo: &model.GeoTable{Ranges: true, Entries: []model.GeoEntry{
			{Network: "10.2.0.10-10.2.0.100", Value: "a"}, {Network: "10.1.255.0-10.2.0.50", Value: "b"}}}},
		{Type: model.LookupGeo, Geo: &model.GeoTable{Proxies: []string{"proxy.local"}}},
		{Type: model.LookupGeo, Geo: &model.GeoTable{ProxyRecursive: true}},
		{Type: model.LookupSplit, Source: "$host", Split: &model.SplitClients{Buckets: []model.SplitBucket{{Percent: "*"}, {Percent: "1%"}}}},
		{Type: model.LookupSplit, Source: "$host", Split: &model.SplitClients{Buckets: []model.SplitBucket{{Percent: "60%"}, {Percent: "50%"}}}},
		{Type: model.LookupSplit, Source: "$host", Split: &model.SplitClients{Buckets: []model.SplitBucket{{Percent: "0.125%"}}}},
		{Type: model.LookupGeo, Variable: "Bad-Name", Geo: &model.GeoTable{}},
		{Type: model.LookupGeo, Map: &model.MapTable{}},
	}
	for i, sp := range bad {
		if es := model.Validate(&model.Lookup{Meta: meta("lk_x", "x"), Spec: sp}); len(es) == 0 {
			t.Errorf("lookup case %d: no error", i)
		}
	}
	big := uint32(12)
	for i, ds := range [][]model.Decoder{
		nil,
		{{Encoding: "deflate", Request: true}},
		{{Encoding: "gzip"}},
		{{Encoding: "gzip", Request: true, Advertise: true}},
		{{Encoding: "gzip", Request: true}, {Encoding: "gzip", Response: true}},
	} {
		sp := model.PolicySpec{Type: model.PolicyDecompression, Decompression: &model.DecompressionPolicy{Decoders: ds}}
		if es := model.Validate(&model.Policy{Meta: meta("pol_x", "x"), Spec: sp}); len(es) == 0 {
			t.Errorf("decompression case %d: no error", i)
		}
	}
	badC := []model.CompressionPolicy{
		{},
		{Encodings: []string{"deflate"}},
		{Encodings: []string{"gzip", "gzip"}},
		{Encodings: []string{"gzip"}, GzipLevel: 10},
		{Encodings: []string{"br"}, BrotliLevel: &big},
		{Encodings: []string{"gzip"}, Proxied: []string{"sometimes"}},
		{Static: "maybe"},
		{Encodings: []string{"gzip"}, Types: []string{"html"}},
	}
	for i, c := range badC {
		sp := model.PolicySpec{Type: model.PolicyCompression, Compression: &c}
		if es := model.Validate(&model.Policy{Meta: meta("pol_x", "x"), Spec: sp}); len(es) == 0 {
			t.Errorf("compression case %d: no error", i)
		}
	}
	// nginx's own rules: inside a piece is fine, after a delete
	// the same range is new again, and a range across blocks is checked
	// per block.
	okGeo := []model.GeoTable{
		{Ranges: true, Entries: []model.GeoEntry{
			{Network: "10.0.0.0-10.0.255.255", Value: "a"}, {Network: "10.0.1.0-10.0.1.255", Value: "b"},
			{Network: "10.0.1.0-10.0.1.9", Value: "c"}, {Network: "10.0.0.0-10.0.0.9", Value: "d"},
			{Network: "10.0.255.0-10.0.255.255", Value: "e"}}},
		{Ranges: true, Entries: []model.GeoEntry{
			{Network: "10.0.0.0-10.0.0.100", Value: "a"}, {Network: "10.0.0.0-10.0.0.100", Delete: true},
			{Network: "10.0.0.50-10.0.0.200", Value: "b"}}},
		{Ranges: true, Entries: []model.GeoEntry{
			{Network: "10.1.255.0-10.2.0.255", Value: "a"}, {Network: "10.2.0.0-10.2.0.255", Value: "b"}}},
		{Entries: []model.GeoEntry{{Network: "10.0.0.0/8", Value: "a"}, {Network: "10.0.0.0/8", Delete: true}, {Network: "10.0.0.0/8", Value: "b"}},
			Proxies: []string{"10.0.0.0/8", "::1"}, ProxyRecursive: true},
	}
	for i, g := range okGeo {
		if es := model.Validate(&model.Lookup{Meta: meta("lk_x", "x"), Spec: model.LookupSpec{Type: model.LookupGeo, Geo: &g}}); len(es) > 0 {
			t.Errorf("geo case %d: %v", i, es)
		}
	}
	for s, want := range map[string]uint32{"20%": 2000, "0.5%": 50, "0.25%": 25, "100%": 10000} {
		if n, ok := model.ParsePercent(s); !ok || n != want {
			t.Errorf("ParsePercent(%q) = %d %v", s, n, ok)
		}
	}
}

func TestCompileCache(t *testing.T) {
	cfg := validConfig()
	cfg.Policies = []*model.Policy{{Meta: meta("pol_micro", "micro"), Spec: model.PolicySpec{Type: model.PolicyCache, Cache: &model.CachePolicy{
		MaxSize: "1g", Inactive: "1h", Lock: true, UseStale: []string{"updating", "http_502"}, BackgroundUpdate: true,
		Valid:  []model.CacheValid{{Time: "1s"}, {Statuses: []string{"any"}, Time: "1m"}, {Statuses: []string{"404"}, Time: "10s"}},
		Ignore: []string{"set-cookie"},
	}}}}
	cfg.Sites[0].Spec.Policies = []string{"pol_micro"}
	for _, p := range cfg.Policies {
		if es := model.Validate(p); len(es) > 0 {
			t.Fatal(es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.GetCacheZones(); len(got) != 1 || got[0].GetPath() != "pol_micro" || got[0].GetMaxSize() != 1<<30 ||
		got[0].GetInactiveS() != 3600 || len(got[0].GetLevels()) != 2 {
		t.Fatalf("zones: %v", got)
	}
	var api, root *snapshotv1.Route
	for _, r := range snap.GetSites()[0].GetRoutes() {
		switch r.GetId() {
		case "rt_api":
			api = r
		case "rt_root":
			root = r
		}
	}
	if root.GetCache() != nil {
		t.Error("static route got a cache")
	}
	c := api.GetCache()
	want := []*snapshotv1.CacheValid{{Seconds: 1}, {Any: true, Seconds: 60}, {Statuses: []uint32{404}, Seconds: 10}}
	if !c.GetLock() || !c.GetBackgroundUpdate() || len(c.GetValid()) != 3 || len(c.GetUseStale()) != 2 ||
		c.GetIgnore()[0] != snapshotv1.Cache_IGNORE_SET_COOKIE {
		t.Fatalf("cache: %v", c)
	}
	for i, v := range c.GetValid() {
		if !proto.Equal(v, want[i]) {
			t.Errorf("valid[%d] = %v, want %v", i, v, want[i])
		}
	}
}

func TestValidateCache(t *testing.T) {
	bad := []model.CachePolicy{
		{Path: "../x"},
		{Levels: []uint32{3}},
		{MaxSize: "lots"},
		{Inactive: "500ms"},
		{Valid: []model.CacheValid{{Time: ""}}},
		{Valid: []model.CacheValid{{Statuses: []string{"any", "200"}, Time: "1m"}}},
		{Methods: []string{"get"}},
		{Bypass: "request.nope"},
		{UseStale: []string{"sometimes"}},
		{BackgroundUpdate: true},
		{Ignore: []string{"Date"}},
	}
	for i, c := range bad {
		p := &model.Policy{Meta: meta("pol_x", "x"), Spec: model.PolicySpec{Type: model.PolicyCache, Cache: &c}}
		if es := model.Validate(p); len(es) == 0 {
			t.Errorf("case %d: no error", i)
		}
	}
}

func TestCompileTokenAuth(t *testing.T) {
	cfg := validConfig()
	cfg.Policies = []*model.Policy{
		{Meta: meta("pol_jwt", "jwt"), Spec: model.PolicySpec{Type: model.PolicyJWT, JWT: &model.JWTPolicy{
			JWKSURL: "https://idp.example.com/keys", KeyCache: "10m", Audiences: []string{"api"}, Leeway: "30s",
		}}},
		{Meta: meta("pol_oidc", "oidc"), Spec: model.PolicySpec{Type: model.PolicyOIDC, OIDC: &model.OIDCPolicy{
			Issuer: "https://idp.example.com", ClientID: "app", ClientSecret: "s", SessionTimeout: "1h",
		}}},
	}
	cfg.Routes[0].Spec.Policies = []string{"pol_jwt", "pol_oidc"}
	for _, p := range cfg.Policies {
		if es := model.Validate(p); es != nil {
			t.Fatalf("%s: %v", p.ID, es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	var a *snapshotv1.Access
	for _, r := range snap.GetSites()[0].GetRoutes() {
		if r.GetId() == "rt_api" {
			a = r.GetAccess()
		}
	}
	j, o := a.GetJwt(), a.GetOidc()
	if j.GetJwksUrl() != "https://idp.example.com/keys" || j.GetKeyCacheS() != 600 || j.GetLeewayS() != 30 || j.GetAudiences()[0] != "api" {
		t.Errorf("jwt = %v", j)
	}
	if o.GetIssuer() != "https://idp.example.com" || o.GetClientSecret() != "s" || o.GetSessionTimeoutS() != 3600 {
		t.Errorf("oidc = %v", o)
	}
}

func TestValidateTokenAuth(t *testing.T) {
	bad := []model.PolicySpec{
		{Type: model.PolicyJWT, JWT: &model.JWTPolicy{}},
		{Type: model.PolicyJWT, JWT: &model.JWTPolicy{JWKS: "{nope"}},
		{Type: model.PolicyJWT, JWT: &model.JWTPolicy{JWKS: `{"keys":[{}]}`}},
		{Type: model.PolicyJWT, JWT: &model.JWTPolicy{JWKSURL: "ftp://x"}},
		{Type: model.PolicyOIDC, OIDC: &model.OIDCPolicy{Issuer: "idp", ClientID: "a"}},
		{Type: model.PolicyOIDC, OIDC: &model.OIDCPolicy{Issuer: "https://idp"}},
		{Type: model.PolicyOIDC, OIDC: &model.OIDCPolicy{Issuer: "https://idp", ClientID: "a", RedirectURI: "/cb?x=1"}},
		{Type: model.PolicyOIDC, OIDC: &model.OIDCPolicy{Issuer: "https://idp", ClientID: "a", LogoutURI: "logout"}},
	}
	for i, s := range bad {
		p := &model.Policy{Meta: meta("pol_x", "x"), Spec: s}
		if es := model.Validate(p); len(es) == 0 {
			t.Errorf("case %d: no error", i)
		}
	}
}

func TestCompileWasmAndWAF(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	cfg := validConfig()
	cfg.Policies = []*model.Policy{
		{Meta: meta("pol_waf", "waf"), Spec: model.PolicySpec{Type: model.PolicyWAF, WAF: &model.WAFPolicy{
			Module: sha, Mode: model.WAFBlock, Paranoia: 2, RequestBody: true,
			Exceptions: []model.WAFException{{Rule: 942100}, {Rule: 941100, Path: "/upload"}},
		}}},
		{Meta: meta("pol_wasm", "plug"), Spec: model.PolicySpec{Type: model.PolicyWasm, Wasm: &model.WasmPolicy{
			Module: sha, Configuration: "{}", Timeout: "200ms", MaxMemory: "64m", FailOpen: true,
			Phase: model.WasmAuthz, Env: map[string]string{"B": "2", "A": "1=x"}, HostEnv: []string{"H"},
		}}},
	}
	up := cfg.Upstreams[0].ID
	cfg.Policies = append(cfg.Policies, &model.Policy{Meta: meta("pol_ext", "ext"), Spec: model.PolicySpec{
		Type: model.PolicyExternalProcessor, ExternalProcessor: &model.ExternalProcessorPolicy{
			Upstream: up, FailOpen: true, StatusOnError: 503, SkipRequestHeaders: true, ResponseBody: true, StreamResponseBody: true, ResponseTrailers: true, MaxBody: "2m",
			RequestTrailers: true, MaxTimeout: "2s", DisableImmediateResponse: true, WithheldHeaders: []string{"^x-secret$"},
			MutationRules:     &model.HeaderMutationRules{AllowEnvoy: true},
			RequestAttributes: []model.ProcessorAttribute{{Name: "port", Value: "$remote_port", Number: true}},
			AllowModeOverride: true, AllowedModes: []model.ProcessingMode{{RequestBody: true, StreamRequestBody: true}},
			ForwardMetadata: []string{"a", "b"}, ReceiveMetadata: []string{"c"}}}})
	cfg.Routes[0].Spec.Policies = []string{"pol_waf", "pol_wasm", "pol_ext"}
	for _, p := range cfg.Policies {
		if es := model.Validate(p); es != nil {
			t.Fatalf("%s: %v", p.ID, es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.GetWasmModules()) != 1 || snap.GetWasmModules()[0].GetSha256() != sha {
		t.Fatalf("modules = %v", snap.GetWasmModules())
	}
	var a *snapshotv1.Access
	for _, r := range snap.GetSites()[0].GetRoutes() {
		if r.GetId() == "rt_api" {
			a = r.GetAccess()
		}
	}
	if len(a.GetWasm()) != 3 {
		t.Fatalf("wasm = %v", a.GetWasm())
	}
	ext := a.GetWasm()[2]
	if e := ext.GetExternal(); e == nil || snap.GetUpstreams()[e.GetUpstream()].GetId() != up || !e.GetSkipRequestHeaders() || e.GetSkipResponseHeaders() ||
		!e.GetResponseTrailers() || e.GetStatusOnError() != 503 || ext.GetTimeoutMs() != 200 || !ext.GetFailOpen() || ext.GetRequestBody() ||
		!ext.GetResponseBody() || ext.GetMaxBody() != 2<<20 ||
		e.GetResponseBodyMode() != snapshotv1.ExternalProcessor_BODY_MODE_STREAMED || e.GetRequestBodyMode() != 0 ||
		e.GetAllowedModes()[0].GetRequestBodyMode() != snapshotv1.ExternalProcessor_BODY_MODE_STREAMED {
		t.Errorf("external processor = %v", ext)
	}
	if e := ext.GetExternal(); !e.GetRequestTrailers() || e.GetMaxTimeoutMs() != 2000 || !e.GetDisableImmediateResponse() ||
		!slices.Equal(e.GetWithheldHeaders(), []string{"^x-secret$"}) || !e.GetMutationRules().GetAllowEnvoy() ||
		len(e.GetRequestAttributes()) != 1 || !e.GetRequestAttributes()[0].GetNumber() || e.GetRequestAttributes()[0].GetValue() != "$remote_port" ||
		!e.GetAllowModeOverride() || len(e.GetAllowedModes()) != 1 || !e.GetAllowedModes()[0].GetRequestBody() ||
		!slices.Equal(e.GetForwardMetadata(), []string{"a", "b"}) || !slices.Equal(e.GetReceiveMetadata(), []string{"c"}) {
		t.Errorf("external processor = %v", e)
	}
	waf, plug := a.GetWasm()[0], a.GetWasm()[1]
	if h := plug.GetHostEnvironment(); len(h) != 1 || h[0] != "H" {
		t.Errorf("host environment = %v", h)
	}
	cfgText := string(waf.GetConfiguration())
	for _, want := range []string{"SecRuleEngine On", "SecRequestBodyAccess On", "blocking_paranoia_level=2", "SecRuleRemoveById 942100", `@beginsWith /upload`, "ruleRemoveById=941100", "@owasp_crs/*.conf"} {
		if !strings.Contains(cfgText, want) {
			t.Errorf("waf configuration lacks %q: %s", want, cfgText)
		}
	}
	if !waf.GetRequestBody() || waf.GetName() != "waf" {
		t.Errorf("waf = %v", waf)
	}
	if plug.GetTimeoutMs() != 200 || plug.GetMaxMemory() != 64<<20 || !plug.GetFailOpen() || plug.GetName() != "plug" {
		t.Errorf("wasm = %v", plug)
	}
}

func TestValidateWasmAndWAF(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	bad := []model.PolicySpec{
		{Type: model.PolicyWasm, Wasm: &model.WasmPolicy{Module: "nope"}},
		{Type: model.PolicyExternalProcessor, ExternalProcessor: &model.ExternalProcessorPolicy{}},
		{Type: model.PolicyExternalProcessor, ExternalProcessor: &model.ExternalProcessorPolicy{Upstream: "up_a", StreamRequestBody: true}},
		{Type: model.PolicyExternalProcessor, ExternalProcessor: &model.ExternalProcessorPolicy{Upstream: "up_a", StatusOnError: 200}},
		{Type: model.PolicyExternalProcessor, ExternalProcessor: &model.ExternalProcessorPolicy{Upstream: "up_a", MaxBody: "lots"}},
		{Type: model.PolicyExternalProcessor, ExternalProcessor: &model.ExternalProcessorPolicy{Upstream: "up_a", AllowedModes: []model.ProcessingMode{{}}}},
		{Type: model.PolicyExternalProcessor, ExternalProcessor: &model.ExternalProcessorPolicy{Upstream: "up_a", ForwardHeaders: []string{""}}},
		{Type: model.PolicyExternalProcessor, ExternalProcessor: &model.ExternalProcessorPolicy{Upstream: "up_a", RequestAttributes: []model.ProcessorAttribute{{Value: "x"}}}},
		{Type: model.PolicyWasm, Wasm: &model.WasmPolicy{Module: sha, MaxMemory: "lots"}},
		{Type: model.PolicyWasm, Wasm: &model.WasmPolicy{Module: sha, Phase: "stats"}},
		{Type: model.PolicyWasm, Wasm: &model.WasmPolicy{Module: sha, Env: map[string]string{"A=B": "1"}}},
		{Type: model.PolicyWasm, Wasm: &model.WasmPolicy{Module: sha, HostEnv: []string{"PROXELO_NODE_TOKEN"}}},
		{Type: model.PolicyWAF, WAF: &model.WAFPolicy{Module: sha, Mode: "deny"}},
		{Type: model.PolicyWAF, WAF: &model.WAFPolicy{Module: sha, Paranoia: 5}},
		{Type: model.PolicyWAF, WAF: &model.WAFPolicy{Module: sha, NoCRS: true, Paranoia: 2}},
		{Type: model.PolicyWAF, WAF: &model.WAFPolicy{Module: sha, Rules: []string{"a\nb"}}},
		{Type: model.PolicyWAF, WAF: &model.WAFPolicy{Module: sha, Exceptions: []model.WAFException{{Path: "/x"}}}},
		{Type: model.PolicyWAF, WAF: &model.WAFPolicy{Module: sha, Exceptions: []model.WAFException{{Rule: 1, Path: "/a b"}}}},
	}
	for i, s := range bad {
		p := &model.Policy{Meta: meta("pol_x", "x"), Spec: s}
		if es := model.Validate(p); len(es) == 0 {
			t.Errorf("case %d: no error", i)
		}
	}
}

func TestValidateDiscovery(t *testing.T) {
	ok := []model.Discovery{
		{Provider: model.DiscoveryDocker, Selector: []string{"app=web"}, Port: "8080"},
		{Provider: model.DiscoveryKubernetes, Selector: []string{"shop/web"}, Port: "http"},
		{Provider: model.DiscoveryConsul, Selector: []string{"web"}, Tag: "v2", Interval: "5s"},
	}
	for _, d := range ok {
		u := &model.Upstream{Meta: model.Meta{ID: "up_1", Name: "u"}, Spec: model.UpstreamSpec{Discovery: &d}}
		if es := model.Validate(u); len(es) != 0 {
			t.Errorf("%s: %v", d.Provider, es)
		}
	}
	bad := map[string]model.Discovery{
		"spec.discovery.port":     {Provider: model.DiscoveryDocker, Selector: []string{"app"}},
		"spec.discovery.selector": {Provider: model.DiscoveryKubernetes, Selector: []string{"web"}},
		"spec.discovery.provider": {Provider: "etcd"},
		"spec.discovery.network":  {Provider: model.DiscoveryConsul, Selector: []string{"web"}, Network: "n"},
		"spec.discovery.interval": {Provider: model.DiscoveryConsul, Selector: []string{"web"}, Interval: "soon"},
	}
	for path, d := range bad {
		u := &model.Upstream{Meta: model.Meta{ID: "up_1", Name: "u"}, Spec: model.UpstreamSpec{Discovery: &d}}
		es := model.Validate(u)
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
	u := &model.Upstream{Meta: model.Meta{ID: "up_1", Name: "u"}}
	if es := model.Validate(u); len(es) == 0 {
		t.Error("an upstream with neither targets nor discovery must fail")
	}
}

// TestDiscoveredService: only Kubernetes discovery names a Service.
func TestDiscoveredService(t *testing.T) {
	for want, d := range map[string]model.Discovery{
		"shop/web": {Provider: model.DiscoveryKubernetes, Selector: []string{"shop/web"}, Port: "http"},
		"":         {Provider: model.DiscoveryConsul, Selector: []string{"web"}},
	} {
		cfg := validConfig()
		cfg.Upstreams[0].Spec = model.UpstreamSpec{Discovery: &d}
		snap, err := Compile(cfg, 1)
		if err != nil {
			t.Fatal(err)
		}
		if u := snap.GetUpstreams()[0]; !u.GetDiscovered() || u.GetDiscoveredService() != want {
			t.Errorf("%s: discovered %v service %q, want %q", d.Provider, u.GetDiscovered(), u.GetDiscoveredService(), want)
		}
	}
}

func TestCompileStaticHandlers(t *testing.T) {
	cfg := validConfig()
	st := cfg.Routes[1].Spec.Action.Static
	st.Autoindex = &model.Autoindex{Format: model.AutoindexXML, ApproximateSize: true}
	st.RandomIndex, st.FLV = true, true
	st.DAV = &model.DAV{Methods: []string{"put", "move"}, Access: "0644", MinDeleteDepth: 1}
	if es := model.Validate(cfg.Routes[1]); es != nil {
		t.Fatal(es)
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	var sa *snapshotv1.StaticAction
	for _, r := range snap.GetSites()[0].GetRoutes() {
		if r.GetId() == "rt_root" {
			sa = r.GetAction().GetStatic()
		}
	}
	ai, d := sa.GetAutoindex(), sa.GetDav()
	if ai.GetFormat() != snapshotv1.Autoindex_FORMAT_XML || !ai.GetApproximateSize() || !sa.GetRandomIndex() || !sa.GetFlv() {
		t.Errorf("static = %v", sa)
	}
	if !d.GetPut() || !d.GetMove() || d.GetDelete() || d.GetAccess() != 0o644 || d.GetMinDeleteDepth() != 1 {
		t.Errorf("dav = %v", d)
	}

	bad := map[string]func(*model.StaticAction){
		"spec.action.static.autoindex.format": func(s *model.StaticAction) { s.Autoindex = &model.Autoindex{Format: "yaml"} },
		"spec.action.static.dav.methods":      func(s *model.StaticAction) { s.DAV = &model.DAV{} },
		"spec.action.static.dav.methods[0]":   func(s *model.StaticAction) { s.DAV = &model.DAV{Methods: []string{"propfind"}} },
		"spec.action.static.dav.access":       func(s *model.StaticAction) { s.DAV = &model.DAV{Methods: []string{"put"}, Access: "0999"} },
	}
	for path, f := range bad {
		r := validConfig().Routes[1]
		f(r.Spec.Action.Static)
		if es := model.Validate(r); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
}

func TestCompileFiltersMirrorInternal(t *testing.T) {
	cfg := validConfig()
	off := false
	cfg.Policies = []*model.Policy{
		{Meta: meta("pol_site", "site"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{
			SSI:      &model.SSIFilter{SilentErrors: true, Types: []string{"Text/Plain"}, ValueLength: 512},
			Addition: &model.AdditionFilter{After: "/footer.html"},
		}}},
		{Meta: meta("pol_off", "off"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{
			SSI: &model.SSIFilter{Enabled: &off},
		}}},
	}
	for _, p := range cfg.Policies {
		if es := model.Validate(p); es != nil {
			t.Fatalf("%s: %v", p.ID, es)
		}
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_site"}
	cfg.Routes[0].Spec.Policies = []string{"pol_off"}
	cfg.Routes[0].Spec.Mirror = &model.Mirror{URIs: []string{"/copy"}, NoRequestBody: true}
	cfg.Routes[1].Spec.Internal = true
	for _, r := range cfg.Routes {
		if es := model.Validate(r); es != nil {
			t.Fatalf("%s: %v", r.ID, es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	site := snap.GetSites()[0]
	if f := site.GetFilters(); f.GetSsi().GetValueLength() != 512 || f.GetAddition().GetAfter() != "/footer.html" {
		t.Errorf("site filters = %v", f)
	}
	for _, r := range site.GetRoutes() {
		switch r.GetId() {
		case "rt_api":
			// ssi off here; addition still comes from the site.
			if f := r.GetFilters(); f.GetSsi() != nil || f.GetAddition().GetAfter() != "/footer.html" {
				t.Errorf("api filters = %v", f)
			}
			if m := r.GetMirror(); len(m.GetUris()) != 1 || m.GetUris()[0] != "/copy" || m.GetRequestBody() || r.GetInternal() {
				t.Errorf("api mirror = %v", m)
			}
		case "rt_root":
			s := r.GetFilters().GetSsi()
			if !s.GetSilentErrors() || s.GetTypes()[0] != "text/plain" || !r.GetInternal() || r.GetMirror() != nil {
				t.Errorf("root = %v", r)
			}
		}
	}

	for path, f := range map[string]func(*model.Config){
		"spec.filters":                 func(c *model.Config) { c.Policies[0].Spec.Filters = &model.FiltersPolicy{} },
		"spec.filters.ssi.types[0]":    func(c *model.Config) { c.Policies[0].Spec.Filters.SSI.Types = []string{"html"} },
		"spec.filters.addition.before": func(c *model.Config) { c.Policies[0].Spec.Filters.Addition.Before = "head.html" },
	} {
		c := cfg
		c.Policies = []*model.Policy{{Meta: cfg.Policies[0].Meta, Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{
			SSI: &model.SSIFilter{}, Addition: &model.AdditionFilter{},
		}}}}
		f(&c)
		if es := model.Validate(c.Policies[0]); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
	for path, m := range map[string]*model.Mirror{
		"spec.mirror":                   {},
		"spec.mirror.uris[0]":           {URIs: []string{"copy"}},
		"spec.mirror.routes[0].route":   {Routes: []model.MirrorRoute{{}}},
		"spec.mirror.routes[0].percent": {Routes: []model.MirrorRoute{{Route: "rt_x", Percent: "101%"}}},
	} {
		r := validConfig().Routes[0]
		r.Spec.Mirror = m
		if es := model.Validate(r); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
}

func TestCompileSubAndUserid(t *testing.T) {
	cfg := validConfig()
	svc := uint32(9)
	cfg.Policies = []*model.Policy{{Meta: meta("pol_f", "f"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{
		Sub:    &model.SubFilter{Pairs: []model.SubPair{{Match: "a", Replacement: "$host"}}, Types: []string{"*"}},
		Userid: &model.UseridFilter{Mode: model.UseridV1, Expires: "1h", HTTPOnly: true, Service: &svc, Mark: "="},
	}}}}
	if es := model.Validate(cfg.Policies[0]); es != nil {
		t.Fatal(es)
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_f"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	f := snap.GetSites()[0].GetRoutes()[0].GetFilters()
	if s := f.GetSub(); s.GetPairs()[0].GetReplacement() != "$host" || s.GetTypes()[0] != "*" {
		t.Errorf("sub = %v", s)
	}
	if u := f.GetUserid(); u.GetMode() != snapshotv1.Userid_MODE_V1 || u.GetExpiresS() != 3600 || !u.GetHttpOnly() || u.GetService() != 9 || u.GetMark() != "=" {
		t.Errorf("userid = %v", u)
	}

	for path, uf := range map[string]model.UseridFilter{
		"spec.filters.userid.mode":     {},
		"spec.filters.userid.name":     {Mode: model.UseridOn, Name: "a;b"},
		"spec.filters.userid.expires":  {Mode: model.UseridOn, Expires: "forever"},
		"spec.filters.userid.sameSite": {Mode: model.UseridOn, SameSite: "loose"},
		"spec.filters.userid.mark":     {Mode: model.UseridOn, Mark: "ab"},
	} {
		p := &model.Policy{Meta: meta("pol_x", "x"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{Userid: &uf}}}
		if es := model.Validate(p); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
	p := &model.Policy{Meta: meta("pol_x", "x"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{
		Sub: &model.SubFilter{Pairs: []model.SubPair{{Replacement: "x"}}},
	}}}
	if es := model.Validate(p); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == "spec.filters.sub.pairs[0].match" }) {
		t.Errorf("empty match: got %v", es)
	}
}

func TestValidateCharset(t *testing.T) {
	m := &model.CharsetMap{From: "koi8-r", To: "utf-8", Bytes: map[string]string{"C1": "D0B0"}}
	ok := &model.CharsetFilter{Charset: "utf-8", Source: "koi8-r", Map: m}
	p := &model.Policy{Meta: meta("pol_c", "c"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{Charset: ok}}}
	if es := model.Validate(p); es != nil {
		t.Fatal(es)
	}
	cfg := validConfig()
	cfg.Policies = []*model.Policy{p}
	cfg.Sites[0].Spec.Policies = []string{"pol_c"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if c := snap.GetSites()[0].GetFilters().GetCharset(); c.GetToUtf8().GetCodePoints()[0xC1] != 0x430 || c.GetToUtf8().GetCodePoints()['a'] != 'a' {
		t.Errorf("charset = %v", c)
	}
	// The other way round, the same map recodes from UTF-8.
	ok.Charset, ok.Source = "koi8-r", "utf-8"
	snap, _ = Compile(cfg, 1)
	if c := snap.GetSites()[0].GetFilters().GetCharset(); c.GetFromUtf8().GetCodePoints()[0xC1] != 0x430 {
		t.Errorf("from utf-8 = %v", c)
	}

	for path, c := range map[string]model.CharsetFilter{
		"spec.filters.charset.charset":        {},
		"spec.filters.charset.source":         {Charset: "utf-8", Source: "a b"},
		"spec.filters.charset.map":            {Charset: "utf-8", Source: "koi8-r"},
		"spec.filters.charset.map.from":       {Charset: "koi8-r", Source: "utf-8", Map: &model.CharsetMap{From: "utf-8", To: "koi8-r"}},
		"spec.filters.charset.map.bytes[C1]":  {Charset: "utf-8", Source: "koi8-r", Map: &model.CharsetMap{From: "koi8-r", To: "utf-8", Bytes: map[string]string{"C1": "FF"}}},
		"spec.filters.charset.map.bytes[XYZ]": {Charset: "utf-8", Source: "koi8-r", Map: &model.CharsetMap{From: "koi8-r", To: "utf-8", Bytes: map[string]string{"XYZ": "41"}}},
	} {
		p := &model.Policy{Meta: meta("pol_x", "x"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{Charset: &c}}}
		if es := model.Validate(p); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
}

func TestCompileImageFilter(t *testing.T) {
	cfg := validConfig()
	img := &model.ImageFilter{Mode: model.ImageCrop, Width: "$arg_w", Height: "100", Angle: "90", JPEGQuality: "50", WebPQuality: "60", Sharpen: "abc", NoTransparency: true, Interlace: true}
	cfg.Policies = []*model.Policy{{Meta: meta("pol_f", "f"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{Image: img}}}}
	if es := model.Validate(cfg.Policies[0]); es != nil {
		t.Fatal(es)
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_f"}
	get := func() *snapshotv1.ImageFilter {
		t.Helper()
		snap, err := Compile(cfg, 1)
		if err != nil {
			t.Fatal(err)
		}
		return snap.GetSites()[0].GetRoutes()[0].GetFilters().GetImage()
	}
	want := &snapshotv1.ImageFilter{Mode: snapshotv1.ImageFilter_MODE_CROP, Width: "$arg_w", Height: "100", Angle: "90", JpegQuality: "50", WebpQuality: "60", Sharpen: "abc", NoTransparency: true, Interlace: true, BufferSize: 1 << 20}
	if i := get(); !proto.Equal(i, want) {
		t.Errorf("image = %v", i)
	}
	// image_filter_buffer 0 refuses every image.
	img.Buffer = "0"
	if i := get(); i.GetBufferSize() != 0 {
		t.Errorf("buffer 0 = %v", i)
	}
	img.Buffer = "2k"
	if i := get(); i.GetBufferSize() != 2048 {
		t.Errorf("buffer 2k = %v", i)
	}
	for _, c := range []struct {
		img  model.ImageFilter
		want snapshotv1.ImageFilter_Mode
	}{
		{model.ImageFilter{Mode: model.ImageTest}, snapshotv1.ImageFilter_MODE_TEST},
		{model.ImageFilter{Mode: model.ImageSize}, snapshotv1.ImageFilter_MODE_SIZE},
		{model.ImageFilter{Mode: model.ImageRotate, Angle: "90"}, snapshotv1.ImageFilter_MODE_ROTATE},
		{model.ImageFilter{Mode: model.ImageResize, Width: "1", Height: "2"}, snapshotv1.ImageFilter_MODE_RESIZE},
	} {
		*img = c.img
		if i := get(); i.GetMode() != c.want {
			t.Errorf("%s = %v", c.img.Mode, i.GetMode())
		}
	}
	// off turns an inherited filter off, and leaves no filters at all.
	*img = model.ImageFilter{Mode: model.ImageOff}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if f := snap.GetSites()[0].GetRoutes()[0].GetFilters(); f != nil {
		t.Errorf("off = %v", f)
	}

	ok := func(i model.ImageFilter) bool {
		p := &model.Policy{Meta: meta("pol_x", "x"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{Image: &i}}}
		return model.Validate(p) == nil
	}
	// What nginx -t takes, and the field it fails on otherwise.
	for _, i := range []model.ImageFilter{
		{Mode: model.ImageOff}, {Mode: model.ImageTest}, {Mode: model.ImageSize},
		{Mode: model.ImageRotate, Angle: "270"}, {Mode: model.ImageRotate, Angle: "$a"},
		{Mode: model.ImageResize, Width: "-", Height: "-"}, {Mode: model.ImageResize, Width: "010", Height: "10"},
		{Mode: model.ImageCrop, Width: "10", Height: "$arg_h", Angle: "180"},
		{Mode: model.ImageTest, Sharpen: "abc"}, {Mode: model.ImageTest, Sharpen: "0"},
		{Mode: model.ImageTest, Buffer: "0"}, {Mode: model.ImageTest, JPEGQuality: "9999", WebPQuality: "$q"},
	} {
		if !ok(i) {
			t.Errorf("%+v refused", i)
		}
	}
	for path, i := range map[string]model.ImageFilter{
		"spec.filters.image.mode":        {Mode: "big"},
		"spec.filters.image.width":       {Mode: model.ImageResize, Width: "0", Height: "10"},
		"spec.filters.image.height":      {Mode: model.ImageCrop, Width: "10", Height: "abc"},
		"spec.filters.image.angle":       {Mode: model.ImageRotate, Angle: "45"},
		"spec.filters.image.jpegQuality": {Mode: model.ImageTest, JPEGQuality: "0"},
		"spec.filters.image.webpQuality": {Mode: model.ImageTest, WebPQuality: "+5"},
		"spec.filters.image.buffer":      {Mode: model.ImageTest, Buffer: "1x"},
	} {
		p := &model.Policy{Meta: meta("pol_x", "x"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{Image: &i}}}
		if es := model.Validate(p); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
	for path, i := range map[string]model.ImageFilter{
		"spec.filters.image.width":  {Mode: model.ImageTest, Width: "10"},
		"spec.filters.image.height": {Mode: model.ImageResize, Width: "10"},
		"spec.filters.image.angle":  {Mode: model.ImageSize, Angle: "90"},
	} {
		p := &model.Policy{Meta: meta("pol_x", "x"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{Image: &i}}}
		if es := model.Validate(p); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
	if ok(model.ImageFilter{Mode: model.ImageRotate}) {
		t.Error("rotate without an angle")
	}
}

func TestCompileProxyEdits(t *testing.T) {
	cfg := validConfig()
	p := cfg.Routes[0].Spec.Action.Proxy
	// Nil redirects: nginx's default rule only.
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	pa := snap.GetSites()[0].GetRoutes()[0].GetAction().GetProxy()
	name := cfg.Upstreams[0].Name
	if r := pa.GetRedirects(); len(r) != 1 || r[0].GetPattern() != "http://"+name+"/" || r[0].GetReplacement() != "/" {
		t.Errorf("default redirects = %v", r)
	}

	p.InterceptErrors = true
	p.Redirects = &model.Redirects{Default: true, Rules: []model.HeaderRewrite{{Match: model.RewriteRegexCI, Pattern: "^http://a/(.*)$", Replacement: "/$1"}}}
	p.Cookies = &model.CookieEdits{
		Domains: []model.HeaderRewrite{{Pattern: ".up", Replacement: ".example.com"}, {Match: model.RewriteRegex, Pattern: `(.*)\.up$`, Replacement: "$1.example.com"}},
		Paths:   []model.HeaderRewrite{{Pattern: "/app/", Replacement: "/"}},
		Flags:   []model.CookieFlags{{Cookie: "sid", Flags: []string{"secure", "samesite=lax"}}},
	}
	if es := model.Validate(cfg.Routes[0]); es != nil {
		t.Fatal(es)
	}
	snap, err = Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	pa = snap.GetSites()[0].GetRoutes()[0].GetAction().GetProxy()
	r := pa.GetRedirects()
	if len(r) != 2 || r[1].GetKind() != snapshotv1.HeaderRewrite_KIND_REGEX_CASELESS || r[1].GetReplacement() != "/$1" {
		t.Errorf("redirects = %v", r)
	}
	d := pa.GetCookieDomains()
	if len(d) != 2 || d[0].GetKind() != snapshotv1.HeaderRewrite_KIND_DOMAIN || d[1].GetKind() != snapshotv1.HeaderRewrite_KIND_REGEX_CASELESS {
		t.Errorf("cookie domains = %v", d)
	}
	if c := pa.GetCookiePaths(); len(c) != 1 || c[0].GetKind() != snapshotv1.HeaderRewrite_KIND_UNSPECIFIED {
		t.Errorf("cookie paths = %v", c)
	}
	if f := pa.GetCookieFlags(); len(f) != 1 || f[0].GetCookie() != "sid" || len(f[0].GetFlags()) != 2 || !pa.GetInterceptErrors() {
		t.Errorf("cookie flags = %v, intercept %v", f, pa.GetInterceptErrors())
	}

	p.Redirects = &model.Redirects{Off: true}
	p.Cookies = nil
	snap, err = Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if r := snap.GetSites()[0].GetRoutes()[0].GetAction().GetProxy().GetRedirects(); len(r) != 0 {
		t.Errorf("off redirects = %v", r)
	}
}

func TestValidateProxyEdits(t *testing.T) {
	for path, a := range map[string]model.Action{
		"spec.action.proxy.redirects.off":              {Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "u", Redirects: &model.Redirects{Off: true, Default: true}}},
		"spec.action.proxy.redirects.rules[0].pattern": {Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "u", Redirects: &model.Redirects{Rules: []model.HeaderRewrite{{}}}}},
		"spec.action.proxy.redirects.rules[0].match":   {Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "u", Redirects: &model.Redirects{Rules: []model.HeaderRewrite{{Match: "glob", Pattern: "x"}}}}},
		"spec.action.proxy.cookies.flags[0].cookie":    {Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "u", Cookies: &model.CookieEdits{Flags: []model.CookieFlags{{Flags: []string{"secure"}}}}}},
		"spec.action.proxy.cookies.flags[0].flags[0]":  {Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "u", Cookies: &model.CookieEdits{Flags: []model.CookieFlags{{Cookie: "a", Flags: []string{"sekure"}}}}}},
		"spec.action.grpc.redirects":                   {Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "u", Redirects: &model.Redirects{Off: true}}}},
		"spec.action.memcached.interceptErrors":        {Type: model.ActionMemcached, Memcached: &model.MemcachedAction{ProxyAction: model.ProxyAction{Upstream: "u", InterceptErrors: true}}},
		"spec.action.gateway.cookies":                  {Type: model.ActionGateway, Gateway: &model.GatewayAction{Protocol: model.GatewayFastCGI, ProxyAction: model.ProxyAction{Upstream: "u", Cookies: &model.CookieEdits{}}}},
	} {
		r := &model.Route{Meta: meta("rt_x", "x"), Spec: model.RouteSpec{Match: model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}}, Action: a}}
		if es := model.Validate(r); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
}

func TestCompileProxyRequestEdits(t *testing.T) {
	cfg := validConfig()
	p := cfg.Routes[0].Spec.Action.Proxy
	body := ""
	p.PassHeaders = []string{"X-Accel-Redirect", "Server"}
	p.LimitRate = "100k"
	p.Bind = "$arg_ip"
	p.Request = &model.UpstreamRequest{Method: "POST", Body: &body, NoHeaders: true, NoBody: true}
	if es := model.Validate(cfg.Routes[0]); es != nil {
		t.Fatal(es)
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	pa := snap.GetSites()[0].GetRoutes()[0].GetAction().GetProxy()
	if !slices.Equal(pa.GetPassHeaders(), []string{"x-accel-redirect", "server"}) || pa.GetLimitRate() != 100<<10 || pa.GetBind() != "$arg_ip" {
		t.Errorf("proxy = %v", pa)
	}
	// An empty body is set: the client's is still replaced.
	if pa.GetMethod() != "POST" || pa.Body == nil || pa.GetBody() != "" || !pa.GetNoRequestHeaders() || !pa.GetNoRequestBody() {
		t.Errorf("request = %v", pa)
	}
}

func TestValidateProxyRequestEdits(t *testing.T) {
	proxy := func(p model.ProxyAction) model.Action {
		p.Upstream = "u"
		return model.Action{Type: model.ActionProxy, Proxy: &p}
	}
	for path, a := range map[string]model.Action{
		"spec.action.proxy.passHeaders[0]":  proxy(model.ProxyAction{PassHeaders: []string{"Content-Type"}}),
		"spec.action.proxy.passHeaders[1]":  proxy(model.ProxyAction{PassHeaders: []string{"X-Pad", "X-Accel-"}}),
		"spec.action.proxy.limitRate":       proxy(model.ProxyAction{LimitRate: "0"}),
		"spec.action.proxy.bind":            proxy(model.ProxyAction{Bind: "localhost"}),
		"spec.action.proxy.request.method":  proxy(model.ProxyAction{Request: &model.UpstreamRequest{Method: "GET /"}}),
		"spec.action.grpc.request":          {Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "u", Request: &model.UpstreamRequest{NoBody: true}}}},
		"spec.action.grpc.limitRate":        {Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "u", LimitRate: "1k"}}},
		"spec.action.memcached.passHeaders": {Type: model.ActionMemcached, Memcached: &model.MemcachedAction{ProxyAction: model.ProxyAction{Upstream: "u", PassHeaders: []string{"Date"}}}},
		"spec.action.memcached.limitRate":   {Type: model.ActionMemcached, Memcached: &model.MemcachedAction{ProxyAction: model.ProxyAction{Upstream: "u", LimitRate: "1k"}}},
		"spec.action.gateway.request":       {Type: model.ActionGateway, Gateway: &model.GatewayAction{Protocol: model.GatewayFastCGI, ProxyAction: model.ProxyAction{Upstream: "u", Request: &model.UpstreamRequest{}}}},
		"spec.action.grpc.passTrailers":     {Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "u", PassTrailers: true}}},
		"spec.action.grpc.store":            {Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "u", Store: &model.UpstreamStore{Path: "/x"}}}},
		"spec.action.memcached.store":       {Type: model.ActionMemcached, Memcached: &model.MemcachedAction{ProxyAction: model.ProxyAction{Upstream: "u", Store: &model.UpstreamStore{Path: "/x"}}}},
		"spec.action.proxy.store.path":      {Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "u", Store: &model.UpstreamStore{}}},
		"spec.action.proxy.store.access":    {Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "u", Store: &model.UpstreamStore{Path: "/x", Access: "0999"}}},
	} {
		r := &model.Route{Meta: meta("rt_x", "x"), Spec: model.RouteSpec{Match: model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}}, Action: a}}
		if es := model.Validate(r); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
	// What each kind supports passes.
	for _, a := range []model.Action{
		proxy(model.ProxyAction{PassHeaders: []string{"date", "X-Accel-Redirect"}, LimitRate: "1m", Bind: "[::1]:0"}),
		{Type: model.ActionGateway, Gateway: &model.GatewayAction{Protocol: model.GatewayFastCGI, ProxyAction: model.ProxyAction{Upstream: "u", PassHeaders: []string{"server"}, LimitRate: "1k", Bind: "10.0.0.1"}}},
		{Type: model.ActionMemcached, Memcached: &model.MemcachedAction{ProxyAction: model.ProxyAction{Upstream: "u", Bind: "10.0.0.1:4000"}}},
		{Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "u", PassHeaders: []string{"x-pad"}}}},
	} {
		r := &model.Route{Meta: meta("rt_x", "x"), Spec: model.RouteSpec{Match: model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}}, Action: a}}
		if es := model.Validate(r); es != nil {
			t.Errorf("%s: %v", a.Type, es)
		}
	}
}

func TestCompileHTTPSettings(t *testing.T) {
	cfg := validConfig()
	off, on, zero := false, true, uint32(0)
	merge := false
	cfg.Listeners[0].Spec.RequestHead = &model.RequestHead{BufferSize: "2k", MaxSize: "64k", LineSize: "16k", MaxHeaders: 5000, Timeout: "10s", Underscores: true, IgnoreInvalidHeaders: &off, MergeSlashes: &merge}
	cfg.Sites[0].Spec.HTTP = &model.HTTPSettings{MaxBodySize: "10m", ServerTokens: "off", KeepaliveTimeout: "30s", KeepaliveHeader: "25s", ETag: &off, Expires: "1h",
		LingeringClose: "always", LingeringTime: "10s", LingeringTimeout: "2s", ResetTimedoutConnection: &on, KeepaliveMinTimeout: "1s",
		ValidReferers: &model.Referers{None: true, Hosts: []string{"*.example.com"}, Regex: []string{"g"}, HostRegex: []string{"h"}}}
	// A child of /api/ overrides one field and keeps the rest.
	cfg.Routes[0].Spec.HTTP = &model.HTTPSettings{MaxBodySize: "0", MaxRanges: &zero, KeepaliveDisable: []string{"safari"}}
	cfg.Routes[0].Spec.Children = []string{"rt_child"}
	cfg.Routes = append(cfg.Routes, &model.Route{Meta: meta("rt_child", "child"), Spec: model.RouteSpec{
		Match:  model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/api/v1/"}},
		Action: model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "up_api"}},
		HTTP:   &model.HTTPSettings{ETag: &on, KeepaliveTimeout: "0s", Types: map[string]string{"x": "text/x"}, TypesOnly: &on, RecursiveErrorPages: &on, Expires: "modified -1"},
	}})
	for _, r := range []model.Resource{cfg.Listeners[0], cfg.Sites[0], cfg.Routes[0], cfg.Routes[2]} {
		if es := model.Validate(r); es != nil {
			t.Fatalf("%s: %v", r.Common().ID, es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	head := snap.GetListeners()[0].GetHead()
	if head.GetBufferSize() != 2048 || head.GetMaxSize() != 65536 || head.GetLineSize() != 16384 || head.GetMaxHeaders() != 5000 || head.GetTimeoutMs() != 10000 ||
		!head.GetUnderscores() || !head.GetStrictNames() || !head.GetKeepSlashes() {
		t.Errorf("head = %v", head)
	}
	site := snap.GetSites()[0]
	if h := site.GetHttp(); h.GetMaxBody() != 10<<20 || h.GetServerTokens() != snapshotv1.ServerTokens_SERVER_TOKENS_OFF ||
		h.GetKeepaliveTimeoutMs() != 30000 || h.GetKeepaliveHeaderS() != 25 || !h.GetNoEtag() || h.GetExpires() != "1h" ||
		h.GetLingeringClose() != snapshotv1.LingeringClose_LINGERING_CLOSE_ALWAYS || h.GetLingeringTimeMs() != 10000 ||
		h.GetLingeringTimeoutMs() != 2000 || !h.GetResetTimedoutConnection() || h.GetKeepaliveMinTimeoutMs() != 1000 {
		t.Errorf("site http = %v", h)
	}
	if r := site.GetHttp().GetValidReferers(); !r.GetNone() || r.GetBlocked() || !slices.Equal(r.GetHosts(), []string{"*.example.com"}) ||
		!slices.Equal(r.GetRegex(), []string{"g"}) || !slices.Equal(r.GetHostRegex(), []string{"h"}) {
		t.Errorf("referers = %v", r)
	}
	// Inherited by routes.
	if r := site.GetRoutes()[0].GetHttp().GetValidReferers(); !r.GetNone() {
		t.Errorf("route referers = %v", r)
	}
	api := site.GetRoutes()[0]
	if h := api.GetHttp(); h.GetMaxBody() != math.MaxUint64 || h.MaxRanges == nil || h.GetMaxRanges() != 0 ||
		h.GetServerTokens() != snapshotv1.ServerTokens_SERVER_TOKENS_OFF || !h.GetNoEtag() ||
		!slices.Equal(h.GetKeepaliveDisable(), []snapshotv1.KeepaliveDisable{snapshotv1.KeepaliveDisable_KEEPALIVE_DISABLE_SAFARI}) || h.GetExpires() != "1h" {
		t.Errorf("api http = %v", h)
	}
	child := api.GetChildren()[0]
	if h := child.GetHttp(); h.GetMaxBody() != math.MaxUint64 || h.GetNoEtag() || !h.GetNoKeepalive() || h.GetKeepaliveTimeoutMs() != 0 ||
		h.GetKeepaliveHeaderS() != 25 || h.GetTypes()["x"] != "text/x" || !h.GetTypesOnly() || !h.GetRecursiveErrorPages() || h.GetExpires() != "modified -1" {
		t.Errorf("child http = %v", h)
	}
	// A route under a site without settings gets the site's (none here).
	if h := site.GetRoutes()[1].GetHttp(); h.GetMaxBody() != 10<<20 {
		t.Errorf("root http = %v", h)
	}
	// Defaults everywhere: nothing is sent.
	snap, err = Compile(validConfig(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if snap.GetSites()[0].GetHttp() != nil || snap.GetSites()[0].GetRoutes()[0].GetHttp() != nil || snap.GetListeners()[0].GetHead() != nil {
		t.Errorf("defaults sent: %v", snap.GetSites()[0])
	}
}

func TestValidateHTTPSettings(t *testing.T) {
	for name, h := range map[string]*model.HTTPSettings{
		"maxBodySize":            {MaxBodySize: "big"},
		"keepaliveHeader":        {KeepaliveHeader: "1500ms"},
		"keepaliveDisable":       {KeepaliveDisable: []string{"none", "msie6"}},
		"serverTokens":           {ServerTokens: "maybe"},
		"ifModifiedSince":        {IfModifiedSince: "after"},
		"lingeringClose":         {LingeringClose: "sometimes"},
		"lingeringTimeout":       {LingeringTimeout: "soon"},
		"defaultType":            {DefaultType: "html"},
		"types":                  {Types: map[string]string{".html": "text/html"}},
		"validReferers":          {ValidReferers: &model.Referers{None: true}},
		"validReferers.hosts[0]": {ValidReferers: &model.Referers{Hosts: []string{"a.*.com"}}},
		"validReferers.regex[0]": {ValidReferers: &model.Referers{Regex: []string{""}}},
		"validReferers.hosts[1]": {ValidReferers: &model.Referers{Hosts: []string{"a.com", "A.com/img/"}}},
		"disableSymlinks.mode":   {DisableSymlinks: &model.DisableSymlinks{Mode: "yes"}},
		"disableSymlinks.from":   {DisableSymlinks: &model.DisableSymlinks{Mode: "off", From: "/srv"}},
		"secureLink.secret":      {SecureLink: &model.SecureLink{Secret: "k", Link: "$arg_h"}},
		"bodyInFile":             {BodyInFile: "always"},
		"earlyHints[1]":          {EarlyHints: []string{"$http2", ""}},
		"postAction":             {PostAction: &model.PostAction{URI: "/a", Route: "r"}},
		"postAction.uri":         {PostAction: &model.PostAction{URI: "a"}},
	} {
		s := validConfig().Sites[0]
		s.Spec.HTTP = h
		if es := model.Validate(s); es == nil || !strings.Contains(es.Error(), "spec.http."+name) {
			t.Errorf("%s: %v", name, es)
		}
	}
	site := validConfig().Sites[0]
	site.Spec.BodyEarlyRead = []string{"$arg_a", ""}
	if es := model.Validate(site); es == nil || !strings.Contains(es.Error(), "spec.bodyEarlyRead[1]") {
		t.Errorf("bodyEarlyRead: %v", es)
	}
	l := validConfig().Listeners[0]
	l.Spec.Socket = &model.SocketBuffers{Rcvbuf: "0", Sndbuf: "3g"}
	if es := model.Validate(l); es == nil || !strings.Contains(es.Error(), "spec.socket.rcvbuf") || !strings.Contains(es.Error(), "spec.socket.sndbuf") {
		t.Errorf("socket: %v", es)
	}
	l = validConfig().Listeners[0]
	l.Spec.HTTP2MaxStreams = 10
	if es := model.Validate(l); es == nil || !strings.Contains(es.Error(), "http2MaxStreams") {
		t.Errorf("http2MaxStreams without http2: %v", es)
	}
	l = validConfig().Listeners[0]
	l.Spec.RequestHead = &model.RequestHead{LineSize: "big", MaxSize: "0"}
	if es := model.Validate(l); es == nil || !strings.Contains(es.Error(), "lineSize") || !strings.Contains(es.Error(), "maxSize") {
		t.Errorf("head: %v", es)
	}
}

func TestCompileRewriteSteps(t *testing.T) {
	cfg := validConfig()
	cfg.Sites[0].Spec.Rewrite = []model.Rewrite{{Set: &model.RewriteSet{Variable: "who", Value: "anon"}}}
	cfg.Routes[0].Spec.Rewrite = []model.Rewrite{
		{If: &model.RewriteIf{Value: "$http_x", Op: model.IfNoRegexCI, Operand: "^a", Then: []model.Rewrite{
			{Set: &model.RewriteSet{Variable: "who", Value: "b"}},
			{Set: &model.RewriteSet{Variable: "tag", Value: "$1"}},
			{Return: &model.ReturnAction{Status: 403}},
		}}},
		{Break: true},
		{Regex: "^/a$", Replacement: "/b", Flag: model.RewriteLast},
	}
	for _, r := range []model.Resource{cfg.Sites[0], cfg.Routes[0]} {
		if es := model.Validate(r); es != nil {
			t.Fatalf("%s: %v", r.Common().ID, es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.GetVariables(); !slices.Equal(got, []string{"who", "tag"}) {
		t.Errorf("variables = %q", got)
	}
	var rw []*snapshotv1.Rewrite
	for _, r := range snap.GetSites()[0].GetRoutes() {
		if r.GetId() == cfg.Routes[0].ID {
			rw = r.GetRewrites()
		}
	}
	if len(rw) != 3 {
		t.Fatalf("rewrites = %v", rw)
	}
	c := rw[0].GetIf()
	if c.GetOp() != snapshotv1.RewriteIf_OP_REGEX || !c.GetNegate() || !c.GetCaseless() || c.GetValue() != "$http_x" || len(c.GetThen()) != 3 ||
		c.GetThen()[2].GetReturn().GetStatus() != 403 {
		t.Errorf("if = %v", c)
	}
	if !rw[1].GetBreak() || rw[2].GetStep() != nil || rw[2].GetFlag() != snapshotv1.Rewrite_FLAG_LAST {
		t.Errorf("break, rule = %v, %v", rw[1], rw[2])
	}

	// set may overwrite a lookup, as in nginx: the name stays a lookup.
	cfg.Lookups = []*model.Lookup{{Meta: meta("lk_who", "who"), Spec: model.LookupSpec{Type: model.LookupMap, Source: "$host", Map: &model.MapTable{Default: "x"}}}}
	snap, err = Compile(cfg, 2)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(snap.GetVariables(), "who") || len(snap.GetLookups()) != 1 {
		t.Errorf("variables = %v, lookups = %v", snap.GetVariables(), snap.GetLookups())
	}
}

func TestValidateRewriteSteps(t *testing.T) {
	for name, rw := range map[string]model.Rewrite{
		"two steps":   {Break: true, Set: &model.RewriteSet{Variable: "a", Value: "b"}},
		"step + rule": {Break: true, Regex: "^/"},
		"bad var":     {Set: &model.RewriteSet{Variable: "A-b", Value: "x"}},
		"bad op":      {If: &model.RewriteIf{Value: "$a", Op: "<"}},
		"no operand":  {If: &model.RewriteIf{Value: "$a", Op: model.IfRegex}},
		"file arg":    {If: &model.RewriteIf{Value: "$a", Op: model.IfFile, Operand: "x"}},
		"no value":    {If: &model.RewriteIf{Op: model.IfExists}},
		"nested":      {If: &model.RewriteIf{Value: "$a", Then: []model.Rewrite{{Regex: "^/"}}}},
		"bad return":  {Return: &model.ReturnAction{Status: 1000}},
	} {
		cfg := validConfig()
		cfg.Routes[0].Spec.Rewrite = []model.Rewrite{rw}
		if es := model.Validate(cfg.Routes[0]); es == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCompileProxyBuffering(t *testing.T) {
	cfg := validConfig()
	off, on := false, true
	p := cfg.Routes[0].Spec.Action.Proxy
	p.Buffering = &model.ProxyBuffering{Response: &off, Request: &off, IgnoreClientAbort: true, ForceRanges: true}
	p.NextUpstreamTimeout, p.SocketKeepalive = "1500ms", true
	if es := model.Validate(cfg.Routes[0]); es != nil {
		t.Fatal(es)
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	pa := snap.GetSites()[0].GetRoutes()[0].GetAction().GetProxy()
	if !pa.GetNoBuffering() || !pa.GetNoRequestBuffering() || !pa.GetIgnoreClientAbort() || !pa.GetForceRanges() ||
		pa.GetNextUpstreamTimeoutMs() != 1500 || !pa.GetSocketKeepalive() {
		t.Errorf("proxy = %v", pa)
	}
	// on is the default and compiles to the unset fields.
	p.Buffering = &model.ProxyBuffering{Response: &on, Request: &on}
	snap, _ = Compile(cfg, 2)
	if pa := snap.GetSites()[0].GetRoutes()[0].GetAction().GetProxy(); pa.GetNoBuffering() || pa.GetNoRequestBuffering() {
		t.Errorf("on = %v", pa)
	}

	for path, a := range map[string]model.Action{
		"spec.action.gateway.catchStderr":       {Type: model.ActionGateway, Gateway: &model.GatewayAction{Protocol: model.GatewayUwsgi, ProxyAction: model.ProxyAction{Upstream: "u"}, CatchStderr: []string{"x"}}},
		"spec.action.gateway.catchStderr[0]":    {Type: model.ActionGateway, Gateway: &model.GatewayAction{Protocol: model.GatewayFastCGI, ProxyAction: model.ProxyAction{Upstream: "u"}, CatchStderr: []string{""}}},
		"spec.action.memcached.hideHeaders":     {Type: model.ActionMemcached, Memcached: &model.MemcachedAction{ProxyAction: model.ProxyAction{Upstream: "u", HideHeaders: []string{"x"}}}},
		"spec.action.grpc.buffering":            {Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "u", Buffering: &model.ProxyBuffering{IgnoreClientAbort: true}}}},
		"spec.action.memcached.buffering":       {Type: model.ActionMemcached, Memcached: &model.MemcachedAction{ProxyAction: model.ProxyAction{Upstream: "u", Buffering: &model.ProxyBuffering{IgnoreClientAbort: true}}}},
		"spec.action.proxy.nextUpstreamTimeout": {Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "u", NextUpstreamTimeout: "soon"}},
	} {
		r := &model.Route{Meta: meta("rt_x", "x"), Spec: model.RouteSpec{Match: model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}}, Action: a}}
		es := model.Validate(r)
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: %v", path, es)
		}
	}
	// Gateways take all of buffering.
	g := &model.Route{Meta: meta("rt_g", "g"), Spec: model.RouteSpec{Match: model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}},
		Action: model.Action{Type: model.ActionGateway, Gateway: &model.GatewayAction{Protocol: model.GatewayFastCGI, ProxyAction: model.ProxyAction{Upstream: "u",
			Buffering: &model.ProxyBuffering{IgnoreClientAbort: true, Response: &off, Request: &off, ForceRanges: true}}}}}}
	if es := model.Validate(g); es != nil {
		t.Errorf("gateway: %v", es)
	}
}

func TestCompileListenerSocket(t *testing.T) {
	cfg := validConfig()
	l := cfg.Listeners[0]
	l.Spec.ProxyProtocol, l.Spec.SoKeepalive = true, "30m:1m:5"
	if es := model.Validate(l); es != nil {
		t.Fatal(es)
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	ls := snap.GetListeners()[0]
	k := ls.GetSoKeepalive()
	if !ls.GetProxyProtocol() || !k.GetOn() || k.GetIdleS() != 1800 || k.GetIntervalS() != 60 || k.GetCount() != 5 {
		t.Errorf("listener = %v", ls)
	}
	l.Spec.SoKeepalive = "off"
	snap, _ = Compile(cfg, 2)
	if k := snap.GetListeners()[0].GetSoKeepalive(); k == nil || k.GetOn() {
		t.Errorf("off = %v", k)
	}

	for v, ok := range map[string]bool{"on": true, "::": true, "1s::": true, "::3": true, "1": false, "1ms::": false, "a:b:c": false, "::0": false} {
		if _, err := model.ParseSoKeepalive(v); (err == "") != ok {
			t.Errorf("ParseSoKeepalive(%q) = %q", v, err)
		}
	}
	bad := map[string]model.Resource{
		"spec.dualStack":   &model.Listener{Meta: meta("lst_x", "x"), Spec: model.ListenerSpec{Address: "0.0.0.0:80", DualStack: true}},
		"spec.soKeepalive": &model.Listener{Meta: meta("lst_x", "x"), Spec: model.ListenerSpec{Address: "[::]:80", SoKeepalive: "maybe"}},
		"spec.realIpFrom":  &model.Stream{Meta: meta("str_x", "x"), Spec: model.StreamSpec{Address: "0.0.0.0:9", RealIPFrom: []string{"10.0.0.1"}}},
		"spec.protocol":    &model.Stream{Meta: meta("str_x", "x"), Spec: model.StreamSpec{Address: "0.0.0.0:9", Protocol: model.StreamUDP, AcceptProxyProtocol: true}},
	}
	for path, o := range bad {
		es := model.Validate(o)
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: %v", path, es)
		}
	}
}

func TestCompileAliasLimitExceptSatisfy(t *testing.T) {
	cfg := validConfig()
	cfg.Routes[1].Spec.Match.Path = model.PathMatch{Type: model.PathPrefix, Value: "/files/"}
	cfg.Routes[1].Spec.Action.Static.Alias = true
	yes := true
	cfg.Sites[0].Spec.HTTP = &model.HTTPSettings{SatisfyAny: &yes, AuthDelay: "250ms"}
	cfg.Policies = []*model.Policy{
		{Meta: meta("pol_ip", "ip"), Spec: model.PolicySpec{Type: model.PolicyIPAccess, IPAccess: &model.IPAccessPolicy{Rules: []model.IPRule{{Action: "deny", From: "all"}}}}},
		{Meta: meta("pol_hdr", "hdr"), Spec: model.PolicySpec{Type: model.PolicyHeaders, Headers: &model.HeadersPolicy{}}},
	}
	cfg.Routes[0].Spec.LimitExcept = &model.LimitExcept{Methods: []string{"GET", "OPTIONS"}, Policies: []string{"pol_ip"}}
	for _, r := range cfg.Routes {
		if es := model.Validate(r); es != nil {
			t.Fatal(es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	routes := snap.GetSites()[0].GetRoutes()
	api, files := routes[0], routes[1]
	if a := files.GetAction().GetStatic().GetAlias(); a != uint32(len("/files/")) {
		t.Errorf("alias = %d", a)
	}
	le := api.GetAccess().GetLimitExcept()
	if !slices.Equal(le.GetMethods(), []string{"GET", "OPTIONS"}) || len(le.GetAccess().GetRules()) != 1 {
		t.Errorf("limit_except = %v", le)
	}
	// The inherited satisfy and auth_delay reach the inner access as well.
	for _, a := range []*snapshotv1.Access{api.GetAccess(), le.GetAccess()} {
		if !a.GetSatisfyAny() || a.GetAuthDelayMs() != 250 {
			t.Errorf("access = %v", a)
		}
	}

	cfg.Routes[0].Spec.LimitExcept.Policies = []string{"pol_hdr"}
	if _, err := Compile(cfg, 2); err == nil || !strings.Contains(err.Error(), "does not apply inside limitExcept") {
		t.Errorf("headers in limitExcept: %v", err)
	}
	bad := *cfg.Routes[1]
	bad.Spec.Match.Path = model.PathMatch{}
	if es := model.Validate(&bad); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == "spec.action.static.alias" }) {
		t.Errorf("alias without a path: %v", es)
	}
}

func TestCompileTLSSessionsAndRevocation(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile("../importer/nginx/testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	key := bytes.Repeat([]byte{7}, 48)
	cfg := validConfig()
	cfg.Certificates = []*model.Certificate{{Meta: meta("cert_a", "a"), Spec: model.CertificateSpec{
		ChainPEM: read("cert.pem"), KeyPEM: read("key.pem"), OCSPResponse: base64.StdEncoding.EncodeToString([]byte(read("ocsp.der"))),
	}}}
	cfg.Listeners[0].Spec.TLS = &model.ListenerTLS{
		DefaultCertificate: "cert_a", SessionTimeout: "10m",
		SessionTicketKeys: []string{base64.StdEncoding.EncodeToString(key)},
		ClientAuth:        &model.ClientAuth{Mode: model.ClientAuthOptional, CA: read("ca.pem"), Trusted: read("cert.pem"), CRL: read("ca.crl")},
	}
	cfg.Sites[0].Spec.Certificates = []string{"cert_a"}
	cfg.Sites[0].Spec.RejectHandshake = true
	cfg.Upstreams[0].Spec.TLS = &model.UpstreamTLS{Verify: true, CRL: read("ca.crl"), NoSessionReuse: true}
	for _, r := range []model.Resource{cfg.Listeners[0], cfg.Certificates[0], cfg.Upstreams[0]} {
		if es := model.Validate(r); es != nil {
			t.Fatal(es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	lt := snap.GetListeners()[0].GetTls()
	if lt.GetSessionTimeoutS() != 600 || len(lt.GetSessionTicketKeys()) != 1 || !bytes.Equal(lt.GetSessionTicketKeys()[0], key) {
		t.Errorf("listener tls = %v", lt)
	}
	if a := lt.GetClientAuth(); a.GetCrl() == "" || a.GetTrusted() != read("cert.pem") || a.GetCa() != read("ca.pem") {
		t.Errorf("client auth = %v", a)
	}
	if c := snap.GetCertificates()[0]; string(c.GetOcspResponse()) != read("ocsp.der") {
		t.Error("ocsp response missing")
	}
	if !snap.GetSites()[0].GetRejectHandshake() {
		t.Error("reject_handshake missing")
	}
	if u := snap.GetUpstreams()[0].GetTls(); u.GetCrl() == "" || !u.GetNoSessionReuse() {
		t.Errorf("upstream tls = %v", u)
	}

	bad := func(r model.Resource, path string) {
		t.Helper()
		if es := model.Validate(r); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("want error at %s, got %v", path, es)
		}
	}
	l := *cfg.Listeners[0]
	lt2 := *l.Spec.TLS
	lt2.SessionTicketKeys = []string{base64.StdEncoding.EncodeToString(key[:32])}
	lt2.SessionTimeout = "1500ms"
	ca := *lt2.ClientAuth
	ca.CRL = read("ca.pem")
	ca.Trusted = read("ca.crl")
	lt2.ClientAuth = &ca
	l.Spec.TLS = &lt2
	bad(&l, "spec.tls.sessionTicketKeys[0]")
	bad(&l, "spec.tls.sessionTimeout")
	bad(&l, "spec.tls.clientAuth.crl")
	bad(&l, "spec.tls.clientAuth.trusted")
	// trusted alone is enough to verify; neither is not.
	only := *lt2.ClientAuth
	only.CA, only.CRL, only.Trusted = "", "", read("ca.pem")
	lt2.ClientAuth = &only
	if es := model.Validate(&l); slices.ContainsFunc(es, func(e model.FieldError) bool { return strings.HasPrefix(e.Path, "spec.tls.clientAuth") }) {
		t.Errorf("trusted only: %v", es)
	}
	only.Trusted = ""
	bad(&l, "spec.tls.clientAuth.ca")
	u := *cfg.Upstreams[0]
	u.Spec.TLS = &model.UpstreamTLS{CRL: read("ca.crl")}
	bad(&u, "spec.tls.crl")
	ct := *cfg.Certificates[0]
	ct.Spec.OCSPResponse = "!!"
	bad(&ct, "spec.ocspResponse")
}

func TestCompileIfBlockSettings(t *testing.T) {
	cfg := validConfig()
	on := true
	// rt_api: if ($arg_s) { use rt_if }, nested in an if as well; rt_if
	// adds a header policy and its own expires.
	cfg.Routes[0].Spec.HTTP = &model.HTTPSettings{ETag: &on, Expires: "1h"}
	cfg.Routes[0].Spec.Policies = []string{"pol_outer"}
	cfg.Routes[0].Spec.ErrorPages = []model.ErrorPage{{Codes: []uint32{404}, URI: "/404.html"}}
	cfg.Routes[0].Spec.Rewrite = []model.Rewrite{{If: &model.RewriteIf{Value: "$arg_a", Then: []model.Rewrite{
		{If: &model.RewriteIf{Value: "$arg_s", Route: "rt_if"}},
	}}}}
	cfg.Routes = append(cfg.Routes, &model.Route{Meta: meta("rt_if", "if"), Spec: model.RouteSpec{
		Match:    model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/api/"}},
		Action:   model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 200, Text: "if"}},
		Policies: []string{"pol_inner"},
		HTTP:     &model.HTTPSettings{Expires: "max"},
	}})
	hdr := func(id, name string) *model.Policy {
		return &model.Policy{Meta: meta(id, strings.ReplaceAll(id, "_", "-")), Spec: model.PolicySpec{Type: model.PolicyHeaders, Headers: &model.HeadersPolicy{
			Response: model.HeaderOps{Set: map[string]string{name: "1"}}}}}
	}
	cfg.Policies = []*model.Policy{hdr("pol_outer", "X-Outer"), hdr("pol_inner", "X-Inner")}
	for _, r := range cfg.Routes {
		if es := model.Validate(r); es != nil {
			t.Fatal(es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	site := snap.GetSites()[0]
	if len(site.GetRoutes()) != 2 {
		t.Errorf("if route placed in the tree: %d routes", len(site.GetRoutes()))
	}
	n := site.GetRoutes()[0].GetRewrites()[0].GetIf().GetThen()[0].GetIf().Route
	if n == nil {
		t.Fatal("no if route")
	}
	ir := site.GetNamedRoutes()[*n]
	if ir.GetId() != "rt_if" || ir.GetAction().GetReturn().GetText() != "if" {
		t.Errorf("if route = %v", ir)
	}
	names := map[string]bool{}
	for _, h := range ir.GetResponseHeaders().GetSet() {
		names[h.GetName()] = true
	}
	if !names["X-Outer"] || !names["X-Inner"] {
		t.Errorf("if route headers = %v", names)
	}
	if h := ir.GetHttp(); h.GetExpires() != "max" || h.GetNoEtag() {
		t.Errorf("if route http = %v", h)
	}
	if len(ir.GetErrorPages()) != 1 || ir.GetErrorPages()[0].GetUri() != "/404.html" {
		t.Errorf("if route error pages = %v", ir.GetErrorPages())
	}

	// The same route as a tree route, or holding rewrite steps, is refused;
	// a site's if cannot name settings.
	bad := validConfig()
	bad.Routes = cfg.Routes
	bad.Policies = cfg.Policies
	bad.Sites[0].Spec.Routes = []string{"rt_api", "rt_root", "rt_if"}
	if _, err := Compile(bad, 1); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("tree and if route: %v", err)
	}
	cfg.Routes[2].Spec.Rewrite = []model.Rewrite{{Break: true}}
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "cannot have rewrite steps") {
		t.Errorf("if route with rewrites: %v", err)
	}
	site2 := validConfig().Sites[0]
	site2.Spec.Rewrite = []model.Rewrite{{If: &model.RewriteIf{Value: "$a", Route: "rt_if"}}}
	if es := model.Validate(site2); len(es) == 0 {
		t.Error("site if with a route accepted")
	}
}

func TestCompileHeaderReplace(t *testing.T) {
	cfg := validConfig()
	pol := func(id string, o model.HeaderOps) *model.Policy {
		return &model.Policy{Meta: meta(id, strings.ReplaceAll(id, "_", "-")), Spec: model.PolicySpec{Type: model.PolicyHeaders,
			Headers: &model.HeadersPolicy{Response: o}}}
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_site"}
	cfg.Routes[0].Spec.Policies = []string{"pol_route"}
	cfg.Policies = []*model.Policy{
		pol("pol_site", model.HeaderOps{Set: map[string]string{"X-A": "1"}, Add: []model.HeaderValue{{Name: "X-B", Value: "2"}}, Remove: []string{"Server"}}),
		pol("pol_route", model.HeaderOps{Set: map[string]string{"X-C": "3"}, Replace: true}),
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	routes := snap.GetSites()[0].GetRoutes()
	h := routes[0].GetResponseHeaders()
	if len(h.GetSet()) != 1 || h.GetSet()[0].GetName() != "X-C" || len(h.GetAdd()) != 0 || !slices.Equal(h.GetRemove(), []string{"server"}) {
		t.Errorf("replaced = %v", h)
	}
	if h := routes[1].GetResponseHeaders(); len(h.GetSet()) != 1 || len(h.GetAdd()) != 1 {
		t.Errorf("inherited = %v", h)
	}
}

func TestCompileStubStatusAndHTTP2Streams(t *testing.T) {
	cfg := validConfig()
	cfg.Routes[0].Spec.Action = model.Action{Type: model.ActionStubStatus}
	l := cfg.Listeners[0]
	l.Spec.TLS = &model.ListenerTLS{}
	l.Spec.HTTP2, l.Spec.HTTP2MaxStreams = true, 64
	if es := model.Validate(cfg.Routes[0]); es != nil {
		t.Fatal(es)
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if snap.GetSites()[0].GetRoutes()[0].GetAction().GetStubStatus() == nil {
		t.Errorf("action = %v", snap.GetSites()[0].GetRoutes()[0].GetAction())
	}
	if n := snap.GetListeners()[0].GetHttp2MaxConcurrentStreams(); n != 64 {
		t.Errorf("streams = %d", n)
	}
}

func TestCompileTrailers(t *testing.T) {
	cfg := validConfig()
	pol := func(id string, h model.HeadersPolicy) *model.Policy {
		return &model.Policy{Meta: meta(id, strings.ReplaceAll(id, "_", "-")), Spec: model.PolicySpec{Type: model.PolicyHeaders, Headers: &h}}
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_site"}
	cfg.Routes[0].Spec.Policies = []string{"pol_route"}
	cfg.Policies = []*model.Policy{
		pol("pol_site", model.HeadersPolicy{Trailers: model.HeaderOps{Set: map[string]string{"X-S": "s"}}}),
		pol("pol_route", model.HeadersPolicy{Trailers: model.HeaderOps{
			Set: map[string]string{"X-R": "r"},
			Add: []model.HeaderValue{{Name: "X-A", Value: "a", Always: true}},
		}}),
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	str := func(hs []*snapshotv1.HeaderValue) string {
		var out []string
		for _, h := range hs {
			out = append(out, fmt.Sprintf("%s=%s/%v", h.GetName(), h.GetValue(), h.GetAlways()))
		}
		return strings.Join(out, " ")
	}
	site := snap.GetSites()[0]
	if got := str(site.GetResponseTrailers()); got != "X-S=s/false" {
		t.Errorf("site trailers = %s", got)
	}
	routes := site.GetRoutes()
	if got := str(routes[0].GetResponseTrailers()); got != "X-R=r/false X-S=s/false X-A=a/true" {
		t.Errorf("route trailers = %s", got)
	}
	if got := str(routes[1].GetResponseTrailers()); got != "X-S=s/false" {
		t.Errorf("inherited trailers = %s", got)
	}

	bad := pol("pol_bad", model.HeadersPolicy{
		Trailers: model.HeaderOps{Remove: []string{"X-S"}},
		Request:  model.HeaderOps{Add: []model.HeaderValue{{Name: "X-Q", Value: "q", Always: true}}},
	})
	es := model.Validate(bad)
	for _, want := range []string{"spec.headers.trailers.remove", "spec.headers.request.add[0].always"} {
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == want }) {
			t.Errorf("%s: got %v", want, es)
		}
	}
}

func TestAccessLogBuffers(t *testing.T) {
	logPolicy := func(id, path string, l model.AccessLogPolicy) *model.Policy {
		l.Path = path
		return &model.Policy{Meta: meta(id, strings.ReplaceAll(id, "_", "-")), Spec: model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: &l}}
	}
	cfg := validConfig()
	cfg.Policies = []*model.Policy{
		logPolicy("pol_a", "/var/log/a.log", model.AccessLogPolicy{Buffer: "32k", Flush: "5s"}),
		// The same settings, written differently, share the file.
		logPolicy("pol_b", "/var/log/a.log", model.AccessLogPolicy{Buffer: "32768", Flush: "5000ms", Format: "main"}),
		logPolicy("pol_c", "/var/log/c.log.gz", model.AccessLogPolicy{Gzip: 6}),
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_a"}
	cfg.Routes[0].Spec.Policies = []string{"pol_b"}
	cfg.Routes[1].Spec.Policies = []string{"pol_c"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][][3]uint32{}
	for _, l := range snap.GetAccessLogs() {
		got[l.GetPath()] = append(got[l.GetPath()], [3]uint32{l.GetBufferSize(), l.GetFlushMs(), l.GetGzipLevel()})
	}
	a := [3]uint32{32 << 10, 5000, 0}
	if !slices.Equal(got["/var/log/a.log"], [][3]uint32{a, a}) || !slices.Equal(got["/var/log/c.log.gz"], [][3]uint32{{0, 0, 6}}) {
		t.Errorf("logs = %v", got)
	}

	cfg.Policies[1] = logPolicy("pol_b", "/var/log/a.log", model.AccessLogPolicy{Buffer: "16k"})
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), `like policy "pol_a"`) {
		t.Errorf("conflicting buffers: %v", err)
	}

	for i, l := range []model.AccessLogPolicy{{Buffer: "lots"}, {Buffer: "0"}, {Flush: "5s"}, {Buffer: "4k", Flush: "soon"}, {Gzip: 10}} {
		if es := model.Validate(logPolicy("pol_x", "/var/log/x.log", l)); len(es) == 0 {
			t.Errorf("case %d: no error", i)
		}
	}
}

func TestStickyLearnValidation(t *testing.T) {
	ok := model.Sticky{Type: model.StickyLearn, Lookup: []string{"$cookie_sid"}, Create: []string{"$upstream_cookie_sid"}, Zone: "32k"}
	for _, tc := range []struct {
		edit func(*model.Sticky)
		want string
	}{
		{func(*model.Sticky) {}, ""},
		{func(s *model.Sticky) { s.Lookup = nil }, "spec.sticky.lookup"},
		{func(s *model.Sticky) { s.Create = nil }, "spec.sticky.create"},
		{func(s *model.Sticky) { s.Zone = "" }, "spec.sticky.zone: is required"},
		{func(s *model.Sticky) { s.Zone = "31k" }, "spec.sticky.zone: must be a size"},
		{func(s *model.Sticky) { s.Timeout = "soon" }, "spec.sticky.timeout"},
		{func(s *model.Sticky) { s.Route = []string{"$x"} }, "spec.sticky.route"},
	} {
		cfg := validConfig()
		st := ok
		tc.edit(&st)
		cfg.Upstreams[0].Spec.Sticky = &st
		es := model.Validate(cfg.Upstreams[0])
		got := fmt.Sprint(es)
		if tc.want == "" && len(es) > 0 || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%+v: got %q, want %q", st, got, tc.want)
		}
		if tc.want != "" {
			continue
		}
		snap, err := Compile(cfg, 1)
		if err != nil {
			t.Fatal(err)
		}
		// 32k holds 250 sessions; the timeout defaults to nginx's 10m.
		if s := snap.GetUpstreams()[0].GetSticky(); s.GetMaxSessions() != 250 || s.GetTimeoutMs() != 600_000 {
			t.Errorf("sticky = %v", s)
		}
	}
}

// ALPN and OpenSSL configuration commands reach the snapshot in order;
// their form is checked, their meaning is left to OpenSSL.
func TestTLSConfCommandsAndALPN(t *testing.T) {
	cmds := []model.ConfCommand{{Name: "Options", Value: "PrioritizeChaCha"}, {Name: "MaxProtocol", Value: "TLSv1.2"}}
	cfg := validConfig()
	cfg.Upstreams[0].Spec.TLS = &model.UpstreamTLS{ALPN: []string{"imap", "x"}, ConfCommands: cmds}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	ut := snap.GetUpstreams()[0].GetTls()
	if fmt.Sprint(ut.GetAlpn()) != "[imap x]" || len(ut.GetConfCommands()) != 2 ||
		ut.GetConfCommands()[1].GetName() != "MaxProtocol" || ut.GetConfCommands()[1].GetValue() != "TLSv1.2" {
		t.Errorf("upstream tls = %v", ut)
	}
	lt := listenerTLS(&model.ListenerTLS{ConfCommands: cmds})
	if len(lt.GetConfCommands()) != 2 || lt.GetConfCommands()[0].GetValue() != "PrioritizeChaCha" {
		t.Errorf("listener tls = %v", lt)
	}
	for _, tc := range []struct {
		tls  model.UpstreamTLS
		want string
	}{
		{model.UpstreamTLS{ALPN: []string{""}}, "spec.tls.alpn[0]"},
		{model.UpstreamTLS{ALPN: []string{strings.Repeat("a", 256)}}, "spec.tls.alpn[0]"},
		{model.UpstreamTLS{ConfCommands: []model.ConfCommand{{Value: "x"}}}, "spec.tls.confCommands[0].name"},
		{model.UpstreamTLS{ConfCommands: []model.ConfCommand{{Name: "a", Value: "x\x00"}}}, "spec.tls.confCommands[0]: must not contain NUL"},
	} {
		cfg := validConfig()
		cfg.Upstreams[0].Spec.TLS = &tc.tls
		if got := fmt.Sprint(model.Validate(cfg.Upstreams[0])); !strings.Contains(got, tc.want) {
			t.Errorf("%+v: got %q, want %q", tc.tls, got, tc.want)
		}
	}
	l := &model.Listener{Meta: model.Meta{ID: "lst_a", Name: "a"}, Spec: model.ListenerSpec{Address: ":443", TLS: &model.ListenerTLS{ConfCommands: []model.ConfCommand{{Value: "x"}}}}}
	if got := fmt.Sprint(model.Validate(l)); !strings.Contains(got, "spec.tls.confCommands[0].name") {
		t.Errorf("listener: %q", got)
	}
}

// An upstream's host replaces its name as the Host requests carry, in
// proxy_redirect's default and in health checks.
func TestUpstreamHost(t *testing.T) {
	cfg := validConfig()
	u := cfg.Upstreams[0]
	u.Spec.Host = "api.internal"
	u.Spec.HealthCheck = &model.HealthCheck{}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	up := snap.GetUpstreams()[0]
	if up.GetHost() != "api.internal" || up.GetHealthCheck().GetHost() != "api.internal" {
		t.Errorf("host = %q, health check host = %q", up.GetHost(), up.GetHealthCheck().GetHost())
	}
	if rw := redirects(nil, u); len(rw) != 1 || rw[0].GetPattern() != "http://api.internal/" {
		t.Errorf("redirects = %v", rw)
	}
	u.Spec.Host = "a b"
	if got := fmt.Sprint(model.Validate(u)); !strings.Contains(got, "spec.host") {
		t.Errorf("validate = %q", got)
	}
}

// Stream content, the proxy extras and set steps reach the snapshot; the
// spec rules out mixed content and wrong-protocol settings.
func TestStreamExtras(t *testing.T) {
	cfg := validConfig()
	ret := "hi $who"
	cfg.Streams = []*model.Stream{
		{Meta: model.Meta{ID: "st_a", Name: "a"}, Spec: model.StreamSpec{
			Address: "127.0.0.1:9000", Return: &ret,
			Sets: []model.RewriteSet{{Variable: "who", Value: "$remote_addr"}},
		}},
		{Meta: model.Meta{ID: "st_b", Name: "b"}, Spec: model.StreamSpec{
			Address: "127.0.0.1:9001", Pass: "127.0.0.1:8080", ProxyProtocol: true,
		}},
		{Meta: model.Meta{ID: "st_c", Name: "c"}, Spec: model.StreamSpec{
			Address: "127.0.0.1:9002", Protocol: model.StreamUDP, Requests: 2, Bind: "$remote_addr", BindTransparent: true,
			UploadRate: "1k", DownloadRate: "$rate",
			Routes: []model.StreamRoute{{Upstream: cfg.Upstreams[0].ID}},
		}},
		{Meta: model.Meta{ID: "st_d", Name: "d"}, Spec: model.StreamSpec{
			Address: "127.0.0.1:9003", HalfClose: true, ProxyProtocol: true, ProxyProtocolV2: true,
			Routes: []model.StreamRoute{{Upstream: cfg.Upstreams[0].ID}},
		}},
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	st := snap.GetStreams()
	if st[0].GetReturnText() != ret || len(st[0].GetSets()) != 1 || st[0].GetSets()[0].GetName() != "who" ||
		!slices.Contains(snap.GetVariables(), "who") {
		t.Errorf("return = %v, variables %v", st[0], snap.GetVariables())
	}
	if st[1].GetPass() != "127.0.0.1:8080" || st[1].ReturnText != nil {
		t.Errorf("pass = %v", st[1])
	}
	if st[2].GetRequests() != 2 || st[2].GetBind() != "$remote_addr" || !st[2].GetBindTransparent() || st[3].GetBindTransparent() || st[2].GetUploadRate() != "1k" || st[2].GetDownloadRate() != "$rate" {
		t.Errorf("udp = %v", st[2])
	}
	if !st[3].GetHalfClose() || !st[3].GetProxyProtocol() || !st[3].GetProxyProtocolV2() || !st[1].GetProxyProtocol() || st[1].GetProxyProtocolV2() {
		t.Errorf("tcp = %v", st[3])
	}
	up := cfg.Upstreams[0].ID
	for _, tc := range []struct {
		spec model.StreamSpec
		want string
	}{
		{model.StreamSpec{Address: "127.0.0.1:9", ProxyProtocolV2: true, Routes: []model.StreamRoute{{Upstream: up}}}, "spec.proxyProtocolV2: needs proxyProtocol"},
		{model.StreamSpec{Return: &ret, Pass: "127.0.0.1:1"}, "spec.pass: conflicts with return"},
		{model.StreamSpec{Return: &ret, Routes: []model.StreamRoute{{Upstream: up}}}, "spec.routes: must be empty"},
		{model.StreamSpec{}, "spec.routes: at least one route is required"},
		{model.StreamSpec{Protocol: model.StreamUDP, Pass: "127.0.0.1:1"}, "spec.pass: only for tcp"},
		{model.StreamSpec{Requests: 1, Routes: []model.StreamRoute{{Upstream: up}}}, "spec.requests: only for udp"},
		{model.StreamSpec{Protocol: model.StreamUDP, HalfClose: true, Routes: []model.StreamRoute{{Upstream: up}}}, "spec.halfClose: only for tcp"},
		{model.StreamSpec{UploadRate: "1g", Routes: []model.StreamRoute{{Upstream: up}}}, "spec.uploadRate"},
		{model.StreamSpec{DownloadRate: "x", Routes: []model.StreamRoute{{Upstream: up}}}, "spec.downloadRate"},
		{model.StreamSpec{Sets: []model.RewriteSet{{Variable: "A"}}, Return: &ret}, "spec.sets[0].variable"},
	} {
		tc.spec.Address = "127.0.0.1:9100"
		s := &model.Stream{Meta: model.Meta{ID: "st_x", Name: "x"}, Spec: tc.spec}
		if got := fmt.Sprint(model.Validate(s)); !strings.Contains(got, tc.want) {
			t.Errorf("%+v: got %q, want %q", tc.spec, got, tc.want)
		}
	}
}

// A TLS listener's passthrough names an addressless sslPreread stream by
// index; the stream binds nothing, so it claims no address.
func TestListenerPassthrough(t *testing.T) {
	cfg := validConfig()
	up := cfg.Upstreams[0].ID
	cfg.Listeners[0].Spec.TLS = &model.ListenerTLS{}
	cfg.Listeners[0].Spec.Passthrough = "st_b"
	cfg.Streams = []*model.Stream{
		{Meta: meta("st_a", "a"), Spec: model.StreamSpec{Address: "127.0.0.1:9000", Routes: []model.StreamRoute{{Upstream: up}}}},
		{Meta: meta("st_b", "b"), Spec: model.StreamSpec{SSLPreread: true, Routes: []model.StreamRoute{{Upstream: up,
			ServerNames: []model.HostMatch{{Type: model.HostExact, Value: "db.example.com"}}}}}},
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if l := snap.GetListeners()[0]; l.Passthrough == nil || l.GetPassthrough() != 1 || snap.GetStreams()[1].GetAddress() != "" {
		t.Errorf("listener = %v, streams = %v", l, snap.GetStreams())
	}

	cfg.Streams[1].Spec.SSLPreread = false
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "spec.address: is required unless") {
		t.Errorf("addressless without sslPreread: %v", err)
	}
	cfg.Listeners[0].Spec.Passthrough = "st_a"
	cfg.Streams[1].Spec.SSLPreread = true
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), `passthrough: stream "st_a" must be tcp with sslPreread`) {
		t.Errorf("plain stream: %v", err)
	}
	cfg.Listeners[0].Spec.Passthrough = "st_none"
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "spec.passthrough") {
		t.Errorf("missing stream: %v", err)
	}
	cfg.Listeners[0].Spec.TLS = nil
	cfg.Listeners[0].Spec.Passthrough = "st_b"
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "spec.passthrough: requires tls") {
		t.Errorf("plain listener: %v", err)
	}
}

// Listen socket options, stream ALPN and handshake rejection, and
// uwsgi_string reach the snapshot; the spec checks where they apply.
func TestListenOptionsStreamTLSAndUwsgiString(t *testing.T) {
	cfg := validConfig()
	opts := model.ListenOptions{FastOpen: 8, Deferred: true, Multipath: true}
	cfg.Listeners[0].Spec.ListenOptions = opts
	cfg.Streams = []*model.Stream{{Meta: meta("st_a", "a"), Spec: model.StreamSpec{
		Address: "127.0.0.1:9000", ListenOptions: opts, TLS: &model.ListenerTLS{},
		ALPN: []string{"b", "a"}, RejectHandshake: true, Routes: []model.StreamRoute{{Upstream: cfg.Upstreams[0].ID}},
	}}}
	cfg.Routes[0].Spec.Action = model.Action{Type: model.ActionGateway, Gateway: &model.GatewayAction{
		Protocol: model.GatewayUwsgi, ProxyAction: model.ProxyAction{Upstream: cfg.Upstreams[0].ID}, UwsgiString: "x",
	}}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	l, st := snap.GetListeners()[0], snap.GetStreams()[0]
	if l.GetFastOpen() != 8 || !l.GetDeferred() || !l.GetMultipath() {
		t.Errorf("listener = %v", l)
	}
	if st.GetFastOpen() != 8 || !st.GetDeferred() || !st.GetMultipath() || !st.GetRejectHandshake() ||
		fmt.Sprint(st.GetAlpn()) != "[b a]" || st.GetTls() == nil || st.GetTls().DefaultCertificate != nil {
		t.Errorf("stream = %v", st)
	}
	if g := snap.GetSites()[0].GetRoutes()[0].GetAction().GetGateway(); g.GetUwsgiString() != "x" {
		t.Errorf("gateway = %v", g)
	}
	up := cfg.Upstreams[0].ID
	routes := []model.StreamRoute{{Upstream: up}}
	for _, tc := range []struct {
		spec model.StreamSpec
		want string
	}{
		{model.StreamSpec{Protocol: model.StreamUDP, ListenOptions: model.ListenOptions{Deferred: true}, Routes: routes}, "spec.protocol: fastOpen, deferred and multipath need tcp"},
		{model.StreamSpec{ALPN: []string{"a"}, Routes: routes}, "spec.tls: required with alpn or rejectHandshake"},
		{model.StreamSpec{RejectHandshake: true, Routes: routes}, "spec.tls: required with alpn or rejectHandshake"},
		{model.StreamSpec{TLS: &model.ListenerTLS{}, Routes: routes}, "spec.tls.defaultCertificate: required unless rejectHandshake"},
		{model.StreamSpec{TLS: &model.ListenerTLS{}, RejectHandshake: true, ALPN: []string{""}, Routes: routes}, "spec.alpn[0]: must have 1 to 255 bytes"},
	} {
		tc.spec.Address = "127.0.0.1:9100"
		s := &model.Stream{Meta: meta("st_x", "x"), Spec: tc.spec}
		if got := fmt.Sprint(model.Validate(s)); !strings.Contains(got, tc.want) {
			t.Errorf("%+v: got %q, want %q", tc.spec, got, tc.want)
		}
	}
	r := &model.Route{Meta: meta("rt_x", "x"), Spec: cfg.Routes[0].Spec}
	r.Spec.Action.Gateway = &model.GatewayAction{Protocol: model.GatewayFastCGI, ProxyAction: model.ProxyAction{Upstream: up}, UwsgiString: "x"}
	if got := fmt.Sprint(model.Validate(r)); !strings.Contains(got, "spec.action.gateway.uwsgiString: only for uwsgi") {
		t.Errorf("fastcgi uwsgiString: %q", got)
	}
}

func TestOCSPAndCertificateCompression(t *testing.T) {
	b, err := os.ReadFile("../importer/nginx/testdata/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	ca := string(b)
	cfg := validConfig()
	cfg.Listeners[0].Spec.TLS = &model.ListenerTLS{
		Stapling: &model.Stapling{Responder: "http://ocsp.test/x", Verify: true, Trusted: ca},
		ClientAuth: &model.ClientAuth{Mode: model.ClientAuthRequire, CA: ca, OCSP: &model.ClientOCSP{
			Leaf: true, Responder: "HTTP://ocsp.test:81", Cache: "one", CacheSize: 9,
		}},
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	lt := snap.Listeners[0].Tls
	if s := lt.Stapling; s == nil || s.Responder != "http://ocsp.test/x" || !s.Verify || s.Trusted != ca {
		t.Errorf("stapling = %v", lt.Stapling)
	}
	if o := lt.ClientAuth.Ocsp; o == nil || !o.Leaf || o.Responder != "HTTP://ocsp.test:81" || o.Cache != "one" || o.CacheSize != 9 {
		t.Errorf("ocsp = %v", lt.ClientAuth.Ocsp)
	}
	if lt.CertificateCompression {
		t.Error("compression set")
	}
	cfg.Listeners[0].Spec.TLS = &model.ListenerTLS{CertificateCompression: true}
	if snap, err = Compile(cfg, 1); err != nil || !snap.Listeners[0].Tls.CertificateCompression || snap.Listeners[0].Tls.Stapling != nil {
		t.Errorf("compression: %v %v", err, snap)
	}

	auth := func(o model.ClientOCSP, mode model.ClientAuthMode) *model.ClientAuth {
		return &model.ClientAuth{Mode: mode, CA: ca, OCSP: &o}
	}
	for _, tc := range []struct {
		tls  model.ListenerTLS
		want string
	}{
		{model.ListenerTLS{ClientAuth: auth(model.ClientOCSP{}, model.ClientAuthOptionalNoCA)}, "spec.tls.clientAuth.ocsp: conflicts with optional_no_ca"},
		{model.ListenerTLS{ClientAuth: auth(model.ClientOCSP{Responder: "https://x"}, model.ClientAuthRequire)}, "spec.tls.clientAuth.ocsp.responder: must start with http://"},
		{model.ListenerTLS{ClientAuth: auth(model.ClientOCSP{Responder: "http:///p"}, model.ClientAuthRequire)}, "spec.tls.clientAuth.ocsp.responder: must have a host"},
		{model.ListenerTLS{ClientAuth: auth(model.ClientOCSP{Cache: "c"}, model.ClientAuthRequire)}, "spec.tls.clientAuth.ocsp.cacheSize: required with cache"},
		{model.ListenerTLS{ClientAuth: auth(model.ClientOCSP{CacheSize: 3}, model.ClientAuthRequire)}, "spec.tls.clientAuth.ocsp.cache: required with cacheSize"},
		{model.ListenerTLS{CertificateCompression: true, Stapling: &model.Stapling{}}, "spec.tls.stapling: conflicts with certificateCompression"},
		{model.ListenerTLS{Stapling: &model.Stapling{Responder: "ftp://x"}}, "spec.tls.stapling.responder: must start with http://"},
		{model.ListenerTLS{Stapling: &model.Stapling{Trusted: "junk"}}, "spec.tls.stapling.trusted"},
	} {
		l := &model.Listener{Meta: cfg.Listeners[0].Meta, Spec: model.ListenerSpec{Address: "127.0.0.1:9443", TLS: &tc.tls}}
		if got := fmt.Sprint(model.Validate(l)); !strings.Contains(got, tc.want) {
			t.Errorf("%+v: got %q, want %q", tc.tls, got, tc.want)
		}
	}
	for _, tc := range []struct {
		tls  model.ListenerTLS
		want string
	}{
		{model.ListenerTLS{SessionCacheName: "s"}, "spec.tls.sessionCacheSize: required with sessionCacheName"},
		{model.ListenerTLS{SeparateNames: []string{"", "*.a.example", "A.example"}}, "spec.tls.separateNames[2]: must be a lowercase hostname"},
		{model.ListenerTLS{ECHKeys: []string{ca}}, "spec.tls.echKeys[0]: must be PEM with a PRIVATE KEY and an ECHCONFIG"},
	} {
		l := &model.Listener{Meta: cfg.Listeners[0].Meta, Spec: model.ListenerSpec{Address: "127.0.0.1:9443", TLS: &tc.tls}}
		if got := fmt.Sprint(model.Validate(l)); !strings.Contains(got, tc.want) {
			t.Errorf("%+v: got %q, want %q", tc.tls, got, tc.want)
		}
	}
	ech := "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n-----BEGIN ECHCONFIG-----\ny\n-----END ECHCONFIG-----\n"
	cfg.Listeners[0].Spec.TLS = &model.ListenerTLS{EarlyData: true, ECHKeys: []string{ech}, SessionCacheName: "s", SessionCacheSize: 5}
	if snap, err = Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
	if lt := snap.Listeners[0].Tls; !lt.EarlyData || len(lt.EchKeys) != 1 || lt.EchKeys[0] != ech || lt.SessionCacheName != "s" || lt.SessionCacheSize != 5 {
		t.Errorf("batch 2 fields: %v", lt)
	}
	st := &model.Stream{Meta: meta("st_y", "y"), Spec: model.StreamSpec{Address: "127.0.0.1:9101", RejectHandshake: true,
		TLS: &model.ListenerTLS{EarlyData: true}, Routes: []model.StreamRoute{{Upstream: cfg.Upstreams[0].ID}}}}
	if got := fmt.Sprint(model.Validate(st)); !strings.Contains(got, "spec.tls.earlyData: only for listeners") {
		t.Errorf("stream early data: %q", got)
	}
	// A stream's TLS is checked the same way.
	s := &model.Stream{Meta: meta("st_x", "x"), Spec: model.StreamSpec{Address: "127.0.0.1:9100", RejectHandshake: true,
		TLS: &model.ListenerTLS{Stapling: &model.Stapling{Responder: "x"}}, Routes: []model.StreamRoute{{Upstream: cfg.Upstreams[0].ID}}}}
	if got := fmt.Sprint(model.Validate(s)); !strings.Contains(got, "spec.tls.stapling.responder: must start with http://") {
		t.Errorf("stream: %q", got)
	}
}

// A target needs a dynamic upstream and a dynamic upstream a target; the
// upstream gets no default redirect, as nginx proxy_pass with variables.
func TestListenerQuic(t *testing.T) {
	cfg := validConfig()
	l := cfg.Listeners[0]
	l.Spec.HTTP3 = true
	l.Spec.TLS = &model.ListenerTLS{}
	l.Spec.QUIC = &model.QUIC{HQ: true, Retry: true, StreamBufferSize: "10k", HostKey: "a2V5"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if q := snap.Listeners[0].Quic; !q.GetHq() || !q.GetRetry() || q.GetGso() || q.GetStreamBufferSize() != 10240 || string(q.GetHostKey()) != "key" {
		t.Errorf("quic = %v", q)
	}
	l.Spec.QUIC = &model.QUIC{GSO: true}
	if snap, _ = Compile(cfg, 1); !snap.Listeners[0].Quic.GetGso() || snap.Listeners[0].Quic.GetRetry() {
		t.Errorf("gso = %v", snap.Listeners[0].Quic)
	}
	for _, tc := range []struct {
		http3 bool
		q     model.QUIC
		want  string
	}{
		{false, model.QUIC{HQ: true}, "spec.quic: requires http3"},
		{true, model.QUIC{StreamBufferSize: "0"}, "spec.quic.streamBufferSize: must be a nonzero size"},
		{true, model.QUIC{StreamBufferSize: "big"}, "spec.quic.streamBufferSize: must be a nonzero size"},
		{true, model.QUIC{HostKey: "not base64!"}, "spec.quic.hostKey: must be base64"},
	} {
		l.Spec.HTTP3 = tc.http3
		l.Spec.QUIC = &tc.q
		if got := fmt.Sprint(model.Validate(l)); !strings.Contains(got, tc.want) {
			t.Errorf("%+v: got %q, want %q", tc.q, got, tc.want)
		}
	}
	l.Spec.HTTP3 = true
	l.Spec.QUIC = &model.QUIC{StreamBufferSize: "64k"}
	if es := model.Validate(l); es != nil {
		t.Errorf("valid quic: %v", es)
	}
	// HTTP/3 takes the groups TCP does.
	for _, g := range []string{"X25519MLKEM768:x25519:P-256", "ffdhe2048:secp521r1"} {
		l.Spec.TLS.Groups = g
		if es := model.Validate(l); es != nil {
			t.Errorf("groups %s over quic: %v", g, es)
		}
	}
}

func TestUpstreamConnections(t *testing.T) {
	cfg := validConfig()
	u := cfg.Upstreams[0]
	low := 5.0
	u.Spec.CircuitBreaker = &model.CircuitBreaker{MaxConnections: 8}
	u.Spec.TCPKeepalive = &model.TCPKeepalive{Time: "1m", Interval: "5s", Probes: 3}
	u.Spec.ProxyProtocol = 2
	u.Spec.Warmup = &model.Warmup{Duration: "30s", Aggression: 1.5, MinPercent: &low}
	u.Spec.PreferZone = true
	u.Spec.LocalityFailover = &model.LocalityFailover{Regions: map[string]string{"a": "kr"}, Failover: map[string]string{"kr": "jp"}}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := snap.Upstreams[0]
	if k := got.TcpKeepalive; k.GetTimeS() != 60 || k.GetIntervalS() != 5 || k.GetProbes() != 3 {
		t.Errorf("keepalive %v", k)
	}
	if w := got.Warmup; w.GetDurationMs() != 30_000 || w.GetAggression() != 1.5 || w.GetMinPercent() != 5 {
		t.Errorf("warmup %v", w)
	}
	if l := got.LocalityFailover; l.GetRegions()["a"] != "kr" || l.GetFailover()["kr"] != "jp" {
		t.Errorf("locality failover %v", l)
	}
	if got.CircuitBreaker.GetMaxConnections() != 8 || got.ProxyProtocol != 2 {
		t.Errorf("upstream %v", got)
	}

	for field, change := range map[string]func(*model.UpstreamSpec){
		"spec.proxyProtocol":            func(s *model.UpstreamSpec) { s.ProxyProtocol = 3 },
		"spec.tcpKeepalive.time":        func(s *model.UpstreamSpec) { s.TCPKeepalive = &model.TCPKeepalive{Time: "500ms"} },
		"spec.tcpKeepalive.probes":      func(s *model.UpstreamSpec) { s.TCPKeepalive = &model.TCPKeepalive{Probes: 128} },
		"spec.warmup.duration":          func(s *model.UpstreamSpec) { s.Warmup = &model.Warmup{} },
		"spec.warmup":                   func(s *model.UpstreamSpec) { s.Balancing.Algorithm = model.Random },
		"spec.localityFailover":         func(s *model.UpstreamSpec) { s.PreferZone = false },
		"spec.localityFailover.regions": func(s *model.UpstreamSpec) { s.LocalityFailover = &model.LocalityFailover{} },
	} {
		c := *u
		change(&c.Spec)
		if es := model.Validate(&c); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == field }) {
			t.Errorf("%s: errors %v", field, es)
		}
	}
}

func TestDynamicUpstreams(t *testing.T) {
	cfg := validConfig()
	u := cfg.Upstreams[0]
	u.Spec.Targets = nil
	u.Spec.Dynamic = true
	u.Spec.Resolver = &model.Resolver{Servers: []string{"10.0.0.53"}}
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), `upstream "up_api" is dynamic and needs a target`) {
		t.Errorf("no target: %v", err)
	}
	p := cfg.Routes[0].Spec.Action.Proxy
	p.Target = "$host:8080/x"
	cfg.Streams = []*model.Stream{{Meta: meta("st", "st"), Spec: model.StreamSpec{
		Address: "0.0.0.0:9000", Routes: []model.StreamRoute{{Upstream: u.ID, Target: "$host:9000"}},
	}}}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	up, pa := snap.GetUpstreams()[0], snap.GetSites()[0].GetRoutes()[0].GetAction().GetProxy()
	if !up.GetDynamic() || len(up.GetTargets()) != 0 || pa.GetTarget() != "$host:8080/x" || len(pa.GetRedirects()) != 0 ||
		snap.GetStreams()[0].GetRoutes()[0].GetTarget() != "$host:9000" {
		t.Errorf("upstream = %v, proxy = %v", up, pa)
	}
	u.Spec.Dynamic = false
	u.Spec.Targets = []model.Target{{Address: "10.0.0.1:80"}}
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), `upstream "up_api" is not dynamic, which a target needs`) {
		t.Errorf("fixed upstream: %v", err)
	}
	for _, c := range []struct {
		spec model.UpstreamSpec
		want string
	}{
		{model.UpstreamSpec{}, "at least one target is required without discovery or dynamic"},
		{model.UpstreamSpec{Dynamic: true, Targets: []model.Target{{Address: "a:1"}}}, "conflicts with targets"},
		{model.UpstreamSpec{Dynamic: true, Discovery: &model.Discovery{}}, "conflicts with targets"},
		{model.UpstreamSpec{Dynamic: true, Sticky: &model.Sticky{}}, "conflicts with targets"},
		{model.UpstreamSpec{Targets: []model.Target{{Address: "a:1"}}, SystemResolver: true}, "needs dynamic, without resolver"},
		{model.UpstreamSpec{Dynamic: true, SystemResolver: true, Resolver: &model.Resolver{Servers: []string{"10.0.0.53"}}}, "needs dynamic, without resolver"},
		{model.UpstreamSpec{Targets: []model.Target{{Address: "unix:run/app.sock"}}}, "a unix socket path must be absolute"},
		{model.UpstreamSpec{Targets: []model.Target{{Address: "unix:/run/app.sock", Resolve: true}}}, "resolve: does not apply to a unix socket"},
	} {
		if got := fmt.Sprint(model.Validate(&model.Upstream{Meta: meta("u", "u"), Spec: c.spec})); !strings.Contains(got, c.want) {
			t.Errorf("%+v: %s", c.spec, got)
		}
	}
	if es := model.Validate(&model.Upstream{Meta: meta("u", "u"), Spec: model.UpstreamSpec{Dynamic: true}}); es != nil {
		t.Errorf("dynamic: %v", es)
	}
	if es := model.Validate(&model.Upstream{Meta: meta("u", "u"), Spec: model.UpstreamSpec{Targets: []model.Target{{Address: "unix:/run/app.sock"}}}}); es != nil {
		t.Errorf("unix socket: %v", es)
	}
	r := cfg.Routes[0]
	r.Spec.Action.Proxy.Redirects = &model.Redirects{Default: true}
	if got := fmt.Sprint(model.Validate(r)); !strings.Contains(got, "redirects.default: cannot be used with a target") {
		t.Errorf("redirect default: %s", got)
	}
	r.Spec.Action = model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: u.ID, Target: "$host"}}}
	if es := model.Validate(r); es != nil {
		t.Errorf("grpc target: %v", es)
	}
}

func TestTunnelAction(t *testing.T) {
	cfg := validConfig()
	r := cfg.Routes[0]
	up := cfg.Upstreams[0]
	r.Spec.Action = model.Action{Type: model.ActionTunnel, Tunnel: &model.ProxyAction{
		Upstream: up.ID, Timeouts: model.ProxyTimeouts{Connect: "5s", Read: "1m"},
		Retry: &model.Retry{On: []string{"error"}, Tries: 2}, Bind: "127.0.0.1",
	}}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	pa := snap.GetSites()[0].GetRoutes()[0].GetAction().GetTunnel().GetProxy()
	if pa == nil || pa.GetConnectTimeoutMs() != 5000 || pa.GetReadTimeoutMs() != 60000 || pa.GetNextUpstreamTries() != 2 ||
		pa.GetBind() != "127.0.0.1" || pa.GetTarget() != "" {
		t.Errorf("tunnel = %v", pa)
	}
	// A target needs a dynamic upstream, as for proxy.
	r.Spec.Action.Tunnel.Target = "$host:$request_port"
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "routes[rt_api].spec.action.tunnel.upstream") ||
		!strings.Contains(err.Error(), "is not dynamic, which a target needs") {
		t.Errorf("fixed upstream with a target: %v", err)
	}
	for _, c := range []struct {
		set  func(p *model.ProxyAction)
		want string
	}{
		{func(p *model.ProxyAction) { p.Redirects = &model.Redirects{Off: true} }, "tunnel.redirects: is not supported for tunnel"},
		{func(p *model.ProxyAction) { p.InterceptErrors = true }, "tunnel.interceptErrors: is not supported for tunnel"},
		{func(p *model.ProxyAction) { p.HideHeaders = []string{"x"} }, "tunnel.hideHeaders: is not supported for tunnel"},
		{func(p *model.ProxyAction) { p.Buffering = &model.ProxyBuffering{} }, "tunnel.buffering: is not supported for tunnel"},
		{func(p *model.ProxyAction) { p.LimitRate = "1k" }, "tunnel.limitRate: is not supported for tunnel"},
		{func(p *model.ProxyAction) { p.Store = &model.UpstreamStore{Path: "/x"} }, "tunnel.store: only for proxy and gateway"},
		{func(p *model.ProxyAction) { p.Retry = &model.Retry{On: []string{"timeout", "http_502"}} }, "tunnel.retry.on[1]: must be error or timeout"},
		{func(p *model.ProxyAction) { p.Upstream = "" }, "tunnel.upstream: is required"},
	} {
		rr := *r
		p := model.ProxyAction{Upstream: up.ID}
		c.set(&p)
		rr.Spec.Action = model.Action{Type: model.ActionTunnel, Tunnel: &p}
		if got := fmt.Sprint(model.Validate(&rr)); !strings.Contains(got, c.want) {
			t.Errorf("want %q, got %s", c.want, got)
		}
	}
	rr := *r
	rr.Spec.Action = model.Action{Type: model.ActionTunnel}
	if got := fmt.Sprint(model.Validate(&rr)); !strings.Contains(got, `spec.action.tunnel: is required when type is "tunnel"`) {
		t.Errorf("missing: %s", got)
	}
	rr.Spec.Action = model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: up.ID}, Tunnel: &model.ProxyAction{}}
	if got := fmt.Sprint(model.Validate(&rr)); !strings.Contains(got, `spec.action.tunnel: must be empty when type is "proxy"`) {
		t.Errorf("both: %s", got)
	}
	if id, path := (&model.Action{Tunnel: &model.ProxyAction{Upstream: "u"}}).Upstream(); id != "u" || path != "spec.action.tunnel.upstream" {
		t.Errorf("Upstream() = %q %q", id, path)
	}
}

func TestMP4Static(t *testing.T) {
	cfg := validConfig()
	r := cfg.Routes[0]
	r.Spec.Action = model.Action{Type: model.ActionStatic, Static: &model.StaticAction{Root: "/srv",
		MP4: &model.MP4{BufferSize: "1m", MaxBufferSize: "20m", StartKeyFrame: true}}}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	m := snap.GetSites()[0].GetRoutes()[0].GetAction().GetStatic().GetMp4()
	if m.GetBufferSize() != 1<<20 || m.GetMaxBufferSize() != 20<<20 || !m.GetStartKeyFrame() {
		t.Errorf("mp4 = %v", m)
	}
	r.Spec.Action.Static.MP4 = &model.MP4{}
	snap, err = Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	m = snap.GetSites()[0].GetRoutes()[0].GetAction().GetStatic().GetMp4()
	if m == nil || m.GetBufferSize() != 0 || m.GetMaxBufferSize() != 0 || m.GetStartKeyFrame() {
		t.Errorf("default mp4 = %v", m)
	}
	for _, c := range []struct{ buffer, max, field string }{
		{"0", "", "bufferSize"}, {"x", "", "bufferSize"}, {"", "4g", "maxBufferSize"}, {"", "4294967295", ""},
	} {
		r.Spec.Action.Static.MP4 = &model.MP4{BufferSize: c.buffer, MaxBufferSize: c.max}
		_, err := Compile(cfg, 1)
		if c.field == "" {
			if err != nil {
				t.Errorf("%+v: %v", c, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "spec.action.static.mp4."+c.field) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	r.Spec.Action.Static.MP4 = nil
	snap, _ = Compile(cfg, 1)
	if snap.GetSites()[0].GetRoutes()[0].GetAction().GetStatic().GetMp4() != nil {
		t.Error("mp4 without MP4")
	}
}

// A mail server compiles to the snapshot's Mail; its address cannot be a
// listener's or a TCP stream's, and validation refuses what nginx does.
func TestMail(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile("../importer/nginx/testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cfg := validConfig()
	cfg.Certificates = []*model.Certificate{{Meta: meta("cert_a", "a"), Spec: model.CertificateSpec{ChainPEM: read("cert.pem"), KeyPEM: read("key.pem")}}}
	m := &model.Mail{Meta: meta("mail_a", "a"), Spec: model.MailSpec{
		Address: "127.0.0.1:1143", Protocol: model.MailIMAP, StartTLS: model.MailStartTLSOn,
		TLS:      &model.ListenerTLS{DefaultCertificate: "cert_a"},
		AuthHTTP: "http://auth.test:81/x", AuthHTTPTimeout: "2s", AuthHTTPHeaders: []model.HeaderValue{{Name: "X-K", Value: "v"}},
		AuthMethods: []string{"plain", "cram-md5", "external"}, ClientBuffer: "8k", Timeout: "30s", MaxErrors: 3,
		ProxyBuffer: "16k", ProxyTimeout: "1h", PassErrorMessage: true, Capabilities: []string{"IMAP4rev1"},
		ProxyProtocol: true, AcceptProxyProtocol: true, RealIPFrom: []string{"10.0.0.0/8"}, ServerName: "mx.test",
	}}
	smtp := &model.Mail{Meta: meta("mail_b", "b"), Spec: model.MailSpec{
		Address: "127.0.0.1:25", Protocol: model.MailSMTP, AuthHTTP: "127.0.0.1:9000/auth",
		AuthMethods: []string{"none"}, GreetingDelay: "1s", NoXClient: true, SMTPAuth: true,
		Resolver: &model.Resolver{Servers: []string{"127.0.0.1"}, Timeout: "3s"},
	}}
	cfg.Mails = []*model.Mail{m, smtp}
	for _, r := range cfg.Mails {
		if es := model.Validate(r); es != nil {
			t.Fatalf("%s: %v", r.ID, es)
		}
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	a, b := snap.GetMails()[0], snap.GetMails()[1]
	if a.GetProtocol() != snapshotv1.Mail_PROTOCOL_IMAP || a.GetStarttls() != snapshotv1.Mail_START_TLS_ON ||
		a.GetTls().GetDefaultCertificate() != 0 || a.Tls.DefaultCertificate == nil || a.GetAuthHttp() != "http://auth.test:81/x" ||
		a.GetAuthHttpTimeoutMs() != 2000 || a.GetAuthHttpHeaders()[0].GetName() != "X-K" || a.GetClientBuffer() != 8192 ||
		a.GetTimeoutMs() != 30000 || a.GetMaxErrors() != 3 || a.GetProxyBuffer() != 16384 || a.GetProxyTimeoutMs() != 3600000 ||
		!a.GetPassErrorMessage() || !a.GetProxyProtocol() || !a.GetAcceptProxyProtocol() || a.GetRealIpFrom()[0] != "10.0.0.0/8" ||
		a.GetServerName() != "mx.test" || a.GetCapabilities()[0] != "IMAP4rev1" ||
		!slices.Equal(a.GetAuthMethods(), []snapshotv1.Mail_AuthMethod{snapshotv1.Mail_AUTH_METHOD_PLAIN, snapshotv1.Mail_AUTH_METHOD_CRAM_MD5, snapshotv1.Mail_AUTH_METHOD_EXTERNAL}) {
		t.Errorf("imap: %v", a)
	}
	if b.GetProtocol() != snapshotv1.Mail_PROTOCOL_SMTP || b.GetGreetingDelayMs() != 1000 || !b.GetNoXclient() || !b.GetSmtpAuth() ||
		b.GetResolver().GetTimeoutMs() != 3000 || b.GetAuthMethods()[0] != snapshotv1.Mail_AUTH_METHOD_NONE || b.Tls != nil {
		t.Errorf("smtp: %v", b)
	}
	if refs := model.Refs(m); len(refs) != 1 || refs[0].ID != "cert_a" {
		t.Errorf("refs: %v", refs)
	}

	// The listener's address is taken.
	smtp.Spec.Address = "0.0.0.0:80"
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "listener lst_http is bound to 0.0.0.0:80 on the same node") {
		t.Errorf("shared address: %v", err)
	}

	bad := func(sp model.MailSpec, path string) {
		t.Helper()
		es := model.Validate(&model.Mail{Meta: meta("mail_x", "x"), Spec: sp})
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: %v", path, es)
		}
	}
	ok := model.MailSpec{Address: "127.0.0.1:110", Protocol: model.MailPOP3, AuthHTTP: "127.0.0.1:9/a"}
	with := func(f func(*model.MailSpec)) model.MailSpec { s := ok; f(&s); return s }
	if es := model.Validate(&model.Mail{Meta: meta("mail_x", "x"), Spec: ok}); es != nil {
		t.Fatalf("ok: %v", es)
	}
	bad(with(func(s *model.MailSpec) { s.Protocol = "lmtp" }), "spec.protocol")
	bad(with(func(s *model.MailSpec) { s.AuthHTTP = "" }), "spec.authHttp")
	bad(with(func(s *model.MailSpec) { s.AuthHTTP = "https://a/b" }), "spec.authHttp")
	bad(with(func(s *model.MailSpec) { s.StartTLS = "on" }), "spec.tls")
	bad(with(func(s *model.MailSpec) { s.StartTLS = "maybe" }), "spec.startTls")
	bad(with(func(s *model.MailSpec) { s.AuthMethods = []string{"none"} }), "spec.authMethods[0]")
	bad(with(func(s *model.MailSpec) { s.Protocol = model.MailIMAP; s.AuthMethods = []string{"apop"} }), "spec.authMethods[0]")
	bad(with(func(s *model.MailSpec) { s.AuthMethods = []string{"gssapi"} }), "spec.authMethods[0]")
	bad(with(func(s *model.MailSpec) { s.ClientBuffer = "8k" }), "spec.clientBuffer")
	bad(with(func(s *model.MailSpec) { s.GreetingDelay = "1s" }), "spec.greetingDelay")
	bad(with(func(s *model.MailSpec) { s.SMTPAuth = true }), "spec.protocol")
	bad(with(func(s *model.MailSpec) { s.RealIPFrom = []string{"10.0.0.0/8"} }), "spec.realIpFrom")
	bad(with(func(s *model.MailSpec) { s.Timeout = "soon" }), "spec.timeout")
	bad(with(func(s *model.MailSpec) { s.AuthHTTPHeaders = []model.HeaderValue{{Name: "X", Value: "a\r\nb"}} }), "spec.authHttpHeaders[0].value")
	bad(with(func(s *model.MailSpec) {
		s.SSL = true
		s.StartTLS = "on"
		s.TLS = &model.ListenerTLS{DefaultCertificate: "c"}
	}), "spec.startTls")
	bad(with(func(s *model.MailSpec) { s.SSL = true; s.TLS = &model.ListenerTLS{} }), "spec.tls.defaultCertificate")
}

// GeoIP lookups reach the snapshot with their field and normalized
// proxies; the spec checks the path, field and proxies.
func TestGeoIPLookup(t *testing.T) {
	cfg := validConfig()
	cfg.Lookups = []*model.Lookup{
		{Meta: meta("lk_cc", "geoip-country-code3"), Spec: model.LookupSpec{Type: model.LookupGeoIP, GeoIP: &model.GeoIP{
			Path: "/g/country.mmdb", Field: model.GeoIPCountryCode3, Proxies: []string{"10.1.2.3/8", "::1"}, ProxyRecursive: true,
		}}},
		{Meta: meta("lk_org", "org"), Spec: model.LookupSpec{Type: model.LookupGeoIP, Source: "$arg_ip", GeoIP: &model.GeoIP{
			Path: "/g/asn.mmdb", Field: model.GeoIPOrg,
		}}},
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	ls := snap.GetLookups()
	a, b := ls[0].GetGeoip(), ls[1].GetGeoip()
	if ls[0].GetName() != "geoip_country_code3" || ls[0].GetSource() != "" || a.GetPath() != "/g/country.mmdb" ||
		a.GetField() != snapshotv1.LookupGeoip_FIELD_COUNTRY_CODE3 || !slices.Equal(a.GetProxies(), []string{"10.0.0.0/8", "::1/128"}) ||
		!a.GetProxyRecursive() {
		t.Errorf("country = %v", ls[0])
	}
	if ls[1].GetSource() != "$arg_ip" || b.GetField() != snapshotv1.LookupGeoip_FIELD_ORG || len(b.GetProxies()) != 0 {
		t.Errorf("org = %v", ls[1])
	}
	// Every field maps to the snapshot enum value of the same name.
	for i, f := range model.GeoIPFields {
		want := strings.ToUpper(regexp.MustCompile(`([a-z0-9])([A-Z])`).ReplaceAllString(string(f), "${1}_${2}"))
		if got := snapshotv1.LookupGeoip_Field(i + 1).String(); got != "FIELD_"+want {
			t.Errorf("%s = %s", f, got)
		}
	}
	for _, tc := range []struct {
		g    model.GeoIP
		want string
	}{
		{model.GeoIP{Path: "g.mmdb", Field: model.GeoIPCity}, "spec.geoip.path: must be an absolute path"},
		{model.GeoIP{Path: "/g.mmdb", Field: "areaCode"}, "spec.geoip.field: must be one of"},
		{model.GeoIP{Path: "/g.mmdb", Field: model.GeoIPCity, Proxies: []string{"x"}}, "spec.geoip.proxies[0]: must be a CIDR"},
		{model.GeoIP{Path: "/g.mmdb", Field: model.GeoIPCity, ProxyRecursive: true}, "spec.geoip.proxyRecursive: requires proxies"},
	} {
		l := &model.Lookup{Meta: meta("lk_x", "x"), Spec: model.LookupSpec{Type: model.LookupGeoIP, GeoIP: &tc.g}}
		if got := fmt.Sprint(model.Validate(l)); !strings.Contains(got, tc.want) {
			t.Errorf("%+v: got %q, want %q", tc.g, got, tc.want)
		}
	}
	if es := model.Validate(&model.Lookup{Meta: meta("lk_x", "x"), Spec: model.LookupSpec{Type: model.LookupGeoIP}}); !strings.Contains(fmt.Sprint(es), "spec.geoip: is required") {
		t.Errorf("missing table: %v", es)
	}
}

func TestCompileXSLT(t *testing.T) {
	cfg := validConfig()
	x := &model.XSLTFilter{
		Sheets:           []model.XSLTSheet{{Path: "/x/a.xsl", Params: []string{"s='a':t=$arg_t"}}, {Path: "/x/b.xsl"}},
		Params:           []model.XSLTParam{{Name: "who", Value: "'w'"}, {Name: "q", Value: "$arg_q", String: true}},
		Types:            []string{"Application/XML"},
		Entities:         "/x/e.dtd",
		ExternalEntities: true,
		LastModified:     true,
	}
	cfg.Policies = []*model.Policy{{Meta: meta("pol_f", "f"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{XSLT: x}}}}
	if es := model.Validate(cfg.Policies[0]); es != nil {
		t.Fatal(es)
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_f"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	want := &snapshotv1.Xslt{
		Sheets: []*snapshotv1.XsltSheet{{Path: "/x/a.xsl", Params: []string{"s='a':t=$arg_t"}}, {Path: "/x/b.xsl"}},
		Params: []*snapshotv1.XsltParam{{Name: "who", Value: "'w'"}, {Name: "q", Value: "$arg_q", String_: true}},
		Types:  []string{"application/xml"}, Entities: "/x/e.dtd", ExternalEntities: true, LastModified: true,
	}
	if got := snap.GetSites()[0].GetRoutes()[0].GetFilters().GetXslt(); !proto.Equal(got, want) {
		t.Errorf("xslt = %v", got)
	}

	for path, x := range map[string]model.XSLTFilter{
		"spec.filters.xslt.sheets":         {},
		"spec.filters.xslt.sheets[1].path": {Sheets: []model.XSLTSheet{{Path: "/a.xsl"}, {Path: "a.xsl"}}},
		"spec.filters.xslt.params[0].name": {Sheets: []model.XSLTSheet{{Path: "/a.xsl"}}, Params: []model.XSLTParam{{Value: "1"}}},
		"spec.filters.xslt.types[0]":       {Sheets: []model.XSLTSheet{{Path: "/a.xsl"}}, Types: []string{"xml"}},
		"spec.filters.xslt.entities":       {Sheets: []model.XSLTSheet{{Path: "/a.xsl"}}, Entities: "e.dtd"},
	} {
		p := &model.Policy{Meta: meta("pol_x", "x"), Spec: model.PolicySpec{Type: model.PolicyFilters, Filters: &model.FiltersPolicy{XSLT: &x}}}
		if es := model.Validate(p); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == path }) {
			t.Errorf("%s: got %v", path, es)
		}
	}
}

func TestCompileBindTransparent(t *testing.T) {
	cfg := validConfig()
	p := cfg.Routes[0].Spec.Action.Proxy
	p.Bind, p.BindTransparent = "$remote_addr", true
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if e := snap.GetSites()[0].GetRoutes()[0].GetAction().GetProxy(); e.GetBind() != "$remote_addr" || !e.GetBindTransparent() {
		t.Errorf("edits = %v", e)
	}
	r := &model.Route{Meta: meta("rt_x", "x"), Spec: model.RouteSpec{Action: model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "up_x", BindTransparent: true}}}}
	if es := model.Validate(r); !slices.ContainsFunc(es, func(e model.FieldError) bool { return strings.HasSuffix(e.Path, ".bindTransparent") }) {
		t.Errorf("transparent without bind: %v", es)
	}
	s := &model.Stream{Meta: meta("st_x", "x"), Spec: model.StreamSpec{Address: "0.0.0.0:1", Bind: "", BindTransparent: true}}
	if es := model.Validate(s); !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == "spec.bindTransparent" }) {
		t.Errorf("stream transparent without bind: %v", es)
	}
}

// Entries may share an address when they run on different nodes; each
// carries its nodes into the snapshot.
func TestNodeAddresses(t *testing.T) {
	cfg := validConfig()
	l := cfg.Listeners[0]
	l.Spec.Nodes = []string{"edge-1"}
	other := &model.Listener{Meta: meta("lst_b", "b"), Spec: l.Spec}
	other.Spec.Nodes = []string{"edge-2", "edge-3"}
	other.Spec.Backlog = 7
	cfg.Listeners = append(cfg.Listeners, other)
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	nodes := map[string][]string{}
	for _, l := range snap.GetListeners() {
		nodes[l.GetId()] = l.GetNodes()
	}
	if len(nodes) != 2 || !slices.Equal(nodes["lst_http"], []string{"edge-1"}) || !slices.Equal(nodes["lst_b"], []string{"edge-2", "edge-3"}) {
		t.Fatalf("listeners: %v", snap.GetListeners())
	}

	conflict := func(name string, edit func(*model.Config), want string) {
		t.Helper()
		c := validConfig()
		c.Listeners[0].Spec.Nodes = []string{"edge-1"}
		edit(&c)
		_, err := Compile(c, 1)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	shared := func(nodes ...string) *model.Listener {
		o := &model.Listener{Meta: meta("lst_b", "b"), Spec: model.ListenerSpec{Address: "0.0.0.0:80", Nodes: nodes}}
		return o
	}
	conflict("a shared node", func(c *model.Config) {
		c.Listeners = append(c.Listeners, shared("edge-2", "edge-1"))
	}, "is bound to 0.0.0.0:80 on the same node")
	conflict("every node", func(c *model.Config) {
		c.Listeners = append(c.Listeners, shared())
	}, "listeners[lst_http].spec.address: listener lst_b is bound to 0.0.0.0:80")
	conflict("a TCP stream", func(c *model.Config) {
		c.Streams = []*model.Stream{{Meta: meta("st_a", "a"), Spec: model.StreamSpec{Address: "0.0.0.0:80", Nodes: []string{"edge-1"}, Routes: []model.StreamRoute{{Upstream: "up_api"}}}}}
	}, "streams[st_a].spec.address: listener lst_http is bound to 0.0.0.0:80")

	// A UDP stream does not take the TCP address.
	c := validConfig()
	c.Streams = []*model.Stream{{Meta: meta("st_a", "a"), Spec: model.StreamSpec{Address: "0.0.0.0:80", Protocol: model.StreamUDP, Routes: []model.StreamRoute{{Upstream: "up_api"}}}}}
	if _, err := Compile(c, 1); err != nil {
		t.Errorf("udp stream: %v", err)
	}

	es := model.Validate(&model.Listener{Meta: meta("lst_x", "x"), Spec: model.ListenerSpec{Address: "0.0.0.0:80", Nodes: []string{"a", "a", " b"}}})
	for _, p := range []string{"spec.nodes[1]", "spec.nodes[2]"} {
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == p }) {
			t.Errorf("%s: %v", p, es)
		}
	}
}

// TestCompileMirrorRoutesAndDeadlines covers mirror copies started in a
// route, with a share, and the proxy response and request timeouts.
func TestCompileMirrorRoutesAndDeadlines(t *testing.T) {
	c := validConfig()
	c.Routes = append(c.Routes, &model.Route{Meta: meta("rt_copy", "copy"), Spec: model.RouteSpec{
		Match:    model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}},
		Internal: true,
		Action:   model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "up_api"}},
	}})
	api := c.Routes[0]
	api.Spec.Mirror = &model.Mirror{Routes: []model.MirrorRoute{{Route: "rt_copy"}, {Route: "rt_copy", Percent: "12.5%"}}}
	api.Spec.Action.Proxy.Timeouts = model.ProxyTimeouts{Response: "2s", Request: "1m"}
	for _, r := range c.Routes {
		if es := model.Validate(r); es != nil {
			t.Fatalf("%s: %v", r.ID, es)
		}
	}
	snap, err := Compile(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	site := snap.GetSites()[0]
	if n := len(site.GetNamedRoutes()); n != 1 {
		t.Fatalf("named routes = %d, want the copy route once", n)
	}
	r := site.GetRoutes()[0]
	mr := r.GetMirror().GetRoutes()
	if len(mr) != 2 || mr[0].GetNamed() != 0 || mr[0].BasisPoints != nil || mr[1].GetNamed() != 0 || mr[1].GetBasisPoints() != 1250 {
		t.Errorf("mirror routes = %v", mr)
	}
	if p := r.GetAction().GetProxy(); p.GetResponseTimeoutMs() != 2000 || p.GetRequestTimeoutMs() != 60000 {
		t.Errorf("timeouts = %d %d", p.GetResponseTimeoutMs(), p.GetRequestTimeoutMs())
	}
	c.Routes[0].Spec.Mirror.Routes[0].Route = "rt_none"
	if _, err := Compile(c, 1); err == nil || !strings.Contains(err.Error(), "mirror.routes[0].route") {
		t.Errorf("unknown mirror route: %v", err)
	}
}

// TestCompileResilience covers circuit breakers, outlier detection, retry
// backoff and fault injection, and their checks.
func TestCompileResilience(t *testing.T) {
	c := validConfig()
	up := c.Upstreams[0]
	up.Spec.CircuitBreaker = &model.CircuitBreaker{MaxRequests: 100, MaxRetries: 3}
	up.Spec.OutlierDetection = &model.OutlierDetection{ConsecutiveGatewayErrors: 5, BaseEjectionTime: "10s", MaxEjectionPercent: 50}
	r := c.Routes[0]
	r.Spec.Action.Proxy.Retry = &model.Retry{On: []string{"error", "http_503"}, Tries: 3, Backoff: "100ms", MaxBackoff: "1s", Hedge: "250ms"}
	r.Spec.Fault = &model.Fault{Delay: &model.FaultDelay{Duration: "2s", Percent: "10%"}, Abort: &model.FaultAbort{Status: 503}}
	for _, res := range []model.Resource{up, r} {
		if es := model.Validate(res); es != nil {
			t.Fatalf("%s: %v", res.Common().ID, es)
		}
	}
	snap, err := Compile(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	var u *snapshotv1.Upstream
	for _, x := range snap.GetUpstreams() {
		if x.GetId() == up.ID {
			u = x
		}
	}
	if cb := u.GetCircuitBreaker(); cb.GetMaxRequests() != 100 || cb.GetMaxRetries() != 3 {
		t.Errorf("circuit breaker = %v", cb)
	}
	if od := u.GetOutlierDetection(); od.GetConsecutiveGatewayErrors() != 5 || od.GetBaseEjectionMs() != 10_000 || od.GetMaxEjectionMs() != 0 || od.GetMaxEjectionPercent() != 50 {
		t.Errorf("outlier detection = %v", od)
	}

	// Success rate, failure percentage and the retry budget.
	up.Spec.CircuitBreaker = &model.CircuitBreaker{RetryBudget: &model.RetryBudget{Percent: 20}}
	up.Spec.OutlierDetection = &model.OutlierDetection{
		Interval:          "5s",
		SuccessRate:       &model.OutlierSuccessRate{RequestVolume: 20, StdevFactor: "1.25"},
		FailurePercentage: &model.OutlierFailurePercentage{Threshold: 90},
	}
	if es := model.Validate(up); es != nil {
		t.Fatal(es)
	}
	snap, err = Compile(c, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range snap.GetUpstreams() {
		if x.GetId() == up.ID {
			u = x
		}
	}
	if cb := u.GetCircuitBreaker(); cb.GetRetryBudgetPercent() != 20 || cb.GetMinRetryConcurrency() != 0 || cb.GetMaxRetries() != 0 {
		t.Errorf("retry budget = %v", cb)
	}

	up.Spec.CircuitBreaker = &model.CircuitBreaker{Adaptive: &model.AdaptiveConcurrency{Interval: "250ms", Percentile: 50, MaxLimit: 200, FixedMinRTT: "20ms", Status: 429}}
	if es := model.Validate(up); es != nil {
		t.Fatal(es)
	}
	snap, err = Compile(c, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range snap.GetUpstreams() {
		if x.GetId() == up.ID {
			u = x
		}
	}
	if a := u.GetCircuitBreaker().GetAdaptive(); a.GetIntervalMs() != 250 || a.GetPercentile() != 50 || a.GetMaxLimit() != 200 || a.GetMinLimit() != 0 ||
		a.GetFixedMinRttMs() != 20 || a.GetStatus() != 429 {
		t.Errorf("adaptive = %v", a)
	}
	od := u.GetOutlierDetection()
	if od.GetIntervalMs() != 5000 || od.GetSuccessRate().GetRequestVolume() != 20 || od.GetSuccessRate().GetStdevFactor() != 1250 || od.GetFailurePercentage().GetThreshold() != 90 {
		t.Errorf("outlier rates = %v", od)
	}
	route := snap.GetSites()[0].GetRoutes()[0]
	if p := route.GetAction().GetProxy(); p.GetRetryBackoffMs() != 100 || p.GetRetryMaxBackoffMs() != 1000 || p.GetNextUpstreamTries() != 3 || p.GetHedgeDelayMs() != 250 {
		t.Errorf("retry = %v", p)
	}
	if f := route.GetFault(); f.GetDelayMs() != 2000 || f.GetDelayBasisPoints() != 1000 || f.GetAbortStatus() != 503 || f.GetAbortBasisPoints() != 10_000 {
		t.Errorf("fault = %v", f)
	}

	bad := map[string]model.Resource{
		"spec.circuitBreaker": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, CircuitBreaker: &model.CircuitBreaker{}}},
		"spec.outlierDetection.maxEjectionPercent": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, OutlierDetection: &model.OutlierDetection{ConsecutiveErrors: 1, MaxEjectionPercent: 101}}},
		"spec.outlierDetection": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, OutlierDetection: &model.OutlierDetection{BaseEjectionTime: "1s"}}},
		"spec.outlierDetection.successRate.stdevFactor": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, OutlierDetection: &model.OutlierDetection{SuccessRate: &model.OutlierSuccessRate{StdevFactor: "1.2345"}}}},
		"spec.outlierDetection.failurePercentage.threshold": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, OutlierDetection: &model.OutlierDetection{FailurePercentage: &model.OutlierFailurePercentage{Threshold: 101}}}},
		"spec.circuitBreaker.retryBudget.percent": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, CircuitBreaker: &model.CircuitBreaker{RetryBudget: &model.RetryBudget{}}}},
		"spec.circuitBreaker.adaptive.minLimit": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, CircuitBreaker: &model.CircuitBreaker{Adaptive: &model.AdaptiveConcurrency{MinLimit: 50, MaxLimit: 10}}}},
		"spec.circuitBreaker.adaptive.status": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, CircuitBreaker: &model.CircuitBreaker{Adaptive: &model.AdaptiveConcurrency{Status: 200}}}},
		"spec.circuitBreaker.adaptive.percentile": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, CircuitBreaker: &model.CircuitBreaker{Adaptive: &model.AdaptiveConcurrency{Percentile: 101}}}},
		"spec.circuitBreaker.maxRetries": &model.Upstream{Meta: meta("up_x", "x"), Spec: model.UpstreamSpec{
			Targets: []model.Target{{Address: "10.0.0.1:80"}}, CircuitBreaker: &model.CircuitBreaker{MaxRetries: 2, RetryBudget: &model.RetryBudget{Percent: 10}}}},
		"spec.action.proxy.retry.tries": &model.Route{Meta: meta("rt_x", "x"), Spec: model.RouteSpec{
			Match:  model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}},
			Action: model.Action{Type: model.ActionProxy, Proxy: &model.ProxyAction{Upstream: "u", Retry: &model.Retry{On: []string{"error"}, Backoff: "1s"}}}}},
		"spec.fault.abort.status": &model.Route{Meta: meta("rt_x", "x"), Spec: model.RouteSpec{
			Match:  model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}},
			Action: model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 204}},
			Fault:  &model.Fault{Abort: &model.FaultAbort{Status: 302}}}},
		"spec.fault.delay.percent": &model.Route{Meta: meta("rt_x", "x"), Spec: model.RouteSpec{
			Match:  model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: "/"}},
			Action: model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 204}},
			Fault:  &model.Fault{Delay: &model.FaultDelay{Duration: "1s", Percent: "lots"}}}},
	}
	for field, res := range bad {
		es := model.Validate(res)
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == field }) {
			t.Errorf("%s: errors %v", field, es)
		}
	}
}

func TestMoreAccessLogs(t *testing.T) {
	off := false
	logs := func(id string, l model.AccessLogPolicy) *model.Policy {
		return &model.Policy{Meta: meta(id, strings.ReplaceAll(id, "_", "-")), Spec: model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: &l}}
	}
	cfg := validConfig()
	cfg.Policies = []*model.Policy{
		logs("pol_a", model.AccessLogPolicy{Path: "stdout"}),
		logs("pol_b", model.AccessLogPolicy{Path: "stderr", OnRequest: true, OnUpgrade: true, Interval: "10s"}),
		logs("pol_c", model.AccessLogPolicy{Path: "stderr", Enabled: &off}),
		{Meta: meta("pol_h", "pol-h"), Spec: model.PolicySpec{Type: model.PolicyHeaders, Headers: &model.HeadersPolicy{}}},
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_a"}
	cfg.Sites[0].Spec.MoreAccessLogs = []string{"pol_b", "pol_c"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	s := snap.Sites[0]
	if len(s.MoreAccessLogs) != 1 || s.MoreAccessLogs[0] == s.GetAccessLog() {
		t.Fatalf("moreAccessLogs = %v, accessLog %d", s.MoreAccessLogs, s.GetAccessLog())
	}
	if l := snap.AccessLogs[s.MoreAccessLogs[0]]; l.Path != "stderr" || !l.OnRequest || !l.OnUpgrade || l.IntervalMs != 10_000 {
		t.Errorf("log = %v", l)
	}
	cfg.Sites[0].Spec.MoreAccessLogs = []string{"pol_b", "pol_h"}
	_, err = Compile(cfg, 1)
	wantPaths(t, err, "sites["+cfg.Sites[0].ID+"].spec.moreAccessLogs[1]")
}

func TestTracing(t *testing.T) {
	tracing := func(id string, p model.TracingPolicy) *model.Policy {
		return &model.Policy{Meta: meta(id, strings.ReplaceAll(id, "_", "-")), Spec: model.PolicySpec{Type: model.PolicyTracing, Tracing: &p}}
	}
	off := false
	cfg := validConfig()
	cfg.Policies = []*model.Policy{
		tracing("pol_a", model.TracingPolicy{Endpoint: "http://otel:4318/v1/traces", Sampling: "12.5%", ServiceName: "edge",
			Headers:    []model.HeaderValue{{Name: "x-api-key", Value: "k"}},
			Attributes: []model.SpanAttribute{{Name: "team", Value: "$http_x_team", Default: "none"}}}),
		tracing("pol_off", model.TracingPolicy{Endpoint: "http://otel:4318/v1/traces", Enabled: &off}),
	}
	for _, p := range cfg.Policies {
		if es := model.Validate(p); es != nil {
			t.Fatal(es)
		}
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_a"}
	cfg.Routes[1].Spec.Policies = []string{"pol_off"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(snap.GetTracers()); n != 1 {
		t.Fatalf("tracers = %d", n)
	}
	tr := snap.GetTracers()[0]
	if tr.GetEndpoint() != "http://otel:4318/v1/traces" || tr.GetSampleBasisPoints() != 1250 || tr.GetServiceName() != "edge" || tr.GetHeaders()[0].GetName() != "x-api-key" {
		t.Errorf("tracer = %v", tr)
	}
	if a := tr.GetAttributes(); len(a) != 1 || a[0].GetName() != "team" || a[0].GetValue() != "$http_x_team" || a[0].GetDefault() != "none" {
		t.Errorf("attributes = %v", a)
	}
	site := snap.GetSites()[0]
	if site.Tracer == nil || site.GetTracer() != 0 {
		t.Errorf("site tracer = %v", site.Tracer)
	}
	traced := map[string]bool{}
	for _, r := range site.GetRoutes() {
		traced[r.GetId()] = r.Tracer != nil
	}
	if !traced[cfg.Routes[0].ID] || traced[cfg.Routes[1].ID] {
		t.Errorf("traced routes = %v", traced)
	}

	for field, p := range map[string]model.TracingPolicy{
		"spec.tracing.endpoint":   {Endpoint: "otel:4318"},
		"spec.tracing.sampling":   {Endpoint: "http://otel:4318", Sampling: "lots"},
		"spec.tracing.headers[0]": {Endpoint: "http://otel:4318", Headers: []model.HeaderValue{{Name: "a b", Value: "x"}}},
	} {
		es := model.Validate(tracing("pol_x", p))
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == field }) {
			t.Errorf("%s: errors %v", field, es)
		}
	}
}

func TestGlobalRateLimit(t *testing.T) {
	cfg := validConfig()
	p := &model.Policy{Meta: meta("pol_rls", "rls"), Spec: model.PolicySpec{Type: model.PolicyGlobalRateLimit, GlobalRateLimit: &model.GlobalRateLimitPolicy{
		Upstream: cfg.Upstreams[0].ID, Domain: "edge", Timeout: "50ms", Status: 503,
		Descriptors: [][]model.RateLimitEntry{{{Key: "ip", Value: "$remote_addr"}}, {{Key: "path", Value: "$uri"}, {Key: "user", Value: "$http_x_user"}}},
	}}}
	if es := model.Validate(p); es != nil {
		t.Fatal(es)
	}
	cfg.Policies = []*model.Policy{p}
	cfg.Sites[0].Spec.Policies = []string{"pol_rls"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	g := snap.GetSites()[0].GetRoutes()[0].GetAccess().GetGlobalRateLimit()
	if g.GetDomain() != "edge" || g.GetTimeoutMs() != 50 || g.GetStatus() != 503 || len(g.GetDescriptors()) != 2 ||
		g.GetDescriptors()[1].GetEntries()[1].GetValue() != "$http_x_user" {
		t.Fatalf("global rate limit = %v", g)
	}
	bad := *p.Spec.GlobalRateLimit
	bad.Descriptors = [][]model.RateLimitEntry{{}}
	bad.Status = 200
	bad.Domain = ""
	es := model.Validate(&model.Policy{Meta: p.Meta, Spec: model.PolicySpec{Type: model.PolicyGlobalRateLimit, GlobalRateLimit: &bad}})
	for _, f := range []string{"spec.globalRateLimit.descriptors[0]", "spec.globalRateLimit.status", "spec.globalRateLimit.domain"} {
		if !strings.Contains(fmt.Sprint(es), f) {
			t.Errorf("no error on %s: %v", f, es)
		}
	}
}

func TestCORS(t *testing.T) {
	cors := func(id string, p model.CORSPolicy) *model.Policy {
		return &model.Policy{Meta: meta(id, strings.ReplaceAll(id, "_", "-")), Spec: model.PolicySpec{Type: model.PolicyCORS, CORS: &p}}
	}
	off := false
	cfg := validConfig()
	cfg.Policies = []*model.Policy{
		cors("pol_a", model.CORSPolicy{AllowOrigins: []string{"https://*.example.com", "http://[::1]:8080"}, AllowMethods: []string{"*"},
			AllowHeaders: []string{"x-a"}, AllowCredentials: true, MaxAge: "1h"}),
		cors("pol_off", model.CORSPolicy{Enabled: &off}),
	}
	for _, p := range cfg.Policies {
		if es := model.Validate(p); es != nil {
			t.Fatal(es)
		}
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_a"}
	cfg.Routes[1].Spec.Policies = []string{"pol_off"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*snapshotv1.Cors{}
	for _, r := range snap.GetSites()[0].GetRoutes() {
		got[r.GetId()] = r.GetCors()
	}
	if c := got[cfg.Routes[0].ID]; len(c.GetAllowOrigins()) != 2 || c.GetAllowMethods()[0] != "*" || !c.GetAllowCredentials() || c.GetMaxAgeS() != 3600 {
		t.Errorf("cors = %v", c)
	}
	if c := got[cfg.Routes[1].ID]; c != nil {
		t.Errorf("cors turned off = %v", c)
	}

	for field, p := range map[string]model.CORSPolicy{
		"spec.cors.allowOrigins":     {},
		"spec.cors.allowOrigins[0]":  {AllowOrigins: []string{"example.com"}},
		"spec.cors.allowOrigins[1]":  {AllowOrigins: []string{"https://a.com", "*"}},
		"spec.cors.allowMethods[0]":  {AllowOrigins: []string{"http://a:0", "*"}, AllowMethods: []string{"get"}},
		"spec.cors.allowHeaders[0]":  {AllowOrigins: []string{"*"}, AllowHeaders: []string{"a b"}},
		"spec.cors.exposeHeaders[0]": {AllowOrigins: []string{"*"}, ExposeHeaders: []string{"a:"}},
		"spec.cors.maxAge":           {AllowOrigins: []string{"*"}, MaxAge: "long"},
	} {
		es := model.Validate(cors("pol_x", p))
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == field }) {
			t.Errorf("%s: errors %v", field, es)
		}
	}
}

// Every authorization policy of the site and the route applies.
func TestAuthorization(t *testing.T) {
	policy := func(id string, a model.AuthorizationPolicy) *model.Policy {
		return &model.Policy{Meta: meta(id, strings.ReplaceAll(id, "_", "-")), Spec: model.PolicySpec{Type: model.PolicyAuthorization, Authorization: &a}}
	}
	cfg := validConfig()
	cfg.Policies = []*model.Policy{
		policy("pol_site", model.AuthorizationPolicy{Deny: []string{`request.path.startsWith("/internal")`}}),
		policy("pol_route", model.AuthorizationPolicy{Allow: []string{
			`"admin" in auth.claims.roles && auth.claims.level >= 3`,
			`auth.user == "root" || auth.cert_subject == "CN=ops" || auth.oidc_email.endsWith("@example.com")`,
		}}),
	}
	cfg.Sites[0].Spec.Policies = []string{"pol_site"}
	cfg.Routes[0].Spec.Policies = []string{"pol_route"}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]*snapshotv1.Authorization{}
	for _, r := range snap.GetSites()[0].GetRoutes() {
		got[r.GetId()] = r.GetAccess().GetAuthorizations()
	}
	if a := got[cfg.Routes[0].ID]; len(a) != 2 || len(a[0].GetDeny()) != 1 || len(a[1].GetAllow()) != 2 {
		t.Errorf("site and route = %v", a)
	}
	if a := got[cfg.Routes[1].ID]; len(a) != 1 {
		t.Errorf("site only = %v", a)
	}

	for field, a := range map[string]model.AuthorizationPolicy{
		"spec.authorization":          {},
		"spec.authorization.deny[1]":  {Deny: []string{"true", "auth.nope == 1"}},
		"spec.authorization.allow[0]": {Allow: []string{"auth.user"}},
	} {
		es := model.Validate(policy("pol_x", a))
		if !slices.ContainsFunc(es, func(e model.FieldError) bool { return e.Path == field }) {
			t.Errorf("%s: errors %v", field, es)
		}
	}
	// Routes are picked before anyone is authenticated.
	if model.CheckExpr(`auth.user == "a"`) == nil {
		t.Error("a route condition may read auth")
	}
}

// The grpc action's web setting reaches the snapshot.
func TestGrpcWeb(t *testing.T) {
	for _, web := range []bool{false, true} {
		cfg := validConfig()
		cfg.Routes[0].Spec.Action = model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{ProxyAction: model.ProxyAction{Upstream: "up_api"}, Web: web}}
		snap, err := Compile(cfg, 1)
		if err != nil {
			t.Fatal(err)
		}
		if got := snap.GetSites()[0].GetRoutes()[0].GetAction().GetGrpc(); got == nil || got.GetWeb() != web {
			t.Errorf("web %v: %v", web, got)
		}
	}
}

func TestGrpcHTTP1Bridge(t *testing.T) {
	cfg := validConfig()
	cfg.Routes[0].Spec.Action = model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{
		ProxyAction: model.ProxyAction{Upstream: "up_api"}, HTTP1Bridge: &model.GrpcHTTP1Bridge{UpgradeProtobuf: true},
	}}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.GetSites()[0].GetRoutes()[0].GetAction().GetGrpc().GetHttp1Bridge(); !got.GetUpgradeProtobuf() || got.GetIgnoreQuery() {
		t.Errorf("bridge %v", got)
	}
}

// The grpc action's transcoder reaches the snapshot, decoded.
func TestGrpcTranscoder(t *testing.T) {
	opts := &descriptorpb.MethodOptions{}
	proto.SetExtension(opts, annotations.E_Http, &annotations.HttpRule{Pattern: &annotations.HttpRule_Get{Get: "/a"}})
	set, err := proto.Marshal(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		Name: proto.String("a.proto"), Package: proto.String("a"),
		MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String("M")}},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("B"), Method: []*descriptorpb.MethodDescriptorProto{{
			Name: proto.String("C"), InputType: proto.String(".a.M"), OutputType: proto.String(".a.M"), Options: opts,
		}}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := validConfig()
	cfg.Routes[0].Spec.Action = model.Action{Type: model.ActionGrpc, Grpc: &model.GrpcAction{
		ProxyAction: model.ProxyAction{Upstream: "up_api"},
		Transcoder:  &model.GrpcTranscoder{Descriptors: base64.StdEncoding.EncodeToString(set), Services: []string{"a.B"}, Stream: model.TranscoderEvents, StrictQuery: true, IgnoredQuery: []string{"key"}},
	}}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := snap.GetSites()[0].GetRoutes()[0].GetAction().GetGrpc().GetTranscoder()
	if !bytes.Equal(got.GetDescriptors(), set) || !slices.Equal(got.GetServices(), []string{"a.B"}) ||
		got.GetStream() != snapshotv1.TranscoderStream_TRANSCODER_STREAM_EVENTS || !got.GetStrictQuery() || !slices.Equal(got.GetIgnoredQuery(), []string{"key"}) {
		t.Errorf("transcoder %v", got)
	}
}

// A route of an sslPreread stream may terminate TLS with its own
// certificate.
func TestStreamRouteTLS(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile("../importer/nginx/testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cfg := validConfig()
	cfg.Certificates = []*model.Certificate{{Meta: meta("cert_a", "a"), Spec: model.CertificateSpec{ChainPEM: read("cert.pem"), KeyPEM: read("key.pem")}}}
	route := func(host string, tls *model.ListenerTLS) model.StreamRoute {
		return model.StreamRoute{Upstream: "up_api", ServerNames: []model.HostMatch{{Type: model.HostExact, Value: host}}, TLS: tls}
	}
	cert := "cert_a"
	s := &model.Stream{Meta: meta("st_x", "x"), Spec: model.StreamSpec{Address: "0.0.0.0:8443", SSLPreread: true, Routes: []model.StreamRoute{
		route("a.test", &model.ListenerTLS{DefaultCertificate: cert}), route("b.test", nil),
	}}}
	cfg.Streams = []*model.Stream{s}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	rs := snap.GetStreams()[0].GetRoutes()
	if got := rs[0].GetTls(); got == nil || got.DefaultCertificate == nil || snap.GetCertificates()[got.GetDefaultCertificate()].GetId() != cert {
		t.Errorf("route tls = %v", got)
	}
	if rs[1].GetTls() != nil {
		t.Errorf("passthrough route has tls %v", rs[1].GetTls())
	}
	if !slices.ContainsFunc(model.Refs(s), func(r model.Ref) bool { return r.ID == cert }) {
		t.Error("the certificate is not a reference")
	}

	s.Spec.SSLPreread = false
	s.Spec.Routes = []model.StreamRoute{{Upstream: "up_api", TLS: &model.ListenerTLS{MinVersion: "9"}}}
	got := fmt.Sprint(model.Validate(s))
	for _, want := range []string{"spec.routes[0].tls: needs sslPreread", "spec.routes[0].tls.defaultCertificate: required", "spec.routes[0].tls.minVersion"} {
		if !strings.Contains(got, want) {
			t.Errorf("%s, want %q", got, want)
		}
	}
}

// TestStreamPolicies: a stream route takes wasm and authorization policies,
// on tcp only, and no others.
func TestStreamPolicies(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	cfg := validConfig()
	cfg.Policies = append(cfg.Policies,
		&model.Policy{Meta: meta("pol_l4", "l4"), Spec: model.PolicySpec{Type: model.PolicyWasm, Wasm: &model.WasmPolicy{Module: sha, FailOpen: true}}},
		&model.Policy{Meta: meta("pol_no", "no"), Spec: model.PolicySpec{Type: model.PolicyAuthorization, Authorization: &model.AuthorizationPolicy{Deny: []string{"true"}}}},
		&model.Policy{Meta: meta("pol_gz", "gz"), Spec: model.PolicySpec{Type: model.PolicyCompression, Compression: &model.CompressionPolicy{Gunzip: true}}},
	)
	s := &model.Stream{Meta: meta("st_x", "x"), Spec: model.StreamSpec{Address: "0.0.0.0:9000",
		Routes: []model.StreamRoute{{Upstream: "up_api", Policies: []string{"pol_l4", "pol_no"}}}}}
	cfg.Streams = []*model.Stream{s}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := snap.GetStreams()[0].GetRoutes()[0]
	if len(r.GetWasm()) != 1 || !r.GetWasm()[0].GetFailOpen() || snap.GetWasmModules()[r.GetWasm()[0].GetModule()].GetSha256() != sha {
		t.Errorf("wasm = %v", r.GetWasm())
	}
	if len(r.GetAuthorizations()) != 1 || !slices.Equal(r.GetAuthorizations()[0].GetDeny(), []string{"true"}) {
		t.Errorf("authorizations = %v", r.GetAuthorizations())
	}
	if !slices.ContainsFunc(model.Refs(s), func(r model.Ref) bool { return r.ID == "pol_l4" }) {
		t.Error("the policy is not a reference")
	}

	answer := ""
	s.Spec.Routes[0].Policies, s.Spec.Routes[0].DirectResponse = []string{"pol_bw"}, &answer
	cfg.Policies = append(cfg.Policies, &model.Policy{Meta: meta("pol_bw", "bw"), Spec: model.PolicySpec{Type: model.PolicyBandwidth, Bandwidth: &model.BandwidthPolicy{Rate: "2k", Shared: "request"}}})
	if snap, err = Compile(cfg, 1); err != nil {
		t.Fatal(err)
	}
	r = snap.GetStreams()[0].GetRoutes()[0]
	if b := r.GetSharedBandwidths(); len(b) != 1 || !b[0].GetRequest() || b[0].GetResponse() || snap.GetBandwidthZones()[b[0].GetZone()].GetRate() != 2048 {
		t.Errorf("bandwidths = %v", b)
	}
	if r.DirectResponse == nil {
		t.Error("an empty direct response is lost")
	}
	cfg.Policies[len(cfg.Policies)-1].Spec.Bandwidth.Shared = ""
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "does not apply to stream routes without shared") {
		t.Errorf("bandwidth of its own: %v", err)
	}

	s.Spec.Routes[0].Policies = []string{"pol_gz"}
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "does not apply to stream routes") {
		t.Errorf("compression on a stream: %v", err)
	}
	s.Spec.Protocol = model.StreamUDP
	if got := fmt.Sprint(model.Validate(s)); !strings.Contains(got, "spec.routes[0].policies: only for tcp") || !strings.Contains(got, "spec.routes[0].directResponse: only for tcp") {
		t.Errorf("udp: %s", got)
	}
}

// TestConnectionPolicies: a site limits the connections to its destinations and
// a stream route its sessions, in the zones of the policies.
func TestConnectionPolicies(t *testing.T) {
	cfg := validConfig()
	cfg.Policies = append(cfg.Policies,
		&model.Policy{Meta: meta("pol_n", "n"), Spec: model.PolicySpec{Type: model.PolicyConnLimit, ConnLimit: &model.ConnLimitPolicy{Key: "k", Max: 3, Delay: "1.5s"}}},
		&model.Policy{Meta: meta("pol_r", "r"), Spec: model.PolicySpec{Type: model.PolicyRateLimit, RateLimit: &model.RateLimitPolicy{Key: "k", Rate: "7r/s"}}},
		&model.Policy{Meta: meta("pol_z", "z"), Spec: model.PolicySpec{Type: model.PolicyAuthorization, Authorization: &model.AuthorizationPolicy{Deny: []string{"true"}}}},
		&model.Policy{Meta: meta("pol_gz", "gz"), Spec: model.PolicySpec{Type: model.PolicyCompression, Compression: &model.CompressionPolicy{Gunzip: true}}},
		&model.Policy{Meta: meta("pol_l", "l"), Spec: model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: &model.AccessLogPolicy{Path: "/var/log/conn.log"}}},
		&model.Policy{Meta: meta("pol_le", "le"), Spec: model.PolicySpec{Type: model.PolicyAccessLog, AccessLog: &model.AccessLogPolicy{Path: "/var/log/conn.log", Expr: "true"}}},
	)
	cfg.Streams = []*model.Stream{{Meta: meta("st_x", "x"), Spec: model.StreamSpec{Address: "0.0.0.0:9000",
		Routes: []model.StreamRoute{{Upstream: "up_api", Policies: []string{"pol_n", "pol_r", "pol_z", "pol_l"}}}}}}
	site := &cfg.Sites[0].Spec
	site.Destinations = []string{"10.0.0.1:80"}
	site.ConnectionPolicies = []string{"pol_n", "pol_r", "pol_z", "pol_l"}
	cfg.Listeners[0].Spec.ProxyProtocol = true
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	for what, zones := range map[string][]uint32{"site": snap.Sites[0].GetConnLimits(), "stream": snap.Streams[0].Routes[0].GetConnLimits()} {
		if len(zones) != 1 {
			t.Errorf("%s: zones %v", what, zones)
		} else if z := snap.ConnZones[zones[0]]; z.GetMax() != 3 || z.GetDelayMs() != 1500 {
			t.Errorf("%s: zone %v", what, z)
		}
	}
	for what, zones := range map[string][]uint32{"site": snap.Sites[0].GetConnRateLimits(), "stream": snap.Streams[0].Routes[0].GetRateLimits()} {
		if len(zones) != 1 || snap.RateZones[zones[0]].GetRateMilli() != 7000 {
			t.Errorf("%s: rate zones %v", what, zones)
		}
	}
	for what, zs := range map[string][]*snapshotv1.Authorization{"site": snap.Sites[0].GetConnAuthorizations(), "stream": snap.Streams[0].Routes[0].GetAuthorizations()} {
		if len(zs) != 1 || !slices.Equal(zs[0].GetDeny(), []string{"true"}) {
			t.Errorf("%s: authorizations %v", what, zs)
		}
	}
	for what, logs := range map[string][]uint32{"site": snap.Sites[0].GetConnAccessLogs(), "stream": snap.Streams[0].Routes[0].GetAccessLogs()} {
		if len(logs) != 1 {
			t.Errorf("%s: logs %v", what, logs)
		} else if l := snap.AccessLogs[logs[0]]; l.GetPath() != "/var/log/conn.log" || l.GetFormat() != streamLogFormat {
			t.Errorf("%s: log %v", what, l)
		}
	}

	site.ConnectionPolicies = []string{"pol_le"}
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "expr does not apply to connections") {
		t.Errorf("a log with expr: %v", err)
	}
	site.ConnectionPolicies = []string{"pol_gz"}
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "does not apply to connections") {
		t.Errorf("another policy: %v", err)
	}
	site.ConnectionPolicies, site.Destinations = []string{"pol_n"}, nil
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "connectionPolicies: requires destinations") {
		t.Errorf("without destinations: %v", err)
	}

	// The site and stream of a waypoint's workloads need none.
	l := &cfg.Listeners[0].Spec
	l.Waypoint, l.WorkloadSite, l.WorkloadStream = "shop/wp", cfg.Sites[0].ID, "st_x"
	cfg.Streams[0].Spec.Address = ""
	snap, err = Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Listeners[0]; got.GetWaypoint() != "shop/wp" || got.WorkloadSite == nil || got.WorkloadStream == nil {
		t.Errorf("listener %v", got)
	}
	l.WorkloadStream = ""
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "streams[st_x].spec.address") {
		t.Errorf("a stream nothing leads to: %v", err)
	}
}

// TestRouteTier: routes with the same path may differ by tier alone; nested
// routes have none.
func TestRouteTier(t *testing.T) {
	ret := model.Action{Type: model.ActionReturn, Return: &model.ReturnAction{Status: 204}}
	route := func(id, path string, tier uint32, children ...string) *model.Route {
		return &model.Route{Meta: meta(id, strings.TrimPrefix(id, "rt_")), Spec: model.RouteSpec{
			Match:  model.Match{Path: model.PathMatch{Type: model.PathPrefix, Value: path}},
			Action: ret, Tier: tier, Children: children,
		}}
	}
	cfg := validConfig()
	cfg.Sites[0].Spec.Routes = []string{"rt_t0", "rt_t1"}
	cfg.Routes = []*model.Route{route("rt_t0", "/", 0), route("rt_t1", "/", 1)}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if rs := snap.Sites[0].Routes; len(rs) != 2 || rs[0].Tier != 0 || rs[1].Tier != 1 {
		t.Errorf("routes = %v", rs)
	}

	cfg = validConfig()
	cfg.Sites[0].Spec.Routes = []string{"rt_t0"}
	cfg.Routes = []*model.Route{route("rt_t0", "/", 0, "rt_t1"), route("rt_t1", "/a", 1)}
	if _, err := Compile(cfg, 1); err == nil || !strings.Contains(err.Error(), "tier") {
		t.Errorf("nested tier: %v", err)
	}
}

func TestSeparateNames(t *testing.T) {
	cfg := validConfig()
	want := []string{"", "a.example", "*.b.example"}
	cfg.Listeners[0].Spec.TLS = &model.ListenerTLS{SeparateNames: want}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Listeners[0].GetTls().GetSeparateNames(); !slices.Equal(got, want) {
		t.Errorf("names = %q, want %q", got, want)
	}
}

func TestUpstreamAltNames(t *testing.T) {
	cfg := validConfig()
	tls := &model.UpstreamTLS{Verify: true, VerifyDNSNames: []string{"a.example"}, VerifyURIs: []string{"spiffe://a.example/x"}}
	cfg.Upstreams[0].Spec.TLS = tls
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(snap.Upstreams, func(u *snapshotv1.Upstream) bool {
		return slices.Equal(u.GetTls().GetVerifyDnsNames(), tls.VerifyDNSNames) && slices.Equal(u.GetTls().GetVerifyUris(), tls.VerifyURIs)
	}) {
		t.Error("no upstream has the names")
	}
	for want, bad := range map[string]model.UpstreamTLS{
		"spec.tls.verify:":           {VerifyURIs: []string{"spiffe://a.example/x"}},
		"spec.tls.verifyDnsNames[0]": {Verify: true, VerifyDNSNames: []string{"A.example"}},
		"spec.tls.verifyUris[0]":     {Verify: true, VerifyURIs: []string{"a.example"}},
	} {
		u := *cfg.Upstreams[0]
		u.Spec.TLS = &bad
		if got := fmt.Sprint(model.Validate(&u)); !strings.Contains(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestDecompressors(t *testing.T) {
	pol := func(ds ...model.Decoder) *model.Policy {
		return &model.Policy{Spec: model.PolicySpec{Type: model.PolicyDecompression, Decompression: &model.DecompressionPolicy{Decoders: ds}}}
	}
	if got := decompressors(nil); got != nil {
		t.Errorf("without a policy: %v", got)
	}
	got := decompressors([]*model.Policy{
		pol(model.Decoder{Encoding: "zstd", Request: true}),
		pol(model.Decoder{Encoding: "gzip", Request: true, RequestNoTransform: true, MaxRatio: 7},
			model.Decoder{Encoding: "br", Response: true, ResponseNoTransform: true, Advertise: true}),
	})
	want := []*snapshotv1.Decompressor{
		{Encoding: snapshotv1.Compression_ENCODING_GZIP, Request: true, RequestNoTransform: true, MaxRatio: 7},
		{Encoding: snapshotv1.Compression_ENCODING_BROTLI, Response: true, ResponseNoTransform: true, Advertise: true},
	}
	if !slices.EqualFunc(got, want, func(a, b *snapshotv1.Decompressor) bool { return proto.Equal(a, b) }) {
		t.Errorf("decompressors = %v", got)
	}
}

func TestProxyStatus(t *testing.T) {
	cfg := validConfig()
	cfg.Sites[0].Spec.ProxyStatus = &model.ProxyStatus{Name: "wp", NoDetails: true, NoFlags: true, RecommendedStatus: true}
	if es := model.Validate(cfg.Sites[0]); es != nil {
		t.Fatal(es)
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if p := snap.Sites[0].GetProxyStatus(); p.GetName() != "wp" || !p.GetNoDetails() || !p.GetNoFlags() || !p.GetRecommendedStatus() {
		t.Errorf("proxy status = %v", p)
	}
	for _, name := range []string{"", "a\r\nb"} {
		cfg.Sites[0].Spec.ProxyStatus.Name = name
		if es := model.Validate(cfg.Sites[0]); es == nil || !strings.Contains(es.Error(), "proxyStatus.name") {
			t.Errorf("%q: errors %v", name, es)
		}
	}
}

func TestEarlyHeaders(t *testing.T) {
	cfg := validConfig()
	cfg.Sites[0].Spec.Destinations = []string{"10.0.0.1:80"}
	cfg.Listeners[0].Spec.ProxyProtocol = true
	cfg.Sites[0].Spec.RequestHead = &model.RequestHead{EarlyHeaders: []model.HeaderOps{
		{Set: map[string]string{"X-A": "$host"}, Remove: []string{"X-B"}},
		{Remove: []string{"X-A"}, Add: []model.HeaderValue{{Name: "X-C", Value: "c", When: model.HeaderAbsent}}},
	}}
	if es := model.Validate(cfg.Sites[0]); es != nil {
		t.Fatal(es)
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	early := snap.Sites[0].GetHead().GetEarlyHeaders()
	if len(early) != 2 {
		t.Fatalf("early headers = %v", early)
	}
	if o := early[0]; len(o.Set) != 1 || o.Set[0].Name != "X-A" || o.Set[0].Value != "$host" || !slices.Equal(o.Remove, []string{"x-b"}) {
		t.Errorf("first = %v", o)
	}
	if o := early[1]; len(o.Set) != 0 || !slices.Equal(o.Remove, []string{"x-a"}) || len(o.Add) != 1 || o.Add[0].When != snapshotv1.HeaderValue_WHEN_ABSENT {
		t.Errorf("second = %v", o)
	}
	cfg.Sites[0].Spec.RequestHead.EarlyHeaders[1].Remove = []string{"connection"}
	if es := model.Validate(cfg.Sites[0]); es == nil || !strings.Contains(es.Error(), "earlyHeaders[1].remove") {
		t.Errorf("errors %v", es)
	}
}

func TestLocalReplies(t *testing.T) {
	empty := ""
	cfg := validConfig()
	cfg.Sites[0].Spec.LocalReplies = &model.LocalReplies{
		Mappers: []model.LocalReplyMapper{{Expr: "response.code == 502", Status: 503, Body: &empty,
			Headers: model.HeaderOps{Set: map[string]string{"X-A": "$status"}, Add: []model.HeaderValue{{Name: "X-B", Value: "b"}}}}},
		Format: &model.LocalReplyFormat{Text: "$local_reply_body", EscapeJSON: true, ContentType: "a/b"},
		Custom: []model.LocalReplyMapper{{Expr: `response.headers["x-a"] == "502"`, Format: &model.LocalReplyFormat{Text: "$arg_a", OmitEmpty: true}}},
	}
	if es := model.Validate(cfg.Sites[0]); es != nil {
		t.Fatal(es)
	}
	snap, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	l := snap.Sites[0].GetLocalReplies()
	if f := l.GetFormat(); f.GetText() != "$local_reply_body" || !f.GetEscapeJson() || f.GetContentType() != "a/b" {
		t.Errorf("format = %v", f)
	}
	// An empty body is set: it replaces the page.
	m := l.GetMappers()[0]
	if m.GetExpr() != "response.code == 502" || m.GetStatus() != 503 || m.Body == nil || m.Format != nil ||
		m.GetHeaders().GetSet()[0].GetName() != "X-A" || m.GetHeaders().GetAdd()[0].GetName() != "X-B" {
		t.Errorf("mapper = %v", m)
	}
	if c := l.GetCustom(); len(c) != 1 || c[0].GetExpr() != `response.headers["x-a"] == "502"` || c[0].Body != nil || !c[0].GetFormat().GetOmitEmpty() {
		t.Errorf("custom = %v", c)
	}
	cfg.Sites[0].Spec.LocalReplies.Mappers[0] = model.LocalReplyMapper{Expr: "auth.user", Status: 99}
	cfg.Sites[0].Spec.LocalReplies.Custom[0].Format.EscapeJSON = true
	if es := model.Validate(cfg.Sites[0]); es == nil || !strings.Contains(es.Error(), "expr") || !strings.Contains(es.Error(), "status") ||
		!strings.Contains(es.Error(), "custom[0].format.omitEmpty") {
		t.Errorf("errors: %v", es)
	}
}
