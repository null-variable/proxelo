package acme

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/letsencrypt/challtestsrv"
	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"
	"github.com/libdns/cloudflare"
	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	distribv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/distrib/v1"

	"github.com/null-variable/proxelo/internal/model"
	"github.com/null-variable/proxelo/internal/store"
)

type noChallenges struct{}

func (noChallenges) SetChallenges(*distribv1.Challenges) {}

// fakeCloudflare serves the parts of the Cloudflare v4 API libdns uses for
// TXT records and writes them into dns, the server the CA resolves with.
type fakeCloudflare struct {
	t     *testing.T
	token string
	zone  string
	dns   *challtestsrv.ChallSrv

	mu      sync.Mutex
	records map[string]cfRecord // by ID
	created []string
	deleted []string
}

type cfRecord struct{ Name, Content string }

func (f *fakeCloudflare) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(code int, result any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": code < 300, "errors": []any{}, "result": result})
	}
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 9109, "message": "Invalid access token"}}})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	abs := func(name string) string {
		if name == "@" || name == "" {
			return f.zone
		}
		if strings.HasSuffix(name, "."+f.zone) || name == f.zone {
			return name
		}
		return name + "." + f.zone
	}
	zone := map[string]any{"id": "zone1", "name": f.zone}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/zones":
		if n := r.URL.Query().Get("name"); n == "" || n == f.zone || n == f.zone+"." {
			reply(200, []any{zone})
		} else {
			reply(200, []any{})
		}
	case r.Method == http.MethodPost && r.URL.Path == "/zones/zone1/dns_records":
		var rec struct{ Type, Name, Content string }
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &rec); err != nil || rec.Type != "TXT" {
			reply(400, nil)
			return
		}
		id := "rec" + string(rune('a'+len(f.created)))
		name := abs(rec.Name)
		f.records[id] = cfRecord{Name: name, Content: rec.Content}
		f.created = append(f.created, name)
		// Cloudflare takes TXT content quoted, as in a zone file.
		f.dns.AddDNSTXTRecord(name+".", strings.Trim(rec.Content, `"`))
		reply(200, map[string]any{"id": id, "type": "TXT", "name": name, "content": rec.Content})
	case r.Method == http.MethodGet && r.URL.Path == "/zones/zone1/dns_records":
		q := r.URL.Query()
		var out []any
		for id, rec := range f.records {
			if q.Get("type") == "TXT" && abs(q.Get("name")) == rec.Name && strings.Contains(rec.Content, q.Get("content.contains")) {
				out = append(out, map[string]any{"id": id, "type": "TXT", "name": rec.Name, "content": rec.Content})
			}
		}
		reply(200, out)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/zone1/dns_records/"):
		id := strings.TrimPrefix(r.URL.Path, "/zones/zone1/dns_records/")
		rec, ok := f.records[id]
		if !ok {
			reply(404, nil)
			return
		}
		delete(f.records, id)
		f.deleted = append(f.deleted, rec.Name)
		f.dns.DeleteDNSTXTRecord(rec.Name + ".")
		reply(200, map[string]any{"id": id, "type": "TXT", "name": rec.Name, "content": rec.Content})
	default:
		reply(404, nil)
	}
}

// cloudflareSolver is a Cloudflare solver talking to api through a
// transport that sends api.cloudflare.com there.
func cloudflareSolver(d *model.ACMEDNS, api *httptest.Server, resolvers []string) *dnsSolver {
	s := newDNSSolver(d)
	p := s.provider.(*cloudflare.Provider)
	p.HTTPClient = &http.Client{Transport: redirectTransport{api.URL}}
	s.resolvers = resolvers
	return s
}

type redirectTransport struct{ base string }

func (t redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	u, err := url.Parse(t.base + strings.TrimPrefix(r.URL.Path, "/client/v4"))
	if err != nil {
		return nil, err
	}
	u.RawQuery = r.URL.RawQuery
	r = r.Clone(r.Context())
	r.URL, r.Host = u, u.Host
	return http.DefaultTransport.RoundTrip(r)
}

// startDNS starts a DNS server and returns it with its address. The server only
// logs that it could not listen, so one whose UDP or TCP port something else
// took in the meantime is found by asking it.
func startDNS(t *testing.T, quiet *log.Logger) (*challtestsrv.ChallSrv, string) {
	t.Helper()
	for range 10 {
		addr := freeUDP(t)
		srv, err := challtestsrv.New(challtestsrv.Config{DNSAddrs: []string{addr}, Log: quiet})
		if err != nil {
			t.Fatal(err)
		}
		srv.AddDNSTXTRecord("up.test.", addr)
		srv.Run()
		if answers("udp", addr) && answers("tcp", addr) {
			t.Cleanup(srv.Shutdown)
			return srv, addr
		}
		srv.Shutdown()
	}
	t.Fatal("no DNS server started")
	return nil, ""
}

// answers reports whether the server of startDNS is the one at addr.
func answers(network, addr string) bool {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, addr)
	}}
	for range 20 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		txt, err := r.LookupTXT(ctx, "up.test.")
		cancel()
		if err == nil {
			return len(txt) == 1 && txt[0] == addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// freeUDP returns a local address that was free for UDP.
func freeUDP(t *testing.T) string {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := c.LocalAddr().String()
	c.Close()
	return addr
}

// A wildcard certificate issues through DNS-01: TXT records go in through
// the Cloudflare API, the CA reads them, and they are removed after.
func TestDNS01Cloudflare(t *testing.T) {
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	quiet := log.New(io.Discard, "", 0)

	dns, dnsAddr := startDNS(t, quiet)

	mem := db.NewMemoryStore()
	authority := ca.New(quiet, mem, "", "ecdsa", 0, 1, map[string]ca.Profile{"default": {Description: "default"}})
	validator := va.New(quiet, 0, 0, false, dnsAddr, mem)
	front := wfe.New(quiet, mem, validator, authority, nil, false, false, 0, 0)
	pebble := httptest.NewUnstartedServer(front.Handler())
	pebble.StartTLS()
	t.Cleanup(pebble.Close)

	cf := &fakeCloudflare{t: t, token: "cf-token", zone: "cth.kr", dns: dns, records: map[string]cfRecord{}}
	api := httptest.NewServer(cf)
	t.Cleanup(api.Close)

	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	cs, err := st.CreateChangeSet(ctx, "t", "acme")
	if err != nil {
		t.Fatal(err)
	}
	cert := &model.Certificate{Meta: model.Meta{Name: "wild"}, Spec: model.CertificateSpec{
		Source: model.CertACME, Domains: []string{"*.cth.kr", "cth.kr"},
		DNS: &model.ACMEDNS{Provider: model.DNSCloudflare, APIToken: "cf-token"},
	}}
	if es := model.Validate(cert); len(es) > 0 {
		t.Fatal(es)
	}
	if err := st.Create(ctx, cs.ID, model.CertificateKind, cert); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplyChangeSet(ctx, cs.ID, "t", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}

	var applied *model.Certificate
	m := New(Config{
		Directory:  pebble.URL + "/dir",
		HTTPClient: pebble.Client(),
		DNS: func(d *model.ACMEDNS) acmez.Solver {
			return cloudflareSolver(d, api, []string{dnsAddr})
		},
		Apply: func(_ context.Context, c *model.Certificate) error { applied = c; return nil },
	}, st, noChallenges{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	all, err := st.List(ctx, "", model.CertificateKind)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.issue(ctx, all[0].(*model.Certificate)); err != nil {
		t.Fatal(err)
	}
	if applied == nil {
		t.Fatal("not applied")
	}
	block, _ := pem.Decode([]byte(applied.Spec.ChainPEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(leaf.DNSNames, ",") != "*.cth.kr,cth.kr" && strings.Join(leaf.DNSNames, ",") != "cth.kr,*.cth.kr" {
		t.Fatalf("names = %v", leaf.DNSNames)
	}
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if len(cf.created) != 2 || len(cf.deleted) != 2 || len(cf.records) != 0 {
		t.Fatalf("created %v, deleted %v, left %v", cf.created, cf.deleted, cf.records)
	}
	for _, n := range cf.created {
		if n != "_acme-challenge.cth.kr" {
			t.Fatalf("record name %q", n)
		}
	}
}

// A token Cloudflare refuses fails issuance with Cloudflare's message.
func TestDNS01BadToken(t *testing.T) {
	cf := &fakeCloudflare{t: t, token: "right", zone: "cth.kr", records: map[string]cfRecord{}}
	api := httptest.NewServer(cf)
	t.Cleanup(api.Close)
	s := cloudflareSolver(&model.ACMEDNS{Provider: model.DNSCloudflare, APIToken: "wrong"}, api, nil)
	err := s.Present(context.Background(), acme.Challenge{Type: acme.ChallengeTypeDNS01, Identifier: acme.Identifier{Type: "dns", Value: "cth.kr"}, Token: "t", KeyAuthorization: "k"})
	if err == nil || !strings.Contains(err.Error(), "Invalid access token") {
		t.Fatalf("err = %v", err)
	}
}

// Every provider builds from its settings; an unknown one fails at
// Present rather than at startup.
func TestDNSProviders(t *testing.T) {
	for _, d := range []model.ACMEDNS{
		{Provider: model.DNSCloudflare, APIToken: "x"},
		{Provider: model.DNSRoute53, AccessKeyID: "a", SecretAccessKey: "b"},
		{Provider: model.DNSDigitalOcean, APIToken: "x"},
		{Provider: model.DNSGandi, APIToken: "x"},
		{Provider: model.DNSGoDaddy, APIKey: "k", APISecret: "s"},
		{Provider: model.DNSPorkbun, APIKey: "k", APISecret: "s"},
		{Provider: model.DNSDeSEC, APIToken: "x"},
		{Provider: model.DNSDuckDNS, APIToken: "x"},
		{Provider: model.DNSNamecheap, APIUser: "u", APIKey: "k", ClientIP: "192.0.2.1"},
		{Provider: model.DNSLinode, APIToken: "x"},
		{Provider: model.DNSHetzner, APIToken: "x"},
		{Provider: model.DNSRFC2136, Server: "ns1.example.com:53", TSIGKeyName: "k", TSIGSecret: "c2VjcmV0"},
	} {
		if es := (&model.Certificate{Meta: model.Meta{Name: "c"}, Spec: model.CertificateSpec{Source: model.CertACME, Domains: []string{"*.example.com"}, DNS: &d}}); len(model.Validate(es)) > 0 {
			t.Errorf("%s: %v", d.Provider, model.Validate(es))
		}
		if _, err := newProvider(&d, nil); err != nil {
			t.Errorf("%s: %v", d.Provider, err)
		}
	}
	s := newDNSSolver(&model.ACMEDNS{Provider: "nope"})
	if err := s.Present(context.Background(), acme.Challenge{Identifier: acme.Identifier{Value: "a.example.com"}}); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("err = %v", err)
	}
}

// With dns.zone set, records go in that zone relative to it, and a name
// outside it is refused.
func TestDNSFixedZone(t *testing.T) {
	rec := &recordingProvider{}
	s := &dnsSolver{provider: rec, zone: "example.com.", records: map[string]txtRecord{}}
	ch := acme.Challenge{Type: acme.ChallengeTypeDNS01, Identifier: acme.Identifier{Type: "dns", Value: "app.example.com"}, Token: "t", KeyAuthorization: "k"}
	if err := s.Present(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanUp(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	if want := "example.com. _acme-challenge.app"; strings.Join(rec.appended, ",") != want || strings.Join(rec.deleted, ",") != want {
		t.Fatalf("appended %v deleted %v", rec.appended, rec.deleted)
	}
	ch.Identifier.Value = "other.org"
	if err := s.Present(context.Background(), ch); err == nil {
		t.Fatal("other.org accepted in zone example.com")
	}
}

// A provider that lists its zones picks the longest one holding the name.
func TestDNSZoneFromProvider(t *testing.T) {
	rec := &recordingProvider{zones: []string{"example.com", "app.example.com", "ample.com"}}
	s := &dnsSolver{provider: rec, records: map[string]txtRecord{}}
	ch := acme.Challenge{Type: acme.ChallengeTypeDNS01, Identifier: acme.Identifier{Type: "dns", Value: "x.app.example.com"}, Token: "t", KeyAuthorization: "k"}
	if err := s.Present(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rec.appended, ","); got != "app.example.com. _acme-challenge.x" {
		t.Fatalf("appended %v", got)
	}
}

type recordingProvider struct {
	zones             []string
	appended, deleted []string
}

func (p *recordingProvider) AppendRecords(_ context.Context, zone string, rs []libdns.Record) ([]libdns.Record, error) {
	for _, r := range rs {
		p.appended = append(p.appended, zone+" "+r.RR().Name)
	}
	return rs, nil
}

func (p *recordingProvider) DeleteRecords(_ context.Context, zone string, rs []libdns.Record) ([]libdns.Record, error) {
	for _, r := range rs {
		p.deleted = append(p.deleted, zone+" "+r.RR().Name)
	}
	return rs, nil
}

func (p *recordingProvider) ListZones(context.Context) ([]libdns.Zone, error) {
	var out []libdns.Zone
	for _, z := range p.zones {
		out = append(out, libdns.Zone{Name: z + "."})
	}
	return out, nil
}
