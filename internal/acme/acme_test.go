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
	"github.com/mholt/acmez/v3"
	distribv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/distrib/v1"

	"github.com/null-variable/proxelo/internal/model"
	"github.com/null-variable/proxelo/internal/store"
)

type noChallenges struct{}

func (noChallenges) SetChallenges(*distribv1.Challenges) {}

// fakeCloudflare serves the parts of the Cloudflare v4 API the solver uses
// and writes the TXT records into dns, the server the CA resolves with.
type fakeCloudflare struct {
	t     *testing.T
	token string
	zone  string
	dns   *challtestsrv.ChallSrv

	mu      sync.Mutex
	records map[string]string // ID → name
	created []string
	deleted []string
}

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
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/zones":
		if r.URL.Query().Get("name") == f.zone {
			reply(200, []any{map[string]any{"id": "zone1", "name": f.zone}})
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
		id := "rec" + string(rune('a'+len(f.records)))
		f.records[id] = rec.Name
		f.created = append(f.created, rec.Name)
		f.dns.AddDNSTXTRecord(rec.Name+".", rec.Content)
		reply(200, map[string]any{"id": id})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/zone1/dns_records/"):
		id := strings.TrimPrefix(r.URL.Path, "/zones/zone1/dns_records/")
		name, ok := f.records[id]
		if !ok {
			reply(404, nil)
			return
		}
		delete(f.records, id)
		f.deleted = append(f.deleted, name)
		f.dns.DeleteDNSTXTRecord(name + ".")
		reply(200, map[string]any{"id": id})
	default:
		reply(404, nil)
	}
}

// freeUDP returns a local address free for TCP and UDP.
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

	dnsAddr := freeUDP(t)
	dns, err := challtestsrv.New(challtestsrv.Config{DNSAddrs: []string{dnsAddr}, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	go dns.Run()
	t.Cleanup(dns.Shutdown)

	mem := db.NewMemoryStore()
	authority := ca.New(quiet, mem, "", "ecdsa", 0, 1, map[string]ca.Profile{"default": {Description: "default"}})
	validator := va.New(quiet, 0, 0, false, dnsAddr, mem)
	front := wfe.New(quiet, mem, validator, authority, nil, false, false, 0, 0)
	pebble := httptest.NewUnstartedServer(front.Handler())
	pebble.StartTLS()
	t.Cleanup(pebble.Close)

	cf := &fakeCloudflare{t: t, token: "cf-token", zone: "cth.kr", dns: dns, records: map[string]string{}}
	api := httptest.NewServer(cf)
	t.Cleanup(api.Close)
	old := cloudflareAPI
	cloudflareAPI = api.URL
	t.Cleanup(func() { cloudflareAPI = old })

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
			s := newCloudflare(d.APIToken)
			s.resolvers = []string{dnsAddr}
			return s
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
	cf := &fakeCloudflare{t: t, token: "right", zone: "cth.kr", records: map[string]string{}}
	api := httptest.NewServer(cf)
	t.Cleanup(api.Close)
	old := cloudflareAPI
	cloudflareAPI = api.URL
	t.Cleanup(func() { cloudflareAPI = old })
	_, err := newCloudflare("wrong").zone(context.Background(), "_acme-challenge.cth.kr")
	if err == nil || !strings.Contains(err.Error(), "Invalid access token") {
		t.Fatalf("err = %v", err)
	}
}
