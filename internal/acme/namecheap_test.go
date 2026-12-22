package acme

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mholt/acmez/v3/acme"
)

// fakeNamecheap replaces all records on setHosts and, as the real API does,
// keeps MX records only when EmailType is MX.
type fakeNamecheap struct {
	email string
	dns   bool
	hosts []namecheapHost
	sets  int
}

func (f *fakeNamecheap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	esc := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	answer := func(status, errs, body string) {
		fmt.Fprintf(w, `<?xml version="1.0"?><ApiResponse Status="%s" xmlns="http://api.namecheap.com/xml.response"><Errors>%s</Errors><CommandResponse>%s</CommandResponse></ApiResponse>`, status, errs, body)
	}
	if r.FormValue("ApiKey") != "key" || r.FormValue("ApiUser") != "me" || r.FormValue("ClientIp") != "192.0.2.1" {
		answer("ERROR", `<Error Number="1011102">API Key is invalid</Error>`, "")
		return
	}
	if r.FormValue("SLD") != "example" || r.FormValue("TLD") != "co.uk" {
		answer("ERROR", `<Error Number="2019166">Domain not found</Error>`, "")
		return
	}
	if r.FormValue("Command") == "namecheap.domains.dns.getHosts" {
		var b strings.Builder
		for i, h := range f.hosts {
			fmt.Fprintf(&b, `<host HostId="%d" Name="%s" Type="%s" Address="%s" MXPref="%s" TTL="%s"/>`, i, h.Name, h.Type, esc(h.Address), h.MXPref, h.TTL)
		}
		answer("OK", "", fmt.Sprintf(`<DomainDNSGetHostsResult EmailType="%s" IsUsingOurDNS="%t">%s</DomainDNSGetHostsResult>`, f.email, f.dns, b.String()))
		return
	}
	f.sets++
	f.email, f.hosts = r.FormValue("EmailType"), nil
	for i := 1; r.FormValue(fmt.Sprintf("RecordType%d", i)) != ""; i++ {
		v := func(k string) string { return r.FormValue(fmt.Sprintf("%s%d", k, i)) }
		h := namecheapHost{Name: v("HostName"), Type: v("RecordType"), Address: v("Address"), MXPref: v("MXPref"), TTL: v("TTL")}
		if h.Type != "MX" || f.email == "MX" {
			f.hosts = append(f.hosts, h)
		}
	}
	answer("OK", "", `<DomainDNSSetHostsResult IsSuccess="true"/>`)
}

// The challenge record comes and goes; every other record and the mail
// setting stay as they were.
func TestNamecheap(t *testing.T) {
	mx := []namecheapHost{
		{Name: "@", Type: "A", Address: "192.0.2.10", TTL: "1800"},
		{Name: "@", Type: "MX", Address: "mail.example.co.uk.", MXPref: "5", TTL: "1799"},
		{Name: "@", Type: "CAA", Address: `0 issue "letsencrypt.org"`, TTL: "1800"},
		{Name: "_acme-challenge.app", Type: "TXT", Address: "other", TTL: "60"},
	}
	ch := acme.Challenge{Type: acme.ChallengeTypeDNS01, Identifier: acme.Identifier{Type: "dns", Value: "app.example.co.uk"}, Token: "t", KeyAuthorization: "k"}
	for _, c := range []struct {
		email string
		hosts []namecheapHost
	}{{"MX", mx}, {"FWD", mx[:1]}} {
		f := &fakeNamecheap{email: c.email, dns: true, hosts: c.hosts}
		api := httptest.NewServer(f)
		p := &namecheap{user: "me", key: "key", clientIP: "192.0.2.1", endpoint: api.URL, client: api.Client()}
		s := &dnsSolver{provider: p, zone: "example.co.uk.", records: map[string]txtRecord{}}
		before := fmt.Sprint(f.email, f.hosts)
		if err := s.Present(context.Background(), ch); err != nil {
			t.Fatal(err)
		}
		if last := f.hosts[len(f.hosts)-1]; len(f.hosts) != len(c.hosts)+1 || last.Name != "_acme-challenge.app" || last.Address != ch.DNS01KeyAuthorization() || last.TTL != "60" {
			t.Fatalf("%s: with the challenge %+v", c.email, f.hosts)
		}
		if err := s.CleanUp(context.Background(), ch); err != nil {
			t.Fatal(err)
		}
		if after := fmt.Sprint(f.email, f.hosts); after != before {
			t.Errorf("%s: after %s, before %s", c.email, after, before)
		}
		api.Close()
	}
}

// Nothing is written when the domain's records could not be read.
func TestNamecheapRefusals(t *testing.T) {
	f := &fakeNamecheap{dns: true}
	api := httptest.NewServer(f)
	defer api.Close()
	try := func(key, zone string) error {
		p := &namecheap{user: "me", key: key, clientIP: "192.0.2.1", endpoint: api.URL, client: api.Client()}
		_, err := p.AppendRecords(context.Background(), zone, nil)
		return err
	}
	if err := try("wrong", "example.co.uk."); err == nil || !strings.Contains(err.Error(), "API Key is invalid") {
		t.Errorf("wrong key: %v", err)
	}
	if err := try("key", "sub.example.co.uk."); err == nil {
		t.Error("a subdomain is no zone")
	}
	f.dns = false
	if err := try("key", "example.co.uk."); err == nil || !strings.Contains(err.Error(), "name servers") {
		t.Errorf("other name servers: %v", err)
	}
	if f.sets != 0 {
		t.Errorf("%d writes", f.sets)
	}
}
