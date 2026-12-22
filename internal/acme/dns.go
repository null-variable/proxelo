package acme

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/libdns/cloudflare"
	"github.com/libdns/desec"
	"github.com/libdns/digitalocean"
	"github.com/libdns/duckdns"
	"github.com/libdns/gandi"
	"github.com/libdns/godaddy"
	"github.com/libdns/hetzner/v2"
	"github.com/libdns/libdns"
	"github.com/libdns/linode"
	"github.com/libdns/porkbun"
	"github.com/libdns/rfc2136"
	"github.com/libdns/route53"
	"github.com/mholt/acmez/v3/acme"

	"github.com/null-variable/proxelo/internal/model"
)

// dnsProvider edits a zone's records through a DNS provider's API.
type dnsProvider interface {
	libdns.RecordAppender
	libdns.RecordDeleter
}

// publicResolvers are asked for zones and for the record before the CA is
// told to look.
var publicResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// newProvider returns the libdns provider for d's settings.
func newProvider(d *model.ACMEDNS, client *http.Client) (dnsProvider, error) {
	switch d.Provider {
	case model.DNSCloudflare:
		return &cloudflare.Provider{APIToken: d.APIToken, HTTPClient: client}, nil
	case model.DNSRoute53:
		region := d.Region
		if region == "" {
			region = "us-east-1"
		}
		return &route53.Provider{AccessKeyId: d.AccessKeyID, SecretAccessKey: d.SecretAccessKey, Region: region}, nil
	case model.DNSDigitalOcean:
		return &digitalocean.Provider{APIToken: d.APIToken}, nil
	case model.DNSGandi:
		return &gandi.Provider{BearerToken: d.APIToken}, nil
	case model.DNSGoDaddy:
		return &godaddy.Provider{APIToken: d.APIKey + ":" + d.APISecret}, nil
	case model.DNSPorkbun:
		return &porkbun.Provider{APIKey: d.APIKey, APISecretKey: d.APISecret}, nil
	case model.DNSDeSEC:
		return &desec.Provider{Token: d.APIToken}, nil
	case model.DNSDuckDNS:
		return &duckdns.Provider{APIToken: d.APIToken}, nil
	case model.DNSNamecheap:
		return &namecheap{user: d.APIUser, key: d.APIKey, clientIP: d.ClientIP, endpoint: namecheapEndpoint, client: client}, nil
	case model.DNSLinode:
		return &linode.Provider{APIToken: d.APIToken}, nil
	case model.DNSHetzner:
		return &hetzner.Provider{APIToken: d.APIToken}, nil
	case model.DNSRFC2136:
		alg := d.TSIGAlgorithm
		if alg == "" {
			alg = "hmac-sha256"
		}
		return &rfc2136.Provider{KeyName: d.TSIGKeyName, KeyAlg: alg, Key: d.TSIGSecret, Server: d.Server}, nil
	}
	return nil, fmt.Errorf("unknown DNS provider %q", d.Provider)
}

// dnsSolver answers DNS-01 with a TXT record created through a DNS
// provider's API and removed after.
type dnsSolver struct {
	provider dnsProvider
	err      error
	// Zone holding the names; empty: the closest enclosing zone with NS
	// records in public DNS.
	zone string
	// Resolvers asked for the zone and the record; empty skips the record
	// check.
	resolvers []string

	mu sync.Mutex
	// Records by challenge token, for CleanUp.
	records map[string]txtRecord
}

type txtRecord struct {
	zone   string
	record libdns.Record
}

func newDNSSolver(d *model.ACMEDNS) *dnsSolver {
	p, err := newProvider(d, &http.Client{Timeout: 30 * time.Second})
	s := &dnsSolver{provider: p, err: err, resolvers: publicResolvers, records: map[string]txtRecord{}}
	if d.Zone != "" {
		s.zone = d.Zone + "."
	}
	if d.Provider == model.DNSRFC2136 {
		// The primary server has the record first; it may not be public.
		s.resolvers = []string{d.Server}
	}
	return s
}

func (s *dnsSolver) Present(ctx context.Context, c acme.Challenge) error {
	if s.err != nil {
		return s.err
	}
	name := c.DNS01TXTRecordName() + "."
	zone, err := s.findZone(ctx, name)
	if err != nil {
		return err
	}
	rec := libdns.TXT{Name: libdns.RelativeName(name, zone), TTL: 60 * time.Second, Text: c.DNS01KeyAuthorization()}
	out, err := s.provider.AppendRecords(ctx, zone, []libdns.Record{rec})
	if err != nil {
		return fmt.Errorf("adding TXT %s in zone %s: %w", name, zone, err)
	}
	r := libdns.Record(rec)
	if len(out) == 1 {
		r = out[0]
	}
	s.mu.Lock()
	s.records[c.Token] = txtRecord{zone: zone, record: r}
	s.mu.Unlock()
	return nil
}

// findZone is the zone holding name, with a trailing dot.
func (s *dnsSolver) findZone(ctx context.Context, name string) (string, error) {
	if s.zone != "" {
		if !strings.HasSuffix(name, "."+s.zone) && name != s.zone {
			return "", fmt.Errorf("%s is not in zone %s", name, s.zone)
		}
		return s.zone, nil
	}
	// A provider listing its zones knows the ones the credentials reach,
	// public or not; Cloudflare lists one page, so a miss falls through.
	var listErr error
	if zl, ok := s.provider.(libdns.ZoneLister); ok {
		zones, err := zl.ListZones(ctx)
		best := ""
		for _, z := range zones {
			zn := strings.TrimSuffix(z.Name, ".") + "."
			if strings.HasSuffix(name, "."+zn) && len(zn) > len(best) {
				best = zn
			}
		}
		if best != "" {
			return best, nil
		}
		if err != nil {
			listErr = fmt.Errorf("listing zones: %w", err)
		}
	}
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	last := listErr
	// The challenge label itself never is a zone.
	for i := 1; i < len(labels)-1; i++ {
		candidate := strings.Join(labels[i:], ".") + "."
		ns, err := s.resolver().LookupNS(ctx, candidate)
		if len(ns) > 0 {
			return candidate, nil
		}
		var de *net.DNSError
		if err != nil && !(errors.As(err, &de) && de.IsNotFound) {
			last = errors.Join(listErr, err)
		}
	}
	if last != nil {
		return "", fmt.Errorf("finding the zone of %s: %w; set dns.zone", name, last)
	}
	return "", fmt.Errorf("no zone with NS records holds %s; set dns.zone", name)
}

// resolver asks the first of s.resolvers, or the system's.
func (s *dnsSolver) resolver() *net.Resolver {
	if len(s.resolvers) == 0 {
		return net.DefaultResolver
	}
	return dialResolver(s.resolvers[0])
}

func dialResolver(addr string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
}

// Wait returns once the resolvers return the record, so the CA finds it on
// its first look.
func (s *dnsSolver) Wait(ctx context.Context, c acme.Challenge) error {
	if len(s.resolvers) == 0 {
		return nil
	}
	name, want := c.DNS01TXTRecordName(), c.DNS01KeyAuthorization()
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if s.visible(ctx, name, want) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("TXT %s did not appear in DNS within 3m", name)
		}
		if err := sleep(ctx, 5*time.Second); err != nil {
			return err
		}
	}
}

func (s *dnsSolver) visible(ctx context.Context, name, want string) bool {
	for _, addr := range s.resolvers {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		txts, err := dialResolver(addr).LookupTXT(ctx, name)
		cancel()
		if err != nil {
			return false
		}
		found := false
		for _, t := range txts {
			found = found || t == want
		}
		if !found {
			return false
		}
	}
	return true
}

func (s *dnsSolver) CleanUp(ctx context.Context, c acme.Challenge) error {
	s.mu.Lock()
	rec, ok := s.records[c.Token]
	delete(s.records, c.Token)
	s.mu.Unlock()
	if !ok {
		return nil
	}
	// Cleanup runs after a failed or canceled order too.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if _, err := s.provider.DeleteRecords(ctx, rec.zone, []libdns.Record{rec.record}); err != nil {
		return fmt.Errorf("removing the DNS-01 TXT record: %w", err)
	}
	return nil
}
