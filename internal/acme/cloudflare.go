package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

// cloudflareAPI is the Cloudflare v4 API root; tests point it elsewhere.
var cloudflareAPI = "https://api.cloudflare.com/client/v4"

// dnsSolver answers DNS-01 with a TXT record in the Cloudflare zone of the
// name, created through the API with token and removed after.
type dnsSolver struct {
	token  string
	client *http.Client
	// Resolvers asked for the record before the CA is told to look; empty
	// skips the check.
	resolvers []string
	// Record IDs by challenge token, for CleanUp.
	records map[string]cfRecord
}

type cfRecord struct{ zone, id string }

func newCloudflare(token string) *dnsSolver {
	return &dnsSolver{
		token:     token,
		client:    &http.Client{Timeout: 30 * time.Second},
		resolvers: []string{"1.1.1.1:53", "8.8.8.8:53"},
		records:   map[string]cfRecord{},
	}
}

// cfResponse is the Cloudflare v4 envelope.
type cfResponse struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

func (s *dnsSolver) call(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, cloudflareAPI+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var r cfResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return fmt.Errorf("cloudflare %s %s: HTTP %d: %w", method, path, resp.StatusCode, err)
	}
	if !r.Success {
		var msgs []string
		for _, e := range r.Errors {
			msgs = append(msgs, fmt.Sprintf("%d %s", e.Code, e.Message))
		}
		return fmt.Errorf("cloudflare %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.Join(msgs, "; "))
	}
	if out != nil {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

// zone finds the zone holding name: the longest suffix the token can see.
func (s *dnsSolver) zone(ctx context.Context, name string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for i := 0; i < len(labels)-1; i++ {
		candidate := strings.Join(labels[i:], ".")
		var zones []struct {
			ID string `json:"id"`
		}
		if err := s.call(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(candidate), nil, &zones); err != nil {
			return "", err
		}
		if len(zones) > 0 {
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("no Cloudflare zone for %s visible to the API token", name)
}

func (s *dnsSolver) Present(ctx context.Context, c acme.Challenge) error {
	name := c.DNS01TXTRecordName()
	zone, err := s.zone(ctx, name)
	if err != nil {
		return err
	}
	var rec struct {
		ID string `json:"id"`
	}
	body := map[string]any{"type": "TXT", "name": name, "content": c.DNS01KeyAuthorization(), "ttl": 60}
	if err := s.call(ctx, http.MethodPost, "/zones/"+zone+"/dns_records", body, &rec); err != nil {
		return err
	}
	s.records[c.Token] = cfRecord{zone: zone, id: rec.ID}
	return nil
}

// Wait returns once public resolvers return the record, so the CA finds
// it on its first look.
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
			return fmt.Errorf("TXT %s did not appear in public DNS within 3m", name)
		}
		if err := sleep(ctx, 5*time.Second); err != nil {
			return err
		}
	}
}

func (s *dnsSolver) visible(ctx context.Context, name, want string) bool {
	for _, addr := range s.resolvers {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		txts, err := r.LookupTXT(ctx, name)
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
	rec, ok := s.records[c.Token]
	if !ok {
		return nil
	}
	delete(s.records, c.Token)
	err := s.call(ctx, http.MethodDelete, "/zones/"+rec.zone+"/dns_records/"+rec.id, nil, nil)
	if err != nil {
		return errors.Join(errors.New("removing the DNS-01 TXT record"), err)
	}
	return nil
}
