package acme

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/libdns/libdns"
	"golang.org/x/net/publicsuffix"
)

const namecheapEndpoint = "https://api.namecheap.com/xml.response"

// namecheapMu serializes edits: each reads all of a domain's records and
// writes them back, so two at once would lose one's change.
var namecheapMu sync.Mutex

// namecheap edits TXT records through Namecheap's API, which can only
// replace a domain's records as a whole. libdns/namecheap leaves out the
// domain's EmailType when it does, which drops its MX records.
type namecheap struct {
	user, key, clientIP string
	endpoint            string
	client              *http.Client
}

type namecheapHost struct {
	Name    string `xml:"Name,attr"`
	Type    string `xml:"Type,attr"`
	Address string `xml:"Address,attr"`
	MXPref  string `xml:"MXPref,attr"`
	TTL     string `xml:"TTL,attr"`
}

type namecheapResponse struct {
	Status string   `xml:"Status,attr"`
	Errors []string `xml:"Errors>Error"`
	Get    *struct {
		EmailType     string          `xml:"EmailType,attr"`
		IsUsingOurDNS bool            `xml:"IsUsingOurDNS,attr"`
		Hosts         []namecheapHost `xml:"host"`
	} `xml:"CommandResponse>DomainDNSGetHostsResult"`
	Set *struct {
		IsSuccess bool `xml:"IsSuccess,attr"`
	} `xml:"CommandResponse>DomainDNSSetHostsResult"`
}

func (p *namecheap) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return recs, p.edit(ctx, zone, func(hosts []namecheapHost) []namecheapHost {
		for _, r := range recs {
			rr := r.RR()
			hosts = append(hosts, namecheapHost{Name: rr.Name, Type: rr.Type, Address: rr.Data, TTL: strconv.Itoa(int(rr.TTL.Seconds()))})
		}
		return hosts
	})
}

func (p *namecheap) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return recs, p.edit(ctx, zone, func(hosts []namecheapHost) []namecheapHost {
		return slices.DeleteFunc(hosts, func(h namecheapHost) bool {
			return slices.ContainsFunc(recs, func(r libdns.Record) bool {
				rr := r.RR()
				return strings.EqualFold(h.Name, rr.Name) && h.Type == rr.Type && h.Address == rr.Data
			})
		})
	})
}

// edit replaces the records of zone with what change makes of them.
func (p *namecheap) edit(ctx context.Context, zone string, change func([]namecheapHost) []namecheapHost) error {
	name := strings.TrimSuffix(zone, ".")
	tld, _ := publicsuffix.PublicSuffix(name)
	sld, ok := strings.CutSuffix(name, "."+tld)
	if !ok || strings.Contains(sld, ".") {
		return fmt.Errorf("%s is not a registered domain", name)
	}
	namecheapMu.Lock()
	defer namecheapMu.Unlock()
	form := url.Values{"SLD": {sld}, "TLD": {tld}}
	got, err := p.call(ctx, "namecheap.domains.dns.getHosts", form)
	if err != nil {
		return err
	}
	// Writing back a list that was not understood would erase the domain.
	if got.Get == nil {
		return errors.New("namecheap returned no records")
	}
	if !got.Get.IsUsingOurDNS {
		return fmt.Errorf("%s does not use Namecheap's name servers", name)
	}
	email := got.Get.EmailType
	for i, h := range change(got.Get.Hosts) {
		n := strconv.Itoa(i + 1)
		form.Set("HostName"+n, h.Name)
		form.Set("RecordType"+n, h.Type)
		form.Set("Address"+n, h.Address)
		form.Set("TTL"+n, h.TTL)
		if h.Type == "MX" {
			form.Set("MXPref"+n, h.MXPref)
			email = "MX"
		}
	}
	if email != "" {
		form.Set("EmailType", email)
	}
	set, err := p.call(ctx, "namecheap.domains.dns.setHosts", form)
	if err != nil {
		return err
	}
	if set.Set == nil || !set.Set.IsSuccess {
		return errors.New("namecheap did not take the records")
	}
	return nil
}

func (p *namecheap) call(ctx context.Context, command string, form url.Values) (*namecheapResponse, error) {
	form.Set("ApiUser", p.user)
	form.Set("UserName", p.user)
	form.Set("ApiKey", p.key)
	form.Set("ClientIp", p.clientIP)
	form.Set("Command", command)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("namecheap: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var out namecheapResponse
	if err := xml.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("namecheap: %w", err)
	}
	if out.Status != "OK" || len(out.Errors) > 0 {
		return nil, fmt.Errorf("namecheap: %s", strings.Join(append([]string{"status " + out.Status}, out.Errors...), "; "))
	}
	return &out, nil
}
