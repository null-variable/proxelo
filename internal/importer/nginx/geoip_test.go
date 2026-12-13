package nginx

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

func geoipLookups(cfg model.Config) []string {
	var out []string
	for _, l := range cfg.Lookups {
		if g := l.Spec.GeoIP; g != nil {
			out = append(out, fmt.Sprintf("%s=%s:%s%v%t", l.VariableName(), g.Path, g.Field, g.Proxies, g.ProxyRecursive))
		}
	}
	slices.Sort(out)
	return out
}

func TestGeoIP(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    geoip_country /g/country.mmdb;
    geoip_org /g/asn.mmdb utf8;
    geoip_proxy 10.0.0.0/8;
    geoip_proxy 192.168.0.1;
    geoip_proxy_recursive on;
    geoip_city /g/city.mmdb;
    server { listen 80; return 200 $geoip_country_code; }
}
stream {
    geoip_country /g/country.mmdb;
    geoip_city /g/city.mmdb;
    server { listen 9000; return $geoip_city; }
}`})
	got := strings.Join(geoipLookups(cfg), " ")
	want := strings.Join([]string{
		"geoip_city=/g/city.mmdb:city[10.0.0.0/8 192.168.0.1]true",
		"geoip_city_continent_code=/g/city.mmdb:continentCode[10.0.0.0/8 192.168.0.1]true",
		"geoip_city_country_code3=/g/city.mmdb:countryCode3[10.0.0.0/8 192.168.0.1]true",
		"geoip_city_country_code=/g/city.mmdb:countryCode[10.0.0.0/8 192.168.0.1]true",
		"geoip_city_country_name=/g/city.mmdb:countryName[10.0.0.0/8 192.168.0.1]true",
		"geoip_country_code3=/g/country.mmdb:countryCode3[10.0.0.0/8 192.168.0.1]true",
		"geoip_country_code=/g/country.mmdb:countryCode[10.0.0.0/8 192.168.0.1]true",
		"geoip_country_name=/g/country.mmdb:countryName[10.0.0.0/8 192.168.0.1]true",
		"geoip_dma_code=/g/city.mmdb:dmaCode[10.0.0.0/8 192.168.0.1]true",
		"geoip_latitude=/g/city.mmdb:latitude[10.0.0.0/8 192.168.0.1]true",
		"geoip_longitude=/g/city.mmdb:longitude[10.0.0.0/8 192.168.0.1]true",
		"geoip_org=/g/asn.mmdb:org[10.0.0.0/8 192.168.0.1]true",
		"geoip_postal_code=/g/city.mmdb:postalCode[10.0.0.0/8 192.168.0.1]true",
		"geoip_region=/g/city.mmdb:region[10.0.0.0/8 192.168.0.1]true",
		"geoip_region_name=/g/city.mmdb:regionName[10.0.0.0/8 192.168.0.1]true",
	}, " ")
	if got != want {
		t.Errorf("lookups:\n%s\nwant\n%s", got, want)
	}
	// The stream geoip_country names the same file: it shares the http
	// lookups, whose proxies streams ignore.
	if rep.Counts[importer.Unsupported] != 0 {
		t.Errorf("report: %+v", rep.Entries)
	}
	area := 0
	for _, l := range cfg.Lookups {
		if es := model.Validate(l); es != nil {
			t.Errorf("%s: %v", l.Name, es)
		}
		if l.VariableName() == "geoip_area_code" {
			area++
			if l.Spec.Type != model.LookupMap || len(l.Spec.Map.Entries) != 0 || l.Spec.Map.Default != "" {
				t.Errorf("area code: %+v", l.Spec)
			}
		}
	}
	if area != 1 {
		t.Errorf("%d geoip_area_code lookups", area)
	}
}

func TestGeoIPShared(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    geoip_country /g/country.mmdb;
    geoip_proxy_recursive on;
    geoip_city /g/city.mmdb koi8;
    server { listen 80; return 200 $geoip_country_code; }
}
stream {
    geoip_proxy 10.0.0.0/8;
    geoip_country /g/other.mmdb;
    server { listen 9000; return $geoip_country_code; }
}`})
	// Recursive without proxies does nothing; the city database's charset
	// is not utf8; stream has no geoip_proxy; the stream country database
	// is another file for the same variables.
	got := strings.Join(geoipLookups(cfg), " ")
	if got != "geoip_country_code3=/g/country.mmdb:countryCode3[]false geoip_country_code=/g/country.mmdb:countryCode[]false geoip_country_name=/g/country.mmdb:countryName[]false" {
		t.Errorf("lookups: %s", got)
	}
	var bad []string
	for _, e := range rep.Entries {
		if e.Class == importer.Unsupported {
			bad = append(bad, fmt.Sprintf("%d:%s", e.Line, e.Directive))
		} else if e.Line == 9 {
			t.Errorf("stream geoip_proxy: %+v", e)
		}
	}
	if strings.Join(bad, " ") != "5:geoip_city 10:geoip_country 9:geoip_proxy" {
		t.Errorf("unsupported: %v", bad)
	}
}
