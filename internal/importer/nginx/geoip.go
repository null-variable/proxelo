package nginx

import (
	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// geoipVars are the variables each nginx geoip database gives.
var geoipVars = map[string][]struct {
	name  string
	field model.GeoIPField
}{
	"geoip_country": {
		{"geoip_country_code", model.GeoIPCountryCode},
		{"geoip_country_code3", model.GeoIPCountryCode3},
		{"geoip_country_name", model.GeoIPCountryName},
	},
	"geoip_org": {{"geoip_org", model.GeoIPOrg}},
	"geoip_city": {
		{"geoip_city_continent_code", model.GeoIPContinentCode},
		{"geoip_city_country_code", model.GeoIPCountryCode},
		{"geoip_city_country_code3", model.GeoIPCountryCode3},
		{"geoip_city_country_name", model.GeoIPCountryName},
		{"geoip_region", model.GeoIPRegion},
		{"geoip_region_name", model.GeoIPRegionName},
		{"geoip_city", model.GeoIPCity},
		{"geoip_postal_code", model.GeoIPPostalCode},
		{"geoip_latitude", model.GeoIPLatitude},
		{"geoip_longitude", model.GeoIPLongitude},
		{"geoip_dma_code", model.GeoIPDMACode},
		// nginx: MaxMind DB has no area code; the variable is never found.
		{"geoip_area_code", ""},
	},
}

// geoipBlock collects the geoip directives of an http or stream block.
type geoipBlock struct {
	dbs       []*Directive
	proxies   []string
	recursive bool
}

// geoipDirective takes d into g when it is a geoip directive of the block.
func (c *converter) geoipDirective(g *geoipBlock, d *Directive, stream bool) bool {
	if stream && (d.Name == "geoip_proxy" || d.Name == "geoip_proxy_recursive") {
		return false
	}
	switch d.Name {
	case "geoip_country", "geoip_org", "geoip_city":
		if len(d.Args) == 2 && d.Args[1] != "utf8" {
			c.note(d, importer.Unsupported, "the only charset is utf8")
			return true
		}
		g.dbs = append(g.dbs, d)
	case "geoip_proxy":
		g.proxies = append(g.proxies, firstArg(d.Args))
		c.note(d, importer.Converted, "")
	case "geoip_proxy_recursive":
		g.recursive = firstArg(d.Args) == "on"
		c.note(d, importer.Converted, "")
	default:
		return false
	}
	return true
}

// geoipLookups adds a lookup for each variable of each database. The files
// must be MaxMind DB: nginx also reads the legacy GeoIP format, which is
// not supported.
func (c *converter) geoipLookups(g *geoipBlock, stream bool) {
	for _, d := range g.dbs {
		conflict := false
		for _, v := range geoipVars[d.Name] {
			if v.field == "" {
				// An empty map: the variable exists and is always empty.
				if c.lookupVar(v.name) == nil {
					c.addLookup(model.LookupSpec{Type: model.LookupMap, Source: "$remote_addr", Map: &model.MapTable{}}, v.name)
				}
				continue
			}
			spec := &model.GeoIP{Path: firstArg(d.Args), Field: v.field}
			if !stream {
				spec.Proxies = append(spec.Proxies, g.proxies...)
				spec.ProxyRecursive = g.recursive && len(g.proxies) > 0
			}
			// Lookups are shared by http and stream, which nginx keeps
			// apart: the same database in both is one lookup. Its proxies
			// do not change streams, which have no X-Forwarded-For.
			if l := c.geoipLookup(v.name); l != nil {
				if l.Spec.GeoIP.Path != spec.Path {
					conflict = true
				} else if !stream {
					l.Spec.GeoIP.Proxies, l.Spec.GeoIP.ProxyRecursive = spec.Proxies, spec.ProxyRecursive
				}
				continue
			}
			c.addLookup(model.LookupSpec{Type: model.LookupGeoIP, GeoIP: spec}, v.name)
		}
		if conflict {
			c.note(d, importer.Unsupported, "http and stream must load a geoip database from the same file")
			continue
		}
		c.note(d, importer.Converted, "MaxMind DB (.mmdb) files only; $geoip_area_code is always empty")
	}
}

// geoipLookup is the GeoIP lookup giving $name, nil when there is none.
func (c *converter) geoipLookup(name string) *model.Lookup {
	if l := c.lookupVar(name); l != nil && l.Spec.Type == model.LookupGeoIP {
		return l
	}
	return nil
}

// lookupVar is the lookup giving $name, nil when there is none.
func (c *converter) lookupVar(name string) *model.Lookup {
	for _, l := range c.cfg.Lookups {
		if l.VariableName() == name {
			return l
		}
	}
	return nil
}
