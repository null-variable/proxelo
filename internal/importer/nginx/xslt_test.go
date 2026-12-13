package nginx

import (
	"fmt"
	"strings"
	"testing"

	"github.com/null-variable/proxelo/internal/compile"
	"github.com/null-variable/proxelo/internal/importer"
)

func TestXSLT(t *testing.T) {
	cfg, rep := convert(t, Files{"/etc/nginx/nginx.conf": `events {}
http {
    xml_entities /etc/nginx/ents.dtd;
    xslt_param who "'world'";
    xslt_types text/plain;
    server {
        listen 80;
        root /srv;
        xslt_stylesheet page.xsl s='a%20b' who=$arg_w;
        location /a/ {
            xslt_string_param q "it's $arg_q";
            xslt_param z 1;
            xslt_types application/xml;
            xslt_last_modified on;
            xml_external_entities on;
        }
        location /b/ {
            xslt_stylesheet /x/one.xsl;
            xslt_stylesheet /x/two.xsl t=1;
            location /b/in/ { xslt_types *; }
        }
        location /c/ { xml_entities rel.dtd; sub_filter a b; }
    }
}`})
	for _, e := range rep.Entries {
		bad := e.Directive == "xml_entities" && e.Line == 22
		if (e.Class == importer.Unsupported) != bad && (strings.HasPrefix(e.Directive, "xslt") || strings.HasPrefix(e.Directive, "xml_")) {
			t.Errorf("%s:%d %s %s", e.Directive, e.Line, e.Class, e.Note)
		}
	}
	// One filters policy per level that changes the filter: the site, /a/,
	// /b/ and /b/in/; /c/ has a filters policy of its own for sub_filter,
	// without the inherited stylesheets in it.
	n := 0
	for _, p := range cfg.Policies {
		if f := p.Spec.Filters; f != nil && f.XSLT != nil {
			n++
		}
	}
	if n != 4 {
		t.Errorf("xslt policies = %d", n)
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	routes := snap.GetSites()[0].GetRoutes()
	for len(routes) > 0 {
		r := routes[0]
		routes = append(routes[1:], r.GetChildren()...)
		x := r.GetFilters().GetXslt()
		if x == nil {
			continue
		}
		s := ""
		for _, sh := range x.GetSheets() {
			s += fmt.Sprintf("%s%v ", sh.GetPath(), sh.GetParams())
		}
		for _, p := range x.GetParams() {
			s += fmt.Sprintf("%s=%s/%v ", p.GetName(), p.GetValue(), p.GetString_())
		}
		got[r.GetPath().GetValue()] = fmt.Sprintf("%s%v %s %v %v", s, x.GetTypes(), x.GetEntities(), x.GetExternalEntities(), x.GetLastModified())
	}
	if x := snap.GetSites()[0].GetFilters().GetXslt(); len(x.GetSheets()) != 1 || x.GetSheets()[0].GetPath() != "/etc/nginx/page.xsl" || len(x.GetParams()) != 1 {
		t.Errorf("site xslt = %v", x)
	}
	// Sheets, parameters and types each replace the inherited list at the
	// first directive of a level; the rest is inherited.
	for p, w := range map[string]string{
		"/a/":    "/etc/nginx/page.xsl[s='a%20b' who=$arg_w] q=it's $arg_q/true z=1/false [application/xml] /etc/nginx/ents.dtd true true",
		"/b/":    "/x/one.xsl[] /x/two.xsl[t=1] who='world'/false [text/plain] /etc/nginx/ents.dtd false false",
		"/b/in/": "/x/one.xsl[] /x/two.xsl[t=1] who='world'/false [*] /etc/nginx/ents.dtd false false",
	} {
		if got[p] != w {
			t.Errorf("%s:\n got %q\nwant %q", p, got[p], w)
		}
	}
	// A relative xml_entities is left out; the site's filter stays.
	if w := "/etc/nginx/page.xsl[s='a%20b' who=$arg_w] who='world'/false [text/plain] /etc/nginx/ents.dtd false false"; got["/c/"] != w {
		t.Errorf("/c/ = %q", got["/c/"])
	}
}
