package nginx

import (
	"path"
	"slices"
	"strings"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/model"
)

// xsltPrefix is the nginx prefix that relative xslt_stylesheet paths are
// taken from (ngx_conf_full_name).
const xsltPrefix = "/etc/nginx/"

// xslt reads the directives of nginx's XSLT filter into s.xslt. Each list
// replaces the inherited one at the first directive of a level, as nginx
// merges sheets, parameters and types whole.
func (c *converter) xslt(d *Directive, s *scope) {
	a := d.Args
	x := &s.xslt
	switch d.Name {
	case "xslt_stylesheet":
		if len(a) == 0 {
			c.note(d, importer.Unsupported, "needs a stylesheet")
			return
		}
		p := a[0]
		if !strings.HasPrefix(p, "/") {
			p = path.Join(xsltPrefix, p)
		}
		x.Sheets = append(slices.Clip(fresh(s, "xslt_stylesheet", x.Sheets)), model.XSLTSheet{Path: p, Params: a[1:]})
	case "xslt_param", "xslt_string_param":
		if len(a) != 2 {
			c.note(d, importer.Unsupported, "needs a name and a value")
			return
		}
		x.Params = append(slices.Clip(fresh(s, "xslt_param", x.Params)), model.XSLTParam{
			Name: a[0], Value: a[1], String: d.Name == "xslt_string_param",
		})
	case "xslt_types":
		x.Types = append(slices.Clip(fresh(s, "xslt_types", x.Types)), a...)
	case "xml_entities":
		if len(a) != 1 || !strings.HasPrefix(a[0], "/") {
			c.note(d, importer.Unsupported, "takes an absolute path; nginx reads a relative one from its working directory")
			return
		}
		x.Entities = a[0]
	case "xml_external_entities":
		x.ExternalEntities = firstArg(a) == "on"
	case "xslt_last_modified":
		x.LastModified = firstArg(a) == "on"
	}
	c.note(d, importer.Converted, "")
}
