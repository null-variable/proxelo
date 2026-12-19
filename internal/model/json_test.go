package model

import (
	"reflect"
	"testing"
)

func TestParseJSONPath(t *testing.T) {
	key := func(k string) JSONStep { return JSONStep{Key: k} }
	idx := func(n uint32) JSONStep { return JSONStep{Index: n, IsIndex: true} }
	ok := map[string][]JSONStep{
		"a":                {key("a")},
		"a.b":              {key("a"), key("b")},
		"a[0]":             {key("a"), idx(0)},
		"[0]":              {idx(0)},
		"[0].a":            {idx(0), key("a")},
		"a[0][12]":         {key("a"), idx(0), idx(12)},
		`["x.y"]`:          {key("x.y")},
		`["\u0041"]`:       {key("A")},
		`["\ud83d\ude00"]`: {key("😀")},
		`["a\"b"]`:         {key(`a"b`)},
		`[""]`:             {key("")},
		`[" "]`:            {key(" ")},
		"a[01]":            {key("a"), idx(1)},
		"a]":               {key("a]")},
		"a$b":              {key("a$b")},
		`a"b`:              {key(`a"b`)},
		`["a"]."b"`:        {key("a"), key(`"b"`)},
		"a b":              {key("a b")},
		"a[4294967295]":    {key("a"), idx(4294967295)},
	}
	for path, want := range ok {
		got, err := ParseJSONPath(path)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v %v, want %v", path, got, err, want)
		}
	}
	for _, path := range []string{
		"", "a.", ".a", "$a", "a..b", "a.[0]", "a.$b", "a[]", "a[x]", "a[0]b",
		`["a"]b`, `["a"`, `["a`, "[", "a[0].", `["\x"]`, `["\ud800"]`, `["\udc00"]`,
		`["\ud800\u0041"]`, `["\u12"]`, `["a\"]`, "a[1", "a[-1]", "a[4294967296]",
	} {
		if steps, err := ParseJSONPath(path); err == nil {
			t.Errorf("%q: %v, want an error", path, steps)
		}
	}
}

func TestJSONLookupValidation(t *testing.T) {
	spec := func(j *JSONPath, source string) LookupSpec {
		return LookupSpec{Type: LookupJSON, Source: source, JSON: j}
	}
	cases := map[string]LookupSpec{
		"":                   spec(&JSONPath{Path: "a", MaxDepth: 256}, "$arg_x"),
		"spec.json.path":     spec(&JSONPath{Path: "a."}, "$arg_x"),
		"spec.json.maxDepth": spec(&JSONPath{Path: "a", MaxDepth: 257}, "$arg_x"),
		"spec.source":        spec(&JSONPath{Path: "a"}, ""),
		"spec.json":          spec(nil, "$arg_x"),
	}
	for field, s := range cases {
		var es FieldErrors
		s.validate(&es, "v")
		if field == "" {
			if len(es) != 0 {
				t.Errorf("valid: %v", es)
			}
			continue
		}
		if len(es) != 1 || es[0].Path != field {
			t.Errorf("%s: %v", field, es)
		}
	}
	var es FieldErrors
	s := spec(&JSONPath{Path: "a", MaxDepth: -1}, "$arg_x")
	s.validate(&es, "v")
	if len(es) != 1 || es[0].Path != "spec.json.maxDepth" {
		t.Errorf("negative depth: %v", es)
	}
}

func TestBrowsersValidationAndMerge(t *testing.T) {
	cases := map[string]Browsers{
		"":                             {Modern: []ModernBrowser{{Name: "gecko", Version: "27.0"}}, Ancient: []string{"Lynx"}},
		"x.browsers.modern[0].name":    {Modern: []ModernBrowser{{Name: "chrome", Version: "1"}}},
		"x.browsers.modern[0].version": {Modern: []ModernBrowser{{Name: "msie", Version: "4295"}}},
		"x.browsers.ancient[0]":        {Ancient: []string{""}},
	}
	for field, b := range cases {
		var es FieldErrors
		h := &HTTPSettings{Browsers: &b}
		h.validate(&es, "x")
		if field == "" {
			if len(es) != 0 {
				t.Errorf("valid: %v", es)
			}
		} else if len(es) != 1 || es[0].Path != field {
			t.Errorf("%s: %v", field, es)
		}
	}
	if v, _ := BrowserVersion("4294"); v != 4294000000 {
		t.Errorf("4294: %d", v)
	}
	str := func(s string) *string { return &s }
	parent := HTTPSettings{Browsers: &Browsers{
		Modern: []ModernBrowser{{Name: "gecko", Version: "1"}}, Ancient: []string{"Lynx"},
		ModernValue: str("m"), AncientValue: str("a"),
	}}
	child := HTTPSettings{Browsers: &Browsers{Netscape4: true, ModernValue: str("m2")}}
	got := child.Merge(parent).Browsers
	if len(got.Modern) != 1 || got.Ancient != nil || !got.Netscape4 || *got.ModernValue != "m2" || *got.AncientValue != "a" {
		t.Errorf("merged %+v", got)
	}
	child = HTTPSettings{Browsers: &Browsers{ModernUnlisted: true, AncientValue: str("a2")}}
	got = child.Merge(parent).Browsers
	if got.Modern != nil || !got.ModernUnlisted || len(got.Ancient) != 1 || *got.ModernValue != "m" || *got.AncientValue != "a2" {
		t.Errorf("merged %+v", got)
	}
	if *parent.Browsers.ModernValue != "m" || parent.Browsers.Netscape4 {
		t.Error("parent changed")
	}
}

func TestStdevMillis(t *testing.T) {
	for v, want := range map[string]uint32{"": 0, "1.9": 1900, "2": 2000, "0.125": 125, "10.05": 10050} {
		if got, ok := StdevMillis(v); !ok || got != want {
			t.Errorf("%q = %d %v", v, got, ok)
		}
	}
	for _, v := range []string{"0", "0.000", ".5", "1.", "1.2345", "-1", "x", "1e3", "99999999999"} {
		if _, ok := StdevMillis(v); ok {
			t.Errorf("%q accepted", v)
		}
	}
}
