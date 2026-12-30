package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"
	lua "github.com/yuin/gopher-lua"
)

// filterFuncs are for the scripts the control plane writes in place of Envoy's
// other filters. Those that take a configuration, in JSON, return a function.
var filterFuncs = map[string]lua.LGFunction{
	"setMetadata":    setMetadata,
	"jsonToMetadata": jsonToMetadata,
	"cdnLoopCount":   cdnLoopCount,
	"ipTagger":       ipTagger,
	"jsonObject":     jsonObject,
	"mergeJSON":      mergeJSON,
}

func configured(l *lua.LState, out any) {
	if err := json.Unmarshal([]byte(l.CheckString(1)), out); err != nil {
		l.RaiseError("%v", err)
	}
}

// setMetadata returns a function that puts the entries in the metadata.
func setMetadata(l *lua.LState) int {
	var entries []struct {
		Namespace string         `json:"ns"`
		Overwrite bool           `json:"overwrite"`
		Value     map[string]any `json:"value"`
	}
	configured(l, &entries)
	l.Push(l.NewFunction(func(l *lua.LState) int {
		m := readMetadata(l)
		for _, e := range entries {
			if old, ok := m[e.Namespace]; !ok {
				m[e.Namespace] = merged(map[string]any{}, e.Value)
			} else if e.Overwrite {
				m[e.Namespace] = merged(old, e.Value)
			}
		}
		writeMetadata(l, m)
		return 0
	}))
	return 1
}

// merged is old with the fields of with: objects merge, lists grow, and
// anything else is replaced. It changes old, never with.
func merged(old, with map[string]any) map[string]any {
	if old == nil {
		old = map[string]any{}
	}
	for k, v := range with {
		switch v := v.(type) {
		case map[string]any:
			was, _ := old[k].(map[string]any)
			old[k] = merged(was, v)
		case []any:
			was, _ := old[k].([]any)
			old[k] = append(append([]any{}, was...), v...)
		default:
			old[k] = v
		}
	}
	return old
}

// maxValue is how long a string in the metadata may be.
const maxValue = 8 << 10

type jsonTarget struct {
	Namespace string `json:"ns"`
	Key       string `json:"key"`
	Type      string `json:"type"`
	// Value, when there, goes in instead of the body's.
	Value    json.RawMessage `json:"value"`
	Preserve bool            `json:"preserve"`
}

// jsonToMetadata returns a function of a body, or of nil and whether that is
// an error rather than a body that is not there.
func jsonToMetadata(l *lua.LState) int {
	var rules []struct {
		Keys    []string    `json:"keys"`
		Present *jsonTarget `json:"present"`
		Missing *jsonTarget `json:"missing"`
		Error   *jsonTarget `json:"error"`
	}
	configured(l, &rules)
	l.Push(l.NewFunction(func(l *lua.LState) int {
		body, failed := l.OptString(1, ""), l.ToBool(2)
		var doc any
		if body != "" {
			d := json.NewDecoder(strings.NewReader(body))
			d.UseNumber()
			failed = !json.Valid([]byte(body)) || d.Decode(&doc) != nil
		}
		m, out := readMetadata(l), map[string]map[string]any{}
		put := func(t *jsonTarget, v any) {
			if t == nil {
				return
			}
			if _, ok := m[t.Namespace][t.Key]; ok && t.Preserve {
				return
			}
			if out[t.Namespace] == nil {
				out[t.Namespace] = map[string]any{}
			}
			out[t.Namespace][t.Key] = v
		}
		for _, r := range rules {
			if failed {
				if r.Error != nil {
					put(r.Error, r.Error.Value)
				}
				continue
			}
			v, ok := at(doc, r.Keys)
			if ok && r.Present != nil {
				if r.Present.Value != nil {
					v = r.Present.Value
				} else {
					v, ok = typed(v, r.Present.Type)
				}
			}
			switch {
			case !ok && r.Missing != nil:
				put(r.Missing, r.Missing.Value)
			case ok && (v != "" || r.Present == nil || r.Present.Type != "STRING"):
				put(r.Present, v)
			}
		}
		if len(out) == 0 {
			return 0
		}
		for ns, fields := range out {
			if m[ns] == nil {
				m[ns] = map[string]any{}
			}
			for k, v := range fields {
				m[ns][k] = v
			}
		}
		writeMetadata(l, m)
		return 0
	}))
	return 1
}

// parseObject is the JSON object s is, nil when it is none.
func parseObject(s string) (m map[string]any) {
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	if !json.Valid([]byte(s)) || d.Decode(&m) != nil {
		return nil
	}
	return m
}

func pushJSON(l *lua.LState, v any) int {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	check(l, e.Encode(v))
	l.Push(lua.LString(strings.TrimSuffix(b.String(), "\n")))
	return 1
}

// jsonObject(text) returns a function for the JSON object text is, and nil for
// anything else. It takes whether to write strings in JSON too, and the keys
// that lead to a value, and returns that, nil when it is null or not there.
func jsonObject(l *lua.LState) int {
	doc := parseObject(l.CheckString(1))
	if doc == nil {
		return 0
	}
	l.Push(l.NewFunction(func(l *lua.LState) int {
		var keys []string
		for i := 2; i <= l.GetTop(); i++ {
			keys = append(keys, l.CheckString(i))
		}
		v, _ := at(doc, keys)
		if v == nil {
			return 0
		}
		if s, ok := v.(string); ok && !l.ToBool(1) {
			l.Push(lua.LString(s))
			return 1
		}
		return pushJSON(l, v)
	}))
	return 1
}

// mergeJSON(text, with) is the first object with the fields of the second in
// place of its own, nil when either is not an object.
func mergeJSON(l *lua.LState) int {
	m, with := parseObject(l.CheckString(1)), parseObject(l.CheckString(2))
	if m == nil || with == nil {
		return 0
	}
	maps.Copy(m, with)
	return pushJSON(l, m)
}

// at is what doc has under keys, each one inside the one before.
func at(doc any, keys []string) (any, bool) {
	for _, k := range keys {
		o, _ := doc.(map[string]any)
		v, ok := o[k]
		if !ok {
			return nil, false
		}
		doc = v
	}
	return doc, true
}

// typed is v, a string, number or boolean of a JSON body, as Envoy writes it
// for a value type. Nothing else is a value.
func typed(v any, typ string) (any, bool) {
	var s string
	var n float64
	switch v := v.(type) {
	case string:
		s = v
		if typ == "NUMBER" {
			t := strings.TrimSpace(v)
			f, err := strconv.ParseFloat(t, 64)
			return f, err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) && !strings.ContainsAny(t, "xX_")
		}
		return s, len(s) <= maxValue
	case bool:
		if typ != "STRING" && typ != "NUMBER" {
			return v, true
		}
		if s = "0"; v {
			s, n = "1", 1
		}
	case json.Number:
		var err error
		if n, err = v.Float64(); err != nil {
			return nil, false
		}
		if _, err := v.Int64(); err == nil {
			s = v.String()
		} else {
			s = strconv.FormatFloat(n, 'f', 6, 64)
		}
	default:
		return nil, false
	}
	if typ == "STRING" {
		return s, true
	}
	return n, true
}

const (
	cdnToken = "[-0-9A-Za-z!#$%&'*+.^_`|~]+"
	cdnParam = cdnToken + `=(?:` + cdnToken + `|"(?:[^\x00-\x08\x0a-\x1f\x7f"\\]|\\[^\x00-\x08\x0a-\x1f\x7f])*")`
)

// cdnInfo is one element of a CDN-Loop header (RFC 8586), up to the next.
var cdnInfo = regexp.MustCompile(`^((?:\[[0-9A-Fa-f:.]*\]|` + cdnToken + `)(?::[0-9]*)?)[ \t]*(?:;[ \t]*` + cdnParam + `[ \t]*)*(?:,|$)`)

// cdnLoopCount(header, id) is how often id is in the header, nil when the
// header is not valid.
func cdnLoopCount(l *lua.LState) int {
	h, id, n := l.CheckString(1), l.CheckString(2), 0
	for {
		if h = strings.TrimLeft(h, " \t,"); h == "" {
			l.Push(lua.LNumber(n))
			return 1
		}
		m := cdnInfo.FindStringSubmatch(h)
		if m == nil {
			l.Push(lua.LNil)
			return 1
		}
		if m[1] == id {
			n++
		}
		h = h[len(m[0]):]
	}
}

// ipTagger returns a function that has the tags of the client's address,
// joined with commas, "" without any.
func ipTagger(l *lua.LState) int {
	var tags []struct {
		Name     string         `json:"name"`
		Prefixes []netip.Prefix `json:"prefixes"`
	}
	configured(l, &tags)
	l.Push(l.NewFunction(func(l *lua.LState) int {
		v, err := proxywasm.GetProperty([]string{"source", "address"})
		check(l, err)
		a, err := netip.ParseAddr(string(v))
		if err != nil {
			ap, err := netip.ParseAddrPort(string(v))
			check(l, err)
			a = ap.Addr()
		}
		a = a.Unmap().WithZone("")
		var out []string
		for _, t := range tags {
			if !slices.Contains(out, t.Name) && slices.ContainsFunc(t.Prefixes, func(p netip.Prefix) bool { return p.Contains(a) }) {
				out = append(out, t.Name)
			}
		}
		l.Push(lua.LString(strings.Join(out, ",")))
		return 1
	}))
	return 1
}
