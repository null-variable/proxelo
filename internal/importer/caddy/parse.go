// Package caddy converts a Caddyfile into Proxelo resources, with a
// conversion report per directive like the nginx importer's.
package caddy

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/null-variable/proxelo/internal/importer"
)

// Directive is one line of a Caddyfile with the block it opens: a site
// block (Name is its first address), a global options block (Name ""), a
// snippet ("(name)") or a directive.
type Directive struct {
	Name  string
	Args  []string
	File  string
	Line  int
	Block []*Directive
	// The directive opened a block, even an empty one.
	IsBlock bool
}

// Files maps absolute paths to file contents.
type Files map[string]string

// ParseError is a syntax error at a position.
type ParseError struct {
	File string
	Line int
	Msg  string
}

func (e *ParseError) Error() string { return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg) }

// DefaultPath is where a Caddyfile uploaded on its own is taken to be, for
// relative imports and file names.
const DefaultPath = "/etc/caddy/Caddyfile"

// Load reads an upload: a Caddyfile, or a tar (optionally gzipped) or zip
// archive whose main file is the Caddyfile nearest the top. Archive paths
// are rooted at /, so an archive of /etc/caddy keeps absolute imports
// working when its entries are etc/caddy/...
func Load(raw []byte) (Files, string, error) {
	files, ok, err := importer.ReadArchive(raw)
	if !ok {
		return Files{DefaultPath: string(raw)}, DefaultPath, nil
	}
	if err != nil {
		return nil, "", err
	}
	main := importer.MainFile(files, "Caddyfile")
	if main == "" {
		return nil, "", errors.New("the archive has no Caddyfile")
	}
	return files, main, nil
}

// Env reads the .env file next to the main Caddyfile, if the upload has
// one: NAME=value lines, optionally quoted or after "export", for Caddy's
// {env.NAME} placeholders.
func Env(files Files, main string) map[string]string {
	env := map[string]string{}
	src, ok := files[path.Join(path.Dir(main), ".env")]
	if !ok {
		return env
	}
	for line := range strings.SplitSeq(src, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		env[strings.TrimSpace(k)] = v
	}
	return env
}

type token struct {
	text string
	line int
	// First token of its line; a directive ends before the next one.
	first  bool
	quoted bool
}

// lex splits Caddyfile syntax into tokens: words, "quoted" and `raw`
// strings and heredocs, with comments and line continuations dropped.
func lex(file, src string) ([]token, error) {
	var out []token
	line := 1
	first := true
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			first = true
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\\' && i+1 < len(src) && (src[i+1] == '\n' || src[i+1] == '\r' && i+2 < len(src) && src[i+2] == '\n'):
			// A line continuation joins the next line to this directive.
			for src[i] != '\n' {
				i++
			}
			line++
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '"':
			start := line
			var b strings.Builder
			i++
			for {
				if i >= len(src) {
					return nil, &ParseError{file, start, "unterminated quoted string"}
				}
				if src[i] == '\\' && i+1 < len(src) && (src[i+1] == '"' || src[i+1] == '\\') {
					b.WriteByte(src[i+1])
					i += 2
					continue
				}
				if src[i] == '"' {
					i++
					break
				}
				if src[i] == '\n' {
					line++
				}
				b.WriteByte(src[i])
				i++
			}
			out = append(out, token{b.String(), start, first, true})
			first = false
		case c == '`':
			start := line
			end := strings.IndexByte(src[i+1:], '`')
			if end < 0 {
				return nil, &ParseError{file, start, "unterminated backtick string"}
			}
			s := src[i+1 : i+1+end]
			line += strings.Count(s, "\n")
			out = append(out, token{s, start, first, true})
			first = false
			i += end + 2
		case strings.HasPrefix(src[i:], "<<") && i+2 < len(src) && isMarker(src[i+2]):
			start := line
			j := i + 2
			for j < len(src) && isMarker(src[j]) {
				j++
			}
			marker := src[i+2 : j]
			nl := strings.IndexByte(src[j:], '\n')
			if nl < 0 || strings.TrimSpace(src[j:j+nl]) != "" {
				return nil, &ParseError{file, start, "a heredoc marker must end its line"}
			}
			body := src[j+nl+1:]
			var lines []string
			end := -1
			for k, l := range strings.SplitAfter(body, "\n") {
				if strings.TrimSpace(l) == marker {
					end = k
					break
				}
				lines = append(lines, l)
			}
			if end < 0 {
				return nil, &ParseError{file, start, "heredoc " + marker + " is not closed"}
			}
			// The closing marker's indentation is removed from every line.
			closing := strings.SplitAfter(body, "\n")[end]
			indent := closing[:len(closing)-len(strings.TrimLeft(closing, " \t"))]
			var b strings.Builder
			for _, l := range lines {
				b.WriteString(strings.TrimPrefix(l, indent))
			}
			s := strings.TrimSuffix(b.String(), "\n")
			consumed := strings.Join(lines, "") + closing
			out = append(out, token{s, start, first, true})
			first = false
			line += 1 + strings.Count(consumed, "\n")
			i = j + nl + 1 + len(consumed)
			if strings.HasSuffix(consumed, "\n") {
				first = true
			}
		default:
			j := i
			for j < len(src) && !strings.ContainsRune(" \t\r\n", rune(src[j])) {
				j++
			}
			out = append(out, token{src[i:j], line, first, false})
			first = false
			i = j
		}
	}
	return out, nil
}

func last(d *Directive) string {
	if len(d.Args) > 0 {
		return d.Args[len(d.Args)-1]
	}
	return d.Name
}

func isMarker(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// Parse reads one Caddyfile into its top-level entries. A file holding a
// single site without braces becomes one site block.
func Parse(file, src string) ([]*Directive, error) {
	toks, err := lex(file, src)
	if err != nil {
		return nil, err
	}
	p := &parser{file: file, toks: toks}
	ds, err := p.body(true)
	if err != nil {
		return nil, err
	}
	return ds, nil
}

type parser struct {
	file string
	toks []token
	i    int
}

// open and closer are the unquoted braces of a block.
func (p *parser) open(i int) bool {
	t := p.toks[i]
	return !t.quoted && t.text == "{"
}

func (p *parser) closer(i int) bool {
	t := p.toks[i]
	return !t.quoted && t.text == "}"
}

func (p *parser) body(top bool) ([]*Directive, error) {
	var out []*Directive
	for p.i < len(p.toks) {
		t := p.toks[p.i]
		if p.closer(p.i) {
			if top {
				return nil, &ParseError{p.file, t.line, "unexpected }"}
			}
			p.i++
			return out, nil
		}
		d := &Directive{Name: t.text, File: p.file, Line: t.line}
		if p.open(p.i) {
			// The global options block.
			d.Name = ""
		} else {
			p.i++
		}
		// A directive ends with its line; an address list ending in "," goes on.
		for p.i < len(p.toks) && (!p.toks[p.i].first || d.Name == "" && !d.IsBlock || strings.HasSuffix(last(d), ",")) {
			if p.closer(p.i) {
				break
			}
			if p.open(p.i) {
				p.i++
				d.IsBlock = true
				var err error
				if d.Block, err = p.body(false); err != nil {
					return nil, err
				}
				break
			}
			d.Args = append(d.Args, p.toks[p.i].text)
			p.i++
		}
		out = append(out, d)
	}
	if !top {
		return nil, &ParseError{p.file, p.toks[len(p.toks)-1].line, "missing }"}
	}
	return out, nil
}
