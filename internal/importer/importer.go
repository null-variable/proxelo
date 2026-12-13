// Package importer holds what the configuration importers (nginx, Caddy)
// share: the conversion report and reading an uploaded archive.
package importer

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// Class is how a directive was carried over.
type Class string

const (
	// Same meaning in Proxelo.
	Converted Class = "converted"
	// Converted; the operator should check something.
	ConvertedWithNote Class = "convertedWithNote"
	// Expressed another way, or replaced by Proxelo's own mechanism.
	Replaced Class = "replaced"
	// Not carried over; the configuration behaves differently without it.
	Unsupported Class = "unsupported"
)

// Entry is one line of the conversion report.
type Entry struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Directive string `json:"directive"`
	Class     Class  `json:"class"`
	Note      string `json:"note,omitempty"`
}

// Report lists every directive by class, in file order.
type Report struct {
	Entries []Entry       `json:"entries"`
	Counts  map[Class]int `json:"counts"`
}

// Add records one directive.
func (r *Report) Add(e Entry) {
	if r.Counts == nil {
		r.Counts = map[Class]int{}
	}
	r.Entries = append(r.Entries, e)
	r.Counts[e.Class]++
}

// Names hands out unique resource names per kind.
type Names map[string]map[string]bool

// Unique returns a name for kind based on s: lowercase letters, digits and
// dashes, at most 55 bytes, with "-2", "-3", ... after a taken one.
func (n Names) Unique(kind, s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		default:
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	base := strings.Trim(b.String(), "-")
	if len(base) > 55 {
		base = strings.Trim(base[:55], "-")
	}
	if base == "" {
		base = kind
	}
	taken := n[kind]
	if taken == nil {
		taken = map[string]bool{}
		n[kind] = taken
	}
	out := base
	for i := 2; taken[out]; i++ {
		out = fmt.Sprintf("%s-%d", base, i)
	}
	taken[out] = true
	return out
}

// Limits on an uploaded archive.
const (
	maxFiles     = 4096
	maxTotalSize = 64 << 20
)

// ReadArchive reads a tar (optionally gzipped) or zip upload into its
// regular files by path, rooted at /. ok is false when raw is not an
// archive.
func ReadArchive(raw []byte) (files map[string]string, ok bool, err error) {
	switch {
	case bytes.HasPrefix(raw, []byte("PK\x03\x04")):
		files, err = unzip(raw)
	case bytes.HasPrefix(raw, []byte{0x1f, 0x8b}):
		z, zerr := gzip.NewReader(bytes.NewReader(raw))
		if zerr != nil {
			return nil, true, zerr
		}
		files, err = untar(z)
	case len(raw) > 262 && string(raw[257:262]) == "ustar":
		files, err = untar(bytes.NewReader(raw))
	default:
		return nil, false, nil
	}
	return files, true, err
}

// MainFile is the file named base with the fewest path elements, the
// first by path among equals; "" if there is none.
func MainFile(files map[string]string, base string) string {
	main := ""
	for p := range files {
		if path.Base(p) != base {
			continue
		}
		if main == "" || strings.Count(p, "/") < strings.Count(main, "/") || strings.Count(p, "/") == strings.Count(main, "/") && p < main {
			main = p
		}
	}
	return main
}

func untar(r io.Reader) (map[string]string, error) {
	files := map[string]string{}
	total := 0
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading tar: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxTotalSize-int64(total)+1))
		if err != nil {
			return nil, fmt.Errorf("reading tar: %w", err)
		}
		if err := add(files, h.Name, b, &total); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func unzip(raw []byte) (map[string]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("reading zip: %w", err)
	}
	files := map[string]string{}
	total := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !f.Mode().IsRegular() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("reading zip: %w", err)
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxTotalSize-int64(total)+1))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("reading zip: %w", err)
		}
		if err := add(files, f.Name, b, &total); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func add(files map[string]string, name string, b []byte, total *int) error {
	name = path.Clean("/" + name)
	// macOS archivers add AppleDouble metadata next to each file.
	if strings.HasPrefix(path.Base(name), "._") || strings.HasPrefix(name, "/__MACOSX/") {
		return nil
	}
	*total += len(b)
	if *total > maxTotalSize {
		return fmt.Errorf("archive is larger than %d MiB", maxTotalSize>>20)
	}
	if len(files) >= maxFiles {
		return fmt.Errorf("archive has more than %d files", maxFiles)
	}
	files[name] = string(b)
	return nil
}
