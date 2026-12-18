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
	"io/fs"
	"maps"
	"path"
	"slices"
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
// regular files by path, rooted at /. Symbolic and hard links to files or
// directories in the archive (sites-enabled/x -> ../sites-available/x)
// become copies of what they point to. ok is false when raw is not an
// archive.
func ReadArchive(raw []byte) (files map[string]string, ok bool, err error) {
	links := map[string]string{}
	switch {
	case bytes.HasPrefix(raw, []byte("PK\x03\x04")):
		files, err = unzip(raw, links)
	case bytes.HasPrefix(raw, []byte{0x1f, 0x8b}):
		z, zerr := gzip.NewReader(bytes.NewReader(raw))
		if zerr != nil {
			return nil, true, zerr
		}
		files, err = untar(z, links)
	case len(raw) > 262 && string(raw[257:262]) == "ustar":
		files, err = untar(bytes.NewReader(raw), links)
	default:
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	return files, true, resolveLinks(files, links)
}

// resolveLinks adds a copy of each link's target: a file, or every file
// under a directory. An absolute target is also tried against the
// archive's own root, as Rebase does. A link to nothing in the archive is
// left out, as a missing file.
func resolveLinks(files, links map[string]string) error {
	total := 0
	for _, s := range files {
		total += len(s)
	}
	// Links to links resolve over several rounds.
	for range 8 {
		progress := false
		for _, name := range slices.Sorted(maps.Keys(links)) {
			target := links[name]
			if !path.IsAbs(target) {
				target = path.Join(path.Dir(name), target)
			}
			candidates := append([]string{path.Clean(target)}, rebasedPaths(target, "/")...)
			copied := false
			for _, t := range candidates {
				if s, ok := files[t]; ok {
					if err := add(files, name, []byte(s), &total); err != nil {
						return err
					}
					copied = true
					break
				}
				prefix := strings.TrimSuffix(t, "/") + "/"
				for _, f := range slices.Sorted(maps.Keys(files)) {
					if strings.HasPrefix(f, prefix) {
						if err := add(files, name+"/"+strings.TrimPrefix(f, prefix), []byte(files[f]), &total); err != nil {
							return err
						}
						copied = true
					}
				}
				if copied {
					break
				}
			}
			if copied {
				delete(links, name)
				progress = true
			}
		}
		if !progress {
			break
		}
	}
	return nil
}

// Rebase matches an absolute pattern that names nothing in files against
// base, the main file's directory: an archive of /etc/nginx holding conf.d/
// at its top still resolves /etc/nginx/conf.d/*.conf. Leading elements are
// dropped one at a time; the file name and its directory always stay.
func Rebase(files map[string]string, pattern, base string) []string {
	for _, q := range rebasedPaths(pattern, base) {
		var names []string
		for n := range files {
			if ok, _ := path.Match(q, n); ok {
				names = append(names, n)
			}
		}
		if len(names) > 0 {
			slices.Sort(names)
			return names
		}
	}
	return nil
}

func rebasedPaths(pattern, base string) []string {
	parts := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	var out []string
	for i := 1; i <= len(parts)-2; i++ {
		out = append(out, path.Join(base, path.Join(parts[i:]...)))
	}
	return out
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

func untar(r io.Reader, links map[string]string) (map[string]string, error) {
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
		switch h.Typeflag {
		case tar.TypeReg:
		case tar.TypeSymlink:
			links[clean(h.Name)] = h.Linkname
			continue
		case tar.TypeLink:
			// A hard link names another entry of the archive.
			links[clean(h.Name)] = clean(h.Linkname)
			continue
		default:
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

func unzip(raw []byte, links map[string]string) (map[string]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("reading zip: %w", err)
	}
	files := map[string]string{}
	total := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		symlink := f.Mode()&fs.ModeSymlink != 0
		if !symlink && !f.Mode().IsRegular() {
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
		if symlink {
			// zip stores a link's target as its content.
			links[clean(f.Name)] = string(b)
			continue
		}
		if err := add(files, f.Name, b, &total); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func clean(name string) string { return path.Clean("/" + name) }

func add(files map[string]string, name string, b []byte, total *int) error {
	name = clean(name)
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
