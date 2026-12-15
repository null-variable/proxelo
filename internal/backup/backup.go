// Package backup writes and restores the control plane's state: the
// database and the node port certificate, as one tar.gz.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/null-variable/proxelo/internal/store"
)

// DB is the database file in the control directory (<data>/control).
const DB = "proxelo.db"

// files are what a backup holds, relative to the control directory; only
// the database is required.
var files = []string{DB, "node.crt", "node.key"}

// Write writes a backup of the control directory dir to w. It is safe while
// the control plane runs: the database is copied in one transaction.
func Write(ctx context.Context, dir string, w io.Writer) error {
	tmp, err := os.MkdirTemp(dir, ".backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, DB)
	if err := vacuumInto(ctx, filepath.Join(dir, DB), snap); err != nil {
		return err
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, name := range files {
		src := filepath.Join(dir, name)
		if name == DB {
			src = snap
		}
		if err := addFile(tw, src, name); errors.Is(err, os.ErrNotExist) && name != DB {
			continue
		} else if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func addFile(tw *tar.Writer, path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: fi.Size(), ModTime: fi.ModTime()}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

// vacuumInto copies the database at src, with what its WAL holds, to dst.
func vacuumInto(ctx context.Context, src, dst string) error {
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+src+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, dst); err != nil {
		return fmt.Errorf("copy %s: %w", src, err)
	}
	return nil
}

// Restore replaces the control directory dir's state with the backup in r.
// The control plane must not be running. The current database is kept
// beside it as proxelo.db.pre-restore-<time>.bak, whose path is returned
// ("" when there was none).
func Restore(ctx context.Context, dir string, r io.Reader, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(dir, ".restore-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	got, err := extract(r, tmp)
	if err != nil {
		return "", fmt.Errorf("read backup: %w", err)
	}
	if !got[DB] {
		return "", fmt.Errorf("read backup: no %s in it", DB)
	}
	if err := check(ctx, filepath.Join(tmp, DB)); err != nil {
		return "", err
	}
	aside := ""
	cur := filepath.Join(dir, DB)
	if _, err := os.Stat(cur); err == nil {
		aside = fmt.Sprintf("%s.pre-restore-%s.bak", cur, now.UTC().Format("20060102T150405Z"))
		if err := vacuumInto(ctx, cur, aside); err != nil {
			return "", fmt.Errorf("keep the current database: %w", err)
		}
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(cur + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return aside, err
		}
	}
	for _, name := range files {
		if !got[name] {
			continue
		}
		if err := os.Rename(filepath.Join(tmp, name), filepath.Join(dir, name)); err != nil {
			return aside, err
		}
	}
	return aside, nil
}

// extract unpacks the known files of a backup into dir.
func extract(r io.Reader, dir string) (map[string]bool, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	got := map[string]bool{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return got, nil
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg || !slices.Contains(files, h.Name) {
			return nil, fmt.Errorf("unexpected entry %q", h.Name)
		}
		f, err := os.OpenFile(filepath.Join(dir, h.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		_, err = io.Copy(f, tr)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
		got[h.Name] = true
	}
}

// check makes sure path is an intact proxelo database this binary can open.
func check(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var ok string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&ok); err != nil {
		return fmt.Errorf("backup database: %w", err)
	}
	if ok != "ok" {
		return fmt.Errorf("backup database is damaged: %s", ok)
	}
	var version, tables int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'resources'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		return errors.New("backup database is not a proxelo database")
	}
	if version > store.SchemaVersion() {
		return fmt.Errorf("backup database schema version %d is newer than this proxelo (%d); restore it with the newer binary", version, store.SchemaVersion())
	}
	return nil
}

// AutoPrefix starts the names of backups taken when the version changes.
const AutoPrefix = "auto-"

// keepAuto is how many automatic backups are kept.
const keepAuto = 5

// BeforeUpgrade backs up the control directory dir into backups when the
// proxelo version differs from the one that last ran on it, recorded in
// dir/version, then records version. A new data directory is not backed up.
// It returns the backup written, or "".
func BeforeUpgrade(ctx context.Context, dir, backups, version string, now time.Time) (string, error) {
	mark := filepath.Join(dir, "version")
	last, err := os.ReadFile(mark)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	prev := strings.TrimSpace(string(last))
	written := ""
	if _, err := os.Stat(filepath.Join(dir, DB)); err == nil && prev != version {
		if prev == "" {
			prev = "unknown"
		}
		if err := os.MkdirAll(backups, 0o700); err != nil {
			return "", err
		}
		name := fmt.Sprintf("%s%s-%s-to-%s.tar.gz", AutoPrefix, now.UTC().Format("20060102T150405Z"), safe(prev), safe(version))
		written = filepath.Join(backups, name)
		if err := writeFile(ctx, dir, written); err != nil {
			return "", err
		}
		if err := prune(backups); err != nil {
			return written, err
		}
	}
	return written, os.WriteFile(mark, []byte(version+"\n"), 0o600)
}

// writeFile writes a backup of dir to path, all or nothing.
func writeFile(ctx context.Context, dir, path string) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = Write(ctx, dir, f)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// prune removes all but the newest automatic backups; their names sort by
// time.
func prune(dir string) error {
	auto, err := filepath.Glob(filepath.Join(dir, AutoPrefix+"*.tar.gz"))
	if err != nil {
		return err
	}
	slices.Sort(auto)
	for len(auto) > keepAuto {
		if err := os.Remove(auto[0]); err != nil {
			return err
		}
		auto = auto[1:]
	}
	return nil
}

// safe keeps a version string usable in a file name.
func safe(v string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, v)
}
