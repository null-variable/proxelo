package backup

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/null-variable/proxelo/internal/store"
)

// newDir makes a control directory with a database holding one stored
// value, and a node certificate.
func newDir(t *testing.T, value string) string {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, DB), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put(context.Background(), "k", []byte(value)); err != nil {
		t.Fatal(err)
	}
	// Left open: the WAL holds the write, as with a running control plane.
	t.Cleanup(func() { st.Close() })
	os.WriteFile(filepath.Join(dir, "node.crt"), []byte("crt-"+value), 0o644)
	os.WriteFile(filepath.Join(dir, "node.key"), []byte("key-"+value), 0o600)
	return dir
}

func value(t *testing.T, dir string) string {
	t.Helper()
	st, err := store.Open(filepath.Join(dir, DB), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, err := st.Value(context.Background(), "k")
	if err != nil {
		t.Fatal(err)
	}
	return string(v)
}

func TestBackupAndRestore(t *testing.T) {
	ctx := context.Background()
	src := newDir(t, "before")
	var buf bytes.Buffer
	if err := Write(ctx, src, &buf); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(src, ".backup-*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}

	dst := newDir(t, "after")
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	aside, err := Restore(ctx, dst, bytes.NewReader(buf.Bytes()), now)
	if err != nil {
		t.Fatal(err)
	}
	if got := value(t, dst); got != "before" {
		t.Fatalf("restored value = %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "node.key")); string(b) != "key-before" {
		t.Fatalf("node.key = %q", b)
	}
	if aside != filepath.Join(dst, DB+".pre-restore-20260102T030405Z.bak") {
		t.Fatalf("aside = %q", aside)
	}
	kept := t.TempDir()
	if err := os.Rename(aside, filepath.Join(kept, DB)); err != nil {
		t.Fatal(err)
	}
	if got := value(t, kept); got != "after" {
		t.Fatalf("kept database = %q", got)
	}

	// Restoring into an empty data directory works too.
	empty := filepath.Join(t.TempDir(), "control")
	if aside, err := Restore(ctx, empty, bytes.NewReader(buf.Bytes()), now); err != nil || aside != "" {
		t.Fatalf("empty: %q %v", aside, err)
	}
	if got := value(t, empty); got != "before" {
		t.Fatalf("empty: value = %q", got)
	}
}

func TestRestoreRefusesBadBackups(t *testing.T) {
	ctx := context.Background()
	dst := newDir(t, "keep")
	bad := func(name string, b []byte, want string) {
		t.Helper()
		_, err := Restore(ctx, dst, bytes.NewReader(b), time.Now())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad("not gzip", []byte("nope"), "read backup")

	// A newer schema than this binary knows.
	src := newDir(t, "x")
	db, err := sql.Open("sqlite", "file:"+filepath.Join(src, DB))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 999`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	var buf bytes.Buffer
	if err := Write(ctx, src, &buf); err != nil {
		t.Fatal(err)
	}
	bad("newer schema", buf.Bytes(), "newer than this proxelo")

	if got := value(t, dst); got != "keep" {
		t.Fatalf("a refused restore changed the database: %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dst, "*.bak")); len(left) != 0 {
		t.Fatalf("a refused restore set aside %v", left)
	}
}

func TestBeforeUpgrade(t *testing.T) {
	ctx := context.Background()
	dir := newDir(t, "v")
	backups := filepath.Join(t.TempDir(), "backups")
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// First run of a versioned binary on existing data: backed up.
	b, err := BeforeUpgrade(ctx, dir, backups, "0.1.4", at)
	if err != nil || filepath.Base(b) != "auto-20260101T000000Z-unknown-to-0.1.4.tar.gz" {
		t.Fatalf("first: %q %v", b, err)
	}
	// Same version again: nothing.
	if b, err := BeforeUpgrade(ctx, dir, backups, "0.1.4", at.Add(time.Hour)); err != nil || b != "" {
		t.Fatalf("same version: %q %v", b, err)
	}
	// Each new version: one more, and only the newest five stay.
	for i := range 6 {
		v := "0.2." + string(rune('0'+i))
		if _, err := BeforeUpgrade(ctx, dir, backups, v, at.Add(time.Duration(i+2)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := filepath.Glob(filepath.Join(backups, "auto-*.tar.gz"))
	if len(got) != keepAuto || !strings.HasSuffix(got[len(got)-1], "-0.2.4-to-0.2.5.tar.gz") {
		t.Fatalf("kept = %v", got)
	}
	// The backup restores.
	f, err := os.Open(got[len(got)-1])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := Restore(ctx, filepath.Join(t.TempDir(), "control"), f, at); err != nil {
		t.Fatal(err)
	}

	// A fresh data directory has nothing to back up.
	fresh := t.TempDir()
	if b, err := BeforeUpgrade(ctx, fresh, backups, "0.1.4", at); err != nil || b != "" {
		t.Fatalf("fresh: %q %v", b, err)
	}
}
