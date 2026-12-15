package backup

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func newManager(t *testing.T) (*Manager, *time.Time) {
	t.Helper()
	var saved []byte
	m := NewManager(newDir(t, "v"), filepath.Join(t.TempDir(), "backups"),
		func(context.Context) ([]byte, error) { return saved, nil },
		func(_ context.Context, b []byte) error { saved = b; return nil },
		slog.New(slog.DiscardHandler))
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	return m, &now
}

func TestManagerCreateListDelete(t *testing.T) {
	ctx := context.Background()
	m, now := newManager(t)
	a, err := m.Create(ctx, ManualPrefix)
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Second)
	b, err := m.Create(ctx, ManualPrefix)
	if err != nil {
		t.Fatal(err)
	}
	// A file that is not a backup stays out of the list.
	os.WriteFile(filepath.Join(m.backups, "notes.txt"), []byte("x"), 0o600)
	list, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != b.Name || list[1].Name != a.Name || list[0].Kind != "manual" || list[0].Size == 0 || !list[0].CreatedAt.Equal(*now) {
		t.Fatalf("list = %+v", list)
	}
	// The file restores.
	p, err := m.Path(a.Name)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(p)
	defer f.Close()
	dst := t.TempDir()
	if _, err := Restore(ctx, dst, f, *now); err != nil {
		t.Fatal(err)
	}
	if got := value(t, dst); got != "v" {
		t.Errorf("restored %q", got)
	}
	for _, bad := range []string{"../control/proxelo.db", "notes.txt", "manual-x.tar.gz/../../a", "nope-1.tar.gz"} {
		if _, err := m.Path(bad); err != ErrNotFound {
			t.Errorf("Path(%q) = %v", bad, err)
		}
	}
	if err := m.Delete(a.Name); err != nil {
		t.Fatal(err)
	}
	if list, _ := m.List(); len(list) != 1 {
		t.Errorf("after delete: %+v", list)
	}
}

func TestSchedule(t *testing.T) {
	ctx := context.Background()
	m, now := newManager(t)
	if s, _ := m.Schedule(ctx); s != DefaultSchedule {
		t.Errorf("default = %+v", s)
	}
	// Off: nothing happens.
	if err := m.tick(ctx); err != nil {
		t.Fatal(err)
	}
	if list, _ := m.List(); len(list) != 0 {
		t.Fatalf("off schedule took %+v", list)
	}
	for _, bad := range []Schedule{{Enabled: true, EveryHours: 0, Keep: 1}, {Enabled: true, EveryHours: 1, Keep: 0}, {EveryHours: 721, Keep: 1}} {
		if m.SetSchedule(ctx, bad) == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if err := m.SetSchedule(ctx, Schedule{Enabled: true, EveryHours: 6, Keep: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(ctx, ManualPrefix); err != nil {
		t.Fatal(err)
	}
	scheduled := func() []string {
		list, _ := m.List()
		var out []string
		for _, b := range list {
			if b.Kind == "scheduled" {
				out = append(out, b.CreatedAt.Format("15h"))
			}
		}
		slices.Sort(out)
		return out
	}
	// Every minute for a day: one backup each 6 hours, keeping 2.
	for range 24 * 60 {
		if err := m.tick(ctx); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(time.Minute)
	}
	if got := scheduled(); !slices.Equal(got, []string{"12h", "18h"}) {
		t.Errorf("scheduled = %v", got)
	}
	// Manual backups are not pruned.
	n := 0
	list, _ := m.List()
	for _, b := range list {
		if b.Kind == "manual" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d manual backups", n)
	}
}
