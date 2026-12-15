package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Name prefixes of the backups the Manager keeps; AutoPrefix is the third.
const (
	ManualPrefix    = "manual-"
	ScheduledPrefix = "scheduled-"
)

// nameRE matches the names of backups in the backups directory.
var nameRE = regexp.MustCompile(`^(auto|manual|scheduled)-[A-Za-z0-9._-]+\.tar\.gz$`)

// Info describes one backup file.
type Info struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"` // auto, manual or scheduled
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"createdAt"`
}

// Schedule is when backups are taken on their own.
type Schedule struct {
	Enabled bool `json:"enabled"`
	// Hours between backups, 1 to 720.
	EveryHours int `json:"everyHours"`
	// How many scheduled backups are kept, 1 to 365; older ones are deleted.
	Keep int `json:"keep"`
}

// DefaultSchedule is the schedule until one is saved: off, daily, a week.
var DefaultSchedule = Schedule{EveryHours: 24, Keep: 7}

// Validate checks the ranges.
func (s Schedule) Validate() error {
	if s.EveryHours < 1 || s.EveryHours > 720 {
		return fmt.Errorf("everyHours must be 1 to 720")
	}
	if s.Keep < 1 || s.Keep > 365 {
		return fmt.Errorf("keep must be 1 to 365")
	}
	return nil
}

// ErrNotFound is returned for a backup name that does not exist or is not
// a backup.
var ErrNotFound = errors.New("no such backup")

// Manager takes, lists and deletes backups of a control directory in a
// backups directory, and takes scheduled ones.
type Manager struct {
	dir, backups string
	log          *slog.Logger
	// Loads and saves the schedule, in the database.
	load func(ctx context.Context) ([]byte, error)
	save func(ctx context.Context, b []byte) error

	mu   sync.Mutex // one backup at a time
	wake chan struct{}
	now  func() time.Time
}

// NewManager manages backups of control directory dir in backups. load
// returns the saved schedule or nil when none is.
func NewManager(dir, backups string, load func(context.Context) ([]byte, error), save func(context.Context, []byte) error, log *slog.Logger) *Manager {
	return &Manager{dir: dir, backups: backups, load: load, save: save, log: log.With("component", "backup"), wake: make(chan struct{}, 1), now: time.Now}
}

// Schedule returns the saved schedule, or DefaultSchedule.
func (m *Manager) Schedule(ctx context.Context) (Schedule, error) {
	b, err := m.load(ctx)
	if err != nil || b == nil {
		return DefaultSchedule, err
	}
	s := DefaultSchedule
	if err := json.Unmarshal(b, &s); err != nil {
		return DefaultSchedule, err
	}
	return s, nil
}

// SetSchedule saves s and lets the scheduler look at it now.
func (m *Manager) SetSchedule(ctx context.Context, s Schedule) error {
	if err := s.Validate(); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	if err := m.save(ctx, b); err != nil {
		return err
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
	return nil
}

// List returns the backups, newest first.
func (m *Manager) List() ([]Info, error) {
	entries, err := os.ReadDir(m.backups)
	if errors.Is(err, os.ErrNotExist) {
		return []Info{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Info{}
	for _, e := range entries {
		if !e.Type().IsRegular() || !nameRE.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		kind, rest, _ := strings.Cut(e.Name(), "-")
		out = append(out, Info{Name: e.Name(), Kind: kind, Size: fi.Size(), CreatedAt: nameTime(rest, fi.ModTime())})
	}
	slices.SortFunc(out, func(a, b Info) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return out, nil
}

// Create takes a backup with prefix (ManualPrefix or ScheduledPrefix).
func (m *Manager) Create(ctx context.Context, prefix string) (Info, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := os.MkdirAll(m.backups, 0o700); err != nil {
		return Info{}, err
	}
	now := m.now().UTC()
	name := prefix + now.Format(nameLayout) + ".tar.gz"
	path := filepath.Join(m.backups, name)
	if err := writeFile(ctx, m.dir, path); err != nil {
		return Info{}, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return Info{}, err
	}
	return Info{Name: name, Kind: strings.TrimSuffix(prefix, "-"), Size: fi.Size(), CreatedAt: now.Truncate(time.Millisecond)}, nil
}

// nameTime is the time a backup name starts with (after its kind), or the
// file's modification time.
func nameTime(rest string, mod time.Time) time.Time {
	for _, layout := range []string{nameLayout, "20060102T150405Z"} {
		if len(rest) >= len(layout) {
			if t, err := time.Parse(layout, rest[:len(layout)]); err == nil {
				return t
			}
		}
	}
	return mod.UTC()
}

const nameLayout = "20060102T150405.000Z"

// Path is the file of backup name, for download.
func (m *Manager) Path(name string) (string, error) {
	if !nameRE.MatchString(name) {
		return "", ErrNotFound
	}
	p := filepath.Join(m.backups, name)
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		return "", ErrNotFound
	}
	return p, nil
}

// Delete removes backup name.
func (m *Manager) Delete(name string) error {
	p, err := m.Path(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// Run takes scheduled backups until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := m.tick(ctx); err != nil && ctx.Err() == nil {
			m.log.Error("scheduled backup", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.wake:
		}
	}
}

// tick takes a scheduled backup when the last one is older than the
// schedule's interval, then keeps the newest Keep of them.
func (m *Manager) tick(ctx context.Context) error {
	s, err := m.Schedule(ctx)
	if err != nil || !s.Enabled {
		return err
	}
	list, err := m.List()
	if err != nil {
		return err
	}
	var last time.Time
	for _, b := range list {
		if b.Kind == "scheduled" && b.CreatedAt.After(last) {
			last = b.CreatedAt
		}
	}
	if m.now().Sub(last) >= time.Duration(s.EveryHours)*time.Hour {
		b, err := m.Create(ctx, ScheduledPrefix)
		if err != nil {
			return err
		}
		m.log.Info("scheduled backup", "name", b.Name, "size", b.Size)
	}
	return m.pruneScheduled(s.Keep)
}

func (m *Manager) pruneScheduled(keep int) error {
	list, err := m.List()
	if err != nil {
		return err
	}
	n := 0
	for _, b := range list {
		if b.Kind != "scheduled" {
			continue
		}
		if n++; n > keep {
			if err := os.Remove(filepath.Join(m.backups, b.Name)); err != nil {
				return err
			}
		}
	}
	return nil
}
