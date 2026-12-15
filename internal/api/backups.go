package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"

	"github.com/null-variable/proxelo/internal/backup"
)

// Backups are the control plane's own state, so only admins see them and
// only the owner changes when they are taken; restoring stays a CLI step
// with the control plane stopped.

func (a *api) backupsOn(w http.ResponseWriter) bool {
	if a.backups == nil {
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Error: "backups are not available"})
		return false
	}
	return true
}

func (a *api) listBackups(w http.ResponseWriter, r *http.Request) {
	if !a.backupsOn(w) {
		return
	}
	list, err := a.backups.List()
	if err != nil {
		a.fail(w, err)
		return
	}
	s, err := a.backups.Schedule(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list, "schedule": s})
}

func (a *api) createBackup(w http.ResponseWriter, r *http.Request) {
	if !a.backupsOn(w) {
		return
	}
	b, err := a.backups.Create(r.Context(), backup.ManualPrefix)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "backup.create", b.Name, map[string]any{"size": b.Size})
	writeJSON(w, http.StatusCreated, b)
}

func (a *api) downloadBackup(w http.ResponseWriter, r *http.Request) {
	if !a.backupsOn(w) {
		return
	}
	name := r.PathValue("name")
	p, err := a.backups.Path(name)
	if errors.Is(err, backup.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, errorBody{Error: err.Error()})
		return
	}
	f, err := os.Open(p)
	if err != nil {
		a.fail(w, err)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		a.fail(w, err)
		return
	}
	// The backup holds password hashes and private keys.
	a.audit(r, "backup.download", name, nil)
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="proxelo-`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "", fi.ModTime(), f)
}

func (a *api) deleteBackup(w http.ResponseWriter, r *http.Request) {
	if !a.backupsOn(w) {
		return
	}
	name := r.PathValue("name")
	if err := a.backups.Delete(name); errors.Is(err, backup.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, errorBody{Error: err.Error()})
		return
	} else if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "backup.delete", name, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) getBackupSchedule(w http.ResponseWriter, r *http.Request) {
	if !a.backupsOn(w) {
		return
	}
	s, err := a.backups.Schedule(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *api) putBackupSchedule(w http.ResponseWriter, r *http.Request) {
	if !a.backupsOn(w) {
		return
	}
	var s backup.Schedule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&s); err != nil {
		a.fail(w, badRequest("invalid JSON: %v", err))
		return
	}
	if err := s.Validate(); err != nil {
		a.fail(w, badRequest("%v", err))
		return
	}
	if err := a.backups.SetSchedule(r.Context(), s); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "backup.schedule", "", s)
	writeJSON(w, http.StatusOK, s)
}
