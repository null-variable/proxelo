package api

import (
	"errors"
	"io"
	"net/http"

	"github.com/null-variable/proxelo/internal/importer"
	"github.com/null-variable/proxelo/internal/importer/caddy"
	"github.com/null-variable/proxelo/internal/importer/nginx"
	"github.com/null-variable/proxelo/internal/model"
)

// maxImport bounds an import upload (an archive with certificates and
// lookup files is larger than a JSON body).
const maxImport = 16 << 20

// importNginx converts an nginx configuration (nginx -T output, or a tar,
// tar.gz or zip of the configuration directory).
func (a *api) importNginx(w http.ResponseWriter, r *http.Request) {
	a.importFrom(w, r, "nginx", func(raw []byte) (model.Config, importer.Report, string, int, error) {
		files, main, err := nginx.Load(raw)
		if err != nil {
			return model.Config{}, importer.Report{}, "", 0, badRequest("%v", err)
		}
		tree, err := nginx.Parse(files, main)
		if err != nil {
			return model.Config{}, importer.Report{}, "", 0, httpError{status: http.StatusUnprocessableEntity, msg: err.Error()}
		}
		cfg, report := nginx.Convert(tree, files)
		return cfg, report, main, len(files), nil
	})
}

// importCaddy converts a Caddyfile, or a tar, tar.gz or zip of the Caddy
// configuration directory; a .env next to the Caddyfile supplies
// {env.NAME} values such as a DNS token.
func (a *api) importCaddy(w http.ResponseWriter, r *http.Request) {
	a.importFrom(w, r, "caddy", func(raw []byte) (model.Config, importer.Report, string, int, error) {
		files, main, err := caddy.Load(raw)
		if err != nil {
			return model.Config{}, importer.Report{}, "", 0, badRequest("%v", err)
		}
		tree, err := caddy.Parse(main, files[main])
		if err != nil {
			return model.Config{}, importer.Report{}, "", 0, httpError{status: http.StatusUnprocessableEntity, msg: err.Error()}
		}
		cfg, report := caddy.Convert(tree, files, caddy.Env(files, main))
		return cfg, report, main, len(files), nil
	})
}

// importFrom reads the upload, converts it, and opens a new change set
// holding exactly the converted resources, returned with the conversion
// report. ?dryRun=true only converts.
func (a *api) importFrom(w http.ResponseWriter, r *http.Request, source string, convert func([]byte) (model.Config, importer.Report, string, int, error)) {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxImport))
	if err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			a.fail(w, httpError{status: http.StatusRequestEntityTooLarge, msg: "upload is larger than 16 MiB"})
			return
		}
		a.fail(w, badRequest("reading body: %v", err))
		return
	}
	cfg, report, main, nfiles, err := convert(raw)
	if err != nil {
		a.fail(w, err)
		return
	}
	if r.URL.Query().Get("dryRun") == "true" {
		writeJSON(w, http.StatusOK, map[string]any{"report": report, "resources": redactConfig(cfg)})
		return
	}
	msg := r.URL.Query().Get("message")
	if msg == "" {
		msg = "Import " + main
	}
	cs, err := a.st.CreateChangeSet(r.Context(), who(r).name(), msg)
	if err != nil {
		a.fail(w, err)
		return
	}
	if err := a.importConfig(r.Context(), cs.ID, cfg); err != nil {
		// The change set would hold nothing useful.
		_ = a.st.DeleteChangeSet(r.Context(), cs.ID)
		a.fail(w, err)
		return
	}
	if cs, err = a.st.ChangeSet(r.Context(), cs.ID); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "import."+source, cs.ID, map[string]any{"main": main, "files": nfiles, "counts": report.Counts})
	w.Header().Set("Location", "/api/v1/changesets/"+cs.ID)
	n := 0
	for _, k := range model.Kinds {
		n += len(cfg.Of(k))
	}
	writeJSON(w, http.StatusCreated, map[string]any{"changeSet": cs, "report": report, "resources": n})
}
