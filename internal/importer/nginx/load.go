package nginx

import (
	"errors"

	"github.com/null-variable/proxelo/internal/importer"
)

// Load reads an upload: nginx -T output, or a tar (optionally gzipped) or
// zip archive of the configuration directory. In an archive the main file
// is the nginx.conf nearest the top; its paths are kept as in the archive,
// rooted at /, so an archive of /etc/nginx keeps include paths working
// when its entries are etc/nginx/...
func Load(raw []byte) (Files, string, error) {
	files, ok, err := importer.ReadArchive(raw)
	if !ok {
		return SplitDump(string(raw))
	}
	if err != nil {
		return nil, "", err
	}
	main := importer.MainFile(files, "nginx.conf")
	if main == "" {
		return nil, "", errors.New("the archive has no nginx.conf")
	}
	return files, main, nil
}
