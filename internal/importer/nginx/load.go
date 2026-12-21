package nginx

import (
	"errors"
	"strings"

	"github.com/null-variable/proxelo/internal/importer"
)

// singleFile is where Load puts a configuration uploaded as one file.
const singleFile = "/etc/nginx/nginx.conf"

// Load reads an upload: nginx -T output, a single nginx.conf, or a tar
// (optionally gzipped) or zip archive of the configuration directory. A
// single file is taken as /etc/nginx/nginx.conf; the files it includes are
// missing, which the report shows. In an archive the main file is the
// nginx.conf nearest the top; its paths are kept as in the archive, rooted
// at /, so an archive of /etc/nginx keeps include paths working when its
// entries are etc/nginx/...
func Load(raw []byte) (Files, string, error) {
	files, ok, err := importer.ReadArchive(raw)
	if !ok {
		if !strings.Contains(string(raw), "# configuration file ") {
			return Files{singleFile: string(raw)}, singleFile, nil
		}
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
