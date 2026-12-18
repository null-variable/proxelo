package importer

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"io/fs"
	"slices"
	"testing"
)

// Links in an archive become copies of what they point to: a Debian
// sites-enabled symlink, a link to a directory, a link to a link, a hard
// link, and an absolute link into the archived directory. A dangling link
// is left out.
func TestArchiveLinks(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	file := func(name, body string) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	link := func(name, target string, typ byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Linkname: target, Typeflag: typ})
	}
	file("nginx/nginx.conf", "main")
	file("nginx/sites-available/a", "site a")
	file("nginx/snippets/ssl.conf", "ssl")
	link("nginx/sites-enabled/a", "../sites-available/a", tar.TypeSymlink)
	link("nginx/sites-enabled/b", "a", tar.TypeSymlink)
	link("nginx/common", "snippets", tar.TypeSymlink)
	link("nginx/hard", "nginx/nginx.conf", tar.TypeLink)
	link("nginx/abs", "/etc/nginx/snippets/ssl.conf", tar.TypeSymlink)
	link("nginx/gone", "/nowhere", tar.TypeSymlink)
	_ = tw.Close()
	files, ok, err := ReadArchive(buf.Bytes())
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	want := map[string]string{
		"/nginx/sites-enabled/a": "site a",
		"/nginx/sites-enabled/b": "site a",
		"/nginx/common/ssl.conf": "ssl",
		"/nginx/hard":            "main",
		"/nginx/abs":             "ssl",
	}
	for n, w := range want {
		if files[n] != w {
			t.Errorf("%s = %q, want %q", n, files[n], w)
		}
	}
	if _, ok := files["/nginx/gone"]; ok {
		t.Error("dangling link kept")
	}
}

// zip stores a symbolic link as an entry whose content is the target.
func TestZipSymlink(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("caddy/sites/a")
	_, _ = w.Write([]byte("a.test {\n}\n"))
	h := &zip.FileHeader{Name: "caddy/enabled"}
	h.SetMode(fs.ModeSymlink | 0o777)
	w, _ = zw.CreateHeader(h)
	_, _ = w.Write([]byte("sites"))
	_ = zw.Close()
	files, ok, err := ReadArchive(buf.Bytes())
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	if files["/caddy/enabled/a"] != "a.test {\n}\n" {
		t.Errorf("files = %v", files)
	}
}

func TestRebase(t *testing.T) {
	files := map[string]string{"/conf.d/a.conf": "", "/conf.d/b.conf": "", "/nginx.conf": ""}
	if got := Rebase(files, "/etc/nginx/conf.d/*.conf", "/"); !slices.Equal(got, []string{"/conf.d/a.conf", "/conf.d/b.conf"}) {
		t.Errorf("got %v", got)
	}
	if got := Rebase(files, "/etc/nginx/other/*.conf", "/"); got != nil {
		t.Errorf("got %v", got)
	}
}
