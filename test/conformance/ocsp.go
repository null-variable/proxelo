package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/ocsp"
)

// ocspDir is the running case's www/ocsp: DER responses named by the
// certificate serial in lowercase hex, as "1003.der".
var ocspDir atomic.Value

// startOCSP serves OCSP GET requests from ocspDir; a serial without a file
// gets 404.
func startOCSP(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The request is the last path segment, base64, escaped or not.
		raw := r.URL.EscapedPath()
		seg, err := url.PathUnescape(path.Base(raw))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seg))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req, err := ocsp.ParseRequest(der)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		dir, _ := ocspDir.Load().(string)
		b, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%x.der", req.SerialNumber)))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(b)
	}))
	return ln, nil
}
