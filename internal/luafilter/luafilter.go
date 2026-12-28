// Package luafilter holds the proxy-wasm plugin that runs scripts written
// for Envoy's Lua HTTP filter. Its source is in the module directory.
package luafilter

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"sync"
)

//go:generate sh -c "GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath -ldflags '-s -w' -o lua.wasm ./module && gzip -9 -n -f lua.wasm"

//go:embed lua.wasm.gz
var compressed []byte

// Module is the plugin's wasm module. Its configuration is the script.
var Module = sync.OnceValues(func() ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
})
