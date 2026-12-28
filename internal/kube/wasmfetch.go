package kube

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	// maxWasmModule bounds a module, packed or not, as uploads are.
	maxWasmModule = 64 << 20
	// wasmLayer is the layer of an OCI artifact that is the module itself.
	wasmLayer types.MediaType = "application/vnd.module.wasm.content.layer.v1+wasm"
	// wasmFile is the module's name in the layer of an ordinary image.
	wasmFile = "plugin.wasm"
)

var wasmMagic = []byte("\x00asm")

// wasmFetcher downloads the modules WasmPlugins name.
type wasmFetcher struct {
	transport http.RoundTripper
}

func newWasmFetcher() *wasmFetcher {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: refuseLocal}).DialContext
	return &wasmFetcher{transport: t}
}

// metadataAddresses are cloud metadata services outside the link-local
// range.
var metadataAddresses = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("100.100.100.200")}

// refuseLocal keeps a URL in a WasmPlugin, or a redirect from it, off the
// control plane's own ports and cloud metadata services.
func refuseLocal(_, addr string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return err
	}
	ip := ap.Addr().Unmap().WithZone("")
	refused := ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast()
	for _, m := range metadataAddresses {
		refused = refused || ip == m
	}
	if refused {
		return fmt.Errorf("modules are not fetched from %s", ip)
	}
	return nil
}

// fetch downloads the module at rawURL, an http, https or oci URL; without
// a scheme it is an image. sum, when set, is the SHA-256 of the HTTP body
// or the image's digest. dockerConfig is the pull secret's content.
func (f *wasmFetcher) fetch(ctx context.Context, rawURL, sum string, dockerConfig []byte) ([]byte, error) {
	sum = strings.ToLower(strings.TrimPrefix(sum, "sha256:"))
	scheme, rest, ok := strings.Cut(rawURL, "://")
	if !ok {
		scheme, rest = "oci", rawURL
	}
	var b []byte
	var err error
	switch scheme {
	case "http", "https":
		b, err = f.http(ctx, rawURL, sum)
	case "oci":
		b, err = f.image(ctx, rest, sum, dockerConfig)
	default:
		return nil, fmt.Errorf("url: scheme %q is not supported", scheme)
	}
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(b, wasmMagic) {
		return nil, errors.New("not a WebAssembly binary module")
	}
	return b, nil
}

func checkSum(got, want string) error {
	if want != "" && got != want {
		return fmt.Errorf("sha256 is %s, not %s", got, want)
	}
	return nil
}

func (f *wasmFetcher) http(ctx context.Context, rawURL, sum string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Transport: f.transport}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %s", resp.Status)
	}
	b, err := readModule(resp.Body)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(b)
	if err := checkSum(hex.EncodeToString(got[:]), sum); err != nil {
		return nil, err
	}
	return unpack(b)
}

// readModule reads all of r, unless it is larger than a module may be.
func readModule(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxWasmModule+1))
	if err == nil && len(b) > maxWasmModule {
		err = fmt.Errorf("larger than %d MiB", maxWasmModule>>20)
	}
	return b, err
}

// unpack returns the module in b: b itself, or the first file of a tar
// archive, either gzipped or not.
func unpack(b []byte) ([]byte, error) {
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		if b, err = readModule(z); err != nil {
			return nil, err
		}
	}
	if len(b) > 262 && string(b[257:262]) == "ustar" {
		return fromTar(bytes.NewReader(b), func(string) bool { return true })
	}
	return b, nil
}

// fromTar returns the first regular file of r whose name match accepts.
func fromTar(r io.Reader, match func(name string) bool) ([]byte, error) {
	t := tar.NewReader(r)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil, errors.New("no module in the archive")
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg && match(h.Name) {
			return readModule(t)
		}
	}
}

func (f *wasmFetcher) image(ctx context.Context, image, sum string, dockerConfig []byte) ([]byte, error) {
	ref, err := name.ParseReference(image)
	if err != nil {
		return nil, err
	}
	auth, err := registryAuth(dockerConfig, ref.Context().RegistryStr())
	if err != nil {
		return nil, err
	}
	img, err := remote.Image(ref, remote.WithContext(ctx), remote.WithTransport(f.transport), remote.WithAuth(auth))
	if err != nil {
		return nil, err
	}
	digest, err := img.Digest()
	if err != nil {
		return nil, err
	}
	if err := checkSum(digest.Hex, sum); err != nil {
		return nil, err
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}
	if len(layers) == 0 {
		return nil, errors.New("the image has no layers")
	}
	for _, l := range layers {
		if mt, err := l.MediaType(); err != nil {
			return nil, err
		} else if mt == wasmLayer {
			// Compressed is the layer as stored, which is the module.
			return readLayer(l.Compressed)
		}
	}
	return layerFile(layers[len(layers)-1])
}

func readLayer(open func() (io.ReadCloser, error)) ([]byte, error) {
	r, err := open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return readModule(r)
}

// layerFile returns the module in the file system layer l.
func layerFile(l v1.Layer) ([]byte, error) {
	r, err := l.Uncompressed()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	// Files before the module count too, so that a small layer cannot
	// unpack without end.
	return fromTar(io.LimitReader(r, 2*maxWasmModule), func(name string) bool { return path.Base(name) == wasmFile })
}

// registryAuth is what a kubernetes.io/dockerconfigjson Secret has for
// registry; anonymous when it has nothing.
func registryAuth(dockerConfig []byte, registry string) (authn.Authenticator, error) {
	if len(dockerConfig) == 0 {
		return authn.Anonymous, nil
	}
	var c struct {
		Auths map[string]authn.AuthConfig `json:"auths"`
	}
	if err := json.Unmarshal(dockerConfig, &c); err != nil {
		// The error could quote the credentials.
		return nil, errors.New("imagePullSecret: .dockerconfigjson cannot be read")
	}
	for key, a := range c.Auths {
		if registryHost(key) == registryHost(registry) {
			return authn.FromConfig(a), nil
		}
	}
	return authn.Anonymous, nil
}

// registryHost is the host a key of a Docker configuration is for.
func registryHost(key string) string {
	if u, err := url.Parse(key); err == nil && u.Host != "" {
		key = u.Host
	}
	host, _, _ := strings.Cut(key, "/")
	if host == "docker.io" || host == "registry-1.docker.io" {
		return name.DefaultRegistry
	}
	return host
}
