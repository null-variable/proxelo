package distrib

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Proxies on other hosts dial the node port over TLS and present a node
// token as "authorization: Bearer <id>.<secret>". The proxy checks the
// control plane's certificate against the SHA-256 fingerprint it was given
// with the token, so no CA is involved. Local proxies keep the Unix socket,
// where file permissions do the job.

// NodeAuth checks a node token and returns the node name it belongs to.
type NodeAuth func(ctx context.Context, id, secret string) (name string, err error)

// ErrBadNodeToken is what NodeAuth returns for an unknown or wrong token.
var ErrBadNodeToken = errors.New("invalid node token")

type nodeKey struct{}

// remoteNode is the node name a node token authenticated, if any.
func remoteNode(ctx context.Context) (string, bool) {
	name, ok := ctx.Value(nodeKey{}).(string)
	return name, ok
}

// NewRemoteServer returns a gRPC server with d registered that requires a
// node token on every stream and serves with cert.
func NewRemoteServer(d *Distributor, cert tls.Certificate, check NodeAuth) *grpc.Server {
	auth := func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
		md, _ := metadata.FromIncomingContext(ss.Context())
		bearer, ok := strings.CutPrefix(first(md.Get("authorization")), "Bearer ")
		id, secret, ok2 := strings.Cut(bearer, ".")
		if !ok || !ok2 {
			return status.Error(codes.Unauthenticated, "node token required")
		}
		name, err := check(ss.Context(), id, secret)
		if err != nil {
			if errors.Is(err, ErrBadNodeToken) {
				return status.Error(codes.Unauthenticated, err.Error())
			}
			return status.Error(codes.Internal, err.Error())
		}
		return h(srv, &nodeStream{ServerStream: ss, ctx: context.WithValue(ss.Context(), nodeKey{}, name)})
	}
	creds := credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	s := grpc.NewServer(grpc.Creds(creds), grpc.StreamInterceptor(auth))
	registerService(s, d)
	return s
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

type nodeStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *nodeStream) Context() context.Context { return s.ctx }

// CheckSecret compares a presented secret with a stored hash in constant
// time.
func CheckSecret(secret string, hash []byte) bool {
	h := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare(h[:], hash) == 1
}

// LoadOrCreateCert returns the node port certificate kept in dir as
// node.crt and node.key, creating a self-signed ECDSA P-256 one valid for
// ten years on first use.
func LoadOrCreateCert(dir string) (tls.Certificate, error) {
	crtPath, keyPath := filepath.Join(dir, "node.crt"), filepath.Join(dir, "node.key")
	if cert, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		return cert, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "proxelo control plane"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(crtPath, keyPath)
}

// Fingerprint is the lowercase hex SHA-256 of the certificate's leaf, which
// proxies pin with --control-fingerprint.
func Fingerprint(cert tls.Certificate) string {
	h := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(h[:])
}

// ListenTCP opens the node port.
func ListenTCP(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("node port %s: %w", addr, err)
	}
	return ln, nil
}
