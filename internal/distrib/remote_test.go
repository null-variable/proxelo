package distrib

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	distribv1 "github.com/null-variable/proxelo-api/gen/go/proxelo/distrib/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// serveRemote starts d on a TCP node port that knows one token,
// node_1.secret for node "edge-1", and returns its address and certificate.
func serveRemote(t *testing.T, d *Distributor) (string, tls.Certificate) {
	t.Helper()
	cert, err := LoadOrCreateCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("secret"))
	check := func(_ context.Context, id, secret string) (string, error) {
		if id != "node_1" || !CheckSecret(secret, hash[:]) {
			return "", ErrBadNodeToken
		}
		return "edge-1", nil
	}
	ln, err := ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewRemoteServer(d, cert, check)
	go s.Serve(ln)
	t.Cleanup(s.Stop)
	return ln.Addr().String(), cert
}

// dialRemote opens a stream pinning the certificate fingerprint, as the
// proxy does, sends token and says Hello as node.
func dialRemote(t *testing.T, addr, fingerprint, token, node string) (*proxy, error) {
	t.Helper()
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			h := sha256.Sum256(raw[0])
			if hex.EncodeToString(h[:]) != fingerprint {
				return errors.New("fingerprint mismatch")
			}
			return nil
		},
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	stream, err := distribv1.NewDistributionServiceClient(conn).Sync(ctx)
	if err != nil {
		return nil, err
	}
	p := &proxy{t: t, stream: stream, cancel: cancel}
	// io.EOF: the server ended the stream already (a refused token); Recv
	// reports why.
	if err := stream.Send(&distribv1.SyncRequest{Kind: &distribv1.SyncRequest_Hello{Hello: &distribv1.Hello{NodeId: node, ProxyVersion: "test"}}}); err != nil && err != io.EOF {
		return nil, err
	}
	return p, nil
}

func TestRemoteNodeGetsSnapshots(t *testing.T) {
	d := New(slog.New(slog.DiscardHandler))
	if err := d.Publish(snap(t, 4)); err != nil {
		t.Fatal(err)
	}
	addr, cert := serveRemote(t, d)
	p, err := dialRemote(t, addr, Fingerprint(cert), "node_1.secret", "edge-1")
	if err != nil {
		t.Fatal(err)
	}
	if got := p.recv(); got != 4 {
		t.Fatalf("snapshot = %d, want 4", got)
	}
	p.ack(4, true, "")
	nodes := waitFor(t, d, func(n []NodeStatus) bool { return len(n) == 1 && n[0].ActiveRevision == 4 })
	if !nodes[0].Remote || nodes[0].NodeID != "edge-1" {
		t.Fatalf("node = %+v", nodes[0])
	}

	// Deleting the token ends the stream; the node is gone.
	d.Disconnect("edge-1")
	if _, err := p.stream.Recv(); status.Code(err) != codes.Aborted {
		t.Fatalf("after disconnect: %v, want Aborted", err)
	}
	waitFor(t, d, func(n []NodeStatus) bool { return len(n) == 0 })
}

func TestRemoteNodeRefused(t *testing.T) {
	d := New(slog.New(slog.DiscardHandler))
	if err := d.Publish(snap(t, 1)); err != nil {
		t.Fatal(err)
	}
	addr, cert := serveRemote(t, d)
	fp := Fingerprint(cert)
	for _, c := range []struct {
		name, token, node string
		want              codes.Code
	}{
		{"no token", "", "edge-1", codes.Unauthenticated},
		{"wrong secret", "node_1.other", "edge-1", codes.Unauthenticated},
		{"unknown id", "node_2.secret", "edge-1", codes.Unauthenticated},
		{"malformed", "secret", "edge-1", codes.Unauthenticated},
		// A token names its node; it cannot stand in for another one.
		{"other node", "node_1.secret", "edge-2", codes.PermissionDenied},
		{"other pool", "node_1.secret", "edge-2/a", codes.PermissionDenied},
		{"prefix only", "node_1.secret", "edge-10", codes.PermissionDenied},
	} {
		p, err := dialRemote(t, addr, fp, c.token, c.node)
		if err == nil {
			_, err = p.stream.Recv()
		}
		if status.Code(err) != c.want {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	if n := d.Nodes(); len(n) != 0 {
		t.Fatalf("nodes = %+v", n)
	}

	// A proxy pinning another fingerprint never completes the handshake.
	p, err := dialRemote(t, addr, "00", "node_1.secret", "edge-1")
	if err == nil {
		_, err = p.stream.Recv()
	}
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("wrong fingerprint: err = %v, want Unavailable", err)
	}
}

func TestNodeCertKeptAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreateCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(a) != Fingerprint(b) {
		t.Fatal("certificate changed across loads")
	}
	fi, err := os.Stat(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v", fi.Mode().Perm())
	}
}

func TestInPool(t *testing.T) {
	for _, c := range []struct {
		id, name string
		want     bool
	}{
		{"edge", "edge", true},
		{"edge/abc", "edge", true},
		{"edge/", "edge", false},
		{"edge-2", "edge", false},
		{"edgex/abc", "edge", false},
		{"other/edge", "edge", false},
	} {
		if got := InPool(c.id, c.name); got != c.want {
			t.Errorf("InPool(%q, %q) = %v", c.id, c.name, got)
		}
	}
	if PoolOf("edge/abc") != "edge" || PoolOf("edge") != "edge" {
		t.Error("PoolOf")
	}
}

// Members of a node's pool share its token; deleting the token drops all.
func TestPoolMembersShareToken(t *testing.T) {
	d := New(slog.New(slog.DiscardHandler))
	if err := d.Publish(snap(t, 4)); err != nil {
		t.Fatal(err)
	}
	addr, cert := serveRemote(t, d)
	var ps []*proxy
	for _, id := range []string{"edge-1/a", "edge-1/b"} {
		p, err := dialRemote(t, addr, Fingerprint(cert), "node_1.secret", id)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.recv(); got != 4 {
			t.Fatalf("%s: snapshot %d", id, got)
		}
		ps = append(ps, p)
	}
	waitFor(t, d, func(n []NodeStatus) bool { return len(n) == 2 })
	d.Disconnect("edge-1")
	for _, p := range ps {
		if _, err := p.stream.Recv(); err == nil {
			t.Fatal("still connected after the token was deleted")
		}
	}
	waitFor(t, d, func(n []NodeStatus) bool { return len(n) == 0 })
}
