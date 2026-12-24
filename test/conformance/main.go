// Command conformance sends the same requests to nginx and to proxelo-proxy
// configured alike, and compares status, response headers, body and the
// request each forwards upstream.
//
// A case is a directory under cases/ with nginx.conf (the server blocks, put
// inside an http block), proxelo.json (the same configuration as Proxelo
// resources), case.yaml (requests and the directives they exercise) and
// optionally a www/ tree served as static files. With -import the proxy
// serves the importer's conversion of nginx.conf instead of proxelo.json.
//
//	go run ./test/conformance -proxy ../proxelo-proxy/target/release/proxelo-proxy
//
// nginx runs in Docker on the host network; the proxy runs on the host. The
// report goes to stdout (and -report), including directive coverage.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	"github.com/null-variable/proxelo/internal/compile"
	"github.com/null-variable/proxelo/internal/importer/nginx"
	"github.com/null-variable/proxelo/internal/model"
	"github.com/null-variable/proxelo/test/conformance/coverage"
)

// nginxImage is the reference nginx. Its version must match directives.yaml.
const nginxImage = "nginx:1.31.10"

// Ports on 127.0.0.1. nginx and the proxy listen on the same port in turn,
// so the Host header and absolute redirects are identical. The echo upstream
// listens on upstreamPorts consecutive ports from upstreamPort, so cases
// with several targets show which one took a request.
const (
	listenPort    = 18480
	upstreamPort  = 18481
	upstreamPorts = 4
	// The FastCGI echo, for fastcgi_pass cases.
	fastcgiPort = 18485
	// The echo over TLS, for upstream TLS cases.
	tlsEchoPort = 18486
	// The OCSP responder, answering from the case's www/ocsp.
	ocspPort = 18487
	// The DNS server (UDP) answering names under .test with 127.0.0.1.
	dnsPort = 18496
)

type config struct {
	proxyBin string
	casesDir string
	listFile string
	report   string
	only     string
	keep     bool
	// A local nginx binary to run instead of the container. It must be the
	// version in nginxImage, built with the modules the cases use.
	nginxBin string
	// Convert the case's nginx.conf with the importer instead of reading
	// proxelo.json.
	imported bool
}

func main() {
	var c config
	flag.StringVar(&c.proxyBin, "proxy", "", "proxelo-proxy binary")
	flag.StringVar(&c.casesDir, "cases", "test/conformance/cases", "case directory")
	flag.StringVar(&c.listFile, "directives", "test/conformance/directives.yaml", "directive list")
	flag.StringVar(&c.report, "report", "", "also write the Markdown report to this file")
	flag.StringVar(&c.only, "case", "", "run only this case")
	flag.BoolVar(&c.keep, "keep", false, "keep the work directory")
	flag.BoolVar(&c.imported, "import", false, "serve the importer's conversion of nginx.conf instead of proxelo.json")
	flag.StringVar(&c.nginxBin, "nginx", "", "run this nginx binary instead of the "+nginxImage+" container")
	flag.Parse()
	if c.proxyBin == "" {
		fmt.Fprintln(os.Stderr, "usage: conformance -proxy <proxelo-proxy> [-case name] [-report file]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	failed, err := run(ctx, c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "conformance:", err)
		os.Exit(1)
	}
	if failed {
		os.Exit(1)
	}
}

func run(ctx context.Context, c config) (bool, error) {
	raw, err := os.ReadFile(c.listFile)
	if err != nil {
		return false, err
	}
	list, err := coverage.Parse(raw)
	if err != nil {
		return false, err
	}
	if image := "nginx:" + list.Nginx; image != nginxImage {
		return false, fmt.Errorf("directives.yaml is from nginx %s but the reference image is %s", list.Nginx, nginxImage)
	}
	cases, err := loadCases(c.casesDir, list)
	if err != nil {
		return false, err
	}
	if c.only != "" {
		cases = slices.DeleteFunc(cases, func(k *Case) bool { return k.Name != c.only })
		if len(cases) == 0 {
			return false, fmt.Errorf("no case %q", c.only)
		}
	}

	work, err := os.MkdirTemp("", "proxelo-conformance-")
	if err != nil {
		return false, err
	}
	if c.keep {
		fmt.Fprintln(os.Stderr, "work directory:", work)
	} else {
		defer os.RemoveAll(work)
	}

	var addrs []string
	for i := range upstreamPorts {
		addrs = append(addrs, fmt.Sprintf("127.0.0.1:%d", upstreamPort+i))
	}
	up, err := startEcho(addrs...)
	if err != nil {
		return false, err
	}
	defer up.Close()
	if err := up.listenTLS(fmt.Sprintf("127.0.0.1:%d", tlsEchoPort)); err != nil {
		return false, err
	}
	fcgiLn, err := startFastCGI(fmt.Sprintf("127.0.0.1:%d", fastcgiPort))
	if err != nil {
		return false, err
	}
	defer fcgiLn.Close()
	ocspLn, err := startOCSP(fmt.Sprintf("127.0.0.1:%d", ocspPort))
	if err != nil {
		return false, err
	}
	defer ocspLn.Close()
	dnsConn, err := startDNS(fmt.Sprintf("127.0.0.1:%d", dnsPort))
	if err != nil {
		return false, err
	}
	defer dnsConn.Close()
	ppLn, err := startPP()
	if err != nil {
		return false, err
	}
	defer ppLn.Close()
	mailLns, err := startMail(&mails)
	if err != nil {
		return false, err
	}
	defer func() {
		for _, l := range mailLns {
			l.Close()
		}
	}()

	var results []CaseResult
	for _, k := range cases {
		r, err := runCase(ctx, c, k, filepath.Join(work, k.Name), up)
		if err != nil {
			return false, fmt.Errorf("case %s: %w", k.Name, err)
		}
		results = append(results, r)
	}

	tested := map[string]bool{}
	for _, k := range cases {
		for _, d := range k.Directives {
			tested[d] = true
		}
	}
	rep := report(results, list, tested)
	fmt.Print(rep)
	if c.report != "" {
		if err := os.WriteFile(c.report, []byte(rep), 0o644); err != nil {
			return false, err
		}
	}
	return slices.ContainsFunc(results, func(r CaseResult) bool { return !r.Passed() }), nil
}

// Case is one directory under cases/.
type Case struct {
	Name string `yaml:"-"`
	Dir  string `yaml:"-"`
	// Directives exercised, as "module/name" or a bare HTTP directive name.
	Directives []string `yaml:"directives"`
	Requests   []Req    `yaml:"requests"`
	// Ignore lists response headers left out of the comparison for this case,
	// with the reason in a comment.
	Ignore []string `yaml:"ignore,omitempty"`
}

// Req is one request of a case.
type Req struct {
	Method  string            `yaml:"method,omitempty"`
	Target  string            `yaml:"target"`
	Headers map[string]string `yaml:"headers,omitempty"`
	Body    string            `yaml:"body,omitempty"`
	// Sent before the request on its connection, such as a PROXY protocol
	// line; "\r\n" in it is a line end.
	Preface string `yaml:"preface,omitempty"`
	// Speak TLS, sending this SNI name ("-" for none). The certificate is
	// not checked; the answer records the handshake error and the subject
	// and stapled OCSP status of the certificate.
	TLS string `yaml:"tls,omitempty"`
	// With TLS: the client certificate sent when the server asks, as
	// "<name>" for www/<name>.pem and www/<name>.key. The answer records
	// the CA names the server's request listed.
	ClientCert string `yaml:"clientCert,omitempty"`
	// Connect to this stream port instead, send the body, close the
	// sending side and read until the server closes. An HTTP answer is
	// compared as one; anything else byte for byte. With TLS the
	// certificate subject and the ALPN protocol chosen are compared too.
	Stream int `yaml:"stream,omitempty"`
	// ALPN protocols offered with TLS.
	ALPN []string `yaml:"alpn,omitempty"`
	// Send the request as HTTP/1.0 over a raw connection; the answer is
	// read until the server closes.
	HTTP10 bool `yaml:"http10,omitempty"`
	// Milliseconds to wait before sending, for work the server does in the
	// background such as fetching an OCSP response to staple.
	Wait int `yaml:"wait,omitempty"`
	// With tls: connect with openssl s_client to save a session, then send
	// the request on a connection to this port resuming it. The answer's
	// Cert is "reused=<bool>" and, with earlyData, " early=<status>".
	Resume int `yaml:"resume,omitempty"`
	// Send the request as TLS 1.3 early data when resuming.
	EarlyData bool `yaml:"earlyData,omitempty"`
	// Resume a TLS 1.2 session by ID, without tickets.
	TLS12 bool `yaml:"tls12,omitempty"`
	// With stream: keep the write side open and read until the server
	// closes or is quiet for a second (a CONNECT tunnel ends when the
	// client's side does, as nginx tunnel_pass).
	KeepOpen bool `yaml:"keepOpen,omitempty"`
	// With stream: a mail session, one client line each ("starttls"
	// upgrades the connection); see sendMail.
	Mail []string `yaml:"mail,omitempty"`
}

func (r Req) String() string {
	if r.Stream != 0 {
		return fmt.Sprintf("stream %d %q", r.Stream, r.Body)
	}
	if r.HTTP10 {
		return cmpOr(r.Method, "GET") + " " + r.Target + " HTTP/1.0"
	}
	return cmpOr(r.Method, "GET") + " " + r.Target
}

func loadCases(dir string, list coverage.List) ([]*Case, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []*Case
	// Absolute paths: they become Docker bind mounts.
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		k := &Case{Name: e.Name(), Dir: filepath.Join(dir, e.Name())}
		raw, err := os.ReadFile(filepath.Join(k.Dir, "case.yaml"))
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(k); err != nil {
			return nil, fmt.Errorf("%s/case.yaml: %w", k.Name, err)
		}
		if len(k.Requests) == 0 {
			return nil, fmt.Errorf("%s/case.yaml: no requests", k.Name)
		}
		for i, ref := range k.Directives {
			d, err := list.Lookup(ref)
			if err != nil {
				return nil, fmt.Errorf("%s/case.yaml: %w", k.Name, err)
			}
			k.Directives[i] = d.Key()
		}
		out = append(out, k)
	}
	return out, nil
}

// Response is what one server answered, normalized for comparison.
type Response struct {
	Status   int
	Headers  map[string]string
	BodyHash string
	BodyLen  int
	Body     string // first bytes, for the report
	Upstream *EchoRecord
	Err      string
	// The 1xx responses before the final one other than 100 Continue,
	// each as its status and sorted header lines.
	Interim []string
	// With Req.TLS: the certificate's subject and whether an OCSP response
	// was stapled.
	Cert   string
	Staple bool
	// The subjects of the CAs the server's certificate request named.
	CANames []string
	// With Req.Mail: the session's lines, then what the auth server and
	// the mail server got.
	Transcript []string `json:",omitempty"`
}

// CaseResult is a case's outcome.
type CaseResult struct {
	Case  *Case
	Diffs []RequestDiff
	Total int
}

func (r CaseResult) Passed() bool { return len(r.Diffs) == 0 }

// RequestDiff is a request whose answers differ.
type RequestDiff struct {
	Req   Req
	Lines []string
}

func runCase(ctx context.Context, c config, k *Case, work string, up *echo) (CaseResult, error) {
	if err := os.MkdirAll(work, 0o755); err != nil {
		return CaseResult{}, err
	}
	www := filepath.Join(k.Dir, "www")
	if _, err := os.Stat(www); err != nil {
		www = ""
	}
	ocspDir.Store(filepath.Join(www, "ocsp"))

	var ngx server
	var err error
	if c.nginxBin != "" {
		ngx, err = runLocalNginx(ctx, c.nginxBin, k, work, www)
	} else {
		ngx, err = runNginx(ctx, k, work, www)
	}
	if err != nil {
		return CaseResult{}, err
	}
	nginxAnswers := sendAll(ctx, k.Requests, up, www)
	ngx.stop()

	px, err := runProxy(ctx, c.proxyBin, k, work, www, c.imported)
	if err != nil {
		return CaseResult{}, err
	}
	proxyAnswers := sendAll(ctx, k.Requests, up, www)
	px.stop()

	res := CaseResult{Case: k, Total: len(k.Requests)}
	for i, req := range k.Requests {
		if lines := compare(nginxAnswers[i], proxyAnswers[i], k.Ignore); len(lines) > 0 {
			res.Diffs = append(res.Diffs, RequestDiff{Req: req, Lines: lines})
		}
	}
	return res, nil
}

type server interface{ stop() }

type nginxServer struct{ name string }

// stop removes the container and waits until its port is free: with Docker
// on a VM (macOS) the forwarded port can outlive the container briefly, and
// the proxy started next would not get it.
func (n nginxServer) stop() {
	exec.Command("docker", "rm", "-f", n.name).Run()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort))
	for range 100 {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			ln.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// nginxMain wraps a case's server blocks. Static files are served from
// /srv/www inside the container; the case's root directives point there.
const nginxMain = `load_module modules/ngx_http_image_filter_module.so;
load_module modules/ngx_http_geoip_module.so;
load_module modules/ngx_stream_geoip_module.so;
load_module modules/ngx_http_xslt_filter_module.so;
worker_processes 1;
error_log stderr warn;
pid /tmp/nginx.pid;
events {}
http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log off;
    sendfile on;
    server_tokens off;
    include /etc/nginx/case.conf;
}
stream {
    include /etc/nginx/stream.conf;
}
`

// streamConf is a case's stream-level configuration, from its optional
// stream.conf.
func streamConf(k *Case) ([]byte, error) {
	return optionalConf(k, "stream.conf")
}

// mailInclude is added to nginxMain for a case with a mail.conf: nginx
// refuses a mail block without servers.
const mailInclude = "mail {\n    include /etc/nginx/mail.conf;\n}\n"

func optionalConf(k *Case, name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(k.Dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// mainConf is nginxMain, with the mail block when the case has mail.conf.
func mainConf(mail []byte) string {
	if mail == nil {
		return nginxMain
	}
	return nginxMain + mailInclude
}

func runNginx(ctx context.Context, k *Case, work, www string) (server, error) {
	mail, err := optionalConf(k, "mail.conf")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(work, "nginx.conf"), []byte(mainConf(mail)), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(work, "mail.conf"), mail, 0o644); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(k.Dir, "nginx.conf")); err != nil {
		return nil, err
	}
	stream, err := streamConf(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(work, "stream.conf"), stream, 0o644); err != nil {
		return nil, err
	}
	name := "proxelo-conformance-nginx"
	exec.Command("docker", "rm", "-f", name).Run()
	args := []string{"run", "-d", "--name", name, "--network", "host",
		"-v", filepath.Join(work, "nginx.conf") + ":/etc/nginx/nginx.conf:ro",
		"-v", filepath.Join(k.Dir, "nginx.conf") + ":/etc/nginx/case.conf:ro",
		"-v", filepath.Join(work, "stream.conf") + ":/etc/nginx/stream.conf:ro",
		"-v", filepath.Join(work, "mail.conf") + ":/etc/nginx/mail.conf:ro"}
	if www != "" {
		args = append(args, "-v", www+":/srv/www:ro")
	}
	args = append(args, nginxImage, "nginx", "-g", "daemon off;")
	if out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("docker run nginx: %w: %s", err, out)
	}
	n := nginxServer{name}
	if err := waitListening(ctx, listenPort); err != nil {
		logs, _ := exec.Command("docker", "logs", "--tail", "20", name).CombinedOutput()
		n.stop()
		return nil, fmt.Errorf("nginx: %w: %s", err, logs)
	}
	return n, nil
}

// runLocalNginx runs a local nginx binary on the same configuration as the
// container: the case's /etc/nginx and /srv/www paths point into the work
// directory and the case's www/ tree.
func runLocalNginx(ctx context.Context, bin string, k *Case, work, www string) (server, error) {
	prefix, err := filepath.Abs(filepath.Join(work, "nginx"))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(prefix, "logs"), 0o755); err != nil {
		return nil, err
	}
	caseConf, err := os.ReadFile(filepath.Join(k.Dir, "nginx.conf"))
	if err != nil {
		return nil, err
	}
	mail, err := optionalConf(k, "mail.conf")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(prefix, "mail.conf"), mail, 0o644); err != nil {
		return nil, err
	}
	if www != "" {
		abs, err := filepath.Abs(www)
		if err != nil {
			return nil, err
		}
		caseConf = bytes.ReplaceAll(caseConf, []byte("/srv/www"), []byte(abs))
	}
	mime, err := filepath.Abs(filepath.Join(filepath.Dir(bin), "..", "conf", "mime.types"))
	if err != nil {
		return nil, err
	}
	main := strings.NewReplacer(
		"/etc/nginx/mime.types", mime,
		"/etc/nginx/case.conf", filepath.Join(prefix, "case.conf"),
		"/etc/nginx/stream.conf", filepath.Join(prefix, "stream.conf"),
		"/etc/nginx/mail.conf", filepath.Join(prefix, "mail.conf"),
		"pid /tmp/nginx.pid", "pid "+filepath.Join(prefix, "nginx.pid"),
	).Replace(mainConf(mail))
	if err := os.WriteFile(filepath.Join(prefix, "case.conf"), caseConf, 0o644); err != nil {
		return nil, err
	}
	stream, err := streamConf(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(prefix, "stream.conf"), stream, 0o644); err != nil {
		return nil, err
	}
	conf := filepath.Join(prefix, "nginx.conf")
	if err := os.WriteFile(conf, []byte(main), 0o644); err != nil {
		return nil, err
	}
	var log syncBuffer
	cmd := exec.CommandContext(ctx, bin, "-p", prefix, "-c", conf, "-g", "daemon off;")
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := proxyServer{cmd, &log}
	if err := waitListening(ctx, listenPort); err != nil {
		p.stop()
		return nil, fmt.Errorf("nginx: %w: %s", err, log.String())
	}
	return p, nil
}

type proxyServer struct {
	cmd *exec.Cmd
	log *syncBuffer
}

func (p proxyServer) stop() {
	p.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { p.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		p.cmd.Process.Kill()
		<-done
	}
}

// runProxy compiles the case's resources with the control plane compiler and
// serves them. "/srv/www" in roots is replaced with the case's www/ tree, the
// directory nginx sees at that path, and "/tmp" with a directory of this
// run: nginx's is its container's, and a cache kept from an earlier run
// would answer in this one.
func runProxy(ctx context.Context, bin string, k *Case, work, www string, imported bool) (server, error) {
	tmp, err := filepath.Abs(filepath.Join(work, "tmp"))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return nil, err
	}
	cfg, err := caseConfig(k, www, tmp, imported)
	if err != nil {
		return nil, err
	}
	snap, err := compile.Compile(cfg, 1)
	if err != nil {
		return nil, fmt.Errorf("proxelo.json: %w", err)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(snap)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(work, "snapshot.bin")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return nil, err
	}
	var log syncBuffer
	cmd := exec.CommandContext(ctx, bin, "serve", path, "--workers", "1", "--metrics", "off")
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := proxyServer{cmd, &log}
	if err := waitLog(ctx, &log, "serving revision"); err != nil {
		p.stop()
		return nil, fmt.Errorf("proxelo-proxy: %w: %s", err, log.String())
	}
	return p, nil
}

// waitLog waits for the proxy to report it is serving: a TCP probe could
// reach whatever still held the port.
func waitLog(ctx context.Context, log *syncBuffer, want string) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(log.String(), want) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return fmt.Errorf("no %q from the proxy", want)
}

// syncBuffer is a bytes.Buffer safe for the process's output goroutine and
// the reader.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitListening(ctx context.Context, port int) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("nothing listening on %s", addr)
}

func sendAll(ctx context.Context, reqs []Req, up *echo, www string) []Response {
	out := make([]Response, len(reqs))
	for i, r := range reqs {
		time.Sleep(time.Duration(r.Wait) * time.Millisecond)
		if r.HTTP10 {
			out[i] = sendStream(ctx, http10(r), up)
			continue
		}
		if r.Stream != 0 && r.Mail != nil {
			out[i] = sendMail(ctx, r, &mails)
			continue
		}
		if r.Stream != 0 {
			out[i] = sendStream(ctx, r, up)
			continue
		}
		if r.Resume != 0 {
			out[i] = sendResume(ctx, r)
			continue
		}
		if r.TLS != "" {
			out[i] = sendTLS(ctx, r, up, www)
			continue
		}
		out[i] = send(ctx, newClient(r.Preface), r, up)
	}
	return out
}

// newClient makes a client of one connection per request that writes
// preface on each connection first.
func newClient(preface string) *http.Client {
	t := &http.Transport{DisableKeepAlives: true, DisableCompression: true}
	if preface != "" {
		pre := strings.ReplaceAll(preface, `\r\n`, "\r\n")
		var d net.Dialer
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if _, err := io.WriteString(c, pre); err != nil {
				c.Close()
				return nil, err
			}
			return c, nil
		}
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		// Redirects are compared, not followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     t,
	}
}

// http10 is r as an HTTP/1.0 request to the HTTP listener, sent raw.
func http10(r Req) Req {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.0\r\n", cmpOr(r.Method, "GET"), r.Target)
	keys := slices.Sorted(maps.Keys(r.Headers))
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\r\n", k, r.Headers[k])
	}
	if r.Body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(r.Body))
	}
	b.WriteString("\r\n" + r.Body)
	return Req{Stream: listenPort, Body: b.String()}
}

// sendStream sends r's body to a stream port; see Req.Stream.
func sendStream(ctx context.Context, r Req, up *echo) Response {
	up.reset()
	var d net.Dialer
	tcp, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", r.Stream))
	if err != nil {
		return Response{Err: err.Error()}
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(10 * time.Second))
	type halfCloser interface {
		net.Conn
		CloseWrite() error
	}
	var c halfCloser = tcp.(*net.TCPConn)
	var cert string
	if r.TLS != "" {
		cfg := &tls.Config{InsecureSkipVerify: true, NextProtos: r.ALPN}
		if r.TLS != "-" {
			cfg.ServerName = r.TLS
		}
		t := tls.Client(tcp, cfg)
		if err := t.HandshakeContext(ctx); err != nil {
			if _, alert, ok := strings.Cut(err.Error(), "remote error: "); ok {
				return Response{Err: "tls alert: " + alert}
			}
			return Response{Err: err.Error()}
		}
		st := t.ConnectionState()
		cert = st.PeerCertificates[0].Subject.String() + " alpn=" + st.NegotiatedProtocol
		c = t
	}
	if _, err := io.WriteString(c, strings.ReplaceAll(r.Body, `\r\n`, "\r\n")); err != nil {
		return Response{Err: err.Error()}
	}
	var raw []byte
	if r.KeepOpen {
		buf := make([]byte, 4096)
		for {
			c.SetReadDeadline(time.Now().Add(time.Second))
			n, err := c.Read(buf)
			raw = append(raw, buf[:n]...)
			if err != nil {
				break
			}
		}
	} else {
		c.CloseWrite()
		if raw, err = io.ReadAll(c); err != nil {
			return Response{Err: err.Error()}
		}
	}
	// An answer without a head (HTTP/0.9) may be an error page too.
	body := signed(raw)
	out := Response{Headers: map[string]string{}, Upstream: up.last(), Cert: cert}
	if resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil); err == nil {
		if b, err := io.ReadAll(resp.Body); err == nil {
			body = signed(b)
			if grew := len(body) - len(b); grew != 0 {
				if n, err := strconv.Atoi(resp.Header.Get("Content-Length")); err == nil {
					resp.Header.Set("Content-Length", strconv.Itoa(n+grew))
				}
			}
			// As in send: the decoded body is what must match.
			if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") && len(b) > 0 {
				zr, err := gzip.NewReader(bytes.NewReader(b))
				if err != nil {
					return Response{Err: "bad gzip body: " + err.Error()}
				}
				if body, err = io.ReadAll(zr); err != nil {
					return Response{Err: "bad gzip body: " + err.Error()}
				}
			}
			out.Status = resp.StatusCode
			for k, v := range resp.Header {
				out.Headers[strings.ToLower(k)] = strings.Join(v, ", ")
			}
		}
	}
	sum := sha256.Sum256(body)
	out.BodyHash, out.BodyLen, out.Body = hex.EncodeToString(sum[:8]), len(body), preview(body)
	return out
}

// signed is body with nginx's name in a generated error page replaced by
// proxelo's, the only expected difference in them.
func signed(body []byte) []byte {
	return bytes.Replace(body, []byte("<hr><center>nginx</center>"), []byte("<hr><center>proxelo</center>"), 1)
}

// sendTLS sends r over TLS, recording the handshake: its error (only the
// TLS alert, which is what servers have in common) or the certificate and
// staple.
func sendTLS(ctx context.Context, r Req, up *echo, www string) Response {
	var state tls.ConnectionState
	var caNames []string
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			state = cs
			return nil
		},
	}
	if r.ClientCert != "" {
		pair, err := tls.LoadX509KeyPair(filepath.Join(www, r.ClientCert+".pem"), filepath.Join(www, r.ClientCert+".key"))
		if err != nil {
			return Response{Err: err.Error()}
		}
		cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			for _, der := range cri.AcceptableCAs {
				var name pkix.RDNSequence
				if _, err := asn1.Unmarshal(der, &name); err == nil {
					var n pkix.Name
					n.FillFromRDNSequence(&name)
					caNames = append(caNames, n.String())
				}
			}
			return &pair, nil
		}
	}
	if r.TLS != "-" {
		cfg.ServerName = r.TLS
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: cfg},
	}
	out := send(ctx, client, r, up, "https")
	if out.Err != "" {
		if _, alert, ok := strings.Cut(out.Err, "remote error: "); ok {
			out.Err = "tls alert: " + alert
		}
		return out
	}
	if len(state.PeerCertificates) > 0 {
		out.Cert = state.PeerCertificates[0].Subject.String()
	}
	out.Staple = len(state.OCSPResponse) > 0
	out.CANames = caNames
	return out
}

func send(ctx context.Context, client *http.Client, r Req, up *echo, scheme ...string) Response {
	url := fmt.Sprintf("%s://127.0.0.1:%d%s", cmpOr(strings.Join(scheme, ""), "http"), listenPort, r.Target)
	req, err := http.NewRequestWithContext(ctx, cmpOr(r.Method, http.MethodGet), url, strings.NewReader(r.Body))
	if err != nil {
		return Response{Err: err.Error()}
	}
	// The target is sent as written, without Go's path cleaning.
	req.URL.Opaque = strings.SplitN(r.Target, "?", 2)[0]
	for k, v := range r.Headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	var interim []string
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			if code != http.StatusContinue {
				var lines []string
				for k, v := range h {
					lines = append(lines, strings.ToLower(k)+": "+strings.Join(v, ", "))
				}
				slices.Sort(lines)
				interim = append(interim, fmt.Sprintf("%d %s", code, strings.Join(lines, "; ")))
			}
			return nil
		},
	}))
	up.reset()
	resp, err := client.Do(req)
	if err != nil {
		return Response{Err: err.Error()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return Response{Err: err.Error()}
	}
	// Encoders differ in the bytes they produce for the same input; the
	// decoded body is what must match.
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") && len(body) > 0 {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return Response{Err: "bad gzip body: " + err.Error()}
		}
		body, err = io.ReadAll(zr)
		if err != nil {
			return Response{Err: "bad gzip body: " + err.Error()}
		}
	}
	normalized := signed(body)
	// Multipart boundaries are counters local to each server.
	if b, ok := strings.CutPrefix(resp.Header.Get("Content-Type"), "multipart/byteranges; boundary="); ok {
		normalized = bytes.ReplaceAll(normalized, []byte(b), []byte("BOUNDARY"))
		resp.Header.Set("Content-Type", "multipart/byteranges; boundary=BOUNDARY")
	}
	grew := len(normalized) - len(body)
	body = normalized
	sum := sha256.Sum256(body)
	out := Response{
		Status:   resp.StatusCode,
		Headers:  map[string]string{},
		BodyHash: hex.EncodeToString(sum[:8]),
		BodyLen:  len(body),
		Body:     preview(body),
		Upstream: up.last(),
		Interim:  interim,
	}
	for k, v := range resp.Header {
		out.Headers[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	// The framing and trailer fields, which net/http keeps apart; the
	// trailers are read with the body.
	if len(resp.TransferEncoding) > 0 {
		out.Headers["transfer-encoding"] = strings.Join(resp.TransferEncoding, ", ")
	}
	for k, v := range resp.Trailer {
		out.Headers["trailer:"+strings.ToLower(k)] = strings.Join(v, ", ")
	}
	if n, err := strconv.Atoi(out.Headers["content-length"]); err == nil && grew != 0 {
		out.Headers["content-length"] = strconv.Itoa(n + grew)
	}
	return out
}

// volatile headers differ between any two servers or runs.
var volatile = map[string]bool{"date": true, "server": true}

// clockSlack is how far apart two servers answering the same request may
// set times taken from their clocks (expires).
const clockSlack = 2

// clockClose reports whether Expires dates or Cache-Control max-age values
// differ only by when each server answered.
func clockClose(name, a, b string) bool {
	switch name {
	case "expires":
		ta, ea := http.ParseTime(a)
		tb, eb := http.ParseTime(b)
		return ea == nil && eb == nil && max(ta.Sub(tb), tb.Sub(ta)) <= clockSlack*time.Second
	case "cache-control":
		na, ea := strconv.ParseInt(strings.TrimPrefix(a, "max-age="), 10, 64)
		nb, eb := strconv.ParseInt(strings.TrimPrefix(b, "max-age="), 10, 64)
		return strings.HasPrefix(a, "max-age=") && strings.HasPrefix(b, "max-age=") && ea == nil && eb == nil &&
			max(na-nb, nb-na) <= clockSlack
	}
	return false
}

func compare(n, p Response, ignore []string) []string {
	var d []string
	if n.Err != "" || p.Err != "" {
		if n.Err != p.Err {
			d = append(d, fmt.Sprintf("error: nginx %q, proxelo %q", n.Err, p.Err))
		}
		return d
	}
	if n.Status != p.Status {
		d = append(d, fmt.Sprintf("status: nginx %d, proxelo %d", n.Status, p.Status))
	}
	if !slices.Equal(n.Interim, p.Interim) {
		d = append(d, fmt.Sprintf("interim: nginx %q, proxelo %q", n.Interim, p.Interim))
	}
	if n.Cert != p.Cert {
		d = append(d, fmt.Sprintf("certificate: nginx %q, proxelo %q", n.Cert, p.Cert))
	}
	if n.Staple != p.Staple {
		d = append(d, fmt.Sprintf("stapled: nginx %t, proxelo %t", n.Staple, p.Staple))
	}
	if !slices.Equal(n.CANames, p.CANames) {
		d = append(d, fmt.Sprintf("requested CAs: nginx %q, proxelo %q", n.CANames, p.CANames))
	}
	skip := map[string]bool{}
	for _, h := range ignore {
		skip[strings.ToLower(h)] = true
	}
	for _, k := range unionKeys(n.Headers, p.Headers) {
		if volatile[k] || skip[k] {
			continue
		}
		nv, nok := n.Headers[k]
		pv, pok := p.Headers[k]
		switch {
		case !pok:
			d = append(d, fmt.Sprintf("header %s: nginx %q, proxelo absent", k, nv))
		case !nok:
			d = append(d, fmt.Sprintf("header %s: nginx absent, proxelo %q", k, pv))
		case nv != pv && !clockClose(k, nv, pv):
			d = append(d, fmt.Sprintf("header %s: nginx %q, proxelo %q", k, nv, pv))
		}
	}
	if n.BodyHash != p.BodyHash {
		d = append(d, fmt.Sprintf("body: nginx %d bytes %q, proxelo %d bytes %q", n.BodyLen, n.Body, p.BodyLen, p.Body))
	}
	d = append(d, transcriptDiff(n.Transcript, p.Transcript)...)
	switch {
	case n.Upstream == nil && p.Upstream != nil:
		d = append(d, "upstream: nginx did not proxy, proxelo did: "+p.Upstream.String())
	case n.Upstream != nil && p.Upstream == nil:
		d = append(d, "upstream: nginx proxied, proxelo did not: "+n.Upstream.String())
	case n.Upstream != nil:
		d = append(d, n.Upstream.diff(p.Upstream)...)
	}
	return d
}

func unionKeys(a, b map[string]string) []string {
	var keys []string
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

func preview(b []byte) string {
	if len(b) > 60 {
		b = b[:60]
	}
	return string(b)
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// caseConfig reads the case's proxelo.json, or with imported converts its
// nginx.conf inside the harness's http block. Paths under /srv/www point at
// www, and those under /tmp at tmp.
func caseConfig(k *Case, www, tmp string, imported bool) (model.Config, error) {
	abs := ""
	if www != "" {
		var err error
		if abs, err = filepath.Abs(www); err != nil {
			return model.Config{}, err
		}
	}
	if imported {
		conf, err := os.ReadFile(filepath.Join(k.Dir, "nginx.conf"))
		if err != nil {
			return model.Config{}, err
		}
		stream, err := streamConf(k)
		if err != nil {
			return model.Config{}, err
		}
		mail, err := optionalConf(k, "mail.conf")
		if err != nil {
			return model.Config{}, err
		}
		files := nginx.Files{
			"/etc/nginx/nginx.conf":  mainConf(mail),
			"/etc/nginx/case.conf":   string(conf),
			"/etc/nginx/stream.conf": string(stream),
			"/etc/nginx/mail.conf":   string(mail),
		}
		if www != "" {
			_ = filepath.WalkDir(www, func(p string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					if b, err := os.ReadFile(p); err == nil {
						rel, _ := filepath.Rel(www, p)
						files["/srv/www/"+filepath.ToSlash(rel)] = string(b)
					}
				}
				return nil
			})
		}
		tree, err := nginx.Parse(files, "/etc/nginx/nginx.conf")
		if err != nil {
			return model.Config{}, err
		}
		cfg, _ := nginx.Convert(tree, files)
		raw, err := json.Marshal(cfg)
		if err != nil {
			return model.Config{}, err
		}
		if abs != "" {
			raw = bytes.ReplaceAll(raw, []byte(`"/srv/www`), []byte(`"`+abs))
		}
		raw = bytes.ReplaceAll(raw, []byte(`"/tmp/`), []byte(`"`+tmp+"/"))
		var out model.Config
		err = json.Unmarshal(raw, &out)
		return out, err
	}
	raw, err := os.ReadFile(filepath.Join(k.Dir, "proxelo.json"))
	if err != nil {
		return model.Config{}, err
	}
	if abs != "" {
		raw = bytes.ReplaceAll(raw, []byte(`"/srv/www`), []byte(`"`+abs))
	}
	raw = bytes.ReplaceAll(raw, []byte(`"/tmp/`), []byte(`"`+tmp+"/"))
	var cfg model.Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return model.Config{}, fmt.Errorf("proxelo.json: %w", err)
	}
	// The harness's http block has server_tokens off; cases leave it out.
	for _, st := range cfg.Sites {
		if st.Spec.HTTP == nil {
			st.Spec.HTTP = &model.HTTPSettings{}
		}
		if st.Spec.HTTP.ServerTokens == "" {
			st.Spec.HTTP.ServerTokens = "off"
		}
	}
	return cfg, nil
}
