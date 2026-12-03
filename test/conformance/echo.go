package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"slices"
	"strings"
	"sync"
	"time"
)

// EchoRecord is the request an upstream received, as it arrived on the wire.
type EchoRecord struct {
	Method  string
	URI     string
	Proto   string
	Headers []string // "name: value", lowercase names, in arrival order
	Body    string
}

func (r *EchoRecord) String() string { return r.Method + " " + r.URI }

// header returns the first value of the lowercase header name.
func (r *EchoRecord) header(name string) (string, bool) {
	for _, h := range r.Headers {
		if n, v, _ := strings.Cut(h, ": "); n == name {
			return v, true
		}
	}
	return "", false
}

// upstreamVolatile headers depend on how the proxy reuses upstream
// connections, which the cases do not configure alike.
var upstreamVolatile = map[string]bool{"connection": true}

func (r *EchoRecord) diff(p *EchoRecord) []string {
	var d []string
	if r.Method != p.Method {
		d = append(d, fmt.Sprintf("upstream method: nginx %s, proxelo %s", r.Method, p.Method))
	}
	if r.URI != p.URI {
		d = append(d, fmt.Sprintf("upstream uri: nginx %s, proxelo %s", r.URI, p.URI))
	}
	nh, ph := r.headerSet(), p.headerSet()
	for _, h := range nh {
		if !slices.Contains(ph, h) {
			d = append(d, "upstream header only from nginx: "+h)
		}
	}
	for _, h := range ph {
		if !slices.Contains(nh, h) {
			d = append(d, "upstream header only from proxelo: "+h)
		}
	}
	if r.Body != p.Body {
		d = append(d, fmt.Sprintf("upstream body: nginx %q, proxelo %q", preview([]byte(r.Body)), preview([]byte(p.Body))))
	}
	return d
}

// headerSet is the headers without volatile ones, sorted: header order is
// not part of HTTP semantics.
func (r *EchoRecord) headerSet() []string {
	var out []string
	for _, h := range r.Headers {
		name, _, _ := strings.Cut(h, ":")
		if !upstreamVolatile[name] {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return out
}

// echo is the upstream of every case: it records each request and answers
// 200 with a fixed body that names the request and the port that took it,
// so a wrong URI or a different target choice also shows in the response.
// A request with X-Echo-Status gets that status instead, with a Basic
// challenge for 401, so cases can make the upstream refuse. X-Echo-Header
// adds response headers, "Name: value" lines joined with "|", so cases can
// check what the proxy does with Location or Set-Cookie. X-Echo-Trailer,
// in the same form, makes the body chunked and ends it with those trailer
// fields. X-Echo-Hint, in the same form, sends a 103 Early Hints with
// those fields before the response. A request for /__seen... is answered
// after a short wait, its recorded body replaced by the requests for
// /__bg... the echo got since the previous one, which are recorded nowhere
// else.
type echo struct {
	lns []net.Listener
	mu  sync.Mutex
	rec *EchoRecord
	// /__bg... request lines and bodies since the last /__seen request.
	seen []string
	done sync.WaitGroup
}

// startEcho listens on every address in addrs.
func startEcho(addrs ...string) (*echo, error) {
	e := &echo{}
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			e.Close()
			return nil, err
		}
		e.add(ln)
	}
	return e, nil
}

func (e *echo) add(ln net.Listener) {
	e.lns = append(e.lns, ln)
	e.done.Add(1)
	go e.serve(ln)
}

// listenTLS adds a TLS listener at addr with a self-signed certificate for
// "upstream.test" (tlsEchoCA trusts it). Its answers end with what the
// handshake agreed on: SNI, version and ALPN.
func (e *echo) listenTLS(addr string) error {
	cert, err := tls.X509KeyPair([]byte(tlsEchoCert), []byte(tlsEchoKey))
	if err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// Whatever the client offers first, so cases see their ALPN list.
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			c := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
			if len(h.SupportedProtos) > 0 {
				c.NextProtos = h.SupportedProtos[:1]
			}
			return c, nil
		},
	})
	if err != nil {
		return err
	}
	e.add(ln)
	return nil
}

// handshake describes a TLS connection's agreed parameters, empty for a
// plain one.
func handshake(c net.Conn) string {
	tc, ok := c.(*tls.Conn)
	if !ok {
		return ""
	}
	st := tc.ConnectionState()
	sni := st.ServerName
	if sni == "" {
		sni = "-"
	}
	alpn := st.NegotiatedProtocol
	if alpn == "" {
		alpn = "-"
	}
	return fmt.Sprintf("tls sni=%s version=%s alpn=%s\n", sni, tls.VersionName(st.Version), alpn)
}

func (e *echo) Close() {
	for _, ln := range e.lns {
		ln.Close()
	}
	e.done.Wait()
}

func (e *echo) reset() {
	e.mu.Lock()
	e.rec = nil
	e.mu.Unlock()
}

// last is the request of the current exchange. It is stored before the
// response is written, so it is set once the client has the response.
func (e *echo) last() *EchoRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rec
}

func (e *echo) serve(ln net.Listener) {
	defer e.done.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go e.conn(c)
	}
}

// conn reads requests with a minimal parser rather than net/http, so the
// record is what came over the wire (header case aside) with nothing added
// or merged.
func (e *echo) conn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		c.SetReadDeadline(time.Now().Add(30 * time.Second))
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		parts := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
		if len(parts) != 3 {
			return
		}
		rec := &EchoRecord{Method: parts[0], URI: parts[1], Proto: parts[2]}
		length, chunked, closeConn := 0, false, parts[2] == "HTTP/1.0"
		for {
			h, err := br.ReadString('\n')
			if err != nil {
				return
			}
			h = strings.TrimRight(h, "\r\n")
			if h == "" {
				break
			}
			name, value, _ := strings.Cut(h, ":")
			name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
			rec.Headers = append(rec.Headers, name+": "+value)
			switch name {
			case "content-length":
				fmt.Sscan(value, &length)
			case "transfer-encoding":
				chunked = strings.EqualFold(value, "chunked")
			case "connection":
				closeConn = strings.EqualFold(value, "close")
			}
		}
		body, err := readBody(br, length, chunked)
		if err != nil {
			return
		}
		rec.Body = body
		e.mu.Lock()
		if strings.HasPrefix(rec.URI, "/__seen") {
			// What reached the echo before, a moment later: requests the
			// proxy makes after answering (post_action) show here.
			e.mu.Unlock()
			time.Sleep(300 * time.Millisecond)
			e.mu.Lock()
			rec.Body = strings.Join(e.seen, "\n")
			e.seen = nil
		}
		// A /__bg... request may be one the proxy makes on its own, which
		// can come before or after the client has its answer: only /__seen
		// shows it.
		if strings.HasPrefix(rec.URI, "/__bg") {
			e.seen = append(e.seen, rec.Method+" "+rec.URI+" "+rec.Body)
		} else {
			e.rec = rec
		}
		e.mu.Unlock()

		_, port, _ := net.SplitHostPort(c.LocalAddr().String())
		resp := "upstream " + port + " saw " + rec.Method + " " + rec.URI + "\n" + handshake(c)
		conn := "keep-alive"
		if closeConn {
			conn = "close"
		}
		status, extra := 200, ""
		if s, ok := rec.header("x-echo-status"); ok {
			fmt.Sscan(s, &status)
			if status == 401 {
				extra = "WWW-Authenticate: Basic realm=\"echo\"\r\n"
			}
		}
		if hs, ok := rec.header("x-echo-header"); ok {
			for _, h := range strings.Split(hs, "|") {
				extra += strings.TrimSpace(h) + "\r\n"
			}
		}
		if hs, ok := rec.header("x-echo-hint"); ok {
			hint := ""
			for _, h := range strings.Split(hs, "|") {
				hint += strings.TrimSpace(h) + "\r\n"
			}
			fmt.Fprintf(c, "HTTP/1.1 103 Early Hints\r\n%s\r\n", hint)
		}
		if ts, ok := rec.header("x-echo-trailer"); ok {
			// A chunked body ending with these trailer fields.
			trailer := ""
			for _, t := range strings.Split(ts, "|") {
				trailer += strings.TrimSpace(t) + "\r\n"
			}
			fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nX-Upstream: echo\r\n%sConnection: %s\r\n\r\n%x\r\n%s\r\n0\r\n%s\r\n",
				status, http.StatusText(status), extra, conn, len(resp), resp, trailer)
		} else {
			fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nX-Upstream: echo\r\n%sConnection: %s\r\n\r\n%s",
				status, http.StatusText(status), len(resp), extra, conn, resp)
		}
		if closeConn {
			return
		}
	}
}

func readBody(br *bufio.Reader, length int, chunked bool) (string, error) {
	if !chunked {
		b := make([]byte, length)
		_, err := io.ReadFull(br, b)
		return string(b), err
	}
	var out strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(line), "%x", &n); err != nil {
			return "", err
		}
		if n == 0 {
			for {
				t, err := br.ReadString('\n')
				if err != nil || t == "\r\n" {
					return out.String(), err
				}
			}
		}
		b := make([]byte, n+2)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		out.Write(b[:n])
	}
}

// startFastCGI serves FastCGI on addr: each request gets 200 with a body
// naming its method, script and body length, plus X-Powered-By and
// Cache-Control: max-age=60 for cases to hide or ignore. The request
// URI comes from REQUEST_URI. X-Echo-Status and
// X-Echo-Header work as for the HTTP echo.
func startFastCGI(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go fcgi.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h := w.Header()
		h.Set("Content-Type", "text/plain")
		h.Set("X-Powered-By", "fcgi-echo")
		h.Set("Cache-Control", "max-age=60")
		if hs := r.Header.Get("X-Echo-Header"); hs != "" {
			for _, x := range strings.Split(hs, "|") {
				if n, v, ok := strings.Cut(strings.TrimSpace(x), ":"); ok {
					h.Add(strings.TrimSpace(n), strings.TrimSpace(v))
				}
			}
		}
		status := 200
		if s := r.Header.Get("X-Echo-Status"); s != "" {
			fmt.Sscan(s, &status)
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, "fastcgi saw %s %s %d\n", r.Method, r.URL.RequestURI(), len(body))
	}))
	return ln, nil
}

// The TLS echo's self-signed certificate for upstream.test, which upstream
// TLS cases trust as their CA (www/upstream-ca.pem).
const tlsEchoCert = `-----BEGIN CERTIFICATE-----
MIIBgDCCASagAwIBAgIUOA9aJu7wTyPyI6B4QgPOYiwuFiAwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNdXBzdHJlYW0udGVzdDAgFw0yNjEyMDMwMTQzMzRaGA8yMTI2
MTEwOTAxNDMzNFowGDEWMBQGA1UEAwwNdXBzdHJlYW0udGVzdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABFSOiqnpCD8NFPFUMPGKuyPPPTQhgda7h7DlNNAy0wzu
bAtjkxGHl7j36+IF1/u0ughNJ3YD5gvSo56sPGuMoAajTDBKMB0GA1UdDgQWBBRR
9nxMbNrNPZznSAL59A6D8et0nTAPBgNVHRMBAf8EBTADAQH/MBgGA1UdEQQRMA+C
DXVwc3RyZWFtLnRlc3QwCgYIKoZIzj0EAwIDSAAwRQIgCk5Ay5cH1ubSL6I1XIwJ
V86XOz2XesT8cktFXSag7jcCIQCwEt9lUrJ3d+C5iqsbddPK4c+LzVQamMaXefDG
Opn3mQ==
-----END CERTIFICATE-----
`

const tlsEchoKey = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgyg7ng4PQUNoNlItp
ed6kxzGsNvnbbjlT7a+BapSON16hRANCAARUjoqp6Qg/DRTxVDDxirsjzz00IYHW
u4ew5TTQMtMM7mwLY5MRh5e49+viBdf7tLoITSd2A+YL0qOerDxrjKAG
-----END PRIVATE KEY-----
`
