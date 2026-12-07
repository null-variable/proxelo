package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The mail cases' auth_http server and mail server. Both log what they
// get, so a case compares what the proxy sent them too.
const (
	mailAuthPort    = 18497
	mailBackendPort = 18498
)

// mails is what the mail servers got since the last mail request.
var mails mailLog

// mailLog collects the auth requests and backend lines of one exchange.
type mailLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *mailLog) add(s string) {
	l.mu.Lock()
	l.lines = append(l.lines, s)
	l.mu.Unlock()
}

func (l *mailLog) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.lines
	l.lines = nil
	return out
}

// startMail starts both servers. The auth server refuses user "bad"
// (Auth-Wait 0) and "wait" (Auth-Wait 1), sends user "pass2" to the
// backend with password "other", and everyone else with theirs. The
// backend greets as the protocol in the auth request and accepts any
// login.
func startMail(log *mailLog) ([]net.Listener, error) {
	auth, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", mailAuthPort))
	if err != nil {
		return nil, err
	}
	be, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", mailBackendPort))
	if err != nil {
		auth.Close()
		return nil, err
	}
	var proto sync.Map // the last auth request's protocol, for the backend
	go accept(auth, func(c net.Conn) { mailAuth(c, log, &proto) })
	go accept(be, func(c net.Conn) {
		p, _ := proto.Load("p")
		s, _ := p.(string)
		mailBackend(c, s, log)
	})
	return []net.Listener{auth, be}, nil
}

func accept(l net.Listener, serve func(net.Conn)) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			serve(c)
		}()
	}
}

func mailAuth(c net.Conn, log *mailLog, proto *sync.Map) {
	r := bufio.NewReader(c)
	var req strings.Builder
	user := ""
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		req.WriteString(l)
		if v, ok := strings.CutPrefix(l, "Auth-User: "); ok {
			user = strings.TrimRight(v, "\r\n")
		}
		if v, ok := strings.CutPrefix(l, "Auth-Protocol: "); ok {
			proto.Store("p", strings.TrimRight(v, "\r\n"))
		}
		if l == "\r\n" {
			break
		}
	}
	log.add("auth " + req.String())
	var resp string
	switch user {
	case "bad":
		resp = "Auth-Status: Invalid login or password\r\nAuth-Wait: 0\r\n"
	case "wait":
		resp = "Auth-Status: Try again later\r\nAuth-Wait: 1\r\n"
	default:
		resp = fmt.Sprintf("Auth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: %d\r\n", mailBackendPort)
		if user == "pass2" {
			resp += "Auth-Pass: other\r\n"
		}
	}
	fmt.Fprintf(c, "HTTP/1.0 200 OK\r\n%s\r\n", resp)
}

// mailBackend greets, accepts each login line, then echoes lines back.
func mailBackend(c net.Conn, proto string, log *mailLog) {
	greetings := map[string]string{"pop3": "+OK backend\r\n", "imap": "* OK backend\r\n", "smtp": "220 backend\r\n"}
	fmt.Fprint(c, greetings[proto])
	r := bufio.NewReader(c)
	tag, in := "", false
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		log.add("backend " + l)
		if in {
			fmt.Fprint(c, "echo "+l)
			continue
		}
		var reply string
		switch proto {
		case "pop3":
			in = strings.HasPrefix(l, "PASS")
			reply = "+OK\r\n"
		case "imap":
			if t, _, ok := strings.Cut(l, "LOGIN {"); ok {
				tag = t
				reply = "+ go\r\n"
			} else if strings.HasSuffix(l, "}\r\n") {
				reply = "+ go\r\n"
			} else {
				in = true
				reply = tag + "OK done\r\n"
			}
		default:
			switch {
			case strings.HasPrefix(l, "EHLO"):
				reply = "250-backend\r\n250 XCLIENT ADDR LOGIN NAME\r\n"
			case strings.HasPrefix(l, "XCLIENT"):
				reply = "220 again\r\n"
			case strings.HasPrefix(l, "AUTH PLAIN"), strings.HasPrefix(l, "RCPT"):
				in = true
				reply = "235 ok\r\n"
				if strings.HasPrefix(l, "RCPT") {
					reply = "250 rcpt\r\n"
				}
			default:
				reply = "250 ok\r\n"
			}
		}
		fmt.Fprint(c, reply)
	}
}

// sendMail runs r.Mail against r.Stream: it reads the greeting, then for
// each line sends it and reads what comes back until the server is quiet
// or closes. A "starttls" entry upgrades the connection. The transcript,
// then what the auth server and backend got, is the body.
func sendMail(ctx context.Context, r Req, log *mailLog) Response {
	log.take()
	var d net.Dialer
	tcp, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", r.Stream))
	if err != nil {
		return Response{Err: err.Error()}
	}
	var c net.Conn = tcp
	defer func() { c.Close() }()
	var out strings.Builder
	closed := false
	read := func() {
		buf := make([]byte, 4096)
		quiet := 300 * time.Millisecond
		for !closed {
			c.SetReadDeadline(time.Now().Add(quiet))
			n, err := c.Read(buf)
			out.Write(buf[:n])
			if err != nil {
				if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
					out.WriteString("<closed>\n")
					closed = true
				}
				return
			}
		}
	}
	read()
	for _, l := range r.Mail {
		if closed {
			break
		}
		if l == "starttls" {
			t := tlsClient(c)
			if err := t.HandshakeContext(ctx); err != nil {
				out.WriteString("<tls failed>\n")
				break
			}
			c = t
			out.WriteString("<tls>\n")
			continue
		}
		fmt.Fprintf(&out, "C: %s\n", l)
		if _, err := c.Write([]byte(l + "\r\n")); err != nil {
			break
		}
		read()
	}
	// The servers may still be writing their logs.
	time.Sleep(50 * time.Millisecond)
	for _, l := range log.take() {
		out.WriteString(l)
	}
	text := salt.ReplaceAllString(strings.ReplaceAll(out.String(), "\r\n", "\n"), "<salt@$1>")
	return Response{Headers: map[string]string{}, Transcript: strings.Split(text, "\n")}
}

// salt is an APOP/CRAM-MD5 challenge, random and timed in both servers.
var salt = regexp.MustCompile(`<[0-9]+\.[0-9]+@([^>]*)>`)

// tlsClient is STARTTLS's client side; the certificate is not checked.
func tlsClient(c net.Conn) *tls.Conn {
	return tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "example.com"})
}

// transcriptDiff is the lines where two mail transcripts differ.
func transcriptDiff(n, p []string) []string {
	var d []string
	for i := range max(len(n), len(p)) {
		nl, pl := "<none>", "<none>"
		if i < len(n) {
			nl = n[i]
		}
		if i < len(p) {
			pl = p[i]
		}
		if nl != pl {
			d = append(d, fmt.Sprintf("mail line %d: nginx %q, proxelo %q", i+1, nl, pl))
		}
	}
	return d
}
