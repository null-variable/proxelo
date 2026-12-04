package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// sendResume makes two TLS connections with openssl s_client, which unlike
// crypto/tls resumes sessions by ID and sends early data: the first to the
// listen port saves a session, the second to r.Resume resumes it and sends
// the request, as early data with r.EarlyData.
func sendResume(ctx context.Context, r Req) Response {
	dir, err := os.MkdirTemp("", "resume")
	if err != nil {
		return Response{Err: err.Error()}
	}
	defer os.RemoveAll(dir)
	sess := filepath.Join(dir, "sess.pem")
	req := filepath.Join(dir, "req")
	var head strings.Builder
	fmt.Fprintf(&head, "%s %s HTTP/1.1\r\n", cmpOr(r.Method, "GET"), r.Target)
	for k, v := range r.Headers {
		fmt.Fprintf(&head, "%s: %s\r\n", k, v)
	}
	head.WriteString("Connection: close\r\n\r\n")
	if err := os.WriteFile(req, []byte(head.String()), 0o644); err != nil {
		return Response{Err: err.Error()}
	}
	base := []string{"s_client", "-servername", r.TLS, "-ign_eof"}
	if r.TLS12 {
		base = append(base, "-tls1_2", "-no_ticket")
	} else {
		base = append(base, "-tls1_3")
	}
	run := func(port int, stdin []byte, extra ...string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		args := append(append(slicesClone(base), "-connect", fmt.Sprintf("127.0.0.1:%d", port)), extra...)
		cmd := exec.CommandContext(ctx, "openssl", args...)
		cmd.Stdin = bytes.NewReader(stdin)
		out, err := cmd.Output()
		return string(out), err
	}
	first := []byte("GET / HTTP/1.1\r\nHost: " + r.TLS + "\r\nConnection: close\r\n\r\n")
	if _, err := run(listenPort, first, "-sess_out", sess); err != nil {
		return Response{Err: "first connection: " + err.Error()}
	}
	var out string
	if r.EarlyData {
		out, err = run(r.Resume, nil, "-sess_in", sess, "-early_data", req)
	} else {
		out, err = run(r.Resume, []byte(head.String()), "-sess_in", sess)
	}
	if err != nil {
		return Response{Err: "resumed connection: " + err.Error()}
	}
	res := Response{Headers: map[string]string{}, Cert: fmt.Sprintf("reused=%v", strings.Contains(out, "\nReused, "))}
	if r.EarlyData {
		early := "none"
		switch {
		case strings.Contains(out, "Early data was accepted"):
			early = "accepted"
		case strings.Contains(out, "Early data was rejected"):
			early = "rejected"
		}
		res.Cert += " early=" + early
	}
	i := strings.Index(out, "HTTP/1.")
	if i < 0 {
		res.Err = "no response"
		return res
	}
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(out[i:])), nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()
	body := new(bytes.Buffer)
	body.ReadFrom(resp.Body)
	res.Status = resp.StatusCode
	res.Body = preview(body.Bytes())
	res.BodyLen = body.Len()
	return res
}

func slicesClone(s []string) []string { return append([]string(nil), s...) }
