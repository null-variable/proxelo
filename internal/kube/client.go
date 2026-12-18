// Package kube is the Kubernetes controller: it reads Ingresses and
// Gateway API Gateways and HTTPRoutes of the classes it owns, turns them
// into resources, applies them as revisions and writes their status.
package kube

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const serviceAccount = "/var/run/secrets/kubernetes.io/serviceaccount"

// maxResponse bounds an API response.
const maxResponse = 64 << 20

// errNotFound is a 404: an object, or a whole API such as the Gateway API
// when its CRDs are not installed.
var errNotFound = errors.New("not found")

// Client talks to the Kubernetes API server.
type Client struct {
	base string
	http *http.Client
	// stream has no overall timeout, for watches the server ends.
	stream    *http.Client
	token     string
	tokenFile string
}

// InCluster returns a client with the pod's service account.
func InCluster() (*Client, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" {
		return nil, errors.New("not running in a Kubernetes cluster (KUBERNETES_SERVICE_HOST is unset)")
	}
	ca, err := os.ReadFile(serviceAccount + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("service account ca.crt has no certificates")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &Client{
		base:      "https://" + net.JoinHostPort(host, cmp.Or(port, "443")),
		http:      &http.Client{Timeout: 30 * time.Second, Transport: tr},
		stream:    &http.Client{Transport: tr},
		tokenFile: serviceAccount + "/token",
	}, nil
}

// NewClient returns a client for the API server at base with a bearer
// token, for tests and out-of-cluster use.
func NewClient(base, token string) *Client {
	return &Client{base: strings.TrimSuffix(base, "/"), http: &http.Client{Timeout: 30 * time.Second}, stream: &http.Client{}, token: token}
}

// Endpoint and Token are what EndpointSlice discovery of upstreams uses:
// empty in a cluster, where it takes the service account too.
func (c *Client) Endpoint() string {
	if c.tokenFile != "" {
		return ""
	}
	return c.base
}

func (c *Client) Token() string { return c.token }

func (c *Client) request(ctx context.Context, method, path, contentType string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	tok := c.token
	if c.tokenFile != "" {
		// Projected tokens rotate: read it each time.
		b, err := os.ReadFile(c.tokenFile)
		if err != nil {
			return nil, err
		}
		tok = strings.TrimSpace(string(b))
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

// apiError turns an error response into an error; 404 is errNotFound, 410
// errGone and 422 errInvalid.
func apiError(method, path string, resp *http.Response, raw []byte) error {
	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("%s %s: %w", method, path, errNotFound)
	case http.StatusGone:
		return fmt.Errorf("%s %s: %w", method, path, errGone)
	}
	var st struct {
		Message string `json:"message"`
	}
	json.Unmarshal(raw, &st)
	msg := cmp.Or(st.Message, strings.TrimSpace(string(raw)))
	if resp.StatusCode == http.StatusUnprocessableEntity {
		return fmt.Errorf("%s %s: %w: %s", method, path, errInvalid, msg)
	}
	return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, msg)
}

func (c *Client) do(ctx context.Context, method, path, contentType string, body []byte, v any) error {
	req, err := c.request(ctx, method, path, contentType, body)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return apiError(method, path, resp, raw)
	}
	if v == nil {
		return nil
	}
	return json.Unmarshal(raw, v)
}

// errGone is a 410: a watch's resourceVersion is too old.
var errGone = errors.New("gone")

// errInvalid is a 422: the API server refused the object, such as a
// Service asking for an IP address it cannot have.
var errInvalid = errors.New("invalid")

// watchEvent is one line of a watch stream.
type watchEvent struct {
	Type   string `json:"type"`
	Object struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		// For ERROR events.
		Code int `json:"code"`
	} `json:"object"`
}

// watch streams changes of the collection at path (which may carry a
// query) from resourceVersion rv ("" for now), calling changed for each
// and returning the last resourceVersion seen when the server ends the
// stream. A missing API is errNotFound; an expired rv is errGone.
func (c *Client) watch(ctx context.Context, path, rv string, changed func()) (string, error) {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	q := path + sep + "watch=1&allowWatchBookmarks=true&timeoutSeconds=300"
	if rv != "" {
		q += "&resourceVersion=" + rv
	}
	req, err := c.request(ctx, http.MethodGet, q, "", nil)
	if err != nil {
		return rv, err
	}
	resp, err := c.stream.Do(req)
	if err != nil {
		return rv, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return rv, apiError(http.MethodGet, path, resp, raw)
	}
	dec := json.NewDecoder(resp.Body)
	for {
		var ev watchEvent
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return rv, nil
			}
			return rv, err
		}
		switch ev.Type {
		case "ERROR":
			if ev.Object.Code == http.StatusGone {
				return "", fmt.Errorf("watch %s: %w", path, errGone)
			}
			return rv, fmt.Errorf("watch %s: error %d", path, ev.Object.Code)
		case "BOOKMARK":
		default:
			changed()
		}
		if v := ev.Object.Metadata.ResourceVersion; v != "" {
			rv = v
		}
	}
}

// get reads one object; a missing one is errNotFound.
func (c *Client) get(ctx context.Context, path string, v any) error {
	return c.do(ctx, http.MethodGet, path, "", nil, v)
}

// list reads the items of a collection; a missing API reads as empty.
func list[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var l struct {
		Items []T `json:"items"`
	}
	err := c.get(ctx, path, &l)
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	return l.Items, err
}

// patchStatus merges status into the status subresource at path.
func (c *Client) patchStatus(ctx context.Context, path string, status any) error {
	b, err := json.Marshal(map[string]any{"status": status})
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPatch, path+"/status", "application/merge-patch+json", b, nil)
}

// post creates an object in the collection at path.
func (c *Client) post(ctx context.Context, path string, obj any) error {
	b, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, "application/json", b, nil)
}

// fieldManager names the controller in server-side apply.
const fieldManager = "proxelo"

// apply creates or updates the object at path (its own URL) with
// server-side apply, taking over fields others set.
func (c *Client) apply(ctx context.Context, path string, obj any) error {
	b, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPatch, path+"?fieldManager="+fieldManager+"&force=true", "application/apply-patch+yaml", b, nil)
}

// remove deletes the object at path; a missing one is fine.
func (c *Client) remove(ctx context.Context, path string) error {
	err := c.do(ctx, http.MethodDelete, path, "", nil, nil)
	if errors.Is(err, errNotFound) {
		return nil
	}
	return err
}
