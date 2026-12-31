// Package model defines the resources users edit through the API and UI.
//
// Resources reference each other by ID. The compile package resolves those
// references into the snapshot served by proxies.
package model

//go:generate go run schemagen.go

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
)

// Meta holds the fields every resource has.
type Meta struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	// Group ID; members of the group and its ancestors get their group
	// role on the resource. Empty: only instance roles apply.
	Group string `json:"group,omitempty"`
	// Groups whose members may read the resource and reference it from their
	// own, for example a shared upstream; only the owning group edits it.
	SharedWith  []string `json:"sharedWith,omitempty"`
	Description string   `json:"description,omitempty"`
	// Enabled false keeps the resource stored but leaves it out of snapshots.
	// Nil means enabled.
	Enabled         *bool     `json:"enabled,omitempty"`
	ResourceVersion int64     `json:"resourceVersion"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

// Common returns the shared fields. It lets every resource satisfy Resource.
func (m *Meta) Common() *Meta { return m }

// IsEnabled reports whether the resource takes part in compilation.
func (m *Meta) IsEnabled() bool { return m.Enabled == nil || *m.Enabled }

// Resource is implemented by pointers to every resource type.
type Resource interface {
	Common() *Meta
}

// Kind describes one resource type as it appears in the API.
type Kind struct {
	// Plural is the collection name used in URLs, for example "routes".
	Plural   string
	IDPrefix string
	New      func() Resource
}

// NewID returns a new immutable resource ID such as "rt_01JD8X...".
func (k Kind) NewID() string { return k.IDPrefix + "_" + ulid.Make().String() }

var (
	ListenerKind    = Kind{Plural: "listeners", IDPrefix: "lst", New: func() Resource { return &Listener{} }}
	SiteKind        = Kind{Plural: "sites", IDPrefix: "site", New: func() Resource { return &Site{} }}
	RouteKind       = Kind{Plural: "routes", IDPrefix: "rt", New: func() Resource { return &Route{} }}
	UpstreamKind    = Kind{Plural: "upstreams", IDPrefix: "up", New: func() Resource { return &Upstream{} }}
	CertificateKind = Kind{Plural: "certificates", IDPrefix: "cert", New: func() Resource { return &Certificate{} }}
	PolicyKind      = Kind{Plural: "policies", IDPrefix: "pol", New: func() Resource { return &Policy{} }}
	LookupKind      = Kind{Plural: "lookups", IDPrefix: "lk", New: func() Resource { return &Lookup{} }}
	StreamKind      = Kind{Plural: "streams", IDPrefix: "st", New: func() Resource { return &Stream{} }}
	MailKind        = Kind{Plural: "mails", IDPrefix: "mail", New: func() Resource { return &Mail{} }}
)

// Kinds lists every resource kind in a fixed order.
var Kinds = []Kind{ListenerKind, SiteKind, RouteKind, UpstreamKind, CertificateKind, PolicyKind, LookupKind, StreamKind, MailKind}

// KindByPlural finds a kind by its collection name.
func KindByPlural(plural string) (Kind, bool) {
	for _, k := range Kinds {
		if k.Plural == plural {
			return k, true
		}
	}
	return Kind{}, false
}

// Listener is a socket the proxy accepts connections on (nginx listen).
type Listener struct {
	Meta
	Spec ListenerSpec `json:"spec"`
}

// SocketBuffers sets a socket's buffer sizes; empty leaves the system's.
type SocketBuffers struct {
	// Sizes such as "64k".
	Rcvbuf string `json:"rcvbuf,omitempty"`
	Sndbuf string `json:"sndbuf,omitempty"`
}

type ListenerSpec struct {
	// host:port, for example "0.0.0.0:443".
	Address string `json:"address"`
	// Node IDs of the proxies that serve this (their --node-id); empty:
	// every proxy. The same address may be used again for other nodes.
	Nodes     []string `json:"nodes,omitempty"`
	ReusePort bool     `json:"reusePort,omitempty"`
	Backlog   uint32   `json:"backlog,omitempty"`
	// SO_RCVBUF and SO_SNDBUF of accepted connections (listen rcvbuf=,
	// sndbuf=). Nil: system defaults.
	Socket *SocketBuffers `json:"socket,omitempty"`
	// Site ID served when no hostname matches (nginx default_server).
	DefaultSite string `json:"defaultSite,omitempty"`
	// TLS termination. Nil: plain TCP.
	TLS *ListenerTLS `json:"tls,omitempty"`
	// Stream ID for TLS passthrough on this port; requires tls. A client
	// whose SNI name one of the stream's routes matches is handed to that
	// stream with its TLS untouched; others are terminated here. The
	// stream must be TCP with sslPreread and usually has no address.
	Passthrough string `json:"passthrough,omitempty"`
	// ID of the TCP stream that takes the connections whose PROXY protocol
	// destination one of its routes names in destinations; the others are
	// HTTP. Needs proxyProtocol. The stream usually has no address.
	DestinationStream string `json:"destinationStream,omitempty"`
	// "namespace/name" of the Istio waypoint this listener is. Connections
	// to the address of a pod behind it, which no site or route names in
	// destinations, go to workloadSite when they are HTTP and else to
	// workloadStream. Needs proxyProtocol.
	Waypoint string `json:"waypoint,omitempty"`
	// Site ID; the site needs neither hostnames nor destinations.
	WorkloadSite string `json:"workloadSite,omitempty"`
	// ID of a TCP stream, usually without an address.
	WorkloadStream string `json:"workloadStream,omitempty"`
	// Offer HTTP/2 through ALPN; requires TLS.
	HTTP2 bool `json:"http2,omitempty"`
	// Streams an HTTP/2 connection may have open at once
	// (http2_max_concurrent_streams). Zero: 128.
	HTTP2MaxStreams uint32 `json:"http2MaxStreams,omitempty"`
	// HTTP3 also serves HTTP/3 over QUIC on the same UDP address
	// (TLS 1.3, the same certificates) and advertises it with Alt-Svc.
	HTTP3 bool `json:"http3,omitempty"`
	// How QUIC runs for HTTP/3; requires http3. Nil: nginx's defaults.
	QUIC *QUIC `json:"quic,omitempty"`
	// How request heads are read. Nil: nginx's defaults.
	RequestHead *RequestHead `json:"requestHead,omitempty"`
	// Connections start with a PROXY protocol v1 or v2 header, read before
	// TLS (nginx listen proxy_protocol); a connection without one is closed.
	// It sets $proxy_protocol_addr and the others, and a realIp policy with
	// header "proxy_protocol" takes its source as the client.
	ProxyProtocol bool `json:"proxyProtocol,omitempty"`
	// TCP keepalive on accepted connections: "on", "off", or
	// "[idle]:[interval]:[count]" such as "30m::10" (nginx listen
	// so_keepalive). Empty: the system default.
	SoKeepalive string `json:"soKeepalive,omitempty"`
	// An IPv6 wildcard address also accepts IPv4 (nginx listen
	// ipv6only=off).
	DualStack bool `json:"dualStack,omitempty"`
	ListenOptions
}

// QUIC settings of an HTTP/3 listener (nginx ngx_http_v3_module).
type QUIC struct {
	// Also take hq-interop: HTTP/1.x and HTTP/0.9 requests as on TCP, one
	// per QUIC stream (http3_hq).
	HQ bool `json:"hq,omitempty"`
	// Flow control credit per stream, a size such as "64k"
	// (http3_stream_buffer_size); the connection gets it times the streams
	// it may open. Empty: 64k.
	StreamBufferSize string `json:"streamBufferSize,omitempty"`
	// Validate client addresses with a Retry packet first (quic_retry).
	Retry bool `json:"retry,omitempty"`
	// Segmentation offload where the system has it (quic_gso).
	GSO bool `json:"gso,omitempty"`
	// Base64 secret that address validation and stateless reset tokens
	// derive from, so they outlive a restart (quic_host_key). Empty: random.
	HostKey string `json:"hostKey,omitempty"`
}

// ListenOptions are listening socket options of listeners and TCP streams.
type ListenOptions struct {
	// TCP Fast Open queue length (nginx listen fastopen=). Zero: off. macOS
	// only turns it on.
	FastOpen uint32 `json:"fastOpen,omitempty"`
	// Linux: accept a connection only once data arrived (nginx listen
	// deferred); ignored elsewhere.
	Deferred bool `json:"deferred,omitempty"`
	// Linux: Multipath TCP (nginx listen multipath).
	Multipath bool `json:"multipath,omitempty"`
}

// RequestHead is how a listener reads request heads, before a site is
// known (nginx client_header_buffer_size, large_client_header_buffers,
// client_header_timeout, max_headers, underscores_in_headers,
// ignore_invalid_headers and merge_slashes). Unset fields are nginx's
// defaults.
type RequestHead struct {
	// First read buffer, a size such as "1k". Empty: 1k.
	BufferSize string `json:"bufferSize,omitempty"`
	// The whole head at most; a longer request line is 414, longer headers
	// 400. Empty: 32k (large_client_header_buffers 4 8k).
	MaxSize string `json:"maxSize,omitempty"`
	// One line with its ending at most; a longer request line is 414, a
	// longer header line 400. Empty: 8k (large_client_header_buffers 4 8k).
	LineSize string `json:"lineSize,omitempty"`
	// Header lines at most; more is 400. Zero: 1000.
	MaxHeaders uint32 `json:"maxHeaders,omitempty"`
	// Between two reads of the head. Empty: 60s.
	Timeout string `json:"timeout,omitempty"`
	// Header names may contain underscores.
	Underscores bool `json:"underscores,omitempty"`
	// Header names may have any other character HTTP allows in them, such
	// as dots.
	TokenNames bool `json:"tokenNames,omitempty"`
	// Rewrites the path of the request itself, as Envoy does, so upstreams
	// get what was matched: dot segments are resolved and "\" becomes "/".
	// Other escapes stay as sent; a path with %00 gets 400.
	NormalizePath bool `json:"normalizePath,omitempty"`
	// Makes runs of slashes in the request's path one, for upstreams too.
	MergeTargetSlashes bool `json:"mergeTargetSlashes,omitempty"`
	// What becomes of %2F and %5C in the request's path, before the other two.
	// Empty: they stay. "decode": they are decoded. "redirect": the client
	// gets 307 to the path with them decoded, or 400 for gRPC. "reject": 400.
	EscapedSlashes string `json:"escapedSlashes,omitempty"`
	// Gives a request without an X-Request-Id header one with a random UUID,
	// for logs, policies and upstreams alike.
	GenerateRequestID bool `json:"generateRequestId,omitempty"`
	// Drops the X-Forwarded-Client-Cert headers of requests, which clients can
	// make up, before logs, policies and upstreams see them.
	DropForwardedClientCert bool `json:"dropForwardedClientCert,omitempty"`
	// CEL expression over request and auth that decides instead: the headers
	// stay when it is true. Of auth only the connection's fields and
	// request_path are set.
	KeepClientCertExpr string `json:"keepClientCertExpr,omitempty"`
	// Replaces them with "By=<this>;URI=<the identity ztunnel tells of the
	// client>", such as spiffe://cluster.local/ns/shop/sa/waypoint.
	ForwardedClientCertBy string `json:"forwardedClientCertBy,omitempty"`
	// The scheme requests are taken to have, "http" or "https", also in
	// X-Forwarded-Proto. Empty: "https" on TLS connections, else "http".
	Scheme string `json:"scheme,omitempty"`
	// Changes to the headers of requests, one after the other, before routing,
	// policies and the headers the proxy sets itself. Always and Replace have
	// no meaning here.
	EarlyHeaders []HeaderOps `json:"earlyHeaders,omitempty"`
	// Takes requests with both "Transfer-Encoding: chunked" and a
	// Content-Length, without the latter, instead of answering 400. Only safe
	// when every proxy in front reads such requests the same way.
	AllowChunkedLength bool `json:"allowChunkedLength,omitempty"`
	// Protocols requests may not switch to with Upgrade: they get 403.
	RefusedUpgrades []string `json:"refusedUpgrades,omitempty"`
	// Leaves "Expect: 100-continue" to the upstream, whose 100 goes on to
	// the client, instead of answering 100 itself.
	ForwardExpect bool `json:"forwardExpect,omitempty"`
	// Destination ports, told by the PROXY protocol, whose requests are
	// taken to have the scheme https or http. Scheme goes before them.
	HTTPSPorts []uint32 `json:"httpsPorts,omitempty"`
	HTTPPorts  []uint32 `json:"httpPorts,omitempty"`
	// Leaves an HTTP/1.1 connection open after a 400 for a request that was
	// read whole, such as one with a bad path.
	KeepInvalid bool `json:"keepInvalid,omitempty"`
	// Settings of clients' HTTP/2 connections.
	HTTP2 *HTTP2Settings `json:"http2,omitempty"`
	// Takes a dot at the end of the name out of the Host, for upstreams too.
	StripHostDot bool `json:"stripHostDot,omitempty"`
	// Takes the port out of the Host, for upstreams too. "any": every port.
	// "matching": only the one the client connected to.
	StripHostPort string `json:"stripHostPort,omitempty"`
	// From the end of the head to the end of the body at most; past it the
	// client gets 408. Empty: any time.
	RequestTimeout string `json:"requestTimeout,omitempty"`
	// False answers 400 to a header name other than letters, digits and
	// hyphens instead of dropping the header.
	IgnoreInvalidHeaders *bool `json:"ignoreInvalidHeaders,omitempty"`
	// False keeps adjacent slashes in the path as sent.
	MergeSlashes *bool `json:"mergeSlashes,omitempty"`
}

// HTTP2Settings are of the HTTP/2 connections of clients. Unset fields keep
// the proxy's defaults.
type HTTP2Settings struct {
	// Requests a connection may have open at once.
	MaxConcurrentStreams uint32 `json:"maxConcurrentStreams,omitempty"`
	// Bytes a client may send ahead per request and per connection, 65535 to
	// 2147483647.
	StreamWindow     uint32 `json:"streamWindow,omitempty"`
	ConnectionWindow uint32 `json:"connectionWindow,omitempty"`
	// How often clients get a PING, such as "30s". Empty: never.
	PingInterval string `json:"pingInterval,omitempty"`
	// How long its answer may take before the connection ends. Empty: 20s.
	PingTimeout string `json:"pingTimeout,omitempty"`
}

type ListenerTLS struct {
	// Certificate ID for handshakes without SNI or whose name selects a site
	// without certificates. Empty: those handshakes fail.
	DefaultCertificate string `json:"defaultCertificate,omitempty"`
	// "1.0", "1.1", "1.2" or "1.3". Empty: "1.2" (nginx ssl_protocols
	// TLSv1.2 TLSv1.3).
	MinVersion string `json:"minVersion,omitempty"`
	// OpenSSL cipher list for TLS 1.2 and below (nginx ssl_ciphers). Empty:
	// "HIGH:!aNULL:!MD5".
	Ciphers string `json:"ciphers,omitempty"`
	// Highest version, like minVersion. Empty: "1.3".
	MaxVersion string `json:"maxVersion,omitempty"`
	// TLS 1.3 suites, e.g. "TLS_AES_128_GCM_SHA256" (nginx ssl_conf_command
	// Ciphersuites). Empty: OpenSSL's.
	Ciphersuites string `json:"ciphersuites,omitempty"`
	// Server cipher order over the client's (nginx ssl_prefer_server_ciphers).
	PreferServerCiphers bool `json:"preferServerCiphers,omitempty"`
	// Key exchange groups, e.g. "X25519:prime256v1" (nginx ssl_ecdh_curve),
	// for TCP and HTTP/3. Empty: the defaults, which prefer the hybrid
	// post-quantum X25519MLKEM768. HTTP/3 takes X25519MLKEM768,
	// SecP256r1MLKEM768, MLKEM768, MLKEM1024, X25519, prime256v1 and
	// secp384r1, and leaves the others out.
	Groups string `json:"groups,omitempty"`
	// Refuse session tickets (nginx ssl_session_tickets off).
	NoSessionTickets bool `json:"noSessionTickets,omitempty"`
	// Sessions kept for resumption by ID, per worker (nginx ssl_session_cache
	// builtin:N). Zero: no cache.
	SessionCacheSize uint32 `json:"sessionCacheSize,omitempty"`
	// PEM DH parameters for DHE suites (nginx ssl_dhparam). Empty: none.
	DHParams string `json:"dhParams,omitempty"`
	// Client certificate check (nginx ssl_verify_client). Nil: none.
	ClientAuth *ClientAuth `json:"clientAuth,omitempty"`
	// How long a session stays resumable, e.g. "10m" (nginx
	// ssl_session_timeout). Empty: "5m".
	SessionTimeout string `json:"sessionTimeout,omitempty"`
	// Session ticket keys, base64 of 48 or 80 bytes as in nginx
	// ssl_session_ticket_key files: the first encrypts, all decrypt. Listeners
	// with the same keys resume each other's sessions. Empty: a random key
	// per snapshot. Never returned by the API.
	SessionTicketKeys []string `json:"sessionTicketKeys,omitempty"`
	// OpenSSL configuration commands applied in order after the other
	// settings (nginx ssl_conf_command).
	ConfCommands []ConfCommand `json:"confCommands,omitempty"`
	// Send certificates compressed to clients that support it (nginx
	// ssl_certificate_compression). Ignored when OpenSSL has no algorithm.
	CertificateCompression bool `json:"certificateCompression,omitempty"`
	// Fetch OCSP responses to staple. Nil: only ocspResponse is stapled.
	Stapling *Stapling `json:"stapling,omitempty"`
	// TLS 1.3 0-RTT: requests a resuming client sends before the handshake
	// ends are accepted, up to 16 KiB (nginx ssl_early_data). Listeners
	// only.
	EarlyData bool `json:"earlyData,omitempty"`
	// PEM ECH private keys with their configurations, as made by openssl
	// ech; the first one's are sent for retries (nginx ssl_ech_file).
	// Ignored with a warning when the proxy's OpenSSL has no ECH. Never
	// returned by the API.
	ECHKeys []string `json:"echKeys,omitempty"`
	// Keep sessions resumable by ID in the cache with this name, shared by
	// every listener and stream naming it (nginx ssl_session_cache
	// shared:NAME); sessionCacheSize is its size. Empty: a cache per
	// listener.
	SessionCacheName string `json:"sessionCacheName,omitempty"`
	// Names this port serves apart from each other: exact, "*.name" or ""
	// for every other name. A request whose Host belongs to another of them
	// than the connection's SNI name, by the most specific one covering
	// each, gets 421. Connections without SNI are not checked. Listeners
	// only. Empty: no check.
	SeparateNames []string `json:"separateNames,omitempty"`
}

// ConfCommand is one OpenSSL SSL_CONF_cmd, such as {"Options",
// "PrioritizeChaCha"}.
type ConfCommand struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type ClientAuthMode string

const (
	ClientAuthRequire      ClientAuthMode = "require"
	ClientAuthOptional     ClientAuthMode = "optional"
	ClientAuthOptionalNoCA ClientAuthMode = "optional_no_ca"
)

// ClientAuth asks for a client certificate. A missing (require) or invalid one
// answers 400, or fails the handshake with reject; the result is in
// $ssl_client_verify. HTTP/3 checks them too.
type ClientAuth struct {
	Mode ClientAuthMode `json:"mode"`
	// PEM CA certificates that sign client certificates (nginx
	// ssl_client_certificate). Required unless mode is optional_no_ca.
	CA string `json:"ca,omitempty"`
	// PEM CA certificates that verify like ca but are not named in the
	// certificate request (nginx ssl_trusted_certificate).
	Trusted string `json:"trusted,omitempty"`
	// Chain length at most (nginx ssl_verify_depth). Zero: 1.
	Depth uint32 `json:"depth,omitempty"`
	// PEM revocation lists checked for the whole chain (nginx ssl_crl).
	CRL string `json:"crl,omitempty"`
	// Check verified certificates with OCSP after the handshake (nginx
	// ssl_ocsp). Nil: no.
	OCSP *ClientOCSP `json:"ocsp,omitempty"`
	// Fail the TLS handshake instead of answering 400. What OCSP finds is
	// still answered with 400. Not with optional_no_ca.
	Reject bool `json:"reject,omitempty"`
}

// ClientOCSP asks OCSP responders about client certificates; a revoked or
// unknown certificate, or a failed request, fails verification.
type ClientOCSP struct {
	// Only the client certificate, not its intermediates (nginx ssl_ocsp
	// leaf).
	Leaf bool `json:"leaf,omitempty"`
	// http:// URL of the responder (nginx ssl_ocsp_responder). Empty: each
	// certificate's own.
	Responder string `json:"responder,omitempty"`
	// Answers are kept until their next update, or an hour, in the cache
	// with this name, shared by every listener naming it (nginx
	// ssl_ocsp_cache shared:NAME). Empty: none.
	Cache string `json:"cache,omitempty"`
	// Entries the cache holds. Required with cache.
	CacheSize uint32 `json:"cacheSize,omitempty"`
}

// Stapling fetches OCSP responses for certificates without ocspResponse and
// staples them, refreshing before they expire (nginx ssl_stapling).
type Stapling struct {
	// http:// URL of the responder (nginx ssl_stapling_responder). Empty:
	// each certificate's own.
	Responder string `json:"responder,omitempty"`
	// Verify responses against trusted and the chain (nginx
	// ssl_stapling_verify).
	Verify bool `json:"verify,omitempty"`
	// PEM CA certificates for finding the issuer and verifying responses
	// (nginx ssl_trusted_certificate).
	Trusted string `json:"trusted,omitempty"`
}

// Site groups routes served for a set of hostnames (nginx server).
type Site struct {
	Meta
	Spec SiteSpec `json:"spec"`
}

type SiteSpec struct {
	// Listener IDs.
	Listeners []string    `json:"listeners"`
	Hostnames []HostMatch `json:"hostnames,omitempty"`
	// ip:port destinations of the PROXY protocol header the site serves
	// whatever the Host, before any site chosen by hostname; the listeners
	// need proxyProtocol. Such a site is never a listener's default by
	// being its first.
	Destinations []string `json:"destinations,omitempty"`
	// Serve the destinations only to clients of this Kubernetes namespace,
	// as Istio's ztunnel names it in the PROXY protocol header, before a
	// site for every client. Requires destinations. Empty: every client.
	SourceNamespace string `json:"sourceNamespace,omitempty"`
	// Policy IDs for whole connections to the destinations, once the PROXY
	// protocol header is read: rateLimit, where a connection is a request;
	// connLimit, which counts it until it closes; authorization, which knows
	// only the connection; and accessLog, a line for each connection when it
	// ends, without expr. One they refuse is closed without an answer.
	// Requires destinations.
	ConnectionPolicies []string `json:"connectionPolicies,omitempty"`
	// How request heads are read on connections to the destinations, which
	// it requires, in place of the listener's.
	RequestHead *RequestHead `json:"requestHead,omitempty"`
	// Changes to the responses the proxy makes itself.
	LocalReplies *LocalReplies `json:"localReplies,omitempty"`
	// Adds a Proxy-Status header (RFC 9209) to the responses the proxy makes
	// because a request failed. Nil: none.
	ProxyStatus *ProxyStatus `json:"proxyStatus,omitempty"`
	// EnvoyFailureStatus answers 503, as Envoy does, in place of 502 or 504
	// when no target could take a request, its connection failed or timed
	// out, or the upstream closed it before the response.
	EnvoyFailureStatus bool `json:"envoyFailureStatus,omitempty"`
	// Counts the site's requests in Istio's standard metrics. Nil: not.
	IstioMetrics *IstioMetrics `json:"istioMetrics,omitempty"`
	// Route IDs in display order. Matching priority does not depend on it.
	Routes []string `json:"routes,omitempty"`
	// Server-level rewrites, run before a route is chosen.
	Rewrite []Rewrite `json:"rewrite,omitempty"`
	// Server-level return, after Rewrite.
	Return *ReturnAction `json:"return,omitempty"`
	// Inherited by routes that set none of their own, as in nginx.
	ErrorPages []ErrorPage `json:"errorPages,omitempty"`
	// Certificate IDs offered on TLS listeners, at most one per key type.
	Certificates []string `json:"certificates,omitempty"`
	// On plain listeners, answer every request with a 301 to https.
	RedirectHTTPToHTTPS bool `json:"redirectHttpToHttps,omitempty"`
	// Fail TLS handshakes for the site's names with unrecognized_name (nginx
	// ssl_reject_handshake). On a listener's default site it covers
	// handshakes without SNI and names no site serves.
	RejectHandshake bool `json:"rejectHandshake,omitempty"`
	// Templates; when any expands to neither empty nor "0", the request
	// body is read before the site's rewrites, checked against the site's
	// maxBodySize, and $request_body holds it (client_body_early_read).
	BodyEarlyRead []string `json:"bodyEarlyRead,omitempty"`
	// Policy IDs applied to every route of the site.
	Policies []string `json:"policies,omitempty"`
	// IDs of forwardAuth policies asked in order, once per request, before
	// the site's rewrites and before a route is chosen: routes match the
	// request as the services changed it. Routes do not inherit them.
	PreRouting []string `json:"preRouting,omitempty"`
	// IDs of accessLog policies that log every request of the site, besides
	// the one that applies to it from the policies of the site or route.
	MoreAccessLogs []string `json:"moreAccessLogs,omitempty"`
	// Core HTTP settings of the site's requests; routes override them
	// field by field. Nil: nginx's defaults.
	HTTP *HTTPSettings `json:"http,omitempty"`
}

// Template strings (Rewrite.Replacement, ReturnAction.Text, TryFiles.Files,
// TryFiles.URI, ErrorPage.URI) use nginx variables: $uri, $args, $host, $1
// and so on. The proxy rejects unknown variables when it loads the snapshot.

type RewriteFlag string

const (
	// No flag: continue with the next rewrite.
	RewriteNext      RewriteFlag = ""
	RewriteLast      RewriteFlag = "last"
	RewriteBreak     RewriteFlag = "break"
	RewriteRedirect  RewriteFlag = "redirect"
	RewritePermanent RewriteFlag = "permanent"
)

// Rewrite is one nginx rewrite module directive, run in order: a rewrite
// (regex, replacement and flag), or exactly one of if, set, break and
// return.
type Rewrite struct {
	// PCRE2 pattern matched against the path.
	Regex       string      `json:"regex,omitempty"`
	Replacement string      `json:"replacement,omitempty"`
	Flag        RewriteFlag `json:"flag,omitempty"`
	If          *RewriteIf  `json:"if,omitempty"`
	Set         *RewriteSet `json:"set,omitempty"`
	// nginx break: stops the rewrite directives; the route stays.
	Break  bool          `json:"break,omitempty"`
	Return *ReturnAction `json:"return,omitempty"`
}

type RewriteOp string

const (
	// The value is neither empty nor "0".
	IfTrue      RewriteOp = ""
	IfEqual     RewriteOp = "="
	IfNotEqual  RewriteOp = "!="
	IfRegex     RewriteOp = "~"
	IfRegexCI   RewriteOp = "~*"
	IfNoRegex   RewriteOp = "!~"
	IfNoRegexCI RewriteOp = "!~*"
	IfFile      RewriteOp = "-f"
	IfNoFile    RewriteOp = "!-f"
	IfDir       RewriteOp = "-d"
	IfNoDir     RewriteOp = "!-d"
	IfExists    RewriteOp = "-e"
	IfNoExists  RewriteOp = "!-e"
	IfExec      RewriteOp = "-x"
	IfNoExec    RewriteOp = "!-x"
)

// RewriteIf is nginx if with rewrite module directives inside: when the
// condition holds, then runs, then the directives after the if.
type RewriteIf struct {
	// Template, such as "$http_user_agent" or "$request_filename".
	Value string    `json:"value"`
	Op    RewriteOp `json:"op,omitempty"`
	// Template for = and !=, PCRE2 pattern for the regex operators.
	Operand string    `json:"operand,omitempty"`
	Then    []Rewrite `json:"then,omitempty"`
	// Route ID with the settings of the if block: when the condition holds
	// the request continues with its action, policies, error pages and
	// HTTP settings, as nginx swaps in an if's location configuration. It
	// inherits from the enclosing route like a child and must have no
	// rewrite steps or children; its path match is not used. Only in route
	// rewrites. Empty: the settings stay.
	Route string `json:"route,omitempty"`
}

// RewriteSet is nginx set. Templates in the whole configuration may use the
// variable; it has no value until a set runs.
type RewriteSet struct {
	// Variable name without "$".
	Variable string `json:"variable"`
	// Template.
	Value string `json:"value"`
}

// ErrorPage is nginx error_page. Exactly one of URI and Route is set.
type ErrorPage struct {
	Codes []uint32 `json:"codes"`
	// Path for an internal redirect, or an absolute http(s) URL for a
	// redirect.
	URI string `json:"uri,omitempty"`
	// Route ID handling the error like an nginx named location (@name); its
	// path match is not used.
	Route string `json:"route,omitempty"`
	// Nil keeps the original code, 0 takes the redirected request's status
	// (nginx "error_page 404 = /x"), anything else replaces the code.
	Status *uint32 `json:"status,omitempty"`
	// An error while answering with this page is answered with the original
	// code (Caddy handle_errors), not with its own.
	KeepStatus bool `json:"keepStatus,omitempty"`
}

type HostMatchType string

// Host match types, in nginx server_name order.
const (
	HostExact HostMatchType = "exact"
	// "*.example.com", "mail.*", or ".example.com" for example.com and every
	// name under it.
	HostWildcard HostMatchType = "wildcard"
	// PCRE2 pattern matched against the lowercase host, without nginx's "~".
	HostRegex HostMatchType = "regex"
)

type HostMatch struct {
	Type  HostMatchType `json:"type"`
	Value string        `json:"value"`
}

// Route maps matching requests to an action (nginx location).
type Route struct {
	Meta
	Spec RouteSpec `json:"spec"`
}

type RouteSpec struct {
	Match   Match     `json:"match"`
	Rewrite []Rewrite `json:"rewrite,omitempty"`
	Action  Action    `json:"action"`
	// Nested route IDs (nginx location inside a prefix location). Their paths
	// must lie inside this route's prefix.
	Children []string `json:"children,omitempty"`
	// Empty inherits the parent route's, then the site's.
	ErrorPages []ErrorPage `json:"errorPages,omitempty"`
	// Policy IDs added to those of the parent route and the site.
	Policies []string `json:"policies,omitempty"`
	// False drops the policies of the parent route and the site.
	InheritPolicies *bool `json:"inheritPolicies,omitempty"`
	// Only internal redirects (error pages, try_files, rewrites) and
	// subrequests reach the route; a client request for it gets 404 (nginx
	// internal).
	Internal bool `json:"internal,omitempty"`
	// Copies of each request sent to other paths, whose answers are dropped
	// (nginx mirror). Nil: none.
	Mirror *Mirror `json:"mirror,omitempty"`
	// Delays or fails a share of the requests that reach the route's
	// content, for testing how clients cope (Envoy fault injection). Nil:
	// none.
	Fault *Fault `json:"fault,omitempty"`
	// Core HTTP settings; set fields override the parent route's, then
	// the site's.
	HTTP *HTTPSettings `json:"http,omitempty"`
	// Access for methods not listed (nginx limit_except).
	LimitExcept *LimitExcept `json:"limitExcept,omitempty"`
	// Routes of a lower tier are searched first, by path and conditions; the
	// next tier is searched only when none of them matches. Only for a
	// site's top-level routes.
	Tier uint32 `json:"tier,omitempty"`
}

// Fault injects a delay or an error into a share of a route's requests,
// decided once per request.
type Fault struct {
	// Requests delayed before the content. Nil: none.
	Delay *FaultDelay `json:"delay,omitempty"`
	// Requests answered with a status instead of the content, through the
	// error pages. Nil: none.
	Abort *FaultAbort `json:"abort,omitempty"`
}

type FaultDelay struct {
	// Such as "2s".
	Duration string `json:"duration"`
	// Share of requests, such as "10%" or "0.5%". Empty: every request.
	Percent string `json:"percent,omitempty"`
}

type FaultAbort struct {
	// 400 to 599.
	Status uint32 `json:"status"`
	// Share of requests, such as "10%". Empty: every request.
	Percent string `json:"percent,omitempty"`
}

// LimitExcept applies access policies to requests whose method is not
// listed (nginx limit_except). GET also allows HEAD.
type LimitExcept struct {
	Methods []string `json:"methods"`
	// Policy IDs whose access settings (ipAccess, basicAuth, jwt, oidc,
	// forwardAuth, rateLimit, connLimit, wasm and waf) apply to those
	// requests instead of the route's.
	Policies []string `json:"policies,omitempty"`
}

// HTTPSettings are nginx's core per-location settings. An unset field is
// inherited; unset everywhere it is nginx's default.
type HTTPSettings struct {
	// Request bodies at most, a size such as "10m"; bigger is 413. "0"
	// is unlimited. Empty: 1m (client_max_body_size).
	MaxBodySize string `json:"maxBodySize,omitempty"`
	// Between two reads of the request body. Empty: 60s
	// (client_body_timeout).
	BodyTimeout string `json:"bodyTimeout,omitempty"`
	// Between two writes to the client. Empty: 60s (send_timeout).
	SendTimeout string `json:"sendTimeout,omitempty"`
	// Between two writes to the client once the whole response of the
	// upstream is there. Empty: sendTimeout.
	FlushTimeout string `json:"flushTimeout,omitempty"`
	// How long a keepalive connection waits for the next request; "0s"
	// closes connections after each response. Empty: 75s
	// (keepalive_timeout).
	KeepaliveTimeout string `json:"keepaliveTimeout,omitempty"`
	// Sends Keep-Alive: timeout=N, a whole number of seconds
	// (keepalive_timeout's second argument). Empty: not sent.
	KeepaliveHeader string `json:"keepaliveHeader,omitempty"`
	// Requests on one connection at most. Zero: 1000
	// (keepalive_requests).
	KeepaliveRequests uint32 `json:"keepaliveRequests,omitempty"`
	// A connection open this long closes after its response. Empty: 1h
	// (keepalive_time).
	KeepaliveTime string `json:"keepaliveTime,omitempty"`
	// Browsers that get no keepalive after a POST: none, msie6 or safari
	// (keepalive_disable). Nil: msie6.
	KeepaliveDisable []string `json:"keepaliveDisable,omitempty"`
	// Server header and error page footer: on (proxelo/<version>), off
	// (proxelo) or build. Empty: on (server_tokens).
	ServerTokens string `json:"serverTokens,omitempty"`
	// Redirects the proxy makes name the port (port_in_redirect). Nil:
	// true.
	PortInRedirect *bool `json:"portInRedirect,omitempty"`
	// Those redirects name the site's first hostname, not the Host header
	// (server_name_in_redirect). Nil: false.
	ServerNameInRedirect *bool `json:"serverNameInRedirect,omitempty"`
	// Those redirects are absolute URLs; false sends the path alone
	// (absolute_redirect). Nil: true.
	AbsoluteRedirect *bool `json:"absoluteRedirect,omitempty"`
	// Generated 4xx and 5xx pages to MSIE and Chrome are padded so the
	// browser shows them (msie_padding). Nil: true.
	MSIEPadding *bool `json:"msiePadding,omitempty"`
	// A 301 or 302 to MSIE is a 200 page that refreshes to the Location
	// (msie_refresh). Nil: false.
	MSIERefresh *bool `json:"msieRefresh,omitempty"`
	// Static files have an ETag (etag). Nil: true.
	ETag *bool `json:"etag,omitempty"`
	// How If-Modified-Since is compared: off, exact or before
	// (if_modified_since). Empty: exact.
	IfModifiedSince string `json:"ifModifiedSince,omitempty"`
	// Range requests with more ranges are answered whole; 0 turns ranges
	// off (max_ranges). Nil: no limit.
	MaxRanges *uint32 `json:"maxRanges,omitempty"`
	// Media type of files with an unmapped extension (default_type).
	// Empty: application/octet-stream.
	DefaultType string `json:"defaultType,omitempty"`
	// Extension to media type, looked up before the built-in nginx
	// mime.types; with typesOnly they are the whole table (types).
	Types     map[string]string `json:"types,omitempty"`
	TypesOnly *bool             `json:"typesOnly,omitempty"`
	// An error_page target's response may use error_page again
	// (recursive_error_pages). Nil: false.
	RecursiveErrorPages *bool `json:"recursiveErrorPages,omitempty"`
	// One allowing access policy is enough: ipAccess, basicAuth, jwt, oidc
	// or forwardAuth (nginx satisfy any). Nil: all must allow.
	SatisfyAny *bool `json:"satisfyAny,omitempty"`
	// A 401 waits this long, such as "1s" (nginx auth_delay). Empty: none.
	AuthDelay string `json:"authDelay,omitempty"`
	// Expires and Cache-Control on success and redirect responses, in
	// nginx expires syntax: "1h", "-1", "@15h30m" (daily, local time),
	// "modified 1d" (after Last-Modified), "epoch", "max" or "off"; it may
	// use variables (expires). Empty: inherited, off at the top.
	Expires string `json:"expires,omitempty"`
	// Before closing after a response, read and drop what the client still
	// sends, so the response is not lost to a reset: on (when the request
	// body was not read or more data waits), always or off
	// (lingering_close). Empty: on.
	LingeringClose string `json:"lingeringClose,omitempty"`
	// Lingering ends after this long in all (lingering_time). Empty: 30s.
	LingeringTime string `json:"lingeringTime,omitempty"`
	// Lingering ends when the client is quiet this long
	// (lingering_timeout). Empty: 5s.
	LingeringTimeout string `json:"lingeringTimeout,omitempty"`
	// A connection closed because the client timed out, or by return 444,
	// is reset (reset_timedout_connection). Nil: false.
	ResetTimedoutConnection *bool `json:"resetTimedoutConnection,omitempty"`
	// An idle keepalive connection stays open at least this long after a
	// response, even during a graceful shutdown (keepalive_min_timeout).
	// Empty: none.
	KeepaliveMinTimeout string `json:"keepaliveMinTimeout,omitempty"`
	// Which Referer values leave $invalid_referer empty (valid_referers).
	// Nil: every request is valid.
	ValidReferers *Referers `json:"validReferers,omitempty"`
	// Symbolic links in the paths of files served: static files, index,
	// tryFiles and the file tests of if (disable_symlinks). Nil: followed.
	DisableSymlinks *DisableSymlinks `json:"disableSymlinks,omitempty"`
	// How $secure_link and $secure_link_expires check a link (secure_link,
	// secure_link_md5, secure_link_secret). Nil: both are empty.
	SecureLink *SecureLink `json:"secureLink,omitempty"`
	// Proxy and gateway actions write the whole request body to a named
	// file, $request_body_file: "on" keeps the file, "clean" removes it
	// when the request ends, "off" undoes an outer setting
	// (client_body_in_file_only). Empty: off.
	BodyInFile string `json:"bodyInFile,omitempty"`
	// Templates; when any expands to neither empty nor "0", a 103 Early
	// Hints from a proxy upstream goes on to HTTP/1.1, HTTP/2 and HTTP/3
	// clients, less hidden headers (early_hints). Empty: 103s are dropped.
	EarlyHints []string `json:"earlyHints,omitempty"`
	// Sorts User-Agents into modern and ancient for $modern_browser and
	// $ancient_browser (modern_browser, ancient_browser). Nil: every
	// browser is ancient.
	Browsers *Browsers `json:"browsers,omitempty"`
	// Once the response is done, the request is made again for a path or a
	// route used like an nginx named location, and the answer is dropped
	// (post_action). Routes inherit it; a route's own replaces it.
	PostAction *PostAction `json:"postAction,omitempty"`
}

// Browsers is nginx's browser module. A User-Agent naming a listed modern
// browser is modern from its version on, else ancient; then Netscape4 and
// Ancient make it ancient; what is left is modern only with
// ModernUnlisted. Without a User-Agent it is modern only with
// ModernUnlisted.
type Browsers struct {
	Modern []ModernBrowser `json:"modern,omitempty"`
	// Browsers not listed in Modern are modern (modern_browser unlisted).
	ModernUnlisted bool `json:"modernUnlisted,omitempty"`
	// Substrings of ancient User-Agents.
	Ancient []string `json:"ancient,omitempty"`
	// Mozilla/1 to Mozilla/4 are ancient (ancient_browser netscape4).
	Netscape4 bool `json:"netscape4,omitempty"`
	// $modern_browser and $ancient_browser when they apply
	// (modern_browser_value, ancient_browser_value). Nil: "1".
	ModernValue  *string `json:"modernValue,omitempty"`
	AncientValue *string `json:"ancientValue,omitempty"`
}

// merge returns parent with the groups b sets replaced, as nginx merges
// them: Modern with ModernUnlisted, Ancient with Netscape4, and each value.
func (b *Browsers) merge(parent *Browsers) *Browsers {
	if parent == nil {
		return b
	}
	out := *parent
	if b.Modern != nil || b.ModernUnlisted {
		out.Modern, out.ModernUnlisted = b.Modern, b.ModernUnlisted
	}
	if b.Ancient != nil || b.Netscape4 {
		out.Ancient, out.Netscape4 = b.Ancient, b.Netscape4
	}
	if b.ModernValue != nil {
		out.ModernValue = b.ModernValue
	}
	if b.AncientValue != nil {
		out.AncientValue = b.AncientValue
	}
	return &out
}

// ModernBrowser is one modern_browser: a browser and its lowest modern
// version.
type ModernBrowser struct {
	// "opera", "msie", "gecko", "safari" or "konqueror". An unlisted Opera
	// is never modern by version, as its User-Agent may name MSIE.
	Name string `json:"name"`
	// Dotted numbers such as "9.0" or "600.1.4".
	Version string `json:"version"`
}

// BrowserVersion is nginx's number for a browser version: each dotted part
// times 1000000, 10000, 100, 1, 0... in turn.
func BrowserVersion(v string) (uint64, bool) {
	var sum, part uint64
	scale := uint64(1000000)
	for _, c := range []byte(v) {
		switch {
		case c >= '0' && c <= '9':
			part = part*10 + uint64(c-'0')
		case c == '.':
			sum += part * scale
			part, scale = 0, scale/100
		default:
			return 0, false
		}
	}
	return sum + part*scale, true
}

// PostAction is an nginx post_action target: exactly one of URI or Route.
// The repeat has the request's method, headers and, when it was read, body;
// it has no access log nor post action of its own. Not after return 444.
type PostAction struct {
	// A path; the request's arguments are dropped.
	URI string `json:"uri,omitempty"`
	// Route ID; it keeps the request's URI and arguments.
	Route string `json:"route,omitempty"`
}

// SecureLink is nginx secure_link: either Secret, or Link and MD5. Link
// without MD5 (or MD5 without Link) leaves $secure_link empty, as in nginx.
type SecureLink struct {
	// Template of "<base64url MD5>[,<expires>]" (secure_link). $secure_link
	// is "1" when the MD5 is that of MD5, "0" when expires has passed, and
	// empty otherwise.
	Link string `json:"link,omitempty"`
	// Template whose MD5 the link must carry (secure_link_md5).
	MD5 string `json:"md5,omitempty"`
	// The URI is /<prefix>/<md5 hex>/<part>, the hex being MD5(part +
	// secret); $secure_link is the part (secure_link_secret).
	Secret string `json:"secret,omitempty"`
}

// DisableSymlinks is nginx disable_symlinks. A refused link answers 403.
type DisableSymlinks struct {
	// "on" refuses every link, "if_not_owner" those whose owner differs
	// from their target's, "off" follows them (to undo an outer setting).
	Mode string `json:"mode"`
	// Template of the leading part of the path that is not checked, such
	// as "$document_root" (from=). Not with "off".
	From string `json:"from,omitempty"`
}

// Referers is nginx valid_referers. A Referer with an http:// or https://
// scheme is checked by its host (and path) against Hosts, then HostRegex,
// then the Referer after the scheme against Regex.
type Referers struct {
	// A request without Referer is valid ("none").
	None bool `json:"none,omitempty"`
	// A Referer without an http:// or https:// scheme is valid ("blocked").
	Blocked bool `json:"blocked,omitempty"`
	// "example.com", "*.example.com", ".example.com" (both), "www.example.*",
	// optionally followed by a path prefix: "example.com/img/".
	Hosts []string `json:"hosts,omitempty"`
	// Caseless PCRE patterns over the Referer after the scheme.
	Regex []string `json:"regex,omitempty"`
	// PCRE patterns over the lowercase host.
	HostRegex []string `json:"hostRegex,omitempty"`
}

// Merge returns parent with the fields h sets replaced. Types and
// TypesOnly go together, as one nginx types table.
func (h *HTTPSettings) Merge(parent HTTPSettings) HTTPSettings {
	if h == nil {
		return parent
	}
	out := parent
	str := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	flag := func(dst **bool, v *bool) {
		if v != nil {
			*dst = v
		}
	}
	str(&out.MaxBodySize, h.MaxBodySize)
	str(&out.BodyTimeout, h.BodyTimeout)
	str(&out.SendTimeout, h.SendTimeout)
	str(&out.FlushTimeout, h.FlushTimeout)
	str(&out.KeepaliveTimeout, h.KeepaliveTimeout)
	str(&out.KeepaliveHeader, h.KeepaliveHeader)
	if h.KeepaliveRequests != 0 {
		out.KeepaliveRequests = h.KeepaliveRequests
	}
	str(&out.KeepaliveTime, h.KeepaliveTime)
	if h.KeepaliveDisable != nil {
		out.KeepaliveDisable = h.KeepaliveDisable
	}
	str(&out.ServerTokens, h.ServerTokens)
	flag(&out.PortInRedirect, h.PortInRedirect)
	flag(&out.ServerNameInRedirect, h.ServerNameInRedirect)
	flag(&out.AbsoluteRedirect, h.AbsoluteRedirect)
	flag(&out.MSIEPadding, h.MSIEPadding)
	flag(&out.MSIERefresh, h.MSIERefresh)
	flag(&out.ETag, h.ETag)
	str(&out.IfModifiedSince, h.IfModifiedSince)
	if h.MaxRanges != nil {
		out.MaxRanges = h.MaxRanges
	}
	str(&out.DefaultType, h.DefaultType)
	if h.Types != nil || h.TypesOnly != nil {
		out.Types, out.TypesOnly = h.Types, h.TypesOnly
	}
	flag(&out.RecursiveErrorPages, h.RecursiveErrorPages)
	flag(&out.SatisfyAny, h.SatisfyAny)
	str(&out.AuthDelay, h.AuthDelay)
	str(&out.Expires, h.Expires)
	str(&out.LingeringClose, h.LingeringClose)
	str(&out.LingeringTime, h.LingeringTime)
	str(&out.LingeringTimeout, h.LingeringTimeout)
	flag(&out.ResetTimedoutConnection, h.ResetTimedoutConnection)
	str(&out.KeepaliveMinTimeout, h.KeepaliveMinTimeout)
	if h.ValidReferers != nil {
		out.ValidReferers = h.ValidReferers
	}
	if h.DisableSymlinks != nil {
		out.DisableSymlinks = h.DisableSymlinks
	}
	if h.SecureLink != nil {
		out.SecureLink = h.SecureLink
	}
	if h.PostAction != nil {
		out.PostAction = h.PostAction
	}
	str(&out.BodyInFile, h.BodyInFile)
	if h.EarlyHints != nil {
		out.EarlyHints = h.EarlyHints
	}
	if h.Browsers != nil {
		out.Browsers = h.Browsers.merge(parent.Browsers)
	}
	return out
}

// Mirror is nginx mirror and mirror_request_body. Each copy runs through the
// site's routes as a subrequest with the method, query and body of the
// original; internal routes are reachable.
type Mirror struct {
	// Paths such as "/copy".
	URIs []string `json:"uris,omitempty"`
	// Routes of the site the copy starts in, keeping the original's URI,
	// as a named location; internal routes fit. At least one of URIs and
	// Routes.
	Routes []MirrorRoute `json:"routes,omitempty"`
	// Send copies without the request body (mirror_request_body off).
	NoRequestBody bool `json:"noRequestBody,omitempty"`
}

// MirrorRoute copies requests to a route, a share of them when Percent is
// set.
type MirrorRoute struct {
	// Route ID.
	Route string `json:"route"`
	// Share of requests copied, such as "20%" or "0.5%" (two decimals at
	// most). Empty: every request.
	Percent string `json:"percent,omitempty"`
}

// Match selects requests by path (nginx location) and, optionally, by
// conditions checked after the path. Routes with the same path in one block
// are tried in order with their conditions, then the one without.
type Match struct {
	Path PathMatch `json:"path"`
	// Uppercase methods; empty allows any.
	Methods []string `json:"methods,omitempty"`
	// Header conditions; names are case-insensitive.
	Headers []ValueMatch `json:"headers,omitempty"`
	// Query argument conditions; names are case-sensitive.
	Query []ValueMatch `json:"query,omitempty"`
	// CEL expression over `request` (see proxelo.expr.v1.Request) that must
	// be a bool, with the standard library and the network extension.
	Expr string `json:"expr,omitempty"`
}

// HasConditions reports whether anything beyond the path is matched.
func (m *Match) HasConditions() bool {
	return len(m.Methods) > 0 || len(m.Headers) > 0 || len(m.Query) > 0 || m.Expr != ""
}

type MatchOp string

const (
	OpPresent  MatchOp = "present"
	OpAbsent   MatchOp = "absent"
	OpEquals   MatchOp = "equals"
	OpPrefix   MatchOp = "prefix"
	OpSuffix   MatchOp = "suffix"
	OpContains MatchOp = "contains"
	// PCRE2, checked by the proxy when it loads the snapshot.
	OpRegex MatchOp = "regex"
)

// ValueMatch is one condition on a header or query argument, compared with
// the raw value as sent.
type ValueMatch struct {
	Name  string  `json:"name"`
	Op    MatchOp `json:"op"`
	Value string  `json:"value,omitempty"`
}

type PathMatchType string

const (
	// location = /path
	PathExact PathMatchType = "exact"
	// location /path
	PathPrefix PathMatchType = "prefix"
	// location ^~ /path
	PathPrefixPriority PathMatchType = "prefixPriority"
	// location ~ pattern (PCRE2)
	PathRegex PathMatchType = "regex"
	// location ~* pattern (PCRE2, caseless)
	PathRegexCI PathMatchType = "regexCI"
)

type PathMatch struct {
	Type  PathMatchType `json:"type"`
	Value string        `json:"value"`
}

type ActionType string

const (
	ActionStatic ActionType = "static"
	ActionProxy  ActionType = "proxy"
	ActionReturn ActionType = "return"
	// FastCGI, uwsgi or SCGI application server.
	ActionGateway   ActionType = "gateway"
	ActionMemcached ActionType = "memcached"
	ActionGrpc      ActionType = "grpc"
	// nginx stub_status: connection and request counters of the proxy
	// process, as text, for GET and HEAD.
	ActionStubStatus ActionType = "stubStatus"
	// nginx empty_gif: a 1x1 transparent GIF for GET and HEAD.
	ActionEmptyGif ActionType = "emptyGif"
	// nginx tunnel_pass: an HTTP/1.1 CONNECT relayed to the upstream.
	ActionTunnel ActionType = "tunnel"
)

// Action carries the settings for Type and nothing else.
type Action struct {
	Type   ActionType    `json:"type"`
	Static *StaticAction `json:"static,omitempty"`
	Proxy  *ProxyAction  `json:"proxy,omitempty"`
	Return *ReturnAction `json:"return,omitempty"`
	// FastCGI, uwsgi or SCGI.
	Gateway   *GatewayAction   `json:"gateway,omitempty"`
	Memcached *MemcachedAction `json:"memcached,omitempty"`
	Grpc      *GrpcAction      `json:"grpc,omitempty"`
	// Upstream or target (host:port, such as "$host:$request_port"),
	// timeouts, retry on error and timeout, bind and socket settings; a
	// site with a tunnel accepts CONNECT, others answer it 405.
	Tunnel *ProxyAction `json:"tunnel,omitempty"`
}

// Upstream returns the upstream ID the action sends requests to, if any.
func (a *Action) Upstream() (string, string) {
	switch {
	case a.Proxy != nil:
		return a.Proxy.Upstream, "spec.action.proxy.upstream"
	case a.Gateway != nil:
		return a.Gateway.Upstream, "spec.action.gateway.upstream"
	case a.Memcached != nil:
		return a.Memcached.Upstream, "spec.action.memcached.upstream"
	case a.Grpc != nil:
		return a.Grpc.Upstream, "spec.action.grpc.upstream"
	case a.Tunnel != nil:
		return a.Tunnel.Upstream, "spec.action.tunnel.upstream"
	}
	return "", ""
}

type GatewayProtocol string

const (
	GatewayFastCGI GatewayProtocol = "fastcgi"
	GatewayUwsgi   GatewayProtocol = "uwsgi"
	GatewaySCGI    GatewayProtocol = "scgi"
)

// GatewayAction passes requests to an application server (nginx
// fastcgi_pass, uwsgi_pass, scgi_pass). The request body is read in full
// first.
type GatewayAction struct {
	Protocol GatewayProtocol `json:"protocol"`
	ProxyAction
	// Added after the standard set of the protocol (nginx fastcgi_params,
	// uwsgi_params, scgi_params); a param of the same name replaces the
	// standard one. Values are templates.
	Params []GatewayParam `json:"params,omitempty"`
	// Leave out the standard set.
	NoDefaultParams bool `json:"noDefaultParams,omitempty"`
	// Do not send request headers as HTTP_* params.
	NoRequestHeaders bool `json:"noRequestHeaders,omitempty"`
	// $document_root, an absolute path; SCRIPT_FILENAME of FastCGI is
	// $document_root$fastcgi_script_name.
	DocumentRoot string `json:"documentRoot,omitempty"`
	// Appended to $fastcgi_script_name for a URI ending in "/", for example
	// "index.php" (fastcgi_index).
	Index string `json:"index,omitempty"`
	// PCRE2 with two groups over $uri, the script name and the path info,
	// for example "^(.+\.php)(/.+)$" (fastcgi_split_path_info).
	SplitPathInfo string `json:"splitPathInfo,omitempty"`
	// FastCGI only: stderr holding one of these strings before the response
	// head ends fails the attempt as an invalid response
	// (fastcgi_catch_stderr).
	CatchStderr []string `json:"catchStderr,omitempty"`
	// uwsgi only: bytes sent after the parameters (nginx uwsgi_string).
	UwsgiString string `json:"uwsgiString,omitempty"`
}

type GatewayParam struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// Skip the param when the value expands to nothing.
	IfNotEmpty bool `json:"ifNotEmpty,omitempty"`
}

// MemcachedAction answers GET and HEAD with the value stored under the key
// (nginx memcached_pass); a missing key is 404.
type MemcachedAction struct {
	ProxyAction
	// Template; empty: $uri.
	Key string `json:"key,omitempty"`
	// A value whose memcached flags share a bit with this is sent with
	// Content-Encoding: gzip (memcached_gzip_flag). 0: none.
	GzipFlag uint32 `json:"gzipFlag,omitempty"`
}

// GrpcAction sends requests to a gRPC upstream over HTTP/2 (nginx
// grpc_pass).
type GrpcAction struct {
	ProxyAction
	// Translate gRPC-Web requests, which browsers send, to gRPC and their
	// responses back. Browsers on another origin also need a cors policy.
	Web bool `json:"web,omitempty"`
	// Answer HTTP requests with JSON from the upstream's gRPC methods. Nil:
	// off.
	Transcoder *GrpcTranscoder `json:"transcoder,omitempty"`
	// Answer gRPC calls of HTTP/1.x clients, which may not read trailers, in
	// one piece. Nil: off.
	HTTP1Bridge *GrpcHTTP1Bridge `json:"http1Bridge,omitempty"`
}

// GrpcHTTP1Bridge holds the response of a gRPC call made over HTTP/1.x until
// its trailers came: grpc-status and grpc-message become response headers,
// and a status other than 0 is answered 503.
type GrpcHTTP1Bridge struct {
	// Requests with Content-Type application/protobuf or
	// application/x-protobuf are calls too. Their body is the message without
	// its gRPC frame, and so is the response's.
	UpgradeProtobuf bool `json:"upgradeProtobuf,omitempty"`
	// Leave the query out of the path the upstream gets.
	IgnoreQuery bool `json:"ignoreQuery,omitempty"`
}

type StaticAction struct {
	// Absolute directory path.
	Root string `json:"root"`
	// Root replaces the route's path prefix instead of preceding the whole
	// path (nginx alias). With a prefix or exact match, root replaces the
	// prefix. With a regex match, root is a template, with the match's
	// captures such as "$1", that names the file itself.
	Alias    bool      `json:"alias,omitempty"`
	Index    []string  `json:"index,omitempty"`
	TryFiles *TryFiles `json:"tryFiles,omitempty"`
	// List directories without an index file (nginx autoindex). Nil: off.
	Autoindex *Autoindex `json:"autoindex,omitempty"`
	// Send a request for a directory to a random file in it (nginx
	// random_index).
	RandomIndex bool `json:"randomIndex,omitempty"`
	// WebDAV methods on the files under Root (nginx dav_methods). Nil: off.
	DAV *DAV `json:"dav,omitempty"`
	// Serve .flv files from ?start=N (nginx flv).
	FLV bool `json:"flv,omitempty"`
	// Cut MP4 files at ?start= and ?end= seconds (nginx mp4). Nil: off.
	MP4 *MP4 `json:"mp4,omitempty"`
	// How a trailing slash that does not fit the file is treated. Empty, as
	// nginx: a directory without one is redirected with 301, a file with one
	// is 404. "canonical", as Caddy: a directory with an index file gets one
	// and a file loses it, by a 308 to the client's own path. "any": the file
	// is served either way.
	Slashes Slashes `json:"slashes,omitempty"`
}

type Slashes string

const (
	SlashesCanonical Slashes = "canonical"
	SlashesAny       Slashes = "any"
)

// MP4 is nginx mp4: a request with ?start= or ?end= gets the file from the
// sample at that time to the one at the end time, with its moov atom
// rewritten to match.
type MP4 struct {
	// Bytes read at a time while looking for the moov atom
	// (mp4_buffer_size). Empty: 512k.
	BufferSize string `json:"bufferSize,omitempty"`
	// Largest moov atom read; a larger one is a 500
	// (mp4_max_buffer_size). Empty: 10m.
	MaxBufferSize string `json:"maxBufferSize,omitempty"`
	// Start at the key frame before ?start= and hide the frames before the
	// requested time (mp4_start_key_frame).
	StartKeyFrame bool `json:"startKeyFrame,omitempty"`
}

type AutoindexFormat string

const (
	AutoindexHTML  AutoindexFormat = "html"
	AutoindexJSON  AutoindexFormat = "json"
	AutoindexJSONP AutoindexFormat = "jsonp"
	AutoindexXML   AutoindexFormat = "xml"
)

// Autoindex is nginx autoindex and its settings.
type Autoindex struct {
	// "html" (default), "json", "jsonp" (with ?callback=) or "xml".
	Format AutoindexFormat `json:"format,omitempty"`
	// HTML times in the proxy's local time zone instead of UTC.
	LocalTime bool `json:"localTime,omitempty"`
	// HTML sizes rounded to K, M and G (autoindex_exact_size off).
	ApproximateSize bool `json:"approximateSize,omitempty"`
}

// DAV is nginx dav_methods with create_full_put_path, min_delete_depth and
// dav_access.
type DAV struct {
	// Any of "put", "delete", "mkcol", "copy", "move".
	Methods []string `json:"methods"`
	// PUT creates missing parent directories.
	CreateFullPutPath bool `json:"createFullPutPath,omitempty"`
	// DELETE needs at least this many path segments.
	MinDeleteDepth uint32 `json:"minDeleteDepth,omitempty"`
	// Permission bits of created files as octal, "0644". Directories also
	// get x where r is set. Default "0600".
	Access string `json:"access,omitempty"`
}

// DAVMethods are the methods DAV.Methods takes.
var DAVMethods = []string{"put", "delete", "mkcol", "copy", "move"}

// TryFiles is nginx try_files. Exactly one of URI, Status and Route is the
// fallback.
type TryFiles struct {
	// Paths under Root; a trailing "/" matches a directory.
	Files []string `json:"files"`
	// Internal redirect, for example "/index.html".
	URI string `json:"uri,omitempty"`
	// Answer with this code, nginx "=404".
	Status uint32 `json:"status,omitempty"`
	// Route ID, like an nginx named location (@name).
	Route string `json:"route,omitempty"`
}

// ReturnAction is nginx return.
type ReturnAction struct {
	// 0-999. 444 closes the connection without a response.
	Status uint32 `json:"status"`
	// Location for 301, 302, 303, 307 and 308, otherwise the body.
	Text string `json:"text,omitempty"`
}

type ProxyAction struct {
	// Upstream ID.
	Upstream string `json:"upstream"`
	// A target chosen per request (nginx proxy_pass with variables): a
	// template of host[:port], optionally followed by the URI to request
	// instead of the client's. The expanded host picks the upstream whose
	// host it is; otherwise it is resolved with the resolver of Upstream,
	// which must be dynamic, and requested on port 80, or 443 with its TLS.
	// Only for proxy, grpc and tunnel actions. Empty: Upstream's targets.
	Target   string        `json:"target,omitempty"`
	Timeouts ProxyTimeouts `json:"timeouts,omitzero"`
	Retry    *Retry        `json:"retry,omitempty"`
	// Upstream responses of 300 or more that the route has an error page
	// for get the page (nginx proxy_intercept_errors and the like). Not
	// for memcached.
	InterceptErrors bool `json:"interceptErrors,omitempty"`
	// Rewrites of Location and the URL of Refresh in upstream responses,
	// the first match wins (nginx proxy_redirect). Only for proxy actions.
	Redirects *Redirects `json:"redirects,omitempty"`
	// Only for proxy actions.
	Cookies *CookieEdits `json:"cookies,omitempty"`
	// Upstream response headers the proxy hides by default that are passed
	// on: Date, Server, X-Pad and X-Accel-* (nginx proxy_pass_header). A
	// passed Date or Server replaces the proxy's own. Not for memcached.
	PassHeaders []string `json:"passHeaders,omitempty"`
	// Upstream response headers not passed on, besides those hidden by
	// default (nginx proxy_hide_header, fastcgi_hide_header and the like);
	// also for responses from the cache. Not for memcached.
	HideHeaders []string `json:"hideHeaders,omitempty"`
	// Bytes per second read from the upstream for one request, such as
	// "100k" (nginx proxy_limit_rate). Not for grpc and memcached.
	LimitRate string `json:"limitRate,omitempty"`
	// Local address of upstream connections, a template expanding to an IP
	// address with an optional port; an empty expansion lets the system
	// choose (nginx proxy_bind, grpc_bind). grpc keeps one connection per
	// target, bound when it is made.
	Bind string `json:"bind,omitempty"`
	// Bind may be an address the host does not own, such as the client's
	// (proxy_bind ... transparent). Linux only, with CAP_NET_ADMIN.
	BindTransparent bool `json:"bindTransparent,omitempty"`
	// Only for proxy actions.
	Request *UpstreamRequest `json:"request,omitempty"`
	// Buffering of the request and response bodies. Proxy and gateway
	// actions; a gateway streams the request body as FastCGI stdin, or for
	// uwsgi and SCGI only a body of known length.
	Buffering *ProxyBuffering `json:"buffering,omitempty"`
	// No other target is tried once this long has passed since the first,
	// such as "10s" (nginx proxy_next_upstream_timeout).
	NextUpstreamTimeout string `json:"nextUpstreamTimeout,omitempty"`
	// SO_KEEPALIVE on upstream connections (nginx proxy_socket_keepalive).
	SocketKeepalive bool `json:"socketKeepalive,omitempty"`
	// SO_RCVBUF and SO_SNDBUF of upstream connections
	// (proxy_socket_rcvbuf, proxy_socket_sndbuf). Nil: system defaults.
	Socket *SocketBuffers `json:"socket,omitempty"`
	// The upstream's trailer fields go on to the client, less the hidden
	// headers (nginx proxy_pass_trailers). Only for proxy actions; grpc
	// always passes them.
	PassTrailers bool `json:"passTrailers,omitempty"`
	// Upstream 200 responses that arrive complete are saved to a file
	// (nginx proxy_store, fastcgi_store and the like); the response is read
	// to its end also after the client left. A cache policy of the route
	// takes its place. Proxy and gateway actions.
	Store *UpstreamStore `json:"store,omitempty"`
}

// UpstreamStore is where upstream responses are saved.
type UpstreamStore struct {
	// Template of the file path, such as "/data/www$uri". An empty
	// expansion stores nothing. Missing directories are created.
	Path string `json:"path"`
	// Permission bits of the file as octal, "0644". Directories made for
	// it also get x where r is set. Default "0600".
	Access string `json:"access,omitempty"`
}

// ProxyBuffering is how bodies move between the client and the upstream.
type ProxyBuffering struct {
	// The upstream response goes to the client as it is read (nginx
	// proxy_buffering off); X-Accel-Buffering overrides it per response.
	Response *bool `json:"response,omitempty"`
	// The request body is read in full before the upstream sees it, so a
	// retry can send it again (nginx proxy_request_buffering). Nil: on.
	Request *bool `json:"request,omitempty"`
	// The upstream response is read to its end after the client left
	// (nginx proxy_ignore_client_abort).
	IgnoreClientAbort bool `json:"ignoreClientAbort,omitempty"`
	// A single byte range of a 200 response is answered whatever the
	// upstream's Accept-Ranges (nginx proxy_force_ranges).
	ForceRanges bool `json:"forceRanges,omitempty"`
}

// UpstreamRequest changes the request a proxy action sends upstream.
type UpstreamRequest struct {
	// Template of the method (nginx proxy_method). A HEAD request keeps
	// HEAD, and one an error page made a GET stays GET.
	Method string `json:"method,omitempty"`
	// Template of the body sent in place of the client's, with its
	// Content-Length (nginx proxy_set_body).
	Body *string `json:"body,omitempty"`
	// Leave out the client's headers; Host, the body framing and header
	// policies are still sent (nginx proxy_pass_request_headers off).
	NoHeaders bool `json:"noHeaders,omitempty"`
	// Read and drop the client's body (nginx proxy_pass_request_body off).
	NoBody bool `json:"noBody,omitempty"`
}

// Redirects is nginx proxy_redirect. Nil: only the default rule, which
// maps "http://<upstream name>/" ("https://" with upstream TLS) to "/",
// the Host the proxy sends.
type Redirects struct {
	// No rewriting (proxy_redirect off).
	Off bool `json:"off,omitempty"`
	// Tried in order after the default rule when Default is set.
	Rules []HeaderRewrite `json:"rules,omitempty"`
	// Keep the default rule first (proxy_redirect default).
	Default bool `json:"default,omitempty"`
}

// HeaderRewrite replaces the start of a header value, or with regex the
// whole value; Replacement is a template that may use $1..$9 of a regex.
type HeaderRewrite struct {
	// "prefix" (empty), "regex" or "regexCI".
	Match       RewriteMatch `json:"match,omitempty"`
	Pattern     string       `json:"pattern"`
	Replacement string       `json:"replacement"`
}

type RewriteMatch string

const (
	RewritePrefix  RewriteMatch = "prefix"
	RewriteRegex   RewriteMatch = "regex"
	RewriteRegexCI RewriteMatch = "regexCI"
)

// CookieEdits rewrites Set-Cookie of upstream responses (nginx
// proxy_cookie_domain, proxy_cookie_path and proxy_cookie_flags).
type CookieEdits struct {
	// Domain attributes equal to a pattern, ignoring case and a leading
	// dot; with regex, as a PCRE2 ignoring case.
	Domains []HeaderRewrite `json:"domains,omitempty"`
	Paths   []HeaderRewrite `json:"paths,omitempty"`
	// The first entry naming a cookie sets its flags.
	Flags []CookieFlags `json:"flags,omitempty"`
}

type CookieFlags struct {
	// Cookie name ignoring case, or a caseless PCRE2 with Regex; an empty
	// regex matches every cookie.
	Cookie string `json:"cookie,omitempty"`
	Regex  bool   `json:"regex,omitempty"`
	// "secure", "nosecure", "httponly", "nohttponly", "samesite=strict",
	// "samesite=lax", "samesite=none" or "nosamesite"; templates.
	Flags []string `json:"flags"`
}

// ProxyTimeouts are Go durations such as "5s". Empty: 60s, the nginx
// defaults.
type ProxyTimeouts struct {
	Connect string `json:"connect,omitempty"`
	Send    string `json:"send,omitempty"`
	Read    string `json:"read,omitempty"`
	// The whole response of each try must arrive within this long of
	// sending the request: before its head it is a timeout (504, or the
	// next target), after it the client's connection is closed. Empty: no
	// limit.
	Response string `json:"response,omitempty"`
	// The same for the whole request, from its arrival and across tries.
	// Empty: no limit.
	Request string `json:"request,omitempty"`
}

// Retry is nginx proxy_next_upstream. Nil: on error and timeout.
type Retry struct {
	// "error", "timeout", "http_500", "http_502", "http_503", "http_504",
	// "http_403", "http_404", "http_429", "non_idempotent"; empty: never.
	On []string `json:"on"`
	// Zero: no limit.
	Tries uint32 `json:"tries,omitempty"`
	// Wait before each retry, such as "100ms": doubled per retry up to
	// maxBackoff, plus up to half again at random. With it a retry may go to
	// a target already tried, so tries is required. Empty: retry at once,
	// each target once.
	Backoff string `json:"backoff,omitempty"`
	// Empty: ten times backoff.
	MaxBackoff string `json:"maxBackoff,omitempty"`
	// Request hedging, such as "200ms": a request without a body whose
	// first try has no response head after this long goes to another
	// target too, and the first answer wins. Only methods that may be
	// retried; it takes a retry of the circuit breaker. Empty: none.
	Hedge string `json:"hedge,omitempty"`
}

// Upstream is a pool of backend targets (nginx upstream).
type Upstream struct {
	Meta
	Spec UpstreamSpec `json:"spec"`
}

type UpstreamSpec struct {
	Targets       []Target      `json:"targets"`
	Balancing     Balancing     `json:"balancing,omitzero"`
	PassiveHealth PassiveHealth `json:"passiveHealth,omitzero"`
	// Active health checks (probes from every node). Nil: none.
	HealthCheck *HealthCheck `json:"healthCheck,omitempty"`
	// Session affinity (nginx sticky). Nil: none.
	Sticky *Sticky `json:"sticky,omitempty"`
	// Requests waiting when every target is at maxConns (nginx queue).
	Queue Queue `json:"queue,omitzero"`
	// Limits across all targets, on each node (Envoy circuit breakers).
	// Nil: none.
	CircuitBreaker *CircuitBreaker `json:"circuitBreaker,omitempty"`
	// Takes a target out after errors in a row (Envoy outlier detection).
	// Nil: none.
	OutlierDetection *OutlierDetection `json:"outlierDetection,omitempty"`
	// Each proxy sends to targets in its own zone (proxy --zone or
	// PROXELO_ZONE) while one of them is available, and to the others
	// otherwise (Kubernetes PreferClose). Round robin and the least methods
	// only. Zones come from a target's zone or Kubernetes discovery.
	PreferZone bool `json:"preferZone,omitempty"`
	// With preferZone: which of the other zones go first. Nil: all alike.
	LocalityFailover *LocalityFailover `json:"localityFailover,omitempty"`
	// New targets get their share of requests step by step (Envoy slow
	// start), instead of their slowStart. Round robin and least_conn only.
	// Nil: none.
	Warmup    *Warmup   `json:"warmup,omitempty"`
	Keepalive Keepalive `json:"keepalive"`
	// TCP keepalive probes on connections to targets, whatever the action's
	// socketKeepalive says. Nil: that applies.
	TCPKeepalive *TCPKeepalive `json:"tcpKeepalive,omitempty"`
	// Version of the PROXY protocol header, 1 or 2, that names the client
	// first on every connection to a target, before TLS. Clients then do not
	// share connections. Zero: none.
	ProxyProtocol uint32 `json:"proxyProtocol,omitempty"`
	// Name sent as the Host header and replaced by proxy_redirect default,
	// as nginx does with an upstream block's name. Empty: the upstream's
	// name.
	Host string `json:"host,omitempty"`
	// TLS to the targets (nginx proxy_pass https:// and proxy_ssl_*). Nil:
	// plain TCP.
	TLS *UpstreamTLS `json:"tls,omitempty"`
	// Targets found at run time and added to Targets, which may then be
	// empty. Nil: only Targets.
	Discovery *Discovery `json:"discovery,omitempty"`
	// DNS servers for resolve targets (nginx resolver and
	// resolver_timeout). Nil: the system resolver.
	Resolver *Resolver `json:"resolver,omitempty"`
	// No targets: routes name theirs per request (ProxyAction.Target),
	// looked up with Resolver, and get this upstream's TLS, keepalive and
	// timeouts. Without a Resolver only IP addresses and upstream hosts
	// work, as nginx "no resolver defined". Not with targets, discovery or
	// sticky.
	Dynamic bool `json:"dynamic,omitempty"`
	// With dynamic and without a Resolver: names are looked up with the
	// system resolver.
	SystemResolver bool `json:"systemResolver,omitempty"`
}

// LocalityFailover has targets in the proxy's region go before those in the
// region it fails over to, and these before the rest.
type LocalityFailover struct {
	// The region of each zone, those of the proxies included.
	Regions map[string]string `json:"regions"`
	// The region to go to from each region.
	Failover map[string]string `json:"failover,omitempty"`
}

// Warmup multiplies a target's weight by
// max((time since it came / duration)^(1 / aggression), minPercent / 100)
// until duration has passed.
type Warmup struct {
	Duration string `json:"duration"`
	// Above 1 the share grows faster at first, below 1 slower. Zero: 1,
	// linear.
	Aggression float64 `json:"aggression,omitempty"`
	// 0 to 100. Nil: 10.
	MinPercent *float64 `json:"minPercent,omitempty"`
}

// TCPKeepalive is SO_KEEPALIVE with its settings; one left out is the
// system's.
type TCPKeepalive struct {
	// Idle time before the first probe, in whole seconds, such as "60s".
	Time string `json:"time,omitempty"`
	// Time between probes, in whole seconds.
	Interval string `json:"interval,omitempty"`
	// Probes without an answer that close the connection.
	Probes uint32 `json:"probes,omitempty"`
}

// Resolver is nginx resolver: the name servers that look up resolve
// targets.
type Resolver struct {
	// Name servers, "ip", "ip:port", "host" or "host:port" (port 53 by
	// default); a host name is looked up with the system resolver.
	Servers []string `json:"servers"`
	// Answers are used this long instead of their TTL, such as "30s"
	// (valid=). Empty: the TTL.
	Valid string `json:"valid,omitempty"`
	// Look up IPv4 addresses (ipv4=). Nil: true.
	IPv4 *bool `json:"ipv4,omitempty"`
	// Look up IPv6 addresses (ipv6=). Nil: true.
	IPv6 *bool `json:"ipv6,omitempty"`
	// One lookup gives up after this long (resolver_timeout). Empty: 30s.
	Timeout string `json:"timeout,omitempty"`
}

type DiscoveryProvider string

const (
	DiscoveryDocker     DiscoveryProvider = "docker"
	DiscoveryKubernetes DiscoveryProvider = "kubernetes"
	DiscoveryConsul     DiscoveryProvider = "consul"
)

// Discovery finds an upstream's targets with a service registry. The
// control plane polls it and sends what it finds to every proxy; the rest
// of the upstream (balancing, health checks, keepalive) applies to them as
// to configured targets. When the registry cannot be read the last targets
// found stay.
type Discovery struct {
	// "docker", "kubernetes" or "consul".
	Provider DiscoveryProvider `json:"provider"`
	// docker: the Engine API, "unix:///var/run/docker.sock" by default or
	// "http://host:port". kubernetes: the API server, by default the
	// in-cluster one (KUBERNETES_SERVICE_HOST, service account token and
	// CA). consul: the agent, "http://127.0.0.1:8500" by default.
	Endpoint string `json:"endpoint,omitempty"`
	// docker: running containers with every one of these labels
	// ("key=value" or "key"). kubernetes: the Service whose
	// EndpointSlices give the targets, as "namespace/name", then labels
	// ("key=value") its pods must have. consul: the service name.
	Selector []string `json:"selector,omitempty"`
	// Port on the targets. docker: the container port, used with the
	// container's address on network; kubernetes: the port name or number
	// of the EndpointSlice; consul: overrides the service port.
	Port string `json:"port,omitempty"`
	// docker: the network whose container address is used. Empty: the
	// first one.
	Network string `json:"network,omitempty"`
	// consul: only services with this tag; kubernetes and consul: a token
	// for the API (kubernetes default: the service account's).
	Tag   string `json:"tag,omitempty"`
	Token string `json:"token,omitempty"`
	// How often the registry is read. Default "10s".
	Interval string `json:"interval,omitempty"`
}

// UpstreamTLS configures connections to an upstream's targets.
type UpstreamTLS struct {
	// Name for SNI and certificate verification (nginx proxy_ssl_name).
	// Empty: the upstream name.
	ServerName string `json:"serverName,omitempty"`
	// Send SNI (nginx proxy_ssl_server_name).
	SNI bool `json:"sni,omitempty"`
	// Check the target's chain and name (nginx proxy_ssl_verify).
	Verify bool `json:"verify,omitempty"`
	// PEM CA certificates to trust (nginx proxy_ssl_trusted_certificate).
	// Empty: the system store.
	CA string `json:"ca,omitempty"`
	// Chain length at most (nginx proxy_ssl_verify_depth). Zero: 1.
	Depth uint32 `json:"depth,omitempty"`
	// Certificate ID presented to targets (nginx proxy_ssl_certificate).
	Certificate string `json:"certificate,omitempty"`
	// "1.0" to "1.3". Empty: "1.2" and "1.3" (nginx proxy_ssl_protocols).
	MinVersion string `json:"minVersion,omitempty"`
	MaxVersion string `json:"maxVersion,omitempty"`
	// OpenSSL cipher list (nginx proxy_ssl_ciphers). Empty: "DEFAULT".
	Ciphers string `json:"ciphers,omitempty"`
	// TLS 1.3 suites. Empty: OpenSSL's.
	Ciphersuites string `json:"ciphersuites,omitempty"`
	// PEM revocation lists checked with verify (nginx proxy_ssl_crl).
	CRL string `json:"crl,omitempty"`
	// Full handshake on every connection (nginx proxy_ssl_session_reuse
	// off). Otherwise each target's last session is resumed.
	NoSessionReuse bool `json:"noSessionReuse,omitempty"`
	// Protocols offered by ALPN, in order (nginx stream proxy_ssl_alpn).
	// Empty: none; gRPC always offers h2 alone.
	ALPN []string `json:"alpn,omitempty"`
	// OpenSSL configuration commands applied in order after the other
	// settings (nginx proxy_ssl_conf_command).
	ConfCommands []ConfCommand `json:"confCommands,omitempty"`
	// With either list set, the target's certificate must have one of these
	// names among its subject alternative names, and serverName is only
	// sent as SNI. A DNS name also matches a certificate's wildcard for it;
	// "*.name" only that same wildcard. Need verify.
	VerifyDNSNames []string `json:"verifyDnsNames,omitempty"`
	VerifyURIs     []string `json:"verifyUris,omitempty"`
}

type Target struct {
	// host:port, or unix:/path for a Unix socket (nginx server unix:).
	Address string `json:"address"`
	// Zero means 1.
	Weight uint32 `json:"weight,omitempty"`
	// Used only when no other target is available.
	Backup bool `json:"backup,omitempty"`
	// Takes no requests (nginx down).
	Down bool `json:"down,omitempty"`
	// Requests in progress at most; zero: no limit (nginx max_conns).
	MaxConns uint32 `json:"maxConns,omitempty"`
	// After recovering, the weight grows from 1 over this time, e.g. "30s"
	// (nginx slow_start).
	SlowStart string `json:"slowStart,omitempty"`
	// Re-resolve the host name while running (nginx resolve), with the
	// upstream's resolver.
	Resolve bool `json:"resolve,omitempty"`
	// How often a resolve target is looked up again. Empty: the
	// resolver's valid, else the answer's TTL ("30s" with the system
	// resolver).
	ResolveInterval string `json:"resolveInterval,omitempty"`
	// Sticky route value naming this target (nginx server route=).
	Route string `json:"route,omitempty"`
	// Zone the target runs in, for preferZone.
	Zone string `json:"zone,omitempty"`
	// Kubernetes Service the target stands for, as "namespace/name": the
	// service label of its metrics. Discovered targets have theirs from
	// discovery.
	Service string `json:"service,omitempty"`
}

type HealthCheckType string

const (
	HealthHTTP HealthCheckType = "http"
	HealthTCP  HealthCheckType = "tcp"
)

// HealthCheck probes every target; a target failing `fails` probes in a row
// takes no requests until it passes `passes` in a row.
type HealthCheck struct {
	// Empty: http.
	Type HealthCheckType `json:"type,omitempty"`
	// Empty: "5s".
	Interval string `json:"interval,omitempty"`
	// Per probe. Empty: "1s".
	Timeout string `json:"timeout,omitempty"`
	// Zero: 1.
	Fails uint32 `json:"fails,omitempty"`
	// Zero: 1.
	Passes uint32 `json:"passes,omitempty"`
	// HTTP request path. Empty: "/".
	Path string `json:"path,omitempty"`
	// HTTP Host header. Empty: the upstream's name.
	Host string `json:"host,omitempty"`
	// Passing statuses such as "200-399" or "204". Empty: 200-399.
	Statuses []string `json:"statuses,omitempty"`
	// PCRE2 pattern the response body must match.
	Body string `json:"body,omitempty"`
	// Probe this port instead of the target's.
	Port uint32 `json:"port,omitempty"`
}

type StickyType string

const (
	StickyCookie StickyType = "cookie"
	StickyRoute  StickyType = "route"
	StickyLearn  StickyType = "learn"
)

// Sticky keeps a client on one target.
type Sticky struct {
	Type StickyType `json:"type"`
	// cookie: cookie name. Empty: "route".
	Cookie string `json:"cookie,omitempty"`
	// cookie: lifetime such as "1h". Empty: a session cookie.
	MaxAge string `json:"maxAge,omitempty"`
	// cookie: Path attribute. Empty: "/".
	Path string `json:"path,omitempty"`
	// cookie: Domain attribute.
	Domain   string `json:"domain,omitempty"`
	HTTPOnly bool   `json:"httpOnly,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
	// cookie: "strict", "lax" or "none".
	SameSite string `json:"sameSite,omitempty"`
	// route: variables tried in order, such as "$cookie_jsessionid"; the
	// first non-empty one is matched against target routes.
	Route []string `json:"route,omitempty"`
	// learn: variables tried in order for the session ID a request carries,
	// such as "$cookie_sid".
	Lookup []string `json:"lookup,omitempty"`
	// learn: variables tried in order after the response for a new session
	// ID, such as "$upstream_cookie_sid"; the target that answered is
	// remembered for it.
	Create []string `json:"create,omitempty"`
	// learn: room for sessions, as nginx's zone size: "1m" holds about 8000.
	Zone string `json:"zone,omitempty"`
	// learn: a session unused this long is forgotten. Empty: "10m".
	Timeout string `json:"timeout,omitempty"`
	// learn: learn when the response head arrives rather than after the
	// whole response.
	Header bool `json:"header,omitempty"`
}

type Queue struct {
	// Zero: no queue; a request finding every target full fails with 502.
	Size uint32 `json:"size,omitempty"`
	// Empty: "60s".
	Timeout string `json:"timeout,omitempty"`
}

type Algorithm string

const (
	RoundRobin     Algorithm = "round_robin"
	LeastConn      Algorithm = "least_conn"
	IPHash         Algorithm = "ip_hash"
	Hash           Algorithm = "hash"
	HashConsistent Algorithm = "hash_consistent"
	Random         Algorithm = "random"
	RandomTwo      Algorithm = "random_two"
	LeastTime      Algorithm = "least_time"
)

type Balancing struct {
	// Empty: round_robin.
	Algorithm Algorithm `json:"algorithm,omitempty"`
	// hash and hash_consistent: the key, with variables, such as
	// "$request_uri".
	Key string `json:"key,omitempty"`
	// least_time: the time averaged per target. HTTP takes header (the
	// default) or last_byte; streams take connect, first_byte (the
	// default) or last_byte.
	Metric TimeMetric `json:"metric,omitempty"`
	// least_time: also count the time requests still waiting have spent.
	Inflight bool `json:"inflight,omitempty"`
}

type TimeMetric string

const (
	MetricHeader    TimeMetric = "header"
	MetricFirstByte TimeMetric = "first_byte"
	MetricLastByte  TimeMetric = "last_byte"
	MetricConnect   TimeMetric = "connect"
)

// CircuitBreaker caps what an upstream takes at once on each node.
type CircuitBreaker struct {
	// Requests in progress at most; one more gets 503 at once, without
	// queueing. Zero: no limit.
	MaxRequests uint32 `json:"maxRequests,omitempty"`
	// Retries in progress at most; a request that would retry beyond it
	// ends with what its last try got. Zero: no limit. Ignored with
	// retryBudget.
	MaxRetries uint32 `json:"maxRetries,omitempty"`
	// Retries in progress at most as a share of the requests in progress
	// (Envoy retry budget). Nil: maxRetries applies.
	RetryBudget *RetryBudget `json:"retryBudget,omitempty"`
	// A limit on requests in progress found from their latency (Envoy
	// adaptive concurrency). Nil: none.
	Adaptive *AdaptiveConcurrency `json:"adaptive,omitempty"`
	// Connections open at most, idle ones included. An HTTP request over it
	// waits for one; a target without any gets one still, as in Envoy.
	// Streams and tunnels are refused over it, and gRPC is not limited.
	// Zero: no limit.
	MaxConnections uint32 `json:"maxConnections,omitempty"`
}

// AdaptiveConcurrency moves the limit on requests in progress with the
// latency: every interval the limit is scaled by minRTT / sample latency,
// with toleranceRatio slack, plus headroom, within minLimit and maxLimit.
// minRTT is the lowest latency in the last minRTTWindow; the sample is the
// interval's percentile. A request over the limit gets status at once.
type AdaptiveConcurrency struct {
	// Empty: "100ms".
	Interval string `json:"interval,omitempty"`
	// Empty: "30s".
	MinRTTWindow string `json:"minRttWindow,omitempty"`
	// 1 to 100. Zero: 90.
	Percentile uint32 `json:"percentile,omitempty"`
	// Zero: 3.
	MinLimit uint32 `json:"minLimit,omitempty"`
	// Zero: 1000.
	MaxLimit uint32 `json:"maxLimit,omitempty"`
	// Latency allowed above minRTT before the limit shrinks, in percent.
	// Zero: 10.
	TolerancePercent uint32 `json:"tolerancePercent,omitempty"`
	// Taken as minRTT instead of the lowest latency seen, such as "20ms".
	FixedMinRTT string `json:"fixedMinRtt,omitempty"`
	// Of a request over the limit, 503 by default.
	Status uint32 `json:"status,omitempty"`
}

// RetryBudget lets retries grow with the traffic: at most percent of the
// requests in progress, but at least minConcurrency.
type RetryBudget struct {
	// 1 to 100.
	Percent uint32 `json:"percent"`
	// Zero: 3.
	MinConcurrency uint32 `json:"minConcurrency,omitempty"`
}

// OutlierDetection takes a target out after errors in a row, or after an
// interval in which it erred much more than the others, for
// baseEjectionTime times the number of times in a row it was taken out, at
// most maxEjectionTime. An error is a connection failure, a timeout or a
// 5xx response; a gateway error a connection failure, a timeout, 502, 503
// or 504. Unlike passiveHealth it applies to a single target too.
type OutlierDetection struct {
	// Errors in a row that take a target out. Zero: not counted.
	ConsecutiveErrors uint32 `json:"consecutiveErrors,omitempty"`
	// Gateway errors in a row that take a target out. Zero: not counted.
	ConsecutiveGatewayErrors uint32 `json:"consecutiveGatewayErrors,omitempty"`
	// Empty: "30s".
	BaseEjectionTime string `json:"baseEjectionTime,omitempty"`
	// Empty: "300s".
	MaxEjectionTime string `json:"maxEjectionTime,omitempty"`
	// Share of the targets out at once at most, in percent; one may always
	// be. Zero: 10.
	MaxEjectionPercent uint32 `json:"maxEjectionPercent,omitempty"`
	// Every interval, take out targets whose success rate is far below the
	// others'. Nil: not judged.
	SuccessRate *OutlierSuccessRate `json:"successRate,omitempty"`
	// Every interval, take out targets with a high share of errors. Nil:
	// not judged.
	FailurePercentage *OutlierFailurePercentage `json:"failurePercentage,omitempty"`
	// What successRate and failurePercentage count over. Empty: "10s".
	Interval string `json:"interval,omitempty"`
}

// OutlierSuccessRate takes out a target whose success rate is below the
// mean of the targets' rates minus stdevFactor standard deviations, among
// targets with requestVolume requests in the interval, when there are at
// least minimumHosts of them.
type OutlierSuccessRate struct {
	// Zero: 5.
	MinimumHosts uint32 `json:"minimumHosts,omitempty"`
	// Zero: 100.
	RequestVolume uint32 `json:"requestVolume,omitempty"`
	// Empty: "1.9".
	StdevFactor string `json:"stdevFactor,omitempty"`
}

// OutlierFailurePercentage takes out a target with at least threshold
// percent errors, among targets with requestVolume requests in the
// interval, when there are at least minimumHosts of them.
type OutlierFailurePercentage struct {
	// Percent, at most 100. Zero: 85.
	Threshold uint32 `json:"threshold,omitempty"`
	// Zero: 5.
	MinimumHosts uint32 `json:"minimumHosts,omitempty"`
	// Zero: 50.
	RequestVolume uint32 `json:"requestVolume,omitempty"`
}

// PassiveHealth is nginx max_fails and fail_timeout.
type PassiveHealth struct {
	// Nil: 1. Zero disables it.
	MaxFails *uint32 `json:"maxFails,omitempty"`
	// Empty: "10s".
	FailTimeout string `json:"failTimeout,omitempty"`
}

type Keepalive struct {
	// Idle connections kept per worker (nginx keepalive).
	Idle uint32 `json:"idle,omitempty"`
	// Empty: "60s".
	Timeout string `json:"timeout,omitempty"`
	// Zero: 1000.
	MaxRequests uint32 `json:"maxRequests,omitempty"`
	// A connection closes after being open this long (nginx keepalive_time).
	// Empty: "1h".
	MaxAge string `json:"maxAge,omitempty"`
}

// Certificate is a TLS certificate chain and its private key (nginx
// ssl_certificate and ssl_certificate_key).
type Certificate struct {
	Meta
	Spec CertificateSpec `json:"spec"`
}

type CertificateSpec struct {
	// "upload" (default) or "acme".
	Source CertSource `json:"source,omitempty"`
	// PEM, leaf first. For acme, filled in when issued.
	ChainPEM string `json:"chainPem,omitempty"`
	// PEM private key. Never returned by the API.
	KeyPEM string `json:"keyPem,omitempty"`
	// Passphrases tried in order when keyPem is encrypted (nginx
	// ssl_password_file). Never returned by the API.
	KeyPasswords []string `json:"keyPasswords,omitempty"`
	// For acme: the names to issue for. A wildcard such as "*.example.com"
	// needs dns.
	Domains []string `json:"domains,omitempty"`
	// For acme: prove control of the names with DNS-01 TXT records through
	// a DNS provider's API instead of HTTP-01 or TLS-ALPN-01 on a proxy.
	DNS *ACMEDNS `json:"dns,omitempty"`
	// Base64 DER OCSP response stapled when a client asks for status (nginx
	// ssl_stapling with ssl_stapling_file). Empty: none.
	OCSPResponse string `json:"ocspResponse,omitempty"`
	// Set by the control plane.
	Status CertStatus `json:"status,omitzero"`
}

// ACMEDNS is the DNS provider an ACME certificate answers DNS-01 with, and
// the credentials its API takes. Each provider uses its own fields; the
// secret ones are never returned by the API.
type ACMEDNS struct {
	Provider DNSProvider `json:"provider"`
	// API token allowed to edit the zones' records: cloudflare (Zone.DNS
	// edit), digitalocean, desec, gandi (personal access token), duckdns,
	// linode (Domains read/write), hetzner (a Cloud API token of the project
	// with the zone).
	APIToken string `json:"apiToken,omitempty"`
	// API key and secret: porkbun, godaddy. namecheap takes the key only.
	APIKey    string `json:"apiKey,omitempty"`
	APISecret string `json:"apiSecret,omitempty"`
	// namecheap: the user the API key is of.
	APIUser string `json:"apiUser,omitempty"`
	// namecheap: the IPv4 address the control plane's requests come from,
	// which the account's API access settings must list.
	ClientIP string `json:"clientIp,omitempty"`
	// route53: an access key allowed route53:ListHostedZonesByName,
	// route53:ListResourceRecordSets and route53:ChangeResourceRecordSets.
	AccessKeyID     string `json:"accessKeyId,omitempty"`
	SecretAccessKey string `json:"secretAccessKey,omitempty"`
	// route53: AWS region of the API calls. Empty: us-east-1.
	Region string `json:"region,omitempty"`
	// rfc2136: the primary server taking dynamic updates, host:port.
	Server string `json:"server,omitempty"`
	// rfc2136: TSIG key name, algorithm (default hmac-sha256) and base64
	// secret.
	TSIGKeyName   string `json:"tsigKeyName,omitempty"`
	TSIGAlgorithm string `json:"tsigAlgorithm,omitempty"`
	TSIGSecret    string `json:"tsigSecret,omitempty"`
	// Zone holding the names, such as "example.com". Empty: found with SOA
	// lookups in public DNS.
	Zone string `json:"zone,omitempty"`
}

type DNSProvider string

const (
	DNSCloudflare   DNSProvider = "cloudflare"
	DNSRoute53      DNSProvider = "route53"
	DNSDigitalOcean DNSProvider = "digitalocean"
	DNSGandi        DNSProvider = "gandi"
	DNSGoDaddy      DNSProvider = "godaddy"
	DNSPorkbun      DNSProvider = "porkbun"
	DNSDeSEC        DNSProvider = "desec"
	DNSDuckDNS      DNSProvider = "duckdns"
	DNSRFC2136      DNSProvider = "rfc2136"
	DNSNamecheap    DNSProvider = "namecheap"
	DNSLinode       DNSProvider = "linode"
	DNSHetzner      DNSProvider = "hetzner"
)

// TSIGAlgorithms are the rfc2136 TSIG algorithms.
var TSIGAlgorithms = []string{"hmac-sha256", "hmac-sha384", "hmac-sha512", "hmac-sha224", "hmac-sha1"}

// Secrets returns pointers to d's secret fields.
func (d *ACMEDNS) Secrets() []*string {
	return []*string{&d.APIToken, &d.APIKey, &d.APISecret, &d.SecretAccessKey, &d.TSIGSecret}
}

type CertSource string

const (
	CertUpload CertSource = "upload"
	CertACME   CertSource = "acme"
)

// CertStatus is what the control plane read from the chain, or the last
// issuance error.
type CertStatus struct {
	Subject  string    `json:"subject,omitempty"`
	DNSNames []string  `json:"dnsNames,omitempty"`
	NotAfter time.Time `json:"notAfter,omitzero"`
	Error    string    `json:"error,omitempty"`
}

// Policy is a reusable setting attached to sites and routes.
type Policy struct {
	Meta
	Spec PolicySpec `json:"spec"`
}

type PolicyType string

const (
	PolicyHeaders     PolicyType = "headers"
	PolicyAccessLog   PolicyType = "accessLog"
	PolicyRateLimit   PolicyType = "rateLimit"
	PolicyConnLimit   PolicyType = "connLimit"
	PolicyBandwidth   PolicyType = "bandwidth"
	PolicyIPAccess    PolicyType = "ipAccess"
	PolicyBasicAuth   PolicyType = "basicAuth"
	PolicyForwardAuth PolicyType = "forwardAuth"
	PolicyJWT         PolicyType = "jwt"
	PolicyOIDC        PolicyType = "oidc"
	PolicyRealIP      PolicyType = "realIp"
	PolicyCompression PolicyType = "compression"
	PolicyCache       PolicyType = "cache"
	PolicyWasm        PolicyType = "wasm"
	PolicyWAF         PolicyType = "waf"
	PolicyFilters     PolicyType = "filters"
	PolicyTracing     PolicyType = "tracing"
	// The Envoy rate limit service shared by all proxies decides.
	PolicyGlobalRateLimit PolicyType = "globalRateLimit"
	PolicyCORS            PolicyType = "cors"
	PolicyAuthorization   PolicyType = "authorization"
	PolicyAdmission       PolicyType = "admission"
	// An Envoy external processing service sees and changes requests and responses.
	PolicyExternalProcessor PolicyType = "externalProcessor"
	PolicyDecompression     PolicyType = "decompression"
)

// PolicySpec carries the settings for Type and nothing else.
type PolicySpec struct {
	Type        PolicyType         `json:"type"`
	Headers     *HeadersPolicy     `json:"headers,omitempty"`
	AccessLog   *AccessLogPolicy   `json:"accessLog,omitempty"`
	RateLimit   *RateLimitPolicy   `json:"rateLimit,omitempty"`
	ConnLimit   *ConnLimitPolicy   `json:"connLimit,omitempty"`
	Bandwidth   *BandwidthPolicy   `json:"bandwidth,omitempty"`
	IPAccess    *IPAccessPolicy    `json:"ipAccess,omitempty"`
	BasicAuth   *BasicAuthPolicy   `json:"basicAuth,omitempty"`
	ForwardAuth *ForwardAuthPolicy `json:"forwardAuth,omitempty"`
	JWT         *JWTPolicy         `json:"jwt,omitempty"`
	OIDC        *OIDCPolicy        `json:"oidc,omitempty"`
	RealIP      *RealIPPolicy      `json:"realIp,omitempty"`
	Compression *CompressionPolicy `json:"compression,omitempty"`
	Cache       *CachePolicy       `json:"cache,omitempty"`
	Wasm        *WasmPolicy        `json:"wasm,omitempty"`
	WAF         *WAFPolicy         `json:"waf,omitempty"`
	Filters     *FiltersPolicy     `json:"filters,omitempty"`
	Tracing     *TracingPolicy     `json:"tracing,omitempty"`
	// Type globalRateLimit.
	GlobalRateLimit   *GlobalRateLimitPolicy   `json:"globalRateLimit,omitempty"`
	CORS              *CORSPolicy              `json:"cors,omitempty"`
	Authorization     *AuthorizationPolicy     `json:"authorization,omitempty"`
	Admission         *AdmissionPolicy         `json:"admission,omitempty"`
	ExternalProcessor *ExternalProcessorPolicy `json:"externalProcessor,omitempty"`
	Decompression     *DecompressionPolicy     `json:"decompression,omitempty"`
}

// AuthorizationPolicy answers 403 to requests its CEL expressions do not
// let pass, after basicAuth, jwt and oidc. Expressions read `request`, as
// route conditions do, and `auth`: user (basicAuth), claims (jwt),
// oidc_subject and oidc_email (oidc), cert_subject and cert_issuer of a
// verified client certificate, and of the connection principal (the SPIFFE ID
// of a mesh client), source_ip, destination_ip, destination_port and
// server_name, and request_path (before rewrites). Every authorization policy on the site and
// the route must let the request pass, also with satisfyAny.
type AuthorizationPolicy struct {
	// A request one of these holds for is denied, before allow is looked
	// at. One that cannot be evaluated, such as for a claim the token does
	// not have, denies too; has(auth.claims.x) tests for it.
	Deny []string `json:"deny,omitempty"`
	// When there are any, one must hold. One that cannot be evaluated does
	// not hold.
	Allow []string `json:"allow,omitempty"`
}

// CORSPolicy answers preflight requests with 204 before any access check
// and sets the Access-Control-* headers of the other responses, refusals
// and error pages included, in place of the upstream's and of headers
// policies'. An origin that is not allowed gets none of them. The closest
// policy applies.
type CORSPolicy struct {
	// "*", or scheme://host[:port] where the host may be "*" or start with
	// "*.", which matches one or more labels.
	AllowOrigins []string `json:"allowOrigins,omitempty"`
	// Methods, or just "*". GET, HEAD and POST need no mention.
	AllowMethods []string `json:"allowMethods,omitempty"`
	// Request header names, or just "*".
	AllowHeaders []string `json:"allowHeaders,omitempty"`
	// Response header names scripts may read, or just "*", which browsers
	// take only without allowCredentials.
	ExposeHeaders []string `json:"exposeHeaders,omitempty"`
	// Cookies and HTTP authentication may be sent.
	AllowCredentials bool `json:"allowCredentials,omitempty"`
	// How long browsers keep a preflight's answer, such as "1h". Empty:
	// their default, 5s.
	MaxAge string `json:"maxAge,omitempty"`
	// False turns CORS off below a policy that turned it on. Nil: true.
	Enabled *bool `json:"enabled,omitempty"`
}

// GlobalRateLimitPolicy asks an Envoy rate limit service (the
// envoy.service.ratelimit.v3 gRPC API, such as envoyproxy/ratelimit) about
// each request after the local limits, so every proxy shares the counts.
// Over the limit the request gets status with the service's response
// headers; a failed or late call lets it through unless failureModeDeny.
// The closest policy applies.
type GlobalRateLimitPolicy struct {
	// The service's upstream, spoken to in HTTP/2: h2c, or over TLS when the
	// upstream has tls.
	Upstream string `json:"upstream"`
	Domain   string `json:"domain"`
	// Each a list of entries; a descriptor with an entry whose value expands
	// to "" is not sent.
	Descriptors [][]RateLimitEntry `json:"descriptors"`
	// For the whole call. Default 20ms.
	Timeout string `json:"timeout,omitempty"`
	// A failed or late call answers 500 instead of letting the request pass.
	FailureModeDeny bool `json:"failureModeDeny,omitempty"`
	// Default 429.
	Status uint32 `json:"status,omitempty"`
}

// RateLimitEntry is one descriptor entry.
type RateLimitEntry struct {
	Key string `json:"key"`
	// A template, such as "$remote_addr" or "$http_x_api_key".
	Value string `json:"value"`
}

// TracingPolicy records an OpenTelemetry span for each request and sends
// the spans to a collector over OTLP/HTTP (JSON). A request with a W3C
// traceparent header continues its trace; the request sent upstream
// carries traceparent with the proxy's span as the parent. One applies:
// the closest to the route.
type TracingPolicy struct {
	// OTLP/HTTP traces endpoint, such as "http://otel-collector:4318/v1/traces".
	Endpoint string `json:"endpoint"`
	// service.name of the spans. Empty: "proxelo".
	ServiceName string `json:"serviceName,omitempty"`
	// Share of new traces recorded, such as "10%"; a request whose
	// traceparent is sampled is always recorded. Empty: "100%".
	Sampling string `json:"sampling,omitempty"`
	// Share of all requests that may be recorded, such as "50%", whatever
	// else asks for it. Empty: "100%".
	OverallSampling string `json:"overallSampling,omitempty"`
	// Share of the requests with an X-Client-Trace-Id header recorded for
	// it, such as "100%". Empty: none for that reason.
	ClientSampling string `json:"clientSampling,omitempty"`
	// Requests go upstream with the trace headers they came with, if any,
	// instead of the span's own traceparent.
	NoPropagation bool `json:"noPropagation,omitempty"`
	// Bytes of the path a span keeps. Zero: all.
	MaxPathLength uint32 `json:"maxPathLength,omitempty"`
	// Headers sent to the collector, such as an API key.
	Headers []HeaderValue `json:"headers,omitempty"`
	// Attributes added to every span.
	Attributes []SpanAttribute `json:"attributes,omitempty"`
	// False turns tracing off below a policy that turned it on. Nil: true.
	Enabled *bool `json:"enabled,omitempty"`
}

// SpanAttribute is an attribute of a span, a string.
type SpanAttribute struct {
	Name string `json:"name"`
	// Template, expanded when the request finished.
	Value string `json:"value"`
	// Value when the template expands to nothing. Empty: the attribute is
	// left out.
	Default string `json:"default,omitempty"`
}

// HeadersPolicy replaces nginx add_header, add_trailer, proxy_set_header
// and proxy_hide_header. Several headers policies merge by header name,
// the closer one winning.
type HeadersPolicy struct {
	Response HeaderOps `json:"response,omitzero"`
	// Headers of the request sent upstream.
	Request HeaderOps `json:"request,omitzero"`
	// Trailer fields of responses (nginx add_trailer); no Remove. A
	// response with a trailer for its status is sent chunked; HTTP/1.0
	// clients and HEAD requests get none, and empty values are left out.
	Trailers HeaderOps `json:"trailers,omitzero"`
}

type HeaderOps struct {
	// Header name to value template; replaces headers with that name. On
	// responses, sent only with success and redirect statuses unless Always.
	Set map[string]string `json:"set,omitempty"`
	// Added alongside existing headers of the same name.
	Add []HeaderValue `json:"add,omitempty"`
	// Names to drop.
	Remove []string `json:"remove,omitempty"`
	// Response headers only: send with every status (nginx always).
	Always bool `json:"always,omitempty"`
	// Drop the headers outer policies set or add, keeping their removals
	// (an nginx add_header or proxy_set_header at a level replaces the
	// inherited ones).
	Replace bool `json:"replace,omitempty"`
}

type HeaderValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// Response headers and trailers only: send with every status, like
	// HeaderOps.Always for this one.
	Always bool `json:"always,omitempty"`
	// In HeaderOps.Add only. "absent": only when the original message has no
	// header of this name. "present": only when it has one, which this then
	// replaces. Default: in any case, next to it.
	When string `json:"when,omitempty"`
}

// The conditions of HeaderValue.When.
const (
	HeaderAbsent  = "absent"
	HeaderPresent = "present"
)

// AccessLogPolicy is nginx access_log with log_format. One applies: the
// closest to the route.
type AccessLogPolicy struct {
	// "stdout", "stderr" or an absolute file path.
	Path string `json:"path"`
	// "combined" (default), "main", "json", or a template with nginx
	// variables.
	Format string `json:"format,omitempty"`
	// Escape values for JSON; implied by format "json".
	EscapeJSON bool `json:"escapeJson,omitempty"`
	// Values go in as they are (nginx escape=none). Not with escapeJson.
	EscapeNone bool `json:"escapeNone,omitempty"`
	// Template; a request it expands to "" or "0" for is not logged (nginx
	// access_log if=).
	If string `json:"if,omitempty"`
	// CEL expression over request, as in a route's expr, and response, with
	// its code and size (body bytes sent), such as "response.code >= 400".
	// Requests it is not true for are not logged. Not for streams.
	Expr string `json:"expr,omitempty"`
	// Lines collect in a buffer of this size per file, such as "32k", and
	// are written when it is full, after flush, and on reopen and exit
	// (nginx access_log buffer=). Empty: each line as its request
	// finishes; with gzip, 64k. Logs to one file must agree on buffer,
	// flush and gzip.
	Buffer string `json:"buffer,omitempty"`
	// Longest time a buffered line waits, such as "5s" (nginx flush=).
	// Needs buffer.
	Flush string `json:"flush,omitempty"`
	// Each write is one gzip member at this level, 1 to 9 (nginx gzip).
	// Zero: plain.
	Gzip uint32 `json:"gzip,omitempty"`
	// Also a line when the request arrives, before its policies run. What is
	// not known yet logs as "-". HTTP only.
	OnRequest bool `json:"onRequest,omitempty"`
	// Also a line when the connection switched protocols, such as to
	// WebSocket. HTTP only.
	OnUpgrade bool `json:"onUpgrade,omitempty"`
	// Also a line this often while the request runs, such as "10s". HTTP
	// only.
	Interval string `json:"interval,omitempty"`
	// False turns logging off for the routes it applies to.
	Enabled *bool `json:"enabled,omitempty"`
}

// RateLimitPolicy is nginx limit_req_zone with limit_req: a leaky bucket
// per key. Each policy is one zone; every route it applies to shares the
// zone's counters. All rate limits that apply are checked.
type RateLimitPolicy struct {
	// Template for the key, "$binary_remote_addr" by default. Requests whose
	// key is empty are not limited.
	Key string `json:"key,omitempty"`
	// Such as "10r/s" or "30r/m".
	Rate string `json:"rate"`
	// Requests over the rate that wait (or pass, up to Delay) instead of
	// being rejected.
	Burst uint32 `json:"burst,omitempty"`
	// Excess requests passed without waiting (nginx delay). NoDelay passes
	// the whole burst.
	Delay   uint32 `json:"delay,omitempty"`
	NoDelay bool   `json:"noDelay,omitempty"`
	// Status for rejected requests, 503 by default.
	Status uint32 `json:"status,omitempty"`
	// Count and log, but never delay or reject.
	DryRun bool `json:"dryRun,omitempty"`
	// Keys kept per proxy; when full, idle keys are dropped. Default 16384.
	MaxKeys uint32 `json:"maxKeys,omitempty"`
}

// ConnLimitPolicy is nginx limit_conn_zone with limit_conn: requests in
// progress per key.
type ConnLimitPolicy struct {
	// Template for the key, "$binary_remote_addr" by default.
	Key string `json:"key,omitempty"`
	Max uint32 `json:"max"`
	// Status for rejected requests, 503 by default.
	Status  uint32 `json:"status,omitempty"`
	DryRun  bool   `json:"dryRun,omitempty"`
	MaxKeys uint32 `json:"maxKeys,omitempty"`
	// Hold a connection over the limit this long before closing it, so that a
	// client cannot retry at once. Only for a site's connectionPolicies and the
	// policies of a stream's routes.
	Delay string `json:"delay,omitempty"`
}

// ExternalProcessorPolicy hands requests and responses to an Envoy external
// processing service (envoy.service.ext_proc.v3.ExternalProcessor, gRPC),
// which may change them or answer itself. It runs among the wasm policies, in
// their order.
type ExternalProcessorPolicy struct {
	Upstream string `json:"upstream"`
	// For each answer, "200ms" by default.
	Timeout string `json:"timeout,omitempty"`
	// When the service fails or is late, go on without it. Otherwise the
	// request gets statusOnError, or 504 when it is late.
	FailOpen bool `json:"failOpen,omitempty"`
	// 500 by default.
	StatusOnError uint32 `json:"statusOnError,omitempty"`
	// Leave out the request's or the response's headers.
	SkipRequestHeaders  bool `json:"skipRequestHeaders,omitempty"`
	SkipResponseHeaders bool `json:"skipResponseHeaders,omitempty"`
	// Send bodies, whole. A larger one than maxBody gets 413, or 500 for a
	// response.
	RequestBody  bool `json:"requestBody,omitempty"`
	ResponseBody bool `json:"responseBody,omitempty"`
	// Send the bodies in pieces as they arrive instead, of any length.
	StreamRequestBody  bool `json:"streamRequestBody,omitempty"`
	StreamResponseBody bool `json:"streamResponseBody,omitempty"`
	RequestTrailers    bool `json:"requestTrailers,omitempty"`
	ResponseTrailers   bool `json:"responseTrailers,omitempty"`
	// "1m" by default.
	MaxBody string `json:"maxBody,omitempty"`
	// What the service may change. By default everything but the host, the
	// method, the scheme and x-envoy headers.
	MutationRules *HeaderMutationRules `json:"mutationRules,omitempty"`
	// Regular expressions of the lowercase names of the headers and trailers
	// to send, all by default, and of those to leave out.
	ForwardHeaders  []string `json:"forwardHeaders,omitempty"`
	WithheldHeaders []string `json:"withheldHeaders,omitempty"`
	// Sent once each, with the first message about the request and the first
	// about the response.
	RequestAttributes  []ProcessorAttribute `json:"requestAttributes,omitempty"`
	ResponseAttributes []ProcessorAttribute `json:"responseAttributes,omitempty"`
	// The longest time the service may ask for in place of timeout, for the
	// answer it is working on. Empty: it may not.
	MaxTimeout string `json:"maxTimeout,omitempty"`
	// An answer to the client from the service is a failure of the service.
	DisableImmediateResponse bool `json:"disableImmediateResponse,omitempty"`
	// The service may change what it is sent of a request, to one of
	// allowedModes or, without any, to anything.
	AllowModeOverride bool             `json:"allowModeOverride,omitempty"`
	AllowedModes      []ProcessingMode `json:"allowedModes,omitempty"`
	// Namespaces of the metadata the request's filters share, such as Lua's
	// dynamicMetadata: those sent to the service with each message, and those
	// its answers may set keys of.
	ForwardMetadata []string `json:"forwardMetadata,omitempty"`
	ReceiveMetadata []string `json:"receiveMetadata,omitempty"`
}

// HeaderMutationRules decide which headers an external processing service may
// change. Headers that frame the message never change.
type HeaderMutationRules struct {
	// Also the host, the method and the scheme.
	AllowAllRouting bool `json:"allowAllRouting,omitempty"`
	// Also x-envoy headers.
	AllowEnvoy bool `json:"allowEnvoy,omitempty"`
	// No header that starts with a colon.
	DisallowSystem bool `json:"disallowSystem,omitempty"`
	DisallowAll    bool `json:"disallowAll,omitempty"`
	// Regular expressions of lowercase names, which come before the settings
	// above, disallowExpression first.
	AllowExpression    string `json:"allowExpression,omitempty"`
	DisallowExpression string `json:"disallowExpression,omitempty"`
	// A change that is not allowed is a failure of the service rather than
	// ignored.
	DisallowIsError bool `json:"disallowIsError,omitempty"`
}

// ProcessorAttribute is a value for an external processing service.
type ProcessorAttribute struct {
	Name string `json:"name"`
	// Template. An empty value is left out.
	Value string `json:"value"`
	// Send a number rather than a string.
	Number bool `json:"number,omitempty"`
}

// ProcessingMode is what an external processing service is sent.
type ProcessingMode struct {
	SkipRequestHeaders  bool `json:"skipRequestHeaders,omitempty"`
	SkipResponseHeaders bool `json:"skipResponseHeaders,omitempty"`
	RequestBody         bool `json:"requestBody,omitempty"`
	ResponseBody        bool `json:"responseBody,omitempty"`
	StreamRequestBody   bool `json:"streamRequestBody,omitempty"`
	StreamResponseBody  bool `json:"streamResponseBody,omitempty"`
	RequestTrailers     bool `json:"requestTrailers,omitempty"`
	ResponseTrailers    bool `json:"responseTrailers,omitempty"`
}

// AdmissionPolicy turns a growing share of the requests for an upstream away
// with 503 while too few succeed, as Envoy's admission_control filter. Each
// proxy counts for itself, over all routes under the policy. The closest
// policy applies.
type AdmissionPolicy struct {
	// How long a request counts, "30s" by default.
	Window string `json:"window,omitempty"`
	// Success rate below which requests are turned away, "95%" by default.
	Threshold string `json:"threshold,omitempty"`
	// At least 1, the default: the share grows linearly. Higher turns more
	// away at the same success rate.
	Aggression float64 `json:"aggression,omitempty"`
	// None is turned away below this many requests per second on average.
	MinRPS uint32 `json:"minRps,omitempty"`
	// Share turned away at most, "80%" by default.
	MaxRejection string `json:"maxRejection,omitempty"`
	// Statuses that are successes, below 500 by default.
	HTTPSuccess []StatusRange `json:"httpSuccess,omitempty"`
	// The grpc-status values that are successes, for gRPC responses. By
	// default all but 4, 8, 10, 13, 14 and 15.
	GRPCSuccess []uint32 `json:"grpcSuccess,omitempty"`
}

// StatusRange is the statuses from First to Last, both included.
type StatusRange struct {
	First uint32 `json:"first"`
	Last  uint32 `json:"last"`
}

// BandwidthPolicy is nginx limit_rate and limit_rate_after: the response
// body rate of each request. The closest policy applies. With shared, all
// requests under the policy divide one rate per proxy instead, and every
// such policy applies.
type BandwidthPolicy struct {
	// Such as "100k" or "1m" bytes per second.
	Rate string `json:"rate"`
	// Sent at full speed first, such as "500k". Not with shared.
	After string `json:"after,omitempty"`
	// The bodies that divide the rate: "request", "response" or "both".
	// Empty: the rate is for each response.
	Shared string `json:"shared,omitempty"`
}

// IPAccessPolicy is nginx allow and deny. Rules of all policies that apply
// are checked in order, outermost first; the first match decides and no
// match allows. A denied request gets 403.
type IPAccessPolicy struct {
	Rules []IPRule `json:"rules"`
	// Drop the rules of outer policies (nginx allow and deny at a level
	// replace the inherited ones).
	Replace bool `json:"replace,omitempty"`
}

type IPRule struct {
	// "allow" or "deny".
	Action string `json:"action"`
	// CIDR, address, or "all".
	From string `json:"from"`
}

// BasicAuthPolicy is nginx auth_basic with the users inline. The closest
// policy applies.
type BasicAuthPolicy struct {
	// False removes the one inherited; the other fields are then unused.
	Enabled *bool       `json:"enabled,omitempty"`
	Realm   string      `json:"realm"`
	Users   []BasicUser `json:"users"`
}

type BasicUser struct {
	Name string `json:"name"`
	// A hash as htpasswd or openssl passwd makes: bcrypt, $apr1$, $1$, $5$,
	// $6$, {SHA} or {SSHA}; or as Caddy's basic_auth takes: an Argon2id PHC
	// string ($argon2id$...) or its scrypt (N=32768, r=8, p=1) as
	// "{SCRYPT}<base64 salt>$<base64 key>".
	Hash string `json:"hash"`
}

// ForwardAuthPolicy is nginx auth_request: an upstream decides whether to
// serve each request. It gets a GET with the request headers and
// X-Forwarded-Method, -Proto, -Host and -Uri; 2xx allows, 401 and 403 are
// sent to the client, anything else is a 500. With GRPC the upstream is an
// Envoy ext_authz service instead. The closest policy applies.
type ForwardAuthPolicy struct {
	// False removes the one inherited; the other fields are then unused.
	Enabled  *bool  `json:"enabled,omitempty"`
	Upstream string `json:"upstream"`
	// Path and query of the check, a template. Default "/".
	URI string `json:"uri,omitempty"`
	// Default 60s.
	Timeout string `json:"timeout,omitempty"`
	// Response headers of a successful check added to the request sent
	// upstream; also variables $auth_resp_<name>.
	CopyHeaders []string `json:"copyHeaders,omitempty"`
	// Call envoy.service.auth.v3.Authorization/Check over HTTP/2 (h2c, or
	// TLS when the upstream has tls). The service's answer sets the request
	// and response headers to change, and a denial's status, headers and
	// body; uri, copyHeaders, original and passDenial do not apply.
	GRPC bool `json:"grpc,omitempty"`
	// Send the service only the client headers in requestHeaders, and over
	// HTTP Authorization. Default: all of them.
	LimitHeaders   bool     `json:"limitHeaders,omitempty"`
	RequestHeaders []string `json:"requestHeaders,omitempty"`
	// Send the request body along, up to this size such as "64k"; a larger
	// one is answered 413. Empty: the body is not sent.
	MaxBody string `json:"maxBody,omitempty"`
	// Let requests through when the check fails or is late.
	FailureModeAllow bool `json:"failureModeAllow,omitempty"`
	// The answer when the check fails or is late, 400 to 599. When set, a
	// 5xx of the service counts as a failed check too. Default: 500.
	StatusOnError uint32 `json:"statusOnError,omitempty"`
	// Check with the client's method and Host rather than GET and the
	// upstream's host.
	Original bool `json:"original,omitempty"`
	// Send any answer but 2xx to the client as it is, with its headers and
	// body, such as a redirect to a login page.
	PassDenial bool `json:"passDenial,omitempty"`
	// Variables set in order once the service has answered, whatever its
	// answer (nginx auth_request_set). In the values $upstream_http_*,
	// $upstream_cookie_* and $upstream_status are those of the service's
	// answer. Not with grpc or in a site's preRouting.
	Sets []RewriteSet `json:"sets,omitempty"`
}

// JWTPolicy is nginx auth_jwt: requests need a JSON Web Token signed by
// one of the keys, unexpired and, when set, from the issuer for one of the
// audiences. Others get 401 with WWW-Authenticate: Bearer. The claims are
// variables $jwt_claim_<name> and the token header $jwt_header_<name>.
// The closest policy applies.
type JWTPolicy struct {
	// False removes the one inherited; the other fields are then unused.
	Enabled *bool `json:"enabled,omitempty"`
	// Realm of the challenge. Default "proxelo".
	Realm string `json:"realm,omitempty"`
	// A template giving the token, for example "$cookie_token". Default:
	// the Bearer credentials of the Authorization header.
	Token string `json:"token,omitempty"`
	// A JSON Web Key Set (RFC 7517) with the signing keys.
	JWKS string `json:"jwks,omitempty"`
	// Or where to fetch it; both may be set.
	JWKSURL string `json:"jwksUrl,omitempty"`
	// How long fetched keys are kept. Default 1h.
	KeyCache string `json:"keyCache,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	// The aud claim must hold one of these.
	Audiences []string `json:"audiences,omitempty"`
	// Clock skew allowed for exp and nbf.
	Leeway string `json:"leeway,omitempty"`
	// Tokens of several issuers, instead of the one the fields above
	// describe; only realm still applies. Without a required rule, a request
	// passes with no token, or with one that any of the rules takes. With
	// one, every required rule must find a valid token and none a bad one.
	Rules []JWTRule `json:"rules,omitempty"`
}

// JWTRule is one issuer's tokens.
type JWTRule struct {
	// The signing keys, inline or where to fetch them: a JSON Web Key Set or
	// an OpenID discovery document. Without either no token is valid.
	JWKS      string   `json:"jwks,omitempty"`
	JWKSURL   string   `json:"jwksUrl,omitempty"`
	KeyCache  string   `json:"keyCache,omitempty"`
	Issuer    string   `json:"issuer,omitempty"`
	Audiences []string `json:"audiences,omitempty"`
	Leeway    string   `json:"leeway,omitempty"`
	// Where tokens are looked for; every one found must be valid. Default:
	// the Bearer credentials of Authorization and the query argument
	// access_token.
	Headers []JWTHeader `json:"headers,omitempty"`
	Params  []string    `json:"params,omitempty"`
	Cookies []string    `json:"cookies,omitempty"`
	// Refuse requests without a token.
	Required bool `json:"required,omitempty"`
	// Leave a valid token in the header or query argument it came in.
	// Default: it is removed.
	Forward bool `json:"forward,omitempty"`
	// Request header set to the payload of the token, base64url.
	PayloadHeader string `json:"payloadHeader,omitempty"`
	// Request headers set to claims.
	ClaimHeaders []JWTClaimHeader `json:"claimHeaders,omitempty"`
	// Claims that are lists separated by spaces, for authorization policies.
	SpaceDelimitedClaims []string `json:"spaceDelimitedClaims,omitempty"`
}

// JWTHeader is a header holding a token after a prefix such as "Bearer ".
type JWTHeader struct {
	Name   string `json:"name"`
	Prefix string `json:"prefix,omitempty"`
}

// JWTClaimHeader sets a header to a claim; "." separates nested names.
type JWTClaimHeader struct {
	Header string `json:"header"`
	Claim  string `json:"claim"`
}

// OIDCPolicy signs users in with an OpenID Connect provider before their
// requests are served: the authorization code flow with PKCE, then a
// signed session cookie. The user's sub and email are variables $oidc_sub
// and $oidc_email. The closest policy applies.
type OIDCPolicy struct {
	// False removes the one inherited; the other fields are then unused.
	Enabled *bool `json:"enabled,omitempty"`
	// The provider, found through <issuer>/.well-known/openid-configuration.
	Issuer   string `json:"issuer"`
	ClientID string `json:"clientId"`
	// Never returned by the API; empty on update keeps the stored one.
	ClientSecret string `json:"clientSecret,omitempty"`
	// Where the provider sends users back, a path on the site or a URL
	// whose path reaches a route with this policy. Default "/oidc_callback".
	RedirectURI string `json:"redirectUri,omitempty"`
	// Default ["openid"]; "openid" is always asked for.
	Scopes []string `json:"scopes,omitempty"`
	// Session cookie name. Default "proxelo_oidc".
	Cookie string `json:"cookie,omitempty"`
	// Default 8h.
	SessionTimeout string `json:"sessionTimeout,omitempty"`
	// A path that signs the user out, then goes to the provider's logout
	// or to PostLogoutURI.
	LogoutURI     string `json:"logoutUri,omitempty"`
	PostLogoutURI string `json:"postLogoutUri,omitempty"`
}

// RealIPPolicy is nginx set_real_ip_from, real_ip_header and
// real_ip_recursive: the client address is taken from a header that
// trusted proxies set. It applies to the whole site, before the route is
// chosen, so only site policies may be realIp.
type RealIPPolicy struct {
	// Trusted proxies, as CIDRs or addresses.
	From []string `json:"from"`
	// Default "X-Real-IP"; "X-Forwarded-For" is read from the right;
	// "proxy_protocol" takes the PROXY protocol source of a listener with
	// proxyProtocol.
	Header string `json:"header,omitempty"`
	// Skip trusted addresses from the right of the header.
	Recursive bool `json:"recursive,omitempty"`
	// After the above, as Envoy: the client is the address this many places
	// from the right of X-Forwarded-For, 1 being the last, whoever sent it.
	// Without a valid one there the client stays. 0: not read.
	ForwardedHop uint32 `json:"forwardedHop,omitempty"`
	// In place of forwardedHop: for a client in these CIDRs, the last address
	// of X-Forwarded-For outside of them, or the first when all are inside.
	ForwardedFrom []string `json:"forwardedFrom,omitempty"`
}

// DecompressionPolicy decodes encoded bodies as they pass, as Envoy's
// decompressor filter: requests before the plugins see them, responses after.
// The closest policy applies.
type DecompressionPolicy struct {
	// At most one for each encoding.
	Decoders []Decoder `json:"decoders"`
}

// Decoder decodes the bodies of one encoding.
type Decoder struct {
	// "gzip", "br" or "zstd".
	Encoding string `json:"encoding"`
	// Which bodies to decode, at least one of the two.
	Request  bool `json:"request,omitempty"`
	Response bool `json:"response,omitempty"`
	// Decode in spite of Cache-Control: no-transform.
	RequestNoTransform  bool `json:"requestNoTransform,omitempty"`
	ResponseNoTransform bool `json:"responseNoTransform,omitempty"`
	// Add the encoding to the Accept-Encoding the upstream gets. Needs
	// response.
	Advertise bool `json:"advertise,omitempty"`
	// Refuse a body that decodes to more than this many times its encoded
	// size: 400 for a request, a cut connection for a response. 0: no limit.
	MaxRatio uint32 `json:"maxRatio,omitempty"`
}

// CompressionPolicy is nginx gzip, gzip_static and gunzip, plus brotli and
// zstd. The closest policy applies.
type CompressionPolicy struct {
	// Dynamic encodings in order of preference: "gzip", "br", "zstd". The
	// first one the client accepts is used. Empty: none, only static and
	// gunzip apply.
	Encodings []string `json:"encodings,omitempty"`
	// Media types encoded besides text/html, or "*" for any (nginx
	// gzip_types).
	Types []string `json:"types,omitempty"`
	// Responses shorter than this are sent as is, such as "1k" (nginx
	// gzip_min_length). Empty: 20 bytes.
	MinLength string `json:"minLength,omitempty"`
	// gzip 1-9 (default 1), br 0-11 (default 6), zstd 1-22 (default 3).
	GzipLevel   uint32  `json:"gzipLevel,omitempty"`
	BrotliLevel *uint32 `json:"brotliLevel,omitempty"`
	ZstdLevel   uint32  `json:"zstdLevel,omitempty"`
	// Encode responses to requests with Via when one of these holds (nginx
	// gzip_proxied): "expired", "no-cache", "no-store", "private",
	// "no_last_modified", "no_etag", "auth", "any". Empty: never.
	Proxied []string `json:"proxied,omitempty"`
	// Send Vary: Accept-Encoding (nginx gzip_vary).
	Vary bool `json:"vary,omitempty"`
	// Serve file.gz next to a static file: "on" to clients that accept
	// gzip, "always" to all (nginx gzip_static).
	Static string `json:"static,omitempty"`
	// Decode gzip responses for clients that do not accept gzip (nginx
	// gunzip).
	Gunzip bool `json:"gunzip,omitempty"`
	// Also encode for HTTP/1.0 clients (nginx gzip_http_version 1.0).
	HTTP10 bool `json:"http10,omitempty"`
	// PCRE2 pattern; clients whose User-Agent matches get plain responses
	// (nginx gzip_disable).
	Disable string `json:"disable,omitempty"`
	// MSIE 4 to 6 before SP2 get plain responses (nginx gzip_disable
	// msie6).
	DisableMSIE6 bool `json:"disableMsie6,omitempty"`
}

// FiltersPolicy holds response body filters. Each filter is taken from the
// closest policy that sets it, as nginx merges each module on its own.
type FiltersPolicy struct {
	Sub      *SubFilter      `json:"sub,omitempty"`
	SSI      *SSIFilter      `json:"ssi,omitempty"`
	Addition *AdditionFilter `json:"addition,omitempty"`
	Userid   *UseridFilter   `json:"userid,omitempty"`
	Charset  *CharsetFilter  `json:"charset,omitempty"`
	Image    *ImageFilter    `json:"image,omitempty"`
	XSLT     *XSLTFilter     `json:"xslt,omitempty"`
}

// ImageFilter is nginx image_filter with its image_filter_* settings: whole
// JPEG, GIF, PNG and WebP responses checked, measured, resized, cropped or
// rotated as nginx does with libgd. Other responses get 415. Mode "off"
// turns off an image filter inherited from further out.
type ImageFilter struct {
	Mode ImageMode `json:"mode"`
	// Resize and crop bounds in pixels, "-" for any; they may use
	// variables. Other values that are not positive numbers answer 415.
	Width  string `json:"width,omitempty"`
	Height string `json:"height,omitempty"`
	// Counterclockwise rotation: 90, 180 or 270, or variables. Rotate mode
	// needs it; resize and crop rotate after scaling when it is set.
	Angle string `json:"angle,omitempty"`
	// Positive numbers or variables. Empty: 75 and 80.
	JPEGQuality string `json:"jpegQuality,omitempty"`
	WebPQuality string `json:"webpQuality,omitempty"`
	// Percent, or variables. Empty: none.
	Sharpen string `json:"sharpen,omitempty"`
	// Palette images lose their transparent color.
	NoTransparency bool `json:"noTransparency,omitempty"`
	// Progressive JPEG, interlaced PNG and GIF.
	Interlace bool `json:"interlace,omitempty"`
	// Largest response read, as a size such as "2m". Empty: 1m.
	Buffer string `json:"buffer,omitempty"`
}

type ImageMode string

// XSLTFilter is nginx xslt_stylesheet with xslt_param, xslt_string_param,
// xslt_types, xml_entities, xml_external_entities and xslt_last_modified:
// responses of the listed types are parsed as XML and transformed by each
// stylesheet in turn. A document that is not well-formed or a failed
// transform answers 500.
type XSLTFilter struct {
	// Applied in order; the last one's xsl:output gives the type.
	Sheets []XSLTSheet `json:"sheets"`
	// Parameters of every stylesheet, before each one's own.
	Params []XSLTParam `json:"params,omitempty"`
	// Response media types transformed besides text/xml, or "*".
	Types []string `json:"types,omitempty"`
	// DTD file whose entities documents may use.
	Entities string `json:"entities,omitempty"`
	// Entities may load external files by system identifier.
	ExternalEntities bool `json:"externalEntities,omitempty"`
	// Keep Last-Modified and a weak ETag on transformed responses.
	LastModified bool `json:"lastModified,omitempty"`
}

type XSLTSheet struct {
	// Stylesheet file, read when the configuration is applied.
	Path string `json:"path"`
	// name=value pairs joined by ":", values URL-escaped XPath expressions;
	// each item may hold variables.
	Params []string `json:"params,omitempty"`
}

type XSLTParam struct {
	Name string `json:"name"`
	// May hold variables.
	Value string `json:"value"`
	// The value is a string, not an XPath expression (xslt_string_param).
	String bool `json:"string,omitempty"`
}

const (
	ImageOff    ImageMode = "off"
	ImageTest   ImageMode = "test"
	ImageSize   ImageMode = "size"
	ImageRotate ImageMode = "rotate"
	ImageResize ImageMode = "resize"
	ImageCrop   ImageMode = "crop"
)

// CharsetFilter is nginx charset, source_charset, override_charset,
// charset_types and charset_map: the charset added to Content-Type, and
// responses recoded to it from Source.
type CharsetFilter struct {
	// Added to Content-Type as "; charset=". "off" turns off a charset
	// filter inherited from further out.
	Charset string `json:"charset"`
	// The charset of responses that state none. Recoding to Charset needs
	// a Map between the two.
	Source string `json:"source,omitempty"`
	// Also recode responses that state a charset (override_charset).
	Override bool `json:"override,omitempty"`
	// Media types besides text/html, or "*" for any. Empty: nginx's
	// charset_types default (text/html, text/xml, text/plain,
	// text/vnd.wap.wml, application/javascript, application/rss+xml).
	Types []string    `json:"types,omitempty"`
	Map   *CharsetMap `json:"map,omitempty"`
}

// CharsetMap is one nginx charset_map: how the bytes of From stand for
// characters of To, used for recoding either way.
type CharsetMap struct {
	// A charset other than UTF-8.
	From string `json:"from"`
	To   string `json:"to"`
	// A byte of From as two hex digits to the To byte as two hex digits,
	// or to the UTF-8 bytes in hex when To is "utf-8" ("C0": "D18E").
	// Unlisted bytes below 80 are themselves; the others become "?".
	Bytes map[string]string `json:"bytes"`
}

// SubFilter is nginx sub_filter with sub_filter_once, sub_filter_types and
// sub_filter_last_modified: text replaced in responses, matched without
// regard to case. No pairs turns off a sub filter inherited from further
// out.
type SubFilter struct {
	Pairs []SubPair `json:"pairs,omitempty"`
	// Replace every occurrence, not only the first (sub_filter_once off).
	All bool `json:"all,omitempty"`
	// Media types besides text/html, or "*" for any.
	Types []string `json:"types,omitempty"`
	// Keep Last-Modified and send ETag weak.
	LastModified bool `json:"lastModified,omitempty"`
}

// SubPair is one sub_filter: both are templates with variables such as
// $host; a match empty once expanded is skipped.
type SubPair struct {
	Match       string `json:"match"`
	Replacement string `json:"replacement"`
}

type UseridMode string

const (
	// Only read the cookie into $uid_got (userid log).
	UseridLog UseridMode = "log"
	// Set version 1 cookies (userid v1).
	UseridV1 UseridMode = "v1"
	// Set version 2 cookies (userid on).
	UseridOn UseridMode = "on"
	// Turn off a userid filter inherited from further out (userid off).
	UseridOff UseridMode = "off"
)

// UseridFilter is nginx userid with its userid_* settings: a visitor
// cookie and the $uid_got and $uid_set variables.
type UseridFilter struct {
	Mode UseridMode `json:"mode"`
	// Cookie name. Empty: "uid".
	Name string `json:"name,omitempty"`
	// Empty: no Domain attribute.
	Domain string `json:"domain,omitempty"`
	// Empty: "/".
	Path string `json:"path,omitempty"`
	// Cookie lifetime such as "365d" in seconds, or "max" for 2037.
	// Empty: a session cookie.
	Expires  string `json:"expires,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
	HTTPOnly bool   `json:"httpOnly,omitempty"`
	// "strict", "lax" or "none".
	SameSite string `json:"sameSite,omitempty"`
	// Sent as a P3P header.
	P3P string `json:"p3p,omitempty"`
	// First word of new identifiers (userid_service). Nil: the server's
	// IPv4 address for version 2, 0 for version 1.
	Service *uint32 `json:"service,omitempty"`
	// A letter, digit or "=" written into cookies (userid_mark).
	Mark string `json:"mark,omitempty"`
}

// SSIFilter is nginx ssi with ssi_silent_errors, ssi_types,
// ssi_value_length and ssi_last_modified: include (virtual and file), echo,
// set, if/elif/else/endif, config and block commands in responses.
type SSIFilter struct {
	// False turns off an ssi filter inherited from further out (ssi off).
	Enabled *bool `json:"enabled,omitempty"`
	// Leave no "[an error occurred while processing the directive]".
	SilentErrors bool `json:"silentErrors,omitempty"`
	// Media types processed besides text/html, or "*" for any.
	Types []string `json:"types,omitempty"`
	// Keep Last-Modified and send ETag weak.
	LastModified bool `json:"lastModified,omitempty"`
	// Longest parameter value in bytes. Zero: 256.
	ValueLength uint32 `json:"valueLength,omitempty"`
}

// AdditionFilter is nginx add_before_body, add_after_body and
// addition_types: the answers of subrequests to these paths around 200
// responses. Both paths empty turns off an addition filter inherited from
// further out.
type AdditionFilter struct {
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	// Media types besides text/html, or "*" for any.
	Types []string `json:"types,omitempty"`
}

// CachePolicy is nginx proxy_cache_path with proxy_cache and the
// proxy_cache_* directives. Each policy is one cache zone shared by every
// proxy route it applies to; the closest policy applies. Other routes
// ignore it.
type CachePolicy struct {
	// Directory of the entries. Relative or empty: under the proxy data
	// directory in proxy/cache, named after the policy ID by default.
	Path string `json:"path,omitempty"`
	// Subdirectory name lengths, each 1 or 2, at most three (nginx
	// levels=1:2). Default [1, 2].
	Levels []uint32 `json:"levels,omitempty"`
	// Disk size at most, such as "1g"; least recently used entries go
	// first. Empty: unlimited.
	MaxSize string `json:"maxSize,omitempty"`
	// Entries kept at most (keys_zone). Default 100000.
	MaxEntries uint32 `json:"maxEntries,omitempty"`
	// Entries not used for this long are removed. Default "10m".
	Inactive string `json:"inactive,omitempty"`
	// Template. Default "$scheme$proxy_host$request_uri".
	Key string `json:"key,omitempty"`
	// Freshness by status when the upstream does not say
	// (proxy_cache_valid). Responses without either are not stored.
	Valid []CacheValid `json:"valid,omitempty"`
	// Methods cached. Default GET and HEAD.
	Methods []string `json:"methods,omitempty"`
	// Requests for a key before its response is stored. Default 1.
	MinUses uint32 `json:"minUses,omitempty"`
	// CEL expressions over request, as route matches. Bypass answers from
	// the upstream and still stores (proxy_cache_bypass); noStore does not
	// store (proxy_no_cache).
	Bypass  string `json:"bypass,omitempty"`
	NoStore string `json:"noStore,omitempty"`
	// Templates with the same effects, each true when it expands to
	// something other than "" and "0", as nginx tests the arguments of
	// proxy_cache_bypass and proxy_no_cache. noStoreWhen is expanded once
	// the upstream has answered, so it can use $upstream_http_*.
	BypassWhen  []string `json:"bypassWhen,omitempty"`
	NoStoreWhen []string `json:"noStoreWhen,omitempty"`
	// One request per key goes upstream; the others wait up to lockTimeout
	// (default "5s") for its response.
	Lock        bool   `json:"lock,omitempty"`
	LockTimeout string `json:"lockTimeout,omitempty"`
	// When an expired entry answers instead (proxy_cache_use_stale):
	// "error", "timeout", "updating", "http_500", "http_502", "http_503",
	// "http_504", "http_403", "http_404", "http_429".
	UseStale []string `json:"useStale,omitempty"`
	// Answer expired entries at once and refresh after; needs useStale
	// "updating".
	BackgroundUpdate bool `json:"backgroundUpdate,omitempty"`
	// Refresh expired entries with conditional requests.
	Revalidate bool `json:"revalidate,omitempty"`
	// Upstream headers whose caching instructions are ignored:
	// "X-Accel-Expires", "Expires", "Cache-Control", "Set-Cookie", "Vary".
	Ignore []string `json:"ignore,omitempty"`
	// HEAD goes upstream as HEAD, not GET (proxy_cache_convert_head off).
	KeepHead bool `json:"keepHead,omitempty"`
	// Fetch and store ranges of this size apart, such as "1m" (nginx
	// slice); the key gets $slice_range when it is the default. Valid times
	// should include 206.
	Slice string `json:"slice,omitempty"`
	// False turns caching off for the routes it applies to (proxy_cache
	// off); the other settings are then unused.
	Enabled *bool `json:"enabled,omitempty"`
}

// WasmPolicy runs a proxy-wasm (ABI 0.2) plugin in the access phase of the
// routes it applies to: it sees the request headers and, with requestBody,
// the body, then the response headers, and may answer itself. Every wasm
// and waf policy that applies runs, outermost first.
type WasmPolicy struct {
	// SHA-256 of an uploaded module, lowercase hex.
	Module string `json:"module"`
	// Root ID, which picks one of several plugins in a module, and the
	// plugin's name. Default: no root ID, and the policy's name.
	PluginName string `json:"pluginName,omitempty"`
	// Plugin configuration, often JSON.
	Configuration string `json:"configuration,omitempty"`
	// VM configuration.
	VMConfiguration string `json:"vmConfiguration,omitempty"`
	// Environment variables of the plugin's VM.
	Env map[string]string `json:"env,omitempty"`
	// Names of the proxy's own environment variables the VM gets too. One
	// the proxy lacks or env sets is left out.
	HostEnv []string `json:"hostEnv,omitempty"`
	// When the plugin sees the request: "authn" before tokens are
	// verified, "authz" after that and before authorization. Default: after
	// every access check. Within a phase plugins run outermost first.
	Phase string `json:"phase,omitempty"`
	// A plugin that does not start fails its requests, as failOpen says,
	// instead of having the proxies refuse the revision.
	FailLate bool `json:"failLate,omitempty"`
	// Buffer the request body for the plugin, up to maxBody (default "1m").
	RequestBody bool `json:"requestBody,omitempty"`
	// Buffer response bodies for the plugin, up to maxBody. A longer one, or
	// a stream of events, passes without the plugin seeing it.
	ResponseBody bool   `json:"responseBody,omitempty"`
	MaxBody      string `json:"maxBody,omitempty"`
	// Memory of one instance at most. Default "256m".
	MaxMemory string `json:"maxMemory,omitempty"`
	// Time one callback may run. Default "1s".
	Timeout string `json:"timeout,omitempty"`
	// When the plugin fails, pass the request on instead of answering 500.
	FailOpen bool `json:"failOpen,omitempty"`
	// Upstreams the plugin may call over HTTP, by the name it calls them.
	Upstreams map[string]string `json:"upstreams,omitempty"`
}

// WAFPolicy filters requests with the Coraza web application firewall,
// ModSecurity rules with the OWASP Core Rule Set, run as a proxy-wasm
// plugin. In detect mode matches are only logged; block answers 403.
type WAFPolicy struct {
	// SHA-256 of an uploaded coraza-proxy-wasm module, lowercase hex.
	Module string `json:"module"`
	// "detect" (default) or "block".
	Mode string `json:"mode,omitempty"`
	// Leave out the OWASP Core Rule Set; only rules apply.
	NoCRS bool `json:"noCrs,omitempty"`
	// CRS paranoia level 1 (default) to 4.
	Paranoia uint32 `json:"paranoia,omitempty"`
	// Inbound anomaly score that blocks. Default 5.
	AnomalyThreshold uint32 `json:"anomalyThreshold,omitempty"`
	// More ModSecurity directives (SecLang), one per entry, after the CRS.
	Rules []string `json:"rules,omitempty"`
	// Rules turned off, everywhere or under a path.
	Exceptions []WAFException `json:"exceptions,omitempty"`
	// Inspect the request body, up to maxBody (default "1m").
	RequestBody bool   `json:"requestBody,omitempty"`
	MaxBody     string `json:"maxBody,omitempty"`
	// When the firewall fails, pass the request on instead of answering 500.
	FailOpen bool `json:"failOpen,omitempty"`
	// When the firewall sees the request, as a wasm policy's phase: "authn"
	// is before tokens are verified and users signed in.
	Phase string `json:"phase,omitempty"`
	// What a refused request gets. Nil: the firewall's own answer, 403
	// without a body.
	Denial *WAFDenial `json:"denial,omitempty"`
}

// WAFDenial is the response to a request the firewall refuses.
type WAFDenial struct {
	// 400 to 599. Zero: the firewall's.
	Status uint32 `json:"status,omitempty"`
	// Default "text/plain".
	ContentType string `json:"contentType,omitempty"`
	Body        string `json:"body,omitempty"`
}

// WAFException turns off one rule, for requests whose path starts with
// Path when set.
type WAFException struct {
	Rule uint32 `json:"rule"`
	Path string `json:"path,omitempty"`
	// Why, for whoever reads the policy later.
	Note string `json:"note,omitempty"`
}

// CacheValid is one proxy_cache_valid line.
type CacheValid struct {
	// Empty: 200, 301 and 302. "any" alone: every status.
	Statuses []string `json:"statuses,omitempty"`
	// Such as "10m".
	Time string `json:"time"`
}

// CacheUseStale and CacheIgnore are the accepted values of
// CachePolicy.UseStale and CachePolicy.Ignore.
var (
	CacheUseStale = []string{"error", "timeout", "updating", "http_500", "http_502", "http_503", "http_504", "http_403", "http_404", "http_429"}
	CacheIgnore   = []string{"X-Accel-Expires", "Expires", "Cache-Control", "Set-Cookie", "Vary"}
)

// Stream is an L4 proxy (nginx stream server): TCP connections or UDP
// datagrams on an address are relayed to an upstream.
type Stream struct {
	Meta
	Spec StreamSpec `json:"spec"`
}

type StreamProtocol string

const (
	StreamTCP StreamProtocol = "tcp"
	StreamUDP StreamProtocol = "udp"
)

type StreamSpec struct {
	// host:port. A TCP stream must not share it with a listener on the
	// same node. Empty: bound nowhere; a TCP stream with sslPreread then
	// serves only the TLS passthrough of the listeners naming it.
	Address string `json:"address,omitempty"`
	// Node IDs of the proxies that serve this (their --node-id); empty:
	// every proxy. The same address may be used again for other nodes.
	Nodes []string `json:"nodes,omitempty"`
	// "tcp" (default) or "udp" (nginx listen udp).
	Protocol  StreamProtocol `json:"protocol,omitempty"`
	ReusePort bool           `json:"reusePort,omitempty"`
	Backlog   uint32         `json:"backlog,omitempty"`
	// SO_RCVBUF and SO_SNDBUF of accepted connections (listen rcvbuf=,
	// sndbuf=). Nil: system defaults.
	ListenSocket *SocketBuffers `json:"listenSocket,omitempty"`
	// TLS termination (nginx listen ssl); defaultCertificate is required
	// unless rejectHandshake is set. TCP only.
	TLS *ListenerTLS `json:"tls,omitempty"`
	// With tls: ALPN protocols accepted, in order of preference; a client
	// offering none of them fails the handshake (nginx ssl_alpn). Empty:
	// ALPN is not answered.
	ALPN []string `json:"alpn,omitempty"`
	// With tls: every handshake fails with an unrecognized_name alert
	// (nginx ssl_reject_handshake).
	RejectHandshake bool `json:"rejectHandshake,omitempty"`
	// Read the SNI name and ALPN from the ClientHello without terminating
	// TLS (nginx ssl_preread), for routing by serverNames. TCP only.
	SSLPreread bool `json:"sslPreread,omitempty"`
	// The first route whose serverNames match the session's SNI name serves
	// it; a route without names matches every session.
	Routes []StreamRoute `json:"routes"`
	// Policy IDs: ipAccess, connLimit and accessLog apply (nginx allow,
	// deny, limit_conn and access_log in a stream server).
	Policies []string `json:"policies,omitempty"`
	// Send a PROXY protocol v1 header to the upstream (nginx
	// proxy_protocol on). TCP only.
	ProxyProtocol bool `json:"proxyProtocol,omitempty"`
	// Send PROXY protocol v2 instead, with the client's TLS details as TLVs
	// (nginx proxy_protocol v2). Needs proxyProtocol.
	ProxyProtocolV2 bool `json:"proxyProtocolV2,omitempty"`
	// Sessions start with a PROXY protocol v1 or v2 header (nginx listen
	// proxy_protocol); without a valid one the session ends with $status
	// 400. TCP only.
	AcceptProxyProtocol bool `json:"acceptProxyProtocol,omitempty"`
	// Time to read that header. Empty: "30s" (nginx proxy_protocol_timeout).
	ProxyProtocolTimeout string `json:"proxyProtocolTimeout,omitempty"`
	// Trusted proxies, as CIDRs or addresses, whose PROXY protocol source
	// replaces the client address (nginx stream set_real_ip_from). Needs
	// acceptProxyProtocol.
	RealIPFrom []string `json:"realIpFrom,omitempty"`
	// As ListenerSpec.soKeepalive.
	SoKeepalive string `json:"soKeepalive,omitempty"`
	// As ListenerSpec.dualStack.
	DualStack bool `json:"dualStack,omitempty"`
	// nginx proxy_connect_timeout. Empty: "60s".
	ConnectTimeout string `json:"connectTimeout,omitempty"`
	// Idle time after which the session ends (nginx proxy_timeout). Empty:
	// "10m".
	Timeout string `json:"timeout,omitempty"`
	// UDP: responses expected per datagram; the session ends after them
	// (nginx proxy_responses). Nil: until the timeout.
	Responses *uint32 `json:"responses,omitempty"`
	// Do not try another target when connecting fails (nginx
	// proxy_next_upstream off).
	NoNextUpstream bool `json:"noNextUpstream,omitempty"`
	// Targets tried at most. Zero: all (nginx proxy_next_upstream_tries).
	Tries uint32 `json:"tries,omitempty"`
	// No other target once this long has passed since the first (nginx
	// proxy_next_upstream_timeout).
	NextUpstreamTimeout string `json:"nextUpstreamTimeout,omitempty"`
	// SO_KEEPALIVE on upstream connections (nginx proxy_socket_keepalive).
	SocketKeepalive bool `json:"socketKeepalive,omitempty"`
	// SO_RCVBUF and SO_SNDBUF of upstream connections
	// (proxy_socket_rcvbuf, proxy_socket_sndbuf). Nil: system defaults.
	Socket *SocketBuffers `json:"socket,omitempty"`
	// Template of the local address of upstream connections, an IP
	// address with an optional port (nginx proxy_bind). Empty: the system
	// chooses.
	Bind string `json:"bind,omitempty"`
	// Bind may be an address the host does not own, such as the client's
	// (proxy_bind ... transparent). Linux only, with CAP_NET_ADMIN.
	BindTransparent bool `json:"bindTransparent,omitempty"`
	// Templates of bytes per second read from the client and from the
	// upstream, a size such as "10k" (nginx proxy_upload_rate and
	// proxy_download_rate). Empty: unlimited.
	UploadRate   string `json:"uploadRate,omitempty"`
	DownloadRate string `json:"downloadRate,omitempty"`
	// UDP: datagrams from the client per session (nginx proxy_requests).
	// Zero: one session per client until the timeout.
	Requests uint32 `json:"requests,omitempty"`
	// TCP: pass each side's end of data on and end when both ended
	// (nginx proxy_half_close).
	HalfClose bool `json:"halfClose,omitempty"`
	// Variables set before the routes, in order (nginx set). Templates of
	// the whole configuration may use them.
	Sets []RewriteSet `json:"sets,omitempty"`
	// Sends the template's expansion and closes instead of proxying (nginx
	// return). Routes must then be empty.
	Return *string `json:"return,omitempty"`
	// Template of the address of a TCP stream or listener to hand the
	// connection to instead of proxying (nginx pass). TCP only; routes
	// must then be empty.
	Pass string `json:"pass,omitempty"`
	ListenOptions
}

type StreamRoute struct {
	// SNI names, like a site's hostnames (nginx map $ssl_preread_server_name
	// or server_name in a stream server). Empty: every session.
	ServerNames []HostMatch `json:"serverNames,omitempty"`
	// Only sessions whose PROXY protocol header names one of these ip:port
	// destinations. Empty: any. An address may be a block, as in
	// 10.0.0.0/8:443 or [fd00::]/8:443; the narrowest goes first. With
	// serverNames the ClientHello is read as with sslPreread.
	Destinations []string `json:"destinations,omitempty"`
	// Every one must let the session pass, else it is closed. Expressions
	// read `auth`; of `request` only remote_addr is set.
	Authorizations []AuthorizationPolicy `json:"authorizations,omitempty"`
	// Policy IDs, on tcp streams: rateLimit and connLimit, which count the
	// route's sessions; bandwidth with shared, where request is what the client
	// sends; authorization; and wasm, whose plugins see the session's bytes
	// in order. Those of phase authn and authz see the
	// connection before the authorizations are checked, the others after.
	Policies []string `json:"policies,omitempty"`
	// Upstream ID.
	Upstream string `json:"upstream"`
	// A target chosen per session (nginx stream proxy_pass with variables):
	// a template of host:port, matched against upstream hosts and resolved
	// like ProxyAction.Target. Empty: Upstream's targets.
	Target string `json:"target,omitempty"`
	// Sent to the client as it is instead of proxying, on tcp streams, once
	// the policies and authorizations let the session pass; then it closes.
	// Empty but set: closed at once. Upstream is required but not used.
	DirectResponse *string `json:"directResponse,omitempty"`
	// Counts the route's sessions in Istio's standard TCP metrics, on tcp
	// streams. Nil: not.
	IstioMetrics *IstioMetrics `json:"istioMetrics,omitempty"`
	// Terminate TLS for this route's sessions, on a stream with sslPreread:
	// the upstream gets the decrypted bytes, while other routes pass TLS
	// through. defaultCertificate is required.
	TLS *ListenerTLS `json:"tls,omitempty"`
}

// Mail is a mail proxy (nginx mail server): POP3, IMAP or SMTP clients
// are authenticated by an auth_http server, then relayed to the mail
// server it names after logging in there for them.
type Mail struct {
	Meta
	Spec MailSpec `json:"spec"`
}

type MailProtocol string

const (
	MailPOP3 MailProtocol = "pop3"
	MailIMAP MailProtocol = "imap"
	MailSMTP MailProtocol = "smtp"
)

// MailProtocols and MailAuthMethods are the accepted values of
// MailSpec.Protocol and MailSpec.AuthMethods.
var (
	MailProtocols   = []MailProtocol{MailPOP3, MailIMAP, MailSMTP}
	MailAuthMethods = []string{"plain", "login", "apop", "cram-md5", "external", "none"}
)

type MailStartTLS string

const (
	MailStartTLSOn   MailStartTLS = "on"
	MailStartTLSOnly MailStartTLS = "only"
)

type MailSpec struct {
	// host:port. It must not be shared with a listener or a TCP stream on
	// the same node.
	Address string `json:"address"`
	// Node IDs of the proxies that serve this (their --node-id); empty:
	// every proxy. The same address may be used again for other nodes.
	Nodes     []string `json:"nodes,omitempty"`
	ReusePort bool     `json:"reusePort,omitempty"`
	Backlog   uint32   `json:"backlog,omitempty"`
	// As ListenerSpec.dualStack.
	DualStack bool `json:"dualStack,omitempty"`
	// As ListenerSpec.soKeepalive.
	SoKeepalive string `json:"soKeepalive,omitempty"`
	// "pop3", "imap" or "smtp" (nginx protocol).
	Protocol MailProtocol `json:"protocol"`
	// TLS from the first byte (nginx listen ssl). Needs tls.
	SSL bool `json:"ssl,omitempty"`
	// "on" offers STLS/STARTTLS, "only" requires it before logging in
	// (nginx starttls). Needs tls. Empty: off.
	StartTLS MailStartTLS `json:"startTls,omitempty"`
	// Certificates and settings for ssl and startTls; defaultCertificate
	// is required.
	TLS *ListenerTLS `json:"tls,omitempty"`
	// The name in greetings and in EHLO to the mail server (nginx
	// server_name). Empty: the machine's host name.
	ServerName string `json:"serverName,omitempty"`
	// http://host[:port]/path of the authentication server (nginx
	// auth_http).
	AuthHTTP string `json:"authHttp"`
	// Empty: "60s" (nginx auth_http_timeout).
	AuthHTTPTimeout string `json:"authHttpTimeout,omitempty"`
	// Extra request headers to it, literal (nginx auth_http_header).
	AuthHTTPHeaders []HeaderValue `json:"authHttpHeaders,omitempty"`
	// Send it the client certificate (nginx auth_http_pass_client_cert).
	AuthHTTPPassClientCert bool `json:"authHttpPassClientCert,omitempty"`
	// Capabilities announced instead of nginx's defaults (nginx
	// pop3_capabilities, imap_capabilities, smtp_capabilities).
	Capabilities []string `json:"capabilities,omitempty"`
	// SASL and other methods accepted (nginx pop3_auth, imap_auth,
	// smtp_auth): plain, login, apop (POP3), cram-md5, external, none
	// (SMTP). Empty: plain, and login too for SMTP.
	AuthMethods []string `json:"authMethods,omitempty"`
	// Bytes buffered for one command (nginx imap_client_buffer,
	// smtp_client_buffer). Empty: "4k". Not POP3.
	ClientBuffer string `json:"clientBuffer,omitempty"`
	// SMTP: wait this long before the greeting and refuse a client that
	// talks first (nginx smtp_greeting_delay).
	GreetingDelay string `json:"greetingDelay,omitempty"`
	// Wait for a client command, and for the mail server while logging
	// in. Empty: "60s" (nginx timeout).
	Timeout string `json:"timeout,omitempty"`
	// Invalid commands before the connection closes. Zero: 5 (nginx
	// max_errors).
	MaxErrors uint32 `json:"maxErrors,omitempty"`
	// Relay buffer once logged in. Empty: "4k" (nginx proxy_buffer).
	ProxyBuffer string `json:"proxyBuffer,omitempty"`
	// Idle time of a relayed session. Empty: "24h" (nginx proxy_timeout).
	ProxyTimeout string `json:"proxyTimeout,omitempty"`
	// Pass the mail server's error to the client (nginx
	// proxy_pass_error_message).
	PassErrorMessage bool `json:"passErrorMessage,omitempty"`
	// SMTP: do not send XCLIENT (nginx xclient off).
	NoXClient bool `json:"noXclient,omitempty"`
	// SMTP: log in to the mail server with AUTH PLAIN (nginx
	// proxy_smtp_auth).
	SMTPAuth bool `json:"smtpAuth,omitempty"`
	// Send a PROXY protocol v1 header to the mail server (nginx
	// proxy_protocol).
	ProxyProtocol bool `json:"proxyProtocol,omitempty"`
	// Connections start with a PROXY protocol header (nginx listen
	// proxy_protocol).
	AcceptProxyProtocol bool `json:"acceptProxyProtocol,omitempty"`
	// Trusted proxies whose PROXY protocol source becomes the client
	// address (nginx set_real_ip_from). Needs acceptProxyProtocol.
	RealIPFrom []string `json:"realIpFrom,omitempty"`
	// SMTP: look up the client's name (nginx resolver). Nil: the name is
	// "[UNAVAILABLE]".
	Resolver *Resolver `json:"resolver,omitempty"`
}

// Lookup defines a variable computed from others: nginx map, geo or
// split_clients. Its name is the variable, usable as $name in every template
// of the configuration.
type Lookup struct {
	Meta
	Spec LookupSpec `json:"spec"`
}

type LookupType string

const (
	LookupMap   LookupType = "map"
	LookupGeo   LookupType = "geo"
	LookupSplit LookupType = "split"
	LookupJSON  LookupType = "json"
	LookupGeoIP LookupType = "geoip"
)

// LookupSpec carries the table for Type and nothing else.
type LookupSpec struct {
	Type LookupType `json:"type"`
	// Variable name without '$': lowercase letters, digits and '_'. Empty:
	// the resource name with '-' as '_'.
	Variable string `json:"variable,omitempty"`
	// Template looked up, such as "$http_user_agent". geo: an address,
	// $remote_addr when empty.
	Source string        `json:"source,omitempty"`
	Map    *MapTable     `json:"map,omitempty"`
	Geo    *GeoTable     `json:"geo,omitempty"`
	Split  *SplitClients `json:"split,omitempty"`
	JSON   *JSONPath     `json:"json,omitempty"`
	GeoIP  *GeoIP        `json:"geoip,omitempty"`
}

// GeoIP is nginx geoip_country, geoip_city and geoip_org: one field of the
// record a MaxMind DB (.mmdb) file holds for an address, the client's when
// source is empty. Nothing is found for an address the database lacks, an
// IPv6 address in an IPv4 database, or a field the record lacks.
type GeoIP struct {
	// The .mmdb file on the proxy host.
	Path  string     `json:"path"`
	Field GeoIPField `json:"field"`
	// From these CIDRs or addresses, the address X-Forwarded-For reports
	// (geoip_proxy); the rightmost untrusted one with proxyRecursive.
	Proxies        []string `json:"proxies,omitempty"`
	ProxyRecursive bool     `json:"proxyRecursive,omitempty"`
}

// GeoIPField names the nginx variable a GeoIP lookup gives.
type GeoIPField string

const (
	GeoIPCountryCode   GeoIPField = "countryCode"
	GeoIPCountryCode3  GeoIPField = "countryCode3"
	GeoIPCountryName   GeoIPField = "countryName"
	GeoIPContinentCode GeoIPField = "continentCode"
	GeoIPRegion        GeoIPField = "region"
	GeoIPRegionName    GeoIPField = "regionName"
	GeoIPCity          GeoIPField = "city"
	GeoIPPostalCode    GeoIPField = "postalCode"
	GeoIPLatitude      GeoIPField = "latitude"
	GeoIPLongitude     GeoIPField = "longitude"
	GeoIPDMACode       GeoIPField = "dmaCode"
	GeoIPOrg           GeoIPField = "org"
)

// GeoIPFields lists the fields in the order of the snapshot's enum.
var GeoIPFields = []GeoIPField{
	GeoIPCountryCode, GeoIPCountryCode3, GeoIPCountryName, GeoIPContinentCode, GeoIPRegion, GeoIPRegionName,
	GeoIPCity, GeoIPPostalCode, GeoIPLatitude, GeoIPLongitude, GeoIPDMACode, GeoIPOrg,
}

// JSONPath is nginx json_set: the value at Path in the source JSON. A
// string is unescaped, other values come as written, objects and arrays as
// their JSON text. Nothing is found when the source is not valid JSON.
type JSONPath struct {
	// Keys separated by '.', [N] for array elements and ["key"] for keys
	// with any character, such as "user.roles[0]".
	Path string `json:"path"`
	// Deepest nesting of objects and arrays, 1-256. Zero: 32
	// (json_max_depth).
	MaxDepth int `json:"maxDepth,omitempty"`
}

// MapTable is nginx map. Exact keys compare case-insensitively and win;
// regexes are then tried in order.
type MapTable struct {
	Entries []MapEntry `json:"entries"`
	// Value when nothing matches, a template. Empty: an empty value.
	Default string `json:"default,omitempty"`
	// Keys may be "*.example.com", ".example.com" or "www.example.*" (nginx
	// map hostnames).
	Hostnames bool `json:"hostnames,omitempty"`
}

type MapMatch string

const (
	MapExact   MapMatch = "exact"
	MapRegex   MapMatch = "regex"
	MapRegexCI MapMatch = "regexCI"
)

type MapEntry struct {
	// Empty: exact.
	Match MapMatch `json:"match,omitempty"`
	Key   string   `json:"key"`
	// A template; a regex's groups are $1..$9.
	Value string `json:"value"`
}

// GeoTable is nginx geo: the longest network that contains the address wins.
type GeoTable struct {
	Entries []GeoEntry `json:"entries"`
	Default string     `json:"default,omitempty"`
	// Networks are IPv4 ranges, "start-end" (nginx geo ranges); IPv6
	// addresses look up as 255.255.255.255.
	Ranges bool `json:"ranges,omitempty"`
	// From these CIDRs or addresses, the address looked up is the one
	// X-Forwarded-For reports (nginx geo proxy).
	Proxies []string `json:"proxies,omitempty"`
	// Skip trusted addresses in X-Forwarded-For from the right
	// (proxy_recursive).
	ProxyRecursive bool `json:"proxyRecursive,omitempty"`
}

type GeoEntry struct {
	// CIDR or address; with ranges, "start-end".
	Network string `json:"network"`
	Value   string `json:"value,omitempty"`
	// Removes the network, or the range, an earlier entry added (nginx geo
	// delete); value is unused.
	Delete bool `json:"delete,omitempty"`
}

// SplitClients is nginx split_clients: the source's hash picks a bucket by
// percentage.
type SplitClients struct {
	Buckets []SplitBucket `json:"buckets"`
}

type SplitBucket struct {
	// Such as "0.5%" or "20%"; "*" takes the rest and must come last.
	Percent string `json:"percent"`
	Value   string `json:"value"`
}

// VariableName is the variable a lookup defines.
func (l *Lookup) VariableName() string {
	if l.Spec.Variable != "" {
		return l.Spec.Variable
	}
	return strings.ReplaceAll(l.Name, "-", "_")
}

// Config is the full set of resources compiled into one snapshot.
type Config struct {
	Listeners    []*Listener    `json:"listeners,omitempty"`
	Sites        []*Site        `json:"sites,omitempty"`
	Routes       []*Route       `json:"routes,omitempty"`
	Upstreams    []*Upstream    `json:"upstreams,omitempty"`
	Certificates []*Certificate `json:"certificates,omitempty"`
	Policies     []*Policy      `json:"policies,omitempty"`
	Lookups      []*Lookup      `json:"lookups,omitempty"`
	Streams      []*Stream      `json:"streams,omitempty"`
	Mails        []*Mail        `json:"mails,omitempty"`
}

// Of returns the resources of kind.
func (c *Config) Of(kind Kind) []Resource {
	var out []Resource
	add := func(n int, at func(int) Resource) {
		for i := range n {
			out = append(out, at(i))
		}
	}
	switch kind.Plural {
	case ListenerKind.Plural:
		add(len(c.Listeners), func(i int) Resource { return c.Listeners[i] })
	case SiteKind.Plural:
		add(len(c.Sites), func(i int) Resource { return c.Sites[i] })
	case RouteKind.Plural:
		add(len(c.Routes), func(i int) Resource { return c.Routes[i] })
	case UpstreamKind.Plural:
		add(len(c.Upstreams), func(i int) Resource { return c.Upstreams[i] })
	case CertificateKind.Plural:
		add(len(c.Certificates), func(i int) Resource { return c.Certificates[i] })
	case PolicyKind.Plural:
		add(len(c.Policies), func(i int) Resource { return c.Policies[i] })
	case LookupKind.Plural:
		add(len(c.Lookups), func(i int) Resource { return c.Lookups[i] })
	case StreamKind.Plural:
		add(len(c.Streams), func(i int) Resource { return c.Streams[i] })
	case MailKind.Plural:
		add(len(c.Mails), func(i int) Resource { return c.Mails[i] })
	}
	return out
}

// Add appends r to the list for its type.
func (c *Config) Add(r Resource) {
	switch r := r.(type) {
	case *Listener:
		c.Listeners = append(c.Listeners, r)
	case *Site:
		c.Sites = append(c.Sites, r)
	case *Route:
		c.Routes = append(c.Routes, r)
	case *Upstream:
		c.Upstreams = append(c.Upstreams, r)
	case *Certificate:
		c.Certificates = append(c.Certificates, r)
	case *Policy:
		c.Policies = append(c.Policies, r)
	case *Lookup:
		c.Lookups = append(c.Lookups, r)
	case *Stream:
		c.Streams = append(c.Streams, r)
	case *Mail:
		c.Mails = append(c.Mails, r)
	default:
		panic("model: unknown resource type")
	}
}

// Ref is a reference from one resource to another by ID.
type Ref struct {
	Kind string
	ID   string
	// The field that holds it, for example "spec.listeners".
	Field string
}

// Refs lists the references r makes, in field order.
func Refs(r Resource) []Ref {
	var out []Ref
	add := func(k Kind, field string, ids ...string) {
		for _, id := range ids {
			if id != "" {
				out = append(out, Ref{Kind: k.Plural, ID: id, Field: field})
			}
		}
	}
	pages := func(field string, eps []ErrorPage) {
		for _, ep := range eps {
			add(RouteKind, field, ep.Route)
		}
	}
	post := func(h *HTTPSettings) {
		if h != nil && h.PostAction != nil {
			add(RouteKind, "spec.http.postAction.route", h.PostAction.Route)
		}
	}
	switch r := r.(type) {
	case *Listener:
		add(SiteKind, "spec.defaultSite", r.Spec.DefaultSite)
		if r.Spec.TLS != nil {
			add(CertificateKind, "spec.tls.defaultCertificate", r.Spec.TLS.DefaultCertificate)
		}
	case *Site:
		add(ListenerKind, "spec.listeners", r.Spec.Listeners...)
		add(RouteKind, "spec.routes", r.Spec.Routes...)
		add(CertificateKind, "spec.certificates", r.Spec.Certificates...)
		add(PolicyKind, "spec.policies", r.Spec.Policies...)
		add(PolicyKind, "spec.preRouting", r.Spec.PreRouting...)
		add(PolicyKind, "spec.moreAccessLogs", r.Spec.MoreAccessLogs...)
		add(PolicyKind, "spec.connectionPolicies", r.Spec.ConnectionPolicies...)
		pages("spec.errorPages", r.Spec.ErrorPages)
		post(r.Spec.HTTP)
	case *Route:
		add(RouteKind, "spec.children", r.Spec.Children...)
		add(PolicyKind, "spec.policies", r.Spec.Policies...)
		pages("spec.errorPages", r.Spec.ErrorPages)
		post(r.Spec.HTTP)
		if id, field := r.Spec.Action.Upstream(); id != "" {
			add(UpstreamKind, field, id)
		}
		if s := r.Spec.Action.Static; s != nil && s.TryFiles != nil {
			add(RouteKind, "spec.action.static.tryFiles.route", s.TryFiles.Route)
		}
	case *Upstream:
		if t := r.Spec.TLS; t != nil {
			add(CertificateKind, "spec.tls.certificate", t.Certificate)
		}
	case *Stream:
		if t := r.Spec.TLS; t != nil {
			add(CertificateKind, "spec.tls.defaultCertificate", t.DefaultCertificate)
		}
		for i, rt := range r.Spec.Routes {
			add(UpstreamKind, fmt.Sprintf("spec.routes[%d].upstream", i), rt.Upstream)
			add(PolicyKind, fmt.Sprintf("spec.routes[%d].policies", i), rt.Policies...)
			if t := rt.TLS; t != nil {
				add(CertificateKind, fmt.Sprintf("spec.routes[%d].tls.defaultCertificate", i), t.DefaultCertificate)
			}
		}
		add(PolicyKind, "spec.policies", r.Spec.Policies...)
	case *Mail:
		if t := r.Spec.TLS; t != nil {
			add(CertificateKind, "spec.tls.defaultCertificate", t.DefaultCertificate)
		}
	case *Policy:
		if f := r.Spec.ForwardAuth; f != nil && f.Upstream != "" {
			add(UpstreamKind, "spec.forwardAuth.upstream", f.Upstream)
		}
		if g := r.Spec.GlobalRateLimit; g != nil {
			add(UpstreamKind, "spec.globalRateLimit.upstream", g.Upstream)
		}
		if e := r.Spec.ExternalProcessor; e != nil {
			add(UpstreamKind, "spec.externalProcessor.upstream", e.Upstream)
		}
		if w := r.Spec.Wasm; w != nil {
			for _, name := range slices.Sorted(maps.Keys(w.Upstreams)) {
				add(UpstreamKind, fmt.Sprintf("spec.wasm.upstreams[%s]", name), w.Upstreams[name])
			}
		}
	}
	return out
}

// StdevMillis is a stdevFactor in thousandths: "1.9" is 1900. Empty is 0,
// the default.
func StdevMillis(v string) (uint32, bool) {
	if v == "" {
		return 0, true
	}
	whole, frac, dot := strings.Cut(v, ".")
	if whole == "" || dot && frac == "" || len(frac) > 3 || strings.Trim(whole+frac, "0123456789") != "" {
		return 0, false
	}
	n := uint64(0)
	for _, c := range whole + frac + strings.Repeat("0", 3-len(frac)) {
		n = n*10 + uint64(c-'0')
		if n > 1<<31 {
			return 0, false
		}
	}
	return uint32(n), n > 0
}
