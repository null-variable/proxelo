# Proxelo reference

The detail behind the [README](../README.md): every feature, the API, the
console and the operational knobs. [architecture.md](architecture.md) explains
the resource model and the security boundaries.

## Features

### Routing and static files

The control plane stores Listener, Site, Route, Upstream,
Certificate and Policy resources in SQLite, serves them over a REST API, compiles them into snapshots
and pushes every applied snapshot to connected proxies. Routes cover the nginx
location kinds (exact, prefix, `^~`, `~`, `~*`) and nesting, rewrite, return,
error_page and try_files; error pages and try_files can hand off to another
route like an nginx named location. Routes can also match on methods, headers,
query arguments and a CEL expression; expressions are type-checked when saved.
Static routes serve files with index, try_files and gzip_static, and can list
directories (autoindex as HTML, JSON, JSONP or XML), pick a random index file,
take WebDAV PUT, DELETE, MKCOL, COPY and MOVE, and seek FLV files.
A filters policy runs sub_filter, SSI (include, echo, set, if/elif/else,
block), nginx addition, userid visitor cookies and charset recoding on
responses; routes can be internal-only and mirror
requests to other paths, as nginx `internal` and `mirror`.

### TLS, certificates and upstreams

Listeners can terminate TLS and offer HTTP/2 and HTTP/3 (QUIC on the same UDP
address, advertised with Alt-Svc). HTTP/3 takes the listener's TLS settings,
`earlyData` (0-RTT), `echKeys` (ECH) and `clientAuth` among them. Sites pick certificates by SNI
and can redirect plain requests to https. Certificates are uploaded as PEM
(the key is never returned by the API) or issued and renewed by the control
plane over ACME (HTTP-01 and TLS-ALPN-01, Let's Encrypt by default, 30 days
before expiry). With `dns` set the certificate is proven with DNS-01 TXT records
instead, which wildcards such as `*.example.com` need and which works for
names no proxy serves. `provider` is one of `cloudflare`, `digitalocean`,
`desec`, `gandi`, `duckdns`, `linode` or `hetzner` (with `apiToken`; for
Hetzner a Cloud API token), `porkbun` or
`godaddy` (`apiKey` and `apiSecret`), `namecheap` (`apiKey`, `apiUser` and
`clientIp`, the control plane's public IPv4 address as listed in the
account's API access settings), `route53` (`accessKeyId`,
`secretAccessKey`, optional `region`) or `rfc2136`, a dynamic update to
your own server (`server` host:port, `tsigKeyName`, `tsigSecret` in base64,
`tsigAlgorithm`, default hmac-sha256). The secrets are never returned by
the API. The zone is the one the provider lists for the name, else the
closest one with NS records in public DNS; `zone` sets it. The control
plane waits until public resolvers (for rfc2136, the server) return the
record; an issued certificate goes out as the next revision on its own,
leaving open change sets unapplied. Upstreams balance by round robin,
least_conn, ip_hash, hash or hash_consistent (picking the same targets as
nginx), random or random_two. Targets can be backups, marked down, limited
with maxConns (with a request queue when all are full), ramped up with slow
start and re-resolved through DNS while running. An upstream can also take
targets from Docker container labels, a Kubernetes Service's
EndpointSlices or the Consul catalog: the control plane polls the registry
and sends the targets it finds to every proxy without a new revision; the
upstream's Discovered targets card shows the last read. Passive health and active
HTTP or TCP health checks take failing targets out; each proxy reports the
targets it has taken out to the control plane. With `preferZone` each proxy
sends to targets in its own zone (`--zone`, or `PROXELO_ZONE`) while one of
them is available, and to the others otherwise; a target's `zone` gives
its zone, and Kubernetes discovery reads it from the EndpointSlices. Round
robin and the least methods only. `outlierDetection` ejects a
target after `consecutiveErrors` (connection failures, timeouts and 5xx) or
`consecutiveGatewayErrors` (the same but only 502, 503 and 504) in a row,
for `baseEjectionTime` (30s) times the number of ejections in a row, at most
`maxEjectionTime` (300s), and never more than `maxEjectionPercent` (10) of
the targets at once, though one may always be; unlike passive health it
applies to a single target too. It can also judge the targets every
`interval` (10s): `successRate` ejects a target whose success rate is below
the mean of the others' minus `stdevFactor` (1.9) standard deviations, and
`failurePercentage` one with at least `threshold` (85) percent errors, each
among targets with `requestVolume` (100 and 50) tries in the interval when at
least `minimumHosts` (5) have that many. `circuitBreaker` caps an upstream on
each node: over `maxRequests` in progress a request gets 503 at once, and
over `maxRetries` retries in progress a request ends with what its last try
got. A `retryBudget` replaces `maxRetries` with a share of the requests in
progress, `percent`, but at least `minConcurrency` (3), so retries grow with
the traffic and cannot multiply it in an outage. `adaptive` (Envoy adaptive
concurrency) finds the limit on requests in progress instead of taking one:
every `interval` (100ms) it scales the limit by the lowest latency of the
last `minRttWindow` (30s), plus `tolerancePercent` (10), over the
interval's `percentile` (90) latency, adds headroom, and keeps it within
`minLimit` (3) and `maxLimit` (1000). `fixedMinRtt` replaces the lowest
latency seen. Requests over the limit get `status` (503) at once, and
`proxelo_upstream_concurrency_limit` shows the limit.
Metrics count ejections (`proxelo_upstream_ejections_total`) and refused
requests (`proxelo_upstream_circuit_open_total`). Sticky sessions pin a client
by a cookie the proxy sets or by a route value from a variable. Proxy routes
set timeouts and retries; a retry `backoff` waits before each retry, doubled
up to `maxBackoff` (ten times backoff) plus up to half again at random, and
may then go to a target already tried, within `tries`. A retry `hedge` (such
as `200ms`) sends a request without a body to a second target when its
first try has no response head by then, and answers with whichever comes
first (Envoy request hedging); the other connection is closed, and
`proxelo_upstream_hedges_total` counts hedges. A route's `fault`
delays a share of its requests (`delay.duration`, `delay.percent`) or answers
them with `abort.status` through its error pages (`abort.percent`), for
testing how clients cope. They rewrite Location, Refresh and Set-Cookie domain,
path and flags of upstream responses (nginx proxy_redirect and
proxy_cookie_*), and can answer upstream errors with the route's error
pages (proxy_intercept_errors). They change the request sent upstream:
the method, a body in place of the client's, or none of the client's
headers or body (proxy_method, proxy_set_body, proxy_pass_request_*).
Proxy, gateway, memcached and grpc actions pass on hidden headers such as
Server or X-Accel-* (proxy_pass_header), limit the upstream read rate
(proxy_limit_rate) and connect from a local address (proxy_bind), as far
as nginx's module for each has the directive.

Grpc actions with `web` also take gRPC-Web, binary and text
(`application/grpc-web`, `application/grpc-web-text`), so browsers call a
gRPC service without a proxy of its own: the request becomes gRPC, and the
trailers come back as the last frame of the body. Pages on another origin
need a `cors` policy that exposes `grpc-status` and `grpc-message`.

With `http1Bridge` they answer gRPC calls made over HTTP/1.x in one piece,
for clients that do not read trailers: `grpc-status` and `grpc-message` come
as response headers, with `Content-Length`, and a status other than 0 is
answered 503. `upgradeProtobuf` also takes requests with Content-Type
`application/protobuf` or `application/x-protobuf`, whose body is the
message without its gRPC frame, as is the response's; `ignoreQuery` leaves
the query out of the upstream's path.

With `transcoder` they answer HTTP requests with JSON from gRPC methods, as
grpc-gateway and Envoy's gRPC-JSON transcoder do. The methods'
`google.api.http` options give the paths; `descriptors` is the services'
descriptor set in base64:

```sh
protoc --include_imports --descriptor_set_out=set.pb library.proto
base64 < set.pb | tr -d '\n'
```

- `services` limits it to some of the set's services. A request no option
  matches is answered 404, one that does not fit the message 400. Requests
  whose Content-Type is gRPC's or gRPC-Web's go on as before.
- Unknown JSON fields are ignored, fields with default values are printed,
  and 64-bit integers are strings.
- A gRPC error becomes its HTTP status (NOT_FOUND is 404) with
  `{"code": 5, "message": "...", "details": []}`; details are not decoded.
- A server stream is a line of `{"result": ...}` for each message, and a
  last line `{"error": ...}` when it fails. Methods with client streaming
  and such an option are rejected; leave their service out.
- `stream` sends a server stream as one JSON array (`array`), a line for each
  message (`lines`) or server-sent events (`events`) instead. An error in the
  middle is then only in the trailers.
- `omitDefaults`, `enumsAsInts` and `protoNames` change how messages are
  printed. `plainErrors` answers a gRPC error with an empty body and its
  `grpc-status` and `grpc-message` headers.
- `strictQuery` answers 400 for query parameters that are neither a field of
  the message nor in `ignoredQuery`; otherwise they are ignored.
- `passUnmatched` sends what no option matches, or `strictQuery` refuses, on
  as it came. `autoMapping` serves methods without an option as
  `POST /package.Service/Method`.

Proxy routes pass WebSocket and other protocol switches through: an
HTTP/1.1 request with `Connection: upgrade` goes upstream with its Upgrade
header, and on a 101 the proxy relays bytes both ways until either side
closes or the route's read timeout passes without data. Over HTTP/2 a
browser opens a WebSocket with an extended CONNECT (RFC 8441), which the
proxy offers on every HTTP/2 listener; it reaches the upstream as the same
HTTP/1.1 Upgrade request, with its own Sec-WebSocket-Key, and the stream
carries the WebSocket once the upstream switches.

### Policies

Policies attach to sites and routes and are inherited down the route tree:
`headers` sets, adds or removes response headers and headers
sent upstream, merged by name with the closest policy winning. An `add`
entry with `when: absent` is sent only when the message has no header of that
name, one with `when: present` only in place of one. In a template `$$` is a
literal `$`; `accessLog`
picks the log for its routes (`combined`, `main`, `json` or a template). A
route with `"inheritPolicies": false` starts over. An access log's `expr`, a
CEL expression over `request` and `response` (`code` and `size`), such as
`response.code >= 400`, picks the requests it logs.

`tracing` records an OpenTelemetry span per request and sends spans to a
collector over OTLP/HTTP as JSON (`endpoint`, such as
`http://otel-collector:4318/v1/traces`, with optional `headers` such as an
API key). A request with a W3C `traceparent` header continues its trace, and
is recorded when the header says sampled; other requests start a trace and
are recorded at the `sampling` share (`100%`). The request sent upstream,
HTTP or gRPC, carries `traceparent` with the proxy's span as its parent.
Spans name the method and route and carry the path, host, client address,
status, site, route and upstream address; 5xx responses are errors.
`attributes` adds others, each a `name`, a `value` template and a `default`.
`service.name` is `serviceName` (`proxelo`). Like `accessLog` the closest
policy applies, and `"enabled": false` turns it off below. Spans wait in a
queue of 2048 and go out every 5s; `proxelo_trace_spans_total` counts those
exported and dropped.

`cors` lets scripts of other origins call its routes: `allowOrigins`
(`https://app.example.com`, `https://*.example.com` for any depth of
subdomains, or `*`), `allowMethods`, `allowHeaders` and `exposeHeaders`
(names or `*`), `allowCredentials` and `maxAge`. Preflight requests are
answered with 204 before any access check, also on routes that take only
other methods. Every other response, refusals and error pages included,
gets the policy's `Access-Control-*` headers in place of the upstream's.
An origin that is not allowed gets none, which makes the browser refuse.
The closest policy applies, and `"enabled": false` turns it off below. The
CORS filter of an HTTPRoute becomes such a policy.

### Access control, WAF and WebAssembly

Access policies run in nginx's order once the route is chosen:
`rateLimit` (a leaky bucket per key with burst, delay or noDelay, as
limit_req) and `connLimit` (requests in progress per key, as limit_conn; whole connections
in a site's `connectionPolicies` and on a stream's routes, closed after `delay`
when over the limit),
each policy one zone shared by the routes it applies to; then
`globalRateLimit`, which asks an Envoy rate limit service (the
`envoy.service.ratelimit.v3` gRPC API, such as envoyproxy/ratelimit) on an
upstream, over h2c or HTTP/2 over TLS, so every proxy shares the counts.
Its `descriptors` are lists of `key` and template `value` entries, and one
whose value expands to nothing is not sent. Over the limit the request gets
`status` (429) with the service's response headers; a call that fails or
takes longer than `timeout` (20ms) lets the request through unless
`failureModeDeny`. `proxelo_global_rate_limit_total{result}` counts the
answers; `ipAccess` allow
and deny rules, the first match deciding; `basicAuth` with inline users
hashed by htpasswd or openssl passwd (`enabled: false` on a route turns an
inherited `basicAuth`, `jwt`, `oidc` or `forwardAuth` off); and `forwardAuth`, which asks an
upstream about each request as auth_request does and can copy its response
headers upstream. With `passDenial` the client gets the service's own
answer, such as a redirect to a login page, `sets` sets variables from the
answer as auth_request_set does (`$upstream_http_<name>`,
`$upstream_status`), `original` checks with the
client's method and Host, `maxBody` sends the body along (413 past it),
`limitHeaders` sends only `requestHeaders`, `failureModeAllow` lets
requests through when the check fails, and `statusOnError` is the answer
when it does (500; when set, a 5xx of the service is a failure too). With `grpc` the service is an Envoy
ext_authz one (`envoy.service.auth.v3`, such as OPA or Authorino), which can
also change the request's headers and query and add response headers. A
client cannot set the headers a service answers with. Then `jwt`, which needs a JSON Web Token signed by keys
given inline or fetched from a JWKS URL, as auth_jwt does, with the claims
as `$jwt_claim_<name>`; and `oidc`, which signs users in with an OpenID
Connect provider (code flow with PKCE) and keeps them in a signed session
cookie, with `$oidc_sub` and `$oidc_email`. Client secrets are never
returned by the API. `authorization` then answers 403 by CEL expressions:
a request that one of `deny` holds for is refused, and when there are
`allow` expressions one must hold. They read `request`, as route conditions
do, and `auth`: `user` (basicAuth), `claims` (jwt), `oidc_subject` and
`oidc_email` (oidc), and `cert_subject` and `cert_issuer` of a verified
client certificate, as in `"admin" in auth.claims.roles`. An expression that
cannot be evaluated, such as one reading a claim the token does not have,
refuses the request in `deny` and does not hold in `allow`;
`has(auth.claims.x)` tests for a claim. Every authorization policy of the
site and the route must let the request pass, also with `satisfyAny`. `externalProcessor` hands
requests and responses to an Envoy external processing service (`ext_proc`,
gRPC), which may change headers and bodies, whole or in pieces as they arrive
(`streamRequestBody`, `streamResponseBody`), or answer itself; it runs
among the `wasm` policies, waits `timeout` (200ms) for each answer, and when
the service fails answers `statusOnError` (500), or 504 when it is late, unless
`failOpen`. `mutationRules` say which headers it may change (by default not the
host, the method, the scheme or `x-envoy-` headers), `forwardHeaders` and
`withheldHeaders` which it sees, and `requestAttributes` and
`responseAttributes` add values from templates. `maxTimeout` lets it ask for
more time and `allowModeOverride` for other parts of the message. Request
trailers (`requestTrailers`) reach the upstream only with request buffering
off. `waf` runs the Coraza web application firewall with
the OWASP Core Rule Set (paranoia level, anomaly threshold, extra SecLang
rules, rule exceptions everywhere or under a path), in `detect` mode,
which only logs, or `block`, which answers 403; `wasm` runs any proxy-wasm
plugin on the request and response headers and, with `requestBody` and
`responseBody`, on bodies up to `maxBody`, which it may change. A longer
response, an event stream or gRPC passes without the plugin seeing its body.
A response from the cache is served as the upstream sent it, without the
plugin's changes. `upstreams` maps the names the plugin calls over HTTP
(`proxy_http_call`) to upstreams; it reaches nothing else. An answer may have
1 MiB. Both name an uploaded module by its SHA-256 and can fail open. `bandwidth` throttles response bodies (limit_rate,
limit_rate_after), or with `shared` (`request`, `response` or `both`) divides
one rate per proxy among all requests under the policy. `admission` turns a
growing share of the requests for an upstream away with 503, after access
control, while fewer than `threshold` (95%) of those in the last `window`
(30s) succeeded: at most `maxRejection` (80%), none below `minRps`, and more
steeply with a higher `aggression` (1). `httpSuccess` ranges (100-499) and
`grpcSuccess` codes say what a success is; each proxy counts for itself.
`decompression` decodes encoded bodies as they pass: each of its `decoders`
takes one `encoding` (gzip, br, zstd) in `request` bodies, before the plugins
see them, in `response` bodies, after the plugins, or in both. Bodies under
`Cache-Control: no-transform` stay encoded unless `requestNoTransform` or
`responseNoTransform` is set, `maxBodySize` holds for the decoded size too, and
`advertise` adds the encoding to the Accept-Encoding the upstream gets.
`realIp`, on sites, takes the client address from a
header set by trusted proxies; `forwardedHop` and `forwardedFrom` read
`X-Forwarded-For` as Envoy does, by place from the right or past trusted
CIDRs. Refusals go through the error pages.

### Caching

`cache` policies store proxied responses as nginx proxy_cache does. Each
policy is one zone on the proxy's disk (`<data>/proxy/cache/<policy>` unless
`path` says otherwise) shared by the proxy routes it applies to, with
`valid` times by status, Cache-Control, Expires and X-Accel-Expires,
`lock`, `useStale` (including stale-while-revalidate and stale-if-error),
`backgroundUpdate`, `revalidate`, `bypass` and `noStore` as CEL conditions,
`bypassWhen` and `noStoreWhen` as lists of templates, true when one expands to
something other than `""` and `"0"` (`proxy_cache_bypass`, `proxy_no_cache`;
`noStoreWhen` can use `$upstream_http_*`), and `minUses`. A microcache is `valid: [{time: "1s"}]` with `lock` and
`useStale: ["updating"]`. Upstream responses are tagged with their
`Cache-Tag` header for purges; `$upstream_cache_status` names the outcome.

## Change sets and revisions

Every edit happens in a change set: `POST /api/v1/changesets`, then resource
writes with `?changeset=<id>`. Reads without `?changeset` show the current
revision; with it they show the change set's view. Several change sets can be
open; applying one merges it field by field onto edits applied since it
started, and a field changed on both sides is a conflict (`422`, with the
field path).

Validate runs field checks, reference resolution, compilation, a dry-load in
the proxy engine (`proxelo-proxy sim`, a resident helper, so Go and Rust never
disagree) and warnings: shadowed or unused routes, HTTPS without HSTS,
hostnames a certificate does not cover, a listener on the admin port. Diff
shows field-level resource changes and the effective change per compiled
listener, site, route and upstream, with inherited policies resolved.

Apply defaults to commit-confirm: the revision is `pending` and rolls back to
the last confirmed one unless `POST /revisions/{rev}/confirm` arrives within
`confirmTimeout` (120 s). While pending, proxies report traffic counters every
5 s and a guard compares the 5xx and upstream failure rates with the 5 minutes
before; a rise is recorded on the revision, and with `-guard-rollback` it rolls
back. `"mode": "direct"` skips the window, except for changes that touch the
admin port. Rollback to any revision is a new revision, so history is linear;
the newest 500 and every tagged revision are kept. `GET /api/v1/export` writes
a YAML bundle (keys left out) that `POST /changesets/{id}/import` loads back.

## Live Tap

`GET /api/v1/tap` streams the requests proxies finish that match its filter,
as server-sent events, for up to 30 minutes. The control plane sends proxies
the union of the open taps' filters; each proxy matches finished requests
against it, samples, caps itself at 100 events a second (the rest are
counted as dropped) and sends batches four times a second, so unmatched
traffic never leaves the proxy. Events carry the site, route, client, method,
host, URI, status, duration, last upstream and its status, bytes sent, and
the request headers asked for; credentials headers cannot be asked for and
bodies are never captured. Group members tap only sites they can read.

## Importing from nginx

`POST /api/v1/import/nginx` takes `nginx -T` output, a single `nginx.conf`
(read as `/etc/nginx/nginx.conf`; files it includes are reported missing), or
a `.tar`, `.tar.gz` or `.zip` of the configuration directory (certificates, htpasswd and map/geo
include files are read from it; symbolic and hard links such as
`sites-enabled/*` are followed inside the archive, and an absolute include
like `/etc/nginx/conf.d/*.conf` also matches the archive's own `conf.d/`), and
opens a change set holding the converted
resources: servers become listeners and sites, locations routes, upstream
blocks upstreams, `stream` servers streams, and directive groups (headers,
allow/deny, limits, auth, logging, gzip, real IP) policies, with nginx's
inheritance of array directives kept. Common third-party modules convert
too: ngx_brotli and zstd-nginx-module become encodings of the compression
policy, and headers-more's `more_set_headers` and `more_clear_headers` a
headers policy (Date is always sent; `server_tokens off` hides only the
version in Server). `http2` and `http3` at the `http` level apply to every server,
and `set` may overwrite a `map` variable, as nginx allows. Diagnostic and log
variables work as in nginx, among them `$sent_http_*`, `$request_completion`,
`$pipe`, `$hostname`, `$tcpinfo_*`, `$ssl_curve`, `$ssl_curves`,
`$ssl_ciphers`, `$ssl_session_id` and the client certificate's
`$ssl_client_fingerprint` and `$ssl_client_v_*`; `$nginx_version` is the
proxy's version. The response carries a report with
every directive, its file and line, and one of four classes: converted,
converted with a note, replaced by a built-in behavior, or unsupported.
`?dryRun=true` returns the report and the resources without a change set.
The console's Changes page uploads and previews the report.

## Importing from Caddy

`POST /api/v1/import/caddy` takes a Caddyfile, or a `.tar`, `.tar.gz` or `.zip`
of the Caddy directory whose Caddyfile nearest the top is the main one, with
the files its `import` and `tls` lines name, links followed and absolute
paths matched against the archive as for nginx. An `include` or `import`
naming files the upload lacks is reported. It answers like the nginx import,
with the same report classes and `?dryRun=true`.

Site blocks become sites on listeners for their ports, with Caddy's
automatic HTTPS: a site with a public name gets an ACME certificate (one
certificate covers the names a wildcard site already covers) and plain HTTP
redirected to HTTPS; `http://`, `localhost`, IP addresses and `auto_https`
change that as in Caddy. `tls { dns <provider> ... }` and the global `acme_dns` issue over DNS-01
for the providers above, with Caddy's option names; a `{env.NAME}` value is
read from a `.env` next to the Caddyfile, and without it, or with another
provider, a wildcard site gets no certificate and the report says so. Snippets and
imports with `{args[N]}` are expanded. Handlers (`reverse_proxy`,
`php_fastcgi`, `file_server` with `try_files`, `respond`, `redir`, `abort`,
`error`, `handle`, `handle_path`, `route`) become routes, in Caddy's
directive order. Path, method, header, `header_regexp`, `path_regexp` and
`query` matchers become route matches; `host`, `remote_ip`, `client_ip`,
`protocol` and `not` become a CEL condition. `reverse_proxy` passes the
client's Host and the `X-Forwarded-*` headers as Caddy does, leaves upstream
redirects alone, and takes `h2c://` targets, a target from a placeholder
(through a dynamic upstream), cookie and query balancing, `method`,
`rewrite` and the `transport http` keepalive and client certificate.
`php_fastcgi` serves the files under its root and passes `.php` scripts to
FastCGI. `encode`, `header`, `request_header`, `header_up` and
`header_down`, `basic_auth`, `forward_auth`, `log`, `skip_log` and the
`rate_limit` plugin become policies; with a path matcher they apply to
the routes under that path, copying the route that would take the requests
when none matches it exactly. A rate limit's events per window become a
rate with that many requests of burst. `request_body max_size`, `vars`,
`map` (a lookup per destination), `handle_errors` (error pages to a named
route), `bind` and the `tls` options `protocols`, `ciphers`, `curves` and
`client_auth` (for every site on the port) are converted too. WebSocket and
other Upgrade requests pass through `reverse_proxy`. Named routes run where
`invoke` names them. A `file` matcher becomes a file test on the route, so
matched `rewrite`, `uri` and handlers apply only when the file exists (or,
with `not`, does not). `try_files` takes `policy first_exist`.
`file_server` redirects to the canonical URI with a 308 as Caddy does (a
slash after a directory with an index file, none after a file), and
`disable_canonical_uris` turns that off. A `handle_errors` page that fails
itself leaves the first error's status.
`basic_auth` accepts bcrypt, argon2id and scrypt hashes. `unix//path`
targets of `reverse_proxy`, `php_fastcgi` and `forward_auth` become
`unix:/path` targets. `tls internal` gets a self-signed certificate for the
site's names in place of Caddy's local CA. `push` and `tracing` are dropped
with a note;
`templates`, `acme_server`, `fs` and Caddy plugins other than `rate_limit`
are reported unsupported.

Policy directives (`basic_auth`, `header`, `forward_auth` and so on) take any
matcher but `file`: one that is not a plain path becomes a CEL condition on a
copy of each route. `intercept` and the `handle_response` blocks of
`reverse_proxy` become error pages for statuses from 300 to 599; the proxy's
own errors with those statuses get them too. `method` changes the method sent
upstream. `on_demand` certificates are issued when the site is applied, for
the names it lists. Two answers differ from Caddy's: a directory found by a
`file` matcher is served without the redirect to its slash form, and an error
whose `handle_errors` file is missing is a 404.

## Admin access

On first start, with no account, the control plane prints a one-time setup
token; `POST /api/v1/auth/setup` with it creates the owner. Passwords are
Argon2id; TOTP second factors are optional per account; five failed logins
lock an account for 15 minutes. Sessions are HttpOnly, SameSite=Strict
cookies with a CSRF token (`X-CSRF-Token` on every write), 30 min idle and 24 h
absolute expiry. API tokens (`Authorization: Bearer <token>`) carry a role up
to their creator's, an expiry and optional client networks, and are stored
hashed. Roles: owner, admin, operator (apply, confirm, rollback), editor
(change sets), viewer, and guest (signs in, reaches only its groups). The
admin API stays on loopback unless `-admin-allow` lists client networks.

Groups scope resources to teams and domains. A resource's `group` field puts
it in a group; groups nest, and each member holds a group role (viewer,
editor, operator or admin) that also applies in every subgroup. On a grouped
resource a principal acts with the higher of its instance role and its group
role; API tokens cap both. A group can list domains (`shop.example` covers
the name and everything under it): its sites may only serve hostnames inside
them, and a subgroup's domains stay inside its parent's. Members read every
ungrouped listener and certificate (never a private key), which their sites
attach to; a resource's `sharedWith` lists further groups whose members read
it and reference it from their own, while only its owning `group` edits it.
They cannot reference anything else outside their groups, apply only change sets whose resources
are all in groups where they are operators, and confirm only the revisions
they applied. Each revision records the groups whose resources it changed:
members list only those revisions, and change sets they opened or whose
resources they can all read. Instance-wide views (nodes, fleet traffic, the
simulator, export, WASM modules, service discovery) need an instance role
of viewer or higher; a guest without a group role reaches only its own
account and tokens. Group admins manage members up to their own role and create
subgroups; a group's domains are changed from its parent.

`POST /api/v1/groups/{id}/adopt?changeset=` moves resources into a group in
a change set, to review and apply as usual: the listed sites, or with
`byDomain` every site whose hostnames lie inside the group's domains, along
with the routes, upstreams, policies and lookups they use. Anything another
resource outside the move also uses stays where it is and is reported as
shared, so one team's move never takes another's upstream; share it with
`sharedWith` instead. Listeners and certificates never move.

Single sign-on with an OpenID Connect provider (Google Workspace, Keycloak,
Entra ID or any with discovery) is set by an owner in Settings or with
`PUT /api/v1/settings/oidc`: issuer, client ID and secret, the callback URL
`/api/v1/auth/oidc/callback`, group-to-role mappings and a role for users in
no mapped group (empty refuses them), optionally limited to email domains.
The login uses the authorization code flow with PKCE and a nonce. The first
sign-in creates an account without a password, bound to the issuer and
subject; every sign-in sets its role from the mappings (the highest mapped
role wins; the last owner keeps its role). Local accounts keep working.

Every change, login, failure and recovery is written to an append-only audit
log whose entries are hash-chained (`GET /api/v1/audit`, `/audit/verify`).

Break-glass works only on the local socket `<data>/run/admin.sock` (0660):

```sh
proxelo admin reset-password --user owner   # new password, 2FA and sessions cleared
proxelo admin rollback --to last-confirmed
proxelo admin bind 127.0.0.1:9443          # move the admin API back
```

## Running the processes

Run both processes together (development, home lab):

```sh
go build -o proxelo ./cmd/proxelo
./proxelo up -data ./data -listen 127.0.0.1:9443 -proxy ../proxelo-proxy/target/release/proxelo-proxy
```

Proxies expose Prometheus metrics on `127.0.0.1:9145/metrics` by default
(`-- --metrics <addr|off>`). ACME uses `-acme-directory` and `-acme-email`.

`up` starts `proxelo control` and `proxelo-proxy run` as children, restarts
either one if it exits and stops both on SIGTERM. Arguments after `--` go to
the proxy (`-- --workers 4 --runtime per-core`). In production run them as two
services instead:

```sh
proxelo control -data /var/lib/proxelo -listen 127.0.0.1:9443 -socket /run/proxelo/control.sock
proxelo-proxy run --data /var/lib/proxelo --socket /run/proxelo/control.sock
```

The proxy dials the control socket (gRPC `DistributionService.Sync` from
`proxelo-api`), receives the newest snapshot on connect and on every apply,
and answers each with an ack. It keeps the last snapshot it applied in
`<data>/proxy/lkg.snap` and starts from it, so it serves traffic while the
control plane is down and reconnects when it is back.

### Proxies on other hosts

One control plane can drive proxies on several hosts. Open the node port
with `-node-listen` (env `PROXELO_NODE_LISTEN`), for example
`-node-listen 0.0.0.0:9444`. It serves the same stream over TLS 1.3 with a
certificate the control plane makes on first start and keeps in
`<data>/control/node.{crt,key}`; its SHA-256 fingerprint is logged and
shown in the console.

Each remote proxy needs a node token, created by an admin on the Nodes page
or with `POST /api/v1/nodes/tokens {"name":"edge-1"}`. The answer holds the
token, shown once, and the fingerprint. On the new host:

```sh
printf '%s\n' 'node_….…' > /etc/proxelo/node.token && chmod 600 /etc/proxelo/node.token
proxelo-proxy run --data /var/lib/proxelo --node-id edge-1 \
  --control control.example:9444 \
  --control-fingerprint <sha256> \
  --node-token-file /etc/proxelo/node.token
```

`PROXELO_NODE_TOKEN` can carry the token instead of the file, and
`--control-fingerprint-file` the fingerprint; both files are read again on
each reconnect. The proxy pins the certificate by its fingerprint, so no CA is involved, and the
control plane accepts a token only for the node it was made for: `--node-id`
must be that name, or `<name>/<member>` for one of several proxies sharing
the token as a pool (the Helm chart's proxy Deployment runs so). A pool
member serves what names `<name>`, and the token file is read again on
every reconnect. Deleting the token drops the node's connection and
refuses it from then on; the proxy keeps serving its last snapshot. The
Unix socket stays for proxies on the control host.

Every node receives the same snapshot. A listener, stream or mail server
with `nodes` set runs only on the proxies whose `--node-id` is listed (a
local proxy's node ID defaults to its host name); one without serves on
every node. Two of them may then share an address when their nodes do not
overlap, for example an `0.0.0.0:443` listener on `edge-1` with other
certificates than the one on `edge-2`, and a node binds only the addresses
meant for it.

Validation warns about a node ID that no proxy has connected with and no
node token names, and suggests the closest known one, so a typo such as
`egde-1` does not quietly serve nowhere. The console's Nodes field offers
the known IDs as checkboxes. A node that is gone for good can be forgotten
under Nodes › Offline nodes.

To upgrade the proxy binary without dropping connections, replace the file
and send SIGUSR2 to the proxy (or to `proxelo up`, which then supervises the
new process). The new process takes over the listening sockets from the
running one and starts accepting; the old one stops accepting, lets open
connections finish (`--drain`, 60s by default) and exits. If the new binary
fails to start, the old one keeps serving. SIGQUIT is the same graceful stop
without a successor. Under systemd, use `Type=notify`, `NotifyAccess=all` and
`ExecReload=/bin/kill -USR2 $MAINPID`.

## Kubernetes

The Helm chart runs the control plane and a proxy as two
containers of one StatefulSet pod. They share the control socket, and the
SQLite database lives on the pod's volume. A LoadBalancer Service
`<release>-proxelo-proxy` carries the traffic, and a ClusterIP Service
`<release>-proxelo-admin` serves the console. Each release publishes the
chart as `oci://ghcr.io/null-variable/charts/proxelo` with the release's
version, whose default images are that release's; `charts/proxelo` is its
source:

```sh
helm install px oci://ghcr.io/null-variable/charts/proxelo -n proxelo --create-namespace \
  --set kubernetes.gatewayClass.create=true   # needs the Gateway API CRDs
kubectl -n proxelo logs statefulset/px-proxelo -c control | grep -i "setup token"
kubectl -n proxelo port-forward svc/px-proxelo-admin 9443
```

`proxelo control -kubernetes` (`PROXELO_KUBERNETES=1`, which the chart sets)
watches the cluster through the pod's service account and syncs within a
moment of a change, with a full sync every 5 seconds as a backstop.

With `proxy.deployment.enabled` the proxies run as a Deployment of their own
(`proxy.deployment.replicas`) instead of beside the control plane:

- The node port is turned on for them.
- The controller keeps a node token for node pool `proxy.deployment.pool`
  (default `proxies`) and the node port fingerprint in the Secret
  `<release>-proxelo-node`. It recreates the Secret when it is deleted and
  makes a new token when the token is revoked in the console. The pods
  mount both as files and read them again on each reconnect
  (`--node-token-file`, `--control-fingerprint-file`), so neither change
  needs a restart.
- Each pod joins as `<pool>/<pod name>`. A listener, stream or mail server
  whose `nodes` names the pool serves on every member.
- `GET /ready` on the metrics port answers 200 once a snapshot serves,
  which the pods' readiness probe uses.
- A pod that is deleted keeps accepting for 5 seconds (`preStop`), until the
  nodes know that it stops, and then finishes its connections. This and the
  proxies per Gateway below need Kubernetes 1.30 or later.

```sh
helm install px oci://ghcr.io/null-variable/charts/proxelo -n proxelo --create-namespace \
  --set proxy.deployment.enabled=true --set proxy.deployment.replicas=3
```

What it serves:

- **Ingresses** of an IngressClass with controller
  `proxelo.io/ingress-controller` (the chart creates `proxelo`). An Ingress
  without a class counts when that class is the cluster default
  (`kubernetes.ingressClass.default`).
  - Rules go on port 80.
  - Hosts named under `tls` also go on 443 with the `kubernetes.io/tls` Secret.
- **Routes** attached to Gateways of a GatewayClass with controller
  `proxelo.io/gateway-controller`, by listener protocol:

  | Protocol | Routes | Becomes |
  |---|---|---|
  | `HTTP` | HTTPRoute, GRPCRoute (h2c) | a listener |
  | `HTTPS` (`tls.mode: Terminate`) | HTTPRoute, GRPCRoute | a TLS listener with the Secret |
  | `TLS` (`tls.mode: Passthrough`) | TLSRoute | a TCP stream routing by SNI name (`sslPreread`), TLS untouched |
  | `TLS` (`tls.mode: Terminate`) | TLSRoute | a route of such a stream with `tls`: the Secret's certificate here, decrypted bytes to the backend |
  | `TCP` | TCPRoute | a TCP stream |
  | `UDP` | UDPRoute | a UDP stream |

  - Service ports beyond 80 and 443 go in `proxy.service.ports`, unless
    Gateways have proxies of their own (below).
  - GRPCRoute method matches become paths: service and method are an
    exact `/service/method`; a service alone is the prefix `/service/`.
    The backends are spoken to with gRPC (h2c), and gRPC-Web requests are
    translated.
  - A `BackendTLSPolicy` (v1) has its Services reached over TLS: the
    `hostname` is sent as SNI and checked in the certificate, or one of the
    `subjectAltNames` (DNS names and URIs such as SPIFFE IDs) when there are
    any. The CA is `ca.crt` of the ConfigMaps in `caCertificateRefs`, the
    ClusterTrustBundles there (`certificates.k8s.io/v1beta1`, which the
    cluster must have turned on), or the system's with
    `wellKnownCACertificates: System`. Of two policies for a
    target the older one counts, and one naming the port comes before one for
    the whole Service. While a policy cannot be used, its Services' rules
    answer 500 rather than send unchecked. It applies to HTTPRoutes,
    GRPCRoutes, TCPRoutes and TLSRoutes that terminate TLS, not to Ingresses.
    On any upstream the names are `tls.verifyDnsNames` and `tls.verifyUris`.
  - A Gateway's `tls.backend.clientCertificateRef` is the client certificate
    shown to the backends a `BackendTLSPolicy` has reached over TLS.
  - A Gateway's `tls.frontend` checks client certificates on its `HTTPS`
    listeners, by `default` or `perPort`, against `ca.crt` of ConfigMaps
    or ClusterTrustBundles.
    `AllowValidOnly` fails the handshake without a valid one (on any listener
    `tls.clientAuth` with `mode: require` and `reject: true`);
    `AllowInsecureFallback` asks for one and lets every client in. A port has
    one check: of Gateways and Ingresses sharing proxies, a listener asking
    for another than the port has is not accepted (`PortUnavailable`).
  - A TLSRoute's hostnames are its SNI names. On one port the route
    whose own hostname is more specific gets a name, the older one on a tie;
    a TLSRoute without hostnames takes the rest.
  - `ExternalAuth` in an HTTP or HTTPS listener's `filters.requests`
    (experimental channel) is asked before a route is chosen, in the order
    listed, so routes can match headers the service sets. Gateways sharing
    proxies share a port's hostnames: all their filters for one run. A
    listener whose service cannot be resolved serves nothing, and one with
    an `ExtensionRef` filter is not `Accepted`.
  - `TLS` listeners of both modes may share a port, told apart by SNI name.
  - `TLS` and `HTTPS` listeners may share a port. The HTTPS listener's
    `passthrough` then names the TLS stream, which has no address of its
    own: the listener peeks the ClientHello, hands the names TLSRoutes
    serve to the stream, and terminates the rest itself.
  - TCPRoute and UDPRoute take the first rule's backends; one route per
    listener.
  - `allowedRoutes`, listener hostnames and `sectionName` apply.
  - A `ListenerSet` (v1) adds listeners to a Gateway whose `allowedListeners`
    takes its namespace (none by default). Routes name it as their parent
    (`kind: ListenerSet`), and its certificates in other namespaces need a
    ReferenceGrant from `ListenerSet`. The Gateway's own listeners come
    first, then the oldest ListenerSet's: a later one with the same port and
    hostname, or another protocol on the port, is `Conflicted` and does not
    serve.
  - Backends in another namespace need a ReferenceGrant.
- **Proxelo's own policies** (`proxelo.io/v1alpha1`, installed by the chart
  unless `kubernetes.crds` is false) attach what the Gateway API has no field
  for. `targetRefs` name Gateways (all listeners, or one with `sectionName`)
  or, except for `ListenerPolicy`, HTTPRoutes, in the policy's own namespace.
  [`examples/kubernetes/gateway-policies.yaml`](../examples/kubernetes/gateway-policies.yaml)
  has all four together with cert-manager.

  | Kind | What it does |
  | --- | --- |
  | `ListenerPolicy` | `http3` serves HTTP/3 on the HTTPS ports of a Gateway (a Gateway with its own proxies gets the UDP Service port too); `ech.secretRefs` are Secrets with an `openssl ech` file under `ech.pem`, the first offered to clients and the others still accepted |
  | `WAFPolicy` | the Coraza firewall with the OWASP Core Rule Set: `mode` (`Block`, `Detect`), `paranoia`, `anomalyThreshold`, `rules`, `exceptions` (a rule, under a `path` or everywhere), `requestBody`, `maxBody` and `denial`, the response sent for a refused request |
  | `OIDCPolicy` | signs users in with OpenID Connect; the client secret is `client-secret` of the Secret in `clientSecretRef`, or its `key`, and the provider must know the callback, `/oidc_callback` on the hostname unless `redirectURI` says otherwise |
  | `LuaPolicy` | a script with Envoy's Lua filter API, for rewrites, redirects and `httpCall` to the Services in `backends` |

  - A request passes the firewall first, then the sign-in, then scripts, then
    the route's own filters. Firewalls and scripts of the Gateway, the listener
    and the route all run, in that order. A target has one `OIDCPolicy`, the
    oldest, and a port one `ListenerPolicy`; the others are `Conflicted`.
  - A policy on a Gateway holds for its HTTPRoutes and GRPCRoutes. A request
    no route takes is answered 404 without the firewall, and an `ExternalAuth`
    filter of the listener is asked before it.
  - A body longer than `maxBody` passes the firewall without being looked at.
  - The firewall is `coraza-proxy-wasm` 0.6.0, pulled from `ghcr.io` by digest;
    `module` names another image or URL.
  - Policies fail closed: while a Secret, module or backend is missing or a
    setting is invalid, the routes of a `WAFPolicy`, `OIDCPolicy` or
    `LuaPolicy` answer 500. A `ListenerPolicy` that cannot be used leaves its
    port serving without the setting. The status has `Accepted` and
    `ResolvedRefs` for each target, with the reason.
  - Changed ECH and client Secrets are read with the periodic sync, within
    seconds; renewed certificates (`kubernetes.io/tls`) at once.

How Kubernetes objects map to Proxelo:

- **Paths**:
  - `Prefix /a` matches `/a` and everything under `/a/`.
  - `Exact` is an exact path.
  - `RegularExpression` is an anchored regex.
  - `ImplementationSpecific` is a plain prefix.
- **Matches**: HTTPRoute header, query and method matches become route
  conditions, ordered as the Gateway API ranks them (a method match, then
  more header matches, then more query matches win).
- **Filters**:
  - RequestHeaderModifier and ResponseHeaderModifier become a policy.
  - RequestRedirect becomes a redirect. Without a scheme or port it keeps
    the listener's port, unless that is 80 for HTTP or 443 for HTTPS.
  - URLRewrite (hostname, `ReplaceFullPath`, `ReplacePrefixMatch`)
    becomes a rewrite; RequestRedirect's path replacements a redirect.
  - RequestMirror copies each request, or its `percent` or `fraction`
    of them, to its backend; the answers are dropped.
  - Filters on a `backendRef` (header modifiers and URLRewrite) apply only
    to the requests sent to that backend; its path rewrite replaces the
    rule's.
  - Other filters leave the rule out and are reported in the route's status.
- **Timeouts**: a rule's `timeouts.request` bounds the whole request and
  `timeouts.backendRequest` each try at a backend. Past either the client
  gets 504, or, once the response started, a closed connection; `0s` is
  no limit.
- **Retries** (experimental `retry`): connection errors and timeouts, and
  the listed `codes` among 403, 404, 429, 500, 502, 503 and 504, are tried
  again up to `attempts` times (once by default, `0` for never), waiting
  `backoff` (25ms by default) doubled per retry plus jitter; a retry may
  reach the same endpoint. A code outside that list leaves the rule out.
- **Backends**: a single backend follows the Service's ready endpoints
  through EndpointSlices. Weighted `backendRefs` go to the Services'
  cluster IPs by weight, and the share of one that does not resolve gets a
  500. A Service port with `appProtocol:
  kubernetes.io/h2c` is spoken to in HTTP/2 without TLS; GRPCRoute
  backends always are. A Service with `trafficDistribution: PreferClose`
  (or `PreferSameZone`) gives its upstream `preferZone`: each proxy pod
  takes its zone from its `topology.kubernetes.io/zone` label, which
  Kubernetes 1.33+ sets from the node, and endpoints in that zone go
  first.
  - A single backend goes to the Service's cluster IP instead when the
    Service has the annotation `proxelo.io/service-upstream: "true"`, or
    when it or its namespace has the Istio ambient label
    `istio.io/use-waypoint` (other than `none`), so the waypoint sees the
    traffic; the annotation set to `"false"` keeps the endpoints. Health
    checks, sticky sessions and outlier detection then see one target, and
    the cluster spreads the connections.
  - In an ambient mesh, put the proxies' namespace in it
    (`istio.io/dataplane-mode=ambient`) for mTLS to the backends; a
    PeerAuthentication there should stay `PERMISSIVE`, as clients outside
    the mesh reach the proxies.
- **Istio ambient waypoint**: with `kubernetes.gatewayProxies.enabled`, a
  Gateway with an `istio.io/PROXY` listener is a waypoint. ztunnel ends the
  mesh's mTLS in the pod and hands each connection over with a PROXY
  protocol header, which names the Service and the client's identity.

  ```yaml
  apiVersion: gateway.networking.k8s.io/v1
  kind: Gateway
  metadata:
    name: waypoint
    namespace: shop
    annotations:
      ambient.istio.io/waypoint-inbound-binding: PROXY/15088
  spec:
    gatewayClassName: proxelo
    listeners:
      - {name: mesh, port: 15088, protocol: istio.io/PROXY}
  ```

  - The annotation, on the Gateway or its GatewayClass, has to name the
    listener's port: ztunnel finds the listener by it. Otherwise the Gateway
    is not `Programmed`.
  - Services use it through Istio's labels `istio.io/use-waypoint` and
    `istio.io/use-waypoint-namespace`, their own or their namespace's. The
    listener's `allowedRoutes.namespaces` says from which namespaces.
  - HTTPRoutes and GRPCRoutes with a Service as `parentRef` apply to that
    Service, whatever their `hostnames`. One in another namespace applies to
    the clients of its own namespace only. Neither needs a ReferenceGrant
    for its `backendRefs`. A Service port without a route goes to the
    Service's endpoints.
  - A Service port is served as HTTP unless its `appProtocol`, or else the
    start of its name (`tcp-`, `tls-`, `https-`, `mysql-` and so on), says
    otherwise, or it says nothing and has the number of a protocol whose
    server speaks first, such as 3306 or 5432. Connections to the other
    ports are relayed as they are.
  - TLSRoutes and TCPRoutes with a Service as `parentRef` apply to its ports
    that are not HTTP, TLSRoutes first and by SNI name, the most specific
    first; connections none of them takes go on as without a route. They have to
    be in the Service's namespace. Istio's own waypoint ignores a TLSRoute with
    hostnames.
  - A waypoint named by `istio.io/use-waypoint-canary` (and
    `istio.io/use-waypoint-canary-namespace`) serves the Service as well.
    ztunnel sends it the share of the connections that the annotation
    `istio.io/use-waypoint-canary-weight` says.
  - Connections to a headless Service go to the pod the client chose. istiod
    sends them through the waypoint only when the Gateway has the label
    `istio.io/waypoint-for: workload` or `all`.
    Connections to the address of any other pod behind such a waypoint, by the
    label of the pod or else of its namespace, go to that address on any port:
    as HTTP when they start with a request line, else relayed as they are.
    The client has to send first: a protocol whose server speaks first, such
    as MySQL, does not work there.
    Policies whose `targetRef` is the Gateway or its GatewayClass apply to
    them; routes and DestinationRules do not. The metrics name the pod, where
    Istio's own waypoint says `unknown`.
  - A ServiceEntry with these labels, or in a namespace with them, is served
    as a Service is: each of its hosts takes the routes, VirtualServices,
    DestinationRules, policies and metrics that name it. HTTPRoutes and
    GRPCRoutes name it as `parentRef` with kind `ServiceEntry`, and its hosts as
    `backendRef` with kind `Hostname`, both of group `networking.istio.io`.
    - `STATIC` and `DNS` send to the `endpoints`, `DNS` without any to the host
      itself. `addresses` may be blocks such as `10.0.0.0/8`.
    - `NONE` is not supported: ztunnel takes the waypoint's own connections too
      and would lead those to an address of the ServiceEntry back to it. Its
      requests get a 500 unless a route or VirtualService sends them elsewhere,
      and the ServiceEntry an Event.
    - `DYNAMIC_DNS` looks up the name each request or TLS connection asks for,
      when the wildcard host covers it. Another `Host` gets a 404, and a TLS
      connection with another name is closed.
    - `workloadSelector`, and with it WorkloadEntries, and unix socket endpoints
      are not supported and become a `NotConverted` Event on the ServiceEntry.
      `exportTo` is not read. A weighted `tcp` destination cannot be one with
      `DYNAMIC_DNS`.
    - ztunnel does not answer the DNS queries of a waypoint
      (`ambient.istio.io/dns-capture: "false"` on its pods, unless the Gateway's
      infrastructure annotations say otherwise): its answers for a ServiceEntry
      lead back to the waypoint.
  - AuthorizationPolicies with a `targetRef` to the Service, the ServiceEntry,
    the Gateway or,
    in `istio-system`, the GatewayClass are enforced; ztunnel enforces those
    without one. `CUSTOM` denies what its rules match, as its provider is in
    istiod's configuration, and `AUDIT` does nothing.
    Principals and trust domains of the mesh match under its `trustDomain` and
    all `trustDomainAliases`; `cluster.local` stands for these too.
  - VirtualServices for the `mesh` gateway, in the Service's namespace or the
    waypoint's, apply to Services without an HTTPRoute or GRPCRoute, with the
    subsets of DestinationRules. The share of a `tcp` rule's destination that
    cannot be used is closed. What cannot be converted becomes a `NotConverted`
    Event on the VirtualService.
  - The `trafficPolicy` of a DestinationRule sets the upstream of the Service,
    for the port and the subset: load balancing, connection pool limits and
    timeouts, outlier detection, `retryBudget` and TLS, whose Secrets are read
    from the waypoint's namespace, with Istio's keys (`cacert`, or `ca.crt`,
    also in `<credentialName>-cacert`). Settings of a port replace the others
    whole. Without a `connectTimeout`, connecting takes at most the mesh's, 10s
    by default. What is not supported, such as `http1MaxPendingRequests`,
    `useClientProtocol` and the locality settings `distribute` and
    `failoverPriority`, becomes a `NotConverted` Event on the DestinationRule.
    A Service whose TLS settings cannot be used is not served, rather than
    reached without them.
    - `maxConnections` holds per proxy pod. An HTTP request over it waits for a
      connection, a TCP connection over it is closed, and gRPC is not limited.
    - `proxyProtocol` names the client, so clients do not share connections.
    - `warmup` applies to `ROUND_ROBIN` and `LEAST_REQUEST`.
    - `tcpKeepalive` takes what it leaves out from the mesh's.
    - With `outlierDetection`, endpoints in the waypoint's zone go first, then
      those in its region, in the region `failover` names, and the rest. The
      regions are those of the nodes' `topology.kubernetes.io/region` labels and
      of a ServiceEntry's `locality`.
  - RequestAuthentications with a `targetRef` are enforced the same way: which
    tokens are taken, `presence`, where tokens are looked for, and the headers
    set from claims. A rule without `jwks` and `jwksUri` finds the keys
    through its issuer's discovery document. The proxy fetches keys itself;
    `timeout` is not read. A rule that cannot be used takes no token as valid
    and becomes a `NotConverted` Event.
  - Telemetries set the access log and tracing of HTTP requests, with the
    providers in the `istio` ConfigMap of `istio-system`: `envoyFileAccessLog`,
    whose format becomes a template, and `opentelemetry` with `http`. A request
    is logged once. What has no counterpart logs `-`, and bytes received include
    the request's head.
  - Istio's standard metrics (`istio_requests_total`,
    `istio_request_duration_milliseconds`, `istio_request_bytes`,
    `istio_response_bytes` and `istio_tcp_*`) are on the proxy's metrics port
    with `reporter="waypoint"` and the labels of Istio's own waypoint, when the
    mesh's `defaultProviders.metrics` or a Telemetry names `prometheus`. The
    control plane watches pods for the workload labels, which needs `list` and
    `watch` on pods. A Telemetry's `metrics` can disable metrics and add or
    remove tags. A tag's value is a string, a request or response header, a
    common attribute such as `request.method`, or several joined with `+`;
    other expressions and `customMetric` become a `NotConverted` Event. The
    `GRPC_*_MESSAGES` metrics are not counted. A series that stands still for
    an hour is dropped.
  - A request gets 503, as from Envoy, when its Service has no endpoint, the
    connection fails or times out, or the endpoint closes it before the
    response. A response that takes too long gets 504.
  - WasmPlugins with `targetRefs` run on HTTP requests, by `phase`, then
    `priority`, and on the responses in reverse. The control plane downloads the module (`http`, `https` or
    `oci`, 64 MiB at most, not from loopback or link-local addresses) and hands
    it to the proxies. Until it is there, requests are denied, or pass with
    `failStrategy: FAIL_OPEN`; a changed plugin runs as it was meanwhile.
    `FAIL_RELOAD` is `FAIL_CLOSE`. A plugin that does not start, for example
    because it refuses its configuration, answers 500 or passes requests, and
    the reason is in the proxy's log. Plugins see and change bodies only with
    the annotations `proxelo.io/wasm-request-body: 1m` and
    `proxelo.io/wasm-response-body: 1m`, which set the largest body handed to
    them; with both, the larger holds for both. They can call the clusters of istiod's their `pluginConfig` names
    in full, such as `outbound|80||auth.default.svc.cluster.local`.
    `valueFrom: HOST` takes a variable of the proxy's own environment, except
    `PROXELO_NODE_TOKEN`. Those of `type: NETWORK` run on the ports that are
    not HTTP and see the connection's bytes in both directions; while their
    module is missing, connections are closed, or pass with `FAIL_OPEN`.
    `verificationKey` is not supported and becomes a `NotConverted` Event; the
    plugin runs unverified.
  - TrafficExtensions, which take the place of WasmPlugins, run among them in
    the same order: `wasm` as above, `lua` as in an EnvoyFilter below.
  - EnvoyFilters with `targetRefs` are converted where there is an equivalent,
    as there is no Envoy: `request_headers_to_add`, `response_headers_to_add`
    (every `append_action`) and their `_to_remove` merged into a `ROUTE_CONFIGURATION`, `VIRTUAL_HOST`
    or `HTTP_ROUTE` (all routes of the Service's port), and the HTTP filters
    `local_ratelimit` (buckets per proxy, with descriptors), `ratelimit`,
    `fault`, `lua`, `ext_authz` (gRPC or HTTP; exact header names; one that
    cannot be converted refuses every request unless `failure_mode_allow`),
    `compressor` (gzip, brotli, zstd; responses only), `decompressor` (one for
    each of these encodings; no `dictionaries`), `header_mutation`
    (headers, not trailers or query parameters), `buffer` and
    `body_size_limit` (the smallest `max_request_bytes`; without one, request
    bodies have no limit),
    `bandwidth_limit` (one rate per proxy for the Service's port; a route's
    settings replace the filter's; no response trailers),
    `admission_control` (one; it decides after the access filters),
    `adaptive_concurrency` (one; a limit for each backend a route goes to,
    with the lowest latency of `interval` as minRTT, so requests are never
    held back to measure it),
    `ext_proc` (`envoy_grpc` only; bodies `NONE`, `STREAMED` or `BUFFERED`,
    also in mode overrides, attributes of the request, the connection's
    addresses and the response's code and headers, untyped metadata of the
    filters but not of clusters, where metadata in an answer about a piece of a
    `STREAMED` body may not reach the other filters, and no
    `observability_mode`; of a route's own settings `disabled`,
    `processing_mode`, `grpc_service`, `failure_mode_allow` and
    `metadata_options`; refuses every request when it cannot be converted,
    unless `failure_mode_allow`),
    `grpc_json_transcoder` (for gRPC ports; `proto_descriptor_bin` only, and
    `reject_unknown_method` and `reject_unknown_query_parameters` only
    together unless unknown parameters are ignored),
    `csrf`, `api_key_auth` (with a route's own settings; inline keys only) and
    `health_check` (without `pass_through_mode`, which does nothing here), where
    `csrf` and `api_key_auth` refuse every request when they cannot be converted,
    `header_to_metadata` (strings and numbers, for the `lua` filters after it,
    or on responses, which pass the filters in reverse, before it;
    a route's rules replace the filter's), `json_to_metadata` (likewise; the
    body is buffered, whatever its type), `set_metadata` (not `typed_value`),
    `grpc_web` and `grpc_http1_bridge` (for gRPC ports), `stateful_session` (cookies for the path `/`,
    not `strict`; the cookie's value is the proxy's own, and weighted backends
    get none), `custom_response` (a `local_response_policy` in place of what an
    upstream answered or of the proxy's own responses, after
    `local_reply_config`, which then applies to the new response too; not of
    responses to requests that do not parse; no `redirect_policy`;
    formats take `%RESPONSE_CODE%`, `%LOCAL_REPLY_BODY%`, `%REQ()%`, `%RESP()%`
    and `%PROTOCOL%`), `transform` (JSON objects only; a route's settings
    replace the filter's; formats take `%REQUEST_BODY()%` and `%REQ()%` for
    requests, `%RESPONSE_BODY()%`, `%RESP()%` and `%RESPONSE_CODE%` for
    responses, and `%PROTOCOL%`; no `clear_route_cache` or
    `clear_cluster_cache`), `cdn_loop`, `ip_tagging` (inline `ip_tags` for `request_type: BOTH`; an
    `x-envoy-ip-tags` of the client's is always dropped),
    `basic_auth` (inline `{SHA}` users; refuses every request when it cannot be
    converted; without `realm` it is the Service's address), `wasm` (modules at a
    remote `uri`, fetched directly, and otherwise as WasmPlugins, the annotations
    for bodies included), `jwt_authn` (one rule for
    the prefix `/`, asking for one provider, for all of several, or for any of them
    with `allow_missing`; keys are fetched from their `uri` directly; not next to a
    RequestAuthentication; refuses every request when it cannot be converted), `rbac` (`rules` with
    headers, paths, ports, addresses, the SNI and `io.istio.peer_principal`;
    refuses every request when they cannot be converted; shadow rules are
    ignored) and `cors` (a route's
    `CorsPolicy` with exact origins). Filters can be added, inserted, replaced, removed and
    merged by the name of another patch's filter or the router's; the filters
    istiod adds itself are not there to name. `rate_limits` of routes take the
    actions `request_headers`, `remote_address` and `generic_key`. A
    `NETWORK_FILTER` patch can merge `server_name`,
    `server_header_transformation`, `via`, `max_request_headers_kb` (60 by
    default), `normalize_path`, `merge_slashes`, `path_with_escaped_slashes_action`
    (`UNESCAPE_AND_REDIRECT` answers 307, or 400 to gRPC; all three as istiod's
    `pathNormalization` by default), `generate_request_id` (on unless istiod's
    `proxyHeaders` turn it off), `always_set_request_id_in_response`,
    `strip_matching_host_port`, `strip_any_host_port`, `strip_trailing_host_dot`,
    `forward_client_cert_details` (`X-Forwarded-Client-Cert` is dropped but for
    `ALWAYS_FORWARD_ONLY`; the Gateway's annotation
    `ambient.istio.io/xfcc-include-client-identity: "true"` puts the client's
    identity there instead, as in Istio),
    `scheme_header_transformation`,
    `early_header_mutation_extensions` (header mutation; before routing and policies),
    `delayed_close_timeout`, `http_protocol_options` (`allow_chunked_length`; `accept_http_10`,
    `allow_absolute_url` and preserved header case are always on), `upgrade_configs`
    (a protocol can be turned off; the others may be switched to),
    `http2_protocol_options` (stream limit, windows and `connection_keepalive`),
    `proxy_100_continue`, `forward_proto_config`, `stream_error_on_invalid_http_message`,
    `forward_client_cert_matcher` (which requests keep `X-Forwarded-Client-Cert`),
    `access_log` with filters, `access_log_options`, `tracing`,
    `internal_address_config` (sets `X-Envoy-Internal` and drops the `X-Envoy-*`
    headers only internal requests may have; without it nothing is dropped),
    `add_user_agent` (no `X-Envoy-Downstream-Service-Node`), `stream_flush_timeout`,
    `append_x_forwarded_port`, `use_remote_address`, `xff_num_trusted_hops`,
    `skip_xff_append`, `original_ip_detection_extensions` (one `xff`; without
    any of these the last address of `X-Forwarded-For` is the client that
    `remoteIpBlocks` and `remote_ip` see, as in Istio),
    `request_timeout` (from the end of the head; 408
    past it), `stream_idle_timeout` (none by default), `request_headers_timeout`
    (a client that stops sending is disconnected, without a 408),
    `local_reply_config` (mappers with `status_code_filter`, `header_filter`,
    `and_filter`, `or_filter` and CEL filters; `%LOCAL_REPLY_BODY%` of an error
    the proxy makes is its reason phrase, and a missing value is `-`, in JSON too),
    `proxy_status_config` (a `Proxy-Status` header on the errors the proxy makes for
    failed requests, named after `literal_proxy_name` or `server_name`; not
    `use_node_id`)
    and, in `common_http_protocol_options`, `max_headers_count` (1000
    by default), `headers_with_underscores_action`, `idle_timeout`, `max_connection_duration`
    (the connection closes after the first response past it), `max_stream_duration`
    (only for requests a route takes, as in Istio; 504 past it, or 408 while the
    body is not whole) and
    `max_requests_per_connection` into the `http_connection_manager`, and
    `INSERT_FIRST` or `INSERT_BEFORE` can put `connection_limit`,
    `local_ratelimit` and `rbac` before the connections to a Service's port, HTTP
    or not. Each port of each proxy counts its own, but for buckets with the same
    `share_key`; `rbac` refuses every connection when it cannot be converted, as
    with rules on headers. Whatever the order of the filters, the rate comes
    first and `rbac` last. On ports that are not HTTP also `tcp_bandwidth_limit`
    (one rate each way per proxy for the port; not 0) and `direct_response`
    (inline text, sent after the limits and authorizations). A `LISTENER` patch
    may merge `per_connection_buffer_limit_bytes` and other settings of Envoy's
    own workings, which change nothing here: buffers have the proxy's sizes, and
    `buffer` limits bodies. Its `access_log` has a line for each connection to
    the Service when it ends (no `filter`; no byte counts on HTTP ports). What
    Envoy refuses on a waypoint's listener, such as `socket_options`, gives an
    Event. A `LISTENER_FILTER` patch may add `local_ratelimit`, one bucket per
    proxy for the connections to all its Services. A `FILTER_CHAIN` patch may
    merge `metadata` and `transport_socket_connect_timeout`, which change
    nothing here. `ratelimit`
    asks a cluster of istiod's (`outbound|8081||ratelimit.default.svc.cluster.local`)
    or one a `CLUSTER` patch adds, with endpoints of priority 0 and 1
    and `ROUND_ROBIN`, `LEAST_REQUEST` or `RANDOM` between several (`RING_HASH`
    and `MAGLEV` have no hash here and are random too, as in Envoy); other `CLUSTER`
    operations do nothing on a waypoint in Istio either. Lua 5.1 scripts have headers, `respond`, the request and
    response body with `setBytes` (1 MiB at most), logging, `streamInfo`, dynamic metadata and `httpCall` to
    the same clusters, whose names must be in the script as whole strings, but
    not LuaJIT's `ffi`; `trailers` are those of gRPC responses, as the proxy
    sends no request trailers on; `metadata` is the `filter_metadata`
    merged into `HTTP_ROUTE`, and `bodyChunks` gives the whole body as one
    chunk. One that fails is logged and
    the request goes on, as in Envoy; one that runs over a second gets 500.
    `drain_timeout` and `drain_timeout_jitter` have no effect, which an Event
    tells: the proxy waits one round trip between its two GOAWAY frames.
    `http3_protocol_options`, `path_normalization_options`,
    `represent_ipv4_remote_address_as_ipv4_mapped_ipv6` and
    `add_proxy_protocol_connection_state` are accepted and change nothing on a
    waypoint. `typed_header_validation_config` is refused, as by released Envoys.
    Anything else is left out and becomes a `NotConverted` Event.
- **Conflicts**: the oldest object keeps a host and path that several claim.
- **Hostname precedence**: routes a listener narrows to the same name rank by
  their own hostnames first. On a listener for `abc.example.com`, a route for
  that name is searched before one for `*.example.com`, whatever their paths
  and ages; the wildcard's route gets the requests the first does not match.
  Proxelo's routes carry this as `tier`: a site searches its lowest tier
  first, and the next one only when nothing there matches.
- **Misdirected requests**: on an HTTPS port, a request for a hostname that
  belongs to another Gateway listener than the one the connection's SNI name
  chose gets a 421, so a browser reusing the connection opens a new one. A
  hostname no listener or route takes stays a 404. Listeners carry the names
  as `tls.separateNames`.
- **Listener isolation**: a request goes only to routes of the most
  specific listener on its port whose hostname matches it.
- **Host**: the client's Host header reaches the backend as sent, port
  included.
- **Unknown hosts** get a 404.
- **Metrics**: the `proxelo_upstream_*` series of each target carry the
  Service it stands for as `service="<namespace>/<name>"`.

[Flagger](https://flagger.app) can run canaries through the HTTPRoutes it
writes (`provider: gatewayapi:v1`). Its built-in `request-success-rate` and
`request-duration` checks do not know Proxelo's metrics, so name
MetricTemplates of your own under other names in the Canary's `analysis`:

```yaml
apiVersion: flagger.app/v1beta1
kind: MetricTemplate
metadata: {name: proxelo-success-rate, namespace: flagger-system}
spec:
  provider: {type: prometheus, address: http://prometheus.monitoring:9090}
  query: |
    100 * (sum(rate(proxelo_upstream_responses_total{service="{{ namespace }}/{{ service }}-canary",code!="5xx"}[{{ interval }}])) or vector(0))
    / ((sum(rate(proxelo_upstream_responses_total{service="{{ namespace }}/{{ service }}-canary"}[{{ interval }}])) or vector(0))
      + sum(rate(proxelo_upstream_failures_total{service="{{ namespace }}/{{ service }}-canary"}[{{ interval }}])))
---
apiVersion: flagger.app/v1beta1
kind: MetricTemplate
metadata: {name: proxelo-p99-seconds, namespace: flagger-system}
spec:
  provider: {type: prometheus, address: http://prometheus.monitoring:9090}
  query: |
    histogram_quantile(0.99, sum by (le) (
      rate(proxelo_upstream_response_seconds_bucket{service="{{ namespace }}/{{ service }}-canary"}[{{ interval }}])))
```

Prometheus has to scrape port 9145 of every proxy pod. Each weight step
starts new series, so make the metric's `interval` several scrapes long and
no longer than the analysis `interval`.

Each sync is one revision, authored `kubernetes`, and only when something
changed.

- **Ownership**: the resources it makes carry the label
  `proxelo.io/managed-by=kubernetes`. Each sync replaces only those, so
  resources made in the console or API stay.
- **Errors**: when the compiler rejects something, for example a port a
  hand-made listener already holds, that piece is left out and the rest
  applies. Objects show what they could not use:
  - Ingresses: a Warning Event (`kubectl describe ingress`), once per
    generation.
  - Gateways and routes: in their status conditions. A listener with a
    problem (an unknown route kind, a missing certificate) leaves the
    Gateway `Accepted` (reason `ListenersNotValid`) and `Programmed`; the
    other listeners serve. Routes still attach to a listener whose
    certificate is missing and are counted, but nothing serves there.
- **Request bodies** are limited to 1 MiB, as in nginx. The annotation
  `proxelo.io/max-body-size: 50m` on an Ingress, HTTPRoute or GRPCRoute, or on
  a Gateway for its routes without one, sets another size; `"0"` is no limit.
  Waypoints have none.
- **Status**: Ingress `status.loadBalancer` and Gateway `status.addresses`
  carry the proxy Service's load balancer address.
- **Proxies per Gateway** (`kubernetes.gatewayProxies.enabled`): the
  controller makes a Deployment, Service, ServiceAccount and Secret named
  `proxelo-<gateway>` in each Gateway's namespace, owned by the Gateway.
  - The pods join over the node port with a node token of their own pool,
    and the Gateway's listeners bind only on that pool. Gateways never
    share a port with each other or with Ingresses, which stay on the
    chart's proxies.
  - The Service forwards every listener port, so `proxy.service.ports`
    needs none of them. Its type is `kubernetes.gatewayProxies.serviceType`
    (a load balancer address, or the cluster IP otherwise, goes into
    `status.addresses`).
  - `spec.addresses` takes IP addresses (an empty value is assigned as
    usual): the first becomes the Service's `loadBalancerIP`, or its
    cluster IP with other Service types (the Service is made anew when it
    changes). An address the cluster refuses leaves the Gateway not
    `Programmed` (`AddressNotUsable`); another address type, not
    `Accepted` (`UnsupportedAddress`).
  - `routability: Cluster` on `spec.addresses` (experimental channel) makes
    that Gateway's Service a `ClusterIP` one, so it is reached only from the
    cluster. All of its addresses must ask for it, and a Gateway on shared
    proxies is not `Accepted` with it.
  - `spec.infrastructure` labels and annotations go on all four objects and
    the pods, with `gateway.networking.k8s.io/gateway-name`.
  - The Gateway is `Programmed` once its Service has an address and a proxy
    is available. When the Gateway goes, or leaves Proxelo's class, the
    objects and the pool's token go too.
- **Gateway API conformance** (v1.7.1, [report](conformance/gateway-api-v1.7.1.yaml), rerun with
  `test/gateway-api/run.sh`):
  the `GATEWAY-HTTP`, `GATEWAY-GRPC`, `GATEWAY-TLS`, `GATEWAY-TCP` and
  `GATEWAY-UDP` core profiles pass, with the extended features listener
  isolation, listeners on port 8080, static and empty Gateway addresses,
  method and query matching, response header
  modification, port, scheme and path redirects (301, 302, 303, 307 and
  308), host and path rewrites,
  `parentRef` ports (and routes refused for a port no listener has),
  WebSocket and h2c backends, request mirrors (several, and by
  percentage), request and backend timeouts, retries on status codes and
  connection errors, and header modification per
  backend, and with proxies per Gateway, infrastructure labels and
  annotations. gRPC clients reach plain HTTP listeners over h2c. A Gateway
  with a `parametersRef` or without an accepted listener is not accepted;
  status conditions other controllers set are kept.
  The `MESH-HTTP` and `MESH-GRPC` profiles pass through a waypoint in an
  Istio ambient mesh ([report](conformance/gateway-api-v1.7.1-mesh.yaml),
  `test/gateway-api/mesh.sh`), with all of the extended mesh features.

## API

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/{kind}[/{id}][?changeset=]` | List or read `listeners`, `sites`, `routes`, `upstreams`, `certificates`, `policies` |
| `POST/PUT/PATCH/DELETE /api/v1/{kind}[/{id}]?changeset=` | Create, replace, merge-patch (RFC 7396) or delete in a change set; `If-Match: "<resourceVersion>"` guards writes |
| `GET/POST /api/v1/changesets`, `GET/DELETE /changesets/{id}` | Change sets and what they touch |
| `GET /api/v1/changesets/{id}/diff` | Resource diff and effective diff |
| `POST /api/v1/changesets/{id}/validate` | Errors and warnings |
| `POST /api/v1/changesets/{id}/apply` | `{"mode": "confirm"\|"direct", "confirmTimeout": 120}` |
| `POST /api/v1/changesets/{id}/import`, `GET /api/v1/export` | YAML or JSON bundle |
| `POST /api/v1/import/nginx` | nginx configuration into a new change set, with the conversion report |
| `POST /api/v1/import/caddy` | Caddyfile into a new change set, with the conversion report |
| `GET /api/v1/revisions[/{rev}]` | Revision history (status, author, guard), or one revision with its resources |
| `POST /api/v1/revisions/{rev}/confirm`, `/rollback`, `PUT .../tag` | Commit-confirm, rollback (`0` empties), retention tag |
| `GET /api/v1/revisions/{rev}/snapshot` | Compiled snapshot (protobuf, includes keys; admin) |
| `POST /api/v1/cache/{policy}:purge` | Remove cached responses of a `cache` policy on every connected proxy: `{"keys"}`, `{"prefixes"}`, `{"tags"}` (upstream `Cache-Tag`) or `{"all":true}`; answers per node. Operator |
| `GET`/`POST /api/v1/wasm[?name=]`, `DELETE /api/v1/wasm/{sha256}` | WebAssembly modules for `wasm` and `waf` policies: list, upload (the module as the body), delete one no policy uses. Proxies receive the modules a snapshot needs before it |
| `GET /api/v1/nodes` | Connected proxies: active, last sent and last rejected revision, and whether they came over the node port |
| `GET /api/v1/nodes/known`, `DELETE /api/v1/nodes/known/{id}` | Node IDs that have connected or have a token, which `nodes` fields are checked against; forget one that is gone for good. Viewer to list, admin to forget |
| `GET`/`POST /api/v1/backups`, `GET`/`DELETE /api/v1/backups/{name}`, `GET`/`PUT /api/v1/backups/schedule` | List, take, download and delete backups; the schedule (`{"enabled":true,"everyHours":24,"keep":7}`). Admin; owner to change the schedule |
| `GET`/`POST /api/v1/nodes/tokens`, `DELETE /api/v1/nodes/tokens/{id}` | Node tokens for proxies on other hosts; the list and a new token come with the node port address and certificate fingerprint. Admin |
| `GET /api/v1/traffic?window=5m` | Requests, 5xx, upstream attempts and failures summed over every proxy (window up to 15m) |
| `GET /api/v1/schema` | JSON Schema of every resource spec, generated from `internal/model` (`go generate ./internal/model`) |
| `POST /api/v1/simulate` | Run requests (`{"requests":[{"method","target","headers","remoteAddr","listener","forwardAuths"}]}`) against the latest or a given `revision`, and with `"changeset"` against that change set as it would apply; returns site, route, rewritten URI, upstream or file, status and a trace. The services of a site's `preRouting` are not asked: `forwardAuths` lists what they answer, in order (`{"status":200,"headers":[{"name","value"}]}`), and one without an answer allows the request |
| `/api/v1/auth/{status,setup,login,logout,me,password,totp/*,tokens}` | Accounts, 2FA, API tokens; `status` tells whether setup is pending and whether single sign-on is on, `me` returns the session CSRF token |
| `GET /api/v1/auth/oidc/{start,callback}`, `GET`/`PUT /api/v1/settings/oidc` | OpenID Connect sign-in and its settings (owner) |
| `GET /api/v1/tap?site=&route=&cidr=&sample=&header=` | Live Tap: matching requests as server-sent events |
| `/api/v1/users`, `GET /api/v1/audit[/verify]` | Account management and audit log (admin) |
| `GET/POST /api/v1/groups`, `PATCH/DELETE /groups/{id}`, `PUT /groups/{id}/members`, `DELETE /groups/{id}/members/{user}` | Groups, their domains and member roles; the list returns the caller's effective role per group |
| `POST /api/v1/groups/{id}/adopt?changeset=` | Move sites (or every site inside the group's domains) into the group with what only they use; returns what moved and what stayed shared |
| `GET /api/v1/topology[?changeset=][&format=json\|mermaid\|dot][&traffic=5m]` | Request-flow graph (listener → site → route → upstream → target) of the resources the caller can read, as JSON or a Mermaid or Graphviz diagram; `traffic` (up to 15m) adds request and 5xx counts per node and edge |

Validation errors return `422` with field paths such as
`routes[rt_...].spec.action.proxy.upstream`.

A resource file can also be compiled offline:

```sh
go run ./cmd/proxelo compile examples/basic.json snapshot.bin
proxelo-proxy check snapshot.bin
```

## Web console

The admin listener serves the console at `/`. Its source is in `web/`
(Vite, React, TypeScript, TanStack Query and Router, SCSS; no Tailwind,
no CDN). The
build goes to `internal/ui/dist` and is embedded into the binary, so build
the web app before `go build`; without it the console answers 503.

```sh
cd web
bun install
bun run build                        # tsc --noEmit, then vite build into internal/ui/dist
PROXELO_API=127.0.0.1:9443 bun run dev   # dev server proxying /api to a running control plane
```

The end-to-end tests (`web/e2e`, Playwright) start `proxelo control` on a
fresh data directory and walk the console: first-owner setup, sign-in,
resources in a change set, apply, rollback, the import report and every
page. They test the console embedded in the binary, so build it first:

```sh
go build -o /tmp/proxelo ./cmd/proxelo
(cd web && bunx playwright install chromium && PROXELO_BIN=/tmp/proxelo bun run e2e)
```

`go generate ./internal/ui` runs the same install and build.

| Screen | What it does |
|---|---|
| Dashboard | 5-minute traffic, 5xx and upstream failure rates, node sync, certificates expiring within 30 days, recent revisions, pending-confirmation banner |
| Sites, Routes, Upstreams, Certificates, Policies, Listeners | Lists with search; editors generated from `/api/v1/schema` (reference fields become pickers) with a Raw JSON tab; server field errors shown at the field; site route tree with nginx match badges |
| Topology | The configuration as a request-flow diagram, filterable by group; drag a node onto another (valid targets light up) or use the side panel to connect listener → site, site → route, route → child route or upstream, remove connections, attach or detach certificates and policies, add resources and upstream targets, all into the active change set; a traffic overlay sizes edges by recent requests and colors them by 5xx share; targets a proxy reports down are red; export as SVG, PNG, Mermaid, Graphviz DOT or JSON |
| Changes | Change sets (the active one is the draft every edit goes to), resource and effective diff, validate with safety findings, apply with commit-confirm, import (bundle or nginx configuration with its conversion report), export, discard; revisions with confirm and rollback |
| Live Tap | Requests as proxies finish them, filtered by site, route and client CIDR with sampling: status, timing, chosen upstream and selected request headers (never credentials or bodies) |
| Simulator | One request against the latest revision, side by side with the active change set |
| Nodes, Settings | Proxy sync state and the targets each proxy has taken out; password, TOTP, API tokens, groups with members and domains, users, single sign-on and the audit log |

Light and dark modes follow the system and can be switched. Pages are laid
out for 390px phones and up. The editors render from `GET /api/v1/schema`, so
a new model field shows up in the console after `go generate
./internal/model` with no web change.

## Database migrations

The store keeps its schema version in SQLite `PRAGMA user_version` and
upgrades on open (`internal/store/migrate.go`). Each migration is a
function appended to an ordered list and runs in its own transaction with
foreign keys checked afterwards. Before the first step the database is
copied to `proxelo.db.v<N>-<UTC time>.bak` with `VACUUM INTO`. A database
newer than the binary is refused. Databases from before change sets (no
version) migrate too: the latest revision becomes the head and unapplied
edits move into one change set.

To change the schema, append a migration; never edit a released one.
`TestNewAndMigratedSchemasMatch` checks that a new database and an
upgraded one end up identical.

## Backup and restore

`proxelo backup [-data dir] <file|->` writes the database (copied in one
transaction, so it is safe while the control plane runs) and the node port
certificate to a tar.gz. `proxelo restore [-data dir] <file|->` checks the
backup, refuses one from a newer schema, keeps the current database as
`proxelo.db.pre-restore-<UTC time>.bak` and puts the backup in its place;
the control plane must be stopped, and publishes the restored latest
revision when it starts. In the container:

```sh
docker compose exec -T control proxelo backup - > proxelo-backup.tar.gz
docker compose stop control
docker compose run --rm -T control restore - < proxelo-backup.tar.gz
docker compose start control
```

When `proxelo control` starts with a version other than the one that last
ran on the data directory (kept in `<data>/control/version`), it first
writes `<data>/backups/auto-<UTC time>-<old>-to-<new>.tar.gz` and keeps the
newest five, so an update, such as one Watchtower pulls, can be undone by
restoring that file with the previous image.

**Settings › Backups** in the console (admins) does the same while the
control plane runs, writing into `<data>/backups/`:

- **Back up now** writes `manual-<UTC time>.tar.gz`.
- Each backup can be downloaded or deleted from the list.
- The owner can turn on a schedule: every N hours (1–720) it writes
  `scheduled-<UTC time>.tar.gz` and keeps the newest N (1–365).
- Manual and upgrade backups are never pruned.
- Downloads hold password hashes and private keys, and each one is written
  to the audit log.
- Restoring stays the `proxelo restore` step above, with the control plane
  stopped.
