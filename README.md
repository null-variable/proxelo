<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.jpg">
  <img alt="Proxelo" src="docs/images/banner-light.jpg">
</picture>

# Proxelo

[![All Contributors](https://img.shields.io/github/all-contributors/null-variable/proxelo?color=ee8449&style=flat-square)](#contributors)

**The nginx you already know, with an API, a web console, and changes you can
review, test and roll back.**

Proxelo is a web server, reverse proxy and load balancer. It speaks nginx's
semantics (location matching, `try_files`, `proxy_pass`, `limit_req`,
`proxy_cache`, the same upstream balancing), so an existing `nginx.conf`
imports directly. You stop editing text files on servers: you edit a change
set through the API or the console, see its diff, dry-run it in the real
proxy engine, apply it with an automatic rollback window, and every proxy
picks it up without a reload.

```text
  you ──► change set ──► validate ──► diff ──► apply ──► confirm
             (draft)    (dry-load in    (resource and     (rolls back
                         the engine)     effective)        on its own if
                                                           you don't)
```

## Why Proxelo

- **Bring your nginx or Caddy config.** `POST /api/v1/import/nginx` turns
  `nginx -T` output, a single `nginx.conf` or a tarball of `/etc/nginx` into
  resources, and
  `POST /api/v1/import/caddy` does the same for a Caddyfile, each with a
  report naming every directive, its file and line, and how it was converted. 599 of
  nginx's 783 directives are implemented, 17 partly; a
  [differential test](test/conformance) runs the same requests against
  nginx and Proxelo in CI.
- **Changes are safe by default.** Edits go into change sets that merge
  field by field. Validate compiles them and dry-loads the result in the
  proxy engine itself, so the control plane and the proxy never disagree.
  Apply is commit-confirm: unless you confirm within two minutes, the
  revision rolls back. A guard watches 5xx and upstream failures while the
  revision is pending.
- **No reloads, no lost connections.** Proxies receive snapshots over gRPC
  and swap them in atomically. Binary upgrades hand the listening sockets to
  the new process; open connections finish on the old one.
- **The proxy keeps serving.** Each proxy stores its last good snapshot and
  starts from it, so traffic does not depend on the control plane being up.
- **One control plane, many hosts.** Proxies on other machines join over a
  TLS node port with a per-node token; listeners can be limited to some
  nodes, so hosts may differ.
- **See what traffic does.** Live Tap streams the requests matching a
  filter as they finish. The simulator tells you which site, route and
  upstream a request would reach, and why, before you apply. The topology
  view draws listener → site → route → upstream with live traffic on it.
- **Built for teams.** Roles, groups scoped by domain that own sites and share
  upstreams read-only with other groups, API tokens, OpenID
  Connect single sign-on, TOTP, and a hash-chained audit log.
- **Fast.** The data plane is Rust. It matches nginx on keep-alive static
  files and proxying and runs a mixed soak with lower tail latency
  ([numbers below](#performance)).

## Quick start

You need Docker. The images for linux/amd64 and linux/arm64 are on GitHub's
container registry:

<!-- x-release-please-start-version -->
```sh
curl -fsSLO https://raw.githubusercontent.com/null-variable/proxelo/v0.1.20/compose.yaml
docker compose up -d
docker compose logs control        # prints the one-time setup token
```
<!-- x-release-please-end -->

Open http://127.0.0.1:9443 and create the owner account with the setup
token (the log also prints the `curl` command that does it). From there the console edits sites, routes and upstreams in a change
set, shows the diff and applies it; the Topology page does the same by
dragging connections between them.

### The same through the API

Everything the console does is an API call. Create the owner and an API
token:

```sh
A=http://127.0.0.1:9443/api/v1
CSRF=$(curl -s -c jar -X POST $A/auth/setup \
  -d '{"token":"<setup token>","name":"owner","password":"<12 characters or more>"}' | jq -r .csrfToken)
TOKEN=$(curl -s -b jar -H "X-CSRF-Token: $CSRF" -X POST $A/auth/tokens \
  -d '{"name":"cli","role":"owner","expiresIn":"24h"}' | jq -r .secret)
H="Authorization: Bearer $TOKEN"
```

Describe a site: static files at `/`, an API backend at `/api/`.

```yaml
# site.yaml
apiVersion: proxelo/v1
resources:
  listeners:
    - id: lst_http
      name: http
      spec: {address: "0.0.0.0:80", defaultSite: site_web}
  sites:
    - id: site_web
      name: web
      spec:
        listeners: [lst_http]
        hostnames: [{type: exact, value: example.com}]
        routes: [rt_api, rt_root]
  routes:
    - id: rt_api
      name: api
      spec:
        match: {path: {type: prefix, value: /api/}}
        action: {type: proxy, proxy: {upstream: up_api}}
    - id: rt_root
      name: root
      spec:
        match: {path: {type: prefix, value: /}}
        action: {type: static, static: {root: /srv/www, index: [index.html]}}
  upstreams:
    - id: up_api
      name: api
      spec: {targets: [{address: "10.0.0.5:8080"}]}
```

Load it into a change set, check it, and apply it. Apply waits two minutes
for a confirmation before rolling back on its own:

```sh
CS=$(curl -s -H "$H" -X POST $A/changesets -d '{"message":"first site"}' | jq -r .id)
curl -s -H "$H" -X POST $A/changesets/$CS/import --data-binary @site.yaml
curl -s -H "$H" -X POST $A/changesets/$CS/validate     # {"valid": true}
curl -s -H "$H" -X GET  $A/changesets/$CS/diff
curl -s -H "$H" -X POST $A/changesets/$CS/apply        # revision 1, "pending"
curl -s -H "$H" -X POST $A/revisions/1/confirm       # "confirmed"
```

Ask where a request would go, without sending it:

```sh
curl -s -H "$H" -X POST $A/simulate -d '{"requests":[{"target":"/api/users",
  "headers":[{"name":"Host","value":"example.com"}]}]}'
# → site_web, route rt_api, upstream up_api, targets ["10.0.0.5:8080"]
```

### Coming from nginx

```sh
nginx -T > full.conf
curl -s -H "$H" -X POST "$A/import/nginx?dryRun=true" --data-binary @full.conf
```

The report lists every directive as converted, converted with a note,
replaced by a built-in behavior, or unsupported, with its file and line.
Drop `?dryRun=true` to get a change set holding the converted resources,
then validate, diff and apply it as above. `nginx -T` prints every included
file; a tarball of the whole directory (`tar czf nginx.tgz -C /etc/nginx .`)
also brings certificates, htpasswd files and map/geo includes, with
`sites-enabled` symlinks followed. In the console, pick the folder itself.

### Coming from Caddy

```sh
curl -s -H "$H" -X POST "$A/import/caddy?dryRun=true" --data-binary @Caddyfile
```

Each site block becomes a site with Caddy's automatic HTTPS kept: an ACME
certificate for its names and HTTP redirected to HTTPS. To bring imported
files and a DNS token along, upload a tarball of the Caddy directory
(`tar czf caddy.tgz -C /etc/caddy .`) with a `.env` next to the Caddyfile
(`CF_API_KEY=...` fills `{env.CF_API_KEY}`), or pick the folder in the
console.

## How it works

```text
            API / web console (admin port, loopback by default)
                        │
              ┌─────────▼──────────┐
              │  proxelo control   │  Go, SQLite: change sets, revisions,
              │                    │  ACME; compiles resources to snapshots
              └─────────┬──────────┘
                        │ gRPC over the control socket (proxelo-api):
                        │ snapshots down, acks, health and traffic up
              ┌─────────▼──────────┐
              │   proxelo-proxy    │  Rust: HTTP/1.1, HTTP/2, HTTP/3,
              │                    │  TCP/UDP streams, mail
              └─────────▲──────────┘
                        │
                     clients
```

| Process | Repository | Role |
|---|---|---|
| `proxelo` | this repository (Go) | Control plane: API, web UI, storage, certificates, compiles configuration into snapshots |
| `proxelo-proxy` | [proxelo-proxy](https://github.com/null-variable/proxelo-proxy) (Rust) | Data plane: serves traffic from the active snapshot |

They share only the protocol in
[proxelo-api](https://github.com/null-variable/proxelo-api). Each apply
compiles the resources into one immutable snapshot; the proxy receives it,
loads it, acknowledges it and keeps it on disk, and keeps serving its last
good snapshot while the control plane is unavailable.
[docs/architecture.md](docs/architecture.md) covers the resource model, the
path of an edit to traffic, and the security boundaries.

## Features

| Area | What you get |
|---|---|
| Routing | nginx location kinds (exact, prefix, `^~`, `~`, `~*`) and nesting, rewrite, return, `error_page`, `try_files`, named-location handoff; match on method, headers, query and type-checked CEL expressions |
| Static files | index, `try_files`, `gzip_static`, autoindex (HTML, JSON, XML), WebDAV, FLV seeking; bodies go out with sendfile(2) |
| Proxying | HTTP, FastCGI, uwsgi, SCGI, gRPC, gRPC-Web and JSON to gRPC transcoding, memcached, WebSocket over HTTP/1.1 and HTTP/2; timeouts, retries, header and cookie rewriting, request body and method control |
| Load balancing | round robin, least_conn, ip_hash, hash, consistent hash (same picks as nginx), random and random two; backups, slow start, max connections with queueing, DNS re-resolution |
| TCP, UDP and mail | nginx `stream` servers and the mail proxy (POP3, IMAP, SMTP with STARTTLS) |
| Service discovery | Docker labels, Kubernetes EndpointSlices, Consul |
| Kubernetes | Helm chart (proxies beside the control plane, as their own Deployment, or one Deployment per Gateway); Ingress and Gateway API controller for HTTPRoute, GRPCRoute, TLSRoute, TCPRoute and UDPRoute, with watches, status and Events; policies for HTTP/3, ECH, the Coraza firewall, OpenID Connect and Lua; waypoint for an Istio ambient mesh |
| Health | passive failure tracking and active HTTP/TCP checks, reported per proxy |
| TLS | SNI certificates, ACME (HTTP-01, TLS-ALPN-01, DNS-01 through Cloudflare, Route 53, DigitalOcean, Gandi, GoDaddy, Porkbun, deSEC, DuckDNS, Namecheap, Linode, Hetzner or RFC 2136 for wildcards) with renewal, HTTP/2, HTTP/3 over QUIC, OCSP, client certificates |
| Access | rate and connection limits, IP rules, basic auth, forward auth, JWT, OpenID Connect sign-in, authorization by CEL expressions |
| Security | Coraza WAF with the OWASP Core Rule Set, proxy-wasm plugins |
| Caching | `proxy_cache` semantics: lock, stale-while-revalidate, background update, purge by key, prefix or `Cache-Tag` |
| Responses | header policies, `sub_filter`, SSI, gzip, charset, bandwidth limits, mirroring |
| Operations | commit-confirm, rollback, Live Tap, simulator, topology view, Prometheus metrics, audit log, break-glass socket, proxies on several hosts over a TLS node port, backup and restore, with backups from the console, on a schedule and before each new version |

[docs/reference.md](docs/reference.md) describes each feature, every API
endpoint and the console screens.

## Performance

`proxelo-proxy` compared with nginx 1.31.10, both serving the same
configuration with 2 workers pinned to 2 CPUs; the upstream and the load
generator (wrk, h2load) run on separate CPUs. Each bar is the median of
runs interleaved as nginx, proxelo, proxelo, nginx.

![Saturated load: proxelo-proxy relative to nginx](docs/images/bench-throughput.png)

Under saturation proxelo-proxy is level with nginx for keep-alive static
files and small proxied responses, ahead on large proxied responses, and
behind where per-request overhead dominates: HTTP/2 (S6, 70%), many idle
connections (S11, 81%) and TLS (S4, S5, 87–89%). At 4096 connections it
uses about 55 MiB against nginx's 20 MiB.

![60-minute soak](docs/images/bench-soak.png)

Below saturation, a 60-minute soak mixing static files, proxying, HTTP/2
and connection churn gave no errors or restarts on either side, lower p99
latency and slightly less CPU per request for proxelo-proxy. At fixed rates of
200k and 300k requests per second, p99 stayed within 2 ms of nginx.

These numbers come from a Docker VM on an Apple M4 (Linux aarch64) on a
shared host. Use the ratios, not the absolute values, and measure on the
target hardware before sizing a deployment. `test/bench` reproduces S1 and
S3; `test/bench/charts` holds the raw results and redraws these charts.

## Install

### Docker Compose

`compose.yaml` runs the control plane (`ghcr.io/null-variable/proxelo`) and
one proxy (`ghcr.io/null-variable/proxelo-proxy`) as two containers that
share only the control socket, as the two systemd units do in production.
Listeners you configure on ports 80 and 443 (TCP and UDP for HTTP/3) are
published on the host; the admin API and the proxy's metrics
(http://127.0.0.1:9145/metrics) only on the host's loopback.

| Variable | Default | Effect |
|---|---|---|
| `PROXELO_VERSION` | the file's release | Image tag: `X.Y.Z` pins a release, `X.Y` takes its patch releases, `latest` the newest release, `edge` follows main |
| `PROXELO_ADMIN_PORT` | `9443` | Host port of the admin API and console (loopback) |
| `PROXELO_HTTP_PORT`, `PROXELO_HTTPS_PORT` | `80`, `443` | Host ports for the proxy's listeners on 80 and 443 |
| `PROXELO_METRICS_PORT` | `9145` | Host port of the proxy's metrics (loopback) |
| `PROXELO_ADMIN_ALLOW` | private ranges | Networks the admin API accepts besides loopback |
| `PROXELO_ACME_EMAIL` | empty | ACME account contact |
| `PROXELO_SECURE_COOKIES` | empty | `1` marks session cookies Secure behind a TLS front |
| `PROXELO_NODE_LISTEN` | empty | Node port for proxies on other hosts, such as `0.0.0.0:9444`; uncomment the matching `ports:` line |
| `PROXELO_NODE_PORT` | `9444` | Host port the node port is published on |

State lives in the volumes `control-data` (database, ACME account,
break-glass socket) and `proxy-data` (the proxy's last-known-good snapshot
and cache), so a proxy restarted while the control plane is down keeps
serving. Listeners on other ports need a matching `ports:` entry for the
`proxy` service. Break-glass commands run inside the control container:

```sh
docker compose exec control proxelo admin reset-password --user owner
docker compose exec -T control proxelo backup - > proxelo-backup.tar.gz
docker compose down        # stop; add -v to delete the volumes
```

Each new version backs up the database to `<data>/backups` before it
starts. Settings › Backups in the console takes backups, downloads them and
schedules them. [docs/reference.md](docs/reference.md#backup-and-restore)
has restore.

The `proxelo` image alone runs `proxelo control` and carries
`proxelo-proxy` for dry-loads and the request simulator.

To build both images from source instead, check out
[proxelo-proxy](https://github.com/null-variable/proxelo-proxy) next to
this repository and add `compose.build.yaml`:

```sh
docker compose -f compose.yaml -f compose.build.yaml up -d --build
```

There `PROXELO_PROXY_SRC` points at another proxelo-proxy checkout,
`PROXELO_FEATURES` picks the proxy's allocator (`jemalloc` or `mimalloc`)
and `PROXELO_VERSION` sets the version `proxelo version` prints.

### Kubernetes

The Helm chart (published to `oci://ghcr.io/null-variable/charts/proxelo`,
source in `charts/proxelo`) installs the control plane and a proxy
behind a LoadBalancer Service. It also serves Ingresses of the `proxelo`
IngressClass and Gateway API routes (HTTP, gRPC, TLS passed through or terminated, TCP, UDP):

```sh
helm install px oci://ghcr.io/null-variable/charts/proxelo -n proxelo --create-namespace
```

[docs/reference.md](docs/reference.md#kubernetes) covers what maps to what.

### From source

Requires Go, [bun](https://bun.sh) and a proxelo-proxy build (see its
README):

```sh
(cd web && bun install && bun run build)   # web console, embedded by go build
go build -o proxelo ./cmd/proxelo
cp ../proxelo-proxy/target/release/proxelo-proxy .
./proxelo up -data ./data                  # control plane and proxy, restarted on exit
```

`proxelo up` supervises both processes for development and home labs;
arguments after `--` go to `proxelo-proxy run`, for example `-- --workers 4`.

### Production

Run the two processes as separate services sharing a data directory and the
control socket (`-socket`, `--socket`; default `/run/proxelo/control.sock`):

```sh
proxelo control -data /var/lib/proxelo -listen 127.0.0.1:9443 -socket /run/proxelo/control.sock
proxelo-proxy run --data /var/lib/proxelo --socket /run/proxelo/control.sock
```

To upgrade the proxy binary without dropping connections, replace the file
and send SIGUSR2; under systemd use `Type=notify`, `NotifyAccess=all` and
`ExecReload=/bin/kill -USR2 $MAINPID`. `proxelo control -h` lists every flag
and its environment variable. If you lock yourself out, the break-glass
socket `<data>/run/admin.sock` resets passwords, rolls back and rebinds the
admin API. [docs/reference.md](docs/reference.md#running-the-processes) has
the details.

Proxies on other hosts connect to the control plane's node port
(`-node-listen 0.0.0.0:9444`) with a node token from the Nodes page; see
[docs/reference.md](docs/reference.md#proxies-on-other-hosts).

`proxelo compile config.json snapshot.bin` compiles a resource file for
`proxelo-proxy serve` without a control plane.

## Status

Proxelo is in early development and has not had a stable release. The
resource model and API may still change between commits; the snapshot
protocol is versioned in proxelo-api. Bug reports and nginx configurations
that do not import well are especially welcome as issues.

## Development

```sh
go vet ./...
go test ./...
go test ./internal/compile -update   # rewrite golden snapshots
go generate ./internal/model         # rewrite schema.json after model changes
(cd web && bun install && bun run build)  # web console, before go build
PROXELO_PROXY=../proxelo-proxy/target/release/proxelo-proxy go test ./internal/compile -run TestRoundTrip
go run ./test/conformance -proxy ../proxelo-proxy/target/release/proxelo-proxy   # needs Docker
```

`TestRoundTrip` checks the snapshot contract with `proxelo-proxy`: every
compiled configuration loads in the proxy and routes to the site it was
compiled for. CI runs it against the proxy's main branch and its latest
release. The web console (`web/`, Vite, React, TypeScript) has its own
development server: `PROXELO_API=127.0.0.1:9443 bun run dev`. Its end-to-end tests are `PROXELO_BIN=<proxelo binary> bun run e2e`.

| Path | Contents |
|---|---|
| `cmd/proxelo` | Control plane binary |
| `internal/model` | Resources edited through the API, their field validation and generated JSON Schema |
| `internal/compile` | Resource to snapshot compiler, golden tests in `testdata/` |
| `internal/store` | SQLite storage: head resources, change sets, revisions, accounts, audit log |
| `internal/api` | REST API |
| `internal/deploy` | Apply, commit-confirm timer, guard, rollback |
| `internal/diff` | Field diff, three-way merge, effective snapshot diff |
| `internal/lint` | Validation warnings and admin-access safety checks |
| `internal/auth` | Argon2id, TOTP, instance and group roles |
| `internal/admin` | Admin listener with allowlist and rebinding |
| `internal/breakglass` | Local recovery socket |
| `internal/distrib` | Snapshot and ACME challenge distribution to proxies over the control socket |
| `internal/acme` | ACME issuance and renewal |
| `internal/topology` | Request-flow graph of a configuration, its traffic overlay and its Mermaid and DOT rendering |
| `internal/simulate` | Resident `proxelo-proxy sim` helper for dry-loads and simulation |
| `internal/importer` | Conversion report and archive reading shared by the importers |
| `internal/importer/nginx` | nginx configuration parser and converter, with the conversion report |
| `internal/importer/caddy` | Caddyfile parser and converter, with the conversion report |
| `internal/ui` | Serves the embedded web console build |
| `web` | Web console source (Vite + React + TypeScript, bun) |
| `examples` | Sample resource files |
| `test/bench` | Benchmark harness and the charts above, see its README |
| `test/conformance` | Differential test against nginx and the nginx directive coverage list, see its README |
| `Dockerfile`, `compose.yaml`, `compose.build.yaml` | Control plane image, the two-container setup, and its build from source |

## Contributors

We use [All Contributors](https://allcontributors.org/) to recognize code and non-code contributions.

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/th-release"><img src="https://avatars.githubusercontent.com/u/84012697?v=4&size=100" width="100px" height="100px" alt="cth.release"/><br /><sub><b>cth.release</b></sub></a><br /><a href="https://github.com/null-variable/proxelo/commits?author=th-release" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/pmh-only"><img src="https://avatars.githubusercontent.com/u/39158228?v=4&size=100" width="100px" height="100px" alt="Minhyeok Park"/><br /><sub><b>Minhyeok Park</b></sub></a><br /><a href="#infra-pmh-only" title="Infrastructure (Hosting, Build-Tools, etc)">🚇</a></td>
    </tr>
  </tbody>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).
