# syntax=docker/dockerfile:1
# proxelo image: the control plane with the web console embedded, and
# proxelo-proxy next to it for dry-loads and the request simulator. The proxy
# source comes from the build context named "proxy":
#   docker build --build-context proxy=../proxelo-proxy -t proxelo .
# compose.build.yaml passes it the same way; .github/workflows/image.yml
# publishes the image to ghcr.io.

FROM oven/bun:1.5-alpine AS web
WORKDIR /src/web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN mkdir -p ../internal/ui/dist && bun run build

# Encrypted Client Hello needs OpenSSL 4, which Alpine does not package yet.
# The options are those of Alpine's own openssl. Its security updates do not
# come with the base image: raise the version and checksum here
# and in proxelo-proxy's Dockerfile, which this stage matches.
FROM alpine:3.25 AS openssl
ARG OPENSSL_VERSION=4.1.1
ARG OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
RUN apk add --no-cache build-base perl linux-headers
WORKDIR /openssl
RUN wget -qO /openssl.tar.gz "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" \
 && echo "$OPENSSL_SHA256  /openssl.tar.gz" | sha256sum -c - \
 && tar -xzf /openssl.tar.gz --strip-components=1 \
 && case "$(uname -m)" in x86_64) opt=enable-ec_nistp_64_gcc_128 ;; *) opt= ;; esac \
 && ./Configure --prefix=/usr/local --libdir=lib --openssldir=/etc/ssl \
      shared enable-ktls no-zlib no-async no-comp no-idea no-mdc2 no-rc5 \
      no-ec2m no-ssl3 no-seed no-weak-ssl-ciphers no-tests no-docs $opt \
 && make -j"$(nproc)" \
 && make install_sw DESTDIR=/out

FROM rust:1.100-alpine3.24 AS proxy-build
RUN apk add --no-cache musl-dev make git pkgconf perl gd-dev libxml2-dev libxslt-dev
COPY --from=openssl /out/usr/local/ /usr/local/
ENV OPENSSL_DIR=/usr/local
WORKDIR /src
COPY --from=proxy Cargo.toml Cargo.lock ./
COPY --from=proxy crates/ ./crates/
# Link OpenSSL, libgd and libxslt dynamically, as on glibc.
ENV RUSTFLAGS="-C target-feature=-crt-static"
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p proxelo-proxy --features jemalloc \
 && cp target/release/proxelo-proxy /proxelo-proxy

# CI can replace this stage with the matching published platform digest.
# Keep the binary and the OpenSSL libraries it was linked against together.
FROM scratch AS proxy-runtime
COPY --from=openssl /out/usr/local/lib/libssl.so.4 /out/usr/local/lib/libcrypto.so.4 /usr/local/lib/
COPY --from=proxy-build /proxelo-proxy /usr/local/bin/proxelo-proxy

FROM golang:1.27-alpine3.24 AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
COPY --from=web /src/internal/ui/dist internal/ui/dist
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /proxelo ./cmd/proxelo

FROM alpine:3.25
RUN apk add --no-cache ca-certificates libgcc gd libxml2 libxslt \
 && addgroup -S -g 10001 proxelo \
 && adduser -S -D -H -u 10001 -G proxelo -h /var/lib/proxelo proxelo \
 && install -d -o proxelo -g proxelo -m 0750 /var/lib/proxelo /run/proxelo
COPY --from=proxy-runtime /usr/local/lib/libssl.so.4 /usr/local/lib/libcrypto.so.4 /usr/local/lib/
COPY --from=build /proxelo /usr/local/bin/proxelo
COPY --from=proxy-runtime /usr/local/bin/proxelo-proxy /usr/local/bin/proxelo-proxy
USER proxelo
ENV PROXELO_DATA=/var/lib/proxelo \
    PROXELO_CONTROL_SOCKET=/run/proxelo/control.sock \
    PROXELO_ADMIN_LISTEN=0.0.0.0:9443
VOLUME ["/var/lib/proxelo"]
EXPOSE 9443 9444
ENTRYPOINT ["proxelo"]
CMD ["control"]
