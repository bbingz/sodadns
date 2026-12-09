FROM --platform=$BUILDPLATFORM golang:1.27-alpine3.23 AS go-builder
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum* ./
RUN set -euo pipefail \
    && go mod download
COPY . .
RUN set -euo pipefail \
    && mkdir -p /out \
    && CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
       go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
       -o /out/sodadns ./cmd/sodadns \
    && install -m 0644 "$(go env GOROOT)/LICENSE" /out/go-LICENSE

FROM alpine:3.22 AS unbound-builder
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
ARG UNBOUND_VERSION=1.26.2
ARG UNBOUND_SHA256=d8ee7aa6bbb3ff1be7d9e57637d0d0ec2f18273a8efff1a0afe2c665858b96f7
WORKDIR /tmp/unbound
RUN set -euo pipefail; \
    apk add --no-cache \
        build-base \
        ca-certificates \
        curl \
        expat-dev \
        libevent-dev \
        linux-headers \
        openssl-dev; \
    curl -fsSL --retry 3 \
        "https://nlnetlabs.nl/downloads/unbound/unbound-${UNBOUND_VERSION}.tar.gz" \
        -o unbound.tar.gz; \
    echo "${UNBOUND_SHA256}  unbound.tar.gz" | sha256sum -c -; \
    tar -xzf unbound.tar.gz; \
    cd "unbound-${UNBOUND_VERSION}"; \
    ./configure \
        --with-libevent \
        --with-pthreads \
        --disable-shared \
        --enable-static \
        --disable-rpath \
        --without-pythonmodule \
        --disable-documentation \
        --with-pidfile=/run/sodadns/unbound.pid \
        --prefix=/usr \
        --sysconfdir=/etc \
        --localstatedir=/run/sodadns \
        --with-chroot-dir=""; \
    make -j"$(nproc)"; \
    make DESTDIR=/out install; \
    strip /out/usr/sbin/unbound /out/usr/sbin/unbound-checkconf /out/usr/sbin/unbound-anchor; \
    mkdir -p /out/defaults /out/licenses; \
    install -m 0644 LICENSE /out/licenses/unbound-LICENSE; \
    rc=0; \
    /out/usr/sbin/unbound-anchor -a /out/defaults/root.key -f /etc/resolv.conf -R || rc=$?; \
    case "${rc}" in 0|1) ;; *) exit "${rc}" ;; esac; \
    grep -q 'DNSKEY' /out/defaults/root.key; \
    chmod 0644 /out/defaults/root.key

FROM --platform=$BUILDPLATFORM alpine:3.22 AS oxidns-fetcher
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
ARG TARGETARCH
ARG OXIDNS_VERSION=v1.7.1
ARG OXIDNS_SHA256_AMD64=6c82984e477d70d0c9259a6c7997496e248c78a384b2b7585908bba7f4af854c
ARG OXIDNS_SHA256_ARM64=2e58721f840c3a4f1b92ed953857f14a65d2e825f8072917c262f7e34e2f21bd
RUN set -euo pipefail \
    && apk add --no-cache curl \
    && case "${TARGETARCH}" in \
       amd64) \
           oxidns_arch="x86_64"; \
           oxidns_sha256="${OXIDNS_SHA256_AMD64}" \
           ;; \
       arm64) \
           oxidns_arch="aarch64"; \
           oxidns_sha256="${OXIDNS_SHA256_ARM64}" \
           ;; \
       *) \
           echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; \
           exit 1 \
           ;; \
       esac \
    && mkdir -p /tmp/oxidns /out /out/licenses \
    && cd /tmp/oxidns \
    && curl -fsSL --retry 3 \
       "https://github.com/svenshi/oxidns/releases/download/${OXIDNS_VERSION}/oxidns-${oxidns_arch}-unknown-linux-musl.tar.gz" \
       -o oxidns.tar.gz \
    && echo "${oxidns_sha256}  oxidns.tar.gz" | sha256sum -c - \
    && tar -xzf oxidns.tar.gz \
    && install -m 0755 oxidns /out/oxidns \
    && install -m 0644 LICENSE /out/licenses/oxidns-LICENSE \
    && cp -a webui /out/webui

FROM --platform=$BUILDPLATFORM alpine:3.22 AS rules-fetcher
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
RUN set -euo pipefail \
    && apk add --no-cache curl \
    && mkdir -p /out/defaults \
    && cd /out/defaults \
    && curl -fsSL --retry 3 "https://www.internic.net/domain/named.cache" -o root.hints \
    && curl -fsSL --retry 3 "https://www.internic.net/domain/named.cache.md5" -o named.cache.md5 \
    && expected_md5="$(tr -d ' \t\r\n' < named.cache.md5)" \
    && echo "${expected_md5}  root.hints" | md5sum -c - \
    && curl -fsSL --retry 3 "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat" -o geoip.dat \
    && curl -fsSL --retry 3 "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat.sha256sum" -o geoip.dat.sha256sum \
    && sha256sum -c geoip.dat.sha256sum \
    && curl -fsSL --retry 3 "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat" -o geosite.dat \
    && curl -fsSL --retry 3 "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat.sha256sum" -o geosite.dat.sha256sum \
    && sha256sum -c geosite.dat.sha256sum \
    && rm -f named.cache.md5 geoip.dat.sha256sum geosite.dat.sha256sum \
    && chmod 0644 root.hints geoip.dat geosite.dat

FROM alpine:3.22
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

LABEL org.opencontainers.image.title="SodaDNS" \
      org.opencontainers.image.description="SodaDNS: OxiDNS and Unbound recursive split-horizon DNS appliance" \
      org.opencontainers.image.source="https://github.com/bbingz/sodadns" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

RUN set -euo pipefail \
    && apk add --no-cache \
       ca-certificates \
       tzdata \
       libevent \
       openssl \
       expat \
       libcap-setcap \
    && addgroup -g 10001 -S sodadns \
    && adduser -u 10001 -S -D -H -s /sbin/nologin -G sodadns sodadns \
    && mkdir -p /data /run/sodadns /usr/share/sodadns/defaults /usr/share/licenses/sodadns

COPY --from=go-builder /out/sodadns /usr/local/bin/sodadns
COPY --from=go-builder /out/go-LICENSE /usr/share/licenses/sodadns/go-LICENSE
COPY --from=oxidns-fetcher /out/oxidns /usr/local/bin/oxidns
COPY --from=oxidns-fetcher /out/webui /usr/share/sodadns/webui
COPY --from=oxidns-fetcher /out/licenses/oxidns-LICENSE /usr/share/licenses/sodadns/oxidns-LICENSE
COPY --from=unbound-builder /out/usr/sbin/unbound /usr/sbin/unbound
COPY --from=unbound-builder /out/usr/sbin/unbound-checkconf /usr/sbin/unbound-checkconf
COPY --from=unbound-builder /out/usr/sbin/unbound-anchor /usr/sbin/unbound-anchor
COPY --from=unbound-builder /out/licenses/unbound-LICENSE /usr/share/licenses/sodadns/unbound-LICENSE
COPY --from=rules-fetcher /out/defaults/ /usr/share/sodadns/defaults/
COPY --from=unbound-builder /out/defaults/root.key /usr/share/sodadns/defaults/root.key
COPY defaults/ /usr/share/sodadns/defaults/
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/licenses/sodadns/

RUN set -euo pipefail \
    && setcap 'cap_net_bind_service=+ep' /usr/local/bin/oxidns \
    && chown -R sodadns:sodadns /data /run/sodadns

ENV TZ=Asia/Shanghai \
    DNSPORT=53 \
    UNBOUND_PORT=5301 \
    CNAUTO=yes \
    CNFALL=no \
    IPV6=no \
    UNBOUND_IPV6=no \
    BLOCK_HTTPS=yes \
    DNSSEC=no \
    UPDATE=weekly \
    WATCH_CUSTOM=yes \
    MIN_TTL=30 \
    MAX_TTL=3600 \
    NEG_CACHE_TTL=300 \
    LAZY_CACHE_TTL=86400 \
    CACHE_PERSIST=no \
    LOG_LEVEL=warn \
    API_ENABLE=no \
    API_LISTEN=127.0.0.1:9199 \
    API_WEBUI=no

VOLUME ["/data"]
EXPOSE 53/udp 53/tcp 9199/tcp

USER sodadns

HEALTHCHECK --interval=30s --timeout=6s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/sodadns", "test", "--quick", "--cn-domain", "localhost.", "--timeout", "2s"]

ENTRYPOINT ["/usr/local/bin/sodadns"]
CMD ["run"]
