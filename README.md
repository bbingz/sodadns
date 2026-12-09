# SodaDNS

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://github.com/bbingz/sodadns/releases"><img alt="GitHub Release" src="https://img.shields.io/github/v/release/bbingz/sodadns?color=2563EB"></a>
  <a href="https://github.com/bbingz/sodadns/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/bbingz/sodadns/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: GPL-3.0-or-later" src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg">
  <img alt="Go: 1.27 stdlib-only" src="https://img.shields.io/badge/Go-1.27%20(stdlib--only)-00ADD8.svg">
  <img alt="OxiDNS: v1.7.1" src="https://img.shields.io/badge/OxiDNS-v1.7.1-orange.svg">
  <img alt="Unbound: 1.26.2" src="https://img.shields.io/badge/Unbound-1.26.2-2E8B57.svg">
  <img alt="Platforms: linux/amd64, linux/arm64" src="https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20linux%2Farm64-lightgrey.svg">
</p>

A production-hardened, container-ready **local recursive DNS** and **China split-horizon resolver** powered by two DNS engines — [OxiDNS](https://github.com/svenshi/oxidns) `v1.7.1` (Rust hot-path cache, policy routing, DoH/DoT, SOCKS5) and [Unbound](https://github.com/NLnetLabs/unbound) `1.26.2` (multi-core local root recursion with optional DNSSEC) — orchestrated by a zero-dependency Go controller (`sodadns`).

SodaDNS is a ground-up Go/Rust successor to legacy `kkkgo/PaoPaoDNS` (last code commit `2024-08-28`). It preserves local root recursion for domestic domains plus encrypted anti-pollution resolution for overseas domains while collapsing five stacked processes (`mosdns`, two `unbound` instances, two `dnscrypt-proxy` instances, and `redis`) into **two DNS processes**, eliminating negative-cache amplification, enforcing deterministic pre-promotion validation guardrails, and delivering sub-millisecond performance validated in both multi-million-query benchmarks and live high-concurrency deployments.

---

## Highlights

- **Two-process Rust + C runtime, stdlib-only Go controller**: `oxidns` + `unbound` supervised by a single zero-dependency Go binary (`sodadns`), shipping as a ~70 MB multi-arch (`linux/amd64`, `linux/arm64`) Alpine 3.22 image with SBOM and provenance attestations.
- **Proven throughput & low tail latency**: `96.1k QPS` (`p50 0.208 ms`) in container benchmarks with zero errors, and `0.69 ms` overnight wake `p50` (`100% <= 45 ms`) / `1.05 ms` peak expired-repeat `p50` (`56x` lower than legacy `1200 ms`) across `16.5h` (`15.44M` frontend / `6.25M` SodaDNS queries) with `99.9998%` `lazy_refresh` success, flat `476 MiB` peak RSS (zero leak), and zero external probe failures (`SERVE_EXPIRED_CLIENT_TIMEOUT=0`).
- **Privacy-preserving split-horizon routing**: Local domains (`*.lan`, `*.local`, `home.arpa`, `invalid`, `internal`, complete RFC1918, CGNAT `100.64.0.0/10`, loopback, link-local, and ULA reverse zones, plus `unbound_custom.conf` zones, authoritative `local-zone`s, and `local-data` overrides), optional `PTR_LOCAL_ONLY=yes` for public reverse lookups, local `NXDOMAIN`, and local `NODATA` stay strictly local and never leak overseas. `geoip_cn` checks strictly `["cn"]` (never `"private"`) to defeat private-IP poisoning.
- **Native lock-free SOCKS5 active circuit breaker (`SOCKS5_FALLBACK`)**: Cross-node primary/backup SOCKS5 HA for overseas DoH/DoT and rule updates with zero external proxy load balancer and full credential redaction (including passwords containing `@`, `:`, `/`, and `,`). With `API_ENABLE=yes`, `sodadns` probes primary via lightweight RFC 1928/1929 handshake (`5s` interval, zero external traffic) and toggles OxiDNS's lock-free `socks5_use_backup` matcher (`AtomicU8` store — zero `/api/reload`, zero cache flush, zero Go data-plane proxy), cutting tripped backup cold latency **`22.4x`** (`1572 ms -> 70.3 ms` in live production drill) while surviving `/api/reload` and in-place `/api/restart` and auto-recovering after `3` healthy probes (`15s` hysteresis).
- **Deterministic validation guardrail & LKG self-healing**: `/data/custom/*` is never overwritten. `sodadns render --validate` runs strictly read-only on both `DATA_DIR` and `RUN_DIR` (safe for `/data:ro` pre-upgrade checks). Live edits (`WATCH_CUSTOM=yes` or `SIGHUP`) and Go-supervised rule updates (`UPDATE` with per-host `UPDATE_JITTER`, or `SIGUSR1`) stage into isolated temp dirs, verify via `unbound-checkconf`, `oxidns check`, `.sha256sum` + `oxidns export-dat`, and an ephemeral loopback `oxidns start` probe before atomic promotion under `apiMu`, rolling back `.prev` on failure and falling back to `/data/.sodadns-lkg/custom/` on reboot.
- **Hardened & HA-ready by default**: Non-root `sodadns` (`10001:10001`) with `cap_drop: [ALL]` and `cap_add: [NET_BIND_SERVICE]`; private/loopback `ALLOW_CLIENTS` default (`REFUSED` otherwise); comma-separated multi-address `LISTEN_ADDR`; mandatory HTTP Basic Auth for non-loopback `API_LISTEN`; redacted error logs; boot-time zero-idle-write `${RUN_DIR}/status.json` (`sodadns status --json`, including live `swap_current_bytes` and `socks5_active`) and `sodadns test --json`.
- **Resource-aware auto-sizing**: Reads real `RLIMIT_NOFILE` and Linux cgroup v1/v2 CPU/memory limits to tune Unbound threads, slabs, TCP concurrency, `stream-wait-size`, and OxiDNS cache capacity automatically.

---

## Table of Contents

- [Performance & Live Production Soak](#performance--live-production-soak)
- [SodaDNS vs Legacy PaoPaoDNS](#sodadns-vs-legacy-paopaodns)
- [Architecture & Routing Order](#architecture--routing-order)
- [Quick Start](#quick-start)
- [Directory Layout & Custom Rules](#directory-layout--custom-rules)
- [Environment Variable Reference](#environment-variable-reference)
- [Observability & AdGuardHome Integration](#observability--adguardhome-integration)
- [Migrating from Legacy PaoPaoDNS](#migrating-from-legacy-paopaodns)
- [Troubleshooting & Runtime Notes](#troubleshooting--runtime-notes)
- [CLI Reference](#cli-reference)
- [Verification & CI](#verification--ci)
- [Contributing, Security & License](#contributing-security--license)

---

## Performance & Live Production Soak

<p align="center">
  <img alt="SodaDNS Measured Throughput and Live Production Soak Telemetry" src="docs/assets/performance-benchmarks.png" width="100%">
</p>

### Live 16.5h Overnight High-Concurrency Soak (Linux amd64, behind AdGuardHome)

16.5-hour continuous high-concurrency live traffic (evening peak through overnight wake) running `v0.2.2` with [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) (`network_mode: host`, loopback `API_ENABLE=yes` + Basic Auth, `SOCKS5`, `mem_limit: 8g`, `memswap_limit: 8g`, `MAX_TTL=600`, `LAZY_CACHE_TTL=300`, `SERVE_EXPIRED_TTL=86400`, `SERVE_EXPIRED_CLIENT_TIMEOUT=0`):

| Metric | Observed Result | Notes |
| --- | --- | --- |
| Live query volume (16.5h) | `6,253,242` SodaDNS / `~15.44M` frontend | `0.0166%` upstream errors (`1,036`), `0` `ERROR` logs, `0` frontend fallbacks, `0` probe drops |
| `cache_main` & `lazy_refresh` | `81.78%` hit / `99.9998%` refresh | `3,039,214 / 3,039,221` refreshes succeeded (`10h` straight with `0` new failures) |
| `forward_unbound` / `forward_overseas` | `99.95%` (`12.14 ms` avg) / `99.85%` (`155.24 ms` avg) | Local root recursion + `SOCKS5` encrypted DoH (`0.19%` upstream H2 frame resets) |
| Peak expired-repeat `A` (`>=10s`, n=2,231) | `p50 1.05 ms` · `p95 25.51 ms` · `max 49.02 ms` | Down `56x` from `59.45 ms` at legacy `1200 ms`; `100% < 50 ms` during evening peak |
| Overnight wake (`>=3h`, n=2,674) | `p50 0.69 ms` · `p95 3.30 ms` · `max 44.96 ms` | `2,674 / 2,674` all `<= 45 ms` (`A` n=584: `p50 0.83 ms`, `p95 14.45 ms`, `max 44.96 ms`) |
| Resource footprint & status churn | `4.80%` CPU (peak `9.24%`) · `286.5 MiB` RSS | `mem_peak` flat at `476.4 MiB` (`10h` zero growth); `status.json` frozen all `16.5h` (zero idle writes) |
| Live `SIGUSR1` `.dat` update & preflight | `9s` `SOCKS5` reload (PID unchanged) · `7/7` `test --json` | `--read-only --tmpfs /tmp -v ...:/data:ro render --validate` mutated `0` files in `/data/rules` |

### Live `v0.2.5` Two-Node Cross-HA & Active SOCKS5 Circuit-Breaker Drill (Linux amd64)

Sanitized production rollout and zero-downtime isolated failover drill across two active-active `v0.2.5` nodes (`SOCKS5` + cross-node `SOCKS5_FALLBACK`, loopback `API_ENABLE=yes`, `PTR_LOCAL_ONLY=yes`, `cgroup_parent: sodadns.slice` on `runc 1.5.x`):

| Verification Scenario | Observed Result | Notes |
| --- | --- | --- |
| Dual-node steady state & rolling upgrade | `0` client drops · `0` backup overflow · `0` `PTR` overflow | `forward_overseas_backup=0`, `fallback_non_a_aaaa secondary=0`; `status.json` `mtime` frozen nanosecond-flat across `5s` probe ticks |
| Live cgroup v2 swap cap & telemetry | `swap_current_bytes: 0` · `memory.swap.max=0` | `sodadns.slice` persisted across live `systemctl daemon-reload` on both hosts (`runc 1.5.2` & `1.5.3`) |
| Isolated dead-primary failover (`ECONNREFUSED`) | Tripped in `2s` · `cloudflare.com` **`70.3 ms`** | **`22.4x` faster** than `v0.2.4` threshold hedge (`1572 ms`); `openai.com` `180 ms`, `github.com` `240 ms`, `forward_overseas=0` wasted attempts |
| In-place `POST /api/restart` self-healing | Reconciled to `always_true` in `<= 8s` · **`188 ms`** | Cold overseas query after `execve` restart stayed on backup directly (`forward_overseas=0`) |
| Tripped `SIGUSR1` update & adversarial redaction | Skipped dead primary directly · `0` secret leaks | Password with `/`, `@`, `:`, `,` never appeared in logs or `status.json` |

### Container & Loopback Throughput Benchmarks (`sodadns bench`)

#### Linux ARM64 Container (campus preset, 32 concurrent UDP workers, 3 runs x 2s, `2.17M` queries, `0` errors)

| Workload | Median QPS | Median p50 | Median p99 | Errors |
| --- | --- | --- | --- | --- |
| Warm cache (`A`) | `96,131.1` | `0.208 ms` | `2.486 ms` | `0` |
| Blocked `AAAA` (`NODATA` + RFC 2308 `SOA`) | `95,082.8` | — | — | `0` |
| Blocked `HTTPS` (`NODATA` + RFC 2308 `SOA`) | `84,269.3` | — | — | `0` |
| Negative cache (`NXDOMAIN`) | `83,156.5` | — | — | `0` |

#### macOS Apple Silicon Loopback (Apple M1 Max, 32 concurrent UDP workers, 5 runs x 2s)

| Workload | Median QPS | Range across 5 runs | Median p50 | Median p95 | Median p99 | Errors |
| --- | --- | --- | --- | --- | --- | --- |
| Warm cache (`A`) | `59,796.2` | `58,179.4` – `62,174.4` | `0.506 ms` | `0.740 ms` | `0.945 ms` | `0 / 600,339` |
| Negative cache (`NXDOMAIN`) | `62,382.9` | `58,818.0` – `65,545.9` | `0.494 ms` | `0.726 ms` | `0.892 ms` | `0 / 620,087` |
| Blocked `AAAA` (`NODATA`) | `59,311.7` | `58,314.7` – `61,146.0` | `0.511 ms` | `0.742 ms` | `0.963 ms` | `0 / 595,745` |

---

## SodaDNS vs Legacy PaoPaoDNS

<p align="center">
  <img alt="Architecture Evolution: Legacy PaoPaoDNS vs SodaDNS" src="docs/assets/vs-paopaodns.png" width="100%">
</p>

| Area | Legacy `kkkgo/PaoPaoDNS` (`2024-08-28`) | SodaDNS (`github.com/bbingz/sodadns`) |
| --- | --- | --- |
| Runtime processes | 5+ processes (`mosdns`, 2x `unbound`, 2x `dnscrypt-proxy`, optional `redis`) | **2 DNS processes** (`OxiDNS` Rust + `Unbound` C) supervised by 1 zero-dependency Go binary (`-60%` runtime stack) |
| Negative caching | `check_cache` skips cached `NXDOMAIN` / `NODATA`, causing up to **3x upstream amplification** | `short_circuit: true` + `cache_negative: true` + synthetic RFC 2308 `SOA` -> **0x amplification** (`83.2k–95.1k QPS`) |
| Expired-cache latency | No native `SERVE_EXPIRED_CLIENT_TIMEOUT=0` + `lazy_refresh` coordination | Native `SERVE_EXPIRED_CLIENT_TIMEOUT=0` + `lazy_refresh` -> **`0.69 ms` wake / `1.05 ms` peak repeat `p50`** (`56x–86x` faster than `1200 ms`) |
| Split-horizon privacy | Non-`A`/`AAAA` queries and negative replies can leak overseas | `local_domains` (all RFC1918/CGNAT/ULA/link-local reverse zones + auto-extracted `unbound_custom.conf` zones & `local-data`), optional `PTR_LOCAL_ONLY=yes`, `NXDOMAIN`, and `NODATA` stay strictly local; `geoip_cn` checks `["cn"]` only |
| Fallback resilience | Forward timeout aborts the sequence or fails open | OxiDNS `fallback` wraps Unbound paths (`fallback_unclassified`, `fallback_non_a_aaaa`, `fallback_cn` with non-racing DNSSEC threshold) so stalled Unbound fails over cleanly |
| Overseas proxy HA | Single `SOCKS5` endpoint only; proxy outage breaks all overseas resolution and rule updates | Native cross-node `SOCKS5` + `SOCKS5_FALLBACK` with lock-free `MatcherRuntimeControl` circuit breaker (`2s` trip, `70.3 ms` backup cold latency, `0` reload/cache flush, `/api/restart` self-healing, `15s` recovery hysteresis, shared with `rules_updater`) |
| Security posture | Runs as `root` open resolver in host network with unauthenticated API | Non-root `10001:10001`, `cap_drop: ALL` + `NET_BIND_SERVICE`, private/loopback `ALLOW_CLIENTS` default, Basic Auth on non-loopback API, redacted errors |
| Resource & swap sizing | `ulimit -SHn 1048576` fails silently; concurrency divided twice; no cgroup v2 swap cap | Reads real `RLIMIT_NOFILE` + cgroup v1/v2 CPU/RAM once; campus preset adds `memswap_limit: 8g` + optional `sodadns.slice` (`VmSwap=0 kB` on `runc >= 1.6.0` or slice) |
| Hot-reload, rules & LKG | Upgrades can wipe `/data/*`; `watch_list.sh` kills `mosdns`; corrupt `.dat` crash-loops | Strictly read-only `/data:ro` `render --validate`; `/data/custom/*` never overwritten; loopback dry-run + `.dat.prev` + `UPDATE_JITTER` + `/data/.sodadns-lkg/custom/` reboot fallback |
| Process supervision & telemetry | `tail -f /dev/null` hides dead child processes; no structured health CLI | Offline `localhost. A` readiness gate, sibling crash teardown, ordered `SIGTERM`, zero-idle-write `status.json` + live `swap_current_bytes` & `socks5_active` (`sodadns status --json`), and `sodadns test --json` |

---

## Architecture & Routing Order

<p align="center">
  <img alt="SodaDNS Split-Horizon Data Plane" src="docs/assets/architecture-split-horizon.png" width="100%">
</p>

### Split-Horizon Evaluation Order (`CNAUTO=yes`)

1. **Healthcheck exemption & Client ACL**: Loopback / self-bind `localhost. A` -> `forward_unbound`; all other queries from IPs outside `ALLOW_CLIENTS` -> `REFUSED`.
2. **Static overrides & rules**: `hosts.txt` (`USE_HOSTS=yes`), `force_ttl_rules.txt` static IP / CNAME redirect / per-domain forward rules.
3. **Query-type filters**: `SVCB` (64) / `HTTPS` (65) when `BLOCK_HTTPS=yes`, and `AAAA` when `IPV6=no` -> `NOERROR` with synthetic RFC 2308 `SOA`.
4. **Hot-path cache (`cache_main`)**: Serves cached positive & negative replies immediately (positioned per-branch when `CUSTOM_FORWARD` / `AUTO_FORWARD` are enabled so FakeIP entries stay isolated in dedicated non-lazy, non-persisted caches).
5. **Local domains (`local_domains`)**: `*.lan`, `*.local`, `*.home.arpa`, `*.invalid`, `*.internal`, `localhost`, RFC1918, CGNAT (`100.64.0.0/10`), loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`, `fe80::/10`), and ULA (`fc00::/7`) reverse zones, plus `forward-zone`, `stub-zone`, `auth-zone`, authoritative/blocking `local-zone` (`static`, `redirect`, `inform_redirect`, `deny`, `refuse`, `inform_deny`, `always_*`), and `local-data` owners auto-extracted from `unbound_custom.conf` -> Unbound only.
6. **Domain policy**: `force_forward.txt` -> `force_cn.txt` -> `force_nocn.txt` -> `geosite:cn` -> `geosite:geolocation-!cn`.
7. **Public `PTR` local-only (optional, `PTR_LOCAL_ONLY=yes`)**: Unmatched `PTR` queries route directly to `resolve_local` (Unbound only) so lame public reverse delegations never overflow `fallback_non_a_aaaa` or leak to overseas DoH/`SOCKS5` (enabled in the campus preset; explicit `force_forward.txt` / `force_nocn.txt` entries still win).
8. **Non-`A`/`AAAA` queries** (`TXT`, `MX`, `SRV`, `PTR` when `PTR_LOCAL_ONLY=no`, etc.): Unbound primary wrapped in `fallback_non_a_aaaa` (falls over to overseas/custom only on timeout or non-DNSSEC `SERVFAIL`).
9. **Unclassified `A`/`AAAA` queries**: Unbound primary wrapped in `fallback_unclassified` — accepts local `NXDOMAIN`, local `NOERROR` NODATA, or answers matching `geoip:cn`; drops non-CN IPs (including private-IP poisoning) and resolves via encrypted `OVERSEAS_UPSTREAMS` (or `CUSTOM_FORWARD` when `AUTO_FORWARD=yes`).

### Deterministic Validation Guardrail & Hot-Reload Lifecycle

Every `/data/custom/*` edit and GeoIP/GeoSite rule mirror update passes through an isolated staging and validation guardrail before touching live configs under `apiMu`, keeping running DNS live on invalid edits and recovering automatically from persisted LKG snapshots on reboot:

<p align="center">
  <img alt="SodaDNS Deterministic Validation Guardrail and Safe Reload Loop" src="docs/assets/guardrail-hot-reload.png" width="100%">
</p>

---

## Quick Start

### Option 1: Docker Compose (home router or homelab)

1. Download or copy [`deploy/docker-compose.yaml`](deploy/docker-compose.yaml) and start the container:

```sh
docker compose -f deploy/docker-compose.yaml up -d
```

2. Run the built-in self-test inside the container:

```sh
docker exec sodadns sodadns test
```

### Option 2: Docker Compose (high-concurrency campus / enterprise / AdGuardHome upstream)

Use [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) for deployments behind AdGuardHome or serving thousands of concurrent clients. It configures `nofile=65536`, `mem_limit: 8g`, `memswap_limit: 8g`, `stop_grace_period: 20s`, `CNFALL=no`, `PTR_LOCAL_ONLY=yes`, `RULES_REQUIRE_CHECKSUM=yes`, `MIN_TTL=30`, `MAX_TTL=600`, `NEG_CACHE_TTL=300`, `LAZY_CACHE_TTL=300`, `SERVE_EXPIRED_TTL=86400`, `SERVE_EXPIRED_CLIENT_TIMEOUT=0`, optional `LISTEN_ADDR`, authenticated loopback Prometheus metrics and control API at `http://127.0.0.1:9199/api/metrics` (requiring `API_USER` and `API_PASS`), and optional `SOCKS5` + `SOCKS5_FALLBACK` active circuit-breaker proxying:

```sh
LISTEN_ADDR=192.168.1.2 API_USER=admin API_PASS=change-me \
  docker compose -f deploy/docker-compose.campus.yaml up -d
```

### Option 3: Quick `docker run`

```sh
docker run -d --name sodadns \
  --restart unless-stopped \
  --network host \
  --stop-timeout 20 \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE \
  --ulimit nofile=65536:65536 \
  -v sodadns_data:/data \
  -e TZ=Asia/Shanghai \
  ghcr.io/bbingz/sodadns:latest
```

### Image Tags & Building from Source

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to `ghcr.io/bbingz/sodadns` via [`.github/workflows/release-docker.yml`](.github/workflows/release-docker.yml):

- `X.Y.Z` / `latest`: Semantic release images built from `vX.Y.Z` git tags (verified by `./scripts/ci-check.sh`, with SBOM & provenance attestations).
- `weekly-YYYYMMDD`: Scheduled weekly rebuilds with fresh baked `root.hints`, `geoip.dat`, and `geosite.dat`.

To build the image locally from source:

```sh
docker build -f docker/Dockerfile -t sodadns:local .
```

> **Security notice for `network_mode: host`:** Both Compose presets use `network_mode: host` for lowest UDP latency. By default, `ALLOW_CLIENTS` restricts DNS queries to loopback, RFC1918 private LANs, CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and link-local addresses (`fe80::/10`), returning `REFUSED` to all other source IPs. **Never** set `ALLOW_CLIENTS=any` on a host with a public IP interface or you will expose an open DNS resolver. If your LAN uses additional routable subnets, add them explicitly to `ALLOW_CLIENTS` or bind a private interface via `LISTEN_ADDR`.

---

## Directory Layout & Custom Rules

| Path | Ownership | Behavior on restart or image upgrade |
| --- | --- | --- |
| `/data/custom/` | User | Seeded once if missing (`force_cn.txt`, `force_nocn.txt`, `force_forward.txt`, `force_ttl_rules.txt`, `hosts.txt`, `unbound_custom.conf`). Never modified or deleted by `sodadns`; watched automatically for safe hot-reload when `WATCH_CUSTOM=yes`. Validated snapshots are persisted under `/data/.sodadns-lkg/custom/` so a reboot with an invalid `/data/custom` edit falls back to the last-known-good snapshot with a loud warning instead of crash-looping. |
| `/data/rules/` | Managed | Seeded from `/usr/share/sodadns/defaults` (`root.hints`, `geoip.dat`, `geosite.dat`, plus `root.key` when `DNSSEC=yes`), refreshed when the image ships newer rule files, updated atomically by the Go supervisor after companion `.sha256sum` and `oxidns export-dat` verification (scheduled by `UPDATE` or triggered on demand via `SIGUSR1`), and auto-healed individually on boot if a `.dat` file is corrupted. |
| `/data/cache/` | Managed | Stores `oxidns_cache.bin` only when `CACHE_PERSIST=yes`. |
| `/run/sodadns/` | Ephemeral | Holds atomically written `unbound.conf` (`0644`), `oxidns.yaml` (`0600`), and staged copies of `/data/custom/*` under `/run/sodadns/custom/`, regenerated on each start. |

Both Compose files mount a named Docker volume (`sodadns_data:/data`) so ownership initializes automatically to `10001:10001` (`sodadns`). If you switch to a host bind mount (`./data:/data`), create and chown the directory first:

```sh
mkdir -p ./data && chown -R 10001:10001 ./data
```

### Custom Rule Examples (`/data/custom/`)

Templates are seeded automatically from [`defaults/`](defaults/). All files support `#` comments and safe hot-reload (`WATCH_CUSTOM=yes`, ignoring `touch` without content changes):

- **`force_cn.txt` / `force_nocn.txt` / `force_forward.txt`** (OxiDNS `domain_set` syntax):
  ```text
  example.cn               # domain: prefix is default (matches domain + subdomains)
  full:time.apple.com      # exact domain match
  keyword:corp-internal    # substring match
  regexp:^edge-[0-9]+\.    # regular expression
  ```
- **`hosts.txt`** (enabled with `USE_HOSTS=yes`, standard hosts syntax):
  ```text
  192.168.1.1 router.lan
  192.168.1.10 nas.lan storage.lan
  fd00::10 nas.lan
  ```
- **`force_ttl_rules.txt`** (per-domain forwards, static IPs, CNAME redirects; optional fixed `RULES_TTL`):
  ```text
  # Forward specific domains (preserves file order; bypasses SOCKS5 and IPV6 rewrite)
  corp.example@198.51.100.53:53,203.0.113.53:53
  full:auth.corp.example@tcp://198.51.100.53:53
  ipv6.corp.example@[2001:db8::53]:53

  # Static A/AAAA override (@@ matches domain/wildcard, @@@ matches exact)
  app.example@@192.0.2.10
  exact.example@@@192.0.2.20
  k8s.*.example@@192.0.2.30

  # CNAME redirect (@@ matches domain/wildcard, @@@ matches exact)
  alias.example@@target.example
  exact-alias.example@@@target.example
  ```
- **`unbound_custom.conf`** (included via Unbound `include-toplevel:` — each block needs its own clause header):
  ```conf
  server:
    private-domain: "corp.internal"
    local-data: "printer.corp.internal. A 192.168.1.50"

  forward-zone:
    name: "corp.example"
    forward-addr: 192.168.1.53
  ```
  > Declared `forward-zone`, `stub-zone`, `auth-zone`, authoritative/blocking `local-zone` (`static`, `redirect`, `inform_redirect`, `deny`, `refuse`, `inform_deny`, `always_*`), and `local-data` owners (emitted as `full:<owner>` under non-authoritative zones such as `transparent`/`typetransparent`/`inform`, or covered by `domain:<zone>` under authoritative zones) in `unbound_custom.conf` are automatically extracted into OxiDNS `local_domains` ahead of `force_forward`/`force_cn`/`force_nocn` so intranet, public-IP static overrides, and locally blocked domains never leak overseas or get dropped by `!geoip:cn`. Root `"."` zones and later overrides to non-authoritative zone types (e.g. `transparent`) are excluded.

---

## Environment Variable Reference

All boolean values accept `yes`/`no`, `true`/`false`, `1`/`0`, or `on`/`off`. Invalid values fail fast with a field-specific error (with SOCKS5 credentials and upstream URL paths redacted) before starting Unbound or OxiDNS.

### Network & Access Control

| Variable | Default | Description |
| --- | --- | --- |
| `TZ` | `Asia/Shanghai` | Timezone for logs and scheduled rule updates (`04:15` local time). |
| `DNSPORT` | `53` | Frontend UDP and TCP listen port. |
| `LISTEN_ADDR` | empty (`:53`) | Optional IP literal or comma-separated IP list to bind (e.g. `127.0.0.1`, `127.0.0.1,192.168.1.2`, or `192.168.1.2,fd00::2`; deduplicated in order; cannot combine `0.0.0.0` or `::` with additional addresses). `sodadns test` and `sodadns bench` default to the first configured address. |
| `UNBOUND_PORT` | `5301` | Internal loopback UDP/TCP port for Unbound (must differ from `DNSPORT`). |
| `ALLOW_CLIENTS` | Loopback & private CIDRs | Comma-separated client IPs or CIDRs allowed to query SodaDNS (all others receive `REFUSED`). Default list: `127.0.0.0/8`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `fe80::/10`. Set `any` or `all` to disable the ACL. Loopback and bound `LISTEN_ADDR` address(es) remain permitted solely for `localhost. A` container healthchecks and readiness probes. |

### Split-Horizon, IPv6 & Upstream Routing

| Variable | Default | Description |
| --- | --- | --- |
| `CNAUTO` | `yes` | Enable China split-horizon routing. Set `no` for pure local recursion. |
| `CNFALL` | `no` | Fall back to `CN_FALLBACK_UPSTREAMS` when Unbound times out on CN domains (also on `SERVFAIL` when `DNSSEC=no`; legacy PaoPaoDNS defaulted this to `yes`). |
| `CN_FALLBACK_UPSTREAMS` | `223.5.5.5`, `119.29.29.29` | Comma-separated fallback servers used only when `CNFALL=yes`. |
| `IPV6` | `no` | Client `AAAA` policy: `no` (empty `NOERROR` for `AAAA`), `yes` (full dual-stack), `cn_only` (suppress overseas `AAAA`), `cn_prefer_v4` (legacy alias `yes_only6`; keep CN `AAAA`, prefer IPv4 overseas while preserving IPv6-only domains), or `prefer_v4` (legacy alias `only6`; prefer IPv4 globally while preserving IPv6-only domains). |
| `UNBOUND_IPV6` | `no` | Allow Unbound outbound IPv6 recursion (`do-ip6: yes`). Decoupled from `IPV6` so hosts without global IPv6 egress avoid IPv6 NS glue stalls. |
| `BLOCK_HTTPS` | `yes` | Return empty `NOERROR` (with a synthetic RFC 2308 SOA when `NEG_CACHE_TTL > 0`) for `SVCB` (64) and `HTTPS` (65) queries. |
| `PTR_LOCAL_ONLY` | `no` | When `yes` (and `CNAUTO=yes`), route unmatched `PTR` queries directly to local Unbound instead of `fallback_non_a_aaaa`, preventing lame public reverse delegations from overflowing overseas DoH/`SOCKS5` (enabled in the campus preset; explicit `force_forward.txt` / `force_nocn.txt` entries still take precedence). |
| `SOCKS5` | empty | Optional SOCKS5 proxy for overseas DoH/DoT and rule downloads. Accepts `host:port`, `user:pass@host:port`, `socks5://...`, or legacy `@host:port`. |
| `SOCKS5_FALLBACK` | empty | Optional backup SOCKS5 proxy for cross-node HA (requires `SOCKS5`; same syntax and secret redaction; duplicate values emit a warning and are ignored; prefer numeric IP literals to avoid DNS circularity). With `API_ENABLE=yes` (campus preset default), `sodadns` enables an active lock-free circuit breaker: it probes primary via RFC 1928/1929 TCP+auth handshake (`5s` interval, `2s` timeout, `1s` confirm retry -> `~6–7s` refused / `~12s` blackhole worst-case detection; `3` consecutive successes / `15s` recovery hysteresis) and toggles OxiDNS's `socks5_use_backup` matcher via its `/mode` API (`AtomicU8` store: zero `/api/reload`, zero cache flush, zero drops) so uncached overseas queries route directly to `forward_overseas_backup` without waiting for `FallbackThresholdMs` (keeping `forward_overseas` as secondary fallback, automatically reconciling after `/api/reload` or `/api/restart`, and exposing `socks5_active` / `socks5_last_change_at` in `status.json` decoupled from `healthy`; manual changes to `socks5_use_backup` are overridden by the monitor). With `API_ENABLE=no`, `sodadns` warns and degrades cleanly to threshold-only hedging via `fallback_overseas` (`1500ms` at default `QUERY_TIMEOUT=3s`). For rule updates, `sodadns` skips known-bad primary when tripped, fails over immediately on `ECONNREFUSED` (15s cap on blackholes), and retries the other proxy once per run if needed. |
| `OVERSEAS_UPSTREAMS` | Cloudflare, Google & AdGuard pinned DoH | Comma-separated `addr[@dial_ip]` list (`scheme://host[:port]@IP` pins `dial_addr` to `IP`; DNS upstreams do not support URL userinfo auth). Defaults: Cloudflare (`1.1.1.1`), Google (`8.8.8.8`), and AdGuard (`94.140.14.140`) DoH (exact URLs below). When `SOCKS5` is set, UDP/QUIC (`udp://`, `quic://`, `doq://`, `h3://`) and schemeless upstreams are rejected so traffic uses explicit TCP-based schemes (`https://`, `doh://`, `tls://`, `tcp://`, `tcp+pipeline://`). |
| `DNSSEC` | `no` | Enable Unbound DNSSEC validation (`validator iterator` + `auto-trust-anchor-file` seeded from baked `root.key` or bootstrapped via `unbound-anchor`). Validates the Unbound path only and fails closed on Unbound `SERVFAIL` across CN, non-A/AAAA, and unclassified paths; when `CNFALL=yes` and `CNAUTO=yes`, `fallback_cn` raises its threshold above `QUERY_TIMEOUT` (`QUERY_TIMEOUT + 500ms`) so slow cold validations do not race `CN_FALLBACK_UPSTREAMS`, while still warning that failover upstreams are unvalidated (set `CNFALL=no` when strict DNSSEC is required). |
| `UPDATE` | `weekly` | Go-supervised verified GeoIP/GeoSite update schedule at `04:15` in `TZ` (plus deterministic per-host `UPDATE_JITTER`): `no`, `daily`, `weekly` (Wednesday), or `monthly` (1st of month). Downloads into a temp dir under `RUN_DIR` (through `SOCKS5` when set, rejecting `https` -> `http` redirect downgrades), verifies companion `.sha256sum` (failing closed on mismatch, malformed `200`, oversized body, non-404/410 HTTP error, or network error), validates via `oxidns export-dat`, backs up `.dat.prev` before atomic promotion, reloads affected OxiDNS providers and flushes active caches (rolling back `.dat.prev` on reload/restart failure; when `UPDATE != no`, retries failed updates at `+15m` and `+60m`). Send `SIGUSR1` to `sodadns` (`docker kill -s USR1 sodadns`) to trigger a verified update on demand even when `UPDATE=no`. |
| `UPDATE_JITTER` | `30m` | Deterministic per-hostname stagger (`0` to `6h`; `0` or `0s` disables) added to the `04:15` scheduled rule-update window so HA nodes do not download and reload simultaneously. |
| `RULES_REQUIRE_CHECKSUM` | `no` | Require companion `.sha256sum` sidecars for rule updates. When `yes`, missing `HTTP 404`/`410` checksum files also fail closed instead of falling back to `oxidns export-dat` verification alone. |
| `GEOIP_URL` | [v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest) (`geoip.dat`) | Custom `http://` or `https://` mirror URL for `geoip.dat` (companion `<url>.sha256sum` is verified when served; secret path/query/userinfo tokens are redacted in errors and logs). |
| `GEOSITE_URL` | [v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest) (`geosite.dat`) | Custom `http://` or `https://` mirror URL for `geosite.dat` (companion `<url>.sha256sum` is verified when served; secret path/query/userinfo tokens are redacted in errors and logs). |

Default `OVERSEAS_UPSTREAMS` endpoints:

```text
https://cloudflare-dns.com/dns-query@1.1.1.1,https://dns.google/dns-query@8.8.8.8,https://unfiltered.adguard-dns.com/dns-query@94.140.14.140
```

### Custom Forwarding & Rule Files

| Variable | Default | Description |
| --- | --- | --- |
| `CUSTOM_FORWARD` | empty | Optional third forwarding upstream list (`addr[@dial_ip]`, e.g., side-router, FakeIP gateway, or corporate DNS). Routes `/data/custom/force_forward.txt` through a dedicated non-lazy, non-persisted cache (`cache_custom_forward`) without `SOCKS5`. |
| `CUSTOM_FORWARD_TTL` | `0` | Optional minimum TTL in seconds (`0..604800`) applied to responses from `CUSTOM_FORWARD`. |
| `AUTO_FORWARD` | `no` | When `yes` (requires `CNAUTO=yes` and `CUSTOM_FORWARD`), routes `geosite_nocn` and unclassified non-CN fallbacks to `CUSTOM_FORWARD` via non-lazy, non-persisted caches, while `force_nocn.txt` still uses encrypted `OVERSEAS_UPSTREAMS`. |
| `RULES_TTL` | `0` | Optional fixed TTL (`fix:`, `0..604800` s) applied to `/data/custom/force_ttl_rules.txt` forwards and static IP overrides (bypasses `MIN_TTL`, `MAX_TTL`, and `LAZY_CACHE_TTL`). |
| `USE_HOSTS` | `no` | Enable `/data/custom/hosts.txt` in standard `IP hostname` format. |
| `WATCH_CUSTOM` | `yes` | Watch `/data/custom/*` by content hash (ignoring `touch`), stage & validate edits via `unbound-checkconf`, `oxidns check`, and an ephemeral loopback `oxidns start` dry-run, and apply safely (provider reload + cache flush, `/api/reload` with status verification, clean restart + rollback when `API_ENABLE=no`, or Unbound `SIGHUP` + readiness-gated cache sync). Send `SIGHUP` to `sodadns` (`docker kill -s HUP sodadns`) to trigger an immediate staged reload pass even when `WATCH_CUSTOM=no`. Enable loopback `API_ENABLE=yes` for zero-downtime reloads. |

### Cache & TTL Tuning

| Variable | Default | Description |
| --- | --- | --- |
| `CACHE_SIZE` | `0` (auto) | Override OxiDNS cache entry count (auto-scales from `20,000` to `2,000,000` by cgroup/host RAM). |
| `LAZY_CACHE_TTL` | `86400` | Stale-while-revalidate window in seconds for `cache_main` (`0` disables; does not apply to `CUSTOM_FORWARD`, `AUTO_FORWARD`, or `force_ttl_rules.txt`). Lower this (e.g. `300`) when placing another caching resolver such as AdGuardHome in front of SodaDNS. |
| `MIN_TTL` | `30` | Positive TTL floor in seconds enforced via OxiDNS `ttl` (`min:`) on standard resolution paths to prevent `TTL=0` downstream amplification (bypassed by `CUSTOM_FORWARD` and `force_ttl_rules.txt`; must not exceed `MAX_TTL`). |
| `MAX_TTL` | `3600` | Maximum positive cache TTL in seconds (`60..86400`), enforced on Unbound `cache-max-ttl` and standard OxiDNS paths (`RULES_TTL` and `CUSTOM_FORWARD`/`AUTO_FORWARD` keep their own TTLs). The campus preset lowers this to `600`. |
| `NEG_CACHE_TTL` | `300` | Maximum `NXDOMAIN` and `NODATA` cache TTL in seconds (`0` disables negative caching). |
| `CACHE_PERSIST` | `no` | Persist `cache_main` snapshots to `/data/cache/oxidns_cache.bin` (never persists `CUSTOM_FORWARD` or `AUTO_FORWARD` FakeIP entries). |
| `QUERY_TIMEOUT` | `3s` | Upstream query timeout (Go duration). Also derives OxiDNS `fallback` threshold (`clamp(QUERY_TIMEOUT/2, 500ms, 2000ms)`) and default Unbound `serve-expired-client-timeout` (`max(200ms, threshold - 300ms)` when `SERVE_EXPIRED_CLIENT_TIMEOUT` is `auto`/unset). |
| `SERVE_EXPIRED_TTL` | `259200` | Unbound serve-expired maximum age in seconds (3 days; `0` disables serve-expired). The campus preset lowers this to `86400` when paired with `SERVE_EXPIRED_CLIENT_TIMEOUT=0`. |
| `SERVE_EXPIRED_REPLY_TTL` | `30` | Unbound TTL returned on expired replies (must be `>= 1` when `SERVE_EXPIRED_TTL > 0`). |
| `SERVE_EXPIRED_CLIENT_TIMEOUT` | `auto` | Optional Unbound `serve-expired-client-timeout` in milliseconds (`auto` or `0..60000`). Unset/`auto` keeps `max(200, fallbackThreshold - 300)` (`1200ms` at default `QUERY_TIMEOUT=3s`). Setting `0` serves expired records immediately and refreshes asynchronously (recommended behind caching frontends such as AdGuardHome; used by the campus preset). Emits a startup warning if set with `SERVE_EXPIRED_TTL=0` or `>=` OxiDNS fallback threshold. |

### Management API & Logging

| Variable | Default | Description |
| --- | --- | --- |
| `API_ENABLE` | `no` | Enable OxiDNS HTTP API (`/api/health`, `/api/readyz`, `/api/metrics`, `/api/reload`, `/api/reload/status`, `/api/plugins/{tag}/reload`, `/api/plugins/{tag}/flush`). Recommended on loopback (`127.0.0.1:9199`) for zero-downtime `WATCH_CUSTOM` reloads. |
| `API_LISTEN` | `127.0.0.1:9199` | Management API bind `IP:port` (`localhost:port` normalizes to `127.0.0.1:port`). Non-loopback addresses require `API_USER` and `API_PASS`. |
| `API_WEBUI` | `no` | Serve OxiDNS WebUI from `WEBUI_DIR` when `API_ENABLE=yes`. |
| `API_USER` / `API_PASS` | empty | HTTP Basic Auth credentials (must be set together; required when `API_LISTEN` is non-loopback). |
| `LOG_LEVEL` | `warn` | `off`, `trace`, `debug`, `info`, `warn`, or `error`. |

### Advanced Sizing & Runtime Paths

| Variable | Default | Description |
| --- | --- | --- |
| `UNBOUND_THREADS`<br>`UNBOUND_OUTGOING_RANGE`<br>`UNBOUND_NUM_QUERIES` | `0` (auto) | Optional explicit overrides for Unbound concurrency sizing. Auto thread sizing is bounded by `RLIMIT_NOFILE`; explicit overrides scale per-thread FD budgets to available `RLIMIT_NOFILE`. |
| `DATA_DIR`, `RUN_DIR`<br>`DEFAULTS_DIR`, `WEBUI_DIR`<br>`*_BIN` | image defaults | Optional runtime path and binary overrides for non-container or custom deployments (`UNBOUND_BIN`, `UNBOUND_CHECK_BIN`, `UNBOUND_ANCHOR_BIN`, `OXIDNS_BIN`). `DATA_DIR` and `RUN_DIR` must be disjoint. |

---

## Observability & AdGuardHome Integration

### HTTP API & Prometheus Metrics (`API_ENABLE=yes`)

When `API_ENABLE=yes` (default `127.0.0.1:9199`), OxiDNS exposes:

- `GET /api/health` and `GET /api/readyz`: Liveness and readiness probes.
- `GET /api/metrics`: Prometheus metrics including `forward_unbound` / `forward_overseas` latency, errors, timeouts, cache hit rates, and `cache_lazy_refresh` counters.
- `GET /api/reload/status`: Live reload version and completion status.
- `POST /api/reload`, `POST /api/plugins/{tag}/reload`, and `POST /api/plugins/{tag}/flush`: Control endpoints used by `WATCH_CUSTOM=yes` for zero-downtime reloads and cache flushes.
- Optional WebUI at `/` when `API_WEBUI=yes`.

### Runtime Status File & Signal Controls (`status.json` / `SIGHUP`)

`sodadns run` registers `SIGHUP` and `SIGUSR1` before boot validation (preventing boot-window signal termination) and atomically persists redacted runtime state (mode `0644`, zero secrets) to `${RUN_DIR}/status.json` (default `/run/sodadns/status.json`), tracking boot mode (`normal` vs `lkg_fallback`), active LKG state, controller/Unbound/OxiDNS PIDs, initial and live per-file custom reload outcomes (`ok`, `rejected`, `retry_pending`, seeded at boot so `t=0` checks see active files immediately), and rule freshness (`last_rule_update_at`, `last_rule_success_at`, `consecutive_rule_failures`, `last_rule_error`) without steady-state disk churn on idle ticks:

```sh
docker exec sodadns sodadns status --json
docker kill -s HUP sodadns    # trigger an immediate staged custom-file reload (works even when WATCH_CUSTOM=no)
docker kill -s USR1 sodadns   # trigger an immediate verified GeoIP/GeoSite update (works even when UPDATE=no)
```

`sodadns status [--json] [--run-dir <dir>]` exits `0` when healthy and `1` when degraded (LKG fallback still active, rejected/retrying custom edits, pending OxiDNS local-domain sync, missing/corrupt `status.json`, or a dead controller PID). On Linux cgroup v2 hosts, `sodadns status` also samples the controller's live `memory.swap.current` on demand and emits informational `swap_current_bytes` without rewriting `status.json` or affecting `healthy` (accurate even under a parent `sodadns.slice` where container-namespace `memory.swap.max` reads `max`). Transient rule-mirror failures increment `consecutive_rule_failures` while keeping `healthy: true` so serving health stays decoupled from upstream rule mirrors.

### High-Availability (HA) Deployment Notes

When running multiple SodaDNS nodes behind Keepalived, ECMP, or a load balancer:

- Enable loopback `API_ENABLE=yes` (`API_LISTEN=127.0.0.1:9199`) together with `API_USER` and `API_PASS` on `network_mode: host` so scheduled rule updates and custom-file edits execute zero-downtime provider reloads without exposing an unauthenticated host-loopback API.
- Keep `UPDATE_JITTER` enabled (default `30m`) so nodes with distinct hostnames stagger scheduled `04:15` rule updates and avoid synchronized reloads.
- Probe each node's DNS data plane per bound listen IP using a real cacheable domain (for example `sodadns test --quick --target <node-ip>:53 --cn-domain www.baidu.com` or an internal zone domain; note that `--cn-domain localhost.` only exercises the container liveness short-circuit) for Keepalived/LB VIP health checks, and reserve `sodadns status --json` (including `last_rule_success_at` and `consecutive_rule_failures`) for operational monitoring and alerting so a rejected custom file or rule-mirror outage alerts operators without pulling a healthy DNS server out of rotation.
- **Rolling upgrades (`SIGTERM` in-flight UDP)**: Recreating a container stops OxiDNS on `SIGTERM`, which can leave a small burst of in-flight UDP queries timing out on an upstream frontend during a single-node upgrade. In multi-node HA setups, drain VIP/load-balancer traffic from a node before recreating its container for zero-drop upgrades, and preflight the new image read-only with `docker run --rm -v sodadns_data:/data:ro ... sodadns:<tag> render --validate`.
- **Cross-node SOCKS5 proxy HA (`SOCKS5_FALLBACK`)**: On two-node setups where each host runs a local SOCKS5 proxy reachable from the peer, configure cross primary/backup (`Node A: SOCKS5=proxy-a, SOCKS5_FALLBACK=proxy-b`; `Node B: SOCKS5=proxy-b, SOCKS5_FALLBACK=proxy-a`, preferably using IP literals to avoid controller DNS circularity) together with loopback `API_ENABLE=yes`. When `API_ENABLE=yes`, SodaDNS runs an active handshake-only circuit breaker (`socks5Monitor`) that toggles OxiDNS's lock-free `socks5_use_backup` matcher (`POST /api/plugins/socks5_use_backup/mode`) with zero `/api/reload` and zero cache flush: queries during the brief detection window (`~1–7s` refused, `~5–12s` blackhole) are protected with zero drops by `fallback_overseas`, and once tripped all subsequent uncached overseas queries and rule updates go straight to `SOCKS5_FALLBACK` with `0ms` primary wait until primary passes `3` consecutive healthy probes (`15s` hysteresis). The monitor owns `socks5_use_backup` (reconciling drift after `/api/reload` or `/api/restart`) and reports `socks5_active` (`primary`/`backup`) in `sodadns status --json` without marking `healthy: false`. With `API_ENABLE=no`, SodaDNS logs a warning and falls back to `fallback_overseas` threshold hedging (`1500ms` at `QUERY_TIMEOUT=3s`).
- **Shared Linux cgroup v2 hosts (`memswap_limit` & `systemd` `daemon-reload` caveat)**:
  - On cgroup v2, setting `mem_limit` alone still permits container swap and `mem_swappiness` is ignored. Setting `memswap_limit` equal to `mem_limit` (as in [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml)) disables container swap at startup (`memory.swap.max=0`). Tradeoff: hitting `mem_limit` triggers an OOM-kill (recovered by `restart: unless-stopped`) rather than swapping DNS caches.
  - **Known `runc < 1.6.0` + `systemd` caveat ([`opencontainers/cgroups#74`](https://github.com/opencontainers/cgroups/issues/74))**: On hosts using Docker's `systemd` cgroup driver with cgroup v2 and `runc < 1.6.0` (including `1.5.x`, `1.4.x`, and `1.3.x`), `runc` writes `memory.swap.max=0` via cgroupfs without exporting `MemorySwapMax=0` to `docker-<CID>.scope`. Any routine host `systemctl daemon-reload` (such as Ubuntu/Debian `apt` or `unattended-upgrades` package installs) silently resets the container scope's `memory.swap.max` back to `max`, even though `docker inspect` still reports `MemorySwap == Memory` (in our unmitigated 16.5h overnight soak on `runc 1.5.2`, a single host reload let `kswapd` swap out `~60 MiB` under co-located container churn).
  - **Recommended remedies (in order)**:
    1. **Preferred**: Upgrade host `runc` to `>= 1.6.0` (includes [`opencontainers/cgroups#78`](https://github.com/opencontainers/cgroups/pull/78) via `v0.1.2`; delivered via `containerd.io` on Docker CE; check `docker info` or `runc --version`). On `runc >= 1.6.0`, verify `systemctl show docker-<CID>.scope -p MemorySwapMax` reports `MemorySwapMax=0`.
    2. **Persistent workaround on `runc < 1.6.0`**: Install [`deploy/systemd/sodadns.slice`](deploy/systemd/sodadns.slice) (sets hierarchical `MemorySwapMax=0` on the parent slice without setting `MemoryMax`), uncomment `cgroup_parent: sodadns.slice` in [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml), and recreate the container (`cgroup_parent` only applies at container creation; without installing the unit file or on `cgroupfs`, `cgroup_parent` silently leaves swap uncapped):
       ```sh
       sudo install -m 0644 deploy/systemd/sodadns.slice /etc/systemd/system/
       sudo systemctl daemon-reload
       docker compose -f deploy/docker-compose.campus.yaml up -d --force-recreate
       ```
    3. Avoid `systemctl set-property --runtime docker-<CID>.scope MemorySwapMax=0`: it is bound to a single container ID and is lost on every container recreation.
  - **Host-side verification** (note: inside the container's cgroup namespace, `/sys/fs/cgroup/memory.swap.max` still reads `max` under the parent `sodadns.slice` workaround; that reading is expected and is not a failure):
    ```sh
    docker info --format '{{.CgroupDriver}} {{.CgroupVersion}}'               # "systemd 2" => affected if runc < 1.6.0
    systemctl show sodadns.slice -p MemorySwapMax                             # expect MemorySwapMax=0
    cat /sys/fs/cgroup/sodadns.slice/memory.swap.max                          # expect 0
    sudo systemctl daemon-reload                                              # verify durability across reload, then re-check both
    grep VmSwap /proc/$(docker inspect -f '{{.State.Pid}}' sodadns)/status    # expect 0 kB
    ```

### Pairing with AdGuardHome

When running AdGuardHome (or another caching DNS frontend) in front of SodaDNS:

- Use [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) (`MIN_TTL=30`, `MAX_TTL=600`, `NEG_CACHE_TTL=300`, `LAZY_CACHE_TTL=300`, `SERVE_EXPIRED_TTL=86400`, `SERVE_EXPIRED_CLIENT_TIMEOUT=0`) to avoid stale CDN pinning across double-layered caches while keeping expired repeat queries near 1ms.
- Leave `BLOCK_HTTPS=yes` and `NEG_CACHE_TTL=300` enabled: SodaDNS attaches a synthetic RFC 2308 `SOA` record to blocked `AAAA` and `HTTPS`/`SVCB` `NODATA` responses so AdGuardHome caches them directly instead of forwarding every query.
- Set `API_ENABLE=yes` with `API_USER` and `API_PASS` on loopback (`127.0.0.1:9199`) when running `network_mode: host` on shared servers.

---

## Migrating from Legacy PaoPaoDNS

When `sodadns render` or `sodadns run` detects ignored legacy PaoPaoDNS environment variables or root-level files in `/data`, it prints explicit migration warnings to `stderr`.

### Custom Rule Files

Legacy `kkkgo/PaoPaoDNS` stored user files directly under `/data/`. SodaDNS keeps all user-managed files isolated under `/data/custom/`:

| Legacy `/data` file | SodaDNS `/data/custom` destination |
| --- | --- |
| `/data/force_cn_list.txt`<br>`/data/force_recurse_list.txt` | `/data/custom/force_cn.txt` |
| `/data/force_nocn_list.txt`<br>`/data/force_dnscrypt_list.txt` | `/data/custom/force_nocn.txt` |
| `/data/force_forward_list.txt` | `/data/custom/force_forward.txt` (with `CUSTOM_FORWARD`) |
| `/data/force_ttl_rules.txt` | `/data/custom/force_ttl_rules.txt` (supports `@server`, `@@IP`/`@@@IP`, `@@target`/`@@@target`, glob wildcards, and `RULES_TTL`) |
| `/data/hosts.txt` (or custom hosts file) | `/data/custom/hosts.txt` (with `USE_HOSTS=yes`) |
| `/data/unbound.conf` custom overrides | `/data/custom/unbound_custom.conf` (top-level `server:` / `forward-zone:` / `stub-zone:` / `auth-zone:` blocks; declared zones, authoritative/blocking `local-zone` declarations, and `local-data` owners are auto-added to `local_domains`; `transparent`/`typetransparent`/`inform` `local-zone` only adds exact `local-data` owners, so list other undeclared internal zones in `force_cn.txt`) |
| `/data/mosdns.yaml` custom rules | Split into `force_cn.txt`, `force_nocn.txt`, `force_forward.txt`, `force_ttl_rules.txt`, and `unbound_custom.conf` |

### Environment Variable Mapping

| Legacy env var | SodaDNS equivalent |
| --- | --- |
| `SERVER_IP` | Removed (use `LISTEN_ADDR` only when binding a specific interface IP; legacy `SERVER_IP` was an advertised IP rather than bind address) |
| `QUERY_TIME` | `QUERY_TIMEOUT` (Go duration, e.g. `3s`) |
| `CNFALL` | Default changed from `yes` to `no`; set `CNFALL=yes` explicitly if you want public CN fallback |
| `SOCKS5=@host:port` | Supported directly (`SOCKS5=socks5://host:port` preferred) |
| `IPV6=yes_only6` / `IPV6=only6` | Supported directly (`cn_prefer_v4` / `prefer_v4` preferred; legacy `IPV6=raw` fails fast) |
| `CUSTOM_FORWARD`<br>`CUSTOM_FORWARD_TTL`<br>`AUTO_FORWARD` | Supported directly (uses `/data/custom/force_forward.txt` with non-lazy, non-persisted caching) |
| `RULES_TTL` | Applies fixed TTL (`fix:`) to `/data/custom/force_ttl_rules.txt` forwards and static IP overrides (legacy used a `0-N` cap) |
| `EXPIRED_FLUSH` | `SERVE_EXPIRED_TTL` and `LAZY_CACHE_TTL` |
| `USE_MARK_DATA`, `CN_TRACKER`<br>`SHUFFLE`, `DNS_SERVERNAME`<br>`AUTO_FORWARD_CHECK`, `HTTP_FILE`<br>`SAFEMODE`, `ADDINFO`, `DEVLOG` | Removed (managed natively by OxiDNS or not applicable; `sodadns` warns when set) |

---

## Troubleshooting & Runtime Notes

### Port 53 already in use on Ubuntu/Debian (`systemd-resolved`)

On hosts running `systemd-resolved`, the stub listener binds `127.0.0.53:53`, preventing SodaDNS from binding `0.0.0.0:53` in `network_mode: host`. Choose one of two fixes:

1. **Bind SodaDNS to specific IP(s)** (keeps `systemd-resolved` intact; accepts a single IP or a comma-separated list such as `127.0.0.1,192.168.1.2` or `192.168.1.2,fd00::2`, without mixing wildcard `0.0.0.0`/`::`):

```yaml
environment:
  LISTEN_ADDR: "127.0.0.1,192.168.1.2"
  DNSPORT: "53"
```

2. **Disable the `systemd-resolved` stub listener** so SodaDNS can bind all interfaces on `:53`:

```sh
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/sodadns.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

### Container Runtime Notes (Non-Root Port 53 & Graceful Shutdown)

- Both Compose presets run as non-root `sodadns` (`10001:10001`) with `cap_drop: [ALL]` and `cap_add: [NET_BIND_SERVICE]`. Do **not** set `security_opt: [no-new-privileges:true]` when binding port 53, because Linux suppresses the file capability `cap_net_bind_service=+ep` on `/usr/local/bin/oxidns` under `no_new_privs`.
- Keep `stop_grace_period: 20s` (or `docker run --stop-timeout 20`) so `sodadns` can complete sequential `SIGTERM` shutdown (`oxidns` then `unbound`, up to 8s each, letting `CACHE_PERSIST=yes` flush cleanly) instead of hitting Docker's default 10s kill timeout.
- When running `sodadns run` outside a container PID-1 namespace (e.g., under systemd), set `KillMode=control-group` because Linux disables `PR_SET_PDEATHSIG` on binaries carrying file capabilities (`oxidns`).

---

## CLI Reference

- `sodadns render [--validate]`: Materializes `unbound.conf`, `oxidns.yaml`, and staged `custom/*` into an empty `RUN_DIR`, printing computed sizing and any warnings (refuses to overwrite a populated live `RUN_DIR` without `--validate`). With `--validate`, runs strictly read-only on both `DATA_DIR` and `RUN_DIR` inside an isolated OS temp directory (`unbound-checkconf`, `oxidns check`, `oxidns export-dat`, and an ephemeral loopback `oxidns start` dry-run), making it safe for `/data:ro` pre-upgrade checks and live volumes.
- `sodadns run [--skip-validate]`: Stages configs into a temp dir, runs targeted `.dat` self-healing and validation, promotes and persists validated snapshots under `/data/.sodadns-lkg/custom/` (or boots from persisted LKG with a warning if `/data/custom` is broken), raises `RLIMIT_NOFILE`, starts Unbound and OxiDNS with readiness gates, writes `${RUN_DIR}/status.json`, handles `SIGHUP` (immediate custom-file reload even when `WATCH_CUSTOM=no`) and `SIGUSR1` (on-demand rule update), and supervises both processes.
- `sodadns status [--json] [--run-dir <dir>]`: Reads `${RUN_DIR}/status.json` (default `RUN_DIR` env or `/run/sodadns`), verifies controller PID liveness, samples live Linux cgroup v2 `swap_current_bytes` on demand (informational, never rewriting `status.json` or degrading `healthy`), prints human-readable text or JSON, and exits `1` when degraded (active LKG fallback, rejected/retrying custom files, pending local-domain sync, or dead controller PID).
- `sodadns test [--quick] [--json] [--target host:port] [--unbound host:port] [--overseas-domain ...] [--dnssec-bad-domain ...] [--expect-blocked-soa ...]`: Runs DNS health and policy self-tests honoring `LISTEN_ADDR`, `DNSPORT`, `UNBOUND_PORT`, `CNAUTO`, `IPV6`, `BLOCK_HTTPS`, `NEG_CACHE_TTL`, and `DNSSEC`. `--quick` requires `NOERROR` with at least one answer (`AnswerCount > 0`) on both Unbound and `--target`. `ipv6_policy` and `https_qtype_policy` verify SodaDNS's synthetic `$empty_nodata` signature (`ns.sodadns.invalid` SOA when `NEG_CACHE_TTL > 0`, or zero authority records when `NEG_CACHE_TTL=0`; pass `--expect-blocked-soa=""` for non-SodaDNS targets). Default negative-cache probes use an external `nx-probe-<ns>.example.com` nonce outside built-in `local_domains`. Automatically skips `overseas_resolution` when `CNAUTO=no` (unless `--overseas-domain` is explicitly specified); when `DNSSEC=yes` (or `--dnssec-bad-domain` is non-empty), validates both end-to-end `dnssec_validation` against `--target` (OxiDNS -> Unbound `SERVFAIL` fail-closed) and direct `unbound_dnssec` against `--unbound` when distinct. Pass `--json` for machine-readable output (`passed`, `passed_count`, `total_count`, `checks` with `latency_ns`; exits `0` on pass or `1` on fail). The container `HEALTHCHECK` executes `sodadns test --quick --cn-domain localhost. --timeout 2s` completely offline (with a `6s` timeout).
- `sodadns bench [--workload warm|nxdomain|nodata|mixed] [--concurrency 32] [--duration 2s] [--runs 5] [--query domain:TYPE] [--json] [--fail-on-error]`: Runs multi-trial concurrent UDP benchmarks with per-worker sockets and zero-allocation wire decoding.
- `sodadns version`: Prints the controller build version.

---

## Verification & CI

Run the full local CI gate (zero Docker required — `gofmt`, native + `linux/amd64` `go vet`, `go test -race`, `shellcheck`, YAML syntax, `actionlint`, and repo hygiene):

```sh
./scripts/ci-check.sh
```

Run the 24-stage live end-to-end verification suite against real Unbound and OxiDNS binaries (covering read-only `/data:ro` `render --validate`, `SERVE_EXPIRED_CLIENT_TIMEOUT=0`, split-horizon routing, ACL, fallbacks, IPv6 modes, offline `DNSSEC=yes` bad-signature `SERVFAIL` fail-closed + `sodadns test --json`, custom forward/TTL rules, hot-reload, LKG reboot recovery, verified rule mirror updates, multi-address `LISTEN_ADDR`, boot-time `t=0` `status.json`/`SIGHUP`, `CACHE_PERSIST=yes` dump & restore, authenticated `SOCKS5` + TCP upstream, `API_USER`/`API_PASS` Basic Auth hot-reload, and HA hardening including boot-window `SIGHUP`, `API_ENABLE=no` `SIGUSR1` `.dat.prev` backup/restart, and `RULES_REQUIRE_CHECKSUM=yes` fail-closed enforcement; GitHub Actions additionally verifies `--read-only` + `/data:ro` container smoke checks):

```sh
./scripts/live-e2e.sh
```

---

## Contributing, Security & License

- **Contributing**: See [`CONTRIBUTING.md`](CONTRIBUTING.md) for development guidelines, architectural invariants, and verification commands.
- **Security**: See [`SECURITY.md`](SECURITY.md) for security boundaries and private vulnerability reporting.
- **Changelog**: See [`CHANGELOG.md`](CHANGELOG.md) for detailed change history.
- **Acknowledgements**: Built on [OxiDNS](https://github.com/svenshi/oxidns), [NLnet Labs Unbound](https://github.com/NLnetLabs/unbound), and [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) / [geoip](https://github.com/Loyalsoldier/geoip); inspired by [kkkgo/PaoPaoDNS](https://github.com/kkkgo/PaoPaoDNS).
- **License**: Licensed under `GPL-3.0-or-later` (see [`LICENSE`](LICENSE)) to remain compatible with the bundled OxiDNS runtime. Third-party notices and component licenses are listed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and bundled in container images under `/usr/share/licenses/sodadns/`.
