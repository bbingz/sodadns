# SodaDNS

A container-ready local recursive DNS and China split-horizon resolver built on two processes: [OxiDNS](https://github.com/svenshi/oxidns) v1.7.1 and [Unbound](https://github.com/NLnetLabs/unbound) 1.26.2, managed by a zero-dependency Go controller (`sodadns`).

SodaDNS is a ground-up Go/Rust successor to legacy `kkkgo/PaoPaoDNS` (whose last code commit was on 2024-08-28). It keeps the core workflow (local root recursion for domestic domains plus encrypted anti-pollution resolution for overseas domains) while reducing five stacked processes (`mosdns`, two `unbound` instances, two `dnscrypt-proxy` instances, and `redis`) down to two processes and eliminating negative-cache amplification, broken FD/thread sizing, and destructive upgrade scripts.

## Architecture

```text
Client (UDP/TCP :53)
  -> OxiDNS v1.7.1 (client ACL, hosts, force_ttl_rules static/redirect/forward, hot-path positive + negative cache,
                    lazy refresh, local-domain short-circuit, force/GeoSite routing, fallback, SOCKS5 DoH/DoT,
                    cron + custom-file hot-reload, /api/metrics)
       |-> Local / CN / unclassified primary -> Unbound 1.26.2 (tcp+pipeline://127.0.0.1:5301, multi-core root recursion, optional DNSSEC validator)
       |-> Custom forward branch (optional) -> Side-router / FakeIP / corporate DNS (CUSTOM_FORWARD + force_forward.txt / AUTO_FORWARD)
       `-> Overseas / non-CN GeoIP / stall fallback -> Pinned DoH/DoT upstreams (direct or via SOCKS5)
```

### Improvements over legacy PaoPaoDNS

| Area | Legacy `kkkgo/PaoPaoDNS` (`2024-08-28`) | SodaDNS (`github.com/bbingz/sodadns`) |
| --- | --- | --- |
| Runtime processes | 5 processes (`mosdns`, 2x `unbound`, 2x `dnscrypt-proxy`, `redis`) | 2 DNS processes (`oxidns` + `unbound`) supervised by `sodadns` |
| Negative caching | `check_cache` skips cached `NXDOMAIN` and `NODATA`, amplifying to 3 upstream calls | OxiDNS `cache` with `short_circuit: true` and `cache_negative: true` serves cached negative replies in sub-millisecond time with zero upstream amplification |
| Split-horizon privacy and routing | Non-A/AAAA queries and negative replies can leak across pipelines | `force_*` and `geosite_*` evaluate before qtype routing; `*.lan`/`*.local`/`home.arpa`/`invalid`/`internal` and RFC1918 reverse zones short-circuit locally; local `NXDOMAIN` and `NODATA` never leak overseas |
| Fallback resilience | Forward timeout aborts the sequence or fails open | OxiDNS `fallback` wraps Unbound paths (`fallback_unclassified`, `fallback_non_a_aaaa`, `fallback_cn`) so stalled or unreachable Unbound fails over cleanly |
| Security posture | Runs as root in host network with an open resolver and unauthenticated API | Non-root `sodadns` user (`10001:10001`) with `cap_drop: ALL` and `NET_BIND_SERVICE` only; `ALLOW_CLIENTS` defaults to private/loopback CIDRs (`REFUSED` otherwise); non-loopback `API_LISTEN` requires Basic Auth |
| FD and thread sizing | `ulimit -SHn 1048576` fails silently under lower hard limits; concurrency divided by threads twice | Inspects real `RLIMIT_NOFILE`, Linux cgroup v1/v2 CPU quota, and cgroup memory limits; computes per-process Unbound FD budgets once |
| Persistence, hot-reload, and healing | Upgrades can wipe `/data/*`; `watch_list.sh` kills `mosdns` on edit; corrupt `.dat` files crash-loop | `/data/custom` is user-owned and never overwritten; `WATCH_CUSTOM=yes` stages edits into `/run/sodadns/custom/`, validates them with `oxidns check` plus a real `oxidns start` loopback dry-run, and rolls back automatically on early exit; newer baked rules refresh `/data/rules`; corrupt `.dat` files auto-heal individually via `oxidns export-dat` |
| Process supervision | `tail -f /dev/null` hides dead child processes | `sodadns run` checks offline `localhost. A` Unbound readiness, tears down siblings on crash, sets Linux `Pdeathsig` on Unbound, and performs ordered `SIGTERM` shutdown |

## Quick start

### Docker Compose (home router or homelab)

1. Copy [`deploy/docker-compose.yaml`](deploy/docker-compose.yaml) and start the container:

```sh
docker compose -f deploy/docker-compose.yaml up -d
```

2. Run the built-in self-test inside the container:

```sh
docker exec sodadns sodadns test
```

### High-concurrency campus or enterprise preset

Use [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) for deployments behind AdGuardHome or serving thousands of concurrent clients. It configures `nofile=65536`, `mem_limit: 8g`, `stop_grace_period: 20s`, `CNFALL=no`, `MIN_TTL=30`, `MAX_TTL=600`, `NEG_CACHE_TTL=300`, `LAZY_CACHE_TTL=300` (preventing stale CDN IPs from pinning downstream caches for hours), optional `LISTEN_ADDR` and loopback API Basic Auth (`API_USER`/`API_PASS`), loopback Prometheus metrics at `http://127.0.0.1:9199/api/metrics`, and optional `SOCKS5` upstream proxying.

> **Security notice for `network_mode: host`:** Both Compose presets use `network_mode: host` for lowest UDP latency. By default, `ALLOW_CLIENTS` restricts DNS queries to loopback, RFC1918 private LANs, CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and link-local addresses, returning `REFUSED` to all other source IPs. Do not set `ALLOW_CLIENTS=any` on a host with a public IP interface or you will expose an open DNS resolver. If your LAN uses additional routable subnets, add them explicitly to `ALLOW_CLIENTS`, or bind a specific private interface with `LISTEN_ADDR`.

## Directory layout

| Path | Ownership | Behavior on restart or image upgrade |
| --- | --- | --- |
| `/data/custom/` | User | Seeded once if missing (`force_cn.txt`, `force_nocn.txt`, `force_forward.txt`, `force_ttl_rules.txt`, `hosts.txt`, `unbound_custom.conf`). Never modified or deleted by `sodadns`; watched automatically for safe hot-reload when `WATCH_CUSTOM=yes`. Validated snapshots are persisted under `/data/.sodadns-lkg/custom/` so a subsequent reboot with an invalid `/data/custom` edit falls back to the last-known-good snapshot with a loud warning instead of crash-looping. |
| `/data/rules/` | Managed | Seeded from `/usr/share/sodadns/defaults` (`root.hints`, `geoip.dat`, `geosite.dat`, plus `root.key` when `DNSSEC=yes`), refreshed when the image ships newer rule files, updated in place by OxiDNS `cron`, and auto-healed if a `.dat` file is corrupted. |
| `/data/cache/` | Managed | Stores `oxidns_cache.bin` only when `CACHE_PERSIST=yes`. |
| `/run/sodadns/` | Ephemeral | Holds atomically written `unbound.conf` (`0644`), `oxidns.yaml` (`0600`), and staged copies of `/data/custom/*` under `/run/sodadns/custom/`, regenerated on each start. |

Both Compose files mount a named Docker volume (`sodadns_data:/data`) so ownership initializes automatically to `10001:10001` (`sodadns`). If you switch to a host bind mount (`./data:/data`), create and chown the directory first:

```sh
mkdir -p ./data && chown -R 10001:10001 ./data
```

## Environment variable reference

All boolean values accept `yes`/`no`, `true`/`false`, `1`/`0`, or `on`/`off`. Invalid values fail fast with a field-specific error (with SOCKS5 passwords and upstream URL paths redacted) before starting Unbound or OxiDNS.

| Variable | Default | Description |
| --- | --- | --- |
| `TZ` | `Asia/Shanghai` | Timezone for logs and `cron` rule updates. |
| `DNSPORT` | `53` | Frontend UDP and TCP listen port. |
| `LISTEN_ADDR` | empty (`:53`) | Optional IP literal to bind (for example `127.0.0.1` or a LAN IP). Automatically honored by `sodadns test` and `sodadns bench`. |
| `UNBOUND_PORT` | `5301` | Internal loopback UDP/TCP port for Unbound (must differ from `DNSPORT`). |
| `ALLOW_CLIENTS` | `127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,::1/128,fc00::/7,fe80::/10` | Comma-separated client IPs or CIDRs allowed to query SodaDNS (all others receive `REFUSED`). Set `any` or `all` to disable the client ACL. Local loopback (`127.0.0.0/8`, `::1/128`) and the bound `LISTEN_ADDR` are always permitted solely for `localhost. A` container healthchecks and readiness probes. |
| `CNAUTO` | `yes` | Enable China split-horizon routing. Set `no` for pure local recursion. |
| `CNFALL` | `no` | Fall back to `CN_FALLBACK_UPSTREAMS` when Unbound times out on CN domains (also on `SERVFAIL` when `DNSSEC=no`; note legacy PaoPaoDNS defaulted this to `yes`). |
| `CN_FALLBACK_UPSTREAMS` | `223.5.5.5,119.29.29.29` | Comma-separated fallback servers used only when `CNFALL=yes`. |
| `IPV6` | `no` | Client `AAAA` policy: `no` (return empty `NOERROR` for `AAAA`), `yes` (full dual-stack), `cn_only` (suppress overseas `AAAA`), `cn_prefer_v4` (legacy alias `yes_only6`; keep CN `AAAA` and prefer IPv4 overseas while preserving IPv6-only domains), or `prefer_v4` (legacy alias `only6`; prefer IPv4 globally while preserving IPv6-only domains). |
| `UNBOUND_IPV6` | `no` | Allow Unbound outbound IPv6 recursion transport (`do-ip6: yes`). Decoupled from `IPV6` so hosts without global IPv6 egress avoid IPv6 NS glue stalls. |
| `BLOCK_HTTPS` | `yes` | Return empty `NOERROR` (with a synthetic RFC 2308 SOA when `NEG_CACHE_TTL > 0` so upstream caches such as AdGuardHome can cache the block) for `SVCB` (64) and `HTTPS` (65) queries. |
| `SOCKS5` | empty | Optional SOCKS5 proxy for overseas DoH/DoT and rule downloads. Accepts `host:port`, `user:pass@host:port`, `socks5://...`, or legacy `@host:port`. |
| `OVERSEAS_UPSTREAMS` | Cloudflare, Google, AdGuard pinned DoH | Comma-separated `addr[@dial_ip]` list (URL userinfo auth is not supported on DNS upstreams; `scheme://host:port@IP` pins `dial_addr` to `IP`). When `SOCKS5` is set, UDP/QUIC schemes (`udp://`, `quic://`, `doq://`, `h3://`) are rejected so traffic uses TCP-based schemes (`https://`, `doh://`, `tls://`, `tcp://`, `tcp+pipeline://`). |
| `CUSTOM_FORWARD` | empty | Optional third forwarding upstream list (`addr[@dial_ip]`, where `@IP` pins `dial_addr`, for example a side-router, FakeIP gateway, or corporate DNS). Routes `/data/custom/force_forward.txt` through a dedicated non-lazy, non-persisted cache (`cache_custom_forward`) without using `SOCKS5`. |
| `CUSTOM_FORWARD_TTL` | `0` | Optional minimum TTL in seconds (`0..604800`) applied to responses from `CUSTOM_FORWARD`. |
| `AUTO_FORWARD` | `no` | When `yes` (requires `CNAUTO=yes` and `CUSTOM_FORWARD`), routes `geosite_nocn` and unclassified non-CN fallbacks to `CUSTOM_FORWARD` using non-lazy, non-persisted caches, while `/data/custom/force_nocn.txt` still uses encrypted `OVERSEAS_UPSTREAMS`. |
| `RULES_TTL` | `0` | Optional fixed TTL (`fix:`, `0..604800` seconds) applied to `/data/custom/force_ttl_rules.txt` forwards and static IP overrides (bypasses `MIN_TTL` and `LAZY_CACHE_TTL`; forward rules preserve file order and bypass `SOCKS5` and `IPV6` rewrite). |
| `WATCH_CUSTOM` | `yes` | Automatically watch `/data/custom/*` by content hash (ignoring `touch`), stage and validate edits via `oxidns check` plus an ephemeral loopback `oxidns start` dry-run, and apply safely (provider `/api/plugins/<tag>/reload` + cache flush, `/api/reload` with liveness confirmation, clean `oxidns` restart + rollback when `API_ENABLE=no`, and Unbound `SIGHUP` + readiness-gated cache flush or `oxidns` restart). Enable loopback `API_ENABLE=yes` for zero-downtime reloads. |
| `USE_HOSTS` | `no` | Enable `/data/custom/hosts.txt` in standard `IP hostname` format. |
| `DNSSEC` | `no` | Enable Unbound DNSSEC validation (`validator iterator` + `auto-trust-anchor-file` seeded from baked `root.key` or bootstrapped via `unbound-anchor`). Fails closed on any Unbound `SERVFAIL` (including bogus DNSSEC signatures and lame delegations) across CN, non-A/AAAA, and unclassified paths instead of downgrading to non-validating fallbacks. |
| `UPDATE` | `weekly` | Live GeoIP/GeoSite update schedule: `no`, `daily`, `weekly`, or `monthly`. |
| `CACHE_SIZE` | `0` (auto) | Override OxiDNS cache entry count (auto-scales from `20,000` to `2,000,000` by cgroup/host RAM). |
| `LAZY_CACHE_TTL` | `86400` | Stale-while-revalidate window in seconds for `cache_main` (`0` disables; does not apply to `CUSTOM_FORWARD`, `AUTO_FORWARD`, or `force_ttl_rules.txt`). Note OxiDNS returns `min(LAZY_CACHE_TTL, original_ttl)` on stale hits; lower this (for example `300`) when placing another caching resolver such as AdGuardHome in front of SodaDNS. |
| `MIN_TTL` | `30` | Positive TTL floor in seconds enforced via OxiDNS `ttl` (`min:`) before caching on standard resolution paths to prevent `TTL=0` downstream amplification (bypassed by `CUSTOM_FORWARD` and `force_ttl_rules.txt`; must not exceed `MAX_TTL`). |
| `MAX_TTL` | `3600` | Maximum positive cache TTL in seconds (`60..86400`), enforced on Unbound `cache-max-ttl` and standard OxiDNS resolution paths (`MIN_TTL` must not exceed `MAX_TTL`; `RULES_TTL` / `force_ttl_rules.txt` and `CUSTOM_FORWARD` / `AUTO_FORWARD` keep their explicit or upstream TTLs). The campus preset lowers this to `600` to limit stale CDN pinning behind front-end resolvers. |
| `NEG_CACHE_TTL` | `300` | Maximum `NXDOMAIN` and `NODATA` cache TTL in seconds (`0` disables negative caching). |
| `CACHE_PERSIST` | `no` | Persist `cache_main` snapshots to `/data/cache/oxidns_cache.bin` (never persists `CUSTOM_FORWARD` or `AUTO_FORWARD` FakeIP entries). |
| `QUERY_TIMEOUT` | `3s` | Upstream query timeout (Go duration format). Also derives `fallback` threshold (`clamp(QUERY_TIMEOUT/2, 500ms, 2000ms)`) and Unbound `serve-expired-client-timeout` (`max(200ms, threshold - 300ms)`). |
| `SERVE_EXPIRED_TTL` | `259200` | Unbound serve-expired maximum age in seconds (3 days). |
| `SERVE_EXPIRED_REPLY_TTL` | `30` | Unbound TTL returned on expired replies (must be `>= 1` when `SERVE_EXPIRED_TTL > 0`). |
| `API_ENABLE` | `no` | Enable OxiDNS HTTP API (`/api/health`, `/api/readyz`, `/api/metrics`). Recommended on loopback (`127.0.0.1:9199`) when editing `/data/custom/*` frequently. |
| `API_LISTEN` | `127.0.0.1:9199` | Management API bind `IP:port` (`localhost:port` normalizes to `127.0.0.1:port`). Non-loopback bind addresses require `API_USER` and `API_PASS`. |
| `API_WEBUI` | `no` | Serve OxiDNS WebUI from `WEBUI_DIR` when `API_ENABLE=yes`. |
| `API_USER` / `API_PASS` | empty | HTTP Basic Auth credentials (must be set together; required when `API_LISTEN` is non-loopback). |
| `LOG_LEVEL` | `warn` | `off`, `trace`, `debug`, `info`, `warn`, or `error`. |
| `UNBOUND_THREADS` / `UNBOUND_OUTGOING_RANGE` / `UNBOUND_NUM_QUERIES` | `0` (auto) | Optional explicit overrides for Unbound concurrency sizing. Auto thread sizing is bounded by `RLIMIT_NOFILE`; explicit overrides are honored directly with per-thread FD budgets scaled to available `RLIMIT_NOFILE`. |
| `DATA_DIR` / `RUN_DIR` / `DEFAULTS_DIR` / `WEBUI_DIR` / `*_BIN` | image defaults | Optional runtime path and binary overrides for non-container or custom deployments (`UNBOUND_BIN`, `UNBOUND_CHECK_BIN`, `UNBOUND_ANCHOR_BIN`, `OXIDNS_BIN`). |

## Migrating from legacy PaoPaoDNS

When `sodadns render` or `sodadns run` detects ignored legacy PaoPaoDNS environment variables or root-level files in `/data`, it prints explicit migration warnings to `stderr`.

### Custom rule files

Legacy `kkkgo/PaoPaoDNS` stored user files directly under `/data/`. SodaDNS keeps all user-managed files isolated under `/data/custom/`:

| Legacy `/data` file | SodaDNS `/data/custom` destination |
| --- | --- |
| `/data/force_cn_list.txt`, `/data/force_recurse_list.txt` | `/data/custom/force_cn.txt` |
| `/data/force_nocn_list.txt`, `/data/force_dnscrypt_list.txt` | `/data/custom/force_nocn.txt` |
| `/data/force_forward_list.txt` | `/data/custom/force_forward.txt` (with `CUSTOM_FORWARD`) |
| `/data/force_ttl_rules.txt` | `/data/custom/force_ttl_rules.txt` (supports `@server`, `@@IP`/`@@@IP`, `@@target`/`@@@target`, glob wildcards, and `RULES_TTL`) |
| `/data/hosts.txt` (or custom hosts file) | `/data/custom/hosts.txt` (with `USE_HOSTS=yes`) |
| `/data/unbound.conf` custom overrides | `/data/custom/unbound_custom.conf` (top-level `server:` / `forward-zone:` / `stub-zone:` / `auth-zone:` blocks; declared `forward-zone`, `stub-zone`, `auth-zone`, and private-IP `local-data` domains are automatically added to `local_domains` ahead of `force_forward`/`force_cn`/`force_nocn` so internal records never leak overseas — note `transparent` `local-zone` only adds exact private `local-data` owners rather than the whole zone; any other undeclared internal zone should be listed in `force_cn.txt`) |
| `/data/mosdns.yaml` custom rules | Split into `force_cn.txt`, `force_nocn.txt`, `force_forward.txt`, `force_ttl_rules.txt`, and `unbound_custom.conf` |

### Environment variable mapping

| Legacy env var | SodaDNS equivalent |
| --- | --- |
| `SERVER_IP` | Removed (use `LISTEN_ADDR` only when binding a specific interface IP; legacy `SERVER_IP` was an advertised IP rather than bind address) |
| `QUERY_TIME` | `QUERY_TIMEOUT` (Go duration, for example `3s`) |
| `CNFALL` | Default changed from `yes` in legacy PaoPaoDNS to `no` in SodaDNS; set `CNFALL=yes` explicitly if you want public CN fallback |
| `SOCKS5=@host:port` | Supported directly (`SOCKS5=socks5://host:port` preferred) |
| `IPV6=yes_only6` / `IPV6=only6` | Supported directly (`cn_prefer_v4` / `prefer_v4` preferred; legacy `IPV6=raw` is unsupported and fails fast) |
| `CUSTOM_FORWARD`, `CUSTOM_FORWARD_TTL`, `AUTO_FORWARD` | Supported directly (uses `/data/custom/force_forward.txt` with non-lazy, non-persisted caching) |
| `RULES_TTL` | Applies fixed TTL (`fix:`) to `/data/custom/force_ttl_rules.txt` forwards and static IP overrides (legacy used a `0-N` cap) |
| `EXPIRED_FLUSH` | `SERVE_EXPIRED_TTL` and `LAZY_CACHE_TTL` |
| `USE_MARK_DATA`, `CN_TRACKER`, `SHUFFLE`, `DNS_SERVERNAME`, `AUTO_FORWARD_CHECK`, `HTTP_FILE`, `SAFEMODE`, `ADDINFO`, `DEVLOG` | Removed (managed natively by OxiDNS or not applicable; `sodadns` warns when set) |

## Troubleshooting

### Port 53 already in use on Ubuntu (`systemd-resolved`)

On Ubuntu and Debian hosts running `systemd-resolved`, the stub listener binds `127.0.0.53:53`, which prevents SodaDNS from binding `:53` in `network_mode: host`. Choose one of two fixes:

1. **Bind SodaDNS to your LAN IP only** (keeps `systemd-resolved` intact):

```yaml
environment:
  LISTEN_ADDR: "192.168.1.2"
  DNSPORT: "53"
```

2. **Disable the `systemd-resolved` stub listener** so SodaDNS can bind all interfaces on `:53`, and relink `/etc/resolv.conf` so host DNS continues working:

```sh
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/sodadns.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

### Container runtime notes (non-root port 53 and shutdown)

- Both Compose presets run as non-root `sodadns` (`10001:10001`) with `cap_drop: [ALL]` and `cap_add: [NET_BIND_SERVICE]`. Do **not** set `security_opt: [no-new-privileges:true]` when binding port 53, because Linux suppresses the file capability `cap_net_bind_service=+ep` on `/usr/local/bin/oxidns` under `no_new_privs`.
- Keep `stop_grace_period: 20s` (or pass `docker run --stop-timeout 20`) so `sodadns` has room for its sequential child `SIGTERM` shutdown (`oxidns` then `unbound`, up to 8s each, allowing `CACHE_PERSIST=yes` cache snapshots to flush cleanly) instead of Docker's default 10s kill timeout.
- When running `sodadns run` outside a container PID-1 namespace (for example under systemd), use `KillMode=control-group` (or `init: true` in containers) because Linux disables `PR_SET_PDEATHSIG` on binaries carrying file capabilities (`oxidns`).

## CLI reference (`sodadns`)

- `sodadns render [--validate]`: Materializes `/run/sodadns/unbound.conf`, `/run/sodadns/oxidns.yaml`, and staged `/run/sodadns/custom/*` snapshots into an empty `RUN_DIR`, printing computed sizing and any legacy migration warnings (refuses to overwrite an already-populated `RUN_DIR` without `--validate`; use `--validate` or a separate `RUN_DIR`). With `--validate`, runs in an isolated OS temp directory (`unbound-checkconf`, `oxidns check`, `oxidns export-dat`, and an ephemeral loopback `oxidns start` dry-run) with zero writes to an already-running `RUN_DIR`.
- `sodadns run [--skip-validate]`: Stages configs into a temp dir, runs targeted `.dat` self-healing and validation, promotes and persists a last-known-good snapshot under `/data/.sodadns-lkg/custom/` on success (or boots from the persisted last-known-good snapshot with a loud warning if `/data/custom` fails validation), raises `RLIMIT_NOFILE`, starts Unbound and OxiDNS with readiness gates, and supervises both processes.
- `sodadns test [--quick] [--dnssec-bad-domain ...]`: Runs DNS health and policy self-tests honoring `LISTEN_ADDR`, `DNSPORT`, `UNBOUND_PORT`, `IPV6`, `BLOCK_HTTPS`, and `DNSSEC` (auto-checking `dnssec-failed.org -> SERVFAIL` directly against Unbound when `DNSSEC=yes`). The container `HEALTHCHECK` runs `sodadns test --quick --cn-domain localhost. --timeout 2s` completely offline.
- `sodadns bench --workload warm|nxdomain|nodata|mixed --runs 5`: Runs multi-trial concurrent UDP benchmarks with per-worker sockets and zero-allocation wire decoding, reporting median QPS, range, p50/p95/p99 latency, and RCode/error counts.
- `sodadns version`: Prints the controller build version.

## Local verification and benchmarks

Run the full local CI gate (zero Docker required):

```sh
./scripts/ci-check.sh
```

Run the 17-stage live end-to-end verification suite against local Unbound and OxiDNS binaries:

```sh
./scripts/live-e2e.sh
```

The live E2E suite verifies config rendering, legacy warnings, corrupt `geoip.dat` detection and targeted `ValidateAndHeal` recovery, `/api/{readyz,health,metrics}`, `sodadns test --quick` and full self-test, `USE_HOSTS`, `force_nocn` non-A/AAAA (`TXT`) routing, unclassified CN/overseas/NXDOMAIN/NODATA and local-domain/RFC1918-PTR isolation, `ALLOW_CLIENTS` `REFUSED` enforcement plus loopback `localhost. A` healthcheck preservation, TCP-blackhole Unbound stall fallback (`fallback_unclassified` and `CNFALL=yes`), `IPV6=cn_only` and `IPV6=cn_prefer_v4` (dual-stack suppression + IPv6-only preservation), `DNSSEC=yes` `root.key` bootstrap and local resolver smoke (live bogus-zone validation requires WAN or a signed test zone), `CUSTOM_FORWARD`/`CUSTOM_FORWARD_TTL`/`AUTO_FORWARD`/`force_forward.txt` third-branch routing plus non-lazy FakeIP expiry, `MIN_TTL` positive TTL floor lifting + `RULES_TTL` and all three `force_ttl_rules.txt` shorthand forms (per-domain forward including bare IPv6, static IP/glob, CNAME redirect), `WATCH_CUSTOM=yes` live hot-reload with API on (rejecting runtime-failing `hosts.txt` and `force_cn.txt` without crashing `oxidns`), `WATCH_CUSTOM=yes` under default `API_ENABLE=no` (`touch` no-op, safe rejection of bad edits before restart, clean restart on valid edit), Stage 17 persisted last-known-good reboot recovery after a bad `/data/custom` edit + live `render --validate` non-clobber + `unbound_custom.conf` private-IP local isolation, negative-cache storm zero-amplification, and clean `SIGTERM` shutdown with zero orphan children.

### Measured performance (5 runs per workload, 2s per run, 32 concurrent UDP workers)

Test environment: Apple M1 Max (10 cores, macOS Darwin arm64, background host load average `9.56 9.34 8.45`), Unbound `1.26.2`, OxiDNS `v1.7.1`, `sodadns bench` against loopback `127.0.0.1` with real `geoip.dat` and `geosite.dat` loaded.

| Workload | Median QPS | Range across 5 runs | Median p50 | Median p95 | Median p99 | Errors |
| --- | --- | --- | --- | --- | --- | --- |
| Warm cache (`A`) | `59,796.2` | `58,179.4` to `62,174.4` | `0.506 ms` | `0.740 ms` | `0.945 ms` | `0 / 600,339` |
| Negative cache (`NXDOMAIN`) | `62,382.9` | `58,818.0` to `65,545.9` | `0.494 ms` | `0.726 ms` | `0.892 ms` | `0 / 620,087` |
| Blocked `AAAA` (`NODATA`) | `59,311.7` | `58,314.7` to `61,146.0` | `0.511 ms` | `0.742 ms` | `0.963 ms` | `0 / 595,745` |

Limiter check on a separate unmeasured 3s run (`ps -o %cpu,rss`): `oxidns` used `502.6%` CPU (`161 MB` RSS including loaded GeoIP/GeoSite rules), load generator used `161.9%` CPU (`9.4 MB` RSS), and `unbound` stayed at `0.0%` CPU (`72.9 MB` RSS). On the post-fix live E2E run (16 workers, 2s x 2 runs), warm cache achieved `59,617.7 QPS` (`p50 0.251 ms`, `p99 0.562 ms`, `0` errors) and `nxdomain` storm achieved `60,058.6 QPS` (`240,261` OK, `0` errors, `mock_nx_delta=0` after initial cache fill).

## License

Licensed under `GPL-3.0-or-later` (see [`LICENSE`](LICENSE)) to remain compatible with the bundled [OxiDNS](https://github.com/svenshi/oxidns) runtime. Third-party notices and component licenses are listed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and bundled in container images under `/usr/share/licenses/sodadns/`.
