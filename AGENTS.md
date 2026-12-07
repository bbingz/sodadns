# SodaDNS Repository Instructions

SodaDNS (`github.com/bbingz/sodadns`, `ghcr.io/bbingz/sodadns`) is a container-ready local recursive DNS and China split-horizon resolver combining **OxiDNS v1.7.1** (Rust hot-path cache, policy routing, DoH/DoT/SOCKS5) and **Unbound 1.26.2** (multi-core local root recursive resolver with optional DNSSEC validation), managed by a zero-dependency Go controller (`cmd/sodadns`).

## Repository Layout

- `cmd/sodadns/` — CLI entrypoint (`version`, `render`, `run`, `test`, `bench`)
- `internal/config/` — Typed env config loader, validation, redaction, legacy warnings, cgroup v1/v2 CPU/memory and `RLIMIT_NOFILE` sizing
- `internal/probe/` — Pure-stdlib RFC 1035 UDP/TCP DNS wire client, self-test runner, multi-trial UDP benchmark harness
- `internal/render/` — Deterministic Unbound and OxiDNS config renderers, `force_ttl_rules.txt` parser, atomic file seeding/refresh, `ValidateRendered`, and `ValidateAndHeal`
- `internal/supervisor/` — Dual-process supervisor (`unbound` + `oxidns`), offline `localhost. A` readiness gate, sibling crash teardown, custom rule watcher and hot-reload, Linux `Pdeathsig`
- `defaults/` — Default user-editable templates seeded once into `/data/custom/`
- `docker/Dockerfile` — Multi-arch Alpine 3.22 image (static `libunbound.a`, `unbound-anchor`, pre-baked `root.key`, non-root `sodadns` UID `10001`, `cap_net_bind_service=+ep` on `oxidns`)
- `deploy/` — Production Docker Compose presets (`docker-compose.yaml`, `docker-compose.campus.yaml`)
- `scripts/` — Zero-Docker CI gate (`ci-check.sh`) and real-binary live E2E harness (`live-e2e.sh`)
- `.github/workflows/` — CI (`ci.yml`) and gated multi-arch GHCR release (`release-docker.yml`)

## Hard Architectural Invariants

1. **Zero external Go dependencies**: Keep `go.mod` stdlib-only. Do not add third-party Go modules without explicit approval.
2. **OxiDNS -> Unbound transport**: Keep `forward_unbound` on `tcp+pipeline://127.0.0.1:<UNBOUND_PORT>` with `max_conns` bounded to Unbound `IncomingNumTCP` (`3..128`) and Unbound `stream-wait-size` scaled by memory tier. Do not revert to `udp://`: OxiDNS v1.7.1 `UdpConnection::query` hardcodes a 1s `RETRY_TIMEOUT` that drops in-flight `query_id`s and duplicates cold Unbound recursions.
3. **Split-horizon routing order and privacy**:
   - Client ACL (`!client_ip $allowed_clients -> reject REFUSED`) MUST evaluate before all user-routing and recursion steps in `main_sequence`, with only a loopback/self-bind `localhost. A -> forward_unbound` exemption for container healthchecks and readiness probes. Default `ALLOW_CLIENTS` allows only loopback, RFC1918, CGNAT, ULA, and link-local CIDRs.
   - `local_domains` (including auto-extracted `unbound_custom.conf` `forward-zone`/`stub-zone`/`auth-zone`/authoritative `local-zone`/`local-data` domains) MUST evaluate before `force_forward`, `force_cn`, `force_nocn`, `geosite_cn`, `geosite_nocn`, optional `qtype PTR` (`PTR_LOCAL_ONLY=yes`), and `!qtype A AAAA` so local domains stay local and non-A/AAAA queries (TXT/MX/SRV/PTR/HTTPS) obey domain routing.
   - `geoip_cn` MUST stay strictly `["cn"]` (never `"private"`) to prevent GFW/ISP private-IP poisoning on unclassified overseas domains; local `NXDOMAIN`, local `NOERROR` NODATA, `.lan`/`.local`/`home.arpa`/`invalid`/`internal`, and RFC1918 reverse zones MUST stay local and never leak to overseas upstreams.
   - Unbound primary paths MUST be wrapped in OxiDNS `fallback` plugins because `forward` returns `Err` on timeout and aborts a bare `sequence`.
4. **Security boundaries**:
   - Non-loopback `API_LISTEN` MUST require `API_USER` and `API_PASS`.
   - `ValidationError` messages MUST redact SOCKS5 credentials and upstream URL path tokens.
   - Container MUST run as non-root `sodadns` (`10001:10001`) with `cap_drop: [ALL]` and `cap_add: [NET_BIND_SERVICE]`.
   - Do not add `# syntax=docker/dockerfile:1` to `docker/Dockerfile` unless an external BuildKit frontend feature is actually required.
5. **User data safety and resilience**:
   - Never overwrite files in `/data/custom/`.
   - Live hot-reload and boot MUST stage `/data/custom/*` snapshots into a temporary directory and validate (`unbound-checkconf`, `oxidns check`, plus ephemeral loopback `oxidns start` dry-run) before promoting into `RunDir/custom`; invalid edits must leave the running config intact, roll back on early exit, and fall back to persisted `/data/.sodadns-lkg/custom/` on reboot.
   - Keep `sodadns render --validate` strictly read-only on both `DataDir` and `RunDir` (`RenderAndValidateReadOnly` resolves rules and custom templates inside an isolated OS temp dir and never sweeps, seeds, or writes `DataDir` or `RunDir`), and refuse plain `sodadns render` when `RunDir/oxidns.yaml` already exists (`MaterializeIfNotLive`); persist LKG snapshots per validated file only after reload confirmation; keep self-healing, temp-dir sweeping, and LKG fallback (`PrepareForRun`) in `sodadns run`.
6. **Repository hygiene**: Never commit personal paths, local machine hostnames, internal network IPs, or secrets into any file.

## Verification Commands

Run all checks from repository root:

```sh
# Full local CI gate (gofmt, native + linux/amd64 go vet, go test -race, shellcheck, YAML, actionlint, hygiene)
./scripts/ci-check.sh

# Real-binary render tests (when oxidns and rule files are available locally)
OXIDNS_TEST_BIN=/path/to/oxidns RULES_TEST_DIR=/path/to/rules ./scripts/ci-check.sh

# Full real-binary live E2E suite (zero Docker required)
OXIDNS_BIN=/path/to/oxidns RULES_DIR=/path/to/rules ./scripts/live-e2e.sh
```

Respect machine-level Docker policy before running any `docker` command. Only run container builds on authorized Docker hosts or GitHub Actions CI.

## Durable Records

- `CHANGELOG.md` — Detailed reverse-chronological English log of decisions, commits, changed paths, checks run/not run, and residual risks.
- `MEMO.md` — Short human digest with Chinese tags (`[新增]`, `[变更]`, `[修复]`, `[验证]`, `[未验证]`) pointing to `CHANGELOG.md` for detail.
