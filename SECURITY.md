# Security Policy

> 请勿在公开 Issue 中披露未修复的安全漏洞，请优先通过 GitHub Security Advisories 私密上报。

## Security Model & Defaults

SodaDNS is designed to fail closed and minimize privileges out of the box:

- **Non-root container**: Runs as UID/GID `10001:10001` (`sodadns`) with `cap_drop: [ALL]` and `cap_add: [NET_BIND_SERVICE]` only (via file capability on `/usr/local/bin/oxidns`).
- **Closed resolver by default**: `ALLOW_CLIENTS` restricts DNS queries to loopback, RFC1918 private LANs, CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and link-local (`fe80::/10`) CIDRs, returning `REFUSED` to all other source IPs. Never set `ALLOW_CLIENTS=any` on a publicly reachable interface.
- **Authenticated management API**: Binding `API_LISTEN` to a non-loopback interface fails fast unless both `API_USER` and `API_PASS` are configured. The host-network campus preset (`deploy/docker-compose.campus.yaml`) requires non-empty `API_USER` and `API_PASS` via Compose interpolation (`${API_USER:?...}` / `${API_PASS:?...}`), and `sodadns` warns at startup whenever `API_ENABLE=yes` runs unauthenticated on loopback.
- **Credential redaction**: Config validation errors, render warnings, supervisor logs, and probe diagnostics redact SOCKS5 passwords, URL userinfo (including percent-encoded `%40`), upstream URL path tokens, and multi-tenant DoH/DoT host subdomains (`*.cloudflare-gateway.com`, `*.dns.nextdns.io`, `*.dns.controld.com`, `*.d.adguard-dns.com`).
- **Split-horizon isolation**: Local zones, authoritative/blocking `local-zone` and exact `local-data` entries from `unbound_custom.conf`, and returned local `NXDOMAIN`/`NODATA` stay local; `geoip_cn` excludes private ranges to prevent private-IP poisoning from redirecting overseas queries.
- **Supply-chain verification**:
  - **Pinned binaries**: `docker/Dockerfile` verifies Unbound and OxiDNS downloads against static SHA-256 digests committed in the repository.
  - **Rule data**: Container builds fetch `geoip.dat` and `geosite.dat` from `releases/latest` and verify them against their co-hosted `.sha256sum` files (and MD5 for InterNIC `root.hints`), gated by `live-e2e` and container smoke checks on both tag releases and weekly `no-cache` rebuilds.
  - **Runtime rule updates**: Every downloaded `.dat` is validated with `oxidns export-dat` before promotion; HTTP redirects reject `https -> http` downgrades, cross-host link-local/metadata targets (`169.254.0.0/16`, `fe80::/10`, `64:ff9b::/96`-embedded), and redirects from public origins to non-public hosts/IPs (with DNS-resolved IP checks applied on direct, non-proxied dials). `RULES_REQUIRE_CHECKSUM` defaults to `no` (so custom mirrors without `.sha256sum` tolerate `404`/`410`, while mismatch or non-`404`/`410` checksum errors fail closed) and is set to `yes` in `deploy/docker-compose.campus.yaml`.
  - **Release attestations**: Releases publish SBOM and provenance attestations alongside multi-arch GHCR images.

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

## Reporting a Vulnerability

If you discover a security vulnerability in SodaDNS (such as an ACL bypass, secret leak, split-horizon leakage, privilege escalation, or crash-loop DoS):

1. **Do not** open a public GitHub Issue.
2. Report it privately using **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on this repository).
3. Include reproduction steps, affected version/commit, configuration (with secrets redacted), and expected vs. observed behavior.

We will acknowledge receipt and coordinate a fix and disclosure timeline with you. For vulnerabilities exclusively inside upstream [OxiDNS](https://github.com/svenshi/oxidns) or [NLnet Labs Unbound](https://github.com/NLnetLabs/unbound), please also notify the respective upstream maintainers.
