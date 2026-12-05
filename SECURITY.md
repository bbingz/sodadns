# Security Policy

> 请勿在公开 Issue 中披露未修复的安全漏洞，请优先通过 GitHub Security Advisories 私密上报。

## Security Model & Defaults

SodaDNS is designed to fail closed and minimize privileges out of the box:

- **Non-root container**: Runs as UID/GID `10001:10001` (`sodadns`) with `cap_drop: [ALL]` and `cap_add: [NET_BIND_SERVICE]` only (via file capability on `/usr/local/bin/oxidns`).
- **Closed resolver by default**: `ALLOW_CLIENTS` restricts DNS queries to loopback, RFC1918 private LANs, CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and link-local (`fe80::/10`) CIDRs, returning `REFUSED` to all other source IPs. Never set `ALLOW_CLIENTS=any` on a publicly reachable interface.
- **Authenticated non-loopback API**: Binding `API_LISTEN` to a non-loopback interface fails fast unless both `API_USER` and `API_PASS` are configured. On shared `network_mode: host` machines, enabling `API_USER`/`API_PASS` even on loopback (`127.0.0.1:9199`) is recommended.
- **Credential redaction**: Config validation errors, render warnings, and probe diagnostics redact SOCKS5 passwords and upstream URL path tokens.
- **Split-horizon isolation**: Local zones, private-IP `unbound_custom.conf` records, local `NXDOMAIN`, and local `NODATA` stay strictly local; `geoip_cn` excludes private ranges to prevent private-IP poisoning from redirecting overseas queries.
- **Supply-chain verification**: Container builds verify SHA-256 checksums for Unbound, OxiDNS, `geoip.dat`, and `geosite.dat`, MD5 for InterNIC `root.hints`, and publish SBOM + provenance attestations on releases.

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

## Reporting a Vulnerability

If you discover a security vulnerability in SodaDNS (such as an ACL bypass, secret leak, split-horizon leakage, privilege escalation, or crash-loop DoS):

1. **Do not** open a public GitHub Issue.
2. Report it privately using **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on this repository).
3. Include reproduction steps, affected version/commit, configuration (with secrets redacted), and expected vs. observed behavior.

We will acknowledge receipt and coordinate a fix and disclosure timeline with you. For vulnerabilities exclusively inside upstream [OxiDNS](https://github.com/svenshi/oxidns) or [NLnet Labs Unbound](https://github.com/NLnetLabs/unbound), please also notify the respective upstream maintainers.
