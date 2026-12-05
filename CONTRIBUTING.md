# Contributing to SodaDNS

> English is the primary language for code, issues, pull requests, and docs. 欢迎提交 Issue 与 PR，请尽量使用英文或在中文描述后附简短英文摘要。

Thank you for your interest in contributing to **SodaDNS**!

## Core Engineering Principles

Before opening a pull request, please keep these repository invariants in mind:

1. **Zero external Go dependencies**: `go.mod` uses the Go standard library only. Do not add third-party Go modules without prior discussion in an issue.
2. **Preserve security & privacy boundaries**:
   - Keep `ALLOW_CLIENTS` enforced ahead of user routing and recursion (only loopback/self-bind `localhost. A` is exempted for healthchecks).
   - Keep `geoip_cn` strictly `["cn"]` (never `"private"`), and never leak intranet zones, local `NXDOMAIN`, or local `NODATA` to overseas upstreams.
   - Keep non-root execution (`10001:10001`), `cap_drop: [ALL]` + `NET_BIND_SERVICE` only, non-loopback API Basic Auth enforcement, and secret redaction in error/warning output.
3. **Never overwrite `/data/custom/*`**: User custom files must only be seeded when absent and validated in an isolated temp directory before promotion.
4. **Repository hygiene**: Never commit personal paths, local machine hostnames, internal network IPs, or credentials.

## Local Development & Verification

Prerequisites: Go `1.27+`, `shellcheck`, `ruby` or `python3` (with PyYAML), and optionally `actionlint`, `unbound`, and `oxidns` for live integration tests.

1. Run the full local CI gate (zero Docker required):

```sh
./scripts/ci-check.sh
```

2. Run real-binary render tests when `oxidns` and `geoip.dat`/`geosite.dat` are available locally:

```sh
OXIDNS_TEST_BIN=/path/to/oxidns RULES_TEST_DIR=/path/to/rules ./scripts/ci-check.sh
```

3. Run the 17-stage live end-to-end verification suite:

```sh
OXIDNS_BIN=/path/to/oxidns RULES_DIR=/path/to/rules ./scripts/live-e2e.sh
```

4. Check working tree and git history hygiene before opening a PR:

```sh
HYGIENE_CHECK_HISTORY=1 ./scripts/ci-check.sh
```

## Issues & Pull Requests

Every non-trivial pull request should correspond to a tracked issue (`Closes #...` or `Refs #...`) using the matching repository template:

| Issue Form | Prefix / Labels | Matching PR Change Type |
| --- | --- | --- |
| [`.github/ISSUE_TEMPLATE/bug_report.yml`](.github/ISSUE_TEMPLATE/bug_report.yml) | `[Bug]:` (`bug`, `triage`) | Bug fix |
| [`.github/ISSUE_TEMPLATE/routing_dns.yml`](.github/ISSUE_TEMPLATE/routing_dns.yml) | `[Routing]:` (`routing`, `triage`) | DNS routing / split-horizon policy |
| [`.github/ISSUE_TEMPLATE/feature_request.yml`](.github/ISSUE_TEMPLATE/feature_request.yml) | `[Feature]:` (`enhancement`, `triage`) | Feature / enhancement |
| Small docs, typo, or CI maintenance | Issue optional | Documentation / CI / maintenance |

Security vulnerabilities must never be opened as public issues; use GitHub Security Advisories as documented in [`SECURITY.md`](SECURITY.md) and enforced by [`.github/ISSUE_TEMPLATE/config.yml`](.github/ISSUE_TEMPLATE/config.yml).

## Pull Request Checklist

Complete [`.github/pull_request_template.md`](.github/pull_request_template.md) and confirm:

- Linked issue reference (`Closes #` / `Fixes #` / `Refs #`) is included for non-trivial changes.
- Behavior changes include targeted unit or regression tests (`go test -race -count=1 ./...`).
- Configuration or CLI changes update [`README.md`](README.md) (and [`README.zh-CN.md`](README.zh-CN.md) where applicable).
- `./scripts/ci-check.sh` passes cleanly with zero warnings or unformatted files.
- Changes are scoped, focused, and clearly explained in the PR description.

## Licensing

By contributing to SodaDNS, you agree that your contributions will be licensed under the project's [`GPL-3.0-or-later`](LICENSE) license.
