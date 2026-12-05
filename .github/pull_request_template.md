## Linked Issue

<!-- Link the matching issue so every non-trivial PR traces back to its Bug, Routing, or Feature issue. -->
- Closes #

## Why

<!-- State the user-visible problem or goal in 1-2 sentences. -->

## Change Type

- [ ] Bug fix (corresponds to `[Bug]` issue)
- [ ] DNS routing / split-horizon policy (corresponds to `[Routing]` issue)
- [ ] Feature / enhancement (corresponds to `[Feature]` issue)
- [ ] Documentation / CI / maintenance

## What Changed

<!-- Summarize concrete code, config, script, or documentation changes. -->
-

## Invariants & Security Check

- [ ] `go.mod` remains stdlib-only (or third-party dependency was explicitly approved in the linked issue).
- [ ] Security boundaries preserved: `ALLOW_CLIENTS` evaluates ahead of user routing, non-loopback `API_LISTEN` requires `API_USER`/`API_PASS`, credentials are redacted, and container remains non-root (`10001:10001`) with `NET_BIND_SERVICE` only.
- [ ] Split-horizon isolation preserved: `geoip_cn` stays strictly `["cn"]`, `local_domains` evaluates before `force_forward`, and local negative replies never leak overseas.
- [ ] User data safety preserved: `/data/custom/*` is never overwritten and staged validation / LKG recovery remain intact.

## Verification

<!-- List exact checks run and checks not run with reasons. -->
- [ ] `./scripts/ci-check.sh` passed
- [ ] `HYGIENE_CHECK_HISTORY=1 ./scripts/ci-check.sh` passed
- [ ] `./scripts/live-e2e.sh` passed (required for routing, rendering, supervisor, or runtime changes; otherwise explain why skipped)
- [ ] Docker build / smoke check passed (required for `docker/Dockerfile` or `deploy/` changes; otherwise explain why skipped)

**Checks run:**
-

**Checks not run (with reason):**
-

## Documentation & Durable Records

- [ ] Updated `README.md` (and `README.zh-CN.md` where applicable) for any CLI, env var, or behavior change.
- [ ] Updated `CHANGELOG.md` and `MEMO.md` for substantial changes.
