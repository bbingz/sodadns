#!/usr/bin/env bash
set -euo pipefail

IMAGE="${1:-sodadns:ci}"
CONTAINER_NAME="${SMOKE_CONTAINER_NAME:-sodadns-ci-smoke}"

ro_data="$(mktemp -d)"
cleanup() {
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  rm -rf "${ro_data}"
}
trap cleanup EXIT

echo "==> Smoke test render --validate, read-only /data:ro preflight, and bundled licenses (${IMAGE})"
docker run --rm "${IMAGE}" render --validate
docker run --rm -e DNSSEC=yes "${IMAGE}" render --validate
docker run --rm --read-only --tmpfs /tmp \
  --mount type=tmpfs,destination=/data,readonly \
  "${IMAGE}" render --validate
docker run --rm --read-only --tmpfs /tmp \
  --mount type=tmpfs,destination=/data,readonly \
  -e DNSSEC=yes \
  -e CACHE_PERSIST=yes \
  -e SERVE_EXPIRED_TTL=86400 \
  -e SERVE_EXPIRED_CLIENT_TIMEOUT=0 \
  "${IMAGE}" render --validate

mkdir -p "${ro_data}/rules" "${ro_data}/custom"
printf '. 3600000 NS A.ROOT-SERVERS.NET.\n' > "${ro_data}/rules/root.hints"
touch -d '2020-01-01 00:00:00 UTC' "${ro_data}/rules/root.hints"
chmod 0755 "${ro_data}" "${ro_data}/rules" "${ro_data}/custom"
chmod 0644 "${ro_data}/rules/root.hints"
docker run --rm --read-only --tmpfs /tmp \
  -v "${ro_data}:/data:ro" \
  -e DNSSEC=yes \
  -e CACHE_PERSIST=yes \
  -e SERVE_EXPIRED_TTL=86400 \
  -e SERVE_EXPIRED_CLIENT_TIMEOUT=0 \
  "${IMAGE}" render --validate

docker run --rm --entrypoint /bin/sh "${IMAGE}" -c '
  set -eu
  for f in LICENSE THIRD_PARTY_NOTICES.md oxidns-LICENSE unbound-LICENSE go-LICENSE; do
    test -s "/usr/share/licenses/sodadns/${f}"
  done
'

echo "==> Smoke test running container (cap_drop + privileged port 53 + healthcheck)"
docker run -d \
  --name "${CONTAINER_NAME}" \
  --cap-drop=ALL \
  --cap-add=NET_BIND_SERVICE \
  --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
  --health-interval=2s \
  --health-start-period=2s \
  -e LISTEN_ADDR=127.0.0.1 \
  -e DNSPORT=53 \
  -e UNBOUND_PORT=5301 \
  -e ALLOW_CLIENTS=198.51.100.0/24 \
  -e UPDATE=no \
  -e API_ENABLE=yes \
  -e API_LISTEN=127.0.0.1:19199 \
  "${IMAGE}"

healthy=0
for _ in $(seq 1 30); do
  if [ "$(docker inspect -f '{{.State.Running}}' "${CONTAINER_NAME}")" != "true" ]; then
    echo "container exited before becoming healthy" >&2
    break
  fi
  status="$(docker inspect -f '{{.State.Health.Status}}' "${CONTAINER_NAME}")"
  if [ "${status}" = "healthy" ]; then
    healthy=1
    break
  fi
  sleep 1
done

if [ "${healthy}" -ne 1 ]; then
  echo "container failed healthcheck; status=$(docker inspect -f '{{.State.Health.Status}}' "${CONTAINER_NAME}" 2>/dev/null || true)" >&2
  docker logs "${CONTAINER_NAME}" >&2 || true
  exit 1
fi

docker exec "${CONTAINER_NAME}" /usr/local/bin/sodadns test --quick --cn-domain localhost. --timeout 2s

uid="$(docker exec "${CONTAINER_NAME}" id -u)"
if [ "${uid}" != "10001" ]; then
  echo "expected non-root uid 10001, got ${uid}" >&2
  exit 1
fi

echo "DOCKER SMOKE TESTS PASSED (${IMAGE})"
