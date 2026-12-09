#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

step() {
  printf '\n==> %s\n' "$1"
}

die() {
  printf 'ERROR: %s\n' "$1" >&2
  exit 1
}

discover_bin() {
  local env_var="$1"
  local name="$2"
  local hint="$3"
  local val="${!env_var:-}"

  if [[ -n "${val}" ]]; then
    if [[ -x "${val}" ]]; then
      printf '%s\n' "${val}"
      return 0
    fi
    if command -v "${val}" >/dev/null 2>&1; then
      command -v "${val}"
      return 0
    fi
    die "${env_var}=${val} is not executable"
  fi

  if command -v "${name}" >/dev/null 2>&1; then
    command -v "${name}"
    return 0
  fi

  local dir
  for dir in /opt/homebrew/sbin /usr/sbin /usr/local/sbin /usr/local/bin /opt/homebrew/bin; do
    if [[ -x "${dir}/${name}" ]]; then
      printf '%s\n' "${dir}/${name}"
      return 0
    fi
  done

  die "missing required binary '${name}' (set ${env_var} or install it; ${hint})"
}

verify_md5() {
  local file="$1"
  local expected="$2"
  local actual
  if command -v md5sum >/dev/null 2>&1; then
    actual="$(md5sum "${file}" | awk '{print $1}')"
  elif command -v md5 >/dev/null 2>&1; then
    actual="$(md5 -q "${file}")"
  else
    actual="$(python3 -c 'import hashlib,sys; print(hashlib.md5(open(sys.argv[1],"rb").read()).hexdigest())' "${file}")"
  fi
  [[ "${actual}" == "${expected}" ]] || die "MD5 mismatch for ${file}: got ${actual}, want ${expected}"
}

verify_sha256() {
  local file="$1"
  local expected="$2"
  local actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${file}" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "${file}" | awk '{print $1}')"
  else
    actual="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${file}")"
  fi
  [[ "${actual}" == "${expected}" ]] || die "SHA256 mismatch for ${file}: got ${actual}, want ${expected}"
}

has_all_rules() {
  local dir="$1"
  [[ -n "${dir}" && -s "${dir}/root.hints" && -s "${dir}/geoip.dat" && -s "${dir}/geosite.dat" ]]
}

command -v go >/dev/null 2>&1 || die "go is required"
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"

UNBOUND_BIN="$(discover_bin UNBOUND_BIN unbound "macOS: brew install unbound; Ubuntu: apt-get install unbound")"
UNBOUND_CHECK_BIN="$(discover_bin UNBOUND_CHECK_BIN unbound-checkconf "macOS: brew install unbound; Ubuntu: apt-get install unbound")"
UNBOUND_ANCHOR_BIN="$(discover_bin UNBOUND_ANCHOR_BIN unbound-anchor "macOS: brew install unbound; Ubuntu: apt-get install unbound")"
OXIDNS_BIN="$(discover_bin OXIDNS_BIN oxidns "download OxiDNS v1.7.1 release or set OXIDNS_BIN")"

tmp_base="${TMPDIR:-/tmp}"
tmp_base="${tmp_base%/}"
WORK_DIR="$(mktemp -d "${tmp_base:-/tmp}/sodadns-live-e2e.XXXXXX")"
TRACKED_PIDS=()
E2E_FAILED=1

track_pid() {
  TRACKED_PIDS+=("$1")
}

untrack_pid() {
  local target="$1"
  local next=()
  local p
  if [[ "${#TRACKED_PIDS[@]}" -gt 0 ]]; then
    for p in "${TRACKED_PIDS[@]}"; do
      if [[ "${p}" != "${target}" ]]; then
        next+=("${p}")
      fi
    done
  fi
  if [[ "${#next[@]}" -gt 0 ]]; then
    TRACKED_PIDS=("${next[@]}")
  else
    TRACKED_PIDS=()
  fi
}

pid_is_running() {
  local pid="$1"
  if ! kill -0 "${pid}" 2>/dev/null; then
    return 1
  fi
  local st
  st="$(ps -o stat= -p "${pid}" 2>/dev/null | tr -d '[:space:]')"
  if [[ -z "${st}" || "${st}" == Z* ]]; then
    return 1
  fi
  return 0
}

stop_pid() {
  local pid="$1"
  if [[ -z "${pid}" ]]; then
    return 0
  fi
  if pid_is_running "${pid}"; then
    kill -TERM "${pid}" 2>/dev/null || true
    for _ in $(seq 1 40); do
      if ! pid_is_running "${pid}"; then
        break
      fi
      sleep 0.1
    done
    if pid_is_running "${pid}"; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
  fi
  wait "${pid}" 2>/dev/null || true
  untrack_pid "${pid}"
}

find_leftovers() {
  local needle="$1"
  python3 - "${needle}" <<'PY'
import os, subprocess, sys
needle = sys.argv[1]
self_pid = os.getpid()
parent_pid = os.getppid()
out = subprocess.check_output(["ps", "-ax", "-o", "pid=,command="], text=True)
matches = []
for line in out.splitlines():
    parts = line.strip().split(None, 1)
    if len(parts) < 2:
        continue
    pid = int(parts[0])
    cmd = parts[1]
    if pid in (self_pid, parent_pid):
        continue
    if needle in cmd:
        matches.append(line.strip())
print("\n".join(matches))
PY
}

assert_no_leftovers() {
  local needle="$1"
  local label="$2"
  local leftovers
  leftovers="$(find_leftovers "${needle}")"
  if [[ -n "${leftovers}" ]]; then
    printf 'ERROR: leftover child processes after %s:\n%s\n' "${label}" "${leftovers}" >&2
    exit 1
  fi
}

find_pid_by_needle() {
  local needle="$1"
  local label="$2"
  python3 - "${needle}" "${label}" <<'PY'
import os, subprocess, sys
needle, label = sys.argv[1], sys.argv[2]
self_pid = os.getpid()
parent_pid = os.getppid()
out = subprocess.check_output(["ps", "-ax", "-o", "pid=,command="], text=True)
pids = []
for line in out.splitlines():
    parts = line.strip().split(None, 1)
    if len(parts) < 2:
        continue
    pid = int(parts[0])
    cmd = parts[1]
    if pid in (self_pid, parent_pid):
        continue
    if needle in cmd:
        pids.append(pid)
if len(pids) != 1:
    raise SystemExit(f"expected 1 process for {label} ({needle}), found {pids}")
print(pids[0])
PY
}

stop_clean_and_verify() {
  local pid="$1"
  local needle="$2"
  local label="$3"
  local expect_zero="${4:-1}"
  kill -TERM "${pid}" 2>/dev/null || true
  set +e
  wait "${pid}"
  local rc=$?
  set -e
  untrack_pid "${pid}"
  if [[ "${expect_zero}" -eq 1 && "${rc}" -ne 0 ]]; then
    die "expected ${label} exit 0 on SIGTERM, got ${rc}"
  fi
  assert_no_leftovers "${needle}" "${label}"
}

cleanup() {
  if [[ "${E2E_FAILED}" -ne 0 ]]; then
    local log_file
    shopt -s nullglob
    for log_file in "${WORK_DIR}"/*.log; do
      printf '\n--- %s tail ---\n' "$(basename "${log_file}")" >&2
      tail -n 60 "${log_file}" >&2 || true
    done
    shopt -u nullglob
  fi
  if [[ "${#TRACKED_PIDS[@]}" -gt 0 ]]; then
    local pid
    for pid in "${TRACKED_PIDS[@]}"; do
      stop_pid "${pid}"
    done
  fi
  local stray
  stray="$(find_leftovers "${WORK_DIR}" || true)"
  if [[ -n "${stray}" ]]; then
    while IFS= read -r line; do
      local spid="${line%% *}"
      [[ -n "${spid}" ]] && kill -KILL "${spid}" 2>/dev/null || true
    done <<< "${stray}"
  fi
  chmod -R u+w "${WORK_DIR}" 2>/dev/null || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

alloc_ports() {
  python3 - "$@" <<'PY'
import socket, sys

used = set()

def pick_port(mode: str) -> int:
    need_tcp = mode in ("tcp", "tcpudp")
    need_udp = mode in ("udp", "tcpudp")
    for _ in range(256):
        socks = []
        try:
            if need_udp:
                su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                su.bind(("127.0.0.1", 0))
                port = su.getsockname()[1]
                socks.append(su)
                if port in used or port < 1024:
                    continue
                if need_tcp:
                    st = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    st.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    st.bind(("127.0.0.1", port))
                    socks.append(st)
            else:
                st = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                st.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                st.bind(("127.0.0.1", 0))
                port = st.getsockname()[1]
                socks.append(st)
                if port in used or port < 1024:
                    continue
            used.add(port)
            return port
        except OSError:
            continue
        finally:
            for s in socks:
                s.close()
    raise RuntimeError(f"failed to allocate free localhost port ({mode})")

print(" ".join(str(pick_port(m)) for m in sys.argv[1:]))
PY
}

alloc_dual_loopback_port() {
  python3 - <<'PY'
import socket

def can_bind_ip(ip: str) -> bool:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        s = socket.socket(family, socket.SOCK_DGRAM)
        try:
            s.bind((ip, 0))
            return True
        finally:
            s.close()
    except OSError:
        return False

second_ip = ""
for candidate in ("::1", "127.0.0.2"):
    if can_bind_ip(candidate):
        second_ip = candidate
        break

for _ in range(256):
    socks = []
    try:
        su4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        su4.bind(("127.0.0.1", 0))
        port = su4.getsockname()[1]
        socks.append(su4)
        if port < 1024:
            continue
        st4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        st4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        st4.bind(("127.0.0.1", port))
        socks.append(st4)
        if second_ip:
            fam = socket.AF_INET6 if ":" in second_ip else socket.AF_INET
            su2 = socket.socket(fam, socket.SOCK_DGRAM)
            su2.bind((second_ip, port))
            socks.append(su2)
            st2 = socket.socket(fam, socket.SOCK_STREAM)
            st2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            st2.bind((second_ip, port))
            socks.append(st2)
        print(f"{second_ip or 'none'} {port}")
        raise SystemExit(0)
    except OSError:
        continue
    finally:
        for s in socks:
            s.close()
raise RuntimeError("failed to allocate free dual-loopback port")
PY
}

wait_file() {
  local pid="$1"
  local path="$2"
  local label="$3"
  for _ in $(seq 1 100); do
    if [[ -f "${path}" ]]; then
      return 0
    fi
    kill -0 "${pid}" 2>/dev/null || die "${label} exited prematurely before ready"
    sleep 0.05
  done
  die "timed out waiting for ${label}"
}

wait_readyz() {
  local pid="$1"
  local api_port="$2"
  local label="$3"
  local auth_userpass="${4:-}"
  for _ in $(seq 1 150); do
    kill -0 "${pid}" 2>/dev/null || die "${label} exited prematurely during startup"
    if [[ -n "${auth_userpass}" ]]; then
      if curl -fsS --noproxy '*' -u "${auth_userpass}" "http://127.0.0.1:${api_port}/api/readyz" >/dev/null 2>&1; then
        return 0
      fi
    elif curl -fsS --noproxy '*' "http://127.0.0.1:${api_port}/api/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  die "timed out waiting for /api/readyz on 127.0.0.1:${api_port} (${label})"
}

mock_stat_total() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["total"])' "$1"
}

mock_stat_qname() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["by_qname"].get(sys.argv[2], 0))' "$1" "$2"
}

mock_stat_qname_qtype() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["by_qname_qtype"].get(sys.argv[2], 0))' "$1" "$2"
}

printf 'Using binaries:\n  UNBOUND_BIN=%s\n  UNBOUND_CHECK_BIN=%s\n  UNBOUND_ANCHOR_BIN=%s\n  OXIDNS_BIN=%s\n  WORK_DIR=%s\n' \
  "${UNBOUND_BIN}" "${UNBOUND_CHECK_BIN}" "${UNBOUND_ANCHOR_BIN}" "${OXIDNS_BIN}" "${WORK_DIR}"

step "Preparing rules and defaults"
RULES_SOURCE=""
if has_all_rules "${RULES_DIR:-}"; then
  RULES_SOURCE="${RULES_DIR}"
  echo "Using caller RULES_DIR=${RULES_SOURCE}"
elif has_all_rules "/usr/share/sodadns/defaults"; then
  RULES_SOURCE="/usr/share/sodadns/defaults"
  echo "Using system /usr/share/sodadns/defaults"
else
  RULES_SOURCE="${WORK_DIR}/downloaded-rules"
  mkdir -p "${RULES_SOURCE}"
  echo "Downloading root.hints, geoip.dat, and geosite.dat with checksum verification..."

  curl -fsSL --retry 3 "https://www.internic.net/domain/named.cache" -o "${RULES_SOURCE}/root.hints"
  curl -fsSL --retry 3 "https://www.internic.net/domain/named.cache.md5" -o "${RULES_SOURCE}/named.cache.md5"
  expected_md5="$(tr -d ' \t\r\n' < "${RULES_SOURCE}/named.cache.md5")"
  verify_md5 "${RULES_SOURCE}/root.hints" "${expected_md5}"

  curl -fsSL --retry 3 "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat" -o "${RULES_SOURCE}/geoip.dat"
  curl -fsSL --retry 3 "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat.sha256sum" -o "${RULES_SOURCE}/geoip.dat.sha256sum"
  expected_geoip="$(awk '{print $1}' "${RULES_SOURCE}/geoip.dat.sha256sum")"
  verify_sha256 "${RULES_SOURCE}/geoip.dat" "${expected_geoip}"

  curl -fsSL --retry 3 "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat" -o "${RULES_SOURCE}/geosite.dat"
  curl -fsSL --retry 3 "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat.sha256sum" -o "${RULES_SOURCE}/geosite.dat.sha256sum"
  expected_geosite="$(awk '{print $1}' "${RULES_SOURCE}/geosite.dat.sha256sum")"
  verify_sha256 "${RULES_SOURCE}/geosite.dat" "${expected_geosite}"
  echo "Downloaded and verified all 3 rule files."
fi

DEFAULTS_DIR="${WORK_DIR}/defaults"
DATA_DIR="${WORK_DIR}/data"
RUN_DIR="${WORK_DIR}/run"
SEED_CUSTOM_DIR="${WORK_DIR}/seed_custom"
mkdir -p "${DEFAULTS_DIR}" "${DATA_DIR}/custom" "${RUN_DIR}" "${SEED_CUSTOM_DIR}"
cp -a "${REPO_ROOT}/defaults/." "${DEFAULTS_DIR}/"
ln -sf "${RULES_SOURCE}/root.hints" "${DEFAULTS_DIR}/root.hints"
ln -sf "${RULES_SOURCE}/geoip.dat" "${DEFAULTS_DIR}/geoip.dat"
ln -sf "${RULES_SOURCE}/geosite.dat" "${DEFAULTS_DIR}/geosite.dat"
if [[ -s "${RULES_SOURCE}/root.key" ]]; then
  ln -sf "${RULES_SOURCE}/root.key" "${DEFAULTS_DIR}/root.key"
fi

step "Building sodadns"
SODADNS_BIN="${WORK_DIR}/sodadns"
(
  cd "${REPO_ROOT}"
  go build -o "${SODADNS_BIN}" ./cmd/sodadns
)
"${SODADNS_BIN}" version

step "Allocating free localhost ports"
read -r DNS_PORT UB_PORT API_PORT MOCK_OVERSEAS_PORT MOCK_CN_PORT MOCK_CF_PORT MOCK_ROOT_PORT < <(alloc_ports tcpudp tcpudp tcp udp udp udp udp)
echo "Ports: DNS=${DNS_PORT} UNBOUND=${UB_PORT} API=${API_PORT} MOCK_OVERSEAS=${MOCK_OVERSEAS_PORT} MOCK_CN=${MOCK_CN_PORT} MOCK_CF=${MOCK_CF_PORT} MOCK_ROOT=${MOCK_ROOT_PORT}"

step "Writing test harnesses (mock DNS responders, mock SOCKS5, blackhole TCP, DNS query helper)"
cat > "${WORK_DIR}/mock_overseas_dns.py" <<'PY'
import concurrent.futures
import json
import os
import signal
import socket
import struct
import sys
import threading
import time

PORT = int(sys.argv[1])
STATS_FILE = sys.argv[2]
READY_FILE = sys.argv[3]
ROLE = sys.argv[4] if len(sys.argv) > 4 else "overseas"
DELAY_S = float(sys.argv[5]) if len(sys.argv) > 5 else (0.04 if ROLE == "overseas" else 0.005)
TRANSPORT = sys.argv[6].lower() if len(sys.argv) > 6 else "udp"

QTYPE_NAMES = {1: "A", 2: "NS", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 43: "DS", 48: "DNSKEY", 65: "HTTPS"}

lock = threading.Lock()
stats = {"total": 0, "by_qname": {}, "by_qname_qtype": {}}
stop_event = threading.Event()


def write_stats():
    tmp = STATS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(stats, fh)
    os.replace(tmp, STATS_FILE)


def encode_name(name: str) -> bytes:
    if name in ("", "."):
        return b"\x00"
    out = bytearray()
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def parse_question(data: bytes):
    if len(data) < 17:
        return None
    pos = 12
    labels = []
    while pos < len(data):
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:
            return None
        if pos + 1 + length > len(data):
            return None
        labels.append(data[pos + 1 : pos + 1 + length].decode("ascii", errors="replace"))
        pos += 1 + length
    if pos + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[pos : pos + 4])
    qname = ".".join(labels).lower() if labels else "."
    return qname, qtype, qclass, data[12 : pos + 4]


def build_soa_rr() -> bytes:
    owner = encode_name("example")
    mname = encode_name("ns.example")
    rname = encode_name("hostmaster.example")
    rdata = mname + rname + struct.pack("!IIIII", 1, 3600, 600, 86400, 120)
    return owner + struct.pack("!HHIH", 6, 1, 120, len(rdata)) + rdata


SOA_RR = build_soa_rr()
DNS_FLAG_QR = 0x80
DNS_FLAG_RD = 0x01
DNS_FLAG_RA = 0x80
RCODE_NOERROR = 0
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3


def rr_a(ip: str, ttl: int = 120) -> bytes:
    return b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)


def rr_aaaa(ip: str, ttl: int = 120) -> bytes:
    return b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, ttl, 16) + socket.inet_pton(socket.AF_INET6, ip)


def rr_ptr(target: str, ttl: int = 120) -> bytes:
    rdata = encode_name(target)
    return b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, ttl, len(rdata)) + rdata


def rr_txt(text: str, ttl: int = 120) -> bytes:
    raw = text.encode("utf-8")
    rdata = bytes([len(raw)]) + raw
    return b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, ttl, len(rdata)) + rdata


def build_response(req: bytes, qname: str, qtype: int, question: bytes) -> bytes:
    txid = req[:2]
    rd = req[2] & DNS_FLAG_RD
    flags_hi = DNS_FLAG_QR | rd

    def ok_answer(rr: bytes) -> bytes:
        header = txid + bytes([flags_hi, DNS_FLAG_RA | RCODE_NOERROR]) + struct.pack("!HHHH", 1, 1, 0, 0)
        return header + question + rr

    def nodata(with_soa: bool = True) -> bytes:
        nscount = 1 if with_soa else 0
        header = txid + bytes([flags_hi, DNS_FLAG_RA | RCODE_NOERROR]) + struct.pack("!HHHH", 1, 0, nscount, 0)
        return header + question + (SOA_RR if with_soa else b"")

    def nxdomain() -> bytes:
        header = txid + bytes([flags_hi, DNS_FLAG_RA | RCODE_NXDOMAIN]) + struct.pack("!HHHH", 1, 0, 1, 0)
        return header + question + SOA_RR

    def servfail() -> bytes:
        header = txid + bytes([flags_hi, DNS_FLAG_RA | RCODE_SERVFAIL]) + struct.pack("!HHHH", 1, 0, 0, 0)
        return header + question

    if ROLE == "mock_root":
        if qname == "cn-local-test.example":
            if qtype == 1:
                return ok_answer(rr_a("223.5.5.5"))
            if qtype == 28:
                return ok_answer(rr_aaaa("2400:3200::1"))
            return nodata(with_soa=True)
        if qname == "unclassified-cn.example" and qtype == 1:
            return ok_answer(rr_a("223.5.5.5"))
        if qname == "unclassified-overseas.example" and qtype == 1:
            return ok_answer(rr_a("93.184.216.34"))
        if qname == "unclassified-nx.example":
            return nxdomain()
        if qname == "unclassified-nodata.example":
            if qtype == 16:
                return ok_answer(rr_txt("only-txt"))
            return nodata(with_soa=True)
        if qname == "hotreload-nocn.example" and qtype == 1:
            return ok_answer(rr_a("223.5.5.5"))
        if qname == "rule-update-e2e.example" and qtype == 1:
            return ok_answer(rr_a("93.184.216.34"))
        if qname == "8.8.8.8.in-addr.arpa" and qtype == 12:
            return servfail()
        return nxdomain()

    if ROLE == "dnssec_unsigned":
        if qname == "cn-slow-dnssec.example" and qtype == 1:
            time.sleep(1.8)
        if qtype == 1:
            return ok_answer(rr_a("93.184.216.34", ttl=60))
        return nodata(with_soa=False)

    if ROLE == "cn_fallback":
        if qname in ("cn-local-test.example", "cn-slow-dnssec.example") and qtype == 1:
            return ok_answer(rr_a("223.5.5.5"))
        return nxdomain()

    if ROLE == "custom_forward":
        if qname == "fakeip-test.example" and qtype == 1:
            return ok_answer(rr_a("198.18.0.55", ttl=15))
        if qname == "fakeip-expire.example" and qtype == 1:
            return ok_answer(rr_a("198.18.0.56", ttl=2))
        if qname == "unclassified-overseas.example" and qtype == 1:
            return ok_answer(rr_a("198.18.0.99", ttl=15))
        if qname == "ddns-live.example" and qtype == 1:
            return ok_answer(rr_a("198.18.0.77", ttl=300))
        return nxdomain()

    if qname == "short-ttl.example" and qtype == 1:
        return ok_answer(rr_a("198.51.100.77", ttl=1))

    if qname == "hotreload-nocn.example" and qtype == 1:
        return ok_answer(rr_a("198.51.100.66"))

    if qname == "overseas-test.example" or qname.endswith(".overseas-test.example"):
        if qtype == 1:
            return ok_answer(rr_a("198.51.100.42"))
        if qtype == 28:
            return ok_answer(rr_aaaa("2001:db8:2::42"))
        if qtype == 16:
            return ok_answer(rr_txt("v=spf1 -all"))
        return nodata(with_soa=False)

    if qname == "v6only-overseas.example":
        if qtype == 28:
            return ok_answer(rr_aaaa("2001:db8:6::6"))
        return nodata(with_soa=True)

    if qname == "rule-update-e2e.example" and qtype == 1:
        return ok_answer(rr_a("198.51.100.42"))

    if qname == "unclassified-overseas.example" and qtype == 1:
        return ok_answer(rr_a("198.51.100.99"))

    if qname == "unclassified-timeout.example" and qtype == 1:
        return ok_answer(rr_a("198.51.100.88"))

    if qname == "8.8.8.8.in-addr.arpa" and qtype == 12:
        return ok_answer(rr_ptr("dns.google"))

    if (
        qname == "nx-e2e.example"
        or qname.endswith(".invalid")
        or qname.endswith(".lan")
        or qname.endswith(".home.arpa")
        or (qname.startswith("nx-e2e-") and qname.endswith(".example"))
    ):
        return nxdomain()

    return nxdomain()


def process_query(data: bytes):
    parsed = parse_question(data)
    if parsed is None:
        return None
    qname, qtype, _qclass, question = parsed
    qtype_name = QTYPE_NAMES.get(qtype, f"TYPE{qtype}")
    key = f"{qname}:{qtype_name}"
    with lock:
        stats["total"] += 1
        stats["by_qname"][qname] = stats["by_qname"].get(qname, 0) + 1
        stats["by_qname_qtype"][key] = stats["by_qname_qtype"].get(key, 0) + 1
        write_stats()
    if DELAY_S > 0:
        time.sleep(DELAY_S)
    return build_response(data, qname, qtype, question)


def handle_packet(sock: socket.socket, data: bytes, addr):
    resp = process_query(data)
    if resp is None:
        return
    try:
        sock.sendto(resp, addr)
    except OSError:
        pass


def recv_exact(conn: socket.socket, n: int):
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = conn.recv(n - len(buf))
        except socket.timeout:
            if stop_event.is_set():
                return None
            continue
        except OSError:
            return None
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def handle_tcp_conn(conn: socket.socket):
    conn.settimeout(0.5)
    try:
        while not stop_event.is_set():
            hdr = recv_exact(conn, 2)
            if hdr is None:
                break
            msg_len = struct.unpack("!H", hdr)[0]
            if msg_len == 0:
                break
            data = recv_exact(conn, msg_len)
            if data is None:
                break
            resp = process_query(data)
            if resp is not None:
                conn.sendall(struct.pack("!H", len(resp)) + resp)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    def _stop(_sig, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    if TRANSPORT == "tcp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", PORT))
        sock.listen(64)
        sock.settimeout(0.2)
    elif TRANSPORT == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", PORT))
        sock.settimeout(0.2)
    else:
        raise ValueError(f"unsupported transport: {TRANSPORT}")

    with lock:
        write_stats()
    with open(READY_FILE, "w", encoding="utf-8") as fh:
        fh.write("ready\n")

    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        while not stop_event.is_set():
            try:
                if TRANSPORT == "tcp":
                    conn, _addr = sock.accept()
                    pool.submit(handle_tcp_conn, conn)
                else:
                    data, addr = sock.recvfrom(4096)
                    pool.submit(handle_packet, sock, data, addr)
            except socket.timeout:
                continue
            except OSError:
                break
    sock.close()


if __name__ == "__main__":
    main()
PY

cat > "${WORK_DIR}/mock_socks5.py" <<'PY'
import json
import os
import signal
import socket
import struct
import sys
import threading

PORT = int(sys.argv[1])
STATS_FILE = sys.argv[2]
READY_FILE = sys.argv[3]
EXPECTED_USER = sys.argv[4]
EXPECTED_PASS = sys.argv[5]
MODE = sys.argv[6] if len(sys.argv) > 6 else "normal"

lock = threading.Lock()
stats = {"accepts": 0, "auth_ok": 0, "auth_fail": 0, "connects": 0, "targets": []}
stop_event = threading.Event()


def write_stats():
    tmp = STATS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(stats, fh)
    os.replace(tmp, STATS_FILE)


def recv_exact(conn: socket.socket, n: int):
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = conn.recv(n - len(buf))
        except socket.timeout:
            if stop_event.is_set():
                return None
            continue
        except OSError:
            return None
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def pipe_stream(src: socket.socket, dst: socket.socket):
    try:
        while not stop_event.is_set():
            try:
                data = src.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(conn: socket.socket):
    conn.settimeout(0.5)
    with lock:
        stats["accepts"] += 1
        write_stats()
    if MODE == "blackhole":
        try:
            while not stop_event.is_set():
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
        finally:
            try:
                conn.close()
            except OSError:
                pass
        return
    upstream = None
    try:
        hdr = recv_exact(conn, 2)
        if hdr is None or hdr[0] != 0x05:
            return
        nmethods = hdr[1]
        methods = recv_exact(conn, nmethods)
        if methods is None:
            return
        if 0x02 not in methods:
            conn.sendall(b"\x05\xff")
            with lock:
                stats["auth_fail"] += 1
                write_stats()
            return
        conn.sendall(b"\x05\x02")

        auth_hdr = recv_exact(conn, 2)
        if auth_hdr is None:
            return
        if auth_hdr[0] != 0x01:
            conn.sendall(b"\x01\x01")
            with lock:
                stats["auth_fail"] += 1
                write_stats()
            return
        ulen = auth_hdr[1]
        raw_user = recv_exact(conn, ulen)
        if raw_user is None:
            return
        plen_b = recv_exact(conn, 1)
        if plen_b is None:
            return
        raw_pass = recv_exact(conn, plen_b[0])
        if raw_pass is None:
            return
        user = raw_user.decode("utf-8", errors="replace")
        passwd = raw_pass.decode("utf-8", errors="replace")
        if user != EXPECTED_USER or passwd != EXPECTED_PASS:
            conn.sendall(b"\x01\x01")
            with lock:
                stats["auth_fail"] += 1
                write_stats()
            return
        with lock:
            stats["auth_ok"] += 1
            write_stats()
        conn.sendall(b"\x01\x00")

        req_hdr = recv_exact(conn, 4)
        if req_hdr is None:
            return
        if req_hdr[0] != 0x05 or req_hdr[1] != 0x01:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        atyp = req_hdr[3]
        if atyp == 0x01:
            raw_addr = recv_exact(conn, 4)
            if raw_addr is None:
                return
            host = socket.inet_ntop(socket.AF_INET, raw_addr)
        elif atyp == 0x03:
            dlen_b = recv_exact(conn, 1)
            if dlen_b is None:
                return
            raw_addr = recv_exact(conn, dlen_b[0])
            if raw_addr is None:
                return
            host = raw_addr.decode("ascii", errors="replace")
        elif atyp == 0x04:
            raw_addr = recv_exact(conn, 16)
            if raw_addr is None:
                return
            host = socket.inet_ntop(socket.AF_INET6, raw_addr)
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return

        raw_port = recv_exact(conn, 2)
        if raw_port is None:
            return
        port = struct.unpack("!H", raw_port)[0]

        try:
            upstream = socket.create_connection((host, port), timeout=5.0)
        except OSError:
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        upstream.settimeout(0.5)

        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        with lock:
            stats["connects"] += 1
            stats["targets"].append(target)
            write_stats()

        if upstream.family == socket.AF_INET:
            bind_ip = socket.inet_aton(upstream.getsockname()[0])
            bind_port = upstream.getsockname()[1]
        else:
            bind_ip = b"\x00\x00\x00\x00"
            bind_port = 0
        conn.sendall(b"\x05\x00\x00\x01" + bind_ip + struct.pack("!H", bind_port))

        t = threading.Thread(target=pipe_stream, args=(upstream, conn), daemon=True)
        t.start()
        pipe_stream(conn, upstream)
        t.join(timeout=1.0)
    except OSError:
        pass
    finally:
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
        try:
            conn.close()
        except OSError:
            pass


def main():
    def _stop(_sig, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT))
    srv.listen(64)
    srv.settimeout(0.2)

    with lock:
        write_stats()
    with open(READY_FILE, "w", encoding="utf-8") as fh:
        fh.write("ready\n")

    workers = []
    while not stop_event.is_set():
        try:
            conn, _addr = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        t = threading.Thread(target=handle_client, args=(conn,), daemon=True)
        t.start()
        workers.append(t)

    srv.close()
    for t in workers:
        t.join(timeout=1.0)


if __name__ == "__main__":
    main()
PY

cat > "${WORK_DIR}/blackhole_tcp.py" <<'PY'
import signal
import socket
import sys

PORT = int(sys.argv[1])
READY_FILE = sys.argv[2]
running = True


def _stop(_sig, _frame):
    global running
    running = False


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT))
srv.listen(32)
srv.settimeout(0.2)
with open(READY_FILE, "w", encoding="utf-8") as fh:
    fh.write("ready\n")

conns = []
while running:
    try:
        conn, _ = srv.accept()
        conn.setblocking(False)
        conns.append(conn)
    except socket.timeout:
        continue
    except OSError:
        break

for conn in conns:
    try:
        conn.close()
    except OSError:
        pass
srv.close()
PY

cat > "${WORK_DIR}/dns_query.py" <<'PY'
import json
import socket
import struct
import sys
import time

HOST = sys.argv[1]
PORT = int(sys.argv[2])
QNAME = sys.argv[3]
QTYPE_STR = sys.argv[4].upper()
TIMEOUT = float(sys.argv[5]) if len(sys.argv) > 5 else 4.0
PROTO = sys.argv[6].lower() if len(sys.argv) > 6 else "udp"

QTYPES = {"A": 1, "NS": 2, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "HTTPS": 65}
qtype = QTYPES.get(QTYPE_STR)
if qtype is None:
    qtype = int(QTYPE_STR)


def encode_qname(name: str) -> bytes:
    if name in ("", "."):
        return b"\x00"
    out = bytearray()
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def skip_name(pkt: bytes, pos: int) -> int:
    jumps = 0
    while True:
        if pos >= len(pkt):
            raise ValueError("truncated name")
        l = pkt[pos]
        if l == 0:
            return pos + 1
        if (l & 0xC0) == 0xC0:
            return pos + 2
        pos += 1 + l
        jumps += 1
        if jumps > 128:
            raise ValueError("name loop")


def decode_name(pkt: bytes, pos: int) -> str:
    labels = []
    jumps = 0
    cur = pos
    while True:
        if cur >= len(pkt):
            raise ValueError("truncated name")
        l = pkt[cur]
        if l == 0:
            break
        if (l & 0xC0) == 0xC0:
            if cur + 1 >= len(pkt):
                raise ValueError("truncated pointer")
            cur = ((l & 0x3F) << 8) | pkt[cur + 1]
            jumps += 1
            if jumps > 128:
                raise ValueError("name loop")
            continue
        if cur + 1 + l > len(pkt):
            raise ValueError("truncated label")
        labels.append(pkt[cur + 1 : cur + 1 + l].decode("ascii", errors="replace").lower())
        cur += 1 + l
    return ".".join(labels)


txid = int(time.time_ns() & 0xFFFF)
query = (
    struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 1)
    + encode_qname(QNAME)
    + struct.pack("!HH", qtype, 1)
    + b"\x00"
    + struct.pack("!HHIH", 41, 1232, 0, 0)
)

def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"short TCP DNS read: got {len(buf)} of {n} bytes")
        buf.extend(chunk)
    return bytes(buf)


host = HOST.strip("[]")
family = socket.AF_INET6 if ":" in host else socket.AF_INET
if PROTO == "udp":
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    try:
        t0 = time.perf_counter()
        sock.sendto(query, (host, PORT))
        resp, _ = sock.recvfrom(4096)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        sock.close()
elif PROTO == "tcp":
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    try:
        t0 = time.perf_counter()
        sock.connect((host, PORT))
        sock.sendall(struct.pack("!H", len(query)) + query)
        resp_len = struct.unpack("!H", recv_exact(sock, 2))[0]
        resp = recv_exact(sock, resp_len)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        sock.close()
else:
    raise ValueError(f"unsupported protocol: {PROTO}")

rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", resp[:12])
if rid != txid:
    raise RuntimeError(f"txid mismatch: {rid} != {txid}")
rcode = flags & 0x0F
pos = 12
for _ in range(qd):
    pos = skip_name(resp, pos) + 4
ips = []
txts = []
cnames = []
ptrs = []
ttls = []
for _ in range(an):
    pos = skip_name(resp, pos)
    rrtype, rrclass, ttl, rdlen = struct.unpack("!HHIH", resp[pos : pos + 10])
    pos += 10
    rdata_start = pos
    rdata = resp[pos : pos + rdlen]
    pos += rdlen
    ttls.append(ttl)
    if rrclass == 1 and rrtype == 1 and rdlen == 4:
        ips.append(socket.inet_ntop(socket.AF_INET, rdata))
    elif rrclass == 1 and rrtype == 28 and rdlen == 16:
        ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
    elif rrclass == 1 and rrtype == 5:
        cnames.append(decode_name(resp, rdata_start))
    elif rrclass == 1 and rrtype == 12:
        ptrs.append(decode_name(resp, rdata_start))
    elif rrclass == 1 and rrtype == 16:
        idx = 0
        chunks = []
        while idx < rdlen:
            seg_len = rdata[idx]
            idx += 1
            chunks.append(rdata[idx : idx + seg_len].decode("utf-8", errors="replace"))
            idx += seg_len
        txts.append("".join(chunks))

print(json.dumps({
    "rcode": rcode,
    "answers": an,
    "ips": ips,
    "txts": txts,
    "cnames": cnames,
    "ptrs": ptrs,
    "min_ttl": min(ttls) if ttls else None,
    "latency_ms": round(elapsed_ms, 3),
}))
PY

MOCK_OVERSEAS_STATS="${WORK_DIR}/mock-overseas-stats.json"
MOCK_OVERSEAS_READY="${WORK_DIR}/mock-overseas.ready"
python3 "${WORK_DIR}/mock_overseas_dns.py" "${MOCK_OVERSEAS_PORT}" "${MOCK_OVERSEAS_STATS}" "${MOCK_OVERSEAS_READY}" overseas 0.04 >"${WORK_DIR}/mock-overseas.log" 2>&1 &
MOCK_OVERSEAS_PID="$!"
track_pid "${MOCK_OVERSEAS_PID}"
wait_file "${MOCK_OVERSEAS_PID}" "${MOCK_OVERSEAS_READY}" "mock overseas DNS"

MOCK_CN_STATS="${WORK_DIR}/mock-cn-stats.json"
MOCK_CN_READY="${WORK_DIR}/mock-cn.ready"
python3 "${WORK_DIR}/mock_overseas_dns.py" "${MOCK_CN_PORT}" "${MOCK_CN_STATS}" "${MOCK_CN_READY}" cn_fallback 0.005 >"${WORK_DIR}/mock-cn.log" 2>&1 &
MOCK_CN_PID="$!"
track_pid "${MOCK_CN_PID}"
wait_file "${MOCK_CN_PID}" "${MOCK_CN_READY}" "mock CN fallback DNS"

MOCK_CF_STATS="${WORK_DIR}/mock-cf-stats.json"
MOCK_CF_READY="${WORK_DIR}/mock-cf.ready"
python3 "${WORK_DIR}/mock_overseas_dns.py" "${MOCK_CF_PORT}" "${MOCK_CF_STATS}" "${MOCK_CF_READY}" custom_forward 0.005 >"${WORK_DIR}/mock-cf.log" 2>&1 &
MOCK_CF_PID="$!"
track_pid "${MOCK_CF_PID}"
wait_file "${MOCK_CF_PID}" "${MOCK_CF_READY}" "mock custom_forward DNS"

MOCK_ROOT_STATS="${WORK_DIR}/mock-root-stats.json"
MOCK_ROOT_READY="${WORK_DIR}/mock-root.ready"
python3 "${WORK_DIR}/mock_overseas_dns.py" "${MOCK_ROOT_PORT}" "${MOCK_ROOT_STATS}" "${MOCK_ROOT_READY}" mock_root 0.002 >"${WORK_DIR}/mock-root.log" 2>&1 &
MOCK_ROOT_PID="$!"
track_pid "${MOCK_ROOT_PID}"
wait_file "${MOCK_ROOT_PID}" "${MOCK_ROOT_READY}" "mock root DNS"

cat > "${SEED_CUSTOM_DIR}/hosts.txt" <<'EOF'
# E2E custom hosts entry
192.0.2.10 local.sodadns.test
EOF
cat > "${SEED_CUSTOM_DIR}/force_nocn.txt" <<'EOF'
# E2E forced overseas entries
domain:overseas-test.example
domain:v6only-overseas.example
domain:nx-e2e.example
domain:corp-empty-static.example
EOF
cat > "${SEED_CUSTOM_DIR}/force_cn.txt" <<'EOF'
# E2E forced CN entries
domain:cn-local-test.example
EOF
cat > "${SEED_CUSTOM_DIR}/unbound_custom.conf" <<EOF
forward-zone:
  name: "."
  forward-addr: 127.0.0.1@${MOCK_ROOT_PORT}

server:
  do-not-query-localhost: no
  local-zone: "corp-blocked.lan." static
  local-zone: "corp-public-override.example." static
  local-data: "corp-public-override.example. 120 IN A 203.0.113.5"
  local-zone: "corp-empty-static.example." static
  local-zone: "corp-trans.example." transparent
  local-data: "api.corp-trans.example. 120 IN A 203.0.113.9"
EOF

cp -a "${SEED_CUSTOM_DIR}/." "${DATA_DIR}/custom/"

unset SOCKS5 SOCKS5_FALLBACK API_USER API_PASS API_WEBUI CACHE_PERSIST DNSSEC CACHE_SIZE \
      NEG_CACHE_TTL MIN_TTL MAX_TTL LAZY_CACHE_TTL QUERY_TIMEOUT LOG_LEVEL \
      UNBOUND_THREADS UNBOUND_OUTGOING_RANGE UNBOUND_NUM_QUERIES \
      CN_FALLBACK_UPSTREAMS SERVE_EXPIRED_TTL SERVE_EXPIRED_REPLY_TTL SERVE_EXPIRED_CLIENT_TIMEOUT \
      ALLOW_CLIENTS UNBOUND_IPV6 CUSTOM_FORWARD CUSTOM_FORWARD_TTL SERVER_IP \
      AUTO_FORWARD EXPIRED_FLUSH USE_MARK_DATA CN_TRACKER RULES_TTL SHUFFLE \
      WATCH_CUSTOM GEOIP_URL GEOSITE_URL UPDATE_JITTER RULES_REQUIRE_CHECKSUM \
      PTR_LOCAL_ONLY

export DATA_DIR RUN_DIR DEFAULTS_DIR UNBOUND_BIN UNBOUND_CHECK_BIN UNBOUND_ANCHOR_BIN OXIDNS_BIN
export CNAUTO=yes
export CNFALL=no
export IPV6=no
export BLOCK_HTTPS=yes
export USE_HOSTS=yes
export UPDATE=no
export API_ENABLE=yes
export API_LISTEN="127.0.0.1:${API_PORT}"
export LISTEN_ADDR=127.0.0.1
export DNSPORT="${DNS_PORT}"
export UNBOUND_PORT="${UB_PORT}"
export OVERSEAS_UPSTREAMS="udp://127.0.0.1:${MOCK_OVERSEAS_PORT}"

step "1/24 Verifying read-only sodadns render --validate, custom file preservation, and legacy warning"
"${SODADNS_BIN}" render --validate
[[ ! -e "${DATA_DIR}/rules" ]] || die "render --validate created ${DATA_DIR}/rules"
[[ ! -e "${RUN_DIR}/oxidns.yaml" ]] || die "render --validate wrote ${RUN_DIR}/oxidns.yaml"
SERVE_EXPIRED_TTL=86400 SERVE_EXPIRED_CLIENT_TIMEOUT=0 CACHE_PERSIST=yes "${SODADNS_BIN}" render --validate
[[ ! -e "${DATA_DIR}/rules" && ! -e "${DATA_DIR}/cache" && ! -e "${RUN_DIR}/oxidns.yaml" ]] \
  || die "render --validate mutated DATA_DIR or RUN_DIR under SERVE_EXPIRED_CLIENT_TIMEOUT=0 / CACHE_PERSIST=yes"
if [[ "$(id -u)" -ne 0 ]]; then
  chmod a-w "${DATA_DIR}/custom" "${DATA_DIR}" "${RUN_DIR}"
  ro_rc=0
  SERVE_EXPIRED_TTL=86400 SERVE_EXPIRED_CLIENT_TIMEOUT=0 CACHE_PERSIST=yes "${SODADNS_BIN}" render --validate >/dev/null || ro_rc=$?
  chmod u+w "${DATA_DIR}" "${DATA_DIR}/custom" "${RUN_DIR}"
  [[ "${ro_rc}" -eq 0 ]] || die "render --validate failed on read-only DATA_DIR/RUN_DIR (rc=${ro_rc})"
fi
for f in hosts.txt force_nocn.txt force_cn.txt unbound_custom.conf; do
  cmp -s "${SEED_CUSTOM_DIR}/${f}" "${DATA_DIR}/custom/${f}" \
    || die "custom/${f} was modified by render"
done
legacy_err="$(RUN_DIR="${WORK_DIR}/legacy-run" SERVER_IP=192.0.2.5 "${SODADNS_BIN}" render 2>&1 >/dev/null)"
grep -qF "sodadns: warning:" <<< "${legacy_err}" \
  || die "expected sodadns: warning: on legacy SERVER_IP, got: ${legacy_err}"
grep -qF "SERVER_IP" <<< "${legacy_err}" \
  || die "expected SERVER_IP in legacy warning, got: ${legacy_err}"
echo "Read-only render validation, SERVE_EXPIRED_CLIENT_TIMEOUT=0 check, custom file preservation, and legacy env warning passed."

step "2/24 Verifying corrupt geoip.dat detection, ValidateAndHeal recovery, and HTTP API"
mkdir -p "${DATA_DIR}/rules"
printf 'corrupt-geoip-dat-payload-for-e2e\n' > "${DATA_DIR}/rules/geoip.dat"
python3 - "${DATA_DIR}/rules/geoip.dat" <<'PY'
import os, sys, time
future = time.time() + 60
os.utime(sys.argv[1], (future, future))
PY

if "${SODADNS_BIN}" render --validate >"${WORK_DIR}/corrupt-render.log" 2>&1; then
  die "expected sodadns render --validate to FAIL on corrupt geoip.dat"
fi
grep -qF "corrupt-geoip-dat-payload-for-e2e" "${DATA_DIR}/rules/geoip.dat" \
  || die "sodadns render --validate mutated corrupt geoip.dat"

"${SODADNS_BIN}" run >"${WORK_DIR}/sodadns.log" 2>&1 &
SODADNS_PID="$!"
track_pid "${SODADNS_PID}"
wait_readyz "${SODADNS_PID}" "${API_PORT}" "sodadns run (main)"

cmp -s "${DEFAULTS_DIR}/geoip.dat" "${DATA_DIR}/rules/geoip.dat" \
  || die "ValidateAndHeal did not restore geoip.dat from DEFAULTS_DIR"
grep -qF "healed geoip.dat from" "${WORK_DIR}/sodadns.log" \
  || die "expected heal log in sodadns.log"

health_body="$(curl -fsS --noproxy '*' "http://127.0.0.1:${API_PORT}/api/health")" \
  || die "/api/health did not return HTTP 200"
grep -qF '"status":"ok"' <<< "${health_body}" \
  || die "/api/health did not report status=ok: ${health_body}"
_warmup_q="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" local.sodadns.test A)"
metrics_body="$(curl -fsS --noproxy '*' "http://127.0.0.1:${API_PORT}/api/metrics")"
grep -qE '^# (HELP|TYPE) ' <<< "${metrics_body}" \
  || die "/api/metrics did not contain Prometheus metrics"
grep -qF "sodadns" <<< "${metrics_body}" \
  || die "/api/metrics missing sodadns metric prefix"
echo "Corrupt geoip.dat rejected by render --validate, self-healed by sodadns run, and API/metrics verified."

step "3/24 Running sodadns test --quick (LISTEN_ADDR + DNSPORT + localhost. A)"
quick_out="$("${SODADNS_BIN}" test --quick --cn-domain cn-local-test.example)"
printf '%s\n' "${quick_out}"
grep -qF "[PASS] unbound_alive" <<< "${quick_out}" || die "quick test missing [PASS] unbound_alive"
grep -qF "qname=localhost." <<< "${quick_out}" || die "quick test unbound_alive did not query localhost."
grep -qF "[PASS] dns_alive" <<< "${quick_out}" || die "quick test missing [PASS] dns_alive"

step "4/24 Verifying USE_HOSTS=yes (local.sodadns.test -> 192.0.2.10)"
hosts_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" local.sodadns.test A)"
echo "local.sodadns.test A => ${hosts_res}"
python3 - "${hosts_res}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0, f"expected NOERROR, got {res}"
assert "192.0.2.10" in res["ips"], f"expected 192.0.2.10 in {res}"
PY

step "5/24 Verifying P1-1 forced overseas TXT and A cold/warm cache hit"
txt_before="$(mock_stat_qname_qtype "${MOCK_OVERSEAS_STATS}" "overseas-test.example:TXT")"
ov_txt="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" overseas-test.example TXT)"
txt_after="$(mock_stat_qname_qtype "${MOCK_OVERSEAS_STATS}" "overseas-test.example:TXT")"
echo "overseas-test.example TXT => ${ov_txt} (mock_delta=$((txt_after - txt_before)))"
python3 - "${ov_txt}" "${txt_before}" "${txt_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
before, after = int(sys.argv[2]), int(sys.argv[3])
assert res["rcode"] == 0, f"TXT rcode != 0: {res}"
assert "v=spf1 -all" in res["txts"], f"expected v=spf1 -all in {res}"
assert after - before >= 1, f"expected mock overseas to serve TXT, delta={after - before}"
PY

ov_cold="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" overseas-test.example A)"
ov_warm="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" overseas-test.example A)"
echo "overseas-test.example cold => ${ov_cold}"
echo "overseas-test.example warm => ${ov_warm}"
python3 - "${ov_cold}" "${ov_warm}" <<'PY'
import json, sys
cold = json.loads(sys.argv[1])
warm = json.loads(sys.argv[2])
assert cold["rcode"] == 0 and "198.51.100.42" in cold["ips"], f"cold failed: {cold}"
assert warm["rcode"] == 0 and "198.51.100.42" in warm["ips"], f"warm failed: {warm}"
assert cold["latency_ms"] >= 30.0, f"expected cold query to hit 40ms mock upstream, got {cold}"
assert warm["latency_ms"] < 5.0, f"expected warm query <5ms cache hit, got {warm}"
PY

step "6/24 Verifying P1-2 unclassified split-horizon and local-domain isolation"
tot_before="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
uc_cn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" unclassified-cn.example A)"
tot_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "unclassified-cn.example A => ${uc_cn} (mock_delta=$((tot_after - tot_before)))"
python3 - "${uc_cn}" "${tot_before}" "${tot_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "223.5.5.5" in res["ips"], f"expected 223.5.5.5: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, f"unclassified CN leaked to mock overseas"
PY

tot_before="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
uc_ov="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" unclassified-overseas.example A)"
tot_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "unclassified-overseas.example A => ${uc_ov} (mock_delta=$((tot_after - tot_before)))"
python3 - "${uc_ov}" "${tot_before}" "${tot_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.99" in res["ips"], f"expected 198.51.100.99 from overseas fallback: {res}"
assert "93.184.216.34" not in res["ips"], f"non-CN Unbound IP was not dropped: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) >= 1, f"expected mock overseas fallback delta >= 1"
PY

tot_before="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
uc_nx="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" unclassified-nx.example A)"
tot_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "unclassified-nx.example A => ${uc_nx} (mock_delta=$((tot_after - tot_before)))"
python3 - "${uc_nx}" "${tot_before}" "${tot_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 3, f"expected NXDOMAIN (3): {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, f"unclassified NXDOMAIN leaked to mock overseas"
PY

tot_before="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
uc_nodata="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" unclassified-nodata.example A)"
tot_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "unclassified-nodata.example A => ${uc_nodata} (mock_delta=$((tot_after - tot_before)))"
python3 - "${uc_nodata}" "${tot_before}" "${tot_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and res["answers"] == 0, f"expected NOERROR NODATA: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, f"unclassified NODATA leaked to mock overseas"
PY

tot_before="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
loc_lan="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" corp-blocked.lan A)"
loc_home="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" printer.home.arpa A)"
loc_ptr="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" 1.1.168.192.in-addr.arpa PTR)"
loc_pub_static="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" corp-public-override.example A)"
loc_empty_static="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" corp-empty-static.example A)"
loc_pub_trans="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" api.corp-trans.example A)"
tot_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "local queries => lan=${loc_lan} home.arpa=${loc_home} ptr=${loc_ptr} pub_static=${loc_pub_static} empty_static=${loc_empty_static} pub_trans=${loc_pub_trans} (mock_delta=$((tot_after - tot_before)))"
[[ $((tot_after - tot_before)) -eq 0 ]] || die "local/private/static-override queries leaked to mock overseas"
python3 - "${loc_pub_static}" "${loc_empty_static}" "${loc_pub_trans}" <<'PY'
import json, sys
pub_static, empty_static, pub_trans = [json.loads(a) for a in sys.argv[1:]]
assert pub_static["rcode"] == 0 and "203.0.113.5" in pub_static["ips"], f"expected public-IP static override 203.0.113.5: {pub_static}"
assert empty_static["rcode"] == 3, f"expected empty static block zone NXDOMAIN despite force_nocn: {empty_static}"
assert pub_trans["rcode"] == 0 and "203.0.113.9" in pub_trans["ips"], f"expected public-IP transparent local-data 203.0.113.9: {pub_trans}"
PY

pub_ptr_before="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "8.8.8.8.in-addr.arpa")"
pub_ptr_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" 8.8.8.8.in-addr.arpa PTR)"
pub_ptr_after="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "8.8.8.8.in-addr.arpa")"
echo "8.8.8.8.in-addr.arpa PTR (PTR_LOCAL_ONLY=no default) => ${pub_ptr_res} (mock_delta=$((pub_ptr_after - pub_ptr_before)))"
python3 - "${pub_ptr_res}" "${pub_ptr_before}" "${pub_ptr_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "dns.google" in res["ptrs"], f"expected default public PTR fallback to dns.google: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) >= 1, "expected default public PTR SERVFAIL to fall back to mock overseas"
PY

step "7/24 Running full sodadns test (7 checks PASS)"
selftest_out="$("${SODADNS_BIN}" test \
  --cn-domain cn-local-test.example \
  --overseas-domain overseas-test.example \
  --nx-domain nx-e2e.example \
  --neg-max 5ms)"
printf '%s\n' "${selftest_out}"
for check_name in unbound_alive cn_resolution overseas_resolution negative_cache_fastpath ipv6_policy https_qtype_policy tcp_listener; do
  grep -qF "[PASS] ${check_name}" <<< "${selftest_out}" \
    || die "expected [PASS] ${check_name} in self-test output"
done
grep -qE '\[PASS\] ipv6_policy.*soa=ns\.sodadns\.invalid' <<< "${selftest_out}" \
  || die "expected ipv6_policy to confirm synthetic SOA ns.sodadns.invalid: ${selftest_out}"
grep -qE '\[PASS\] https_qtype_policy.*soa=ns\.sodadns\.invalid' <<< "${selftest_out}" \
  || die "expected https_qtype_policy to confirm synthetic SOA ns.sodadns.invalid: ${selftest_out}"

step "8/24 Running sodadns bench smoke and clean SIGTERM shutdown"
warm_bench_json="$("${SODADNS_BIN}" bench \
  --workload warm \
  --concurrency 16 \
  --duration 2s \
  --runs 2 \
  --json \
  --query local.sodadns.test:A \
  --query overseas-test.example:A)"
python3 - "${warm_bench_json}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
print(f"warm bench: median_qps={rep['median_qps']:.1f} p50={rep['median_p50_ns']/1e6:.3f}ms p99={rep['median_p99_ns']/1e6:.3f}ms errors={rep['total_errors']}")
assert rep["total_errors"] == 0, f"warm bench had errors: {rep}"
assert rep["median_qps"] > 0, f"warm bench median_qps <= 0: {rep}"
assert all(r["succeeded"] > 0 for r in rep["runs"]), f"warm bench had 0-success run: {rep}"
PY

nx_before="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "nx-e2e.example")"
nx_bench_json="$("${SODADNS_BIN}" bench \
  --workload nxdomain \
  --concurrency 16 \
  --duration 2s \
  --runs 2 \
  --json \
  --query nx-e2e.example:A)"
nx_after="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "nx-e2e.example")"
nx_delta=$((nx_after - nx_before))
python3 - "${nx_bench_json}" "${nx_before}" "${nx_after}" "${nx_delta}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
before, after, delta = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
total_ok = sum(r["succeeded"] for r in rep["runs"])
print(
    f"nxdomain bench: median_qps={rep['median_qps']:.1f} total_ok={total_ok} "
    f"p50={rep['median_p50_ns']/1e6:.3f}ms p99={rep['median_p99_ns']/1e6:.3f}ms "
    f"errors={rep['total_errors']} mock_nx_before={before} mock_nx_after={after} mock_nx_delta={delta}"
)
assert rep["total_errors"] == 0, f"nxdomain bench had errors: {rep}"
assert total_ok >= 100, f"expected >= 100 successful NXDOMAIN responses, got {total_ok}"
assert all(r["rcodes"].get("3", 0) > 0 for r in rep["runs"]), f"expected NXDOMAIN (rcode 3) answers: {rep}"
assert before >= 1, f"expected mock overseas DNS to have served initial cold NXDOMAIN, got {before}"
assert delta <= 3, f"negative-cache amplification detected: mock received {delta} queries during storm (> 3)"
assert after <= 3, f"expected <= 3 total mock queries for nx-e2e.example, got {after}"
PY

stop_clean_and_verify "${SODADNS_PID}" "${RUN_DIR}" "main sodadns" 1
echo "Clean SIGTERM shutdown (exit 0) and zero leftover children verified."

step "9/24 Verifying P1-4 ACL (ALLOW_CLIENTS rejects 127.0.0.1 with REFUSED while keeping localhost. A healthcheck alive)"
read -r ACL_DNS_PORT ACL_UB_PORT ACL_API_PORT < <(alloc_ports tcpudp tcpudp tcp)
ACL_DATA_DIR="${WORK_DIR}/acl-data"
ACL_RUN_DIR="${WORK_DIR}/acl-run"
mkdir -p "${ACL_DATA_DIR}/custom" "${ACL_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${ACL_DATA_DIR}/custom/"
DATA_DIR="${ACL_DATA_DIR}" \
RUN_DIR="${ACL_RUN_DIR}" \
DNSPORT="${ACL_DNS_PORT}" \
UNBOUND_PORT="${ACL_UB_PORT}" \
API_LISTEN="127.0.0.1:${ACL_API_PORT}" \
ALLOW_CLIENTS="198.51.100.0/24" \
CNAUTO=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/acl.log" 2>&1 &
ACL_PID="$!"
track_pid "${ACL_PID}"
wait_readyz "${ACL_PID}" "${ACL_API_PORT}" "sodadns ACL instance"

acl_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${ACL_DNS_PORT}" cn-local-test.example A)"
echo "ALLOW_CLIENTS=198.51.100.0/24 query from 127.0.0.1 => ${acl_res}"
python3 - "${acl_res}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 5, f"expected REFUSED (5), got {res}"
PY
acl_quick="$(DNSPORT="${ACL_DNS_PORT}" UNBOUND_PORT="${ACL_UB_PORT}" \
  "${SODADNS_BIN}" test --quick --cn-domain localhost. --timeout 2s)"
grep -qF "[PASS] dns_alive" <<< "${acl_quick}" \
  || die "expected loopback localhost. A healthcheck to pass under LAN-only ALLOW_CLIENTS: ${acl_quick}"
stop_clean_and_verify "${ACL_PID}" "${ACL_RUN_DIR}" "sodadns ACL instance" 1

step "10/24 Verifying P1-5 fallback on Unbound stall/timeout (fallback_unclassified + CNFALL=yes)"
read -r FB_DNS_PORT BLACKHOLE_PORT FB_API_PORT < <(alloc_ports tcpudp tcp tcp)
BLACKHOLE_READY="${WORK_DIR}/blackhole.ready"
python3 "${WORK_DIR}/blackhole_tcp.py" "${BLACKHOLE_PORT}" "${BLACKHOLE_READY}" >"${WORK_DIR}/blackhole.log" 2>&1 &
BLACKHOLE_PID="$!"
track_pid "${BLACKHOLE_PID}"
wait_file "${BLACKHOLE_PID}" "${BLACKHOLE_READY}" "blackhole TCP"

FB_DATA_DIR="${WORK_DIR}/fb-data"
FB_RUN_DIR="${WORK_DIR}/fb-run"
mkdir -p "${FB_DATA_DIR}/custom" "${FB_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${FB_DATA_DIR}/custom/"
DATA_DIR="${FB_DATA_DIR}" \
RUN_DIR="${FB_RUN_DIR}" \
DNSPORT="${FB_DNS_PORT}" \
UNBOUND_PORT="${BLACKHOLE_PORT}" \
API_LISTEN="127.0.0.1:${FB_API_PORT}" \
CNAUTO=yes \
CNFALL=yes \
CN_FALLBACK_UPSTREAMS="udp://127.0.0.1:${MOCK_CN_PORT}" \
QUERY_TIMEOUT="1s" \
"${SODADNS_BIN}" render --validate

DATA_DIR="${FB_DATA_DIR}" \
RUN_DIR="${FB_RUN_DIR}" \
DNSPORT="${FB_DNS_PORT}" \
UNBOUND_PORT="${BLACKHOLE_PORT}" \
API_LISTEN="127.0.0.1:${FB_API_PORT}" \
CNAUTO=yes \
CNFALL=yes \
CN_FALLBACK_UPSTREAMS="udp://127.0.0.1:${MOCK_CN_PORT}" \
QUERY_TIMEOUT="1s" \
"${SODADNS_BIN}" render

"${OXIDNS_BIN}" start -c "${FB_RUN_DIR}/oxidns.yaml" -d "${FB_RUN_DIR}" >"${WORK_DIR}/fb-oxidns.log" 2>&1 &
FB_PID="$!"
track_pid "${FB_PID}"
wait_readyz "${FB_PID}" "${FB_API_PORT}" "oxidns fallback instance"

ov_to_before="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "unclassified-timeout.example")"
fb_ov_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${FB_DNS_PORT}" unclassified-timeout.example A 5.0)"
ov_to_after="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "unclassified-timeout.example")"
echo "unclassified-timeout.example A (Unbound blackholed) => ${fb_ov_res} (mock_ov_delta=$((ov_to_after - ov_to_before)))"
python3 - "${fb_ov_res}" "${ov_to_before}" "${ov_to_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.88" in res["ips"], f"expected 198.51.100.88 from overseas fallback: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) >= 1, "expected mock overseas fallback hit"
PY

cn_fb_before="$(mock_stat_qname "${MOCK_CN_STATS}" "cn-local-test.example")"
fb_cn_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${FB_DNS_PORT}" cn-local-test.example A 5.0)"
cn_fb_after="$(mock_stat_qname "${MOCK_CN_STATS}" "cn-local-test.example")"
echo "cn-local-test.example A (Unbound blackholed) => ${fb_cn_res} (mock_cn_delta=$((cn_fb_after - cn_fb_before)))"
python3 - "${fb_cn_res}" "${cn_fb_before}" "${cn_fb_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "223.5.5.5" in res["ips"], f"expected 223.5.5.5 from CN fallback: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) >= 1, "expected mock CN fallback hit"
PY

stop_clean_and_verify "${FB_PID}" "${FB_RUN_DIR}" "oxidns fallback instance" 0
stop_pid "${BLACKHOLE_PID}"

step "11/24 Verifying P3 IPv6 modes (IPV6=cn_only and IPV6=cn_prefer_v4)"
read -r V6A_DNS_PORT V6A_UB_PORT V6A_API_PORT < <(alloc_ports tcpudp tcpudp tcp)
V6A_DATA_DIR="${WORK_DIR}/v6-cn-only-data"
V6A_RUN_DIR="${WORK_DIR}/v6-cn-only-run"
mkdir -p "${V6A_DATA_DIR}/custom" "${V6A_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${V6A_DATA_DIR}/custom/"
DATA_DIR="${V6A_DATA_DIR}" \
RUN_DIR="${V6A_RUN_DIR}" \
DNSPORT="${V6A_DNS_PORT}" \
UNBOUND_PORT="${V6A_UB_PORT}" \
API_LISTEN="127.0.0.1:${V6A_API_PORT}" \
CNAUTO=yes \
IPV6=cn_only \
PTR_LOCAL_ONLY=yes \
"${SODADNS_BIN}" run >"${WORK_DIR}/v6-cn-only.log" 2>&1 &
V6A_PID="$!"
track_pid "${V6A_PID}"
wait_readyz "${V6A_PID}" "${V6A_API_PORT}" "sodadns IPV6=cn_only"

v6a_cn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${V6A_DNS_PORT}" cn-local-test.example AAAA)"
v6a_ov="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${V6A_DNS_PORT}" overseas-test.example AAAA)"
echo "IPV6=cn_only: cn AAAA => ${v6a_cn}; overseas AAAA => ${v6a_ov}"
python3 - "${v6a_cn}" "${v6a_ov}" <<'PY'
import json, sys
cn = json.loads(sys.argv[1])
ov = json.loads(sys.argv[2])
assert cn["rcode"] == 0 and "2400:3200::1" in cn["ips"], f"expected CN AAAA 2400:3200::1: {cn}"
assert ov["rcode"] == 0 and ov["answers"] == 0, f"expected overseas AAAA suppressed (NOERROR 0 answers): {ov}"
PY

ptr_loc_before="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "8.8.8.8.in-addr.arpa")"
ptr_loc_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${V6A_DNS_PORT}" 8.8.8.8.in-addr.arpa PTR)"
ptr_loc_after="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "8.8.8.8.in-addr.arpa")"
echo "8.8.8.8.in-addr.arpa PTR (PTR_LOCAL_ONLY=yes) => ${ptr_loc_res} (mock_delta=$((ptr_loc_after - ptr_loc_before)))"
python3 - "${ptr_loc_res}" "${ptr_loc_before}" "${ptr_loc_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 2 and res["answers"] == 0, f"expected PTR_LOCAL_ONLY=yes to return local SERVFAIL without overseas fallback: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, "PTR_LOCAL_ONLY=yes leaked public PTR to mock overseas"
PY
stop_clean_and_verify "${V6A_PID}" "${V6A_RUN_DIR}" "sodadns IPV6=cn_only" 1

read -r V6B_DNS_PORT V6B_UB_PORT V6B_API_PORT < <(alloc_ports tcpudp tcpudp tcp)
V6B_DATA_DIR="${WORK_DIR}/v6-cn-prefer-v4-data"
V6B_RUN_DIR="${WORK_DIR}/v6-cn-prefer-v4-run"
mkdir -p "${V6B_DATA_DIR}/custom" "${V6B_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${V6B_DATA_DIR}/custom/"
DATA_DIR="${V6B_DATA_DIR}" \
RUN_DIR="${V6B_RUN_DIR}" \
DNSPORT="${V6B_DNS_PORT}" \
UNBOUND_PORT="${V6B_UB_PORT}" \
API_LISTEN="127.0.0.1:${V6B_API_PORT}" \
CNAUTO=yes \
IPV6=cn_prefer_v4 \
"${SODADNS_BIN}" run >"${WORK_DIR}/v6-cn-prefer-v4.log" 2>&1 &
V6B_PID="$!"
track_pid "${V6B_PID}"
wait_readyz "${V6B_PID}" "${V6B_API_PORT}" "sodadns IPV6=cn_prefer_v4"

v6b_cn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${V6B_DNS_PORT}" cn-local-test.example AAAA)"
v6b_ov="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${V6B_DNS_PORT}" overseas-test.example AAAA)"
v6b_v6only="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${V6B_DNS_PORT}" v6only-overseas.example AAAA)"
echo "IPV6=cn_prefer_v4: cn AAAA => ${v6b_cn}; overseas AAAA => ${v6b_ov}; v6only AAAA => ${v6b_v6only}"
python3 - "${v6b_cn}" "${v6b_ov}" "${v6b_v6only}" <<'PY'
import json, sys
cn = json.loads(sys.argv[1])
ov = json.loads(sys.argv[2])
v6only = json.loads(sys.argv[3])
assert cn["rcode"] == 0 and "2400:3200::1" in cn["ips"], f"expected CN AAAA 2400:3200::1: {cn}"
assert ov["rcode"] == 0 and ov["answers"] == 0, f"expected dual-stack overseas AAAA suppressed: {ov}"
assert v6only["rcode"] == 0 and "2001:db8:6::6" in v6only["ips"], f"expected IPv6-only overseas AAAA preserved: {v6only}"
PY
stop_clean_and_verify "${V6B_PID}" "${V6B_RUN_DIR}" "sodadns IPV6=cn_prefer_v4" 1

step "12/24 Verifying P1-3 DNSSEC=yes offline bad-signature SERVFAIL fail-closed and sodadns test --json"
read -r DS_DNS_PORT DS_UB_PORT DS_API_PORT DS_MOCK_PORT < <(alloc_ports tcpudp tcpudp tcp udp)
DS_MOCK_STATS="${WORK_DIR}/mock-ds-stats.json"
DS_MOCK_READY="${WORK_DIR}/mock-ds.ready"
python3 "${WORK_DIR}/mock_overseas_dns.py" "${DS_MOCK_PORT}" "${DS_MOCK_STATS}" "${DS_MOCK_READY}" dnssec_unsigned 0 >"${WORK_DIR}/mock-ds.log" 2>&1 &
DS_MOCK_PID="$!"
track_pid "${DS_MOCK_PID}"
wait_file "${DS_MOCK_PID}" "${DS_MOCK_READY}" "mock dnssec_unsigned DNS"

DS_DATA_DIR="${WORK_DIR}/dnssec-data"
DS_RUN_DIR="${WORK_DIR}/dnssec-run"
mkdir -p "${DS_DATA_DIR}/custom" "${DS_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${DS_DATA_DIR}/custom/"
cat > "${DS_DATA_DIR}/custom/unbound_custom.conf" <<EOF
server:
  do-not-query-localhost: no
  infra-cache-min-rtt: 2500
  local-zone: "cn-local-test.example." static
  local-data: "cn-local-test.example. 120 IN A 223.5.5.5"

forward-zone:
  name: "."
  forward-addr: 127.0.0.1@${DS_MOCK_PORT}
EOF
cat > "${DS_DATA_DIR}/custom/force_cn.txt" <<'EOF'
domain:cn-local-test.example
domain:cn-bogus-dnssec.example
domain:cn-slow-dnssec.example
EOF
cat > "${DS_DATA_DIR}/custom/force_nocn.txt" <<'EOF'
domain:overseas-test.example
domain:nx-e2e.example
EOF

DATA_DIR="${DS_DATA_DIR}" \
RUN_DIR="${DS_RUN_DIR}" \
DNSPORT="${DS_DNS_PORT}" \
UNBOUND_PORT="${DS_UB_PORT}" \
API_LISTEN="127.0.0.1:${DS_API_PORT}" \
DNSSEC=yes \
CNAUTO=yes \
CNFALL=yes \
CN_FALLBACK_UPSTREAMS="udp://127.0.0.1:${MOCK_CN_PORT}" \
OVERSEAS_UPSTREAMS="udp://127.0.0.1:${MOCK_OVERSEAS_PORT}" \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" render --validate

[[ ! -e "${DS_DATA_DIR}/rules/root.key" ]] || die "DNSSEC=yes render --validate must not write root.key into DATA_DIR"

DATA_DIR="${DS_DATA_DIR}" \
RUN_DIR="${DS_RUN_DIR}" \
DNSPORT="${DS_DNS_PORT}" \
UNBOUND_PORT="${DS_UB_PORT}" \
API_LISTEN="127.0.0.1:${DS_API_PORT}" \
DNSSEC=yes \
CNAUTO=yes \
CNFALL=yes \
CN_FALLBACK_UPSTREAMS="udp://127.0.0.1:${MOCK_CN_PORT}" \
OVERSEAS_UPSTREAMS="udp://127.0.0.1:${MOCK_OVERSEAS_PORT}" \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/dnssec.log" 2>&1 &
DS_PID="$!"
track_pid "${DS_PID}"
wait_readyz "${DS_PID}" "${DS_API_PORT}" "sodadns DNSSEC=yes"

[[ -s "${DS_DATA_DIR}/rules/root.key" ]] || die "DNSSEC=yes run did not materialize non-empty root.key"
grep -qF "DNSKEY" "${DS_DATA_DIR}/rules/root.key" || die "root.key does not contain DNSKEY"

DS_QUICK_OUT="$(DNSPORT="${DS_DNS_PORT}" UNBOUND_PORT="${DS_UB_PORT}" DNSSEC=yes \
  "${SODADNS_BIN}" test --quick --cn-domain cn-local-test.example)"
printf '%s\n' "${DS_QUICK_OUT}"
grep -qF "[PASS] unbound_alive" <<< "${DS_QUICK_OUT}" || die "DNSSEC quick test missing [PASS] unbound_alive"
grep -qF "[PASS] dns_alive" <<< "${DS_QUICK_OUT}" || die "DNSSEC quick test missing [PASS] dns_alive"

ds_ov_tot_before="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
ds_ov_q_before="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "dnssec-bogus.example")"
ds_cn_tot_before="$(mock_stat_total "${MOCK_CN_STATS}")"
ds_cn_q_before="$(mock_stat_qname "${MOCK_CN_STATS}" "cn-bogus-dnssec.example")"

ds_bogus_unclass="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DS_DNS_PORT}" dnssec-bogus.example A)"
ds_ov_tot_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
ds_ov_q_after="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "dnssec-bogus.example")"
echo "dnssec-bogus.example A (unclassified) => ${ds_bogus_unclass} (mock_ov_q_delta=$((ds_ov_q_after - ds_ov_q_before)) mock_ov_tot_delta=$((ds_ov_tot_after - ds_ov_tot_before)))"
python3 - "${ds_bogus_unclass}" "${ds_ov_q_before}" "${ds_ov_q_after}" "${ds_ov_tot_before}" "${ds_ov_tot_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 2 and res["answers"] == 0, f"expected SERVFAIL (2) with 0 answers: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, "dnssec-bogus.example leaked to mock overseas"
assert int(sys.argv[5]) - int(sys.argv[4]) == 0, "unclassified DNSSEC SERVFAIL triggered mock overseas fallback"
PY

ds_bogus_cn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DS_DNS_PORT}" cn-bogus-dnssec.example A)"
ds_cn_tot_after="$(mock_stat_total "${MOCK_CN_STATS}")"
ds_cn_q_after="$(mock_stat_qname "${MOCK_CN_STATS}" "cn-bogus-dnssec.example")"
echo "cn-bogus-dnssec.example A (force_cn + CNFALL=yes) => ${ds_bogus_cn} (mock_cn_q_delta=$((ds_cn_q_after - ds_cn_q_before)) mock_cn_tot_delta=$((ds_cn_tot_after - ds_cn_tot_before)))"
python3 - "${ds_bogus_cn}" "${ds_cn_q_before}" "${ds_cn_q_after}" "${ds_cn_tot_before}" "${ds_cn_tot_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 2 and res["answers"] == 0, f"expected SERVFAIL (2) with 0 answers: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, "cn-bogus-dnssec.example leaked to mock CN fallback"
assert int(sys.argv[5]) - int(sys.argv[4]) == 0, "forced-CN DNSSEC SERVFAIL triggered mock CN fallback"
PY

ds_mock_bogus="$(mock_stat_qname "${DS_MOCK_STATS}" "dnssec-bogus.example")"
ds_mock_cn_bogus="$(mock_stat_qname "${DS_MOCK_STATS}" "cn-bogus-dnssec.example")"
ds_cn_slow_before="$(mock_stat_total "${MOCK_CN_STATS}")"
ds_slow_cn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DS_DNS_PORT}" cn-slow-dnssec.example A 5.0)"
ds_cn_slow_after="$(mock_stat_total "${MOCK_CN_STATS}")"
ds_mock_cn_slow="$(mock_stat_qname "${DS_MOCK_STATS}" "cn-slow-dnssec.example")"
echo "cn-slow-dnssec.example A (1.8s > 1.5s default threshold, DNSSEC=yes + CNFALL=yes) => ${ds_slow_cn} (mock_cn_tot_delta=$((ds_cn_slow_after - ds_cn_slow_before)))"
python3 - "${ds_slow_cn}" "${ds_cn_slow_before}" "${ds_cn_slow_after}" "${ds_mock_cn_slow}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 2 and res["answers"] == 0, f"expected SERVFAIL (2) with 0 answers on slow DNSSEC validation: {res}"
assert res["latency_ms"] >= 1500.0, f"expected slow DNSSEC validation >=1500ms to exceed default fallback threshold: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, "slow DNSSEC validation raced unvalidated mock CN fallback"
assert int(sys.argv[4]) >= 1, f"expected Unbound to query cn-slow-dnssec.example at unsigned mock, got {sys.argv[4]}"
PY
ds_mock_tot="$(mock_stat_total "${DS_MOCK_STATS}")"
echo "dnssec_unsigned mock hits: total=${ds_mock_tot} dnssec-bogus=${ds_mock_bogus} cn-bogus-dnssec=${ds_mock_cn_bogus} cn-slow-dnssec=${ds_mock_cn_slow}"
python3 - "${ds_mock_tot}" "${ds_mock_bogus}" "${ds_mock_cn_bogus}" "${ds_mock_cn_slow}" <<'PY'
import sys
tot, bogus, cn_bogus, cn_slow = [int(a) for a in sys.argv[1:]]
assert tot >= 3, f"expected dnssec_unsigned mock total >= 3, got {tot}"
assert bogus >= 1, f"expected Unbound to query dnssec-bogus.example at unsigned mock, got {bogus}"
assert cn_bogus >= 1, f"expected Unbound to query cn-bogus-dnssec.example at unsigned mock, got {cn_bogus}"
assert cn_slow >= 1, f"expected Unbound to query cn-slow-dnssec.example at unsigned mock, got {cn_slow}"
PY

set +e
DS_JSON_CNAUTO="$(DNSSEC=yes CNAUTO=yes "${SODADNS_BIN}" test --json \
  --target "127.0.0.1:${DS_DNS_PORT}" \
  --unbound "127.0.0.1:${DS_UB_PORT}" \
  --cn-domain cn-local-test.example \
  --overseas-domain overseas-test.example \
  --nx-domain nx-e2e.example \
  --dnssec-bad-domain dnssec-bogus.example)"
ds_json_cnauto_rc=$?
set -e
[[ "${ds_json_cnauto_rc}" -eq 0 ]] || die "DNSSEC=yes CNAUTO=yes sodadns test --json exited ${ds_json_cnauto_rc}: ${DS_JSON_CNAUTO}"
python3 - "${DS_JSON_CNAUTO}" "127.0.0.1:${DS_DNS_PORT}" "127.0.0.1:${DS_UB_PORT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
target_addr, ub_addr = sys.argv[2], sys.argv[3]
assert rep["passed"] is True, f"expected passed=true: {rep}"
assert rep["total_count"] > 0 and rep["passed_count"] == rep["total_count"], f"expected all checks passed: {rep}"
by_name = {c["name"]: c for c in rep["checks"]}
assert by_name.get("overseas_resolution", {}).get("passed") is True, f"expected overseas_resolution pass: {rep}"
assert "soa=ns.sodadns.invalid" in by_name.get("ipv6_policy", {}).get("detail", ""), f"expected synthetic SOA on ipv6_policy: {rep}"
assert "soa=ns.sodadns.invalid" in by_name.get("https_qtype_policy", {}).get("detail", ""), f"expected synthetic SOA on https_qtype_policy: {rep}"
e2e = by_name.get("dnssec_validation", {})
ub = by_name.get("unbound_dnssec", {})
assert e2e.get("passed") is True and target_addr in e2e.get("detail", ""), f"unexpected dnssec_validation: {e2e}"
assert ub.get("passed") is True and ub_addr in ub.get("detail", ""), f"unexpected unbound_dnssec: {ub}"
PY

set +e
DS_JSON_NOCNAUTO="$(DNSSEC=yes CNAUTO=no "${SODADNS_BIN}" test --json \
  --target "127.0.0.1:${DS_DNS_PORT}" \
  --unbound "127.0.0.1:${DS_UB_PORT}" \
  --cn-domain cn-local-test.example \
  --nx-domain nx-e2e.cn-local-test.example \
  --dnssec-bad-domain dnssec-bogus.example)"
ds_json_nocnauto_rc=$?
set -e
[[ "${ds_json_nocnauto_rc}" -eq 0 ]] || die "DNSSEC=yes CNAUTO=no sodadns test --json exited ${ds_json_nocnauto_rc}: ${DS_JSON_NOCNAUTO}"
python3 - "${DS_JSON_NOCNAUTO}" "127.0.0.1:${DS_DNS_PORT}" "127.0.0.1:${DS_UB_PORT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
target_addr, ub_addr = sys.argv[2], sys.argv[3]
assert rep["passed"] is True, f"expected passed=true: {rep}"
assert rep["total_count"] > 0 and rep["passed_count"] == rep["total_count"], f"expected all checks passed: {rep}"
by_name = {c["name"]: c for c in rep["checks"]}
assert "overseas_resolution" not in by_name, f"expected overseas_resolution skipped when CNAUTO=no: {rep}"
assert "soa=ns.sodadns.invalid" in by_name.get("ipv6_policy", {}).get("detail", ""), f"expected synthetic SOA on ipv6_policy: {rep}"
assert "soa=ns.sodadns.invalid" in by_name.get("https_qtype_policy", {}).get("detail", ""), f"expected synthetic SOA on https_qtype_policy: {rep}"
e2e = by_name.get("dnssec_validation", {})
ub = by_name.get("unbound_dnssec", {})
assert e2e.get("passed") is True and target_addr in e2e.get("detail", ""), f"unexpected dnssec_validation: {e2e}"
assert ub.get("passed") is True and ub_addr in ub.get("detail", ""), f"unexpected unbound_dnssec: {ub}"
PY

stop_clean_and_verify "${DS_PID}" "${DS_RUN_DIR}" "sodadns DNSSEC=yes" 1
stop_pid "${DS_MOCK_PID}"
echo "DNSSEC=yes offline bad-signature SERVFAIL fail-closed, sodadns test --json (CNAUTO=yes/no), and clean shutdown verified."

step "13/24 Verifying CUSTOM_FORWARD, CUSTOM_FORWARD_TTL=120, AUTO_FORWARD=yes, force_forward.txt, and non-lazy FakeIP expiry"
read -r CF_DNS_PORT CF_UB_PORT CF_API_PORT < <(alloc_ports tcpudp tcpudp tcp)
CF_DATA_DIR="${WORK_DIR}/cf-data"
CF_RUN_DIR="${WORK_DIR}/cf-run"
mkdir -p "${CF_DATA_DIR}/custom" "${CF_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${CF_DATA_DIR}/custom/"
cat > "${CF_DATA_DIR}/custom/force_forward.txt" <<'EOF'
domain:fakeip-test.example
EOF

DATA_DIR="${CF_DATA_DIR}" \
RUN_DIR="${CF_RUN_DIR}" \
DNSPORT="${CF_DNS_PORT}" \
UNBOUND_PORT="${CF_UB_PORT}" \
API_LISTEN="127.0.0.1:${CF_API_PORT}" \
CNAUTO=yes \
CUSTOM_FORWARD="udp://127.0.0.1:${MOCK_CF_PORT}" \
CUSTOM_FORWARD_TTL=120 \
AUTO_FORWARD=yes \
"${SODADNS_BIN}" run >"${WORK_DIR}/cf.log" 2>&1 &
CF_PID="$!"
track_pid "${CF_PID}"
wait_readyz "${CF_PID}" "${CF_API_PORT}" "sodadns CUSTOM_FORWARD"

cf_before="$(mock_stat_qname "${MOCK_CF_STATS}" "fakeip-test.example")"
ov_before="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
cf_fakeip="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${CF_DNS_PORT}" fakeip-test.example A)"
cf_after="$(mock_stat_qname "${MOCK_CF_STATS}" "fakeip-test.example")"
ov_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "fakeip-test.example A => ${cf_fakeip} (mock_cf_delta=$((cf_after - cf_before)) mock_ov_delta=$((ov_after - ov_before)))"
python3 - "${cf_fakeip}" "${cf_before}" "${cf_after}" "${ov_before}" "${ov_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
cf_delta = int(sys.argv[3]) - int(sys.argv[2])
ov_delta = int(sys.argv[5]) - int(sys.argv[4])
assert res["rcode"] == 0 and "198.18.0.55" in res["ips"], f"expected 198.18.0.55: {res}"
assert res["min_ttl"] is not None and res["min_ttl"] >= 120, f"expected min_ttl >= 120: {res}"
assert cf_delta >= 1, f"expected mock_cf_delta >= 1, got {cf_delta}"
assert ov_delta == 0, f"expected mock_ov_delta == 0, got {ov_delta}"
PY

cf_before="$(mock_stat_total "${MOCK_CF_STATS}")"
ov_before="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "overseas-test.example")"
cf_nocn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${CF_DNS_PORT}" overseas-test.example A)"
cf_after="$(mock_stat_total "${MOCK_CF_STATS}")"
ov_after="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "overseas-test.example")"
echo "overseas-test.example A (force_nocn overrides AUTO_FORWARD) => ${cf_nocn} (mock_cf_delta=$((cf_after - cf_before)) mock_ov_delta=$((ov_after - ov_before)))"
python3 - "${cf_nocn}" "${cf_before}" "${cf_after}" "${ov_before}" "${ov_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
cf_delta = int(sys.argv[3]) - int(sys.argv[2])
ov_delta = int(sys.argv[5]) - int(sys.argv[4])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], f"expected 198.51.100.42: {res}"
assert ov_delta >= 1, f"expected mock_ov_delta >= 1, got {ov_delta}"
assert cf_delta == 0, f"expected mock_cf_delta == 0, got {cf_delta}"
PY

cf_before="$(mock_stat_qname "${MOCK_CF_STATS}" "unclassified-overseas.example")"
ov_before="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
cf_auto="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${CF_DNS_PORT}" unclassified-overseas.example A)"
cf_after="$(mock_stat_qname "${MOCK_CF_STATS}" "unclassified-overseas.example")"
ov_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "unclassified-overseas.example A (AUTO_FORWARD=yes) => ${cf_auto} (mock_cf_delta=$((cf_after - cf_before)) mock_ov_delta=$((ov_after - ov_before)))"
python3 - "${cf_auto}" "${cf_before}" "${cf_after}" "${ov_before}" "${ov_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
cf_delta = int(sys.argv[3]) - int(sys.argv[2])
ov_delta = int(sys.argv[5]) - int(sys.argv[4])
assert res["rcode"] == 0 and "198.18.0.99" in res["ips"], f"expected 198.18.0.99: {res}"
assert res["min_ttl"] is not None and res["min_ttl"] >= 120, f"expected min_ttl >= 120: {res}"
assert cf_delta >= 1, f"expected mock_cf_delta >= 1, got {cf_delta}"
assert ov_delta == 0, f"expected mock_ov_delta == 0, got {ov_delta}"
PY

stop_clean_and_verify "${CF_PID}" "${CF_RUN_DIR}" "sodadns CUSTOM_FORWARD" 1

read -r CFE_DNS_PORT CFE_UB_PORT CFE_API_PORT MOCK_CFE_PORT < <(alloc_ports tcpudp tcpudp tcp udp)
MOCK_CFE_STATS="${WORK_DIR}/mock-cfe-stats.json"
MOCK_CFE_READY="${WORK_DIR}/mock-cfe.ready"
python3 "${WORK_DIR}/mock_overseas_dns.py" "${MOCK_CFE_PORT}" "${MOCK_CFE_STATS}" "${MOCK_CFE_READY}" custom_forward 0.005 >"${WORK_DIR}/mock-cfe.log" 2>&1 &
MOCK_CFE_PID="$!"
track_pid "${MOCK_CFE_PID}"
wait_file "${MOCK_CFE_PID}" "${MOCK_CFE_READY}" "mock ephemeral custom_forward DNS"

CFE_DATA_DIR="${WORK_DIR}/cfe-data"
CFE_RUN_DIR="${WORK_DIR}/cfe-run"
mkdir -p "${CFE_DATA_DIR}/custom" "${CFE_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${CFE_DATA_DIR}/custom/"
cat > "${CFE_DATA_DIR}/custom/force_forward.txt" <<'EOF'
domain:fakeip-expire.example
EOF

DATA_DIR="${CFE_DATA_DIR}" \
RUN_DIR="${CFE_RUN_DIR}" \
DNSPORT="${CFE_DNS_PORT}" \
UNBOUND_PORT="${CFE_UB_PORT}" \
API_LISTEN="127.0.0.1:${CFE_API_PORT}" \
CNAUTO=yes \
CUSTOM_FORWARD="udp://127.0.0.1:${MOCK_CFE_PORT}" \
CUSTOM_FORWARD_TTL=0 \
LAZY_CACHE_TTL=86400 \
QUERY_TIMEOUT=1s \
"${SODADNS_BIN}" run >"${WORK_DIR}/cfe.log" 2>&1 &
CFE_PID="$!"
track_pid "${CFE_PID}"
wait_readyz "${CFE_PID}" "${CFE_API_PORT}" "sodadns CUSTOM_FORWARD non-lazy"

cfe_live="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${CFE_DNS_PORT}" fakeip-expire.example A)"
echo "fakeip-expire.example A (gateway up) => ${cfe_live}"
python3 - "${cfe_live}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.18.0.56" in res["ips"], f"expected 198.18.0.56: {res}"
assert res["min_ttl"] is not None and 1 <= res["min_ttl"] <= 2, f"expected short TTL 1..2: {res}"
PY

kill -TERM "${MOCK_CFE_PID}" 2>/dev/null || true
wait "${MOCK_CFE_PID}" 2>/dev/null || true
sleep 3

cfe_expired="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${CFE_DNS_PORT}" fakeip-expire.example A 2.5 2>/dev/null || echo '{"rcode":-1,"ips":[]}')"
echo "fakeip-expire.example A (gateway down after TTL) => ${cfe_expired}"
python3 - "${cfe_expired}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert "198.18.0.56" not in res.get("ips", []), f"stale FakeIP answer leaked past TTL: {res}"
PY

stop_clean_and_verify "${CFE_PID}" "${CFE_RUN_DIR}" "sodadns CUSTOM_FORWARD non-lazy" 1
echo "CUSTOM_FORWARD, CUSTOM_FORWARD_TTL=120, AUTO_FORWARD=yes, force_forward.txt, and non-lazy FakeIP expiry verified."

step "14/24 Verifying MIN_TTL=30 floor lifting, RULES_TTL=7, and force_ttl_rules.txt shorthand forms"
read -r TTL_DNS_PORT TTL_UB_PORT TTL_API_PORT < <(alloc_ports tcpudp tcpudp tcp)
TTL_DATA_DIR="${WORK_DIR}/ttl-data"
TTL_RUN_DIR="${WORK_DIR}/ttl-run"
mkdir -p "${TTL_DATA_DIR}/custom" "${TTL_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${TTL_DATA_DIR}/custom/"
cat >> "${TTL_DATA_DIR}/custom/force_nocn.txt" <<'EOF'
domain:short-ttl.example
EOF
cat > "${TTL_DATA_DIR}/custom/force_ttl_rules.txt" <<EOF
ddns-live.example@127.0.0.1:${MOCK_CF_PORT}
ipv6-fwd.example@2001:db8::53
static-live.example@@192.0.2.88
exact-live.example@@@192.0.2.89
k8s.*.cluster.example@@192.0.2.90
alias-live.example@@cn-local-test.example
EOF

DATA_DIR="${TTL_DATA_DIR}" \
RUN_DIR="${TTL_RUN_DIR}" \
DNSPORT="${TTL_DNS_PORT}" \
UNBOUND_PORT="${TTL_UB_PORT}" \
API_LISTEN="127.0.0.1:${TTL_API_PORT}" \
CNAUTO=yes \
RULES_TTL=7 \
MIN_TTL=30 \
WATCH_CUSTOM=yes \
API_ENABLE=yes \
"${SODADNS_BIN}" run >"${WORK_DIR}/ttl-rules.log" 2>&1 &
TTL_PID="$!"
track_pid "${TTL_PID}"
wait_readyz "${TTL_PID}" "${TTL_API_PORT}" "sodadns RULES_TTL + WATCH_CUSTOM"

ov_before_min="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "short-ttl.example")"
min_ttl_1="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" short-ttl.example A)"
ov_mid_min="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "short-ttl.example")"
min_ttl_2="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" short-ttl.example A)"
ov_after_min="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "short-ttl.example")"
echo "short-ttl.example A (MIN_TTL=30) => cold=${min_ttl_1} warm=${min_ttl_2} (hits=$((ov_mid_min - ov_before_min)), warm_delta=$((ov_after_min - ov_mid_min)))"
python3 - "${min_ttl_1}" "${min_ttl_2}" "${ov_before_min}" "${ov_mid_min}" "${ov_after_min}" <<'PY'
import json, sys
r1, r2 = json.loads(sys.argv[1]), json.loads(sys.argv[2])
cold_hits = int(sys.argv[4]) - int(sys.argv[3])
warm_hits = int(sys.argv[5]) - int(sys.argv[4])
assert r1["rcode"] == 0 and "198.51.100.77" in r1["ips"], f"short-ttl cold failed: {r1}"
assert r1["min_ttl"] is not None and 25 <= r1["min_ttl"] <= 30, f"expected MIN_TTL floor 25..30, got: {r1}"
assert r2["rcode"] == 0 and "198.51.100.77" in r2["ips"], f"short-ttl warm failed: {r2}"
assert cold_hits == 1, f"expected 1 cold upstream hit, got {cold_hits}"
assert warm_hits == 0, f"expected 0 warm upstream hits (cached after MIN_TTL lift), got {warm_hits}"
PY

ttl_ddns="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" ddns-live.example A)"
ttl_static="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" static-live.example A)"
ttl_static_sub="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" sub.static-live.example A)"
ttl_exact="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" exact-live.example A)"
ttl_exact_sub="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" sub.exact-live.example A)"
ttl_glob="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" k8s.api.cluster.example A)"
ttl_alias="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" alias-live.example A)"

echo "ddns-live.example A => ${ttl_ddns}"
echo "static-live.example A => ${ttl_static}; sub => ${ttl_static_sub}"
echo "exact-live.example A => ${ttl_exact}; sub => ${ttl_exact_sub}"
echo "k8s.api.cluster.example A => ${ttl_glob}"
echo "alias-live.example A => ${ttl_alias}"

python3 - "${ttl_ddns}" "${ttl_static}" "${ttl_static_sub}" "${ttl_exact}" "${ttl_exact_sub}" "${ttl_glob}" "${ttl_alias}" <<'PY'
import json, sys
ddns, static, static_sub, exact, exact_sub, glob_res, alias = [json.loads(a) for a in sys.argv[1:]]

assert ddns["rcode"] == 0 and "198.18.0.77" in ddns["ips"], f"ddns failed: {ddns}"
assert ddns["min_ttl"] is not None and 1 <= ddns["min_ttl"] <= 7, f"expected ddns min_ttl in 1..7: {ddns}"

assert static["rcode"] == 0 and "192.0.2.88" in static["ips"], f"static failed: {static}"
assert static["min_ttl"] is not None and 1 <= static["min_ttl"] <= 7, f"expected static min_ttl in 1..7: {static}"
assert static_sub["rcode"] == 0 and "192.0.2.88" in static_sub["ips"], f"sub.static failed: {static_sub}"
assert static_sub["min_ttl"] is not None and 1 <= static_sub["min_ttl"] <= 7, f"expected sub.static min_ttl in 1..7: {static_sub}"

assert exact["rcode"] == 0 and "192.0.2.89" in exact["ips"], f"exact failed: {exact}"
assert "192.0.2.89" not in exact_sub["ips"], f"sub.exact must not match exact-only rule: {exact_sub}"

assert glob_res["rcode"] == 0 and "192.0.2.90" in glob_res["ips"], f"glob failed: {glob_res}"

assert alias["rcode"] == 0, f"alias failed: {alias}"
assert "cn-local-test.example" in alias["cnames"], f"expected CNAME cn-local-test.example in {alias}"
assert "223.5.5.5" in alias["ips"], f"expected 223.5.5.5 in alias response: {alias}"
PY
echo "RULES_TTL=7 and all force_ttl_rules.txt shorthand forms verified."

step "15/24 Verifying WATCH_CUSTOM=yes live hot-reload (API on: provider, TTL rules, runtime-bad hosts/force_cn rejection, Unbound SIGHUP)"
ORIG_OXI_PID="$(find_pid_by_needle "start -c ${TTL_RUN_DIR}/oxidns.yaml" "oxidns (Step 15)")"
ORIG_UB_PID="$(find_pid_by_needle "-d -p -c ${TTL_RUN_DIR}/unbound.conf" "unbound (Step 15)")"
echo "Recorded child PIDs before hot-reload: oxidns=${ORIG_OXI_PID} unbound=${ORIG_UB_PID}"

pre_nocn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" hotreload-nocn.example A)"
echo "pre-edit hotreload-nocn.example A => ${pre_nocn}"
python3 - "${pre_nocn}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "223.5.5.5" in res["ips"], f"expected pre-edit CN answer 223.5.5.5: {res}"
PY

printf 'domain:hotreload-nocn.example\n' >> "${TTL_DATA_DIR}/custom/force_nocn.txt"
hot_nocn=""
hot_nocn_ok=0
for _ in $(seq 1 32); do
  hot_nocn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" hotreload-nocn.example A 1.0 2>/dev/null || true)"
  if [[ -n "${hot_nocn}" ]] && python3 - "${hot_nocn}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.66" in res["ips"]
PY
  then
    hot_nocn_ok=1
    break
  fi
  sleep 0.25
done
[[ "${hot_nocn_ok}" -eq 1 ]] || die "hot-reload of force_nocn.txt did not take effect within 8s (last=${hot_nocn})"
CUR_OXI_PID="$(find_pid_by_needle "start -c ${TTL_RUN_DIR}/oxidns.yaml" "oxidns after force_nocn")"
[[ "${CUR_OXI_PID}" == "${ORIG_OXI_PID}" ]] || die "oxidns PID changed on force_nocn reload: ${ORIG_OXI_PID} -> ${CUR_OXI_PID}"
echo "(a) force_nocn.txt hot-reloaded via provider API + cache flush: ${hot_nocn} (oxidns pid unchanged=${CUR_OXI_PID})"

printf 'hot-static.example@@192.0.2.91\n' >> "${TTL_DATA_DIR}/custom/force_ttl_rules.txt"
hot_static=""
hot_static_ok=0
for _ in $(seq 1 32); do
  hot_static="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" hot-static.example A 1.0 2>/dev/null || true)"
  if [[ -n "${hot_static}" ]] && python3 - "${hot_static}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.91" in res["ips"]
PY
  then
    hot_static_ok=1
    break
  fi
  sleep 0.25
done
[[ "${hot_static_ok}" -eq 1 ]] || die "hot-reload of force_ttl_rules.txt did not take effect within 8s (last=${hot_static})"
CUR_OXI_PID="$(find_pid_by_needle "start -c ${TTL_RUN_DIR}/oxidns.yaml" "oxidns after force_ttl_rules")"
[[ "${CUR_OXI_PID}" == "${ORIG_OXI_PID}" ]] || die "oxidns PID changed on /api/reload: ${ORIG_OXI_PID} -> ${CUR_OXI_PID}"
echo "(b) force_ttl_rules.txt hot-reloaded via /api/reload: ${hot_static} (oxidns pid unchanged=${CUR_OXI_PID})"

cp "${TTL_DATA_DIR}/custom/force_ttl_rules.txt" "${WORK_DIR}/force_ttl_rules.good"
printf 'broken-rule-without-at\n' >> "${TTL_DATA_DIR}/custom/force_ttl_rules.txt"
sleep 3
kill -0 "${TTL_PID}" 2>/dev/null || die "sodadns died after invalid force_ttl_rules.txt edit"
grep -qF "[watch] oxidns config validation failed" "${WORK_DIR}/ttl-rules.log" \
  || die "expected validation failure log after invalid force_ttl_rules.txt edit"
still_static="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" hot-static.example A)"
python3 - "${still_static}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.91" in res["ips"], f"expected previous config preserved: {res}"
PY
CUR_OXI_PID="$(find_pid_by_needle "start -c ${TTL_RUN_DIR}/oxidns.yaml" "oxidns after invalid edit")"
[[ "${CUR_OXI_PID}" == "${ORIG_OXI_PID}" ]] || die "oxidns PID changed on invalid edit: ${ORIG_OXI_PID} -> ${CUR_OXI_PID}"
echo "(c) invalid force_ttl_rules.txt rejected while keeping previous config alive: ${still_static}"
cp "${WORK_DIR}/force_ttl_rules.good" "${TTL_DATA_DIR}/custom/force_ttl_rules.txt"
sleep 2

cp "${TTL_DATA_DIR}/custom/hosts.txt" "${WORK_DIR}/hosts.good"
bad_hosts_log_before="$(grep -cF "[watch] oxidns config validation failed" "${WORK_DIR}/ttl-rules.log" || true)"
printf 'not-an-ip broken-host.lan\n' >> "${TTL_DATA_DIR}/custom/hosts.txt"
bad_hosts_logged=0
for _ in $(seq 1 24); do
  cur_count="$(grep -cF "[watch] oxidns config validation failed" "${WORK_DIR}/ttl-rules.log" || true)"
  if [[ "${cur_count}" -gt "${bad_hosts_log_before}" ]]; then
    bad_hosts_logged=1
    break
  fi
  sleep 0.25
done
[[ "${bad_hosts_logged}" -eq 1 ]] || die "watcher did not log validation failure for runtime-bad hosts.txt"
kill -0 "${TTL_PID}" 2>/dev/null || die "sodadns died after runtime-bad hosts.txt edit"
CUR_OXI_PID="$(find_pid_by_needle "start -c ${TTL_RUN_DIR}/oxidns.yaml" "oxidns after bad hosts.txt")"
[[ "${CUR_OXI_PID}" == "${ORIG_OXI_PID}" ]] || die "oxidns PID changed on bad hosts.txt: ${ORIG_OXI_PID} -> ${CUR_OXI_PID}"
still_hosts="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" local.sodadns.test A)"
python3 - "${still_hosts}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.10" in res["ips"], f"expected hosts preserved after bad hosts.txt: {res}"
PY
echo "(c2) runtime-bad hosts.txt rejected by start probe while keeping oxidns alive (pid=${CUR_OXI_PID})"
cp "${WORK_DIR}/hosts.good" "${TTL_DATA_DIR}/custom/hosts.txt"
sleep 2

cp "${TTL_DATA_DIR}/custom/force_cn.txt" "${WORK_DIR}/force_cn.good"
printf 'regexp:([\n' >> "${TTL_DATA_DIR}/custom/force_cn.txt"
sleep 3
kill -0 "${TTL_PID}" 2>/dev/null || die "sodadns died after runtime-bad force_cn.txt edit"
grep -qF "[watch] force_cn.txt validation failed" "${WORK_DIR}/ttl-rules.log" \
  || die "expected validation failure log after bad force_cn.txt edit"
CUR_OXI_PID="$(find_pid_by_needle "start -c ${TTL_RUN_DIR}/oxidns.yaml" "oxidns after bad force_cn.txt")"
[[ "${CUR_OXI_PID}" == "${ORIG_OXI_PID}" ]] || die "oxidns PID changed on bad force_cn.txt: ${ORIG_OXI_PID} -> ${CUR_OXI_PID}"
echo "(c3) runtime-bad force_cn.txt rejected by start probe while keeping oxidns alive (pid=${CUR_OXI_PID})"
cp "${WORK_DIR}/force_cn.good" "${TTL_DATA_DIR}/custom/force_cn.txt"
sleep 2

cat >> "${TTL_DATA_DIR}/custom/unbound_custom.conf" <<'EOF'
  local-zone: "hot-unbound.example." static
  local-data: "hot-unbound.example. 60 IN A 223.5.5.5"
EOF
ub_reloaded=0
for _ in $(seq 1 24); do
  if grep -qF "[watch] reloaded unbound_custom.conf via SIGHUP" "${WORK_DIR}/ttl-rules.log"; then
    ub_reloaded=1
    break
  fi
  sleep 0.25
done
[[ "${ub_reloaded}" -eq 1 ]] || die "watcher did not SIGHUP unbound within 6s"

hot_ub=""
hot_ub_ok=0
for _ in $(seq 1 16); do
  hot_ub="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${TTL_DNS_PORT}" hot-unbound.example A 1.0 2>/dev/null || true)"
  if [[ -n "${hot_ub}" ]] && python3 - "${hot_ub}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "223.5.5.5" in res["ips"]
PY
  then
    hot_ub_ok=1
    break
  fi
  sleep 0.25
done
[[ "${hot_ub_ok}" -eq 1 ]] || die "hot-reload of unbound_custom.conf did not serve hot-unbound.example within 8s (last=${hot_ub})"
CUR_UB_PID="$(find_pid_by_needle "-d -p -c ${TTL_RUN_DIR}/unbound.conf" "unbound after SIGHUP")"
[[ "${CUR_UB_PID}" == "${ORIG_UB_PID}" ]] || die "unbound PID changed on SIGHUP reload: ${ORIG_UB_PID} -> ${CUR_UB_PID}"
echo "(d) unbound_custom.conf hot-reloaded via SIGHUP: ${hot_ub} (unbound pid unchanged=${CUR_UB_PID})"

stop_clean_and_verify "${TTL_PID}" "${TTL_RUN_DIR}" "sodadns RULES_TTL + WATCH_CUSTOM" 1
echo "WATCH_CUSTOM=yes (API on) live hot-reload and clean shutdown verified."

step "16/24 Verifying WATCH_CUSTOM=yes under default API_ENABLE=no (touch noop, bad-edit rejection, clean restart)"
read -r NOAPI_DNS_PORT NOAPI_UB_PORT < <(alloc_ports tcpudp tcpudp)
NOAPI_DATA_DIR="${WORK_DIR}/noapi-data"
NOAPI_RUN_DIR="${WORK_DIR}/noapi-run"
mkdir -p "${NOAPI_DATA_DIR}/custom" "${NOAPI_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${NOAPI_DATA_DIR}/custom/"

DATA_DIR="${NOAPI_DATA_DIR}" \
RUN_DIR="${NOAPI_RUN_DIR}" \
DNSPORT="${NOAPI_DNS_PORT}" \
UNBOUND_PORT="${NOAPI_UB_PORT}" \
CNAUTO=yes \
RULES_TTL=7 \
WATCH_CUSTOM=yes \
API_ENABLE=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/noapi.log" 2>&1 &
NOAPI_PID="$!"
track_pid "${NOAPI_PID}"

noapi_ready=0
for _ in $(seq 1 40); do
  kill -0 "${NOAPI_PID}" 2>/dev/null || die "sodadns (API_ENABLE=no) exited prematurely"
  noapi_q="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${NOAPI_DNS_PORT}" local.sodadns.test A 1.0 2>/dev/null || true)"
  if [[ -n "${noapi_q}" ]] && python3 - "${noapi_q}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.10" in res["ips"]
PY
  then
    noapi_ready=1
    break
  fi
  sleep 0.25
done
[[ "${noapi_ready}" -eq 1 ]] || die "sodadns (API_ENABLE=no) did not answer local.sodadns.test within 10s"

NOAPI_OXI_PID="$(find_pid_by_needle "start -c ${NOAPI_RUN_DIR}/oxidns.yaml" "oxidns (Step 16)")"
NOAPI_UB_PID="$(find_pid_by_needle "-d -p -c ${NOAPI_RUN_DIR}/unbound.conf" "unbound (Step 16)")"
echo "Recorded API-off child PIDs: oxidns=${NOAPI_OXI_PID} unbound=${NOAPI_UB_PID}"

touch "${NOAPI_DATA_DIR}/custom/hosts.txt"
sleep 3
CUR_OXI_PID="$(find_pid_by_needle "start -c ${NOAPI_RUN_DIR}/oxidns.yaml" "oxidns after touch (Step 16)")"
[[ "${CUR_OXI_PID}" == "${NOAPI_OXI_PID}" ]] || die "touch triggered unexpected oxidns restart under API_ENABLE=no: ${NOAPI_OXI_PID} -> ${CUR_OXI_PID}"
echo "(a) touch on hosts.txt caused zero restarts (oxidns pid unchanged=${CUR_OXI_PID})"

cp "${NOAPI_DATA_DIR}/custom/hosts.txt" "${WORK_DIR}/noapi-hosts.good"
cp "${NOAPI_DATA_DIR}/custom/force_cn.txt" "${WORK_DIR}/noapi-force_cn.good"
printf 'not-an-ip bad.lan\n' >> "${NOAPI_DATA_DIR}/custom/hosts.txt"
printf 'regexp:([\n' >> "${NOAPI_DATA_DIR}/custom/force_cn.txt"
noapi_bad_logged=0
for _ in $(seq 1 24); do
  if grep -qF "[watch] oxidns config validation failed" "${WORK_DIR}/noapi.log"; then
    noapi_bad_logged=1
    break
  fi
  sleep 0.25
done
[[ "${noapi_bad_logged}" -eq 1 ]] || die "API_ENABLE=no watcher did not log validation failure for bad hosts/force_cn"
kill -0 "${NOAPI_PID}" 2>/dev/null || die "sodadns (API_ENABLE=no) died after bad hosts.txt/force_cn.txt"
CUR_OXI_PID="$(find_pid_by_needle "start -c ${NOAPI_RUN_DIR}/oxidns.yaml" "oxidns after bad edit (Step 16)")"
[[ "${CUR_OXI_PID}" == "${NOAPI_OXI_PID}" ]] || die "bad edit restarted oxidns under API_ENABLE=no: ${NOAPI_OXI_PID} -> ${CUR_OXI_PID}"
noapi_still="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${NOAPI_DNS_PORT}" local.sodadns.test A)"
python3 - "${noapi_still}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.10" in res["ips"], f"expected active hosts preserved: {res}"
PY
echo "(b) runtime-bad hosts.txt + force_cn.txt rejected before restart under API_ENABLE=no (oxidns pid unchanged=${CUR_OXI_PID})"
cp "${WORK_DIR}/noapi-hosts.good" "${NOAPI_DATA_DIR}/custom/hosts.txt"
cp "${WORK_DIR}/noapi-force_cn.good" "${NOAPI_DATA_DIR}/custom/force_cn.txt"
sleep 2

printf 'noapi-static.example@@192.0.2.92\n' >> "${NOAPI_DATA_DIR}/custom/force_ttl_rules.txt"
noapi_ok=0
noapi_res=""
for _ in $(seq 1 40); do
  noapi_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${NOAPI_DNS_PORT}" noapi-static.example A 1.0 2>/dev/null || true)"
  if [[ -n "${noapi_res}" ]] && python3 - "${noapi_res}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.92" in res["ips"]
PY
  then
    noapi_ok=1
    break
  fi
  sleep 0.25
done
[[ "${noapi_ok}" -eq 1 ]] || die "valid force_ttl_rules.txt edit did not take effect under API_ENABLE=no (last=${noapi_res})"
NEW_OXI_PID="$(find_pid_by_needle "start -c ${NOAPI_RUN_DIR}/oxidns.yaml" "oxidns after valid edit (Step 16)")"
CUR_UB_PID="$(find_pid_by_needle "-d -p -c ${NOAPI_RUN_DIR}/unbound.conf" "unbound after valid edit (Step 16)")"
[[ "${NEW_OXI_PID}" != "${NOAPI_OXI_PID}" ]] || die "expected oxidns clean restart under API_ENABLE=no"
[[ "${CUR_UB_PID}" == "${NOAPI_UB_PID}" ]] || die "unbound PID changed unexpectedly during oxidns restart: ${NOAPI_UB_PID} -> ${CUR_UB_PID}"
echo "(c) valid force_ttl_rules.txt restarted oxidns cleanly (${NOAPI_OXI_PID} -> ${NEW_OXI_PID}, unbound unchanged=${CUR_UB_PID}): ${noapi_res}"

stop_clean_and_verify "${NOAPI_PID}" "${NOAPI_RUN_DIR}" "sodadns API_ENABLE=no WATCH_CUSTOM" 1
echo "WATCH_CUSTOM=yes under default API_ENABLE=no verified."

step "17/24 Verifying RR-P1-1 LKG reboot recovery, live render --validate non-clobber, private-IP & pure-blocking local-zone, and CGNAT reverse isolation"
read -r LKG_DNS_PORT LKG_UB_PORT < <(alloc_ports tcpudp tcpudp)
LKG_DATA_DIR="${WORK_DIR}/lkg-data"
LKG_RUN_DIR="${WORK_DIR}/lkg-run"
mkdir -p "${LKG_DATA_DIR}/custom" "${LKG_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${LKG_DATA_DIR}/custom/"
printf 'domain:blocked-local.example\n' >> "${LKG_DATA_DIR}/custom/force_nocn.txt"
cat >> "${LKG_DATA_DIR}/custom/unbound_custom.conf" <<'EOF'
  local-zone: "corp-priv.example." static
  local-data: "nas.corp-priv.example. 60 IN A 192.168.1.50"
  local-zone: "blocked-local.example." always_nxdomain
EOF

DATA_DIR="${LKG_DATA_DIR}" \
RUN_DIR="${LKG_RUN_DIR}" \
DNSPORT="${LKG_DNS_PORT}" \
UNBOUND_PORT="${LKG_UB_PORT}" \
CNAUTO=yes \
USE_HOSTS=yes \
WATCH_CUSTOM=yes \
API_ENABLE=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/lkg1.log" 2>&1 &
LKG_PID="$!"
track_pid "${LKG_PID}"

lkg_ready=0
for _ in $(seq 1 40); do
  kill -0 "${LKG_PID}" 2>/dev/null || die "sodadns (Stage 17 boot 1) exited prematurely"
  q="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${LKG_DNS_PORT}" nas.corp-priv.example A 1.0 2>/dev/null || true)"
  if [[ -n "${q}" ]] && python3 - "${q}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.168.1.50" in res["ips"]
PY
  then
    lkg_ready=1
    break
  fi
  sleep 0.25
done
[[ "${lkg_ready}" -eq 1 ]] || die "Stage 17 boot 1 did not serve nas.corp-priv.example -> 192.168.1.50"

ov_before_priv="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
priv_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${LKG_DNS_PORT}" nas.corp-priv.example A)"
ov_after_priv="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
python3 - "${priv_res}" "${ov_before_priv}" "${ov_after_priv}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.168.1.50" in res["ips"], f"expected 192.168.1.50: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, "private-IP unbound_custom.conf record leaked to overseas mock"
PY
echo "(a) unbound_custom.conf private-IP domain stayed local with 0 overseas queries: ${priv_res}"

ov_before_block="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
block_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${LKG_DNS_PORT}" sub.blocked-local.example A)"
ov_after_block="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
python3 - "${block_res}" "${ov_before_block}" "${ov_after_block}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 3, f"expected NXDOMAIN for pure-blocking local-zone: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, "pure-blocking local-zone leaked to overseas mock despite force_nocn"
PY
echo "(a2) pure-blocking local-zone stayed local ahead of force_nocn with 0 overseas queries: ${block_res}"

ov_before_cgnat="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
cgnat_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${LKG_DNS_PORT}" 1.0.64.100.in-addr.arpa PTR)"
ov_after_cgnat="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
python3 - "${cgnat_res}" "${ov_before_cgnat}" "${ov_after_cgnat}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 3, f"expected local NXDOMAIN for CGNAT PTR: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, "CGNAT reverse PTR leaked to overseas mock"
PY
echo "(a3) CGNAT reverse zone PTR stayed local with 0 overseas queries: ${cgnat_res}"

printf 'not-an-ip clobber-test.lan\n' >> "${LKG_DATA_DIR}/custom/hosts.txt"
lkg_bad_logged=0
for _ in $(seq 1 24); do
  if grep -qF "[watch] oxidns config validation failed" "${WORK_DIR}/lkg1.log"; then
    lkg_bad_logged=1
    break
  fi
  sleep 0.25
done
[[ "${lkg_bad_logged}" -eq 1 ]] || die "Stage 17 watcher did not log bad hosts.txt validation failure"

if DATA_DIR="${LKG_DATA_DIR}" RUN_DIR="${LKG_RUN_DIR}" DNSPORT="${LKG_DNS_PORT}" UNBOUND_PORT="${LKG_UB_PORT}" \
   CNAUTO=yes USE_HOSTS=yes API_ENABLE=no "${SODADNS_BIN}" render >"${WORK_DIR}/lkg-render-plain.log" 2>&1; then
  die "expected plain sodadns render to refuse overwriting live RunDir"
fi
if grep -qF "not-an-ip" "${LKG_RUN_DIR}/custom/hosts.txt"; then
  die "plain sodadns render clobbered RunDir/custom/hosts.txt!"
fi
if DATA_DIR="${LKG_DATA_DIR}" RUN_DIR="${LKG_RUN_DIR}" DNSPORT="${LKG_DNS_PORT}" UNBOUND_PORT="${LKG_UB_PORT}" \
   CNAUTO=yes USE_HOSTS=yes API_ENABLE=no "${SODADNS_BIN}" render --validate >"${WORK_DIR}/lkg-render.log" 2>&1; then
  die "expected render --validate to fail on bad hosts.txt"
fi
if grep -qF "not-an-ip" "${LKG_RUN_DIR}/custom/hosts.txt"; then
  die "live render --validate clobbered RunDir/custom/hosts.txt!"
fi
cat >> "${LKG_DATA_DIR}/custom/unbound_custom.conf" <<'EOF'
  local-zone: "after-render.example." static
  local-data: "after-render.example. 60 IN A 223.5.5.5"
EOF
ub_ok=0
for _ in $(seq 1 32); do
  if grep -qF "[watch] reloaded unbound_custom.conf via SIGHUP" "${WORK_DIR}/lkg1.log"; then
    ub_ok=1
    break
  fi
  sleep 0.25
done
[[ "${ub_ok}" -eq 1 ]] || die "valid unbound_custom.conf edit failed after live render --validate"
kill -0 "${LKG_PID}" 2>/dev/null || die "sodadns died after live render --validate + valid unbound edit"
echo "(b) live render --validate rejected bad hosts.txt without clobbering RunDir/custom and subsequent unbound edit survived"

stop_clean_and_verify "${LKG_PID}" "${LKG_RUN_DIR}" "sodadns Stage 17 boot 1" 1
rm -rf "${LKG_RUN_DIR}"
mkdir -p "${LKG_RUN_DIR}"

DATA_DIR="${LKG_DATA_DIR}" \
RUN_DIR="${LKG_RUN_DIR}" \
DNSPORT="${LKG_DNS_PORT}" \
UNBOUND_PORT="${LKG_UB_PORT}" \
CNAUTO=yes \
USE_HOSTS=yes \
WATCH_CUSTOM=yes \
API_ENABLE=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/lkg2.log" 2>&1 &
LKG2_PID="$!"
track_pid "${LKG2_PID}"

lkg2_ready=0
for _ in $(seq 1 40); do
  kill -0 "${LKG2_PID}" 2>/dev/null || die "sodadns Stage 17 reboot crashed instead of booting from LKG"
  q="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${LKG_DNS_PORT}" local.sodadns.test A 1.0 2>/dev/null || true)"
  if [[ -n "${q}" ]] && python3 - "${q}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.10" in res["ips"]
PY
  then
    lkg2_ready=1
    break
  fi
  sleep 0.25
done
[[ "${lkg2_ready}" -eq 1 ]] || die "Stage 17 reboot did not serve local.sodadns.test from LKG snapshot"
grep -qF "falling back to persisted last-known-good snapshot" "${WORK_DIR}/lkg2.log" \
  || die "expected LKG fallback warning in lkg2.log"
priv_after_reboot="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${LKG_DNS_PORT}" nas.corp-priv.example A)"
python3 - "${priv_after_reboot}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.168.1.50" in res["ips"], f"expected LKG private record after reboot: {res}"
PY
stop_clean_and_verify "${LKG2_PID}" "${LKG_RUN_DIR}" "sodadns Stage 17 reboot LKG" 1
echo "(c) reboot with broken /data/custom/hosts.txt booted cleanly from persisted LKG snapshot and served DNS."

step "18/24 Verifying PR-2 GEOIP_URL/GEOSITE_URL mirror update, corrupt rejection, provider reload, and cache flush"
read -r RU_DNS_PORT RU_UB_PORT RU_API_PORT RU_HTTP_PORT < <(alloc_ports tcpudp tcpudp tcp tcp)
RU_DATA_DIR="${WORK_DIR}/ru-data"
RU_RUN_DIR="${WORK_DIR}/ru-run"
RU_MIRROR_DIR="${WORK_DIR}/ru-mirror"
mkdir -p "${RU_DATA_DIR}/custom" "${RU_RUN_DIR}" "${RU_MIRROR_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${RU_DATA_DIR}/custom/"

cat > "${WORK_DIR}/rule_mirror_http.py" <<'PY'
import functools
import http.server
import signal
import sys

PORT = int(sys.argv[1])
ROOT_DIR = sys.argv[2]
READY_FILE = sys.argv[3]
running = True


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def _stop(_sig, _frame):
    global running
    running = False


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

handler = functools.partial(QuietHandler, directory=ROOT_DIR)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), handler)
srv.timeout = 0.2
with open(READY_FILE, "w", encoding="utf-8") as fh:
    fh.write("ready\n")

while running:
    srv.handle_request()
srv.server_close()
PY

RU_HTTP_READY="${WORK_DIR}/ru-http.ready"
python3 "${WORK_DIR}/rule_mirror_http.py" "${RU_HTTP_PORT}" "${RU_MIRROR_DIR}" "${RU_HTTP_READY}" >"${WORK_DIR}/ru-http.log" 2>&1 &
RU_HTTP_PID="$!"
track_pid "${RU_HTTP_PID}"
wait_file "${RU_HTTP_PID}" "${RU_HTTP_READY}" "mock rule mirror HTTP server"

DATA_DIR="${RU_DATA_DIR}" \
RUN_DIR="${RU_RUN_DIR}" \
DNSPORT="${RU_DNS_PORT}" \
UNBOUND_PORT="${RU_UB_PORT}" \
API_LISTEN="127.0.0.1:${RU_API_PORT}" \
CNAUTO=yes \
API_ENABLE=yes \
UPDATE=weekly \
GEOIP_URL="http://127.0.0.1:${RU_HTTP_PORT}/geoip.dat" \
GEOSITE_URL="http://127.0.0.1:${RU_HTTP_PORT}/geosite.dat" \
"${SODADNS_BIN}" run >"${WORK_DIR}/ru.log" 2>&1 &
RU_PID="$!"
track_pid "${RU_PID}"
wait_readyz "${RU_PID}" "${RU_API_PORT}" "sodadns Stage 18 rule updater"

RU_OXI_PID="$(find_pid_by_needle "start -c ${RU_RUN_DIR}/oxidns.yaml" "oxidns (Stage 18)")"
RU_GEOIP_ORIG_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${RU_DATA_DIR}/rules/geoip.dat")"
RU_GEOSITE_ORIG_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${RU_DATA_DIR}/rules/geosite.dat")"

ov_before_ru="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "rule-update-e2e.example")"
ru_pre="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${RU_DNS_PORT}" rule-update-e2e.example A)"
ov_after_ru="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "rule-update-e2e.example")"
echo "(a) pre-update rule-update-e2e.example A => ${ru_pre} (mock_ov_delta=$((ov_after_ru - ov_before_ru)))"
python3 - "${ru_pre}" "${ov_before_ru}" "${ov_after_ru}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], f"expected overseas 198.51.100.42 before update: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) >= 1, "expected overseas upstream hit before update"
PY

cp "${RULES_SOURCE}/geoip.dat" "${RU_MIRROR_DIR}/geoip.dat"
printf '%s  geoip.dat\n' "$(python3 -c 'print("0" * 64)')" > "${RU_MIRROR_DIR}/geoip.dat.sha256sum"
printf 'not-a-valid-protobuf-geosite-payload\n' > "${RU_MIRROR_DIR}/geosite.dat"
rm -f "${RU_MIRROR_DIR}/geosite.dat.sha256sum"

kill -USR1 "${RU_PID}"
ru_bad_logged=0
for _ in $(seq 1 40); do
  kill -0 "${RU_PID}" 2>/dev/null || die "sodadns (Stage 18) exited after corrupt mirror update"
  if grep -qF "sha256 mismatch" "${WORK_DIR}/ru.log" && grep -qF "export-dat geosite.dat" "${WORK_DIR}/ru.log"; then
    ru_bad_logged=1
    break
  fi
  sleep 0.25
done
[[ "${ru_bad_logged}" -eq 1 ]] || die "expected [rules] sha256 mismatch and export-dat rejection logs in ru.log"
verify_sha256 "${RU_DATA_DIR}/rules/geoip.dat" "${RU_GEOIP_ORIG_SHA}"
verify_sha256 "${RU_DATA_DIR}/rules/geosite.dat" "${RU_GEOSITE_ORIG_SHA}"
ru_still="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${RU_DNS_PORT}" rule-update-e2e.example A)"
python3 - "${ru_still}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], f"expected cached overseas answer after rejected update: {res}"
PY
CUR_RU_OXI_PID="$(find_pid_by_needle "start -c ${RU_RUN_DIR}/oxidns.yaml" "oxidns after bad rule update")"
[[ "${CUR_RU_OXI_PID}" == "${RU_OXI_PID}" ]] || die "oxidns PID changed on rejected rule update: ${RU_OXI_PID} -> ${CUR_RU_OXI_PID}"
echo "(b) corrupt geosite.dat and mismatched geoip.dat.sha256sum rejected with existing rules intact (oxidns pid=${CUR_RU_OXI_PID})"

python3 - "${RULES_SOURCE}/geoip.dat" "${RULES_SOURCE}/geosite.dat" "${RU_MIRROR_DIR}" <<'PY'
import hashlib
import os
import sys

geoip_src, geosite_src, out_dir = sys.argv[1], sys.argv[2], sys.argv[3]


def encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def decode_varint(buf: bytes, pos: int):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def skip_field(buf: bytes, pos: int, wire_type: int) -> int:
    if wire_type == 0:
        _, pos = decode_varint(buf, pos)
        return pos
    if wire_type == 1:
        return pos + 8
    if wire_type == 2:
        length, pos = decode_varint(buf, pos)
        return pos + length
    if wire_type == 5:
        return pos + 4
    raise ValueError(f"unsupported wire type {wire_type}")


def read_country_code(entry: bytes) -> str:
    pos = 0
    end = len(entry)
    while pos < end:
        tag, pos = decode_varint(entry, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 2:
            length, pos = decode_varint(entry, pos)
            val = entry[pos : pos + length]
            pos += length
            if field_num == 1:
                return val.decode("utf-8", errors="ignore")
        else:
            pos = skip_field(entry, pos, wire_type)
    return ""


def patch_cn_entry(src_path: str, dst_path: str, extra_field: bytes) -> str:
    raw = open(src_path, "rb").read()
    pos = 0
    end = len(raw)
    chunks = []
    patched = False
    while pos < end:
        start = pos
        tag, pos = decode_varint(raw, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 1 and wire_type == 2:
            length, pos = decode_varint(raw, pos)
            entry = raw[pos : pos + length]
            pos += length
            if read_country_code(entry).lower() == "cn":
                new_entry = entry + extra_field
                chunks.append(b"\x0a" + encode_varint(len(new_entry)) + new_entry)
                patched = True
            else:
                chunks.append(raw[start:pos])
        else:
            pos = skip_field(raw, pos, wire_type)
            chunks.append(raw[start:pos])
    if not patched:
        raise RuntimeError(f"CN entry not found in {src_path}")
    data = b"".join(chunks)
    tmp = dst_path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, dst_path)
    digest = hashlib.sha256(data).hexdigest()
    sum_path = dst_path + ".sha256sum"
    sum_tmp = sum_path + ".tmp"
    with open(sum_tmp, "w", encoding="utf-8") as fh:
        fh.write(f"{digest}  {os.path.basename(dst_path)}\n")
    os.replace(sum_tmp, sum_path)
    return digest


cidr_msg = b"\x0a\x04" + bytes([203, 0, 113, 250]) + b"\x10" + encode_varint(32)
geoip_extra = b"\x12" + encode_varint(len(cidr_msg)) + cidr_msg
patch_cn_entry(geoip_src, os.path.join(out_dir, "geoip.dat"), geoip_extra)

dom = b"rule-update-e2e.example"
domain_msg = b"\x08\x03\x12" + encode_varint(len(dom)) + dom
geosite_extra = b"\x12" + encode_varint(len(domain_msg)) + domain_msg
patch_cn_entry(geosite_src, os.path.join(out_dir, "geosite.dat"), geosite_extra)
PY

RU_GEOIP_NEW_SHA="$(awk '{print $1}' "${RU_MIRROR_DIR}/geoip.dat.sha256sum")"
RU_GEOSITE_NEW_SHA="$(awk '{print $1}' "${RU_MIRROR_DIR}/geosite.dat.sha256sum")"

kill -USR1 "${RU_PID}"
ru_reloaded=0
for _ in $(seq 1 60); do
  kill -0 "${RU_PID}" 2>/dev/null || die "sodadns (Stage 18) exited during valid mirror update"
  if grep -qF "[rules] reloaded providers (geoip_cn, geosite_cn, geosite_nocn) and flushed caches (cache_main)" "${WORK_DIR}/ru.log"; then
    ru_reloaded=1
    break
  fi
  sleep 0.25
done
[[ "${ru_reloaded}" -eq 1 ]] || die "expected [rules] provider reload + cache flush log within 15s"

verify_sha256 "${RU_DATA_DIR}/rules/geoip.dat" "${RU_GEOIP_NEW_SHA}"
verify_sha256 "${RU_DATA_DIR}/rules/geosite.dat" "${RU_GEOSITE_NEW_SHA}"
CUR_RU_OXI_PID="$(find_pid_by_needle "start -c ${RU_RUN_DIR}/oxidns.yaml" "oxidns after valid rule update")"
[[ "${CUR_RU_OXI_PID}" == "${RU_OXI_PID}" ]] || die "oxidns PID changed on API-enabled rule update: ${RU_OXI_PID} -> ${CUR_RU_OXI_PID}"

ov_before_post="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
ru_post="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${RU_DNS_PORT}" rule-update-e2e.example A)"
ov_after_post="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "(c) post-update rule-update-e2e.example A => ${ru_post} (mock_ov_delta=$((ov_after_post - ov_before_post)), oxidns pid=${CUR_RU_OXI_PID})"
python3 - "${ru_post}" "${ov_before_post}" "${ov_after_post}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "93.184.216.34" in res["ips"], f"expected CN Unbound answer 93.184.216.34 after geosite reload + cache flush: {res}"
assert "198.51.100.42" not in res["ips"], f"stale cached overseas IP survived cache flush: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, "post-update geosite:cn domain leaked to mock overseas"
PY

stop_clean_and_verify "${RU_PID}" "${RU_RUN_DIR}" "sodadns Stage 18 rule updater" 1
stop_pid "${RU_HTTP_PID}"
echo "PR-2 mirror download, corrupt rejection, verified promotion, provider reload, and active cache flush verified."

step "19/24 Verifying PR-3 multi-address LISTEN_ADDR binding (127.0.0.1,::1)"
read -r ML_SECOND_IP ML_DNS_PORT < <(alloc_dual_loopback_port)
ML_UB_PORT=""
ML_API_PORT=""
for _ in $(seq 1 16); do
  read -r cand_ub cand_api < <(alloc_ports tcpudp tcp)
  if [[ "${cand_ub}" != "${ML_DNS_PORT}" && "${cand_api}" != "${ML_DNS_PORT}" ]]; then
    ML_UB_PORT="${cand_ub}"
    ML_API_PORT="${cand_api}"
    break
  fi
done
[[ -n "${ML_UB_PORT}" && -n "${ML_API_PORT}" ]] || die "failed to allocate non-colliding Stage 19 ports"
ML_DATA_DIR="${WORK_DIR}/ml-data"
ML_RUN_DIR="${WORK_DIR}/ml-run"
mkdir -p "${ML_DATA_DIR}/custom" "${ML_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${ML_DATA_DIR}/custom/"

DATA_DIR="${ML_DATA_DIR}" \
RUN_DIR="${ML_RUN_DIR}" \
DNSPORT="${ML_DNS_PORT}" \
UNBOUND_PORT="${ML_UB_PORT}" \
LISTEN_ADDR="192.0.2.10,2001:db8::10" \
"${SODADNS_BIN}" render --validate >/dev/null
echo "(a) render --validate passed for non-local multi-address LISTEN_ADDR=192.0.2.10,2001:db8::10"

if DATA_DIR="${ML_DATA_DIR}" RUN_DIR="${ML_RUN_DIR}" DNSPORT="${ML_DNS_PORT}" UNBOUND_PORT="${ML_UB_PORT}" \
   LISTEN_ADDR="0.0.0.0,127.0.0.1" "${SODADNS_BIN}" render --validate >"${WORK_DIR}/ml-bad-wildcard.log" 2>&1; then
  die "expected sodadns render --validate to fail on LISTEN_ADDR=0.0.0.0,127.0.0.1"
fi
echo "(b) wildcard mixing LISTEN_ADDR=0.0.0.0,127.0.0.1 rejected"

if [[ "${ML_SECOND_IP}" != "none" ]]; then
  ML_LISTEN_ADDR="127.0.0.1,${ML_SECOND_IP}"
else
  ML_LISTEN_ADDR="127.0.0.1"
  echo "Note: neither ::1 nor 127.0.0.2 loopback available; verifying single loopback 127.0.0.1"
fi

DATA_DIR="${ML_DATA_DIR}" \
RUN_DIR="${ML_RUN_DIR}" \
DNSPORT="${ML_DNS_PORT}" \
UNBOUND_PORT="${ML_UB_PORT}" \
API_ENABLE=yes \
API_LISTEN="127.0.0.1:${ML_API_PORT}" \
LISTEN_ADDR="${ML_LISTEN_ADDR}" \
CNAUTO=yes \
USE_HOSTS=yes \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/ml.log" 2>&1 &
ML_PID="$!"
track_pid "${ML_PID}"
wait_readyz "${ML_PID}" "${ML_API_PORT}" "sodadns Stage 19 multi-listen"

grep -qF "tag: udp_server" "${ML_RUN_DIR}/oxidns.yaml" || die "Stage 19 oxidns.yaml missing udp_server"
grep -qF "tag: tcp_server" "${ML_RUN_DIR}/oxidns.yaml" || die "Stage 19 oxidns.yaml missing tcp_server"
if [[ "${ML_SECOND_IP}" != "none" ]]; then
  grep -qF "tag: udp_server_1" "${ML_RUN_DIR}/oxidns.yaml" || die "Stage 19 oxidns.yaml missing udp_server_1"
  grep -qF "tag: tcp_server_1" "${ML_RUN_DIR}/oxidns.yaml" || die "Stage 19 oxidns.yaml missing tcp_server_1"
fi

ml_v4_udp="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${ML_DNS_PORT}" local.sodadns.test A 4.0 udp)"
ml_v4_tcp="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${ML_DNS_PORT}" local.sodadns.test A 4.0 tcp)"
ml_v4_hc="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${ML_DNS_PORT}" localhost. A 4.0 udp)"
python3 - "${ml_v4_udp}" "${ml_v4_tcp}" "${ml_v4_hc}" <<'PY'
import json, sys
udp, tcp, hc = [json.loads(a) for a in sys.argv[1:]]
assert udp["rcode"] == 0 and "192.0.2.10" in udp["ips"], f"127.0.0.1 UDP failed: {udp}"
assert tcp["rcode"] == 0 and "192.0.2.10" in tcp["ips"], f"127.0.0.1 TCP failed: {tcp}"
assert hc["rcode"] == 0 and "127.0.0.1" in hc["ips"], f"127.0.0.1 localhost. A failed: {hc}"
PY
echo "(c) 127.0.0.1:${ML_DNS_PORT} UDP+TCP+healthcheck verified: udp=${ml_v4_udp} tcp=${ml_v4_tcp}"

ml_q_v4="$("${SODADNS_BIN}" test --quick --target "127.0.0.1:${ML_DNS_PORT}" --unbound "127.0.0.1:${ML_UB_PORT}" --cn-domain localhost.)"
grep -qF "[PASS] dns_alive" <<< "${ml_q_v4}" || die "Stage 19 test --quick failed on 127.0.0.1:${ML_DNS_PORT}: ${ml_q_v4}"

if [[ "${ML_SECOND_IP}" != "none" ]]; then
  if [[ "${ML_SECOND_IP}" == *:* ]]; then
    ML_SECOND_TARGET="[${ML_SECOND_IP}]:${ML_DNS_PORT}"
  else
    ML_SECOND_TARGET="${ML_SECOND_IP}:${ML_DNS_PORT}"
  fi
  ml_s_udp="$(python3 "${WORK_DIR}/dns_query.py" "${ML_SECOND_IP}" "${ML_DNS_PORT}" local.sodadns.test A 4.0 udp)"
  ml_s_tcp="$(python3 "${WORK_DIR}/dns_query.py" "${ML_SECOND_IP}" "${ML_DNS_PORT}" local.sodadns.test A 4.0 tcp)"
  ml_s_hc="$(python3 "${WORK_DIR}/dns_query.py" "${ML_SECOND_IP}" "${ML_DNS_PORT}" localhost. A 4.0 udp)"
  python3 - "${ml_s_udp}" "${ml_s_tcp}" "${ml_s_hc}" <<'PY'
import json, sys
udp, tcp, hc = [json.loads(a) for a in sys.argv[1:]]
assert udp["rcode"] == 0 and "192.0.2.10" in udp["ips"], f"second listener UDP failed: {udp}"
assert tcp["rcode"] == 0 and "192.0.2.10" in tcp["ips"], f"second listener TCP failed: {tcp}"
assert hc["rcode"] == 0 and "127.0.0.1" in hc["ips"], f"second listener localhost. A failed: {hc}"
PY
  echo "(d) ${ML_SECOND_TARGET} UDP+TCP+healthcheck verified: udp=${ml_s_udp} tcp=${ml_s_tcp}"

  ml_q_second="$("${SODADNS_BIN}" test --quick --target "${ML_SECOND_TARGET}" --unbound "127.0.0.1:${ML_UB_PORT}" --cn-domain localhost.)"
  grep -qF "[PASS] dns_alive" <<< "${ml_q_second}" || die "Stage 19 test --quick failed on ${ML_SECOND_TARGET}: ${ml_q_second}"

  ml_q_auto_second="$(LISTEN_ADDR="${ML_SECOND_IP},127.0.0.1" DNSPORT="${ML_DNS_PORT}" UNBOUND_PORT="${ML_UB_PORT}" \
    "${SODADNS_BIN}" test --quick --cn-domain localhost.)"
  grep -qF "[PASS] dns_alive" <<< "${ml_q_auto_second}" || die "Stage 19 auto-target test --quick failed for LISTEN_ADDR=${ML_SECOND_IP},127.0.0.1: ${ml_q_auto_second}"
fi

ml_q_auto="$(LISTEN_ADDR="${ML_LISTEN_ADDR}" DNSPORT="${ML_DNS_PORT}" UNBOUND_PORT="${ML_UB_PORT}" \
  "${SODADNS_BIN}" test --quick --cn-domain localhost.)"
grep -qF "[PASS] dns_alive" <<< "${ml_q_auto}" || die "Stage 19 auto-target test --quick failed for LISTEN_ADDR=${ML_LISTEN_ADDR}: ${ml_q_auto}"
echo "(e) sodadns test --quick verified explicit targets and LISTEN_ADDR=${ML_LISTEN_ADDR} auto-selection"

stop_clean_and_verify "${ML_PID}" "${ML_RUN_DIR}" "sodadns Stage 19 multi-listen" 1
echo "PR-3 multi-address LISTEN_ADDR binding (${ML_LISTEN_ADDR}) verified."

step "20/24 Verifying PR-4 status.json, sodadns status --json, and SIGHUP reload under WATCH_CUSTOM=no"
read -r ST_DNS_PORT ST_UB_PORT ST_API_PORT < <(alloc_ports tcpudp tcpudp tcp)
ST_DATA_DIR="${WORK_DIR}/st-data"
ST_RUN_DIR="${WORK_DIR}/st-run"
mkdir -p "${ST_DATA_DIR}/custom" "${ST_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${ST_DATA_DIR}/custom/"
cp "${ST_DATA_DIR}/custom/hosts.txt" "${WORK_DIR}/st-hosts.good"

DATA_DIR="${ST_DATA_DIR}" \
RUN_DIR="${ST_RUN_DIR}" \
DNSPORT="${ST_DNS_PORT}" \
UNBOUND_PORT="${ST_UB_PORT}" \
API_ENABLE=yes \
API_LISTEN="127.0.0.1:${ST_API_PORT}" \
CNAUTO=yes \
USE_HOSTS=yes \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/st1.log" 2>&1 &
ST_PID="$!"
track_pid "${ST_PID}"
wait_readyz "${ST_PID}" "${ST_API_PORT}" "sodadns Stage 20 status+SIGHUP"

st_file_ready=0
for _ in $(seq 1 20); do
  if [[ -f "${ST_RUN_DIR}/status.json" ]]; then
    st_file_ready=1
    break
  fi
  sleep 0.2
done
[[ "${st_file_ready}" -eq 1 ]] || die "Stage 20 did not create ${ST_RUN_DIR}/status.json"

st_ok_json="$("${SODADNS_BIN}" status --json --run-dir "${ST_RUN_DIR}")"
python3 - "${st_ok_json}" "${ST_PID}" "${ST_RUN_DIR}/status.json" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
expected_pid = int(sys.argv[2])
with open(sys.argv[3], "r", encoding="utf-8") as fh:
    disk_st = json.load(fh)
assert st["healthy"] is True, f"expected healthy=true: {st}"
assert st["state"] == "healthy", f"expected state=healthy: {st}"
assert st["boot_mode"] == "normal", f"expected boot_mode=normal: {st}"
assert st["lkg_active"] is False, f"expected lkg_active=false: {st}"
assert st["watch_custom"] is False, f"expected watch_custom=false: {st}"
assert st["controller_pid"] == expected_pid, f"expected controller_pid={expected_pid}: {st}"
assert st.get("unbound_pid", 0) > 0 and st.get("oxidns_pid", 0) > 0, f"expected live child PIDs: {st}"
assert "swap_current_bytes" not in disk_st, f"status.json on disk must stay event-driven without swap_current_bytes: {disk_st}"
if "swap_current_bytes" in st:
    assert isinstance(st["swap_current_bytes"], int) and st["swap_current_bytes"] >= 0, f"invalid swap_current_bytes: {st}"
cf = st.get("custom_files", {})
for req_file in ("hosts.txt", "unbound_custom.conf", "force_ttl_rules.txt", "force_cn.txt", "force_nocn.txt"):
    assert cf.get(req_file, {}).get("state") == "ok", f"expected t=0 custom_files[{req_file}]=ok: {st}"
PY
st_ok_txt="$("${SODADNS_BIN}" status --run-dir "${ST_RUN_DIR}")"
grep -qF "state: healthy (healthy=true)" <<< "${st_ok_txt}" \
  || die "Stage 20 text status missing healthy line: ${st_ok_txt}"
echo "(a) healthy status.json and sodadns status --json verified under WATCH_CUSTOM=no"

printf 'not-an-ip broken.lan\n' >> "${ST_DATA_DIR}/custom/hosts.txt"
kill -HUP "${ST_PID}"
st_bad_ready=0
for _ in $(seq 1 40); do
  if grep -qF "[watch] oxidns config validation failed" "${WORK_DIR}/st1.log" && python3 - "${ST_RUN_DIR}/status.json" <<'PY' >/dev/null 2>&1
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    st = json.load(fh)
assert st.get("healthy") is False and st.get("custom_files", {}).get("hosts.txt", {}).get("state") == "rejected"
PY
  then
    st_bad_ready=1
    break
  fi
  sleep 0.25
done
[[ "${st_bad_ready}" -eq 1 ]] || die "Stage 20 SIGHUP did not record rejected hosts.txt in status.json"

set +e
st_bad_json="$("${SODADNS_BIN}" status --json --run-dir "${ST_RUN_DIR}")"
st_bad_rc=$?
set -e
[[ "${st_bad_rc}" -eq 1 ]] || die "expected sodadns status --json exit 1 on rejected hosts.txt, got ${st_bad_rc}"
python3 - "${st_bad_json}" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
assert st["healthy"] is False, f"expected healthy=false: {st}"
assert st["state"] == "degraded", f"expected state=degraded: {st}"
assert st["custom_files"]["hosts.txt"]["state"] == "rejected", f"expected rejected hosts.txt: {st}"
assert "custom_file_rejected:hosts.txt" in st.get("degraded_reasons", []), f"missing degraded reason: {st}"
PY
st_keep_dns="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${ST_DNS_PORT}" local.sodadns.test A)"
python3 - "${st_keep_dns}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.10" in res["ips"], f"expected active DNS preserved: {res}"
PY
echo "(b) broken hosts.txt rejected on SIGHUP: sodadns status --json exited 1 (degraded) while DNS stayed live"

cp "${WORK_DIR}/st-hosts.good" "${ST_DATA_DIR}/custom/hosts.txt"
printf '192.0.2.55 sighup-fixed.sodadns.test\n' >> "${ST_DATA_DIR}/custom/hosts.txt"
kill -HUP "${ST_PID}"
st_fix_ready=0
for _ in $(seq 1 40); do
  if python3 - "${ST_RUN_DIR}/status.json" <<'PY' >/dev/null 2>&1
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    st = json.load(fh)
assert st.get("healthy") is True and st.get("last_reload_trigger") == "sighup"
PY
  then
    st_fix_ready=1
    break
  fi
  sleep 0.25
done
[[ "${st_fix_ready}" -eq 1 ]] || die "Stage 20 SIGHUP did not recover status.json after fixing hosts.txt"

st_fix_json="$("${SODADNS_BIN}" status --json --run-dir "${ST_RUN_DIR}")"
python3 - "${st_fix_json}" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
assert st["healthy"] is True, f"expected healthy=true: {st}"
assert st["state"] == "healthy", f"expected state=healthy: {st}"
assert st["last_reload_trigger"] == "sighup", f"expected last_reload_trigger=sighup: {st}"
assert st["custom_files"]["hosts.txt"]["state"] == "ok", f"expected hosts.txt ok: {st}"
PY
st_fixed_dns="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${ST_DNS_PORT}" sighup-fixed.sodadns.test A)"
python3 - "${st_fixed_dns}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.55" in res["ips"], f"expected sighup-fixed.sodadns.test -> 192.0.2.55: {res}"
PY
echo "(c) fixed hosts.txt reloaded on SIGHUP: sodadns status --json recovered (exit 0) and DNS served 192.0.2.55"

stop_clean_and_verify "${ST_PID}" "${ST_RUN_DIR}" "sodadns Stage 20 boot 1" 1
set +e
st_dead_json="$("${SODADNS_BIN}" status --json --run-dir "${ST_RUN_DIR}")"
st_dead_rc=$?
set -e
[[ "${st_dead_rc}" -eq 1 ]] || die "expected sodadns status --json exit 1 after controller stopped, got ${st_dead_rc}"
python3 - "${st_dead_json}" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
assert st["healthy"] is False and st["state"] == "degraded", f"expected degraded dead-PID status: {st}"
assert "controller_not_running" in st.get("degraded_reasons", []), f"expected controller_not_running: {st}"
PY

printf 'not-an-ip reboot-broken.lan\n' >> "${ST_DATA_DIR}/custom/hosts.txt"
rm -rf "${ST_RUN_DIR}"
mkdir -p "${ST_RUN_DIR}"

DATA_DIR="${ST_DATA_DIR}" \
RUN_DIR="${ST_RUN_DIR}" \
DNSPORT="${ST_DNS_PORT}" \
UNBOUND_PORT="${ST_UB_PORT}" \
API_ENABLE=yes \
API_LISTEN="127.0.0.1:${ST_API_PORT}" \
CNAUTO=yes \
USE_HOSTS=yes \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/st2.log" 2>&1 &
ST2_PID="$!"
track_pid "${ST2_PID}"
wait_readyz "${ST2_PID}" "${ST_API_PORT}" "sodadns Stage 20 LKG reboot"

st2_file_ready=0
for _ in $(seq 1 20); do
  if [[ -f "${ST_RUN_DIR}/status.json" ]]; then
    st2_file_ready=1
    break
  fi
  sleep 0.2
done
[[ "${st2_file_ready}" -eq 1 ]] || die "Stage 20 LKG reboot did not create ${ST_RUN_DIR}/status.json"

set +e
st_lkg_json="$("${SODADNS_BIN}" status --json --run-dir "${ST_RUN_DIR}")"
st_lkg_rc=$?
set -e
[[ "${st_lkg_rc}" -eq 1 ]] || die "expected sodadns status --json exit 1 during LKG fallback, got ${st_lkg_rc}"
python3 - "${st_lkg_json}" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
assert st["healthy"] is False and st["state"] == "degraded", f"expected degraded LKG status: {st}"
assert st["boot_mode"] == "lkg_fallback", f"expected boot_mode=lkg_fallback: {st}"
assert st["lkg_active"] is True, f"expected lkg_active=true: {st}"
assert "lkg_fallback" in st.get("degraded_reasons", []), f"expected lkg_fallback reason: {st}"
assert "custom_file_rejected:hosts.txt" in st.get("degraded_reasons", []), f"expected t=0 rejected hosts.txt reason under LKG: {st}"
assert st.get("custom_files", {}).get("hosts.txt", {}).get("state") == "rejected", f"expected t=0 hosts.txt rejected under LKG: {st}"
assert st.get("custom_files", {}).get("unbound_custom.conf", {}).get("state") == "ok", f"expected t=0 matching custom file ok under LKG: {st}"
assert st.get("lkg_reason"), f"expected non-empty lkg_reason: {st}"
assert len(st.get("lkg_files", [])) > 0, f"expected non-empty lkg_files: {st}"
PY

cp "${WORK_DIR}/st-hosts.good" "${ST_DATA_DIR}/custom/hosts.txt"
printf '192.0.2.56 lkg-recovered.sodadns.test\n' >> "${ST_DATA_DIR}/custom/hosts.txt"
kill -HUP "${ST2_PID}"
st_lkg_fix_ready=0
for _ in $(seq 1 40); do
  if python3 - "${ST_RUN_DIR}/status.json" <<'PY' >/dev/null 2>&1
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    st = json.load(fh)
assert st.get("healthy") is True and st.get("lkg_active") is False
PY
  then
    st_lkg_fix_ready=1
    break
  fi
  sleep 0.25
done
[[ "${st_lkg_fix_ready}" -eq 1 ]] || die "Stage 20 LKG fallback did not recover to healthy after fix + SIGHUP"

st_lkg_ok_json="$("${SODADNS_BIN}" status --json --run-dir "${ST_RUN_DIR}")"
python3 - "${st_lkg_ok_json}" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
assert st["healthy"] is True and st["state"] == "healthy", f"expected recovered healthy status: {st}"
assert st["boot_mode"] == "lkg_fallback", f"expected boot_mode audit preserved as lkg_fallback: {st}"
assert st["lkg_active"] is False, f"expected lkg_active=false after recovery: {st}"
assert st["last_reload_trigger"] == "sighup", f"expected last_reload_trigger=sighup: {st}"
PY
st_lkg_dns="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${ST_DNS_PORT}" lkg-recovered.sodadns.test A)"
python3 - "${st_lkg_dns}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.56" in res["ips"], f"expected lkg-recovered.sodadns.test -> 192.0.2.56: {res}"
PY
stop_clean_and_verify "${ST2_PID}" "${ST_RUN_DIR}" "sodadns Stage 20 LKG reboot" 1
echo "(d) dead-PID detection, LKG fallback degraded status (exit 1), and SIGHUP recovery (exit 0) verified."

step "21/24 Verifying CACHE_PERSIST=yes clean shutdown dump and restart restore"
read -r CP_DNS_PORT CP_UB_PORT CP_API_PORT CP_DEAD_PORT < <(alloc_ports tcpudp tcpudp tcp udp)
CP_DATA_DIR="${WORK_DIR}/cp-data"
CP_RUN_DIR="${WORK_DIR}/cp-run"
mkdir -p "${CP_DATA_DIR}/custom" "${CP_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${CP_DATA_DIR}/custom/"

DATA_DIR="${CP_DATA_DIR}" \
RUN_DIR="${CP_RUN_DIR}" \
DNSPORT="${CP_DNS_PORT}" \
UNBOUND_PORT="${CP_UB_PORT}" \
API_ENABLE=yes \
API_LISTEN="127.0.0.1:${CP_API_PORT}" \
CACHE_PERSIST=yes \
CNAUTO=yes \
OVERSEAS_UPSTREAMS="udp://127.0.0.1:${MOCK_OVERSEAS_PORT}" \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/cp1.log" 2>&1 &
CP1_PID="$!"
track_pid "${CP1_PID}"
wait_readyz "${CP1_PID}" "${CP_API_PORT}" "sodadns Stage 21 boot 1"

cp_ov_before="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "overseas-test.example")"
cp_boot1_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${CP_DNS_PORT}" overseas-test.example A)"
cp_ov_after="$(mock_stat_qname "${MOCK_OVERSEAS_STATS}" "overseas-test.example")"
echo "(a) boot 1 overseas-test.example A => ${cp_boot1_res} (mock_ov_delta=$((cp_ov_after - cp_ov_before)))"
python3 - "${cp_boot1_res}" "${cp_ov_before}" "${cp_ov_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], f"expected 198.51.100.42 on boot 1: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) >= 1, "expected mock overseas hit on boot 1"
PY

stop_clean_and_verify "${CP1_PID}" "${CP_RUN_DIR}" "sodadns Stage 21 boot 1" 1
[[ -s "${CP_DATA_DIR}/cache/oxidns_cache.bin" ]] || die "expected non-empty ${CP_DATA_DIR}/cache/oxidns_cache.bin after clean shutdown"
echo "(b) persisted cache snapshot materialized at ${CP_DATA_DIR}/cache/oxidns_cache.bin"

DATA_DIR="${CP_DATA_DIR}" \
RUN_DIR="${CP_RUN_DIR}" \
DNSPORT="${CP_DNS_PORT}" \
UNBOUND_PORT="${CP_UB_PORT}" \
API_ENABLE=yes \
API_LISTEN="127.0.0.1:${CP_API_PORT}" \
CACHE_PERSIST=yes \
CNAUTO=yes \
OVERSEAS_UPSTREAMS="udp://127.0.0.1:${CP_DEAD_PORT}" \
QUERY_TIMEOUT=1s \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/cp2.log" 2>&1 &
CP2_PID="$!"
track_pid "${CP2_PID}"
wait_readyz "${CP2_PID}" "${CP_API_PORT}" "sodadns Stage 21 boot 2"

cp_tot_before="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
cp_boot2_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${CP_DNS_PORT}" overseas-test.example A)"
cp_tot_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "(c) boot 2 (dead upstream) overseas-test.example A => ${cp_boot2_res} (mock_ov_tot_delta=$((cp_tot_after - cp_tot_before)))"
python3 - "${cp_boot2_res}" "${cp_tot_before}" "${cp_tot_after}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], f"expected restored cache entry 198.51.100.42 on boot 2: {res}"
assert int(sys.argv[3]) - int(sys.argv[2]) == 0, "unexpected mock overseas hit during boot 2 cache restore"
PY
stop_clean_and_verify "${CP2_PID}" "${CP_RUN_DIR}" "sodadns Stage 21 boot 2" 1
echo "CACHE_PERSIST=yes shutdown dump and restart restore verified."

step "22/24 Verifying authenticated SOCKS5 active circuit breaker (dead + blackhole + reload/restart + recovery) and secret redaction"
read -r S5_DNS_PORT S5_UB_PORT S5_API_PORT S5_PROXY_PORT S5_BACKUP_PORT S5_BH_PORT S5_TCP_DNS_PORT S5_HTTP_PORT < <(alloc_ports tcpudp tcpudp tcp tcp tcp tcp tcp tcp)
S5_DATA_DIR="${WORK_DIR}/s5-data"
S5_RUN_DIR="${WORK_DIR}/s5-run"
mkdir -p "${S5_DATA_DIR}/custom" "${S5_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${S5_DATA_DIR}/custom/"
cat >> "${S5_DATA_DIR}/custom/force_nocn.txt" <<'EOF'
domain:hotreload-nocn.example
domain:short-ttl.example
EOF

S5_PRIMARY_PASS='p@ss:1,a'
S5_BACKUP_PASS='b@ck:2,b'
S5_API_USER='s5api'
S5_API_PASS='s5-api-secret'

set +e
s5_bad_out="$(DATA_DIR="${S5_DATA_DIR}" RUN_DIR="${S5_RUN_DIR}" DNSPORT="${S5_DNS_PORT}" UNBOUND_PORT="${S5_UB_PORT}" \
  SOCKS5="socks5://s5user:${S5_PRIMARY_PASS}@127.0.0.1:${S5_PROXY_PORT}" \
  OVERSEAS_UPSTREAMS="udp://127.0.0.1:${MOCK_OVERSEAS_PORT}" \
  "${SODADNS_BIN}" render --validate 2>&1)"
s5_bad_rc=$?
set -e
[[ "${s5_bad_rc}" -ne 0 ]] || die "expected SOCKS5 + udp:// OVERSEAS_UPSTREAMS to fail render --validate"
grep -qF "OVERSEAS_UPSTREAMS" <<< "${s5_bad_out}" \
  || die "expected SOCKS5 validation failure to mention OVERSEAS_UPSTREAMS, got: ${s5_bad_out}"
if grep -qF "${S5_PRIMARY_PASS}" <<< "${s5_bad_out}"; then
  die "SOCKS5 validation failure leaked primary secret: ${s5_bad_out}"
fi

set +e
s5_fb_only_out="$(DATA_DIR="${S5_DATA_DIR}" RUN_DIR="${S5_RUN_DIR}" DNSPORT="${S5_DNS_PORT}" UNBOUND_PORT="${S5_UB_PORT}" \
  SOCKS5="" \
  SOCKS5_FALLBACK="socks5://s5bak:${S5_BACKUP_PASS}@127.0.0.1:${S5_BACKUP_PORT}" \
  OVERSEAS_UPSTREAMS="tcp://127.0.0.1:${S5_TCP_DNS_PORT}" \
  "${SODADNS_BIN}" render --validate 2>&1)"
s5_fb_only_rc=$?
set -e
[[ "${s5_fb_only_rc}" -ne 0 ]] || die "expected SOCKS5_FALLBACK without SOCKS5 to fail render --validate"
grep -qF "SOCKS5_FALLBACK" <<< "${s5_fb_only_out}" \
  || die "expected failure to mention SOCKS5_FALLBACK, got: ${s5_fb_only_out}"
if grep -qF "${S5_BACKUP_PASS}" <<< "${s5_fb_only_out}"; then
  die "SOCKS5_FALLBACK validation failure leaked backup secret: ${s5_fb_only_out}"
fi
echo "(a) SOCKS5 + udp:// and orphan SOCKS5_FALLBACK rejected with redacted output"

S5_TCP_DNS_STATS="${WORK_DIR}/mock-s5-tcp-dns-stats.json"
S5_TCP_DNS_READY="${WORK_DIR}/mock-s5-tcp-dns.ready"
python3 "${WORK_DIR}/mock_overseas_dns.py" "${S5_TCP_DNS_PORT}" "${S5_TCP_DNS_STATS}" "${S5_TCP_DNS_READY}" overseas 0.005 tcp >"${WORK_DIR}/mock-s5-tcp-dns.log" 2>&1 &
S5_TCP_DNS_PID="$!"
track_pid "${S5_TCP_DNS_PID}"
wait_file "${S5_TCP_DNS_PID}" "${S5_TCP_DNS_READY}" "mock TCP overseas DNS"

S5_HTTP_READY="${WORK_DIR}/s5-http.ready"
python3 "${WORK_DIR}/rule_mirror_http.py" "${S5_HTTP_PORT}" "${RU_MIRROR_DIR}" "${S5_HTTP_READY}" >"${WORK_DIR}/s5-http.log" 2>&1 &
S5_HTTP_PID="$!"
track_pid "${S5_HTTP_PID}"
wait_file "${S5_HTTP_PID}" "${S5_HTTP_READY}" "mock Stage 22 rule mirror HTTP"

S5_BACKUP_STATS="${WORK_DIR}/mock-s5-backup-stats.json"
S5_BACKUP_READY="${WORK_DIR}/mock-s5-backup.ready"
python3 "${WORK_DIR}/mock_socks5.py" "${S5_BACKUP_PORT}" "${S5_BACKUP_STATS}" "${S5_BACKUP_READY}" s5bak "${S5_BACKUP_PASS}" normal >"${WORK_DIR}/mock-s5-backup.log" 2>&1 &
S5_BACKUP_PID="$!"
track_pid "${S5_BACKUP_PID}"
wait_file "${S5_BACKUP_PID}" "${S5_BACKUP_READY}" "mock backup SOCKS5 proxy"

S5_NOAPI_DATA_DIR="${WORK_DIR}/s5-noapi-data"
S5_NOAPI_RUN_DIR="${WORK_DIR}/s5-noapi-run"
mkdir -p "${S5_NOAPI_DATA_DIR}/custom" "${S5_NOAPI_RUN_DIR}"
cp -a "${S5_DATA_DIR}/custom/." "${S5_NOAPI_DATA_DIR}/custom/"
DATA_DIR="${S5_NOAPI_DATA_DIR}" \
RUN_DIR="${S5_NOAPI_RUN_DIR}" \
DNSPORT="${S5_DNS_PORT}" \
UNBOUND_PORT="${S5_UB_PORT}" \
API_ENABLE=no \
QUERY_TIMEOUT=2s \
SOCKS5="socks5://s5user:${S5_PRIMARY_PASS}@127.0.0.1:${S5_PROXY_PORT}" \
SOCKS5_FALLBACK="socks5://s5bak:${S5_BACKUP_PASS}@127.0.0.1:${S5_BACKUP_PORT}" \
OVERSEAS_UPSTREAMS="tcp://127.0.0.1:${S5_TCP_DNS_PORT}" \
CNAUTO=yes \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/s5-noapi.log" 2>&1 &
S5_NOAPI_PID="$!"
track_pid "${S5_NOAPI_PID}"
s5_noapi_ready=0
for _ in $(seq 1 60); do
  kill -0 "${S5_NOAPI_PID}" 2>/dev/null || die "Stage 22 API_ENABLE=no baseline exited during boot (log: $(tail -n 20 "${WORK_DIR}/s5-noapi.log"))"
  if [[ -f "${S5_NOAPI_RUN_DIR}/status.json" ]]; then
    s5_noapi_ready=1
    break
  fi
  sleep 0.25
done
[[ "${s5_noapi_ready}" -eq 1 ]] || die "Stage 22 API_ENABLE=no baseline did not write status.json within 15s (log: $(tail -n 20 "${WORK_DIR}/s5-noapi.log"))"

if grep -qF "socks5_use_backup" "${S5_NOAPI_RUN_DIR}/oxidns.yaml"; then
  die "API_ENABLE=no must not render socks5_use_backup"
fi
grep -qF "API_ENABLE=yes" "${WORK_DIR}/s5-noapi.log" \
  || die "expected API_ENABLE=yes active breaker warning in s5-noapi.log"
s5_pre_trip_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${S5_DNS_PORT}" pre-trip.overseas-test.example A 5.0)"
echo "(b) API_ENABLE=no refused baseline pre-trip.overseas-test.example A => ${s5_pre_trip_res}"
python3 - "${s5_pre_trip_res}" "${S5_NOAPI_RUN_DIR}/status.json" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
st = json.load(open(sys.argv[2], "r", encoding="utf-8"))
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], f"expected 198.51.100.42 via hedge: {res}"
assert res["latency_ms"] >= 900.0, f"expected >=900ms threshold hedge baseline with API_ENABLE=no, got {res}"
assert "socks5_active" not in st, f"expected socks5_active omitted when API_ENABLE=no: {st}"
PY
if grep -qF "${S5_PRIMARY_PASS}" "${WORK_DIR}/s5-noapi.log" || grep -qF "${S5_BACKUP_PASS}" "${WORK_DIR}/s5-noapi.log"; then
  die "Stage 22 s5-noapi.log leaked SOCKS5 credentials"
fi
stop_clean_and_verify "${S5_NOAPI_PID}" "${S5_NOAPI_RUN_DIR}" "sodadns Stage 22 API_ENABLE=no baseline" 1

S5_PROXY_STATS="${WORK_DIR}/mock-s5-proxy-stats.json"
S5_PROXY_READY="${WORK_DIR}/mock-s5-proxy.ready"
python3 "${WORK_DIR}/mock_socks5.py" "${S5_PROXY_PORT}" "${S5_PROXY_STATS}" "${S5_PROXY_READY}" s5user "${S5_PRIMARY_PASS}" normal >"${WORK_DIR}/mock-s5-proxy.log" 2>&1 &
S5_PROXY_PID="$!"
track_pid "${S5_PROXY_PID}"
wait_file "${S5_PROXY_PID}" "${S5_PROXY_READY}" "mock primary SOCKS5 proxy"

s5_bk_accepts_base="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["accepts"])' "${S5_BACKUP_STATS}")"
s5_bk_connects_base="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["connects"])' "${S5_BACKUP_STATS}")"

DATA_DIR="${S5_DATA_DIR}" \
RUN_DIR="${S5_RUN_DIR}" \
DNSPORT="${S5_DNS_PORT}" \
UNBOUND_PORT="${S5_UB_PORT}" \
API_ENABLE=yes \
API_LISTEN="127.0.0.1:${S5_API_PORT}" \
API_USER="${S5_API_USER}" \
API_PASS="${S5_API_PASS}" \
QUERY_TIMEOUT=2s \
SOCKS5="socks5://s5user:${S5_PRIMARY_PASS}@127.0.0.1:${S5_PROXY_PORT}" \
SOCKS5_FALLBACK="socks5://s5bak:${S5_BACKUP_PASS}@127.0.0.1:${S5_BACKUP_PORT}" \
OVERSEAS_UPSTREAMS="tcp://127.0.0.1:${S5_TCP_DNS_PORT}" \
GEOIP_URL="http://127.0.0.1:${S5_HTTP_PORT}/geoip.dat" \
GEOSITE_URL="http://127.0.0.1:${S5_HTTP_PORT}/geosite.dat" \
CNAUTO=yes \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/s5.log" 2>&1 &
S5_PID="$!"
track_pid "${S5_PID}"
wait_readyz "${S5_PID}" "${S5_API_PORT}" "sodadns Stage 22 active circuit breaker" "${S5_API_USER}:${S5_API_PASS}"
wait_file "${S5_PID}" "${S5_RUN_DIR}/status.json" "sodadns Stage 22 active status.json"

code_noauth_mode="$(curl -sS --max-time 2 --noproxy '*' -o /dev/null -w '%{http_code}' "http://127.0.0.1:${S5_API_PORT}/api/plugins/socks5_use_backup/status")"
[[ "${code_noauth_mode}" == "401" ]] || die "expected 401 on unauthenticated matcher status, got ${code_noauth_mode}"
s5_mode_init="$(curl -sS --max-time 2 --noproxy '*' -u "${S5_API_USER}:${S5_API_PASS}" "http://127.0.0.1:${S5_API_PORT}/api/plugins/socks5_use_backup/status")"

s5_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${S5_DNS_PORT}" overseas-test.example A)"
echo "(c) healthy primary overseas-test.example A => ${s5_res} (matcher=${s5_mode_init})"
python3 - "${s5_res}" "${S5_PROXY_STATS}" "${S5_BACKUP_STATS}" "${S5_TCP_DNS_STATS}" "127.0.0.1:${S5_TCP_DNS_PORT}" "${S5_RUN_DIR}/status.json" "${s5_mode_init}" "${s5_bk_accepts_base}" "${s5_bk_connects_base}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
primary_stats = json.load(open(sys.argv[2], "r", encoding="utf-8"))
backup_stats = json.load(open(sys.argv[3], "r", encoding="utf-8"))
dns_stats = json.load(open(sys.argv[4], "r", encoding="utf-8"))
expected_target = sys.argv[5]
st = json.load(open(sys.argv[6], "r", encoding="utf-8"))
mode_obj = json.loads(sys.argv[7])
bk_acc_base = int(sys.argv[8])
bk_conn_base = int(sys.argv[9])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], f"expected 198.51.100.42 via primary SOCKS5: {res}"
assert primary_stats["auth_ok"] >= 1 and primary_stats["auth_fail"] == 0, f"primary auth unexpected: {primary_stats}"
assert primary_stats["connects"] >= 1 and expected_target in primary_stats["targets"], f"primary connects unexpected: {primary_stats}"
assert backup_stats["accepts"] == bk_acc_base and backup_stats["connects"] == bk_conn_base, f"backup must stay untouched while primary is healthy: {backup_stats}"
assert dns_stats["by_qname"].get("overseas-test.example", 0) >= 1, f"expected TCP mock DNS hit: {dns_stats}"
assert st.get("socks5_active") == "primary" and st.get("healthy") is True, f"unexpected boot status: {st}"
assert not st.get("socks5_last_change_at"), f"expected no change timestamp on clean boot: {st}"
assert mode_obj.get("ok") is True and mode_obj.get("mode") == "normal", f"unexpected initial matcher status: {mode_obj}"
PY

stop_pid "${S5_PROXY_PID}"
s5_tripped=0
for _ in $(seq 1 80); do
  kill -0 "${S5_PID}" 2>/dev/null || die "Stage 22 sodadns died waiting for refused trip (log: $(tail -n 20 "${WORK_DIR}/s5.log"))"
  s5_mode_cur="$(curl -sS --max-time 2 --noproxy '*' -u "${S5_API_USER}:${S5_API_PASS}" "http://127.0.0.1:${S5_API_PORT}/api/plugins/socks5_use_backup/status" 2>/dev/null || true)"
  if [[ -n "${s5_mode_cur}" ]] && python3 - "${S5_RUN_DIR}/status.json" "${s5_mode_cur}" <<'PY' >/dev/null 2>&1
import json, sys
st = json.load(open(sys.argv[1], "r", encoding="utf-8"))
m = json.loads(sys.argv[2])
assert st.get("socks5_active") == "backup" and st.get("healthy") is True and st.get("socks5_last_change_at"), st
assert m.get("mode") == "always_true", m
PY
  then
    s5_tripped=1
    break
  fi
  sleep 0.25
done
[[ "${s5_tripped}" -eq 1 ]] || die "Stage 22 active monitor did not trip to backup within 20s (log: $(tail -n 30 "${WORK_DIR}/s5.log"))"

bk_conn_before_trip="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["connects"])' "${S5_BACKUP_STATS}")"
s5_dead_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${S5_DNS_PORT}" trip.overseas-test.example A 5.0)"
echo "(d) tripped circuit breaker trip.overseas-test.example A => ${s5_dead_res}"
python3 - "${s5_dead_res}" "${S5_BACKUP_STATS}" "127.0.0.1:${S5_TCP_DNS_PORT}" "${bk_conn_before_trip}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
backup_stats = json.load(open(sys.argv[2], "r", encoding="utf-8"))
bk_before = int(sys.argv[4])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], f"expected 198.51.100.42 via backup SOCKS5: {res}"
assert res["latency_ms"] < 800.0, f"expected tripped circuit breaker to bypass 1000ms threshold (<800ms), got {res}"
assert backup_stats["auth_ok"] >= 1 and backup_stats["auth_fail"] == 0, f"backup auth unexpected: {backup_stats}"
assert backup_stats["connects"] - bk_before >= 1 and sys.argv[3] in backup_stats["targets"], f"backup connects unexpected: before={bk_before} stats={backup_stats}"
PY

s5_ru_before="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("last_rule_success_at", ""))' "${S5_RUN_DIR}/status.json")"
kill -USR1 "${S5_PID}"
s5_ru_ok=0
for _ in $(seq 1 80); do
  kill -0 "${S5_PID}" 2>/dev/null || die "Stage 22 sodadns died during SIGUSR1 failover (log: $(tail -n 20 "${WORK_DIR}/s5.log"))"
  if python3 - "${S5_RUN_DIR}/status.json" "${s5_ru_before}" <<'PY' >/dev/null 2>&1
import json, sys
st = json.load(open(sys.argv[1], "r", encoding="utf-8"))
assert st.get("last_rule_success_at") and st.get("last_rule_success_at") != sys.argv[2], st
assert st.get("consecutive_rule_failures", 0) == 0, st
PY
  then
    s5_ru_ok=1
    break
  fi
  sleep 0.25
done
[[ "${s5_ru_ok}" -eq 1 ]] || die "Stage 22 SIGUSR1 rule update did not fail over to backup SOCKS5 within 20s (log: $(tail -n 20 "${WORK_DIR}/s5.log"))"
echo "(e) SIGUSR1 rule update succeeded directly via backup SOCKS5 while tripped"

s5_reload_before="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("last_reload_at", ""))' "${S5_RUN_DIR}/status.json")"
s5_reapply_before="$(grep -cF "re-applied socks5_use_backup mode=always_true" "${WORK_DIR}/s5.log" || true)"
printf 's5-reload-check.example@@192.0.2.88\n' >> "${S5_DATA_DIR}/custom/force_ttl_rules.txt"
kill -HUP "${S5_PID}"
s5_reload_ok=0
for _ in $(seq 1 60); do
  kill -0 "${S5_PID}" 2>/dev/null || die "Stage 22 sodadns died during /api/reload persistence check"
  s5_mode_cur="$(curl -sS --max-time 2 --noproxy '*' -u "${S5_API_USER}:${S5_API_PASS}" "http://127.0.0.1:${S5_API_PORT}/api/plugins/socks5_use_backup/status" 2>/dev/null || true)"
  s5_reapply_cur="$(grep -cF "re-applied socks5_use_backup mode=always_true" "${WORK_DIR}/s5.log" || true)"
  if [[ "${s5_reapply_cur}" -gt "${s5_reapply_before}" ]] && [[ -n "${s5_mode_cur}" ]] && python3 - "${S5_RUN_DIR}/status.json" "${s5_reload_before}" "${s5_mode_cur}" <<'PY' >/dev/null 2>&1
import json, sys
st = json.load(open(sys.argv[1], "r", encoding="utf-8"))
m = json.loads(sys.argv[3])
assert st.get("last_reload_at") and st.get("last_reload_at") != sys.argv[2], st
assert m.get("mode") == "always_true", m
PY
  then
    s5_reload_ok=1
    break
  fi
  sleep 0.25
done
[[ "${s5_reload_ok}" -eq 1 ]] || die "Stage 22 mode did not restore to always_true after /api/reload (log: $(tail -n 30 "${WORK_DIR}/s5.log"))"
s5_after_reload_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${S5_DNS_PORT}" after-reload.overseas-test.example A 5.0)"
echo "(f) /api/reload restored always_true; after-reload.overseas-test.example A => ${s5_after_reload_res}"
python3 - "${s5_after_reload_res}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], res
assert res["latency_ms"] < 800.0, f"expected fast backup latency after /api/reload, got {res}"
PY

s5_oxi_pid_before="$(find_pid_by_needle "start -c ${S5_RUN_DIR}/oxidns.yaml" "oxidns before /api/restart (Stage 22)")"
s5_reapply_before_restart="$(grep -cF "re-applied socks5_use_backup mode=always_true" "${WORK_DIR}/s5.log" || true)"
code_restart="$(curl -sS --max-time 2 --noproxy '*' -u "${S5_API_USER}:${S5_API_PASS}" -X POST -o /dev/null -w '%{http_code}' "http://127.0.0.1:${S5_API_PORT}/api/restart")"
[[ "${code_restart}" == "202" || "${code_restart}" == "200" ]] || die "expected 202/200 from POST /api/restart, got ${code_restart}"
s5_restart_ok=0
for _ in $(seq 1 80); do
  kill -0 "${S5_PID}" 2>/dev/null || die "Stage 22 sodadns died during /api/restart persistence check"
  s5_mode_cur="$(curl -sS --max-time 2 --noproxy '*' -u "${S5_API_USER}:${S5_API_PASS}" "http://127.0.0.1:${S5_API_PORT}/api/plugins/socks5_use_backup/status" 2>/dev/null || true)"
  s5_reapply_cur="$(grep -cF "re-applied socks5_use_backup mode=always_true" "${WORK_DIR}/s5.log" || true)"
  if [[ "${s5_reapply_cur}" -gt "${s5_reapply_before_restart}" ]] && [[ -n "${s5_mode_cur}" ]] && python3 - "${s5_mode_cur}" <<'PY' >/dev/null 2>&1
import json, sys
m = json.loads(sys.argv[1])
assert m.get("mode") == "always_true", m
PY
  then
    s5_restart_ok=1
    break
  fi
  sleep 0.25
done
[[ "${s5_restart_ok}" -eq 1 ]] || die "Stage 22 mode did not reconcile to always_true after POST /api/restart (log: $(tail -n 30 "${WORK_DIR}/s5.log"))"
s5_oxi_pid_after="$(find_pid_by_needle "start -c ${S5_RUN_DIR}/oxidns.yaml" "oxidns after /api/restart (Stage 22)")"
[[ "${s5_oxi_pid_after}" == "${s5_oxi_pid_before}" ]] || die "expected /api/restart to preserve live oxidns PID (${s5_oxi_pid_before} vs ${s5_oxi_pid_after})"
s5_after_restart_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${S5_DNS_PORT}" after-restart.overseas-test.example A 5.0)"
echo "(g) POST /api/restart (same live PID=${s5_oxi_pid_after}) reconciled always_true; after-restart.overseas-test.example A => ${s5_after_restart_res}"
python3 - "${s5_after_restart_res}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], res
assert res["latency_ms"] < 800.0, f"expected fast backup latency after /api/restart, got {res}"
PY

S5_PROXY_REC_STATS="${WORK_DIR}/mock-s5-proxy-rec-stats.json"
S5_PROXY_REC_READY="${WORK_DIR}/mock-s5-proxy-rec.ready"
python3 "${WORK_DIR}/mock_socks5.py" "${S5_PROXY_PORT}" "${S5_PROXY_REC_STATS}" "${S5_PROXY_REC_READY}" s5user "${S5_PRIMARY_PASS}" normal >"${WORK_DIR}/mock-s5-proxy-rec.log" 2>&1 &
S5_PROXY_REC_PID="$!"
track_pid "${S5_PROXY_REC_PID}"
wait_file "${S5_PROXY_REC_PID}" "${S5_PROXY_REC_READY}" "restarted mock primary SOCKS5 proxy"

s5_recovered=0
for _ in $(seq 1 120); do
  kill -0 "${S5_PID}" 2>/dev/null || die "Stage 22 sodadns died waiting for primary recovery"
  s5_mode_cur="$(curl -sS --max-time 2 --noproxy '*' -u "${S5_API_USER}:${S5_API_PASS}" "http://127.0.0.1:${S5_API_PORT}/api/plugins/socks5_use_backup/status" 2>/dev/null || true)"
  if [[ -n "${s5_mode_cur}" ]] && python3 - "${S5_RUN_DIR}/status.json" "${s5_mode_cur}" <<'PY' >/dev/null 2>&1
import json, sys
st = json.load(open(sys.argv[1], "r", encoding="utf-8"))
m = json.loads(sys.argv[2])
assert st.get("socks5_active") == "primary" and st.get("healthy") is True, st
assert m.get("mode") == "normal", m
PY
  then
    s5_recovered=1
    break
  fi
  sleep 0.25
done
[[ "${s5_recovered}" -eq 1 ]] || die "Stage 22 active monitor did not recover to primary within 30s (log: $(tail -n 30 "${WORK_DIR}/s5.log"))"

pri_conn_before_rec="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["connects"])' "${S5_PROXY_REC_STATS}")"
bk_conn_before_rec="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["connects"])' "${S5_BACKUP_STATS}")"
s5_rec_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${S5_DNS_PORT}" after-recover.overseas-test.example A 5.0)"
echo "(h) primary recovered after hysteresis; after-recover.overseas-test.example A => ${s5_rec_res}"
python3 - "${s5_rec_res}" "${S5_PROXY_REC_STATS}" "${S5_BACKUP_STATS}" "${pri_conn_before_rec}" "${bk_conn_before_rec}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
pri_stats = json.load(open(sys.argv[2], "r", encoding="utf-8"))
bk_stats = json.load(open(sys.argv[3], "r", encoding="utf-8"))
pri_before = int(sys.argv[4])
bk_before = int(sys.argv[5])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], res
assert res["latency_ms"] < 800.0, f"expected fast primary latency after recovery, got {res}"
assert pri_stats["auth_ok"] >= 3, f"expected >=3 healthy probes for recovery hysteresis: {pri_stats}"
assert pri_stats["connects"] - pri_before >= 1, f"expected traffic returned to primary: before={pri_before} stats={pri_stats}"
assert bk_stats["connects"] == bk_before, f"expected zero backup connects after recovery: before={bk_before} stats={bk_stats}"
PY

for secret in "${S5_PRIMARY_PASS}" "${S5_BACKUP_PASS}" "${S5_API_PASS}"; do
  if grep -qF "${secret}" "${S5_RUN_DIR}/status.json" || grep -qF "${secret}" "${WORK_DIR}/s5.log"; then
    die "Stage 22 status.json or s5.log leaked credential"
  fi
done
stop_clean_and_verify "${S5_PID}" "${S5_RUN_DIR}" "sodadns Stage 22 active circuit breaker" 1
stop_pid "${S5_PROXY_REC_PID}"

S5_BH_STATS="${WORK_DIR}/mock-s5-bh-stats.json"
S5_BH_READY="${WORK_DIR}/mock-s5-bh.ready"
python3 "${WORK_DIR}/mock_socks5.py" "${S5_BH_PORT}" "${S5_BH_STATS}" "${S5_BH_READY}" s5user "${S5_PRIMARY_PASS}" blackhole >"${WORK_DIR}/mock-s5-bh.log" 2>&1 &
S5_BH_PROXY_PID="$!"
track_pid "${S5_BH_PROXY_PID}"
wait_file "${S5_BH_PROXY_PID}" "${S5_BH_READY}" "mock blackhole SOCKS5 proxy"

S5_BH_DATA_DIR="${WORK_DIR}/s5-bh-data"
S5_BH_RUN_DIR="${WORK_DIR}/s5-bh-run"
mkdir -p "${S5_BH_DATA_DIR}/custom" "${S5_BH_RUN_DIR}"
cp -a "${S5_DATA_DIR}/custom/." "${S5_BH_DATA_DIR}/custom/"

DATA_DIR="${S5_BH_DATA_DIR}" \
RUN_DIR="${S5_BH_RUN_DIR}" \
DNSPORT="${S5_DNS_PORT}" \
UNBOUND_PORT="${S5_UB_PORT}" \
API_ENABLE=yes \
API_LISTEN="127.0.0.1:${S5_API_PORT}" \
API_USER="${S5_API_USER}" \
API_PASS="${S5_API_PASS}" \
QUERY_TIMEOUT=2s \
SOCKS5="socks5://s5user:${S5_PRIMARY_PASS}@127.0.0.1:${S5_BH_PORT}" \
SOCKS5_FALLBACK="socks5://s5bak:${S5_BACKUP_PASS}@127.0.0.1:${S5_BACKUP_PORT}" \
OVERSEAS_UPSTREAMS="tcp://127.0.0.1:${S5_TCP_DNS_PORT}" \
GEOIP_URL="http://127.0.0.1:${S5_HTTP_PORT}/geoip.dat" \
GEOSITE_URL="http://127.0.0.1:${S5_HTTP_PORT}/geosite.dat" \
CNAUTO=yes \
WATCH_CUSTOM=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/s5-bh.log" 2>&1 &
S5_BH_PID="$!"
track_pid "${S5_BH_PID}"
wait_readyz "${S5_BH_PID}" "${S5_API_PORT}" "sodadns Stage 22 SOCKS5 blackhole" "${S5_API_USER}:${S5_API_PASS}"
wait_file "${S5_BH_PID}" "${S5_BH_RUN_DIR}/status.json" "sodadns Stage 22 blackhole status.json"

s5_bh_tripped=0
for _ in $(seq 1 100); do
  kill -0 "${S5_BH_PID}" 2>/dev/null || die "Stage 22 blackhole sodadns died waiting for trip (log: $(tail -n 20 "${WORK_DIR}/s5-bh.log"))"
  s5_bh_mode="$(curl -sS --max-time 2 --noproxy '*' -u "${S5_API_USER}:${S5_API_PASS}" "http://127.0.0.1:${S5_API_PORT}/api/plugins/socks5_use_backup/status" 2>/dev/null || true)"
  if [[ -n "${s5_bh_mode}" ]] && python3 - "${S5_BH_RUN_DIR}/status.json" "${s5_bh_mode}" <<'PY' >/dev/null 2>&1
import json, sys
st = json.load(open(sys.argv[1], "r", encoding="utf-8"))
m = json.loads(sys.argv[2])
assert st.get("socks5_active") == "backup" and st.get("healthy") is True, st
assert m.get("mode") == "always_true", m
PY
  then
    s5_bh_tripped=1
    break
  fi
  sleep 0.25
done
[[ "${s5_bh_tripped}" -eq 1 ]] || die "Stage 22 blackhole monitor did not trip to backup within 25s (log: $(tail -n 30 "${WORK_DIR}/s5-bh.log"))"

backup_connects_before="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["connects"])' "${S5_BACKUP_STATS}")"
s5_bh_dns="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${S5_DNS_PORT}" bh-trip.overseas-test.example A 5.0)"
echo "(i) blackhole tripped bh-trip.overseas-test.example A => ${s5_bh_dns}"
python3 - "${s5_bh_dns}" "${S5_BACKUP_STATS}" "${backup_connects_before}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
backup_stats = json.load(open(sys.argv[2], "r", encoding="utf-8"))
bk_before = int(sys.argv[3])
assert res["rcode"] == 0 and "198.51.100.42" in res["ips"], f"expected 198.51.100.42 via backup under blackhole primary: {res}"
assert res["latency_ms"] < 800.0, f"expected tripped blackhole circuit breaker <800ms, got {res}"
assert backup_stats["connects"] - bk_before >= 1, f"expected backup to serve query under blackhole primary: before={bk_before} stats={backup_stats}"
PY

s5_bh_ru_before="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("last_rule_success_at", ""))' "${S5_BH_RUN_DIR}/status.json")"
s5_bh_ru_start="$(python3 -c 'import time; print(time.time())')"
kill -USR1 "${S5_BH_PID}"
s5_bh_ru_ok=0
for _ in $(seq 1 80); do
  kill -0 "${S5_BH_PID}" 2>/dev/null || die "Stage 22 blackhole sodadns died during SIGUSR1 failover (log: $(tail -n 20 "${WORK_DIR}/s5-bh.log"))"
  if python3 - "${S5_BH_RUN_DIR}/status.json" "${s5_bh_ru_before}" <<'PY' >/dev/null 2>&1
import json, sys
st = json.load(open(sys.argv[1], "r", encoding="utf-8"))
assert st.get("last_rule_success_at") and st.get("last_rule_success_at") != sys.argv[2], st
assert st.get("consecutive_rule_failures", 0) == 0, st
PY
  then
    s5_bh_ru_ok=1
    break
  fi
  sleep 0.25
done
[[ "${s5_bh_ru_ok}" -eq 1 ]] || die "Stage 22 blackhole SIGUSR1 rule update did not complete within 20s (log: $(tail -n 20 "${WORK_DIR}/s5-bh.log"))"
s5_bh_ru_elapsed="$(python3 - "${s5_bh_ru_start}" <<'PY'
import sys, time
elapsed = time.time() - float(sys.argv[1])
print(f"{elapsed:.2f}")
assert elapsed < 10.0, f"expected SIGUSR1 to skip 15s blackhole dial timeout (<10s), took {elapsed:.2f}s"
PY
)"
echo "(j) blackhole tripped SIGUSR1 rule update skipped 15s primary dial wait (${s5_bh_ru_elapsed}s)"

for secret in "${S5_PRIMARY_PASS}" "${S5_BACKUP_PASS}" "${S5_API_PASS}"; do
  if grep -qF "${secret}" "${S5_BH_RUN_DIR}/status.json" || grep -qF "${secret}" "${WORK_DIR}/s5-bh.log"; then
    die "Stage 22 blackhole status.json or s5-bh.log leaked credential"
  fi
done

stop_clean_and_verify "${S5_BH_PID}" "${S5_BH_RUN_DIR}" "sodadns Stage 22 SOCKS5 blackhole" 1
stop_pid "${S5_BH_PROXY_PID}"
stop_pid "${S5_BACKUP_PID}"
stop_pid "${S5_HTTP_PID}"
stop_pid "${S5_TCP_DNS_PID}"
echo "Authenticated SOCKS5 active circuit breaker (dead + blackhole + reload/restart + recovery) and secret redaction verified."

step "23/24 Verifying API_USER/API_PASS Basic Auth enforcement and authenticated WATCH_CUSTOM=yes hot-reload"
read -r AUTH_DNS_PORT AUTH_UB_PORT AUTH_API_PORT < <(alloc_ports tcpudp tcpudp tcp)
AUTH_DATA_DIR="${WORK_DIR}/auth-data"
AUTH_RUN_DIR="${WORK_DIR}/auth-run"
mkdir -p "${AUTH_DATA_DIR}/custom" "${AUTH_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${AUTH_DATA_DIR}/custom/"
cat > "${AUTH_DATA_DIR}/custom/force_ttl_rules.txt" <<'EOF'
# E2E authenticated hot-reload TTL rules
EOF

if DATA_DIR="${AUTH_DATA_DIR}" RUN_DIR="${AUTH_RUN_DIR}" DNSPORT="${AUTH_DNS_PORT}" UNBOUND_PORT="${AUTH_UB_PORT}" \
   API_ENABLE=yes API_LISTEN="0.0.0.0:${AUTH_API_PORT}" API_USER="" API_PASS="" \
   "${SODADNS_BIN}" render --validate >"${WORK_DIR}/auth-nonloopback.log" 2>&1; then
  die "expected non-loopback API_LISTEN without API_USER/API_PASS to fail render --validate"
fi
grep -qF "API_USER" "${WORK_DIR}/auth-nonloopback.log" \
  || die "expected non-loopback API_LISTEN failure to mention API_USER, got: $(cat "${WORK_DIR}/auth-nonloopback.log")"
echo "(a) non-loopback API_LISTEN without API_USER/API_PASS rejected"

DATA_DIR="${AUTH_DATA_DIR}" \
RUN_DIR="${AUTH_RUN_DIR}" \
DNSPORT="${AUTH_DNS_PORT}" \
UNBOUND_PORT="${AUTH_UB_PORT}" \
API_ENABLE=yes \
API_LISTEN="127.0.0.1:${AUTH_API_PORT}" \
API_USER="e2euser" \
API_PASS="e2e-api-secret" \
WATCH_CUSTOM=yes \
RULES_TTL=7 \
CNAUTO=yes \
OVERSEAS_UPSTREAMS="udp://127.0.0.1:${MOCK_OVERSEAS_PORT}" \
"${SODADNS_BIN}" run >"${WORK_DIR}/auth.log" 2>&1 &
AUTH_PID="$!"
track_pid "${AUTH_PID}"
wait_readyz "${AUTH_PID}" "${AUTH_API_PORT}" "api-auth instance" "e2euser:e2e-api-secret"

code_noauth_health="$(curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' "http://127.0.0.1:${AUTH_API_PORT}/api/health")"
code_noauth_readyz="$(curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' "http://127.0.0.1:${AUTH_API_PORT}/api/readyz")"
code_badauth_health="$(curl -sS --noproxy '*' -u "e2euser:wrongpass" -o /dev/null -w '%{http_code}' "http://127.0.0.1:${AUTH_API_PORT}/api/health")"
code_ok_health="$(curl -sS --noproxy '*' -u "e2euser:e2e-api-secret" -o /dev/null -w '%{http_code}' "http://127.0.0.1:${AUTH_API_PORT}/api/health")"
code_ok_readyz="$(curl -sS --noproxy '*' -u "e2euser:e2e-api-secret" -o /dev/null -w '%{http_code}' "http://127.0.0.1:${AUTH_API_PORT}/api/readyz")"
[[ "${code_noauth_health}" == "401" ]] || die "expected 401 for unauthenticated /api/health, got ${code_noauth_health}"
[[ "${code_noauth_readyz}" == "401" ]] || die "expected 401 for unauthenticated /api/readyz, got ${code_noauth_readyz}"
[[ "${code_badauth_health}" == "401" ]] || die "expected 401 for wrong-password /api/health, got ${code_badauth_health}"
[[ "${code_ok_health}" == "200" ]] || die "expected 200 for authenticated /api/health, got ${code_ok_health}"
[[ "${code_ok_readyz}" == "200" ]] || die "expected 200 for authenticated /api/readyz, got ${code_ok_readyz}"
echo "(b) HTTP Basic Auth enforced: unauth=${code_noauth_health}/${code_noauth_readyz} wrong=${code_badauth_health} valid=${code_ok_health}/${code_ok_readyz}"

AUTH_ORIG_OXI_PID="$(find_pid_by_needle "start -c ${AUTH_RUN_DIR}/oxidns.yaml" "oxidns (Stage 23)")"
auth_pre_nocn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${AUTH_DNS_PORT}" hotreload-nocn.example A)"
python3 - "${auth_pre_nocn}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "223.5.5.5" in res["ips"], f"expected pre-edit CN answer 223.5.5.5: {res}"
PY

printf 'domain:hotreload-nocn.example\n' >> "${AUTH_DATA_DIR}/custom/force_nocn.txt"
auth_nocn=""
auth_nocn_ok=0
for _ in $(seq 1 32); do
  auth_nocn="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${AUTH_DNS_PORT}" hotreload-nocn.example A 1.0 2>/dev/null || true)"
  if [[ -n "${auth_nocn}" ]] && python3 - "${auth_nocn}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "198.51.100.66" in res["ips"]
PY
  then
    auth_nocn_ok=1
    break
  fi
  sleep 0.25
done
[[ "${auth_nocn_ok}" -eq 1 ]] || die "authenticated hot-reload of force_nocn.txt did not take effect within 8s (last=${auth_nocn})"
AUTH_CUR_OXI_PID="$(find_pid_by_needle "start -c ${AUTH_RUN_DIR}/oxidns.yaml" "oxidns after force_nocn (Stage 23)")"
[[ "${AUTH_CUR_OXI_PID}" == "${AUTH_ORIG_OXI_PID}" ]] || die "oxidns PID changed on authenticated force_nocn reload: ${AUTH_ORIG_OXI_PID} -> ${AUTH_CUR_OXI_PID}"
echo "(c) authenticated force_nocn.txt provider reload + cache flush succeeded (oxidns pid unchanged=${AUTH_CUR_OXI_PID}): ${auth_nocn}"

printf 'auth-hot-static.example@@192.0.2.92\n' >> "${AUTH_DATA_DIR}/custom/force_ttl_rules.txt"
auth_static=""
auth_static_ok=0
for _ in $(seq 1 32); do
  auth_static="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${AUTH_DNS_PORT}" auth-hot-static.example A 1.0 2>/dev/null || true)"
  if [[ -n "${auth_static}" ]] && python3 - "${auth_static}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.92" in res["ips"]
PY
  then
    auth_static_ok=1
    break
  fi
  sleep 0.25
done
[[ "${auth_static_ok}" -eq 1 ]] || die "authenticated hot-reload of force_ttl_rules.txt did not take effect within 8s (last=${auth_static})"
AUTH_CUR_OXI_PID="$(find_pid_by_needle "start -c ${AUTH_RUN_DIR}/oxidns.yaml" "oxidns after force_ttl_rules (Stage 23)")"
[[ "${AUTH_CUR_OXI_PID}" == "${AUTH_ORIG_OXI_PID}" ]] || die "oxidns PID changed on authenticated /api/reload: ${AUTH_ORIG_OXI_PID} -> ${AUTH_CUR_OXI_PID}"
echo "(d) authenticated force_ttl_rules.txt /api/reload succeeded (oxidns pid unchanged=${AUTH_CUR_OXI_PID}): ${auth_static}"

auth_status_ok=0
for _ in $(seq 1 20); do
  if [[ -f "${AUTH_RUN_DIR}/status.json" ]] && python3 - "${AUTH_RUN_DIR}/status.json" <<'PY' >/dev/null 2>&1
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    st = json.load(fh)
cf = st.get("custom_files", {})
assert st.get("healthy") is True and st.get("state") == "healthy"
assert cf.get("force_nocn.txt", {}).get("state") == "ok" and cf.get("force_nocn.txt", {}).get("updated_at")
assert cf.get("force_ttl_rules.txt", {}).get("state") == "ok" and cf.get("force_ttl_rules.txt", {}).get("updated_at")
assert st.get("last_reload_trigger") == "watch"
PY
  then
    auth_status_ok=1
    break
  fi
  sleep 0.2
done
[[ "${auth_status_ok}" -eq 1 ]] || die "Stage 23 status.json did not record healthy watch reload state"
python3 - "${AUTH_RUN_DIR}/status.json" <<'PY'
import json, sys
raw = open(sys.argv[1], "r", encoding="utf-8").read()
assert "e2e-api-secret" not in raw, "status.json leaked API_PASS"
st = json.loads(raw)
assert st["healthy"] is True and st["state"] == "healthy", f"expected healthy non-degraded status: {st}"
assert st["custom_files"]["force_nocn.txt"]["state"] == "ok", f"expected force_nocn.txt ok: {st}"
assert st["custom_files"]["force_ttl_rules.txt"]["state"] == "ok", f"expected force_ttl_rules.txt ok: {st}"
PY
stop_clean_and_verify "${AUTH_PID}" "${AUTH_RUN_DIR}" "sodadns Stage 23 api-auth" 1
if grep -qF "e2e-api-secret" "${WORK_DIR}/auth.log"; then
  die "Stage 23 runtime log leaked e2e-api-secret"
fi
echo "API_USER/API_PASS Basic Auth enforcement and authenticated WATCH_CUSTOM=yes hot-reload verified."

step "24/24 Verifying v0.2.1 HA hardening (API_ENABLE=no + SIGUSR1 rule update, checksum/corrupt fail-closed, RULES_REQUIRE_CHECKSUM, boot-window SIGHUP)"
read -r HA_DNS_PORT HA_UB_PORT HA_HTTP_PORT < <(alloc_ports tcpudp tcpudp tcp)
HA_DATA_DIR="${WORK_DIR}/ha-data"
HA_RUN_DIR="${WORK_DIR}/ha-run"
HA_MIRROR_DIR="${WORK_DIR}/ha-mirror"
mkdir -p "${HA_DATA_DIR}/custom" "${HA_RUN_DIR}" "${HA_MIRROR_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${HA_DATA_DIR}/custom/"
cp "${RU_MIRROR_DIR}/geoip.dat" "${RU_MIRROR_DIR}/geoip.dat.sha256sum" \
   "${RU_MIRROR_DIR}/geosite.dat" "${RU_MIRROR_DIR}/geosite.dat.sha256sum" \
   "${HA_MIRROR_DIR}/"

HA_HTTP_READY="${WORK_DIR}/ha-http.ready"
python3 "${WORK_DIR}/rule_mirror_http.py" "${HA_HTTP_PORT}" "${HA_MIRROR_DIR}" "${HA_HTTP_READY}" >"${WORK_DIR}/ha-http.log" 2>&1 &
HA_HTTP_PID="$!"
track_pid "${HA_HTTP_PID}"
wait_file "${HA_HTTP_PID}" "${HA_HTTP_READY}" "mock Stage 24 rule mirror HTTP server"

DATA_DIR="${HA_DATA_DIR}" \
RUN_DIR="${HA_RUN_DIR}" \
DNSPORT="${HA_DNS_PORT}" \
UNBOUND_PORT="${HA_UB_PORT}" \
API_ENABLE=no \
CNAUTO=yes \
USE_HOSTS=yes \
WATCH_CUSTOM=no \
UPDATE=no \
UPDATE_JITTER=0 \
RULES_REQUIRE_CHECKSUM=yes \
GEOIP_URL="http://127.0.0.1:${HA_HTTP_PORT}/geoip.dat" \
GEOSITE_URL="http://127.0.0.1:${HA_HTTP_PORT}/geosite.dat" \
OVERSEAS_UPSTREAMS="udp://127.0.0.1:${MOCK_OVERSEAS_PORT}" \
"${SODADNS_BIN}" run >"${WORK_DIR}/ha.log" 2>&1 &
HA_PID="$!"
track_pid "${HA_PID}"

ha_boot_sighup_sent=0
for _ in $(seq 1 200); do
  kill -0 "${HA_PID}" 2>/dev/null || die "Stage 24 sodadns exited during boot before SIGHUP"
  if [[ -n "$(ls -A "${HA_RUN_DIR}" 2>/dev/null)" ]]; then
    [[ ! -f "${HA_RUN_DIR}/status.json" ]] || die "Stage 24 missed boot window: status.json already existed before SIGHUP"
    kill -HUP "${HA_PID}"
    ha_boot_sighup_sent=1
    break
  fi
  sleep 0.02
done
[[ "${ha_boot_sighup_sent}" -eq 1 ]] || die "Stage 24 HA_RUN_DIR stayed empty during boot"

ha_ready=0
ha_hosts=""
for _ in $(seq 1 60); do
  kill -0 "${HA_PID}" 2>/dev/null || die "Stage 24 sodadns exited after boot-window SIGHUP (log: $(tail -n 20 "${WORK_DIR}/ha.log"))"
  if [[ -f "${HA_RUN_DIR}/status.json" ]]; then
    ha_hosts="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${HA_DNS_PORT}" local.sodadns.test A 1.0 2>/dev/null || true)"
    if [[ -n "${ha_hosts}" ]] && python3 - "${ha_hosts}" <<'PY' >/dev/null 2>&1
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "192.0.2.10" in res["ips"]
PY
    then
      ha_ready=1
      break
    fi
  fi
  sleep 0.25
done
[[ "${ha_ready}" -eq 1 ]] || die "Stage 24 did not become healthy after boot-window SIGHUP (last=${ha_hosts})"

HA_ORIG_OXI_PID="$(find_pid_by_needle "start -c ${HA_RUN_DIR}/oxidns.yaml" "oxidns initial (Stage 24)")"
ha_pre_rule="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${HA_DNS_PORT}" rule-update-e2e.example A)"
python3 - "${HA_RUN_DIR}/status.json" "${HA_ORIG_OXI_PID}" "${ha_pre_rule}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    st = json.load(fh)
orig_pid = int(sys.argv[2])
pre = json.loads(sys.argv[3])
assert st["healthy"] is True and st["state"] == "healthy", f"expected healthy status after boot SIGHUP: {st}"
assert st["oxidns_pid"] == orig_pid, f"status oxidns_pid {st['oxidns_pid']} != {orig_pid}"
assert pre["rcode"] == 0 and "198.51.100.42" in pre["ips"], f"expected overseas 198.51.100.42 before rule update: {pre}"
PY
ha_sighup_processed=0
for _ in $(seq 1 40); do
  if grep -qF "[watch] received sighup reload trigger" "${WORK_DIR}/ha.log"; then
    ha_sighup_processed=1
    break
  fi
  sleep 0.1
done
[[ "${ha_sighup_processed}" -eq 1 ]] || die "Stage 24 queued boot-window SIGHUP was not processed after boot (log: $(tail -n 30 "${WORK_DIR}/ha.log"))"
echo "(a) boot-window SIGHUP survived and processed after boot; local.sodadns.test -> 192.0.2.10, pre-update rule-update-e2e.example -> 198.51.100.42 (oxidns pid=${HA_ORIG_OXI_PID})"

kill -USR1 "${HA_PID}"
ha_v2_ok=0
for _ in $(seq 1 60); do
  kill -0 "${HA_PID}" 2>/dev/null || die "Stage 24 sodadns exited during API_ENABLE=no SIGUSR1 rule update"
  if [[ -f "${HA_RUN_DIR}/status.json" ]] && python3 - "${HA_RUN_DIR}/status.json" "${HA_ORIG_OXI_PID}" <<'PY' >/dev/null 2>&1
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    st = json.load(fh)
orig_pid = int(sys.argv[2])
assert st.get("healthy") is True
assert st.get("last_rule_success_at")
assert st.get("consecutive_rule_failures", 0) == 0
assert not st.get("last_rule_error")
assert st.get("oxidns_pid", 0) > 0 and st.get("oxidns_pid") != orig_pid
PY
  then
    ha_v2_ok=1
    break
  fi
  sleep 0.25
done
[[ "${ha_v2_ok}" -eq 1 ]] || die "Stage 24 API_ENABLE=no SIGUSR1 valid rule update did not complete within 15s (log: $(tail -n 30 "${WORK_DIR}/ha.log"))"

HA_NEW_OXI_PID="$(find_pid_by_needle "start -c ${HA_RUN_DIR}/oxidns.yaml" "oxidns after v2 update (Stage 24)")"
[[ "${HA_NEW_OXI_PID}" != "${HA_ORIG_OXI_PID}" ]] || die "expected oxidns PID change after API_ENABLE=no rule update (${HA_ORIG_OXI_PID})"
[[ -s "${HA_DATA_DIR}/rules/geoip.dat.prev" ]] || die "expected non-empty ${HA_DATA_DIR}/rules/geoip.dat.prev"
[[ -s "${HA_DATA_DIR}/rules/geosite.dat.prev" ]] || die "expected non-empty ${HA_DATA_DIR}/rules/geosite.dat.prev"

ha_post_rule="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${HA_DNS_PORT}" rule-update-e2e.example A)"
HA_SAVED_SUCCESS_AT="$(python3 - "${HA_RUN_DIR}/status.json" "${HA_NEW_OXI_PID}" "${ha_post_rule}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    st = json.load(fh)
new_pid = int(sys.argv[2])
post = json.loads(sys.argv[3])
assert st["healthy"] is True and st["state"] == "healthy", f"unexpected status: {st}"
assert st["oxidns_pid"] == new_pid, f"status oxidns_pid {st['oxidns_pid']} != {new_pid}"
assert st.get("last_rule_success_at"), f"missing last_rule_success_at: {st}"
assert st.get("consecutive_rule_failures", 0) == 0, f"expected 0 rule failures: {st}"
assert not st.get("last_rule_error"), f"expected empty last_rule_error: {st}"
assert post["rcode"] == 0 and "93.184.216.34" in post["ips"], f"expected CN Unbound 93.184.216.34 after v2 restart: {post}"
print(st["last_rule_success_at"])
PY
)"
echo "(b) API_ENABLE=no + RULES_REQUIRE_CHECKSUM=yes + SIGUSR1 promoted v2 rules, backed up .prev, and restarted oxidns (${HA_ORIG_OXI_PID} -> ${HA_NEW_OXI_PID})"

printf 'not-a-valid-protobuf-ha-corrupt\n' > "${HA_MIRROR_DIR}/geosite.dat"
ha_corrupt_sha="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${HA_MIRROR_DIR}/geosite.dat")"
printf '%s  geosite.dat\n' "${ha_corrupt_sha}" > "${HA_MIRROR_DIR}/geosite.dat.sha256sum"

kill -USR1 "${HA_PID}"
ha_corrupt_ok=0
for _ in $(seq 1 60); do
  kill -0 "${HA_PID}" 2>/dev/null || die "Stage 24 sodadns exited during corrupt .dat SIGUSR1"
  if python3 - "${HA_RUN_DIR}/status.json" "${HA_SAVED_SUCCESS_AT}" "${HA_NEW_OXI_PID}" <<'PY' >/dev/null 2>&1
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    st = json.load(fh)
assert st.get("healthy") is True and st.get("state") == "healthy"
assert st.get("consecutive_rule_failures", 0) == 1
assert "export-dat" in st.get("last_rule_error", "")
assert st.get("last_rule_success_at") == sys.argv[2]
assert st.get("oxidns_pid") == int(sys.argv[3])
PY
  then
    ha_corrupt_ok=1
    break
  fi
  sleep 0.25
done
[[ "${ha_corrupt_ok}" -eq 1 ]] || die "Stage 24 corrupt .dat rejection not recorded in status.json within 15s"
HA_AFTER_CORRUPT_PID="$(find_pid_by_needle "start -c ${HA_RUN_DIR}/oxidns.yaml" "oxidns after corrupt .dat (Stage 24)")"
[[ "${HA_AFTER_CORRUPT_PID}" == "${HA_NEW_OXI_PID}" ]] || die "oxidns PID changed on corrupt .dat rejection: ${HA_NEW_OXI_PID} -> ${HA_AFTER_CORRUPT_PID}"
ha_still_v2="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${HA_DNS_PORT}" rule-update-e2e.example A)"
python3 - "${ha_still_v2}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "93.184.216.34" in res["ips"], f"expected v2 CN answer preserved after corrupt reject: {res}"
PY
echo "(c) corrupt geosite.dat rejected by export-dat (consecutive_rule_failures=1, healthy=true, oxidns pid unchanged=${HA_AFTER_CORRUPT_PID})"

cp "${RULES_SOURCE}/geosite.dat" "${HA_MIRROR_DIR}/geosite.dat"
rm -f "${HA_MIRROR_DIR}/geosite.dat.sha256sum"

kill -USR1 "${HA_PID}"
ha_nochecksum_ok=0
for _ in $(seq 1 60); do
  kill -0 "${HA_PID}" 2>/dev/null || die "Stage 24 sodadns exited during 404 checksum SIGUSR1"
  if python3 - "${HA_RUN_DIR}/status.json" "${HA_SAVED_SUCCESS_AT}" "${HA_NEW_OXI_PID}" <<'PY' >/dev/null 2>&1
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    st = json.load(fh)
assert st.get("healthy") is True and st.get("state") == "healthy"
assert st.get("consecutive_rule_failures", 0) == 2
assert "checksum required" in st.get("last_rule_error", "") and "404" in st.get("last_rule_error", "")
assert st.get("last_rule_success_at") == sys.argv[2]
assert st.get("oxidns_pid") == int(sys.argv[3])
PY
  then
    ha_nochecksum_ok=1
    break
  fi
  sleep 0.25
done
[[ "${ha_nochecksum_ok}" -eq 1 ]] || die "Stage 24 RULES_REQUIRE_CHECKSUM=yes 404 rejection not recorded in status.json within 15s"
HA_AFTER_404_PID="$(find_pid_by_needle "start -c ${HA_RUN_DIR}/oxidns.yaml" "oxidns after 404 checksum (Stage 24)")"
[[ "${HA_AFTER_404_PID}" == "${HA_NEW_OXI_PID}" ]] || die "oxidns PID changed on 404 checksum rejection: ${HA_NEW_OXI_PID} -> ${HA_AFTER_404_PID}"
ha_after_404="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${HA_DNS_PORT}" rule-update-e2e.example A)"
python3 - "${ha_after_404}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0 and "93.184.216.34" in res["ips"], f"expected v2 CN answer preserved after 404 checksum reject: {res}"
PY
echo "(d) RULES_REQUIRE_CHECKSUM=yes rejected HTTP 404 checksum sidecar (consecutive_rule_failures=2, healthy=true, oxidns pid unchanged=${HA_AFTER_404_PID})"

stop_clean_and_verify "${HA_PID}" "${HA_RUN_DIR}" "sodadns Stage 24 HA hardening" 1
stop_pid "${HA_HTTP_PID}"
echo "v0.2.1 HA hardening (boot-window SIGHUP, API_ENABLE=no SIGUSR1 update + .prev backup, corrupt/404 fail-closed, status rule freshness) verified."

E2E_FAILED=0
printf '\nALL LIVE E2E CHECKS PASSED (24/24)\n'
