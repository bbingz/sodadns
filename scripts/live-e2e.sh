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

stop_pid() {
  local pid="$1"
  if [[ -z "${pid}" ]]; then
    return 0
  fi
  if kill -0 "${pid}" 2>/dev/null; then
    kill -TERM "${pid}" 2>/dev/null || true
    for _ in $(seq 1 40); do
      if ! kill -0 "${pid}" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "${pid}" 2>/dev/null; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
    wait "${pid}" 2>/dev/null || true
  fi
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
  for _ in $(seq 1 150); do
    kill -0 "${pid}" 2>/dev/null || die "${label} exited prematurely during startup"
    if curl -fsS --noproxy '*' "http://127.0.0.1:${api_port}/api/readyz" >/dev/null 2>&1; then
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
read -r DNS_PORT UB_PORT API_PORT MOCK_OVERSEAS_PORT MOCK_CN_PORT MOCK_CF_PORT < <(alloc_ports tcpudp tcpudp tcp udp udp udp)
echo "Ports: DNS=${DNS_PORT} UNBOUND=${UB_PORT} API=${API_PORT} MOCK_OVERSEAS=${MOCK_OVERSEAS_PORT} MOCK_CN=${MOCK_CN_PORT} MOCK_CF=${MOCK_CF_PORT}"

step "Writing test harnesses (mock DNS responders, blackhole TCP, DNS query helper)"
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

QTYPE_NAMES = {1: "A", 2: "NS", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 65: "HTTPS"}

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
RCODE_NXDOMAIN = 3


def rr_a(ip: str, ttl: int = 120) -> bytes:
    return b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)


def rr_aaaa(ip: str, ttl: int = 120) -> bytes:
    return b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, ttl, 16) + socket.inet_pton(socket.AF_INET6, ip)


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

    if ROLE == "cn_fallback":
        if qname == "cn-local-test.example" and qtype == 1:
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

    if qname == "overseas-test.example":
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

    if (
        qname == "nx-e2e.example"
        or qname.endswith(".invalid")
        or qname.endswith(".lan")
        or qname.endswith(".home.arpa")
        or (qname.startswith("nx-e2e-") and qname.endswith(".example"))
    ):
        return nxdomain()

    return nxdomain()


def handle_packet(sock: socket.socket, data: bytes, addr):
    parsed = parse_question(data)
    if parsed is None:
        return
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
    resp = build_response(data, qname, qtype, question)
    try:
        sock.sendto(resp, addr)
    except OSError:
        pass


def main():
    def _stop(_sig, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", PORT))
    sock.settimeout(0.2)
    with lock:
        write_stats()
    with open(READY_FILE, "w", encoding="utf-8") as fh:
        fh.write("ready\n")

    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        while not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            pool.submit(handle_packet, sock, data, addr)
    sock.close()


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

cat > "${SEED_CUSTOM_DIR}/hosts.txt" <<'EOF'
# E2E custom hosts entry
192.0.2.10 local.sodadns.test
EOF
cat > "${SEED_CUSTOM_DIR}/force_nocn.txt" <<'EOF'
# E2E forced overseas entries
domain:overseas-test.example
domain:v6only-overseas.example
domain:nx-e2e.example
EOF
cat > "${SEED_CUSTOM_DIR}/force_cn.txt" <<'EOF'
# E2E forced CN entries
domain:cn-local-test.example
EOF
cat > "${SEED_CUSTOM_DIR}/unbound_custom.conf" <<'EOF'
server:
  local-zone: "cn-local-test.example." static
  local-data: "cn-local-test.example. 120 IN A 223.5.5.5"
  local-data: "cn-local-test.example. 120 IN AAAA 2400:3200::1"
  local-zone: "unclassified-cn.example." static
  local-data: "unclassified-cn.example. 120 IN A 223.5.5.5"
  local-zone: "unclassified-overseas.example." static
  local-data: "unclassified-overseas.example. 120 IN A 93.184.216.34"
  local-zone: "unclassified-nx.example." static
  local-zone: "unclassified-nodata.example." static
  local-data: "unclassified-nodata.example. 120 IN TXT \"only-txt\""
  local-zone: "corp-blocked.lan." static
EOF

cp -a "${SEED_CUSTOM_DIR}/." "${DATA_DIR}/custom/"

unset SOCKS5 API_USER API_PASS API_WEBUI CACHE_PERSIST DNSSEC CACHE_SIZE \
      NEG_CACHE_TTL MIN_TTL LAZY_CACHE_TTL QUERY_TIMEOUT LOG_LEVEL \
      UNBOUND_THREADS UNBOUND_OUTGOING_RANGE UNBOUND_NUM_QUERIES \
      CN_FALLBACK_UPSTREAMS SERVE_EXPIRED_TTL SERVE_EXPIRED_REPLY_TTL \
      ALLOW_CLIENTS UNBOUND_IPV6 CUSTOM_FORWARD CUSTOM_FORWARD_TTL SERVER_IP \
      AUTO_FORWARD EXPIRED_FLUSH USE_MARK_DATA CN_TRACKER RULES_TTL SHUFFLE \
      WATCH_CUSTOM GEOIP_URL GEOSITE_URL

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

step "1/20 Verifying sodadns render --validate, custom file preservation, and legacy warning"
"${SODADNS_BIN}" render --validate
for f in hosts.txt force_nocn.txt force_cn.txt unbound_custom.conf; do
  cmp -s "${SEED_CUSTOM_DIR}/${f}" "${DATA_DIR}/custom/${f}" \
    || die "custom/${f} was modified by render"
done
legacy_err="$(RUN_DIR="${WORK_DIR}/legacy-run" SERVER_IP=192.0.2.5 "${SODADNS_BIN}" render 2>&1 >/dev/null)"
grep -qF "sodadns: warning:" <<< "${legacy_err}" \
  || die "expected sodadns: warning: on legacy SERVER_IP, got: ${legacy_err}"
grep -qF "SERVER_IP" <<< "${legacy_err}" \
  || die "expected SERVER_IP in legacy warning, got: ${legacy_err}"
echo "Render validation, custom file preservation, and legacy env warning passed."

step "2/20 Verifying corrupt geoip.dat detection, ValidateAndHeal recovery, and HTTP API"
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

step "3/20 Running sodadns test --quick (LISTEN_ADDR + DNSPORT + localhost. A)"
quick_out="$("${SODADNS_BIN}" test --quick --cn-domain cn-local-test.example)"
printf '%s\n' "${quick_out}"
grep -qF "[PASS] unbound_alive" <<< "${quick_out}" || die "quick test missing [PASS] unbound_alive"
grep -qF "qname=localhost." <<< "${quick_out}" || die "quick test unbound_alive did not query localhost."
grep -qF "[PASS] dns_alive" <<< "${quick_out}" || die "quick test missing [PASS] dns_alive"

step "4/20 Verifying USE_HOSTS=yes (local.sodadns.test -> 192.0.2.10)"
hosts_res="$(python3 "${WORK_DIR}/dns_query.py" 127.0.0.1 "${DNS_PORT}" local.sodadns.test A)"
echo "local.sodadns.test A => ${hosts_res}"
python3 - "${hosts_res}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["rcode"] == 0, f"expected NOERROR, got {res}"
assert "192.0.2.10" in res["ips"], f"expected 192.0.2.10 in {res}"
PY

step "5/20 Verifying P1-1 forced overseas TXT and A cold/warm cache hit"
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

step "6/20 Verifying P1-2 unclassified split-horizon and local-domain isolation"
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
tot_after="$(mock_stat_total "${MOCK_OVERSEAS_STATS}")"
echo "local queries => lan=${loc_lan} home.arpa=${loc_home} ptr=${loc_ptr} (mock_delta=$((tot_after - tot_before)))"
[[ $((tot_after - tot_before)) -eq 0 ]] || die "local/private queries leaked to mock overseas"

step "7/20 Running full sodadns test (7 checks PASS)"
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

step "8/20 Running sodadns bench smoke and clean SIGTERM shutdown"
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

step "9/20 Verifying P1-4 ACL (ALLOW_CLIENTS rejects 127.0.0.1 with REFUSED while keeping localhost. A healthcheck alive)"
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

step "10/20 Verifying P1-5 fallback on Unbound stall/timeout (fallback_unclassified + CNFALL=yes)"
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

step "11/20 Verifying P3 IPv6 modes (IPV6=cn_only and IPV6=cn_prefer_v4)"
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

step "12/20 Verifying P1-3 DNSSEC=yes (root.key bootstrap + Unbound local smoke)"
read -r DS_DNS_PORT DS_UB_PORT DS_API_PORT < <(alloc_ports tcpudp tcpudp tcp)
DS_DATA_DIR="${WORK_DIR}/dnssec-data"
DS_RUN_DIR="${WORK_DIR}/dnssec-run"
mkdir -p "${DS_DATA_DIR}/custom" "${DS_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${DS_DATA_DIR}/custom/"
DATA_DIR="${DS_DATA_DIR}" \
RUN_DIR="${DS_RUN_DIR}" \
DNSPORT="${DS_DNS_PORT}" \
UNBOUND_PORT="${DS_UB_PORT}" \
API_LISTEN="127.0.0.1:${DS_API_PORT}" \
DNSSEC=yes \
CNAUTO=no \
"${SODADNS_BIN}" render --validate

[[ -s "${DS_DATA_DIR}/rules/root.key" ]] || die "DNSSEC=yes did not materialize non-empty root.key"
grep -qF "DNSKEY" "${DS_DATA_DIR}/rules/root.key" || die "root.key does not contain DNSKEY"

DATA_DIR="${DS_DATA_DIR}" \
RUN_DIR="${DS_RUN_DIR}" \
DNSPORT="${DS_DNS_PORT}" \
UNBOUND_PORT="${DS_UB_PORT}" \
API_LISTEN="127.0.0.1:${DS_API_PORT}" \
DNSSEC=yes \
CNAUTO=no \
"${SODADNS_BIN}" run >"${WORK_DIR}/dnssec.log" 2>&1 &
DS_PID="$!"
track_pid "${DS_PID}"
wait_readyz "${DS_PID}" "${DS_API_PORT}" "sodadns DNSSEC=yes"

DS_QUICK_OUT="$(DNSPORT="${DS_DNS_PORT}" UNBOUND_PORT="${DS_UB_PORT}" DNSSEC=yes \
  "${SODADNS_BIN}" test --quick --cn-domain cn-local-test.example)"
printf '%s\n' "${DS_QUICK_OUT}"
grep -qF "[PASS] unbound_alive" <<< "${DS_QUICK_OUT}" || die "DNSSEC quick test missing [PASS] unbound_alive"
grep -qF "[PASS] dns_alive" <<< "${DS_QUICK_OUT}" || die "DNSSEC quick test missing [PASS] dns_alive"

stop_clean_and_verify "${DS_PID}" "${DS_RUN_DIR}" "sodadns DNSSEC=yes" 1
echo "DNSSEC=yes root.key bootstrap, validator quick test, and clean shutdown verified."

step "13/20 Verifying CUSTOM_FORWARD, CUSTOM_FORWARD_TTL=120, AUTO_FORWARD=yes, force_forward.txt, and non-lazy FakeIP expiry"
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

step "14/20 Verifying MIN_TTL=30 floor lifting, RULES_TTL=7, and force_ttl_rules.txt shorthand forms"
read -r TTL_DNS_PORT TTL_UB_PORT TTL_API_PORT < <(alloc_ports tcpudp tcpudp tcp)
TTL_DATA_DIR="${WORK_DIR}/ttl-data"
TTL_RUN_DIR="${WORK_DIR}/ttl-run"
mkdir -p "${TTL_DATA_DIR}/custom" "${TTL_RUN_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${TTL_DATA_DIR}/custom/"
cat >> "${TTL_DATA_DIR}/custom/force_nocn.txt" <<'EOF'
domain:short-ttl.example
EOF
cat >> "${TTL_DATA_DIR}/custom/unbound_custom.conf" <<'EOF'
  local-zone: "exact-live.example." static
  local-zone: "hotreload-nocn.example." static
  local-data: "hotreload-nocn.example. 60 IN A 223.5.5.5"
  local-zone: "hot-static.example." static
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

step "15/20 Verifying WATCH_CUSTOM=yes live hot-reload (API on: provider, TTL rules, runtime-bad hosts/force_cn rejection, Unbound SIGHUP)"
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

step "16/20 Verifying WATCH_CUSTOM=yes under default API_ENABLE=no (touch noop, bad-edit rejection, clean restart)"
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

step "17/20 Verifying RR-P1-1 LKG reboot recovery, live render --validate non-clobber, private-IP & pure-blocking local-zone, and CGNAT reverse isolation"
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

step "18/20 Verifying PR-2 GEOIP_URL/GEOSITE_URL mirror update, corrupt rejection, provider reload, and cache flush"
read -r RU_DNS_PORT RU_UB_PORT RU_API_PORT RU_HTTP_PORT < <(alloc_ports tcpudp tcpudp tcp tcp)
RU_DATA_DIR="${WORK_DIR}/ru-data"
RU_RUN_DIR="${WORK_DIR}/ru-run"
RU_MIRROR_DIR="${WORK_DIR}/ru-mirror"
mkdir -p "${RU_DATA_DIR}/custom" "${RU_RUN_DIR}" "${RU_MIRROR_DIR}"
cp -a "${SEED_CUSTOM_DIR}/." "${RU_DATA_DIR}/custom/"
cat >> "${RU_DATA_DIR}/custom/unbound_custom.conf" <<'EOF'
  local-zone: "rule-update-e2e.example." static
  local-data: "rule-update-e2e.example. 120 IN A 93.184.216.34"
EOF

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

step "19/20 Verifying PR-3 multi-address LISTEN_ADDR binding (127.0.0.1,::1)"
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

step "20/20 Verifying PR-4 status.json, sodadns status --json, and SIGHUP reload under WATCH_CUSTOM=no"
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
python3 - "${st_ok_json}" "${ST_PID}" <<'PY'
import json, sys
st = json.loads(sys.argv[1])
expected_pid = int(sys.argv[2])
assert st["healthy"] is True, f"expected healthy=true: {st}"
assert st["state"] == "healthy", f"expected state=healthy: {st}"
assert st["boot_mode"] == "normal", f"expected boot_mode=normal: {st}"
assert st["lkg_active"] is False, f"expected lkg_active=false: {st}"
assert st["watch_custom"] is False, f"expected watch_custom=false: {st}"
assert st["controller_pid"] == expected_pid, f"expected controller_pid={expected_pid}: {st}"
assert st.get("unbound_pid", 0) > 0 and st.get("oxidns_pid", 0) > 0, f"expected live child PIDs: {st}"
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

E2E_FAILED=0
printf '\nALL LIVE E2E CHECKS PASSED\n'
