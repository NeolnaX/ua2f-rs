#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${BENCH_BUILD_DIR:-/tmp/uarf-router-bench-build}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --build-dir)
            shift
            [ "$#" -gt 0 ] || { echo "error: --build-dir requires a path" >&2; exit 2; }
            BUILD_DIR="$1"
            ;;
        -h|--help)
            echo "Usage: $0 [--build-dir <DIR>]"
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 2
            ;;
    esac
    shift
done

echo "==> [1/5] Shell & Python syntax checks..."
bash -n "$SCRIPT_DIR/build.sh"
bash -n "$SCRIPT_DIR/run_router_bench.sh"
bash -n "$SCRIPT_DIR/selftest.sh"
bash "$SCRIPT_DIR/test_lifecycle.sh"
PYTHONDONTWRITEBYTECODE=1 python3 "$SCRIPT_DIR/test_verify_readiness.py"
PYTHONDONTWRITEBYTECODE=1 python3 -c "import ast, pathlib, sys; ast.parse(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))" "$SCRIPT_DIR/render_report.py"
# Also test run_router_bench.sh --dry-run (never touches router)
"$SCRIPT_DIR/run_router_bench.sh" --dry-run --modes all >/dev/null
echo "    OK: all scripts pass syntax & dry-run checks"

echo "==> [2/5] Building suite (including static aarch64 ELF INTERP=0 verification)..."
"$SCRIPT_DIR/build.sh" --build-dir "$BUILD_DIR"

# Pick two free local TCP ports to test multi-port --listen
read -r PORT1 PORT2 < <(python3 - <<'PY_PORTS'
import socket
sockets = []
ports = []
for _ in range(2):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1])
    sockets.append(s)
for s in sockets:
    s.close()
print(ports[0], ports[1])
PY_PORTS
)

SRV_PID=""
TMP_DIR="$(mktemp -d "${BUILD_DIR}/selftest-XXXXXX")"
cleanup() {
    set +e
    if [ -n "$SRV_PID" ]; then
        kill "$SRV_PID" 2>/dev/null || true
        wait "$SRV_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "==> [3/5] Starting bench_srv_host on 127.0.0.1:${PORT1} and 127.0.0.1:${PORT2}..."
"$BUILD_DIR/bench_srv_host" \
    --listen "127.0.0.1:${PORT1}" \
    --listen "127.0.0.1:${PORT2}" > "$TMP_DIR/srv.log" 2>&1 &
SRV_PID=$!

# Wait for server ready
for _ in $(seq 1 40); do
    if python3 - "$PORT1" <<'PY_WAIT' 2>/dev/null
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.5)
s.close()
PY_WAIT
    then
        break
    fi
    sleep 0.1
done

echo "==> [4/5] Verifying /echo, /__reset, /__stats (multi-port + all-'F' detection) and all 4 bench_cli modes..."
python3 - "$PORT1" "$PORT2" <<'PY_API'
import json, socket, sys

def req(port, path, ua="TestAgent/1.0"):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    raw = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: {ua}\r\nConnection: close\r\n\r\n"
    s.sendall(raw.encode())
    buf = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    hdr, body = buf.split(b"\r\n\r\n", 1)
    assert b"200 OK" in hdr, f"bad status on {path}: {hdr!r}"
    return body

p1, p2 = int(sys.argv[1]), int(sys.argv[2])

# Reset & verify multi-port /echo
assert json.loads(req(p1, "/__reset")) == {"ok": True}
e1 = json.loads(req(p1, "/echo/test", ua="Mozilla/5.0"))
assert e1["ua"] == "Mozilla/5.0" and e1["ua_len"] == 11 and e1["all_f"] is False and e1["path"] == "/echo/test", e1

e2 = json.loads(req(p2, "/echo/port2", ua="FFFFFFFFFF"))
assert e2["ua"] == "FFFFFFFFFF" and e2["ua_len"] == 10 and e2["all_f"] is True and e2["path"] == "/echo/port2", e2

# Verify all-'F' vs leaked accounting across both ports
body_1k = req(p1, "/1k/f-check", ua="FFFFFFFFFFFF")
assert len(body_1k) == 1024
body_64k = req(p2, "/64k/leak-check", ua="NotRewritten/1.0")
assert len(body_64k) == 65536

st = json.loads(req(p1, "/__stats"))
assert st["total"] == 2 and st["rewritten_f"] == 1 and st["leaked"] == 1, st
assert st["last_ua"] == "NotRewritten/1.0", st
print("    OK: /echo, /__reset, /__stats, multi-port listen, all-'F' detection verified")
PY_API

BENCH_CLI="$BUILD_DIR/bench_cli"

run_cli_check() {
    local label="$1"
    shift
    local expected_reqs="$1"
    shift
    local expected_min_bytes="$1"
    shift
    local out
    out="$("$BENCH_CLI" --host 127.0.0.1 --port "$PORT1" --json "$@")"
    python3 - "$label" "$expected_reqs" "$expected_min_bytes" "$out" <<'PY_CHECK'
import json, sys
label, exp_reqs, exp_bytes, raw = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
d = json.loads(raw)
assert d["ok"] == exp_reqs, f"{label}: ok={d['ok']} != {exp_reqs}"
assert d["errors"] == 0, f"{label}: errors={d['errors']}"
assert d["req_per_sec"] > 0 and d["mbps"] > 0, d
assert d["bytes_recv"] >= exp_bytes, f"{label}: bytes_recv={d['bytes_recv']} < {exp_bytes}"
lat = d["latency_ms"]
assert 0 <= lat["min"] <= lat["p50"] <= lat["p95"] <= lat["p99"] <= lat["max"], lat
st = d["server_stats"]
assert st["enabled"] is True and st["total"] == exp_reqs and st["leaked"] == exp_reqs, st
print(f"    OK [{label}]: {d['req_per_sec']:.1f} req/s | {d['mbps']:.2f} Mbps | p50={lat['p50']:.3f}ms p99={lat['p99']:.3f}ms | srv={st['total']}/{exp_reqs} last_ua={st['last_ua']}")
PY_CHECK
}

run_cli_check "keepalive-1k"  4000 4096000  --mode keepalive --path /1k  --concurrency 128 --warmup 500 --requests 4000
run_cli_check "keepalive-64k" 400  26214400 --mode keepalive --path /64k --concurrency 64  --warmup 50  --requests 400
run_cli_check "cps"           400  102400   --mode cps       --path /cps --concurrency 32  --warmup 50  --requests 400
run_cli_check "split"         400  409600   --mode split     --path /1k  --concurrency 32  --warmup 50  --requests 400
run_cli_check "close-4m"      16   67108864 --mode close     --path /4m  --concurrency 8   --warmup 0   --requests 16

echo "==> [5/5] Unit-testing render_report.py (calc-cpu, parse-logs, render) and verifying zero repo pollution..."
PYTHONDONTWRITEBYTECODE=1 python3 - "$SCRIPT_DIR/render_report.py" "$TMP_DIR" <<'PY_REP'
import json, pathlib, subprocess, sys

render_py = sys.argv[1]
tmp = pathlib.Path(sys.argv[2])

# 1. calc-cpu
cpu_raw = subprocess.check_output([
    "python3", render_py, "calc-cpu",
    "--before-stat", "cpu  1000 0 500 8000 0 100 400 0 0 0",
    "--after-stat",  "cpu  1100 0 600 8500 0 150 650 0 0 0",
    "--before-proc", "1234 (uarf-core) S 1 1 1 0 -1 4194304 0 0 0 0 10 5 0 0 20 0 5 0 100 0 0",
    "--after-proc",  "1234 (uarf-core) S 1 1 1 0 -1 4194304 0 0 0 0 35 30 0 0 20 0 5 0 100 0 0",
    "--wall-sec", "2.0", "--user-hz", "100", "--rss-kb", "784", "--hwm-kb", "812"
], text=True)
cpu = json.loads(cpu_raw)
assert cpu["proc_ticks_delta"] == 50 and cpu["proc_cpu_pct"] == 25.0, cpu
assert cpu["sys_cpu_pct"] == 50.0 and cpu["sys_softirq_pct"] == 25.0, cpu

# 2. parse-logs
log_f = tmp / "sample.log"
log_f.write_text(
    "Nov 30 10:00:01 OWRT [uarf-core] eBPF TC stats (br-lan ingress): seen=590228, ua_rewritten=82004, fallback_to_nfq=4000, ttl_rewritten=100, ipid_zeroed=100, tcp_ts_cleared=50, tcp_win_rewritten=50, quic_blocked=0\n"
    "Nov 30 10:00:02 OWRT [uarf-core] shutdown stats: packets=4512, l0_empty=512, l1_hits=0, not_http(43)=0, keepalive(44)=4000, close_offload(45)=128, ua_rewritten=4000, l3_mutated=0, ttl_rewritten=0, ipid_zeroed=0, tcp_ts_cleared=0, tcp_win_rewritten=0, quic_blocked=0, desync_reordered=128, desync_injected=0, ct_destroyed=0, active_sessions=0\n",
    encoding="utf-8"
)
parsed = json.loads(subprocess.check_output(["python3", render_py, "parse-logs", "--log-file", str(log_f)], text=True))
assert parsed["ebpf_tc_stats"]["ua_rewritten"] == 82004 and parsed["ebpf_tc_stats"]["fallback_to_nfq"] == 4000, parsed
assert parsed["shutdown_stats"]["close_offload(45)"] == 128 and parsed["shutdown_stats"]["desync_reordered"] == 128, parsed

# 3. render
raw_dir = tmp / "raw"
raw_dir.mkdir()
(raw_dir / "meta.json").write_text(json.dumps({
    "router": "root@192.168.23.1", "router_ip": "192.168.23.1",
    "router_uname": "Linux OWRT 6.18.60 aarch64", "router_cpus": 4,
    "router_mem_kb": 494200, "scale": "quick", "modes": ["ebpf_default"]
}), encoding="utf-8")
(raw_dir / "mode_ebpf_default.json").write_text(json.dumps({
    "mode": "ebpf_default", "ebpf_attached": True, "ebpf_attach_sec": 11.42,
    "workloads": {
        "1k_keepalive": {
            "cli": {"req_per_sec": 26211.0, "mbps": 272.17, "errors": 0, "concurrency": 32,
                    "latency_ms": {"avg": 4.8, "p50": 4.7, "p95": 5.5, "p99": 6.1},
                    "server_stats": {"enabled": True, "total": 50000, "rewritten_f": 50000, "leaked": 0, "ua_rewrite_pct": 100.0}},
            "cpu": cpu
        }
    },
    "iperf3": {"skipped": False, "mbps": 941.0, "conntrack_offload_peak": 5},
    "logs": parsed
}), encoding="utf-8")

json_out = tmp / "results.json"
md_out = tmp / "report.md"
subprocess.check_call(["python3", render_py, "render", "--raw-dir", str(raw_dir), "--json-out", str(json_out), "--md-out", str(md_out)])
assert json_out.exists() and md_out.exists()
md_text = md_out.read_text(encoding="utf-8")
assert "26,211.0" in md_text and "11.42 s" in md_text and "941.00 Mbps" in md_text
assert "1 KiB Keep-Alive (32c)" in md_text and "(128c)" not in md_text
assert "bypass_intranet=1" not in md_text and "启动至挂载观测耗时" in md_text
print("    OK: render_report.py calc-cpu, parse-logs, and render verified")
PY_REP

# Verify zero target/ or ELF binaries inside scripts/router_bench/
if [ -d "$SCRIPT_DIR/target" ] || [ -d "$SCRIPT_DIR/bench_srv/target" ] || [ -d "$SCRIPT_DIR/bench_cli/target" ] || [ -d "$SCRIPT_DIR/__pycache__" ]; then
    echo "error: found target/ or __pycache__/ directory inside scripts/router_bench/!" >&2
    exit 1
fi

echo ""
echo "==> ALL SELFTESTS PASSED! (zero residue, zero repo pollution)"
