#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/neon/ua2f-rs"
EBPF_OBJ="$ROOT/ua2f-ebpf/target/bpfel-unknown-none/release/ua2f-ebpf"
BIN="$ROOT/target/release/ua2f-core"
SRV_PID=""
UA2F_PID=""

cleanup() {
  if [ -n "$UA2F_PID" ]; then
    kill -TERM "$UA2F_PID" 2>/dev/null || true
    wait "$UA2F_PID" 2>/dev/null || true
    UA2F_PID=""
  fi
  if [ -n "$SRV_PID" ]; then
    kill -TERM "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
    SRV_PID=""
  fi
  bash "$ROOT/scripts/lab_netns.sh" down >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "========================================================="
echo "[1/3] E2E Verification (TC-01..TC-05) with eBPF TC + NFQ"
echo "========================================================="
bash "$ROOT/scripts/lab_netns.sh" down >/dev/null 2>&1 || true
bash "$ROOT/scripts/lab_netns.sh" up
ip netns exec ns_router nft -f "$ROOT/scripts/lab_nftables.nft"

ip netns exec ns_server python3 "$ROOT/scripts/echo_server.py" 8080 >/tmp/ua2f_echo_ebpf.log 2>&1 &
SRV_PID=$!
ip netns exec ns_router "$BIN" --ebpf "$EBPF_OBJ" --ebpf-iface lan0 --ebpf-dir ingress -v >/tmp/ua2f_ebpf_e2e.log 2>&1 &
UA2F_PID=$!
sleep 0.6

python3 "$ROOT/scripts/verify_e2e.py" "$UA2F_PID"

echo "--- nft ruleset counters (eBPF + NFQ) ---"
ip netns exec ns_router nft list chain inet ua2f_lab postrouting_mangle

kill -TERM "$UA2F_PID" 2>/dev/null || true
wait "$UA2F_PID" 2>/dev/null || true
UA2F_PID=""
kill -TERM "$SRV_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true
SRV_PID=""
echo "--- ua2f-core log (eBPF + NFQ) ---"
cat /tmp/ua2f_ebpf_e2e.log

run_bench_mode() {
  local label="$1"
  shift
  echo ""
  echo "========================================================="
  echo "[TC-06 Benchmark] Mode: $label"
  echo "========================================================="
  bash "$ROOT/scripts/lab_netns.sh" down >/dev/null 2>&1 || true
  bash "$ROOT/scripts/lab_netns.sh" up
  ip netns exec ns_router nft -f "$ROOT/scripts/lab_nftables.nft"

  ip netns exec ns_server python3 "$ROOT/scripts/benchmark_tc06.py" server 8080 >/tmp/ua2f_bench_srv.log 2>&1 &
  SRV_PID=$!
  ip netns exec ns_router "$BIN" "$@" >/tmp/ua2f_bench_core.log 2>&1 &
  UA2F_PID=$!
  sleep 0.6

  echo -n "  [1 KiB]  "
  ip netns exec ns_client python3 "$ROOT/scripts/benchmark_tc06.py" client 10.10.2.2 8080 /1k 128 20
  echo -n "  [64 KiB] "
  ip netns exec ns_client python3 "$ROOT/scripts/benchmark_tc06.py" client 10.10.2.2 8080 /64k 128 10
  echo -n "  [Proc]   "
  python3 "$ROOT/scripts/benchmark_tc06.py" metrics "$UA2F_PID"

  kill -TERM "$UA2F_PID" 2>/dev/null || true
  wait "$UA2F_PID" 2>/dev/null || true
  UA2F_PID=""
  kill -TERM "$SRV_PID" 2>/dev/null || true
  wait "$SRV_PID" 2>/dev/null || true
  SRV_PID=""
  cat /tmp/ua2f_bench_core.log
}

run_bench_mode "Pure NFQUEUE (Stage 1)"
run_bench_mode "eBPF TC Fast-Path + NFQUEUE (Stage 2)" --ebpf "$EBPF_OBJ" --ebpf-iface lan0 --ebpf-dir ingress
