#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/neon/uarf"
SRV_PID=""
UARF_PID=""

cleanup() {
  if [ -n "$UARF_PID" ]; then
    kill -TERM "$UARF_PID" 2>/dev/null || true
    wait "$UARF_PID" 2>/dev/null || true
  fi
  if [ -n "$SRV_PID" ]; then
    kill -TERM "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  bash "$ROOT/scripts/lab_netns.sh" down >/dev/null 2>&1 || true
}
trap cleanup EXIT

bash "$ROOT/scripts/lab_netns.sh" down >/dev/null 2>&1 || true
bash "$ROOT/scripts/lab_netns.sh" up
ip netns exec ns_router nft -f "$ROOT/scripts/lab_nftables.nft"

ip netns exec ns_server python3 "$ROOT/scripts/echo_server.py" 8080 >/tmp/uarf_echo.log 2>&1 &
SRV_PID=$!
ip netns exec ns_router "$ROOT/target/release/uarf-core" -v >/tmp/uarf_core.log 2>&1 &
UARF_PID=$!
sleep 0.5

python3 "$ROOT/scripts/verify_e2e.py" "$UARF_PID"

echo "=== nft ruleset counters ==="
ip netns exec ns_router nft list chain inet uarf_lab forward
ip netns exec ns_router nft list chain inet uarf_lab postrouting_mangle

kill -TERM "$UARF_PID" 2>/dev/null || true
wait "$UARF_PID" 2>/dev/null || true
UARF_PID=""

echo "=== uarf-core log ==="
cat /tmp/uarf_core.log
