#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/neon/ua2f-rs"
SRV_PID=""
UA2F_PID=""

cleanup() {
  if [ -n "$UA2F_PID" ]; then
    kill -TERM "$UA2F_PID" 2>/dev/null || true
    wait "$UA2F_PID" 2>/dev/null || true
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

ip netns exec ns_server python3 "$ROOT/scripts/echo_server.py" 8080 >/tmp/ua2f_echo.log 2>&1 &
SRV_PID=$!
ip netns exec ns_router "$ROOT/target/release/ua2f-core" -v >/tmp/ua2f_core.log 2>&1 &
UA2F_PID=$!
sleep 0.5

python3 "$ROOT/scripts/verify_e2e.py" "$UA2F_PID"

echo "=== nft ruleset counters ==="
ip netns exec ns_router nft list chain inet ua2f_lab forward
ip netns exec ns_router nft list chain inet ua2f_lab postrouting_mangle

kill -TERM "$UA2F_PID" 2>/dev/null || true
wait "$UA2F_PID" 2>/dev/null || true
UA2F_PID=""

echo "=== ua2f-core log ==="
cat /tmp/ua2f_core.log
