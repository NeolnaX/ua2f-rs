#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RENDER_PY="$SCRIPT_DIR/render_report.py"

ROUTER="root@192.168.23.1"
ROUTER_IP=""
BUILD_DIR="${BENCH_BUILD_DIR:-/tmp/ua2f-router-bench-build}"
OUT_DIR="/tmp/ua2f-router-bench-results-$(date +%Y%m%d-%H%M%S)"
MODES_ARG="all"
SCALE="full"
LAN_IFACE="br-lan"
DRY_RUN=0
USE_MUX=1

usage() {
    cat <<EOF
Usage: $0 [options]
Options:
  --router <user@host>   Router SSH target (default: root@192.168.23.1)
  --router-ip <ip>       Router LAN IP for traffic target (default: derived from --router)
  --build-dir <dir>      Directory with built bench_srv_aarch64 & bench_cli (default: /tmp/ua2f-router-bench-build)
  --out-dir <dir>        Output directory for results.json, report.md & raw logs
  --modes <all|csv>      Modes to run: direct,ebpf_default,nfq_only,ebpf_l3_l4,full_desync (default: all)
  --scale <full|quick>   Workload scale: full (default) or quick (smoke)
  --lan-iface <iface>    Router LAN bridge interface (default: br-lan)
  --no-mux               Disable SSH ControlMaster multiplexing
  --dry-run              Print configuration and exit without touching router
  -h, --help             Show this help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --router) shift; ROUTER="$1" ;;
        --router-ip) shift; ROUTER_IP="$1" ;;
        --build-dir) shift; BUILD_DIR="$1" ;;
        --out-dir) shift; OUT_DIR="$1" ;;
        --modes) shift; MODES_ARG="$1" ;;
        --scale) shift; SCALE="$1" ;;
        --lan-iface) shift; LAN_IFACE="$1" ;;
        --no-mux) USE_MUX=0 ;;
        --dry-run) DRY_RUN=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

if [ -z "$ROUTER_IP" ]; then
    ROUTER_IP="${ROUTER#*@}"
fi

if [ "$MODES_ARG" = "all" ]; then
    MODES_LIST=("direct" "ebpf_default" "nfq_only" "ebpf_l3_l4" "full_desync")
else
    IFS=',' read -r -a MODES_LIST <<< "$MODES_ARG"
fi

for m in "${MODES_LIST[@]}"; do
    case "$m" in
        direct|ebpf_default|nfq_only|ebpf_l3_l4|full_desync) ;;
        *) echo "error: unknown mode '$m'" >&2; exit 2 ;;
    esac
done

case "$SCALE" in
    full)
        KA1K_CONC=128; KA1K_WARMUP=10000; KA1K_REQS=50000
        KA64K_CONC=128; KA64K_WARMUP=2000; KA64K_REQS=20000
        CPS_CONC=64; CPS_WARMUP=1000; CPS_REQS=5000
        SPLIT_CONC=32; SPLIT_WARMUP=500; SPLIT_REQS=4000
        CLOSE_CONC=16; CLOSE_WARMUP=0; CLOSE_REQS=128
        IPERF_TIME=5
        ;;
    quick)
        KA1K_CONC=32; KA1K_WARMUP=500; KA1K_REQS=2000
        KA64K_CONC=32; KA64K_WARMUP=200; KA64K_REQS=1000
        CPS_CONC=16; CPS_WARMUP=100; CPS_REQS=500
        SPLIT_CONC=16; SPLIT_WARMUP=100; SPLIT_REQS=500
        CLOSE_CONC=8; CLOSE_WARMUP=0; CLOSE_REQS=16
        IPERF_TIME=3
        ;;
    *)
        echo "error: invalid --scale '$SCALE' (expected full or quick)" >&2
        exit 2
        ;;
esac

if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY RUN:"
    echo "  router:    $ROUTER (target IP: $ROUTER_IP, lan: $LAN_IFACE)"
    echo "  build_dir: $BUILD_DIR"
    echo "  out_dir:   $OUT_DIR"
    echo "  scale:     $SCALE"
    echo "  modes:     ${MODES_LIST[*]}"
    echo "  1k_ka:     c=$KA1K_CONC warmup=$KA1K_WARMUP reqs=$KA1K_REQS"
    echo "  64k_ka:    c=$KA64K_CONC warmup=$KA64K_WARMUP reqs=$KA64K_REQS"
    echo "  cps:       c=$CPS_CONC warmup=$CPS_WARMUP reqs=$CPS_REQS"
    echo "  split:     c=$SPLIT_CONC warmup=$SPLIT_WARMUP reqs=$SPLIT_REQS"
    echo "  4m_close:  c=$CLOSE_CONC warmup=$CLOSE_WARMUP reqs=$CLOSE_REQS"
    exit 0
fi

# Ensure binaries are built
if [ ! -x "$BUILD_DIR/bench_srv_aarch64" ] || [ ! -x "$BUILD_DIR/bench_cli" ]; then
    echo "==> Binaries missing in $BUILD_DIR; invoking build.sh..."
    "$SCRIPT_DIR/build.sh" --build-dir "$BUILD_DIR"
fi

BENCH_CLI="$BUILD_DIR/bench_cli"
BENCH_SRV_ARM="$BUILD_DIR/bench_srv_aarch64"

mkdir -p "$OUT_DIR/raw"
RAW_DIR="$OUT_DIR/raw"

SSH_CTL="/tmp/ua2f-bench-ssh-$$.sock"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o StrictHostKeyChecking=accept-new)
if [ "$USE_MUX" -eq 1 ]; then
    SSH_OPTS+=(-o ControlMaster=auto -o "ControlPath=$SSH_CTL" -o ControlPersist=120)
fi

rsh() {
    ssh "${SSH_OPTS[@]}" "$ROUTER" "$@"
}

rcp_to() {
    scp "${SSH_OPTS[@]}" "$1" "${ROUTER}:$2"
}

ROUTER_TOUCHED=0
UCI_BACKUP_READY=0
CLEANUP_DONE=0
ORIG_BACKUP_FILE="/tmp/ua2f.bench.orig.uci.bak"
LEGACY_BACKUP_FILE="/tmp/ua2f.uci.bak"

log() {
    printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"
}

wait_router_tcx_attached() {
    local exclude_pids="$1"
    local max_sec="${2:-25}"
    local t0_ms now_ms elapsed_ms
    t0_ms="$(date +%s%3N)"

    local deadline=$(( $(date +%s) + max_sec ))
    while [ "$(date +%s)" -le "$deadline" ]; do
        if rsh "
            ifidx=\$(cat /sys/class/net/${LAN_IFACE}/ifindex 2>/dev/null) || exit 1
            for c in /proc/[0-9]*/comm; do
                [ -r \"\$c\" ] || continue
                [ \"\$(cat \"\$c\" 2>/dev/null)\" = 'ua2f-core' ] || continue
                p=\"\${c%/comm}\"; p=\"\${p##*/}\"
                skip=0
                for old in ${exclude_pids}; do
                    [ \"\$p\" = \"\$old\" ] && skip=1 && break
                done
                [ \"\$skip\" -eq 1 ] && continue
                for fd in \"/proc/\$p\"/fdinfo/*; do
                    [ -r \"\$fd\" ] || continue
                    grep -Eq '^link_type:[[:space:]]*tcx[[:space:]]*$' \"\$fd\" 2>/dev/null || continue
                    grep -Eq \"^ifindex:[[:space:]]*\${ifidx}[[:space:]]*\$\" \"\$fd\" 2>/dev/null || continue
                    grep -Eq '^attach_type:[[:space:]]*46([[:space:]]|\$)' \"\$fd\" 2>/dev/null || continue
                    exit 0
                done
            done
            exit 1
        "; then
            now_ms="$(date +%s%3N)"
            elapsed_ms=$(( now_ms - t0_ms ))
            awk "BEGIN {printf \"%.3f\", $elapsed_ms / 1000.0}"
            return 0
        fi
        sleep 0.25
    done
    return 1
}

wait_router_nfq_ready() {
    local exclude_pids="$1"
    local max_sec="${2:-12}"
    local deadline=$(( $(date +%s) + max_sec ))
    while [ "$(date +%s)" -le "$deadline" ]; do
        if rsh "
            found=0
            for c in /proc/[0-9]*/comm; do
                [ -r \"\$c\" ] || continue
                [ \"\$(cat \"\$c\" 2>/dev/null)\" = 'ua2f-core' ] || continue
                p=\"\${c%/comm}\"; p=\"\${p##*/}\"
                skip=0
                for old in ${exclude_pids}; do
                    [ \"\$p\" = \"\$old\" ] && skip=1 && break
                done
                [ \"\$skip\" -eq 1 ] && continue
                found=1
            done
            [ \"\$found\" -eq 1 ] || exit 1
            qcnt=\$(wc -l < /proc/net/netfilter/nfnetlink_queue 2>/dev/null || echo 0)
            [ \"\$qcnt\" -ge 4 ]
        "; then
            return 0
        fi
        sleep 0.25
    done
    return 1
}

get_router_ua2f_pids() {
    rsh "
        out=''
        for c in /proc/[0-9]*/comm; do
            [ -r \"\$c\" ] || continue
            [ \"\$(cat \"\$c\" 2>/dev/null)\" = 'ua2f-core' ] || continue
            p=\"\${c%/comm}\"; p=\"\${p##*/}\"
            out=\"\${out}\${out:+ }\$p\"
        done
        printf '%s\n' \"\$out\"
    " 2>/dev/null || true
}

ensure_bench_forward_rules() {
    rsh "
        for h in \$(nft -a list chain inet fw4 forward 2>/dev/null | awk '/ua2f-bench-allow/ {print \$NF}'); do
            nft delete rule inet fw4 forward handle \"\$h\" 2>/dev/null || true
        done
        rej_h=\$(nft -a list chain inet fw4 forward 2>/dev/null | awk '/handle_reject|reject|drop/ {print \$NF; exit}')
        if [ -n \"\$rej_h\" ]; then
            nft insert rule inet fw4 forward position \"\$rej_h\" iifname \"${LAN_IFACE}\" oifname \"veth-wan\" accept comment '\"ua2f-bench-allow\"' 2>/dev/null || true
            nft insert rule inet fw4 forward position \"\$rej_h\" iifname \"veth-wan\" oifname \"${LAN_IFACE}\" ct state established,related accept comment '\"ua2f-bench-allow\"' 2>/dev/null || true
        else
            nft add rule inet fw4 forward iifname \"${LAN_IFACE}\" oifname \"veth-wan\" accept comment '\"ua2f-bench-allow\"' 2>/dev/null || true
            nft add rule inet fw4 forward iifname \"veth-wan\" oifname \"${LAN_IFACE}\" ct state established,related accept comment '\"ua2f-bench-allow\"' 2>/dev/null || true
        fi
    "
}

cleanup() {
    if [ "$CLEANUP_DONE" -eq 1 ]; then
        return
    fi
    CLEANUP_DONE=1
    set +e

    if [ "$ROUTER_TOUCHED" -eq 1 ]; then
        log "==> [CLEANUP] Restoring router state on $ROUTER..."
        rsh "
            if [ -f /tmp/ua_bench_srv.pid ]; then
                kill \$(cat /tmp/ua_bench_srv.pid) 2>/dev/null || true
            fi
            if [ -f /tmp/ua_bench_iperf3.pid ]; then
                kill \$(cat /tmp/ua_bench_iperf3.pid) 2>/dev/null || true
            fi
            for p in \$(ip netns pids ns_wan 2>/dev/null); do
                kill -9 \"\$p\" 2>/dev/null || true
            done
            nft delete table inet ua2f_bench_dnat 2>/dev/null || true
            for h in \$(nft -a list chain inet fw4 forward 2>/dev/null | awk '/ua2f-bench-allow/ {print \$NF}'); do
                nft delete rule inet fw4 forward handle \"\$h\" 2>/dev/null || true
            done
            ip netns del ns_wan 2>/dev/null || true
            ip link del veth-wan 2>/dev/null || true
            rm -f /tmp/ua_bench_srv /tmp/ua_bench_srv.pid /tmp/ua_bench_iperf3.pid /tmp/ua_bench_srv.log /tmp/ua_bench_iperf3.log
        " || true

        if [ "$UCI_BACKUP_READY" -eq 1 ]; then
            local old_pids
            old_pids="$(get_router_ua2f_pids)"
            rsh "
                if [ -f '${ORIG_BACKUP_FILE}' ]; then
                    cp '${ORIG_BACKUP_FILE}' /etc/config/ua2f_rs
                fi
                fw4 reload >/dev/null 2>&1 || true
                /etc/init.d/ua2f-rs restart >/dev/null 2>&1 || true
            " || true

            local orig_en orig_ebpf
            orig_en="$(rsh "uci -q get ua2f_rs.main.enabled || echo 0" 2>/dev/null || echo 0)"
            orig_ebpf="$(rsh "uci -q get ua2f_rs.main.ebpf_enabled || echo 1" 2>/dev/null || echo 1)"
            if [ "$orig_en" = "1" ] && [ "$orig_ebpf" = "1" ]; then
                log "==> [CLEANUP] Waiting for restored ua2f-rs TCX attachment (up to 25s)..."
                local attach_s
                if attach_s="$(wait_router_tcx_attached "$old_pids" 25)"; then
                    log "==> [CLEANUP] Restored ua2f-rs TCX attached cleanly in ${attach_s}s."
                else
                    log "WARNING: Restored ua2f-rs did not show TCX link within 25s; please verify on router."
                fi
            else
                log "==> [CLEANUP] Restored original /etc/config/ua2f_rs (enabled=${orig_en}, ebpf_enabled=${orig_ebpf})."
            fi
        fi
    fi

    if [ "$USE_MUX" -eq 1 ] && [ -S "$SSH_CTL" ]; then
        ssh -O exit -o "ControlPath=$SSH_CTL" "$ROUTER" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

log "==> Checking router SSH connectivity and backing up /etc/config/ua2f_rs..."
ROUTER_UNAME="$(rsh "uname -a")"
ROUTER_CPUS="$(rsh "grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 4")"
ROUTER_MEM_KB="$(rsh "awk '/MemTotal:/ {print \$2}' /proc/meminfo 2>/dev/null || echo 0")"
HAS_ROUTER_IPERF="$(rsh "command -v iperf3 >/dev/null 2>&1 && echo 1 || echo 0")"
HAS_HOST_IPERF="$(command -v iperf3 >/dev/null 2>&1 && echo 1 || echo 0)"

log "    Router: $ROUTER_UNAME (${ROUTER_CPUS} CPUs, ${ROUTER_MEM_KB} kB RAM)"

# Protect original UCI config without ever clobbering an existing original backup
rsh "
    if [ ! -f '${ORIG_BACKUP_FILE}' ]; then
        cp /etc/config/ua2f_rs '${ORIG_BACKUP_FILE}'
    fi
    if [ ! -f '${LEGACY_BACKUP_FILE}' ]; then
        cp '${ORIG_BACKUP_FILE}' '${LEGACY_BACKUP_FILE}'
    fi
"
UCI_BACKUP_READY=1
ROUTER_TOUCHED=1

log "==> Uploading static aarch64 bench_srv to router:/tmp/ua_bench_srv..."
rcp_to "$BENCH_SRV_ARM" "/tmp/ua_bench_srv"
rsh "chmod +x /tmp/ua_bench_srv"

log "==> Setting up isolated ns_wan (198.51.101.2) and DNAT table..."
rsh "
    if [ -f /tmp/ua_bench_srv.pid ]; then kill \$(cat /tmp/ua_bench_srv.pid) 2>/dev/null || true; fi
    if [ -f /tmp/ua_bench_iperf3.pid ]; then kill \$(cat /tmp/ua_bench_iperf3.pid) 2>/dev/null || true; fi
    for p in \$(ip netns pids ns_wan 2>/dev/null); do kill -9 \"\$p\" 2>/dev/null || true; done
    nft delete table inet ua2f_bench_dnat 2>/dev/null || true
    ip netns del ns_wan 2>/dev/null || true
    ip link del veth-wan 2>/dev/null || true

    ip netns add ns_wan
    ip link add veth-wan type veth peer name veth-srv
    ip link set veth-srv netns ns_wan
    ip -n ns_wan link set lo up
    ip -n ns_wan addr add 198.51.101.2/24 dev veth-srv
    ip -n ns_wan link set veth-srv up
    ip -n ns_wan route add default via 198.51.101.1
    ip addr add 198.51.101.1/24 dev veth-wan
    ip link set veth-wan up

    nft -f - <<'NFT_EOF'
table inet ua2f_bench_dnat {
    chain prerouting {
        type nat hook prerouting priority dstnat - 5; policy accept;
        iifname \"${LAN_IFACE}\" ip daddr ${ROUTER_IP} tcp dport 18080 dnat to 198.51.101.2:18080
        iifname \"${LAN_IFACE}\" ip daddr ${ROUTER_IP} tcp dport 18443 dnat to 198.51.101.2:443
        iifname \"${LAN_IFACE}\" ip daddr ${ROUTER_IP} tcp dport 15201 dnat to 198.51.101.2:5201
        iifname \"${LAN_IFACE}\" ip daddr ${ROUTER_IP} udp dport 15201 dnat to 198.51.101.2:5201
    }
    chain postrouting {
        type nat hook postrouting priority srcnat - 5; policy accept;
        oifname \"veth-wan\" masquerade
    }
}
NFT_EOF

    ip netns exec ns_wan /tmp/ua_bench_srv --listen 198.51.101.2:18080 --listen 198.51.101.2:443 >/tmp/ua_bench_srv.log 2>&1 &
    echo \$! > /tmp/ua_bench_srv.pid

    if command -v iperf3 >/dev/null 2>&1; then
        ip netns exec ns_wan iperf3 -s -B 198.51.101.2 -p 5201 >/tmp/ua_bench_iperf3.log 2>&1 &
        echo \$! > /tmp/ua_bench_iperf3.pid
    fi
"
sleep 0.5
ensure_bench_forward_rules

# Quick smoke check of ns_wan reachability via /echo
log "==> Verifying host -> router DNAT -> ns_wan:18080 connectivity..."
python3 - "$ROUTER_IP" <<'PY_CHECK'
import socket, sys
host = sys.argv[1]
s = socket.create_connection((host, 18080), timeout=5)
s.sendall(f"GET /echo HTTP/1.1\r\nHost: {host}:18080\r\nUser-Agent: BenchPreflight/1.0\r\nConnection: close\r\n\r\n".encode())
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
s.close()
if b"200 OK" not in data or b'"ua":' not in data:
    print("preflight failed:", data[:200], file=sys.stderr)
    sys.exit(1)
print("    Preflight OK:", data.split(b"\r\n\r\n", 1)[-1].decode(errors="replace").strip())
PY_CHECK

# Write metadata JSON
python3 - "$RAW_DIR/meta.json" "$ROUTER" "$ROUTER_IP" "$ROUTER_UNAME" "$ROUTER_CPUS" "$ROUTER_MEM_KB" "$SCALE" "${MODES_LIST[@]}" <<'PY_META'
import json, sys
out, router, rip, uname, cpus, mem, scale = sys.argv[1:8]
modes = sys.argv[8:]
with open(out, "w", encoding="utf-8") as f:
    json.dump({
        "router": router,
        "router_ip": rip,
        "router_uname": uname,
        "router_cpus": int(cpus) if cpus.isdigit() else cpus,
        "router_mem_kb": int(mem) if mem.isdigit() else mem,
        "scale": scale,
        "modes": modes,
    }, f, indent=2)
PY_META

configure_mode() {
    local mode="$1"
    local old_pids
    old_pids="$(get_router_ua2f_pids)"

    # Base UCI reset (clean deterministic values for every option)
    local uci_cmds="
uci set ua2f_rs.main.custom_ua=''
uci set ua2f_rs.main.queues='4'
uci set ua2f_rs.main.queue_start='10010'
uci set ua2f_rs.main.lan_iface='${LAN_IFACE}'
uci set ua2f_rs.main.ebpf_dir='ingress'
uci set ua2f_rs.main.handle_fw='1'
uci set ua2f_rs.main.flow_offload='auto'
uci set ua2f_rs.main.flow_devices=''
uci set ua2f_rs.main.bypass_443='1'
uci set ua2f_rs.main.bypass_intranet='1'
uci set ua2f_rs.main.verbose='0'
uci set ua2f_rs.main.ttl='0'
uci set ua2f_rs.main.ipid_zero='0'
uci set ua2f_rs.main.tcp_ts_clear='0'
uci set ua2f_rs.main.tcp_win='0'
uci set ua2f_rs.main.block_quic='0'
uci set ua2f_rs.main.desync_reorder='0'
uci set ua2f_rs.main.desync_reorder_bytes='1500'
uci set ua2f_rs.main.desync_reorder_packets='8'
uci set ua2f_rs.main.desync_inject='0'
uci set ua2f_rs.main.desync_inject_ttl='3'
uci set ua2f_rs.main.desync_ports=''
"
    case "$mode" in
        direct)
            uci_cmds+="
uci set ua2f_rs.main.enabled='0'
uci set ua2f_rs.main.ebpf_enabled='0'
"
            ;;
        ebpf_default)
            uci_cmds+="
uci set ua2f_rs.main.enabled='1'
uci set ua2f_rs.main.ebpf_enabled='1'
"
            ;;
        nfq_only)
            uci_cmds+="
uci set ua2f_rs.main.enabled='1'
uci set ua2f_rs.main.ebpf_enabled='0'
"
            ;;
        ebpf_l3_l4)
            # bypass_intranet=0 ensures br-lan ingress eBPF runs full L3/L4 rewrites before prerouting DNAT
            uci_cmds+="
uci set ua2f_rs.main.enabled='1'
uci set ua2f_rs.main.ebpf_enabled='1'
uci set ua2f_rs.main.bypass_intranet='0'
uci set ua2f_rs.main.ttl='64'
uci set ua2f_rs.main.ipid_zero='1'
uci set ua2f_rs.main.tcp_ts_clear='1'
uci set ua2f_rs.main.tcp_win='65535'
uci set ua2f_rs.main.block_quic='1'
"
            ;;
        full_desync)
            uci_cmds+="
uci set ua2f_rs.main.enabled='1'
uci set ua2f_rs.main.ebpf_enabled='1'
uci set ua2f_rs.main.bypass_intranet='0'
uci set ua2f_rs.main.ttl='64'
uci set ua2f_rs.main.ipid_zero='1'
uci set ua2f_rs.main.tcp_ts_clear='1'
uci set ua2f_rs.main.tcp_win='65535'
uci set ua2f_rs.main.block_quic='1'
uci set ua2f_rs.main.desync_reorder='1'
uci set ua2f_rs.main.desync_reorder_bytes='8'
uci set ua2f_rs.main.desync_reorder_packets='1'
uci set ua2f_rs.main.desync_inject='1'
uci set ua2f_rs.main.desync_inject_ttl='3'
uci set ua2f_rs.main.desync_ports='80,18080'
"
            ;;
    esac

    rsh "
        /etc/init.d/ua2f-rs stop >/dev/null 2>&1 || true
        sleep 0.5
        ${uci_cmds}
        uci commit ua2f_rs
    "

    local marker="UA2F_BENCH_START_${mode}_$$_$(date +%s)"
    CURRENT_MARKER="$marker"
    rsh "logger -t ua2f-bench '${marker}'"

    CURRENT_EBPF_ATTACHED="false"
    CURRENT_EBPF_ATTACH_SEC="null"

    if [ "$mode" = "direct" ]; then
        rsh "fw4 reload >/dev/null 2>&1 || true"
        ensure_bench_forward_rules
        sleep 0.5
        return 0
    fi

    old_pids="$(get_router_ua2f_pids)"
    rsh "/etc/init.d/ua2f-rs start"

    if [ "$mode" = "nfq_only" ]; then
        if wait_router_nfq_ready "$old_pids" 12; then
            log "    [${mode}] Pure NFQUEUE 4-queue workers ready."
        else
            log "WARNING: [${mode}] NFQUEUE workers not confirmed within 12s."
        fi
    else
        local attach_s
        if attach_s="$(wait_router_tcx_attached "$old_pids" 25)"; then
            CURRENT_EBPF_ATTACHED="true"
            CURRENT_EBPF_ATTACH_SEC="$attach_s"
            log "    [${mode}] eBPF TCX attached on ${LAN_IFACE} (attach_type=46) in ${attach_s}s."
        else
            log "WARNING: [${mode}] eBPF TCX NOT attached within 25s (possible verifier rejection / NFQ fallback)!"
        fi
        # Wait for post-start reconcile child (if any) to settle before running traffic
        rsh "
            i=0
            while [ -f /var/run/ua2f-rs.reconcile.pid ] && [ \"\$i\" -lt 20 ]; do
                sleep 0.25
                i=\$((i + 1))
            done
        " || true
    fi

    ensure_bench_forward_rules
    sleep 0.5
}

sample_router_snapshot() {
    local want_proc="$1"
    rsh "
        head -n1 /proc/stat
        if [ '${want_proc}' = '1' ]; then
            pid=''
            for c in /proc/[0-9]*/comm; do
                [ -r \"\$c\" ] || continue
                [ \"\$(cat \"\$c\" 2>/dev/null)\" = 'ua2f-core' ] || continue
                p=\"\${c%/comm}\"; pid=\"\${p##*/}\"
                break
            done
            if [ -n \"\$pid\" ] && [ -r \"/proc/\$pid/stat\" ]; then
                printf 'PROC_STAT:%s\n' \"\$(cat \"/proc/\$pid/stat\")\"
                awk '/^VmRSS:/ {printf \"VM_RSS:%s\n\", \$2} /^VmHWM:/ {printf \"VM_HWM:%s\n\", \$2}' \"/proc/\$pid/status\" 2>/dev/null
            fi
        fi
    "
}

run_workload() {
    local mode="$1"
    local wk_name="$2"
    local cli_mode="$3"
    local path="$4"
    local conc="$5"
    local warmup="$6"
    local reqs="$7"
    local out_json="$8"

    local want_proc=1
    [ "$mode" = "direct" ] && want_proc=0

    log "    [${mode}] Running ${wk_name} (mode=${cli_mode}, path=${path}, c=${conc}, warmup=${warmup}, reqs=${reqs})..."

    local snap_before snap_after t0_ms t1_ms wall_sec
    snap_before="$(sample_router_snapshot "$want_proc")"
    t0_ms="$(date +%s%3N)"

    local cli_out
    cli_out="$("$BENCH_CLI" \
        --host "$ROUTER_IP" \
        --port 18080 \
        --mode "$cli_mode" \
        --path "$path" \
        --concurrency "$conc" \
        --warmup "$warmup" \
        --requests "$reqs" \
        --json)"

    t1_ms="$(date +%s%3N)"
    snap_after="$(sample_router_snapshot "$want_proc")"
    wall_sec="$(awk "BEGIN {printf \"%.6f\", ($t1_ms - $t0_ms) / 1000.0}")"

    local b_stat a_stat b_proc a_proc rss_kb hwm_kb
    b_stat="$(printf '%s\n' "$snap_before" | head -n1)"
    a_stat="$(printf '%s\n' "$snap_after" | head -n1)"
    b_proc="$(printf '%s\n' "$snap_before" | sed -n 's/^PROC_STAT://p' | head -n1)"
    a_proc="$(printf '%s\n' "$snap_after" | sed -n 's/^PROC_STAT://p' | head -n1)"
    rss_kb="$(printf '%s\n' "$snap_after" | sed -n 's/^VM_RSS://p' | head -n1)"
    hwm_kb="$(printf '%s\n' "$snap_after" | sed -n 's/^VM_HWM://p' | head -n1)"

    local cpu_json
    cpu_json="$(python3 "$RENDER_PY" calc-cpu \
        --before-stat "$b_stat" \
        --after-stat "$a_stat" \
        --before-proc "$b_proc" \
        --after-proc "$a_proc" \
        --wall-sec "$wall_sec" \
        --user-hz 100 \
        --rss-kb "$rss_kb" \
        --hwm-kb "$hwm_kb")"

    python3 - "$out_json" "$cli_out" "$cpu_json" <<'PY_WK'
import json, sys
out_path, cli_s, cpu_s = sys.argv[1:4]
cli = json.loads(cli_s)
cpu = json.loads(cpu_s)
with open(out_path, "w", encoding="utf-8") as f:
    json.dump({"cli": cli, "cpu": cpu}, f, indent=2)
lat = cli.get("latency_ms", {})
srv = cli.get("server_stats", {})
print(
    f"      -> {cli['req_per_sec']:.1f} req/s | {cli['mbps']:.2f} Mbps | "
    f"avg={lat.get('avg',0):.2f}ms p95={lat.get('p95',0):.2f}ms p99={lat.get('p99',0):.2f}ms | "
    f"err={cli['errors']} | procCPU={cpu.get('proc_cpu_pct')}% sysCPU={cpu.get('sys_cpu_pct')}% (softirq={cpu.get('sys_softirq_pct')}%) | "
    f"UA={srv.get('rewritten_f',0)}/{srv.get('total',0)} ({srv.get('ua_rewrite_pct',0):.1f}%)"
)
PY_WK
}

run_iperf3() {
    local mode="$1"
    local out_json="$2"

    if [ "$HAS_ROUTER_IPERF" != "1" ] || [ "$HAS_HOST_IPERF" != "1" ]; then
        log "    [${mode}] Skipping iperf3 (router=${HAS_ROUTER_IPERF}, host=${HAS_HOST_IPERF})."
        echo '{"skipped":true,"mbps":null,"conntrack_offload_peak":null}' > "$out_json"
        return 0
    fi

    log "    [${mode}] Running iperf3 -P 4 -t ${IPERF_TIME} + conntrack OFFLOAD probe..."
    local probe_file="$RAW_DIR/offload_probe_${mode}.txt"
    rm -f "$probe_file"
    (
        sleep 2
        rsh "conntrack -L 2>/dev/null | grep -c OFFLOAD || true" > "$probe_file" 2>/dev/null || echo 0 > "$probe_file"
    ) &
    local probe_pid=$!

    local ipf_raw="$RAW_DIR/iperf3_${mode}.json"
    if ! timeout $((IPERF_TIME + 15)) iperf3 -c "$ROUTER_IP" -p 15201 -P 4 -t "$IPERF_TIME" -J > "$ipf_raw" 2>/dev/null; then
        echo '{}' > "$ipf_raw"
    fi
    wait "$probe_pid" 2>/dev/null || true
    local post_offload mid_offload
    mid_offload="$(tr -dc '0-9' < "$probe_file" 2>/dev/null || echo 0)"
    [ -z "$mid_offload" ] && mid_offload=0
    post_offload="$(rsh "conntrack -L 2>/dev/null | grep -c OFFLOAD || true" 2>/dev/null | tr -dc '0-9' || echo 0)"
    [ -z "$post_offload" ] && post_offload=0

    python3 - "$ipf_raw" "$out_json" "$mid_offload" "$post_offload" <<'PY_IPF'
import json, sys
raw_p, out_p, mid_s, post_s = sys.argv[1:5]
mid, post = int(mid_s or 0), int(post_s or 0)
mbps = None
try:
    d = json.loads(open(raw_p, encoding="utf-8").read())
    end = d.get("end", {})
    bps = (end.get("sum_received") or end.get("sum_sent") or {}).get("bits_per_second")
    if bps is not None:
        mbps = round(float(bps) / 1e6, 2)
except Exception:
    pass
res = {
    "skipped": False,
    "mbps": mbps,
    "conntrack_offload_mid": mid,
    "conntrack_offload_post": post,
    "conntrack_offload_peak": max(mid, post),
}
with open(out_p, "w", encoding="utf-8") as f:
    json.dump(res, f, indent=2)
print(f"      -> iperf3: {mbps} Mbps | conntrack OFFLOAD peak={res['conntrack_offload_peak']} (mid={mid}, post={post})")
PY_IPF
}

stop_and_capture_logs() {
    local mode="$1"
    local marker="$2"
    local log_out="$3"
    local parsed_out="$4"

    if [ "$mode" != "direct" ]; then
        rsh "
            /etc/init.d/ua2f-rs stop >/dev/null 2>&1 || true
            i=0
            while [ \"\$i\" -lt 20 ]; do
                alive=0
                for c in /proc/[0-9]*/comm; do
                    [ -r \"\$c\" ] || continue
                    [ \"\$(cat \"\$c\" 2>/dev/null)\" = 'ua2f-core' ] && alive=1 && break
                done
                [ \"\$alive\" -eq 0 ] && break
                sleep 0.25
                i=\$((i + 1))
            done
        " || true
        sleep 0.3
    fi

    rsh "logread 2>/dev/null | awk '/${marker}/{flag=1; next} flag'" > "$log_out" 2>/dev/null || true
    python3 "$RENDER_PY" parse-logs --log-file "$log_out" > "$parsed_out"
}

# Main benchmark matrix execution loop
for mode in "${MODES_LIST[@]}"; do
    log "====================================================================="
    log "==> Starting Mode: ${mode}"
    log "====================================================================="

    configure_mode "$mode"

    run_workload "$mode" "1k_keepalive"  "keepalive" "/1k"  "$KA1K_CONC"  "$KA1K_WARMUP"  "$KA1K_REQS"  "$RAW_DIR/wk_${mode}_1k_keepalive.json"
    run_workload "$mode" "64k_keepalive" "keepalive" "/64k" "$KA64K_CONC" "$KA64K_WARMUP" "$KA64K_REQS" "$RAW_DIR/wk_${mode}_64k_keepalive.json"
    run_workload "$mode" "cps"           "cps"       "/cps" "$CPS_CONC"   "$CPS_WARMUP"   "$CPS_REQS"   "$RAW_DIR/wk_${mode}_cps.json"
    run_workload "$mode" "split"         "split"     "/1k"  "$SPLIT_CONC" "$SPLIT_WARMUP" "$SPLIT_REQS" "$RAW_DIR/wk_${mode}_split.json"
    run_workload "$mode" "4m_close"      "close"     "/4m"  "$CLOSE_CONC" "$CLOSE_WARMUP" "$CLOSE_REQS" "$RAW_DIR/wk_${mode}_4m_close.json"
    run_iperf3   "$mode" "$RAW_DIR/iperf3_${mode}_summary.json"

    stop_and_capture_logs "$mode" "$CURRENT_MARKER" "$RAW_DIR/log_${mode}.txt" "$RAW_DIR/logs_${mode}.json"

    python3 - "$RAW_DIR" "$mode" "$CURRENT_EBPF_ATTACHED" "$CURRENT_EBPF_ATTACH_SEC" <<'PY_MERGE_MODE'
import json, pathlib, sys
raw_dir = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
ebpf_attached = sys.argv[3] == "true"
ebpf_sec = None if sys.argv[4] == "null" else float(sys.argv[4])

workloads = {}
for wk in ("1k_keepalive", "64k_keepalive", "cps", "split", "4m_close"):
    p = raw_dir / f"wk_{mode}_{wk}.json"
    if p.exists():
        workloads[wk] = json.loads(p.read_text(encoding="utf-8"))

ipf_p = raw_dir / f"iperf3_{mode}_summary.json"
logs_p = raw_dir / f"logs_{mode}.json"

doc = {
    "mode": mode,
    "ebpf_attached": ebpf_attached,
    "ebpf_attach_sec": ebpf_sec,
    "workloads": workloads,
    "iperf3": json.loads(ipf_p.read_text(encoding="utf-8")) if ipf_p.exists() else None,
    "logs": json.loads(logs_p.read_text(encoding="utf-8")) if logs_p.exists() else None,
}
(raw_dir / f"mode_{mode}.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
PY_MERGE_MODE
done

log "==> Rendering final results.json and report.md..."
python3 "$RENDER_PY" render \
    --raw-dir "$RAW_DIR" \
    --json-out "$OUT_DIR/results.json" \
    --md-out "$OUT_DIR/report.md"

log "==> Benchmark suite finished!"
log "    JSON:   $OUT_DIR/results.json"
log "    Report: $OUT_DIR/report.md"
