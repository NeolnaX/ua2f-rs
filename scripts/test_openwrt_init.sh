#!/bin/sh
# POSIX shell tests for openwrt/ua2f-rs/files/ua2f-rs.init and 95-ua2f-rs.hotplug.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
INIT_FILE="$ROOT/openwrt/ua2f-rs/files/ua2f-rs.init"
HOTPLUG_FILE="$ROOT/openwrt/ua2f-rs/files/95-ua2f-rs.hotplug"

# 1. Syntax checks and canonical single-source assertions
sh -n "$INIT_FILE"
sh -n "$HOTPLUG_FILE"

if [ -e "$ROOT/scripts/openwrt/ua2f-rs.init" ]; then
	echo "FAIL: duplicate scripts/openwrt/ua2f-rs.init should not exist" >&2
	exit 1
fi
if [ -e "$ROOT/scripts/openwrt/99-ua2f-offload.nft" ]; then
	echo "FAIL: obsolete scripts/openwrt/99-ua2f-offload.nft should not exist" >&2
	exit 1
fi

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

assert_eq() {
	if [ "$1" != "$2" ]; then
		fail "expected '$2', got '$1' (${3:-assertion})"
	fi
}

assert_contains() {
	case "$1" in
		*"$2"*) ;;
		*) fail "expected output to contain '$2' (${3:-assertion}); got: $1" ;;
	esac
}

assert_not_contains() {
	case "$1" in
		*"$2"*) fail "expected output NOT to contain '$2' (${3:-assertion}); got: $1" ;;
	esac
}

setup_sandbox() {
	SANDBOX="$TMP_ROOT/$1"
	mkdir -p "$SANDBOX/sys/class/net" "$SANDBOX/run"
	UA2F_RUNTIME_NFT="$SANDBOX/run/ua2f-rs.nft"
	UA2F_FW4_PATCHED_FLAG="$SANDBOX/run/ua2f-rs.fw4_patched"
	UA2F_SYSFS_NET="$SANDBOX/sys/class/net"
	UA2F_PROG="$SANDBOX/ua2f-core"
	UA2F_EBPF_OBJ="$SANDBOX/ua2f-ebpf"
	UA2F_FW_INIT="$SANDBOX/no-such-firewall-init"
	export UA2F_RUNTIME_NFT UA2F_FW4_PATCHED_FLAG UA2F_SYSFS_NET UA2F_PROG UA2F_EBPF_OBJ UA2F_FW_INIT

	NFT_LOG="$SANDBOX/nft.log"
	LOG_FILE="$SANDBOX/syslog.log"
	FW4_CHAIN="$SANDBOX/fw4_forward.rules"
	FW4_NEXT_HANDLE_FILE="$SANDBOX/fw4_next_handle"
	PROCD_CMD_FILE="$SANDBOX/procd.cmd"
	: > "$NFT_LOG"
	: > "$LOG_FILE"
	: > "$FW4_CHAIN"
	: > "$PROCD_CMD_FILE"
	echo "10" > "$FW4_NEXT_HANDLE_FILE"

	MOCK_FW4_PRESENT=1
	MOCK_FW4_FT_PRESENT=1
	MOCK_FW4_DEFAULT_OFFLOAD=1
	MOCK_NFT_INSERT_FAIL=0
	MOCK_NFT_HW_FAIL=0
	MOCK_NFT_SW_FAIL=0
	MOCK_NFT_ALL_FAIL=0
	MOCK_WAN_ROUTE="default via 100.64.0.1 dev pppoe-wan"

	UCI_enabled=1
	UCI_custom_ua=""
	UCI_queues=4
	UCI_queue_start=10010
	UCI_lan_iface="br-lan"
	UCI_ebpf_enabled=1
	UCI_ebpf_dir="ingress"
	UCI_handle_fw=1
	UCI_bypass_443=1
	UCI_bypass_intranet=1
	UCI_flow_offload="auto"
	UCI_flow_devices=""
	UCI_verbose=0
	UCI_ttl=0
	UCI_ipid_zero=0
	UCI_tcp_ts_clear=0
	UCI_tcp_win=0
	UCI_block_quic=0
	UCI_desync_reorder=0
	UCI_desync_reorder_bytes=1500
	UCI_desync_reorder_packets=8
	UCI_desync_inject=0
	UCI_desync_inject_ttl=3
	UCI_desync_ports=""

	reset_fw4_chain

	# Source init script with overridden env vars
	. "$INIT_FILE"
}

reset_fw4_chain() {
	: > "$FW4_CHAIN"
	if [ "$MOCK_FW4_PRESENT" -eq 1 ] && [ "$MOCK_FW4_DEFAULT_OFFLOAD" -eq 1 ]; then
		local h
		h="$(cat "$FW4_NEXT_HANDLE_FILE")"
		echo "$((h + 1))" > "$FW4_NEXT_HANDLE_FILE"
		printf 'meta l4proto { tcp, udp } flow offload @ft # handle %s\n' "$h" >> "$FW4_CHAIN"
	fi
}

logger() {
	printf '%s\n' "$*" >> "$LOG_FILE"
}

fw4() {
	if [ "${1:-}" = "reload" ]; then
		printf 'fw4 reload\n' >> "$NFT_LOG"
		reset_fw4_chain
		return 0
	fi
	return 1
}

ip() {
	if [ "${1:-}" = "-4" ] && [ "${2:-}" = "route" ]; then
		printf '%s\n' "$MOCK_WAN_ROUTE"
		return 0
	fi
	return 1
}

nft() {
	printf 'nft %s\n' "$*" >> "$NFT_LOG"

	if [ "${1:-}" = "list" ] && [ "${2:-}" = "flowtable" ] && [ "${3:-}" = "inet" ] && [ "${4:-}" = "fw4" ] && [ "${5:-}" = "ft" ]; then
		[ "$MOCK_FW4_PRESENT" -eq 1 ] && [ "$MOCK_FW4_FT_PRESENT" -eq 1 ]
		return $?
	fi

	if [ "${1:-}" = "list" ] && [ "${2:-}" = "table" ] && [ "${3:-}" = "inet" ] && [ "${4:-}" = "fw4" ]; then
		[ "$MOCK_FW4_PRESENT" -eq 1 ]
		return $?
	fi

	if [ "${1:-}" = "list" ] && [ "${2:-}" = "chain" ] && [ "${3:-}" = "inet" ] && [ "${4:-}" = "fw4" ] && [ "${5:-}" = "forward" ]; then
		[ "$MOCK_FW4_PRESENT" -eq 1 ]
		return $?
	fi

	if [ "${1:-}" = "-a" ] && [ "${2:-}" = "list" ] && [ "${3:-}" = "chain" ] && [ "${4:-}" = "inet" ] && [ "${5:-}" = "fw4" ] && [ "${6:-}" = "forward" ]; then
		[ "$MOCK_FW4_PRESENT" -eq 1 ] || return 1
		cat "$FW4_CHAIN"
		return 0
	fi

	if [ "${1:-}" = "insert" ] && [ "${2:-}" = "rule" ] && [ "${3:-}" = "inet" ] && [ "${4:-}" = "fw4" ] && [ "${5:-}" = "forward" ]; then
		[ "$MOCK_NFT_INSERT_FAIL" -eq 0 ] || return 1
		shift 5
		local h tmp
		h="$(cat "$FW4_NEXT_HANDLE_FILE")"
		echo "$((h + 1))" > "$FW4_NEXT_HANDLE_FILE"
		tmp="$SANDBOX/fw4_chain.tmp"
		{
			printf '%s # handle %s\n' "$*" "$h"
			cat "$FW4_CHAIN"
		} > "$tmp"
		mv "$tmp" "$FW4_CHAIN"
		return 0
	fi

	if [ "${1:-}" = "delete" ] && [ "${2:-}" = "rule" ] && [ "${3:-}" = "inet" ] && [ "${4:-}" = "fw4" ] && [ "${5:-}" = "forward" ] && [ "${6:-}" = "handle" ]; then
		local target_h="${7:-}"
		local tmp="$SANDBOX/fw4_chain.tmp"
		awk -v h="$target_h" '$NF != h { print }' "$FW4_CHAIN" > "$tmp"
		mv "$tmp" "$FW4_CHAIN"
		return 0
	fi

	if [ "${1:-}" = "delete" ] && [ "${2:-}" = "table" ] && [ "${3:-}" = "inet" ] && [ "${4:-}" = "ua2f_rs" ]; then
		rm -f "$SANDBOX/loaded_ua2f_rs.nft"
		return 0
	fi

	if [ "${1:-}" = "-f" ]; then
		local src="${2:-}"
		local content_file="$SANDBOX/nft_input.tmp"
		if [ "$src" = "-" ]; then
			cat > "$content_file"
		else
			cp "$src" "$content_file"
		fi
		if [ "$MOCK_NFT_ALL_FAIL" -eq 1 ]; then
			echo "Error: simulated kernel nfqueue missing" >&2
			return 1
		fi
		if [ "$MOCK_NFT_HW_FAIL" -eq 1 ] && grep -q 'flags offload;' "$content_file"; then
			echo "Error: Could not process rule: EOPNOTSUPP hardware offload" >&2
			return 1
		fi
		if [ "$MOCK_NFT_SW_FAIL" -eq 1 ] && grep -q 'flowtable ft' "$content_file"; then
			echo "Error: Could not process rule: No such file or directory pppoe-wan" >&2
			return 1
		fi
		cp "$content_file" "$SANDBOX/loaded_ua2f_rs.nft"
		return 0
	fi

	return 0
}

# UCI + procd mocks
UCI_enabled=1
UCI_custom_ua=""
UCI_queues=4
UCI_queue_start=10010
UCI_lan_iface="br-lan"
UCI_ebpf_enabled=1
UCI_ebpf_dir="ingress"
UCI_handle_fw=1
UCI_bypass_443=1
UCI_bypass_intranet=1
UCI_flow_offload="auto"
UCI_flow_devices=""
UCI_verbose=0

config_load() { :; }
config_get() {
	local var="$1" _sec="$2" opt="$3" def="${4:-}"
	eval "local val=\"\${UCI_${opt}:-__UNSET__}\""
	if [ "$val" = "__UNSET__" ]; then
		eval "$var=\"\$def\""
	else
		eval "$var=\"\$val\""
	fi
}
config_get_bool() {
	config_get "$@"
}
procd_open_instance() { : > "$PROCD_CMD_FILE"; }
procd_set_param() { printf 'set %s\n' "$*" >> "$PROCD_CMD_FILE"; }
procd_append_param() { printf 'append %s\n' "$*" >> "$PROCD_CMD_FILE"; }
procd_close_instance() { printf 'closed\n' >> "$PROCD_CMD_FILE"; }
procd_add_reload_trigger() { :; }
modprobe() { :; }

# --- Test 2: discover_flow_devices with DSA bridge + PPPoE lower device + filtering ---
setup_sandbox "discover"
mkdir -p "$UA2F_SYSFS_NET/br-lan/brif/lan1" \
	"$UA2F_SYSFS_NET/br-lan/brif/lan2" \
	"$UA2F_SYSFS_NET/br-lan/brif/wlan0" \
	"$UA2F_SYSFS_NET/br-lan/brif/docker0" \
	"$UA2F_SYSFS_NET/pppoe-wan/lower_eth1"
DEVS="$(discover_flow_devices "br-lan")"
assert_eq "$DEVS" "lan1, lan2, eth1" "DSA bridge slaves + PPPoE lower L2 resolution"

# Tunnel WAN excluded
MOCK_WAN_ROUTE="default dev wg0"
DEVS_WG="$(discover_flow_devices "br-lan")"
assert_eq "$DEVS_WG" "lan1, lan2" "WireGuard tunnel WAN excluded from flowtable"

# --- Test 3: UCI input validation blocks CWE-74 nft injection & invalid queue ranges ---
setup_sandbox "security"
if setup_firewall "10010" "10013" "1" "1" "software" "" 'br-lan" } return; }'; then
	fail "setup_firewall accepted hostile lan_iface"
fi
[ ! -e "$UA2F_RUNTIME_NFT" ] || fail "hostile lan_iface must not write RUNTIME_NFT"

if setup_firewall "10010" "10013" "1" "1" "software" 'eth0" }; drop;' "br-lan"; then
	fail "setup_firewall accepted hostile flow_devices quote/brace injection"
fi
if setup_firewall "10010" "10013" "1" "1" "software" 'eth0; tcp dport 80 accept' "br-lan"; then
	fail "setup_firewall accepted semicolon token in flow_devices"
fi
if setup_firewall "10010" "10013" "1" "1" "software" '*' "br-lan"; then
	fail "setup_firewall accepted wildcard glob in flow_devices"
fi
if setup_firewall "10010" "65536" "1" "1" "none" "" "br-lan"; then
	fail "setup_firewall accepted q_end > 65535"
fi
if setup_firewall "abc" "10013" "1" "1" "none" "" "br-lan"; then
	fail "setup_firewall accepted non-numeric q_start"
fi

UCI_queue_start=65534
UCI_queues=4
if start_service; then
	fail "start_service accepted queue_end > 65535"
fi
UCI_queue_start=10010
UCI_queues=4

# --- Test 4: patch_fw4_flowtable inserts BEFORE deleting fw4 handle & mode transitions ---
setup_sandbox "fw4_lifecycle"
setup_firewall "10010" "10013" "1" "1" "auto" "" "br-lan"
[ -f "$UA2F_FW4_PATCHED_FLAG" ] || fail "FW4_PATCHED_FLAG must be set after auto patch"
assert_contains "$(cat "$FW4_CHAIN")" "ua2f-rs-ft: offload inspected non-HTTP" "ua2f-rs-ft rule inserted"
assert_not_contains "$(cat "$FW4_CHAIN")" "flow offload @ft" "fw4 unconditional offload removed"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "flowtable ft" "ua2f_rs skips duplicate flowtable when fw4 patched"

# Verify insert happened before delete in NFT_LOG
FIRST_INSERT_LINE="$(awk '/nft insert rule inet fw4 forward/ {print NR; exit}' "$NFT_LOG")"
FIRST_DELETE_LINE="$(awk '/nft delete rule inet fw4 forward handle/ {print NR; exit}' "$NFT_LOG")"
if [ -z "$FIRST_INSERT_LINE" ] || [ -z "$FIRST_DELETE_LINE" ] || [ "$FIRST_INSERT_LINE" -ge "$FIRST_DELETE_LINE" ]; then
	fail "patch_fw4_flowtable must insert ua2f-rs-ft rules BEFORE deleting fw4 handle"
fi

# Switch auto -> software via reload_fw: must clean stale ua2f-rs-ft rules and keep FW4_PATCHED_FLAG
mkdir -p "$UA2F_SYSFS_NET/eth0"
UCI_lan_iface="eth0"
UCI_flow_offload="software"
MOCK_WAN_ROUTE="default via 192.0.2.1 dev eth1"
reload_fw
assert_not_contains "$(cat "$FW4_CHAIN")" "ua2f-rs-ft" "software mode removed stale ua2f-rs-ft rules"
[ -f "$UA2F_FW4_PATCHED_FLAG" ] || fail "FW4_PATCHED_FLAG must stay set when switching auto -> software so stop restores fw4"
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "flowtable ft" "software mode loads ua2f_rs flowtable"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "flags offload;" "software mode omits hardware flags offload"

# Switch software -> none via reload_fw: no flowtable in ua2f_rs, fw4 stays unpatched/disabled
UCI_flow_offload="none"
reload_fw
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "flowtable ft" "none mode omits flowtable"
[ -f "$UA2F_FW4_PATCHED_FLAG" ] || fail "FW4_PATCHED_FLAG preserved across reload_fw -> none"

# stop_service -> cleanup_firewall restores fw4 via fw4 reload and clears flag
stop_service
[ ! -e "$UA2F_FW4_PATCHED_FLAG" ] || fail "cleanup_firewall must remove FW4_PATCHED_FLAG"
[ ! -e "$UA2F_RUNTIME_NFT" ] || fail "cleanup_firewall must remove RUNTIME_NFT"
assert_contains "$(cat "$FW4_CHAIN")" "flow offload @ft" "cleanup_firewall restored fw4 default offload rule"

# Fresh start in 'none' mode when fw4 has active unconditional offload must delete fw4 offload rule
setup_sandbox "fresh_none"
setup_firewall "10010" "10010" "1" "1" "none" "" "br-lan"
assert_not_contains "$(cat "$FW4_CHAIN")" "flow offload @ft" "fresh none mode removes fw4 unconditional offload"
[ -f "$UA2F_FW4_PATCHED_FLAG" ] || fail "fresh none mode marks FW4_PATCHED_FLAG when deleting fw4 offload rule"
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "queue num 10010 bypass" "single queue emits scalar queue num"

# --- Test 5: patch_fw4_flowtable insert failure preserves/restores fw4 offload ---
setup_sandbox "fw4_insert_fail"
mkdir -p "$UA2F_SYSFS_NET/eth0"
MOCK_WAN_ROUTE="default via 192.0.2.1 dev eth1"
MOCK_NFT_INSERT_FAIL=1
setup_firewall "10010" "10013" "1" "1" "hardware" "" "eth0"
[ ! -e "$UA2F_FW4_PATCHED_FLAG" ] || fail "failed fw4 patch must not leave FW4_PATCHED_FLAG"
assert_contains "$(cat "$FW4_CHAIN")" "flow offload @ft" "failed fw4 patch preserved/reloaded fw4 default offload"
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "flags offload;" "fell back to ua2f_rs hardware flowtable"

# --- Test 6: setup_firewall nft -f three-tier fallback preserves postrouting_mangle (#1) ---
setup_sandbox "nft_fallback"
MOCK_FW4_PRESENT=0
MOCK_NFT_HW_FAIL=1
MOCK_NFT_SW_FAIL=1
setup_firewall "10010" "10013" "1" "1" "hardware" "eth0, eth1" "br-lan"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "flowtable ft" "stripped broken flowtable after hw+sw failure"
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "chain postrouting_mangle" "retained postrouting_mangle NFQUEUE chain"
assert_contains "$(cat "$LOG_FILE")" "falling back to NFQUEUE-only ruleset" "logged flowtable fallback warning"

# Complete nft failure returns non-zero and aborts start_service
setup_sandbox "nft_total_fail"
MOCK_FW4_PRESENT=0
MOCK_NFT_ALL_FAIL=1
UCI_flow_offload="none"
if start_service; then
	fail "start_service should fail when even NFQUEUE postrouting_mangle nft -f fails"
fi
[ ! -s "$PROCD_CMD_FILE" ] || fail "procd instance must not start when setup_firewall fails"
assert_contains "$(cat "$LOG_FILE")" "failed to load ua2f_rs nftables ruleset" "logged fatal nft error"

# --- Test 7: 95-ua2f-rs.hotplug behavior ---
HOTPLUG_MOCK="$TMP_ROOT/mock_init.sh"
HOTPLUG_LOG="$TMP_ROOT/hotplug.log"
: > "$HOTPLUG_LOG"
cat > "$HOTPLUG_MOCK" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$HOTPLUG_LOG"
exit 0
EOF
chmod 0755 "$HOTPLUG_MOCK"

ACTION="ifdown" UA2F_INIT_SCRIPT="$HOTPLUG_MOCK" sh "$HOTPLUG_FILE"
assert_eq "$(wc -l < "$HOTPLUG_LOG" | tr -d ' ')" "0" "ifdown ignored by hotplug"

ACTION="ifup" UA2F_INIT_SCRIPT="$HOTPLUG_MOCK" sh "$HOTPLUG_FILE"
assert_contains "$(cat "$HOTPLUG_LOG")" "reload_fw" "ifup triggers reload_fw when running"

# --- Test 8: L3/L4 & Desync UCI validation, nftables rules, and flow_offload auto-downgrade ---
setup_sandbox "l3_desync"
UCI_ttl=64
UCI_ipid_zero=1
UCI_tcp_ts_clear=1
UCI_tcp_win=65535
UCI_block_quic=1
UCI_desync_reorder=1
UCI_desync_reorder_bytes=1500
UCI_desync_reorder_packets=8
UCI_desync_inject=1
UCI_desync_inject_ttl=3
UCI_desync_ports="80,443"
UCI_flow_offload="auto"
start_service
assert_not_contains "$(cat "$FW4_CHAIN")" "ua2f-rs-ft" "ttl/ipid_zero auto-downgrades flow_offload to none"
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "meta mark 0x200cf counter return" "bypasses desync inject mark"
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "udp dport 443" "emits QUIC UDP/443 drop rule"
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "meta l4proto tcp ct direction reply tcp flags & (syn | ack) == (syn | ack) counter queue num 10010-10013 bypass" "emits reply-direction SYN-ACK queue rule for desync_inject"
REPLY_SYNACK_LINE="$(awk '/ct direction reply tcp flags/ {print NR; exit}' "$SANDBOX/loaded_ua2f_rs.nft")"
OIFNAME_LINE="$(awk '/oifname \{/ {print NR; exit}' "$SANDBOX/loaded_ua2f_rs.nft")"
ORIG_QUEUE_LINE="$(awk '/ct direction original counter queue num/ {print NR; exit}' "$SANDBOX/loaded_ua2f_rs.nft")"
if [ -z "$REPLY_SYNACK_LINE" ] || [ -z "$OIFNAME_LINE" ] || [ "$REPLY_SYNACK_LINE" -ge "$OIFNAME_LINE" ] || [ "$REPLY_SYNACK_LINE" -ge "$ORIG_QUEUE_LINE" ]; then
	fail "reply-direction SYN-ACK queue rule must precede oifname and original-direction queue rules"
fi
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "desync_reorder on port 443 suppresses bypass_443"
assert_contains "$(cat "$PROCD_CMD_FILE")" "--ttl" "procd passes --ttl"
assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-reorder" "procd passes --desync-reorder"

# --- Test 9: desync_inject=0 omits reply-direction rule & block_quic does not leak ---
setup_sandbox "desync_off_isolation"
UCI_block_quic=1
UCI_desync_inject=0
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "ct direction reply" "desync_inject=0 omits reply-direction SYN-ACK rule"
setup_firewall "10010" "10013" "1" "1" "none" "" "br-lan"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "udp dport 443" "direct setup_firewall does not inherit stale block_quic"

# --- Test 10: bypass_443 suppression matrix (#8) ---
# 10a: desync_reorder=1 + empty desync_ports (all ports) suppresses bypass_443
setup_sandbox "bypass443_all_ports"
touch "$UA2F_EBPF_OBJ"
UCI_desync_reorder=1
UCI_desync_ports=""
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "empty desync_ports includes 443 and suppresses bypass_443"

# 10b: desync_reorder=1 + desync_ports='80' (no 443) with eBPF active keeps bypass_443
setup_sandbox "bypass443_port80_only"
touch "$UA2F_EBPF_OBJ"
UCI_desync_reorder=1
UCI_desync_ports="80"
UCI_bypass_443=1
start_service
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "desync_ports='80' keeps bypass_443"
assert_contains "$(cat "$FW4_CHAIN")" "offload HTTPS" "desync_ports='80' keeps fw4 443 offload"

# 10c: ebpf_enabled=0 + tcp_ts_clear=1 suppresses bypass_443
setup_sandbox "bypass443_no_ebpf_l3"
UCI_ebpf_enabled=0
UCI_tcp_ts_clear=1
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "non-eBPF L3/L4 suppresses bypass_443"
assert_not_contains "$(cat "$FW4_CHAIN")" "offload HTTPS" "non-eBPF L3/L4 suppresses fw4 443 offload"

# 10d: ebpf_enabled=1 without eBPF ELF binary + tcp_win=65535 suppresses bypass_443
setup_sandbox "bypass443_missing_ebpf_obj"
UCI_ebpf_enabled=1
UCI_tcp_win=65535
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "missing eBPF binary with tcp_win suppresses bypass_443"

# 10e: ebpf_enabled=1 WITH eBPF ELF binary + ttl=64 keeps bypass_443 (eBPF handles TTL)
setup_sandbox "bypass443_ebpf_ttl"
touch "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=1
UCI_ttl=64
UCI_bypass_443=1
start_service
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "active eBPF with ttl=64 keeps bypass_443"

# --- Test 11: Shared UCI validation & desync_ports allowlist (#6, #9) ---
setup_sandbox "uci_validation"
UCI_ttl=999
if start_service; then
	fail "start_service accepted ttl=999"
fi
if reload_fw; then
	fail "reload_fw accepted ttl=999"
fi
[ ! -s "$PROCD_CMD_FILE" ] || fail "invalid ttl must not start procd"
assert_contains "$(cat "$LOG_FILE")" "invalid ttl '999'" "logged invalid ttl error"

UCI_ttl="abc"
if start_service; then
	fail "start_service accepted non-numeric ttl"
fi
UCI_ttl=0

UCI_tcp_win=70000
if start_service || reload_fw; then
	fail "accepted tcp_win=70000"
fi
UCI_tcp_win=0

UCI_desync_inject_ttl=300
if start_service; then
	fail "start_service accepted desync_inject_ttl=300"
fi
UCI_desync_inject_ttl=3

for bad_ports in "80,abc" "0,80" "80,65536" "80,81,82,83,84,85,86,87,88" '80; rm -rf /'; do
	UCI_desync_ports="$bad_ports"
	if start_service || reload_fw; then
		fail "accepted invalid desync_ports: $bad_ports"
	fi
done
assert_contains "$(cat "$LOG_FILE")" "invalid desync_ports" "logged invalid desync_ports error"

UCI_desync_ports=" 80 , 443 , 80 "
start_service
assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-ports 80,443" "normalized valid desync_ports"

echo "[test_openwrt_init] all init & hotplug assertions passed"
