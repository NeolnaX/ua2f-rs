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

# The LuCI form range and the init-script validation must agree, otherwise the
# UI can accept a value that procd/ua2f-core then rejects (or hide a valid one).
JS_VIEW="$ROOT/openwrt/luci-app-ua2f-rs/htdocs/luci-static/resources/view/ua2f_rs.js"
POT_FILE="$ROOT/openwrt/luci-app-ua2f-rs/po/templates/ua2f-rs.pot"
PO_FILE="$ROOT/openwrt/luci-app-ua2f-rs/po/zh_Hans/ua2f-rs.po"
JS_TTL_LINE="$(awk "/'desync_inject_ttl'/ { print NR; exit }" "$JS_VIEW")"
[ -n "$JS_TTL_LINE" ] || {
	echo "FAIL: desync_inject_ttl option not found in $JS_VIEW" >&2
	exit 1
}
JS_INJECT_TTL_MAX="$(sed -n "$((JS_TTL_LINE + 1)),$((JS_TTL_LINE + 5))p" "$JS_VIEW" |
	sed -n "s/.*range(0,\([0-9][0-9]*\)).*/\1/p" | head -n 1)"
INIT_INJECT_TTL_MAX="$(sed -n 's/.*desync_inject_ttl" -gt \([0-9][0-9]*\).*/\1/p' "$INIT_FILE" | head -n 1)"
[ -n "$JS_INJECT_TTL_MAX" ] || {
	echo "FAIL: could not extract desync_inject_ttl range(0,N) from $JS_VIEW" >&2
	exit 1
}
[ -n "$INIT_INJECT_TTL_MAX" ] || {
	echo "FAIL: could not extract desync_inject_ttl 0..N bound from $INIT_FILE" >&2
	exit 1
}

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

# Guard against LuCI/init drift: both must describe the same 0..N range.
assert_eq "$JS_INJECT_TTL_MAX" "$INIT_INJECT_TTL_MAX" \
	"LuCI desync_inject_ttl range(0,N) must match ua2f-rs.init validation 0..N"

assert_not_contains() {
	case "$1" in
		*"$2"*) fail "expected output NOT to contain '$2' (${3:-assertion}); got: $1" ;;
	esac
}

assert_rejects_start_and_reload() {
	if start_service; then
		fail "start_service accepted $1"
	fi
	if reload_fw; then
		fail "reload_fw accepted $1"
	fi
}

setup_sandbox() {
	SANDBOX="$TMP_ROOT/$1"
	mkdir -p "$SANDBOX/sys/class/net" "$SANDBOX/proc" "$SANDBOX/run"
	UA2F_RUNTIME_NFT="$SANDBOX/run/ua2f-rs.nft"
	UA2F_FW4_PATCHED_FLAG="$SANDBOX/run/ua2f-rs.fw4_patched"
	UA2F_SYSFS_NET="$SANDBOX/sys/class/net"
	UA2F_PROC_DIR="$SANDBOX/proc"
	UA2F_PROG="$SANDBOX/ua2f-core"
	UA2F_EBPF_OBJ="$SANDBOX/ua2f-ebpf"
	UA2F_FW_INIT="$SANDBOX/no-such-firewall-init"
	UA2F_RECONCILE_PID_FILE="$SANDBOX/run/ua2f-rs.reconcile.pid"
	UA2F_RECONCILE_TOKEN_FILE="$SANDBOX/run/ua2f-rs.reconcile.token"
	UA2F_RECONCILE_SYNC=1
	UA2F_RECONCILE_DELAY=0
	export UA2F_RUNTIME_NFT UA2F_FW4_PATCHED_FLAG UA2F_SYSFS_NET UA2F_PROC_DIR UA2F_PROG UA2F_EBPF_OBJ UA2F_FW_INIT
	export UA2F_RECONCILE_PID_FILE UA2F_RECONCILE_TOKEN_FILE UA2F_RECONCILE_SYNC UA2F_RECONCILE_DELAY

	NFT_LOG="$SANDBOX/nft.log"
	LOG_FILE="$SANDBOX/syslog.log"
	FW4_CHAIN="$SANDBOX/fw4_forward.rules"
	BRIDGE_FW4_CHAIN="$SANDBOX/bridge_fw4_flow_offload.rules"
	FW4_NEXT_HANDLE_FILE="$SANDBOX/fw4_next_handle"
	PROCD_CMD_FILE="$SANDBOX/procd.cmd"
	: > "$NFT_LOG"
	: > "$LOG_FILE"
	: > "$FW4_CHAIN"
	: > "$BRIDGE_FW4_CHAIN"
	: > "$PROCD_CMD_FILE"
	echo "10" > "$FW4_NEXT_HANDLE_FILE"

	MOCK_FW4_PRESENT=1
	MOCK_FW4_FT_PRESENT=1
	MOCK_FW4_DEFAULT_OFFLOAD=1
	MOCK_BRIDGE_FW4_OFFLOAD=0
	MOCK_NFT_INSERT_FAIL=0
	MOCK_NFT_HW_FAIL=0
	MOCK_NFT_SW_FAIL=0
	MOCK_NFT_ALL_FAIL=0
	MOCK_NFT_DELETE_FAIL=0
	MOCK_WAN_ROUTE="default via 100.64.0.1 dev pppoe-wan"
	MOCK_TC_FILTER_OUTPUT=""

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
	: > "$BRIDGE_FW4_CHAIN"
	if [ "$MOCK_FW4_PRESENT" -eq 1 ] && [ "$MOCK_FW4_DEFAULT_OFFLOAD" -eq 1 ]; then
		local h
		h="$(cat "$FW4_NEXT_HANDLE_FILE")"
		echo "$((h + 1))" > "$FW4_NEXT_HANDLE_FILE"
		printf 'meta l4proto { tcp, udp } flow offload @ft # handle %s\n' "$h" >> "$FW4_CHAIN"
	fi
	if [ "$MOCK_FW4_PRESENT" -eq 1 ] && [ "${MOCK_BRIDGE_FW4_OFFLOAD:-0}" -eq 1 ]; then
		local bh
		bh="$(cat "$FW4_NEXT_HANDLE_FILE")"
		echo "$((bh + 1))" > "$FW4_NEXT_HANDLE_FILE"
		printf 'meta ibrname "br-lan" meta l4proto { tcp, udp } flow add @fb # handle %s\n' "$bh" >> "$BRIDGE_FW4_CHAIN"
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

tc() {
	if [ "${1:-}" = "filter" ] && [ "${2:-}" = "show" ] && [ "${3:-}" = "dev" ] && [ "${5:-}" = "ingress" ]; then
		printf '%s\n' "${MOCK_TC_FILTER_OUTPUT:-}"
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

	if [ "${1:-}" = "-a" ] && [ "${2:-}" = "list" ] && [ "${3:-}" = "chain" ] && [ "${4:-}" = "bridge" ] && [ "${5:-}" = "fw4" ] && [ "${6:-}" = "flow_offload" ]; then
		[ "$MOCK_FW4_PRESENT" -eq 1 ] && [ "${MOCK_BRIDGE_FW4_OFFLOAD:-0}" -eq 1 ] || return 1
		cat "$BRIDGE_FW4_CHAIN"
		return 0
	fi

	if [ "${1:-}" = "delete" ] && [ "${2:-}" = "rule" ] && [ "${3:-}" = "bridge" ] && [ "${4:-}" = "fw4" ] && [ "${5:-}" = "flow_offload" ] && [ "${6:-}" = "handle" ]; then
		local target_h="${7:-}"
		local tmp="$SANDBOX/bridge_fw4_chain.tmp"
		awk -v h="$target_h" '$NF != h { print }' "$BRIDGE_FW4_CHAIN" > "$tmp"
		mv "$tmp" "$BRIDGE_FW4_CHAIN"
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
		[ "$MOCK_NFT_DELETE_FAIL" -eq 0 ] || return 1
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

# Reapplying rules must be atomic, and a failed transaction must retain dispatch.
setup_sandbox "atomic_reload"
start_service
SAVED_RULESET="$(cat "$SANDBOX/loaded_ua2f_rs.nft")"
assert_contains "$SAVED_RULESET" 'add table inet ua2f_rs' "idempotent table creation in transaction"
assert_contains "$SAVED_RULESET" 'delete table inet ua2f_rs' "replacement deletion inside transaction"
assert_not_contains "$(cat "$NFT_LOG")" 'nft delete table inet ua2f_rs' "no standalone delete on setup"
MOCK_NFT_ALL_FAIL=1
if reload_fw; then fail "atomic reload failure accepted"; fi
assert_eq "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "$SAVED_RULESET" "failed reload retains old NFQUEUE table"
assert_eq "$(cat "$UA2F_RUNTIME_NFT")" "$SAVED_RULESET" "failed reload does not publish rejected rules"

# --- Test 2: discover_flow_devices with DSA bridge + PPPoE lower device + filtering ---
for l3_option in ttl ipid_zero; do
	for ebpf in 0 1; do
		setup_sandbox "per_packet_${l3_option}_${ebpf}"
		UCI_ebpf_enabled="$ebpf"
		if [ "$l3_option" = ttl ]; then UCI_ttl=64; else UCI_ipid_zero=1; fi
		start_service
		RULES="$(cat "$SANDBOX/loaded_ua2f_rs.nft")"
		assert_not_contains "$RULES" 'ct direction original ct mark 43 return' "L3 must inspect classified TCP too"
		assert_contains "$RULES" 'meta l4proto udp ct direction original counter queue num 10010-10013' "L3 must inspect UDP"
		assert_not_contains "$RULES" 'flow add' "L3 must not use flow offload"
		assert_not_contains "$RULES" 'tcp dport 443 return' "L3 HTTPS must survive TC attachment loss"
		assert_contains "$RULES" 'ip daddr { 224.0.0.0/4, 255.255.255.255 } return' "WAN broadcast/multicast exemption"
		assert_contains "$RULES" 'ip6 daddr ff00::/8 return' "WAN DHCPv6/multicast exemption"
	done
done

setup_sandbox "ua_only_fastpaths"
start_service
RULES="$(cat "$SANDBOX/loaded_ua2f_rs.nft")"
assert_contains "$RULES" 'ct direction original ct mark 43 return' "UA-only retains non-HTTP bypass"
assert_contains "$RULES" 'tcp dport 443 return' "UA-only retains HTTPS bypass"
assert_not_contains "$RULES" 'meta l4proto udp ct direction original counter queue' "UA-only does not queue UDP"
assert_not_contains "$RULES" ' bypass' "missing NFQUEUE listeners must fail closed"
assert_contains "$(cat "$FW4_CHAIN")" 'offload UDP' "UA-only retains UDP offload"

# rc.common invokes our restart(), then its procd stop/start wrappers. Verify
# dispatch survives the actual stop boundary, including a failed next start.
stop() {
	stop_service
	[ -e "$SANDBOX/loaded_ua2f_rs.nft" ] || fail "restart removed dispatch during stop"
	assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" ' bypass' "restart stop must fail closed"
	printf 'stopped\n' >> "$SANDBOX/restart.log"
}
start() {
	[ -e "$SANDBOX/loaded_ua2f_rs.nft" ] || fail "dispatch missing before new start"
	[ "${MOCK_START_FAIL:-0}" -eq 0 ] || return 1
	start_service
}
setup_sandbox "restart_retains_dispatch"
start_service
restart
assert_contains "$(cat "$SANDBOX/restart.log")" stopped "restart calls stop wrapper"
assert_not_contains "$(cat "$NFT_LOG")" 'nft delete table inet ua2f_rs' "restart never removes dispatch"
MOCK_START_FAIL=1
if restart; then fail "restart swallowed start failure"; fi
[ -e "$SANDBOX/loaded_ua2f_rs.nft" ] || fail "failed restart must retain protection"
MOCK_START_FAIL=0
reload_service
MOCK_NFT_ALL_FAIL=1
STOP_COUNT="$(wc -l < "$SANDBOX/restart.log")"
if restart; then fail "restart accepted failed safe-rule preflight"; fi
assert_eq "$(wc -l < "$SANDBOX/restart.log")" "$STOP_COUNT" "failed preflight must not stop old daemon"
MOCK_NFT_ALL_FAIL=0
printf '%s\n' legacy-token > "$UA2F_RECONCILE_TOKEN_FILE"
UCI_ttl=999
if restart; then fail "restart accepted invalid UCI preflight"; fi
[ -f "$UA2F_RECONCILE_TOKEN_FILE" ] || fail "invalid UCI cancelled the active generation"
UCI_ttl=0
restart
[ ! -e "$UA2F_RECONCILE_TOKEN_FILE" ] || fail "valid restart did not cancel stale reconcile before setup"
stop_service
[ ! -e "$SANDBOX/loaded_ua2f_rs.nft" ] || fail "explicit stop must clean up"
unset -f start stop

# Real procd stop is asynchronous. A replacement must not start until every
# captured old PID disappears, and a stuck owner must leave dispatch in place.
(
	setup_sandbox "restart_async_stop"
	start_service
	mkdir "$UA2F_PROC_DIR/4242"
	printf 'ua2f-core\n' > "$UA2F_PROC_DIR/4242/comm"
	stop() {
		stop_service
		(sleep 0.2; rm "$UA2F_PROC_DIR/4242/comm"; rmdir "$UA2F_PROC_DIR/4242") &
	}
	start() {
		[ ! -d "$UA2F_PROC_DIR/4242" ] || fail "replacement overlaps old queue owner"
		start_service
	}
	restart
	mkdir "$UA2F_PROC_DIR/4242"
	printf 'ua2f-core\n' > "$UA2F_PROC_DIR/4242/comm"
	stop() { stop_service; }
	start() { fail "must not start while old queue owner is stuck"; }
	if restart; then fail "restart accepted stuck queue owner"; fi
	[ -e "$SANDBOX/loaded_ua2f_rs.nft" ] || fail "queue handover timeout removed dispatch"
	assert_contains "$(cat "$LOG_FILE")" 'refusing overlapping queue owners' "bounded handover timeout"
)

for disabled_option in enabled handle_fw; do
	(
		setup_sandbox "restart_disabled_$disabled_option"
		start_service
		eval "UCI_${disabled_option}=0"
		stop() { stop_service; }
		start() { start_service; }
		restart
		[ ! -e "$UA2F_RUNTIME_NFT" ] || fail "$disabled_option=0 restart retained managed rules"
		assert_contains "$(cat "$FW4_CHAIN")" 'flow offload @ft' "disabled restart restores fw4"
	)
done

# Deterministic interleaving: both writers finish generating before either nft
# call reads its input. A shared-path implementation reads the other ruleset.
(
	setup_sandbox "concurrent_nft_inputs"
	disable_fw4_offload() { :; }
	nft() {
		[ "$1" = -f ] || return 1
		[ "$2" != "$UA2F_RUNTIME_NFT" ] || fail "nft opened shared runtime path"
		: > "$SANDBOX/ready-$q_spec"
		local tries=0
		while [ ! -f "$SANDBOX/ready-10010" ] || [ ! -f "$SANDBOX/ready-20020" ]; do
			[ "$tries" -lt 50 ] || return 1
			sleep 0.1
			tries=$((tries + 1))
		done
		cp "$2" "$SANDBOX/input-$q_spec"
	}
	setup_firewall 10010 10010 0 1 none '' br-lan &
	first=$!
	setup_firewall 20020 20020 0 1 none '' br-lan &
	second=$!
	wait "$first" || fail "first concurrent setup failed"
	wait "$second" || fail "second concurrent setup failed"
	assert_contains "$(cat "$SANDBOX/input-10010")" 'queue num 10010' "first input isolated"
	assert_not_contains "$(cat "$SANDBOX/input-10010")" 'queue num 20020' "first input not replaced"
	assert_contains "$(cat "$SANDBOX/input-20020")" 'queue num 20020' "second input isolated"
	assert_eq "$(tail -n 1 "$UA2F_RUNTIME_NFT")" '}' "published runtime file complete"
	assert_eq "$(find "$SANDBOX/run" -name 'ua2f-rs.nft.*' | wc -l | tr -d ' ')" 0 "no temporary ruleset residue"
)

setup_sandbox "reply_and_control_exemptions_without_private_bypass"
UCI_desync_inject=1
UCI_bypass_intranet=0
UCI_ttl=64
UCI_block_quic=1
start_service
RULES="$(cat "$SANDBOX/loaded_ua2f_rs.nft")"
assert_not_contains "$RULES" 'ct direction reply ip saddr' "private reply exemptions honor bypass_intranet=0"
assert_not_contains "$RULES" 'ct direction reply ip6 saddr' "private IPv6 reply exemptions honor bypass_intranet=0"
assert_contains "$RULES" 'queue num 10010-10013 bypass' "optional reply injection retains bypass"
assert_not_contains "$(printf '%s\n' "$RULES" | sed -n '/ct direction original.*queue/p')" ' bypass' "all protected queues remain fail closed"
MCAST_LINE="$(printf '%s\n' "$RULES" | awk '/ip6 daddr ff00/ {print NR}')"
QUIC_LINE="$(printf '%s\n' "$RULES" | awk '/udp dport 443 counter drop/ {print NR}')"
[ "$MCAST_LINE" -lt "$QUIC_LINE" ] || fail "control traffic exemption must precede QUIC block/UDP queue"

# The new argument must survive both hardware and software fallback attempts.
setup_sandbox "per_packet_fallback"
MOCK_FW4_PRESENT=0
MOCK_NFT_HW_FAIL=1
MOCK_NFT_SW_FAIL=1
setup_firewall 10010 10013 0 1 hardware 'eth0, eth1' br-lan 1 1 0 1
RULES="$(cat "$SANDBOX/loaded_ua2f_rs.nft")"
assert_not_contains "$RULES" 'ct direction original ct mark 43 return' "fallback keeps TCP L3 coverage"
assert_contains "$RULES" 'meta l4proto udp ct direction original counter queue' "fallback keeps UDP L3 coverage"
assert_not_contains "$(printf '%s\n' "$RULES" | sed -n '/ct direction original.*queue/p')" ' bypass' "protected fallback queues fail closed"
assert_contains "$RULES" 'tcp sport != 22 counter queue num 10010-10013 bypass' "reply injection does not blackhole on missing listener"
assert_contains "$RULES" 'ct direction reply iifname { "lo", "br-lan", "singtun*", "tun*", "utun*", "Meta" } return' "reply interface exemption"
assert_contains "$RULES" 'ct direction reply ip saddr {' "reply private IPv4 source exemption"
assert_contains "$RULES" 'ct direction reply ip6 saddr {' "reply private IPv6 source exemption"
setup_firewall 10010 10013 1 1 none '' br-lan
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" 'meta l4proto udp ct direction original counter queue' "direct call does not inherit L3 state"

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
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "queue num 10010" "single queue emits scalar queue num"

# --- Test 5: patch_fw4_flowtable insert failure preserves/restores fw4 offload ---
setup_sandbox "fw4_insert_fail"
mkdir -p "$UA2F_SYSFS_NET/eth0"
MOCK_WAN_ROUTE="default via 192.0.2.1 dev eth1"
MOCK_NFT_INSERT_FAIL=1
setup_firewall "10010" "10013" "1" "1" "hardware" "" "eth0"
[ -e "$UA2F_FW4_PATCHED_FLAG" ] || fail "fallback must remember disabled fw4 rules for cleanup"
assert_not_contains "$(cat "$FW4_CHAIN")" "flow offload @ft" "failed fw4 patch must disable ungated offload before fallback"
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
if service_started; then
	fail "rc.common service_started hook swallowed firewall setup failure"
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
RUNTIME_NFT_CONTENT="$(cat "$SANDBOX/loaded_ua2f_rs.nft")"
assert_not_contains "$(cat "$FW4_CHAIN")" "ua2f-rs-ft" "ttl/ipid_zero auto-downgrades flow_offload to none"
assert_contains "$RUNTIME_NFT_CONTENT" "meta mark 0x200cf meta mark set 0 counter return" "clears desync inject skb mark"
assert_contains "$RUNTIME_NFT_CONTENT" "udp dport 443 counter drop" "emits QUIC UDP/443 drop rule"
assert_contains "$RUNTIME_NFT_CONTENT" 'oifname "br-lan" fib saddr type != local fib daddr type != local meta l4proto tcp ct direction reply tcp flags & (syn | ack) == (syn | ack) tcp sport != 22 counter queue num 10010-10013' "emits constrained reply-direction SYN-ACK queue rule for desync_inject"
assert_not_contains "$RUNTIME_NFT_CONTENT" "tcp sport != { 22, 443 }" "explicit desync_ports 443 keeps reply SYN-ACK rule focused on non-SSH traffic"
REPLY_SYNACK_LINE="$(awk '/ct direction reply tcp flags/ {print NR; exit}' "$SANDBOX/loaded_ua2f_rs.nft")"
OIFNAME_LINE="$(awk '/oifname \{/ {print NR; exit}' "$SANDBOX/loaded_ua2f_rs.nft")"
INTRANET_LINE="$(awk '/ip6 daddr \{ ::1\/128/ {print NR; exit}' "$SANDBOX/loaded_ua2f_rs.nft")"
ORIG_QUEUE_LINE="$(awk '/ct direction original counter queue num/ {print NR; exit}' "$SANDBOX/loaded_ua2f_rs.nft")"
if [ -z "$REPLY_SYNACK_LINE" ] || [ -z "$OIFNAME_LINE" ] || [ "$REPLY_SYNACK_LINE" -ge "$OIFNAME_LINE" ] || [ "$REPLY_SYNACK_LINE" -ge "$ORIG_QUEUE_LINE" ]; then
	fail "reply-direction SYN-ACK queue rule must precede oifname and original-direction queue rules"
fi
BLOCK_QUIC_LINE="$(awk '/meta l4proto udp udp dport 443 counter drop/ {print NR; exit}' "$SANDBOX/loaded_ua2f_rs.nft")"
if [ -z "$BLOCK_QUIC_LINE" ] || [ -z "$OIFNAME_LINE" ] || [ -z "$INTRANET_LINE" ] || [ -z "$ORIG_QUEUE_LINE" ] || [ "$BLOCK_QUIC_LINE" -le "$OIFNAME_LINE" ] || [ "$BLOCK_QUIC_LINE" -le "$INTRANET_LINE" ] || [ "$BLOCK_QUIC_LINE" -ge "$ORIG_QUEUE_LINE" ]; then
	fail "block_quic UDP/443 drop must follow oifname/bypass_intranet and precede the original-direction queue"
fi
assert_not_contains "$RUNTIME_NFT_CONTENT" "tcp dport 443 return" "desync_reorder on port 443 suppresses bypass_443"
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
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_desync_reorder=1
UCI_desync_ports=""
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "empty desync_ports includes 443 and suppresses bypass_443"

# 10b: desync_reorder=1 + desync_ports='80' (no 443) with eBPF active keeps bypass_443
setup_sandbox "bypass443_port80_only"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 ua2f_tc_fastpath:[42] direct-action id 42 tag 00 jited'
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

# Timestamp walking is now owned by NFQUEUE even when TC is attached.
setup_sandbox "bypass443_active_ebpf_timestamp"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 ua2f_tc_fastpath:[42] direct-action id 42 tag 00 jited'
UCI_tcp_ts_clear=1
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "TC attached still queues HTTPS SYN timestamp parsing"
assert_not_contains "$(cat "$FW4_CHAIN")" "offload HTTPS" "timestamp parsing prevents uninspected HTTPS offload"

# 10d: ebpf_enabled=1 without eBPF ELF binary + tcp_win=65535 suppresses bypass_443
setup_sandbox "bypass443_missing_ebpf_obj"
UCI_ebpf_enabled=1
UCI_tcp_win=65535
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "missing eBPF binary with tcp_win suppresses bypass_443"

# 10e: attached TC must not remove the crash-safe HTTPS L3 fallback.
setup_sandbox "bypass443_ebpf_ttl"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 ua2f_tc_fastpath:[42] direct-action id 42 tag 00 jited'
UCI_ebpf_enabled=1
UCI_ttl=64
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "active eBPF with ttl=64 retains HTTPS fallback"
reload_fw
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "reload with attached TC retains HTTPS fallback"
[ ! -e "$UA2F_RECONCILE_TOKEN_FILE" ] || fail "start must not launch asynchronous bypass restoration"
MOCK_TC_FILTER_OUTPUT=""
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "TC loss without init cannot expose HTTPS"
assert_contains "$(cat "$PROCD_CMD_FILE")" "--ebpf $UA2F_EBPF_OBJ" "non-empty eBPF object is passed as --ebpf"
assert_contains "$(cat "$PROCD_CMD_FILE")" "--ebpf-dir ingress" "non-empty ingress eBPF object is passed to procd"

# 10f: an empty eBPF object is not a valid ELF and must suppress bypass_443 under ttl=64
setup_sandbox "bypass443_empty_ebpf_obj"
touch "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=1
UCI_ttl=64
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "empty eBPF object with ttl=64 suppresses bypass_443"
assert_not_contains "$(cat "$PROCD_CMD_FILE")" "--ebpf" "empty eBPF object must not be passed to ua2f-core"

# 10g: egress attachment cannot handle ingress TTL, so ttl=64 must suppress bypass_443
setup_sandbox "bypass443_ebpf_egress"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 ua2f_tc_fastpath:[42] direct-action id 42 tag 00 jited'
UCI_ebpf_enabled=1
UCI_ebpf_dir=egress
UCI_ttl=64
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "egress eBPF with ttl=64 suppresses bypass_443 even when a TC program is attached"
assert_contains "$(cat "$PROCD_CMD_FILE")" "--ebpf-dir egress" "procd still passes the configured eBPF direction"

# 10h: bypass_443=1 without explicit 443 in desync_ports excludes reply SYN-ACKs on 443
setup_sandbox "desync_inject_skip443"
UCI_desync_inject=1
UCI_desync_ports="80"
UCI_bypass_443=1
start_service
INJECT_NFT_CONTENT="$(cat "$SANDBOX/loaded_ua2f_rs.nft")"
assert_contains "$INJECT_NFT_CONTENT" 'oifname "br-lan" fib saddr type != local fib daddr type != local meta l4proto tcp ct direction reply tcp flags & (syn | ack) == (syn | ack) tcp sport != { 22, 443 } counter queue num 10010-10013' "reply SYN-ACK injector excludes 443 when bypass_443 is requested"
assert_contains "$INJECT_NFT_CONTENT" "tcp dport 443 return" "normal original-direction 443 traffic remains bypassed"

# 10i: default (unset) desync_ports with bypass_443=1 also excludes 443 from reply SYN-ACKs
setup_sandbox "desync_inject_default_skip443"
UCI_desync_inject=1
UCI_bypass_443=1
start_service
DEFAULT_INJECT_NFT_CONTENT="$(cat "$SANDBOX/loaded_ua2f_rs.nft")"
assert_contains "$DEFAULT_INJECT_NFT_CONTENT" 'oifname "br-lan" fib saddr type != local fib daddr type != local meta l4proto tcp ct direction reply tcp flags & (syn | ack) == (syn | ack) tcp sport != { 22, 443 } counter queue num 10010-10013' "default desync_ports excludes 443 from reply SYN-ACK injector when bypass_443=1"
assert_contains "$DEFAULT_INJECT_NFT_CONTENT" "tcp dport 443 return" "default desync_ports keeps original-direction 443 bypass"

# 10j: bypass_443=0 never excludes 443 from the reply SYN-ACK injector
setup_sandbox "desync_inject_bypass443_off"
UCI_desync_inject=1
UCI_bypass_443=0
start_service
NO443_BYPASS_NFT_CONTENT="$(cat "$SANDBOX/loaded_ua2f_rs.nft")"
assert_contains "$NO443_BYPASS_NFT_CONTENT" 'oifname "br-lan" fib saddr type != local fib daddr type != local meta l4proto tcp ct direction reply tcp flags & (syn | ack) == (syn | ack) tcp sport != 22 counter queue num 10010-10013' "reply SYN-ACK injector only excludes SSH when bypass_443=0"
assert_not_contains "$NO443_BYPASS_NFT_CONTENT" "tcp sport != { 22, 443 }" "bypass_443=0 does not suppress reply SYN-ACKs on 443"
assert_not_contains "$NO443_BYPASS_NFT_CONTENT" "tcp dport 443 return" "bypass_443=0 leaves 443 in the injector path"

# 10k: ebpf_enabled=0 with a non-empty ELF object still suppresses bypass_443 and skips --ebpf
setup_sandbox "bypass443_ebpf_disabled"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=0
UCI_ttl=64
UCI_bypass_443=1
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "disabled eBPF with ttl=64 suppresses bypass_443"
assert_not_contains "$(cat "$PROCD_CMD_FILE")" "--ebpf" "disabled eBPF does not pass --ebpf even when the object exists"

# 10l: static ELF exists but the TC program is NOT attached (verifier rejection /
# old kernel / attach failure -> NFQUEUE fallback). An unrelated bridger_input
# filter must not be mistaken for ua2f: fail closed and force bypass_443=0.
setup_sandbox "bypass443_tc_not_attached"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=1
UCI_ebpf_dir=ingress
UCI_ttl=64
UCI_bypass_443=1
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 bridger_input:[7] direct-action not_in_hw id 7 tag 00 jited'
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "unattached ua2f TC (bridger_input only) must force bypass_443=0"
assert_not_contains "$(cat "$FW4_CHAIN")" "offload HTTPS" "unattached ua2f TC must not leave an fw4 443 offload rule"
[ ! -e "$UA2F_RECONCILE_TOKEN_FILE" ] || fail "unattached TC must not launch bypass restoration"

# 10m: actual TC attachment also retains HTTPS fallback.
setup_sandbox "bypass443_tc_attached"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=1
UCI_ebpf_dir=ingress
UCI_ttl=64
UCI_bypass_443=1
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 ua2f_tc_fastpath:[42] direct-action not_in_hw id 42 tag 00 jited'
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "attached ua2f TC retains HTTPS fallback"
assert_not_contains "$(cat "$LOG_FILE")" "not attached on 'br-lan'" "attached TC does not log a reconcile warning"

# 10n: pure UA mode (has_l3_l4=0) keeps the default bypass_443=1 performance path
# even when no ua2f TC program is attached.
setup_sandbox "bypass443_pure_ua_no_tc"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=1
UCI_ttl=0
UCI_ipid_zero=0
UCI_tcp_ts_clear=0
UCI_tcp_win=0
UCI_bypass_443=1
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 bridger_input:[7] direct-action id 7 jited'
start_service
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "pure UA mode keeps bypass_443=1 without a TC program"
assert_contains "$(cat "$FW4_CHAIN")" "offload HTTPS" "pure UA mode keeps fw4 HTTPS offload"

# 10o: even a manually invoked legacy reconciliation cannot restore bypass.
setup_sandbox "reconcile_restores_bypass443"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ttl=64
UCI_bypass_443=1
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 bridger_input:[7] direct-action id 7 jited'
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "initial start without TC keeps bypass_443=0"
assert_not_contains "$(cat "$FW4_CHAIN")" "offload HTTPS" "initial start without TC keeps fw4 HTTPS off NFQUEUE bypass"
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 ua2f_tc_fastpath:[42] direct-action id 42 jited'
reconcile_ebpf_firewall "br-lan"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "reconcile after attach retains HTTPS fallback"
assert_contains "$(cat "$LOG_FILE")" "refreshing protected firewall" "logged safe TC attach reconciliation"

# 10p: stop_service must kill a pending reconcile child and invalidate its
# generation before cleanup, so a late sleep cannot resurrect the firewall.
setup_sandbox "reconcile_stop_race"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ttl=64
UCI_bypass_443=1
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 bridger_input:[7] direct-action id 7 jited'
UA2F_RECONCILE_SYNC=0
UA2F_RECONCILE_DELAY=30
start_service
# Simulate a pending child left by the previous plugin version on upgrade.
printf '%s\n' legacy-generation > "$UA2F_RECONCILE_TOKEN_FILE"
( reconcile_background_child br-lan legacy-generation ) </dev/null >/dev/null 2>&1 &
WAIT_LOOPS=0
while [ ! -s "$UA2F_RECONCILE_PID_FILE" ] && [ "$WAIT_LOOPS" -lt 50 ]; do
	WAIT_LOOPS=$((WAIT_LOOPS + 1))
	sleep 0.1 2>/dev/null || sleep 1
done
[ -s "$UA2F_RECONCILE_PID_FILE" ] || fail "background reconcile must record its pid"
RECONCILE_PID="$(cat "$UA2F_RECONCILE_PID_FILE")"
kill -0 "$RECONCILE_PID" 2>/dev/null || fail "background reconcile child must be running"
# If the child survived stop it would see the attached TC and reload the fw.
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 ua2f_tc_fastpath:[42] direct-action id 42 jited'
stop_service
wait "$RECONCILE_PID" 2>/dev/null || true
if kill -0 "$RECONCILE_PID" 2>/dev/null; then
	fail "stop_service must kill the pending reconcile child"
fi
[ ! -e "$UA2F_RECONCILE_PID_FILE" ] || fail "stop_service must remove the reconcile pid file"
[ ! -e "$UA2F_RECONCILE_TOKEN_FILE" ] || fail "stop_service must invalidate the reconcile generation token"
[ ! -e "$UA2F_RUNTIME_NFT" ] || fail "a stopped reconcile child must not reload the firewall"
assert_not_contains "$(cat "$LOG_FILE")" "restoring bypass_443" "killed reconcile child must not log a firewall restore"

# --- Test 11: patch_fw4_flowtable removes every matching unconditional fw4 offload handle ---
setup_sandbox "fw4_multi_offload"
printf 'meta l4proto udp flow offload @ft # handle 11\n' >> "$FW4_CHAIN"
printf 'tcp dport 443 flow offload @ft # handle 12\n' >> "$FW4_CHAIN"
echo "13" > "$FW4_NEXT_HANDLE_FILE"
setup_firewall "10010" "10013" "1" "1" "auto" "" "br-lan"
assert_not_contains "$(cat "$FW4_CHAIN")" "flow offload @ft" "removed every unconditional fw4 offload handle"
assert_contains "$(cat "$FW4_CHAIN")" "ua2f-rs-ft: offload inspected non-HTTP" "kept ua2f-rs connmark-gated offload rule after bulk cleanup"
assert_eq "$(grep -c 'nft delete rule inet fw4 forward handle' "$NFT_LOG")" "3" "deleted all three fw4 offload handles"

# --- Test 12: fw4 offload deletion failure rolls back instead of silently succeeding ---
setup_sandbox "fw4_delete_fail"
MOCK_NFT_DELETE_FAIL=1
if setup_firewall "10010" "10013" "1" "1" "auto" "" "br-lan"; then
	fail "fw4 deletion failure must abort unsafe fallback"
fi
[ -e "$UA2F_FW4_PATCHED_FLAG" ] || fail "failed disable must retain cleanup flag"
assert_not_contains "$(cat "$FW4_CHAIN")" "ua2f-rs-ft" "fw4 deletion failure rolled back inserted ua2f-rs rules"
assert_contains "$(cat "$FW4_CHAIN")" "flow offload @ft" "fw4 deletion failure restored fw4 default offload"
[ ! -e "$SANDBOX/loaded_ua2f_rs.nft" ] || fail "must not install fallback with ungated fw4 rule"
assert_contains "$(cat "$LOG_FILE")" "failed to delete fw4 default flow offload rule" "logged fw4 offload deletion failure"

# Multiple unconditional fw4 offload handles must also roll back safely when deletion fails
setup_sandbox "fw4_multi_delete_fail"
printf 'meta l4proto udp flow offload @ft # handle 11\n' >> "$FW4_CHAIN"
printf 'tcp dport 443 flow offload @ft # handle 12\n' >> "$FW4_CHAIN"
echo "13" > "$FW4_NEXT_HANDLE_FILE"
MOCK_NFT_DELETE_FAIL=1
if setup_firewall "10010" "10013" "1" "1" "auto" "" "br-lan"; then
	fail "multi-handle deletion failure must abort unsafe fallback"
fi
[ -e "$UA2F_FW4_PATCHED_FLAG" ] || fail "failed disable must retain cleanup flag"
assert_not_contains "$(cat "$FW4_CHAIN")" "ua2f-rs-ft" "multi-handle deletion failure rolled back inserted ua2f-rs rules"
assert_contains "$(cat "$FW4_CHAIN")" "flow offload @ft" "multi-handle deletion failure restored fw4 default offload"
[ ! -e "$SANDBOX/loaded_ua2f_rs.nft" ] || fail "must not install unsafe multi-handle fallback"
assert_contains "$(cat "$LOG_FILE")" "failed to delete fw4 default flow offload rule" "logged multi-handle fw4 offload deletion failure"
assert_contains "$(cat "$NFT_LOG")" "nft delete rule inet fw4 forward handle 10" "attempted deleting the first fw4 offload handle before rollback"

for mode in none software; do
	setup_sandbox "disable_fail_$mode"
	MOCK_NFT_DELETE_FAIL=1
	if setup_firewall 10010 10013 1 1 "$mode" '' br-lan; then
		fail "$mode must reject failed fw4 disable"
	fi
done

# --- Test 13: block_quic excludes UDP/443 from both fw4 and own flowtable offload ---
setup_sandbox "block_quic_fw4_offload"
UCI_block_quic=1
UCI_flow_offload="auto"
start_service
assert_contains "$(cat "$FW4_CHAIN")" "meta l4proto udp udp dport != 443 ct state established flow add @ft" "fw4 UDP offload excludes QUIC when block_quic=1"
assert_not_contains "$(cat "$FW4_CHAIN")" "meta l4proto udp ct state established flow add @ft" "fw4 UDP offload does not offload QUIC"

setup_sandbox "block_quic_own_chain"
UCI_block_quic=1
UCI_flow_offload="software"
start_service
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "meta l4proto udp udp dport != 443 ct state established flow add @ft counter" "own chain forward UDP offload excludes QUIC when block_quic=1"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "meta l4proto udp ct state established flow add @ft counter" "own chain forward does not offload QUIC"

# --- Test 14: Shared UCI validation & desync_ports allowlist (#6, #9) ---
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

UCI_queue_start=00010
if start_service || reload_fw; then
	fail "accepted queue_start with leading zero"
fi
assert_contains "$(cat "$LOG_FILE")" "invalid non-numeric queue configuration" "logged leading-zero queue_start error"
UCI_queue_start=999999999999999999999999
if start_service || reload_fw; then
	fail "accepted oversized queue_start"
fi
UCI_queue_start=10010

UCI_queues=00004
if start_service; then
	fail "accepted queues with leading zero"
fi
UCI_queues=4

UCI_desync_inject_ttl=9
if start_service; then
	fail "start_service accepted desync_inject_ttl=9"
fi
UCI_desync_inject_ttl=300
if start_service; then
	fail "start_service accepted desync_inject_ttl=300"
fi
UCI_desync_inject_ttl=3

UCI_desync_reorder=1
UCI_desync_reorder_bytes=1048577
if start_service || reload_fw; then
	fail "accepted desync_reorder_bytes above 1048576"
fi
assert_contains "$(cat "$LOG_FILE")" "invalid desync_reorder_bytes" "logged oversized desync_reorder_bytes"
UCI_desync_reorder_bytes=1048576
UCI_desync_reorder_packets=256
if start_service || reload_fw; then
	fail "accepted desync_reorder_packets above 255"
fi
assert_contains "$(cat "$LOG_FILE")" "invalid desync_reorder_packets" "logged oversized desync_reorder_packets"
UCI_desync_reorder_packets=255
start_service
assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-reorder-bytes 1048576" "accepted desync_reorder_bytes upper bound"
assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-reorder-packets 255" "accepted desync_reorder_packets upper bound"
UCI_desync_reorder=0
UCI_desync_reorder_bytes=1500
UCI_desync_reorder_packets=8

for bad_ports in "80,abc" "0" "0,80" "65536" "80,65536" "80,81,82,83,84,85,86,87,88" '80; rm -rf /' "," "   " " , , "; do
	UCI_desync_ports="$bad_ports"
	if start_service || reload_fw; then
		fail "accepted invalid desync_ports: $bad_ports"
	fi
done
assert_contains "$(cat "$LOG_FILE")" "invalid desync_ports" "logged invalid desync_ports error"

# Exactly 8 unique ports after deduplication are accepted; 9 unique ports are rejected
UCI_desync_ports="80,81,82,83,84,85,86,87"
start_service
assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-ports 80,81,82,83,84,85,86,87" "accepted 8 unique desync ports after dedup"
UCI_desync_ports="80,80,81,82,83,84,85,86,87,88"
if start_service || reload_fw; then
	fail "accepted more than 8 unique desync ports after dedup"
fi
assert_contains "$(cat "$LOG_FILE")" "invalid desync_ports" "logged more-than-8 unique desync ports"

# Leading-zero ports are normalized to canonical decimal rather than rejected
UCI_desync_ports="080,80,0080"
start_service
assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-ports 80" "leading-zero desync ports normalize to 80"
assert_not_contains "$(cat "$PROCD_CMD_FILE")" "--desync-ports 080" "leading-zero desync ports are not emitted verbatim"

UCI_desync_ports="80,443,80,80,80,80,80,80,80"
start_service
assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-ports 80,443" "deduplicated valid desync_ports"
assert_not_contains "$(cat "$PROCD_CMD_FILE")" "--desync-ports 80,443,80" "deduplicated ports are not emitted twice"

UCI_bypass_intranet=0
start_service
assert_contains "$(cat "$PROCD_CMD_FILE")" "--no-bypass-intranet" "procd passes --no-bypass-intranet when bypass_intranet=0"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "ip daddr { 10.0.0.0/8" "bypass_intranet=0 omits intranet return rules"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "ip6 daddr { ::1/128" "bypass_intranet=0 omits IPv6 intranet return rules"

setup_sandbox "bypass_intranet_on"
UCI_bypass_intranet=1
start_service
assert_not_contains "$(cat "$PROCD_CMD_FILE")" "--no-bypass-intranet" "bypass_intranet=1 does not pass --no-bypass-intranet"
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "ip daddr { 10.0.0.0/8" "bypass_intranet=1 emits IPv4 intranet return rules"
assert_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "ip6 daddr { ::1/128" "bypass_intranet=1 emits IPv6 intranet return rules"

# --- Test 15: is_uint canonical form & oversized integer rejection matrix ---
setup_sandbox "uint_boundaries"
is_uint 0 || fail "is_uint must accept canonical zero"
is_uint 999999999 || fail "is_uint must accept a 9-digit canonical integer"
for bad_uint in 00 01 00010 1000000000 999999999999999999999999 ""; do
	if is_uint "$bad_uint"; then
		fail "is_uint accepted invalid value '$bad_uint'"
	fi
done

for huge in 1000000000 999999999999999999999999; do
	UCI_ttl="$huge"
	assert_rejects_start_and_reload "ttl=$huge"
	UCI_ttl=0
	UCI_tcp_win="$huge"
	assert_rejects_start_and_reload "tcp_win=$huge"
	UCI_tcp_win=0
	UCI_queue_start="$huge"
	assert_rejects_start_and_reload "queue_start=$huge"
	UCI_queue_start=10010
	UCI_desync_reorder_bytes="$huge"
	assert_rejects_start_and_reload "desync_reorder_bytes=$huge"
	UCI_desync_reorder_bytes=1500
	UCI_desync_reorder_packets="$huge"
	assert_rejects_start_and_reload "desync_reorder_packets=$huge"
	UCI_desync_reorder_packets=8
done

for zeroed in 01 00010; do
	UCI_ttl="$zeroed"
	assert_rejects_start_and_reload "ttl=$zeroed"
	UCI_ttl=0
	UCI_tcp_win="$zeroed"
	assert_rejects_start_and_reload "tcp_win=$zeroed"
	UCI_tcp_win=0
	UCI_queue_start="$zeroed"
	assert_rejects_start_and_reload "queue_start=$zeroed"
	UCI_queue_start=10010
	UCI_desync_reorder_bytes="$zeroed"
	assert_rejects_start_and_reload "desync_reorder_bytes=$zeroed"
	UCI_desync_reorder_bytes=1500
	UCI_desync_reorder_packets="$zeroed"
	assert_rejects_start_and_reload "desync_reorder_packets=$zeroed"
	UCI_desync_reorder_packets=8
done

# Canonical zero remains valid for every numeric field, including reorder budget zero
UCI_ttl=0
UCI_tcp_win=0
UCI_desync_reorder=1
UCI_desync_reorder_bytes=0
UCI_desync_reorder_packets=0
UCI_desync_inject=1
UCI_desync_inject_ttl=0
start_service
assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-reorder-bytes 0" "accepts canonical zero desync_reorder_bytes"
assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-reorder-packets 0" "accepts canonical zero desync_reorder_packets"
assert_not_contains "$(cat "$PROCD_CMD_FILE")" "--desync-inject-ttl" "omits --desync-inject-ttl when value is zero"

# --- Test 16: desync_inject_ttl boundary values 0/1/8 valid, 9/255 invalid ---
setup_sandbox "desync_inject_ttl_bounds"
UCI_desync_inject=1
for good_ttl in 0 1 8; do
	UCI_desync_inject_ttl="$good_ttl"
	start_service || fail "start_service rejected valid desync_inject_ttl=$good_ttl"
	if [ "$good_ttl" -eq 0 ]; then
		assert_not_contains "$(cat "$PROCD_CMD_FILE")" "--desync-inject-ttl" "desync_inject_ttl=0 omits procd flag"
	else
		assert_contains "$(cat "$PROCD_CMD_FILE")" "--desync-inject-ttl $good_ttl" "desync_inject_ttl=$good_ttl is passed to procd"
	fi
done
for bad_ttl in 9 255; do
	UCI_desync_inject_ttl="$bad_ttl"
	assert_rejects_start_and_reload "desync_inject_ttl=$bad_ttl"
done
assert_contains "$(cat "$LOG_FILE")" "invalid desync_inject_ttl" "logged invalid desync_inject_ttl boundary"

# --- Test 17: TCX BPF links (Linux 6.6+ / Aya 0.13) are detected via fdinfo ---
# TCX links never appear in `tc filter show`; tc output stays empty throughout.
# The only evidence is ua2f-core's held BPF link fdinfo.
unset UA2F_RECONCILE_TRIES
assert_eq "$(reconcile_max_tries)" "25" "default eBPF reconcile polling window is 25 tries"
UA2F_RECONCILE_TRIES=2
assert_eq "$(reconcile_max_tries)" "2" "UA2F_RECONCILE_TRIES overrides the polling window"
unset UA2F_RECONCILE_TRIES

setup_sandbox "tcx_ingress_link"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=1
UCI_ebpf_dir=ingress
UCI_tcp_win=65535
UCI_bypass_443=1
MOCK_TC_FILTER_OUTPUT=""
mkdir -p "$UA2F_SYSFS_NET/br-lan" "$UA2F_PROC_DIR/4242/fdinfo"
printf '11\n' > "$UA2F_SYSFS_NET/br-lan/ifindex"
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "no TCX link yet must keep bypass_443=0"

# Fake /proc/<pid>/comm + fdinfo for ua2f-core holding a TCX ingress link.
printf 'ua2f-core\n' > "$UA2F_PROC_DIR/4242/comm"
printf 'link_type:\ttcx\nifindex:\t11\nattach_type:\t46 (ingress)\n' > "$UA2F_PROC_DIR/4242/fdinfo/10"
ebpf_tc_attached "br-lan" || fail "TCX ingress link in ua2f-core fdinfo must count as attached"
reconcile_ebpf_firewall "br-lan" || fail "reconcile must succeed once the TCX ingress link appears"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "TCX ingress link retains HTTPS fallback"
assert_not_contains "$(cat "$FW4_CHAIN")" "offload HTTPS" "TCX link cannot offload HTTPS with window rewriting"
assert_contains "$(cat "$LOG_FILE")" "refreshing protected firewall" "logged TCX attach reconciliation"

# Bare attach_type 46 (without the "(ingress)" suffix) must also be accepted.
printf 'link_type:\ttcx\nifindex:\t11\nattach_type:\t46\n' > "$UA2F_PROC_DIR/4242/fdinfo/10"
ebpf_tc_attached "br-lan" || fail "bare TCX attach_type 46 must be accepted"

# TCX egress links (attach_type 47) must never be mistaken for ingress.
setup_sandbox "tcx_egress_link"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=1
UCI_ebpf_dir=ingress
UCI_tcp_win=65535
UCI_bypass_443=1
MOCK_TC_FILTER_OUTPUT=""
mkdir -p "$UA2F_SYSFS_NET/br-lan" "$UA2F_PROC_DIR/4242/fdinfo"
printf '11\n' > "$UA2F_SYSFS_NET/br-lan/ifindex"
printf 'ua2f-core\n' > "$UA2F_PROC_DIR/4242/comm"
printf 'link_type:\ttcx\nifindex:\t11\nattach_type:\t47 (egress)\n' > "$UA2F_PROC_DIR/4242/fdinfo/10"
if ebpf_tc_attached "br-lan"; then
	fail "TCX egress link (attach_type 47) must not count as ingress"
fi
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "TCX egress link must force bypass_443=0"
assert_not_contains "$(cat "$FW4_CHAIN")" "offload HTTPS" "TCX egress link must not leave an fw4 443 offload rule"
[ ! -e "$UA2F_RECONCILE_TOKEN_FILE" ] || fail "egress TC must not launch bypass restoration"

# A TCX link on a different ifindex must not satisfy this interface.
setup_sandbox "tcx_ifindex_mismatch"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=1
UCI_ebpf_dir=ingress
UCI_tcp_win=65535
UCI_bypass_443=1
MOCK_TC_FILTER_OUTPUT=""
mkdir -p "$UA2F_SYSFS_NET/br-lan" "$UA2F_PROC_DIR/4242/fdinfo"
printf '11\n' > "$UA2F_SYSFS_NET/br-lan/ifindex"
printf 'ua2f-core\n' > "$UA2F_PROC_DIR/4242/comm"
printf 'link_type:\ttcx\nifindex:\t99\nattach_type:\t46 (ingress)\n' > "$UA2F_PROC_DIR/4242/fdinfo/10"
if ebpf_tc_attached "br-lan"; then
	fail "TCX link ifindex 99 must not match br-lan ifindex 11"
fi
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "TCX ifindex mismatch must force bypass_443=0"
assert_not_contains "$(cat "$FW4_CHAIN")" "offload HTTPS" "TCX ifindex mismatch must not leave an fw4 443 offload rule"
[ ! -e "$UA2F_RECONCILE_TOKEN_FILE" ] || fail "mismatched TC must not launch bypass restoration"

# --- Test 18: hot restart must ignore the old PID's TCX/tc attachment ---
# Old PID 10242 still holds a TCX ingress link while the new instance starts.
# It must not satisfy the probe, so the initial firewall stays fail-closed.
setup_sandbox "hot_restart_tcx_race"
printf '\177ELF' > "$UA2F_EBPF_OBJ"
UCI_ebpf_enabled=1
UCI_ebpf_dir=ingress
UCI_ttl=64
UCI_bypass_443=1
MOCK_TC_FILTER_OUTPUT='filter protocol all pref 49152 bpf chain 0 handle 0x1 ua2f_tc_fastpath:[42] direct-action id 42 jited'
mkdir -p "$UA2F_SYSFS_NET/br-lan" "$UA2F_PROC_DIR/10242/fdinfo"
printf '11\n' > "$UA2F_SYSFS_NET/br-lan/ifindex"
printf 'ua2f-core\n' > "$UA2F_PROC_DIR/10242/comm"
printf 'link_type:\ttcx\nifindex:\t11\nattach_type:\t46 (ingress)\n' > "$UA2F_PROC_DIR/10242/fdinfo/10"
assert_eq "$(list_ua2f_core_pids)" "10242" "list_ua2f_core_pids finds the old ua2f-core PID"
if ebpf_tcx_link_attached "br-lan" "10242"; then
	fail "old PID 10242 TCX link must be excluded from the new-instance probe"
fi
if ebpf_tc_attached "br-lan" "10242"; then
	fail "old PID 10242 must block the legacy tc fallback while it is still alive"
fi

UA2F_RECONCILE_TRIES=2
export UA2F_RECONCILE_TRIES
start_service
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "hot restart with only old PID TCX must start fail-closed"
[ ! -e "$UA2F_RECONCILE_TOKEN_FILE" ] || fail "old TC must not launch bypass restoration"

# Prove the reconcile timeout fallback: first simulate a leaked bypass_443=1
# (unexcluded probe sees the old TCX link), then time out and force fail-closed.
apply_uci_firewall 0
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "old TCX link cannot reopen HTTPS fallback"
reconcile_ebpf_firewall "br-lan" "" "10242" || true
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "reconcile timeout must fall back to bypass_443=0 while old PID lives"

# New instance PID 11972 attaches TCX ingress; only then restore bypass_443=1.
mkdir -p "$UA2F_PROC_DIR/11972/fdinfo"
printf 'ua2f-core\n' > "$UA2F_PROC_DIR/11972/comm"
printf 'link_type:\ttcx\nifindex:\t11\nattach_type:\t46 (ingress)\n' > "$UA2F_PROC_DIR/11972/fdinfo/11"
assert_eq "$(list_ua2f_core_pids)" "10242 11972" "list_ua2f_core_pids reports both hot-restart PIDs"
ebpf_tcx_link_attached "br-lan" "10242" || fail "new PID 11972 TCX link must be detected despite old PID exclusion"
reconcile_ebpf_firewall "br-lan" "" "10242" || fail "reconcile must succeed for new PID 11972 TCX attach"
assert_not_contains "$(cat "$SANDBOX/loaded_ua2f_rs.nft")" "tcp dport 443 return" "new PID TCX attachment retains HTTPS fallback"
assert_contains "$(cat "$LOG_FILE")" "refreshing protected firewall" "logged safe hot-restart TCX reconciliation"

# Legacy tc attachment only counts once every excluded old PID has exited.
rm -rf "$UA2F_PROC_DIR/10242" "$UA2F_PROC_DIR/11972"
ebpf_tc_attached "br-lan" "10242" || fail "legacy tc attachment must count after the excluded old PID exits"
unset UA2F_RECONCILE_TRIES

# --- Test 19: LuCI i18n completeness (JS -> POT -> zh_Hans PO) ---
# Every _('...') string in the LuCI view must have a matching msgid in the POT
# template and a non-empty simplified Chinese msgstr. Implemented with portable
# awk only so it runs unchanged under GNU awk and BusyBox awk.
awk -v potf="$POT_FILE" -v pof="$PO_FILE" -v jsf="$JS_VIEW" '
BEGIN {
	SQ = sprintf("%c", 39)
	OPEN = "_(" SQ
}
function unesc(s,   out,i,c,n) {
	out = ""
	n = length(s)
	for (i = 1; i <= n; i++) {
		c = substr(s, i, 1)
		if (c == "\\") {
			i++
			c = substr(s, i, 1)
			if (c == "n") c = "\n"
			else if (c == "t") c = "\t"
		}
		out = out c
	}
	return out
}
function flush_entry() {
	if (curid != "") {
		if (kind == "pot")
			pot[curid] = 1
		else if (kind == "po" && curstr != "")
			postr[curid] = curstr
	}
	curid = ""; curstr = ""; mode = ""
}
function scan_js(line,   rest,pos,i,ch,out,esc) {
	rest = line
	while ((pos = index(rest, OPEN)) > 0) {
		rest = substr(rest, pos + length(OPEN))
		out = ""; esc = 0
		for (i = 1; i <= length(rest); i++) {
			ch = substr(rest, i, 1)
			if (esc) {
				if (ch == "n") out = out "\n"
				else if (ch == "t") out = out "\t"
				else out = out ch
				esc = 0
				continue
			}
			if (ch == "\\") { esc = 1; continue }
			if (ch == SQ) break
			out = out ch
		}
		if (i > length(rest))
			return
		rest = substr(rest, i + 1)
		total++
		if (!(out in pot)) {
			printf "FAIL: LuCI msgid missing from POT: %s\n", out
			bad = 1
		} else if (!(out in postr)) {
			printf "FAIL: LuCI msgid missing non-empty zh_Hans msgstr: %s\n", out
			bad = 1
		}
	}
}
{
	if (FNR == 1) {
		flush_entry()
		if (FILENAME == potf) kind = "pot"
		else if (FILENAME == pof) kind = "po"
		else kind = "js"
	}
	if (kind == "pot" || kind == "po") {
		if ($0 ~ /^msgid "/) {
			flush_entry()
			curid = unesc(substr($0, 8, length($0) - 8))
			mode = "id"
		} else if ($0 ~ /^msgstr "/) {
			curstr = unesc(substr($0, 9, length($0) - 9))
			mode = "str"
		} else if ($0 ~ /^"/) {
			cont = unesc(substr($0, 2, length($0) - 2))
			if (mode == "id") curid = curid cont
			else if (mode == "str") curstr = curstr cont
		}
		next
	}
	scan_js($0)
}
END {
	flush_entry()
	if (bad)
		exit 1
	printf "[test_openwrt_init] LuCI i18n: %d source strings all translated\n", total
}
' "$POT_FILE" "$PO_FILE" "$JS_VIEW" || fail "LuCI i18n completeness check failed"

# --- Test 20: ImmortalWrt bridge fw4 flow_offload is removed and restored on stop ---
setup_sandbox "bridge_fw4_offload"
MOCK_BRIDGE_FW4_OFFLOAD=1
reset_fw4_chain
assert_contains "$(cat "$BRIDGE_FW4_CHAIN")" 'flow add @fb' "bridge fw4 flow_offload present before start"
start_service
assert_not_contains "$(cat "$BRIDGE_FW4_CHAIN")" 'flow add @fb' "bridge fw4 flow_offload removed to protect IPv6 NFQUEUE"
[ -f "$UA2F_FW4_PATCHED_FLAG" ] || fail "bridge fw4 patch must set fw4_patched flag"
stop_service
assert_contains "$(cat "$BRIDGE_FW4_CHAIN")" 'flow add @fb' "stop restores bridge fw4 flow_offload via fw4 reload"

echo "[test_openwrt_init] all init & hotplug assertions passed"
