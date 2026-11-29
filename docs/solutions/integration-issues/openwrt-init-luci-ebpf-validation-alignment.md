---
title: "Aligning OpenWrt init, LuCI, and eBPF Activation with the Core Contract"
date: "2026-11-30"
category: integration-issues
module: "openwrt/ua2f-rs, luci-app-ua2f-rs, scripts, ua2f-core"
problem_type: integration_error
component: openwrt
symptoms:
  - "LuCI accepted desync_inject_ttl 1..64 while init accepted 0..255 and the core-side clamp was 8"
  - "An empty but existing eBPF object was treated as active and passed as --ebpf; Aya failed to load it while bypass_443 stayed enabled, so TCP/443 skipped NFQUEUE"
  - "An egress eBPF attachment was counted as active for ingress TTL/IPID rewriting, so bypass_443 stayed enabled while those fields were not rewritten"
  - "BusyBox ash accepted leading-zero and oversized integers in UCI, making numeric comparisons non-canonical or overflow-prone"
  - "block_quic=1 still allowed UDP/443 to enter fw4 flow offload, so QUIC was offloaded before the postrouting drop rule"
  - "fw4 exposed more than one unconditional offload rule; only the first was deleted, and a deletion failure left a partially patched chain"
root_cause: config_contract_drift
resolution_type: validation_and_firewall_fix
severity: high
framework_version: "OpenWrt fw4 / BusyBox ash / LuCI"
related_components:
  - openwrt
  - luci
  - ua2f-core
  - ua2f-ebpf
tags:
  - openwrt
  - fw4
  - luci
  - nftables
  - busybox
  - validation
  - ebpf
  - quic
  - flow-offload
---

# Aligning OpenWrt init, LuCI, and eBPF Activation with the Core Contract

## Problem

Three layers validate the same `ua2f_rs` UCI values and make related firewall decisions:

- the LuCI form (`openwrt/luci-app-ua2f-rs/htdocs/luci-static/resources/view/ua2f_rs.js`),
- the procd init script (`openwrt/ua2f-rs/files/ua2f-rs.init`),
- the `ua2f-core` command line (`ua2f-core/src/main.rs`).

They had drifted. The UI, the shell, and the binary disagreed on the `desync_inject_ttl` range; an empty eBPF object could enable the bypass path without a working TC program; and the fw4 flowtable patch could leave unconditional offload rules behind. The common failure mode was a setting that looked enabled in LuCI but was silently ignored, clamped, or bypassed at runtime.

## Symptoms

- LuCI exposed `desync_inject_ttl` as `range(1,64)`, the init script accepted `0..255`, and the core-side clamp was 8. Selecting `0` was impossible in the UI, and selecting `64` was accepted by LuCI/init but silently behaved as `8`.
- Creating an empty file at `/usr/lib/ua2f-rs/ua2f-ebpf` passed the old `[ -f "$EBPF_OBJ" ]` check. `--ebpf` was passed to `ua2f-core`, Aya failed to load the file, and `bypass_443` remained `1`, so TCP/443 bypassed NFQUEUE with no eBPF rewriting available.
- Setting `ebpf_dir=egress` with `ttl=64` counted eBPF as active even though an egress TC hook cannot rewrite the ingress TTL. `bypass_443` stayed enabled and TTL normalization did not run on client requests.
- `queue_start=00010`, `queues=00004`, `ttl=999999999999999999999999`, and similar values reached `[ "$x" -gt N ]` in BusyBox ash. The comparison could accept a non-canonical value or produce an out-of-range result instead of a clean validation error.
- `desync_ports="80,80,80,..."` counted duplicates toward the eight-port limit, so a list with fewer than eight unique ports could be rejected. A list containing only separators could normalize to an empty value and unexpectedly become the "all ports" wildcard.
- With `block_quic=1`, the fw4 UDP offload rule still matched UDP/443. Flow offload runs in the forward hook before the postrouting drop, so QUIC traffic was offloaded before it could be dropped.
- `patch_fw4_flowtable` assumed one unconditional fw4 offload rule. If fw4 had separate UDP and TCP/443 offload rules, only the first was deleted, leaving a rule that bypassed connmark gating. If deletion failed, the function only logged a warning and returned success with a partially patched chain.
- Setting `bypass_intranet=0` removed the nft return rules but did not pass `--no-bypass-intranet` to `ua2f-core`, so the daemon still used its default `bypass_intranet=1`.

## Root Cause

1. **Validation was duplicated without a shared contract.** LuCI, init, and the core CLI each encoded their own range and default. There was no test that compared the three values.
2. **The eBPF activation predicate did not match the loader predicate.** `-f` only proves that a path exists. It does not prove that the file is a non-empty ELF. The same predicate was used both to keep `bypass_443=1` and to pass `--ebpf`.
3. **Direction was not part of `ebpf_active`.** TTL and IPID rewriting must happen on the ingress path. An egress attachment cannot substitute for that when `bypass_443=1` removes the NFQUEUE fallback.
4. **Shell arithmetic was performed before canonicalization.** `is_uint` checked only for digits, not length or leading zeros. Every `-gt` comparison inherited that ambiguity.
5. **`desync_ports` mixed normalization and validation.** The awk normalizer was also doing the eight-port cap before deduplication, and an all-separator input could produce an empty normalized list.
6. **The fw4 patch was not transactional.** It deleted one handle, logged a failed deletion, and returned success. It did not snapshot every unconditional offload rule or roll back the inserted connmark-gated rules.
7. **The QUIC drop and the offload rules were ordered inconsistently.** A forward-hook `flow add @ft` rule can remove a packet from the postrouting path, so the drop must be paired with an offload exclusion, not added after the fact.

## Fix

### 1. One `desync_inject_ttl` contract: `0..8`

- LuCI: `o.datatype = 'range(0,8)'`, with `0` documented as auto (`openwrt/luci-app-ua2f-rs/htdocs/luci-static/resources/view/ua2f_rs.js:228-231`).
- init: `is_uint "$desync_inject_ttl"` and `[ "$desync_inject_ttl" -gt 8 ]` reject values above 8 (`openwrt/ua2f-rs/files/ua2f-rs.init:496-500`).
- core CLI: `--desync-inject-ttl` parses a `u32` and clamps with `.min(8)` (`ua2f-core/src/main.rs:239-244`).
- packet builder: `0` maps to the default `3`, and any value above 8 is clamped again (`ua2f-core/src/l3_desync.rs:344-348`).

`0` means "auto", not "disabled": `desync_inject` is the enable flag. procd omits `--desync-inject-ttl` when the UCI value is `0`, so the core default `3` is used (`openwrt/ua2f-rs/files/ua2f-rs.init:620-623`).

`scripts/test_openwrt_init.sh:22-65` extracts the numeric bound from the LuCI `range(0,N)` line and from the init `-gt N` line and asserts that they are equal. This turns a future UI/init drift into a test failure before the package is built. The boundary tests at `scripts/test_openwrt_init.sh` accept `0`, `1`, and `8`, and reject `9` and `255`.

### 2. Canonical integer validation in BusyBox ash

`is_uint` in `openwrt/ua2f-rs/files/ua2f-rs.init:26-34` now enforces:

```sh
is_uint() {
	[ -n "$1" ] || return 1
	[ "${#1}" -le 9 ] || return 1
	case "$1" in
		*[!0-9]*) return 1 ;;
		0[0-9]*) return 1 ;;
	esac
	return 0
}
```

- The 9-digit cap keeps the value within `0..999999999`, so the following `[ "$x" -gt N ]` comparisons do not hit BusyBox ash's large-integer conversion behavior. Without the cap, a very long digit string can overflow the `test` integer conversion or return an error status instead of a clean true/false result.
- `0[0-9]*` rejects `00`, `01`, `00010`, and other non-canonical forms; the single character `0` remains valid.
- Every numeric UCI field is validated before arithmetic: `ttl`, `tcp_win`, `queue_start`, `queues`, `desync_reorder_bytes`, `desync_reorder_packets`, and `desync_inject_ttl`.

The upper bounds are now enforced before the values reach procd:

- `desync_reorder_bytes`: `0..1048576` (`openwrt/ua2f-rs/files/ua2f-rs.init:485-489`), matching the core CLI clamp `.min(1_048_576)` (`ua2f-core/src/main.rs:224-229`).
- `desync_reorder_packets`: `0..255` (`openwrt/ua2f-rs/files/ua2f-rs.init:490-494`), matching the core CLI clamp `.min(u8::MAX as u32)` (`ua2f-core/src/main.rs:230-234`).
- `ebpf_dir` is validated in `read_and_validate_core_uci` (`openwrt/ua2f-rs/files/ua2f-rs.init:461-469`), so both `start_service` and `reload_fw` reject an invalid direction.

`desync_ports` is deliberately handled by `normalize_desync_ports` instead of `is_uint` (`openwrt/ua2f-rs/files/ua2f-rs.init:71-100`):

- non-numeric tokens, port `0`, and ports above `65535` are rejected;
- duplicates are removed before the eight-port cap, so eight unique ports are accepted even if the input repeats them;
- an all-separator value is rejected rather than silently becoming the wildcard;
- a raw empty string still means "all ports";
- leading zeros in ports are normalized numerically (`080` becomes `80`), because ports are not subject to the canonical-decimal rule for scalar UCI fields.

### 3. eBPF activation must mean "a non-empty ELF on the ingress path"

The activation predicate in `apply_uci_firewall` is now (`openwrt/ua2f-rs/files/ua2f-rs.init:541-543`):

```sh
if [ "$ebpf_enabled" -eq 1 ] && [ "$ebpf_dir" = "ingress" ] && [ -s "$EBPF_OBJ" ]; then
	ebpf_active=1
fi
```

`start_service` uses the same `-s` test before passing `--ebpf` (`openwrt/ua2f-rs/files/ua2f-rs.init:600-604`). `-s` proves non-empty, not loadable: if Aya rejects a non-empty object, `ua2f-core` logs the load error and, when L3/L4 rewriting is enabled, warns the operator to set `ebpf_enabled=0` so `bypass_443` is cleared (`ua2f-core/src/main.rs:634-643`).

This closes three cases:

- **Empty file:** `ebpf_active=0`, no `--ebpf`. If any L3/L4 feature is enabled, `bypass_443` is suppressed so the core still sees 443 traffic.
- **Egress attachment:** `ebpf_active=0` for ingress TTL/IPID purposes. If L3/L4 is enabled, `bypass_443` is suppressed; the configured `--ebpf-dir egress` is still passed to procd for the eBPF program itself.
- **`ebpf_enabled=0` with a non-empty file:** no `--ebpf`, and L3/L4 still suppresses `bypass_443`.

The `bypass_443` decision matrix is (`openwrt/ua2f-rs/files/ua2f-rs.init:545-551`):

1. If `desync_reorder=1` and `desync_ports` includes 443 (or is empty, meaning all ports), force `bypass_443=0`. The core must see the first payload to split it.
2. Else, if `ebpf_active=0` and any of `ttl>0`, `ipid_zero=1`, `tcp_ts_clear=1`, or `tcp_win>0` is set, force `bypass_443=0`. There is no kernel fast path for those fields, so the packets must enter NFQUEUE.
3. Otherwise keep `bypass_443` as configured.

`bypass_443_orig` is saved before step 1 so the injector decision still reflects the user's original request (`openwrt/ua2f-rs/files/ua2f-rs.init:522-523`). When `bypass_443_orig=1` and `desync_ports` is empty or does not include 443, the reply SYN-ACK queue rule uses `tcp sport != { 22, 443 }` (`openwrt/ua2f-rs/files/ua2f-rs.init:553-559` and `openwrt/ua2f-rs/files/ua2f-rs.init:317-325`). This only narrows the reply-direction rule; the original-direction 443 decision still follows the `bypass_443` matrix above. If the user explicitly lists 443 in `desync_ports`, the injector keeps 443.

### 4. Keep QUIC on the slow path and make the fw4 patch transactional

When `block_quic=1`, every flowtable rule that could offload UDP/443 must exclude it:

- fw4 patched rule: `meta l4proto udp udp dport != 443 ct state established flow add @ft` (`openwrt/ua2f-rs/files/ua2f-rs.init:202-206`).
- Own flowtable chain: the same `udp dport != 443` condition (`openwrt/ua2f-rs/files/ua2f-rs.init:295-299`).

The drop rule is placed after the local/TUN and `bypass_intranet` returns, and before the original-direction NFQUEUE rule (`openwrt/ua2f-rs/files/ua2f-rs.init:326-338`):

```nft
oifname { "lo", "br-lan", "singtun*", "tun*", "utun*", "Meta" } return
...
ip daddr { 10.0.0.0/8, ... } return
ip6 daddr { ::1/128, fc00::/7, fe80::/10 } return
meta l4proto udp udp dport 443 counter drop
meta l4proto tcp ct direction original counter queue num 10010-10013 bypass
```

This ordering prevents `block_quic` from dropping QUIC to the router itself, a local proxy/TUN, or a private destination. The offload exclusion is what makes the drop effective for forwarded traffic: a packet that is already in the flowtable does not traverse postrouting.

The inject bypass rule now clears the raw-socket mark before returning (`openwrt/ua2f-rs/files/ua2f-rs.init:309-310`):

```nft
meta mark 0x200cf meta mark set 0 counter return
```

`patch_fw4_flowtable` snapshots every unconditional fw4 offload handle, not just the first (`openwrt/ua2f-rs/files/ua2f-rs.init:193-194`), inserts the connmark-gated rules, deletes the old ua2f-rs handles on a best-effort basis, and deletes all fw4 unconditional handles (`openwrt/ua2f-rs/files/ua2f-rs.init:219-230`). If insertion fails or any fw4 offload-handle deletion fails, it removes the inserted ua2f-rs rules, clears `FW4_PATCHED_FLAG`, reloads fw4, and returns failure (`openwrt/ua2f-rs/files/ua2f-rs.init:222-230`). `setup_firewall` then falls back to the ua2f-rs-owned flowtable (hardware first, then software, then NFQUEUE-only). `disable_fw4_offload` also iterates over all matching handles (`openwrt/ua2f-rs/files/ua2f-rs.init:246-251`).

### 5. Propagate `bypass_intranet` to the daemon

`read_and_validate_core_uci` now reads `bypass_intranet` (`openwrt/ua2f-rs/files/ua2f-rs.init:470`), and `start_service` appends `--no-bypass-intranet` when it is `0` (`openwrt/ua2f-rs/files/ua2f-rs.init:592`). The nft side omits the intranet return rules in the same case (`openwrt/ua2f-rs/files/ua2f-rs.init:331-334`), so the core's destination classification and the firewall's early-return behavior agree.

### 6. Expand the init/hotplug regression test

`scripts/test_openwrt_init.sh` now covers the cases that previously required manual device testing:

- LuCI/init `desync_inject_ttl` range equality and `0/1/8/9/255` boundaries.
- Empty, egress, and disabled eBPF objects; `--ebpf` presence/absence; `bypass_443` suppression matrix.
- `desync_ports` deduplication, eight-unique-port limit, all-separator rejection, and leading-zero normalization.
- `is_uint` canonical zero, nine-digit maximum, leading-zero rejection, and oversized-integer rejection across the numeric UCI fields exercised by the test matrix.
- `block_quic` exclusion from both fw4 and the own flowtable, plus the drop rule's position after `oifname`/intranet returns.
- fw4 multiple-offload-handle deletion and rollback on deletion failure.
- `--no-bypass-intranet` propagation and the corresponding nft rule omission.
- Reply SYN-ACK injector exclusions for `bypass_443=1` with and without an explicit 443 in `desync_ports`.

## Why This Works

- **The UI, init, and binary now encode the same range.** The test extracts both bounds from source and fails on drift, so a future LuCI edit cannot silently diverge from the procd validation.
- **Canonical integers make shell comparisons deterministic.** A value either has at most nine digits and no leading zero, or it is rejected before `-gt`. This removes the BusyBox ash conversion corner cases instead of trying to predict them.
- **`-s` matches what the loader can actually use.** A non-empty ELF is necessary for Aya; an empty file is not. The bypass decision additionally requires the ingress direction, while `--ebpf` still allows egress. Empty objects therefore cannot keep `bypass_443=1`, and egress objects cannot substitute for an ingress hook when L3/L4 rewriting needs one.
- **Direction is part of the fast-path contract.** Ingress TTL/IPID/TS/window work needs an ingress hook. When that hook is absent, `bypass_443` is cleared so NFQUEUE remains the fallback.
- **Reorder and inject are treated as port-specific features.** If 443 is in the reorder scope, it cannot be bypassed; if 443 is bypassed and not in the inject scope, reply SYN-ACKs for 443 are not diverted. This prevents both unnecessary injection and an un-splittable flow.
- **Offload exclusion plus drop ordering makes `block_quic` effective.** UDP/443 never enters a flowtable, and the drop runs only after local/TUN/intranet traffic has returned.
- **The fw4 offload patch is transactional from the caller's perspective.** All unconditional fw4 handles are snapshotted and deleted; an insertion failure or any fw4-handle deletion failure rolls back the inserted rules and reloads fw4 before the caller falls back to its own flowtable.

## Verification

```bash
sh -n openwrt/ua2f-rs/files/ua2f-rs.init
sh -n openwrt/ua2f-rs/files/95-ua2f-rs.hotplug
sh scripts/test_openwrt_init.sh
# [test_openwrt_init] all init & hotplug assertions passed

cargo test --workspace --locked
# 71 passed; 0 failed; 1 ignored
```

On a device or in the test sandbox, inspect the generated rules:

```bash
nft list table inet ua2f_rs
nft list chain inet fw4 forward
```

Expected properties:

- `desync_inject_ttl` is `0..8` in LuCI and init; `9` and `255` are rejected.
- The reply SYN-ACK rule contains `oifname`, `fib saddr type != local`, `fib daddr type != local`, and the expected `tcp sport` set.
- `tcp dport 443 return` is absent when eBPF is inactive and an L3/L4 feature is enabled, or when `desync_reorder` covers 443.
- `udp dport 443` appears only in the drop rule, never in a `flow add @ft` rule when `block_quic=1`.
- The inject mark rule is `meta mark 0x200cf meta mark set 0 counter return`.
- `fw4` has no unconditional `flow offload @ft` rule left after the patch, and no ua2f-rs rule remains after a failed patch rollback.
- The procd command line contains `--no-bypass-intranet` exactly when `bypass_intranet=0`, and contains `--ebpf` only for a non-empty object with `ebpf_enabled=1`.

## Prevention Checklist

- Keep the LuCI range, the init upper bound, and the core clamp identical; `scripts/test_openwrt_init.sh` is the source-level guard, not an optional check.
- Run `is_uint` before every `-gt`/`-lt` comparison; reject leading zeros and more than nine digits; keep canonical `0` valid.
- Do not apply `is_uint` to `desync_ports`; use the awk normalizer, deduplicate before the eight-port cap, and reject an all-separator list.
- Use `[ -s "$EBPF_OBJ" ]`, not `[ -f ... ]`, in both `ebpf_active` and the procd `--ebpf` branch.
- Require `ebpf_dir=ingress` for `ebpf_active`; if any L3/L4 feature is enabled without an active ingress hook, force `bypass_443=0`.
- Keep the `bypass_443` matrix in this order: reorder scope first, then missing eBPF for L3/L4, then the user value.
- Exclude UDP/443 from every offload rule when `block_quic=1`, and place the drop after local/TUN/intranet returns.
- Clear mark `0x200cf` before returning from the inject bypass rule.
- Patch fw4 transactionally: snapshot all unconditional offload handles, delete all of them, and roll back the inserted rules and flag on insertion or fw4-deletion failure.
- Pass `--no-bypass-intranet` whenever the UCI value is `0`, and keep the nft intranet returns in sync.

## Related Issues

- Commit `76494cd` (`fix(openwrt,tests): align init/luci ttl & ebpf checks and expand tests`) contains the init, LuCI, and test changes described here.
- Commit `e3ba0b8` (`fix(core,ebpf): harden l3/l4 desync, fragment guards, and ebpf abi`) contains the core CLI clamps and the eBPF fragment/SYN guards that these rules depend on.
- Core desync and fake-injection behavior is documented in `docs/solutions/logic-errors/desync-reorder-fragment-tfo-hardening.md`.
- eBPF map/ELF ABI details are documented in `docs/solutions/logic-errors/ebpf-flow-desync-lru-map-abi.md`.
- No tracked GitHub issue exists for these integration failures; the evidence is the expanded `scripts/test_openwrt_init.sh` assertions and the generated nft rules.
