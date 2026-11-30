---
title: "Fixing Linux 6.18 eBPF Verifier 1M-Instruction Overflow, Odd-Offset TCP Timestamp Corruption, and TCX 443 Fallback Races"
date: "2026-11-30"
category: runtime-errors
module: "ua2f-ebpf, ua2f-common, openwrt"
problem_type: verifier_and_runtime_integration
component: ebpf
symptoms:
  - "Loading ua2f-ebpf on Linux 6.18.60 aarch64 failed with 'BPF program is too large. Processed 1000001 insn (limit 1000000)' and fell back to pure NFQUEUE, raising 1 KiB/64 KiB process CPU from 0.1-0.3% to 53-58%"
  - "Odd-offset TCP Timestamp options (pad == 1, e.g. ts_off=27) corrupted checksums and read 2 bytes past new_buf on stack when using [u32; 3].as_ptr().add(pad)"
  - "On Linux 6.6+ (Aya 0.13 TCX BPF links), legacy 'tc filter show dev br-lan ingress' returned empty output, causing ua2f-rs.init to misclassify attachment state"
  - "During warm '/etc/init.d/ua2f-rs restart', the dying old ua2f-core PID still held its TCX link for ~1s, tricking reconcile_ebpf_firewall into restoring bypass_443=1 before the new PID finished its ~11s verifier load"
root_cause: verifier_state_explosion_and_tcx_detection_gap
resolution_type: code_fix
severity: critical
framework_version: "Rust nightly-2025-12-01 / aya 0.13 / aya-ebpf 0.1 / Linux 6.18.60 TCX"
related_components:
  - ua2f-ebpf
  - ua2f-common
  - openwrt
  - scripts
tags:
  - ebpf
  - bpf-verifier
  - tcx
  - tcp-options
  - openwrt
  - bypass-443
  - live-router
---

# Fixing Linux 6.18 eBPF Verifier 1M-Instruction Overflow, Odd-Offset TCP Timestamp Corruption, and TCX 443 Fallback Races

## Problem

Static ELF inspection (`readelf`, `llvm-objdump`, 5-map ABI, and `< 512 B` stack checks) passed locally, but deploying `ua2f-ebpf` (`8b4442a`, `18,120 B`, `2,043` instructions inlined into one `ua2f_tc_fastpath`) to a real Ruijie RG-X60 router running **ImmortalWRT / Linux 6.18.60 aarch64** exposed three production bugs that only manifest on live Linux 6.x kernels:

1. **BPF Verifier 1M-Instruction Complexity Rejection (`P0`)**:
   - The kernel rejected `ua2f_tc_fastpath` after 15.3 s with:
     `processed 1000001 insns (limit 1000000) max_states_per_insn 19 total_states 7312 peak_states 219`.
   - `ua2f-core` gracefully fell back to pure NFQUEUE, masking the outage functionally while raising `ua2f-core` CPU on `1 KiB` / `64 KiB` workloads from `0.1%–0.3%` to `53.3%–58.6%`.
   - Because `ua2f-core/src/ebpf_loader.rs:27` uses `loader.btf(None)`, all `#[inline(always)]` branches (`is_intranet_ipv4`, `PacketConfig::port_matches_desync` 8-way early-return loop, IPv4 L3 rewrites, and duplicated IPv4/IPv6 16-iteration variable-stride TCP Timestamp option loops) multiplied register/stack state directly into `ua2f-ebpf/src/main.rs` (`while iter < 16`).
2. **Odd-Offset TCP Timestamp (`pad == 1`) Stack Over-Read & Checksum Corruption (`P0`)**:
   - During the initial subprogram refactor, `rewrite_tcp_syn_opts` initialized `new_buf: [u32; 3]` with `new_buf[2] = 0x0000_0101` (only 9 `0x01` bytes when `pad == 1`) and passed `new_buf.as_ptr().add(pad)` to `bpf_skb_store_bytes(..., 10)` — advancing by **`pad * 4` bytes** (`u32` stride) instead of 1 byte.
   - `llvm-objdump` showed `r9 <<= 0x2; r3 = r10 - 0x10; r3 += r9; r4 = 0xa; call bpf_skb_store_bytes`, which on any client SYN with odd `ts_off` (e.g. `MSS(4) + WScale(3) + TS(10)` -> `ts_off = 27`) injected `0x00` TCP EOL, leaked 2 stack bytes onto the wire, and corrupted the TCP checksum.
3. **Linux 6.6+ TCX Link Detection & Warm-Restart `bypass_443` Fallback Race (`P1`)**:
   - `openwrt/ua2f-rs/files/ua2f-rs.init` previously set `ebpf_active=1` purely from static `[ -s "$EBPF_OBJ" ]`, silently dropping TCP/443 L3/L4 rewriting whenever `ebpf_enabled=1 + bypass_443=1 + L3/L4` fell back to pure NFQUEUE.
   - On Linux 6.18.60, Aya 0.13 attaches TC programs via **TCX BPF links** (`BPF_LINK_TYPE_TCX`), so `tc filter show dev br-lan ingress` is empty even when eBPF is active. Furthermore, verifier loading takes ~11 s on ARM Cortex-A53, and during warm `/etc/init.d/ua2f-rs restart` the dying old `ua2f-core` PID holds its TCX link for ~1 s, tricking naive polling into restoring `bypass_443=1` prematurely (or leaving it stuck permanently if the new instance fails to load).

## Root Causes & Fixes

### 1. Eliminating Verifier State Explosion (`ua2f-common/src/lib.rs`, `ua2f-ebpf/src/main.rs`)

- **Branchless port matching** (`ua2f-common/src/lib.rs`): rewrote `PacketConfig::port_matches_desync` to accumulate a bitmask without early returns while keeping `PacketConfig` strictly 36 bytes.
- **Shared `#[inline(never)]` BPF-to-BPF subprograms** (`ua2f-ebpf/src/main.rs`): extracted five subprograms (`find_tcp_ts_option`, `rewrite_tcp_syn_opts`, `handle_ipv6`, `rewrite_ipv4_l3`, `is_intranet_ipv4`) so IPv4 and IPv6 share a single TCP SYN option path and caller register live sets shrink across call boundaries.
- **Scratch-backed loop cursor convergence**: bounded `find_tcp_ts_option` to 12 iterations with flattened step computation and reloaded loop cursors through per-CPU `SCRATCH` (`PerCpuArray`) in both TCP option scanning and IPv6 extension-header traversal, matching the existing HTTP UA scanner's pruning pattern.
- **Stack & ABI budget verified**: worst-case call chain `ua2f_tc_fastpath (192) -> handle_ipv6 (48) -> rewrite_tcp_syn_opts (56) -> find_tcp_ts_option (40) = 336 B < 512 B`; all 5 `.maps` descriptors unchanged; synced `openwrt/ua2f-rs/files/ua2f-ebpf` (`18,344 B`, `sha256: e40738a94ced874069200ecb4b31c7d4919c37084004fff71b144889ab3c0668`).

### 2. Fixing Odd-Offset TCP Timestamp Rewrite (`ua2f-ebpf/src/main.rs`)

- Set little-endian checksum words explicitly for both alignments:
  - `new_buf[0] = if pad == 0 { 0x0101_0101 } else { 0x0101_0100 }`
  - `new_buf[1] = 0x0101_0101`
  - `new_buf[2] = 0x0000_0101u32 | ((pad as u32) << 16)` (`[1,1,0,0]` for `pad==0`; `[1,1,1,0]` for `pad==1`).
- Replaced `new_buf.as_ptr().add(pad)` with an independent `let nops: [u8; 10] = [1u8; 10]` passed directly to `bpf_skb_store_bytes`, eliminating pointer-stride bugs and stack over-reads.

### 3. Runtime TCX Detection & Warm-Restart Safe Reconciliation (`openwrt/ua2f-rs/files/ua2f-rs.init`, `scripts/test_openwrt_init.sh`)

- Added `ebpf_tcx_link_attached` probing `${UA2F_PROC_DIR:-/proc}/[0-9]*/comm` (`ua2f-core`) and `fdinfo/*` for simultaneous `link_type: tcx`, `ifindex: <ifindex of lan_iface>`, and `attach_type: 46` (prefix-matching `46` and `46 (ingress)`, rejecting `47` egress), falling back to `tc filter show dev "$lan_iface" ingress` matching `ua2f_tc_fastpath` / `ua2f-ebpf` on Linux `< 6.6`.
- In `start_service()`, recorded `old_pids` via `list_ua2f_core_pids()` before launch, forced initial fail-closed (`apply_uci_firewall 1` -> `ebpf_active=0`, `bypass_443=0`) whenever `has_l3_l4=1`, and passed `$old_pids` to a detached `reconcile_ebpf_firewall` worker (25 s poll window, `/var/run/ua2f-rs.reconcile.pid` + generation token cancelled by `stop_service()`).
- Only a **new** `ua2f-core` PID's TCX link (or legacy `tc` after all old PIDs exit) triggers `reload_fw` to restore `bypass_443=1`; timeout explicitly enforces `apply_uci_firewall 1` (`bypass_443=0`).

## Verification

- **Live Linux 6.18.60 (`192.168.23.1`, Ruijie RG-X60)**:
  - BPF verifier accepted `ua2f-ebpf` (`e40738a9…`) and attached TCX (`link_type: tcx, ifindex: 11, attach_type: 46 (ingress)`).
  - `1 KiB` (128 conc, 50k): `26,210.97 req/s`, process CPU **`0.00% (<0.52%)`** (down from `57.57%`).
  - `64 KiB` (128 conc, 20k): `932.79 Mbps`, process CPU **`0.0886%`** (down from `53.29%`), `VmRSS/VmHWM = 784/784 kB`, kernel `eBPF TC stats: ua_rewritten=82,001` (user-space `0`).
  - Real wire-packet checks for `pad == 1` (`ts_off = 27`) and `pad == 0` (`ts_off = 26`): all 10 TS bytes rewritten to `0x01`, adjacent options intact, RFC 793 TCP checksum verification `0x0000`.
  - Three consecutive warm `/etc/init.d/ua2f-rs restart` runs confirmed T=0 fail-closed (no `tcp dport 443 return`) and automatic restoration only after the new PID attached TCX (~12 s), with zero lingering reconcile processes.
- **Local automated checks**:
  - `cargo check --all-targets`: PASS (0 warnings)
  - `cargo test --workspace`: 72 passed, 0 failed, 1 ignored
  - `cargo test -p ua2f-core --no-default-features`: 69 passed, 0 failed, 1 ignored
  - `sh -n` + `sh scripts/test_openwrt_init.sh` (including Test 17 TCX `fdinfo` & Test 18 warm-restart old-PID race) + `bash scripts/test_package_release.sh`: PASS

## Prevention Checklist

- Never rely solely on static `readelf`/`llvm-objdump` to assume Linux 6.x BPF verifier acceptance; when adding loops or multi-way branches under `loader.btf(None)`, keep helpers `#[inline(never)]`, reload variable-stride loop cursors via per-CPU `SCRATCH`, and verify total call-chain stack `< 512 B`.
- Never use typed `.add(byte_offset)` on `[u32; N]` pointers; pass explicit `[u8; N]` buffers to `bpf_skb_store_bytes` and inspect `llvm-objdump -d` for unexpected shift-left (`<<= 2`) address calculations.
- On Linux 6.6+, always check TCX `/proc/<pid>/fdinfo/*` in addition to legacy `tc filter show`, and exclude old PIDs when reconciling firewall state across service restarts.
