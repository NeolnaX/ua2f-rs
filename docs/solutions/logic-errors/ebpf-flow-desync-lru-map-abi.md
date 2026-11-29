---
title: "Sharing eBPF Desync Flow State Across CPUs and Verifying the Five-Map Loader ABI"
date: "2026-11-30"
category: logic-errors
module: "ua2f-ebpf, ua2f-common, ua2f-core, xtask, openwrt"
problem_type: concurrency_error
component: ebpf
symptoms:
  - "FLOW_DESYNC used per-CPU values, so desync_reorder_bytes was effectively multiplied by the number of CPUs that handled a flow"
  - "Payload accounting used CPU-local value slots, making the eBPF deferral window depend on IRQ/softirq placement"
  - "A prebuilt openwrt/ua2f-rs/files/ua2f-ebpf could drift from the source build without any hash or map-descriptor check"
  - "A stale ELF could load with mismatched PacketConfig/Stats/UaTemplate layouts and silently misread configuration or statistics"
root_cause: per_cpu_state_for_shared_budget
resolution_type: code_fix
severity: high
framework_version: "Rust nightly-2025-12-01 / aya 0.13.1 / aya-ebpf 0.1.1 / Linux TC"
related_components:
  - ua2f-ebpf
  - ua2f-common
  - ua2f-core
  - xtask
  - openwrt
tags:
  - ebpf
  - bpf-map
  - lru-hash
  - per-cpu
  - concurrency
  - abi
  - openwrt
  - sha256
---

# Sharing eBPF Desync Flow State Across CPUs and Verifying the Five-Map Loader ABI

## Problem

The TC classifier `ua2f_tc_fastpath` uses `FLOW_DESYNC` to defer the first payload packets of an IPv4 desync-reorder flow to NFQUEUE. The map is a 32-bit flow hash to byte counter:

- On an IPv4 SYN for a desync port, the program inserts the key with value `0` (`ua2f-ebpf/src/main.rs:582-586`).
- On a payload packet, if the key exists and `seen < desync_reorder_bytes`, the program adds the payload length and returns `TC_ACT_OK` (`ua2f-ebpf/src/main.rs:726-744`). Returning without setting a bypass mark leaves the packet to nftables, which queues it to NFQUEUE.
- If the key exists and the budget is exhausted, the program falls through to the HTTP fast-path checks; if those do not match, the packet is left to nftables without a bypass mark.

The map was declared as `LruPerCpuHashMap<u32, u32>`, which Aya maps to `BPF_MAP_TYPE_LRU_PERCPU_HASH` (type 10). The key is shared, but the value is a per-CPU array. The code treated it as one global counter, so the byte budget was actually per CPU.

The same area also carries a second risk: the packaged OpenWrt ELF is a prebuilt binary. A source change that alters a shared `#[repr(C)]` structure must be followed by a rebuild and a byte-identical copy; otherwise the loader can cast a map whose value size or field layout no longer matches the kernel object.

## Symptoms

- With four CPUs handling traffic, one flow could defer roughly four times `desync_reorder_bytes` to NFQUEUE before the eBPF fast path took over. The configured budget no longer described the actual number of packets leaving the TC path.
- Moving a flow between CPUs changed the observed deferral window. A CPU with a fresh per-CPU value continued to defer packets while another CPU's slot was already exhausted.
- The eBPF deferral window and the userspace `desync_reorder` budget could disagree: userspace stopped reordering after its own byte/packet limit while eBPF continued to return packets to NFQUEUE.
- A rebuilt `ua2f-ebpf` source tree did not prove that `openwrt/ua2f-rs/files/ua2f-ebpf` was rebuilt. `openwrt/ua2f-rs/Makefile:69` installs that packaged file directly.
- A stale ELF with a different map value size fails the Aya `try_into` cast; a stale ELF with the same size but reordered fields can load and misread `PacketConfig`, `Stats`, or `UaTemplate`.

## Root Cause

1. **Per-CPU value semantics were used for a shared budget.** `LruPerCpuHashMap` is a single map with a per-CPU value slot. `get_ptr_mut` returns the current CPU's slot, so `seen` is not a process-wide counter. Payload increments happen on whichever CPU processes each packet; the reset writes the initial value, but the subsequent accounting is CPU-local.
2. **The same pattern is correct for statistics but wrong for flow state.** `STATS` is intentionally a `PerCpuArray`; the loader aggregates every CPU's `Stats` in `ua2f-core/src/ebpf_loader.rs:101-113`. That works because counters are additive. A budget comparison is not additive: it needs one value per flow.
3. **The prebuilt ELF sync was a copy step, not a verified contract.** `xtask` copies the release ELF to `openwrt/ua2f-rs/files/ua2f-ebpf` (`xtask/src/main.rs:41-47`), but nothing compared hashes or parsed the map section after a rebuild.
4. **The shared structs are a raw ABI.** `PacketConfig`, `Stats`, `UaTemplate`, and `FlowKey` are `#[repr(C)]` in `ua2f-common/src/lib.rs`, with `unsafe impl aya::Pod` behind the `user` feature. The kernel object and userspace loader must agree on size, alignment, and field order.

## Fix

### 1. Use one shared LRU hash for the reorder budget

`ua2f-ebpf/src/main.rs:61` now declares:

```rust
#[map]
static FLOW_DESYNC: LruHashMap<u32, u32> = LruHashMap::with_max_entries(4096, 0);
```

Aya emits `BPF_MAP_TYPE_LRU_HASH` (type 9) with a single 32-bit value per key. Every CPU reads and writes the same counter for a given flow hash. The 4096-entry LRU cap bounds memory; eviction only means the next payload packet is treated as the first packet of the flow and deferred once more.

The key remains `hash_ipv4_flow` (`ua2f-ebpf/src/main.rs:94-109`), a 32-bit FNV-1a hash over the 8-byte IPv4 source/destination pair and the 4-byte TCP source/destination ports. `FLOW_DESYNC` is used only by the IPv4 path; the IPv6 TC path returns before UA rewriting and therefore does not need this map.

### 2. Keep per-CPU arrays only where per-CPU state is correct

The other four maps remain `PerCpuArray` values:

- `SCRATCH` holds `ScratchState` (1024-byte packet copy, two 132-byte checksum word arrays, and seven `u32` scalars). Keeping it out of the BPF stack avoids the 512-byte stack limit and gives each CPU a private work area.
- `STATS` is aggregated across CPUs by `read_stats`.
- `UA_TEMPLATE` and `PKT_CONFIG` are written once by the loader and then read-only; per-CPU copies avoid cross-CPU cache traffic and synchronization.

### 3. Treat the five map descriptors as the loader contract

The current ELF's `maps` section has exactly these descriptors (verified with `llvm-objdump -s -j maps`):

| Map | Type | Key | Value | Max entries | Access |
| --- | --- | --- | --- | --- | --- |
| `FLOW_DESYNC` | `LRU_HASH` (9) | 4 B | 4 B | 4096 | kernel only |
| `PKT_CONFIG` | `PERCPU_ARRAY` (6) | 4 B | 36 B | 1 | loader writes |
| `SCRATCH` | `PERCPU_ARRAY` (6) | 4 B | 1316 B | 1 | kernel only |
| `STATS` | `PERCPU_ARRAY` (6) | 4 B | 88 B | 1 | loader reads |
| `UA_TEMPLATE` | `PERCPU_ARRAY` (6) | 4 B | 268 B | 1 | loader writes |

The value sizes match the shared structs:

- `PacketConfig`: 4 × `u8`, `u16`, 2 × `u8`, 2 × `u32`, 4 × `u8`, `[u16; 8]` = 36 bytes (`ua2f-common/src/lib.rs:55-72`).
- `Stats`: 11 × `u64` = 88 bytes (`ua2f-common/src/lib.rs:150-165`).
- `UaTemplate`: `[u8; 256]` + `u32` + `u32` + `u8` + `[u8; 3]` = 268 bytes (`ua2f-common/src/lib.rs:124-136`).
- `ScratchState`: `[u8; 1024]` + `[u32; 33]` + `[u32; 33]` + 7 × `u32` = 1316 bytes (`ua2f-ebpf/src/main.rs:39-52`).

The loader only names `UA_TEMPLATE`, `PKT_CONFIG`, and `STATS` (`ua2f-core/src/ebpf_loader.rs:55-73` and `ua2f-core/src/ebpf_loader.rs:101-113`); `FLOW_DESYNC` and `SCRATCH` are kernel-internal. Changing any of the shared structures requires rebuilding the ELF, not only recompiling `ua2f-core`.

### 4. Keep the verifier stack shallow

The compiled ELF's maximum stack access is `r10 - 0x70`, i.e. 112 bytes. That leaves 400 bytes of the 512-byte BPF stack unused. The large buffers live in `SCRATCH`: moving `ScratchState` (1316 bytes) onto the stack would exceed the verifier limit, and moving both 132-byte checksum arrays would consume 264 of the remaining 400 bytes.

Check it with:

```bash
llvm-objdump -d openwrt/ua2f-rs/files/ua2f-ebpf |
  grep -oE 'r10 - 0x[0-9a-f]+' |
  awk '{print strtonum($3)}' |
  sort -nu |
  tail -1
# 112
```

### 5. Rebuild and verify the prebuilt ELF

`xtask` builds with `EBPF_TOOLCHAIN` (default `nightly-2025-12-01`), target `bpfel-unknown-none`, and `-Z build-std=core`; with `--release` it copies the result to the packaged path (`xtask/src/main.rs:22-49`):

```bash
cargo run -p xtask -- build-ebpf --release

sha256sum \
  ua2f-ebpf/target/bpfel-unknown-none/release/ua2f-ebpf \
  openwrt/ua2f-rs/files/ua2f-ebpf
# both must print the same digest

file openwrt/ua2f-rs/files/ua2f-ebpf
# ELF 64-bit LSB relocatable, eBPF, version 1 (SYSV), not stripped
```

At commit `76494cd` the two files are identical, 18,120 bytes, with:

```text
ff90e2cd77aa64e3c3ac62d335133950b704036512cb5ff089ee1380d4149b91
```

The digest is a snapshot, not a constant. The invariant is that the build output and the packaged file hash equally after every eBPF source or shared-struct change.

For descriptor verification:

```bash
llvm-objdump -s -j maps openwrt/ua2f-rs/files/ua2f-ebpf
llvm-objdump -t openwrt/ua2f-rs/files/ua2f-ebpf
```

The symbol table maps `FLOW_DESYNC`, `PKT_CONFIG`, `SCRATCH`, `STATS`, and `UA_TEMPLATE` to offsets in the `maps` section. Each descriptor is seven little-endian `u32` values: type, key size, value size, max entries, flags, inner-map index, NUMA node.

## Why This Works

- **One counter per flow hash.** The LRU hash is shared across CPUs, so a SYN reset, a payload increment, and the final budget comparison all observe the same value. The eBPF deferral window now matches the configured `desync_reorder_bytes` regardless of which CPU handles each packet.
- **LRU eviction is safe.** If a flow entry is evicted, the next payload packet inserts a fresh counter and is deferred once. Correctness does not depend on the entry surviving; the userspace DFA still owns the reorder decision and UA rewriting.
- **Per-CPU arrays remain appropriate.** `SCRATCH` must be per-CPU to avoid concurrent mutation; `STATS` is additive and aggregated; `UA_TEMPLATE`/`PKT_CONFIG` are read-mostly. Moving only the flow budget to a shared map fixes the semantics without adding locking to the hot path.
- **The ABI is observable.** The map section exposes type, key/value size, and max entries; the symbol table maps names to descriptors; `sha256sum` proves the packaged file is the built file. A struct change that is not followed by a rebuild can be caught before flashing by those checks.

## Verification

```bash
cargo test --workspace --locked
# 71 passed; 0 failed; 1 ignored (ua2f-common + ua2f-core + xtask)

cargo test -p ua2f-core --no-default-features --locked
# 69 passed; 0 failed; 1 ignored

sh scripts/test_openwrt_init.sh
# [test_openwrt_init] all init & hotplug assertions passed
```

The adjacent TFO/empty-SYN guard is covered by `ebpf_ipv4_syn_bypass_mark_requires_a_proven_empty_payload` (`ua2f-core/src/regression_tests.rs:1408`), which is a source-level contract check. There is currently no runtime unit test for the BPF map type; the ELF descriptor dump above is the verification for `FLOW_DESYNC` being type 9, key 4, value 4, max 4096.

After any `PacketConfig`, `Stats`, `UaTemplate`, `ScratchState`, or map declaration change:

1. Run `cargo run -p xtask -- build-ebpf --release`.
2. Compare the two `sha256sum` outputs.
3. Dump the `maps` section and confirm all five type/key/value/max tuples.
4. Confirm the maximum `r10` offset is at most 112 bytes.
5. Run the workspace tests and `scripts/test_openwrt_init.sh`.

## Prevention Checklist

- Never use a per-CPU map for a cross-CPU budget or any value that must be compared globally; use `LruHashMap` or an explicit atomic.
- Keep `FLOW_DESYNC` as `BPF_MAP_TYPE_LRU_HASH` (type 9), key 4 bytes, value 4 bytes, 4096 entries unless a measured workload justifies a different cap.
- Keep `ScratchState` and the checksum word arrays in `PerCpuArray`; do not move them to the BPF stack.
- After changing any `#[repr(C)]` shared struct, rebuild the ELF and verify all five map value sizes before updating the packaged file.
- Keep the packaged `openwrt/ua2f-rs/files/ua2f-ebpf` hash equal to the `xtask` build output; if CI has `llvm-objdump`, parse the map section instead of relying on size alone.
- Preserve the 112-byte stack headroom when adding helpers; re-run the `r10` offset check after verifier-sensitive changes.
- If IPv6 desync deferral is added to the TC path, extend the key to include the address family and do not reuse the IPv4-only `hash_ipv4_flow` key space.
- Remember that `EbpfLoader::btf(None)` (`ua2f-core/src/ebpf_loader.rs:27`) means there is no BTF fallback: map symbols and descriptors are the ABI.

## Related Issues

- Commit `0f08b65` (`fix(ebpf): normalize IPv4 TTL/IPID on UDP/non-TCP, share FLOW_DESYNC across CPUs, and rebuild eBPF ELF`) introduced the shared `LruHashMap` and the rebuilt ELF.
- Commit `e3ba0b8` added the IPv6 extension-header walk, non-initial-fragment skip, and strict IPID guard around the same map usage.
- Commit `76494cd` packaged the rebuilt 18,120-byte ELF.
- Core desync and fragment behavior is documented in `docs/solutions/logic-errors/desync-reorder-fragment-tfo-hardening.md`.
- OpenWrt activation and validation are documented in `docs/solutions/integration-issues/openwrt-init-luci-ebpf-validation-alignment.md`.
