# Stream safety and OpenWrt validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Correct the eleven verified review findings, build a new aarch64 OpenWrt bundle, and validate it on 192.168.23.1 with configuration rollback.

**Architecture:** Keep HTTP parsing in one userspace stream owner; TC retains L3/L4/QUIC work but must not pre-rewrite HTTP or bypass sequence initialization. Track bounded sequence-indexed rewrite history, replay overlapping retransmits, and drop gaps/expired history so TCP retries without leaking bytes. HTTP close requests remain on the inspected path until conntrack destruction rather than offloading before acknowledgement.

**Tech Stack:** Rust, Aya eBPF, POSIX shell, Bash, nftables, OpenWrt procd/UCI, Python integration tests.

**Spec:** The eleven findings in the preceding review and `CODING_STANDARDS.md`.

## Global Constraints

- Preserve unrelated user files; do not commit or publish without a request.
- Keep 32-bit targets free of unconditional 64-bit atomics and Aya requirements.
- Do not permit ungated fw4 offload after a failed patch or downgrade.
- Retain backups on failed restore; signal handlers must exit through EXIT cleanup.
- SSH writes are limited to the requested router; save its configuration and installed files before deployment.
- Report the throughput tradeoff from routing HTTP through NFQUEUE; do not reuse old fast-path benchmark claims.

## Task 1: Sequence-aware HTTP processing

Files: `ua2f-core/src/http_dfa.rs`, new `ua2f-core/src/tcp_stream.rs`, `ua2f-core/src/main.rs`, `ua2f-core/src/cache.rs`.

- [x] Add a `TcpStream` owner with `feed_segment(seq, payload, spans) -> Option<FlowVerdict>` and bounded per-segment rewrite history. `None` means drop without advancing the parser.
- [x] Test split header retransmission, overlapping/resegmented retransmission, sequence wraparound, gaps followed by retries, history eviction, and custom-template offsets. Assert retransmitted UA spans equal the original rewrite positions and gap packets do not advance `next_seq`.
- [x] Seed sequence tracking on SYN (including the SYN sequence byte), keep FIN history until conntrack destruction, reject missing state on already classified HTTP, and retain close-request state with mark 44.
- [x] Run `cargo test --workspace --locked` and `cargo test -p ua2f-core --no-default-features --locked`.

## Task 2: HTTP framing and TC consistency

Files: `ua2f-core/src/http_dfa.rs`, `ua2f-ebpf/src/main.rs`, `ua2f-core/src/regression_tests.rs`.

- [x] Add chunk-extension state, including split quoted extensions; verify `1;foo=bar` followed by another request locates the second UA.
- [x] Route HTTP UA processing exclusively to NFQUEUE so pipelined requests, partial next headers, HTTP/1.0 keep-alive, and retransmissions share one parser. Do not mark pure SYNs as queue bypasses.
- [x] Bypass private destinations before TC mutations, and cover the full 40-byte TCP option space for Timestamp removal.
- [x] Compile BPF with the pinned nightly and run host and source-contract regression tests before deployment.

## Task 3: Safe firewall failure paths

Files: `openwrt/ua2f-rs/files/ua2f-rs.init`, `scripts/test_openwrt_init.sh`.

- [x] Change insert-failure tests to require removal of fw4's unconditional rule before own-flowtable fallback.
- [x] Propagate delete failures in offload-disabled modes and abort setup rather than reporting successful unsafe fallback.
- [x] Stop accepting legacy TC HTTP-close marks as permission to offload an HTTP connection.
- [x] Run `sh scripts/test_openwrt_init.sh` and inspect generated rules for marks 0, 43, 44 and 45.

## Task 4: Benchmark lifecycle

Files: `scripts/router_bench/run_router_bench.sh`, `scripts/router_bench/selftest.sh`, new lifecycle regression tests.

- [x] Use `trap cleanup EXIT`, `trap 'exit 130' INT`, and `trap 'exit 143' TERM`.
- [x] Create each router backup with remote `mktemp`; require a successful copy before mutation; delete only after successful restore, retaining failed backups with a visible error.
- [x] Test two consecutive runs with an intervening configuration change, failed copy/restore, and TERM exit status/no post-signal writes using remote-operation mocks.
- [x] Run benchmark syntax/dry-run and loopback checks using an external build directory, without deleting preexisting artifacts.

## Task 5: Build, review and hardware acceptance

Files: release artifacts outside source tree, validation report under `docs/`.

- [x] Review the diff against every finding and run workspace, no-eBPF, OpenWrt, lifecycle, packaging and whitespace checks (whole-repo rustfmt has preexisting differences).
- [x] Build static aarch64 core and BPF ELF; verify ELF architecture/interpreter and package contents.
- [x] Save router configuration, deployed binaries/init/hotplug and package inventory in a uniquely named backup, then deploy new files without replacing user configuration.
- [x] Validate routing through a dedicated network namespace, normal/split/pipelined/chunked/HTTP1.0 traffic, retransmission/ordering where raw access is available, private bypass, service restart and firewall recovery. Run bounded benchmark workloads.
- [x] Restore original UCI and remove only test-created namespace/rules/processes; leave the tested new plugin deployed only if service and SSH health checks pass. Retain rollback archive and report exact results, omissions, artifacts and performance limitations.

Execution: inline in this session because no subagent execution tool is available. Work was performed in-place; no independent subagent review was available.

Final result: core/LuCI 0.1.1-r3 and Chinese 26.335.2 installed; 66/66 final quiet hardware regressions and 25/25 bounded benchmark workloads passed. Original UCI restored and test network resources removed. See `docs/validation-2026-12-01-openwrt.md` for artifact hashes, measured performance, earlier unexplained transient timeout and the preexisting ignored test.

Implementation adjustment: SYN Timestamp clearing moved entirely to NFQUEUE after the expanded TC option walk proved too costly for the actual verifier. Hardware testing also exposed a non-atomic firewall reload window; reload now replaces dispatch rules in one nft transaction, with both failure-path and concurrent-traffic coverage.
