# x86 Full Features Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Test the existing x86 OpenWrt build with all optional packet features enabled and report both successes and failures without changing production code.

**Architecture:** Reuse the isolated QEMU/KVM guest in `/tmp/ua2f-x86vm.JxNmBt`; put this run's scripts, captures and results in `/tmp/ua2f-x86full.BbyZPF`. Run serial guest mode changes, first the existing HTTP regressions and then controlled LAN-bridge-to-test-namespace packet checks. Save and restore guest UCI; never access the physical router.

**Tech Stack:** OpenWrt 24.10.4 x86_64, Linux 6.6.110, Rust musl helper, Python host harness, tcpdump, nftables, QEMU/KVM.

**Spec:** User request to test with all the other features enabled, following the prior UA-only acceptance.

## Global Constraints

- Keep production source at `e7d3846`; no fixes, commits or pushes are authorized by this test request.
- Preserve existing untracked user config and prior validation documents.
- Enable UA, TTL=64, IPID zero, TCP Timestamp removal, initial window=65535, QUIC blocking, desync reorder and desync inject. Test both NFQUEUE-only and eBPF ingress modes.
- Use explicit desync ports including the actual test service; validate both a bounded budget and the normal 1500-byte/8-packet budget.
- Verify packet effects at an isolated receiver, not only startup logs; distinguish blocked QUIC from allowed UDP and expected no-offload behavior with TTL/IPID enabled.
- Retain diagnostic failures, document limitations and restore the guest configuration before shutdown. No host route/firewall changes, no physical router access.
- No subagent executor is available; perform this validation inline. No production implementation/worktree is needed.

## Task 1: Prepare

- [x] Boot the existing guest, save its original config and process/file facts, and verify the installed build.
- [x] Run host Rust tests and script checks as independent read-only baseline checks.
- [x] Enable all features with a bounded desync budget; record actual command line, UCI and nft rules.

## Task 2: Exercise full configuration

- [x] Run the existing 22-case HTTP regression matrix with all features enabled; save every failure without relabelling it as success.
- [x] Add isolated LAN-client/WAN-peer namespaces and capture pre/post forwarding packets to assert TTL, eligible IPID, Timestamp removal, SYN window, reorder and injected low-TTL bad-checksum packets.
- [x] Check QUIC/UDP443 blocking against allowed UDP, HTTP, real TLS and non-HTTP TCP; inspect offload policy with all features enabled.
- [x] Repeat appropriate cases with the normal 1500-byte/8-packet reorder budget and concurrent HTTP requests; collect daemon counters per mode.

## Task 3: Deliver

- [x] Save raw JSON, captures, scripts and hashes under ignored local `dist/x86-full-20261201/`; write `docs/validation-2026-12-01-x86-full-features.md`.
- [x] Restore the exact guest config, remove this run's namespaces/rules/processes, shut down only this VM and test peers, and verify test listeners are gone.
- [x] Check Git/source state and report exact pass counts, bugs and untested boundaries.

Outcome: HTTP regressions 44/44, packet matrix 77/81 (two reproducible pure-NFQUEUE L3 defects in two budgets), separate SYN field checks 8/8, WAN connectivity/load 10/10, custom UA 10/10. The existing ignored checksum boundary fails when forced. No product fixes were requested or made; see the full report for the pre-readiness UA observation and retained fixture diagnostics.
