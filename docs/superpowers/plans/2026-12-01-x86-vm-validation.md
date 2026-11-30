# x86 OpenWrt VM Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Boot an isolated x86_64 OpenWrt VM and validate the existing `e7d3846` UA-only configuration, eBPF compatibility, HTTP regression cases, packaging and software flow offload.

**Architecture:** QEMU/KVM with two virtio NICs and user-mode networks; host-forwarded management/test sockets bind only localhost. Use a fresh writable ext4 guest disk, a unique SSH key, and the existing sequence-aware build. Keep VM tools, image, keys and raw results in `/tmp/ua2f-x86vm.JxNmBt`; do not change production router, host routes/firewall or production source code.

**Tech Stack:** QEMU/KVM, OpenWrt 24.10.4 x86/64, Rust musl, Aya eBPF, nftables, opkg, SSH.

**Spec:** User request to launch an x86 virtual-machine platform and test, following the clarified requirement that only UA rewriting is enabled while unrelated eligible traffic may offload.

## Global Constraints

- Test the pushed source revision; do not push further changes without a new request.
- Download/extract host QEMU tools locally; do not install host services or change physical networking.
- Verify official image checksums before boot and keep SSH/HTTP host forwards on 127.0.0.1.
- Configure only UA rewriting: TTL/window zero, IPID/Timestamp/QUIC/desync off; distinguish NFQUEUE and eBPF modes.
- Never describe software OFFLOAD or virtual-NIC throughput as hardware PPE validation.
- Keep the existing ignored checksum edge and earlier unexplained router timeout visible in the prior report; this run cannot erase those findings.

## Task 1: Boot and package

- [x] Verify KVM access and locally unpack QEMU, firmware and any missing shared libraries.
- [x] Download official kernel/rootfs and verify SHA256; inject only the ephemeral SSH public key into the guest image.
- [x] Boot a two-vCPU VM with 768 MiB RAM, writable disk and isolated user networking; record OS/kernel/architecture.
- [x] Build static x86_64 musl core and test peer; package the core+BPF with `scripts/package_release.sh --target x86_64-unknown-linux-musl --version 0.1.1-r3`, verify contents, install required guest packages and the IPK.

## Task 2: Functional acceptance

- [x] Test normal, split-name/value, pipelined, HTTP/1.0 keep-alive, chunk-extension and private-bypass cases in NFQUEUE-only and eBPF modes.
- [x] Exercise firewall reload under traffic, rewritten-packet loss/retry, and a pre-parser gap; verify fault-injection counters rather than assuming loss occurred.
- [x] Confirm actual TC/TCX attachment or record verifier/legacy-kernel fallback details, and ensure UA-only options remain disabled throughout.
- [x] Test a real guest LAN-NIC to WAN-NIC path: HTTP UA rewritten, bypassed HTTPS-port/UDP/non-HTTP unchanged, software flowtable counters/conntrack OFFLOAD where available.

## Task 3: Report and cleanup

- [x] Record exact successes, failures, skipped checks and reproducible commands in `docs/validation-2026-12-01-x86-vm.md`; store raw artifacts locally.
- [x] Stop only the QEMU process created for this test after recording results; retain its image/key/log directory for reproduction, without exposing guest ports externally.
- [x] Verify production router untouched and Git source unchanged; leave only this plan/report uncommitted.

Execution is inline because no subagent execution tool is available. This is a validation task, not new feature implementation; guest/tool/image changes are confined to the external test directory. No Git worktree or host network changes are required.
