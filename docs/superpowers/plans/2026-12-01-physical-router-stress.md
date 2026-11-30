# Physical Router Stress Validation Plan

> Execute inline: this is an authorized real-router validation, not a firmware flash or GitHub publication. Dedicated execution/subagent skills are unavailable.

**Goal:** Validate the repaired ARM64 build on `192.168.23.1` and measure CPU, throughput, latency and UA correctness under bounded stress.

**Architecture:** Preserve the existing UCI configuration and installed files before deploying the ARM64 APK. Use isolated, named namespace receivers and LAN-originated traffic. Test router changes serially; build and read-only checks may run concurrently.

**Tech Stack:** ImmortalWrt APK3, Rust static musl, eBPF TCX, NFQUEUE, nftables, SSH, existing benchmark suite, `/proc/stat` and per-process accounting.

**Spec:** User request: perform physical-router tests on `192.168.23.1`, including stress tests to inspect CPU usage.

## Global Constraints

- No firmware flash, router reboot, Git commit or GitHub push.
- Preserve pre-existing workspace edits and `.compound-engineering/config.local.yaml`.
- Restore byte-identical original UCI, firewall offload settings and remove only test-owned resources.
- Retain backups locally and on the router; leave the verified repaired package running if validation succeeds.
- CPU reporting distinguishes whole-device 0–100% from daemon 100% per occupied core (four-core maximum 400%).
- Namespace receivers share router CPU; document this overhead and do not claim physical WAN/PPE verification.
- Do not capture ordinary user traffic; any captures are confined to isolated namespaces.

### Task 1: Baseline, build and deployment

- [x] Inspect architecture, service, queues, memory, thermal status and existing test resource names.
- [x] Save original UCI, installed binaries/init/hotplug, package metadata and firewall policy.
- [x] Build static ARM64 core and native `0.1.1-r4` APK; verify ELF and hashes.
- [x] Install without overwriting original UCI, reconcile protected `/etc` init file, verify actual installed hashes and new queues/TCX.

### Task 2: Functional regression

- [x] Run existing physical HTTP regression in eBPF off/on modes, including chunk extensions, split-UA retransmission, reordered packets and atomic firewall reload.
- [x] Validate full-feature HTTP and packet behavior, using isolated resources and saved original UCI for recovery.
- [x] Record failures without hiding earlier attempts; restore configuration between independent fixtures.

### Task 3: Pressure and CPU

- [x] Run five-mode full benchmark: direct, UA-only eBPF, UA-only NFQUEUE, L3/L4, full desync; retain request correctness and CPU deltas.
- [x] Continuously sample CPU (whole-device, daemon and receiver), softirq, queues, memory and temperature, with phase labels.
- [x] Add sustained bounded workload for UA-only and full-feature configurations; report averaging windows and sampling overhead honestly. Each mode uses one million 1 KiB requests, plus three diagnostic CPS repeats.
- [x] Check eBPF counters, queue losses, errors and kernel/service health; preserve raw evidence.

### Task 4: Recovery and report

- [x] Restore and hash-check original UCI; verify daemon, configured queues, TCX, firewall offload policy and no pending UCI.
- [x] Verify test namespaces, rules and temporary capture processes are gone. A deprecated host SLAAC cache entry is documented; no administrator permissions are available to remove it immediately.
- [x] Archive build hashes, functional results, stress CPU samples and reproducible commands in local ignored `dist/`.
- [x] Write Chinese summary with CPU conventions, performance tradeoffs, failures and explicit hardware-offload limits.
