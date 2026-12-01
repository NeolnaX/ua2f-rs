# Firewall lifecycle and NFQUEUE integrity Implementation Plan

> **For agentic workers:** Execute task-by-task in this session; independent-agent execution tools are unavailable.

**Goal:** Fix the seven reported review findings without reducing UA-only selective acceleration.

**Architecture:** Preserve protected original-direction fail-closed dispatch, but exempt reply injection and multicast/broadcast control traffic. Keep HTTPS in NFQUEUE whenever L3/L4 mutations are configured, eliminate automatic bypass restoration, wait for old queue owners and retry transient EBUSY. Receive full representable netlink payloads and drop incomplete copies before parsing or mutation.

**Tech Stack:** POSIX sh/BusyBox, nftables, Rust/libc, Python unittest.

**Spec:** User-provided seven-finding review; `docs/service-lifecycle.md`; `CODING_STANDARDS.md`.

## Global Constraints

- Preserve the untracked `.compound-engineering/config.local.yaml`.
- No router deployment, GitHub changes, or automatic commits.
- Preserve embedded portability and avoid enlarging worker stack allocations.
- Keep SSH/private/interface exemptions and UA-only HTTPS/UDP/non-HTTP acceleration.

### Task 1: Firewall exemptions and crash-safe HTTPS

**Files:** `openwrt/ua2f-rs/files/ua2f-rs.init`, `scripts/test_openwrt_init.sh`.

- [x] Add assertions that reply injection uses queue bypass and excludes private/TUN replies; original queues never use bypass.
- [x] Assert TTL/IPID/window/timestamp configurations never restore HTTPS bypass, even after TC attachment and reload; UA-only still does.
- [x] Exempt IPv4 broadcast/multicast and IPv6 multicast before UDP blocking/dispatch.
- [x] Run `sh scripts/test_openwrt_init.sh`, observe new failures, implement rules, rerun.

### Task 2: Restart handover and isolated nft transactions

**Files:** init and init tests above; `ua2f-core/src/netlink.rs`, `ua2f-core/src/main.rs`.

- [x] Validate configuration and cancel stale reconciliation before restart preflight.
- [x] Generate/load each ruleset from a private mktemp file; publish successful rulesets by atomic rename.
- [x] Simulate asynchronous stop and a stuck old PID; wait at most three seconds before starting, return failure on timeout.
- [x] Retry only queue EBUSY for at most two seconds; test retry success, bounded exhaustion, and other errors without requiring privileged sockets.
- [x] Test disabled/handle_fw-disabled restart cleanup and failed preflight preserving the old daemon.

### Task 3: Complete NFQUEUE payloads

**Files:** `ua2f-core/src/netlink.rs`, `ua2f-core/src/main.rs`.

- [x] Test 16 KiB, 60 KiB, 65531-byte payloads, CAP_LEN truncation and IPv4/IPv6 declared-length truncation.
- [x] Use copy range 65531 and a heap-allocated 69632-byte receive buffer; reject oversized recv datagrams.
- [x] Drop incomplete payload copies before invoking the packet handler; enforce replacement range and u16 attribute bounds.
- [x] Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` (strict lint blocked by existing baseline warnings; explicit baseline allowlist passes).

### Task 4: Harness hygiene and readiness

**Files:** `scripts/router_bench/selftest.sh`, `verify_router.py`, `test_verify_readiness.py`, `docs/service-lifecycle.md`.

- [x] Disable Python bytecode generation for readiness tests and detect cache residue.
- [x] Test exact `--ebpf` custom-UA values, mixed old/new PIDs and empty numeric UCI options; parse options respecting value arguments.
- [x] Run shell/BusyBox regression tests, Python unittests, full benchmark selftest and release verification where available.
- [x] Document payload size limits, control-traffic exemptions, crash-safe HTTPS policy and validation limits; review final diff against all seven findings.

## Evidence-driven adjustments

- Real OpenWrt rc.common discards the direct start_service return value: added
  service_started propagation and verified invalid UCI fails on the VM.
- The guest BusyBox has neither fractional sleep nor usleep: retain a bounded
  integer-sleep fallback for the old-generation exit wait.
- Linux 6.6 reports EPERM when another netlink port owns a queue. Normalize only
  that bind error, and only with corroborating kernel queue-listing evidence,
  then apply the same bounded EBUSY retry. Real listener handover passes.
- Align TC broadcast/multicast exemptions with nftables; a later nft return
  cannot undo a mutation already made at TC ingress. Rebuilt the packaged BPF.
- Added disposable OpenWrt VM checks beyond mocked shell tests: 20 UDP cases,
  10 real procd restarts, crash/respawn, listener handover, and private/TUN TCP
  exemptions while the core is absent. The VM is not the physical router.
- See `docs/validation-2026-12-01-review-fixes.md` for results and limitations.
