# Full-features correctness fixes implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking. Neither execution skill/tool is available in this session; execute inline with explicit checkpoints and local review.

**Goal:** Repair the four confirmed full-features defects without regressing UA-only selective offload.

**Architecture:** Keep NFQUEUE as the sequence-aware HTTP owner. When TTL/IPID require per-packet work, queue original-direction TCP even after classification and queue UDP after exemptions/QUIC policy. Remove queue bypass, and preserve dispatch across restart/reload; explicit stop still restores the firewall. Generate deliberately invalid desync checksums through one exhaustively tested helper.

**Tech Stack:** Rust, POSIX shell, nftables, procd, x86_64-musl, isolated QEMU OpenWrt.

**Spec:** `docs/validation-2026-12-01-x86-full-features.md` (failure evidence and prior acceptance matrix).

## Global constraints

- No production router `192.168.23.1`, GitHub push, release publication or unrelated edits.
- Preserve `.compound-engineering/config.local.yaml` and previous validation evidence.
- Only-UA configuration retains mark-43/HTTPS/UDP offload; eBPF is not hardware PPE.
- Fail closed while restarting or without NFQUEUE listeners, but retain SSH/private/interface exemptions and intentional stop behavior.
- Retain original VM UCI bytes, remove test fixtures and shut down VM after testing.

### Task 1: Desync checksum boundary

**Files:** Modify/test `ua2f-core/src/l3_desync.rs`; update stale comment in `ua2f-core/src/netlink.rs` alongside lifecycle fix.
**Interfaces:** Add `fn invalid_tcp_checksum(correct: u16) -> u16`, consumed by both IP-family inject builders.

- [x] Remove the ignore from `desync_inject_badsum_never_uses_ones_complement_zero`; run `cargo test -p ua2f-core desync_inject_badsum_never_uses_ones_complement_zero --locked` and confirm the existing 0xaaaa fixture fails.
- [x] Add an exhaustive test: `for correct in 0..=u16::MAX { let fake = invalid_tcp_checksum(correct); assert!(![0, 0xffff, correct].contains(&fake)); }`.
- [x] Implement XOR 0x5555 normally; if the result is 0 or 0xffff use XOR 0x5554. Both exceptional correct values then produce neither zero representation nor the correct checksum.
- [x] Replace both duplicate transforms with the helper; run targeted and workspace Rust tests.

### Task 2: Per-packet NFQUEUE firewall coverage

**Files:** Modify `openwrt/ua2f-rs/files/ua2f-rs.init`, test `scripts/test_openwrt_init.sh`.
**Interfaces:** Append optional `per_packet_l3` argument 11 (default 0) to `setup_firewall` and `write_runtime_nft`, including hardware/software fallback calls. Derive it from `ttl > 0 || ipid_zero == 1` in `apply_uci_firewall`.

- [x] Add shell assertions for both eBPF modes and TTL-only/IPID-only configs: no `ct direction original ct mark 43 return`; contain `meta l4proto udp ct direction original counter queue num 10010-10013`; no flow-add rules under TTL/IPID. Confirm baseline fails.
- [x] Emit mark-43 return only when `per_packet_l3=0`, and UDP queue only when `per_packet_l3=1`, after interface/private/QUIC exemptions. Always queue L3 UDP, even with TC active, so attachment loss cannot silently remove coverage.
- [x] Assert UA-only retains mark-43 return, HTTPS bypass, UDP offload and no UDP NFQUEUE rule. Test hardware/software fallback forwarding of the new argument and direct calls not inheriting previous config.
- [x] Run `sh scripts/test_openwrt_init.sh` and syntax checks.

### Task 3: Fail-closed lifecycle

**Files:** Modify init and tests above; document operational change in `docs/service-lifecycle.md` (there is no root README).
**Interfaces:** Override `restart()` (rc.common preserves this function); use a shell-local restart guard to let `stop_service()` cancel reconciliation without deleting dispatch. `reload_service()` calls `restart`.

- [x] Remove `bypass` from generated queue rules. Update old expected strings and add `assert_not_contains "$rules" ' bypass'` after start/reload/fallback.
- [x] Add restart mocks that inspect the loaded table at both stop/start boundaries, reject standalone table deletion, and simulate start failure; explicit stop must still remove dispatch and restore fw4.
- [x] In `restart`, validate/apply safe rules with `apply_uci_firewall 1` before stopping old core. Abort without stopping on preflight failure. Keep rules across stop/start and failed start; use the existing rc.common TERM handling. Disabled/handle_fw=0 paths keep intentional cleanup semantics.
- [x] Update NFQUEUE comments: neither full-queue FAIL_OPEN nor missing-listener queue bypass is enabled.
- [x] Run init/hotplug and benchmark lifecycle tests. Document interruption/retry behavior, explicit stop and manually managed firewall limitation.

### Task 4: Build and actual x86 acceptance

**Files:** New report `docs/validation-2026-12-01-full-features-fixes.md`; ignored artifact directory `dist/x86-fixes-20261201/`. Extend persistent tests under `scripts/` for lifecycle where practical; retain temporary packet helpers/results separately.
**Interfaces:** Existing musl build and `scripts/package_release.sh --version 0.1.1-r4`, verified by `scripts/verify_package_release.sh`.

- [x] Run workspace and no-default-feature tests, shell tests and packaging tests.
- [x] Correct repository `verify_router.py` readiness to wait for a new PID, configured queue numbers and matching `--ebpf` option; add five no-router unit tests in `scripts/router_bench/test_verify_readiness.py`. Both PID absence and lingering old queues were observed in live validation.
- [x] Build static x86 core; reuse unchanged verified eBPF ELF; package IPK/tar (OpenWrt 24.10 uses opkg) and verify contents. Install only in isolated x86 guest.
- [x] Re-run full protocol matrix (expected 81/81), HTTP two-budget suite (44/44), WAN/load and custom UA checks. Keep all raw pcaps/JSONs, including failures.
- [x] With continuous HTTP requests test delayed start, restart/reload, daemon crash/respawn and absent queue listeners. Connection errors are allowed while unavailable; original UA at receiver is never allowed. Check SSH remains reachable and intentional stop removes table.
- [x] Restore UA-only config and re-run selective software offload (HTTP mark44/no OFFLOAD, HTTPS/binary/UDP OFFLOAD). This does not certify physical hardware PPE.
- [x] Review complete diff using requesting-code-review checklist (no independent reviewer available), restore exact VM UCI, clean fixtures, power off. Record commands, counts, hashes and limitations in report. No automatic commit/push.
