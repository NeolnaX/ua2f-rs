# Review-fix validation — 2026-12-01

Scope: the seven findings supplied by the user against
`4de4a6c742b3795a32b67f38130bcf38c64b6f37`. Changes are local and uncommitted.
No GitHub publication or physical-router deployment was performed.

## Finding disposition

| Finding | Fix | Validation |
| --- | --- | --- |
| 1. Optional reply SYN-ACK queues blackhole exempted connections | Reply inspection uses queue bypass; LAN/TUN reply interfaces and configured private reply sources return before it. Protected original queues remain fail-closed. | Shell rule/order assertions; real nft loading; private and TUN TCP handshake plus exact echo with no core/listeners. Public protected TCP times out as a negative control. |
| 2. Crash removes TC but leaves HTTPS bypass | Any configured TTL/IPID/timestamp/SYN-window mutation suppresses HTTPS bypass independently of TC. Automatic asynchronous bypass restoration is removed. UA-only HTTPS bypass is retained. | Attached/missing-TC and reload shell matrix; real SIGKILL/procd respawn leaves HTTPS fallback installed. |
| 3. Restart overlaps old queue owner | Capture old PIDs, wait up to three seconds before start, refuse overlap on timeout. Queue acquisition retries transient busy errors for up to two seconds per queue. | Asynchronous-stop/stuck-owner shell cases; ten real procd restarts; real competing listener acquires its queue after the previous owner exits. |
| 4. Reconcile/shared runtime-file race | Cancel stale reconcile before preflight and do not spawn new automatic reconcile children. Each invocation generates and loads its own mktemp ruleset, publishing it by atomic rename only after a successful nft transaction. | Deterministic interleaved writers use distinct nft inputs; failed preflight/load retains dispatch and does not publish a rejected runtime file. |
| 5. Large UDP truncated/reinjected | Copy 65,531 bytes into a 69,632-byte heap buffer; check CAP_LEN and declared IP length before the handler; drop incomplete copies; bound replacement ranges and NLA length. | Unit boundary tests and twenty real IPv4/IPv6 UDP echo/drop cases with eBPF off/on. |
| 6. Broadcast/multicast control UDP depends on core | Unconditional IPv4 multicast/limited-broadcast and IPv6 multicast returns before QUIC blocking or queueing. Matching TC exemptions precede mutations. | Shell assertions, including bypass_intranet=0 and QUIC order; rebuilt BPF loads successfully on the VM. DHCP lease renewal itself was not exercised. |
| 7. Selftest creates Python cache | Disable bytecode for readiness tests in selftest and CI; fail the pollution check on __pycache__. | Full benchmark selftest and separate readiness suite pass; no new cache directory. |

The readiness helper additionally handles option-looking UA values, mixed
old/new generations, and invalid/empty numeric UCI values explicitly.

## Automated checks

- `cargo test --workspace`: **88 passed** (common 2, core 85, xtask 1).
- `cargo test -p ua2f-core --no-default-features`: **85 passed**.
- `sh scripts/test_openwrt_init.sh`: passed.
- `busybox ash scripts/test_openwrt_init.sh`: passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/router_bench/test_verify_readiness.py`:
  **9 passed**.
- `bash scripts/router_bench/selftest.sh`: passed, including lifecycle restoration,
  signal handling, report calculations and all five local workloads (5,216
  measured requests). These are localhost harness checks, **not router throughput
  or CPU measurements**.
- `bash scripts/test_package_release.sh`: passed (mock-ELF packaging matrix).
- Real x86_64-musl and aarch64-musl release builds: passed, both without PT_INTERP.
  The AArch64 build used `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld`.
- `cargo run -p xtask -- build-ebpf --release`: passed; the resulting object is
  synchronized into `openwrt/ua2f-rs/files/ua2f-ebpf` and loaded successfully by
  the VM kernel.
- Actual release archives/IPKs for both userspace targets were generated and
  checked using `scripts/verify_package_release.sh`, version
  `0.1.0-reviewfix.20261201`. The package regression tests are not a substitute
  for this real-binary packaging check; both were run.
- `git diff --check`: passed.

### Baseline toolchain warnings

`cargo clippy --workspace --all-targets -- -D warnings` does **not** pass:
the existing xtask `match_like_matches_macro` warning blocks it. Allowing only
the known baseline warning classes below makes the full workspace check pass:

```sh
cargo clippy --workspace --all-targets -- -D warnings \
  -A clippy::match_like_matches_macro \
  -A clippy::chunks_exact_to_as_chunks \
  -A clippy::op_ref \
  -A clippy::too_many_arguments \
  -A clippy::unnecessary_mut_passed
```

Full `cargo fmt --all -- --check` also finds pre-existing formatting differences
in HTTP/desync/regression code. A read-only check of HEAD's http_dfa.rs confirms
that baseline mismatch. Targeted rustfmt checks pass for the changed userspace
main/netlink files and the new probe; the BPF file retains existing formatting
differences. Unrelated code was not reformatted to hide these failures.

## Real OpenWrt kernel checks

Environment: disposable x86 VM cloned from an existing test image, OpenWrt
24.10.4, Linux 6.6.110, two vCPUs and 768 MiB RAM. Test traffic crossed a virtual
LAN/router/WAN topology with isolated client/server network namespaces. It did
not cross the physical router at 192.168.23.1.

For **each** of eBPF disabled/enabled:

| IP family | Application UDP payload bytes | Expected and observed result |
| --- | --- | --- |
| IPv4 | 15,972; 16,000; 60,000; 65,503 | Exact-length, byte-for-byte echo |
| IPv4 | 65,507 | Fail-closed drop (IP packet exceeds NLA ceiling) |
| IPv6 | 15,952; 16,000; 60,000; 65,483 | Exact-length, byte-for-byte echo |
| IPv6 | 65,527 | Fail-closed drop (IP packet exceeds NLA ceiling) |

All **20/20** cases passed. Unit tests additionally check the precise
65,531-byte IP-payload representation boundary.

Additional real-kernel checks passed:

- **10/10** consecutive init/procd restarts: old PID gone, new PID with all four
  configured NFQUEUE listeners.
- SIGKILL while eBPF enabled: no HTTPS return/bypass appears during the outage;
  procd subsequently respawns the core and the four listeners recover.
- Invalid TTL 999: real rc.common `start` returns failure through service_started.
- Concurrent listener: the second process survives initial ownership contention
  and acquires the queue after the procd-owned instance exits. Linux returned
  EPERM for the occupied queue; the fix normalizes it to busy **only** when the
  kernel listing corroborates ownership. An unrelated permission error remains
  fatal; unit tests cover both paths.
- With listeners absent and desync injection enabled: protected public original
  TCP times out, while configured private-destination and TUN-exempt TCP complete
  handshake and an exact eight-byte echo.

### Fixture corrections during testing

Earlier attempts exposed fixture issues and were not counted as passes:
fw4 reload removed transient virtual-interface accept rules; inherited virtual
LAN RAs selected another IPv6 gateway; a failed IPv6 neighbor entry prevented
the intended route from being used. Final checks reinstall fixture forwarding
rules and pin the synthetic IPv6 route/neighbor. This does **not** certify all
IPv6 neighbor-discovery behavior. The initial real queue-contention check also
exposed the EPERM-vs-EBUSY kernel behavior, which was fixed and retested.

## Boundaries and operational tradeoffs

- The stricter HTTPS fallback deliberately trades some L3/L4-mode fast-path
  performance for crash-safe rewriting. **UA-only** selective HTTPS/UDP/non-HTTP
  offload rules remain covered by regression assertions.
- Broadcast/multicast exemption is not blanket router-originated UDP exemption.
  Unicast DNS/NTP/WireGuard and unicast DHCP renewal to non-exempt public servers
  can still stall during a core outage when per-packet L3 protection is enabled.
- IP packets above 65,531 bytes are deliberately dropped on protected queues,
  not silently truncated or accepted unmodified. Per-queue receive heap use
  increases by 52 KiB. Jumbo/GSO policy beyond that limit was not expanded.
- A TUN-named virtual Ethernet interface verified nft interface-pattern behavior;
  this is not an end-to-end test of a particular VPN/proxy application.
- No physical PPE, physical-router CPU/stress result, real WAN DHCP renewal, or
  new 32-bit ARM/MIPS build is claimed. x86 eBPF attachment is not hardware PPE.
- Final review was a local requirements/diff self-check, not an independent
  model review; no reviewer-agent tool was available.

## Local artifacts

Logs, disposable guest scripts, release archives and IPKs are in
`dist/review-fixes-20261201/` (git-ignored). SHA256SUMS identifies the archives.
The cloned VM disk is retained under `/tmp/ua2f-review-vm.4JH2uA/`; the source
image was not overwritten. Test namespace resources were removed, the guest's
original UCI file restored, and the VM powered off; QEMU exit and serial
`reboot: Power down` were confirmed.
No SSH private key is copied into the artifact directory.

Pre-existing bench_srv/bench_cli target directories that blocked the pollution
check were preserved at `/tmp/ua2f-bench-residue.9I7MqN/`, not deleted.
The user's `.compound-engineering/config.local.yaml` remains untouched.
