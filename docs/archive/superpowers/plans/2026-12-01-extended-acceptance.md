# Extended Router Acceptance Plan

> Execute inline: dedicated subagent tools are unavailable. Testing only; no production fixes, Git publication, firmware changes, live WAN protocol changes, or host privileged network changes.

**Goal:** Extend UA-only PPE acceptance with thirty minutes of sustained hardware-mode traffic, directional hardware/software controls, IPv6 cold-neighbor retests, desync CPS diagnostics, multiple source identities, and isolated PPPoE/VLAN coverage.

**Architecture:** Reuse the proven physical LAN → narrow DNAT → physical WAN → Wi-Fi receiver path for long PPE tests. Physical-router configuration changes are strictly serial. A separate disposable x86 VM may run concurrently for encapsulation tests; a VM cannot prove MediaTek PPE. Never replace live WAN with PPPoE or enable VLAN filtering on the production LAN.

**Tech Stack:** OpenWrt, nftables, PPE debugfs, conntrack, iperf3, Python, KVM, isolated network namespaces, Linux PPPoE and VLAN devices.

**Spec:** User requested all outstanding checks listed in the previous response: IPv6 cold neighbors, rare desync CPS failure, long physical PPE tests, independent wired receiver, multi-client, PPPoE/VLAN/IPv6 combinations.

## Global Constraints

- Preserve existing user/source changes. Fresh router backup `/tmp/ua2f-extended.ofnjif/` includes UCI, firewall and network; maintain local copies.
- Original physical service is UA-only, four queues, eBPF on, internal/443 bypass on, software/hardware offload on.
- Record failures without turning expected known-defect reproduction into a pass. No repairs authorized by this test request.
- No test traffic to public endpoints except scoped package retrieval. No ordinary-user payload captures.
- Receiver is currently Wi-Fi, not independent wired hardware. Ask for another machine but continue feasible tests without waiting.
- Separate physical PPE proof from namespace/software or virtual encapsulation compatibility.
- Use only uniquely named owned interfaces/namespaces/tables; preserve preexisting route/address state. Restore UCI/firewall/network byte-identically.
- Report that 30 minutes is bounded endurance, not proof of multi-day stability.

### Task 1: Continuous physical PPE and CPU

**Files:** `dist/extended-acceptance-20261201/{helpers.py,peers.py,soak.py,cpu_sampler.sh,analyze_cpu.py}`.

- [x] Inspect WAN IPv4/IPv6, physical links, original config, host privilege and receiver constraints; save fresh backups.
- [x] Run continuous UA-only/eBPF hardware mode for 30 minutes: forward, reverse and bidirectional iperf, 600 seconds each, without restarting the plugin between directions. Same PID 11003 across all three directions.
- [x] Keep rate-targeted HTTP/TLS controls plus binary TCP/UDP alive; record every failure, UA receiver audit, PPE tuple/counter growth, CPU, RSS, temperature and queue drops. HTTP/TLS/binary passed; primary UDP timed out in forward and bidirectional phases and stopped early. Separate continuing UDP observer retained all subsequent timeouts; do not call UDP a pass.
- [x] Run shorter directional hardware/software controls, retaining exact offload flags and separating stale PPE entries. All 9 stages completed. HW repeat reverse 4/4 flows bound; endurance reverse 2/4 only. Software has no BND.
- [x] Restore configuration and stop all owned processes, then analyze CPU windows. Post-soak health checks passed, including byte-identical config/firewall/network, installed hashes, queues and TCX. Recheck after ND/CPS.

### Task 2: Isolated protocol and multiple-client coverage

**Files:** new encapsulation/multi-source fixtures under `dist/extended-acceptance-20261201/`; disposable VM files under fresh `/tmp` directory.

- [x] Inspect available PPPoE client/server tooling and VLAN support without changing production interfaces.
- [x] Use a disposable VM or isolated namespaces to establish real VLAN-tagged and PPPoE-session forwarding; test HTTP UA and unrelated payloads across MTU-sensitive requests. Record unsupported combinations explicitly. Result: 144 protocol groups and 24 replacement MTU probes passed; 12 original BusyBox ping probes unsupported.
- [x] Exercise multiple distinct source IPs rather than calling parallel sockets multiple clients; record queue distribution and HTTP correctness. Label emulated identities separately from independent physical machines. Three namespace identities; queue counters saved, not asserted perfectly balanced.
- [x] Test routed IPv6 UA-only traffic and non-HTTP payloads; verify whether hardware claims have actual PPE evidence. IPv6 virtual compatibility passed; no physical IPv6 PPE claim.

### Task 3: Known-issue reproduction

**Files:** new ND and CPS diagnostic runners/evidence in this run's artifact directory, reusing existing reviewed tools where possible.

- [x] Repeat IPv6 cold-neighbor controls for eBPF on/off, TTL on/off and private bypass on/off. VM used isolated /128 routes; physical fixture switched to link-local addresses after existing IPv6 relay/RA interfered with documentation-prefix routing. Neither advertises a test prefix. Both valid final matrices: 21 reachable / 24; eBPF1/TTL64/bypass0 fails 3/3. Invalid fixture runs retained separately, not counted.
- [x] Repeat full-desync short connections with error logging and receiver UA audit; preserve exact error categories, timeouts and reproduction configuration. Five rounds, 50,000 measured requests: 49,986 successful, 14 WouldBlock/EAGAIN I/O timeouts (~15 seconds), 0 original-UA receiver records. Failure reproduced, not fixed.
- [x] Restore after each test; do not infer an intermittent defect fixed merely because repetitions pass. Final byte-identical UA/firewall/network and all health assertions pass.

### Task 4: Evidence and final report

- [x] Verify original configuration hashes, core/queue/TCX health, WAN state and removal of owned resources. `final-health.json`: all 19 assertions pass.
- [x] Summarize pass/fail/not-covered separately, with real elapsed duration, topology, limits and remaining blockers. Acceptance explicitly failed overall; physical multi-client wired/encapsulation PPE and multi-day stability remain unproved.
- [x] Generate checksums and a Chinese report in `docs/validation-2026-12-01-extended-acceptance.md`.

**Execution:** The user asked to execute, not just plan. Continue inline; parallelize only independent read-only checks or disposable VM work while the physical soak owns the router.
