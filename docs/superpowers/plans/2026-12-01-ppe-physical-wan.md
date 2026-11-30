# Physical WAN PPE Validation Plan

> Execute inline: dedicated execution/subagent tools are unavailable. No production logic changes or GitHub publication are authorized by this test.

**Goal:** Verify whether UA-only permits actual MediaTek PPE offload for unrelated traffic while HTTP remains rewritten, and compare physical-router CPU with hardware offload on/off.

**Architecture:** The host has LAN Ethernet `192.168.23.202` and WAN-side Wi-Fi `192.168.10.196`. Direct bound access was attempted but rejected on return by host local-source checks; its failed evidence is retained. The working fixture binds the client to Ethernet and connects to router LAN test ports; narrowly scoped temporary DNAT maps only this host and those ports to the Wi-Fi receiver. Existing WAN SNAT makes its peer `192.168.10.179`. Both directions traverse physical `lan1` and `eth1`, with PPE original/translated tuples proving the path; receiver CPU is outside the router. No host sysctls or routes are changed.

**Tech Stack:** ImmortalWrt, nftables hardware flowtable, MediaTek PPE debugfs, conntrack HW_OFFLOAD, host iperf3, bound Python TCP/TLS/UDP sockets, `/proc/stat`.

**Spec:** User connected the physical WAN after requesting better tests capable of exercising PPE.

## Global Constraints

- Preserve all previous source edits, original UCI and firewall config; no firmware flash, reboot, package upgrade or source commit.
- Only mutate router test configuration serially. No test namespaces, host routes or LAN/WAN addresses need modification.
- Temporarily disable private bypass because the controlled WAN receiver is RFC1918; TTL/IPID/TS/window/QUIC/desync remain off.
- Distinguish software OFFLOAD, HW_OFFLOAD and actual PPE binding/counter evidence. Do not claim throughput alone proves hardware acceleration.
- TLS uses an unprivileged local receiver port and thus tests non-HTTP classification; standard TCP/443 bypass is a separate optional low-rate connectivity control, not public stress.
- No ordinary user packet capture. Retain only test tuple records and counters.
- Receiver is Wi-Fi-connected: report possible radio throughput variation and do not call the result a wired WAN throughput ceiling.
- Always restore byte-identical UCI/firewall, confirm original queues/TCX and remove only owned receiver processes.

### Task 1: Setup and path proof

- [x] Save fresh router UCI/firewall backups and health state after WAN DHCP.
- [x] Start HTTP/TLS/binary/UDP receivers bound to `192.168.10.196`; start host iperf3 server.
- [x] Prove bound Ethernet client reaches the Wi-Fi receiver through router SNAT and narrowly scoped DNAT, using received peer address, conntrack tuples and physical interface counters.

### Task 2: Selective hardware offload

- [x] Test UA-only with eBPF on and off: HTTP repeated requests must stay mark44 without offload; TLS/binary/UDP must preserve payloads.
- [x] Inspect matching conntrack software/hardware flags and PPE bind entries while connections are live; retain failed/missing hardware evidence honestly.
- [x] Confirm HTTP and unrelated connections coexist to the same server IP, including HTTP requests after offload warmup.

### Task 3: CPU and pressure comparison

- [x] Run 60-second physical-WAN iperf for plugin-disabled hardware baseline, UA-only hardware enabled and UA-only software-only.
- [x] Keep protected HTTP plus TLS/binary/UDP control traffic running alongside iperf.
- [x] Sample CPU, softirq, daemon RSS, physical LAN/WAN counters, NFQUEUE drops and matching hardware flow evidence at bounded intervals.
- [x] Report actual observed binding/counter growth, HTTP correctness and CPU; if PPE does not engage, diagnose read-only before expanding scope.

### Task 4: Recovery and handoff

- [x] Restore UCI/firewall byte-identically; verify WAN remains up, original UA-only service and selective offload rules.
- [x] Stop owned host receiver processes, retain local raw evidence and checksums.
- [x] Write Chinese validation report, clearly distinguishing passed results, constraints and unverified behavior.

**Outcome:** Completed; see `docs/validation-2026-12-01-ppe-physical-wan.md` and `dist/ppe-wan-20261201/final-summary.json`. Exact bracketed offload flags and active tuple matching avoid miscrediting hardware flags or briefly stale UDP PPE entries during mode changes. Setup-only failures are archived separately.
