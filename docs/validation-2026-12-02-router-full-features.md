# Physical Router Full-Feature Validation Report — 2026-12-02

- **Target Router**: `192.168.23.1` (`ImmortalWRT SNAPSHOT r0-1763469`, `mediatek/filogic` `aarch64_cortex-a53`, **Linux 6.18.60**)
- **Standard**: [testing-standard-full-features.md](testing-standard-full-features.md) (v2.0, 10 Functional Domains / 49 Acceptance Cases)
- **Automated Suite**: `scripts/router_bench/full_feature_suite.py` + `scripts/router_bench/wire_inspector.rs` (static `aarch64-unknown-linux-musl` `AF_PACKET` wire-level inspector)
- **Result**: **49 / 49 PASSED, 0 FAILED** (`211.86s`, 100% pass, zero residue)

---

## 1. Real-Router Production Bug Discovered & Fixed During Testing

During initial IPv6 acceptance runs on `192.168.23.1`, the suite exposed a real **ImmortalWrt Linux 6.18.60 kernel interaction bug** that does not reproduce on vanilla OpenWrt 24.10.4 x86 VMs:

- **Symptom**: Every IPv6 packet forwarded from `br-lan` into `inet ua2f_rs` NFQUEUE (both TCP and `per_packet_l3=1` UDP) matched the `nft` queue counter, yet was silently dropped inside kernel `__nf_queue()` before reaching `nfqnl_enqueue_packet()` (`/proc/net/netfilter/nfnetlink_queue` `id_sequence` stayed `0`, even with `queue ... bypass` and `ebpf_enabled=0`).
- **Root Cause**: On ImmortalWrt with `firewall.@defaults[0].flow_offloading='1'`, `/usr/share/firewall4/templates/ruleset.uc` creates `table bridge fw4` (`chain flow_offload` with `flow offload @fb`). That bridge-family flow offload rule activates `nf_conntrack_bridge` (`refcount=1`) on `br-lan`, which interferes with Linux 6.18 `__nf_queue()` for forwarded IPv6 packets traversing `br-lan`.
- **Fix Applied**:
  - Added `disable_bridge_fw4_offload()` in `openwrt/ua2f-rs/files/ua2f-rs.init` (called in `setup_firewall()`), which removes `flow (add|offload) @...` rules from `bridge fw4 flow_offload` (dropping `nf_conntrack_bridge` refcount `1 -> 0`) while keeping L3 LAN↔WAN `inet fw4` selective offload (`@ft`) intact, and sets `$FW4_PATCHED_FLAG` so `cleanup_firewall()` restores `table bridge fw4` via `fw4 reload`.
  - Documented the behavior in `docs/service-lifecycle.md` and added regression Test 20 in `scripts/test_openwrt_init.sh` (verified under both `sh` and `busybox ash`).

---

## 2. Full 10-Domain Real-Router Results (`49 / 49 PASSED`)

| Domain | Cases | Result | Key Wire / Kernel Evidence Observed on `192.168.23.1` |
|---|---|---|---|
| **1. eBPF TCX & Linux 6.18.60 Verifier** | `T1.1` – `T1.3` (3) | **3/3 PASS** | `ua2f-ebpf` (`10904B`, with multicast/broadcast exemptions) passed Linux 6.18.60 verifier; TCX ingress (`attach_type: 46`) and egress (`attach_type: 47`) attached on `br-lan`; all 4 queues bound with `copy_range=65531`; `ebpf_enabled=0` pure NFQUEUE verified. |
| **2. HTTP User-Agent Rewriting** | `T2.1`–`T2.6`, `T2.8` (×2 `ebpf=0/1`), `T2.7`, `T2.9` (16) | **16/16 PASS** | Single, cross-segment split, pipelined `GET+POST`, partial keep-alive, HTTP/1.0 keep-alive, chunked with extensions, custom UA (`Short`/`Equal`/`Long`), packet-loss TCP retransmission (2 captured segments, 0 original UA leak), and physical host NIC path (`enp98s0 192.168.23.202 -> lan1 -> br-lan -> ua2f-s-wan`). |
| **3. Exemptions & Classification** | `T3.1` – `T3.5` (5) | **5/5 PASS** | UA-only `bypass_443=1` keeps port 443 untouched + `fw4 offload HTTPS`; `bypass_443=0` rewrites 443; SSH/22 reachable even with 0 NFQUEUE listeners; `bypass_intranet=1` vs `0` verified on RFC1918 IPv4 (`10.231.0.2`) and IPv6 ULA (`fd23:2a2f::2`); non-HTTP TCP/9000 marked `ct mark=43`. |
| **4. L3 Per-Packet Normalization** | `T4.e0`, `T4.e1` (2) | **2/2 PASS** | In both `ebpf=0` and `ebpf=1`: IPv4 & IPv6 TCP (`80`, `443`, non-HTTP `9000`) & UDP (`9001`) normalized `TTL/HopLimit = 64` and `IPID = 0` (`DF=1`) with valid IPv4 checksums; `MIN_REWRITE_TTL=10` guard preserved `TTL=5 -> 4`; offload & `bypass_443` suppressed even with TCX attached. |
| **5. L4 TCP Header Normalization** | `T5.0`, `T5.e0`, `T5.e1` (3) | **3/3 PASS** | Baseline SYNs confirmed `has_tcp_ts=True` & default window `[64240, 64800]`; with `tcp_ts_clear=1, tcp_win=32120`, 4/4 SYNs (IPv4/IPv6 × port 80/443) arrived with `has_tcp_ts=False` and `tcp_win=32120` in both `ebpf=0` and `ebpf=1`. |
| **6. QUIC Blocking & Control Exemption** | `T6.1.e0`, `T6.1.e1`, `T6.2`, `T6.3` (4) | **4/4 PASS** | `block_quic=1` dropped IPv4/IPv6 UDP/443 and allowed UDP/9001; `block_quic=0` allowed UDP/443; with `bypass_intranet=0, ttl=64, block_quic=1, ebpf=1`, IPv4 multicast (`239.255.255.250:443`), IPv4 limited broadcast (`255.255.255.255:67`), and IPv6 multicast (`ff05::1:3:443`) bypassed QUIC drop, TTL mutation (`TTL=33`), and core-stopped outage. |
| **7. DPI Desync & Reply SYN-ACK Bypass** | `T7.1` – `T7.5` (5) | **5/5 PASS** | `desync_reorder` split and reversed TCP segments (`seq0 > seq1`, 0 UA leak) on target port `8080` only (leaving `8081` unsplit) and overrode `bypass_443` for `desync_ports=443`; `desync_inject` emitted IPv4 & IPv6 fake `PSH+ACK` with `TTL/HopLimit=3` and invalid TCP checksum (`l4_csum_ok=False`); with 0 listeners + `desync_inject=1`, public TCP dropped while private (`10.231.0.2`) and TUN (`tun-ua2f`) succeeded. |
| **8. Large Reassembled UDP & 65531B Ceiling** | `T8.e0`, `T8.e1` (2) | **2/2 PASS** | 20/20 cases across `ebpf=0/1`: IPv4 `15972/16000/32000/65503B` and IPv6 `15952/16000/32000/65483B` exact byte-for-byte echo with `TTL/HopLimit=64` (and RFC 6864 non-zero `IPID` preserved on `DF=0` fragments); IPv4 `65507B` and IPv6 `65527B` fail-closed dropped. |
| **9. Fail-Closed Lifecycle, Crash & Offload** | `T9.1` – `T9.6` (6) | **6/6 PASS** | 10/10 consecutive restarts (`5x ebpf=0`, `5x ebpf=1`) with `respawn_count=0`; `SIGKILL` crash outage dropped 80 & 443 with no `bypass_443` reopen before `procd` respawned core + TCX; invalid `ttl=999` rejected via `service_started` (`restart rc=1, start rc=1`) leaving old PID alive; 100/100 keep-alive requests passed across 10 concurrent `reload_fw` calls with 0 temp residue; `auto`/`software`/`none`/hotplug and `stop`/`enabled=0`/`handle_fw=0` teardown all verified. |
| **10. LuCI UI, UBUS & zh-cn i18n** | `T10.1` – `T10.3` (3) | **3/3 PASS** | `ubus call service list '{"name":"ua2f-rs"}'` returned `running=true`; all 4 LuCI files (`ua2f_rs.js`, menu, ACL, `ua2f-rs.zh-cn.lmo` `3668B`) intact; `http://192.168.23.1/luci-static/resources/view/ua2f_rs.js` returned HTTP `200`. |

---

## 3. Post-Test Restoration & Cleanliness Verification

Verified on `192.168.23.1` after suite completion:
- Original UCI `/etc/config/ua2f_rs` restored (`enabled=1`, `ebpf_enabled=1`, `flow_offload=auto`, `bypass_443=1`, `bypass_intranet=1`, `ttl=0`, `ipid_zero=0`).
- `ua2f-core` running cleanly (`TCX=YES`, 4 NFQUEUE workers with `copy_range=65531`, `nf_conntrack_bridge` refcount `0`).
- Zero leftover namespaces, `veth-s-*`/`tun-ua2f` links, `2001:db8` addresses, `ua2f_suite` nft tables, `ua2f-suite` `fw4` comments, or `/tmp/ua2f-suite.*` directories; `fw4` `flowtable ft` device list restored to original hardware ports.
- Pre-deployment router binary backup retained on router at `/tmp/ua2f-pre-suite-backup/`.
