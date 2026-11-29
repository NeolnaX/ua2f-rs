---
title: "Hardening Desync Reorder and Fake Injection Against UA Splits, Fragments, and TFO SYNs"
date: "2026-11-30"
category: logic-errors
module: "ua2f-core, ua2f-ebpf, ua2f-common, openwrt"
problem_type: logic_error
component: networking
symptoms:
  - "A retransmitted desync-reordered request can expose the original User-Agent suffix when the split point landed inside the UA value"
  - "A reordered Connection: close request is marked 45, so a lost first half is retransmitted outside NFQUEUE and never gets its UA rewritten"
  - "An IPv4 non-initial fragment can be treated as a TCP header, and an IPv4/IPv6 first fragment can be split or used as a fake SYN-ACK template"
  - "IPv4 IPID zeroing runs on fragmented or DF=0 datagrams, breaking RFC 6864 reassembly semantics"
  - "A TCP Fast Open SYN carrying an HTTP request is marked EBPF_SKB_MARK_BYPASS_EMPTY and skips NFQUEUE UA rewriting"
  - "The fake DPI segment carries a valid TCP checksum and can reach the real peer stack, or is generated for loopback/unspecified addresses"
root_cause: protocol_state_machine_gaps
resolution_type: code_fix
severity: high
framework_version: "Rust nightly-2025-12-01 / aya 0.13.1 / Linux TC"
related_components:
  - ua2f-core
  - ua2f-ebpf
  - ua2f-common
  - openwrt
tags:
  - tcp
  - http
  - user-agent
  - desync
  - ipv4
  - ipv6
  - fragmentation
  - tcp-fast-open
  - ebpf
  - nftables
---

# Hardening Desync Reorder and Fake Injection Against UA Splits, Fragments, and TFO SYNs

## Problem

`ua2f-rs` has two DPI-desync paths:

- **Desync reorder** in `ua2f-core`: the first TCP payload carrying an HTTP request is split, the second half is sent raw out of order, and the in-order first half is truncated and forwarded.
- **Desync inject** in `ua2f-core`: on a reply-direction SYN-ACK, a low-TTL fake PSH+ACK is sent to the server with a payload resembling an HTTP request.

The reorder and inject builders were written for a single, unfragmented TCP segment whose `User-Agent` value ended before the payload midpoint. The TC fast path additionally assumed that every IPv4 SYN was payload-free. The hardening pass in commit `e3ba0b8` fixed several coupled edge cases that could either leak the original UA or send a fake segment to a real peer stack.

## Symptoms

- When the reorder split landed inside the `User-Agent` value and the first half was lost, the client retransmitted the original UA suffix. The retransmitted bytes were reassembled with the already-rewritten first half, exposing a partially original UA at the server.
- A reordered request with `Connection: close` was classified `HttpCloseOffload` (connmark 45). The session was deleted and the retransmission matched the `ct mark { 43, 45 } return` rule, so it never re-entered NFQUEUE for rewriting.
- An IPv4 non-initial fragment could be passed to `apply_l3_l4_mutations` as if its payload began with a TCP header. A first fragment (`MF=1` or `M=1`, offset 0) exposed a real TCP header and could be split by desync reorder or used as the fake SYN-ACK template.
- An IPv4 packet with `DF=0`, `MF=1`, or a non-zero fragment offset had its IPID zeroed, violating RFC 6864 and breaking reassembly.
- A TCP Fast Open SYN with `GET ... User-Agent: ...` in the SYN payload was marked `EBPF_SKB_MARK_BYPASS_EMPTY`; nftables skipped NFQUEUE and the original UA reached the server.
- The fake PSH+ACK carried a valid TCP checksum and could survive the TTL hop budget and reach the server's TCP stack. A SYN-ACK with a loopback or unspecified address could make the injector target the router itself.
- The reply-direction SYN-ACK queue rule matched every forwarded SYN-ACK to the LAN, including locally originated or locally terminated flows.

## Root Cause

1. **The split point ignored the DFA's UA spans.** `build_desync_reorder_second_half` always used `payload_len / 2`. Nothing prevented the cut from landing inside a `User-Agent` value, so a client retransmission covering the second-half bytes carried the original UA suffix without the header context needed to rewrite it.
2. **Reorder state was committed before the raw send succeeded.** `desync_pkts`, `desync_bytes`, and `reordered_seq_end` were incremented when the decision was made. A failed raw send still consumed the budget and marked the sequence range as reordered, so a later retransmission was not split and the remaining reorder budget was lost.
3. **The DFA verdict was not adjusted after a reorder.** `HttpCloseOffload` still produced connmark 45 and deleted the session. The safety property "retransmissions must re-enter NFQUEUE" only held for keep-alive flows.
4. **Fragment metadata was not propagated into the mutators.** `parse_tcp_from_ip` rejected `frag_off != 0`, but `apply_l3_l4_mutations` did not check `frag_off` at all before walking the configured TCP header. The desync builders also did not reject `is_fragmented` first fragments (`MF=1`, offset 0). Splitting or injecting from an incomplete datagram is invalid even when the first fragment exposes a TCP header.
5. **IPID zeroing checked only the configuration flag.** RFC 6864 permits IPID zero only on atomic datagrams (`DF=1`, `MF=0`, offset 0); the code did not enforce that invariant.
6. **The eBPF IPv4 SYN fast path marked every SYN+!ACK as empty.** The old path set `EBPF_SKB_MARK_BYPASS_EMPTY` unconditionally after the SYN option handling, including a TFO SYN carrying an HTTP request and a GSO/TSO packet with `ip_tot_len == 0`.
7. **The fake packet trusted the SYN-ACK addresses and used a correct TCP checksum.** There was no `src == dst`, `0.0.0.0/8`, `127.0.0.0/8`, `::`, or `::1` guard, and the correct checksum allowed the segment to reach the peer stack if the TTL did not expire it.

## Fix

### 1. UA-safe split point and retransmit state

`choose_desync_split_point` in `ua2f-core/src/l3_desync.rs:185-195` moves the midpoint to at least the end of the last rewritten UA span:

```rust
pub fn choose_desync_split_point(payload_len: usize, min_split: usize) -> Option<usize> {
    if payload_len <= 1 {
        return None;
    }
    let sp = (payload_len / 2).max(min_split);
    if sp == 0 || sp >= payload_len {
        None
    } else {
        Some(sp)
    }
}
```

`run_worker` computes the barrier from the DFA spans in `ua2f-core/src/main.rs:502-505`:

```rust
let min_split = spans.iter().map(|s| s.offset + s.len).max().unwrap_or(0);
if let Some(split_point) = choose_desync_split_point(info.payload_len, min_split) {
    // build second half, send it, then truncate the first half
}
```

If the UA reaches the end of the payload, `min_split == payload_len`, `choose_desync_split_point` returns `None`, and no reorder is attempted; the full packet is rewritten in place. When a split exists, every UA span in the current payload is fully inside the first half, and the second half contains no UA bytes.

Reorder budget and sequence state are committed only after both the raw second-half send and the first-half truncation succeed (`ua2f-core/src/main.rs:506-540`). `HttpStreamDfa::commit_desync_reorder` in `ua2f-core/src/http_dfa.rs:243-254` is the only place that sets `reordered_seq_end`:

```rust
self.desync_pkts = self.desync_pkts.saturating_add(1);
self.desync_bytes = self.desync_bytes.saturating_add(payload_len as u32);
self.reordered_seq_end = Some(seq.wrapping_add(payload_len as u32));
self.desync_reorder_budget_remaining(max_bytes, max_packets)
```

`is_reordered_retransmit` (`ua2f-core/src/http_dfa.rs:234-237`) rejects a second split for any sequence that starts before `reordered_seq_end`, including `u32` wraparound. The worker also keeps the existing stateless fallback in `ua2f-core/src/main.rs:444-451`: when `seq < next_seq` and `seq + payload_len <= next_seq` (the retransmitted fragment lies entirely at or before the consumed `next_seq` boundary, so it contains no new bytes), `scan_stateless` rewrites every UA span in that segment and returns `HttpKeepAlive`.

If the first half is lost, the retransmitted first half (or the full original segment) still contains the entire UA span that triggered the split and is scanned by `scan_stateless` before any reorder decision. If the second half is lost, the retransmitted suffix contains no UA bytes.

Scope note: the regression tests and the stateless fallback assume the reordered segment carries the `User-Agent` header. `scan_stateless` starts from the HTTP method prefix; a UA value continued from an earlier segment has no header to anchor the rewrite. If reorder is extended to such continuation segments, add header-context state or skip the reorder.

### 2. Downgrade close-offload and defer non-HTTP after a reorder

`resolve_verdict_after_reorder` in `ua2f-core/src/main.rs:98-111` changes the verdict only when a reorder actually happened:

```rust
match verdict {
    FlowVerdict::HttpCloseOffload => FlowVerdict::HttpKeepAlive,
    FlowVerdict::NotHttp if desync_budget_remaining => FlowVerdict::NeedMore,
    _ => verdict,
}
```

`run_worker` applies this before the mark mapping (`ua2f-core/src/main.rs:555-586`). A reordered close request now keeps connmark 44 and its session entry, so a retransmission still enters NFQUEUE. `NotHttp` is deferred while reorder budget remains, which lets multi-packet non-HTTP handshakes consume the remaining desync window instead of being offloaded immediately.

### 3. Reject fragments and restrict IPID zeroing

`ua2f-core/src/packet.rs:68-79` exposes both fragment facts for IPv4:

```rust
let frag_field = u16::from_be_bytes([buf[6], buf[7]]);
let frag_off = frag_field & 0x1fff;
let mf = (frag_field & 0x2000) != 0;
// ...
is_fragmented: mf || frag_off != 0,
```

The IPv6 walk in `ua2f-core/src/packet.rs:106-124` stops at a non-initial Fragment header and leaves `proto` as 44, so no L4 header is exposed for `frag_off != 0`.

All desync builders now reject the whole datagram when either fragment flag is set:

```rust
if ip.is_fragmented
    || ip.frag_off != 0
    || payload_offset < tcp_offset + 20
    || pkt.len() < payload_offset + payload_len
{
    return None;
}
```

This guard is present in `build_desync_reorder_second_half` (`ua2f-core/src/l3_desync.rs:206-214`), `truncate_desync_reorder_first_half` (`ua2f-core/src/l3_desync.rs:254-262`), and `build_desync_inject_packet` (`ua2f-core/src/l3_desync.rs:332-339`). `apply_l3_l4_mutations` separately skips L4 work for non-initial fragments at `ua2f-core/src/l3_desync.rs:73-75`; first fragments may still have their TCP window/timestamp rewritten because the TCP header is present.

IPID zeroing now requires an atomic datagram (`ua2f-core/src/l3_desync.rs:43-45`):

```rust
if pcfg.ipid_zero != 0
    && !ip.is_fragmented
    && (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x7fff) == 0x4000
{
    // zero IPID and update the IPv4 header checksum
}
```

`0x4000` is `DF=1` with `MF=0` and fragment offset 0. Any `DF=0`, `MF=1`, or non-zero offset packet keeps its IPID.

The eBPF IPv4 path uses the same rule in `ua2f-ebpf/src/main.rs:487` and skips all L4 work for non-initial fragments at `ua2f-ebpf/src/main.rs:459-463` and `ua2f-ebpf/src/main.rs:560-563`. Its bounded IPv6 extension-header walk (`ua2f-ebpf/src/main.rs:230-275`) stops before QUIC/TCP handling when the Fragment header has a non-zero offset.

### 4. Only bypass NFQUEUE for a provably empty IPv4 SYN

The IPv4 SYN block in `ua2f-ebpf/src/main.rs:705-713` now requires a nonzero total length. The mark constant is `EBPF_SKB_MARK_BYPASS_EMPTY = 0x2002e` (`ua2f-common/src/lib.rs:52`):

```rust
if ip_tot_len > 0 && ip_tot_len <= ihl + tcp_doff {
    unsafe {
        (*ctx.skb.skb).mark = EBPF_SKB_MARK_BYPASS_EMPTY;
    }
}
```

A TFO SYN has `ip_tot_len > ihl + tcp_doff`, so it falls through to NFQUEUE. An `ip_tot_len == 0` GSO/TSO packet cannot prove that the payload is empty, so it also falls through. The IPv6 SYN block uses the IPv6 payload length against the extension-header plus TCP-header length (`ua2f-ebpf/src/main.rs:430-435`); a SYN carrying a request does not satisfy the comparison.

In userspace, the L0 fast path only accepts `info.payload_len == 0` (`ua2f-core/src/main.rs:394-400`), so a TFO SYN with a payload reaches the streaming DFA and is rewritten normally. `parse_ip_packet` also keeps the `total_len == 0` placeholder safe on the NFQUEUE side by falling back to the captured buffer length (`ua2f-core/src/packet.rs:59-67`), so a GSO/TSO packet that reaches the daemon is parsed from the available bytes rather than rejected at the length check.

### 5. Make the fake segment non-deliverable and address-safe

The fake segment is built by `write_fake_tcp_segment` (`ua2f-core/src/l3_desync.rs:305-315`): it swaps the SYN-ACK ports, uses the client's sequence number as the fake sequence, acknowledges `server_seq + 1`, sets `PSH+ACK`, and appends the 16-byte `GET / HTTP/1.1\r\n` payload (`ua2f-core/src/l3_desync.rs:331`).

`build_desync_inject_packet` now corrupts the TCP checksum deliberately (`ua2f-core/src/l3_desync.rs:375-382` for IPv6 and `ua2f-core/src/l3_desync.rs:411-418` for IPv4):

```rust
let tcp_csum = compute_tcp_checksum_ipv6(&src16, &dst16, &out_buf[40..tot_len]);
let bad_csum = tcp_csum ^ 0x5555;
let bad_csum = if bad_csum == tcp_csum || bad_csum == 0 {
    tcp_csum ^ 0xffff
} else {
    bad_csum
};
```

For IPv4, the header checksum remains valid; only the TCP checksum is wrong. A DPI device that inspects the segment without enforcing the TCP checksum sees the request-shaped PSH+ACK, while the peer's TCP stack drops it on checksum validation. The TTL/Hop Limit is still clamped to `0..=8` (`0` becomes the default `3`) at `ua2f-core/src/l3_desync.rs:344-348`, so the segment normally expires before reaching the real peer while still crossing the DPI observation point.

Address symmetry is checked before either packet is built:

- IPv6: `src16 == dst16`, `is_unspecified_or_loopback_v6(src16)`, or `is_unspecified_or_loopback_v6(dst16)` returns `None` (`ua2f-core/src/l3_desync.rs:350-363`). The helpers cover `::` and `::1` (`ua2f-core/src/l3_desync.rs:321-323`).
- IPv4: `src4 == dst4`, `is_unspecified_or_loopback_v4(src4)`, or `is_unspecified_or_loopback_v4(dst4)` returns `None` (`ua2f-core/src/l3_desync.rs:384-397`). The helper covers `0.0.0.0/8` and `127.0.0.0/8` (`ua2f-core/src/l3_desync.rs:317-319`).

The raw socket is marked with `DESYNC_INJECT_SO_MARK` (`0x200cf`, `ua2f-common/src/lib.rs:45`) in `ua2f-core/src/l3_desync.rs:581-594`. The postrouting rule in `openwrt/ua2f-rs/files/ua2f-rs.init:309-310` clears the mark before returning:

```nft
meta mark 0x200cf meta mark set 0 counter return
```

This prevents the fake packet from being re-queued or inheriting mark-based policy from the raw socket.

### 6. Tighten the reply-direction SYN-ACK queue

The inject dispatch rule in `openwrt/ua2f-rs/files/ua2f-rs.init:317-325` is now restricted to transit traffic leaving the LAN:

```nft
oifname "br-lan" fib saddr type != local fib daddr type != local \
  meta l4proto tcp ct direction reply \
  tcp flags & (syn | ack) == (syn | ack) tcp sport != { 22, 443 } \
  counter queue num 10010-10013 bypass
```

`oifname` limits the rule to packets forwarded toward the LAN. `fib saddr type != local` and `fib daddr type != local` exclude connections originated or terminated by the router, which is the self-injection case the address guard in the builder also rejects. The `tcp sport` filter uses the server's source port and excludes SSH; `443` is added when `bypass_443=1` and the user did not explicitly include 443 in `desync_ports` (see the OpenWrt integration document).

### 7. Adjacent startup guard

The same hardening commit binds every NFQUEUE before spawning any worker (`ua2f-core/src/main.rs:675-691`). A failed bind aborts startup instead of leaving that queue to `bypass`, which would silently leak unrewritten User-Agent packets.

## Why This Works

- **Every UA span in the current payload is in the first half.** The split barrier is the maximum end offset of every UA span in this packet. The second half therefore contains only bytes after the last UA span. For a reordered segment that carries the `User-Agent` header (the tested single-segment request), a lost first half is rewritten by `scan_stateless` before the reorder check; a lost second half has no secret suffix.
- **Reorder state describes what was actually sent.** Budget, counters, and `reordered_seq_end` are committed only after the raw send and the local truncation both succeed. A failed send leaves the DFA unchanged, so the next packet can still be reordered.
- **Mark 45 no longer pre-empts retransmission.** Downgrading `HttpCloseOffload` to `HttpKeepAlive` keeps the session and connmark 44, so a retransmitted first half still enters NFQUEUE. The close decision is deferred until the reorder window is over.
- **Fragment checks happen before any L4 decision.** Only the first fragment contains a TCP header; a non-initial fragment's bytes are reassembly payload, not a header. Rejecting the whole datagram in desync builders avoids splitting or injecting from an incomplete packet. IPID zeroing is limited to atomic datagrams as required by RFC 6864.
- **TFO SYNs stay on the userspace path.** The eBPF mark is only applied when a nonzero IPv4 total length proves there is no payload. Both a TFO SYN and a zero-length GSO/TSO placeholder fall through to nftables and NFQUEUE.
- **The fake segment is visible but not deliverable.** A checksum-agnostic DPI device sees the request-shaped PSH+ACK; the peer's TCP stack rejects the deliberately wrong checksum. Low TTL and address guards add defense in depth, and the nft `fib`/`oifname` filters keep the injector away from local connections.
- **The intranet classifier covers more address families.** `is_intranet_dst` in `ua2f-core/src/l3_desync.rs:286-303` now classifies IPv4-mapped `::ffff:0:0/96` destinations with the IPv4 rules and includes `fec0::/10` site-local addresses. This prevents the injector from targeting private destinations when `bypass_intranet` is enabled.

## Verification

Run from the repository root:

```bash
cargo test --workspace --locked
# 71 passed; 0 failed; 1 ignored (ua2f-common + ua2f-core + xtask)

cargo test -p ua2f-core --no-default-features --locked
# 69 passed; 0 failed; 1 ignored

sh scripts/test_openwrt_init.sh
# [test_openwrt_init] all init & hotplug assertions passed
```

The relevant core regression tests are in `ua2f-core/src/regression_tests.rs` unless noted:

| Test | What it proves |
| --- | --- |
| `choose_desync_split_point_bounds_and_ua_barrier` (`507`) | The split is rejected for 0/1-byte payloads and when the UA reaches the payload end. |
| `choose_desync_split_point_keeps_entire_rewritten_ua_in_first_half` (`531`) | The second half contains no `User-Agent` header or original UA bytes; reassembly equals the rewritten request. |
| `close_offload_reorder_keeps_ua_in_first_half_and_out_of_second_half` (`1301`) | HTTP/1.1 close, HTTP/1.0, and POST-with-body requests all keep the UA in the first half. |
| `ua_running_to_payload_end_aborts_split_without_committing_budget` (`1317`) | No split point means no budget or `reordered_seq_end` mutation. |
| `failed_reorder_send_or_truncate_does_not_pollute_budget_or_reordered_seq_end` (`1053`) | Failed build/truncate paths leave the DFA clean. |
| `resolve_verdict_after_reorder_matrix_keeps_ua_rewriting_on_the_cpu_path` (`1131`) | 45 becomes 44 after reorder; `NotHttp` becomes `NeedMore` only while budget remains. |
| `is_reordered_retransmit_handles_u32_sequence_wraparound` (`994`) | Retransmit detection survives `u32` sequence wraparound. |
| `ipv4_ipid_zero_requires_df_without_mf_or_fragment_offset` (`163`) | Only `frag_field == 0x4000` is zeroed; TTL rewrite still happens. |
| `ipv4_non_initial_fragment_skips_l4_and_tcp_syn_mutations` (`211`) | Non-initial IPv4 fragments keep window, timestamp, and IPID unchanged. |
| `ipv6_initial_fragment_m1_is_flagged_and_rejected_by_desync` (`261`) | First fragments are flagged and rejected by reorder and inject builders. |
| `ipv6_non_initial_fragment_keeps_l3_only` (`334`) | A non-initial IPv6 fragment exposes no L4 header. |
| `build_desync_inject_packet_uses_badsum_and_clamps_ttl_ipv4` (`368`) | IPv4 fake packets use a bad TCP checksum, a valid IPv4 header checksum, and TTL `0..=8`. |
| `build_desync_inject_packet_uses_badsum_ipv6_and_clamps_ttl` (`401`) | Same for IPv6, including extension-header offsets. |
| `build_desync_inject_packet_rejects_loopback_unspecified_and_self` (`420`) | Source and destination symmetry guards reject self/loopback/unspecified addresses. |
| `ipv4_tfo_syn_with_http_payload_is_parsed_and_ua_rewritten` (`1353`) | A payload-bearing SYN reaches the DFA and its UA is rewritten. |
| `ebpf_ipv4_syn_bypass_mark_requires_a_proven_empty_payload` (`1408`) | The eBPF SYN path requires `ip_tot_len > 0` and exactly one bypass-mark assignment. |
| `is_intranet_dst_classifies_v4_mapped_and_site_local_v6` (`ua2f-core/src/l3_desync.rs:1387`) | `::ffff:0:0/96` private addresses and `fec0::/10` are classified as intranet. |
| `synack_filter_uses_server_src_port_and_requires_the_ssh_caller_guard` (`762`) | The inject filter uses the server source port and retains the SSH caller guard. |

`sh scripts/test_openwrt_init.sh` additionally asserts the generated nft rule contains `oifname`, both `fib ... type != local` clauses, and `tcp sport != { 22, 443 }` when `bypass_443=1` without an explicit 443 desync port (`scripts/test_openwrt_init.sh:544-571`).

## Prevention Checklist

- When changing desync reorder, keep `min_split = max(span.offset + span.len)` and never reorder when `choose_desync_split_point` returns `None`.
- Keep the reordered segment's `User-Agent` header in the same payload as its value, or add header-context state before allowing reorder of a cross-segment UA continuation; `scan_stateless` cannot anchor a rewrite from a value suffix alone.
- Commit `desync_pkts`, `desync_bytes`, and `reordered_seq_end` only after the raw second-half send and the local first-half truncation both succeed.
- Apply `resolve_verdict_after_reorder` before mapping verdicts to connmarks; a successful reorder must not produce mark 45.
- Reject `ip.is_fragmented || ip.frag_off != 0` in every path that splits, truncates, or injects a fake packet. Do not treat "the first fragment has L4" as permission to split an incomplete datagram.
- Gate IPv4 IPID zeroing on `(frag_flags & 0x7fff) == 0x4000` and keep the IPv4 header checksum update.
- Keep the eBPF SYN bypass guard as `ip_tot_len > 0 && ip_tot_len <= ihl + tcp_doff`; do not weaken it for TFO or GSO/TSO.
- Keep the fake-segment TCP checksum deliberately invalid, the IPv4 header checksum valid, and the TTL clamped to `0..=8`.
- Reject `src == dst`, `0.0.0.0/8`, `127.0.0.0/8`, `::`, and `::1` before building a fake packet.
- Keep `oifname`, both `fib ... type != local` clauses, and the `tcp sport` filter on the reply SYN-ACK queue rule.
- When adding address ranges, update both `is_intranet_dst` and its tests; the TC fast path has a separate, narrower `is_intranet_ipv6` (`ua2f-ebpf/src/main.rs:85-91`) that currently covers only `fc00::/7`, `fe80::/10`, and `ff00::/8`.

## Related Issues

- Commit `e3ba0b8` (`fix(core,ebpf): harden l3/l4 desync, fragment guards, and ebpf abi`) contains the core and eBPF changes described here.
- Commit `76494cd` (`fix(openwrt,tests): align init/luci ttl & ebpf checks and expand tests`) contains the OpenWrt-side rule restrictions and tests.
- eBPF map and prebuilt-ELF details are covered in `docs/solutions/logic-errors/ebpf-flow-desync-lru-map-abi.md`.
- OpenWrt init/LuCI validation and `bypass_443` alignment are covered in `docs/solutions/integration-issues/openwrt-init-luci-ebpf-validation-alignment.md`.
- No tracked GitHub issue exists for these failure modes; the evidence is the regression tests and the generated nft rules listed above.
