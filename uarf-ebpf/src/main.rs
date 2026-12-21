#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{__sk_buff, TC_ACT_SHOT},
    helpers::{
        bpf_l3_csum_replace, bpf_l4_csum_replace, bpf_skb_load_bytes,
        bpf_skb_store_bytes,
    },
    macros::{classifier, map},
    maps::{LruHashMap, PerCpuArray},
    programs::TcContext,
};
use uarf_common::{
    PacketConfig, Stats, UaTemplate, DESYNC_INJECT_SO_MARK, DESYNC_REORDER_SO_MARK,
    EBPF_SKB_MARK_BYPASS_EMPTY, MIN_REWRITE_TTL, UARF_RESERVED_MARK_MASK,
};

// Return TCX_NEXT (-1 == TC_ACT_UNSPEC) instead of TC_ACT_OK (0 == TCX_PASS) so
// downstream TCX programs on the same hook (e.g. campus-qos) continue executing.
const TC_ACT_OK: i32 = -1;

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const BUF_CAP: usize = 1024;
const MAX_LOAD: usize = 512;

#[repr(C, align(4))]
#[derive(Clone, Copy)]
pub struct ScratchState {
    pub pkt: [u8; BUF_CAP],
    pub pad: u32,
    pub flags: u32,
}

#[map]
static UA_TEMPLATE: PerCpuArray<UaTemplate> = PerCpuArray::with_max_entries(1, 0);

#[map]
static PKT_CONFIG: PerCpuArray<PacketConfig> = PerCpuArray::with_max_entries(1, 0);

#[map]
static FLOW_DESYNC: LruHashMap<u32, u32> = LruHashMap::with_max_entries(4096, 0);

#[map]
static SCRATCH: PerCpuArray<ScratchState> = PerCpuArray::with_max_entries(1, 0);

#[map]
static STATS: PerCpuArray<Stats> = PerCpuArray::with_max_entries(1, 0);

#[inline(never)]
fn is_intranet_ipv4(buf: &[u8; BUF_CAP]) -> bool {
    let b0 = pkt_at(buf, ETH_HDR_LEN + 16);
    let b1 = pkt_at(buf, ETH_HDR_LEN + 17);
    // Ranges are folded into masks; the function boundary keeps these exits
    // out of the classifier's state space (the caller only sees one bool).
    if b0 == 10 || b0 == 127 || b0 == 0 || b0 >= 224 {
        return true;
    }
    if b0 == 172 && (b1 & 0xf0) == 16 {
        return true;
    }
    if b0 == 192 && b1 == 168 {
        return true;
    }
    if b0 == 100 && (b1 & 0xc0) == 64 {
        return true;
    }
    if b0 == 169 && b1 == 254 {
        return true;
    }
    b0 == 198 && (b1 == 18 || b1 == 19)
}

#[inline(always)]
fn is_intranet_ipv6(buf: &[u8; BUF_CAP]) -> bool {
    let b0 = pkt_at(buf, ETH_HDR_LEN + 24);
    let b1 = pkt_at(buf, ETH_HDR_LEN + 25);
    (b0 & 0xfe) == 0xfc
        || (b0 == 0xfe && (b1 & 0xc0) == 0x80)
        || b0 == 0xff
}

#[inline(always)]
fn hash_ipv4_flow(buf: &[u8; BUF_CAP], tcp_off: usize) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0usize;
    while i < 8 {
        h ^= pkt_at(buf, ETH_HDR_LEN + 12 + i) as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    let mut j = 0usize;
    while j < 4 {
        h ^= pkt_at(buf, tcp_off + j) as u32;
        h = h.wrapping_mul(0x0100_0193);
        j += 1;
    }
    if h == 0 { 1 } else { h }
}

#[inline(always)]
fn pkt_at(buf: &[u8; BUF_CAP], idx: usize) -> u8 {
    unsafe { core::ptr::read_volatile(&buf[idx & (BUF_CAP - 1)]) }
}

#[inline(always)]
fn read_u32(p: &u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}

#[inline(always)]
fn write_u32(p: &mut u32, v: u32) {
    unsafe { core::ptr::write_volatile(p, v) }
}

/// Shared IPv4/IPv6 SYN window rewrite. Timestamp option walking is owned by
/// NFQUEUE, which sees every SYN and covers the entire legal option area without
/// an exponential verifier walk. HTTP sequence tracking also needs these SYNs.
///
/// Emitted as a BPF-to-BPF static subprogram (`bpf-linker`, `BPF_PSEUDO_CALL`)
/// so the IPv4 and IPv6 paths share one copy of the bytecode and the verifier
/// only follows the call with the caller's already-narrowed register state.
#[inline(never)]
fn rewrite_tcp_syn_opts(
    skb: *mut __sk_buff,
    sc: &mut ScratchState,
    pcfg: &PacketConfig,
    l4_off: usize,
    _load_len: usize,
) {
    if pcfg.tcp_init_window > 0 {
        let new_win_be = pcfg.tcp_init_window.to_be();
        let old_win_be = u16::from_ne_bytes([
            pkt_at(&sc.pkt, (l4_off + 14) & 0x1ff),
            pkt_at(&sc.pkt, (l4_off + 15) & 0x1ff),
        ]);
        if old_win_be != new_win_be {
            let stored = unsafe {
                bpf_skb_store_bytes(
                    skb,
                    (l4_off + 14) as u32,
                    &new_win_be as *const u16 as *const _,
                    2,
                    0,
                )
            };
            if stored == 0 {
                let csum_ok = unsafe {
                    bpf_l4_csum_replace(
                        skb,
                        (l4_off + 16) as u32,
                        old_win_be as u64,
                        new_win_be as u64,
                        2,
                    )
                } == 0;
                if csum_ok {
                    if let Some(stats) = STATS.get_ptr_mut(0) {
                        unsafe { (*stats).tcp_win_rewritten += 1 };
                    }
                }
            }
        }
    }
    if pcfg.clear_ecn != 0 {
        let doff_byte = pkt_at(&sc.pkt, (l4_off + 12) & 0x1ff);
        let cur_flags = pkt_at(&sc.pkt, (l4_off + 13) & 0x1ff);
        if (cur_flags & 0xc0) != 0 {
            let new_flags = cur_flags & !0xc0;
            let old_word_be = u16::from_ne_bytes([doff_byte, cur_flags]);
            let new_word_be = u16::from_ne_bytes([doff_byte, new_flags]);
            let stored = unsafe {
                bpf_skb_store_bytes(
                    skb,
                    (l4_off + 13) as u32,
                    &new_flags as *const u8 as *const _,
                    1,
                    0,
                )
            };
            if stored == 0 {
                let _ = unsafe {
                    bpf_l4_csum_replace(
                        skb,
                        (l4_off + 16) as u32,
                        old_word_be as u64,
                        new_word_be as u64,
                        2,
                    )
                };
            }
        }
    }
}

/// IPv4 L3 anti-detection rewrite (RFC 6864 IPID zeroing + TTL), kept out of
/// line so the main classifier does not pay for both its branches inline.
#[inline(never)]
fn rewrite_ipv4_l3(
    skb: *mut __sk_buff,
    sc: &mut ScratchState,
    pcfg: &PacketConfig,
    proto: u8,
    frag_flags: u16,
) {
    // RFC 6864: zeroing the IPID is only safe for atomic (DF=1, MF=0, offset=0)
    // datagrams. Fragmented or DF=0 packets need a unique ID for reassembly.
    if pcfg.ipid_zero != 0 && (frag_flags & 0x7fff) == 0x4000 {
        let old_id_be = u16::from_ne_bytes([
            pkt_at(&sc.pkt, ETH_HDR_LEN + 4),
            pkt_at(&sc.pkt, ETH_HDR_LEN + 5),
        ]);
        if old_id_be != 0 {
            let new_id: u16 = 0;
            let stored = unsafe {
                bpf_skb_store_bytes(
                    skb,
                    (ETH_HDR_LEN + 4) as u32,
                    &new_id as *const u16 as *const _,
                    2,
                    0,
                )
            };
            if stored == 0 {
                let csum_ok = unsafe {
                    bpf_l3_csum_replace(
                        skb,
                        (ETH_HDR_LEN + 10) as u32,
                        old_id_be as u64,
                        0,
                        2,
                    )
                } == 0;
                if csum_ok {
                    if let Some(stats) = STATS.get_ptr_mut(0) {
                        unsafe { (*stats).ipid_zeroed += 1 };
                    }
                }
            }
        }
    }
    if pcfg.clear_ecn != 0 {
        let ver_ihl = pkt_at(&sc.pkt, ETH_HDR_LEN);
        let cur_tos = pkt_at(&sc.pkt, ETH_HDR_LEN + 1);
        if (cur_tos & 0x03) != 0 {
            let new_tos = cur_tos & !0x03;
            let old_word_be = u16::from_ne_bytes([ver_ihl, cur_tos]);
            let new_word_be = u16::from_ne_bytes([ver_ihl, new_tos]);
            let stored = unsafe {
                bpf_skb_store_bytes(
                    skb,
                    (ETH_HDR_LEN + 1) as u32,
                    &new_tos as *const u8 as *const _,
                    1,
                    0,
                )
            };
            if stored == 0 {
                let _ = unsafe {
                    bpf_l3_csum_replace(
                        skb,
                        (ETH_HDR_LEN + 10) as u32,
                        old_word_be as u64,
                        new_word_be as u64,
                        2,
                    )
                };
            }
        }
    }
    if pcfg.ttl > 0 {
        let wire_ttl = if pcfg.is_ingress != 0 {
            pcfg.ttl.saturating_add(1)
        } else {
            pcfg.ttl
        };
        let cur_ttl = pkt_at(&sc.pkt, ETH_HDR_LEN + 8);
        if cur_ttl >= MIN_REWRITE_TTL && cur_ttl != wire_ttl {
            let old_word_be = u16::from_ne_bytes([cur_ttl, proto]);
            let new_word_be = u16::from_ne_bytes([wire_ttl, proto]);
            let stored = unsafe {
                bpf_skb_store_bytes(
                    skb,
                    (ETH_HDR_LEN + 8) as u32,
                    &wire_ttl as *const u8 as *const _,
                    1,
                    0,
                )
            };
            if stored == 0 {
                let csum_ok = unsafe {
                    bpf_l3_csum_replace(
                        skb,
                        (ETH_HDR_LEN + 10) as u32,
                        old_word_be as u64,
                        new_word_be as u64,
                        2,
                    )
                } == 0;
                if csum_ok {
                    if let Some(stats) = STATS.get_ptr_mut(0) {
                        unsafe { (*stats).ttl_rewritten += 1 };
                    }
                }
            }
        }
    }
}

/// Full IPv6 path: hop-limit rewrite, bounded extension-header walk, QUIC block,
/// and the shared SYN window/Timestamp rewrite. Isolated as a static subprogram
/// so the 4-step extension walk cannot multiply with the option scan.
#[inline(never)]
fn handle_ipv6(
    skb: *mut __sk_buff,
    sc: &mut ScratchState,
    pcfg: &PacketConfig,
    load_len: usize,
) -> i32 {
    if load_len < ETH_HDR_LEN + 40 {
        return TC_ACT_OK;
    }
    // Match the managed firewall's unconditional multicast exemption, even
    // when bypass_intranet=0. A later nft return cannot undo a TC mutation.
    if pkt_at(&sc.pkt, ETH_HDR_LEN + 24) == 0xff {
        return TC_ACT_OK;
    }
    if pcfg.bypass_intranet != 0 && is_intranet_ipv6(&sc.pkt) {
        return TC_ACT_OK;
    }
    if pcfg.clear_ecn != 0 {
        // IPv6 Traffic Class ECN bits are bits 5..4 of byte 1 (mask 0x30); no L3 checksum.
        let b1 = pkt_at(&sc.pkt, ETH_HDR_LEN + 1);
        if (b1 & 0x30) != 0 {
            let new_b1 = b1 & !0x30;
            let _ = unsafe {
                bpf_skb_store_bytes(
                    skb,
                    (ETH_HDR_LEN + 1) as u32,
                    &new_b1 as *const u8 as *const _,
                    1,
                    0,
                )
            };
        }
    }
    if pcfg.ttl > 0 {
        let wire_ttl = if pcfg.is_ingress != 0 {
            pcfg.ttl.saturating_add(1)
        } else {
            pcfg.ttl
        };
        let cur_hop = pkt_at(&sc.pkt, ETH_HDR_LEN + 7);
        if cur_hop >= MIN_REWRITE_TTL && cur_hop != wire_ttl {
            if unsafe {
                bpf_skb_store_bytes(
                    skb,
                    (ETH_HDR_LEN + 7) as u32,
                    &wire_ttl as *const u8 as *const _,
                    1,
                    0,
                )
            } == 0
            {
                if let Some(stats) = STATS.get_ptr_mut(0) {
                    unsafe { (*stats).ttl_rewritten += 1 };
                }
            }
        }
    }

    // Extension-walk state is parked in SCRATCH so each iteration reloads a
    // fresh bounded scalar (same trick as the HTTP scanner) instead of carrying
    // a distinct `l4_off`/`next_hdr` value per path.
    write_u32(&mut sc.flags, pkt_at(&sc.pkt, ETH_HDR_LEN + 6) as u32);
    write_u32(&mut sc.pad, (ETH_HDR_LEN + 40) as u32);
    let mut ext_steps: usize = 0;
    while ext_steps < 4 {
        let next_hdr = (read_u32(&sc.flags) & 0xff) as u8;
        if next_hdr == 0 || next_hdr == 43 || next_hdr == 60 {
            let l4_off = (read_u32(&sc.pad) as usize) & 0x1ff;
            if l4_off + 2 > load_len {
                return TC_ACT_OK;
            }
            let ext_len = ((pkt_at(&sc.pkt, (l4_off + 1) & 0x1ff) as usize) + 1) * 8;
            let next_off = l4_off + ext_len;
            if next_off >= load_len {
                return TC_ACT_OK;
            }
            write_u32(&mut sc.flags, pkt_at(&sc.pkt, l4_off & 0x1ff) as u32);
            write_u32(&mut sc.pad, (next_off & 0x1ff) as u32);
            ext_steps += 1;
        } else if next_hdr == 44 {
            let l4_off = (read_u32(&sc.pad) as usize) & 0x1ff;
            if l4_off + 8 > load_len {
                return TC_ACT_OK;
            }
            let frag_off = u16::from_be_bytes([
                pkt_at(&sc.pkt, (l4_off + 2) & 0x1ff),
                pkt_at(&sc.pkt, (l4_off + 3) & 0x1ff),
            ]) & 0xfff8;
            if frag_off != 0 {
                // Non-initial fragment: no L4 header to inspect.
                return TC_ACT_OK;
            }
            let next_off = l4_off + 8;
            if next_off >= load_len {
                return TC_ACT_OK;
            }
            write_u32(&mut sc.flags, pkt_at(&sc.pkt, l4_off & 0x1ff) as u32);
            write_u32(&mut sc.pad, (next_off & 0x1ff) as u32);
            ext_steps += 1;
        } else {
            break;
        }
    }
    let next_hdr = (read_u32(&sc.flags) & 0xff) as u8;
    let l4_off = (read_u32(&sc.pad) as usize) & 0x1ff;

    if pcfg.block_quic != 0 && next_hdr == IPPROTO_UDP && l4_off + 8 <= load_len {
        let dport = u16::from_be_bytes([
            pkt_at(&sc.pkt, (l4_off + 2) & 0x1ff),
            pkt_at(&sc.pkt, (l4_off + 3) & 0x1ff),
        ]);
        if dport == 443 {
            if let Some(stats) = STATS.get_ptr_mut(0) {
                unsafe { (*stats).quic_blocked += 1 };
            }
            return TC_ACT_SHOT;
        }
    }

    if next_hdr == IPPROTO_TCP && l4_off + 20 <= load_len {
        let tcp_doff =
            (((pkt_at(&sc.pkt, (l4_off + 12) & 0x1ff) >> 4) as usize) * 4) & 0x3c;
        if tcp_doff >= 20 {
            let tcp_flags = pkt_at(&sc.pkt, (l4_off + 13) & 0x1ff);
            let dport = u16::from_be_bytes([
                pkt_at(&sc.pkt, (l4_off + 2) & 0x1ff),
                pkt_at(&sc.pkt, (l4_off + 3) & 0x1ff),
            ]);
            if (tcp_flags & 0x12) == 0x02 && dport != 22 {
                rewrite_tcp_syn_opts(skb, sc, pcfg, l4_off, load_len);
                // SYN must reach NFQUEUE to initialize sequence tracking.
            }
        }
    }
    TC_ACT_OK
}

#[classifier]
pub fn uarf_tc_fastpath(ctx: TcContext) -> i32 {
    match try_uarf_tc_fastpath(&ctx) {
        Ok(ret) => ret,
        Err(_) => TC_ACT_OK,
    }
}

#[inline(always)]
fn try_uarf_tc_fastpath(ctx: &TcContext) -> Result<i32, i64> {
    let low_mark = unsafe { (*ctx.skb.skb).mark } & UARF_RESERVED_MARK_MASK;
    if low_mark == DESYNC_INJECT_SO_MARK || low_mark == DESYNC_REORDER_SO_MARK {
        return Ok(TC_ACT_OK);
    }

    let skb_len = ctx.len() as usize;
    if skb_len < ETH_HDR_LEN + 28 {
        return Ok(TC_ACT_OK);
    }

    let Some(sc_ptr) = SCRATCH.get_ptr_mut(0) else {
        return Ok(TC_ACT_OK);
    };
    let sc = unsafe { &mut *sc_ptr };

    let load_len: usize = if skb_len >= MAX_LOAD {
        let rc = unsafe {
            bpf_skb_load_bytes(
                ctx.skb.skb as *const _,
                0,
                sc.pkt.as_mut_ptr() as *mut _,
                MAX_LOAD as u32,
            )
        };
        if rc < 0 {
            return Ok(TC_ACT_OK);
        }
        MAX_LOAD
    } else {
        let bounded = (skb_len as u32) & 0x1ff;
        if bounded < (ETH_HDR_LEN + 28) as u32 {
            return Ok(TC_ACT_OK);
        }
        let rc = unsafe {
            bpf_skb_load_bytes(
                ctx.skb.skb as *const _,
                0,
                sc.pkt.as_mut_ptr() as *mut _,
                bounded,
            )
        };
        if rc < 0 {
            return Ok(TC_ACT_OK);
        }
        bounded as usize
    };

    let pcfg = PKT_CONFIG.get_ptr(0).map(|p| unsafe { *p }).unwrap_or_default();
    let eth_proto = u16::from_be_bytes([pkt_at(&sc.pkt, 12), pkt_at(&sc.pkt, 13)]);

    if eth_proto == ETH_P_IPV6 {
        return Ok(handle_ipv6(ctx.skb.skb, sc, &pcfg, load_len));
    }

    if eth_proto != ETH_P_IP {
        return Ok(TC_ACT_OK);
    }

    let ver_ihl = pkt_at(&sc.pkt, ETH_HDR_LEN);
    if (ver_ihl >> 4) != 4 {
        return Ok(TC_ACT_OK);
    }
    let ip_tot_len =
        u16::from_be_bytes([pkt_at(&sc.pkt, ETH_HDR_LEN + 2), pkt_at(&sc.pkt, ETH_HDR_LEN + 3)])
            as usize;
    let ihl = (((ver_ihl & 0x0f) as usize) * 4) & 0x3c;
    if ihl < 20 {
        return Ok(TC_ACT_OK);
    }

    let dst0 = pkt_at(&sc.pkt, ETH_HDR_LEN + 16);
    if (dst0 & 0xf0) == 0xe0
        || (dst0 == 255
            && pkt_at(&sc.pkt, ETH_HDR_LEN + 17) == 255
            && pkt_at(&sc.pkt, ETH_HDR_LEN + 18) == 255
            && pkt_at(&sc.pkt, ETH_HDR_LEN + 19) == 255)
    {
        return Ok(TC_ACT_OK);
    }

    let proto = pkt_at(&sc.pkt, ETH_HDR_LEN + 9);
    let frag_flags = u16::from_be_bytes([
        pkt_at(&sc.pkt, ETH_HDR_LEN + 6),
        pkt_at(&sc.pkt, ETH_HDR_LEN + 7),
    ]);
    let is_non_initial_frag = (frag_flags & 0x1fff) != 0;
    let intranet = pcfg.bypass_intranet != 0 && is_intranet_ipv4(&sc.pkt);

    if proto == IPPROTO_UDP
        && !is_non_initial_frag
        && !intranet
        && pcfg.block_quic != 0
        && load_len >= ETH_HDR_LEN + ihl + 8
    {
        let dport = u16::from_be_bytes([
            pkt_at(&sc.pkt, ETH_HDR_LEN + ihl + 2),
            pkt_at(&sc.pkt, ETH_HDR_LEN + ihl + 3),
        ]);
        if dport == 443 {
            if let Some(stats) = STATS.get_ptr_mut(0) {
                unsafe { (*stats).quic_blocked += 1 };
            }
            return Ok(TC_ACT_SHOT);
        }
    }

    if !intranet {
        rewrite_ipv4_l3(ctx.skb.skb, sc, &pcfg, proto, frag_flags);
    } else {
        // bypass_intranet is an HTTP policy too. TC runs before nftables DNAT,
        // so a later nft return cannot undo an HTTP rewrite performed here.
        return Ok(TC_ACT_OK);
    }

    // Non-initial fragments have no L4 header; never parse or rewrite TCP fields.
    if is_non_initial_frag || proto != IPPROTO_TCP {
        return Ok(TC_ACT_OK);
    }

    let tcp_off = ETH_HDR_LEN + ihl;
    if tcp_off + 20 > load_len {
        return Ok(TC_ACT_OK);
    }
    let tcp_doff = (((pkt_at(&sc.pkt, tcp_off + 12) >> 4) as usize) * 4) & 0x3c;
    if tcp_doff < 20 {
        return Ok(TC_ACT_OK);
    }

    if let Some(stats) = STATS.get_ptr_mut(0) {
        unsafe { (*stats).packets_seen += 1 };
    }

    let tcp_flags = pkt_at(&sc.pkt, tcp_off + 13);
    let dport = u16::from_be_bytes([pkt_at(&sc.pkt, tcp_off + 2), pkt_at(&sc.pkt, tcp_off + 3)]);

    // TCP SYN && !ACK: optional initial window / timestamp clear + desync flow state reset.
    if (tcp_flags & 0x12) == 0x02 && !intranet && dport != 22 {
        if pcfg.desync_reorder != 0 && pcfg.port_matches_desync(dport) {
            let fhash = hash_ipv4_flow(&sc.pkt, tcp_off);
            let _ = FLOW_DESYNC.insert(&fhash, &0u32, 0);
        }
        rewrite_tcp_syn_opts(ctx.skb.skb, sc, &pcfg, tcp_off, load_len);
        // TFO SYN with payload and payload-free SYNs both reach NFQUEUE so its
        // stream owner records the initial sequence before any data can reorder.
        return Ok(TC_ACT_OK);
    }

    // Empty TCP segment (pure ACK / window update, no FIN/RST): mark 0x2002e while
    // preserving upper policy-routing / QoS bits (0xfff0_0000) so nftables skips NFQUEUE.
    if ip_tot_len > 0 && ip_tot_len <= ihl + tcp_doff && (tcp_flags & 0x05) == 0 {
        unsafe {
            let cur_mark = (*ctx.skb.skb).mark;
            (*ctx.skb.skb).mark =
                (cur_mark & !UARF_RESERVED_MARK_MASK) | EBPF_SKB_MARK_BYPASS_EMPTY;
        }
        return Ok(TC_ACT_OK);
    }

    // Defer initial packets of desync-reorder flows to NFQUEUE so uarf-core can slice them.
    if !intranet && pcfg.desync_reorder != 0 && pcfg.port_matches_desync(dport) {
        let payload_bytes = ip_tot_len.saturating_sub(ihl + tcp_doff) as u32;
        if payload_bytes > 1 {
            let fhash = hash_ipv4_flow(&sc.pkt, tcp_off);
            if let Some(p) = FLOW_DESYNC.get_ptr_mut(&fhash) {
                let seen = unsafe { core::ptr::read_volatile(p) };
                if seen < pcfg.desync_reorder_bytes {
                    unsafe {
                        core::ptr::write_volatile(p, seen.saturating_add(payload_bytes));
                    }
                    return Ok(TC_ACT_OK);
                }
            } else if pcfg.desync_reorder_bytes > 0 {
                let _ = FLOW_DESYNC.insert(&fhash, &payload_bytes, 0);
                return Ok(TC_ACT_OK);
            }
        }
    }

    // HTTP remains in NFQUEUE, where the userspace sequence-aware stream owner
    // handles resegmentation, pipelining and retransmission replay. A packet
    // scanner cannot safely classify a whole skb as processed after only the
    // first request in it.
    return Ok(TC_ACT_OK);

}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
