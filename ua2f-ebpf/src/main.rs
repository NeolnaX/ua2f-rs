#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{__sk_buff, TC_ACT_OK, TC_ACT_SHOT},
    helpers::{
        bpf_csum_diff, bpf_l3_csum_replace, bpf_l4_csum_replace, bpf_skb_load_bytes,
        bpf_skb_store_bytes,
    },
    macros::{classifier, map},
    maps::{LruHashMap, PerCpuArray},
    programs::TcContext,
};
use ua2f_common::{
    PacketConfig, Stats, UaTemplate, DESYNC_INJECT_SO_MARK, EBPF_SKB_MARK_BYPASS_EMPTY,
    EBPF_SKB_MARK_HTTP_CLOSE, EBPF_SKB_MARK_HTTP_KEEPALIVE, MIN_REWRITE_TTL,
};

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const BUF_CAP: usize = 1024;
const MAX_LOAD: usize = 512;
const SCAN_LIMIT: usize = 256;
const MAX_UA_REWRITE: usize = 127;
const CSUM_WORDS_SMALL: usize = 8; // 32 bytes (pad <= 1 + ua_len <= 31)
const CSUM_WORDS_FULL: usize = 33; // 132 bytes (pad <= 1 + ua_len <= 127)
const CSUM_BUF_LEN: usize = CSUM_WORDS_FULL * 4;
/// Real SYN segments carry at most ~8-10 TCP options in their 40 option bytes.
/// 12 steps covers every conforming MSS/SACK/TS/WS list while keeping the
/// verifier's simulated iteration count small.
const TCP_OPT_MAX_STEPS: usize = 12;

const FLAG_FOUND_UA: u32 = 1 << 0;
const FLAG_FOUND_HDR_END: u32 = 1 << 1;
const FLAG_CONN_CLOSE: u32 = 1 << 2;
const FLAG_HTTP_1_0: u32 = 1 << 3;
const FLAG_SAW_FIRST_CRLF: u32 = 1 << 4;
const FLAG_UA_COMPLETE: u32 = 1 << 5;

#[repr(C, align(4))]
#[derive(Clone, Copy)]
pub struct ScratchState {
    pub pkt: [u8; BUF_CAP],
    pub old_csum: [u32; CSUM_WORDS_FULL],
    pub new_csum: [u32; CSUM_WORDS_FULL],
    pub load_len: u32,
    pub payload_off: u32,
    pub pad: u32,
    pub ua_colon_after: u32,
    pub ua_val_off: u32,
    pub ua_val_len: u32,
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

#[inline(always)]
fn write_csum_byte(words: &mut [u32; CSUM_WORDS_FULL], byte_idx: usize, val: u8) {
    if byte_idx < CSUM_BUF_LEN {
        let base = words.as_mut_ptr() as *mut u8;
        unsafe { core::ptr::write_volatile(base.add(byte_idx), val) };
    }
}

/// Shared IPv4/IPv6 L4 SYN rewrite: initial TCP window + Timestamp option clear.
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
    load_len: usize,
) {
    // Re-derive DOFF from the packet: BPF-to-BPF calls accept at most five
    // arguments, and both call sites have already validated the header.
    let tcp_doff = (((pkt_at(&sc.pkt, (l4_off + 12) & 0x1ff) >> 4) as usize) * 4) & 0x3c;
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

    if pcfg.tcp_ts_clear == 0 || tcp_doff < 30 || l4_off + tcp_doff > load_len {
        return;
    }

    let ts_off = find_tcp_ts_option(sc, l4_off, tcp_doff);
    if ts_off < 20 || l4_off + ts_off + 10 > load_len {
        return;
    }

    let pad = ts_off & 1;
    // Only the 12-byte window consumed by `bpf_csum_diff` needs zeroing.
    write_u32(&mut sc.old_csum[0], 0);
    write_u32(&mut sc.old_csum[1], 0);
    write_u32(&mut sc.old_csum[2], 0);

    macro_rules! ts_byte {
        ($k:expr) => {{
            write_csum_byte(
                &mut sc.old_csum,
                pad + $k,
                pkt_at(&sc.pkt, (l4_off + ts_off + $k) & 0x1ff),
            );
        }};
    }
    ts_byte!(0);
    ts_byte!(1);
    ts_byte!(2);
    ts_byte!(3);
    ts_byte!(4);
    ts_byte!(5);
    ts_byte!(6);
    ts_byte!(7);
    ts_byte!(8);
    ts_byte!(9);

    // The replacement is ten kind-1 (NOP) bytes at `pad..pad + 10`. Build the
    // same 12-byte window that `bpf_csum_diff` consumes as constant words: for
    // `pad == 0` it is ten `0x01` then two `0x00`; for `pad == 1` it is one
    // `0x00`, ten `0x01`, then one `0x00`. This is byte-for-byte aligned with
    // `sc.old_csum` above (ten TS bytes at `pad..pad + 10`, rest zero).
    let new_buf: [u32; 3] = [
        0x0101_0101u32.wrapping_sub(pad as u32), // pad=0: 0x01010101, pad=1: 0x01010100
        0x0101_0101,
        0x0000_0101u32 | ((pad as u32) << 16), // pad=0: [1,1,0,0], pad=1: [1,1,1,0]
    ];
    let diff = unsafe {
        bpf_csum_diff(
            sc.old_csum.as_mut_ptr(),
            12,
            new_buf.as_ptr() as *mut u32,
            12,
            0,
        )
    };
    if diff >= 0 {
        // Store the NOPs from a dedicated byte array: never offset a `u32`
        // pointer by `pad` (that would scale by four and read past the stack
        // object, injecting stray EOL bytes and corrupting the checksum).
        let nops: [u8; 10] = [1u8; 10];
        let stored = unsafe {
            bpf_skb_store_bytes(
                skb,
                (l4_off + ts_off) as u32,
                nops.as_ptr() as *const _,
                10,
                0,
            )
        };
        if stored == 0 {
            let csum_ok = unsafe {
                bpf_l4_csum_replace(
                    skb,
                    (l4_off + 16) as u32,
                    0,
                    (diff as u32) as u64,
                    0,
                )
            } == 0;
            if csum_ok {
                if let Some(stats) = STATS.get_ptr_mut(0) {
                    unsafe { (*stats).tcp_ts_cleared += 1 };
                }
            }
        }
    }
}

/// Locate the TCP Timestamp option (kind 8, length 10) in a SYN's option area.
///
/// The scan cursor lives in `SCRATCH` (`sc.pad`) and is reloaded every
/// iteration, exactly like the HTTP header scanner: the verifier then sees the
/// same bounded state at the loop head each time and merges iterations instead
/// of building a state tree over every `opt_i` value. The step is computed
/// branchlessly (`kind == 1` -> 1 byte, otherwise the option length), and the
/// loop is capped at `TCP_OPT_MAX_STEPS` so termination is trivially provable.
#[inline(never)]
fn find_tcp_ts_option(sc: &mut ScratchState, l4_off: usize, tcp_doff: usize) -> usize {
    write_u32(&mut sc.pad, 20);
    write_u32(&mut sc.ua_colon_after, 0);

    let mut iter = 0usize;
    while iter < TCP_OPT_MAX_STEPS {
        let opt_i = (read_u32(&sc.pad) as usize) & 0x3f;
        if opt_i >= tcp_doff {
            break;
        }
        let kind = pkt_at(&sc.pkt, (l4_off + opt_i) & 0x1ff);
        if kind == 0 {
            break;
        }
        // Masked read: safe even when `opt_i + 1` is past the option area; the
        // value is discarded by the `bad` check for non-NOP options.
        let olen = pkt_at(&sc.pkt, (l4_off + opt_i + 1) & 0x1ff) as usize;
        let is_nop = (kind == 1) as usize;
        let mask = 0usize.wrapping_sub(is_nop);
        let step = (olen & !mask) | (1 & mask);
        let non_nop = 1usize - is_nop;
        let bad = non_nop
            & (((opt_i + 1) >= tcp_doff) as usize
                | ((olen < 2) as usize)
                | ((opt_i + olen) > tcp_doff) as usize);
        if bad != 0 {
            break;
        }
        let is_ts = non_nop & ((kind == 8) as usize) & ((step == 10) as usize);
        if is_ts != 0 {
            write_u32(&mut sc.ua_colon_after, opt_i as u32);
            break;
        }
        write_u32(&mut sc.pad, (opt_i + step) as u32);
        iter += 1;
    }

    (read_u32(&sc.ua_colon_after) as usize) & 0x3f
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
    if pcfg.bypass_intranet != 0 && is_intranet_ipv6(&sc.pkt) {
        return TC_ACT_OK;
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

    let ip6_payload_len = u16::from_be_bytes([
        pkt_at(&sc.pkt, ETH_HDR_LEN + 4),
        pkt_at(&sc.pkt, ETH_HDR_LEN + 5),
    ]) as usize;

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
                let ext_hdr_len = l4_off.saturating_sub(ETH_HDR_LEN + 40);
                if ip6_payload_len <= ext_hdr_len + tcp_doff {
                    unsafe {
                        (*skb).mark = EBPF_SKB_MARK_BYPASS_EMPTY;
                    }
                }
            }
        }
    }
    TC_ACT_OK
}

#[classifier]
pub fn ua2f_tc_fastpath(ctx: TcContext) -> i32 {
    match try_ua2f_tc_fastpath(&ctx) {
        Ok(ret) => ret,
        Err(_) => TC_ACT_OK,
    }
}

#[inline(always)]
fn try_ua2f_tc_fastpath(ctx: &TcContext) -> Result<i32, i64> {
    if unsafe { (*ctx.skb.skb).mark } == DESYNC_INJECT_SO_MARK {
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
        // Pure SYNs carry no UA to rewrite, but only bypass NFQUEUE when the IPv4
        // total length proves the segment is payload-free. GSO/TSO may leave
        // ip_tot_len == 0, which cannot prove that, and a TFO SYN with payload
        // must still reach NFQUEUE for UA handling. Mark only the proven-empty case.
        if ip_tot_len > 0 && ip_tot_len <= ihl + tcp_doff {
            unsafe {
                (*ctx.skb.skb).mark = EBPF_SKB_MARK_BYPASS_EMPTY;
            }
        }
        return Ok(TC_ACT_OK);
    }

    // Empty TCP segment (pure ACK / window update, no FIN/RST): mark 0x2002e so nftables
    // skips NFQUEUE queueing on upstream ACKs during bulk downloads.
    if ip_tot_len <= ihl + tcp_doff && (tcp_flags & 0x05) == 0 {
        unsafe {
            (*ctx.skb.skb).mark = EBPF_SKB_MARK_BYPASS_EMPTY;
        }
        return Ok(TC_ACT_OK);
    }

    // Defer initial packets of desync-reorder flows to NFQUEUE so ua2f-core can slice them.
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

    let payload_off = tcp_off + tcp_doff;
    if payload_off + 16 > load_len {
        return Ok(TC_ACT_OK);
    }

    let b0 = pkt_at(&sc.pkt, payload_off);
    let b1 = pkt_at(&sc.pkt, payload_off + 1);
    let b2 = pkt_at(&sc.pkt, payload_off + 2);
    let b3 = pkt_at(&sc.pkt, payload_off + 3);
    let is_fast_http = (b0 == b'G' && b1 == b'E' && b2 == b'T' && b3 == b' ')
        || (b0 == b'H' && b1 == b'E' && b2 == b'A' && b3 == b'D')
        || (b0 == b'D' && b1 == b'E' && b2 == b'L' && b3 == b'E')
        || (b0 == b'O' && b1 == b'P' && b2 == b'T' && b3 == b'I');
    if !is_fast_http {
        return Ok(TC_ACT_OK);
    }

    write_u32(&mut sc.load_len, load_len as u32);
    write_u32(&mut sc.payload_off, payload_off as u32);
    write_u32(&mut sc.ua_colon_after, 0);
    write_u32(&mut sc.ua_val_off, 0);
    write_u32(&mut sc.ua_val_len, 0);
    write_u32(&mut sc.flags, 0);

    // Bounded loop 1: check `pkt[pos] == '\r'` before reading `flags` / `load_len` so 96% of bytes
    // take the fast non-CR branch, while all cross-iteration scalars live in `sc` (`PerCpuArray`)
    // so the BPF verifier prunes every iteration into 1 state without `bpf_loop` or BTF.
    let mut idx: usize = 0;
    while idx < SCAN_LIMIT {
        let p_off = (read_u32(&sc.payload_off) as usize) & 0x1ff;
        let pos = p_off + idx;
        if pkt_at(&sc.pkt, pos) == b'\r' && pkt_at(&sc.pkt, pos + 1) == b'\n' {
            let flags = read_u32(&sc.flags);
            let l_len = (read_u32(&sc.load_len) as usize) & 0x3ff;
            if (flags & FLAG_FOUND_HDR_END) == 0 && pos + 4 <= l_len {
                let mut new_flags = flags;
                if (new_flags & FLAG_SAW_FIRST_CRLF) == 0 {
                    new_flags |= FLAG_SAW_FIRST_CRLF;
                    if pos >= p_off + 8
                        && pkt_at(&sc.pkt, pos - 8) == b'H'
                        && pkt_at(&sc.pkt, pos - 3) == b'1'
                        && pkt_at(&sc.pkt, pos - 2) == b'.'
                        && pkt_at(&sc.pkt, pos - 1) == b'0'
                    {
                        new_flags |= FLAG_HTTP_1_0;
                    }
                }

                if pkt_at(&sc.pkt, pos + 2) == b'\r' && pkt_at(&sc.pkt, pos + 3) == b'\n' {
                    new_flags |= FLAG_FOUND_HDR_END;
                } else {
                    if (new_flags & FLAG_FOUND_UA) == 0 && pos + 13 <= l_len {
                        let m = (pkt_at(&sc.pkt, pos + 2) | 0x20) == b'u'
                            && (pkt_at(&sc.pkt, pos + 3) | 0x20) == b's'
                            && (pkt_at(&sc.pkt, pos + 4) | 0x20) == b'e'
                            && (pkt_at(&sc.pkt, pos + 5) | 0x20) == b'r'
                            && pkt_at(&sc.pkt, pos + 6) == b'-'
                            && (pkt_at(&sc.pkt, pos + 7) | 0x20) == b'a'
                            && (pkt_at(&sc.pkt, pos + 8) | 0x20) == b'g'
                            && (pkt_at(&sc.pkt, pos + 9) | 0x20) == b'e'
                            && (pkt_at(&sc.pkt, pos + 10) | 0x20) == b'n'
                            && (pkt_at(&sc.pkt, pos + 11) | 0x20) == b't'
                            && pkt_at(&sc.pkt, pos + 12) == b':';
                        if m {
                            write_u32(&mut sc.ua_colon_after, (pos + 13) as u32);
                            new_flags |= FLAG_FOUND_UA;
                        }
                    }

                    if (new_flags & FLAG_CONN_CLOSE) == 0 && pos + 19 <= l_len {
                        let mc = (pkt_at(&sc.pkt, pos + 2) | 0x20) == b'c'
                            && (pkt_at(&sc.pkt, pos + 3) | 0x20) == b'o'
                            && (pkt_at(&sc.pkt, pos + 4) | 0x20) == b'n'
                            && (pkt_at(&sc.pkt, pos + 5) | 0x20) == b'n'
                            && (pkt_at(&sc.pkt, pos + 6) | 0x20) == b'e'
                            && (pkt_at(&sc.pkt, pos + 7) | 0x20) == b'c'
                            && (pkt_at(&sc.pkt, pos + 8) | 0x20) == b't'
                            && (pkt_at(&sc.pkt, pos + 9) | 0x20) == b'i'
                            && (pkt_at(&sc.pkt, pos + 10) | 0x20) == b'o'
                            && (pkt_at(&sc.pkt, pos + 11) | 0x20) == b'n'
                            && pkt_at(&sc.pkt, pos + 12) == b':';
                        if mc {
                            let mut cstart = pos + 13;
                            let ch0 = pkt_at(&sc.pkt, cstart);
                            if ch0 == b' ' || ch0 == b'\t' {
                                cstart += 1;
                            }
                            let ch1 = pkt_at(&sc.pkt, cstart);
                            if ch1 == b' ' || ch1 == b'\t' {
                                cstart += 1;
                            }
                            if cstart + 5 <= l_len
                                && (pkt_at(&sc.pkt, cstart) | 0x20) == b'c'
                                && (pkt_at(&sc.pkt, cstart + 1) | 0x20) == b'l'
                                && (pkt_at(&sc.pkt, cstart + 2) | 0x20) == b'o'
                                && (pkt_at(&sc.pkt, cstart + 3) | 0x20) == b's'
                                && (pkt_at(&sc.pkt, cstart + 4) | 0x20) == b'e'
                            {
                                new_flags |= FLAG_CONN_CLOSE;
                            }
                        }
                    }
                }
                write_u32(&mut sc.flags, new_flags);
            }
        }
        idx += 1;
    }

    let flags_after_scan = read_u32(&sc.flags);
    if (flags_after_scan & (FLAG_FOUND_UA | FLAG_FOUND_HDR_END))
        != (FLAG_FOUND_UA | FLAG_FOUND_HDR_END)
    {
        if let Some(stats) = STATS.get_ptr_mut(0) {
            unsafe { (*stats).fallback_to_nfq += 1 };
        }
        return Ok(TC_ACT_OK);
    }

    let mut ua_val_off = (read_u32(&sc.ua_colon_after) as usize) & 0x1ff;
    if ua_val_off < load_len {
        let ch = pkt_at(&sc.pkt, ua_val_off);
        if ch == b' ' || ch == b'\t' {
            ua_val_off += 1;
        }
    }
    if ua_val_off < load_len {
        let ch = pkt_at(&sc.pkt, ua_val_off);
        if ch == b' ' || ch == b'\t' {
            ua_val_off += 1;
        }
    }
    if ua_val_off <= tcp_off || ua_val_off >= load_len {
        return Ok(TC_ACT_OK);
    }
    write_u32(&mut sc.ua_val_off, ua_val_off as u32);
    write_u32(&mut sc.pad, ((ua_val_off - tcp_off) & 1) as u32);

    // Bounded loop 2: measure User-Agent value length up to CR/LF.
    let mut j: usize = 0;
    while j < MAX_UA_REWRITE {
        let u_off = (read_u32(&sc.ua_val_off) as usize) & 0x1ff;
        let ch = pkt_at(&sc.pkt, u_off + j);
        if ch == b'\r' || ch == b'\n' {
            let f = read_u32(&sc.flags);
            let l_len = (read_u32(&sc.load_len) as usize) & 0x3ff;
            if (f & FLAG_UA_COMPLETE) == 0 && u_off + j < l_len {
                write_u32(&mut sc.ua_val_len, j as u32);
                write_u32(&mut sc.flags, f | FLAG_UA_COMPLETE);
            }
        }
        j += 1;
    }

    let final_flags = read_u32(&sc.flags);
    let ua_len = (read_u32(&sc.ua_val_len) as usize) & 0x7f;
    if (final_flags & FLAG_UA_COMPLETE) == 0 || ua_len == 0 {
        if let Some(stats) = STATS.get_ptr_mut(0) {
            unsafe { (*stats).fallback_to_nfq += 1 };
        }
        return Ok(TC_ACT_OK);
    }

    let Some(tpl_ptr) = UA_TEMPLATE.get_ptr(0) else {
        return Ok(TC_ACT_OK);
    };
    let tpl = unsafe { &*tpl_ptr };

    // Fast 32-byte checksum path for short UAs (<= 31 bytes) vs 132-byte path for browser UAs (32..=127).
    let diff = if ua_len <= 31 {
        let mut w: usize = 0;
        while w < CSUM_WORDS_SMALL {
            write_u32(&mut sc.old_csum[w], 0);
            write_u32(&mut sc.new_csum[w], 0);
            w += 1;
        }
        let mut m: usize = 0;
        while m < 31 {
            let u_len = (read_u32(&sc.ua_val_len) as usize) & 0x7f;
            let u_off = (read_u32(&sc.ua_val_off) as usize) & 0x1ff;
            let pad = (read_u32(&sc.pad) as usize) & 1;
            if m < u_len {
                let dst = pad + m;
                let new_b = unsafe { core::ptr::read_volatile(&tpl.buf[m]) };
                write_csum_byte(&mut sc.old_csum, dst, pkt_at(&sc.pkt, u_off + m));
                write_csum_byte(&mut sc.new_csum, dst, new_b);
            }
            m += 1;
        }
        unsafe {
            bpf_csum_diff(
                sc.old_csum.as_ptr() as *mut u32,
                (CSUM_WORDS_SMALL * 4) as u32,
                sc.new_csum.as_ptr() as *mut u32,
                (CSUM_WORDS_SMALL * 4) as u32,
                0,
            )
        }
    } else {
        let mut w: usize = 0;
        while w < CSUM_WORDS_FULL {
            write_u32(&mut sc.old_csum[w], 0);
            write_u32(&mut sc.new_csum[w], 0);
            w += 1;
        }
        let mut m: usize = 0;
        while m < MAX_UA_REWRITE {
            let u_len = (read_u32(&sc.ua_val_len) as usize) & 0x7f;
            let u_off = (read_u32(&sc.ua_val_off) as usize) & 0x1ff;
            let pad = (read_u32(&sc.pad) as usize) & 1;
            if m < u_len {
                let dst = pad + m;
                let new_b = unsafe { core::ptr::read_volatile(&tpl.buf[m & 0x7f]) };
                write_csum_byte(&mut sc.old_csum, dst, pkt_at(&sc.pkt, u_off + m));
                write_csum_byte(&mut sc.new_csum, dst, new_b);
            }
            m += 1;
        }
        unsafe {
            bpf_csum_diff(
                sc.old_csum.as_ptr() as *mut u32,
                CSUM_BUF_LEN as u32,
                sc.new_csum.as_ptr() as *mut u32,
                CSUM_BUF_LEN as u32,
                0,
            )
        }
    };
    if diff < 0 {
        return Ok(TC_ACT_OK);
    }

    let mut cur_skb_off = read_u32(&sc.ua_val_off) & 0x1ff;
    let store_len = (read_u32(&sc.ua_val_len) as usize) & 0x7f;
    let mut stored_any = false;

    if (store_len & 64) != 0 {
        if unsafe {
            bpf_skb_store_bytes(
                ctx.skb.skb,
                cur_skb_off,
                tpl.buf.as_ptr() as *const _,
                64,
                0,
            )
        } != 0
        {
            return Ok(TC_ACT_OK);
        }
        stored_any = true;
        cur_skb_off += 64;
    }
    if (store_len & 32) != 0 {
        let src_off = store_len & 64;
        if unsafe {
            bpf_skb_store_bytes(
                ctx.skb.skb,
                cur_skb_off,
                tpl.buf.as_ptr().add(src_off) as *const _,
                32,
                0,
            )
        } != 0
        {
            return Ok(if stored_any { TC_ACT_SHOT } else { TC_ACT_OK });
        }
        stored_any = true;
        cur_skb_off += 32;
    }
    if (store_len & 16) != 0 {
        let src_off = store_len & 96;
        if unsafe {
            bpf_skb_store_bytes(
                ctx.skb.skb,
                cur_skb_off,
                tpl.buf.as_ptr().add(src_off) as *const _,
                16,
                0,
            )
        } != 0
        {
            return Ok(if stored_any { TC_ACT_SHOT } else { TC_ACT_OK });
        }
        stored_any = true;
        cur_skb_off += 16;
    }
    if (store_len & 8) != 0 {
        let src_off = store_len & 112;
        if unsafe {
            bpf_skb_store_bytes(
                ctx.skb.skb,
                cur_skb_off,
                tpl.buf.as_ptr().add(src_off) as *const _,
                8,
                0,
            )
        } != 0
        {
            return Ok(if stored_any { TC_ACT_SHOT } else { TC_ACT_OK });
        }
        stored_any = true;
        cur_skb_off += 8;
    }
    if (store_len & 4) != 0 {
        let src_off = store_len & 120;
        if unsafe {
            bpf_skb_store_bytes(
                ctx.skb.skb,
                cur_skb_off,
                tpl.buf.as_ptr().add(src_off) as *const _,
                4,
                0,
            )
        } != 0
        {
            return Ok(if stored_any { TC_ACT_SHOT } else { TC_ACT_OK });
        }
        stored_any = true;
        cur_skb_off += 4;
    }
    if (store_len & 2) != 0 {
        let src_off = store_len & 124;
        if unsafe {
            bpf_skb_store_bytes(
                ctx.skb.skb,
                cur_skb_off,
                tpl.buf.as_ptr().add(src_off) as *const _,
                2,
                0,
            )
        } != 0
        {
            return Ok(if stored_any { TC_ACT_SHOT } else { TC_ACT_OK });
        }
        stored_any = true;
        cur_skb_off += 2;
    }
    if (store_len & 1) != 0 {
        let src_off = store_len & 126;
        if unsafe {
            bpf_skb_store_bytes(
                ctx.skb.skb,
                cur_skb_off,
                tpl.buf.as_ptr().add(src_off) as *const _,
                1,
                0,
            )
        } != 0
        {
            return Ok(if stored_any { TC_ACT_SHOT } else { TC_ACT_OK });
        }
    }

    let csum_off = (tcp_off + 16) as u32;
    let diff_wsum = (diff as u32) as u64;
    if diff_wsum != 0
        && unsafe { bpf_l4_csum_replace(ctx.skb.skb, csum_off, 0, diff_wsum, 0) } != 0
    {
        // The UA bytes were already stored; dropping lets TCP retransmit cleanly
        // instead of forwarding a packet with a stale checksum.
        return Ok(TC_ACT_SHOT);
    }

    let is_close = (final_flags & (FLAG_CONN_CLOSE | FLAG_HTTP_1_0)) != 0;
    let mark = if is_close {
        EBPF_SKB_MARK_HTTP_CLOSE
    } else {
        EBPF_SKB_MARK_HTTP_KEEPALIVE
    };
    unsafe {
        (*ctx.skb.skb).mark = mark;
    }

    if let Some(stats) = STATS.get_ptr_mut(0) {
        unsafe {
            (*stats).ua_rewritten += 1;
            if is_close {
                (*stats).http_close_offload += 1;
            } else {
                (*stats).http_keepalive += 1;
            }
        }
    }

    Ok(TC_ACT_OK)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
