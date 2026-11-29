#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::TC_ACT_OK,
    helpers::{bpf_csum_diff, bpf_l4_csum_replace, bpf_skb_load_bytes, bpf_skb_store_bytes},
    macros::{classifier, map},
    maps::PerCpuArray,
    programs::TcContext,
};
use ua2f_common::{
    Stats, UaTemplate, EBPF_SKB_MARK_BYPASS_EMPTY, EBPF_SKB_MARK_HTTP_CLOSE,
    EBPF_SKB_MARK_HTTP_KEEPALIVE,
};

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const BUF_CAP: usize = 1024;
const MAX_LOAD: usize = 512;
const SCAN_LIMIT: usize = 256;
const MAX_UA_REWRITE: usize = 127;
const CSUM_WORDS_SMALL: usize = 8; // 32 bytes (pad <= 1 + ua_len <= 31)
const CSUM_WORDS_FULL: usize = 33; // 132 bytes (pad <= 1 + ua_len <= 127)
const CSUM_BUF_LEN: usize = CSUM_WORDS_FULL * 4;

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
static SCRATCH: PerCpuArray<ScratchState> = PerCpuArray::with_max_entries(1, 0);

#[map]
static STATS: PerCpuArray<Stats> = PerCpuArray::with_max_entries(1, 0);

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

#[classifier]
pub fn ua2f_tc_fastpath(ctx: TcContext) -> i32 {
    match try_ua2f_tc_fastpath(&ctx) {
        Ok(ret) => ret,
        Err(_) => TC_ACT_OK,
    }
}

#[inline(always)]
fn try_ua2f_tc_fastpath(ctx: &TcContext) -> Result<i32, i64> {
    let skb_len = ctx.len() as usize;
    if skb_len < ETH_HDR_LEN + 40 {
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
        if bounded < (ETH_HDR_LEN + 40) as u32 {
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

    let eth_proto = u16::from_be_bytes([pkt_at(&sc.pkt, 12), pkt_at(&sc.pkt, 13)]);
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

    if pkt_at(&sc.pkt, ETH_HDR_LEN + 9) != IPPROTO_TCP {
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

    // Empty TCP segment (pure ACK / SYN / window update, no FIN/RST): mark 0x2002e so nftables
    // skips NFQUEUE queueing on upstream ACKs during bulk downloads.
    let tcp_flags = pkt_at(&sc.pkt, tcp_off + 13);
    if ip_tot_len <= ihl + tcp_doff && (tcp_flags & 0x05) == 0 {
        unsafe {
            (*ctx.skb.skb).mark = EBPF_SKB_MARK_BYPASS_EMPTY;
        }
        return Ok(TC_ACT_OK);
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

    if (store_len & 64) != 0 {
        if unsafe { bpf_skb_store_bytes(ctx.skb.skb, cur_skb_off, tpl.buf.as_ptr() as *const _, 64, 0) } < 0 {
            return Ok(TC_ACT_OK);
        }
        cur_skb_off += 64;
    }
    if (store_len & 32) != 0 {
        let src_off = store_len & 64;
        if unsafe { bpf_skb_store_bytes(ctx.skb.skb, cur_skb_off, tpl.buf.as_ptr().add(src_off) as *const _, 32, 0) } < 0 {
            return Ok(TC_ACT_OK);
        }
        cur_skb_off += 32;
    }
    if (store_len & 16) != 0 {
        let src_off = store_len & 96;
        if unsafe { bpf_skb_store_bytes(ctx.skb.skb, cur_skb_off, tpl.buf.as_ptr().add(src_off) as *const _, 16, 0) } < 0 {
            return Ok(TC_ACT_OK);
        }
        cur_skb_off += 16;
    }
    if (store_len & 8) != 0 {
        let src_off = store_len & 112;
        if unsafe { bpf_skb_store_bytes(ctx.skb.skb, cur_skb_off, tpl.buf.as_ptr().add(src_off) as *const _, 8, 0) } < 0 {
            return Ok(TC_ACT_OK);
        }
        cur_skb_off += 8;
    }
    if (store_len & 4) != 0 {
        let src_off = store_len & 120;
        if unsafe { bpf_skb_store_bytes(ctx.skb.skb, cur_skb_off, tpl.buf.as_ptr().add(src_off) as *const _, 4, 0) } < 0 {
            return Ok(TC_ACT_OK);
        }
        cur_skb_off += 4;
    }
    if (store_len & 2) != 0 {
        let src_off = store_len & 124;
        if unsafe { bpf_skb_store_bytes(ctx.skb.skb, cur_skb_off, tpl.buf.as_ptr().add(src_off) as *const _, 2, 0) } < 0 {
            return Ok(TC_ACT_OK);
        }
        cur_skb_off += 2;
    }
    if (store_len & 1) != 0 {
        let src_off = store_len & 126;
        if unsafe { bpf_skb_store_bytes(ctx.skb.skb, cur_skb_off, tpl.buf.as_ptr().add(src_off) as *const _, 1, 0) } < 0 {
            return Ok(TC_ACT_OK);
        }
    }

    let csum_off = (tcp_off + 16) as u32;
    let diff_wsum = (diff as u32) as u64;
    if diff_wsum != 0 {
        let _ = unsafe { bpf_l4_csum_replace(ctx.skb.skb, csum_off, 0, diff_wsum, 0) };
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
