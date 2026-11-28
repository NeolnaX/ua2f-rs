#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::TC_ACT_OK,
    helpers::{bpf_csum_diff, bpf_l4_csum_replace, bpf_skb_pull_data, bpf_skb_store_bytes},
    macros::{classifier, map},
    maps::PerCpuArray,
    programs::TcContext,
};
use ua2f_common::{
    Stats, UaTemplate, EBPF_SKB_MARK_HTTP_CLOSE, EBPF_SKB_MARK_HTTP_KEEPALIVE, MAX_UA_TEMPLATE_LEN,
};

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const PULL_MAX_LEN: usize = 512;
const SCAN_LIMIT: usize = 384;
const MAX_UA_REWRITE: usize = 128;

/// Pre-filled replacement buffer in PerCpuArray (avoids 512-byte BPF stack limit).
#[map]
static UA_TEMPLATE: PerCpuArray<UaTemplate> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU scratch buffer for copying original UA bytes before computing `bpf_csum_diff`.
#[map]
static SCRATCH_BUF: PerCpuArray<[u8; MAX_UA_TEMPLATE_LEN]> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU stats counter.
#[map]
static STATS: PerCpuArray<Stats> = PerCpuArray::with_max_entries(1, 0);

#[classifier]
pub fn ua2f_tc_fastpath(ctx: TcContext) -> i32 {
    match try_ua2f_tc_fastpath(&ctx) {
        Ok(ret) => ret,
        Err(_) => TC_ACT_OK,
    }
}

#[inline(always)]
fn read_byte(data: usize, data_end: usize, off: usize) -> Option<u8> {
    if data + off + 1 > data_end {
        return None;
    }
    Some(unsafe { *((data + off) as *const u8) })
}

#[inline(always)]
fn ascii_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

fn try_ua2f_tc_fastpath(ctx: &TcContext) -> Result<i32, i64> {
    let data = ctx.data();
    let data_end = ctx.data_end();

    if data + ETH_HDR_LEN > data_end {
        return Ok(TC_ACT_OK);
    }

    // Check EtherType == IPv4
    let eth_proto = u16::from_be(unsafe { *((data + 12) as *const u16) });
    if eth_proto != ETH_P_IP {
        return Ok(TC_ACT_OK);
    }

    // Pull up to PULL_MAX_LEN bytes into linear skb data (or full packet if smaller)
    let skb_len = ctx.len() as usize;
    let pull_len = if skb_len < PULL_MAX_LEN {
        skb_len
    } else {
        PULL_MAX_LEN
    };
    if pull_len < ETH_HDR_LEN + 40 {
        return Ok(TC_ACT_OK);
    }
    let _ = unsafe { bpf_skb_pull_data(ctx.skb.skb, pull_len as u32) };

    // Re-read data pointers after bpf_skb_pull_data (required by BPF verifier)
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + ETH_HDR_LEN + 20 > data_end {
        return Ok(TC_ACT_OK);
    }

    let ver_ihl = unsafe { *((data + ETH_HDR_LEN) as *const u8) };
    if (ver_ihl >> 4) != 4 {
        return Ok(TC_ACT_OK);
    }
    let ihl = ((ver_ihl & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > 60 {
        return Ok(TC_ACT_OK);
    }

    let proto = unsafe { *((data + ETH_HDR_LEN + 9) as *const u8) };
    if proto != IPPROTO_TCP {
        return Ok(TC_ACT_OK);
    }

    let tcp_off = ETH_HDR_LEN + ihl;
    if data + tcp_off + 20 > data_end {
        return Ok(TC_ACT_OK);
    }
    let tcp_doff = ((unsafe { *((data + tcp_off + 12) as *const u8) } >> 4) as usize) * 4;
    if tcp_doff < 20 || tcp_doff > 60 {
        return Ok(TC_ACT_OK);
    }

    let payload_off = tcp_off + tcp_doff;
    if data + payload_off + 16 > data_end {
        return Ok(TC_ACT_OK);
    }

    if let Some(stats) = STATS.get_ptr_mut(0) {
        unsafe { (*stats).packets_seen += 1 };
    }

    // Fast-path bodyless HTTP methods (`GET `, `HEAD `, `DELETE `, `OPTIONS `).
    // Methods with request bodies (`POST`/`PUT`/`PATCH`) fall back to NFQUEUE streaming DFA
    // so subsequent body packets on Keep-Alive connections are never misclassified.
    let b0 = read_byte(data, data_end, payload_off).ok_or(0i64)?;
    let b1 = read_byte(data, data_end, payload_off + 1).ok_or(0i64)?;
    let b2 = read_byte(data, data_end, payload_off + 2).ok_or(0i64)?;
    let b3 = read_byte(data, data_end, payload_off + 3).ok_or(0i64)?;
    let is_fast_http = (b0 == b'G' && b1 == b'E' && b2 == b'T' && b3 == b' ')
        || (b0 == b'H' && b1 == b'E' && b2 == b'A' && b3 == b'D')
        || (b0 == b'D' && b1 == b'E' && b2 == b'L' && b3 == b'E')
        || (b0 == b'O' && b1 == b'P' && b2 == b'T' && b3 == b'I');
    if !is_fast_http {
        return Ok(TC_ACT_OK);
    }

    // Bounded scan for "\r\nuser-agent:", "\r\nconnection: close", and "\r\n\r\n".
    let mut ua_val_off: usize = 0;
    let mut ua_val_len: usize = 0;
    let mut found_ua = false;
    let mut found_hdr_end = false;
    let mut saw_conn_close = false;
    let mut is_http_1_0 = false;
    let mut saw_first_crlf = false;

    for i in 0..SCAN_LIMIT {
        let pos = payload_off + i;
        if data + pos + 4 > data_end {
            break;
        }
        let c0 = unsafe { *((data + pos) as *const u8) };
        let c1 = unsafe { *((data + pos + 1) as *const u8) };
        if c0 == b'\r' && c1 == b'\n' {
            if !saw_first_crlf {
                saw_first_crlf = true;
                // Check if request line ends with "HTTP/1.0"
                if pos >= payload_off + 8 {
                    let h0 = read_byte(data, data_end, pos - 8).unwrap_or(0);
                    let h5 = read_byte(data, data_end, pos - 3).unwrap_or(0);
                    let h6 = read_byte(data, data_end, pos - 2).unwrap_or(0);
                    let h7 = read_byte(data, data_end, pos - 1).unwrap_or(0);
                    if h0 == b'H' && h5 == b'1' && h6 == b'.' && h7 == b'0' {
                        is_http_1_0 = true;
                    }
                }
            }
            let c2 = unsafe { *((data + pos + 2) as *const u8) };
            let c3 = unsafe { *((data + pos + 3) as *const u8) };
            if c2 == b'\r' && c3 == b'\n' {
                found_hdr_end = true;
                break;
            }
            // Match "\r\nuser-agent:" (13 bytes)
            if !found_ua && data + pos + 13 <= data_end {
                let m = ascii_lower(unsafe { *((data + pos + 2) as *const u8) }) == b'u'
                    && ascii_lower(unsafe { *((data + pos + 3) as *const u8) }) == b's'
                    && ascii_lower(unsafe { *((data + pos + 4) as *const u8) }) == b'e'
                    && ascii_lower(unsafe { *((data + pos + 5) as *const u8) }) == b'r'
                    && unsafe { *((data + pos + 6) as *const u8) } == b'-'
                    && ascii_lower(unsafe { *((data + pos + 7) as *const u8) }) == b'a'
                    && ascii_lower(unsafe { *((data + pos + 8) as *const u8) }) == b'g'
                    && ascii_lower(unsafe { *((data + pos + 9) as *const u8) }) == b'e'
                    && ascii_lower(unsafe { *((data + pos + 10) as *const u8) }) == b'n'
                    && ascii_lower(unsafe { *((data + pos + 11) as *const u8) }) == b't'
                    && unsafe { *((data + pos + 12) as *const u8) } == b':';
                if m {
                    let mut vstart = pos + 13;
                    for _ in 0..4 {
                        if let Some(ch) = read_byte(data, data_end, vstart) {
                            if ch == b' ' || ch == b'\t' {
                                vstart += 1;
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    let mut vlen = 0usize;
                    let mut complete = false;
                    for j in 0..MAX_UA_REWRITE {
                        if let Some(ch) = read_byte(data, data_end, vstart + j) {
                            if ch == b'\r' || ch == b'\n' {
                                complete = true;
                                break;
                            }
                            vlen += 1;
                        } else {
                            break;
                        }
                    }
                    if complete && vlen > 0 {
                        ua_val_off = vstart;
                        ua_val_len = vlen;
                        found_ua = true;
                    }
                }
            }
            // Match "\r\nconnection:" (13 bytes) + "close"
            if !saw_conn_close && data + pos + 19 <= data_end {
                let mc = ascii_lower(unsafe { *((data + pos + 2) as *const u8) }) == b'c'
                    && ascii_lower(unsafe { *((data + pos + 3) as *const u8) }) == b'o'
                    && ascii_lower(unsafe { *((data + pos + 4) as *const u8) }) == b'n'
                    && ascii_lower(unsafe { *((data + pos + 5) as *const u8) }) == b'n'
                    && ascii_lower(unsafe { *((data + pos + 6) as *const u8) }) == b'e'
                    && ascii_lower(unsafe { *((data + pos + 7) as *const u8) }) == b'c'
                    && ascii_lower(unsafe { *((data + pos + 8) as *const u8) }) == b't'
                    && ascii_lower(unsafe { *((data + pos + 9) as *const u8) }) == b'i'
                    && ascii_lower(unsafe { *((data + pos + 10) as *const u8) }) == b'o'
                    && ascii_lower(unsafe { *((data + pos + 11) as *const u8) }) == b'n'
                    && unsafe { *((data + pos + 12) as *const u8) } == b':';
                if mc {
                    let mut cstart = pos + 13;
                    for _ in 0..4 {
                        if let Some(ch) = read_byte(data, data_end, cstart) {
                            if ch == b' ' || ch == b'\t' {
                                cstart += 1;
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    if data + cstart + 5 <= data_end {
                        let is_close = ascii_lower(unsafe { *((data + cstart) as *const u8) }) == b'c'
                            && ascii_lower(unsafe { *((data + cstart + 1) as *const u8) }) == b'l'
                            && ascii_lower(unsafe { *((data + cstart + 2) as *const u8) }) == b'o'
                            && ascii_lower(unsafe { *((data + cstart + 3) as *const u8) }) == b's'
                            && ascii_lower(unsafe { *((data + cstart + 4) as *const u8) }) == b'e';
                        if is_close {
                            saw_conn_close = true;
                        }
                    }
                }
            }
        }
    }

    if !found_ua || !found_hdr_end || ua_val_len == 0 || ua_val_len > MAX_UA_REWRITE {
        if let Some(stats) = STATS.get_ptr_mut(0) {
            unsafe { (*stats).fallback_to_nfq += 1 };
        }
        return Ok(TC_ACT_OK);
    }

    let Some(scratch_ptr) = SCRATCH_BUF.get_ptr_mut(0) else {
        return Ok(TC_ACT_OK);
    };
    let Some(tpl_ptr) = UA_TEMPLATE.get_ptr(0) else {
        return Ok(TC_ACT_OK);
    };
    let scratch = unsafe { &mut *scratch_ptr };
    let tpl = unsafe { &*tpl_ptr };

    let csum_off = (tcp_off + 16) as u32;
    let mut k = 0usize;
    while k < MAX_UA_REWRITE {
        if k >= ua_val_len {
            break;
        }
        let Some(old_b) = read_byte(data, data_end, ua_val_off + k) else {
            return Ok(TC_ACT_OK);
        };
        scratch[k] = old_b;
        k += 1;
    }

    let store_len = (ua_val_len as u32) & 0x7f;
    if store_len == 0 || store_len as usize != ua_val_len {
        return Ok(TC_ACT_OK);
    }

    // Incremental 16-bit checksum diff using bpf_csum_diff.
    let mut diff_acc: i64 = 0;
    let rel_base = ua_val_off - tcp_off;
    let mut idx = 0usize;
    while idx < MAX_UA_REWRITE {
        if idx >= ua_val_len {
            break;
        }
        let old_b = scratch[idx] as u32;
        let new_b = tpl.buf[idx] as u32;
        if old_b != new_b {
            let old_w: u32 = if ((rel_base + idx) & 1) == 0 {
                old_b << 8
            } else {
                old_b
            };
            let new_w: u32 = if ((rel_base + idx) & 1) == 0 {
                new_b << 8
            } else {
                new_b
            };
            let from_be = (old_w as u16).to_be() as u32;
            let to_be = (new_w as u16).to_be() as u32;
            let d = unsafe {
                bpf_csum_diff(
                    &from_be as *const u32 as *mut u32,
                    4,
                    &to_be as *const u32 as *mut u32,
                    4,
                    diff_acc as u32,
                )
            };
            if d < 0 {
                return Ok(TC_ACT_OK);
            }
            diff_acc = d;
        }
        idx += 1;
    }

    let ret = unsafe {
        bpf_skb_store_bytes(
            ctx.skb.skb,
            ua_val_off as u32,
            tpl.buf.as_ptr() as *const _,
            store_len,
            0,
        )
    };
    if ret < 0 {
        return Ok(TC_ACT_OK);
    }

    if diff_acc != 0 {
        let _ = unsafe {
            bpf_l4_csum_replace(ctx.skb.skb, csum_off, 0, diff_acc as u64, 0)
        };
    }

    // Mark skb so nftables postrouting_mangle sets ct mark (44 or 45) and bypasses NFQUEUE.
    let mark = if saw_conn_close || is_http_1_0 {
        EBPF_SKB_MARK_HTTP_CLOSE
    } else {
        EBPF_SKB_MARK_HTTP_KEEPALIVE
    };
    unsafe {
        (*ctx.skb.skb).mark = mark;
    }

    if let Some(stats) = STATS.get_ptr_mut(0) {
        unsafe { (*stats).ua_rewritten += 1 };
    }

    Ok(TC_ACT_OK)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
