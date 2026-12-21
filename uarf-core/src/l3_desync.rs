use std::cell::Cell;
use std::io;
use std::os::fd::RawFd;
use uarf_common::{
    sanitize_preserve_mark_mask, PacketConfig, DESYNC_INJECT_SO_MARK, MIN_REWRITE_TTL,
    UARF_RESERVED_MARK_MASK,
};

use crate::checksum::{
    compute_ipv4_header_checksum, compute_tcp_checksum_ipv4, compute_tcp_checksum_ipv6,
    update_ipv4_checksum_u16, update_tcp_checksum_incremental,
};
use crate::packet::{IpPacketInfo, IPPROTO_TCP};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct L3MutationFlags {
    pub modified: bool,
    pub ttl_rewritten: bool,
    pub ipid_zeroed: bool,
    pub tcp_ts_cleared: bool,
    pub tcp_win_rewritten: bool,
}

pub fn apply_l3_l4_mutations(
    pkt: &mut [u8],
    ip: IpPacketInfo,
    pcfg: &PacketConfig,
) -> L3MutationFlags {
    let mut res = L3MutationFlags::default();
    if ip.is_ipv6 {
        if pkt.len() < 40 {
            return res;
        }
        if pcfg.clear_ecn != 0 && (pkt[1] & 0x30) != 0 {
            pkt[1] &= !0x30;
            res.modified = true;
        }
        if pcfg.ttl > 0 {
            let cur_hop = pkt[7];
            if cur_hop >= MIN_REWRITE_TTL && cur_hop != pcfg.ttl {
                pkt[7] = pcfg.ttl;
                res.modified = true;
                res.ttl_rewritten = true;
            }
        }
    } else {
        let ihl = ip.ip_hdr_len;
        if ihl < 20 || pkt.len() < ihl {
            return res;
        }
        if pcfg.ipid_zero != 0
            && !ip.is_fragmented
            && (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x7fff) == 0x4000
        {
            let old_id = u16::from_be_bytes([pkt[4], pkt[5]]);
            if old_id != 0 {
                pkt[4] = 0;
                pkt[5] = 0;
                update_ipv4_checksum_u16(&mut pkt[..ihl], old_id, 0);
                res.modified = true;
                res.ipid_zeroed = true;
            }
        }
        if pcfg.clear_ecn != 0 && (pkt[1] & 0x03) != 0 {
            let old_word = u16::from_be_bytes([pkt[0], pkt[1]]);
            pkt[1] &= !0x03;
            let new_word = u16::from_be_bytes([pkt[0], pkt[1]]);
            update_ipv4_checksum_u16(&mut pkt[..ihl], old_word, new_word);
            res.modified = true;
        }
        if pcfg.ttl > 0 {
            let cur_ttl = pkt[8];
            if cur_ttl >= MIN_REWRITE_TTL && cur_ttl != pcfg.ttl {
                let old_word = u16::from_be_bytes([pkt[8], pkt[9]]);
                pkt[8] = pcfg.ttl;
                let new_word = u16::from_be_bytes([pkt[8], pkt[9]]);
                update_ipv4_checksum_u16(&mut pkt[..ihl], old_word, new_word);
                res.modified = true;
                res.ttl_rewritten = true;
            }
        }
    }

    let tcp_offset = ip.l4_offset;
    if ip.proto != IPPROTO_TCP || ip.ip_end < tcp_offset + 20 || pkt.len() < tcp_offset + 20 {
        return res;
    }
    if ip.frag_off != 0 {
        return res;
    }
    let tcp_flags = pkt[tcp_offset + 13];
    // SYN && !ACK
    if (tcp_flags & 0x12) != 0x02 {
        return res;
    }

    if pcfg.clear_ecn != 0 && (tcp_flags & 0xc0) != 0 {
        let old_word = [pkt[tcp_offset + 12], pkt[tcp_offset + 13]];
        let new_word = [pkt[tcp_offset + 12], tcp_flags & !0xc0];
        pkt[tcp_offset + 13] = new_word[1];
        update_tcp_checksum_incremental(pkt, tcp_offset, 12, &old_word, &new_word);
        res.modified = true;
    }

    if pcfg.tcp_init_window > 0 {
        let old_win = [pkt[tcp_offset + 14], pkt[tcp_offset + 15]];
        let new_win = pcfg.tcp_init_window.to_be_bytes();
        if old_win != new_win {
            pkt[tcp_offset + 14..tcp_offset + 16].copy_from_slice(&new_win);
            update_tcp_checksum_incremental(pkt, tcp_offset, 14, &old_win, &new_win);
            res.modified = true;
            res.tcp_win_rewritten = true;
        }
    }

    if pcfg.tcp_ts_clear != 0 {
        let data_offset = ((pkt[tcp_offset + 12] >> 4) as usize) * 4;
        if data_offset >= 30 && pkt.len() >= tcp_offset + data_offset {
            let mut opt_i = 20usize;
            while opt_i < data_offset {
                let kind = pkt[tcp_offset + opt_i];
                if kind == 0 {
                    break;
                }
                if kind == 1 {
                    opt_i += 1;
                    continue;
                }
                if opt_i + 1 >= data_offset {
                    break;
                }
                let len = pkt[tcp_offset + opt_i + 1] as usize;
                if len < 2 || opt_i + len > data_offset {
                    break;
                }
                if kind == 8 && len == 10 {
                    let mut old_ts = [0u8; 10];
                    old_ts.copy_from_slice(&pkt[tcp_offset + opt_i..tcp_offset + opt_i + 10]);
                    let new_ts = [1u8; 10];
                    pkt[tcp_offset + opt_i..tcp_offset + opt_i + 10].copy_from_slice(&new_ts);
                    update_tcp_checksum_incremental(pkt, tcp_offset, opt_i, &old_ts, &new_ts);
                    res.modified = true;
                    res.tcp_ts_cleared = true;
                    break;
                }
                opt_i += len;
            }
        }
    }

    res
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReorderSecondHalf {
    pub pkt_len: usize,
    pub split_point: usize,
    pub second_seq: u32,
    pub is_ipv6: bool,
    pub dst_ip: [u8; 16],
}

fn finalize_reordered_packet(
    pkt: &mut [u8],
    tcp_offset: usize,
    new_pkt_len: usize,
) -> Option<(bool, [u8; 16])> {
    if pkt.len() < new_pkt_len || new_pkt_len < tcp_offset + 20 {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if tcp_offset < 20
                || ((pkt[0] & 0x0f) as usize) * 4 != tcp_offset
                || new_pkt_len > u16::MAX as usize
            {
                return None;
            }
            pkt[2..4].copy_from_slice(&(new_pkt_len as u16).to_be_bytes());
            let ip_csum = compute_ipv4_header_checksum(&pkt[..tcp_offset]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
            let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
            let tcp_csum = compute_tcp_checksum_ipv4(src, dst, &pkt[tcp_offset..new_pkt_len]);
            pkt[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            let mut dst16 = [0u8; 16];
            dst16[..4].copy_from_slice(&dst);
            Some((false, dst16))
        }
        6 => {
            if tcp_offset < 40 || new_pkt_len - 40 > u16::MAX as usize {
                return None;
            }
            let v6_payload_len = (new_pkt_len - 40) as u16;
            pkt[4..6].copy_from_slice(&v6_payload_len.to_be_bytes());
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            dst.copy_from_slice(&pkt[24..40]);
            let tcp_csum = compute_tcp_checksum_ipv6(&src, &dst, &pkt[tcp_offset..new_pkt_len]);
            pkt[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            Some((true, dst))
        }
        _ => None,
    }
}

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

pub fn build_desync_reorder_second_half(
    pkt: &[u8],
    ip: IpPacketInfo,
    tcp_offset: usize,
    payload_offset: usize,
    payload_len: usize,
    split_point: usize,
    out_buf: &mut Vec<u8>,
) -> Option<ReorderSecondHalf> {
    if ip.is_fragmented
        || ip.frag_off != 0
        || split_point == 0
        || split_point >= payload_len
        || payload_offset < tcp_offset + 20
        || pkt.len() < payload_offset + payload_len
    {
        return None;
    }
    if (pkt[tcp_offset + 13] & 0x07) != 0 {
        return None; // Do not split FIN, SYN, or RST packets
    }

    let second_len = payload_len - split_point;
    let second_pkt_len = payload_offset + second_len;
    let old_seq = u32::from_be_bytes([
        pkt[tcp_offset + 4],
        pkt[tcp_offset + 5],
        pkt[tcp_offset + 6],
        pkt[tcp_offset + 7],
    ]);
    let second_seq = old_seq.wrapping_add(split_point as u32);

    out_buf.clear();
    out_buf.extend_from_slice(&pkt[..payload_offset]);
    out_buf.extend_from_slice(&pkt[payload_offset + split_point..payload_offset + payload_len]);
    out_buf[tcp_offset + 4..tcp_offset + 8].copy_from_slice(&second_seq.to_be_bytes());

    let (is_ipv6, dst_ip) =
        finalize_reordered_packet(&mut out_buf[..second_pkt_len], tcp_offset, second_pkt_len)?;

    Some(ReorderSecondHalf {
        pkt_len: second_pkt_len,
        split_point,
        second_seq,
        is_ipv6,
        dst_ip,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReorderFirstHalf {
    pub pkt_len: usize,
    pub is_ipv6: bool,
    pub dst_ip: [u8; 16],
}

pub fn build_desync_reorder_first_half(
    pkt: &[u8],
    ip: IpPacketInfo,
    tcp_offset: usize,
    payload_offset: usize,
    payload_len: usize,
    split_point: usize,
    out_buf: &mut Vec<u8>,
) -> Option<ReorderFirstHalf> {
    if ip.is_fragmented
        || ip.frag_off != 0
        || split_point == 0
        || split_point >= payload_len
        || payload_offset < tcp_offset + 20
        || pkt.len() < payload_offset + payload_len
    {
        return None;
    }
    if (pkt[tcp_offset + 13] & 0x07) != 0 {
        return None; // Do not split FIN, SYN, or RST packets
    }

    let first_pkt_len = payload_offset + split_point;
    out_buf.clear();
    out_buf.extend_from_slice(&pkt[..first_pkt_len]);

    let (is_ipv6, dst_ip) =
        finalize_reordered_packet(&mut out_buf[..first_pkt_len], tcp_offset, first_pkt_len)?;

    Some(ReorderFirstHalf {
        pkt_len: first_pkt_len,
        is_ipv6,
        dst_ip,
    })
}

#[allow(dead_code)]
pub fn truncate_desync_reorder_first_half(
    pkt: &mut [u8],
    ip: IpPacketInfo,
    tcp_offset: usize,
    payload_offset: usize,
    payload_len: usize,
    split_point: usize,
) -> Option<usize> {
    if ip.is_fragmented
        || ip.frag_off != 0
        || split_point == 0
        || split_point >= payload_len
        || payload_offset < tcp_offset + 20
        || pkt.len() < payload_offset + payload_len
    {
        return None;
    }
    if (pkt[tcp_offset + 13] & 0x07) != 0 {
        return None; // Do not split FIN, SYN, or RST packets
    }

    let first_pkt_len = payload_offset + split_point;
    finalize_reordered_packet(pkt, tcp_offset, first_pkt_len)?;
    Some(first_pkt_len)
}

fn is_intranet_ipv4(dst: &[u8; 4]) -> bool {
    let b0 = dst[0];
    let b1 = dst[1];
    b0 == 10
        || b0 == 127
        || b0 == 0
        || b0 >= 224
        || (b0 == 172 && (16..=31).contains(&b1))
        || (b0 == 192 && b1 == 168)
        || (b0 == 100 && (64..=127).contains(&b1))
        || (b0 == 169 && b1 == 254)
        || (b0 == 198 && (b1 == 18 || b1 == 19))
}

pub fn is_intranet_dst(is_ipv6: bool, dst: &[u8; 16]) -> bool {
    if is_ipv6 {
        let is_loopback = dst[..15].iter().all(|&b| b == 0) && dst[15] == 1;
        let is_unspecified = dst.iter().all(|&b| b == 0);
        let is_v4_mapped =
            dst[..10].iter().all(|&b| b == 0) && dst[10] == 0xff && dst[11] == 0xff;
        let mapped_v4 = [dst[12], dst[13], dst[14], dst[15]];
        is_loopback
            || is_unspecified
            || (dst[0] & 0xfe) == 0xfc
            || (dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80)
            || (dst[0] == 0xfe && (dst[1] & 0xc0) == 0xc0)
            || dst[0] == 0xff
            || (is_v4_mapped && is_intranet_ipv4(&mapped_v4))
    } else {
        is_intranet_ipv4(&[dst[0], dst[1], dst[2], dst[3]])
    }
}

fn write_fake_tcp_segment(synack_tcp: &[u8], out_tcp: &mut [u8], fake_payload: &[u8]) {
    out_tcp[0..2].copy_from_slice(&synack_tcp[2..4]);
    out_tcp[2..4].copy_from_slice(&synack_tcp[0..2]);
    let sa_seq = u32::from_be_bytes([synack_tcp[4], synack_tcp[5], synack_tcp[6], synack_tcp[7]]);
    out_tcp[4..8].copy_from_slice(&synack_tcp[8..12]);
    out_tcp[8..12].copy_from_slice(&sa_seq.wrapping_add(1).to_be_bytes());
    out_tcp[12] = 0x50;
    out_tcp[13] = 0x18; // PSH+ACK
    out_tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    out_tcp[20..20 + fake_payload.len()].copy_from_slice(fake_payload);
}

fn is_unspecified_or_loopback_v4(ip: &[u8; 4]) -> bool {
    ip[0] == 0 || ip[0] == 127
}

fn is_unspecified_or_loopback_v6(ip: &[u8; 16]) -> bool {
    ip.iter().all(|&b| b == 0) || (ip[..15].iter().all(|&b| b == 0) && ip[15] == 1)
}

// Avoid both representations of one's-complement zero and the correct checksum.
// The two exceptional XOR inputs (0x5555/0xaaaa) use a second nonzero mask.
fn invalid_tcp_checksum(correct: u16) -> u16 {
    let candidate = correct ^ 0x5555;
    if candidate == 0 || candidate == 0xffff {
        correct ^ 0x5554
    } else {
        candidate
    }
}

pub fn build_desync_inject_packet(
    synack_pkt: &[u8],
    ip: IpPacketInfo,
    inject_ttl: u8,
    out_buf: &mut [u8; 128],
) -> Option<(usize, bool, [u8; 16])> {
    const FAKE_PAYLOAD: &[u8; 16] = b"GET / HTTP/1.1\r\n";
    if ip.is_fragmented
        || ip.frag_off != 0
        || ip.proto != IPPROTO_TCP
        || ip.ip_end < ip.l4_offset + 20
        || synack_pkt.len() < ip.l4_offset + 20
    {
        return None;
    }
    let synack_tcp = &synack_pkt[ip.l4_offset..ip.l4_offset + 20];
    if (synack_tcp[13] & 0x12) != 0x12 {
        return None;
    }
    let ttl = if inject_ttl == 0 {
        3
    } else {
        inject_ttl.min(8)
    };

    if ip.is_ipv6 {
        if synack_pkt.len() < 40 {
            return None;
        }
        let mut src16 = [0u8; 16];
        let mut dst16 = [0u8; 16];
        src16.copy_from_slice(&synack_pkt[24..40]);
        dst16.copy_from_slice(&synack_pkt[8..24]);
        if src16 == dst16
            || is_unspecified_or_loopback_v6(&src16)
            || is_unspecified_or_loopback_v6(&dst16)
        {
            return None;
        }

        let tot_len = 60 + FAKE_PAYLOAD.len();
        out_buf[..tot_len].fill(0);
        out_buf[0] = 0x60;
        out_buf[4..6].copy_from_slice(&((20 + FAKE_PAYLOAD.len()) as u16).to_be_bytes());
        out_buf[6] = IPPROTO_TCP;
        out_buf[7] = ttl;
        out_buf[8..24].copy_from_slice(&src16);
        out_buf[24..40].copy_from_slice(&dst16);
        write_fake_tcp_segment(synack_tcp, &mut out_buf[40..tot_len], FAKE_PAYLOAD);

        let tcp_csum = compute_tcp_checksum_ipv6(&src16, &dst16, &out_buf[40..tot_len]);
        let bad_csum = invalid_tcp_checksum(tcp_csum);
        out_buf[56..58].copy_from_slice(&bad_csum.to_be_bytes());
        Some((tot_len, true, dst16))
    } else {
        if synack_pkt.len() < 20 {
            return None;
        }
        let mut src4 = [0u8; 4];
        let mut dst4 = [0u8; 4];
        src4.copy_from_slice(&synack_pkt[16..20]);
        dst4.copy_from_slice(&synack_pkt[12..16]);
        if src4 == dst4
            || is_unspecified_or_loopback_v4(&src4)
            || is_unspecified_or_loopback_v4(&dst4)
        {
            return None;
        }

        let tot_len = 40 + FAKE_PAYLOAD.len();
        out_buf[..tot_len].fill(0);
        out_buf[0] = 0x45;
        out_buf[2..4].copy_from_slice(&(tot_len as u16).to_be_bytes());
        out_buf[8] = ttl;
        out_buf[9] = IPPROTO_TCP;
        out_buf[12..16].copy_from_slice(&src4);
        out_buf[16..20].copy_from_slice(&dst4);
        write_fake_tcp_segment(synack_tcp, &mut out_buf[20..tot_len], FAKE_PAYLOAD);

        let ip_csum = compute_ipv4_header_checksum(&out_buf[..20]);
        out_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        let tcp_csum = compute_tcp_checksum_ipv4(src4, dst4, &out_buf[20..tot_len]);
        let bad_csum = invalid_tcp_checksum(tcp_csum);
        out_buf[36..38].copy_from_slice(&bad_csum.to_be_bytes());

        let mut dst16 = [0u8; 16];
        dst16[..4].copy_from_slice(&dst4);
        Some((tot_len, false, dst16))
    }
}

pub struct RawInjector {
    fd4: Option<RawFd>,
    fd6: Option<RawFd>,
    mark4: Cell<u32>,
    mark6: Cell<u32>,
}

impl RawInjector {
    pub fn open() -> io::Result<Self> {
        let mut err4 = None;
        let mut err6 = None;
        let fd4 = match open_raw_socket(false) {
            Ok(fd) => Some(fd),
            Err(e) => {
                eprintln!("[uarf-core] warning: failed to open IPv4 raw injector socket: {e}");
                err4 = Some(e);
                None
            }
        };
        let fd6 = match open_raw_socket(true) {
            Ok(fd) => Some(fd),
            Err(e) => {
                eprintln!("[uarf-core] warning: failed to open IPv6 raw injector socket: {e}");
                err6 = Some(e);
                None
            }
        };
        if fd4.is_none() && fd6.is_none() {
            return Err(err4.or(err6).expect("both raw sockets failed"));
        }
        Ok(Self {
            fd4,
            fd6,
            mark4: Cell::new(DESYNC_INJECT_SO_MARK),
            mark6: Cell::new(DESYNC_INJECT_SO_MARK),
        })
    }

    pub fn supports(&self, is_ipv6: bool) -> bool {
        if is_ipv6 {
            self.fd6.is_some()
        } else {
            self.fd4.is_some()
        }
    }

    #[allow(dead_code)]
    pub fn send_packet(&self, pkt: &[u8], is_ipv6: bool, dst_ip: [u8; 16]) -> io::Result<()> {
        self.send_packet_marked(pkt, is_ipv6, dst_ip, 0)
    }

    pub fn send_packet_marked(
        &self,
        pkt: &[u8],
        is_ipv6: bool,
        dst_ip: [u8; 16],
        preserved_mark: u32,
    ) -> io::Result<()> {
        self.send_packet_with_base_mark(pkt, is_ipv6, dst_ip, DESYNC_INJECT_SO_MARK, preserved_mark)
    }

    pub fn send_packet_with_base_mark(
        &self,
        pkt: &[u8],
        is_ipv6: bool,
        dst_ip: [u8; 16],
        base_mark: u32,
        preserved_mark: u32,
    ) -> io::Result<()> {
        let target_mark =
            (base_mark & UARF_RESERVED_MARK_MASK) | sanitize_preserve_mark_mask(preserved_mark);
        if is_ipv6 {
            let Some(fd) = self.fd6 else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "IPv6 raw injector socket unavailable",
                ));
            };
            if self.mark6.get() != target_mark {
                set_socket_mark(fd, target_mark)?;
                self.mark6.set(target_mark);
            }
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_addr.s6_addr = dst_ip;
            let n = unsafe {
                libc::sendto(
                    fd,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else if (n as usize) != pkt.len() {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short raw packet write",
                ))
            } else {
                Ok(())
            }
        } else {
            let Some(fd) = self.fd4 else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "IPv4 raw injector socket unavailable",
                ));
            };
            if self.mark4.get() != target_mark {
                set_socket_mark(fd, target_mark)?;
                self.mark4.set(target_mark);
            }
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_addr.s_addr = u32::from_ne_bytes([dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3]]);
            let n = unsafe {
                libc::sendto(
                    fd,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else if (n as usize) != pkt.len() {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short raw packet write",
                ))
            } else {
                Ok(())
            }
        }
    }
}

impl Drop for RawInjector {
    fn drop(&mut self) {
        if let Some(fd) = self.fd4 {
            unsafe { libc::close(fd) };
        }
        if let Some(fd) = self.fd6 {
            unsafe { libc::close(fd) };
        }
    }
}

fn set_socket_mark(fd: RawFd, mark: u32) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open_raw_socket(is_ipv6: bool) -> io::Result<RawFd> {
    let domain = if is_ipv6 {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_RAW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: libc::c_int = 1;
    let hdrincl_rc = unsafe {
        libc::setsockopt(
            fd,
            if is_ipv6 {
                libc::IPPROTO_IPV6
            } else {
                libc::IPPROTO_IP
            },
            if is_ipv6 {
                libc::IPV6_HDRINCL
            } else {
                libc::IP_HDRINCL
            },
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if hdrincl_rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    if let Err(err) = set_socket_mark(fd, DESYNC_INJECT_SO_MARK) {
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse_ip_packet, parse_tcp_from_ip, udp_dst_port, IPPROTO_UDP};

    const SERVER4: [u8; 4] = [93, 184, 216, 34];
    const CLIENT4: [u8; 4] = [192, 168, 1, 10];
    const SERVER6: [u8; 16] = [
        0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
    ];
    const CLIENT6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    fn tcp_segment(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0, "TCP options must be 32-bit aligned");
        let header_len = 20 + options.len();
        let mut tcp = vec![0u8; header_len + payload.len()];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = ((header_len / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&window.to_be_bytes());
        tcp[20..20 + options.len()].copy_from_slice(options);
        tcp[header_len..].copy_from_slice(payload);
        tcp
    }

    fn ipv4_packet(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        frag_field: u16,
        id: u16,
        ttl: u8,
        l4: &[u8],
    ) -> Vec<u8> {
        let total_len = 20 + l4.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&id.to_be_bytes());
        pkt[6..8].copy_from_slice(&frag_field.to_be_bytes());
        pkt[8] = ttl;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..].copy_from_slice(l4);
        let csum = compute_ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    fn ipv6_packet(
        src: [u8; 16],
        dst: [u8; 16],
        next_header: u8,
        hop_limit: u8,
        l4: &[u8],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + l4.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
        pkt[6] = next_header;
        pkt[7] = hop_limit;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40..].copy_from_slice(l4);
        pkt
    }

    fn ipv6_fragment_packet(
        src: [u8; 16],
        dst: [u8; 16],
        frag_field: u16,
        next_header: u8,
        l4: &[u8],
    ) -> Vec<u8> {
        let mut fragment = vec![0u8; 8 + l4.len()];
        fragment[0] = next_header;
        fragment[2..4].copy_from_slice(&frag_field.to_be_bytes());
        fragment[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        fragment[8..].copy_from_slice(l4);
        ipv6_packet(src, dst, 44, 64, &fragment)
    }

    fn set_tcp4_checksum(pkt: &mut [u8], tcp_offset: usize, src: [u8; 4], dst: [u8; 4]) {
        let csum = compute_tcp_checksum_ipv4(src, dst, &pkt[tcp_offset..]);
        pkt[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&csum.to_be_bytes());
    }

    fn set_tcp6_checksum(pkt: &mut [u8], tcp_offset: usize, src: [u8; 16], dst: [u8; 16]) {
        let csum = compute_tcp_checksum_ipv6(&src, &dst, &pkt[tcp_offset..]);
        pkt[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&csum.to_be_bytes());
    }

    fn synack_v4(src: [u8; 4], dst: [u8; 4], frag_field: u16) -> Vec<u8> {
        let tcp = tcp_segment(80, 50000, 2000, 1001, 0x12, 64240, &[], &[]);
        let mut pkt = ipv4_packet(src, dst, 6, frag_field, 0x1234, 55, &tcp);
        set_tcp4_checksum(&mut pkt, 20, src, dst);
        pkt
    }

    fn synack_v6(src: [u8; 16], dst: [u8; 16], frag_field: Option<u16>) -> Vec<u8> {
        let tcp = tcp_segment(443, 50000, 3000, 4001, 0x12, 64240, &[], &[]);
        let mut pkt = match frag_field {
            Some(ff) => ipv6_fragment_packet(src, dst, ff, 6, &tcp),
            None => ipv6_packet(src, dst, 6, 55, &tcp),
        };
        let tcp_offset = if frag_field.is_some() { 48 } else { 40 };
        set_tcp6_checksum(&mut pkt, tcp_offset, src, dst);
        pkt
    }

    #[test]
    fn l3_mutations_rewrite_ttl_ipid_window_and_clear_ts() {
        let mut pkt = [0u8; 20 + 32];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(52u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[6] = 0x40; // DF=1, MF=0, fragment offset=0 (RFC 6864 §4)
        pkt[8] = 128;
        pkt[9] = 6;
        let src = [192, 168, 1, 10];
        let dst = [93, 184, 216, 34];
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
        pkt[32] = 0x80;
        pkt[33] = 0x02;
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        pkt[40] = 1;
        pkt[41] = 1;
        pkt[42] = 8;
        pkt[43] = 10;
        pkt[44..52].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0]);
        let init_ip_csum = compute_ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&init_ip_csum.to_be_bytes());
        let init_tcp_csum = compute_tcp_checksum_ipv4(src, dst, &pkt[20..]);
        pkt[36..38].copy_from_slice(&init_tcp_csum.to_be_bytes());

        let pcfg = PacketConfig {
            ttl: 64,
            ipid_zero: 1,
            tcp_ts_clear: 1,
            tcp_init_window: 65535,
            ..Default::default()
        };
        let ip = parse_ip_packet(&pkt).unwrap();
        let res = apply_l3_l4_mutations(&mut pkt, ip, &pcfg);
        assert!(res.modified);
        assert!(res.ttl_rewritten);
        assert!(res.ipid_zeroed);
        assert!(res.tcp_win_rewritten);
        assert!(res.tcp_ts_cleared);
        assert_eq!(pkt[8], 64);
        assert_eq!(&pkt[4..6], &[0, 0]);
        assert_eq!(&pkt[34..36], &65535u16.to_be_bytes());
        assert_eq!(&pkt[42..52], &[1u8; 10]);
        assert_eq!(
            u16::from_be_bytes([pkt[10], pkt[11]]),
            compute_ipv4_header_checksum(&pkt[..20])
        );
        assert_eq!(
            u16::from_be_bytes([pkt[36], pkt[37]]),
            compute_tcp_checksum_ipv4(src, dst, &pkt[20..])
        );
    }

    #[test]
    fn desync_reorder_splits_payload_and_advances_seq() {
        let payload = b"GET /index.html HTTP/1.1\r\n";
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        let src = [192, 168, 1, 10];
        let dst = [93, 184, 216, 34];
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x18;
        pkt[40..].copy_from_slice(payload);
        let init_ip = compute_ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&init_ip.to_be_bytes());
        let init_tcp = compute_tcp_checksum_ipv4(src, dst, &pkt[20..]);
        pkt[36..38].copy_from_slice(&init_tcp.to_be_bytes());

        let ip = parse_ip_packet(&pkt).unwrap();
        let split = choose_desync_split_point(payload.len(), 0).unwrap();
        assert_eq!(split, payload.len() / 2);

        let mut second_buf = Vec::new();
        let second = build_desync_reorder_second_half(
            &pkt,
            ip,
            20,
            40,
            payload.len(),
            split,
            &mut second_buf,
        )
        .unwrap();
        assert!(!second.is_ipv6);
        assert_eq!(&second.dst_ip[..4], &dst);
        assert_eq!(second.pkt_len, 40 + (payload.len() - split));
        assert_eq!(second.second_seq, 1000 + split as u32);
        assert_eq!(
            u32::from_be_bytes([
                second_buf[24],
                second_buf[25],
                second_buf[26],
                second_buf[27]
            ]),
            second.second_seq
        );
        assert_eq!(&second_buf[40..second.pkt_len], &payload[split..]);
        assert_eq!(
            u16::from_be_bytes([second_buf[10], second_buf[11]]),
            compute_ipv4_header_checksum(&second_buf[..20])
        );
        assert_eq!(
            u16::from_be_bytes([second_buf[36], second_buf[37]]),
            compute_tcp_checksum_ipv4(src, dst, &second_buf[20..second.pkt_len])
        );

        let first_len =
            truncate_desync_reorder_first_half(&mut pkt, ip, 20, 40, payload.len(), split).unwrap();
        assert_eq!(first_len, 40 + split);
        assert_eq!(
            u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]),
            1000
        );
        assert_eq!(&pkt[40..first_len], &payload[..split]);
        assert_eq!(
            u16::from_be_bytes([pkt[10], pkt[11]]),
            compute_ipv4_header_checksum(&pkt[..20])
        );
        assert_eq!(
            u16::from_be_bytes([pkt[36], pkt[37]]),
            compute_tcp_checksum_ipv4(src, dst, &pkt[20..first_len])
        );
        let mut reassembled = pkt[40..first_len].to_vec();
        reassembled.extend_from_slice(&second_buf[40..second.pkt_len]);
        assert_eq!(reassembled.as_slice(), payload);
    }

    #[test]
    fn desync_inject_builds_low_ttl_fake_ack_from_synack() {
        let mut synack = [0u8; 40];
        synack[0] = 0x45;
        synack[2..4].copy_from_slice(&40u16.to_be_bytes());
        synack[8] = 55;
        synack[9] = 6;
        let server_ip = [93, 184, 216, 34];
        let client_ip = [192, 168, 1, 10];
        synack[12..16].copy_from_slice(&server_ip);
        synack[16..20].copy_from_slice(&client_ip);
        synack[20..22].copy_from_slice(&80u16.to_be_bytes());
        synack[22..24].copy_from_slice(&50000u16.to_be_bytes());
        synack[24..28].copy_from_slice(&2000u32.to_be_bytes());
        synack[28..32].copy_from_slice(&1001u32.to_be_bytes());
        synack[32] = 0x50;
        synack[33] = 0x12;
        let sa_ip_csum = compute_ipv4_header_checksum(&synack[..20]);
        synack[10..12].copy_from_slice(&sa_ip_csum.to_be_bytes());
        let sa_tcp_csum = compute_tcp_checksum_ipv4(server_ip, client_ip, &synack[20..]);
        synack[36..38].copy_from_slice(&sa_tcp_csum.to_be_bytes());

        let mut out = [0u8; 128];
        let sa_ip = parse_ip_packet(&synack).unwrap();
        let (len, is_v6, dst) = build_desync_inject_packet(&synack, sa_ip, 3, &mut out).unwrap();
        assert!(!is_v6);
        assert_eq!(&dst[..4], &server_ip);
        assert_eq!(out[8], 3);
        assert_eq!(out[33], 0x18);
        assert_eq!(
            u32::from_be_bytes([out[24], out[25], out[26], out[27]]),
            1001
        );
        assert_eq!(
            u32::from_be_bytes([out[28], out[29], out[30], out[31]]),
            2001
        );
        assert!(len > 40);
        assert_eq!(
            u16::from_be_bytes([out[10], out[11]]),
            compute_ipv4_header_checksum(&out[..20])
        );
        let correct_tcp_csum = compute_tcp_checksum_ipv4(client_ip, server_ip, &out[20..len]);
        let fake_tcp_csum = u16::from_be_bytes([out[36], out[37]]);
        assert_ne!(fake_tcp_csum, correct_tcp_csum);
        assert_ne!(fake_tcp_csum, 0);

        // inject_ttl is clamped to at most 8.
        let (_, _, _) = build_desync_inject_packet(&synack, sa_ip, 9, &mut out).unwrap();
        assert_eq!(out[8], 8);
    }

    #[test]
    fn l3_mutations_ipv6_rewrites_hop_limit_window_and_clears_ts_with_valid_checksum() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        let mut pkt = [0u8; 40 + 32];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&32u16.to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 128;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40..42].copy_from_slice(&50000u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[52] = 0x80;
        pkt[53] = 0x02;
        pkt[54..56].copy_from_slice(&64240u16.to_be_bytes());
        pkt[60] = 1;
        pkt[61] = 1;
        pkt[62] = 8;
        pkt[63] = 10;
        pkt[64..72].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0]);
        let init_csum = compute_tcp_checksum_ipv6(&src, &dst, &pkt[40..]);
        pkt[56..58].copy_from_slice(&init_csum.to_be_bytes());

        let pcfg = PacketConfig {
            ttl: 64,
            ipid_zero: 1,
            tcp_ts_clear: 1,
            tcp_init_window: 65535,
            ..Default::default()
        };
        let ip = parse_ip_packet(&pkt).unwrap();
        let res = apply_l3_l4_mutations(&mut pkt, ip, &pcfg);
        assert!(res.modified);
        assert!(res.ttl_rewritten);
        assert!(!res.ipid_zeroed);
        assert!(res.tcp_win_rewritten);
        assert!(res.tcp_ts_cleared);
        assert_eq!(pkt[7], 64);
        assert_eq!(&pkt[54..56], &65535u16.to_be_bytes());
        assert_eq!(&pkt[62..72], &[1u8; 10]);
        assert_eq!(
            u16::from_be_bytes([pkt[56], pkt[57]]),
            compute_tcp_checksum_ipv6(&src, &dst, &pkt[40..])
        );
    }

    #[test]
    fn desync_reorder_ipv6_splits_payload_updates_lengths_and_checksums() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        let payload = b"GET /ipv6.html HTTP/1.1\r\n";
        let mut pkt = vec![0u8; 40 + 8 + 20 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((8 + 20 + payload.len()) as u16).to_be_bytes());
        pkt[6] = 60; // Destination Options extension header
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40] = 6; // next = TCP
        pkt[41] = 0; // 8 bytes
        let tcp_off = 48;
        let payload_off = 68;
        pkt[tcp_off + 4..tcp_off + 8].copy_from_slice(&2000u32.to_be_bytes());
        pkt[tcp_off + 12] = 0x50;
        pkt[tcp_off + 13] = 0x18;
        pkt[payload_off..].copy_from_slice(payload);
        let init_csum = compute_tcp_checksum_ipv6(&src, &dst, &pkt[tcp_off..]);
        pkt[tcp_off + 16..tcp_off + 18].copy_from_slice(&init_csum.to_be_bytes());

        let ip = parse_ip_packet(&pkt).unwrap();
        let split = choose_desync_split_point(payload.len(), 0).unwrap();

        let mut second_buf = Vec::new();
        let second = build_desync_reorder_second_half(
            &pkt,
            ip,
            tcp_off,
            payload_off,
            payload.len(),
            split,
            &mut second_buf,
        )
        .unwrap();
        assert!(second.is_ipv6);
        assert_eq!(second.dst_ip, dst);
        assert_eq!(second.pkt_len, payload_off + (payload.len() - split));
        assert_eq!(
            u16::from_be_bytes([second_buf[4], second_buf[5]]),
            (second.pkt_len - 40) as u16
        );
        assert_eq!(
            u16::from_be_bytes([second_buf[tcp_off + 16], second_buf[tcp_off + 17]]),
            compute_tcp_checksum_ipv6(&src, &dst, &second_buf[tcp_off..second.pkt_len])
        );

        let first_len = truncate_desync_reorder_first_half(
            &mut pkt,
            ip,
            tcp_off,
            payload_off,
            payload.len(),
            split,
        )
        .unwrap();
        assert_eq!(first_len, payload_off + split);
        assert_eq!(
            u16::from_be_bytes([pkt[4], pkt[5]]),
            (first_len - 40) as u16
        );
        assert_eq!(
            u16::from_be_bytes([pkt[tcp_off + 16], pkt[tcp_off + 17]]),
            compute_tcp_checksum_ipv6(&src, &dst, &pkt[tcp_off..first_len])
        );
        let mut reassembled = pkt[payload_off..first_len].to_vec();
        reassembled.extend_from_slice(&second_buf[payload_off..second.pkt_len]);
        assert_eq!(reassembled.as_slice(), payload);
    }

    #[test]
    fn desync_inject_ipv6_builds_low_ttl_fake_ack_with_badsum() {
        let server = [
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        let client = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut synack = [0u8; 60];
        synack[0] = 0x60;
        synack[4..6].copy_from_slice(&20u16.to_be_bytes());
        synack[6] = 6;
        synack[7] = 55;
        synack[8..24].copy_from_slice(&server);
        synack[24..40].copy_from_slice(&client);
        synack[40..42].copy_from_slice(&443u16.to_be_bytes());
        synack[42..44].copy_from_slice(&50000u16.to_be_bytes());
        synack[44..48].copy_from_slice(&3000u32.to_be_bytes());
        synack[48..52].copy_from_slice(&4001u32.to_be_bytes());
        synack[52] = 0x50;
        synack[53] = 0x12;

        let mut out = [0u8; 128];
        let sa_ip = parse_ip_packet(&synack).unwrap();
        let (len, is_v6, dst) = build_desync_inject_packet(&synack, sa_ip, 4, &mut out).unwrap();
        assert!(is_v6);
        assert_eq!(dst, server);
        assert_eq!(out[7], 4);
        assert_eq!(out[53], 0x18);
        assert_eq!(u16::from_be_bytes([out[4], out[5]]), (len - 40) as u16);
        assert_eq!(
            u32::from_be_bytes([out[44], out[45], out[46], out[47]]),
            4001
        );
        assert_eq!(
            u32::from_be_bytes([out[48], out[49], out[50], out[51]]),
            3001
        );
        let correct_tcp_csum = compute_tcp_checksum_ipv6(&client, &server, &out[40..len]);
        let fake_tcp_csum = u16::from_be_bytes([out[56], out[57]]);
        assert_ne!(fake_tcp_csum, correct_tcp_csum);
        assert_ne!(fake_tcp_csum, 0);

        // inject_ttl=0 defaults to 3
        let (_, _, _) = build_desync_inject_packet(&synack, sa_ip, 0, &mut out).unwrap();
        assert_eq!(out[7], 3);

        // inject_ttl is clamped to at most 8.
        let (_, _, _) = build_desync_inject_packet(&synack, sa_ip, 9, &mut out).unwrap();
        assert_eq!(out[7], 8);

        // IPv6 SYN-ACK with Destination Options extension header (l4_offset=48)
        let mut synack_ext = [0u8; 68];
        synack_ext[0] = 0x60;
        synack_ext[4..6].copy_from_slice(&28u16.to_be_bytes());
        synack_ext[6] = 60;
        synack_ext[7] = 55;
        synack_ext[8..24].copy_from_slice(&server);
        synack_ext[24..40].copy_from_slice(&client);
        synack_ext[40] = 6;
        synack_ext[41] = 0;
        synack_ext[48..68].copy_from_slice(&synack[40..60]);
        let ext_ip = parse_ip_packet(&synack_ext).unwrap();
        let (ext_len, ext_v6, _) =
            build_desync_inject_packet(&synack_ext, ext_ip, 5, &mut out).unwrap();
        assert!(ext_v6);
        assert_eq!(out[7], 5);
        let correct_ext_csum = compute_tcp_checksum_ipv6(&client, &server, &out[40..ext_len]);
        let fake_ext_csum = u16::from_be_bytes([out[56], out[57]]);
        assert_ne!(fake_ext_csum, correct_ext_csum);
        assert_ne!(fake_ext_csum, 0);
    }

    #[test]
    fn l3_mutations_guards_skip_low_ttl_non_syn_and_invalid_packets() {
        let pcfg = PacketConfig {
            ttl: 64,
            ipid_zero: 1,
            tcp_ts_clear: 1,
            tcp_init_window: 65535,
            ..Default::default()
        };

        // Empty / truncated / invalid version rejected by parse_ip_packet
        assert!(parse_ip_packet(&[]).is_none());
        assert!(parse_ip_packet(&[0x45; 10]).is_none());
        assert!(parse_ip_packet(&[0x55; 40]).is_none());

        // IPv4 low TTL (< MIN_REWRITE_TTL) + PSH+ACK (non-SYN)
        let mut v4_pkt = [0u8; 40];
        v4_pkt[0] = 0x45;
        v4_pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        v4_pkt[8] = 3; // < MIN_REWRITE_TTL
        v4_pkt[9] = 6;
        v4_pkt[32] = 0x50;
        v4_pkt[33] = 0x18; // PSH+ACK
        v4_pkt[34..36].copy_from_slice(&1234u16.to_be_bytes());
        let ip_v4 = parse_ip_packet(&v4_pkt).unwrap();
        let res_v4 = apply_l3_l4_mutations(&mut v4_pkt, ip_v4, &pcfg);
        assert!(!res_v4.modified);
        assert_eq!(v4_pkt[8], 3);
        assert_eq!(u16::from_be_bytes([v4_pkt[34], v4_pkt[35]]), 1234);

        // IPv6 low Hop Limit (< MIN_REWRITE_TTL) + SYN+ACK (not pure SYN)
        let mut v6_pkt = [0u8; 60];
        v6_pkt[0] = 0x60;
        v6_pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        v6_pkt[6] = 6;
        v6_pkt[7] = 3;
        v6_pkt[52] = 0x50;
        v6_pkt[53] = 0x12; // SYN+ACK
        v6_pkt[54..56].copy_from_slice(&1234u16.to_be_bytes());
        let ip_v6 = parse_ip_packet(&v6_pkt).unwrap();
        let res_v6 = apply_l3_l4_mutations(&mut v6_pkt, ip_v6, &pcfg);
        assert!(!res_v6.modified);
        assert_eq!(v6_pkt[7], 3);
        assert_eq!(u16::from_be_bytes([v6_pkt[54], v6_pkt[55]]), 1234);

        // UDP IPv4: TTL & IPID rewritten, valid IPv4 header checksum
        let mut udp_pkt = [0u8; 28];
        udp_pkt[0] = 0x45;
        udp_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        udp_pkt[4..6].copy_from_slice(&0x5678u16.to_be_bytes());
        udp_pkt[6] = 0x40; // DF=1, MF=0, fragment offset=0
        udp_pkt[8] = 128;
        udp_pkt[9] = 17; // UDP
        let init_ip = compute_ipv4_header_checksum(&udp_pkt[..20]);
        udp_pkt[10..12].copy_from_slice(&init_ip.to_be_bytes());
        let ip_udp = parse_ip_packet(&udp_pkt).unwrap();
        let res_udp = apply_l3_l4_mutations(&mut udp_pkt, ip_udp, &pcfg);
        assert!(res_udp.ttl_rewritten && res_udp.ipid_zeroed);
        assert!(!res_udp.tcp_win_rewritten && !res_udp.tcp_ts_cleared);
        assert_eq!(
            u16::from_be_bytes([udp_pkt[10], udp_pkt[11]]),
            compute_ipv4_header_checksum(&udp_pkt[..20])
        );

        // Fragmented IPv4 must never have its IPID zeroed (RFC 6864 §4).
        let mut frag_pkt = [0u8; 28];
        frag_pkt[0] = 0x45;
        frag_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        frag_pkt[4..6].copy_from_slice(&0x5678u16.to_be_bytes());
        frag_pkt[6] = 0x20; // MF=1, fragment offset=0
        frag_pkt[8] = 128;
        frag_pkt[9] = 17; // UDP
        let frag_ip = parse_ip_packet(&frag_pkt).unwrap();
        assert!(frag_ip.is_fragmented);
        let res_frag = apply_l3_l4_mutations(&mut frag_pkt, frag_ip, &pcfg);
        assert!(!res_frag.ipid_zeroed);
        assert_eq!(&frag_pkt[4..6], &0x5678u16.to_be_bytes());

        // DF=0 is not eligible for IPID zeroing either.
        let mut nodf_pkt = [0u8; 28];
        nodf_pkt[0] = 0x45;
        nodf_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        nodf_pkt[4..6].copy_from_slice(&0x5678u16.to_be_bytes());
        nodf_pkt[8] = 128;
        nodf_pkt[9] = 17; // UDP
        let nodf_ip = parse_ip_packet(&nodf_pkt).unwrap();
        let res_nodf = apply_l3_l4_mutations(&mut nodf_pkt, nodf_ip, &pcfg);
        assert!(!res_nodf.ipid_zeroed);
        assert_eq!(&nodf_pkt[4..6], &0x5678u16.to_be_bytes());
    }

    #[test]
    fn desync_reorder_and_inject_negative_guards() {
        let mut pkt = vec![0u8; 42];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[32] = 0x50;
        let ip = parse_ip_packet(&pkt).unwrap();
        let mut out_vec = Vec::new();

        // FIN, SYN, RST rejected
        for flags in [0x11u8, 0x02u8, 0x04u8] {
            pkt[33] = flags;
            assert!(
                build_desync_reorder_second_half(&pkt, ip, 20, 40, 2, 1, &mut out_vec).is_none()
            );
            assert!(truncate_desync_reorder_first_half(&mut pkt, ip, 20, 40, 2, 1).is_none());
        }
        // 0-byte and 1-byte payload rejected
        pkt[33] = 0x18;
        assert!(build_desync_reorder_second_half(&pkt, ip, 20, 40, 1, 0, &mut out_vec).is_none());
        assert!(truncate_desync_reorder_first_half(&mut pkt, ip, 20, 40, 1, 0).is_none());
        assert!(build_desync_reorder_second_half(&pkt, ip, 20, 40, 0, 0, &mut out_vec).is_none());

        // Split point must be inside the payload.
        assert!(build_desync_reorder_second_half(&pkt, ip, 20, 40, 2, 0, &mut out_vec).is_none());
        assert!(build_desync_reorder_second_half(&pkt, ip, 20, 40, 2, 2, &mut out_vec).is_none());
        assert!(truncate_desync_reorder_first_half(&mut pkt, ip, 20, 40, 2, 0).is_none());
        assert!(truncate_desync_reorder_first_half(&mut pkt, ip, 20, 40, 2, 2).is_none());

        // Fragmented packets are never split.
        let mut frag = pkt.clone();
        frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let frag_ip = parse_ip_packet(&frag).unwrap();
        assert!(frag_ip.is_fragmented);
        assert!(
            build_desync_reorder_second_half(&frag, frag_ip, 20, 40, 2, 1, &mut out_vec).is_none()
        );
        assert!(truncate_desync_reorder_first_half(&mut frag, frag_ip, 20, 40, 2, 1).is_none());

        // choose_desync_split_point bounds.
        assert_eq!(choose_desync_split_point(2, 0), Some(1));
        assert_eq!(choose_desync_split_point(20, 6), Some(10));
        assert_eq!(choose_desync_split_point(20, 12), Some(12));
        assert_eq!(choose_desync_split_point(1, 0), None);
        assert_eq!(choose_desync_split_point(2, 2), None);
        assert_eq!(choose_desync_split_point(0, 0), None);

        // Non-SYN-ACK and non-TCP rejected by build_desync_inject_packet
        let mut out = [0u8; 128];
        let mut v4 = [0u8; 40];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&40u16.to_be_bytes());
        v4[6] = 0x40;
        v4[8] = 55;
        v4[9] = 6;
        let server4 = [93, 184, 216, 34];
        let client4 = [192, 168, 1, 10];
        v4[12..16].copy_from_slice(&server4);
        v4[16..20].copy_from_slice(&client4);
        v4[20..22].copy_from_slice(&80u16.to_be_bytes());
        v4[22..24].copy_from_slice(&50000u16.to_be_bytes());
        v4[24..28].copy_from_slice(&2000u32.to_be_bytes());
        v4[28..32].copy_from_slice(&1001u32.to_be_bytes());
        v4[32] = 0x50;
        let v4_ip = parse_ip_packet(&v4).unwrap();
        for flags in [0x02u8, 0x10u8, 0x18u8, 0x04u8] {
            v4[33] = flags;
            assert!(build_desync_inject_packet(&v4, v4_ip, 3, &mut out).is_none());
        }
        v4[9] = 17;
        v4[33] = 0x12;
        let v4_udp_ip = parse_ip_packet(&v4).unwrap();
        assert!(build_desync_inject_packet(&v4, v4_udp_ip, 3, &mut out).is_none());

        // Valid IPv4 SYN-ACK passes the guards.
        v4[9] = 6;
        let v4_synack_ip = parse_ip_packet(&v4).unwrap();
        assert!(build_desync_inject_packet(&v4, v4_synack_ip, 3, &mut out).is_some());

        // Self-injection (src == dst) is rejected.
        let mut same4 = v4;
        same4[16..20].copy_from_slice(&server4);
        let same4_ip = parse_ip_packet(&same4).unwrap();
        assert!(build_desync_inject_packet(&same4, same4_ip, 3, &mut out).is_none());

        // Unspecified / loopback destinations are rejected.
        for bad_dst in [[0u8, 1, 2, 3], [127, 0, 0, 1]] {
            let mut bad4 = v4;
            bad4[12..16].copy_from_slice(&bad_dst);
            let bad4_ip = parse_ip_packet(&bad4).unwrap();
            assert!(build_desync_inject_packet(&bad4, bad4_ip, 3, &mut out).is_none());
        }

        // Fragmented SYN-ACKs are rejected (both first fragment and non-initial).
        for frag_field in [0x2000u16, 0x0008u16] {
            let mut frag4 = v4;
            frag4[6..8].copy_from_slice(&frag_field.to_be_bytes());
            let frag4_ip = parse_ip_packet(&frag4).unwrap();
            assert!(frag4_ip.is_fragmented);
            assert!(build_desync_inject_packet(&frag4, frag4_ip, 3, &mut out).is_none());
        }

        let mut v6 = [0u8; 60];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        v6[6] = 6;
        v6[52] = 0x50;
        v6[53] = 0x18; // PSH+ACK, not SYN+ACK
        let v6_ip = parse_ip_packet(&v6).unwrap();
        assert!(build_desync_inject_packet(&v6, v6_ip, 3, &mut out).is_none());

        // Valid IPv6 SYN-ACK template + address/fragment guards.
        let server6 = [
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        let client6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut sa6 = [0u8; 60];
        sa6[0] = 0x60;
        sa6[4..6].copy_from_slice(&20u16.to_be_bytes());
        sa6[6] = 6;
        sa6[7] = 55;
        sa6[8..24].copy_from_slice(&server6);
        sa6[24..40].copy_from_slice(&client6);
        sa6[40..42].copy_from_slice(&443u16.to_be_bytes());
        sa6[42..44].copy_from_slice(&50000u16.to_be_bytes());
        sa6[44..48].copy_from_slice(&3000u32.to_be_bytes());
        sa6[48..52].copy_from_slice(&4001u32.to_be_bytes());
        sa6[52] = 0x50;
        sa6[53] = 0x12;
        let sa6_ip = parse_ip_packet(&sa6).unwrap();
        assert!(build_desync_inject_packet(&sa6, sa6_ip, 3, &mut out).is_some());

        // Self-injection (src == dst) is rejected.
        let mut same6 = sa6;
        same6[24..40].copy_from_slice(&server6);
        let same6_ip = parse_ip_packet(&same6).unwrap();
        assert!(build_desync_inject_packet(&same6, same6_ip, 3, &mut out).is_none());

        // Unspecified / loopback destinations are rejected.
        let mut loopback6 = [0u8; 16];
        loopback6[15] = 1;
        for bad_dst in [[0u8; 16], loopback6] {
            let mut bad6 = sa6;
            bad6[8..24].copy_from_slice(&bad_dst);
            let bad6_ip = parse_ip_packet(&bad6).unwrap();
            assert!(build_desync_inject_packet(&bad6, bad6_ip, 3, &mut out).is_none());
        }

        // IPv6 first fragment with M=1 must be rejected even though L4 is present.
        let mut frag6 = [0u8; 68];
        frag6[..60].copy_from_slice(&sa6);
        frag6[4..6].copy_from_slice(&28u16.to_be_bytes());
        frag6[6] = 44;
        frag6[40] = 6; // next header = TCP
        frag6[42..44].copy_from_slice(&0x0001u16.to_be_bytes());
        frag6[48..68].copy_from_slice(&sa6[40..60]);
        let frag6_ip = parse_ip_packet(&frag6).unwrap();
        assert!(frag6_ip.is_fragmented);
        assert_eq!(frag6_ip.l4_offset, 48);
        assert!(build_desync_inject_packet(&frag6, frag6_ip, 3, &mut out).is_none());
    }

    #[test]
    fn raw_injector_returns_not_connected_when_socket_unavailable() {
        let inj = RawInjector {
            fd4: None,
            fd6: None,
            mark4: Cell::new(DESYNC_INJECT_SO_MARK),
            mark6: Cell::new(DESYNC_INJECT_SO_MARK),
        };
        assert!(!inj.supports(false));
        assert!(!inj.supports(true));
        let err4 = inj.send_packet(&[0u8; 40], false, [0u8; 16]).unwrap_err();
        assert_eq!(err4.kind(), io::ErrorKind::NotConnected);
        let err6 = inj
            .send_packet_marked(&[0u8; 60], true, [0u8; 16], 0x2000_0000)
            .unwrap_err();
        assert_eq!(err6.kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn is_intranet_dst_classifies_v4_and_v6() {
        let mut v4_priv = [0u8; 16];
        v4_priv[..4].copy_from_slice(&[192, 168, 1, 1]);
        assert!(is_intranet_dst(false, &v4_priv));
        let mut v4_pub = [0u8; 16];
        v4_pub[..4].copy_from_slice(&[93, 184, 216, 34]);
        assert!(!is_intranet_dst(false, &v4_pub));

        let mut v6_loop = [0u8; 16];
        v6_loop[15] = 1;
        assert!(is_intranet_dst(true, &v6_loop));
        let v6_pub = [0x26, 0x06, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert!(!is_intranet_dst(true, &v6_pub));
    }

    #[test]
    fn is_intranet_dst_classifies_v4_mapped_and_site_local_v6() {
        for v4 in [
            [192, 168, 1, 1],
            [10, 0, 0, 1],
            [127, 0, 0, 1],
        ] {
            let mut mapped = [0u8; 16];
            mapped[10] = 0xff;
            mapped[11] = 0xff;
            mapped[12..].copy_from_slice(&v4);
            assert!(
                is_intranet_dst(true, &mapped),
                "IPv4-mapped {v4:?} must be intranet"
            );
        }

        let mut mapped_pub = [0u8; 16];
        mapped_pub[10] = 0xff;
        mapped_pub[11] = 0xff;
        mapped_pub[12..].copy_from_slice(&[93, 184, 216, 34]);
        assert!(!is_intranet_dst(true, &mapped_pub));

        for (b1, expected) in [(0xc0, true), (0xff, true), (0x00, false)] {
            let mut site_local = [0u8; 16];
            site_local[0] = 0xfe;
            site_local[1] = b1;
            site_local[15] = 1;
            assert_eq!(
                is_intranet_dst(true, &site_local),
                expected,
                "fec0::/10 boundary byte 0x{b1:02x}"
            );
        }
    }

    #[test]
    fn desync_inject_rejects_self_unspecified_and_loopback_destination() {
        let mut out = [0u8; 128];

        let pkt = synack_v4(SERVER4, CLIENT4, 0x4000);
        let ip = parse_ip_packet(&pkt).unwrap();
        assert!(build_desync_inject_packet(&pkt, ip, 3, &mut out).is_some());

        let self4 = synack_v4(SERVER4, SERVER4, 0x4000);
        let self4_ip = parse_ip_packet(&self4).unwrap();
        assert!(build_desync_inject_packet(&self4, self4_ip, 3, &mut out).is_none());

        for bad_dst in [
            [0, 0, 0, 0],
            [0, 1, 2, 3],
            [0, 255, 255, 255],
            [127, 0, 0, 1],
            [127, 255, 255, 254],
        ] {
            let pkt = synack_v4(bad_dst, CLIENT4, 0x4000);
            let ip = parse_ip_packet(&pkt).unwrap();
            assert!(
                build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
                "IPv4 destination {bad_dst:?} must be rejected"
            );
        }

        let pkt6 = synack_v6(SERVER6, CLIENT6, None);
        let ip6 = parse_ip_packet(&pkt6).unwrap();
        assert!(build_desync_inject_packet(&pkt6, ip6, 3, &mut out).is_some());

        let self6 = synack_v6(SERVER6, SERVER6, None);
        let self6_ip = parse_ip_packet(&self6).unwrap();
        assert!(build_desync_inject_packet(&self6, self6_ip, 3, &mut out).is_none());

        let mut loopback6 = [0u8; 16];
        loopback6[15] = 1;
        for bad_dst in [[0u8; 16], loopback6] {
            let pkt = synack_v6(bad_dst, CLIENT6, None);
            let ip = parse_ip_packet(&pkt).unwrap();
            assert!(
                build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
                "IPv6 destination {bad_dst:?} must be rejected"
            );
        }
    }

    #[test]
    fn desync_inject_should_reject_unspecified_or_loopback_source() {
        let mut out = [0u8; 128];
        for bad_src in [
            [0, 0, 0, 0],
            [0, 1, 2, 3],
            [127, 0, 0, 1],
            [127, 255, 255, 254],
        ] {
            let pkt = synack_v4(SERVER4, bad_src, 0x4000);
            let ip = parse_ip_packet(&pkt).unwrap();
            assert!(
                build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
                "IPv4 source {bad_src:?} must be rejected"
            );
        }

        let mut loopback6 = [0u8; 16];
        loopback6[15] = 1;
        for bad_src in [[0u8; 16], loopback6] {
            let pkt = synack_v6(SERVER6, bad_src, None);
            let ip = parse_ip_packet(&pkt).unwrap();
            assert!(
                build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
                "IPv6 source {bad_src:?} must be rejected"
            );
        }
    }

    #[test]
    fn desync_inject_badsum_strict_and_ttl_boundaries() {
        let mut out = [0u8; 128];
        let synack4 = synack_v4(SERVER4, CLIENT4, 0x4000);
        let ip4 = parse_ip_packet(&synack4).unwrap();
        for (inject_ttl, expected) in [(0u8, 3u8), (1, 1), (8, 8), (9, 8), (255, 8)] {
            let (len, is_v6, dst) =
                build_desync_inject_packet(&synack4, ip4, inject_ttl, &mut out).unwrap();
            assert!(!is_v6);
            assert_eq!(&dst[..4], &SERVER4);
            assert_eq!(out[8], expected, "inject_ttl={inject_ttl}");
            assert_eq!(
                u16::from_be_bytes([out[10], out[11]]),
                compute_ipv4_header_checksum(&out[..20])
            );
            let correct = compute_tcp_checksum_ipv4(CLIENT4, SERVER4, &out[20..len]);
            let fake = u16::from_be_bytes([out[36], out[37]]);
            assert_ne!(fake, 0, "inject_ttl={inject_ttl}");
            assert_ne!(fake, 0xffff, "inject_ttl={inject_ttl}");
            assert_ne!(fake, correct, "inject_ttl={inject_ttl}");
            assert_eq!(&out[40..len], b"GET / HTTP/1.1\r\n");
        }

        let synack6 = synack_v6(SERVER6, CLIENT6, None);
        let ip6 = parse_ip_packet(&synack6).unwrap();
        for (inject_ttl, expected) in [(0u8, 3u8), (1, 1), (8, 8), (9, 8), (255, 8)] {
            let (len, is_v6, dst) =
                build_desync_inject_packet(&synack6, ip6, inject_ttl, &mut out).unwrap();
            assert!(is_v6);
            assert_eq!(dst, SERVER6);
            assert_eq!(out[7], expected, "inject_ttl={inject_ttl}");
            assert_eq!(u16::from_be_bytes([out[4], out[5]]), (len - 40) as u16);
            let correct = compute_tcp_checksum_ipv6(&CLIENT6, &SERVER6, &out[40..len]);
            let fake = u16::from_be_bytes([out[56], out[57]]);
            assert_ne!(fake, 0, "inject_ttl={inject_ttl}");
            assert_ne!(fake, 0xffff, "inject_ttl={inject_ttl}");
            assert_ne!(fake, correct, "inject_ttl={inject_ttl}");
            assert_eq!(&out[60..len], b"GET / HTTP/1.1\r\n");
        }
    }

    #[test]
    fn desync_invalid_checksum_exhaustive() {
        for correct in 0..=u16::MAX {
            let fake = invalid_tcp_checksum(correct);
            assert!(
                ![0, 0xffff, correct].contains(&fake),
                "correct={correct:#06x}"
            );
        }
    }

    #[test]
    fn desync_inject_badsum_never_uses_ones_complement_zero() {
        let mut out = [0u8; 128];

        let tcp4 = tcp_segment(80, 12260, 2000, 1001, 0x12, 64240, &[], &[]);
        let mut pkt4 = ipv4_packet(SERVER4, CLIENT4, 6, 0x4000, 0x1234, 55, &tcp4);
        set_tcp4_checksum(&mut pkt4, 20, SERVER4, CLIENT4);
        let ip4 = parse_ip_packet(&pkt4).unwrap();
        let (len, _, _) = build_desync_inject_packet(&pkt4, ip4, 3, &mut out).unwrap();
        let correct4 = compute_tcp_checksum_ipv4(CLIENT4, SERVER4, &out[20..len]);
        assert_eq!(correct4, 0xaaaa);
        let fake4 = u16::from_be_bytes([out[36], out[37]]);
        assert_ne!(
            fake4, 0xffff,
            "IPv4 badsum must not be the one's-complement zero 0xffff"
        );

        let tcp6 = tcp_segment(443, 39043, 3000, 4001, 0x12, 64240, &[], &[]);
        let mut pkt6 = ipv6_packet(SERVER6, CLIENT6, 6, 55, &tcp6);
        set_tcp6_checksum(&mut pkt6, 40, SERVER6, CLIENT6);
        let ip6 = parse_ip_packet(&pkt6).unwrap();
        let (len6, _, _) = build_desync_inject_packet(&pkt6, ip6, 3, &mut out).unwrap();
        let correct6 = compute_tcp_checksum_ipv6(&CLIENT6, &SERVER6, &out[40..len6]);
        assert_eq!(correct6, 0xaaaa);
        let fake6 = u16::from_be_bytes([out[56], out[57]]);
        assert_ne!(
            fake6, 0xffff,
            "IPv6 badsum must not be the one's-complement zero 0xffff"
        );
    }

    #[test]
    fn l3_mutations_ipid_zero_requires_df_only_and_keeps_ttl_rewrite() {
        let pcfg = PacketConfig {
            ttl: 64,
            ipid_zero: 1,
            ..Default::default()
        };
        for (frag_field, want_fragmented, want_frag_off) in [
            (0x0000u16, false, 0u16),
            (0x6000, true, 0),
            (0x2000, true, 0),
            (0x4001, true, 1),
            (0x0008, true, 8),
        ] {
            let mut pkt = ipv4_packet(SERVER4, CLIENT4, 17, frag_field, 0x5a5a, 128, &[0u8; 8]);
            let ip = parse_ip_packet(&pkt).unwrap();
            assert_eq!(
                ip.is_fragmented, want_fragmented,
                "frag_field={frag_field:#06x}"
            );
            assert_eq!(
                ip.frag_off, want_frag_off,
                "frag_field={frag_field:#06x}"
            );
            let res = apply_l3_l4_mutations(&mut pkt, ip, &pcfg);
            assert!(
                !res.ipid_zeroed,
                "IPID must be preserved for frag_field={frag_field:#06x}"
            );
            assert_eq!(
                &pkt[4..6],
                &0x5a5au16.to_be_bytes(),
                "frag_field={frag_field:#06x}"
            );
            assert!(
                res.ttl_rewritten,
                "TTL rewrite must still happen for frag_field={frag_field:#06x}"
            );
            assert_eq!(pkt[8], 64, "frag_field={frag_field:#06x}");
            assert_eq!(
                u16::from_be_bytes([pkt[10], pkt[11]]),
                compute_ipv4_header_checksum(&pkt[..20]),
                "frag_field={frag_field:#06x}"
            );
        }

        let mut df_only = ipv4_packet(SERVER4, CLIENT4, 17, 0x4000, 0x5a5a, 128, &[0u8; 8]);
        let ip = parse_ip_packet(&df_only).unwrap();
        let res = apply_l3_l4_mutations(&mut df_only, ip, &pcfg);
        assert!(res.ipid_zeroed);
        assert!(res.ttl_rewritten);
        assert_eq!(&df_only[4..6], &[0, 0]);
        assert_eq!(df_only[8], 64);
        assert_eq!(
            u16::from_be_bytes([df_only[10], df_only[11]]),
            compute_ipv4_header_checksum(&df_only[..20])
        );

        let mut zero_id = ipv4_packet(SERVER4, CLIENT4, 17, 0x4000, 0, 128, &[0u8; 8]);
        let ip = parse_ip_packet(&zero_id).unwrap();
        let res = apply_l3_l4_mutations(&mut zero_id, ip, &pcfg);
        assert!(!res.ipid_zeroed);
        assert!(res.ttl_rewritten);
        assert_eq!(&zero_id[4..6], &[0, 0]);
        assert_eq!(zero_id[8], 64);
        assert_eq!(
            u16::from_be_bytes([zero_id[10], zero_id[11]]),
            compute_ipv4_header_checksum(&zero_id[..20])
        );
    }

    #[test]
    fn l3_mutations_non_initial_ipv4_fragment_skips_tcp_syn_and_preserves_l4() {
        let udp = [0u8; 8];
        let mut udp_pkt = ipv4_packet(SERVER4, CLIENT4, 17, 0x0001, 0x3333, 64, &udp);
        udp_pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        udp_pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        let udp_ip = parse_ip_packet(&udp_pkt).unwrap();
        assert_eq!(udp_ip.frag_off, 1);
        assert_eq!(udp_dst_port(&udp_pkt, udp_ip), None);

        let ts_option = [1u8, 1, 8, 10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let tcp = tcp_segment(40000, 80, 777, 0, 0x02, 64240, &ts_option, b"frag");
        let mut pkt = ipv4_packet(SERVER4, CLIENT4, 6, 0x0001, 0x2222, 128, &tcp);
        set_tcp4_checksum(&mut pkt, 20, SERVER4, CLIENT4);
        let ip = parse_ip_packet(&pkt).unwrap();
        assert!(ip.is_fragmented);
        assert_eq!(ip.frag_off, 1);
        assert!(parse_tcp_from_ip(&pkt, ip).is_none());

        let l4_before = pkt[20..].to_vec();
        let pcfg = PacketConfig {
            ttl: 64,
            ipid_zero: 1,
            tcp_ts_clear: 1,
            tcp_init_window: 65535,
            ..Default::default()
        };
        let res = apply_l3_l4_mutations(&mut pkt, ip, &pcfg);
        assert!(!res.ipid_zeroed);
        assert!(res.ttl_rewritten);
        assert!(!res.tcp_win_rewritten);
        assert!(!res.tcp_ts_cleared);
        assert_eq!(&pkt[20..], l4_before.as_slice());
        assert_eq!(pkt[8], 64);
        assert_eq!(u16::from_be_bytes([pkt[34], pkt[35]]), 64240);
        assert_eq!(&pkt[40..52], &ts_option);
        assert_eq!(&pkt[52..56], b"frag");
        assert_eq!(
            u16::from_be_bytes([pkt[10], pkt[11]]),
            compute_ipv4_header_checksum(&pkt[..20])
        );
    }

    #[test]
    fn desync_reorder_and_inject_reject_ipv4_and_ipv6_first_fragments() {
        let payload = b"GET /frag HTTP/1.1\r\nX";
        let split = payload.len() / 2;
        let mut out_vec = Vec::new();
        let mut out = [0u8; 128];

        let tcp4 = tcp_segment(50000, 80, 1000, 2000, 0x18, 64240, &[], payload);
        let mut pkt4 = ipv4_packet(CLIENT4, SERVER4, 6, 0x2000, 0x2345, 64, &tcp4);
        set_tcp4_checksum(&mut pkt4, 20, CLIENT4, SERVER4);
        let ip4 = parse_ip_packet(&pkt4).unwrap();
        assert!(ip4.is_fragmented);
        assert_eq!(ip4.frag_off, 0);
        assert!(parse_tcp_from_ip(&pkt4, ip4).is_some());
        assert!(build_desync_reorder_second_half(
            &pkt4,
            ip4,
            20,
            40,
            payload.len(),
            split,
            &mut out_vec
        )
        .is_none());
        assert!(truncate_desync_reorder_first_half(
            &mut pkt4,
            ip4,
            20,
            40,
            payload.len(),
            split
        )
        .is_none());

        let synack4 = synack_v4(SERVER4, CLIENT4, 0x2000);
        let sa4 = parse_ip_packet(&synack4).unwrap();
        assert!(build_desync_inject_packet(&synack4, sa4, 3, &mut out).is_none());

        let tcp6 = tcp_segment(50000, 80, 2000, 3000, 0x18, 64240, &[], payload);
        let mut pkt6 = ipv6_fragment_packet(CLIENT6, SERVER6, 0x0001, 6, &tcp6);
        set_tcp6_checksum(&mut pkt6, 48, CLIENT6, SERVER6);
        let ip6 = parse_ip_packet(&pkt6).unwrap();
        assert!(ip6.is_fragmented);
        assert_eq!(ip6.frag_off, 0);
        assert!(parse_tcp_from_ip(&pkt6, ip6).is_some());
        assert!(build_desync_reorder_second_half(
            &pkt6,
            ip6,
            48,
            68,
            payload.len(),
            split,
            &mut out_vec
        )
        .is_none());
        assert!(truncate_desync_reorder_first_half(
            &mut pkt6,
            ip6,
            48,
            68,
            payload.len(),
            split
        )
        .is_none());

        let synack6 = synack_v6(SERVER6, CLIENT6, Some(0x0001));
        let sa6 = parse_ip_packet(&synack6).unwrap();
        assert!(sa6.is_fragmented);
        assert!(build_desync_inject_packet(&synack6, sa6, 3, &mut out).is_none());
    }

    #[test]
    fn desync_fragment_boundaries_accept_atomic_and_reject_non_initial() {
        let payload = b"GET /atomic HTTP/1.1\r\n";
        let tcp = tcp_segment(50000, 80, 2000, 3000, 0x18, 64240, &[], payload);
        let mut atomic = ipv6_fragment_packet(CLIENT6, SERVER6, 0x0000, 6, &tcp);
        set_tcp6_checksum(&mut atomic, 48, CLIENT6, SERVER6);
        let ip = parse_ip_packet(&atomic).unwrap();
        assert!(ip.is_ipv6);
        assert!(!ip.is_fragmented);
        assert_eq!(ip.frag_off, 0);
        assert_eq!(ip.l4_offset, 48);
        assert_eq!(ip.proto, IPPROTO_TCP);
        assert!(parse_tcp_from_ip(&atomic, ip).is_some());

        let split = payload.len() / 2;
        let mut second_buf = Vec::new();
        let second = build_desync_reorder_second_half(
            &atomic,
            ip,
            48,
            68,
            payload.len(),
            split,
            &mut second_buf,
        )
        .unwrap();
        assert!(second.is_ipv6);
        assert_eq!(second.dst_ip, SERVER6);
        assert_eq!(&second_buf[68..second.pkt_len], &payload[split..]);
        assert_eq!(
            u16::from_be_bytes([
                second_buf[48 + 16],
                second_buf[48 + 17]
            ]),
            compute_tcp_checksum_ipv6(&CLIENT6, &SERVER6, &second_buf[48..second.pkt_len])
        );

        let mut first = atomic.clone();
        let first_len =
            truncate_desync_reorder_first_half(&mut first, ip, 48, 68, payload.len(), split)
                .unwrap();
        assert_eq!(&first[68..first_len], &payload[..split]);
        assert_eq!(
            u16::from_be_bytes([first[48 + 16], first[48 + 17]]),
            compute_tcp_checksum_ipv6(&CLIENT6, &SERVER6, &first[48..first_len])
        );
        let mut reassembled = first[68..first_len].to_vec();
        reassembled.extend_from_slice(&second_buf[68..second.pkt_len]);
        assert_eq!(reassembled.as_slice(), payload);

        // Atomic SYN-ACK (M=0, offset=0) is not considered fragmented.
        let atomic_synack = synack_v6(SERVER6, CLIENT6, Some(0x0000));
        let sa_ip = parse_ip_packet(&atomic_synack).unwrap();
        assert!(!sa_ip.is_fragmented);
        let mut out = [0u8; 128];
        let (_, is_v6, _) =
            build_desync_inject_packet(&atomic_synack, sa_ip, 3, &mut out).unwrap();
        assert!(is_v6);

        // Non-initial fragment: frag_off != 0 is rejected by every desync builder.
        let mut garbage = [0u8; 20];
        garbage[0..2].copy_from_slice(&50000u16.to_be_bytes());
        garbage[2..4].copy_from_slice(&80u16.to_be_bytes());
        garbage[12] = 0x50;
        garbage[13] = 0x18;
        let non_initial = ipv6_fragment_packet(CLIENT6, SERVER6, 0x0008, 6, &garbage);
        let ni_ip = parse_ip_packet(&non_initial).unwrap();
        assert!(ni_ip.is_fragmented);
        assert_eq!(ni_ip.frag_off, 1);
        assert_ne!(ni_ip.proto, IPPROTO_TCP);
        assert!(parse_tcp_from_ip(&non_initial, ni_ip).is_none());
        assert_eq!(udp_dst_port(&non_initial, ni_ip), None);
        assert!(build_desync_reorder_second_half(
            &non_initial,
            ni_ip,
            48,
            68,
            2,
            1,
            &mut second_buf
        )
        .is_none());
        let mut non_initial_mut = non_initial.clone();
        assert!(truncate_desync_reorder_first_half(
            &mut non_initial_mut,
            ni_ip,
            48,
            68,
            2,
            1
        )
        .is_none());

        let synack_ni = synack_v6(SERVER6, CLIENT6, Some(0x0008));
        let sni_ip = parse_ip_packet(&synack_ni).unwrap();
        assert!(build_desync_inject_packet(&synack_ni, sni_ip, 3, &mut out).is_none());
    }

    #[test]
    fn l3_mutations_ipv6_multi_extension_headers_update_checksums() {
        let ts_option = [1u8, 1, 8, 10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let tcp = tcp_segment(50000, 443, 1000, 0, 0x02, 64240, &ts_option, b"SYN");
        let mut ext = vec![0u8; 16 + tcp.len()];
        ext[0] = 60; // Hop-by-Hop -> Destination Options
        ext[1] = 0; // 8 bytes
        ext[8] = 6; // Destination Options -> TCP
        ext[9] = 0; // 8 bytes
        ext[16..].copy_from_slice(&tcp);

        let mut pkt = ipv6_packet(CLIENT6, SERVER6, 0, 128, &ext);
        let tcp_offset = 56;
        set_tcp6_checksum(&mut pkt, tcp_offset, CLIENT6, SERVER6);
        let ip = parse_ip_packet(&pkt).unwrap();
        assert_eq!(ip.l4_offset, tcp_offset);
        assert_eq!(ip.proto, IPPROTO_TCP);
        assert!(!ip.is_fragmented);
        let ext_before = pkt[40..tcp_offset].to_vec();

        let pcfg = PacketConfig {
            ttl: 64,
            ipid_zero: 1,
            tcp_ts_clear: 1,
            tcp_init_window: 65535,
            ..Default::default()
        };
        let res = apply_l3_l4_mutations(&mut pkt, ip, &pcfg);
        assert!(res.ttl_rewritten);
        assert!(res.tcp_win_rewritten);
        assert!(res.tcp_ts_cleared);
        assert!(!res.ipid_zeroed);
        assert_eq!(pkt[7], 64);
        assert_eq!(&pkt[40..tcp_offset], ext_before.as_slice());
        assert_eq!(
            &pkt[tcp_offset + 14..tcp_offset + 16],
            &65535u16.to_be_bytes()
        );
        assert_eq!(&pkt[tcp_offset + 22..tcp_offset + 32], &[1u8; 10]);
        assert_eq!(&pkt[tcp_offset + 32..], b"SYN");
        assert_eq!(
            u16::from_be_bytes([pkt[tcp_offset + 16], pkt[tcp_offset + 17]]),
            compute_tcp_checksum_ipv6(&CLIENT6, &SERVER6, &pkt[tcp_offset..])
        );

        let mut udp = vec![0u8; 16 + 8];
        udp[0] = 60;
        udp[1] = 0;
        udp[8] = 17;
        udp[9] = 0;
        udp[16..18].copy_from_slice(&12345u16.to_be_bytes());
        udp[18..20].copy_from_slice(&443u16.to_be_bytes());
        udp[20..22].copy_from_slice(&8u16.to_be_bytes());
        udp[22..24].copy_from_slice(&0x1234u16.to_be_bytes());
        let mut udp_pkt = ipv6_packet(CLIENT6, SERVER6, 0, 128, &udp);
        let udp_ip = parse_ip_packet(&udp_pkt).unwrap();
        assert_eq!(udp_ip.l4_offset, 56);
        assert_eq!(udp_ip.proto, IPPROTO_UDP);
        assert_eq!(udp_dst_port(&udp_pkt, udp_ip), Some(443));
        let udp_before = udp_pkt[40..].to_vec();
        let res = apply_l3_l4_mutations(&mut udp_pkt, udp_ip, &pcfg);
        assert!(res.ttl_rewritten);
        assert!(!res.tcp_win_rewritten);
        assert!(!res.tcp_ts_cleared);
        assert!(!res.ipid_zeroed);
        assert_eq!(udp_pkt[7], 64);
        assert_eq!(&udp_pkt[40..], udp_before.as_slice());
    }

    #[test]
    fn desync_reorder_builds_both_halves_without_mutating_original_and_clears_ecn() {
        // 1. Verify build_desync_reorder_first_half leaves original packet intact and matches checksums.
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let tcp = tcp_segment(54321, 80, 1000, 2000, 0x18, 65535, &[], payload);
        let mut pkt = ipv4_packet(CLIENT4, SERVER4, IPPROTO_TCP, 0x4000, 0, 128, &tcp);
        set_tcp4_checksum(&mut pkt, 20, CLIENT4, SERVER4);
        let orig_snapshot = pkt.clone();
        let ip = parse_ip_packet(&pkt).unwrap();
        let mut first_buf = Vec::new();
        let mut second_buf = Vec::new();
        let split = choose_desync_split_point(payload.len(), 0).unwrap();
        let first = build_desync_reorder_first_half(&pkt, ip, 20, 40, payload.len(), split, &mut first_buf).unwrap();
        let second = build_desync_reorder_second_half(&pkt, ip, 20, 40, payload.len(), split, &mut second_buf).unwrap();
        assert_eq!(pkt, orig_snapshot);
        assert_eq!(first.pkt_len, 40 + split);
        assert_eq!(second.pkt_len, 40 + (payload.len() - split));
        assert_eq!(&first_buf[40..first.pkt_len], &payload[..split]);
        assert_eq!(&second_buf[40..second.pkt_len], &payload[split..]);
        assert_eq!(
            u16::from_be_bytes([first_buf[36], first_buf[37]]),
            compute_tcp_checksum_ipv4(CLIENT4, SERVER4, &first_buf[20..first.pkt_len])
        );
        assert_eq!(
            u16::from_be_bytes([second_buf[36], second_buf[37]]),
            compute_tcp_checksum_ipv4(CLIENT4, SERVER4, &second_buf[20..second.pkt_len])
        );

        // 2. Verify clear_ecn clears IPv4 TOS ECN bits (0x03) and TCP SYN ECE|CWR (0xc0) with valid checksums.
        let syn_tcp = tcp_segment(54321, 443, 5000, 0, 0x02 | 0xc0, 65535, &[], &[]);
        let mut syn_pkt = ipv4_packet(CLIENT4, SERVER4, IPPROTO_TCP, 0x4000, 0, 64, &syn_tcp);
        syn_pkt[1] = 0x02; // ECT(0)
        let csum = compute_ipv4_header_checksum(&syn_pkt[..20]);
        syn_pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        set_tcp4_checksum(&mut syn_pkt, 20, CLIENT4, SERVER4);
        let syn_ip = parse_ip_packet(&syn_pkt).unwrap();
        let pcfg = PacketConfig {
            clear_ecn: 1,
            ..Default::default()
        };
        let res = apply_l3_l4_mutations(&mut syn_pkt, syn_ip, &pcfg);
        assert!(res.modified);
        assert_eq!(syn_pkt[1] & 0x03, 0);
        assert_eq!(syn_pkt[33] & 0xc0, 0);
        assert_eq!(compute_ipv4_header_checksum(&syn_pkt[..20]), u16::from_be_bytes([syn_pkt[10], syn_pkt[11]]));
        assert_eq!(
            u16::from_be_bytes([syn_pkt[36], syn_pkt[37]]),
            compute_tcp_checksum_ipv4(CLIENT4, SERVER4, &syn_pkt[20..])
        );
    }
}
