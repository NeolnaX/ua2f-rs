use std::io;
use std::os::fd::RawFd;
use ua2f_common::{PacketConfig, DESYNC_INJECT_SO_MARK, MIN_REWRITE_TTL};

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
        if pcfg.ipid_zero != 0 {
            let old_id = u16::from_be_bytes([pkt[4], pkt[5]]);
            if old_id != 0 {
                pkt[4] = 0;
                pkt[5] = 0;
                update_ipv4_checksum_u16(&mut pkt[..ihl], old_id, 0);
                res.modified = true;
                res.ipid_zeroed = true;
            }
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
    let tcp_flags = pkt[tcp_offset + 13];
    // SYN && !ACK
    if (tcp_flags & 0x12) != 0x02 {
        return res;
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

pub fn build_desync_reorder_second_half(
    pkt: &[u8],
    tcp_offset: usize,
    payload_offset: usize,
    payload_len: usize,
    out_buf: &mut Vec<u8>,
) -> Option<ReorderSecondHalf> {
    if payload_len <= 1
        || payload_offset < tcp_offset + 20
        || pkt.len() < payload_offset + payload_len
    {
        return None;
    }
    if (pkt[tcp_offset + 13] & 0x07) != 0 {
        return None; // Do not split FIN, SYN, or RST packets
    }

    let split_point = payload_len / 2;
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

pub fn truncate_desync_reorder_first_half(
    pkt: &mut [u8],
    tcp_offset: usize,
    payload_offset: usize,
    payload_len: usize,
) -> Option<usize> {
    if payload_len <= 1
        || payload_offset < tcp_offset + 20
        || pkt.len() < payload_offset + payload_len
    {
        return None;
    }
    if (pkt[tcp_offset + 13] & 0x07) != 0 {
        return None; // Do not split FIN, SYN, or RST packets
    }

    let split_point = payload_len / 2;
    let first_pkt_len = payload_offset + split_point;
    finalize_reordered_packet(pkt, tcp_offset, first_pkt_len)?;
    Some(first_pkt_len)
}

pub fn is_intranet_dst(is_ipv6: bool, dst: &[u8; 16]) -> bool {
    if is_ipv6 {
        let is_loopback = dst[..15].iter().all(|&b| b == 0) && dst[15] == 1;
        let is_unspecified = dst.iter().all(|&b| b == 0);
        is_loopback
            || is_unspecified
            || (dst[0] & 0xfe) == 0xfc
            || (dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80)
            || dst[0] == 0xff
    } else {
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

pub fn build_desync_inject_packet(
    synack_pkt: &[u8],
    ip: IpPacketInfo,
    inject_ttl: u8,
    out_buf: &mut [u8; 128],
) -> Option<(usize, bool, [u8; 16])> {
    const FAKE_PAYLOAD: &[u8; 16] = b"GET / HTTP/1.1\r\n";
    if ip.proto != IPPROTO_TCP || ip.ip_end < ip.l4_offset + 20 || synack_pkt.len() < ip.l4_offset + 20
    {
        return None;
    }
    let synack_tcp = &synack_pkt[ip.l4_offset..ip.l4_offset + 20];
    if (synack_tcp[13] & 0x12) != 0x12 {
        return None;
    }
    let ttl = if inject_ttl == 0 { 3 } else { inject_ttl };

    if ip.is_ipv6 {
        let tot_len = 60 + FAKE_PAYLOAD.len();
        out_buf[..tot_len].fill(0);
        out_buf[0] = 0x60;
        out_buf[4..6].copy_from_slice(&((20 + FAKE_PAYLOAD.len()) as u16).to_be_bytes());
        out_buf[6] = IPPROTO_TCP;
        out_buf[7] = ttl;
        out_buf[8..24].copy_from_slice(&synack_pkt[24..40]);
        out_buf[24..40].copy_from_slice(&synack_pkt[8..24]);
        write_fake_tcp_segment(synack_tcp, &mut out_buf[40..tot_len], FAKE_PAYLOAD);

        let mut src16 = [0u8; 16];
        let mut dst16 = [0u8; 16];
        src16.copy_from_slice(&out_buf[8..24]);
        dst16.copy_from_slice(&out_buf[24..40]);
        let tcp_csum = compute_tcp_checksum_ipv6(&src16, &dst16, &out_buf[40..tot_len]);
        out_buf[56..58].copy_from_slice(&tcp_csum.to_be_bytes());
        Some((tot_len, true, dst16))
    } else {
        let tot_len = 40 + FAKE_PAYLOAD.len();
        out_buf[..tot_len].fill(0);
        out_buf[0] = 0x45;
        out_buf[2..4].copy_from_slice(&(tot_len as u16).to_be_bytes());
        out_buf[8] = ttl;
        out_buf[9] = IPPROTO_TCP;
        out_buf[12..16].copy_from_slice(&synack_pkt[16..20]);
        out_buf[16..20].copy_from_slice(&synack_pkt[12..16]);
        write_fake_tcp_segment(synack_tcp, &mut out_buf[20..tot_len], FAKE_PAYLOAD);

        let ip_csum = compute_ipv4_header_checksum(&out_buf[..20]);
        out_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        let mut src4 = [0u8; 4];
        let mut dst4 = [0u8; 4];
        src4.copy_from_slice(&out_buf[12..16]);
        dst4.copy_from_slice(&out_buf[16..20]);
        let tcp_csum = compute_tcp_checksum_ipv4(src4, dst4, &out_buf[20..tot_len]);
        out_buf[36..38].copy_from_slice(&tcp_csum.to_be_bytes());

        let mut dst16 = [0u8; 16];
        dst16[..4].copy_from_slice(&dst4);
        Some((tot_len, false, dst16))
    }
}

pub struct RawInjector {
    fd4: Option<RawFd>,
    fd6: Option<RawFd>,
}

impl RawInjector {
    pub fn open() -> io::Result<Self> {
        let mut err4 = None;
        let mut err6 = None;
        let fd4 = match open_raw_socket(false) {
            Ok(fd) => Some(fd),
            Err(e) => {
                eprintln!("[ua2f-core] warning: failed to open IPv4 raw injector socket: {e}");
                err4 = Some(e);
                None
            }
        };
        let fd6 = match open_raw_socket(true) {
            Ok(fd) => Some(fd),
            Err(e) => {
                eprintln!("[ua2f-core] warning: failed to open IPv6 raw injector socket: {e}");
                err6 = Some(e);
                None
            }
        };
        if fd4.is_none() && fd6.is_none() {
            return Err(err4.or(err6).expect("both raw sockets failed"));
        }
        Ok(Self { fd4, fd6 })
    }

    pub fn send_packet(&self, pkt: &[u8], is_ipv6: bool, dst_ip: [u8; 16]) -> io::Result<()> {
        if is_ipv6 {
            let Some(fd) = self.fd6 else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "IPv6 raw injector socket unavailable",
                ));
            };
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
                Err(io::Error::new(io::ErrorKind::WriteZero, "short raw packet write"))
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
                Err(io::Error::new(io::ErrorKind::WriteZero, "short raw packet write"))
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

fn open_raw_socket(is_ipv6: bool) -> io::Result<RawFd> {
    let domain = if is_ipv6 { libc::AF_INET6 } else { libc::AF_INET };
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
    let mark: u32 = DESYNC_INJECT_SO_MARK;
    let hdrincl_rc = unsafe {
        libc::setsockopt(
            fd,
            if is_ipv6 { libc::IPPROTO_IPV6 } else { libc::IPPROTO_IP },
            if is_ipv6 { libc::IPV6_HDRINCL } else { libc::IP_HDRINCL },
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if hdrincl_rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    let mark_rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if mark_rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse_ip_packet;

    #[test]
    fn l3_mutations_rewrite_ttl_ipid_window_and_clear_ts() {
        let mut pkt = [0u8; 20 + 32];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(52u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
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

        let mut second_buf = Vec::new();
        let second = build_desync_reorder_second_half(&pkt, 20, 40, payload.len(), &mut second_buf).unwrap();
        let split = payload.len() / 2;
        assert!(!second.is_ipv6);
        assert_eq!(&second.dst_ip[..4], &dst);
        assert_eq!(second.pkt_len, 40 + (payload.len() - split));
        assert_eq!(second.second_seq, 1000 + split as u32);
        assert_eq!(u32::from_be_bytes([second_buf[24], second_buf[25], second_buf[26], second_buf[27]]), second.second_seq);
        assert_eq!(&second_buf[40..second.pkt_len], &payload[split..]);
        assert_eq!(
            u16::from_be_bytes([second_buf[10], second_buf[11]]),
            compute_ipv4_header_checksum(&second_buf[..20])
        );
        assert_eq!(
            u16::from_be_bytes([second_buf[36], second_buf[37]]),
            compute_tcp_checksum_ipv4(src, dst, &second_buf[20..second.pkt_len])
        );

        let first_len = truncate_desync_reorder_first_half(&mut pkt, 20, 40, payload.len()).unwrap();
        assert_eq!(first_len, 40 + split);
        assert_eq!(u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]), 1000);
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
        assert_eq!(u32::from_be_bytes([out[24], out[25], out[26], out[27]]), 1001);
        assert_eq!(u32::from_be_bytes([out[28], out[29], out[30], out[31]]), 2001);
        assert!(len > 40);
        assert_eq!(
            u16::from_be_bytes([out[10], out[11]]),
            compute_ipv4_header_checksum(&out[..20])
        );
        assert_eq!(
            u16::from_be_bytes([out[36], out[37]]),
            compute_tcp_checksum_ipv4(client_ip, server_ip, &out[20..len])
        );
    }

    #[test]
    fn l3_mutations_ipv6_rewrites_hop_limit_window_and_clears_ts_with_valid_checksum() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2];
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
        let dst = [0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2];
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

        let mut second_buf = Vec::new();
        let second =
            build_desync_reorder_second_half(&pkt, tcp_off, payload_off, payload.len(), &mut second_buf)
                .unwrap();
        let split = payload.len() / 2;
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

        let first_len =
            truncate_desync_reorder_first_half(&mut pkt, tcp_off, payload_off, payload.len())
                .unwrap();
        assert_eq!(first_len, payload_off + split);
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), (first_len - 40) as u16);
        assert_eq!(
            u16::from_be_bytes([pkt[tcp_off + 16], pkt[tcp_off + 17]]),
            compute_tcp_checksum_ipv6(&src, &dst, &pkt[tcp_off..first_len])
        );
        let mut reassembled = pkt[payload_off..first_len].to_vec();
        reassembled.extend_from_slice(&second_buf[payload_off..second.pkt_len]);
        assert_eq!(reassembled.as_slice(), payload);
    }

    #[test]
    fn desync_inject_ipv6_builds_low_ttl_fake_ack_with_valid_checksum() {
        let server = [0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2];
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
        assert_eq!(u32::from_be_bytes([out[44], out[45], out[46], out[47]]), 4001);
        assert_eq!(u32::from_be_bytes([out[48], out[49], out[50], out[51]]), 3001);
        assert_eq!(
            u16::from_be_bytes([out[56], out[57]]),
            compute_tcp_checksum_ipv6(&client, &server, &out[40..len])
        );

        // inject_ttl=0 defaults to 3
        let (_, _, _) = build_desync_inject_packet(&synack, sa_ip, 0, &mut out).unwrap();
        assert_eq!(out[7], 3);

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
        let (ext_len, ext_v6, _) = build_desync_inject_packet(&synack_ext, ext_ip, 5, &mut out).unwrap();
        assert!(ext_v6);
        assert_eq!(out[7], 5);
        assert_eq!(
            u16::from_be_bytes([out[56], out[57]]),
            compute_tcp_checksum_ipv6(&client, &server, &out[40..ext_len])
        );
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
    }

    #[test]
    fn desync_reorder_and_inject_negative_guards() {
        let mut pkt = vec![0u8; 42];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[32] = 0x50;
        let mut out_vec = Vec::new();

        // FIN, SYN, RST rejected
        for flags in [0x11u8, 0x02u8, 0x04u8] {
            pkt[33] = flags;
            assert!(build_desync_reorder_second_half(&pkt, 20, 40, 2, &mut out_vec).is_none());
            assert!(truncate_desync_reorder_first_half(&mut pkt, 20, 40, 2).is_none());
        }
        // 0-byte and 1-byte payload rejected
        pkt[33] = 0x18;
        assert!(build_desync_reorder_second_half(&pkt, 20, 40, 1, &mut out_vec).is_none());
        assert!(truncate_desync_reorder_first_half(&mut pkt, 20, 40, 1).is_none());
        assert!(build_desync_reorder_second_half(&pkt, 20, 40, 0, &mut out_vec).is_none());

        // Non-SYN-ACK and non-TCP rejected by build_desync_inject_packet
        let mut out = [0u8; 128];
        let mut v4 = [0u8; 40];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&40u16.to_be_bytes());
        v4[9] = 6;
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

        let mut v6 = [0u8; 60];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        v6[6] = 6;
        v6[52] = 0x50;
        v6[53] = 0x18; // PSH+ACK, not SYN+ACK
        let v6_ip = parse_ip_packet(&v6).unwrap();
        assert!(build_desync_inject_packet(&v6, v6_ip, 3, &mut out).is_none());
    }

    #[test]
    fn raw_injector_returns_not_connected_when_socket_unavailable() {
        let inj = RawInjector { fd4: None, fd6: None };
        let err4 = inj.send_packet(&[0u8; 40], false, [0u8; 16]).unwrap_err();
        assert_eq!(err4.kind(), io::ErrorKind::NotConnected);
        let err6 = inj.send_packet(&[0u8; 60], true, [0u8; 16]).unwrap_err();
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
}
