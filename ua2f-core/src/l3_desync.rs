use std::io;
use std::os::fd::RawFd;
use ua2f_common::{PacketConfig, DESYNC_INJECT_SO_MARK, MIN_REWRITE_TTL};

use crate::checksum::{
    compute_ipv4_header_checksum, compute_tcp_checksum_ipv4, compute_tcp_checksum_ipv6,
    update_ipv4_checksum_u16, update_tcp_checksum_incremental,
};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct L3MutationFlags {
    pub modified: bool,
    pub ttl_rewritten: bool,
    pub ipid_zeroed: bool,
    pub tcp_ts_cleared: bool,
    pub tcp_win_rewritten: bool,
}

pub fn apply_l3_l4_mutations(pkt: &mut [u8], pcfg: &PacketConfig) -> L3MutationFlags {
    let mut res = L3MutationFlags::default();
    if pkt.is_empty() {
        return res;
    }
    let version = pkt[0] >> 4;
    let (tcp_offset, is_tcp) = match version {
        4 => {
            if pkt.len() < 20 {
                return res;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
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
            (ihl, pkt[9] == 6)
        }
        6 => {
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
            (40, pkt[6] == 6)
        }
        _ => return res,
    };

    if !is_tcp || pkt.len() < tcp_offset + 20 {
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

pub fn apply_desync_reorder(
    pkt: &mut [u8],
    tcp_offset: usize,
    payload_offset: usize,
    payload_len: usize,
) -> Option<(usize, u32)> {
    if payload_len <= 1 || pkt.len() < payload_offset + payload_len || pkt.len() < tcp_offset + 20 {
        return None;
    }
    if (pkt[tcp_offset + 13] & 0x01) != 0 {
        return None; // Do not split FIN packets
    }

    let split_point = payload_len / 2;
    let second_len = payload_len - split_point;
    let old_seq = u32::from_be_bytes([
        pkt[tcp_offset + 4],
        pkt[tcp_offset + 5],
        pkt[tcp_offset + 6],
        pkt[tcp_offset + 7],
    ]);
    let new_seq = old_seq.wrapping_add(split_point as u32);

    pkt.copy_within(payload_offset + split_point..payload_offset + payload_len, payload_offset);
    let new_pkt_len = payload_offset + second_len;
    pkt[tcp_offset + 4..tcp_offset + 8].copy_from_slice(&new_seq.to_be_bytes());

    match pkt[0] >> 4 {
        4 => {
            pkt[2..4].copy_from_slice(&(new_pkt_len as u16).to_be_bytes());
            let ip_csum = compute_ipv4_header_checksum(&pkt[..tcp_offset]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
            let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
            let tcp_csum = compute_tcp_checksum_ipv4(src, dst, &pkt[tcp_offset..new_pkt_len]);
            pkt[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        }
        6 => {
            let v6_payload_len = (new_pkt_len - 40) as u16;
            pkt[4..6].copy_from_slice(&v6_payload_len.to_be_bytes());
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            dst.copy_from_slice(&pkt[24..40]);
            let tcp_csum = compute_tcp_checksum_ipv6(&src, &dst, &pkt[tcp_offset..new_pkt_len]);
            pkt[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        }
        _ => return None,
    }

    Some((new_pkt_len, new_seq))
}

pub fn build_desync_inject_packet(
    synack_pkt: &[u8],
    inject_ttl: u8,
    out_buf: &mut [u8; 128],
) -> Option<(usize, bool, [u8; 16])> {
    if synack_pkt.is_empty() {
        return None;
    }
    const FAKE_PAYLOAD: &[u8; 16] = b"GET / HTTP/1.1\r\n";
    let version = synack_pkt[0] >> 4;
    let ttl = if inject_ttl == 0 { 3 } else { inject_ttl };

    match version {
        4 => {
            if synack_pkt.len() < 40 {
                return None;
            }
            let ihl = ((synack_pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || synack_pkt[9] != 6 || synack_pkt.len() < ihl + 20 {
                return None;
            }
            if (synack_pkt[ihl + 13] & 0x12) != 0x12 {
                return None;
            }
            let tot_len = 40 + FAKE_PAYLOAD.len();
            out_buf[..tot_len].fill(0);
            out_buf[0] = 0x45;
            out_buf[2..4].copy_from_slice(&(tot_len as u16).to_be_bytes());
            out_buf[8] = ttl;
            out_buf[9] = 6;
            // Swap src <-> dst IP
            out_buf[12..16].copy_from_slice(&synack_pkt[16..20]);
            out_buf[16..20].copy_from_slice(&synack_pkt[12..16]);
            // Swap src <-> dst port
            out_buf[20..22].copy_from_slice(&synack_pkt[ihl + 2..ihl + 4]);
            out_buf[22..24].copy_from_slice(&synack_pkt[ihl..ihl + 2]);
            // seq = synack.ack, ack = synack.seq + 1
            let sa_seq = u32::from_be_bytes([
                synack_pkt[ihl + 4],
                synack_pkt[ihl + 5],
                synack_pkt[ihl + 6],
                synack_pkt[ihl + 7],
            ]);
            out_buf[24..28].copy_from_slice(&synack_pkt[ihl + 8..ihl + 12]);
            out_buf[28..32].copy_from_slice(&sa_seq.wrapping_add(1).to_be_bytes());
            out_buf[32] = 0x50;
            out_buf[33] = 0x18; // PSH+ACK
            out_buf[34..36].copy_from_slice(&65535u16.to_be_bytes());
            out_buf[40..tot_len].copy_from_slice(FAKE_PAYLOAD);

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
        6 => {
            if synack_pkt.len() < 60 || synack_pkt[6] != 6 {
                return None;
            }
            if (synack_pkt[40 + 13] & 0x12) != 0x12 {
                return None;
            }
            let tot_len = 60 + FAKE_PAYLOAD.len();
            out_buf[..tot_len].fill(0);
            out_buf[0] = 0x60;
            out_buf[4..6].copy_from_slice(&((20 + FAKE_PAYLOAD.len()) as u16).to_be_bytes());
            out_buf[6] = 6;
            out_buf[7] = ttl;
            out_buf[8..24].copy_from_slice(&synack_pkt[24..40]);
            out_buf[24..40].copy_from_slice(&synack_pkt[8..24]);
            out_buf[40..42].copy_from_slice(&synack_pkt[42..44]);
            out_buf[42..44].copy_from_slice(&synack_pkt[40..42]);
            let sa_seq = u32::from_be_bytes([
                synack_pkt[44],
                synack_pkt[45],
                synack_pkt[46],
                synack_pkt[47],
            ]);
            out_buf[44..48].copy_from_slice(&synack_pkt[48..52]);
            out_buf[48..52].copy_from_slice(&sa_seq.wrapping_add(1).to_be_bytes());
            out_buf[52] = 0x50;
            out_buf[53] = 0x18;
            out_buf[54..56].copy_from_slice(&65535u16.to_be_bytes());
            out_buf[60..tot_len].copy_from_slice(FAKE_PAYLOAD);

            let mut src16 = [0u8; 16];
            let mut dst16 = [0u8; 16];
            src16.copy_from_slice(&out_buf[8..24]);
            dst16.copy_from_slice(&out_buf[24..40]);
            let tcp_csum = compute_tcp_checksum_ipv6(&src16, &dst16, &out_buf[40..tot_len]);
            out_buf[56..58].copy_from_slice(&tcp_csum.to_be_bytes());
            Some((tot_len, true, dst16))
        }
        _ => None,
    }
}

pub struct RawInjector {
    fd4: Option<RawFd>,
    fd6: Option<RawFd>,
}

impl RawInjector {
    pub fn open() -> Self {
        let fd4 = open_raw_socket(false).ok();
        let fd6 = open_raw_socket(true).ok();
        Self { fd4, fd6 }
    }

    pub fn send_packet(&self, pkt: &[u8], is_ipv6: bool, dst_ip: [u8; 16]) -> io::Result<()> {
        if is_ipv6 {
            let Some(fd) = self.fd6 else {
                return Ok(());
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
            if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        } else {
            let Some(fd) = self.fd4 else {
                return Ok(());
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
            if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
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
    let fd = unsafe { libc::socket(domain, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: libc::c_int = 1;
    let mark: u32 = DESYNC_INJECT_SO_MARK;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            if is_ipv6 { libc::IPPROTO_IPV6 } else { libc::IPPROTO_IP },
            if is_ipv6 { libc::IPV6_HDRINCL } else { libc::IP_HDRINCL },
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        );
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l3_mutations_rewrite_ttl_ipid_window_and_clear_ts() {
        let mut pkt = [0u8; 20 + 32];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(52u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[8] = 128;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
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

        let pcfg = PacketConfig {
            ttl: 64,
            ipid_zero: 1,
            tcp_ts_clear: 1,
            tcp_init_window: 65535,
            ..Default::default()
        };
        let res = apply_l3_l4_mutations(&mut pkt, &pcfg);
        assert!(res.modified);
        assert_eq!(pkt[8], 64);
        assert_eq!(&pkt[4..6], &[0, 0]);
        assert_eq!(&pkt[34..36], &65535u16.to_be_bytes());
        assert_eq!(&pkt[42..52], &[1u8; 10]);
    }

    #[test]
    fn desync_reorder_splits_payload_and_advances_seq() {
        let payload = b"GET /index.html HTTP/1.1\r\n";
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x18;
        pkt[40..].copy_from_slice(payload);

        let (new_len, seq_end) = apply_desync_reorder(&mut pkt, 20, 40, payload.len()).unwrap();
        let split = payload.len() / 2;
        assert_eq!(new_len, 40 + (payload.len() - split));
        assert_eq!(seq_end, 1000 + split as u32);
        assert_eq!(u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]), seq_end);
        assert_eq!(&pkt[40..new_len], &payload[split..]);
    }

    #[test]
    fn desync_inject_builds_low_ttl_fake_ack_from_synack() {
        let mut synack = [0u8; 40];
        synack[0] = 0x45;
        synack[2..4].copy_from_slice(&40u16.to_be_bytes());
        synack[8] = 55;
        synack[9] = 6;
        synack[12..16].copy_from_slice(&[93, 184, 216, 34]);
        synack[16..20].copy_from_slice(&[192, 168, 1, 10]);
        synack[20..22].copy_from_slice(&80u16.to_be_bytes());
        synack[22..24].copy_from_slice(&50000u16.to_be_bytes());
        synack[24..28].copy_from_slice(&2000u32.to_be_bytes());
        synack[28..32].copy_from_slice(&1001u32.to_be_bytes());
        synack[32] = 0x50;
        synack[33] = 0x12;

        let mut out = [0u8; 128];
        let (len, is_v6, dst) = build_desync_inject_packet(&synack, 3, &mut out).unwrap();
        assert!(!is_v6);
        assert_eq!(&dst[..4], &[93, 184, 216, 34]);
        assert_eq!(out[8], 3);
        assert_eq!(out[33], 0x18);
        assert_eq!(u32::from_be_bytes([out[24], out[25], out[26], out[27]]), 1001);
        assert_eq!(u32::from_be_bytes([out[28], out[29], out[30], out[31]]), 2001);
        assert!(len > 40);
    }
}
