use ua2f_common::FlowKey;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_RST: u8 = 0x04;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPacketInfo {
    pub is_ipv6: bool,
    pub ip_hdr_len: usize,
    pub l4_offset: usize,
    pub proto: u8,
    pub ip_end: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct TcpPacketInfo {
    pub dst_key: FlowKey,
    pub src_port: u16,
    pub flow_hash: u32,
    pub tcp_offset: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub seq: u32,
    pub tcp_flags: u8,
}

#[inline]
fn hash_flow_bytes(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == 0 { 1 } else { h }
}

/// Parses a raw IPv4 or IPv6 packet header from NFQUEUE (`NFQA_PAYLOAD`), walking IPv6 extension headers.
pub fn parse_ip_packet(buf: &[u8]) -> Option<IpPacketInfo> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] >> 4 {
        4 => {
            if buf.len() < 20 {
                return None;
            }
            let ihl = ((buf[0] & 0x0f) as usize) * 4;
            if ihl < 20 || buf.len() < ihl {
                return None;
            }
            let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            let ip_end = if total_len >= ihl && total_len <= buf.len() {
                total_len
            } else {
                buf.len()
            };
            Some(IpPacketInfo {
                is_ipv6: false,
                ip_hdr_len: ihl,
                l4_offset: ihl,
                proto: buf[9],
                ip_end,
            })
        }
        6 => {
            if buf.len() < 40 {
                return None;
            }
            let payload_length = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            let ip_end = (40 + payload_length).min(buf.len());
            let mut next_hdr = buf[6];
            let mut offset = 40usize;

            // Walk common IPv6 extension headers (bounded to 8 iterations).
            for _ in 0..8 {
                match next_hdr {
                    0 | 43 | 60 => {
                        if ip_end < offset + 2 {
                            return None;
                        }
                        next_hdr = buf[offset];
                        let ext_len = (buf[offset + 1] as usize + 1) * 8;
                        offset += ext_len;
                        if offset > ip_end {
                            return None;
                        }
                    }
                    44 => {
                        if ip_end < offset + 8 {
                            return None;
                        }
                        let frag_off = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) & 0xfff8;
                        if frag_off != 0 {
                            // Non-initial fragment has no L4 header; keep L3 info only.
                            break;
                        }
                        next_hdr = buf[offset];
                        offset += 8;
                    }
                    _ => break,
                }
            }
            Some(IpPacketInfo {
                is_ipv6: true,
                ip_hdr_len: 40,
                l4_offset: offset,
                proto: next_hdr,
                ip_end,
            })
        }
        _ => None,
    }
}

pub fn udp_dst_port(buf: &[u8], ip: IpPacketInfo) -> Option<u16> {
    if ip.proto != IPPROTO_UDP || ip.ip_end < ip.l4_offset + 8 || buf.len() < ip.l4_offset + 8 {
        return None;
    }
    Some(u16::from_be_bytes([
        buf[ip.l4_offset + 2],
        buf[ip.l4_offset + 3],
    ]))
}

pub fn parse_tcp_from_ip(buf: &[u8], ip: IpPacketInfo) -> Option<TcpPacketInfo> {
    if ip.proto != IPPROTO_TCP || ip.ip_end < ip.l4_offset + 20 || buf.len() < ip.l4_offset + 20 {
        return None;
    }
    let tcp_offset = ip.l4_offset;
    let data_offset = ((buf[tcp_offset + 12] >> 4) as usize) * 4;
    if data_offset < 20 || ip.ip_end < tcp_offset + data_offset {
        return None;
    }

    let src_port = u16::from_be_bytes([buf[tcp_offset], buf[tcp_offset + 1]]);
    let dst_port = u16::from_be_bytes([buf[tcp_offset + 2], buf[tcp_offset + 3]]);
    let seq = u32::from_be_bytes([
        buf[tcp_offset + 4],
        buf[tcp_offset + 5],
        buf[tcp_offset + 6],
        buf[tcp_offset + 7],
    ]);
    let tcp_flags = buf[tcp_offset + 13];
    let payload_offset = tcp_offset + data_offset;
    let payload_len = ip.ip_end - payload_offset;

    let (dst_key, flow_hash) = if ip.is_ipv6 {
        let mut dst_ip = [0u8; 16];
        dst_ip.copy_from_slice(&buf[24..40]);
        let mut tuple_bytes = [0u8; 36];
        tuple_bytes[0..32].copy_from_slice(&buf[8..40]);
        tuple_bytes[32..36].copy_from_slice(&buf[tcp_offset..tcp_offset + 4]);
        (FlowKey::ipv6(dst_ip, dst_port), hash_flow_bytes(&tuple_bytes))
    } else {
        let dst_ip = [buf[16], buf[17], buf[18], buf[19]];
        let mut tuple_bytes = [0u8; 12];
        tuple_bytes[0..8].copy_from_slice(&buf[12..20]);
        tuple_bytes[8..12].copy_from_slice(&buf[tcp_offset..tcp_offset + 4]);
        (FlowKey::ipv4(dst_ip, dst_port), hash_flow_bytes(&tuple_bytes))
    };

    Some(TcpPacketInfo {
        dst_key,
        src_port,
        flow_hash,
        tcp_offset,
        payload_offset,
        payload_len,
        seq,
        tcp_flags,
    })
}

/// Parses a raw IPv4 or IPv6 packet from NFQUEUE (`NFQA_PAYLOAD`) and locates the TCP header & payload.
pub fn parse_tcp_packet(buf: &[u8]) -> Option<TcpPacketInfo> {
    parse_ip_packet(buf).and_then(|ip| parse_tcp_from_ip(buf, ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tcp_packet_extracts_ports_for_v4_and_v6_with_ext() {
        let mut v4 = [0u8; 44];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&44u16.to_be_bytes());
        v4[9] = 6;
        v4[12..16].copy_from_slice(&[93, 184, 216, 34]);
        v4[16..20].copy_from_slice(&[192, 168, 1, 10]);
        v4[20..22].copy_from_slice(&443u16.to_be_bytes());
        v4[22..24].copy_from_slice(&51234u16.to_be_bytes());
        v4[32] = 0x50;
        v4[33] = 0x12;
        let info4 = parse_tcp_packet(&v4).unwrap();
        assert_eq!(info4.src_port, 443);
        assert_eq!(info4.dst_key.dst_port, 51234);
        assert_eq!(info4.payload_len, 4);

        let mut v6 = [0u8; 72];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&32u16.to_be_bytes());
        v6[6] = 60;
        v6[40] = 6;
        v6[41] = 0;
        v6[48..50].copy_from_slice(&80u16.to_be_bytes());
        v6[50..52].copy_from_slice(&60000u16.to_be_bytes());
        v6[60] = 0x50;
        v6[61] = 0x12;
        let info6 = parse_tcp_packet(&v6).unwrap();
        assert_eq!(info6.src_port, 80);
        assert_eq!(info6.dst_key.dst_port, 60000);
        assert_eq!(info6.tcp_offset, 48);
        assert_eq!(info6.payload_len, 4);
    }

    #[test]
    fn parse_ip_packet_and_udp_dst_port_handle_v4_v6_ext_and_frag() {
        assert!(parse_ip_packet(&[]).is_none());
        assert!(parse_ip_packet(&[0x45; 10]).is_none());
        assert!(parse_ip_packet(&[0x55; 40]).is_none());

        let mut udp4 = [0u8; 28];
        udp4[0] = 0x45;
        udp4[2..4].copy_from_slice(&28u16.to_be_bytes());
        udp4[9] = IPPROTO_UDP;
        udp4[22..24].copy_from_slice(&443u16.to_be_bytes());
        let ip4 = parse_ip_packet(&udp4).unwrap();
        assert_eq!(udp_dst_port(&udp4, ip4), Some(443));
        assert!(parse_tcp_from_ip(&udp4, ip4).is_none());

        let mut udp6 = [0u8; 56];
        udp6[0] = 0x60;
        udp6[4..6].copy_from_slice(&16u16.to_be_bytes());
        udp6[6] = 60; // DestOpts
        udp6[40] = IPPROTO_UDP;
        udp6[41] = 0; // 8 bytes
        udp6[50..52].copy_from_slice(&443u16.to_be_bytes());
        let ip6 = parse_ip_packet(&udp6).unwrap();
        assert_eq!(ip6.l4_offset, 48);
        assert_eq!(udp_dst_port(&udp6, ip6), Some(443));

        // Non-initial IPv6 fragment should not expose L4
        let mut frag6 = [0u8; 56];
        frag6[0] = 0x60;
        frag6[4..6].copy_from_slice(&16u16.to_be_bytes());
        frag6[6] = 44;
        frag6[40] = IPPROTO_UDP;
        frag6[42..44].copy_from_slice(&0x0008u16.to_be_bytes());
        let ip_frag = parse_ip_packet(&frag6).unwrap();
        assert_eq!(ip_frag.proto, 44);
        assert!(udp_dst_port(&frag6, ip_frag).is_none());
        assert!(parse_tcp_from_ip(&frag6, ip_frag).is_none());
    }
}
