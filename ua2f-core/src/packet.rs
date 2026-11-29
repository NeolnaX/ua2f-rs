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
    pub frag_off: u16,
    pub is_fragmented: bool,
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
    if h == 0 {
        1
    } else {
        h
    }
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
            if total_len > 0 && total_len < ihl {
                return None;
            }
            let ip_end = if total_len >= ihl && total_len <= buf.len() {
                total_len
            } else {
                buf.len()
            };
            let frag_field = u16::from_be_bytes([buf[6], buf[7]]);
            let frag_off = frag_field & 0x1fff;
            let mf = (frag_field & 0x2000) != 0;
            Some(IpPacketInfo {
                is_ipv6: false,
                ip_hdr_len: ihl,
                l4_offset: ihl,
                proto: buf[9],
                ip_end,
                frag_off,
                is_fragmented: mf || frag_off != 0,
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
            let mut frag_off = 0u16;
            let mut is_fragmented = false;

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
                        let frag_field = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
                        let f_off = frag_field >> 3;
                        let more_frags = (frag_field & 0x0001) != 0;
                        if f_off != 0 || more_frags {
                            is_fragmented = true;
                        }
                        if f_off != 0 {
                            // Non-initial fragment has no L4 header; keep L3 info only.
                            frag_off = f_off;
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
                frag_off,
                is_fragmented,
            })
        }
        _ => None,
    }
}

pub fn udp_dst_port(buf: &[u8], ip: IpPacketInfo) -> Option<u16> {
    if ip.frag_off != 0
        || ip.proto != IPPROTO_UDP
        || ip.ip_end < ip.l4_offset + 8
        || buf.len() < ip.l4_offset + 8
    {
        return None;
    }
    Some(u16::from_be_bytes([
        buf[ip.l4_offset + 2],
        buf[ip.l4_offset + 3],
    ]))
}

pub fn parse_tcp_from_ip(buf: &[u8], ip: IpPacketInfo) -> Option<TcpPacketInfo> {
    if ip.frag_off != 0
        || ip.proto != IPPROTO_TCP
        || ip.ip_end < ip.l4_offset + 20
        || buf.len() < ip.l4_offset + 20
    {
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
        (
            FlowKey::ipv6(dst_ip, dst_port),
            hash_flow_bytes(&tuple_bytes),
        )
    } else {
        let dst_ip = [buf[16], buf[17], buf[18], buf[19]];
        let mut tuple_bytes = [0u8; 12];
        tuple_bytes[0..8].copy_from_slice(&buf[12..20]);
        tuple_bytes[8..12].copy_from_slice(&buf[tcp_offset..tcp_offset + 4]);
        (
            FlowKey::ipv4(dst_ip, dst_port),
            hash_flow_bytes(&tuple_bytes),
        )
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
#[cfg(test)]
pub fn parse_tcp_packet(buf: &[u8]) -> Option<TcpPacketInfo> {
    parse_ip_packet(buf).and_then(|ip| parse_tcp_from_ip(buf, ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv6_with_ext_headers(
        src: [u8; 16],
        dst: [u8; 16],
        ext_count: usize,
        final_proto: u8,
        l4: &[u8],
    ) -> Vec<u8> {
        let payload_len = ext_count * 8 + l4.len();
        let mut pkt = vec![0u8; 40 + payload_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        pkt[6] = if ext_count == 0 { final_proto } else { 0 };
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        for i in 0..ext_count {
            let off = 40 + i * 8;
            pkt[off] = if i + 1 == ext_count { final_proto } else { 0 };
            // pkt[off + 1] = 0: 8-byte extension header.
        }
        let l4_off = 40 + ext_count * 8;
        pkt[l4_off..l4_off + l4.len()].copy_from_slice(l4);
        pkt
    }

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
        assert!(!ip4.is_fragmented);
        assert_eq!(ip4.frag_off, 0);
        assert_eq!(udp_dst_port(&udp4, ip4), Some(443));
        assert!(parse_tcp_from_ip(&udp4, ip4).is_none());

        // IPv4 total length smaller than the header length is malformed.
        let mut malformed4 = udp4;
        malformed4[2..4].copy_from_slice(&10u16.to_be_bytes());
        assert!(parse_ip_packet(&malformed4).is_none());

        // IPv4 first fragment (MF=1, offset=0) still exposes the L4 header.
        let mut frag4_first = udp4;
        frag4_first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let ip4_first = parse_ip_packet(&frag4_first).unwrap();
        assert!(ip4_first.is_fragmented);
        assert_eq!(ip4_first.frag_off, 0);
        assert_eq!(udp_dst_port(&frag4_first, ip4_first), Some(443));

        // IPv4 non-initial fragment must not expose L4.
        let mut frag4 = udp4;
        frag4[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        let ip4_frag = parse_ip_packet(&frag4).unwrap();
        assert!(ip4_frag.is_fragmented);
        assert_eq!(ip4_frag.frag_off, 1);
        assert!(udp_dst_port(&frag4, ip4_frag).is_none());

        let mut udp6 = [0u8; 56];
        udp6[0] = 0x60;
        udp6[4..6].copy_from_slice(&16u16.to_be_bytes());
        udp6[6] = 60; // DestOpts
        udp6[40] = IPPROTO_UDP;
        udp6[41] = 0; // 8 bytes
        udp6[50..52].copy_from_slice(&443u16.to_be_bytes());
        let ip6 = parse_ip_packet(&udp6).unwrap();
        assert!(!ip6.is_fragmented);
        assert_eq!(ip6.frag_off, 0);
        assert_eq!(ip6.l4_offset, 48);
        assert_eq!(udp_dst_port(&udp6, ip6), Some(443));

        // IPv6 atomic fragment (offset=0, M=0) still exposes the L4 header.
        let mut atomic6 = udp6;
        atomic6[6] = 44;
        atomic6[40] = IPPROTO_UDP;
        atomic6[42..44].copy_from_slice(&0x0000u16.to_be_bytes());
        let ip_atomic = parse_ip_packet(&atomic6).unwrap();
        assert!(!ip_atomic.is_fragmented);
        assert_eq!(ip_atomic.frag_off, 0);
        assert_eq!(ip_atomic.proto, IPPROTO_UDP);
        assert_eq!(udp_dst_port(&atomic6, ip_atomic), Some(443));

        // IPv6 first fragment (offset=0, M=1) is flagged fragmented but still exposes L4.
        let mut frag6_first = udp6;
        frag6_first[6] = 44;
        frag6_first[40] = IPPROTO_UDP;
        frag6_first[42..44].copy_from_slice(&0x0001u16.to_be_bytes());
        let ip6_first = parse_ip_packet(&frag6_first).unwrap();
        assert!(ip6_first.is_fragmented);
        assert_eq!(ip6_first.frag_off, 0);
        assert_eq!(ip6_first.proto, IPPROTO_UDP);
        assert_eq!(udp_dst_port(&frag6_first, ip6_first), Some(443));

        // Non-initial IPv6 fragment should not expose L4
        let mut frag6 = [0u8; 56];
        frag6[0] = 0x60;
        frag6[4..6].copy_from_slice(&16u16.to_be_bytes());
        frag6[6] = 44;
        frag6[40] = IPPROTO_UDP;
        frag6[42..44].copy_from_slice(&0x0008u16.to_be_bytes());
        let ip_frag = parse_ip_packet(&frag6).unwrap();
        assert!(ip_frag.is_fragmented);
        assert_eq!(ip_frag.frag_off, 1);
        assert_eq!(ip_frag.proto, 44);
        assert!(udp_dst_port(&frag6, ip_frag).is_none());
        assert!(parse_tcp_from_ip(&frag6, ip_frag).is_none());
    }

    #[test]
    fn parse_ipv4_rejects_malformed_ihl_and_total_len_edges() {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_UDP;
        assert!(parse_ip_packet(&pkt).is_some());

        // 0 < total_len < ihl is malformed.
        for total_len in [1u16, 10, 19] {
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            assert!(
                parse_ip_packet(&pkt).is_none(),
                "total_len={total_len} below ihl must be rejected"
            );
        }

        // total_len == ihl is accepted (header-only packet).
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert!(parse_ip_packet(&pkt).is_some());

        // ihl below the 20-byte minimum.
        pkt[0] = 0x44; // ihl = 16
        assert!(parse_ip_packet(&pkt).is_none());
        pkt[0] = 0x40; // ihl = 0
        assert!(parse_ip_packet(&pkt).is_none());

        // ihl larger than the captured buffer.
        pkt[0] = 0x46; // ihl = 24
        assert!(parse_ip_packet(&pkt).is_none());
        pkt.truncate(19);
        pkt[0] = 0x45;
        assert!(parse_ip_packet(&pkt).is_none());
    }

    #[test]
    fn parse_ipv4_first_and_non_initial_fragments_bound_l4_exposure() {
        let src = [192, 168, 1, 10];
        let dst = [93, 184, 216, 34];

        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        udp[2..4].copy_from_slice(&443u16.to_be_bytes());
        udp[4..6].copy_from_slice(&8u16.to_be_bytes());

        let udp_frag_len = 20 + udp.len();
        let mut udp_frag = vec![0u8; udp_frag_len];
        udp_frag[0] = 0x45;
        udp_frag[2..4].copy_from_slice(&(udp_frag_len as u16).to_be_bytes());
        udp_frag[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        udp_frag[8] = 64;
        udp_frag[9] = IPPROTO_UDP;
        udp_frag[12..16].copy_from_slice(&src);
        udp_frag[16..20].copy_from_slice(&dst);
        udp_frag[20..].copy_from_slice(&udp);
        let udp_frag_ip = parse_ip_packet(&udp_frag).unwrap();
        assert!(udp_frag_ip.is_fragmented);
        assert_eq!(udp_frag_ip.frag_off, 1);
        assert_eq!(udp_dst_port(&udp_frag, udp_frag_ip), None);
        assert!(parse_tcp_from_ip(&udp_frag, udp_frag_ip).is_none());

        let mut tcp = vec![0u8; 20 + 4];
        tcp[0..2].copy_from_slice(&443u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&50000u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02;
        tcp[20..].copy_from_slice(b"SYN!");

        let tcp_frag_len = 20 + tcp.len();
        let mut tcp_frag = vec![0u8; tcp_frag_len];
        tcp_frag[0] = 0x45;
        tcp_frag[2..4].copy_from_slice(&(tcp_frag_len as u16).to_be_bytes());
        tcp_frag[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        tcp_frag[8] = 64;
        tcp_frag[9] = IPPROTO_TCP;
        tcp_frag[12..16].copy_from_slice(&src);
        tcp_frag[16..20].copy_from_slice(&dst);
        tcp_frag[20..].copy_from_slice(&tcp);
        let tcp_frag_ip = parse_ip_packet(&tcp_frag).unwrap();
        assert!(tcp_frag_ip.is_fragmented);
        assert_eq!(tcp_frag_ip.frag_off, 1);
        assert!(parse_tcp_from_ip(&tcp_frag, tcp_frag_ip).is_none());

        // First fragments (MF=1, offset=0) still expose the L4 header.
        tcp_frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let tcp_first_ip = parse_ip_packet(&tcp_frag).unwrap();
        assert!(tcp_first_ip.is_fragmented);
        assert_eq!(tcp_first_ip.frag_off, 0);
        let tcp_info = parse_tcp_from_ip(&tcp_frag, tcp_first_ip).unwrap();
        assert_eq!(tcp_info.src_port, 443);
        assert_eq!(tcp_info.dst_key.dst_port, 50000);
        assert_eq!(tcp_info.payload_len, 4);

        udp_frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let udp_first_ip = parse_ip_packet(&udp_frag).unwrap();
        assert!(udp_first_ip.is_fragmented);
        assert_eq!(udp_first_ip.frag_off, 0);
        assert_eq!(udp_dst_port(&udp_frag, udp_first_ip), Some(443));
    }

    #[test]
    fn parse_ipv6_multi_extension_headers_expose_udp_and_tcp_syn() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
        ];

        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        udp[2..4].copy_from_slice(&443u16.to_be_bytes());
        udp[4..6].copy_from_slice(&8u16.to_be_bytes());
        let mut udp_pkt = ipv6_with_ext_headers(src, dst, 2, IPPROTO_UDP, &udp);
        udp_pkt[40] = 60; // Hop-by-Hop -> Destination Options
        let ip = parse_ip_packet(&udp_pkt).unwrap();
        assert!(ip.is_ipv6);
        assert!(!ip.is_fragmented);
        assert_eq!(ip.frag_off, 0);
        assert_eq!(ip.ip_hdr_len, 40);
        assert_eq!(ip.l4_offset, 56);
        assert_eq!(ip.proto, IPPROTO_UDP);
        assert_eq!(ip.ip_end, udp_pkt.len());
        assert_eq!(udp_dst_port(&udp_pkt, ip), Some(443));
        assert!(parse_tcp_from_ip(&udp_pkt, ip).is_none());

        let mut tcp = vec![0u8; 20 + 12 + 4];
        tcp[0..2].copy_from_slice(&443u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&50000u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&0x5566_7788u32.to_be_bytes());
        tcp[12] = 0x80; // 32-byte TCP header
        tcp[13] = 0x02; // SYN
        tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
        tcp[20..22].copy_from_slice(&[1, 1]); // NOP, NOP
        tcp[22..24].copy_from_slice(&[8, 10]); // Timestamp option
        tcp[24..32].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        tcp[32..].copy_from_slice(b"SYN!");
        let mut tcp_pkt = ipv6_with_ext_headers(src, dst, 2, IPPROTO_TCP, &tcp);
        tcp_pkt[40] = 60; // Hop-by-Hop -> Destination Options
        let ip = parse_ip_packet(&tcp_pkt).unwrap();
        assert_eq!(ip.l4_offset, 56);
        assert_eq!(ip.proto, IPPROTO_TCP);
        assert!(!ip.is_fragmented);
        let info = parse_tcp_from_ip(&tcp_pkt, ip).unwrap();
        assert_eq!(info.src_port, 443);
        assert_eq!(info.dst_key.dst_port, 50000);
        assert_eq!(info.dst_key.dst_ip, dst);
        assert_eq!(info.dst_key.is_ipv6, 1);
        assert_eq!(info.tcp_offset, 56);
        assert_eq!(info.payload_offset, 56 + 32);
        assert_eq!(info.payload_len, 4);
        assert_eq!(info.seq, 0x1122_3344);
        assert_eq!(info.tcp_flags, 0x02);
        assert_ne!(info.flow_hash, 0);
    }

    #[test]
    fn parse_ipv6_extension_header_walk_is_bounded_at_eight() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&443u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&50000u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02;

        // Exactly eight extension headers still leave the TCP header reachable.
        let eight = ipv6_with_ext_headers(src, dst, 8, IPPROTO_TCP, &tcp);
        let ip8 = parse_ip_packet(&eight).unwrap();
        assert_eq!(ip8.l4_offset, 40 + 8 * 8);
        assert_eq!(ip8.proto, IPPROTO_TCP);
        assert!(!ip8.is_fragmented);
        assert!(parse_tcp_from_ip(&eight, ip8).is_some());

        // A ninth extension header exhausts the walk; L4 parsing stops.
        let nine = ipv6_with_ext_headers(src, dst, 9, IPPROTO_TCP, &tcp);
        let ip9 = parse_ip_packet(&nine).unwrap();
        assert_eq!(ip9.l4_offset, 40 + 8 * 8);
        assert_eq!(ip9.proto, 0, "ninth header is still Hop-by-Hop");
        assert!(!ip9.is_fragmented);
        assert!(parse_tcp_from_ip(&nine, ip9).is_none());
        assert_eq!(udp_dst_port(&nine, ip9), None);

        // A Fragment header as header #9 is beyond the bounded walk: protocol 44
        // is reported, but the fragment is not classified as fragmented.
        let mut frag_l4 = vec![0u8; 8 + 20];
        frag_l4[0] = IPPROTO_TCP;
        frag_l4[2..4].copy_from_slice(&0x0001u16.to_be_bytes());
        frag_l4[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        frag_l4[8..].copy_from_slice(&tcp);
        let frag_after_ext = ipv6_with_ext_headers(src, dst, 8, 44, &frag_l4);
        let ipf = parse_ip_packet(&frag_after_ext).unwrap();
        assert_eq!(ipf.proto, 44);
        assert_eq!(ipf.l4_offset, 40 + 8 * 8);
        assert!(
            !ipf.is_fragmented,
            "bounded walk does not inspect fragment header #9"
        );
        assert!(parse_tcp_from_ip(&frag_after_ext, ipf).is_none());
    }

    #[test]
    fn parse_ipv6_atomic_and_non_initial_fragment_boundaries() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
        ];

        let mut tcp = vec![0u8; 20 + 4];
        tcp[0..2].copy_from_slice(&443u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&50000u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[20..].copy_from_slice(b"data");

        let mut frag = vec![0u8; 8 + tcp.len()];
        frag[0] = IPPROTO_TCP;
        frag[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        frag[8..].copy_from_slice(&tcp);

        // Atomic fragment: M=0, offset=0. It is not treated as fragmented.
        frag[2..4].copy_from_slice(&0x0000u16.to_be_bytes());
        let atomic = ipv6_with_ext_headers(src, dst, 0, 44, &frag);
        let ip_atomic = parse_ip_packet(&atomic).unwrap();
        assert!(!ip_atomic.is_fragmented);
        assert_eq!(ip_atomic.frag_off, 0);
        assert_eq!(ip_atomic.proto, IPPROTO_TCP);
        assert_eq!(ip_atomic.l4_offset, 48);
        let tcp_info = parse_tcp_from_ip(&atomic, ip_atomic).unwrap();
        assert_eq!(tcp_info.src_port, 443);
        assert_eq!(tcp_info.payload_len, 4);

        // Initial fragment: M=1, offset=0. Flagged, but L4 is still visible.
        frag[2..4].copy_from_slice(&0x0001u16.to_be_bytes());
        let first = ipv6_with_ext_headers(src, dst, 0, 44, &frag);
        let ip_first = parse_ip_packet(&first).unwrap();
        assert!(ip_first.is_fragmented);
        assert_eq!(ip_first.frag_off, 0);
        assert_eq!(ip_first.proto, IPPROTO_TCP);
        assert_eq!(ip_first.l4_offset, 48);
        assert!(parse_tcp_from_ip(&first, ip_first).is_some());

        // Non-initial fragment: offset != 0. No L4 header is exposed.
        frag[2..4].copy_from_slice(&0x0008u16.to_be_bytes());
        let non_initial = ipv6_with_ext_headers(src, dst, 0, 44, &frag);
        let ip_non_initial = parse_ip_packet(&non_initial).unwrap();
        assert!(ip_non_initial.is_fragmented);
        assert_eq!(ip_non_initial.frag_off, 1);
        assert_eq!(ip_non_initial.proto, 44);
        assert_eq!(ip_non_initial.l4_offset, 40);
        assert!(parse_tcp_from_ip(&non_initial, ip_non_initial).is_none());
        assert_eq!(udp_dst_port(&non_initial, ip_non_initial), None);
    }
}
