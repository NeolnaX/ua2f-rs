use ua2f_common::FlowKey;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_RST: u8 = 0x04;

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

/// Parses a raw IPv4 or IPv6 packet from NFQUEUE (`NFQA_PAYLOAD`) and locates the TCP header & payload.
pub fn parse_tcp_packet(buf: &[u8]) -> Option<TcpPacketInfo> {
    if buf.is_empty() {
        return None;
    }
    let version = buf[0] >> 4;
    match version {
        4 => parse_ipv4_tcp(buf),
        6 => parse_ipv6_tcp(buf),
        _ => None,
    }
}

fn parse_ipv4_tcp(buf: &[u8]) -> Option<TcpPacketInfo> {
    if buf.len() < 20 {
        return None;
    }
    let ihl = ((buf[0] & 0x0f) as usize) * 4;
    if ihl < 20 || buf.len() < ihl {
        return None;
    }
    if buf[9] != 6 {
        // Not IPPROTO_TCP
        return None;
    }
    let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let ip_end = if total_len >= ihl && total_len <= buf.len() {
        total_len
    } else {
        buf.len()
    };

    let tcp_offset = ihl;
    if ip_end < tcp_offset + 20 {
        return None;
    }
    let data_offset = ((buf[tcp_offset + 12] >> 4) as usize) * 4;
    if data_offset < 20 || ip_end < tcp_offset + data_offset {
        return None;
    }

    let dst_ip = [buf[16], buf[17], buf[18], buf[19]];
    let src_port = u16::from_be_bytes([buf[tcp_offset], buf[tcp_offset + 1]]);
    let dst_port = u16::from_be_bytes([buf[tcp_offset + 2], buf[tcp_offset + 3]]);
    let mut tuple_bytes = [0u8; 12];
    tuple_bytes[0..8].copy_from_slice(&buf[12..20]);
    tuple_bytes[8..12].copy_from_slice(&buf[tcp_offset..tcp_offset + 4]);
    let flow_hash = hash_flow_bytes(&tuple_bytes);
    let seq = u32::from_be_bytes([
        buf[tcp_offset + 4],
        buf[tcp_offset + 5],
        buf[tcp_offset + 6],
        buf[tcp_offset + 7],
    ]);
    let tcp_flags = buf[tcp_offset + 13];
    let payload_offset = tcp_offset + data_offset;
    let payload_len = ip_end - payload_offset;

    Some(TcpPacketInfo {
        dst_key: FlowKey::ipv4(dst_ip, dst_port),
        src_port,
        flow_hash,
        tcp_offset,
        payload_offset,
        payload_len,
        seq,
        tcp_flags,
    })
}

fn parse_ipv6_tcp(buf: &[u8]) -> Option<TcpPacketInfo> {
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
            6 => break, // IPPROTO_TCP
            0 | 43 | 60 => {
                // Hop-by-Hop, Routing, Destination Options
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
                // Fragment header (8 bytes)
                if ip_end < offset + 8 {
                    return None;
                }
                next_hdr = buf[offset];
                offset += 8;
            }
            _ => return None,
        }
    }
    if next_hdr != 6 || ip_end < offset + 20 {
        return None;
    }

    let tcp_offset = offset;
    let data_offset = ((buf[tcp_offset + 12] >> 4) as usize) * 4;
    if data_offset < 20 || ip_end < tcp_offset + data_offset {
        return None;
    }

    let mut dst_ip = [0u8; 16];
    dst_ip.copy_from_slice(&buf[24..40]);
    let src_port = u16::from_be_bytes([buf[tcp_offset], buf[tcp_offset + 1]]);
    let dst_port = u16::from_be_bytes([buf[tcp_offset + 2], buf[tcp_offset + 3]]);
    let mut tuple_bytes = [0u8; 36];
    tuple_bytes[0..32].copy_from_slice(&buf[8..40]);
    tuple_bytes[32..36].copy_from_slice(&buf[tcp_offset..tcp_offset + 4]);
    let flow_hash = hash_flow_bytes(&tuple_bytes);
    let seq = u32::from_be_bytes([
        buf[tcp_offset + 4],
        buf[tcp_offset + 5],
        buf[tcp_offset + 6],
        buf[tcp_offset + 7],
    ]);
    let tcp_flags = buf[tcp_offset + 13];
    let payload_offset = tcp_offset + data_offset;
    let payload_len = ip_end - payload_offset;

    Some(TcpPacketInfo {
        dst_key: FlowKey::ipv6(dst_ip, dst_port),
        src_port,
        flow_hash,
        tcp_offset,
        payload_offset,
        payload_len,
        seq,
        tcp_flags,
    })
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
}
