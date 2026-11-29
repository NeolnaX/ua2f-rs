/// RFC 1624 incremental TCP/UDP checksum update for in-place equal-length byte replacement.
///
/// Given a packet slice where TCP header starts at `tcp_offset` (checksum field at `tcp_offset + 16..18`),
/// and a payload modification range `abs_start..abs_start + old_bytes.len()` inside the TCP segment
/// (so relative offset from `tcp_offset` is `rel_offset = abs_start - tcp_offset`),
/// updates the 16-bit one's-complement checksum in O(modified_len) time.
pub fn update_tcp_checksum_incremental(
    packet: &mut [u8],
    tcp_offset: usize,
    rel_offset: usize,
    old_bytes: &[u8],
    new_bytes: &[u8],
) {
    debug_assert_eq!(old_bytes.len(), new_bytes.len());
    if old_bytes.is_empty() || packet.len() < tcp_offset + 18 {
        return;
    }

    let old_csum = u16::from_be_bytes([packet[tcp_offset + 16], packet[tcp_offset + 17]]);
    // RFC 1624 Eq. 3: HC' = ~(~HC + ~m + m')
    // Maintain running 32-bit one's complement accumulator of ~HC.
    let mut sum: u32 = (!old_csum) as u32;

    let mut i = 0usize;
    let len = old_bytes.len();

    // If starting at an odd byte offset within the TCP segment, align to even boundary first.
    if (rel_offset & 1) == 1 {
        let old_w = old_bytes[0] as u16;
        let new_w = new_bytes[0] as u16;
        sum += (!old_w) as u32 + new_w as u32;
        i = 1;
    }

    // Process aligned 16-bit words.
    while i + 1 < len {
        let old_w = u16::from_be_bytes([old_bytes[i], old_bytes[i + 1]]);
        let new_w = u16::from_be_bytes([new_bytes[i], new_bytes[i + 1]]);
        sum += (!old_w) as u32 + new_w as u32;
        i += 2;
    }

    // Trailing single byte at an even offset (occupies high byte of a 16-bit big-endian word).
    if i < len {
        let old_w = (old_bytes[i] as u16) << 8;
        let new_w = (new_bytes[i] as u16) << 8;
        sum += (!old_w) as u32 + new_w as u32;
    }

    // Fold carries into 16 bits.
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    let mut new_csum = !(sum as u16);
    // RFC 1624: avoid -0 (0xFFFF) representation when sum == 0xFFFF -> !sum == 0x0000.
    // In TCP, 0x0000 is valid (actually 0xFFFF is -0; 0x0000 means sum was 0xFFFF which is +0).
    // Standard RFC 1624 Eq. 3 naturally produces 0x0000 instead of 0xFFFF when sum folds to 0xFFFF,
    // except if initial sum was 0x0000 -> !0 = 0xFFFF. For TCP, both are equivalent in verification,
    // and RFC 1624 Eq. 3 (`~(~HC + ~m + m')`) is exact.
    if new_csum == 0xffff {
        new_csum = 0x0000;
    }

    let bytes = new_csum.to_be_bytes();
    packet[tcp_offset + 16] = bytes[0];
    packet[tcp_offset + 17] = bytes[1];
}

/// RFC 1624 incremental IPv4 header checksum update for a 16-bit aligned field.
pub fn update_ipv4_checksum_u16(iph: &mut [u8], old_word: u16, new_word: u16) {
    if iph.len() < 12 || old_word == new_word {
        return;
    }
    let old_csum = u16::from_be_bytes([iph[10], iph[11]]);
    let mut sum = (!old_csum) as u32 + (!old_word) as u32 + new_word as u32;
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let mut new_csum = !(sum as u16);
    if new_csum == 0xffff {
        new_csum = 0x0000;
    }
    let bytes = new_csum.to_be_bytes();
    iph[10] = bytes[0];
    iph[11] = bytes[1];
}

pub fn compute_ipv4_header_checksum(iph: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < iph.len() {
        let w = if i == 10 {
            0u16
        } else {
            u16::from_be_bytes([iph[i], iph[i + 1]])
        };
        sum += w as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let c = !(sum as u16);
    if c == 0xffff {
        0
    } else {
        c
    }
}

pub fn compute_tcp_checksum_ipv4(src: [u8; 4], dst: [u8; 4], tcp_seg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += 6u32;
    sum += tcp_seg.len() as u32;
    finish_tcp_checksum(sum, tcp_seg)
}

pub fn compute_tcp_checksum_ipv6(src: &[u8; 16], dst: &[u8; 16], tcp_seg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in src.chunks_exact(2) {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    for pair in dst.chunks_exact(2) {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    sum += (tcp_seg.len() as u32) >> 16;
    sum += (tcp_seg.len() as u32) & 0xffff;
    sum += 6u32;
    finish_tcp_checksum(sum, tcp_seg)
}

fn finish_tcp_checksum(mut sum: u32, tcp_seg: &[u8]) -> u16 {
    let mut i = 0;
    while i + 1 < tcp_seg.len() {
        let w = if i == 16 {
            0u16
        } else {
            u16::from_be_bytes([tcp_seg[i], tcp_seg[i + 1]])
        };
        sum += w as u32;
        i += 2;
    }
    if i < tcp_seg.len() {
        sum += ((tcp_seg[i] as u16) << 8) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let c = !(sum as u16);
    if c == 0xffff {
        0
    } else {
        c
    }
}

#[cfg(test)]
fn full_tcp_checksum_ipv4(src: [u8; 4], dst: [u8; 4], tcp_seg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += 6u32; // IPPROTO_TCP
    sum += tcp_seg.len() as u32;

    let mut i = 0;
    while i + 1 < tcp_seg.len() {
        let w = if i == 16 {
            0u16
        } else {
            u16::from_be_bytes([tcp_seg[i], tcp_seg[i + 1]])
        };
        sum += w as u32;
        i += 2;
    }
    if i < tcp_seg.len() {
        sum += ((tcp_seg[i] as u16) << 8) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let c = !(sum as u16);
    if c == 0xffff {
        0
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_matches_full_for_all_alignments_and_lengths() {
        let src = [10, 10, 1, 2];
        let dst = [10, 10, 2, 2];
        let base_payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) TestAgent/1.23\r\nConnection: close\r\n\r\n";

        for extra_pad in 0..4usize {
            let mut pkt = vec![0u8; 20 + 20 + base_payload.len() + extra_pad];
            pkt[0] = 0x45;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&src);
            pkt[16..20].copy_from_slice(&dst);
            // TCP header at offset 20
            pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&8080u16.to_be_bytes());
            pkt[32] = 0x50; // data offset = 5 words (20 bytes)
            pkt[40..40 + base_payload.len()].copy_from_slice(base_payload);

            let init_csum = full_tcp_checksum_ipv4(src, dst, &pkt[20..]);
            pkt[36..38].copy_from_slice(&init_csum.to_be_bytes());

            // Try mutating various slices (even/odd start, even/odd length, 1 byte, full UA)
            for &(start, len) in &[
                (10, 1),
                (11, 1),
                (10, 2),
                (11, 2),
                (11, 3),
                (58, 46),
                (59, 45),
                (0, base_payload.len()),
            ] {
                let mut test_pkt = pkt.clone();
                let abs_start = 40 + start;
                let old_bytes = test_pkt[abs_start..abs_start + len].to_vec();
                let new_bytes = vec![b'F'; len];
                test_pkt[abs_start..abs_start + len].copy_from_slice(&new_bytes);
                update_tcp_checksum_incremental(
                    &mut test_pkt,
                    20,
                    20 + start,
                    &old_bytes,
                    &new_bytes,
                );

                let inc_csum = u16::from_be_bytes([test_pkt[36], test_pkt[37]]);
                let full_csum = full_tcp_checksum_ipv4(src, dst, &test_pkt[20..]);
                assert_eq!(
                    inc_csum, full_csum,
                    "mismatch for extra_pad={extra_pad}, start={start}, len={len}"
                );
            }
        }
    }

    fn ones_complement_verify(words_bytes: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < words_bytes.len() {
            sum += u16::from_be_bytes([words_bytes[i], words_bytes[i + 1]]) as u32;
            i += 2;
        }
        if i < words_bytes.len() {
            sum += ((words_bytes[i] as u16) << 8) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    #[test]
    fn ipv4_header_checksum_known_vector_and_validation() {
        let mut iph = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let csum = compute_ipv4_header_checksum(&iph);
        assert_eq!(csum, 0xb861);

        iph[10..12].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(compute_ipv4_header_checksum(&iph), 0xb861);
        assert_eq!(ones_complement_verify(&iph), 0xffff);
    }

    #[test]
    fn update_ipv4_checksum_u16_matches_full_recompute() {
        let mut iph = [
            0x45, 0x00, 0x00, 0x34, 0x12, 0x34, 0x40, 0x00, 0x80, 0x06, 0x00, 0x00, 192, 168, 1,
            10, 93, 184, 216, 34,
        ];
        let init = compute_ipv4_header_checksum(&iph);
        iph[10..12].copy_from_slice(&init.to_be_bytes());

        // Zero IPID
        let old_id = u16::from_be_bytes([iph[4], iph[5]]);
        iph[4..6].copy_from_slice(&[0, 0]);
        update_ipv4_checksum_u16(&mut iph, old_id, 0);
        assert_eq!(
            u16::from_be_bytes([iph[10], iph[11]]),
            compute_ipv4_header_checksum(&iph)
        );

        // Rewrite TTL
        let old_word = u16::from_be_bytes([iph[8], iph[9]]);
        iph[8] = 64;
        let new_word = u16::from_be_bytes([iph[8], iph[9]]);
        update_ipv4_checksum_u16(&mut iph, old_word, new_word);
        assert_eq!(
            u16::from_be_bytes([iph[10], iph[11]]),
            compute_ipv4_header_checksum(&iph)
        );

        // Carry boundary 0xffff -> 0x0000 and no-op
        iph[4..6].copy_from_slice(&0xffffu16.to_be_bytes());
        let c_before = compute_ipv4_header_checksum(&iph);
        iph[10..12].copy_from_slice(&c_before.to_be_bytes());
        iph[4..6].copy_from_slice(&[0, 0]);
        update_ipv4_checksum_u16(&mut iph, 0xffff, 0x0000);
        assert_eq!(
            u16::from_be_bytes([iph[10], iph[11]]),
            compute_ipv4_header_checksum(&iph)
        );

        let snapshot = iph;
        update_ipv4_checksum_u16(&mut iph, 0x1234, 0x1234);
        assert_eq!(iph, snapshot);

        let mut short = [1u8; 8];
        update_ipv4_checksum_u16(&mut short, 1, 2);
        assert_eq!(short, [1u8; 8]);
    }

    #[test]
    fn compute_tcp_checksum_ipv4_even_and_odd_payloads() {
        let src = [192, 168, 1, 10];
        let dst = [93, 184, 216, 34];
        for payload in [b"GET / HTTP/1.1".as_slice(), b"GET / HTTP/1.1\r".as_slice()] {
            let mut tcp = vec![0u8; 20 + payload.len()];
            tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
            tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
            tcp[12] = 0x50;
            tcp[13] = 0x18;
            tcp[16..18].copy_from_slice(&[0xaa, 0x55]); // must be ignored
            tcp[20..].copy_from_slice(payload);

            let csum = compute_tcp_checksum_ipv4(src, dst, &tcp);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());

            let mut pseudo_and_tcp = Vec::new();
            pseudo_and_tcp.extend_from_slice(&src);
            pseudo_and_tcp.extend_from_slice(&dst);
            pseudo_and_tcp.extend_from_slice(&[0, 6]);
            pseudo_and_tcp.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
            pseudo_and_tcp.extend_from_slice(&tcp);
            assert_eq!(ones_complement_verify(&pseudo_and_tcp), 0xffff);
        }
    }

    #[test]
    fn compute_tcp_checksum_ipv6_and_incremental_update() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [
            0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        for payload in [b"HelloWorld".as_slice(), b"HelloWorld!".as_slice()] {
            let mut pkt = vec![0u8; 40 + 20 + payload.len()];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
            pkt[6] = 6;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&src);
            pkt[24..40].copy_from_slice(&dst);
            pkt[40..42].copy_from_slice(&50000u16.to_be_bytes());
            pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
            pkt[52] = 0x50;
            pkt[53] = 0x18;
            pkt[60..].copy_from_slice(payload);

            let csum = compute_tcp_checksum_ipv6(&src, &dst, &pkt[40..]);
            pkt[56..58].copy_from_slice(&csum.to_be_bytes());

            let mut pseudo_and_tcp = Vec::new();
            pseudo_and_tcp.extend_from_slice(&src);
            pseudo_and_tcp.extend_from_slice(&dst);
            pseudo_and_tcp.extend_from_slice(&(pkt[40..].len() as u32).to_be_bytes());
            pseudo_and_tcp.extend_from_slice(&[0, 0, 0, 6]);
            pseudo_and_tcp.extend_from_slice(&pkt[40..]);
            assert_eq!(ones_complement_verify(&pseudo_and_tcp), 0xffff);

            let old_b = pkt[60..65].to_vec();
            let new_b = b"FFFFF";
            pkt[60..65].copy_from_slice(new_b);
            update_tcp_checksum_incremental(&mut pkt, 40, 20, &old_b, new_b);
            assert_eq!(
                u16::from_be_bytes([pkt[56], pkt[57]]),
                compute_tcp_checksum_ipv6(&src, &dst, &pkt[40..])
            );
        }
    }
}
