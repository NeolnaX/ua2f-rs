//! Regression tests for review findings around IPv4/IPv6 fragmentation,
//! RFC 6864 IPID handling, desync inject/reorder safety, and UA-safe splitting.
//!
//! These tests live outside the production modules so every fix is exercised
//! through the same public crate APIs that `main.rs` uses.

use smallvec::SmallVec;
use ua2f_common::{PacketConfig, DESYNC_MAX_PORTS};

use crate::checksum::{
    compute_ipv4_header_checksum, compute_tcp_checksum_ipv4, compute_tcp_checksum_ipv6,
};
use crate::http_dfa::{
    fill_ua_replacement, scan_stateless, FlowVerdict, HttpStreamDfa, UaSpan,
};
use crate::l3_desync::{
    apply_l3_l4_mutations, build_desync_inject_packet, build_desync_reorder_second_half,
    choose_desync_split_point, is_intranet_dst, truncate_desync_reorder_first_half, RawInjector,
};
use crate::netlink::NfqSocket;
use crate::packet::{parse_ip_packet, parse_tcp_from_ip, udp_dst_port};
use crate::{parse_desync_ports, resolve_verdict_after_reorder};

const SRC_V4: [u8; 4] = [192, 168, 1, 10];
const DST_V4: [u8; 4] = [93, 184, 216, 34];
const SERVER_V6: [u8; 16] = [
    0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 2,
];
const CLIENT_V6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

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

fn udp_segment(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = vec![0u8; 8 + payload.len()];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    udp
}

fn ipv4_packet(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    frag_field: u16,
    id: u16,
    l4: &[u8],
) -> Vec<u8> {
    let total_len = 20 + l4.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&frag_field.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..].copy_from_slice(l4);
    let ip_csum = compute_ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt
}

fn ipv6_packet(src: [u8; 16], dst: [u8; 16], next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 40 + payload.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt[6] = next_header;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src);
    pkt[24..40].copy_from_slice(&dst);
    pkt[40..].copy_from_slice(payload);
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
    ipv6_packet(src, dst, 44, &fragment)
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
    let tcp = tcp_segment(443, 50000, 2000, 1001, 0x12, 64240, &[], &[]);
    let mut pkt = ipv4_packet(src, dst, 6, frag_field, 0x1234, &tcp);
    set_tcp4_checksum(&mut pkt, 20, src, dst);
    pkt
}

fn synack_v6(src: [u8; 16], dst: [u8; 16], frag_field: Option<u16>) -> Vec<u8> {
    let tcp = tcp_segment(443, 50000, 3000, 4001, 0x12, 64240, &[], &[]);
    let mut pkt = match frag_field {
        Some(ff) => ipv6_fragment_packet(src, dst, ff, 6, &tcp),
        None => ipv6_packet(src, dst, 6, &tcp),
    };
    let tcp_offset = if frag_field.is_some() { 48 } else { 40 };
    set_tcp6_checksum(&mut pkt, tcp_offset, src, dst);
    pkt
}

fn tcp_ack_v4(payload: &[u8], frag_field: u16) -> Vec<u8> {
    let tcp = tcp_segment(50000, 80, 1000, 2000, 0x18, 64240, &[], payload);
    let mut pkt = ipv4_packet(SRC_V4, DST_V4, 6, frag_field, 0x2345, &tcp);
    set_tcp4_checksum(&mut pkt, 20, SRC_V4, DST_V4);
    pkt
}

fn tcp_ack_v6(payload: &[u8]) -> Vec<u8> {
    let tcp = tcp_segment(50000, 80, 2000, 3000, 0x18, 64240, &[], payload);
    let mut pkt = ipv6_fragment_packet(SERVER_V6, CLIENT_V6, 0x0001, 6, &tcp);
    set_tcp6_checksum(&mut pkt, 48, SERVER_V6, CLIENT_V6);
    pkt
}

// ---------------------------------------------------------------------------
// IPv4 fragmentation + RFC 6864 IPID rules
// ---------------------------------------------------------------------------

#[test]
fn ipv4_ipid_zero_requires_df_without_mf_or_fragment_offset() {
    // (frag_field, expected is_fragmented, expected frag_off, IPID must be zeroed)
    let cases = [
        (0x0000u16, false, 0u16, false), // DF=0
        (0x2000u16, true, 0, false),     // MF=1
        (0x4001u16, true, 1, false),     // DF=1 + non-zero fragment offset
        (0x6000u16, true, 0, false),     // DF=1 + MF=1
        (0x4000u16, false, 0, true),     // DF=1, MF=0, fragment offset 0
    ];

    for (frag_field, expected_fragmented, expected_frag_off, should_zero) in cases {
        let l4 = udp_segment(12345, 53, b"dns");
        let mut pkt = ipv4_packet(SRC_V4, DST_V4, 17, frag_field, 0x5a5a, &l4);
        let ip = parse_ip_packet(&pkt).expect("valid IPv4 packet");
        assert_eq!(
            ip.frag_off, expected_frag_off,
            "frag_field={frag_field:#06x}"
        );
        assert_eq!(
            ip.is_fragmented, expected_fragmented,
            "frag_field={frag_field:#06x}"
        );

        let pcfg = PacketConfig {
            ipid_zero: 1,
            ..Default::default()
        };
        let res = apply_l3_l4_mutations(&mut pkt, ip, &pcfg);
        let new_id = u16::from_be_bytes([pkt[4], pkt[5]]);
        if should_zero {
            assert_eq!(new_id, 0, "DF-only packet must have IPID zeroed");
            assert!(res.ipid_zeroed);
            assert_eq!(
                u16::from_be_bytes([pkt[10], pkt[11]]),
                compute_ipv4_header_checksum(&pkt[..20]),
                "IPID zeroing must keep the IPv4 header checksum valid"
            );
        } else {
            assert_eq!(
                new_id, 0x5a5a,
                "IPID must not be zeroed for frag_field={frag_field:#06x}"
            );
            assert!(!res.ipid_zeroed);
        }
    }
}

#[test]
fn ipv4_non_initial_fragment_skips_l4_and_tcp_syn_mutations() {
    // Fragment offset 1 (8-byte units), MF=0: not the first fragment.
    let frag_field = 0x0001u16;

    let udp = udp_segment(12345, 443, b"payload");
    let udp_pkt = ipv4_packet(SRC_V4, DST_V4, 17, frag_field, 0x1111, &udp);
    let udp_ip = parse_ip_packet(&udp_pkt).expect("valid IPv4 UDP fragment");
    assert_eq!(udp_ip.frag_off, 1);
    assert!(udp_ip.is_fragmented);
    assert_eq!(udp_dst_port(&udp_pkt, udp_ip), None);
    assert!(parse_tcp_from_ip(&udp_pkt, udp_ip).is_none());

    // A non-initial TCP fragment whose data happens to look like a SYN with a
    // timestamp option must not be parsed or rewritten.
    let ts_option = [
        1u8, 1, 8, 10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    ];
    let tcp = tcp_segment(40000, 80, 777, 0, 0x02, 64240, &ts_option, &[]);
    let mut tcp_pkt = ipv4_packet(SRC_V4, DST_V4, 6, frag_field, 0x2222, &tcp);
    set_tcp4_checksum(&mut tcp_pkt, 20, SRC_V4, DST_V4);
    let tcp_ip = parse_ip_packet(&tcp_pkt).expect("valid IPv4 TCP fragment");
    assert_eq!(tcp_ip.frag_off, 1);
    assert!(parse_tcp_from_ip(&tcp_pkt, tcp_ip).is_none());

    let window_before = u16::from_be_bytes([tcp_pkt[34], tcp_pkt[35]]);
    let ts_before = tcp_pkt[40..52].to_vec();
    let pcfg = PacketConfig {
        ttl: 64,
        ipid_zero: 1,
        tcp_ts_clear: 1,
        tcp_init_window: 65535,
        ..Default::default()
    };
    let res = apply_l3_l4_mutations(&mut tcp_pkt, tcp_ip, &pcfg);

    assert!(!res.tcp_win_rewritten);
    assert!(!res.tcp_ts_cleared);
    assert!(!res.ipid_zeroed, "non-initial fragments keep their IPID");
    assert_eq!(
        u16::from_be_bytes([tcp_pkt[34], tcp_pkt[35]]),
        window_before
    );
    assert_eq!(&tcp_pkt[40..52], ts_before.as_slice());
}

// ---------------------------------------------------------------------------
// IPv6 fragmentation
// ---------------------------------------------------------------------------

#[test]
fn ipv6_initial_fragment_m1_is_flagged_and_rejected_by_desync() {
    let payload = b"GET /frag HTTP/1.1\r\nX";
    let pkt = tcp_ack_v6(payload);
    let ip = parse_ip_packet(&pkt).expect("valid IPv6 first fragment");
    assert!(ip.is_ipv6);
    assert_eq!(ip.frag_off, 0);
    assert!(
        ip.is_fragmented,
        "IPv6 first fragment with M=1 must be flagged"
    );
    assert_eq!(ip.l4_offset, 48);

    // First fragments still expose L4 for normal parsing...
    assert!(parse_tcp_from_ip(&pkt, ip).is_some());

    // ...but desync reorder/inject must reject the whole datagram.
    let split = payload.len() / 2;
    let mut second_buf = Vec::new();
    assert!(build_desync_reorder_second_half(
        &pkt,
        ip,
        48,
        68,
        payload.len(),
        split,
        &mut second_buf
    )
    .is_none());
    let mut mutable = pkt.clone();
    assert!(
        truncate_desync_reorder_first_half(&mut mutable, ip, 48, 68, payload.len(), split)
            .is_none()
    );

    let synack = synack_v6(SERVER_V6, CLIENT_V6, Some(0x0001));
    let synack_ip = parse_ip_packet(&synack).expect("valid IPv6 SYN-ACK fragment");
    assert!(synack_ip.is_fragmented);
    let mut out = [0u8; 128];
    assert!(build_desync_inject_packet(&synack, synack_ip, 3, &mut out).is_none());

    // IPv4 MF=1 first fragments are rejected for the same reason.
    let v4_pkt = tcp_ack_v4(payload, 0x2000);
    let v4_ip = parse_ip_packet(&v4_pkt).expect("valid IPv4 first fragment");
    assert!(v4_ip.is_fragmented);
    assert_eq!(v4_ip.frag_off, 0);
    assert!(build_desync_reorder_second_half(
        &v4_pkt,
        v4_ip,
        20,
        40,
        payload.len(),
        split,
        &mut second_buf
    )
    .is_none());
    let mut v4_mutable = v4_pkt.clone();
    assert!(truncate_desync_reorder_first_half(
        &mut v4_mutable,
        v4_ip,
        20,
        40,
        payload.len(),
        split
    )
    .is_none());

    let v4_synack = synack_v4(DST_V4, SRC_V4, 0x2000);
    let v4_synack_ip = parse_ip_packet(&v4_synack).unwrap();
    assert!(v4_synack_ip.is_fragmented);
    assert!(build_desync_inject_packet(&v4_synack, v4_synack_ip, 3, &mut out).is_none());
}

#[test]
fn ipv6_non_initial_fragment_keeps_l3_only() {
    let garbage = vec![0u8; 20];
    let pkt = ipv6_fragment_packet(SERVER_V6, CLIENT_V6, 0x0008, 6, &garbage);
    let ip = parse_ip_packet(&pkt).expect("valid IPv6 non-initial fragment");
    assert!(ip.is_ipv6);
    assert_eq!(ip.frag_off, 1);
    assert!(ip.is_fragmented);
    assert_eq!(ip.proto, 44, "non-initial fragment must not expose next L4");
    assert!(parse_tcp_from_ip(&pkt, ip).is_none());
    assert_eq!(udp_dst_port(&pkt, ip), None);
}

#[test]
fn malformed_ipv4_total_len_below_ihl_is_rejected() {
    let l4 = udp_segment(12345, 53, b"x");
    let mut pkt = ipv4_packet(SRC_V4, DST_V4, 17, 0, 0x3333, &l4);
    assert!(parse_ip_packet(&pkt).is_some());

    // IHL is 5 words (20 bytes); anything below that is malformed.
    pkt[2..4].copy_from_slice(&10u16.to_be_bytes());
    assert!(parse_ip_packet(&pkt).is_none());

    pkt[2..4].copy_from_slice(&19u16.to_be_bytes());
    assert!(parse_ip_packet(&pkt).is_none());

    pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
    assert!(parse_ip_packet(&pkt).is_some());
}

// ---------------------------------------------------------------------------
// Desync inject safety
// ---------------------------------------------------------------------------

#[test]
fn build_desync_inject_packet_uses_badsum_and_clamps_ttl_ipv4() {
    let synack = synack_v4(DST_V4, SRC_V4, 0x4000);
    let ip = parse_ip_packet(&synack).expect("valid IPv4 SYN-ACK");
    let mut out = [0u8; 128];

    let (len, is_ipv6, dst) =
        build_desync_inject_packet(&synack, ip, 3, &mut out).expect("inject packet");
    assert!(!is_ipv6);
    assert_eq!(&dst[..4], &DST_V4);
    assert_eq!(out[8], 3);
    assert_eq!(&out[40..len], b"GET / HTTP/1.1\r\n");

    // Corrupted TCP checksum (badsum), but a valid IPv4 header checksum.
    let correct = compute_tcp_checksum_ipv4(SRC_V4, DST_V4, &out[20..len]);
    let got = u16::from_be_bytes([out[36], out[37]]);
    assert_ne!(got, correct, "inject TCP checksum must deliberately be bad");
    assert_ne!(got, 0, "inject TCP checksum must not be zero");
    assert_eq!(
        u16::from_be_bytes([out[10], out[11]]),
        compute_ipv4_header_checksum(&out[..20]),
        "IPv4 header checksum must stay valid"
    );

    // TTL is clamped to 8, while zero still means the default of 3.
    build_desync_inject_packet(&synack, ip, 9, &mut out).unwrap();
    assert_eq!(out[8], 8);
    build_desync_inject_packet(&synack, ip, 255, &mut out).unwrap();
    assert_eq!(out[8], 8);
    build_desync_inject_packet(&synack, ip, 0, &mut out).unwrap();
    assert_eq!(out[8], 3);
}

#[test]
fn build_desync_inject_packet_uses_badsum_ipv6_and_clamps_ttl() {
    let synack = synack_v6(SERVER_V6, CLIENT_V6, None);
    let ip = parse_ip_packet(&synack).expect("valid IPv6 SYN-ACK");
    let mut out = [0u8; 128];

    let (len, is_ipv6, dst) =
        build_desync_inject_packet(&synack, ip, 9, &mut out).expect("inject packet");
    assert!(is_ipv6);
    assert_eq!(dst, SERVER_V6);
    assert_eq!(out[7], 8);
    assert_eq!(&out[60..len], b"GET / HTTP/1.1\r\n");

    let correct = compute_tcp_checksum_ipv6(&CLIENT_V6, &SERVER_V6, &out[40..len]);
    let got = u16::from_be_bytes([out[56], out[57]]);
    assert_ne!(got, correct, "IPv6 inject TCP checksum must be bad");
    assert_ne!(got, 0);
}

#[test]
fn build_desync_inject_packet_rejects_loopback_unspecified_and_self() {
    let mut out = [0u8; 128];

    // The fake packet copies the SYN-ACK addresses verbatim, so both the
    // source (server) and destination (client) must be rejected symmetrically
    // when either lands in 0.0.0.0/8 or 127.0.0.0/8.
    let bad_v4 = [
        [0, 0, 0, 0],
        [0, 1, 2, 3],
        [0, 255, 255, 255],
        [127, 0, 0, 1],
        [127, 10, 20, 30],
        [127, 255, 255, 254],
    ];
    for src in bad_v4 {
        let pkt = synack_v4(src, SRC_V4, 0x4000);
        let ip = parse_ip_packet(&pkt).unwrap();
        assert!(
            build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
            "IPv4 loopback/unspecified source {src:?} must be rejected"
        );
    }
    for dst in bad_v4 {
        let pkt = synack_v4(DST_V4, dst, 0x4000);
        let ip = parse_ip_packet(&pkt).unwrap();
        assert!(
            build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
            "IPv4 loopback/unspecified destination {dst:?} must be rejected"
        );
    }

    let pkt = synack_v4(DST_V4, DST_V4, 0x4000);
    let ip = parse_ip_packet(&pkt).unwrap();
    assert!(
        build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
        "IPv4 self-injection must be rejected"
    );

    let mut loopback_v6 = [0u8; 16];
    loopback_v6[15] = 1;
    for src in [[0u8; 16], loopback_v6] {
        let pkt = synack_v6(src, CLIENT_V6, None);
        let ip = parse_ip_packet(&pkt).unwrap();
        assert!(
            build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
            "IPv6 loopback/unspecified source must be rejected"
        );
    }
    for dst in [[0u8; 16], loopback_v6] {
        let pkt = synack_v6(SERVER_V6, dst, None);
        let ip = parse_ip_packet(&pkt).unwrap();
        assert!(
            build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
            "IPv6 loopback/unspecified destination must be rejected"
        );
    }

    let pkt = synack_v6(SERVER_V6, SERVER_V6, None);
    let ip = parse_ip_packet(&pkt).unwrap();
    assert!(
        build_desync_inject_packet(&pkt, ip, 3, &mut out).is_none(),
        "IPv6 self-injection must be rejected"
    );
}

// ---------------------------------------------------------------------------
// UA-safe split point (P1-2: retransmitted second half must not leak UA)
// ---------------------------------------------------------------------------

fn locate_user_agent_value(
    payload: &[u8],
    spans: &SmallVec<[crate::http_dfa::UaSpan; 8]>,
) -> usize {
    let header = b"User-Agent: ";
    let header_pos = payload
        .windows(header.len())
        .position(|window| window == header)
        .expect("payload contains a User-Agent header");
    let value_start = header_pos + header.len();
    let span = spans
        .iter()
        .find(|span| span.offset == value_start)
        .expect("DFA span starts at the User-Agent value");
    span.offset + span.len
}

#[test]
fn choose_desync_split_point_bounds_and_ua_barrier() {
    assert_eq!(choose_desync_split_point(0, 0), None);
    assert_eq!(choose_desync_split_point(1, 0), None);
    assert_eq!(choose_desync_split_point(2, 0), Some(1));
    assert_eq!(choose_desync_split_point(20, 0), Some(10));
    assert_eq!(choose_desync_split_point(20, 6), Some(10));
    assert_eq!(choose_desync_split_point(20, 12), Some(12));
    assert_eq!(choose_desync_split_point(20, 20), None);
    assert_eq!(choose_desync_split_point(20, 21), None);

    // A UA value that reaches the very end leaves no safe split point.
    let payload = b"GET / HTTP/1.1\r\nUser-Agent: EndsAtPayloadEnd";
    let mut spans = SmallVec::new();
    scan_stateless(payload, &mut spans);
    let min_split = spans
        .iter()
        .map(|span| span.offset + span.len)
        .max()
        .unwrap();
    assert_eq!(min_split, payload.len());
    assert_eq!(choose_desync_split_point(payload.len(), min_split), None);
}

#[test]
fn choose_desync_split_point_keeps_entire_rewritten_ua_in_first_half() {
    let original_ua = b"Mozilla/5.0 SecretAgent/1.0";
    let replacement = b"ua2f-regression-agent";
    let payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0 SecretAgent/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n".to_vec();

    let mut spans = SmallVec::new();
    scan_stateless(&payload, &mut spans);
    assert!(!spans.is_empty(), "DFA must locate the User-Agent value");
    let ua_end = locate_user_agent_value(&payload, &spans);
    assert!(ua_end < payload.len(), "UA must end before the payload end");

    let split = choose_desync_split_point(payload.len(), ua_end)
        .expect("a split point exists after the UA");
    assert!(split >= ua_end, "split point must be at or after UA end");
    assert!(split < payload.len());

    let mut rewritten = payload.clone();
    for span in &spans {
        fill_ua_replacement(
            &mut rewritten[span.offset..span.offset + span.len],
            replacement,
            span.repl_offset,
        );
    }
    assert!(
        !rewritten
            .windows(original_ua.len())
            .any(|window| window == original_ua),
        "rewrite must remove the original UA value"
    );

    let tcp = tcp_segment(50000, 80, 1000, 2000, 0x18, 64240, &[], &rewritten);
    let mut pkt = ipv4_packet(SRC_V4, DST_V4, 6, 0x4000, 0x4567, &tcp);
    set_tcp4_checksum(&mut pkt, 20, SRC_V4, DST_V4);
    let ip = parse_ip_packet(&pkt).expect("valid rewritten HTTP packet");

    let mut second_buf = Vec::new();
    let second =
        build_desync_reorder_second_half(&pkt, ip, 20, 40, rewritten.len(), split, &mut second_buf)
            .expect("second half");
    let first_len =
        truncate_desync_reorder_first_half(&mut pkt, ip, 20, 40, rewritten.len(), split)
            .expect("first half");

    let first_payload = &pkt[40..first_len];
    let second_payload = &second_buf[40..second.pkt_len];

    // The retransmitted/injected second half must not leak the UA header/value.
    assert!(
        !second_payload
            .windows(b"User-Agent".len())
            .any(|window| window == b"User-Agent"),
        "second half must not contain the User-Agent header"
    );
    assert!(
        !second_payload
            .windows(original_ua.len())
            .any(|window| window == original_ua),
        "second half must not contain the original UA value"
    );

    // The first half must carry the complete rewritten UA value.
    let header = b"User-Agent: ";
    let header_pos = first_payload
        .windows(header.len())
        .position(|window| window == header)
        .expect("first half contains the User-Agent header");
    let value_start = header_pos + header.len();
    let ua_span = spans
        .iter()
        .find(|span| span.offset + span.len == ua_end)
        .expect("UA span ends at the computed barrier");
    let mut expected_value = vec![0u8; ua_span.len];
    fill_ua_replacement(&mut expected_value, replacement, ua_span.repl_offset);
    assert!(
        first_payload.len() >= value_start + expected_value.len(),
        "first half must include the entire rewritten UA value"
    );
    assert_eq!(
        &first_payload[value_start..value_start + expected_value.len()],
        expected_value.as_slice(),
        "first half must contain the complete rewritten UA value"
    );
    assert!(
        !first_payload
            .windows(original_ua.len())
            .any(|window| window == original_ua),
        "first half must not retain the original UA value"
    );

    assert_eq!(second.second_seq, 1000u32.wrapping_add(split as u32));
    let mut reassembled = first_payload.to_vec();
    reassembled.extend_from_slice(second_payload);
    assert_eq!(reassembled, rewritten);
}

#[test]
fn desync_reorder_rejects_out_of_range_split_points() {
    let payload = b"GET /split HTTP/1.1\r\nX";
    let mut pkt = tcp_ack_v4(payload, 0x4000);
    let ip = parse_ip_packet(&pkt).unwrap();
    let mut second_buf = Vec::new();

    for bad_split in [0usize, payload.len(), payload.len() + 1] {
        assert!(
            build_desync_reorder_second_half(
                &pkt,
                ip,
                20,
                40,
                payload.len(),
                bad_split,
                &mut second_buf,
            )
            .is_none(),
            "build must reject split_point={bad_split}"
        );
        assert!(
            truncate_desync_reorder_first_half(&mut pkt, ip, 20, 40, payload.len(), bad_split,)
                .is_none(),
            "truncate must reject split_point={bad_split}"
        );
    }

    let good_split = payload.len() / 2;
    assert!(build_desync_reorder_second_half(
        &pkt,
        ip,
        20,
        40,
        payload.len(),
        good_split,
        &mut second_buf,
    )
    .is_some());
}

// ---------------------------------------------------------------------------
// Raw injector availability
// ---------------------------------------------------------------------------

#[test]
fn raw_injector_supports_reports_available_socket_families() {
    // Raw sockets need CAP_NET_RAW; skip gracefully in unprivileged test runs.
    let Ok(injector) = RawInjector::open() else {
        return;
    };

    let supports_v4 = injector.supports(false);
    let supports_v6 = injector.supports(true);
    assert!(
        supports_v4 || supports_v6,
        "open() must leave at least one usable socket family"
    );
    assert_eq!(supports_v4, injector.supports(false));
    assert_eq!(supports_v6, injector.supports(true));

    // A family reported as unsupported must fail with NotConnected instead of
    // pretending to send, so the caller can fall back to NFQUEUE-only handling.
    if !supports_v4 {
        let err = injector
            .send_packet(&[0u8; 20], false, [0u8; 16])
            .expect_err("unsupported IPv4 injector must reject send");
        assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
    }
    if !supports_v6 {
        let err = injector
            .send_packet(&[0u8; 40], true, [0u8; 16])
            .expect_err("unsupported IPv6 injector must reject send");
        assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
    }
}

// ---------------------------------------------------------------------------
// P0-1: SYN-ACK port / destination / direction filters
// ---------------------------------------------------------------------------

fn v4_dst(addr: [u8; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&addr);
    out
}

fn parse_v4_dst(addr: &str) -> [u8; 16] {
    v4_dst(addr.parse::<std::net::Ipv4Addr>().unwrap().octets())
}

fn parse_v6_dst(addr: &str) -> [u8; 16] {
    addr.parse::<std::net::Ipv6Addr>().unwrap().octets()
}

#[test]
fn port_matches_desync_is_wildcard_when_empty_and_checks_only_the_declared_prefix() {
    let mut cfg = PacketConfig::default();

    // Empty configured list means "every port" (main.rs then filters SSH separately).
    for port in [0u16, 1, 22, 80, 443, 8080, 65535] {
        assert!(
            cfg.port_matches_desync(port),
            "empty desync_ports must match port {port}"
        );
    }

    cfg.desync_ports[..3].copy_from_slice(&[80, 443, 8080]);
    cfg.desync_ports_len = 3;
    for port in [80u16, 443, 8080] {
        assert!(cfg.port_matches_desync(port), "port {port} is configured");
    }
    for port in [1u16, 22, 81, 8443, 65535] {
        assert!(!cfg.port_matches_desync(port), "port {port} is not configured");
    }

    // Slots beyond desync_ports_len must never be consulted.
    cfg.desync_ports[3] = 1234;
    assert!(!cfg.port_matches_desync(1234));

    // desync_ports_len is clamped to DESYNC_MAX_PORTS (8) by port_matches_desync.
    cfg.desync_ports_len = 255;
    for port in [80u16, 443, 8080, 1234] {
        assert!(cfg.port_matches_desync(port), "port {port} is in the first 8 slots");
    }

    // Port 22 can be configured explicitly: the SSH exemption lives in the
    // caller guard in main.rs, not in PacketConfig.
    let mut ssh_cfg = PacketConfig::default();
    ssh_cfg.desync_ports[0] = 22;
    ssh_cfg.desync_ports_len = 1;
    assert!(ssh_cfg.port_matches_desync(22));
}

#[test]
fn synack_filter_uses_server_src_port_and_requires_the_ssh_caller_guard() {
    let synack = synack_v4(DST_V4, SRC_V4, 0x4000);
    let ip = parse_ip_packet(&synack).expect("valid SYN-ACK");
    let info = parse_tcp_from_ip(&synack, ip).expect("SYN-ACK TCP info");
    assert_eq!(info.tcp_flags & 0x12, 0x12, "fixture must be SYN+ACK");
    assert_eq!(info.src_port, 443, "server port is the source port");
    assert_eq!(info.dst_key.dst_port, 50000, "client port is the destination");

    let mut cfg = PacketConfig::default();
    cfg.desync_ports[0] = 443;
    cfg.desync_ports_len = 1;
    assert!(
        cfg.port_matches_desync(info.src_port),
        "reply-direction filter must use src_port"
    );
    assert!(
        !cfg.port_matches_desync(info.dst_key.dst_port),
        "client destination port must not drive the filter"
    );

    // main.rs:335-341 also requires !fragmented, frag_off == 0 and src_port != 22.
    let eligible = |src_port: u16, is_fragmented: bool, frag_off: u16| {
        !is_fragmented && frag_off == 0 && src_port != 22 && cfg.port_matches_desync(src_port)
    };
    assert!(eligible(443, false, 0));
    assert!(!eligible(22, false, 0));
    assert!(!eligible(443, true, 0));
    assert!(!eligible(443, false, 1));

    // A wildcard port list does NOT exempt SSH; the inline caller guard is the
    // only thing that keeps the injector away from port 22.
    let wildcard = PacketConfig::default();
    assert!(wildcard.port_matches_desync(22));
}

#[test]
fn is_intranet_dst_classifies_ipv4_private_cgnat_link_local_and_special_ranges() {
    let intranet = [
        "10.0.0.1",
        "10.255.255.255",
        "127.0.0.1",
        "127.255.255.254",
        "0.0.0.0",
        "0.255.255.255",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.255.255",
        "100.64.0.1",
        "100.127.255.255",
        "169.254.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
    ];
    for addr in intranet {
        assert!(
            is_intranet_dst(false, &parse_v4_dst(addr)),
            "{addr} must be treated as intranet"
        );
    }

    let not_intranet = [
        "1.1.1.1",
        "8.8.8.8",
        "11.0.0.1",
        "93.184.216.34",
        "100.63.255.255",
        "100.128.0.1",
        "169.253.0.1",
        "169.255.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "192.169.0.1",
        "198.17.0.1",
        "198.20.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "223.255.255.255",
    ];
    for addr in not_intranet {
        assert!(
            !is_intranet_dst(false, &parse_v4_dst(addr)),
            "{addr} must not be treated as intranet"
        );
    }

    // Only the first four bytes are consulted for IPv4 destinations.
    let public_with_tail = [93u8, 184, 216, 34, 192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(!is_intranet_dst(false, &public_with_tail));
}

#[test]
fn is_intranet_dst_classifies_ipv6_loopback_unspecified_ula_link_local_and_multicast() {
    let intranet = [
        "::",
        "::1",
        "fc00::",
        "fc00::1",
        "fd12:3456:789a::1",
        "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "fe80::",
        "fe80::1",
        "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        // Deprecated site-local (RFC 3879) fec0::/10 is still treated as intranet.
        "fec0::1",
        "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "ff00::",
        "ff02::1",
        "ff05::1:3",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ];
    for addr in intranet {
        assert!(
            is_intranet_dst(true, &parse_v6_dst(addr)),
            "{addr} must be treated as intranet"
        );
    }

    let not_intranet = [
        "2001:4860:4860::8888",
        "2001:db8::1",
        "2606:4700:4700::1111",
        "2606:2800:220:1:248:1893:25c8:1946",
        "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ];
    for addr in not_intranet {
        assert!(
            !is_intranet_dst(true, &parse_v6_dst(addr)),
            "{addr} must not be treated as intranet"
        );
    }

    // IPv4-mapped IPv6 destinations are unwrapped and classified using the
    // embedded IPv4 address, matching the kernel's dual-stack behaviour.
    for addr in [
        "::ffff:192.168.1.1",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
    ] {
        assert!(
            is_intranet_dst(true, &parse_v6_dst(addr)),
            "IPv4-mapped {addr} must be treated as intranet"
        );
    }
    let mapped_public = [
        "::ffff:93.184.216.34",
        "::ffff:8.8.8.8",
        "::ffff:1.1.1.1",
    ];
    for addr in mapped_public {
        assert!(
            !is_intranet_dst(true, &parse_v6_dst(addr)),
            "IPv4-mapped {addr} must not be treated as intranet"
        );
    }
}

#[test]
fn bypass_intranet_flag_only_skips_injection_for_intranet_destinations() {
    // Mirror of main.rs:350-352: skip = bypass_intranet && is_intranet_dst(...).
    let would_skip = |bypass_intranet: u8, is_ipv6: bool, dst: &[u8; 16]| {
        bypass_intranet != 0 && is_intranet_dst(is_ipv6, dst)
    };

    let private4 = parse_v4_dst("192.168.1.1");
    let public4 = parse_v4_dst("93.184.216.34");
    let private6 = parse_v6_dst("fd00::1");
    let public6 = parse_v6_dst("2001:4860:4860::8888");

    assert!(would_skip(1, false, &private4));
    assert!(!would_skip(1, false, &public4));
    assert!(would_skip(1, true, &private6));
    assert!(!would_skip(1, true, &public6));

    // --no-bypass-intranet sets bypass_intranet = 0, which must never skip.
    assert!(!would_skip(0, false, &private4));
    assert!(!would_skip(0, true, &private6));
    assert_eq!(
        PacketConfig::default().bypass_intranet,
        0,
        "bare PacketConfig default is fail-open for intranet injection"
    );
}

// ---------------------------------------------------------------------------
// P1-2 / P2-2: reorder budget, retransmit detection and verdict downgrades
// ---------------------------------------------------------------------------

#[test]
fn desync_reorder_budget_uses_strict_bounds_and_cli_clamp_maxima() {
    let dfa = HttpStreamDfa::new();
    assert!(dfa.desync_reorder_budget_remaining(1500, 8));
    assert!(!dfa.desync_reorder_budget_remaining(0, 8));
    assert!(!dfa.desync_reorder_budget_remaining(1500, 0));
    assert!(!dfa.desync_reorder_budget_remaining(0, 0));

    // --desync-reorder-bytes is clamped to 1_048_576 by parse_args.
    let mut dfa = HttpStreamDfa::new();
    assert!(dfa.commit_desync_reorder(100, 1_048_575, 1_048_576, 8));
    assert!(dfa.desync_reorder_budget_remaining(1_048_576, 8));
    assert!(!dfa.commit_desync_reorder(200, 1, 1_048_576, 8));
    assert_eq!(dfa.desync_bytes, 1_048_576);
    assert!(!dfa.desync_reorder_budget_remaining(1_048_576, 8));
    assert!(dfa.desync_reorder_budget_remaining(1_048_577, 8));

    // --desync-reorder-packets is clamped to u8::MAX (255) by parse_args.
    let mut dfa = HttpStreamDfa::new();
    for i in 0..254u32 {
        assert!(
            dfa.commit_desync_reorder(i.wrapping_mul(10), 0, 1_048_576, 255),
            "commit {} must still leave packet budget",
            i + 1
        );
    }
    assert_eq!(dfa.desync_pkts, 254);
    assert!(!dfa.commit_desync_reorder(2540, 0, 1_048_576, 255));
    assert_eq!(dfa.desync_pkts, 255);
    assert!(!dfa.desync_reorder_budget_remaining(1_048_576, 255));

    // Default worker configuration: 8 packets / 1500 bytes.
    let mut dfa = HttpStreamDfa::new();
    for i in 0..7u32 {
        assert!(dfa.commit_desync_reorder(i, 0, 1500, 8));
    }
    assert!(!dfa.commit_desync_reorder(7, 0, 1500, 8));
}

#[test]
fn is_reordered_retransmit_handles_u32_sequence_wraparound() {
    let mut dfa = HttpStreamDfa::new();
    assert!(!dfa.is_reordered_retransmit(u32::MAX - 5));
    assert_eq!(dfa.reordered_seq_end, None);

    // (u32::MAX - 5) + 10 wraps around to 4.
    assert!(dfa.commit_desync_reorder(u32::MAX - 5, 10, 1500, 8));
    assert_eq!(dfa.reordered_seq_end, Some(4));
    assert_eq!(dfa.desync_bytes, 10);
    assert_eq!(dfa.desync_pkts, 1);

    for seq in [u32::MAX - 5, u32::MAX - 4, u32::MAX, 0, 3] {
        assert!(
            dfa.is_reordered_retransmit(seq),
            "{seq:#x} starts before the wrapped reordered end 4"
        );
    }
    for seq in [4u32, 5, 1000] {
        assert!(
            !dfa.is_reordered_retransmit(seq),
            "{seq:#x} starts at or after the wrapped reordered end 4"
        );
    }

    // Non-wrapping boundary: seq == end is the next in-order byte, not a
    // retransmit; seq == end - 1 overlaps the reordered range.
    let mut dfa = HttpStreamDfa::new();
    dfa.commit_desync_reorder(1000, 100, 1500, 8);
    assert_eq!(dfa.reordered_seq_end, Some(1100));
    assert!(dfa.is_reordered_retransmit(1000));
    assert!(dfa.is_reordered_retransmit(1099));
    assert!(!dfa.is_reordered_retransmit(1100));
    assert!(!dfa.is_reordered_retransmit(1101));
}

#[test]
fn desync_reorder_commit_saturates_counters_without_losing_exhaustion_at_cli_caps() {
    let mut dfa = HttpStreamDfa::new();
    for seq in 0..260u32 {
        dfa.commit_desync_reorder(seq, 0, u32::MAX, 300);
    }
    assert_eq!(dfa.desync_pkts, u8::MAX, "packet counter saturates at 255");
    assert_eq!(dfa.desync_bytes, 0);

    // At the CLI-clamped packet ceiling (255) saturation coincides with
    // exhaustion, so the worker stops reordering correctly.
    assert!(!dfa.desync_reorder_budget_remaining(u32::MAX, 255));

    // Documented edge: if a caller bypasses parse_args and passes
    // max_packets > 255, the saturated u8 packet counter can never reach the
    // limit, so only the byte budget can stop reordering.
    assert!(dfa.desync_reorder_budget_remaining(u32::MAX, 256));

    let mut dfa = HttpStreamDfa::new();
    assert!(!dfa.commit_desync_reorder(0, u32::MAX as usize, u32::MAX, 8));
    assert_eq!(dfa.desync_bytes, u32::MAX, "byte counter saturates");
}

#[test]
fn failed_reorder_send_or_truncate_does_not_pollute_budget_or_reordered_seq_end() {
    let payload = b"GET / HTTP/1.1\r\nUser-Agent: NoLeak/1.0\r\n\r\n";
    let split = payload.len() / 2;

    // (a) build refuses to split a FIN packet, so main.rs never reaches the
    // raw send and cannot commit.
    let fin_tcp = tcp_segment(50000, 80, 1000, 2000, 0x11, 64240, &[], payload);
    let mut fin_pkt = ipv4_packet(SRC_V4, DST_V4, 6, 0x4000, 0x7777, &fin_tcp);
    set_tcp4_checksum(&mut fin_pkt, 20, SRC_V4, DST_V4);
    let fin_ip = parse_ip_packet(&fin_pkt).unwrap();
    let mut second_buf = Vec::new();
    assert!(build_desync_reorder_second_half(
        &fin_pkt,
        fin_ip,
        20,
        40,
        payload.len(),
        split,
        &mut second_buf
    )
    .is_none());

    let mut dfa = HttpStreamDfa::new();
    assert!(dfa.desync_reorder_budget_remaining(1500, 8));
    assert_eq!(dfa.reordered_seq_end, None);
    assert_eq!((dfa.desync_pkts, dfa.desync_bytes), (0, 0));
    assert!(!dfa.is_reordered_retransmit(1000));

    // (b) raw send succeeded but the local first-half truncation failed
    // (simulated with an inconsistent payload length); commit must not run.
    let tcp = tcp_segment(50000, 80, 1000, 2000, 0x18, 64240, &[], payload);
    let mut pkt = ipv4_packet(SRC_V4, DST_V4, 6, 0x4000, 0x7778, &tcp);
    set_tcp4_checksum(&mut pkt, 20, SRC_V4, DST_V4);
    let ip = parse_ip_packet(&pkt).unwrap();
    assert!(truncate_desync_reorder_first_half(
        &mut pkt,
        ip,
        20,
        40,
        payload.len() + 1,
        split
    )
    .is_none());
    assert!(dfa.desync_reorder_budget_remaining(1500, 8));
    assert_eq!(dfa.reordered_seq_end, None);

    // (c) successful send + truncate commits exactly once and only then marks
    // the sequence range as reordered.
    let mut pkt = ipv4_packet(SRC_V4, DST_V4, 6, 0x4000, 0x7779, &tcp);
    set_tcp4_checksum(&mut pkt, 20, SRC_V4, DST_V4);
    let ip = parse_ip_packet(&pkt).unwrap();
    let second = build_desync_reorder_second_half(
        &pkt,
        ip,
        20,
        40,
        payload.len(),
        split,
        &mut second_buf,
    )
    .expect("ACK payload can be split");
    let first_len =
        truncate_desync_reorder_first_half(&mut pkt, ip, 20, 40, payload.len(), split)
            .expect("first half truncates");
    assert_eq!(first_len, 40 + split);
    assert_eq!(second.split_point, split);

    assert!(dfa.commit_desync_reorder(1000, payload.len(), 1500, 8));
    assert_eq!(dfa.desync_pkts, 1);
    assert_eq!(dfa.desync_bytes, payload.len() as u32);
    let end = 1000u32.wrapping_add(payload.len() as u32);
    assert_eq!(dfa.reordered_seq_end, Some(end));
    assert!(dfa.is_reordered_retransmit(1000));
    assert!(dfa.is_reordered_retransmit(end - 1));
    assert!(!dfa.is_reordered_retransmit(end));
}

#[test]
fn resolve_verdict_after_reorder_matrix_keeps_ua_rewriting_on_the_cpu_path() {
    let all = [
        FlowVerdict::NeedMore,
        FlowVerdict::NotHttp,
        FlowVerdict::HttpKeepAlive,
        FlowVerdict::HttpCloseOffload,
    ];

    // Without a successful reorder no verdict is changed, regardless of budget.
    for verdict in all {
        for budget in [false, true] {
            assert_eq!(
                resolve_verdict_after_reorder(verdict, false, budget),
                verdict
            );
        }
    }

    for budget in [false, true] {
        // close-offload would delete the session and apply connmark 45; after a
        // reorder the retransmitted first half must still be intercepted.
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::HttpCloseOffload, true, budget),
            FlowVerdict::HttpKeepAlive
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::HttpKeepAlive, true, budget),
            FlowVerdict::HttpKeepAlive
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::NeedMore, true, budget),
            FlowVerdict::NeedMore
        );
    }

    // Multi-packet non-HTTP handshakes (e.g. fragmented TLS ClientHello) keep
    // the session alive until reorder budget is exhausted, then offload.
    assert_eq!(
        resolve_verdict_after_reorder(FlowVerdict::NotHttp, true, true),
        FlowVerdict::NeedMore
    );
    assert_eq!(
        resolve_verdict_after_reorder(FlowVerdict::NotHttp, true, false),
        FlowVerdict::NotHttp
    );
}

// ---------------------------------------------------------------------------
// P2-7: end-to-end reorder must never leak the original UA in either half
// ---------------------------------------------------------------------------

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn rewrite_ua_spans(buf: &mut [u8], spans: &SmallVec<[UaSpan; 8]>, template: &[u8]) {
    for span in spans {
        fill_ua_replacement(
            &mut buf[span.offset..span.offset + span.len],
            template,
            span.repl_offset,
        );
    }
}

fn assert_reorder_ua_safety(request: &[u8], secret_ua: &[u8]) {
    const TEMPLATE: &[u8] = b"ua2f-safe-agent";

    let mut dfa = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    assert_eq!(
        dfa.feed(request, &mut spans),
        FlowVerdict::HttpCloseOffload,
        "fixture must be an offloadable HTTP/1.x request"
    );
    assert_eq!(spans.len(), 1, "fixture contains exactly one UA header");
    let ua_end = spans
        .iter()
        .map(|span| span.offset + span.len)
        .max()
        .expect("UA span");
    let header = b"User-Agent: ";
    let expected_ua_end = request
        .windows(header.len())
        .position(|window| window == header)
        .expect("UA header present")
        + header.len()
        + secret_ua.len();
    assert_eq!(ua_end, expected_ua_end);

    // Rewrite the UA in place, exactly like run_worker does before reordering.
    let mut rewritten = request.to_vec();
    rewrite_ua_spans(&mut rewritten, &spans, TEMPLATE);
    assert!(!contains_bytes(&rewritten, secret_ua));

    let split = choose_desync_split_point(rewritten.len(), ua_end)
        .expect("UA ends before the payload end, so a safe split exists");
    assert!(split >= ua_end, "split must never cut through the UA value");
    assert!(split < rewritten.len());

    let (first, second) = rewritten.split_at(split);
    assert!(
        !contains_bytes(second, b"User-Agent"),
        "out-of-order second half must not contain the UA header"
    );
    assert!(
        !contains_bytes(second, secret_ua),
        "out-of-order second half must not contain original UA bytes"
    );
    assert!(!contains_bytes(first, secret_ua));
    // The template is space-padded in place, so only min(span.len, template.len)
    // replacement bytes are guaranteed to be present in the first half.
    let replacement_prefix = &TEMPLATE[..TEMPLATE.len().min(spans[0].len)];
    assert!(contains_bytes(first, replacement_prefix));

    // Cross-check the byte-level split against the real packet helpers.
    let tcp = tcp_segment(50000, 80, 1000, 2000, 0x18, 64240, &[], &rewritten);
    let mut pkt = ipv4_packet(SRC_V4, DST_V4, 6, 0x4000, 0x2468, &tcp);
    set_tcp4_checksum(&mut pkt, 20, SRC_V4, DST_V4);
    let ip = parse_ip_packet(&pkt).expect("valid rewritten packet");
    let mut second_buf = Vec::new();
    let second_meta = build_desync_reorder_second_half(
        &pkt,
        ip,
        20,
        40,
        rewritten.len(),
        split,
        &mut second_buf,
    )
    .expect("second half builds");
    assert_eq!(second_meta.split_point, split);
    assert_eq!(&second_buf[40..second_meta.pkt_len], second);
    assert_eq!(
        second_meta.second_seq,
        1000u32.wrapping_add(split as u32)
    );
    let first_len =
        truncate_desync_reorder_first_half(&mut pkt, ip, 20, 40, rewritten.len(), split)
            .expect("first half truncates");
    assert_eq!(&pkt[40..first_len], first);

    // Simulate the first half being lost: the client retransmits the original
    // bytes, main.rs takes the `diff < 0` stateless path, and scan_stateless
    // must still see and rewrite the complete UA.
    let mut retransmitted = request[..split].to_vec();
    let mut retransmit_spans = SmallVec::new();
    scan_stateless(&mut retransmitted, &mut retransmit_spans);
    assert!(
        !retransmit_spans.is_empty(),
        "stateless fallback must find the UA in the retransmitted first half"
    );
    assert_eq!(
        retransmit_spans
            .iter()
            .map(|span| span.offset + span.len)
            .max()
            .unwrap(),
        ua_end,
        "retransmitted first half must contain the whole UA value"
    );
    rewrite_ua_spans(&mut retransmitted, &retransmit_spans, TEMPLATE);
    assert!(!contains_bytes(&retransmitted, secret_ua));
    assert_eq!(
        retransmitted, first,
        "stateless rewrite of the retransmit must reproduce the reordered first half"
    );
}

#[test]
fn close_offload_reorder_keeps_ua_in_first_half_and_out_of_second_half() {
    assert_reorder_ua_safety(
        b"GET /download.bin HTTP/1.1\r\nHost: example.com\r\nUser-Agent: VerySecretAgent/9.9\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        b"VerySecretAgent/9.9",
    );
    assert_reorder_ua_safety(
        b"GET /legacy HTTP/1.0\r\nHost: old.example\r\nUser-Agent: LegacySecret/1.0\r\nAccept: */*\r\n\r\n",
        b"LegacySecret/1.0",
    );
    assert_reorder_ua_safety(
        b"POST /upload HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PostSecret/2.0\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
        b"PostSecret/2.0",
    );
}

#[test]
fn ua_running_to_payload_end_aborts_split_without_committing_budget() {
    let cases: [&[u8]; 3] = [
        b"GET / HTTP/1.1\r\nUser-Agent: EndsAtPayloadEnd",
        b"GET / HTTP/1.0\r\nUser-Agent: LegacyEndsAtEnd",
        b"POST / HTTP/1.1\r\nContent-Length: 0\r\nUser-Agent: TailNoCrlf",
    ];

    for request in cases {
        let mut dfa = HttpStreamDfa::new();
        let mut spans = SmallVec::new();
        assert_eq!(
            dfa.feed(request, &mut spans),
            FlowVerdict::HttpKeepAlive,
            "incomplete trailer keeps the flow on the CPU path"
        );
        assert_eq!(spans.len(), 1);
        let span = spans[0];
        assert_eq!(span.offset + span.len, request.len());
        assert_eq!(
            choose_desync_split_point(request.len(), span.offset + span.len),
            None,
            "no split point exists when the UA reaches the payload end"
        );

        assert_eq!(dfa.desync_pkts, 0);
        assert_eq!(dfa.desync_bytes, 0);
        assert_eq!(dfa.reordered_seq_end, None);
        assert!(!dfa.is_reordered_retransmit(1234));
    }
}

// ---------------------------------------------------------------------------
// IPv4 TFO SYN with an HTTP payload must stay on the user-space UA path
// ---------------------------------------------------------------------------

#[test]
fn ipv4_tfo_syn_with_http_payload_is_parsed_and_ua_rewritten() {
    const TEMPLATE: &[u8] = b"ua2f-tfo-agent";
    const SECRET: &[u8] = b"TfoSynSecret/1.0";
    let payload = b"GET /tfo HTTP/1.1\r\nHost: tfo.example\r\nUser-Agent: TfoSynSecret/1.0\r\nConnection: close\r\n\r\n";

    // TCP Fast Open carries the request in the SYN itself (SYN=1, ACK=0).
    let tcp = tcp_segment(50000, 80, 0x1000, 0, 0x02, 64240, &[], payload);
    let mut pkt = ipv4_packet(SRC_V4, DST_V4, 6, 0x4000, 0x1357, &tcp);
    set_tcp4_checksum(&mut pkt, 20, SRC_V4, DST_V4);

    let ip = parse_ip_packet(&pkt).expect("valid IPv4 TFO SYN");
    assert!(!ip.is_ipv6);
    assert!(!ip.is_fragmented);
    let info = parse_tcp_from_ip(&pkt, ip).expect("TFO SYN must expose its TCP header");
    assert_eq!(info.tcp_flags & 0x12, 0x02, "fixture must be SYN without ACK");
    assert_eq!(info.seq, 0x1000);
    assert_eq!(info.payload_len, payload.len());
    assert_eq!(
        &pkt[info.payload_offset..info.payload_offset + info.payload_len],
        payload
    );

    // main.rs only fast-paths payload_len == 0, so a payload-bearing SYN reaches
    // the streaming DFA exactly like an ACK segment.
    let mut dfa = HttpStreamDfa::new();
    let mut spans = SmallVec::new();
    dfa.next_seq = Some(info.seq.wrapping_add(info.payload_len as u32));
    assert_eq!(
        dfa.feed(
            &pkt[info.payload_offset..info.payload_offset + info.payload_len],
            &mut spans
        ),
        FlowVerdict::HttpCloseOffload,
        "TFO SYN HTTP request must be recognized"
    );
    assert_eq!(spans.len(), 1, "exactly one User-Agent value");
    assert_eq!(dfa.next_seq, Some(info.seq.wrapping_add(payload.len() as u32)));

    rewrite_ua_spans(
        &mut pkt[info.payload_offset..info.payload_offset + info.payload_len],
        &spans,
        TEMPLATE,
    );
    let rewritten = &pkt[info.payload_offset..info.payload_offset + info.payload_len];
    assert!(
        !contains_bytes(rewritten, SECRET),
        "TFO SYN rewrite must remove the original UA"
    );
    assert!(
        contains_bytes(rewritten, &TEMPLATE[..TEMPLATE.len().min(spans[0].len)]),
        "TFO SYN rewrite must install the replacement UA"
    );
}

#[test]
fn ebpf_syn_initializes_stream_and_http_has_a_single_sequence_aware_owner() {
    // SYNs must reach the sequence-aware owner, including empty SYNs and TFO.
    const EBPF_SRC: &str = include_str!("../../ua2f-ebpf/src/main.rs");
    const SYN_BLOCK_START: &str = "if (tcp_flags & 0x12) == 0x02 && !intranet && dport != 22 {";
    const NEXT_BLOCK: &str = "// Empty TCP segment (pure ACK / window update";

    let syn_start = EBPF_SRC
        .find(SYN_BLOCK_START)
        .expect("IPv4 SYN fast path must exist in ua2f-ebpf/src/main.rs");
    let syn_tail = &EBPF_SRC[syn_start..];
    let syn_end = syn_tail
        .find(NEXT_BLOCK)
        .expect("IPv4 SYN fast path must end before the empty-ACK fast path");
    let syn_block = &syn_tail[..syn_end];

    assert!(
        !syn_block.contains("if ip_tot_len <= ihl + tcp_doff {"),
        "SYN fast path must not bypass NFQUEUE on an unproven zero total length"
    );
    assert_eq!(
        syn_block.matches("EBPF_SKB_MARK_BYPASS_EMPTY").count(),
        0,
        "SYN must initialize NFQUEUE stream sequence state, even without payload"
    );
    assert!(
        EBPF_SRC.contains("TFO SYN with payload"),
        "the guard must document that a payload-bearing TFO SYN stays on NFQUEUE"
    );
    assert!(!EBPF_SRC.contains("fn find_tcp_ts_option"));
    assert!(!EBPF_SRC.contains("fn find_ua"));
}

#[test]
fn syn_timestamp_after_long_nop_prefix_is_cleared_with_valid_checksum() {
    // The old TC walker stopped after 12 NOPs. Exercise every aligned legal
    // location, including TS as the last ten bytes of a full 60-byte header.
    for nop_len in [14usize, 18, 22, 26, 30] {
        let mut options = vec![1; nop_len];
        options.extend_from_slice(&[8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
        let tcp = tcp_segment(40000, 443, 100, 0, 0x02, 64240, &options, &[]);
        let cfg = PacketConfig { tcp_ts_clear: 1, ..Default::default() };
        for ipv6 in [false, true] {
            let (mut pkt, off) = if ipv6 {
                let mut pkt = ipv6_packet(CLIENT_V6, SERVER_V6, 6, &tcp);
                set_tcp6_checksum(&mut pkt, 40, CLIENT_V6, SERVER_V6);
                (pkt, 40)
            } else {
                let mut pkt = ipv4_packet(SRC_V4, DST_V4, 6, 0x4000, 1, &tcp);
                set_tcp4_checksum(&mut pkt, 20, SRC_V4, DST_V4);
                (pkt, 20)
            };
            let ip = parse_ip_packet(&pkt).unwrap();
            assert!(apply_l3_l4_mutations(&mut pkt, ip, &cfg).tcp_ts_cleared);
            assert!(pkt[off + 20..off + 20 + options.len()].iter().all(|b| *b == 1));
            let expected = if ipv6 {
                compute_tcp_checksum_ipv6(&CLIENT_V6, &SERVER_V6, &pkt[off..])
            } else {
                compute_tcp_checksum_ipv4(SRC_V4, DST_V4, &pkt[off..])
            };
            assert_eq!(u16::from_be_bytes([pkt[off + 16], pkt[off + 17]]), expected);
        }
    }
}

// ---------------------------------------------------------------------------
// P1-5 / P2-1 / P2-10: CLI parsing and NFQUEUE error propagation
// ---------------------------------------------------------------------------

#[test]
fn parse_desync_ports_handles_separators_invalid_tokens_and_capacity() {
    let mut ports = [0u16; DESYNC_MAX_PORTS];
    assert_eq!(parse_desync_ports("", &mut ports), 0);
    assert_eq!(ports, [0u16; DESYNC_MAX_PORTS]);

    assert_eq!(parse_desync_ports(" \t,\r\n,  ", &mut ports), 0);
    assert_eq!(ports, [0u16; DESYNC_MAX_PORTS]);

    assert_eq!(
        parse_desync_ports("80,443 8080\t8443\n9443 65535", &mut ports),
        6
    );
    assert_eq!(&ports[..6], &[80, 443, 8080, 8443, 9443, 65535]);

    // Port 0, negative, non-numeric and > u16::MAX tokens are skipped.
    let mut ports = [0u16; DESYNC_MAX_PORTS];
    assert_eq!(
        parse_desync_ports("0,80,abc,65536,-1,443,00081", &mut ports),
        3
    );
    assert_eq!(&ports[..3], &[80, 443, 81]);

    // Only the first DESYNC_MAX_PORTS entries are kept; the rest are dropped.
    let mut ports = [0u16; DESYNC_MAX_PORTS];
    assert_eq!(
        parse_desync_ports("1,2,3,4,5,6,7,8,9,10", &mut ports),
        DESYNC_MAX_PORTS as u8
    );
    assert_eq!(ports, [1, 2, 3, 4, 5, 6, 7, 8]);

    // The binary parser does not deduplicate (the OpenWrt init script does).
    let mut ports = [0u16; DESYNC_MAX_PORTS];
    assert_eq!(parse_desync_ports("80,80,80", &mut ports), 3);
    assert_eq!(&ports[..3], &[80, 80, 80]);
}

#[test]
fn desync_ports_cli_parser_drives_packet_config_filter() {
    let mut cfg = PacketConfig::default();
    cfg.desync_ports_len = parse_desync_ports("22,80,443", &mut cfg.desync_ports);
    assert_eq!(cfg.desync_ports_len, 3);
    for port in [22u16, 80, 443] {
        assert!(cfg.port_matches_desync(port));
    }
    for port in [21u16, 81, 8080, 65535] {
        assert!(!cfg.port_matches_desync(port));
    }

    // Empty --desync-ports value leaves the wildcard behavior in place.
    let mut cfg = PacketConfig::default();
    cfg.desync_ports_len = parse_desync_ports("", &mut cfg.desync_ports);
    assert_eq!(cfg.desync_ports_len, 0);
    assert!(cfg.port_matches_desync(22));
    assert!(cfg.port_matches_desync(65535));
}

#[test]
fn desync_inject_ttl_builder_matches_cli_clamp_range() {
    let synack = synack_v4(DST_V4, SRC_V4, 0x4000);
    let ip = parse_ip_packet(&synack).expect("valid SYN-ACK");
    let mut out = [0u8; 128];

    for ttl in 0..=u8::MAX {
        let (len, is_ipv6, _) = build_desync_inject_packet(&synack, ip, ttl, &mut out)
            .expect("IPv4 SYN-ACK is injectable");
        assert!(!is_ipv6);
        assert!(len > 40);
        let expected = if ttl == 0 { 3 } else { ttl.min(8) };
        assert_eq!(out[8], expected, "inject ttl {ttl} must map to {expected}");
    }
}

#[test]
fn nfq_socket_open_propagates_kernel_bind_failure() {
    // Queue 65535 is outside the daemon's default 10010..=10013 range.
    let first = NfqSocket::open(65535, 4096, 16000);
    match first {
        Err(err) => {
            // Unprivileged test runs fail at netlink socket/bind time; the
            // important property is that the errno is surfaced instead of
            // panicking or returning a half-configured socket.
            assert!(
                err.raw_os_error().is_some(),
                "NFQUEUE open failure must carry the kernel errno: {err}"
            );
        }
        Ok(sock) => {
            // Privileged environment: a second listener on the same queue must
            // fail, proving pre-bind failures are propagated per queue.
            let second = NfqSocket::open(65535, 4096, 16000);
            assert!(
                second.is_err(),
                "binding the same NFQUEUE twice must fail rather than share it"
            );
            drop(sock);
        }
    }
}

#[test]
fn raw_injector_not_connected_contract_when_a_family_is_unavailable() {
    // Raw sockets need CAP_NET_RAW. The both-sockets-missing case cannot be
    // constructed from this sibling module because RawInjector has no test
    // constructor (its fd fields are private); l3_desync.rs unit tests cover
    // that exhaustive case directly. Here we probe whatever the runtime grants.
    let injector = match RawInjector::open() {
        Ok(injector) => injector,
        Err(err) => {
            assert!(
                err.raw_os_error().is_some(),
                "raw socket open failure must carry the kernel errno: {err}"
            );
            return;
        }
    };

    let supports_v4 = injector.supports(false);
    let supports_v6 = injector.supports(true);
    assert!(supports_v4 || supports_v6);
    assert_eq!(supports_v4, injector.supports(false));
    assert_eq!(supports_v6, injector.supports(true));

    if !supports_v4 {
        let err = injector
            .send_packet(&[0u8; 20], false, [0u8; 16])
            .expect_err("missing IPv4 raw socket must reject send");
        assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
    }
    if !supports_v6 {
        let err = injector
            .send_packet(&[0u8; 40], true, [0u8; 16])
            .expect_err("missing IPv6 raw socket must reject send");
        assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
    }
}
