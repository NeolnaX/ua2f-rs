//! Isolated-namespace wire inspector, HTTP/TCP/UDP server, and client probe
//! for full-feature physical router acceptance testing. Zero external crates.
//!
//! Build:
//!   rustc --edition 2021 --target aarch64-unknown-linux-musl \
//!     -C linker=<path-to-rust-lld> -O scripts/router_bench/wire_inspector.rs \
//!     -o /tmp/wire_inspector

use std::collections::HashMap;
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket,
};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

const AF_PACKET: i32 = 17;
const SOCK_RAW: i32 = 3;
const ETH_P_ALL_BE: i32 = 0x0300; // htons(0x0003) on little-endian
const PACKET_OUTGOING: u8 = 4;

const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_BINDTODEVICE: i32 = 25;
const IPPROTO_IP: i32 = 0;
const IP_TTL: i32 = 2;
const IP_MULTICAST_TTL: i32 = 33;
const IPPROTO_IPV6: i32 = 41;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_MULTICAST_HOPS: i32 = 18;
const IPV6_V6ONLY: i32 = 26;

#[repr(C)]
struct SockAddrLl {
    sll_family: u16,
    sll_protocol: u16,
    sll_ifindex: i32,
    sll_hatype: u16,
    sll_pkttype: u8,
    sll_halen: u8,
    sll_addr: [u8; 8],
}

unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const SockAddrLl, addrlen: u32) -> i32;
    fn recvfrom(
        fd: i32,
        buf: *mut u8,
        len: usize,
        flags: i32,
        src_addr: *mut SockAddrLl,
        addrlen: *mut u32,
    ) -> isize;
    fn setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const std::ffi::c_void,
        optlen: u32,
    ) -> i32;
    fn if_nametoindex(ifname: *const std::ffi::c_char) -> u32;
}

fn set_sockopt_i32(fd: i32, level: i32, optname: i32, val: i32) {
    unsafe {
        setsockopt(
            fd,
            level,
            optname,
            &val as *const i32 as *const std::ffi::c_void,
            std::mem::size_of::<i32>() as u32,
        );
    }
}

fn bind_to_device(fd: i32, iface: &str) {
    let mut bytes = iface.as_bytes().to_vec();
    bytes.push(0);
    unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_BINDTODEVICE,
            bytes.as_ptr() as *const std::ffi::c_void,
            bytes.len() as u32,
        );
    }
}

fn json_escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 8);
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\u{:04x}", b)),
        }
    }
    out
}

fn csum_add_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    sum
}

fn csum_fold_ok(mut sum: u32) -> bool {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u16) == 0xffff
}

fn ipv4_hdr_csum_ok(hdr: &[u8]) -> bool {
    csum_fold_ok(csum_add_bytes(0, hdr))
}

fn l4_csum_ok_v4(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> bool {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src);
    pseudo[4..8].copy_from_slice(&dst);
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10..12].copy_from_slice(&(l4.len() as u16).to_be_bytes());
    let sum = csum_add_bytes(csum_add_bytes(0, &pseudo), l4);
    csum_fold_ok(sum)
}

fn l4_csum_ok_v6(src: [u8; 16], dst: [u8; 16], proto: u8, l4: &[u8]) -> bool {
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src);
    pseudo[16..32].copy_from_slice(&dst);
    pseudo[32..36].copy_from_slice(&(l4.len() as u32).to_be_bytes());
    pseudo[39] = proto;
    let sum = csum_add_bytes(csum_add_bytes(0, &pseudo), l4);
    csum_fold_ok(sum)
}

fn tcp_has_timestamp_option(tcp_hdr: &[u8]) -> bool {
    if tcp_hdr.len() <= 20 {
        return false;
    }
    let mut i = 20;
    while i < tcp_hdr.len() {
        let kind = tcp_hdr[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= tcp_hdr.len() {
            break;
        }
        let len = tcp_hdr[i + 1] as usize;
        if len < 2 || i + len > tcp_hdr.len() {
            break;
        }
        if kind == 8 && len == 10 {
            return true;
        }
        i += len;
    }
    false
}

fn capture_loop(iface: String, log_path: String) {
    let c_iface = std::ffi::CString::new(iface.clone()).expect("valid iface");
    let ifindex = unsafe { if_nametoindex(c_iface.as_ptr()) } as i32;
    assert!(ifindex > 0, "if_nametoindex failed for {iface}");

    let fd = unsafe { socket(AF_PACKET, SOCK_RAW, ETH_P_ALL_BE) };
    assert!(fd >= 0, "AF_PACKET socket failed");

    let sll = SockAddrLl {
        sll_family: AF_PACKET as u16,
        sll_protocol: ETH_P_ALL_BE as u16,
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    let rc = unsafe { bind(fd, &sll, std::mem::size_of::<SockAddrLl>() as u32) };
    assert!(rc == 0, "AF_PACKET bind failed on {iface}");

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .expect("open wire log");
    let mut writer = BufWriter::new(file);
    let counter = AtomicU64::new(0);
    let mut buf = vec![0u8; 66000];

    loop {
        let mut from = SockAddrLl {
            sll_family: 0,
            sll_protocol: 0,
            sll_ifindex: 0,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let mut from_len = std::mem::size_of::<SockAddrLl>() as u32;
        let n = unsafe { recvfrom(fd, buf.as_mut_ptr(), buf.len(), 0, &mut from, &mut from_len) };
        if n < 34 {
            continue;
        }
        if from.sll_pkttype == PACKET_OUTGOING {
            continue;
        }
        let n = n as usize;
        let eth_type = u16::from_be_bytes([buf[12], buf[13]]);
        let ip_slice = &buf[14..n];

        let (ip_ver, src_str, dst_str, ttl, ip_id, ip_csum_ok, proto, l4_slice, frag_off, l4_csum_ok_fn): (
            u8,
            String,
            String,
            u8,
            Option<u16>,
            bool,
            u8,
            &[u8],
            u16,
            bool,
        ) = match eth_type {
            0x0800 => {
                if ip_slice.len() < 20 || (ip_slice[0] >> 4) != 4 {
                    continue;
                }
                let ihl = ((ip_slice[0] & 0x0f) as usize) * 4;
                if ihl < 20 || ip_slice.len() < ihl {
                    continue;
                }
                let tot_len = u16::from_be_bytes([ip_slice[2], ip_slice[3]]) as usize;
                let end = if tot_len >= ihl && tot_len <= ip_slice.len() {
                    tot_len
                } else {
                    ip_slice.len()
                };
                let ip_id = u16::from_be_bytes([ip_slice[4], ip_slice[5]]);
                let frag_field = u16::from_be_bytes([ip_slice[6], ip_slice[7]]);
                let frag_off = frag_field & 0x1fff;
                let ttl = ip_slice[8];
                let proto = ip_slice[9];
                let src = [ip_slice[12], ip_slice[13], ip_slice[14], ip_slice[15]];
                let dst = [ip_slice[16], ip_slice[17], ip_slice[18], ip_slice[19]];
                let l4 = &ip_slice[ihl..end];
                let csum_ok = if frag_off == 0 && (proto == 6 || proto == 17) {
                    l4_csum_ok_v4(src, dst, proto, l4)
                } else {
                    true
                };
                (
                    4,
                    Ipv4Addr::from(src).to_string(),
                    Ipv4Addr::from(dst).to_string(),
                    ttl,
                    Some(ip_id),
                    ipv4_hdr_csum_ok(&ip_slice[..ihl]),
                    proto,
                    l4,
                    frag_off,
                    csum_ok,
                )
            }
            0x86dd => {
                if ip_slice.len() < 40 || (ip_slice[0] >> 4) != 6 {
                    continue;
                }
                let plen = u16::from_be_bytes([ip_slice[4], ip_slice[5]]) as usize;
                let end = (40 + plen).min(ip_slice.len());
                let mut next_hdr = ip_slice[6];
                let ttl = ip_slice[7];
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                src.copy_from_slice(&ip_slice[8..24]);
                dst.copy_from_slice(&ip_slice[24..40]);
                let mut off = 40usize;
                let mut frag_off = 0u16;
                for _ in 0..8 {
                    match next_hdr {
                        0 | 43 | 60 => {
                            if off + 2 > end {
                                break;
                            }
                            next_hdr = ip_slice[off];
                            off += (ip_slice[off + 1] as usize + 1) * 8;
                        }
                        44 => {
                            if off + 8 > end {
                                break;
                            }
                            let f = u16::from_be_bytes([ip_slice[off + 2], ip_slice[off + 3]]);
                            frag_off = f >> 3;
                            if frag_off != 0 {
                                break;
                            }
                            next_hdr = ip_slice[off];
                            off += 8;
                        }
                        _ => break,
                    }
                }
                if off > end {
                    continue;
                }
                let l4 = &ip_slice[off..end];
                let csum_ok = if frag_off == 0 && (next_hdr == 6 || next_hdr == 17) {
                    l4_csum_ok_v6(src, dst, next_hdr, l4)
                } else {
                    true
                };
                (
                    6,
                    Ipv6Addr::from(src).to_string(),
                    Ipv6Addr::from(dst).to_string(),
                    ttl,
                    None,
                    true,
                    next_hdr,
                    l4,
                    frag_off,
                    csum_ok,
                )
            }
            _ => continue,
        };

        if frag_off != 0 {
            continue;
        }
        let seq_no = counter.fetch_add(1, Ordering::Relaxed) + 1;
        let ip_id_json = match ip_id {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };

        if proto == 6 && l4_slice.len() >= 20 {
            let sport = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
            let dport = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
            let tcp_seq = u32::from_be_bytes([l4_slice[4], l4_slice[5], l4_slice[6], l4_slice[7]]);
            let doff = ((l4_slice[12] >> 4) as usize) * 4;
            if doff < 20 || doff > l4_slice.len() {
                continue;
            }
            let flags = l4_slice[13];
            let win = u16::from_be_bytes([l4_slice[14], l4_slice[15]]);
            let has_ts = tcp_has_timestamp_option(&l4_slice[..doff]);
            let payload = &l4_slice[doff..];
            let preview = json_escape(&payload[..payload.len().min(180)]);
            let _ = writeln!(
                writer,
                "{{\"seq_no\":{seq_no},\"ip_ver\":{ip_ver},\"src\":\"{src_str}\",\"dst\":\"{dst_str}\",\"proto\":\"tcp\",\"sport\":{sport},\"dport\":{dport},\"ttl\":{ttl},\"ip_id\":{ip_id_json},\"ip_csum_ok\":{ip_csum_ok},\"tcp_flags\":{flags},\"tcp_seq\":{tcp_seq},\"tcp_win\":{win},\"has_tcp_ts\":{has_ts},\"l4_csum_ok\":{l4_csum_ok_fn},\"payload_len\":{},\"payload\":\"{preview}\"}}",
                payload.len()
            );
            let _ = writer.flush();
        } else if proto == 17 && l4_slice.len() >= 8 {
            let sport = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
            let dport = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
            let payload = &l4_slice[8..];
            let preview = json_escape(&payload[..payload.len().min(64)]);
            let _ = writeln!(
                writer,
                "{{\"seq_no\":{seq_no},\"ip_ver\":{ip_ver},\"src\":\"{src_str}\",\"dst\":\"{dst_str}\",\"proto\":\"udp\",\"sport\":{sport},\"dport\":{dport},\"ttl\":{ttl},\"ip_id\":{ip_id_json},\"ip_csum_ok\":{ip_csum_ok},\"l4_csum_ok\":{l4_csum_ok_fn},\"payload_len\":{},\"payload\":\"{preview}\"}}",
                payload.len()
            );
            let _ = writer.flush();
        }
    }
}

fn read_more(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> bool {
    let mut tmp = [0u8; 4096];
    match stream.read(&mut tmp) {
        Ok(n) if n > 0 => {
            buffer.extend_from_slice(&tmp[..n]);
            true
        }
        _ => false,
    }
}

fn line(buffer: &[u8], start: usize) -> Option<usize> {
    buffer
        .get(start..)?
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| start + p)
}

fn body_end(buffer: &[u8], headers_end: usize, length: usize, chunked: bool) -> Option<usize> {
    if !chunked {
        return (buffer.len() >= headers_end + length).then_some(headers_end + length);
    }
    let mut p = headers_end;
    loop {
        let end = line(buffer, p)?;
        let size = std::str::from_utf8(&buffer[p..end])
            .ok()?
            .split(';')
            .next()?
            .trim();
        let n = usize::from_str_radix(size, 16).ok()?;
        p = end + 2;
        if n == 0 {
            loop {
                let end = line(buffer, p)?;
                if end == p {
                    return Some(p + 2);
                }
                p = end + 2;
            }
        }
        p = p.checked_add(n + 2)?;
        if p > buffer.len() {
            return None;
        }
    }
}

fn looks_http(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ",
    ];
    METHODS.iter().any(|m| buf.starts_with(m))
}

fn serve_tcp(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buffer = Vec::new();
    if !read_more(&mut stream, &mut buffer) {
        return;
    }
    if !looks_http(&buffer) {
        // Non-HTTP echo loop (for SSH/22, non-HTTP binary classification, TUN echo, etc.)
        loop {
            if stream.write_all(&buffer).is_err() {
                return;
            }
            buffer.clear();
            if !read_more(&mut stream, &mut buffer) {
                return;
            }
        }
    }
    loop {
        let end = loop {
            if let Some(p) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            if buffer.len() > 65536 || !read_more(&mut stream, &mut buffer) {
                return;
            }
        };
        let headers = String::from_utf8_lossy(&buffer[..end]);
        let mut ua = String::new();
        let mut close = headers.lines().next().unwrap_or("").ends_with("HTTP/1.0");
        let mut length = 0usize;
        let mut chunked = false;
        for header in headers.lines().skip(1) {
            if let Some((name, value)) = header.split_once(':') {
                let value = value.trim();
                match name.to_ascii_lowercase().as_str() {
                    "user-agent" => ua = value.to_string(),
                    "content-length" => length = value.parse().unwrap_or(0),
                    "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
                    "connection" => close = value.eq_ignore_ascii_case("close"),
                    _ => {}
                }
            }
        }
        let req_end = loop {
            if let Some(p) = body_end(&buffer, end, length, chunked) {
                break p;
            }
            if buffer.len() > 65536 || !read_more(&mut stream, &mut buffer) {
                return;
            }
        };
        let body = format!("UA={ua}");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{body}",
            body.len(),
            if close { "close" } else { "keep-alive" }
        );
        if stream.write_all(response.as_bytes()).is_err() || close {
            return;
        }
        buffer.drain(..req_end);
    }
}

fn spawn_tcp_port(port: u16) {
    // IPv4 listener
    if let Ok(l4) = TcpListener::bind(("0.0.0.0", port)) {
        thread::spawn(move || {
            for s in l4.incoming().flatten() {
                thread::spawn(move || serve_tcp(s));
            }
        });
    }
    // IPv6 listener (V6ONLY=1 so it coexists cleanly with 0.0.0.0)
    if let Ok(l6) = TcpListener::bind(("::", port)) {
        set_sockopt_i32(l6.as_raw_fd(), IPPROTO_IPV6, IPV6_V6ONLY, 1);
        thread::spawn(move || {
            for s in l6.incoming().flatten() {
                thread::spawn(move || serve_tcp(s));
            }
        });
    }
}

fn spawn_udp_port(port: u16, mcast_v4: Option<Ipv4Addr>, mcast_v6: Option<(Ipv6Addr, u32)>) {
    if let Ok(u4) = UdpSocket::bind(("0.0.0.0", port)) {
        set_sockopt_i32(u4.as_raw_fd(), SOL_SOCKET, SO_REUSEADDR, 1);
        if let Some(m) = mcast_v4 {
            let _ = u4.join_multicast_v4(&m, &Ipv4Addr::UNSPECIFIED);
        }
        thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                if let Ok((n, peer)) = u4.recv_from(&mut buf) {
                    let _ = u4.send_to(&buf[..n], peer);
                }
            }
        });
    }
    if let Ok(u6) = UdpSocket::bind(("::", port)) {
        set_sockopt_i32(u6.as_raw_fd(), SOL_SOCKET, SO_REUSEADDR, 1);
        set_sockopt_i32(u6.as_raw_fd(), IPPROTO_IPV6, IPV6_V6ONLY, 1);
        if let Some((m, idx)) = mcast_v6 {
            let _ = u6.join_multicast_v6(&m, idx);
        }
        thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                if let Ok((n, peer)) = u6.recv_from(&mut buf) {
                    let _ = u6.send_to(&buf[..n], peer);
                }
            }
        });
    }
}

fn parse_flags(args: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        if args[i].starts_with("--") {
            let key = args[i].clone();
            let val = if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                i += 1;
                args[i].clone()
            } else {
                "1".to_string()
            };
            map.insert(key, val);
        }
        i += 1;
    }
    map
}

fn read_http_response(stream: &mut TcpStream, pending: &mut Vec<u8>) -> String {
    let mut tmp = [0u8; 8192];
    let hdr_end = loop {
        if let Some(p) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        let n = stream.read(&mut tmp).expect("read http headers");
        assert!(n > 0, "eof before http headers");
        pending.extend_from_slice(&tmp[..n]);
    };
    let hdrs = String::from_utf8_lossy(&pending[..hdr_end]);
    let cl: usize = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .expect("content-length");
    while pending.len() < hdr_end + cl {
        let n = stream.read(&mut tmp).expect("read http body");
        assert!(n > 0, "eof before http body");
        pending.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&pending[hdr_end..hdr_end + cl]).to_string();
    pending.drain(..hdr_end + cl);
    body
}

fn build_http_req(ua: &str, ver: &str, method: &str, conn: &str) -> Vec<u8> {
    format!(
        "{method} /echo HTTP/{ver}\r\nHost: suite.test\r\nUser-Agent: {ua}\r\nConnection: {conn}\r\n\r\n"
    )
    .into_bytes()
}

fn connect_with_ttl(dst: SocketAddr, timeout_ms: u64, ttl: Option<i32>) -> std::io::Result<TcpStream> {
    // Use standard connect; set TTL right after if needed, or via raw socket when SYN TTL matters.
    if let Some(t) = ttl {
        // Create socket before connect so SYN itself carries the requested TTL/Hop Limit!
        let (domain, level, opt) = match dst {
            SocketAddr::V4(_) => (2, IPPROTO_IP, IP_TTL),      // AF_INET
            SocketAddr::V6(_) => (10, IPPROTO_IPV6, IPV6_UNICAST_HOPS), // AF_INET6
        };
        let fd = unsafe { socket(domain, 1, 0) }; // SOCK_STREAM
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        set_sockopt_i32(fd, level, opt, t);
        // Set non-blocking or SO_SNDTIMEO for bounded connect
        let tv_sec = (timeout_ms / 1000) as i64;
        let tv_usec = ((timeout_ms % 1000) * 1000) as i64;
        #[repr(C)]
        struct TimeVal {
            tv_sec: i64,
            tv_usec: i64,
        }
        let tv = TimeVal { tv_sec, tv_usec };
        unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                21, // SO_SNDTIMEO
                &tv as *const TimeVal as *const std::ffi::c_void,
                std::mem::size_of::<TimeVal>() as u32,
            );
            setsockopt(
                fd,
                SOL_SOCKET,
                20, // SO_RCVTIMEO
                &tv as *const TimeVal as *const std::ffi::c_void,
                std::mem::size_of::<TimeVal>() as u32,
            );
        }
        unsafe extern "C" {
            fn connect(fd: i32, addr: *const std::ffi::c_void, len: u32) -> i32;
            fn close(fd: i32) -> i32;
        }
        let rc = match dst {
            SocketAddr::V4(v4) => {
                #[repr(C)]
                struct SockAddrIn {
                    sin_family: u16,
                    sin_port: u16,
                    sin_addr: [u8; 4],
                    sin_zero: [u8; 8],
                }
                let sa = SockAddrIn {
                    sin_family: 2,
                    sin_port: v4.port().to_be(),
                    sin_addr: v4.ip().octets(),
                    sin_zero: [0; 8],
                };
                unsafe {
                    connect(
                        fd,
                        &sa as *const SockAddrIn as *const std::ffi::c_void,
                        std::mem::size_of::<SockAddrIn>() as u32,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                #[repr(C)]
                struct SockAddrIn6 {
                    sin6_family: u16,
                    sin6_port: u16,
                    sin6_flowinfo: u32,
                    sin6_addr: [u8; 16],
                    sin6_scope_id: u32,
                }
                let sa = SockAddrIn6 {
                    sin6_family: 10,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: v6.ip().octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                unsafe {
                    connect(
                        fd,
                        &sa as *const SockAddrIn6 as *const std::ffi::c_void,
                        std::mem::size_of::<SockAddrIn6>() as u32,
                    )
                }
            }
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(err);
        }
        use std::os::unix::io::FromRawFd;
        let s = unsafe { TcpStream::from_raw_fd(fd) };
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
        return Ok(s);
    }
    let s = TcpStream::connect_timeout(&dst, Duration::from_millis(timeout_ms))?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    Ok(s)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    assert!(args.len() >= 2, "usage: wire_inspector <server|http|tcp-echo|udp-echo|udp-send> ...");
    let cmd = args[1].as_str();
    let flags = parse_flags(&args[2..]);

    match cmd {
        "server" => {
            let iface = flags.get("--iface").expect("--iface required").clone();
            let log_path = flags.get("--log").expect("--log required").clone();
            let tcp_ports: Vec<u16> = flags
                .get("--ports")
                .map(|s| s.split(',').filter_map(|p| p.parse().ok()).collect())
                .unwrap_or_else(|| vec![80, 443, 8080, 8081, 22, 9000]);
            let udp_ports: Vec<u16> = flags
                .get("--udp-ports")
                .map(|s| s.split(',').filter_map(|p| p.parse().ok()).collect())
                .unwrap_or_else(|| vec![443, 9001, 67, 547]);
            let mcast_v4 = flags.get("--mcast-v4").and_then(|s| s.parse().ok());
            let c_iface = std::ffi::CString::new(iface.clone()).unwrap();
            let ifidx = unsafe { if_nametoindex(c_iface.as_ptr()) };
            let mcast_v6 = flags
                .get("--mcast-v6")
                .and_then(|s| s.parse::<Ipv6Addr>().ok())
                .map(|a| (a, ifidx));

            let _ = File::create(&log_path);
            let cap_iface = iface.clone();
            let cap_log = log_path.clone();
            thread::spawn(move || capture_loop(cap_iface, cap_log));
            for p in tcp_ports {
                spawn_tcp_port(p);
            }
            for p in udp_ports {
                spawn_udp_port(p, mcast_v4, mcast_v6);
            }
            if let Some(ready) = flags.get("--ready") {
                let _ = std::fs::write(ready, "ready\n");
            }
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }
        "http" => {
            let dst: SocketAddr = flags.get("--dst").expect("--dst").parse().unwrap();
            let ua = flags.get("--ua").cloned().unwrap_or_else(|| "SecretUA/1.0".into());
            let mode = flags.get("--mode").map(|s| s.as_str()).unwrap_or("single");
            let ttl = flags.get("--ttl").and_then(|s| s.parse::<i32>().ok());
            let timeout_ms = flags.get("--timeout-ms").and_then(|s| s.parse().ok()).unwrap_or(5000);
            let mut s = connect_with_ttl(dst, timeout_ms, ttl).expect("http connect");
            let mut pending = Vec::new();
            match mode {
                "single" => {
                    s.write_all(&build_http_req(&ua, "1.1", "GET", "close")).unwrap();
                    println!("{}", read_http_response(&mut s, &mut pending));
                }
                "split" => {
                    let parts = [
                        b"GET /echo HTTP/1.1\r\nHost: suite.test\r\nUser-Ag".as_slice(),
                        format!("ent: {}", &ua[..ua.len() / 2]).into_bytes().leak(),
                        format!("{}\r\nConnection: close\r\n\r\n", &ua[ua.len() / 2..]).into_bytes().leak(),
                    ];
                    for p in parts {
                        s.write_all(p).unwrap();
                        thread::sleep(Duration::from_millis(50));
                    }
                    println!("{}", read_http_response(&mut s, &mut pending));
                }
                "pipeline" => {
                    let mut req = build_http_req("FirstSecretUA/1", "1.1", "GET", "keep-alive");
                    req.extend_from_slice(&build_http_req("SecondSecretUA/2", "1.1", "POST", "close"));
                    s.write_all(&req).unwrap();
                    println!("{}", read_http_response(&mut s, &mut pending));
                    println!("{}", read_http_response(&mut s, &mut pending));
                }
                "partial" => {
                    let mut req = build_http_req("FirstPartUA/1", "1.1", "GET", "keep-alive");
                    req.extend_from_slice(b"GET /echo HTTP/1.1\r\nHost: suite.test\r\nUser-Ag");
                    s.write_all(&req).unwrap();
                    println!("{}", read_http_response(&mut s, &mut pending));
                    s.write_all(b"ent: SecondPartUA/2\r\nConnection: close\r\n\r\n").unwrap();
                    println!("{}", read_http_response(&mut s, &mut pending));
                }
                "http10" => {
                    s.write_all(&build_http_req("Legacy10UA/1", "1.0", "GET", "keep-alive")).unwrap();
                    println!("{}", read_http_response(&mut s, &mut pending));
                    s.write_all(&build_http_req("Follow10UA/2", "1.0", "POST", "close")).unwrap();
                    println!("{}", read_http_response(&mut s, &mut pending));
                }
                "chunked" => {
                    let req = format!(
                        "POST /echo HTTP/1.1\r\nHost: suite.test\r\nUser-Agent: ChunkSecretUA/1\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n1;ext=val\r\nx\r\n0\r\n\r\n"
                    );
                    let mut all = req.into_bytes();
                    all.extend_from_slice(&build_http_req("AfterChunkUA/2", "1.1", "GET", "close"));
                    s.write_all(&all).unwrap();
                    println!("{}", read_http_response(&mut s, &mut pending));
                    println!("{}", read_http_response(&mut s, &mut pending));
                }
                "keepalive-n" => {
                    let count: usize = flags.get("--count").and_then(|s| s.parse().ok()).unwrap_or(50);
                    let pause_ms: u64 = flags.get("--pause-ms").and_then(|s| s.parse().ok()).unwrap_or(10);
                    for i in 0..count {
                        let conn = if i + 1 == count { "close" } else { "keep-alive" };
                        s.write_all(&build_http_req(&ua, "1.1", "GET", conn)).unwrap();
                        let resp = read_http_response(&mut s, &mut pending);
                        if i == 0 || i + 1 == count || resp != format!("UA={}", "F".repeat(ua.len())) {
                            println!("{i}:{resp}");
                        }
                        if pause_ms > 0 {
                            thread::sleep(Duration::from_millis(pause_ms));
                        }
                    }
                    println!("COUNT_OK={count}");
                }
                other => panic!("unknown http mode: {other}"),
            }
        }
        "tcp-echo" => {
            let dst: SocketAddr = flags.get("--dst").expect("--dst").parse().unwrap();
            let data = flags.get("--data").cloned().unwrap_or_else(|| "BINPROTO-PING".into());
            let ttl = flags.get("--ttl").and_then(|s| s.parse::<i32>().ok());
            let timeout_ms = flags.get("--timeout-ms").and_then(|s| s.parse().ok()).unwrap_or(2000);
            let rounds: usize = flags.get("--rounds").and_then(|s| s.parse().ok()).unwrap_or(1);
            let expect = flags.get("--expect").map(|s| s.as_str()).unwrap_or("ok");
            match connect_with_ttl(dst, timeout_ms, ttl) {
                Ok(mut s) => {
                    for r in 0..rounds {
                        let msg = format!("{data}-{r}");
                        if s.write_all(msg.as_bytes()).is_err() {
                            if expect == "drop" {
                                println!("DROP");
                                return;
                            }
                            panic!("tcp write failed");
                        }
                        let mut buf = vec![0u8; msg.len()];
                        match s.read_exact(&mut buf) {
                            Ok(()) => {
                                assert_eq!(buf, msg.as_bytes());
                            }
                            Err(_) if expect == "drop" => {
                                println!("DROP");
                                return;
                            }
                            Err(e) => panic!("tcp read failed: {e}"),
                        }
                        if rounds > 1 {
                            thread::sleep(Duration::from_millis(30));
                        }
                    }
                    assert_eq!(expect, "ok", "expected drop but tcp echo succeeded");
                    println!("OK");
                }
                Err(_) if expect == "drop" => {
                    println!("DROP");
                }
                Err(e) => panic!("tcp connect failed: {e}"),
            }
        }
        "udp-echo" => {
            let dst: SocketAddr = flags.get("--dst").expect("--dst").parse().unwrap();
            let len: usize = flags.get("--len").and_then(|s| s.parse().ok()).unwrap_or(64);
            let ttl = flags.get("--ttl").and_then(|s| s.parse::<i32>().ok());
            let expect = flags.get("--expect").map(|s| s.as_str()).unwrap_or("ok");
            let timeout_ms = flags.get("--timeout-ms").and_then(|s| s.parse().ok()).unwrap_or(2000);
            let bind_addr = match dst.ip() {
                IpAddr::V4(_) => "0.0.0.0:0",
                IpAddr::V6(_) => "[::]:0",
            };
            let sock = UdpSocket::bind(bind_addr).unwrap();
            if let Some(t) = ttl {
                match dst {
                    SocketAddr::V4(_) => set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IP, IP_TTL, t),
                    SocketAddr::V6(_) => set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IPV6, IPV6_UNICAST_HOPS, t),
                }
            }
            sock.set_read_timeout(Some(Duration::from_millis(timeout_ms))).unwrap();
            sock.connect(dst).unwrap();
            let payload: Vec<u8> = (0..len).map(|i| ((i * 131 + 17) % 251) as u8).collect();
            assert_eq!(sock.send(&payload).unwrap(), len);
            let mut resp = vec![0u8; 65536];
            match sock.recv(&mut resp) {
                Ok(n) => {
                    assert_eq!(expect, "ok", "expected drop, got {n} bytes");
                    assert_eq!(n, len, "udp payload truncated: {n} != {len}");
                    assert_eq!(&resp[..n], &payload[..], "udp payload corrupted");
                    println!("OK len={n}");
                }
                Err(e) => {
                    assert_eq!(expect, "drop", "unexpected udp recv error: {e}");
                    println!("DROP");
                }
            }
        }
        "udp-send" => {
            let dst: SocketAddr = flags.get("--dst").expect("--dst").parse().unwrap();
            let data = flags.get("--data").cloned().unwrap_or_else(|| "MCAST-CTRL".into());
            let ttl = flags.get("--ttl").and_then(|s| s.parse::<i32>().ok());
            let iface = flags.get("--iface").cloned();
            let bind_addr = match dst.ip() {
                IpAddr::V4(_) => "0.0.0.0:0",
                IpAddr::V6(_) => "[::]:0",
            };
            let sock = UdpSocket::bind(bind_addr).unwrap();
            if let Some(ref dev) = iface {
                bind_to_device(sock.as_raw_fd(), dev);
            }
            if dst.ip() == IpAddr::V4(Ipv4Addr::BROADCAST) {
                sock.set_broadcast(true).unwrap();
            }
            if let Some(t) = ttl {
                match dst {
                    SocketAddr::V4(_) => {
                        set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IP, IP_TTL, t);
                        set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IP, IP_MULTICAST_TTL, t);
                    }
                    SocketAddr::V6(_) => {
                        set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IPV6, IPV6_UNICAST_HOPS, t);
                        set_sockopt_i32(sock.as_raw_fd(), IPPROTO_IPV6, IPV6_MULTICAST_HOPS, t);
                    }
                }
            }
            let n = sock.send_to(data.as_bytes(), dst).expect("udp send_to");
            println!("SENT len={n}");
        }
        other => panic!("unknown command: {other}"),
    }
}
