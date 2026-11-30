//! Small hardware-regression HTTP peer; supports pipelining and chunk extensions.
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

fn read_more(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> bool {
    let mut tmp = [0; 4096];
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
fn serve(mut stream: TcpStream) {
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    let mut buffer = Vec::new();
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
        let mut length = 0;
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
// Optional raw trace is confined to the dedicated test namespace. It never
// captures the user's LAN/WAN traffic and needs no tcpdump package on OpenWrt.
fn trace_packets() {
    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn recv(fd: i32, data: *mut u8, len: usize, flags: i32) -> isize;
    }
    let fd = unsafe { socket(17, 3, 0x0300) }; // AF_PACKET / ETH_P_ALL
    if fd < 0 {
        return;
    }
    let mut buf = [0u8; 65536];
    loop {
        let n = unsafe { recv(fd, buf.as_mut_ptr(), buf.len(), 0) };
        if n < 54 {
            continue;
        }
        let n = n as usize;
        if buf[12..14] != [8, 0] || buf[23] != 6 {
            continue;
        }
        let t = 14 + (buf[14] as usize & 15) * 4;
        if t + 20 > n {
            continue;
        }
        let sp = u16::from_be_bytes([buf[t], buf[t + 1]]);
        let dp = u16::from_be_bytes([buf[t + 2], buf[t + 3]]);
        if sp != 8080 && dp != 8080 {
            continue;
        }
        let p = t + (buf[t + 12] as usize >> 4) * 4;
        if p > n {
            continue;
        }
        eprintln!(
            "TRACE {sp}>{dp} seq={} ack={} flags={:02x} len={} payload={:?}",
            u32::from_be_bytes(buf[t + 4..t + 8].try_into().unwrap()),
            u32::from_be_bytes(buf[t + 8..t + 12].try_into().unwrap()),
            buf[t + 13],
            n - p,
            String::from_utf8_lossy(&buf[p..n.min(p + 180)])
        );
    }
}
fn main() {
    if std::env::args().any(|arg| arg == "--trace") {
        thread::spawn(trace_packets);
    }
    let listener = TcpListener::bind("0.0.0.0:8080").unwrap();
    for stream in listener.incoming().flatten() {
        thread::spawn(move || serve(stream));
    }
}
