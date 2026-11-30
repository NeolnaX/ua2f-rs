use std::collections::VecDeque;
use std::env;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
extern "C" {
    fn listen(sockfd: i32, backlog: i32) -> i32;
}

const REQ_BUF_CAP: usize = 8192;
const WORKER_STACK_SIZE: usize = 128 * 1024;
const LISTEN_BACKLOG: i32 = 1024;
const FOUR_MIB_CHUNKS: usize = 64;
const CHUNK_64K_SIZE: usize = 65536;

struct StaticResponses {
    resp_1k_ka: Vec<u8>,
    resp_1k_close: Vec<u8>,
    resp_64k_ka: Vec<u8>,
    resp_64k_close: Vec<u8>,
    hdr_4m_close: &'static [u8],
    chunk_64k: Vec<u8>,
    resp_cps_close: Vec<u8>,
    resp_404_close: &'static [u8],
    resp_400_close: &'static [u8],
}

impl StaticResponses {
    fn new() -> Self {
        let mut resp_1k_ka = Vec::with_capacity(128 + 1024);
        resp_1k_ka.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1024\r\nConnection: keep-alive\r\n\r\n",
        );
        resp_1k_ka.resize(resp_1k_ka.len() + 1024, b'A');

        let mut resp_1k_close = Vec::with_capacity(128 + 1024);
        resp_1k_close.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n",
        );
        resp_1k_close.resize(resp_1k_close.len() + 1024, b'A');

        let mut resp_64k_ka = Vec::with_capacity(128 + CHUNK_64K_SIZE);
        resp_64k_ka.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 65536\r\nConnection: keep-alive\r\n\r\n",
        );
        resp_64k_ka.resize(resp_64k_ka.len() + CHUNK_64K_SIZE, b'B');

        let mut resp_64k_close = Vec::with_capacity(128 + CHUNK_64K_SIZE);
        resp_64k_close.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n",
        );
        resp_64k_close.resize(resp_64k_close.len() + CHUNK_64K_SIZE, b'B');

        let mut resp_cps_close = Vec::with_capacity(128 + 256);
        resp_cps_close.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 256\r\nConnection: close\r\n\r\n",
        );
        resp_cps_close.resize(resp_cps_close.len() + 256, b'C');

        Self {
            resp_1k_ka,
            resp_1k_close,
            resp_64k_ka,
            resp_64k_close,
            hdr_4m_close: b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4194304\r\nConnection: close\r\n\r\n",
            chunk_64k: vec![b'D'; CHUNK_64K_SIZE],
            resp_cps_close,
            resp_404_close: b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
            resp_400_close: b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
        }
    }
}

struct Stats {
    total: AtomicU64,
    rewritten_f: AtomicU64,
    leaked: AtomicU64,
    bytes_out: AtomicU64,
    last_ua: Mutex<String>,
}

impl Stats {
    fn new() -> Self {
        Self {
            total: AtomicU64::new(0),
            rewritten_f: AtomicU64::new(0),
            leaked: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            last_ua: Mutex::new(String::new()),
        }
    }

    #[inline]
    fn is_all_f(ua: &[u8]) -> bool {
        !ua.is_empty() && ua.iter().all(|&b| b == b'F')
    }

    #[inline]
    fn record(&self, ua: &[u8], bytes_written: u64) {
        let all_f = Self::is_all_f(ua);
        let prev = self.total.fetch_add(1, Ordering::Relaxed);
        if all_f {
            self.rewritten_f.fetch_add(1, Ordering::Relaxed);
        } else {
            self.leaked.fetch_add(1, Ordering::Relaxed);
        }
        self.bytes_out.fetch_add(bytes_written, Ordering::Relaxed);

        // Avoid mutex contention on the hot path: always capture the very first
        // request and any leaked UA; otherwise sample every 256th request via try_lock.
        if prev == 0 || !all_f {
            if let Ok(mut guard) = self.last_ua.lock() {
                store_ua(&mut guard, ua);
            }
        } else if (prev & 0xff) == 0 {
            if let Ok(mut guard) = self.last_ua.try_lock() {
                store_ua(&mut guard, ua);
            }
        }
    }

    fn reset(&self) {
        self.total.store(0, Ordering::SeqCst);
        self.rewritten_f.store(0, Ordering::SeqCst);
        self.leaked.store(0, Ordering::SeqCst);
        self.bytes_out.store(0, Ordering::SeqCst);
        if let Ok(mut guard) = self.last_ua.lock() {
            guard.clear();
        }
    }

    fn snapshot_json(&self) -> String {
        let total = self.total.load(Ordering::SeqCst);
        let rewritten_f = self.rewritten_f.load(Ordering::SeqCst);
        let leaked = self.leaked.load(Ordering::SeqCst);
        let bytes_out = self.bytes_out.load(Ordering::SeqCst);
        let last_ua = self
            .last_ua
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        format!(
            "{{\"total\":{},\"rewritten_f\":{},\"leaked\":{},\"bytes_out\":{},\"last_ua\":\"{}\"}}",
            total,
            rewritten_f,
            leaked,
            bytes_out,
            json_escape(&last_ua)
        )
    }
}

fn store_ua(dst: &mut String, ua: &[u8]) {
    dst.clear();
    let capped = if ua.len() > 256 { &ua[..256] } else { ua };
    dst.push_str(&String::from_utf8_lossy(capped));
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

struct PoolState {
    queue: VecDeque<TcpStream>,
    idle: usize,
    spawning: usize,
    total: usize,
}

struct WorkerPool {
    state: Mutex<PoolState>,
    cvar: Condvar,
    max_workers: usize,
    stats: Arc<Stats>,
    resps: Arc<StaticResponses>,
}

impl WorkerPool {
    fn new(max_workers: usize, stats: Arc<Stats>, resps: Arc<StaticResponses>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PoolState {
                queue: VecDeque::with_capacity(256),
                idle: 0,
                spawning: 0,
                total: 0,
            }),
            cvar: Condvar::new(),
            max_workers: max_workers.max(16),
            stats,
            resps,
        })
    }

    fn dispatch(self: &Arc<Self>, stream: TcpStream) {
        let mut st = self.state.lock().unwrap();
        st.queue.push_back(stream);
        let need_spawn = st.queue.len() > st.idle + st.spawning && st.total < self.max_workers;
        if need_spawn {
            st.total += 1;
            st.spawning += 1;
        }
        self.cvar.notify_one();
        drop(st);

        if need_spawn {
            let pool = Arc::clone(self);
            let builder = thread::Builder::new()
                .name("bench-srv-w".to_string())
                .stack_size(WORKER_STACK_SIZE);
            if builder.spawn(move || pool.worker_loop()).is_err() {
                let mut st = self.state.lock().unwrap();
                st.total = st.total.saturating_sub(1);
                st.spawning = st.spawning.saturating_sub(1);
            }
        }
    }

    fn worker_loop(self: Arc<Self>) {
        let mut req_buf = vec![0u8; REQ_BUF_CAP];
        let mut first_iter = true;
        loop {
            let stream = {
                let mut st = self.state.lock().unwrap();
                if first_iter {
                    st.spawning = st.spawning.saturating_sub(1);
                    first_iter = false;
                }
                loop {
                    if let Some(s) = st.queue.pop_front() {
                        break s;
                    }
                    st.idle += 1;
                    st = self.cvar.wait(st).unwrap();
                    st.idle = st.idle.saturating_sub(1);
                }
            };
            handle_conn(stream, &self.stats, &self.resps, &mut req_buf);
        }
    }
}

#[inline]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let mut i = 0;
    let limit = buf.len() - 3;
    while i < limit {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

#[inline]
fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

#[inline]
fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' || first == b'\r' || first == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' || last == b'\r' || last == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

struct ParsedHeaders {
    path_range: (usize, usize),
    ua_range: Option<(usize, usize)>,
    client_close: bool,
    content_length: usize,
}

fn parse_request_headers(hdr: &[u8]) -> Option<ParsedHeaders> {
    let first_crlf = hdr.windows(2).position(|w| w == b"\r\n")?;
    let req_line = &hdr[..first_crlf];
    let sp1 = req_line.iter().position(|&b| b == b' ')?;
    let rest = &req_line[sp1 + 1..];
    let sp2 = rest.iter().position(|&b| b == b' ')?;
    let path_start = sp1 + 1;
    let path_end = path_start + sp2;
    let ver = &rest[sp2 + 1..];
    let mut client_close = ver.starts_with(b"HTTP/1.0");
    let mut ua_range = None;
    let mut content_length = 0usize;

    let mut pos = first_crlf + 2;
    while pos < hdr.len() {
        let line_end = match hdr[pos..].windows(2).position(|w| w == b"\r\n") {
            Some(off) => pos + off,
            None => break,
        };
        if line_end == pos {
            break;
        }
        let line = &hdr[pos..line_end];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = trim_ascii(&line[..colon]);
            let val_raw = &line[colon + 1..];
            let val = trim_ascii(val_raw);
            if eq_ignore_ascii_case(name, b"user-agent") {
                let val_ptr = val.as_ptr() as usize;
                let base_ptr = hdr.as_ptr() as usize;
                let v_start = val_ptr - base_ptr;
                ua_range = Some((v_start, v_start + val.len()));
            } else if eq_ignore_ascii_case(name, b"connection") {
                if eq_ignore_ascii_case(val, b"close") {
                    client_close = true;
                } else if eq_ignore_ascii_case(val, b"keep-alive") {
                    client_close = false;
                }
            } else if eq_ignore_ascii_case(name, b"content-length") {
                if let Ok(s) = std::str::from_utf8(val) {
                    if let Ok(n) = s.parse::<usize>() {
                        content_length = n;
                    }
                }
            }
        }
        pos = line_end + 2;
    }

    Some(ParsedHeaders {
        path_range: (path_start, path_end),
        ua_range,
        client_close,
        content_length,
    })
}

fn write_json_resp(stream: &mut TcpStream, body: &str, keep_alive: bool) -> io::Result<u64> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{}",
        body.len(),
        conn,
        body
    );
    let bytes = resp.as_bytes();
    stream.write_all(bytes)?;
    Ok(bytes.len() as u64)
}

fn handle_conn(
    mut stream: TcpStream,
    stats: &Stats,
    resps: &StaticResponses,
    buf: &mut [u8],
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let mut filled: usize = 0;

    loop {
        let hdr_end = loop {
            if let Some(end) = find_header_end(&buf[..filled]) {
                break end;
            }
            if filled >= buf.len() {
                let _ = stream.write_all(resps.resp_400_close);
                return;
            }
            match stream.read(&mut buf[filled..]) {
                Ok(0) => return,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        };

        let parsed = match parse_request_headers(&buf[..hdr_end]) {
            Some(p) => p,
            None => {
                let _ = stream.write_all(resps.resp_400_close);
                return;
            }
        };

        let mut req_end = hdr_end;
        if parsed.content_length > 0 {
            let have_body = filled.saturating_sub(hdr_end);
            if have_body >= parsed.content_length {
                req_end = hdr_end + parsed.content_length;
            } else {
                let mut remain = parsed.content_length - have_body;
                req_end = filled;
                let mut drain = [0u8; 2048];
                while remain > 0 {
                    let to_read = remain.min(drain.len());
                    match stream.read(&mut drain[..to_read]) {
                        Ok(0) => return,
                        Ok(n) => remain -= n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return,
                    }
                }
            }
        }

        let path = &buf[parsed.path_range.0..parsed.path_range.1];
        let ua: &[u8] = match parsed.ua_range {
            Some((s, e)) => &buf[s..e],
            None => &[],
        };

        let keep_alive = !parsed.client_close;
        let should_close: bool;

        if path == b"/1k" || path.starts_with(b"/1k/") {
            let payload = if keep_alive {
                &resps.resp_1k_ka
            } else {
                &resps.resp_1k_close
            };
            if stream.write_all(payload).is_err() {
                return;
            }
            stats.record(ua, payload.len() as u64);
            should_close = !keep_alive;
        } else if path == b"/64k" || path.starts_with(b"/64k/") {
            let payload = if keep_alive {
                &resps.resp_64k_ka
            } else {
                &resps.resp_64k_close
            };
            if stream.write_all(payload).is_err() {
                return;
            }
            stats.record(ua, payload.len() as u64);
            should_close = !keep_alive;
        } else if path == b"/4m" || path.starts_with(b"/4m/") {
            if stream.write_all(resps.hdr_4m_close).is_err() {
                return;
            }
            let mut total_out = resps.hdr_4m_close.len() as u64;
            for _ in 0..FOUR_MIB_CHUNKS {
                if stream.write_all(&resps.chunk_64k).is_err() {
                    return;
                }
                total_out += CHUNK_64K_SIZE as u64;
            }
            stats.record(ua, total_out);
            should_close = true;
        } else if path == b"/cps" || path.starts_with(b"/cps/") {
            if stream.write_all(&resps.resp_cps_close).is_err() {
                return;
            }
            stats.record(ua, resps.resp_cps_close.len() as u64);
            should_close = true;
        } else if path == b"/__stats" {
            let body = stats.snapshot_json();
            if write_json_resp(&mut stream, &body, false).is_err() {
                return;
            }
            should_close = true;
        } else if path == b"/__reset" {
            stats.reset();
            if write_json_resp(&mut stream, "{\"ok\":true}", false).is_err() {
                return;
            }
            should_close = true;
        } else if path == b"/echo" || path.starts_with(b"/echo/") || path.starts_with(b"/echo?") {
            let ua_str = String::from_utf8_lossy(ua);
            let path_str = String::from_utf8_lossy(path);
            let peer_str = stream
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            let all_f = Stats::is_all_f(ua);
            let body = format!(
                "{{\"ua\":\"{}\",\"ua_len\":{},\"all_f\":{},\"peer\":\"{}\",\"path\":\"{}\"}}",
                json_escape(&ua_str),
                ua.len(),
                all_f,
                json_escape(&peer_str),
                json_escape(&path_str)
            );
            if write_json_resp(&mut stream, &body, keep_alive).is_err() {
                return;
            }
            should_close = !keep_alive;
        } else {
            let _ = stream.write_all(resps.resp_404_close);
            should_close = true;
        }

        if should_close {
            return;
        }

        if req_end < filled {
            buf.copy_within(req_end..filled, 0);
            filled -= req_end;
        } else {
            filled = 0;
        }
    }
}

fn print_usage() {
    eprintln!("Usage: bench_srv [--listen <IP:PORT>]... [--max-workers <N>]");
    eprintln!("Defaults: --listen 0.0.0.0:18080 --max-workers 512");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut addrs: Vec<String> = Vec::new();
    let mut max_workers: usize = 512;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" | "-l" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --listen requires an argument");
                    std::process::exit(2);
                }
                addrs.push(args[i].clone());
            }
            "--max-workers" | "-w" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --max-workers requires an argument");
                    std::process::exit(2);
                }
                max_workers = args[i].parse().unwrap_or_else(|_| {
                    eprintln!("error: invalid --max-workers value: {}", args[i]);
                    std::process::exit(2);
                });
            }
            "--help" | "-h" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("error: unknown argument: {}", other);
                print_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if addrs.is_empty() {
        addrs.push("0.0.0.0:18080".to_string());
    }

    let stats = Arc::new(Stats::new());
    let resps = Arc::new(StaticResponses::new());
    let pool = WorkerPool::new(max_workers, stats, resps);

    let mut listeners: Vec<(SocketAddr, TcpListener)> = Vec::with_capacity(addrs.len());
    for addr_str in &addrs {
        let listener = TcpListener::bind(addr_str).unwrap_or_else(|e| {
            eprintln!("error: failed to bind {}: {}", addr_str, e);
            std::process::exit(1);
        });
        #[cfg(unix)]
        unsafe {
            let _ = listen(listener.as_raw_fd(), LISTEN_BACKLOG);
        }
        let local = listener.local_addr().unwrap();
        listeners.push((local, listener));
    }

    let bound_list: Vec<String> = listeners.iter().map(|(a, _)| a.to_string()).collect();
    println!(
        "bench_srv listening on {} (max_workers={}, backlog={})",
        bound_list.join(", "),
        max_workers,
        LISTEN_BACKLOG
    );
    let _ = io::stdout().flush();

    let mut handles = Vec::with_capacity(listeners.len());
    for (local, listener) in listeners {
        let pool_clone = Arc::clone(&pool);
        let h = thread::spawn(move || {
            for incoming in listener.incoming() {
                match incoming {
                    Ok(stream) => pool_clone.dispatch(stream),
                    Err(e) => {
                        if e.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
            eprintln!("listener on {} exited", local);
        });
        handles.push(h);
    }

    for h in handles {
        let _ = h.join();
    }
}
