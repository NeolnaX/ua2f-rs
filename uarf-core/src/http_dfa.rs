use memchr::memchr;
use smallvec::SmallVec;

/// Known HTTP/1.x request method prefixes (including trailing space).
const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"PROPFIND ",
    b"MKCOL ",
    b"COPY ",
    b"MOVE ",
    b"LOCK ",
    b"UNLOCK ",
];

const USER_AGENT_NAME: &[u8] = b"user-agent";
const CONNECTION_NAME: &[u8] = b"connection";
const CONTENT_LENGTH_NAME: &[u8] = b"content-length";
const TRANSFER_ENCODING_NAME: &[u8] = b"transfer-encoding";
const UPGRADE_NAME: &[u8] = b"upgrade";

/// A byte span inside the current TCP payload belonging to a `User-Agent` header value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UaSpan {
    /// Byte offset inside the current TCP payload slice.
    pub offset: usize,
    /// Number of bytes to overwrite in-place.
    pub len: usize,
    /// Starting byte offset into the replacement template (supports cross-segment UA values).
    pub repl_offset: usize,
}

/// Classification / offload verdict produced after feeding a TCP payload to `HttpStreamDfa`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowVerdict {
    /// Still buffering/parsing an incomplete HTTP method prefix.
    NeedMore,
    /// Confirmed non-HTTP traffic -> mark 43 (`NotHttp`) for immediate flowtable offload.
    NotHttp,
    /// HTTP stream that must remain on CPU path -> mark 44 (`HttpKeepAlive`).
    HttpKeepAlive,
    /// HTTP request finished (`\r\n\r\n` + any request body) with `Connection: close` (or HTTP/1.0)
    /// Retained legacy verdict name: the caller keeps mark 44 and rewrite history
    /// until conntrack destruction; completion does not prove TCP delivery.
    HttpCloseOffload,
}

/// Fast zero-allocation check: could `data` be the beginning of an HTTP request method?
/// Permits up to 2 leading empty CRLF/LF lines per RFC 7230 Section 3.5.
pub fn looks_like_http_start(data: &[u8]) -> bool {
    let mut skip = 0usize;
    while skip < data.len() && skip < 4 && (data[skip] == b'\r' || data[skip] == b'\n') {
        skip += 1;
    }
    let trimmed = &data[skip..];
    if trimmed.is_empty() {
        return true;
    }
    for &m in HTTP_METHODS {
        let cmp_len = trimmed.len().min(m.len());
        if &trimmed[..cmp_len] == &m[..cmp_len] {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Matching initial HTTP method prefix across potentially split bytes.
    MethodPrefix,
    /// Inside request line after method space; tracking last bytes for `HTTP/1.0`.
    RequestLine,
    /// Expecting `\n` after `\r` on request line.
    RequestLineLf,
    /// Start of a header line (checking for `\r` / `\n` indicating end of headers, or header name).
    HeaderStart,
    /// Reading header name up to `:`.
    HeaderName,
    /// Inside `User-Agent:` skipping leading OWS (` ` or `\t`).
    UaSkipOws,
    /// Inside `User-Agent:` value bytes (recording `UaSpan`s for in-place overwrite).
    UaValue,
    /// Inside `Connection:` value, scanning for `close` / `keep-alive` tokens.
    ConnValue,
    /// Inside `Content-Length:` value, parsing decimal byte count.
    ContentLenValue,
    /// Inside `Transfer-Encoding:` value, scanning for `chunked`.
    TransferEncValue,
    /// Skipping value of any other header up to `\r` or `\n`.
    OtherValue,
    /// Expecting `\n` after `\r` at end of header line.
    HeaderValueLf,
    /// Expecting `\n` after blank-line `\r` (end of headers).
    HeadersEndLf,
    /// Skipping fixed-length HTTP request body (`Content-Length`) before next Keep-Alive request.
    BodyFixed,
    /// Skipping chunked request body: reading hex chunk size line.
    ChunkSize,
    /// Ignore extensions (including quoted strings) through the size-line CRLF.
    ChunkExtension,
    /// Expecting `\n` after `\r` on chunk size line.
    ChunkSizeLf,
    /// Skipping `chunk_rem` bytes of chunk data.
    ChunkData,
    /// Expecting `\r\n` after chunk data.
    ChunkDataCr,
    ChunkDataLf,
    /// Skipping optional trailers after final `0\r\n` chunk.
    ChunkTrailerStart,
    ChunkTrailerLine,
    ChunkTrailerLf,
    ChunkEndLf,
    /// Terminal non-HTTP state.
    NotHttp,
    /// Terminal close-offload state.
    ClosedOffload,
    /// Protocol-switched tunnel (`CONNECT` or `Upgrade:` / WebSocket):
    /// stops HTTP parsing immediately and lets subsequent binary tunnel payloads
    /// transition to `NotHttp` (`ct mark = 43`) without touching encrypted bytes.
    Tunneled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderKind {
    UserAgent,
    Connection,
    ContentLength,
    TransferEncoding,
    Upgrade,
    Other,
}

/// Pure-Rust streaming HTTP/1.x DFA that detects & locates `User-Agent` spans across arbitrary
/// TCP segment boundaries, handles Keep-Alive multi-request streams, and identifies `Connection: close`.
#[derive(Debug, Clone)]
pub struct HttpStreamDfa {
    state: State,
    /// Method prefix buffer (max HTTP method with space is 9 bytes: `PROPFIND `).
    method_buf: [u8; 10],
    method_len: u8,
    /// Sliding tail of request line (last 8 bytes) to detect `HTTP/1.0`.
    req_tail: [u8; 8],
    req_tail_len: u8,
    /// Header name accumulator (lowercase ASCII, up to 20 bytes; longer names -> Other).
    hdr_name: [u8; 20],
    hdr_name_len: u8,
    hdr_name_overflow: bool,
    /// Current token buffer for `Connection:` / `Transfer-Encoding:` value parsing.
    tok_buf: [u8; 16],
    tok_len: u8,
    /// Replacement offset within the current `User-Agent` value (supports cross-segment UA values).
    ua_repl_offset: usize,
    /// Per-request connection semantics.
    is_http_1_0: bool,
    is_connect_method: bool,
    saw_upgrade: bool,
    saw_conn_close: bool,
    saw_conn_keepalive: bool,
    is_chunked: bool,
    last_hdr_was_ua: bool,
    leading_crlf_bytes: u8,
    content_length: u64,
    body_remaining: u64,
    chunk_size_acc: u64,
    chunk_size_has_digit: bool,
    chunk_rem: u64,
    /// Confirmed HTTP at least once on this connection.
    confirmed_http: bool,
    /// Optional TCP sequence tracker to ignore duplicate retransmissions.
    pub next_seq: Option<u32>,
    pub reordered_seq_end: Option<u32>,
    pub desync_pkts: u8,
    pub desync_bytes: u32,
}

#[cfg(test)]
pub fn scan_stateless(payload: &[u8], spans: &mut SmallVec<[UaSpan; 8]>) {
    let mut dfa = HttpStreamDfa::new();
    let _ = dfa.feed(payload, spans);
}

impl Default for HttpStreamDfa {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpStreamDfa {
    pub fn new() -> Self {
        Self {
            state: State::MethodPrefix,
            method_buf: [0; 10],
            method_len: 0,
            req_tail: [0; 8],
            req_tail_len: 0,
            hdr_name: [0; 20],
            hdr_name_len: 0,
            hdr_name_overflow: false,
            tok_buf: [0; 16],
            tok_len: 0,
            ua_repl_offset: 0,
            is_http_1_0: false,
            is_connect_method: false,
            saw_upgrade: false,
            saw_conn_close: false,
            saw_conn_keepalive: false,
            is_chunked: false,
            last_hdr_was_ua: false,
            leading_crlf_bytes: 0,
            content_length: 0,
            body_remaining: 0,
            chunk_size_acc: 0,
            chunk_size_has_digit: false,
            chunk_rem: 0,
            confirmed_http: false,
            next_seq: None,
            reordered_seq_end: None,
            desync_pkts: 0,
            desync_bytes: 0,
        }
    }

    fn reset_for_next_request(&mut self) {
        self.state = State::MethodPrefix;
        self.method_len = 0;
        self.req_tail_len = 0;
        self.hdr_name_len = 0;
        self.hdr_name_overflow = false;
        self.tok_len = 0;
        self.ua_repl_offset = 0;
        self.is_http_1_0 = false;
        self.is_connect_method = false;
        self.saw_upgrade = false;
        self.saw_conn_close = false;
        self.saw_conn_keepalive = false;
        self.is_chunked = false;
        self.last_hdr_was_ua = false;
        self.leading_crlf_bytes = 0;
        self.content_length = 0;
        self.body_remaining = 0;
        self.chunk_size_acc = 0;
        self.chunk_size_has_digit = false;
        self.chunk_rem = 0;
    }

    /// Returns `true` while the per-connection desync reorder budget has room.
    #[inline]
    pub fn desync_reorder_budget_remaining(&self, max_bytes: u32, max_packets: u32) -> bool {
        self.desync_bytes < max_bytes && (self.desync_pkts as u32) < max_packets
    }

    /// Returns `true` when `seq` starts before the end of the last reordered payload.
    #[inline]
    pub fn is_reordered_retransmit(&self, seq: u32) -> bool {
        self.reordered_seq_end
            .is_some_and(|end| (seq.wrapping_sub(end) as i32) < 0)
    }

    /// Commits one successfully sent/reordered packet and reports whether budget remains.
    ///
    /// Callers must only invoke this after both the raw second-half send and the local
    /// first-half truncation succeeded, so failed sends never consume reorder budget.
    pub fn commit_desync_reorder(
        &mut self,
        seq: u32,
        payload_len: usize,
        max_bytes: u32,
        max_packets: u32,
    ) -> bool {
        self.desync_pkts = self.desync_pkts.saturating_add(1);
        self.desync_bytes = self.desync_bytes.saturating_add(payload_len as u32);
        self.reordered_seq_end = Some(seq.wrapping_add(payload_len as u32));
        self.desync_reorder_budget_remaining(max_bytes, max_packets)
    }

    fn push_req_tail(&mut self, b: u8) {
        if (self.req_tail_len as usize) < self.req_tail.len() {
            self.req_tail[self.req_tail_len as usize] = b;
            self.req_tail_len += 1;
        } else {
            self.req_tail.copy_within(1.., 0);
            self.req_tail[7] = b;
        }
    }

    fn finish_request_line(&mut self) {
        if self.req_tail_len == 8 && &self.req_tail == b"HTTP/1.0" {
            self.is_http_1_0 = true;
        }
    }

    /// Returns true if an out-of-order segment `[diff, diff + seg_len)` lies strictly
    /// within the remaining `Content-Length` fixed body (guaranteed zero HTTP headers).
    #[inline]
    pub fn is_within_fixed_body(&self, diff: u64, seg_len: u64) -> bool {
        matches!(self.state, State::BodyFixed)
            && seg_len > 0
            && diff.checked_add(seg_len).is_some_and(|end| end <= self.body_remaining)
    }

    /// Consumes already-passed out-of-order body bytes once the preceding gap closes.
    #[inline]
    pub fn advance_fixed_body(&mut self, bytes: u64) {
        if !matches!(self.state, State::BodyFixed) || bytes == 0 {
            return;
        }
        if bytes >= self.body_remaining {
            self.body_remaining = 0;
            self.finish_body();
        } else {
            self.body_remaining -= bytes;
        }
    }

    fn classify_header(&self) -> HeaderKind {
        if self.hdr_name_overflow {
            return HeaderKind::Other;
        }
        let name = &self.hdr_name[..self.hdr_name_len as usize];
        if name == USER_AGENT_NAME {
            HeaderKind::UserAgent
        } else if name == CONNECTION_NAME {
            HeaderKind::Connection
        } else if name == CONTENT_LENGTH_NAME {
            HeaderKind::ContentLength
        } else if name == TRANSFER_ENCODING_NAME {
            HeaderKind::TransferEncoding
        } else if name == UPGRADE_NAME {
            HeaderKind::Upgrade
        } else {
            HeaderKind::Other
        }
    }

    fn flush_conn_token(&mut self) {
        let tok = &self.tok_buf[..self.tok_len as usize];
        if tok == b"close" {
            self.saw_conn_close = true;
        } else if tok == b"keep-alive" {
            self.saw_conn_keepalive = true;
        } else if tok == b"upgrade" {
            self.saw_upgrade = true;
        }
        self.tok_len = 0;
    }

    fn flush_te_token(&mut self) {
        let tok = &self.tok_buf[..self.tok_len as usize];
        if tok == b"chunked" {
            self.is_chunked = true;
        }
        self.tok_len = 0;
    }

    fn should_close_offload(&self) -> bool {
        self.saw_conn_close || (self.is_http_1_0 && !self.saw_conn_keepalive)
    }

    fn finish_headers(&mut self) {
        self.last_hdr_was_ua = false;
        if self.is_connect_method || self.saw_upgrade {
            self.state = State::Tunneled;
        } else if self.is_chunked {
            self.chunk_size_acc = 0;
            self.chunk_size_has_digit = false;
            self.state = State::ChunkSize;
        } else if self.content_length > 0 {
            self.body_remaining = self.content_length;
            self.state = State::BodyFixed;
        } else if self.should_close_offload() {
            self.state = State::ClosedOffload;
        } else {
            self.reset_for_next_request();
        }
    }

    fn finish_body(&mut self) {
        if self.should_close_offload() {
            self.state = State::ClosedOffload;
        } else {
            self.reset_for_next_request();
        }
    }

    /// Feeds one TCP payload chunk into the streaming DFA.
    /// Appends any `User-Agent` value spans within `data` into `spans` and returns the flow verdict.
    pub fn feed(&mut self, data: &[u8], spans: &mut SmallVec<[UaSpan; 8]>) -> FlowVerdict {
        spans.clear();
        if matches!(self.state, State::NotHttp) {
            return FlowVerdict::NotHttp;
        }
        if matches!(self.state, State::Tunneled) {
            // A subsequent segment arrived strictly after CONNECT / Upgrade headers:
            // the tunnel is now carrying opaque binary (TLS / WebSocket) traffic.
            self.state = State::NotHttp;
            return FlowVerdict::NotHttp;
        }
        if matches!(self.state, State::ClosedOffload) {
            return FlowVerdict::HttpCloseOffload;
        }

        let mut i = 0usize;
        let len = data.len();

        while i < len {
            match self.state {
                State::NotHttp => return FlowVerdict::NotHttp,
                State::ClosedOffload => return FlowVerdict::HttpCloseOffload,
                State::Tunneled => {
                    // Stay HttpKeepAlive on the request packet that ended the CONNECT/Upgrade
                    // headers so retransmissions of the handshake still get UA rewriting.
                    return FlowVerdict::HttpKeepAlive;
                }

                State::MethodPrefix => {
                    let b = data[i];
                    // RFC 7230 Section 3.5: ignore up to 2 leading empty lines before Request-Line.
                    if self.method_len == 0
                        && (b == b'\r' || b == b'\n')
                        && self.leading_crlf_bytes < 4
                    {
                        self.leading_crlf_bytes += 1;
                        i += 1;
                        continue;
                    }
                    i += 1;
                    if (self.method_len as usize) < self.method_buf.len() {
                        self.method_buf[self.method_len as usize] = b;
                        self.method_len += 1;
                    } else {
                        if !self.confirmed_http {
                            self.state = State::NotHttp;
                            return FlowVerdict::NotHttp;
                        }
                        // Unrecognized non-HTTP bytes after a confirmed HTTP request
                        // (e.g. protocol switch): never feed opaque binary into header parsing.
                        self.state = State::Tunneled;
                        return FlowVerdict::HttpKeepAlive;
                    }

                    let cur = &self.method_buf[..self.method_len as usize];
                    let mut exact = false;
                    let mut prefix = false;
                    for &m in HTTP_METHODS {
                        if cur == m {
                            exact = true;
                            break;
                        }
                        if cur.len() < m.len() && &m[..cur.len()] == cur {
                            prefix = true;
                        }
                    }

                    if exact {
                        self.confirmed_http = true;
                        self.is_connect_method = cur == b"CONNECT ";
                        self.req_tail_len = 0;
                        self.state = State::RequestLine;
                    } else if !prefix {
                        if !self.confirmed_http {
                            self.state = State::NotHttp;
                            return FlowVerdict::NotHttp;
                        }
                        // Non-HTTP payload after a confirmed HTTP request (e.g., WebSocket / raw upgrade):
                        // enter Tunneled so we never misparse binary bytes as HTTP headers.
                        self.state = State::Tunneled;
                        return FlowVerdict::HttpKeepAlive;
                    }
                }

                State::RequestLine => {
                    if let Some(pos) = memchr(b'\n', &data[i..]) {
                        let end = i + pos;
                        let line_end = if end > i && data[end - 1] == b'\r' {
                            end - 1
                        } else {
                            end
                        };
                        // Feed up to last 8 bytes before CR/LF into req_tail.
                        let start = line_end.saturating_sub(8).max(i);
                        for &b in &data[start..line_end] {
                            self.push_req_tail(b);
                        }
                        self.finish_request_line();
                        self.state = State::HeaderStart;
                        i = end + 1;
                    } else {
                        let b_end = if data[len - 1] == b'\r' { len - 1 } else { len };
                        let start = b_end.saturating_sub(8).max(i);
                        for &b in &data[start..b_end] {
                            self.push_req_tail(b);
                        }
                        if b_end < len {
                            self.finish_request_line();
                            self.state = State::RequestLineLf;
                        }
                        i = len;
                    }
                }

                State::RequestLineLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.state = State::HeaderStart;
                }

                State::HeaderStart => {
                    let b = data[i];
                    if b == b'\r' {
                        i += 1;
                        self.state = State::HeadersEndLf;
                    } else if b == b'\n' {
                        i += 1;
                        self.finish_headers();
                    } else if self.last_hdr_was_ua && (b == b' ' || b == b'\t') {
                        // RFC 7230 obs-fold continuation of User-Agent header: scrub folded lines too.
                        self.state = State::UaSkipOws;
                    } else {
                        self.last_hdr_was_ua = false;
                        self.hdr_name_len = 0;
                        self.hdr_name_overflow = false;
                        self.state = State::HeaderName;
                    }
                }

                State::HeadersEndLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.finish_headers();
                }

                State::HeaderName => {
                    let b = data[i];
                    i += 1;
                    if b == b':' {
                        match self.classify_header() {
                            HeaderKind::UserAgent => {
                                self.ua_repl_offset = 0;
                                self.last_hdr_was_ua = true;
                                self.state = State::UaSkipOws;
                            }
                            HeaderKind::Connection => {
                                self.last_hdr_was_ua = false;
                                self.tok_len = 0;
                                self.state = State::ConnValue;
                            }
                            HeaderKind::ContentLength => {
                                self.last_hdr_was_ua = false;
                                self.content_length = 0;
                                self.state = State::ContentLenValue;
                            }
                            HeaderKind::TransferEncoding => {
                                self.last_hdr_was_ua = false;
                                self.tok_len = 0;
                                self.state = State::TransferEncValue;
                            }
                            HeaderKind::Upgrade => {
                                self.last_hdr_was_ua = false;
                                self.saw_upgrade = true;
                                self.state = State::OtherValue;
                            }
                            HeaderKind::Other => {
                                self.last_hdr_was_ua = false;
                                self.state = State::OtherValue;
                            }
                        }
                    } else if b == b'\r' {
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        self.state = State::HeaderStart;
                    } else if !self.hdr_name_overflow {
                        if (self.hdr_name_len as usize) < self.hdr_name.len() {
                            self.hdr_name[self.hdr_name_len as usize] = b.to_ascii_lowercase();
                            self.hdr_name_len += 1;
                        } else {
                            self.hdr_name_overflow = true;
                        }
                    }
                }

                State::UaSkipOws => {
                    let b = data[i];
                    if b == b' ' || b == b'\t' {
                        i += 1;
                    } else if b == b'\r' {
                        i += 1;
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        i += 1;
                        self.state = State::HeaderStart;
                    } else {
                        self.state = State::UaValue;
                    }
                }

                State::UaValue => {
                    let span_start = i;
                    let mut end = i;
                    let mut ended_cr = false;
                    let mut ended_lf = false;
                    while end < len {
                        let b = data[end];
                        if b == b'\r' {
                            ended_cr = true;
                            break;
                        } else if b == b'\n' {
                            ended_lf = true;
                            break;
                        }
                        end += 1;
                    }
                    let span_len = end - span_start;
                    if span_len > 0 {
                        spans.push(UaSpan {
                            offset: span_start,
                            len: span_len,
                            repl_offset: self.ua_repl_offset,
                        });
                        self.ua_repl_offset += span_len;
                    }
                    if ended_cr {
                        i = end + 1;
                        self.state = State::HeaderValueLf;
                    } else if ended_lf {
                        i = end + 1;
                        self.state = State::HeaderStart;
                    } else {
                        i = len;
                    }
                }

                State::ConnValue => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.flush_conn_token();
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        self.flush_conn_token();
                        self.state = State::HeaderStart;
                    } else if b == b',' || b == b' ' || b == b'\t' {
                        self.flush_conn_token();
                    } else if (self.tok_len as usize) < self.tok_buf.len() {
                        self.tok_buf[self.tok_len as usize] = b.to_ascii_lowercase();
                        self.tok_len += 1;
                    }
                }

                State::ContentLenValue => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        self.state = State::HeaderStart;
                    } else if b.is_ascii_digit() {
                        self.content_length = self
                            .content_length
                            .saturating_mul(10)
                            .saturating_add((b - b'0') as u64);
                    }
                }

                State::TransferEncValue => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.flush_te_token();
                        self.state = State::HeaderValueLf;
                    } else if b == b'\n' {
                        self.flush_te_token();
                        self.state = State::HeaderStart;
                    } else if b == b',' || b == b' ' || b == b'\t' {
                        self.flush_te_token();
                    } else if (self.tok_len as usize) < self.tok_buf.len() {
                        self.tok_buf[self.tok_len as usize] = b.to_ascii_lowercase();
                        self.tok_len += 1;
                    }
                }

                State::OtherValue => {
                    if let Some(pos) = memchr(b'\n', &data[i..]) {
                        i += pos + 1;
                        self.state = State::HeaderStart;
                    } else if data[len - 1] == b'\r' {
                        i = len;
                        self.state = State::HeaderValueLf;
                    } else {
                        i = len;
                    }
                }

                State::HeaderValueLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.state = State::HeaderStart;
                }

                State::BodyFixed => {
                    let avail = (len - i) as u64;
                    if avail >= self.body_remaining {
                        i += self.body_remaining as usize;
                        self.body_remaining = 0;
                        self.finish_body();
                    } else {
                        self.body_remaining -= avail;
                        i = len;
                    }
                }

                State::ChunkSize => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = State::ChunkSizeLf;
                    } else if b == b'\n' {
                        self.enter_chunk_body();
                    } else if b == b';' {
                        self.state = State::ChunkExtension;
                    } else if let Some(d) = hex_val(b) {
                        self.chunk_size_has_digit = true;
                        self.chunk_size_acc = self
                            .chunk_size_acc
                            .saturating_mul(16)
                            .saturating_add(d as u64);
                    }
                }

                State::ChunkExtension => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = State::ChunkSizeLf;
                    } else if b == b'\n' {
                        self.enter_chunk_body();
                    }
                }

                State::ChunkSizeLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.enter_chunk_body();
                }

                State::ChunkData => {
                    let avail = (len - i) as u64;
                    if avail >= self.chunk_rem {
                        i += self.chunk_rem as usize;
                        self.chunk_rem = 0;
                        self.state = State::ChunkDataCr;
                    } else {
                        self.chunk_rem -= avail;
                        i = len;
                    }
                }

                State::ChunkDataCr => {
                    let b = data[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = State::ChunkDataLf;
                    } else {
                        self.chunk_size_acc = 0;
                        self.chunk_size_has_digit = false;
                        self.state = State::ChunkSize;
                    }
                }

                State::ChunkDataLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.chunk_size_acc = 0;
                    self.chunk_size_has_digit = false;
                    self.state = State::ChunkSize;
                }

                State::ChunkTrailerStart => {
                    let b = data[i];
                    if b == b'\r' {
                        i += 1;
                        self.state = State::ChunkEndLf;
                    } else if b == b'\n' {
                        i += 1;
                        self.finish_body();
                    } else {
                        self.state = State::ChunkTrailerLine;
                    }
                }

                State::ChunkTrailerLine => {
                    if let Some(pos) = memchr(b'\n', &data[i..]) {
                        i += pos + 1;
                        self.state = State::ChunkTrailerStart;
                    } else if data[len - 1] == b'\r' {
                        i = len;
                        self.state = State::ChunkTrailerLf;
                    } else {
                        i = len;
                    }
                }

                State::ChunkTrailerLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.state = State::ChunkTrailerStart;
                }

                State::ChunkEndLf => {
                    if data[i] == b'\n' {
                        i += 1;
                    }
                    self.finish_body();
                }
            }
        }

        match self.state {
            State::NotHttp => FlowVerdict::NotHttp,
            State::ClosedOffload => FlowVerdict::HttpCloseOffload,
            _ if self.confirmed_http => FlowVerdict::HttpKeepAlive,
            _ => FlowVerdict::NeedMore,
        }
    }

    fn enter_chunk_body(&mut self) {
        if self.chunk_size_has_digit && self.chunk_size_acc == 0 {
            self.state = State::ChunkTrailerStart;
        } else {
            self.chunk_rem = self.chunk_size_acc;
            self.state = State::ChunkData;
        }
    }
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Fills `dst` with replacement bytes from `template` starting at `repl_offset`.
/// If `template` is empty, fills with `'F'` (classic UA2F behavior).
/// If `template` is non-empty, copies from `template` and right-pads with ASCII space `' '`.
pub fn fill_ua_replacement(dst: &mut [u8], template: &[u8], repl_offset: usize) {
    if template.is_empty() {
        dst.fill(b'F');
        return;
    }
    for (idx, slot) in dst.iter_mut().enumerate() {
        let pos = repl_offset + idx;
        *slot = if pos < template.len() {
            template[pos]
        } else {
            b' '
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_spans(buf: &mut [u8], spans: &[UaSpan], template: &[u8]) {
        for s in spans {
            fill_ua_replacement(
                &mut buf[s.offset..s.offset + s.len],
                template,
                s.repl_offset,
            );
        }
    }

    #[test]
    fn chunk_extensions_and_trailers_preserve_following_request_at_every_split() {
        let request = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1;foo=bar;quoted=\"abcdef\"\r\nx\r\n0;end=face\r\nX-Trailer: done\r\n\r\nGET /next HTTP/1.1\r\nUser-Agent: SecretUA/1.0\r\n\r\n";
        for split in 0..=request.len() {
            let mut dfa = HttpStreamDfa::new();
            let mut result = Vec::new();
            for part in [&request[..split], &request[split..]] {
                let mut spans = SmallVec::<[UaSpan; 8]>::new();
                dfa.feed(part, &mut spans);
                let mut output = part.to_vec();
                apply_spans(&mut output, &spans, b"");
                result.extend_from_slice(&output);
            }
            assert!(result.windows(26).any(|w| w == b"User-Agent: FFFFFFFFFFFF\r\n"), "split={split}");
        }
    }

    #[test]
    fn pipelined_and_http10_keepalive_requests_are_all_rewritten() {
        let mut dfa = HttpStreamDfa::new();
        let mut request = b"GET /one HTTP/1.0\r\nConnection: keep-alive\r\nUser-Agent: Secret\r\n\r\nPOST /two HTTP/1.1\r\nContent-Length: 0\r\nUser-Agent: AnotherSecret\r\n\r\n".to_vec();
        let mut spans = SmallVec::<[UaSpan; 8]>::new();
        assert_eq!(dfa.feed(&request, &mut spans), FlowVerdict::HttpKeepAlive);
        assert_eq!(spans.len(), 2);
        apply_spans(&mut request, &spans, b"");
        assert!(!request.windows(6).any(|w| w == b"Secret"));
    }

    #[test]
    fn tc01_single_packet_http_keepalive() {
        let mut dfa = HttpStreamDfa::new();
        let mut spans = SmallVec::new();
        let mut pkt =
            b"GET / HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Agent: Mozilla/5.0 TestAgent\r\n\r\n"
                .to_vec();
        let verdict = dfa.feed(&pkt, &mut spans);
        assert_eq!(verdict, FlowVerdict::HttpKeepAlive);
        assert_eq!(spans.len(), 1);
        apply_spans(&mut pkt, &spans, b"");
        assert!(pkt.windows(21).any(|w| w == b"FFFFFFFFFFFFFFFFFFFFF"));
        assert!(!pkt.windows(7).any(|w| w == b"Mozilla"));
    }

    #[test]
    fn tc02_keepalive_multiple_requests() {
        let mut dfa = HttpStreamDfa::new();
        let mut spans = SmallVec::new();
        for i in 0..10 {
            let mut req = format!(
                "GET /req/{i} HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Agent: AgentNumber-{i:02}\r\n\r\n"
            )
            .into_bytes();
            let verdict = dfa.feed(&req, &mut spans);
            assert_eq!(verdict, FlowVerdict::HttpKeepAlive);
            assert_eq!(spans.len(), 1);
            apply_spans(&mut req, &spans, b"");
            assert!(String::from_utf8_lossy(&req).contains("User-Agent: FFFFFFFFFFFFFF\r\n"));
        }
    }

    #[test]
    fn tc03_split_user_agent_across_segments() {
        let mut dfa = HttpStreamDfa::new();
        let mut spans = SmallVec::new();
        let p1 = b"GET / HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Ag".to_vec();
        let mut p2 = b"ent: SecretUA/1.0\r\n\r\n".to_vec();

        assert_eq!(dfa.feed(&p1, &mut spans), FlowVerdict::HttpKeepAlive);
        assert!(spans.is_empty());

        assert_eq!(dfa.feed(&p2, &mut spans), FlowVerdict::HttpKeepAlive);
        assert_eq!(spans.len(), 1);
        apply_spans(&mut p2, &spans, b"");
        assert_eq!(&p2, b"ent: FFFFFFFFFFFF\r\n\r\n");

        // Also verify 1-byte-at-a-time split across the UA value with a custom template.
        let mut dfa2 = HttpStreamDfa::new();
        let raw = b"POST /a HTTP/1.1\r\nContent-Length: 4\r\nuSeR-aGeNt: SecretUA/1.0\r\nConnection: close\r\n\r\nbody";
        let mut out = Vec::new();
        let mut last_verdict = FlowVerdict::NeedMore;
        for &b in raw {
            let mut chunk = [b];
            last_verdict = dfa2.feed(&chunk, &mut spans);
            apply_spans(&mut chunk, &spans, b"Custom");
            out.push(chunk[0]);
        }
        assert_eq!(last_verdict, FlowVerdict::HttpCloseOffload);
        assert_eq!(
            out,
            b"POST /a HTTP/1.1\r\nContent-Length: 4\r\nuSeR-aGeNt: Custom      \r\nConnection: close\r\n\r\nbody"
        );
    }

    #[test]
    fn tc04_non_http_detected_immediately() {
        let mut dfa = HttpStreamDfa::new();
        let mut spans = SmallVec::new();
        let tls_client_hello = [0x16u8, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00];
        assert_eq!(
            dfa.feed(&tls_client_hello, &mut spans),
            FlowVerdict::NotHttp
        );
        assert!(spans.is_empty());
    }

    #[test]
    fn tc05_connection_close_and_http_1_0_offload() {
        let mut dfa = HttpStreamDfa::new();
        let mut spans = SmallVec::new();
        let mut req = b"GET /100m.bin HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n".to_vec();
        assert_eq!(dfa.feed(&req, &mut spans), FlowVerdict::HttpCloseOffload);
        assert_eq!(spans.len(), 1);
        apply_spans(&mut req, &spans, b"");
        assert!(String::from_utf8_lossy(&req).contains("User-Agent: FFFFFFFFFF\r\n"));

        let mut dfa10 = HttpStreamDfa::new();
        let req10 = b"GET /old HTTP/1.0\r\nUser-Agent: OldClient\r\n\r\n";
        assert_eq!(dfa10.feed(req10, &mut spans), FlowVerdict::HttpCloseOffload);
    }

    #[test]
    fn tc06_connect_and_upgrade_offload_subsequent_binary_without_corruption() {
        let mut dfa = HttpStreamDfa::new();
        let mut spans = SmallVec::new();
        let mut req = b"CONNECT example.com:443 HTTP/1.1\r\nUser-Agent: SecretProxy/1.0\r\n\r\n".to_vec();
        assert_eq!(dfa.feed(&req, &mut spans), FlowVerdict::HttpKeepAlive);
        assert_eq!(spans.len(), 1);
        apply_spans(&mut req, &spans, b"");
        assert!(!req.windows(6).any(|w| w == b"Secret"));

        // Subsequent TLS / binary tunnel payload containing fake header text must NEVER be modified
        // and transitions cleanly to NotHttp for fast-path bypass.
        let tunnel_payload = b"\x16\x03\x01\x00\x20\nUser-Agent: DoNotTouch\r\n";
        assert_eq!(dfa.feed(tunnel_payload, &mut spans), FlowVerdict::NotHttp);
        assert!(spans.is_empty());

        let mut dfa_ws = HttpStreamDfa::new();
        let mut ws_req = b"GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: WsSecret\r\n\r\n".to_vec();
        assert_eq!(dfa_ws.feed(&ws_req, &mut spans), FlowVerdict::HttpKeepAlive);
        assert_eq!(spans.len(), 1);
        apply_spans(&mut ws_req, &spans, b"");
        assert!(!ws_req.windows(8).any(|w| w == b"WsSecret"));
        assert_eq!(dfa_ws.feed(b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", &mut spans), FlowVerdict::NotHttp);
        assert!(spans.is_empty());
    }

    #[test]
    fn tc07_leading_crlf_and_obs_fold_ua_are_rewritten() {
        let mut dfa = HttpStreamDfa::new();
        let mut spans = SmallVec::new();
        let mut req = b"\r\nGET / HTTP/1.1\r\nUser-Agent: FirstLine\r\n SecondFolded\r\nHost: a.com\r\n\r\n".to_vec();
        assert!(looks_like_http_start(&req));
        assert_eq!(dfa.feed(&req, &mut spans), FlowVerdict::HttpKeepAlive);
        assert_eq!(spans.len(), 2);
        apply_spans(&mut req, &spans, b"");
        assert!(!req.windows(9).any(|w| w == b"FirstLine"));
        assert!(!req.windows(12).any(|w| w == b"SecondFolded"));
    }
}
