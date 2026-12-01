use std::io;
use std::mem;
use std::os::fd::RawFd;

// Netlink & Netfilter protocol constants (Linux UAPI)
const AF_NETLINK: libc::c_int = libc::AF_NETLINK;
const NETLINK_NETFILTER: libc::c_int = 12;
const SOL_NETLINK: libc::c_int = 270;
const NETLINK_ADD_MEMBERSHIP: libc::c_int = 1;
const NETLINK_NO_ENOBUFS: libc::c_int = 5;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLMSG_ERROR: u16 = 0x02;

const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(1 << 15 | 1 << 14);

const NFNETLINK_V0: u8 = 0;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const NFNL_SUBSYS_QUEUE: u16 = 3;

// Conntrack netlink message types & groups
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NFNLGRP_CONNTRACK_DESTROY: libc::c_int = 3;

// Conntrack attributes (enum ctattr_type)
const CTA_MARK: u16 = 8;
const CTA_ID: u16 = 12;

// NFQUEUE message types (enum nfqnl_msg_types)
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;

// NFQUEUE config attributes (enum nfqnl_attr_config)
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;

// NFQUEUE config commands & copy mode
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_UNBIND: u8 = 2;
const NFQNL_COPY_PACKET: u8 = 2;

// NFQUEUE config flags
const NFQA_CFG_F_CONNTRACK: u32 = 1 << 1;

// NFQUEUE packet/verdict attributes (enum nfqnl_attr_type)
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CT: u16 = 11;
const NFQA_CAP_LEN: u16 = 13;

// nla_len includes its four-byte header. IPv4/IPv6 packets exceeding this
// representable payload are detected using CAP_LEN and fail closed.
pub const MAX_PACKET_COPY: u32 = u16::MAX as u32 - 4;
const RECEIVE_BUFFER_LEN: usize = 69632;

pub const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NfGenMsg {
    nfgen_family: u8,
    version: u8,
    res_id: u16, // big-endian
}

#[inline]
const fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

#[inline]
const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Small stack/reusable Netlink message builder (zero heap allocations on hot path).
struct NlMsgBuilder<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> NlMsgBuilder<'a> {
    fn new(
        buf: &'a mut [u8],
        msg_type: u16,
        flags: u16,
        seq: u32,
        family: u8,
        res_id: u16,
    ) -> Self {
        let hdr = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: msg_type,
            nlmsg_flags: flags,
            nlmsg_seq: seq,
            nlmsg_pid: 0,
        };
        let gen = NfGenMsg {
            nfgen_family: family,
            version: NFNETLINK_V0,
            res_id: res_id.to_be(),
        };
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts(&hdr as *const _ as *const u8, mem::size_of::<NlMsgHdr>())
        };
        let gen_bytes = unsafe {
            std::slice::from_raw_parts(&gen as *const _ as *const u8, mem::size_of::<NfGenMsg>())
        };
        buf[..16].copy_from_slice(hdr_bytes);
        buf[16..20].copy_from_slice(gen_bytes);
        Self { buf, pos: 20 }
    }

    fn put_attr(&mut self, attr_type: u16, data: &[u8]) -> bool {
        let total = 4 + data.len();
        let aligned = nla_align(total);
        if self.pos + aligned > self.buf.len() || total > u16::MAX as usize {
            return false;
        }
        let nla_len = (total as u16).to_ne_bytes();
        let nla_ty = attr_type.to_ne_bytes();
        self.buf[self.pos..self.pos + 2].copy_from_slice(&nla_len);
        self.buf[self.pos + 2..self.pos + 4].copy_from_slice(&nla_ty);
        self.buf[self.pos + 4..self.pos + 4 + data.len()].copy_from_slice(data);
        for b in &mut self.buf[self.pos + total..self.pos + aligned] {
            *b = 0;
        }
        self.pos += aligned;
        true
    }

    fn put_u32_be(&mut self, attr_type: u16, val: u32) -> bool {
        self.put_attr(attr_type, &val.to_be_bytes())
    }

    fn put_nested_ct_mark(&mut self, ct_mark: u32) -> bool {
        // Nested NFQA_CT containing a single CTA_MARK (4-byte header + 4-byte be32 = 8 bytes).
        let mut inner = [0u8; 8];
        inner[0..2].copy_from_slice(&(8u16).to_ne_bytes());
        inner[2..4].copy_from_slice(&CTA_MARK.to_ne_bytes());
        inner[4..8].copy_from_slice(&ct_mark.to_be_bytes());
        self.put_attr(NFQA_CT | NLA_F_NESTED, &inner)
    }

    fn finish(self) -> &'a [u8] {
        let len_bytes = (self.pos as u32).to_ne_bytes();
        self.buf[0..4].copy_from_slice(&len_bytes);
        &self.buf[..self.pos]
    }
}

fn open_nf_netlink_socket(rcvbuf_bytes: i32) -> io::Result<RawFd> {
    let fd = unsafe {
        libc::socket(
            AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let one: libc::c_int = 1;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            SOL_NETLINK,
            NETLINK_NO_ENOBUFS,
            &one as *const _ as *const libc::c_void,
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &rcvbuf_bytes as *const _ as *const libc::c_void,
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &rcvbuf_bytes as *const _ as *const libc::c_void,
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = 0;

    let ret = unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

fn send_to_kernel(fd: RawFd, data: &[u8]) -> io::Result<()> {
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = 0;

    let n = unsafe {
        libc::sendto(
            fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            0,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn recv_ack(fd: RawFd) -> io::Result<()> {
    let mut buf = [0u8; 512];
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n >= 20 {
        let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        if msg_type == NLMSG_ERROR {
            let err_code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
            if err_code != 0 {
                return Err(io::Error::from_raw_os_error(-err_code));
            }
        }
    }
    Ok(())
}

/// Parsed view into a received `NFQNL_MSG_PACKET` inside the worker's reusable receive buffer.
pub struct NfqPacketView {
    pub packet_id: u32,
    pub ct_id: Option<u32>,
    pub ct_mark: u32,
    pub payload_range: Option<(usize, usize)>,
    pub original_len: Option<u32>,
}

impl NfqPacketView {
    fn complete_payload(&self, buf: &[u8]) -> bool {
        let Some((start, end)) = self.payload_range else {
            return false;
        };
        let Some(pkt) = buf.get(start..end) else {
            return false;
        };
        if self
            .original_len
            .is_some_and(|len| len as usize != pkt.len())
        {
            return false;
        }
        // Do not rely on parse_ip_packet: it intentionally clamps ip_end to
        // the available bytes. This check must precede parsing and mutation.
        match pkt.first().map(|b| b >> 4) {
            Some(4) if pkt.len() >= 20 => {
                let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
                len >= 20 && len <= pkt.len()
            }
            Some(6) if pkt.len() >= 40 => {
                let len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
                // IPv6 jumbograms cannot fit in NFQA_PAYLOAD either.
                (len != 0 || pkt.len() == 40) && len + 40 <= pkt.len()
            }
            _ => false,
        }
    }
}

// Keep retry policy independently testable without root or netfilter modules.
// At most 40 pauses (2 seconds in production), and never retry other errors.
pub(crate) fn retry_queue_busy<T>(
    mut open: impl FnMut() -> io::Result<T>,
    mut pause: impl FnMut() -> bool,
) -> io::Result<T> {
    for attempt in 0..=40 {
        match open() {
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) && attempt < 40 => {
                if !pause() {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
            }
            result => return result,
        }
    }
    unreachable!()
}

fn replacement_range(payload_range: Option<(usize, usize)>, len: usize) -> Option<(usize, usize)> {
    let (start, end) = payload_range?;
    let available = end.checked_sub(start)?;
    if len > available || len > MAX_PACKET_COPY as usize {
        return None;
    }
    Some((start, start + len))
}

fn normalize_bind_error(err: io::Error, queue_num: u16, listing: Option<&str>) -> io::Error {
    // nfqnl_recv_config returns EPERM before processing BIND when an existing
    // instance belongs to another netlink port. Only classify that as busy
    // when the kernel queue listing corroborates an existing listener.
    let owned = listing.is_some_and(|text| {
        text.lines().any(|line| {
            line.split_whitespace()
                .next()
                .and_then(|q| q.parse::<u16>().ok())
                == Some(queue_num)
        })
    });
    if err.raw_os_error() == Some(libc::EPERM) && owned {
        io::Error::from_raw_os_error(libc::EBUSY)
    } else {
        err
    }
}

/// Native Netlink NFQUEUE socket bound to one queue number, with reusable buffers (zero per-packet heap allocation).
pub struct NfqSocket {
    fd: RawFd,
    queue_num: u16,
    seq: u32,
    recv_buf: Box<[u8]>,
    bound: bool,
}

impl NfqSocket {
    pub fn open(queue_num: u16, queue_maxlen: u32, copy_range: u32) -> io::Result<Self> {
        let fd = open_nf_netlink_socket(8 * 1024 * 1024)?;

        // Set a short receive timeout so worker threads can react cleanly to shutdown signals.
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 250_000,
        };
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let mut sock = Self {
            fd,
            queue_num,
            seq: 1,
            recv_buf: vec![0u8; RECEIVE_BUFFER_LEN].into_boxed_slice(),
            bound: false,
        };
        sock.configure(queue_maxlen, copy_range)?;
        Ok(sock)
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn configure(&mut self, queue_maxlen: u32, copy_range: u32) -> io::Result<()> {
        let mut cfg_buf = [0u8; 256];

        // 1. Bind queue
        let seq = self.next_seq();
        let mut b = NlMsgBuilder::new(
            &mut cfg_buf,
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );
        let cmd = [NFQNL_CFG_CMD_BIND, 0, 0, 0]; // command, _pad, pf(be16=0)
        b.put_attr(NFQA_CFG_CMD, &cmd);
        let msg = b.finish();
        send_to_kernel(self.fd, msg)?;
        if let Err(err) = recv_ack(self.fd) {
            let listing = if err.raw_os_error() == Some(libc::EPERM) {
                std::fs::read_to_string("/proc/net/netfilter/nfnetlink_queue").ok()
            } else {
                None
            };
            return Err(normalize_bind_error(
                err,
                self.queue_num,
                listing.as_deref(),
            ));
        }
        self.bound = true;

        // 2. Copy mode, maxlen, and conntrack flags (fail closed).
        let seq = self.next_seq();
        let mut b = NlMsgBuilder::new(
            &mut cfg_buf,
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );
        let mut params = [0u8; 5];
        params[0..4].copy_from_slice(&copy_range.to_be_bytes());
        params[4] = NFQNL_COPY_PACKET;
        b.put_attr(NFQA_CFG_PARAMS, &params);
        b.put_u32_be(NFQA_CFG_QUEUE_MAXLEN, queue_maxlen);
        // Do not set NFQA_CFG_F_FAIL_OPEN: a full queue must drop rather than leak
        // unmodified HTTP User-Agents. The managed nft rules also omit queue bypass,
        // so an absent listener fails closed during startup, restart, and crashes.
        let flags = NFQA_CFG_F_CONNTRACK;
        b.put_u32_be(NFQA_CFG_FLAGS, flags);
        b.put_u32_be(NFQA_CFG_MASK, flags);
        let msg = b.finish();
        send_to_kernel(self.fd, msg)?;
        recv_ack(self.fd)?;

        Ok(())
    }

    /// Receives the next datagram from the NFQUEUE socket and invokes `handler` for each packet message.
    /// Returns `Ok(true)` if data was processed, `Ok(false)` on receive timeout/EINTR.
    pub fn recv_batch<F>(&mut self, mut handler: F) -> io::Result<bool>
    where
        F: FnMut(&mut [u8], NfqPacketView) -> (bool, Option<u32>, Option<usize>),
    {
        let n = unsafe {
            libc::recv(
                self.fd,
                self.recv_buf.as_mut_ptr() as *mut libc::c_void,
                self.recv_buf.len(),
                libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock
                || err.kind() == io::ErrorKind::TimedOut
                || err.kind() == io::ErrorKind::Interrupted
            {
                return Ok(false);
            }
            return Err(err);
        }
        let total_len = n as usize;
        if total_len > self.recv_buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized NFQUEUE netlink datagram",
            ));
        }
        let mut offset = 0usize;

        while offset + 20 <= total_len {
            let nlmsg_len = u32::from_ne_bytes([
                self.recv_buf[offset],
                self.recv_buf[offset + 1],
                self.recv_buf[offset + 2],
                self.recv_buf[offset + 3],
            ]) as usize;
            if nlmsg_len < 20 || offset + nlmsg_len > total_len {
                break;
            }
            let nlmsg_type =
                u16::from_ne_bytes([self.recv_buf[offset + 4], self.recv_buf[offset + 5]]);

            if nlmsg_type == ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET) {
                if let Some(view) =
                    parse_nfq_packet(&self.recv_buf[offset + 20..offset + nlmsg_len], offset + 20)
                {
                    let pkt_id = view.packet_id;
                    let payload_range = view.payload_range;
                    if !view.complete_payload(&self.recv_buf) {
                        // Accepting an incomplete copy could leak UA; replacing
                        // it would truncate the kernel skb. Neither is safe.
                        self.send_verdict(pkt_id, NF_DROP, None, None)?;
                        offset += nlmsg_align(nlmsg_len);
                        continue;
                    }
                    let (drop_pkt, new_ct_mark, modified_len) =
                        handler(&mut self.recv_buf[..], view);

                    let mod_range =
                        modified_len.and_then(|len| replacement_range(payload_range, len));
                    let drop_pkt = drop_pkt || (modified_len.is_some() && mod_range.is_none());
                    let verdict = if drop_pkt { NF_DROP } else { NF_ACCEPT };
                    self.send_verdict(
                        pkt_id,
                        verdict,
                        if drop_pkt { None } else { new_ct_mark },
                        if drop_pkt { None } else { mod_range },
                    )?;
                }
            }

            offset += nlmsg_align(nlmsg_len);
        }
        Ok(true)
    }

    fn send_verdict(
        &mut self,
        packet_id: u32,
        verdict: u32,
        new_ct_mark: Option<u32>,
        modified_payload_range: Option<(usize, usize)>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        // Small stack-allocated Netlink header buffer (eliminates per-worker heap verdict_buf).
        let mut hdr_buf = [0u8; 128];
        let mut b = NlMsgBuilder::new(
            &mut hdr_buf[..],
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT,
            NLM_F_REQUEST,
            seq,
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );
        let mut vhdr = [0u8; 8];
        vhdr[0..4].copy_from_slice(&verdict.to_be_bytes());
        vhdr[4..8].copy_from_slice(&packet_id.to_be_bytes());
        b.put_attr(NFQA_VERDICT_HDR, &vhdr);

        if let Some(mark) = new_ct_mark {
            b.put_nested_ct_mark(mark);
        }

        let Some((s, e)) = modified_payload_range else {
            let msg = b.finish();
            return send_to_kernel(self.fd, msg);
        };

        // Scatter-gather sendmsg: header + NFQA_PAYLOAD nla_hdr + in-place modified payload + align pad.
        let payload = self.recv_buf.get(s..e).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid NFQUEUE payload range")
        })?;
        let attr_total = 4 + payload.len();
        if attr_total > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NFQUEUE replacement exceeds nla_len",
            ));
        }
        let attr_aligned = nla_align(attr_total);
        let pad_len = attr_aligned - attr_total;
        let hdr_len = b.pos;
        let total_nl_len = hdr_len + attr_aligned;

        // Append the 4-byte NLA header for NFQA_PAYLOAD onto hdr_buf.
        hdr_buf[hdr_len..hdr_len + 2].copy_from_slice(&(attr_total as u16).to_ne_bytes());
        hdr_buf[hdr_len + 2..hdr_len + 4].copy_from_slice(&NFQA_PAYLOAD.to_ne_bytes());
        hdr_buf[0..4].copy_from_slice(&(total_nl_len as u32).to_ne_bytes());

        let pad = [0u8; 4];
        let mut iov = [
            libc::iovec {
                iov_base: hdr_buf.as_ptr() as *mut libc::c_void,
                iov_len: hdr_len + 4,
            },
            libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            },
            libc::iovec {
                iov_base: pad.as_ptr() as *mut libc::c_void,
                iov_len: pad_len,
            },
        ];
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = AF_NETLINK as libc::sa_family_t;

        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = &mut addr as *mut _ as *mut libc::c_void;
        msg.msg_namelen = mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        msg.msg_iov = iov.as_mut_ptr();
        msg.msg_iovlen = if pad_len > 0 { 3 } else { 2 };

        let n = unsafe { libc::sendmsg(self.fd, &msg, 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for NfqSocket {
    fn drop(&mut self) {
        if !self.bound {
            unsafe { libc::close(self.fd) };
            return;
        }
        let mut cfg_buf = [0u8; 128];
        let seq = self.next_seq();
        let mut b = NlMsgBuilder::new(
            &mut cfg_buf,
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
            NLM_F_REQUEST,
            seq,
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );
        let cmd = [NFQNL_CFG_CMD_UNBIND, 0, 0, 0];
        b.put_attr(NFQA_CFG_CMD, &cmd);
        let _ = send_to_kernel(self.fd, b.finish());
        unsafe { libc::close(self.fd) };
    }
}

fn parse_nfq_packet(attrs: &[u8], base_offset: usize) -> Option<NfqPacketView> {
    let mut pos = 0usize;
    let mut packet_id = None;
    let mut ct_id = None;
    let mut ct_mark = 0u32;
    let mut payload_range = None;
    let mut original_len = None;

    while pos + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[pos], attrs[pos + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[pos + 2], attrs[pos + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || pos + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[pos + 4..pos + nla_len];
        match nla_type {
            NFQA_PACKET_HDR if val.len() >= 4 => {
                packet_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            NFQA_PAYLOAD => {
                payload_range = Some((base_offset + pos + 4, base_offset + pos + nla_len));
            }
            NFQA_CT => {
                parse_ct_attrs(val, &mut ct_id, &mut ct_mark);
            }
            NFQA_CAP_LEN if val.len() >= 4 => {
                original_len = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }
        pos += nla_align(nla_len);
    }

    Some(NfqPacketView {
        packet_id: packet_id?,
        ct_id,
        ct_mark,
        payload_range,
        original_len,
    })
}

fn parse_ct_attrs(attrs: &[u8], ct_id: &mut Option<u32>, ct_mark: &mut u32) {
    let mut pos = 0usize;
    while pos + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[pos], attrs[pos + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[pos + 2], attrs[pos + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || pos + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[pos + 4..pos + nla_len];
        match nla_type {
            CTA_MARK if val.len() >= 4 => {
                *ct_mark = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            CTA_ID if val.len() >= 4 => {
                *ct_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }
        pos += nla_align(nla_len);
    }
}

/// Subscribes to `NFNLGRP_CONNTRACK_DESTROY` multicast events to immediately reclaim session state.
pub struct ConntrackDestroyListener {
    fd: RawFd,
    buf: Box<[u8; 4096]>,
}

impl ConntrackDestroyListener {
    pub fn open() -> io::Result<Self> {
        let fd = open_nf_netlink_socket(256 * 1024)?;
        let group = NFNLGRP_CONNTRACK_DESTROY;
        let ret = unsafe {
            libc::setsockopt(
                fd,
                SOL_NETLINK,
                NETLINK_ADD_MEMBERSHIP,
                &group as *const _ as *const libc::c_void,
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        let tv = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(Self {
            fd,
            buf: Box::new([0u8; 4096]),
        })
    }

    pub fn poll_destroyed<F: FnMut(u32)>(&mut self, mut on_destroy: F) -> io::Result<()> {
        let n = unsafe {
            libc::recv(
                self.fd,
                self.buf.as_mut_ptr() as *mut libc::c_void,
                self.buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock
                || err.kind() == io::ErrorKind::TimedOut
                || err.kind() == io::ErrorKind::Interrupted
            {
                return Ok(());
            }
            return Err(err);
        }
        let total_len = n as usize;
        let mut offset = 0usize;
        while offset + 20 <= total_len {
            let nlmsg_len = u32::from_ne_bytes([
                self.buf[offset],
                self.buf[offset + 1],
                self.buf[offset + 2],
                self.buf[offset + 3],
            ]) as usize;
            if nlmsg_len < 20 || offset + nlmsg_len > total_len {
                break;
            }
            let nlmsg_type = u16::from_ne_bytes([self.buf[offset + 4], self.buf[offset + 5]]);
            if nlmsg_type == ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE) {
                let mut ct_id = None;
                let mut ct_mark = 0u32;
                parse_ct_attrs(
                    &self.buf[offset + 20..offset + nlmsg_len],
                    &mut ct_id,
                    &mut ct_mark,
                );
                if let Some(id) = ct_id {
                    on_destroy(id);
                }
            }
            offset += nlmsg_align(nlmsg_len);
        }
        Ok(())
    }
}

impl Drop for ConntrackDestroyListener {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn packet_message(len: usize, ipv6: bool, original_len: Option<u32>) -> Vec<u8> {
        let mut pkt = vec![0x5a; len];
        if ipv6 {
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
            pkt[6] = 17;
        } else {
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            pkt[9] = 17;
        }
        let mut msg = vec![0; RECEIVE_BUFFER_LEN];
        let mut b = NlMsgBuilder::new(&mut msg, 0, 0, 1, 0, 10010);
        assert!(b.put_u32_be(NFQA_PACKET_HDR, 123));
        if let Some(cap_len) = original_len {
            assert!(b.put_u32_be(NFQA_CAP_LEN, cap_len));
        }
        assert!(b.put_attr(NFQA_PAYLOAD, &pkt));
        let msg_len = b.finish().len();
        msg.truncate(msg_len);
        msg
    }

    #[test]
    fn full_large_udp_copies_and_maximum_nla_payload_are_complete() {
        for len in [16000, 16001, 16384, 60000, MAX_PACKET_COPY as usize] {
            for ipv6 in [false, true] {
                let msg = packet_message(len, ipv6, Some(len as u32));
                let view = parse_nfq_packet(&msg[20..], 20).unwrap();
                assert!(view.complete_payload(&msg), "len={len}, ipv6={ipv6}");
                let (start, end) = view.payload_range.unwrap();
                assert_eq!(end - start, len);
                assert_eq!(msg[end - 1], 0x5a);
                assert_eq!(
                    replacement_range(view.payload_range, len),
                    Some((start, end))
                );
            }
        }
    }

    #[test]
    fn cap_len_and_declared_ip_lengths_detect_truncated_copies() {
        for ipv6 in [false, true] {
            let msg = packet_message(16000, ipv6, Some(60000));
            let view = parse_nfq_packet(&msg[20..], 20).unwrap();
            assert_eq!(view.original_len, Some(60000));
            assert!(!view.complete_payload(&msg));

            // Also guard missing CAP_LEN (e.g. older kernels), before the IP
            // parser can clamp the declared length to the copied prefix.
            let mut msg = packet_message(16000, ipv6, None);
            let view = parse_nfq_packet(&msg[20..], 20).unwrap();
            let (start, _) = view.payload_range.unwrap();
            let field = if ipv6 { start + 4 } else { start + 2 };
            msg[field..field + 2].copy_from_slice(&60000u16.to_be_bytes());
            assert!(!view.complete_payload(&msg));

            // Maximum legal IP sizes can exceed the NLA payload ceiling.
            let msg = packet_message(
                MAX_PACKET_COPY as usize,
                ipv6,
                Some(if ipv6 { 65575 } else { 65535 }),
            );
            assert!(!parse_nfq_packet(&msg[20..], 20)
                .unwrap()
                .complete_payload(&msg));
        }
    }

    #[test]
    fn replacement_bounds_allow_shrinking_but_not_expansion_or_nla_overflow() {
        assert_eq!(replacement_range(Some((100, 200)), 50), Some((100, 150)));
        assert_eq!(replacement_range(Some((100, 200)), 101), None);
        assert_eq!(replacement_range(None, 1), None);
        assert_eq!(replacement_range(Some((200, 100)), 1), None);
        assert_eq!(replacement_range(Some((0, 70000)), 65532), None);
        let mut buf = vec![0; 70000];
        let mut b = NlMsgBuilder::new(&mut buf, 0, 0, 1, 0, 0);
        assert!(!b.put_attr(NFQA_PAYLOAD, &vec![0; 65532]));
    }

    #[test]
    fn retry_busy_succeeds_after_handover_and_is_bounded() {
        let calls = Cell::new(0);
        let pauses = Cell::new(0);
        let result = retry_queue_busy(
            || {
                calls.set(calls.get() + 1);
                if calls.get() < 4 {
                    Err(io::Error::from_raw_os_error(libc::EBUSY))
                } else {
                    Ok(42)
                }
            },
            || {
                pauses.set(pauses.get() + 1);
                true
            },
        )
        .unwrap();
        assert_eq!((result, calls.get(), pauses.get()), (42, 4, 3));
        calls.set(0);
        pauses.set(0);
        let err = retry_queue_busy::<()>(
            || {
                calls.set(calls.get() + 1);
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            },
            || {
                pauses.set(pauses.get() + 1);
                true
            },
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
        assert_eq!((calls.get(), pauses.get()), (41, 40));
    }

    #[test]
    fn retry_busy_never_retries_other_errors_and_obeys_shutdown() {
        let err = retry_queue_busy::<()>(
            || Err(io::Error::from_raw_os_error(libc::EPERM)),
            || panic!("must not pause for EPERM"),
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        let err =
            retry_queue_busy::<()>(|| Err(io::Error::from_raw_os_error(libc::EBUSY)), || false)
                .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn bind_permission_error_is_busy_only_with_kernel_owner_evidence() {
        for listing in [None, Some(""), Some("10011 42 0 2 65531\n")] {
            let err =
                normalize_bind_error(io::Error::from_raw_os_error(libc::EPERM), 10010, listing);
            assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        }
        let err = normalize_bind_error(
            io::Error::from_raw_os_error(libc::EPERM),
            10010,
            Some("10010 42 0 2 65531\n"),
        );
        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
        let err = normalize_bind_error(
            io::Error::from_raw_os_error(libc::EINVAL),
            10010,
            Some("10010 42 0 2 65531\n"),
        );
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    }
}
