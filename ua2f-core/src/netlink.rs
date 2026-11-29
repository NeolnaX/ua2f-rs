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
}

/// Native Netlink NFQUEUE socket bound to one queue number, with reusable buffers (zero per-packet heap allocation).
pub struct NfqSocket {
    fd: RawFd,
    queue_num: u16,
    seq: u32,
    recv_buf: Box<[u8; 16384]>,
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
            recv_buf: Box::new([0u8; 16384]),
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
        recv_ack(self.fd)?;

        // 2. Copy mode, maxlen, fail-open + conntrack flags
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
        // Do not set NFQA_CFG_F_FAIL_OPEN: nftables/iptables `--queue-bypass` already
        // fails open when no daemon is bound, whereas FAIL_OPEN silently leaks unmodified
        // HTTP User-Agents under multi-gigabit microbursts instead of letting TCP pacing work.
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
                0,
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
                    let (drop_pkt, new_ct_mark, modified_len) =
                        handler(&mut self.recv_buf[..], view);

                    let verdict = if drop_pkt { NF_DROP } else { NF_ACCEPT };
                    let mod_range = match (drop_pkt, payload_range, modified_len) {
                        (false, Some((s, _)), Some(new_len)) => Some((s, s + new_len)),
                        _ => None,
                    };
                    self.send_verdict(pkt_id, verdict, new_ct_mark, mod_range)?;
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
        let payload = &self.recv_buf[s..e];
        let attr_total = 4 + payload.len();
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
            _ => {}
        }
        pos += nla_align(nla_len);
    }

    Some(NfqPacketView {
        packet_id: packet_id?,
        ct_id,
        ct_mark,
        payload_range,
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
