#![no_std]

/// Connmark states shared between nftables, ua2f-core (NFQUEUE), and ua2f-ebpf (TC).
///
/// - `0`  (`Unclassified`): newly established TCP flow, withheld from flowtable offload.
/// - `43` (`NotHttp`): confirmed non-HTTP traffic, eligible for immediate flowtable offload.
/// - `44` (`HttpKeepAlive`): HTTP/1.1 persistent connection, MUST stay on CPU path.
/// - `45` (`HttpCloseOffload`): HTTP connection with `Connection: close` (or HTTP/1.0)
///   whose User-Agent has already been rewritten past `\r\n\r\n`, eligible for return offload.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnMark {
    Unclassified = 0,
    NotHttp = 43,
    HttpKeepAlive = 44,
    HttpCloseOffload = 45,
}

impl ConnMark {
    pub const UNCLASSIFIED: u32 = 0;
    pub const NOT_HTTP: u32 = 43;
    pub const HTTP_KEEPALIVE: u32 = 44;
    pub const HTTP_CLOSE_OFFLOAD: u32 = 45;

    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            43 => Self::NotHttp,
            44 => Self::HttpKeepAlive,
            45 => Self::HttpCloseOffload,
            _ => Self::Unclassified,
        }
    }
}

pub const DEFAULT_QUEUE_START: u16 = 10010;
pub const DEFAULT_QUEUE_COUNT: u16 = 4;
pub const MAX_UA_TEMPLATE_LEN: usize = 256;

/// Packet skb->mark values set by `ua2f-ebpf` TC fast-path to tell nftables that
/// User-Agent rewriting already completed in-kernel and NFQUEUE can be bypassed.
pub const EBPF_SKB_MARK_HTTP_KEEPALIVE: u32 = 0x2002c;
pub const EBPF_SKB_MARK_HTTP_CLOSE: u32 = 0x2002d;
pub const EBPF_SKB_MARK_BYPASS_EMPTY: u32 = 0x2002e;

/// Fixed-size destination endpoint key shared between eBPF and userspace caches.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// IPv4 address stored in first 4 bytes (when `is_ipv6 == 0`), or full 16-byte IPv6 address.
    pub dst_ip: [u8; 16],
    pub dst_port: u16,
    pub is_ipv6: u8,
    pub _pad: u8,
}

impl FlowKey {
    #[inline]
    pub const fn ipv4(ip: [u8; 4], port: u16) -> Self {
        Self {
            dst_ip: [ip[0], ip[1], ip[2], ip[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_port: port,
            is_ipv6: 0,
            _pad: 0,
        }
    }

    #[inline]
    pub const fn ipv6(ip: [u8; 16], port: u16) -> Self {
        Self {
            dst_ip: ip,
            dst_port: port,
            is_ipv6: 1,
            _pad: 0,
        }
    }
}

/// Per-CPU eBPF template for User-Agent replacement (avoids 512-byte BPF stack limit).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UaTemplate {
    /// Replacement bytes; if `mode == 0`, every byte is filled with `fill_byte` (default `'F'`).
    pub buf: [u8; MAX_UA_TEMPLATE_LEN],
    /// Active template length when `mode == 1` (custom UA padded with spaces).
    pub len: u32,
    /// `0` = repeat `fill_byte` (`'F'`), `1` = custom template with space padding.
    pub mode: u32,
    pub fill_byte: u8,
    pub _pad: [u8; 3],
}

impl UaTemplate {
    pub const fn default_f() -> Self {
        Self {
            buf: [b'F'; MAX_UA_TEMPLATE_LEN],
            len: MAX_UA_TEMPLATE_LEN as u32,
            mode: 0,
            fill_byte: b'F',
            _pad: [0; 3],
        }
    }
}

/// Shared packet processing statistics (index 0 in BPF PerCpuArray or userspace counters).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub packets_seen: u64,
    pub ua_rewritten: u64,
    pub fallback_to_nfq: u64,
    pub non_http: u64,
    pub http_keepalive: u64,
    pub http_close_offload: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for UaTemplate {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Stats {}
