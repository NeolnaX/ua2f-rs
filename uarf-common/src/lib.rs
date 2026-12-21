#![no_std]

/// Connmark states shared between nftables, uarf-core (NFQUEUE), and uarf-ebpf (TC).
///
/// - `0`  (`Unclassified`): newly established TCP flow, withheld from flowtable offload.
/// - `43` (`NotHttp`): confirmed non-HTTP traffic, eligible for immediate flowtable offload.
/// - `44` (`HttpKeepAlive`): HTTP/1.1 persistent connection, MUST stay on CPU path.
/// - `45` (`HttpCloseOffload`): legacy state; no longer eligible for offload.
///   Unacknowledged close requests must retain upstream retransmission rewriting.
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
pub const DESYNC_MAX_PORTS: usize = 8;
pub const DESYNC_REORDER_SO_MARK: u32 = 0x200ce;
pub const DESYNC_INJECT_SO_MARK: u32 = 0x200cf;
pub const UARF_RESERVED_MARK_MASK: u32 = 0x000f_ffff;
pub const MIN_REWRITE_TTL: u8 = 10;
pub const UARF_EBPF_ABI_VERSION: u32 = 2;

/// Strips bits reserved by UARF's internal connmark and skb-mark protocol so an
/// external policy-routing mask (such as `0xf000_0000` for dual-WAN routing)
/// never collides with `ConnMark`, `DESYNC_INJECT_SO_MARK`, or `EBPF_SKB_MARK_*`.
#[inline]
pub const fn sanitize_preserve_mark_mask(mask: u32) -> u32 {
    mask & !UARF_RESERVED_MARK_MASK
}

/// Packet skb->mark values set by `uarf-ebpf` TC fast-path to tell nftables that
/// User-Agent rewriting already completed in-kernel and NFQUEUE can be bypassed.
pub const EBPF_SKB_MARK_HTTP_KEEPALIVE: u32 = 0x2002c;
pub const EBPF_SKB_MARK_HTTP_CLOSE: u32 = 0x2002d;
pub const EBPF_SKB_MARK_BYPASS_EMPTY: u32 = 0x2002e;

/// Shared L3/L4 anti-detection and DPI desync configuration between `uarf-core` and `uarf-ebpf`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PacketConfig {
    pub ttl: u8,
    pub ipid_zero: u8,
    pub tcp_ts_clear: u8,
    pub bypass_intranet: u8,
    pub tcp_init_window: u16,
    pub block_quic: u8,
    pub desync_reorder: u8,
    pub desync_reorder_bytes: u32,
    pub desync_reorder_packets: u32,
    pub desync_inject: u8,
    pub desync_inject_ttl: u8,
    pub desync_ports_len: u8,
    pub is_ingress: u8,
    pub desync_ports: [u16; DESYNC_MAX_PORTS],
    pub clear_ecn: u8,
    pub _pad_ecn: [u8; 3],
}

impl PacketConfig {
    /// Branchless desync-port membership test.
    ///
    /// The old form early-returned out of a length-bounded loop, which gave the
    /// verifier one exit path per port slot at every call site. Accumulating
    /// into `matched` over all `DESYNC_MAX_PORTS` slots (with the configured
    /// length folded in as a mask) keeps a single exit and is 100% equivalent:
    /// `desync_ports_len == 0` means "all ports" and matches everything.
    pub fn port_matches_desync(&self, port: u16) -> bool {
        let len = (self.desync_ports_len as usize).min(DESYNC_MAX_PORTS);
        let mut matched = 0u32;
        let mut i = 0usize;
        while i < DESYNC_MAX_PORTS {
            let in_range = (i < len) as u32;
            let hit = (self.desync_ports[i] == port) as u32;
            matched |= in_range & hit;
            i += 1;
        }
        (matched | ((len == 0) as u32)) != 0
    }
}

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
            dst_ip: [
                ip[0], ip[1], ip[2], ip[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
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
    pub ttl_rewritten: u64,
    pub ipid_zeroed: u64,
    pub tcp_ts_cleared: u64,
    pub tcp_win_rewritten: u64,
    pub quic_blocked: u64,
}

impl Stats {
    #[inline]
    pub fn accumulate(&mut self, other: &Self) {
        self.packets_seen += other.packets_seen;
        self.ua_rewritten += other.ua_rewritten;
        self.fallback_to_nfq += other.fallback_to_nfq;
        self.non_http += other.non_http;
        self.http_keepalive += other.http_keepalive;
        self.http_close_offload += other.http_close_offload;
        self.ttl_rewritten += other.ttl_rewritten;
        self.ipid_zeroed += other.ipid_zeroed;
        self.tcp_ts_cleared += other.tcp_ts_cleared;
        self.tcp_win_rewritten += other.tcp_win_rewritten;
        self.quic_blocked += other.quic_blocked;
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for UaTemplate {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for PacketConfig {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Stats {}

#[cfg(test)]
mod tests {
    use super::{PacketConfig, Stats, DESYNC_MAX_PORTS};

    fn cfg_with_ports(ports: &[u16]) -> PacketConfig {
        let mut cfg = PacketConfig::default();
        let n = ports.len().min(DESYNC_MAX_PORTS);
        cfg.desync_ports[..n].copy_from_slice(&ports[..n]);
        cfg.desync_ports_len = n as u8;
        cfg
    }

    #[test]
    fn port_matches_desync_is_equivalent_to_early_exit_form() {
        // Length 0 means "no port filter" and matches every port, including 0.
        let all = PacketConfig {
            desync_ports_len: 0,
            desync_ports: [0; DESYNC_MAX_PORTS],
            ..Default::default()
        };
        assert!(all.port_matches_desync(0));
        assert!(all.port_matches_desync(80));
        assert!(all.port_matches_desync(u16::MAX));

        let cfg = cfg_with_ports(&[80, 443, 8080]);
        assert!(cfg.port_matches_desync(80));
        assert!(cfg.port_matches_desync(443));
        assert!(cfg.port_matches_desync(8080));
        assert!(!cfg.port_matches_desync(81));
        assert!(!cfg.port_matches_desync(0));
        assert!(!cfg.port_matches_desync(u16::MAX));

        // Slots past `desync_ports_len` must not match.
        let mut cfg = cfg_with_ports(&[80]);
        cfg.desync_ports[1] = 443;
        assert!(cfg.port_matches_desync(80));
        assert!(!cfg.port_matches_desync(443));

        // A configured length above the array capacity is clamped to 8 slots.
        let mut cfg = cfg_with_ports(&[1, 2, 3, 4, 5, 6, 7, 8]);
        cfg.desync_ports_len = u8::MAX;
        assert!(cfg.port_matches_desync(8));
        assert!(!cfg.port_matches_desync(9));
    }

    #[test]
    fn stats_accumulate_sums_all_fields() {
        let mut total = Stats::default();
        let cpu0 = Stats {
            packets_seen: 10,
            ua_rewritten: 2,
            fallback_to_nfq: 1,
            non_http: 3,
            http_keepalive: 4,
            http_close_offload: 5,
            ttl_rewritten: 6,
            ipid_zeroed: 7,
            tcp_ts_cleared: 8,
            tcp_win_rewritten: 9,
            quic_blocked: 11,
        };
        let cpu1 = Stats {
            packets_seen: 20,
            ua_rewritten: 1,
            fallback_to_nfq: 2,
            non_http: 3,
            http_keepalive: 4,
            http_close_offload: 5,
            ttl_rewritten: 6,
            ipid_zeroed: 7,
            tcp_ts_cleared: 8,
            tcp_win_rewritten: 9,
            quic_blocked: 12,
        };
        total.accumulate(&cpu0);
        total.accumulate(&cpu1);
        assert_eq!(total.packets_seen, 30);
        assert_eq!(total.ua_rewritten, 3);
        assert_eq!(total.fallback_to_nfq, 3);
        assert_eq!(total.non_http, 6);
        assert_eq!(total.http_keepalive, 8);
        assert_eq!(total.http_close_offload, 10);
        assert_eq!(total.ttl_rewritten, 12);
        assert_eq!(total.ipid_zeroed, 14);
        assert_eq!(total.tcp_ts_cleared, 16);
        assert_eq!(total.tcp_win_rewritten, 18);
        assert_eq!(total.quic_blocked, 23);
    }
}
