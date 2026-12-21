mod cache;
mod checksum;
#[cfg(feature = "ebpf")]
mod ebpf_loader;
mod http_dfa;
mod l3_desync;
mod netlink;
mod packet;
#[cfg(test)]
mod regression_tests;
mod stats_export;
mod tcp_stream;

use std::env;
#[cfg(feature = "ebpf")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_has_atomic = "64")]
type StatCounter = std::sync::atomic::AtomicU64;
#[cfg(not(target_has_atomic = "64"))]
type StatCounter = std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use smallvec::SmallVec;
use uarf_common::{
    sanitize_preserve_mark_mask, ConnMark, PacketConfig, DEFAULT_QUEUE_COUNT, DEFAULT_QUEUE_START,
    DESYNC_MAX_PORTS, DESYNC_REORDER_SO_MARK,
};

use crate::cache::SessionTable;
use crate::checksum::update_tcp_checksum_incremental;
use crate::http_dfa::{fill_ua_replacement, looks_like_http_start, FlowVerdict, UaSpan};
use crate::l3_desync::{
    apply_l3_l4_mutations, build_desync_inject_packet, build_desync_reorder_first_half,
    build_desync_reorder_second_half, choose_desync_split_point, is_intranet_dst, RawInjector,
};
use crate::netlink::{retry_queue_busy, ConntrackDestroyListener, NfqSocket, MAX_PACKET_COPY};
use crate::packet::{parse_ip_packet, parse_tcp_from_ip, udp_dst_port, TCP_RST};
use crate::stats_export::{
    render_stats_json, write_stats_atomic, EbpfSnapshot, NfqSnapshot, StatsMeta, UaSampleTable,
    MAX_UA_SAMPLE_LEN,
};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static FLUSH_STATS: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_usr1(_sig: libc::c_int) {
    FLUSH_STATS.store(true, Ordering::Relaxed);
}

struct RuntimeStats {
    packets_seen: StatCounter,
    empty_payload_fastpath: StatCounter,
    l1_non_http_hits: StatCounter,
    marked_not_http: StatCounter,
    marked_keepalive: StatCounter,
    marked_close_offload: StatCounter,
    ua_rewritten: StatCounter,
    ct_destroyed: StatCounter,
    l3_mutated: StatCounter,
    ttl_rewritten: StatCounter,
    ipid_zeroed: StatCounter,
    tcp_ts_cleared: StatCounter,
    tcp_win_rewritten: StatCounter,
    quic_blocked: StatCounter,
    desync_reordered: StatCounter,
    desync_injected: StatCounter,
}

impl RuntimeStats {
    fn new() -> Self {
        Self {
            packets_seen: StatCounter::new(0),
            empty_payload_fastpath: StatCounter::new(0),
            l1_non_http_hits: StatCounter::new(0),
            marked_not_http: StatCounter::new(0),
            marked_keepalive: StatCounter::new(0),
            marked_close_offload: StatCounter::new(0),
            ua_rewritten: StatCounter::new(0),
            ct_destroyed: StatCounter::new(0),
            l3_mutated: StatCounter::new(0),
            ttl_rewritten: StatCounter::new(0),
            ipid_zeroed: StatCounter::new(0),
            tcp_ts_cleared: StatCounter::new(0),
            tcp_win_rewritten: StatCounter::new(0),
            quic_blocked: StatCounter::new(0),
            desync_reordered: StatCounter::new(0),
            desync_injected: StatCounter::new(0),
        }
    }
}

/// Applies the post-reorder safety rules to a DFA verdict.
///
/// - `HttpCloseOffload` after a successful reorder is downgraded to `HttpKeepAlive` so the
///   session is not deleted and connmark 45 is not applied: if the reordered first half is
///   lost and retransmitted, the retransmission must still enter NFQUEUE for UA rewriting.
/// - `NotHttp` after a successful reorder is deferred (`NeedMore`) while reorder budget
///   remains, keeping the session alive so multi-packet non-HTTP handshakes (for example a
///   fragmented TLS ClientHello) can consume the remaining reorder packet/byte budget before
///   the flow is handed to flowtable offload.
pub(crate) fn resolve_verdict_after_reorder(
    verdict: FlowVerdict,
    did_reorder: bool,
    desync_budget_remaining: bool,
) -> FlowVerdict {
    if !did_reorder {
        return verdict;
    }
    match verdict {
        FlowVerdict::HttpCloseOffload => FlowVerdict::HttpKeepAlive,
        FlowVerdict::NotHttp if desync_budget_remaining => FlowVerdict::NeedMore,
        _ => verdict,
    }
}

pub(crate) fn parse_u32_mask(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

pub(crate) fn split_connmark(raw_ct_mark: u32, preserve_mask: u32) -> (u32, ConnMark) {
    let mask = sanitize_preserve_mark_mask(preserve_mask);
    (raw_ct_mark & mask, ConnMark::from_u32(raw_ct_mark & !mask))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MarkUpdate {
    NotHttp(u32),
    KeepAlive(u32),
}

pub(crate) fn compute_desired_connmark(
    verdict: FlowVerdict,
    cur_mark: ConnMark,
    preserved_mark: u32,
) -> Option<MarkUpdate> {
    let high = sanitize_preserve_mark_mask(preserved_mark);
    match verdict {
        FlowVerdict::NotHttp => {
            if cur_mark != ConnMark::NotHttp {
                Some(MarkUpdate::NotHttp(high | ConnMark::NOT_HTTP))
            } else {
                None
            }
        }
        FlowVerdict::HttpKeepAlive | FlowVerdict::HttpCloseOffload => {
            if cur_mark != ConnMark::HttpKeepAlive {
                Some(MarkUpdate::KeepAlive(high | ConnMark::HTTP_KEEPALIVE))
            } else {
                None
            }
        }
        FlowVerdict::NeedMore => None,
    }
}

fn parse_desync_ports(raw: &str, out: &mut [u16; DESYNC_MAX_PORTS]) -> u8 {
    let mut len = 0usize;
    for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        if tok.is_empty() || len >= DESYNC_MAX_PORTS {
            continue;
        }
        if let Ok(port) = tok.parse::<u16>() {
            if port > 0 {
                out[len] = port;
                len += 1;
            }
        }
    }
    len as u8
}

#[derive(Clone)]
struct Config {
    queue_start: u16,
    queue_count: u16,
    queue_maxlen: u32,
    ua_template: Vec<u8>,
    verbose: bool,
    ebpf_obj: Option<String>,
    ebpf_iface: Option<String>,
    ebpf_dir: String,
    preserve_mark_mask: u32,
    stats_file: Option<String>,
    stats_interval: u64,
    pkt_cfg: PacketConfig,
}

fn parse_args() -> Config {
    let mut cfg = Config {
        queue_start: DEFAULT_QUEUE_START,
        queue_count: DEFAULT_QUEUE_COUNT,
        queue_maxlen: 16384,
        ua_template: Vec::new(), // empty => fill with 'F'
        verbose: false,
        ebpf_obj: None,
        ebpf_iface: None,
        ebpf_dir: "ingress".to_string(),
        preserve_mark_mask: 0,
        stats_file: None,
        stats_interval: 2,
        pkt_cfg: PacketConfig {
            bypass_intranet: 1,
            desync_reorder_bytes: 1500,
            desync_reorder_packets: 8,
            desync_inject_ttl: 3,
            ..Default::default()
        },
    };
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-q" | "--queue-start" if i + 1 < args.len() => {
                cfg.queue_start = args[i + 1].parse().unwrap_or(DEFAULT_QUEUE_START);
                i += 2;
            }
            "-n" | "--queues" if i + 1 < args.len() => {
                cfg.queue_count = args[i + 1].parse().unwrap_or(DEFAULT_QUEUE_COUNT).max(1);
                i += 2;
            }
            "--maxlen" if i + 1 < args.len() => {
                cfg.queue_maxlen = args[i + 1].parse().unwrap_or(16384);
                i += 2;
            }
            "-f" | "--ua" if i + 1 < args.len() => {
                cfg.ua_template = args[i + 1].as_bytes().to_vec();
                i += 2;
            }
            "--ebpf" if i + 1 < args.len() => {
                cfg.ebpf_obj = Some(args[i + 1].clone());
                i += 2;
            }
            "--ebpf-iface" if i + 1 < args.len() => {
                cfg.ebpf_iface = Some(args[i + 1].clone());
                i += 2;
            }
            "--ebpf-dir" if i + 1 < args.len() => {
                cfg.ebpf_dir = args[i + 1].clone();
                i += 2;
            }
            "--ttl" if i + 1 < args.len() => {
                cfg.pkt_cfg.ttl = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--ipid-zero" => {
                cfg.pkt_cfg.ipid_zero = 1;
                i += 1;
            }
            "--tcp-ts-clear" => {
                cfg.pkt_cfg.tcp_ts_clear = 1;
                i += 1;
            }
            "--tcp-win" if i + 1 < args.len() => {
                cfg.pkt_cfg.tcp_init_window = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--clear-ecn" => {
                cfg.pkt_cfg.clear_ecn = 1;
                i += 1;
            }
            "--block-quic" => {
                cfg.pkt_cfg.block_quic = 1;
                i += 1;
            }
            "--bypass-intranet" => {
                cfg.pkt_cfg.bypass_intranet = 1;
                i += 1;
            }
            "--no-bypass-intranet" => {
                cfg.pkt_cfg.bypass_intranet = 0;
                i += 1;
            }
            "--desync-reorder" => {
                cfg.pkt_cfg.desync_reorder = 1;
                i += 1;
            }
            "--desync-reorder-bytes" if i + 1 < args.len() => {
                // Match the OpenWrt init validation upper bound.
                cfg.pkt_cfg.desync_reorder_bytes =
                    args[i + 1].parse::<u32>().unwrap_or(1500).min(1_048_576);
                i += 2;
            }
            "--desync-reorder-packets" if i + 1 < args.len() => {
                cfg.pkt_cfg.desync_reorder_packets =
                    args[i + 1].parse::<u32>().unwrap_or(8).min(u8::MAX as u32);
                i += 2;
            }
            "--desync-inject" => {
                cfg.pkt_cfg.desync_inject = 1;
                i += 1;
            }
            "--desync-inject-ttl" if i + 1 < args.len() => {
                // Keep the injected TTL in 0..=8 so fake segments expire before reaching
                // the real peer while still traversing the on-path DPI device.
                cfg.pkt_cfg.desync_inject_ttl =
                    args[i + 1].parse::<u32>().unwrap_or(3).min(8) as u8;
                i += 2;
            }
            "--desync-ports" if i + 1 < args.len() => {
                cfg.pkt_cfg.desync_ports_len =
                    parse_desync_ports(&args[i + 1], &mut cfg.pkt_cfg.desync_ports);
                i += 2;
            }
            "--preserve-mark-mask" if i + 1 < args.len() => {
                if let Some(m) = parse_u32_mask(&args[i + 1]) {
                    cfg.preserve_mark_mask = sanitize_preserve_mark_mask(m);
                }
                i += 2;
            }
            "--stats-file" if i + 1 < args.len() => {
                if !args[i + 1].is_empty() {
                    cfg.stats_file = Some(args[i + 1].clone());
                }
                i += 2;
            }
            "--stats-interval" if i + 1 < args.len() => {
                cfg.stats_interval = args[i + 1].parse::<u64>().unwrap_or(2).clamp(1, 60);
                i += 2;
            }
            "-v" | "--verbose" => {
                cfg.verbose = true;
                i += 1;
            }
            "-h" | "--help" => {
                eprintln!(
                    "uarf-core: Rust NFQUEUE + optional eBPF TC User-Agent rewriter\n\
                     Options:\n\
                       -q, --queue-start <N>      Starting NFQUEUE number (default: 10010)\n\
                       -n, --queues <N>           Number of worker queues (default: 4)\n\
                       --maxlen <N>               NFQUEUE max length per queue (default: 4096)\n\
                       -f, --ua <STR>             Replacement UA string (default: repeat 'F')\n\
                       --ebpf <PATH>              Path to compiled uarf-ebpf ELF object\n\
                       --ebpf-iface <IFACE>       Interface to attach eBPF TC hook (e.g. lan0 or wan0)\n\
                       --ebpf-dir <ingress|egress> TC hook direction (default: ingress)\n\
                       --preserve-mark-mask <HEX> Upper ct_mark/SO_MARK bits to preserve for policy routing\n\
                       --stats-file <PATH>        Atomically export live JSON telemetry to PATH (tmpfs)\n\
                       --stats-interval <SECS>    Telemetry export interval in seconds (default: 2)\n\
                       -v, --verbose              Print per-flow decisions"
                );
                std::process::exit(0);
            }
            _ => {
                i += 1;
            }
        }
    }
    cfg
}

fn run_worker(
    queue_num: u16,
    mut sock: NfqSocket,
    cfg: Config,
    sessions: Arc<SessionTable>,
    stats: Arc<RuntimeStats>,
    ua_samples: Option<Arc<UaSampleTable>>,
) {
    let mut spans: SmallVec<[UaSpan; 8]> = SmallVec::new();
    let mut old_tmp = [0u8; 512];
    let mut new_tmp = [0u8; 512];
    let mut inject_buf = [0u8; 128];
    let mut reorder_buf = if cfg.pkt_cfg.desync_reorder != 0 {
        Vec::with_capacity(2048)
    } else {
        Vec::new()
    };
    let mut reorder_first_buf = if cfg.pkt_cfg.desync_reorder != 0 {
        Vec::with_capacity(2048)
    } else {
        Vec::new()
    };
    let raw_injector = if cfg.pkt_cfg.desync_inject != 0 || cfg.pkt_cfg.desync_reorder != 0 {
        match RawInjector::open() {
            Ok(inj) => Some(inj),
            Err(e) => {
                eprintln!(
                    "[uarf-core q={queue_num}] warning: raw injector unavailable ({e}); desync disabled"
                );
                None
            }
        }
    } else {
        None
    };

    while !SHUTDOWN.load(Ordering::Relaxed) {
        let res = sock.recv_batch(|buf, view| {
            stats.packets_seen.fetch_add(1, Ordering::Relaxed);

            let Some((p_start, p_end)) = view.payload_range else {
                return (false, None, None);
            };
            let pkt = &mut buf[p_start..p_end];
            let orig_len = pkt.len();

            let Some(ip) = parse_ip_packet(pkt) else {
                return (false, None, None);
            };

            // Block QUIC (UDP/443) if routed to NFQUEUE.
            if cfg.pkt_cfg.block_quic != 0 && udp_dst_port(pkt, ip) == Some(443) {
                stats.quic_blocked.fetch_add(1, Ordering::Relaxed);
                return (true, None, None);
            }

            let tcp_info = parse_tcp_from_ip(pkt, ip);
            let (preserved_mark, cur_mark) = split_connmark(view.ct_mark, cfg.preserve_mark_mask);

            // Desync Inject: on incoming reply-direction SYN-ACK, inject low-TTL fake PSH+ACK to confuse DPI.
            if cfg.pkt_cfg.desync_inject != 0 {
                if let Some(info) = tcp_info {
                    if (info.tcp_flags & 0x12) == 0x12 {
                        if !ip.is_fragmented
                            && ip.frag_off == 0
                            && info.src_port != 22
                            && cfg.pkt_cfg.port_matches_desync(info.src_port)
                            && raw_injector
                                .as_ref()
                                .is_some_and(|inj| inj.supports(ip.is_ipv6))
                        {
                            if let Some(ref inj) = raw_injector {
                                if let Some((ilen, is_v6, dst)) = build_desync_inject_packet(
                                    pkt,
                                    ip,
                                    cfg.pkt_cfg.desync_inject_ttl,
                                    &mut inject_buf,
                                ) {
                                    let skip_intranet = cfg.pkt_cfg.bypass_intranet != 0
                                        && is_intranet_dst(is_v6, &dst);
                                    if !skip_intranet {
                                        match inj.send_packet_marked(
                                            &inject_buf[..ilen],
                                            is_v6,
                                            dst,
                                            preserved_mark,
                                        ) {
                                            Ok(()) => {
                                                stats.desync_injected.fetch_add(1, Ordering::Relaxed);
                                            }
                                            Err(e) if cfg.verbose => {
                                                eprintln!(
                                                    "[uarf-core q={queue_num}] desync inject failed: {e}"
                                                );
                                            }
                                            Err(_) => {}
                                        }
                                    }
                                }
                            }
                        }
                        return (false, None, None);
                    }
                }
            }

            let l3_res = apply_l3_l4_mutations(pkt, ip, &cfg.pkt_cfg);
            if l3_res.modified {
                stats.l3_mutated.fetch_add(1, Ordering::Relaxed);
                if l3_res.ttl_rewritten {
                    stats.ttl_rewritten.fetch_add(1, Ordering::Relaxed);
                }
                if l3_res.ipid_zeroed {
                    stats.ipid_zeroed.fetch_add(1, Ordering::Relaxed);
                }
                if l3_res.tcp_ts_cleared {
                    stats.tcp_ts_cleared.fetch_add(1, Ordering::Relaxed);
                }
                if l3_res.tcp_win_rewritten {
                    stats.tcp_win_rewritten.fetch_add(1, Ordering::Relaxed);
                }
            }

            let Some(info) = tcp_info else {
                return (false, None, if l3_res.modified { Some(orig_len) } else { None });
            };

            let conn_id = view.ct_id.unwrap_or(info.flow_hash);
            let is_syn = info.tcp_flags & 0x12 == 0x02;
            if is_syn {
                sessions.with_session(conn_id, Instant::now(), |stream| stream.observe_syn(info.seq));
            }
            // Keep FIN history until conntrack destruction: data may still retransmit.
            if info.payload_len == 0 {
                stats.empty_payload_fastpath.fetch_add(1, Ordering::Relaxed);
                if (info.tcp_flags & TCP_RST) != 0 {
                    sessions.remove(conn_id);
                }
                return (false, None, if l3_res.modified { Some(orig_len) } else { None });
            }

            // Only proven non-HTTP streams may bypass rewriting.
            if cur_mark == ConnMark::NotHttp {
                return (false, None, if l3_res.modified { Some(orig_len) } else { None });
            }

            let now = Instant::now();
            let payload_slice = &pkt[info.payload_offset..info.payload_offset + info.payload_len];

            let desync_reorder_candidate = cfg.pkt_cfg.desync_reorder != 0
                && !ip.is_fragmented
                && ip.frag_off == 0
                && raw_injector
                    .as_ref()
                    .is_some_and(|inj| inj.supports(ip.is_ipv6))
                && cfg.pkt_cfg.port_matches_desync(info.dst_key.dst_port)
                && info.payload_len > 1
                && (info.tcp_flags & 0x07) == 0;

            // L2 Streaming HTTP DFA (supports cross-TCP-segment UA & Keep-Alive).
            let mut can_reorder = false;

            let verdict = sessions.with_session(conn_id, now, |dfa| {
                // Missing state after expiry/restart cannot safely classify a continuation.
                if dfa.next_seq.is_none() && cur_mark != ConnMark::Unclassified {
                    return None;
                }
                if dfa.next_seq.is_none() && !looks_like_http_start(payload_slice) {
                    // Midstream attach cannot distinguish a UA continuation from
                    // non-HTTP. Without SYN sequence state, fail closed.
                    return None;
                }
                if desync_reorder_candidate {
                    // Only decide here; packet budget/state is committed after the raw
                    // second-half send and first-half truncation both succeed.
                    can_reorder = !dfa.is_reordered_retransmit(info.seq)
                        && dfa.desync_reorder_budget_remaining(
                            cfg.pkt_cfg.desync_reorder_bytes,
                            cfg.pkt_cfg.desync_reorder_packets,
                        );
                }
                let expected = dfa.next_seq;
                let result = dfa.feed_segment(
                    info.seq.wrapping_add(is_syn as u32),
                    payload_slice,
                    &mut spans,
                );
                if result.is_none() && cfg.verbose {
                    eprintln!("[uarf-core q={queue_num}] stream drop: ct={conn_id} seq={} len={} expected={expected:?}", info.seq, info.payload_len);
                }
                result
            });
            let Some(verdict) = verdict else {
                return (true, None, None);
            };

            let mut modified_len = if l3_res.modified { Some(orig_len) } else { None };
            if !spans.is_empty() {
                if let Some(ref tbl) = ua_samples {
                    if let Some(first) = spans.iter().find(|s| s.repl_offset == 0 && s.len > 0) {
                        let abs_start = info.payload_offset + first.offset;
                        let sample_end = (abs_start + first.len.min(MAX_UA_SAMPLE_LEN)).min(pkt.len());
                        if abs_start < sample_end {
                            tbl.record_packet(pkt, ip.is_ipv6, &pkt[abs_start..sample_end]);
                        }
                    }
                }
                for span in &spans {
                    let abs_start = info.payload_offset + span.offset;
                    let mut done = 0usize;
                    while done < span.len {
                        let chunk_len = (span.len - done).min(old_tmp.len());
                        let cur_abs = abs_start + done;
                        old_tmp[..chunk_len].copy_from_slice(&pkt[cur_abs..cur_abs + chunk_len]);
                        fill_ua_replacement(
                            &mut new_tmp[..chunk_len],
                            &cfg.ua_template,
                            span.repl_offset + done,
                        );
                        pkt[cur_abs..cur_abs + chunk_len].copy_from_slice(&new_tmp[..chunk_len]);
                        let rel_offset = cur_abs - info.tcp_offset;
                        update_tcp_checksum_incremental(
                            pkt,
                            info.tcp_offset,
                            rel_offset,
                            &old_tmp[..chunk_len],
                            &new_tmp[..chunk_len],
                        );
                        done += chunk_len;
                    }
                }
                modified_len = Some(orig_len);
                stats.ua_rewritten.fetch_add(1, Ordering::Relaxed);
            }

            let mut did_reorder = false;
            let mut drop_original = false;
            let mut desync_budget_remaining = false;
            if can_reorder {
                if let Some(ref inj) = raw_injector {
                    // Never cut through a User-Agent value: the second half is sent
                    // out-of-order and may be lost/retransmitted, which would leak the
                    // original UA bytes if the split landed inside the UA span.
                    let min_split = spans.iter().map(|s| s.offset + s.len).max().unwrap_or(0);
                    if let Some(split_point) =
                        choose_desync_split_point(info.payload_len, min_split)
                    {
                        if let (Some(second), Some(first)) = (
                            build_desync_reorder_second_half(
                                pkt,
                                ip,
                                info.tcp_offset,
                                info.payload_offset,
                                info.payload_len,
                                split_point,
                                &mut reorder_buf,
                            ),
                            build_desync_reorder_first_half(
                                pkt,
                                ip,
                                info.tcp_offset,
                                info.payload_offset,
                                info.payload_len,
                                split_point,
                                &mut reorder_first_buf,
                            ),
                        ) {
                            // Inject BOTH split halves via raw socket and NF_DROP the original
                            // skb instead of shrinking NFQA_PAYLOAD in-place. Shrinking a NATted
                            // TCP packet inside NFQUEUE triggers ctnetlink_glue_seqadj /
                            // nf_ct_seqadj_set kernel WARNINGs (Linux 6.x) and corrupts SEQ/ACK
                            // translation when seqadj is active.
                            match inj.send_packet_with_base_mark(
                                &reorder_buf[..second.pkt_len],
                                second.is_ipv6,
                                second.dst_ip,
                                DESYNC_REORDER_SO_MARK,
                                preserved_mark,
                            ) {
                                Ok(()) => match inj.send_packet_with_base_mark(
                                    &reorder_first_buf[..first.pkt_len],
                                    first.is_ipv6,
                                    first.dst_ip,
                                    DESYNC_REORDER_SO_MARK,
                                    preserved_mark,
                                ) {
                                    Ok(()) => {
                                        drop_original = true;
                                        modified_len = None;
                                        stats.desync_reordered.fetch_add(1, Ordering::Relaxed);
                                        did_reorder = true;
                                        desync_budget_remaining =
                                            sessions.with_session(conn_id, now, |dfa| {
                                                dfa.commit_desync_reorder(
                                                    info.seq,
                                                    info.payload_len,
                                                    cfg.pkt_cfg.desync_reorder_bytes,
                                                    cfg.pkt_cfg.desync_reorder_packets,
                                                )
                                            });
                                    }
                                    Err(e) if cfg.verbose => {
                                        eprintln!(
                                            "[uarf-core q={queue_num}] desync reorder first-half send failed: {e}"
                                        );
                                    }
                                    Err(_) => {}
                                },
                                Err(e) if cfg.verbose => {
                                    eprintln!(
                                        "[uarf-core q={queue_num}] desync reorder send failed: {e}"
                                    );
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
            }

            let verdict =
                resolve_verdict_after_reorder(verdict, did_reorder, desync_budget_remaining);
            if matches!(verdict, FlowVerdict::NotHttp) {
                sessions.remove(conn_id);
            }
            let desired_mark = match compute_desired_connmark(verdict, cur_mark, preserved_mark) {
                Some(MarkUpdate::NotHttp(m)) => {
                    stats.marked_not_http.fetch_add(1, Ordering::Relaxed);
                    Some(m)
                }
                Some(MarkUpdate::KeepAlive(m)) => {
                    stats.marked_keepalive.fetch_add(1, Ordering::Relaxed);
                    Some(m)
                }
                None => None,
            };

            (drop_original, desired_mark, modified_len)
        });

        if let Err(e) = res {
            if !SHUTDOWN.load(Ordering::Relaxed) {
                eprintln!("[uarf-core q={queue_num}] recv error: {e}");
            }
        }
    }
}

fn main() {
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGUSR1,
            handle_usr1 as *const () as libc::sighandler_t,
        );
    }

    let started_at = Instant::now();
    let cfg = parse_args();
    let sessions = Arc::new(SessionTable::new());
    let stats = Arc::new(RuntimeStats::new());
    let ua_samples = cfg
        .stats_file
        .as_ref()
        .map(|_| Arc::new(UaSampleTable::new()));

    // Optional Stage-2 Aya eBPF TC fast-path loader (with graceful fallback to pure NFQUEUE).
    #[cfg(feature = "ebpf")]
    let ebpf_guard = match (&cfg.ebpf_obj, &cfg.ebpf_iface) {
        (Some(obj), Some(iface)) => {
            match ebpf_loader::EbpfFastPath::load_and_attach(
                &PathBuf::from(obj),
                iface,
                &cfg.ebpf_dir,
                &cfg.ua_template,
                cfg.pkt_cfg,
            ) {
                Ok(fp) => {
                    eprintln!(
                        "[uarf-core] eBPF TC fast-path attached on {} ({})",
                        fp.iface(),
                        fp.attach_label()
                    );
                    Some(fp)
                }
                Err(e) => {
                    eprintln!("[uarf-core] warning: eBPF fast-path disabled ({e}); falling back to pure NFQUEUE");
                    if cfg.pkt_cfg.ttl > 0
                        || cfg.pkt_cfg.ipid_zero != 0
                        || cfg.pkt_cfg.tcp_ts_clear != 0
                        || cfg.pkt_cfg.tcp_init_window > 0
                    {
                        eprintln!(
                            "[uarf-core] warning: L3/L4 rewriting/desync is enabled but eBPF is unavailable; if the firewall has bypass_443=1, set ebpf_enabled=0 and reload the firewall so TCP/443 keeps entering NFQUEUE"
                        );
                    }
                    None
                }
            }
        }
        _ => None,
    };

    let queue_end = match cfg.queue_start.checked_add(cfg.queue_count - 1) {
        Some(end) => end,
        None => {
            eprintln!(
                "[uarf-core] fatal: invalid NFQUEUE range start={} count={} (exceeds 65535)",
                cfg.queue_start, cfg.queue_count
            );
            std::process::exit(1);
        }
    };

    eprintln!(
        "[uarf-core] starting on NFQUEUE {}..={} (workers={}, ua_mode={})",
        cfg.queue_start,
        queue_end,
        cfg.queue_count,
        if cfg.ua_template.is_empty() {
            "repeat-'F'"
        } else {
            "custom"
        }
    );

    // Bind every NFQUEUE before spawning any worker. A single failed bind must abort
    // startup instead of leaving that queue to `bypass`, which would silently leak
    // unrewritten User-Agent packets.
    let mut nfq_sockets = Vec::with_capacity(cfg.queue_count as usize);
    for idx in 0..cfg.queue_count {
        let qnum = cfg.queue_start + idx;
        match retry_queue_busy(
            || NfqSocket::open(qnum, cfg.queue_maxlen, MAX_PACKET_COPY),
            || {
                thread::sleep(Duration::from_millis(50));
                !SHUTDOWN.load(Ordering::Relaxed)
            },
        ) {
            Ok(sock) => nfq_sockets.push((qnum, sock)),
            Err(e) => {
                eprintln!(
                    "[uarf-core] fatal: failed to bind NFQUEUE {qnum} (maxlen={}): {e}; aborting to avoid a silently bypassed queue",
                    cfg.queue_maxlen
                );
                std::process::exit(1);
            }
        }
    }

    // Conntrack DESTROY event listener + periodic 300s idle session sweeper.
    let ct_sessions = Arc::clone(&sessions);
    let ct_stats = Arc::clone(&stats);
    let ct_handle = thread::Builder::new()
        .name("ct-destroy".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut last_sweep = Instant::now();
            match ConntrackDestroyListener::open() {
                Ok(mut listener) => {
                    while !SHUTDOWN.load(Ordering::Relaxed) {
                        let _ = listener.poll_destroyed(|cid| {
                            if ct_sessions.remove(cid) {
                                ct_stats.ct_destroyed.fetch_add(1, Ordering::Relaxed);
                            }
                        });
                        if last_sweep.elapsed() >= Duration::from_secs(30) {
                            ct_sessions.sweep_expired(Instant::now());
                            last_sweep = Instant::now();
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[uarf-core] warning: conntrack destroy listener unavailable ({e}); using TTL sweep only");
                    while !SHUTDOWN.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_secs(1));
                        if last_sweep.elapsed() >= Duration::from_secs(30) {
                            ct_sessions.sweep_expired(Instant::now());
                            last_sweep = Instant::now();
                        }
                    }
                }
            }
        })
        .expect("failed to spawn ct-destroy thread");

    // NFQUEUE worker threads.
    let mut workers = Vec::with_capacity(cfg.queue_count as usize);
    for (qnum, sock) in nfq_sockets {
        let w_cfg = cfg.clone();
        let w_sessions = Arc::clone(&sessions);
        let w_stats = Arc::clone(&stats);
        let w_samples = ua_samples.as_ref().map(Arc::clone);
        let h = thread::Builder::new()
            .name(format!("nfq-{qnum}"))
            .stack_size(256 * 1024)
            .spawn(move || run_worker(qnum, sock, w_cfg, w_sessions, w_stats, w_samples))
            .expect("failed to spawn nfq worker");
        workers.push(h);
    }

    let export_snapshot = |path: &std::path::Path| {
        let nfq_snap = NfqSnapshot {
            packets_seen: stats.packets_seen.load(Ordering::Relaxed) as u64,
            l0_empty: stats.empty_payload_fastpath.load(Ordering::Relaxed) as u64,
            l1_hits: stats.l1_non_http_hits.load(Ordering::Relaxed) as u64,
            not_http: stats.marked_not_http.load(Ordering::Relaxed) as u64,
            keepalive: stats.marked_keepalive.load(Ordering::Relaxed) as u64,
            close_offload: stats.marked_close_offload.load(Ordering::Relaxed) as u64,
            ua_rewritten: stats.ua_rewritten.load(Ordering::Relaxed) as u64,
            l3_mutated: stats.l3_mutated.load(Ordering::Relaxed) as u64,
            ttl_rewritten: stats.ttl_rewritten.load(Ordering::Relaxed) as u64,
            ipid_zeroed: stats.ipid_zeroed.load(Ordering::Relaxed) as u64,
            tcp_ts_cleared: stats.tcp_ts_cleared.load(Ordering::Relaxed) as u64,
            tcp_win_rewritten: stats.tcp_win_rewritten.load(Ordering::Relaxed) as u64,
            quic_blocked: stats.quic_blocked.load(Ordering::Relaxed) as u64,
            desync_reordered: stats.desync_reordered.load(Ordering::Relaxed) as u64,
            desync_injected: stats.desync_injected.load(Ordering::Relaxed) as u64,
            ct_destroyed: stats.ct_destroyed.load(Ordering::Relaxed) as u64,
        };
        #[cfg(feature = "ebpf")]
        let ebpf_snap = if let Some(ref fp) = ebpf_guard {
            let es = fp.read_stats();
            EbpfSnapshot {
                attached: true,
                iface: fp.iface().to_string(),
                dir: fp.attach_label().to_string(),
                packets_seen: es.packets_seen,
                ua_rewritten: es.ua_rewritten,
                fallback_to_nfq: es.fallback_to_nfq,
                ttl_rewritten: es.ttl_rewritten,
                ipid_zeroed: es.ipid_zeroed,
                tcp_ts_cleared: es.tcp_ts_cleared,
                tcp_win_rewritten: es.tcp_win_rewritten,
                quic_blocked: es.quic_blocked,
            }
        } else {
            EbpfSnapshot::default()
        };
        #[cfg(not(feature = "ebpf"))]
        let ebpf_snap = EbpfSnapshot::default();

        let meta = StatsMeta {
            uptime_s: started_at.elapsed().as_secs(),
            pid: std::process::id(),
            queue_start: cfg.queue_start,
            queues: cfg.queue_count,
            ua_mode: if cfg.ua_template.is_empty() {
                "repeat-F"
            } else {
                "custom"
            },
            active_sessions: sessions.len(),
        };
        let samples = ua_samples
            .as_ref()
            .map(|t| t.snapshot())
            .unwrap_or_default();
        let json = render_stats_json(&meta, &nfq_snap, &ebpf_snap, &samples);
        let _ = write_stats_atomic(path, &json);
    };

    if let Some(ref stats_path_str) = cfg.stats_file {
        let stats_path = std::path::Path::new(stats_path_str);
        export_snapshot(stats_path);
        let interval = Duration::from_secs(cfg.stats_interval);
        let mut last_flush = Instant::now();
        while !SHUTDOWN.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(200));
            if FLUSH_STATS.swap(false, Ordering::Relaxed) || last_flush.elapsed() >= interval {
                export_snapshot(stats_path);
                last_flush = Instant::now();
            }
        }
    }

    for h in workers {
        let _ = h.join();
    }
    let _ = ct_handle.join();

    if let Some(ref stats_path_str) = cfg.stats_file {
        export_snapshot(std::path::Path::new(stats_path_str));
    }

    #[cfg(feature = "ebpf")]
    if let Some(ref fp) = ebpf_guard {
        let es = fp.read_stats();
        eprintln!(
            "[uarf-core] eBPF TC stats ({} {}): seen={}, ua_rewritten={}, fallback_to_nfq={}, ttl_rewritten={}, ipid_zeroed={}, tcp_ts_cleared={}, tcp_win_rewritten={}, quic_blocked={}",
            fp.iface(),
            fp.attach_label(),
            es.packets_seen,
            es.ua_rewritten,
            es.fallback_to_nfq,
            es.ttl_rewritten,
            es.ipid_zeroed,
            es.tcp_ts_cleared,
            es.tcp_win_rewritten,
            es.quic_blocked,
        );
    }

    eprintln!(
        "[uarf-core] shutdown stats: packets={}, l0_empty={}, l1_hits={}, not_http(43)={}, keepalive(44)={}, close_offload(45)={}, ua_rewritten={}, l3_mutated={}, ttl_rewritten={}, ipid_zeroed={}, tcp_ts_cleared={}, tcp_win_rewritten={}, quic_blocked={}, desync_reordered={}, desync_injected={}, ct_destroyed={}, active_sessions={}",
        stats.packets_seen.load(Ordering::Relaxed),
        stats.empty_payload_fastpath.load(Ordering::Relaxed),
        stats.l1_non_http_hits.load(Ordering::Relaxed),
        stats.marked_not_http.load(Ordering::Relaxed),
        stats.marked_keepalive.load(Ordering::Relaxed),
        stats.marked_close_offload.load(Ordering::Relaxed),
        stats.ua_rewritten.load(Ordering::Relaxed),
        stats.l3_mutated.load(Ordering::Relaxed),
        stats.ttl_rewritten.load(Ordering::Relaxed),
        stats.ipid_zeroed.load(Ordering::Relaxed),
        stats.tcp_ts_cleared.load(Ordering::Relaxed),
        stats.tcp_win_rewritten.load(Ordering::Relaxed),
        stats.quic_blocked.load(Ordering::Relaxed),
        stats.desync_reordered.load(Ordering::Relaxed),
        stats.desync_injected.load(Ordering::Relaxed),
        stats.ct_destroyed.load(Ordering::Relaxed),
        sessions.len(),
    );
}

#[cfg(test)]
mod main_logic_tests {
    use super::*;
    use crate::http_dfa::HttpStreamDfa;

    #[test]
    fn reorder_downgrades_close_offload_and_defers_not_http() {
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::HttpCloseOffload, true, false),
            FlowVerdict::HttpKeepAlive
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::HttpCloseOffload, false, false),
            FlowVerdict::HttpCloseOffload
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::NotHttp, true, true),
            FlowVerdict::NeedMore
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::NotHttp, true, false),
            FlowVerdict::NotHttp
        );
        assert_eq!(
            resolve_verdict_after_reorder(FlowVerdict::NotHttp, false, true),
            FlowVerdict::NotHttp
        );
    }

    #[test]
    fn dfa_commits_reorder_budget_only_when_called() {
        let mut dfa = HttpStreamDfa::new();
        assert!(dfa.desync_reorder_budget_remaining(1500, 8));
        assert!(!dfa.is_reordered_retransmit(1000));
        assert_eq!(dfa.desync_pkts, 0);
        assert_eq!(dfa.desync_bytes, 0);

        assert!(dfa.commit_desync_reorder(1000, 100, 1500, 8));
        assert_eq!(dfa.desync_pkts, 1);
        assert_eq!(dfa.desync_bytes, 100);
        assert!(dfa.is_reordered_retransmit(1050));
        assert!(!dfa.is_reordered_retransmit(1100));
    }

    #[test]
    fn preserve_mark_mask_preserves_policy_routing_bits_without_touching_reserved_bits() {
        assert_eq!(parse_u32_mask("0xf0000000"), Some(0xf000_0000));
        assert_eq!(parse_u32_mask("0X30000000"), Some(0x3000_0000));
        assert_eq!(parse_u32_mask("4026531840"), Some(0xf000_0000));
        assert_eq!(parse_u32_mask("invalid"), None);

        // Low 20 bits reserved for ConnMark / DESYNC_INJECT_SO_MARK are always masked out.
        assert_eq!(sanitize_preserve_mark_mask(0xffff_ffff), 0xfff0_0000);

        let (high, mark) = split_connmark(0x2000_002b, 0xf000_0000);
        assert_eq!(high, 0x2000_0000);
        assert_eq!(mark, ConnMark::NotHttp);

        let (high_uncls, mark_uncls) = split_connmark(0x1000_0000, 0xf000_0000);
        assert_eq!(high_uncls, 0x1000_0000);
        assert_eq!(mark_uncls, ConnMark::Unclassified);

        assert_eq!(
            compute_desired_connmark(FlowVerdict::NotHttp, ConnMark::Unclassified, 0x2000_0000),
            Some(MarkUpdate::NotHttp(0x2000_0000 | ConnMark::NOT_HTTP))
        );
        assert_eq!(
            compute_desired_connmark(FlowVerdict::NotHttp, ConnMark::NotHttp, 0x2000_0000),
            None
        );
        assert_eq!(
            compute_desired_connmark(
                FlowVerdict::HttpCloseOffload,
                ConnMark::Unclassified,
                0x1000_0000
            ),
            Some(MarkUpdate::KeepAlive(0x1000_0000 | ConnMark::HTTP_KEEPALIVE))
        );
    }
}
