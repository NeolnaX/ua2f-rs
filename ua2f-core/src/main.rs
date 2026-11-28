mod cache;
mod checksum;
#[cfg(feature = "ebpf")]
mod ebpf_loader;
mod http_dfa;
mod netlink;
mod packet;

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
use ua2f_common::{ConnMark, DEFAULT_QUEUE_COUNT, DEFAULT_QUEUE_START};

use crate::cache::{NonHttpL1Cache, SessionTable};
use crate::checksum::update_tcp_checksum_incremental;
use crate::http_dfa::{fill_ua_replacement, looks_like_http_start, FlowVerdict, UaSpan};
use crate::netlink::{ConntrackDestroyListener, NfqSocket};
use crate::packet::{parse_tcp_packet, TCP_FIN, TCP_RST};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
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
        }
    }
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
}

fn parse_args() -> Config {
    let mut cfg = Config {
        queue_start: DEFAULT_QUEUE_START,
        queue_count: DEFAULT_QUEUE_COUNT,
        queue_maxlen: 4096,
        ua_template: Vec::new(), // empty => fill with 'F'
        verbose: false,
        ebpf_obj: None,
        ebpf_iface: None,
        ebpf_dir: "ingress".to_string(),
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
                cfg.queue_maxlen = args[i + 1].parse().unwrap_or(4096);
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
            "-v" | "--verbose" => {
                cfg.verbose = true;
                i += 1;
            }
            "-h" | "--help" => {
                eprintln!(
                    "ua2f-core: Rust NFQUEUE + optional eBPF TC User-Agent rewriter\n\
                     Options:\n\
                       -q, --queue-start <N>      Starting NFQUEUE number (default: 10010)\n\
                       -n, --queues <N>           Number of worker queues (default: 4)\n\
                       --maxlen <N>               NFQUEUE max length per queue (default: 4096)\n\
                       -f, --ua <STR>             Replacement UA string (default: repeat 'F')\n\
                       --ebpf <PATH>              Path to compiled ua2f-ebpf ELF object\n\
                       --ebpf-iface <IFACE>       Interface to attach eBPF TC hook (e.g. lan0 or wan0)\n\
                       --ebpf-dir <ingress|egress> TC hook direction (default: ingress)\n\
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
    cfg: Config,
    sessions: Arc<SessionTable>,
    stats: Arc<RuntimeStats>,
) {
    let mut sock = match NfqSocket::open(queue_num, cfg.queue_maxlen, 16000) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[ua2f-core] failed to open NFQUEUE {queue_num}: {e}");
            return;
        }
    };

    let mut l1_cache = NonHttpL1Cache::new();
    let mut spans: SmallVec<[UaSpan; 8]> = SmallVec::new();
    // Reusable 1 KiB stack buffer for old/new bytes during RFC 1624 checksum update.
    let mut old_tmp = [0u8; 512];
    let mut new_tmp = [0u8; 512];

    while !SHUTDOWN.load(Ordering::Relaxed) {
        let res = sock.recv_batch(|buf, view| {
            stats.packets_seen.fetch_add(1, Ordering::Relaxed);

            let Some((p_start, p_end)) = view.payload_range else {
                return (None, false);
            };
            let pkt = &mut buf[p_start..p_end];
            let Some(info) = parse_tcp_packet(pkt) else {
                return (None, false);
            };

            // L0 Fast Path: empty TCP payload (SYN / ACK / FIN / RST) -> accept immediately.
            if info.payload_len == 0 {
                stats.empty_payload_fastpath.fetch_add(1, Ordering::Relaxed);
                if (info.tcp_flags & (TCP_FIN | TCP_RST)) != 0 {
                    if let Some(cid) = view.ct_id {
                        sessions.remove(cid);
                    }
                }
                return (None, false);
            }

            // Already classified as NotHttp or CloseOffload -> accept.
            let cur_mark = ConnMark::from_u32(view.ct_mark);
            if cur_mark == ConnMark::NotHttp || cur_mark == ConnMark::HttpCloseOffload {
                return (None, false);
            }

            let now = Instant::now();
            let payload_slice = &pkt[info.payload_offset..info.payload_offset + info.payload_len];

            // L1 Fast Path: thread-local non-HTTP destination cache for unclassified flows.
            // Guarded by a 2ns HTTP-method-start check so protocol reuse on the same port never leaks.
            if cur_mark == ConnMark::Unclassified {
                if l1_cache.contains_fresh(&info.dst_key, now) {
                    if !looks_like_http_start(payload_slice) {
                        stats.l1_non_http_hits.fetch_add(1, Ordering::Relaxed);
                        stats.marked_not_http.fetch_add(1, Ordering::Relaxed);
                        return (Some(ConnMark::NOT_HTTP), false);
                    } else {
                        l1_cache.remove(&info.dst_key);
                    }
                }
            }

            // L2 Streaming HTTP DFA (supports cross-TCP-segment UA & Keep-Alive).
            let conn_id = view.ct_id.unwrap_or_else(|| {
                // Fallback hash if kernel didn't provide CTA_ID
                info.dst_key.dst_port as u32
            });

            let verdict = sessions.with_session(conn_id, now, |dfa| {
                // Guard against exact duplicate TCP retransmissions.
                if let Some(expected_seq) = dfa.next_seq {
                    let diff = info.seq.wrapping_sub(expected_seq) as i32;
                    if diff < 0 && (diff.unsigned_abs() as usize) >= info.payload_len {
                        // Pure retransmit of already-processed segment: scan statelessly for UA
                        // if it happens to contain one, without advancing DFA state.
                        spans.clear();
                        return FlowVerdict::HttpKeepAlive;
                    }
                }
                dfa.next_seq = Some(info.seq.wrapping_add(info.payload_len as u32));
                dfa.feed(payload_slice, &mut spans)
            });

            let mut modified = false;
            if !spans.is_empty() {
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
                modified = true;
                stats.ua_rewritten.fetch_add(1, Ordering::Relaxed);
                if cfg.verbose {
                    eprintln!(
                        "[ua2f-core q={queue_num}] rewrote UA (ct_id={conn_id}, spans={}, verdict={verdict:?})",
                        spans.len()
                    );
                }
            }

            let desired_mark = match verdict {
                FlowVerdict::NotHttp => {
                    l1_cache.insert(info.dst_key, now);
                    sessions.remove(conn_id);
                    if cur_mark != ConnMark::NotHttp {
                        stats.marked_not_http.fetch_add(1, Ordering::Relaxed);
                        if cfg.verbose {
                            eprintln!("[ua2f-core q={queue_num}] ct_id={conn_id} -> mark=43 (NotHttp)");
                        }
                        Some(ConnMark::NOT_HTTP)
                    } else {
                        None
                    }
                }
                FlowVerdict::HttpKeepAlive => {
                    if cur_mark != ConnMark::HttpKeepAlive {
                        stats.marked_keepalive.fetch_add(1, Ordering::Relaxed);
                        if cfg.verbose {
                            eprintln!("[ua2f-core q={queue_num}] ct_id={conn_id} -> mark=44 (HttpKeepAlive)");
                        }
                        Some(ConnMark::HTTP_KEEPALIVE)
                    } else {
                        None
                    }
                }
                FlowVerdict::HttpCloseOffload => {
                    sessions.remove(conn_id);
                    if cur_mark != ConnMark::HttpCloseOffload {
                        stats.marked_close_offload.fetch_add(1, Ordering::Relaxed);
                        if cfg.verbose {
                            eprintln!("[ua2f-core q={queue_num}] ct_id={conn_id} -> mark=45 (HttpCloseOffload)");
                        }
                        Some(ConnMark::HTTP_CLOSE_OFFLOAD)
                    } else {
                        None
                    }
                }
                FlowVerdict::NeedMore => None,
            };

            (desired_mark, modified)
        });

        if let Err(e) = res {
            if !SHUTDOWN.load(Ordering::Relaxed) {
                eprintln!("[ua2f-core q={queue_num}] recv error: {e}");
            }
        }
    }
}

fn main() {
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }

    let cfg = parse_args();
    let sessions = Arc::new(SessionTable::new());
    let stats = Arc::new(RuntimeStats::new());

    // Optional Stage-2 Aya eBPF TC fast-path loader (with graceful fallback to pure NFQUEUE).
    #[cfg(feature = "ebpf")]
    let ebpf_guard = match (&cfg.ebpf_obj, &cfg.ebpf_iface) {
        (Some(obj), Some(iface)) => {
            match ebpf_loader::EbpfFastPath::load_and_attach(
                &PathBuf::from(obj),
                iface,
                &cfg.ebpf_dir,
                &cfg.ua_template,
            ) {
                Ok(fp) => {
                    eprintln!(
                        "[ua2f-core] eBPF TC fast-path attached on {} ({})",
                        fp.iface(),
                        fp.attach_label()
                    );
                    Some(fp)
                }
                Err(e) => {
                    eprintln!("[ua2f-core] warning: eBPF fast-path disabled ({e}); falling back to pure NFQUEUE");
                    None
                }
            }
        }
        _ => None,
    };

    eprintln!(
        "[ua2f-core] starting on NFQUEUE {}..={} (workers={}, ua_mode={})",
        cfg.queue_start,
        cfg.queue_start + cfg.queue_count - 1,
        cfg.queue_count,
        if cfg.ua_template.is_empty() {
            "repeat-'F'"
        } else {
            "custom"
        }
    );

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
                    eprintln!("[ua2f-core] warning: conntrack destroy listener unavailable ({e}); using TTL sweep only");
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
    for idx in 0..cfg.queue_count {
        let qnum = cfg.queue_start + idx;
        let w_cfg = cfg.clone();
        let w_sessions = Arc::clone(&sessions);
        let w_stats = Arc::clone(&stats);
        let h = thread::Builder::new()
            .name(format!("nfq-{qnum}"))
            .stack_size(256 * 1024)
            .spawn(move || run_worker(qnum, w_cfg, w_sessions, w_stats))
            .expect("failed to spawn nfq worker");
        workers.push(h);
    }

    for h in workers {
        let _ = h.join();
    }
    let _ = ct_handle.join();

    #[cfg(feature = "ebpf")]
    if let Some(ref fp) = ebpf_guard {
        let es = fp.read_stats();
        eprintln!(
            "[ua2f-core] eBPF TC stats ({} {}): seen={}, ua_rewritten={}, fallback_to_nfq={}",
            fp.iface(),
            fp.attach_label(),
            es.packets_seen,
            es.ua_rewritten,
            es.fallback_to_nfq,
        );
    }

    eprintln!(
        "[ua2f-core] shutdown stats: packets={}, l0_empty={}, l1_hits={}, not_http(43)={}, keepalive(44)={}, close_offload(45)={}, ua_rewritten={}, ct_destroyed={}, active_sessions={}",
        stats.packets_seen.load(Ordering::Relaxed),
        stats.empty_payload_fastpath.load(Ordering::Relaxed),
        stats.l1_non_http_hits.load(Ordering::Relaxed),
        stats.marked_not_http.load(Ordering::Relaxed),
        stats.marked_keepalive.load(Ordering::Relaxed),
        stats.marked_close_offload.load(Ordering::Relaxed),
        stats.ua_rewritten.load(Ordering::Relaxed),
        stats.ct_destroyed.load(Ordering::Relaxed),
        sessions.len(),
    );
}
