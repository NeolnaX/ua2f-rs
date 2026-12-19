use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_UA_SAMPLES: usize = 32;
pub const MAX_UA_SAMPLE_LEN: usize = 96;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UaSample {
    pub src_ip: String,
    pub original_ua: String,
    pub hits: u64,
    pub last_seen: u64,
}

#[derive(Default)]
pub struct UaSampleTable {
    inner: Mutex<Vec<UaSample>>,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_src_ip(raw_pkt: &[u8], is_ipv6: bool) -> String {
    if !is_ipv6 && raw_pkt.len() >= 16 {
        format!(
            "{}.{}.{}.{}",
            raw_pkt[12], raw_pkt[13], raw_pkt[14], raw_pkt[15]
        )
    } else if is_ipv6 && raw_pkt.len() >= 24 {
        let mut out = String::with_capacity(39);
        for i in 0..8 {
            if i > 0 {
                out.push(':');
            }
            let seg = u16::from_be_bytes([raw_pkt[8 + i * 2], raw_pkt[9 + i * 2]]);
            let _ = write!(&mut out, "{seg:x}");
        }
        out
    } else {
        "unknown".to_string()
    }
}

pub fn sanitize_ua_sample(raw: &[u8]) -> Option<String> {
    let mut s = String::with_capacity(raw.len().min(MAX_UA_SAMPLE_LEN));
    for &b in raw.iter().take(MAX_UA_SAMPLE_LEN) {
        if (0x20..=0x7e).contains(&b) {
            s.push(b as char);
        } else if b == b'\t' {
            s.push(' ');
        }
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

impl UaSampleTable {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Vec::with_capacity(MAX_UA_SAMPLES)),
        }
    }

    /// Non-blocking cold-path recorder: uses `try_lock()` so worker threads never stall.
    pub fn record_packet(&self, raw_pkt: &[u8], is_ipv6: bool, raw_ua: &[u8]) {
        let Some(ua) = sanitize_ua_sample(raw_ua) else {
            return;
        };
        let Ok(mut guard) = self.inner.try_lock() else {
            return;
        };
        let src_ip = format_src_ip(raw_pkt, is_ipv6);
        let now = unix_now_secs();
        self.record_locked(&mut guard, src_ip, ua, now);
    }

    fn record_locked(&self, entries: &mut Vec<UaSample>, src_ip: String, ua: String, now: u64) {
        if let Some(existing) = entries
            .iter_mut()
            .find(|e| e.src_ip == src_ip && e.original_ua == ua)
        {
            existing.hits = existing.hits.saturating_add(1);
            existing.last_seen = now;
            return;
        }
        if entries.len() < MAX_UA_SAMPLES {
            entries.push(UaSample {
                src_ip,
                original_ua: ua,
                hits: 1,
                last_seen: now,
            });
            return;
        }
        // Evict the least-recently-seen entry to keep RAM strictly bounded.
        if let Some((idx, _)) = entries
            .iter()
            .enumerate()
            .min_by_key(|(_, e)| (e.last_seen, e.hits))
        {
            entries[idx] = UaSample {
                src_ip,
                original_ua: ua,
                hits: 1,
                last_seen: now,
            };
        }
    }

    pub fn snapshot(&self) -> Vec<UaSample> {
        let mut out = match self.inner.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        out.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| b.hits.cmp(&a.hits)));
        out
    }
}

pub struct NfqSnapshot {
    pub packets_seen: u64,
    pub l0_empty: u64,
    pub l1_hits: u64,
    pub not_http: u64,
    pub keepalive: u64,
    pub close_offload: u64,
    pub ua_rewritten: u64,
    pub l3_mutated: u64,
    pub ttl_rewritten: u64,
    pub ipid_zeroed: u64,
    pub tcp_ts_cleared: u64,
    pub tcp_win_rewritten: u64,
    pub quic_blocked: u64,
    pub desync_reordered: u64,
    pub desync_injected: u64,
    pub ct_destroyed: u64,
}

#[derive(Default)]
pub struct EbpfSnapshot {
    pub attached: bool,
    pub iface: String,
    pub dir: String,
    pub packets_seen: u64,
    pub ua_rewritten: u64,
    pub fallback_to_nfq: u64,
    pub ttl_rewritten: u64,
    pub ipid_zeroed: u64,
    pub tcp_ts_cleared: u64,
    pub tcp_win_rewritten: u64,
    pub quic_blocked: u64,
}

pub struct StatsMeta<'a> {
    pub uptime_s: u64,
    pub pid: u32,
    pub queue_start: u16,
    pub queues: u16,
    pub ua_mode: &'a str,
    pub active_sessions: usize,
}

pub fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn render_stats_json(
    meta: &StatsMeta<'_>,
    nfq: &NfqSnapshot,
    ebpf: &EbpfSnapshot,
    samples: &[UaSample],
) -> String {
    let ts = unix_now_secs();
    let total_packets = nfq.packets_seen.saturating_add(ebpf.packets_seen);
    let total_ua = nfq.ua_rewritten.saturating_add(ebpf.ua_rewritten);
    let total_ttl = nfq.ttl_rewritten.saturating_add(ebpf.ttl_rewritten);
    let total_ipid = nfq.ipid_zeroed.saturating_add(ebpf.ipid_zeroed);
    let total_tcpts = nfq.tcp_ts_cleared.saturating_add(ebpf.tcp_ts_cleared);
    let total_tcpwin = nfq.tcp_win_rewritten.saturating_add(ebpf.tcp_win_rewritten);
    let total_quic = nfq.quic_blocked.saturating_add(ebpf.quic_blocked);

    let mut out = String::with_capacity(2048 + samples.len() * 140);
    let _ = write!(
        out,
        "{{\"ts\":{ts},\"uptime_s\":{},\"pid\":{},\"queue_start\":{},\"queues\":{},\"ua_mode\":",
        meta.uptime_s, meta.pid, meta.queue_start, meta.queues
    );
    push_json_escaped(&mut out, meta.ua_mode);
    let _ = write!(
        out,
        ",\"active_sessions\":{},\"nfq\":{{\"packets_seen\":{},\"l0_empty\":{},\"l1_hits\":{},\"not_http\":{},\"keepalive\":{},\"close_offload\":{},\"ua_rewritten\":{},\"l3_mutated\":{},\"ttl_rewritten\":{},\"ipid_zeroed\":{},\"tcp_ts_cleared\":{},\"tcp_win_rewritten\":{},\"quic_blocked\":{},\"desync_reordered\":{},\"desync_injected\":{},\"ct_destroyed\":{}}},\"ebpf\":{{\"attached\":{},\"iface\":",
        meta.active_sessions,
        nfq.packets_seen,
        nfq.l0_empty,
        nfq.l1_hits,
        nfq.not_http,
        nfq.keepalive,
        nfq.close_offload,
        nfq.ua_rewritten,
        nfq.l3_mutated,
        nfq.ttl_rewritten,
        nfq.ipid_zeroed,
        nfq.tcp_ts_cleared,
        nfq.tcp_win_rewritten,
        nfq.quic_blocked,
        nfq.desync_reordered,
        nfq.desync_injected,
        nfq.ct_destroyed,
        if ebpf.attached { "true" } else { "false" }
    );
    push_json_escaped(&mut out, &ebpf.iface);
    out.push_str(",\"dir\":");
    push_json_escaped(&mut out, &ebpf.dir);
    let _ = write!(
        out,
        ",\"packets_seen\":{},\"ua_rewritten\":{},\"fallback_to_nfq\":{},\"ttl_rewritten\":{},\"ipid_zeroed\":{},\"tcp_ts_cleared\":{},\"tcp_win_rewritten\":{},\"quic_blocked\":{}}},\"totals\":{{\"packets_seen\":{},\"ua_rewritten\":{},\"ttl_rewritten\":{},\"ipid_zeroed\":{},\"tcp_ts_cleared\":{},\"tcp_win_rewritten\":{},\"quic_blocked\":{}}},\"ua_samples\":[",
        ebpf.packets_seen,
        ebpf.ua_rewritten,
        ebpf.fallback_to_nfq,
        ebpf.ttl_rewritten,
        ebpf.ipid_zeroed,
        ebpf.tcp_ts_cleared,
        ebpf.tcp_win_rewritten,
        ebpf.quic_blocked,
        total_packets,
        total_ua,
        total_ttl,
        total_ipid,
        total_tcpts,
        total_tcpwin,
        total_quic
    );
    for (idx, item) in samples.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"ip\":");
        push_json_escaped(&mut out, &item.src_ip);
        out.push_str(",\"ua\":");
        push_json_escaped(&mut out, &item.original_ua);
        let _ = write!(out, ",\"hits\":{},\"last_seen\":{}}}", item.hits, item.last_seen);
    }
    out.push_str("]}\n");
    out
}

pub fn write_stats_atomic(path: &Path, json: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("uarf_stats.json"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, json.as_bytes())?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escaping_handles_quotes_backslashes_and_controls() {
        let mut out = String::new();
        push_json_escaped(&mut out, "Mozilla/5.0 \"Test\" \\ \n\x07");
        assert_eq!(out, "\"Mozilla/5.0 \\\"Test\\\" \\\\ \\n\\u0007\"");
    }

    #[test]
    fn ua_sample_table_dedups_and_bounds_capacity() {
        let tbl = UaSampleTable::new();
        let mut pkt = [0u8; 20];
        pkt[12..16].copy_from_slice(&[192, 168, 100, 208]);
        tbl.record_packet(&pkt, false, b"Dalvik/2.1.0 (Linux; U; Android 15)");
        tbl.record_packet(&pkt, false, b"Dalvik/2.1.0 (Linux; U; Android 15)");
        let snap = tbl.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].src_ip, "192.168.100.208");
        assert_eq!(snap[0].hits, 2);

        for i in 0..(MAX_UA_SAMPLES + 10) {
            let ua = format!("Agent-{i}");
            tbl.record_packet(&pkt, false, ua.as_bytes());
        }
        assert_eq!(tbl.snapshot().len(), MAX_UA_SAMPLES);
    }

    #[test]
    fn render_stats_json_produces_valid_structure() {
        let meta = StatsMeta {
            uptime_s: 42,
            pid: 1234,
            queue_start: 10010,
            queues: 4,
            ua_mode: "custom",
            active_sessions: 7,
        };
        let nfq = NfqSnapshot {
            packets_seen: 100,
            l0_empty: 50,
            l1_hits: 5,
            not_http: 20,
            keepalive: 10,
            close_offload: 2,
            ua_rewritten: 9,
            l3_mutated: 3,
            ttl_rewritten: 1,
            ipid_zeroed: 3,
            tcp_ts_cleared: 4,
            tcp_win_rewritten: 2,
            quic_blocked: 0,
            desync_reordered: 0,
            desync_injected: 0,
            ct_destroyed: 12,
        };
        let ebpf = EbpfSnapshot {
            attached: true,
            iface: "br-lan".to_string(),
            dir: "ingress".to_string(),
            packets_seen: 5000,
            ua_rewritten: 1,
            fallback_to_nfq: 10,
            ttl_rewritten: 0,
            ipid_zeroed: 5000,
            tcp_ts_cleared: 0,
            tcp_win_rewritten: 200,
            quic_blocked: 3,
        };
        let samples = vec![UaSample {
            src_ip: "192.168.100.208".to_string(),
            original_ua: "okhttp/4.12.0".to_string(),
            hits: 5,
            last_seen: 1700000000,
        }];
        let json = render_stats_json(&meta, &nfq, &ebpf, &samples);
        assert!(json.contains("\"ua_rewritten\":10"));
        assert!(json.contains("\"packets_seen\":5100"));
        assert!(json.contains("\"ip\":\"192.168.100.208\""));
        assert!(json.contains("\"ua\":\"okhttp/4.12.0\""));
    }
}
