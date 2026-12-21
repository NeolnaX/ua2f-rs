//! Sequence-aware owner of the HTTP DFA. Gaps are dropped, not parsed out of
//! order: TCP will retry them after the missing bytes have arrived. Old bytes
//! are rewritten from retained sequence ranges, never from a fresh parser.
use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};

use smallvec::SmallVec;

use crate::http_dfa::{FlowVerdict, HttpStreamDfa, UaSpan};

const HISTORY_PACKETS: usize = 128;
const HISTORY_BYTES: usize = 65_536;
const MAX_OOB_BODY_RANGES: usize = 8;

struct RewriteRecord {
    seq: u32,
    len: usize,
    spans: SmallVec<[UaSpan; 8]>,
}

pub struct TcpStream {
    dfa: HttpStreamDfa,
    history: VecDeque<RewriteRecord>,
    history_bytes: usize,
    syn_seq: Option<u32>,
    verdict: FlowVerdict,
    /// Out-of-order TCP ranges already accepted strictly inside a `Content-Length` body.
    oob_body_ranges: SmallVec<[(u32, u32); MAX_OOB_BODY_RANGES]>,
}

impl Deref for TcpStream {
    type Target = HttpStreamDfa;
    fn deref(&self) -> &Self::Target {
        &self.dfa
    }
}

impl DerefMut for TcpStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.dfa
    }
}

impl TcpStream {
    pub fn new() -> Self {
        Self {
            dfa: HttpStreamDfa::new(),
            history: VecDeque::new(),
            history_bytes: 0,
            syn_seq: None,
            verdict: FlowVerdict::NeedMore,
            oob_body_ranges: SmallVec::new(),
        }
    }

    fn record_oob_body_range(&mut self, start: u32, end: u32) -> bool {
        for r in &mut self.oob_body_ranges {
            let s_le_re = (start.wrapping_sub(r.1) as i32) <= 0;
            let e_ge_rs = (end.wrapping_sub(r.0) as i32) >= 0;
            if s_le_re && e_ge_rs {
                if (start.wrapping_sub(r.0) as i32) < 0 {
                    r.0 = start;
                }
                if (end.wrapping_sub(r.1) as i32) > 0 {
                    r.1 = end;
                }
                return true;
            }
        }
        if self.oob_body_ranges.len() >= MAX_OOB_BODY_RANGES {
            return false;
        }
        self.oob_body_ranges.push((start, end));
        true
    }

    fn drain_contiguous_oob_body(&mut self) {
        while let Some(expected) = self.dfa.next_seq {
            let mut progressed = false;
            let mut idx = 0;
            while idx < self.oob_body_ranges.len() {
                let (s, e) = self.oob_body_ranges[idx];
                if (s.wrapping_sub(expected) as i32) <= 0 {
                    self.oob_body_ranges.swap_remove(idx);
                    let advance = e.wrapping_sub(expected) as i32;
                    if advance > 0 {
                        let adv = advance as u32;
                        self.dfa.advance_fixed_body(adv as u64);
                        self.dfa.next_seq = Some(expected.wrapping_add(adv));
                        progressed = true;
                        break;
                    }
                } else {
                    idx += 1;
                }
            }
            if !progressed {
                break;
            }
        }
    }

    pub fn observe_syn(&mut self, seq: u32) {
        if self.syn_seq != Some(seq) {
            *self = Self::new();
            self.syn_seq = Some(seq);
            self.dfa.next_seq = Some(seq.wrapping_add(1));
        }
    }

    /// `None` means the packet must be dropped; no parser state was advanced.
    /// Retransmits older than our bounded history fail closed rather than leak.
    pub fn feed_segment(
        &mut self,
        seq: u32,
        payload: &[u8],
        spans: &mut SmallVec<[UaSpan; 8]>,
    ) -> Option<FlowVerdict> {
        spans.clear();
        let expected = self.dfa.next_seq.unwrap_or(seq);
        let diff = seq.wrapping_sub(expected) as i32;
        if diff > 0 {
            // Allow out-of-order segments strictly inside a known fixed-length HTTP body
            // (zero chance of containing headers) so Wi-Fi reordering does not stall POST uploads.
            if self
                .dfa
                .is_within_fixed_body(diff as u64, payload.len() as u64)
                && self.record_oob_body_range(seq, seq.wrapping_add(payload.len() as u32))
            {
                return Some(self.verdict);
            }
            return None;
        }
        let overlap = if diff < 0 {
            diff.unsigned_abs() as usize
        } else {
            0
        };
        let old_len = overlap.min(payload.len());
        if old_len > 0 {
            let first = self.history.front()?;
            if (seq.wrapping_sub(first.seq) as i32) < 0 {
                return None;
            }
            for record in &self.history {
                for span in &record.spans {
                    let relative = record
                        .seq
                        .wrapping_add(span.offset as u32)
                        .wrapping_sub(seq) as i32 as i64;
                    let start = relative.max(0) as usize;
                    let end = (relative + span.len as i64).min(old_len as i64).max(0) as usize;
                    if end > start {
                        spans.push(UaSpan {
                            offset: start,
                            len: end - start,
                            repl_offset: span.repl_offset + (start as i64 - relative) as usize,
                        });
                    }
                }
            }
        }
        if overlap >= payload.len() {
            return Some(self.verdict);
        }
        if self.verdict == FlowVerdict::HttpCloseOffload {
            spans.clear();
            return None;
        }
        let new_seq = seq.wrapping_add(old_len as u32);
        let mut fresh = SmallVec::<[UaSpan; 8]>::new();
        self.verdict = self.dfa.feed(&payload[old_len..], &mut fresh);
        let len = payload.len() - old_len;
        self.history.push_back(RewriteRecord {
            seq: new_seq,
            len,
            spans: fresh.clone(),
        });
        self.history_bytes += len;
        while self.history.len() > HISTORY_PACKETS || self.history_bytes > HISTORY_BYTES {
            let old = self.history.pop_front().unwrap();
            self.history_bytes -= old.len;
        }
        for mut span in fresh {
            span.offset += old_len;
            spans.push(span);
        }
        self.dfa.next_seq = Some(seq.wrapping_add(payload.len() as u32));
        if !self.oob_body_ranges.is_empty() {
            self.drain_contiguous_oob_body();
        }
        Some(self.verdict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_dfa::fill_ua_replacement;

    fn rewrite(stream: &mut TcpStream, seq: u32, input: &[u8]) -> Option<Vec<u8>> {
        let mut spans = SmallVec::new();
        stream.feed_segment(seq, input, &mut spans)?;
        let mut output = input.to_vec();
        for span in spans {
            fill_ua_replacement(
                &mut output[span.offset..span.offset + span.len],
                b"CustomAgent",
                span.repl_offset,
            );
        }
        Some(output)
    }

    #[test]
    fn split_name_and_value_retransmit_with_original_template_offsets() {
        let mut stream = TcpStream::new();
        let first = b"GET / HTTP/1.1\r\nUser-Ag";
        let second = b"ent: Secret";
        let third = b"UA/1.0\r\n\r\n";
        rewrite(&mut stream, 100, first).unwrap();
        let seq2 = 100 + first.len() as u32;
        let seq3 = seq2 + second.len() as u32;
        let o2 = rewrite(&mut stream, seq2, second).unwrap();
        let o3 = rewrite(&mut stream, seq3, third).unwrap();
        assert_eq!(o2, b"ent: Custom");
        assert_eq!(o3, b"Agent \r\n\r\n");
        assert_eq!(rewrite(&mut stream, seq2, second).unwrap(), o2);
        assert_eq!(rewrite(&mut stream, seq3, third).unwrap(), o3);
        let joined = [second.as_slice(), third.as_slice()].concat();
        assert_eq!(
            rewrite(&mut stream, seq2, &joined).unwrap(),
            [o2, o3].concat()
        );
    }

    #[test]
    fn gap_is_dropped_without_advancing_and_retry_succeeds() {
        let mut stream = TcpStream::new();
        stream.observe_syn(99);
        let first = b"GET / HTTP/1.1\r\nUser-Ag";
        let second = b"ent: ";
        let third = b"SecretUA/1.0\r\n\r\n";
        let seq2 = 100 + first.len() as u32;
        let seq3 = seq2 + second.len() as u32;
        assert!(rewrite(&mut stream, seq3, third).is_none());
        rewrite(&mut stream, 100, first).unwrap();
        assert!(rewrite(&mut stream, seq3, third).is_none());
        assert_eq!(stream.next_seq, Some(seq2));
        rewrite(&mut stream, seq2, second).unwrap();
        assert_eq!(
            rewrite(&mut stream, seq3, third).unwrap(),
            b"CustomAgent \r\n\r\n"
        );
    }

    #[test]
    fn partial_overlap_only_feeds_new_suffix_and_sequence_wraps() {
        let mut stream = TcpStream::new();
        let request = b"GET / HTTP/1.1\r\nUser-Agent: SecretUA/1.0\r\n\r\n";
        let seq = u32::MAX - 20;
        rewrite(&mut stream, seq, &request[..34]).unwrap();
        let output = rewrite(&mut stream, seq.wrapping_add(30), &request[30..]).unwrap();
        assert_eq!(output, b"stomAgent \r\n\r\n");
        assert_eq!(
            stream.next_seq,
            Some(seq.wrapping_add(request.len() as u32))
        );
    }

    #[test]
    fn close_retransmits_still_rewrite_and_fin_does_not_need_to_evict_history() {
        let mut stream = TcpStream::new();
        let request = b"GET / HTTP/1.1\r\nUser-Agent: SecretUA/1.0\r\nConnection: close\r\n\r\n";
        let first = rewrite(&mut stream, 100, request).unwrap();
        assert_eq!(stream.verdict, FlowVerdict::HttpCloseOffload);
        assert_eq!(rewrite(&mut stream, 100, request).unwrap(), first);
        assert!(rewrite(&mut stream, 100 + request.len() as u32, b"extra").is_none());
    }

    #[test]
    fn old_history_and_late_segments_fail_closed() {
        let mut stream = TcpStream::new();
        let req = b"GET / HTTP/1.1\r\nUser-Agent: Secret\r\n\r\n";
        for i in 0..HISTORY_PACKETS + 1 {
            rewrite(&mut stream, 100 + (i * req.len()) as u32, req).unwrap();
        }
        assert!(rewrite(&mut stream, 100, req).is_none());
        assert_eq!(stream.history.len(), HISTORY_PACKETS);
    }

    #[test]
    fn out_of_order_fixed_body_passes_and_rewrites_next_keepalive_request() {
        let mut stream = TcpStream::new();
        stream.observe_syn(99);
        let hdr = b"POST /up HTTP/1.1\r\nContent-Length: 10\r\nUser-Agent: Secret1\r\n\r\n";
        let body1 = b"01234";
        let body2 = b"56789";
        let next = b"GET /next HTTP/1.1\r\nUser-Agent: Secret2\r\n\r\n";

        let seq_body1 = 100 + hdr.len() as u32;
        let seq_body2 = seq_body1 + body1.len() as u32;
        let seq_next = seq_body2 + body2.len() as u32;

        let out_hdr = rewrite(&mut stream, 100, hdr).unwrap();
        assert!(!out_hdr.windows(7).any(|w| w == b"Secret1"));
        // Out-of-order body2 arrives before body1: passes cleanly without stalling.
        assert_eq!(rewrite(&mut stream, seq_body2, body2).unwrap(), body2);
        // Out-of-order next request headers still fail closed until body completes!
        assert!(rewrite(&mut stream, seq_next, next).is_none());
        // Missing body1 arrives -> coalesces body2 and reaches next_seq == seq_next.
        assert_eq!(rewrite(&mut stream, seq_body1, body1).unwrap(), body1);
        assert_eq!(stream.next_seq, Some(seq_next));
        // Next request is parsed and rewritten cleanly.
        let out_next = rewrite(&mut stream, seq_next, next).unwrap();
        assert!(!out_next.windows(7).any(|w| w == b"Secret2"));
    }
}
