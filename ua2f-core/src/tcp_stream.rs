//! Sequence-aware owner of the HTTP DFA. Gaps are dropped, not parsed out of
//! order: TCP will retry them after the missing bytes have arrived. Old bytes
//! are rewritten from retained sequence ranges, never from a fresh parser.
use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};

use smallvec::SmallVec;

use crate::http_dfa::{FlowVerdict, HttpStreamDfa, UaSpan};

const HISTORY_PACKETS: usize = 128;
const HISTORY_BYTES: usize = 65_536;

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
}
