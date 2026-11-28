use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use ua2f_common::FlowKey;

use crate::http_dfa::HttpStreamDfa;

const L1_CAPACITY: usize = 512;
const L1_TTL: Duration = Duration::from_secs(60);
const SESSION_SHARDS: usize = 16;
const SESSION_IDLE_TTL: Duration = Duration::from_secs(300);

/// L1 thread-local non-HTTP destination cache (`(dst_ip, dst_port)` -> 60s TTL).
/// Zero locking, bounded fixed-size table so RSS stays minimal.
pub struct NonHttpL1Cache {
    entries: Vec<(FlowKey, Instant)>,
}

impl NonHttpL1Cache {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(64),
        }
    }

    pub fn contains_fresh(&mut self, key: &FlowKey, now: Instant) -> bool {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == key) {
            let ts = self.entries[pos].1;
            if now.duration_since(ts) <= L1_TTL {
                // Move to back (simple LRU).
                let item = self.entries.remove(pos);
                self.entries.push((item.0, now));
                return true;
            } else {
                self.entries.remove(pos);
            }
        }
        false
    }

    pub fn insert(&mut self, key: FlowKey, now: Instant) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &key) {
            self.entries[pos].1 = now;
            return;
        }
        if self.entries.len() >= L1_CAPACITY {
            self.entries.remove(0);
        }
        self.entries.push((key, now));
    }

    pub fn remove(&mut self, key: &FlowKey) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == key) {
            self.entries.remove(pos);
        }
    }
}

pub struct SessionEntry {
    pub dfa: HttpStreamDfa,
    pub last_seen: Instant,
}

/// Sharded concurrent HTTP stream session table keyed by Netfilter conntrack `conn_id` (`CTA_ID`).
///
/// Allows:
/// - Safe cross-queue TCP segment reassembly if packets of a flow land on different NFQUEUE workers.
/// - Instant O(1) memory reclamation from the `NFNLGRP_CONNTRACK_DESTROY` listener thread.
/// - Periodic 300s idle TTL sweep as a fallback.
pub struct SessionTable {
    shards: Vec<Mutex<HashMap<u32, SessionEntry>>>,
}

impl SessionTable {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(SESSION_SHARDS);
        for _ in 0..SESSION_SHARDS {
            shards.push(Mutex::new(HashMap::new()));
        }
        Self { shards }
    }

    #[inline]
    fn shard_idx(conn_id: u32) -> usize {
        (conn_id as usize) & (SESSION_SHARDS - 1)
    }

    pub fn with_session<F, R>(&self, conn_id: u32, now: Instant, f: F) -> R
    where
        F: FnOnce(&mut HttpStreamDfa) -> R,
    {
        let mut map = self.shards[Self::shard_idx(conn_id)].lock().unwrap();
        let entry = map.entry(conn_id).or_insert_with(|| SessionEntry {
            dfa: HttpStreamDfa::new(),
            last_seen: now,
        });
        entry.last_seen = now;
        f(&mut entry.dfa)
    }

    pub fn remove(&self, conn_id: u32) -> bool {
        let mut map = self.shards[Self::shard_idx(conn_id)].lock().unwrap();
        map.remove(&conn_id).is_some()
    }

    pub fn sweep_expired(&self, now: Instant) -> usize {
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut map = shard.lock().unwrap();
            let before = map.len();
            map.retain(|_, v| now.duration_since(v.last_seen) < SESSION_IDLE_TTL);
            removed += before - map.len();
        }
        removed
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().unwrap().len()).sum()
    }
}
