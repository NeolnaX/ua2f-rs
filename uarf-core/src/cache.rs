use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::tcp_stream::TcpStream;

const SESSION_SHARDS: usize = 16;
// Conntrack DESTROY events reclaim closed flows in O(1); keep the fallback idle TTL
// at 60 minutes so long-lived game launcher / anti-cheat / chat Keep-Alive sockets
// (e.g. Valorant / Riot Client / WeGame) are never evicted mid-match.
const SESSION_IDLE_TTL: Duration = Duration::from_secs(3600);

pub struct SessionEntry {
    pub dfa: TcpStream,
    pub last_seen: Instant,
}

/// Sharded concurrent HTTP stream session table keyed by Netfilter conntrack `conn_id` (`CTA_ID`).
///
/// Allows:
/// - Serialized sequence-aware processing across NFQUEUE workers; gaps are dropped for TCP retry.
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
        F: FnOnce(&mut TcpStream) -> R,
    {
        let mut map = self.shards[Self::shard_idx(conn_id)].lock().unwrap();
        let entry = map.entry(conn_id).or_insert_with(|| SessionEntry {
            dfa: TcpStream::new(),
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
