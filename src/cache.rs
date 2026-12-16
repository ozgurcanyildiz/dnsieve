//! TTL-aware answer cache.
//!
//! Answers are stored as the raw bytes the upstream sent. On a hit the bytes
//! are copied, the TTLs are lowered by the time spent in the cache, and the
//! client's ID and question (with its original letter case) are written back.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lru::LruCache;
use parking_lot::Mutex;

use crate::wire;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub name: Box<str>,
    pub qtype: u16,
    pub qclass: u16,
    /// DNSSEC-aware clients get different answers (RRSIGs), so they are
    /// cached separately.
    pub dnssec_ok: bool,
}

struct Entry {
    bytes: Arc<[u8]>,
    stored: Instant,
    ttl: u32,
    /// When a background refresh of this (stale) entry last started.
    refresh_started: Option<Instant>,
}

/// TTL put on answers served stale (RFC 8767 section 4 recommends 30 s).
pub const STALE_ANSWER_TTL: u32 = 30;
/// A stale entry gets a new refresh attempt after this long.
const REFRESH_RETRY: Duration = Duration::from_secs(5);
const SHARDS: usize = 16;

/// A cache hit, ready to send.
pub struct Hit {
    pub bytes: Vec<u8>,
    /// The answer was stale: the caller should refresh it in the background.
    pub refresh: bool,
    pub stale: bool,
}

pub struct Cache {
    /// The LRU is split into shards by key hash, so threads answering
    /// different names rarely wait for the same lock. Empty = cache off.
    shards: Vec<Mutex<LruCache<Key, Entry>>>,
    min_ttl: u32,
    max_ttl: u32,
    servfail_ttl: u32,
    no_soa_ttl: u32,
    stale_secs: u32,
}

impl Cache {
    pub fn new(size: usize, min_ttl: u32, max_ttl: u32) -> Self {
        Self {
            shards: {
                let count = if size >= 1024 { SHARDS } else { 1 };
                match NonZeroUsize::new(size.div_ceil(count)) {
                    Some(per) => (0..count).map(|_| Mutex::new(LruCache::new(per))).collect(),
                    None => Vec::new(),
                }
            },
            min_ttl,
            max_ttl,
            servfail_ttl: 0,
            no_soa_ttl: 0,
            stale_secs: 0,
        }
    }

    /// Serve expired answers for up to `secs` seconds after they expire,
    /// while one background query refreshes them (RFC 8767 "serve-stale",
    /// like dnsmasq's use-stale-cache and Unbound's serve-expired).
    pub fn with_serve_stale(mut self, secs: u32) -> Self {
        self.stale_secs = secs;
        self
    }

    fn shard(&self, key: &Key) -> Option<&Mutex<LruCache<Key, Entry>>> {
        use std::hash::BuildHasher;
        if self.shards.is_empty() {
            return None;
        }
        let h = rustc_hash::FxBuildHasher.hash_one(key);
        self.shards.get((h % self.shards.len() as u64) as usize)
    }

    /// Seconds to keep an upstream SERVFAIL, and a negative answer that has
    /// no SOA record to take the time from (RFC 2308 section 7 allows up to
    /// five minutes for both). 0 means such answers are not cached.
    pub fn with_negative_ttls(mut self, servfail_ttl: u32, no_soa_ttl: u32) -> Self {
        self.servfail_ttl = servfail_ttl.min(300);
        self.no_soa_ttl = no_soa_ttl.min(300);
        self
    }

    /// Returns a ready-to-send answer for `query` if one is cached and is
    /// either fresh or inside the serve-stale window.
    pub fn get(&self, key: &Key, raw_query: &[u8], qend: usize, now: Instant) -> Option<Hit> {
        let inner = self.shard(key)?;
        let (bytes, elapsed, stale, refresh) = {
            let mut map = inner.lock();
            let entry = map.get_mut(key)?;
            let elapsed = now.saturating_duration_since(entry.stored).as_secs();
            let ttl = u64::from(entry.ttl);
            let stale = elapsed >= ttl;
            if stale
                && (elapsed >= ttl + u64::from(self.stale_secs)
                    || wire::rcode(&entry.bytes) == Some(wire::RCODE_SERVFAIL))
            {
                map.pop(key);
                return None;
            }
            let refresh = stale
                && entry
                    .refresh_started
                    .is_none_or(|t| now.saturating_duration_since(t) >= REFRESH_RETRY);
            if refresh {
                entry.refresh_started = Some(now);
            }
            (entry.bytes.clone(), elapsed as u32, stale, refresh)
        };
        // The expensive part happens outside the lock.
        let mut out = bytes.to_vec();
        if stale {
            wire::set_ttls(&mut out, STALE_ANSWER_TTL).ok()?;
        } else {
            wire::age_ttls(&mut out, elapsed).ok()?;
        }
        if out.len() < qend {
            return None;
        }
        // Copy back only the ID and the question; keep the response flags.
        out[..2].copy_from_slice(&raw_query[..2]);
        out[wire::HEADER_LEN..qend].copy_from_slice(&raw_query[wire::HEADER_LEN..qend]);
        out[2] = (out[2] & !0x01) | (raw_query[2] & 0x01); // RD
        Some(Hit {
            bytes: out,
            refresh,
            stale,
        })
    }

    /// Stores an upstream answer if it may be cached.
    pub fn put(&self, key: Key, response: &[u8], now: Instant) {
        let Some(inner) = self.shard(&key) else {
            return;
        };
        let ttl = match wire::cache_ttl(response) {
            Some(ttl) => ttl.clamp(self.min_ttl, self.max_ttl),
            None if wire::is_truncated(response) => return,
            None => match wire::rcode(response) {
                Some(wire::RCODE_SERVFAIL) => self.servfail_ttl,
                Some(wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN) => self.no_soa_ttl,
                _ => return,
            },
        };
        if ttl == 0 {
            return;
        }
        inner.lock().put(
            key,
            Entry {
                bytes: response.into(),
                stored: now,
                ttl,
                refresh_started: None,
            },
        );
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|m| m.lock().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        for m in &self.shards {
            m.lock().clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn answer(id: u16, name: &str, ttl: u32) -> Vec<u8> {
        let mut r = wire::build_query(id, name, wire::TYPE_A, false);
        r[2] |= 0x80;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
        r
    }

    fn key(name: &str) -> Key {
        Key {
            name: name.into(),
            qtype: 1,
            qclass: 1,
            dnssec_ok: false,
        }
    }

    #[test]
    fn hit_rewrites_id_case_and_ttl() {
        let cache = Cache::new(10, 0, 86_400);
        let t0 = Instant::now();
        cache.put(key("example.com"), &answer(1, "example.com", 100), t0);
        let q = wire::build_query(77, "EXAMPLE.com", wire::TYPE_A, false);
        let qend = wire::parse_query(&q).unwrap().question_end;
        let hit = cache
            .get(&key("example.com"), &q, qend, t0 + Duration::from_secs(30))
            .unwrap()
            .bytes;
        assert_eq!(wire::id(&hit), Some(77));
        assert_eq!(&hit[12..qend], &q[12..qend]);
        assert!(wire::is_response(&hit));
        assert_eq!(wire::records(&hit).unwrap()[0].ttl, 70);
    }

    #[test]
    fn entries_expire() {
        let cache = Cache::new(10, 0, 86_400);
        let t0 = Instant::now();
        cache.put(key("a.com"), &answer(1, "a.com", 5), t0);
        let q = wire::build_query(1, "a.com", wire::TYPE_A, false);
        assert!(
            cache
                .get(&key("a.com"), &q, q.len(), t0 + Duration::from_secs(5))
                .is_none()
        );
        assert!(cache.is_empty());
    }

    #[test]
    fn ttl_is_clamped_and_zero_is_not_cached() {
        let cache = Cache::new(10, 0, 50);
        let t0 = Instant::now();
        cache.put(key("a.com"), &answer(1, "a.com", 1000), t0);
        let q = wire::build_query(1, "a.com", wire::TYPE_A, false);
        assert!(
            cache
                .get(&key("a.com"), &q, q.len(), t0 + Duration::from_secs(51))
                .is_none()
        );
        cache.put(key("b.com"), &answer(1, "b.com", 0), t0);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn servfail_and_soa_less_negatives_are_kept_briefly() {
        let cache = Cache::new(10, 0, 100).with_negative_ttls(5, 30);
        let t0 = Instant::now();
        let mut fail = wire::build_query(1, "broken.test", wire::TYPE_A, false);
        fail[2] |= 0x80;
        fail[3] = 0x80 | wire::RCODE_SERVFAIL;
        cache.put(key("broken.test"), &fail, t0);
        let mut nodata = wire::build_query(1, "nodata.test", wire::TYPE_A, false);
        nodata[2] |= 0x80;
        nodata[3] = 0x80;
        cache.put(key("nodata.test"), &nodata, t0);
        let q = wire::build_query(9, "broken.test", wire::TYPE_A, false);
        let at = |s| t0 + Duration::from_secs(s);
        assert!(cache.get(&key("broken.test"), &q, q.len(), at(4)).is_some());
        assert!(cache.get(&key("broken.test"), &q, q.len(), at(5)).is_none());
        let q = wire::build_query(9, "nodata.test", wire::TYPE_A, false);
        assert!(
            cache
                .get(&key("nodata.test"), &q, q.len(), at(29))
                .is_some()
        );
    }

    #[test]
    fn stale_answers_are_served_once_refreshed() {
        let cache = Cache::new(10, 0, 100).with_serve_stale(60);
        let t0 = Instant::now();
        cache.put(key("a.com"), &answer(1, "a.com", 10), t0);
        let q = wire::build_query(3, "a.com", wire::TYPE_A, false);
        let at = |s| t0 + Duration::from_secs(s);
        let fresh = cache.get(&key("a.com"), &q, q.len(), at(5)).unwrap();
        assert!(!fresh.stale && !fresh.refresh);
        // Expired: served with TTL 30, and only the first hit asks for a refresh.
        let s1 = cache.get(&key("a.com"), &q, q.len(), at(20)).unwrap();
        assert!(s1.stale && s1.refresh);
        assert_eq!(wire::records(&s1.bytes).unwrap()[0].ttl, STALE_ANSWER_TTL);
        let s2 = cache.get(&key("a.com"), &q, q.len(), at(21)).unwrap();
        assert!(s2.stale && !s2.refresh);
        // A failed refresh is retried after a while.
        assert!(
            cache
                .get(&key("a.com"), &q, q.len(), at(26))
                .unwrap()
                .refresh
        );
        // Past the stale window it is gone.
        assert!(cache.get(&key("a.com"), &q, q.len(), at(70)).is_none());
    }

    #[test]
    fn disabled_cache_stores_nothing() {
        let cache = Cache::new(0, 0, 50);
        cache.put(key("a.com"), &answer(1, "a.com", 100), Instant::now());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn sharded_cache_finds_every_entry() {
        let cache = Cache::new(4096, 0, 100);
        let t0 = Instant::now();
        let names: Vec<String> = (0..500).map(|i| format!("n{i}.test")).collect();
        for n in &names {
            cache.put(key(n), &answer(1, n, 100), t0);
        }
        assert_eq!(cache.len(), 500);
        for n in &names {
            let q = wire::build_query(2, n, wire::TYPE_A, false);
            assert!(cache.get(&key(n), &q, q.len(), t0).is_some(), "{n}");
        }
        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn lru_bound_holds() {
        let cache = Cache::new(2, 0, 100);
        let t0 = Instant::now();
        for n in ["a.com", "b.com", "c.com"] {
            cache.put(key(n), &answer(1, n, 100), t0);
        }
        assert_eq!(cache.len(), 2);
    }
}
