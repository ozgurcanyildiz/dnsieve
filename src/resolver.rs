//! The decision path for one query: parse, block, cache, forward.
//!
//! It is split in two so that the network loops can answer blocked and
//! cached queries inline, and only spawn a task for the ones that have to
//! wait for an upstream.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::sync::Notify;

use crate::blocklist::{Blocklist, Verdict};
use crate::cache::{Cache, Key};
use crate::stats::{Event, Outcome, Stats, Transport};
use crate::upstream::Upstreams;
use crate::wire::{self, BlockMode, Query, WireError};

pub struct Resolver {
    pub blocklist: ArcSwap<Blocklist>,
    pub cache: Cache,
    pub upstreams: Upstreams,
    pub stats: Stats,
    pub mode: BlockMode,
    pub blocked_ttl: u32,
    /// Wakes the list refresher (panel button, SIGHUP).
    pub reload: Notify,
}

/// What the fast path decided.
pub enum Local {
    /// The answer is ready (or the packet is dropped, for `None`).
    Done(Option<Vec<u8>>),
    /// An upstream has to be asked; call [`Resolver::forward`].
    Forward(Pending),
}

pub struct Pending {
    query: Query,
    key: Key,
    client: IpAddr,
    transport: Transport,
    start: Instant,
}

impl Resolver {
    /// Everything that can be answered without waiting: parse errors,
    /// blocked names and cache hits.
    pub fn resolve_local(
        self: &Arc<Self>,
        raw: &[u8],
        client: IpAddr,
        transport: Transport,
    ) -> Local {
        let start = Instant::now();
        let query = match wire::parse_query(raw) {
            Ok(q) => q,
            // Never answer a response: that is how reflection loops start.
            Err(WireError::NotAQuery) => return Local::Done(None),
            Err(e) => {
                let rcode = match e {
                    WireError::Opcode(_) => wire::RCODE_NOTIMP,
                    _ => wire::RCODE_FORMERR,
                };
                self.record(client, "", 0, Outcome::Invalid, transport, start, None);
                return Local::Done(wire::header_error(raw, rcode));
            }
        };

        if let Verdict::Blocked(_) = self.blocklist.load().check(&query.name) {
            let resp = wire::blocked_response(raw, &query, self.mode, self.blocked_ttl);
            self.record_query(&query, client, Outcome::Blocked, transport, start, None);
            return Local::Done(Some(fit(raw, &query, resp, transport)));
        }

        let key = Key {
            name: query.name.as_str().into(),
            qtype: query.qtype,
            qclass: query.qclass,
            dnssec_ok: query.dnssec_ok,
        };
        if let Some(hit) = self.cache.get(&key, raw, query.question_end, start) {
            if hit.refresh {
                self.refresh_in_background(raw, query.question_end, key);
            }
            self.record_query(&query, client, Outcome::Cached, transport, start, None);
            return Local::Done(Some(fit(raw, &query, hit.bytes, transport)));
        }
        Local::Forward(Pending {
            query,
            key,
            client,
            transport,
            start,
        })
    }

    /// Re-asks the upstreams for an answer that was just served stale. If
    /// that fails, the stale answer simply stays in use (RFC 8767).
    fn refresh_in_background(self: &Arc<Self>, raw: &[u8], qend: usize, key: Key) {
        let me = self.clone();
        let raw = raw.to_vec();
        tokio::spawn(async move {
            let result = me
                .upstreams
                .exchange(&raw, qend, |i| me.stats.upstream_error(i))
                .await;
            if let Ok(answer) = result
                && wire::rcode(&answer.bytes) != Some(wire::RCODE_SERVFAIL)
            {
                me.cache.put(key, &answer.bytes, Instant::now());
            }
        });
    }

    /// The slow path: ask the upstreams, cache the answer.
    pub async fn forward(&self, raw: &[u8], p: Pending) -> Option<Vec<u8>> {
        let result = self
            .upstreams
            .exchange(raw, p.query.question_end, |i| self.stats.upstream_error(i))
            .await;
        match result {
            Ok(answer) => {
                self.cache.put(p.key, &answer.bytes, Instant::now());
                self.record_query(
                    &p.query,
                    p.client,
                    Outcome::Forwarded,
                    p.transport,
                    p.start,
                    Some((answer.upstream, answer.elapsed)),
                );
                Some(fit(raw, &p.query, answer.bytes, p.transport))
            }
            Err(e) => {
                tracing::warn!("{} {}: {e:#}", p.client, p.query.name);
                self.record_query(
                    &p.query,
                    p.client,
                    Outcome::Failed,
                    p.transport,
                    p.start,
                    None,
                );
                Some(wire::error_response(raw, &p.query, wire::RCODE_SERVFAIL))
            }
        }
    }

    /// Both paths in one call, for transports that spawn per query anyway.
    pub async fn handle(
        self: &Arc<Self>,
        raw: &[u8],
        client: IpAddr,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        match self.resolve_local(raw, client, transport) {
            Local::Done(r) => r,
            Local::Forward(p) => self.forward(raw, p).await,
        }
    }

    fn record_query(
        &self,
        q: &Query,
        client: IpAddr,
        outcome: Outcome,
        transport: Transport,
        start: Instant,
        upstream: Option<(usize, Duration)>,
    ) {
        self.record(
            client, &q.name, q.qtype, outcome, transport, start, upstream,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        client: IpAddr,
        name: &str,
        qtype: u16,
        outcome: Outcome,
        transport: Transport,
        start: Instant,
        upstream: Option<(usize, Duration)>,
    ) {
        self.stats.record(Event {
            client,
            name,
            qtype,
            outcome,
            transport,
            elapsed: start.elapsed(),
            upstream: upstream.map(|u| u.0),
            upstream_elapsed: upstream.map(|u| u.1),
        });
    }

    /// Replaces the block list atomically; queries in flight keep the old one.
    pub fn set_blocklist(&self, bl: Blocklist) {
        self.blocklist.store(Arc::new(bl));
    }
}

/// UDP answers must fit the client's buffer; otherwise it gets TC=1 and
/// retries over TCP (RFC 1035, RFC 6891).
fn fit(raw: &[u8], q: &Query, resp: Vec<u8>, transport: Transport) -> Vec<u8> {
    if transport == Transport::Udp && resp.len() > q.udp_limit() {
        wire::truncated_response(raw, q, &resp)
    } else {
        resp
    }
}
