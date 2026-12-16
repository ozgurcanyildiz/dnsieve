//! Counters, per-client statistics, the recent-query log and latency
//! histograms, all kept in memory.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hdrhistogram::Histogram;
use parking_lot::Mutex;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// Answered by an upstream.
    Forwarded,
    /// Answered from the cache.
    Cached,
    /// Matched the block list.
    Blocked,
    /// Every upstream failed; the client got SERVFAIL.
    Failed,
    /// The query could not be parsed or is not supported.
    Invalid,
}

impl Outcome {
    pub const ALL: [Outcome; 5] = [
        Outcome::Forwarded,
        Outcome::Cached,
        Outcome::Blocked,
        Outcome::Failed,
        Outcome::Invalid,
    ];

    fn index(self) -> usize {
        self as usize
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Forwarded => "forwarded",
            Outcome::Cached => "cached",
            Outcome::Blocked => "blocked",
            Outcome::Failed => "failed",
            Outcome::Invalid => "invalid",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Udp,
    Tcp,
    Doh,
}

/// Everything known about one answered query.
pub struct Event<'a> {
    pub client: IpAddr,
    pub name: &'a str,
    pub qtype: u16,
    pub outcome: Outcome,
    pub transport: Transport,
    /// Time from receiving the query to having the answer ready.
    pub elapsed: Duration,
    pub upstream: Option<usize>,
    pub upstream_elapsed: Option<Duration>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub time: u64,
    pub client: IpAddr,
    pub client_name: Option<String>,
    pub name: String,
    pub qtype: String,
    pub outcome: Outcome,
    pub transport: Transport,
    pub micros: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ClientStats {
    pub queries: u64,
    pub blocked: u64,
    pub cached: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Bucket {
    /// Unix minute (seconds / 60).
    pub minute: u64,
    pub total: u64,
    pub blocked: u64,
    pub cached: u64,
}

struct UpstreamStats {
    name: String,
    answers: u64,
    errors: u64,
    latency_us: Histogram<u64>,
}

struct Inner {
    by_outcome: [u64; 5],
    by_transport: [u64; 3],
    clients: HashMap<IpAddr, ClientStats>,
    domains: HashMap<Box<str>, u64>,
    blocked_domains: HashMap<Box<str>, u64>,
    log: VecDeque<LogEntry>,
    timeline: VecDeque<Bucket>,
    upstreams: Vec<UpstreamStats>,
    /// Server-side time for every answered query, in microseconds.
    served_us: Histogram<u64>,
}

pub struct Stats {
    started: SystemTime,
    names: HashMap<IpAddr, String>,
    log_size: usize,
    max_domains: usize,
    inner: Mutex<Inner>,
}

const TIMELINE_MINUTES: usize = 60;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn histogram() -> Histogram<u64> {
    // 1 µs .. 60 s, 3 significant digits.
    Histogram::new_with_bounds(1, 60_000_000, 3).expect("valid bounds")
}

fn bump(map: &mut HashMap<Box<str>, u64>, name: &str, cap: usize) {
    if let Some(n) = map.get_mut(name) {
        *n += 1;
    } else if map.len() < cap {
        map.insert(name.into(), 1);
    }
}

/// A name and how often it was seen.
pub type Counted = (String, u64);

fn top(map: &HashMap<Box<str>, u64>, n: usize) -> Vec<Counted> {
    let mut v: Vec<_> = map.iter().map(|(k, v)| (k.to_string(), *v)).collect();
    v.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// Mnemonic for the common record types.
pub fn qtype_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        n => format!("TYPE{n}"),
    }
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub uptime_secs: u64,
    pub total: u64,
    pub forwarded: u64,
    pub cached: u64,
    pub blocked: u64,
    pub failed: u64,
    pub invalid: u64,
    pub udp: u64,
    pub tcp: u64,
    pub doh: u64,
    pub clients: usize,
    pub blocked_percent: f64,
    pub cache_hit_percent: f64,
    pub served_p50_us: u64,
    pub served_p99_us: u64,
    pub upstreams: Vec<UpstreamSummary>,
}

#[derive(Debug, Serialize)]
pub struct UpstreamSummary {
    pub name: String,
    pub answers: u64,
    pub errors: u64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct ClientRow {
    pub ip: IpAddr,
    pub name: Option<String>,
    #[serde(flatten)]
    pub stats: ClientStats,
}

impl Stats {
    pub fn new(
        upstream_names: Vec<String>,
        names: HashMap<IpAddr, String>,
        log_size: usize,
        max_domains: usize,
    ) -> Self {
        Self {
            started: SystemTime::now(),
            names,
            log_size,
            max_domains,
            inner: Mutex::new(Inner {
                by_outcome: [0; 5],
                by_transport: [0; 3],
                clients: HashMap::new(),
                domains: HashMap::new(),
                blocked_domains: HashMap::new(),
                log: VecDeque::with_capacity(log_size),
                timeline: VecDeque::with_capacity(TIMELINE_MINUTES + 1),
                upstreams: upstream_names
                    .into_iter()
                    .map(|name| UpstreamStats {
                        name,
                        answers: 0,
                        errors: 0,
                        latency_us: histogram(),
                    })
                    .collect(),
                served_us: histogram(),
            }),
        }
    }

    pub fn upstream_error(&self, index: usize) {
        if let Some(u) = self.inner.lock().upstreams.get_mut(index) {
            u.errors += 1;
        }
    }

    pub fn record(&self, ev: Event<'_>) {
        let now = unix_now();
        let micros = u64::try_from(ev.elapsed.as_micros()).unwrap_or(u64::MAX);
        let log_entry = (self.log_size > 0).then(|| LogEntry {
            time: now,
            client: ev.client,
            client_name: self.names.get(&ev.client).cloned(),
            name: ev.name.to_string(),
            qtype: qtype_name(ev.qtype),
            outcome: ev.outcome,
            transport: ev.transport,
            micros,
        });

        let mut s = self.inner.lock();
        s.by_outcome[ev.outcome.index()] += 1;
        s.by_transport[ev.transport as usize] += 1;
        let _ = s.served_us.record(micros.max(1));

        let c = s.clients.entry(ev.client).or_default();
        c.queries += 1;
        c.last_seen = now;
        match ev.outcome {
            Outcome::Blocked => c.blocked += 1,
            Outcome::Cached => c.cached += 1,
            _ => {}
        }

        if ev.outcome != Outcome::Invalid {
            let cap = self.max_domains;
            if ev.outcome == Outcome::Blocked {
                bump(&mut s.blocked_domains, ev.name, cap);
            } else {
                bump(&mut s.domains, ev.name, cap);
            }
        }

        let minute = now / 60;
        if s.timeline.back().is_none_or(|b| b.minute != minute) {
            s.timeline.push_back(Bucket {
                minute,
                ..Bucket::default()
            });
            while s.timeline.len() > TIMELINE_MINUTES {
                s.timeline.pop_front();
            }
        }
        if let Some(b) = s.timeline.back_mut() {
            b.total += 1;
            match ev.outcome {
                Outcome::Blocked => b.blocked += 1,
                Outcome::Cached => b.cached += 1,
                _ => {}
            }
        }

        if let (Some(i), Some(t)) = (ev.upstream, ev.upstream_elapsed)
            && let Some(u) = s.upstreams.get_mut(i)
        {
            u.answers += 1;
            let us = u64::try_from(t.as_micros()).unwrap_or(u64::MAX);
            let _ = u.latency_us.record(us.max(1));
        }

        if let Some(entry) = log_entry {
            if s.log.len() == self.log_size {
                s.log.pop_front();
            }
            s.log.push_back(entry);
        }
    }

    pub fn summary(&self) -> Summary {
        let s = self.inner.lock();
        let [forwarded, cached, blocked, failed, invalid] = s.by_outcome;
        let total: u64 = s.by_outcome.iter().sum();
        let pct = |n: u64, d: u64| {
            if d == 0 {
                0.0
            } else {
                n as f64 * 100.0 / d as f64
            }
        };
        Summary {
            uptime_secs: self.started.elapsed().map_or(0, |d| d.as_secs()),
            total,
            forwarded,
            cached,
            blocked,
            failed,
            invalid,
            udp: s.by_transport[0],
            tcp: s.by_transport[1],
            doh: s.by_transport[2],
            clients: s.clients.len(),
            blocked_percent: pct(blocked, total),
            cache_hit_percent: pct(cached, cached + forwarded),
            served_p50_us: s.served_us.value_at_quantile(0.5),
            served_p99_us: s.served_us.value_at_quantile(0.99),
            upstreams: s
                .upstreams
                .iter()
                .map(|u| {
                    let ms = |q| u.latency_us.value_at_quantile(q) as f64 / 1000.0;
                    UpstreamSummary {
                        name: u.name.clone(),
                        answers: u.answers,
                        errors: u.errors,
                        p50_ms: ms(0.5),
                        p95_ms: ms(0.95),
                        p99_ms: ms(0.99),
                    }
                })
                .collect(),
        }
    }

    pub fn clients(&self) -> Vec<ClientRow> {
        let s = self.inner.lock();
        let mut rows: Vec<_> = s
            .clients
            .iter()
            .map(|(ip, st)| ClientRow {
                ip: *ip,
                name: self.names.get(ip).cloned(),
                stats: st.clone(),
            })
            .collect();
        rows.sort_unstable_by_key(|r| std::cmp::Reverse(r.stats.queries));
        rows
    }

    pub fn top_domains(&self, n: usize) -> (Vec<Counted>, Vec<Counted>) {
        let s = self.inner.lock();
        (top(&s.domains, n), top(&s.blocked_domains, n))
    }

    /// Newest first, optionally only for one client.
    pub fn log(&self, n: usize, client: Option<IpAddr>) -> Vec<LogEntry> {
        let s = self.inner.lock();
        s.log
            .iter()
            .rev()
            .filter(|e| client.is_none_or(|c| e.client == c))
            .take(n)
            .cloned()
            .collect()
    }

    pub fn timeline(&self) -> Vec<Bucket> {
        self.inner.lock().timeline.iter().cloned().collect()
    }

    /// Prometheus text exposition format.
    pub fn prometheus(&self, cache_entries: usize, blocklist_entries: usize) -> String {
        let s = self.inner.lock();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP dnsieve_queries_total Queries answered, by outcome."
        );
        let _ = writeln!(out, "# TYPE dnsieve_queries_total counter");
        for o in Outcome::ALL {
            let _ = writeln!(
                out,
                "dnsieve_queries_total{{outcome=\"{}\"}} {}",
                o.as_str(),
                s.by_outcome[o.index()]
            );
        }
        let _ = writeln!(out, "# TYPE dnsieve_queries_by_transport_total counter");
        for (i, t) in ["udp", "tcp", "doh"].iter().enumerate() {
            let _ = writeln!(
                out,
                "dnsieve_queries_by_transport_total{{transport=\"{t}\"}} {}",
                s.by_transport[i]
            );
        }
        let _ = writeln!(
            out,
            "# TYPE dnsieve_clients gauge\ndnsieve_clients {}",
            s.clients.len()
        );
        let _ = writeln!(
            out,
            "# TYPE dnsieve_cache_entries gauge\ndnsieve_cache_entries {cache_entries}"
        );
        let _ = writeln!(
            out,
            "# TYPE dnsieve_blocklist_entries gauge\ndnsieve_blocklist_entries {blocklist_entries}"
        );
        let _ = writeln!(out, "# TYPE dnsieve_upstream_answers_total counter");
        let _ = writeln!(out, "# TYPE dnsieve_upstream_errors_total counter");
        let _ = writeln!(out, "# TYPE dnsieve_upstream_latency_seconds summary");
        for u in &s.upstreams {
            let n = u.name.replace('"', "");
            let _ = writeln!(
                out,
                "dnsieve_upstream_answers_total{{upstream=\"{n}\"}} {}",
                u.answers
            );
            let _ = writeln!(
                out,
                "dnsieve_upstream_errors_total{{upstream=\"{n}\"}} {}",
                u.errors
            );
            for q in [0.5, 0.95, 0.99] {
                let _ = writeln!(
                    out,
                    "dnsieve_upstream_latency_seconds{{upstream=\"{n}\",quantile=\"{q}\"}} {}",
                    u.latency_us.value_at_quantile(q) as f64 / 1e6
                );
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(client: &str, name: &'static str, outcome: Outcome) -> Event<'static> {
        Event {
            client: client.parse().unwrap(),
            name,
            qtype: 1,
            outcome,
            transport: Transport::Udp,
            elapsed: Duration::from_micros(250),
            upstream: (outcome == Outcome::Forwarded).then_some(0),
            upstream_elapsed: (outcome == Outcome::Forwarded).then_some(Duration::from_millis(12)),
        }
    }

    #[test]
    fn counts_per_client_and_domain() {
        let names = HashMap::from([("10.0.0.2".parse().unwrap(), "phone".to_string())]);
        let s = Stats::new(vec!["udp://9.9.9.9".into()], names, 3, 100);
        s.record(ev("10.0.0.2", "ads.example", Outcome::Blocked));
        s.record(ev("10.0.0.2", "example.com", Outcome::Forwarded));
        s.record(ev("10.0.0.3", "example.com", Outcome::Cached));
        s.record(ev("10.0.0.3", "example.com", Outcome::Cached));
        s.upstream_error(0);

        let sum = s.summary();
        assert_eq!(
            (sum.total, sum.blocked, sum.cached, sum.forwarded),
            (4, 1, 2, 1)
        );
        assert_eq!(sum.clients, 2);
        assert!((sum.blocked_percent - 25.0).abs() < 1e-9);
        assert!((sum.cache_hit_percent - 66.666).abs() < 0.01);
        assert_eq!(sum.upstreams[0].answers, 1);
        assert_eq!(sum.upstreams[0].errors, 1);
        assert!((sum.upstreams[0].p50_ms - 12.0).abs() < 0.1);

        let clients = s.clients();
        assert_eq!(clients.len(), 2);
        let phone = clients
            .iter()
            .find(|c| c.name.as_deref() == Some("phone"))
            .unwrap();
        assert_eq!((phone.stats.queries, phone.stats.blocked), (2, 1));

        let (top, blocked) = s.top_domains(5);
        assert_eq!(top[0], ("example.com".to_string(), 3));
        assert_eq!(blocked[0], ("ads.example".to_string(), 1));

        // The log keeps only the newest `log_size` entries, newest first.
        let log = s.log(10, None);
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].outcome, Outcome::Cached);
        assert_eq!(s.log(10, Some("10.0.0.2".parse().unwrap())).len(), 1);

        let tl = s.timeline();
        assert_eq!(tl.last().unwrap().total, 4);

        let prom = s.prometheus(7, 9);
        assert!(prom.contains("dnsieve_queries_total{outcome=\"blocked\"} 1"));
        assert!(prom.contains("dnsieve_cache_entries 7"));
    }

    #[test]
    fn domain_tracking_is_bounded() {
        let s = Stats::new(vec![], HashMap::new(), 0, 2);
        for n in ["a.com", "b.com", "c.com", "a.com"] {
            s.record(ev("10.0.0.1", n, Outcome::Forwarded));
        }
        let (top, _) = s.top_domains(10);
        assert_eq!(
            top,
            vec![("a.com".to_string(), 2), ("b.com".to_string(), 1)]
        );
        assert!(s.log(10, None).is_empty());
    }

    #[test]
    fn type_names() {
        assert_eq!(qtype_name(28), "AAAA");
        assert_eq!(qtype_name(999), "TYPE999");
    }
}
