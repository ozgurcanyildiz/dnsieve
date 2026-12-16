//! Closed-loop UDP load generator for DNS servers.
//!
//! Each of `--concurrency` workers owns a UDP socket and keeps exactly one
//! query in flight: send, wait for the matching answer (or the timeout),
//! record the latency, send the next. Throughput is answered queries divided
//! by the measured duration; latencies go into an HDR histogram.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::Parser;
use dnsieve::wire;
use hdrhistogram::Histogram;
use serde::Serialize;
use tokio::net::UdpSocket;

#[derive(Parser)]
#[command(version, about = "Closed-loop UDP load generator for DNS servers")]
struct Args {
    /// Server to test, e.g. 127.0.0.1:53.
    #[arg(short, long, required_unless_present = "fake_upstream")]
    server: Option<SocketAddr>,
    /// Instead of testing, act as a fake upstream on this address: every A
    /// query gets 198.51.100.7 (TTL 3600), anything else an empty NOERROR.
    /// Lets servers be compared without the internet in the measurement.
    #[arg(long, value_name = "ADDR")]
    fake_upstream: Option<SocketAddr>,
    /// File with one name per line (optionally followed by a record type).
    #[arg(short, long, conflicts_with = "name")]
    names: Option<PathBuf>,
    /// A name to ask for (repeatable).
    #[arg(long)]
    name: Vec<String>,
    /// Queries in flight at once.
    #[arg(short, long, default_value_t = 64)]
    concurrency: usize,
    /// Seconds to measure.
    #[arg(short, long, default_value_t = 10.0)]
    duration: f64,
    /// Seconds to run before measuring (fills caches, opens sockets).
    #[arg(short, long, default_value_t = 2.0)]
    warmup: f64,
    /// Milliseconds after which a query counts as lost.
    #[arg(short, long, default_value_t = 1000)]
    timeout_ms: u64,
    /// Ask every name once only (cache-miss test); stops when the list runs out.
    #[arg(long)]
    once: bool,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
    /// Label stored in the JSON output.
    #[arg(long, default_value = "")]
    label: String,
}

#[derive(Serialize)]
struct Report {
    label: String,
    server: SocketAddr,
    concurrency: usize,
    seconds: f64,
    sent: u64,
    answered: u64,
    /// No answer within the timeout.
    lost: u64,
    /// The socket reported an error (e.g. ICMP port unreachable: server down).
    errors: u64,
    qps: f64,
    p50_us: u64,
    p90_us: u64,
    p99_us: u64,
    p999_us: u64,
    max_us: u64,
    rcodes: [u64; 16],
}

fn qtype(s: &str) -> u16 {
    match s.to_ascii_uppercase().as_str() {
        "AAAA" => wire::TYPE_AAAA,
        "MX" => 15,
        "TXT" => 16,
        "HTTPS" => 65,
        _ => wire::TYPE_A,
    }
}

struct Worker {
    sent: u64,
    answered: u64,
    lost: u64,
    errors: u64,
    rcodes: [u64; 16],
    hist: Histogram<u64>,
}

#[allow(clippy::too_many_arguments)]
async fn worker(
    server: SocketAddr,
    queries: Arc<Vec<(String, u16)>>,
    next: Arc<std::sync::atomic::AtomicUsize>,
    once: bool,
    timeout: Duration,
    measuring: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> anyhow::Result<Worker> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()?;
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(server).await?;
    let mut w = Worker {
        sent: 0,
        answered: 0,
        lost: 0,
        errors: 0,
        rcodes: [0; 16],
        hist: Histogram::new_with_bounds(1, 60_000_000, 3)?,
    };
    let mut buf = vec![0u8; 65_535];
    let mut id: u16 = rand::random();
    while !stop.load(Ordering::Relaxed) {
        let i = next.fetch_add(1, Ordering::Relaxed);
        if once && i >= queries.len() {
            break;
        }
        let (name, t) = &queries[i % queries.len()];
        id = id.wrapping_add(1);
        let q = wire::build_query(id, name, *t, true);
        let counted = measuring.load(Ordering::Relaxed) || once;
        let start = Instant::now();
        sock.send(&q).await?;
        let got = tokio::time::timeout(timeout, async {
            loop {
                let n = sock.recv(&mut buf).await?;
                if wire::id(&buf[..n]) == Some(id) {
                    return Ok::<_, std::io::Error>(n);
                }
            }
        })
        .await;
        if !counted {
            continue;
        }
        w.sent += 1;
        match got {
            Ok(Ok(n)) => {
                w.answered += 1;
                let us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                let _ = w.hist.record(us.max(1));
                if let Some(rc) = wire::rcode(&buf[..n]) {
                    w.rcodes[usize::from(rc)] += 1;
                }
            }
            Ok(Err(_)) => {
                w.errors += 1;
                // Do not spin on a dead server.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(_) => w.lost += 1,
        }
    }
    Ok(w)
}

async fn fake_upstream(addr: SocketAddr) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(addr).await?;
    eprintln!("fake upstream on {addr}");
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let Ok(q) = wire::parse_query(&buf[..n]) else {
            continue;
        };
        let mut r = buf[..q.question_end].to_vec();
        r[2] = 0x80 | (r[2] & 0x01);
        r[3] = 0x80;
        r[10] = 0;
        r[11] = 0;
        if q.qtype == wire::TYPE_A {
            r[7] = 1;
            r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
            r.extend_from_slice(&3600u32.to_be_bytes());
            r.extend_from_slice(&[0, 4, 198, 51, 100, 7]);
        }
        let _ = sock.send_to(&r, peer).await;
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if let Some(addr) = args.fake_upstream {
        return fake_upstream(addr).await;
    }
    let server = args.server.expect("clap requires --server");
    let mut queries: Vec<(String, u16)> = match &args.names {
        Some(path) => std::fs::read_to_string(path)?
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let name = it.next()?;
                Some((name.to_string(), qtype(it.next().unwrap_or("A"))))
            })
            .collect(),
        None => args
            .name
            .iter()
            .map(|n| (n.clone(), wire::TYPE_A))
            .collect(),
    };
    if queries.is_empty() {
        queries.push(("example.com".into(), wire::TYPE_A));
    }
    let queries = Arc::new(queries);
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let measuring = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let timeout = Duration::from_millis(args.timeout_ms);

    let handles: Vec<_> = (0..args.concurrency)
        .map(|_| {
            tokio::spawn(worker(
                server,
                queries.clone(),
                next.clone(),
                args.once,
                timeout,
                measuring.clone(),
                stop.clone(),
            ))
        })
        .collect();

    let started;
    if args.once {
        started = Instant::now();
    } else {
        tokio::time::sleep(Duration::from_secs_f64(args.warmup)).await;
        measuring.store(true, Ordering::Relaxed);
        started = Instant::now();
        tokio::time::sleep(Duration::from_secs_f64(args.duration)).await;
        measuring.store(false, Ordering::Relaxed);
        stop.store(true, Ordering::Relaxed);
    }
    let mut total = Worker {
        sent: 0,
        answered: 0,
        lost: 0,
        errors: 0,
        rcodes: [0; 16],
        hist: Histogram::new_with_bounds(1, 60_000_000, 3)?,
    };
    for h in handles {
        let w = h.await??;
        total.sent += w.sent;
        total.answered += w.answered;
        total.lost += w.lost;
        total.errors += w.errors;
        for (a, b) in total.rcodes.iter_mut().zip(w.rcodes) {
            *a += b;
        }
        total.hist.add(&w.hist)?;
    }
    let seconds = if args.once {
        started.elapsed().as_secs_f64()
    } else {
        args.duration
    };
    let h = &total.hist;
    let report = Report {
        label: args.label,
        server,
        concurrency: args.concurrency,
        seconds,
        sent: total.sent,
        answered: total.answered,
        lost: total.lost,
        errors: total.errors,
        qps: total.answered as f64 / seconds,
        p50_us: h.value_at_quantile(0.5),
        p90_us: h.value_at_quantile(0.9),
        p99_us: h.value_at_quantile(0.99),
        p999_us: h.value_at_quantile(0.999),
        max_us: h.max(),
        rcodes: total.rcodes,
    };
    if args.json {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!(
            "{} c={} {:.1}s: {} answered, {} lost ({:.3}%), {} socket errors, {:.0} qps",
            report.server,
            report.concurrency,
            report.seconds,
            report.answered,
            report.lost,
            if report.sent > 0 {
                report.lost as f64 * 100.0 / report.sent as f64
            } else {
                0.0
            },
            report.errors,
            report.qps
        );
        println!(
            "latency us: p50 {} p90 {} p99 {} p99.9 {} max {}",
            report.p50_us, report.p90_us, report.p99_us, report.p999_us, report.max_us
        );
        println!(
            "rcodes: NOERROR {} SERVFAIL {} NXDOMAIN {}",
            report.rcodes[0], report.rcodes[2], report.rcodes[3]
        );
    }
    Ok(())
}
