//! Single-threaded cost of the in-process fast path (no sockets involved):
//! `cargo run --release --example hotpath`.
//!
//! Measures `Resolver::resolve_local` for a blocked name and for a cache hit,
//! which is the work a UDP loop does per query besides recv/send.

use std::time::Instant;

use dnsieve::config::Config;
use dnsieve::resolver::Local;
use dnsieve::stats::Transport;
use dnsieve::wire;

fn answer(name: &str, n: usize) -> Vec<u8> {
    let mut r = wire::build_query(0, name, wire::TYPE_A, false);
    r[2] |= 0x80;
    r[3] = 0x80;
    r[7] = n as u8;
    for i in 0..n {
        r.extend_from_slice(&[
            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, i as u8,
        ]);
    }
    r
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Config::from_toml(
        "[dns]\nlisten=[\"127.0.0.1:0\"]\n[web]\nlisten=\"\"\n[blocking]\ndeny=[\"ads.test\"]\n",
    )?;
    let running = dnsieve::server::start(cfg).await?;
    let r = running.resolver;
    let names: Vec<String> = (0..1000).map(|i| format!("host{i}.example.test")).collect();
    for n in &names {
        let key = dnsieve::cache::Key {
            name: n.as_str().into(),
            qtype: 1,
            qclass: 1,
            dnssec_ok: false,
        };
        r.cache.put(key, &answer(n, 4), Instant::now());
    }
    let client = "10.0.0.1".parse()?;
    for (label, make) in [
        (
            "blocked",
            Box::new(|i: usize| format!("x{}.ads.test", i % 1000)) as Box<dyn Fn(usize) -> String>,
        ),
        (
            "cached",
            Box::new(|i: usize| format!("host{}.example.test", i % 1000)),
        ),
    ] {
        let queries: Vec<Vec<u8>> = (0..1000)
            .map(|i| wire::build_query(i as u16, &make(i), wire::TYPE_A, false))
            .collect();
        let iters = 2_000_000;
        let start = Instant::now();
        for i in 0..iters {
            match r.resolve_local(&queries[i % 1000], client, Transport::Udp) {
                Local::Done(Some(resp)) => std::hint::black_box(resp),
                _ => panic!("{label}: expected a local answer"),
            };
        }
        let ns = start.elapsed().as_nanos() as f64 / iters as f64;
        println!(
            "{label:8} {ns:7.0} ns/query  ({:.2} M queries/s on one core)",
            1e3 / ns
        );
    }
    Ok(())
}
