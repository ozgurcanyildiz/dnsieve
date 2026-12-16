//! End-to-end tests: a real dnsieve on loopback sockets, in front of a fake
//! upstream that counts the queries it receives.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use dnsieve::config::Config;
use dnsieve::server::{self, Running};
use dnsieve::upstream::{read_tcp_message, write_tcp_message};
use dnsieve::wire::{self, TYPE_A, TYPE_AAAA};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const TYPE_TXT: u16 = 16;

/// Answers every A query with 192.0.2.1 (TTL 300). `big.test` TXT gets an
/// answer too large for UDP: over UDP the fake sets TC, over TCP it sends it.
struct FakeUpstream {
    addr: SocketAddr,
    queries: Arc<AtomicUsize>,
}

fn fake_answer(query: &[u8], full: bool) -> Vec<u8> {
    let q = wire::parse_query(query).expect("fake upstream got a valid query");
    let mut r = query[..q.question_end].to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    r[10] = 0;
    r[11] = 0; // drop the client's OPT record
    if q.name == "big.test" && q.qtype == TYPE_TXT {
        if !full {
            r[2] |= 0x02; // TC
            return r;
        }
        r[7] = 10;
        for _ in 0..10 {
            r.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 1, 44, 0, 201, 200]);
            r.extend_from_slice(&[b'x'; 200]);
        }
    } else if q.qtype == TYPE_A {
        r[7] = 1;
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1]);
    }
    r
}

async fn fake_upstream() -> FakeUpstream {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let n = queries.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
            n.fetch_add(1, Ordering::SeqCst);
            let _ = udp.send_to(&fake_answer(&buf[..len], false), peer).await;
        }
    });
    let n = queries.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = tcp.accept().await.unwrap();
            n.fetch_add(1, Ordering::SeqCst);
            let q = read_tcp_message(&mut s).await.unwrap();
            write_tcp_message(&mut s, &fake_answer(&q, true))
                .await
                .unwrap();
        }
    });
    FakeUpstream { addr, queries }
}

async fn start(upstreams: Vec<String>, extra: &str) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("list.txt");
    std::fs::write(&list, "0.0.0.0 ads.test\n||tracker.test^\n").unwrap();
    let text = format!(
        r#"
        [dns]
        listen = ["127.0.0.1:0"]
        udp_workers = 2
        [upstream]
        servers = {upstreams:?}
        timeout_ms = 500
        [blocking]
        lists = ["{}"]
        allow = ["ok.tracker.test"]
        [web]
        listen = "127.0.0.1:0"
        [clients]
        "127.0.0.1" = "test-runner"
        {extra}
        "#,
        list.display()
    );
    let cfg = Config::from_toml(&text).unwrap();
    let running = server::start(cfg).await.unwrap();
    std::mem::forget(dir); // the list must outlive any reload
    running
}

async fn udp_query(server: SocketAddr, name: &str, qtype: u16, edns: bool) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q = wire::build_query(0x4242, name, qtype, edns);
    sock.send_to(&q, server).await.unwrap();
    let mut buf = vec![0u8; 65_535];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .expect("answer within 3 s")
        .unwrap();
    buf.truncate(n);
    assert_eq!(wire::id(&buf), Some(0x4242));
    buf
}

async fn tcp_query(server: SocketAddr, name: &str, qtype: u16) -> Vec<u8> {
    let mut s = TcpStream::connect(server).await.unwrap();
    write_tcp_message(&mut s, &wire::build_query(7, name, qtype, false))
        .await
        .unwrap();
    read_tcp_message(&mut s).await.unwrap()
}

fn client() -> reqwest::Client {
    dnsieve::upstream::http_client(&Default::default(), Duration::from_secs(5)).unwrap()
}

async fn get_json(http: &reqwest::Client, url: String) -> serde_json::Value {
    let text = http.get(url).send().await.unwrap().text().await.unwrap();
    serde_json::from_str(&text).unwrap()
}

fn first_rdata(resp: &[u8]) -> Vec<u8> {
    let rr = wire::records(resp).unwrap()[0];
    resp[rr.rdata_offset..rr.rdata_offset + rr.rdata_len].to_vec()
}

#[tokio::test]
async fn blocks_forwards_and_caches() {
    let up = fake_upstream().await;
    let s = start(vec![format!("udp://{}", up.addr)], "").await;
    let dns = s.dns_addrs[0];

    // Blocked, including subdomains, for A and AAAA.
    let r = udp_query(dns, "ads.test", TYPE_A, false).await;
    assert_eq!(first_rdata(&r), [0, 0, 0, 0]);
    let r = udp_query(dns, "x.y.tracker.test", TYPE_AAAA, true).await;
    assert_eq!(first_rdata(&r), [0; 16]);
    assert_eq!(up.queries.load(Ordering::SeqCst), 0);

    // Allowed despite the parent being blocked: forwarded.
    let r = udp_query(dns, "ok.tracker.test", TYPE_A, false).await;
    assert_eq!(first_rdata(&r), [192, 0, 2, 1]);

    // A normal name: first forwarded, then served from cache.
    let r1 = udp_query(dns, "Example.TEST", TYPE_A, false).await;
    let r2 = udp_query(dns, "example.test", TYPE_A, false).await;
    assert_eq!(first_rdata(&r1), [192, 0, 2, 1]);
    assert_eq!(first_rdata(&r2), [192, 0, 2, 1]);
    assert_eq!(up.queries.load(Ordering::SeqCst), 2);
    // The cached answer repeats the client's own spelling of the name.
    assert_eq!(wire::read_name(&r2, 12).unwrap().0, "example.test");
    assert_eq!(&r1[12..20], b"\x07Example");

    let sum = s.resolver.stats.summary();
    assert_eq!((sum.blocked, sum.forwarded, sum.cached), (2, 2, 1));
    let clients = s.resolver.stats.clients();
    assert_eq!(clients[0].name.as_deref(), Some("test-runner"));
    assert_eq!(clients[0].stats.queries, 5);
}

#[tokio::test]
async fn tcp_and_truncation() {
    let up = fake_upstream().await;
    let s = start(vec![up.addr.to_string()], "").await;
    let dns = s.dns_addrs[0];

    let r = tcp_query(dns, "tcp.test", TYPE_A).await;
    assert_eq!(first_rdata(&r), [192, 0, 2, 1]);

    // The upstream truncates over UDP, so dnsieve retries over TCP and gets
    // 10 x 200 bytes. A classic UDP client (512 bytes) gets TC=1 ...
    let r = udp_query(dns, "big.test", TYPE_TXT, false).await;
    assert!(wire::is_truncated(&r));
    assert!(r.len() <= 512);
    // ... an EDNS client (1232 bytes) too, it is still too big ...
    let r = udp_query(dns, "big.test", TYPE_TXT, true).await;
    assert!(wire::is_truncated(&r));
    // ... and over TCP the whole answer arrives (from cache).
    let r = tcp_query(dns, "big.test", TYPE_TXT).await;
    assert!(!wire::is_truncated(&r));
    assert_eq!(wire::records(&r).unwrap().len(), 10);
}

#[tokio::test]
async fn fails_over_and_reports_servfail() {
    let up = fake_upstream().await;
    // Nothing listens on the first address.
    let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let s = start(
        vec![format!("udp://{dead_addr}"), format!("udp://{}", up.addr)],
        "",
    )
    .await;
    let r = udp_query(s.dns_addrs[0], "failover.test", TYPE_A, false).await;
    assert_eq!(first_rdata(&r), [192, 0, 2, 1]);
    let sum = s.resolver.stats.summary();
    assert_eq!(sum.upstreams[0].errors, 1);
    assert_eq!(sum.upstreams[1].answers, 1);

    let s = start(vec![format!("udp://{dead_addr}")], "").await;
    let r = udp_query(s.dns_addrs[0], "nobody.test", TYPE_A, false).await;
    assert_eq!(wire::rcode(&r), Some(wire::RCODE_SERVFAIL));
    assert_eq!(s.resolver.stats.summary().failed, 1);
}

#[tokio::test]
async fn malformed_packets_get_formerr_or_nothing() {
    let up = fake_upstream().await;
    let s = start(vec![up.addr.to_string()], "").await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];

    // Garbage with a readable header: FORMERR.
    sock.send_to(
        &[0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0],
        s.dns_addrs[0],
    )
    .await
    .unwrap();
    let n = sock.recv(&mut buf).await.unwrap();
    assert_eq!(wire::rcode(&buf[..n]), Some(wire::RCODE_FORMERR));

    // A response sent to the server is ignored; the next query still works.
    let mut resp = wire::build_query(1, "a.test", TYPE_A, false);
    resp[2] |= 0x80;
    sock.send_to(&resp, s.dns_addrs[0]).await.unwrap();
    let r = udp_query(s.dns_addrs[0], "after.test", TYPE_A, false).await;
    assert_eq!(first_rdata(&r), [192, 0, 2, 1]);
    assert_eq!(s.resolver.stats.summary().invalid, 1);
}

#[tokio::test]
async fn doh_endpoint_and_api() {
    let up = fake_upstream().await;
    let s = start(vec![up.addr.to_string()], "").await;
    let web = s.web_addr.unwrap();
    let http = client();

    // RFC 8484 POST.
    let q = wire::build_query(0, "ads.test", TYPE_A, false);
    let resp = http
        .post(format!("http://{web}/dns-query"))
        .header("content-type", "application/dns-message")
        .body(q)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/dns-message");
    let body = resp.bytes().await.unwrap();
    assert_eq!(first_rdata(&body), [0, 0, 0, 0]);

    // RFC 8484 GET with base64url.
    let q = wire::build_query(0, "doh.test", TYPE_A, false);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(q);
    let resp = http
        .get(format!("http://{web}/dns-query?dns={b64}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["cache-control"], "max-age=300");
    assert_eq!(first_rdata(&resp.bytes().await.unwrap()), [192, 0, 2, 1]);

    // Bad requests.
    let r = http
        .get(format!("http://{web}/dns-query?dns=!!"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let r = http
        .post(format!("http://{web}/dns-query"))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 415);

    // JSON API and metrics.
    let sum: serde_json::Value = get_json(&http, format!("http://{web}/api/summary")).await;
    assert_eq!(sum["doh"], 2);
    assert_eq!(sum["blocked"], 1);
    assert_eq!(sum["blocklist_entries"], 2);
    let check: serde_json::Value = get_json(
        &http,
        format!("http://{web}/api/check?domain=a.ok.tracker.test"),
    )
    .await;
    assert_eq!(check["verdict"], "allowed");
    assert_eq!(check["rule"], "ok.tracker.test");
    let log: serde_json::Value = get_json(&http, format!("http://{web}/api/log?n=1")).await;
    assert_eq!(log[0]["name"], "doh.test");
    assert_eq!(log[0]["transport"], "doh");
    let metrics = http
        .get(format!("http://{web}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("dnsieve_queries_total{outcome=\"blocked\"} 1"));
    let panel = http.get(format!("http://{web}/")).send().await.unwrap();
    assert_eq!(panel.status(), 200);
}

#[tokio::test]
async fn api_token_is_enforced() {
    let up = fake_upstream().await;
    let text = format!(
        "[dns]\nlisten = [\"127.0.0.1:0\"]\n[upstream]\nservers = [\"{}\"]\n[web]\nlisten = \"127.0.0.1:0\"\ntoken = \"s3cret\"\n",
        up.addr
    );
    let s = server::start(Config::from_toml(&text).unwrap())
        .await
        .unwrap();
    let web = s.web_addr.unwrap();
    let http = client();
    let url = format!("http://{web}/api/summary");
    assert_eq!(http.get(&url).send().await.unwrap().status(), 401);
    let wrong = http.get(&url).bearer_auth("nope").send().await.unwrap();
    assert_eq!(wrong.status(), 401);
    let ok = http.get(&url).bearer_auth("s3cret").send().await.unwrap();
    assert_eq!(ok.status(), 200);
    // The panel page itself and DoH stay reachable.
    let panel = http.get(format!("http://{web}/")).send().await.unwrap();
    assert_eq!(panel.status(), 200);
}
