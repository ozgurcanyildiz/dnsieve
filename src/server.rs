//! Network front ends (UDP, TCP) and wiring everything together.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use arc_swap::ArcSwap;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore};

use crate::cache::Cache;
use crate::config::Config;
use crate::lists;
use crate::resolver::{Local, Resolver};
use crate::stats::{Stats, Transport};
use crate::upstream::{self, Upstreams};
use crate::web;

/// Clients bound to `[::]` show up as `::ffff:a.b.c.d`; show them as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

fn udp_socket(addr: SocketAddr, reuse_port: bool) -> anyhow::Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(false).ok();
    }
    if reuse_port {
        #[cfg(unix)]
        sock.set_reuse_port(true)?;
    }
    // Room for bursts while the loop is busy.
    sock.set_recv_buffer_size(4 << 20).ok();
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(UdpSocket::from_std(sock.into())?)
}

async fn udp_loop(sock: Arc<UdpSocket>, resolver: Arc<Resolver>) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                // ICMP port unreachable from a vanished client and similar.
                tracing::debug!("udp recv: {e}");
                continue;
            }
        };
        let client = canonical(peer.ip());
        match resolver.resolve_local(&buf[..n], client, Transport::Udp) {
            Local::Done(Some(resp)) => {
                let _ = sock.send_to(&resp, peer).await;
            }
            Local::Done(None) => {}
            Local::Forward(pending) => {
                let raw = buf[..n].to_vec();
                let sock = sock.clone();
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    if let Some(resp) = resolver.forward(&raw, pending).await {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        }
    }
}

async fn tcp_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    resolver: Arc<Resolver>,
    idle: Duration,
) {
    let client = canonical(peer.ip());
    loop {
        let msg = match tokio::time::timeout(idle, upstream::read_tcp_message(&mut stream)).await {
            Ok(Ok(m)) => m,
            _ => return,
        };
        let Some(resp) = resolver.handle(&msg, client, Transport::Tcp).await else {
            return;
        };
        if upstream::write_tcp_message(&mut stream, &resp)
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn tcp_loop(
    listener: TcpListener,
    resolver: Arc<Resolver>,
    idle: Duration,
    limit: Arc<Semaphore>,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        // Over the limit the connection is simply closed.
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let resolver = resolver.clone();
        tokio::spawn(async move {
            tcp_conn(stream, peer, resolver, idle).await;
            drop(permit);
        });
    }
}

/// A started server. Dropping it does not stop the tasks; the process exit
/// does.
pub struct Running {
    pub resolver: Arc<Resolver>,
    pub dns_addrs: Vec<SocketAddr>,
    pub web_addr: Option<SocketAddr>,
}

/// Binds everything, loads the lists from local copies, and starts serving.
/// The online list download runs in the background afterwards, so DNS is up
/// within milliseconds even when the lists are large or the network is down.
pub async fn start(cfg: Config) -> anyhow::Result<Running> {
    let timeout = Duration::from_millis(cfg.upstream.timeout_ms);
    let upstreams = Upstreams::new(&cfg.upstream.servers, timeout, &cfg.upstream.bootstrap)?;
    let stats = Stats::new(
        upstreams.list.iter().map(|u| u.name.clone()).collect(),
        cfg.clients.clone(),
        cfg.stats.log_size,
        cfg.stats.max_tracked_domains,
    );
    let initial = lists::build(&cfg.blocking, None).await;
    tracing::info!(
        "block list from local copies: {} names",
        initial.blocked_len()
    );
    let resolver = Arc::new(Resolver {
        blocklist: ArcSwap::from_pointee(initial),
        cache: Cache::new(cfg.cache.size, cfg.cache.min_ttl, cfg.cache.max_ttl)
            .with_negative_ttls(cfg.cache.servfail_ttl, cfg.cache.negative_ttl)
            .with_serve_stale(cfg.cache.serve_stale_secs),
        upstreams,
        stats,
        mode: cfg.blocking.mode,
        blocked_ttl: cfg.blocking.blocked_ttl,
        reload: Notify::new(),
    });

    let workers = match cfg.dns.udp_workers {
        0 => std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(8),
        n => n,
    };
    let idle = Duration::from_secs(cfg.dns.tcp_idle_secs);
    let tcp_limit = Arc::new(Semaphore::new(cfg.dns.max_tcp_connections));
    let mut dns_addrs = Vec::new();
    for addr in &cfg.dns.listen {
        let first =
            udp_socket(*addr, workers > 1).with_context(|| format!("cannot bind udp {addr}"))?;
        // With port 0 the kernel picks a port; the other sockets share it.
        let bound = first.local_addr()?;
        let mut socks = vec![first];
        for _ in 1..workers {
            socks.push(udp_socket(bound, true)?);
        }
        for s in socks {
            tokio::spawn(udp_loop(Arc::new(s), resolver.clone()));
        }
        let listener = TcpListener::bind(bound)
            .await
            .with_context(|| format!("cannot bind tcp {bound}"))?;
        tokio::spawn(tcp_loop(
            listener,
            resolver.clone(),
            idle,
            tcp_limit.clone(),
        ));
        tracing::info!("DNS on {bound} (udp x{workers}, tcp)");
        dns_addrs.push(bound);
    }

    let web_addr = if cfg.web.listen.is_empty() {
        None
    } else {
        Some(web::start(&cfg, resolver.clone()).await?)
    };

    spawn_refresher(cfg, resolver.clone());
    Ok(Running {
        resolver,
        dns_addrs,
        web_addr,
    })
}

/// Downloads the lists now, then every `refresh_hours`, and whenever the
/// panel or SIGHUP asks for it.
fn spawn_refresher(cfg: Config, resolver: Arc<Resolver>) {
    let has_urls = cfg.blocking.lists.iter().any(|s| s.starts_with("http"));
    tokio::spawn(async move {
        let http = match upstream::http_client(&cfg.upstream.bootstrap, Duration::from_secs(60)) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("no HTTP client for list downloads: {e:#}");
                return;
            }
        };
        let period = match cfg.blocking.refresh_hours {
            0 => None,
            h => Some(Duration::from_secs(h * 3600)),
        };
        let mut first = has_urls;
        loop {
            if !first {
                match period {
                    Some(p) => tokio::select! {
                        _ = tokio::time::sleep(p) => {}
                        _ = resolver.reload.notified() => {}
                    },
                    None => resolver.reload.notified().await,
                }
            }
            first = false;
            let started = std::time::Instant::now();
            let bl = lists::build(&cfg.blocking, Some(&http)).await;
            tracing::info!(
                "block list loaded: {} names, {} allowed, in {:.2?}",
                bl.blocked_len(),
                bl.allowed_len(),
                started.elapsed()
            );
            resolver.set_blocklist(bl);
        }
    });
}

/// Runs until Ctrl-C / SIGTERM. SIGHUP reloads the lists.
pub async fn run(cfg: Config) -> anyhow::Result<()> {
    let running = start(cfg).await?;
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut hup = signal(SignalKind::hangup())?;
        let mut term = signal(SignalKind::terminate())?;
        loop {
            tokio::select! {
                _ = hup.recv() => {
                    tracing::info!("SIGHUP: reloading lists");
                    running.resolver.reload.notify_one();
                }
                _ = term.recv() => break,
                _ = tokio::signal::ctrl_c() => break,
            }
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down");
    Ok(())
}
