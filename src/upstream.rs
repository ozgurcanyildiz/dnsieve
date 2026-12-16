//! Talking to upstream resolvers: classic DNS over UDP (with TCP fallback)
//! and DNS-over-HTTPS (RFC 8484).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::wire;

/// A parsed `upstream.servers` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamSpec {
    Udp(SocketAddr),
    Doh { url: String, host: String },
}

impl UpstreamSpec {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        if s.starts_with("https://") {
            let url = reqwest::Url::parse(s).with_context(|| format!("bad DoH URL {s}"))?;
            let host = url
                .host_str()
                .ok_or_else(|| anyhow!("DoH URL {s} has no host"))?
                .trim_matches(['[', ']'])
                .to_string();
            return Ok(Self::Doh {
                url: s.to_string(),
                host,
            });
        }
        let rest = s.strip_prefix("udp://").unwrap_or(s);
        if rest.contains("://") {
            bail!("unsupported upstream {s}: use https://... or udp://ip:port");
        }
        let addr = rest
            .parse::<SocketAddr>()
            .or_else(|_| rest.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
            .with_context(|| format!("bad upstream address {s}"))?;
        Ok(Self::Udp(addr))
    }
}

/// An HTTP client with a pure-Rust TLS stack and bundled root certificates,
/// so the binary also works in a `FROM scratch` container.
pub fn http_client(
    bootstrap: &HashMap<String, IpAddr>,
    timeout: Duration,
) -> anyhow::Result<reqwest::Client> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // ring keeps the binary pure Rust and easy to build statically (musl).
    // rustls marks it deprecated only because it lacks post-quantum key
    // exchange; switching to aws-lc-rs is a one-line change if that matters.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut builder = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .timeout(timeout)
        .pool_idle_timeout(Duration::from_secs(90))
        .user_agent(concat!("dnsieve/", env!("CARGO_PKG_VERSION")));
    for (host, ip) in bootstrap {
        builder = builder.resolve(host, SocketAddr::new(*ip, 443));
    }
    Ok(builder.build()?)
}

pub struct Upstream {
    pub name: String,
    spec: UpstreamSpec,
    http: Option<reqwest::Client>,
}

/// The ordered list of upstreams.
pub struct Upstreams {
    pub list: Vec<Upstream>,
    timeout: Duration,
}

/// Result of a successful exchange.
pub struct Answer {
    pub bytes: Vec<u8>,
    pub upstream: usize,
    pub elapsed: Duration,
}

impl Upstreams {
    pub fn new(
        servers: &[String],
        timeout: Duration,
        bootstrap: &HashMap<String, IpAddr>,
    ) -> anyhow::Result<Self> {
        let mut http = None;
        let mut list = Vec::new();
        for s in servers {
            let spec = UpstreamSpec::parse(s)?;
            let client = match spec {
                UpstreamSpec::Doh { .. } => {
                    if http.is_none() {
                        http = Some(http_client(bootstrap, timeout)?);
                    }
                    http.clone()
                }
                UpstreamSpec::Udp(_) => None,
            };
            list.push(Upstream {
                name: s.clone(),
                spec,
                http: client,
            });
        }
        Ok(Self { list, timeout })
    }

    /// Sends `query` (whose question ends at `qend`) to each upstream in
    /// turn until one answers. The answer carries the client's query ID.
    /// `on_error` is told about every upstream that failed.
    pub async fn exchange(
        &self,
        query: &[u8],
        qend: usize,
        mut on_error: impl FnMut(usize),
    ) -> anyhow::Result<Answer> {
        let client_id = wire::id(query).ok_or_else(|| anyhow!("empty query"))?;
        let mut last_err = anyhow!("no upstreams");
        for (i, up) in self.list.iter().enumerate() {
            let start = Instant::now();
            let result = tokio::time::timeout(self.timeout, up.exchange(query, qend)).await;
            match result {
                Ok(Ok(mut bytes)) => {
                    wire::set_id(&mut bytes, client_id);
                    return Ok(Answer {
                        bytes,
                        upstream: i,
                        elapsed: start.elapsed(),
                    });
                }
                Ok(Err(e)) => last_err = e.context(format!("upstream {}", up.name)),
                Err(_) => last_err = anyhow!("upstream {} timed out", up.name),
            }
            on_error(i);
            tracing::debug!("{last_err:#}");
        }
        Err(last_err)
    }
}

impl Upstream {
    async fn exchange(&self, query: &[u8], qend: usize) -> anyhow::Result<Vec<u8>> {
        match &self.spec {
            UpstreamSpec::Udp(addr) => {
                let resp = udp_exchange(*addr, query, qend).await?;
                if wire::is_truncated(&resp) {
                    return tcp_exchange(*addr, query, qend).await;
                }
                Ok(resp)
            }
            UpstreamSpec::Doh { url, .. } => {
                let http = self.http.as_ref().expect("DoH upstream has a client");
                doh_exchange(http, url, query, qend).await
            }
        }
    }
}

fn check_answer(query: &[u8], qend: usize, resp: &[u8]) -> anyhow::Result<()> {
    if !wire::is_response(resp) || !wire::same_question(query, qend, resp) {
        bail!("answer does not match the question");
    }
    Ok(())
}

/// One query over UDP from a fresh socket. A new random source port and
/// query ID per query is the standard defence against cache poisoning; the
/// answer must also repeat our question exactly.
async fn udp_exchange(addr: SocketAddr, query: &[u8], qend: usize) -> anyhow::Result<Vec<u8>> {
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(addr).await?;
    let mut q = query.to_vec();
    let id: u16 = rand::random();
    wire::set_id(&mut q, id);
    sock.send(&q).await?;
    let mut buf = vec![0u8; 65_535];
    loop {
        let n = sock.recv(&mut buf).await?;
        let resp = &buf[..n];
        // Anything else is a stray or spoofed packet: keep waiting.
        if wire::id(resp) == Some(id) && check_answer(query, qend, resp).is_ok() {
            return Ok(resp.to_vec());
        }
    }
}

/// Reads one length-prefixed DNS message (RFC 1035 section 4.2.2).
pub async fn read_tcp_message<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let len = r.read_u16().await?;
    let mut buf = vec![0u8; usize::from(len)];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn write_tcp_message<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    msg: &[u8],
) -> std::io::Result<()> {
    let len = u16::try_from(msg.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let mut out = Vec::with_capacity(msg.len() + 2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(msg);
    w.write_all(&out).await
}

async fn tcp_exchange(addr: SocketAddr, query: &[u8], qend: usize) -> anyhow::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr).await?;
    let mut q = query.to_vec();
    let id: u16 = rand::random();
    wire::set_id(&mut q, id);
    write_tcp_message(&mut stream, &q).await?;
    let resp = read_tcp_message(&mut stream).await?;
    if wire::id(&resp) != Some(id) {
        bail!("TCP answer has the wrong ID");
    }
    check_answer(query, qend, &resp)?;
    Ok(resp)
}

/// RFC 8484 POST. The ID is set to 0 so identical queries are cacheable by
/// HTTP caches, as the RFC recommends.
async fn doh_exchange(
    http: &reqwest::Client,
    url: &str,
    query: &[u8],
    qend: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut q = query.to_vec();
    wire::set_id(&mut q, 0);
    let resp = http
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(q)
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("HTTP {}", resp.status());
    }
    let bytes = resp.bytes().await?.to_vec();
    check_answer(query, qend, &bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_specs() {
        assert_eq!(
            UpstreamSpec::parse("9.9.9.9").unwrap(),
            UpstreamSpec::Udp("9.9.9.9:53".parse().unwrap())
        );
        assert_eq!(
            UpstreamSpec::parse("udp://[2606:4700:4700::1111]:53").unwrap(),
            UpstreamSpec::Udp("[2606:4700:4700::1111]:53".parse().unwrap())
        );
        assert_eq!(
            UpstreamSpec::parse("https://dns.quad9.net/dns-query").unwrap(),
            UpstreamSpec::Doh {
                url: "https://dns.quad9.net/dns-query".into(),
                host: "dns.quad9.net".into()
            }
        );
        assert!(UpstreamSpec::parse("tls://1.1.1.1").is_err());
        assert!(UpstreamSpec::parse("not an address").is_err());
    }
}
