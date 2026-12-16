//! Configuration file (TOML). Every field has a default, so an empty file is
//! a working configuration that forwards to Cloudflare over DoH and blocks
//! nothing.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;

use crate::wire::BlockMode;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub dns: DnsConfig,
    pub upstream: UpstreamConfig,
    pub blocking: BlockingConfig,
    pub cache: CacheConfig,
    pub web: WebConfig,
    pub stats: StatsConfig,
    /// Friendly names for clients in the panel: `"192.168.1.20" = "phone"`.
    pub clients: HashMap<IpAddr, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    /// Addresses to serve plain DNS on, over both UDP and TCP.
    pub listen: Vec<SocketAddr>,
    /// Seconds an idle TCP connection is kept open.
    pub tcp_idle_secs: u64,
    /// Open TCP connections allowed at once.
    pub max_tcp_connections: usize,
    /// UDP sockets per address (SO_REUSEPORT); 0 means one per CPU, up to 8.
    pub udp_workers: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Tried in order; the next one is used when one fails or times out.
    /// `https://...` is DNS-over-HTTPS (RFC 8484), `udp://ip:port` or a bare
    /// `ip[:port]` is classic DNS (with TCP fallback for truncated answers).
    pub servers: Vec<String>,
    pub timeout_ms: u64,
    /// Fixed addresses for DoH hostnames, so dnsieve never has to resolve its
    /// own upstream through itself: `"dns.quad9.net" = "9.9.9.9"`.
    pub bootstrap: HashMap<String, IpAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlockingConfig {
    /// URLs or file paths of block lists.
    pub lists: Vec<String>,
    /// Extra entries, in any list syntax.
    pub deny: Vec<String>,
    pub allow: Vec<String>,
    pub mode: BlockMode,
    /// TTL of the answers given for blocked names.
    pub blocked_ttl: u32,
    /// Hours between list refreshes; 0 turns refreshing off.
    pub refresh_hours: u64,
    /// Where downloaded lists are kept, so a restart without internet still
    /// blocks. Optional.
    pub cache_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    /// Maximum number of cached answers; 0 turns the cache off.
    pub size: usize,
    pub min_ttl: u32,
    pub max_ttl: u32,
    /// Seconds an upstream SERVFAIL is kept, so a broken domain does not
    /// send every repeat query upstream. 0 = not cached. Max 300.
    pub servfail_ttl: u32,
    /// Seconds for NXDOMAIN/NODATA answers that carry no SOA. Max 300.
    pub negative_ttl: u32,
    /// Seconds an expired answer may still be served (with TTL 30) while it
    /// is refreshed in the background (RFC 8767). 0 turns this off.
    pub serve_stale_secs: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebConfig {
    /// Address of the panel, the JSON API, `/metrics` and `/dns-query`.
    /// Empty string turns the web server off.
    pub listen: String,
    /// If set, the API and metrics need `Authorization: Bearer <token>`.
    pub token: Option<String>,
    /// Serve DNS-over-HTTPS at `/dns-query` (put TLS in front of it).
    pub doh: bool,
    /// Take the client address from `X-Forwarded-For` (only behind a proxy
    /// you control).
    pub trust_proxy: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StatsConfig {
    /// Number of recent queries kept for the panel's log; 0 keeps none.
    pub log_size: usize,
    /// Upper bound on the distinct names counted for "top domains".
    pub max_tracked_domains: usize,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen: vec!["0.0.0.0:53".parse().expect("valid")],
            tcp_idle_secs: 10,
            max_tcp_connections: 256,
            udp_workers: 0,
        }
    }
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            servers: vec![
                "https://1.1.1.1/dns-query".into(),
                "https://9.9.9.9/dns-query".into(),
            ],
            timeout_ms: 2000,
            bootstrap: HashMap::new(),
        }
    }
}

impl Default for BlockingConfig {
    fn default() -> Self {
        Self {
            lists: Vec::new(),
            deny: Vec::new(),
            allow: Vec::new(),
            mode: BlockMode::Null,
            blocked_ttl: 60,
            refresh_hours: 24,
            cache_dir: None,
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            size: 20_000,
            min_ttl: 0,
            max_ttl: 86_400,
            servfail_ttl: 5,
            negative_ttl: 60,
            serve_stale_secs: 3600,
        }
    }
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8053".into(),
            token: None,
            doh: true,
            trust_proxy: false,
        }
    }
}

impl Default for StatsConfig {
    fn default() -> Self {
        Self {
            log_size: 500,
            max_tracked_domains: 20_000,
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        Self::from_toml(&text).with_context(|| format!("invalid config {}", path.display()))
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.upstream.servers.is_empty() {
            bail!("upstream.servers must name at least one server");
        }
        for s in &self.upstream.servers {
            crate::upstream::UpstreamSpec::parse(s)?;
        }
        if self.cache.min_ttl > self.cache.max_ttl {
            bail!("cache.min_ttl is larger than cache.max_ttl");
        }
        if self.upstream.timeout_ms == 0 {
            bail!("upstream.timeout_ms must be above 0");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_is_valid() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.upstream.servers.len(), 2);
        assert_eq!(c.blocking.mode, BlockMode::Null);
    }

    #[test]
    fn full_example_parses() {
        let text = include_str!("../config.example.toml");
        let c = Config::from_toml(text).unwrap();
        assert!(!c.blocking.lists.is_empty());
    }

    #[test]
    fn errors_are_reported() {
        assert!(Config::from_toml("[dns]\nlisen = []").is_err());
        assert!(Config::from_toml("[upstream]\nservers = []").is_err());
        assert!(Config::from_toml("[upstream]\nservers = [\"ftp://x\"]").is_err());
        assert!(Config::from_toml("[cache]\nmin_ttl = 10\nmax_ttl = 5").is_err());
        assert!(Config::from_toml("[blocking]\nmode = \"drop\"").is_err());
    }
}
