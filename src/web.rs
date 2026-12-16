//! HTTP side: the panel, a JSON API, Prometheus metrics and a
//! DNS-over-HTTPS endpoint (RFC 8484) at `/dns-query`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::blocklist::{SourceInfo, Verdict};
use crate::config::Config;
use crate::resolver::Resolver;
use crate::stats::Transport;
use crate::wire;

const PANEL: &str = include_str!("../assets/panel.html");
const DNS_MESSAGE: &str = "application/dns-message";

#[derive(Clone)]
struct AppState {
    resolver: Arc<Resolver>,
    token: Option<Arc<str>>,
    trust_proxy: bool,
}

/// Comparison whose time does not depend on where the inputs differ.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn require_token(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if let Some(token) = &st.token {
        let given = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        if !constant_time_eq(given.as_bytes(), token.as_bytes()) {
            return (StatusCode::UNAUTHORIZED, "missing or wrong token").into_response();
        }
    }
    next.run(req).await
}

pub fn router(cfg: &Config, resolver: Arc<Resolver>) -> Router {
    let state = AppState {
        resolver,
        token: cfg
            .web
            .token
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(Arc::from),
        trust_proxy: cfg.web.trust_proxy,
    };
    let api = Router::new()
        .route("/api/summary", get(summary))
        .route("/api/clients", get(clients))
        .route("/api/top", get(top))
        .route("/api/log", get(log))
        .route("/api/timeline", get(timeline))
        .route("/api/check", get(check))
        .route("/api/reload", post(reload))
        .route("/api/cache/flush", post(flush))
        .route("/metrics", get(metrics))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_token));
    let mut app = Router::new()
        .route("/", get(|| async { Html(PANEL) }))
        .route("/healthz", get(|| async { "ok" }))
        .merge(api);
    if cfg.web.doh {
        app = app.route("/dns-query", get(doh_get).post(doh_post));
    }
    app.with_state(state)
}

pub async fn start(cfg: &Config, resolver: Arc<Resolver>) -> anyhow::Result<SocketAddr> {
    let listener = tokio::net::TcpListener::bind(&cfg.web.listen).await?;
    let addr = listener.local_addr()?;
    let app = router(cfg, resolver).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("web server stopped: {e}");
        }
    });
    tracing::info!("panel on http://{addr}/");
    Ok(addr)
}

#[derive(Serialize)]
struct SummaryOut {
    version: &'static str,
    #[serde(flatten)]
    stats: crate::stats::Summary,
    cache_entries: usize,
    blocklist_entries: usize,
    allowlist_entries: usize,
    sources: Vec<SourceInfo>,
}

async fn summary(State(st): State<AppState>) -> impl IntoResponse {
    let bl = st.resolver.blocklist.load();
    Json(SummaryOut {
        version: env!("CARGO_PKG_VERSION"),
        stats: st.resolver.stats.summary(),
        cache_entries: st.resolver.cache.len(),
        blocklist_entries: bl.blocked_len(),
        allowlist_entries: bl.allowed_len(),
        sources: bl.sources.clone(),
    })
}

async fn clients(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.resolver.stats.clients())
}

#[derive(Deserialize)]
struct TopParams {
    n: Option<usize>,
}

async fn top(State(st): State<AppState>, Query(p): Query<TopParams>) -> impl IntoResponse {
    let (domains, blocked) = st.resolver.stats.top_domains(p.n.unwrap_or(10).min(100));
    Json(json!({ "domains": domains, "blocked": blocked }))
}

#[derive(Deserialize)]
struct LogParams {
    n: Option<usize>,
    client: Option<IpAddr>,
}

async fn log(State(st): State<AppState>, Query(p): Query<LogParams>) -> impl IntoResponse {
    Json(st.resolver.stats.log(p.n.unwrap_or(50).min(1000), p.client))
}

async fn timeline(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.resolver.stats.timeline())
}

#[derive(Deserialize)]
struct CheckParams {
    domain: String,
}

async fn check(State(st): State<AppState>, Query(p): Query<CheckParams>) -> impl IntoResponse {
    let name = p.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let bl = st.resolver.blocklist.load();
    let (verdict, rule) = match bl.check(&name) {
        Verdict::Allowed(r) => ("allowed", Some(r.to_string())),
        Verdict::Blocked(r) => ("blocked", Some(r.to_string())),
        Verdict::NoMatch => ("not listed", None),
    };
    Json(json!({ "domain": name, "verdict": verdict, "rule": rule }))
}

async fn reload(State(st): State<AppState>) -> impl IntoResponse {
    st.resolver.reload.notify_one();
    (StatusCode::ACCEPTED, "reload started")
}

async fn flush(State(st): State<AppState>) -> impl IntoResponse {
    st.resolver.cache.clear();
    "cache cleared"
}

async fn metrics(State(st): State<AppState>) -> impl IntoResponse {
    let bl = st.resolver.blocklist.load();
    let body = st
        .resolver
        .stats
        .prometheus(st.resolver.cache.len(), bl.blocked_len());
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body)
}

fn client_ip(st: &AppState, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    if st.trust_proxy
        && let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return ip.to_canonical();
    }
    peer.ip().to_canonical()
}

async fn doh_answer(st: &AppState, client: IpAddr, query: &[u8]) -> Response {
    let Some(resp) = st.resolver.handle(query, client, Transport::Doh).await else {
        return (StatusCode::BAD_REQUEST, "not a DNS query").into_response();
    };
    // RFC 8484 section 5.1: freshness follows the smallest TTL.
    let max_age = wire::cache_ttl(&resp).unwrap_or(0);
    let mut r = resp.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE));
    if let Ok(v) = HeaderValue::from_str(&format!("max-age={max_age}")) {
        h.insert(header::CACHE_CONTROL, v);
    }
    r
}

#[derive(Deserialize)]
struct DohParams {
    dns: Option<String>,
}

async fn doh_get(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(p): Query<DohParams>,
) -> Response {
    let Some(q) = p
        .dns
        .and_then(|d| URL_SAFE_NO_PAD.decode(d.trim_end_matches('=')).ok())
    else {
        return (
            StatusCode::BAD_REQUEST,
            "missing or invalid ?dns= parameter",
        )
            .into_response();
    };
    let client = client_ip(&st, &headers, peer);
    doh_answer(&st, client, &q).await
}

async fn doh_post(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !ct.starts_with(DNS_MESSAGE) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "use application/dns-message",
        )
            .into_response();
    }
    if body.len() > 65_535 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let client = client_ip(&st, &headers, peer);
    doh_answer(&st, client, &body).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secre"));
    }
}
