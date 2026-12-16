//! dnsieve: a small ad-blocking DNS forwarder with DNS-over-HTTPS, per-client
//! statistics and a web panel.
#![forbid(unsafe_code)]

pub mod blocklist;
pub mod cache;
pub mod config;
pub mod lists;
pub mod resolver;
pub mod server;
pub mod stats;
pub mod upstream;
pub mod web;
pub mod wire;
