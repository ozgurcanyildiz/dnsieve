use std::path::PathBuf;

use clap::Parser;
use dnsieve::blocklist::Verdict;
use dnsieve::config::Config;

/// Ad-blocking DNS forwarder with DNS-over-HTTPS, per-client statistics and a
/// web panel.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Configuration file (TOML).
    #[arg(short, long, default_value = "/etc/dnsieve/config.toml")]
    config: PathBuf,
    /// Check the configuration, print what a domain would get, and exit.
    #[arg(long, value_name = "DOMAIN")]
    check: Option<String>,
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "dnsieve=info".into()),
        )
        .init();
    let args = Args::parse();
    let cfg = Config::load(&args.config)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        if let Some(domain) = args.check {
            let http = dnsieve::upstream::http_client(
                &cfg.upstream.bootstrap,
                std::time::Duration::from_secs(60),
            )?;
            let bl = dnsieve::lists::build(&cfg.blocking, Some(&http)).await;
            let name = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            match bl.check(&name) {
                Verdict::Allowed(r) => println!("{name}: allowed (rule {r})"),
                Verdict::Blocked(r) => println!("{name}: blocked (rule {r})"),
                Verdict::NoMatch => println!("{name}: not listed"),
            }
            println!(
                "{} blocked names, {} allowed",
                bl.blocked_len(),
                bl.allowed_len()
            );
            return Ok(());
        }
        dnsieve::server::run(cfg).await
    })
}
