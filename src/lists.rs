//! Building the block list from its sources.

use std::path::{Path, PathBuf};

use crate::blocklist::{Blocklist, Entry, SourceInfo, parse_line};
use crate::config::BlockingConfig;

fn is_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

/// File name a downloaded list is kept under in `cache_dir`.
fn cache_file(dir: &Path, url: &str) -> PathBuf {
    let safe: String = url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(150)
        .collect();
    dir.join(format!("{safe}.txt"))
}

async fn fetch(http: &reqwest::Client, url: &str) -> anyhow::Result<String> {
    let resp = http.get(url).send().await?.error_for_status()?;
    Ok(resp.text().await?)
}

/// Reads one source. With `http == None` URLs are only read from the local
/// copy in `cache_dir`, which keeps startup fast and offline-safe.
async fn read_source(
    cfg: &BlockingConfig,
    http: Option<&reqwest::Client>,
    source: &str,
) -> anyhow::Result<String> {
    if !is_url(source) {
        return Ok(tokio::fs::read_to_string(source).await?);
    }
    let cached = cfg.cache_dir.as_ref().map(|d| cache_file(d, source));
    if let Some(http) = http {
        match fetch(http, source).await {
            Ok(text) => {
                if let Some(path) = &cached {
                    if let Some(dir) = path.parent() {
                        let _ = tokio::fs::create_dir_all(dir).await;
                    }
                    if let Err(e) = tokio::fs::write(path, &text).await {
                        tracing::warn!("cannot keep a copy of {source}: {e}");
                    }
                }
                return Ok(text);
            }
            Err(e) => {
                tracing::warn!("download of {source} failed ({e:#}); trying the local copy");
            }
        }
    }
    match cached {
        Some(path) if path.exists() => Ok(tokio::fs::read_to_string(&path).await?),
        Some(_) if http.is_none() => anyhow::bail!("not downloaded yet"),
        Some(_) => anyhow::bail!("download failed and there is no local copy"),
        None if http.is_none() => {
            anyhow::bail!("not downloaded yet (set blocking.cache_dir to keep a copy)")
        }
        None => anyhow::bail!("download failed (set blocking.cache_dir to keep a copy)"),
    }
}

/// Builds the complete list: every source, then the inline deny/allow
/// entries from the config.
pub async fn build(cfg: &BlockingConfig, http: Option<&reqwest::Client>) -> Blocklist {
    let mut bl = Blocklist::new();
    for source in &cfg.lists {
        let (entries, error) = match read_source(cfg, http, source).await {
            Ok(text) => (bl.add_text(&text), None),
            Err(e) => (0, Some(format!("{e:#}"))),
        };
        if let Some(err) = &error {
            tracing::warn!("list {source}: {err}");
        }
        bl.sources.push(SourceInfo {
            source: source.clone(),
            entries,
            error,
        });
    }
    let mut inline = 0;
    for line in &cfg.deny {
        for e in parse_line(line) {
            inline += 1;
            bl.add(e);
        }
    }
    for line in &cfg.allow {
        for e in parse_line(line) {
            inline += 1;
            bl.add(match e {
                Entry::Block(d) | Entry::Allow(d) => Entry::Allow(d),
            });
        }
    }
    if inline > 0 {
        bl.sources.push(SourceInfo {
            source: "config (deny/allow)".into(),
            entries: inline,
            error: None,
        });
    }
    bl
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::Verdict;

    #[tokio::test]
    async fn builds_from_files_and_inline_entries() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("list.txt");
        std::fs::write(&list, "0.0.0.0 ads.example\n||tracker.example^\n").unwrap();
        let cfg = BlockingConfig {
            lists: vec![
                list.display().to_string(),
                "/does/not/exist".into(),
                "https://lists.invalid/x".into(),
            ],
            deny: vec!["extra.example".into()],
            allow: vec!["good.ads.example".into(), "@@||also.example^".into()],
            ..BlockingConfig::default()
        };
        let bl = build(&cfg, None).await;
        assert_eq!(bl.check("x.ads.example"), Verdict::Blocked("ads.example"));
        assert_eq!(
            bl.check("good.ads.example"),
            Verdict::Allowed("good.ads.example")
        );
        assert_eq!(bl.check("extra.example"), Verdict::Blocked("extra.example"));
        assert_eq!(bl.check("also.example"), Verdict::Allowed("also.example"));
        assert_eq!(bl.sources[0].entries, 2);
        assert!(bl.sources[1].error.is_some());
        assert!(bl.sources[2].error.is_some());
        assert_eq!(bl.sources[3].entries, 3);
    }

    #[tokio::test]
    async fn offline_start_uses_the_cached_copy() {
        let dir = tempfile::tempdir().unwrap();
        let url = "https://example.invalid/hosts?x=1";
        std::fs::write(cache_file(dir.path(), url), "0.0.0.0 cached.example\n").unwrap();
        let cfg = BlockingConfig {
            lists: vec![url.into()],
            cache_dir: Some(dir.path().into()),
            ..BlockingConfig::default()
        };
        let bl = build(&cfg, None).await;
        assert_eq!(
            bl.check("cached.example"),
            Verdict::Blocked("cached.example")
        );
    }
}
