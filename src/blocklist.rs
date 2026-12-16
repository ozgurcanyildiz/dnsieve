//! Block and allow lists.
//!
//! Lists are read in the three formats that cover nearly every public list:
//!
//! * hosts files: `0.0.0.0 ads.example.com` (several names per line allowed),
//! * plain domain lists: `ads.example.com`,
//! * the domain subset of Adblock syntax: `||ads.example.com^`, with
//!   `@@||cdn.example.com^` exceptions going to the allow list.
//!
//! An entry matches the name itself and every name below it, so
//! `doubleclick.net` also blocks `ad.g.doubleclick.net`. The allow list
//! always wins over the block list.

use rustc_hash::FxHashSet;
use serde::Serialize;

/// What a line of a list file contributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Block(String),
    Allow(String),
}

/// Names that hosts files list for the machine itself; never blocked.
const HOSTS_NOISE: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

/// Normalises one domain: lowercase, no trailing dot, no leading `*.`.
/// Returns `None` for anything that is not a plausible hostname.
pub fn normalize(domain: &str) -> Option<String> {
    let d = domain.trim().trim_end_matches('.');
    let d = d.strip_prefix("*.").unwrap_or(d);
    if d.is_empty() || d.len() > 253 || d.starts_with('.') || d.contains("..") {
        return None;
    }
    let ok = d
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if !ok || d.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let d = d.to_ascii_lowercase();
    if HOSTS_NOISE.contains(&d.as_str()) {
        return None;
    }
    Some(d)
}

/// Parses one line of any supported format.
pub fn parse_line(line: &str) -> Vec<Entry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with(['#', '!', '[']) {
        return Vec::new();
    }
    // Adblock syntax. Rules with options ($third-party, ...) or paths are
    // not DNS-level rules, so they are skipped rather than guessed at.
    for (prefix, allow) in [("@@||", true), ("||", false)] {
        if let Some(rest) = line.strip_prefix(prefix) {
            let Some(domain) = rest.strip_suffix('^') else {
                return Vec::new();
            };
            return normalize(domain)
                .map(|d| {
                    if allow {
                        Entry::Allow(d)
                    } else {
                        Entry::Block(d)
                    }
                })
                .into_iter()
                .collect();
        }
    }
    let line = line.split('#').next().unwrap_or_default();
    let mut tokens = line.split_whitespace().peekable();
    let first = match tokens.peek() {
        Some(t) => *t,
        None => return Vec::new(),
    };
    if first.parse::<std::net::IpAddr>().is_ok() {
        tokens.next();
        tokens.filter_map(normalize).map(Entry::Block).collect()
    } else if tokens.clone().count() == 1 {
        normalize(first).map(Entry::Block).into_iter().collect()
    } else {
        Vec::new()
    }
}

/// Per-source numbers shown in the panel.
#[derive(Debug, Clone, Serialize)]
pub struct SourceInfo {
    pub source: String,
    pub entries: usize,
    pub error: Option<String>,
}

/// Result of looking a name up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// Matched an allow entry (which may be the name or a parent of it).
    Allowed(&'a str),
    /// Matched a block entry.
    Blocked(&'a str),
    NoMatch,
}

#[derive(Debug, Default)]
pub struct Blocklist {
    block: FxHashSet<Box<str>>,
    allow: FxHashSet<Box<str>>,
    pub sources: Vec<SourceInfo>,
}

/// Yields `a.b.c`, `b.c`, `c` for `a.b.c` without allocating.
fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    std::iter::once(name).chain(name.match_indices('.').map(move |(i, _)| &name[i + 1..]))
}

fn find<'a>(set: &'a FxHashSet<Box<str>>, name: &str) -> Option<&'a str> {
    suffixes(name).find_map(|s| set.get(s).map(|b| &**b))
}

impl Blocklist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds every entry of a list's text; returns how many lines produced an
    /// entry.
    pub fn add_text(&mut self, text: &str) -> usize {
        let mut n = 0;
        for line in text.lines() {
            for entry in parse_line(line) {
                n += 1;
                self.add(entry);
            }
        }
        n
    }

    pub fn add(&mut self, entry: Entry) {
        match entry {
            Entry::Block(d) => self.block.insert(d.into_boxed_str()),
            Entry::Allow(d) => self.allow.insert(d.into_boxed_str()),
        };
    }

    /// `name` must already be lowercase without a trailing dot, which is what
    /// [`crate::wire::parse_query`] produces.
    pub fn check(&self, name: &str) -> Verdict<'_> {
        if let Some(rule) = find(&self.allow, name) {
            return Verdict::Allowed(rule);
        }
        match find(&self.block, name) {
            Some(rule) => Verdict::Blocked(rule),
            None => Verdict::NoMatch,
        }
    }

    pub fn blocked_len(&self) -> usize {
        self.block.len()
    }

    pub fn allowed_len(&self) -> usize {
        self.allow.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_format() {
        assert_eq!(
            parse_line("0.0.0.0 ads.example.com tracker.example.com # comment"),
            vec![
                Entry::Block("ads.example.com".into()),
                Entry::Block("tracker.example.com".into())
            ]
        );
        assert_eq!(
            parse_line("127.0.0.1\tAds.Example.COM."),
            vec![Entry::Block("ads.example.com".into())]
        );
        assert!(parse_line("127.0.0.1 localhost").is_empty());
        assert!(parse_line("::1 ip6-localhost ip6-loopback").is_empty());
        assert!(parse_line("0.0.0.0 0.0.0.0").is_empty());
    }

    #[test]
    fn plain_and_adblock_formats() {
        assert_eq!(
            parse_line("ads.example.com"),
            vec![Entry::Block("ads.example.com".into())]
        );
        assert_eq!(
            parse_line("*.ads.example.com"),
            vec![Entry::Block("ads.example.com".into())]
        );
        assert_eq!(
            parse_line("||ads.example.com^"),
            vec![Entry::Block("ads.example.com".into())]
        );
        assert_eq!(
            parse_line("@@||cdn.example.com^"),
            vec![Entry::Allow("cdn.example.com".into())]
        );
        // Not DNS-level rules.
        assert!(parse_line("||ads.example.com^$third-party").is_empty());
        assert!(parse_line("||example.com/ads/*").is_empty());
        assert!(parse_line("##.ad-banner").is_empty());
        assert!(parse_line("! Title: list").is_empty());
        assert!(parse_line("[Adblock Plus 2.0]").is_empty());
        assert!(parse_line("two words").is_empty());
        assert!(parse_line("bad..name").is_empty());
        assert!(parse_line("192.168.1.1").is_empty());
        assert!(parse_line("exa$mple.com").is_empty());
    }

    #[test]
    fn subdomains_are_covered_and_allow_wins() {
        let mut bl = Blocklist::new();
        bl.add_text("0.0.0.0 doubleclick.net\n||tracker.io^\n@@||ok.tracker.io^\n");
        assert_eq!(
            bl.check("doubleclick.net"),
            Verdict::Blocked("doubleclick.net")
        );
        assert_eq!(
            bl.check("ad.g.doubleclick.net"),
            Verdict::Blocked("doubleclick.net")
        );
        assert_eq!(bl.check("notdoubleclick.net"), Verdict::NoMatch);
        assert_eq!(bl.check("net"), Verdict::NoMatch);
        assert_eq!(bl.check("x.tracker.io"), Verdict::Blocked("tracker.io"));
        assert_eq!(bl.check("ok.tracker.io"), Verdict::Allowed("ok.tracker.io"));
        assert_eq!(
            bl.check("a.ok.tracker.io"),
            Verdict::Allowed("ok.tracker.io")
        );
        assert_eq!(bl.check(""), Verdict::NoMatch);
        assert_eq!((bl.blocked_len(), bl.allowed_len()), (2, 1));
    }

    #[test]
    fn suffix_iteration() {
        assert_eq!(suffixes("a.b.c").collect::<Vec<_>>(), ["a.b.c", "b.c", "c"]);
        assert_eq!(suffixes("c").collect::<Vec<_>>(), ["c"]);
    }
}
