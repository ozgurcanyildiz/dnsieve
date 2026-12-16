# dnsieve

[![CI](https://github.com/ozgurcanyildiz/dnsieve/actions/workflows/ci.yml/badge.svg)](https://github.com/ozgurcanyildiz/dnsieve/actions/workflows/ci.yml)

A small ad-blocking DNS server in Rust, in the spirit of Pi-hole: block
lists, DNS-over-HTTPS in both directions, per-device statistics and a web
panel, in one ~11 MB binary that runs in 7 MB of RAM on my home server.

![dnsieve panel](docs/panel.png)

*The panel after five minutes of simulated household traffic (five loopback
addresses named in the config, real names, real DoH upstream).*

## Why

Every other project in my portfolio is Python. I wanted something that
needs systems programming: parsing a binary protocol from untrusted input,
handling hundreds of thousands of packets a second without a garbage
collector, and thinking about locks, sockets and memory. A DNS sinkhole
fits that, and it ties into what I already run at home (a home server, a
per-device bandwidth quota gateway and a QoS setup for gaming), where a
network-wide ad blocker with per-device numbers is actually useful.

## What it does

* **Blocking.** Reads hosts files, plain domain lists and the domain part of
  Adblock syntax (`||ads.example^`, `@@||allowed.example^`). An entry blocks
  the name and everything under it; the allow list always wins. Lists are
  downloaded in the background, kept on disk for offline restarts, swapped in
  atomically, and refreshed every 24 h, on `SIGHUP` or from the panel.
  Blocked A/AAAA queries get `0.0.0.0`/`::` (Pi-hole's default), or NXDOMAIN.
* **Upstreams.** DNS-over-HTTPS (RFC 8484, HTTP/2, connection reused) or plain
  DNS over UDP with TCP fallback for truncated answers. Several upstreams
  are tried in order. DoH host names can be pinned to fixed addresses
  (`[upstream.bootstrap]`) so the server never resolves its own upstream
  through itself.
* **Serving.** Plain DNS on UDP and TCP, and DNS-over-HTTPS at `/dns-query`
  (GET and POST) for browsers and phones, behind your own TLS proxy.
* **Cache.** Sharded LRU keyed by name, type, class and DO bit. TTLs count
  down while cached; negative answers use the SOA minimum (RFC 2308);
  upstream SERVFAILs are kept 5 s so a broken domain is not hammered;
  expired answers are served for up to an hour while one background query
  refreshes them (RFC 8767 serve-stale, like dnsmasq's `use-stale-cache`).
* **Statistics.** Per client: queries, blocked, cached, last seen (with
  names from the config). Top domains, top blocked, a 60-minute timeline,
  upstream latency percentiles (HDR histogram), a recent-query log, and
  Prometheus metrics at `/metrics`.
* **Panel.** One static page compiled into the binary, no external assets.
  Optional bearer token for the API.

## Quick start

```bash
cargo build --release
cp config.example.toml config.toml      # edit listen addresses, lists, token
sudo ./target/release/dnsieve -c config.toml
dig @127.0.0.1 doubleclick.net          # 0.0.0.0
open http://127.0.0.1:8053/
```

Port 53 needs root or `CAP_NET_BIND_SERVICE`; `deploy/dnsieve.service` is a
hardened systemd unit (dynamic user, only that capability, read-only
system). The top-level `Dockerfile` builds a static musl binary into a
`FROM scratch` image that runs as `nobody` (CI builds and smoke-tests the
musl binary; the image itself I have not built yet). `deploy/homelab/` is exactly how
it runs on my home server.

Check what a name would get without starting the server:

```bash
./target/release/dnsieve -c config.toml --check ads.example.com
```

Every config key is optional and documented in
[`config.example.toml`](config.example.toml).

## How it works

```
UDP socket x N (SO_REUSEPORT) ─┐
TCP listener ──────────────────┼─► resolve_local ──► blocked? ──► 0.0.0.0 / ::
/dns-query (axum) ─────────────┘        │               cache hit? ──► answer (TTLs aged)
                                         ▼
                                   spawn: forward ──► upstream 1 (DoH) ─► upstream 2 …
                                                    └► cache.put ─► answer
```

* **Wire format (`src/wire.rs`).** I wrote the DNS parsing myself instead of
  pulling in a full DNS library: a forwarder only needs the header, the one
  question, the OPT record and the TTL of every record. Names are read with
  compression pointers, a jump limit (no pointer loops) and the 255-byte
  limit; odd bytes are escaped so they cannot look like a real hostname.
  Everything works on borrowed slices. A cheap deterministic fuzz test feeds
  every prefix and many single-byte corruptions of real packets through the
  parser and checks it never panics.
* **Fast path without spawning.** Each UDP loop answers blocked names and
  cache hits inline (about 250 ns and 430 ns of work on one core, see
  `examples/hotpath.rs`) and only spawns a task for queries that wait on an
  upstream.
* **Lookups.** The block list is an `FxHashSet<Box<str>>`; a lookup walks the
  name's suffixes (`a.b.c`, `b.c`, `c`) by slicing, with no allocation. The
  list sits behind an `ArcSwap`, so a reload never blocks a query.
* **Upstream safety.** Every plain-DNS upstream query uses a fresh socket
  (random source port) and a random ID, and the answer must repeat the
  question exactly (case-insensitive, so 0x20 randomisation by clients still
  works). The server never answers packets that are themselves responses.
* **UDP size.** Answers larger than the client's buffer (512 bytes, or its
  EDNS size) are replaced by a TC=1 answer so it retries over TCP.

## Measured results

All numbers come from the scripts in [`bench/`](bench/); raw output is in
[`bench/results/`](bench/results/). Nothing here is estimated.

### Throughput and latency vs Pi-hole (same laptop)

Method (`bench/compare.sh`): dnsieve 0.1.0 and Pi-hole v6.6 (FTL v6.9, the
official Docker image, host networking) run side by side on an i7-13700H,
both **pinned to the same 4 CPU threads** (0-3). Both load the same
StevenBlack hosts list (90,754 names) and use the same upstream: a local
fake upstream (`dnsieve-bench --fake-upstream`, on its own CPU) that answers
instantly, so Wi-Fi and internet latency do not end up in the numbers.
Pi-hole's rate limit is turned off and it gets `--shm-size 2g` (see the
finding below). The load generator, `dnsieve-bench`, runs on 8 other CPU
threads and keeps 64 queries in flight (closed loop, 1 s timeout), with 3 s
warm-up and 10 s measured per run; each cell is the median of 3 runs.

| Scenario (1,000 names, cycled) | dnsieve QPS | Pi-hole QPS | dnsieve p50 / p99 | Pi-hole p50 / p99 |
|---|---:|---:|---:|---:|
| Cache hits (popular real names) | 853,067 | 79,461 | 70 µs / 209 µs | 761 µs / 2,793 µs |
| Blocked names (random from the list) | 806,820 | 77,039 | 71 µs / 261 µs | 745 µs / 5,095 µs |
| Mixed, 70 % allowed / 30 % blocked | 708,055 | 73,415 | 76 µs / 500 µs | 773 µs / 7,091 µs |

No query was lost in any of these runs. A second run (stopped early to keep
the laptop cool) repeated the first scenario and part of the second and
agreed within 3 % (`bench/results/2026-12-16-cpus-0-3/`).

What this does and does not show:

* Most of the gap is architecture: dnsieve spreads UDP over one socket per
  CPU (`SO_REUSEPORT`) on a multi-threaded runtime, while FTL (a dnsmasq fork)
  answers DNS on one thread and also writes every query into its long-term
  database. **I did not finish a single-core comparison**, which would be
  the fairer per-core number.
* Both are far beyond what a home network needs (a busy household is well
  under 100 queries per second). The difference matters for tail latency
  under bursts and for very small hardware, not for a typical home.
* Loopback on one machine; a real network adds its own latency.

**Memory**, measured as RSS of the server process:

| | dnsieve | Pi-hole FTL |
|---|---:|---:|
| Idle, list loaded | 24 MB | 10 MB (+2 MB `/dev/shm`) |
| After the 9 runs above (Pi-hole had answered ~7 M measured queries plus warm-ups) | 28 MB | 2,266 MB (567 MB in `/dev/shm`) |
| On the home server (1 UDP worker, Docker) | 7–8 MB | – |

FTL keeps the block list in an on-disk SQLite database, so idle it is
smaller. dnsieve keeps the list in RAM but bounds everything else (query log
ring of 500, a cap on tracked domains), so its memory does not grow with
traffic. **Finding:** with Docker's default 64 MB `/dev/shm`, Pi-hole
stored the queries of the first run in shared memory until it ran out after
about 0.8 M queries, and FTL exited (`realloc_shm(): No space left on
device`); the comparison above was rerun with `--shm-size 2g`.

### Cost of one query inside the process

`cargo run --release --example hotpath` (one core, no sockets): a blocked
name costs about **250 ns**, a cache hit about **430 ns** (copy, TTL ageing,
statistics).

### On the home server, real internet

`bench/results/2026-12-16-homelab-latency.md`: dnsieve in Docker on my home
server (4 cores, wired fibre), 500 fresh names each time, 4 in flight.

| | p50 | p99 |
|---|---:|---:|
| Cache miss through dnsieve → DoH 1.1.1.1 | 21.0 ms | 530 ms |
| Same names straight to 1.1.1.1 over UDP (same cache state) | 20.3 ms | 566 ms |
| Cache hit through dnsieve | 0.044 ms | 0.218 ms |

Encrypting the upstream leg costs almost nothing once the HTTP/2
connection is open. Plain UDP to 1.1.1.1 got 7–15 ICMP socket errors per
500 queries on this line; DoH got none (cause not investigated).

Block list download plus parse of the 90,754-name list: 0.47 s on the home
server, 0.57 s on the laptop.

## Limits

* No DNSSEC validation of its own: the DO bit is passed through and answers
  are cached separately, so validation is up to the upstream.
* No DNS-over-TLS (port 853) or DNS-over-QUIC, upstream or downstream.
  DoH served at `/dns-query` is plain HTTP; put a TLS proxy in front of it.
* No regex or wildcard-in-the-middle rules, and no Adblock rules with
  options. Matching is "name and subdomains", which differs from Pi-hole's
  exact gravity matching (Pi-hole needs separate regex rules for that).
* No rate limiting and no response-rate limiting: do not expose it to the
  internet. Run it on a LAN address.
* Statistics live in memory and reset on restart. There is no long-term
  query database (on purpose).
* No DHCP server, no per-client or per-group block lists.
* No coalescing of identical concurrent cache misses yet.
* Benchmarks: one laptop, loopback, closed-loop generator; the single-core
  comparison is still to do.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test           # 36 unit tests + 6 end-to-end tests
```

The end-to-end tests start the real server on loopback sockets in front of
a fake upstream and check blocking, caching (including the client's letter
case being echoed back), TCP, truncation with TCP fallback, upstream
failover, SERVFAIL, FORMERR, DoH GET/POST, the JSON API and token auth.
CI (GitHub Actions, actions pinned to commit SHAs) runs fmt, clippy and the
tests, then builds and smoke-tests a static musl binary.

```
src/wire.rs       DNS wire format: parse, walk records, build answers
src/blocklist.rs  list syntaxes, suffix matching
src/lists.rs      downloading, offline copies
src/cache.rs      sharded TTL-aware LRU, negative caching, serve-stale
src/upstream.rs   UDP/TCP and DoH clients
src/resolver.rs   the decision path for one query
src/server.rs     UDP/TCP loops, startup, reload
src/stats.rs      counters, per-client stats, histograms, Prometheus
src/web.rs        panel, JSON API, DoH endpoint
src/bin/dnsieve-bench.rs  load generator and fake upstream
```

## License

MIT
