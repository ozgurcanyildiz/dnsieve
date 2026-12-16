# Upstream latency on the home server (2026-12-16 06:23 +03)

dnsieve runs in Docker on the home server (Intel 4-core, wired to a home fibre line), `udp_workers = 1`, upstreams
`https://1.1.1.1/dns-query` then `https://dns.quad9.net/dns-query`.
`dnsieve-bench --once -c 4 -t 3000` sends each of 500 names once, from the
server itself, to the LAN address. Names: Tranco top-3000 names that
resolve, not used in any other run.

Because 1.1.1.1 caches too, whichever path asks second gets warmer answers,
so the order was run both ways with a fresh name set each time:

| Run | Path | p50 | p90 | p99 | failed |
|---|---|---:|---:|---:|---:|
| A, 1st | direct UDP to 1.1.1.1 | 48.6 ms | 155.9 ms | 1047 ms | 7 socket errors |
| A, 2nd | dnsieve → DoH 1.1.1.1 (cache miss) | 21.2 ms | 101.1 ms | 487.9 ms | 0 |
| A, 3rd | dnsieve, same names (cache hit) | 0.044 ms | 0.065 ms | 0.218 ms | 0 |
| B, 1st | dnsieve → DoH 1.1.1.1 (cache miss) | 21.0 ms | 120.4 ms | 530.4 ms | 0 |
| B, 2nd | direct UDP to 1.1.1.1 | 20.3 ms | 128.2 ms | 566.3 ms | 15 socket errors |

Reading: with the same cache state (B) a cache miss through dnsieve over
DoH costs about what plain UDP does (21.0 vs 20.3 ms median): the HTTP/2
connection is reused, so there is no TLS handshake per query. "Socket
errors" are ICMP errors returned to plain UDP queries on this line; the
DoH path had none. The cause was not investigated.
