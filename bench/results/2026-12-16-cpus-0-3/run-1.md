# Run 1 (complete), 2026-12-16 06:14 +03

Same script and machine as the raw data in this folder. Its raw JSONL was
deleted by mistake before run 2; this is the summary it printed. Run 2 (the
raw files here) was stopped by hand after the blocked scenario to keep the
laptop cool, and agrees with run 1 within a few percent.

| Scenario | Server | QPS (median) | p50 µs | p99 µs | p99.9 µs | lost | errors |
|---|---|---:|---:|---:|---:|---:|---:|
| blocked-1000 | dnsieve | 806,820 | 71 | 261 | 1025 | 0.000% | 0 |
| blocked-1000 | pihole | 77,039 | 745 | 5095 | 5643 | 0.000% | 0 |
| mixed-70-30 | dnsieve | 708,055 | 76 | 500 | 1536 | 0.000% | 0 |
| mixed-70-30 | pihole | 73,415 | 773 | 7091 | 7651 | 0.000% | 0 |
| resolvable-1000 | dnsieve | 853,067 | 70 | 209 | 563 | 0.000% | 0 |
| resolvable-1000 | pihole | 79,461 | 761 | 2793 | 3285 | 0.000% | 0 |

Memory after run 1 (both hold the list and a warm cache; Pi-hole also
holds the ~6.4 M queries of the run):
`{"dnsieve_rss_kb": 28456, "pihole_ftl_rss_kb": 2265680, "pihole_shm_kb": 567108}`
