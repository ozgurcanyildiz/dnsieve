# Benchmark name lists

* `resolvable-1000.txt`: the first 1,000 names of the Tranco top list
  (downloaded 2026-12-16) that are not on the StevenBlack list and returned
  an A record from 1.1.1.1 twice in a row.
* `blocked-1000.txt`: 1,000 names drawn at random (seed 42) from the
  StevenBlack hosts list.
* `mixed-70-30.txt`: 700 from the first file and 300 from the second,
  shuffled.
* `cold-500.txt`: Tranco ranks ~2,000-2,500 not on the block list (not
  checked for resolving; 8 return NXDOMAIN). `cold-500-b.txt`: 500 other
  resolvable Tranco names. Both used once each for the cache-miss latency
  runs on the home server.

Tranco: https://tranco-list.eu/ (Le Pochat et al., NDSS 2019).
StevenBlack hosts: https://github.com/StevenBlack/hosts.
