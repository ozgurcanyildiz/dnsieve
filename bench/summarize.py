"""Turns bench/results/<date>/throughput.jsonl into a Markdown table
(median of the repeats for every server and scenario)."""

import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

out = Path(sys.argv[1])
runs = defaultdict(list)
for line in (out / "throughput.jsonl").read_text().splitlines():
    r = json.loads(line)
    server, scenario, _ = r["label"].split("/")
    runs[(scenario, server)].append(r)

lines = [
    "| Scenario | Server | QPS (median) | p50 µs | p99 µs | p99.9 µs | lost | errors |",
    "|---|---|---:|---:|---:|---:|---:|---:|",
]
for (scenario, server), rs in sorted(runs.items()):
    med = lambda k: statistics.median(r[k] for r in rs)  # noqa: E731
    lost = sum(r["lost"] for r in rs)
    errors = sum(r.get("errors", 0) for r in rs)
    sent = sum(r["sent"] for r in rs)
    lines.append(
        f"| {scenario} | {server} | {med('qps'):,.0f} | {med('p50_us'):.0f} | "
        f"{med('p99_us'):.0f} | {med('p999_us'):.0f} | {lost / sent:.3%} | {errors} |"
    )
table = "\n".join(lines)
(out / "summary.md").write_text(table + "\n")
print(table)
