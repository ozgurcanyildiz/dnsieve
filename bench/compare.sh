#!/usr/bin/env bash
# Throughput/latency comparison: dnsieve vs Pi-hole (FTL) on one machine.
#
# Both servers are pinned to CPUs 0-3, the load generator to CPUs 4-11, so
# they do not compete for cores. Both use the StevenBlack hosts list and the
# same upstream: a local fake (dnsieve-bench --fake-upstream, CPU 12) that
# answers instantly, so Wi-Fi and internet latency stay out of the numbers.
# Every scenario runs 3 times; results go to bench/results/<date>/ and a
# Markdown summary is printed.
#
# Usage: bench/compare.sh            (from the repository root)
# Needs: cargo, docker, taskset.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

SERVER_CPUS=${SERVER_CPUS:-0-3}
CLIENT_CPUS=${CLIENT_CPUS:-4-11}
CONCURRENCY=${CONCURRENCY:-64}
DURATION=${DURATION:-10}
REPEATS=${REPEATS:-3}
OUT=bench/results/$(date +%Y-%m-%d)-cpus-$SERVER_CPUS
mkdir -p "$OUT"

cargo build --release --quiet
BENCH=target/release/dnsieve-bench
FAKE=127.0.0.1:5399

taskset -c 12 "$BENCH" --fake-upstream "$FAKE" 2>/dev/null &
FAKE_PID=$!

docker rm -f dnsieve-bench-pihole >/dev/null 2>&1 || true
echo "starting Pi-hole (port 5301)"
  # FTL keeps every query of the last 24 h in /dev/shm; Docker's default 64 MB
  # fills after ~0.8 M queries and FTL exits, so give it room.
  docker run -d --name dnsieve-bench-pihole --network host --cpuset-cpus "$SERVER_CPUS" --shm-size 2g \
    -e TZ=UTC -e FTLCONF_dns_port=5301 -e FTLCONF_webserver_port=8081 \
    -e FTLCONF_dns_upstreams="127.0.0.1#5399" -e FTLCONF_dns_rateLimit_count=0 \
    -e FTLCONF_dns_listeningMode=ALL -e FTLCONF_webserver_api_password="$(openssl rand -hex 12)" \
    pihole/pihole:latest >/dev/null
sleep 30

echo "starting dnsieve (port 5300)"
taskset -c "$SERVER_CPUS" target/release/dnsieve -c bench/dnsieve.toml >"$OUT/dnsieve.log" 2>&1 &
DNSIEVE=$!
trap 'kill $DNSIEVE $FAKE_PID 2>/dev/null || true; docker rm -f dnsieve-bench-pihole >/dev/null 2>&1 || true' EXIT
sleep 3

rss() { awk '/VmRSS/ {print $2}' "/proc/$1/status"; }
FTL=$(docker top dnsieve-bench-pihole -eo pid,comm | awk '$2=="pihole-FTL" {print $1; exit}')
memory() {
  local shm
  shm=$(docker exec dnsieve-bench-pihole du -sk /dev/shm | cut -f1)
  echo "{\"when\": \"$1\", \"dnsieve_rss_kb\": $(rss $DNSIEVE), \"pihole_ftl_rss_kb\": $(rss "$FTL"), \"pihole_shm_kb\": $shm}" | tee -a "$OUT/memory.jsonl"
}
memory idle

{
  echo "date: $(date -Is)"
  echo "cpu: $(LC_ALL=C lscpu | sed -n 's/^Model name: *//p')"
  echo "kernel: $(uname -r)"
  echo "dnsieve: $(target/release/dnsieve --version)"
  echo "pihole: $(docker exec dnsieve-bench-pihole pihole -v 2>/dev/null | tr '\n' ' ')"
  echo "server cpus: $SERVER_CPUS, client cpus: $CLIENT_CPUS, concurrency: $CONCURRENCY, duration: ${DURATION}s"
} >"$OUT/env.txt"
cat "$OUT/env.txt"

for scenario in resolvable-1000 blocked-1000 mixed-70-30; do
  for server in dnsieve:127.0.0.1:5300 pihole:127.0.0.1:5301; do
    name=${server%%:*}
    addr=${server#*:}
    for i in $(seq "$REPEATS"); do
      taskset -c "$CLIENT_CPUS" "$BENCH" -s "$addr" -n "bench/data/$scenario.txt" \
        -c "$CONCURRENCY" -d "$DURATION" -w 3 --json --label "$name/$scenario/$i" \
        | tee -a "$OUT/throughput.jsonl"
    done
  done
done

# After the runs both hold the same list and a warm cache; Pi-hole also
# keeps every query of the run in memory.
memory after-load

python3 bench/summarize.py "$OUT"
