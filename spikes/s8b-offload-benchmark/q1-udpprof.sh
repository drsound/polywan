#!/bin/bash
# Q1 diagnostic (not a timed result): why the 64-byte UDP gain is low.
# UDP 64 bytes at 80% of A1's saturation, v4: one measured run per arm
# (5 s warm-up, 20 s window), then a CPU-2 profile (perf record, 10 s) of
# the same traffic per arm, top symbols, and the flowtable entry.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
revision
trap 's8_down' EXIT
bench_up
for a in A1 A2 A3 A0; do
  arm "$a" || exit 1
  measure "udpprof-$a" udp 4 5 20 64 57062605
done
for a in A1 A2 A3 A0; do
  arm "$a" || exit 1
  nsr conntrack -F >/dev/null 2>&1; [ "$ARM" != A2 ] || ft_replace
  gen_start udp 4 25 64 57062605
  sleep 8
  log "== $a conntrack: $(nsr conntrack -L -p udp 2>/dev/null | grep -c .) udp entries, $(nsr conntrack -L -p udp 2>/dev/null | grep -c OFFLOAD) offloaded"
  nsr conntrack -L -p udp 2>/dev/null | head -3 | sed 's/^/#   /'
  perf record -q -C "$CPU_ROUTER" -e cycles -g -o "$RUN/p-$a.data" -- sleep 10 >/dev/null 2>&1
  wait "$GEN_PID"
  log "== $a top symbols (CPU 2, cycles)"
  perf report -i "$RUN/p-$a.data" --stdio --no-children --sort sym 2>/dev/null | grep -E "^ +[0-9]" | head -40
  log "== $a top call chains into the hottest symbols"
  perf report -i "$RUN/p-$a.data" --stdio --children --sort sym 2>/dev/null | grep -E "^ +[0-9]" | head -40
done
