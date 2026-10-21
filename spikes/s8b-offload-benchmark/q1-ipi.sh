#!/bin/bash
# Q1 diagnostic (not a timed result): function-call IPIs (RPS) received by
# CPU 2 per forwarded packet, and CPU 2's cycles per packet, for 64-byte UDP
# and 1-stream TCP upload at 80% of A1's saturation, arms A1, A2, A3 (10 s
# each after 5 s). Tests whether the offloaded arms pay one wake-up per
# packet for paced UDP while TCP arrives in bursts.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
revision
trap 's8_down' EXIT
bench_up
ipi() { awk '/^ *IPI1:/ { print $4 }' /proc/interrupts; }   # column of CPU 2
fwd() { nsr cat /proc/net/dev | awk -F'[: ]+' '$2 ~ /^(lan|wana|wanb)$/ { s += $12 } END { print s }'; }
for w in "udp 64 57062605" "tcp 1 1066532650"; do
  # shellcheck disable=SC2086
  set -- $w; wk=$1; shift
  for a in A1 A2 A3; do
    arm "$a" || exit 1
    nsr conntrack -F >/dev/null 2>&1; [ "$ARM" != A2 ] || ft_replace
    gen_start "$wk" 4 18 "$@"
    sleep 5
    i0=$(ipi); p0=$(fwd)
    c=$(perf stat -C "$CPU_ROUTER" -e cycles -x, -- sleep 10 2>&1 >/dev/null | cut -d, -f1)
    i1=$(ipi); p1=$(fwd)
    wait "$GEN_PID"
    echo "$wk $a pkts=$((p1 - p0)) ipi=$((i1 - i0)) ipi_per_pkt=$(awk -v i=$((i1 - i0)) -v p=$((p1 - p0)) 'BEGIN { printf "%.3f", i / p }') cyc_pkt=$(awk -v c="$c" -v p=$((p1 - p0)) 'BEGIN { printf "%.0f", c / p }')"
  done
done
