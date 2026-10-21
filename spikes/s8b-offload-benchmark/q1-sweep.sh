#!/bin/bash
# Q1 saturation sweep (S8b run budget, item 3): arm A1, stepped target
# rates per workload and family, one measured run per step (5 s warm-up,
# 10 s window). Every observable of the router-limited / endpoint-limited
# rule is in each line (CPU busy and softirq per CPU, softnet drops and
# squeezes, the generator's achieved and delivered rate, loss). Analysed by
# q1-sat.py; the saturation definition is fixed in the spike plan.
#   SERIES: subset of the series names below (default all)
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
revision
trap 's8_down' EXIT
bench_up
tune_report
arm A1 || exit 1
log "== A1 ruleset: $(ruleset_check)"
M=1000000
tcp_steps="200 400 600 800 1000 1300 1700 2200 3000"
udp64_kpps="20 40 60 80 100 130 170 220 300 400"
udp512_kpps="10 20 30 40 60 80 100 130 170 220 300"
series() {
  local f
  for f in 4 6; do
    for n in 1 4 16; do echo "tcp-$n-up $f"; echo "tcp-$n-R $f"; done
    echo "udp-64 $f"; echo "udp-512 $f"
  done
}
series | while read -r s f; do
  [ -z "${SERIES:-}" ] || case " $SERIES " in *" $s "*) ;; *) continue ;; esac
  case $s in
    tcp-*) n=${s#tcp-}; n=${n%-*}; d=${s##*-}
           for r in $tcp_steps; do measure "sweep-$s-v$f-${r}M" tcp "$f" 5 10 "$n" $((r * M)) $( [ "$d" = R ] && echo R ); done ;;
    udp-64)  for k in $udp64_kpps; do measure "sweep-$s-v$f-${k}k" udp "$f" 5 10 64 $((k * 1000 * 64 * 8)); done ;;
    udp-512) for k in $udp512_kpps; do measure "sweep-$s-v$f-${k}k" udp "$f" 5 10 512 $((k * 1000 * 512 * 8)); done ;;
  esac
done
