#!/bin/bash
# Q1 warm-up for churn and the mix (run budget item 2): not a timed run.
# Under the mix (d) and the short connections (c), A1 and A2, samples every
# 5 s for 150 s the router's conntrack entries, offloaded entries and the
# elements of every evidence set (A2), and CPU 2's cycles per 5 s, to find
# when occupancy and turnover are steady (evidence timeout 30 s, TCP
# TIME_WAIT 120 s).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
revision
trap 's8_down' EXIT
bench_up
sample() { # sample T: one line (each takes about 5 s, the perf interval)
  local ev=0
  [ "$ARM" != A2 ] || ev=$(nsr nft -j list ruleset | python3 -c 'import json,sys
print(sum(len(x["set"].get("elem", [])) for x in json.load(sys.stdin)["nftables"]
          if "set" in x and x["set"]["name"].startswith(("so_", "sr_", "seen_"))))')
  echo "t=$1 arm=$ARM ct=$(nsr cat /proc/sys/net/netfilter/nf_conntrack_count) offloaded=$(nsr conntrack -L 2>/dev/null | grep -c OFFLOAD) evidence=$ev cyc5=$(perf stat -C "$CPU_ROUTER" -e cycles -x, -- sleep 5 2>&1 >/dev/null | cut -d, -f1)"
}
for w in "mix 4 52428800 100 2048 R" "conn 100 2048"; do
  for a in A1 A2; do
    arm "$a" || exit 1
    nsr conntrack -F >/dev/null 2>&1; prov_reset
    [ "$ARM" != A2 ] || ft_replace
    log "== $a $w"
    # shellcheck disable=SC2086
    set -- $w; k=$1; shift
    gen_start "$k" 4 160 "$@"
    for t in $(seq 5 5 150); do sample "$t"; done
    wait "$GEN_PID" $GEN_PID2 2>/dev/null
  done
done
