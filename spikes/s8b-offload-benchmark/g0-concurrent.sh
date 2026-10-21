#!/bin/bash
# G0 part 3: concurrent insertion during the retirement (ft_replace).
# Connections with traffic in both directions (answered UDP and echoing
# TCP, both families, offloaded) while the retirement runs; the same
# transaction installs a postrouting drop of the reply direction, ahead of
# the evidence chain. After the commit no reply can record evidence, so an
# admission of these connections after the commit (by original-direction
# packets) proves that evidence recorded before the retirement survived it.
# Admissions are counted by a return probe on flow_offload_add (returns of
# 0 only), timestamped on CLOCK_MONOTONIC (trace_clock mono) and compared
# with the commit's completion. Control: the same retirement keeping the
# sets (FT_KEEPSETS=1) must show the admissions, proving the detector works.
# ROUNDS (default 10) per family for the test, CROUNDS (default 3) control.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../s8-flow-offload/s8lib.sh"
revision
TR=/sys/kernel/tracing
probe_off() {
  echo 0 > "$TR/events/s8b/enable" 2>/dev/null
  echo '-:s8b/fadd' >> "$TR/kprobe_events" 2>/dev/null; true
}
trap 'probe_off; s8_down' EXIT
DEVS="lan, wana, wanb, wanc"
ROUNDS=${ROUNDS:-10} CROUNDS=${CROUNDS:-3} NFLOWS=${NFLOWS:-4}
FT_RETIRE=replace

probe_off
echo 'r:s8b/fadd flow_offload_add ret=$retval:s32' >> "$TR/kprobe_events"
echo mono > "$TR/trace_clock"
echo 'ret == 0' > "$TR/events/s8b/fadd/filter"
echo 1 > "$TR/events/s8b/enable"
echo 1 > "$TR/tracing_on"
mono() { python3 -c 'import time; print(f"{time.monotonic():.6f}")'; }
# adds_after T: successful flow_offload_add returns traced after T (mono seconds)
adds_after() { awk -v t="$1" '/fadd:/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+\.[0-9]+:$/) { x = $i; sub(/:$/, "", x); if (x + 0 > t) n++ } } END { print n + 0 }' "$TR/trace"; }

DROP='table inet s8drop {
  chain p { type filter hook postrouting priority 0; policy accept; ct direction reply oifname "lan" drop; }
}'

s8_up veth
round() { # round FAM KEEPSETS TAG
  local f=$1 keep=$2 tag=$3 k p ports=() names=() n0 t1 adds off=0 all
  layout_h "$f"; s8_nft; ft_up "$DEVS"; balance "$f" 1
  for k in $(seq 1 "$NFLOWS"); do
    for pr in tcp udp; do
      FLOW_PERIOD=0.01 flow_start "c-$f-$tag-$k-$pr" "$f" out "$pr"
      ports+=("$FLOW_PORT"); names+=("c-$f-$tag-$k-$pr")
    done
  done
  sleep 2
  all=0; for p in "${ports[@]}"; do ct_of "$f" "$p" | grep -q '^offload=1' && all=$((all + 1)); done
  check "v$f $tag: all ${#ports[@]} connections offloaded before the retirement" "^${#ports[@]}$" "$all"
  echo > "$TR/trace"
  FT_KEEPSETS=$keep FT_EXTRA=$DROP ft_replace; t1=$(mono)
  sleep 3
  adds=$(adds_after "$t1")
  for p in "${ports[@]}"; do ct_of "$f" "$p" | grep -q '^offload=1' && off=$((off + 1)); done
  obs "v$f $tag: successful admissions after the commit $adds, connections offloaded 3 s later $off of ${#ports[@]}"
  if [ "$keep" = 1 ]; then
    check "v$f $tag (control, sets kept): the connections are admitted again" "^[1-9][0-9]* ${#ports[@]}$" "$adds $off"
  else
    check "v$f $tag: no admission after the commit, nothing offloaded" "^0 0$" "$adds $off"
  fi
  for k in "${!ports[@]}"; do flow_end "${names[$k]}" "${ports[$k]}"; done
  nsr nft delete table inet s8drop
}
for f in 4 6; do
  log "== v$f concurrent insertion, $ROUNDS rounds, control $CROUNDS rounds"
  for r in $(seq 1 "$CROUNDS"); do round "$f" 1 "control-$r"; done
  for r in $(seq 1 "$ROUNDS"); do round "$f" 0 "round-$r"; done
done
summary
