#!/bin/bash
# S8b Q4, criterion 3 (scope agreed in review 2026-10-18): what retirements
# cost the gain. Blocks A1 A2 A2R A2R A2 A1 on identical traffic.
#   q4-blocks.sh CELLFILE   (or CELLS=CELLFILE; OUT=output file)
# CELLFILE: one cell per line, "NAME BLOCKS RATE KIND", RATE the retirements
# per second in A2R, KIND decide (criterion 3: the rate must be achieved) or
# explore (a shortfall is an overload observation); A2R (A2 with q4retire.py, inside the router's namespace,
# replaying ft_replace's transaction, prepared once per run, as a daemon's
# prepared `nft -f`).
#
# Traffic, frozen before running: per family 400 TCP connections and 100
# answered UDP flows (s8bhold, both families at once: 1 000 flows), each
# sending one 200-byte message and receiving its echo 10 times per second.
# A run: flows opened (500/s per family), W = 20 s warm-up, the offloaded
# entries counted (off0, rechecked every second for up to 10 s until every
# flow is offloaded; in A2R before the first retirement), A2R's retirements
# started, SETTLE = 5 s later the D = 60 s window (s8bsnap.py --no-lf;
# perf counts every CPU separately, perf and the snapshots on CPU 1, away
# from the client on CPU 0, the router on CPU 2 and the server on CPU 3),
# then the retirements stopped and the offloaded entries counted again
# (off1). TCP retransmissions read right before and after the window. Reset per run as Q1: arm re-applied, conntrack flushed, A2's
# offload objects replaced, path evidence emptied. Every run validated by
# q4sum.py --valid (as Q1, plus: the configured flows all alive, each
# family's TCP exchanges and UDP datagrams in the window within 1% of
# nominal, every flow offloaded before the window in A2/A2R and none in A1,
# no failed retirement, and in a deciding cell the rate achieved within 5%
# with no skipped slot); losses are observations, never reasons to repeat a
# run. Three attempts, then the execution stops; a block counts only when
# its six runs are valid. Resumable, bound to the revision and to the
# configuration (cfg, in every line), raw files per run in OUT.raw/LABEL.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
OUT=${OUT:-/root/spikes/s8/out/q4.txt}
RAW=$OUT.raw
REV=$(head -1 "$S8_DIR/REVISION" 2>/dev/null | sed 's/, synced.*//; s/ /_/g')
HOLD_PORT=9200 TCPF=${TCPF:-400} UDPF=${UDPF:-100} MRATE=10 MSIZE=200 W=${W:-20} SETTLE=5 D=${D:-60}   # overridable only for smoke tests (in cfg)
CFG="tcp:$TCPF,udp:$UDPF,msg:$MRATE,size:$MSIZE,w:$W,settle:$SETTLE,d:$D"
KEY="${REV}|$CFG"
CPU_HARNESS=1
revision
trap 's8_down' EXIT
if [ -f "$OUT.done" ] && grep -qvF "$KEY " "$OUT.done"; then
  echo "REVISION-MISMATCH: $OUT.done was written at another revision or configuration (now $KEY)"; exit 1
fi
bench_up
ip netns exec "$P-i" taskset -c "$CPU_SERVER" "$S8B_DIR/bin/s8bhold" serve "[::]:$HOLD_PORT" >/dev/null 2>&1 &
sleep 0.5
tune_report
echo "# q4 cfg $CFG (per family; $MRATE messages/s of $MSIZE B per flow, echoed)"
mapfile -t CELLS < <(grep -v '^#' "${1:-$CELLS}" | grep .)
[ "${#CELLS[@]}" -gt 0 ] || { echo "NO-CELLS in ${1:-$CELLS}"; exit 1; }
mkdir -p "$RAW"

offloaded() { nsr conntrack -L 2>/dev/null | grep -c OFFLOAD; }
retrans() { # "c=N i=N": TcpRetransSegs of client and server namespaces
  echo "c=$(nsc nstat -asz TcpRetransSegs | awk '/RetransSegs/{print $2}') i=$(ip netns exec "$P-i" nstat -asz TcpRetransSegs | awk '/RetransSegs/{print $2}')"
}
# q4_measure LABEL ARM RATE KIND: one run, one line (q4sum.py)
q4_measure() {
  local label=$1 a=$2 rate=$3 kind=$4 g4 g6 rp="" pp
  nsr conntrack -F >/dev/null 2>&1; prov_reset
  local l0 n0 c0; l0=$(leaks); n0=$(retrans); c0=$(conds)
  [ "$a" = A1 ] || ft_replace
  rm -f "$RUN"/q4.* "$RUN/ctl" "$RUN/ack" "$RUN/perf.txt"
  local dur=$((W + 10 + SETTLE + D + 5))
  nsc taskset -c "$CPU_CLIENT" "$S8B_DIR/bin/s8bhold" client "$SERVER4:$HOLD_PORT" --tcp "$TCPF" --udp "$UDPF" --rate "$MRATE" --duration "$dur" --size "$MSIZE" --seconds "$RUN/q4.sec4" >"$RUN/q4.gen4" 2>&1 & g4=$!
  nsc taskset -c "$CPU_CLIENT" "$S8B_DIR/bin/s8bhold" client "[$SERVER6]:$HOLD_PORT" --tcp "$TCPF" --udp "$UDPF" --rate "$MRATE" --duration "$dur" --size "$MSIZE" --seconds "$RUN/q4.sec6" >"$RUN/q4.gen6" 2>&1 & g6=$!
  sleep "$W"
  local off0 ow=0; off0=$(offloaded)
  while [ "$a" != A1 ] && [ "$off0" -lt $((2 * (TCPF + UDPF))) ] && [ "$ow" -lt 10 ]; do sleep 1; ow=$((ow + 1)); off0=$(offloaded); done
  if [ "$a" = A2R ]; then
    ft_replace_text >"$RUN/q4.retire.nft"
    ip netns exec "$P-r" taskset -c "$CPU_HARNESS" python3 "$S8B_DIR/q4retire.py" --rate "$rate" --file "$RUN/q4.retire.nft" --log "$RUN/q4.retlog" & rp=$!
  fi
  sleep "$SETTLE"
  mkfifo "$RUN/ctl" "$RUN/ack"
  local nw0; nw0=$(retrans)
  taskset -c "$CPU_HARNESS" perf stat -C 0-3 -A -e cycles,instructions -x, -D -1 --control "fifo:$RUN/ctl,$RUN/ack" -o "$RUN/perf.txt" -- sleep $((D + 60)) 2>/dev/null &
  pp=$!
  taskset -c "$CPU_HARNESS" python3 "$S8B_DIR/s8bsnap.py" --no-lf --ctl "$RUN/ctl" --ack "$RUN/ack" --secs "$D" --pids "$HOLD_R" "$HOLD_C" "$HOLD_I" >"$RUN/q4.snap"
  local nw1; nw1=$(retrans)
  [ -z "$rp" ] || { kill -TERM "$rp"; wait "$rp" 2>/dev/null; }
  local off1; off1=$(offloaded)
  pkill -INT -P "$pp" -x sleep; wait "$pp" 2>/dev/null
  wait "$g4" "$g6" 2>/dev/null
  local c1 l1 n1; c1=$(conds); l1=$(leaks); n1=$(retrans)
  mkdir -p "$RAW/$label"
  cp "$RUN/q4.snap" "$RUN/perf.txt" "$RUN/q4.gen4" "$RUN/q4.gen6" "$RUN/q4.sec4" "$RUN/q4.sec6" "$RAW/$label/"
  [ -z "$rp" ] || cp "$RUN/q4.retlog" "$RUN/q4.retire.nft" "$RAW/$label/"
  python3 "$S8B_DIR/q4sum.py" --label "$label" --arm "$a" --rate "$rate" --kind "$kind" --cfg "$CFG" --snap "$RUN/q4.snap" --perf "$RUN/perf.txt" \
    --gen "$RUN/q4.gen4" "$RUN/q4.gen6" --sec "$RUN/q4.sec4" "$RUN/q4.sec6" --c0 "$c0" --c1 "$c1" --prov "$(prov_check)" \
    --off0 "$off0" --off-wait "$ow" --off1 "$off1" --nstat0 "$n0" --nstat1 "$n1" --nw0 "$nw0" --nw1 "$nw1" \
    --retlog "$( [ -z "$rp" ] || echo "$RUN/q4.retlog")" --leak "$l0 $l1"
}
done_label() { [ -f "$OUT.done" ] && grep -qxF "$KEY $1" "$OUT.done"; }
block() { # block CELLLINE K
  local name blocks rate kind a pos=0 tries why line mrc vrc arm_a
  read -r name blocks rate kind <<<"$1"
  case $kind in decide|explore) ;; *) echo "BAD-CELL $1"; exit 1 ;; esac
  local base="blk-$name-b$2"
  done_label "$base" && return
  local part=$OUT.part; : >"$part"
  for a in A1 A2 A2R A2R A2 A1; do
    pos=$((pos + 1))
    local label=$base-$pos
    tries=0
    while :; do
      arm_a=$a; [ "$a" = A2R ] && arm_a=A2
      arm "$arm_a" || exit 1
      [ "$(ruleset_check)" = clean ] || { echo "RULESET-NOT-CLEAN $label"; exit 1; }
      line=$(q4_measure "$label" "$a" "$rate" "$kind"); mrc=$?
      why=$(printf '%s\n' "$line" | python3 "$S8B_DIR/q4sum.py" --valid --dur "$D"); vrc=$?
      [ "$mrc" = 0 ] || why="measure-rc=$mrc $why"
      [ "$vrc" = 0 ] || why="validator-rc=$vrc $why"
      [ -z "$why" ] && break
      echo "$(date +%FT%T) $why :: $line" >>"$OUT.invalid"
      mv "$RAW/$label" "$RAW/$label.invalid-$tries" 2>/dev/null
      tries=$((tries + 1))
      [ "$tries" -lt 3 ] || { echo "GIVING-UP $label: $why"; exit 1; }
    done
    printf '%s\n' "$line" | grep '^label=' >>"$part"
  done
  cat "$part" >>"$OUT"; rm -f "$part"
  echo "$KEY $base" >>"$OUT.done"
  log "block $base done"
}
for c in "${CELLS[@]}"; do
  read -r _ blocks _ <<<"$c"
  for k in $(seq 1 "$blocks"); do block "$c" "$k"; done
done
