#!/bin/bash
# S8b Q5, criterion 4 (scope agreed in review 2026-10-18): the routing
# interval under load, with a watcher like the daemon's (s8bwatch).
#   q5-interval.sh   (on the Pi, nothing else running; PHASE=func|explore|validate,
#                     OUT=output file, DELAY_MS for validate, RUNS (300))
# Bench as Q4 in arm A2 (shape S, production rules); background load for the
# whole phase: Q4's 1 000 flows (s8bhold, both families, 10 messages/s each)
# and four TCP upload streams at Q1's a4up-50-v4 rate (635.5 Mb/s, v4); the
# phase starts only when every background flow is offloaded, and every 20
# attempts the background processes must be alive and every flow still
# offloaded, else the execution stops. s8bwatch runs inside the router
# namespace on CPU 1 (READY awaited), retiring with the prepared ft_replace
# transaction. Time synchronisation is stopped for the phase (captures are
# timestamped in CLOCK_REALTIME, the watcher and the inserting program in
# CLOCK_MONOTONIC; the offset is recorded around every attempt).
#
# One attempt (as S8a's t3 interval): the watcher idle first; a destination
# from 100 addresses the internet answers; outgoing packets to it captured
# on wana and wanb (tcpdump's closing statistics kept); a paced sender (1 000
# sequence-numbered UDP datagrams per second for 4 s, answered by the
# internet's echo; successful and failed sends counted); after 2 s the
# flow's entry must be offloaded, through a or b as balancing chose; a
# program inside the router namespace records CLOCK_MONOTONIC before and
# after `ip route add DST via GW dev UPLINK` through the other uplink; the
# interval runs from the command's return to the last packet leaving
# through the flow's first uplink (q5sum.py). Captures never set
# promiscuous mode (-p): a promiscuity change is a link notification, and
# the watcher retires on every link notification (a daemon must filter
# them). Then the route and the entry are deleted
# and the watcher must become idle again. Raw captures are kept for every
# attempt whose outcome is not ok or whose interval is not under 50 ms.
#
# q5sum.py --check classifies each attempt: a measurement failure is logged
# with its reasons and repeated (three in a row stop the execution); a
# system outcome (ok, no-retirement, retirement-failed, no-switch, no-event)
# is a valid observation and stays in the distribution; a lost notification
# (OVERRUN) stops the campaign. Attempt labels are unique (PREFIX-aN); a
# resumed execution must have the same revision, phase and delay (OUT.key).
#
# Phases:
#   func      functional checks of the watcher (Q1 final review,
#             finding 6; Q5 design review, finding 6): a foreign nftables
#             change retires once and the retirement's own notification is
#             recognised; no retirement without a foreign event; an event
#             during a retirement gets exactly one follow-up, after the
#             first's completion (three trials, at least one with the second
#             event demonstrably during the first retirement); a new
#             neighbour or a state change with the same address does not
#             retire, a new address does. Exit status 1 on any FAIL.
#   explore   10 attempts per family at each coalescing delay, 0 and 5 ms.
#             Rule (frozen before running): DELAY 0 unless, at 0 ms, more
#             than half the attempts of a family start two or more
#             retirements for one insertion; then 5 ms. A simple batching
#             policy, not an optimisation.
#   validate  RUNS valid observations per family at DELAY_MS, resumable.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
PHASE=${PHASE:?PHASE=func|explore|validate}
OUT=${OUT:-/root/spikes/s8/out/q5-$PHASE.txt}
RUNS=${RUNS:-300}
REV=$(head -1 "$S8_DIR/REVISION" 2>/dev/null | sed 's/, synced.*//; s/ /_/g')
KEY="$REV|$PHASE|delay=${DELAY_MS:-explore}|runs=$RUNS"
L=$OUT.d; mkdir -p "$L"
if [ -f "$OUT.key" ] && [ "$(cat "$OUT.key")" != "$KEY" ]; then
  echo "REVISION-MISMATCH: $OUT was started as $(cat "$OUT.key"), now $KEY"; exit 1
fi
echo "$KEY" >"$OUT.key"
revision
timesync_restore() { systemctl start systemd-timesyncd 2>/dev/null; }
trap 'timesync_restore; s8_down' EXIT
systemctl stop systemd-timesyncd
bench_up
ip netns exec "$P-i" taskset -c "$CPU_SERVER" "$S8B_DIR/bin/s8bhold" serve "[::]:9200" >/dev/null 2>&1 &
sleep 0.5
tune_report
echo "# q5 key $KEY; timesyncd $(systemctl is-active systemd-timesyncd)"
arm A2 || exit 1
ft_replace
ft_replace_text >"$RUN/q5.retire.nft"
echo "# retirement transaction sha256 $(sha256sum <"$RUN/q5.retire.nft" | cut -c1-16)"
# background load for the whole phase
ip netns exec "$P-c" taskset -c "$CPU_CLIENT" "$S8B_DIR/bin/s8bhold" client "$SERVER4:9200" --tcp 400 --udp 100 --rate 10 --duration 14400 --size 200 >"$L/bg-hold4.json" 2>&1 & BG1=$!
ip netns exec "$P-c" taskset -c "$CPU_CLIENT" "$S8B_DIR/bin/s8bhold" client "[$SERVER6]:9200" --tcp 400 --udp 100 --rate 10 --duration 14400 --size 200 >"$L/bg-hold6.json" 2>&1 & BG2=$!
ip netns exec "$P-c" taskset -c "$CPU_CLIENT" iperf3 -c "$SERVER4" -p 5201 -t 14400 -P 4 -b $((635506429 / 4)) --forceflush >"$L/bg-iperf.txt" 2>&1 & BG3=$!
BG_FLOWS=1004   # 1 000 s8bhold flows and four iperf3 data streams
offloaded() { nsr conntrack -L 2>/dev/null | grep -c OFFLOAD; }
# background_ok: processes alive and at least 98% of the flows flagged
# offloaded within 5 s (after an attempt's two retirements each flow is
# re-admitted by its next exchange). Not 100%: a route change followed by a
# retirement can leave a connection forwarded by the new flowtable without
# IPS_OFFLOAD (6.18: destroying the old flowtable tears its already torn-down
# entry down again, and flow_offload_teardown clears the bit
# unconditionally); such a flow is still accelerated but not flagged.
background_ok() {
  local i
  kill -0 "$BG1" "$BG2" "$BG3" 2>/dev/null || return 1
  for i in $(seq 1 10); do [ "$(offloaded)" -ge $((BG_FLOWS * 98 / 100)) ] && return 0; sleep 0.5; done
  echo "# background flows not offloaded:" >&2
  nsr conntrack -L 2>/dev/null | grep -E "dport=(9200|5201) " | grep -v OFFLOAD | sed 's/^/#   /' >&2
  return 1
}
sleep 15
echo "# background: offloaded entries $(offloaded) (expected >= $BG_FLOWS)"
[ "$(offloaded)" -ge "$BG_FLOWS" ] || { echo "BACKGROUND-NOT-READY"; exit 1; }
# the kernel keeps slewing the clock for a while after timesyncd stops:
# wait (up to 10 min) until the realtime-monotonic offset moves by less
# than 5 us in 10 s
for i in $(seq 1 60); do
  o0=$(python3 -c 'import time; print(time.time() - time.monotonic())'); sleep 10
  o1=$(python3 -c 'import time; print(time.time() - time.monotonic())')
  awk -v a="$o0" -v b="$o1" 'BEGIN { d = (b - a) * 1e6; exit !(d < 5 && d > -5) }' && break
done
echo "# clock offset stable after $((10 * i)) s (last change $(awk -v a="$o0" -v b="$o1" 'BEGIN { printf "%.1f", (b - a) * 1e6 }') us in 10 s)"

CPU_HARNESS=1
WPID=""
Q5_N=0
watch_start() { # watch_start DELAY_MS LOG: until READY (5 s)
  local i
  watch_stop
  ip netns exec "$P-r" taskset -c "$CPU_HARNESS" "$S8B_DIR/bin/s8bwatch" --file "$RUN/q5.retire.nft" --delay-ms "$1" --log "$2" & WPID=$!
  for i in $(seq 1 50); do grep -q " READY$" "$2" 2>/dev/null && return 0; sleep 0.1; done
  echo "WATCHER-NOT-READY"; exit 1
}
watch_stop() { [ -z "$WPID" ] || { kill "$WPID" 2>/dev/null; wait "$WPID" 2>/dev/null; WPID=""; }; }
# gw FAM UPLINK, dev UPLINK: the covering route's next hop through a or b
gw() { case $1$2 in 4a) echo 192.0.2.1 ;; 4b) echo 198.51.100.1 ;; *) echo fe80::1 ;; esac; }
dev() { [ "$1" = a ] && echo wana || echo wanb; }
mono() { python3 -c 'import time; print(f"{time.monotonic():.6f}")'; }
moffset() { python3 -c 'import time; print(f"{time.time() - time.monotonic():.6f}")'; }
# watcher_idle LOG: up to 5 s until every SUBMIT has its DONE and 0.3 s passed without a line
watcher_idle() {
  local i
  for i in $(seq 1 50); do
    python3 - "$1" <<'EOF' && return 0
import sys, time
s = d = 0; last = 0.0
for l in open(sys.argv[1]):
    f = l.split()
    if len(f) > 1:
        last = max(last, float(f[0]))
        s += f[1] == "SUBMIT"; d += f[1] == "DONE"
sys.exit(0 if s == d and time.monotonic() - last > 0.3 else 1)
EOF
    sleep 0.1
  done
  return 1
}
# q5_run FAM DELAY LABEL WLOG N: one attempt, one line (q5sum.py). N is the
# execution's attempt counter, kept by the caller (q5_run runs in a command
# substitution): source port 42000 + N, destinations cycling over 100
# addresses the internet answers, away from the servers (.10) and the probe
# targets (.101-.120).
q5_run() {
  local f=$1 delay=$2 label=$3 wlog=$4 n=$5 p d ca cb ta tb snd c0 ins eo fl del_t idle=1 from to
  fl=$(fam_flag "$f")
  p=$((42000 + n % 20000))
  [ "$f" = 4 ] && d=198.18.100.$((130 + n % 100)) || d=2001:db8:100::1:$((130 + n % 100))
  ca=$L/$label.a.pcap; cb=$L/$label.b.pcap; rm -f "$L/$label".*
  watcher_idle "$wlog" || idle=0
  ip netns exec "$P-r" tcpdump -p -Q out -n -U --time-stamp-precision=nano -i wana -w "$ca" "udp and dst port 7 and dst host $d" 2>"$L/$label.a.err" & ta=$!
  ip netns exec "$P-r" tcpdump -p -Q out -n -U --time-stamp-precision=nano -i wanb -w "$cb" "udp and dst port 7 and dst host $d" 2>"$L/$label.b.err" & tb=$!
  sleep 0.5
  ip netns exec "$P-c" taskset -c "$CPU_CLIENT" python3 "$RUN/s8push.py" seq "$d" --sport "$p" --rate 1000 --duration 4 >"$L/$label.snd" 2>&1 & snd=$!
  sleep 2
  c0=$(ct_of "$f" "$p" udp "$d" 7)
  # the flow's uplink (balanced: a or b); the covering route goes through the other
  case $c0 in *field=0x2*) from=b to=a ;; *) from=a to=b ;; esac
  ins=$(ip netns exec "$P-r" python3 - "$fl" "$d" "$(gw "$f" "$to")" "$(dev "$to")" <<'EOF'
import subprocess, sys, time
fl, d, gw, dev = sys.argv[1:5]
o0 = time.time() - time.monotonic()
m0 = time.monotonic()
rc = subprocess.run(["ip", fl, "route", "add", d, "via", gw, "dev", dev]).returncode
m1 = time.monotonic()
o1 = time.time() - time.monotonic()
print(f"{m0:.6f} {m1:.6f} {o0:.6f} {o1:.6f} {rc}")
EOF
)
  wait "$snd"; sleep 1   # the captures read every packet still buffered before they stop
  eo=$(moffset)
  kill -INT "$ta" "$tb" 2>/dev/null; wait "$ta" "$tb" 2>/dev/null
  python3 "$S8_DIR/s8push.py" pcap "$ca" >"$L/$label.a" && python3 "$S8_DIR/s8push.py" pcap "$cb" >"$L/$label.b" || { echo "label=$label decode=fail"; return 1; }
  del_t=$(mono)
  nsr ip "$fl" route del "$d" via "$(gw "$f" "$to")" dev "$(dev "$to")"
  nsr conntrack -D -f "ipv$f" -p udp --sport "$p" --dst "$d" --dport 7 >/dev/null 2>&1
  watcher_idle "$wlog" || idle=0
  python3 "$S8B_DIR/q5sum.py" --label "$label" --fam "$f" --delay "$delay" --from "$from" --a "$L/$label.a" --b "$L/$label.b" \
    --cap-a "$(cat "$L/$label.a.err")" --cap-b "$(cat "$L/$label.b.err")" --sender "$(cat "$L/$label.snd")" \
    --ins "$ins" --end-off "$eo" --del-t "$del_t" --watch "$wlog" --ct "$c0" --idle "$idle"
}
# runs FAM DELAY N PREFIX WLOG: N valid observations (resumable: valid lines already in OUT count)
runs() {
  local f=$1 delay=$2 n=$3 pre=$4 wlog=$5 have bad=0 line cls rc att oc iv
  have=$(cat "$OUT" 2>/dev/null | grep -c "^label=$pre-a")
  while [ "$have" -lt "$n" ]; do
    att=$(( $(cat "$OUT.attempts" 2>/dev/null || echo 0) + 1 )); echo "$att" >"$OUT.attempts"
    Q5_N=$((Q5_N + 1))
    if [ $((Q5_N % 20)) = 0 ]; then background_ok || { echo "BACKGROUND-FAILED at $pre-a$att: offloaded $(offloaded)"; exit 1; }; fi
    line=$(q5_run "$f" "$delay" "$pre-a$att" "$wlog" "$Q5_N"); rc=$?
    cls=$(printf '%s\n' "$line" | python3 "$S8B_DIR/q5sum.py" --check)
    [ "$rc" = 0 ] || cls="invalid run-rc=$rc ${cls#* }"
    case $cls in
      valid)
        printf '%s\n' "$line" >>"$OUT"; have=$((have + 1)); bad=0
        oc=$(printf '%s' "$line" | sed -n 's/.* outcome=\([^ ]*\).*/\1/p'); iv=$(printf '%s' "$line" | sed -n 's/.* interval_ms=\([^ ]*\).*/\1/p')
        # raw captures kept only for attempts that are not ok or not under 50 ms
        if [ "$oc" = ok ] && awk -v v="$iv" 'BEGIN { exit !(v + 0 < 50) }'; then rm -f "$L/$pre-a$att".*.pcap; fi ;;
      stop*) echo "$(date +%FT%T) $cls :: $line" >>"$OUT.invalid"; echo "STOP $pre-a$att: $cls"; exit 1 ;;
      *) echo "$(date +%FT%T) $cls :: $line" >>"$OUT.invalid"; bad=$((bad + 1))
         [ "$bad" -lt 3 ] || { echo "GIVING-UP $pre-a$att: $cls"; exit 1; } ;;
    esac
  done
  log "$pre: $n valid observations"
}

case $PHASE in
func)
  W=$L/watch-func.log; watch_start 0 "$W"
  : >"$L/func-marks"
  mark() { echo "$(mono) $*" >>"$L/func-marks"; }
  mark F1-foreign-nft; nsr nft add table inet q5foreign; watcher_idle "$W"
  mark F1-cleanup; nsr nft delete table inet q5foreign; watcher_idle "$W"
  mark F2-quiet; sleep 5
  for r in 1 2 3; do
    mark "F3-during-$r"
    nsr ip -4 route add 198.18.200.$r via 198.51.100.1 dev wanb
    sleep 0.02
    nsr ip -4 route add 198.18.201.$r via 198.51.100.1 dev wanb
    watcher_idle "$W"
    mark "F3-cleanup-$r"
    nsr ip -4 route del 198.18.200.$r via 198.51.100.1 dev wanb; nsr ip -4 route del 198.18.201.$r via 198.51.100.1 dev wanb
    watcher_idle "$W"
  done
  mark F4-neigh-add; nsr ip neigh add 192.0.2.77 lladdr 02:00:00:00:00:01 dev wana nud permanent; watcher_idle "$W"
  mark F4-neigh-state; nsr ip neigh change 192.0.2.77 lladdr 02:00:00:00:00:01 dev wana nud noarp; watcher_idle "$W"
  mark F4-neigh-lladdr; nsr ip neigh replace 192.0.2.77 lladdr 02:00:00:00:00:02 dev wana nud permanent; watcher_idle "$W"
  mark F4-cleanup; nsr ip neigh del 192.0.2.77 dev wana; watcher_idle "$W"
  mark end
  watch_stop
  python3 - "$W" "$L/func-marks" <<'EOF' | tee "$OUT"
import sys
log = [l.split() for l in open(sys.argv[1]) if len(l.split()) > 1 and l.split()[1] not in ("START", "READY")]
marks = [(float(l.split()[0]), l.split()[1]) for l in open(sys.argv[2])]
res = {}
for (t0, name), (t1, _) in zip(marks, marks[1:]):
    seg = [x for x in log if t0 <= float(x[0]) < t1]
    res[name] = seg
    print(f"OBS {name}: " + " ".join(f"{x[1]}:{x[2] if len(x) > 2 else ''}" for x in seg))
n = lambda seg, k: sum(1 for x in seg if x[1] == k)
fails = 0
def ok(c, what):
    global fails
    fails += not c
    print(("PASS " if c else "FAIL ") + what)
f1 = res["F1-foreign-nft"]
ok(any(x[1] == "EV" and x[2] == "nftgen" for x in f1) and n(f1, "SUBMIT") == 1, "F1 a foreign nftables transaction retires once")
ok(n(f1, "OWN") >= 1 and n(f1, "DONE") == 1, "F1 the retirement completes and its own generation notification is recognised by PID")
ok(n(res["F2-quiet"], "SUBMIT") == 0 and n(res["F2-quiet"], "EV") == 0, "F2 no retirement without a foreign event in 5 s (own transactions do not loop)")
demonstrated = 0
for r in (1, 2, 3):
    seg = res[f"F3-during-{r}"]
    subs = [(float(x[0]), x[2]) for x in seg if x[1] == "SUBMIT"]
    dones = {x[2]: float(x[0]) for x in seg if x[1] == "DONE" and x[3] == "0"}
    evs = [float(x[0]) for x in seg if x[1] == "EV" and x[2] == "route4" and "covered" not in x]
    during = len(subs) >= 1 and subs[0][1] in dones and len(evs) == 2 and subs[0][0] < evs[1] < dones[subs[0][1]]
    demonstrated += during
    print(f"OBS F3-during-{r}: second insertion during the first retirement: {during}; retirements {len(subs)}")
    if during:
        ok(len(subs) == 2 and subs[1][0] >= dones[subs[0][1]] and subs[1][1] in dones,
           f"F3 #{r} the event during the retirement gets exactly one follow-up, started after the first completed, completed")
    else:
        ok(len(subs) == 1 and subs[0][1] in dones, f"F3 #{r} both events answered by one completed retirement")
ok(demonstrated >= 1, f"F3 an event demonstrably during a retirement in at least one trial ({demonstrated} of 3)")
ok(n(res["F4-neigh-add"], "SUBMIT") == 0, "F4 a new neighbour entry does not retire")
ok(n(res["F4-neigh-state"], "SUBMIT") == 0, "F4 a neighbour state change with the same address does not retire")
ok(n(res["F4-neigh-lladdr"], "SUBMIT") == 1, "F4 a new link-layer address retires once")
print(f"functional checks: {fails} FAIL")
sys.exit(1 if fails else 0)
EOF
  [ "${PIPESTATUS[0]}" = 0 ] || exit 1
  ;;
explore)
  for delay in 0 5; do
    W=$L/watch-explore-$delay.log; [ -f "$W" ] && W=$L/watch-explore-$delay-$(date +%s).log
    watch_start "$delay" "$W"
    for f in 4 6; do runs "$f" "$delay" 10 "x$delay-v$f" "$W"; done
    watch_stop
  done
  python3 - "$OUT" <<'EOF' | tee "$OUT.summary"
import sys, statistics
rows = [dict(x.split("=", 1) for x in l.split()) for l in open(sys.argv[1]) if l.startswith("label=")]
choice = 0
for d in ("0", "5"):
    for f in ("4", "6"):
        r = [x for x in rows if x["delay_ms"] == d and x["fam"] == f]
        iv = sorted(float(x["interval_ms"]) for x in r)
        multi = sum(1 for x in r if int(x["nsubmit"]) >= 2)
        outs = {o: sum(1 for x in r if x["outcome"] == o) for o in sorted({x["outcome"] for x in r})}
        print(f"delay {d} ms v{f}: attempts {len(r)}, outcomes {outs}, interval median {statistics.median(iv):.3f} max {iv[-1]:.3f} ms, with >= 2 retirements {multi}")
        if d == "0" and multi * 2 > len(r):
            choice = 5
print(f"DELAY_MS={choice} (rule: 0 unless more than half the attempts of a family at 0 ms start two or more retirements)")
EOF
  ;;
validate)
  W=$L/watch-validate.log; [ -f "$W" ] && W=$L/watch-validate-$(date +%s).log
  watch_start "${DELAY_MS:?}" "$W"
  for f in 4 6; do runs "$f" "$DELAY_MS" "$RUNS" "v$f-d$DELAY_MS" "$W"; done
  watch_stop
  ;;
esac
echo "# background at the end: offloaded entries $(offloaded); iperf3 last interval: $(grep SUM "$L/bg-iperf.txt" | tail -1)"
