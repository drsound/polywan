#!/bin/bash
# Measures FR-OFL-6's routing interval with the daemon: S8b Q5's attempt
# (spikes/s8b-offload-benchmark/q5-interval.sh) on the same bench and
# background load, with PolyWAN's daemon owning routing, translation and
# flow offload in place of the spike's rules and stand-in watcher.
#
# Usage (as root): tests/perf/offload-interval.sh POLYWAN-BINARY OUTPUT
#   RUNS (300): valid observations per family; FAMILIES ("4 6");
#   S8B_BIN (spikes/s8b-offload-benchmark/bin): the directory holding
#     s8bhold built for this machine (spikes/s8b-offload-benchmark/s8bconn);
#   CONTROL (0): 1 runs the daemon as installed, with its normal log and
#     on every CPU (a control of what the debug log and the pinning
#     change): the outcome from the packets alone, the daemon's retirement
#     counter reported beside it.
# Needs iperf3, tcpdump, conntrack, ethtool and Python 3, nothing else
# running, and the spikes/ tree beside tests/ (the bench is S8b's).
# Resumable: OUTPUT.key binds an output to the machine (architecture,
# kernel, processor, nftables), the hashes of the harness files, of the
# daemon's binary, of its configuration and of s8bhold, RUNS and CONTROL;
# the valid rows already in OUTPUT count, once checked whole and unique.
# Exit status 0 once every family has RUNS valid observations, 1 when the
# execution stopped (the reason printed). The report: python3
# tests/perf/offload-interval.py report OUTPUT.
#
# The bench is S8b's, tuned for a Raspberry Pi 4's four CPUs (client on
# CPU 0, forwarding on 2, servers on 3, the harness never on 2): the S8a
# topology with none of the spike's routing or nftables rules. The daemon
# (debug log, pinned to CPU 1 where S8b's watcher ran; with CONTROL=1 its
# normal log on every CPU: the figures are stated with their conditions)
# configures uplinks a (wana) and b (wanb), both families, priority 1
# (balanced), the LAN as its downlink and flow_offload "auto", and must
# report offload active before any traffic starts. Then S8b Q5's
# background load for the whole execution: 1 000 s8bhold flows (both
# families, 10 messages/s each) and four TCP uploads totalling 635.5 Mb/s
# (IPv4), all offloaded by the daemon before the first attempt and again
# after the clock's wait; every 20 attempts the processes must be alive,
# 98% of the flows and the four uploads still offloaded, the uploads at
# their rate and offload still active, else the execution stops. Time
# synchronisation is stopped: the captures and the daemon's log are in
# CLOCK_REALTIME, the insertion in CLOCK_MONOTONIC, and the offset between
# them is recorded around every attempt.
#
# One attempt, as S8b Q5: the daemon idle first (every retirement its log
# began has completed or failed, no retirement event since the last one
# began, 0.3 s without either); a destination from 100 the internet
# answers; its packets captured leaving wana and wanb (tcpdump -p: no
# promiscuity change); a paced sender (1 000 sequence-numbered UDP
# datagrams per second for 4 s, answered by the internet's echo); after 2 s
# the flow's conntrack entry must be offloaded, its uplink read from its
# translation (the reply tuple's destination is a's or b's address); a
# program in the router namespace times `ip route add DST via GW dev OTHER`
# (main table, through the other uplink); the interval runs from that
# command's return to the last packet leaving through the flow's first
# uplink. Then the route and the entry are deleted and the daemon must be
# idle again. The daemon's milestones come from its log: the first
# retirement event after the insertion began, the first retirement begun
# after that event and its completion or failure, the retirements begun
# before the deletion, the causes of the events in that window (a
# competing cause, such as a new neighbour, is recorded, not excluded) and
# whether the retirement ran in phases (the removal, on kernels whose flush
# is conditional a barrier, then the installation). The interval includes
# the daemon's 20 ms coalescing (FR-OFL-5). Unlike S8b's bench, no
# per-packet accounting runs beside it (S8b's provider-path tuples and
# long-flow counters).
#
# Outcomes kept in the distribution: ok, no-event, no-retirement,
# late-retirement, retirement-failed, no-switch (offload-interval.py).
# Measurement failures are logged in OUTPUT.invalid and repeated, three in
# a row stop the execution: a failed insertion, a capture that dropped
# packets, sender errors, a clock offset change above 0.1 ms, the flow not
# offloaded or not seen through its uplink before the insertion, the
# daemon not idle before the attempt. A lost netlink notification stops
# the execution, as in S8b. Raw captures are kept for the attempts not ok
# or not under 50 ms.
set -u
bin=$(realpath "${1:?usage: offload-interval.sh POLYWAN-BINARY OUTPUT}")
OUT=$(realpath -m "${2:?usage: offload-interval.sh POLYWAN-BINARY OUTPUT}")
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
spikes=$(cd "$here/../../spikes" && pwd)
RUNS=${RUNS:-300}
CONTROL=${CONTROL:-0}
FAMILIES=${FAMILIES:-4 6}
P=oi
RUN=/run/polywan-oi
. "$spikes/s8b-offload-benchmark/s8blib.sh"
S8B_BIN=${S8B_BIN:-$S8B_DIR/bin}
helper=$here/offload-interval.py
dir=$RUN/daemon
L=$OUT.d
CPU_HARNESS=1
for t in iperf3 tcpdump conntrack ethtool python3; do
  command -v "$t" >/dev/null || { echo "missing: $t"; exit 1; }
done
[ -x "$S8B_BIN/s8bhold" ] || { echo "missing: $S8B_BIN/s8bhold"; exit 1; }

mkdir -p "$L" "$dir"
rm -rf "$dir/state"
chmod 755 "$RUN" "$dir"
uplink() { # uplink NAME INTERFACE
  printf '\n[[uplink]]\nname = "%s"\ninterface = "%s"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = "masquerade"\n' "$1" "$2"
}
{
  printf 'state_dir = "%s/state"\n\n[routing]\nflow_offload = "auto"\n\n[[downlink]]\ninterface = "lan"\n' "$dir"
  uplink a wana
  uplink b wanb
  printf '\n[api]\nsocket = "%s/api.sock"\nstatus_socket = "%s/status.sock"\ngroup = "root"\n' "$dir" "$dir"
  printf '\n[metrics]\nlisten = "127.0.0.1:9751"\n'
} >"$dir/config.toml"
chmod 0644 "$dir/config.toml"

h16() { sha256sum | cut -c1-16; }
harness=$(cat "$0" "$helper" "$S8B_DIR/s8blib.sh" "$S8_DIR/s8lib.sh" "$S8_DIR/s8push.py" "$spikes/lib/netns.sh" \
  "$spikes/lib/peer.py" "$spikes/s7-local-selectors/s7lib.sh" "$spikes/s2-mark-lifecycle/s2lib.sh" | h16)
machine=$( { uname -m -r; awk -F': ' '/^(model name|Model)/ {print $2; exit}' /proc/cpuinfo; nft --version; } | h16)
KEY="machine=$machine|harness=$harness|daemon=$(h16 <"$bin")|config=$(h16 <"$dir/config.toml")|s8bhold=$(h16 <"$S8B_BIN/s8bhold")|runs=$RUNS|control=$CONTROL"
if [ -f "$OUT.key" ] && [ "$(cat "$OUT.key")" != "$KEY" ]; then
  echo "KEY-MISMATCH: $OUT was started as $(cat "$OUT.key"), now $KEY"; exit 1
fi
[ -f "$OUT.key" ] || [ ! -s "$OUT" ] || { echo "KEY-MISSING: $OUT has rows but no $OUT.key"; exit 1; }
echo "$KEY" >"$OUT.key"
touch "$OUT"

DPID=""
BG4="" BG6="" BGI=""
stopped=()
governors=()
timesync_stop() {
  local s
  for s in systemd-timesyncd chrony chronyd ntpsec ntp; do
    systemctl is-active -q "$s" 2>/dev/null && { systemctl stop "$s"; stopped+=("$s"); }
  done
}
cleanup() {
  kill $BG4 $BG6 $BGI 2>/dev/null
  [ -z "$DPID" ] || { kill "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null; }
  local s; for s in "${stopped[@]}"; do systemctl start "$s"; done
  cp "$dir/daemon.log" "$L/daemon-$(date +%s).log" 2>/dev/null
  s8_down >/dev/null 2>&1
  # S8b's tuning sets the performance governor: the one found comes back.
  local g; for g in "${governors[@]}"; do echo "${g#*=}" >"${g%%=*}"; done
}
trap cleanup EXIT
trap 'exit 1' INT TERM
timesync_stop
{
  echo "# key $KEY"
  echo "# host $(uname -m), Linux $(uname -r), $(nproc --all) CPUs ($(awk -F': ' '/^(model name|Model)/ {print $2; exit}' /proc/cpuinfo)); $(nft --version); $(ip -V)"
  echo "# daemon $bin, $("$bin" --version), sha256 $(sha256sum <"$bin" | cut -d ' ' -f 1)"
  echo "# time synchronisation stopped: ${stopped[*]:-none was active}"
} | tee -a "$OUT.env"

# The S8a topology, S8b's tuning, servers and echo; no spike rules.
mkdir -p "$LOGS"
install -m 644 "$spikes/lib/peer.py" "$S8_DIR/s8push.py" "$RUN/"
topo_up
nsc python3 "$RUN/peer.py" serve >/dev/null 2>&1 &
nsi python3 "$RUN/s8push.py" serve >/dev/null 2>&1 &
for g in /sys/devices/system/cpu/cpu[0-3]/cpufreq/scaling_governor; do
  [ -r "$g" ] && governors+=("$g=$(cat "$g")")
done
tune
servers_up
ip netns exec "$P-i" taskset -c "$CPU_SERVER" "$S8B_BIN/s8bhold" serve "[::]:9200" >/dev/null 2>&1 &
tune_report 2>/dev/null >>"$OUT.env"

# The daemon. ip and taskset exec: $! is the daemon.
if [ "$CONTROL" = 1 ]; then
  # Every CPU: s8blib.sh keeps the harness off the forwarding CPU, and
  # the daemon would inherit that.
  ip netns exec "$P-r" taskset -c "0-$(($(nproc --all) - 1))" "$bin" --lock "$dir/lock" run --config "$dir/config.toml" \
    >"$dir/daemon.log" 2>&1 &
else
  POLYWAN_LOG=debug ip netns exec "$P-r" taskset -c "$CPU_HARNESS" "$bin" --lock "$dir/lock" run --config "$dir/config.toml" \
    >"$dir/daemon.log" 2>&1 &
fi
DPID=$!
echo "# daemon: $([ "$CONTROL" = 1 ] && echo "normal log, every CPU (control)" || echo "debug log, CPU $CPU_HARNESS")" | tee -a "$OUT.env"
metric() { nsr python3 "$helper" metric 127.0.0.1:9751 "$@" 2>/dev/null; }
# retired: the completed retirements of the insertion's cause; "x" when the
# read failed (the attempt is then invalid)
retired() { metric polywan_offload_retirements_total cause=foreign_routing || echo x; }
active() { kill -0 "$DPID" 2>/dev/null && [ "$(metric polywan_offload_active)" = 1 ]; }
for i in $(seq 1 120); do active && break; sleep 0.5; done
active || { echo "OFFLOAD-NOT-ACTIVE"; tail -n 30 "$dir/daemon.log"; "$bin" status --socket "$dir/status.sock"; exit 1; }
"$bin" status --socket "$dir/status.sock" | sed 's/^/# status: /' | tee -a "$OUT.env"
# Byte counts per connection (as S8b's bench), for new connections: the
# background's are created next.
nsr sysctl -qw net.netfilter.nf_conntrack_acct=1

# The background load, for the whole execution.
nsc taskset -c "$CPU_CLIENT" "$S8B_BIN/s8bhold" client "$SERVER4:9200" --tcp 400 --udp 100 --rate 10 --duration 14400 --size 200 >"$L/bg-hold4.json" 2>&1 & BG4=$!
nsc taskset -c "$CPU_CLIENT" "$S8B_BIN/s8bhold" client "[$SERVER6]:9200" --tcp 400 --udp 100 --rate 10 --duration 14400 --size 200 >"$L/bg-hold6.json" 2>&1 & BG6=$!
nsc taskset -c "$CPU_CLIENT" iperf3 -c "$SERVER4" -p 5201 -t 14400 -P 4 -b $((635506429 / 4)) --forceflush >"$L/bg-iperf.txt" 2>&1 & BGI=$!
# offloaded: the offloaded entries of the 1 000 s8bhold flows (port 9200)
offloaded() { nsr conntrack -L 2>/dev/null | grep OFFLOAD | grep -c "dport=9200 "; }
# uploads_offloaded: of iperf3's connections (port 5201), the four with
# the most bytes (its data streams, not its control connection), those
# offloaded
uploads_offloaded() {
  nsr conntrack -L -p tcp --dport 5201 2>/dev/null |
    awk '{ b = 0; for (i = 1; i <= NF; i++) if ($i ~ /^bytes=/) b += substr($i, 7); print b, ($0 ~ /OFFLOAD/) }' |
    sort -rn | head -n 4 | awk '{ n += $2 } END { print n + 0 }'
}
# upload_mbps: iperf3's last one-second total
upload_mbps() {
  grep '^\[SUM\]' "$L/bg-iperf.txt" | tail -n 1 | awk '{ for (i = 2; i <= NF; i++) if ($i ~ /bits\/sec$/) { v = $(i - 1); u = substr($i, 1, 1); print (u == "G" ? v * 1000 : u == "M" ? v : u == "K" ? v / 1000 : 0); exit } }'
}
# background_ok MIN: every process alive, offload active, the uploads at
# 90% of their rate at least, at least MIN of the 1 000 s8bhold flows and
# the four upload streams flagged offloaded within 5 s (S8b Q5: a flow
# re-admitted by a later flowtable can stay accelerated without the flag).
background_ok() {
  local i p
  for p in $BG4 $BG6 $BGI; do kill -0 "$p" 2>/dev/null || { echo "# background process $p ended" >&2; return 1; }; done
  active || { echo "# offload not active" >&2; return 1; }
  awk -v v="$(upload_mbps)" 'BEGIN { exit !(v + 0 >= 0.9 * 635.5) }' || { echo "# uploads at $(upload_mbps) Mb/s" >&2; return 1; }
  for i in $(seq 1 10); do
    [ "$(offloaded)" -ge "$1" ] && [ "$(uploads_offloaded)" = 4 ] && return 0
    sleep 0.5
  done
  echo "# background flows offloaded: $(offloaded) of 1000, $(uploads_offloaded) of the 4 uploads" >&2
  return 1
}
for i in $(seq 1 12); do background_ok 1000 2>/dev/null && break; sleep 5; done
echo "# background: offloaded $(offloaded) of the 1000 s8bhold flows, $(uploads_offloaded) of the 4 uploads, uploads $(upload_mbps) Mb/s" | tee -a "$OUT.env"
background_ok 1000 || { echo "BACKGROUND-NOT-READY"; exit 1; }
# The kernel keeps slewing the clock for a while after synchronisation
# stops: wait (up to 10 min) until the realtime-monotonic offset moves by
# less than 5 us in 10 s.
stable=
for i in $(seq 1 60); do
  o0=$(python3 -c 'import time; print(time.time() - time.monotonic())'); sleep 10
  o1=$(python3 -c 'import time; print(time.time() - time.monotonic())')
  awk -v a="$o0" -v b="$o1" 'BEGIN { d = (b - a) * 1e6; exit !(d < 5 && d > -5) }' && { stable=1; break; }
done
[ -n "$stable" ] || { echo "CLOCK-NOT-STABLE after 10 min"; exit 1; }
echo "# clock offset stable after $((10 * i)) s" | tee -a "$OUT.env"
background_ok 1000 || { echo "BACKGROUND-NOT-READY after the clock's wait"; exit 1; }

mono() { python3 -c 'import time; print(f"{time.monotonic():.6f}")'; }
moffset() { python3 -c 'import time; print(f"{time.time() - time.monotonic():.6f}")'; }
gw() { case $1$2 in 4a) echo 192.0.2.1 ;; 4b) echo 198.51.100.1 ;; *) echo fe80::1 ;; esac; }
dev() { [ "$1" = a ] && echo wana || echo wanb; }
# daemon_idle: up to 5 s until the daemon's log, from the offset in
# $L/logpos, shows no retirement running or pending and 0.3 s passed; the
# offset then moves to the end of what was read.
echo 0 >"$L/logpos"
daemon_idle() {
  local i pos r
  if [ "$CONTROL" = 1 ]; then
    # Without the debug records: no completed retirement for 1 s (up to
    # 10 s), every read successful. Weaker than the log's idle: a
    # retirement still running is not seen.
    r=$(metric polywan_offload_retirements_total) || return 1
    for i in $(seq 1 10); do
      sleep 1
      pos=$(metric polywan_offload_retirements_total) || return 1
      [ "$pos" = "$r" ] && return 0
      r=$pos
    done
    return 1
  fi
  for i in $(seq 1 50); do
    pos=$(python3 "$helper" idle "$dir/daemon.log" "$(cat "$L/logpos")") && { echo "$pos" >"$L/logpos"; return 0; }
    sleep 0.1
  done
  return 1
}
# ct_entry FAM PORT DST: "offload=0|1 via=a|b|- matches=N" of the flow's
# conntrack entry; via from its translation (the reply tuple's destination)
ct_entry() {
  local l n via=-
  l=$(nsr conntrack -L -f "ipv$1" -p udp --sport "$2" --dst "$3" --dport 7 2>/dev/null)
  n=$(printf '%s\n' "$l" | grep -c .)
  if [ "$n" = 1 ]; then
    case $(echo "$l" | grep -o 'dst=[^ ]*' | sed -n 2p | cut -d= -f2) in
      192.0.2.2|2001:db8:a::2) via=a ;;
      198.51.100.2|2001:db8:b::2) via=b ;;
    esac
  fi
  echo "offload=$(echo "$l" | grep -c OFFLOAD) via=$via matches=$n"
}
# attempt FAM LABEL N: one attempt, one line (offload-interval.py summary).
# N is the output's attempt counter: source port 42000 + N, destinations
# cycling over 100 addresses away from the servers (.10).
attempt() {
  local f=$1 label=$2 n=$3 p d ca cb ta tb snd c0 ins eo del_t before=1 after=1 from to fl pos r0 r1
  fl=$(fam_flag "$f")
  p=$((42000 + n % 20000))
  [ "$f" = 4 ] && d=198.18.100.$((130 + n % 100)) || d=2001:db8:100::1:$((130 + n % 100))
  ca=$L/$label.a.pcap; cb=$L/$label.b.pcap; rm -f "$L/$label".*
  daemon_idle || before=0
  pos=$(cat "$L/logpos")
  ip netns exec "$P-r" tcpdump -p -Q out -n -U --time-stamp-precision=nano -i wana -w "$ca" "udp and dst port 7 and dst host $d" 2>"$L/$label.a.err" & ta=$!
  ip netns exec "$P-r" tcpdump -p -Q out -n -U --time-stamp-precision=nano -i wanb -w "$cb" "udp and dst port 7 and dst host $d" 2>"$L/$label.b.err" & tb=$!
  sleep 0.5
  nsc taskset -c "$CPU_CLIENT" python3 "$RUN/s8push.py" seq "$d" --sport "$p" --rate 1000 --duration 4 >"$L/$label.snd" 2>&1 & snd=$!
  sleep 2
  c0=$(ct_entry "$f" "$p" "$d")
  r0=$(retired)
  # the flow's uplink (balanced: a or b); the covering route goes through the other
  case $c0 in *via=b*) from=b to=a ;; *) from=a to=b ;; esac
  ins=$(nsr python3 - "$fl" "$d" "$(gw "$f" "$to")" "$(dev "$to")" <<'EOF'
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
  r1=$(retired)
  eo=$(moffset)
  kill -INT "$ta" "$tb" 2>/dev/null; wait "$ta" "$tb" 2>/dev/null
  python3 "$RUN/s8push.py" pcap "$ca" >"$L/$label.a" && python3 "$RUN/s8push.py" pcap "$cb" >"$L/$label.b" || { echo "label=$label decode=fail"; return 1; }
  del_t=$(mono)
  nsr ip "$fl" route del "$d" via "$(gw "$f" "$to")" dev "$(dev "$to")"
  nsr conntrack -D -f "ipv$f" -p udp --sport "$p" --dst "$d" --dport 7 >/dev/null 2>&1
  daemon_idle || after=0
  python3 "$helper" summary --label "$label" --fam "$f" --from "$from" --a "$L/$label.a" --b "$L/$label.b" \
    --cap-a "$(cat "$L/$label.a.err")" --cap-b "$(cat "$L/$label.b.err")" --sender "$(cat "$L/$label.snd")" \
    --ins "$ins" --end-off "$eo" --del-t "$del_t" --log "$dir/daemon.log" --log-from "$pos" --ct "$c0" --idle-before "$before" --idle-after "$after" \
    --retired "$r0 $r1" $([ "$CONTROL" = 1 ] && echo --control)
}
# runs FAM N: N valid observations (resumable: valid lines already in OUT count)
N=0
runs() {
  local f=$1 n=$2 pre=v$1 have top bad=0 line cls rc att oc iv
  read -r have top < <(python3 "$helper" rows "$OUT" "$pre-a") || exit 1
  # Attempt numbers are never reused: past the counter and every label
  # already written.
  att=$(cat "$OUT.attempts" 2>/dev/null || echo 0)
  [ "$att" -ge "$top" ] || att=$top
  while [ "$have" -lt "$n" ]; do
    att=$((att + 1)); echo "$att" >"$OUT.attempts"
    N=$((N + 1))
    if [ $((N % 20)) = 0 ]; then background_ok 980 || { echo "BACKGROUND-FAILED at $pre-a$att"; exit 1; }; fi
    line=$(attempt "$f" "$pre-a$att" "$att"); rc=$?
    cls=$(printf '%s\n' "$line" | python3 "$helper" check)
    [ "$rc" = 0 ] || cls="invalid run-rc=$rc ${cls#* }"
    case $cls in
      valid)
        printf '%s\n' "$line" >>"$OUT"; have=$((have + 1)); bad=0
        oc=$(printf '%s' "$line" | sed -n 's/.* outcome=\([^ ]*\).*/\1/p'); iv=$(printf '%s' "$line" | sed -n 's/.* interval_ms=\([^ ]*\).*/\1/p')
        if [ "$oc" = ok ] && awk -v v="$iv" 'BEGIN { exit !(v + 0 < 50) }'; then rm -f "$L/$pre-a$att".*.pcap; fi ;;
      stop*) echo "$(date +%FT%T) $cls :: $line" >>"$OUT.invalid"; echo "STOP $pre-a$att: $cls"; exit 1 ;;
      *) echo "$(date +%FT%T) $cls :: $line" >>"$OUT.invalid"; bad=$((bad + 1))
         [ "$bad" -lt 3 ] || { echo "GIVING-UP $pre-a$att: $cls"; exit 1; } ;;
    esac
  done
  log "v$f: $n valid observations"
}
for f in $FAMILIES; do runs "$f" "$RUNS"; done
echo "# background at the end: offloaded $(offloaded) + $(uploads_offloaded) of the 4 uploads; iperf3 last interval: $(grep SUM "$L/bg-iperf.txt" | tail -1)" | tee -a "$OUT.env"
python3 "$helper" report "$OUT"
