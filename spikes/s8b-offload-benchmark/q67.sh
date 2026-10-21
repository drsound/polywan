#!/bin/bash
# S8b Q6 and Q7 (reduced scope agreed in review 2026-10-18; design review
# findings applied), observations for the owner's decision.
#   q67.sh   (on the Pi, nothing else running; PHASE=q6|q7, OUT=output file)
#
# Q6, capacity behaviour at size 4 096. Arm A2 with every evidence update in
# its own leaf chain followed by an update-failure counter (FT_EVFAIL=1) and
# the evidence sets at 4 096 elements (FT_SETSIZE): nft_dynset_new refuses a
# new element at the set's size and nft_dynset_eval returns NFT_BREAK, an
# existing element is still found and refreshed, whatever the size; 4 096
# fills with 300 TCP connections per second (30 s evidence timeout) from one
# client address (the path monitor's family-and-ports key then identifies
# connections). Sequence: 10 control connections (s8bhold, v4 TCP, 10
# messages/s) offloaded before the flood and alive to the end; the flood, TCP
# churn v4 (s8bconn, 300/s, 200:2048, 70 s); if the LAN's original-direction
# set never reaches its size the phase stops (capacity not reached); once
# full, 10 probe connections (their offload state sampled every 2 s for
# their whole life: slow path while full, admitted when space returns?),
# with IPv6 TCP and UDP and IPv4 UDP exchanges at the same time (the
# negative controls: their failure counters must stay zero while they carry
# traffic); TCP retransmissions of client and server over the probe window;
# the flood's end; the quiet phase until the set has nearly emptied; 10
# fresh connections, which must be offloaded, the failure counters no longer
# rising. Sampled every 2 s: occupancy of the v4 TCP sets, every failure
# counter, offloaded entries, probe and control offload counts, Slab and
# SUnreclaim.
# Existing-element refresh under capacity pressure: a scratch set of size 2
# in the client namespace (output hook, keyed by destination, the same
# update-return-counter shape): two elements, a third refused (counted),
# then the first destination again: its expiry renewed, the counter
# unchanged, the set still full.
# Memory (approximate): aggregate Slab/SUnreclaim deltas for 60 000
# elements added from user space to production-type sets (65 536,
# timeout), IPv4 and IPv6 key types separately, after an empty set's own
# overhead, and after the table's deletion (two readings).
#
# Q7, sparse and one-way connections after a retirement (OFL-F1): four
# connections through the uplinks, every one verified offloaded (else the
# phase stops), then one retirement (ft_replace), then 150 s observed: the
# offload flag polled every second (times from the retirement's completion,
# readmission bounded by adjacent polls) and every packet captured outgoing
# on lan, wana, wanb. U0, receive-only UDP: the client sends every 200 ms
# until offloaded, then is silent (SIGSTOP) while the server keeps pushing
# every 20 ms (s8push serve --hold); U, UDP whose client sends every 9 s
# while the server pushes every 20 ms; T, TCP whose client writes every 45 s
# while the server pushes every 20 ms (the client's ACKs are original-
# direction packets); S, TCP with 30 echoed exchanges 100 ms apart, then one
# every 45 s and nothing else (s8bhold --burst; the flowtable's own idle
# timeout also applies). Reported per connection: the polls at which it was
# offloaded again, and its packets per uplink before and after the
# retirement (its egress must not change).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
PHASE=${PHASE:?PHASE=q6|q7}
OUT=${OUT:-/root/spikes/s8/out/q67-$PHASE.txt}
L=$OUT.d; rm -rf "$L"; mkdir -p "$L"; : >"$OUT"
revision
trap 's8_down' EXIT
samp() { echo "$(date +%s.%N | cut -c1-14) $*"; }
hold() { # hold NAME FAM TCP UDP DUR [ARGS]: s8bhold flows (10 messages/s unless ARGS), PID in HPID
  local n=$1 f=$2 t=$3 u=$4 d=$5 a; [ "$f" = 4 ] && a=$SERVER4:9200 || a="[$SERVER6]:9200"; shift 5
  nsc taskset -c "$CPU_CLIENT" "$S8B_DIR/bin/s8bhold" client "$a" --tcp "$t" --udp "$u" --duration "$d" --size 200 --flows "$L/$n.flows" "$@" >"$L/$n.json" 2>&1 &
  HPID=$!
}
case $PHASE in
q6)
  export FT_EVFAIL=1 FT_SETSIZE=4096
  bench_up
  ip netns exec "$P-i" taskset -c "$CPU_SERVER" "$S8B_DIR/bin/s8bhold" serve "[::]:9200" >/dev/null 2>&1 &
  sleep 0.5
  tune_report
  arm A2 || exit 1
  ft_replace
  occ() { nsr nft -j list set inet s8ft "$1" | python3 -c 'import json,sys; print(sum(len(o["set"].get("elem", [])) for o in json.load(sys.stdin)["nftables"] if "set" in o))'; }
  evf() { nsr nft -j list counters table inet s8ft | python3 -c '
import json, sys
c = {o["counter"]["name"]: o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o}
print(" ".join(f"{k}={v}" for k, v in sorted(c.items()) if k.startswith("evf_") and v) or "none")'; }
  slab() { awk '/^Slab:|^SUnreclaim:/ { printf "%s%s ", $1, $2 }' /proc/meminfo; }
  offl() { # offl NAME: how many of NAME's flows are offloaded now
    local n=0 p f
    [ -f "$L/$1.flows" ] || { echo -; return; }
    while read -r _ a p; do case $a in *:*) f=6 ;; *) f=4 ;; esac; ct_of "$f" "$p" | grep -q '^offload=1' && n=$((n + 1)); done <"$L/$1.flows"; echo "$n"
  }
  retrans() { echo "$(( $(nsc nstat -asz TcpRetransSegs | awk '/RetransSegs/{print $2}') + $(ip netns exec "$P-i" nstat -asz TcpRetransSegs | awk '/RetransSegs/{print $2}') ))"; }
  sampler() { while :; do samp "so_lan_4tcp=$(occ so_lan_4tcp) sr_wana_4tcp=$(occ sr_wana_4tcp) sr_wanb_4tcp=$(occ sr_wanb_4tcp) offloaded=$(nsr conntrack -L 2>/dev/null | grep -c OFFLOAD) control=$(offl control) probe=$(offl probe) $(slab)$(evf)"; sleep 2; done; }
  hold control 4 10 0 280 --rate 10; CTL=$HPID; sleep 8
  samp "control offloaded $(offl control) of 10" | tee -a "$OUT"
  sampler >"$L/samples" 2>&1 & SP=$!
  nsc taskset -c "$CPU_CLIENT" "$S8B_DIR/bin/s8bconn" client "$SERVER4:$CONN_PORT" --rate 300 --duration 70 --size 200 --resp 2048 >"$L/flood.json" 2>&1 & FL=$!
  full=0
  for i in $(seq 1 30); do sleep 1; [ "$(occ so_lan_4tcp)" -ge 4096 ] && { full=1; break; }; done
  [ "$full" = 1 ] || { samp "CAPACITY-NOT-REACHED: so_lan_4tcp $(occ so_lan_4tcp) after 30 s" | tee -a "$OUT"; exit 1; }
  samp "flood: so_lan_4tcp at its size after $i s; failures $(evf)" | tee -a "$OUT"
  sleep 3
  r0=$(retrans)
  hold probe 4 10 0 30 --rate 10; PRB=$HPID
  hold neg6 6 2 2 15 --rate 10; N6=$HPID
  hold neg4u 4 0 2 15 --rate 10; N4=$HPID
  sleep 8
  samp "probes during the full set: offloaded $(offl probe) of 10; so_lan_4tcp $(occ so_lan_4tcp); failures $(evf)" | tee -a "$OUT"
  wait "$N6" "$N4"
  samp "negative-control traffic: v6 $(cat "$L/neg6.json"); v4 udp $(cat "$L/neg4u.json")" | tee -a "$OUT"
  wait "$PRB"
  samp "probes: $(cat "$L/probe.json"); TCP segments retransmitted (client + server) over the probe window $(( $(retrans) - r0 ))" | tee -a "$OUT"
  wait "$FL"
  samp "flood ended: $(cat "$L/flood.json")" | tee -a "$OUT"
  for i in $(seq 1 60); do [ "$(occ so_lan_4tcp)" -lt 100 ] && break; sleep 2; done
  samp "quiet: so_lan_4tcp $(occ so_lan_4tcp) after $((2 * i)) s; $(slab)" | tee -a "$OUT"
  f0=$(evf)
  hold fresh 4 10 0 20 --rate 10; FR=$HPID; sleep 8
  samp "fresh connections after the quiet phase: offloaded $(offl fresh) of 10 (expected 10); failures before {$f0}, now {$(evf)}" | tee -a "$OUT"
  wait "$FR"; samp "fresh: $(cat "$L/fresh.json")" | tee -a "$OUT"
  samp "control flows still offloaded $(offl control) of 10" | tee -a "$OUT"
  kill "$SP" 2>/dev/null
  # every control or fresh connection not flagged offloaded: slow path (its
  # packets reach prerouting) or accelerated without the flag (they do not)?
  nsr nft -f - <<'EOT'
table inet q6probe {
  set p { type inet_service; flags dynamic; size 4096; counter; }
  chain c { type filter hook prerouting priority -500; policy accept; iifname "lan" tcp dport 9200 update @p { tcp sport }; }
}
EOT
  sleep 3
  for n in control fresh; do
    while read -r _ _ p; do
      ct_of 4 "$p" | grep -q '^offload=1' && continue
      samp "$n sport $p not flagged: $(ct_of 4 "$p"); prerouting packets in 3 s: $(nsr nft list set inet q6probe p | tr -s ' \n' ' ' | grep -o "$p counter packets [0-9]*" | awk '{ print $4 }'); so_lan element: $(nsr nft list set inet s8ft so_lan_4tcp | grep -c " $p \. 9200 ")" | tee -a "$OUT"
    done <"$L/$n.flows"
  done
  nsr nft delete table inet q6probe
  wait "$CTL"; samp "control: $(cat "$L/control.json")" | tee -a "$OUT"
  samp "path monitor $(prov_check); leak sink $(leaks)" | tee -a "$OUT"
  echo "# negative controls (IPv6 and UDP failure counters over the whole phase, expected none): $(grep -o 'evf_[a-z_]*_\(6tcp\|6udp\|4udp\)[or]=[0-9]*' "$L/samples" | sort -u | tr '\n' ' ')" | tee -a "$OUT"
  # existing-element refresh under capacity pressure
  nsc nft -f - <<'EOF'
table inet q6scratch {
  set s { type ipv4_addr; flags dynamic, timeout; timeout 30s; size 2; }
  counter fail {}
  chain c {
    type filter hook output priority 0; policy accept;
    ip daddr 198.18.100.240-198.18.100.250 update @s { ip daddr } return
    ip daddr 198.18.100.240-198.18.100.250 counter name fail
  }
}
EOF
  sendto() { nsc python3 -c 'import socket,sys; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"x", (sys.argv[1], 7))' "$1"; }
  sc() { echo "$(nsc nft list set inet q6scratch s | tr -s ' \n' ' ' | grep -o 'elements = {[^}]*}') fail $(nsc nft list counter inet q6scratch fail | grep -o 'packets [0-9]*')"; }
  sendto 198.18.100.241; sendto 198.18.100.242; samp "scratch, two elements: $(sc)" | tee -a "$OUT"
  sendto 198.18.100.243; samp "scratch, a third refused: $(sc)" | tee -a "$OUT"
  sleep 6; sendto 198.18.100.241; samp "scratch, the first again 6 s later (expiry renewed, counter unchanged): $(sc)" | tee -a "$OUT"
  nsc nft delete table inet q6scratch
  # memory (approximate), production set types
  for f in 4 6; do
    t=$([ "$f" = 4 ] && echo "ipv4_addr . ipv4_addr" || echo "ipv6_addr . ipv6_addr")
    s0=$(slab)
    nsr nft "add table inet q6mem; add set inet q6mem m { type $t . inet_service . inet_service . iface_index; flags dynamic, timeout; timeout 1h; size 65536; }"
    sleep 2; s1=$(slab)
    python3 - "$f" >"$L/mem$f.nft" <<'EOF'
import sys
f = sys.argv[1]
for i in range(0, 60000, 1000):
    els = []
    for j in range(i, i + 1000):
        a = f"10.{j >> 16 & 255}.{j >> 8 & 255}.{j & 255}" if f == "4" else f"fd00:9::{j:x}"
        b = "198.18.100.10" if f == "4" else "2001:db8:100::a"
        els.append(f"{a} . {b} . {1024 + j % 60000} . 9100 . 1")
    print("add element inet q6mem m { " + ", ".join(els) + " }")
EOF
    nsr nft -f "$L/mem$f.nft"; sleep 2
    s2=$(slab); n=$(nsr nft -j list set inet q6mem m | python3 -c 'import json,sys; print(sum(len(o["set"].get("elem", [])) for o in json.load(sys.stdin)["nftables"] if "set" in o))')
    nsr nft delete table inet q6mem; sleep 5; s3=$(slab); sleep 15; s4=$(slab)
    samp "memory v$f: $n elements; before $s0| empty set $s1| filled $s2| deleted +5 s $s3| deleted +20 s $s4" | tee -a "$OUT"
  done
  python3 - "$OUT" <<'EOF' | tee -a "$OUT.summary"
import re, sys
for l in open(sys.argv[1]):
    if " memory v" in l:
        s = [int(x) for x in re.findall(r"Slab:(\d+)", l)]
        u = [int(x) for x in re.findall(r"SUnreclaim:(\d+)", l)]
        n = int(re.search(r"(\d+) elements", l).group(1))
        fam = re.search(r"memory (v\d)", l).group(1)
        print(f"memory {fam} (approximate, host-wide): empty set {s[1] - s[0]} KiB Slab; {n} elements {s[2] - s[1]} KiB Slab "
              f"({(s[2] - s[1]) * 1024 / n:.0f} B/element), {u[2] - u[1]} KiB SUnreclaim ({(u[2] - u[1]) * 1024 / n:.0f} B/element); "
              f"after deletion {s[3] - s[0]} KiB (+5 s), {s[4] - s[0]} KiB (+20 s) above the start")
EOF
  ;;
q7)
  bench_up
  ip netns exec "$P-i" taskset -c "$CPU_SERVER" "$S8B_DIR/bin/s8bhold" serve "[::]:9200" >/dev/null 2>&1 &
  nsi python3 "$RUN/s8push.py" serve --port 19 --hold 600 >/dev/null 2>&1 &
  sleep 0.5
  tune_report
  arm A2 || exit 1
  ft_replace
  for d in lan wana wanb; do
    ip netns exec "$P-r" tcpdump -p -Q out -n -U -i "$d" -w "$L/$d.pcap" "port 9 or port 19 or port 9200" 2>"$L/$d.err" & eval "C_$d=\$!"
  done
  sleep 0.5
  NEXT_PORT=$((NEXT_PORT + 1)); P0=$NEXT_PORT; next_dst; D0=$(dst 4)
  nsc python3 "$RUN/s8push.py" client "$D0" --proto udp --sport "$P0" --port 19 --period 0.2 --log "$LOGS/U0.log" --ready "$LOGS/U0.log.ready" &
  FLOW_PERIOD=9 push_start U 4 udp; PU=$FLOW_PORT
  FLOW_PERIOD=45 push_start T 4 tcp; PT=$FLOW_PORT
  hold S 4 1 0 200 --rate 0.02222 --burst 30
  sleep 1; PS=$(awk '{ print $3 }' "$L/S.flows")
  echo "# flows: U0 udp sport $P0 (silent after admission), U udp sport $PU, T tcp sport $PT, S tcp sport $PS" | tee -a "$OUT"
  st() { echo "$(ct_of 4 "$P0" | cut -c1-9) $(ct_of 4 "$PU" | cut -c1-9) $(ct_of 4 "$PT" | cut -c1-9) $(ct_of 4 "$PS" | cut -c1-9)"; }
  for i in $(seq 1 25); do [ "$(st)" = "offload=1 offload=1 offload=1 offload=1" ] && break; sleep 1; done
  [ "$(st)" = "offload=1 offload=1 offload=1 offload=1" ] || { samp "SETUP-FAILED: not every flow offloaded: $(st)" | tee -a "$OUT"; exit 1; }
  flow_pause U0
  sleep 2
  samp "before the retirement (offloaded after $i s; U0 silent 2 s): $(st)" | tee -a "$OUT"
  [ "$(st)" = "offload=1 offload=1 offload=1 offload=1" ] || { samp "SETUP-FAILED: not every flow still offloaded" | tee -a "$OUT"; exit 1; }
  ft_replace; TR=$(date +%s.%N); samp "retired" | tee -a "$OUT"
  : >"$L/poll"
  for s in $(seq 1 150); do
    sleep 1
    echo "$(date +%s.%N | awk -v r="$TR" '{ printf "%.2f", $1 - r }') $(st)" >>"$L/poll"
  done
  kill -INT "$C_lan" "$C_wana" "$C_wanb"; wait "$C_lan" "$C_wana" "$C_wanb" 2>/dev/null
  flow_resume U0; flow_stop U0; flow_stop U; flow_stop T
  python3 - "$L/poll" <<'EOF' | tee -a "$OUT"
import sys
rows = [l.split() for l in open(sys.argv[1])]
names = ["U0 (UDP receive-only, client silent)", "U (UDP, client every 9 s)", "T (TCP, client every 45 s, server every 20 ms)", "S (TCP, one exchange every 45 s)"]
for i, name in enumerate(names, 1):
    on = [float(r[0]) for r in rows if r[i] == "offload=1"]
    first = next((k for k, r in enumerate(rows) if r[i] == "offload=1"), None)
    bound = f"between {rows[first - 1][0] if first else '0'} and {rows[first][0]} s" if first is not None else "never in 150 s"
    changes = [r[0] for k, r in enumerate(rows) if k and rows[k - 1][i] != r[i]]
    print(f"{name}: offloaded again {bound} after the retirement; offloaded in {len(on)} of {len(rows)} polls; flag changes at {changes[:12]} s")
EOF
  for pp in "$P0" "$PU" "$PT" "$PS"; do
    line="port $pp:"
    for d in lan wana wanb; do
      line="$line $d $(ip netns exec "$P-r" tcpdump -tt -n -r "$L/$d.pcap" "port $pp" 2>/dev/null | awk -v r="$TR" '{ if ($1 < r) b++; else a++ } END { printf "%d/%d", b, a }')"
    done
    echo "# packets out, before/after the retirement, $line"
  done | tee -a "$OUT"
  echo "# captures: $(cat "$L"/*.err | grep -o '[0-9]* packets dropped by kernel' | tr '\n' ' ')" | tee -a "$OUT"
  ;;
esac
