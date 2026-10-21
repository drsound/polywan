# S8b helpers: the S8a topology (s8lib.sh, variant veth) tuned for
# attribution, the four arms of Q1, and one measured run. Sourced by the q*
# scripts; requires root on the Raspberry Pi (four CPUs).
#
# Attribution (S8b plan, Q1): the client pinned to CPU 0, the server to CPU 3;
# GRO, GSO and TSO off on every veth (veth_xmit then delivers through
# __netif_rx, which applies RPS); RPS steers receive on the router's veths
# to CPU 2, on the client's and the providers' to CPU 1, on the internet's
# to CPU 3. The forwarding cost is read with perf stat on CPU 2.
#
# Arms (same topology and traffic, rules differ):
#   A0 plain router: masquerade, one default route via a; no PolyWAN
#   A1 PolyWAN 2.1 emulated without offload: layout H, the lifecycle chains,
#      masquerade, balancing over a and b
#   A2 A1 plus shape (S) with the production rules (FT_DIAG=0)
#   A3 A0 plus a plain administrator flowtable (flow add for established)
# The administrator's port forwarding (s8_portfwd) is present in every arm.

S8B_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../s8-flow-offload/s8lib.sh
. "$S8B_DIR/../s8-flow-offload/s8lib.sh"
FT_DIAG=0
CPU_CLIENT=0 CPU_ROUTER=2 CPU_SERVER=3
MASK_ROUTER=4 MASK_CLIENT=2 MASK_PROV=2 MASK_INET=8
SERVER4=198.18.100.10 SERVER6=2001:db8:100::a
CONN_PORT=9100
# The harness never runs on the router's CPU: this shell and everything it
# starts (servers, perf, snapshots) inherit CPUs 0, 1 and 3; the generator
# and the servers are pinned further by taskset.
taskset -pc 0,1,3 $$ >/dev/null

# ------------------------------------------------------------- set-up
# Every veth of every namespace: aggregation off, RPS to its CPU.
tune() {
  local ns m d
  for ns in r c a b C i; do
    case $ns in r) m=$MASK_ROUTER ;; c) m=$MASK_CLIENT ;; i) m=$MASK_INET ;; *) m=$MASK_PROV ;; esac
    for d in $(ip -n "$P-$ns" -o link show type veth | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }'); do
      ip netns exec "$P-$ns" ethtool -K "$d" gro off gso off tso off >/dev/null 2>&1
      ip netns exec "$P-$ns" sh -c "echo $m > /sys/class/net/$d/queues/rx-0/rps_cpus"
    done
  done
  local c; for c in /sys/devices/system/cpu/cpu[0-3]/cpufreq/scaling_governor; do echo performance > "$c"; done
  # The client closes first: 300 connections/s keep 18 000 sockets in
  # TIME_WAIT, above the Pi's limit (half of tcp_ehash_entries, 16 384);
  # past it the kernel closes without TIME_WAIT (TCPTimeWaitOverflow only)
  # and reuses the port at once, which the path evidence counts as a
  # crossing. One limit for both families (tcp_death_row is per namespace).
  ip netns exec "$P-c" sysctl -qw net.ipv4.tcp_max_tw_buckets=65536
  # connect() tries the ports of one parity first (__inet_hash_connect,
  # v6.18): with the default range that half is 14 116 ports, below the
  # 18 000 TIME_WAIT sockets of 300 connections/s to one server port, and
  # every connect() then walks it (q1-latdiag.sh). 32 256 ports per parity.
  ip netns exec "$P-c" sysctl -qw net.ipv4.ip_local_port_range="1024 65535"
}
# tune_report: every veth's offloads and RPS mask, CPU governors and frequency
tune_report() {
  local ns d
  for ns in r c a b C i; do
    for d in $(ip -n "$P-$ns" -o link show type veth | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }'); do
      echo "# tune $ns/$d rps=$(ip netns exec "$P-$ns" cat /sys/class/net/$d/queues/rx-0/rps_cpus) $(ip netns exec "$P-$ns" ethtool -k "$d" | awk '/^(generic-receive-offload|generic-segmentation-offload|tcp-segmentation-offload):/ { printf "%s=%s ", $1, $2 }')xdp=$(ip -n "$P-$ns" -d link show "$d" | grep -c xdp)"
    done
  done
  echo "# cpufreq $(cat /sys/devices/system/cpu/cpu[0-3]/cpufreq/scaling_governor | tr '\n' ' ')cur_khz=$(cat /sys/devices/system/cpu/cpu2/cpufreq/scaling_cur_freq) arm=$(vcgencmd measure_clock arm 2>/dev/null | cut -d= -f2)"
  echo "# iperf3 $(iperf3 --version | head -1)"
  echo "# client tcp_max_tw_buckets=$(ip netns exec "$P-c" sysctl -n net.ipv4.tcp_max_tw_buckets)"
  echo "# client ip_local_port_range=$(ip netns exec "$P-c" sysctl -n net.ipv4.ip_local_port_range | tr '\t' ' ')"
}
servers_up() {
  ip netns exec "$P-i" ip addr add "$SERVER4/32" dev lo 2>/dev/null
  ip netns exec "$P-i" ip addr add "$SERVER6/128" dev lo nodad 2>/dev/null
  # iperf3's UDP server answers from an unconnected socket: without a source
  # hint the reply leaves from the interface address (198.18.1.1), conntrack
  # does not see it as the flow's reply and the client never connects.
  ip -n "$P-i" route change 192.0.2.0/24 via 198.18.1.2 src "$SERVER4"
  ip -n "$P-i" route change 198.51.100.0/24 via 198.18.2.2 src "$SERVER4"
  ip -n "$P-i" -6 route change 2001:db8:a::/48 via 2001:db8:ff01::2 src "$SERVER6"
  ip -n "$P-i" -6 route change 2001:db8:b::/48 via 2001:db8:ff02::2 src "$SERVER6"
  ip netns exec "$P-i" taskset -c "$CPU_SERVER" iperf3 -s -p 5201 >/dev/null 2>&1 &
  # one dual-stack listener (bindv6only 0): IPv4 clients arrive v4-mapped
  ip netns exec "$P-i" taskset -c "$CPU_SERVER" "$S8B_DIR/bin/s8bconn" serve "[::]:$CONN_PORT" >/dev/null 2>&1 &
  sleep 0.5
}
# Path evidence (criterion 5; pilot reviews): the internet namespace
# receives every provider's traffic, from provider a on pa and from b on pb
# (its receive runs on CPU 3, never on the router's). Per device, a dynamic
# set of the (family, protocol, server port, client port) tuples seen in the last
# 30 s, refreshed by every packet; a packet arriving on one device whose
# tuple is in the other device's set counts in "cross", a counter that
# never expires, so a path change anywhere in the run is kept until the
# end. A client port is reused for the same server only after its 60 s
# TIME_WAIT (tune raises the client's TIME_WAIT limit to keep it so), so legitimate reuse balanced to the other provider (thousands
# of short connections) does not count. "full" counts failed set updates.
prov_up() {
  ip netns exec "$P-i" nft -f - <<EOF
add table netdev s8bpath
delete table netdev s8bpath
table netdev s8bpath {
  set ta { type ether_type . inet_proto . inet_service . inet_service; flags dynamic, timeout; timeout 30s; size 65536; }
  set tb { type ether_type . inet_proto . inet_service . inet_service; flags dynamic, timeout; timeout 30s; size 65536; }
  counter cross {}
  counter full {}
  chain in_a {
    type filter hook ingress device "pa" priority 0; policy accept;
    meta l4proto { tcp, udp } meta protocol . meta l4proto . th dport . th sport @tb counter name cross
    meta l4proto { tcp, udp } update @ta { meta protocol . meta l4proto . th dport . th sport } accept
    meta l4proto { tcp, udp } counter name full
  }
  chain in_b {
    type filter hook ingress device "pb" priority 0; policy accept;
    meta l4proto { tcp, udp } meta protocol . meta l4proto . th dport . th sport @ta counter name cross
    meta l4proto { tcp, udp } update @tb { meta protocol . meta l4proto . th dport . th sport } accept
    meta l4proto { tcp, udp } counter name full
  }
}
EOF
}
prov_reset() {
  ip netns exec "$P-i" nft flush set netdev s8bpath ta
  ip netns exec "$P-i" nft flush set netdev s8bpath tb
  ip netns exec "$P-i" nft reset counters table netdev s8bpath >/dev/null
}
# prov_check: "a=N b=N cross=N full=N": tuples in each device's set now
# (the last 30 s), packets that crossed providers, failed updates (run-long)
prov_check() {
  ip netns exec "$P-i" nft -j list table netdev s8bpath | python3 -c '
import json, sys
d = json.load(sys.stdin)["nftables"]
sets = {x["set"]["name"]: len(x["set"].get("elem", [])) for x in d if "set" in x}
cnt = {x["counter"]["name"]: x["counter"]["packets"] for x in d if "counter" in x}
print("a=%d b=%d cross=%d full=%d" % (sets["ta"], sets["tb"], cnt["cross"], cnt["full"]))'
}
# Holders: one process in the router, client and internet namespaces whose
# /proc/PID/net/dev s8bsnap.py reads (one process, aligned snapshots).
holders_up() {
  ip netns exec "$P-r" sleep infinity & HOLD_R=$!
  ip netns exec "$P-c" sleep infinity & HOLD_C=$!
  ip netns exec "$P-i" sleep infinity & HOLD_I=$!
}
# Long-flow delivery (criterion 2's byte check): iperf3's data and ACKs as
# received by the client (download) and the server (upload), per family;
# s8bsum.py turns bytes into TCP payload (IP + TCP header with timestamps
# per packet subtracted, so pure ACKs count zero).
lf_up() { # lf_up [NS...] (default c i; S8b Q2: one per host)
  local ns d
  for ns in ${@:-c i}; do
    [ "$ns" = c ] && d=sport || d=dport
    ip netns exec "$P-$ns" nft -f - <<EOF
add table inet s8blf
delete table inet s8blf
table inet s8blf {
  counter lf4 {}
  counter lf6 {}
  chain in {
    type filter hook input priority 0; policy accept;
    meta nfproto ipv4 tcp $d 5201 counter name lf4
    meta nfproto ipv6 tcp $d 5201 counter name lf6
  }
}
EOF
  done
}
bench_up() {
  s8_up veth
  nsr nft delete table netdev s8eg 2>/dev/null   # no router-side egress diagnostics
  tune; servers_up; prov_up; lf_up; holders_up
}

# ------------------------------------------------------------- arms
arm_clear() {
  ft_off
  nsr nft delete table inet s8plain 2>/dev/null
  nsr ip -4 route del default via 192.0.2.1 dev wana metric 1 2>/dev/null
  nsr ip -6 route del default via fe80::1 dev wana metric 1 2>/dev/null
  true
}
arm() { # arm A0|A1|A2|A3
  ARM=$1; arm_clear
  case $1 in
    A1|A2)
      for f in 4 6; do layout_h "$f"; balance "$f" 1 2; done
      s8_nft
      [ "$1" = A1 ] || ft_up "lan, wana, wanb" ;;
    A0|A3)
      for f in 4 6; do ftr_flush "$f"; done
      ftr_nft_del
      nsr ip -4 route add default via 192.0.2.1 dev wana metric 1
      nsr ip -6 route add default via fe80::1 dev wana metric 1
      {
        echo "table inet s8plain {"
        [ "$1" = A0 ] || echo "  flowtable ft { hook ingress priority 0; devices = { lan, wana }; }"
        echo "  chain post { type nat hook postrouting priority srcnat; policy accept; oifname \"wana\" masquerade; }"
        [ "$1" = A0 ] || echo "  chain forward_ft { type filter hook forward priority 0; policy accept; ct state established meta l4proto { tcp, udp } flow add @ft; }"
        echo "}"
      } | nsr nft -f - || { echo "ARM-FAILED $1"; return 1; } ;;
  esac
  nsr conntrack -F >/dev/null 2>&1; true
}
# ruleset_check: the router's ruleset carries no diagnostics (no s8diag, no
# s8eg, no fw set, no dynamic-set update outside the evidence chains)
ruleset_check() {
  local rs; rs=$(nsr nft list ruleset)
  { echo "$rs" | grep -qE "table (inet s8diag|netdev s8eg)|set fw " ; } && { echo "diag-present"; return; }
  [ "$(cat /sys/kernel/tracing/tracing_on 2>/dev/null)" = 1 ] && grep -q . /sys/kernel/tracing/kprobe_events 2>/dev/null && { echo "probes-present"; return; }
  echo "clean"
}

# ------------------------------------------------------------- counters
conds() { echo "temp=$(vcgencmd measure_temp | cut -d= -f2 | tr -d "'C") thr=$(vcgencmd get_throttled | cut -d= -f2) arm_hz=$(vcgencmd measure_clock arm | cut -d= -f2)"; }

# ------------------------------------------------------------- traffic
# gen_start KIND FAM DURATION ARGS...: the generator in the background, its
# JSON output in $RUN/gen.json. KIND tcp (ARGS: streams total_bps [R]),
# udp (ARGS: payload total_bps), conn (ARGS: rate size), mix (ARGS: streams
# total_bps rate size [R]: tcp and conn at once, conn's summary in
# $RUN/gen2.json). A conn size is BYTES (requests and responses) or REQ:RESP.
gen_start() {
  local kind=$1 f=$2 d=$3 dst; shift 3
  [ "$f" = 4 ] && dst=$SERVER4 || dst=$SERVER6
  rm -f "$RUN/gen.json" "$RUN/gen2.json" "$RUN/gen.times"; GEN_PID2=""
  case $kind in
    tcp) local n=$1 bps=$2 r=${3:-}
         nsc taskset -c "$CPU_CLIENT" iperf3 -c "$dst" -p 5201 -t "$d" -P "$n" -b $(( bps / n )) ${r:+-R} -J >"$RUN/gen.json" 2>&1 & ;;
    udp) nsc taskset -c "$CPU_CLIENT" iperf3 -c "$dst" -p 5201 -u -t "$d" -l "$1" -b "$2" -J >"$RUN/gen.json" 2>&1 & ;;
    conn) local a; [ "$f" = 4 ] && a="$dst:$CONN_PORT" || a="[$dst]:$CONN_PORT"
          nsc taskset -c "$CPU_CLIENT" "$S8B_DIR/bin/s8bconn" client "$a" --rate "$1" --duration "$d" --size "${2%%:*}" --resp "${2##*:}" --times "$RUN/gen.times" >"$RUN/gen.json" 2>&1 & ;;
    mix) local a; [ "$f" = 4 ] && a="$dst:$CONN_PORT" || a="[$dst]:$CONN_PORT"
         nsc taskset -c "$CPU_CLIENT" "$S8B_DIR/bin/s8bconn" client "$a" --rate "$3" --duration "$d" --size "${4%%:*}" --resp "${4##*:}" --times "$RUN/gen.times" >"$RUN/gen2.json" 2>&1 &
         GEN_PID2=$!
         nsc taskset -c "$CPU_CLIENT" iperf3 -c "$dst" -p 5201 -t "$d" -P "$1" -b $(( $2 / $1 )) ${5:+-R} -J >"$RUN/gen.json" 2>&1 & ;;
  esac
  GEN_PID=$!
}
# measure LABEL KIND FAM WARMUP DURATION ARGS...: one run. perf counts the
# router CPU's cycles and instructions only between s8bsnap.py's two
# snapshots (events enabled and disabled through perf's control FIFOs), so
# cycles, packets, bytes, CPU time and softnet counters share one window.
# Prints one line of key=value (s8bsum.py). With RAW set, the run's raw
# files are kept in $RAW/LABEL.
measure() {
  local label=$1 kind=$2 f=$3 w=$4 d=$5; shift 5
  nsr conntrack -F >/dev/null 2>&1; prov_reset
  local l0; l0=$(leaks)
  [ "$ARM" != A2 ] || ft_replace
  local c0; c0=$(conds)
  gen_start "$kind" "$f" $((w + d + 3)) "$@"
  sleep "$w"
  rm -f "$RUN/ctl" "$RUN/ack" "$RUN/perf.txt"; mkfifo "$RUN/ctl" "$RUN/ack"
  perf stat -C "$CPU_ROUTER" -e cycles,instructions -x, -D -1 --control "fifo:$RUN/ctl,$RUN/ack" -o "$RUN/perf.txt" -- sleep $((d + 60)) 2>/dev/null &
  local pp=$!
  python3 "$S8B_DIR/s8bsnap.py" --ctl "$RUN/ctl" --ack "$RUN/ack" --secs "$d" --pids "$HOLD_R" "$HOLD_C" "$HOLD_I" >"$RUN/snap.json"
  local off; off=$(nsr conntrack -L 2>/dev/null | grep -c OFFLOAD)   # while the generator still runs
  # perf ignores SIGINT until its workload exits: end the workload instead
  pkill -INT -P "$pp" -x sleep; wait "$pp" 2>/dev/null
  wait "$GEN_PID" $GEN_PID2 2>/dev/null
  local c1; c1=$(conds)
  local l1; l1=$(leaks)
  if [ -n "${RAW:-}" ]; then
    mkdir -p "$RAW/$label"
    cp "$RUN/snap.json" "$RUN/perf.txt" "$RAW/$label/"
    cp "$RUN/gen.json" "$RUN/gen2.json" "$RUN/gen.times" "$RAW/$label/" 2>/dev/null
  fi
  python3 "$S8B_DIR/s8bsum.py" --label "$label" --arm "$ARM" --kind "$kind" --fam "$f" --args "$*" \
    --snap "$RUN/snap.json" --perf "$(cat "$RUN/perf.txt")" --c0 "$c0" --c1 "$c1" --prov "$(prov_check)" --offloaded "$off" \
    --gen "$RUN/gen.json" --gen2 "$RUN/gen2.json" --times "$RUN/gen.times" --leak "$l0 $l1"
}
