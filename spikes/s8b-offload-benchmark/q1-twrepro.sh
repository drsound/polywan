#!/bin/bash
# S8b Q1: TIME_WAIT overflow reproduction (2026-10-17), outside the harness.
#   q1-twrepro.sh [RATE [DUR [TW]]]   (on the Pi, nothing else running)
# Client and server namespaces (twc, tws) over one veth, s8bconn at RATE
# connections/s for DUR s; every 10 s the client's TIME_WAIT count and
# TcpExtTCPTimeWaitOverflow. TW: tcp_max_tw_buckets for the client namespace.
# Results: 300/s, default 16 384: overflow from 55 s, 2 230 in 90 s; 65 536:
# the count settles near 18 300, no overflow.
RATE=${1:-300} DUR=${2:-90} TW=${3:-}
B=/root/spikes/s8/spikes/s8b-offload-benchmark/bin/s8bconn
ip netns del twc 2>/dev/null; ip netns del tws 2>/dev/null
ip netns add twc; ip netns add tws
ip link add tw0 netns twc type veth peer name tw1 netns tws
ip -n twc addr add 10.99.0.1/24 dev tw0; ip -n twc link set tw0 up; ip -n twc link set lo up
ip -n tws addr add 10.99.0.2/24 dev tw1; ip -n tws link set tw1 up; ip -n tws link set lo up
[ -n "$TW" ] && ip netns exec twc sysctl -qw net.ipv4.tcp_max_tw_buckets="$TW"
echo "rate=$RATE dur=$DUR $(ip netns exec twc sysctl net.ipv4.tcp_max_tw_buckets)"
ip netns exec tws "$B" serve 10.99.0.2:9000 >/dev/null 2>&1 & srv=$!
sleep 1
ip netns exec twc nstat -n
ip netns exec twc "$B" client 10.99.0.2:9000 --rate "$RATE" --duration "$DUR" --size 200 --resp 2048 > /root/twrepro.json 2>&1 &
cli=$!
for t in $(seq 10 10 "$DUR"); do
  sleep 10
  echo "t=$t tw=$(ip netns exec twc ss -Htan state time-wait | wc -l) $(ip netns exec twc nstat -az TcpExtTCPTimeWaitOverflow | awk '/Overflow/{print "overflow="$2}')"
done
wait "$cli"; cat /root/twrepro.json
kill "$srv"; ip netns del twc; ip netns del tws
