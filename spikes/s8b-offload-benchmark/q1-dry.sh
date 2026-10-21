#!/bin/bash
# Q1 dry run (S8b plan, run budget item 6): set-up report, attribution
# validation, the generator-only control, and one short run per arm and
# workload kind, to check counters, windows and reconciliation before any
# sweep. Not a measurement.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
revision
trap 's8_down; ip netns del s8b-g1 2>/dev/null; ip netns del s8b-g2 2>/dev/null' EXIT
bench_up
tune_report
echo "# softnet_stat header row (cpu0): $(head -1 /proc/net/softnet_stat)"
echo "# perf $(perf --version)"

# Attribution: during A1 traffic, receive and transmit events per device and CPU.
arm A1
gen_start tcp 4 8 1 200000000
sleep 3
perf record -q -o "$RUN/attr.data" -a -e net:netif_receive_skb -e net:net_dev_xmit -- sleep 2 >/dev/null 2>&1
wait "$GEN_PID"
log "== attribution (A1, v4 TCP 1 stream 200 Mbit/s): events per event, device, CPU"
perf script -i "$RUN/attr.data" -F cpu,event,trace 2>/dev/null |
  sed -E 's/^ *\[0*([0-9]+)\] *([a-z_:]+): .*dev=([^ ]+).*/\2 \3 cpu\1/' | sort | uniq -c | sort -k2,3 | sed 's/^/# /'

# Generator-only control: the same generator over one veth pair, no router.
ip netns add s8b-g1; ip netns add s8b-g2
ip link add g1 netns s8b-g1 type veth peer name g2 netns s8b-g2
ip -n s8b-g1 link set lo up; ip -n s8b-g2 link set lo up
ip -n s8b-g1 link set g1 up; ip -n s8b-g2 link set g2 up
ip -n s8b-g1 addr add 10.99.0.1/24 dev g1; ip -n s8b-g2 addr add 10.99.0.2/24 dev g2
for n in 1 2; do ip netns exec s8b-g$n ethtool -K g$n gro off gso off tso off >/dev/null; done
ip netns exec s8b-g1 sh -c "echo $MASK_CLIENT > /sys/class/net/g1/queues/rx-0/rps_cpus"
ip netns exec s8b-g2 sh -c "echo $MASK_INET > /sys/class/net/g2/queues/rx-0/rps_cpus"
ip netns exec s8b-g2 taskset -c "$CPU_SERVER" iperf3 -s -p 5202 -1 >/dev/null 2>&1 &
gs=$!; sleep 0.5
ip netns exec s8b-g1 taskset -c "$CPU_CLIENT" iperf3 -c 10.99.0.2 -p 5202 -t 8 -b 200M >/dev/null 2>&1 &
gc=$!; sleep 3
log "== generator-only control (no router, 200 Mbit/s): CPU 2"
perf stat -C "$CPU_ROUTER" -e cycles,instructions -x, -- sleep 3 2>&1 >/dev/null | sed 's/^/# /'
wait "$gc" "$gs"   # never a bare wait: the servers of bench_up never exit

# One short run per arm and kind (5 s warm-up, 10 s window).
for a in A0 A1 A2 A3; do
  arm "$a"
  log "== $a ruleset: $(ruleset_check)"
  measure "dry-tcp" tcp 4 5 10 1 200000000
  measure "dry-tcp-R" tcp 4 5 10 1 200000000 R
  measure "dry-udp64" udp 4 5 10 64 20000000
  measure "dry-conn" conn 4 5 10 100 2048
  measure "dry-tcp6" tcp 6 5 10 1 200000000
  measure "dry-udp512-6" udp 6 5 10 512 50000000
done
