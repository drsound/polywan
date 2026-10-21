#!/bin/bash
# S8b Q1 diagnosis (2026-10-18), outside the timed runs: where the ~1 s p99
# connection latency of the (c) cells at 300 connections/s comes from.
#   q1-latdiag.sh   (on the Pi, nothing else running; RATE, DUR, ARMS,
#                    PORTS = client ip_local_port_range, O = output dir)
# Bench as q1-blocks.sh, runs of DUR s back to back (conntrack flushed
# between, as measure does), arms A1 A1 A0 A0; every 10 s the TCP
# retransmission and listen counters of client, server and router, the
# router's conntrack statistics, softnet drops, TIME_WAIT counts.
# Results (results/q1-latdiag, results/q1-latdiag-ports): with the default
# range (32768-60999) connect() tries the 14 116 ports of one parity first
# (__inet_hash_connect, v6.18); one client to one server port at 300/s keeps
# ~18 000 in TIME_WAIT, so from ~47 s every connect() walks that whole half:
# completions fall to 160-230/s for ~25 s, then burst to 600/s, the server's
# accept queue overflows (ListenOverflows 58-401 per run), SYNs are
# retransmitted after 1 s; p99 0.60-1.01 s in A1 and A0 alike, so neither
# PolyWAN nor offload. PORTS="1024 65535": p99 1.9-2.1 ms, max 11 ms, no SYN
# retransmission, no overflow.
set -u
cd /root/spikes/s8/spikes/s8-flow-offload || exit 1
. ../s8b-offload-benchmark/s8blib.sh
RATE=${RATE:-300} DUR=${DUR:-100}
O=${O:-/root/latdiag}; rm -rf "$O"; mkdir -p "$O"
trap 's8_down' EXIT
bench_up
[ -z "${PORTS:-}" ] || nsc sysctl -qw net.ipv4.ip_local_port_range="$PORTS"
tune_report
echo "# client ip_local_port_range=$(nsc sysctl -n net.ipv4.ip_local_port_range)"
K='TcpRetransSegs|TcpExtTCPSynRetrans|TcpExtTCPTimeouts|TcpExtTCPLossProbes|TcpExtListenOverflows|TcpExtListenDrops|TcpExtTCPReqQFullDrop|TcpExtSyncookiesSent|TcpExtTCPTimeWaitOverflow|TcpExtTW |TcpExtTWRecycled|TcpExtPAWSEstab|TcpExtTCPAbortOnData|TcpOutRsts|TcpAttemptFails|TcpEstabResets|TcpExtTCPChallengeACK|TcpExtTCPACKSkippedSynRecv|TcpExtTCPACKSkippedChallenge|TcpExtTCPSpuriousRTOs|TcpExtTCPDSACKRecv|TcpExtTCPOFOQueue|TcpExtTCPRcvQDrop|TcpExtTCPBacklogDrop|TcpExtTCPMinTTLDrop|TcpExtTCPZeroWindowDrop|TcpExtTCPDeferAcceptDrop|TcpExtTCPSACKDiscard|TcpExtTCPLostRetransmit|TcpExtTCPFastRetrans|TcpExtTCPSlowStartRetrans|TcpInErrs|TcpExtTCPRetransFail|TcpExtTCPSynRetrans|TcpExtPAWSActive|TcpExtPAWSPassive'
snap() { # snap TAG
  local ns
  for ns in c i r; do
    ip netns exec "$P-$ns" nstat -asz | grep -E "^($K)" | awk -v t="$1" -v n="$ns" '$2 != 0 { print t, n, $1, $2 }'
  done
  nsr conntrack -S 2>/dev/null | python3 -c '
import sys, collections
s = collections.Counter()
for l in sys.stdin:
    for kv in l.split()[1:]:
        k, v = kv.split("=")
        s[k] += int(v)
print(sys.argv[1], "r ct", " ".join(f"{k}={v}" for k, v in sorted(s.items()) if v))' "$1"
  echo "$1 r ctcount $(nsr cat /proc/sys/net/netfilter/nf_conntrack_count) tw_c=$(nsc ss -Htan state time-wait | wc -l) tw_i=$(ip netns exec "$P-i" ss -Htan state time-wait | wc -l) synrecv_i=$(ip netns exec "$P-i" ss -Htan state syn-recv | wc -l)"
  python3 -c '
import sys
r = [l.split() for l in open("/proc/net/softnet_stat")]
print(sys.argv[1], "softnet drop=%d squeeze=%d" % (sum(int(x[1], 16) for x in r), sum(int(x[2], 16) for x in r)))' "$1"
}
n=0
for a in ${ARMS:-A1 A1 A0 A0}; do
  n=$((n + 1)); arm "$a" || exit 1
  nsr conntrack -F >/dev/null 2>&1
  R=$O/run$n-$a; mkdir -p "$R"
  snap "run$n-$a t=0" >>"$O/counters.txt"
  nsc taskset -c "$CPU_CLIENT" "$S8B_DIR/bin/s8bconn" client "$SERVER4:$CONN_PORT" --rate "$RATE" --duration "$DUR" --size 200 --resp 2048 --times "$R/gen.times" >"$R/gen.json" 2>&1 &
  g=$!
  for t in $(seq 10 10 "$DUR"); do sleep 10; snap "run$n-$a t=$t" >>"$O/counters.txt"; done
  wait "$g"
  snap "run$n-$a end" >>"$O/counters.txt"
  echo "run$n $a $(cat "$R/gen.json")" | tee -a "$O/summary.txt"
done
