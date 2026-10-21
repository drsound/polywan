#!/bin/bash
# S10: address-only multipath hash (fib_multipath_hash_policy 3, fields
# 0x0003) against 2.0's layer-4 hash (policy 1), forwarded and local traffic,
# both families. The 2.0 layout (FR-ROUTE-3) is installed by script with a
# balancing route over a and b.
#   1 stickiness   one address pair, >= 10 000 flows varying ports/protocol/flow label
#   2 distribution >= 1 000 distinct pairs, weights 1:1 (AS-01) and 3:1 (AS-02)
#   3 changes      fraction of 1 000 pairs moved by weight, member and order changes
#   4 pinning      established connections across a hash policy change
# Round 2: every phase starts with the router's conntrack table flushed and
# uses distinct source ports (UDP; TCP's ephemeral ports avoid TIME_WAIT
# tuples), so each flow is a fresh routing decision (the
# prerouting restore would otherwise reuse an old entry's path); counts,
# errors and coverage are asserted; pinning compares each connection's
# uplink before and after the change.
set -u
P=s10
SHIFT=24
S10_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$S10_DIR/../lib/netns.sh"
sed 's/^/# revision: /' "$S10_DIR/REVISION" 2>/dev/null || echo "# revision: REVISION file missing"
echo "# kernel $(uname -r), $(nft --version), $(ip -V)"
trap topo_down EXIT
obs() { printf 'OBS  %s\n' "$*"; }
log() { echo "$(date +%T) $*"; }
COUNT="python3 $S10_DIR/s10count.py"

topo_up
# The internet answers on 198.19.0.0/16 too (more than 1 000 IPv4 destinations).
ip -n "$P-i" route add local 198.19.0.0/16 dev lo
nsr nft -f - <<'EOF'
table inet s10obs {
  set e4 { type ipv4_addr . ifname; flags dynamic; counter; size 65535; }
  set e6 { type ipv6_addr . ifname; flags dynamic; counter; size 65535; }
  set fl { typeof ip6 flowlabel; flags dynamic; size 65535; }
  chain post {
    type filter hook postrouting priority 300; policy accept;
    meta nfproto ipv4 update @e4 { ip daddr . oifname }
    meta nfproto ipv6 update @e6 { ip6 daddr . oifname }
    meta nfproto ipv6 udp dport 9 update @fl { ip6 flowlabel }
  }
}
EOF
for f in 4 6; do ftr_install "$f" 1 2 3; balance "$f" 1 2; done
ftr_nft 1 2 3
reset_obs() { nsr nft flush set inet s10obs e4; nsr nft flush set inet s10obs e6; nsr nft flush set inet s10obs fl; }
# fresh: a new measurement phase, no conntrack entry left from the previous one
fresh() { nsr conntrack -F >/dev/null 2>&1; reset_obs; }
# SPORT: the next base of distinct source ports (wraps within 20000-59999)
SPORT=20000
next_sports() { SPORT=$(( SPORT + $1 )); [ $SPORT -gt 49999 ] && SPORT=20000; true; }
hash_policy() { # hash_policy 1|3|0
  local f
  for f in ipv4 ipv6; do
    nsr sysctl -qw "net.$f.fib_multipath_hash_policy=$1"
    [ "$1" = 3 ] && nsr sysctl -qw "net.$f.fib_multipath_hash_fields=0x0003"
  done
  true
}
# dsts FAM N [BASE]: N destinations
dsts() {
  local f=$1 n=$2 i
  for i in $(seq 1 "$n"); do
    if [ "$f" = 4 ]; then echo "198.19.$((i / 250)).$((i % 250 + 1))"; else printf '2001:db8:100::%x:%x\n' $((i / 250)) $((i % 250 + 1)); fi
  done
}
# udp_flows NS N DST...: N UDP datagrams, each from a fresh socket with its
# own source port (distinct tuples), cycling over the destinations; prints
# peer.py's {"sent", "errors"} and records it in UDP_RES.
udp_flows() {
  local ns=$1 n=$2; shift 2
  UDP_RES=$(ip netns exec "$P-$ns" $PEER send "$@" --port 9 --count "$n" --sport "$SPORT")
  next_sports "$n"
}
# all_sent N: UDP_RES reports N datagrams sent and no error
all_sent() { python3 -c 'import json,sys; r=json.loads(sys.argv[1]); print("yes" if r["sent"]==int(sys.argv[2]) and not r["errors"] else "no: "+sys.argv[1])' "$UDP_RES" "$1"; }
# udp_from NS SRCS... -- DST...: one datagram from each source address to each destination
udp_from() {
  local ns=$1; shift
  ip netns exec "$P-$ns" python3 - "$@" <<'PY'
import socket, sys
i = sys.argv.index("--"); srcs = sys.argv[1:i]; ds = sys.argv[i + 1:]
for src in srcs:
    for d in ds:
        s = socket.socket(socket.AF_INET6 if ":" in d else socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((src, 0))
        s.sendto(b"x", (d, 9))
        s.close()
PY
}
# The client gets 50 addresses for the many-sources distribution.
for i in $(seq 100 149); do
  nsc ip addr add "10.1.0.$i/24" dev lan
  nsc ip addr add "fd00:1::$(printf '%x' "$i")/64" dev lan nodad
done
C4=(); C6=(); for i in $(seq 100 149); do C4+=("10.1.0.$i"); C6+=("fd00:1::$(printf '%x' "$i")"); done

log "== 1 stickiness: one address pair"
for pol in 3 1; do
  hash_policy $pol
  for f in 4 6; do
    for who in client router; do
      ns=c; [ $who = router ] && ns=r
      d=$(dsts "$f" 1 | head -1)
      fresh; udp_flows "$ns" 10000 "$d"; sleep 0.3
      p=$(nsr nft -j list set inet s10obs "e$f" | $COUNT packets)
      us=$(all_sent 10000)
      fresh; tr=$(ip netns exec "$P-$ns" $PEER conn "$d" --port 7 --count 1000); sleep 0.3
      pt=$(nsr nft -j list set inet s10obs "e$f" | $COUNT packets)
      tok=$(python3 -c 'import json,sys; r=json.loads(sys.argv[1]); print("yes" if sum(r["peers"].values())==1000 and not r["errors"] else "no: "+sys.argv[1])' "$tr")
      check "v$f $who, policy $pol: 10 000 distinct UDP flows sent, no error" '^yes$' "$us"
      check "v$f $who, policy $pol: 1 000 TCP connections completed, no error" '^yes$' "$tok"
      if [ $pol = 3 ]; then
        check "v$f $who, policy 3: every UDP packet of the pair on one uplink" '^[abc]=10000$' "$p"
        check "v$f $who, policy 3: every TCP packet of the pair on one uplink" '^[abc]=[0-9]+$' "$pt"
        check "v$f $who, policy 3: UDP and TCP of the pair on the same uplink" '^same$' "$([ "${p%%=*}" = "${pt%%=*}" ] && echo same || echo "UDP $p, TCP $pt")"
      else
        obs "v$f $who, policy 1 (control): UDP $p, TCP $pt"
      fi
    done
  done
done
# IPv6 policy 0 includes the flow label: the control that labels vary.
nsr sysctl -qw net.ipv6.fib_multipath_hash_policy=0
d=$(dsts 6 1 | head -1); fresh; udp_flows c 2000 "$d"; sleep 0.3
labels=$(nsr nft -j list set inet s10obs fl | python3 -c 'import json,sys; print(sum(len(o["set"].get("elem",[])) for o in json.load(sys.stdin)["nftables"] if "set" in o))')
obs "v6 client, policy 0 (addresses and flow label): $(nsr nft -j list set inet s10obs e6 | $COUNT packets), $labels distinct flow labels in 2 000 flows"
check "v6 client: flow labels vary across the flows (the policy-0 control is meaningful)" '^([2-9][0-9]{2,}|1[0-9]{3,})' "$labels"
obs "v6 automatic flow labels: net.ipv6.auto_flowlabels=$(nsr sysctl -n net.ipv6.auto_flowlabels), client $(nsc sysctl -n net.ipv6.auto_flowlabels)"

log "== 2 distribution"
share() { # share SUMMARY UPLINK -> percentage of pairs on UPLINK
  python3 -c 'import re,sys; d=dict(re.findall(r"(\w+)=(\d+)", sys.argv[1])); print(round(100*int(d.get(sys.argv[2],0))/int(d["pairs"]),1))' "$1" "$2"
}
in_range() { python3 -c 'import sys; v=float(sys.argv[1]); print("yes" if float(sys.argv[2]) <= v <= float(sys.argv[3]) else "no")' "$@"; }
for pol in 3 1; do
  hash_policy $pol
  for f in 4 6; do
    for w in 1 3; do
      WEIGHT[1]=$w; WEIGHT[2]=1; balance "$f" 1 2
      mapfile -t D < <(dsts "$f" 1200)
      fresh; udp_flows c 1200 "${D[@]}"; sleep 0.3
      s=$(nsr nft -j list set inet s10obs "e$f" | $COUNT summary); a=$(share "$s" a)
      check "v$f policy $pol, weights $w:1: 1 200 datagrams sent, no error" '^yes$' "$(all_sent 1200)"
      check "v$f policy $pol, weights $w:1: 1 200 pairs seen, none split" '^pairs=1200 split=0 ' "$s"
      fresh
      if [ "$f" = 4 ]; then udp_from c "${C4[@]}" -- $(dsts 4 20); else udp_from c "${C6[@]}" -- $(dsts 6 20); fi
      sleep 0.3
      s2=$(nsr nft -j list set inet s10obs "e$f" | $COUNT packets)
      lo=45; hi=55; [ $w = 3 ] && { lo=70; hi=80; }
      if [ $pol = 3 ]; then
        check "v$f policy 3, weights $w:1, 1 200 pairs: a carries $a% (expected $lo-$hi)" '^yes$' "$(in_range "$a" $lo $hi)"
        obs "v$f policy 3, weights $w:1: $s; 50 sources x 20 destinations: $s2"
      else
        obs "v$f policy 1, weights $w:1, 1 200 pairs: a $a% ($s); 50 x 20: $s2"
      fi
    done
  done
done
WEIGHT[1]=1; WEIGHT[2]=1

log "== 3 changes (policy 3, 1 000 pairs)"
hash_policy 3
mapping() { # mapping FAM: "DST UPLINK" lines for 1 000 pairs, fresh flows
  fresh; mapfile -t D < <(dsts "$1" 1000); udp_flows c 1000 "${D[@]}"; sleep 0.3
  local s; s=$(nsr nft -j list set inet s10obs "e$1" | $COUNT summary)
  [ "$(all_sent 1000)" = yes ] && [[ "$s" == "pairs=1000 split=0 "* ]] || echo "mapping incomplete: $UDP_RES $s" >&2
  MAP_OK=$(( MAP_OK + 1 ))
  [[ "$s" == "pairs=1000 split=0 "* ]] || MAP_BAD=$(( MAP_BAD + 1 ))
  nsr nft -j list set inet s10obs "e$1" | $COUNT map
}
MAP_OK=0; MAP_BAD=0
moved() { python3 -c '
import sys
a = dict(l.split() for l in open(sys.argv[1])); b = dict(l.split() for l in open(sys.argv[2]))
common = [d for d in a if d in b]
print(f"{100 * sum(a[d] != b[d] for d in common) / len(common):.1f}% of {len(common)} pairs moved")' "$1" "$2"; }
TMPD=$(mktemp -d)
for f in 4 6; do
  balance "$f" 1 2; mapping "$f" >"$TMPD/base"
  mapping "$f" >"$TMPD/again";  obs "v$f same route, fresh flows: $(moved "$TMPD/base" "$TMPD/again")"
  WEIGHT[1]=3; balance "$f" 1 2; mapping "$f" >"$TMPD/w31"; WEIGHT[1]=1
  obs "v$f weights 1:1 -> 3:1: $(moved "$TMPD/base" "$TMPD/w31")"
  balance "$f" 1 2 3; mapping "$f" >"$TMPD/add"
  obs "v$f member c added: $(moved "$TMPD/base" "$TMPD/add")"
  balance "$f" 1 2; mapping "$f" >"$TMPD/back"
  obs "v$f member c removed again: $(moved "$TMPD/base" "$TMPD/back")"
  balance "$f" 2 1; mapping "$f" >"$TMPD/swap"
  obs "v$f nexthop order swapped (b, a): $(moved "$TMPD/base" "$TMPD/swap")"
  balance "$f" 1 2
  # A strategy table with the same members, reached by a policy value.
  nsr ip "$(fam_flag "$f")" route replace default table $((T + 64 + 5)) metric 100 proto "$PROTO" \
    $(if [ "$f" = 4 ]; then echo nexthop via 192.0.2.1 dev wana weight 1 nexthop via 198.51.100.1 dev wanb weight 1; else echo nexthop via fe80::1 dev wana weight 1 nexthop via fe80::1 dev wanb weight 1; fi)
  r_rule "$f" pref $((B + 305)) fwmark "$(enc 0x85)/$MASK" lookup $((T + 64 + 5))
  NFT_POLICIES="    iifname \"lan\" ct direction original meta mark set meta mark & $NOTMASK | $(enc 0x85) return" ftr_nft 1 2 3
  mapping "$f" >"$TMPD/strat"
  obs "v$f a strategy table with the same members instead of balancing: $(moved "$TMPD/base" "$TMPD/strat")"
  ftr_nft 1 2 3
done
rm -rf "$TMPD"
check "every mapping phase saw 1 000 pairs, none split ($MAP_OK phases)" '^0$' "$MAP_BAD"

log "== 4 pinning across a hash policy change"
# Ten connections under the layer-4 hash; once all are established their
# uplinks are recorded, the policy and weights change, and after 5 s (longer
# than peer.py's 3 s no-echo threshold) each must still echo, on the same uplink.
for f in 4 6; do
  hash_policy 1; fresh
  pids=(); RD=$(mktemp -d)
  for i in $(seq 1 10); do
    d=$(dsts "$f" $((2000 + i)) | tail -1)
    nsc $PEER long "$d" --period 0.1 --ready "$RD/ready-$i" >"$RD/long-$i" 2>&1 & pids+=($!)
  done
  for _ in $(seq 1 50); do [ "$(ls "$RD"/ready-* 2>/dev/null | wc -l)" -eq 10 ] && break; sleep 0.1; done
  sleep 1
  nsr nft -j list set inet s10obs "e$f" | $COUNT map >"$RD/before"
  sb=$(nsr nft -j list set inet s10obs "e$f" | $COUNT summary)
  reset_obs; hash_policy 3; WEIGHT[1]=3; balance "$f" 1 2; sleep 5
  nsr nft -j list set inet s10obs "e$f" | $COUNT map >"$RD/after"
  sa=$(nsr nft -j list set inet s10obs "e$f" | $COUNT summary)
  # The background PIDs are the namespace wrappers' subshells: stop the
  # clients themselves, then wait for their results.
  pkill -TERM -f "peer.py long"; wait "${pids[@]}" 2>/dev/null
  WEIGHT[1]=1; balance "$f" 1 2
  check "v$f ten connections established before the change" '^10$' "$(ls "$RD"/ready-* 2>/dev/null | wc -l)"
  check "v$f   ten connections seen before and after the change" '^10 10$' "$(wc -l <"$RD/before") $(wc -l <"$RD/after")"
  check "v$f   no connection split over two uplinks, before ($sb) and after ($sa)" '^pairs=10 split=0 .*\|pairs=10 split=0 ' "$sb|$sa"
  check "v$f   each on the same uplink before and after" '^same$' "$(cmp -s "$RD/before" "$RD/after" && echo same || diff "$RD/before" "$RD/after" | tr '\n' ' ')"
  check "v$f   no error, every connection still echoing (max gap < 1 s)" '^ok$' "$(python3 -c '
import json, sys
rs = [json.loads(open(p).read().strip().splitlines()[-1]) for p in sys.argv[1:]]
bad = [r for r in rs if r["error"] or r["max_gap"] >= 1 or r["received"] < 50]
print("ok" if len(rs) == 10 and not bad else f"bad: {bad}")' "$RD"/long-*)"
  obs "v$f uplinks of the ten connections: $(cut -d' ' -f2 "$RD/after" | sort | uniq -c | tr -s ' \n' ' ')"
  rm -rf "$RD"
done

summary
