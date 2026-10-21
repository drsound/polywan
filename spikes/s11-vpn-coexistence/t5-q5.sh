#!/bin/bash
# S11 q5 (namespace part): the ARP pair (arp_ignore = 1, arp_announce = 2) on
# conf.all versus per uplink interface, with two lines on one subnet.
#
#   host: u1 192.168.77.11 (uplink), u2 .12 (uplink), u3 .13 (not an uplink),
#         later u4 .14 (a new uplink); all on one switch (bridge in "sw")
#   gw:   .1 on the switch: asks, and counts replies per sender MAC
#
# Per check: broadcast ARP requests from gw for a host address (arping -b),
# replies counted by source MAC (tcpdump in gw); ACD probes (sender 0.0.0.0)
# from the new interface for an address local to the host; a VIP on lo.
set -u
P=s11a
S11_DIR=$(cd "$(dirname "$0")" && pwd)
PASSES=0 FAILS=0 OBSERVED=0
h() { ip netns exec $P-h "$@"; }
g() { ip netns exec $P-g "$@"; }
assert_eq() { if [ "$2" = "$3" ]; then echo "  PASS [$1] $2"; PASSES=$((PASSES + 1)); else echo "  FAIL [$1] got '$2', expected '$3'"; FAILS=$((FAILS + 1)); fi; }
note() { echo "  OBS [$1] $2"; OBSERVED=$((OBSERVED + 1)); }
echo "######## $(basename "$0") (S11 q5) $(date -u +%FT%TZ)"
echo "# kernel $(uname -r), $(arping -V 2>&1 | head -1), revision: $(cat "$S11_DIR/REVISION" 2>/dev/null)"

down() { for n in h g sw; do ip netns del $P-$n 2>/dev/null; done; return 0; }
port() { # port HOST_IF ADDR
  ip link add "$1" netns $P-h type veth peer name "p$1" netns $P-sw
  ip -n $P-sw link set "p$1" master br0 up
  ip -n $P-h link set "$1" up
  [ -n "${2:-}" ] && ip -n $P-h addr add "$2/24" dev "$1"
  return 0
}
up() {
  down
  for n in h g sw; do ip netns add $P-$n; ip -n $P-$n link set lo up; done
  ip -n $P-sw link add br0 type bridge; ip -n $P-sw link set br0 up
  ip link add gw netns $P-g type veth peer name pgw netns $P-sw
  ip -n $P-sw link set pgw master br0 up; ip -n $P-g link set gw up; ip -n $P-g addr add 192.168.77.1/24 dev gw
  h sysctl -qw net.ipv4.conf.all.arp_ignore=0 net.ipv4.conf.all.arp_announce=0 net.ipv4.conf.default.arp_ignore=0 net.ipv4.conf.default.arp_announce=0
  port u1 192.168.77.11; port u2 192.168.77.12; port u3 192.168.77.13
  sleep 1
}
mac() { h cat "/sys/class/net/$1/address"; }
pair() { h sysctl -qw "net.ipv4.conf.$1.arp_ignore=1" "net.ipv4.conf.$1.arp_announce=2"; }
unpair() { h sysctl -qw "net.ipv4.conf.$1.arp_ignore=0" "net.ipv4.conf.$1.arp_announce=0"; }
# who_answers ADDR: interfaces whose MAC answered gw's broadcast requests for ADDR
who_answers() {
  g timeout 4 tcpdump -n -e -i gw -l "arp and arp[6:2] = 2" > /tmp/$P-cap 2>/dev/null &
  sleep 0.5
  g arping -b -c 3 -w 3 -I gw "$1" >/dev/null 2>&1
  wait
  local m n out=
  for n in u1 u2 u3 u4; do
    h ip link show "$n" >/dev/null 2>&1 || continue
    m=$(mac "$n")
    grep -qi "$m" /tmp/$P-cap && out="$out $n"
  done
  echo "${out:- none}" | sed 's/^ //'
}
# acd_answers IF ADDR: interfaces answering an ACD probe (sender 0.0.0.0) sent from IF for ADDR
acd_answers() {
  h timeout 4 tcpdump -n -e -i "$1" -l "arp and arp[6:2] = 2" > /tmp/$P-acd 2>/dev/null &
  sleep 0.5
  h arping -D -c 3 -w 3 -I "$1" "$2" >/dev/null 2>&1
  wait
  local m n out=
  for n in u1 u2 u3 u4; do
    [ "$n" = "$1" ] && continue
    h ip link show "$n" >/dev/null 2>&1 || continue
    m=$(mac "$n"); grep -qi "$m" /tmp/$P-acd && out="$out $n"
  done
  echo "${out:- none}" | sed 's/^ //'
}

echo; echo "=== controls"
up
assert_eq "no hardening: ARP flux (every interface answers for u1's address)" "$(who_answers 192.168.77.11)" "u1 u2 u3"
h sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
assert_eq "conf.all pair: only u1 answers" "$(who_answers 192.168.77.11)" "u1"
h sysctl -qw net.ipv4.conf.all.arp_ignore=0 net.ipv4.conf.all.arp_announce=0

echo; echo "=== per uplink only (u1, u2; u3 is not an uplink)"
pair u1; pair u2
assert_eq "per uplink: u2 does not answer for u1's address; u3 (not an uplink) still does" "$(who_answers 192.168.77.11)" "u1 u3"
assert_eq "per uplink: for u3's address, both uplinks stay silent" "$(who_answers 192.168.77.13)" "u3"
note "scope" "the pair per uplink leaves non-uplink interfaces as they are: u3 still answers for the uplinks' addresses (flux through a non-uplink on the same LAN)"

echo; echo "=== ACD: a new uplink u4 probes for its address while the host already has it (NetworkManager re-acquiring a lease)"
port u4
h ip addr add 192.168.77.14/32 dev lo label lo:acd   # the address local to the host, not yet on u4
assert_eq "ACD probe from u4 for .14, uplinks paired, u3 not: who answers" "$(acd_answers u4 192.168.77.14)" "u3"
pair u3
assert_eq "ACD probe with every interface on the LAN paired: nobody answers" "$(acd_answers u4 192.168.77.14)" "none"
unpair u3
h ip addr del 192.168.77.14/32 dev lo
# A genuine duplicate must still be detected: gw takes .15, u4 probes .15.
g ip addr add 192.168.77.15/24 dev gw
gwmac=$(g cat /sys/class/net/gw/address)
h timeout 4 tcpdump -n -e -i u4 -l "arp and arp[6:2] = 2" > /tmp/$P-dup 2>/dev/null &
sleep 0.5; h arping -D -c 3 -w 3 -I u4 192.168.77.15 >/dev/null 2>&1; wait
assert_eq "a genuine duplicate (gw owns .15): the ACD probe is answered by gw, uplinks paired" "$(grep -qi "$gwmac" /tmp/$P-dup && echo detected || echo missed)" detected
g ip addr del 192.168.77.15/24 dev gw
# u4 has no IPv4 address yet: does it answer for the host's addresses before it is paired?
note "u4 without an IPv4 address, not paired, answers for u1's address" "$(who_answers 192.168.77.11 | grep -qw u4 && echo yes || echo no)"
pair u4   # a new uplink is paired when it appears

echo; echo "=== recreation: u2 deleted and re-created (per-interface values are lost)"
h ip link del u2
port u2 192.168.77.12
assert_eq "re-created u2 before re-application: flux back" "$(who_answers 192.168.77.11)" "u1 u2 u3"
note "u2 after recreation" "arp_ignore=$(h sysctl -n net.ipv4.conf.u2.arp_ignore) arp_announce=$(h sysctl -n net.ipv4.conf.u2.arp_announce) (default.* = $(h sysctl -n net.ipv4.conf.default.arp_ignore))"
pair u2
assert_eq "re-applied at appearance: fixed again" "$(who_answers 192.168.77.11)" "u1 u3"
# Near-simultaneous: u2 recreated while gw asks continuously (10 requests per second), the pair
# applied 0.5 s after the recreation, and a positive control never applied; requests received
# by u2 and its replies counted inside the window, from timestamped captures.
race() { # race APPLY(yes|no): "requests at u2 in the window / replies from u2 in the window"
  g timeout 6 tcpdump -tt -n -e -i gw -l "arp and arp[6:2] = 2" > /tmp/$P-race-rep 2>/dev/null &
  # One request every 0.1 s (this arping takes whole-second intervals only).
  ( for k in $(seq 1 40); do g arping -b -c 1 -w 1 -I gw 192.168.77.11 >/dev/null 2>&1 & sleep 0.1; done ) &
  sleep 0.5
  h ip link del u2; port u2 192.168.77.12
  local t0; t0=$(date +%s.%N)
  h timeout 4 tcpdump -tt -n -i u2 -l "arp and arp[6:2] = 1" > /tmp/$P-race-req 2>/dev/null &
  sleep 0.5
  [ "$1" = yes ] && pair u2
  local t1; t1=$(date +%s.%N)
  sleep 3; wait 2>/dev/null
  local m; m=$(mac u2)
  python3 - "$t0" "$t1" "$m" /tmp/$P-race-req /tmp/$P-race-rep <<'PY'
import sys
t0, t1, mac = float(sys.argv[1]), float(sys.argv[2]), sys.argv[3].lower()
req = [float(l.split()[0]) for l in open(sys.argv[4]) if l[:1].isdigit()]
rep = [float(l.split()[0]) for l in open(sys.argv[5]) if l[:1].isdigit() and mac in l.lower()]
print("%d/%d" % (sum(t0 <= x <= t1 for x in req), sum(t0 <= x <= t1 + 0.05 for x in rep)) + " (window %.0f ms; replies from u2 after it: %d)" % ((t1 - t0) * 1000, sum(x > t1 + 0.05 for x in rep)))
PY
}
note "recreation, pair applied 0.5 s later: requests at u2 in the window / its replies" "$(race yes)"
note "positive control, recreation never re-paired: requests / replies" "$(race no)"
pair u2

echo; echo "=== a VIP on lo"
h ip addr add 192.168.77.100/32 dev lo
assert_eq "VIP on lo: answered only by the non-uplink u3 (uplinks paired)" "$(who_answers 192.168.77.100)" "u3"
pair u3
assert_eq "VIP on lo with u3 paired too: nobody answers (what arp_ignore = 1 breaks)" "$(who_answers 192.168.77.100)" "none"
unpair u3; h ip addr del 192.168.77.100/32 dev lo

echo; echo "=== pre-existing conf.all and restoration"
h sysctl -qw net.ipv4.conf.all.arp_ignore=2
before="all=$(h sysctl -n net.ipv4.conf.all.arp_ignore) u1=$(h sysctl -n net.ipv4.conf.u1.arp_ignore)"
note "effective value is the maximum of all and the interface" "all.arp_ignore=2, u1=1: u1 answers only for addresses of its subnet on it (arp_ignore 2)"
unpair u1; unpair u2
assert_eq "per-interface restoration leaves conf.all untouched" "all=$(h sysctl -n net.ipv4.conf.all.arp_ignore) u1=$(h sysctl -n net.ipv4.conf.u1.arp_ignore)" "all=2 u1=0"
note "before restoration" "$before"
down
echo
echo "RESULT $(basename "$0"): PASS=$PASSES FAIL=$FAILS OBS=$OBSERVED"
[ "$FAILS" -eq 0 ]
