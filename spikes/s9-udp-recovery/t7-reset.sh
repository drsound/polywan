#!/bin/bash
# q7: the explicit reset of flows older than the label rules
# (bl3-slots-draft.md §9.9), both families, while the lines are healthy.
# Positive (candidates): flows created before the label rules (an unmatched
# host and a policy's host); flows with only a foreign label (bit 5, from a
# foreign rule that also holds the labels reference); a client in a prefix
# routed behind a LAN router (10.5.0.0/24, fd00:5::/64 via the client).
# Negative: masqueraded router-originated UDP from the router's LAN address
# (a foreign masquerade rule, FR-NAT-4); the router's own IPv6 LAN source;
# a DNAT hairpin (no uplink path); inbound port forwarding (DNAT); inbound
# IPv6 without NAT; entries with PolyWAN's bits but no R (labelled while
# recovery was off). Guards: refused with recovery off and without the label
# rules. The dry run lists exactly the candidates; the reset deletes them;
# with only a healthy (classification unchanged) the recreated entries are
# labelled, back on a, and keep their external port (a collision-free
# fixture).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s9lib.sh"
revision
trap 's9_down' EXIT
export NONAT6=1

ups() { echo 1,2,3; }
reset() { # reset [s9ct reset options]
  nsr ip -o addr show | awk '{ sub("/.*", "", $4); print $4 }' > "$RUN/local.txt"   # host addresses, not their prefixes
  { nsr ip -4 route show dev lan; nsr ip -6 route show dev lan; } | awk '$1 != "default" && $1 !~ /^fe80/ { print $1 }' > "$RUN/down.txt"
  nsr "$S9CT" reset --mask "$MASK" --uplinks "$(ups)" --local-addrs "$RUN/local.txt" --downlink-routes "$RUN/down.txt" \
    --nat "1:4+6,2:4+6,3:4+6" "$@"
}
entry() { nsr "$S9CT" dump 2>/dev/null | awk -v s="src=$1" -v p="sport=$2" '$1 == s && $4 == p'; }
cand() { grep -cE "^CANDIDATE src=$1 .* sport=$2 " "$LOGS/dry.txt"; }

LABELS=0 s9_up >/dev/null || { echo "SETUP FAILED"; exit 1; }
nsr ip -6 addr add 2001:db8:1::1/64 dev lan nodad
nsc ip -6 addr add 2001:db8:1::20/64 dev lan nodad
nsp a ip -6 route add 2001:db8:1::/64 via 2001:db8:a::2
nsi ip -6 route add 2001:db8:1::/64 via 2001:db8:ff01::2
# a prefix behind a LAN router (the client namespace stands for it)
nsc ip link add r5 type dummy; nsc ip link set r5 up
nsc ip addr add 10.5.0.1/24 dev r5; nsc ip -6 addr add fd00:5::1/64 dev r5 nodad
nsr ip route add 10.5.0.0/24 via 10.1.0.2 dev lan; nsr ip -6 route add fd00:5::/64 via fd00:1::2 dev lan
nsr nft -f - <<'EOF'
table inet foreignlab {
  chain pre {
    type filter hook prerouting priority -148; policy accept;
    iifname "lan" ip saddr 10.1.0.19 ct state new ct label set 5
    iifname "lan" ip6 saddr fd00:1::19 ct state new ct label set 5
  }
}
table inet foreignnat {
  chain post {
    type nat hook postrouting priority 90; policy accept;
    oifname "wana" ip saddr 10.1.0.1 masquerade
  }
}
table inet s9hairpin {
  chain pre {
    type nat hook prerouting priority -100; policy accept;
    iifname "lan" ip daddr 192.0.2.2 udp dport 8007 dnat ip to 10.1.0.2:7
  }
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "lan" ct status dnat iifname "lan" masquerade
  }
}
EOF
pin_to 1
# before the label rules
udp_start o2a 10.1.0.2 5301 198.18.100.1 5; udp_start o2b fd00:1::2 5301 2001:db8:100::1 5
udp_start o11a 10.1.0.11 5311 198.18.100.1 5; udp_start o11b fd00:1::11 5311 2001:db8:100::1 5
udp_start f19a 10.1.0.19 5319 198.18.100.1 5; udp_start f19b fd00:1::19 5319 2001:db8:100::1 5
udp_start r5a 10.5.0.1 5305 198.18.100.1 5; udp_start r5b fd00:5::1 5305 2001:db8:100::1 5
nsr python3 "$RUN/s9udp.py" client --src 10.1.0.1 --sport 5321 --dst 198.18.100.1 --pps 5 --log "$LOGS/rl4.log" >/dev/null 2>&1 &
nsr python3 "$RUN/s9udp.py" client --src fd00:1::1 --sport 5321 --dst 2001:db8:100::1 --pps 5 --log "$LOGS/rl6.log" >/dev/null 2>&1 &
nsc python3 "$RUN/s9udp.py" client --src 10.1.0.13 --sport 5313 --dst 192.0.2.2 --dport 8007 --pps 5 --log "$LOGS/hp.log" >/dev/null 2>&1 &
nsi python3 "$RUN/s9udp.py" client --src 198.18.100.2 --sport 6301 --dst 192.0.2.2 --dport 8007 --pps 5 --log "$LOGS/in4.log" >/dev/null 2>&1 &
nsi python3 "$RUN/s9udp.py" client --src 2001:db8:100::3 --sport 6303 --dst 2001:db8:1::20 --dport 7 --pps 5 --log "$LOGS/nn6.log" >/dev/null 2>&1 &
sleep 2
# labelled while recovery was off: PolyWAN bits, no R
REC=0 labels_up
udp_start m12a 10.1.0.12 5312 198.18.100.1 5; udp_start m12b fd00:1::12 5312 2001:db8:100::1 5
udp_start m2a 10.1.0.2 5302 198.18.100.1 5; udp_start m2b fd00:1::2 5302 2001:db8:100::1 5
sleep 2
check "guard: refused without the label rules" "refused: the label rules are not installed" "$(reset --recovery 1 --rules-ready 0 --dry-run 2>&1)"
check "guard: refused with recovery off" "refused: recovery is off" "$(reset --recovery 0 --rules-ready 1 --dry-run 2>&1)"
labels_up
reset --recovery 1 --rules-ready 1 --dry-run > "$LOGS/dry.txt"
obs "$(grep -E '^(EXCLUDED|CANDIDATES)' "$LOGS/dry.txt" | xargs)"
for c in "10.1.0.2 5301" "fd00:1::2 5301" "10.1.0.11 5311" "fd00:1::11 5311" "10.1.0.19 5319" "fd00:1::19 5319" "10.5.0.1 5305" "fd00:5::1 5305"; do
  check "candidate: $c" "^1$" "$(cand $c)"
done
for c in "10.1.0.1 5321" "fd00:1::1 5321" "10.1.0.13 5313" "198.18.100.2 6301" "2001:db8:100::3 6303" "10.1.0.12 5312" "fd00:1::12 5312" "10.1.0.2 5302" "fd00:1::2 5302"; do
  check "not a candidate: $c" "^0$" "$(cand $c)"
done
check "exactly 8 candidates" "^CANDIDATES 8$" "$(grep '^CANDIDATES' "$LOGS/dry.txt")"
check "  the router's masqueraded UDP has source NAT (the case the local-address test covers)" "snat=1" "$(entry 10.1.0.1 5321)"
declare -A port
for c in "10.1.0.2 5301" "fd00:1::2 5301" "10.1.0.11 5311" "fd00:1::11 5311" "10.1.0.19 5319" "fd00:1::19 5319" "10.5.0.1 5305" "fd00:5::1 5305"; do port[$c]=$(entry $c | grep -o 'rdport=[0-9]*'); done
reset --recovery 1 --rules-ready 1 > "$LOGS/reset.txt"
check "reset: 8 deleted" "^RESET ok=8$" "$(grep '^RESET' "$LOGS/reset.txt")"
sleep 1.5
# every recreated candidate: on a, labelled as a new connection (the foreign
# rule is still installed, so it sets bit 5 again), its external port kept
for c in "10.1.0.2 5301:00000000000000800100000000000000" "fd00:1::2 5301:00000000000000800100000000000000" \
         "10.1.0.11 5311:00000000000000800700000000000000" "fd00:1::11 5311:00000000000000800700000000000000" \
         "10.1.0.19 5319:20000000000000800100000000000000" "fd00:1::19 5319:20000000000000800100000000000000" \
         "10.5.0.1 5305:00000000000000800100000000000000" "fd00:5::1 5305:00000000000000800100000000000000"; do
  e=${c%:*}; l=${c##*:}
  check "recreated $e: on a, labels $l" "mark=0x01000000 .*labels=$l " "$(entry $e)"
  check "  external port kept" "${port[$e]}" "$(entry $e | grep -o 'rdport=[0-9]*')"
done
summary
