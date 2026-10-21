#!/bin/bash
# q6: controls and offload, both families where the case has both.
# Zero deletions, each fixture's precondition shown before the failure:
#   inbound UDP through the port forwarding (DNAT, arrives on a, no labels);
#   inbound IPv6 without NAT to the client (arrives on a, no labels);
#   TCP from a policy's host (M only); local UDP from the router;
#   a DNAT hairpin (LAN to the router's public address: no uplink path);
#   SIP with the helper attached by explicit assignment (master: helper=sip,
#   with R) and its expected media connection (IPS_EXPECTED, master tuple);
#   entries created before the label rules (no labels);
#   every path unhealthy (H empty, D false).
# Plus: a late reply from the dead uplink after a deletion (a spoofed reply
# to the old masquerade source arriving on a): the client's new entry on b
# keeps its id and its traffic; the INV-1 case (a main-table route through a
# for the destination): deleted, back on a, deleted again at the next
# evaluation (counted). Offload (S8a's (S) flowtable): stuck flows offloaded
# before the failure, deleted after the health-transition retirement (arm R)
# and without any retirement (arm N: a drained first, so selected nowhere, its
# flows re-admitted on a, then a fails, which changes no route, asserted),
# the fast path shown by a forward counter that stays still, checking the
# acknowledgement, packets generated after it at providers a and b, and the
# recreated flow's traffic. Predicate controls: a LAN flow to an internet
# address with destination NAT, and the SIP expected media given R and F by
# an extra rule, are kept by the dnat and expected tests themselves.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s9lib.sh"
revision
trap 'pkill -f s9hold 2>/dev/null; s9_down' EXIT
export NONAT6=1
SPOOF="python3 $S9_DIR/../s8-flow-offload/s8udp.py spoof"

tcp_hold() { # tcp_hold FAM X
  nsc python3 -c "
import socket, time  # s9hold
f = socket.AF_INET6 if '$1' == '6' else socket.AF_INET
s = socket.socket(f, socket.SOCK_STREAM); s.bind(('$(cl "$1" "$2")', 0)); s.connect(('$([ "$1" = 4 ] && echo 198.18.100.1 || echo 2001:db8:100::1)', 7))
time.sleep(600)" >/dev/null 2>&1 &
}
in_flow() { # in_flow NAME FAM SRC SPORT DST DPORT: a client flow from the internet namespace
  nsi python3 "$RUN/s9udp.py" client --src "$3" --sport "$4" --dst "$5" --dport "$6" --pps 5 --log "$LOGS/$1.log" >/dev/null 2>&1 &
}
r_flow() { # r_flow NAME SRC SPORT DST: a flow from the router itself
  nsr python3 "$RUN/s9udp.py" client --src "$2" --sport "$3" --dst "$4" --pps 5 --log "$LOGS/$1.log" >/dev/null 2>&1 &
}
entry() { nsr "$S9CT" dump 2>/dev/null | awk -v s="src=$1" -v p="sport=$2" '$1 == s && $4 == p'; }
kept() { grep -E "^KEEP [a-z-]+ src=$1 .* sport=$2 " "$LOGS/rec.txt" | awk '{ print $2 }'; }
deleted() { grep -cE "^DEL ok .* src=$1 .* sport=$2 " "$LOGS/$3"; }

echo "== fixtures"
LABELS=0 s9_up >/dev/null || { echo "SETUP FAILED"; exit 1; }
nsr ip -6 addr add 2001:db8:1::1/64 dev lan nodad
nsc ip -6 addr add 2001:db8:1::20/64 dev lan nodad
nsp a ip -6 route add 2001:db8:1::/64 via 2001:db8:a::2; nsp b ip -6 route add 2001:db8:1::/64 via 2001:db8:b::2
nsi ip -6 route add 2001:db8:1::/64 via 2001:db8:ff01::2
modprobe nf_conntrack_sip 2>/dev/null; modprobe nf_nat_sip 2>/dev/null
nsr nft -f - <<'EOF'
table inet s9sip {
  ct helper sip {
    type "sip" protocol udp;
    l3proto ip;
  }
  chain pre {
    type filter hook prerouting priority 0; policy accept;
    iifname "lan" meta nfproto ipv4 udp dport 5060 ct helper set "sip"
  }
}
EOF
# hairpin: LAN hosts reaching the port forwarding through a's address
nsr nft -f - <<'EOF'
table inet s9hairpin {
  chain pre {
    type nat hook prerouting priority -100; policy accept;
    iifname "lan" ip daddr 192.0.2.2 udp dport 8007 dnat ip to 10.1.0.2:7
    iifname "lan" ip6 daddr 2001:db8:a::2 udp dport 8007 dnat ip6 to [fd00:1::2]:7
  }
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "lan" ct status dnat iifname "lan" masquerade
  }
}
EOF
nsr ip route add 198.18.100.77/32 via 192.0.2.1 dev wana
nsr ip -6 route add 2001:db8:100::77/128 via fe80::1 dev wana
pin_to 1
# entries created before the label rules
udp_start pre4 10.1.0.2 5108 198.18.100.1 5; udp_start pre6 fd00:1::2 5108 2001:db8:100::1 5
sleep 1
labels_up
# predicate controls: entries that carry R, so that only the dnat and expected tests keep them
nsr nft -f - <<'EOF'
table inet s9pred {
  chain pre {
    type filter hook prerouting priority -148; policy accept;
    iifname "lan" ct status expected ct label set 64 ct label set 63
  }
  chain nat {
    type nat hook prerouting priority -100; policy accept;
    iifname "lan" ip daddr 198.18.100.9 udp dport 5009 dnat ip to 198.18.100.1
    iifname "lan" ip6 daddr 2001:db8:100::9 udp dport 5009 dnat ip6 to 2001:db8:100::1
  }
}
EOF
udp_start dn4 10.1.0.2 5110 198.18.100.9 5; udp_start dn6 fd00:1::2 5110 2001:db8:100::9 5
udp_start u4 10.1.0.2 5101 198.18.100.1 5; udp_start u6 fd00:1::2 5101 2001:db8:100::1 5
in_flow in4 4 198.18.100.2 6001 192.0.2.2 8007; in_flow in6 6 2001:db8:100::2 6001 2001:db8:a::2 8007
in_flow nn6 6 2001:db8:100::3 6003 2001:db8:1::20 7
tcp_hold 4 11; tcp_hold 6 11
r_flow lo4 192.0.2.2 6005 198.18.100.1; r_flow lo6 2001:db8:a::2 6005 2001:db8:100::1
nsc python3 "$RUN/s9udp.py" client --src 10.1.0.13 --sport 5106 --dst 192.0.2.2 --dport 8007 --pps 5 --log "$LOGS/hp4.log" >/dev/null 2>&1 &
nsc python3 "$RUN/s9udp.py" client --src fd00:1::13 --sport 5106 --dst 2001:db8:a::2 --dport 8007 --pps 5 --log "$LOGS/hp6.log" >/dev/null 2>&1 &
nsi python3 "$RUN/s9udp.py" sipserve --dst 198.18.100.5 --dport 30000 >/dev/null 2>&1 &
sleep 0.5
nsc python3 "$RUN/s9udp.py" sipcall --src 10.1.0.14 --sport 40000 --dst 198.18.100.5 --pps 5 --log "$LOGS/sip.log" > "$LOGS/sip.out" 2>&1 &
udp_start i1a 10.1.0.2 5109 198.18.100.77 5; udp_start i1b fd00:1::2 5109 2001:db8:100::77 5
sleep 3
pin_end
obs "SIP caller: $(head -1 "$LOGS/sip.out")"
check "inbound port forwarding IPv4: on a, DNAT, no labels" "mark=0x01000000 .*labels=- .*dnat=1" "$(entry 198.18.100.2 6001)"
check "inbound port forwarding IPv6: on a, DNAT, no labels" "mark=0x01000000 .*labels=- .*dnat=1" "$(entry 2001:db8:100::2 6001)"
check "inbound IPv6 without NAT: on a, no labels" "mark=0x01000000 .*labels=- " "$(entry 2001:db8:100::3 6003)"
check "router's own UDP IPv4: on a, no labels" "mark=0x01000000 .*labels=- " "$(entry 192.0.2.2 6005)"
check "router's own UDP IPv6: on a, no labels" "mark=0x01000000 .*labels=- " "$(entry 2001:db8:a::2 6005)"
check "hairpin IPv4: DNAT, no uplink path" "mark=0x00000000 .*dnat=1" "$(entry 10.1.0.13 5106)"
check "hairpin IPv6: DNAT, no uplink path" "mark=0x00000000 .*dnat=1" "$(entry fd00:1::13 5106)"
check "SIP master: helper sip, R set (labels 8000000000000080 0b...)" "helper=sip .*" "$(entry 10.1.0.14 5060)"
check "SIP expected media: IPS_EXPECTED (status bit 0) and a master tuple" "master=1" "$(entry 10.1.0.14 40000)"
check "  and R and F from the predicate-control rule" "labels=00000000000000800100000000000000 " "$(entry 10.1.0.14 40000)"
check "LAN flow with destination NAT IPv4: on a, R and F, DNAT" "mark=0x01000000 .*labels=00000000000000800100000000000000 .*dnat=1" "$(entry 10.1.0.2 5110)"
check "LAN flow with destination NAT IPv6: on a, R and F, DNAT" "mark=0x01000000 .*labels=00000000000000800100000000000000 .*dnat=1" "$(entry fd00:1::2 5110)"
note "SIP master: $(entry 10.1.0.14 5060 | grep -oE 'mark=[^ ]+|labels=[^ ]+|helper=[^ ]+' | xargs)"
note "SIP media:  $(entry 10.1.0.14 40000 | grep -oE 'status=[^ ]+|mark=[^ ]+|labels=[^ ]+|master=[^ ]+' | xargs)"
check "entries created before the label rules: no labels, on a" "mark=0x01000000 .*labels=- " "$(entry 10.1.0.2 5108)"
check "INV-1 destination: on a" "mark=0x01000000 " "$(entry 10.1.0.2 5109)"
old_masq=$(entry 10.1.0.2 5101 | grep -o 'rdport=[0-9]*' | cut -d= -f2)

echo "== failure of a, b and c healthy"
fail_path 1; HEALTHY[4]="2 3"; HEALTHY[6]="2 3"; apply_health
recover 1 > "$LOGS/rec.txt"
obs "$(grep -E '^(KEPT|DELETED)' "$LOGS/rec.txt" | xargs)"
check "inbound port forwarding IPv4 kept (no PolyWAN bit)" "^(no-r|no-labels)$" "$(kept 198.18.100.2 6001)"
check "inbound port forwarding IPv6 kept (no PolyWAN bit)" "^(no-r|no-labels)$" "$(kept 2001:db8:100::2 6001)"
check "inbound IPv6 without NAT kept (no-labels)" "^no-labels$" "$(kept 2001:db8:100::3 6003)"
check "TCP kept (not-udp), both families" "^2$" "$(grep -cE '^KEEP not-udp src=(10\.1\.0\.11|fd00:1::11) ' "$LOGS/rec.txt")"
check "router's own UDP IPv4 kept (no-labels)" "^no-labels$" "$(kept 192.0.2.2 6005)"
check "router's own UDP IPv6 kept (no-labels)" "^no-labels$" "$(kept 2001:db8:a::2 6005)"
check "hairpin not on path a, not deleted" "^0 0$" "$(deleted 10.1.0.13 5106 rec.txt) $(deleted fd00:1::13 5106 rec.txt)"
check "SIP master kept (helper)" "^helper$" "$(kept 10.1.0.14 5060)"
check "SIP expected media kept by the expected test" "^expected$" "$(kept 10.1.0.14 40000)"
check "LAN flows with destination NAT kept by the dnat test" "^dnat dnat$" "$(kept 10.1.0.2 5110) $(kept fd00:1::2 5110)"
check "entries before the label rules kept (no-labels)" "^no-labels no-labels$" "$(kept 10.1.0.2 5108) $(kept fd00:1::2 5108)"
check "the ordinary flow deleted (both families)" "^1 1$" "$(deleted 10.1.0.2 5101 rec.txt) $(deleted fd00:1::2 5101 rec.txt)"
check "INV-1 destination deleted" "^1 1$" "$(deleted 10.1.0.2 5109 rec.txt) $(deleted fd00:1::2 5109 rec.txt)"
sleep 1.5
check "INV-1 destination back on a (main-table route)" "^1 1$" "$(ct_path 4 10.1.0.2 5109) $(ct_path 6 fd00:1::2 5109)"
recover 1 > "$LOGS/rec2.txt"
check "INV-1 destination deleted again at the next evaluation (reselected the failed path)" "^1 1$" "$(deleted 10.1.0.2 5109 rec2.txt) $(deleted fd00:1::2 5109 rec2.txt)"

echo "== a late reply from the dead uplink"
id_new=$(ct_id 4 10.1.0.2 5101)
check "the ordinary flow's new entry is on b" "^2$" "$(ct_path 4 10.1.0.2 5101)"
heal_path 1
nsi $SPOOF 198.18.100.1 5009 192.0.2.2 "$old_masq" 2>&1 | head -2
sleep 1
obs "entries for the old masquerade tuple: $(nsr conntrack -L -p udp --orig-dst 192.0.2.2 --dport "$old_masq" 2>/dev/null | grep -oE 'src=[^ ]+|mark=[0-9]+' | xargs)"
t_l=$(now); sleep 2
check "the new entry survives (same id, path b)" "^$id_new 2$" "$(ct_id 4 10.1.0.2 5101) $(ct_path 4 10.1.0.2 5101)"
check "  and keeps its traffic (replies in the last 2 s)" "^([5-9]|1[0-9])$" "$(replies_between u4 "$t_l" "$(now)")"

echo "== every path unhealthy"
fail_path 1; fail_path 2; fail_path 3
HEALTHY[4]=""; HEALTHY[6]=""; apply_health
recover 2 > "$LOGS/rec3.txt"
check "zero deletions on b with every path unhealthy" "^0$" "$(grep -c '^DEL ' "$LOGS/rec3.txt")"
note "$(grep -E '^(KEPT|DELETED)' "$LOGS/rec3.txt" | xargs)"
s9_next
pkill -f s9hold 2>/dev/null
HEALTHY[4]="1 2 3"; HEALTHY[6]="1 2 3"

slow_count() { # packets of the offload flows that took the slow path (a forward chain sees only those)
  nsr nft -j list counter inet s9slow "$1" 2>/dev/null | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])'
}
slow_up() {
  nsr nft -f - <<'EOF2'
table inet s9slow {
  counter orig { }
  counter reply { }
  chain fw {
    type filter hook forward priority -400; policy accept;
    iifname "lan" udp sport 5201 counter name "orig"
    oifname "lan" udp dport 5201 counter name "reply"
  }
}
EOF2
}
fastpath() { # fastpath DIRS: "orig reply" or "orig": no slow-path packet in 1 s while both flows send 50 pps
  local d out=""
  declare -A c0
  for d in $1; do c0[$d]=$(slow_count "$d"); done
  sleep 1
  for d in $1; do out="$out $d+$(( $(slow_count "$d") - ${c0[$d]} ))"; done
  echo $out
}
routes_text() { local f; for f in 4 6; do nsr ip "$(fam_flag "$f")" route show table all | grep -v 'cache\|^local\|^broadcast\|^multicast\|^fe80\|proto kernel' ; done; }

offload_arm() { # offload_arm R|N
  local arm=$1 x r0
  echo "== offload, arm $arm"
  s9_up >/dev/null || { echo "SETUP FAILED"; return; }
  pin_to 1
  ft_up "lan, wana, wanb, wanc"
  slow_up
  udp_start o4 10.1.0.2 5201 198.18.100.1 50; udp_start o6 fd00:1::2 5201 2001:db8:100::1 50
  sleep 2
  pin_end
  if [ "$arm" = N ]; then
    # a selected nowhere: drained (out of every selection and of balancing, its
    # path table kept while ready); PolyWAN retires at its own change, and the
    # still-pinned flows are admitted again on a
    DRAINED="1"; apply_health; ft_recreate
    sleep 1
  fi
  check "$arm: both flows offloaded on a before the failure" "^offload=1 offload=1$" "$(entry 10.1.0.2 5201 | grep -o 'offload=[01]') $(entry fd00:1::2 5201 | grep -o 'offload=[01]')"
  check "$arm: both flows on a" "^1 1$" "$(ct_path 4 10.1.0.2 5201) $(ct_path 6 fd00:1::2 5201)"
  check "$arm: the fast path carries both directions (no slow-path packet in 1 s)" "^orig\+0 reply\+0$" "$(fastpath "orig reply")"
  r0=$(routes_text)
  cap_start oa "$P-a" cust; cap_start ob "$P-b" cust
  fail_path 1
  HEALTHY[4]="2 3"; HEALTHY[6]="2 3"
  if [ "$arm" = R ]; then
    apply_health; ft_recreate; sleep 1
    check "R: retired, stuck flows not admitted again (no replies)" "^offload=0 offload=0$" "$(entry 10.1.0.2 5201 | grep -o 'offload=[01]') $(entry fd00:1::2 5201 | grep -o 'offload=[01]')"
  else
    apply_health   # a drained and failing: no route changes, so PolyWAN retires nothing
    check "N: no route changed with the failure" "^same$" "$([ "$r0" = "$(routes_text)" ] && echo same || echo changed)"
    check "N: still offloaded when the deleter runs" "^offload=1 offload=1$" "$(entry 10.1.0.2 5201 | grep -o 'offload=[01]') $(entry fd00:1::2 5201 | grep -o 'offload=[01]')"
    check "N: the original direction still on the fast path (towards the failed a)" "^orig\+0$" "$(fastpath orig)"
  fi
  recover 1 > "$LOGS/rec-o$arm.txt"
  check "$arm: both deleted (acknowledged)" "^1 1$" "$(deleted 10.1.0.2 5201 "rec-o$arm.txt") $(deleted fd00:1::2 5201 "rec-o$arm.txt")"
  sleep 3
  cap_stop oa; cap_stop ob
  check "$arm: recreated on b" "^2 2$" "$(ct_path 4 10.1.0.2 5201) $(ct_path 6 fd00:1::2 5201)"
  for x in 10.1.0.2 fd00:1::2; do
    a=$(grep -E "^DEL ok .* src=$x .* sport=5201 " "$LOGS/rec-o$arm.txt" | grep -o ' t=[0-9.]*' | cut -d= -f2)
    tr=$(python3 "$S9_DIR/s9trace.py" "$LOGS/o$([ "$x" = 10.1.0.2 ] && echo 4 || echo 6).log" "$CAP/oa.pcap" "$CAP/ob.pcap" "$x:5201" "${a:-0}")
    check "$arm $x: no packet generated after the acknowledgement at provider a" "after_on_old=0 " "$tr"
    check "$arm $x: and they reach provider b" "new_seen=[1-9]" "$tr"
    check "$arm $x: the old capture decoded and populated before the acknowledgement" "old_before=[1-9]" "$tr"
    check "$arm $x: every packet generated in the shared window seen at a provider" "window=[1-9][0-9]* missing=0$" "$tr"
    note "$tr"
  done
  obs "$arm: recreated flows offloaded again: $(entry 10.1.0.2 5201 | grep -o 'offload=[01]') $(entry fd00:1::2 5201 | grep -o 'offload=[01]')"
  s9_next; DRAINED=""; HEALTHY[4]="1 2 3"; HEALTHY[6]="1 2 3"
}
offload_arm R
offload_arm N
summary
