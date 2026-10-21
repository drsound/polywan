#!/bin/bash
# B': the fix for F1 agreed with the reviewers, on layout H with the 2.0 mark
# lifecycle chains (restore in output, assignment in postrouting) installed.
# Terminal local policies (last_resort "block" or "ready") compile, in
# declaration order, into routing rules (h_local) and into one output filter
# chain where the first matching policy ends evaluation:
#   falling through: return
#   terminal: egress through a member -> return; a new original-direction
#   connection with a zero conntrack field through an uplink outside the
#   strategy -> reject (tcp reset for TCP, icmpx admin-prohibited otherwise)
# Gate: uid policies see mark field zero or any group value (0xa0-0xbf, 0xa0
# being the never-allocated group 0); group policies
# their value. Plumbing exceptions as the kill switch's (S6c).
# BP_GATE=zero restricts uid policies to field zero (the round-4 proposal,
# shown wrong by the reviewers) for the control of case 4.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s7lib.sh"
revision
trap 's7_down; pkill -f "s7sock.py tcplong" 2>/dev/null; pkill -f "s7sock.py listen" 2>/dev/null' EXIT
LOGS=$RUN/logs
OK='"error": null'
UP='"(peer|reply_from)": "?[0-9a-f]'

s7_up
mkdir -p "$LOGS"
trace_on
# Server ranges whose longest common prefix (RFC 6724 rule 8) is with a chosen
# uplink's address, so that the kernel picks that address for the retry (case
# 11): inside a's and b's /48s (the internet routes those /48s to the
# providers; a /64 local route is more specific), and 2001:db8:d:1::/64 for c
# (15 bits in common with c's third group, 13 with a's and b's; provider C
# routes the whole of c's /48 back into its tunnel, so a range inside it loops).
for x in a b d; do nsi ip -6 route add local 2001:db8:$x:1::/64 dev lo; done
G=$(gval 4)          # the group of the group policies
UIDSEL="iif lo uidrange $TUID-$TUID"
ALLUP=(wana wanb wanc)

# ------------------------------------------------------------------ B' chain
# bp_install SPEC...: SPEC = KIND:WHO:MEMBERS[:WHAT]
#   KIND fall|term; WHO uid|grp|grpN|uid0; MEMBERS ids, e.g. 2 or 23 or - (none);
#   WHAT optional nft selector text with _ for spaces (e.g. meta_l4proto_tcp_th_dport_7)
bp_install() {
  local body="" spec kind who mem what sel m rej ifs
  for spec in "$@"; do
    IFS=: read -r kind who mem what <<<"$spec"
    what=${what//_/ }
    case $who in
      uid)  sel="meta skuid $TUID meta mark & $MASK $UIDGATE" ;;
      uid0) sel="meta skuid 0 meta mark & $MASK $UIDGATE" ;;
      grp)  sel="meta mark & $MASK == $G" ;;
      grp*) sel="meta mark & $MASK == $(gval "${who#grp}")" ;;
    esac
    sel="$sel $what"
    if [ "$kind" = fall ]; then body+="    $sel return"$'\n'; continue; fi
    ifs=(); rej=()
    for m in 1 2 3; do
      if [[ "$mem" == *$m* ]]; then ifs+=("\"${IFACE[$m]}\""); else rej+=("\"${IFACE[$m]}\""); fi
    done
    [ ${#ifs[@]} -gt 0 ] && body+="    $sel oifname { $(IFS=,; echo "${ifs[*]}") } return"$'\n'
    local new="ct state new ct direction original ct mark & $MASK == 0 oifname { $(IFS=,; echo "${rej[*]}") }"
    body+="    $sel $new meta l4proto tcp $BP_TCP"$'\n'
    body+="    $sel $new reject with icmpx admin-prohibited"$'\n'
    body+="    $sel return"$'\n'
  done
  nsr nft delete table inet s7bp 2>/dev/null
  nsr nft -f - <<EOF
table inet s7bp {
  chain out {
    type filter hook output priority 0; policy accept;
    fib daddr type { broadcast, multicast } counter return comment "ex-nonunicast"
    ip6 daddr ff00::/8 counter return comment "ex-mcast6"
    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-report, mld2-listener-report } counter return comment "ex-nd"
    udp sport 68 udp dport 67 counter return comment "ex-dhcp4"
    udp sport 546 udp dport 547 counter return comment "ex-dhcp6"
    ct state related counter return comment "ex-related"
$body  }
}
EOF
}
bp_off() { nsr nft delete table inet s7bp 2>/dev/null; true; }
# exc NAME: packets counted by the plumbing exception with that comment
exc() { nsr nft -j list chain inet s7bp out | python3 -c '
import json, sys
for o in json.load(sys.stdin)["nftables"]:
    r = o.get("rule")
    if r and r.get("comment") == sys.argv[1]:
        print(sum(e["counter"]["packets"] for e in r["expr"] if "counter" in e))' "$1"; }
set_gate() { if [ "${1:-full}" = zero ]; then UIDGATE="== 0"; else UIDGATE="{ 0, $(gval 0)-$(gval 31) }"; fi; }
set_gate full
BP_TCP="reject with tcp reset"

# Routing: layout H; selections 3 = {b}, 5 = {} (empty), 6 = {c}.
base() { local f=$1; layout_h "$f"; sel_fill "$f" 3 2; h_sel "$f" 3; h_sel "$f" 5; sel_fill "$f" 6 3; h_sel "$f" 6; }

# run WHO KIND DST [args]: WHO user | root | g (group G) | ug (uid TUID + mark G, TCP only)
run() {
  local who=$1 kind=$2 d=$3; shift 3
  case $who in
    user) nsr setpriv --reuid="$TUID" --regid="$TUID" --clear-groups --inh-caps=-all $SOCK "$kind" "$d" "$@" ;;
    root) nsr $SOCK "$kind" "$d" "$@" ;;
    g)    nsr $SOCK "$kind" "$d" --mark "$G" "$@" ;;
    ug)   nsr $SOCK uidswap "$d" --create-uid "$TUID" --connect-uid 0 --mark "$G" "$@" ;;
  esac
}
# between LABEL: report leak-sink traffic since the previous case ended (outside every case)
between() { [ -n "${LEAK_END:-}" ] && [ "$(leaks)" != "$LEAK_END" ] && obs "leak sink changed between cases, before $1: $LEAK_END -> $(leaks)"; true; }
# to LABEL FAM DST EGRESS_RE RESULT_RE: one TCP connection of the test user to DST
to() {
  local label=$1 f=$2 d=$3 ere=$4 rre=$5 r e
  N_DST=$((N_DST + 1)); between "v$f $label"; nsr nft flush set inet s7obs "e$f"; leak_mark
  r=$(run user tcp "$d"); sleep 0.2; e=$(egress "$f" "$d")
  leak_case "v$f $label"; LEAK_END=$(leaks)
  check "v$f $label: egress $e" "$ere" "$e"
  check "v$f $label: result" "$rre" "$r"
}
# kase LABEL FAM WHO KIND EGRESS_RE RESULT_RE [args]
kase() {
  local label=$1 f=$2 who=$3 kind=$4 ere=$5 rre=$6; shift 6
  next_dst; local d r e; d=$(dst "$f")
  between "v$f $label"; nsr nft flush set inet s7obs "e$f"; leak_mark
  r=$(run "$who" "$kind" "$d" "$@"); sleep 0.2; e=$(egress "$f" "$d")
  leak_case "v$f $label"; LEAK_END=$(leaks)
  check "v$f $label: egress $e" "$ere" "$e"
  check "v$f $label: result" "$rre" "$r"
  LAST="$e $r"
}
NONE='^none$'
REJ='"error": "(ECONNREFUSED|EACCES|EPERM|ENETUNREACH|EHOSTUNREACH)"'

for f in 4 6; do
  log "== v$f 1 uid policy, terminal, members {b}"
  base "$f"; h_local "$f" 0 3 term $UIDSEL; bp_install term:uid:2
  kase "1a selection full: through b" "$f" user tcp '^b/b:[0-9]+$' "$OK"
  sel_empty "$f" 3
  kase "1b empty: TCP rejected" "$f" user tcp "$NONE" "$REJ"; obs "v$f 1b TCP (tcp reset): $LAST"
  kase "1c empty: unconnected UDP rejected" "$f" user sendto "$NONE" "$REJ"
  kase "1d empty: connected UDP rejected" "$f" user udp "$NONE" "$REJ"
  kase "1e empty: ping socket, nothing leaves" "$f" user icmp "$NONE" '.*'; obs "v$f 1e ping: $LAST"
  next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"
  r=$(nsr setpriv --reuid="$TUID" --regid="$TUID" --clear-groups --inh-caps=-all python3 -c '
import socket, sys
d = sys.argv[1]; s = socket.socket(socket.AF_INET6 if ":" in d else socket.AF_INET, socket.SOCK_DGRAM)
out = []
for i in range(3):
    try: s.sendto(b"x", (d, 7)); out.append("sent")
    except OSError as e: out.append(__import__("errno").errorcode[e.errno])
print(" ".join(out))' "$d"); sleep 0.2
  check "v$f 1f empty: one unconnected socket, three sendto, each rejected ($r)" '^(EPERM|ENETUNREACH) (EPERM|ENETUNREACH) (EPERM|ENETUNREACH)$' "$r"
  check "v$f 1f   nothing leaves" "$NONE" "$(egress "$f" "$d")"
  BP_TCP="reject with icmpx admin-prohibited" bp_install term:uid:2
  kase "1g empty, TCP verdict icmpx instead of reset: rejected" "$f" user tcp "$NONE" "$REJ" --timeout 5; obs "v$f 1g TCP (icmpx): $LAST"
  bp_off
  kase "1h control without B': empty" "$f" user tcp '.*' '.*'; obs "v$f 1h without B': $LAST"

  log "== v$f 2 group policy, terminal, members {b}"
  base "$f"; h_local "$f" 0 3 term fwmark "$G/$MASK"; bp_install term:grp:2
  kase "2a selection full: through b" "$f" g tcp '^b/b:[0-9]+$' "$OK"
  sel_empty "$f" 3
  kase "2b empty: TCP rejected" "$f" g tcp "$NONE" "$REJ"
  kase "2c empty: unconnected UDP rejected" "$f" g sendto "$NONE" "$REJ"
  kase "2d empty, foreign low bits on the mark: still rejected" "$f" root tcp "$NONE" "$REJ" --mark "$(printf '0x%08x' $(( G | 0x5 )))"

  log "== v$f 3 earlier falling-through policy overlapping (TCP port 7 -> empty selection 5)"
  base "$f"; sel_empty "$f" 3
  h_local "$f" 0 5 fall fwmark "$G/$MASK" ipproto tcp dport 7; h_local "$f" 1 3 term fwmark "$G/$MASK"
  bp_install fall:grp:-:meta_l4proto_tcp_th_dport_7 term:grp:2
  kase "3a TCP port 7: the falling-through policy, default stage (a), not rejected" "$f" g tcp '^a/a:[0-9]+$' "$OK"
  kase "3b UDP: the terminal policy, rejected" "$f" g sendto "$NONE" "$REJ"

  log "== v$f 4 uid policy declared before a group policy; socket of the uid carrying the group value"
  base "$f"; sel_empty "$f" 3
  h_local "$f" 0 3 term $UIDSEL; h_local "$f" 1 6 fall fwmark "$G/$MASK"
  bp_install term:uid:2 fall:grp:-
  kase "4a the uid policy applies (first match): rejected" "$f" ug tcp "$NONE" "$REJ"
  set_gate zero; bp_install term:uid:2 fall:grp:-
  kase "4b control, gate 'field zero' only" "$f" ug tcp '.*' '.*'; obs "v$f 4b gate zero: $LAST (F1 reopened if it left)"
  set_gate full

  log "== v$f 5 group policy declared before a uid policy"
  base "$f"; sel_empty "$f" 3
  h_local "$f" 0 6 fall fwmark "$G/$MASK"; h_local "$f" 1 3 term $UIDSEL
  bp_install fall:grp:- term:uid:2
  kase "5a the group policy applies: through c, not rejected" "$f" ug tcp '^c/c:[0-9]+$' "$OK"

  log "== v$f 6 stale group value (no policy for group 7) reaches a uid policy"
  base "$f"; sel_empty "$f" 3; h_local "$f" 0 3 term $UIDSEL; bp_install term:uid:2
  kase "6a rejected by the uid policy" "$f" root uidswap "$NONE" "$REJ" --create-uid "$TUID" --connect-uid 0 --mark "$(gval 7)"
  kase "6b value 0xa0 (group 0, never allocated) reaches the uid policy: rejected" "$f" root uidswap "$NONE" "$REJ" --create-uid "$TUID" --connect-uid 0 --mark "$(gval 0)"

  log "== v$f 7 earlier terminal policy allowing c, later terminal policy for b"
  base "$f"; sel_empty "$f" 3
  h_local "$f" 0 6 term fwmark "$G/$MASK"; h_local "$f" 1 3 term $UIDSEL
  bp_install term:grp:3 term:uid:2
  kase "7a through c, not rejected by the later policy" "$f" ug tcp '^c/c:[0-9]+$' "$OK"

  log "== v$f 8 main-table route through a non-member uplink"
  base "$f"; h_local "$f" 0 3 term $UIDSEL
  if [ "$f" = 4 ]; then M=198.18.100.250; nsr ip -4 route add $M/32 via 192.0.2.1 dev wana
  else M=2001:db8:100::fa; nsr ip -6 route add $M/128 via fe80::1 dev wana; fi
  bp_off; nsr nft flush set inet s7obs "e$f"; r=$(run user tcp "$M"); sleep 0.2
  check "v$f 8a control without B': main bypass through a" '^a/a:[0-9]+$' "$(egress "$f" "$M")"
  bp_install term:uid:2; nsr nft flush set inet s7obs "e$f"; r=$(run user tcp "$M"); sleep 0.2
  check "v$f 8b with B': rejected (INV-1 amendment for terminal local policies)" '^none "error": "(ECONNREFUSED|EACCES|EPERM)"$' "$(egress "$f" "$M") $(echo "$r" | grep -o '"error": "[A-Z]*"')"
  nsr ip "$(fam_flag "$f")" route del "$M" dev wana

  log "== v$f 9 plumbing and probes under a uid-0 terminal policy, members {b}"
  base "$f"; h_local "$f" 0 3 term uidrange 0-0; bp_install term:uid0:2
  if [ "$f" = 4 ]; then PD=192.0.2.1; DS=68; DD=67; else PD=2001:db8:a::1; DS=546; DD=547; fi
  nsr nft flush set inet s7obs "e$f"
  r=$(nsr python3 -c '
import socket, sys
d, sp, dp = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET6 if ":" in d else socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("::" if ":" in d else "0.0.0.0", sp))
try: s.sendto(b"x", (d, dp)); print("sent")
except OSError as e: print("error", e)' "$PD" $DS $DD); sleep 0.2
  check "v$f 9a DHCP client $DS->$DD to a's on-link server: not rejected, leaves through a ($r)" '^a/a:[0-9]+$' "$(egress "$f" "$PD")"
  kase "9b root's own traffic follows the policy: through b" "$f" root tcp '^b/b:[0-9]+$' "$OK"
  kase "9c a probe of a (value 0x41) as root: leaves through a" "$f" root tcp '^a/a:[0-9]+$' "$OK" --mark "$(enc 0x41)"
  check "v$f 9a   matched by the DHCP exception" '^[1-9][0-9]*$' "$(exc ex-dhcp$f)"
  # Round 3: the other plumbing exceptions, each with an observable match.
  n0=$(exc ex-nonunicast)
  if [ "$f" = 4 ]; then
    r=$(nsr python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wana"); s.bind(("0.0.0.0", 68))
s.sendto(b"x", ("255.255.255.255", 67)); print("sent")')
    check "v4 9d DHCP discovery by broadcast on a ($r): matched by the non-unicast exception" '^[1-9][0-9]*$' "$(( $(exc ex-nonunicast) - n0 ))"
  else
    nd0=$(exc ex-nd); nsr nft flush set inet s7obs e6
    r=$(nsr python3 -c '
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
ns = bytes([135, 0, 0, 0, 0, 0, 0, 0]) + socket.inet_pton(socket.AF_INET6, "fe80::1")
s.sendto(ns, ("fe80::1", 0, 0, socket.if_nametoindex("wana")))
rs = bytes([133, 0, 0, 0, 0, 0, 0, 0])
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, socket.if_nametoindex("wana"))
s.sendto(rs, ("ff02::2", 0, 0, socket.if_nametoindex("wana")))
u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); u.bind(("::", 546))
u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, socket.if_nametoindex("wana"))
u.sendto(b"x", ("ff02::1:2", 547, 0, socket.if_nametoindex("wana"))); print("sent")'); sleep 0.2
    check "v6 9d neighbour solicitation from a raw socket ($r): matched by the ND exception, left through a" "^[1-9][0-9]* a/" "$(( $(exc ex-nd) - nd0 )) $(egress 6 fe80::1)"
    check "v6 9e router solicitation and DHCPv6 solicit by multicast: matched by the non-unicast exception" '^[2-9][0-9]*$' "$(( $(exc ex-nonunicast) - n0 ))"
  fi
  # An ICMP error the kernel sends about an inbound datagram to a closed port of a's address.
  [ "$f" = 4 ] && { RA=192.0.2.2; CL=198.18.100.247; } || { RA=2001:db8:a::2; CL=2001:db8:100::f7; }
  r0=$(exc ex-related); nsr nft flush set inet s7obs "e$f"
  nsi python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[2], 0)); s.sendto(b"x", (sys.argv[1], 33999))' "$RA" "$CL"; sleep 0.3
  check "v$f 9f port-unreachable error about an inbound datagram: matched by the related exception, left through a" "^[1-9][0-9]* a/a:" "$(( $(exc ex-related) - r0 )) $(egress "$f" "$CL")"
  bp_off

  log "== v$f 10 exhausted: member b's path withdrawn, selection empty"
  base "$f"; h_local "$f" 0 3 term $UIDSEL; bp_install term:uid:2
  sel_empty "$f" 3; route_del "$f" $((T + 2))
  for i in 1 2 3; do kase "10.$i nothing leaves" "$f" user tcp "$NONE" "$REJ"; done

  log "== v$f 11 the documented limit: member b ready (path route present), selection empty"
  base "$f"; h_local "$f" 0 3 term $UIDSEL; bp_install term:uid:2; sel_empty "$f" 3
  out=""; for i in $(seq 1 6); do
    next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"; r=$(run user tcp "$d"); sleep 0.2
    e=$(egress "$f" "$d"); out+="$e "
    check "v$f 11.$i never through a non-member" '^(none|b/b:[0-9]+)$' "$e"
  done
  obs "v$f 11 outcomes: $out"
  # Round 3: destinations whose longest-prefix match (RFC 6724 rule 8) makes
  # the kernel select a chosen uplink's address for the retry.
  if [ "$f" = 6 ]; then
    to "11b retry selects b's address (b a member, ready, out of the empty selection): leaves through b, the documented limit" 6 2001:db8:b:1::$((N_DST)) '^b/b:[0-9]+$' "$OK"
    bp_install term:uid:23
    to "11c strategy tiers {b} {c}, retry selects c's address: leaves through c (a lower tier's member, the limit)" 6 2001:db8:d:1::$((N_DST)) '^c/c:[0-9]+$' "$OK"
    to "11d retry selects a's address (not a member): rejected" 6 2001:db8:a:1::$((N_DST)) "$NONE" "$REJ"
  fi

  log "== v$f 12 interface binding to a non-member"
  base "$f"; h_local "$f" 0 3 term $UIDSEL
  bp_off; kase "12a control without B': SO_BINDTODEVICE wana" "$f" root uidswap '.*' '.*' --create-uid "$TUID" --connect-uid 0 --device wana
  obs "v$f 12a without B': $LAST"
  bp_install term:uid:2
  kase "12b with B': rejected, nothing leaves" "$f" root uidswap "$NONE" "$REJ" --create-uid "$TUID" --connect-uid 0 --device wana
  kase "12c bound to a's address: rejected, nothing leaves" "$f" root uidswap "$NONE" "$REJ" --create-uid "$TUID" --connect-uid 0 --src "$(ftr_src "$f" 1)"

  log "== v$f 13 inbound connection to a group listener through a non-member, B' installed"
  base "$f"; h_local "$f" 0 3 term fwmark "$G/$MASK"; bp_install term:grp:2; sel_empty "$f" 3
  [ "$f" = 4 ] && { RA=192.0.2.2; CL=198.18.100.249; } || { RA=2001:db8:a::2; CL=2001:db8:100::f9; }
  LPORT=$((8010 + f)); rm -f "$LOGS/l8-$f.ready"
  nsr $SOCK listen $LPORT --mark "$G" --log "$LOGS/l8-$f.log" --ready "$LOGS/l8-$f.ready" &
  for i in $(seq 30); do [ -e "$LOGS/l8-$f.ready" ] && break; sleep 0.1; done
  nsr nft flush set inet s7obs "e$f"
  r=$(nsi $SOCK tcp "$RA" --port $LPORT --src "$CL"); sleep 0.2
  check "v$f 13a the connection works ($r)" "$OK" "$r"
  check "v$f 13b replies through a with a's source" '^a/a:[0-9]+$' "$(egress "$f" "$CL")"
  pkill -f "s7sock.py listen $LPORT"; nsr ss -K sport = ":$LPORT" >/dev/null 2>&1

  log "== v$f 14 a connection of the uid running before the policy is added"
  base "$f"; bp_off
  next_dst; d=$(dst "$f"); lg=$LOGS/b14-$f.log; rm -f "$lg" "$lg.ready"
  nsr setpriv --reuid="$TUID" --regid="$TUID" --clear-groups --inh-caps=-all $SOCK tcplong "$d" --log "$lg" --ready "$lg.ready" --period 0.1 &
  for i in $(seq 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done; sleep 0.5
  nsr nft flush set inet s7obs "e$f"; t0=$(date +%s.%N)
  sel_empty "$f" 3; h_local "$f" 0 3 term $UIDSEL; bp_install term:uid:2; unrelated_change "$f" main; sleep 2
  res=$(python3 -c '
import json, sys
t0 = float(sys.argv[2]); n = e = 0
for l in open(sys.argv[1]):
    ev = json.loads(l)
    if ev["t"] < t0: continue
    n += ev["ev"] == "echo"; e += ev["ev"] == "error"
print(f"echo={n} error={e}")' "$lg" "$t0")
  stop_log "$lg"; kill_socks "$d"   # destroyed while the rules are installed (see t2's stop_flow)
  check "v$f 14a continues on a after the policy and B' (pinned, INV-2)" '^echo=[1-9][0-9]* error=0$' "$res"
  check "v$f 14b through a" '^a/a:[0-9]+$' "$(egress "$f" "$d")"
  bp_off

  log "== v$f 15 an overlay with a global address (dummy device, default at B + 580)"
  base "$f"
  nsr ip link show ovl >/dev/null 2>&1 || { nsr ip link add ovl type dummy; nsr ip link set ovl up; nsr ip addr add 10.99.0.2/24 dev ovl; nsr ip addr add 2001:db8:ee::2/64 dev ovl nodad; }
  nsr ip "$(fam_flag "$f")" route replace default dev ovl table $((T + 900)); r_rule "$f" pref $((B + 580)) lookup $((T + 900))
  h_local "$f" 0 3 term fwmark "$G/$MASK"; bp_install term:grp:2; sel_empty "$f" 3
  [ "$f" = 4 ] && OA=10.99.0.2 || OA=2001:db8:ee::2
  next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"
  r=$(run g tcp "$d" --src "$OA" --timeout 2); sleep 0.2
  check "v$f 15a group socket bound to the overlay's address: rejected by routing, nothing on the overlay" "^none (ENETUNREACH|EHOSTUNREACH)$" "$(egress "$f" "$d") $(echo "$r" | grep -o '"error": "[A-Z]*"' | grep -o '[A-Z][A-Z]*')"
  out=""; for i in $(seq 1 5); do next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"; run g tcp "$d" --timeout 2 >/dev/null; sleep 0.2; out+="$(egress "$f" "$d") "; done
  check "v$f 15b unbound, five attempts: nothing leaves, nothing on the overlay ($out)" '^(none )+$' "$out"
  nsr ip "$(fam_flag "$f")" rule del pref $((B + 580)); bp_off
done

obs "leak sink flows: $(leak_detail)"
leak_total
summary
