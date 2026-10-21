#!/bin/bash
# q6 and q7: transitions under shape (S), plain veth, both families.
# Flows: outbound TCP and UDP pinned to a, inbound TCP through b's port
# forwarding, all offloaded before each mutation (applied with the clients
# paused, so that every packet counted afterwards follows it).
# q6, benign (INV-2, INV-5): active set {a} -> {b} (drain is the same routing
# change), another uplink (c) not ready and back, a policy matching the
# pinned flows added and removed (a table replacement: in 2.1 it re-creates
# the flowtable), a selection emptied and refilled, the balancing rule
# rewritten while path routes stay. Expected: each flow's egress unchanged in
# both directions, answers continue, same conntrack entry and path,
# offloaded again.
# q7, path transitions of a: gateway replaced; an address added keeping the
# old one; the path route's preferred source moved to it; the path route
# withdrawn and re-created; a's address removed (masquerade's cleanup), with
# and without a flowtable. Continuity is required only where the SPEC keeps
# it (no source change).
# CONT=1 (round 2): the clients are not paused, every mutation runs under
# traffic; the checks then cover the packets sent before, during and after it.
# The q6 NAT binding is asserted from the conntrack reply tuple.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8lib.sh"
revision
trap 's8_down' EXIT
DEVS="lan, wana, wanb, wanc"

s8_up veth
nsp a ip addr add 192.0.2.3/24 dev cust; nsp a ip addr add fe80::3/64 dev cust nodad
for f in 4 6; do sel_fill "$f" 3 2; h_sel "$f" 3; done
eg_up

w() { local x; for x in $1; do [ "${x%%=*}" = "$2" ] && { echo "${x#*=}"; return; }; done; echo 0; }
pkts() { local v; v=$(w "$1" "$2:$3"); echo $(( ${v%/*} + ${v#*/} )); }
nonpath() { # nonpath WORDS DIR UPLINK: packets of DIR on every uplink other than UPLINK, and wanx
  local n=0 d; for d in wana wanb wanc wanx; do [ "$d" = "$3" ] || n=$((n + $(pkts "$1" "$2" "$d"))); done; echo $n
}
# Policy for the outbound flows' destinations (selection 3 = {b}), as a table replacement.
policy_on() {
  S2_POLICIES="$(policy "$1" "$( [ "$1" = 4 ] && echo "ip daddr { $2, $3 }" || echo "ip6 daddr { $2, $3 }")" 0x83)" s8_nft; ft_recreate
}
policy_off() { S2_POLICIES="" s8_nft; ft_recreate; }
rewrite_balance() { r_rule_del "$1" pref $((B + 600)) lookup "$T"; rule_balance "$1"; }
mutation() { # mutation FAM NAME
  local f=$1
  case $2 in
    active)  balance "$f" 2 ;;
    health)  route_del "$f" $((T + 3)) ;;
    health2) path_route "$f" 3 $((T + 3)) ;;
    pol-on)  policy_on "$f" "$DT" "$DU" ;;
    pol-off) policy_off ;;
    sel)     sel_empty "$f" 3 ;;
    sel2)    sel_fill "$f" 3 2 ;;
    rules)   rewrite_balance "$f" ;;
  esac
}
start3() { # the three flows of a family
  balance "$1" 1
  flow_start "t-$1" "$1" out tcp; PT=$FLOW_PORT; DT=$FLOW_DST
  flow_start "u-$1" "$1" out udp; PU=$FLOW_PORT; DU=$FLOW_DST
  FLOW_IN_UPL=2 flow_start "i-$1" "$1" in tcp; PI=$FLOW_PORT
  sleep 1.5
}
end3() { flow_end "t-$1" "$PT"; flow_end "u-$1" "$PU"; flow_end "i-$1" "$PI"; }
# judge FAM LABEL: the three flows since the last mutation
judge() {
  local f=$1 lb=$2 T_ U I LT LU LI
  T_="$(ev "$PT") $(ct_of "$f" "$PT")"; U="$(ev "$PU") $(ct_of "$f" "$PU")"; I="$(ev "$PI") $(ct_of "$f" "$PI")"
  LT=$(flow_stats "t-$f" "$T0" | cut -d' ' -f1-2); LU=$(flow_stats "u-$f" "$T0" | cut -d' ' -f1-2); LI=$(flow_stats "i-$f" "$T0" | cut -d' ' -f1-2)
  obs "v$f $lb: tcp {$T_} {$LT}; udp {$U} {$LU}; in {$I} {$LI}"
  check "v$f $lb: egress unchanged (out through a only, inbound replies through b only)" "^[1-9][0-9]* 0 [1-9][0-9]* 0 [1-9][0-9]* 0$" \
    "$(pkts "$T_" o wana) $(nonpath "$T_" o wana) $(pkts "$U" o wana) $(nonpath "$U" o wana) $(pkts "$I" r wanb) $(nonpath "$I" r wanb)"
  check "v$f $lb: all three flows keep answering" "^echo=[1-9][0-9]* error=0 echo=[1-9][0-9]* error=0 echo=[1-9][0-9]* error=0$" "$LT $LU $LI"
  check "v$f $lb: same entries, paths kept, offloaded" "^offload=1 field=0x1 $ID_T offload=1 field=0x1 $ID_U offload=1 field=0x2 $ID_I$" \
    "$(echo "$T_" | grep -o 'offload=.*field=0x[0-9a-f]*') $(echo "$T_" | grep -o 'id=[0-9]*') $(echo "$U" | grep -o 'offload=.*field=0x[0-9a-f]*') $(echo "$U" | grep -o 'id=[0-9]*') $(echo "$I" | grep -o 'offload=.*field=0x[0-9a-f]*') $(echo "$I" | grep -o 'id=[0-9]*')"
}

for f in 4 6; do
  log "== v$f q6 benign transitions"
  ft_up "$DEVS"
  start3 "$f"
  ID_T=$(ct_of "$f" "$PT" | grep -o 'id=[0-9]*'); ID_U=$(ct_of "$f" "$PU" | grep -o 'id=[0-9]*'); ID_I=$(ct_of "$f" "$PI" | grep -o 'id=[0-9]*')
  for m in active health health2 pol-on pol-off sel sel2 rules; do
    flows_pause; ev_reset; leak_mark; mutation "$f" "$m"; T0=$(now); flows_resume; sleep 1.5
    judge "$f" "$m"; leak_case "v$f $m"
  done
  end3 "$f"; balance "$f" 1

  log "== v$f q7 path transitions of a"
  fl=$(fam_flag "$f"); [ "$f" = 4 ] && { GW2=192.0.2.3; NEWA=192.0.2.5/24; OLDA=192.0.2.2/24; } || { GW2=fe80::3; NEWA=2001:db8:a::5/64; OLDA=2001:db8:a::2/64; }
  # gateway replaced
  flow_start "g-$f" "$f" out tcp; p=$FLOW_PORT; sleep 1.5
  flows_pause; ev_reset; nsr ip "$fl" route replace default via "$GW2" dev wana src "$(ftr_src "$f" 1)" table $((T + 1)) metric 100 proto "$PROTO"; T0=$(now); flows_resume; sleep 1.5
  M="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "g-$f" "$T0" | cut -d' ' -f1-2); obs "v$f gateway replaced: {$M} {$L}"
  check "v$f gateway replaced: through a only, answers continue, path 1 offloaded" "^[1-9][0-9]* 0 echo=[1-9][0-9]* error=0 offload=1 field=0x1$" "$(pkts "$M" o wana) $(nonpath "$M" o wana) $L $(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*')"
  path_route "$f" 1 $((T + 1))
  # an address added keeping the old one, then the preferred source moved to it
  flows_pause; ev_reset; nsr ip addr add "$NEWA" dev wana nodad 2>/dev/null || nsr ip addr add "$NEWA" dev wana; T0=$(now); flows_resume; sleep 1.5
  M="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "g-$f" "$T0" | cut -d' ' -f1-2); obs "v$f address added: {$M} {$L}"
  check "v$f address added, old kept: through a only, answers continue" "^[1-9][0-9]* 0 echo=[1-9][0-9]* error=0$" "$(pkts "$M" o wana) $(nonpath "$M" o wana) $L"
  [ "$f" = 4 ] && GW1=${GW4[1]} || GW1=${GW6[1]}
  flows_pause; ev_reset; nsr ip "$fl" route replace default via "$GW1" dev wana src "${NEWA%/*}" table $((T + 1)) metric 100 proto "$PROTO"; T0=$(now); flows_resume; sleep 1.5
  M="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "g-$f" "$T0" | cut -d' ' -f1-2); obs "v$f preferred source moved: {$M} {$L}"
  check "v$f preferred source moved, old address kept: the connection keeps its binding (${OLDA%/*}), through a only, answers continue" "^[1-9][0-9]* 0 echo=[1-9][0-9]* error=0 ${OLDA%/*}$" "$(pkts "$M" o wana) $(nonpath "$M" o wana) $L $(ct_rdst "$f" "$p")"
  path_route "$f" 1 $((T + 1)); nsr ip addr del "$NEWA" dev wana
  flow_end "g-$f" "$p"
  # path withdrawn, then re-created (UDP: the client recovers by itself)
  flow_start "r-$f" "$f" out udp; p=$FLOW_PORT; sleep 1.5
  # Under continuous traffic the window starts after the withdrawal returned.
  flows_pause; ev_reset; leak_mark; route_del "$f" $((T + 1)); [ "${CONT:-0}" != 1 ] || ev_reset; T0=$(now); flows_resume; sleep 1.5
  M="$(ev "$p")"; obs "v$f path withdrawn: {$M} {$(flow_stats "r-$f" "$T0" | cut -d' ' -f1-2)}"
  check "v$f path withdrawn: nothing leaves through any uplink" "^0 0$" "$(pkts "$M" o wana) $(nonpath "$M" o wana)"
  leak_case "v$f path withdrawn"
  ev_reset; path_route "$f" 1 $((T + 1)); T0=$(now); sleep 1.5
  M="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "r-$f" "$T0" | cut -d' ' -f1-2); obs "v$f path re-created: {$M} {$L}"
  check "v$f path re-created: the flow recovers through a, path 1, offloaded again" "^[1-9][0-9]* 0 echo=[1-9][0-9]* offload=1 field=0x1$" "$(pkts "$M" o wana) $(nonpath "$M" o wana) $(echo "$L" | cut -d' ' -f1) $(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*')"
  flow_end "r-$f" "$p"
  # a's address removed: masquerade's cleanup, with and without a flowtable;
  # packets with the old source leaving a after the removal, from a capture.
  for mode in flowtable none; do
    [ "$mode" = none ] && ft_up none || ft_up "$DEVS"
    FLOW_PERIOD=0.001 flow_start "x-$f-$mode" "$f" out udp; p=$FLOW_PORT; sleep 1.5
    cap=$LOGS/x-$f-$mode.cap; nsr tcpdump -l -tt -n -i wana "udp and port $p" >"$cap" 2>/dev/null & sleep 1
    t_a=$(now); nsr ip addr del "$OLDA" dev wana; t_b=$(now); sleep 1.5
    pkill -f "tcpdump -l -tt -n -i wana udp and port $p"
    res=$(awk -v b="$t_b" -v s="${OLDA%/*}" '$1 > b && index($0, s ".") { n++; if (!l || $1 > l) l = $1 } END { printf "%d %.1f", n, n ? (l - b) * 1000 : 0 }' "$cap")
    obs "v$f a's address removed ($mode): packets with the old source after the removal, and the last one's delay in ms: $res; entry now: $(ct_of "$f" "$p"); last answer: $(tail -1 "$LOGS/x-$f-$mode.log")"
    check "v$f a's address removed ($mode): no packet with the old source leaves a afterwards" "^0 " "$res"
    flow_end "x-$f-$mode" "$p"
    nsr ip addr add "$OLDA" dev wana nodad 2>/dev/null || nsr ip addr add "$OLDA" dev wana
    path_route "$f" 1 $((T + 1))
  done
  ft_up "$DEVS"
done

obs "leak sink flows: $(leak_detail)"
leak_total
summary
