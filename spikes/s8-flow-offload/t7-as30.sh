#!/bin/bash
# q9: AS-30 and fast-path fallbacks under shape (S), plain veth, both families.
#   A1 AS-30's DNAT case: an inbound connection through b's port forwarding,
#      offloaded, then the active set emptied and the OS default routes
#      removed (nothing can mask an error): replies keep leaving through b
#   A2 a forged packet matching an offloaded outbound UDP flow's reply tuple
#      but arriving on b instead of a: misses the flowtable (the input
#      interface is part of the key), the slow path decides; compared with
#      the same packet without a flowtable (the verdict must not change)
#   A3 fragments and IPv6 extension headers inside an offloaded UDP flow:
#      large datagrams (fragmented) and, for IPv6, datagrams with a
#      destination options header leave the fast path and are answered
# Not tested here: router listeners and probe replies (local traffic, which a
# flowtable never sees), PMTU discovery.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8lib.sh"
revision
trap 's8_down' EXIT
DEVS="lan, wana, wanb, wanc"
install -m 644 "$S8_DIR/s8udp.py" "$RUN/"

s8_up veth
eg_up
# Provider b can reach a's address through the router (for A2's forged packet).
nsp b ip route add 192.0.2.2/32 via 198.51.100.2 dev cust
nsp b ip -6 route add 2001:db8:a::2/128 via 2001:db8:b::2 dev cust

declare -A A2
w() { local x; for x in $1; do [ "${x%%=*}" = "$2" ] && { echo "${x#*=}"; return; }; done; echo 0; }
pkts() { local v; v=$(w "$1" "$2:$3"); echo $(( ${v%/*} + ${v#*/} )); }

for f in 4 6; do
  fl=$(fam_flag "$f")
  log "== v$f A1 AS-30 DNAT case"
  ft_up "$DEVS"; balance "$f" 1
  FLOW_IN_UPL=2 flow_start "a1-$f" "$f" in tcp; p=$FLOW_PORT; sleep 1.5
  flows_pause; ev_reset; leak_mark
  balance "$f"
  for dev in wanx wana wanb wanc; do nsr ip "$fl" route del default dev "$dev" 2>/dev/null; done
  T0=$(now); flows_resume; sleep 1.5
  M="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "a1-$f" "$T0" | cut -d' ' -f1-2); obs "v$f A1: {$M} {$L} main defaults left: $(nsr ip "$fl" route show default | wc -l)"
  check "v$f A1 empty active set, no OS default: replies through b only, answered, offloaded on path 2" "^[1-9][0-9]* 0 echo=[1-9][0-9]* error=0 offload=1 field=0x2$" \
    "$(pkts "$M" r wanb) $(( $(pkts "$M" r wana) + $(pkts "$M" r wanc) + $(pkts "$M" r wanx) )) $L $(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*')"
  leak_case "v$f A1"
  flow_end "a1-$f" "$p"
  # restore the OS default routes of netns.sh
  if [ "$f" = 4 ]; then
    nsr ip route add default via 100.127.0.1 dev wanx metric 10; nsr ip route add default via 192.0.2.1 dev wana metric 1024
    nsr ip route add default via 198.51.100.1 dev wanb metric 1025; nsr ip route add default dev wanc metric 1026
  else
    nsr ip -6 route add default via 2001:db8:dead::1 dev wanx metric 10; nsr ip -6 route add default via fe80::1 dev wana metric 1024
    nsr ip -6 route add default via fe80::1 dev wanb metric 1025; nsr ip -6 route add default via fe80::1 dev wanc metric 1026
  fi
  balance "$f" 1

  log "== v$f A2 forged reply on another ingress"
  for mode in flowtable none; do
    [ "$mode" = none ] && ft_up none || ft_up "$DEVS"
    flow_start "a2-$f-$mode" "$f" out udp; p=$FLOW_PORT; d=$FLOW_DST; sleep 1.5
    B0=$(ct_of "$f" "$p")
    nsp b python3 "$RUN/s8udp.py" spoof "$d" 7 "$(ftr_src "$f" 1)" "$p" >/dev/null
    sleep 0.5
    n=$(grep -c '"peer": "SPOOF"' "$LOGS/a2-$f-$mode.log")
    A2[$mode]=$n
    obs "v$f A2 $mode: entry {$B0}, forged datagrams delivered to the client: $n"
    flow_end "a2-$f-$mode" "$p"
  done
  check "v$f A2 the forged packet gets the same verdict with and without the flowtable (delivered: ${A2[flowtable]} / ${A2[none]})" "^${A2[none]}$" "${A2[flowtable]}"
  ft_up "$DEVS"

  log "== v$f A3 fragments and extension headers"
  next_dst; d=$(dst "$f"); NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT
  ev_reset
  r=$(nsc python3 "$RUN/s8udp.py" mix "$d" --sport "$p")
  M="$(ev "$p") $(ct_of "$f" "$p")"; obs "v$f A3: answers {$r} evidence {$M}"
  if [ "$f" = 4 ]; then exp='^small=(19|20) large=5$'; else exp='^small=(19|20) large=5 dstopts=5$'; fi
  check "v$f A3 large datagrams (and IPv6 destination options) answered inside an offloaded flow" "$exp" "$r"
  check "v$f A3 the flow was offloaded and stays on path 1, nothing through another uplink" "^offload=1 field=0x1 0$" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(( $(pkts "$M" o wanb) + $(pkts "$M" o wanc) + $(pkts "$M" o wanx) ))"
  nsr conntrack -F >/dev/null 2>&1
done

obs "leak sink flows: $(leak_detail)"
leak_total
summary
