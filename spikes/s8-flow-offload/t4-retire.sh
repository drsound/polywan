#!/bin/bash
# q4: retirement of an uplink (AS-37, INV-3) under shape (S), both families.
# Two offloaded TCP flows pinned to a: outbound (LAN host via a) and inbound
# (through a's port forwarding). Uplink a is removed by reload in the order
# of FR-REC-3, observed after every stage as if the reload stopped there:
#   S1 out of the active set (and its policy tables emptied)
#   S2 nftables replacement without its assignments; in 2.1 the flowtable
#      lives in PolyWAN's table, so the replacement re-creates it
#   S3 its lookup rules deleted (probe, path, from rules, each source guard
#      before its source rule): connections carrying its id meet the path guard
#   S4 its routes deleted
# Expected: through a and nowhere else until S2, re-admitted on path 1 after
# S2; nothing of either flow leaves through any uplink or the OS default
# (wanx) from S3 on. Run twice: active set {a, b} -> {b}, and with the active
# set empty from the start (no balancing route at all).
# CONT=1 (round 2): the clients are not paused; S3 deletes one rule at a time
# (0.3 s apart) and a capture of a's outgoing packets checks that nothing of
# either flow leaves through a after the deletion of a's path rule returned.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8lib.sh"
revision
trap 's8_down' EXIT
DEVS="lan, wana, wanb, wanc"

s8_up veth
eg_up

w() { local x; for x in $1; do [ "${x%%=*}" = "$2" ] && { echo "${x#*=}"; return; }; done; echo 0; }
pkts() { local v; v=$(w "$1" "$2:$3"); echo $(( ${v%/*} + ${v#*/} )); }
others() { local n=0 d; for d in wanb wanc wanx; do n=$((n + $(pkts "$1" "$2" "$d"))); done; echo $n; }
cgap() { [ "${CONT:-0}" != 1 ] || sleep 0.3; }
stage() { # stage FAM S
  local f=$1 fl; fl=$(fam_flag "$f")
  case $2 in
    S1) if [ "$EMPTY" = 1 ]; then balance "$f"; else balance "$f" 2; fi ;;
    S2) s8_nft "2 3"; ft_recreate ;;
    S3) r_rule_del "$f" pref $((B + 364)) iif lo from "$(ftr_src "$f" 1)" unreachable; cgap
        r_rule_del "$f" pref $((B + 301)) iif lo from "$(ftr_src "$f" 1)" lookup $((T + 1)); cgap
        r_rule_del "$f" pref $((B + 201)) fwmark "$(enc 1)/$MASK" lookup $((T + 1)); T201=$(now); cgap
        r_rule_del "$f" pref $((B + 1)) fwmark "$(enc 0x41)/$MASK" lookup $((T + 1)) ;;
    S4) route_del "$f" $((T + 1)) ;;
  esac
}

for f in 4 6; do
  for EMPTY in 0 1; do
    tag="v$f $( [ "$EMPTY" = 1 ] && echo "empty active set" || echo "{a,b} -> {b}" )$( [ "${CONT:-0}" = 1 ] && echo ", continuous traffic")"
    log "== $tag"
    layout_h "$f"; s8_nft; ft_up "$DEVS"
    balance "$f" 1   # the outbound flow is pinned to a
    flow_start "o-$f-$EMPTY" "$f" out tcp; po=$FLOW_PORT; do_=$FLOW_DST
    FLOW_IN_UPL=1 flow_start "i-$f-$EMPTY" "$f" in tcp; pi=$FLOW_PORT
    if [ "$EMPTY" = 1 ]; then balance "$f"; S_LIST="S2 S3 S4"; obs "$tag: active set emptied before S2"; else balance "$f" 1 2; S_LIST="S1 S2 S3 S4"; fi
    sleep 1.5
    for st in $S_LIST; do
      cap=$LOGS/s3-$f-$EMPTY.pcap
      if [ "${CONT:-0}" = 1 ] && [ "$st" = S3 ]; then nsr tcpdump -Q out -n -U -i wana -w "$cap" "tcp and (port $po or port $pi)" 2>/dev/null & sleep 0.5; fi
      flows_pause; ev_reset; leak_mark; u0=$(unr_now "$f"); stage "$f" "$st"; t0=$(now); flows_resume; sleep 1.5
      O="$(ev "$po") $(ct_of "$f" "$po")"; I="$(ev "$pi") $(ct_of "$f" "$pi")"
      LO=$(flow_stats "o-$f-$EMPTY" "$t0"); LI=$(flow_stats "i-$f-$EMPTY" "$t0")
      obs "$tag $st: out {$O} {$LO}; in {$I} {$LI}; unreachables $(( $(unr_now "$f") - u0 ))"
      check "$tag $st: nothing of either flow leaves through b, c or the OS default" "^0 0$" "$(others "$O" o) $(others "$I" r)"
      leak_case "$tag $st"
      case $st in
        S1|S2)
          check "$tag $st: both flows continue through a" "^[1-9][0-9]* [1-9][0-9]* echo=[1-9][0-9]* error=0 echo=[1-9][0-9]* error=0$" "$(pkts "$O" o wana) $(pkts "$I" r wana) $(echo "$LO" | cut -d' ' -f1-2) $(echo "$LI" | cut -d' ' -f1-2)"
          check "$tag $st: both entries keep path 1 and are offloaded" "^offload=1 field=0x1 offload=1 field=0x1$" "$(echo "$O" | grep -o 'offload=.*field=0x[0-9a-f]*') $(echo "$I" | grep -o 'offload=.*field=0x[0-9a-f]*')"
          ;;
        S3|S4)
          if [ "${CONT:-0}" = 1 ] && [ "$st" = S3 ]; then
            pkill -INT -f "tcpdump -Q out -n -U -i wana -w $cap"; sleep 0.3
            n=$(nsr tcpdump -r "$cap" -tt -n 2>/dev/null | awk -v t="$T201" '$1 > t' | wc -l)
            obs "$tag S3: packets of either flow through a in the capture: $(nsr tcpdump -r "$cap" -tt -n 2>/dev/null | wc -l), after the path rule's deletion returned: $n"
            check "$tag S3: nothing of either flow leaves through a after the deletion of a's path rule returned" "^0$" "$n"
          else
            check "$tag $st: nothing of either flow leaves through a either" "^0 0$" "$(pkts "$O" o wana) $(pkts "$I" r wana)"
          fi
          check "$tag $st: neither flow gets an answer" "^echo=0 echo=0$" "$(echo "$LO" | cut -d' ' -f1) $(echo "$LI" | cut -d' ' -f1)"
          ;;
      esac
    done
    flow_end "o-$f-$EMPTY" "$po"; flow_end "i-$f-$EMPTY" "$pi"
  done
done

obs "leak sink flows: $(leak_detail)"
leak_total
summary
