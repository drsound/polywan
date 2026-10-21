#!/bin/bash
# q5: admission against the administrator's firewall and the kill switch,
# shape (S) on plain veth, both families.
# Firewall (FR-FW-6), an administrator's chain at priority 0:
#   F1 a connection-level drop in forward (new connections to a destination):
#      never established, never admitted
#   F2 a per-packet drop of established traffic in forward (the client's data
#      segments, PSH, to a destination) with (S)'s chain last: the connection's
#      other packets reach (S) and admit it, after which the drop is bypassed
#      (the flowtable's semantics: per-packet filtering of established
#      traffic does not apply to offloaded connections)
#   F3 the drop rule (all established packets) added while the flow is
#      offloaded (a firewall reload): bypassed until PolyWAN retires the
#      entry; with a re-created flowtable, applied
#   F4 the per-packet drop of F2 in postrouting: the same boundary
# Kill switch (S6c's guard, emulated: forward priority 0 reject, postrouting
# priority 0 drop; exceptions: egress not an uplink, replies whose path value
# is the egress uplink's, label 64 + id for a policy's authorised direct
# egress through uplink id, the plumbing (ND, DHCP, related ICMP errors);
# the policy: destination PD, selection 3 = {b},
# label 66):
#   K1 enabled with an unprotected flow offloaded: without retirement the
#      flow keeps leaving (the reason retirement is required); with the
#      flowtable re-created in the same transaction, rejected
#   K2 an inbound connection's replies under the switch: admitted, offloaded
#   K3 the policy's authorised flow: admitted, offloaded, label kept across a
#      re-creation; K4 a new unauthorised flow: rejected, never admitted
#   K5 the switch disabled: admitted flows continue
# Round 2, with a server that transmits on its own (s8push.py), each case for
# four admission variants: round 1's predicate (r1: either direction, no
# sets), the original direction only (dir), both directions seen at the end
# of postrouting since the last re-creation only (sets), and both (final):
#   K6 the switch enabled (flowtable re-created) while an unauthorised UDP or
#      TCP flow is offloaded and its client is silent (its egress dropped in
#      its own namespace, so that its kernel's ACKs do not race the server):
#      the server's packets arrive first; round 1's predicate lets them
#      re-admit the connection and the client's packets then leave through a
#      on the fast path
#   F5 a directional forward drop (the original direction to a destination)
#      added, then the flowtable re-created (the watcher's reaction): the
#      server's packets would re-admit the connection
#   F6 the same drop in postrouting
#   F7 (round 3) a postrouting drop of established original-direction UDP
#      present from the start: round 2's evidence (new packets counted)
#      against evidence from established packets only
#   F8 (round 4) two flows to the same server port, one of them dropped in
#      postrouting by its source port: evidence without ports is shared
#   K7 the policy removed while the switch stays enabled: the authorised
#      connection behaves as without a flowtable
# K3 reads the labels from the slow-path packets after the re-creation:
# label 66, a foreign label (10) and foreign conntrack-mark bits (0x00550000)
# set by another table, all preserved.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8lib.sh"
revision
trap 's8_down' EXIT
DEVS="lan, wana, wanb, wanc"
PD4=198.18.100.200 PD6=2001:db8:100::c8

s8_up veth
S2_POLICIES="$(policy 4 "ip daddr $PD4" 0x83)
$(policy 6 "ip6 daddr $PD6" 0x83)"
export S2_POLICIES
s8_nft
for f in 4 6; do sel_fill "$f" 3 2; h_sel "$f" 3; balance "$f" 1; done
eg_up

w() { local x; for x in $1; do [ "${x%%=*}" = "$2" ] && { echo "${x#*=}"; return; }; done; echo 0; }
pkts() { local v; v=$(w "$1" "$2:$3"); echo $(( ${v%/*} + ${v#*/} )); }
fam_daddr() { [ "$1" = 4 ] && echo "ip daddr" || echo "ip6 daddr"; }
# Labels and foreign mark bits as seen by slow-path packets in forward (the
# conntrack tool prints label names only through connlabel.conf).
lab_up() {
  nsr nft -f - <<'NFT'
table inet s8lab {
  set l66 { type inet_proto . inet_service . inet_service; flags dynamic; size 1024; }
  set l10 { type inet_proto . inet_service . inet_service; flags dynamic; size 1024; }
  set fm { type inet_proto . inet_service . inet_service; flags dynamic; size 1024; }
  chain f {
    type filter hook forward priority -5; policy accept;
    ct label 66 update @l66 { meta l4proto . th sport . th dport }
    ct label 10 update @l10 { meta l4proto . th sport . th dport }
    ct mark & 0x00ff0000 == 0x00550000 update @fm { meta l4proto . th sport . th dport }
  }
}
table inet foreign {
  chain p {
    type filter hook prerouting priority -130; policy accept;
    iifname "lan" ct state new ct label set 10 ct mark set ct mark | 0x00550000
  }
}
NFT
}
lab_flush() { local x; for x in l66 l10 fm; do nsr nft flush set inet s8lab "$x"; done; }
labels_of() { # labels_of PORT: the labels and foreign bits seen since lab_flush
  local x out=""
  for x in l66 l10 fm; do nsr nft list set inet s8lab "$x" | grep -qw "$1" && out="$out $x"; done
  echo "${out# }"
}
# observe NAME FAM PORT: 1.5 s of evidence after a paused mutation
observe() { M="$(ev "$3") $(ct_of "$2" "$3")"; L=$(flow_stats "$1" "$T0" | cut -d' ' -f1-2); }
mut() { local n=$1; shift; flow_pause "$n"; ev_reset; leak_mark; "$@"; T0=$(now); flow_resume "$n"; sleep 1.5; }

admin_fw() { # admin_fw FAM DST HOOK MATCH [PROTO]: drop PROTO (tcp) packets to DST matching MATCH
  nsr nft -f - <<EOF
table inet adminfw {
  chain c {
    type filter hook $3 priority 0; policy accept;
    $(fam_daddr "$1") $2 meta l4proto ${5:-tcp} $4 drop
  }
}
EOF
}
NEWC="ct state new"
DATA="ct state established ct direction original tcp flags & psh == psh"
admin_off() { nsr nft delete table inet adminfw 2>/dev/null; true; }

ks_text() {
  local id lab="" body=""
  for id in 1 2 3; do
    body+="    ct direction reply oifname \"${IFACE[$id]}\" ct mark & $MASK == $(enc "$id") return"$'\n'
    body+="    oifname \"${IFACE[$id]}\" ct label $((64 + id)) return"$'\n'
  done
  # S6c's plumbing exceptions: ND/RS/MLD, DHCP clients, related ICMP errors.
  local plumb="    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } return
    udp sport 68 udp dport 67 return
    udp sport 546 udp dport 547 return
    ct state related meta l4proto { icmp, ipv6-icmp } return
"
  cat <<EOF
table inet s8ks {
  set uplinks { type ifname; elements = { "wana", "wanb", "wanc" } }
  chain label_pre {
    type filter hook prerouting priority -140; policy accept;
    iifname "lan" ct direction original ct mark & $MASK == 0 meta mark & 0xbf000000 == $(enc 0x83) ct label set 66
  }
  chain guard_fwd {
    type filter hook forward priority 0; policy accept;
    oifname != @uplinks return
$body$plumb    meta l4proto tcp reject with tcp reset
    reject with icmpx admin-prohibited
  }
  chain guard_post {
    type filter hook postrouting priority 0; policy accept;
    oifname != @uplinks return
$body$plumb    drop
  }
}
EOF
}
ks_on() { ks_text | nsr nft -f -; }
quiet() { nsc nft add table netdev s8quiet '{ chain e { type filter hook egress device "lan" priority 0; policy drop; }; }'; }
unquiet() { nsc nft delete table netdev s8quiet; }
ks_on_retire() { { ks_text; echo "delete table inet s8ft"; printf "%s\n" "$FT_TEXT"; } | nsr nft -f -; }   # one transaction
ks_off() { nsr nft delete table inet s8ks 2>/dev/null; true; }

for f in 4 6; do
  log "== v$f firewall"
  ft_up "$DEVS"
  # F1: (S) last, the administrator's drop applies from the start.
  next_dst; d=$(dst "$f"); admin_fw "$f" "$d" forward "$NEWC"
  NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT; lg=$LOGS/f1-$f.log; rm -f "$lg"
  nsc python3 "$RUN/s7sock.py" tcplong "$d" --sport "$p" --period 0.05 --timeout 2 --duration 2 --log "$lg" >/dev/null 2>&1
  M="$(ct_of "$f" "$p")"; obs "v$f F1: {$M} {$(head -1 "$lg")}"
  check "v$f F1 connection-level drop: never established, never admitted" "^offload=0 .*connect_error" "$M $(head -1 "$lg")"
  admin_off; nsc ss -K "( sport = :$p )" >/dev/null 2>&1; nsr conntrack -F >/dev/null 2>&1

  # F2: per-packet drop of the client's data segments: without a flowtable
  # (the control: the drop applies), (S) last, (S) first. The entry is read
  # while the client runs.
  for prio in none last first; do
    case $prio in none) ft_up none ;; first) FT_PRIO=-10 ft_up "$DEVS" ;; last) ft_up "$DEVS" ;; esac
    next_dst; d=$(dst "$f"); admin_fw "$f" "$d" forward "$DATA"
    NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT; lg=$LOGS/f2-$f-$prio.log; rm -f "$lg"
    nsc python3 "$RUN/s7sock.py" tcplong "$d" --sport "$p" --period 0.05 --timeout 1 --duration 3 --log "$lg" >/dev/null 2>&1 &
    sleep 2; M="$(ct_of "$f" "$p")"; wait $!
    L=$(flow_stats "f2-$f-$prio" 0 | cut -d' ' -f1-2); obs "v$f F2 (S) $prio: {$M} {$L} {$(head -1 "$lg")}"
    if [ "$prio" = none ]; then
      check "v$f F2 control without a flowtable: the per-packet drop applies, no answer" "^offload=0 .* echo=0$" "$M $(echo "$L" | cut -d' ' -f1)"
    else
      check "v$f F2 per-packet drop, (S) $prio: admitted by the connection's other packets, the drop bypassed (the boundary)" "^offload=1 .* echo=[1-9]" "$M $(echo "$L" | cut -d' ' -f1)"
    fi
    admin_off; nsc ss -K "( sport = :$p )" >/dev/null 2>&1; nsr conntrack -F >/dev/null 2>&1
  done
  ft_up "$DEVS"

  # F3: the drop added while the flow is offloaded.
  flow_start "f3-$f" "$f" out tcp; p=$FLOW_PORT; d=$FLOW_DST; sleep 1.5
  mut "f3-$f" admin_fw "$f" "$d" forward "ct state established"
  observe "f3-$f" "$f" "$p"; obs "v$f F3 drop added: {$M} {$L}"
  check "v$f F3 drop added while offloaded: bypassed (the flow keeps answering)" "^echo=[1-9]" "$L"
  mut "f3-$f" ft_recreate
  observe "f3-$f" "$f" "$p"; obs "v$f F3 flowtable re-created: {$M} {$L}"
  check "v$f F3 after the re-creation: dropped, nothing leaves through a" "^0 echo=0$" "$(pkts "$M" o wana) $(echo "$L" | cut -d' ' -f1)"
  admin_off; flow_end "f3-$f" "$p"

  # F4: an administrator's postrouting drop.
  next_dst; d=$(dst "$f"); admin_fw "$f" "$d" postrouting "$DATA"
  NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT; lg=$LOGS/f4-$f.log; rm -f "$lg"
  nsc python3 "$RUN/s7sock.py" tcplong "$d" --sport "$p" --period 0.05 --timeout 1 --duration 3 --log "$lg" >/dev/null 2>&1 &
  sleep 2; M="$(ct_of "$f" "$p")"; wait $!
  L=$(flow_stats f4-$f 0 | cut -d' ' -f1-2); obs "v$f F4: {$M} {$L}"
  check "v$f F4 per-packet postrouting drop: admitted in forward, the drop bypassed (the boundary)" "^offload=1 .* echo=[1-9]" "$M $(echo "$L" | cut -d' ' -f1)"
  admin_off; nsc ss -K "( sport = :$p )" >/dev/null 2>&1; nsr conntrack -F >/dev/null 2>&1

  log "== v$f kill switch"
  # K1: enabled with an unprotected flow offloaded.
  for mode in plain retire; do
    flow_start "k1-$f-$mode" "$f" out tcp; p=$FLOW_PORT; sleep 1.5
    if [ "$mode" = plain ]; then mut "k1-$f-$mode" ks_on; else mut "k1-$f-$mode" ks_on_retire; fi
    observe "k1-$f-$mode" "$f" "$p"; obs "v$f K1 $mode: {$M} {$L}"
    if [ "$mode" = plain ]; then
      check "v$f K1 switch enabled without retirement: the offloaded flow keeps leaving through a (why retirement is required)" "^[1-9][0-9]* echo=[1-9]" "$(pkts "$M" o wana) $L"
    else
      check "v$f K1 switch enabled with the flowtable re-created: nothing leaves through a, rejected" "^0 echo=0" "$(pkts "$M" o wana) $L"
    fi
    leak_case "v$f K1 $mode"
    flow_end "k1-$f-$mode" "$p"; ks_off; ft_up "$DEVS"
  done

  ks_on
  # K2: inbound through b under the switch.
  FLOW_IN_UPL=2 flow_start "k2-$f" "$f" in tcp; p=$FLOW_PORT; sleep 1; ev_reset; T0=$(now); sleep 1.5
  observe "k2-$f" "$f" "$p"; obs "v$f K2: {$M} {$L}"
  check "v$f K2 inbound connection under the switch: admitted, path 2, replies through b on the fast path" "^offload=1 field=0x2 [1-9][0-9]* 0 echo=[1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(( $(pkts "$M" r wanb) - $(w "$M" slow_r) )) $(w "$M" slow_r) $(echo "$L" | cut -d' ' -f1)"
  flow_end "k2-$f" "$p"
  # K3: the policy's authorised flow.
  [ "$f" = 4 ] && PD=$PD4 || PD=$PD6
  lab_up
  k3_start() { # k3_start NAME: the policy's flow to PD
    NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT; lg=$LOGS/$1.log; rm -f "$lg" "$lg.ready"
    nsc python3 "$RUN/s7sock.py" tcplong "$PD" --sport "$p" --period 0.05 --timeout 0.5 --log "$lg" --ready "$lg.ready" &
    for _ in $(seq 1 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done
  }
  k3_start "k3-$f"
  sleep 1; LB=$(labels_of "$p"); ev_reset; T0=$(now); sleep 1.5
  observe "k3-$f" "$f" "$p"; obs "v$f K3: {$M} {$L} {$LB}"
  check "v$f K3 authorised flow: label 66, foreign label 10 and foreign mark bits seen before admission" "^l66 l10 fm$" "$LB"
  check "v$f K3 authorised flow (label 66): admitted, path 2, leaves through b only, answered" "^offload=1 field=0x2 [1-9][0-9]* 0 echo=[1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(pkts "$M" o wanb) $(pkts "$M" o wana) $(echo "$L" | cut -d' ' -f1)"
  lab_flush
  mut "k3-$f" ft_recreate
  observe "k3-$f" "$f" "$p"; LB2=$(labels_of "$p"); obs "v$f K3 after re-creation: {$M} {$L} {$LB2}"
  check "v$f K3 after a re-creation: the slow-path packets still carry label 66, label 10 and the foreign bits; re-admitted, still answered" "^l66 l10 fm offload=1 field=0x2 echo=[1-9]" "$LB2 $(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(echo "$L" | cut -d' ' -f1)"
  # K5 (with K3's flow): the switch disabled.
  mut "k3-$f" ks_off
  observe "k3-$f" "$f" "$p"; obs "v$f K5 switch disabled: {$M} {$L}"
  check "v$f K5 switch disabled: the admitted flow continues through b" "^[1-9][0-9]* echo=[1-9]" "$(pkts "$M" o wanb) $(echo "$L" | cut -d' ' -f1)"
  flow_end "k3-$f" "$p"
  # K4: a new unauthorised flow under the switch.
  ks_on
  next_dst; d=$(dst "$f"); NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT; lg=$LOGS/k4-$f.log; rm -f "$lg"
  ev_reset
  nsc python3 "$RUN/s7sock.py" tcplong "$d" --sport "$p" --period 0.05 --timeout 0.5 --duration 1.5 --log "$lg" >/dev/null 2>&1
  M="$(ev "$p") $(ct_of "$f" "$p")"; obs "v$f K4: {$M} {$(head -1 "$lg")}"
  check "v$f K4 new unauthorised flow: nothing leaves through an uplink, connection refused" "^0 0 0 .*connect_error" "$(pkts "$M" o wana) $(pkts "$M" o wanb) $(pkts "$M" o wanc) $(head -1 "$lg")"
  ks_off; nsr conntrack -F >/dev/null 2>&1

  # K7: the policy removed while the switch stays enabled, with and without a flowtable.
  declare -A K7
  for mode in flowtable none; do
    [ "$mode" = none ] && ft_up none || ft_up "$DEVS"
    ks_on; k3_start "k7-$f-$mode"; sleep 1.5
    flow_pause "k7-$f-$mode"; ev_reset
    S2_POLICIES="" s8_nft; [ "$mode" = none ] || ft_recreate
    T0=$(now); flow_resume "k7-$f-$mode"; sleep 1.5
    observe "k7-$f-$mode" "$f" "$p"; obs "v$f K7 $mode: policy removed under the switch: {$M} {$L}"
    K7[$mode]="$( [ "$(echo "$L" | cut -d' ' -f1)" = echo=0 ] && echo stopped || echo answered) a=$(pkts "$M" o wana) b=$(( $(pkts "$M" o wanb) > 0 ? 1 : 0 ))"
    flow_end "k7-$f-$mode" "$p"; ks_off; s8_nft
  done
  check "v$f K7 policy removed under the switch: the same outcome with and without a flowtable (${K7[none]})" "^${K7[none]}$" "${K7[flowtable]}"
  nsr nft delete table inet foreign; nsr nft delete table inet s8lab

  log "== v$f round 2: servers transmitting on their own"
  # Admission variants: r1 = round 1 (either direction, no sets), dir = the
  # original direction only, sets = both directions seen only, final = both.
  pmode() { case $1 in r1) FT_SEEN=0 FT_ANYDIR=1 ;; dir) FT_SEEN=0 FT_ANYDIR=0 ;; sets) FT_SEEN=1 FT_EVID=r2 FT_ANYDIR=1 ;; r2) FT_SEEN=1 FT_EVID=r2 FT_ANYDIR=0 ;; final) FT_SEEN=1 FT_EVID=full FT_ANYDIR=0 ;; esac; }
  # K6: re-admission by the server's packets after the switch's enablement.
  for proto in udp tcp; do
    for mode in r1 dir sets final; do
      pmode "$mode"; ft_up "$DEVS"
      n="k6-$f-$proto-$mode"; push_start "$n" "$f" "$proto"; p=$FLOW_PORT; sleep 1.5
      B="$(ct_of "$f" "$p")"
      quiet; sleep 0.2; ev_reset; leak_mark
      ks_on_retire; sleep 1.5
      M1="$(ev "$p") $(ct_of "$f" "$p")"
      T0=$(now); unquiet; sleep 1.5
      M="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "$n" "$T0" | cut -d' ' -f1-2)
      obs "v$f K6 $proto $mode: before {$B} client silent {$M1} heard again {$M} {$L}"
      if [ "$mode" = r1 ]; then
        check "v$f K6 $proto, round 1's predicate: the server's packets re-admit the connection and the client's packets leave through a (finding 1 reproduced)" "^offload=1 [1-9]" "$(echo "$M" | grep -o 'offload=[01]') $(pkts "$M" o wana)"
      else
        check "v$f K6 $proto, admission $mode: not re-admitted, nothing of the client leaves through an uplink" "^offload=0 0 0 0$" "$(echo "$M" | grep -o 'offload=[01]') $(pkts "$M" o wana) $(pkts "$M" o wanb) $(pkts "$M" o wanc)"
      fi
      check "v$f K6 $proto $mode: offloaded before the switch" "^offload=1 " "$B"
      leak_case "v$f K6 $proto $mode"
      flow_end "$n" "$p"; ks_off
    done
  done
  # F5, F6: a drop of the original direction added, then the flowtable re-created.
  for hook in forward postrouting; do
    for mode in r1 dir sets final; do
      pmode "$mode"; ft_up "$DEVS"
      n="f56-$f-$hook-$mode"; push_start "$n" "$f" udp; p=$FLOW_PORT; d=$FLOW_DST; sleep 1.5
      B="$(ct_of "$f" "$p")"
      flow_pause "$n"; ev_reset
      admin_fw "$f" "$d" "$hook" "ct state established ct direction original" udp; ft_recreate; sleep 1
      T0=$(now); flow_resume "$n"; sleep 1.5
      M="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "$n" "$T0" | cut -d' ' -f1-2)
      obs "v$f F5/F6 $hook $mode: before {$B} after {$M} {$L}"
      # Admission by the original direction alone happens in forward, before
      # a postrouting drop can see the packet.
      if [ "$mode" = r1 ] || { [ "$mode" = dir ] && [ "$hook" = postrouting ]; }; then
        check "v$f $hook drop of the original direction, admission $mode: re-admitted, the client's packets bypass the drop" "^offload=1 [1-9]" "$(echo "$M" | grep -o 'offload=[01]') $(pkts "$M" o wana)"
      else
        check "v$f $hook drop of the original direction, admission $mode: never re-admitted, nothing leaves through a" "^offload=0 0$" "$(echo "$M" | grep -o 'offload=[01]') $(pkts "$M" o wana)"
      fi
      admin_off; flow_end "$n" "$p"
    done
  done
  # F7: a postrouting drop of established original-direction UDP present from
  # the start: the first (new) datagram passes it, the established ones do
  # not. Round 2's evidence counted the new datagram, so the next one admitted
  # the connection in forward before the drop; evidence from established
  # packets only never forms.
  declare -A F7
  for mode in none r2 final; do
    if [ "$mode" = none ]; then ft_up none; else pmode "$mode"; ft_up "$DEVS"; fi
    next_dst; d=$(dst "$f"); N_DST=$((N_DST - 1))
    admin_fw "$f" "$d" postrouting "ct state established ct direction original" udp
    n="f7-$f-$mode"; push_start "$n" "$f" udp; p=$FLOW_PORT; ev_reset; sleep 2
    M="$(ev "$p") $(ct_of "$f" "$p")"
    obs "v$f F7 postrouting drop of established originals from the start, $mode: {$M}"
    F7[$mode]="$(echo "$M" | grep -o 'offload=[01]') a=$(pkts "$M" o wana)"
    admin_off; flow_end "$n" "$p"
  done
  check "v$f F7 without a flowtable: only the first datagram leaves through a" "^offload=0 a=[01]$" "${F7[none]}"
  check "v$f F7 round 2's evidence: admitted, the established datagrams bypass the drop (reproduced)" "^offload=1 a=[1-9][0-9]+" "${F7[r2]}"
  check "v$f F7 final evidence: never admitted, the same egress as without a flowtable (${F7[none]})" "^${F7[none]}$" "${F7[final]}"
  # F8 (round 4): two UDP flows from the client to the same server address
  # and port, A allowed, B's established originals dropped in postrouting by
  # its source port from the start. Evidence without the ports: B borrows A's
  # (same addresses and interfaces) and its datagrams bypass the drop on the
  # fast path; the final evidence (original tuple from conntrack) keeps B on
  # the slow path, where the drop applies.
  declare -A F8
  for mode in none addr final; do
    case $mode in none) ft_up none ;; addr) FT_SEEN=1 FT_EVID=addr FT_ANYDIR=0; ft_up "$DEVS" ;; final) FT_SEEN=1 FT_EVID=full FT_ANYDIR=0; ft_up "$DEVS" ;; esac
    next_dst; d=$(dst "$f"); N_DST=$((N_DST - 1))
    na="f8a-$f-$mode"; push_start "$na" "$f" udp; pa=$FLOW_PORT; sleep 1.5
    admin_fw "$f" "$d" postrouting "ct state established ct direction original udp sport $((NEXT_PORT + 1))" udp
    N_DST=$((N_DST - 1)); nb="f8b-$f-$mode"; push_start "$nb" "$f" udp; pb=$FLOW_PORT; ev_reset; sleep 2
    MA="$(ev "$pa") $(ct_of "$f" "$pa")"; MB="$(ev "$pb") $(ct_of "$f" "$pb")"
    obs "v$f F8 two flows to $d port 9, B's established originals dropped in postrouting, $mode: A {$MA} B {$MB}"
    F8[$mode]="$(echo "$MB" | grep -o 'offload=[01]') out=$(( $(pkts "$MB" o wana) + $(pkts "$MB" o wanb) )) A:$(echo "$MA" | grep -o 'offload=[01]')"
    admin_off; flow_end "$na" "$pa"; flow_end "$nb" "$pb"
  done
  check "v$f F8 without a flowtable: B's first datagram only" "^offload=0 out=[01] " "${F8[none]}"
  check "v$f F8 evidence without ports: B borrows A's, admitted, its datagrams bypass the drop (reproduced)" "^offload=1 out=[1-9][0-9]+ A:offload=1$" "${F8[addr]}"
  check "v$f F8 final evidence: A admitted, B never, B's egress as without a flowtable" "^offload=0 out=[01] A:offload=1$" "${F8[final]}"
  FT_SEEN=1 FT_EVID=full FT_ANYDIR=0; ft_up "$DEVS"
done

obs "leak sink flows: $(leak_detail)"
leak_total
summary
