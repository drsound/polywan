#!/bin/bash
# q2: admission under shape (S) on plain veth, both families. Offloaded in
# both directions: outbound TCP and UDP through a, inbound TCP and UDP through
# b's port forwarding, a policy's connection (selection 3 = {b}). Not admitted:
# one-way UDP, a connection between two downlinks (field 0), the router's own
# connection. Controls: no flowtable (the 2.0 baseline) and the
# administrator's downlink-only flowtable (S2 F13, the reference for the
# refusal of FR-CT-2).
# Round 2: connections between two downlinks are eligible (field 0, both
# interfaces downlinks) and admitted; the eligibility predicate's negative
# cases: the GRE uplink c is listed in the flowtable but not eligible
# (outbound through c, and inbound through c's port forwarding: both
# orientations), a connection to a host behind an interface that is neither
# an uplink nor a downlink (field 0), a connection whose field carries a
# group value instead of a path value; identity reuse (the downlink dmz
# deleted and re-created under the same name, without and with a
# re-creation of the flowtable); accounting as byte deltas over a window in
# which both directions are offloaded, with and without the counter flag.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8lib.sh"
revision
trap 's8_down; ip netns del $P-d 2>/dev/null; ip netns del $P-u 2>/dev/null' EXIT
DEVS="lan, dmz, wana, wanb, wanc"

s8_up veth
# Second downlink: host 10.2.0.2 / fd00:2::2 behind router interface dmz (as S2 t10).
ip netns add "$P-d"; ip -n "$P-d" link set lo up
sysctls "$P-d" net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
ip netns exec "$P-d" python3 "$RUN/peer.py" serve >/dev/null 2>&1 &
ELIG="lan, dmz, wana, wanb"; DOWNS="lan, dmz"
# A host behind an interface PolyWAN does not manage (neither uplink nor downlink).
ip netns add "$P-u"; ip -n "$P-u" link set lo up
sysctls "$P-u" net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
veth "$P-r" unm "$P-u" lan
ip -n "$P-r" addr add 10.3.0.1/24 dev unm; ip -n "$P-r" addr add fd00:3::1/64 dev unm
ip -n "$P-u" addr add 10.3.0.2/24 dev lan; ip -n "$P-u" addr add fd00:3::2/64 dev lan
ip -n "$P-u" route add default via 10.3.0.1; ip -n "$P-u" -6 route add default via fd00:3::1
ip netns exec "$P-u" python3 "$RUN/peer.py" serve >/dev/null 2>&1 &
dmz_up() {
  veth "$P-r" dmz "$P-d" lan
  ip -n "$P-r" addr add 10.2.0.1/24 dev dmz; ip -n "$P-r" addr add fd00:2::1/64 dev dmz
  ip -n "$P-d" addr add 10.2.0.2/24 dev lan; ip -n "$P-d" addr add fd00:2::2/64 dev lan
  ip -n "$P-d" route add default via 10.2.0.1; ip -n "$P-d" -6 route add default via fd00:2::1
}
dmz_up
# Policy: TCP to 198.18.100.200 / 2001:db8:100::c8 selects selection 3 = {b} (layout H).
PD4=198.18.100.200 PD6=2001:db8:100::c8
S2_POLICIES="$(policy 4 "ip daddr $PD4" 0x83)
$(policy 6 "ip6 daddr $PD6" 0x83)"
export S2_POLICIES
s8_nft
for f in 4 6; do sel_fill "$f" 3 2; h_sel "$f" 3; done
eg_up

w() { local x; for x in $1; do [ "${x%%=*}" = "$2" ] && { echo "${x#*=}"; return; }; done; echo 0; }
pkts() { local v; v=$(w "$1" "$2:$3"); echo $(( ${v%/*} + ${v#*/} )); }
# measure NAME FAM KIND PROTO [DST]: start, settle, observe 1.5 s; prints the evidence
measure() {
  local name=$1 f=$2 kind=$3 proto=$4 p
  if [ -n "${5:-}" ]; then
    NEXT_PORT=$((NEXT_PORT + 1)); FLOW_PORT=$NEXT_PORT; rm -f "$LOGS/$name.log" "$LOGS/$name.log.ready"
    nsc python3 "$RUN/s7sock.py" tcplong "$5" --sport "$FLOW_PORT" --period 0.05 --timeout 0.5 --log "$LOGS/$name.log" --ready "$LOGS/$name.log.ready" &
    for _ in $(seq 1 50); do [ -e "$LOGS/$name.log.ready" ] && break; sleep 0.1; done
    FLOW_DST=$5
  else
    flow_start "$name" "$f" "$kind" "$proto"
  fi
  p=$FLOW_PORT
  sleep 1; ev_reset; sleep 1.5
  M="$(ev "$p") $(ct_of "$f" "$p") $(flow_stats "$name" 0 | cut -d' ' -f1-2)"
  flow_end "$name" "$p"
  obs "v$f $name: $M"
}
# fast WORDS ODEV RDEV: "o r" fast-path packets per direction
fast() { echo "$(( $(pkts "$1" o "$2") - $(w "$1" slow_o) )) $(( $(pkts "$1" r "$3") - $(w "$1" slow_r) ))"; }

for f in 4 6; do
  log "== v$f shape (S), flowtable { $DEVS }"
  ft_up "$DEVS"
  measure out-tcp "$f" out tcp
  check "v$f outbound TCP: offloaded, path 1, fast path both ways" "^offload=1 field=0x1 [1-9][0-9]* [1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(fast "$M" wana lan)"
  measure out-udp "$f" out udp
  check "v$f outbound UDP (answered): offloaded, path 1, fast path both ways" "^offload=1 field=0x1 [1-9][0-9]* [1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(fast "$M" wana lan)"
  measure in-tcp "$f" in tcp
  check "v$f inbound TCP through b: offloaded, path 2, fast path both ways" "^offload=1 field=0x2 [1-9][0-9]* [1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(fast "$M" lan wanb)"
  measure in-udp "$f" in udp
  check "v$f inbound UDP through b: offloaded, path 2, fast path both ways" "^offload=1 field=0x2 [1-9][0-9]* [1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(fast "$M" lan wanb)"
  [ "$f" = 4 ] && PD=$PD4 || PD=$PD6
  measure policy "$f" out tcp "$PD"
  check "v$f policy connection (selection {b}): offloaded, path 2, leaves through b only" "^offload=1 field=0x2 [1-9][0-9]* [1-9][0-9]* 0$" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(fast "$M" wanb lan) $(pkts "$M" o wana)"

  # One-way UDP: 40 datagrams from one port to a port nobody answers.
  NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT; next_dst; d=$(dst "$f")
  ev_reset
  nsc python3 -c '
import socket, sys, time
d, sp = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET6 if ":" in d else socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("::" if ":" in d else "0.0.0.0", sp))
for i in range(40):
    s.sendto(b"x", (d, 19)); time.sleep(0.05)' "$d" "$p"
  M="$(ev "$p") $(ct_of "$f" "$p")"; obs "v$f one-way UDP: $M"
  check "v$f one-way UDP: not admitted, every datagram on the slow path" "^offload=0 40 40$" "$(echo "$M" | grep -o 'offload=[01]') $(w "$M" slow_o) $(pkts "$M" o wana)"

  # Between two downlinks: field 0, eligible (round 2), offloaded both ways.
  [ "$f" = 4 ] && dd=10.2.0.2 || dd=fd00:2::2
  measure downlinks "$f" out tcp "$dd"
  check "v$f LAN to dmz: field 0, admitted, fast path both ways" "^offload=1 field=0x0 [1-9][0-9]* [1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(fast "$M" dmz lan)"

  # Eligibility, negative cases: nothing admitted, slow path both ways.
  balance "$f" 3
  measure via-c "$f" out tcp
  check "v$f outbound through c (listed, not eligible): path 3, not admitted, slow path both ways" "^offload=0 field=0x3 [1-9][0-9]* [1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(w "$M" slow_o) $(w "$M" slow_r)"
  balance "$f" 1
  FLOW_IN_UPL=3 measure in-c "$f" in tcp
  check "v$f inbound through c (listed, not eligible): path 3, not admitted, slow path both ways" "^offload=0 field=0x3 [1-9][0-9]* [1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(w "$M" slow_o) $(w "$M" slow_r)"
  [ "$f" = 4 ] && du=10.3.0.2 || du=fd00:3::2
  measure unmanaged "$f" out tcp "$du"
  check "v$f LAN to an unmanaged interface: field 0, not admitted" "^offload=0 field=0x0 [1-9][0-9]* [1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(w "$M" slow_o) $(w "$M" slow_r)"
  NEXT_PORT_NP=$((NEXT_PORT + 1))
  nsr nft -f - <<NFT
table inet s8np {
  chain p {
    type filter hook postrouting priority -140; policy accept;
    th sport $NEXT_PORT_NP ct mark set ct mark & $NOTMASK | $(gval 1)
  }
}
NFT
  measure nonpath "$f" out tcp
  check "v$f a connection whose field carries a group value: not admitted" "^offload=0 field=0xa1 " "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') "
  nsr nft delete table inet s8np

  # Identity reuse: dmz deleted and re-created under the same name.
  ip -n "$P-r" link del dmz; dmz_up; eg_up; sleep 0.5   # the egress chain on dmz went with the device
  measure dmz-reused "$f" out tcp "$dd"
  obs "v$f dmz re-created, flowtable not re-created: $(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') fast $(fast "$M" dmz lan)"
  ft_recreate
  measure dmz-recreated "$f" out tcp "$dd"
  check "v$f dmz re-created, then the flowtable re-created (PolyWAN reacts to the link): admitted, fast path both ways" "^offload=1 field=0x0 [1-9][0-9]* [1-9]" "$(echo "$M" | grep -o 'offload=.*field=0x[0-9a-f]*') $(fast "$M" dmz lan)"

  # Accounting: byte deltas of the entry over 1.5 s with both directions offloaded.
  for cnt in 1 0; do
    FT_COUNTER=$cnt; ft_up "$DEVS"
    flow_start "acct-$f-$cnt" "$f" out tcp; p=$FLOW_PORT; sleep 1.5
    A0=$(ct_of "$f" "$p"); ev_reset; sleep 1.5; A1="$(ev "$p") $(ct_of "$f" "$p")"
    flow_end "acct-$f-$cnt" "$p"
    b0=$(echo "$A0" | grep -o 'bytes=[0-9]*' | cut -d= -f2); b1=$(echo "$A1" | grep -o 'bytes=[0-9]*' | cut -d= -f2)
    obs "v$f accounting, counter flag $cnt: before {$A0} after {$A1}, delta $((b1 - b0)) bytes"
    if [ "$cnt" = 1 ]; then
      check "v$f accounting with the counter flag: both directions offloaded, the entry's bytes grow" "^offload=1 0 0 [1-9]" "$(echo "$A1" | grep -o 'offload=[01]') $(w "$A1" slow_o) $(w "$A1" slow_r) $((b1 - b0))"
    else
      check "v$f accounting without the counter flag: both directions offloaded, the entry's bytes do not grow" "^offload=1 0 0 0$" "$(echo "$A1" | grep -o 'offload=[01]') $(w "$A1" slow_o) $(w "$A1" slow_r) $((b1 - b0))"
    fi
  done
  FT_COUNTER=1; ft_up "$DEVS"

  # The router's own connection: no forward hook, never admitted; and it adds
  # no admission evidence (postrouting has no input interface for it).
  for x in o4 r4 o6 r6; do nsr nft flush set inet s8ft "seen_$x"; done
  next_dst; d=$(dst "$f"); NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT; lg=$LOGS/local-$f.log; rm -f "$lg" "$lg.ready"
  nsr python3 "$RUN/s7sock.py" tcplong "$d" --sport "$p" --period 0.05 --log "$lg" --ready "$lg.ready" &
  for _ in $(seq 1 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done
  sleep 1.5; M="$(ct_of "$f" "$p")"; stop_log "$lg"; kill_socks "$d"
  check "v$f router's own connection: not offloaded" "^offload=0 " "$M"
  check "v$f router's own connection: no admission evidence recorded" "^0$" "$(for x in o4 r4 o6 r6; do nsr nft list set inet s8ft "seen_$x"; done | grep -c 'elements')"

  log "== v$f control: no flowtable (2.0 baseline)"
  ft_up none
  measure base-out "$f" out tcp
  check "v$f baseline: every packet on the slow path, field set on egress" "^offload=0 [1-9][0-9]* [1-9][0-9]* 0/[1-9][0-9]*$" "$(echo "$M" | grep -o 'offload=[01]') $(w "$M" slow_o) $(w "$M" slow_r) $(w "$M" o:wana)"

  log "== v$f control: the administrator's downlink-only flowtable"
  nsr nft -f - <<'EOF'
table inet adminft {
  flowtable ft { hook ingress priority 0; devices = { lan }; }
  chain fastpath {
    type filter hook forward priority 0; policy accept;
    meta l4proto { tcp, udp } flow add @ft
  }
}
EOF
  measure admin-out "$f" out tcp
  check "v$f downlink-only flowtable: LAN-ingress packets bypass PolyWAN and leave a with the field empty (S2 F13)" "^offload=1 0 [1-9][0-9]*/0 [1-9]" "$(echo "$M" | grep -o 'offload=[01]') $(w "$M" slow_o) $(w "$M" o:wana) $(w "$M" slow_r)"
  nsr nft delete table inet adminft
done

obs "leak sink flows: $(leak_detail)"
leak_total
summary
