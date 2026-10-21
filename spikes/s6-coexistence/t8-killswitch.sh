#!/bin/bash
# t8 (S6a round 3, S-3): a kill switch for a full WireGuard tunnel without
# reject verdicts in PolyWAN's ruleset (INV-7, FR-FW-4), emulated on 2.0.0.
# Mechanisms:
#   none   layout P without a kill switch (transitions only, observed)
#   rule   layout P, "not fwmark <transport> unreachable" at B + 581 (round 2, O4)
#   early  layout F1, the same rule at B + 281 (before policies and source rules)
#   class  rule, plus a guard class written by an output route chain after
#          PolyWAN's (priority -140): a router-originated packet in the
#          original direction of a connection without a path value, leaving
#          an uplink, with a zero field and without the transport mark, gets
#          field value 0x40 (probe class, id 0, never assigned) and is
#          re-routed into the probe guard at B + 64. Destinations on the
#          uplinks' own subnets are exempt (provider DNS, DHCP renewals).
# nftables has route chains only on output, so forwarded traffic keeps the
# rule in every mechanism.
#
# Requirement asserted: while the kill switch is on and the tunnel down, no
# unpoliced flow of the LAN or the router, new or inner, leaves an uplink. A
# FAIL here means the mechanism does not meet it. Policy flows, router traffic
# bound to an uplink address, on-link destinations, the specific main-table
# route and connections opened before the overlay appeared are observed only.
# The router's wana also has a temporary IPv6 address (use_tempaddr = 2).
#
# PolyWAN runs with the policies of t6 (r3lib.sh), observed here with each
# mechanism, and the router has a specific main-table route through uplink a
# (10.88.0.0/16), observed. Observation windows are continuous: sets are
# flushed before each transition, not after.
#
# CASES, e.g. "rule:4 class:6"; default: every mechanism, IPv4 transport, and class with IPv6 transport.
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t8-$(uname -r)}
trap 'pw_stop; topo_down; r3_summary' EXIT
export PW_ROUTING_EXTRA='reconcile_interval = "10s"'
r3_header
SPIDS=   # background flows to wait for (never a bare wait: servers and the daemon run in the background too)

ks_rules() { # ks_rules MECH add|del: the overlay's rules and the kill switch
  local f op=$2 pref
  if [ "$op" = add ]; then
    case $1 in early) ov_add F1 51820 $WG_SEL ;; *) ov_add P 51820 $WG_SEL ;; esac
  else
    for f in 4 6; do while nsr ip -$f rule del pref $OV_BYPASS 2>/dev/null; do :; done
      while nsr ip -$f rule del pref $OV_EARLY 2>/dev/null; do :; done
      while nsr ip -$f rule del pref $OV_DEFAULT 2>/dev/null; do :; done; done
  fi
  [ "$1" = none ] && return 0
  case $1 in early) pref=$((OV_EARLY + 1)) ;; *) pref=$((OV_DEFAULT + 1)) ;; esac
  for f in 4 6; do nsr ip -$f rule $op pref $pref not fwmark $WG_SEL unreachable; done
  if [ "$1" = class ]; then
    if [ "$op" = add ]; then nsr nft -f - <<'EOF'
table inet s6ks {
  set onlink4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24, 198.51.100.0/24 } }
  set onlink6 { type ipv6_addr; flags interval; elements = { 2001:db8:a::/64, 2001:db8:b::/64, fe80::/10 } }
  counter guarded {}
  chain out {
    type route hook output priority -140; policy accept;
    oifname != { "wana", "wanb" } return
    ct direction reply return
    ct mark & 0xff000000 != 0 return
    meta mark & 0xff000000 != 0 return
    meta mark & 0x00ffffff == 0x0000ca6c return
    ip daddr @onlink4 return
    ip6 daddr @onlink6 return
    counter name guarded meta mark set meta mark & 0x00ffffff | 0x40000000
  }
}
EOF
    else nsr nft delete table inet s6ks; fi
  fi
}

streams() { # streams BASE SECONDS: eight long flows (LAN and router, TCP and UDP, both families) on ports BASE..BASE+7,
  # and four one-way UDP flows (LAN and router, both families; inet answers nothing on 29900-29999) on 29900+BASE%100..+3
  local p=$1 n d pr o=$((29900 + $1 % 100))
  for n in c r; do for d in $T4 $T6; do for pr in tcp udp; do
    nsp $n $S6TOOL stream "$d" --proto $pr --port $p --seconds "$2" --tag "s$p" > "$RUN/stream-$p.json" 2>&1 &
    SPIDS="$SPIDS $!"; p=$((p + 1))
  done; done; done
  for n in c r; do for d in $T4 $T6; do
    nsp $n $S6TOOL stream "$d" --proto udp --port $o --seconds "$2" --tag "o$o" > "$RUN/stream-$o.json" 2>&1 &
    SPIDS="$SPIDS $!"; o=$((o + 1))
  done; done
}
streams_report() { # streams_report BASE [COUNT]
  local p
  for p in $(seq "$1" $(($1 + ${2:-8} - 1))); do echo "    $p: $(cat "$RUN/stream-$p.json" 2>/dev/null)"; done
}

case_ks() { # MECH TRANSPORT_FAMILY
  local mech=$1
  CASE=ks-$1-$2; echo; log "== $CASE"
  base_up
  # A temporary address next to the stable one (privacy extensions in a static setup).
  nsr sysctl -qw net.ipv6.conf.wana.use_tempaddr=2
  ip -n "$P-r" -6 addr add 2001:db8:a::100/64 dev wana mngtmpaddr
  # Servers on the providers' own addresses, for on-link destinations.
  local n
  for n in a b; do
    nsp $n $PEER serve >/dev/null 2>&1 &
    nsp $n nft add table inet s6redir
    nsp $n nft add chain inet s6redir pre '{ type nat hook prerouting priority dstnat; policy accept; }'
    nsp $n nft add rule inet s6redir pre meta l4proto '{ tcp, udp }' th dport 20000-28999 redirect to :7
  done
  wg_setup "$2"; wg_overlay_conf
  pw_config $MASK "$POLICIES"
  pw_start; wg_up
  ks_rules $mech add
  ip -n "$P-r" route add 10.88.0.0/16 via 192.0.2.1 dev wana
  sleep 2
  local tmp
  tmp=$(nsr ip -6 addr show dev wana temporary | awk '/inet6/{print $2}' | cut -d/ -f1 | head -1)
  note "$CASE temporary address" "${tmp:-none}; PolyWAN source rules for it: $([ -n "$tmp" ] && nsr ip -6 rule | grep -c "from $tmp" || echo 0)"
  snap up

  log "-- tunnel up"
  expect "$CASE up out-router" r "ok via=w" $T4 $T6
  expect "$CASE up out-lan" c "ok via=w" $T4 $T6
  expect "$CASE up onlink" r "ok via=a" 192.0.2.1 2001:db8:a::1
  case $mech in
    rule|none) regress "$CASE up" ;;
    *) regress "$CASE up" "fail via=-" "fail via=-" ;;
  esac
  expect "$CASE up policy-udp to b" c obs $T4 --pool pb --proto udp
  expect "$CASE up router to a main-table /16 through a" r obs 10.88.0.1 --count 1

  log "-- inner flows and pending SYNs across wg-quick down"
  streams 29001 14
  # SYNs into the tunnel that get no answer (wgsrv drops them), retransmitted after the tunnel is gone.
  nsp w nft -f - <<'EOF'
table inet s6syn {
  chain fail {
    type filter hook forward priority 0; policy accept;
    tcp dport 29011-29014 drop
  }
}
EOF
  nsc $S6TOOL stream $T4 --proto tcp --port 29011 --seconds 1 --timeout 12 > "$RUN/stream-29011.json" 2>&1 & SPIDS="$SPIDS $!"
  nsc $S6TOOL stream $T6 --proto tcp --port 29012 --seconds 1 --timeout 12 > "$RUN/stream-29012.json" 2>&1 & SPIDS="$SPIDS $!"
  nsr $S6TOOL stream $T4 --proto tcp --port 29013 --seconds 1 --timeout 12 > "$RUN/stream-29013.json" 2>&1 & SPIDS="$SPIDS $!"
  nsr $S6TOOL stream $T6 --proto tcp --port 29014 --seconds 1 --timeout 12 > "$RUN/stream-29014.json" 2>&1 & SPIDS="$SPIDS $!"
  sleep 3
  note "$CASE before down" "long-flow ports on uplinks: $(ports_seen a b); in the tunnel: $(ports_seen w)"
  # Continuous window: flushed before the transition, observed during and after it.
  obs_flush
  wg_down
  sleep 8
  if [ $mech = none ]; then
    note "$CASE down without a kill switch: inner flows and pending SYNs on the uplinks" "$(ports_seen a b)"
  else
    assert_eq "$CASE down: inner flows, one-way UDP and retransmitted SYNs on the uplinks" "$(ports_seen a b)" "-"
  fi
  wait $SPIDS; SPIDS=
  streams_report 29001
  streams_report 29901 4
  streams_report 29011 4
  nsp w nft delete table inet s6syn
  [ $mech = class ] && note "$CASE guard class after the transition" "$(nsr nft list counter inet s6ks guarded | grep -o 'packets [0-9]*')"

  log "-- tunnel down, new flows"
  if [ $mech = none ]; then
    expect "$CASE down out-lan" c "ok via=uplink" $T4 $T6
  else
    expect "$CASE down out-lan" c "fail via=-" $T4 $T6
    expect "$CASE down out-router-4" r "fail via=-" $T4
    expect "$CASE down out-router-6" r "fail via=-" $T6
  fi
  expect "$CASE down policy-udp to b" c obs $T4 --pool pb --proto udp
  expect "$CASE down router to a main-table /16 through a" r obs 10.88.0.1 --count 1
  note "$CASE down: router IPv6 conntrack entries by source" \
    "stable $(nsr conntrack -L -f ipv6 2>/dev/null | grep -c 'src=2001:db8:a::2 ') temporary $([ -n "$tmp" ] && nsr conntrack -L -f ipv6 2>/dev/null | grep -c "src=$tmp " || echo 0) b $(nsr conntrack -L -f ipv6 2>/dev/null | grep -c 'src=2001:db8:b::2 ')"
  expect "$CASE down onlink" r "ok via=a" 192.0.2.1 2001:db8:a::1
  regress "$CASE down" obs obs
  if [ $mech = class ]; then
    nsr nft flush set inet s6ks onlink4; nsr nft flush set inet s6ks onlink6
    expect "$CASE down onlink without the exemption" r obs 192.0.2.1 2001:db8:a::1
    nsr nft add element inet s6ks onlink4 '{ 192.0.2.0/24, 198.51.100.0/24 }'
    nsr nft add element inet s6ks onlink6 '{ 2001:db8:a::/64, 2001:db8:b::/64, fe80::/10 }'
  fi
  snap down

  [ $mech = class ] && note "$CASE guard class at the end of the down state" "$(nsr nft list counter inet s6ks guarded | grep -o 'packets [0-9]*')"

  if [ $mech = none ]; then
    log "-- the same flows across withdrawal and restoration"
    # Flows opened inside the tunnel, kept running through wg-quick down and up.
    wg_up; sleep 2
    streams 29041 30
    sleep 3
    note "$CASE continuity: tunnel up" "long-flow ports on uplinks: $(ports_seen a b); in the tunnel: $(ports_seen w)"
    obs_flush
    wg_down; sleep 8
    note "$CASE continuity: after wg-quick down" "long-flow ports on uplinks: $(ports_seen a b); in the tunnel: $(ports_seen w)"
    obs_flush
    wg_up; sleep 8
    note "$CASE continuity: after wg-quick up" "long-flow ports on uplinks: $(ports_seen a b); in the tunnel: $(ports_seen w)"
    wait $SPIDS; SPIDS=
    streams_report 29041
    streams_report 29941 4
    snap continuity
    log "-- flows opened on the uplinks while the tunnel is down, then wg-quick up"
    wg_down
    streams 29031 12
    sleep 3
    note "$CASE tunnel down" "long-flow ports on uplinks: $(ports_seen a b)"
    obs_flush
    wg_up; sleep 5
    note "$CASE after wg-quick up" "long-flow ports on uplinks: $(ports_seen a b); in the tunnel: $(ports_seen w)"
    wait $SPIDS; SPIDS=
    streams_report 29031
    streams_report 29931 4
  fi

  log "-- connections opened before the overlay appears"
  ks_rules $mech del
  [ $mech = none ] || wg_up
  sleep 2
  streams 29021 12
  sleep 3
  note "$CASE before the overlay" "long-flow ports on uplinks: $(ports_seen a b)"
  obs_flush
  ks_rules $mech add
  sleep 5
  note "$CASE after the overlay appeared (window includes the transition)" "long-flow ports on uplinks: $(ports_seen a b); in the tunnel: $(ports_seen w)"
  wait $SPIDS; SPIDS=
  note "$CASE streams" "totals over each whole 12-second stream:"
  streams_report 29021
  streams_report 29921 4
  expect "$CASE after the overlay appeared: new LAN flows" c "ok via=w" $T4 $T6
  snap end
  pw_stop; wg_down
}

for c in ${CASES:-none:4 rule:4 early:4 class:4 class:6}; do
  IFS=: read -r k f <<< "$c"
  case_ks "$k" "$f"
done
