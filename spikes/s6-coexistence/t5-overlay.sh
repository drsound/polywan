#!/bin/bash
# t5 (S6a round 2): a built-in "overlay" slot in PolyWAN's own rule layout,
# emulated on PolyWAN 2.0.0 by a rule added at B + 580 (1580) after the
# daemon has started: after probes (B + id), main bypass (B + 100), pinned
# and inbound connections (B + 200 + id), policies and source-bound traffic
# (B + 500 + id), before balancing (B + 600). Only new connections that no
# earlier PolyWAN rule claims reach the overlay's table; the overlay's own
# transport (its mark) skips it and is balanced by PolyWAN.
#   OW  wg-quick with "Table = 51820" and "FwMark = 0xca6c" (no rules, no
#       nftables table from wg-quick), slot: not fwmark 0xca6c/0x00ffffff lookup 51820
#   OT  Tailscale (router advertises an exit node and the LAN), slot:
#       not fwmark 0x80000/0x00ff0000 lookup 52
#   OX  Tailscale, the router uses tspeer as exit node, same slot
# PolyWAN runs with fwmark_mask 0xff000000 (outside Tailscale's byte and
# wg-quick's 16 bits) and reconcile_interval 10s. Both start orders.
# LAYOUT=two adds, for the overlay's non-default routes, a rule right after
# PolyWAN's main bypass (see slot_add); LAYOUT=single was the first variant.
# The router's OS default route goes to an uplink here (no leak sink), so
# that Tailscale's control connection survives the start of PolyWAN.
set -u
. "$(dirname "$0")/s6lib.sh"
trap 'pw_stop; topo_down' EXIT
SLOT=1580
BYPASS=1101
export PW_ROUTING_EXTRA='reconcile_interval = "10s"'
RIP4= RIP6= TIP4= TIP6=

ok_summary() { # compact view of s6tool's JSON: "proto dst ok/n seen_as" per flow set
  python3 -c 'import json,sys
d=json.load(sys.stdin)
print("; ".join("%s %d/%d %s%s" % (k, v["ok"], v["ok"]+sum(v["errors"].values()), ",".join(v["seen_as"]), (" " + str(v["errors"])) if v["errors"] else "") for k, v in sorted(d.items())))'
}
run() { # run LABEL NS ARGS...: one flow set, compact
  local l=$1 n=$2; shift 2
  echo "  [$l] $(nsp "$n" $S6TOOL send "$@" --count 2 --timeout 2 --tag "$l" | ok_summary)"
}

slot_add() { # slot_add SELECTOR... (both families)
  # LAYOUT=two (default): the overlay's non-default routes act like the main
  # table's, before pinned connections (B + 101, "overlay bypass"); its
  # default route only for new unbound connections (B + 580).
  # LAYOUT=single: only the rule at B + 580.
  local f
  for f in 4 6; do
    [ "${LAYOUT:-two}" = single ] || nsr ip -$f rule add pref $BYPASS "$@" suppress_prefixlength 0
    nsr ip -$f rule add pref $SLOT "$@"
  done
  echo "  overlay rules: $(nsr ip -4 rule | grep -E "^($BYPASS|$SLOT):" | tr -s '\t ' ' ' | tr '\n' ';')"
}

dnat_add() { # the administrator's port forward: 8007 on both uplinks to the LAN client's port 7
  nsr nft -f - <<'EOF'
table inet s6dnat {
  chain pre {
    type nat hook prerouting priority dstnat; policy accept;
    iifname { "wana", "wanb" } meta nfproto ipv4 meta l4proto { tcp, udp } th dport 8007 dnat ip to 10.1.0.2:7
    iifname { "wana", "wanb" } meta nfproto ipv6 meta l4proto { tcp, udp } th dport 8007 dnat ip6 to [fd00:1::2]:7
  }
}
EOF
}

# Every check of a case. $1 label, $2 the overlay's receiving namespace for markers (w or t).
checks() {
  local l=$1
  counters_reset
  run "$l out-router" r $T4 $T6
  run "$l out-lan" c $T4 $T6
  observe "$l out" | grep -E 'prov|wgsrv|tspeer|router|leak'
  counters_reset
  # INV-5: connections that arrive on an uplink, to the router and to a DNATed LAN host.
  run "$l in-router" i 192.0.2.2 198.51.100.2 2001:db8:a::2 2001:db8:b::2
  run "$l in-dnat" i 192.0.2.2 198.51.100.2 2001:db8:a::2 2001:db8:b::2 --port 8007
  # Router traffic bound to an uplink address (B + 500 + id).
  run "$l bound-a4" r $T4 --src 192.0.2.2
  run "$l bound-b6" r $T6 --src 2001:db8:b::2
  # The LAN from the router.
  run "$l router-lan" r 10.1.0.2 fd00:1::2
  observe "$l in" | grep -E 'prov|wgsrv|tspeer|router|leak'
  # Probes over 4 s: on their uplinks, none in a tunnel.
  counters_reset; sleep 4
  echo "  [$l probes] provA: $(counters a | grep -o 'probes[46]=[0-9]*' | tr '\n' ' ')provB: $(counters b | grep -o 'probes[46]=[0-9]*' | tr '\n' ' ')router: $(counters r)"
  pw_status | grep -E 'status|active'
  echo "  [$l] events: $(pw_events)"
}

wg_overlay_conf() { # wg-quick file for OW: two lines differ from wg-quick's automatic mode
  sed -i 's/^Address = .*/&\nTable = 51820\nFwMark = 0xca6c\nListenPort = 51821/' "$WG/wg0.conf"
}

transport_uplink() { # which uplink carries the WireGuard transport now (counters over 3 s of keepalives)
  counters_reset; sleep 3
  local a b
  a=$(counters a | grep -o 'wg_transport=[0-9]*' | cut -d= -f2); b=$(counters b | grep -o 'wg_transport=[0-9]*' | cut -d= -f2)
  if [ "${a:-0}" -gt "${b:-0}" ]; then echo wana; else echo wanb; fi
}

case_ow() { # case_ow ORDER TRANSPORT_FAMILY
  echo; log "== OW-$1, transport IPv$2"
  topo_up
  ip -n "$P-r" route del default dev wanx; ip -n "$P-r" -6 route del default dev wanx
  nsr $PEER serve >/dev/null 2>&1 &
  dnat_add
  wg_setup "$2"; wg_overlay_conf
  pw_config 0xff000000
  if [ "$1" = wg-first ]; then wg_up; pw_start; else pw_start; wg_up; fi
  sleep 2
  echo "  wg-quick installed: rules $(nsr ip rule | grep -vc -e 'proto 249' -e local -e '^3276[67]'), table 51820: $(nsr ip route show table 51820 | tr '\n' ';'), nft tables: $(nsr nft list tables | grep -c wg-quick)"
  slot_add not fwmark 0xca6c/0x00ffffff lookup 51820
  sleep 2
  checks "OW-$1-$2"
  log "-- reload (PolyWAN's table replaced), reconciliation, wg-quick down/up"
  pw_config 0xff000000 '
[[policy]]
name = "unused"
family = "ipv4"
protocol = "tcp"
destination_port = 9999
uplink = "a"'
  nsr "$S6BIN/polywan" reload --socket "$PW/api.sock" 2>&1 | sed 's/^/  reload: /'
  sleep 12
  echo "  overlay rules after reload and a reconciliation: $(nsr ip -4 rule | grep -cE "^($BYPASS|$SLOT):") v4, $(nsr ip -6 rule | grep -cE "^($BYPASS|$SLOT):") v6"
  pw_rules 4 > "$RUN/rules4.before"; pw_rules 6 > "$RUN/rules6.before"
  wg_down
  echo "  after wg-quick down: PolyWAN rules missing v4 $(pw_rules 4 | comm -23 "$RUN/rules4.before" - | wc -l) v6 $(pw_rules 6 | comm -23 "$RUN/rules6.before" - | wc -l); events: $(pw_events)"
  run "OW-$1-$2 down out-lan" c $T4 $T6
  wg_up; sleep 2
  run "OW-$1-$2 up-again out-lan" c $T4 $T6
  local up; up=$(transport_uplink)
  log "-- the uplink carrying the transport ($up) goes down"
  ip -n "$P-r" link set "$up" down
  local i r=
  for i in $(seq 1 30); do nsr ping -c1 -W1 -q 10.200.0.1 >/dev/null 2>&1 && { r=$i; break; }; done
  echo "  tunnel after $up down: $([ -n "$r" ] && echo "answered at attempt $r" || echo "no answer in 30 attempts")"
  ip -n "$P-r" link set "$up" up
  pw_stop; wg_down
}

ts_bring_up() { # ts_bring_up ROUTER_FLAGS...
  ts_start t; ts_start r
  ts_up t --accept-routes=true || echo "  tspeer: tailscale up failed"
  ts_up r "$@" || echo "  router: tailscale up failed: $(tail -1 "$RUN/ts-r/up.log")"
  hs_approve s6r 0.0.0.0/0,::/0,10.1.0.0/24,fd00:1::/64 2>/dev/null
  RIP4=$(ts_ip r 4) RIP6=$(ts_ip r 6) TIP4=$(ts_ip t 4) TIP6=$(ts_ip t 6)
  sleep 3
}

ts_checks() { # tailnet, subnet routing and the router as exit node
  local l=$1
  counters_reset
  nsr ping -c 2 -W 2 -q "$TIP4" >/dev/null 2>&1
  run "$l tailnet-router" r "$TIP4" "$TIP6"
  run "$l tailnet-lan" c "$TIP4" "$TIP6"
  run "$l subnet" t 10.1.0.2 fd00:1::2
  observe "$l tailnet" | grep -E 'prov|tspeer|leak'
  ts t set --exit-node="$RIP4" >/dev/null 2>&1
  local i
  for i in $(seq 1 15); do nsp t $S6TOOL send $T4 --count 1 --timeout 1 | grep -q '"ok": 1' && break; done
  counters_reset
  run "$l exit-server" t $T4 $T6
  observe "$l exit-server" | grep -E 'prov|leak'
  ts t set --exit-node= >/dev/null 2>&1
}

case_ot() { # case_ot ORDER
  echo; log "== OT-$1"
  RIP4= RIP6= TIP4= TIP6=
  topo_up
  ip -n "$P-r" route del default dev wanx; ip -n "$P-r" -6 route del default dev wanx
  nsr $PEER serve >/dev/null 2>&1 &
  dnat_add
  hs_start
  pw_config 0xff000000
  if [ "$1" = ts-first ]; then ts_bring_up --advertise-exit-node --advertise-routes=10.1.0.0/24,fd00:1::/64; pw_start; else pw_start; ts_bring_up --advertise-exit-node --advertise-routes=10.1.0.0/24,fd00:1::/64; fi
  sleep 2
  slot_add not fwmark 0x80000/0x00ff0000 lookup 52
  sleep 2
  echo "  [OT-$1] tailscale ping: $(ts r ping -c 2 --timeout 2s "$TIP4" 2>&1 | tail -1)"
  ts_checks "OT-$1"
  checks "OT-$1"
  log "-- reload, reconciliation, tailscaled restart"
  pw_config 0xff000000 '
[[policy]]
name = "unused"
family = "ipv4"
protocol = "tcp"
destination_port = 9999
uplink = "a"'
  nsr "$S6BIN/polywan" reload --socket "$PW/api.sock" 2>&1 | sed 's/^/  reload: /'
  sleep 12
  echo "  overlay rules after reload and a reconciliation: $(nsr ip -4 rule | grep -cE "^($BYPASS|$SLOT):") v4, $(nsr ip -6 rule | grep -cE "^($BYPASS|$SLOT):") v6"
  pkill -f "statedir=$RUN/ts-r " ; sleep 2
  ts_start r; sleep 8
  echo "  [OT-$1] after tailscaled restart: $(ts r status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["BackendState"])'), ping $(ts r ping -c 2 --timeout 2s "$TIP4" 2>&1 | tail -1)"
  run "OT-$1 after-restart tailnet-router" r "$TIP4" "$TIP6"
  run "OT-$1 after-restart subnet" t 10.1.0.2 fd00:1::2
  pw_stop
}

case_ox() { # case_ox ORDER: the router uses tspeer as exit node
  echo; log "== OX-$1"
  RIP4= RIP6= TIP4= TIP6=
  topo_up
  ip -n "$P-r" route del default dev wanx; ip -n "$P-r" -6 route del default dev wanx
  nsr $PEER serve >/dev/null 2>&1 &
  dnat_add
  hs_start
  pw_config 0xff000000
  if [ "$1" = ts-first ]; then ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64; pw_start; else pw_start; ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64; fi
  slot_add not fwmark 0x80000/0x00ff0000 lookup 52
  ts t set --advertise-exit-node >/dev/null 2>&1; hs_approve s6t 0.0.0.0/0,::/0
  local i
  for i in $(seq 1 30); do ts r status --json | grep -q '"ExitNodeOption": true' && break; sleep 1; done
  ts r set --exit-node="$TIP4" 2>&1 | sed 's/^/  set exit node: /'
  # The exit node forwards only after it has learnt the selection (a few seconds).
  for i in $(seq 1 20); do nsr $S6TOOL send $T4 --count 1 --timeout 1 | grep -q '"ok": 1' && break; done
  echo "  [OX-$1] exit node usable after $i attempt(s); table 52 default: $(nsr ip -4 route show table 52 default | tr -s ' ')"
  checks "OX-$1"
  pw_stop
}

case_owk() { # case_owk ORDER TRANSPORT_FAMILY: OW plus a kill switch, an unreachable rule right after the slot
  echo; log "== OWK-$1, transport IPv$2"
  topo_up
  ip -n "$P-r" route del default dev wanx; ip -n "$P-r" -6 route del default dev wanx
  nsr $PEER serve >/dev/null 2>&1 &
  dnat_add
  wg_setup "$2"; wg_overlay_conf
  pw_config 0xff000000
  if [ "$1" = wg-first ]; then wg_up; pw_start; else pw_start; wg_up; fi
  sleep 2
  slot_add not fwmark 0xca6c/0x00ffffff lookup 51820
  local f
  for f in 4 6; do nsr ip -$f rule add pref $((SLOT + 1)) not fwmark 0xca6c/0x00ffffff unreachable; done
  sleep 2
  checks "OWK-$1-$2"
  wg_down
  log "-- wg-quick down: the overlay's table is empty"
  checks "OWK-$1-$2-down"
  wg_up; sleep 2
  run "OWK-$1-$2 up-again out-lan" c $T4 $T6
  pw_stop; wg_down
}

# CASES selects cases, e.g. CASES="ow:pw-first:4 ot:ts-first".
for c in ${CASES:-ow:pw-first:4 ow:wg-first:4 ow:pw-first:6 ow:wg-first:6 ot:pw-first ot:ts-first ox:pw-first ox:ts-first owk:pw-first:4}; do
  IFS=: read -r k o f <<< "$c"
  case_$k "$o" ${f:-}
done
