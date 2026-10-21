#!/bin/bash
# t2: Tailscale next to PolyWAN 2.0. The control plane is headscale in its own
# namespace (no DERP); the router is a tailnet node that advertises an exit
# node and the LAN as a subnet route; tspeer is a remote tailnet node.
# Cases (both orders where it matters, firewall mode nftables unless noted):
#   T0  Tailscale alone (control); T0-ipt with Tailscale's iptables mode
#   T1  default fwmark_mask 0x00ff0000, uplinks 1 and 2
#   T1c default mask, uplink b with id 8 (Tailscale's bypass mark 0x80000)
#   T2  fwmark_mask 0xff000000 (no mark collision); T2-ipt with iptables mode
#   T3  as T2, with tailscale0 declared as a downlink
#   RT1 as T2, plus "not fwmark 0x80000/0xff0000 lookup 52" before PolyWAN
# Each case measures: control plane and peer path, router-to-tailnet traffic,
# subnet routing (tspeer to the LAN client), tspeer using the router as exit
# node, the router using tspeer as exit node, and where the probes go.
set -u
. "$(dirname "$0")/s6lib.sh"
trap 'pw_stop; topo_down' EXIT

RIP4= RIP6= TIP4= TIP6=

ts_state() { # ts_state LABEL
  echo "  [$1] tailscale: router $(ts r status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["BackendState"])' 2>&1 | tail -1), peer $(ts t status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["BackendState"])' 2>&1 | tail -1)"
  [ -n "$TIP4" ] && echo "  [$1] tailscale ping router->peer: $(ts r ping -c 3 --timeout 2s "$TIP4" 2>&1 | tail -1)"
}

# ts_join ROUTER_FLAGS...: tspeer first, then the router; approve the router's routes.
ts_join() {
  ts_up t --accept-routes=true || echo "  tspeer: tailscale up failed: $(tail -1 "$RUN/ts-t/up.log")"
  if ts_up r --advertise-exit-node --advertise-routes=10.1.0.0/24,fd00:1::/64 "$@"; then
    echo "  router: tailscale up ok"
  else
    echo "  router: tailscale up failed: $(tail -2 "$RUN/ts-r/up.log" | tr '\n' ' ')"
  fi
  hs_approve s6r 0.0.0.0/0,::/0,10.1.0.0/24,fd00:1::/64 2>/dev/null || echo "  headscale: router not registered"
  RIP4=$(ts_ip r 4) RIP6=$(ts_ip r 6) TIP4=$(ts_ip t 4) TIP6=$(ts_ip t 6)
  echo "  tailnet addresses: router $RIP4 $RIP6, peer $TIP4 $TIP6"
  sleep 3
}

measure() { # measure LABEL
  local l=$1
  ts_state "$l"
  snapshot "$l"
  [ -f "$PW/pid" ] && { pw_status | grep -E 'status|active'; echo "  [$l] events: $(pw_events)"; pw_warnings 6; }
  counters_reset
  if [ -n "$TIP4" ]; then
    # Warm the peer path first: the first packets of a tailnet flow may wait for WireGuard's handshake.
    nsr ping -c 2 -W 2 -q "$TIP4" >/dev/null 2>&1; nsr ping -6 -c 2 -W 2 -q "$TIP6" >/dev/null 2>&1
    echo "  [$l] router -> peer (tailnet): $(nsr $S6TOOL send "$TIP4" "$TIP6" --count 2 --timeout 3 --tag "$l-tn")"
    echo "  [$l] tspeer -> LAN client (subnet route): $(nsp t $S6TOOL send 10.1.0.2 fd00:1::2 --count 2 --timeout 3 --tag "$l-sr")"
  fi
  if [ -n "$RIP4" ]; then
    ts t set --exit-node="$RIP4" 2>&1 | sed 's/^/  set exit node: /'
    sleep 2
    echo "  [$l] tspeer via router exit node -> inet: $(nsp t $S6TOOL send $T4 $T6 --count 2 --timeout 3 --tag "$l-ex")"
    ts t set --exit-node= 2>&1 | sed 's/^/  unset exit node: /'
  fi
  observe "$l"
  # The router as a client of an exit node (tspeer): Tailscale as a full tunnel.
  if [ -n "$TIP4" ]; then
    counters_reset
    ts t set --advertise-exit-node >/dev/null 2>&1
    hs_approve s6t 0.0.0.0/0,::/0 2>/dev/null
    sleep 2
    ts r set --advertise-exit-node=false --exit-node="$TIP4" 2>&1 | sed 's/^/  router set exit node: /'
    sleep 2
    snapshot "$l-useexit"
    traffic "$l-useexit"
    observe "$l-useexit"
    ts r set --exit-node= >/dev/null 2>&1
  fi
}

case_t() { # case_t NAME ORDER(ts-first|pw-first) MASK [MODE]
  local name=$1 order=$2 mask=$3 mode=${4:-nftables}
  echo
  log "== $name: $order, fwmark_mask $mask, Tailscale firewall mode $mode${PW_EXTRA_DOWNLINK:+, tailscale0 as downlink}${PW_ID_B:+, uplink b id $PW_ID_B}"
  RIP4= RIP6= TIP4= TIP6=
  topo_up
  hs_start
  ts_start t nftables
  ts_start r "$mode"
  pw_config "$mask"
  if [ "$order" = ts-first ]; then
    # Before PolyWAN, the router reaches headscale through its OS default
    # route; the leak sink's default route is put back before PolyWAN starts.
    ip -n "$P-r" route del default dev wanx
    ip -n "$P-r" -6 route del default dev wanx
    ts_join
    ip -n "$P-r" route add default via 203.0.113.1 dev wanx metric 10
    ip -n "$P-r" -6 route add default via 2001:db8:dead::1 dev wanx metric 10
    pw_start
    sleep 4
  else
    pw_start
    sleep 3
    ts_join
  fi
  [ -z "${RECIPE:-}" ] || { $RECIPE; sleep 1; }
  measure "$name"
  pw_stop
}

# Control: Tailscale alone, the router's default route through an uplink.
# (Forwarded LAN traffic through an exit node used by the router does not
# work in this control either: only the router's own traffic is compared.)
for mode in nftables iptables; do
  echo
  log "== T0${mode:+ ($mode)}: Tailscale alone"
  RIP4= RIP6= TIP4= TIP6=
  topo_up
  ip -n "$P-r" route del default dev wanx
  ip -n "$P-r" -6 route del default dev wanx
  hs_start
  ts_start t nftables
  ts_start r "$mode"
  ts_join
  measure "T0-$mode"
done

case_t T1-ts-first ts-first 0x00ff0000
case_t T1-pw-first pw-first 0x00ff0000
PW_ID_B=8 case_t T1c-pw-first pw-first 0x00ff0000
case_t T2-ts-first ts-first 0xff000000
case_t T2-pw-first pw-first 0xff000000
case_t T2-ts-first-ipt ts-first 0xff000000 iptables
PW_EXTRA_DOWNLINK='
[[downlink]]
interface = "tailscale0"
' case_t T3-ts-first ts-first 0xff000000
PW_EXTRA_DOWNLINK='
[[downlink]]
interface = "tailscale0"
' case_t T3-pw-first pw-first 0xff000000

recipe_t1() { # a rule for Tailscale's table before PolyWAN's range, for traffic without the bypass mark
  local f
  for f in 4 6; do nsr ip -$f rule add pref 999 not fwmark 0x80000/0xff0000 lookup 52; done
  echo "  recipe RT1: $(nsr ip -4 rule | grep '^999:' | tr -s '\t ' ' ')"
}
RECIPE=recipe_t1 case_t RT1-ts-first ts-first 0xff000000
