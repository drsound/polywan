#!/bin/bash
# t4: the router as a client of an exit node (Tailscale as a full tunnel), and
# the route lookups behind t2's results.
#   E0  Tailscale alone (control)
#   E2  fwmark_mask 0xff000000 (no mark collision), PolyWAN started first
#   ER  as E2, with recipe RT1 ("not fwmark 0x80000/0xff0000 lookup 52" at 999)
# PolyWAN starts first: with Tailscale first, the harness's switch of the OS
# default route to the leak sink broke Tailscale's established control
# connection, and the HTTP-only headscale cannot serve Tailscale's fallback
# dial to port 443 (an artefact of the topology, not a PolyWAN effect).
# For each: route lookups for a tailnet address, a LAN address and the inet
# server, with and without Tailscale's bypass mark; then the router uses
# tspeer as exit node and sends marker traffic from itself and the LAN.
set -u
. "$(dirname "$0")/s6lib.sh"
trap 'pw_stop; topo_down' EXIT
OUT=${OUT:-/root/spikes/s6a/out}

lookups() { # lookups LABEL
  local d
  for d in "$TIP4" 10.1.0.2 $T4 "$TIP6" fd00:1::2 $T6; do
    echo "  [$1] route get $d: $(nsr ip route get "$d" 2>&1 | head -1 | tr -s ' ')"
    echo "  [$1] route get $d mark 0x80000: $(nsr ip route get "$d" mark 0x80000 2>&1 | head -1 | tr -s ' ')"
  done
}

use_exit() { # use_exit LABEL: tspeer advertises an exit node, the router uses it
  local i
  ts t set --advertise-exit-node >/dev/null 2>&1
  hs_approve s6t 0.0.0.0/0,::/0
  for i in $(seq 1 30); do
    ts r status --json | grep -q '"ExitNodeOption": true' && break
    sleep 1
  done
  ts r set --exit-node="$TIP4" 2>&1 | sed 's/^/  set exit node: /'
  echo "  [$1] router uses exit node $TIP4 (offered after about $i s): $(ts r status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print([p.get("ExitNode") for p in d["Peer"].values()])')"
  sleep 2
  snapshot "$1"
  echo "  [$1] table 52: $(nsr ip -4 route show table 52 | grep -c .) v4 routes, default: $(nsr ip -4 route show table 52 default | tr -s ' ')"
  lookups "$1"
  counters_reset; traffic "$1"; sleep 3; observe "$1"
  pw_status 2>/dev/null | grep -E 'status|ipv4:' | head -3
}

for c in E0 E2 ER; do
  echo
  log "== $c"
  TIP4= TIP6=
  topo_up
  ip -n "$P-r" route del default dev wanx
  ip -n "$P-r" -6 route del default dev wanx
  hs_start
  if [ "$c" != E0 ]; then
    ip -n "$P-r" route add default via 203.0.113.1 dev wanx metric 10
    ip -n "$P-r" -6 route add default via 2001:db8:dead::1 dev wanx metric 10
    pw_config 0xff000000
    pw_start
    sleep 3
    if [ "$c" = ER ]; then
      for f in 4 6; do nsr ip -$f rule add pref 999 not fwmark 0x80000/0xff0000 lookup 52; done
    fi
  fi
  ts_start t; ts_start r
  ts_up t --accept-routes=true
  ts_up r --advertise-routes=10.1.0.0/24,fd00:1::/64 || echo "  router: tailscale up failed"
  hs_approve s6r 10.1.0.0/24,fd00:1::/64
  TIP4=$(ts_ip t 4) TIP6=$(ts_ip t 6)
  [ "$c" = E0 ] || grep -iE 'warn' "$PW/daemon.log" | sed 's/^/  ! /'
  sleep 2
  lookups "$c"
  nsr nft list ruleset > "$OUT/t4-$c-ruleset.txt"
  local_tables=$(nsr nft list tables | grep -v -e polywan -e s6obs | cut -d' ' -f2-)
  echo "  [$c] mark operations outside PolyWAN's table: $(echo "$local_tables" | while read -r t; do nsr nft list table $t; done | grep -E 'mark' | tr -s '\t ' ' ' | sort -u | tr '\n' ';')"
  use_exit "$c-useexit"
  pw_stop
done
