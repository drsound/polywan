#!/bin/bash
# t6 (S6a round 3): the round-2 cases again with assertions (baseline), then
# S-1, the precedence between policies and an overlay, in three layouts
# emulated on PolyWAN 2.0.0 (r3lib.sh, ov_add):
#   P   overlay default at B + 580, after policies and source rules
#   F1  overlay default at B + 280, before policies and source rules
#   F2  P, plus B + 280 for policy-marked traffic only
# Policies (forwarded, from the LAN): UDP to ports 30000-31999 -> uplink b,
# fallback balance; TCP to ports 32000-33999 -> uplink b, fallback block;
# both families. Overlays: OW (wg-quick full tunnel) or OX (the router uses
# tspeer as Tailscale exit node). States: overlay up or down, uplink b
# healthy or failed upstream (its provider stops forwarding).
#
# CASES, e.g. "base-ow:pw-first:4 s1:P:ow"; default: everything.
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t6-$(uname -r)}
trap 'pw_stop; topo_down; r3_summary' EXIT
export PW_ROUTING_EXTRA='reconcile_interval = "10s"'
RIP4= RIP6= TIP4= TIP6=
r3_header

# ---------------------------------------------------------------- baseline
case_base_ow() { # ORDER TRANSPORT_FAMILY
  CASE=base-ow-$1-$2; echo; log "== $CASE"
  base_up
  wg_setup "$2"; wg_overlay_conf
  pw_config $MASK
  if [ "$1" = wg-first ]; then wg_up; pw_start; else pw_start; wg_up; fi
  ov_add P 51820 $WG_SEL
  sleep 2; snap start
  expect "$CASE out-router" r "ok via=w" $T4 $T6
  expect "$CASE out-lan" c "ok via=w" $T4 $T6
  regress "$CASE"
  pw_reload_unused_policy; sleep 12
  assert_eq "$CASE overlay rules after reload and a reconciliation" "$(ov_count)" "2 2"
  pw_rules 4 > "$RUN/rules4.before"; pw_rules 6 > "$RUN/rules6.before"
  wg_down
  assert_eq "$CASE PolyWAN rules missing after wg-quick down" \
    "$(pw_rules 4 | comm -23 "$RUN/rules4.before" - | wc -l | tr -d ' ') $(pw_rules 6 | comm -23 "$RUN/rules6.before" - | wc -l | tr -d ' ')" "0 0"
  expect "$CASE down out-lan" c "ok via=uplink" $T4 $T6
  wg_up; sleep 2
  expect "$CASE up-again out-lan" c "ok via=w" $T4 $T6
  snap end
  pw_stop; wg_down
}

case_base_ot() { # ORDER: Tailscale on the router advertising an exit node and the LAN
  CASE=base-ot-$1; echo; log "== $CASE"
  RIP4= RIP6= TIP4= TIP6=
  base_up; hs_start
  pw_config $MASK
  if [ "$1" = ts-first ]; then ts_bring_up --advertise-exit-node --advertise-routes=10.1.0.0/24,fd00:1::/64; pw_start
  else pw_start; ts_bring_up --advertise-exit-node --advertise-routes=10.1.0.0/24,fd00:1::/64; fi
  sleep 2
  ov_add P 52 $TS_SEL
  sleep 2; snap start
  # Round 2 (E2): the first router flows to the tailnet fail for a few seconds; observed here, then
  # asserted after a warm-up. case_ctl_ts runs the same sequence without PolyWAN.
  expect "$CASE tailnet-router before warm-up" r obs "$TIP4" "$TIP6"
  ts_warm
  expect "$CASE tailnet-router" r "ok via=t" "$TIP4" "$TIP6"
  expect "$CASE tailnet-lan" c "ok via=t" "$TIP4" "$TIP6"
  expect "$CASE subnet" t "ok via=-" 10.1.0.2 fd00:1::2
  ts t set --exit-node="$RIP4" >/dev/null 2>&1
  local i
  for i in $(seq 1 15); do nsp t $S6TOOL send $T4 --count 1 --timeout 1 | grep -q '"ok": 1' && break; done
  expect "$CASE exit-server" t "ok via=uplink" $T4 $T6
  ts t set --exit-node= >/dev/null 2>&1
  expect "$CASE out-router" r "ok via=uplink" $T4 $T6
  expect "$CASE out-lan" c "ok via=uplink" $T4 $T6
  regress "$CASE"
  pw_reload_unused_policy; sleep 12
  assert_eq "$CASE overlay rules after reload and a reconciliation" "$(ov_count)" "2 2"
  pkill -f "statedir=$RUN/ts-r " ; sleep 2
  ts_start r; sleep 8
  note "$CASE tailscaled restarted" "$(ts r status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["BackendState"])')"
  expect "$CASE after-restart tailnet-router before warm-up" r obs "$TIP4" "$TIP6"
  ts_warm
  expect "$CASE after-restart tailnet-router" r "ok via=t" "$TIP4" "$TIP6"
  expect "$CASE after-restart subnet" t "ok via=-" 10.1.0.2 fd00:1::2
  snap end
  pw_stop
}

case_ctl_ts() { # control for E2: Tailscale alone (no PolyWAN), the same first flows
  CASE=ctl-ts; echo; log "== $CASE"
  RIP4= RIP6= TIP4= TIP6=
  base_up; hs_start
  ts_bring_up --advertise-exit-node --advertise-routes=10.1.0.0/24,fd00:1::/64
  sleep 4
  snap start
  expect "$CASE tailnet-router before warm-up" r obs "$TIP4" "$TIP6"
  ts_warm
  expect "$CASE tailnet-router" r "ok via=t" "$TIP4" "$TIP6"
  pkill -f "statedir=$RUN/ts-r " ; sleep 2
  ts_start r; sleep 8
  expect "$CASE after-restart tailnet-router before warm-up" r obs "$TIP4" "$TIP6"
  ts_warm
  expect "$CASE after-restart tailnet-router" r "ok via=t" "$TIP4" "$TIP6"
}

case_base_ox() { # ORDER: the router uses tspeer as exit node
  CASE=base-ox-$1; echo; log "== $CASE"
  RIP4= RIP6= TIP4= TIP6=
  base_up; hs_start
  pw_config $MASK
  if [ "$1" = ts-first ]; then ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64; pw_start
  else pw_start; ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64; fi
  ov_add P 52 $TS_SEL
  ox_enable
  snap start
  expect "$CASE out-router" r "ok via=t" $T4 $T6
  expect "$CASE out-lan" c "ok via=t" $T4 $T6
  regress "$CASE"
  snap end
  pw_stop
}

# --------------------------------------------------------------------- S-1
# POLICIES is in r3lib.sh (shared with t8).

LAYOUT=P
pick() { # pick P_EXPECTATION F1_EXPECTATION F2_EXPECTATION
  case $LAYOUT in P) echo "$1" ;; F1) echo "$2" ;; F2) echo "$3" ;; esac
}

# s1_flows LABEL UNPOLICED UDP_BALANCE TCP_BLOCK ROUTER BOUND_B: one state, five flow sets.
s1_flows() {
  expect "$1 unpoliced" c "$2" $T4 $T6
  expect "$1 policy-udp-balance" c "$3" $T4 $T6 --pool pb --proto udp
  expect "$1 policy-tcp-block" c "$4" $T4 $T6 --pool pk --proto tcp
  expect "$1 router" r "$5" $T4 $T6
  expect "$1 router-bound-b" r "$6" $T4 --src 198.51.100.2
  expect "$1 router-bound-b6" r "$6" $T6 --src 2001:db8:b::2
}

case_s1() { # LAYOUT OVERLAY (ow or ox)
  LAYOUT=$1
  CASE=s1-$1-$2; echo; log "== $CASE"
  RIP4= RIP6= TIP4= TIP6=
  local v table sel
  base_up
  pw_config $MASK "$POLICIES"
  if [ "$2" = ow ]; then
    v=w table=51820 sel=$WG_SEL
    wg_setup 4; wg_overlay_conf
    pw_start; wg_up
  else
    v=t table=52 sel=$TS_SEL
    hs_start; pw_start
    ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64
  fi
  ov_add "$LAYOUT" $table $sel
  [ "$2" = ox ] && ox_enable
  sleep 2; snap up-healthy

  log "-- overlay up, b healthy"
  s1_flows "$CASE up-healthy" "ok via=$v" "$(pick "ok via=b" "ok via=$v" "ok via=$v")" "$(pick "ok via=b" "ok via=$v" "ok via=$v")" \
    "ok via=$v" "$(pick "ok via=b" "fail via=-" "ok via=b")"
  regress "$CASE up-healthy" "$(pick "ok via=a" "fail via=-" "ok via=a")" "$(pick "ok via=b" "fail via=-" "ok via=b")"

  log "-- overlay up, b failed upstream"
  uplink_fail b; wait_active a
  s1_flows "$CASE up-bdown" "ok via=$v" "ok via=$v" "$(pick "fail via=-" "ok via=$v" "ok via=$v")" "ok via=$v" obs
  snap up-bdown
  uplink_heal b; wait_active "a, b"

  log "-- overlay down, b healthy"
  if [ "$2" = ow ]; then wg_down; else ts r set --exit-node= >/dev/null 2>&1; sleep 2; fi
  s1_flows "$CASE down-healthy" "ok via=uplink" "ok via=b" "ok via=b" "ok via=uplink" "ok via=b"

  log "-- overlay down, b failed upstream"
  uplink_fail b; wait_active a
  s1_flows "$CASE down-bdown" "ok via=a" "ok via=a" "fail via=-" "ok via=a" obs
  snap down-bdown
  uplink_heal b
  pw_stop
}

for c in ${CASES:-base-ow:pw-first:4 base-ow:wg-first:4 base-ow:pw-first:6 base-ow:wg-first:6 ctl-ts base-ot:pw-first base-ot:ts-first base-ox:pw-first base-ox:ts-first s1:P:ow s1:F1:ow s1:F2:ow s1:P:ox s1:F1:ox s1:F2:ox}; do
  IFS=: read -r k x y <<< "$c"
  "case_${k//-/_}" "$x" ${y:-}
done
