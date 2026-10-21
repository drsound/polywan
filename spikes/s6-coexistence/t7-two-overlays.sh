#!/bin/bash
# t7 (S6a round 3, S-2): two overlays on one router, a wg-quick full tunnel
# (Table = 51820, FwMark = 0xca6c, declared first) and Tailscale (tailnet,
# the LAN advertised as a subnet route), emulated on PolyWAN 2.0.0.
#   naive  each overlay's rules exclude only its own transport (round 2's
#          layout, stacked: B + 101/102 bypass, B + 580/581 default); the
#          control, expected to send one transport into the other tunnel
#   goto   per stage, every declared transport escapes the overlay lookups
#          to a nop landing PolyWAN would own:
#            B + 101/102 fwmark <transport> goto B + 120
#            B + 110/111 not fwmark <own> lookup <table> suppress_prefixlength 0
#            B + 120     nop
#            B + 570/571 fwmark <transport> goto B + 595
#            B + 580/581 not fwmark <own> lookup <table>
#            B + 595     nop
# Transports are located by their counters: on the providers (plaintext
# outer packets, expected), after wgsrv's wg0 (Tailscale inside WireGuard)
# and after tspeer's tailscale0 (WireGuard inside Tailscale, only possible
# while the router uses tspeer as exit node). The naive layout is observed;
# the goto layout is asserted.
#
# DECL (third field of a case) is the declaration order: wg (WireGuard's
# lookups first, default) or ts (Tailscale's first). Faults in the goto
# layout: the default stage's landing, Tailscale's escape, the bypass stage's
# landing, the default landing with both defaults active, a missing lookup
# rule. case_mtu keeps the diagnostics of wg-quick's MTU failure.
#
# CASES, e.g. "goto:pw-first naive:overlays-first goto:pw-first:ts mtu"; default: all of them.
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t7-$(uname -r)}
trap 'pw_stop; topo_down; r3_summary' EXIT
export PW_ROUTING_EXTRA='reconcile_interval = "10s"'
RIP4= RIP6= TIP4= TIP6=
LAYOUT=goto
r3_header

DECL=wg
two_add() { # the two overlays' rules in $LAYOUT and $DECL order, both families
  local f s1 t1 s2 t2
  if [ $DECL = ts ]; then s1=$TS_SEL t1=52 s2=$WG_SEL t2=51820; else s1=$WG_SEL t1=51820 s2=$TS_SEL t2=52; fi
  for f in 4 6; do
    if [ $LAYOUT = naive ]; then
      nsr ip -$f rule add pref $((B + 101)) not fwmark $s1 lookup $t1 suppress_prefixlength 0
      nsr ip -$f rule add pref $((B + 102)) not fwmark $s2 lookup $t2 suppress_prefixlength 0
      nsr ip -$f rule add pref $((B + 580)) not fwmark $s1 lookup $t1
      nsr ip -$f rule add pref $((B + 581)) not fwmark $s2 lookup $t2
    else
      nsr ip -$f rule add pref $((B + 120)) nop
      nsr ip -$f rule add pref $((B + 595)) nop
      nsr ip -$f rule add pref $((B + 101)) fwmark $WG_SEL goto $((B + 120))
      nsr ip -$f rule add pref $((B + 102)) fwmark $TS_SEL goto $((B + 120))
      nsr ip -$f rule add pref $((B + 110)) not fwmark $s1 lookup $t1 suppress_prefixlength 0
      nsr ip -$f rule add pref $((B + 111)) not fwmark $s2 lookup $t2 suppress_prefixlength 0
      nsr ip -$f rule add pref $((B + 570)) fwmark $WG_SEL goto $((B + 595))
      nsr ip -$f rule add pref $((B + 571)) fwmark $TS_SEL goto $((B + 595))
      nsr ip -$f rule add pref $((B + 580)) not fwmark $s1 lookup $t1
      nsr ip -$f rule add pref $((B + 581)) not fwmark $s2 lookup $t2
    fi
  done
  echo "  overlay rules ($LAYOUT): $(two_rules 4 | tr '\n' ';')"
}
two_rules() { nsr ip -$1 rule | awk -F: -v lo=$((B + 101)) -v hi=$((B + 599)) '$1 >= lo && $1 <= hi && $1 != '$((B + 264))' && !/proto 249/' | tr -s '\t ' ' '; }

# transports LABEL: where each transport's packets were counted over 5 s of keepalives and tailnet pings.
transports() {
  counters_reset
  nsr ping -c 5 -i 1 -W 1 -q "$TIP4" >/dev/null 2>&1
  local wa wb wt sa sb sw
  wa=$(counter_of a wg_transport) wb=$(counter_of b wg_transport) wt=$(counter_of t wg_transport)
  sa=$(counter_of a ts_transport) sb=$(counter_of b ts_transport) sw=$(counter_of w ts_transport)
  TR_WG="uplinks $([ $((${wa:-0} + ${wb:-0})) -gt 0 ] && echo yes || echo no), in-tailscale ${wt:-0}"
  TR_TS="uplinks $([ $((${sa:-0} + ${sb:-0})) -gt 0 ] && echo yes || echo no), in-wireguard ${sw:-0}"
  echo "  [$1] WireGuard transport: a ${wa:-0} b ${wb:-0} inside tailscale0 ${wt:-0}; Tailscale transport: a ${sa:-0} b ${sb:-0} inside wg0 ${sw:-0}"
}
transports_check() { # transports_check LABEL: goto asserts, naive observes
  transports "$1"
  if [ $LAYOUT = goto ]; then
    assert_eq "$1 WireGuard transport" "$TR_WG" "uplinks yes, in-tailscale 0"
    assert_eq "$1 Tailscale transport" "$TR_TS" "uplinks yes, in-wireguard 0"
  else
    note "$1 WireGuard transport" "$TR_WG"
    note "$1 Tailscale transport" "$TR_TS"
  fi
}
two_flows() { # two_flows LABEL INTERNET_VIA: Internet, tailnet and subnet flows
  expect "$1 out-router" r "ok via=$2" $T4 $T6
  expect "$1 out-lan" c "ok via=$2" $T4 $T6
  expect "$1 tailnet-router" r "ok via=t" "$TIP4" "$TIP6"
  expect "$1 tailnet-lan" c "ok via=t" "$TIP4" "$TIP6"
  expect "$1 subnet" t "ok via=-" 10.1.0.2 fd00:1::2
}

case_two() { # LAYOUT ORDER (pw-first or overlays-first) [DECL]
  LAYOUT=$1 DECL=${3:-wg}
  local first=w; [ $DECL = ts ] && first=t
  CASE=two-$1-$2-$DECL-first; echo; log "== $CASE"
  RIP4= RIP6= TIP4= TIP6=
  base_up; hs_start
  wg_setup 4; wg_overlay_conf
  # wg-quick derives the MTU from an unmarked route lookup of the endpoint; with Tailscale's exit node in
  # use that lookup ends in tailscale0 (MTU 1280), wg0 gets 1200, IPv6 is disabled on it and "up" aborts.
  sed -i 's/^Address = .*/&\nMTU = 1420/' "$WG/wg0.conf"
  pw_config $MASK
  if [ "$2" = overlays-first ]; then
    wg_up; ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64; pw_start
  else
    pw_start; wg_up; ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64
  fi
  two_add
  sleep 2; ts_warm; snap start

  log "-- both overlays, no exit node"
  [ $LAYOUT = goto ] && two_flows "$CASE" w || {
    expect "$CASE out-lan" c obs $T4 $T6; expect "$CASE tailnet-lan" c obs "$TIP4" "$TIP6"; }
  transports_check "$CASE"
  [ $LAYOUT = goto ] && regress "$CASE"

  log "-- two defaults: the router also uses tspeer as exit node ($DECL declared first)"
  ox_enable
  if [ $LAYOUT = goto ]; then
    expect "$CASE two-defaults out-lan" c "ok via=$first" $T4 $T6
    expect "$CASE two-defaults tailnet-lan" c "ok via=t" "$TIP4" "$TIP6"
  else
    expect "$CASE two-defaults out-lan" c obs $T4 $T6
  fi
  transports_check "$CASE two-defaults"
  snap two-defaults
  wg_down_checked; sleep 2
  [ $LAYOUT = goto ] && expect "$CASE wg down: exit node takes over" c "ok via=t" $T4 $T6 || expect "$CASE wg down" c obs $T4 $T6
  wg_up_checked; sleep 1
  [ $LAYOUT = goto ] && expect "$CASE wg up again" c "ok via=$first" $T4 $T6 || expect "$CASE wg up again" c obs $T4 $T6
  if [ $LAYOUT = goto ]; then
    log "-- fault with both defaults active: the default stage's landing deleted"
    local f
    for f in 4 6; do nsr ip -$f rule del pref $((B + 595)); done
    expect "$CASE two-defaults landing deleted out-lan" c "any via=w|t|-" $T4 $T6
    transports "$CASE two-defaults landing deleted"
    note "$CASE two-defaults landing deleted" "WireGuard: $TR_WG; Tailscale: $TR_TS"
    for f in 4 6; do nsr ip -$f rule add pref $((B + 595)) nop; done
    sleep 3
    transports_check "$CASE two-defaults landing restored"
  fi
  ts r set --exit-node= >/dev/null 2>&1; sleep 2

  if [ $LAYOUT = goto ]; then
    log "-- lifecycle: PolyWAN reload, tailscaled restart"
    pw_reload_unused_policy; sleep 12
    assert_eq "$CASE overlay rules after reload and a reconciliation" "$(two_rules 4 | wc -l | tr -d ' ') $(two_rules 6 | wc -l | tr -d ' ')" "10 10"
    pkill -f "statedir=$RUN/ts-r " ; sleep 2
    ts_start r; sleep 8; ts_warm
    two_flows "$CASE after-restart" w
    transports_check "$CASE after-restart"

    log "-- faults: the default stage's landing deleted, then one escape"
    local f
    for f in 4 6; do nsr ip -$f rule del pref $((B + 595)); done
    note "$CASE landing deleted, rule state" "$(nsr ip -4 rule | grep -E "^($((B + 570))|$((B + 571))|$((B + 595))):" | tr -s '\t ' ' ' | tr '\n' ';')"
    expect "$CASE landing deleted out-lan" c "any via=w|t|-" $T4 $T6
    transports "$CASE landing deleted"
    note "$CASE landing deleted" "WireGuard: $TR_WG; Tailscale: $TR_TS"
    expect "$CASE landing deleted tailnet-lan" c obs "$TIP4" "$TIP6"
    for f in 4 6; do nsr ip -$f rule add pref $((B + 595)) nop; done
    sleep 3
    expect "$CASE landing restored out-lan" c "ok via=w" $T4 $T6
    transports_check "$CASE landing restored"
    for f in 4 6; do nsr ip -$f rule del pref $((B + 571)); done
    expect "$CASE Tailscale escape deleted out-lan" c "any via=w|t|-" $T4 $T6
    transports "$CASE Tailscale escape deleted"
    note "$CASE Tailscale escape deleted" "WireGuard: $TR_WG; Tailscale: $TR_TS"
    expect "$CASE Tailscale escape deleted tailnet-lan" c obs "$TIP4" "$TIP6"
    for f in 4 6; do nsr ip -$f rule add pref $((B + 571)) fwmark $TS_SEL goto $((B + 595)); done
    sleep 3
    transports_check "$CASE escape restored"
    log "-- faults: the bypass stage's landing deleted"
    for f in 4 6; do nsr ip -$f rule del pref $((B + 120)); done
    expect "$CASE bypass landing deleted tailnet-lan" c obs "$TIP4" "$TIP6"
    expect "$CASE bypass landing deleted out-lan" c "any via=w|t|-" $T4 $T6
    transports "$CASE bypass landing deleted"
    note "$CASE bypass landing deleted" "WireGuard: $TR_WG; Tailscale: $TR_TS"
    for f in 4 6; do nsr ip -$f rule add pref $((B + 120)) nop; done
    sleep 3
    transports_check "$CASE bypass landing restored"
    log "-- faults: the first overlay's default lookup deleted (observed: what is left decides)"
    local pfirst
    pfirst=$(nsr ip -4 rule | awk -F: -v p=$((B + 580)) '$1 == p' | tr -s '\t ' ' ')
    for f in 4 6; do nsr ip -$f rule del pref $((B + 580)); done
    expect "$CASE first default lookup deleted out-lan" c obs $T4 $T6
    note "$CASE deleted rule" "$pfirst"
  fi
  snap end
  pw_stop; wg_down
}

case_mtu() { # wg-quick up while Tailscale's exit node is in use, without and with MTU in the wg-quick file
  LAYOUT=goto DECL=wg
  CASE=mtu-exit-node; echo; log "== $CASE"
  RIP4= RIP6= TIP4= TIP6=
  base_up; hs_start
  wg_setup 4; wg_overlay_conf
  pw_config $MASK
  pw_start
  ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64
  two_add
  sleep 2; ts_warm
  ox_enable
  note "$CASE unmarked route to the WireGuard endpoint" "$(nsr ip route get 198.18.4.2 | head -1 | tr -s ' ')"
  note "$CASE tailscale0 MTU" "$(nsr ip link show tailscale0 | grep -o 'mtu [0-9]*')"
  log "-- wg-quick up, no MTU in the file (every line shown)"
  nsr wg-quick up "$WG/wg0.conf" 2>&1 | sed 's/^/  wg-quick up: /'
  note "$CASE wg0 after up without MTU" "$(nsr ip link show wg0 2>&1 | head -1)"
  snap without-mtu
  log "-- wg-quick up with MTU = 1420"
  sed -i 's/^Address = .*/&\nMTU = 1420/' "$WG/wg0.conf"
  wg_up_checked
  expect "$CASE with MTU: two defaults, out-lan" c "ok via=w" $T4 $T6
  snap with-mtu
  pw_stop; wg_down
}

for c in ${CASES:-naive:pw-first goto:pw-first goto:overlays-first naive:overlays-first goto:pw-first:ts mtu}; do
  IFS=: read -r k o d <<< "$c"
  if [ "$k" = mtu ]; then case_mtu; else case_two "$k" "$o" ${d:-}; fi
done
