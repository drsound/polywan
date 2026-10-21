#!/bin/bash
# t13 (S6c, round 4): two overlays with the kill-switch filter and the
# overlay as a path, emulated on PolyWAN 2.0.0: wg-quick full tunnel
# (Table = 51820, FwMark = 0xca6c, MTU = 1420, declared first, id 3) and
# Tailscale (id 4; the router is a subnet router for the LAN and accepts
# tspeer's subnet 10.77.1.0/24), in round 3's goto layout (t7), the filter
# with both transport selectors.
#
#   two      transports on the uplinks; the first declared default carries
#            the LAN; WireGuard withdrawn while Tailscale's exit-node default
#            is alive: its inner flows rejected, never handed to Tailscale,
#            new flows through Tailscale, the inner flows back in wg0 after
#            "up"; both defaults withdrawn: nothing on the uplinks; a foreign
#            low bit on Tailscale's transport
#   faults   R5's faults (default landing, Tailscale's default escape) with
#            path assignment: the nested Tailscale transport is not assigned
#            WireGuard's id and returns to the uplinks after repair
#            (PATH_EXCL=0, the control: observed)
#   split    tspeer withdraws its subnet: new flows through the remaining
#            default, inner flows keep id 4 and are rejected
#
# CASES, e.g. "two faults"; default: two faults faults-noexcl split.
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
. "$(dirname "$0")/r4lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t13-$(uname -r)}
trap 'pw_stop; topo_down; r3_summary' EXIT
export PW_ROUTING_EXTRA='reconcile_interval = "10s"'
r4_header
RIP4= RIP6= TIP4= TIP6=
SPIDS=

# Round 3's goto layout (t7), WireGuard declared first.
two_add() {
  local f
  for f in 4 6; do
    nsr ip -$f rule add pref $((B + 120)) nop
    nsr ip -$f rule add pref $((B + 595)) nop
    nsr ip -$f rule add pref $((B + 101)) fwmark $WG_SEL goto $((B + 120))
    nsr ip -$f rule add pref $((B + 102)) fwmark $TS_SEL goto $((B + 120))
    nsr ip -$f rule add pref $((B + 110)) not fwmark $WG_SEL lookup 51820 suppress_prefixlength 0
    nsr ip -$f rule add pref $((B + 111)) not fwmark $TS_SEL lookup 52 suppress_prefixlength 0
    nsr ip -$f rule add pref $((B + 570)) fwmark $WG_SEL goto $((B + 595))
    nsr ip -$f rule add pref $((B + 571)) fwmark $TS_SEL goto $((B + 595))
    nsr ip -$f rule add pref $((B + 580)) not fwmark $WG_SEL lookup 51820
    nsr ip -$f rule add pref $((B + 581)) not fwmark $TS_SEL lookup 52
  done
}
transports() { # transports LABEL: where each transport was counted over 5 s
  counters_reset
  nsr ping -c 5 -i 1 -W 1 -q "$TIP4" >/dev/null 2>&1
  local wa wb wt sa sb sw
  wa=$(counter_of a wg_transport) wb=$(counter_of b wg_transport) wt=$(counter_of t wg_transport)
  sa=$(counter_of a ts_transport) sb=$(counter_of b ts_transport) sw=$(counter_of w ts_transport)
  TR_WG="uplinks $([ $((${wa:-0} + ${wb:-0})) -gt 0 ] && echo yes || echo no), in-tailscale ${wt:-0}"
  TR_TS="uplinks $([ $((${sa:-0} + ${sb:-0})) -gt 0 ] && echo yes || echo no), in-wireguard ${sw:-0}"
  echo "  [$1] WireGuard transport: a ${wa:-0} b ${wb:-0} inside tailscale0 ${wt:-0}; Tailscale transport: a ${sa:-0} b ${sb:-0} inside wg0 ${sw:-0}"
}
transports_check() {
  transports "$1"
  assert_eq "$1 WireGuard transport" "$TR_WG" "uplinks yes, in-tailscale 0"
  assert_eq "$1 Tailscale transport" "$TR_TS" "uplinks yes, in-wireguard 0"
}
streams() { # streams BASE SECONDS DST4 DST6: TCP and UDP long flows from the LAN and the router to the two destinations
  local p=$1 s=$2 n d pr; shift 2
  for n in c r; do for d in "$@"; do for pr in tcp udp; do
    nsp $n $S6TOOL stream "$d" --proto $pr --port $p --seconds "$s" --tag "s$p" > "$RUN/stream-$p.json" 2>&1 &
    SPIDS="$SPIDS $!"; p=$((p + 1))
  done; done; done
}
streams_report() { local p; for p in $(seq "$1" $(($1 + ${2:-8} - 1))); do echo "    $p: $(cat "$RUN/stream-$p.json" 2>/dev/null)"; done; }
streams_wait() { wait $SPIDS 2>/dev/null; SPIDS=; }
all_seen() { # all_seen POINT BASE COUNT: y/n per long-flow port seen at POINT
  local p
  for p in $(seq "$2" $(($2 + $3 - 1))); do ports_seen "$1" | grep -q ":$p\b" && echo -n y || echo -n n; done
}

setup() {
  RIP4= RIP6= TIP4= TIP6=
  base_up; hs_start; obs4_up
  # tspeer's own subnet 10.77.1.0/24 (served by its peer.py on all addresses).
  ip -n "$P-t" link add sub type dummy; ip -n "$P-t" link set sub up
  ip -n "$P-t" addr add 10.77.1.1/24 dev sub
  wg_setup 4; wg_overlay_conf
  sed -i 's/^Address = .*/&\nMTU = 1420/' "$WG/wg0.conf"
  pw_config $MASK
  pw_start; wg_up
  ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64 --accept-routes=true
  ts t set --advertise-routes=10.77.1.0/24 >/dev/null 2>&1; hs_approve s6t 10.77.1.0/24
  two_add
  KS_TRANSPORTS="$WG_TR $TS_TR"
  path_install wg0:$WG_ID:51820 tailscale0:$TS_ID:52
  ks_install
  sleep 3; ts_warm
  local i
  for i in $(seq 1 20); do nsr ip -4 route show table 52 | grep -q 10.77.1.0 && break; sleep 1; done
  note "$CASE setup" "table 52: $(nsr ip -4 route show table 52 | grep -c .) routes, 10.77.1.0/24 $(nsr ip -4 route show table 52 | grep -q 10.77.1.0 && echo present || echo absent); tailscale $(ts r status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["BackendState"])')"
  snap start
}
teardown() { pw_stop; wg_down; }

case_two() {
  CASE=two; echo; log "== $CASE"
  setup
  ks_reset
  expect "$CASE out-lan" c "ok via=w" $T4 $T6
  expect "$CASE out-router" r "ok via=w" $T4 $T6
  expect "$CASE tailnet-lan" c "ok via=t" "$TIP4" "$TIP6"
  expect "$CASE subnet from the LAN" c "ok via=t" 10.77.1.1
  expect "$CASE LAN from tspeer (subnet route)" t "ok via=-" 10.1.0.2 fd00:1::2
  transports_check "$CASE"
  note "$CASE filter counters" "$(ks_counters)"

  log "-- two defaults; WireGuard withdrawn while Tailscale's exit-node default is alive"
  ox_enable
  expect "$CASE two-defaults out-lan" c "ok via=w" $T4 $T6
  streams 29601 24 $T4 $T6
  sleep 3
  note "$CASE inner flows" "in wg0: $(ports_seen w); path values tcp $(ct_path_of tcp 29601)"
  obs_flush
  wg_down_checked
  sleep 6
  assert_eq "$CASE WireGuard withdrawn: its inner flows on the uplinks or in tailscale0" "$(ports_seen a b t)" "-"
  expect "$CASE WireGuard withdrawn: new LAN flows through the exit node" c "ok via=t" $T4 $T6
  expect "$CASE WireGuard withdrawn: new router flows through the exit node" r "ok via=t" $T4 $T6
  obs_flush
  wg_up_checked
  sleep 5
  assert_eq "$CASE WireGuard back: its inner flows in wg0 again" "$(all_seen w 29601 8)" yyyyyyyy
  streams_wait; streams_report 29601

  log "-- both defaults withdrawn"
  wg_down_checked
  ts r set --exit-node= >/dev/null 2>&1; sleep 3
  obs4_reset; ks_reset
  expect "$CASE no default: LAN" c "fail via=-" $T4 $T6
  expect "$CASE no default: router" r "fail via=-" $T4 $T6
  expect "$CASE no default: tailnet still through tailscale0" c "ok via=t" "$TIP4"
  assert_eq "$CASE no default: stray packets on the providers" "$(obs4 stray)" 0
  note "$CASE no default: control-plane packets on the providers (Tailscale, through its transport exception)" "$(obs4 control)"
  note "$CASE no default: filter counters" "$(ks_counters)"
  wg_up_checked; sleep 2

  log "-- a foreign low bit on Tailscale's transport"
  nsr nft -f - <<'EOF'
table inet s6lowbit {
  counter set_bit {}
  counter seen_bit {}
  chain out {
    type filter hook output priority -160; policy accept;
    udp sport 41641 meta mark set meta mark | 0x00000001 counter name set_bit
  }
  chain post {
    type filter hook postrouting priority 50; policy accept;
    udp sport 41641 meta mark & 0x00ff00ff == 0x00080001 counter name seen_bit
  }
}
EOF
  local t0
  t0=$(ks_counter ex_tr_0x00ff0000)
  transports_check "$CASE foreign low bit"
  assert_eq "$CASE foreign low bit: set, still on the packet at postrouting, and Tailscale's transport through its own exception" \
    "$(nsr nft -j list counters table inet s6lowbit | python3 -c 'import json,sys; d={o["counter"]["name"]: o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o}; print("set=%s seen=%s" % (d["set_bit"] > 0, d["seen_bit"] > 0))') ex_tr_0x00ff0000+$([ "$(ks_counter ex_tr_0x00ff0000)" -gt "$t0" ] && echo yes || echo no)" "set=True seen=True ex_tr_0x00ff0000+yes"
  expect "$CASE foreign low bit: tailnet" c "ok via=t" "$TIP4" "$TIP6"
  nsr nft delete table inet s6lowbit
  snap end
  teardown
}

case_faults() {
  CASE=faults-excl$PATH_EXCL; echo; log "== $CASE"
  setup
  transports_check "$CASE before"
  local f
  for what in landing escape; do
    log "-- $what deleted"
    for f in 4 6; do
      if [ $what = landing ]; then nsr ip -$f rule del pref $((B + 595)); else nsr ip -$f rule del pref $((B + 571)); fi
    done
    # New Tailscale transport connections while the fault lasts: a tailscaled restart re-creates its sockets.
    pkill -f "statedir=$RUN/ts-r " ; sleep 2; ts_start r; sleep 8
    transports "$CASE $what deleted"
    note "$CASE $what deleted" "WireGuard: $TR_WG; Tailscale: $TR_TS; Tailscale transport path values $(ct_path_of udp 41641)"
    if [ "$PATH_EXCL" = 1 ]; then
      assert_eq "$CASE $what deleted: Tailscale transport assigned WireGuard's id" \
        "$(ct_path_of udp 41641 | tr ' ' '\n' | grep -c "^$WG_ID\$")" 0
    fi
    for f in 4 6; do
      if [ $what = landing ]; then nsr ip -$f rule add pref $((B + 595)) nop
      else nsr ip -$f rule add pref $((B + 571)) fwmark $TS_SEL goto $((B + 595)); fi
    done
    sleep 3
    if [ "$PATH_EXCL" = 1 ]; then transports_check "$CASE $what restored"
    else transports "$CASE $what restored"; note "$CASE $what restored (no exclusion)" "Tailscale: $TR_TS; path values $(ct_path_of udp 41641)"; fi
    ts_warm
  done
  snap end
  teardown
}

case_split() {
  CASE=split; echo; log "== $CASE"
  setup
  streams 29701 20 10.77.1.1
  sleep 3
  note "$CASE before" "in tailscale0: $(ports_seen t); path values tcp $(ct_path_of tcp 29701)"
  obs_flush
  ts t set --advertise-routes= >/dev/null 2>&1
  local i
  for i in $(seq 1 20); do nsr ip -4 route show table 52 | grep -q 10.77.1.0 || break; sleep 1; done
  note "$CASE withdrawn" "10.77.1.0/24 left table 52 after ${i} s"
  sleep 4
  assert_eq "$CASE withdrawn: inner flows on the uplinks or in wg0" "$(ports_seen a b w)" "-"
  expect "$CASE withdrawn: new LAN flows to the subnet through the remaining default" c "any via=w" 10.77.1.1
  streams_wait; streams_report 29701 4
  snap end
  teardown
}

for c in ${CASES:-two faults faults-noexcl split}; do
  case $c in
    faults-noexcl) PATH_EXCL=0 case_faults; PATH_EXCL=1 ;;
    *) case_$c ;;
  esac
  topo_down
done
