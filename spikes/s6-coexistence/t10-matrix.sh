#!/bin/bash
# t10 (S6a round 3): the rest of the review's case matrix on layout P, emulated on
# PolyWAN 2.0.0.
#   rp    strict reverse-path filtering (rp_filter 1 and 2) on the overlay
#         interface, with src_valid_mark 0 and 1: wg-quick full tunnel,
#         Tailscale (tailnet, subnet route, the router as exit node) and the
#         router using an exit node. IPv4 only (rp_filter has no IPv6 form).
#   drain the uplink carrying a tunnel's transport drained, then every uplink
#         drained (empty active set), with the tunnel up: observed, the
#         semantics are open (BL-25).
#   split a WireGuard split tunnel (198.18.100.0/25, 2001:db8:100::/65), whose
#         routes also cover the tunnel endpoint and a probe target; a
#         connection arriving on an uplink from inside the split prefix
#         (INV-5 exception of the overlay bypass, observed).
#   overlap  a main-table /16 over a tailnet subnet route /24; Tailscale's
#         LAN-access throw routes while the router uses an exit node.
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t10-$(uname -r)}
trap 'pw_stop; topo_down; r3_summary' EXIT
export PW_ROUTING_EXTRA='reconcile_interval = "10s"'
RIP4= RIP6= TIP4= TIP6=
r3_header

rp_set() { # rp_set IFACE RP_FILTER SRC_VALID_MARK
  nsr sysctl -qw "net.ipv4.conf.$1.rp_filter=$2" net.ipv4.conf.all.src_valid_mark="$3"
  echo "  rp_filter $1=$2 (all=$(nsr sysctl -n net.ipv4.conf.all.rp_filter)), src_valid_mark=$3"
}

case_rp() { # OVERLAY: ow, ot or ox
  CASE=rp-$1; echo; log "== $CASE"
  RIP4= RIP6= TIP4= TIP6=
  base_up
  pw_config $MASK
  local ifc
  case $1 in
    ow) ifc=wg0; wg_setup 4; wg_overlay_conf; pw_start; wg_up; ov_add P 51820 $WG_SEL ;;
    ot) ifc=tailscale0; hs_start; pw_start; ts_bring_up --advertise-exit-node --advertise-routes=10.1.0.0/24,fd00:1::/64; ov_add P 52 $TS_SEL; ts_warm ;;
    ox) ifc=tailscale0; hs_start; pw_start; ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64; ov_add P 52 $TS_SEL; ox_enable ;;
  esac
  local rp svm
  for rp in 1 2; do for svm in 0 1; do
    rp_set $ifc $rp $svm
    local l="$CASE rp=$rp svm=$svm"
    case $1 in
      ow) expect "$l out-router" r "ok via=w" $T4
          expect "$l out-lan" c "ok via=w" $T4 ;;
      ot) expect "$l tailnet-router" r "ok via=t" "$TIP4"
          expect "$l tailnet-lan" c "ok via=t" "$TIP4"
          expect "$l subnet" t "ok via=-" 10.1.0.2
          ts t set --exit-node="$RIP4" >/dev/null 2>&1
          local i; for i in $(seq 1 15); do nsp t $S6TOOL send $T4 --count 1 --timeout 1 | grep -q '"ok": 1' && break; done
          expect "$l exit-server" t "ok via=uplink" $T4
          ts t set --exit-node= >/dev/null 2>&1 ;;
      ox) expect "$l out-router" r "ok via=t" $T4
          expect "$l out-lan" c "ok via=t" $T4 ;;
    esac
  done; done
  note "$CASE rp_filter drops" "$(nsr nstat -az TcpExtIPReversePathFilter 2>/dev/null | awk '/IPReversePathFilter/{print $2}')"
  snap end
  rp_set $ifc 0 0
  pw_stop; wg_down
}

case_drain() { # the tunnel transport's uplink drained, then the active set emptied
  CASE=drain; echo; log "== $CASE"
  base_up
  wg_setup 4; wg_overlay_conf
  pw_config $MASK
  pw_start; wg_up; ov_add P 51820 $WG_SEL
  sleep 2
  local up name other
  up=$(transport_uplink wg_transport) || { note "$CASE transport" "tie, case skipped"; pw_stop; wg_down; return; }
  if [ "$up" = wana ]; then name=a other=b; else name=b other=a; fi
  note "$CASE transport" "on $up"
  nsr "$S6BIN/polywan" drain "$name" --socket "$PW/api.sock" 2>&1 | sed 's/^/  drain: /'
  wait_active "$other"
  expect "$CASE $name drained: new LAN flows" c obs $T4 $T6
  expect "$CASE $name drained: new router flows" r obs $T4 $T6
  note "$CASE $name drained: transport now on" "$(transport_uplink wg_transport 2>&1 | tr '\n' ' ')"
  nsr "$S6BIN/polywan" drain "$other" --force --socket "$PW/api.sock" 2>&1 | sed 's/^/  drain --force: /'
  sleep 2
  note "$CASE empty active set" "$(pw_status | grep 'active ipv' | tr '\n' ';')"
  expect "$CASE empty active set: new LAN flows" c obs $T4 $T6
  expect "$CASE empty active set: new router flows" r obs $T4 $T6
  expect "$CASE empty active set: inbound" i obs 192.0.2.2 198.51.100.2 --pool in --port 7
  note "$CASE empty active set: transport on" "$(transport_uplink wg_transport 2>&1 | tr '\n' ' ')"
  snap empty-active-set
  nsr "$S6BIN/polywan" undrain a --socket "$PW/api.sock" >/dev/null 2>&1
  nsr "$S6BIN/polywan" undrain b --socket "$PW/api.sock" >/dev/null 2>&1
  pw_stop; wg_down
}

case_split() { # WireGuard split tunnel, its routes covering the endpoint and a probe target
  CASE=split; echo; log "== $CASE"
  base_up
  wg_setup 4; wg_overlay_conf
  sed -i 's#^AllowedIPs = .*#AllowedIPs = 198.18.100.0/25, 2001:db8:100::/65, 198.18.4.0/24, 1.1.1.1/32#' "$WG/wg0.conf"
  pw_config $MASK
  pw_start; wg_up; ov_add P 51820 $WG_SEL
  sleep 2
  note "$CASE table 51820" "$(nsr ip route show table 51820 | tr '\n' ';')"
  expect "$CASE inside the split prefixes" c "ok via=w" 198.18.100.10 2001:db8:100::10
  expect "$CASE router inside the split prefixes" r "ok via=w" 198.18.100.10 2001:db8:100::10
  expect "$CASE outside" c "ok via=uplink" 198.18.100.200 2001:db8:100:0:8000::10
  wg_state "$CASE"
  probes_check "$CASE (1.1.1.1 covered by the tunnel)"
  # A connection arriving on an uplink from inside the split prefix: its replies match the overlay bypass (B + 101).
  expect "$CASE inbound from inside the split prefix" i obs 192.0.2.2 198.51.100.2 --pool in --port 7 --src 198.18.100.20
  expect "$CASE inbound from outside it" i "ok via=arrival" 192.0.2.2 198.51.100.2 --pool in --port 7 --src 198.18.100.200
  expect "$CASE inbound from inside the split prefix, IPv6" i obs 2001:db8:a::2 2001:db8:b::2 --pool in --port 7 --src 2001:db8:100::20
  expect "$CASE inbound from outside it, IPv6" i "ok via=arrival" 2001:db8:a::2 2001:db8:b::2 --pool in --port 7 --src 2001:db8:100:0:8000::20
  expect "$CASE port forward from inside the split prefix" i obs 192.0.2.2 198.51.100.2 --pool in --port 8007 --src 198.18.100.21
  snap split
  pw_stop; wg_down
}

case_overlap() { # a main /16 over a tailnet subnet /24; LAN-access throw routes with an exit node
  CASE=overlap; echo; log "== $CASE"
  RIP4= RIP6= TIP4= TIP6=
  base_up; hs_start
  # tspeer serves a subnet 10.77.1.0/24 to the tailnet.
  ip -n "$P-t" link add sub type dummy; ip -n "$P-t" link set sub up
  ip -n "$P-t" addr add 10.77.1.1/24 dev sub
  pw_config $MASK
  pw_start
  ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64
  ts t set --advertise-routes=10.77.1.0/24 >/dev/null 2>&1; hs_approve s6t 10.77.1.0/24
  ts r set --accept-routes=true >/dev/null 2>&1
  ov_add P 52 $TS_SEL
  sleep 4; ts_warm
  note "$CASE table 52" "$(nsr ip route show table 52 | grep 10.77 | tr '\n' ';')"
  expect "$CASE subnet route, no overlap" c "ok via=t" 10.77.1.1
  ip -n "$P-r" route add 10.77.0.0/16 via 192.0.2.1 dev wana
  expect "$CASE main /16 over the overlay /24" c obs 10.77.1.1
  ip -n "$P-r" route del 10.77.0.0/16 via 192.0.2.1 dev wana
  ox_enable
  ts r set --exit-node-allow-lan-access=true >/dev/null 2>&1; sleep 2
  note "$CASE throw routes in table 52" "$(nsr ip route show table 52 type throw | tr '\n' ';') v6 $(nsr ip -6 route show table 52 type throw | tr '\n' ';')"
  expect "$CASE LAN access: router to the LAN" r "ok via=-" 10.1.0.2 fd00:1::2
  expect "$CASE LAN access: router to its uplink's subnet" r obs 192.0.2.1 198.51.100.1
  expect "$CASE LAN access: Internet from the LAN" c "ok via=t" $T4 $T6
  regress "$CASE LAN access"
  snap overlap
  pw_stop
}

for c in ${CASES:-rp:ow rp:ot rp:ox drain split overlap}; do
  IFS=: read -r k x <<< "$c"
  "case_$k" ${x:-}
done
