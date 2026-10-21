#!/bin/bash
# S11 q2: the candidate (A) on layout H emulated, case by case. The foreign
# VPN is OpenVPN's tunnel with NetworkManager's routes emulated (a
# gateway-less /0 per family at metric 50 and the host route to the server
# through wana, as NetworkManager 1.52 installs them; see t6-nm.sh) unless a
# case says otherwise. The administrator's masquerade on tunnel devices is in
# place except in the router case.
#   CASES="..."  default: all
set -u
. "$(dirname "$0")/s11lib.sh"
. "$S6_DIR/r4lib.sh"          # the kill switch of S6c (wana, wanb), for c15
header
CASES=${CASES:-"c1 c2 c3 c4 c5 c6 c7 c9 c10 c11 c12 c14 c14b c15 c17 c18 c19"}
NODCO=; modinfo ovpn >/dev/null 2>&1 && openvpn --version | grep -q '^OpenVPN 2\.[7-9]' && NODCO=--disable-dco

adm_nat() {
  nsr nft -f - <<'EOF'
table inet s11adm {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    iifname "lan" oifname { "tun*", "tap*", "ppp*", "ovpn*" } masquerade
  }
}
EOF
}
# base [FD_OPTIONS]: topology, servers, layout H with the stage, the route manager (A).
base() {
  s11_up
  ovpn_server
  h_install 1
  [ "${NOADM:-0}" = 1 ] || adm_nat
  fd_start "${FDMODE:-A}" "$@"
}
# vpn_nm METRIC: the tunnel without routes, then NetworkManager's routes.
vpn_nm() {
  ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --route-noexec || return 1
  [ "${NOHOST:-0}" = 1 ] || nsr ip route add $VPN4/32 via 192.0.2.1 dev wana metric 50 proto static
  nsr ip route add default dev tun0 metric "${1:-50}" proto static
  nsr ip -6 route add default dev tun0 metric "${1:-50}" proto static
  sleep 1
}
vpn_nm_down() {
  nsr ip route del default dev tun0 2>/dev/null; nsr ip -6 route del default dev tun0 2>/dev/null
  nsr ip route del $VPN4/32 dev wana 2>/dev/null
  ovpn_client_stop c
}
# first_ms CMD... : run CMD, then poll every 10 ms until COND (in $COND) holds; prints ms
until_ms() { # until_ms TIMEOUT_MS COND: milliseconds from $T0 (set before the mutation; default now) until COND succeeds, or "timeout"
  local t0 now; t0=${T0:-$(date +%s%N)}
  while :; do
    eval "$2" && { now=$(date +%s%N); echo $(( (now - t0) / 1000000 )); return 0; }
    now=$(date +%s%N); [ $(( (now - t0) / 1000000 )) -ge "$1" ] && { echo timeout; return 1; }
    sleep 0.01
  done
}
v4flows() { expect "$1" r "$2" $T4; }
# transition LABEL CMD...: a continuous UDP stream from the router (one datagram per 5 ms to
# T4:29005) captured with timestamps after the VPN server's tunnels and on both providers;
# CMD runs at t0; prints the last datagram through the tunnel and the first on an uplink after t0, in ms.
transition() {
  local l=$1; shift
  local d="$RUN/tr"; mkdir -p "$d"; rm -f "$d"/*.cap
  for n in a b v; do
    nsp $n tcpdump -tt -n -i any -l "udp dst port 29005" > "$d/$n.cap" 2>/dev/null &
  done
  sleep 0.7
  nsr $S6TOOL stream $T4 --proto udp --port 29005 --seconds 3 --interval 0.005 > /dev/null 2>&1 &
  local sp=$!
  sleep 1
  local t0; t0=$(date +%s.%N)
  "$@"
  wait $sp; sleep 0.3
  pkill -f "tcpdump -tt -n -i any -l udp dst port 29005" 2>/dev/null; sleep 0.2
  python3 - "$t0" "$d" <<'PY'
import sys, os
t0 = float(sys.argv[1]); d = sys.argv[2]
def ts(n):
    try: return [float(l.split()[0]) for l in open(os.path.join(d, n + ".cap")) if l[:1].isdigit()]
    except OSError: return []
v = ts("v"); up = sorted(ts("a") + ts("b"))
last_v = max([x for x in v if x >= t0 - 1], default=None)
first_up = min([x for x in up if x >= t0], default=None)
print("tunnel's last after t0: %s ms; uplinks' first after t0: %s ms; datagrams: tunnel %d, uplinks %d" % (
    "%.1f" % ((last_v - t0) * 1000) if last_v and last_v >= t0 else "none",
    "%.1f" % ((first_up - t0) * 1000) if first_up else "none", len(v), len(up)))
PY
}

case_c1() { # selection: a tunnel default with a higher metric than the uplinks', then a runtime metric change
  CASE=c1-selection; echo; echo "=== $CASE"; base
  vpn_nm 200
  snap metric200
  assert_eq "$CASE metric 200: nothing copied" "$(fd_table 4) $(fd_table 6)" "- -"
  note "$CASE manager" "$(fd_last 2 | tr '\n' ';')"
  flows_out "$CASE metric 200" "ok via=uplink" "ok via=uplink"
  local ms r all=
  for r in 1 2 3; do
    T0=$(date +%s%N); nsr ip route del default dev tun0 metric 200; nsr ip route add default dev tun0 metric 50 proto static
    ms=$(T0=$T0 until_ms 3000 '[ "$(fd_table 4)" = tun0 ]'); all="$all $ms"
    [ $r -lt 3 ] && { nsr ip route del default dev tun0 metric 50; nsr ip route add default dev tun0 metric 200 proto static; sleep 0.5; }
  done
  assert_re "$CASE metric 200 -> 50 at runtime, three times: copied within 1 s of the change (ms from before the change)" "$all" '^( [0-9]{1,3}){3}$'
  note "$CASE copy delays (ms)" "$all"
  v4flows "$CASE after the change" "ok via=v"
  T0=$(date +%s%N); nsr ip route change default dev tun0 metric 300 2>/dev/null || { nsr ip route del default dev tun0 metric 50; nsr ip route add default dev tun0 metric 300 proto static; }
  ms=$(T0=$T0 until_ms 3000 '[ "$(fd_table 4)" = - ]')
  assert_re "$CASE metric 50 -> 300: withdrawn within 1 s" "$ms" '^[0-9]{1,3}$'
  v4flows "$CASE after the second change" "ok via=uplink"
  # The control's choice: main's own selection compared with the manager's, PolyWAN rules removed.
  nsr ip route del default dev tun0 metric 300; nsr ip route add default dev tun0 metric 50 proto static; sleep 0.5
  local mine; mine=$(fd_table 4)
  h_remove; fd_stop; sleep 0.3
  assert_eq "$CASE the copy equals main's own choice (ip route get without PolyWAN's rules)" "$mine" "$(route_get 4)"
  vpn_nm_down; s11_down
}
case_c2() { # an exact tie and a multipath default: nothing copied, reported
  CASE=c2-tie; echo; echo "=== $CASE"; base
  vpn_nm 200
  nsr ip route append default dev tun0 metric 100 proto static
  sleep 0.5
  snap tie
  assert_eq "$CASE IPv4 tie with wana (metric 100): nothing copied" "$(fd_table 4)" "-"
  note "$CASE manager" "$(grep ' v4 ' "$RUN/fd.log" | tail -1)"
  v4flows "$CASE tie" "ok via=uplink"
  nsr ip route del default dev tun0 metric 100; nsr ip route del default dev tun0 metric 200
  nsr ip route replace default metric 10 proto static nexthop dev tun0 nexthop via 192.0.2.1 dev wana
  sleep 0.5
  assert_eq "$CASE multipath default through tun0 and wana: nothing copied" "$(fd_table 4)" "-"
  note "$CASE manager" "$(grep ' v4 ' "$RUN/fd.log" | tail -1)"
  nsr ip route del default metric 10
  vpn_nm_down; s11_down
}
case_c4() { # controls: undeclared Ethernet (veth), a LAN router, a GRE device, a bridge, a ppp line; (A) and (B)
  local mode
  for mode in A B; do
    CASE=c4-controls-$mode; echo; echo "=== $CASE"; FDMODE=$mode base
    local ctl
    for ctl in ether lanrouter gre bridge; do
      case $ctl in
        ether) nsr ip route add default via 100.127.0.1 dev wanx metric 10 ;;
        lanrouter) nsr ip route add default via 10.1.0.254 dev lan metric 10 ;;
        gre) nsr ip route add default dev wanc metric 10 ;;
        bridge) nsr ip link add s11br0 type bridge; nsr ip link set s11br0 up; nsr ip addr add 10.66.0.1/24 dev s11br0
                nsr ip route add default via 10.66.0.254 dev s11br0 metric 10 onlink ;;
      esac
      sleep 0.5
      if [ $mode = A ]; then
        assert_eq "$CASE $ctl: (A) copies nothing" "$(fd_table 4)" "-"
        v4flows "$CASE $ctl: no capture" "ok via=uplink"
      else
        note "$CASE $ctl: (B) copies" "$(fd_table 4)"
        v4flows "$CASE $ctl: what (B) captures" "obs"
      fi
      note "$CASE $ctl manager" "$(grep ' v4 ' "$RUN/fd.log" | tail -1)"
      nsr ip route del default metric 10 2>/dev/null
      [ $ctl = bridge ] && nsr ip link del s11br0
      sleep 0.3
    done
    # A ppp line without a VPN manager behind it (an undeclared PPPoE line, emulated by
    # the PPP tunnel with its host route): (A) honours it, as the operating system would.
    ppp_server; nsr ip route add $VPN4/32 via 192.0.2.1 dev wana metric 50 proto static; ppp_client 50
    note "$CASE ppp line: (A/B) copies" "$(fd_table 4) $(fd_table 6)"
    v4flows "$CASE ppp line" "obs"
    ppp_client_stop
    fd_stop; s11_down
  done
}
case_c5() { # a declared overlay together with a foreign default
  CASE=c5-overlay; echo; echo "=== $CASE"; FD_OVERLAYS=wg0 base
  wg_overlay_up; h_overlay
  vpn_nm 50
  snap both
  obs_reset
  flows_out "$CASE both: the declared overlay wins" "ok via=t" "ok via=t"
  local tw="wg a=$(cnt a wg) b=$(cnt b wg) v=$(cnt v wg) ovpn a=$(cnt a ovpn) b=$(cnt b ovpn) t=$(cnt w ovpn)"
  note "$CASE transports" "$tw"
  assert_re "$CASE no nesting: WireGuard's transport on an uplink, not in tun0; OpenVPN's on an uplink, not in wg0" "$tw" "^wg a=[0-9]+ b=[0-9]+ v=0 ovpn a=[0-9]+ b=[0-9]+ t=0$"
  assert_re "$CASE both transports seen on the uplinks" "$tw" "wg (a=[1-9]|a=[0-9]+ b=[1-9]).* ovpn (a=[1-9]|a=[0-9]+ b=[1-9])"
  wg_overlay_down; sleep 1
  flows_out "$CASE overlay down: the foreign default" "ok via=v" "ok via=v"
  # Without the VPN's host route, OpenVPN's transport is unmatched local traffic: with the
  # overlay up it would enter wg0 (nesting): observed.
  nsr wg-quick up "$WG/wg0.conf" >/dev/null 2>&1; sleep 2
  nsr ip route del $VPN4/32 dev wana; sleep 3; obs_reset; sleep 3
  note "$CASE no host route, overlay up: OpenVPN's transport" "a=$(cnt a ovpn) b=$(cnt b ovpn) in wg0=$(cnt w ovpn)"
  wg_overlay_down; vpn_nm_down; s11_down
}
case_c6() { # the foreign VPN's transport: host route present, absent, an on-link server
  CASE=c6-transport; echo; echo "=== $CASE"; base
  vpn_nm 50
  obs_reset; v4flows "$CASE host route present" "ok via=v"
  note "$CASE transport" "a=$(cnt a ovpn) b=$(cnt b ovpn) v=$(cnt v ovpn)"
  nsr ip route del $VPN4/32 dev wana
  sleep 4; obs_reset
  expect "$CASE host route absent: the transport enters its own tunnel" r "obs" $T4
  note "$CASE transport without host route" "a=$(cnt a ovpn) b=$(cnt b ovpn) v=$(cnt v ovpn); client log: $(grep -ciE 'restart|timeout|inactivity' "$RUN/ovpnc-c.log") restarts"
  vpn_nm_down
  # An on-link server: an OpenVPN server in provider A's segment (192.0.2.1), no host route.
  pki_up
  sed -e 's/^dev tuns4$/dev tunA/' -e 's/^port 1194$/port 1197/' -e 's/^server 10.8.0.0 /server 10.38.0.0 /' -e 's#^server-ipv6 fd00:8::/64#server-ipv6 fd00:38::/64#' -e 's/ovpn-s4.status/ovpn-a.status/' "$RUN/ovpn-s4.conf" > "$RUN/ovpn-a.conf"
  nsp a openvpn --config "$RUN/ovpn-a.conf" --daemon s11-ovpn-a --log "$RUN/ovpn-a.log" --writepid "$RUN/ovpn-a.pid"
  nsp a nft -f - <<'EOF'
table inet s11nat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "core" masquerade
  }
}
EOF
  sleep 1
  ovpn_client c $NODCO --remote 192.0.2.1 1197 udp4 --dev tun0 --route-noexec
  nsr ip route add default dev tun0 metric 50 proto static; nsr ip -6 route add default dev tun0 metric 50 proto static; sleep 1
  obs_reset
  expect "$CASE on-link server: flows through the tunnel (served from A's segment)" r "obs" $T4
  note "$CASE on-link transport" "udp 1197 on wana: $(nsr conntrack -L -p udp --dport 1197 2>/dev/null | grep -c 192.0.2.1) entries; client up: $(grep -c 'Initialization Sequence Completed' "$RUN/ovpnc-c.log")"
  vpn_nm_down; s11_down
}
case_c7() { # policies: forwarded and local, falling through and terminal, with the foreign default
  CASE=c7-policies; echo; echo "=== $CASE"; base
  vpn_nm 50
  expect "$CASE forwarded udp policy -> b" c "ok via=b" $T4 $T6 --pool pb --proto udp
  expect "$CASE forwarded tcp policy -> b" c "ok via=b" $T4 $T6 --pool pk --proto tcp
  expect_user "$CASE local udp policy ($TUSER) -> b" "ok via=b" $T4 $T6 --pool pb --proto udp
  expect "$CASE unmatched -> the foreign default" c "ok via=v" $T4 $T6
  # The selection's table empty: the falling-through policy reaches the default stage, the terminal one is rejected.
  route_del 4 $((T + 66)); route_del 6 $((T + 66))
  expect "$CASE falling-through policy, empty selection -> the foreign default" c "ok via=v" $T4 $T6 --pool pb --proto udp
  expect "$CASE terminal policy, empty selection -> rejected" c "fail via=-" $T4 --pool pk --proto tcp
  vpn_nm_down; s11_down
}
case_c9() { # withdrawal with a notification: the VPN stops (routes deleted)
  CASE=c9-withdrawal; echo; echo "=== $CASE"; base
  vpn_nm 50
  local ms r all=
  for r in 1 2 3; do
    T0=$(date +%s%N); nsr ip route del default dev tun0; nsr ip -6 route del default dev tun0
    ms=$(T0=$T0 until_ms 3000 '[ "$(fd_table 4) $(fd_table 6)" = "- -" ]'); all="$all $ms"
    nsr ip route add default dev tun0 metric 50 proto static; nsr ip -6 route add default dev tun0 metric 50 proto static
    T0= until_ms 3000 '[ "$(fd_table 4)" = tun0 ]' >/dev/null
  done
  assert_re "$CASE route deleted, three times: the copy withdrawn within 1 s (ms from before the deletion)" "$all" '^( [0-9]{1,3}){3}$'
  note "$CASE withdrawal (ms)" "$all"
  for r in 1 2 3; do
    note "$CASE traffic across the deletion, run $r" "$(transition "$CASE del$r" bash -c "ip netns exec $P-r ip route del default dev tun0")"
    nsr ip route add default dev tun0 metric 50 proto static; T0= until_ms 3000 '[ "$(fd_table 4)" = tun0 ]' >/dev/null; sleep 0.5
  done
  # Both defaults withdrawn for the flows below (the loops above restore them).
  nsr ip route del default dev tun0; nsr ip -6 route del default dev tun0
  T0= until_ms 3000 '[ "$(fd_table 4) $(fd_table 6)" = "- -" ]' >/dev/null
  flows_out "$CASE after the withdrawal" "ok via=uplink" "ok via=uplink"
  nsr ip route add default dev tun0 metric 50 proto static; nsr ip -6 route add default dev tun0 metric 50 proto static
  sleep 0.5
  T0=$(date +%s%N); ms=$(T0=$T0 until_ms 3000 '[ "$(fd_table 4)" = - ]' & ovpn_client_stop c; wait)
  note "$CASE OpenVPN stopped (device removed)" "copy gone after ${ms} ms; manager: $(fd_last 2 | tr '\n' ';')"
  flows_out "$CASE after the VPN stopped" "ok via=uplink" "ok via=uplink"
  nsr ip route del $VPN4/32 dev wana 2>/dev/null; s11_down
}
case_c10() { # administrative down without deletion: the kernel's flush, per family, with the notifications counted
  CASE=c10-admin-down; echo; echo "=== $CASE"; base --tick 0
  vpn_nm 50
  # One monitor per family, started and given time to subscribe before the event.
  nsr ip -4 monitor route > "$RUN/mon4.log" 2>&1 & local m4=$!
  nsr ip -6 monitor route > "$RUN/mon6.log" 2>&1 & local m6=$!
  sleep 1
  local ms4 ms6
  T0=$(date +%s%N); export T0
  nsr ip link set tun0 down
  ms4=$(until_ms 2000 '[ "$(fd_table 4)" = - ]')
  ms6=$(until_ms 2000 '[ "$(fd_table 6)" = - ]'); unset T0
  sleep 1; kill $m4 $m6 2>/dev/null
  note "$CASE IPv4 copy gone after (ms)" "$ms4; deletions notified: $(grep -c '^Deleted' "$RUN/mon4.log") in all, $(grep '^Deleted' "$RUN/mon4.log" | grep -c "table $TF") of the copy, $(grep '^Deleted' "$RUN/mon4.log" | grep -vc 'table') in main"
  note "$CASE IPv6 copy gone after (ms)" "$ms6; deletions notified: $(grep -c '^Deleted' "$RUN/mon6.log") in all, $(grep '^Deleted' "$RUN/mon6.log" | grep -c "table $TF") of the copy"
  note "$CASE manager (no tick: events only)" "$(fd_last 3 | tr '\n' ';')"
  flows_out "$CASE during the down state: where the traffic goes" "ok via=uplink" "ok via=uplink"
  nsr ip link set tun0 up; sleep 1
  note "$CASE tun0 up again" "main v4 $(main_default_of 4) v6 $(main_default_of 6); copy v4 $(fd_table 4) v6 $(fd_table 6)"
  # The plaintext transition measured directly, three times: tun0 down under a continuous stream.
  local r
  for r in 1 2 3; do
    nsr ip route replace default dev tun0 metric 50 proto static 2>/dev/null; nsr ip -6 route replace default dev tun0 metric 50 proto static 2>/dev/null
    T0= until_ms 3000 '[ "$(fd_table 4)" = tun0 ]' >/dev/null; sleep 0.5
    note "$CASE traffic across tun0 going down, run $r" "$(transition "$CASE down$r" ip netns exec "$P-r" ip link set tun0 down)"
    nsr ip link set tun0 up; sleep 1
  done
  vpn_nm_down; s11_down
}
case_c11() { # reconnection: the server restarts, the client reconnects (ping-restart)
  CASE=c11-reconnect; echo; echo "=== $CASE"; base
  ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --redirect-gateway --persist-tun
  sleep 1; v4flows "$CASE before" "ok via=v"
  kill "$(cat "$RUN/ovpn-s4.pid")"; sleep 0.5
  nsp v openvpn --config "$RUN/ovpn-s4.conf" --daemon s11-ovpn-s4 --log "$RUN/ovpn-s4.log" --writepid "$RUN/ovpn-s4.pid"
  local ms; ms=$(until_ms 30000 'grep -c "Initialization Sequence Completed" "$RUN/ovpnc-c.log" | grep -q 2')
  note "$CASE client reconnected after (ms)" "$ms; copy $(fd_table 4); manager: $(fd_last 3 | tr '\n' ';')"
  v4flows "$CASE after the reconnection" "ok via=v"
  ovpn_client_stop c; s11_down
}
case_c12() { # the uplink carrying the transport fails (transport pinned to wana by the host route)
  CASE=c12-transport-uplink; echo; echo "=== $CASE"; base
  vpn_nm 50
  v4flows "$CASE before" "ok via=v"
  uplink_fail a
  sleep 1   # inside OpenVPN's ping-restart window (10 s)
  local before="copy $(fd_table 4) tun0 $(nsr ip link show tun0 >/dev/null 2>&1 && echo up || echo gone)"
  expect "$CASE wana failed, the VPN's host route still through it: flows into the foreign default" r "fail via=-" $T4 --count 1 --timeout 1
  local after="copy $(fd_table 4) tun0 $(nsr ip link show tun0 >/dev/null 2>&1 && echo up || echo gone)"
  assert_eq "$CASE the copy and the tunnel present before and after the flows (within the window)" "$before | $after" "copy tun0 tun0 up | copy tun0 tun0 up"
  note "$CASE BL-25 negative control" "the foreign default ($(fd_table 4)) is present while its transport is pinned to the failed line: it carries nothing, so D must not count it"
  uplink_heal a; vpn_nm_down; s11_down
}
case_c14() { # router mode without the administrator's masquerade on tun0
  CASE=c14-router-nat; echo; echo "=== $CASE"; NOADM=1 base
  vpn_nm 50
  expect "$CASE LAN client, no NAT on tun0" c "obs" $T4
  note "$CASE server's view" "$(grep -ciE 'bad source|MULTI: bad' "$RUN/ovpn-s4.log") bad-source drops in the server log"
  adm_nat
  expect "$CASE LAN client, the administrator's masquerade on tun0" c "ok via=v" $T4
  vpn_nm_down; s11_down
}
case_c15() { # kill switch on: the foreign default refused, the VPN blocked, reported
  CASE=c15-killswitch; echo; echo "=== $CASE"; s11_up; ovpn_server; h_install 1; adm_nat
  KS_TRANSPORTS= OV_IDS=3 ks_install
  fd_start A --killswitch
  ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --route-noexec --connect-timeout 5 >/dev/null 2>&1
  note "$CASE VPN under the kill switch" "initialised: $(grep -c 'Initialization Sequence Completed' "$RUN/ovpnc-c.log"); rejected by the guard: $(ks_rejected)"
  if nsr ip link show tun0 >/dev/null 2>&1; then
    nsr ip route add default dev tun0 metric 50 proto static; nsr ip -6 route add default dev tun0 metric 50 proto static; sleep 0.5
  fi
  assert_eq "$CASE the foreign default is not installed" "$(fd_table 4) $(fd_table 6)" "- -"
  note "$CASE status (manager's message)" "$(grep -m1 'refused' "$RUN/fd.log" || echo '(no tunnel default appeared)')"
  expect "$CASE router traffic: nothing in plaintext" r "fail via=-" $T4 $T6
  expect "$CASE LAN traffic: nothing in plaintext" c "fail via=-" $T4 $T6
  ovpn_client_stop c; ks_remove; s11_down
}
case_c17() { # existing connections across the VPN's arrival stay on their uplink
  CASE=c17-pinned; echo; echo "=== $CASE"; base
  : > "$RUN/stream.progress"
  nsc $S6TOOL stream $T4 --proto tcp --port 29001 --seconds 12 --interval 0.2 --progress "$RUN/stream.progress" > "$RUN/stream.json" 2>&1 &
  local sp=$!
  sleep 3
  vpn_nm 50
  sleep 1; obs_reset; sleep 3
  note "$CASE during the VPN" "stream packets at a: $(ports_seen_s11 a) b: $(ports_seen_s11 b) v: $(ports_seen_s11 v)"
  wait $sp
  local res; res=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(("ok" if not d["errors"] and d["received"] >= d["sent"] - 1 else "broken"), "sent", d["sent"], "received", d["received"], "errors", dict(d["errors"]))' "$RUN/stream.json" 2>/dev/null || echo "unparsed: $(head -c 200 "$RUN/stream.json")")
  assert_re "$CASE the established stream survived the VPN's arrival" "$res" "^ok"
  v4flows "$CASE new flows" "ok via=v"
  vpn_nm_down; s11_down
}
# expect_user LABEL EXPECTATION [flows arguments]: flows from the router as $TUSER (local policies).
expect_user() {
  local l=$1 e=$2; shift 2
  install -d -m 755 "/run/$P-pub"; install -m 644 "$S6_DIR/s6tool.py" "/run/$P-pub/"
  touch "/run/$P-pub/ports"; chown "$TUID" "/run/$P-pub/ports"
  obs_flush
  ip netns exec "$P-r" setpriv --reuid="$TUID" --regid="$TUID" --clear-groups --inh-caps=-all \
    python3 "/run/$P-pub/s6tool.py" flows "$@" --state "/run/$P-pub/ports" --tag "${l// /_}" > "$RUN/flows.json"
  sleep 0.3; obs_dump "$RUN/obs"
  if python3 "$S11_DIR/s11check.py" "$l" "$e" "$RUN/flows.json" "$RUN/obs" | sed 's/^/  /'; [ "${PIPESTATUS[0]}" -eq 0 ]; then
    PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); fi
}
case_c14b() { # router mode with a routed LAN: the VPN server routes the LAN prefix back (iroute), no NAT on tun0
  CASE=c14b-router-routed; echo; echo "=== $CASE"; NOADM=1 base
  mkdir -p "$RUN/ccd"; echo "iroute 10.1.0.0 255.255.255.0" > "$RUN/ccd/s11-client"
  kill "$(cat "$RUN/ovpn-s4.pid")"; sleep 0.5
  printf 'client-config-dir %s\nroute 10.1.0.0 255.255.255.0\n' "$RUN/ccd" >> "$RUN/ovpn-s4.conf"
  nsp v openvpn --config "$RUN/ovpn-s4.conf" --daemon s11-ovpn-s4 --log "$RUN/ovpn-s4.log" --writepid "$RUN/ovpn-s4.pid"
  nsp v nft delete table inet s11nat   # the server routes; the LAN's source must survive to the targets
  nsp v nft -f - <<'EOF'
table inet s11nat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "core" ip saddr != 10.1.0.0/24 masquerade
  }
}
EOF
  ip -n "$P-i" route add 10.1.0.0/24 via 198.18.7.2
  sleep 1
  vpn_nm 50
  expect "$CASE LAN client, no NAT on tun0, the server routes the LAN" c "ok via=v" $T4
  note "$CASE source seen by the target" "$(python3 -c 'import json,sys; print(sorted({f["seen_as"] for f in json.load(open(sys.argv[1]))}))' "$RUN/flows.json")"
  vpn_nm_down; s11_down
}
case_c18() { # BL-8: an offloaded flow (software flowtable on the LAN and the uplinks) across the VPN's arrival and departure
  CASE=c18-offload; echo; echo "=== $CASE"; base
  nsr nft -f - <<'EOF'
table inet s11ft {
  flowtable ft { hook ingress priority 0; devices = { lan, wana, wanb }; }
  chain s11offload {
    type filter hook forward priority 0; policy accept;
    meta l4proto { tcp, udp } flow add @ft
  }
}
EOF
  nsc $S6TOOL stream $T4 --proto tcp --port 29002 --seconds 14 --interval 0.1 > "$RUN/stream18.json" 2>&1 &
  local sp=$!
  sleep 2
  note "$CASE before the VPN" "offloaded: $(nsr conntrack -L -p tcp --dport 29002 2>/dev/null | grep -c OFFLOAD); egress $(ports_seen_s11 a) / $(ports_seen_s11 b)"
  vpn_nm 50; sleep 3; obs_flush; sleep 2
  note "$CASE with the VPN (copy $(fd_table 4))" "offloaded: $(nsr conntrack -L -p tcp --dport 29002 2>/dev/null | grep -c OFFLOAD); stream at a $(ports_seen_s11 a) b $(ports_seen_s11 b) v $(ports_seen_s11 v)"
  expect "$CASE new flows during the VPN (not offloaded: tun0 is not in the flowtable)" c "ok via=v" $T4
  note "$CASE new flows' entries" "offloaded through tun0: $(nsr conntrack -L 2>/dev/null | grep OFFLOAD | grep -c 10.8.0)"
  # A second stream started through tun0 (offloaded one way: LAN -> tun0), then the foreign default withdrawn.
  nsc $S6TOOL stream $T4 --proto tcp --port 29003 --seconds 10 --interval 0.1 > "$RUN/stream18b.json" 2>&1 &
  local sp2=$!
  sleep 2
  note "$CASE stream through tun0" "offloaded: $(nsr conntrack -L -p tcp --dport 29003 2>/dev/null | grep -c OFFLOAD); at v $(ports_seen_s11 v)"
  nsr ip route del default dev tun0; nsr ip -6 route del default dev tun0; sleep 1; obs_flush; sleep 2
  note "$CASE after the VPN's default went" "first stream at a $(ports_seen_s11 a) b $(ports_seen_s11 b); tun0 stream: offloaded $(nsr conntrack -L -p tcp --dport 29003 2>/dev/null | grep -c OFFLOAD), packets of 29003 still after the tunnel: $(nsp v nft -j list set inet s11obs portf | grep -c 29003), on the uplinks: $(nsp a nft -j list set inet s11obs portf | grep -c 29003)/$(nsp b nft -j list set inet s11obs portf | grep -c 29003)"
  wait $sp2
  note "$CASE the tun0 stream" "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("sent", d["sent"], "received", d["received"], dict(d["errors"]))' "$RUN/stream18b.json")"
  wait $sp
  assert_re "$CASE the offloaded stream survived" "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(("ok" if not d["errors"] and d["received"] >= d["sent"] - 2 else "broken"), d["sent"], d["received"], dict(d["errors"]))' "$RUN/stream18.json")" "^ok"
  vpn_nm_down; nsr nft delete table inet s11ft; s11_down
}
case_c19() { # device-bound sockets with the B + 466 rule: binding wins, B' and the kill switch still enforce
  CASE=c19-device-bound; echo; echo "=== $CASE"; base
  vpn_nm 50
  expect "$CASE root bound to wana" r "ok via=a" $T4 --dev wana
  expect "$CASE root bound to wanb, IPv6" r "ok via=b" $T6 --dev wanb
  expect "$CASE root bound to tun0" r "ok via=v" $T4 --dev tun0
  expect "$CASE unbound root traffic: the foreign default" r "ok via=v" $T4
  expect_user "$CASE terminal policy's user bound to wana (outside its strategy): B' rejects" "fail via=-" $T4 --pool pk --proto tcp --count 1 --dev wana
  expect_user "$CASE terminal policy's user bound to wanb (its strategy)" "ok via=b" $T4 --pool pk --proto tcp --count 1 --dev wanb
  note "$CASE B' counter" "$(nsr nft -j list counter inet s11bprime rejected | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])')"
  # main without wana's default (a VPN deleted it): the rule misses, balancing's wana member answers.
  nsr ip route del default via 192.0.2.1 dev wana
  expect "$CASE bound to wana, main without its default" r "ok via=a" $T4 --dev wana
  nsr ip route add default via 192.0.2.1 dev wana metric 100
  # Kill switch on: a bound, unpolicied connection on an uplink is rejected.
  KS_TRANSPORTS= OV_IDS=3 ks_install
  expect "$CASE kill switch on: root bound to wana rejected" r "fail via=-" $T4 --dev wana
  ks_remove
  vpn_nm_down; s11_down
}
ports_seen_s11() { nsp "$1" nft -j list set inet s11obs portf 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); s=[o["set"] for o in d["nftables"] if "set" in o][0]
print(" ".join("%s:%d" % tuple(e["concat"]) for e in s.get("elem", [])) or "-")'; }
case_c3() { :; }   # folded into c2 (multipath)

for c in $CASES; do "case_$c"; done
summary
