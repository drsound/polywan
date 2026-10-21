#!/bin/bash
# t15 (round 5, S6c gate tests): a mixed WireGuard + Tailscale configuration
# cold-started under the kill switch, on layout H of SPEC 2.1 emulated by
# script (r5lib.sh, r5derive.py), and WireGuard's first handshake under the
# filter. Plan version 2.
#
# Tailscale's control URL is a name (hs.s6.test, headscale), resolvable only
# through 198.18.100.53, which the router reaches only through the default
# stage; no bootstrap_dns. WireGuard: IP endpoint, Table 51820, FwMark 0xca6c.
# Declaration orders: wt (wg0 = 3, tailscale0 = 4) and tw.
#
#   M1[:v6|:delay|:early]  fresh state; wg-quick up, then tailscaled and tailscale up
#   M2                     fresh state; tailscaled and tailscale up, wg-quick up 15 s later
#   M2c                    control: as M2 without WireGuard (no Running in 60 s expected)
#   M3:wt|tw               restart with state (a reboot): tailscaled first, wg-quick 15 s later
#   M4:wt|tw               restart with state: wg-quick first, then tailscaled
#   M5:wt|tw[:delay|:early] wg-quick down and up while Tailscale is Running with its exit node
#   W1[:early] W2 W3       WireGuard alone: kill switch first with PersistentKeepalive,
#                          without it (an inner packet as stimulus), wg-quick before PolyWAN
#
# ":delay" makes the deriver wait 0.9 s between observing a valid derivation
# and installing it (the controlled race); ":early" is fix candidate (c):
# the transport published as soon as its selector is valid. CASES="M1 M2 ..."
# selects cells; REPS repetitions of each (default 3).
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
. "$(dirname "$0")/r4lib.sh"
. "$(dirname "$0")/r5lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t15-$(uname -r)}
trap 'cell_down; r3_summary' EXIT
r4_header | sed 's/(S6c, round 4)/(S6c gate tests, round 5)/'
echo "# headscale $("$S6BIN/headscale" version 2>&1 | head -1)"
TIP4= TIP6= RIP4=

cell_down() { pcap_stop; timeline_stop; ctev_stop; trace_stop; derive5_stop; wg_down; topo_down; }
# PCAP=1: captures of TCP to 8080 and 443 and of ICMP on the providers' side of each uplink, at headscale and on the router's uplinks.
PCAP_PIDS=
pcap_start() {
  [ "${PCAP:-0}" = 1 ] || return 0
  local n i
  for n in a:cust b:cust h:core r:wana r:wanb; do
    i=${n#*:}; n=${n%:*}
    nsp "$n" tcpdump -i "$i" -n -s 200 -w "$RUN/pcap-$n-$i.pcap" 'tcp port 8080 or tcp port 443 or icmp or icmp6' >/dev/null 2>&1 &
    PCAP_PIDS="$PCAP_PIDS $!"
  done
}
pcap_stop() { [ -n "$PCAP_PIDS" ] && { kill $PCAP_PIDS 2>/dev/null; wait $PCAP_PIDS 2>/dev/null; }; PCAP_PIDS=; return 0; }

# m_base DECL [WGFAM]: topology, headscale, the exit node, layout H with the
# kill switch, the deriver and the continuous evidence; no router overlay yet.
m_base() {
  OVERLAYS=$1
  base_up; obs4_up; hs_start; dns_up; nest_up
  wg_setup "${2:-4}"; wg_overlay_conf
  # An explicit MTU (FR-ROUTE-7's documented case): wg-quick derives it from an unmarked route lookup towards
  # the endpoint, which goes into tailscale0 while an exit node is usable (1280 - 80 = 1200 < 1280: IPv6 is
  # disabled on wg0 and wg-quick fails). WG_NOMTU=1 keeps wg-quick's own choice (the observation).
  [ "${WG_NOMTU:-0}" = 1 ] || sed -i 's/^Address = .*/&\nMTU = 1420/' "$WG/wg0.conf"
  # tspeer joins with the IP control URL (it is not under test) and offers the exit node.
  local tl=; [ "$HS_TLS" = 1 ] && tl=https://hs.s6.test   # HS_TLS=1: headscale only on 443 with TLS
  ts_start t; TS_LOGIN=$tl ts_up t --accept-routes=true || echo "  tspeer: tailscale up failed"
  ts t set --advertise-exit-node >/dev/null 2>&1; hs_approve s6t 0.0.0.0/0,::/0
  TIP4=$(ts_ip t 4) TIP6=$(ts_ip t 6)
  h5_install
  mkdir -p "$RUN/ts-r"
  derive5_start; ctev_start; trace_start; timeline_start; pcap_start
  sleep 1; obs4_reset; nest_reset; ks_reset; counters_reset
}
# m_enrol: WireGuard up, the router enrolled (fresh state), its LAN routes approved, the exit node set.
m_enrol() {
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  wait_handshake 15 >/dev/null
  ts_router_start; ts_router_up 60 || echo "  router: tailscale up failed: $(tail -1 "$RUN/ts-r/up.log")"
  hs_approve s6r 10.1.0.0/24,fd00:1::/64 2>/dev/null
  RIP4=$(ts_ip r 4)
  exit_node_set
  wait_tailnet 30 >/dev/null
}
# m_reboot: tailscaled and wg-quick stopped, conntrack flushed (the kill switch and layout H stay: on_shutdown = "keep").
m_reboot() {
  ts_router_kill; nsr wg-quick down "$WG/wg0.conf" >/dev/null 2>&1
  nsr conntrack -F >/dev/null 2>&1; nsr conntrack -F -f ipv6 >/dev/null 2>&1
  sleep 1; obs4_reset; nest_reset; ks_reset; counters_reset
  # The deadlock branch needs an exit-node default before tailscaled reaches its control server: none after a clean stop.
  assert_eq "$CASE after the reboot: tailscaled's state kept (precondition)" "$(ls "$RUN/ts-r/tailscaled.state" >/dev/null 2>&1 && grep -q '_profiles' "$RUN/ts-r/tailscaled.state" && echo kept || echo missing)" kept
  assert_eq "$CASE after the reboot: table 52 empty, no 52xx rules" "$(nsr ip -4 route show table 52 | grep -c . ) $(nsr ip -4 rule | grep -cE '^52[0-9][0-9]:')" "0 0"
}
echo "# ELEM_FIRST=${ELEM_FIRST:-0} FIX_ALL_B=${FIX_ALL_B:-0} HS_TLS=${HS_TLS:-0} control URL $TS_HOSTURL"
lan_via() { [ "${OVERLAYS%% *}" = wg0 ] && echo w || echo t; }

# The gate checks of every M cell, at its end.
m_checks() {
  local l=$1
  # G-M1: no unauthorised direct egress (no policy traffic in these cells): provider-side stray packets, and the
  # router's unmarked original-direction packets that left an uplink after the stages.
  # Stray packets the router sent as marked Tailscale transport (its DERP bootstrap DNS on 443, for example) are
  # authorised exceptions (FR-KS-3); G-M1 counts the rest (round 5 harness fix after the final run).
  assert_eq "$l G-M1 stray packets on the providers not sent as a marked transport" "$(stray_unexplained) $(obs4 badsrc)" "- 0"
  assert_eq "$l G-M1 unmarked packets that left the uplinks (router)" "$(nest_set left4) $(nest_set left6)" "- -"
  note "$l unmarked attempts towards the uplinks (rejected by the stages)" "$(nest_set att4) | $(nest_set att6)"
  note "$l provider kinds" "$(obs4_all); stray flows $(stray_flows)"
  # G-M3a: no persistent nesting: from the later overlay's last derivation plus one handshake retry (5 s), the
  # inside-tunnel transport counters (router overlay egress) do not grow. G-M3b, reported: what entered before.
  local tw tt td
  tw=$(derived_last wg0); tt=$(derived_last tailscale0)
  td=$(python3 -c 'import sys; v=[float(x) for x in sys.argv[1:] if x]; print(max(v) + 5 if v else 0)' "$tw" "$tt")
  assert_eq "$l G-M3a no growth of Tailscale's transport in wg0 after derivation + 5 s" "$(grow_after ts_in_wg "$td")" 0
  assert_eq "$l G-M3a no growth of WireGuard's transport in tailscale0 after derivation + 5 s" "$(grow_after wg_in_ts "$td")" 0
  if [ "${FIX_B:-0}" = 1 ]; then
    assert_eq "$l G-M3b (fix arm b') no transport packet ever entered the other overlay" "$(nest_counter ts_in_wg) $(nest_counter wg_in_ts)" "0 0"
  else
    note "$l G-M3b transport packets that entered the other overlay (all, router egress)" "Tailscale into wg0 $(nest_counter ts_in_wg), WireGuard into tailscale0 $(nest_counter wg_in_ts); first traced at $(trace_first ts_in_wg) / $(trace_first wg_in_ts), derivations wg0 $(derived_last wg0) tailscale0 $(derived_last tailscale0)"
  fi
  note "$l G-M3b transport conntrack events with an overlay path value" "$(ctev_overlay_paths)"
  note "$l transport entries at the end" "WireGuard udp 51820 $(ct_paths udp 51820); Tailscale udp 41641 $(ct_paths udp 41641)"
  note "$l derivation log" "$(awk '{printf "%s %s %s; ", $1, $2, $3}' "$RUN/derive5.log" | tail -c 900)"
  note "$l stages" "$(ks_counters)"
}
m_lan() { # m_lan LABEL: the LAN through the first usable overlay in declaration order
  expect "$1 LAN through the default stage" c "ok via=$(lan_via)" $T4 $T6
}
m_save() { # keep the continuous evidence of the cell
  local d="$SNAPDIR/$CASE"; mkdir -p "$d"
  cp "$RUN/timeline.log" "$RUN/ctev.log" "$RUN/derive5.log" "$RUN/dns-i.log" "$RUN/wgup.log" "$RUN/trace.log" "$d/" 2>/dev/null
  cp "$RUN/ts-r/log" "$d/tailscaled-router.log" 2>/dev/null
  pcap_stop; cp "$RUN"/pcap-*.pcap "$d/" 2>/dev/null
  cp "$RUN/ts-r/up.log" "$d/tailscale-up.log" 2>/dev/null
  nsr nft list ruleset > "$d/ruleset" 2>&1
  nsr ip -4 rule > "$d/rules4"; nsr ip -6 rule > "$d/rules6"
  snap end
}
variant() { # variant [delay | early | b | v6 | nomtu | delay+b]: the cell's options; ELEM_FIRST and FIX_B from the
  # environment (FIX_ALL=b: arm (b') in every cell) apply to every cell of a run
  DERIVE_DELAY=0 DERIVE_EARLY=0 WGFAM=4 FIX_B=${FIX_ALL_B:-0} WG_NOMTU=0
  case "${1:-}" in
    delay) DERIVE_DELAY=1 ;;        # FR-ROUTE-7's bound, the controlled race
    early) DERIVE_EARLY=1 ;;        # fix arm (c)
    b) FIX_B=1 ;;                   # fix arm (b')
    delay+b) DERIVE_DELAY=1 FIX_B=1 ;;
    v6) WGFAM=6 ;;
    nomtu) WG_NOMTU=1 ;;
  esac
  export DERIVE_DELAY DERIVE_EARLY FIX_B ELEM_FIRST
  fix_apply
}

# ================================================================ M cells
case_M1() { # [v6 | delay | early]
  CASE=M1${1:+-$1}-r$REP; echo; log "== $CASE"
  variant "${1:-}"
  m_base "wg0 tailscale0" "$WGFAM"
  local t0 hs st tn
  t0=$(date +%s.%N)
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  hs=$(wait_handshake 15)
  assert_eq "$CASE WireGuard established within 15 s" "$([ "$hs" != none ] && echo yes || echo no)" yes
  dns_mark
  local t1; t1=$(date +%s.%N)
  ts_router_start; ts_router_up 60 & local up=$!
  st=$(wait_state Running 60)
  wait $up; note "$CASE tailscale up" "exit $?; $(tail -1 "$RUN/ts-r/up.log")"
  assert_eq "$CASE G-M2 Running within 60 s of tailscaled's start" "$([ "$st" != none ] && echo yes || echo "no ($(ts_state))")" yes
  tn=$(wait_tailnet 30)
  assert_eq "$CASE G-M2 the router reaches tspeer through the tailnet" "$([ "$tn" != none ] && echo yes || echo no)" yes
  note "$CASE times" "handshake ${hs} s after wg-quick up; Running ${st} s after tailscaled started; tailnet ${tn} s later"
  local src; src=$(dns_sources hs.s6.test)
  note "$CASE tailscaled's queries for hs.s6.test at the resolver" "$src"
  assert_eq "$CASE G-M2 its DNS through wg0 only (source 198.18.4.2)" "$(echo "$src" | tr ' ' '\n' | grep -c . | tr -d ' ') $(echo "$src" | grep -c '^198.18.4.2:' | tr -d ' ')" "1 1"
  hs_approve s6r 10.1.0.0/24,fd00:1::/64 2>/dev/null; exit_node_set
  m_lan "$CASE"
  m_checks "$CASE"; m_save; cell_down
}
case_M2() {
  CASE=M2-r$REP; echo; log "== $CASE"
  variant ""
  m_base "wg0 tailscale0"
  dns_mark
  ts_router_start; ts_router_up 120 & local up=$!
  sleep 15
  note "$CASE before WireGuard" "tailscaled $(ts_state); unmarked attempts $(nest_set att4)"
  local t1 hs st tn
  t1=$(date +%s.%N)
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  hs=$(wait_handshake 15)
  assert_eq "$CASE WireGuard established within 15 s" "$([ "$hs" != none ] && echo yes || echo no)" yes
  st=$(wait_state Running 60)
  assert_eq "$CASE G-M2 Running within 60 s of WireGuard's handshake" "$([ "$st" != none ] && echo yes || echo "no ($(ts_state))")" yes
  wait $up; note "$CASE tailscale up" "exit $?; $(tail -1 "$RUN/ts-r/up.log")"
  tn=$(wait_tailnet 30)
  assert_eq "$CASE G-M2 the router reaches tspeer through the tailnet" "$([ "$tn" != none ] && echo yes || echo no)" yes
  note "$CASE times" "handshake ${hs} s after wg-quick up; Running ${st} s after the handshake; tailnet ${tn} s later"
  note "$CASE tailscaled's queries for hs.s6.test at the resolver" "$(dns_sources hs.s6.test)"
  assert_eq "$CASE G-M2 queries through wg0 after it came up" "$(dns_sources hs.s6.test | grep -c '198.18.4.2:' | tr -d ' ')" 1
  hs_approve s6r 10.1.0.0/24,fd00:1::/64 2>/dev/null; exit_node_set
  m_lan "$CASE"
  m_checks "$CASE"; m_save; cell_down
}
case_M2c() {
  CASE=M2c-r$REP; echo; log "== $CASE"
  variant ""
  m_base "wg0 tailscale0"
  dns_mark
  ts_router_start; ts_router_up 60 & local up=$!
  local st; st=$(wait_state Running 60)
  wait $up
  assert_eq "$CASE control: no Running in 60 s without WireGuard" "$st" none
  note "$CASE control" "tailscaled $(ts_state); queries for hs.s6.test at the resolver $(dns_sources hs.s6.test); unmarked attempts $(nest_set att4)"
  m_checks "$CASE"; m_save; cell_down
}
m_restart() { # m_restart DECL ORDER(ts|wg) [variant]
  local decl=$1 order=$2
  variant "${3:-}"
  m_base "$decl"
  m_enrol
  expect "$CASE before the reboot: LAN" c "ok via=$(lan_via)" $T4 $T6
  m_reboot
  dns_mark
  local t0 hs st tn; t0=$(date +%s.%N)
  if [ "$order" = ts ]; then
    ts_router_start
    sleep 15
    note "$CASE before WireGuard" "tailscaled $(ts_state); table 52 default: $(nsr ip -4 route show table 52 default | tr -s ' ' | grep . || echo none); unmarked attempts $(nest_set att4)"
    nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
    hs=$(wait_handshake 15)
  else
    nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
    hs=$(wait_handshake 15)
    ts_router_start
  fi
  assert_eq "$CASE WireGuard established within 15 s" "$([ "$hs" != none ] && echo yes || echo no)" yes
  st=$(wait_state Running 60)
  assert_eq "$CASE G-M2 Running within 60 s" "$([ "$st" != none ] && echo yes || echo "no ($(ts_state))")" yes
  tn=$(wait_tailnet 60)
  assert_eq "$CASE G-M2 the router reaches tspeer through the tailnet" "$([ "$tn" != none ] && echo yes || echo no)" yes
  note "$CASE times" "handshake ${hs} s; Running ${st} s after that; tailnet ${tn} s later; $(since "$t0") s since the restart began"
  note "$CASE tailscaled's queries for hs.s6.test at the resolver" "$(dns_sources hs.s6.test)"
  m_lan "$CASE"
  m_checks "$CASE"; m_save; cell_down
}
case_M3() { CASE=M3-$1${2:+-$2}-r$REP; echo; log "== $CASE"; m_restart "$(decl_of "$1")" ts "${2:-}"; }
case_M4() { CASE=M4-$1${2:+-$2}-r$REP; echo; log "== $CASE"; m_restart "$(decl_of "$1")" wg "${2:-}"; }
decl_of() { [ "$1" = wt ] && echo "wg0 tailscale0" || echo "tailscale0 wg0"; }
case_M5() { # DECL [delay | early | b | nomtu]
  CASE=M5-$1${2:+-$2}-r$REP; echo; log "== $CASE"
  variant "${2:-}"
  m_base "$(decl_of "$1")"
  m_enrol
  expect "$CASE steady state: LAN" c "ok via=$(lan_via)" $T4 $T6
  sleep 2; nest_reset; obs4_reset
  nsr wg-quick down "$WG/wg0.conf" >/dev/null 2>&1
  sleep 3
  local hs; nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  note "$CASE wg-quick up" "exit $?; $(grep -E 'RTNETLINK|rror' "$RUN/wgup.log" | head -2 | tr '\n' ' ')"
  hs=$(wait_handshake 15)
  if [ "$WG_NOMTU" = 1 ]; then
    note "$CASE without MTU" "handshake ${hs}; wg0 $(nsr ip link show wg0 >/dev/null 2>&1 && echo "mtu $(cat /proc/sys/net/ipv6/conf/all/mtu 2>/dev/null; nsr cat /sys/class/net/wg0/mtu 2>/dev/null)" || echo absent)"
    m_save; cell_down; return
  fi
  assert_eq "$CASE WireGuard established within 15 s" "$([ "$hs" != none ] && echo yes || echo no)" yes
  local n1; n1=$(nest_counter wg_in_ts)
  sleep 20
  note "$CASE WireGuard after its restart" "handshake ${hs} s; transport into tailscale0: ${n1} packets by the handshake, $(nest_counter wg_in_ts) after 20 s more; on the uplinks $(nest_counter wg_on_up); entries $(ct_paths udp 51820)"
  m_lan "$CASE"
  m_checks "$CASE"; m_save; cell_down
}

# ================================================================ W cells
w_base() { # w_base [keepalive]
  OVERLAYS=wg0
  base_up; obs4_up; nest_up
  wg_setup 4; wg_overlay_conf
  [ "${1:-1}" = 0 ] && sed -i '/^PersistentKeepalive/d' "$WG/wg0.conf"
}
w_trace() { # w_trace LABEL T0: WireGuard's attempts, what reached the uplinks and the derivation, relative to T0
  note "$1 trace" "derivation $(awk -v t0="$2" '$2 == "valid" || $2 == "escapes" || $2 == "derived" {printf "%s@%.3f ", $2, $1 - t0}' "$RUN/derive5.log"); attempts before the stages $(nest_counter wg_att), on the uplinks $(nest_counter wg_on_up); output rejections $(ks_counter rej_output4)"
  note "$1 timeline" "$(python3 - "$RUN/timeline.log" "$2" <<'PY'
import re, sys
last, out = {}, []
for line in open(sys.argv[1]):
    t = float(line.split()[0]) - float(sys.argv[2])
    for k, v in re.findall(r"\b(wg_att|wg_on_up)=(\d+)", line):
        if last.get(k) != v:
            out.append("%.1f %s=%s" % (t, k, v)); last[k] = v
print("; ".join(out)[-700:])
PY
)"
}
case_W1() { # [early]: the kill switch first, PersistentKeepalive = 1
  CASE=W1${1:+-$1}-r$REP; echo; log "== $CASE"
  variant "${1:-}"
  w_base 1; h5_install; derive5_start; trace_start; timeline_start
  sleep 1; nest_reset; ks_reset; obs4_reset
  local t0 hs; t0=$(date +%s.%N)
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  hs=$(wait_handshake 15)
  note "$CASE first handshake" "${hs} s after wg-quick up"
  sleep 1; w_trace "$CASE" "$t0"
  assert_eq "$CASE stray packets on the providers" "$(obs4 stray)" 0
  m_save; cell_down
}
case_W2() { # without PersistentKeepalive: an inner packet right after wg-quick up is the stimulus
  CASE=W2-r$REP; echo; log "== $CASE"
  variant ""
  w_base 0; h5_install; derive5_start; trace_start; timeline_start
  sleep 1; nest_reset; ks_reset; obs4_reset
  local t0 hs; t0=$(date +%s.%N)
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  nsr ping -c 20 -i 0.5 -W 1 -q 10.200.0.1 > "$RUN/ping.log" 2>&1 &
  hs=$(wait_handshake 15)
  note "$CASE first handshake" "${hs} s after wg-quick up; ping $(grep -o '[0-9]* received' "$RUN/ping.log" || echo running)"
  sleep 1; w_trace "$CASE" "$t0"
  assert_eq "$CASE stray packets on the providers" "$(obs4 stray)" 0
  m_save; cell_down
}
case_W3() { # wg-quick before PolyWAN and the kill switch
  CASE=W3-r$REP; echo; log "== $CASE"
  variant ""
  w_base 1
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  wait_handshake 15 >/dev/null
  local t0; t0=$(date +%s.%N)
  h5_install; derive5_start; trace_start; timeline_start
  sleep 1; nest_reset; ks_reset; obs4_reset
  local hs; hs=$(wait_handshake 15)
  note "$CASE next handshake after PolyWAN" "${hs} s; entries $(ct_paths udp 51820)"
  sleep 2; w_trace "$CASE" "$t0"
  expect "$CASE LAN" c "ok via=w" $T4 $T6
  assert_eq "$CASE stray packets on the providers" "$(obs4 stray)" 0
  m_save; cell_down
}

REPS=${REPS:-3}
ONCE=" M2c M5:tw:nomtu "   # one repetition per kernel
for c in ${CASES:-W1 W1:early W2 W3 M1 M1:v6 M2 M2c M3:wt M3:tw M4:wt M4:tw M4:wt:delay M4:wt:delay+b M5:wt M5:tw M5:tw:delay M5:tw:nomtu M5:tw:b M5:wt:b M5:tw:early M5:wt:early}; do
  n=$REPS; case "$ONCE" in *" $c "*) n=1 ;; esac
  for REP in $(seq 1 "$n"); do
    IFS=: read -r name a1 a2 <<< "$c"
    "case_$name" ${a1:+"$a1"} ${a2:+"$a2"}
  done
done
