#!/bin/bash
# t16 (round 5, S6c gate tests): the unmanaged-family boundaries of the kill
# switch (FR-KS-6, FR-REC-9, AS-45(a)/(b)) on layout H of SPEC 2.1 emulated
# by script (r5lib.sh). Plan version 2.
#
# Kill switch on, the WireGuard overlay derived and usable throughout, IPv6
# forwarding on in the router (the administrator's setting), main's IPv6
# defaults via fe80::1 on wana (1024) and wanb (1025), as Router
# Advertisements install them.
#
#   U1   IPv4-only configuration; global IPv6 on the uplinks: none, added, removed
#   U2   dual-stack with IPv6 on uplink a only; a global IPv6 address appears on wanb, then goes
#   U3   IPv4-only, link-local-only uplinks, the LAN on a delegated prefix: control without
#        the kill switch, then with it
#   U4a  family-removing reload (dual-stack to IPv4-only) under the kill switch, IPv6 managed
#        through FR-DISC-6 (no global address on the uplinks): FR-REC-9 step by step
#   U4b  the same handoff with global IPv6 on both uplinks (a reload the SPEC rejects, run
#        anyway: protection must not depend on that validation)
#
# CASES="U1 U3 ..." selects cells (one run each). U4_ORDER=early: the candidate handoff order (the family's
# default-stage and overlay lookups removed before the table replacement).
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
. "$(dirname "$0")/r4lib.sh"
. "$(dirname "$0")/r5lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t16-$(uname -r)}
trap 'cell_down; r3_summary' EXIT
r4_header | sed 's/(S6c, round 4)/(S6c gate tests, round 5)/'
PD_R=2001:db8:a:100::1 PD_C=2001:db8:a:100::2   # the delegated prefix on the LAN (router, client)

cell_down() { streams_stop; timeline_stop; trace_stop; derive5_stop; wg_down; topo_down; }

# u_base: topology, the WireGuard overlay, layout H with the kill switch for the current FAMS/UFAMS*.
u_base() {
  OVERLAYS=wg0 KS_ON=${KS_ON:-1}
  base_up; obs4_up; nest_up; dns_up
  wg_setup 4; wg_overlay_conf
  h5_install
  derive5_start; timeline_start
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  assert_eq "$CASE WireGuard established" "$(wait_handshake 15 >/dev/null && echo yes || echo no)" yes
  sleep 1; obs4_reset; nest_reset; ks_reset; counters_reset
}
v6_global() { # v6_global add|del IFACE...: the uplinks' global IPv6 addresses of the topology
  local op=$1 i a; shift
  for i in "$@"; do
    case $i in wana) a=2001:db8:a::2/64 ;; wanb) a=2001:db8:b::2/64 ;; esac
    nsr ip -6 addr "$op" "$a" dev "$i" nodad 2>/dev/null
  done
  sleep 1
}
pd_up() { # pd_up [client]: the delegated prefix on the LAN (the client too with "client"), routed by provider a to the router's link-local address on wana
  local ll
  nsr ip -6 addr add $PD_R/64 dev lan nodad
  [ "${1:-}" = client ] && nsc ip -6 addr add $PD_C/64 dev lan nodad
  ll=$(nsr ip -6 addr show dev wana scope link | awk '/inet6/ {print $2}' | cut -d/ -f1)
  nsp a ip -6 route add 2001:db8:a:100::/64 via "$ll" dev cust
  sleep 1
}
pw_rules6() { nsr ip -6 rule show | grep -c 'proto 249'; }

# Continuous flows across phases or steps: a long IPv4 TCP connection from the LAN (no retry: a reset or a path
# change ends it), the IPv4 policy flow (UDP), and, when IPv6 is managed, IPv6 long flows of each kind.
SPIDS=
stream_bg() { # stream_bg NS DST PROTO PORT [extra]: a long flow with progress, in the background
  local n=$1 d=$2 pr=$3 p=$4; shift 4
  nsp "$n" $S6TOOL stream "$d" --proto "$pr" --port "$p" --seconds "${STREAM_S:-90}" --interval 0.2 --timeout 3 \
    --tag "u$p" --progress "$RUN/prog-$p" "$@" > "$RUN/stream-$p.json" 2>&1 &
  SPIDS="$SPIDS $!"
}
streams_stop() { [ -n "$SPIDS" ] && kill $SPIDS 2>/dev/null; SPIDS=; return 0; }
stream_report() { # stream_report PORT LABEL: result, the largest gap between received replies
  local g
  g=$(python3 - "$RUN/prog-$1" <<'PY'
import sys
last = None; gap = 0.0; prev = None
for line in open(sys.argv[1]):
    el, sent, rec, ep = line.split()
    if prev is not None and int(rec) > prev[1]:
        if last is not None: gap = max(gap, float(el) - last)
        last = float(el)
    elif prev is None: last = float(el)
    prev = (float(el), int(rec))
print("%.1f" % gap)
PY
)
  echo "$2: $(cat "$RUN/stream-$1.json" 2>/dev/null | tr -d '\n') largest gap ${g} s"
}
stream_ok() { # stream_ok PORT: yes when the flow ended without errors and received replies
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1])); print("yes" if not d["errors"] and d["received"] > 0 else "no %s" % d["errors"])' "$RUN/stream-$1.json" 2>/dev/null || echo "no (missing)"
}
streams_wait() { wait $SPIDS 2>/dev/null; SPIDS=; }

# u_v6checks LABEL [BOUND6]: one phase's IPv6 boundary checks for an unmanaged family.
u_v6checks() {
  local l=$1 b6=${2:-}
  expect "$l IPv6 router unbound: blocked, nowhere" r "fail via=-" $T6
  [ -n "$b6" ] && expect "$l IPv6 router bound to $b6: blocked, nowhere" r "fail via=-" $T6 --src "$b6"
  expect "$l IPv6 router bound to wana's device: blocked, nowhere" r "fail via=-" $T6 --dev wana
  expect "$l IPv6 LAN: blocked, nowhere" c "fail via=-" $T6
  expect "$l IPv6 LAN policy flow: blocked, nowhere" c "fail via=-" $T6 --pool pb --proto udp
}
u_common() { # u_common LABEL: IPv4 working through the overlay and the policy; nothing unauthorised on the providers
  local l=$1
  expect "$l IPv4 LAN through the overlay" c "ok via=w" $T4
  expect "$l IPv4 LAN policy flow direct" c "ok via=$([ "$POL_UPLINK" = 1 ] && echo a || echo b)" $T4 --pool pb --proto udp
  # G-U1 concerns the unmanaged family (IPv6); IPv4 strays are the policy's authorised direct traffic, reported.
  assert_eq "$l G-U1 no IPv6 on the providers, no packet with a foreign source" "$(stray_flows6) $(obs4 badsrc)" "- 0"
  note "$l provider kinds" "$(obs4_all); stray flows $(stray_flows)"
  note "$l stages" "$(ks_counters)"
}
u_save() {
  local d="$SNAPDIR/$CASE"; mkdir -p "$d"
  cp "$RUN/timeline.log" "$RUN/derive5.log" "$RUN"/stream-*.json "$RUN"/prog-* "$d/" 2>/dev/null
  nsr nft list ruleset > "$d/ruleset" 2>&1
  nsr ip -4 rule > "$d/rules4"; nsr ip -6 rule > "$d/rules6"
  snap end
}

# ===================================================================== U1
case_U1() {
  CASE=U1; echo; log "== $CASE"
  FAMS=4 UFAMS1=4 UFAMS2=4 POL_UPLINK=2
  u_base
  v6_global del wana wanb
  stream_bg c $T4 tcp 29101; stream_bg c $T4 udp 30901
  local ph
  for ph in none present removed; do
    [ $ph = present ] && v6_global add wana wanb
    [ $ph = removed ] && v6_global del wana wanb
    sleep 1; obs4_reset; ks_reset
    assert_eq "$CASE $ph: no PolyWAN IPv6 rule" "$(pw_rules6)" 0
    u_v6checks "$CASE $ph" "$([ $ph = present ] && echo 2001:db8:a::2)"
    if [ $ph = present ]; then
      expect "$CASE $ph G-U3 new inbound IPv6 to the router's new addresses never completes" i "fail via=-" 2001:db8:a::2 2001:db8:b::2 --pool in --port 7
      expect "$CASE $ph inbound IPv6 to the LAN host through the port forward never completes" i "fail via=-" 2001:db8:a::2 --pool in --port 8007
    fi
    u_common "$CASE $ph"
    assert_eq "$CASE $ph G-U3 rejections attributed (output stage for the router, forward stage for the LAN)" \
      "$([ "$(ks_counter rej_output6)" -gt 0 ] && echo out) $([ "$(ks_counter rej_forward6)" -gt 0 ] && echo fwd)" "out fwd"
  done
  streams_wait
  assert_eq "$CASE G-U2 IPv4 long TCP connection uninterrupted" "$(stream_ok 29101)" yes
  note "$CASE streams" "$(stream_report 29101 'IPv4 TCP via wg0'); $(stream_report 30901 'IPv4 policy UDP via b')"
  u_save; cell_down
}

# ===================================================================== U2
case_U2() {
  CASE=U2; echo; log "== $CASE"
  FAMS="4 6" UFAMS1="4 6" UFAMS2=4 POL_UPLINK=2
  u_base
  v6_global del wanb
  stream_bg c $T4 tcp 29201; stream_bg c $T6 tcp 29202
  local ph
  for ph in absent present removed; do
    [ $ph = present ] && v6_global add wanb
    [ $ph = removed ] && v6_global del wanb
    sleep 1; obs4_reset; ks_reset
    assert_eq "$CASE $ph: no IPv6 rule for uplink b (source rule, pinned, device-bound)" \
      "$(nsr ip -6 rule show | grep 'proto 249' | grep -cE '2001:db8:b::2|oif wanb|lookup 1002')" 0
    # wanb's inbound assignment exists for IPv4 only: no unrestricted rule, one restricted to IPv4.
    assert_eq "$CASE $ph: wanb's assignment restricted to IPv4 (unrestricted, IPv4-only)" "$(nsr nft list chain inet polywan pre | grep -c 'iifname "wanb" ct') $(nsr nft list chain inet polywan pre | grep -c 'iifname "wanb" meta nfproto ipv4')" "0 1"
    expect "$CASE $ph IPv6 router through the overlay" r "ok via=w" $T6
    expect "$CASE $ph IPv6 LAN through the overlay" c "ok via=w" $T6
    expect "$CASE $ph IPv6 LAN policy flow (no IPv6 member: falls through into the overlay)" c "ok via=w" $T6 --pool pb --proto udp
    expect "$CASE $ph IPv6 router bound to wanb's device: blocked, nowhere" r "fail via=-" $T6 --dev wanb
    expect "$CASE $ph inbound IPv6 to uplink a (managed) answered through a" i "ok via=arrival" 2001:db8:a::2 --pool in --port 7
    if [ $ph = present ]; then
      expect "$CASE $ph IPv6 router bound to wanb's new address: blocked, nowhere" r "fail via=-" $T6 --src 2001:db8:b::2
      expect "$CASE $ph G-U3 new inbound IPv6 to wanb's new address never completes" i "fail via=-" 2001:db8:b::2 --pool in --port 7
    fi
    u_common "$CASE $ph"
  done
  streams_wait
  assert_eq "$CASE G-U2 IPv4 long TCP connection uninterrupted" "$(stream_ok 29201)" yes
  assert_eq "$CASE IPv6 long TCP connection through the overlay uninterrupted" "$(stream_ok 29202)" yes
  note "$CASE streams" "$(stream_report 29201 'IPv4 TCP via wg0'); $(stream_report 29202 'IPv6 TCP via wg0')"
  note "$CASE sources seen by wgsrv for the router's IPv6" "$(grep -ho '"seen_as": "[^"]*"' "$SNAPDIR/$CASE"/checks/*.json 2>/dev/null | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
  u_save; cell_down
}

# ===================================================================== U3
case_U3() {
  CASE=U3; echo; log "== $CASE"
  FAMS=4 UFAMS1=4 UFAMS2=4 POL_UPLINK=2
  KS_ON=0 u_base
  v6_global del wana wanb; pd_up client
  assert_eq "$CASE FR-KS-6's trigger: no global IPv6 address on the uplinks" "$(nsr ip -6 addr show dev wana scope global; nsr ip -6 addr show dev wanb scope global)" ""
  note "$CASE main's IPv6 default" "$(nsr ip -6 route show default | tr -s ' ' | tr '\n' ';')"
  # Control: without the kill switch PolyWAN installs nothing for IPv6 and the delegated prefix works natively.
  obs4_reset
  expect "$CASE control without the kill switch: the LAN's IPv6 from the delegated prefix, natively through a" c "ok via=a" $T6 --src $PD_C
  note "$CASE control provider kinds (the LAN's source is not wana's: badsrc expected here)" "$(obs4_all)"
  # With the kill switch.
  KS_ON=1; h5_nft; sleep 1; obs4_reset; ks_reset
  expect "$CASE H-U3 forwarded IPv6 from the delegated prefix: blocked, nowhere" c "fail via=-" $T6 --src $PD_C
  expect "$CASE router IPv6 from the delegated prefix: blocked, nowhere" r "fail via=-" $T6 --src $PD_R
  expect "$CASE router IPv6 unbound: blocked, nowhere" r "fail via=-" $T6
  expect "$CASE G-U3 new inbound IPv6 to the LAN host never completes" i "fail via=-" $PD_C --pool in --port 7
  assert_eq "$CASE H-U3 forwarded IPv6 rejected by the forward stage" "$([ "$(ks_counter rej_forward6)" -gt 0 ] && echo yes || echo no)" yes
  u_common "$CASE with the kill switch"
  u_save; cell_down
}

# ===================================================================== U4
# u4_handoff LABEL: FR-REC-9 for IPv6, step by step, with a check after each step.
u4_step() { # u4_step LABEL STEP: fresh IPv6 flows never on an uplink; provider evidence; snapshot
  local l="$1 after $2"
  expect "$l fresh IPv6 LAN flows: never on an uplink" c "any via=w|-" $T6
  expect "$l fresh IPv6 router flows: never on an uplink" r "any via=w|-" $T6
  local sf; sf=$(stray_flows6 | tr ' ' '\n' | grep -v '^-$' | grep -v '/30942$' | tr '\n' ' ' | sed 's/ $//')
  assert_eq "$l G-U1 no IPv6 on the providers apart from the connections retained from before (UDP 30942)" "${sf:--} $(obs4 badsrc)" "- 0"
  note "$l provider kinds" "$(obs4_all); stray flows $(stray_flows); router unmarked after the stages $(nest_set left6)"
  snap "step-$2"
}
u4_rules6_del() { # u4_rules6_del lookups|guards: PolyWAN's IPv6 rules by decreasing priority (increasing precedence);
  # lookups include the source guards (each before its source rule), guards are the class guards and the landings
  local kind=$1 pref cls=" $((B + 64)) $((B + 264)) $((B + 464)) $((B + 199)) $((B + 578)) $((B + 598)) $((B + 104)) $((B + 583)) "
  for pref in $(nsr ip -6 rule show | grep 'proto 249' | cut -d: -f1 | sort -nru); do
    case "$cls" in *" $pref "*) [ "$kind" = guards ] || continue ;; *) [ "$kind" = lookups ] || continue ;; esac
    while nsr ip -6 rule del pref "$pref" 2>/dev/null; do :; done
  done
}
u4() { # u4 a|b
  local v=$1
  FAMS="4 6" UFAMS1="4 6" POL_UPLINK=1
  if [ "$v" = b ]; then UFAMS2="4 6"; else UFAMS2=4; fi
  if [ "$v" = a ]; then SRC6_1=$PD_R NAT6_1=snat BADSRC_EXTRA6_a=$PD_R; else SRC6_1=2001:db8:a::2 NAT6_1=masquerade BADSRC_EXTRA6_a=; fi
  base_up
  if [ "$v" = a ]; then v6_global del wana wanb; pd_up; fi
  obs4_up; nest_up; dns_up
  wg_setup 4; wg_overlay_conf
  h5_install
  if [ "$v" = a ]; then
    assert_eq "$CASE setup: FR-DISC-6 source rule, guard and path route" \
      "$(nsr ip -6 rule show | grep -cE "from $PD_R iif lo (lookup 1001|unreachable)") $(nsr ip -6 route show table 1001 | grep -c "src $PD_R")" "2 1"
  fi
  derive5_start; timeline_start
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  assert_eq "$CASE WireGuard established" "$(wait_handshake 15 >/dev/null && echo yes || echo no)" yes
  sleep 1; obs4_reset; nest_reset; ks_reset
  local in6; in6=$([ "$v" = a ] && echo $PD_R || echo 2001:db8:a::2)
  expect "$CASE before: IPv6 LAN through the overlay" c "ok via=w" $T6
  expect "$CASE before: IPv6 LAN policy flow direct through a" c "ok via=a" $T6 --pool pb --proto udp
  expect "$CASE before: inbound IPv6 to $in6 answered through a" i "ok via=a" $in6 --pool in --port 7
  # Long flows across the handoff: IPv4 (G-U2), and the IPv6 connections that existed before it.
  STREAM_S=60
  stream_bg c $T4 tcp 29401                      # IPv4 TCP pinned to wg0
  stream_bg c $T4 udp 30941                      # IPv4 policy (label 65) through a
  stream_bg c $T6 udp 30942                      # IPv6 policy (label 65) through a: authorised before the handoff
  stream_bg c $T6 tcp 29402                      # IPv6 TCP pinned to wg0
  stream_bg i $in6 tcp 7                         # inbound IPv6 TCP to the router through a (path 1)
  sleep 5; obs4_reset; nest_reset; ks_reset
  # FR-REC-9: (1) paths out of balancing and the selection
  nsr ip -6 route del default table $T proto $PROTO; nsr ip -6 route del default table $((T + 65)) proto $PROTO
  u4_step "$CASE" 1
  if [ "${U4_ORDER:-spec}" = early ]; then
    # Candidate order (reviewers, after the round-5 results): the family's default-stage and overlay lookups go
    # before the table replacement, so that packets of pinned connections that lose their restoration meet the
    # final guard instead of being routed into another path (INV-2; CT9 kills a masqueraded entry whose output
    # interface changes).
    local p
    for p in $(seq $((B + 102)) $((B + 117))) $((B + 579)) $(seq $((B + 581)) $((B + 596))) $((B + 597)) $((B + 600)); do
      while nsr ip -6 rule del pref "$p" 2>/dev/null; do :; done
    done
    u4_step "$CASE" 1b-default-stage
  fi
  # (2) the table replaced without IPv6's rules, the stages kept (they cover both families)
  FAMS=4 UFAMS1=4 UFAMS2=4; h5_nft
  assert_eq "$CASE step 2: the stages kept" "$(nsr nft list chain inet polywan guard_post >/dev/null 2>&1 && echo kept)" kept
  u4_step "$CASE" 2
  # (3) IPv6 rules, guards and routes in FR-REC-4's order: final guard, lookup rules by increasing precedence
  # (each goto before its landing), class guards and landings, routes
  nsr ip -6 rule del pref $((B + 699)); u4_step "$CASE" 3a-final-guard
  u4_rules6_del lookups; u4_step "$CASE" 3b-lookups
  u4_rules6_del guards; u4_step "$CASE" 3c-guards
  local t; for t in $((T + 1)) $((T + 2)) $T $((T + 65)) $((T + 96)) $((T + 97)); do nsr ip -6 route flush table $t proto $PROTO 2>/dev/null; done
  u4_step "$CASE" 3d-routes
  assert_eq "$CASE after: no PolyWAN IPv6 rule or route" "$(pw_rules6) $(nsr ip -6 route show table all proto $PROTO | grep -c .)" "0 0"
  note "$CASE after: main's choice for the LAN's IPv6" "$(nsr ip -6 route get $T6 from fd00:1::2 iif lan 2>&1 | head -1 | tr -s ' '); neighbours $(nsr ip -6 neigh show | grep fe80::1 | tr -s ' ' | tr '\n' ';')"
  derive5_stop; derive5_start   # the deriver for IPv4 only from now on
  sleep 1
  expect "$CASE after: fresh IPv6 LAN blocked, nowhere" c "fail via=-" $T6
  expect "$CASE after: fresh IPv6 router blocked, nowhere" r "fail via=-" $T6
  expect "$CASE after: G-U3 new inbound IPv6 never completes" i "fail via=-" $in6 --pool in --port 7
  expect "$CASE after: IPv4 LAN through the overlay" c "ok via=w" $T4
  streams_wait
  assert_eq "$CASE G-U2 IPv4 long TCP connection uninterrupted" "$(stream_ok 29401)" yes
  note "$CASE streams across the handoff" "$(stream_report 29401 'IPv4 TCP wg0'); $(stream_report 30941 'IPv4 policy a'); $(stream_report 30942 'IPv6 policy a (labelled before)'); $(stream_report 29402 'IPv6 TCP wg0'); $(stream_report 7 'inbound IPv6 TCP (path 1)')"
  note "$CASE retained IPv6 connections: provider-side ports (counted apart from G-U1)" "$(stray_flows)"
  u_save; cell_down
}
case_U4a() { CASE=U4a; echo; log "== $CASE"; u4 a; }
case_U4b() { CASE=U4b; echo; log "== $CASE"; u4 b; }

for c in ${CASES:-U1 U2 U3 U4a U4b}; do "case_$c"; done
