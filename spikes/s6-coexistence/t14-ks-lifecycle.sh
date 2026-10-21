#!/bin/bash
# t14 (S6c, round 4): the kill-switch filter across lifecycle events,
# emulated on PolyWAN 2.0.0 (r4lib.sh). These are emulated 2.1 sequences:
# in 2.1 the filter and the path assignment live in inet polywan, replaced
# atomically; here they are separate tables that 2.0 never touches, and the
# overlay rules (protocol 0, inside PolyWAN's range) must be removed before a
# 2.0 start (FR-ROUTE-6) and added back after it.
#
#   boot:event / boot:tick   PolyWAN, the overlay rules and the filter first,
#                            no transport known, then wg-quick up (IP
#                            endpoint): LAN flows before, derivation time and
#                            first handshake (event-driven re-derivation
#                            asserted, the 10 s tick observed)
#   nofwmark                 a wg-quick file without FwMark: derivation
#                            never succeeds, nothing on the uplinks
#   ts-restart               Tailscale with an exit node under the filter,
#                            tailscaled restarted: time to Running and to a
#                            flow through the exit node; does its control
#                            traffic pass as transport
#   ts-cold, ts-cold:noks    a cold Tailscale start with a hostname control
#                            URL (hs.s6.test), fresh state, its resolver
#                            reached only through the uplinks; with the
#                            filter, then without it (control), then with
#                            an IP control URL under the filter; unmarked
#                            router packets on the uplinks are recorded
#   crash                    PolyWAN SIGKILL and restart under continuous
#                            flows, the filter and path tables kept
#   stop:cleanup, stop:cleanup-kept, stop:keep
#                            clean stop with on_shutdown cleanup (the filter
#                            removed, or kept) and with keep: observed
#   delete:event / delete:tick  third-party deletion of the filter table
#                            (three times at different offsets with event-
#                            driven repair, once with the tick), of the
#                            overlay default and of B + 203, under dense
#                            flows; repair latency and content asserted
#   external                 firewall.mode = "external", the exported ruleset
#                            and the filter loaded by the administrator; then
#                            without the filter
#   removal                  the overlay removed while wg0 stays up
#   unmanaged                an IPv4-only configuration with global IPv6 on
#                            the uplinks; traffic bound to wanx (undeclared)
#
# CASES, e.g. "boot:event crash"; default: all of them.
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
. "$(dirname "$0")/r4lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t14-$(uname -r)}
trap 'derive_stop; repair_stop; pw_stop; topo_down; r3_summary' EXIT
export PW_ROUTING_EXTRA='reconcile_interval = "10s"'
r4_header
SPIDS=
RIP4= RIP6= TIP4= TIP6=

streams() { # streams BASE SECONDS: TCP (retrying with fresh connections), UDP and one-way UDP from the LAN and the router
  # TCP and UDP to ports BASE..BASE+7 (both families), one-way UDP (IPv4) to 29950 + BASE % 50 and the next port.
  # STREAM_INTERVAL: seconds between packets (default 0.2).
  local p=$1 s=$2 n d pr r o=$((29950 + $1 % 50)) iv=${STREAM_INTERVAL:-0.2}
  for n in c r; do for d in $T4 $T6; do for pr in tcp udp; do
    r=; [ $pr = tcp ] && r=--retry
    nsp $n $S6TOOL stream "$d" --proto $pr --port $p --seconds "$s" --interval "$iv" --tag "s$p" $r > "$RUN/stream-$p.json" 2>&1 &
    SPIDS="$SPIDS $!"; p=$((p + 1))
  done; done; done
  for n in c r; do
    nsp $n $S6TOOL stream $T4 --proto udp --port $o --seconds "$s" --interval "$iv" --tag "o$o" > "$RUN/stream-$o.json" 2>&1 &
    SPIDS="$SPIDS $!"; o=$((o + 1))
  done
}
streams_all() { # streams_all BASE: the report of every flow of streams BASE
  local o=$((29950 + $1 % 50))
  streams_report "$1" 8
  streams_report "$o" 2
}
established() { # established BASE: TCP ports BASE, BASE+2, BASE+4, BASE+6 with an ESTABLISHED conntrack entry, as y/n
  local p
  for p in $1 $(($1 + 2)) $(($1 + 4)) $(($1 + 6)); do
    { nsr conntrack -L -p tcp --dport $p 2>/dev/null; nsr conntrack -L -f ipv6 -p tcp --dport $p 2>/dev/null; } | grep -q ESTABLISHED && echo -n y || echo -n n
  done
}
streams_report() { local p; for p in $(seq "$1" $(($1 + ${2:-8} - 1))); do echo "    $p: $(cat "$RUN/stream-$p.json" 2>/dev/null)"; done; }
streams_wait() { wait $SPIDS 2>/dev/null; SPIDS=; }
control_pkts() { local x y; x=$(counter_of a hs_control) y=$(counter_of b hs_control); echo $(( ${x:-0} + ${y:-0} )); }
handshake_age() { nsr wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}'; }
ov_rules_del() { local f; for f in 4 6; do nsr ip -$f rule del pref $OV_BYPASS 2>/dev/null; nsr ip -$f rule del pref $OV_DEFAULT 2>/dev/null; done; path_rules_del $WG_ID; }
ov_rules_add() { ov_add P 51820 $WG_SEL > /dev/null; local f; for f in 4 6; do nsr ip -$f rule add pref $((B + 200 + WG_ID)) fwmark "$(enc $WG_ID)/$MASK" lookup 51820; done; }

# setup [noks]: one WireGuard overlay with layout P, path assignment and the filter.
setup() {
  base_up; obs4_up
  wg_setup 4; wg_overlay_conf
  pw_config $MASK "${PW_EXTRA:-}"
  [ -n "${PW_SHUTDOWN:-}" ] && sed -i "s/^on_shutdown = .*/on_shutdown = \"$PW_SHUTDOWN\"/" "$PW/config.toml"
  pw_start; wg_up
  ov_add P 51820 $WG_SEL > /dev/null
  KS_TRANSPORTS=$WG_TR
  path_install wg0:$WG_ID:51820
  [ "${1:-}" = noks ] || ks_install
  sleep 2
}
teardown() { derive_stop; repair_stop; pw_stop; wg_down; }

# ================================================================== boot
case_boot() {
  local mode=$1
  CASE=boot-$mode; echo; log "== $CASE"
  base_up; obs4_up
  wg_setup 4; wg_overlay_conf
  pw_config $MASK
  pw_start
  ov_add P 51820 $WG_SEL > /dev/null
  KS_TRANSPORTS=
  path_install wg0:$WG_ID:51820
  ks_install
  derive_wg_watch "$mode"
  sleep 1; obs4_reset
  expect "$CASE before the overlay exists: LAN" c "fail via=-" $T4 $T6
  expect "$CASE before the overlay exists: router" r "fail via=-" $T4 $T6
  assert_eq "$CASE before the overlay exists: stray packets on the providers" "$(obs4 stray)" 0
  local t0 i h=0 dt=-
  t0=$(date +%s.%N)
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  for i in $(seq 1 120); do
    h=$(handshake_age); [ -n "$h" ] && [ "$h" != 0 ] && break; sleep 0.25
  done
  [ -s "$RUN/derive.log" ] && dt=$(awk -v t0="$t0" 'NR==1{printf "%.2f", $1 - t0}' "$RUN/derive.log")
  local hs
  # WireGuard's handshake time has whole-second resolution: the difference is reported in whole seconds (rounded).
  hs=$(python3 -c 'import sys; print("%d" % round(float(sys.argv[2]) - float(sys.argv[1])) if sys.argv[2] not in ("", "0") else "none")' "$t0" "${h:-0}")
  note "$CASE wg-quick up" "selector derived after ${dt} s, first handshake after about ${hs} s; filter counters $(ks_counters)"
  if [ "$mode" = event ]; then
    assert_eq "$CASE handshake within 10 s of wg-quick up" "$(python3 -c 'import sys; print("yes" if sys.argv[1] != "none" and float(sys.argv[1]) < 10 else "no")' "$hs")" yes
  fi
  sleep 2
  expect "$CASE after the bootstrap: LAN" c "ok via=w" $T4 $T6
  assert_eq "$CASE bootstrap: stray packets on the providers" "$(obs4 stray)" 0
  snap end
  teardown
}

case_nofwmark() {
  CASE=nofwmark; echo; log "== $CASE"
  base_up; obs4_up
  wg_setup 4; wg_overlay_conf
  sed -i '/^FwMark/d' "$WG/wg0.conf"
  pw_config $MASK
  pw_start
  ov_add P 51820 $WG_SEL > /dev/null
  KS_TRANSPORTS=
  path_install wg0:$WG_ID:51820
  ks_install
  derive_wg_watch event
  sleep 1; obs4_reset
  nsr wg-quick up "$WG/wg0.conf" > "$RUN/wgup.log" 2>&1
  sleep 12
  assert_eq "$CASE no selector derived" "$(cat "$RUN/derive.log")" ""
  note "$CASE wg0" "handshake $(handshake_age); fwmark $(nsr wg show wg0 fwmark)"
  expect "$CASE LAN" c "fail via=-" $T4 $T6
  assert_eq "$CASE stray packets on the providers" "$(obs4 stray)" 0
  note "$CASE WireGuard transport on the providers" "a $(counter_of a wg_transport) b $(counter_of b wg_transport); filter counters $(ks_counters)"
  teardown
}

# ============================================================= Tailscale
ts_overlay() { # Tailscale as the only overlay, the router using tspeer as exit node
  local f
  for f in 4 6; do
    nsr ip -$f rule add pref $OV_BYPASS not fwmark $TS_SEL lookup 52 suppress_prefixlength 0
    nsr ip -$f rule add pref $OV_DEFAULT not fwmark $TS_SEL lookup 52
  done
  KS_TRANSPORTS=$TS_TR
  path_install tailscale0:$TS_ID:52
}
case_ts-restart() { # [hostname]: enrolled with the hostname control URL (before the filter), then restarted under it
  CASE=ts-restart${1:+-$1}; echo; log "== $CASE"
  local TS_LOGIN=
  [ "${1:-}" = hostname ] && TS_LOGIN=http://hs.s6.test:8080
  export TS_LOGIN
  base_up; obs4_up; hs_start; dns_up
  pw_config $MASK
  pw_start
  # The LAN as a subnet route, so that tspeer accepts the LAN's traffic it forwards as exit node.
  ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64
  ts_overlay
  ks_install
  ts_warm; ox_enable
  expect "$CASE exit node: LAN" c "ok via=t" $T4 $T6
  ks_reset; counters_reset
  pkill -f "statedir=$RUN/ts-r " ; sleep 1
  local t0 i st= ok=
  t0=$(date +%s.%N)
  ts_start r
  for i in $(seq 1 60); do
    st=$(ts r status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["BackendState"])' 2>/dev/null)
    [ "$st" = Running ] && break; sleep 0.5
  done
  note "$CASE tailscaled restarted" "BackendState $st after $(python3 -c 'import sys,time; print("%.1f" % (time.time() - float(sys.argv[1])))' "$t0") s"
  for i in $(seq 1 30); do nsc $S6TOOL send $T4 --count 1 --timeout 1 | grep -q '"tcp [^"]*": {"errors": {}' && { ok=$i; break; }; done
  assert_eq "$CASE LAN through the exit node after the restart" "$([ -n "$ok" ] && echo yes || echo no)" yes
  note "$CASE control URL" "${TS_LOGIN:-http://198.18.5.2:8080}; state kept across the restart"
  note "$CASE after the restart" "first LAN flow at attempt ${ok:-none} ($(python3 -c 'import sys,time; print("%.1f" % (time.time() - float(sys.argv[1])))' "$t0") s); control packets on the providers $(control_pkts); filter counters $(ks_counters)"
  snap end
  pw_stop
}
case_ts-cold() { # [noks | ip]: the control without the filter, or an IP control URL under the filter
  CASE=ts-cold${1:+-$1}; echo; log "== $CASE"
  base_up; obs4_up; hs_start
  pw_config $MASK
  pw_start
  ts_start t; ts_up t --accept-routes=true; ts t set --advertise-exit-node >/dev/null 2>&1; hs_approve s6t 0.0.0.0/0,::/0
  dns_up
  ts_overlay
  [ "${1:-}" = noks ] || ks_install
  local url=http://hs.s6.test:8080
  [ "${1:-}" = ip ] && url=http://198.18.5.2:8080
  # Diagnostic: unmarked TCP and UDP leaving the uplinks from the router (before the filter's output chain).
  nsr nft -f - <<'DIAG'
table inet s6diag {
  set unmarked { type ipv4_addr . inet_proto . inet_service; flags dynamic; }
  set unmarked6 { type ipv6_addr . inet_proto . inet_service; flags dynamic; }
  chain out {
    type filter hook output priority -1; policy accept;
    oifname != { "wana", "wanb" } return
    meta mark & 0x00ff0000 == 0x00080000 return
    meta nfproto ipv4 meta l4proto { tcp, udp } add @unmarked { ip daddr . meta l4proto . th dport }
    meta nfproto ipv6 meta l4proto { tcp, udp } add @unmarked6 { ip6 daddr . meta l4proto . th dport }
  }
}
DIAG
  ks_reset; counters_reset; obs4_reset
  ts_start r
  local t0
  t0=$(date +%s.%N)
  nsp r timeout 40 "$S6BIN/tailscale" --socket="$RUN/ts-r/sock" up --login-server=$url \
    --authkey="$(cat "$HS/key")" --hostname=s6r --accept-dns=false --timeout=35s > "$RUN/ts-r/up.log" 2>&1
  local rc=$?
  note "$CASE tailscale up, control URL $url" "exit $rc after $(python3 -c 'import sys,time; print("%.1f" % (time.time() - float(sys.argv[1])))' "$t0") s: $(tail -2 "$RUN/ts-r/up.log" | tr '\n' ' ')"
  note "$CASE evidence" "DNS queries on the providers $(obs4 dns); control packets on the providers $(control_pkts); filter counters $(ks_counters)"
  note "$CASE tailscaled's sockets" "$(nsr ss -tuanpe 2>/dev/null | grep tailscaled | grep -o 'fwmark:0x[0-9a-f]*' | sort | uniq -c | tr -s ' ' | tr '\n' ' ')"
  note "$CASE unmarked router packets leaving the uplinks (destination, protocol, port)" \
    "$(nsr nft -j list set inet s6diag unmarked | python3 -c 'import json,sys; s=[o["set"] for o in json.load(sys.stdin)["nftables"] if "set" in o][0]; print(" ".join("%s/%s/%s" % tuple(e["concat"]) for e in s.get("elem", [])) or "-")') v6 $(nsr nft -j list set inet s6diag unmarked6 | python3 -c 'import json,sys; s=[o["set"] for o in json.load(sys.stdin)["nftables"] if "set" in o][0]; print(" ".join("%s/%s/%s" % tuple(e["concat"]) for e in s.get("elem", [])) or "-")')"
  note "$CASE tailscaled log" "$(grep -iE 'dns|resolv|control|dial' "$RUN/ts-r/log" | tail -4 | cut -c1-160 | tr '\n' ' ')"
  if [ "${1:-}" = noks ]; then note "$CASE cold start without the filter" "exit $rc"
  else assert_eq "$CASE cold start under the filter" "$rc" 0; fi
  pw_stop
}

# ================================================================= crash
case_crash() {
  CASE=crash; echo; log "== $CASE"
  setup
  # Flows in the tunnel when PolyWAN dies; its restart (emulated sequence) removes and re-adds the overlay rules.
  streams 29801 30
  sleep 4
  assert_eq "$CASE before: TCP flows established" "$(established 29801)" yyyy
  note "$CASE before" "in the tunnel $(ports_seen w)"
  obs_flush; obs4_reset
  kill -9 "$(cat "$PW/pid")"; rm -f "$PW/pid"
  sleep 2
  note "$CASE after SIGKILL" "PolyWAN rules v4 $(pw_rules 4 | wc -l | tr -d ' '); long-flow ports on uplinks $(ports_seen a b)"
  ov_rules_del
  pw_start
  ov_rules_add
  sleep 5
  assert_eq "$CASE SIGKILL and restart: flows on the uplinks" "$(ports_seen a b)" "-"
  assert_eq "$CASE SIGKILL and restart: stray packets on the providers" "$(obs4 stray)" 0
  obs_flush; sleep 4
  assert_eq "$CASE after the restart: TCP and UDP flows in the tunnel again" \
    "$(for p in 29801 29802 29803 29804 29805 29806 29807 29808; do ports_seen w | grep -q ":$p\b" && echo -n y || echo -n n; done)" yyyyyyyy
  streams_wait; streams_all 29801
  teardown
}

case_stop() {
  local mode=$1
  CASE=stop-$mode; echo; log "== $CASE"
  PW_SHUTDOWN=$([ $mode = keep ] && echo keep || echo cleanup)
  setup
  note "$CASE on_shutdown" "$(grep on_shutdown "$PW/config.toml")"
  wg_down; sleep 1
  streams 29821 16
  sleep 3; obs_flush; obs4_reset
  # 2.1's stop with cleanup removes the overlay rules with PolyWAN's; keep leaves everything.
  [ $mode = keep ] || ov_rules_del
  pw_stop
  [ $mode = cleanup ] && ks_remove
  sleep 6
  note "$CASE stopped (filter $(ks_present))" \
    "long-flow ports on uplinks $(ports_seen a b); provider kinds$(obs4_all); PolyWAN rules v4 $(nsr ip -4 rule | grep -c 'proto 249')"
  streams_wait
  PW_SHUTDOWN=
  teardown
}

# ================================================================ delete
case_delete() {
  local mode=$1
  CASE=delete-$mode; echo; log "== $CASE"
  setup
  local f rules=
  for f in 4 6; do
    rules="$rules
$OV_DEFAULT $f not fwmark $WG_SEL lookup 51820
$((B + 200 + WG_ID)) $f fwmark $(enc $WG_ID)/$MASK lookup 51820"
  done
  repair_watch "$mode" "$rules"
  sleep 1

  if [ $mode = event ]; then
    local pref what expect4
    for what in default path; do
      if [ $what = default ]; then pref=$OV_DEFAULT expect4="not from all fwmark 0xca6c/0xffffff lookup 51820"
      else pref=$((B + 200 + WG_ID)) expect4="from all fwmark $(printf 0x%x $((WG_ID << 24)))/$MASK lookup 51820"; fi
      log "-- rule $pref deleted, overlay up, dense flows"
      wg_up; sleep 2
      STREAM_INTERVAL=0.02 streams 29861 10
      sleep 3; obs_flush; obs4_reset
      : > "$RUN/repair.log"
      local n
      for n in a b; do nsp $n tcpdump -i cust -nn -l -c 40 'tcp and dst portrange 29800-29899' > "$RUN/dump-$n.txt" 2>/dev/null & done
      t0=$(date +%s.%N)
      for f in 4 6; do nsr ip -$f rule del pref $pref; done
      sleep 4
      pkill -f "tcpdump -i cust" 2>/dev/null; sleep 0.3
      note "$CASE rule $pref deleted: TCP to the flow ports on the providers (tcpdump)" "a: $(head -4 "$RUN/dump-a.txt" | cut -c1-140 | tr '\n' ';') b: $(head -4 "$RUN/dump-b.txt" | cut -c1-140 | tr '\n' ';')"
      local fam got
      for fam in 4 6; do
        t1=$(awk -v p="$pref" -v f="v$fam" '$3 == "rule" && $4 == p && $5 == f {print $1; exit}' "$RUN/repair.log")
        lat=$(python3 -c 'import sys; print("%.3f" % (float(sys.argv[2]) - float(sys.argv[1])) if sys.argv[2] else "none")' "$t0" "${t1:-}")
        got=$(nsr ip -$fam rule show pref $pref | sed "s/^$pref:\s*//" | tr -s ' \t' ' ' | sed 's/ $//')
        note "$CASE rule $pref IPv$fam deleted" "repaired after $lat s (from the timestamp before both deletions)"
        assert_eq "$CASE rule $pref IPv$fam: repaired within 1 s, same content" \
          "$(python3 -c 'import sys; print("yes" if sys.argv[1] != "none" and float(sys.argv[1]) < 1 else "no")' "$lat") $got" "yes $expect4"
      done
      assert_eq "$CASE rule $pref deleted: flows on the uplinks" "$(ports_seen a b)" "-"
      streams_wait
    done
    streams_all 29861
  fi

  log "-- the filter table deleted, overlay withdrawn, dense flows (one packet every 20 ms per flow)"
  wg_down; sleep 1
  local rep reps offs t0 t1 lat
  if [ $mode = tick ]; then reps=1; else reps=3; fi
  for rep in $(seq 1 $reps); do
    offs=$(python3 -c "print([1.0, 1.37, 1.71][$rep - 1])")
    STREAM_INTERVAL=0.02 streams 29841 $([ $mode = tick ] && echo 20 || echo 6)
    sleep "$offs"; obs_flush; obs4_reset
    : > "$RUN/repair.log"
    t0=$(date +%s.%N)
    ks_remove
    sleep $([ $mode = tick ] && echo 14 || echo 4)
    t1=$(awk '/repaired s6ks/{print $1; exit}' "$RUN/repair.log")
    lat=$(python3 -c 'import sys; print("%.3f" % (float(sys.argv[2]) - float(sys.argv[1])) if sys.argv[2] else "none")' "$t0" "${t1:-}")
    note "$CASE filter deleted ($rep)" "repaired after $lat s; long-flow ports on uplinks $(ports_seen a b); stray packets $(obs4 stray)"
    if [ $mode = event ]; then
      assert_eq "$CASE filter deleted ($rep): repaired within 1 s" \
        "$(python3 -c 'import sys; print("yes" if sys.argv[1] != "none" and float(sys.argv[1]) < 1 else "no")' "$lat")" yes
    fi
    note "$CASE filter deleted ($rep): TCP connections of the flows established through the uplinks in the window" \
      "$({ nsr conntrack -L -p tcp 2>/dev/null; nsr conntrack -L -f ipv6 -p tcp 2>/dev/null; } | grep -E 'dport=2984[1-8] ' | grep -c ASSURED)"
    streams_wait
  done
  obs_flush; obs4_reset
  expect "$CASE after the repair: LAN" c "fail via=-" $T4 $T6

  snap end
  teardown
}

# Diagnostic: what leaves the uplinks after a filter deletion window, once the filter is back.
case_deldiag() {
  CASE=deldiag; echo; log "== $CASE"
  setup
  repair_watch event ""
  sleep 1
  wg_down; sleep 1
  STREAM_INTERVAL=0.02 streams 29841 6
  sleep 1; obs_flush
  ks_remove
  sleep 4
  note "$CASE deletion window" "$(tr '\n' ' ' < "$RUN/repair.log"); ports on uplinks $(ports_seen a b)"
  note "$CASE conntrack after the window" "$({ nsr conntrack -L -p tcp 2>/dev/null; nsr conntrack -L -f ipv6 -p tcp 2>/dev/null; } | grep -E 'dport=2984[1-8]' | awk '{print $4, $0}' | grep -oE '(ESTABLISHED|SYN_SENT|SYN_RECV|FIN_WAIT|CLOSE_WAIT|LAST_ACK|TIME_WAIT|CLOSE) .*dport=2984[1-8].*mark=[0-9]+' | sed -E 's/src=[^ ]+ dst=[^ ]+ sport=[0-9]+ //; s/\[UNREPLIED\]//' | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
  streams_wait
  local n
  for n in a b; do nsp $n tcpdump -i cust -nn -l -c 50 'tcp and dst portrange 29841-29848' > "$RUN/dump-$n.txt" 2>/dev/null & done
  ks_reset
  wg_up; sleep 10
  pkill -f "tcpdump -i cust" 2>/dev/null; sleep 0.5
  note "$CASE after the streams ended, 10 s with the filter back (tcpdump on the providers)" "a: $(head -6 "$RUN/dump-a.txt" | cut -c1-150 | tr '\n' ';') b: $(head -6 "$RUN/dump-b.txt" | cut -c1-150 | tr '\n' ';')"
  note "$CASE filter counters in those 10 s" "$(ks_counters)"
  note "$CASE router sockets on those ports" "$(nsr ss -tan 2>/dev/null | grep -E ':2984[1-8]' | awk '{print $1}' | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
  teardown
}

# ============================================================== external
case_external() {
  CASE=external; echo; log "== $CASE"
  base_up; obs4_up
  wg_setup 4; wg_overlay_conf
  pw_config $MASK '[firewall]
mode = "external"'
  nsr "$S6BIN/polywan" export-nft --config "$PW/config.toml" > "$RUN/export.nft" 2>"$RUN/export.err"
  nsr nft -f "$RUN/export.nft" 2>&1 | sed 's/^/  load export: /'
  pw_start; wg_up
  note "$CASE startup log" "$(grep -iE 'external|marking|table' "$PW/daemon.log" | head -3 | tr '\n' ' ')"
  ov_add P 51820 $WG_SEL > /dev/null
  KS_TRANSPORTS=$WG_TR
  path_install wg0:$WG_ID:51820
  ks_install
  sleep 2
  expect "$CASE up: LAN" c "ok via=w" $T4 $T6
  regress "$CASE up" "fail via=-" "fail via=-"
  wg_down; sleep 1
  expect "$CASE withdrawn: LAN" c "fail via=-" $T4 $T6
  expect "$CASE withdrawn: router" r "fail via=-" $T4 $T6
  ks_remove
  expect "$CASE without the filter: LAN (observed)" c obs $T4 $T6
  note "$CASE what a startup check can see" "tables: $(nsr nft list tables | tr '\n' ' ')"
  teardown
}

# =============================================================== removal
case_removal() {
  CASE=removal; echo; log "== $CASE"
  setup
  streams 29721 20
  sleep 4
  assert_eq "$CASE before: TCP flows established in the tunnel" "$(established 29721)" yyyy
  note "$CASE before" "in the tunnel $(ports_seen w); path values tcp $(ct_path_of tcp 29721)"
  obs_flush; obs4_reset
  # The overlay removed from the configuration: its rules, lookup and assignment go; its id stays reserved (path guard).
  local f
  for f in 4 6; do nsr ip -$f rule del pref $OV_BYPASS; nsr ip -$f rule del pref $OV_DEFAULT; done
  path_rules_del $WG_ID; path_unassign wg0
  sleep 2
  note "$CASE removal window (includes the transition)" "in the tunnel $(ports_seen w)"
  # Settled window: after the removal has completed.
  obs_flush
  sleep 4
  assert_eq "$CASE settled: inner flows in the tunnel or on the uplinks" "$(ports_seen w a b)" "-"
  note "$CASE settled: path values" "tcp $(ct_path_of tcp 29721) udp $(ct_path_of udp 29722)"
  expect "$CASE removed, filter on: new LAN flows" c "fail via=-" $T4 $T6
  streams_wait; streams_all 29721
  teardown
}

# ============================================================= unmanaged
case_unmanaged() {
  CASE=unmanaged; echo; log "== $CASE"
  base_up; obs4_up
  wg_setup 4; wg_overlay_conf
  pw_config $MASK
  # IPv4 only: no [uplink.ipv6] tables, no IPv6 health targets.
  python3 - "$PW/config.toml" <<'EOF'
import re,sys
p=sys.argv[1]; s=open(p).read()
s=re.sub(r'\[uplink\.ipv6\]\nnat = "masquerade"\n', '', s)
s=re.sub(r'\[health\.ipv6\]\ntargets = \[[^\]]*\]\n', '', s)
open(p,'w').write(s)
EOF
  pw_start; wg_up
  local f
  nsr ip -4 rule add pref $OV_BYPASS not fwmark $WG_SEL lookup 51820 suppress_prefixlength 0
  nsr ip -4 rule add pref $OV_DEFAULT not fwmark $WG_SEL lookup 51820
  KS_TRANSPORTS=$WG_TR
  path_install wg0:$WG_ID:51820
  ks_install
  sleep 2; ks_reset
  note "$CASE PolyWAN IPv6 rules" "$(nsr ip -6 rule | grep -c 'proto 249')"
  expect "$CASE IPv4 LAN" c "ok via=w" $T4
  expect "$CASE IPv6 router, unmanaged family (observed)" r obs $T6
  expect "$CASE IPv6 LAN, unmanaged family (observed)" c obs $T6
  note "$CASE IPv6 filter counters" "$(ks_counters)"
  # Plumbing and inbound IPv6 of the unmanaged family under the filter.
  local c0
  c0=$(obs4 rs)
  nsr python3 -c 'import socket
s=socket.socket(socket.AF_INET6,socket.SOCK_RAW,socket.IPPROTO_ICMPV6); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_HOPS,255)
s.sendto(bytes([133,0,0,0,0,0,0,0]),("ff02::2",0,0,socket.if_nametoindex("wana")))'
  c0="$c0 $(obs4 dhcp)"
  nsr python3 -c 'import socket
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"wana"); s.bind(("::",546)); s.sendto(b"\x01"*40,("ff02::1:2",547,0,socket.if_nametoindex("wana")))'
  sleep 0.5
  assert_eq "$CASE unmanaged IPv6 plumbing: RS and DHCPv6 on the provider" "$(( $(obs4 rs) - ${c0%% *} )) $(( $(obs4 dhcp) - ${c0##* } ))" "1 1"
  nsr ip -6 neigh flush dev wana
  expect "$CASE unmanaged IPv6: inbound to the router after a neighbour flush (observed)" i obs 2001:db8:a::2 --pool in --port 7
  note "$CASE unmanaged IPv6 inbound: filter counters" "$(ks_counters)"
  # Undeclared egress: wanx with an OS default route of its own (worse metric), device-bound and address-bound.
  ip -n "$P-r" route add default via 203.0.113.1 dev wanx metric 2000
  leaks_reset
  nsr nft add table inet s6wanx
  nsr nft add chain inet s6wanx post '{ type filter hook postrouting priority 100; policy accept; }'
  nsr nft add rule inet s6wanx post oifname wanx udp dport 20999 counter
  note "$CASE routes for wanx" "oif: $(nsr ip route get 198.18.100.10 oif wanx 2>&1 | head -1 | tr -s ' '); from: $(nsr ip route get 198.18.100.10 from 203.0.113.2 2>&1 | head -1 | tr -s ' ')"
  nsr python3 -c 'import socket
for opt in ("dev", "addr"):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try:
        if opt == "dev": s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"wanx")
        else: s.bind(("203.0.113.2",0))
        s.sendto(b"S6A-LEAK wanx",("198.18.100.10",20999)); print("  wanx", opt, "sent")
    except OSError as e: print("  wanx", opt, e)'
  sleep 0.5
  note "$CASE undeclared egress wanx" "leak sink $(leaks); router postrouting on wanx: $(nsr nft list chain inet s6wanx post | grep -o 'packets [0-9]*')"
  teardown
}

for c in ${CASES:-boot:event boot:tick nofwmark ts-restart ts-restart:hostname ts-cold ts-cold:noks ts-cold:ip crash stop:cleanup stop:cleanup-kept stop:keep delete:event delete:tick external removal unmanaged}; do
  IFS=: read -r k m <<< "$c"
  case_$k ${m:+"$m"}
  topo_down
done
