#!/bin/bash
# S11 q4: a Tailscale-only machine under the kill switch (S6c's emulation on
# PolyWAN 2.0.0: s6lib.sh, r3lib.sh, r4lib.sh; Tailscale the only overlay,
# its transport selector 0x80000/0xff0000 declared).
#
#   hs-nowin   headscale by hostname (hs.s6.test), fresh state, no allowance:
#              the control (S6c's K6)
#   hs-win     the same with the emulated bootstrap_dns window
#   off-cold   the official control plane, fresh state, the filter first,
#              no allowance; then the exit node and a payload through it
#   off-restart tailscaled restarted with its state, under the filter
#   off-late   Tailscale up and Running before PolyWAN and the filter
#
# The bootstrap_dns window (Note F, emulated; triggers fixed before the run,
# the spike plan's S11 version 2.1): open while tailscaled's backend state is
# NeedsLogin, NoState or Starting and a declared uplink is ready; DNS (TCP
# and UDP 53, 853) leaves the uplinks unmarked while open; closed at Running
# or after 120 s; re-armed at most once per 600 s.
#
# The transport selector is preloaded (KS_TRANSPORTS = Tailscale's 0x80000/0xff0000), as
# S6c did: these cases test the bootstrap under the filter, not the selector's discovery.
# The official arms need the internet: an egress veth from inet to the root
# namespace, attached to the s11_egress table of s11nm-fixture.sh (which must
# be up), and the auth key in $TSKEY (root-only file, never printed); the
# exit node in $TS_EXIT (its tailnet IP). Router resolver: $TS_RESOLVER
# (default 1.0.0.1, reached through the uplinks).
set -u
export RUN=/run/s11t
S11_DIR=$(cd "$(dirname "$0")" && pwd)
. "$S11_DIR/../s6-coexistence/s6lib.sh"
. "$S11_DIR/../s6-coexistence/r3lib.sh"
. "$S11_DIR/../s6-coexistence/r4lib.sh"
OUT=/root/spikes/s11/out
SNAPDIR=${SNAPDIR:-$OUT/snap-q4-$(uname -r)}
TSKEY=${TSKEY:-/root/spikes/s11/ts.key}
TS_EXIT=${TS_EXIT:-}
TS_RESOLVER=${TS_RESOLVER:-1.0.0.1}
WINLAST=/run/s11t-window.last   # outside $RUN, which topo_down removes: the persisted opening (re-arm limit)
EG=s11e1 EGNET=172.31.211     # .5 root, .6 inet (a /30 at .4)
assert_re() { if [[ "$2" =~ $3 ]]; then echo "  PASS [$1] $2"; PASSES=$((PASSES + 1)); else echo "  FAIL [$1] got '$2', expected /$3/"; FAILS=$((FAILS + 1)); fi; }
inconclusive() { echo "  INCONCLUSIVE [$1] $2"; OBSERVED=$((OBSERVED + 1)); }
resolver() { mkdir -p "/etc/netns/$P-r"; printf 'nameserver %s\noptions timeout:2 attempts:2\n' "$TS_RESOLVER" > "/etc/netns/$P-r/resolv.conf"; }
trap 'window_stop; pw_stop; egress_detach; topo_down; r3_summary' EXIT
r4_header
echo "# S11 revision: $(cat "$S11_DIR/REVISION" 2>/dev/null || echo missing)"
echo "# q4: tailscale $("$S6BIN/tailscale" version | head -1), headscale $("$S6BIN/headscale" version 2>&1 | head -1)"

egress_attach() {
  ip link add "$EG" type veth peer name eg netns "$P-i"
  ip addr add "$EGNET.5/30" dev "$EG"; ip link set "$EG" up
  ip -n "$P-i" addr add "$EGNET.6/30" dev eg; ip -n "$P-i" link set eg up
  ip -n "$P-i" route add default via "$EGNET.5"
  echo 1 > "/proc/sys/net/ipv4/conf/$EG/forwarding"
  nsi nft -f - <<'EOF'
table ip s11egnat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "eg" masquerade
  }
}
EOF
  nft list table inet s11_egress >/dev/null 2>&1 || { echo "s11_egress missing: run s11nm-fixture.sh up first"; return 1; }
}
egress_detach() { ip link del "$EG" 2>/dev/null; return 0; }   # s11_egress covers every s11e* veth

# ------------------------------------------------------------ the window
window_start() { # the watcher, in the background; logs "<epoch> open|close REASON"
  # Kernel-enforced: the permission is a timeout set of uplinks (elements expire after 120 s
  # by themselves, so a stalled or killed watcher cannot leave it open), matched only for
  # local-origin DNS (UDP/TCP 53, TCP 853) in the output and postrouting guards; the
  # forward guard never gets it. The opening time is persisted before the window opens.
  : > "$RUN/window.log"; : > "$RUN/state.log"
  nsr nft add counter inet s6ks ex_window 2>/dev/null
  if ! nsr nft list set inet s6ks s11win >/dev/null 2>&1; then
    nsr nft add set inet s6ks s11win '{ type ifname; flags timeout; }'
    for c in guard_output guard_post; do
      nsr nft insert rule inet s6ks $c oifname @s11win fib saddr type local tcp dport 853 counter name ex_window return
      nsr nft insert rule inet s6ks $c oifname @s11win fib saddr type local meta l4proto '{ tcp, udp }' th dport 53 counter name ex_window return
    done
  fi
  (
    open=0 opened=0 prev=""
    while sleep 0.2; do
      st=$(ts r status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("BackendState",""))' 2>/dev/null)
      [ "$st" != "$prev" ] && { echo "$(date +%s.%N) ${st:-unreachable}" >> "$RUN/state.log"; prev=$st; }
      ready=$(pw_status | grep -c 'ipv4: up')
      now=$(date +%s.%N)
      last=$(cat "$WINLAST" 2>/dev/null || echo 0)
      if [ $open = 0 ]; then
        # Eligible: the daemon answers and is bootstrapping; an absent or unreachable daemon never opens it.
        case $st in NeedsLogin|NoState|Starting)
          [ "$ready" -ge 1 ] || continue
          if python3 -c "import sys; sys.exit(0 if float(sys.argv[2]) == 0 or float(sys.argv[1]) - float(sys.argv[2]) >= 600 else 1)" "$now" "$last"; then
            echo "$now" > "$WINLAST"   # persisted first (crash-safe re-arm limit)
            nsr nft add element inet s6ks s11win '{ "wana" timeout 120s, "wanb" timeout 120s }'
            open=1 opened=$now; echo "$now open state=$st" >> "$RUN/window.log"
          fi ;;
        esac
      else
        reason=
        [ "$st" = Running ] && reason=running
        [ "$(nsr nft -j list set inet s6ks s11win | python3 -c 'import json,sys; s=[o["set"] for o in json.load(sys.stdin)["nftables"] if "set" in o][0]; print(len(s.get("elem", [])))')" = 0 ] && reason=expired
        if [ -n "$reason" ]; then
          nsr nft flush set inet s6ks s11win
          open=0; echo "$now close $reason state=$st" >> "$RUN/window.log"
        fi
      fi
    done
  ) &
  WINDOW_PID=$!
}
win_elems() { nsr nft -j list set inet s6ks s11win 2>/dev/null | python3 -c 'import json,sys; s=[o["set"] for o in json.load(sys.stdin)["nftables"] if "set" in o][0]; print(len(s.get("elem", [])))' 2>/dev/null || echo -; }
window_stop() { [ -n "${WINDOW_PID:-}" ] && kill "$WINDOW_PID" 2>/dev/null; WINDOW_PID=; return 0; }

diag_unmarked() { # unmarked router TCP/UDP towards the uplinks: attempts (output, before the filter) and what left (postrouting, after it)
  nsr nft -f - <<'DIAG'
table inet s11diag {
  set unmarked { type ipv4_addr . inet_proto . inet_service; flags dynamic; }
  set left { type ipv4_addr . inet_proto . inet_service; flags dynamic; }
  chain out {
    type filter hook output priority -1; policy accept;
    oifname != { "wana", "wanb" } return
    meta mark & 0x00ff0000 == 0x00080000 return
    meta nfproto ipv4 meta l4proto { tcp, udp } add @unmarked { ip daddr . meta l4proto . th dport }
  }
  chain post {
    type filter hook postrouting priority 200; policy accept;
    oifname != { "wana", "wanb" } return
    meta mark & 0x00ff0000 == 0x00080000 return
    meta nfproto ipv4 meta l4proto { tcp, udp } add @left { ip daddr . meta l4proto . th dport }
  }
}
DIAG
}
setshow() { nsr nft -j list set inet s11diag "$1" | python3 -c 'import json,sys; s=[o["set"] for o in json.load(sys.stdin)["nftables"] if "set" in o][0]; print(" ".join("%s/%s/%s" % tuple(e["concat"]) for e in s.get("elem", [])) or "-")'; }
unmarked() { setshow unmarked; }   # attempts, before the kill switch
left() { setshow left; }           # unmarked packets that actually left an uplink
since() { python3 -c 'import sys,time; print("%.1f" % (time.time() - float(sys.argv[1])))' "$1"; }

setup() { # setup [official]: topology, PolyWAN 2.0.0, Tailscale as the only overlay, the filter
  base_up; obs4_up
  [ "${1:-}" = official ] && { egress_attach || { echo "  FAIL [$CASE setup] egress"; FAILS=$((FAILS + 1)); exit 1; }; }
  pw_config $MASK; pw_start
  ts_overlay
  ks_install
  diag_unmarked
}
ts_overlay() {
  local f
  for f in 4 6; do
    nsr ip -$f rule add pref $OV_BYPASS not fwmark $TS_SEL lookup 52 suppress_prefixlength 0
    nsr ip -$f rule add pref $OV_DEFAULT not fwmark $TS_SEL lookup 52
  done
  KS_TRANSPORTS=$TS_TR
  path_install tailscale0:$TS_ID:52
}
up_official() { # up_official LABEL: tailscale up with the key (from the file, never on the command line of a trace)
  local t0=$(date +%s.%N) rc
  nsp r timeout 70 "$S6BIN/tailscale" --socket="$RUN/ts-r/sock" up --authkey="file:$TSKEY" --hostname="s11-q4-$(uname -r | cut -d. -f1-2 | tr . -)" \
    --accept-dns=false --timeout=60s > "$RUN/ts-r/up.log" 2>&1
  rc=$?
  note "$CASE $1" "exit $rc after $(since "$t0") s: $(grep -v -i authkey "$RUN/ts-r/up.log" | tail -2 | tr '\n' ' ' | cut -c1-200)"
  return $rc
}
payload() { # payload LABEL: an HTTP request with a unique path to 1.1.1.1:80, seen in clear on the exit node's egress
  local tag="s11-q4-$CASE-$RANDOM"
  ip netns exec s11x timeout 12 tcpdump -n -A -i exit -l "tcp dst port 80 and host 1.1.1.1" > "$RUN/exit.cap" 2>/dev/null &
  local tp=$!; sleep 1
  local got; got=$(nsr timeout 8 python3 -c 'import socket,sys
s=socket.create_connection(("1.1.1.1",80),timeout=6)
s.sendall(("GET /%s HTTP/1.0\r\nHost: one.one.one.one\r\n\r\n" % sys.argv[1]).encode())
print(s.recv(64).split(b"\r\n")[0].decode(errors="replace"))' "$tag" 2>&1 | tail -1)
  sleep 1; kill $tp 2>/dev/null; wait $tp 2>/dev/null
  local seen; seen=$(grep -c "$tag" "$RUN/exit.cap")
  note "$CASE $1" "reply: ${got:-none}; the request seen on the exit node's egress: $seen; route get 1.1.1.1: $(nsr ip route get 1.1.1.1 | head -1 | tr -s ' ')"
  [ "$seen" -ge 1 ]
}

case_hs() { # hs-nowin | hs-win
  CASE=$1; echo; log "== $CASE"
  rm -f "$WINLAST"   # a fresh window history for each case
  setup
  hs_start
  ts_start t; ts_up t --accept-routes=true
  dns_up
  [ "$1" = hs-win ] && window_start
  ks_reset; obs4_reset
  ts_start r
  local t0=$(date +%s.%N)
  nsp r timeout 40 "$S6BIN/tailscale" --socket="$RUN/ts-r/sock" up --login-server=http://hs.s6.test:8080 \
    --authkey="$(cat "$HS/key")" --hostname=s6r --accept-dns=false --timeout=35s > "$RUN/ts-r/up.log" 2>&1
  local rc=$?
  note "$CASE tailscale up (hostname control URL)" "exit $rc after $(since "$t0") s: $(tail -1 "$RUN/ts-r/up.log" | cut -c1-160)"
  note "$CASE unmarked attempts (before the filter)" "$(unmarked)"
  note "$CASE unmarked packets that left the uplinks (after the filter)" "$(left)"
  note "$CASE window" "$(tr '\n' ';' < "$RUN/window.log" 2>/dev/null); filter counters $(ks_counters)"
  note "$CASE backend states" "$(awk -v t0="$t0" '{printf "%.1fs %s; ", $1 - t0, $2}' "$RUN/state.log" 2>/dev/null)"
  if [ "$1" = hs-nowin ]; then
    assert_eq "$CASE without the window: the cold start fails (S6c's K6)" "$([ $rc = 0 ] && echo ok || echo fails)" fails
  else
    assert_eq "$CASE with the window: the cold start succeeds" "$rc" 0
    assert_re "$CASE with the window: only DNS left the uplinks unmarked" "$(left)" '^([0-9.]+/(udp|tcp)/53 ?|[0-9.]+/tcp/853 ?)+$'
    sleep 1
    assert_re "$CASE the window closed at Running" "$(tail -1 "$RUN/window.log")" 'close running'
    # Payload through the tailnet: a TCP connection to the peer's tailnet address.
    # One attempt per second for 30 s from Running: the peer's direct path (no DERP in this
    # topology) is set up after the netmap; the time to the first success is recorded.
    local tip k got=fail; tip=$(ts_ip t 4)
    for k in $(seq 1 30); do
      nsr timeout 1 bash -c "exec 3<>/dev/tcp/$tip/7" 2>/dev/null && { got=ok; break; }
      sleep 1
    done
    note "$CASE tailnet peer after Running" "first connection at attempt $k ($got); $(ts r status 2>/dev/null | grep -F "$tip" | tr -s ' ' | cut -c1-160); ping: $(ts r ping -c 1 --timeout 3s "$tip" 2>&1 | tail -1 | cut -c1-120)"
    assert_eq "$CASE payload to the tailnet peer ($tip)" "$got" ok
  fi
  window_stop; pw_stop; topo_down
}

case_hs-bound() { # the window's bound, enforced by the kernel: the watcher is killed right after the opening
  CASE=hs-bound; echo; log "== $CASE"
  rm -f "$WINLAST"
  setup
  dns_up
  window_start
  ts_start r            # no "tailscale up": the daemon waits in NeedsLogin
  local i; for i in $(seq 1 50); do grep -q ' open ' "$RUN/window.log" && break; sleep 0.2; done
  note "$CASE window opened" "$(head -1 "$RUN/window.log"); elements $(win_elems)"
  assert_eq "$CASE the window opened (precondition of the cell)" "$(win_elems)" 2
  window_stop           # the watcher dies with the window open
  nsr $S6TOOL resolve s6.test --server 198.18.100.53 > "$RUN/dns.json" 2>&1
  assert_eq "$CASE a DNS query while the window is open (positive control)" "$(python3 -c 'import json,sys; print("ok" if json.load(open(sys.argv[1])).get("ok") else "blocked")' "$RUN/dns.json" 2>/dev/null || echo blocked)" ok
  sleep 60; note "$CASE 60 s later" "elements $(win_elems)"
  sleep 65
  assert_eq "$CASE 125 s after the opening, the watcher dead: the kernel closed the window" "$(win_elems)" 0
  nsr $S6TOOL resolve s6.test --server 198.18.100.53 > "$RUN/dns.json" 2>&1
  assert_eq "$CASE a DNS query after the expiry is blocked" "$(python3 -c 'import json,sys; print("ok" if json.load(open(sys.argv[1])).get("ok") else "blocked")' "$RUN/dns.json" 2>/dev/null || echo blocked)" blocked
  note "$CASE backend states" "$(tr '\n' ';' < "$RUN/state.log")"
  window_start; sleep 3
  assert_eq "$CASE re-arm limit: a restarted watcher does not reopen within 600 s of the persisted opening" "$(grep -c ' open ' "$RUN/window.log")" 0
  window_stop; pw_stop; topo_down
}

case_off() { # off-cold | off-restart | off-late
  CASE=$1; echo; log "== $CASE"
  [ -r "$TSKEY" ] || { inconclusive "$CASE" "no auth key at $TSKEY"; return; }
  if [ "$1" = off-late ]; then
    base_up; obs4_up; egress_attach || { echo "  FAIL [$CASE setup] egress"; FAILS=$((FAILS + 1)); exit 1; }
    ts_start r; resolver; up_official "tailscale up before PolyWAN and the filter"
    [ -n "$TS_EXIT" ] && ts r set --exit-node="$TS_EXIT" >/dev/null 2>&1
    pw_config $MASK; pw_start; ts_overlay; ks_install; diag_unmarked
    sleep 5
    for k in $(seq 1 40); do [ -n "$(ts r status --json 2>/dev/null | grep -o '"ExitNode": true')" ] && break; sleep 0.5; done
  else
    setup official
    ks_reset; obs4_reset
    rm -rf "$RUN/ts-r"
    ts_start r; resolver
    local t0=$(date +%s.%N)
    if up_official "cold start under the filter, no allowance"; then
      assert_eq "$CASE official control plane without allowance: Running" "$(ts r status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["BackendState"])')" Running
    else
      assert_eq "$CASE official control plane without allowance" "fails" "Running"
    fi
    note "$CASE unmarked attempts (before the filter)" "$(unmarked)"
    note "$CASE filter counters" "$(ks_counters)"
    note "$CASE tailscaled's DNS and control" "$(grep -iE 'dnsfallback|bootstrap|control|derp' "$RUN/ts-r/log" | tail -5 | cut -c1-160 | tr '\n' ' ')"
    if [ "$1" = off-restart ]; then
      # The exit node chosen before the restart: the restarted daemon must keep using it.
      local k; for k in $(seq 1 40); do ts r set --exit-node="$TS_EXIT" >/dev/null 2>&1 && break; sleep 0.5; done
      payload "exit-node payload before the restart" || true
      pkill -f "tailscaled --statedir=$RUN/ts-r"; sleep 1
      ts_start r; resolver; t0=$(date +%s.%N)
      local i; for i in $(seq 1 120); do [ "$(ts r status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["BackendState"])' 2>/dev/null)" = Running ] && break; sleep 0.5; done
      note "$CASE restart with state under the filter" "Running after $(since "$t0") s"
      # Running comes from the saved state before the exit node carries traffic again: one TCP
      # connection a second to 1.1.1.1:80 (under the kill switch it can only succeed through
      # tailscale0), 60 s at most; the time to the first success is recorded, the payload follows.
      for i in $(seq 1 60); do nsr timeout 1 bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null && break; sleep 1; done
      note "$CASE exit node carrying traffic after the restart" "$(since "$t0") s ($i attempts); peer: $(ts r status 2>/dev/null | grep -F "$TS_EXIT" | tr -s ' ' | cut -c1-120)"
    fi
    if [ -n "$TS_EXIT" ] && [ "$1" != off-restart ]; then
      # The exit node is known once the netmap has arrived: retry for 20 s.
      local k; for k in $(seq 1 40); do ts r set --exit-node="$TS_EXIT" >/dev/null 2>&1 && break; sleep 0.5; done
      note "$CASE exit node set" "after $k attempt(s); prefs: $(ts r debug prefs 2>/dev/null | grep -o '"ExitNodeID": "[^"]*"' | head -1)"
      sleep 3
    fi
  fi
  if [ -n "$TS_EXIT" ]; then
    payload "exit-node payload" && assert_eq "$CASE payload through the exit node" ok ok || assert_eq "$CASE payload through the exit node" fail ok
    note "$CASE unmarked attempts (before the filter)" "$(unmarked)"
    assert_eq "$CASE unmarked packets that left the uplinks (after the filter)" "$(left)" "-"
  else
    inconclusive "$CASE exit node" "TS_EXIT not set"
  fi
  ts r logout >/dev/null 2>&1
  pw_stop; egress_detach; topo_down
}

for c in ${CASES:-hs-nowin hs-win hs-bound off-cold off-restart off-late}; do
  case $c in hs-bound) case_hs-bound ;; hs-*) case_hs "$c" ;; off-*) case_off "$c" ;; esac
done
