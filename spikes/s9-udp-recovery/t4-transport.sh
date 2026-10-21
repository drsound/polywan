#!/bin/bash
# q4: the overlay transport (OV23's gate). A WireGuard overlay on the router
# (S6a's goto layout: the transport mark escapes the overlay lookups at
# B + 101 -> B + 120 and B + 570 -> B + 595; the overlay default at B + 580;
# transport mark 0xca6c, outside PolyWAN's field), its transport pinned to a
# by the mark lifecycle; inner traffic: the router pinging the peer's inner
# address through the overlay, and a LAN host (10.1.0.10) doing the same,
# forwarded into the overlay (the peer accepts and routes the LAN prefix).
# Times are wall-clock offsets from the failure. Silent failure of a, the routing change at
# +17 s (a out of every table, a still ready: its path route and source rule
# stay), then, in the delete arm, the deletion of the transport's entry at
# +32 s (identified by tuple: the overlay's peer endpoint and port).
#   ARMS="route delete" FAMS="4 6" TRAFFIC="cont keep" (default: all)
# cont: inner pings every 0.2 s throughout; keep: keepalives only from before
# the failure (PersistentKeepalive = 25), inner pings resumed at +40 s.
# Recorded per run: the transport entries over time (outer source, path),
# the server's view of the endpoint, the first inner reply after the failure
# (cont) or after the resumption (keep). Expectation from the WireGuard
# source (socket.c, timers.c, 6.1.187 and 7.1): the cached endpoint source
# keeps the transport on a (a's source rule) until a handshake timer clears
# it; then the lookup has no source, takes balancing, and the transport moves
# on a new tuple, without any deletion.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s9lib.sh"
revision
trap 's9_down' EXIT
TM=0xca6c; TMM=0x00ffffff; OVT=51820

overlay_up() { # overlay_up FAM: router overlay ov0 over outer family FAM, peer in the internet namespace
  local f=$1 ck sk cp sp ep
  ck=$(wg genkey); sk=$(wg genkey); cp=$(echo "$ck" | wg pubkey); sp=$(echo "$sk" | wg pubkey)
  if [ "$f" = 4 ]; then nsi ip addr add 198.18.101.50/32 dev tg; ep=198.18.101.50:51850
  else nsi ip -6 addr add 2001:db8:101::50/128 dev tg nodad; ep="[2001:db8:101::50]:51850"; fi
  echo "$sk" > "$RUN/ov.s.key"; echo "$ck" > "$RUN/ov.c.key"
  nsi ip link add OVS type wireguard
  nsi wg set OVS listen-port 51850 private-key "$RUN/ov.s.key" peer "$cp" allowed-ips 10.96.0.2/32,10.1.0.0/24
  nsi ip addr add 10.96.0.1/24 dev OVS; nsi ip link set OVS up
  nsi ip route add 10.1.0.0/24 dev OVS
  # the goto layout, both families' rule sets (the transport may be either)
  local g
  for g in 4 6; do
    r_rule "$g" pref $((B + 101)) fwmark "$TM/$TMM" goto $((B + 120))
    r_rule "$g" pref $((B + 110)) not fwmark "$TM/$TMM" lookup "$OVT" suppress_prefixlength 0
    r_rule "$g" pref $((B + 120)) nop
    r_rule "$g" pref $((B + 570)) fwmark "$TM/$TMM" goto $((B + 595))
    r_rule "$g" pref $((B + 580)) not fwmark "$TM/$TMM" lookup "$OVT"
    r_rule "$g" pref $((B + 595)) nop
  done
  nsr ip link add ov0 type wireguard
  nsr wg set ov0 fwmark "$TM" private-key "$RUN/ov.c.key" peer "$sp" endpoint "$ep" allowed-ips 10.96.0.0/24 persistent-keepalive 25
  nsr ip addr add 10.96.0.2/24 dev ov0; nsr ip link set ov0 up
}
tr_entries() { # the transport's conntrack entries: "SRC>PATH" per entry
  nsr "$S9CT" dump 2>/dev/null | awk '$5 == "dport=51850" { sub("src=", "", $1); sub("mark=0x", "", $12); printf "%s>%s ", $1, substr($12, 1, 2) }'
}
ov_ping_start() { # the router's and a LAN host's inner pings (appending: one log each per run)
  nsr ping -D -n -i 0.2 -W 1 10.96.0.1 >> "$LOGS/ov.ping" 2>&1 &
  nsc ping -D -n -i 0.2 -W 1 -I 10.1.0.10 10.96.0.1 >> "$LOGS/lan.ping" 2>&1 &
}
ov_ping_stop() { pkill -f "ping -D -n -i 0.2 -W 1 .*10.96.0.1" 2>/dev/null; true; }
ov_first_after() { awk -v t0="$1" '/bytes from/ { gsub(/[\[\]]/, "", $1); if ($1 > t0) { print $1; exit } }' "$LOGS/${2:-ov}.ping"; }
sleep_until() { sleep "$(awk -v t="$1" -v n="$(now)" 'BEGIN { d = t - n; printf "%.3f", (d > 0 ? d : 0) }')"; }
since() { awk -v t="$1" -v n="$(now)" 'BEGIN { printf "%.1f", n - t }'; }

run() { # run FAM ARM TRAFFIC (not "f": s8_up's loops assign a global f)
  local fam=$1 arm=$2 tr=$3 t_fail t_res base r l i what
  echo "== transport over IPv$fam, arm $arm, traffic $tr"
  s9_up >/dev/null || { echo "setup failed"; return; }
  pin_to 1 3
  : > "$LOGS/ov.ping"; : > "$LOGS/lan.ping"
  overlay_up "$fam"; ov_ping_start
  sleep 4
  pin_end
  check "IPv$fam $arm $tr: transport pinned to a" "^[^ ]+>01 $" "$(tr_entries)"
  check "IPv$fam $arm $tr: inner traffic answered" "^[0-9]" "$(ov_first_after 0)"
  check "IPv$fam $arm $tr: the LAN host's inner traffic answered" "^[0-9]" "$(ov_first_after 0 lan)"
  [ "$tr" = keep ] && { ov_ping_stop; sleep 1; }
  # precondition at the failure itself: a handshake event while a and b are both
  # balanced can move the transport before the failure (seen once in 16 runs)
  check "IPv$fam $arm $tr: at the failure, the server sees a's address" '^(192\.0\.2\.2|\[2001:db8:a::2\]):' "$(nsi wg show OVS endpoints | awk '{ print $2 }')"
  obs "IPv$fam $arm $tr: before the failure, latest handshake $(( $(date +%s) - $(nsr wg show ov0 latest-handshakes | awk '{ print $2 }') )) s ago"
  t_fail=$(now); fail_path 1
  for i in $(seq 1 60); do
    sleep_until "$(awk -v t="$t_fail" -v i="$i" 'BEGIN { printf "%.3f", t + i }')"
    [ "$i" = 17 ] && { HEALTHY[4]="2 3"; HEALTHY[6]="2 3"; apply_health; obs "+$(since "$t_fail") s routing applied"; }
    if [ "$i" = 32 ] && [ "$arm" = delete ]; then
      nsr "$S9CT" dump --save "$RUN/tr.rec" 2>/dev/null; grep 'dport=51850' "$RUN/tr.rec" | grep 'mark=0x01' > "$RUN/tr1.rec"
      obs "+$(since "$t_fail") s delete: $(nsr "$S9CT" delete --from "$RUN/tr1.rec" | grep -c '^DEL ok') entries"
    fi
    [ "$i" = 40 ] && [ "$tr" = keep ] && { t_res=$(now); ov_ping_start; obs "+$(since "$t_fail") s inner pings resumed"; }
    case $i in 1|10|15|16|18|19|20|21|22|25|30|33|35|40|41|45|50|60) obs "+$(since "$t_fail") s: $(tr_entries)| server endpoint $(nsi wg show OVS endpoints | awk '{ print $2 }')" ;; esac
  done
  base=$t_fail; [ "$tr" = keep ] && base=$t_res
  r=$(ov_first_after "$(awk -v t="$base" 'BEGIN { printf "%.3f", t + 2 }')")
  l=$(ov_first_after "$(awk -v t="$base" 'BEGIN { printf "%.3f", t + 2 }')" lan)
  what=$([ "$tr" = keep ] && echo resumption || echo failure)
  check "IPv$fam $arm $tr: the router's inner traffic recovered within the run" "^[0-9]" "$r"
  check "IPv$fam $arm $tr: the LAN host's inner traffic recovered within the run" "^[0-9]" "$l"
  obs "IPv$fam $arm $tr: first inner reply $( [ -n "$r" ] && awk -v a="$r" -v b="$base" -v w="$what" 'BEGIN { printf "%.2f s after the %s", a - b, w }' || echo none), LAN host $( [ -n "$l" ] && awk -v a="$l" -v b="$base" 'BEGIN { printf "%.2f s", a - b }' || echo none); transport now $(tr_entries)"
  ov_ping_stop
  s9_next
}

for fm in ${FAMS:-4 6}; do for tm in ${TRAFFIC:-cont keep}; do for am in ${ARMS:-route delete}; do run "$fm" "$am" "$tm"; done; done; done   # not "f": s8_up assigns a global f
summary
