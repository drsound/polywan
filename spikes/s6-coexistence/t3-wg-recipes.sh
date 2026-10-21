#!/bin/bash
# t3: candidate recipes for a full WireGuard tunnel on a PolyWAN router, with
# the assertions of t1 (no plaintext on the uplinks, tunnel working, probes on
# their uplinks), plus wg-quick down and the failure of the transport's uplink.
#   RW1 Table = off; rules with explicit priorities before PolyWAN's range,
#       the fwmark match masked to wg-quick's 16 bits so that PolyWAN's field
#       does not change it; removed by priority in PreDown
#   RW2 AllowedIPs split in /1 halves (routes in the main table, reached
#       through PolyWAN's main bypass), plus a host route for the endpoint
set -u
. "$(dirname "$0")/s6lib.sh"
trap 'pw_stop; topo_down' EXIT

rw1_conf() { # rewrite the wg-quick file for RW1
  local f=$WG/wg0.conf
  sed -i 's/^Address = .*/&\nTable = off\nFwMark = 0xca6c\nPostUp = ip -4 route add default dev %i table 51820; ip -6 route add default dev %i table 51820\nPostUp = ip -4 rule add pref 990 table main suppress_prefixlength 0; ip -6 rule add pref 990 table main suppress_prefixlength 0\nPostUp = ip -4 rule add pref 991 not fwmark 0xca6c\/0xffff table 51820; ip -6 rule add pref 991 not fwmark 0xca6c\/0xffff table 51820\nPreDown = ip -4 rule del pref 991; ip -6 rule del pref 991; ip -4 rule del pref 990; ip -6 rule del pref 990/' "$f"
}
rw2_conf() { # rewrite the wg-quick file for RW2; $1 is the transport family
  local f=$WG/wg0.conf
  sed -i 's|^AllowedIPs = .*|AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1|' "$f"
  if [ "$1" = 6 ]; then
    sed -i 's/^Address = .*/&\nPostUp = ip -6 route add 2001:db8:ff04::2\/128 via fe80::1 dev wana\nPreDown = ip -6 route del 2001:db8:ff04::2\/128/' "$f"
  else
    sed -i 's/^Address = .*/&\nPostUp = ip -4 route add 198.18.4.2\/32 via 192.0.2.1 dev wana\nPreDown = ip -4 route del 198.18.4.2\/32/' "$f"
  fi
}

run_recipe() { # run_recipe NAME TRANSPORT ORDER
  local name=$1 F=$2 order=$3
  echo
  log "== $name, tunnel transport IPv$F, $order"
  topo_up
  wg_setup "$F"
  case $name in RW1) rw1_conf ;; RW2) rw2_conf "$F" ;; esac
  pw_config
  if [ "$order" = wg-first ]; then wg_up; pw_start; sleep 3; else pw_start; sleep 3; wg_up; fi
  sleep 2
  snapshot "$name"
  wg_state "$name"
  counters_reset; traffic "$name"; sleep 3; observe "$name"
  pw_status | grep -E 'status|active'
  pw_warnings 4

  log "-- $name: wg-quick down and up"
  pw_rules 4 > "$RUN/rules4.before"; pw_rules 6 > "$RUN/rules6.before"
  wg_down
  echo "  [$name-down] PolyWAN rules missing: v4 $(pw_rules 4 | comm -23 "$RUN/rules4.before" - | tr '\n' ';') v6 $(pw_rules 6 | comm -23 "$RUN/rules6.before" - | tr '\n' ';') events: $(pw_events)"
  echo "  [$name-down] foreign rules left: $(nsr ip -4 rule | grep -v -e 'proto 249' -e 'lookup local' -e '^3276[67]:' | tr -s '\t ' ' ' | tr '\n' ';')"
  wg_up
  sleep 2
  wg_state "$name-up"

  # The uplink carrying the transport fails (its interface goes down).
  local up mark
  mark=$(nsr conntrack -L -f ipv$F -p udp --dport 51820 2>/dev/null | grep -o 'mark=[0-9]*' | head -1 | cut -d= -f2)
  if [ $(( (${mark:-0} >> 16) & 0xff )) = 2 ]; then up=wanb; else up=wana; fi
  log "-- $name: the transport's conntrack mark is ${mark:-none} (path $(( (${mark:-0} >> 16) & 0xff ))); $up goes down"
  ip -n "$P-r" link set "$up" down
  local i ok=
  for i in $(seq 1 45); do
    if nsr ping -c1 -W1 -q 10.200.0.1 >/dev/null 2>&1; then ok=$i; break; fi
  done
  echo "  [$name-fail $up] tunnel ping: $([ -n "$ok" ] && echo "recovered after about $ok s" || echo "not recovered within 45 s")"
  wg_state "$name-fail"
  ip -n "$P-r" link set "$up" up
  pw_stop
  wg_down
}

for F in 4 6; do
  run_recipe RW1 $F pw-first
  run_recipe RW1 $F wg-first
  run_recipe RW2 $F pw-first
done
