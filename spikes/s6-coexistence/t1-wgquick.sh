#!/bin/bash
# t1: wg-quick full tunnel (AllowedIPs 0.0.0.0/0, ::/0) next to PolyWAN 2.0.
# For each transport family of the tunnel (IPv4, IPv6) and both inner
# families:
#   W0 wg-quick alone (control)
#   W1 wg-quick, then PolyWAN; then a reload that replaces PolyWAN's table
#      (its chains are registered again, after wg-quick's)
#   W2 PolyWAN, then wg-quick
#   W3 W2, then PolyWAN restarted
#   W4 W2, then wg-quick down and up while PolyWAN runs
#   W5 W1, then wg-quick down while PolyWAN runs
#   WP PolyWAN alone with the UDP policies (control for W1's policy check)
# Plaintext is the marker seen on the provider side of an uplink; tunnelled
# traffic is the marker seen after wgsrv's wg0.
set -u
. "$(dirname "$0")/s6lib.sh"
trap 'pw_stop; topo_down' EXIT

POLICY='
[[policy]]
name = "udp4-via-b"
family = "ipv4"
protocol = "udp"
destination = "198.18.100.0/24"
uplink = "b"
fallback = "block"

[[policy]]
name = "udp6-via-b"
family = "ipv6"
protocol = "udp"
destination = "2001:db8:100::/64"
uplink = "b"
fallback = "block"
'
EXTRA_POLICY='
[[policy]]
name = "unused"
family = "ipv4"
protocol = "tcp"
destination_port = 9999
uplink = "a"
'

# udp_policy LABEL: 8 UDP flows per family from the client; the policy sends them via b.
udp_policy() {
  echo "  [$1] client UDP flows (policy: via b = 198.51.100.2 / 2001:db8:b::2): $(nsc $S6TOOL send $T4 $T6 --count 8 --tag "$1" | python3 -c 'import json,sys; d=json.load(sys.stdin); print({k: v["seen_as"] or v["errors"] for k, v in d.items() if k.startswith("udp")})')"
}

case_w() { # case_w NAME TRANSPORT
  echo
  log "== $1, tunnel transport IPv$2"
  topo_up
  wg_setup "$2"
}

for F in 4 6; do
  case_w W0 $F
  # A plain host: its default route goes to an uplink, not to the leak sink.
  ip -n "$P-r" route del default dev wanx
  ip -n "$P-r" -6 route del default dev wanx
  wg_up
  snapshot W0
  wg_state W0
  counters_reset; traffic W0; observe W0

  if [ "$F" = 4 ]; then
    echo; log "== WP, PolyWAN alone with the UDP policies"
    topo_up
    pw_config 0x00ff0000 "$POLICY"
    pw_start
    sleep 3
    udp_policy WP
    pw_stop
  fi

  case_w W1 $F
  wg_up
  pw_config 0x00ff0000 "$POLICY"
  pw_start
  sleep 3
  snapshot W1
  wg_state W1
  counters_reset; traffic W1; observe W1
  udp_policy W1
  pw_status
  pw_warnings
  log "-- W1 reload with one more policy (PolyWAN's table replaced)"
  pw_config 0x00ff0000 "$POLICY$EXTRA_POLICY"
  nsr "$S6BIN/polywan" reload --socket "$PW/api.sock" 2>&1 | sed 's/^/  reload: /'
  sleep 1
  snapshot W1-reload
  udp_policy W1-reload
  pw_stop

  case_w W2 $F
  pw_config
  pw_start
  sleep 3
  wg_up
  sleep 3
  snapshot W2
  wg_state W2
  counters_reset; traffic W2; observe W2
  sleep 6
  pw_status
  log "-- W3 PolyWAN restarted (its shutdown cleanup leaves wg-quick's rules)"
  pw_stop
  snapshot W3-stopped
  pw_start || true
  pw_warnings 4
  pw_stop

  case_w W4 $F
  pw_config
  pw_start
  sleep 3
  wg_up
  sleep 1
  pw_rules 4 > "$RUN/rules4.before"; pw_rules 6 > "$RUN/rules6.before"
  log "-- W4 wg-quick down"
  nsr wg-quick down "$WG/wg0.conf" 2>&1 | grep -c 'rule delete table main suppress_prefixlength 0' | sed 's/^/  wg-quick down: deletions of "table main suppress_prefixlength 0": /'
  snapshot W4-down
  echo "  [W4-down] PolyWAN rules missing: v4 $(pw_rules 4 | comm -23 "$RUN/rules4.before" - | tr '\n' ';') v6 $(pw_rules 6 | comm -23 "$RUN/rules6.before" - | tr '\n' ';')"
  echo "  [W4-down] events: $(pw_events)"
  pw_status | grep status
  counters_reset; traffic W4-down; observe W4-down
  client_outage W4-down 90
  echo "  [W4-down] PolyWAN rules missing now: v4 $(pw_rules 4 | comm -23 "$RUN/rules4.before" - | tr '\n' ';') v6 $(pw_rules 6 | comm -23 "$RUN/rules6.before" - | tr '\n' ';')"
  echo "  [W4-down] events: $(pw_events)"
  log "-- W4 wg-quick up again"
  wg_up
  snapshot W4-up
  wg_state W4-up
  pw_stop

  case_w W5 $F
  wg_up
  pw_config
  pw_start
  sleep 3
  pw_rules 4 > "$RUN/rules4.before"; pw_rules 6 > "$RUN/rules6.before"
  log "-- W5 wg-quick down"
  nsr wg-quick down "$WG/wg0.conf" 2>&1 | grep -c 'rule delete table main suppress_prefixlength 0' | sed 's/^/  wg-quick down: deletions of "table main suppress_prefixlength 0": /'
  echo "  [W5-down] PolyWAN rules missing: v4 $(pw_rules 4 | comm -23 "$RUN/rules4.before" - | tr '\n' ';') v6 $(pw_rules 6 | comm -23 "$RUN/rules6.before" - | tr '\n' ';')"
  echo "  [W5-down] events: $(pw_events)"
  client_outage W5-down 90
  pw_stop
done
