#!/bin/bash
# t11 (S6c, round 4): the kill-switch filter with one WireGuard overlay and
# the overlay as a path (r4lib.sh), emulated on PolyWAN 2.0.0.
#
# Setup of every case but m1: layout P (round 2), overlay id 3, the filter
# with WireGuard's transport selector; R3's policies plus "dns-a" (UDP 53 to
# the provider's resolver 192.0.2.1 -> a, block), so that a local policy
# towards a has its rule; a main-table 10.88.0.0/16 through a; a temporary
# IPv6 address on wana; dnsmasq on the router (the LAN's resolver, no cache,
# both upstreams 198.18.100.53 and 2001:db8:100::53 queried) and an
# authoritative dnsmasq in inet (s6.test); per-kind counters on the providers
# (s6obs4: "stray" is anything that is not a probe, transport, inbound reply
# or link plumbing); a counter of ICMP errors delivered to the LAN client.
#
# Cases:
#   m1          an output filter after a route chain sees the pre-reroute
#               oifname (namespaces of its own); router connections pinned to
#               an uplink while an overlay default is present (rejected in
#               output: their source rules route the first lookup to the
#               uplink); a foreign output route chain rerouting router
#               traffic from the overlay to an uplink, with the postrouting
#               guard (asserted) and without it (KS_POST=0, observed)
#   rev         the reverse of m1: a route chain moving a packet off the
#               first device; connections through the overlay to the
#               router's uplink address, with the output guard's overlay
#               skip (KS_OUTOV=1, asserted) and without it (observed)
#   core:F      transport family F: every protected state (default usable,
#               peer dead, withdrawn), the exceptions with counter deltas,
#               errors and times, DNS, decision 3 with and without the filter
#   cont:ks, cont:noks  inner TCP continuity across withdrawal and
#               restoration on the same connections, 30 s recovery window,
#               with and without the filter
#   pre         connections opened before the filter is enabled; toggling
#   neg         negative controls and the label's provenance
#   drop        KS_VERDICT=drop: errors and times (control of G3)
#   single      KS_LABEL=single: the balance fallback (control of the label)
#   host        forwarding off, manage_sysctls = false: router assertions
#
# CASES, e.g. "m1 core:4"; default: all of them, core with both families.
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
. "$(dirname "$0")/r4lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t11-$(uname -r)}
trap 'derive_stop; repair_stop; pw_stop; topo_down; r3_summary' EXIT
export PW_ROUTING_EXTRA='reconcile_interval = "10s"'
r4_header
SPIDS=
ENC_A_BLOCK=$(enc $((0xc0 + 1))) ENC_B_BAL=$(enc $((0x80 + 2)))

POLICIES4="$POLICIES
[[policy]]
name = \"dns-a\"
family = \"ipv4\"
protocol = \"udp\"
destination = \"192.0.2.1/32\"
destination_port = 53
uplink = \"a\"
fallback = \"block\""

# ------------------------------------------------------------------ setup
client_icmp_up() { # ICMP errors delivered to the LAN client (admin-prohibited and others)
  nsc nft -f - <<'EOF'
table inet s6cicmp {
  counter prohib {}
  counter other {}
  chain in {
    type filter hook input priority 0; policy accept;
    icmp type destination-unreachable icmp code admin-prohibited counter name prohib
    icmpv6 type destination-unreachable icmpv6 code admin-prohibited counter name prohib
    icmp type destination-unreachable counter name other
    icmpv6 type destination-unreachable counter name other
  }
}
EOF
}
client_icmp() { nsc nft -j list counter inet s6cicmp "$1" | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])'; }
providers_serve() { # servers on the providers' own addresses, for on-link destinations (as t8)
  local n
  for n in a b; do
    nsp $n $PEER serve >/dev/null 2>&1 &
    nsp $n nft add table inet s6redir
    nsp $n nft add chain inet s6redir pre '{ type nat hook prerouting priority dstnat; policy accept; }'
    nsp $n nft add rule inet s6redir pre meta l4proto '{ tcp, udp }' th dport 20000-28999 redirect to :7
  done
}
# setup TFAM [KS]: everything up, the filter installed unless KS=noks.
setup() {
  base_up
  nsr sysctl -qw net.ipv6.conf.wana.use_tempaddr=2
  ip -n "$P-r" -6 addr add 2001:db8:a::100/64 dev wana mngtmpaddr
  providers_serve
  obs4_up
  client_icmp_up
  dns_up
  wg_setup "$1"; wg_overlay_conf
  pw_config $MASK "$POLICIES4"
  pw_start; wg_up
  ov_add P 51820 $WG_SEL
  KS_TRANSPORTS=$WG_TR
  path_install wg0:$WG_ID:51820
  [ "${2:-ks}" = noks ] || ks_install
  ip -n "$P-r" route add 10.88.0.0/16 via 192.0.2.1 dev wana
  sleep 2
  TMP6=$(nsr ip -6 addr show dev wana temporary | awk '/inet6/{print $2}' | cut -d/ -f1 | head -1)
  note "$CASE setup" "temporary address ${TMP6:-none}; filter $(ks_present); transports $KS_TRANSPORTS"
}
teardown() { derive_stop; repair_stop; pw_stop; wg_down; }

streams() { # streams BASE SECONDS [NS...]: TCP and UDP long flows, both families, from each NS (default c r), ports BASE..
  # STREAM_RETRY=1: TCP keeps trying with fresh connections until the end.
  local p=$1 s=$2 n d pr r; shift 2
  for n in ${@:-c r}; do for d in $T4 $T6; do for pr in tcp udp; do
    r=; [ "${STREAM_RETRY:-0}" = 1 ] && [ $pr = tcp ] && r=--retry
    nsp $n $S6TOOL stream "$d" --proto $pr --port $p --seconds "$s" --tag "s$p" $r > "$RUN/stream-$p.json" 2>&1 &
    SPIDS="$SPIDS $!"; p=$((p + 1))
  done; done; done
}
oneway() { # oneway BASE SECONDS: one-way UDP from the LAN and the router, both families, ports BASE..BASE+3 (29900-29999: inet answers nothing)
  local p=$1 n d
  for n in c r; do for d in $T4 $T6; do
    nsp $n $S6TOOL stream "$d" --proto udp --port $p --seconds "$2" --tag "o$p" > "$RUN/stream-$p.json" 2>&1 &
    SPIDS="$SPIDS $!"; p=$((p + 1))
  done; done
}
oneway_paths() { local p out=; for p in $(seq "$1" $(($1 + 3))); do out="$out $(ct_path_of udp $p)"; done; echo $out; }
streams_report() { local p; for p in $(seq "$1" $(($1 + ${2:-8} - 1))); do echo "    $p: $(cat "$RUN/stream-$p.json" 2>/dev/null)"; done; }
streams_wait() { wait $SPIDS 2>/dev/null; SPIDS=; }

# blocked LABEL NS ARGS...: flows that must fail, seen on no observation point, rejected by the filter (counter delta).
blocked() {
  local l=$1 n=$2 r0; shift 2
  r0=$(ks_rejected)
  expect "$l" "$n" "fail via=-" "$@"
  assert_eq "$l: rejected by the filter" "$([ "$(ks_rejected)" -gt "$r0" ] && echo yes || echo "no (delta 0)")" yes
}
# excepted LABEL COUNTER NS EXPECTATION ARGS...: flows that pass through one exception (its counter grows).
excepted() {
  local l=$1 c=$2 n=$3 e=$4 c0; shift 4
  c0=$(ks_counter "$c")
  expect "$l" "$n" "$e" "$@"
  assert_eq "$l: through exception $c" "$([ "$(ks_counter "$c")" -gt "$c0" ] && echo yes || echo "no (delta 0)")" yes
}
stray_zero() { # stray_zero LABEL: nothing but probes, transports, inbound replies and plumbing reached the providers since the reset
  assert_eq "$1: stray packets on the providers" "$(obs4 stray)" 0
  echo "    provider kinds:$(obs4_all)"
}

# ===================================================================== m1
case_m1() {
  CASE=m1; echo; log "== $CASE: output oifname after a reroute"
  ip netns add s6oif; ip netns add s6oifp
  ip link add va netns s6oif type veth peer name pa netns s6oifp
  ip link add vb netns s6oif type veth peer name pb netns s6oifp
  local i
  for i in va vb lo; do ip -n s6oif link set $i up; done
  for i in pa pb; do ip -n s6oifp link set $i up; done
  ip -n s6oif addr add 10.9.1.2/24 dev va; ip -n s6oif addr add 10.9.2.2/24 dev vb
  ip -n s6oif route add default via 10.9.1.1 dev va
  ip -n s6oif route add default via 10.9.2.1 dev vb table 100
  ip -n s6oif rule add pref 10 fwmark 1 lookup 100
  ip -n s6oif neigh add 10.9.1.1 lladdr 02:00:00:00:00:01 dev va
  ip -n s6oif neigh add 10.9.2.1 lladdr 02:00:00:00:00:02 dev vb
  ip netns exec s6oif nft -f - <<'EOF'
table inet t {
  counter out_va {}
  counter out_vb {}
  counter out_nh_b {}
  counter post_va {}
  counter post_vb {}
  chain r {
    type route hook output priority -150; policy accept;
    udp dport 9999 meta mark set 1
  }
  chain f {
    type filter hook output priority 0; policy accept;
    udp dport 9999 oifname "va" counter name out_va
    udp dport 9999 oifname "vb" counter name out_vb
    udp dport 9999 rt ip nexthop 10.9.2.1 counter name out_nh_b
  }
  chain p {
    type filter hook postrouting priority 0; policy accept;
    udp dport 9999 oifname "va" counter name post_va
    udp dport 9999 oifname "vb" counter name post_vb
  }
}
EOF
  ip netns exec s6oif python3 -c 'import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"x",("198.18.0.1",9999))'
  local c
  c=$(ip netns exec s6oif nft -j list counters table inet t | python3 -c 'import json,sys; print(" ".join("%s=%d" % (o["counter"]["name"], o["counter"]["packets"]) for o in json.load(sys.stdin)["nftables"] if "counter" in o))')
  assert_eq "$CASE output filter sees the pre-reroute device, postrouting the final one" "$c" "out_va=1 out_vb=0 out_nh_b=1 post_va=0 post_vb=1"
  ip netns del s6oif; ip netns del s6oifp

  CASE=m1-pinned; echo; log "== $CASE: router connections pinned to the uplinks while an overlay default is present"
  setup 4 noks
  # Overlay rules away: router streams pinned to the uplinks; then the overlay default and the filter.
  local f
  for f in 4 6; do nsr ip -$f rule del pref $OV_DEFAULT; nsr ip -$f rule del pref $OV_BYPASS; done
  streams 29101 14 r
  sleep 3
  note "$CASE pinned" "long-flow ports on uplinks: $(ports_seen a b); conntrack path values $(ct_path_of tcp 29101)"
  for f in 4 6; do
    nsr ip -$f rule add pref $OV_BYPASS not fwmark $WG_SEL lookup 51820 suppress_prefixlength 0
    nsr ip -$f rule add pref $OV_DEFAULT not fwmark $WG_SEL lookup 51820
  done
  ks_install; ks_reset
  obs_flush
  sleep 5
  assert_eq "$CASE pinned router streams on the uplinks with the filter" "$(ports_seen a b)" "-"
  assert_eq "$CASE pinned router streams rejected in output (their source rules route the first lookup to the uplink)" \
    "$([ "$(ks_counter rej_output)" -gt 0 ] && echo yes || echo no) drop_post=$(ks_counter drop_post)" "yes drop_post=0"
  streams_wait; streams_report 29101 4
  teardown; topo_down

  # A foreign route chain rerouting router traffic from the overlay to uplink b (policy-routing tools do this).
  local post
  for post in 1 0; do
    CASE=m1-foreign-post$post; echo; log "== $CASE: a foreign output route chain reroutes into an uplink"
    KS_POST=$post
    setup 4
    ip -n "$P-r" route add default via 198.51.100.1 dev wanb table 77
    ip -n "$P-r" -6 route add default via fe80::1 dev wanb table 77
    for f in 4 6; do nsr ip -$f rule add pref 500 fwmark 0x10/0x10 lookup 77; done
    nsr nft -f - <<'ROUTE'
table inet s6foreignroute {
  chain out {
    type route hook output priority -160; policy accept;
    meta l4proto { tcp, udp } th dport 29190-29199 meta mark set meta mark | 0x10
  }
}
ROUTE
    ks_reset; obs_flush
    nsr $S6TOOL stream $T4 --proto udp --port 29191 --seconds 3 > "$RUN/stream-29191.json" 2>&1
    nsr $S6TOOL stream $T6 --proto udp --port 29192 --seconds 3 > "$RUN/stream-29192.json" 2>&1
    nsr $S6TOOL stream $T4 --proto tcp --port 29193 --seconds 3 --timeout 3 > "$RUN/stream-29193.json" 2>&1
    if [ $post = 1 ]; then
      assert_eq "$CASE rerouted router traffic on the uplinks" "$(ports_seen a b)" "-"
      assert_eq "$CASE output guard saw the overlay, postrouting dropped" \
        "rej_output=$(ks_counter rej_output) post=$([ "$(ks_counter drop_post)" -gt 0 ] && echo yes || echo no)" "rej_output=0 post=yes"
    else
      note "$CASE without the postrouting guard: rerouted router traffic on the uplinks" "$(ports_seen a b); filter counters $(ks_counters)"
    fi
    streams_report 29191 3
    nsr nft delete table inet s6foreignroute
    teardown; topo_down
  done
  KS_POST=1
}

# ==================================================================== rev
# The reverse of m1: a route chain moves a packet off an uplink into the overlay. Microtest first,
# then the case PolyWAN's layout produces: a connection arriving through the overlay at the router's
# uplink address; its replies are routed first by the source rule (wana), then rerouted into wg0
# by the restored overlay id.
case_rev() {
  CASE=rev-micro; echo; log "== $CASE: output oifname when a route chain moves a packet off the first device"
  ip netns add s6oif; ip netns add s6oifp
  ip link add va netns s6oif type veth peer name pa netns s6oifp
  ip link add vb netns s6oif type veth peer name pb netns s6oifp
  local i
  for i in va vb lo; do ip -n s6oif link set $i up; done
  for i in pa pb; do ip -n s6oifp link set $i up; done
  ip -n s6oif addr add 10.9.1.2/24 dev va; ip -n s6oif addr add 10.9.2.2/24 dev vb
  ip -n s6oif route add default via 10.9.1.1 dev va
  ip -n s6oif route add default via 10.9.2.1 dev vb table 100
  ip -n s6oif rule add pref 10 fwmark 1 lookup 100
  ip -n s6oif neigh add 10.9.1.1 lladdr 02:00:00:00:00:01 dev va
  ip -n s6oif neigh add 10.9.2.1 lladdr 02:00:00:00:00:02 dev vb
  # va plays the uplink, vb the overlay: a guard on va in output rejects what actually leaves through vb.
  ip netns exec s6oif nft -f - <<'EOF'
table inet t {
  counter post_vb {}
  counter rejected {}
  chain r {
    type route hook output priority -150; policy accept;
    udp dport 9999 meta mark set 1
  }
  chain f {
    type filter hook output priority 0; policy accept;
    udp dport 9999 oifname "va" counter name rejected reject
  }
  chain p {
    type filter hook postrouting priority 0; policy accept;
    udp dport 9999 oifname "vb" counter name post_vb
  }
}
EOF
  local r
  r=$(ip netns exec s6oif python3 -c 'import socket,errno
try: socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"x",("198.18.0.1",9999)); print("sent")
except OSError as e: print(errno.errorcode.get(e.errno))')
  local c
  c=$(ip netns exec s6oif nft -j list counters table inet t | python3 -c 'import json,sys; print(" ".join("%s=%d" % (o["counter"]["name"], o["counter"]["packets"]) for o in json.load(sys.stdin)["nftables"] if "counter" in o))')
  assert_eq "$CASE an output guard on the first device rejects a packet moved off it" "$r $c" "EPERM post_vb=0 rejected=1"
  ip netns del s6oif; ip netns del s6oifp

  local ov
  for ov in 0 1; do
    CASE=rev-outov$ov; echo; log "== $CASE: connections through the overlay to the router's uplink address"
    KS_OUTOV=$ov
    setup 4
    # wgsrv reaches the address of the uplink that does not carry the transport (its endpoint is the
    # other one) through the tunnel, and accepts it as a source of the router's peer.
    local tu ua
    tu=$(transport_uplink wg_transport)
    if [ "$tu" = wana ]; then ua=198.51.100.2; else ua=192.0.2.2; fi
    note "$CASE target" "transport on $tu, connections to $ua"
    ip -n "$P-w" route add $ua/32 dev wg0
    nsp w wg set wg0 peer "$(cat "$WG/r.pub")" allowed-ips 10.200.0.2/32,fd00:200::2/128,10.1.0.0/24,fd00:1::/64,$ua/32
    ks_reset
    local r0
    r0=$(ks_counter rej_output)
    if [ $ov = 1 ]; then
      expect "$CASE in through the overlay to the uplink address" w "ok via=w" $ua --pool in --port 7 --src 198.18.4.2
      assert_eq "$CASE path value 3, not rejected in output, skipped there" \
        "$(ct_path_of tcp 7 198.18.4.2) rej_output+$(( $(ks_counter rej_output) - r0 )) skip_ov>0=$([ "$(ks_counter skip_ov)" -gt 0 ] && echo yes || echo no)" "3 rej_output+0 skip_ov>0=yes"
    else
      expect "$CASE in through the overlay to the uplink address (observed)" w obs $ua --pool in --port 7 --src 198.18.4.2
      note "$CASE without the overlay skip" "rejected in output: $(( $(ks_counter rej_output) - r0 )); path values $(ct_path_of tcp 7 198.18.4.2)"
    fi
    teardown; topo_down
  done
  KS_OUTOV=1
}

# =================================================================== cont
# Continuity of inner TCP across withdrawal and restoration, on the same connections: long flows
# with a progress log, the overlay withdrawn for 6 s, then a 30 s recovery window. Asserted: every
# TCP flow receives echoes after the restoration (received at the end > received at restoration);
# the time to the first post-restoration echo is observed. With the filter (ks) and without (noks).
case_cont() {
  local mode=$1
  CASE=cont-$mode; echo; log "== $CASE"
  setup 4 $([ $mode = noks ] && echo noks)
  local p n d pr
  p=29031
  for n in c r; do for d in $T4 $T6; do for pr in tcp udp; do
    : > "$RUN/prog-$p"
    nsp $n $S6TOOL stream "$d" --proto $pr --port $p --seconds 45 --tag "c$p" --progress "$RUN/prog-$p" > "$RUN/stream-$p.json" 2>&1 &
    SPIDS="$SPIDS $!"; p=$((p + 1))
  done; done; done
  sleep 4
  obs_flush
  wg_down
  sleep 6
  assert_eq "$CASE withdrawn: inner flows on the uplinks" "$(ports_seen a b)" "-"
  local t_up
  t_up=$(date +%s.%N)
  wg_up
  local at_up=
  for p in 29031 29033 29035 29037; do at_up="$at_up $(tail -1 "$RUN/prog-$p" | awk '{print $3}')"; done
  streams_wait
  local q res= first= i=0
  for p in 29031 29033 29035 29037; do
    i=$((i + 1))
    q=$(echo $at_up | cut -d' ' -f$i)
    local fin
    fin=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["received"])' "$RUN/stream-$p.json")
    res="$res$([ "$fin" -gt "$q" ] && echo y || echo n)"
    first="$first $p:$(awk -v q="$q" -v t="$t_up" '$3 > q {printf "%.1f", $4 - t; exit}' "$RUN/prog-$p")s"
  done
  assert_eq "$CASE restored: echoes after the restoration on every TCP connection (LAN v4, LAN v6, router v4, router v6)" "$res" yyyy
  note "$CASE first echo after wg-quick up began, per TCP flow" "$first; received at restoration:$at_up"
  streams_report 29031
  teardown
}

# =================================================================== core
case_core() {
  local tf=$1
  CASE=core-$tf; echo; log "== $CASE"
  setup "$tf"
  snap up

  log "-- overlay default usable"
  ks_reset; obs4_reset; counters_reset
  expect "$CASE up out-router" r "ok via=w" $T4 $T6
  expect "$CASE up out-lan" c "ok via=w" $T4 $T6
  [ -n "$TMP6" ] && blocked "$CASE up router bound to the temporary address" r $T6 --src "$TMP6"
  excepted "$CASE up in-router" ex_reply i "ok via=arrival" 192.0.2.2 198.51.100.2 2001:db8:a::2 2001:db8:b::2 --pool in --port 7
  excepted "$CASE up in-dnat" ex_reply i "ok via=arrival" 192.0.2.2 198.51.100.2 2001:db8:a::2 2001:db8:b::2 --pool in --port 8007
  expect "$CASE up router-lan" r "ok via=-" 10.1.0.2 fd00:1::2
  probes_check "$CASE up"
  excepted "$CASE up policy-udp to b" ex_label c "ok via=b" $T4 $T6 --pool pb --proto udp
  excepted "$CASE up policy-tcp to b" ex_label c "ok via=b" $T4 $T6 --pool pk --proto tcp
  blocked "$CASE up bound-a" r $T4 --src 192.0.2.2
  blocked "$CASE up bound-a6" r $T6 --src 2001:db8:a::2
  blocked "$CASE up bound-b" r $T4 --src 198.51.100.2
  blocked "$CASE up bound-b6" r $T6 --src 2001:db8:b::2
  blocked "$CASE up router main /16 through a" r 10.88.0.1
  blocked "$CASE up router on-link" r 192.0.2.1 2001:db8:a::1
  blocked "$CASE up lan on-link" c 192.0.2.1 2001:db8:a::1
  local d0
  d0=$(obs4 dns)
  nsr $S6TOOL resolve x.s6.test --server 192.0.2.1 --timeout 1 | sed "s/^/  OBS [$CASE up resolver 192.0.2.1, no mark] /"; OBSERVED=$((OBSERVED + 1))
  assert_eq "$CASE up: no DNS query on the providers" "$(obs4 dns)" "$d0"
  local r
  r=$(nsc $S6TOOL resolve x.s6.test --server 10.1.0.1 --timeout 3)
  assert_eq "$CASE up: LAN resolves through the router" "$(echo "$r" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ok"])')" True
  r=$(nsc $S6TOOL resolve x.s6.test --server fd00:1::1 --qtype AAAA --timeout 3)
  assert_eq "$CASE up: LAN resolves AAAA through the router's IPv6 address" "$(echo "$r" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ok"])')" True
  assert_eq "$CASE up: router DNS upstreams on the providers" "$(obs4 dns)" "$d0"
  note "$CASE up filter counters" "$(ks_counters)"
  note "$CASE up provider kinds" "$(obs4_all)"

  log "-- overlay default present, peer dead"
  nsp w nft -f - <<'DEAD'
table inet s6dead {
  chain in {
    type filter hook prerouting priority -300; policy accept;
    udp dport 51820 drop
  }
}
DEAD
  sleep 1; ks_reset; obs4_reset; counters_reset
  expect "$CASE dead out-router" r "fail via=-" $T4 $T6
  expect "$CASE dead out-lan" c "fail via=-" $T4 $T6
  streams 29201 6
  sleep 7; streams_wait
  assert_eq "$CASE dead: long flows on the uplinks" "$(ports_seen a b)" "-"
  stray_zero "$CASE dead"
  nsp w nft delete table inet s6dead
  sleep 3

  log "-- inner flows across wg-quick down (filter on)"
  streams 29001 16
  oneway 29961 16
  sleep 3
  note "$CASE before down" "long-flow ports on uplinks: $(ports_seen a b); in the tunnel: $(ports_seen w)"
  assert_eq "$CASE one-way inner flows: path values" "$(oneway_paths 29961)" "$WG_ID $WG_ID $WG_ID $WG_ID"
  obs_flush; obs4_reset; ks_reset
  wg_down
  sleep 6
  assert_eq "$CASE withdrawn: inner flows on the uplinks" "$(ports_seen a b)" "-"
  note "$CASE withdrawn: inner flows' path values" "tcp $(ct_path_of tcp 29001) udp $(ct_path_of udp 29002)"
  assert_eq "$CASE withdrawn: one-way inner flows keep their path value" "$(oneway_paths 29961)" "$WG_ID $WG_ID $WG_ID $WG_ID"
  obs_flush
  wg_up
  sleep 5
  assert_eq "$CASE restored: inner flows of the LAN and the router in the tunnel again" \
    "$(for p in 29001 29002 29003 29004 29005 29006 29007 29008 29961 29962 29963 29964; do ports_seen w | grep -q ":$p\b" && echo -n y || echo -n n; done)" yyyyyyyyyyyy
  streams_wait; streams_report 29001; streams_report 29961 4
  wg_down
  sleep 2

  log "-- overlay withdrawn"
  ks_reset; obs4_reset; counters_reset
  blocked "$CASE down out-lan" c $T4 $T6
  blocked "$CASE down out-router" r $T4 $T6
  [ -n "$TMP6" ] && blocked "$CASE down router bound to the temporary address" r $T6 --src "$TMP6"
  blocked "$CASE down bound-a" r $T4 --src 192.0.2.2
  blocked "$CASE down bound-b6" r $T6 --src 2001:db8:b::2
  blocked "$CASE down router main /16 through a" r 10.88.0.1
  blocked "$CASE down router on-link" r 192.0.2.1 2001:db8:a::1
  stray_zero "$CASE down unpoliced"
  excepted "$CASE down in-router" ex_reply i "ok via=arrival" 192.0.2.2 198.51.100.2 2001:db8:a::2 2001:db8:b::2 --pool in --port 7
  excepted "$CASE down in-dnat" ex_reply i "ok via=arrival" 192.0.2.2 198.51.100.2 2001:db8:a::2 2001:db8:b::2 --pool in --port 8007
  probes_check "$CASE down"
  assert_eq "$CASE down: probes through their exception" "$([ "$(ks_counter ex_probe)" -gt 0 ] && echo yes || echo no)" yes
  wait_active "a, b"
  excepted "$CASE down policy-udp to b" ex_label c "ok via=b" $T4 $T6 --pool pb --proto udp
  excepted "$CASE down policy-tcp to b" ex_label c "ok via=b" $T4 $T6 --pool pk --proto tcp
  local l0
  d0=$(obs4 dns) l0=$(ks_counter ex_label)
  nsc $S6TOOL resolve x.s6.test --server 192.0.2.1 --timeout 1 > /dev/null
  assert_eq "$CASE down: LAN query to the provider's resolver (policy dns-a) on a, labelled" \
    "$(( $(obs4 dns) - d0 )) $([ "$(ks_counter ex_label)" -gt "$l0" ] && echo labelled || echo unlabelled)" "1 labelled"
  d0=$(obs4 dns)
  nsr $S6TOOL resolve x.s6.test --server 192.0.2.1 --timeout 1 --mark "$ENC_A_BLOCK" > /dev/null
  assert_eq "$CASE down: local-policy query to the provider's resolver on a" "$(( $(obs4 dns) - d0 ))" 1
  d0=$(obs4 dns)
  nsr $S6TOOL resolve x.s6.test --server 192.0.2.1 --timeout 1 > /dev/null
  assert_eq "$CASE down: unmarked query to the provider's resolver" "$(( $(obs4 dns) - d0 ))" 0

  log "-- plumbing"
  local c0
  c0=$(obs4 dhcp)
  nsr python3 -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"wana"); s.bind(("0.0.0.0",68)); s.sendto(b"\x01"*240,("192.0.2.1",67))
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"wana"); s.bind(("::",546)); s.sendto(b"\x01"*40,("ff02::1:2",547,0,socket.if_nametoindex("wana")))'
  sleep 0.5
  assert_eq "$CASE DHCP client packets on the provider" "$(( $(obs4 dhcp) - c0 ))" 2
  c0=$(obs4 rs)
  nsr python3 -c 'import socket
s=socket.socket(socket.AF_INET6,socket.SOCK_RAW,socket.IPPROTO_ICMPV6); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_HOPS,255)
s.sendto(bytes([133,0,0,0,0,0,0,0]),("ff02::2",0,0,socket.if_nametoindex("wana")))'
  sleep 0.5
  assert_eq "$CASE router solicitation on the provider" "$(( $(obs4 rs) - c0 ))" 1
  c0=$(obs4 mld)
  nsr python3 -c 'import socket,struct,time
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_JOIN_GROUP,socket.inet_pton(socket.AF_INET6,"ff12::5336")+struct.pack("@I",socket.if_nametoindex("wana")))
time.sleep(1.5)'
  assert_eq "$CASE MLD report on the provider" "$([ $(( $(obs4 mld) - c0 )) -gt 0 ] && echo yes || echo no)" yes
  c0=$(ks_counter ex_nd)
  nsr ip -6 neigh flush dev wana
  expect "$CASE in-router v6 after a neighbour flush" i "ok via=arrival" 2001:db8:a::2 --pool in --port 7
  assert_eq "$CASE ND through its exception" "$([ "$(ks_counter ex_nd)" -gt "$c0" ] && echo yes || echo no)" yes
  c0=$(obs4 icmperr)
  timed "$CASE inbound UDP to a closed router port" i 192.0.2.2 2001:db8:a::2 --pool in --port 9 --proto udp --count 1 --timeout 1
  assert_eq "$CASE ICMP errors on the provider" "$([ $(( $(obs4 icmperr) - c0 )) -ge 2 ] && echo yes || echo no)" yes

  log "-- policies with b failed (overlay withdrawn)"
  uplink_fail b; wait_active a
  local r0
  r0=$(ks_rejected)
  expect "$CASE down b failed: policy-tcp block" c "fail via=-" $T4 $T6 --pool pk --proto tcp
  assert_eq "$CASE down b failed: block rejected by routing, not the filter" "$(ks_rejected)" "$r0"
  blocked "$CASE down b failed: policy-udp balance (label of b, egress a)" c $T4 $T6 --pool pb --proto udp
  uplink_heal b; wait_active "a, b"

  log "-- errors and times (reject)"
  timed "$CASE router tcp" r $T4 $T6 --proto tcp --count 1
  fast_errno "$CASE router TCP fails fast" tcp ECONNREFUSED
  timed "$CASE router udp (unconnected)" r $T4 $T6 --proto udp --count 1
  fast_errno "$CASE router UDP fails fast" udp EPERM
  c0=$(client_icmp prohib)
  timed "$CASE lan tcp" c $T4 $T6 --proto tcp --count 1
  fast_errno "$CASE LAN TCP gets a reset" tcp ECONNREFUSED
  timed "$CASE lan udp (unconnected)" c $T4 $T6 --proto udp --count 1 --timeout 1
  assert_eq "$CASE LAN UDP: admin-prohibited delivered to the client" "$(( $(client_icmp prohib) - c0 ))" 2
  nsc $S6TOOL stream $T4 --proto udp --port 29301 --seconds 1 > "$RUN/stream-29301.json"
  note "$CASE lan connected UDP" "$(cat "$RUN/stream-29301.json")"
  d0=$(obs4 dns)
  for q in "--server 10.1.0.1" "--server fd00:1::1 --qtype AAAA"; do
    nsc $S6TOOL resolve x.s6.test $q --timeout 5 | sed "s/^/  OBS [$CASE lan DNS through the router, withdrawn: $q] /"; OBSERVED=$((OBSERVED + 1))
  done
  nsr $S6TOOL resolve x.s6.test | sed "s/^/  OBS [$CASE router getaddrinfo, withdrawn] /"; OBSERVED=$((OBSERVED + 1))
  assert_eq "$CASE withdrawn: DNS upstream queries on the providers" "$(( $(obs4 dns) - d0 ))" 0
  note "$CASE dnsmasq on the router" "$(grep -cE 'forwarded|query' "$RUN/dns-r.log") log lines; last: $(tail -1 "$RUN/dns-r.log")"
  note "$CASE down filter counters" "$(ks_counters)"
  snap down

  log "-- decision 3 without the filter"
  ks_remove
  wg_up; sleep 2
  streams 29011 16
  oneway 29971 16
  sleep 3
  obs_flush
  wg_down
  sleep 6
  assert_eq "$CASE no filter, withdrawn: inner flows on the uplinks (untranslated fallback)" "$(ports_seen a b)" "-"
  assert_eq "$CASE no filter, withdrawn: one-way inner flows keep their path value" "$(oneway_paths 29971)" "$WG_ID $WG_ID $WG_ID $WG_ID"
  obs_flush
  wg_up
  sleep 5
  assert_eq "$CASE no filter, restored: inner flows in the tunnel again" \
    "$(for p in 29011 29012 29013 29014 29015 29016 29017 29018 29971 29972 29973 29974; do ports_seen w | grep -q ":$p\b" && echo -n y || echo -n n; done)" yyyyyyyyyyyy
  streams_wait; streams_report 29011; streams_report 29971 4

  log "-- inbound through the overlay"
  # wgsrv opens connections from a non-tunnel source address of its own to the LAN client and the router.
  expect "$CASE in through the overlay to the LAN" w "ok via=w" 10.1.0.2 --pool in --port 7 --src 198.18.4.2
  assert_eq "$CASE in through the overlay: path value" "$(ct_path_of tcp 7 198.18.4.2)" "$WG_ID"
  # A router server that keeps sending on an inbound connection, then the overlay is withdrawn.
  nsr python3 -c 'import socket,time
l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); l.bind(("0.0.0.0",29401)); l.listen(1)
c,_=l.accept(); c.settimeout(0.2)
end=time.monotonic()+12
while time.monotonic()<end:
    try: c.send(b"S6A-LEAK push\n")
    except OSError: pass
    time.sleep(0.2)' &
  local srv=$!
  sleep 0.5
  nsp w python3 -c 'import socket,time
s=socket.socket(); s.bind(("198.18.4.2",0)); s.connect(("10.200.0.2",29401)); s.settimeout(0.5)
end=time.monotonic()+11
while time.monotonic()<end:
    try: s.recv(4096)
    except OSError: pass' &
  local cli=$!
  sleep 3
  note "$CASE inbound through the overlay: router server's connection" "path value $(ct_path_of tcp 29401 198.18.4.2)"
  obs4_reset
  wg_down
  sleep 6
  assert_eq "$CASE inbound through the overlay, withdrawn: stray packets on the providers (the router's sends)" "$(obs4 stray)" 0
  wait $srv $cli 2>/dev/null
  snap end
  teardown
}

# ==================================================================== pre
case_pre() {
  CASE=pre; echo; log "== $CASE: connections opened before the filter; toggling"
  setup 4 noks
  wg_down; sleep 1
  STREAM_RETRY=1 streams 29501 30
  sleep 3
  note "$CASE before" "long-flow ports on uplinks: $(ports_seen a b)"
  ks_install; ks_reset
  obs_flush
  sleep 5
  assert_eq "$CASE enabled: pre-existing flows on the uplinks" "$(ports_seen a b)" "-"
  note "$CASE enabled: filter counters" "$(ks_counters)"
  local i
  for i in 1 2; do
    ks_remove; obs_flush; sleep 3
    note "$CASE toggle $i disabled" "long-flow ports on uplinks: $(ports_seen a b)"
    ks_install; obs_flush; sleep 4
    assert_eq "$CASE toggle $i enabled again: flows on the uplinks" "$(ports_seen a b)" "-"
  done
  streams_wait; streams_report 29501
  snap end
  teardown
}

# ==================================================================== neg
case_neg() {
  CASE=neg; echo; log "== $CASE: negative controls and the label's provenance"
  setup 4
  wg_down; sleep 1
  ks_reset; obs4_reset
  # A reply forced through the wrong uplink by a foreign rule before PolyWAN's range.
  ip -n "$P-r" route add default via 198.51.100.1 dev wanb table 77
  nsr ip rule add pref 500 to 198.18.1.1 lookup 77
  local r0
  r0=$(ks_rejected)
  expect "$CASE wrong-path reply (arrived on a, sent through b)" i "fail via=-" 192.0.2.2 --pool in --port 7
  assert_eq "$CASE wrong-path reply rejected by the filter" "$([ "$(ks_rejected)" -gt "$r0" ] && echo yes || echo no)" yes
  nsr ip rule del pref 500
  local c0 r0
  c0=$(obs4 echo) r0=$(ks_counter rej_output)
  nsr ping -c 2 -W 1 -q $T4 > /dev/null 2>&1; nsr ping -6 -c 2 -W 1 -q $T6 > /dev/null 2>&1
  assert_eq "$CASE unbound ICMP echo: on the providers, rejected in output" "$(( $(obs4 echo) - c0 )) $([ "$(ks_counter rej_output)" -gt "$r0" ] && echo rejected || echo not-rejected)" "0 rejected"
  c0=$(obs4 mcast) r0=$(ks_counter rej_output)
  nsr python3 -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton("192.0.2.2"))
try: s.sendto(b"S6A-LEAK mdns",("224.0.0.251",5353))
except OSError: pass
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_IF,socket.if_nametoindex("wana"))
try: s.sendto(b"S6A-LEAK mdns",("ff02::fb",5353))
except OSError: pass'
  sleep 0.5
  assert_eq "$CASE mDNS multicast: on the providers, rejected in output" "$(( $(obs4 mcast) - c0 )) $([ "$(ks_counter rej_output)" -gt "$r0" ] && echo rejected || echo not-rejected)" "0 rejected"
  nsr nft -f - <<'EOF'
table inet s6notrack {
  chain raw {
    type filter hook output priority raw; policy accept;
    udp dport 20999 notrack
  }
}
EOF
  c0=$(obs4 stray) r0=$(ks_counter rej_output)
  nsr python3 -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
try: s.sendto(b"S6A-LEAK untracked",("192.0.2.1",20999))
except OSError as e: print("  untracked send:", e)'
  sleep 0.5
  assert_eq "$CASE untracked non-plumbing packet: on the providers, rejected in output" "$(( $(obs4 stray) - c0 )) $([ "$(ks_counter rej_output)" -gt "$r0" ] && echo rejected || echo not-rejected)" "0 rejected"
  nsr nft delete table inet s6notrack
  # An administrator's drop in another table still applies to an excepted policy flow.
  nsr nft -f - <<'EOF'
table inet s6admin {
  counter dropped {}
  chain fw {
    type filter hook forward priority 10; policy accept;
    udp dport 30000-30999 counter name dropped drop
  }
}
EOF
  local l0
  l0=$(ks_counter ex_label)
  expect "$CASE admin drop on a policy flow" c "fail via=-" $T4 --pool pb --proto udp --count 1
  assert_eq "$CASE admin drop: excepted by the filter, dropped by the administrator's table" \
    "$([ "$(ks_counter ex_label)" -gt "$l0" ] && echo excepted || echo not-excepted) $(nsr nft -j list counter inet s6admin dropped | python3 -c 'import json,sys; print("dropped" if [o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0] > 0 else "not-dropped")')" "excepted dropped"
  nsr nft delete table inet s6admin
  # A foreign label bit next to the policy's.
  nsr nft -f - <<'EOF'
table inet s6foreign {
  counter both {}
  chain pre {
    type filter hook prerouting priority -145; policy accept;
    iifname "lan" udp dport 30000-31999 ct label set 5
  }
  chain post {
    type filter hook postrouting priority 50; policy accept;
    ct label 5 ct label 66 counter name both
  }
}
EOF
  expect "$CASE policy flow with a foreign label bit" c "ok via=b" $T4 --pool pb --proto udp --count 1
  assert_eq "$CASE foreign label bit and the policy's bit both present" \
    "$(nsr nft -j list counter inet s6foreign both | python3 -c 'import json,sys; print("yes" if [o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0] > 0 else "no")')" yes
  nsr nft delete table inet s6foreign
  # One-way UDP opened (inside the tunnel, so that its connection exists) before a policy for its
  # port exists, kept across the reload adding it: it stays where it is, unlabelled.
  wg_up; sleep 2
  nsr nft -f - <<'LBL'
table inet s6lbl {
  counter old {}
  counter new {}
  chain post {
    type filter hook postrouting priority 50; policy accept;
    udp dport 29950 ct label 66 counter name old
    udp dport 29951 ct label 66 counter name new
  }
}
LBL
  nsc $S6TOOL stream $T4 --proto udp --port 29950 --seconds 14 > "$RUN/stream-29950.json" 2>&1 & local ow=$!
  sleep 2
  pw_config $MASK "$POLICIES4
[[policy]]
name = \"late\"
family = \"ipv4\"
protocol = \"udp\"
destination_port = \"29950-29959\"
uplink = \"b\"
fallback = \"balance\""
  nsr "$S6BIN/polywan" reload --socket "$PW/api.sock" 2>&1 | sed 's/^/  reload: /'
  sleep 2
  obs_flush
  sleep 3
  assert_eq "$CASE one-way UDP predating the policy: on the uplinks after the reload" "$(ports_seen a b)" "-"
  assert_eq "$CASE one-way UDP predating the policy: still in the tunnel" "$(ports_seen w | tr ' ' '\n' | grep -c ':29950$')" 1
  nsc $S6TOOL stream $T4 --proto udp --port 29951 --seconds 3 > /dev/null 2>&1
  assert_eq "$CASE new one-way UDP under the late policy: on b (policies precede the overlay)" "$(ports_seen a b)" "b:udp:29951"
  assert_eq "$CASE label: old connection unlabelled, new one labelled" \
    "$(nsr nft -j list counters table inet s6lbl | python3 -c 'import json,sys; d={o["counter"]["name"]: o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o}; print("old=%d new>0=%s" % (d["old"], d["new"] > 0))')" "old=0 new>0=True"
  nsr nft delete table inet s6lbl
  wait $ow
  wg_down; sleep 1
  # A labelled policy connection kept across a reload.
  nsc $S6TOOL stream $T4 --proto tcp --port 32901 --seconds 12 > "$RUN/stream-32901.json" 2>&1 & local lt=$!
  sleep 3
  nsr "$S6BIN/polywan" reload --socket "$PW/api.sock" 2>&1 | sed 's/^/  reload: /'
  wait $lt
  assert_eq "$CASE labelled policy TCP across a reload: no errors" \
    "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("yes" if not d["errors"] and d["received"] >= d["sent"] - 1 else "no %s" % d)' "$RUN/stream-32901.json")" yes
  snap end
  teardown
}

# ============================================================ drop/single
case_drop() {
  CASE=drop; echo; log "== $CASE: KS_VERDICT=drop"
  KS_VERDICT=drop
  setup 4
  wg_down; sleep 1
  timed "$CASE router tcp" r $T4 $T6 --proto tcp --count 1 --timeout 3
  timed "$CASE router udp" r $T4 $T6 --proto udp --count 1
  timed "$CASE lan tcp" c $T4 $T6 --proto tcp --count 1 --timeout 3
  timed "$CASE lan udp" c $T4 $T6 --proto udp --count 1 --timeout 1
  nsc $S6TOOL resolve x.s6.test --server 10.1.0.1 --timeout 5 | sed "s/^/  OBS [$CASE lan DNS] /"; OBSERVED=$((OBSERVED + 1))
  note "$CASE filter counters" "$(ks_counters)"
  teardown
  KS_VERDICT=reject
}
case_single() {
  CASE=single; echo; log "== $CASE: KS_LABEL=single"
  KS_LABEL=single
  setup 4
  wg_down; sleep 1
  uplink_fail b; wait_active a
  obs_flush
  expect "$CASE b failed: policy-udp balance with a single label bit" c obs $T4 $T6 --pool pb --proto udp
  uplink_heal b
  teardown
  KS_LABEL=uplink
}

# =================================================================== host
case_host() {
  CASE=host; echo; log "== $CASE: forwarding off, manage_sysctls = false"
  PW_ROUTING_EXTRA='reconcile_interval = "10s"
manage_sysctls = false'
  setup 4
  local f
  for f in net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0; do nsr sysctl -qw $f; done
  expect "$CASE up out-router" r "ok via=w" $T4 $T6
  blocked "$CASE up bound-a" r $T4 --src 192.0.2.2
  blocked "$CASE up router main /16" r 10.88.0.1
  wg_down; sleep 1
  blocked "$CASE down out-router" r $T4 $T6
  [ -n "$TMP6" ] && blocked "$CASE down temporary source" r $T6 --src "$TMP6"
  expect "$CASE down in-router" i "ok via=arrival" 192.0.2.2 2001:db8:b::2 --pool in --port 7
  probes_check "$CASE down"
  teardown
  PW_ROUTING_EXTRA='reconcile_interval = "10s"'
}

for c in ${CASES:-m1 rev core:4 core:6 cont:ks cont:noks pre neg drop single host}; do
  IFS=: read -r k f <<< "$c"
  case_$k ${f:+"$f"}
  topo_down
done
