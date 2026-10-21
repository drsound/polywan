# S6a helpers: topology, observation counters, PolyWAN, wg-quick, headscale
# and Tailscale. Sourced by the tN scripts; requires root and, in $S6BIN,
# polywan (2.0.0), tailscale, tailscaled and headscale.
#
#  client --lan-- router --wana (id 1)-- provA --\
#                        --wanb (id 2)-- provB ---- inet: targets 198.18.100.0/24, 2001:db8:100::/64
#                        --wanx-- leak                     probe targets 1.1.1.1 8.8.8.8 9.9.9.9 (+ IPv6)
#                                                         wgsrv 198.18.4.2 / 2001:db8:ff04::2 (WireGuard peer)
#                                                         hs    198.18.5.2:8080 (headscale, plain HTTP)
#                                                         tspeer 198.18.6.2 / 2001:db8:ff06::2 (tailnet node)
#
# Nothing is connected to the host namespace. Router addresses:
#   wana 192.0.2.2/24 gw 192.0.2.1      2001:db8:a::2/64 gw fe80::1
#   wanb 198.51.100.2/24 gw .1          2001:db8:b::2/64 gw fe80::1
#   wanx 203.0.113.2/24 gw .1 (OS default route with the best metric: anything arriving there is a leak)
#   lan  10.1.0.1/24                    fd00:1::1/64 (client .2, ::2)
# The leak sink is not in 100.64.0.0/10, which Tailscale treats as its own.

P=s6
S6_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
S6BIN=${S6BIN:-/root/spikes/s6a/bin}
RUN=${RUN:-/run/s6a}
PEER="python3 $S6_DIR/../lib/peer.py"
S6TOOL="python3 $S6_DIR/s6tool.py"
NSLIST="r c a b x i w h t"
T4=198.18.100.10
T6=2001:db8:100::10
MARKER_HEX=0x5336412d4c45414b   # "S6A-LEAK"

nsr() { ip netns exec "$P-r" "$@"; }
nsc() { ip netns exec "$P-c" "$@"; }
nsi() { ip netns exec "$P-i" "$@"; }
nsp() { local n=$1; shift; ip netns exec "$P-$n" "$@"; }
sysctls() { local ns=$1; shift; for kv in "$@"; do ip netns exec "$ns" sysctl -qw "$kv"; done; }
veth() { # veth NS_A IF_A NS_B IF_B
  ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
  ip -n "$1" link set "$2" up
  ip -n "$3" link set "$4" up
}
log() { echo "$(date +%T) $*"; }

topo_down() {
  local n
  for n in $NSLIST; do
    ip netns pids "$P-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
  done
  sleep 0.5
  for n in $NSLIST; do
    ip netns pids "$P-$n" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del "$P-$n" 2>/dev/null || true
  done
  rm -rf "$RUN" /etc/netns/"$P"-?
}

# Counters on the provider side of each uplink (ingress from the router),
# after the tunnel endpoints (ingress from the tunnel) and on the router.
obs_nft() { # obs_nft IIF
  cat <<EOF
table inet s6obs {
  counter mk_tcp4 {}
  counter mk_udp4 {}
  counter mk_tcp6 {}
  counter mk_udp6 {}
  counter wg_transport {}
  counter ts_transport {}
  counter hs_control {}
  counter to_tailnet4 {}
  counter to_tailnet6 {}
  counter from_tailnet4 {}
  counter from_tailnet6 {}
  counter from_lan4 {}
  counter from_lan6 {}
  counter probes4 {}
  counter probes6 {}
  counter all4 {}
  counter all6 {}
  # Round 3: where each flow left (marker packets, by destination port) and
  # where replies of connections that arrived on an uplink left (by the
  # client's port, 40000-59999); see s6tool.py flows and s6check.py. portf:
  # every packet (SYNs too) of the long flows on ports 29000-29999. anyf: every
  # packet of any per-flow port (SYNs and retransmissions included), so that
  # "seen nowhere" does not depend on a payload having been sent.
  set outf { type inet_proto . inet_service; flags dynamic; }
  set inr { type inet_proto . inet_service; flags dynamic; }
  set portf { type inet_proto . inet_service; flags dynamic; }
  set anyf { type inet_proto . inet_service; flags dynamic; }
  chain in {
    type filter hook prerouting priority -400; policy accept;
    iifname != "$1" return
    meta nfproto ipv4 counter name all4
    meta nfproto ipv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } return
    meta nfproto ipv6 counter name all6
    meta nfproto ipv4 meta l4proto tcp @ih,0,64 $MARKER_HEX counter name mk_tcp4
    meta nfproto ipv4 meta l4proto udp @ih,0,64 $MARKER_HEX counter name mk_udp4
    meta nfproto ipv6 meta l4proto tcp @ih,0,64 $MARKER_HEX counter name mk_tcp6
    meta nfproto ipv6 meta l4proto udp @ih,0,64 $MARKER_HEX counter name mk_udp6
    meta l4proto { tcp, udp } @ih,0,64 $MARKER_HEX add @outf { meta l4proto . th dport }
    meta l4proto { tcp, udp } th sport { 7, 8007 } th dport 40000-59999 add @inr { meta l4proto . th dport }
    meta l4proto { tcp, udp } th dport 29000-29999 add @portf { meta l4proto . th dport }
    meta l4proto { tcp, udp } th dport 20000-39999 add @anyf { meta l4proto . th dport }
    udp dport 51820 counter name wg_transport
    udp dport 41641 counter name ts_transport
    tcp dport 8080 counter name hs_control
    ip daddr 100.64.0.0/10 counter name to_tailnet4
    ip6 daddr fd7a:115c:a1e0::/48 counter name to_tailnet6
    ip saddr 100.64.0.0/10 counter name from_tailnet4
    ip6 saddr fd7a:115c:a1e0::/48 counter name from_tailnet6
    ip saddr 10.1.0.0/24 counter name from_lan4
    ip6 saddr fd00:1::/64 counter name from_lan6
    ip daddr { 1.1.1.1, 8.8.8.8, 9.9.9.9 } icmp type echo-request counter name probes4
    ip6 daddr { 2606:4700:4700::1111, 2001:4860:4860::8888, 2620:fe::fe } icmpv6 type echo-request counter name probes6
  }
}
EOF
}

# Router: packets routed back into a tunnel's own interface (transport loop)
# and probe packets leaving through a tunnel.
router_obs_nft() {
  cat <<'EOF'
table inet s6obs {
  counter wg_loop {}
  counter ts_loop {}
  counter probes_in_wg {}
  counter probes_in_ts {}
  chain out {
    type filter hook postrouting priority 500; policy accept;
    oifname "wg0" udp dport 51820 counter name wg_loop
    oifname "tailscale0" udp dport 41641 counter name ts_loop
    oifname "wg0" ip daddr { 1.1.1.1, 8.8.8.8, 9.9.9.9 } counter name probes_in_wg
    oifname "wg0" ip6 daddr { 2606:4700:4700::1111, 2001:4860:4860::8888, 2620:fe::fe } counter name probes_in_wg
    oifname "tailscale0" ip daddr { 1.1.1.1, 8.8.8.8, 9.9.9.9 } counter name probes_in_ts
    oifname "tailscale0" ip6 daddr { 2606:4700:4700::1111, 2001:4860:4860::8888, 2620:fe::fe } counter name probes_in_ts
  }
}
EOF
}

counters() { # counters NS: non-zero counters as name=packets
  nsp "$1" nft -j list counters table inet s6obs |
    python3 -c 'import json,sys; c=[o["counter"] for o in json.load(sys.stdin)["nftables"] if "counter" in o]; print(" ".join("%s=%d" % (x["name"], x["packets"]) for x in c if x["packets"]) or "-")'
}
counters_reset() { local n; for n in a b w t r; do nsp "$n" nft reset counters table inet s6obs >/dev/null; done; leaks_reset; }
leaks() {
  nsp x nft -j list counters table inet leak |
    python3 -c 'import json,sys; d={o["counter"]["name"]:o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o}; print("v4=%d v6=%d" % (d["v4"], d["v6"]))'
}
leaks_reset() { nsp x nft reset counters table inet leak >/dev/null; }
observe() { # observe LABEL: every counter
  echo "  [$1] provA: $(counters a)"
  echo "  [$1] provB: $(counters b)"
  echo "  [$1] wgsrv(wg0 in): $(counters w)"
  echo "  [$1] tspeer(tailscale0 in): $(counters t)"
  echo "  [$1] router: $(counters r)"
  echo "  [$1] leak sink: $(leaks)"
}

topo_up() {
  topo_down
  mkdir -p "$RUN" && chmod 700 "$RUN"
  local n
  for n in $NSLIST; do
    ip netns add "$P-$n"
    ip -n "$P-$n" link set lo up
    sysctls "$P-$n" net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
      net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0 \
      net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  done
  sysctls "$P-c" net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
  # Static uplinks: no Router Advertisements to process (FR-SYS-3 warning otherwise).
  sysctls "$P-r" net.ipv6.conf.default.accept_ra=0

  veth "$P-c" lan "$P-r" lan
  veth "$P-r" wana "$P-a" cust
  veth "$P-r" wanb "$P-b" cust
  veth "$P-r" wanx "$P-x" sink
  veth "$P-a" core "$P-i" pa
  veth "$P-b" core "$P-i" pb
  veth "$P-w" core "$P-i" pw
  veth "$P-h" core "$P-i" ph
  veth "$P-t" core "$P-i" pt

  ip -n "$P-c" addr add 10.1.0.2/24 dev lan
  ip -n "$P-c" addr add fd00:1::2/64 dev lan
  ip -n "$P-c" route add default via 10.1.0.1
  ip -n "$P-c" -6 route add default via fd00:1::1

  ip -n "$P-r" addr add 10.1.0.1/24 dev lan
  ip -n "$P-r" addr add fd00:1::1/64 dev lan
  ip -n "$P-r" addr add 192.0.2.2/24 dev wana
  ip -n "$P-r" addr add 2001:db8:a::2/64 dev wana
  ip -n "$P-r" addr add 198.51.100.2/24 dev wanb
  ip -n "$P-r" addr add 2001:db8:b::2/64 dev wanb
  ip -n "$P-r" addr add 203.0.113.2/24 dev wanx
  ip -n "$P-r" addr add 2001:db8:dead::2/64 dev wanx

  local p k=1
  for p in a b; do
    ip -n "$P-$p" addr add "198.18.$k.2/30" dev core
    ip -n "$P-$p" addr add "2001:db8:ff0$k::2/64" dev core
    ip -n "$P-$p" route add default via "198.18.$k.1"
    ip -n "$P-$p" -6 route add default via "2001:db8:ff0$k::1"
    ip -n "$P-$p" addr add fe80::1/64 dev cust
    ip -n "$P-i" addr add "198.18.$k.1/30" dev "p$p"
    ip -n "$P-i" addr add "2001:db8:ff0$k::1/64" dev "p$p"
    k=$((k + 1))
  done
  ip -n "$P-a" addr add 192.0.2.1/24 dev cust
  ip -n "$P-a" addr add 2001:db8:a::1/64 dev cust
  ip -n "$P-b" addr add 198.51.100.1/24 dev cust
  ip -n "$P-b" addr add 2001:db8:b::1/64 dev cust
  ip -n "$P-i" route add 192.0.2.0/24 via 198.18.1.2
  ip -n "$P-i" route add 198.51.100.0/24 via 198.18.2.2
  ip -n "$P-i" -6 route add 2001:db8:a::/48 via 2001:db8:ff01::2
  ip -n "$P-i" -6 route add 2001:db8:b::/48 via 2001:db8:ff02::2

  for p in w:4 h:5 t:6; do
    n=${p%:*} k=${p#*:}
    ip -n "$P-$n" addr add "198.18.$k.2/30" dev core
    ip -n "$P-$n" addr add "2001:db8:ff0$k::2/64" dev core
    ip -n "$P-$n" route add default via "198.18.$k.1"
    ip -n "$P-$n" -6 route add default via "2001:db8:ff0$k::1"
    ip -n "$P-i" addr add "198.18.$k.1/30" dev "p$n"
    ip -n "$P-i" addr add "2001:db8:ff0$k::1/64" dev "p$n"
  done

  # inet: probe targets and AnyIP servers
  ip -n "$P-i" link add tg type dummy
  ip -n "$P-i" link set tg up
  for a in 1.1.1.1 8.8.8.8 9.9.9.9; do ip -n "$P-i" addr add "$a/32" dev tg; done
  for a in 2606:4700:4700::1111 2001:4860:4860::8888 2620:fe::fe; do ip -n "$P-i" addr add "$a/128" dev tg; done
  ip -n "$P-i" route add local 198.18.100.0/24 dev lo
  ip -n "$P-i" -6 route add local 2001:db8:100::/64 dev lo
  nsi sysctl -qw net.ipv6.ip_nonlocal_bind=1
  nsi $PEER serve >/dev/null 2>&1 &
  nsc $PEER serve >/dev/null 2>&1 &
  nsp t $PEER serve >/dev/null 2>&1 &
  # Round 3: inet swallows ports 29900-29999 (one-way UDP flows: no reply, no ICMP).
  nsi nft -f - <<'EOF'
table inet s6oneway {
  chain pre {
    type filter hook prerouting priority -300; policy accept;
    meta l4proto { tcp, udp } th dport 29900-29999 drop
  }
}
EOF
  # Round 3: every server answers the per-flow ports 20000-39999 on port 7.
  for n in i c t; do
    nsp "$n" nft -f - <<'EOF'
table inet s6redir {
  chain pre {
    type nat hook prerouting priority dstnat; policy accept;
    meta l4proto { tcp, udp } th dport 20000-39999 redirect to :7
  }
}
EOF
  done

  # leak sink
  ip -n "$P-x" addr add 203.0.113.1/24 dev sink
  ip -n "$P-x" addr add 2001:db8:dead::1/64 dev sink
  nsp x nft -f - <<'EOF'
table inet leak {
  counter v4 {}
  counter v6 {}
  chain in {
    type filter hook prerouting priority 0; policy drop;
    meta nfproto ipv4 counter name v4
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } accept
    meta nfproto ipv6 counter name v6
  }
}
EOF

  obs_nft cust | nsp a nft -f -
  obs_nft cust | nsp b nft -f -
  obs_nft wg0 | nsp w nft -f -
  obs_nft tailscale0 | nsp t nft -f -
  router_obs_nft | nsr nft -f -

  # OS default routes in main, as DHCP/RA would install them; wanx wins.
  ip -n "$P-r" route add default via 203.0.113.1 dev wanx metric 10
  ip -n "$P-r" route add default via 192.0.2.1 dev wana metric 1024
  ip -n "$P-r" route add default via 198.51.100.1 dev wanb metric 1025
  ip -n "$P-r" -6 route add default via 2001:db8:dead::1 dev wanx metric 10
  ip -n "$P-r" -6 route add default via fe80::1 dev wana metric 1024
  ip -n "$P-r" -6 route add default via fe80::1 dev wanb metric 1025
  sleep 0.5
}

# ------------------------------------------------------------------ traffic
# traffic LABEL: marker flows from the router itself and from the LAN client
# to the inet server, both families; prints where they arrived from.
traffic() {
  echo "  [$1] from router: $(nsr $S6TOOL send $T4 $T6 --tag "$1-r")"
  echo "  [$1] from client: $(nsc $S6TOOL send $T4 $T6 --tag "$1-c")"
}

# --------------------------------------------------------------- snapshots
snapshot() { # snapshot LABEL: routing rules, tunnel tables, chains, socket marks
  # Under $SNAPDIR when set (round 3 keeps them with the results), else $RUN.
  local d="${SNAPDIR:-$RUN/snap}/$1"
  mkdir -p "$d"
  nsr ip -4 rule > "$d/rules4"
  nsr ip -6 rule > "$d/rules6"
  nsr ip -4 route show table all > "$d/routes4"
  nsr ip -6 route show table all > "$d/routes6"
  nsr nft list ruleset > "$d/ruleset"
  nsr ss -tuanpe > "$d/sockets" 2>/dev/null
  echo "  [$1] rules4: $(nsr ip -4 rule | grep -v -e 'lookup local' -e 'proto 249' -e '^32766:' -e '^32767:' | tr '\n' ';' | tr -s ' ')"
  echo "  [$1] rules6: $(nsr ip -6 rule | grep -v -e 'lookup local' -e 'proto 249' -e '^32766:' | tr '\n' ';' | tr -s ' ')"
  echo "  [$1] polywan rules: v4 $(nsr ip -4 rule | grep -c 'proto 249') v6 $(nsr ip -6 rule | grep -c 'proto 249'), first $(nsr ip -4 rule | grep -m1 'proto 249' | cut -d: -f1)"
  echo "  [$1] hooks at -150 (ip family, in run order): $(nsr nft list hooks 2>/dev/null | awk '/^family /{f=$2} /hook /{h=$2} /-0000000150/ && f=="ip" {printf "%s: %s %s %s; ", h, $3, $4, $5}')"
  echo "  [$1] nft tables: $(nsr nft list tables | tr '\n' ' ')"
  echo "  [$1] socket marks: $(grep -o 'fwmark:0x[0-9a-f]*' "$d/sockets" | sort | uniq -c | tr -s ' ' | tr '\n' ' ')"
}

# ----------------------------------------------------------------- PolyWAN
# pw_config [MASK [extra TOML]]: two uplinks, both families, fast probes.
PW=$RUN/pw
pw_config() {
  local mask=${1:-0x00ff0000}
  mkdir -p "$PW" && chmod 700 "$PW"
  cat > "$PW/config.toml" <<EOF
state_dir = "$PW/state"

[routing]
fwmark_mask = $mask
on_shutdown = "cleanup"
${PW_ROUTING_EXTRA:-}

[[downlink]]
interface = "lan"
${PW_EXTRA_DOWNLINK:-}
[[uplink]]
id = 1
name = "a"
interface = "wana"
priority = 1
[uplink.ipv4]
nat = "masquerade"
[uplink.ipv6]
nat = "masquerade"

[[uplink]]
id = ${PW_ID_B:-2}
name = "b"
interface = "wanb"
priority = 1
[uplink.ipv4]
nat = "masquerade"
[uplink.ipv6]
nat = "masquerade"

[health]
interval = "1s"
timeout = "300ms"
attempts = 2
required_reachable = 2
fall = 2
rise = 2
[health.ipv4]
targets = ["icmp:1.1.1.1", "icmp:8.8.8.8", "icmp:9.9.9.9"]
[health.ipv6]
targets = ["icmp:2606:4700:4700::1111", "icmp:2001:4860:4860::8888", "icmp:2620:fe::fe"]
${2:-}
[api]
socket = "$PW/api.sock"
status_socket = "$PW/status.sock"
group = "root"
EOF
}

pw_start() { # waits until both balancing tables have a route, or reports the exit
  : > "$PW/daemon.log"
  # ip netns exec execs the daemon: $! is the daemon itself, so that pw_stop waits for its cleanup.
  ip netns exec "$P-r" "$S6BIN/polywan" --lock "$PW/lock" run --config "$PW/config.toml" >> "$PW/daemon.log" 2>&1 &
  echo $! > "$PW/pid"
  local i
  for i in $(seq 1 100); do
    if ! kill -0 "$(cat "$PW/pid")" 2>/dev/null; then
      wait "$(cat "$PW/pid")"; echo "  polywan exited with status $?: $(grep -iE 'error|fail|refus|collision' "$PW/daemon.log" | tail -3 | tr '\n' ' ')"
      return 1
    fi
    if nsr ip -4 route show table 1000 2>/dev/null | grep -q default && nsr ip -6 route show table 1000 2>/dev/null | grep -q default; then
      echo "  polywan started"
      return 0
    fi
    sleep 0.1
  done
  echo "  polywan: no balancing route after 10 s"
}
pw_stop() {
  [ -f "$PW/pid" ] || return 0
  kill "$(cat "$PW/pid")" 2>/dev/null && wait "$(cat "$PW/pid")" 2>/dev/null
  rm -f "$PW/pid"
}
pw_status() { # one line per path: name family state ready active
  nsr "$S6BIN/polywan" status --socket "$PW/status.sock" 2>&1 | sed 's/^/  | /'
}
pw_events() { # pw_events: event types and counts so far
  nsr "$S6BIN/polywan" events --json --socket "$PW/status.sock" 2>/dev/null |
    python3 -c 'import json,sys,collections; c=collections.Counter(json.loads(l).get("type","?") for l in sys.stdin if l.strip()); print(" ".join("%s=%d" % kv for kv in sorted(c.items())))'
}
pw_rules() { nsr ip "-$1" rule | grep 'proto 249' | sed 's/\s\+/ /g' | sort; }
# client_outage LABEL MAX: how long forwarded traffic from the client stays broken (one TCP flow per second).
client_outage() {
  local t0 i
  t0=$(date +%s)
  for i in $(seq 1 "$2"); do
    if nsc $S6TOOL send $T4 --count 1 --tag "$1" | grep -q '"tcp 198.18.100.10": {"errors": {}'; then
      echo "  [$1] client TCP works again after $(( $(date +%s) - t0 )) s"; return
    fi
    sleep 1
  done
  echo "  [$1] client TCP still broken after $(( $(date +%s) - t0 )) s"
}
pw_warnings() { grep -iE 'warn|foreign|collision|error' "$PW/daemon.log" | sed 's/^/  ! /' | head -${1:-8}; }

# ---------------------------------------------------------------- wg-quick
WG=$RUN/wg
wg_setup() { # wg_setup TRANSPORT_FAMILY: keys, wgsrv's interface, the router's wg-quick file
  mkdir -p "$WG" && chmod 700 "$WG"
  umask 077
  wg genkey > "$WG/r.key"; wg pubkey < "$WG/r.key" > "$WG/r.pub"
  wg genkey > "$WG/s.key"; wg pubkey < "$WG/s.key" > "$WG/s.pub"
  local ep
  if [ "$1" = 6 ]; then ep="[2001:db8:ff04::2]:51820"; else ep="198.18.4.2:51820"; fi
  ip -n "$P-w" link add wg0 type wireguard
  nsp w wg set wg0 listen-port 51820 private-key "$WG/s.key" \
    peer "$(cat "$WG/r.pub")" allowed-ips 10.200.0.2/32,fd00:200::2/128,10.1.0.0/24,fd00:1::/64
  ip -n "$P-w" addr add 10.200.0.1/24 dev wg0
  ip -n "$P-w" addr add fd00:200::1/64 dev wg0
  ip -n "$P-w" link set wg0 up
  ip -n "$P-w" route add 10.1.0.0/24 dev wg0
  ip -n "$P-w" -6 route add fd00:1::/64 dev wg0
  nsp w nft -f - <<'EOF'
table inet s6nat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "core" masquerade
  }
}
EOF
  cat > "$WG/wg0.conf" <<EOF
[Interface]
PrivateKey = $(cat "$WG/r.key")
Address = 10.200.0.2/24, fd00:200::2/64

[Peer]
PublicKey = $(cat "$WG/s.pub")
Endpoint = $ep
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 1
EOF
  chmod 600 "$WG/wg0.conf"
}
wg_up() { nsr wg-quick up "$WG/wg0.conf" 2>&1 | sed 's/^/  wg-quick: /' | grep -E 'rule|nft|sysctl|error' ; sleep 2; }
wg_down() { nsr wg-quick down "$WG/wg0.conf" >/dev/null 2>&1 || true; }
wg_state() {
  echo "  [$1] wg: $(nsr wg show wg0 latest-handshakes | awk -v now="$(date +%s)" '{print "handshake", ($2 ? now-$2 "s ago" : "never")}') $(nsr wg show wg0 transfer | awk '{print "rx", $2, "tx", $3}')"
  echo "  [$1] ping through the tunnel: v4 $(nsr ping -c2 -W1 -i0.2 -q 10.200.0.1 | grep -o '[0-9]* received') v6 $(nsr ping -6 -c2 -W1 -i0.2 -q fd00:200::1 | grep -o '[0-9]* received')"
}

# ------------------------------------------------------ headscale, Tailscale
HS=$RUN/hs
hs() { "$S6BIN/headscale" -c "$HS/config.yaml" "$@"; }
hs_start() {
  mkdir -p "$HS" && chmod 700 "$HS"
  cat > "$HS/config.yaml" <<EOF
server_url: http://198.18.5.2:8080
listen_addr: 0.0.0.0:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: false
noise:
  private_key_path: $HS/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: false
  urls: []
  paths: [$HS/derp.yaml]
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: $HS/db.sqlite
log:
  level: info
dns:
  magic_dns: false
  override_local_dns: false
  base_domain: s6.example
  nameservers:
    global: []
unix_socket: $HS/headscale.sock
unix_socket_permission: "0770"
logtail:
  enabled: false
EOF
  # Headscale needs a non-empty DERP map: one region whose node answers
  # nothing (its address is in headscale's namespace, no DERP or STUN server
  # runs), so that the nodes use direct paths and nothing leaves the topology.
  cat > "$HS/derp.yaml" <<EOF
regions:
  900:
    regionid: 900
    regioncode: s6
    regionname: s6 unreachable
    nodes:
      - name: 900a
        regionid: 900
        hostname: derp.s6.invalid
        ipv4: 198.18.5.2
        ipv6: 2001:db8:ff05::2
        stunport: 3478
        derpport: 443
EOF
  ip netns exec "$P-h" "$S6BIN/headscale" -c "$HS/config.yaml" serve > "$HS/serve.log" 2>&1 &
  local i
  for i in $(seq 1 50); do [ -S "$HS/headscale.sock" ] && break; sleep 0.2; done
  hs users create s6 >/dev/null
  local uid
  uid=$(hs users list -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')
  hs preauthkeys create -u "$uid" --reusable -e 2h -o json |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])' > "$HS/key"
}

# ts_start NODE (r or t) [FIREWALL_MODE]: tailscaled in the namespace, own state and socket.
ts_start() {
  local n=$1 mode=${2:-nftables} d="$RUN/ts-$1"
  mkdir -p "$d" && chmod 700 "$d"
  # Keep tailscaled away from the host's resolver: ip netns exec mounts
  # /etc/netns/NS/resolv.conf over /etc/resolv.conf in the command's mount
  # namespace, and the system D-Bus (systemd-resolved, NetworkManager) is
  # unreachable.
  mkdir -p "/etc/netns/$P-$n"
  echo "nameserver 198.18.100.53" > "/etc/netns/$P-$n/resolv.conf"
  ip netns exec "$P-$n" env DBUS_SYSTEM_BUS_ADDRESS="unix:path=$RUN/no-dbus" TS_DEBUG_FIREWALL_MODE="$mode" "$S6BIN/tailscaled" --statedir="$d" --socket="$d/sock" \
    --tun=tailscale0 --port=41641 --no-logs-no-support > "$d/log" 2>&1 &
  local i
  for i in $(seq 1 50); do [ -S "$d/sock" ] && break; sleep 0.2; done
}
ts() { local n=$1; shift; nsp "$n" "$S6BIN/tailscale" --socket="$RUN/ts-$n/sock" "$@"; }
ts_up() { # ts_up NODE [extra flags]: returns the exit status of tailscale up
  local n=$1; shift
  nsp "$n" timeout 25 "$S6BIN/tailscale" --socket="$RUN/ts-$n/sock" up --login-server=${TS_LOGIN:-http://198.18.5.2:8080} \
    --authkey="$(cat "$HS/key")" --hostname="s6$n" --accept-dns=false --timeout=20s "$@" \
    > "$RUN/ts-$n/up.log" 2>&1
}
ts_ip() { ts "$1" ip "-$2" 2>/dev/null | head -1; }
hs_approve() { # hs_approve HOSTNAME ROUTES
  local id
  id=$(hs nodes list -o json | python3 -c "import json,sys; print([n['id'] for n in json.load(sys.stdin) if n['given_name']=='$1' or n['name']=='$1'][0])")
  hs nodes approve-routes --identifier "$id" --routes "$2" >/dev/null
}
