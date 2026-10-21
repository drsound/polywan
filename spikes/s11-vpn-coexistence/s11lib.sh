# S11 helpers: the S1/S2 topology of lib/netns.sh with a VPN server and a
# WireGuard peer behind the internet namespace, three arms (no PolyWAN,
# PolyWAN 2.0.0, layout H emulated with the foreign-default candidate),
# per-flow egress evidence. Sourced by the tN scripts; requires root and, in
# $BIN, polywan (2.0.0).
#
#  client --lan-- router --wana (id 1)-- provA --\
#                        --wanb (id 2)-- provB ---- inet: targets 198.18.100.0/24, 2001:db8:100::/64,
#                        --wanc== provC --/         probe targets, DNS on 8.8.8.8 and 198.18.100.53
#                        --wanx-- leak (an undeclared Ethernet line: a control)
#                                          inet --pv-- vpn  198.18.7.2 / 2001:db8:ff07::2:
#                                                           OpenVPN udp 1194 (tun), udp6 1195, tap 1196,
#                                                           ocserv 443, pppd over TCP 9999
#                                          inet --pw-- wgsrv 198.18.4.2 / 2001:db8:ff04::2 (declared overlay)
#
# Observation points (s11check.py): a and b on the provider side of each
# uplink (packets from the router), v after the VPN server's tunnels
# (ingress from any tunnel device), t after the WireGuard peer's wg0, x the
# leak sink. The router's own addresses are those of lib/netns.sh.

P=${P:-s11}
SHIFT=${SHIFT:-24}            # fwmark_mask 0xff000000, as in S6 and S7
S11_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../lib/netns.sh
. "$S11_DIR/../lib/netns.sh"
S6_DIR=$S11_DIR/../s6-coexistence
S6TOOL="python3 $S6_DIR/s6tool.py"
BIN=${BIN:-/root/spikes/s6a/bin}
RUN=${RUN:-/run/s11}
OUT=${OUT:-/root/spikes/s11/out}
SNAPDIR=${SNAPDIR:-$OUT/snapshots}
T4=198.18.100.10 T6=2001:db8:100::10
VPN4=198.18.7.2 VPN6=2001:db8:ff07::2
TF=$((T + 200))               # the foreign-default table (this emulation's choice)
LANDING=$((B + 578))          # the default stage's landing (Note C; B + 579 the portal slot)
MAINOIF=$((B + 466))          # device-bound main rule, in layout H's reserved B + 466 ... 499
TUID=4211 TUSER=s11user       # local-policy user
MARKER_HEX=0x5336412d4c45414b # "S6A-LEAK", s6tool's marker
EXTRA_NS="v w"
PASSES=0 FAILS=0 OBSERVED=0 INCONCL=0
CASE=

log() { echo "$(date +%T) $*"; }
header() {
  echo "######## $(basename "$0") (S11) $(date -u +%FT%TZ)"
  echo "# kernel $(uname -r), $(nft --version), $(ip -V)"
  echo "# openvpn $(openvpn --version 2>/dev/null | head -1 | awk '{print $2}'), openconnect $(openconnect --version 2>/dev/null | head -1 | awk '{print $NF}'), ocserv $(ocserv --version 2>&1 | head -1 | awk '{print $NF}'), pppd $(pppd --version 2>&1 | awk '{print $NF}'), wireguard-tools $(wg --version 2>/dev/null | awk '{print $2}')"
  echo "# polywan $("$BIN/polywan" --version 2>/dev/null)"
  sed 's/^/# revision: /' "$S11_DIR/REVISION" 2>/dev/null || echo "# revision: REVISION file missing"
  echo "# snapshots: $SNAPDIR"
}
summary() {
  echo
  echo "RESULT $(basename "$0"): PASS=$PASSES FAIL=$FAILS INCONCLUSIVE=$INCONCL OBS=$OBSERVED"
  [ "$FAILS" -eq 0 ]
}
assert_eq() { # assert_eq LABEL ACTUAL EXPECTED
  if [ "$2" = "$3" ]; then echo "  PASS [$1] $2"; PASSES=$((PASSES + 1))
  else echo "  FAIL [$1] got '$2', expected '$3'"; FAILS=$((FAILS + 1)); fi
}
assert_re() { # assert_re LABEL ACTUAL ERE
  if [[ "$2" =~ $3 ]]; then echo "  PASS [$1] $2"; PASSES=$((PASSES + 1))
  else echo "  FAIL [$1] got '$2', expected /$3/"; FAILS=$((FAILS + 1)); fi
}
inconclusive() { echo "  INCONCLUSIVE [$1] $2"; INCONCL=$((INCONCL + 1)); }
note() { echo "  OBS [$1] $2"; OBSERVED=$((OBSERVED + 1)); }

# --------------------------------------------------------------- topology
s11_down() {
  local n
  [ -f "$RUN/fd.pid" ] && kill "$(cat "$RUN/fd.pid")" 2>/dev/null
  pw_stop 2>/dev/null
  for n in r c i a b C x $EXTRA_NS; do
    ip netns pids "$P-$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
  done
  sleep 0.5
  for n in r c i a b C x $EXTRA_NS; do
    ip netns pids "$P-$n" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del "$P-$n" 2>/dev/null || true
  done
  rm -rf "$RUN" /etc/netns/"$P"-? "/run/$P-ocserv"
}

# s11_up: the topology, servers and observation; main holds the two uplinks'
# defaults with metrics $MA and $MB (default 100 and 101, as NetworkManager
# would install them); wanc's and wanx's defaults are removed (controls add them).
s11_up() {
  s11_down
  mkdir -p "$RUN" "$SNAPDIR" && chmod 700 "$RUN"
  topo_up
  local n
  for n in $EXTRA_NS; do
    ip netns add "$P-$n"
    ip -n "$P-$n" link set lo up
    sysctls "$P-$n" net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
      net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0 \
      net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  done
  sysctls "$P-r" net.ipv6.conf.default.accept_ra=0 net.ipv6.conf.all.accept_ra=0
  veth "$P-v" core "$P-i" pv
  veth "$P-w" core "$P-i" pw
  for n in v:7 w:4; do
    local ns=${n%:*} k=${n#*:}
    ip -n "$P-$ns" addr add "198.18.$k.2/30" dev core
    ip -n "$P-$ns" addr add "2001:db8:ff0$k::2/64" dev core
    ip -n "$P-$ns" route add default via "198.18.$k.1"
    ip -n "$P-$ns" -6 route add default via "2001:db8:ff0$k::1"
    ip -n "$P-i" addr add "198.18.$k.1/30" dev "p$ns"
    ip -n "$P-i" addr add "2001:db8:ff0$k::1/64" dev "p$ns"
  done
  # Servers inside the topology masquerade what leaves their tunnels.
  for n in v w; do
    nsp "$n" nft -f - <<'EOF'
table inet s11nat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "core" masquerade
  }
}
EOF
  done
  # Every server answers the per-flow ports 20000-39999 on port 7 (s6tool flows).
  for n in i c; do
    nsp "$n" nft -f - <<'EOF'
table inet s11redir {
  chain pre {
    type nat hook prerouting priority dstnat; policy accept;
    meta l4proto { tcp, udp } th dport 20000-39999 redirect to :7
  }
}
EOF
  done
  nsc $PEER serve >/dev/null 2>&1 &
  nsr $PEER serve >/dev/null 2>&1 &
  # DNS: an authoritative dnsmasq in inet on the public resolver addresses.
  ip -n "$P-i" addr add 198.18.100.53/32 dev tg
  nsi dnsmasq --conf-file=/dev/null -k --no-resolv --no-hosts -u root -g root --port=53 \
    --listen-address=8.8.8.8 --listen-address=198.18.100.53 --listen-address=2001:4860:4860::8888 --bind-interfaces \
    --address=/s11.test/198.18.100.10 --address=/s11.test/2001:db8:100::10 \
    --pid-file="$RUN/dns-i.pid" --log-queries --log-facility="$RUN/dns-i.log" &
  mkdir -p "/etc/netns/$P-r" "/etc/netns/$P-c"
  printf 'nameserver 8.8.8.8\noptions timeout:2 attempts:1\n' > "/etc/netns/$P-r/resolv.conf"
  printf 'nameserver 8.8.8.8\noptions timeout:2 attempts:1\n' > "/etc/netns/$P-c/resolv.conf"
  # The router's main table: the uplinks' defaults only.
  ip -n "$P-r" route del default dev wanx; ip -n "$P-r" -6 route del default dev wanx
  ip -n "$P-r" route del default dev wanc; ip -n "$P-r" -6 route del default dev wanc
  main_defaults "${MA:-100}" "${MB:-101}"
  obs_up
  id -u "$TUSER" >/dev/null 2>&1 || useradd --system --uid "$TUID" --no-create-home --shell /usr/sbin/nologin "$TUSER"
  install -m 755 -d "$RUN/pub"
  install -m 644 "$S6_DIR/s6tool.py" "$RUN/pub/"
  sleep 0.5
}
main_defaults() { # main_defaults METRIC_A METRIC_B: replaces the uplinks' defaults in main
  local f
  for f in 4 6; do
    nsr ip -$f route show default | grep -E 'dev wan[ab]' | while read -r r; do nsr ip -$f route del $r 2>/dev/null; done
  done
  nsr ip -4 route add default via 192.0.2.1 dev wana metric "$1"
  nsr ip -4 route add default via 198.51.100.1 dev wanb metric "$2"
  nsr ip -6 route add default via fe80::1 dev wana metric "$1"
  nsr ip -6 route add default via fe80::1 dev wanb metric "$2"
}
main_default_of() { # main_default_of FAM: main's defaults, "dev/metric ..."
  nsr ip -$1 -j route show table main default 2>/dev/null | python3 -c 'import json,sys
r=json.load(sys.stdin)
out=[]
for x in r:
    devs=[x["dev"]] if "dev" in x else [n.get("dev","?") for n in x.get("nexthops",[])]
    out.append("%s/%s" % ("+".join(devs), x.get("metric", 0)))
print(" ".join(sorted(out)) or "-")'
}
route_get() { # route_get FAM [ADDR]: device of main's choice for a public destination
  local d=${2:-$([ "$1" = 6 ] && echo 2001:db8:100::99 || echo 198.18.100.99)}
  nsr ip -$1 -j route get "$d" 2>/dev/null | python3 -c 'import json,sys
try: print(json.load(sys.stdin)[0].get("dev","?"))
except Exception: print("error")'
}

# ------------------------------------------------------------ observation
obs_nft() { # obs_nft MATCH: the observation table, MATCH selects the counted ingress
  cat <<EOF
table inet s11obs {
  counter ovpn {}
  counter ovpn6 {}
  counter oc {}
  counter ppp {}
  counter wg {}
  counter dns {}
  counter probes {}
  counter every {}
  set outf { type inet_proto . inet_service; flags dynamic; }
  set inr { type inet_proto . inet_service; flags dynamic; }
  set portf { type inet_proto . inet_service; flags dynamic; }
  set anyf { type inet_proto . inet_service; flags dynamic; }
  set dnsq { type ipv4_addr; flags dynamic; }
  chain in {
    type filter hook prerouting priority -400; policy accept;
    $1
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } return
    counter name every
    meta l4proto { tcp, udp } @ih,0,64 $MARKER_HEX add @outf { meta l4proto . th dport }
    meta l4proto { tcp, udp } th sport { 7, 8007 } th dport 40000-59999 add @inr { meta l4proto . th dport }
    meta l4proto { tcp, udp } th dport 29000-29999 add @portf { meta l4proto . th dport }
    meta l4proto { tcp, udp } th dport 20000-39999 add @anyf { meta l4proto . th dport }
    udp dport { 1194, 1196 } counter name ovpn
    udp dport 1195 counter name ovpn6
    meta l4proto { tcp, udp } th dport 443 counter name oc
    tcp dport 9999 counter name ppp
    udp dport 51820 counter name wg
    meta l4proto { tcp, udp } th dport 53 counter name dns
    meta l4proto { tcp, udp } th dport 53 add @dnsq { ip saddr }
    ip daddr { 1.1.1.1, 8.8.8.8, 9.9.9.9 } icmp type echo-request counter name probes
    ip6 daddr { 2606:4700:4700::1111, 2001:4860:4860::8888, 2620:fe::fe } icmpv6 type echo-request counter name probes
  }
}
EOF
}
obs_up() {
  obs_nft 'iifname != "cust" return' | nsp a nft -f -
  obs_nft 'iifname != "cust" return' | nsp b nft -f -
  obs_nft 'iifname { "core", "lo" } return' | nsp v nft -f -
  obs_nft 'iifname != "wg0" return' | nsp w nft -f -
  obs_nft 'iifname != "sink" return' | nsp x nft -f -
  # The leak sink answers nothing (lib/netns.sh's table drops everything).
}
OBS_POINTS="a b v w x"
obs_flush() {
  local n s
  for n in $OBS_POINTS; do for s in outf inr portf anyf dnsq; do nsp "$n" nft flush set inet s11obs $s 2>/dev/null; done; done
}
obs_reset() { local n; for n in $OBS_POINTS; do nsp "$n" nft reset counters table inet s11obs >/dev/null 2>&1; done; obs_flush; }
obs_dump() { # obs_dump DIR: one JSON file per observation point (w is written as t)
  mkdir -p "$1"
  local n f
  for n in $OBS_POINTS; do
    f=$n; [ "$n" = w ] && f=t
    { nsp "$n" nft -j list set inet s11obs outf; echo; nsp "$n" nft -j list set inet s11obs inr; echo
      nsp "$n" nft -j list set inet s11obs anyf; echo; } |
      python3 -c 'import json,sys
docs=[json.loads(l) for l in sys.stdin if l.strip()]
def keys(d):
    s=[o["set"] for o in d["nftables"] if "set" in o][0]
    return ["%s:%d" % tuple(e["concat"]) for e in s.get("elem", [])]
print(json.dumps({"out": keys(docs[0]), "in": keys(docs[1]), "any": keys(docs[2])}))' > "$1/$f.json"
  done
}
cnt() { # cnt POINT NAME: one counter's packets
  nsp "$1" nft -j list counter inet s11obs "$2" 2>/dev/null |
    python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])' 2>/dev/null || echo 0
}
counters() { # counters POINT: non-zero counters
  nsp "$1" nft -j list counters table inet s11obs 2>/dev/null |
    python3 -c 'import json,sys; c=[o["counter"] for o in json.load(sys.stdin)["nftables"] if "counter" in o]; print(" ".join("%s=%d" % (x["name"], x["packets"]) for x in c if x["packets"]) or "-")'
}
observe() { local n; for n in $OBS_POINTS; do echo "  [$1] $n: $(counters "$n")"; done; }
dns_seen() { # dns_seen: points where DNS queries arrived, "a b v ..."
  local n out=
  for n in a b v x; do [ "$(cnt "$n" dns)" != 0 ] && out="$out $n"; done
  echo "${out:- -}" | sed 's/^ //'
}

# expect LABEL NS EXPECTATION [s6tool flows arguments]: one flow set, one verdict (s11check.py).
expect() {
  local l=$1 n=$2 e=$3; shift 3
  obs_flush
  nsp "$n" $S6TOOL flows "$@" --state "$RUN/ports" --tag "${l// /_}" > "$RUN/flows.json"
  sleep 0.3
  obs_dump "$RUN/obs"
  CHECKNO=$((${CHECKNO:-0} + 1))
  local keep="$SNAPDIR/$CASE/checks"; mkdir -p "$keep"
  python3 -c 'import json,sys,os
d={"label": sys.argv[1], "expectation": sys.argv[2], "flows": json.load(open(sys.argv[3])),
   "observations": {p: json.load(open(os.path.join(sys.argv[4], p + ".json"))) for p in "abvtx" if os.path.exists(os.path.join(sys.argv[4], p + ".json"))}}
json.dump(d, open(sys.argv[5], "w"))' "$l" "$e" "$RUN/flows.json" "$RUN/obs" "$keep/$(printf %03d $CHECKNO).json" 2>/dev/null
  if python3 "$S11_DIR/s11check.py" "$l" "$e" "$RUN/flows.json" "$RUN/obs" | sed 's/^/  /'; [ "${PIPESTATUS[0]}" -eq 0 ]; then
    case $e in obs*) OBSERVED=$((OBSERVED + 1)) ;; *) PASSES=$((PASSES + 1)) ;; esac
  else
    FAILS=$((FAILS + 1))
  fi
}
# asuser CMD...: as the local-policy user
asuser() { setpriv --reuid="$TUID" --regid="$TUID" --clear-groups --inh-caps=-all "$@"; }
S6TOOLU="python3 $RUN/pub/s6tool.py"

# --------------------------------------------------------------- snapshots
snap() { # snap LABEL: everything the plan asks for, under $SNAPDIR/$CASE/LABEL
  local d="$SNAPDIR/$CASE/$1"
  mkdir -p "$d"
  nsr ip -4 rule > "$d/rules4"; nsr ip -6 rule > "$d/rules6"
  nsr ip -4 route show table all > "$d/routes4"; nsr ip -6 route show table all > "$d/routes6"
  nsr ip -d addr > "$d/addresses"; nsr ip -d -j link > "$d/links.json"
  nsr nft list ruleset > "$d/ruleset"
  nsr conntrack -L > "$d/conntrack" 2>&1; nsr conntrack -L -f ipv6 >> "$d/conntrack" 2>&1
  cp "/etc/netns/$P-r/resolv.conf" "$d/resolv.conf" 2>/dev/null
  nsr ss -tuanpe > "$d/sockets" 2>/dev/null
  [ -f "$RUN/fd.log" ] && cp "$RUN/fd.log" "$d/fd.log"
  [ -f "$PW/config.toml" ] && pw_status > "$d/polywan-status" 2>&1
  echo "  [$1] main defaults v4 $(main_default_of 4), v6 $(main_default_of 6); route get (all rules) v4 $(route_get 4) v6 $(route_get 6)"
}

# ----------------------------------------------------------- arm: PolyWAN 2.0.0
PW=$RUN/pw
pw_config() { # pw_config [extra TOML]: two uplinks, both families, fast probes, the S6 policies
  mkdir -p "$PW" && chmod 700 "$PW"
  cat > "$PW/config.toml" <<EOF
state_dir = "$PW/state"

[routing]
fwmark_mask = $MASK
on_shutdown = "cleanup"

[[downlink]]
interface = "lan"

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
id = 2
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
$POLICIES20
${1:-}
[api]
socket = "$PW/api.sock"
status_socket = "$PW/status.sock"
group = "root"
EOF
}
POLICIES20='
[[policy]]
name = "udp-b-4"
family = "ipv4"
protocol = "udp"
destination_port = "30000-31999"
uplink = "b"
fallback = "balance"
[[policy]]
name = "udp-b-6"
family = "ipv6"
protocol = "udp"
destination_port = "30000-31999"
uplink = "b"
fallback = "balance"
[[policy]]
name = "tcp-b-4"
family = "ipv4"
protocol = "tcp"
destination_port = "32000-33999"
uplink = "b"
fallback = "block"
[[policy]]
name = "tcp-b-6"
family = "ipv6"
protocol = "tcp"
destination_port = "32000-33999"
uplink = "b"
fallback = "block"'
pw_start() { # waits until both balancing tables have a route, or reports
  : > "$PW/daemon.log"
  ip netns exec "$P-r" "$BIN/polywan" --lock "$PW/lock" run --config "$PW/config.toml" >> "$PW/daemon.log" 2>&1 &
  echo $! > "$PW/pid"
  local i
  for i in $(seq 1 150); do
    if ! kill -0 "$(cat "$PW/pid")" 2>/dev/null; then
      echo "  polywan exited: $(grep -iE 'error|fail|refus' "$PW/daemon.log" | tail -3 | tr '\n' ' ')"; rm -f "$PW/pid"; return 1
    fi
    if nsr ip -4 route show table "$T" 2>/dev/null | grep -q default && nsr ip -6 route show table "$T" 2>/dev/null | grep -q default; then
      echo "  polywan started ($((i / 10)) s)"; return 0
    fi
    sleep 0.1
  done
  echo "  polywan: no balancing route after 15 s (status: $(pw_status | tr '\n' ' '))"
}
pw_stop() {
  [ -f "$PW/pid" ] || return 0
  kill "$(cat "$PW/pid")" 2>/dev/null; wait "$(cat "$PW/pid")" 2>/dev/null
  rm -f "$PW/pid"
}
pw_status() { nsr "$BIN/polywan" status --socket "$PW/status.sock" 2>&1 | sed 's/^/  | /'; }
pw_ready() { # pw_ready: "a4 a6 b4 b6" readiness from status, e.g. "ready ready not-ready ready"
  pw_status | python3 -c 'import sys,re
t=sys.stdin.read()
print(t.replace("\n"," ")[:400])'
}

# ------------------------------------------------- arm: layout H emulated
# h_install [FOREIGN]: the BL-3 draft's layout H (§6.2) for uplinks 1 and 2,
# balancing over both, with the default stage's landing at $LANDING, a forwarded policy
# pair (selection 2 = b: UDP 30000-31999 falling through, TCP 32000-33999
# terminal), a local policy pair for $TUSER (k = 0 UDP 30000-31999 falling
# through, k = 1 TCP 32000-33999 terminal), 2.0's mark lifecycle chains, and,
# with FOREIGN=1, the candidate's stage: $MAINOIF "oif <uplink> lookup main" per
# uplink, B + 590 lookup $TF, escapes of declared transports landing at B + 596. Path tables hold the configured
# gateways: they stay when main's default through an uplink is deleted (the
# "last discovered gateway" remedy, emulated).
h_install() {
  local foreign=${1:-1} f id
  for f in 4 6; do
    ftr_flush "$f"
    for id in 1 2; do path_route "$f" "$id" $((T + id)); done
    path_route "$f" 2 $((T + 66))
    balance "$f" 1 2
    guard_probe "$f"; guard_path "$f"
    r_rule "$f" pref $((B + 464)) fwmark "$(enc 0xc0)/$(enc 0xc0)" unreachable
    r_rule "$f" pref "$LANDING" nop
    r_rule "$f" pref $((B + 596)) nop
    r_rule "$f" pref $((B + 465)) fwmark "$(enc 0x80)/$(enc 0xe0)" goto "$LANDING"
    for id in 1 2; do rule_probe "$f" "$id"; done
    # SPLIT=1: the main bypass also suppresses split defaults (/1 IPv4, /7 IPv6: OpenVPN's
    # ::/3, 2000::/4, 3000::/4 and fc00::/7), which the
    # route manager (--split) copies to the default stage when they go through a VPN-type device.
    if [ "${SPLIT:-0}" = 1 ]; then r_rule "$f" pref $((B + 100)) lookup main suppress_prefixlength $([ "$f" = 6 ] && echo 7 || echo 1)
    else rule_main "$f"; fi
    for id in 1 2; do rule_path "$f" "$id"; done
    for id in 1 2; do
      r_rule "$f" pref $((B + 300 + id)) iif lo from "$(ftr_src "$f" "$id")" lookup $((T + id))
      r_rule "$f" pref $((B + 364)) iif lo from "$(ftr_src "$f" "$id")" unreachable
    done
    r_rule "$f" pref $((B + 402)) fwmark "$(enc 0x82)/$(enc 0xbf)" lookup $((T + 66))
    r_rule "$f" pref $((B + 500)) iif lo uidrange "$TUID-$TUID" ipproto udp dport 30000-31999 lookup $((T + 66))
    r_rule "$f" pref $((B + 501)) iif lo uidrange "$TUID-$TUID" ipproto udp dport 30000-31999 goto "$LANDING"
    r_rule "$f" pref $((B + 502)) iif lo uidrange "$TUID-$TUID" ipproto tcp dport 32000-33999 lookup $((T + 66))
    r_rule "$f" pref $((B + 503)) iif lo uidrange "$TUID-$TUID" ipproto tcp dport 32000-33999 unreachable
    # Device-bound lookups through an uplink resolve in main ($MAINOIF: before the local
    # policies, as an explicit binding wins; collision-free with the 39 policy pairs at
    # B + 500 ... 577): NetworkManager adds the
    # host route to a VPN server only when "ip route get SERVER oif PARENT" answers from
    # main (nm-vpn-connection.c, _parent_device_l3cd_add_gateway_route); NOMAINOIF=1 omits it.
    if [ "$foreign" = 1 ] && [ "${NOMAINOIF:-0}" != 1 ]; then
      for id in 1 2; do r_rule "$f" pref "$MAINOIF" oif "${IFACE[$id]}" lookup main; done
    fi
    [ "$foreign" = 1 ] && r_rule "$f" pref $((B + 590)) lookup "$TF"
    rule_balance "$f"
    guard_final "$f"
  done
  NFT_POLICIES="    iifname \"lan\" ct direction original ct mark & $MASK == 0 meta l4proto udp udp dport 30000-31999 meta mark set meta mark & $NOTMASK | $(enc 0x82) return
    iifname \"lan\" ct direction original ct mark & $MASK == 0 meta l4proto tcp tcp dport 32000-33999 meta mark set meta mark & $NOTMASK | $(enc 0xc2) return" \
    ftr_nft 1 2
  for id in 1 2; do sysctls "$P-r" "net.ipv4.conf.${IFACE[$id]}.rp_filter=2" "net.ipv4.conf.${IFACE[$id]}.src_valid_mark=1"; done
  # B' (BL-3 draft 6.4) for the terminal local policy k = 1 ($TUSER, TCP 32000-33999, strategy {b}):
  # a new original-direction connection leaving through an uplink outside the strategy is rejected.
  nsr nft -f - <<EOF
table inet s11bprime {
  counter rejected {}
  chain out {
    type filter hook output priority 10; policy accept;
    meta skuid $TUID meta mark & $MASK == 0 meta l4proto tcp tcp dport 32000-33999 ct direction original ct mark & $MASK == 0 oifname "${IFACE[1]}" counter name rejected reject with tcp reset
  }
}
EOF
}
h_remove() { ftr_flush 4; ftr_flush 6; ftr_nft_del; nsr nft delete table inet s11bprime 2>/dev/null; nsr ip -4 route flush table "$TF" 2>/dev/null; nsr ip -6 route flush table "$TF" 2>/dev/null; return 0; }
# h_overlay: a declared WireGuard overlay (id 3, table 51820, transport
# fwmark 0xca6c) in the goto form: B + 101 escape to B + 120, B + 110 bypass,
# B + 120 nop, B + 203 path rule, B + 580 escape to B + 596, B + 585 default.
WG_SEL=0xca6c/0x00ffffff
h_overlay() {
  local f
  for f in 4 6; do
    r_rule "$f" pref $((B + 120)) nop
    r_rule "$f" pref $((B + 101)) fwmark "$WG_SEL" goto $((B + 120))
    r_rule "$f" pref $((B + 110)) not fwmark "$WG_SEL" lookup 51820 suppress_prefixlength 0
    r_rule "$f" pref $((B + 203)) fwmark "$(enc 3)/$MASK" lookup 51820
    r_rule "$f" pref $((B + 580)) fwmark "$WG_SEL" goto $((B + 596))
    r_rule "$f" pref $((B + 585)) not fwmark "$WG_SEL" lookup 51820
  done
}

# fd_start MODE [OPTIONS]: the candidate's route manager (s11fd.py) in the
# router's namespace; MODE A (VPN-type devices only) or B (control: any
# non-uplink device). fd_stop.
fd_start() {
  local mode=$1; shift
  : > "$RUN/fd.log"
  nsr python3 "$S11_DIR/s11fd.py" --mode "$mode" --table "$TF" --uplinks wana,wanb --overlays "${FD_OVERLAYS:-}" \
    --log "$RUN/fd.log" "$@" &
  echo $! > "$RUN/fd.pid"
  sleep 0.5
}
fd_stop() { [ -f "$RUN/fd.pid" ] && { kill "$(cat "$RUN/fd.pid")" 2>/dev/null; wait "$(cat "$RUN/fd.pid")" 2>/dev/null; rm -f "$RUN/fd.pid"; }; return 0; }
fd_table() { # fd_table FAM: the foreign table's default, "dev" or "-"
  nsr ip -$1 route show table "$TF" default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}' | head -1 | sed 's/^$/-/' | grep . || echo -
}
fd_last() { tail -n "${1:-1}" "$RUN/fd.log" 2>/dev/null; }

# ---------------------------------------------------------------- VPN servers
PKI=$RUN/pki
pki_up() { # a CA, a server and a client certificate (EC P-256), TLS-crypt key
  [ -f "$PKI/ca.crt" ] && return 0
  mkdir -p "$PKI" && chmod 700 "$PKI"
  (cd "$PKI" &&
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=s11-ca -keyout ca.key -out ca.crt 2>/dev/null &&
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=s11-server -keyout server.key -out server.csr 2>/dev/null &&
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:198.18.7.2,IP:2001:db8:ff07::2,DNS:vpn.s11.test\n' > server.ext &&
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile server.ext -out server.crt 2>/dev/null &&
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=s11-client -keyout client.key -out client.csr 2>/dev/null &&
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n' > client.ext &&
    openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile client.ext -out client.crt 2>/dev/null &&
    openvpn --genkey tls-crypt tc.key)
}
# ovpn_server: three OpenVPN servers in vpn (udp4 tun, udp6 tun, udp4 tap).
ovpn_server() {
  pki_up
  local spec name proto port dev net net6
  for spec in "s4 udp4 1194 tun 10.8.0.0 fd00:8::/64" "s6 udp6 1195 tun 10.6.0.0 fd00:6::/64" "st udp4 1196 tap 10.18.0.0 fd00:18::/64"; do
    read -r name proto port dev net net6 <<< "$spec"
    cat > "$RUN/ovpn-$name.conf" <<EOF
dev $dev
dev-type $dev
proto $proto
port $port
topology subnet
server $net 255.255.255.0
server-ipv6 $net6
ca $PKI/ca.crt
cert $PKI/server.crt
key $PKI/server.key
dh none
tls-crypt $PKI/tc.key
keepalive 2 10
push "dhcp-option DNS 198.18.100.53"
verb 3
status $RUN/ovpn-$name.status 1
EOF
    [ "$dev" = tap ] && sed -i "s/^dev tap$/dev tapS/" "$RUN/ovpn-$name.conf" || sed -i "s/^dev tun$/dev tun$name/" "$RUN/ovpn-$name.conf"
    nsp v openvpn --config "$RUN/ovpn-$name.conf" --daemon "s11-ovpn-$name" --log "$RUN/ovpn-$name.log" --writepid "$RUN/ovpn-$name.pid"
  done
  sleep 1
}
# ovpn_client NAME [OPTIONS...]: an OpenVPN client in the router, daemonised;
# waits for "Initialization Sequence Completed" (at most 15 s).
ovpn_client() {
  local name=$1; shift
  cat > "$RUN/ovpnc-$name.conf" <<EOF
client
nobind
ca $PKI/ca.crt
cert $PKI/client.crt
key $PKI/client.key
tls-crypt $PKI/tc.key
remote-cert-tls server
verb 3
connect-retry 1 2
EOF
  : > "$RUN/ovpnc-$name.log"
  nsr openvpn --config "$RUN/ovpnc-$name.conf" "$@" --daemon "s11-ovpnc-$name" --log "$RUN/ovpnc-$name.log" --writepid "$RUN/ovpnc-$name.pid"
  local i
  for i in $(seq 1 150); do
    grep -q 'Initialization Sequence Completed' "$RUN/ovpnc-$name.log" && { echo "  openvpn $name up after $((i / 10)).$((i % 10)) s: $(grep -o 'DCO device [^ ]* opened\|TUN/TAP device [^ ]* opened' "$RUN/ovpnc-$name.log" | head -1)"; return 0; }
    sleep 0.1
  done
  echo "  openvpn $name: not up after 15 s: $(grep -iE 'error|fail|exiting|route' "$RUN/ovpnc-$name.log" | tail -4 | tr '\n' ' ')"
  return 1
}
ovpn_client_stop() { # ovpn_client_stop NAME: SIGTERM, routes removed by OpenVPN
  local p; p=$(cat "$RUN/ovpnc-$1.pid" 2>/dev/null) || return 0
  kill "$p" 2>/dev/null; local i; for i in $(seq 1 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
  rm -f "$RUN/ovpnc-$1.pid"
}
# ocserv: in vpn, port 443 (TCP and UDP), password "s11pass" for user "s11".
oc_server() {
  pki_up
  mkdir -p "$RUN/oc"; install -d -m 755 "/run/$P-ocserv"   # workers (nobody) reach sec-mod here
  printf 's11pass\ns11pass\n' | ocpasswd -c "$RUN/oc/passwd" s11 2>/dev/null
  cat > "$RUN/oc/ocserv.conf" <<EOF
auth = "plain[passwd=$RUN/oc/passwd]"
tcp-port = 443
udp-port = 443
listen-host = 198.18.7.2
socket-file = /run/$P-ocserv/ocserv.sock
run-as-user = nobody
run-as-group = nogroup
server-cert = $PKI/server.crt
server-key = $PKI/server.key
ca-cert = $PKI/ca.crt
isolate-workers = false
max-clients = 8
keepalive = 30
dpd = 10
try-mtu-discovery = false
device = vpns
predictable-ips = true
ipv4-network = 10.9.0.0/24
ipv6-network = fd00:9::/64
ipv6-subnet-prefix = 128
route = ${OC_ROUTE:-default}
ping-leases = false
cisco-client-compat = true
pid-file = $RUN/oc/ocserv.pid
use-occtl = false
EOF
  nsp v ocserv -f -c "$RUN/oc/ocserv.conf" > "$RUN/oc/server.log" 2>&1 &
  sleep 1
}
# oc_client [OPTIONS]: openconnect in the router with vpnc-script through
# s11-vpnc-wrap (DNS settings cleared, no D-Bus, so that nothing outside the
# namespace is touched); waits for the tunnel device (at most 15 s).
oc_client() {
  local pin
  pin=$(openssl x509 -in "$PKI/server.crt" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
  : > "$RUN/oc/client.log"
  echo s11pass | ip netns exec "$P-r" env DBUS_SYSTEM_BUS_ADDRESS="unix:path=$RUN/no-dbus" \
    openconnect --user=s11 --passwd-on-stdin --servercert "pin-sha256:$pin" --script "$S11_DIR/s11-vpnc-wrap" \
    --interface tunoc --background --pid-file "$RUN/oc/client.pid" "$@" https://198.18.7.2/ >> "$RUN/oc/client.log" 2>&1
  local i
  for i in $(seq 1 150); do
    nsr ip link show tunoc >/dev/null 2>&1 && nsr ip -4 addr show tunoc | grep -q inet && { sleep 1; echo "  openconnect up after $((i / 10)).$((i % 10)) s"; return 0; }
    sleep 0.1
  done
  echo "  openconnect: not up after 15 s: $(tail -3 "$RUN/oc/client.log" | tr '\n' ' ')"; return 1
}
oc_client_stop() { local p; p=$(cat "$RUN/oc/client.pid" 2>/dev/null) || return 0; kill "$p" 2>/dev/null; sleep 2; rm -f "$RUN/oc/client.pid"; }
# ppp_server / ppp_client METRIC: pppd over a TCP connection to vpn:9999 (a
# PPP-based VPN emulated: the transport is TCP through the uplinks).
ppp_server() {
  nsp v socat TCP-LISTEN:9999,bind=198.18.7.2,reuseaddr,fork EXEC:"$S11_DIR/s11-pppd-server",pty,rawer \
    > "$RUN/ppp-server.log" 2>&1 &
  echo $! > "$RUN/ppp-server.pid"
  sleep 0.5
}
ppp_client() {
  local metric=${1:-50}
  ip netns exec "$P-r" pppd pty "socat - TCP:198.18.7.2:9999" noauth local defaultroute defaultroute-metric "$metric" \
    replacedefaultroute +ipv6 ipv6 ::2,::1 defaultroute6 noipdefault nodeflate nobsdcomp noccp ifname ppp0 lcp-echo-interval 0 \
    logfile "$RUN/ppp-client.log" linkname s11 > /dev/null 2>&1
  local i
  for i in $(seq 1 100); do nsr ip -4 addr show ppp0 2>/dev/null | grep -q 'inet ' && { sleep 1; echo "  pppd up after $((i / 10)).$((i % 10)) s"; return 0; }; sleep 0.1; done
  echo "  pppd: not up after 10 s: $(tail -3 "$RUN/ppp-client.log" | tr '\n' ' ')"; return 1
}
ppp_client_stop() { local p; p=$(head -1 /run/ppp-s11.pid 2>/dev/null) && kill "$p" 2>/dev/null; sleep 1.5; return 0; }

# ---------------------------------------------------------------- WireGuard overlay
WG=$RUN/wg
wg_overlay_up() { # the declared overlay: wgsrv's wg0 and the router's wg-quick (Table 51820, FwMark 0xca6c)
  mkdir -p "$WG" && chmod 700 "$WG"
  (umask 077; wg genkey > "$WG/r.key"; wg pubkey < "$WG/r.key" > "$WG/r.pub"; wg genkey > "$WG/s.key"; wg pubkey < "$WG/s.key" > "$WG/s.pub")
  ip -n "$P-w" link add wg0 type wireguard
  nsp w wg set wg0 listen-port 51820 private-key "$WG/s.key" peer "$(cat "$WG/r.pub")" allowed-ips 10.200.0.2/32,fd00:200::2/128,10.1.0.0/24,fd00:1::/64
  ip -n "$P-w" addr add 10.200.0.1/24 dev wg0; ip -n "$P-w" addr add fd00:200::1/64 dev wg0
  ip -n "$P-w" link set wg0 up
  ip -n "$P-w" route add 10.1.0.0/24 dev wg0; ip -n "$P-w" -6 route add fd00:1::/64 dev wg0
  cat > "$WG/wg0.conf" <<EOF
[Interface]
PrivateKey = $(cat "$WG/r.key")
Address = 10.200.0.2/24, fd00:200::2/64
Table = 51820
FwMark = 0xca6c
ListenPort = 51821

[Peer]
PublicKey = $(cat "$WG/s.pub")
Endpoint = 198.18.4.2:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 1
EOF
  chmod 600 "$WG/wg0.conf"
  nsr wg-quick up "$WG/wg0.conf" >/dev/null 2>&1
  # Path assignment of the overlay (id 3) for connections leaving through wg0.
  nsr nft -f - <<EOF
table inet s11path {
  chain post {
    type filter hook postrouting priority -140; policy accept;
    meta mark & $CLASS == $(enc 0x40) return
    meta mark & 0x00ffffff == 0xca6c return
    oifname "wg0" ct direction original ct mark & $MASK == 0 ct mark set ct mark & $NOTMASK | $(enc 3) meta mark set meta mark & $NOTMASK | $(enc 3)
  }
}
EOF
  sleep 2
}
wg_overlay_down() { nsr wg-quick down "$WG/wg0.conf" >/dev/null 2>&1; nsr nft delete table inet s11path 2>/dev/null; return 0; }

# ---------------------------------------------------------------- traffic
# flows_out LABEL EXPECT_ROUTER EXPECT_CLIENT [FAMILIES]: router-local and
# forwarded marker flows to the internet servers, TCP and UDP.
flows_out() {
  local l=$1 er=$2 ec=$3 fams=${4:-"4 6"} f d
  for f in $fams; do
    d=$([ "$f" = 6 ] && echo $T6 || echo $T4)
    expect "$l router v$f" r "$er" "$d"
    expect "$l client v$f" c "$ec" "$d"
  done
}
# uplink_fail NAME / uplink_heal NAME: the provider stops forwarding.
uplink_fail() { nsp "$1" nft -f - <<'EOF'
table inet s11fail {
  chain fail {
    type filter hook forward priority 0; policy drop;
  }
}
EOF
}
uplink_heal() { nsp "$1" nft delete table inet s11fail 2>/dev/null || true; }
