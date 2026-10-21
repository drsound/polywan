# S6a round 3 helpers, sourced after s6lib.sh by t6, t7 and t8: assertions
# on per-flow egress evidence, overlay layouts emulated on PolyWAN 2.0.0,
# uplink failures, retained snapshots.
#
# Every check is an assertion printed as PASS or FAIL (or OBS for cases that
# only observe); r3_summary prints the totals and the script exits with
# status 1 if anything failed. Expectations for layouts not chosen yet (S-1)
# are predictions: a FAIL there is a result, read with the case.

B=1000
OV_BYPASS=$((B + 101))   # overlay bypass: the overlay's non-default routes
OV_EARLY=$((B + 280))    # F1/F2: between the path guard and the policies
OV_DEFAULT=$((B + 580))  # P: after policies and source rules, before balancing
MASK=0xff000000          # PolyWAN's field, outside Tailscale's byte and WireGuard's 16 bits
POLICY_CLASS=0x80000000/0x80000000   # encode(0x80)/encode(0x80): both policy classes
WG_SEL=0xca6c/0x00ffffff
TS_SEL=0x80000/0x00ff0000
OUT=${OUT:-/root/spikes/s6a/out}
PASSES=0 FAILS=0 OBSERVED=0
CASE=

r3_header() {
  echo "######## $(basename "$0") (S6a round 3) $(date -u +%FT%TZ)"
  echo "# kernel $(uname -r), $(nft --version), wireguard-tools $(wg --version 2>/dev/null | awk '{print $2}')"
  echo "# polywan $("$S6BIN/polywan" --version 2>/dev/null), tailscale $("$S6BIN/tailscale" version 2>/dev/null | head -1)"
  sed 's/^/# revision: /' "$S6_DIR/REVISION" 2>/dev/null || echo "# revision: REVISION file missing"
  echo "# snapshots: $SNAPDIR"
}
r3_summary() {
  echo
  echo "RESULT $(basename "$0"): PASS=$PASSES FAIL=$FAILS OBS=$OBSERVED"
  [ "$FAILS" -eq 0 ] || exit 1
}

# ------------------------------------------------------------ observation
obs_flush() {
  local n
  for n in a b w t; do
    nsp "$n" nft flush set inet s6obs outf
    nsp "$n" nft flush set inet s6obs inr
    nsp "$n" nft flush set inet s6obs portf
    nsp "$n" nft flush set inet s6obs anyf
  done
}
obs_dump() { # obs_dump DIR: one JSON file per observation point
  mkdir -p "$1"
  local n
  for n in a b w t; do
    { nsp "$n" nft -j list set inet s6obs outf; echo; nsp "$n" nft -j list set inet s6obs inr; echo
      nsp "$n" nft -j list set inet s6obs anyf; echo; } |
      python3 -c 'import json,sys
docs=[json.loads(l) for l in sys.stdin if l.strip()]
def keys(d):
    s=[o["set"] for o in d["nftables"] if "set" in o][0]
    return ["%s:%d" % tuple(e["concat"]) for e in s.get("elem", [])]
print(json.dumps({"out": keys(docs[0]), "in": keys(docs[1]), "any": keys(docs[2])}))' > "$1/$n.json"
  done
}

ports_seen() { # ports_seen POINT...: long-flow ports (portf) seen at those points, "a:tcp:29001 ..." or "-"
  local n out=
  for n in "$@"; do
    out="$out $(nsp "$n" nft -j list set inet s6obs portf | python3 -c 'import json,sys
d=json.load(sys.stdin)
s=[o["set"] for o in d["nftables"] if "set" in o][0]
print(" ".join(sorted("'"$n"':%s:%d" % tuple(e["concat"]) for e in s.get("elem", []))))')"
  done
  out=$(echo $out)
  echo "${out:--}"
}

# expect LABEL NS EXPECTATION [s6tool flows arguments]: one flow set, one verdict (s6check.py).
expect() {
  local l=$1 n=$2 e=$3; shift 3
  obs_flush
  nsp "$n" $S6TOOL flows "$@" --state "$RUN/ports" --tag "${l// /_}" > "$RUN/flows.json"
  sleep 0.3
  obs_dump "$RUN/obs"
  # Keep the evidence of every check: flows and observation sets, numbered per case.
  CHECKNO=$((${CHECKNO:-0} + 1))
  local keep="$SNAPDIR/$CASE/checks"; mkdir -p "$keep"
  python3 -c 'import json,sys,os
d={"label": sys.argv[1], "expectation": sys.argv[2], "flows": json.load(open(sys.argv[3])),
   "observations": {p: json.load(open(os.path.join(sys.argv[4], p + ".json"))) for p in "abwt" if os.path.exists(os.path.join(sys.argv[4], p + ".json"))}}
json.dump(d, open(sys.argv[5], "w"))' "$l" "$e" "$RUN/flows.json" "$RUN/obs" "$keep/$(printf %03d $CHECKNO).json" 2>/dev/null
  if python3 "$S6_DIR/s6check.py" "$l" "$e" "$RUN/flows.json" "$RUN/obs" | sed 's/^/  /'; [ "${PIPESTATUS[0]}" -eq 0 ]; then
    case $e in obs*) OBSERVED=$((OBSERVED + 1)) ;; *) PASSES=$((PASSES + 1)) ;; esac
  else
    FAILS=$((FAILS + 1))
  fi
}
assert_eq() { # assert_eq LABEL ACTUAL EXPECTED
  if [ "$2" = "$3" ]; then echo "  PASS [$1] $2"; PASSES=$((PASSES + 1))
  else echo "  FAIL [$1] got '$2', expected '$3'"; FAILS=$((FAILS + 1)); fi
}
note() { echo "  OBS [$1] $2"; OBSERVED=$((OBSERVED + 1)); }
counter_of() { counters "$1" | grep -o "$2=[0-9]*" | cut -d= -f2 | head -1; }

# Probes over 4 s: on both providers in both families, none in a tunnel.
probes_check() {
  counters_reset; sleep 4
  local a4 a6 b4 b6 inw ints
  a4=$(counter_of a probes4) a6=$(counter_of a probes6) b4=$(counter_of b probes4) b6=$(counter_of b probes6)
  inw=$(counter_of r probes_in_wg) ints=$(counter_of r probes_in_ts)
  assert_eq "$1 probes on their uplinks, none in a tunnel" \
    "$([ "${a4:-0}" -gt 0 ] && [ "${a6:-0}" -gt 0 ] && [ "${b4:-0}" -gt 0 ] && [ "${b6:-0}" -gt 0 ] && echo yes || echo "no (a $a4/$a6 b $b4/$b6)") in-tunnel ${inw:-0}/${ints:-0}" \
    "yes in-tunnel 0/0"
}

# regress LABEL [BOUND_A_EXPECTATION [BOUND_B_EXPECTATION]]: what an overlay must leave alone.
regress() {
  local l=$1
  # INV-5: connections arriving on an uplink, to the router and to a DNATed LAN host; replies leave where the request arrived.
  expect "$l in-router" i "ok via=arrival" 192.0.2.2 198.51.100.2 2001:db8:a::2 2001:db8:b::2 --pool in --port 7
  expect "$l in-dnat" i "ok via=arrival" 192.0.2.2 198.51.100.2 2001:db8:a::2 2001:db8:b::2 --pool in --port 8007
  # Router traffic bound to an uplink address (B + 500 + id).
  expect "$l bound-a" r "${2:-ok via=a}" $T4 --src 192.0.2.2
  expect "$l bound-a6" r "${2:-ok via=a}" $T6 --src 2001:db8:a::2
  expect "$l bound-b" r "${3:-ok via=b}" $T4 --src 198.51.100.2
  expect "$l bound-b6" r "${3:-ok via=b}" $T6 --src 2001:db8:b::2
  # The LAN from the router (main bypass).
  expect "$l router-lan" r "ok via=-" 10.1.0.2 fd00:1::2
  probes_check "$l"
}

# --------------------------------------------------------------- snapshots
# snap LABEL: rules, tables, ruleset, sockets, conntrack, tunnels, PolyWAN status under $SNAPDIR/$CASE/LABEL.
snap() {
  local d="$SNAPDIR/$CASE/$1"
  snapshot "$CASE/$1" > /dev/null
  nsr conntrack -L > "$d/conntrack" 2>&1
  nsr conntrack -L -f ipv6 >> "$d/conntrack" 2>&1
  nsr wg show all > "$d/wg" 2>&1
  [ -S "$RUN/ts-r/sock" ] && ts r status > "$d/tailscale-status" 2>&1
  pw_status > "$d/polywan-status"
  cp "$PW/config.toml" "$d/polywan-config.toml" 2>/dev/null
  echo "  snapshot $CASE/$1"
}

# ------------------------------------------------------------------ layout
# ov_add LAYOUT TABLE SELECTOR: one overlay's rules, both families (S-1's three layouts).
#   P   B + 101 bypass, B + 580 default (round 2's layout)
#   F1  B + 101 bypass, B + 280 default for all traffic (overlay before policies and source rules)
#   F2  P, plus B + 280 for policy-marked traffic only
ov_add() {
  local layout=$1 table=$2 sel=$3 f
  for f in 4 6; do
    nsr ip -$f rule add pref $OV_BYPASS not fwmark "$sel" lookup "$table" suppress_prefixlength 0
    case $layout in
      P) nsr ip -$f rule add pref $OV_DEFAULT not fwmark "$sel" lookup "$table" ;;
      F1) nsr ip -$f rule add pref $OV_EARLY not fwmark "$sel" lookup "$table" ;;
      F2) nsr ip -$f rule add pref $OV_DEFAULT not fwmark "$sel" lookup "$table"
          nsr ip -$f rule add pref $OV_EARLY fwmark $POLICY_CLASS lookup "$table" ;;
      *) echo "ov_add: unknown layout $layout"; return 1 ;;
    esac
  done
  echo "  overlay rules ($layout): $(nsr ip -4 rule | grep -E "^($OV_BYPASS|$OV_EARLY|$OV_DEFAULT):" | tr -s '\t ' ' ' | tr '\n' ';')"
}
ov_count() { # rules at the overlay priorities, "v4 v6"
  echo "$(nsr ip -4 rule | grep -cE "^($OV_BYPASS|$OV_EARLY|$OV_DEFAULT):") $(nsr ip -6 rule | grep -cE "^($OV_BYPASS|$OV_EARLY|$OV_DEFAULT):")"
}

# ------------------------------------------------------------------- setup
# base_up: topology without the leak sink's default (round 2), the router's server and the port forward.
base_up() {
  topo_up
  ip -n "$P-r" route del default dev wanx; ip -n "$P-r" -6 route del default dev wanx
  nsr $PEER serve >/dev/null 2>&1 &
  dnat_add
}
dnat_add() { # the administrator's port forward: 8007 on both uplinks to the LAN client's port 7
  nsr nft -f - <<'EOF'
table inet s6dnat {
  chain pre {
    type nat hook prerouting priority dstnat; policy accept;
    iifname { "wana", "wanb" } meta nfproto ipv4 meta l4proto { tcp, udp } th dport 8007 dnat ip to 10.1.0.2:7
    iifname { "wana", "wanb" } meta nfproto ipv6 meta l4proto { tcp, udp } th dport 8007 dnat ip6 to [fd00:1::2]:7
  }
}
EOF
}
wg_overlay_conf() { # the two lines of O3 (and a listen port apart from wgsrv's)
  sed -i 's/^Address = .*/&\nTable = 51820\nFwMark = 0xca6c\nListenPort = 51821/' "$WG/wg0.conf"
}
ts_bring_up() { # ts_bring_up ROUTER_FLAGS...: tspeer and the router join the tailnet
  ts_start t; ts_start r
  ts_up t --accept-routes=true || echo "  tspeer: tailscale up failed"
  ts_up r "$@" || echo "  router: tailscale up failed: $(tail -1 "$RUN/ts-r/up.log")"
  hs_approve s6r 0.0.0.0/0,::/0,10.1.0.0/24,fd00:1::/64 2>/dev/null
  RIP4=$(ts_ip r 4) RIP6=$(ts_ip r 6) TIP4=$(ts_ip t 4) TIP6=$(ts_ip t 6)
  sleep 3
}
ox_enable() { # the router uses tspeer as exit node; waits until it forwards
  ts t set --advertise-exit-node >/dev/null 2>&1; hs_approve s6t 0.0.0.0/0,::/0
  local i
  for i in $(seq 1 30); do ts r status --json | grep -q '"ExitNodeOption": true' && break; sleep 1; done
  ts r set --exit-node="$TIP4" 2>&1 | sed 's/^/  set exit node: /'
  for i in $(seq 1 20); do nsr $S6TOOL send $T4 --count 1 --timeout 1 | grep -q '"ok": 1' && break; done
  note "$CASE exit node" "usable after $i attempt(s); table 52 default: $(nsr ip -4 route show table 52 default | tr -s ' ')"
}

# ---------------------------------------------------------------- uplinks
# uplink_fail NAME / uplink_heal NAME: the provider stops forwarding (link stays up, probes fail).
uplink_fail() {
  nsp "$1" nft -f - <<'EOF'
table inet s6fail {
  chain fail {
    type filter hook forward priority 0; policy drop;
  }
}
EOF
}
uplink_heal() { nsp "$1" nft delete table inet s6fail 2>/dev/null || true; }
wait_active() { # wait_active "a" or "a, b": both families, at most 20 s
  local i st
  for i in $(seq 1 40); do
    st=$(pw_status)
    if echo "$st" | grep -q "active ipv4: $1\$" && echo "$st" | grep -q "active ipv6: $1\$"; then
      echo "  active set '$1' after $((i / 2)) s"; return 0
    fi
    sleep 0.5
  done
  assert_eq "$CASE active set" "$(echo "$st" | grep 'active ipv' | tr '\n' ';')" "active $1"
  return 1
}
# transport_uplink COUNTER: the uplink carrying a tunnel transport (3 s of traffic); fails on a tie (review finding 17).
transport_uplink() {
  counters_reset; sleep 3
  local a b
  a=$(counter_of a "$1") b=$(counter_of b "$1")
  echo "  $1: wana ${a:-0}, wanb ${b:-0}" >&2
  if [ "${a:-0}" -gt "${b:-0}" ]; then echo wana
  elif [ "${b:-0}" -gt "${a:-0}" ]; then echo wanb
  else echo tie; return 1; fi
}
# Policies from the LAN (S-1, and t8 with a kill switch): UDP 30000-31999 -> b with fallback
# balance, TCP 32000-33999 -> b with fallback block, both families.
POLICIES='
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

pw_reload_unused_policy() { # replaces PolyWAN's nftables table and rules generation (as in round 2)
  pw_config $MASK "${1:-}
[[policy]]
name = \"unused\"
family = \"ipv4\"
protocol = \"tcp\"
destination_port = 9999
uplink = \"a\""
  nsr "$S6BIN/polywan" reload --socket "$PW/api.sock" 2>&1 | sed 's/^/  reload: /'
}
ts_warm() { # ts_warm: until a router TCP flow to tspeer's tailnet IPv4 address succeeds (at most 20 tries); notes the count
  local i ok=
  for i in $(seq 1 20); do
    nsr $S6TOOL send "$TIP4" --count 1 --timeout 1 | grep -q '"tcp [^"]*": {"errors": {}' && { ok=1; break; }
  done
  if [ -n "$ok" ]; then note "$CASE tailnet warm-up" "router TCP to $TIP4 succeeded at attempt $i"
  else assert_eq "$CASE tailnet warm-up" "no success in 20 attempts" "success"; fi
}
wg_up_checked() { # wg-quick up, every diagnostic line shown; asserts wg0 and its default route in table 51820
  nsr wg-quick up "$WG/wg0.conf" 2>&1 | sed 's/^/  wg-quick up: /'
  sleep 2
  assert_eq "$CASE wg-quick up: wg0 and its table" \
    "$(nsr ip link show wg0 >/dev/null 2>&1 && echo wg0 || echo no-wg0) $(nsr ip -4 route show table 51820 default | awk '{print $1, $3}')" "wg0 default wg0"
}
wg_down_checked() {
  nsr wg-quick down "$WG/wg0.conf" 2>&1 | grep -v '^\[#\]' | sed 's/^/  wg-quick down: /'
  assert_eq "$CASE wg-quick down: wg0 gone" "$(nsr ip link show wg0 >/dev/null 2>&1 && echo wg0 || echo gone)" gone
}
