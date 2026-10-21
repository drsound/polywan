# S7 helpers: the S1/S2 topology of lib/netns.sh, the 2.0 rule layout (L20)
# and the BL-3 draft's layout (H), egress evidence and a test user.
# Sourced by the tN scripts; requires root.
#
#  client --lan-- router --wana (id 1)-- provA --\
#                        --wanb (id 2)-- provB ---- inet: servers on any address of
#                        --wanc (id 3)== provC --/        198.18.100.0/24, 2001:db8:100::/64
#                        --wanx-- leak                    (TCP and UDP port 7, peer.py serve)
#
# A "strategy" is a slot table T + 64 + slot holding one uplink's route.
# Egress evidence: a dynamic set in the router's postrouting (priority 300,
# after NAT) keyed by destination . output interface . source, so that the
# route and the source of every flow are asserted together. Every case uses
# its own destination address (dst4/dst6).

P=${P:-s7}
SHIFT=${SHIFT:-24}            # fwmark_mask 0xff000000, as in S6
S7_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../lib/netns.sh
. "$S7_DIR/../lib/netns.sh"
RUN=${RUN:-/run/s7}
TUID=4242                     # test user s7user
TUSER=s7user

log() { echo "$(date +%T) $*"; }
obs() { printf 'OBS  %s\n' "$*"; }

revision() {
  sed 's/^/# revision: /' "$S7_DIR/REVISION" 2>/dev/null || echo "# revision: REVISION file missing"
  echo "# kernel $(uname -r), $(nft --version), $(ip -V)"
}

# The test user and copies of the tools it can read (/root is not readable).
s7_setup() {
  id -u "$TUSER" >/dev/null 2>&1 || useradd --system --uid "$TUID" --no-create-home --shell /usr/sbin/nologin "$TUSER"
  mkdir -p "$RUN"; chmod 755 "$RUN"
  install -m 644 "$S7_DIR/../lib/peer.py" "$S7_DIR/s7sock.py" "$S7_DIR/s7stale.py" "$RUN/"
}
PEERU="python3 $RUN/peer.py"
SOCK="python3 $RUN/s7sock.py"
asuser() { setpriv --reuid="$TUID" --regid="$TUID" --clear-groups --inh-caps=-all "$@"; }

# ------------------------------------------------------------- destinations
N_DST=1
next_dst() { N_DST=$((N_DST + 1)); D4=198.18.100.$N_DST; D6=2001:db8:100::$(printf '%x' "$N_DST"); }
dst() { [ "$1" = 6 ] && echo "$D6" || echo "$D4"; }

# ---------------------------------------------------------- egress evidence
obs_up() {
  nsr nft -f - <<'EOF'
table inet s7obs {
  set e4 { type ipv4_addr . ifname . ipv4_addr; flags dynamic; counter; size 65535; }
  set e6 { type ipv6_addr . ifname . ipv6_addr; flags dynamic; counter; size 65535; }
  chain post {
    type filter hook postrouting priority 300; policy accept;
    meta nfproto ipv4 update @e4 { ip daddr . oifname . ip saddr }
    meta nfproto ipv6 update @e6 { ip6 daddr . oifname . ip6 saddr }
  }
}
EOF
}
# egress FAM DST -> "b/b:3" (interface letter / source letter : packets),
# several joined by "," in a stable order, "none" if nothing left the router.
egress() { nsr nft -j list set inet s7obs "e$1" | python3 "$S7_DIR/s7obs.py" "$2"; }

# ------------------------------------------------------- values and tables
# Draft v2 §3: selections 0x80 + s / 0xc0 + s (s = 1-31), groups 0xa0 + g.
sval() { enc $((0x80 + $1)); }   # falling-through selection value
tval() { enc $((0xc0 + $1)); }   # terminal selection value
gval() { enc $((0xa0 + $1)); }   # group value
# mp_route FAM TABLE ID...: the multipath route of the members (one or more);
# no member withdraws it.
mp_route() {
  local f=$1 tb=$2; shift 2
  if [ $# -eq 0 ]; then route_del "$f" "$tb"; return; fi
  if [ $# -eq 1 ]; then path_route "$f" "$1" "$tb"; return; fi
  local nh=() id
  for id in "$@"; do
    if [ "$f" = 4 ] && [ -z "${GW4[$id]}" ]; then nh+=(nexthop dev "${IFACE[$id]}" weight 1)
    elif [ "$f" = 4 ]; then nh+=(nexthop via "${GW4[$id]}" dev "${IFACE[$id]}" weight 1)
    else nh+=(nexthop via "${GW6[$id]}" dev "${IFACE[$id]}" weight 1); fi
  done
  nsr ip "$(fam_flag "$f")" route replace default table "$tb" metric 100 proto "$PROTO" "${nh[@]}"
}
sel_fill()  { local f=$1 s=$2; shift 2; mp_route "$f" $((T + 64 + s)) "$@"; }   # sel_fill FAM S ID...
sel_empty() { route_del "$1" $((T + 64 + $2)); }

# ----------------------------------------------------------------- layouts
# L20: FR-ROUTE-3 as in 2.0 (ftr_install) for uplinks 1 2 3, balancing on a
# only. A selection s is the 2.0 policy pair of "id" s: B + 300 + s
# (0x80 + s, table T + 64 + s) and B + 400 + s (0xc0 + s, table T + 128 + s).
layout_l20() { # layout_l20 FAM
  ftr_flush "$1"
  ftr_install "$1" 1 2 3
  balance "$1" 1
}
l20_slot_rules() { rule_polbal "$1" "$2"; rule_polblk "$1" "$2"; }   # FAM S
l20_slot_fill()  { local f=$1 s=$2; shift 2; mp_route "$f" $((T + 64 + s)) "$@"; mp_route "$f" $((T + 128 + s)) "$@"; }
l20_slot_empty() { route_del "$1" $((T + 64 + $2)); route_del "$1" $((T + 128 + $2)); }

# H: the BL-3 draft's §6.2 (version 2), balancing on a only. NOSTOP=1 leaves
# out the stop rule at B + 465 (a control).
layout_h() { # layout_h FAM
  local f=$1 id
  ftr_flush "$f"
  for id in 1 2 3; do path_route "$f" "$id" $((T + id)); done
  balance "$f" 1
  guard_probe "$f"; guard_path "$f"
  r_rule "$f" pref $((B + 464)) fwmark "$(enc 0xc0)/$(enc 0xc0)" unreachable
  r_rule "$f" pref $((B + 579)) nop
  [ "${NOSTOP:-0}" = 1 ] || r_rule "$f" pref $((B + 465)) fwmark "$(enc 0x80)/$(enc 0xe0)" goto $((B + 579))
  for id in 1 2 3; do rule_probe "$f" "$id"; done
  rule_main "$f"
  for id in 1 2 3; do rule_path "$f" "$id"; done
  for id in 1 2 3; do
    r_rule "$f" pref $((B + 300 + id)) iif lo from "$(ftr_src "$f" "$id")" lookup $((T + id))
    r_rule "$f" pref $((B + 364)) iif lo from "$(ftr_src "$f" "$id")" unreachable
  done
  rule_balance "$f"
  guard_final "$f"
}
h_sel() { # h_sel FAM S: one rule for both classes of selection s (mask 0xbf)
  r_rule "$1" pref $((B + 400 + $2)) fwmark "$(sval "$2")/$(enc 0xbf)" lookup $((T + 64 + $2))
}
# h_local FAM K S KIND SELECTOR...: local policy k (B + 500 + 2k) through
# selection s; KIND fall (goto B + 579) or term (unreachable).
h_local() {
  local f=$1 k=$2 s=$3 kind=$4; shift 4
  r_rule "$f" pref $((B + 500 + 2 * k)) iif lo "$@" lookup $((T + 64 + s))
  if [ "$kind" = fall ]; then
    r_rule "$f" pref $((B + 501 + 2 * k)) iif lo "$@" goto $((B + 579))
  else
    r_rule "$f" pref $((B + 501 + 2 * k)) iif lo "$@" unreachable
  fi
}
h_local_del() { # h_local_del FAM K: both rules of policy k
  local f=$1 k=$2 fl; fl=$(fam_flag "$f")
  nsr ip "$fl" rule del pref $((B + 500 + 2 * k)) 2>/dev/null
  nsr ip "$fl" rule del pref $((B + 501 + 2 * k)) 2>/dev/null
  true
}

# ---------------------------------------------------- lookup tracepoints
# One tracing instance; lookups of a destination as "TABLE>DEV/ERR ...".
TR=/sys/kernel/tracing/instances/s7
trace_on() {
  mkdir -p "$TR"
  echo 1 >"$TR/events/fib/fib_table_lookup/enable"
  echo 1 >"$TR/events/fib6/fib6_table_lookup/enable"
  # Round 2: a kernel stack after each lookup, to tell a socket's own lookup
  # from netfilter's output reroute and from input-path lookups.
  echo stacktrace >"$TR/events/fib/fib_table_lookup/trigger"
  echo stacktrace >"$TR/events/fib6/fib6_table_lookup/trigger"
  echo >"$TR/trace"
}
trace_clear() { echo >"$TR/trace"; }
trace_off() {
  [ -d "$TR" ] || return 0
  echo '!stacktrace' >"$TR/events/fib/fib_table_lookup/trigger" 2>/dev/null
  echo '!stacktrace' >"$TR/events/fib6/fib6_table_lookup/trigger" 2>/dev/null
  echo 0 >"$TR/events/fib/fib_table_lookup/enable"
  echo 0 >"$TR/events/fib6/fib6_table_lookup/enable"
  rmdir "$TR" 2>/dev/null || true
}
lookups() { # lookups DST [stack]: the tables consulted for DST, in order, as TABLE>DEV/ERR:CTX;
  # with "stack", the call path of the first socket lookup on stderr
  # CTX from the stack: rr = netfilter output reroute, in = input path, sk = the socket's own lookup
  python3 - "$TR/trace" "$1" "${2:-}" <<'PY'
import re, sys
lines = open(sys.argv[1]).read().splitlines(); key = "-> " + sys.argv[2] + "/"
want = sys.argv[3] == "stack"; shown = False
out = []; i = 0
while i < len(lines):
    l = lines[i]; i += 1
    if key not in l:
        continue
    m = re.search(r"table +([0-9]+) .*==> dev ([^ ]+) .*err ([-0-9]+)", l)
    if not m:
        continue
    st = []
    while i < len(lines) and (lines[i].lstrip().startswith("=>") or "<stack trace>" in lines[i]):
        st.append(lines[i]); i += 1
    st = " ".join(st)
    # Recognised positively: netfilter's reroute, the input path, or a
    # socket's own lookup (connect, transmit with a stale route, datagram
    # send); anything else is "?".
    ctx = ("rr" if re.search(r"route_me_harder|nf_route_table_hook|nf_ip6?_reroute", st)
           else "in" if re.search(r"ip6?_route_input|fib_validate_source|ip6_rcv|ip_rcv", st)
           else "sk" if re.search(r"tcp_v[46]_connect|__?ip_queue_xmit|inet_sk_rebuild_header|"
                                  r"inet6_csk_xmit|inet6_csk_route_socket|inet6_sk_rebuild_header|"
                                  r"udp_sendmsg|udpv6_sendmsg|ip4?_datagram_connect|ip6_datagram_connect|"
                                  r"ip6_datagram_dst_update|ip6_sk_dst_lookup_flow", st)
           else "?")
    out.append(f"{m[1]}>{m[2]}/{m[3]}:{ctx}")
    if want and ctx == "sk" and not shown:
        print("STACK " + " | ".join(x.strip() for x in st.split("=>")[1:13]), file=sys.stderr)
        shown = True
print(" ".join(out))
PY
}

# Unrelated route changes, to force a new lookup of established sockets
# (IPv4: rt_cache_flush on any FIB change; IPv6: per-table serial numbers).
unrelated_change() { # unrelated_change FAM TABLE
  local f=$1 tb=$2
  if [ "$f" = 4 ]; then
    nsr ip -4 route add 192.0.2.128/32 dev wana table "$tb" proto "$PROTO" 2>/dev/null || true
    nsr ip -4 route del 192.0.2.128/32 dev wana table "$tb" proto "$PROTO" 2>/dev/null || true
  else
    nsr ip -6 route add 2001:db8:a::128/128 dev wana table "$tb" proto "$PROTO" 2>/dev/null || true
    nsr ip -6 route del 2001:db8:a::128/128 dev wana table "$tb" proto "$PROTO" 2>/dev/null || true
  fi
}

snapshot() { # snapshot LABEL: rules and slot tables of both families
  echo "---- snapshot $1"
  nsr ip -4 rule show | sed 's/^/  4 /'
  nsr ip -6 rule show | sed 's/^/  6 /'
}

s7_up() {
  s7_setup
  topo_up
  # Ping sockets for the test user inside the router namespace.
  nsr sysctl -qw net.ipv4.ping_group_range="0 2147483647"
  ftr_nft 1 2 3
  obs_up
}
# Background clients run inside "ip netns exec" from a shell function, so $!
# is the wrapper, not the client: stop the client by its log file.
# kill_socks DST: destroy the namespace's sockets to DST (ss wants IPv6 in brackets)
kill_socks() { local a=$1; [[ $a == *:* ]] && a="[$a]"; nsr ss -K dst "$a" >/dev/null 2>&1; true; }
stop_log() { pkill -TERM -f "s7sock.py .*--log $(printf '%s' "$1" | sed 's/[][\.*^$+?(){}|]/\\&/g')( |$)"; sleep 0.2; }
# The leak sink's counters are cumulative over the run (never reset):
# leak_mark records them at the start of a case, leak_case LABEL asserts that
# they did not change since, leak_total asserts zero for the whole run.
leak_mark() { LEAK_MARK=$(leaks); }
leak_case() { check "$1: nothing reached the leak sink" "^${LEAK_MARK:-0 0}\$" "$(leaks)"; }
leak_total() { check "whole run: nothing reached the leak sink (v4 v6)" '^0 0$' "$(leaks)"; }
s7_down() { obs "leak sink, packets received over the whole run (v4 v6): $(leaks 2>/dev/null)"; trace_off; topo_down; }
