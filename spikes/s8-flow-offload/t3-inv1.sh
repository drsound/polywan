#!/bin/bash
# q3, the INV-1 gate, shape (S) on plain veth, both families. An outbound TCP
# flow pinned to a and offloaded; a main-table route covering its destination
# appears (INV-1: from then on the main table routes it) and disappears
# (INV-2: back to its path). Covering routes: a host route via b, a split pair
# via b (a full-tunnel VPN's shape), a host route on an overlay-like device
# (dummy "ovl"). Then, with the host route present, each retirement tool
# applied while the flow is still offloaded, and the interval when a watcher
# applies the tool on the route notification (PolyWAN reacts to netlink
# events asynchronously), measured on the wire at 1000 packets per second.
# Reference: without a flowtable the first packet after the change takes the
# main route, and masquerade kills the entry because the masqueraded
# connection's output interface changed (nf_nat_oif_changed); the next packet
# opens a new entry (TCP: reset by the server). Last, each tool applied with
# no route change: the entry must survive (same id and path) and be
# re-admitted on the same egress.
# Round 2: a fourth covering route, in an overlay's own table (a rule to table
# 51820 installed beforehand, the route added later, as wg-quick does); the
# path-table bump dropped (not a general tool); the conntrack deletion's exit
# status asserted; the interval measured with a paced sender (1000
# sequence-numbered datagrams per second, replies not awaited), captures of
# outgoing packets only on a and b, ten repetitions per tool, timestamps of
# the insertion, the notification, the tool's completion, the last stale
# packet on a and the first on b; also for IPv6 without NAT (a global client
# prefix routed back by the providers, no masquerade), where the connection
# survives the change.
# Admission by a reply (round 2): after a retirement, a reply that admits the
# connection makes the kernel look the original direction's route up with
# the reply's input interface as output interface; with FT_ANYDIR=1 (any
# direction admits) the original direction is pinned back to a past the new
# route. Reproduced deterministically with a server transmitting on its own
# and the client silent at its own egress across the route insertion; with
# admission by original-direction packets only, the client follows the new
# route. IPv4's insertion invalidates the cached routes by itself; IPv6 needs
# the watcher's retirement, here the rule bump (a re-creation would empty the
# admission sets, which then refuse the reply anyway).
# Inbound counterpart (round 3): an inbound connection through a's port
# forwarding, then a main-table host route to its remote address via b and
# the watcher's re-creation: without a flowtable the replies follow b
# (INV-1); with round 2's evidence the original-direction packet re-admits
# the connection and the kernel's reverse lookup, constrained to the input
# interface a, puts the replies back on a; with the final evidence (keyed by
# interfaces) the reply direction was last seen leaving b, not a, so the
# connection stays on the slow path and its replies follow b.
# Round 4: the same with the final evidence and no retirement, or a retirement
# 1.5 s late: the old evidence (the reply direction last seen leaving a)
# re-admits the connection after IPv4's cache flush tears its entry down, so
# the routing interval covers IPv4 NEIGH entries as well.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8lib.sh"
revision
trap 's8_down; pkill -f "tcpdump -Q out" 2>/dev/null' EXIT
DEVS="lan, wana, wanb, wanc"

s8_up veth
nsr ip link add ovl type dummy; nsr ip link set ovl up
nsr ip addr add 10.99.0.2/24 dev ovl; nsr ip addr add 2001:db8:ee::2/64 dev ovl nodad
for f in 4 6; do r_rule "$f" pref $((B + 101)) lookup 51820 suppress_prefixlength 0; done
# IPv6 without NAT: 2001:db8:1::/64 on the LAN (deprecated at the client, so
# that only the flows bound to it use it), routed back by both providers and
# by the internet through provider a; masquerade skips it.
nsr ip -6 addr add 2001:db8:1::1/64 dev lan nodad
nsc ip -6 addr add 2001:db8:1::2/64 dev lan nodad preferred_lft 0
nsp a ip -6 route add 2001:db8:1::/64 via 2001:db8:a::2; nsp b ip -6 route add 2001:db8:1::/64 via 2001:db8:b::2
nsi ip -6 route add 2001:db8:1::/64 via 2001:db8:ff01::2
NONAT6=1 s8_nft
eg_up
rm -f "$LOGS/intervals"
ft_up "$DEVS"

# interval FAM nat|nonat TOOL REP: one measurement, an OBS line, a line in $LOGS/intervals
interval() {
  local f=$1 k=$2 t=$3 r=$4 name="i-$1-$2-$3-$4" src="" p d ca cb
  [ "$k" = nonat ] && src="--src 2001:db8:1::2"
  NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT; next_dst; d=$(dst "$f")
  ca=$LOGS/$name.a.pcap; cb=$LOGS/$name.b.pcap; rm -f "$LOGS/$name".*
  nsr tcpdump -Q out -n -U -i wana -w "$ca" "udp and dst port 7 and dst host $d" 2>/dev/null &
  nsr tcpdump -Q out -n -U -i wanb -w "$cb" "udp and dst port 7 and dst host $d" 2>/dev/null &
  sleep 0.5
  nsc python3 "$RUN/s8push.py" seq "$d" --sport "$p" --rate 1000 --duration 4 $src >/dev/null &
  local snd=$!
  sleep 1.5
  if [ "$t" != none ]; then
    ( nsr ip "$(fam_flag "$f")" monitor route | while read -r _; do now >"$LOGS/$name.notify"; tool "$f" "$t"; echo $? >"$LOGS/$name.rc"; now >"$LOGS/$name.tool"; break; done ) &
    sleep 0.3
  fi
  local c0 t_a t_b c1; c0=$(ct_of "$f" "$p")
  t_a=$(now); cover "$f" add host "$d"; t_b=$(now)
  wait "$snd"; sleep 0.3
  c1=$(ct_of "$f" "$p")
  pkill -INT -f "tcpdump -Q out -n -U -i wan[ab] -w $LOGS/$name" 2>/dev/null; pkill -f "ip -$f monitor route" 2>/dev/null; sleep 0.3
  local dec=ok
  python3 "$S8_DIR/s8push.py" pcap "$ca" >"$LOGS/$name.a" || dec=fail
  python3 "$S8_DIR/s8push.py" pcap "$cb" >"$LOGS/$name.b" || dec=fail
  local tn tt res rc; rc=$(cat "$LOGS/$name.rc" 2>/dev/null || echo -)
  tn=$(cat "$LOGS/$name.notify" 2>/dev/null || echo -); tt=$(cat "$LOGS/$name.tool" 2>/dev/null || echo -)
  res=$(awk -v b="$t_b" -v a="$t_a" -v tn="$tn" -v tt="$tt" -v fb="$(awk -v b="$t_a" '$1 >= b { print $1, $2; exit }' "$LOGS/$name.b")" '
    $1 < a { pre++ }
    $1 > b { n++; l = $1; ls = $2 }
    END {
      split(fb, F, " ")
      printf "pre=%d stale=%d last_stale=%s seq_last=%s first_b=%s seq_first_b=%s insert=%.1f notify=%s tool_done=%s late=%s",
        pre + 0, n, n ? sprintf("%.1f", (l - b) * 1000) : "-", n ? ls : "-",
        fb != "" ? sprintf("%.1f", (F[1] - b) * 1000) : "-", fb != "" ? F[2] : "-", (b - a) * 1000,
        tn != "-" ? sprintf("%.1f", (tn - b) * 1000) : "-", tt != "-" ? sprintf("%.1f", (tt - b) * 1000) : "-",
        (tt != "-" && n && l > tt + 0.002) ? "yes" : "no"
    }' "$LOGS/$name.a")
  res="$res tool_rc=$rc decode=$dec"
  obs "v$f interval $k $t #$r: $res; entry before {$c0} after {$c1}"
  echo "$f $k $t $res" >>"$LOGS/intervals"
  if [ "$f" = 4 ]; then
    check "v$f interval $k $t #$r: captures decoded, traffic through a before, none after the insertion returned" "^pre=[1-9][0-9]* stale=0 .*decode=ok$" "$res"
  elif [ "$t" != none ]; then
    check "v$f interval $k $t #$r: captures decoded, traffic through a before, the tool completed successfully, no stale packet later than 2 ms after it" "^pre=[1-9][0-9]* .* tool_done=[0-9.]+ late=no tool_rc=0 decode=ok$" "$res"
  fi
  if [ "$k" = nonat ] && [ "$t" != none ]; then
    check "v$f interval $k $t #$r: without NAT the connection survives the change and continues through b" "^$(echo "$c0" | grep -o 'id=[0-9]*') [1-9]" "$(echo "$c1" | grep -o 'id=[0-9]*') $(wc -l <"$LOGS/$name.b")"
  fi
  cover "$f" del host "$d"; nsr conntrack -D -f "ipv$f" -p udp --sport "$p" >/dev/null 2>&1; true
}
# interval_summary FAM KIND TOOL: min/median/max of the stale count and of the last stale packet's delay
interval_summary() {
  obs "v$1 interval $2 $3 summary: $(awk -v f="$1" -v k="$2" -v t="$3" '
    $1 == f && $2 == k && $3 == t { for (i = 4; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
      n++; s[n] = v["stale"]; d[n] = (v["last_stale"] == "-" ? 0 : v["last_stale"]); fb[n] = v["first_b"]; td[n] = v["tool_done"] }
    function med(a, m,  i, j, x, b, md) { for (i = 1; i <= m; i++) b[i] = a[i]; for (i = 1; i <= m; i++) for (j = i + 1; j <= m; j++) if (b[j] + 0 < b[i] + 0) { x = b[i]; b[i] = b[j]; b[j] = x }
      if (b[1] == "-") return "-/-/-"
      md = m % 2 ? b[(m + 1) / 2] : sprintf("%g", (b[m / 2] + b[m / 2 + 1]) / 2)
      return sprintf("%s/%s/%s", b[1], md, b[m]) }
    END { if (n) printf "runs=%d stale packets min/median/max %s, last stale ms %s, tool done ms %s, first through b ms %s", n, med(s, n), med(d, n), med(td, n), med(fb, n) }' "$LOGS/intervals")"
}
w() { local x; for x in $1; do [ "${x%%=*}" = "$2" ] && { echo "${x#*=}"; return; }; done; echo 0; }
pkts() { local v; v=$(w "$1" "$2:$3"); echo $(( ${v%/*} + ${v#*/} )); }
gw() { [ "$1" = 4 ] && echo 198.51.100.1 || echo fe80::1; }
# cover FAM add|del KIND DST: the covering main-table route(s)
cover() {
  local f=$1 op=$2 kind=$3 d=$4 fl; fl=$(fam_flag "$f")
  case $kind in
    host)  nsr ip "$fl" route "$op" "$d" via "$(gw "$f")" dev wanb ;;
    split) if [ "$f" = 4 ]; then nsr ip -4 route "$op" 0.0.0.0/1 via "$(gw 4)" dev wanb; nsr ip -4 route "$op" 128.0.0.0/1 via "$(gw 4)" dev wanb
           else nsr ip -6 route "$op" ::/1 via fe80::1 dev wanb; nsr ip -6 route "$op" 8000::/1 via fe80::1 dev wanb; fi ;;
    ovl)   nsr ip "$fl" route "$op" "$d" dev ovl ;;
    ovltab) nsr ip "$fl" route "$op" "$d" dev ovl table 51820 ;;
  esac
}
coverdev() { case $1 in ovl|ovltab) echo ovl ;; *) echo wanb ;; esac; }
# mutate NAME CMD...: CMD with the flow paused, evidence reset first; then 1.5 s of traffic
mutate() {
  local name=$1; shift
  flow_pause "$name"; ev_reset; "$@"; flow_resume "$name"; sleep 1.5
}
# tool FAM NAME: one retirement tool
tool() {
  local f=$1 fl; fl=$(fam_flag "$f")
  case $2 in
    rule)  nsr ip "$fl" rule add pref 90 from "$( [ "$f" = 4 ] && echo 192.0.2.250 || echo 2001:db8:a::250 )" lookup main protocol "$PROTO" &&
           nsr ip "$fl" rule del pref 90 protocol "$PROTO" ;;
    ftnew) ft_recreate ;;
    dev)   nsr nft "delete flowtable inet s8ft ft { devices = { wana }; }" && nsr nft "add flowtable inet s8ft ft { hook ingress priority 0; devices = { wana }; }" ;;
    ctdel) CTDEL=$(nsr conntrack -D -f "ipv$f" -p tcp --sport "$FLOW_PORT" 2>&1 >/dev/null); CTDEL="exit=$? ${CTDEL//$'\n'/ }" ;;
  esac
}

for f in 4 6; do
  log "== v$f reference without a flowtable: host route"
  ft_up none
  name="b-$f"; flow_start "$name" "$f" out tcp; p=$FLOW_PORT; d=$FLOW_DST
  sleep 1.5; I0=$(ct_of "$f" "$p")
  mutate "$name" cover "$f" add host "$d"
  A="$(ev "$p") $(ct_of "$f" "$p")"; obs "v$f reference, before {$I0} after {$A}"
  check "v$f reference: after the main route nothing leaves through a, the flow follows the main route [a=$(pkts "$A" o wana) b=$(pkts "$A" o wanb)]" "^0 [1-9]" "$(pkts "$A" o wana) $(pkts "$A" o wanb)"
  cover "$f" del host "$d"; flow_end "$name" "$p"
  ft_up "$DEVS"

  for kind in host split ovl ovltab; do
    log "== v$f covering main route: $kind"
    name="c-$f-$kind"; flow_start "$name" "$f" out tcp; p=$FLOW_PORT; d=$FLOW_DST; cd=$(coverdev "$kind")
    sleep 1; ev_reset; sleep 1
    S="$(ev "$p") $(ct_of "$f" "$p")"
    check "v$f $kind: offloaded on a before the change" "^offload=1 field=0x1 [1-9]" "$(echo "$S" | grep -o 'offload=.*field=0x[0-9a-f]*') $(pkts "$S" o wana)"
    mutate "$name" cover "$f" add "$kind" "$d"
    A="$(ev "$p") $(ct_of "$f" "$p")"
    obs "v$f $kind route added: $A"
    check "v$f $kind route added: nothing of the flow leaves through a (INV-1) [a=$(pkts "$A" o wana) $cd=$(pkts "$A" o "$cd")]" "^0 [1-9]" "$(pkts "$A" o wana) $(pkts "$A" o "$cd")"
    mutate "$name" cover "$f" del "$kind" "$d"
    D="$(ev "$p") $(ct_of "$f" "$p")"
    obs "v$f $kind route removed: $D"
    if [ "$(pkts "$A" o wana)" -gt 0 ]; then
      check "v$f $kind route removed: the flow (still alive) leaves through a, nothing through $cd" "^[1-9][0-9]* 0$" "$(pkts "$D" o wana) $(pkts "$D" o "$cd")"
    else
      check "v$f $kind route removed: nothing through $cd (the connection ended at the change, as without a flowtable)" "^0$" "$(pkts "$D" o "$cd")"
    fi
    flow_end "$name" "$p"
  done

  for t in rule ftnew dev ctdel; do
    log "== v$f host route present, flow still offloaded on a, tool: $t"
    name="t-$f-$t"; flow_start "$name" "$f" out tcp; p=$FLOW_PORT; d=$FLOW_DST
    sleep 1.5
    mutate "$name" cover "$f" add host "$d"
    A="$(ev "$p")"
    if [ "$(pkts "$A" o wana)" = 0 ]; then
      obs "v$f tool $t: nothing to retire, the flow already left a ($A)"
    else
      mutate "$name" tool "$f" "$t"
      R="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "$name" "$(ago 1.5)")
      obs "v$f tool $t: $R client {$L}$( [ "$t" = ctdel ] && echo " conntrack -D: $CTDEL")"
      [ "$t" != ctdel ] || check "v$f conntrack -D on the offloaded entry: accepted, one entry deleted" "^exit=0 .*1 flow entries have been deleted" "$CTDEL"
      check "v$f tool $t: as without a flowtable, nothing leaves through a, the main route is followed [a=$(pkts "$R" o wana) b=$(pkts "$R" o wanb)]" "^0 [1-9]" "$(pkts "$R" o wana) $(pkts "$R" o wanb)"
    fi
    cover "$f" del host "$d"
    flow_end "$name" "$p"
  done

  for t in rule ftnew dev; do
    log "== v$f tool $t with no route change: the entry survives and is re-admitted"
    name="k-$f-$t"; flow_start "$name" "$f" out tcp; p=$FLOW_PORT; d=$FLOW_DST
    sleep 1.5; B=$(ct_of "$f" "$p")
    mutate "$name" tool "$f" "$t"
    R="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "$name" "$(ago 1.5)")
    obs "v$f keep $t: before {$B} after {$R} client {$L}"
    check "v$f tool $t, no route change: same entry ($(echo "$B" | grep -o 'id=[0-9]*')), path 1, offloaded again" "^offload=1 field=0x1 $(echo "$B" | grep -o 'id=[0-9]*')$" "$(echo "$R" | grep -o 'offload=.*field=0x[0-9a-f]*') $(echo "$R" | grep -o 'id=[0-9]*')"
    check "v$f tool $t, no route change: through a only, the flow continues (slow-path packets: $(w "$R" slow_o)/$(w "$R" slow_r))" "^[1-9][0-9]* 0 echo=[1-9][0-9]* error=0 " "$(pkts "$R" o wana) $(( $(pkts "$R" o wanb) + $(pkts "$R" o wanc) + $(pkts "$R" o wanx) )) $L"
    flow_end "$name" "$p"
  done

  # The interval: a watcher applies the tool on the first route notification;
  # a paced sender (1000 datagrams per second, sequence numbers); outgoing
  # packets captured on a and b. Stale = packets on a after the insertion
  # returned. Times in ms from the insertion's return.
  if [ "$f" = 4 ]; then RUNS="nat:none:10 nat:ftnew:10"; else RUNS="nat:none:2 nat:rule:10 nat:ftnew:10 nonat:none:2 nonat:rule:10 nonat:ftnew:10"; fi
  for spec in $RUNS; do
    IFS=: read -r k t reps <<<"$spec"
    for r in $(seq 1 "$reps"); do interval "$f" "$k" "$t" "$r"; done
    interval_summary "$f" "$k" "$t"
  done
done

for f in 4 6; do
  for anydir in 1 0; do
    # Round 2's evidence with either direction admitting, against the final rule.
    if [ "$anydir" = 1 ]; then FT_EVID=r2 FT_ANYDIR=1; else FT_EVID=full FT_ANYDIR=0; fi
    ft_up "$DEVS"
    n="rf-$f-$anydir"; push_start "$n" "$f" udp; p=$FLOW_PORT; d=$FLOW_DST; sleep 1.5
    B=$(ct_of "$f" "$p")
    nsc nft add table netdev s8quiet '{ chain e { type filter hook egress device "lan" priority 0; policy drop; }; }'; sleep 0.2
    cover "$f" add host "$d"; [ "$f" = 4 ] || tool "$f" rule; sleep 0.5
    M1=$(ct_of "$f" "$p")
    ev_reset; T0=$(now); nsc nft delete table netdev s8quiet; sleep 1.5
    M="$(ev "$p") $(ct_of "$f" "$p")"
    obs "v$f reply-first admission, any direction=$anydir: before {$B} client silent {$M1} heard again {$M}"
    if [ "$anydir" = 1 ]; then
      if [ "$f" = 4 ]; then
        check "v$f reply-first admission, any direction admits: the original direction pinned back to a past the main route" "^[1-9][0-9]* 0$" "$(pkts "$M" o wana) $(pkts "$M" o wanb)"
      else
        obs "v$f reply-first admission, any direction admits: through a $(pkts "$M" o wana), through b $(pkts "$M" o wanb) (IPv6's lookup with a source address does not require the output interface)"
      fi
    else
      check "v$f reply-first admission, original direction only: nothing through a, the main route followed" "^0 [1-9]" "$(pkts "$M" o wana) $(pkts "$M" o wanb)"
    fi
    cover "$f" del host "$d"; flow_end "$n" "$p"
  done
  FT_EVID=full FT_ANYDIR=0; ft_up "$DEVS"
done

declare -A TOS
for f in 4 6; do
  [ "$f" = 4 ] && RA=198.18.1.1 || RA=2001:db8:ff01::1
  declare -A IB
  for mode in none r2 final final-none final-late; do
    case $mode in none) ft_up none ;; r2) FT_EVID=r2; ft_up "$DEVS" ;; final*) FT_EVID=full; ft_up "$DEVS" ;; esac
    n="ib-$f-$mode"; FLOW_IN_UPL=1 flow_start "$n" "$f" in tcp; p=$FLOW_PORT; sleep 1.5
    B=$(ct_of "$f" "$p")
    flow_pause "$n"; ev_reset
    nsr ip "$(fam_flag "$f")" route add "$RA" via "$(gw "$f")" dev wanb
    case $mode in none|final-*) ;; *) ft_recreate ;; esac
    T0=$(now); flow_resume "$n"; sleep 1.5
    if [ "$mode" = final-late ]; then
      # The retirement 1.5 s late: what left before it, then a window after it.
      M="$(ev "$p") $(ct_of "$f" "$p")"
      IB[late-before]="a=$(pkts "$M" r wana) b=$(pkts "$M" r wanb)"
      obs "v$f inbound, main route to the remote via b, final evidence, before the late retirement: {$M}"
      ft_recreate; sleep 0.3; ev_reset; T0=$(now); sleep 1.5
    fi
    M="$(ev "$p") $(ct_of "$f" "$p")"; L=$(flow_stats "$n" "$T0" | cut -d' ' -f1-2)
    obs "v$f inbound, main route to the remote via b, $mode: before {$B} after {$M} {$L}"
    IB[$mode]="a=$(pkts "$M" r wana) b=$(pkts "$M" r wanb)"
    nsr ip "$(fam_flag "$f")" route del "$RA" via "$(gw "$f")" dev wanb; flow_end "$n" "$p"
  done
  FT_EVID=full; ft_up "$DEVS"
  check "v$f inbound, main route to the remote via b, no flowtable: the replies follow b (INV-1)" "^a=0 b=[1-9]" "${IB[none]}"
  if [ "$f" = 4 ]; then
    check "v$f inbound, main route to the remote via b, round 2's evidence: re-admitted, the replies put back on a (reproduced)" "^a=([5-9]|[1-9][0-9]+) " "${IB[r2]}"
  else
    obs "v$f inbound, main route to the remote via b, round 2's evidence: replies ${IB[r2]} (IPv6's lookup with a source address does not require the output interface)"
  fi
  check "v$f inbound, main route to the remote via b, final evidence: the replies follow b only, as without a flowtable" "^a=0 b=[1-9]" "${IB[final]}"
  # Round 4 (round-3 verification review): without the retirement the old
  # evidence is still valid; IPv4's cache flush tears the entry down, but the
  # next original-direction packet re-admits it and the reverse lookup,
  # constrained to a, puts the replies back on a; IPv6 never tears it down.
  check "v$f inbound, main route to the remote via b, final evidence without a retirement: the replies stay on a (IPv4: re-admitted from the old evidence after the cache flush; the routing interval covers every accelerated connection)" "^a=([5-9]|[1-9][0-9]+) " "${IB[final-none]}"
  check "v$f inbound, main route to the remote via b, final evidence, retirement 1.5 s late: on a before it" "^a=([5-9]|[1-9][0-9]+) " "${IB[late-before]}"
  check "v$f inbound, main route to the remote via b, final evidence, retirement 1.5 s late: after it, the replies follow b only" "^a=0 b=[1-9]" "${IB[final-late]}"
done

# Routing selectors (round 4, the verification reviews of round 3 and round 4):
# the reverse lookup copies the admitting packet's DSCP and mark, not its
# protocol or ports, and it is an output lookup, so the kernel sets its input
# interface to the loopback (ip_route_output_key_hash,
# ip6_route_output_flags_noref): it matches `iif lo` rules forwarded packets
# never match, and misses `iif <device>` rules they do. The evidence compares
# interfaces, not next hops. Two selectors, each choosing a different next hop
# on the same LAN interface (a neighbour with a MAC no host owns) for packets
# to the client: tos, the client sending with DSCP 4 (TOS 0x10) and the
# server answering with 0, a rule `to <client> tos 0x10`; iiflo, a rule
# `iif lo to <client>`. The slow path's replies reach the client; the reverse
# route synthesised from the admitting packet sends them to the other next
# hop. Counted on the client's interface by destination MAC.
FAKE=02:00:00:00:00:99
for sel in tos iiflo; do
for f in 4 6; do
  if [ "$f" = 4 ]; then CA=10.1.0.2; NH=10.1.0.99; else CA=fd00:1::2; NH=fd00:1::99; fi
  fl=$(fam_flag "$f")
  nsr ip "$fl" neigh replace "$NH" lladdr "$FAKE" dev lan nud permanent
  nsr ip "$fl" route add "$CA" via "$NH" dev lan table 77
  if [ "$sel" = tos ]; then nsr ip "$fl" rule add pref 90 to "$CA" tos 0x10 lookup 77
  else nsr ip "$fl" rule add pref 90 iif lo to "$CA" lookup 77; fi
  nsc nft -f - <<EOF2
table inet s8tos {
  chain o { type filter hook output priority 0; policy accept; tcp dport 7 ip dscp set 4; tcp dport 7 ip6 dscp set 4; }
}
table netdev s8fake {
  chain i { type filter hook ingress device "lan" priority 0; policy accept; ether daddr $FAKE counter; }
}
EOF2
  [ "$sel" = tos ] || nsc nft delete table inet s8tos
  for mode in none ft; do
    [ "$mode" = none ] && ft_up none || ft_up "$DEVS"
    n="$sel-$f-$mode"; flow_start "$n" "$f" out tcp; p=$FLOW_PORT; sleep 1.5
    nsc nft reset counters table netdev s8fake >/dev/null; T0=$(now); sleep 1.5
    fk=$(nsc nft list chain netdev s8fake i | grep -o 'packets [0-9]*' | awk '{ print $2 }')
    C=$(ct_of "$f" "$p"); L=$(flow_stats "$n" "$T0" | cut -d' ' -f1-2)
    obs "v$f $sel-selected next hop for the replies, $mode: frames to the other next hop $fk, {$C} {$L}"
    TOS[$sel-$f-$mode]="fake=$fk $(echo "$L" | cut -d' ' -f1)"
    flow_end "$n" "$p"
  done
  nsc nft delete table inet s8tos 2>/dev/null; nsc nft delete table netdev s8fake
  nsr ip "$fl" rule del pref 90; nsr ip "$fl" route del "$CA" table 77; nsr ip "$fl" neigh del "$NH" dev lan
  check "v$f $sel-selected next hop, no flowtable: the replies reach the client" "^fake=0 echo=[1-9]" "${TOS[$sel-$f-none]}"
  check "v$f $sel-selected next hop, flowtable: the accelerated replies go to the next hop the reverse lookup selects (same interface, the evidence matches; reproduced)" "^fake=[1-9]" "${TOS[$sel-$f-ft]}"
done
done
ft_up "$DEVS"

# Reply ingress (round 4 review): IPv6 without NAT, the internet returning
# the client's prefix through provider b, so the replies of a connection
# leaving through a arrive through b; a static forward rule drops replies
# to the client arriving through a. Then the return route moves back to a.
# Evidence not partitioned by input interface: the replies seen through b
# admit the connection, and the replies arriving through a afterwards match
# the fast-path entry (keyed by a) and bypass the forward drop; partitioned
# evidence (the final rule): never admitted, the drop applies.
declare -A RI
for mode in none nopart final; do
  case $mode in none) ft_up none ;; *) FT_EVID=$mode; ft_up "$DEVS" ;; esac
  nsi ip -6 route replace 2001:db8:1::/64 via 2001:db8:ff02::2
  nsr nft add table inet adminfw9 "{ chain c { type filter hook forward priority 0; policy accept; iifname \"wana\" ip6 daddr 2001:db8:1::2 ct direction reply drop; }; }"
  n="ri-$mode"; FLOW_SRC=2001:db8:1::2 flow_start "$n" 6 out udp; p=$FLOW_PORT; sleep 1.5
  B="$(ct_of 6 "$p")"
  nsi ip -6 route replace 2001:db8:1::/64 via 2001:db8:ff01::2; sleep 0.2
  ev_reset; T0=$(now); sleep 1.5
  M="$(ev "$p") $(ct_of 6 "$p")"; L=$(flow_stats "$n" "$T0" | cut -d' ' -f1-2)
  obs "v6 reply ingress, replies first through b then through a (forward drop there), $mode: before {$B} after {$M} {$L}"
  RI[$mode]="$(echo "$B" | grep -o 'offload=[01]') $(echo "$L" | cut -d' ' -f1)"
  nsr nft delete table inet adminfw9; flow_end "$n" "$p"
done
FT_EVID=full; ft_up "$DEVS"
check "v6 reply ingress, no flowtable: the replies through a are dropped" "^offload=0 echo=0$" "${RI[none]}"
check "v6 reply ingress, evidence not partitioned by input interface: admitted, the replies through a bypass the forward drop (reproduced)" "^offload=1 echo=[1-9]" "${RI[nopart]}"
check "v6 reply ingress, final evidence: not admitted, the replies through a are dropped" "^offload=0 echo=0$" "${RI[final]}"

obs "leak sink flows: $(leak_detail)"
leak_total
summary
