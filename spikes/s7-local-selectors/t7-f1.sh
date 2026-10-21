#!/bin/bash
# F1: the IPv6 second lookup after a failed first lookup, and the candidate
# fixes for terminal local policies, measured on layout H.
#   group 4 -> selection 3 (member: b), terminal. Balancing a.
#   (BL-31) layout L20, unbound router traffic, empty balancing table
#   (base)  no fix: IPv6 leaves through the source the kernel selects
#   (B)     output route chain writes 0x40 for a new connection of the policy
#           leaving a non-member: the reroute meets the probe guard B + 64
#   (B')    output filter: the same packets rejected (icmpx admin-prohibited)
#   (A')    before B + 300: member-source rules, then 'from ::/1' and
#           'from 8000::/1' unreachable (IPv4: 0.0.0.0/1, 128.0.0.0/1)
# Each: TCP connect (errno, time), unconnected UDP, nothing on the uplinks;
# with the member usable: works; a connection established through b keeps
# working when the selection empties; a socket of the group explicitly bound
# to a's address.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s7lib.sh"
revision
trap 's7_down; pkill -f "s7sock.py tcplong" 2>/dev/null' EXIT
LOGS=$RUN/logs
OK='"error": null'

s7_up
mkdir -p "$LOGS"
G=$(gval 4)
install_h() {
  local f=$1
  layout_h "$f"; sel_fill "$f" 3 2; h_sel "$f" 3
  h_local "$f" 1 3 term fwmark "$G/$MASK"
}
fix_b() { # fix_b FAM VERDICT: VERDICT "mark" (B) or "reject" (B')
  local f=$1 v=$2 fam act
  [ "$f" = 4 ] && fam=ipv4 || fam=ipv6
  if [ "$v" = mark ]; then
    act="meta mark set meta mark & $NOTMASK | $(enc 0x40)"
    nsr nft -f - <<EOF
table inet s7f1 {
  chain out {
    type route hook output priority -140; policy accept;
    meta nfproto $fam meta mark & $MASK == $G ct state new ct direction original ct mark & $MASK == 0 oifname != "wanb" $act
  }
}
EOF
  else
    nsr nft -f - <<EOF
table inet s7f1 {
  chain out {
    type filter hook output priority 0; policy accept;
    meta nfproto $fam meta mark & $MASK == $G ct state new ct direction original ct mark & $MASK == 0 oifname != "wanb" reject with icmpx admin-prohibited
  }
}
EOF
  fi
}
fix_a() { # A': per terminal policy, before the source rules (B + 265)
  local f=$1 h1 h2
  [ "$f" = 4 ] && { h1=0.0.0.0/1; h2=128.0.0.0/1; } || { h1=::/1; h2=8000::/1; }
  r_rule "$f" pref $((B + 265)) iif lo fwmark "$G/$MASK" from "$(ftr_src "$f" 2)" lookup $((T + 2))
  r_rule "$f" pref $((B + 266)) iif lo fwmark "$G/$MASK" from "$h1" unreachable
  r_rule "$f" pref $((B + 266)) iif lo fwmark "$G/$MASK" from "$h2" unreachable
}
unfix() { nsr nft delete table inet s7f1 2>/dev/null; true; }

measure() { # measure FAM OPTION
  local f=$1 o=$2 d r lg i t0
  # 1. selection empty: TCP and UDP of the group
  install_h "$f"; case $o in B) fix_b "$f" mark ;; "B'") fix_b "$f" reject ;; "A'") fix_a "$f" ;; esac
  leak_mark
  sel_empty "$f" 3
  next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"
  r=$(nsr $SOCK tcp "$d" --mark "$G" --timeout 8); sleep 0.2
  RES_TCP="$(egress "$f" "$d") $r"
  next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"
  r=$(nsr $SOCK sendto "$d" --mark "$G"); sleep 0.2
  RES_UDP="$(egress "$f" "$d") $r"
  # 2. bound to a's address (explicit binding), selection empty
  next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"
  r=$(nsr $SOCK tcp "$d" --mark "$G" --src "$(ftr_src "$f" 1)" --timeout 3); sleep 0.2
  RES_BIND="$(egress "$f" "$d") $r"
  # 3. member usable: works; then a connection through b survives the emptying
  sel_fill "$f" 3 2
  next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"
  r=$(nsr $SOCK tcp "$d" --mark "$G"); sleep 0.2
  RES_OK="$(egress "$f" "$d") $r"
  next_dst; d=$(dst "$f"); lg=$LOGS/f1-$f-$o.log; rm -f "$lg" "$lg.ready"
  nsr $SOCK tcplong "$d" --mark "$G" --log "$lg" --ready "$lg.ready" --period 0.1 & LONG=$!
  for i in $(seq 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done
  t0=$(date +%s.%N); sel_empty "$f" 3; unrelated_change "$f" main; sleep 1.5
  stop_log "$lg"; wait "$LONG" 2>/dev/null
  RES_CONT=$(grep -c '"error"' "$lg")
  leak_case "v$f $o"
  unfix
}

# BL-31 (round 2 review): the 2.0 layout itself, unbound router traffic
# without a mark, every path ready, balancing route absent (an empty active
# set, or the transient empty table after a failed IPv6 update: the kernel
# sees the same state).
log "== BL-31: layout L20, empty balancing table, unbound router traffic"
for f in 4 6; do
  layout_l20 "$f"; balance "$f"
  next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"
  r=$(nsr $SOCK tcp "$d" --timeout 3); sleep 0.2; RT="$(egress "$f" "$d") $r"
  next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"
  r=$(nsr $SOCK udp "$d"); sleep 0.2; RU="$(egress "$f" "$d") $r"
  obs "v$f L20 unbound router TCP, empty balancing: $RT"
  obs "v$f L20 unbound router UDP, empty balancing: $RU"
  if [ "$f" = 4 ]; then
    check "v4 L20: unbound router TCP rejected, nothing leaves (INV-4 holds)" '^none .*ENETUNREACH' "$RT"
    check "v4 L20: unbound router UDP rejected, nothing leaves" '^none .*ENETUNREACH' "$RU"
  else
    check "v6 L20: unbound router TCP leaves through a ready path (BL-31)" '^[abc]/[abc]:[0-9]+ .*"error": null' "$RT"
    check "v6 L20: unbound router UDP leaves through a ready path (BL-31)" '^[abc]/[abc]:[0-9]+ ' "$RU"
  fi
  balance "$f" 1
done

for f in 4 6; do
  opts=(base B "B'"); [ "$f" = 6 ] && opts+=("A'")   # A' is IPv6 only: an IPv4 source prefix also matches 0.0.0.0
  for o in "${opts[@]}"; do
    measure "$f" "$o"
    obs "v$f $o: empty, TCP: $RES_TCP"
    obs "v$f $o: empty, UDP: $RES_UDP"
    obs "v$f $o: empty, bound to a: $RES_BIND"
    obs "v$f $o: member usable: $RES_OK"
    obs "v$f $o: established through b, then emptied: errors $RES_CONT"
    # Assertions common to every fix (not the base case):
    if [ "$o" != base ]; then
      check "v$f $o: empty, TCP leaves nothing on the uplinks" '^none ' "$RES_TCP"
      check "v$f $o: empty, UDP leaves nothing on the uplinks" '^none ' "$RES_UDP"
      check "v$f $o: member usable: through b" '^b/b:[0-9]+ .*"error": null' "$RES_OK"
      check "v$f $o: established connection survives" '^0$' "$RES_CONT"
    fi
  done
done

leak_total
summary
