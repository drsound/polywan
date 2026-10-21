#!/bin/bash
# S7b selector suite (q4, q5, q9, the "what" selectors, O8) on layout H of
# the BL-3 draft v2; L20 only for the two-member counterexample.
#   balancing: a; selection 1: b; selection 2: b and c; selection 3: empty;
#   selection 4: c.
# Local policies (k: who, what -> selection, kind):
#   0: s7user and group 6 together (O8)  -> 4 fall
#   1: s7user                            -> 1 fall
#   2: group 1                           -> 1 fall
#   3: group 2, tcp dport 443            -> 1 fall
#   4: group 2, udp dport 53             -> 1 fall
#   5: group 2, to the upper half /25    -> 1 fall
#   6: group 3                           -> 3 fall (empty)
#   7: group 4                           -> 3 term (empty)
#   8: group 5                           -> 2 fall (two members)
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s7lib.sh"
revision
trap s7_down EXIT

OK='"error": null'
REJ='"error": "(EHOSTUNREACH|ENETUNREACH|EACCES|EPERM)"'
SAME='^(a/a:[0-9]+,?)?(b/b:[0-9]+,?)?(c/c:[0-9]+,?)?$'

# flow WHO KIND DST [s7sock args]: WHO user | root | gN (group N) | uN.gM
flow() {
  local who=$1 kind=$2 d=$3; shift 3
  case $who in
    user) nsr setpriv --reuid="$TUID" --regid="$TUID" --clear-groups --inh-caps=-all $SOCK "$kind" "$d" "$@" ;;
    user.g*) nsr setpriv --reuid="$TUID" --regid="$TUID" --clear-groups --inh-caps=-all \
               $SOCK "$kind" "$d" --mark "$(gval "${who#user.g}")" "$@" 2>&1 ;;
    root) nsr $SOCK "$kind" "$d" "$@" ;;
    g*) nsr $SOCK "$kind" "$d" --mark "$(gval "${who#g}")" "$@" ;;
    client) nsc $SOCK "$kind" "$d" "$@" ;;
  esac
}
# kase LABEL FAM WHO KIND EGRESS_RE RESULT_RE [s7sock args]
kase() {
  local label=$1 f=$2 who=$3 kind=$4 ere=$5 rre=$6; shift 6
  next_dst
  local d r; d=$(dst "$f")
  nsr nft flush set inet s7obs "e$f"
  trace_clear
  r=$(flow "$who" "$kind" "$d" "$@")
  sleep 0.2
  check "v$f $label: egress" "$ere" "$(egress "$f" "$d")"
  check "v$f $label: result" "$rre" "$r"
}

s7_up
# setpriv drops capabilities; a user process cannot set SO_MARK, so user.gN
# would fail: the combined who (O8) is given to the user through a mark set
# by root below, with the socket handed over (scm), see the O8 section.
nsi $PEER serve --port 443 >/dev/null 2>&1 &
nsi $PEER serve --port 53 >/dev/null 2>&1 &
trace_on

install_h() {
  local f=$1
  layout_h "$f"
  sel_fill "$f" 1 2; sel_fill "$f" 2 2 3; sel_empty "$f" 3; sel_fill "$f" 4 3
  local s; for s in 1 2 3 4; do h_sel "$f" "$s"; done
  local hi; [ "$f" = 4 ] && hi=198.18.100.128/25 || hi=2001:db8:100::80/121
  h_local "$f" 0 4 fall uidrange $TUID-$TUID fwmark "$(gval 6)/$MASK"
  h_local "$f" 1 1 fall uidrange $TUID-$TUID
  h_local "$f" 2 1 fall fwmark "$(gval 1)/$MASK"
  h_local "$f" 3 1 fall fwmark "$(gval 2)/$MASK" ipproto tcp dport 443
  h_local "$f" 4 1 fall fwmark "$(gval 2)/$MASK" ipproto udp dport 53
  h_local "$f" 5 1 fall fwmark "$(gval 2)/$MASK" to "$hi"
  h_local "$f" 6 3 fall fwmark "$(gval 3)/$MASK"
  h_local "$f" 7 3 term fwmark "$(gval 4)/$MASK"
  h_local "$f" 8 2 fall fwmark "$(gval 5)/$MASK"
}
install_h 4; install_h 6
snapshot "layout H"

for f in 4 6; do
  log "== v$f who x kind (q4, q5)"
  for who in user g1 root; do
    case $who in root) e='^a/a:[0-9]+$' ;; *) e='^b/b:[0-9]+$' ;; esac
    kase "$who TCP" "$f" "$who" tcp "$e" "$OK"
    kase "$who connected UDP" "$f" "$who" udp "$e" "$OK"
    kase "$who unconnected UDP" "$f" "$who" sendto "$e" "$OK"
    kase "$who ICMP echo (ping socket)" "$f" "$who" icmp "$e" '"reply": true, "type": "SOCK_DGRAM"'
  done

  log "== v$f what selectors"
  kase "group 2 TCP 443" "$f" g2 tcp '^b/b:[0-9]+$' "$OK" --port 443
  kase "group 2 TCP 7 (no policy)" "$f" g2 tcp '^a/a:[0-9]+$' "$OK"
  kase "group 2 UDP 53" "$f" g2 udp '^b/b:[0-9]+$' "$OK" --port 53
  kase "group 2 UDP 7 (no policy)" "$f" g2 udp '^a/a:[0-9]+$' "$OK"
  next_dst; [ "$f" = 4 ] && d=198.18.100.200 || d=2001:db8:100::c8
  nsr nft flush set inet s7obs "e$f"
  r=$(flow g2 tcp "$d"); sleep 0.2
  check "v$f group 2 to the upper half: egress" '^b/b:[0-9]+$' "$(egress "$f" "$d")"
  check "v$f group 2 to the upper half: result" "$OK" "$r"
  obs "v$f lookups of that connection: $(lookups "$d")"

  log "== v$f empty selection"
  kase "group 3, empty, falling through: default stage" "$f" g3 tcp '^a/a:[0-9]+$' "$OK"
  if [ "$f" = 4 ]; then
    kase "group 4, empty, terminal: rejected, nothing leaves" "$f" g4 tcp '^none$' "$REJ"
    kase "group 4, empty, terminal, UDP: rejected" "$f" g4 sendto '^none$' "$REJ"
  else
    # Finding F1: after a failed first lookup without a source, IPv6
    # (ip6_dst_lookup_tail) selects a source address and looks up again; the
    # second lookup carries that source and matches H's source rule.
    for k in tcp sendto; do
      next_dst; d=$(dst 6); nsr nft flush set inet s7obs e6; trace_clear
      r=$(flow g4 "$k" "$d"); sleep 0.2
      obs "v6 group 4, empty, terminal, $k (F1): egress $(egress 6 "$d") $r"
      obs "v6   lookups: $(lookups "$d" | cut -c1-160)"
    done
  fi
done

log "== two-member selection (b and c, layer-4 hash): source equal to egress"
two_member() { # two_member FAM VALUE LABEL
  local f=$1 v=$2 label=$3 i ds=() p
  nsr nft flush set inet s7obs "e$f"
  for i in $(seq 10 59); do [ "$f" = 4 ] && ds+=("198.18.100.$i") || ds+=("2001:db8:100::1:$i"); done
  p=$(nsr $PEER conn "${ds[@]}" --count 200 --mark "$v")
  check "v$f $label: 200 TCP connections, source = egress" "$SAME" "$(egress "$f" --all | sed 's/ mismatch=0$//')"
  obs "v$f $label TCP: $(egress "$f" --all) peers $p"
  nsr nft flush set inet s7obs "e$f"
  for d in "${ds[@]}"; do nsr $SOCK udp "$d" --mark "$v" >/dev/null; done
  check "v$f $label: 50 connected UDP sockets, source = egress" "$SAME" "$(egress "$f" --all | sed 's/ mismatch=0$//')"
  obs "v$f $label UDP: $(egress "$f" --all)"
}
for f in 4 6; do two_member "$f" "$(gval 5)" "H, group 5"; done

log "== uid controls"
for f in 4 6; do
  kase "socket created by s7user, connected by root" "$f" root uidswap '^b/b:[0-9]+$' "$OK" --create-uid $TUID --connect-uid 0
  kase "socket created by root, connected as s7user" "$f" root uidswap '^a/a:[0-9]+$' "$OK" --create-uid 0 --connect-uid $TUID
  kase "socket created by s7user, passed over SCM_RIGHTS to root" "$f" root scm '^b/b:[0-9]+$' "$OK" --create-uid $TUID
  kase "forwarded from the client: balancing" "$f" client tcp '^a/a:[0-9]+$' "$OK"
  # A policy for uid 0 with iif lo leaves forwarded traffic alone; without, it captures it.
  h_local "$f" 9 1 fall uidrange 0-0
  kase "forwarded with an 'iif lo uidrange 0-0' policy: balancing" "$f" client tcp '^a/a:[0-9]+$' "$OK"
  kase "root with an 'iif lo uidrange 0-0' policy: selection 1" "$f" root tcp '^b/b:[0-9]+$' "$OK"
  h_local_del "$f" 9
  r_rule "$f" pref $((B + 518)) uidrange 0-0 lookup $((T + 65))
  kase "forwarded with 'uidrange 0-0' and no iif lo: captured (control)" "$f" client tcp '^b/b:[0-9]+$' "$OK"
  r_rule_del "$f" pref $((B + 518)) uidrange 0-0 lookup $((T + 65))
done
# sport at the first TCP lookup: a policy for s7user's source ports
# (ip rule refuses a range ending at 65535: "Invalid sport range").
for f in 4 6; do
  h_local "$f" 9 4 fall uidrange $TUID-$TUID ipproto tcp sport 1024-65534
  nsr ip "$(fam_flag "$f")" rule del pref $((B + 502)) 2>/dev/null   # policy 1 out of the way
  nsr ip "$(fam_flag "$f")" rule del pref $((B + 503)) 2>/dev/null
  next_dst; d=$(dst "$f"); r=$(flow user tcp "$d"); sleep 0.2
  obs "v$f s7user TCP, policy on sport 1024-65534, ephemeral port: egress $(egress "$f" "$d") $r lookups $(lookups "$d")"
  next_dst; d=$(dst "$f"); r=$(flow user tcp "$d" --sport 40001); sleep 0.2
  obs "v$f same, bound to port 40001: egress $(egress "$f" "$d") $r"
  h_local_del "$f" 9
  h_local "$f" 1 1 fall uidrange $TUID-$TUID
done

log "== O8: uidrange and a group mark in one rule"
# The user cannot set SO_MARK: root creates the marked socket as s7user's
# euid (uidswap sets the uid at creation, the mark is set as root before connect).
for f in 4 6; do
  kase "s7user socket with group 6: selection 4 (c)" "$f" root uidswap '^c/c:[0-9]+$' "$OK" --create-uid $TUID --connect-uid 0 --mark "$(gval 6)"
  kase "root socket with group 6: no policy (a)" "$f" root tcp '^a/a:[0-9]+$' "$OK" --mark "$(gval 6)"
done

log "== DSCP capability (q9)"
for f in 4 6; do
  fl=$(fam_flag "$f")
  for sel in "tos 0x10" "tos 0xb8" "dscp 46"; do
    if out=$(nsr ip "$fl" rule add pref $((B + 499)) $sel lookup $((T + 65)) protocol "$PROTO" 2>&1); then
      obs "v$f 'ip rule $sel': accepted ($(nsr ip "$fl" rule show pref $((B + 499)) | head -1))"
      next_dst; d=$(dst "$f")
      r=$(flow root tcp "$d" --tos "$([ "$sel" = "dscp 46" ] && echo 0xb8 || echo "${sel#tos }")"); sleep 0.2
      obs "v$f   root TCP with that TOS/traffic class: egress $(egress "$f" "$d") $r"
      nsr ip "$fl" rule del pref $((B + 499)) 2>/dev/null
    else
      obs "v$f 'ip rule $sel': refused: $out"
    fi
  done
done

log "== L20 counterexample: two-member selection under the 2.0 layout"
for f in 4 6; do
  layout_l20 "$f"
  l20_slot_fill "$f" 2 2 3      # 2.0 policy tables of "id" 2 -> b and c
done
for f in 4 6; do
  nsr nft flush set inet s7obs "e$f"
  ds=(); for i in $(seq 10 59); do [ "$f" = 4 ] && ds+=("198.18.100.$i") || ds+=("2001:db8:100::1:$i"); done
  p=$(nsr $PEER conn "${ds[@]}" --count 200 --mark "$(enc 0x82)")
  obs "v$f L20, mark 0x82 (b and c), 200 TCP: $(egress "$f" --all) peers $p"
  nsr nft flush set inet s7obs "e$f"
  for d in "${ds[@]}"; do nsr $SOCK udp "$d" --mark "$(enc 0x82)" >/dev/null; done
  obs "v$f L20, 50 connected UDP: $(egress "$f" --all)"
  # F1 control: under L20 the source rules require a zero field, so the
  # second IPv6 lookup of a marked socket cannot match them.
  l20_slot_empty "$f" 3
  kase "L20, terminal value 0xc3 with an empty table: rejected, nothing leaves" "$f" root tcp '^none$' "$REJ" --mark "$(enc 0xc3)"
  kase "L20, terminal value 0xc3, unconnected UDP: rejected" "$f" root sendto '^none$' "$REJ" --mark "$(enc 0xc3)"
done

summary
