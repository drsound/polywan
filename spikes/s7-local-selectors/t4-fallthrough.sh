#!/bin/bash
# S7b q8 and part of q10 on layout H: first-match across overlapping local
# policies, the stop rule for program-set selection values, the nop landing,
# an emulated overlay default at B + 580, and the main bypass.
#   selections: 1 = b, 3 = empty, 4 = c
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s7lib.sh"
revision
trap s7_down EXIT
OK='"error": null'
REJ='"error": "(EHOSTUNREACH|ENETUNREACH|EACCES|EPERM)"'
OVT=2000                       # the emulated overlay's table (route via c)

s7_up
nsi $PEER serve --port 443 >/dev/null 2>&1 &
base() {
  local f=$1
  layout_h "$f"
  sel_fill "$f" 1 2; sel_empty "$f" 3; sel_fill "$f" 4 3
  local s; for s in 1 3 4; do h_sel "$f" "$s"; done
}
# kase LABEL FAM EGRESS_RE RESULT_RE ARGS...: one TCP connection from root
kase() {
  local label=$1 f=$2 ere=$3 rre=$4; shift 4
  next_dst; local d; d=$(dst "$f")
  nsr nft flush set inet s7obs "e$f"
  local r; r=$(nsr $SOCK tcp "$d" "$@"); sleep 0.2
  local e; e=$(egress "$f" "$d")
  check "v$f $label: egress $e" "$ere" "$e"
  check "v$f $label: result" "$rre" "$r"
}

for f in 4 6; do
  log "== v$f overlapping policies"
  base "$f"
  h_local "$f" 0 3 fall fwmark "$(gval 1)/$MASK" ipproto tcp dport 443
  h_local "$f" 1 4 fall fwmark "$(gval 1)/$MASK"
  kase "group 1 to 443: first policy (empty, falling through) -> default stage, never c" "$f" '^a/a:[0-9]+$' "$OK" --mark "$(gval 1)" --port 443
  kase "group 1 to 7: second policy -> c" "$f" '^c/c:[0-9]+$' "$OK" --mark "$(gval 1)"
  h_local_del "$f" 0; h_local "$f" 0 3 term fwmark "$(gval 1)/$MASK" ipproto tcp dport 443
  if [ "$f" = 4 ]; then
    kase "group 1 to 443: first policy terminal -> rejected, never c" "$f" '^none$' "$REJ" --mark "$(gval 1)" --port 443
  else  # F1: the IPv6 second lookup (t7-f1.sh)
    next_dst; d=$(dst 6); nsr nft flush set inet s7obs e6
    obs "v6 group 1 to 443, first policy terminal (F1): $(nsr $SOCK tcp "$d" --mark "$(gval 1)" --port 443) $(sleep 0.2; egress 6 "$d")"
  fi

  log "== v$f the stop rule (a program-set selection value)"
  base "$f"
  h_local "$f" 2 4 fall uidrange 0-0
  kase "root socket with value 0x83 (selection 3, empty): stop rule -> default stage" "$f" '^a/a:[0-9]+$' "$OK" --mark "$(sval 3)"
  NOSTOP=1 base "$f"; h_local "$f" 2 4 fall uidrange 0-0
  next_dst; d=$(dst "$f"); nsr nft flush set inet s7obs "e$f"
  r=$(nsr $SOCK tcp "$d" --mark "$(sval 3)"); sleep 0.2
  obs "v$f without the stop rule: $(egress "$f" "$d") $r (expected c: the value reached the uid policy)"

  log "== v$f the nop landing"
  base "$f"
  h_local "$f" 0 3 fall fwmark "$(gval 1)/$MASK"
  h_local "$f" 1 4 fall fwmark "$(gval 1)/$MASK"
  kase "with the nop: falling through -> default stage" "$f" '^a/a:[0-9]+$' "$OK" --mark "$(gval 1)"
  nsr ip "$(fam_flag "$f")" rule del pref $((B + 579)) nop
  kase "nop deleted: the goto is unresolved, the next policy matches (wrong first-match, no leak)" "$f" '^c/c:[0-9]+$' "$OK" --mark "$(gval 1)"
  r_rule "$f" pref $((B + 579)) nop
  kase "nop re-added: the pending goto resolves -> default stage" "$f" '^a/a:[0-9]+$' "$OK" --mark "$(gval 1)"

  log "== v$f emulated overlay default at B + 580 (table $OVT, route via c)"
  base "$f"
  h_local "$f" 0 1 fall fwmark "$(gval 1)/$MASK"
  h_local "$f" 1 3 fall fwmark "$(gval 2)/$MASK"
  h_local "$f" 2 3 term fwmark "$(gval 3)/$MASK"
  path_route "$f" 3 $OVT
  r_rule "$f" pref $((B + 580)) lookup $OVT
  kase "policy with a route beats the overlay default" "$f" '^b/b:[0-9]+$' "$OK" --mark "$(gval 1)"
  kase "falling-through policy, empty: reaches the overlay default" "$f" '^c/c:[0-9]+$' "$OK" --mark "$(gval 2)"
  if [ "$f" = 4 ]; then
    kase "terminal policy, empty: rejected, not the overlay" "$f" '^none$' "$REJ" --mark "$(gval 3)"
  else
    next_dst; d=$(dst 6); nsr nft flush set inet s7obs e6
    obs "v6 terminal policy, empty (F1): $(nsr $SOCK tcp "$d" --mark "$(gval 3)") $(sleep 0.2; egress 6 "$d")"
  fi
  kase "no policy: the overlay default" "$f" '^c/c:[0-9]+$' "$OK"
  # The main bypass precedes everything (INV-1): a specific main route via a.
  if [ "$f" = 4 ]; then P_MAIN=198.18.100.240/28; D_MAIN=198.18.100.241; else P_MAIN=2001:db8:100::f0/124; D_MAIN=2001:db8:100::f1; fi
  nsr ip "$(fam_flag "$f")" route add "$P_MAIN" via "$([ "$f" = 4 ] && echo 192.0.2.1 || echo fe80::1)" dev wana
  h_local "$f" 3 1 fall fwmark "$(gval 4)/$MASK" to "$P_MAIN"
  nsr nft flush set inet s7obs "e$f"
  r=$(nsr $SOCK tcp "$D_MAIN" --mark "$(gval 4)"); sleep 0.2
  check "v$f a policy 'to' a prefix covered by a main route: the main route wins (a)" '^a/a:[0-9]+$' "$(egress "$f" "$D_MAIN")"
  check "v$f   result" "$OK" "$r"
  nsr ip "$(fam_flag "$f")" route del "$P_MAIN"
  nsr ip "$(fam_flag "$f")" rule del pref $((B + 580))
done

summary
