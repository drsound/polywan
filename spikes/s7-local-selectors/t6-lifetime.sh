#!/bin/bash
# S7b q11: what a group value means over a socket's life, on layout H.
# One unconnected UDP socket of group 1 (root, SO_MARK) sends to a fresh
# destination in each phase; a connected TCP flow of group 1 is the
# continuity control. Selections: 1 = b, 4 = c.
#   P1 group 1 -> selection 1                         expected b
#   P2 group 1's policy removed                       expected a (default)
#   P3 plus a policy for uid 0 -> selection 4         expected c (remaining uid policy)
#   P4 uid policy removed, number 1 given to a new
#      group policy -> selection 4 (after a forget)   expected c (the documented hazard)
# Then the class of a forwarded selection changed under running flows.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s7lib.sh"
revision
trap 's7_down; pkill -f "s7sock.py tcplong" 2>/dev/null' EXIT
LOGS=$RUN/logs

s7_up
mkdir -p "$LOGS"
for f in 4 6; do
  layout_h "$f"; sel_fill "$f" 1 2; sel_fill "$f" 4 3; h_sel "$f" 1; h_sel "$f" 4
  h_local "$f" 1 1 fall fwmark "$(gval 1)/$MASK"
  # The stale socket: one per family, kept open across the phases.
  coproc STALE { nsr python3 -u "$RUN/s7stale.py" "$(gval 1)"; }
  # send DST: one datagram of the stale socket (next_dst runs in the caller, not in $(...))
  send() { echo "$1" >&"${STALE[1]}"; local r; read -r r <&"${STALE[0]}"; sleep 0.2; echo "$(egress "$f" "$1") $r"; }
  lg=$LOGS/life-$f.log; rm -f "$lg" "$lg.ready"
  next_dst; nsr $SOCK tcplong "$(dst "$f")" --mark "$(gval 1)" --log "$lg" --ready "$lg.ready" --period 0.1 &
  LONG=$!; for i in $(seq 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done
  DL=$(dst "$f")

  next_dst; D=$(dst "$f")
  check "v$f P1 stale socket, group 1 -> b" '^b/b:1 ok$' "$(send "$D")"
  h_local_del "$f" 1
  next_dst; D=$(dst "$f")
  check "v$f P2 group 1's policy removed -> default stage (a)" '^a/a:1 ok$' "$(send "$D")"
  h_local "$f" 3 4 fall uidrange 0-0
  next_dst; D=$(dst "$f")
  check "v$f P3 a remaining uid-0 policy applies -> c" '^c/c:1 ok$' "$(send "$D")"
  h_local_del "$f" 3
  h_local "$f" 4 4 fall fwmark "$(gval 1)/$MASK"
  next_dst; D=$(dst "$f")
  check "v$f P4 number 1 reassigned to another group's policy -> c (hazard)" '^c/c:1 ok$' "$(send "$D")"
  sleep 0.5; stop_log "$lg"; wait "$LONG" 2>/dev/null
  check "v$f connected group-1 flow through every phase: no error" '^0$' "$(grep -c '"error"' "$lg")"
  check "v$f   stayed on b with b's source" '^b/b:[0-9]+$' "$(egress "$f" "$DL")"
  eval "exec ${STALE[1]}>&-"; wait "$STALE_PID" 2>/dev/null
done

log "== the class of a forwarded selection changed under running flows"
pol() { echo "    iifname \"lan\" ct direction original ip daddr 198.18.100.$1 meta mark set meta mark & $NOTMASK | $2 return"; }
layout_h 4; sel_fill 4 1 2; h_sel 4 1
NFT_POLICIES="$(pol 210 "$(sval 1)")
$(pol 211 "$(sval 1)")" ftr_nft 1 2 3
lg=$LOGS/fwd.log; rm -f "$lg" "$lg.ready"
nsc $SOCK tcplong 198.18.100.210 --log "$lg" --ready "$lg.ready" --period 0.1 &
LONG=$!; for i in $(seq 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done
# Reload: selection 1 becomes terminal and its table empties.
NFT_POLICIES="$(pol 210 "$(tval 1)")
$(pol 211 "$(tval 1)")" ftr_nft 1 2 3
sel_empty 4 1
sleep 1
r=$(nsc $SOCK tcp 198.18.100.211)
check "new forwarded flow after the change: rejected (terminal, empty)" '"error": "(EHOSTUNREACH|ENETUNREACH|EACCES)"' "$r"
stop_log "$lg"; wait "$LONG" 2>/dev/null
check "the flow opened before: pinned to b, no error" '^0$' "$(grep -c '"error"' "$lg")"

summary
