#!/bin/bash
# S7b q6: continuity of established local connections selected by a local
# policy, when the selection's table empties and an unrelated route change
# forces a new lookup. Asserted on layout H for connected traffic; L20 and
# unconnected UDP observed. Balancing on a, selection 1 = b (terminal),
# selection 2 = b and c (terminal).
#   local policies: 0 s7user -> 1 term; 1 group 1 -> 1 term; 2 group 2 -> 2 term
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s7lib.sh"
revision
trap 's7_down; pkill -f "s7sock.py (tcplong|udpconn|udpunconn|listen)" 2>/dev/null' EXIT
LOGS=$RUN/logs

s7_up
mkdir -p "$LOGS"; chmod 1777 "$LOGS"
trace_on
UNREL=1500                    # a table PolyWAN does not own

install_h() {
  local f=$1
  layout_h "$f"
  sel_fill "$f" 1 2; sel_fill "$f" 2 2 3
  h_sel "$f" 1; h_sel "$f" 2
  h_local "$f" 0 1 term uidrange $TUID-$TUID
  h_local "$f" 1 1 term fwmark "$(gval 1)/$MASK"
  h_local "$f" 2 2 term fwmark "$(gval 2)/$MASK"
}
install_l20() {
  local f=$1
  layout_l20 "$f"
  l20_slot_fill "$f" 1 2
  # uid policy in L20's free range, terminal
  r_rule "$f" pref $((B + 470)) iif lo uidrange $TUID-$TUID lookup $((T + 128 + 1))
  r_rule "$f" pref $((B + 471)) iif lo uidrange $TUID-$TUID unreachable
}

# start_flow WHO KIND DST LOG [args]: background long flow, waits for it.
start_flow() {
  local who=$1 kind=$2 d=$3 lg=$4; shift 4
  rm -f "$lg" "$lg.ready"
  case $who in
    user) nsr setpriv --reuid="$TUID" --regid="$TUID" --clear-groups --inh-caps=-all \
            $SOCK "$kind" "$d" --log "$lg" --ready "$lg.ready" --period 0.1 "$@" & ;;
    *)    nsr $SOCK "$kind" "$d" --log "$lg" --ready "$lg.ready" --period 0.1 "$@" & ;;
  esac
  FLOW=$!; FLOWLOG=$lg; FLOWDST=$d
  local i; for i in $(seq 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done
  sleep 0.5
}
# The client is stopped, then its sockets are destroyed while the case's rules
# are still installed: a TCP flow that had already failed (L20) keeps
# retransmitting its FIN, which would otherwise leave through the operating
# system's default route while the next case reinstalls the rules.
stop_flow() { stop_log "$FLOWLOG"; wait "$FLOW" 2>/dev/null; kill_socks "$FLOWDST"; }
# after LOG T0: "echo=N error=M first_error=E" for the events after T0
after() {
  python3 - "$1" "$2" <<'PY'
import json, sys
t0 = float(sys.argv[2]); e = 0; n = 0; first = None
for line in open(sys.argv[1]):
    ev = json.loads(line)
    if ev["t"] < t0: continue
    if ev["ev"] == "echo": n += 1
    elif ev["ev"] == "error":
        e += 1; first = first or ev["error"]
print(f"echo={n} error={e} first_error={first}")
PY
}

mutate() { # mutate LAYOUT FAM KIND PATHID (the path the flow uses, for empty+path)
  local lay=$1 f=$2 m=$3 pid=${4:-2}
  if [ "$lay" = L20 ]; then l20_slot_empty "$f" "$SEL"; else sel_empty "$f" "$SEL"; fi
  case $m in
    empty+table) unrelated_change "$f" $UNREL ;;
    empty+main)  unrelated_change "$f" main ;;
    empty+path)  path_route "$f" "$pid" $((T + pid)) ;;   # replace the cached path route itself
  esac
}

# kase LAYOUT FAM WHO KIND MUTATION: one fresh flow per mutation.
kase() {
  local lay=$1 f=$2 who=$3 kind=$4 m=$5 args=() d lg t0 res lk eg
  case $who in g*) args=(--mark "$(gval "${who#g}")") ;; esac
  [ "$lay" = L20 ] && [ "$who" = g1 ] && args=(--mark "$(enc 0xc1)")
  SEL=1; [ "$who" = g2 ] && SEL=2
  if [ "$lay" = H ]; then install_h "$f"; else install_l20 "$f"; fi
  next_dst; d=$(dst "$f"); lg=$LOGS/$lay-$f-$who-$kind-$m.log
  [ -n "${LEAK_END:-}" ] && [ "$(leaks)" != "$LEAK_END" ] && obs "leak sink changed between cases, before $lay v$f $who $kind, $m: $LEAK_END -> $(leaks)"
  nsr nft flush set inet s7obs "e$f"; leak_mark
  start_flow "$who" "$kind" "$d" "$lg" "${args[@]}"
  sleep 0.5; local pid=2; [[ "$(egress "$f" "$d")" == c/* ]] && pid=3
  trace_clear; t0=$(date +%s.%N)
  mutate "$lay" "$f" "$m" "$pid"
  sleep 2
  res=$(after "$lg" "$t0"); lk=$(lookups "$d" stack 2>"$LOGS/stack"); eg=$(egress "$f" "$d")
  stop_flow
  local label="$lay v$f $who $kind, $m"
  leak_case "$label"; LEAK_END=$(leaks)
  if [ "$lay" = H ] && [ "$kind" != udpunconn ]; then
    check "$label: continues" '^echo=[1-9][0-9]* error=0 ' "$res"
    check "$label: one uplink, its own source" '^(b/b|c/c):[0-9]+$' "$eg"
    # The socket's own lookup (not the reroute) reached the path table: under
    # H a group or uid socket gets there only through the source rule. A case
    # with no recorded lookup fails here too.
    check "$label: the socket's own new lookup answered by path table $((T + pid))" "(^| )$((T + pid))>wan[bc]/0:sk( |\$)" "$lk"
    note "$(cat "$LOGS/stack")"
    obs "$label: lookups after the mutation: $(echo "$lk" | cut -c1-200)"
  else
    obs "$label: $res egress $eg lookups $lk"
  fi
}

for f in 4 6; do
  log "== v$f layout H"
  for who in user g1 g2; do
    for kind in tcplong udpconn udpunconn; do
      for m in empty empty+table empty+main empty+path; do kase H "$f" "$who" "$kind" "$m"; done
    done
  done
  log "== v$f layout L20 (observed)"
  for who in user g1; do
    for kind in tcplong udpconn; do
      for m in empty+table empty+main; do kase L20 "$f" "$who" "$kind" "$m"; done
    done
  done
done

log "== listener and UDP service in group 1 (INV-5), layout H"
for f in 4 6; do
  install_h "$f"
  [ "$f" = 4 ] && { RA=192.0.2.2; CL=198.18.100.250; } || { RA=2001:db8:a::2; CL=2001:db8:100::fa; }
  # Round 2: one port per family, readiness waited for and asserted, servers
  # stopped by pattern (the background function's PID is not the server's).
  LPORT=$((8000 + f)); UPORT=$((8050 + f)); rm -f "$LOGS/listen-$f.log" "$LOGS/listen-$f.ready"
  nsr $SOCK listen $LPORT --mark "$(gval 1)" --log "$LOGS/listen-$f.log" --ready "$LOGS/listen-$f.ready" &
  for i in $(seq 30); do [ -e "$LOGS/listen-$f.ready" ] && break; sleep 0.1; done
  check "v$f group-1 listener on port $LPORT is listening" '^yes$' "$([ -e "$LOGS/listen-$f.ready" ] && echo yes || echo no)"
  lg=$LOGS/in-$f.log; rm -f "$lg" "$lg.ready"
  nsi $SOCK tcplong "$RA" --port $LPORT --src "$CL" --log "$lg" --ready "$lg.ready" --period 0.1 &
  CP=$!; for i in $(seq 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done; sleep 0.5
  nsr nft flush set inet s7obs "e$f"; trace_clear; t0=$(date +%s.%N)
  sel_empty "$f" 1; unrelated_change "$f" main; sleep 2
  check "v$f inbound to a group-1 listener through a, selection emptied: continues" '^echo=[1-9][0-9]* error=0 ' "$(after "$lg" "$t0")"
  check "v$f   replies through a with a's source" '^a/a:[0-9]+$' "$(egress "$f" "$CL")"
  check "v$f   the accepted socket carries the listener's group value" "\"mark\": \"$(gval 1)\"" "$(grep accepted "$LOGS/listen-$f.log" | head -1)"
  stop_log "$lg"; wait "$CP" 2>/dev/null
  pkill -f "s7sock.py listen $LPORT" ; sleep 0.3
  check "v$f   listener stopped" '^0$' "$(nsr ss -Htln "sport = :$LPORT" | wc -l)"
  # A UDP echo server in group 1 answering from an unconnected socket without IP_PKTINFO.
  install_h "$f"
  nsr python3 -c '
import socket, struct, sys
v6 = ":" in sys.argv[1]
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, struct.pack("I", int(sys.argv[2], 0)))
s.bind(("::" if v6 else "0.0.0.0", int(sys.argv[3])))
while True:
    d, p = s.recvfrom(100); s.sendto(d, p)' "$RA" "$(gval 1)" $UPORT s7udpsrv &
  for i in $(seq 30); do [ "$(nsr ss -Huln "sport = :$UPORT" | wc -l)" -ge 1 ] && break; sleep 0.1; done
  check "v$f group-1 UDP service on port $UPORT is listening" '^1$' "$(nsr ss -Huln "sport = :$UPORT" | wc -l)"
  nsr nft flush set inet s7obs "e$f"
  r=$(nsi python3 -c '
import socket, sys
v6 = ":" in sys.argv[1]
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[2], 0)); s.settimeout(1)
s.sendto(b"x", (sys.argv[1], int(sys.argv[3])))
try: print("reply from", s.recvfrom(100)[1][0])
except OSError as e: print("no reply:", e)' "$RA" "$CL" $UPORT)
  obs "v$f UDP service in group 1 reached through a (no IP_PKTINFO): $r, router egress $(egress "$f" "$CL")"
  pkill -f "s7udpsrv"; sleep 0.3
done

log "== two-member selection: ten connections, then a route change"
for f in 4 6; do
  install_h "$f"; nsr nft flush set inet s7obs "e$f"
  pids=(); for i in $(seq 1 10); do
    next_dst; lg=$LOGS/two-$f-$i.log; rm -f "$lg"
    nsr $SOCK tcplong "$(dst "$f")" --mark "$(gval 2)" --log "$lg" --period 0.1 & pids+=($!)
  done
  sleep 1.5; t0=$(date +%s.%N)
  unrelated_change "$f" main; unrelated_change "$f" $UNREL; sleep 2
  errs=0; for i in $(seq 1 10); do r=$(after "$LOGS/two-$f-$i.log" "$t0"); [[ "$r" =~ error=0 ]] || errs=$((errs + 1)); done
  for i in $(seq 1 10); do stop_log "$LOGS/two-$f-$i.log"; done; wait "${pids[@]}" 2>/dev/null
  check "v$f ten group-2 connections over b and c survive a route change" '^0$' "$errs"
  check "v$f   source equal to egress for every packet" ' mismatch=0$' "$(egress "$f" --all)"
done

obs "leak sink flows: $(leak_detail)"
leak_total
summary
