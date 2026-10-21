#!/bin/bash
# q2 (original q1): reproduce the problem. WireGuard clients pinned to a
# (unmatched; under p2 = [["a"], ["b"]]; IPv6 without NAT from the LAN prefix
# 2001:db8:1::/64, which the internet routes back through a), outer IPv4 and
# IPv6; silent upstream failure of a (provider a forwards nothing, its
# address and gateway stay); the routing a healthy-set change produces is
# applied at the FR-HEALTH-5 bound (17 s), no deletion: every tunnel stays
# dead while keepalives refresh its entry, for longer than the UDP stream
# timeout, with the entry's path value a throughout. Control: a's address
# removed instead, with the routing a removal produces 1 s later (the
# daemon's reaction to the address loss): masquerade's own cleanup deletes
# the masqueraded entries and the IPv4 tunnels recover without the deleter;
# an IPv6 packet sent in that second creates a new entry, pinned to a when
# its selection still holds a (always for p6 = [["a"], ["b"]], by the hash
# for the unmatched u6) and masqueraded to another uplink's address
# (catalogue CT10), which stays there; the deleter at the readiness-loss
# trigger (+15 s) recovers it. The
# IPv6 no-NAT tunnel is reported.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s9lib.sh"
revision
trap 's9_down' EXIT
export NONAT6=1
s9_up || exit 1
nsr ip -6 addr add 2001:db8:1::1/64 dev lan nodad
nsc ip -6 addr add 2001:db8:1::20/64 dev lan nodad
nsp a ip -6 route add 2001:db8:1::/64 via 2001:db8:a::2; nsp b ip -6 route add 2001:db8:1::/64 via 2001:db8:b::2
nsi ip -6 route add 2001:db8:1::/64 via 2001:db8:ff01::2   # a's delegated prefix
obs "UDP timeouts: $(nsr sysctl -n net.netfilter.nf_conntrack_udp_timeout) s, stream $(nsr sysctl -n net.netfilter.nf_conntrack_udp_timeout_stream) s"

TUNNELS="u4:4:10:1 u6:6:10:2 p4:4:12:3 p6:6:12:4 n6:6:20:5"
pin_to 1 3
for t in $TUNNELS; do
  IFS=: read -r n f x k <<<"$t"
  if [ "$n" = n6 ]; then wg_up "$n" 6 "$x" "$k" 2001:db8:1::20; else wg_up "$n" "$f" "$x" "$k"; fi
  ping_start "$n" "$k"
done
sleep 4
pin_end
for t in $TUNNELS; do IFS=: read -r n f x k <<<"$t"
  check "$n pinned to a before the failure" "^1$" "$(wg_path "$n" "$f" "$k")"
  check "$n inner traffic answered before the failure" "^[0-9]" "$(ping_first_after "$n" 0)"
done

t_fail=$(now); fail_path 1
sleep 17
HEALTHY[4]="2 3"; HEALTHY[6]="2 3"
apply_health && obs "health routing applied at +17 s (a out of the healthy selections and balancing; its path table stays while it is ready)"
declare -A moved
for i in $(seq 1 12); do
  sleep 10
  for t in $TUNNELS; do IFS=: read -r n f x k <<<"$t"
    [ "$(wg_path "$n" "$f" "$k")" = 1 ] || moved[$n]="+$((17 + i * 10)) s: path $(wg_path "$n" "$f" "$k")"
  done
done
t_end=$(now)
for t in $TUNNELS; do IFS=: read -r n f x k <<<"$t"
  check "$n entry kept path a for 137 s (sampled every 10 s)" "^$" "${moved[$n]:-}"
  check "$n no inner reply from +3 s to +137 s" "^$" "$(ping_first_after "$n" "$(awk -v t="$t_fail" 'BEGIN { printf "%.3f", t + 3 }')" | awk -v e="$t_end" '$1 < e')"
  obs "$n entry: $(ct_line "$f" "$(wg_src "$n" "$f" "$k")" "$(wg_port "$n")" | grep -oE 'udp +[0-9]+ [0-9]+|mark=[0-9]+|\[ASSURED\]' | xargs)"
done

echo "== control: a's address removed (masquerade's own cleanup), no deleter"
heal_path 1; HEALTHY[4]="1 2 3"; HEALTHY[6]="1 2 3"; apply_health
sleep 30   # tunnels back on a (handshake retries)
for t in $TUNNELS; do IFS=: read -r n f x k <<<"$t"; obs "$n after healing: path $(wg_path "$n" "$f" "$k")"; done
t_rm=$(now)
nsr ip addr flush dev wana scope global
sleep 1   # the daemon's reaction to the address loss
READY="2 3"; HEALTHY[4]="2 3"; HEALTHY[6]="2 3"; apply_health
sleep 14
# Inner replies between +5 s and +15 s (5 per second when answered), before
# the deleter: IPv4 recovered by masquerade's cleanup alone; IPv6 caught in
# the second before the routing change, pinned to a.
ping_between() { awk -v a="$2" -v b="$3" '/bytes from/ { gsub(/[\[\]]/, "", $1); if ($1 > a && $1 <= b) n++ } END { print n + 0 }' "$LOGS/$1.ping"; }
at() { awk -v t="$t_rm" -v d="$1" 'BEGIN { printf "%.3f", t + d }'; }
for t in $TUNNELS; do IFS=: read -r n f x k <<<"$t"
  r=$(ping_first_after "$n" "$t_rm"); d=$( [ -n "$r" ] && awk -v a="$r" -v b="$t_rm" 'BEGIN { printf "%.2f s", a - b }')
  case $n in
    n6) obs "n6 (no NAT) after the removal: path $(wg_path "$n" "$f" "$k"), replies +5..+15 s: $(ping_between "$n" "$(at 5)" "$(at 15)")" ;;
    *4) check "$n recovered by masquerade's cleanup alone (>= 40 inner replies +5..+15 s)" "^([4-9][0-9])$" "$(ping_between "$n" "$(at 5)" "$(at 15)")"
        note "first inner reply after ${d:-never}, path $(wg_path "$n" "$f" "$k")" ;;
    p6) check "$n caught in the window (its selection still holds a): pinned to a, no inner reply +5..+15 s" "^1 0$" "$(wg_path "$n" "$f" "$k") $(ping_between "$n" "$(at 5)" "$(at 15)")"
        note "entry (the reply tuple's dst is the masquerade address): $(ct_line "$f" "$(wg_src "$n" "$f" "$k")" "$(wg_port "$n")" | sed 's/^udp *17 *[0-9]* //')" ;;
    u6) obs "u6 (balancing still held a and b in the window; the hash of its tuple decides): path $(wg_path "$n" "$f" "$k"), replies +5..+15 s: $(ping_between "$n" "$(at 5)" "$(at 15)")" ;;
  esac
done
recover 1 > "$LOGS/rec-rm.txt"; t_d=$(now)
obs "deleter at the readiness-loss trigger (+15 s): $(grep -E '^(KEPT|DELETED)' "$LOGS/rec-rm.txt" | xargs)"
sleep 10
for t in $TUNNELS; do IFS=: read -r n f x k <<<"$t"
  case $n in
    u6|p6) check "$n recovered after the deleter (>= 40 inner replies in the 10 s after it), on b" "^([4-9][0-9]) 2$" "$(ping_between "$n" "$t_d" "$(now)") $(wg_path "$n" "$f" "$k")" ;;
  esac
done
summary
