#!/bin/bash
# q3 (original q2): recovery with the deleter. WireGuard clients pinned to a
# (unmatched, and under p2 = [["a"], ["b"]] with last_resort "block", which
# still moves between its members), outer IPv4 and IPv6, continuous inner
# traffic; one keepalive-only tunnel; IPv6 without NAT (expected not to
# recover, §9.7); two UDP flows at 1 000 pps (p1, both families) with
# identifiable packets captured at the customer side of providers a and b.
# Timeline: silent failure of a; routing applied at +17 s (FR-HEALTH-5's
# bound); deleter at +32 s (the 15 s trigger delay). Per flow: the deletion's
# acknowledgement, the new entry's path (b) and masquerade source, the first
# authenticated inner packet after the deletion (<= 10 s with continuous
# traffic, both families with NAT). Under 1 000 pps: no packet generated
# after the acknowledgement at provider a, in-flight packets reported.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s9lib.sh"
revision
trap 's9_down' EXIT
export NONAT6=1
s9_up || exit 1
nsr ip -6 addr add 2001:db8:1::1/64 dev lan nodad
nsc ip -6 addr add 2001:db8:1::20/64 dev lan nodad
nsp a ip -6 route add 2001:db8:1::/64 via 2001:db8:a::2; nsp b ip -6 route add 2001:db8:1::/64 via 2001:db8:b::2
nsi ip -6 route add 2001:db8:1::/64 via 2001:db8:ff01::2

TUNNELS="u4:4:10:1 u6:6:10:2 p4:4:12:3 p6:6:12:4 n6:6:20:5 k4:4:10:6"
pin_to 1 3
for t in $TUNNELS; do
  IFS=: read -r n f x k <<<"$t"
  if [ "$n" = n6 ]; then wg_up "$n" 6 "$x" "$k" 2001:db8:1::20; else wg_up "$n" "$f" "$x" "$k"; fi
  ping_start "$n" "$k"
done
udp_start h4 10.1.0.11 4111 198.18.100.1 1000
udp_start h6 fd00:1::11 4111 2001:db8:100::1 1000
sleep 4
ping_stop 6   # k4: keepalive only from now (PersistentKeepalive = 25)
pin_end
for t in $TUNNELS; do IFS=: read -r n f x k <<<"$t"; check "$n pinned to a" "^1$" "$(wg_path "$n" "$f" "$k")"; done
check "h4 pinned to a" "^1$" "$(ct_path 4 10.1.0.11 4111)"
check "h6 pinned to a" "^1$" "$(ct_path 6 fd00:1::11 4111)"
cap_start a "$P-a" cust; cap_start b "$P-b" cust

t_fail=$(now); fail_path 1
sleep 17
t_r0=$(now); HEALTHY[4]="2 3"; HEALTHY[6]="2 3"; apply_health; t_r1=$(now)
sleep 15
t_del=$(now)
recover 1 > "$LOGS/recover.txt"
t_end=$(now)
grep -v '^DEL ok' "$LOGS/recover.txt"
sleep 12
cap_stop a; cap_stop b
obs "imposed: detection bound 17 s + trigger delay 15 s; routing applied in $(awk -v a="$t_r0" -v b="$t_r1" 'BEGIN { printf "%.3f", b - a }') s; deleter $(awk -v a="$t_del" -v b="$t_end" 'BEGIN { printf "%.3f", b - a }') s ($(grep -c '^DEL ok' "$LOGS/recover.txt") deletions)"
ack() { grep "^DEL ok .* src=$1 .* sport=$2 " "$LOGS/recover.txt" | grep -o ' t=[0-9.]*' | cut -d= -f2; }
for t in $TUNNELS; do IFS=: read -r n f x k <<<"$t"
  src=$(wg_src "$n" "$f" "$k"); port=$(wg_port "$n"); a=$(ack "$src" "$port")
  r=$(ping_first_after "$n" "${a:-$t_del}"); d=$( [ -n "$r" ] && awk -v x="$r" -v y="${a:-$t_del}" 'BEGIN { printf "%.3f", x - y }')
  line=$(ct_line "$f" "$src" "$port")
  case $n in
    n6) obs "n6 (no NAT): deleted ${a:+yes}, path $(wg_path "$n" "$f" "$k"), first inner reply after the deletion: ${d:-none}" ;;
    k4) obs "k4 (keepalive only): deleted ${a:+yes}, path now $(wg_path "$n" "$f" "$k"), server endpoint $(nsi wg show "S$n" endpoints | awk '{ print $2 }')" ;;
    *) check "$n deleted (acknowledged)" "^[0-9]" "${a:-}"
       check "$n new entry on b" "^2$" "$(wg_path "$n" "$f" "$k")"
       check "$n masqueraded to b's address" "dst=(198\.51\.100\.2|2001:db8:b::2) " "$line"
       check "$n first authenticated inner packet <= 10 s after the deletion" "^[0-9]\.[0-9]+$" "${d:-}"
       note "after ${d:-never} s" ;;
  esac
done
for h in h4:10.1.0.11 h6:fd00:1::11; do
  n=${h%%:*}; src=${h#*:}; a=$(ack "$src" 4111)
  check "$n deleted (acknowledged)" "^[0-9]" "${a:-}"
  tr=$(python3 "$S9_DIR/s9trace.py" "$LOGS/$n.log" "$CAP/a.pcap" "$CAP/b.pcap" "$src:4111" "${a:-0}")
  check "$n: no packet generated after the acknowledgement at provider a" "after_on_old=0 " "$tr"
  check "$n: packets generated after the acknowledgement reach provider b" "new_seen=[1-9]" "$tr"
  check "$n: the old capture decoded and populated before the acknowledgement" "old_before=[1-9]" "$tr"
  check "$n: every packet generated in the shared window seen at a provider (b)" "window=[1-9][0-9]* missing=0$" "$tr"
  note "$tr"
done
obs "k4 after 30 s more: path $(sleep 30; wg_path k4 4 6), server endpoint $(nsi wg show Sk4 endpoints | awk '{ print $2 }')"
summary
