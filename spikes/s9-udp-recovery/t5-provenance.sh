#!/bin/bash
# q5: the provenance decision table (bl3-slots-draft.md §9.4), both families.
# Fixture: one UDP flow per client (5 pps) from the unmatched host 2 and from
# every policy's host 11-18, all pinned to a (only a healthy when they
# start), plus TCP connections from hosts 11 and 12. Then a fails silently
# and each group sets a health state, applies the routing, reads it back and
# runs the deleter for path a with H and D from that state. Expected per
# flow: "d:P" deleted and the new entry on path P, "k" kept (same conntrack
# id). Selections (s9lib.sh): p1 [[a, b]] default, p2 [[a], [b]] block,
# p3 [[a], [c]] default, p4 [[a], [c]] block, p5 [[a], [c]] ready,
# p6 uplink a balance, p7 uplink a block, p8 [[a], [b]] default.
# Groups:
#   A  b, c healthy                     B  b healthy, c down
#   C  b drained, c down (nothing)      D  b healthy for IPv4 only, c down
#   E  b, c healthy, kill switch on with the overlay down (D counts for nothing)
#   F  lifetime: p1 edited to [[a]] ready, p4 edited to [[a], [b]] block,
#      p8 deleted, while their entries survive (judged by the recorded bits)
#   G  total outage (a and b failed, c healthy), then b recovers while a
#      stays failed (re-evaluation)
# Every fixture checks each UDP flow's labels against the bits §9.2 compiles.
# Then: labels of the TCP connections (M only); the deleter's pause barrier
# (stop after the first batch: the rest untouched); a routing read-back
# mismatch keeps the deleter from running; clear-member (complete, and
# interrupted then resumed, foreign bit 5 kept, ICMP entries cleared); a flow whose first packet
# is dropped in forward (labels set again on the retry).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s9lib.sh"
revision
trap 'pkill -f "s9hold" 2>/dev/null; s9_down' EXIT
HOSTS="2 11 12 13 14 15 16 17 18"
declare -A ID

tcp_hold() { # tcp_hold FAM X: a TCP connection from host X kept open
  nsc python3 -c "
import socket, time, sys  # s9hold
f = socket.AF_INET6 if '$1' == '6' else socket.AF_INET
s = socket.socket(f, socket.SOCK_STREAM); s.bind(('$(cl "$1" "$2")', 0)); s.connect(('$([ "$1" = 4 ] && echo 198.18.100.1 || echo 2001:db8:100::1)', 7))
time.sleep(600)" >/dev/null 2>&1 &
}

fixture_up() {
  s9_up >/dev/null || { echo "SETUP FAILED"; exit 1; }
  pin_to 1
  local x f
  for x in $HOSTS; do for f in 4 6; do
    udp_start "u$f-$x" "$(cl "$f" "$x")" "5$x" "$([ "$f" = 4 ] && echo 198.18.100.1 || echo 2001:db8:100::1)" 5
  done; done
  for x in 11 12; do tcp_hold 4 "$x"; tcp_hold 6 "$x"; done
  sleep 2
  pin_end
  for x in $HOSTS; do for f in 4 6; do ID[$f-$x]=$(ct_id "$f" "$(cl "$f" "$x")" "5$x"); done; done
  local bad=""
  for x in $HOSTS; do for f in 4 6; do [ "$(ct_path "$f" "$(cl "$f" "$x")" "5$x")" = 1 ] || bad="$bad $f-$x"; done; done
  check "fixture: every flow pinned to a" "^$" "$bad"
  bad=""
  for x in $HOSTS; do for f in 4 6; do
    [ "$(labels_of "$(cl "$f" "$x")" "5$x" 17)" = "$(lab_hex $(exp_bits "$x" udp))" ] || bad="$bad $f-$x"
  done; done
  check "fixture: every UDP flow's labels exactly as §9.2 compiles them" "^$" "$bad"
}

lab_hex() { # lab_hex BIT...: the 16-byte label value s9ct prints (bit n in byte n / 8)
  python3 -c "
import sys
b = bytearray(16)
for n in map(int, sys.argv[1:]): b[n // 8] |= 1 << (n % 8)
print(b.hex())" "$@"
}
exp_bits() { # exp_bits X udp|other: the bits §9.2 sets for host X under the current policies
  local x=$1 pr=$2 pol s id bits=""
  for pol in $POLICIES; do
    [ "$(pol_field "$pol" 2)" = "$x" ] || continue
    s=$(pol_field "$pol" 3)
    for id in $(members "$s"); do bits="$bits $((64 + id))"; done
    if [ "$pr" = udp ]; then [ "$REC" = 1 ] && bits="$bits 64"; [ "$(pol_field "$pol" 4)" = f ] && bits="$bits 63"; fi
    echo $bits; return
  done
  [ "$pr" = udp ] && echo "63 $([ "$REC" = 1 ] && echo 64)"
}
labels_of() { nsr "$S9CT" dump 2>/dev/null | awk -v s="src=$1" -v p="sport=$2" -v q="proto=$3" '$1 == s && $3 == q && $4 == p { sub("labels=", "", $15); print $15; exit }'; }

outcome() { # outcome FAM X: "d:P" or "k" (or "gone" / "?")
  local f=$1 x=$2 id p
  id=$(ct_id "$f" "$(cl "$f" "$x")" "5$x"); p=$(ct_path "$f" "$(cl "$f" "$x")" "5$x")
  if [ -z "$id" ]; then echo gone
  elif [ "$id" = "${ID[$f-$x]}" ]; then echo k
  else echo "d:$p"; fi
}

table_check() { # table_check GROUP "X:EXP4:EXP6 ..."
  local g=$1 row x e4 e6
  for row in $2; do
    IFS=: read -r x e4 e6 <<<"${row//d:/d=}"
    e4=${e4//=/:}; e6=${e6//=/:}
    check "$g host $x IPv4: $e4" "^$e4$" "$(outcome 4 "$x")"
    check "$g host $x IPv6: $e6" "^$e6$" "$(outcome 6 "$x")"
  done
}

group() { # group NAME HEALTHY4 HEALTHY6 DRAINED KS EXPECTATIONS
  local name=$1 exp=$6
  echo "== group $name: healthy4 [$2] healthy6 [$3] drained [$4] kill switch $5"
  fixture_up
  fail_path 1
  HEALTHY[4]=$2; HEALTHY[6]=$3; DRAINED=$4; KS=$5
  apply_health || echo "ROUTES DO NOT MATCH"
  obs "H4 $(hmask 4) D4 $(dflag 4 1) H6 $(hmask 6) D6 $(dflag 6 1)"
  recover 1 > "$LOGS/rec-$name.txt"
  obs "$(grep -E '^(KEPT|DELETED)' "$LOGS/rec-$name.txt" | xargs)"
  sleep 1.5   # the flows' next packets create the new entries
  table_check "$name" "$exp"
  s9_next; DRAINED=""; KS=0; HEALTHY[4]="1 2 3"; HEALTHY[6]="1 2 3"
}

#            host: IPv4 : IPv6
group A "2 3" "2 3" "" 0 "2:d:2:d:2 11:d:2:d:2 12:d:2:d:2 13:d:3:d:3 14:d:3:d:3 15:d:3:d:3 16:d:2:d:2 17:k:k 18:d:2:d:2"
group B "2" "2" "" 0 "2:d:2:d:2 11:d:2:d:2 12:d:2:d:2 13:d:2:d:2 14:k:k 15:k:k 16:d:2:d:2 17:k:k 18:d:2:d:2"
group C "2" "2" "2" 0 "2:k:k 11:k:k 12:k:k 13:k:k 14:k:k 15:k:k 16:k:k 17:k:k 18:k:k"
group D "2" "" "" 0 "2:d:2:k 11:d:2:k 12:d:2:k 13:d:2:k 14:k:k 15:k:k 16:d:2:k 17:k:k 18:d:2:k"
group E "2 3" "2 3" "" 1 "2:k:k 11:d:2:d:2 12:d:2:d:2 13:d:3:d:3 14:d:3:d:3 15:d:3:d:3 16:k:k 17:k:k 18:d:2:d:2"

echo "== group F: lifetime (edits while the entries survive)"
fixture_up
# p1 -> [[a]] ready (terminal), p4 -> [[a], [b]] block, p8 deleted; new policy
# marks and label rules for new connections; existing entries keep their bits
SEL_TIERS[1]="1"; SEL_LR[1]=ready; SEL_TIERS[4]="1|2"
POLICIES="p1:11:1:t p2:12:2:t p3:13:3:f p4:14:4:t p5:15:5:t p6:16:6:f p7:17:6:t"
S2_POLICIES=$(policy_marks); export S2_POLICIES; s8_nft; labels_up
fail_path 1; HEALTHY[4]="2"; HEALTHY[6]="2"; apply_health
recover 1 > "$LOGS/rec-F.txt"; obs "$(grep -E '^(KEPT|DELETED)' "$LOGS/rec-F.txt" | xargs)"
sleep 1.5
# 11: old bits {a, b}, b healthy: deleted; reclassified [[a]] ready: back on a
# 14: old bits {a, c}, F clear, c down: kept (the new policy would move it)
# 18: old bits {a, b}, F: deleted; now unmatched: balancing, b
table_check F "11:d:1:d:1 14:k:k 18:d:2:d:2"
s9_next
SEL_TIERS[1]="1,2"; SEL_LR[1]=default; SEL_TIERS[4]="1|3"
POLICIES="p1:11:1:f p2:12:2:t p3:13:3:f p4:14:4:t p5:15:5:t p6:16:6:f p7:17:6:t p8:18:7:f"
HEALTHY[4]="1 2 3"; HEALTHY[6]="1 2 3"

echo "== group G: total outage, then b recovers while a stays failed"
fixture_up
fail_path 1; fail_path 2
HEALTHY[4]="3"; HEALTHY[6]="3"; apply_health
recover 1 > "$LOGS/rec-G1.txt"; obs "outage: $(grep -E '^(KEPT|DELETED)' "$LOGS/rec-G1.txt" | xargs)"
sleep 1.5
table_check G-outage "2:k:k 11:k:k 12:k:k 13:d:3:d:3 14:d:3:d:3 15:d:3:d:3 16:k:k 17:k:k 18:k:k"
heal_path 2; HEALTHY[4]="2 3"; HEALTHY[6]="2 3"; apply_health
recover 1 > "$LOGS/rec-G2.txt"; obs "b recovered: $(grep -E '^(KEPT|DELETED)' "$LOGS/rec-G2.txt" | xargs)"
sleep 1.5
for x in 2 11 12 16 18; do for f in 4 6; do ID[$f-$x]=x; done; done   # ids changed: only paths matter here
check "G re-evaluation: host 2, 11, 12, 16, 18 IPv4 on b" "^2 2 2 2 2$" "$(for x in 2 11 12 16 18; do ct_path 4 "$(cl 4 "$x")" "5$x"; done | xargs)"
check "G re-evaluation: host 2, 11, 12, 16, 18 IPv6 on b" "^2 2 2 2 2$" "$(for x in 2 11 12 16 18; do ct_path 6 "$(cl 6 "$x")" "5$x"; done | xargs)"
check "G re-evaluation: host 17 (uplink a, block) still on a" "^1 1$" "$(ct_path 4 10.1.0.17 517) $(ct_path 6 fd00:1::17 517)"

echo "== labels of TCP connections"
tcp_bits() { nsr "$S9CT" dump 2>/dev/null | awk -v s="src=$1" '$1 == s && $3 == "proto=6" { sub("labels=", "", $15); print $15; exit }'; }
for x in 11 12; do for f in 4 6; do
  check "host $x TCP IPv$f: M only, exactly (no R, no F)" "^$(lab_hex $(exp_bits "$x" other))$" "$(tcp_bits "$(cl "$f" "$x")")"
done; done
s9_next

echo "== the deleter's pause barrier and the routing read-back"
fixture_up
fail_path 1; HEALTHY[4]="2 3"; HEALTHY[6]="2 3"; apply_health
rm -f "$RUN/barrier"; mkfifo "$RUN/barrier"
recover 1 --batch 4 --pause "$RUN/barrier" > "$LOGS/rec-pause.txt" &
rp=$!
sleep 1; echo stop > "$RUN/barrier"; wait "$rp"   # never a bare wait: the flows are background jobs too
check "barrier: one batch of 4 deleted, then stopped" "^DELETED ok=4 stopped=" "$(grep '^DELETED' "$LOGS/rec-pause.txt")"
check "  the stopped entries are untouched (still on a)" "^1[0-9]$" "$(nsr "$S9CT" dump --mark "$(enc 1)" --mask "$MASK" 2>/dev/null | grep -c 'proto=17')"
nsr ip route del default table $((T + 65)) 2>/dev/null   # p1's selection route lost after the update
n_before=$(nsr "$S9CT" dump --mark "$(enc 1)" --mask "$MASK" 2>/dev/null | grep -c 'proto=17')
check "a routing read-back mismatch keeps the deleter from running" "^REFUSED" "$(recover 1)"
check "  no entry deleted" "^$n_before$" "$(nsr "$S9CT" dump --mark "$(enc 1)" --mask "$MASK" 2>/dev/null | grep -c 'proto=17')"
s9_next

echo "== clear-member and foreign bits"
fixture_up
nsr nft -f - <<'EOF'
table inet foreign {
  chain pre {
    type filter hook prerouting priority -148; policy accept;
    iifname "lan" ct state new ct label set 5
  }
}
EOF
udp_start fx 10.1.0.19 519 198.18.100.1 5
# ICMP connections of a policy host carry M too (the general rule): the clearing must reach them
nsc ping -n -i 0.5 -I 10.1.0.11 198.18.100.1 >/dev/null 2>&1 &
nsc ping -n -i 0.5 -I fd00:1::11 2001:db8:100::1 >/dev/null 2>&1 &
sleep 1
check "ICMP entries of host 11 carry member b (bit 66) before the clearing" "^2$" "$(nsr "$S9CT" dump 2>/dev/null | awk '($1 == "src=10.1.0.11" && $3 == "proto=1") || ($1 == "src=fd00:1::11" && $3 == "proto=58") { sub("labels=", "", $15); print $15 }' | python3 -c "
import sys
print(sum(1 for l in sys.stdin if l.strip() != '-' and int(l.strip()[16:18], 16) & 4))")"
before=$(nsr "$S9CT" dump 2>/dev/null | grep -c 'labels=[0-9a-f]*')
nsr "$S9CT" clear-member 2 --stop-after 3 > "$LOGS/cm1.txt"; rc=$?
check "clear-member stopped after 3 updates (a simulated crash after a complete dump)" "^3$" "$rc"
nsr "$S9CT" clear-member 2 > "$LOGS/cm2.txt"
check "clear-member run again: complete" "COMPLETE" "$(tail -1 "$LOGS/cm2.txt")"
left=$(nsr "$S9CT" dump 2>/dev/null | awk '{ sub("labels=", "", $15); print $15 }' | python3 -c "
import sys
n = 0
for l in sys.stdin:
    l = l.strip()
    if l != '-' and int(l[16:18], 16) & 4: n += 1
print(n)")
check "  no entry keeps bit 66 (member b), ICMP and ICMPv6 included" "^0$" "$left"
check "  the ICMP entries still carry member a (bit 65)" "^2$" "$(nsr "$S9CT" dump 2>/dev/null | awk '($1 == "src=10.1.0.11" && $3 == "proto=1") || ($1 == "src=fd00:1::11" && $3 == "proto=58") { sub("labels=", "", $15); print $15 }' | python3 -c "
import sys
print(sum(1 for l in sys.stdin if l.strip() != '-' and int(l.strip()[16:18], 16) & 2))")"
pkill -f "ping -n -i 0.5 -I" 2>/dev/null
check "  the foreign bit 5 of host 19's entry kept (R and F too)" "labels=20000000000000800100000000000000" "$(nsr "$S9CT" dump 2>/dev/null | grep 'src=10.1.0.19 .*sport=519 ')"
note "entries with labels before: $before"
s9_next

echo "== a first packet dropped in forward"
fixture_up
nsr nft -f - <<'EOF'
table inet drop1 {
  chain fw {
    type filter hook forward priority 0; policy accept;
    ip saddr 10.1.0.19 udp sport 619 drop
  }
}
EOF
nsc python3 -c "
import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('10.1.0.19',619)); s.sendto(b'x',('198.18.100.1',5009))"
check "the dropped first packet leaves no entry" "^$" "$(ct_line 4 10.1.0.19 619)"
nsr nft delete table inet drop1
udp_start dr 10.1.0.19 619 198.18.100.1 5; sleep 1
check "the retry's entry carries R and F (unmatched)" "labels=00000000000000800100000000000000" "$(nsr "$S9CT" dump 2>/dev/null | grep 'src=10.1.0.19 .*sport=619 ')"
summary
