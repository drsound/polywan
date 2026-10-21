#!/bin/bash
# q8: races and scale (bl3-slots-draft.md §9.6).
# Stale id, two controls: (1) saved records whose id is deliberately wrong
# (s9ct delete --wrong-id): ENOENT for every one, the entries untouched;
# (2) natural recreation: an entry deleted between the dump and the
# deletion, recreated by the flow's next packet with the same tuple (its
# existence and new id asserted), then the saved record deleted: ENOENT with
# the recreated entry intact, or "ok" only when the recreated entry got the
# same id (the documented reuse of a 32-bit hash of address and tuple), counted
# over 20 rounds. Scale (SCALE=1, the build VM only): 262 144 entries on b
# plus 10 000 on a, then 10 000 on a alone: the single mark-filtered dump's
# time, the deleter's total time and CPU in batches of 256 (8 sources, one
# destination each: masquerade allows one entry per port and destination).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s9lib.sh"
revision
trap 's9_down; [ -n "${OLDMAX:-}" ] && sysctl -qw net.netfilter.nf_conntrack_max="$OLDMAX"' EXIT

s9_up >/dev/null || { echo "SETUP FAILED"; exit 1; }
pin_to 1
for x in 2 11 12; do udp_start "s$x" "10.1.0.$x" "57$x" 198.18.100.1 20; udp_start "t$x" "fd00:1::$x" "57$x" 2001:db8:100::1 20; done
sleep 2; pin_end

echo "== stale id: deliberately wrong ids"
nsr "$S9CT" dump --mark "$(enc 1)" --mask "$MASK" --save "$RUN/a.rec" 2>/dev/null
n=$(grep -c 'proto=17' "$RUN/a.rec")
out=$(nsr "$S9CT" delete --from "$RUN/a.rec" --wrong-id)
check "every wrong-id deletion refused with ENOENT ($n records)" "^DELETED ENOENT=$n$" "$(echo "$out" | grep '^DELETED')"
check "  the entries untouched" "^$n$" "$(nsr "$S9CT" dump --mark "$(enc 1)" --mask "$MASK" 2>/dev/null | grep -c 'proto=17')"

echo "== stale id: natural recreation of the same tuple"
protected=0; reuse=0; other=""
for i in $(seq 1 20); do
  nsr "$S9CT" dump 2>/dev/null | awk '$1 == "src=10.1.0.2" && $4 == "sport=572"' > "$RUN/one.rec"
  old=$(grep -o 'id=[0-9]*' "$RUN/one.rec" | cut -d= -f2)
  nsr conntrack -D -p udp --orig-src 10.1.0.2 --sport 572 >/dev/null 2>&1
  sleep 0.2   # 20 pps: the next packet recreates the entry
  new=$(ct_id 4 10.1.0.2 572)
  r=$(nsr "$S9CT" delete --from "$RUN/one.rec" | awk '/^DEL / { print $2 }')
  after=$(ct_id 4 10.1.0.2 572)
  if [ -z "$old" ] || [ -z "$new" ]; then other="$other $i:not-recreated"
  elif [ "$r" = ENOENT ] && [ "$new" != "$old" ] && [ "$after" = "$new" ]; then protected=$((protected + 1))
  elif [ "$r" = ok ] && [ "$new" = "$old" ]; then reuse=$((reuse + 1))
  else other="$other $i:$r:$old:$new:$after"; fi
done
check "natural recreation: every round recreated, and the saved record never deleted the recreated entry, except by id reuse" "^$" "$other"
obs "natural recreation over 20 rounds: recreated entry with a new id kept (ENOENT) $protected, same id reused (deleted) $reuse"

if [ "${SCALE:-0}" = 1 ]; then
  echo "== scale"
  TIMEFORMAT='cpu: user %U s, sys %S s'   # the deleter's own CPU; the kernel's dump and deletion work is its system time
  OLDMAX=$(sysctl -n net.netfilter.nf_conntrack_max)
  sysctl -qw net.netfilter.nf_conntrack_max=600000
  nsr sysctl -qw net.netfilter.nf_conntrack_udp_timeout=900
  obs "nf_conntrack_max 600000 (was $OLDMAX), buckets $(sysctl -n net.netfilter.nf_conntrack_buckets)"
  for x in 30 31 32 33 34 35 36 37 38; do nsc ip addr add "10.1.0.$x/24" dev lan 2>/dev/null; done
  burst() { # burst SRC DST COUNT: COUNT one-packet flows from SRC (ports 1024..) to DST:9999, where nobody answers
    # (masquerade to one address gives at most one entry per port and destination: one destination per source)
    nsc python3 -c "
import socket
src, dst, n = '$1', '$2', $3
for i in range(n):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.bind((src, 1024 + i)); u.sendto(b'x', (dst, 9999)); u.close()"
  }
  pin_to 2
  t0=$(now); for x in 30 31 32 33 34 35 36 37; do burst "10.1.0.$x" "198.18.100.$x" 32768; done
  obs "262 144 entries on b created in $(awk -v a="$t0" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }') s"
  pin_to 1; burst 10.1.0.38 198.18.100.38 10000; pin_end
  check "fixture: at least 262 144 entries on b and 10 000 on a" "^ok$" "$([ "$(nsr "$S9CT" dump --mark "$(enc 2)" --mask "$MASK" 2>&1 >/dev/null | grep -o 'entries=[0-9]*' | cut -d= -f2)" -ge 262144 ] && [ "$(nsr "$S9CT" dump --mark "$(enc 1)" --mask "$MASK" 2>&1 >/dev/null | grep -o 'entries=[0-9]*' | cut -d= -f2)" -ge 10000 ] && echo ok)"
  obs "entries: $(nsr conntrack -C 2>/dev/null) (on a: $(nsr "$S9CT" dump --mark "$(enc 1)" --mask "$MASK" 2>&1 >/dev/null))"
  HEALTHY[4]="2 3"; HEALTHY[6]="2 3"; apply_health
  t0=$(now); { time recover 1 --batch 256 > "$LOGS/scale1.txt"; } 2> "$LOGS/scale1.cpu"; t1=$(now)
  obs "with 262 144 unrelated: $(grep -E '^(DUMP|DELETED|SECS)' "$LOGS/scale1.txt" | xargs), wall $(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.3f", b - a }') s, $(cat "$LOGS/scale1.cpu")"
  nsr conntrack -F >/dev/null 2>&1; HEALTHY[4]="1 2 3"; HEALTHY[6]="1 2 3"; pin_to 1; burst 10.1.0.38 198.18.100.38 10000; pin_end
  HEALTHY[4]="2 3"; HEALTHY[6]="2 3"; apply_health
  t0=$(now); { time recover 1 --batch 256 > "$LOGS/scale2.txt"; } 2> "$LOGS/scale2.cpu"; t1=$(now)
  obs "10 000 on a alone: $(grep -E '^(DUMP|DELETED|SECS)' "$LOGS/scale2.txt" | xargs), wall $(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.3f", b - a }') s, $(cat "$LOGS/scale2.cpu")"
fi
summary
