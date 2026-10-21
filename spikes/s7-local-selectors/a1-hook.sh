#!/bin/bash
# S7a q1: a cgroup/sock_create program writing the PolyWAN field selects the
# route and the source at the first lookup. Layout H of the BL-3 draft: the
# program writes group 1's value (0xa1), local policy 1 (group 1) leads to
# selection 1 (b); balancing holds only a, so every outcome is distinguishable.
# Usage: a1-hook.sh LOADER VARIANT
set -u
P=s7a
. "$(dirname "${BASH_SOURCE[0]}")/s7lib.sh"
LOADER=${1:?loader}; V=${2:-asm}
CG=/sys/fs/cgroup/s7a.slice/s7a-hook
PIN=/sys/fs/bpf/s7a-hook
VAL=$(gval 1)
revision
trap 's7_down; [ -e $PIN ] && $LOADER unpin $PIN >/dev/null; rmdir $CG /sys/fs/cgroup/s7a.slice 2>/dev/null' EXIT

s7_up
for f in 4 6; do
  layout_h "$f"; sel_fill "$f" 1 2; h_sel "$f" 1
  h_local "$f" 1 1 term fwmark "$VAL/$MASK"
done
mkdir -p "$CG"
# in_cg CMD...: run CMD in the router namespace, inside the cgroup.
in_cg() { sh -c 'echo $$ > '"$CG"'/cgroup.procs; exec "$@"' sh ip netns exec "$P-r" "$@"; }
field() { python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1]))' "$1"; }

# Before the attachment: a socket created now keeps mark 0 for its life.
next_dst; D_EARLY=$D4
in_cg python3 -c '
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
open("/run/s7/early.ready", "w").close()
while not __import__("os").path.exists("/run/s7/early.go"): time.sleep(0.05)
s.sendto(b"x", (sys.argv[1], 7)); s.settimeout(1)
try: s.recvfrom(100)
except OSError: pass
print(hex(s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) & 0xffffffff))' "$D_EARLY" >/run/s7/early.out &
EARLY=$!
while [ ! -e /run/s7/early.ready ]; do sleep 0.05; done

$LOADER attach "$V" "$CG" "$MASK" "$VAL" --pin-link "$PIN" --hold 0
check "attached" '^1$' "$(bpftool cgroup show "$CG" | grep -c sock_create)"

for f in 4 6; do
  next_dst; d=$(dst "$f")
  r=$(in_cg $SOCK tcp "$d")
  check "v$f TCP from the cgroup: connected" '"error": null' "$r"
  check "v$f TCP from the cgroup: first SYN and the flow on b with b's source" '^b/b:[0-9]+$' "$(egress "$f" "$d")"
  next_dst; d=$(dst "$f")
  r=$(in_cg $SOCK sendto "$d")
  check "v$f unconnected UDP from the cgroup: reply" '"error": null' "$r"
  check "v$f unconnected UDP: first datagram on b with b's source" '^b/b:1$' "$(egress "$f" "$d")"
  next_dst; d=$(dst "$f")
  r=$(nsr $SOCK tcp "$d")
  check "v$f TCP outside the cgroup: balancing (a)" '^a/a:[0-9]+$' "$(egress "$f" "$d")"
  # A child and a grandchild after a double fork stay in the cgroup.
  next_dst; d=$(dst "$f")
  in_cg python3 -c '
import os, subprocess, sys
if os.fork() == 0:
    if os.fork() == 0:
        subprocess.run(sys.argv[1:]); os._exit(0)
    os._exit(0)
os.wait()' python3 "$RUN/s7sock.py" tcp "$d" >/dev/null
  sleep 1.5
  check "v$f double-forked grandchild: on b" '^b/b:[0-9]+$' "$(egress "$f" "$d")"
done
# ss shows the mark of an open socket of the cgroup (privileged, in the namespace).
next_dst
in_cg $SOCK tcplong "$D4" --duration 3 --log /run/s7/long.log &
LONG=$!
sleep 1
check "ss -tuneap in the namespace shows the field" "fwmark:$VAL" "$(nsr ss -tunea dst "$D4")"
wait $LONG
touch /run/s7/early.go; wait $EARLY
check "socket created before the attachment: unmarked" '^0x0$' "$(cat /run/s7/early.out)"
check "socket created before the attachment: balancing (a)" '^a/a:1$' "$(egress 4 "$D_EARLY")"
rm -f /run/s7/early.*

# The field written under a foreign bit set by SO_MARK later stays the
# program's business only at creation: a program that sets SO_MARK itself
# overrides it (S7c's negative control, observed here).
next_dst
r=$(in_cg $SOCK tcp "$D4" --mark 0x00000001)
obs "SO_MARK 0x1 set by the program after creation: $(egress 4 "$D4") $r"

summary
