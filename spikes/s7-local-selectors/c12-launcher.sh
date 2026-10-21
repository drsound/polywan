#!/bin/bash
# S7c q12: the launcher (`polywan exec` emulated by s7c-exec and s7cd.py) on
# the Omarchy notebook, as the desktop user unless stated. Run as root.
#
#   A   a transient scope per launch, attached; B a per-group user slice
#   A1/B1  the first SYN carries the group value; the probe's cgroup
#   A2  a child and a double-forked daemon
#   A3  a socket created before the launch and inherited (unmarked)
#   B2  the slice's lifetime after its last scope; B3 concurrent first launches
#   R1  as root (system manager)
#   S1  a socket-activated user service in the group's slice
#   N1-N4 refusals: a caller outside its user manager, a cgroup holding
#       another group, a nested group, an injected attach failure
#   W1/W2 an Omarchy wrapper (uwsm-app, systemd-run --user) under the launcher
#   C1  Chromium running outside the group, launched again through it (handoff)
#   C2  a new Chromium instance through the launcher: network service, the
#       browser's self-made scope, a restarted network service, with --follow
#       and without
set -u
. "$(dirname "$0")/s7clib.sh"
cd /tmp   # the user cannot read /root; uwsm-app keeps the working directory
echo "# kernel $(uname -r), $(pacman -Q systemd uwsm hyprland chromium 2>/dev/null | tr '\n' ' ')"
echo "# revision: $(head -1 "$S7C_DIR/../s6b-laptop/REVISION" 2>/dev/null)"
s7c_up
pj() { python3 -c 'import json,sys
for l in sys.stdin:
    l=l.strip()
    if l.startswith("{"):
        d=json.loads(l)
        if "mark" in d: print(d.get("tag") or d["op"], d["mark"], d["cgroup"])'; }

echo "== A1 variant A"
r=$(asuser $EXEC --group g1 -- $PROBE connect 127.77.1.1 2>"$OUT/a1.err"); echo "$r" >"$OUT/a1.out"
check "A1: the probe's socket carries g1 at creation" "^connect $G1 " "$(echo "$r" | pj)"
check "A1: the first SYN carries g1" "^$G1\$" "$(synmarks 127.77.1.1)"
check "A1: the probe ran in a polywan-g1-<random>.scope of the user manager" 'user@[0-9]+\.service/app\.slice/polywan-g1-[0-9a-f]+\.scope$' "$(echo "$r" | pj | awk '{print $3}')"

echo "== A2 a child and a double-forked daemon"
r=$(asuser $EXEC --group g1 -- $PROBE tree 127.77.2.1 127.77.2.2 127.77.2.3 2>/dev/null)
for t in parent child daemon; do check "A2: $t marked" "^$t $G1 " "$(echo "$r" | pj | grep "^$t ")"; done
check "A2: the daemon's SYN carries g1" "^$G1\$" "$(synmarks 127.77.2.3)"

echo "== A3 an inherited socket"
r=$(asuser python3 -c '
import os, socket, sys
s = socket.socket(); os.set_inheritable(s.fileno(), True); os.dup2(s.fileno(), 3); os.set_inheritable(3, True)
os.execvp(sys.argv[1], sys.argv[1:])' $EXEC --group g1 -- $PROBE inherit 127.77.3.1 2>/dev/null)
check "A3: a socket created before the launch stays unmarked (documented)" '^inherited 0x0 ' "$(echo "$r" | pj)"
check "A3: its SYN carries no group value" '^0x0$' "$(synmarks 127.77.3.1)"

echo "== B1 variant B, a per-group slice"
r=$(asuser $EXEC --group g1 --variant B -- $PROBE connect 127.77.4.1 2>"$OUT/b1.err")
check "B1: marked in the slice" "^connect $G1 .*/polywan-g-g1\.slice/polywan-g1-[0-9a-f]+\.scope$" "$(echo "$r" | pj)"
check "B1: the slice was attached (first launch)" '"ok": true' "$(cat "$OUT/b1.err")"
r=$(asuser $EXEC --group g1 --variant B -- $PROBE connect 127.77.4.2 2>"$OUT/b1b.err")
check "B1: a second launch finds the slice attached" '"already": true' "$(cat "$OUT/b1b.err")"
check "B1: second launch marked" "^$G1\$" "$(synmarks 127.77.4.2)"

echo "== B2 the slice's lifetime"
sleep 2
obs "B2: after the last scope ended: $(asuser systemctl --user show polywan-g-g1.slice -p ActiveState -p StopWhenUnneeded | tr '\n' ' '), cgroup dir $(test -d "/sys/fs/cgroup/user.slice/user-$UID_.slice/user@$UID_.service/polywan.slice" && echo yes || echo no)"
ino1=$(stat -c %i "/sys/fs/cgroup/user.slice/user-$UID_.slice/user@$UID_.service/polywan.slice/polywan-g.slice/polywan-g-g1.slice" 2>/dev/null || find /sys/fs/cgroup/user.slice/user-$UID_.slice -type d -name 'polywan-g-g1.slice' -printf '%i\n' | head -1)
obs "B2: slice cgroup path: $(find /sys/fs/cgroup/user.slice/user-$UID_.slice -type d -name 'polywan-g-g1.slice' | head -1), inode $ino1"
asuser systemctl --user stop polywan-g-g1.slice 2>/dev/null; sleep 1
check "B2: an explicit stop removes the slice's cgroup" '^gone$' "$(find /sys/fs/cgroup/user.slice/user-$UID_.slice -type d -name 'polywan-g-g1.slice' | grep -q . && echo present || echo gone)"
r=$(asuser $EXEC --group g1 --variant B -- $PROBE connect 127.77.4.3 2>"$OUT/b2.err")
check "B2: after recreation the next launch attaches again (not a stale pin)" '"ok": true' "$(cat "$OUT/b2.err")"
check "B2: and is marked" "^$G1\$" "$(synmarks 127.77.4.3)"
check "B2: the stale pin was not taken for a live link" '^[^a]*$' "$(grep -o '"already": true' "$OUT/b2.err")"

echo "== B3 concurrent first launches"
asuser systemctl --user stop polywan-g-g1.slice 2>/dev/null; sleep 1
for i in 1 2 3 4 5; do asuser $EXEC --group g1 --variant B -- $PROBE connect 127.77.5.$i >"$OUT/b3.$i.out" 2>"$OUT/b3.$i.err" & done; wait
check "B3: every concurrent launch marked" "^5$" "$(for i in 1 2 3 4 5; do synmarks 127.77.5.$i; done | grep -c "^$G1\$")"
check "B3: exactly one attachment, the others found it" "^1 4$" "$(cat "$OUT"/b3.*.err | grep '"ok": true' | grep -vc '"already": true' | tr -d '\n'; echo -n ' '; cat "$OUT"/b3.*.err | grep -c '"already": true')"

echo "== R1 as root"
r=$($EXEC --group g2 -- $PROBE connect 127.77.6.1 2>/dev/null)
check "R1: root's launch marked g2 in a system scope" "^connect $G2 /system\.slice/polywan-g2-" "$(echo "$r" | pj)"

echo "== S1 a socket-activated user service in the group's slice"
asuser systemctl --user stop polywan-g-g1.slice 2>/dev/null; sleep 1
r=$(asuser $EXEC --group g1 --variant B -- $PROBE connect 127.77.7.9 2>/dev/null)   # the slice attached
asuser systemd-run --user --quiet --unit=s7c-sa --slice=polywan-g-g1.slice --socket-property=ListenStream=127.0.0.1:47071 -p StandardOutput=file:/run/s7c/out/sa.out python3 $T/s7cprobe.py listen 47071 127.77.7.1
sleep 1; python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",47071)); s.close()'; sleep 2
check "S1: the listener, created by the user manager, is unmarked" '"op": "listener", "mark": "0x0"' "$(cat /run/s7c/out/sa.out 2>/dev/null)"
check "S1: the accepted socket inherits the listener's (no) mark" '"op": "accepted", "mark": "0x0"' "$(cat /run/s7c/out/sa.out 2>/dev/null)"
check "S1: the service's own outbound connection carries g1" "^$G1\$" "$(synmarks 127.77.7.1)"
asuser systemctl --user stop s7c-sa.socket s7c-sa.service 2>/dev/null

echo "== N1-N4 refusals"
r=$(runuser -u "$U" -- $EXEC --attach-self --group g1 --level scope 2>&1); rc=$?
check "N1: a caller outside its user manager's subtree is refused" "^75 .*own user manager" "$rc $r"
r=$(asuser $EXEC --group g1 -- $EXEC --attach-self --group g2 --level scope 2>&1 | tail -1)
check "N2: a cgroup holding g1 is refused for g2" 'holds group g1' "$r"
r=$(asuser $EXEC --group g1 --variant B -- $EXEC --attach-self --group g2 --level scope 2>&1 | tail -1)
check "N3: a cgroup nested in g1's slice is refused for g2" 'nested with group g1' "$r"
ask '{"op":"fail-next"}' >/dev/null
r=$(asuser $EXEC --group g1 -- $PROBE connect 127.77.8.1 2>&1); rc=$?
check "N4: an attach failure: the launcher exits 75" '^75$' "$rc"
check "N4: and the program never ran" '^none$' "$(synmarks 127.77.8.1)"
obs "N: the request names no path (the daemon resolves the caller's own cgroup from SO_PEERCRED), so another user's cgroup and traversal cannot be expressed"

echo "== W1/W2 Omarchy wrappers under the launcher"
r=$(asuser $EXEC --group g1 -- uwsm-app -- $PROBE connect 127.77.9.1 2>/dev/null; sleep 2)
sleep 2
check "W1: uwsm-app under the launcher: the program escapes to its own scope, unmarked" '^0x0$' "$(synmarks 127.77.9.1)"
asuser $EXEC --group g1 -- systemd-run --user --scope --quiet $PROBE connect 127.77.9.2 >"$OUT/w2.out" 2>/dev/null
check "W2: systemd-run --user --scope under the launcher: escapes, unmarked" '^0x0$' "$(synmarks 127.77.9.2)"
obs "W2: its cgroup: $(pj <"$OUT/w2.out" | awk '{print $3}')"

echo "== C1 Chromium handoff"
pkill -u "$U" -x chromium; sleep 2
hypr "uwsm-app -- chromium --user-data-dir=/tmp/s7c-chr-c about:blank"; sleep 8
nmain() { local p n=0; for p in $(pgrep -u "$U" -x chromium); do tr '\0' ' ' </proc/$p/cmdline | grep -q -- '--type=' || n=$((n + 1)); done; echo $n; }
before=$(nmain)
hypr "$EXEC --group g1 -- chromium --user-data-dir=/tmp/s7c-chr-c https://example.net"; sleep 6
check "C1: the launch is handed to the running instance (no new browser process)" "^$before\$" "$(nmain)"
check "C1: no Chromium process in a g1 scope" '^0$' "$(for p in $(pgrep -u "$U" -x chromium); do cat /proc/$p/cgroup; done | grep -c polywan-g1)"
pkill -u "$U" -x chromium; sleep 3

echo "== C2 a new instance through the launcher"
for fl in --follow ""; do
  tag=${fl:-nofollow}; tag=${tag#--}
  hypr "$EXEC --group g1 $fl -- chromium --user-data-dir=/tmp/s7c-chr-d https://example.com"; sleep 9
  ns=$(pgrep -u "$U" -f 'utility-sub-type=network.mojom.NetworkService' | head -1)
  m=$(for p in $(pgrep -u "$U" -x chromium); do tr '\0' ' ' </proc/$p/cmdline | grep -q -- '--type=' || echo $p; done | head -1)
  obs "C2 $tag: browser $m in $(sed 's|.*/app.slice/||' /proc/$m/cgroup), network service $ns in $(sed 's|.*/app.slice/||' /proc/$ns/cgroup)"
  check "C2 $tag: the network service starts in the launch scope" 'polywan-g1-' "$(cat /proc/$ns/cgroup)"
  check "C2 $tag: its sockets carry g1" "fwmark:$G1" "$(ss -tnpe state established | grep "pid=$ns," | head -1)"
  kill "$ns"; sleep 6
  ns2=$(pgrep -u "$U" -f 'utility-sub-type=network.mojom.NetworkService' | head -1)
  hypr "chromium --user-data-dir=/tmp/s7c-chr-d https://example.org"; sleep 5
  obs "C2 $tag: restarted network service $ns2 in $(sed 's|.*/app.slice/||' /proc/$ns2/cgroup); its sockets: $(ss -tnpe state established | grep "pid=$ns2," | grep -o 'fwmark:0x[0-9a-f]*' | sort | uniq -c | tr '\n' ' ')"
  if [ -n "$fl" ]; then
    check "C2 follow: the browser's self-made scope was attached" "followed.*app-org.chromium.Chromium-$m.scope.*\"ok\": true" "$(grep followed "$OUT/s7cd.log" | tail -1 | sed 's/"ok":true/"ok": true/')"
    check "C2 follow: a restarted network service's sockets carry g1" "fwmark:$G1" "$(ss -tnpe state established | grep "pid=$ns2," | head -1)"
  else
    check "C2 nofollow: the restarted network service has established sockets" '^[1-9][0-9]*$' "$(ss -tnpe state established | grep -c "pid=$ns2,")"
    check "C2 nofollow: a restarted network service's sockets are unmarked (the escape)" '^0$' "$(ss -tnpe state established | grep "pid=$ns2," | grep -c fwmark)"
  fi
  pkill -u "$U" -x chromium; sleep 3
done
s7c_down
summary
