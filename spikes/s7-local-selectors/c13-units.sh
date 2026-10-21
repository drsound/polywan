#!/bin/bash
# S7c q13: running processes and units, attached where they already live (no
# process moves). Run as root on the notebook.
#
#   P1  a running Chromium's launch scope attached in place: a pooled
#       connection keeps its (unmarked) socket, a demonstrably new socket is marked
#   U1  a running system service attached in place
#   U2  the service restarted (cgroup recreated): re-attached by systemd's
#       D-Bus signals (Subscribe, ActiveState): its first connections after
#       the restart, marked or not
#   U3  the same with an inotify watch on system.slice
#   U4  the race-free path: ExecStartPre= asks the daemon and waits
#   U5  User=alice with that drop-in: refused unless the handshake runs as
#       root (ExecStartPre=+), administrator-authorised
#   U6  an application selector: new app-Hyprland-<id>-*.scope watched and
#       attached as they appear: a program connecting at once, and Chromium
#   N1  a root process in a group setting SO_MARK itself
set -u
. "$(dirname "$0")/s7clib.sh"
cd /tmp
echo "# kernel $(uname -r), $(pacman -Q systemd uwsm chromium 2>/dev/null | tr '\n' ' ')"
echo "# revision: $(head -1 "$S7C_DIR/../s6b-laptop/REVISION" 2>/dev/null)"
s7c_up
# marks MARKFILE: the marks of the probe's connections in order, one per line
marks() { python3 -c 'import json,sys
for l in open(sys.argv[1]):
    if l.startswith("{"):
        d=json.loads(l)
        if d.get("op")=="connect": print(d["mono"], d["mark"])' "$1"; }
since() { awk -v t="$2" '$1 >= t {print $2}' <(marks "$1"); }
mono() { python3 -c 'import time; print("%.6f" % time.clock_gettime(time.CLOCK_MONOTONIC))'; }

echo "== P1 a running Chromium, attached in place"
pkill -u "$U" -x chromium; sleep 2
hypr "uwsm-app -- chromium --user-data-dir=/tmp/s7c-chr-p https://example.com"; sleep 9
ns=$(pgrep -u "$U" -f 'utility-sub-type=network.mojom.NetworkService' | head -1)
scope=$(sed 's|.*/||' /proc/$ns/cgroup)
pooled=$(ss -tnpe state established | grep "pid=$ns," | head -1 | awk '{print $4}')
r=$(ask "{\"op\":\"attach-unit\",\"group\":\"g1\",\"unit\":\"$scope\",\"user\":\"$U\"}")
check "P1: the running application's scope is attached by unit name" '"ok": true' "$r"
hypr "chromium --user-data-dir=/tmp/s7c-chr-p https://www.wikipedia.org"; sleep 6
check "P1: the pooled connection opened before keeps its unmarked socket" '^0$' "$(ss -tnpe state established | grep "pid=$ns," | grep -F " $pooled " | grep -c fwmark)"
check "P1: connections opened after the attachment carry g1" "fwmark:$G1" "$(ss -tnpe state established | grep "pid=$ns," | grep -vF " $pooled ")"
obs "P1: the network service's sockets: $(ss -tnpe state established | grep "pid=$ns," | grep -o 'fwmark:0x[0-9a-f]*' | sort | uniq -c | tr '\n' ' '), unmarked $(ss -tnpe state established | grep "pid=$ns," | grep -vc fwmark)"
pkill -u "$U" -x chromium; sleep 2

svc() { # svc NAME DST [extra systemd-run args]: a periodic client service
  local n=$1 d=$2; shift 2
  systemctl stop "$n" 2>/dev/null; systemctl reset-failed "$n" 2>/dev/null; rm -f "/run/s7c/out/$n.out"
  systemd-run --unit "$n" --quiet -p StandardOutput=append:/run/s7c/out/$n.out "$@" python3 $T/s7cprobe.py loop "$d" 0.05
}

echo "== U1/U2 a system service, D-Bus re-attachment"
svc s7c-svc1 127.77.13.1; sleep 1
r=$(ask '{"op":"attach-unit","group":"g2","unit":"s7c-svc1.service","watch":"dbus"}')
check "U1: a running service attached in place" '"ok": true' "$r"
t=$(mono); sleep 1
check "U1: its connections after the attachment carry g2" "^$G2\$" "$(since /run/s7c/out/s7c-svc1.out "$t" | sort -u | tr '\n' ' ' | sed 's/ $//')"
t=$(mono); systemctl restart s7c-svc1; sleep 2
a=$(since /run/s7c/out/s7c-svc1.out "$t")
obs "U2 (D-Bus): connections after the restart: $(echo "$a" | wc -l), unmarked first ones: $(echo "$a" | awk '$1=="0x0"{n++; next} {exit} END{print n+0}'), then $(echo "$a" | sort | uniq -c | tr '\n' ' ')"
check "U2 (D-Bus): re-attached after the restart" "reattached.*s7c-svc1.service.*dbus" "$(grep reattached "$OUT/s7cd.log" | grep s7c-svc1 | tail -1)"
check "U2 (D-Bus): later connections carry g2 again" "$G2" "$(echo "$a" | tail -3 | sort -u)"
check "U2 (D-Bus): the first connections after the restart left unmarked (no race-free watcher)" '^[1-9]' "$(echo "$a" | awk '$1=="0x0"{n++; next} {exit} END{print n+0}')"
systemctl stop s7c-svc1

echo "== U3 the same with inotify"
svc s7c-svc2 127.77.14.1; sleep 1
ask '{"op":"attach-unit","group":"g2","unit":"s7c-svc2.service","watch":"inotify"}' >/dev/null; sleep 1
t=$(mono); systemctl restart s7c-svc2; sleep 2
a=$(since /run/s7c/out/s7c-svc2.out "$t")
obs "U3 (inotify): connections after the restart: $(echo "$a" | wc -l), unmarked first ones: $(echo "$a" | awk '$1=="0x0"{n++; next} {exit} END{print n+0}'), then $(echo "$a" | sort | uniq -c | tr '\n' ' ')"
check "U3 (inotify): re-attached after the restart" "reattached.*s7c-svc2.service.*inotify" "$(grep reattached "$OUT/s7cd.log" | grep s7c-svc2 | tail -1)"
check "U3 (inotify): later connections carry g2 again" "$G2" "$(echo "$a" | tail -3 | sort -u)"
systemctl stop s7c-svc2

echo "== U4 the drop-in: ExecStartPre= handshake"
svc s7c-svc3 127.77.15.1 -p "ExecStartPre=$EXEC --attach-self --group g3 --level unit"; sleep 1
check "U4: every connection from the first carries g3" "^$G3\$" "$(marks /run/s7c/out/s7c-svc3.out | awk '{print $2}' | sort -u | tr '\n' ' ' | sed 's/ $//')"
t=$(mono); systemctl restart s7c-svc3; sleep 1
check "U4: after a restart too, from the first connection" "^$G3\$" "$(since /run/s7c/out/s7c-svc3.out "$t" | sort -u | tr '\n' ' ' | sed 's/ $//')"
systemctl stop s7c-svc3

echo "== U5 User= with the drop-in"
svc s7c-svc4 127.77.16.1 -p User="$U" -p "ExecStartPre=$EXEC --attach-self --group g3 --level unit"; sleep 2
check "U5: as the service's user the handshake is refused and the service does not start" '^(failed|inactive)$' "$(systemctl is-active s7c-svc4)"
check "U5: no connection was made" '^0$' "$(marks /run/s7c/out/s7c-svc4.out 2>/dev/null | wc -l)"
journalctl -u s7c-svc4 --no-pager -n 20 | grep -o '"error": "[^"]*"' | head -1 | sed 's/^/OBS  U5: /'
svc s7c-svc5 127.77.16.2 -p User="$U" -p "ExecStartPre=+$EXEC --attach-self --group g3 --level unit"; sleep 2
check "U5: with ExecStartPre=+ (root, administrator-authorised) the service runs as the user, marked" "^$G3\$" "$(marks /run/s7c/out/s7c-svc5.out | awk '{print $2}' | sort -u | tr '\n' ' ' | sed 's/ $//')"
obs "U5: the service's processes run as uid $(ps -o uid= -p "$(systemctl show -p MainPID --value s7c-svc5)" | tr -d ' ')"
systemctl stop s7c-svc4 s7c-svc5; systemctl reset-failed s7c-svc4 2>/dev/null

echo "== U6 an application selector by scope name"
ask '{"op":"watch-app","group":"g1","user":"'"$U"'","pattern":"^app-Hyprland-python3-[0-9a-f]+\\.scope$|^app-Hyprland-chromium-[0-9a-f]+\\.scope$|^app-org\\.chromium\\.Chromium-[0-9]+\\.scope$"}' >/dev/null; sleep 1
for i in 1 2 3; do hypr "uwsm-app -- python3 $T/s7cprobe.py connect 127.77.18.$i"; done; sleep 4
obs "U6: a program connecting at once, three launches: SYN marks $(for i in 1 2 3; do synmarks 127.77.18.$i; done | tr '\n' ' ')"
obs "U6: watcher log: $(grep -c app-attached "$OUT/s7cd.log") attachments"
pkill -u "$U" -x chromium; sleep 2
hypr "uwsm-app -- chromium --user-data-dir=/tmp/s7c-chr-u https://example.com"; sleep 9
ns=$(pgrep -u "$U" -f 'utility-sub-type=network.mojom.NetworkService' | head -1)
obs "U6: Chromium's network service sockets: $(ss -tnpe state established | grep "pid=$ns," | grep -o 'fwmark:0x[0-9a-f]*' | sort | uniq -c | tr '\n' ' '), unmarked $(ss -tnpe state established | grep "pid=$ns," | grep -vc fwmark)"
check "U6: Chromium's later connections carry g1 under the application watch" "fwmark:$G1" "$(ss -tnpe state established | grep "pid=$ns,")"
pkill -u "$U" -x chromium; sleep 2

echo "== N1 a program that sets its own mark"
r=$($EXEC --group g1 -- $PROBE setmark 0x12345678 127.77.17.1 2>/dev/null)
check "N1: the program's own SO_MARK replaces the group value" '"before": "0xa1000000", "after": "0x12345678"' "$r"
check "N1: its SYN carries the program's value, not the group's" '^0x12345678$' "$(synmarks 127.77.17.1)"
s7c_down
summary
