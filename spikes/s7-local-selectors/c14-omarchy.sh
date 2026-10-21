#!/bin/bash
# S7c q14: where Omarchy's launch paths put applications (unit, cgroup), and
# whether the unit name identifies the application across restarts. Run as
# root on the notebook, with the owner's Hyprland session running; launches go
# through Hyprland's own exec dispatcher (what a binding does) as the user.
#
#   L1 a binding's o.launch: uwsm-app -- COMMAND (twice: name stability)
#   L2 omarchy-launch-browser (systemd-run --user --unit=omarchy-browser-<ns>)
#   L3 a web app while the browser runs (handed to the running instance?)
#   L4 a desktop entry through uwsm-app, then a second launch (single instance)
#   L5 a program started from a terminal
#   L6 xdg-open from another application while the browser runs
#   L7 autostart (the session's existing scopes)
#   L8 a web app with no browser running
# Chromium's network service (the process that opens the sockets) and
# Electron's helpers asserted in the application's cgroup.
set -u
U=${U:-$(id -nu 1000)}   # the desktop user (default: UID 1000)
UID_=$(id -u "$U")
RT=/run/user/$UID_
SIG=$(ls -t "$RT/hypr/" | head -1)
PASS=0; FAIL=0
pass() { PASS=$((PASS + 1)); printf 'PASS %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$*"; }
obs() { printf 'OBS  %s\n' "$*"; }
check() { if [[ "$3" =~ $2 ]]; then pass "$1"; else fail "$1 (expected /$2/, got: $3)"; fi; }
asuser() { runuser -u "$U" -- env XDG_RUNTIME_DIR="$RT" DBUS_SESSION_BUS_ADDRESS="unix:path=$RT/bus" HYPRLAND_INSTANCE_SIGNATURE="$SIG" "$@"; }
launch() { asuser hyprctl dispatch "hl.dsp.exec_cmd(\"$1\")" >/dev/null; }
units() { asuser systemctl --user list-units --type=scope,service --all --no-legend --plain | awk '{print $1}' | sort; }
newunits() { comm -13 <(echo "$1") <(units); }
cg() { sed 's/^0:://' "/proc/$1/cgroup" 2>/dev/null; }
# procs PATTERN: "pid comm cgroup" of the user's processes whose command line matches
procs() { local p; for p in $(pgrep -u "$U" -f -- "$1"); do echo "$p $(cat /proc/$p/comm 2>/dev/null) $(cg "$p")"; done; }
netsvc() { local p; for p in $(pgrep -u "$U" -f 'utility-sub-type=network.mojom.NetworkService'); do echo "$p $(cg "$p")"; done; }
helpers() { local p; for p in $(pgrep -u "$U" -x chromium); do tr '\0' ' ' </proc/$p/cmdline | grep -q -- '--type=' && cg "$p"; done; }
main_chromium() { local p; for p in $(pgrep -u "$U" -x chromium); do tr '\0' ' ' </proc/$p/cmdline | grep -q -- '--type=' || echo "$p"; done; }
stop_units() { local u; for u in "$@"; do asuser systemctl --user stop "$u" 2>/dev/null; done; }
quiesce() { pkill -u "$U" -x chromium; pkill -u "$U" -f '/usr/lib/obsidian|electron.*obsidian' ; sleep 3; }
echo "# kernel $(uname -r), $(pacman -Q uwsm hyprland chromium obsidian 2>/dev/null | tr '\n' ' ')"
echo "# revision: $(head -1 "$(dirname "$0")/../s6b-laptop/REVISION" 2>/dev/null)"
quiesce

echo "== L7 autostart"
units | grep '^app-' | sed 's/^/OBS  L7 unit /'

echo "== L1 binding (o.launch), twice"
b=$(units); launch "uwsm-app -- chromium --user-data-dir=/tmp/s7c-chr-a about:blank"; sleep 8
n1=$(newunits "$b"); obs "L1 first: new units: $(echo $n1)"
m=$(main_chromium | head -1)
lscope=$(echo "$n1" | grep '^app-Hyprland-chromium-')
# Chromium moves its browser process, and only it, into a scope of its own
# for xdg-desktop-portal (components/dbus/xdg/systemd.cc,
# SetSystemdScopeUnitNameForXdgPortal: app-<app id>-<pid>.scope, PIDs = {pid}).
check "L1: the launch scope is app-Hyprland-<id>-<random>.scope" '^app-Hyprland-chromium-[0-9a-f]+\.scope$' "$lscope"
check "L1: the browser process moved itself to app-org.chromium.Chromium-<its pid>.scope under app.slice" "app\.slice/app-org\.chromium\.Chromium-$m\.scope\$" "$(cg "$m")"
ns=$(netsvc)
obs "L1: network service at start: $ns"
check "L1: the network service (which opens the sockets) starts in the launch scope" "/$lscope\$" "$(echo "$ns" | awk '{print $2}')"
check "L1: the other helpers start in the launch scope" '^0$' "$(helpers | grep -vc "/$lscope\$")"
kill "$(echo "$ns" | awk '{print $1}')"; sleep 5
ns2=$(netsvc); obs "L1: network service after it was killed and restarted by the browser: $ns2"
check "L1: a restarted network service lands in the browser's own scope, outside the launch scope" "app-org\.chromium\.Chromium-$m\.scope\$" "$(echo "$ns2" | awk '{print $2}')"
quiesce; stop_units $n1; sleep 2
b=$(units); launch "uwsm-app -- chromium --user-data-dir=/tmp/s7c-chr-a about:blank"; sleep 8
n2=$(newunits "$b"); obs "L1 second: new units: $(echo $n2)"
check "L1: a restart gets the same name up to the random suffix" '^same-id$' "$( [ "$(echo "$n1" | grep scope | sed 's/-[0-9a-f]*\.scope$//')" = "$(echo "$n2" | grep scope | sed 's/-[0-9a-f]*\.scope$//')" ] && [ "$n1" != "$n2" ] && echo same-id || echo "$n1 / $n2")"
quiesce; stop_units $n2; sleep 2

echo "== L2 omarchy-launch-browser"
b=$(units); asuser omarchy-launch-browser about:blank >/dev/null 2>&1; sleep 8
n=$(newunits "$b"); obs "L2: new units: $(echo $n)"
m=$(main_chromium | head -1); obs "L2: browser main process cgroup: $(cg "$m")"
obs "L2: the browser's unit names the application: $(cg "$m" | grep -q chromium && echo yes || echo no)"

echo "== L3 a web app while the browser runs"
before=$(main_chromium | wc -l)
b=$(units); launch "omarchy-launch-webapp https://example.com"; sleep 6
n=$(newunits "$b"); obs "L3: new units: $(echo $n) (active: $(for u in $n; do asuser systemctl --user is-active "$u" 2>/dev/null; done | tr '\n' ' '))"
check "L3: the web app is handed to the running browser (no new browser process)" "^$before\$" "$(main_chromium | wc -l)"

echo "== L6 xdg-open from another application while the browser runs"
b=$(units); launch "uwsm-app -- xdg-open https://example.org"; sleep 6
n=$(newunits "$b"); obs "L6: new units: $(echo $n)"
check "L6: the link is handed to the running browser (no new browser process)" "^$before\$" "$(main_chromium | wc -l)"
quiesce; sleep 2

echo "== L8 a web app with no browser running"
b=$(units); launch "omarchy-launch-webapp https://example.com"; sleep 8
n=$(newunits "$b"); obs "L8: new units: $(echo $n)"
m=$(main_chromium | head -1); obs "L8: web app main process cgroup: $(cg "$m")"
obs "L8: the unit name tells the web app from the browser: $(cg "$m" | grep -qi example && echo yes || echo "no (named after chromium)")"
quiesce; stop_units $n; sleep 2

echo "== L4 a desktop entry, then a second launch"
b=$(units); launch "uwsm-app -- obsidian.desktop"; sleep 10
n=$(newunits "$b"); obs "L4: new units: $(echo $n)"
procs 'obsidian' | head -8 | sed 's/^/OBS  L4 process /'
check "L4: Electron moves Obsidian's main process to app-md.obsidian.Obsidian-<pid>.scope" '^1$' "$(procs 'obsidian' | grep -c 'app-md\.obsidian\.Obsidian-[0-9]*\.scope$')"
check "L4: Obsidian's helpers stay in the launch scope" '^[1-9][0-9]*$' "$(procs 'obsidian' | grep -c 'app-Hyprland-obsidian-')"
cnt=$(pgrep -u "$U" -f obsidian | wc -l)
b=$(units); launch "uwsm-app -- obsidian.desktop"; sleep 6
n2=$(newunits "$b"); obs "L4 second: new units: $(echo $n2) (active: $(for u in $n2; do asuser systemctl --user is-active "$u" 2>/dev/null; done | tr '\n' ' ')); processes $cnt -> $(pgrep -u "$U" -f obsidian | wc -l)"
quiesce; stop_units $n $n2; sleep 2

echo "== L5 a program started from a terminal"
b=$(units); launch "omarchy-launch-terminal -e sh -c 'sleep 25; echo s7cfromterm'"; sleep 4
asuser true
n=$(newunits "$b"); obs "L5: new units: $(echo $n)"
procs 's7cfromterm' | sed 's/^/OBS  L5 process /'
t=$(procs 's7cfromterm' | grep -v ' foot ' | head -1 | awk '{print $3}')
obs "L5: the program's cgroup is the terminal's scope: $t"
stop_units $n
printf '\n%s: %d passed, %d failed\n' "${0##*/}" "$PASS" "$FAIL"
