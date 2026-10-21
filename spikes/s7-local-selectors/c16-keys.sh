#!/bin/bash
# S7c q14, the owner's hands: real Omarchy key bindings pressed on the
# notebook, to confirm that the real key path gives the units c14 found with
# Hyprland's exec dispatcher. Per binding: the new user units, the unit and
# cgroup of the application's main process, and (Chromium, Electron) the
# self-made app-<id>-<pid>.scope. Each application is stopped afterwards.
#   K1 SUPER+RETURN terminal; K2 SUPER+SHIFT+B browser; K3 SUPER+SHIFT+O
#   Obsidian; K4 SUPER+SHIFT+A a web app (ChatGPT), no browser running;
#   K5 SUPER+ALT+SPACE, the apps menu, choosing the file manager (a
#   D-Bus-activatable application: started by the user manager as
#   dbus-:1.N-org.gnome.Nautilus@0.service, not through uwsm-app)
# systemd escapes "-" in unit names as \x2d (app-Hyprland-xdg\x2dterminal...).
# Run as root; prompts appear as desktop notifications.
set -u
. "$(dirname "$0")/s7clib.sh"
cd /tmp
echo "# kernel $(uname -r), $(pacman -Q systemd uwsm hyprland chromium 2>/dev/null | tr '\n' ' ')"
echo "# revision: $(head -1 "$S7C_DIR/../s6b-laptop/REVISION" 2>/dev/null)"
WAITK=${WAITK:-180}
note() { mkdir -p /run/s6b; printf '\n>>> %s  %s\n' "$(date +%T)" "$*" >>/run/s6b/owner.txt; chmod 644 /run/s6b/owner.txt; asuser notify-send -p -u critical -t 0 -a S7c "S7c" "$*" >>/run/s7c/notify.ids 2>/dev/null; echo "# OWNER: $*"; }
clear_notes() { local id; for id in $(cat /run/s7c/notify.ids 2>/dev/null); do asuser gdbus call --session --dest org.freedesktop.Notifications --object-path /org/freedesktop/Notifications --method org.freedesktop.Notifications.CloseNotification "$id" >/dev/null 2>&1; done; rm -f /run/s7c/notify.ids; printf '    %s  ok, done\n' "$(date +%T)" >>/run/s6b/owner.txt; true; }
units() { asuser systemctl --user list-units --type=scope,service --all --no-legend --plain | awk '$3 == "active" || $4 == "running" {print $1}' | sort; }
newunits() { comm -13 <(echo "$1") <(units); }
# key CASE TEXT PATTERN PROC (sets KU, the new unit): prompt, wait for a new unit matching PATTERN,
# then for a process PROC (pgrep -x) of the user ("-": the unit alone);
# record units and cgroups.
key() {
  local c=$1 txt=$2 pat=$3 proc=$4 b n t=0
  b=$(units)
  note "$c: press $txt"
  while [ $t -lt "$WAITK" ]; do
    n=$(newunits "$b" | grep -E "$pat" | head -1)
    [ -n "$n" ] && { [ "$proc" = - ] || pgrep -u "$U" -x "$proc" >/dev/null; } && break
    sleep 1; t=$((t + 1))
  done
  clear_notes
  sleep 6
  if [ -z "$n" ]; then fail "$c: no new unit matching /$pat/ within $WAITK s"; return 1; fi
  obs "$c: new units: $(newunits "$b" | tr '\n' ' ')"
  local p
  [ "$proc" != - ] && p=$(pgrep -u "$U" -x "$proc" | head -1) && obs "$c: $proc pid $p in $(sed 's|.*/user@[0-9]*\.service/||' "/proc/$p/cgroup")"
  KU=$n
}
stop_units() { local u; for u in $(newunits "$1"); do asuser systemctl --user stop "$u" 2>/dev/null; done; sleep 2; }

pkill -u "$U" -x chromium; pkill -u "$U" -f obsidian; sleep 2

echo "== K1 terminal"
b=$(units); key K1 "SUPER+RETURN (a terminal opens)" '^app-Hyprland-' - && n=$KU && \
  check "K1: the terminal is in app-Hyprland-<id>-<random>.scope (as c14's dispatcher launch)" '^app-Hyprland-[A-Za-z0-9._\\-]+-[0-9a-f]+\.scope$' "$n"
stop_units "$b"

echo "== K2 browser"
b=$(units); key K2 "SUPER+SHIFT+B (the browser opens)" '^(omarchy-browser-|app-)' chromium && n=$KU && {
  check "K2: launched as omarchy-browser-<timestamp> (c14 L2)" '^omarchy-browser-[0-9]+\.(service|scope)$' "$(newunits "$b" | grep omarchy-browser | head -1)"
  m=$(for p in $(pgrep -u "$U" -x chromium); do tr '\0' ' ' </proc/$p/cmdline | grep -q -- '--type=' || echo $p; done | head -1)
  check "K2: the browser process moved to its own app-org.chromium.Chromium-<pid>.scope" "app-org\.chromium\.Chromium-$m\.scope\$" "$(cat /proc/$m/cgroup)"
  ns=$(pgrep -u "$U" -f 'utility-sub-type=network.mojom.NetworkService' | head -1)
  obs "K2: network service in $(sed 's|.*/app.slice/||' /proc/$ns/cgroup)"
}
pkill -u "$U" -x chromium; stop_units "$b"

echo "== K3 Obsidian"
b=$(units); key K3 "SUPER+SHIFT+O (Obsidian opens)" '^app-Hyprland-obsidian' - && n=$KU || n=$(newunits "$b" | head -1)
obs "K3: units $(newunits "$b" | tr '\n' ' ')"
for p in $(pgrep -u "$U" -f obsidian | head -3); do obs "K3: pid $p $(tr '\0' ' ' </proc/$p/cmdline | cut -c1-60) in $(sed 's|.*/app.slice/||;s|.*/app-graphical.slice/||' /proc/$p/cgroup)"; done
check "K3: Obsidian's launch scope is app-Hyprland-obsidian-<random>.scope (c14 L4)" 'app-Hyprland-obsidian-[0-9a-f]+\.scope' "$(newunits "$b" | tr '\n' ' ')"
pkill -u "$U" -f obsidian; stop_units "$b"

echo "== K4 a web app, no browser running"
b=$(units); key K4 "SUPER+SHIFT+A (the ChatGPT web app opens)" '^(app-|omarchy-)' chromium && n=$KU && {
  obs "K4: units $(newunits "$b" | tr '\n' ' ')"
  check "K4: the web app is named after Chromium, not after the web app (c14 L8)" 'chromium' "$(newunits "$b" | tr '\n' ' ')"
}
pkill -u "$U" -x chromium; stop_units "$b"

echo "== K5 the apps menu"
b=$(units); key K5 "SUPER+ALT+SPACE, type 'files' and start the file manager" '^(app-|dbus-)' nautilus && n=$KU && \
  check "K5: an app started from the menu: a launch scope, or D-Bus activation by the user manager" '^(app-Hyprland-[A-Za-z0-9._\\-]+-[0-9a-f]+\.scope|app-.+@[0-9a-f]+\.service|dbus-:[0-9.]+-[A-Za-z0-9.]+@[0-9]+\.service)$' "$n"
pkill -u "$U" -x nautilus; stop_units "$b"
summary
