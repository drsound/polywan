#!/bin/bash
# S6b/S7c final runs, the automated cases that need no router job and no
# second access point, at the committed revision, into $OUTD (one file per
# script). Physical set-up: RTL8156B (USB-C) on the travel router's LAN, UE300
# (USB-A) on the home LAN, the GL-MT6000 off. The UE300 is taken down by NM
# for the cases run without it in development (W1-W4, S1, WS, c15) and brought
# back for the home-LAN cases (WH, the ACD control). W6, W7b (router jobs) and
# R1 (the GL-MT6000) run separately.
set -u
D=$(cd "$(dirname "$0")" && pwd)
export OUTD=${OUTD:-/root/spikes/s6b/out/final}
mkdir -p "$OUTD"
UE=${UE:-enp0s20f0u2}; UECON=${UECON:-Wired connection 2}
RTL=${RTL:-enp0s13f0u1}
# The UE300's profile loses autoconnect for the phase without it (q1 restarts
# NetworkManager, which would bring it back), restored before the home-LAN cases.
ue_down() { nmcli dev disconnect "$UE" >/dev/null 2>&1; true; }
nmcli con mod id "$UECON" connection.autoconnect no; ue_down
run() { local n=$1; shift; [ "${UEUP:-0}" = 1 ] || ue_down; echo "== $(date +%T) $n"; ( cd "$D" && "$@" ) >"$OUTD/$n.txt" 2>&1; echo "   exit $? $(tail -1 "$OUTD/$n.txt")"; }

FROM=${FROM:-q1}   # resume at a script name (earlier ones skipped)
skip=1
step() { [ "$1" = "$FROM" ] && skip=0; [ $skip = 0 ]; }
step q1 && run q1 ./q1-stack.sh
step q4 && run q4 ./q4-host.sh
step q5 && run q5 ./q5-ipv6.sh
install -m 755 -d /run/s6b; install -m 644 "$D/q8-identity.py" /run/s6b/
step q8 && run q8 runuser -u "${DESK_USER:-$(id -nu 1000)}" -- python3 /run/s6b/q8-identity.py check
step q2-altname && run q2-altname ./q2-names.sh altname
step q2-udev && run q2-udev ./q2-names.sh udev
step q3-auto && run q3-auto env ETH="$RTL" RUN=q3-auto ./q3-life.sh W1 W2 W3 W4 S1
step q3-ws0 && run q3-ws0 env ETH="$RTL" RUN=q3-ws0 ./q3-life.sh WS
step q3-ws1 && run q3-ws1 env ARPFIX=1 ETH="$RTL" RUN=q3-ws1 ./q3-life.sh WS
S7=$D/../s7-local-selectors
export OUT=$OUTD/s7c
step c12 && run c12 "$S7/c12-launcher.sh"
step c13 && run c13 "$S7/c13-units.sh"
step c14 && run c14 "$S7/c14-omarchy.sh"
step c15 && run c15 "$S7/c15-egress.sh"
UEUP=1; nmcli con mod id "$UECON" connection.autoconnect yes; nmcli --wait 30 con up id "$UECON" >/dev/null 2>&1; sleep 10
step q2-snap && run q2-snap ./q2-names.sh snap final
step q3-wh0 && run q3-wh0 env ETH="$UE" RUN=q3-wh0 ./q3-life.sh WH
step q3-wh1 && run q3-wh1 env ARPFIX=1 ETH="$UE" RUN=q3-wh1 ./q3-life.sh WH
step acd && run acd ./acd-control.sh
echo "== $(date +%T) done"
