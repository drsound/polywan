#!/bin/bash
# S6b q3: lifecycle cases with PolyWAN 2.0 running (unmanaged sysctls, uplinks
# Wi-Fi and USB Ethernet), the recorder, the clients and q8's unprivileged
# watch. Cuts the Wi-Fi: run it as a local unit (omarun.sh run), never over an
# SSH session on that link.
#
#   q3-life.sh CASE...      cases in order, one recorder directory $RUN
#
# Automated:  W1 NM disconnect, profile up again; W2 switch to the other home
#   profile and back; W3 to the travel router's network and back; W4 rfkill
#   block/unblock; W6 the travel AP disappears (router job, see below); W7b
#   silent drop of the Wi-Fi's forwarded traffic on the travel router (router
#   job); S1 suspend through logind, woken by the RTC after 60 s; WS 90 s on
#   the travel network with both lines on its subnet (ARP flux: each
#   interface answers ARP for the other's address unless arp_ignore = 1 and
#   arp_announce = 2), judged on path stability; WH the same at home, with
#   ETH set to an adapter on the home LAN.
# ARPFIX=1 sets arp_ignore = 1 and arp_announce = 2 for the run (a candidate
# for 2.1's host mode), restored at the end.
# The owner's hands (prompted on the notebook's screen and in the chat):
#   E2 adapter unplugged; E1 plugged back (same port); E3 cable pulled at the
#   router's end and reinserted; EP adapter moved to another port and back;
#   W7 the travel router's WAN cable pulled and reinserted; S3 lid closed and
#   opened; S4 the commute (suspended, adapter unplugged during the sleep,
#   resumed on Wi-Fi only, then plugged again); R2 the roaming access point
#   switched off while associated to it (R1, R1b automated: forced roams);
#   A2/A1 Android USB tethering disabled and enabled on the phone, A3/A3b the
#   phone's cable pulled and plugged back.
# W6 and W7b depend on a router job started together with the unit (glrun.sh
# job, waiting for the notebook's association, then acting): the notebook is
# then off the home network and the management host cannot reach the router.
#
# Each case writes its contract into its start marker; q3-judge.py measures
# it from the timeline. The case functions only drive and wait.
set -u
. "$(dirname "$0")/s6blib.sh"
WIFI=${WIFI:-wlp0s20f3}
ETH=${ETH:-enp0s13f0u1}
UPLINKS=${Q3_UPLINKS:-"wifi:$WIFI eth:$ETH"}   # s6blib defaults to the Wi-Fi alone
HOME5=${HOME5:?set HOME5 to the NetworkManager profile of the home Wi-Fi at 5 GHz}
HOME24=${HOME24:?set HOME24 to its 2.4 GHz profile on the same LAN}
TRAVEL=${TRAVEL:-polywan-test}
RUN=${RUN:-q3}
WAITG=${WAITG:-300}   # how long a gesture is waited for
AD=${AD:-"the USB-C adapter"}   # the adapter named in the owner's prompts

revision
echo "# q3 run $RUN: cases $*; uplinks $UPLINKS"

# settled WANT...: every ready path is up, and each WANT (uplink/family) is
# ready and up.
settled() {
  pw_status | python3 -c '
import json, sys
st = json.load(sys.stdin)
p = {(x["uplink"], x["family"]): x for x in st.get("paths", [])}
ok = all(x["state"] == "up" for x in p.values() if x.get("ready"))
for w in sys.argv[1:]:
    u, f = w.split("/")
    x = p.get((u, f))
    ok = ok and x is not None and x.get("ready") and x["state"] == "up"
sys.exit(0 if ok else 1)' "$@"
}
# settle TIMEOUT WANT...: settled, then 5 s without a change.
settle() {
  local t=$1; shift
  local r; r=$(wait_until "$t" settled "$@")
  obs "settled ($*) after $r s: $(pw_status | python3 -c 'import json,sys; print(" ".join("%s/%s=%s%s" % (p["uplink"], p["family"], p["state"], "" if p.get("ready") else "(not ready)") for p in json.load(sys.stdin)["paths"]))')"
  sleep 5
}
wifi_con() { nmcli -g GENERAL.CONNECTION dev show "$WIFI" 2>/dev/null; }
wifi_connected() { [ -n "$(wifi_con)" ]; }
eth_here() { [ -e "/sys/class/net/$ETH" ]; }
home_wants() { echo "wifi/ipv4 wifi/ipv6"; eth_here && echo "eth/ipv4"; }
travel_wants() { echo "wifi/ipv4"; eth_here && echo "eth/ipv4"; }
con_up() { nmcli --wait 60 con up id "$1" >/dev/null 2>&1 || obs "nmcli con up '$1' failed"; }
to_home() {
  [ "$(wifi_con)" = "$HOME5" ] || con_up "$HOME5"
  # shellcheck disable=SC2046
  settle 90 $(home_wants)
}
to_travel() {
  [ "$(wifi_con)" = "$TRAVEL" ] || con_up "$TRAVEL"
  # shellcheck disable=SC2046
  settle 90 $(travel_wants)
}
# boot_gap: BOOTTIME minus MONOTONIC (grows by the time spent suspended)
boot_gap() { python3 -c 'import time; print("%.3f" % (time.clock_gettime(time.CLOCK_BOOTTIME) - time.clock_gettime(time.CLOCK_MONOTONIC)))'; }
slept_since() { python3 -c "import sys; sys.exit(0 if float('$(boot_gap)') - float('$1') > 5 else 1)"; }
link_gone() { ! [ -e "/sys/class/net/$1" ]; }
no_carrier() { [ "$(cat "/sys/class/net/$1/carrier" 2>/dev/null)" != 1 ]; }
has_carrier() { [ "$(cat "/sys/class/net/$1/carrier" 2>/dev/null)" = 1 ]; }
# an r8152 device under a name other than $ETH
other_usb_eth() { local d; for d in /sys/class/net/*; do [ "${d##*/}" != "$ETH" ] && [ "$(basename "$(readlink -f "$d/device/driver" 2>/dev/null)")" = r8152 ] && { echo "${d##*/}"; return 0; }; done; return 1; }
path_is() { [ "$(path_state "$1" "$2")" = "$3" ]; }

# start CASE CONTRACT TEXT / act CASE / done_ CASE: the markers q3-judge.py
# reads; evidence counters at both ends.
start() { log "== $1: $3"; ev_snap "$1-start"; mark "$1" start "$2 :: $3"; }
act() { mark "$1" act "${2:-}"; }
done_() { ev_snap "$1-end"; mark "$1" end; names_snap "$1" >>"$OUTD/current/names.txt"; }
gesture() { # gesture CASE TEXT CHECK...: prompt, wait for the expected event
  local c=$1 txt=$2; shift 2
  notify "$c: $txt"; act "$c" "prompt: $txt"
  local r; r=$(wait_until "$WAITG" "$@")
  notify_clear
  mark "$c" event "$* after $r s"; obs "$c: '$*' after $r s"
  [ "$r" != timeout ]
}

case_WS() {
  to_travel
  start WS "stable=wifi,eth" "90 s on the travel network, both lines on one subnet (ARPFIX=${ARPFIX:-0})"
  act WS; sleep 90
  obs "WS: router-side view needs the router; notebook's neighbours: $(ip -4 neigh show 192.168.8.1 | tr '\n' ' ')"
  done_ WS
  to_home
}
case_WH() { # both lines on the home LAN (ETH = the adapter on the home LAN)
  to_home
  start WH "stable=wifi,eth" "90 s at home, Wi-Fi and $ETH on the home LAN (ARPFIX=${ARPFIX:-0})"
  act WH; sleep 90
  done_ WH
}
# Roaming between two access points of one SSID (the home AP and the
# GL-MT6000 on channel 36). R1: wpa_supplicant's D-Bus Roam on NM's own
# supplicant interface (NM keeps managing it; the profile has no BSSID lock;
# a scan first so that the target is in the cache); completion = the new
# BSSID with the IP configuration unchanged. R1b: back. R2 (owner): the
# GL-MT6000 switched off while associated to it.
R_AP=${R_AP:-}   # the GL-MT6000's 5 GHz BSSID (required by R1 and R2)
bssid() { iw dev "$WIFI" link | awk '/Connected to/ {print $3}'; }
bssid_is() { [ "$(bssid)" = "$1" ]; }
bssid_not() { local b; b=$(bssid); [ -n "$b" ] && [ "$b" != "$1" ]; }
ipconf() { ip -o addr show dev "$WIFI" scope global | awk '{print $4}' | sort | tr '\n' ' '; ip -4 route show default dev "$WIFI" | awk '{print $3}'; }
roam() { # roam BSSID
  local p; p=$(busctl call fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 fi.w1.wpa_supplicant1 GetInterface s "$WIFI" | awk '{print $2}' | tr -d '"')
  busctl call fi.w1.wpa_supplicant1 "$p" fi.w1.wpa_supplicant1.Interface Roam s "$1"
}
case_R1() {
  : "${R_AP:?set R_AP to the BSSID of the second access point}"
  to_home
  nmcli dev wifi rescan >/dev/null 2>&1; sleep 6
  local home c0 r; home=$(bssid); c0=$(ipconf)
  obs "R1: associated to $home; the target $R_AP in the scan: $(nmcli -f BSSID dev wifi list | grep -ic "$R_AP")"
  start R1 "stable=wifi" "roam to $R_AP (wpa_supplicant Roam)"
  act R1 "Roam $R_AP"; roam "$R_AP" || obs "R1: Roam call failed"
  r=$(wait_until 30 bssid_is "$R_AP"); mark R1 event "on $R_AP after $r s"; obs "R1: associated to $R_AP after $r s (the method's return only starts it)"
  if [ "$(ipconf)" = "$c0" ]; then pass "R1: IP configuration unchanged after the roam"; else fail "R1: IP configuration changed: '$c0' -> '$(ipconf)'"; fi
  settle 60 $(home_wants); done_ R1
  nmcli dev wifi rescan >/dev/null 2>&1; sleep 6
  start R1b "stable=wifi" "roam back to $home"
  act R1b "Roam $home"; roam "$home" || obs "R1b: Roam call failed"
  r=$(wait_until 30 bssid_is "$home"); mark R1b event "on $home after $r s"; obs "R1b: associated to $home after $r s"
  if [ "$(ipconf)" = "$c0" ]; then pass "R1b: IP configuration unchanged after the roam"; else fail "R1b: IP configuration changed: '$c0' -> '$(ipconf)'"; fi
  settle 60 $(home_wants); done_ R1b
}
case_R2() {
  : "${R_AP:?set R_AP to the BSSID of the second access point}"
  to_home
  nmcli dev wifi rescan >/dev/null 2>&1; sleep 6
  local home r; home=$(bssid)
  bssid_is "$R_AP" || { roam "$R_AP"; wait_until 30 bssid_is "$R_AP" >/dev/null; }
  settle 60 $(home_wants)
  start R2 "watch=wifi recover=wifi" "the GL-MT6000 switched off while associated to it ($R_AP)"
  gesture R2 "switch the GL-MT6000 OFF (pull its power)" bssid_not "$R_AP"
  obs "R2: now associated to $(bssid) (home AP: $home); Wi-Fi profile '$(wifi_con)'"
  settle 90 $(home_wants); done_ R2
}
# Android USB tethering (PHONE = its interface; the phone's MAC may change
# per session, so the device is found by driver).
PHONE=${PHONE:-enp0s20f0u7}
phone_dev() { local d; for d in /sys/class/net/*; do case $(basename "$(readlink -f "$d/device/driver" 2>/dev/null)") in cdc_ncm|rndis_host|cdc_ether) echo "${d##*/}"; return 0 ;; esac; done; return 1; }
phone_up() { local d; d=$(phone_dev) && has_carrier "$d"; }
phone_wants() { home_wants; [ -e "/sys/class/net/$PHONE" ] && echo "phone/ipv4"; }
case_A2() {
  start A2 "loss=$PHONE uplink=phone" "USB tethering disabled on the phone"
  gesture A2 "disable USB tethering on the phone" link_gone "$PHONE"
  sleep 10; done_ A2
}
case_A1() {
  start A1 "plug=$PHONE uplink=phone recover=phone" "USB tethering enabled on the phone"
  gesture A1 "enable USB tethering on the phone" phone_up
  obs "A1: the tethering interface is '$(phone_dev)' ($(cat /sys/class/net/$(phone_dev)/address)); configured name $PHONE"
  settle 90 $(phone_wants); done_ A1
}
case_A3() {
  start A3 "loss=$PHONE uplink=phone" "the phone's cable pulled out of the notebook"
  gesture A3 "pull the phone's cable out of the notebook" link_gone "$PHONE"
  sleep 10; done_ A3
  start A3b "plug=$PHONE uplink=phone recover=phone" "the cable plugged back (tethering re-enabled if needed)"
  gesture A3b "plug the phone's cable back in; re-enable USB tethering if the phone turned it off" phone_up
  obs "A3b: the tethering interface is '$(phone_dev)' ($(cat /sys/class/net/$(phone_dev)/address))"
  settle 90 $(phone_wants); done_ A3b
}
case_W1() {
  to_home
  start W1 "loss=$WIFI uplink=wifi recover=wifi" "NM disconnect, the profile up again"
  act W1; nmcli dev disconnect "$WIFI" >/dev/null
  sleep 10
  act W1 "con up"; con_up "$HOME5"
  settle 90 $(home_wants); done_ W1
}
case_W2() {
  to_home
  start W2 "loss=$WIFI uplink=wifi recover=wifi change=wifi" "switch to '$HOME24' (same LAN)"
  act W2; con_up "$HOME24"
  settle 90 $(home_wants); done_ W2
  start W2b "loss=$WIFI uplink=wifi recover=wifi change=wifi" "back to '$HOME5'"
  act W2b; con_up "$HOME5"
  settle 90 $(home_wants); done_ W2b
}
case_W3() {
  to_home
  start W3 "loss=$WIFI uplink=wifi recover=wifi change=wifi" "home -> '$TRAVEL' (another subnet, IPv4 only)"
  act W3; con_up "$TRAVEL"
  settle 90 $(travel_wants); done_ W3
  start W3b "loss=$WIFI uplink=wifi recover=wifi change=wifi" "'$TRAVEL' -> home"
  act W3b; con_up "$HOME5"
  settle 90 $(home_wants); done_ W3b
}
case_W4() {
  to_home
  start W4 "loss=$WIFI uplink=wifi recover=wifi" "rfkill block wlan, unblock after 10 s"
  act W4; rfkill block wlan
  sleep 10
  act W4 unblock; rfkill unblock wlan
  wait_until 60 wifi_connected >/dev/null
  obs "W4: NM reconnected to '$(wifi_con)'"
  settle 90 $(home_wants); done_ W4
  to_home
}
case_W6() { # router job: s6b_assoc MAC; sleep 60; wifi down; sleep 45; wifi up
  to_travel
  start W6 "loss=$WIFI uplink=wifi recover=wifi change=wifi" "the travel AP switched off (router job)"
  act W6 armed
  r=$(wait_until 240 no_carrier "$WIFI"); mark W6 event "carrier lost after $r s"; obs "W6: carrier lost $r s after arming"
  r=$(wait_until 120 has_carrier "$WIFI"); obs "W6: Wi-Fi associated again after $r s, to '$(wifi_con)'"
  settle 90 wifi/ipv4; done_ W6
  to_home
}
case_W7b() { # router job: s6b_assoc MAC; sleep 60; s6b_silent on MAC; sleep 60; s6b_silent off
  to_travel
  start W7b "silent=$WIFI uplink=wifi fam=ipv4 recover=wifi" "silent drop of the Wi-Fi's forwarded traffic on the travel router (router job)"
  act W7b armed
  r=$(wait_until 240 path_is wifi ipv4 down); mark W7b event "wifi ipv4 down after $r s"; obs "W7b: wifi ipv4 down $r s after arming"
  r=$(wait_until 180 path_is wifi ipv4 up); obs "W7b: wifi ipv4 up again after $r s"
  settle 60 $(travel_wants); done_ W7b
  to_home
}
case_S1() {
  to_home
  start S1 "suspend=1 recover=wifi,eth" "systemctl suspend (s2idle), RTC wake after 60 s"
  local g; g=$(boot_gap)
  act S1; rtcwake -m no -s 60 >/dev/null; systemctl suspend
  r=$(wait_until 180 slept_since "$g"); obs "S1: resumed, slept $(python3 -c "print('%.1f' % (float('$(boot_gap)') - float('$g')))") s"
  settle 120 $(home_wants); done_ S1
}
case_E2() {
  start E2 "loss=$ETH uplink=eth" "adapter unplugged"
  gesture E2 "unplug $AD" link_gone "$ETH"
  sleep 10; done_ E2
}
case_E1() {
  start E1 "plug=$ETH uplink=eth recover=eth" "adapter plugged back into the same port"
  gesture E1 "plug $AD back into the SAME port" has_carrier "$ETH"
  settle 90 $(home_wants); done_ E1
}
case_E3() {
  start E3 "loss=$ETH uplink=eth recover=eth" "cable pulled at the router's end, reinserted"
  gesture E3 "pull the adapter's cable out of the travel router" no_carrier "$ETH"
  sleep 10
  gesture E3 "plug the cable back into the travel router" has_carrier "$ETH"
  settle 90 $(home_wants); done_ E3
}
case_EP() {
  start EP "loss=$ETH uplink=eth" "adapter moved to another port"
  gesture EP "move $AD to ANOTHER port" other_usb_eth
  sleep 15
  obs "EP: the adapter is now '$(other_usb_eth)'; PolyWAN's eth paths: ipv4 $(path_state eth ipv4) (ready: $(pw_status | python3 -c 'import json,sys; print([p.get("ready") for p in json.load(sys.stdin)["paths"] if p["uplink"]=="eth"])'))"
  done_ EP
  start EPb "plug=$ETH uplink=eth recover=eth" "adapter back in the original port"
  gesture EPb "move $AD back to its ORIGINAL port" has_carrier "$ETH"
  settle 90 $(home_wants); done_ EPb
}
case_W7() {
  to_travel
  start W7 "silent=$WIFI uplink=wifi fam=ipv4 recover=wifi,eth" "the travel router's WAN cable pulled (both lines behind it)"
  gesture W7 "pull the travel router's WAN cable" path_is wifi ipv4 down
  sleep 20
  gesture W7 "plug the travel router's WAN cable back in" path_is wifi ipv4 up
  settle 90 $(travel_wants); done_ W7
  to_home
}
case_S3() {
  to_home
  start S3 "suspend=1 recover=wifi,eth" "lid closed and opened"
  local g; g=$(boot_gap)
  gesture S3 "close the lid, wait 20 s, open it (unlock the screen)" slept_since "$g"
  settle 120 $(home_wants); done_ S3
}
case_S4() {
  to_home
  start S4 "suspend=1 loss=$ETH uplink=eth recover=wifi" "commute: suspended, adapter unplugged during the sleep, resumed on Wi-Fi"
  local g; g=$(boot_gap)
  gesture S4 "close the lid; once asleep (10 s) unplug $AD; then open the lid" slept_since "$g"
  wait_until 30 link_gone "$ETH" >/dev/null || obs "S4: the adapter is still present after resume"
  settle 120 wifi/ipv4 wifi/ipv6; done_ S4
  start S4b "plug=$ETH uplink=eth recover=eth" "adapter plugged again after the commute"
  gesture S4b "plug $AD back into its original port" has_carrier "$ETH"
  settle 90 $(home_wants); done_ S4b
}

# ARPFIX=1: arp_ignore = 1 and arp_announce = 2 through "all" (each is the
# maximum of "all" and the interface's value), so that an interface recreated
# by a replug or a port change gets them too; restored at the end.
arp_show() { echo "all ignore=$(sysctl -n net.ipv4.conf.all.arp_ignore) announce=$(sysctl -n net.ipv4.conf.all.arp_announce); $(for i in $WIFI $ETH; do [ -e /proc/sys/net/ipv4/conf/$i ] && echo -n "$i ignore=$(sysctl -n net.ipv4.conf.$i.arp_ignore) announce=$(sysctl -n net.ipv4.conf.$i.arp_announce); "; done)"; }
if [ "${ARPFIX:-0}" = 1 ]; then
  ARP0="$(sysctl -n net.ipv4.conf.all.arp_ignore) $(sysctl -n net.ipv4.conf.all.arp_announce)"
  sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
  obs "ARPFIX: $(arp_show)"
fi
ev_up
rec_start "$RUN"
q8w() { "$(dirname "$0")/q8-watch.sh" "$@"; }
q8w start "$DESK_USER"
sysctls_record | sed 's/^/OBS  sysctl-before /'
names_snap start >>"$OUTD/current/names.txt"
pw_start || { fail "PolyWAN started"; summary; exit 1; }
cli_start "$RUN"
case $1 in W6|W7b|W7) to_travel ;; *) to_home ;; esac
for c in "$@"; do
  declare -F "case_$c" >/dev/null || { fail "unknown case $c"; continue; }
  "case_$c"
done
to_home
cli_stop; q8w stop
sysctls_record | sed 's/^/OBS  sysctl-after /'
[ "${ARPFIX:-0}" = 1 ] && { obs "ARPFIX at the end: $(arp_show)"; read -r a b <<<"$ARP0"; sysctl -qw net.ipv4.conf.all.arp_ignore="$a" net.ipv4.conf.all.arp_announce="$b"; }
pw_stop; sleep 2
check "cleanup removed PolyWAN's rules" '^0$' "$(pw_rules | wc -l)"
rec_stop; ev_down; dl_down
python3 "$(dirname "$0")/q3-judge.py" "$OUTD/$RUN" --uplinks "$UPLINKS"
summary
