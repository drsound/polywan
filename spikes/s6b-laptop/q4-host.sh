#!/bin/bash
# S6b q4: host-mode semantics with PolyWAN 2.0 (Wi-Fi uplink, dummy downlink).
# Part B reconnects the Wi-Fi: run as a local unit (omarun.sh run).
#
#   A  forwarding 0, manage_sysctls = false: left alone, warned
#   B  manage_sysctls = true: 2.0 turns forwarding on; NetworkManager's
#      user-space RA client across a reconnect (a fresh RA) with forwarding on
#   C  Docker, both start orders, a fresh baseline each, container
#      connectivity asserted after every step:
#      C1 Docker first, then PolyWAN started and stopped with cleanup
#      C2 PolyWAN first (baseline 0), Docker relies on its forwarding,
#         PolyWAN's cleanup restores 0
#   D  docker0 declared as a downlink: a container's connection leaves through
#      PolyWAN's uplink with its address; which source NAT applies
set -u
. "$(dirname "$0")/s6blib.sh"
WIFI=${WIFI:-wlp0s20f3}
CON=$(nmcli -g GENERAL.CONNECTION dev show "$WIFI")
IMG=${IMG:-busybox:1.37}
revision
fwd() { echo "v4=$(sysctl -n net.ipv4.ip_forward) v6=$(sysctl -n net.ipv6.conf.all.forwarding)"; }
up_both() { [ "$(path_state wifi ipv4)" = up ] && [ "$(path_state wifi ipv6)" = up ]; }
# A container's outbound connection: HTTP to Cloudflare's trace, by address.
ctr_ok() { timeout 20 docker run --rm --network bridge "$IMG" wget -q -T 5 -O - http://1.1.1.1/cdn-cgi/trace 2>&1 | grep -q '^ip='; }
ctr_check() { if ctr_ok; then echo reachable; else echo unreachable; fi; }
docker_off() { systemctl stop docker.socket docker.service 2>/dev/null; ip link del docker0 2>/dev/null; true; }
fresh_baseline() { # fresh_baseline V4 V6: no daemon, no Docker, PolyWAN's state removed
  pw_stop; docker_off
  rm -rf /var/lib/polywan
  sysctl -qw net.ipv4.ip_forward="$1" net.ipv6.conf.all.forwarding="$2"
}
rec_start q4
J0=$(date '+%F %T')

echo "== A: forwarding 0, manage_sysctls = false"
fresh_baseline 0 0
MANAGE=0 pw_start; t=$(wait_until 30 up_both)
check "A: paths up" '^[0-9.]+$' "$t"
check "A: forwarding left at 0" '^v4=0 v6=0$' "$(fwd)"
obs "A: warnings: $(journalctl -u s6b-polywan --since "$J0" --no-pager | grep -c 'PolyWAN needs')"
pw_stop

echo "== B: manage_sysctls = true, NetworkManager's RA client with forwarding on"
fresh_baseline 0 0
MANAGE=1 pw_start; t=$(wait_until 30 up_both)
check "B: paths up" '^[0-9.]+$' "$t"
check "B: 2.0 turned forwarding on" '^v4=1 v6=1$' "$(fwd)"
obs "B: accept_ra on $WIFI = $(sysctl -n net.ipv6.conf.$WIFI.accept_ra), forwarding6 = $(sysctl -n net.ipv6.conf.$WIFI.forwarding)"
mark B start "reconnect with forwarding on"
nmcli dev disconnect "$WIFI" >/dev/null; sleep 5; nmcli con up "$CON" >/dev/null
t=$(wait_until 90 up_both); check "B: IPv6 path up after the reconnect (fresh RA) with forwarding on" '^[0-9.]+$' "$t"
check "B: IPv6 default route in main from RA" 'proto ra' "$(ip -6 route show default dev "$WIFI")"
check "B: a global IPv6 address on $WIFI" 'scope global' "$(ip -6 addr show dev "$WIFI" scope global)"
mark B end
pw_stop; sleep 2
check "B: cleanup restored forwarding to the baseline" '^v4=0 v6=0$' "$(fwd)"

echo "== C1: Docker first, then PolyWAN"
fresh_baseline 0 0
systemctl start docker; sleep 3
docker image inspect "$IMG" >/dev/null 2>&1 || docker pull -q "$IMG" >/dev/null
obs "C1: forwarding after Docker's start: $(fwd)"
check "C1: container reachable with Docker alone" '^reachable$' "$(ctr_check)"
MANAGE=1 pw_start; wait_until 30 up_both >/dev/null
check "C1: container reachable with PolyWAN running" '^reachable$' "$(ctr_check)"
pw_stop; sleep 2
obs "C1: forwarding after PolyWAN's cleanup: $(fwd)"
check "C1: container reachable after PolyWAN's cleanup (baseline was Docker's 1)" '^reachable$' "$(ctr_check)"

echo "== C2: PolyWAN first, then Docker"
fresh_baseline 0 0
MANAGE=1 pw_start; wait_until 30 up_both >/dev/null
check "C2: PolyWAN set forwarding" '^v4=1 v6=1$' "$(fwd)"
systemctl start docker; sleep 3
obs "C2: forwarding after Docker's start: $(fwd)"
check "C2: container reachable with both" '^reachable$' "$(ctr_check)"
pw_stop; sleep 2
obs "C2: forwarding after PolyWAN's cleanup: $(fwd)"
check "C2: container broken by PolyWAN's cleanup (2.0's rule cannot see Docker relying on it)" '^unreachable$' "$(ctr_check)"
iptables -S FORWARD 2>/dev/null | head -3 | sed 's/^/OBS  C2: iptables FORWARD /'

echo "== D: docker0 as PolyWAN's downlink"
fresh_baseline 0 0
systemctl start docker; sleep 3
DOWNLINKS=docker0 MANAGE=1 pw_start; wait_until 30 up_both >/dev/null
check "D: container reachable through PolyWAN" '^reachable$' "$(ctr_check)"
# the earlier steps' container connections (Docker alone) may still be in
# TIME_WAIT: only this step's connection is judged
conntrack -D -s 172.17.0.0/16 >/dev/null 2>&1
src=$(timeout 20 docker run --rm "$IMG" wget -q -T 5 -O - http://1.1.1.1/cdn-cgi/trace 2>/dev/null | sed -n 's/^ip=//p')
obs "D: the container's public address: $src"
conntrack -L -p tcp --dport 80 -d 1.1.1.1 2>/dev/null | tail -3 | sed 's/^/OBS  D: conntrack /'
check "D: the container's connection leaves translated to the uplink's address" "dst=$(ip -4 -o addr show dev "$WIFI" | awk '{print $4}' | cut -d/ -f1)" "$(conntrack -L -p tcp --dport 80 -d 1.1.1.1 -s 172.17.0.0/16 2>/dev/null | tail -1)"
nft list chain inet polywan nat 2>/dev/null | grep -E 'counter|masquerade|snat' | sed 's/^/OBS  D: polywan nat /' | head -6
nft list ruleset 2>/dev/null | grep -B1 -A1 -iE 'masquerade' | grep -v '^--' | sed 's/^/OBS  D: ruleset masquerade /' | head -12
iptables -t nat -L POSTROUTING -v -n 2>/dev/null | sed 's/^/OBS  D: iptables nat /' | head -8
pw_stop; docker_off
sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
rec_stop; dl_down
summary
