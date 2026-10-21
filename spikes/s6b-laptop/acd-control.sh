#!/bin/bash
# ACD self-conflict without PolyWAN: reconnect the home-LAN adapter, count NM's conflicts
D=enp0s20f0u2; C="Wired connection 2"
pgrep -f "polywan run" && { echo "polywan running, abort"; exit 1; }
for mode in default fixed; do
  if [ $mode = fixed ]; then sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2; else sysctl -qw net.ipv4.conf.all.arp_ignore=0 net.ipv4.conf.all.arp_announce=0; fi
  for i in 1 2 3; do
    t0=$(date '+%F %T')
    nmcli dev disconnect $D >/dev/null; sleep 3; nmcli --wait 30 con up "$C" >/dev/null 2>&1; sleep 8
    n=$(journalctl -u NetworkManager --since "$t0" --no-pager -o cat | grep -c "conflict detected")
    echo "$mode try $i: conflicts=$n gateway=$(nmcli -g IP4.GATEWAY dev show $D) default=$(ip -4 route show default dev $D | head -1)"
  done
done
sysctl -qw net.ipv4.conf.all.arp_ignore=0 net.ipv4.conf.all.arp_announce=0
nmcli dev disconnect $D >/dev/null; sleep 2; nmcli --wait 30 con up "$C" >/dev/null 2>&1; echo restored
