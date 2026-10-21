#!/bin/bash
# q5, real NetworkManager ACD: eth0 (.10) and eth1 (DHCP) on one subnet; eth1's profile cycled.
# Runs on the NetworkManager machine (n2-run.sh drives it). MODES (default: the three
# below); mode "dup": another host on the LAN holds eth1's address (set up by the driver),
# so NetworkManager must detect a conflict.
m0=$(cat /sys/class/net/eth0/address); m1=$(cat /sys/class/net/eth1/address)
echo "eth0 $m0 eth1 $m1; NetworkManager $(NetworkManager --version); dad-timeout up-b: $(nmcli -g ipv4.dad-timeout connection show up-b)"
for mode in ${MODES:-default per-uplink default-reconnect-same}; do
  case $mode in
    default|default-reconnect-same|dup) for i in all eth0 eth1; do sysctl -qw net.ipv4.conf.$i.arp_ignore=0 net.ipv4.conf.$i.arp_announce=0; done ;;
    per-uplink) for i in eth0 eth1; do sysctl -qw net.ipv4.conf.$i.arp_ignore=1 net.ipv4.conf.$i.arp_announce=2; done ;;
  esac
  for n in 1 2 3; do
    t0=$(date +%s)
    timeout 12 tcpdump -n -e -i any -l arp 2>/dev/null > /tmp/acd-$mode-$n.cap &
    sleep 0.5
    if [ $mode = default-reconnect-same ]; then
      # Re-activation keeping the lease: NetworkManager re-probes the address eth1 still holds.
      nmcli connection up up-b >/dev/null 2>&1
    else
      nmcli connection down up-b >/dev/null 2>&1; nmcli connection up up-b >/dev/null 2>&1
    fi
    sleep 8; wait
    a=$(ip -4 -br addr show eth1 | awk '{print $3}')
    conf=$(journalctl -u NetworkManager --since @$t0 --no-pager | grep -ciE 'conflict')
    probes=$(grep -c "who-has .* tell 0.0.0.0" /tmp/acd-$mode-$n.cap)
    rep0=$(grep -i "$m0 >" /tmp/acd-$mode-$n.cap | grep -c "Reply")
    echo "$mode #$n: eth1 address ${a:-none}; NM conflict messages $conf; ACD probes seen $probes; ARP replies from eth0's MAC $rep0; gw default via eth1: $(ip route show default dev eth1 | wc -l)"
  done
done
journalctl -u NetworkManager --since -3min --no-pager | grep -iE 'conflict' | tail -3
for i in all eth0 eth1; do sysctl -qw net.ipv4.conf.$i.arp_ignore=0 net.ipv4.conf.$i.arp_announce=0; done
