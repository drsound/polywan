#!/bin/bash
# S11 q4: a disposable Tailscale exit node in its own namespace, reaching the
# internet through the NetworkManager fixture's inet namespace (s11n-i, which
# must be up) and its confined egress. Enrolled with the spike's ephemeral,
# tagged key; advertises itself as an exit node.
#   s11exit.sh up | down | ip
set -u
NS=s11x
BIN=${S6BIN:-/root/spikes/s6a/bin}
RUN=/run/s11x
KEY=${TSKEY:-/root/spikes/s11/ts.key}
ts() { ip netns exec $NS "$BIN/tailscale" --socket=$RUN/sock "$@"; }
case ${1:-} in
  up)
    ip netns add $NS; ip -n $NS link set lo up
    ip link add exit netns $NS type veth peer name px netns s11n-i
    ip -n $NS link set exit up; ip -n s11n-i link set px up
    ip -n $NS addr add 198.18.9.2/30 dev exit; ip -n s11n-i addr add 198.18.9.1/30 dev px
    ip -n $NS route add default via 198.18.9.1
    ip netns exec $NS sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
    mkdir -p $RUN /etc/netns/$NS && chmod 700 $RUN
    echo "nameserver 1.0.0.1" > /etc/netns/$NS/resolv.conf
    ip netns exec $NS env DBUS_SYSTEM_BUS_ADDRESS=unix:path=$RUN/no-dbus TS_DEBUG_FIREWALL_MODE=nftables \
      setsid "$BIN/tailscaled" --statedir=$RUN --socket=$RUN/sock --tun=tailscale0 --port=41642 --no-logs-no-support \
      </dev/null > $RUN/log 2>&1 &
    for i in $(seq 1 50); do [ -S $RUN/sock ] && break; sleep 0.2; done
    ts up --authkey="file:$KEY" --hostname=s11-exit --advertise-exit-node --accept-dns=false --timeout=60s 2>&1 | grep -vi authkey | tail -2
    ts ip -4 ;;
  down)
    ts logout >/dev/null 2>&1
    ip netns pids $NS 2>/dev/null | xargs -r kill; sleep 1
    ip netns del $NS 2>/dev/null; rm -rf $RUN /etc/netns/$NS ;;
  ip) ts ip -4 ;;
  *) echo "usage: $0 up | down | ip"; exit 2 ;;
esac
