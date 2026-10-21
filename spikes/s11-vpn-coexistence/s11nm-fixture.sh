#!/bin/bash
# S11: the network around a separate NetworkManager VM. The VM's two NICs sit
# on internal bridges that end, on this host, in two NICs given by MAC; each
# is moved into a provider namespace at once (never configured in the root
# namespace). Providers serve DHCPv4 and Router Advertisements (dnsmasq) and
# route to the internet namespace, which holds the targets, the VPN servers
# (vpn, wgsrv: as in s11lib.sh) and the only way out: a veth to the root
# namespace, masqueraded twice (here and in the root namespace's s11_egress
# table), IPv4 only, private and documentation destinations refused.
#
#   s11nm-fixture.sh up MAC_A MAC_B VM_MAC_A VM_MAC_B | down | check
#
# NM VM (DHCP reservations): 10.211.1.10 on A, 10.211.2.10 on B; SLAAC in
# 2001:db8:211:1::/64 and 2001:db8:211:2::/64. Providers 10.211.k.1, inet
# 198.18.k.1 on the core links as in lib/netns.sh.
set -u
P=s11n RUN=/run/s11n
. "$(dirname "$0")/s11lib.sh"
EG=s11e0                      # root side of the egress veth
EGNET=172.31.211              # .1 root, .2 inet
SAVED=/root/spikes/s11/forwarding.saved
REFUSED="0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4"
# REFUSED_EXTRA: more refused ranges, given at run time (the hosting site's own public
# addresses). PREFLIGHT_DSTS: sacrificial destinations inside refused ranges that no
# real host answers, for the preflight.
PREFLIGHT_DSTS=${PREFLIGHT_DSTS:-"10.255.255.1 198.51.100.254"}

if_of_mac() { ip -o link | awk -v m="$1" 'tolower($0) ~ m {sub(":","",$2); sub("@.*","",$2); print $2}' | head -1; }

# The confined egress, one table for every fixture veth (s11e*): no input to the root
# namespace from them (either family), no IPv6 forwarding, sources only the fixture's
# 172.31.211.0/24, refused destinations (private, documentation, multicast, class E and
# $REFUSED_EXTRA, the hosting site's own public addresses) dropped and counted, only eth0 as
# exit, replies only to connections the fixture opened, and an un-masqueraded fixture
# source after NAT dropped; nothing else on the host is filtered.
egress_table() {
  cat <<EOT
table inet s11_egress {
  set refused { type ipv4_addr; flags interval; elements = { $REFUSED${REFUSED_EXTRA:+, $REFUSED_EXTRA} } }
  counter input {}
  counter v6 {}
  counter spoof {}
  counter refused {}
  counter out {}
  counter other {}
  counter inbound {}
  counter unmasq {}
  chain s11input {
    type filter hook input priority filter; policy accept;
    iifname "s11e*" counter name input drop
  }
  chain s11fwd {
    type filter hook forward priority filter; policy accept;
    iifname "s11e*" meta nfproto ipv6 counter name v6 drop
    iifname "s11e*" ip saddr != 172.31.211.0/24 counter name spoof drop
    iifname "s11e*" ip daddr @refused counter name refused drop
    iifname "s11e*" oifname "eth0" counter name out accept
    iifname "s11e*" counter name other drop
    oifname "s11e*" ct direction reply ct state established,related accept
    oifname "s11e*" counter name inbound drop
  }
  chain s11nat {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" ip saddr 172.31.211.0/24 masquerade
  }
  chain s11check {
    type filter hook postrouting priority 300; policy accept;
    oifname "eth0" ip saddr 172.31.211.0/24 counter name unmasq drop
  }
}
EOT
}
egress_up() {
  [ -f "$SAVED" ] || sysctl -a 2>/dev/null | grep -E '^net\.ipv4\.(ip_forward|conf\..*\.(forwarding|accept_redirects)) ' > "$SAVED"
  ip link add "$EG" type veth peer name eg netns "$P-i"
  ip addr add "$EGNET.1/30" dev "$EG"
  ip link set "$EG" up
  ip -n "$P-i" addr add "$EGNET.2/30" dev eg
  ip -n "$P-i" link set eg up
  ip -n "$P-i" route add default via "$EGNET.1"
  nft -f - <<EOF
$(egress_table)
EOF
  # Forwarding only once the table that confines it is in place.
  nft list table inet s11_egress >/dev/null 2>&1 || { echo "s11_egress not loaded: forwarding left off"; return 1; }
  sysctl -qw net.ipv4.ip_forward=1
  # Only eth0 and the veth need forwarding; ip_forward set every interface's value.
  local c
  for c in /proc/sys/net/ipv4/conf/*/forwarding; do
    case $c in */eth0/*|*/$EG/*|*/all/*|*/default/*) ;; *) echo 0 > "$c" ;; esac
  done
  nsi nft -f - <<'EOF'
table ip s11egnat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "eg" masquerade
  }
}
EOF
}
egress_down() {
  sysctl -qw net.ipv4.ip_forward=0          # forwarding off before the guard goes
  nft delete table inet s11_egress 2>/dev/null
  ip link del "$EG" 2>/dev/null
  if [ -f "$SAVED" ]; then
    local k v
    grep ip_forward "$SAVED" | while read -r k _ v; do sysctl -qw "$k=$v"; done
    grep -v ip_forward "$SAVED" | while read -r k _ v; do [ -e "/proc/sys/${k//.//}" ] && sysctl -qw "$k=$v"; done
    rm -f "$SAVED"
  fi
  return 0
}

provider_up() { # provider_up LETTER K MAC VM_MAC
  local n=$1 k=$2 mac=$3 vmmac=$4 ifc
  ifc=$(if_of_mac "$mac")
  [ -n "$ifc" ] || { echo "no interface with MAC $mac"; return 1; }
  ip link set "$ifc" down
  ip link set "$ifc" netns "$P-$n"
  ip -n "$P-$n" link set "$ifc" name cust
  ip -n "$P-$n" link set cust up
  ip -n "$P-$n" addr add "10.211.$k.1/24" dev cust
  ip -n "$P-$n" addr add "2001:db8:211:$k::1/64" dev cust
  ip -n "$P-i" route add "10.211.$k.0/24" via "198.18.$k.2"
  ip -n "$P-i" -6 route add "2001:db8:211:$k::/64" via "2001:db8:ff0$k::2"
  nsp "$n" dnsmasq --conf-file=/dev/null -k --no-resolv --no-hosts -u root -g root --port=0 \
    --interface=cust --bind-interfaces --dhcp-range=10.211.$k.100,10.211.$k.150,10m \
    --dhcp-host="$vmmac,10.211.$k.10" --dhcp-option=option:dns-server,8.8.8.8 \
    --enable-ra --dhcp-range=2001:db8:211:$k::,ra-only,64,10m --ra-param=cust,10,600 \
    --dhcp-leasefile="$RUN/leases-$n" --pid-file="$RUN/dnsmasq-$n.pid" --log-dhcp --log-facility="$RUN/dnsmasq-$n.log" &
}

up() {
  mkdir -p "$RUN" "$SNAPDIR" && chmod 700 "$RUN"
  local n
  for n in a b i v w; do
    ip netns add "$P-$n"
    ip -n "$P-$n" link set lo up
    sysctls "$P-$n" net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
      net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0 \
      net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0
  done
  veth "$P-a" core "$P-i" pa
  veth "$P-b" core "$P-i" pb
  veth "$P-v" core "$P-i" pv
  veth "$P-w" core "$P-i" pw
  local spec ns k
  for spec in a:1 b:2 v:7 w:4; do
    ns=${spec%:*} k=${spec#*:}
    ip -n "$P-$ns" addr add "198.18.$k.2/30" dev core
    ip -n "$P-$ns" addr add "2001:db8:ff0$k::2/64" dev core
    ip -n "$P-$ns" route add default via "198.18.$k.1"
    ip -n "$P-$ns" -6 route add default via "2001:db8:ff0$k::1"
    ip -n "$P-i" addr add "198.18.$k.1/30" dev "p$ns"
    ip -n "$P-i" addr add "2001:db8:ff0$k::1/64" dev "p$ns"
  done
  for n in v w; do
    nsp "$n" nft -f - <<'EOF'
table inet s11nat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "core" masquerade
  }
}
EOF
  done
  # inet: AnyIP targets (never routed out: the egress refuses 198.18.0.0/15), servers.
  ip -n "$P-i" route add local 198.18.100.0/24 dev lo
  ip -n "$P-i" -6 route add local 2001:db8:100::/64 dev lo
  nsi sysctl -qw net.ipv6.ip_nonlocal_bind=1
  nsi $PEER serve >/dev/null 2>&1 &
  # IPv6 probe targets inside (the egress is IPv4 only) and a DNS server for the VPNs' pushes.
  ip -n "$P-i" link add tg type dummy; ip -n "$P-i" link set tg up
  for a in 2606:4700:4700::1111 2001:4860:4860::8888 2620:fe::fe; do ip -n "$P-i" addr add "$a/128" dev tg; done
  ip -n "$P-i" addr add 198.18.100.53/32 dev tg
  nsi dnsmasq --conf-file=/dev/null -k --no-resolv --no-hosts -u root -g root --port=53 --listen-address=198.18.100.53 --bind-interfaces \
    --address=/s11.test/198.18.100.10 --address=/s11.test/2001:db8:100::10 --pid-file="$RUN/dns-i.pid" --log-queries --log-facility="$RUN/dns-i.log" </dev/null >/dev/null 2>&1 &
  nsi nft -f - <<'EOF'
table inet s11redir {
  chain pre {
    type nat hook prerouting priority dstnat; policy accept;
    meta l4proto { tcp, udp } th dport 20000-39999 redirect to :7
  }
}
EOF
  egress_up || return 1
  provider_up a 1 "$1" "$3"
  provider_up b 2 "$2" "$4"
  obs_nft 'iifname != "cust" return' | nsp a nft -f -
  obs_nft 'iifname != "cust" return' | nsp b nft -f -
  obs_nft 'iifname { "core", "lo" } return' | nsp v nft -f -
  ovpn_server
  oc_server
  echo "fixture up: $(ip netns list | grep -c "^$P-") namespaces; egress $(nft list table ip s11_egress >/dev/null && echo ok)"
}

down() {
  local n
  for n in a b i v w; do ip netns pids "$P-$n" 2>/dev/null | xargs -r kill 2>/dev/null; done
  sleep 0.5
  for n in a b i v w; do ip netns pids "$P-$n" 2>/dev/null | xargs -r kill -9 2>/dev/null; ip netns del "$P-$n" 2>/dev/null; done
  egress_down
  rm -rf "$RUN" "/run/$P-ocserv"
  echo "fixture down"
}

check() { # escape counters (must stay 0: unmasq, spoof, other, inbound, v6) and rejection counters
  nft -j list counters table inet s11_egress 2>/dev/null | python3 -c 'import json,sys
c={o["counter"]["name"]:o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o}
print(" ".join("%s=%d" % (k, c[k]) for k in ("unmasq", "spoof", "other", "inbound", "v6", "input", "refused", "out")))'
}
preflight() { # the guard proven with sacrificial destinations inside refused ranges (no real host)
  local d; for d in $PREFLIGHT_DSTS; do nsi ping -c1 -W1 "$d" >/dev/null 2>&1; done
  nsi timeout 2 bash -c "</dev/tcp/$EGNET.1/22" 2>/dev/null && echo "preflight: root input reachable!"
  echo "preflight: $(check)"
}

case ${1:-} in
  up) shift; up "$@" ;;
  down) down ;;
  check) check ;;
  preflight) preflight ;;
  gate) # exit 0 only if every escape counter was read and is zero (missing or malformed evidence fails)
    c=$(check); echo "$c"
    for k in unmasq spoof other inbound v6; do echo " $c " | grep -qE " $k=0 " || exit 1; done; exit 0 ;;
  swap) # replace the running table atomically with this script's version
    { echo "delete table ip s11_egress"; egress_table; } | nft -f - && echo swapped ;;
  *) echo "usage: $0 up MAC_A MAC_B VM_MAC_A VM_MAC_B | down | check"; exit 2 ;;
esac
