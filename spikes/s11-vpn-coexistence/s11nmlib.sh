# S11 helpers on the NetworkManager VM itself (a host with two uplinks, eth0
# and eth1, both managed by NetworkManager): layout H emulated as in
# s11lib.sh's h_install, with this machine's addresses, the candidate's route
# manager, and a kill switch reduced to what the NM cells need. Sourced by
# commands that t6-nm.sh runs over SSH; requires root.
P=s11vm
S11_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$S11_DIR/s11lib.sh"
nsr() { "$@"; }                           # this machine is the router
sysctls() { shift; local kv; for kv in "$@"; do sysctl -qw "$kv"; done; }
declare -A IFACE=([1]=eth0 [2]=eth1)
declare -A GW4=([1]=10.211.1.1 [2]=10.211.2.1)
declare -A SRC4=([1]=10.211.1.10 [2]=10.211.2.10)
declare -A GW6=([1]=fe80::be24:11ff:fe51:1101 [2]=fe80::be24:11ff:fe51:1102)
declare -A SRC6=([1]=2001:db8:211:1:be24:11ff:fe51:1201 [2]=2001:db8:211:2:be24:11ff:fe51:1202)
RUN=/run/s11vm
mkdir -p "$RUN"
BIN=/root/s11/bin
TF=$((T + 200))

vm_fd_start() { # vm_fd_start MODE [OPTIONS]
  : > "$RUN/fd.log"
  setsid python3 "$S11_DIR/s11fd.py" --mode "$1" --table "$TF" --uplinks eth0,eth1 --overlays "${FD_OVERLAYS:-}" --log "$RUN/fd.log" "${@:2}" \
    </dev/null >/dev/null 2>&1 &
  echo $! > "$RUN/fd.pid"
  sleep 0.5
}
vm_fd_stop() { [ -f "$RUN/fd.pid" ] && kill "$(cat "$RUN/fd.pid")" 2>/dev/null; rm -f "$RUN/fd.pid"; return 0; }

# PolyWAN 2.0.0 on the host: two uplinks, no NAT, a dummy downlink (2.0 requires one).
vm_pw_start() {
  mkdir -p "$RUN/pw" && chmod 700 "$RUN/pw"
  cat > "$RUN/pw/config.toml" <<EOF
state_dir = "$RUN/pw/state"

[routing]
fwmark_mask = $MASK
on_shutdown = "cleanup"

# 2.0 has no host mode: a dummy downlink stands for it (2.1's host mode needs none).
[[downlink]]
interface = "s11lan"

[[uplink]]
id = 1
name = "a"
interface = "eth0"
priority = 1
[uplink.ipv4]
[uplink.ipv6]
nat = "none"

[[uplink]]
id = 2
name = "b"
interface = "eth1"
priority = 1
[uplink.ipv4]
[uplink.ipv6]
nat = "none"

[health]
interval = "1s"
timeout = "400ms"
attempts = 2
required_reachable = 1
fall = 2
rise = 2
[health.ipv4]
targets = ["icmp:1.1.1.1", "icmp:8.8.8.8", "icmp:9.9.9.9"]
[health.ipv6]
targets = ["icmp:2606:4700:4700::1111", "icmp:2001:4860:4860::8888", "icmp:2620:fe::fe"]

[api]
socket = "$RUN/pw/api.sock"
status_socket = "$RUN/pw/status.sock"
group = "root"
EOF
  ip link show s11lan >/dev/null 2>&1 || { ip link add s11lan type dummy; ip link set s11lan up; ip addr add 10.99.0.1/24 dev s11lan; ip addr add fd00:99::1/64 dev s11lan; }
  : > "$RUN/pw/daemon.log"
  setsid "$BIN/polywan" --lock "$RUN/pw/lock" run --config "$RUN/pw/config.toml" </dev/null >> "$RUN/pw/daemon.log" 2>&1 &
  echo $! > "$RUN/pw/pid"
  local i
  for i in $(seq 1 150); do
    kill -0 "$(cat "$RUN/pw/pid")" 2>/dev/null || { echo "polywan exited: $(tail -3 "$RUN/pw/daemon.log" | tr '\n' ' ')"; return 1; }
    ip -4 route show table "$T" | grep -q default && ip -6 route show table "$T" | grep -q default && { echo "polywan started ($((i / 10)) s)"; return 0; }
    sleep 0.1
  done
  echo "polywan: no balancing route after 15 s: $("$BIN/polywan" status --socket "$RUN/pw/status.sock" 2>&1 | tr '\n' ' ' | cut -c1-300)"
}
vm_pw_stop() {
  local p; p=$(cat "$RUN/pw/pid" 2>/dev/null) || return 0
  kill "$p" 2>/dev/null; local i; for i in $(seq 1 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
  rm -f "$RUN/pw/pid"
}
vm_pw_status() { "$BIN/polywan" status --socket "$RUN/pw/status.sock" 2>&1; }

# vm_h_install: layout H with the candidate's stage (s11lib.sh's h_install, this host).
vm_h_install() { h_install 1; }
vm_h_remove() { h_remove; }

# Kill switch, reduced: on the uplinks, only replies of connections whose path
# value is that uplink's, probes, declared transports (WireGuard 0xca6c),
# ND/RS/MLD, DHCP and related ICMP errors leave; anything else is rejected in
# output and dropped in postrouting (counted).
vm_ks_install() {
  nft -f - <<EOF
table inet s11ks {
  counter rejected {}
  chain guard {
    oifname != { "eth0", "eth1" } return
    ct direction reply oifname "eth0" ct mark & $MASK == $(enc 1) return
    ct direction reply oifname "eth1" ct mark & $MASK == $(enc 2) return
    meta mark & $CLASS == $(enc 0x40) return
    meta mark & 0x00ffffff == 0xca6c return
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } return
    udp sport 68 udp dport 67 return
    udp sport 546 udp dport 547 return
    ct state related meta l4proto { icmp, ipv6-icmp } return
    counter name rejected
    meta l4proto tcp reject with tcp reset
    reject with icmpx admin-prohibited
  }
  chain out {
    type filter hook output priority 0; policy accept;
    jump guard
  }
  chain post {
    type filter hook postrouting priority 0; policy accept;
    oifname != { "eth0", "eth1" } return
    ct direction reply oifname "eth0" ct mark & $MASK == $(enc 1) return
    ct direction reply oifname "eth1" ct mark & $MASK == $(enc 2) return
    meta mark & $CLASS == $(enc 0x40) return
    meta mark & 0x00ffffff == 0xca6c return
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } return
    udp sport 68 udp dport 67 return
    udp sport 546 udp dport 547 return
    ct state related meta l4proto { icmp, ipv6-icmp } return
    counter name rejected drop
  }
}
EOF
}
vm_ks_remove() { nft delete table inet s11ks 2>/dev/null; return 0; }
vm_ks_rejected() { nft -j list counter inet s11ks rejected 2>/dev/null | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])' 2>/dev/null || echo 0; }

vm_snap() { # vm_snap DIR: rules, routes, links, ruleset, resolver state, NM state
  mkdir -p "$1"
  ip -4 rule > "$1/rules4"; ip -6 rule > "$1/rules6"
  ip -4 route show table all > "$1/routes4"; ip -6 route show table all > "$1/routes6"
  ip -d addr > "$1/addresses"; nft list ruleset > "$1/ruleset"
  nmcli -t device > "$1/nmcli-device"; nmcli -t connection show --active > "$1/nmcli-active"
  resolvectl status > "$1/resolvectl" 2>&1; cp /etc/resolv.conf "$1/resolv.conf" 2>/dev/null
  conntrack -L > "$1/conntrack" 2>&1
  wg show all > "$1/wg" 2>&1
  [ -f "$RUN/fd.log" ] && cp "$RUN/fd.log" "$1/fd.log"
  [ -f "$RUN/pw/pid" ] && vm_pw_status > "$1/polywan-status" 2>&1
  return 0
}
