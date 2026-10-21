#!/bin/bash
# t9 (S6a round 3, S-4): what PolyWAN can derive from an overlay's interface
# name alone, with derive/ (safe Rust, netlink and generic netlink), against
# live wg-quick and Tailscale configurations in the router namespace. No
# PolyWAN runs here: derivation is read-only. Needs $S6BIN/s6a-derive.
set -u
. "$(dirname "$0")/s6lib.sh"
. "$(dirname "$0")/r3lib.sh"
SNAPDIR=${SNAPDIR:-$OUT/snap-t9-$(uname -r)}
trap 'topo_down; r3_summary' EXIT
RIP4= RIP6= TIP4= TIP6=
r3_header

# dexpect LABEL IFNAME "key=value; ..." [--field-mask M]: value "null", or "~text" for a substring of the field.
dexpect() {
  local l=$1 ifn=$2 e=$3; shift 3
  local j
  j=$(nsr "$S6BIN/s6a-derive" "$ifn" "$@")
  echo "    $j"
  local r
  r=$(python3 -c 'import json,sys
d=json.loads(sys.argv[1]); bad=[]
for t in filter(None, (x.strip() for x in sys.argv[2].split(";"))):
    k,v=t.split("=",1)
    got=d.get(k)
    if v=="null": ok = got is None
    elif v.startswith("~"): ok = got is not None and v[1:].lower() in str(got).lower()
    else: ok = str(got) == v
    if not ok: bad.append("%s=%r" % (k, got))
print(" ".join(bad) or "ok")' "$j" "$e")
  assert_eq "$l" "$r" ok
}

wg_variant() { # wg_variant TABLE_LINE FWMARK_LINE: rewrite the wg-quick file's interface section
  sed -i -e '/^Table = /d' -e '/^FwMark = /d' -e '/^ListenPort = /d' "$WG/wg0.conf"
  local extra="ListenPort = 51821"
  [ -n "$1" ] && extra="$extra\\n$1"
  [ -n "$2" ] && extra="$extra\\n$2"
  sed -i "s/^Address = .*/&\\n$extra/" "$WG/wg0.conf"
}

CASE=derive; echo; log "== $CASE"
base_up
wg_setup 4

log "-- wg-quick"
wg_variant "Table = 51820" "FwMark = 0xca6c"; wg_up
note "D1 main table" "$(nsr ip route show table main dev wg0 | tr '\n' ';')"
dexpect "D1 Table = 51820, FwMark = 0xca6c (a connected /24 in main too)" wg0 "kind=wireguard; transport_mark=0xca6c; transport_mask=0xffffff; table=51820; error=null"
# Derivation again once the overlay rules PolyWAN would install exist (their mark equals the table number: 0xca6c = 51820).
ov_add P 51820 $WG_SEL
dexpect "D1b the same, with PolyWAN's overlay rules installed" wg0 "kind=wireguard; transport_mark=0xca6c; table=51820; error=null"
nsr ip route add 203.0.113.0/24 via 192.0.2.1 dev wana table 51820
dexpect "D12 table 51820 also routing through an uplink" wg0 "kind=wireguard; error=~other interfaces"
nsr ip route del 203.0.113.0/24 via 192.0.2.1 dev wana table 51820
# The same through a next-hop object, dumped without inline next-hop attributes.
nsr sysctl -qw net.ipv4.nexthop_compat_mode=0
nsr ip nexthop add id 9 via 192.0.2.1 dev wana
nsr ip route add 203.0.113.0/24 nhid 9 table 51820
note "D12b table 51820" "$(nsr ip route show table 51820 | tr '\n' ';')"
dexpect "D12b table 51820 also routing through a next-hop object" wg0 "kind=wireguard; error=~cannot be established"
nsr ip route del 203.0.113.0/24 table 51820; nsr ip nexthop del id 9
nsr sysctl -qw net.ipv4.nexthop_compat_mode=1
for f in 4 6; do nsr ip -$f rule del pref $OV_BYPASS; nsr ip -$f rule del pref $OV_DEFAULT; done
snap wg-quick
wg_down
wg_variant "" ""; wg_up
note "D2 automatic mode rules" "$(nsr ip rule | grep -v -e 'lookup local' -e '^3276[67]' | tr -s '\t ' ' ' | tr '\n' ';')"
dexpect "D2 automatic mode" wg0 "kind=wireguard; error=~automatic"
wg_down
wg_variant "Table = off" "FwMark = 0xca6c"; wg_up
dexpect "D3 Table = off" wg0 "kind=wireguard; error=~no table other than main"
wg_down
wg_variant "Table = 51820" ""; wg_up
dexpect "D4 no FwMark" wg0 "kind=wireguard; error=~no fwmark"
wg_down
wg_variant "Table = 51820" "FwMark = 0x1000ca6c"; wg_up
dexpect "D5 FwMark inside PolyWAN's field" wg0 "kind=wireguard; error=~overlaps"
wg_down

log "-- Tailscale"
hs_start
ts_bring_up --advertise-routes=10.1.0.0/24,fd00:1::/64
dexpect "D6 Tailscale, no exit node" tailscale0 "kind=tailscale; transport_mark=0x80000; transport_mask=0xff0000; table=52; error=null"
dexpect "D7 Tailscale with 2.0's default field 0x00ff0000" tailscale0 "kind=tailscale; error=~overlaps" --field-mask 0x00ff0000
CASE=derive ox_enable
dexpect "D8 Tailscale using an exit node" tailscale0 "kind=tailscale; transport_mark=0x80000; transport_mask=0xff0000; table=52; error=null"
snap tailscale

log "-- other interfaces"
ip -n "$P-r" tuntap add dev tun9 mode tun
ip -n "$P-r" link set tun9 up
ip -n "$P-r" route add 198.18.200.0/24 dev tun9 table 77
nsr ip rule add pref 900 lookup 77
dexpect "D9 a tun device that is not Tailscale (OpenVPN-like), its rule at 900" tun9 "kind=tun; error=~signature"
nsr ip rule del pref 900 lookup 77
nsr ip rule add pref 7000 lookup 77
dexpect "D9b the same tun, its rule at 7000 (after Tailscale's rules)" tun9 "kind=tun; error=~signature"
snap other
dexpect "D10 a veth (not an overlay)" wana "error=~not a supported overlay"
dexpect "D11 no such interface" nosuch0 "error=~no such interface"
