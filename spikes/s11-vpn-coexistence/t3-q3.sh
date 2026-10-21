#!/bin/bash
# S11 q3: the diagnostics prototype (s11diag.py) in the router's namespace,
# on layout H, for each case and control; every finding is asserted present
# where it applies and absent in the controls. Device states are built
# directly (routes and rules as the managers install them, recorded in q1 and
# t6-nm.sh), with a real OpenVPN tunnel where a tun device is needed.
set -u
. "$(dirname "$0")/s11lib.sh"
header
NODCO=; modinfo ovpn >/dev/null 2>&1 && openvpn --version | grep -q '^OpenVPN 2\.[7-9]' && NODCO=--disable-dco
diag() { nsr python3 "$S11_DIR/s11diag.py" --base "$B" --mask "$MASK" --uplinks wana,wanb "$@"; }
has() { # has LABEL PATTERN [diag options]: the finding is present
  local d; d=$(diag "${@:3}")
  if echo "$d" | grep -qE "$2"; then echo "  PASS [$1] $(echo "$d" | grep -E "$2" | head -1)"; PASSES=$((PASSES + 1))
  else echo "  FAIL [$1] /$2/ not in: $(echo "$d" | tr '\n' '|')"; FAILS=$((FAILS + 1)); fi
}
hasnot() { # hasnot LABEL PATTERN [diag options]: silent
  local d; d=$(diag "${@:3}")
  if echo "$d" | grep -qE "$2"; then echo "  FAIL [$1] unexpected: $(echo "$d" | grep -E "$2" | tr '\n' '|')"; FAILS=$((FAILS + 1))
  else echo "  PASS [$1] silent ($(echo "$d" | tr '\n' '|' | cut -c1-200))"; PASSES=$((PASSES + 1)); fi
}

CASE=q3; echo; echo "=== controls: layout H, uplinks only"
s11_up; ovpn_server; h_install 1
hasnot "uplinks only: nothing" "^(D[1-4])"
nsr ip link add s11br0 type bridge; nsr ip link set s11br0 up; nsr ip addr add 10.66.0.1/24 dev s11br0
hasnot "a bridge without a default: nothing" "^D"
nsr ip link del s11br0

echo; echo "=== D3: a VPN-type default (NetworkManager's routes on an OpenVPN tunnel)"
ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --route-noexec >/dev/null
nsr ip route add $VPN4/32 via 192.0.2.1 dev wana metric 50
nsr ip route add default dev tun0 metric 50; nsr ip -6 route add default dev tun0 metric 50
has "D3 used v4" "^D3 v4 tun0: .* is used for traffic that reaches the default stage"
has "D3 used v6" "^D3 v6 tun0: .* is used"
has "D3 refused under the kill switch" "^D3 v4 tun0: .* is not used: the kill switch is on" --killswitch
hasnot "D3 silent when tun0 is a declared overlay" "^D3 v4" --overlays tun0
nsr ip route del default dev tun0; nsr ip route add default dev tun0 metric 200
has "I3: a VPN-type default main does not select" "^I3 v4 tun0: .*metric 200.* not main's choice"
hasnot "D3 silent then" "^D3 v4"
nsr ip route del default dev tun0; nsr ip -6 route del default dev tun0
echo; echo "=== I2: OpenVPN def1 routes (INV-1)"
nsr ip route add 0.0.0.0/1 dev tun0; nsr ip route add 128.0.0.0/1 dev tun0
has "I2 def1" "^I2 v4 main: routes 0.0.0.0/1 128.0.0.0/1"
nsr ip route del 0.0.0.0/1 dev tun0; nsr ip route del 128.0.0.0/1 dev tun0
nsr ip -6 route add 2000::/4 dev tun0; nsr ip -6 route add 3000::/4 dev tun0
has "I2 OpenVPN redirect-gateway ipv6" "^I2 v6 main: routes 2000::/4 3000::/4"
nsr ip -6 route del 2000::/4 dev tun0; nsr ip -6 route del 3000::/4 dev tun0
hasnot "I2 silent for ordinary specific routes" "^I2"
ovpn_client_stop c; nsr ip route del $VPN4/32 dev wana 2>/dev/null

echo; echo "=== D3: non-VPN defaults are ignored and reported"
nsr ip route add default via 100.127.0.1 dev wanx metric 10
has "D3 undeclared Ethernet (veth)" "^D3 v4 wanx: .*\(veth\) is ignored: wanx is not an uplink"
nsr ip route del default dev wanx
nsr ip route add default via 10.1.0.254 dev lan metric 10
has "D3 a LAN router (the downlink)" "^D3 v4 lan: .* is ignored"
nsr ip route del default dev lan
nsr ip route add default dev wanc metric 10
has "D3 a GRE device" "^D3 v4 wanc: .*\(gre\) is ignored"
nsr ip route del default dev wanc
nsr ip route add default dev lo metric 100 2>/dev/null
hasnot "D3 silent for lo" "^D3 v4 lo"
nsr ip route del default dev lo 2>/dev/null

echo; echo "=== D3: a ppp line"
ppp_server; nsr ip route add $VPN4/32 via 192.0.2.1 dev wana metric 50; ppp_client 50 >/dev/null
has "D3 ppp: wording, provenance unknown" "^D3 v4 ppp0: .*a PPP device \(VPN provenance unknown: a dial-up line or a PPP-based VPN\), is used"
ppp_client_stop; nsr ip route del $VPN4/32 dev wana 2>/dev/null

echo; echo "=== D1: NetworkManager WireGuard automatic mode (rules as NetworkManager 1.52 installed them in t6-nm.sh)"
nsr ip link add wgnm type wireguard; nsr ip link set wgnm up
nsr ip route add default dev wgnm table 52310; nsr ip -6 route add default dev wgnm table 52310
nsr ip rule add pref 31238 table main suppress_prefixlength 0; nsr ip rule add pref 31239 not fwmark 0xcc56 table 52310
nsr ip -6 rule add pref 31238 table main suppress_prefixlength 0; nsr ip -6 rule add pref 31239 not fwmark 0xcc56 table 52310
has "D1 unreachable rule with the nmcli remedy" "^D1 v4 rule 31239: lookup 52310 .* nmcli connection modify"
has "D1 v6" "^D1 v6 rule 31239"
nsr ip rule del pref 31238; nsr ip rule del pref 31239; nsr ip -6 rule del pref 31238; nsr ip -6 rule del pref 31239
nsr ip link del wgnm
echo; echo "=== D1 control: a declared overlay (table 51820, rules inside PolyWAN's range)"
FD_OVERLAYS=wg0; wg_overlay_up; h_overlay
hasnot "declared overlay: no D1, no D2, no D3" "^D[123]" --overlays wg0
hasnot "declared overlay: WireGuard's fwmark 0xca6c outside the field" "^D4" --overlays wg0
wg_overlay_down

echo; echo "=== D2: a foreign rule inside the range"
nsr ip rule add pref $((B + 150)) lookup 77
has "D2" "^D2 v4 rule $((B + 150))"
nsr ip rule del pref $((B + 150))

echo; echo "=== I1: an IPsec-style rule before B (table 220)"
nsr ip rule add pref 220 lookup 220; nsr ip route add 10.88.0.0/16 dev lan table 220
has "I1 table 220" "^I1 v4 rule 220: lookup 220"
nsr ip rule del pref 220

echo; echo "=== D4: mark writers"
nsr nft -f - <<'EOF'
table inet s11foreign {
  chain out {
    type route hook output priority -200; policy accept;
    udp dport 5555 meta mark set 0x1
    udp dport 5556 meta mark set meta mark & 0xff00ffff | 0x00010000
    udp dport 5557 meta mark set meta mark & 0x00ffffff | 0x00000100
  }
}
EOF
has "D4 an overwriting writer" "^D4 - inet s11foreign out handle [0-9]+: writes the packet mark"
local_count=$(diag | grep -c '^D4 - inet s11foreign')
assert_eq "D4 exactly the two writers that touch the field (0x1 overwrites all, 0xff00ffff keeps only part of 0xff000000)" "$local_count" 2
nsr nft delete table inet s11foreign
nsr ip link add wgx type wireguard; nsr wg set wgx fwmark 0x1000000
has "D4 WireGuard fwmark inside the field" "^D4 - wgx: WireGuard's fwmark 0x1000000 overlaps"
nsr ip link del wgx
hasnot "end: nothing left" "^D[1-4]"
h_remove; s11_down
summary
