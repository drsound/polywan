#!/bin/bash
# S11 q1: each VPN configuration in three arms: without PolyWAN (baseline),
# PolyWAN 2.0.0, and layout H emulated with the candidate (A) route manager;
# arms with PolyWAN in both start orders (PolyWAN first, VPN first).
#   CFGS="..."  configurations to run (default: all that this host supports)
#   ARMS="none 20 H"
# Per cell: main's defaults and choice before and after, every table, rule,
# chain, address, conntrack entry and resolver file (snapshots), PolyWAN's
# readiness, the VPN's transport per uplink, router-local and forwarded
# marker flows of both families, one DNS lookup, then the VPN stopped and the
# state after. The administrator's masquerade on tunnel devices is installed
# in every arm (the router case without it is q2's).
set -u
. "$(dirname "$0")/s11lib.sh"
header
DCO=no; modinfo ovpn >/dev/null 2>&1 && openvpn --version | grep -q '^OpenVPN 2\.[7-9]' && DCO=yes
NODCO=; [ "$DCO" = yes ] && NODCO=--disable-dco
ALL="ovpn-rg ovpn-def1 ovpn-def1-ipv6 ovpn-rg-ipv6 ovpn-local ovpn-noexec ovpn6-outer ovpn-tap oc-m0 oc-m100 nm-emul ppp"
[ "$DCO" = yes ] && ALL="$ALL dco-rg dco-def1"
CFGS=${CFGS:-$ALL}
ARMS=${ARMS:-"none 20 H"}
echo "# DCO available: $DCO; configurations: $CFGS; arms: $ARMS"

# cfg_info CFG: "families-in-tunnel-by-default families-by-specific-routes metrics servers"
#   D4/D6: a /0 of that family through the tunnel; S4/S6: specific routes (INV-1)
cfg_info() {
  case $1 in
    ovpn-rg|dco-rg|ovpn-tap) echo "D4 - 100/101 ovpn" ;;
    ovpn-def1|dco-def1) echo "- S4 100/101 ovpn" ;;
    ovpn-def1-ipv6) echo "- S4S6 100/101 ovpn" ;;
    ovpn-rg-ipv6|ovpn6-outer) echo "D4 S6 100/101 ovpn" ;;
    ovpn-local) echo "D4 - 100/101 ovpn" ;;
    ovpn-noexec) echo "- - 100/101 ovpn" ;;
    oc-m0) echo "D4D6 - 0/10 oc" ;;
    oc-m100) echo "D4D6 - 100/101 oc" ;;
    nm-emul) echo "D4D6 - 100/101 ovpn" ;;
    ppp) echo "D4D6 - 100/101 ppp" ;;
  esac
}
vpn_up() { # vpn_up CFG
  case $1 in
    ovpn-rg) ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --redirect-gateway ;;
    dco-rg) ovpn_client c --remote $VPN4 1194 udp4 --dev ovpn0 --dev-type tun --redirect-gateway ;;
    ovpn-def1) ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --redirect-gateway def1 ;;
    dco-def1) ovpn_client c --remote $VPN4 1194 udp4 --dev ovpn0 --dev-type tun --redirect-gateway def1 ;;
    ovpn-def1-ipv6) ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --redirect-gateway def1 ipv6 ;;
    ovpn-rg-ipv6) ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --redirect-gateway ipv6 ;;
    ovpn-local) ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --redirect-gateway local ;;
    ovpn-noexec) ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --redirect-gateway def1 --route-noexec ;;
    ovpn6-outer) ovpn_client c $NODCO --remote $VPN6 1195 udp6 --dev tun0 --redirect-gateway ipv6 ;;
    ovpn-tap) ovpn_client c $NODCO --remote $VPN4 1196 udp4 --dev tap0 --dev-type tap --redirect-gateway ;;
    oc-m0|oc-m100) oc_client ;;
    nm-emul) # NetworkManager's routes for a full-tunnel VPN (nm-vpn-connection.c), emulated:
      # the plugin's tunnel without routes, then a /0 per family at metric 50 and the
      # host route to the server through the parent's gateway, as NetworkManager adds them.
      ovpn_client c $NODCO --remote $VPN4 1194 udp4 --dev tun0 --route-noexec || return 1
      local gw4 gw6
      gw4=$(nsr ip -4 addr show tun0 | awk '/inet /{split($2,a,"/"); split(a[1],o,"."); print o[1]"."o[2]"."o[3]".1"}')
      gw6=$(nsr ip -6 addr show tun0 scope global | awk '/inet6 /{split($2,a,"/"); sub(/::[0-9a-f]+$/,"::1",a[1]); print a[1]}')
      nsr ip route add $VPN4/32 via 192.0.2.1 dev wana metric 50 proto static
      nsr ip route add default via "$gw4" dev tun0 metric 50 proto static
      nsr ip -6 route add default via "$gw6" dev tun0 metric 50 proto static ;;
    ppp) # A PPP-based VPN (L2TP, SSTP) emulated: its manager's host route to the server, then pppd.
      nsr ip route add $VPN4/32 via 192.0.2.1 dev wana metric 50 proto static
      ppp_client 50 ;;
  esac
}
vpn_down() {
  case $1 in
    oc-*) oc_client_stop ;;
    ppp) ppp_client_stop; nsr ip route del $VPN4/32 dev wana 2>/dev/null ;;
    nm-emul) nsr ip route del default dev tun0 2>/dev/null; nsr ip -6 route del default dev tun0 2>/dev/null
             nsr ip route del $VPN4/32 dev wana 2>/dev/null; ovpn_client_stop c ;;
    *) ovpn_client_stop c ;;
  esac
  sleep 1
}
vpn_dev() { case $1 in oc-*) echo tunoc ;; ppp) echo ppp0 ;; ovpn-tap) echo tap0 ;; dco-*) echo ovpn0 ;; *) echo tun0 ;; esac; }
servers_up() {
  case $1 in
    oc-*) oc_server ;;
    ppp) ppp_server ;;
    *) ovpn_server ;;
  esac
}
adm_nat() { # adm_nat ARM: the administrator's masquerade on tunnel devices (router case), and on
  # the uplinks too without PolyWAN (a plain router's NAT; PolyWAN translates on them otherwise)
  local up=; [ "$1" = none ] && up='
    iifname "lan" oifname { "wana", "wanb" } masquerade'
  nsr nft -f - <<EOF
table inet s11adm {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    iifname "lan" oifname { "tun*", "tap*", "ppp*", "ovpn*" } masquerade$up
  }
}
EOF
}
transport_where() { # where the VPN's transport left: "a=N b=N v=N"
  local k=$1
  echo "a=$(cnt a "$k") b=$(cnt b "$k") v=$(cnt v "$k")"
}
dns_check() { # dns_check LABEL EXPECTED_POINTS
  obs_reset
  nsr $S6TOOL resolve s11.test --server 8.8.8.8 > "$RUN/dns.json" 2>&1
  local ok; ok=$(python3 -c 'import json,sys; print("ok" if json.load(open(sys.argv[1])).get("ok") else "fail")' "$RUN/dns.json" 2>/dev/null || echo fail)
  assert_eq "$1 router DNS (resolv.conf: 8.8.8.8)" "$ok $(dns_seen)" "$2"
}

# expectations by arm: tunnel families by default route and by specific routes
want() { # want ARM FAM: expectation of an unmatched new flow of family FAM
  local arm=$1 f=$2 info d s
  info=$(cfg_info "$CFG"); d=$(echo "$info" | awk '{print $1}'); s=$(echo "$info" | awk '{print $2}')
  if [[ "$s" == *S$f* ]]; then echo "ok via=v"; return; fi   # INV-1 (and Hs: the default stage)
  if [[ "$d" == *D$f* ]]; then
    case $arm in
      none|H|Hs) echo "ok via=v" ;;
      20) echo "any via=a|b" ;;   # PH-1's prediction: the /0 in main is ignored
    esac
    return
  fi
  echo "ok via=uplink"
}

cell() { # cell ARM ORDER
  local arm=$1 order=$2 dev k info
  CASE="$CFG/$arm-$order"
  echo
  echo "=== $CFG arm $arm order $order ($(cfg_info "$CFG"))"
  info=$(cfg_info "$CFG")
  MA=${info##* } ; MA=$(echo "$info" | awk '{print $3}'); MB=${MA#*/}; MA=${MA%/*}
  k=$(echo "$info" | awk '{print $4}'); [ "$CFG" = ovpn6-outer ] && k=ovpn6
  MA=$MA MB=$MB s11_up
  servers_up "$CFG"
  adm_nat "$arm"
  dev=$(vpn_dev "$CFG")
  snap before
  start_pw() {
    case $arm in
      20) pw_config; pw_start ;;
      H) h_install 1; fd_start A ;;
      Hs) SPLIT=1 h_install 1; fd_start A --split ;;
    esac
  }
  if [ "$arm" != none ] && [ "$order" = pwfirst ]; then start_pw; fi
  if ! vpn_up "$CFG"; then
    inconclusive "$CASE VPN up" "the VPN did not come up (see the log in the snapshot)"
    cp "$RUN"/ovpnc-c.log "$RUN"/oc/client.log "$RUN"/ppp-client.log "$SNAPDIR/$CASE/" 2>/dev/null
    s11_down; return
  fi
  if [ "$arm" != none ] && [ "$order" = vpnfirst ]; then start_pw; fi
  sleep 2
  snap up
  note "$CASE device" "$dev kind $(nsr ip -d -j link show "$dev" 2>/dev/null | python3 -c 'import json,sys; l=json.load(sys.stdin)[0]; li=l.get("linkinfo") or {}; print(((li.get("info_data") or {}).get("type")) or li.get("info_kind") or l.get("link_type"))' 2>/dev/null)"
  [ "$arm" = 20 ] && note "$CASE polywan" "$(pw_status | grep -iE 'ipv4|ipv6|ready|active' | tr -s ' ' | tr '\n' ';' | cut -c1-600)"
  [[ "$arm" == H* ]] && note "$CASE route manager" "$(tr '\n' ';' < "$RUN/fd.log" | cut -c1-600) table: v4 $(fd_table 4) v6 $(fd_table 6)"
  obs_reset
  local f
  for f in 4 6; do
    local d; d=$([ "$f" = 6 ] && echo $T6 || echo $T4)
    local w; w=$(want "$arm" "$f")
    [ "$arm" = 20 ] && [[ "$w" == any* ]] && w="obs via=a|b"
    expect "$CASE router v$f" r "$w" "$d"
    expect "$CASE client v$f" c "$w" "$d"
  done
  # The VPN's transport while the flows ran (idle transports send nothing).
  local tw; tw=$(transport_where "$k")
  note "$CASE transport ($k, during the flows)" "$tw"
  # Only an arm that routes traffic into the tunnel makes an idle transport speak.
  if [[ "$(want "$arm" 4) $(want "$arm" 6)" == *via=v* ]]; then
    assert_re "$CASE transport on an uplink, never in the tunnel" "$tw" "(a=[1-9][0-9]* b=[0-9]+|a=[0-9]+ b=[1-9][0-9]*) v=0"
  else
    assert_re "$CASE transport never in the tunnel (the arm sends nothing into it)" "$tw" " v=0$"
  fi
  local dnsw; case $(want "$arm" 4) in *via=v) dnsw="ok v" ;; *) dnsw="ok a|b" ;; esac
  obs_reset
  nsr $S6TOOL resolve s11.test --server 8.8.8.8 > "$RUN/dns.json" 2>&1
  local dok; dok=$(python3 -c 'import json,sys; print("ok" if json.load(open(sys.argv[1])).get("ok") else "fail")' "$RUN/dns.json" 2>/dev/null || echo fail)
  if [ "$dnsw" = "ok v" ]; then assert_eq "$CASE router DNS to 8.8.8.8" "$dok $(dns_seen)" "ok v"
  else assert_re "$CASE router DNS to 8.8.8.8" "$dok $(dns_seen)" "^ok (a|b)$"; fi
  if [ "$arm" != none ]; then
    # What PolyWAN must keep: inbound on each uplink answered through it, bound sources, policies.
    expect "$CASE inbound to the router" i "ok via=arrival" 192.0.2.2 198.51.100.2 2001:db8:a::2 2001:db8:b::2 --pool in --port 7
    expect "$CASE router bound to a" r "ok via=a" $T4 --src 192.0.2.2
    expect "$CASE router bound to b6" r "ok via=b" $T6 --src 2001:db8:b::2
    expect "$CASE policy udp -> b (client)" c "ok via=b" $T4 $T6 --pool pb --proto udp
    expect "$CASE policy tcp -> b (client)" c "ok via=b" $T4 $T6 --pool pk --proto tcp
  fi
  vpn_down "$CFG"
  sleep 1
  snap down
  local ra rb
  ra=$(main_default_of 4)
  note "$CASE after the VPN stopped" "main v4 $ra v6 $(main_default_of 6)"
  [[ "$arm" == H* ]] && assert_eq "$CASE foreign table empty after the VPN stopped" "$(nsr ip -4 route show table $TF | wc -l) $(nsr ip -6 route show table $TF | wc -l)" "0 0"
  [ "$arm" = 20 ] && note "$CASE polywan after" "$(pw_status | grep -iE 'ready|active' | tr -s ' ' | tr '\n' ';' | cut -c1-400)"
  flows_out "$CASE after" "ok via=uplink" "ok via=uplink" 4
  fd_stop; pw_stop
  s11_down
}

for CFG in $CFGS; do
  for arm in $ARMS; do
    if [ "$arm" = none ]; then cell none - ; else cell "$arm" pwfirst; cell "$arm" vpnfirst; fi
  done
done
summary
