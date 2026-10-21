# S8a helpers: the S7 setup (lib/netns.sh topology, layout H) with S2's
# refined mark lifecycle chains, shape (S) of the flow offload (a flowtable
# and one admission rule owned by PolyWAN), device variants and per-flow,
# per-direction egress evidence that does not depend on the hooks the fast
# path skips. Sourced by the tN scripts; requires root.
#
#  client --LANIF-- router --wana (id 1)-- provA --\
#                          --wanb (id 2)-- provB ---- inet: servers on 198.18.100.0/24,
#                          --wanc (id 3)== provC --/        2001:db8:100::/64 (port 7)
#                          --wanx-- leak (OS default route with the best metric)
#
# Variants (s8_up VARIANT): veth (as above), bridge (the LAN is br-lan over
# the port "lan"), vlan (uplink b is wanb.100 over wanb, provider b's
# cust.100 over cust), pppoe (uplink c is a PPPoE session "wanc" over "ulc",
# the provider's pppoe-server answering on its "ulc"), bridge-pppoe (both:
# DIRECT in both directions on 7.1), vlan-pppoe (S8b G0: the PPPoE session
# "wanc" over the VLAN "ulc.100" over "ulc", the provider's pppoe-server
# answering on its "ulc.100": the usual stack of fibre providers). The bridge variants have a second port
# "lan2" to the client's "lanb" (a second radio of the same LAN: the client
# can move to it keeping its MAC address).
# ELIG: the devices eligible for admission (both interfaces of a connection
# must be in it); DOWNS: the downlinks (connections between two downlinks are
# eligible with field 0). The GRE uplink c of the veth variant is listed in
# the flowtable but not eligible (the negative case of q2).

P=${P:-s8}
RUN=${RUN:-/run/s8}
S8_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../s7-local-selectors/s7lib.sh
. "$S8_DIR/../s7-local-selectors/s7lib.sh"
# shellcheck source=../s2-mark-lifecycle/s2lib.sh
. "$S8_DIR/../s2-mark-lifecycle/s2lib.sh"
LOGS=$RUN/logs
LANIF=lan
VARIANT=veth
ELIG="lan, wana, wanb"
DOWNS=lan

revision() {
  sed 's/^/# revision: /' "$S8_DIR/REVISION" 2>/dev/null || echo "# revision: REVISION file missing"
  echo "# kernel $(uname -r), $(nft --version), $(ip -V)"
}
san() { echo "${1//[.-]/_}"; }   # device name -> nft identifier

# ------------------------------------------------------------- topology
# Move every global address (and fe80::1 where present) of OLD to NEW in NS.
move_addrs() {
  local ns=$1 old=$2 new=$3 a
  for a in $(ip -n "$ns" -o addr show dev "$old" | awk '$3 == "inet" || $3 == "inet6" { print $4 }'); do
    case $a in fe80::1/*) ;; fe80:*) continue ;; esac
    ip -n "$ns" addr del "$a" dev "$old"
    ip -n "$ns" addr add "$a" dev "$new" nodad 2>/dev/null || ip -n "$ns" addr add "$a" dev "$new"
  done
}
pppoe_up() {
  local d=$RUN/ppp
  mkdir -p "$d"
  printf 'noauth\nnodefaultroute\nnoipdefault\n+ipv6\nlcp-echo-interval 1\nlcp-echo-failure 3\n' >"$d/server-options"
  modprobe pppoe
  # The GRE uplink of netns.sh is replaced by the PPPoE session over the same veth.
  nsr ip link del wanc; nsp C ip link del tun
  nsr ip addr flush dev ulc; nsp C ip addr flush dev ulc
  nsr ip route del default dev wanc metric 1026 2>/dev/null || true
  nsr ip -6 route del default dev wanc metric 1026 2>/dev/null || true
  local pl=ulc
  if [ "$VARIANT" = vlan-pppoe ]; then
    pl=ulc.100
    nsr ip link add link ulc name ulc.100 type vlan id 100; nsr ip link set ulc.100 up
    nsp C ip link add link ulc name ulc.100 type vlan id 100; nsp C ip link set ulc.100 up
  fi
  nsp C pppoe-server -I $pl -L 203.0.113.1 -R 203.0.113.2 -N 1 -O "$d/server-options" -F >"$d/server.log" 2>&1 &
  sleep 0.5
  nsr pppd plugin pppoe.so nic-$pl noauth nodetach ifname wanc noipdefault nodefaultroute +ipv6 user s8 \
    lcp-echo-interval 1 lcp-echo-failure 3 >"$d/client.log" 2>&1 &
  local i
  for i in $(seq 1 50); do nsr ip -4 addr show dev wanc 2>/dev/null | grep -q 203.0.113.2 && break; sleep 0.2; done
  local pif
  pif=$(nsp C ip -o link show type ppp | awk -F': ' '{ print $2; exit }')
  nsr ip addr add 2001:db8:c::2/64 dev wanc nodad; nsr ip addr add fe80::2/64 dev wanc nodad
  nsp C ip addr add 2001:db8:c::1/64 dev "$pif" nodad; nsp C ip addr add fe80::1/64 dev "$pif" nodad
  nsp C ip route replace 203.0.113.0/24 dev "$pif"; nsp C ip -6 route replace 2001:db8:c::/48 dev "$pif"
  nsr ip route add default dev wanc metric 1026; nsr ip -6 route add default via fe80::1 dev wanc metric 1026
  sysctls "$P-r" net.ipv4.conf.wanc.rp_filter=2 net.ipv4.conf.wanc.src_valid_mark=1
}
pppoe_down() { pkill -f "pppd plugin pppoe.so nic-ulc" 2>/dev/null; pkill -f "pppoe-server -I ulc" 2>/dev/null; true; }   # also ulc.100

s8_up() { # s8_up VARIANT
  VARIANT=$1
  mkdir -p "$LOGS"; chmod 755 "$RUN"
  install -m 644 "$S8_DIR/../lib/peer.py" "$S8_DIR/../s7-local-selectors/s7sock.py" "$S8_DIR/s8push.py" "$RUN/"
  pppoe_down
  topo_up
  LANIF=lan; IFACE[2]=wanb
  case $VARIANT in
    bridge|bridge-pppoe)
      nsr ip link add br-lan type bridge stp_state 0 forward_delay 0
      nsr ip link set br-lan up
      move_addrs "$P-r" lan br-lan
      nsr ip link set br-lan address 02:5e:00:00:02:01   # distinct from the port's, to tell them apart
      nsr ip link set lan master br-lan
      veth "$P-c" lanb "$P-r" lan2
      nsr ip link set lan2 master br-lan
      LANIF=br-lan
      ;;
    vlan)
      nsr ip link add link wanb name wanb.100 type vlan id 100; nsr ip link set wanb.100 up
      nsp b ip link add link cust name cust.100 type vlan id 100; nsp b ip link set cust.100 up
      move_addrs "$P-r" wanb wanb.100; move_addrs "$P-b" cust cust.100
      nsr ip route replace default via 198.51.100.1 dev wanb.100 metric 1025
      nsr ip -6 route replace default via fe80::1 dev wanb.100 metric 1025
      sysctls "$P-r" net.ipv4.conf.wanb/100.rp_filter=2 net.ipv4.conf.wanb/100.src_valid_mark=1
      IFACE[2]=wanb.100
      ;;
  esac
  ELIG="$LANIF, wana, ${IFACE[2]}"; DOWNS=$LANIF
  case $VARIANT in
    pppoe|bridge-pppoe|vlan-pppoe)
      pppoe_up; ELIG="$ELIG, wanc"
      # The client's veth hands the router CHECKSUM_PARTIAL packets; the
      # DIRECT fast path (7.1) sends them PPPoE-encapsulated on the lower veth
      # still partial, and the provider's user-space pppoe-server relays them
      # without completing the checksum. A real NIC completes it (hardware or
      # skb_csum_hwoffload_help): the client computes its checksums itself.
      nsc ethtool -K lan tx off >/dev/null
      [ "$VARIANT" = pppoe ] || nsc ethtool -K lanb tx off >/dev/null
      ;;
  esac
  nsr sysctl -qw net.netfilter.nf_conntrack_acct=1
  for f in 4 6; do layout_h "$f"; done
  s8_nft
  s8_portfwd
  nsc python3 "$RUN/peer.py" serve >/dev/null 2>&1 &
  nsi python3 "$RUN/s8push.py" serve >/dev/null 2>&1 &
  sleep 0.5
}
s8_down() { obs "leak sink, packets received over the whole run (v4 v6): $(leaks 2>/dev/null)"; pppoe_down; topo_down; }

# The 2.0 lifecycle (S2's refined chains) on the variant's interface names,
# with the assignments of the uplink ids IDS (default "1 2 3").
# NONAT6=1: the LAN prefix 2001:db8:1::/64 is not masqueraded (q3).
s8_nft() {
  { echo "add table inet fault_tolerant_router"; echo "delete table inet fault_tolerant_router"
    s2_nft_text ${1:-1 2 3} | sed "s/iifname \"lan\"/iifname \"$LANIF\"/" |
      awk -v x="${NONAT6:-0}" '{ print } x == 1 && /type nat hook postrouting/ { print "    ip6 saddr 2001:db8:1::/64 return" }'; } | nsr nft -f -
}
# Administrator's port forwarding through every uplink: router:8007 -> client:7 (TCP and UDP).
s8_portfwd() {
  local ups="\"${IFACE[1]}\", \"${IFACE[2]}\", \"${IFACE[3]}\""
  nsr nft delete table inet admin 2>/dev/null
  nsr nft -f - <<EOF
table inet admin {
  chain portfwd {
    type nat hook prerouting priority -100; policy accept;
    iifname { $ups } meta nfproto ipv4 meta l4proto { tcp, udp } th dport 8007 dnat ip to 10.1.0.2:7
    iifname { $ups } meta nfproto ipv6 meta l4proto { tcp, udp } th dport 8007 dnat ip6 to [fd00:1::2]:7
  }
}
EOF
}

# ------------------------------------------------------------- shape (S)
# ft_up DEVICES [IDS]: the flowtable over DEVICES (comma-separated, none:
# no flowtable) and the admission rules for the uplink path ids IDS (default
# "1 2 3") at the last forward priority. The same chain counts every
# forwarded packet of a flow under observation before admission: that is the
# slow path (set fw). Admission: established TCP or UDP; only by an
# original-direction packet (the kernel computes the other direction's route
# with the admitting packet's input interface as output interface,
# nft_flow_route, so a reply admitting would pin the original direction to
# the reply's ingress, past a newer route elsewhere); both interfaces
# eligible (FT_ELIG, default ELIG); an uplink's path value in the conntrack
# field, or field 0 between two downlinks (FT_DOWN, default DOWNS); and
# evidence that both directions reached the end of postrouting since the
# last re-creation, along the interfaces the flowtable will use: established
# packets of the original direction leaving the admitting packet's output
# interface, coming from its input interface, and of the reply direction the
# other way round (sets so_<in>_{4,6}{tcp,udp} and sr_<in>_..., one per input
# interface, family, direction and protocol, so that the evidence proves the
# ordered interface pair: the admitting packet going I -> O needs the
# original direction recorded from I towards O and the reply direction from
# O towards I; keyed by the connection's original tuple, addresses and
# ports from conntrack, so that NAT does not change them between forward and
# the end of postrouting, and the output interface of the recorded packet;
# emptied with the table). Declared with an explicit `type` and five
# components: nft (1.0.6 to 1.1.7 and git master) refuses conntrack ports
# with `typeof` on 1.0.6, and encodes at most five component types, so six
# or more crash or mis-list; the protocol is therefore in the set's name.
# The reply's output interface makes the reverse route the flowtable
# synthesises leave through the interface forwarding actually used (an
# inbound connection whose replies follow another program's main-table route
# elsewhere is not admitted); it does not compare next hops. The reply's
# input interface makes the reply direction's flowtable entry, keyed by that
# interface, carry only replies whose kind already passed the forward rules
# there (round 4 review: replies seen arriving through b must not admit a
# fast path for replies arriving through a).
# Variants kept to reproduce what earlier rules let through: FT_SEEN=0 no
# evidence, FT_EVID=r2 round 2's evidence (keyed by conntrack id alone, any
# state), FT_EVID=addr the final evidence without the ports (connections
# between the same addresses share it), FT_EVID=nopart the final key in sets
# not partitioned by input interface (replies seen arriving elsewhere count),
# FT_ANYDIR=1 either direction admits. FT_EVFAIL=1 (S8b Q6) puts every
# evidence update in its own leaf chain followed by an update-failure
# counter (evf_<iif>_<fam><proto><o|r>); FT_SETSIZE overrides the evidence
# sets' size (65536). FT_COUNTER=0 drops the
# flowtable's counter flag, FT_PRIO overrides the priority. FT_DIAG=0 (S8b's
# timed runs) leaves out the diagnostic slow-path set fw and its update: the
# rules a daemon would install, with no verdict changed. FT_DIAG=ext (G0
# part 4) keeps s8ft as with FT_DIAG=0 and counts the slow path in a
# separate table s8diag (its own forward chain), so S8a's checks still read
# slow_o and slow_r against the production rules.
FT_PRIO=${FT_PRIO:-2147483647}
FT_SEEN=${FT_SEEN:-1}
FT_EVID=${FT_EVID:-full}
FT_COUNTER=${FT_COUNTER:-1}
FT_ANYDIR=${FT_ANYDIR:-0}
FT_DIAG=${FT_DIAG:-1}
qlist() { echo "\"${1//, /\", \"}\""; }   # "a, b" -> "\"a\", \"b\""
evtype() { [ "$1" = 4 ] && echo "ipv4_addr . ipv4_addr" || echo "ipv6_addr . ipv6_addr"; }
evkey() { # evkey FAM IF: the evidence key, with IF the interface (iif or oif)
  local a; [ "$1" = 4 ] && a=ip || a=ip6
  if [ "$FT_EVID" = addr ]; then echo "ct original $a saddr . ct original $a daddr . $2"
  else echo "ct original $a saddr . ct original $a daddr . ct original proto-src . ct original proto-dst . $2"; fi
}
evports() { [ "$FT_EVID" = addr ] || echo " . inet_service . inet_service"; }
ft_text() { # ft_text DEVICES [IDS]: the s8ft table on stdout
  local devs=$1 ids=${2:-1 2 3} vals="" id f
  for id in $ids; do vals="${vals:+$vals, }$(enc "$id")"; done
  local el dn base="ct state established meta l4proto { tcp, udp }"
  [ "$FT_ANYDIR" = 1 ] || base="$base ct direction original"
  el=$(qlist "${FT_ELIG:-$ELIG}"); dn=$(qlist "${FT_DOWN:-$DOWNS}")
  local up="iifname { $el } oifname { $el } ct mark & $MASK { $vals }" down="iifname { $dn } oifname { $dn } ct mark & $MASK == 0"
  # E: every device that can be an end of an admitted pair, one per word.
  local E i o fl el_w dn_w
  el_w=" ${FT_ELIG:-$ELIG} "; el_w=${el_w//,/}; dn_w=" ${FT_DOWN:-$DOWNS} "; dn_w=${dn_w//,/}
  E=$(echo $el_w $dn_w | tr ' ' '\n' | awk '!s[$0]++' | tr '\n' ' ')
  inw() { case "$2" in *" $1 "*) return 0 ;; esac; return 1; }   # inw WORD " LIST "
  # sp DEV: the evidence sets' partition for an input interface (FT_EVID=nopart: one for all)
  sp() { [ "$FT_EVID" = nopart ] && echo all || san "$1"; }
  local SP; [ "$FT_EVID" = nopart ] && SP=all || SP=$E
  echo "table inet s8ft {"
  [ "$devs" = none ] || printf '  flowtable ft {\n    hook ingress priority 0; devices = { %s };%s\n  }\n' "$devs" "$( [ "$FT_COUNTER" = 1 ] && echo " counter;")"
  [ "$FT_DIAG" != 1 ] || echo "  set fw { type inet_proto . inet_service . inet_service; flags dynamic; counter; size 4096; }"
  if [ "$FT_SEEN" = 1 ] && [ "$FT_EVID" = r2 ]; then
    echo "  set seen_o { typeof ct id; flags dynamic, timeout; timeout 30s; size 65536; }"
    echo "  set seen_r { typeof ct id; flags dynamic, timeout; timeout 30s; size 65536; }"
  elif [ "$FT_SEEN" = 1 ]; then
    for i in $SP; do for f in 4 6; do for pr in tcp udp; do
      echo "  set so_$(sp "$i")_$f$pr { type $(evtype $f)$(evports) . iface_index; flags dynamic, timeout; timeout 30s; size ${FT_SETSIZE:-65536}; }"
      echo "  set sr_$(sp "$i")_$f$pr { type $(evtype $f)$(evports) . iface_index; flags dynamic, timeout; timeout 30s; size ${FT_SETSIZE:-65536}; }"
    done; done; done
  fi
  echo "  chain admit {"
  echo "    type filter hook forward priority $FT_PRIO; policy accept;"
  [ "$FT_DIAG" != 1 ] || echo "    update @fw { meta l4proto . th sport . th dport }"
  if [ "$devs" != none ]; then
    if [ "$FT_SEEN" = 0 ]; then
      echo "    $base $up flow add @ft"
      echo "    $base $down flow add @ft"
    elif [ "$FT_EVID" = r2 ]; then
      echo "    $base $up ct id @seen_o ct id @seen_r flow add @ft"
      echo "    $base $down ct id @seen_o ct id @seen_r flow add @ft"
    else
      local pb="ct state established"; [ "$FT_ANYDIR" = 1 ] || pb="$pb ct direction original"
      echo "    $pb meta l4proto { tcp, udp } iifname vmap { $(for i in $E; do printf '"%s" : jump a_%s, ' "$i" "$(san "$i")"; done | sed 's/, $//') }"
    fi
  fi
  echo "  }"
  if [ "$devs" != none ] && [ "$FT_SEEN" = 1 ] && [ "$FT_EVID" != r2 ]; then
    # Admission by an original-direction packet going I -> O: the original
    # evidence recorded from I towards O, the reply evidence recorded from O
    # towards I (the input interface is the set, the output one in the key).
    for i in $E; do
      fl=""
      for o in $E; do
        [ "$o" = "$i" ] && continue
        { inw "$i" "$el_w" && inw "$o" "$el_w"; } || { inw "$i" "$dn_w" && inw "$o" "$dn_w"; } || continue
        fl="${fl:+$fl, }\"$o\" : jump a_$(san "$i")_$(san "$o")"
        echo "  chain a_$(san "$i")_$(san "$o") {"
        for f in 4 6; do for pr in tcp udp; do
          local ev="$(evkey $f oif) @so_$(sp "$i")_$f$pr $(evkey $f iif) @sr_$(sp "$o")_$f$pr flow add @ft"
          inw "$i" "$el_w" && inw "$o" "$el_w" && echo "    meta l4proto $pr ct mark & $MASK { $vals } $ev"
          inw "$i" "$dn_w" && inw "$o" "$dn_w" && echo "    meta l4proto $pr ct mark & $MASK == 0 $ev"
        done; done
        echo "  }"
      done
      echo "  chain a_$(san "$i") {"
      [ -z "$fl" ] || echo "    oifname vmap { $fl }"
      echo "  }"
    done
  fi
  if [ "$FT_SEEN" = 1 ]; then
    echo "  chain seen {"
    echo "    type filter hook postrouting priority 2147483647; policy accept;"
    if [ "$FT_EVID" = r2 ]; then
      echo "    meta l4proto { tcp, udp } oifname { $el } ct mark & $MASK { 0x00000000, $vals } ct direction original update @seen_o { ct id }"
      echo "    meta l4proto { tcp, udp } oifname { $el } ct mark & $MASK { 0x00000000, $vals } ct direction reply update @seen_r { ct id }"
    else
      # Forwarded packets only: postrouting has no input interface for local
      # ones. Recorded in the sets of the packet's input interface.
      echo "    ct state established meta l4proto { tcp, udp } oifname { $(for i in $E; do printf '"%s", ' "$i"; done | sed 's/, $//') } ct mark & $MASK { 0x00000000, $vals } iifname vmap { $(for i in $E; do printf '"%s" : jump r_%s, ' "$i" "$(san "$i")"; done | sed 's/, $//') }"
    fi
    echo "  }"
    if [ "$FT_EVID" != r2 ] && [ "${FT_EVFAIL:-0}" = 1 ]; then
      # S8b Q6: each update in its own leaf chain, dispatched by family,
      # protocol and direction; a failed update (full set, allocation)
      # ends its rule with NFT_BREAK and reaches the update-failure counter
      for i in $E; do
        echo "  chain r_$(san "$i") {"
        for f in 4 6; do for pr in tcp udp; do for dr in original reply; do
          echo "    meta nfproto ipv$f meta l4proto $pr ct direction $dr jump e_$(san "$i")_$f$pr${dr:0:1}"
        done; done; done
        echo "  }"
        for f in 4 6; do for pr in tcp udp; do for dr in original reply; do
          local sn; [ "$dr" = original ] && sn=so || sn=sr
          echo "  counter evf_$(san "$i")_$f$pr${dr:0:1} {}"
          echo "  chain e_$(san "$i")_$f$pr${dr:0:1} {"
          echo "    update @${sn}_$(sp "$i")_$f$pr { $(evkey $f oif) } return"
          echo "    counter name evf_$(san "$i")_$f$pr${dr:0:1}"
          echo "  }"
        done; done; done
      done
    elif [ "$FT_EVID" != r2 ]; then
      for i in $E; do
        echo "  chain r_$(san "$i") {"
        for f in 4 6; do for pr in tcp udp; do
          echo "    meta l4proto $pr ct direction original update @so_$(sp "$i")_$f$pr { $(evkey $f oif) }"
          echo "    meta l4proto $pr ct direction reply update @sr_$(sp "$i")_$f$pr { $(evkey $f oif) }"
        done; done
        echo "  }"
      done
    fi
  fi
  echo "}"
}
# ft_up generates the table once and keeps the text: a retirement then costs
# what nft costs, as for a daemon with a prepared transaction, not the
# shell's generation (hundreds of subshells for the partitioned sets).
ft_up() {
  nsr nft delete table inet s8ft 2>/dev/null; FT_TEXT=$(ft_text "$@"); printf '%s\n' "$FT_TEXT" | nsr nft -f -; FT_ARGS=("$@")
  [ "$FT_DIAG" != ext ] || nsr nft -f - <<EOT
add table inet s8diag
delete table inet s8diag
table inet s8diag {
  set fw { type inet_proto . inet_service . inet_service; flags dynamic; counter; size 4096; }
  chain c { type filter hook forward priority $FT_PRIO; policy accept; update @fw { meta l4proto . th sport . th dport }; }
}
EOT
}
FWT() { [ "$FT_DIAG" = ext ] && echo s8diag || echo s8ft; }
# ft_recreate: the retirement. FT_RETIRE=table (default, S8a): the same
# table deleted and re-created in one transaction (every flowtable entry is
# released, the conntrack entries stay); FT_RETIRE=replace (S8b): ft_replace.
FT_RETIRE=${FT_RETIRE:-table}
ft_recreate() {
  if [ "$FT_RETIRE" = replace ]; then ft_replace
  else printf 'delete table inet s8ft\n%s\n' "$FT_TEXT" | nsr nft -f -; fi
}
# ft_replace: the retirement as a daemon would send it inside its own table
# (S8b): the offload objects replaced in one transaction without deleting
# the table. Every chain is flushed first, so no rule still refers to a
# chain, set or flowtable (a chain referenced by a jump cannot be deleted,
# nf_tables_delchain); then the chains, the sets and the flowtable are
# deleted, and FT_TEXT adds everything back, objects before the rules that
# refer to them. Sets are replaced, never flushed: a flush walks the set
# while the dataplane can still insert (S8b plan). G0's concurrent-insertion
# test: FT_KEEPSETS=1 keeps the sets and their evidence (the control),
# FT_EXTRA is more ruleset text committed in the same transaction.
# FT_LIGHT=1 (S8b Q5 exploration, the review's variant L): the chains and the
# rules that refer to no set and no flowtable (dispatch) stay; only the
# chains whose rules refer to a set or to the flowtable are flushed, the
# sets and the flowtable replaced, and those chains' rules added back in
# order, in the same transaction.
ft_replace() { ft_replace_text | nsr nft -f -; }
ft_replace_text() { # the transaction ft_replace sends, on stdout (S8b Q4 prepares it once)
  local chains sets c s
  if [ "${FT_LIGHT:-0}" = 1 ]; then
    printf '%s\n' "$FT_TEXT" | awk -v keep="${FT_KEEPSETS:-0}" '
      /^  chain / { c = $2; n[c] = 0; order[++nc] = c; next }
      c != "" && /^  }$/ { c = ""; next }
      c != "" { r = $0; sub(/^ +/, "", r); if (r ~ /type .* hook /) next; body[c, ++n[c]] = r; if (r ~ /@/) ref[c] = 1; next }
      /^  flowtable ft/ { ft = 1 }
      ft { fl = fl $0 "\n"; if ($0 ~ /^  }$/) ft = 0; next }
      /^  set / { sets = sets $0 "\n"; sn[++ns] = $2 }
      END {
        for (i = 1; i <= nc; i++) if (ref[order[i]]) print "flush chain inet s8ft " order[i]
        if (keep != 1) for (i = 1; i <= ns; i++) print "delete set inet s8ft " sn[i]
        if (fl != "") print "delete flowtable inet s8ft ft"
        printf "table inet s8ft {\n%s%s}\n", fl, (keep != 1 ? sets : "")
        for (i = 1; i <= nc; i++) if (ref[order[i]]) for (k = 1; k <= n[order[i]]; k++) print "add rule inet s8ft " order[i] " " body[order[i], k]
      }'
    [ -z "${FT_EXTRA:-}" ] || printf '%s\n' "$FT_EXTRA"
    return
  fi
  chains=$(printf '%s\n' "$FT_TEXT" | awk '/^  chain /{print $2}')
  sets=$(printf '%s\n' "$FT_TEXT" | awk '/^  set /{print $2}')
  { for c in $chains; do echo "flush chain inet s8ft $c"; done
    for c in $chains; do echo "delete chain inet s8ft $c"; done
    [ "${FT_KEEPSETS:-0}" = 1 ] || for s in $sets; do echo "delete set inet s8ft $s"; done
    printf '%s\n' "$FT_TEXT" | grep -q '^  flowtable ft' && echo "delete flowtable inet s8ft ft"
    printf '%s\n' "$FT_TEXT"
    [ -z "${FT_EXTRA:-}" ] || printf '%s\n' "$FT_EXTRA"; }
}
ft_off() { nsr nft delete table inet s8ft 2>/dev/null; nsr nft delete table inet s8diag 2>/dev/null; true; }

# ------------------------------------------------------------- evidence
# A netdev egress chain on every router interface (EG_DEVS), each updating
# two sets keyed by protocol and ports: field empty (_z) and set (_m).
EG_DEVS=""
eg_up() {
  EG_DEVS=$(nsr ip -o link show | awk -F': ' '{ sub(/@.*/, "", $2); if ($2 != "lo") print $2 }' | tr '\n' ' ')
  local d s
  nsr nft delete table netdev s8eg 2>/dev/null
  {
    echo "table netdev s8eg {"
    for d in $EG_DEVS; do
      s=$(san "$d")
      echo "  set ${s}_z { type inet_proto . inet_service . inet_service; flags dynamic; counter; size 4096; }"
      echo "  set ${s}_m { type inet_proto . inet_service . inet_service; flags dynamic; counter; size 4096; }"
      echo "  chain e_$s {"
      echo "    type filter hook egress device \"$d\" priority 0; policy accept;"
      echo "    meta l4proto { tcp, udp } meta mark & $MASK == 0 update @${s}_z { meta l4proto . th sport . th dport }"
      echo "    meta l4proto { tcp, udp } meta mark & $MASK != 0 update @${s}_m { meta l4proto . th sport . th dport }"
      echo "  }"
    done
    echo "}"
  } | nsr nft -f -
}
# Provider and client side receive counters: frames of a flow arriving
# tagged / untagged / with a source MAC (for the VLAN, PPPoE and bridge
# checks of q1). rx_up NS DEV.
rx_up() {
  local ns=$1 dev=$2 s; s=$(san "$dev")
  ip netns exec "$P-$ns" nft -f - <<EOF
table netdev s8rx_$s {
  set f { type ether_addr . inet_service . inet_service; flags dynamic; counter; size 4096; }
  counter tagged {}
  counter pppoe {}
  counter pppip {}
  chain in {
    type filter hook ingress device "$dev" priority -500; policy accept;
    ether type 0x8100 counter name tagged
    ether type 0x8864 counter name pppoe
    ether type 0x8864 @ll,160,16 { 0x0021, 0x0057 } counter name pppip
    ether type { ip, ip6 } meta l4proto { tcp, udp } update @f { ether saddr . th sport . th dport }
  }
}
EOF
}
rx_flush() { ip netns exec "$P-$1" nft flush set netdev "s8rx_$(san "$2")" f; ip netns exec "$P-$1" nft reset counters table netdev "s8rx_$(san "$2")" >/dev/null; }
# rx NS DEV PORT: "MAC=packets ..." of the flow's untagged IP frames, plus tagged/pppoe totals
rx() {
  ip netns exec "$P-$1" nft -j list table netdev "s8rx_$(san "$2")" | python3 "$S8_DIR/s8eg.py" rx "$3"
}
# Snapshot reset: every egress set and the slow-path set are flushed (the
# counts read afterwards include everything since, transitions included).
ev_reset() {
  local d s
  for d in $EG_DEVS; do s=$(san "$d"); echo "flush set netdev s8eg ${s}_z"; echo "flush set netdev s8eg ${s}_m"; done | nsr nft -f -
  nsr nft flush set inet "$(FWT)" fw 2>/dev/null; true
}
# ev PORT: per-flow evidence since the last ev_reset, as words
#   o:DEV=z/m  r:DEV=z/m  egress per direction and device (o = original:
#              the client port is the source), z/m = field empty/set
#   slow_o=N slow_r=N   forwarded on the slow path (forward hook)
ev() {
  { nsr nft -j list table netdev s8eg; nsr nft -j list set inet "$(FWT)" fw 2>/dev/null; } | python3 "$S8_DIR/s8eg.py" eg "$1"
}
# ct_lines FAM PORT [PROTO DST DPORT]: the conntrack entries with this
# original source port (with PROTO, DST and DPORT also by protocol and
# original destination; not by source address: one client per family)
ct_lines() {
  if [ $# -ge 5 ]; then nsr conntrack -L -f "ipv$1" -p "$3" --sport "$2" --dst "$4" --dport "$5" -o id 2>/dev/null
  else { nsr conntrack -L -f "ipv$1" -p tcp --sport "$2" -o id; nsr conntrack -L -f "ipv$1" -p udp --sport "$2" -o id; } 2>/dev/null; fi
}
# ct_of FAM PORT [PROTO DST DPORT]: "offload=0|1 field=0xNN bytes=N id=N" of
# the flow's conntrack entry (ct_lines); "offload=ambiguous matches=N" when more than
# one entry matches (S8b: a port alone collided with background flows)
ct_of() {
  local l m n
  l=$(ct_lines "$@"); n=$(printf '%s\n' "$l" | grep -c .)
  [ "$n" -le 1 ] || { echo "offload=ambiguous matches=$n"; return; }
  m=$(echo "$l" | grep -o 'mark=[0-9]*' | cut -d= -f2)
  echo "offload=$(echo "$l" | grep -c OFFLOAD) field=$(printf '0x%x' $(( ${m:-0} >> SHIFT & 0xff ))) bytes=$(echo "$l" | grep -o 'bytes=[0-9]*' | awk -F= '{ s += $2 } END { print s + 0 }') id=$(echo "$l" | grep -o 'id=[0-9]*' | cut -d= -f2)"
}
# ct_rdst FAM PORT [PROTO DST DPORT]: the reply tuple's destination of the
# flow's entry (its NAT binding); empty when no entry or more than one matches
ct_rdst() {
  local l; l=$(ct_lines "$@")
  [ "$(printf '%s\n' "$l" | grep -c .)" = 1 ] && echo "$l" | grep -o 'dst=[^ ]*' | sed -n 2p | cut -d= -f2
}
unr_now() { # ICMP destination unreachables sent by the router so far
  if [ "$1" = 4 ]; then nsr awk '/^Icmp:/ { if (++n == 1) { for (i = 1; i <= NF; i++) if ($i == "OutDestUnreachs") k = i } else print $k }' /proc/net/snmp
  else nsr awk '$1 == "Icmp6OutDestUnreachs" { print $2 }' /proc/net/snmp6; fi
}

# ---------------------------------------------------------------- flows
# Each flow has a unique client port (FLOW_PORT); its log is $LOGS/NAME.log.
NEXT_PORT=41000
# flow_start NAME FAM KIND PROTO: KIND out (client -> internet server) or in
# (internet -> router's b address port 8007 -> client:7); PROTO tcp or udp.
flow_start() {
  local name=$1 f=$2 kind=$3 proto=$4 lg=$LOGS/$1.log ns dst mode extra=""
  NEXT_PORT=$((NEXT_PORT + 1)); FLOW_PORT=$NEXT_PORT
  rm -f "$lg" "$lg.ready"
  if [ "$kind" = out ]; then ns=c; next_dst; dst=$(dst "$f"); [ -z "${FLOW_SRC:-}" ] || extra="--src $FLOW_SRC"
  else ns=i; local u=${FLOW_IN_UPL:-2}   # inbound through uplink u (1 or 2)
       if [ "$f" = 4 ]; then dst=${SRC4[$u]}; extra="--src 198.18.$u.1"; else dst=${SRC6[$u]}; extra="--src 2001:db8:ff0$u::1"; fi
       extra="$extra --port 8007"; fi
  [ "$proto" = tcp ] && mode=tcplong || mode=udpconn
  nsp "$ns" python3 "$RUN/s7sock.py" "$mode" "$dst" --sport "$FLOW_PORT" $extra --period "${FLOW_PERIOD:-0.05}" --timeout 0.5 --log "$lg" --ready "$lg.ready" &
  local i
  for i in $(seq 1 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done
  FLOW_DST=$dst
}
# push_start NAME FAM PROTO: a client of s8push.py (port 9) that sends every
# FLOW_PERIOD and receives the server's own datagrams or lines.
push_start() {
  local name=$1 f=$2 lg=$LOGS/$1.log
  NEXT_PORT=$((NEXT_PORT + 1)); FLOW_PORT=$NEXT_PORT; rm -f "$lg" "$lg.ready"
  next_dst; FLOW_DST=$(dst "$f")
  nsc python3 "$RUN/s8push.py" client "$FLOW_DST" --proto "$3" --sport "$FLOW_PORT" --period "${FLOW_PERIOD:-0.05}" --log "$lg" --ready "$lg.ready" &
  local i; for i in $(seq 1 50); do [ -e "$lg.ready" ] && break; sleep 0.1; done
}
logpat() { printf '(s7sock|s8push)\\.py .*--log %s( |$)' "$(printf '%s' "$1" | sed 's/[][\.*^$+?(){}|]/\\&/g')"; }
s8_stop_log() { pkill -CONT -f "$(logpat "$1")"; pkill -TERM -f "$(logpat "$1")"; sleep 0.2; }
flow_stop() { s8_stop_log "$LOGS/$1.log"; true; }
# flow_end NAME PORT: stop the client and destroy the flow's sockets at both
# ends (client and internet namespaces), so that nothing of it is
# retransmitted while the next case reinstalls rules; then flush conntrack.
# Sockets of an ended flow are destroyed with ss -K. Kernels built without
# CONFIG_INET_DIAG_DESTROY (the Raspberry Pi's) ignore it: the sockets
# survive and their retransmissions leave after the next case has removed
# PolyWAN's rules, reaching the leak sink (S8b G0). Sockets still present
# after ss -K get their packets dropped at their own namespace's output
# until the end of the script (table s8gone, a set of ports). Only the
# flow's own conntrack entries are deleted (its port as original source or
# destination): flushing the whole table while another flow still runs
# recreates that flow as a new, unassigned connection, whose replies then
# follow the operating system's default route (seen on the slower Pi in q4:
# an inbound flow re-created on a removed uplink by the outbound flow's
# flush, its replies reaching the leak sink; S8b G0).
flow_end() {
  s8_stop_log "$LOGS/$1.log"
  local ns; for ns in c i; do
    nsp "$ns" ss -K "( sport = :$2 or dport = :$2 )" >/dev/null 2>&1
    if nsp "$ns" ss -Htan "( sport = :$2 or dport = :$2 )" | grep -q .; then
      nsp "$ns" nft list table inet s8gone >/dev/null 2>&1 || nsp "$ns" nft -f - <<EOT
table inet s8gone {
  set p { type inet_service; }
  chain o { type filter hook output priority -400; policy accept; tcp sport @p drop; tcp dport @p drop; }
}
EOT
      nsp "$ns" nft add element inet s8gone p "{ $2 }"
    fi
  done
  sleep 0.2
  local fam pr d; for fam in ipv4 ipv6; do for pr in tcp udp; do for d in --orig-port-src --orig-port-dst; do
    nsr conntrack -D -f "$fam" -p "$pr" "$d" "$2" >/dev/null 2>&1
  done; done; done; true
}
# A mutation is applied with the flow's client stopped: the client is paused,
# in-flight packets and delayed ACKs drain, the evidence is reset, the
# mutation runs, the client resumes. Everything counted afterwards left the
# router after the mutation, the transition included.
flow_signal() { pkill "-$2" -f "$(logpat "$LOGS/$1.log")"; true; }
flow_pause() { flow_signal "$1" STOP; sleep 0.3; }
flow_resume() { flow_signal "$1" CONT; }
# Every running client at once (several flows observed across one mutation).
# CONT=1 (q4, q6): the clients are not paused, the mutation runs under traffic.
flows_pause() { [ "${CONT:-0}" = 1 ] || { pkill -STOP -f "(s7sock.py (tcplong|udpconn)|s8push.py client) "; sleep 0.3; }; }
flows_resume() { pkill -CONT -f "(s7sock.py (tcplong|udpconn)|s8push.py client) "; true; }
# flow_stats NAME T0 [T1]: "echo=N error=N gap=S" between T0 and T1 (epoch seconds)
flow_stats() { python3 "$S8_DIR/s8eg.py" log "$LOGS/$1.log" "$2" "${3:-$(now)}"; }
now() { date +%s.%N; }
ago() { date +%s.%N | awk -v s="$1" '{ printf "%.3f", $1 - s }'; }   # ago SECONDS: epoch of SECONDS ago

# Neighbour MAC change (q1's transmit-mode probe): give DEV in NS a new MAC
# and point the router's neighbour entry for ADDR on RDEV at it.
mac_swap() { # mac_swap NS DEV RDEV ADDR MAC
  ip -n "$P-$1" link set "$2" address "$5"
  nsr ip neigh replace "$4" lladdr "$5" dev "$3" nud reachable
}
