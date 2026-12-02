# Round 5 (S6c gate tests before the 2.1 SPEC freezes) helpers, sourced
# after s6lib.sh, r3lib.sh and r4lib.sh by t15 and t16. No PolyWAN daemon:
# layout H of SPEC 2.1 (as of 2026-10-20, FR-ROUTE-3) and the mark lifecycle of
# §4.7 with the kill switch's stages (§7.3) are installed by script, in one
# table inet polywan, for the managed families only.
#
#   FAMS       managed families ("4 6", "4")
#   UFAMS1/2   families uplink a (id 1) / b (id 2) enables (default: FAMS)
#   OVERLAYS   declared overlays in declaration order (path ids 3, 4, ...;
#              index i = 0, 1, ...); their rules come from r5derive.py
#   KS_ON      1: the kill switch's stages and label rules
#   SRC6_1     uplink a's IPv6 source (default its own address; FR-DISC-6:
#              a LAN address) and NAT6_1 ("masquerade" or "snat")
#
#   POL_UPLINK uplink id the forwarded policy names (default 2 = b)
#   FIX_B      1: fix arm (b') of the plan: router-originated packets with
#              any mark bit outside the PolyWAN field never routed into an
#              overlay (a rule pair before each overlay stage, the overlay
#              lookups moved behind it) nor assigned an overlay's path
#
# One forwarded falling-through policy: UDP 30000-31999 from the LAN,
# uplink = POL_UPLINK (selection 1: T + 65, B + 401, label bit 64 + id). No
# probes and no health: paths are ready and static (health is not the subject).

T=1000 PROTO=249
NOTMASK=0x00ffffff CLASS=0xc0000000
FAMS=${FAMS:-"4 6"}
OVERLAYS=${OVERLAYS:-"wg0 tailscale0"}
KS_ON=${KS_ON:-1}
SRC6_1=${SRC6_1:-2001:db8:a::2} NAT6_1=${NAT6_1:-masquerade}
declare -A UIF=([1]=wana [2]=wanb)
declare -A UGW4=([1]=192.0.2.1 [2]=198.51.100.1)
declare -A USRC4=([1]=192.0.2.2 [2]=198.51.100.2)
declare -A OVTAB=([wg0]=51820 [tailscale0]=52)
POL_UPLINK=${POL_UPLINK:-2}
LBL_B=$((64 + POL_UPLINK))   # label bit 64 + id: authorised direct egress through the policy's uplink
FIX_B=${FIX_B:-0}
# Overlay lookups: B + 102 + i (bypass) and B + 581 + i (default) as in the SPEC; behind the (b') pairs with FIX_B.
fix_apply() { if [ "$FIX_B" = 1 ]; then OV_BYP=105 OV_DEF=584; else OV_BYP=102 OV_DEF=581; fi; }
fix_apply

ufams() { local v="UFAMS$1"; echo "${!v-$FAMS}"; }
usrc() { [ "$1" = 4 ] && echo "${USRC4[$2]}" || { [ "$2" = 1 ] && echo "$SRC6_1" || echo 2001:db8:b::2; }; }
ugw() { [ "$1" = 4 ] && echo "${UGW4[$2]}" || echo fe80::1; }
has() { case " $1 " in *" $2 "*) return 0 ;; esac; return 1; }
ov_id() { local i=3 o; for o in $OVERLAYS; do [ "$o" = "$1" ] && { echo $i; return; }; i=$((i + 1)); done; }
ov_ids() { local i=3 o out=; for o in $OVERLAYS; do out="$out $i"; i=$((i + 1)); done; echo $out; }
nfp() { # nfp "4 6" | "4" | "6": the nfproto match for those families ("" for both)
  case "$1" in "4 6"|"6 4") echo "" ;; 4) echo "meta nfproto ipv4 " ;; 6) echo "meta nfproto ipv6 " ;; *) echo "NOFAMILY" ;; esac
}
rr() { local f=$1; shift; nsr ip -$f rule add "$@" protocol $PROTO && echo "$*" >> "$RUN/h5-rules-$f"; }

# ------------------------------------------------------------------ routes
h5_routes() { # h5_routes FAM: path, selection and balancing tables of FAM
  local f=$1 id nh=
  for id in 1 2; do
    has "$(ufams $id)" "$f" || continue
    nsr ip -$f route replace default via "$(ugw $f $id)" dev "${UIF[$id]}" src "$(usrc $f $id)" table $((T + id)) metric 100 proto $PROTO
    nh="$nh nexthop via $(ugw $f $id) dev ${UIF[$id]} weight 1"
  done
  has "$(ufams $POL_UPLINK)" "$f" && nsr ip -$f route replace default via "$(ugw $f $POL_UPLINK)" dev "${UIF[$POL_UPLINK]}" src "$(usrc $f $POL_UPLINK)" table $((T + 65)) metric 100 proto $PROTO
  # shellcheck disable=SC2086
  [ -n "$nh" ] && nsr ip -$f route replace default table $T metric 100 proto $PROTO $nh
}

# ------------------------------------------------------------------- rules
h5_rules() { # h5_rules FAM: FR-REC-1 steps 4-6 for FAM (overlay rules come with their derivation)
  local f=$1 k id plen=1
  [ "$f" = 6 ] && plen=7
  : > "$RUN/h5-rules-$f"
  # (4) class guards and landings
  rr $f pref $((B + 64)) fwmark "$(enc 0x40)/$(enc 0xc0)" unreachable
  for k in 0 1 2 3 4 5; do rr $f pref $((B + 264)) fwmark "$(enc $((1 << k)))/$(enc $((0xc0 + (1 << k))))" unreachable; done
  rr $f pref $((B + 464)) fwmark "$(enc 0xc0)/$(enc 0xc0)" unreachable
  rr $f pref $((B + 199)) nop
  rr $f pref $((B + 578)) nop
  rr $f pref $((B + 598)) nop
  if [ "$FIX_B" = 1 ]; then
    rr $f pref $((B + 104)) nop
    rr $f pref $((B + 583)) nop
  fi
  # (5) lookup rules by decreasing precedence
  rr $f pref $((B + 100)) lookup main suppress_prefixlength $plen
  if [ "$FIX_B" = 1 ]; then
    rr $f pref $((B + 102)) iif lo fwmark 0/0x00ffffff goto $((B + 104))
    rr $f pref $((B + 103)) iif lo goto $((B + 199))
  fi
  for id in 1 2; do has "$(ufams $id)" "$f" && rr $f pref $((B + 200 + id)) fwmark "$(enc $id)/$MASK" lookup $((T + id)); done
  for id in 1 2; do
    has "$(ufams $id)" "$f" || continue
    rr $f pref $((B + 300 + id)) iif lo from "$(usrc $f $id)" lookup $((T + id))
    rr $f pref $((B + 364)) iif lo from "$(usrc $f $id)" unreachable
  done
  rr $f pref $((B + 401)) fwmark "$(enc 0x81)/$(enc 0xbf)" lookup $((T + 65))
  rr $f pref $((B + 465)) fwmark "$(enc 0x80)/$(enc 0xe0)" goto $((B + 578))
  for id in 1 2; do has "$(ufams $id)" "$f" && rr $f pref $((B + 466)) oif "${UIF[$id]}" lookup main; done
  rr $f pref $((B + 579)) lookup $((T + 96))
  if [ "$FIX_B" = 1 ]; then
    rr $f pref $((B + 581)) iif lo fwmark 0/0x00ffffff goto $((B + 583))
    rr $f pref $((B + 582)) iif lo goto $((B + 598))
  fi
  rr $f pref $((B + 597)) lookup $((T + 97))
  rr $f pref $((B + 600)) lookup $T
  # (6) final guard
  rr $f pref $((B + 699)) unreachable
}

# ----------------------------------------------------------------- nftables
# h5_nft_text: table inet polywan for the current FAMS, UFAMS*, OVERLAYS and
# KS_ON; transport elements from TR_KEEP_<mask> (kept across replacements).
h5_nft_text() {
  local id o oid nfu ovnf
  ovnf=$(nfp "$FAMS")
  echo "table inet polywan {"
  local m e
  for m in 0x00ffffff 0x00ff0000; do
    e="TR_KEEP_$m"; e=${!e:-}
    [ -n "$e" ] && e="elements = { $e }"
    echo "  set tr_$m { type mark; $e }"
  done
  echo "  set uplinks { type ifname; elements = { \"wana\", \"wanb\" } }"
  local c
  for c in ex_reply ex_probe ex_tr ex_label ex_nd ex_dhcp ex_related skip_ov rej_forward4 rej_forward6 rej_output4 rej_output6 drop_post4 drop_post6; do
    echo "  counter $c {}"
  done
  # 1. prerouting
  echo "  chain pre {"
  echo "    type filter hook prerouting priority -150; policy accept;"
  echo "    ct state untracked return"
  [ -n "$ovnf" ] && echo "    ${ovnf/meta nfproto/meta nfproto !=} return"
  echo "    meta pkttype != host return"
  echo "    ip daddr { 224.0.0.0/4, 255.255.255.255 } return"
  echo "    fib daddr type broadcast return"
  echo "    ip6 daddr ff00::/8 return"
  for id in $(seq 1 63); do echo "    ct mark & $MASK == $(enc $id) meta mark set meta mark & $NOTMASK | $(enc $id) return"; done
  for id in 1 2; do
    nfu=$(nfp "$(ufams $id)")
    [ "$nfu" = NOFAMILY ] && continue
    echo "    iifname \"${UIF[$id]}\" ${nfu}ct direction original ct mark set ct mark & $NOTMASK | $(enc $id) meta mark set meta mark & $NOTMASK | $(enc $id) return"
  done
  for o in $OVERLAYS; do
    oid=$(ov_id "$o")
    echo "    iifname \"$o\" ct direction original ct mark set ct mark & $NOTMASK | $(enc $oid) meta mark set meta mark & $NOTMASK | $(enc $oid) return"
  done
  local lab=
  [ "$KS_ON" = 1 ] && lab=" ct label set $((64 + POL_UPLINK))"
  echo "    iifname \"lan\" ct direction original meta l4proto udp udp dport 30000-31999 meta mark set meta mark & $NOTMASK | $(enc 0x81)$lab return"
  echo "  }"
  # 2. output route chain
  echo "  chain out_route {"
  echo "    type route hook output priority -150; policy accept;"
  echo "    ct state untracked return"
  [ -n "$ovnf" ] && echo "    ${ovnf/meta nfproto/meta nfproto !=} return"
  echo "    meta mark & $CLASS == $(enc 0x40) return"
  for id in $(seq 1 63); do echo "    ct mark & $MASK == $(enc $id) meta mark set meta mark & $NOTMASK | $(enc $id) return"; done
  echo "  }"
  # 6. postrouting assignment
  echo "  chain post {"
  echo "    type filter hook postrouting priority -150; policy accept;"
  echo "    ct state untracked return"
  [ -n "$ovnf" ] && echo "    ${ovnf/meta nfproto/meta nfproto !=} return"
  echo "    meta mark & $CLASS == $(enc 0x40) return"
  echo "    ip daddr { 224.0.0.0/4, 255.255.255.255 } return"
  echo "    fib daddr . oif type broadcast return"
  echo "    ip6 daddr ff00::/8 return"
  echo "    ct mark & $MASK != 0 return"
  echo "    ct direction != original return"
  for id in 1 2; do
    nfu=$(nfp "$(ufams $id)")
    [ "$nfu" = NOFAMILY ] && continue
    echo "    oifname \"${UIF[$id]}\" ${nfu}ct mark set ct mark & $NOTMASK | $(enc $id) meta mark set meta mark & $NOTMASK | $(enc $id) return"
  done
  echo "    meta mark & 0x00ffffff @tr_0x00ffffff return"
  echo "    meta mark & 0x00ff0000 @tr_0x00ff0000 return"
  [ "$FIX_B" = 1 ] && echo "    fib saddr type local meta mark & 0x00ffffff != 0 return"
  for o in $OVERLAYS; do
    oid=$(ov_id "$o")
    echo "    oifname \"$o\" ct mark set ct mark & $NOTMASK | $(enc $oid) meta mark set meta mark & $NOTMASK | $(enc $oid) return"
  done
  echo "  }"
  if [ "$KS_ON" = 1 ]; then
    local ovs=
    for id in $(ov_ids); do ovs="${ovs:+$ovs, }$(enc $id)"; done
    for c in forward output post; do
      echo "  chain guard_$c {"
      echo "    oifname != @uplinks return"
      for id in 1 2; do echo "    ct direction reply oifname \"${UIF[$id]}\" ct mark & $MASK == $(enc $id) counter name ex_reply return"; done
      echo "    meta mark & $CLASS == $(enc 0x40) counter name ex_probe return"
      echo "    meta mark & 0x00ffffff @tr_0x00ffffff counter name ex_tr return"
      echo "    meta mark & 0x00ff0000 @tr_0x00ff0000 counter name ex_tr return"
      for id in 1 2; do echo "    oifname \"${UIF[$id]}\" ct label $((64 + id)) counter name ex_label return"; done
      echo "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } counter name ex_nd return"
      echo "    udp sport 68 udp dport 67 counter name ex_dhcp return"
      echo "    udp sport 546 udp dport 547 counter name ex_dhcp return"
      echo "    ct state related meta l4proto { icmp, ipv6-icmp } counter name ex_related return"
      if [ $c = post ]; then
        echo "    meta nfproto ipv4 counter name drop_post4 drop"
        echo "    meta nfproto ipv6 counter name drop_post6 drop"
      else
        echo "    meta nfproto ipv4 meta l4proto tcp counter name rej_${c}4 reject with tcp reset"
        echo "    meta nfproto ipv4 counter name rej_${c}4 reject with icmpx admin-prohibited"
        echo "    meta nfproto ipv6 meta l4proto tcp counter name rej_${c}6 reject with tcp reset"
        echo "    meta nfproto ipv6 counter name rej_${c}6 reject with icmpx admin-prohibited"
      fi
      echo "  }"
    done
    echo "  chain ks_forward {"
    echo "    type filter hook forward priority 0; policy accept;"
    echo "    jump guard_forward"
    echo "  }"
    echo "  chain ks_output {"
    echo "    type filter hook output priority 0; policy accept;"
    [ -n "$ovs" ] && echo "    ct mark & $MASK { $ovs } counter name skip_ov return"
    echo "    jump guard_output"
    echo "  }"
    echo "  chain ks_post {"
    echo "    type filter hook postrouting priority 0; policy accept;"
    echo "    jump guard_post"
    echo "  }"
  fi
  # 8. NAT (FR-NAT-2: from downlinks only)
  echo "  chain nat {"
  echo "    type nat hook postrouting priority 100; policy accept;"
  for id in 1 2; do
    has "$(ufams $id)" 4 && echo "    iifname \"lan\" oifname \"${UIF[$id]}\" meta nfproto ipv4 masquerade"
    if has "$(ufams $id)" 6; then
      if [ "$id" = 1 ] && [ "$NAT6_1" = snat ]; then echo "    iifname \"lan\" oifname \"wana\" meta nfproto ipv6 snat ip6 to $SRC6_1"
      else echo "    iifname \"lan\" oifname \"${UIF[$id]}\" meta nfproto ipv6 masquerade"; fi
    fi
  done
  echo "  }"
  echo "}"
}
tr_keep() { # remember the transport sets' current elements, for a replacement
  local m
  for m in 0x00ffffff 0x00ff0000; do
    printf -v "TR_KEEP_$m" '%s' "$(nsr nft -j list set inet polywan "tr_$m" 2>/dev/null | python3 -c 'import json,sys
try: s=[o["set"] for o in json.load(sys.stdin)["nftables"] if "set" in o][0]
except Exception: sys.exit()
print(", ".join("0x%08x" % e if isinstance(e, int) else str(e) for e in s.get("elem", [])))')"
  done
}
h5_nft() { # atomic installation or replacement of table inet polywan
  tr_keep
  { nsr nft list table inet polywan >/dev/null 2>&1 && echo "delete table inet polywan"; h5_nft_text; } > "$RUN/h5.nft"
  nsr nft -f "$RUN/h5.nft"
}

# h5_install: FR-REC-1 for FAMS (routes, guards and landings, lookups,
# final guard, then the table), then the setup assertion.
h5_install() {
  mkdir -p "$RUN"
  local f
  for f in $FAMS; do h5_routes $f; done
  for f in $FAMS; do h5_rules $f; done
  h5_nft
  for id in 1 2; do sysctls "$P-r" "net.ipv4.conf.${UIF[$id]}.rp_filter=2" "net.ipv4.conf.${UIF[$id]}.src_valid_mark=1"; done
  h5_assert
}
# h5_assert: every rule this script asked for is installed exactly once, no
# other rule of protocol 249 exists, and the nft table loaded as generated.
h5_assert() {
  local f got want
  for f in 4 6; do
    want=$(has "$FAMS" $f && sed -E 's/^pref ([0-9]+) /\1 /' "$RUN/h5-rules-$f" | wc -l | tr -d ' ' || echo 0)
    got=$(nsr ip -$f rule show | grep -c 'proto 249' || true)
    assert_eq "$CASE setup: IPv$f PolyWAN rules installed" "$got" "$want"
  done
  assert_eq "$CASE setup: table inet polywan" "$(nsr nft list table inet polywan >/dev/null 2>&1 && echo loaded || echo missing)" loaded
}
h5_remove() { local f; for f in 4 6; do nsr ip -$f rule flush protocol $PROTO 2>/dev/null; for t in $T $((T + 1)) $((T + 2)) $((T + 65)) $((T + 96)) $((T + 97)); do nsr ip -$f route flush table $t 2>/dev/null; done; done; nsr nft delete table inet polywan 2>/dev/null; return 0; }

# --------------------------------------------------------- the derivation
derive5_start() { # r5derive.py in the router's namespace for OVERLAYS
  local o ovs= i=0
  for o in $OVERLAYS; do ovs="${ovs:+$ovs,}$o:$(ov_id "$o"):$i"; i=$((i + 1)); done
  : > "$RUN/derive5.log"
  # DERIVE_DELAY: the controlled race (seconds); DERIVE_EARLY=1: fix candidate (c), the transport published first.
  nsr python3 "$S6_DIR/r5derive.py" --overlays "$ovs" --fams "$FAMS" --log "$RUN/derive5.log" \
    --delay "${DERIVE_DELAY:-0}" $([ "${DERIVE_EARLY:-0}" = 1 ] && echo --early) --byp $OV_BYP --def $OV_DEF $([ "${ELEM_FIRST:-0}" = 1 ] && echo --elem-first) &
  DERIVE5_PID=$!
  sleep 0.5
}
# Only this run's processes: the deriver and its own `ip monitor` child.
derive5_stop() { [ -n "${DERIVE5_PID:-}" ] && { pkill -P "$DERIVE5_PID" 2>/dev/null; kill "$DERIVE5_PID" 2>/dev/null; wait "$DERIVE5_PID" 2>/dev/null; }; DERIVE5_PID=; return 0; }
derived_at() { # derived_at IFACE: epoch of the first derivation of IFACE, or empty
  awk -v i="$1" '$2 == "derived" && $3 == i {print $1; exit}' "$RUN/derive5.log"
}

# -------------------------------------------------------- counters, kinds
# The kill switch's counters, now in table inet polywan (r4lib's helpers read s6ks).
ks_counters() {
  nsr nft -j list counters table inet polywan 2>/dev/null |
    python3 -c 'import json,sys; c=[o["counter"] for o in json.load(sys.stdin)["nftables"] if "counter" in o]; print(" ".join("%s=%d" % (x["name"], x["packets"]) for x in c if x["packets"]) or "-")' 2>/dev/null || echo "-"
}
ks_reset() { nsr nft reset counters table inet polywan >/dev/null 2>&1; return 0; }
ks_counter() { local v; v=$(ks_counters | grep -o "\b$1=[0-9]*" | cut -d= -f2); echo "${v:-0}"; }
ks_rejected() { local s=0 c; for c in rej_forward4 rej_forward6 rej_output4 rej_output6 drop_post4 drop_post6; do s=$((s + $(ks_counter $c))); done; echo $s; }

# The router's own evidence: transports nested inside the other overlay and
# on the uplinks (after every hook, priority 500), WireGuard's attempts
# before the stages (output, priority -1), unmarked original-direction
# packets towards the uplinks before the stages and after them.
nest_up() {
  nsr nft -f - <<'EOF'
table inet s5obs {
  counter ts_in_wg {}
  counter wg_in_ts {}
  counter ts_on_up {}
  counter wg_on_up {}
  counter wg_att {}
  set att4 { type ipv4_addr . inet_proto . inet_service; flags dynamic; }
  set att6 { type ipv6_addr . inet_proto . inet_service; flags dynamic; }
  set left4 { type ipv4_addr . inet_proto . inet_service; flags dynamic; }
  set left6 { type ipv6_addr . inet_proto . inet_service; flags dynamic; }
  set trmk4 { type ipv4_addr . inet_proto . inet_service; flags dynamic; }
  set trmk6 { type ipv6_addr . inet_proto . inet_service; flags dynamic; }
  chain out {
    type filter hook output priority -1; policy accept;
    meta mark & 0x00ffffff == 0x0000ca6c counter name wg_att
    oifname != { "wana", "wanb" } return
    meta mark & 0x00ffffff == 0x0000ca6c return
    meta mark & 0x00ff0000 == 0x00080000 return
    ct direction != original return
    meta nfproto ipv4 meta l4proto { tcp, udp } add @att4 { ip daddr . meta l4proto . th dport }
    meta nfproto ipv6 meta l4proto { tcp, udp } add @att6 { ip6 daddr . meta l4proto . th dport }
  }
  chain post {
    type filter hook postrouting priority 500; policy accept;
    oifname "wg0" meta mark & 0x00ff0000 == 0x00080000 counter name ts_in_wg
    oifname "tailscale0" meta mark & 0x00ffffff == 0x0000ca6c counter name wg_in_ts
    oifname { "wana", "wanb" } meta mark & 0x00ffffff == 0x0000ca6c counter name wg_on_up
    oifname { "wana", "wanb" } meta mark & 0x00ff0000 == 0x00080000 counter name ts_on_up
    oifname { "wana", "wanb" } meta mark & 0x00ff0000 == 0x00080000 meta nfproto ipv4 meta l4proto { tcp, udp } add @trmk4 { ip daddr . meta l4proto . th dport }
    oifname { "wana", "wanb" } meta mark & 0x00ff0000 == 0x00080000 meta nfproto ipv6 meta l4proto { tcp, udp } add @trmk6 { ip6 daddr . meta l4proto . th dport }
    oifname != { "wana", "wanb" } return
    meta mark & 0x00ffffff == 0x0000ca6c return
    meta mark & 0x00ff0000 == 0x00080000 return
    ct direction != original return
    meta nfproto ipv4 meta l4proto { tcp, udp } add @left4 { ip daddr . meta l4proto . th dport }
    meta nfproto ipv6 meta l4proto { tcp, udp } add @left6 { ip6 daddr . meta l4proto . th dport }
  }
}
EOF
}
nest_reset() { nsr nft reset counters table inet s5obs >/dev/null 2>&1; local s; for s in att4 att6 left4 left6 trmk4 trmk6; do nsr nft flush set inet s5obs $s; done; }
nest_counter() { nsr nft -j list counter inet s5obs "$1" 2>/dev/null | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])' 2>/dev/null || echo 0; }
nest_set() { # nest_set NAME: the set's elements, "addr/proto/port ..." or "-"
  nsr nft -j list set inet s5obs "$1" 2>/dev/null | python3 -c 'import json,sys
s=[o["set"] for o in json.load(sys.stdin)["nftables"] if "set" in o][0]
print(" ".join(sorted("/".join(str(x) for x in e["concat"]) for e in s.get("elem", []))) or "-")' 2>/dev/null || echo "-"
}

# ct_paths PROTO PORT: path values of the conntrack entries with PORT as source or destination port, both families, "v:count ...".
ct_paths() {
  { for fam in ipv4 ipv6; do nsr conntrack -L -f $fam -p "$1" --dport "$2" 2>/dev/null; nsr conntrack -L -f $fam -p "$1" --sport "$2" 2>/dev/null; done; } |
    sort -u | grep -o 'mark=[0-9]*' | cut -d= -f2 | while read -r m; do echo $(( (m >> 24) & 0xff )); done | sort | uniq -c | awk '{printf "%s%s:%s", (NR>1?" ":""), $2, $1}'
}

# --------------------------------------------------------- continuous evidence
timeline_start() { # r5timeline.py in the router's namespace -> $RUN/timeline.log
  : > "$RUN/timeline.log"
  nsr python3 "$S6_DIR/r5timeline.py" --tailscale "$S6BIN/tailscale" --socket "$RUN/ts-r/sock" --out "$RUN/timeline.log" &
  TL_PID=$!
}
timeline_stop() { [ -n "${TL_PID:-}" ] && { kill "$TL_PID" 2>/dev/null; wait "$TL_PID" 2>/dev/null; }; TL_PID=; return 0; }
# ctev_start: conntrack events (new entries and mark updates) of the transports' UDP tuples, timestamped.
ctev_start() {
  : > "$RUN/ctev.log"
  # Its own process group, stopped as a whole (no host-wide pkill).
  setsid bash -c "ip netns exec $P-r stdbuf -oL conntrack -E -e NEW,UPDATE -o timestamp -p udp 2>/dev/null | python3 -u $S6_DIR/r5stamp.py 'port=(51820|51821|41641|3478)\\b' > $RUN/ctev.log" &
  CTEV_PID=$!
}
ctev_stop() { [ -n "${CTEV_PID:-}" ] && { kill -- -"$CTEV_PID" 2>/dev/null; wait "$CTEV_PID" 2>/dev/null; }; CTEV_PID=; return 0; }
# ctev_overlay_paths: transport conntrack events whose path value is an overlay's, "id:count ..." or "-".
ctev_overlay_paths() {
  local ids="$(ov_ids)"
  grep -o 'mark=[0-9]*' "$RUN/ctev.log" 2>/dev/null | cut -d= -f2 | while read -r m; do echo $(( (m >> 24) & 0xff )); done |
    awk -v ids=" $ids " 'index(ids, " " $1 " ") {c[$1]++} END {for (k in c) printf "%s:%d ", k, c[k]}' | sed 's/ $//' | grep . || echo -
}

# ------------------------------------------------------- the router's Tailscale
TS_HOSTURL=http://hs.s6.test:8080
ts_router_start() { ts_start r; }   # tailscaled with the state under $RUN/ts-r (kept across ts_router_kill)
ts_router_kill() { # SIGTERM to this run's router tailscaled (a clean stop: it removes its rules and routes), waits for it
  local p
  p=$(pgrep -f "tailscaled --statedir=$RUN/ts-r " || true)
  [ -n "$p" ] || return 0
  kill $p; for _ in $(seq 1 50); do kill -0 $p 2>/dev/null || break; sleep 0.1; done
}
ts_router_up() { # ts_router_up TIMEOUT [extra flags]: tailscale up with the control URL by name; exit status of up
  local to=$1; shift
  nsr timeout $((to + 5)) "$S6BIN/tailscale" --socket="$RUN/ts-r/sock" up --login-server="$TS_HOSTURL" \
    --authkey="$(cat "$HS/key")" --hostname=s6r --accept-dns=false --advertise-routes=10.1.0.0/24,fd00:1::/64 \
    --timeout="${to}s" "$@" > "$RUN/ts-r/up.log" 2>&1
}
ts_state() { ts r status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("BackendState","-"))' 2>/dev/null || echo -; }
since() { python3 -c 'import sys,time; print("%.1f" % (time.time() - float(sys.argv[1])))' "$1"; }
wait_state() { # wait_state STATE SECONDS: elapsed seconds until tailscaled reports STATE, or "none"
  local t0 end; t0=$(date +%s.%N); end=$(( $(date +%s) + $2 ))
  while [ "$(date +%s)" -lt $end ]; do [ "$(ts_state)" = "$1" ] && { since "$t0"; return 0; }; sleep 0.2; done
  echo none; return 1
}
wait_handshake() { # wait_handshake SECONDS: elapsed seconds until wg0 has a handshake newer than the call, or "none"
  local t0 s end h; t0=$(date +%s.%N); s=${t0%.*}; end=$((s + $1))
  while [ "$(date +%s)" -lt $end ]; do
    h=$(nsr wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}')
    [ -n "$h" ] && [ "$h" -ge "$s" ] && { since "$t0"; return 0; }
    sleep 0.2
  done
  echo none; return 1
}
wait_tailnet() { # wait_tailnet SECONDS: elapsed seconds until a router TCP connection to tspeer's tailnet address succeeds, or "none"
  local t0 end; t0=$(date +%s.%N); end=$(( $(date +%s) + $1 ))
  while [ "$(date +%s)" -lt $end ]; do
    nsr $S6TOOL send "$TIP4" --count 1 --timeout 1 | grep -q '"tcp [^"]*": {"errors": {}' && { since "$t0"; return 0; }
    sleep 1
  done
  echo none; return 1
}
exit_node_set() { # the router uses tspeer as its exit node
  local i
  for i in $(seq 1 30); do ts r status --json | grep -q '"ExitNodeOption": true' && break; sleep 1; done
  ts r set --exit-node="$TIP4" 2>&1 | sed 's/^/  set exit node: /'
}
# dns_sources NAME: sources of the queries for NAME at the inet resolver since dns_mark, "addr:count ..." or "-".
dns_mark() { DNS_LINE=$(wc -l < "$RUN/dns-i.log" 2>/dev/null || echo 0); }
dns_sources() {
  tail -n +"$((${DNS_LINE:-0} + 1))" "$RUN/dns-i.log" 2>/dev/null | grep -E "query\[(A|AAAA)\] $1 from" | awk '{print $NF}' | sort | uniq -c | awk '{printf "%s%s:%s", (NR>1?" ":""), $2, $1}' | grep . || echo -
}

# r4lib's provider-side kinds, plus the identity of every "stray" packet
# (sets strayp4/6: source . destination . protocol . port for TCP and UDP;
# strayo4/6: source . destination . protocol otherwise), so that a non-zero
# stray count names its flows.
# badsrc (counted first): a packet from the router whose source is not an
# allowed address of that uplink and family (link-local and the unspecified
# address excepted, for ND and DHCPv6); BADSRC_EXTRA6_a/b add allowed IPv6
# sources (FR-DISC-6's LAN source in U4a).
BADSRC_EXTRA6_a=${BADSRC_EXTRA6_a:-} BADSRC_EXTRA6_b=${BADSRC_EXTRA6_b:-}
obs4_nft() { # obs4_nft PROVIDER (a | b)
  local ok4 ok6 x
  if [ "$1" = a ]; then ok4=192.0.2.2 ok6=2001:db8:a::2 x=$BADSRC_EXTRA6_a; else ok4=198.51.100.2 ok6=2001:db8:b::2 x=$BADSRC_EXTRA6_b; fi
  cat <<EOF2
table inet s6obs4 {
  counter badsrc {}
  set badsrc4 { type ipv4_addr . inet_proto; flags dynamic; }
  set badsrc6 { type ipv6_addr . inet_proto; flags dynamic; }
  counter dns {}
  counter dhcp {}
  counter echo {}
  counter rs {}
  counter mld {}
  counter nd {}
  counter mcast {}
  counter igmpr {}
  counter icmperr {}
  counter control {}
  counter stray {}
  set strayp4 { type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags dynamic; }
  set strayo4 { type ipv4_addr . ipv4_addr . inet_proto; flags dynamic; }
  set strayp6 { type ipv6_addr . ipv6_addr . inet_proto . inet_service; flags dynamic; }
  set strayo6 { type ipv6_addr . ipv6_addr . inet_proto; flags dynamic; }
  chain in {
    type filter hook prerouting priority -390; policy accept;
    iifname != "cust" return
    meta nfproto ipv4 ip saddr != { $ok4 } counter name badsrc add @badsrc4 { ip saddr . meta l4proto }
    meta nfproto ipv6 ip6 saddr != { $ok6${x:+, $x}, fe80::/10, :: } counter name badsrc add @badsrc6 { ip6 saddr . meta l4proto }
    meta l4proto { tcp, udp } th dport 53 counter name dns
    udp dport { 67, 547 } counter name dhcp
    icmp type echo-request ip daddr != { $PROBE4 } counter name echo
    icmpv6 type echo-request ip6 daddr != { $PROBE6 } counter name echo
    icmpv6 type nd-router-solicit counter name rs
    icmpv6 type { mld-listener-report, mld2-listener-report } counter name mld
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } counter name nd
    ip protocol igmp counter name igmpr
    ip daddr 224.0.0.0/4 meta l4proto != igmp counter name mcast
    ip6 daddr ff00::/8 meta l4proto != ipv6-icmp counter name mcast
    icmp type { destination-unreachable, time-exceeded } counter name icmperr
    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded } counter name icmperr
    ip daddr 198.18.5.2 counter name control return
    ip6 daddr 2001:db8:ff05::2 counter name control return
    jump stray
  }
  chain stray {
    icmp type echo-request ip daddr { $PROBE4 } return
    icmpv6 type echo-request ip6 daddr { $PROBE6 } return
    udp dport { 51820, 41641 } return
    udp sport { 51820, 51821, 41641 } return
    meta l4proto { tcp, udp } th sport { 7, 8007 } return
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } return
    udp dport { 67, 547 } return
    icmp type { destination-unreachable, time-exceeded } return
    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded } return
    counter name stray
    meta nfproto ipv4 meta l4proto { tcp, udp } add @strayp4 { ip saddr . ip daddr . meta l4proto . th dport }
    meta nfproto ipv4 meta l4proto != { tcp, udp } add @strayo4 { ip saddr . ip daddr . meta l4proto }
    meta nfproto ipv6 meta l4proto { tcp, udp } add @strayp6 { ip6 saddr . ip6 daddr . meta l4proto . th dport }
    meta nfproto ipv6 meta l4proto != { tcp, udp } add @strayo6 { ip6 saddr . ip6 daddr . meta l4proto }
  }
}
EOF2
}
obs4_up() { local n; for n in a b; do obs4_nft $n | nsp $n nft -f -; done; }
obs4_all() { # every non-zero kind, "kind=a/b"
  local k out= va vb
  for k in badsrc dns dhcp echo rs mld nd mcast igmpr icmperr control stray; do
    va=$(nsp a nft -j list counter inet s6obs4 $k 2>/dev/null | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])' 2>/dev/null)
    vb=$(nsp b nft -j list counter inet s6obs4 $k 2>/dev/null | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])' 2>/dev/null)
    [ -z "$va" ] || [ -z "$vb" ] && { echo "MISSING($k)"; return 1; }
    [ "$va$vb" != 00 ] && out="$out $k=$va/$vb"
  done
  echo "${out:- -}"
}
obs4_reset() { local n s; for n in a b; do nsp $n nft reset counters table inet s6obs4 >/dev/null 2>&1; for s in strayp4 strayo4 strayp6 strayo6 badsrc4 badsrc6; do nsp $n nft flush set inet s6obs4 $s 2>/dev/null; done; done; return 0; }
stray_flows() { # stray_flows: "a:src/dst/proto[/port] ..." over both providers, or "-"
  local n s out=
  for n in a b; do for s in strayp4 strayo4 strayp6 strayo6 badsrc4 badsrc6; do
    out="$out $(nsp $n nft -j list set inet s6obs4 $s 2>/dev/null | python3 -c 'import json,sys
s=[o["set"] for o in json.load(sys.stdin)["nftables"] if "set" in o][0]
print(" ".join(sys.argv[1] + ":" + "/".join(str(x) for x in e["concat"]) for e in s.get("elem", [])))' "$n" 2>/dev/null)"
  done; done
  out=$(echo $out); echo "${out:--}"
}

# r4lib's dns_up with an AAAA record for hs.s6.test (headscale's own IPv6
# address): without it the inet resolver answered s6.test's AAAA
# (2001:db8:100::10), and tailscaled's marked IPv6 control attempts went there.
dns_up() {
  nsi dnsmasq --conf-file=/dev/null -k --no-resolv --no-hosts -u root -g root --port=53 \
    --interface=pa --interface=pb --interface=pw --interface=pt --interface=lo \
    --address=/s6.test/198.18.100.10 --address=/s6.test/2001:db8:100::10 \
    --address=/hs.s6.test/198.18.5.2 --address=/hs.s6.test/2001:db8:ff05::2 \
    --pid-file="$RUN/dns-i.pid" --log-queries --log-facility="$RUN/dns-i.log" &
  nsr dnsmasq --conf-file=/dev/null -k --no-resolv --no-hosts -u root -g root --port=53 --cache-size=0 \
    --interface=lan --bind-interfaces --all-servers --server=198.18.100.53 --server=2001:db8:100::53 \
    --pid-file="$RUN/dns-r.pid" --log-queries --log-facility="$RUN/dns-r.log" &
  mkdir -p /etc/netns/$P-r
  echo "nameserver 198.18.100.53" > /etc/netns/$P-r/resolv.conf
  echo "options timeout:2 attempts:1" >> /etc/netns/$P-r/resolv.conf
  sleep 1
}

# obs4 NAME: a provider-side kind summed over both providers; MISSING when a counter cannot be read (invalidates the check).
obs4() {
  local n t=0 v
  for n in a b; do
    v=$(nsp $n nft -j list counter inet s6obs4 "$1" 2>/dev/null | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])' 2>/dev/null)
    [ -n "$v" ] || { echo MISSING; return 1; }
    t=$((t + v))
  done
  echo $t
}

# ----------------------------------------------------------------- trace
# trace_start: nftrace on router packets whose mark has bits outside the
# PolyWAN field (transports and other foreign marks), in output and
# postrouting at priority -160 (before PolyWAN's chains), rate-limited;
# `nft monitor trace` lines timestamped into $RUN/trace.log.
trace_start() {
  nsr nft -f - <<'EOT'
table inet s5trace {
  chain out {
    type filter hook output priority -160; policy accept;
    meta mark & 0x00ffffff != 0 limit rate 20/second burst 40 packets meta nftrace set 1
  }
  chain post {
    type filter hook postrouting priority -160; policy accept;
    meta mark & 0x00ffffff != 0 limit rate 20/second burst 40 packets meta nftrace set 1
  }
}
EOT
  : > "$RUN/trace.log"
  setsid bash -c "ip netns exec $P-r stdbuf -oL nft monitor trace 2>/dev/null | python3 -u $S6_DIR/r5stamp.py > $RUN/trace.log" &
  TRACE_PID=$!
}
trace_stop() { [ -n "${TRACE_PID:-}" ] && { kill -- -"$TRACE_PID" 2>/dev/null; wait "$TRACE_PID" 2>/dev/null; }; TRACE_PID=; return 0; }
# trace_first COUNTER: epoch of the first traced packet that hit an s5obs counter (e.g. wg_in_ts), or "-".
trace_first() {
  awk -v c="counter name \"$1\"" 'index($0, c) {print $1; exit}' "$RUN/trace.log" | grep . || echo -
}

# grow_after COUNTER EPOCH: growth of an s5obs counter in the timeline from the first sample at or after EPOCH to the last, or "-" without samples.
grow_after() {
  python3 - "$RUN/timeline.log" "$1" "$2" <<'PY'
import re, sys
vals = []
for line in open(sys.argv[1]):
    t = float(line.split()[0])
    m = re.search(r"\b%s=(\d+)" % re.escape(sys.argv[2]), line)
    if m and t >= float(sys.argv[3]):
        vals.append(int(m.group(1)))
print(vals[-1] - vals[0] if vals else "-")
PY
}
derived_last() { # derived_last IFACE: epoch of the last derivation of IFACE, or empty
  awk -v i="$1" '$2 == "derived" && $3 == i {t = $1} END {if (t) print t}' "$RUN/derive5.log"
}

stray_flows6() { # the IPv6 stray tuples only (the family under test in t16), "-" when none
  local n s out=
  for n in a b; do for s in strayp6 strayo6; do
    out="$out $(nsp $n nft -j list set inet s6obs4 $s 2>/dev/null | python3 -c 'import json,sys
s=[o["set"] for o in json.load(sys.stdin)["nftables"] if "set" in o][0]
print(" ".join(sys.argv[1] + ":" + "/".join(str(x) for x in e["concat"]) for e in s.get("elem", [])))' "$n" 2>/dev/null)"
  done; done
  out=$(echo $out); echo "${out:--}"
}

# stray_unexplained: provider-side stray TCP/UDP tuples (destination . protocol . port) that the router did not
# send as marked Tailscale transport (trmk sets), "-" when none: G-M1's corroborated form.
stray_unexplained() {
  local marked out= e key
  marked=" $(nest_set trmk4) $(nest_set trmk6) "
  for e in $(stray_flows); do
    [ "$e" = - ] && continue
    key=$(echo "${e#*:}" | cut -d/ -f2-)          # dst/proto/port
    case "$marked" in *" $key "*) ;; *) out="$out $e" ;; esac
  done
  out=$(echo $out); echo "${out:--}"
}

# ------------------------------------------------- headscale over HTTPS (443)
# HS_TLS=1: headscale serves https://hs.s6.test on 443 with a certificate of a
# lab CA (SAN hs.s6.test and its addresses), trusted by both tailscaleds through
# SSL_CERT_FILE; the comparison for a first control dial rejected by the kill
# switch (round-5 results review) against the plain-HTTP 8080 of the other cells.
HS_TLS=${HS_TLS:-0}
if [ "$HS_TLS" = 1 ]; then TS_HOSTURL=https://hs.s6.test; fi
tls_lab_ca() {
  local d=$HS/tls
  mkdir -p "$d"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=s6 lab CA" \
    -keyout "$d/ca.key" -out "$d/ca.crt" >/dev/null 2>&1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=hs.s6.test" \
    -keyout "$d/hs.key" -out "$d/hs.csr" >/dev/null 2>&1
  printf 'subjectAltName=DNS:hs.s6.test,IP:198.18.5.2,IP:2001:db8:ff05::2\n' > "$d/san.ext"
  openssl x509 -req -in "$d/hs.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -days 2 \
    -extfile "$d/san.ext" -out "$d/hs.crt" >/dev/null 2>&1
  cat /etc/ssl/certs/ca-certificates.crt "$d/ca.crt" > "$d/bundle.crt"
}
if [ "$HS_TLS" = 1 ]; then
  eval "$(declare -f hs_start | sed '1s/hs_start/hs_start_plain/')"
  hs_start() {
    mkdir -p "$HS" && chmod 700 "$HS"
    tls_lab_ca
    # The plain configuration, then served on 443 with TLS under the name.
    eval "$(declare -f hs_start_plain | sed -e 's|server_url: http://198.18.5.2:8080|server_url: https://hs.s6.test|' \
      -e 's|listen_addr: 0.0.0.0:8080|listen_addr: 0.0.0.0:443\ntls_cert_path: '"$HS"'/tls/hs.crt\ntls_key_path: '"$HS"'/tls/hs.key|' \
      | sed '1s/hs_start_plain/hs_start_tls_inner/')"
    hs_start_tls_inner
  }
  eval "$(declare -f ts_start | sed '1s/ts_start/ts_start_plain/' | sed 's|ip netns exec "$P-$n" env |ip netns exec "$P-$n" env SSL_CERT_FILE="$HS/tls/bundle.crt" |')"
  ts_start() { ts_start_plain "$@"; }
fi
