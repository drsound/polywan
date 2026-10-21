# S6c (round 4) helpers, sourced after s6lib.sh and r3lib.sh by t11, t13 and
# t14: the 2.1 mechanisms of the S6a decisions, emulated on PolyWAN 2.0.0
# after the daemon has started (NAT at its default priority 100).
#
# Overlay as path (decision 3), table inet s6path: an overlay gets a path id
# after the uplinks' (a = 1, b = 2): WireGuard 3, Tailscale 4. Postrouting
# (-140, after PolyWAN's -150, before NAT) assigns it with constant masked
# writes to an original-direction, tracked, unicast, non-probe packet leaving
# through the overlay's interface whose connection has no path value, except
# packets matching a declared transport selector (transport exclusion;
# PATH_EXCL=0 removes it, the control); prerouting (-140) assigns it to the
# same kind of packet arriving through the overlay (INV-5 for overlays).
# Restoration is 2.0's own (all 63 values); B + 200 + id looks up the
# overlay's table, and 2.0's path guard at B + 264 rejects what that table
# cannot route.
#
# Kill switch (decision 2), table inet s6ks. Label chains (prerouting -140 for
# forwarded policies, output -140 for local ones emulated by SO_MARK) write
# label bit 64 + id of the policy's target uplink ("authorised direct egress
# via uplink id"; KS_LABEL=single writes bit 127 for any policy, the control),
# only for original direction, zero conntrack field and a policy-class packet
# value. One guard body in three hooks:
#   forward     priority 0, reject (no reroute after the forward lookup)
#   output      priority 0, reject (fast failure for local senders); an
#               output filter after a route chain sees the pre-reroute
#               oifname (round 4, m1), so it can miss a packet that a route
#               chain moved onto an uplink
#   postrouting priority 0, drop, authoritative on the final device
# (KS_POST=0 leaves out the postrouting guard, the m1 control; KS_OUTSKIP=1
# skips the output guard for connections with a path value, the first
# design, which leaves pinned router TCP without a reset.) Exceptions by
# return, each counted: replies whose conntrack path value is the egress
# uplink's id, probes, declared transports (one set per selector mask),
# the egress uplink's label bit, ICMPv6 ND/RS/MLD, DHCP clients, related
# ICMP errors. KS_VERDICT=drop drops in all three hooks (the control).
#
# In 2.1 both tables' chains would live in inet polywan; the separate tables
# are this emulation's choice, stated where it matters (atomic replacement,
# deletion by a third party).

WG_ID=3 TS_ID=4
WG_TR=0x0000ca6c/0x00ffffff TS_TR=0x00080000/0x00ff0000   # transport selectors, value/mask outside PolyWAN's field
KS_VERDICT=${KS_VERDICT:-reject}
KS_LABEL=${KS_LABEL:-uplink}
KS_POST=${KS_POST:-1}
KS_OUTSKIP=${KS_OUTSKIP:-0}
KS_OUTOV=${KS_OUTOV:-1}
OV_IDS=${OV_IDS:-"3 4"}   # overlay path ids
PATH_EXCL=${PATH_EXCL:-1}
KS_TRANSPORTS=${KS_TRANSPORTS:-}   # declared transport selectors, e.g. "$WG_TR $TS_TR"
TR_MASKS="0x00ffffff 0x00ff0000"   # one set per selector mask
PROBE4="1.1.1.1, 8.8.8.8, 9.9.9.9"
PROBE6="2606:4700:4700::1111, 2001:4860:4860::8888, 2620:fe::fe"

enc() { printf '0x%08x' $(( $1 << 24 )); }
lbit() { if [ "$KS_LABEL" = single ]; then echo 127; else echo $((64 + $1)); fi; }

r4_header() {
  r3_header | sed 's/(S6a round 3)/(S6c, round 4)/'
  echo "# KS_VERDICT=$KS_VERDICT KS_LABEL=$KS_LABEL KS_POST=$KS_POST KS_OUTSKIP=$KS_OUTSKIP KS_OUTOV=$KS_OUTOV PATH_EXCL=$PATH_EXCL"
}

# tr_sets: the transport set declarations of a table; tr_elements MASK: the elements of that mask's set.
tr_sets() {
  local m e
  for m in $TR_MASKS; do
    e=$(tr_elements "$m")
    [ -n "$e" ] && e="elements = { $e }"
    echo "  set tr_$m { type mark; $e }"
  done
}
tr_elements() {
  local s out=
  for s in $KS_TRANSPORTS; do [ "${s#*/}" = "$1" ] && out="${out:+$out, }${s%/*}"; done
  echo "$out"
}
tr_match() { # tr_match VERDICT_TAIL: one rule per mask set; "@C" in the tail becomes that mask's counter name
  local m
  for m in $TR_MASKS; do echo "    meta mark & $m @tr_$m ${1//@C/ex_tr_$m}"; done
}

# ------------------------------------------------------- overlay as path
# path_install IFACE:ID:TABLE...: the s6path table and the B + 200 + id rules.
path_install() {
  local spec ifc id tbl f pre= post= set
  for spec in "$@"; do
    IFS=: read -r ifc id tbl <<< "$spec"
    set="ct mark set ct mark & 0x00ffffff | $(enc $id) meta mark set meta mark & 0x00ffffff | $(enc $id)"
    pre="$pre
    iifname \"$ifc\" ct direction original ct mark & 0xff000000 == 0 $set counter"
    post="$post
    oifname \"$ifc\" ct direction original ct mark & 0xff000000 == 0 $set counter"
    for f in 4 6; do nsr ip -$f rule add pref $((B + 200 + id)) fwmark "$(enc $id)/$MASK" lookup "$tbl"; done
  done
  local excl
  if [ "$PATH_EXCL" = 1 ]; then excl=$(tr_match return); else excl="    # no transport exclusion (control)"; fi
  nsr nft -f - <<EOF
table inet s6path {
$(tr_sets)
  chain pre {
    type filter hook prerouting priority -140; policy accept;
    ct state untracked return
    meta pkttype != host return
    ip daddr { 224.0.0.0/4, 255.255.255.255 } return
    fib daddr type broadcast return
    ip6 daddr ff00::/8 return$pre
  }
  chain post {
    type filter hook postrouting priority -140; policy accept;
    ct state untracked return
    meta mark & 0xc0000000 == 0x40000000 return
    ip daddr { 224.0.0.0/4, 255.255.255.255 } return
    fib daddr . oif type broadcast return
    ip6 daddr ff00::/8 return
$excl$post
  }
}
EOF
}
path_rules_del() { # path_rules_del ID...: the B + 200 + id rules only
  local id f
  for id in "$@"; do for f in 4 6; do while nsr ip -$f rule del pref $((B + 200 + id)) 2>/dev/null; do :; done; done; done
}
path_remove() { path_rules_del "$@"; nsr nft delete table inet s6path 2>/dev/null; return 0; }
# path_unassign IFACE: stop assigning an overlay's id (its removal), keeping the other assignments.
path_unassign() {
  local h
  for h in $(nsr nft -a list chain inet s6path post | awk -v i="\"$1\"" '$1 == "oifname" && $2 == i {print $NF}'); do nsr nft delete rule inet s6path post handle "$h"; done
  for h in $(nsr nft -a list chain inet s6path pre | awk -v i="\"$1\"" '$1 == "iifname" && $2 == i {print $NF}'); do nsr nft delete rule inet s6path pre handle "$h"; done
}
ct_path_of() { # ct_path_of PROTO DPORT [ORIG_SRC]: path values (field) of the conntrack entries towards that port, both families
  local s=${3:+-s $3}
  { nsr conntrack -L -p "$1" --dport "$2" $s 2>/dev/null; [ -n "$s" ] || nsr conntrack -L -f ipv6 -p "$1" --dport "$2" 2>/dev/null; } |
    grep -o 'mark=[0-9]*' | cut -d= -f2 | while read -r m; do printf '%d\n' $(( (m >> 24) & 0xff )); done | sort -u | tr '\n' ' ' | sed 's/ $//'
}

# ------------------------------------------------------------ kill switch
guard_body() { # guard_body VERDICT: the exceptions, then the verdict
  local id
  echo "    oifname != @uplinks return"
  for id in 1 2; do
    echo "    ct direction reply oifname \"$(upl_if $id)\" ct mark & 0xff000000 == $(enc $id) counter name ex_reply return"
  done
  echo "    meta mark & 0xc0000000 == 0x40000000 counter name ex_probe return"
  tr_match "counter name @C return"
  for id in 1 2; do echo "    oifname \"$(upl_if $id)\" ct label $(lbit $id) counter name ex_label return"; done
  echo "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } counter name ex_nd return"
  echo "    udp sport 68 udp dport 67 counter name ex_dhcp return"
  echo "    udp sport 546 udp dport 547 counter name ex_dhcp return"
  echo "    ct state related meta l4proto { icmp, ipv6-icmp } counter name ex_related return"
  echo "$1"
}
upl_if() { case $1 in 1) echo wana ;; 2) echo wanb ;; esac; }
ks_ruleset() { # the s6ks table on stdout
  local id lab=
  for id in 1 2; do
    # 0x80 + id and 0xc0 + id: both policy classes of uplink id (bit 0x40 masked out).
    lab="$lab
    meta mark & 0xbf000000 == $(enc $((0x80 + id))) ct label set $(lbit $id)"
  done
  local rej drop
  drop() { echo "    counter name $1 drop"; }
  if [ "$KS_VERDICT" = drop ]; then rej=drop
  else rej=reject; fi
  verdict() { # verdict HOOK_COUNTER
    if [ "$rej" = drop ]; then drop "$1"
    else echo "    meta l4proto tcp counter name $1 reject with tcp reset
    counter name $1 reject with icmpx admin-prohibited"; fi
  }
  local post= outskip= id ovs=
  [ "$KS_OUTSKIP" = 1 ] && outskip='
    ct mark & 0xff000000 != 0 return'
  for id in $OV_IDS; do ovs="${ovs:+$ovs, }$(enc $id)"; done
  [ "$KS_OUTSKIP" != 1 ] && [ "$KS_OUTOV" = 1 ] && outskip="
    ct mark & 0xff000000 { $ovs } counter name skip_ov return"
  [ "$KS_POST" = 1 ] && post='  chain ks_post {
    type filter hook postrouting priority 0; policy accept;
    jump guard_post
  }'
  cat <<EOF
table inet s6ks {
  set uplinks { type ifname; elements = { "wana", "wanb" } }
$(tr_sets)
  counter ex_reply {}
  counter ex_probe {}
  counter ex_tr_0x00ffffff {}
  counter ex_tr_0x00ff0000 {}
  counter ex_label {}
  counter ex_nd {}
  counter ex_dhcp {}
  counter ex_related {}
  counter rej_forward {}
  counter rej_output {}
  counter drop_post {}
  counter skip_ov {}
  chain label_pre {
    type filter hook prerouting priority -140; policy accept;
    iifname != "lan" return
    ct direction != original return
    ct mark & 0xff000000 != 0 return$lab
  }
  chain label_out {
    type filter hook output priority -140; policy accept;
    ct direction != original return
    ct mark & 0xff000000 != 0 return$lab
  }
  chain guard_forward {
$(guard_body "$(verdict rej_forward)")
  }
  chain guard_output {
$(guard_body "$(verdict rej_output)")
  }
  chain guard_post {
$(guard_body "$(drop drop_post)")
  }
  chain ks_forward {
    type filter hook forward priority 0; policy accept;
    jump guard_forward
  }
  chain ks_output {
    type filter hook output priority 0; policy accept;$outskip
    jump guard_output
  }
$post
}
EOF
}
ks_install() { ks_ruleset | nsr nft -f -; }
ks_remove() { nsr nft delete table inet s6ks 2>/dev/null; return 0; }
ks_present() { nsr nft list table inet s6ks >/dev/null 2>&1 && echo yes || echo no; }
# ks_transports "SEL..." | "": replaces the transport sets of s6ks and s6path, one transaction per table.
ks_transports() {
  KS_TRANSPORTS=$1
  local t m e tx
  for t in s6ks s6path; do
    nsr nft list table inet $t >/dev/null 2>&1 || continue
    tx=
    for m in $TR_MASKS; do
      e=$(tr_elements "$m")
      tx="$tx
flush set inet $t tr_$m"
      [ -n "$e" ] && tx="$tx
add element inet $t tr_$m { $e }"
    done
    echo "$tx" | nsr nft -f -
  done
}
ks_counters() { # non-zero s6ks counters, "name=packets ..."
  nsr nft -j list counters table inet s6ks 2>/dev/null |
    python3 -c 'import json,sys; c=[o["counter"] for o in json.load(sys.stdin)["nftables"] if "counter" in o]; print(" ".join("%s=%d" % (x["name"], x["packets"]) for x in c if x["packets"]) or "-")' 2>/dev/null || echo "-"
}
ks_reset() { nsr nft reset counters table inet s6ks >/dev/null 2>&1; return 0; }
ks_counter() { local v; v=$(ks_counters | grep -o "\b$1=[0-9]*" | cut -d= -f2); echo "${v:-0}"; }
ks_rejected() { echo $(( $(ks_counter rej_forward) + $(ks_counter rej_output) + $(ks_counter drop_post) )); }

# dns_up: an authoritative dnsmasq in inet (s6.test, hs.s6.test = headscale),
# and the router's dnsmasq for the LAN (no cache, both upstreams queried);
# the router's own resolv.conf points at the IPv4 upstream.
dns_up() {
  nsi dnsmasq --conf-file=/dev/null -k --no-resolv --no-hosts -u root -g root --port=53 \
    --interface=pa --interface=pb --interface=pw --interface=pt --interface=lo \
    --address=/s6.test/198.18.100.10 --address=/s6.test/2001:db8:100::10 --address=/hs.s6.test/198.18.5.2 \
    --pid-file="$RUN/dns-i.pid" --log-queries --log-facility="$RUN/dns-i.log" &
  nsr dnsmasq --conf-file=/dev/null -k --no-resolv --no-hosts -u root -g root --port=53 --cache-size=0 \
    --interface=lan --bind-interfaces --all-servers --server=198.18.100.53 --server=2001:db8:100::53 \
    --pid-file="$RUN/dns-r.pid" --log-queries --log-facility="$RUN/dns-r.log" &
  mkdir -p /etc/netns/$P-r
  echo "nameserver 198.18.100.53" > /etc/netns/$P-r/resolv.conf
  echo "options timeout:2 attempts:1" >> /etc/netns/$P-r/resolv.conf
  sleep 1
}
# ------------------------------------------- provider-side evidence by kind
# On each provider, packets arriving from the router, by kind; "stray" counts
# everything that is not a probe, a tunnel transport, a reply of an inbound
# connection (source port 7 or 8007), ND/RS/MLD, DHCP or an ICMP error;
# "control" counts what goes to headscale's address (Tailscale's control
# plane and its dummy DERP region), outside "stray".
obs4_nft() {
  cat <<EOF
table inet s6obs4 {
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
  chain in {
    type filter hook prerouting priority -390; policy accept;
    iifname != "cust" return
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
  }
}
EOF
}
obs4_up() { local n; for n in a b; do obs4_nft | nsp $n nft -f -; done; }
obs4_reset() { local n; for n in a b; do nsp $n nft reset counters table inet s6obs4 >/dev/null 2>&1; done; return 0; }
obs4() { # obs4 NAME: the counter summed over both providers
  local n t=0 v
  for n in a b; do
    v=$(nsp $n nft -j list counter inet s6obs4 "$1" 2>/dev/null | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])' 2>/dev/null)
    t=$((t + ${v:-0}))
  done
  echo $t
}
obs4_all() { # obs4_all: every non-zero kind, "kind=a/b"
  local k out= va vb
  for k in dns dhcp echo rs mld nd mcast igmpr icmperr control stray; do
    va=$(nsp a nft -j list counter inet s6obs4 $k 2>/dev/null | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])' 2>/dev/null)
    vb=$(nsp b nft -j list counter inet s6obs4 $k 2>/dev/null | python3 -c 'import json,sys; print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])' 2>/dev/null)
    [ "${va:-0}${vb:-0}" != 00 ] && out="$out $k=${va:-0}/${vb:-0}"
  done
  echo "${out:- -}"
}

# ------------------------------------------------- derivation and repair
# derive_wg_watch MODE: emulated derivation of WireGuard's transport selector.
#   event  on every link event of wg0, polling its fwmark for at most 2 s
#          (wg-quick creates the link before configuring it)
#   tick   at the next 10 s reconciliation tick
# A missing or zero fwmark changes nothing (protection kept). Writes
# "<epoch.ns> <mark>" to $RUN/derive.log when the sets are updated.
derive_wg_watch() {
  : > "$RUN/derive.log"
  (
    derive_once() {
      local m
      m=$(nsr wg show wg0 fwmark 2>/dev/null)
      [ -n "$m" ] && [ "$m" != off ] || return 1
      grep -q " $m\$" "$RUN/derive.log" && return 0
      ks_transports "$(printf '0x%08x/0x00ffffff' "$m")${DERIVE_KEEP:+ $DERIVE_KEEP}"
      echo "$(date +%s.%N) $m" >> "$RUN/derive.log"
    }
    if [ "$1" = event ]; then
      nsr ip monitor link 2>/dev/null | while read -r line; do
        case $line in *" wg0:"*|*" wg0@"*)
          for _ in $(seq 1 40); do derive_once && break; sleep 0.05; done ;;
        esac
      done
    else
      while sleep 10; do derive_once; done
    fi
  ) &
  DERIVE_PID=$!
}
derive_stop() { [ -n "${DERIVE_PID:-}" ] && { pkill -P "$DERIVE_PID" 2>/dev/null; kill "$DERIVE_PID" 2>/dev/null; }; DERIVE_PID=; return 0; }

# repair_watch MODE RULESPEC...: emulated repair.
#   event  the s6ks table on nftables' deletion event, rules on routing events
#   tick   both at the next 10 s reconciliation tick
# RULESPEC "PREF FAMILY rule-args" lists the rules to keep. Appends
# "<epoch.ns> repaired WHAT" to $RUN/repair.log.
repair_watch() {
  local mode=$1; shift
  printf '%s\n' "$@" > "$RUN/repair.rules"
  : > "$RUN/repair.log"
  (
    fix_rules() {
      local pref fam args
      while read -r pref fam args; do
        [ -n "$pref" ] || continue
        nsr ip -$fam rule show pref "$pref" | grep -q . && continue
        nsr ip -$fam rule add pref "$pref" $args && echo "$(date +%s.%N) repaired rule $pref v$fam" >> "$RUN/repair.log"
      done < "$RUN/repair.rules"
    }
    fix_table() { [ "$(ks_present)" = no ] && ks_install && echo "$(date +%s.%N) repaired s6ks" >> "$RUN/repair.log"; }
    if [ "$mode" = event ]; then
      nsr nft monitor tables 2>/dev/null | while read -r line; do
        case $line in "delete table inet s6ks"*) fix_table ;; esac
      done &
      nsr ip monitor rule 2>/dev/null | while read -r line; do
        case $line in Deleted*) fix_rules ;; esac
      done &
      wait
    else
      while sleep 10; do fix_table; fix_rules; done
    fi
  ) &
  REPAIR_PID=$!
}
repair_stop() { [ -n "${REPAIR_PID:-}" ] && { pkill -P "$REPAIR_PID" 2>/dev/null; pkill -f "nft monitor tables" 2>/dev/null; pkill -f "ip monitor rule" 2>/dev/null; kill "$REPAIR_PID" 2>/dev/null; }; REPAIR_PID=; return 0; }

# --------------------------------------------------------------- helpers
# timed LABEL NS [s6tool flows arguments]: one flow set, observed: result, errno and time of each flow.
timed() {
  local l=$1 n=$2; shift 2
  nsp "$n" $S6TOOL flows "$@" --state "$RUN/ports" --tag "${l// /_}" > "$RUN/timed.json"
  echo "  OBS [$l] $(python3 -c 'import json,sys; f=json.load(open(sys.argv[1])); print("; ".join("%s %s %s %.3fs" % (x["proto"], x["dst"], "ok" if x["ok"] else x["error"], x["elapsed"]) for x in f))' "$RUN/timed.json")"
  OBSERVED=$((OBSERVED + 1))
}
# errno_of PROTO: the errors of the last timed run for that protocol, "ERR@max_seconds"
errno_of() {
  python3 -c 'import json,sys
f=[x for x in json.load(open(sys.argv[1])) if x["proto"] == sys.argv[2]]
errs=sorted({x["error"] or "ok" for x in f})
print("%s@%.1f" % ("+".join(errs), max(x["elapsed"] for x in f)))' "$RUN/timed.json" "$1"
}
# fast_errno LABEL PROTO EXPECTED_ERR: every flow of the last timed run failed with that errno within a second.
fast_errno() {
  local got
  got=$(python3 -c 'import json,sys
f=[x for x in json.load(open(sys.argv[1])) if x["proto"] == sys.argv[2]]
print("yes" if f and all(x["error"] == sys.argv[3] and x["elapsed"] < 1 for x in f) else "no (%s)" % "; ".join("%s %.2fs" % (x["error"] or "ok", x["elapsed"]) for x in f))' "$RUN/timed.json" "$2" "$3")
  assert_eq "$1" "$got" yes
}
# counter_now rejected | ks:NAME | obs4:NAME: one counter's current value.
counter_now() {
  case $1 in
    rejected) ks_rejected ;;
    ks:*) ks_counter "${1#ks:}" ;;
    obs4:*) obs4 "${1#obs4:}" ;;
  esac
}
