#!/bin/bash
# S7b q10: 2.0 behaviours under layout H, AS-48 and FR-SYS-2.
#   selections: 1 = b, 3 = empty; balancing a; c is ready but not in the
#   balancing route (like a drained uplink).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s7lib.sh"
revision
trap s7_down EXIT
OK='"error": null'
REJ='"error": "(EHOSTUNREACH|ENETUNREACH|EACCES|EPERM)"'

s7_up
nsr $PEER serve >/dev/null 2>&1 &          # a router service on port 7
# Forwarded policies by destination: .201 -> selection 1, .202 -> selection 3
# falling through, .203 -> selection 3 terminal (and ::c9, ::ca, ::cb).
pol() { echo "    iifname \"lan\" ct direction original $1 daddr $2 meta mark set meta mark & $NOTMASK | $3 return"; }
NFT_POLICIES="$(pol ip 198.18.100.201 "$(sval 1)")
$(pol ip 198.18.100.202 "$(sval 3)")
$(pol ip 198.18.100.203 "$(tval 3)")
$(pol ip6 2001:db8:100::c9 "$(sval 1)")
$(pol ip6 2001:db8:100::ca "$(sval 3)")
$(pol ip6 2001:db8:100::cb "$(tval 3)")"
export NFT_POLICIES
ftr_nft 1 2 3
nsc sysctl -qw net.ipv4.ip_nonlocal_bind=1 net.ipv6.ip_nonlocal_bind=1

install_h() {
  local f=$1
  layout_h "$f"; sel_fill "$f" 1 2; sel_empty "$f" 3; h_sel "$f" 1; h_sel "$f" 3
}
# kase LABEL FAM NS KIND DST EGRESS_RE RESULT_RE ARGS...
kase() {
  local label=$1 f=$2 ns=$3 kind=$4 d=$5 ere=$6 rre=$7; shift 7
  nsr nft flush set inet s7obs "e$f"
  local r; r=$(ip netns exec "$P-$ns" $SOCK "$kind" "$d" "$@"); sleep 0.2
  check "v$f $label: egress" "$ere" "$(egress "$f" "$d")"
  [ -n "$rre" ] && check "v$f $label: result" "$rre" "$r"
  true
}

for f in 4 6; do
  install_h "$f"
  next_dst; d=$(dst "$f")
  kase "router, unbound: balancing (a)" "$f" r tcp "$d" '^a/a:[0-9]+$' "$OK"
  kase "router, bound to b's address: b" "$f" r tcp "$d" '^b/b:[0-9]+$' "$OK" --src "$(ftr_src "$f" 2)"
  kase "router, bound to c's address (c outside balancing, like a drained uplink): c" "$f" r tcp "$d" '^c/c:[0-9]+$' "$OK" --src "$(ftr_src "$f" 3)"
  route_del "$f" $((T + 3))
  kase "router, bound to c's address, c's path table empty: source guard" "$f" r tcp "$d" '^none$' "$REJ" --src "$(ftr_src "$f" 3)"
  path_route "$f" 3 $((T + 3))

  # Router services answer through the arrival uplink (INV-5).
  [ "$f" = 4 ] && CL=198.18.100.250 || CL=2001:db8:100::fa
  for id in 1 2; do
    nsr nft flush set inet s7obs "e$f"
    r=$(nsi $SOCK tcp "$(ftr_src "$f" "$id")" --src "$CL"); sleep 0.2
    l=$(echo a b | cut -d' ' -f$id)
    check "v$f inbound to the router through $l: replies through $l" "^$l/$l:[0-9]+$" "$(egress "$f" "$CL")"
    check "v$f   result" "$OK" "$r"
  done

  # Forwarded traffic with and without policy values.
  if [ "$f" = 4 ]; then D1=198.18.100.201 D2=198.18.100.202 D3=198.18.100.203; else D1=2001:db8:100::c9 D2=2001:db8:100::ca D3=2001:db8:100::cb; fi
  next_dst; d=$(dst "$f")
  kase "forwarded, no policy: balancing (a)" "$f" c tcp "$d" '^a/a:[0-9]+$' "$OK"
  kase "forwarded, selection 1: b" "$f" c tcp "$D1" '^b/b:[0-9]+$' "$OK"
  kase "forwarded, selection 3 empty, falling through: a" "$f" c tcp "$D2" '^a/a:[0-9]+$' "$OK"
  # Asserted on egress only: the client's error depends on ICMP rate limits (S2).
  kase "forwarded, selection 3 empty, terminal: nothing leaves" "$f" c tcp "$D3" '^none$' "" --timeout 0.5

  # Probes (INV-6) and FR-SYS-2: an unmarked probe reply passes the IPv4
  # reverse-path check through the source rule, with an empty active set and
  # with an 'iif lo uidrange 0-0' terminal policy installed.
  [ "$f" = 4 ] && PT=1.1.1.1 || PT=2606:4700:4700::1111
  balance "$f"
  h_local "$f" 5 3 term uidrange 0-0
  nsr nft flush set inet s7obs "e$f"
  r=$(nsr $SOCK icmp "$PT" --mark "$(enc 0x41)" --device wana --src "$(ftr_src "$f" 1)")
  sleep 0.2
  check "v$f probe of a, empty active set, uid-0 terminal policy: through a" '^a/a:[0-9]+$' "$(egress "$f" "$PT")"
  check "v$f   reply received (reverse-path check passed)" '"reply": true' "$r"
  nsr nft flush set inet s7obs "e$f"
  r=$(nsi $SOCK tcp "$(ftr_src "$f" 1)" --src "$CL"); sleep 0.2
  check "v$f inbound to the router with the same uid-0 terminal policy: answered through a" '^a/a:[0-9]+$' "$(egress "$f" "$CL")"
  h_local_del "$f" 5
  balance "$f" 1

  # AS-48: a forwarded packet whose source is a router address (b's), from
  # the LAN, unmarked and with policy values; IPv4 with accept_local = 1.
  [ "$f" = 4 ] && nsr sysctl -qw net.ipv4.conf.lan.accept_local=1
  next_dst; d=$(dst "$f")
  kase "AS-48: forwarded with b's source, no policy: balanced (a), not the source rule" "$f" c sendto "$d" '^a/a:[0-9]+$' "" --src "$(ftr_src "$f" 2)" --transparent --timeout 0.3
  kase "AS-48: forwarded with b's source, selection 3 terminal: rejected, not the source rule" "$f" c sendto "$D3" '^none$' "" --src "$(ftr_src "$f" 2)" --transparent --timeout 0.3
  r_rule "$f" pref $((B + 299)) from "$(ftr_src "$f" 2)" lookup $((T + 2))
  kase "AS-48 control: a source rule without iif lo captures it (b)" "$f" c sendto "$d" '^b/b:[0-9]+$' "" --src "$(ftr_src "$f" 2)" --transparent --timeout 0.3
  r_rule_del "$f" pref $((B + 299)) from "$(ftr_src "$f" 2)" lookup $((T + 2))
  [ "$f" = 4 ] && nsr sysctl -qw net.ipv4.conf.lan.accept_local=0
done
# The IPv4 martian check without accept_local, recorded.
next_dst
nsr nft flush set inet s7obs e4
nsc $SOCK sendto "$D4" --src 198.51.100.2 --transparent --timeout 0.3 >/dev/null; sleep 0.2
obs "v4 forwarded with b's source, accept_local = 0: egress $(egress 4 "$D4") (expected none: martian)"

summary
