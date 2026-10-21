# S9 helpers: S8a's emulation (lib/netns.sh topology, layout H, S2's mark
# lifecycle, masquerade, port forwarding) with BL-3 selections and policies,
# the provenance label rules of bl3-slots-draft.md §9.2, silent upstream
# failures, emulated health and the s9ct deleter. Sourced by the tN scripts;
# requires root.
#
#  clients 10.1.0.X, fd00:1::X --lan-- router --wana (id 1)-- provA --\
#                                              --wanb (id 2)-- provB ---- inet: echo :5009, WireGuard peers,
#                                              --wanc (id 3)== provC --/        198.18.100.0/24, 2001:db8:100::/64
#
# Selections (tiers "|"-separated, members ","-separated) and their
# last_resort; "shorthand" is uplink = "a", whose empty-table behaviour is the
# policy's fallback (class bit):
#   1 [[a, b]] default   2 [[a], [b]] block   3 [[a], [c]] default
#   4 [[a], [c]] block   5 [[a], [c]] ready   6 uplink a       7 [[a], [b]] default
# Policies, in declaration order, by client host X (10.1.0.X, fd00:1::X):
#   p1 X=11 s1 | p2 12 s2 | p3 13 s3 | p4 14 s4 | p5 15 s5 | p6 16 s6 balance
#   p7 17 s6 block | p8 18 s7; X=2 and X=10 are unmatched.
# Marks: fwmark_mask 0xff000000 (s7lib's SHIFT=24), as S6c and S8a.
# Labels (§9.2): member bit 64 + id, R = 64 (when REC=1), F = 63.
# Health: HEALTHY[4|6], READY, DRAINED are id lists; apply_health fills the
# slot tables and balancing (default stage: a and b in one priority group,
# all_down_policy = "ready") from them and checks the installed routes.

P=${P:-s9}
RUN=${RUN:-/run/s9}
S9_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../s8-flow-offload/s8lib.sh
. "$S9_DIR/../s8-flow-offload/s8lib.sh"
S9CT=${S9CT:-/root/spikes/s9/bin/s9ct}
revision() { # the S9 sources this run used, and the tools
  (cd "$S9_DIR" && sha256sum ./*.sh ./*.py s9ct/src/main.rs s9ct/Cargo.toml) | sed 's/^/# revision: /'
  echo "# s9ct: $(sha256sum "$S9CT" | cut -c1-16)"
  echo "# kernel $(uname -r), $(nft --version), $(ip -V)"
}
REC=${REC:-1}        # [routing] udp_recovery
LABELS=${LABELS:-1}  # label rules installed
KS=${KS:-0}          # kill switch active with the overlay down (D counts for nothing)
CAP=$RUN/cap

declare -A SEL_TIERS=([1]="1,2" [2]="1|2" [3]="1|3" [4]="1|3" [5]="1|3" [6]="1" [7]="1|2")
declare -A SEL_LR=([1]=default [2]=block [3]=default [4]=block [5]=ready [6]=shorthand [7]=default)
POLICIES="p1:11:1:f p2:12:2:t p3:13:3:f p4:14:4:t p5:15:5:t p6:16:6:f p7:17:6:t p8:18:7:f"
SELS="1 2 3 4 5 6 7"
DEFAULT_GROUP="1 2"
declare -A HEALTHY=([4]="1 2 3" [6]="1 2 3")
READY="1 2 3"
DRAINED=""
declare -A PROV=([1]=a [2]=b [3]=C)

cl() { [ "$1" = 4 ] && echo "10.1.0.$2" || echo "fd00:1::$2"; }
has() { case " $2 " in *" $1 "*) return 0 ;; esac; return 1; }
members() { echo "${SEL_TIERS[$1]}" | tr '|,' '  '; }
pol_field() { echo "$1" | cut -d: -f"$2"; }

# usable FAM ID: healthy, ready, not drained (the H of §9.4)
usable() { has "$2" "${HEALTHY[$1]}" && has "$2" "$READY" && ! has "$2" "$DRAINED"; }

mp_route() { # mp_route FAM TABLE ID... (no ids: withdraw)
  local f=$1 tb=$2; shift 2
  if [ $# -eq 0 ]; then route_del "$f" "$tb"; return; fi
  local nh=() id
  for id in "$@"; do
    if [ "$f" = 4 ]; then
      if [ -n "${GW4[$id]}" ]; then nh+=(nexthop via "${GW4[$id]}" dev "${IFACE[$id]}" weight 1)
      else nh+=(nexthop dev "${IFACE[$id]}" weight 1); fi
    else
      nh+=(nexthop via "${GW6[$id]}" dev "${IFACE[$id]}" weight 1)
    fi
  done
  nsr ip "$(fam_flag "$f")" route replace default table "$tb" metric 100 proto "$PROTO" "${nh[@]}"
}

sel_ids() { # sel_ids FAM S: the members the selection's table holds now
  local f=$1 s=$2 tier id out
  for tier in $(echo "${SEL_TIERS[$s]}" | tr '|' ' '); do
    out=""
    for id in ${tier//,/ }; do usable "$f" "$id" && out="$out $id"; done
    [ -n "$out" ] && { echo $out; return; }
  done
  if [ "${SEL_LR[$s]}" = ready ]; then
    for tier in $(echo "${SEL_TIERS[$s]}" | tr '|' ' '); do
      out=""
      for id in ${tier//,/ }; do has "$id" "$READY" && ! has "$id" "$DRAINED" && out="$out $id"; done
      [ -n "$out" ] && { echo $out; return; }
    done
  fi
}

default_ids() { # the balancing route's members now (all_down_policy = "ready")
  local f=$1 id out=""
  for id in $DEFAULT_GROUP; do usable "$f" "$id" && out="$out $id"; done
  if [ -z "$out" ]; then
    for id in $DEFAULT_GROUP; do has "$id" "$READY" && ! has "$id" "$DRAINED" && out="$out $id"; done
  fi
  echo $out
}

route_devs() { # route_devs FAM TABLE: the devices of the table's default route, sorted
  nsr ip "$(fam_flag "$1")" route show table "$2" 2>/dev/null | grep -o 'dev [^ ]*' | awk '{ print $2 }' | sort -u | xargs
}
ids_devs() { local id; for id in "$@"; do echo "${IFACE[$id]}"; done | sort -u | xargs; }

apply_health() { # fill every slot table and balancing from the health state, then read back
  local f s id ok=1
  for f in 4 6; do
    # a path table holds its route while the uplink is ready (SPEC §4.3)
    for id in 1 2 3; do if has "$id" "$READY"; then path_route "$f" "$id" $((T + id)); else route_del "$f" $((T + id)); fi; done
    for s in $SELS; do mp_route "$f" $((T + 64 + s)) $(sel_ids "$f" "$s"); done
    mp_route "$f" "$T" $(default_ids "$f")
  done
  verify_routes
}
verify_routes() { # the installed path, slot and balancing tables against the health state
  local f s id ok=1
  for f in 4 6; do
    for id in 1 2 3; do
      [ "$(route_devs "$f" $((T + id)))" = "$(has "$id" "$READY" && echo "${IFACE[$id]}")" ] || { ok=0; echo "ROUTE MISMATCH f$f path $id"; }
    done
    for s in $SELS; do
      [ "$(route_devs "$f" $((T + 64 + s)))" = "$(ids_devs $(sel_ids "$f" "$s"))" ] || { ok=0; echo "ROUTE MISMATCH f$f s$s: $(route_devs "$f" $((T + 64 + s))) != $(ids_devs $(sel_ids "$f" "$s"))"; }
    done
    [ "$(route_devs "$f" "$T")" = "$(ids_devs $(default_ids "$f"))" ] || { ok=0; echo "ROUTE MISMATCH f$f balancing"; }
  done
  [ "$ok" = 1 ]
}

hmask() { # hmask FAM: the H argument of s9ct ("-" when empty)
  local id out=""
  for id in 1 2 3; do usable "$1" "$id" && out="$out,$id"; done
  [ -n "$out" ] && echo "${out#,}" || echo -
}
dflag() { # dflag FAM P: the default stage gives a healthy path other than P
  local id
  [ "$KS" = 1 ] && { echo 0; return; }
  for id in $DEFAULT_GROUP; do [ "$id" != "$2" ] && usable "$1" "$id" && { echo 1; return; }; done
  echo 0
}

recover() { # recover P [s9ct options]: the deleter for path P with H and D from the health state,
  # only once the installed routes match that state (a batch starts only after the routing succeeded)
  local p=$1; shift
  verify_routes >/dev/null || { echo "REFUSED: the installed routes do not match the health state"; return 1; }
  nsr "$S9CT" recover --mark "$(enc "$p")" --mask "$MASK" \
    --h4 "$(hmask 4)" --d4 "$(dflag 4 "$p")" --h6 "$(hmask 6)" --d6 "$(dflag 6 "$p")" "$@"
}

policy_marks() { # the S2_POLICIES statements: one per policy and family
  local pol name x s cls val f
  for pol in $POLICIES; do
    x=$(pol_field "$pol" 2); s=$(pol_field "$pol" 3); cls=$(pol_field "$pol" 4)
    [ "$cls" = f ] && val=$((0x80 + s)) || val=$((0xc0 + s))
    for f in 4 6; do
      printf '    iifname "lan" ct direction original %s saddr %s meta mark set meta mark & %s | %s return\n' \
        "$([ "$f" = 4 ] && echo ip || echo ip6)" "$(cl "$f" "$x")" "$NOTMASK" "$(enc "$val")"
    done
  done
}

label_text() { # the label table of §9.2, on stdout
  local pol x s cls f id m
  echo "table inet s9lab {"
  echo "  chain pre {"
  echo "    type filter hook prerouting priority -149; policy accept;"
  echo "    iifname \"lan\" ct direction original ct mark & $MASK == 0 jump cls"
  echo "  }"
  echo "  chain cls {"
  for pol in $POLICIES; do
    x=$(pol_field "$pol" 2); s=$(pol_field "$pol" 3); cls=$(pol_field "$pol" 4)
    m=""; for id in $(members "$s"); do m="$m ct label set $((64 + id))"; done
    for f in 4 6; do
      local sel; sel="$([ "$f" = 4 ] && echo ip || echo ip6) saddr $(cl "$f" "$x")"
      printf '    %s meta l4proto udp%s%s%s return\n' "$sel" "$m" \
        "$([ "$REC" = 1 ] && echo ' ct label set 64')" "$([ "$cls" = f ] && echo ' ct label set 63')"
      printf '    %s%s return\n' "$sel" "$m"
    done
  done
  printf '    meta l4proto udp ct label set 63%s return\n' "$([ "$REC" = 1 ] && echo ' ct label set 64')"
  echo "  }"
  echo "}"
}
labels_up() { nsr nft delete table inet s9lab 2>/dev/null; label_text | nsr nft -f -; }
labels_down() { nsr nft delete table inet s9lab 2>/dev/null; true; }

fail_path() { # silent upstream failure: provider ID forwards nothing, still answers ARP/ND
  ip netns exec "$P-${PROV[$1]}" nft -f - <<EOF
table inet s9fail {
  chain fw {
    type filter hook forward priority -300; policy drop;
  }
}
EOF
}
heal_path() { ip netns exec "$P-${PROV[$1]}" nft delete table inet s9fail 2>/dev/null; true; }

cap_start() { # cap_start NAME NS IFACE: UDP capture before any filtering
  mkdir -p "$CAP"
  ip netns exec "$2" tcpdump -i "$3" -U -n -w "$CAP/$1.pcap" udp >/dev/null 2>&1 &
  sleep 0.5
}
cap_stop() { pkill -INT -f "tcpdump -i .* -w $CAP/$1.pcap" 2>/dev/null; sleep 0.3; true; }

udp_start() { # udp_start NAME SRC SPORT DST [PPS]: a client flow, log $LOGS/NAME.log
  nsc python3 "$RUN/s9udp.py" client --src "$2" --sport "$3" --dst "$4" --pps "${5:-10}" --log "$LOGS/$1.log" >/dev/null 2>&1 &
}
udp_stop() { pkill -TERM -f "s9udp.py client .* --log $LOGS/$1.log" 2>/dev/null; true; }
udp_signal() { pkill "-$2" -f "s9udp.py client .* --log $LOGS/$1.log" 2>/dev/null; true; }
last_reply() { awk '$2 == "R" { t = $1 } END { print t + 0 }' "$LOGS/$1.log"; }
first_reply_after() { awk -v t0="$2" '$2 == "R" && $1 > t0 { print $1; exit }' "$LOGS/$1.log"; }
replies_between() { awk -v a="$2" -v b="$3" '$2 == "R" && $1 > a && $1 <= b { n++ } END { print n + 0 }' "$LOGS/$1.log"; }

ct_line() { # ct_line FAM SRC SPORT: the conntrack line of a client flow (original direction)
  nsr conntrack -L -f "$([ "$1" = 4 ] && echo ipv4 || echo ipv6)" -p udp --orig-src "$2" --sport "$3" 2>/dev/null | head -1
}
ct_path() { # the path id of a client flow's entry (0 if none or unassigned)
  local m; m=$(ct_line "$1" "$2" "$3" | grep -o 'mark=[0-9]*' | cut -d= -f2)
  [ -n "$m" ] && echo $(( (m & 0xff000000) >> 24 )) || echo 0
}
ct_id() { nsr "$S9CT" dump 2>/dev/null | awk -v s="src=$2" -v p="sport=$3" '$1 == s && $4 == p { sub("id=", "", $13); print $13; exit }'; }

wg_up() { # wg_up NAME FAM X K [SRC]: client X's WireGuard tunnel over outer family FAM to peer K
  local n=$1 f=$2 x=$3 k=$4 ck sk cp sp port ep src
  ck=$(wg genkey); sk=$(wg genkey); cp=$(echo "$ck" | wg pubkey); sp=$(echo "$sk" | wg pubkey)
  port=$((51800 + k))
  # The peer's address is an interface address (WireGuard answers from the
  # address a packet arrived at only if it is local to an interface, not
  # through the AnyIP ranges).
  if [ "$f" = 4 ]; then ep="198.18.101.$k:$port"; src=10.1.0.$x; nsi ip addr add "198.18.101.$k/32" dev tg
  else ep="[2001:db8:101::$k]:$port"; src=fd00:1::$x; nsi ip -6 addr add "2001:db8:101::$k/128" dev tg nodad; fi
  [ -n "${5:-}" ] && src=$5
  # server side in the internet namespace
  nsi ip link add "S$n" type wireguard
  echo "$sk" > "$RUN/$n.s.key"
  nsi wg set "S$n" listen-port "$port" private-key "$RUN/$n.s.key" peer "$cp" allowed-ips "10.97.$k.2/32"
  nsi ip addr add "10.97.$k.1/24" dev "S$n"; nsi ip link set "S$n" up
  # client side: the outer source chosen by a mark rule and a route's src,
  # installed before the first handshake (WireGuard caches its source)
  nsc ip "$(fam_flag "$f")" rule add fwmark $((0x100 + k)) lookup $((100 + k)) pref $((100 + k))
  if [ "$f" = 4 ]; then nsc ip route add default via 10.1.0.1 src "$src" table $((100 + k))
  else nsc ip -6 route add default via fd00:1::1 src "$src" table $((100 + k)); fi
  nsc ip link add "C$n" type wireguard
  echo "$ck" > "$RUN/$n.c.key"
  nsc wg set "C$n" fwmark $((0x100 + k)) private-key "$RUN/$n.c.key" peer "$sp" endpoint "$ep" allowed-ips "10.97.$k.1/32" persistent-keepalive 25
  nsc ip addr add "10.97.$k.2/24" dev "C$n"; nsc ip link set "C$n" up
}
wg_port() { nsc wg show "C$1" listen-port; }
wg_src() { nsc ip "$(fam_flag "$2")" route show table $((100 + $3)) | grep -o 'src [^ ]*' | cut -d' ' -f2; }   # wg_src NAME FAM K
wg_path() { ct_path "$2" "$(wg_src "$1" "$2" "$3")" "$(wg_port "$1")"; }   # wg_path NAME FAM K
ping_start() { nsc ping -D -n -i 0.2 -W 1 "10.97.$2.1" > "$LOGS/$1.ping" 2>&1 & }
ping_stop() { pkill -f "ping -D -n -i 0.2 -W 1 10.97.$1.1" 2>/dev/null; true; }
ping_first_after() { # first answered inner ping after epoch T
  awk -v t0="$2" '/bytes from/ { gsub(/[\[\]]/, "", $1); if ($1 > t0) { print $1; exit } }' "$LOGS/$1.ping"
}

s9_up() {
  mkdir -p "$LOGS" "$CAP"; chmod 755 "$RUN"
  install -m 644 "$S9_DIR/s9udp.py" "$RUN/"
  S2_POLICIES=$(policy_marks)
  export S2_POLICIES
  s8_up veth
  local x f s
  for x in 10 11 12 13 14 15 16 17 18 19; do
    nsc ip addr add "10.1.0.$x/24" dev lan
    nsc ip -6 addr add "fd00:1::$x/64" dev lan nodad
  done
  for f in 4 6; do
    for s in $SELS; do r_rule "$f" pref $((B + 400 + s)) fwmark "$(enc $((0x80 + s)))/$(enc 0xbf)" lookup $((T + 64 + s)); done
  done
  apply_health || { echo "SETUP: routes do not match the health state"; return 1; }
  if [ "$LABELS" = 1 ]; then labels_up; fi
  nsi python3 "$RUN/s9udp.py" serve >/dev/null 2>&1 &
  nsr sysctl -qw net.netfilter.nf_conntrack_udp_timeout=30 net.netfilter.nf_conntrack_udp_timeout_stream=120 2>/dev/null
  sleep 0.5
  s9_assert
}

s9_assert() { # the setup as text, against what the harness generated
  local f s bad=0
  for f in 4 6; do
    for s in $SELS; do
      nsr ip "$(fam_flag "$f")" rule show pref $((B + 400 + s)) | grep -q "fwmark $(enc $((0x80 + s)))/$(enc 0xbf) lookup $((T + 64 + s))" || { echo "SETUP: rule B+400+$s family $f missing"; bad=1; }
    done
  done
  if [ "$LABELS" = 1 ]; then
    [ "$(nsr nft list chain inet s9lab cls | grep -c 'return')" = $(( $(echo $POLICIES | wc -w) * 4 + 1 )) ] || { echo "SETUP: label rules"; bad=1; }
  fi
  # nft prints (mark & ~mask) | v as mark & (~mask | v) | v
  [ "$(nsr nft list chain inet fault_tolerant_router prerouting | grep -cE 'saddr .* meta mark set meta mark & 0x[89abc][0-9a-f]ffffff \| 0x[89abc][0-9a-f]000000 return')" = $(( $(echo $POLICIES | wc -w) * 2 )) ] || { echo "SETUP: policy marks"; bad=1; }
  [ "$bad" = 0 ]
}

pin_to() { # pin_to IDS...: only these uplinks healthy (new flows start on them); restore with pin_end
  PIN_SAVED4=${HEALTHY[4]}; PIN_SAVED6=${HEALTHY[6]}
  HEALTHY[4]="$*"; HEALTHY[6]="$*"; apply_health
}
pin_end() { HEALTHY[4]=$PIN_SAVED4; HEALTHY[6]=$PIN_SAVED6; apply_health; }

s9_down() { # teardown; the leak sink's count only while the topology exists (not again at the exit trap)
  pkill -f "s9udp.py" 2>/dev/null; pkill -f "tcpdump -i .* -w $CAP/" 2>/dev/null
  if ip netns list | grep -q "^$P-x\b"; then s8_down; else topo_down 2>/dev/null; true; fi
}
s9_next() { s9_down 2>&1 | grep '^OBS  leak sink'; true; }   # between groups: only the leak sink's count
