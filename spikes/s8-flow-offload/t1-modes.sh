#!/bin/bash
# q1: transmit modes and ingress per device variant and flowtable listing,
# shape (S), outbound TCP through the variant's uplink, both families.
#   steady   fast-path packets per direction (egress minus slow path), the
#            conntrack entry, and what the next hop receives (VLAN tag,
#            PPPoE header, source MAC on the LAN)
#   mac-lan  the client's MAC changes and the router's neighbour entry follows:
#            NEIGH resolves the new MAC (the flow continues), DIRECT keeps the
#            cached one (the flow stalls)
#   mac-up   the same for the provider's MAC (the uplink direction)
#   withdraw the uplink's path route is deleted: NEIGH fails destination
#            validation, the packet takes the slow path and meets the path
#            guard (nothing leaves); DIRECT keeps forwarding
# Round 2:
#   move, move-r (bridge) band steering: the client moves to the bridge's
#            other port (a second radio of the same LAN) keeping its MAC
#            address; the old port stays up and its frames for the departed
#            station are lost; move-r: a watcher of the bridge's FDB
#            notifications re-creates the flowtable when the MAC address
#            appears on the new port
#   withdraw-r, cover, cover-r (uplink in DIRECT mode): the path route
#            withdrawn with the flowtable re-created (PolyWAN's own change);
#            a host route via a in main for the destination (another
#            program's change) without and with a watcher re-creating the
#            flowtable on the route notification
# Round 3:
#   mac-lan-r (LAN direction in DIRECT mode) the client's MAC changes with a
#            watcher of neighbour notifications re-creating the flowtable
#   oneway, oneway-r (uplink in DIRECT mode) a UDP flow whose replies stop
#            (dropped at the server's side), then a main-table host route via
#            a: no NEIGH reply direction tears the entry down; without and
#            with the watcher's re-creation
#   variant bridge-pppoe: DIRECT in both directions on 7.1
# S8b G0 part 5: variant vlan-pppoe (PPPoE over a VLAN), the whole stack
# listed; the provider's receive counters on its VLAN (PPPoE frames, bare
# IP frames) and on the lower veth (untagged frames of the flow).
# VARIANTS selects the variants (default "veth bridge vlan").
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8lib.sh"
revision
trap 's8_down' EXIT

CMAC=02:5e:00:00:00:02 CMAC2=02:5e:00:00:00:12 CMAC_B=02:5e:00:00:00:22
PMAC=02:5e:00:00:01:01 PMAC2=02:5e:00:00:01:11

# One flow, one probe. Prints the evidence words and sets R_* for the checks.
probe() { # probe FAM PROBE
  local f=$1 pr=$2 p t0 e
  flow_start "m-$VARIANT-$LISTING-$f-$pr" "$f" out tcp; p=$FLOW_PORT
  local name="m-$VARIANT-$LISTING-$f-$pr"
  sleep 1; ev_reset; rx_flush "$RXNS" "$RXDEV"; [ -z "$RXDEV2" ] || rx_flush C "$RXDEV2"; sleep 1
  R_STEADY="$(ev "$p") $(ct_of "$f" "$p")"
  R_RX=$(rx "$RXNS" "$RXDEV" "$p")
  R_RX2=""; [ -z "$RXDEV2" ] || R_RX2=$(rx C "$RXDEV2" "$p")
  flow_pause "$name"
  ev_reset; rx_flush "$RXNS" "$RXDEV"; local u0; u0=$(unr_now "$f"); rm -f "$LOGS/watch.done"
  case $pr in
    mac-lan) mac_swap c lan "$LANIF" "$CADDR" "$CMAC2" ;;
    mac-lan-r) watch "ip $(fam_flag "$f") monitor neigh" "lladdr $CMAC2"; mac_swap c lan "$LANIF" "$CADDR" "$CMAC2"; watched ;;
    mac-up)  mac_swap "$UPNS" "$UPPDEV" "${IFACE[$UPL]}" "$UPGW" "$PMAC2" ;;
    withdraw) route_del "$f" $((T + UPL)) ;;
    withdraw-r) route_del "$f" $((T + UPL)); ft_recreate ;;
    cover) cover_a "$f" add ;;
    cover-r) watch "ip $(fam_flag "$f") monitor route" "$FLOW_DST"; cover_a "$f" add; watched ;;
    move) move_client ;;
    move-r) watch "bridge monitor fdb" "$CMAC dev lan2"; move_client ;;
  esac
  t0=$(now); flow_resume "$name"
  sleep 1.5
  R_AFTER="$(ev "$p") $(ct_of "$f" "$p") unreach=$(( $(unr_now "$f") - u0 ))"
  R_RXA=$(rx "$RXNS" "$RXDEV" "$p")
  R_LOG=$(flow_stats "$name" "$t0")
  R_WATCH=$( [ -e "$LOGS/watch.done" ] && awk -v t="$t0" '{ printf "re-created %.0f ms after the resume, exit %s", ($1 - t) * 1000, $2 }' "$LOGS/watch.done" || echo "no re-creation")
  R_WS=$(watch_ok)
  pkill -f "monitor (route|fdb|neigh)" 2>/dev/null
  flow_end "$name" "$p"
  case $pr in
    mac-lan|mac-lan-r) mac_swap c lan "$LANIF" "$CADDR" "$CMAC" ;;
    mac-up)  mac_swap "$UPNS" "$UPPDEV" "${IFACE[$UPL]}" "$UPGW" "$PMAC" ;;
    withdraw|withdraw-r) path_route "$f" "$UPL" $((T + UPL)) ;;
    cover|cover-r) cover_a "$f" del ;;
    move|move-r) move_back ;;
  esac
  ft_recreate
  obs "v$f $VARIANT [$LISTING] $pr: steady {$R_STEADY} rx {$R_RX} after {$R_AFTER} rx {$R_RXA} client {$R_LOG}$( case $pr in *-r) echo " watcher: $R_WATCH" ;; esac)"
}
# oneway FAM 0|1: a UDP flow at 200 datagrams per second, its replies then
# dropped at the server's side, then a main-table host route via a for its
# destination; with 1, a watcher re-creates the flowtable on the route
# notification and the evidence starts once it did. Sets R_ONE.
oneway() {
  local f=$1 r=$2 p d snd
  NEXT_PORT=$((NEXT_PORT + 1)); p=$NEXT_PORT; next_dst; d=$(dst "$f"); FLOW_DST=$d
  nsc python3 "$RUN/s8push.py" seq "$d" --sport "$p" --rate 200 --duration 6 >/dev/null &
  snd=$!
  sleep 1.5
  local c0; c0=$(ct_of "$f" "$p")
  nsi nft add table inet s8mute "{ chain o { type filter hook output priority 0; policy accept; udp sport 7 udp dport $p drop; }; }"
  sleep 0.5; rm -f "$LOGS/watch.done"
  [ "$r" = 0 ] || watch "ip $(fam_flag "$f") monitor route" "$d"
  ev_reset; rx_flush "$RXNS" "$RXDEV"
  cover_a "$f" add
  if [ "$r" = 1 ]; then
    local i; for i in $(seq 1 50); do [ -e "$LOGS/watch.done" ] && break; sleep 0.05; done
    ev_reset; rx_flush "$RXNS" "$RXDEV"
  fi
  sleep 1.5
  R_AFTER="$(ev "$p") $(ct_of "$f" "$p")"; R_RXA=$(rx "$RXNS" "$RXDEV" "$p")
  R_ONE="$(via_up "$R_AFTER") $(pkts "$R_AFTER" o wana)"; R_WS=$(watch_ok)
  obs "v$f $VARIANT [$LISTING] oneway-$r: before {$c0} after {$R_AFTER} rx {$R_RXA} -> through ${IFACE[$UPL]} and a: $R_ONE$( [ "$r" = 1 ] && [ ! -e "$LOGS/watch.done" ] && echo " (no re-creation seen)")"
  pkill -f "monitor route" 2>/dev/null
  cover_a "$f" del; nsi nft delete table inet s8mute
  wait "$snd"; nsr conntrack -D -p udp --sport "$p" >/dev/null 2>&1; ft_recreate
}
# watched: wait (up to 2.5 s) for the watcher's re-creation, so that what is
# counted afterwards follows the retirement (the interval itself is q3's).
watched() { local i; for i in $(seq 1 50); do [ -e "$LOGS/watch.done" ] && return; sleep 0.05; done; }
# watch CMD PATTERN: re-create the flowtable at the first line of CMD (in the
# router) matching PATTERN, as PolyWAN's netlink watcher would; watch.done
# holds the time and the re-creation's exit status. watch_ok: "watch=ok" only
# if the re-creation ran and succeeded.
watch_ok() { awk '$2 == 0 { ok = 1 } END { print ok ? "watch=ok" : "watch=fail" }' "$LOGS/watch.done" 2>/dev/null || echo watch=fail; }
watch() {
  ( nsr $1 | while read -r l; do case $l in *"$2"*) ft_recreate; echo "$(now) $?" >"$LOGS/watch.done"; break ;; esac; done ) &
  sleep 0.3
}
# cover_a FAM add|del: a host route via a in main for the flow's destination.
cover_a() {
  if [ "$1" = 4 ]; then nsr ip -4 route "$2" "$FLOW_DST" via 192.0.2.1 dev wana
  else nsr ip -6 route "$2" "$FLOW_DST" via fe80::1 dev wana; fi
}
# Band steering: the client leaves the port "lan" (its frames there are lost
# both ways, the port stays up) and continues on "lanb" (the bridge's port
# lan2) with the same MAC and addresses.
move_client() {
  nsc nft -f - <<NFT
table netdev s8gone {
  chain i { type filter hook ingress device "lan" priority 0; policy drop; }
  chain e { type filter hook egress device "lan" priority 0; policy drop; }
}
NFT
  nsc ip link set lanb address "$CMAC"
  move_addrs "$P-c" lan lanb
  nsc ip -4 route replace default via 10.1.0.1 dev lanb; nsc ip -6 route replace default via fd00:1::1 dev lanb
}
move_back() {
  move_addrs "$P-c" lanb lan; nsc ip link set lanb address "$CMAC_B"
  nsc nft delete table netdev s8gone
  nsc ip -4 route replace default via 10.1.0.1 dev lan; nsc ip -6 route replace default via fd00:1::1 dev lan
  sleep 0.3
}
w() { local x; for x in $1; do [ "${x%%=*}" = "$2" ] && { echo "${x#*=}"; return; }; done; echo 0; }
# pkts WORDS DIR DEV: z + m packets of direction DIR on DEV
pkts() { local v; v=$(w "$1" "$2:$3"); echo $(( ${v%/*} + ${v#*/} )); }
# Fast path per direction = packets at the lowest device minus the slow path
# (the client port "lan" sees every LAN-bound packet, whatever the mode).
fastpath() { # fastpath WORDS: "o r" fast-path packets per direction
  local o r
  local lo; lo=$(pkts "$1" o "$OLOW")
  # PPPoE frames pushed by the fast path on the lower device (7.1's DIRECT)
  # bypass wanc's egress chain: the provider's count of PPPoE IP frames
  # (every packet of the flow, either path) is the reference then.
  [[ $VARIANT != *pppoe ]] || [ "$(w "$R_RX" pppip)" -le "$lo" ] || lo=$(w "$R_RX" pppip)
  o=$(( lo - $(w "$1" slow_o) ))
  r=$(( $(pkts "$1" r lan) - $(w "$1" slow_r) ))
  echo "$o $r"
}
uplinks_o() { # uplinks_o WORDS: original-direction packets on every uplink and wanx (PPPoE frames: the provider's count)
  local d n=0; for d in wana wanb wanb.100 wanc wanx ulc; do n=$((n + $(pkts "$1" o "$d"))); done
  [[ $VARIANT != *pppoe ]] || n=$((n + $(w "$R_RXA" pppip)))
  echo $n
}
via_up() { # via_up WORDS: original-direction packets through the variant's uplink
  local n=$(( $(pkts "$1" o "${IFACE[$UPL]}") + $(pkts "$1" o "$OLOW") ))
  [[ $VARIANT != *pppoe ]] || n=$((n + $(w "$R_RXA" pppip)))
  echo $n
}

for VARIANT in ${VARIANTS:-veth bridge vlan}; do
  log "######## variant $VARIANT"
  s8_up "$VARIANT"
  case $VARIANT in
    veth)   LISTINGS=("l3:lan, wana, wanb, wanc"); UPL=1 ;;
    bridge) LISTINGS=("l3:br-lan, wana, wanb, wanc" "port:br-lan, lan, lan2, wana, wanb, wanc"); UPL=1 ;;
    vlan)   LISTINGS=("l3:lan, wana, wanb.100, wanc" "lower:lan, wana, wanb.100, wanb, wanc"); UPL=2 ;;
    pppoe)  LISTINGS=("l3:lan, wana, wanb, wanc" "lower:lan, wana, wanb, wanc, ulc"); UPL=3 ;;
    bridge-pppoe) LISTINGS=("port:br-lan, lan, lan2, wana, wanb, wanc, ulc"); UPL=3 ;;
    vlan-pppoe) LISTINGS=("lower:lan, wana, wanb, wanc, ulc.100, ulc"); UPL=3 ;;
  esac
  case $UPL in
    1) UPNS=a UPPDEV=cust OLOW=wana ;;
    2) UPNS=b UPPDEV=cust.100 OLOW=wanb ;;
    3) UPNS=C UPPDEV=ulc OLOW=wanc ;;
  esac
  # What the next hop receives: the provider's lower device (VLAN, PPPoE) or the client (bridge).
  case $VARIANT in
    vlan) RXNS=b RXDEV=cust ;;
    pppoe|bridge-pppoe) RXNS=C RXDEV=ulc ;;
    vlan-pppoe) RXNS=C RXDEV=ulc.100 ;;
    *) RXNS=c RXDEV=lan ;;
  esac
  rx_up "$RXNS" "$RXDEV"
  RXDEV2=""; [ "$VARIANT" != vlan-pppoe ] || { RXDEV2=ulc; rx_up C ulc; }
  ip -n "$P-c" link set lan address "$CMAC"
  [[ $VARIANT != bridge* ]] || ip -n "$P-c" link set lanb address "$CMAC_B"
  [ "$UPL" = 3 ] || ip -n "$P-$UPNS" link set "$UPPDEV" address "$PMAC"
  nsr ip neigh flush all
  RMAC_BR=$(nsr cat "/sys/class/net/$LANIF/address"); RMAC_PORT=$(nsr cat /sys/class/net/lan/address)
  eg_up
  for f in 4 6; do balance "$f" "$UPL"; done
  for spec in "${LISTINGS[@]}"; do
    LISTING=${spec%%:*}; ft_up "${spec#*:}"
    log "== $VARIANT, flowtable devices { ${spec#*:} }"
    for f in 4 6; do
      [ "$f" = 4 ] && CADDR=10.1.0.2 || CADDR=fd00:1::2
      if [ "$f" = 4 ]; then UPGW=${GW4[$UPL]:-203.0.113.1}; else UPGW=fe80::1; fi
      probe "$f" mac-lan
      read -r fo fr <<<"$(fastpath "$R_STEADY")"
      check "v$f $VARIANT [$LISTING] steady: offloaded, path $UPL" "offload=1 field=0x$UPL " "$R_STEADY"
      check "v$f $VARIANT [$LISTING] steady: fast-path packets in both directions (o=$fo r=$fr)" '^[1-9][0-9]* [1-9][0-9]*$' "$fo $fr"
      check "v$f $VARIANT [$LISTING] steady: offloaded packets leave with the field empty" "^0$" "$(echo "$R_STEADY" | grep -o '=[0-9]*/[1-9][0-9]*' | wc -l)"
      case $VARIANT in
        vlan)  check "v$f $VARIANT [$LISTING] the provider receives no untagged frame of the flow on its lower device" "^none " "$R_RX" ;;
        pppoe|bridge-pppoe) check "v$f $VARIANT [$LISTING] the provider receives no bare IP frame of the flow on its lower device" "^none " "$R_RX" ;;
        vlan-pppoe)
          check "v$f $VARIANT [$LISTING] the provider receives no bare IP frame of the flow on its VLAN, nor an untagged frame on its lower device" "^none .* none " "$R_RX $R_RX2"
          obs "v$f $VARIANT [$LISTING] provider's VLAN {$R_RX}, lower device {$R_RX2}" ;;
        bridge) obs "v$f $VARIANT [$LISTING] source MACs at the client: $R_RX (bridge $RMAC_BR, port $RMAC_PORT)" ;;
      esac
      if [ "$fo" -lt 5 ] || [ "$fr" -lt 5 ]; then
        obs "v$f $VARIANT [$LISTING] the flow broke once offloaded: modes not probed"
        continue
      fi
      LAN_MODE=$( [[ $(w "$R_LOG" echo) -ge 5 ]] && echo NEIGH || echo DIRECT )
      obs "v$f $VARIANT [$LISTING] LAN direction behaves as $LAN_MODE"
      if [ "$UPL" = 3 ]; then
        UP_MODE=unknown   # a new server MAC would end the PPPoE session: the withdrawal tells instead
      else
        probe "$f" mac-up
        UP_MODE=$( [[ $(w "$R_LOG" echo) -ge 5 ]] && echo NEIGH || echo DIRECT )
        obs "v$f $VARIANT [$LISTING] uplink direction behaves as $UP_MODE"
      fi
      case "$VARIANT:$LISTING" in
        bridge:port) EXP_LAN=DIRECT EXP_UP=NEIGH ;;
        pppoe:lower|vlan-pppoe:lower) EXP_LAN=NEIGH; [[ $(uname -r) == 6.1* ]] && EXP_UP=NEIGH || EXP_UP=DIRECT ;;
        bridge-pppoe:port) EXP_LAN=DIRECT; [[ $(uname -r) == 6.1* ]] && EXP_UP=NEIGH || EXP_UP=DIRECT ;;
        *) EXP_LAN=NEIGH EXP_UP=NEIGH ;;
      esac
      probe "$f" withdraw
      [ "$UP_MODE" != unknown ] || UP_MODE=$( [ "$(uplinks_o "$R_AFTER")" = 0 ] && echo NEIGH || echo DIRECT )
      check "v$f $VARIANT [$LISTING] transmit modes as the source predicts (LAN uplink)" "^$EXP_LAN $EXP_UP$" "$LAN_MODE $UP_MODE"
      if [ "$UP_MODE" = NEIGH ]; then
        check "v$f $VARIANT [$LISTING] path route withdrawn: nothing of the flow leaves through an uplink" "^0$" "$(uplinks_o "$R_AFTER")"
        check "v$f $VARIANT [$LISTING] path route withdrawn: the flow stops" "^echo=0 " "$R_LOG"
      else
        obs "v$f $VARIANT [$LISTING] DIRECT uplink, path route withdrawn: $(uplinks_o "$R_AFTER") packets still left through an uplink"
        probe "$f" withdraw-r
        check "v$f $VARIANT [$LISTING] DIRECT uplink, path route withdrawn with the flowtable re-created: nothing leaves through an uplink, the flow stops" "^0 echo=0 " "$(uplinks_o "$R_AFTER") $R_LOG"
        probe "$f" cover
        obs "v$f $VARIANT [$LISTING] DIRECT uplink, main host route via a, no re-creation: $(via_up "$R_AFTER") packets through ${IFACE[$UPL]}, $(pkts "$R_AFTER" o wana) through a"
        probe "$f" cover-r
        check "v$f $VARIANT [$LISTING] DIRECT uplink, main host route via a with the watcher's re-creation: the re-creation succeeded, nothing through ${IFACE[$UPL]}, the main route followed" "^watch=ok 0 [1-9]" "$R_WS $(via_up "$R_AFTER") $(pkts "$R_AFTER" o wana)"
        oneway "$f" 0
        obs "v$f $VARIANT [$LISTING] DIRECT uplink, replies stopped, main host route via a, no re-creation: through ${IFACE[$UPL]} and a: $R_ONE"
        oneway "$f" 1
        check "v$f $VARIANT [$LISTING] DIRECT uplink, replies stopped, main host route via a, after the watcher's re-creation: the re-creation succeeded, nothing through ${IFACE[$UPL]}, the main route followed" "^watch=ok 0 [1-9]" "$R_WS $R_ONE"
      fi
      if [ "$LAN_MODE" = DIRECT ]; then
        probe "$f" mac-lan-r
        check "v$f $VARIANT [$LISTING] DIRECT LAN direction, the client's MAC changed with the neighbour watcher's re-creation: the re-creation succeeded, the flow continues" "^watch=ok echo=([5-9]|[1-9][0-9]+) " "$R_WS $R_LOG"
      fi
      if [[ $VARIANT == bridge* ]]; then
        probe "$f" move
        obs "v$f $VARIANT [$LISTING] band steering, no re-creation: client {$R_LOG}$( [ "$VARIANT" = bridge ] && echo ", frames still sent to the old port {$R_RXA}")"
        probe "$f" move-r
        check "v$f $VARIANT [$LISTING] band steering with the FDB watcher's re-creation: the re-creation succeeded, the flow continues on the new port" "^watch=ok echo=([5-9]|[1-9][0-9]+) " "$R_WS $R_LOG"
      fi
    done
  done
  s8_down
done
summary
