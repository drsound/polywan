#!/bin/bash
# S8b Q2-F: functional checks on the real devices before any timing (Q2
# operating plan; review findings 1 and 2). Three stacks on the router's
# two NICs, the whole stack listed in the flowtable:
#   plain   LAN on the USB adapter (lan), uplink a untagged on the
#           built-in port (wana); flows pinned to a (path 1)
#   vlan    the same with the flows pinned to uplink b, VLAN 20 over the
#           built-in port (wanb; path 2)
#   bridge  the LAN is br-lan over the USB adapter's port, the port listed
#           (S8a: the LAN direction then transmits DIRECT); path 1
# Per stack and family, a TCP and a UDP flow from the client host to an
# internet server (s7sock.py, 100 requests per second, echoed); on the
# plain stack also both inbound through a's port forwarding (from the
# internet namespace to the router's a address, port 8007, to the client).
# Production rules with the slow path counted in a separate table
# (FT_DIAG=ext, G0 part 4); egress per flow, direction and device on the
# router (netdev egress chains, s8eg); provider side: the internet
# namespace's per-provider tuple sets (s8bpath); admissions: a return
# probe on flow_offload_add (successful returns only, validated in G0).
#   steady      admitted (at least one successful insertion since the flow
#               started), offloaded with its path value; fast-path packets
#               in both directions (router egress minus slow path), the
#               slow path empty, offloaded packets leaving with the field
#               empty; nothing on another uplink or the OS default; the
#               provider side sees it at its uplink's provider only; the
#               client side gets its echoes without error
#   retirement  the offload objects replaced under traffic (ft_replace):
#               a new successful insertion, offloaded again, its provider
#               only, no echo lost
#   withdrawal  the flow's path route deleted with a retirement (the
#               daemon's response to a failed uplink); counted from the
#               retirement's completion (packets sent before it may still
#               use the fast path: Q5's interval): nothing of the flow
#               leaves through any uplink or the OS default, no echo
#   restore     the path route back with a retirement: re-admitted, fast
#               path in both directions through its uplink's provider
#               only; UDP: echoes again (s7sock.py's TCP client stops
#               reading after its first timeout, so TCP is judged at the
#               router and the provider)
# The leak sink stays at zero over each stack. PPPoE over VLAN is not run
# on this hardware (functionally unverified, stated so in the report).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/q2lib.sh"
OUT=${OUT:-/root/spikes/s8/out/q2/q2-func}
q2_driver_init "$OUT"
FT_DIAG=ext FT_RETIRE=replace
TR=/sys/kernel/tracing
probe_off() { echo 0 >"$TR/events/s8b/fadd/enable" 2>/dev/null; echo '-:s8b/fadd' >>"$TR/kprobe_events" 2>/dev/null; true; }
trap 'probe_off; nsr nft delete table netdev s8eg 2>/dev/null; nsr nft delete table inet s8diag 2>/dev/null; rr client q2_inhibit off' EXIT
probe_off
echo 'r:s8b/fadd flow_offload_add ret=$retval:s32' >>"$TR/kprobe_events"
echo 'ret == 0' >"$TR/events/s8b/fadd/filter"
echo 1 >"$TR/events/s8b/fadd/enable"
echo 1 >"$TR/tracing_on"
adds() { grep -c 'fadd:' "$TR/trace"; }   # successful insertions since the trace was cleared

w() { local x; for x in $1; do [ "${x%%=*}" = "$2" ] && { echo "${x#*=}"; return; }; done; echo 0; }
pkts() { local v; v=$(w "$1" "$2:$3"); echo $(( ${v%/*} + ${v#*/} )); }   # pkts WORDS DIR DEV
sum_devs() { local n=0 d; for d in $3; do n=$((n + $(pkts "$1" "$2" "$d"))); done; echo $n; }
stats() { rr "$ROLE" q2_flow stats "$NAME" "$@"; }

N=10
# flowcheck STACK FAM PROTO DIR UPL: one flow through the four phases
flowcheck() {
  local st=$1 f=$2 pr=$3 dir=$4 upl=$5 port dst dport t prov tag S A L o r up_dir lan_dir other
  N=$((N + 1)); port=$((42000 + N)); NAME=q2f-$st-$f-$pr-$dir
  if [ "$dir" = out ]; then
    ROLE=client dport=7 up_dir=o lan_dir=r
    [ "$f" = 4 ] && dst=198.18.100.$N || dst=2001:db8:100::$(printf '%x' "$N")
  else
    ROLE=uplink dport=8007 up_dir=r lan_dir=o
    [ "$f" = 4 ] && dst=${SRC4[$upl]} || dst=${SRC6[$upl]}
  fi
  other="wanc wanx"; [ "$upl" = 2 ] || other="$other wanb"   # VLAN b's fast path transmits on its lower device wana
  tag="v$f $st $pr $dir (path $upl)"
  [ "$upl" = 1 ] && prov="a=[1-9][0-9]* b=0 cross=0" || prov="a=0 b=[1-9][0-9]* cross=0"
  log "== $tag"
  echo >"$TR/trace"
  rr "$ROLE" q2_flow start "$NAME" "$pr" "$port" "$dst" "$( [ "$dir" = in ] && echo in)" || { check "$tag: flow started" "^ok$" "no"; return; }
  sleep 2
  A=$(adds)
  ev_reset; rr uplink prov_reset; t=$EPOCHREALTIME; sleep 2
  S="$(ev "$port") $(ct_of "$f" "$port" "$pr" "$dst" "$dport")"; L=$(stats "$t")
  o=$(( $(sum_devs "$S" "$up_dir" "wana wanb") - $(w "$S" "slow_$up_dir") ))
  r=$(( $(pkts "$S" "$lan_dir" lan) - $(w "$S" "slow_$lan_dir") ))
  obs "$tag steady: {$S} client {$L} admissions $A"
  check "$tag steady: admitted and offloaded with path $upl" "^[1-9][0-9]* offload=1 field=0x$upl " "$A $(ct_of "$f" "$port" "$pr" "$dst" "$dport")"
  check "$tag steady: fast path in both directions (uplink-bound $o, LAN-bound $r), slow path empty" "^([1-9][0-9]{2,}) ([1-9][0-9]{2,}) 0 0$" "$o $r $(w "$S" slow_o) $(w "$S" slow_r)"
  check "$tag steady: offloaded packets leave with the field empty" "^0$" "$(echo "$S" | grep -o '=[0-9]*/[1-9][0-9]*' | wc -l)"
  check "$tag steady: nothing on another uplink or the OS default" "^0 0$" "$(sum_devs "$S" o "$other") $(sum_devs "$S" r "$other")"
  check "$tag steady: the provider side sees it at its uplink's provider only" "^$prov$" "$(rr uplink q2_prov_port "$port")"
  check "$tag steady: echoes, no error" "^echo=(1[5-9][0-9]|[2-9][0-9]{2}) error=0 " "$L"
  # retirement under traffic
  echo >"$TR/trace"; rr uplink prov_reset; t=$EPOCHREALTIME
  ft_replace; sleep 2
  L=$(stats "$t")
  check "$tag retirement: re-admitted and offloaded again" "^[1-9][0-9]* offload=1 field=0x$upl " "$(adds) $(ct_of "$f" "$port" "$pr" "$dst" "$dport")"
  check "$tag retirement: its uplink's provider only" "^$prov$" "$(rr uplink q2_prov_port "$port")"
  check "$tag retirement: no echo lost (gap under 0.3 s)" "^echo=(1[5-9][0-9]|[2-9][0-9]{2}) error=0 gap=0\.[0-2]" "$L"
  # withdrawal of the path route with a retirement
  local l0; l0=$(leaks)
  route_del "$f" $((T + upl)); ft_replace
  ev_reset; t=$EPOCHREALTIME; sleep 1.5
  S=$(ev "$port"); L=$(stats "$(awk -v t="$t" 'BEGIN { printf "%.3f", t + 0.3 }')")
  obs "$tag withdrawal: {$S} client {$L}"
  check "$tag withdrawal: nothing of the flow leaves through an uplink or the OS default" "^0$" "$(sum_devs "$S" "$up_dir" "wana wanb wanc wanx")"
  check "$tag withdrawal: no echo, leak sink unchanged" "^echo=0 .* $l0$" "$L $(leaks)"
  # restore
  echo >"$TR/trace"; rr uplink prov_reset
  path_route "$f" "$upl" $((T + upl)); ft_replace; t=$EPOCHREALTIME
  sleep 2.5; ev_reset; sleep 1.5
  S=$(ev "$port"); L=$(stats "$(awk -v t="$t" 'BEGIN { printf "%.3f", t + 2.5 }')")
  o=$(( $(sum_devs "$S" "$up_dir" "wana wanb") - $(w "$S" "slow_$up_dir") ))
  r=$(( $(pkts "$S" "$lan_dir" lan) - $(w "$S" "slow_$lan_dir") ))
  obs "$tag restore: {$S} client {$L}, from 2.5 s after the restore"
  check "$tag restore: re-admitted and offloaded, fast path both ways, its uplink's provider only" "^[1-9][0-9]* offload=1 field=0x$upl .* [1-9][0-9]* [1-9][0-9]* $prov$" \
    "$(adds) $(ct_of "$f" "$port" "$pr" "$dst" "$dport") $o $r $(rr uplink q2_prov_port "$port")"
  [ "$pr" = tcp ] || check "$tag restore: echoes again" "^echo=([5-9][0-9]|[1-9][0-9]{2,}) error=0 " "$L"
  rr "$ROLE" q2_flow end "$NAME" "$port"
  local fam d; for fam in ipv4 ipv6; do for d in --orig-port-src --orig-port-dst; do nsr conntrack -D -f "$fam" -p "$pr" "$d" "$port" >/dev/null 2>&1; done; done
}

stack() { # stack plain|vlan|bridge
  local st=$1 upl=1 devs="lan, wana, wanb" f pr l0
  case $st in
    vlan) upl=2 ;;
    bridge)
      nsr ip link add br-lan type bridge stp_state 0 forward_delay 0
      nsr ip link set br-lan up
      move_addrs "$P-r" lan br-lan
      nsr ip link set lan master br-lan
      LANIF=br-lan ELIG="br-lan, wana, wanb" DOWNS=br-lan devs="br-lan, lan, wana, wanb"
      nsr ip neigh flush all ;;
  esac
  arm_clear
  for f in 4 6; do layout_h "$f"; balance "$f" "$upl"; done
  s8_nft; ft_up "$devs"; eg_up
  log "######## stack $st: flowtable { $devs }, eligible { $ELIG }, flows pinned to path $upl"
  l0=$(leaks)
  for f in 4 6; do
    # the client resolves the router again after the bridge moved its address
    rr client sh -c "'ip netns exec $P-c ping -c 1 -W 1 $( [ "$f" = 4 ] && echo 10.1.0.1 || echo fd00:1::1 ) >/dev/null'" 2>/dev/null
    for pr in tcp udp; do
      flowcheck "$st" "$f" "$pr" out "$upl"
      [ "$st" != plain ] || flowcheck "$st" "$f" "$pr" in "$upl"
    done
  done
  check "stack $st: leak sink unchanged" "^$l0$" "$(leaks)"
  ft_off
  if [ "$st" = bridge ]; then
    nsr ip link set lan nomaster
    move_addrs "$P-r" br-lan lan
    nsr ip link del br-lan
    q2_router_env
    nsr ip neigh flush all
  fi
}
for st in ${STACKS:-plain vlan bridge}; do stack "$st"; done
q2_arm A1   # the bench back to its timed state
obs "PPPoE over VLAN: not run on this hardware (functionally unverified; G0 part 5 passed it over veth)"
summary
