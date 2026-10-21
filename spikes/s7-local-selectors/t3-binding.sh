#!/bin/bash
# S7b q7: explicit binding versus a local policy. Group 1 -> selection 1 (b),
# terminal. A socket of the group bound to a's address, or to an interface
# that is not in its selection. Layout H asserted; L20 observed.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s7lib.sh"
revision
trap s7_down EXIT
OK='"error": null'

s7_up
install_h() {
  local f=$1
  layout_h "$f"; sel_fill "$f" 1 2; h_sel "$f" 1
  h_local "$f" 1 1 term fwmark "$(gval 1)/$MASK"
}
# run FAM LABEL ARGS...: one TCP connection of group 1, prints "egress result"
run() {
  local f=$1; shift
  next_dst; local d; d=$(dst "$f")
  nsr nft flush set inet s7obs "e$f"
  local r; r=$(nsr $SOCK "${KIND:-tcp}" "$d" --mark "$MARKV" "$@"); sleep 0.2
  echo "$(egress "$f" "$d") $r"
}

for f in 4 6; do
  install_h "$f"; MARKV=$(gval 1)
  src_a=$(ftr_src "$f" 1)
  check "v$f H: group 1 bound to a's address: a with a's source" '^a/a:[0-9]+ .*"error": null' "$(run "$f" --src "$src_a")"
  sel_empty "$f" 1
  check "v$f H: same with the selection empty: still a (explicit binding wins)" '^a/a:[0-9]+ ' "$(run "$f" --src "$src_a")"
  # Bound to an interface outside the selection: never another interface.
  # IP_UNICAST_IF and IPV6_UNICAST_IF apply to datagram sockets only (TCP
  # ignores them, observed below), so they are tested with UDP.
  for dev in wana wanc; do
    for how in device:tcp device:sendto unicast-if:sendto; do
      for state in full empty; do
        if [ $state = full ]; then sel_fill "$f" 1 2; else sel_empty "$f" 1; fi
        KIND=${how#*:}
        r=$(run "$f" "--${how%%:*}" "$dev")
        check "v$f H: group 1 bound to $dev ($how), selection $state: nothing through another interface" "^(none|${dev#wan}/[a-z]+:[0-9]+) " "$r"
        obs "v$f H:   $dev $how $state: $r"
      done
    done
  done
  KIND=tcp
  sel_fill "$f" 1 2
  obs "v$f H: TCP with IP_UNICAST_IF wana (ignored by TCP): $(run "$f" --unicast-if wana)"
done

for f in 4 6; do
  layout_l20 "$f"; l20_slot_fill "$f" 1 2; MARKV=$(enc 0xc1)
  obs "v$f L20: terminal value 0xc1 bound to a's address: $(run "$f" --src "$(ftr_src "$f" 1)")"
  l20_slot_empty "$f" 1
  obs "v$f L20: same, selection empty: $(run "$f" --src "$(ftr_src "$f" 1)")"
  obs "v$f L20: bound to wana (device), selection empty: $(run "$f" --device wana)"
done

summary
