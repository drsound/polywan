#!/bin/bash
# q1: harness and label sanity (the label facts of bl3-slots-draft.md §9.3),
# in fresh namespaces with loopback UDP (local traffic is tracked once a rule
# uses conntrack), so that no other rule holds the labels reference:
#  - the nft text forms of a multi-bit set;
#  - OR semantics: repeated nft writes and 16-byte masked ctnetlink updates
#    keep every other bit, a foreign bit 5 included;
#  - negative controls: data outside the mask toggles bits, a 12-byte masked
#    update clears bits 96-127, an unmasked update replaces all 128 bits;
#  - the extension: entries created before any label rule have none (a
#    masked update fails with ENOSPC, an nft set is a silent no-op), entries
#    created after a set rule have it; a match-only rule takes the reference
#    on 6.18/7.1 but not on 6.1; an atomic replacement of the label table
#    keeps it; after the table's removal (cleanup) new entries have none and
#    surviving entries keep their bits.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s9lib.sh"
revision
NS=s9-l
trap 'ip netns del $NS 2>/dev/null' EXIT
KMAJ=$(uname -r | cut -d. -f1-2)

fresh() { ip netns del $NS 2>/dev/null; ip netns add $NS; ip -n $NS link set lo up
  ip netns exec $NS nft -f - <<'EOF'
table inet track {
  chain out {
    type filter hook output priority 0; policy accept;
    ct state new counter
  }
}
EOF
}
send() { ip netns exec $NS python3 -c "
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',$1)); s.sendto(b'x',('127.0.0.1',9))"; }
rec() { ip netns exec $NS "$S9CT" dump 2>/dev/null | awk -v p="sport=$1" '$4 == p' > "$RUN/l$1.rec"; }
labels_of() { ip netns exec $NS "$S9CT" dump 2>/dev/null | awk -v p="sport=$1" '$4 == p { sub("labels=", "", $15); print $15 }'; }
lab() { local p=$1; shift; rec "$p"; ip netns exec $NS "$S9CT" label --from "$RUN/l$p.rec" "$@" | awk '/^LABEL /{ print $2 }'; }
set_rule() { # set_rule TABLE "STATEMENTS": a set rule in its own table (output, port 40000-40999)
  ip netns exec $NS nft -f - <<EOF
table inet $1 {
  chain out {
    type filter hook output priority 10; policy accept;
    udp sport 40000-40999 $2
  }
}
EOF
}
hexbits() { # hexbits BIT...: the 16-byte label as s9ct prints it
  python3 -c "import sys; b=bytearray(16)
for n in map(int, sys.argv[1:]): b[n//8] |= 1 << (n%8)
print(b.hex())" "$@"
}
mkdir -p "$RUN"

echo "== text forms of a multi-bit set (nft $(nft --version | awk '{print $2}'))"
fresh
for form in "ct label set 64 ct label set 65" "ct label set 64,65" "ct label set { 64, 65 }" "ct label set 64 | 65"; do
  if ip netns exec $NS nft add table inet tf 2>/dev/null && ip netns exec $NS nft "add chain inet tf o { type filter hook output priority 20; }" && ip netns exec $NS nft "add rule inet tf o udp sport 41000 $form" 2>/dev/null; then
    send 41000; got=$(labels_of 41000); obs "form '$form': accepted, labels $got"
  else obs "form '$form': refused"; fi
  ip netns exec $NS nft delete table inet tf 2>/dev/null; ip netns exec $NS conntrack -F >/dev/null 2>&1
done
fresh
set_rule lab "ct label set 64 ct label set 65"
send 40001
check "two statements in one rule set both bits" "^$(hexbits 64 65)$" "$(labels_of 40001)"

echo "== OR semantics and foreign bits"
fresh
set_rule foreign "ct label set 5"
set_rule lab "ct label set 64 ct label set 65"
send 40002
check "a foreign rule's bit 5 and PolyWAN's 64, 65 together" "^$(hexbits 5 64 65)$" "$(labels_of 40002)"
send 40002   # second packet: the rules run again (repeated OR)
check "repeated writes change nothing" "^$(hexbits 5 64 65)$" "$(labels_of 40002)"
check "masked update sets bit 70" "^ok$" "$(lab 40002 --set 70)"
check "  every other bit kept" "^$(hexbits 5 64 65 70)$" "$(labels_of 40002)"
check "masked update clears bit 65" "^ok$" "$(lab 40002 --clear 65)"
check "  every other bit kept" "^$(hexbits 5 64 70)$" "$(labels_of 40002)"

echo "== negative controls (exact attributes)"
# data outside the mask: data has bit 6 (foreign) and bit 71, mask only bit 71
check "data outside the mask: accepted" "^ok$" "$(lab 40002 --raw "$(hexbits 6 71)" --rawmask "$(hexbits 71)")"
check "  the foreign bit 6 is toggled (set) although outside the mask" "^$(hexbits 5 6 64 70 71)$" "$(labels_of 40002)"
check "masked update setting bit 100" "^ok$" "$(lab 40002 --set 100)"
# 12 bytes of data and mask: words 0-2 masked, word 3 (bits 96-127) zeroed
check "12-byte masked update (bit 70 again): accepted" "^ok$" "$(lab 40002 --raw "$(hexbits 70 | cut -c1-24)" --rawmask "$(hexbits 70 | cut -c1-24)")"
check "  bits 96-127 cleared (bit 100 gone), the rest kept" "^$(hexbits 5 6 64 70 71)$" "$(labels_of 40002)"
check "unmasked update with only bit 1: accepted" "^ok$" "$(lab 40002 --raw "$(hexbits 1)")"
check "  all 128 bits replaced" "^$(hexbits 1)$" "$(labels_of 40002)"

echo "== the labels extension"
fresh
send 40010   # before any label rule
check "entry created before any label rule: masked update fails" "^ENOSPC$" "$(lab 40010 --set 64)"
set_rule lab "ct label set 64"
send 40010   # a packet of the old entry meets the set rule
check "  an nft set on it is a silent no-op (no labels)" "^-$" "$(labels_of 40010)"
send 40011
check "entry created after the set rule has the bit" "^$(hexbits 64)$" "$(labels_of 40011)"
# atomic replacement of the label table (delete and add in one transaction)
ip netns exec $NS nft -f - <<'EOF'
add table inet lab
delete table inet lab
table inet lab {
  chain out {
    type filter hook output priority 10; policy accept;
    udp sport 40000-40999 ct label set 65
  }
}
EOF
send 40012
check "after an atomic replacement, a new entry has the extension (bit 65)" "^$(hexbits 65)$" "$(labels_of 40012)"
check "  the older entry is still updatable" "^ok$" "$(lab 40011 --set 66)"
# cleanup: the table removed
ip netns exec $NS nft delete table inet lab
send 40013
check "after the table's removal (cleanup), a new entry has no extension" "^ENOSPC$" "$(lab 40013 --set 64)"
check "  a surviving entry keeps its bits" "^$(hexbits 64 66)$" "$(labels_of 40011)"

echo "== a match-only rule and the reference"
fresh
ip netns exec $NS nft -f - <<'EOF'
table inet m {
  chain out {
    type filter hook output priority 10; policy accept;
    ct label 70 counter
  }
}
EOF
send 40020
case $KMAJ in
  6.1) check "6.1: a match-only rule takes no reference (ENOSPC)" "^ENOSPC$" "$(lab 40020 --set 64)" ;;
  *) check "$KMAJ: a match-only rule takes the reference (update works)" "^ok$" "$(lab 40020 --set 64)" ;;
esac
summary
