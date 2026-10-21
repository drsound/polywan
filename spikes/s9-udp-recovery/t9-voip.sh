#!/bin/bash
# q9: one representative VoIP scenario across a recovery, IPv4. Fixture
# behaviour, stated: a phone on the LAN (unmatched host 2) registers every
# REG seconds (default 60, the plan's interval) and holds one call; the
# server answers registrations, records each REGISTER's source (the binding
# an incoming call would be sent to) and sends symmetric media (RTP-like,
# 50 pps) to the source it last received media from. The phone and the
# server are a minimal SIP implementation (s9udp.py), not sipp: what is
# measured is conntrack and NAT behaviour with fixed ports. Silent failure of a,
# the routing at +17 s, the deleter at +32 s. Reported separately for the
# phone: registration and the registrar's binding, outbound media (seen by the server, and from which
# source), inbound media (seen by the phone). Two runs: without and with the
# SIP helper attached by explicit assignment (then the signalling entry and
# the expected media are excluded from recovery, by design).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s9lib.sh"
revision
trap 's9_down' EXIT
REG=${REG:-60}

run() { # run off|on
  local helper=$1 t_fail t_del g m r b
  echo "== SIP helper $helper"
  s9_up >/dev/null || { echo "SETUP FAILED"; return; }
  if [ "$helper" = on ]; then
    modprobe nf_conntrack_sip 2>/dev/null; modprobe nf_nat_sip 2>/dev/null
    nsr nft -f - <<'EOF'
table inet s9sip {
  ct helper sip {
    type "sip" protocol udp;
    l3proto ip;
  }
  chain pre {
    type filter hook prerouting priority 0; policy accept;
    iifname "lan" meta nfproto ipv4 udp dport 5060 ct helper set "sip"
  }
}
EOF
  fi
  : > "$LOGS/srv-$helper.log"
  nsi python3 "$RUN/s9udp.py" sipserve --dst 198.18.100.5 --dport 30000 --pps 50 --log "$LOGS/srv-$helper.log" >/dev/null 2>&1 &
  sleep 0.5
  pin_to 1
  nsc python3 "$RUN/s9udp.py" sipcall --src 10.1.0.2 --sport 40000 --dst 198.18.100.5 --pps 50 --reg "$REG" --log "$LOGS/ph-$helper.log" > "$LOGS/ph-$helper.out" 2>&1 &
  sleep 3; pin_end
  check "$helper: call set up" "^200 OK: media 198.18.100.5:30000" "$(head -1 "$LOGS/ph-$helper.out")"
  check "$helper: signalling and media on a" "^1 1$" "$(ct_path 4 10.1.0.2 5060) $(ct_path 4 10.1.0.2 40000)"
  obs "$helper: signalling entry $(nsr "$S9CT" dump 2>/dev/null | awk '$1 == "src=10.1.0.2" && $4 == "sport=5060"' | grep -oE 'helper=[^ ]+|labels=[^ ]+' | xargs); media $(nsr "$S9CT" dump 2>/dev/null | awk '$1 == "src=10.1.0.2" && $4 == "sport=40000"' | grep -oE 'status=[^ ]+|master=[^ ]+|labels=[^ ]+' | xargs)"
  t_fail=$(now); fail_path 1
  sleep 17; HEALTHY[4]="2 3"; HEALTHY[6]="2 3"; apply_health
  sleep 15; t_del=$(now)
  recover 1 > "$LOGS/rec-$helper.txt"
  # measured from the last deletion's acknowledgement when there was one (else the deleter's start)
  t_del=$(awk -v t="$t_del" '/^DEL ok / { for (i = 1; i <= NF; i++) if ($i ~ /^t=/) { sub("t=", "", $i); t = $i } } END { print t }' "$LOGS/rec-$helper.txt")
  obs "$helper: deleter $(grep -E '^(KEPT|DELETED)' "$LOGS/rec-$helper.txt" | xargs)"
  sleep $((REG + 10))   # past the next REGISTER
  g=$(awk -v t="$t_del" '$2 == "G" && $3 == "ok" && $1 > t { printf "%.2f", $1 - t; exit }' "$LOGS/ph-$helper.log")
  m=$(awk -v t="$t_del" '$2 == "RX" && $1 > t { printf "%.2f %s", $1 - t, $4; exit }' "$LOGS/srv-$helper.log")
  r=$(awk -v t="$t_del" '$2 == "R" && $1 > t { printf "%.2f", $1 - t; exit }' "$LOGS/ph-$helper.log")
  b=$(awk -v t="$t_del" '$2 == "REG" && $1 > t { printf "%.2f %s", $1 - t, $3; exit }' "$LOGS/srv-$helper.log")
  obs "$helper: during the failure (+3 s to the deletion): registrations ok $(awk -v a="$t_fail" -v b="$t_del" '$2 == "G" && $3 == "ok" && $1 > a + 3 && $1 < b { n++ } END { print n + 0 }' "$LOGS/ph-$helper.log"), media in $(awk -v a="$t_fail" -v b="$t_del" '$2 == "R" && $1 > a + 3 && $1 < b { n++ } END { print n + 0 }' "$LOGS/ph-$helper.log")"
  obs "$helper: after the deletion's acknowledgement (or the deleter's start when nothing was deleted): first registration ok +${g:-never} s, the registrar's binding +${b:-never}; outbound media at the server +${m:-never}; inbound media at the phone +${r:-never} s"
  if [ "$helper" = off ]; then
    check "off: registration recovers within one interval ($REG s) of the deletion" "^ok$" "$(awk -v g="${g:-}" -v r="$REG" 'BEGIN { if (g != "" && g <= r) print "ok" }')"
    check "off: the registrar's binding moves to b's address with it" "^[0-9.]+ 198\.51\.100\.2:5060$" "${b:-}"
    check "off: outbound media recovers within 1 s, from b's address" "^0\.[0-9]+ 198\.51\.100\.2:" "${m:-}"
    check "off: inbound media recovers within 1 s" "^0\.[0-9]+$" "${r:-}"
  fi
  s9_next; HEALTHY[4]="1 2 3"; HEALTHY[6]="1 2 3"
}
run off
run on
summary
