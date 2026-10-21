#!/bin/bash
# S6b q2: interface names. The plug sequences (same-port replug, another
# port, the commute) run inside q3-life.sh, whose cases write a names_snap
# into their run's names.txt at every end; this script holds the parts that
# need no hands.
#
#   q2-names.sh snap LABEL     the inventory now (also after a reboot)
#   q2-names.sh altname        2.0 configured with a USB adapter's altname
#                              (enx<mac>) instead of its primary name
#   q2-names.sh udev           udev's naming inputs for each network device
set -u
. "$(dirname "$0")/s6blib.sh"
revision
case ${1:-} in
snap)
  echo "# q2 snapshot '${2:-now}', boot $(cat /proc/sys/kernel/random/boot_id), up $(cut -d' ' -f1 /proc/uptime) s"
  names_snap "${2:-now}"
  ;;
udev)
  for d in /sys/class/net/*; do
    n=${d##*/}; case $n in lo|s6b-*|p2p-*) continue ;; esac
    echo "== $n"
    udevadm test-builtin net_id "$d" 2>/dev/null | grep -E '^ID_NET_NAME' | sed 's/^/OBS  net_id /'
    udevadm info -q property "$d" | grep -E '^ID_NET_(LINK_FILE|NAME|NAMING_SCHEME)' | sed 's/^/OBS  /'
  done
  grep -h -E '^(NamePolicy|AlternativeNamesPolicy|MACAddressPolicy)' /usr/lib/systemd/network/99-default.link | sed 's/^/OBS  99-default.link /'
  ls /etc/systemd/network/ 2>/dev/null | sed 's/^/OBS  etc-network /'
  ;;
altname)
  ETH=${ETH:-enp0s13f0u1}
  alt=$(ip -j link show "$ETH" | python3 -c 'import json,sys; a=[x for x in json.load(sys.stdin)[0].get("altnames", []) if x.startswith("enx")]; print(a[0] if a else "")')
  [ -n "$alt" ] || { fail "altname: $ETH has no enx altname"; summary; exit 1; }
  echo "# $ETH has the altname $alt; 2.0 configured with uplink eth = \"$alt\""
  ev_up; rec_start q2-altname
  UPLINKS="wifi:wlp0s20f3 eth:$alt"
  pw_start || { fail "PolyWAN started"; summary; exit 1; }
  sleep 15
  st=$(pw_status)
  obs "altname: status of eth: $(echo "$st" | python3 -c 'import json,sys; print([(p["family"], p["state"], p.get("ready"), p.get("reason")) for p in json.load(sys.stdin)["paths"] if p["uplink"]=="eth"])')"
  check "altname: 2.0 does not resolve the altname (eth not ready)" '^False$' "$(echo "$st" | python3 -c 'import json,sys; print(any(p.get("ready") for p in json.load(sys.stdin)["paths"] if p["uplink"]=="eth"))')"
  check "altname: no route of PolyWAN's through $ETH" '^0$' "$(pw_tables | grep -c "dev $ETH")"
  journalctl -u s6b-polywan --since "-1min" --no-pager -o cat | grep -iE "$alt|interface|not found|missing" | head -10 | sed 's/^/OBS  daemon /'
  pw_stop; rec_stop; ev_down; dl_down
  ;;
*) echo "usage: $0 snap LABEL | udev | altname"; exit 2 ;;
esac
summary
