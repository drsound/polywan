#!/bin/bash
# S6b q1: the desktop stack next to PolyWAN 2.0 (one representative
# version-delta sequence of S4's NetworkManager checks). Cuts the Wi-Fi: run
# it as a local unit (omarun.sh run), never over an SSH session on that link.
#
#   W  NM's device disconnect and the profile brought back up
#   R  nmcli general reload
#   N  NetworkManager restarted
#
# Asserted after each step: PolyWAN's rules and tables converge to the
# baseline (paths up again), and NetworkManager issued no deletion of a
# PolyWAN object (NM's platform log at debug level lists every rule and route
# operation it sends). Recorded: NM's configuration, metrics and rules,
# resolved, ufw, the sysctls, ufw's blocks during the run.
set -u
. "$(dirname "$0")/s6blib.sh"
WIFI=${WIFI:-wlp0s20f3}
CON=$(nmcli -g GENERAL.CONNECTION dev show "$WIFI")
revision
echo "# q1: Wi-Fi $WIFI, profile '$CON'"

echo "== inventory"
pacman -Q networkmanager systemd iproute2 nftables iptables ufw uwsm hyprland docker 2>/dev/null | sed 's/^/OBS  package /'
NetworkManager --print-config 2>/dev/null | grep -v '^#' | grep . | sed 's/^/OBS  nm-config /'
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION dev | sed 's/^/OBS  nm-device /'
nmcli -f ipv4.route-metric,ipv6.route-metric,ipv4.routing-rules,ipv6.routing-rules,ipv4.route-table,ipv6.route-table,ipv6.addr-gen-mode,ipv6.ip6-privacy,connection.autoconnect,802-11-wireless.bssid con show "$CON" | sed 's/^/OBS  nm-profile /'
ip -4 route show default | sed 's/^/OBS  route4 /'; ip -6 route show default | sed 's/^/OBS  route6 /'
{ ip -4 rule; ip -6 rule; } | sed 's/^/OBS  rule-before /'
resolvectl status --no-pager | sed 's/^/OBS  resolved /'
ufw status verbose | sed 's/^/OBS  ufw /'
nft list tables | sed 's/^/OBS  nft-table /'
sysctls_record | sed 's/^/OBS  sysctl /'
check "NetworkManager installs no routing rule of its own" '^0$' "$({ ip -4 rule; ip -6 rule; } | grep -cvE '^(0|32766|32767):')"

ev_up
rec_start q1
nmcli general logging level DEBUG domains PLATFORM >/dev/null
J0=$(date '+%F %T')
pw_start || { fail "PolyWAN started"; summary; exit 1; }
up_both() { [ "$(path_state wifi ipv4)" = up ] && [ "$(path_state wifi ipv6)" = up ]; }
t=$(wait_until 60 up_both); check "wifi paths up at start" '^[0-9.]+$' "$t"
cli_start q1
sleep 15

# Rules and routes with the paths' current source addresses replaced by
# placeholders: a new address (another profile, a new stable-privacy address)
# is PolyWAN following the change, not a divergence.
norm() { # norm FILE
  local f=$1 a
  for a in $(pw_status | python3 -c 'import json,sys; [print(p["source"]) for p in json.load(sys.stdin)["paths"] if p.get("source")]'); do
    f=$(sed "s/$a/SRC/g" <<<"$f")
  done
  echo "$f"
}
pw_snap() { # pw_snap STEP
  norm "$(pw_rules)" >"$OUTD/q1/rules.$1"; norm "$(pw_tables)" >"$OUTD/q1/tables.$1"
}
converge() { # converge STEP
  local t
  t=$(wait_until 90 up_both); check "$1: wifi paths up again" '^[0-9.]+$' "$t"
  obs "$1: paths up after ${t} s; profile now '$(nmcli -g GENERAL.CONNECTION dev show "$WIFI")', sources $(pw_status | python3 -c 'import json,sys; print([p["source"] for p in json.load(sys.stdin)["paths"]])')"
  sleep 12   # a reconciliation pass after the last change
  pw_snap "$1"
  check "$1: PolyWAN's rules equal the baseline (sources normalised)" '^same$' "$(diff -q "$OUTD/q1/rules.base" "$OUTD/q1/rules.$1" >/dev/null && echo same || diff "$OUTD/q1/rules.base" "$OUTD/q1/rules.$1" | tr '\n' ' ')"
  check "$1: PolyWAN's tables equal the baseline (sources normalised)" '^same$' "$(diff -q "$OUTD/q1/tables.base" "$OUTD/q1/tables.$1" >/dev/null && echo same || diff "$OUTD/q1/tables.base" "$OUTD/q1/tables.$1" | tr '\n' ' ')"
}

pw_snap base
echo "# baseline: $(wc -l <"$OUTD/q1/rules.base") rules, $(wc -l <"$OUTD/q1/tables.base") routes in PolyWAN's tables, profile '$CON'"

mark W start "nmcli dev disconnect; con up"
nmcli dev disconnect "$WIFI" >/dev/null
sleep 2; obs "W: 2 s after disconnect: ipv4 $(path_state wifi ipv4), ipv6 $(path_state wifi ipv6)"
sleep 8
nmcli con up "$CON" >/dev/null
converge W
mark W end

mark R start "nmcli general reload"
nmcli general reload
sleep 5
converge R
mark R end

mark N start "systemctl restart NetworkManager"
systemctl restart NetworkManager
sleep 5
nmcli general logging level DEBUG domains PLATFORM >/dev/null
converge N
mark N end

cli_stop
J1=$(date '+%F %T')
nmcli general logging level INFO domains ALL >/dev/null
pw_stop
sleep 3
check "cleanup removed PolyWAN's rules" '^0$' "$(pw_rules | wc -l)"

echo "== attribution"
journalctl -u NetworkManager --since "$J0" --until "$J1" -o short-monotonic --no-pager >"$OUTD/q1/nm-journal.txt"
# NetworkManager's platform log names each operation; a PolyWAN object is a
# rule with priority 1000-1699 or a route in tables 1000-1191.
nmdel=$(grep -iE 'platform.*(delete|remove)' "$OUTD/q1/nm-journal.txt" | grep -E 'priority 1[0-6][0-9][0-9][^0-9]|table 1(0[0-9][0-9]|1[0-8][0-9]|19[01])[^0-9]' | wc -l)
check "NetworkManager deleted no PolyWAN rule or route (platform log)" '^0$' "$nmdel"
obs "NM platform operations logged: $(grep -ciE 'platform' "$OUTD/q1/nm-journal.txt"), deletions of any object: $(grep -ciE 'platform.*(delete|remove)' "$OUTD/q1/nm-journal.txt")"
python3 - "$OUTD/q1/events.jsonl" <<'EOF'
import json, re, sys, collections
win = None
cnt = collections.defaultdict(collections.Counter)
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r["src"] == "mark":
        win = r["data"]["case"] if r["data"]["what"] == "start" else None
        continue
    if not win:
        continue
    if r["src"] == "ip" and isinstance(r["data"], str):
        d = r["data"]
        if re.search(r"Deleted.*table 1(0\d\d|1[0-8]\d|19[01])\b", d):
            cnt[win]["route deleted in a PolyWAN table"] += 1
        elif re.search(r"Deleted 1[0-6]\d\d:", d):
            cnt[win]["PolyWAN rule deleted"] += 1
    if r["src"] == "polywan" and "type" in r["data"]:
        cnt[win]["polywan event " + r["data"]["type"]] += 1
for w in ("W", "R", "N"):
    print("OBS  %s: %s" % (w, dict(cnt[w])))
EOF
grep -h 'UFW BLOCK' <(journalctl -k --since "$J0" --until "$J1" --no-pager) | sed 's/^/OBS  ufw-block /' | head -20
obs "ufw blocks during q1: $(journalctl -k --since "$J0" --until "$J1" --no-pager | grep -c 'UFW BLOCK')"
sysctls_record | sed 's/^/OBS  sysctl-after /'
python3 - "$OUTD/q1/cli-q1.jsonl" <<'EOF'
import json, sys, collections
c = collections.Counter()
conns = collections.defaultdict(set)
for l in open(sys.argv[1]):
    r = json.loads(l)
    if "ok" in r:
        c[(r["kind"], r["fam"], r["ok"])] += 1
    if r.get("kind") == "persistent" and "conn" in r:
        conns[r["fam"]].add(r["conn"])
for k in sorted(c, key=str):
    print("OBS  clients %s: %d" % (k, c[k]))
print("OBS  persistent connections used: %s" % {f: len(v) for f, v in conns.items()})
EOF
[ "$(nmcli -g GENERAL.CONNECTION dev show "$WIFI")" = "$CON" ] || { obs "profile restored to '$CON'"; nmcli con up "$CON" >/dev/null; }
rec_stop; ev_down; dl_down
summary
