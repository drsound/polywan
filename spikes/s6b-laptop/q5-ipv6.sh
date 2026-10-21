#!/bin/bash
# S6b q5: IPv6 on a desktop, on the current network (home: RA only). Reapplies
# the Wi-Fi profile: run as a local unit (omarun.sh run).
#
#   0  privacy addresses off (Omarchy's default): the source applications use
#   1  ipv6.ip6-privacy = 2 with short test lifetimes; without PolyWAN a
#      temporary address is demonstrably preferred (control)
#   2  PolyWAN 2.0 unmodified (Wi-Fi uplink, dummy downlink): the source
#      applications use, the route that answers the first lookup, egress;
#      source rules for the temporary addresses
#   3  rotation while connections live (temp_prefered_lft 120 s,
#      temp_valid_lft 300 s): PolyWAN's reaction, the persistent connection
#   R  the main bypass for the RIO routes in main; RA flags, DHCPv6
# Expected (2.0's balancing route has no src, plan.rs; source rules cover
# temporary addresses, discover/tests.rs): applications keep their temporary
# source with PolyWAN running. Only if a stable source appears and the answering
# route carries src is the alternative measured (daemon stopped).
set -u
. "$(dirname "$0")/s6blib.sh"
WIFI=${WIFI:-wlp0s20f3}
CON=$(nmcli -g GENERAL.CONNECTION dev show "$WIFI")
DST=2606:4700:4700::1111
revision
echo "# q5: Wi-Fi $WIFI, profile '$CON'"
# The source a fresh, unbound TCP connection gets.
app_src() {
  python3 - "$DST" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.settimeout(3)
try:
    s.connect((sys.argv[1], 443)); print(s.getsockname()[0])
except OSError as e:
    print("error:" + type(e).__name__)
EOF
}
temps() { ip -6 -o addr show dev "$WIFI" scope global temporary | awk '{print $4}' | cut -d/ -f1; }
stable() { ip -6 -o addr show dev "$WIFI" scope global -temporary | grep -v deprecated | awk '{print $4}' | cut -d/ -f1 | head -1; }
up6() { [ "$(path_state wifi ipv6)" = up ]; }
restore() {
  nmcli con mod "$CON" ipv6.ip6-privacy -1
  sysctl -qw net.ipv6.conf.$WIFI.temp_prefered_lft=86400 net.ipv6.conf.$WIFI.temp_valid_lft=604800 net.ipv6.conf.default.temp_prefered_lft=86400 net.ipv6.conf.default.temp_valid_lft=604800
  nmcli con up "$CON" >/dev/null
}
trap restore EXIT
rec_start q5

echo "== 0: privacy off"
obs "0: use_tempaddr=$(sysctl -n net.ipv6.conf.$WIFI.use_tempaddr), addresses: $(ip -6 -o addr show dev "$WIFI" scope global | awk '{print $4, $NF}' | tr '\n' ';')"
check "0: no temporary address by default" '^$' "$(temps)"
check "0: applications use the stable address" "^$(stable)\$" "$(app_src)"

echo "== 1: privacy on, short lifetimes, no PolyWAN"
sysctl -qw net.ipv6.conf.default.temp_prefered_lft=120 net.ipv6.conf.default.temp_valid_lft=300
nmcli con mod "$CON" ipv6.ip6-privacy 2
nmcli con up "$CON" >/dev/null
sysctl -qw net.ipv6.conf.$WIFI.temp_prefered_lft=120 net.ipv6.conf.$WIFI.temp_valid_lft=300
has_temp() { [ -n "$(temps)" ]; }
t=$(wait_until 60 has_temp); sleep 3
check "1: a temporary address appears" '^[0-9.]+$' "$t"
obs "1: use_tempaddr=$(sysctl -n net.ipv6.conf.$WIFI.use_tempaddr), temp_prefered_lft=$(sysctl -n net.ipv6.conf.$WIFI.temp_prefered_lft), addresses: $(ip -6 -o addr show dev "$WIFI" scope global | awk '{print $4, $(NF-4), $(NF-3)}' | tr '\n' ';')"
T1=$(temps | head -1)
check "1 (control): without PolyWAN applications prefer the temporary address" "^($(temps | paste -sd'|' -))\$" "$(app_src)"

echo "== 2: PolyWAN 2.0 unmodified"
pw_start; t=$(wait_until 30 up6); check "2: IPv6 path up" '^[0-9.]+$' "$t"
sleep 3
obs "2: path source $(pw_status | python3 -c 'import json,sys; print([p["source"] for p in json.load(sys.stdin)["paths"] if p["family"]=="ipv6"])')"
check "2: the path source is the stable address (FR-DISC-2)" "$(stable)" "$(pw_status | python3 -c 'import json,sys; print([p["source"] for p in json.load(sys.stdin)["paths"] if p["family"]=="ipv6"])')"
s=$(app_src)
check "2: with PolyWAN running applications keep a temporary source" "^($(temps | paste -sd'|' -))\$" "$s"
obs "2: ip route get: $(ip -6 route get "$DST")"
obs "2: balancing table 1000: $(ip -6 route show table 1000 | tr '\n' ';')"
obs "2: PolyWAN's IPv6 rules: $(ip -6 rule | awk -F: '$1>=1000 && $1<1700' | tr '\t' ' ' | tr '\n' ';')"
for a in $(temps); do
  check "2: a source rule covers the temporary address $a" "from $a " "$(ip -6 rule | awk -F: '$1>=1000 && $1<1700')"
done
ev_up; cli_start q5 6

echo "== 3: rotation"
mark rot start "temp_prefered_lft 120 s, valid 300 s"
sleep 330
mark rot end
cli_stop
obs "3: addresses after 330 s: $(ip -6 -o addr show dev "$WIFI" scope global | awk '{print $4, $(NF-4), $(NF-3)}' | tr '\n' ';')"
check "3: the first temporary address is gone or deprecated" "^(gone|deprecated)$" "$(ip -6 -o addr show dev "$WIFI" | grep -q "$T1" && { ip -6 -o addr show dev "$WIFI" | grep "$T1" | grep -q deprecated && echo deprecated || echo present; } || echo gone)"
check "3: the IPv6 path stays up and keeps its stable source" "up" "$(path_state wifi ipv6)"
for a in $(temps); do
  check "3: a source rule covers the current temporary address $a" "from $a " "$(ip -6 rule | awk -F: '$1>=1000 && $1<1700')"
done
check "3: no source rule left for a removed address" '^0$' "$(for r in $(ip -6 rule | awk -F: '$1>=1000 && $1<1700' | grep -oE 'from [0-9a-f]*:[0-9a-f:]+' | awk '{print $2}'); do ip -6 -o addr show | grep -q " $r/" || echo "$r"; done | wc -l)"
python3 - "$OUTD/q5/cli-q5.jsonl" "$OUTD/q5/events.jsonl" <<'EOF'
import json, sys, collections
conns = collections.OrderedDict()
fails = collections.Counter()
srcs = collections.Counter()
for l in open(sys.argv[1]):
    r = json.loads(l)
    if r.get("kind") == "persistent" and "conn" in r:
        c = conns.setdefault(r["conn"], {"local": r.get("local"), "ok": 0, "fail": 0, "first": r["mono"], "last": r["mono"]})
        c["ok" if r.get("ok") else "fail"] += 1 if "ok" in r else 0
        c["last"] = r["mono"]
    if r.get("kind", "").startswith("fresh") and "ok" in r:
        if r["ok"]:
            srcs[r["local"]] += 1
        else:
            fails[r["kind"]] += 1
for k, c in conns.items():
    print("OBS  3: persistent conn %d from %s: %d answers, %d failures, %.0f s" % (k, c["local"], c["ok"], c["fail"], c["last"] - c["first"]))
print("OBS  3: fresh connections by source: %s; failures: %s" % (dict(srcs), dict(fails)))
ev = collections.Counter()
for l in open(sys.argv[2]):
    r = json.loads(l)
    if r["src"] == "polywan" and "type" in r["data"]:
        ev[r["data"]["type"]] += 1
print("OBS  3: PolyWAN events during q5: %s" % dict(ev))
EOF
echo "== R: routes in main, RA, DHCPv6"
ip -6 route show proto ra | sed 's/^/OBS  R: main /'
for p in $(ip -6 route show proto ra | awk '$1 ~ /^fd/ {print $1}'); do
  a=${p%%/*}; a=${a%::}::1
  obs "R: ip route get $a: $(ip -6 route get "$a" 2>&1 | head -1)"
done
obs "R: NM: dhcp6 config present: $(nmcli -g DHCP6 dev show "$WIFI" | head -1 | grep -q . && echo yes || echo no); ipv6.method $(nmcli -g ipv6.method con show "$CON")"
pw_stop; ev_down; dl_down; rec_stop
summary
