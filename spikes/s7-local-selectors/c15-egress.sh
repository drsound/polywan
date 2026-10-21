#!/bin/bash
# S7c: a group's egress through a second line on the Omarchy notebook. Two
# lines with different gateways: the home Wi-Fi and a USB Ethernet adapter on
# the travel router's LAN. Group g1 (value 0xa1 in the top byte) is routed by
# `fwmark 0xa1000000/0xff000000 lookup 4201` (default through the wired
# line); unmarked traffic to the test destinations by `to DST lookup 4202`
# (default through the Wi-Fi), so that the two outcomes differ whatever main
# prefers. Both lines share the home public address: egress is told apart by
# output device and source address (an nft set keyed by mark field, output
# device and destination, at postrouting). No PolyWAN daemon. Run as root.
#
#   G1 a program through the launcher: marked, leaves through the wired line,
#      with the wired source; the same program outside: the Wi-Fi
#   G2 a new Chromium instance through the launcher loading a page by IP
#      literal: its network service's connections leave through the wired
#      line; Chromium outside the group: the Wi-Fi
#   G3 DNS for the group's Chromium with resolved's cache flushed: where the
#      lookups leave (resolved's own upstream queries, per link) and whether
#      Chromium uses DNS-over-HTTPS (recorded: a documented limit)
set -u
. "$(dirname "$0")/s7clib.sh"
cd /tmp
WIFI=${WIFI:-wlp0s20f3}
ETH=${ETH:-enp0s13f0u1}
DSTS="1.1.1.1 1.0.0.1"
echo "# kernel $(uname -r), $(pacman -Q systemd chromium 2>/dev/null | tr '\n' ' ')"
echo "# revision: $(head -1 "$S7C_DIR/../s6b-laptop/REVISION" 2>/dev/null)"
gw() { ip -4 route show default dev "$1" | awk '{print $3; exit}'; }
src() { ip -4 -o addr show dev "$1" scope global | awk '{print $4; exit}' | cut -d/ -f1; }
GWE=$(gw "$ETH"); GWW=$(gw "$WIFI"); SE=$(src "$ETH"); SW=$(src "$WIFI")
[ -n "$GWE" ] && [ -n "$GWW" ] || { fail "both lines have a default route (wired '$GWE', Wi-Fi '$GWW')"; summary; exit 1; }
obs "lines: wired $ETH $SE via $GWE, Wi-Fi $WIFI $SW via $GWW"

s7c_up
cleanup() {
  ip rule del priority 4201 2>/dev/null; while ip rule del priority 4202 2>/dev/null; do :; done
  ip route flush table 4201 2>/dev/null; ip route flush table 4202 2>/dev/null
  nft delete table inet s7ceg 2>/dev/null
  pkill -u "$U" -f 's7c-eg-' 2>/dev/null; true
}
cleanup
ip route add default via "$GWE" dev "$ETH" table 4201
ip route add default via "$GWW" dev "$WIFI" table 4202
ip rule add priority 4201 fwmark 0xa1000000/0xff000000 lookup 4201
for d in $DSTS; do ip rule add priority 4202 to "$d/32" lookup 4202; done
nft -f - <<'EOF'
table inet s7ceg {
	set eg {
		type mark . ifname . ipv4_addr . ipv4_addr . inet_service
		flags dynamic
		counter
	}
	set rst {
		type mark . ifname . ipv4_addr . ipv4_addr . inet_service
		flags dynamic
		counter
	}
	chain post {
		type filter hook postrouting priority 300; policy accept;
		# RSTs apart: the kernel answers a closed connection's late packets
		# without a socket, so without the group's mark
		ip daddr { 1.1.1.1, 1.0.0.1 } tcp dport 443 tcp flags rst add @rst { meta mark & 0xff000000 . oifname . ip saddr . ip daddr . tcp dport }
		ip daddr { 1.1.1.1, 1.0.0.1 } tcp dport 443 tcp flags != rst add @eg { meta mark & 0xff000000 . oifname . ip saddr . ip daddr . tcp dport }
		ip daddr { 1.1.1.1, 1.0.0.1 } udp dport 443 add @eg { meta mark & 0xff000000 . oifname . ip saddr . ip daddr . udp dport }
		udp dport { 53, 853 } add @eg { meta mark & 0xff000000 . oifname . ip saddr . ip daddr . udp dport }
		tcp dport { 53, 853 } add @eg { meta mark & 0xff000000 . oifname . ip saddr . ip daddr . tcp dport }
	}
}
EOF
# eg_count MARK IFNAME [PORT]: packets in the evidence set for that mark and device
eg_count() {
  nft -j list set inet s7ceg eg | python3 -c '
import json, sys
m, ifn = int(sys.argv[1], 16), sys.argv[2]
port = int(sys.argv[3]) if len(sys.argv) > 3 else None
n = 0
for o in json.load(sys.stdin)["nftables"]:
    for e in (o.get("set", {}).get("elem") or []):
        el = e["elem"]
        k = el["val"]["concat"]
        if k[0] == m and k[1] == ifn and (port is None or k[4] == port):
            n += el.get("counter", {}).get("packets", 0)
print(n)' "$@"
}
eg_dump() { nft -j list set inet s7ceg eg | python3 -c '
import json, sys
for o in json.load(sys.stdin)["nftables"]:
    for e in (o.get("set", {}).get("elem") or []):
        el = e["elem"]; k = el["val"]["concat"]
        print("mark=%#x oif=%s src=%s dst=%s port=%s packets=%d" % (k[0], k[1], k[2], k[3], k[4], el.get("counter", {}).get("packets", 0)))'; }
eg_reset() { nft flush set inet s7ceg eg; nft flush set inet s7ceg rst; }
rst_dump() { nft -j list set inet s7ceg rst | python3 -c '
import json, sys
for o in json.load(sys.stdin)["nftables"]:
    for e in (o.get("set", {}).get("elem") or []):
        el = e["elem"]; k = el["val"]["concat"]
        print("mark=%#x oif=%s src=%s dst=%s port=%s packets=%d" % (k[0], k[1], k[2], k[3], k[4], el.get("counter", {}).get("packets", 0)))'; }

# A program that connects to 1.1.1.1:443 and reports its socket.
cat >"$T/s7ceg.py" <<'EOF'
import json, socket, ssl
s = socket.create_connection(("1.1.1.1", 443), timeout=5)
mark = s.getsockopt(socket.SOL_SOCKET, 36) & 0xFFFFFFFF
t = ssl.create_default_context().wrap_socket(s, server_hostname="one.one.one.one")
t.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n")
body = b""
while True:
    c = t.recv(4096)
    if not c:
        break
    body += c
kv = dict(l.split("=", 1) for l in body.decode("ascii", "replace").splitlines() if "=" in l)
print(json.dumps({"mark": hex(mark), "local": t.getsockname()[0], "pub": kv.get("ip"), "cgroup": open("/proc/self/cgroup").read().strip().split("::")[1]}))
EOF
chmod 644 "$T/s7ceg.py"
jf() { python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(" ".join(str(d.get(k, "")) for k in sys.argv[1:]))' "$@"; }

# Every packet with the wired source leaving through the Wi-Fi (the
# unmarked route), for attribution.
systemd-run --unit s7c-eg-cap --collect --quiet tcpdump -i "$WIFI" -n -tt -l --immediate-mode -w "$OUT/c15-wifi-wiredsrc.pcap" "src host $SE"
sleep 1
echo "== G1 a program through the launcher"
eg_reset
r=$(asuser $EXEC --group g1 -- python3 "$T/s7ceg.py" 2>/dev/null)
check "G1: marked g1, wired source" "^0xa1000000 $SE\$" "$(echo "$r" | jf mark local)"
check "G1: its packets left through the wired line with g1" '^[1-9][0-9]*$' "$(eg_count 0xa1000000 "$ETH" 443)"
check "G1: none of them through the Wi-Fi" '^0$' "$(eg_count 0xa1000000 "$WIFI" 443)"
eg_reset
r=$(asuser python3 "$T/s7ceg.py" 2>/dev/null)
check "G1: outside the group: unmarked, Wi-Fi source" "^0x0 $SW\$" "$(echo "$r" | jf mark local)"
check "G1: outside the group: through the Wi-Fi" '^[1-9][0-9]*$' "$(eg_count 0x0 "$WIFI" 443)"

echo "== G2 Chromium"
pkill -u "$U" -x chromium; sleep 2
eg_reset
hypr "$EXEC --group g1 --follow -- chromium --user-data-dir=/tmp/s7c-eg-in https://1.1.1.1/cdn-cgi/trace"; sleep 10
# the group instance's network service: the one in the launch scope
ns=$(for p in $(pgrep -u "$U" -f 'utility-sub-type=network.mojom.NetworkService'); do grep -q polywan-g1- /proc/$p/cgroup && echo $p; done | head -1)
obs "G2: network service $ns in $(sed 's|.*/app.slice/||' /proc/$ns/cgroup 2>/dev/null); sockets: $(ss -tnpe state established | grep "pid=$ns," | awk '{print $3, $4}' | tr '\n' ' ')"
check "G2: the group's Chromium reached 1.1.1.1:443 through the wired line" '^[1-9][0-9]*$' "$(eg_count 0xa1000000 "$ETH" 443)"
check "G2: the group's Chromium sent nothing unmarked to 1.1.1.1/1.0.0.1:443 through the Wi-Fi" '^0$' "$(eg_count 0x0 "$WIFI" 443)"
check "G2: its established sockets to 1.1.1.1 have the wired source" "^$SE:" "$(ss -tnpe state established dst 1.1.1.1 | grep "pid=$ns," | awk '{print $3}' | head -1)"
before_in=$(eg_count 0xa1000000 "$ETH" 443)
hypr "chromium --user-data-dir=/tmp/s7c-eg-out https://1.0.0.1/cdn-cgi/trace"; sleep 10
check "G2: Chromium outside the group reached 1.0.0.1:443 through the Wi-Fi, unmarked" '^[1-9][0-9]*$' "$(eg_count 0x0 "$WIFI" 443)"
eg_dump | sed 's/^/OBS  G2 egress /'
rst_dump | sed 's/^/OBS  G2 RST (no socket, unmarked by the kernel) /'

echo "== G3 DNS for the group's Chromium"
eg_reset
resolvectl flush-caches
obs "G3: resolved per link: $(resolvectl dns | tr '\n' ' ')"
hypr "chromium --user-data-dir=/tmp/s7c-eg-in https://www.wikipedia.org/"; sleep 10
eg_dump | sed 's/^/OBS  G3 egress /'
obs "G3: DNS packets (53) marked g1: $(eg_count 0xa1000000 "$ETH" 53) wired, $(eg_count 0xa1000000 "$WIFI" 53) Wi-Fi; unmarked: $(eg_count 0x0 "$ETH" 53) wired, $(eg_count 0x0 "$WIFI" 53) Wi-Fi; DoT (853) marked $(eg_count 0xa1000000 "$ETH" 853)/$(eg_count 0xa1000000 "$WIFI" 853)"
check "G3: no DNS query of the group leaves marked (lookups go through resolved, outside the group)" '^0$' "$(( $(eg_count 0xa1000000 "$ETH" 53) + $(eg_count 0xa1000000 "$WIFI" 53) ))"
grep -h -o 'dns-over-https[^,]*' /home/$U/.config/chromium/Local\ State 2>/dev/null | head -3 | sed 's/^/OBS  G3 chromium setting /'
obs "G3: Chromium's secure DNS mode in the group profile: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("dns_over_https", "unset (default: automatic)"))' "/tmp/s7c-eg-in/Local State" 2>/dev/null)"

pkill -u "$U" -x chromium; sleep 2
systemctl stop s7c-eg-cap 2>/dev/null; sleep 1
tcpdump -r "$OUT/c15-wifi-wiredsrc.pcap" -n -tt 2>/dev/null | head -20 | sed 's/^/OBS  wired source through the Wi-Fi: /'
cleanup; rm -rf /tmp/s7c-eg-in /tmp/s7c-eg-out
s7c_down
summary
