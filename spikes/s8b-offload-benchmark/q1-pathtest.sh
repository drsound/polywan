#!/bin/bash
# Test of the run-long path check (pilot results review, finding 4):
# datagrams injected from the provider namespaces with chosen client ports
# reach the internet namespace on pa (provider a) or pb (provider b).
#   1 early change whose evidence expires before inspection: a then b, then
#     35 s idle (both sets empty): cross must stay >= 1;
#   2 an ongoing flow alternating a and b for 5 s: cross >= 1;
#   3 legitimate reuse: a, 35 s idle, then b with the same port: cross = 0;
#   4 a failed evidence update: the same rules over a 2-element set and
#     three tuples: full >= 1;
#   5 one client port in both families, IPv4 through a and IPv6 through b
#     (S8b Q4 runs both families at once): cross = 0.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
revision
trap 's8_down' EXIT
bench_up
send() { # send PROVIDER SPORT [COUNT]
  ip netns exec "$P-$1" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(sys.argv[1])))
for _ in range(int(sys.argv[2])):
    s.sendto(b"x", (sys.argv[3], 5300))' "$2" "${3:-3}" "$SERVER4"
}
send6() { # send6 PROVIDER SPORT [COUNT]
  ip netns exec "$P-$1" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(sys.argv[1])))
for _ in range(int(sys.argv[2])):
    s.sendto(b"x", (sys.argv[3], 5300))' "$2" "${3:-3}" "$SERVER6"
}
field() { prov_check | tr ' ' '\n' | sed -n "s/^$1=//p"; }
ok() { if [ "$2" = 1 ]; then echo "PASS $1"; else echo "FAIL $1"; fi; }
prov_reset; send a 41000; sleep 1; send b 41000; sleep 35
log "case 1: $(prov_check)"; ok "early change kept after expiry" "$([ "$(field cross)" -ge 1 ] && [ "$(field a)$(field b)" = 00 ] && echo 1)"
prov_reset; for i in 1 2 3 4 5; do send a 41001 1; sleep 0.5; send b 41001 1; sleep 0.5; done
log "case 2: $(prov_check)"; ok "ongoing crossing" "$([ "$(field cross)" -ge 1 ] && echo 1)"
prov_reset; send a 41002; sleep 35; send b 41002
log "case 3: $(prov_check)"; ok "legitimate reuse not counted" "$([ "$(field cross)" = 0 ] && [ "$(field b)" = 1 ] && echo 1)"
prov_reset
ip netns exec "$P-i" nft list table netdev s8bpath | sed 's/size 65536/size 2/' > "$RUN/small.nft"
ip netns exec "$P-i" nft delete table netdev s8bpath
ip netns exec "$P-i" nft -f "$RUN/small.nft"
for p in 41010 41011 41012; do send a "$p" 1; done
log "case 4: $(prov_check)"; ok "failed update counted" "$([ "$(field full)" -ge 1 ] && echo 1)"
prov_up   # restore the production rules
prov_reset; for i in 1 2 3; do send a 41020 1; send6 b 41020 1; sleep 0.5; done
log "case 5: $(prov_check)"; ok "same port in both families not counted" "$([ "$(field cross)" = 0 ] && [ "$(field a)$(field b)" = 11 ] && echo 1)"
