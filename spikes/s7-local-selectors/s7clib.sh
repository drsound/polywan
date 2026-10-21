# S7c helpers on the Omarchy notebook, sourced by c12/c13; run as root.
# The daemon side is s7cd.py (unit s7c-d); user-side tools are copied to
# /run/s7c/bin, readable by the desktop user. Evidence: the probe reads its
# socket's mark at creation; the nft table inet s7c records the mark of every
# SYN to 127.77.0.0/16 by destination (each case its own address); ss -e
# shows the marks of a running application's sockets.
S7C_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN=${BIN:-/root/spikes/s7c/bin}
OUT=${OUT:-/root/spikes/s7c/out}
U=${U:-$(id -nu 1000)}   # the desktop user (default: UID 1000)
UID_=$(id -u "$U")
RT=/run/user/$UID_
SIG=$(ls -t "$RT/hypr/" 2>/dev/null | head -1)
T=/run/s7c/bin
PROBE="python3 $T/s7cprobe.py"
EXEC=$T/s7c-exec
PASS=0; FAIL=0; OBSN=0
pass() { PASS=$((PASS + 1)); printf 'PASS %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$*"; }
obs() { OBSN=$((OBSN + 1)); printf 'OBS  %s\n' "$*"; }
check() { if [[ "$3" =~ $2 ]]; then pass "$1"; else fail "$1 (expected /$2/, got: $3)"; fi; }
summary() { printf '\n%s: %d passed, %d failed, %d observed (kernel %s, %s)\n' "${0##*/}" "$PASS" "$FAIL" "$OBSN" "$(uname -r)" "$(pacman -Q systemd uwsm chromium 2>/dev/null | tr '\n' ' ')"; [ "$FAIL" -eq 0 ]; }
asuser() { runuser -u "$U" -- env XDG_RUNTIME_DIR="$RT" DBUS_SESSION_BUS_ADDRESS="unix:path=$RT/bus" HYPRLAND_INSTANCE_SIGNATURE="$SIG" WAYLAND_DISPLAY=wayland-1 "$@"; }
# In the user's graphical session, as a binding would run it (Hyprland's exec).
hypr() { asuser hyprctl dispatch "hl.dsp.exec_cmd(\"$1\")" >/dev/null; }
G1=0xa1000000; G2=0xa2000000; G3=0xa3000000

s7c_up() {
  mkdir -p "$T" "$OUT" /run/s7c/out; chmod 755 /run/s7c "$T"; chmod 1777 /run/s7c/out
  install -m 755 "$S7C_DIR/s7c-exec" "$S7C_DIR/s7cprobe.py" "$T/"
  systemctl stop s7c-d 2>/dev/null
  rm -rf /sys/fs/bpf/s7c
  systemd-run --unit s7c-d --collect --quiet python3 "$S7C_DIR/s7cd.py" "$BIN" "$OUT/s7cd.log"
  local i; for i in $(seq 50); do [ -S /run/s7c/ctl.sock ] && break; sleep 0.1; done
  nft delete table inet s7c 2>/dev/null
  nft -f - <<'EOF'
table inet s7c {
	set syn {
		type ipv4_addr . mark
		flags dynamic
		counter
	}
	chain out {
		type filter hook output priority 0; policy accept;
		ip daddr 127.77.0.0/16 tcp flags syn add @syn { ip daddr . meta mark }
	}
}
EOF
}
s7c_down() {
  systemctl stop s7c-d 2>/dev/null
  nft delete table inet s7c 2>/dev/null
  local p; for p in /sys/fs/bpf/s7c/*; do [ -e "$p" ] && "$BIN/s7a-loader" unpin "$p" >/dev/null 2>&1; done
  rm -rf /sys/fs/bpf/s7c; true
}
# synmarks DST: the marks of the SYNs sent to DST ("none" if no SYN)
synmarks() {
  local m; m=$(nft -j list set inet s7c syn | python3 -c '
import json, sys
dst = sys.argv[1]; out = set()
for o in json.load(sys.stdin)["nftables"]:
    for e in o.get("set", {}).get("elem", []) or []:
        v = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
        k = v["concat"] if isinstance(v, dict) and "concat" in v else v
        if k[0] == dst:
            out.add(hex(k[1]))
print(" ".join(sorted(out)) or "none")' "$1"); echo "$m"
}
# ask JSON: a request to the daemon as root
ask() { python3 -c 'import json,socket,sys; s=socket.socket(socket.AF_UNIX); s.connect("/run/s7c/ctl.sock"); s.sendall((sys.argv[1]+"\n").encode()); print(s.makefile().readline().strip())' "$1"; }
jget() { python3 -c 'import json,sys; d=json.loads(sys.stdin.readline() or "{}"); print(d.get(sys.argv[1], ""))' "$1"; }
