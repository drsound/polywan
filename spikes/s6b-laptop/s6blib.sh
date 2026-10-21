# S6b helpers, sourced by the qN scripts; run as root on the notebook, in the
# host namespace (the subject is the real desktop stack).
#
# "2.0 with unmanaged sysctls": PolyWAN 2.0.0 unmodified, a dummy downlink
# (s6b-dl0, prefixes no measurement or management destination matches),
# manage_sysctls = false unless MANAGE=1, uplinks from $UPLINKS
# ("name:interface[:priority] ..."), both families, nat "none" for IPv6 and
# masquerade for IPv4 (only forwarded traffic is ever translated).

S6B_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BASE=${BASE:-/root/spikes/s6b}
BIN=$BASE/bin
PW=$BIN/polywan
OUTD=${OUTD:-$BASE/out}
CONF=$BASE/conf/polywan.toml
DL=s6b-dl0
DL4=100.127.255.1/24
DL6=fd00:5b6b::1/64
UPLINKS=${UPLINKS:-"wifi:wlp0s20f3"}
MANAGE=${MANAGE:-0}
DOWNLINKS=${DOWNLINKS:-}   # extra downlinks (docker0)

PASS=0; FAIL=0; OBSN=0
log() { echo "$(date +%T.%3N) $*"; }
pass() { PASS=$((PASS + 1)); printf 'PASS %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$*"; }
obs() { OBSN=$((OBSN + 1)); printf 'OBS  %s\n' "$*"; }
check() { # check DESCRIPTION EXPECTED-ERE ACTUAL
  if [[ "$3" =~ $2 ]]; then pass "$1"; else fail "$1 (expected /$2/, got: $3)"; fi
}
summary() { printf '\n%s: %d passed, %d failed, %d observed (kernel %s, %s, polywan %s)\n' "${0##*/}" "$PASS" "$FAIL" "$OBSN" "$(uname -r)" "$(nft --version)" "$($PW --version 2>/dev/null)"; [ "$FAIL" -eq 0 ]; }

revision() {
  sed 's/^/# revision: /' "$S6B_DIR/REVISION" 2>/dev/null || echo "# revision: REVISION file missing"
  echo "# kernel $(uname -r), $(nft --version), $(ip -V), $(pacman -Q networkmanager systemd 2>/dev/null | tr '\n' ' ')"
}

# Monotonic seconds, as the recorder's "mono".
mono() { python3 -c 'import time; print("%.6f" % time.clock_gettime(time.CLOCK_MONOTONIC))'; }

# Wait until a command succeeds: wait_until TIMEOUT_S CMD...; prints the
# elapsed seconds, returns 1 on timeout.
wait_until() {
  local t=$1; shift
  local t0 now; t0=$(date +%s%N)
  while ! "$@" >/dev/null 2>&1; do
    now=$(date +%s%N)
    if (( now - t0 > t * 1000000000 )); then echo "timeout"; return 1; fi
    sleep 0.2
  done
  now=$(date +%s%N)
  printf '%d.%03d\n' $(( (now - t0) / 1000000000 )) $(( (now - t0) / 1000000 % 1000 ))
}

# --- recorder and clients -------------------------------------------------

# rec_start NAME: a recorder unit writing to $OUTD/NAME/ (also $OUTD/current).
rec_start() {
  local d=$OUTD/$1
  mkdir -p "$d"; ln -sfn "$d" "$OUTD/current"
  systemctl stop s6b-rec 2>/dev/null
  systemd-run --unit s6b-rec --collect --quiet python3 "$S6B_DIR/s6brec.py" "$d" --polywan "$PW"
  sleep 1
}
rec_stop() { systemctl stop s6b-rec 2>/dev/null; true; }

# mark CASE start|end [TEXT]: a case marker in the recorder's timeline.
mark() {
  python3 - "$OUTD/current/events.jsonl" "$@" <<'EOF'
import json, sys, time
f, case, what = sys.argv[1], sys.argv[2], sys.argv[3]
c = lambda k: round(time.clock_gettime(k), 6)
rec = {"rt": c(time.CLOCK_REALTIME), "mono": c(time.CLOCK_MONOTONIC), "boot": c(time.CLOCK_BOOTTIME),
       "src": "mark", "data": {"case": case, "what": what, "text": " ".join(sys.argv[4:])}}
open(f, "a").write(json.dumps(rec, separators=(",", ":")) + "\n")
EOF
}

cli_start() { # cli_start NAME [FAMILIES]
  systemctl stop s6b-cli 2>/dev/null
  systemd-run --unit s6b-cli --collect --quiet python3 "$S6B_DIR/s6bcli.py" "$OUTD/current/cli-$1.jsonl" --families "${2:-4,6}"
}
cli_stop() { systemctl stop s6b-cli 2>/dev/null; true; }

# Egress evidence: the clients' packets by output device, after rerouting
# (postrouting, priority 300), per family and destination port 443.
ev_up() {
  nft delete table inet s6bev 2>/dev/null
  nft -f - <<'EOF'
table inet s6bev {
	set out4 {
		type ifname . ipv4_addr . ipv4_addr
		flags dynamic
		counter
	}
	set out6 {
		type ifname . ipv6_addr . ipv6_addr
		flags dynamic
		counter
	}
	chain post {
		type filter hook postrouting priority 300; policy accept;
		ip daddr 1.1.1.1 tcp dport 443 add @out4 { oifname . ip saddr . ip daddr }
		ip6 daddr 2606:4700:4700::1111 tcp dport 443 add @out6 { oifname . ip6 saddr . ip6 daddr }
	}
}
EOF
}
ev_down() { nft delete table inet s6bev 2>/dev/null; true; }
ev_dump() { nft list table inet s6bev 2>/dev/null | grep -E 'elements|: |counter' ; }
ev_snap() { nft -j list table inet s6bev >"$OUTD/current/ev-$1.json" 2>/dev/null; true; }

# --- the owner's hands ----------------------------------------------------

DESK_USER=${DESK_USER:-$(id -nu 1000)}   # the desktop user (default: UID 1000)
# notify TEXT: a line in /run/s6b/owner.txt, which the owner follows in a
# terminal on the notebook (the management link may be down), a desktop
# notification (not shown by Omarchy's quickshell here), and a log line.
notify() {
  local uid; uid=$(id -u "$DESK_USER")
  log "OWNER: $*"
  mkdir -p /run/s6b
  # the owner follows this file (tail -f) in a terminal on the notebook
  printf '\n>>> %s  %s\n' "$(date +%T)" "$*" >>/run/s6b/owner.txt; chmod 644 /run/s6b/owner.txt
  runuser -u "$DESK_USER" -- env DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    notify-send -p -u critical -t 0 -a S6b "S6b" "$*" >>/run/s6b/notify.ids 2>/dev/null; true
}
# Close our notifications (the notification server is Omarchy's quickshell:
# no makoctl; the standard CloseNotification by id).
notify_clear() {
  local uid id; uid=$(id -u "$DESK_USER")
  for id in $(cat /run/s6b/notify.ids 2>/dev/null); do
    runuser -u "$DESK_USER" -- env DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
      gdbus call --session --dest org.freedesktop.Notifications --object-path /org/freedesktop/Notifications \
      --method org.freedesktop.Notifications.CloseNotification "$id" >/dev/null 2>&1
  done
  rm -f /run/s6b/notify.ids
  printf '    %s  ok, done\n' "$(date +%T)" >>/run/s6b/owner.txt; true
}

# --- naming inventory (q2) ------------------------------------------------

# names_snap LABEL: one line per network device: name, altnames, driver,
# permanent and current MAC, USB identity, udev's names and link file, NM's
# device state and profile, and what that profile matches.
names_snap() {
  local d n
  for d in /sys/class/net/*; do
    n=${d##*/}; [ "$n" = lo ] && continue
    case $n in s6b-*|docker*|veth*|p2p-*) continue ;; esac
    local alt drv perm cur u con
    alt=$(ip -j link show "$n" | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin)[0].get("altnames", [])) or "-")')
    drv=$(basename "$(readlink -f "$d/device/driver" 2>/dev/null)" 2>/dev/null)
    perm=$(ethtool -P "$n" 2>/dev/null | awk '{print $3}')
    cur=$(cat "$d/address")
    u=$(udevadm info -q property "$d" | grep -E '^(ID_VENDOR_ID|ID_MODEL_ID|ID_SERIAL_SHORT|ID_PATH|ID_NET_NAME_[A-Z]+|ID_NET_LINK_FILE)=' | tr '\n' ' ')
    con=$(nmcli -g GENERAL.STATE,GENERAL.CONNECTION dev show "$n" 2>/dev/null | tr '\n' '|')
    echo "NAMES $1 dev=$n altnames=$alt driver=${drv:--} perm=${perm:--} mac=$cur nm=$con $u"
    local c=${con#*|}; c=${c%|}
    [ -n "$c" ] && nmcli -t -f connection.id,connection.uuid,connection.interface-name,802-3-ethernet.mac-address,802-11-wireless.mac-address,match.interface-name,match.path,connection.autoconnect con show "$c" 2>/dev/null | tr '\n' ' ' | sed "s/^/PROFILE $1 dev=$n /;s/\$/\\n/"
  done
  nmcli -t -f NAME,UUID,TYPE,DEVICE,TIMESTAMP-REAL con show | sed "s/^/NMCON $1 /"
}

# --- PolyWAN 2.0 ----------------------------------------------------------

dl_up() {
  ip link add "$DL" type dummy 2>/dev/null
  ip addr replace "$DL4" dev "$DL"; ip -6 addr replace "$DL6" dev "$DL" nodad
  ip link set "$DL" up
}
dl_down() { ip link del "$DL" 2>/dev/null; true; }

pw_conf() {
  mkdir -p "$(dirname "$CONF")"
  {
    echo '# S6b: PolyWAN 2.0 with unmanaged sysctls (generated by s6blib.sh)'
    echo '[routing]'
    [ "$MANAGE" = 1 ] && echo 'manage_sysctls = true' || echo 'manage_sysctls = false'
    echo 'on_shutdown = "cleanup"'
    echo
    echo '[health.ipv4]'
    echo 'targets = ["icmp:1.1.1.1", "icmp:9.9.9.9"]'
    echo '[health.ipv6]'
    echo 'targets = ["icmp:2606:4700:4700::1111", "icmp:2620:fe::9"]'
    echo
    echo '[api]'
    echo 'group = "root"'
    echo
    local d
    for d in $DL $DOWNLINKS; do
      echo '[[downlink]]'
      echo "interface = \"$d\""
    done
    local id=0 u name ifc prio
    for u in $UPLINKS; do
      id=$((id + 1)); IFS=: read -r name ifc prio <<<"$u"
      echo
      echo '[[uplink]]'
      echo "id = $id"
      echo "name = \"$name\""
      echo "interface = \"$ifc\""
      echo "priority = ${prio:-1}"
      echo '[uplink.ipv4]'
      echo '[uplink.ipv6]'
      echo 'nat = "none"'
    done
  } >"$CONF"
}

pw_start() {
  dl_up; pw_conf
  mkdir -p /run/polywan; chmod 755 /run/polywan
  systemctl stop s6b-polywan 2>/dev/null
  systemd-run --unit s6b-polywan --collect --quiet -p KillMode=mixed -p TimeoutStopSec=30 "$PW" run --config "$CONF"
  wait_until 30 "$PW" status >/dev/null || { log "polywan did not answer"; return 1; }
}
pw_stop() { systemctl stop s6b-polywan 2>/dev/null; true; }
pw_status() { "$PW" status --json 2>/dev/null; }

# path_state UPLINK FAMILY: up/down/... from the status JSON ("-" when absent).
path_state() {
  pw_status | python3 -c '
import json, sys
u, fam = sys.argv[1], sys.argv[2]
try:
    st = json.load(sys.stdin)
except ValueError:
    print("-"); sys.exit()
for p in st.get("paths", []):
    if p.get("uplink") == u and p.get("family") == fam:
        print(p.get("state", "-")); break
else:
    print("-")' "$1" "$2"
}

# The sysctls 2.0 would manage, as found (all, default, each uplink).
sysctls_record() {
  local i k
  for k in net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.fib_multipath_hash_policy net.ipv6.fib_multipath_hash_policy net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter; do
    echo "$k = $(sysctl -n $k 2>/dev/null)"
  done
  for i in $(ip -o link | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -v '^lo$'); do
    echo "$i: rp_filter=$(sysctl -n net.ipv4.conf.$i.rp_filter 2>/dev/null) src_valid_mark=$(sysctl -n net.ipv4.conf.$i.src_valid_mark 2>/dev/null) ignore_routes_with_linkdown4=$(sysctl -n net.ipv4.conf.$i.ignore_routes_with_linkdown 2>/dev/null) ignore_routes_with_linkdown6=$(sysctl -n net.ipv6.conf.$i.ignore_routes_with_linkdown 2>/dev/null) accept_ra=$(sysctl -n net.ipv6.conf.$i.accept_ra 2>/dev/null) forwarding6=$(sysctl -n net.ipv6.conf.$i.forwarding 2>/dev/null) use_tempaddr=$(sysctl -n net.ipv6.conf.$i.use_tempaddr 2>/dev/null)"
  done
}

# PolyWAN's rules (priorities 1000-1699 with the default base) and tables.
pw_rules() { { ip -4 rule; ip -6 rule; } | awk -F: '$1 >= 1000 && $1 < 1700'; }
pw_tables() {
  local t
  for t in $(seq 1000 1191); do
    { ip -4 route show table "$t"; ip -6 route show table "$t"; } 2>/dev/null | sed "s/^/$t: /"
  done
}
