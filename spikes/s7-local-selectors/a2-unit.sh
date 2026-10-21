#!/bin/bash
# S7a q3: the loader under PolyWAN's 2.0 sandbox, the minimal additions, and
# the attachment lifecycle (pinned and unpinned links, kill, restart,
# adoption, cleanup), next to systemd's own cgroup programs.
# Usage: a2-unit.sh LOADER ASM|C=OBJ
set -u
S7_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# ProtectHome=yes hides /root and /run is noexec: the loader runs from here.
BIN=/usr/local/lib/s7a; mkdir -p "$BIN"
install -m 755 "${1:?loader}" "$BIN/s7a-loader"; L=$BIN/s7a-loader
V=${2:-asm}
case $V in *=*) install -m 644 "${V#*=}" "$BIN/prog.o"; V="${V%%=*}=$BIN/prog.o" ;; esac
SOCK="python3 $S7_DIR/s7sock.py"
CG=/sys/fs/cgroup/s7a.slice/s7a-app
PIN=/sys/fs/bpf/s7a
MASK=0xff000000 VAL=0x85000000
PASS=0; FAIL=0
check() { if [[ "$3" =~ $2 ]]; then PASS=$((PASS + 1)); echo "PASS $1"; else FAIL=$((FAIL + 1)); printf 'FAIL %s\n     expected /%s/\n     got      %s\n' "$1" "$2" "$3"; fi; }
obs() { echo "OBS  $*"; }
sed 's/^/# revision: /' "$S7_DIR/REVISION" 2>/dev/null || echo "# revision: REVISION file missing"
echo "# kernel $(uname -r), systemd $(systemctl --version | head -1 | cut -d' ' -f2)"

cleanup() {
  systemctl stop 's7a-*' 2>/dev/null; systemctl reset-failed 's7a-*' 2>/dev/null
  rm -rf "$PIN"
  [ -n "${1:-}" ] && rm -rf "$BIN"
  for c in "$CG" /sys/fs/cgroup/s7a.slice; do [ -d "$c" ] && rmdir "$c" 2>/dev/null; done
  true
}
cleanup
mkdir -p "$CG"
mark_in_cg() { sh -c "echo \$\$ > $CG/cgroup.procs; exec $SOCK getmark 4" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tcp"])'; }
attached() { bpftool cgroup show "$CG" 2>/dev/null | grep -c sock_create; }

# PolyWAN 2.0's sandbox (packaging/polywan.service), as transient properties.
BASE=(-p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes
      -p "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"
      -p "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_KILL CAP_CHOWN"
      -p "SystemCallFilter=@system-service")
run_unit() { # run_unit NAME EXTRA_PROPS... -- ARGS: runs the loader, waits, prints its journal
  local name=$1; shift
  local props=()
  while [ "$1" != -- ]; do props+=("$1"); shift; done; shift
  systemd-run --unit "$name" --collect --quiet "${BASE[@]}" "${props[@]}" "$L" "$@"
}
journal() { journalctl -u "$1" --no-pager -o cat --since "-60s" 2>/dev/null | grep -v '^$' | tail -4 | tr '\n' ' '; }

echo "== q3a: sandbox, minimal additions"
run_unit s7a-t0 -- attach "$V" "$CG" $MASK $VAL --hold 3; sleep 2
check "2.0 sandbox: the loader runs and the load fails" '^Error: .*(EPERM|Operation not permitted|bad system call|SIGSYS)|code=killed, status=31/SYS' "$(journal s7a-t0)"
obs "2.0 sandbox: $(journal s7a-t0)"
sleep 2
run_unit s7a-t1 -p "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_KILL CAP_CHOWN CAP_BPF" -- attach "$V" "$CG" $MASK $VAL --hold 3; sleep 2
obs "+CAP_BPF only: $(journal s7a-t1)"
sleep 2
run_unit s7a-t1b -p "SystemCallFilter=@system-service bpf" -- attach "$V" "$CG" $MASK $VAL --hold 3; sleep 2
obs "+bpf syscall only (no CAP_BPF): $(journal s7a-t1b)"
sleep 2
ADD=(-p "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_KILL CAP_CHOWN CAP_BPF"
     -p "SystemCallFilter=@system-service bpf")
run_unit s7a-t2 "${ADD[@]}" -- attach "$V" "$CG" $MASK $VAL --hold 4; sleep 2
check "+CAP_BPF +bpf syscall: attached" '^1$' "$(attached)"
check "+CAP_BPF +bpf syscall: socket in the cgroup marked" '^0x85000000$' "$(mark_in_cg)"
sleep 3
check "unpinned link: detached when the unit exits" '^0$' "$(attached)"
obs "t2 journal: $(journal s7a-t2)"
for extra in "" "-p ProtectKernelTunables=yes" "-p ProtectKernelTunables=yes -p ReadWritePaths=$PIN" "-p ProtectControlGroups=yes"; do
  mkdir -p "$PIN"
  run_unit s7a-t3 "${ADD[@]}" $extra -- attach "$V" "$CG" $MASK $VAL --pin-link "$PIN/link" --hold 0; sleep 2
  obs "pin under ProtectSystem=strict ${extra:-(no extra)}: link $( [ -e "$PIN/link" ] && echo pinned || echo absent), attached $(attached); $(journal s7a-t3)"
  [ -e "$PIN/link" ] && $L unpin "$PIN/link" >/dev/null; sleep 0.5
  systemctl reset-failed s7a-t3 2>/dev/null
done

echo "== q3b: lifecycle"
mkdir -p "$PIN"
$L attach "$V" "$CG" $MASK $VAL --pin-link "$PIN/link" --hold 0 >/dev/null
check "pinned link survives the loader's exit" '^1$' "$(attached)"
check "pinned link still marks" '^0x85000000$' "$(mark_in_cg)"
$L adopt "$PIN/link" >/dev/null && check "restart adoption: no second attachment" '^1$' "$(attached)"
$L attach "$V" "$CG" $MASK $VAL --pin-link "$PIN/link2" --hold 0 >/dev/null
check "a blind second attach duplicates the program" '^2$' "$(attached)"
check "duplicated programs: same mark (idempotent write)" '^0x85000000$' "$(mark_in_cg)"
$L unpin "$PIN/link2" >/dev/null
check "unpin detaches" '^1$' "$(attached)"
$L attach "$V" "$CG" $MASK $VAL --hold 30 >/dev/null & LP=$!; sleep 1.5
check "unpinned attachment while the loader runs" '^2$' "$(attached)"
kill -9 $LP; wait $LP 2>/dev/null; sleep 0.5
check "SIGKILL of the loader detaches its unpinned link" '^1$' "$(attached)"
$L unpin "$PIN/link" >/dev/null; sleep 0.3
check "cleanup: nothing attached" '^0$' "$(attached)"

echo "== q3c: next to other cgroup programs"
# Round 2: the kernel runs the child's programs before the parent's, so the
# foreign writer goes on the child (it runs first) and ours on the parent:
# the foreign bit exists before our program runs and must survive it.
mkdir -p "$PIN"
$L attach "$V" "$CG" 0x000000ff 0x00000001 --pin-link "$PIN/child" --hold 0 >/dev/null
$L attach "$V" /sys/fs/cgroup/s7a.slice $MASK $VAL --pin-link "$PIN/parent" --hold 0 >/dev/null
check "foreign bit written first (child) is kept by our program (parent)" '^0x85000001$' "$(mark_in_cg)"
obs "effective programs of the child: $(bpftool cgroup show "$CG" effective 2>/dev/null | grep -c sock_create)"
$L unpin "$PIN/child" >/dev/null
# Two group values on parent and child (nested groups, refused by the draft): observed.
$L attach "$V" "$CG" $MASK 0x86000000 --pin-link "$PIN/child" --hold 0 >/dev/null
obs "parent value 0x85000000, child value 0x86000000: socket mark $(mark_in_cg) (the parent's program runs last)"
$L unpin "$PIN/child" >/dev/null; $L unpin "$PIN/parent" >/dev/null
# systemd's IPAddressDeny= (cgroup_skb programs) on a service whose cgroup we attach to.
systemd-run --unit s7a-deny --collect --quiet -p IPAddressDeny=192.0.2.0/24 sleep 30; sleep 0.5
UCG=/sys/fs/cgroup/system.slice/s7a-deny.service
$L attach "$V" "$UCG" $MASK $VAL --pin-link "$PIN/unit" --hold 0 >/dev/null
obs "programs on the unit's cgroup: $(bpftool cgroup show "$UCG" | awk 'NR>1{print $2}' | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
R=$(sh -c "echo \$\$ > $UCG/cgroup.procs; exec python3 -c 'import socket,json
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); m=hex(s.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)&0xffffffff)
try:
    s.sendto(b\"x\",(\"192.0.2.1\",9)); r=\"sent\"
except OSError as e: r=e.strerror
t=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
try:
    t.sendto(b\"x\",(\"127.0.0.1\",9)); r2=\"sent\"
except OSError as e: r2=e.strerror
print(m,r,r2)'")
check "in a unit with IPAddressDeny: marked, denied address blocked, other allowed" '^0x85000000 Operation not permitted sent$' "$R"
$L unpin "$PIN/unit" >/dev/null
systemctl stop s7a-deny 2>/dev/null

cleanup final
printf '\n%s: %d passed, %d failed (kernel %s)\n' "${0##*/}" "$PASS" "$FAIL" "$(uname -r)"
[ "$FAIL" -eq 0 ]
