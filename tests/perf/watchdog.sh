#!/bin/sh
# Measures the watchdog's L (IMPL-12) under the release validation's loads:
# the longest time from the beginning of a heartbeat epoch to its
# WATCHDOG=1, with the largest supported configuration (FR-CFG-17) in
# network namespaces, as impl9.sh builds them.
#
# Usage (as root): tests/perf/watchdog.sh POLYWAN-BINARY [OUTPUT-DIRECTORY]
#   UPLINKS (62): lines, each in a provider namespace that answers the
#     default probe targets of both families and a UDP echo;
#   UNIT_POLICIES (0): local policies on units (31 at most; needs the group
#     programs, unavailable on Raspberry Pi OS), the rest on users;
#   PHASES ("steady reloads saturate probers offload"), after the start.
#
# The daemon runs directly with NOTIFY_SOCKET set to a recorder and
# WATCHDOG_USEC=1000000: an epoch begins every 333 ms, at a tick after the
# previous keep-alive (heartbeat::run delays missed ticks), so each gap g
# between keep-alives bounds the epoch it ends: g - 333 ms <= L <= g. The
# report gives, per phase, the longest gap from READY=1 (an upper bound of
# L, READY=1 to the first keep-alive counting as the first gap; the script
# waits for a keep-alive after each phase, so that its last gap is closed)
# and, for the start, the time from the launch to READY=1 and to the first
# keep-alive (keep-alives begin only at READY=1). The recorder stamps each
# datagram with the kernel's receive time. A keep-alive the socket dropped
# only lengthens a gap: the bound stays an upper bound. After each phase
# the report gives the daemon's status line, the changes of its counters
# (retirements, repairs, failed applications, path transitions) and the
# resynchronisations its log reports. Then the daemon's CPU time from
# readiness (its counter read by the recorder on READY=1's arrival, the
# delay reported) and its resident memory at the end.
#
# Phases:
#   start     the initial reconciliation of the largest configuration:
#             the time from the launch to READY=1 is recorded, and a start
#             not ready within the packaged TimeoutStartSec (90 s) fails;
#             keep-alives, and with them L, begin at READY=1 (IMPL-12);
#   steady    120 s with full reconciliations every 10 s (the minimum);
#   reloads   20 reloads alternating two configurations in which every
#             policy names another strategy (every local-policy slot
#             rewritten);
#   saturate  another program adds and deletes 100 000 routes of a foreign
#             table in bursts, three times (observer resynchronisations);
#   probers   carrier flaps of every line in waves of 16 for 60 s, then
#             reloads removing and re-adding 8 lines;
#   offload   1 000 forwarded UDP flows accelerated, then another program
#             inserts and deletes a route every 50 ms for 60 s, each a
#             retirement (FR-OFL-5).
set -eu

bin=$(realpath "${1:?usage: watchdog.sh POLYWAN-BINARY [OUTPUT-DIRECTORY]}")
out=${2:-}
uplinks=${UPLINKS:-62}
groups=${UNIT_POLICIES:-0}
phases=${PHASES:-steady reloads saturate probers offload}
[ "$uplinks" -ge 9 ] && [ "$uplinks" -le 62 ] || { echo "UPLINKS: 9 to 62" >&2; exit 2; }
[ "$groups" -le 31 ] || { echo "UNIT_POLICIES: at most 31" >&2; exit 2; }
id=wd$$
dir=$(mktemp -d /run/polywan-watchdog.XXXXXX)
chmod 0755 "$dir"
router=$id-r
client=$id-c
pid=
helper=
units=

# Whether process $1 is alive (a zombie is not).
alive() { s=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null) && [ "$s" != Z ]; }

cleanup() {
  if [ -n "$pid" ] && kill "$pid" 2>/dev/null; then
    # A daemon stalled at startup may never handle SIGTERM: 10 s, then
    # SIGKILL.
    n=0
    while alive "$pid" && [ "$n" -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  [ -z "$helper" ] || kill $helper 2>/dev/null || true
  for u in $units; do systemctl stop "$u" 2>/dev/null || true; done
  for i in $(seq "$uplinks"); do ip netns del "$id-p$i" 2>/dev/null || true; done
  ip netns del "$client" 2>/dev/null || true
  ip netns del "$router" 2>/dev/null || true
  [ -z "$out" ] || { mkdir -p "$out"; cp "$dir"/report.txt "$dir"/notify.log "$dir"/phases.log "$dir"/details "$dir"/status-*.txt "$dir"/daemon.log "$dir"/reloads "$out"/ 2>/dev/null || true; }
  rm -rf "$dir"
}
trap cleanup EXIT INT TERM

cat > "$dir/h.py" <<'EOF'
import os, socket, struct, sys, time, selectors

def now():
    print(time.time_ns())

def record(path, log):
    # The service manager's side of sd_notify: one line per datagram, with
    # the kernel's receive time (SO_TIMESTAMPNS, CLOCK_REALTIME), so that a
    # recorder scheduled late does not shorten or merge gaps.
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    so_timestampns = getattr(socket, "SO_TIMESTAMPNS", 35)  # Linux's value
    s.setsockopt(socket.SOL_SOCKET, so_timestampns, 1)
    # The sender's credentials: READY=1's process, whose CPU counter is read
    # on its arrival (the CPU time from readiness).
    s.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    s.bind(path)
    os.chmod(path, 0o777)
    cpu0 = os.path.join(os.path.dirname(log), "cpu0")
    with open(log, "a", buffering=1) as f:
        while True:
            data, anc, _, _ = s.recvmsg(4096, socket.CMSG_SPACE(16) + socket.CMSG_SPACE(12))
            # U: no kernel timestamp (the report then invalidates the run).
            t, src, pid = time.time_ns(), "U", None
            for level, kind, raw in anc:
                if level == socket.SOL_SOCKET and kind == so_timestampns:
                    sec, nsec = struct.unpack("ll", raw[:struct.calcsize("ll")])
                    t, src = sec * 1_000_000_000 + nsec, "K"
                elif level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS:
                    pid = struct.unpack("iII", raw[:12])[0]
            lines = [l for l in data.decode(errors="replace").split("\n") if l]
            if "READY=1" in lines and pid and not os.path.exists(cpu0):
                # utime and stime, after the command's closing parenthesis;
                # with how long after READY=1's arrival they were read.
                stat = open(f"/proc/{pid}/stat").read()
                fields = stat[stat.rindex(")") + 2:].split()
                ticks = int(fields[11]) + int(fields[12])
                with open(cpu0 + ".tmp", "w") as c:
                    c.write(f"{ticks} {time.time_ns() - t}\n")
                os.rename(cpu0 + ".tmp", cpu0)
            for line in lines:
                f.write(f"{t} {src} {line}\n")

def metrics(address):
    # The counters a phase changes, from the daemon's metrics endpoint.
    import urllib.request
    text = urllib.request.urlopen(f"http://{address}/metrics", timeout=10).read().decode()
    sums = {}
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        name = line.split("{")[0].split(" ")[0]
        if name in ("polywan_offload_retirements_total", "polywan_apply_failures_total",
                    "polywan_artifact_repairs_total", "polywan_offload_active", "polywan_path_up",
                    "polywan_path_transitions_total", "polywan_probe_rounds_total"):
            sums[name] = sums.get(name, 0) + float(line.rsplit(" ", 1)[1])
    print(" ".join(f"{k.removeprefix('polywan_')}={v:g}" for k, v in sorted(sums.items())))

def echo(namespaces):
    # A UDP echo on port 7 of 198.51.100.1 in every provider namespace.
    sel = selectors.DefaultSelector()
    own = os.open("/proc/self/ns/net", os.O_RDONLY)
    for ns in namespaces:
        fd = os.open(f"/run/netns/{ns}", os.O_RDONLY)
        os.setns(fd, os.CLONE_NEWNET)
        os.close(fd)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("198.51.100.1", 7))
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ)
    os.setns(own, os.CLONE_NEWNET)
    while True:
        for key, _ in sel.select():
            try:
                while True:
                    data, peer = key.fileobj.recvfrom(2048)
                    key.fileobj.sendto(data, peer)
            except BlockingIOError:
                pass

def flows(n, rate):
    # n UDP flows to the echo, each sending rate datagrams per second.
    socks = []
    for i in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("192.168.1.2", 20000 + i))
        s.connect(("198.51.100.1", 7))
        s.setblocking(False)
        socks.append(s)
    period = 1.0 / rate
    nxt = time.monotonic()
    while True:
        for s in socks:
            try:
                s.send(b"x" * 64)
                while True:
                    s.recv(2048)
            except (BlockingIOError, ConnectionRefusedError):
                pass
        nxt += period
        time.sleep(max(0.0, nxt - time.monotonic()))

def report(notify, phases, start_ns):
    # In the recorder's order: a keep-alive before READY=1 is a defect
    # (IMPL-12), whatever the timestamps.
    keep, ready, ready_timed, untimed, early = [], None, False, 0, 0
    for line in open(notify):
        t, src, msg = line.rstrip("\n").split(" ", 2)
        t = int(t)
        untimed += src != "K"
        if msg == "WATCHDOG=1":
            if ready is None:
                early += 1
            else:
                keep.append(t)
        elif msg == "READY=1" and ready is None:
            ready, ready_timed = t, src == "K"
    ms = lambda ns: f"{ns / 1e6:.0f} ms"
    first = keep[0] - start_ns if keep else None
    print(f"start: READY=1 {ms(ready - start_ns) + ' = ' + str(ready - start_ns) + ' ns' if ready else 'never'} after the launch (at most 90 s, the packaged TimeoutStartSec), first keep-alive {ms(first) if keep else 'never'} after the launch")
    worst = 0
    invalid = []
    if untimed:
        invalid.append(f"{untimed} datagrams without the kernel's timestamp")
    if ready is None:
        invalid.append("no READY=1")
    # L from readiness: READY=1 to the first keep-alive is the first gap
    # (the coordinator's epochs run before readiness, their sends held).
    beats = ([ready] if ready is not None else []) + keep
    if early:
        print(f"{early} keep-alives before READY=1 (IMPL-12 sends none before readiness)")
    for line in open(phases):
        name, a, b = line.split()
        a, b = int(a), int(b)
        # Every closed gap that overlaps the phase: the script waits for a
        # keep-alive after each phase's end, so the last one is closed too.
        gaps = [y - x for x, y in zip(beats, beats[1:]) if y > a and x < b]
        if not keep or keep[-1] <= b:
            invalid.append(f"{name}: no keep-alive after its end")
        g = max(gaps, default=None)
        if g is None:
            print(f"{name}: no keep-alive")
            continue
        worst = max(worst, g)
        print(f"{name}: {(b - a) / 1e9:.0f} s, {len(gaps)} gaps, longest {ms(g)} = {g} ns (L at most that)")
    whole = max((y - x for x, y in zip(beats, beats[1:])), default=0)
    worst = max(worst, whole)
    print(f"whole run: longest gap from READY=1 {ms(whole)}")
    # A proven failure wins over an incomplete run.
    # A late start is proven only by READY=1's kernel timestamp.
    if early or (ready is not None and ready_timed and ready - start_ns > 90e9):
        if invalid:
            print("also incomplete: " + "; ".join(invalid))
        print(f"FAIL: {early} keep-alives before READY=1, start {ms(ready - start_ns) if ready is not None else 'never'} (at most 90 s)")
        sys.exit(1)
    if invalid:
        print("INVALID: " + "; ".join(invalid))
        sys.exit(2)
    started = ready - start_ns <= 90e9
    verdict = "PASS" if keep and worst <= 10e9 and started and not early else "FAIL"
    print(f"L bound over every phase from READY=1: {ms(worst)}; start {ms(ready - start_ns)} ({verdict}: L at most 10 s, start at most 90 s)")
    sys.exit(0 if verdict == "PASS" else 1)

if __name__ == "__main__":
    f, args = sys.argv[1], sys.argv[2:]
    {"now": lambda: now(), "record": lambda: record(*args), "echo": lambda: echo(args),
     "flows": lambda: flows(int(args[0]), float(args[1])),
     "metrics": lambda: metrics(args[0]),
     "report": lambda: report(args[0], args[1], int(args[2]))}[f]()
EOF
now() { python3 "$dir/h.py" now; }

in_router() { ip netns exec "$router" "$@"; }

ip netns add "$router"
ip netns add "$client"
in_router ip link set lo up
ip -n "$client" link set lo up
ip link add lan netns "$router" type veth peer name eth0 netns "$client"
in_router ip addr add 192.168.1.1/24 dev lan
in_router ip addr add fd10::1/64 dev lan nodad
in_router ip link set lan up
ip -n "$client" addr add 192.168.1.2/24 dev eth0
ip -n "$client" link set eth0 up
ip -n "$client" route add default via 192.168.1.1
providers=
for i in $(seq "$uplinks"); do
  p=$id-p$i
  providers="$providers $p"
  ip netns add "$p"
  ip -n "$p" link set lo up
  # The probers phase sets the provider's side down and up: its IPv6
  # gateway address must survive it, as a real provider's does.
  ip netns exec "$p" sysctl -qw net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.default.keep_addr_on_down=1
  for a in 1.1.1.1 8.8.8.8 9.9.9.9 208.67.222.222 198.51.100.1; do ip -n "$p" addr add "$a/32" dev lo; done
  for a in 2606:4700:4700::1111 2001:4860:4860::8888 2620:fe::fe; do ip -n "$p" addr add "$a/128" dev lo; done
  ip link add "wan$i" netns "$router" type veth peer name core netns "$p"
  ip -n "$p" addr add "10.0.$i.1/24" dev core
  ip -n "$p" addr add "fd00:$i::1/64" dev core nodad
  ip -n "$p" link set core up
  in_router ip addr add "10.0.$i.2/24" dev "wan$i"
  in_router ip addr add "fd00:$i::2/64" dev "wan$i" nodad
  in_router ip link set "wan$i" up
  in_router ip route add default via "10.0.$i.1" dev "wan$i" metric "$((100 + i))"
  in_router ip -6 route add default via "fd00:$i::1" dev "wan$i" metric "$((100 + i))"
done
in_router ip link add big type dummy
in_router ip link set big up

# Units for the local policies on groups: running, so that their control
# groups exist.
for k in $(seq "$groups"); do
  systemd-run -q --unit "$id-u$k" --property=Type=exec sleep infinity
  units="$units $id-u$k.service"
done

# The largest configuration: LINES lines, 31 strategies (31 selections),
# 31 forwarded and 39 local policies naming them; SHIFT moves every policy
# to another strategy and every local policy to another selector.
config() {
  shift_=$1 lines=$2
  printf 'state_dir = "%s/state"\n\n[routing]\nreconcile_interval = "10s"\n\n[[downlink]]\ninterface = "lan"\n' "$dir"
  for i in $(seq "$lines"); do
    printf '\n[[uplink]]\nname = "isp%d"\ninterface = "wan%d"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = "masquerade"\n' "$i" "$i"
  done
  for s in $(seq 0 30); do
    a=$((s % lines + 1)) b=$(((s + 1) % lines + 1)) c=$(((s + 2) % lines + 1))
    printf '\n[[strategy]]\nname = "s%d"\ntiers = [["isp%d", "isp%d"], ["isp%d"]]\n' "$s" "$a" "$b" "$c"
  done
  for k in $(seq 0 30); do
    printf '\n[[policy]]\nname = "f%d"\nsource = "192.168.1.%d/32"\nstrategy = "s%d"\n' "$k" "$((k + 100))" "$(((k + shift_) % 31))"
  done
  for k in $(seq 0 38); do
    # SHIFT also rotates the selectors: both rules of every slot change.
    j=$(((k + shift_) % 39))
    if [ "$j" -lt "$groups" ]; then sel="unit = \"$id-u$((j + 1)).service\""; else sel="user = $((40000 + j))"; fi
    printf '\n[[policy]]\nname = "l%d"\nscope = "local"\n%s\nstrategy = "s%d"\n' "$k" "$sel" "$(((k + shift_) % 31))"
  done
  printf '\n[api]\nsocket = "%s/api.sock"\nstatus_socket = "%s/status.sock"\ngroup = "root"\n' "$dir" "$dir"
  printf '\n[metrics]\nlisten = "127.0.0.1:9750"\n'
}
config 0 "$uplinks" > "$dir/a.toml"
config 1 "$uplinks" > "$dir/b.toml"
config 0 "$((uplinks - 8))" > "$dir/c.toml"
cp "$dir/a.toml" "$dir/config.toml"
chmod 0644 "$dir"/*.toml
# applied_wait WHAT: up to 30 s until the status shows the configuration
# last written applied (its digest, desired = applied generation), else the
# load did not happen as requested.
applied_wait() {
  want=$(sha256sum < "$dir/config.toml" | cut -c 1-12)
  n=0
  until "$bin" status --socket "$dir/status.sock" 2>/dev/null | sed -n 2p \
    | grep -q "configuration $want (generation desired \([0-9]*\), applied \1)"; do
    n=$((n + 1))
    [ "$n" -le 60 ] || { echo "INVALID: $1: the configuration $want was not applied within 30 s" >> "$dir/invalid"; return 1; }
    sleep 0.5
  done
}
# reload NAME: to NAME.toml, timed, the daemon's answer read from --json
# (FR-API-3: "unknown" when not applied in time, while the daemon goes on
# applying, and "partial", a step failed and retried: then the next step
# waits until it is applied; "rejected" or no answer: the load is invalid).
reload() {
  cp "$dir/$1.toml" "$dir/config.toml"
  t0=$(now)
  # Exit status 1 unless applied: the answer says why.
  "$bin" reload --json --socket "$dir/api.sock" > "$dir/reload.out" 2> "$dir/reload.err" || true
  r=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("result", "none"))' "$dir/reload.out" 2>/dev/null || echo none)
  echo "$1 $((($(now) - t0) / 1000000)) $r" >> "$dir/reloads"
  case $r in
    applied) ;;
    unknown|partial) applied_wait "the reload to $1" || true ;;
    *) echo "INVALID: the reload to $1 was not taken ($r): $(tail -n 1 "$dir/reload.err")" >> "$dir/invalid" ;;
  esac
}

python3 "$dir/h.py" record "$dir/notify.sock" "$dir/notify.log" &
helper=$!
sleep 1
phase() {
  end=$(now)
  echo "$1 $2 $end" >> "$dir/phases.log"
  # A keep-alive after the end closes the phase's last gap (15 s at most).
  n=0
  until awk -v e="$end" '$3 == "WATCHDOG=1" && $1 > e { f = 1 } END { exit !f }' "$dir/notify.log"; do
    n=$((n + 1)); [ "$n" -le 150 ] || break
    sleep 0.1
  done
  applied_wait "after the phase $1" || true
  {
    printf '%s: status "%s"; ' "$1" "$(grep '^[0-9]* [KU] STATUS=' "$dir/notify.log" | tail -n 1 | cut -d = -f 2- | cut -d ';' -f 1)"
    printf '%s; ' "$(in_router python3 "$dir/h.py" metrics 127.0.0.1:9750 2>&1 | tail -n 1)"
    echo "resynchronisations so far: $(grep -c 'full resynchronisation' "$dir/daemon.log" || true)"
  } >> "$dir/details"
  "$bin" status --socket "$dir/status.sock" > "$dir/status-$1.txt" 2>&1 || true
}

start=$(now)
NOTIFY_SOCKET=$dir/notify.sock WATCHDOG_USEC=1000000 \
  ip netns exec "$router" "$bin" --lock "$dir/lock" run --config "$dir/config.toml" > "$dir/daemon.log" 2>&1 &
pid=$!
until grep -q 'READY=1' "$dir/notify.log" 2>/dev/null; do
  kill -0 "$pid" 2>/dev/null || { tail -n 30 "$dir/daemon.log"; exit 1; }
  # The packaged TimeoutStartSec: a daemon not ready 90 s after the launch
  # fails (a READY=1 recorded meanwhile is judged by its timestamp).
  if [ $(($(now) - start)) -gt 90000000000 ]; then
    grep -q 'READY=1' "$dir/notify.log" 2>/dev/null && break
    echo "FAIL: not ready within 90 s of the launch" >&2
    tail -n 30 "$dir/daemon.log"
    exit 1
  fi
  kill -0 "$helper" 2>/dev/null || { echo "the recorder ended" >&2; exit 1; }
  sleep 0.2
done
# The CPU counter from readiness: read by the recorder on READY=1's
# arrival, with the delay of that read (reported; the counter's unit is a
# clock tick, 10 ms at 100 Hz).
ticks() { awk '{print $14 + $15}' "/proc/$pid/stat"; }
for _ in $(seq 50); do [ -e "$dir/cpu0" ] && break; sleep 0.1; done
[ -e "$dir/cpu0" ] || { echo "the recorder did not read the CPU counter at READY=1" >&2; exit 1; }
read -r cpu0 cpu0_lag < "$dir/cpu0"
# The start phase: until 30 s after the exec.
sleep 30
phase start "$start"

for ph in $phases; do
  a=$(now)
  case $ph in
    steady) sleep 120 ;;
    reloads)
      for n in $(seq 10); do reload b; sleep 2; reload a; sleep 2; done ;;
    saturate)
      awk 'BEGIN { for (i = 0; i < 100000; i++) printf "route add 10.%d.%d.%d/32 dev big table 5000\n", 100 + int(i / 65536), int(i / 256) % 256, i % 256 }' > "$dir/add.batch"
      sed 's/^route add/route del/' "$dir/add.batch" > "$dir/del.batch"
      for n in 1 2 3; do
        in_router ip -batch "$dir/add.batch"
        in_router ip -batch "$dir/del.batch"
        sleep 5
      done ;;
    probers)
      end=$(($(date +%s) + 60))
      while [ "$(date +%s)" -lt "$end" ]; do
        for w in 0 16 32 48; do
          for i in $(seq $((w + 1)) $((w + 16))); do [ "$i" -gt "$uplinks" ] || ip -n "$id-p$i" link set core down; done
          sleep 1
          # A carrier loss removes the line's IPv6 routes: put the default
          # back, as the provider's next Router Advertisement would.
          for i in $(seq $((w + 1)) $((w + 16))); do
            [ "$i" -gt "$uplinks" ] && continue
            ip -n "$id-p$i" link set core up
            in_router ip -6 route replace default via "fd00:$i::1" dev "wan$i" metric "$((100 + i))"
          done
          sleep 1
        done
      done
      for n in 1 2; do reload c; sleep 5; reload a; sleep 5; done ;;
    offload)
      python3 "$dir/h.py" echo $providers &
      helper="$helper $!"
      ip netns exec "$client" python3 "$dir/h.py" flows 1000 2 &
      helper="$helper $!"
      sleep 20
      off=$(in_router conntrack -L 2>/dev/null | grep -c OFFLOAD || true)
      echo "offload: $off offloaded entries before the storm" >> "$dir/errors"
      [ "$off" -ge 900 ] || echo "INVALID: the offload phase found $off offloaded entries (at least 900 needed)" >> "$dir/invalid"
      end=$(($(date +%s) + 60))
      while [ "$(date +%s)" -lt "$end" ]; do
        in_router ip route add 203.0.113.7/32 via 10.0.1.1 dev wan1
        sleep 0.05
        in_router ip route del 203.0.113.7/32 via 10.0.1.1 dev wan1
        sleep 0.05
      done ;;
    *) echo "unknown phase $ph" >&2; exit 2 ;;
  esac
  phase "$ph" "$a"
done
# Let the last epoch end before reading.
sleep 2
cpu1=$(ticks)
hwm=$(awk '/^VmHWM/ {print $2}' "/proc/$pid/status")
rss=$(awk '/^VmRSS/ {print $2}' "/proc/$pid/status")
hz=$(getconf CLK_TCK)
{
  echo "host: $(uname -m), Linux $(uname -r), $(nproc) CPUs ($(awk -F': ' '/^(model name|Model)/ {print $2; exit}' /proc/cpuinfo))"
  echo "daemon: $bin, $("$bin" --version), sha256 $(sha256sum "$bin" | cut -d ' ' -f 1)"
  echo "configuration: $uplinks lines (both families), 31 strategies, 31 forwarded and 39 local policies ($groups on units), reconcile_interval 10 s, WATCHDOG_USEC 1 s"
  # The report goes to report.txt, its exit status to verdict.
  if python3 "$dir/h.py" report "$dir/notify.log" "$dir/phases.log" "$start"; then r=0; else r=$?; fi
  echo "$r" > "$dir/verdict"
  cat "$dir/details"
  [ ! -e "$dir/errors" ] || cat "$dir/errors"
  [ ! -e "$dir/reloads" ] || awk '{ n++; if ($2 > m) m = $2; u += $3 == "unknown"; p += $3 == "partial"; r += $3 != "applied" && $3 != "unknown" && $3 != "partial" } END { printf "reloads: %d, the longest answered in %d ms; %d not applied within the answer'"'"'s 10 s (\"unknown\"), %d partial, %d not taken\n", n, m, u, p, r }' "$dir/reloads"
  echo "CPU: $(((cpu1 - cpu0) * 1000 / hz)) ms after READY=1 (its counter read $((cpu0_lag / 1000000)) ms after READY=1's arrival); memory: RSS $((rss / 1024)) MB ($rss kB), peak $((hwm / 1024)) MB ($hwm kB)"
  if kill -0 "$pid" 2>/dev/null; then echo "daemon alive at the end"; else echo "daemon NOT alive at the end"; echo x >> "$dir/invalid"; fi
  [ ! -e "$dir/invalid" ] || cat "$dir/invalid"
} > "$dir/report.txt"
cat "$dir/report.txt"
# 0 PASS, 1 FAIL, 2 invalid (the load did not happen as requested). A FAIL
# stays a FAIL when the load was also incomplete: an L above 10 s is a
# failure whatever load produced it.
v=$(cat "$dir/verdict")
[ ! -e "$dir/invalid" ] || [ "$v" = 1 ] || v=2
exit "$v"
