# S8b Q2 (real NIC): S8a's topology (lib/netns.sh topo_up, the names and
# addresses unchanged) split over three hosts joined by two cables, so the
# router side of s8lib.sh (s8_nft, layout_h, balance, ft_up) runs unchanged:
#
#   client host                router host (the Pi)                 uplink host
#   $P-c lan ====cable==== lan $P-r wana ==========cable========== cust $P-a --\
#                                   wanb (VLAN 20 over wana) ===== cust $P-b ---- $P-i
#                                   wanc, wanx: local veths (GRE uplink c, leak sink)
#
# Every host runs topo_up, then q2_rewire ROLE replaces the veths that cross
# a cable by the physical device (moved into the namespace and renamed) and
# deletes the namespaces that role does not keep. Physical devices from the
# environment: Q2_LAN and Q2_WAN on the router, Q2_DEV on the other two.
# q2_down restores their names in the initial namespace.
#
# Sourced on every host (ROLE router|uplink|client); requires root.

S8B_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=s8blib.sh
. "$S8B_DIR/s8blib.sh"
Q2_STATE=${Q2_STATE:-/run/s8q2}
Q2_VLAN=20

q2_keep() { # q2_keep NS...: delete every topo_up namespace not listed
  local n
  for n in r c i a b C x; do
    case " $* " in *" $n "*) continue ;; esac
    ip netns pids "$P-$n" 2>/dev/null | xargs -r kill 2>/dev/null
    ip netns del "$P-$n" 2>/dev/null
  done
  true
}
q2_move() { # q2_move DEV NS NAME: the physical device into NS, renamed, up; its original name recorded
  mkdir -p "$Q2_STATE"
  echo "$1" >"$Q2_STATE/orig-$3"
  ip link set "$1" down
  ip link set "$1" netns "$2"
  ip -n "$2" link set "$1" name "$3"
  ip -n "$2" link set "$3" up
  ip netns exec "$2" sysctl -qw "net.ipv6.conf.$3.accept_dad=0"
}
q2_rewire() {
  case $1 in
    router)
      : "${Q2_LAN:?} ${Q2_WAN:?}"
      ip -n "$P-r" link del lan; ip -n "$P-r" link del wana; ip -n "$P-r" link del wanb
      q2_keep r i C x   # i and C carry only the local GRE uplink c here
      q2_move "$Q2_LAN" "$P-r" lan
      q2_move "$Q2_WAN" "$P-r" wana
      ip -n "$P-r" link add link wana name wanb type vlan id "$Q2_VLAN"
      ip -n "$P-r" link set wanb up
      sysctls "$P-r" net.ipv6.conf.wanb.accept_dad=0
      ip -n "$P-r" addr add 10.1.0.1/24 dev lan
      ip -n "$P-r" addr add fd00:1::1/64 dev lan
      ip -n "$P-r" addr add 192.0.2.2/24 dev wana
      ip -n "$P-r" addr add 2001:db8:a::2/64 dev wana
      ip -n "$P-r" addr add 198.51.100.2/24 dev wanb
      ip -n "$P-r" addr add 2001:db8:b::2/64 dev wanb
      local i; for i in wana wanb; do sysctls "$P-r" "net.ipv4.conf.$i.rp_filter=2" "net.ipv4.conf.$i.src_valid_mark=1"; done
      # topo_up's OS default routes through a and b went with the veths
      ip -n "$P-r" route add default via 192.0.2.1 dev wana metric 1024
      ip -n "$P-r" route add default via 198.51.100.1 dev wanb metric 1025
      ip -n "$P-r" -6 route add default via fe80::1 dev wana metric 1024
      ip -n "$P-r" -6 route add default via fe80::1 dev wanb metric 1025
      ;;
    uplink)
      : "${Q2_DEV:?}"
      q2_keep a b i
      q2_move "$Q2_DEV" "$P-a" cust
      ip -n "$P-a" link add link cust name q2vb type vlan id "$Q2_VLAN"
      ip -n "$P-a" link set q2vb netns "$P-b"
      ip -n "$P-b" link set q2vb name cust
      ip -n "$P-b" link set cust up
      sysctls "$P-b" net.ipv6.conf.cust.accept_dad=0
      ip -n "$P-a" addr add 192.0.2.1/24 dev cust
      ip -n "$P-a" addr add 2001:db8:a::1/64 dev cust
      ip -n "$P-a" addr add fe80::1/64 dev cust
      ip -n "$P-b" addr add 198.51.100.1/24 dev cust
      ip -n "$P-b" addr add 2001:db8:b::1/64 dev cust
      ip -n "$P-b" addr add fe80::1/64 dev cust
      ;;
    client)
      : "${Q2_DEV:?}"
      q2_keep c
      q2_move "$Q2_DEV" "$P-c" lan
      ip -n "$P-c" addr add 10.1.0.2/24 dev lan
      ip -n "$P-c" addr add fd00:1::2/64 dev lan
      ip -n "$P-c" route add default via 10.1.0.1
      ip -n "$P-c" -6 route add default via fd00:1::1
      ;;
  esac
}
# q2_down: every namespace removed; the physical devices, back in the
# initial namespace under their topology names, renamed to their originals
q2_down() {
  topo_down
  local f n o i
  for f in "$Q2_STATE"/orig-*; do
    [ -e "$f" ] || continue
    n=${f##*/orig-}; o=$(cat "$f")
    # a deleted namespace returns its physical devices asynchronously
    # real names only (/sys/class/net): ip link also resolves altnames, and
    # udev gives a renamed device its predictable name as one
    for i in $(seq 1 300); do [ -e "/sys/class/net/$o" ] || [ -e "/sys/class/net/$n" ] && break; sleep 0.1; done
    if [ -e "/sys/class/net/$o" ]; then rm -f "$f"; continue; fi
    ip link property del dev "$n" altname "$o" 2>/dev/null   # a name taken as altname cannot be given
    ip link set "$n" down && ip link set "$n" name "$o" && rm -f "$f" || echo "Q2-RESTORE-FAILED $n -> $o" >&2
  done
  [ -z "$(ls "$Q2_STATE"/orig-* 2>/dev/null)" ]
}
# q2_up ROLE: the role's part of the bench (topology, rules, servers, tuning)
q2_up() {
  mkdir -p "$LOGS" "$RUN"; chmod 755 "$RUN"
  install -m 644 "$S8_DIR/../lib/peer.py" "$S8_DIR/../s7-local-selectors/s7sock.py" "$S8_DIR/s8push.py" "$RUN/"
  q2_down || return 1
  topo_up
  q2_rewire "$1"
  case $1 in
    router)
      q2_router_env
      nsr sysctl -qw net.netfilter.nf_conntrack_acct=1
      for f in 4 6; do layout_h "$f"; done
      s8_nft; s8_portfwd; q2_portfwd
      local c; for c in /sys/devices/system/cpu/cpu[0-3]/cpufreq/scaling_governor; do echo performance >"$c"; done ;;
    uplink)
      nsi python3 "$RUN/s8push.py" serve >/dev/null 2>&1 &
      # the receiver may use every CPU (iperf3 runs one thread per stream)
      CPU_SERVER=0-$(( $(nproc --all) - 1 )) servers_up; prov_up; lf_up i ;;
    client)
      nsc python3 "$RUN/peer.py" serve >/dev/null 2>&1 &
      q2_inserver
      nsc sysctl -qw net.ipv4.tcp_max_tw_buckets=65536
      nsc sysctl -qw net.ipv4.ip_local_port_range="1024 65535"
      lf_up c ;;
  esac
  q2_tune
}
# q2_tune: aggregation off on every device of this host's namespaces
# (physical, VLAN, veth); features a driver cannot change are reported by
# q2_conf. RPS, IRQ placement and coalescing stay at the defaults.
q2_tune() {
  local ns d
  for ns in $(ip netns list | awk -v p="$P-" 'index($1, p) == 1 { print $1 }'); do
    for d in $(ip -n "$ns" -o link show | awk -F': ' '{ sub(/@.*/, "", $2); if ($2 != "lo") print $2 }'); do
      # one feature per call: a device refusing one (fixed) keeps the others
      ip netns exec "$ns" ethtool -K "$d" gro off >/dev/null 2>&1
      ip netns exec "$ns" ethtool -K "$d" gso off >/dev/null 2>&1
      ip netns exec "$ns" ethtool -K "$d" tso off >/dev/null 2>&1
      ip netns exec "$ns" ethtool -K "$d" lro off >/dev/null 2>&1
    done
  done
}
q2_router_env() { LANIF=lan; IFACE[2]=wanb; ELIG="lan, wana, wanb"; DOWNS=lan; }

# q2_conf: this host's configuration as it affects a measurement, one fact
# per line (kernel, tools, governors, IRQ placement, every namespace
# device's driver, offloads, speed, coalescing, pause, rings, RPS); the
# driver hashes the three hosts' lines and binds a resumable execution to
# them.
q2_conf() {
  local ns d i
  echo "host $(hostname) kernel $(uname -r) iperf3 $(iperf3 --version | head -1 | awk '{ print $2 }') nft $(nft --version | awk '{ print $2 }') cpus $(nproc --all)"
  echo "governors $(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null | sort | uniq -c | tr -s ' \n' ' ')epp $(cat /sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference 2>/dev/null || echo -)"
  echo "irqbalance $(systemctl is-active irqbalance 2>/dev/null)"
  echo "code $(sha256sum "$S8_DIR/REVISION" 2>/dev/null | cut -c1-16)"   # the deployed harness (sync writes one REVISION to every host)
  awk 'NR > 1 && /xhci|wana|lan|cust|eth|enp|mmc/ { sub(":", "", $1); print $1, $NF }' /proc/interrupts | while read -r i d; do
    echo "irq $i $d affinity $(cat "/proc/irq/$i/smp_affinity_list" 2>/dev/null) effective $(cat "/proc/irq/$i/effective_affinity_list" 2>/dev/null)"
  done
  for ns in $(ip netns list | awk -v p="$P-" 'index($1, p) == 1 { print $1 }' | sort); do
    # gre0, gretap0, erspan0: the GRE module's fallback devices, unused
    for d in $(ip -n "$ns" -o link show | awk -F': ' '{ sub(/@.*/, "", $2); if ($2 !~ /^(lo|gre0|gretap0|erspan0)$/) print $2 }' | sort); do
      echo "dev $ns/$d $(ip netns exec "$ns" ethtool -i "$d" 2>/dev/null | awk '/^driver:/ { printf "driver=%s", $2 }')" \
        "$(ip netns exec "$ns" ethtool -k "$d" 2>/dev/null | awk '/^(generic-receive-offload|generic-segmentation-offload|tcp-segmentation-offload|large-receive-offload|rx-gro-hw|rx-gro-list|rx-udp-gro-forwarding):/ { sub(":", "", $1); printf "%s=%s ", $1, $2 }')" \
        "speed=$(ip netns exec "$ns" cat "/sys/class/net/$d/speed" 2>/dev/null)" \
        "$(ip netns exec "$ns" ethtool -c "$d" 2>/dev/null | awk -F: '/^(rx-usecs|rx-frames|tx-usecs|tx-frames|adaptive-rx|adaptive-tx):/ { gsub(/[ \t]/, "", $2); printf "%s=%s ", $1, $2 }')" \
        "$(ip netns exec "$ns" ethtool -a "$d" 2>/dev/null | awk -F: '/^(RX|TX):/ { gsub(/[ \t]/, "", $2); printf "pause-%s=%s ", $1, $2 }')" \
        "$(ip netns exec "$ns" ethtool -g "$d" 2>/dev/null | awk '/^Current/ { c = 1 } c && /^(RX|TX):/ { sub(":", "", $1); printf "ring-%s=%s ", $1, $2 }')" \
        "rps=$(ip netns exec "$ns" sh -c "cat /sys/class/net/$d/queues/rx-*/rps_cpus 2>/dev/null" | tr '\n' ',')"
    done
  done
}

# ------------------------------------------------------------- generator hosts
# Functions run there through q2-remote.sh. Long-running work goes into
# transient units (it survives the SSH session); their files carry the run
# id given by the driver.
q2_inhibit() { # q2_inhibit on|off|check: the client host (the owner's machine) held awake without changing its configuration
  case $1 in
    on) systemctl is-active -q q2-inhibit || systemd-run --unit q2-inhibit --collect -q \
          systemd-inhibit --what=sleep:idle:handle-lid-switch --who=polywan-q2 --why="PolyWAN S8b Q2 measurement" --mode=block sleep infinity ;;
    off) systemctl stop q2-inhibit 2>/dev/null; true ;;
    check) systemd-inhibit --list --no-pager --no-legend 2>/dev/null | grep -c polywan-q2 ;;
  esac
}
# q2_gen ID KIND FAM DUR ARGS...: iperf3 as unit q2g-ID; its JSON in
# $Q2_STATE/gen-ID.json, its exit status in gen-ID.rc. KIND udp (ARGS:
# payload total_bps streams [R|IN]) or tcp (ARGS: streams total_bps [R]);
# -b is per stream in iperf3. Outbound (and R) from the client namespace
# to the internet server; IN (inbound, port-forwarded: production
# review, round 5) from the uplink host's internet namespace to the router's a
# address, port 8201, forwarded to the client's iperf3 server (q2_portfwd),
# so the data travel the reverse hardware path in the connection's
# original direction. Idempotent per ID: a start retried after a lost SSH
# reply finds its unit or files and does nothing.
q2_gen() {
  local id=$1 kind=$2 f=$3 d=$4 dst ns=c port=5201 a; shift 4
  [ "$f" = 4 ] && dst=$SERVER4 || dst=$SERVER6
  if [ "${*: -1}" = IN ]; then
    ns=i port=8201; [ "$f" = 4 ] && dst=${SRC4[1]} || dst=${SRC6[1]}
    set -- "${@:1:$#-1}"
  fi
  mkdir -p "$Q2_STATE"
  { systemctl is-active -q "q2g-$id" || [ -e "$Q2_STATE/gen-$id.json" ]; } && return 0
  case $kind in
    udp) a="-u -l $1 -P $3 -b $(( $2 / $3 ))${4:+ -R}" ;;
    tcp) a="-P $1 -b $(( $2 / $1 ))${3:+ -R}" ;;
    *) echo "GEN-KIND $kind"; return 1 ;;
  esac
  systemd-run --unit "q2g-$id" --collect -q sh -c "ip netns exec $P-$ns iperf3 -c $dst -p $port -t $d $a -J >$Q2_STATE/gen-$id.json 2>&1; echo \$? >$Q2_STATE/gen-$id.rc"
}
# q2_inserver: the inbound test's iperf3 server in the client namespace
# (every CPU, as the uplink host's server), once
q2_inserver() {
  nsc ss -Hltn "sport = :5201" | grep -q . && return 0
  nsc iperf3 -s -p 5201 -D --logfile "$LOGS/q2-inserver.log"
}
# q2_portfwd: the inbound test's port forwarding on the router, beside the
# administrator's (s8_portfwd): router:8201 -> client:5201, TCP and UDP
# (iperf3's control connection and data streams), through every uplink
q2_portfwd() {
  local ups="\"${IFACE[1]}\", \"${IFACE[2]}\", \"${IFACE[3]}\""
  nsr nft -f - <<EOF
add rule inet admin portfwd iifname { $ups } meta nfproto ipv4 meta l4proto { tcp, udp } th dport 8201 dnat ip to 10.1.0.2:5201
add rule inet admin portfwd iifname { $ups } meta nfproto ipv6 meta l4proto { tcp, udp } th dport 8201 dnat ip6 to [fd00:1::2]:5201
EOF
}
q2_gen_wait() { # q2_gen_wait ID SECS: until the generator's unit ended (stopped after SECS); prints its exit status
  local i
  for i in $(seq 1 $(( $2 * 5 ))); do systemctl is-active -q "q2g-$1" || break; sleep 0.2; done
  systemctl stop "q2g-$1" 2>/dev/null
  cat "$Q2_STATE/gen-$1.rc" 2>/dev/null || echo missing
}
# q2_nicstats: "NS/DEV KEY VALUE" lines of ethtool -S for every physical
# device of this host's namespaces (the NICs' own error and drop counters)
q2_nicstats() {
  local ns d
  for ns in $(ip netns list | awk -v p="$P-" 'index($1, p) == 1 { print $1 }'); do
    for d in $(ip -n "$ns" -o link show | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }'); do
      case $(ip netns exec "$ns" ethtool -i "$d" 2>/dev/null | awk '/^driver:/ { print $2 }') in r8152|alx|bcmgenet) ;; *) continue ;; esac
      ip netns exec "$ns" ethtool -S "$d" | awk -v n="$ns/$d" -F: 'NR > 1 { gsub(/ /, "", $1); gsub(/ /, "", $2); print n, $1, $2 }'
    done
  done
}
q2_samp() { # q2_samp start|stop ID: q2samp.py over this host's namespaces, unit q2s-ID; the NICs' counters at both ends (nic0-ID, nic1-ID)
  case $1 in
    start) mkdir -p "$Q2_STATE"
           systemctl is-active -q "q2s-$2" && return 0   # a retried start
           q2_nicstats >"$Q2_STATE/nic0-$2.txt"
           systemd-run --unit "q2s-$2" --collect -q python3 "$S8B_DIR/q2samp.py" --out "$Q2_STATE/samp-$2.jsonl" \
             $(ip netns list | awk -v p="$P-" 'index($1, p) == 1 { print $1 }') ;;
    stop) systemctl kill -s TERM "q2s-$2" 2>/dev/null
          local i; for i in $(seq 1 50); do systemctl is-active -q "q2s-$2" || break; sleep 0.1; done
          systemctl is-active -q "q2s-$2" && { echo "SAMPLER-DID-NOT-STOP $2"; return 1; }
          [ -e "$Q2_STATE/nic1-$2.txt" ] || q2_nicstats >"$Q2_STATE/nic1-$2.txt" ;;
  esac
}
q2_cat() { cat "$Q2_STATE/$1"; }
q2_rm() { # q2_rm ID: the run's units stopped (verified) and its files removed
  systemctl stop "q2g-${1:?}" "q2s-$1" 2>/dev/null
  if systemctl is-active -q "q2g-$1" || systemctl is-active -q "q2s-$1"; then echo "UNITS-STILL-ACTIVE $1"; return 1; fi
  rm -f "${Q2_STATE:?}"/*-"$1".*
}
# Functional flows (q2-func.sh): an s7sock.py client as unit q2f-NAME,
# logging to $LOGS/NAME.log (client host: outbound to DST; uplink host:
# inbound from the internet namespace to the router's address DST, port
# 8007, forwarded to the client).
q2_flow() { # q2_flow start NAME PROTO SPORT DST [in] | stats NAME T0 [T1] | end NAME SPORT
  local ns=c extra="" mode lg="${LOGS:?}/${2:?}.log"
  case $1 in
    start)
      mkdir -p "$LOGS"; rm -f "$lg" "$lg.ready"
      [ "$3" = tcp ] && mode=tcplong || mode=udpconn
      if [ "${6:-}" = in ]; then
        ns=i
        case $5 in *:*) extra="--src 2001:db8:ff01::1" ;; *) extra="--src 198.18.1.1" ;; esac
        extra="$extra --port 8007"
      fi
      systemd-run --unit "q2f-$2" --collect -q ip netns exec "$P-$ns" python3 "$RUN/s7sock.py" "$mode" "$5" --sport "$4" $extra \
        --period 0.01 --timeout 0.5 --log "$lg" --ready "$lg.ready"
      local i; for i in $(seq 1 50); do [ -e "$lg.ready" ] && return 0; sleep 0.1; done
      echo "FLOW-NOT-READY $2"; return 1 ;;
    stats) python3 "$S8_DIR/s8eg.py" log "$lg" "$3" "${4:-$(date +%s.%N)}" ;;
    end)
      systemctl stop "q2f-$2" 2>/dev/null
      for ns in c i; do ip netns list | grep -q "^$P-$ns " && nsp "$ns" ss -K "( sport = :$3 or dport = :$3 )" >/dev/null 2>&1; done
      true ;;
  esac
}
# q2_prov_port PORT: "a=N b=N cross=N": tuples carrying PORT (either port)
# in provider a's and b's sets of the internet namespace now, and the
# run-long count of packets that crossed providers
q2_prov_port() {
  ip netns exec "$P-i" nft -j list table netdev s8bpath | python3 -c '
import json, sys
port = int(sys.argv[1])
d = json.load(sys.stdin)["nftables"]
n = {}
for x in d:
    if "set" in x:
        vals = [e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e for e in x["set"].get("elem", [])]
        n[x["set"]["name"]] = sum(1 for v in vals if port in v["concat"][2:4])
cnt = {x["counter"]["name"]: x["counter"]["packets"] for x in d if "counter" in x}
print("a=%d b=%d cross=%d" % (n["ta"], n["tb"], cnt["cross"]))' "$1"
}

# ------------------------------------------------------------- driver (router host)
# The driver runs on the router host and reaches the generator hosts by SSH
# with its own key, one master connection per host. Addresses and device
# names come from the launcher's environment: Q2_HOST_uplink,
# Q2_HOST_client, Q2_DEV_uplink, Q2_DEV_client.
Q2_KEY=${Q2_KEY:-/root/.ssh/id_q2}
Q2_REMOTE=/root/spikes/s8/spikes/s8b-offload-benchmark/q2-remote.sh
q2_ssh() { # q2_ssh ROLE ARGS...: ssh to ROLE's host
  local hv=Q2_HOST_$1; shift
  mkdir -p "$Q2_STATE"
  ssh -n -i "$Q2_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o ControlMaster=auto -o "ControlPath=$Q2_STATE/cm-%h" \
    -o ControlPersist=1800 -o ServerAliveInterval=0 "root@${!hv:?}" "$@"
}
rr() { # rr ROLE FUNCTION [ARGS...]: one q2lib.sh function on a generator host; an SSH failure (255) is retried twice
  local role=$1 dv i rc; shift
  dv=Q2_DEV_$role
  for i in 1 2 3; do
    q2_ssh "$role" "Q2_DEV=${!dv:-} bash $Q2_REMOTE $role $*"; rc=$?
    [ "$rc" = 255 ] || return "$rc"
    echo "$(date +%T) ssh to $role failed (attempt $i)" >&2; sleep 3
  done
  return 255
}
# q2_offset ROLE: "off=S bound=S": ROLE's realtime clock minus this host's,
# from the fastest of five exchanges over the master connection (bound:
# half its round trip)
q2_offset() {
  local k t0 r t1 best=""
  for k in 1 2 3 4 5; do
    t0=$EPOCHREALTIME; r=$(q2_ssh "$1" 'echo $EPOCHREALTIME') || continue; t1=$EPOCHREALTIME
    best=$(awk -v a="$t0" -v r="$r" -v b="$t1" -v best="$best" 'BEGIN {
      rt = b - a; split(best, x, " ");
      if (best == "" || rt < x[2]) printf "%.6f %.6f", r - (a + b) / 2, rt; else print best }')
  done
  [ -n "$best" ] && echo "off=${best% *} bound=$(awk -v r="${best#* }" 'BEGIN { printf "%.6f", r / 2 }')" || echo "off=nan bound=nan"
}
# q2_conf_all: the three hosts' q2_conf lines, prefixed by role
q2_conf_all() { q2_conf | sed 's/^/router /'; rr uplink q2_conf | sed 's/^/uplink /'; rr client q2_conf | sed 's/^/client /'; }
# Arms of Q2 (s8blib.sh arm, with the timed traffic pinned to uplink a:
# both uplinks present and listed, balancing to a only)
# The installed state is verified (driver review, finding 1): the
# PolyWAN table, the balancing route of both families through a only, and
# the flowtable over the three devices in A2, none in A1.
q2_arm() { # q2_arm A1|A2
  ARM=$1; arm_clear
  local f
  for f in 4 6; do
    layout_h "$f" || { echo "ARM-FAILED $1: v$f layout"; return 1; }
    balance "$f" 1 || { echo "ARM-FAILED $1: v$f balance"; return 1; }
  done
  s8_nft || { echo "ARM-FAILED $1: s8_nft"; return 1; }
  if [ "$1" = A2 ]; then ft_up "lan, wana, wanb" || { echo "ARM-FAILED $1: ft_up"; return 1; }; fi
  q2_ctflush || { echo "ARM-FAILED $1: conntrack not empty"; return 1; }
  nsr nft list table inet fault_tolerant_router >/dev/null 2>&1 || { echo "ARM-FAILED $1: no PolyWAN table"; return 1; }
  for f in 4 6; do
    [ "$(nsr ip "-$f" route show table "$T" default | grep -c 'dev wana')" = 1 ] && ! nsr ip "-$f" route show table "$T" default | grep -q 'dev wanb' \
      || { echo "ARM-FAILED $1: v$f balancing route"; return 1; }
  done
  case $1 in
    A1) ! nsr nft list table inet s8ft >/dev/null 2>&1 || { echo "ARM-FAILED $1: flowtable present"; return 1; } ;;
    A2) nsr nft list flowtable inet s8ft ft 2>/dev/null | grep -q 'devices = { lan, wana, wanb }' || { echo "ARM-FAILED $1: flowtable"; return 1; } ;;
  esac
}
# q2_ctflush: conntrack flushed and verified empty (entries still held by
# the flowtable go when it releases them: flushed again for up to 3 s)
q2_ctflush() {
  local i
  for i in $(seq 1 30); do
    nsr conntrack -F >/dev/null 2>&1
    [ "$(nsr conntrack -C 2>/dev/null)" = 0 ] && return 0
    sleep 0.1
  done
  return 1
}
# q2_offl PROTO OUT [PORT]: the conntrack entries to the iperf3 server port
# (the test's control and data connections; PORT 5201, the inbound test's
# 8201 before its DNAT) into OUT; q2sum.py matches them with the data
# streams' ports from iperf3's own report (driver review 2, finding 2)
q2_offl() { nsr conntrack -L -p "$1" --orig-port-dst "${3:-5201}" >"$2" 2>/dev/null; }
# q2_window OUT SECS: perf stat system-wide (cycles and instructions per
# CPU) counting only between q2snap.py's two snapshots; OUT.perf, OUT.snap
q2_window() {
  local pp
  rm -f "$RUN/ctl" "$RUN/ack"; mkfifo "$RUN/ctl" "$RUN/ack"
  perf stat -a -A -e cycles,instructions -x, -D -1 --control "fifo:$RUN/ctl,$RUN/ack" -o "$1.perf" -- sleep $(( $2 + 60 )) 2>/dev/null &
  pp=$!
  python3 "$S8B_DIR/q2snap.py" --ctl "$RUN/ctl" --ack "$RUN/ack" --secs "$2" --ns "$P-r" --nics lan wana >"$1.snap"
  pkill -INT -P "$pp" -x sleep; wait "$pp" 2>/dev/null
}
# q2_measure LABEL KIND FAM WARMUP DURATION ARGS...: one run (Q2
# plan review, findings 4, 5, 8, 9). Order: reset (conntrack, provider evidence,
# A2's offload objects replaced); clock offsets; the remote samplers
# started; the idle baseline (BASE seconds, default 10; 0 skips it) with
# the arm applied and no traffic; the generator started (its SSH call
# before the warm-up); the test flows' offload state after the warm-up;
# the measured window; their state again; the generator's end; the
# samplers stopped; offsets again; every remote file fetched (an SSH
# failure retried before the run is given up); the run's remote units
# stopped and verified. Nothing goes over SSH between the baseline's start
# and the window's end except the generator's start. A failed step is
# recorded (measure_fail, the run is invalid) and the function returns 1
# (driver review, findings 1, 2, 9). Raw files in $RAW/LABEL (RAW
# default $RUN/q2raw); prints one line of key=value (q2sum.py).
q2_measure() {
  local label=$1 kind=$2 f=$3 w=$4 d=$5; shift 5
  local id dir l0 l1 c0 c1 i0 i1 o0 o1 grc fail="" r g=client port=5201
  [ "${*: -1}" != IN ] || g=uplink port=8201   # the inbound test's generator runs on the uplink host
  id=$(date +%s)-$RANDOM; dir=${RAW:-$RUN/q2raw}/${label:?}; rm -rf "${dir:?}"; mkdir -p "$dir"
  Q2_ACTIVE_ID=$id   # call it as "q2_measure ... >FILE", not in a subshell, so that the caller's EXIT cleanup sees it
  # A2: the offload objects replaced first, so the flowtable holds no entry of the previous run
  if [ "$ARM" = A2 ]; then ft_replace || fail="$fail,ft_replace"; fi
  q2_ctflush || fail="$fail,conntrack_flush"
  rr uplink prov_reset || fail="$fail,prov_reset"
  l0=$(leaks)
  c0=$(conds); i0=$(rr client q2_inhibit check)
  q2_offset client >"$dir/off0-client"; q2_offset uplink >"$dir/off0-uplink"
  for r in client uplink; do rr "$r" q2_samp start "$id" || fail="$fail,samp_start_$r"; done
  [ "${BASE:-10}" = 0 ] || q2_window "$dir/base" "${BASE:-10}"
  rr "$g" q2_gen "$id" "$kind" "$f" $((w + d + 3)) "$@" >"$dir/gen-start.out" 2>&1 || fail="$fail,gen_start"
  sleep "$w"
  q2_offl "$kind" "$dir/ct-pre.txt" "$port"
  q2_window "$dir/run" "$d"
  q2_offl "$kind" "$dir/ct-post.txt" "$port"   # while the generator still runs
  grc=$(rr "$g" q2_gen_wait "$id" 30)
  for r in client uplink; do rr "$r" q2_samp stop "$id" || fail="$fail,samp_stop_$r"; done
  q2_offset client >"$dir/off1-client"; q2_offset uplink >"$dir/off1-uplink"
  rr "$g" q2_cat "gen-$id.json" >"$dir/gen.json" || fail="$fail,fetch_gen"
  for r in client uplink; do
    rr "$r" q2_cat "samp-$id.jsonl" >"$dir/samp-$r.jsonl" || fail="$fail,fetch_samp_$r"
    rr "$r" q2_cat "nic0-$id.txt" >"$dir/nic0-$r.txt" && rr "$r" q2_cat "nic1-$id.txt" >"$dir/nic1-$r.txt" || fail="$fail,fetch_nic_$r"
  done
  for r in client uplink; do rr "$r" q2_rm "$id" || fail="$fail,cleanup_$r"; done
  [[ $fail == *cleanup* ]] || Q2_ACTIVE_ID=""
  c1=$(conds); l1=$(leaks); i1=$(rr client q2_inhibit check)
  python3 "$S8B_DIR/q2sum.py" --label "$label" --arm "$ARM" --kind "$kind" --fam "$f" --args "$*" --dir "$dir" \
    --c0 "$c0" --c1 "$c1" --prov "$(rr uplink prov_check)" --gen-rc "$grc" --leak "$l0 $l1" \
    --inhibit "$i0 $i1" --id "$id" --warm "$w" --fail "${fail#,}" || return 1
  [ -z "$fail" ]
}
# q2_run OUT LABEL KIND FAM WARMUP DURATION ARGS...: q2_measure into OUT in
# this shell; a run whose remote units could not be stopped is reaped once
# more, and if they still run the execution stops (driver review 2,
# finding 9: no attempt may start beside an orphan generator)
q2_run() {
  local out=$1 rc; shift
  q2_measure "$@" >"$out"; rc=$?
  if [ -n "${Q2_ACTIVE_ID:-}" ]; then
    rr client q2_rm "$Q2_ACTIVE_ID" && rr uplink q2_rm "$Q2_ACTIVE_ID" || { echo "CLEANUP-FAILED $Q2_ACTIVE_ID"; exit 1; }
    Q2_ACTIVE_ID=""
  fi
  return "$rc"
}
# q2_cleanup: the active run's remote units stopped (EXIT of a driver)
q2_cleanup() {
  [ -z "${Q2_ACTIVE_ID:-}" ] || { rr client q2_rm "$Q2_ACTIVE_ID"; rr uplink q2_rm "$Q2_ACTIVE_ID"; }
  rr client q2_inhibit off
}
# q2_driver_init OUT: the common start of a driver script on the router
# host: the revision; this shell on CPUs 1-3 (every NIC interrupt is on
# CPU 0); no router-side diagnostics; the client host held awake until the
# script exits; the bench present on the three hosts; the three hosts'
# configuration (code identity included) in OUT.conf (OUT.conf.EPOCH when
# an earlier one exists), aggregation off everywhere (Q2 plan review,
# finding 5), Q2_CONF its hash (a resume is bound to it); at exit the
# active run's remote units are stopped and the inhibitor released.
q2_driver_init() {
  mkdir -p "$(dirname "$1")"
  revision
  taskset -pc 1-3 $$ >/dev/null
  q2_router_env
  nsr nft delete table netdev s8eg 2>/dev/null; nsr nft delete table inet s8diag 2>/dev/null
  rr client q2_inhibit on || { echo "INHIBIT-FAILED"; exit 1; }
  trap q2_cleanup EXIT
  trap 'exit 143' TERM INT   # systemctl stop: run the EXIT cleanup too
  # an earlier execution's snapshot is kept (a resume compares against it)
  local conf=$1.conf
  [ ! -e "$conf" ] || conf=$1.conf.$(date +%s)
  q2_conf_all >"$conf"
  local need
  for need in "router dev $P-r/lan driver=r8152" "router dev $P-r/wana driver=bcmgenet" "router dev $P-r/wanb driver=802.1Q" \
              "uplink dev $P-a/cust driver=alx" "uplink dev $P-b/cust driver=802.1Q" "uplink dev $P-i/pa driver=veth" "client dev $P-c/lan driver=r8152"; do
    grep -qF "$need" "$conf" || { echo "BENCH-NOT-UP: no '$need'"; exit 1; }
  done
  if grep -E "(generic-receive-offload|generic-segmentation-offload|tcp-segmentation-offload|large-receive-offload|rx-gro-hw)=on" "$conf"; then
    echo "AGGREGATION-ON"; exit 1
  fi
  Q2_CONF=$(sha256sum "$conf" | cut -c1-12)
  echo "# configuration $Q2_CONF ($conf)"
}
