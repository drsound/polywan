#!/usr/bin/env bash
# The package lifecycle of SPEC.md DIST-1 and AS-96 on this host, for the
# .deb, the .rpm or the AUR package: installation, upgrades, removal and
# purge, with the maintainer scripts run by the package manager as on a
# real system.
#
# Usage: lifecycle.sh [--hooks BINARY] [--suite BINDIR [--as34]] PACKAGE EARLIER
#   PACKAGE         the package under test: a .deb, an .rpm, or the AUR
#                   package (its built .pkg.tar.* file, or the directory
#                   packaging/aur/build.sh writes, built here by makepkg)
#   EARLIER         the same build packaged with a lower version, in the
#                   same format (POLYWAN_PACKAGE_VERSION of the build
#                   scripts): the earlier release of the upgrade cases
#   --hooks BINARY  the daemon built with the test hooks (run-suite.sh
#                   builds one): a cleanup failing midway during removal
#   --suite BINDIR  the namespace suite built by run-suite.sh (its pkg and
#                   polywan-testbed are enough): the upgrade cases under
#                   traffic, overlays and the daemon's state
#                   (crates/testbed/tests/pkg.rs), each after a reset, the
#                   package's own unit in a topology's router namespace;
#                   skipped on systemd 252 and older, which gives such a
#                   unit the host's /sys
#   --as34          with --suite, AS-34's scenarios against the installed
#                   package too (BINDIR's unit and this repository's
#                   tests/vm/run-suite.sh)
#
# Needs root on a disposable test host with systemd as PID 1, the package's
# manager, nftables (>= 1.0.6), iproute2, flock, unshare and an overlay
# file system (the alternative root); for the .deb's chroot case also
# mmdebstrap and the distribution's mirror (skipped without them). It
# installs and removes the package and deletes PolyWAN's state,
# configuration, lock and group, so it refuses to run where polywan is
# installed or configured already. The daemon only ever runs in the network
# namespace pkgr (a drop-in sets NetworkNamespacePath=), and every package
# operation that can run `polywan cleanup` runs inside it (nsenter --net,
# which keeps a chroot test's answer), so the host's networking is never
# changed. The output lists every check; the exit status is 1 if one
# failed. One run at a time on a host (an exclusive lock).
set -u

hooks= suite= as34=
while [ $# -gt 2 ]; do
	case $1 in
	--hooks) hooks=$2; shift 2 ;;
	--suite) suite=$(cd "$2" && pwd) || { echo "$0: no directory $2" >&2; exit 2; }; shift 2 ;;
	--as34) as34=1; shift ;;
	*) break ;;
	esac
done
if [ $# -ne 2 ] || [ ! -e "$1" ] || [ ! -e "$2" ] || { [ -n "$as34" ] && [ -z "$suite" ]; }; then
	echo "usage: $0 [--hooks BINARY] [--suite BINDIR [--as34]] PACKAGE EARLIER" >&2
	exit 2
fi
if [ -n "$suite" ] && { [ ! -x "$suite/pkg" ] || [ ! -x "$suite/polywan-testbed" ]; }; then
	echo "$0: $suite has no pkg or polywan-testbed executable" >&2
	exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
. "$here/pm.sh"
FORMAT=$(pm_format "$1") || { echo "$0: $1 is not a package" >&2; exit 2; }
[ "$(pm_format "$2")" = "$FORMAT" ] || { echo "$0: $2 is not a $FORMAT package" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "$0: needs root" >&2; exit 2; }
[ -d /run/systemd/system ] || { echo "$0: needs systemd as PID 1" >&2; exit 2; }
# `ip netns del` relies on systemd's shared mounts to remove a namespace.
[ "$(findmnt -no PROPAGATION /)" = shared ] || { echo "$0: / is not a shared mount" >&2; exit 2; }
exec 7>/run/polywan-lifecycle.lock
flock -n 7 || { echo "$0: another lifecycle test runs on this host" >&2; exit 2; }
if pm_known || [ -e /etc/polywan ] || [ -e /var/lib/polywan ]; then
	echo "$0: polywan is installed or configured on this host" >&2
	exit 2
fi

NS=pkgr INET=pkgi
CONFIG=/etc/polywan/config.toml
ALT_CONFIG=/etc/polywan/router.toml
STATE=/var/lib/polywan
LOCK=/run/polywan/lock
UNIT=polywan.service
DROPIN=/etc/systemd/system/$UNIT.d
POLICY=/usr/sbin/policy-rc.d
CUSTOM_STATE=/var/lib/polywan-h4
CUSTOM_RUN=/run/polywan-h4
SVC=pkgsvc.service
SVC_UNIT=/run/systemd/system/$SVC
GENERATED=/run/systemd/generator/$SVC.d/polywan-attach.conf
work=$(mktemp -d)
export FORMAT
out=$work/out
shim=$work/shim
failures=0
holder=

package=$(realpath "$1") earlier=$(realpath "$2")
# The AUR package built from its directory, kept in the working directory.
built() { # built DIR NAME
	local p
	p=$(pm_build "$1") || return 1
	mkdir -p "$work/$2"
	cp "$p" "$work/$2/"
	rm -rf "$(dirname "$p")"
	echo "$work/$2/$(basename "$p")"
}
if [ -d "$package" ]; then package=$(built "$package" package) || exit 1; fi
if [ -d "$earlier" ]; then earlier=$(built "$earlier" earlier) || exit 1; fi
version=$(pm_version "$package")
earlier_version=$(pm_version "$earlier")

ok() { echo "  ok   $*"; }
bad() {
	echo "  FAIL $*"
	failures=$((failures + 1))
}
# check WHAT COMMAND...: the command succeeds.
check() {
	local what=$1
	shift
	if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi
}
# refute WHAT COMMAND...: the command fails.
refute() {
	local what=$1
	shift
	if "$@" >/dev/null 2>&1; then bad "$what"; else ok "$what"; fi
}
eq() { # eq WHAT GOT WANT
	if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '$2', want '$3'"; fi
}
same() { # same WHAT GOT WANT: eq for long texts, whose difference it prints
	if [ "$2" = "$3" ]; then ok "$1"; else
		bad "$1, before (<) and after (>):"
		diff <(printf '%s\n' "$3") <(printf '%s\n' "$2") | sed 's/^/         /'
	fi
}
said() { # said WHAT TEXT: the last command's output holds TEXT
	if grep -qF -- "$2" "$out"; then ok "$1"; else
		bad "$1: no '$2' in:"
		sed 's/^/         /' "$out"
	fi
}
unsaid() { # unsaid WHAT TEXT: the last command's output lacks TEXT
	if grep -qF -- "$2" "$out"; then
		bad "$1: '$2' in:"
		sed 's/^/         /' "$out"
	else ok "$1"; fi
}
quiet() { # quiet WHAT: the last command printed no polywan report
	if grep -q '^polywan:' "$out"; then
		bad "$1:"
		sed 's/^/         /' "$out"
	else ok "$1"; fi
}
section() { echo "== $*"; }
deb() { [ "$FORMAT" = deb ]; }
aur() { [ "$FORMAT" = aur ]; }

# In the router namespace: the package operations, whose scripts run
# `polywan cleanup`.
in_ns() { nsenter --net=/run/netns/$NS "$@"; }
# pkg OPERATION ARGS...: a pm.sh operation in the router namespace, its
# output in $out, its exit status; PM_SHIM (a directory) puts the systemctl
# shim first in the scripts' PATH (rpm resets PATH: its
# _install_script_path).
pkg() {
	in_ns env PM_SHIM="${PM_SHIM:-}" ${PM_SHIM:+PATH="$PM_SHIM:$PATH"} bash -c '. "$1"; shift; "$@"' sh "$here/pm.sh" "$@" >"$out" 2>&1
}
install_pkg() { pkg pm_install "$1"; }
upgrade() { pkg pm_install "$package"; }
remove() { pkg pm_remove; }
purge() { pkg pm_purge; }
scripts=$work/scripts
maint() { # maint SCRIPT ARGS...: a saved maintainer script run again
	in_ns bash -c '. "$1"; shift; pm_script "$@"' sh "$here/pm.sh" "$scripts" "$@" >"$out" 2>&1
}
prop() { systemctl show -p "$1" --value $UNIT; }
active() { systemctl is-active $UNIT 2>/dev/null; }
enabled() { systemctl is-enabled $UNIT 2>/dev/null; }
# PolyWAN's rules and routes in the namespace (route protocol 249, the
# default), plus its nftables table.
artifacts() {
	local n
	n=$(( $(ip -n $NS -d -4 rule show | grep -c 'proto 249') + $(ip -n $NS -d -6 rule show | grep -c 'proto 249') +
		$(ip -n $NS -4 route show table all proto 249 | grep -c .) + $(ip -n $NS -6 route show table all proto 249 | grep -c .) ))
	ip netns exec $NS nft list table inet polywan >/dev/null 2>&1 && n=$((n + 1))
	echo "$n"
}
manifest() { [ -e $STATE/manifest.json ]; }
# The service started in the namespace: refused if the drop-in is not in
# effect, so that the daemon never touches the host's networking.
start() {
	[ "$(prop NetworkNamespacePath)" = /run/netns/$NS ] || {
		bad "the namespace drop-in is not in effect; not starting"
		return 1
	}
	systemctl start $UNIT
}

topology() {
	ip netns add $NS
	ip netns add $INET
	ip -n $NS link set lo up
	ip -n $INET link set lo up
	ip link add wan0 netns $NS type veth peer name up0 netns $INET
	ip -n $NS link add lan0 type dummy
	ip -n $NS addr add 192.0.2.2/24 dev wan0
	ip -n $NS link set wan0 up
	ip -n $NS addr add 10.0.0.1/24 dev lan0
	ip -n $NS link set lan0 up
	ip -n $INET addr add 192.0.2.1/24 dev up0
	ip -n $INET link set up0 up
	ip -n $INET addr add 198.51.100.1/32 dev lo
	ip -n $NS route add default via 192.0.2.1 dev wan0 proto static
	mkdir -p $DROPIN
	printf '[Service]\nNetworkNamespacePath=/run/netns/%s\n' $NS >$DROPIN/netns.conf
	systemctl daemon-reload
}
# The default configuration: one uplink in the namespace.
configure() { # configure [EXTRA-TOP-LEVEL [EXTRA-TABLES [PATH]]]
	local path=${3:-$CONFIG}
	mkdir -p /etc/polywan
	cat >"$path" <<EOF
${1:-}
[firewall]
nft_path = "$(command -v nft)"
[[downlink]]
interface = "lan0"
[[uplink]]
name = "a"
interface = "wan0"
priority = 1
[uplink.ipv4]
nat = "masquerade"
[health]
interval = "1s"
timeout = "300ms"
required_reachable = 1
[health.ipv4]
targets = ["icmp:198.51.100.1"]
${2:-}
EOF
	chmod 0600 "$path"
}
# The registered service of the generator's case: a local policy of the
# system service $SVC (terminal: its handshake fails closed).
SVC_POLICY="[[policy]]
name = \"svc\"
scope = \"local\"
unit = \"$SVC\"
uplink = \"a\"
fallback = \"block\""
service_unit() {
	printf '[Service]\nExecStart=/bin/sleep infinity\n' >$SVC_UNIT
}
# The systemctl shim of the barrier and concurrency cases: every call
# logged, a call naming VERB polywan.service paused until released, every
# call forwarded unchanged.
shim() { # shim VERB
	local real
	real=$(command -v systemctl)
	mkdir -p "$shim"
	rm -f "$work/paused" "$work/release" "$work/shim.log"
	cat >"$shim/systemctl" <<EOF
#!/bin/sh
echo "\$*" >>$work/shim.log
case " \$* " in
*" $1 $UNIT "*)
	: >$work/paused
	while [ ! -e $work/release ]; do sleep 0.1; done
	;;
esac
exec $real "\$@"
EOF
	chmod 0755 "$shim/systemctl"
}
paused() { # paused: waits up to 60 s for the shim's pause
	local _
	for _ in $(seq 600); do
		[ -e "$work/paused" ] && return 0
		sleep 0.1
	done
	return 1
}
# Everything this script creates, also after an interrupted run.
reset() {
	rm -f $POLICY
	[ -n "$holder" ] && kill "$holder" 2>/dev/null
	: >"$work/release"
	rm -rf $DROPIN/refuse.conf
	systemctl daemon-reload
	systemctl unmask $UNIT >/dev/null 2>&1
	systemctl stop $UNIT $SVC >/dev/null 2>&1
	rm -f $SVC_UNIT
	if pm_known; then
		# Its scripts clean up: never outside the namespace.
		[ -e /run/netns/$NS ] || topology >/dev/null 2>&1
		in_ns sh -c "[ -x /usr/bin/polywan ] && [ -e $CONFIG ] && polywan cleanup" >/dev/null 2>&1
		in_ns sh -c "[ -x /usr/bin/polywan ] && [ -e $ALT_CONFIG ] && polywan cleanup --config $ALT_CONFIG" >/dev/null 2>&1
		pkg pm_purge
	fi
	[ -L $STATE ] && rm -f $STATE
	# An enablement that a removal failing midway may leave.
	rm -f /etc/systemd/system/*.wants/$UNIT
	rm -rf $DROPIN /etc/polywan $STATE $STATE-target /run/polywan $CUSTOM_STATE $CUSTOM_RUN
	# Pinned group links that a cleanup left (the host runs no other
	# PolyWAN: the script refuses to start where one is installed).
	rm -rf /sys/fs/bpf/polywan
	systemctl daemon-reload
	systemctl reset-failed $UNIT $SVC >/dev/null 2>&1
	getent group polywan >/dev/null && groupdel polywan
	ip netns del $NS 2>/dev/null
	ip netns del $INET 2>/dev/null
	rm -f "$work/release"
	true
}
fresh() { # a clean host with the topology, PACKAGE (or $1) installed and configured
	reset
	topology
	install_pkg "${1:-$package}" || bad "install: $(cat "$out")"
	configure
}
# recover_run ID: a pkg.rs scenario's run left behind: the services
# stopped, PolyWAN's objects removed by cleanup in that run's router
# namespace (its pinned group links are the host's), then the run destroyed
# by the testbed, which undoes its record (the unit's drop-in, the
# configuration), also when the cleanup failed. Fails if either step
# failed.
recover_run() {
	local router=/run/netns/tb-$1-router rc=0
	echo "  recovering run $1"
	systemctl stop $UNIT $SVC >/dev/null 2>&1
	if [ -e "$router" ] && [ -x /usr/bin/polywan ] && [ -e $CONFIG ]; then
		timeout --signal=KILL 120 nsenter --net="$router" polywan cleanup >"$out" 2>&1 || {
			sed 's/^/         /' "$out"
			rc=1
		}
	fi
	timeout --signal=KILL 300 "$tb" down "$1" >"$out" 2>&1 || {
		sed 's/^/         /' "$out"
		rc=1
	}
	return $rc
}
# Install again, clean up offline, remove and purge: the documented
# recovery.
recover() { # recover [CONFIG]
	local config=${1:-$CONFIG}
	install_pkg "$package" || bad "reinstall: $(cat "$out")"
	in_ns polywan cleanup --config "$config" >"$out" 2>&1
	check "recovery: polywan cleanup succeeds" [ $? -eq 0 ]
	eq "recovery: no artifacts" "$(artifacts)" 0
	refute "recovery: no manifest" manifest
	remove
	if deb; then
		purge
		refute "recovery: purge deletes $STATE" test -e $STATE
	fi
}
lock_inode() { stat -c %i $LOCK; }
# The host's routing, firewall and the sysctls PolyWAN changes, for the
# alternative root's cases.
host_net() {
	ip -4 rule show
	ip -6 rule show
	ip -4 route show table all
	# Without the kernel's link-local routes, which PolyWAN never touches: a
	# desktop's NetworkManager retrying DHCP on a line with no server (every
	# 45 s on Omarchy, measured) deletes and adds them again with each
	# attempt, which once fell between the two readings.
	ip -6 route show table all | sed 's/ expires [0-9]*sec//' |
		grep -Ev '^(fe80::/64 dev [^ ]+ proto kernel|local fe80::[^ ]+ dev [^ ]+ table local proto kernel) '
	# Without counters, which other traffic moves (a CI runner's firewall).
	nft -s list ruleset
	sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.fib_multipath_hash_policy \
		net.ipv4.conf.all.rp_filter net.ipv4.conf.all.src_valid_mark 2>&1
	echo "$UNIT $(active) $(prop MainPID)"
}

trap 'reset; rm -rf "$work"' EXIT

section "$FORMAT: $version, earlier release $earlier_version"
check "the earlier release sorts before the package" pm_older "$earlier_version" "$version"

section "fresh install (DIST-1): group, files, generator, nothing enabled or started"
reset
topology
# The package manager's output when it fails (seen once on cur: the first
# installation of a run failed, its cause lost with the output).
if install_pkg "$package"; then ok "install succeeds"; else bad "install succeeds: $(cat "$out")"; fi
gid=$(getent group polywan | cut -d: -f3)
check "the polywan group is a system group" test "${gid:-1000}" -lt 1000
while read -r f; do
	check "$f installed" test -f "$f"
done < <(pm_payload)
eq "the generator is a link to the binary" \
	"$(readlink -f /usr/lib/systemd/system-generators/polywan-generator)" /usr/bin/polywan
check "the example is what generate-config prints" cmp -s <(polywan generate-config) /usr/share/doc/polywan/examples/config.toml
eq "the unit is not enabled" "$(enabled)" disabled
eq "the unit is not started" "$(active)" inactive
refute "no state directory" test -e $STATE
refute "no configuration" test -e /etc/polywan
pm_save_scripts "$scripts" || bad "the maintainer scripts could not be saved"
if deb; then
	check "postinst configure again succeeds" maint postinst configure "$version"
	check "and a third time" maint postinst configure "$version"
elif [ "$FORMAT" = rpm ]; then
	check "%post 1 again succeeds" maint POSTIN 1
	check "%post 2 succeeds" maint POSTIN 2
	check "and again" maint POSTIN 2
fi
eq "one polywan group" "$(grep -c '^polywan:' /etc/group)" 1
eq "still not enabled" "$(enabled)" disabled
eq "still not started" "$(active)" inactive

section "the generator: the registered service's drop-in follows the package"
configure "" "$SVC_POLICY"
service_unit
systemctl daemon-reload
check "the registered service has its drop-in" grep -q "attach --unit $SVC" $GENERATED
# Fail-closed (a terminal policy): the service starts only once attached.
check "its handshake fails closed" grep -q "attach --unit $SVC --fail-closed" $GENERATED || cat $GENERATED
start
check "the registered service starts: its handshake attached it" systemctl start $SVC
eq "the registered service is active" "$(systemctl is-active $SVC)" active
systemctl stop $SVC
check "removal succeeds" remove
eq "the daemon is stopped" "$(active)" inactive
eq "no artifacts" "$(artifacts)" 0
refute "the drop-in is gone after the manager's reload" test -e $GENERATED
check "the registered service starts without PolyWAN" systemctl start $SVC
systemctl stop $SVC

# upgrade_from STATE: EARLIER installed and configured, the unit put in
# STATE, then the upgrade to PACKAGE.
upgrade_from() {
	fresh "$earlier"
	case $1 in
	running) systemctl enable $UNIT >/dev/null 2>&1; start ;;
	stopped) systemctl enable $UNIT >/dev/null 2>&1 ;;
	disabled) ;;
	masked) systemctl mask $UNIT >/dev/null 2>&1 ;;
	esac
	pid=$(prop MainPID)
	check "upgrade of a $1 daemon succeeds" upgrade
}

section "upgrades keep enablement and masking and restart only a running daemon"
upgrade_from running
eq "running after the upgrade" "$(active)" active
now=$(prop MainPID)
if aur; then
	eq "the running daemon is left running" "$now" "$pid"
	said "a restart applies the new version" "restart the service to use the new version"
else
	check "restarted by the upgrade" test "$now" != "$pid" -a "$now" != 0
	quiet "nothing reported"
fi
eq "still enabled" "$(enabled)" enabled
check "PolyWAN's routing installed in the namespace" [ "$(artifacts)" -gt 0 ]
upgrade_from stopped
eq "stopped after the upgrade" "$(active)" inactive
eq "still enabled" "$(enabled)" enabled
quiet "nothing reported"
upgrade_from disabled
eq "still disabled" "$(enabled)" disabled
eq "not started" "$(active)" inactive
upgrade_from masked
eq "still masked" "$(enabled)" masked
eq "not started" "$(active)" inactive
systemctl unmask $UNIT >/dev/null 2>&1
section "reinstalling the same version (a repeated upgrade)"
start
pid=$(prop MainPID)
check "reinstall succeeds" pkg pm_reinstall "$package"
eq "running" "$(active)" active
if aur; then eq "left running" "$(prop MainPID)" "$pid"; fi
check "a second reinstall succeeds" pkg pm_reinstall "$package"
eq "running" "$(active)" active
eq "one polywan group" "$(grep -c '^polywan:' /etc/group)" 1

section "service actions refused by systemd (RefuseManualStop=): reported, never failing"
fresh "$earlier"
start
pid=$(prop MainPID)
printf '[Unit]\nRefuseManualStop=yes\n' >$DROPIN/refuse.conf
systemctl daemon-reload
check "upgrade succeeds" upgrade
eq "not restarted" "$(prop MainPID)" "$pid"
said "the earlier version still runs, said with the remedy" "restart the service to use the new version: systemctl restart polywan"
check "removal succeeds" remove
said "cleanup skipped while the daemon runs" "polywan.service is still running"
eq "the daemon still runs" "$(active)" active
check "its routing stays" [ "$(artifacts)" -gt 0 ]
rm -f $DROPIN/refuse.conf
systemctl daemon-reload
systemctl stop $UNIT
recover

if deb; then
	section "policy-rc.d denies: no restart on upgrade, no stop on removal, purge keeps the state"
	fresh "$earlier"
	start
	pid=$(prop MainPID)
	printf '#!/bin/sh\nexit 101\n' >$POLICY
	chmod 0755 $POLICY
	check "upgrade succeeds" upgrade
	eq "not restarted" "$(prop MainPID)" "$pid"
	said "the denial is reported" "returned 101, not running"
	said "the earlier version still runs, said with the remedy" "restart the service to use the new version: systemctl restart polywan"
	check "removal succeeds" remove
	said "cleanup skipped while the daemon runs" "polywan.service is still running"
	eq "the daemon still runs" "$(active)" active
	check "its routing stays" [ "$(artifacts)" -gt 0 ]
	check "purge succeeds" purge
	said "purge reports the held lock" "the instance lock is held"
	check "the manifest stays" manifest
	rm -f $POLICY
	systemctl stop $UNIT
	check "the manifest stays after the stop" manifest
	recover
	check "/etc/polywan is never purged" test -e $CONFIG
	check "the group stays" getent group polywan
fi

section "removal with a valid configuration: stop and cleanup"
fresh
systemctl enable $UNIT >/dev/null 2>&1
start
check "removal succeeds" remove
quiet "nothing reported"
eq "stopped" "$(active)" inactive
eq "no artifacts" "$(artifacts)" 0
refute "no manifest" manifest
if deb; then
	check "purge succeeds" purge
	refute "purge after a successful cleanup deletes $STATE" test -e $STATE
fi
# The .rpm (Fedora's %systemd_preun) and the AUR package (unlike Arch
# Linux's convention) disable the unit at removal, dpkg's purge forgets its
# enablement.
refute "no enablement left" compgen -G "/etc/systemd/system/*.wants/$UNIT"

section "maintainer scripts run again: already stopped, already cleaned"
fresh
start
case $FORMAT in
deb)
	check "prerm remove succeeds" maint prerm remove
	eq "stopped" "$(active)" inactive
	eq "no artifacts" "$(artifacts)" 0
	refute "no manifest" manifest
	check "prerm remove again succeeds" maint prerm remove
	quiet "nothing reported"
	check "removal succeeds" remove
	quiet "nothing reported"
	check "postrm remove again succeeds" maint postrm remove
	check "postrm purge succeeds" maint postrm purge
	refute "$STATE deleted" test -e $STATE
	check "postrm purge again succeeds" maint postrm purge
	quiet "nothing reported"
	check "purge succeeds" purge
	quiet "nothing reported"
	;;
rpm)
	check "%postun 1 (an upgrade's) succeeds" maint POSTUN 1
	eq "running" "$(active)" active
	check "and again: running" maint POSTUN 1
	eq "running" "$(active)" active
	check "%preun 1 (an upgrade's) leaves it running" maint PREUN 1
	eq "running" "$(active)" active
	check "%preun 0 (a removal's) succeeds" maint PREUN 0
	eq "stopped" "$(active)" inactive
	eq "no artifacts" "$(artifacts)" 0
	refute "no manifest" manifest
	check "%preun 0 again succeeds" maint PREUN 0
	quiet "nothing reported"
	check "removal succeeds" remove
	quiet "nothing reported"
	check "%postun 0 again succeeds" maint POSTUN 0
	quiet "nothing reported"
	;;
aur)
	check "post_upgrade succeeds" maint post_upgrade "$version" "$version"
	said "it says that a restart applies the new version" "restart the service to use the new version"
	check "and again" maint post_upgrade "$version" "$version"
	eq "left running" "$(active)" active
	check "pre_remove succeeds" maint pre_remove "$version"
	eq "stopped" "$(active)" inactive
	eq "no artifacts" "$(artifacts)" 0
	refute "no manifest" manifest
	check "pre_remove again succeeds" maint pre_remove "$version"
	quiet "nothing reported"
	check "removal succeeds" remove
	quiet "nothing reported"
	;;
esac

section "removal without a configuration"
fresh
start
systemctl stop $UNIT
mv $CONFIG $work/config.toml
check "removal succeeds" remove
said "cleanup skipped" "$CONFIG does not exist"
said "with recovery instructions" "run: polywan cleanup"
check "the routing stays" [ "$(artifacts)" -gt 0 ]
check "the manifest stays" manifest
mv $work/config.toml $CONFIG
recover

section "removal with a non-default configuration path, the daemon running"
fresh
mv $CONFIG $ALT_CONFIG
cat >$DROPIN/config.conf <<EOF
[Service]
ExecStart=
ExecStart=/usr/bin/polywan run --config $ALT_CONFIG
EOF
systemctl daemon-reload
start
eq "started" "$(active)" active
check "removal succeeds" remove
refute "stopped" systemctl is-active --quiet $UNIT
said "cleanup skipped" "$CONFIG does not exist"
said "with recovery instructions" "run: polywan cleanup"
check "the routing stays (on_shutdown = \"keep\")" [ "$(artifacts)" -gt 0 ]
rm -f $DROPIN/config.conf
systemctl daemon-reload
recover $ALT_CONFIG

section "removal with an invalid configuration"
fresh
start
systemctl stop $UNIT
cp $CONFIG $work/config.toml
echo 'bogus = 1' >>$CONFIG
check "removal succeeds" remove
said "cleanup failed" "cleanup failed (see above); the manifest in $STATE is kept"
check "the manifest stays" manifest
if deb; then
	purge
	said "purge keeps the state" "it holds a manifest"
fi
cp $work/config.toml $CONFIG
recover

if [ -n "$hooks" ]; then
	section "a cleanup failing midway (the daemon with test hooks)"
	fresh
	start
	systemctl stop $UNIT
	# Fails after the nftables table, rules and routes are removed, before
	# the sysctls are restored and the manifest deleted.
	cp "$hooks" /usr/bin/polywan
	chmod 0755 /usr/bin/polywan
	echo "match:restore sysctls" >$work/faults
	POLYWAN_TEST_FAULTS=$work/faults remove
	check "removal succeeds" [ $? -eq 0 ]
	said "the injected failure" "failure injected before restore sysctls"
	said "reported" "cleanup failed (see above)"
	eq "the routing is gone" "$(artifacts)" 0
	check "the manifest stays" manifest
	if deb; then
		purge
		said "purge keeps the manifest" "it holds a manifest"
		check "the manifest stays" manifest
	fi
	recover
fi

if deb; then
	section "purge keeps a corrupt or dangling manifest and never follows a link"
	fresh
	start
	systemctl stop $UNIT
	check "cleanup" in_ns polywan cleanup
	refute "no manifest" manifest
	remove
	echo 'not a manifest' >$STATE/manifest.json
	check "purge with a corrupt manifest succeeds" purge
	said "kept" "it holds a manifest"
	check "the corrupt manifest stays" manifest
	rm -f $STATE/manifest.json
	ln -s $STATE/absent.json $STATE/manifest.json
	install_pkg "$package"
	remove
	check "purge with a dangling manifest succeeds" purge
	said "kept" "it holds a manifest"
	check "the dangling link stays" test -L $STATE/manifest.json
	rm -rf $STATE
	mkdir -m 0700 $STATE-target
	echo kept >$STATE-target/marker
	ln -s $STATE-target $STATE
	install_pkg "$package"
	remove
	check "purge with the state directory a link succeeds" purge
	said "kept" "it is a symbolic link"
	check "the link stays" test -L $STATE
	check "its target is untouched" test -f $STATE-target/marker
	rm -f $STATE
	rm -rf $STATE-target
fi

section "the instance lock held by an offline command: a service start and a removal"
fresh
start
systemctl stop $UNIT
inode=$(lock_inode)
# The lock the offline commands take (flock(2) on the file), held by the
# process that the shell's exec replaces.
(flock -n 9 && exec sleep 600) 9<$LOCK &
holder=$!
sleep 0.5
systemctl start $UNIT >"$out" 2>&1
check "the start fails" [ $? -ne 0 ]
check "the daemon refused the lock" journalctl -u $UNIT --since "-1min" -o cat --grep "instance lock"
eq "the lock file is the same" "$(lock_inode)" "$inode"
check "removal succeeds" remove
said "cleanup refused by the lock" "held by another instance"
said "reported" "cleanup failed (see above)"
if deb; then
	check "purge succeeds" purge
	said "purge reports the held lock" "the instance lock is held"
fi
check "the manifest stays" manifest
eq "the lock file is the same" "$(lock_inode)" "$inode"
check "the lock holder was not disturbed" kill -0 $holder
kill $holder
wait $holder 2>/dev/null
holder=
recover

section "two lifecycle operations at once: the package manager excludes the second"
fresh "$earlier"
start
# The first operation paused at its service action: the upgrade's restart
# (deb, rpm) or the removal's stop (AUR, whose upgrade has none).
if aur; then shim stop; else shim try-restart; fi
(
	if aur; then PM_SHIM=$shim remove; else PM_SHIM=$shim upgrade; fi
	echo $? >$work/first.rc
	cp "$out" $work/first.out
) &
first=$!
check "the first operation reached its service action" paused
out=$work/second.out
if aur; then pkg pm_install "$package" & else pkg pm_remove & fi
second=$!
out=$work/out
sleep 5
if kill -0 $second 2>/dev/null; then
	ok "the second operation waits for the first"
	blocked=1
else
	wait $second
	check "the second operation is refused" [ $? -ne 0 ]
	blocked=
fi
check "the first is still paused" kill -0 $first
: >$work/release
wait $first
eq "the first completes" "$(cat $work/first.rc)" 0
if [ -n "$blocked" ]; then
	wait $second
	check "then the second completes" [ $? -eq 0 ]
fi
check "the shim saw the service actions" grep -q "$UNIT" $work/shim.log
case $FORMAT:$blocked in
deb:)
	check "upgraded, still installed" test "$(dpkg-query -W -f '${Version}' polywan)" = "$version"
	check "dpkg's database is consistent" test -z "$(dpkg --audit)"
	;;
rpm:1)
	refute "removed after the upgrade" pm_installed
	eq "stopped" "$(active)" inactive
	eq "no artifacts" "$(artifacts)" 0
	;;
rpm:)
	check "upgraded" test "$(rpm -q --qf '%{VERSION}-%{RELEASE}' polywan)" = "$version"
	;;
aur:*)
	refute "removed" pm_installed
	check "pacman's database is consistent" pacman -Dk
	;;
esac
rm -rf "$shim"

section "custom state and socket paths are kept through removal and purge"
fresh
mkdir -m 0700 $CUSTOM_STATE
mkdir -m 0755 $CUSTOM_RUN
echo kept >$CUSTOM_STATE/marker
cat >$DROPIN/paths.conf <<EOF
[Service]
ReadWritePaths=$CUSTOM_STATE $CUSTOM_RUN
ExecReload=
ExecReload=/usr/bin/polywan reload --socket $CUSTOM_RUN/api.sock
EOF
systemctl daemon-reload
configure "state_dir = \"$CUSTOM_STATE\"" "[api]
socket = \"$CUSTOM_RUN/api.sock\"
status_socket = \"$CUSTOM_RUN/status.sock\""
start
eq "started" "$(active)" active
check "the manifest is in $CUSTOM_STATE" test -e $CUSTOM_STATE/manifest.json
check "reload through the custom socket" systemctl reload $UNIT
check "removal succeeds" remove
quiet "nothing reported"
eq "no artifacts" "$(artifacts)" 0
refute "cleanup used the custom manifest" test -e $CUSTOM_STATE/manifest.json
if deb; then
	check "purge succeeds" purge
	refute "$STATE deleted" test -e $STATE
fi
check "$CUSTOM_STATE kept" test -f $CUSTOM_STATE/marker
check "$CUSTOM_RUN kept" test -d $CUSTOM_RUN

section "installation into an alternative root (an overlay of /, without systemd running)"
reset
configure
before=$(host_net)
# In a mount namespace of its own: an overlay of the root file system (its
# submounts are not layers), a fresh /proc (the chroot is told apart from
# the host's root), /dev, an empty /run (no manager, no bus: the scripts
# take their branches without systemd). Removal meets a manifest and a
# configuration: its cleanup must be skipped, not run against the host's
# networking. The overlay's lower layer is the live root file system:
# nothing writes what the fixture reads (the package database, the account
# files, the package's paths) on a test host while the test runs, and the
# overlay's writes go to its upper layer; a change elsewhere (a log) may
# show inconsistently in the fixture, which reads none of it. A failure of
# the fixture itself is reported as such ("fixture: ..."), apart from the
# package's.
pkgfile=$(basename "$package")
cp "$package" "$work/$pkgfile"
cat >$work/altroot.sh <<EOF
set -u
alt=$work/alt
root=\$alt/root
log() { echo "\$*" >>$work/altroot.log; }
mkdir -p \$alt
mount -t tmpfs tmpfs \$alt
mkdir \$alt/upper \$alt/work \$root
fixture() { log "fixture: \$*"; exit 1; }
# What the package manager needs must be on the root file system.
for d in /usr /etc /var /var/lib; do
	[ "\$(findmnt -no TARGET -T \$d)" = / ] || fixture "\$d is a separate file system"
done
mount -t overlay overlay -o lowerdir=/,upperdir=\$alt/upper,workdir=\$alt/work \$root || fixture "the overlay cannot be mounted"
mount -t proc proc \$root/proc
mount --rbind /dev \$root/dev
mount -t tmpfs tmpfs \$root/run
mount -t tmpfs tmpfs \$root/tmp
cp $work/$pkgfile \$root/tmp/
# A lock the host's pacman held when the layer was read.
rm -f \$root/var/lib/pacman/db.lck
log "known \$(chroot \$root sh -c '. /dev/stdin; pm_known && echo yes || echo no' <$here/pm.sh)"
case $FORMAT in
deb) chroot \$root dpkg -i /tmp/$pkgfile >>$work/altroot.log 2>&1 ;;
rpm) rpm --root \$root -U \$root/tmp/$pkgfile >>$work/altroot.log 2>&1 ;;
# pacman 7.1's --sysroot prefixes its own paths, not its targets'.
aur) pacman --sysroot \$root -U --noconfirm \$root/tmp/$pkgfile >>$work/altroot.log 2>&1 ;;
esac
log "install \$?"
log "group \$(chroot \$root getent group polywan | cut -d: -f1)"
log "unit \$(test -f "\$root/usr/lib/systemd/system/$UNIT" && echo installed)"
log "enabled \$(ls "\$root"/etc/systemd/system/*/$UNIT 2>/dev/null | wc -l)"
# Enabled before the removal, offline: the .rpm and the AUR package
# disable it there too (Codex PKC-3); dpkg's removal keeps it until purge.
systemctl --root=\$root enable $UNIT >>$work/altroot.log 2>&1
log "enabled before removal \$(ls "\$root"/etc/systemd/system/*/$UNIT 2>/dev/null | wc -l)"
mkdir -p "\$root/etc/polywan" "\$root$STATE"
cp $CONFIG "\$root$CONFIG"
echo '{}' >"\$root$STATE/manifest.json"
case $FORMAT in
deb) chroot \$root dpkg -r polywan >>$work/altroot.log 2>&1 ;;
rpm) rpm --root \$root -e polywan >>$work/altroot.log 2>&1 ;;
aur) pacman --sysroot \$root -R --noconfirm polywan-bin >>$work/altroot.log 2>&1 ;;
esac
log "remove \$?"
log "state \$(test -e "\$root$STATE/manifest.json" && echo kept)"
log "enabled after removal \$(ls "\$root"/etc/systemd/system/*/$UNIT 2>/dev/null | wc -l)"
EOF
rm -f $work/altroot.log
FORMAT=$FORMAT unshare --mount --propagation private sh $work/altroot.sh >"$out" 2>&1
check "the alternative root's script ran" [ $? -eq 0 ]
cp $work/altroot.log "$out" 2>/dev/null
unsaid "the fixture was set up" "fixture: "
said "polywan was not installed in the root" "known no"
said "installation succeeds" "install 0"
said "the group is created in the root" "group polywan"
said "the unit is installed" "unit installed"
said "not enabled" "enabled 0"
said "removal skips cleanup" "may not be the target system's (a chroot or an alternative root)"
said "removal succeeds" "remove 0"
said "the manifest stays" "state kept"
unsaid "enabled in the root before the removal" "enabled before removal 0"
deb || said "the removal disables it in the root" "enabled after removal 0"
refute "no polywan group on the host" getent group polywan
refute "no unit on the host" test -e /usr/lib/systemd/system/$UNIT
refute "nothing installed on the host" pm_known
same "the host's rules, routes, nftables, sysctls and service unchanged" "$(host_net)" "$before"
eq "the host's mounts still propagate" "$(findmnt -no PROPAGATION /)" shared
rm -rf /etc/polywan

if deb && command -v mmdebstrap >/dev/null; then
	section "installation into a chroot made by mmdebstrap"
	reset
	. /etc/os-release
	case $ID in
	debian) mirror=http://deb.debian.org/debian ;;
	ubuntu) mirror=http://archive.ubuntu.com/ubuntu ;;
	*) mirror= ;;
	esac
	before=$(host_net)
	cat >$work/in-chroot.sh <<EOF
set -u
root=\$1
log() { echo "\$*" >>$work/chroot.log; }
chroot "\$root" ischroot; log "ischroot \$?"
log "group \$(chroot "\$root" getent group polywan | cut -d: -f1)"
log "unit \$(test -f "\$root/usr/lib/systemd/system/$UNIT" && echo installed)"
log "enabled \$(ls "\$root"/etc/systemd/system/*/$UNIT 2>/dev/null | wc -l)"
mkdir -p "\$root/etc/polywan" "\$root$STATE"
cp $CONFIG "\$root$CONFIG"
echo '{}' >"\$root$STATE/manifest.json"
chroot "\$root" dpkg -r polywan >>$work/chroot.log 2>&1; log "remove \$?"
chroot "\$root" dpkg -P polywan >>$work/chroot.log 2>&1; log "purge \$?"
log "state \$(test -e "\$root$STATE/manifest.json" && echo kept)"
EOF
	configure
	# In a mount namespace of its own: mmdebstrap 1.5 makes every mount
	# private in root mode (`mount --make-rprivate /`), which would stop
	# the host's mounts from propagating, network namespaces' included.
	unshare --mount mmdebstrap --variant=apt --include=systemd,nftables --include="$package" \
		--hook-dir=/usr/share/mmdebstrap/hooks/file-mirror-automount \
		--customize-hook="sh $work/in-chroot.sh \"\$1\"" \
		"$VERSION_CODENAME" "$work/chroot" $mirror >"$out" 2>&1
	rc=$?
	check "mmdebstrap installs the package" [ $rc -eq 0 ]
	[ $rc -eq 0 ] || tail -20 "$out"
	cp "$work/chroot.log" "$out" 2>/dev/null
	said "ischroot sees the chroot" "ischroot 0"
	said "the group is created in the chroot" "group polywan"
	said "the unit is installed" "unit installed"
	said "not enabled" "enabled 0"
	said "removal skips cleanup" "may not be the target system's (a chroot or an alternative root)"
	said "removal succeeds" "remove 0"
	said "purge keeps the manifest" "purge 0"
	said "the manifest stays" "state kept"
	refute "no polywan group on the host" getent group polywan
	refute "no unit on the host" test -e /usr/lib/systemd/system/$UNIT
	same "the host's rules, routes and nftables unchanged" "$(host_net)" "$before"
	eq "the host's mounts still propagate" "$(findmnt -no PROPAGATION /)" shared
	rm -rf "$work/chroot"
fi

if [ -n "$suite" ]; then
	section "upgrades under traffic, overlays and the daemon's state (pkg.rs)"
	sd=$(systemctl --version | awk 'NR == 1 { print $2 }')
	if [ "$sd" -le 252 ]; then
		echo "  skip systemd $sd gives a unit with NetworkNamespacePath= the host's /sys"
	else
		tb=$suite/polywan-testbed
		list=$("$suite/pkg" --list --ignored 2>&1)
		lrc=$?
		names=$(printf '%s\n' "$list" | sed -n 's/: test$//p')
		if [ $lrc -ne 0 ] || [ -z "$names" ]; then
			bad "pkg lists its scenarios ($lrc): $list"
		fi
		for name in $names; do
			reset
			runs=$("$tb" list) || { bad "polywan-testbed list failed: stopping"; echo "== $failures failed"; exit 1; }
			runs=$(echo $runs)
			# Each scenario installs the release it starts from; its
			# topology, unit drop-in and configuration are its own.
			timeout --signal=KILL 900 env POLYWAN_PKG_FORMAT="$FORMAT" POLYWAN_PKG_PACKAGE="$package" \
				POLYWAN_PKG_EARLIER="$earlier" POLYWAN_PKG_PM="$here/pm.sh" POLYWAN_TESTBED_BIN="$suite/polywan-testbed" \
				"$suite/pkg" --ignored --exact "$name" --test-threads=1 --nocapture >"$out" 2>&1
			rc=$?
			check "$name" [ $rc -eq 0 ]
			if [ $rc -eq 0 ]; then
				# What the scenarios measure and record (the first line
				# printed follows libtest's "test NAME ... ").
				sed -E 's/^test [a-z0-9_]+ \.\.\. //' "$out" |
					grep -E '^(kernel |fixture |/var/lib/polywan/|/run/polywan/|A after |flow across |fresh connections |restart: |upgrade: )' |
					cut -c1-300 | sed 's/^/         /'
			else
				tail -80 "$out" | cut -c1-600 | sed 's/^/         /'
			fi
			# A run the scenario left (killed by its timeout, its guards
			# never ran) is recovered before the next reset, or the test
			# stops: the next scenario must start on a clean host.
			left=$("$tb" list) || { bad "polywan-testbed list failed: stopping"; echo "== $failures failed"; exit 1; }
			for id in $left; do
				case " $runs " in *" $id "*) continue ;; esac
				if recover_run "$id"; then
					bad "$name left its run $id (recovered)"
				else
					bad "$name left its run $id, which could not be recovered: stopping"
					echo "== $failures failed"
					exit 1
				fi
			done
		done
	fi
fi

if [ -n "$as34" ]; then
	section "AS-34 against the installed package"
	fresh
	(cd "$repo" && tests/vm/run-suite.sh --host --unit --installed --bindir "$suite" -- as34) >"$out" 2>&1
	check "AS-34's scenarios pass" [ $? -eq 0 ]
	grep -E '^test .* \.\.\. ' "$out" | grep -v ignored | sed 's/^/         /'
fi

echo "== $failures failed"
[ $failures -eq 0 ]
