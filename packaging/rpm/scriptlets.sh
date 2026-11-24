# The scriptlets of the polywan .rpm (SPEC.md DIST-1), the counterpart of
# the Debian package's maintainer scripts (packaging/deb/postinst, prerm,
# postrm): build.sh puts everything from the BEGIN line on into each
# scriptlet, followed by a call of its function with rpm's argument (the
# number of versions installed once the transaction ends: 1 for an
# installation, 2 for an upgrade in %post; 0 for a removal, 1 for an
# upgrade in %preun and %postun).
#
# The polywan group is created at installation; the unit is installed
# neither enabled nor started; an upgrade restarts only a running daemon and
# keeps the administrator's enablement and masking (rpm never touches them);
# removal requests the service's stop and disables the unit, then runs
# `polywan cleanup` with the default configuration while the executable
# still exists. Cleanup is skipped when the daemon still runs or the
# networking is not the target system's (a chroot or an alternative root); a
# skipped or failed cleanup is reported with recovery instructions and never
# prevents the removal; a restart or a stop denied or failed is reported,
# never failing the transaction. Installation, upgrade and removal reload
# the system manager.

# BEGIN
STATE=/var/lib/polywan
CONFIG=/etc/polywan/config.toml

systemd_running() {
	[ -d /run/systemd/system ]
}

# After an upgrade's restart of the daemon whose main process was $1 (0 or
# empty: none): a daemon that still runs the earlier version, or that did
# not start again, is reported with what to do; the upgrade succeeds.
restarted() {
	[ -n "$1" ] && [ "$1" != 0 ] || return 0
	if [ "$(systemctl show -p MainPID --value polywan.service 2>/dev/null)" = "$1" ]; then
		echo "polywan: restart the service to use the new version: systemctl restart polywan (it still runs the earlier version: its restart was denied or failed)" >&2
	elif ! systemctl is-active --quiet polywan.service; then
		echo "polywan: polywan.service did not start again after the upgrade; see why with: systemctl status polywan; journalctl -u polywan" >&2
	fi
}

report() {
	echo "polywan: $1; PolyWAN's routing (its rules, routes, nftables table and system settings) may still be installed." >&2
	echo "polywan: ${2:-to remove it, install PolyWAN again (the package or the static binary), put back at $CONFIG the configuration this installation used, then run: polywan cleanup}" >&2
}

cleanup() {
	# A chroot (rpm --root among them): its networking is not the target
	# system's.
	if systemd-detect-virt --quiet --chroot; then
		if [ -e "$STATE/manifest.json" ]; then
			report "cleanup skipped: the networking of this environment may not be the target system's (a chroot or an alternative root)" \
				"to remove it, boot the target system, install PolyWAN there again (the package or the static binary, as this removal deletes the binary), stop PolyWAN there, put back at $CONFIG the configuration this installation used, then run there: polywan cleanup --config $CONFIG"
		fi
		return 0
	fi
	if systemd_running && systemctl is-active --quiet polywan.service; then
		report "cleanup skipped: polywan.service is still running (its stop was denied or failed); first stop it: systemctl stop polywan"
		return 0
	fi
	if [ ! -e "$CONFIG" ]; then
		if [ -e "$STATE/manifest.json" ]; then
			report "cleanup skipped: $CONFIG does not exist"
		fi
		return 0
	fi
	# The instance lock refuses cleanup while a daemon runs outside systemd.
	if ! polywan cleanup --config "$CONFIG"; then
		report "cleanup failed (see above); the manifest in $STATE is kept"
	fi
}

post() {
	# The basename, so that an administrator's /etc/sysusers.d/polywan.conf
	# takes precedence.
	systemd-sysusers polywan.conf || :
	if systemd_running; then
		systemctl --system daemon-reload >/dev/null 2>&1 || :
	fi
}

preun() {
	if [ "$1" -eq 0 ]; then
		if systemd_running; then
			# systemctl's error, if any, goes to standard error; a daemon
			# still running is reported by cleanup.
			systemctl --system stop polywan.service >/dev/null || :
		fi
		# As Fedora's %systemd_preun: no enablement left behind (also
		# without a running manager, where it only removes the links).
		systemctl --no-reload disable polywan.service >/dev/null 2>&1 || :
		cleanup
	fi
}

postun() {
	if systemd_running; then
		systemctl --system daemon-reload >/dev/null 2>&1 || :
		if [ "$1" -ge 1 ]; then
			pid=$(systemctl show -p MainPID --value polywan.service 2>/dev/null) || pid=
			systemctl --system try-restart polywan.service >/dev/null || :
			restarted "$pid"
		fi
	fi
}
