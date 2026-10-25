# The scriptlets of the polywan .rpm (SPEC.md DIST-1), the counterpart of
# the Debian package's maintainer scripts (packaging/deb/postinst, prerm,
# postrm): build.sh puts everything from the BEGIN line on into each
# scriptlet, followed by a call of its function with rpm's argument (the
# number of versions installed once the transaction ends: 1 for an
# installation, 2 for an upgrade in %post; 0 for a removal, 1 for an
# upgrade in %preun and %postun).
#
# The polywan group is created at installation; the unit is installed
# neither enabled nor started; an upgrade restarts only a running daemon
# and keeps the administrator's enablement and masking (rpm never touches
# them); removal requests the service's stop, then runs `polywan cleanup`
# with the default configuration while the executable still exists. Cleanup
# is skipped when the daemon still runs or the networking is not the target
# system's (a chroot or an alternative root); a skipped or failed cleanup is
# reported with recovery instructions and never prevents the removal.
# Installation, upgrade and removal reload the system manager.

# BEGIN
STATE=/var/lib/polywan
CONFIG=/etc/polywan/config.toml

systemd_running() {
	[ -d /run/systemd/system ]
}

report() {
	echo "polywan: $1; PolyWAN's rules, routes, nftables table and sysctl changes may remain." >&2
	echo "polywan: to remove them, install PolyWAN again (the package or the static binary), make $CONFIG describe this installation and run: polywan cleanup" >&2
}

cleanup() {
	# A chroot (rpm --root among them): its networking is not the target
	# system's.
	if systemd-detect-virt --quiet --chroot; then
		if [ -e "$STATE/manifest.json" ]; then
			report "cleanup skipped: the networking of this environment may not be the target system's (a chroot or an alternative root)"
		fi
		return 0
	fi
	if systemd_running && systemctl is-active --quiet polywan.service; then
		report "cleanup skipped: polywan.service is still running (its stop was denied or failed)"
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
			systemctl --system stop polywan.service >/dev/null 2>&1 || :
		fi
		cleanup
	fi
}

postun() {
	if systemd_running; then
		systemctl --system daemon-reload >/dev/null 2>&1 || :
		if [ "$1" -ge 1 ]; then
			systemctl --system try-restart polywan.service >/dev/null 2>&1 || :
		fi
	fi
}
