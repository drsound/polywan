# The package managers' operations for the lifecycle test (lifecycle.sh,
# SPEC.md DIST-1 and AS-96), one adapter per format: the .deb with dpkg,
# the .rpm with rpm, the AUR package with pacman. Sourced: FORMAT (deb, rpm
# or aur) chooses the adapter, WORK is the test's working directory. Every
# operation that can run `polywan cleanup` is called by the test inside
# the router namespace (its in_ns), never here. PM_SHIM, a directory,
# comes first in the scripts' PATH (the test's systemctl shim): the caller
# puts it in PATH for dpkg and pacman, pm_rpm passes it to rpm.

# pm_format FILE: the format of a package file, or of the AUR package's
# directory (its PKGBUILD).
pm_format() {
	case $1 in
	*.deb) echo deb ;;
	*.rpm) echo rpm ;;
	*.pkg.tar.*) echo aur ;;
	*)
		if [ -f "$1/PKGBUILD" ]; then echo aur; else return 1; fi
		;;
	esac
}

# pm_build DIR: the AUR package built from DIR (its PKGBUILD, install
# script and sources) by makepkg as an unprivileged user, as AUR users
# build it; prints the package file's path.
pm_build() {
	local build
	# Where the unprivileged user can reach it (WORK is root's alone).
	build=$(mktemp -d /var/tmp/polywan-aur.XXXXXX)
	chmod 0755 "$build"
	cp -r "$1/." "$build/"
	chown -R nobody: "$build"
	(cd "$build" && runuser -u nobody -- env HOME="$build" makepkg --noconfirm --nocolor >"$build/makepkg.log" 2>&1) || {
		cat "$build/makepkg.log" >&2
		return 1
	}
	ls "$build"/polywan-bin-*.pkg.tar.*
}

# The package's name in its manager's database.
pm_name() {
	case $FORMAT in
	aur) echo polywan-bin ;;
	*) echo polywan ;;
	esac
}

# pm_version FILE: the package file's version as its manager compares it.
pm_version() {
	case $FORMAT in
	deb) dpkg-deb -f "$1" Version ;;
	rpm) rpm -qp --qf '%{VERSION}-%{RELEASE}' "$1" 2>/dev/null ;;
	aur) pacman -Qp "$1" | cut -d ' ' -f 2 ;;
	esac
}

# pm_older A B: version A sorts before version B for the manager.
pm_older() {
	case $FORMAT in
	deb) dpkg --compare-versions "$1" lt "$2" ;;
	rpm) [ "$(rpm --eval "%{lua: print(rpm.vercmp('$1', '$2'))}")" = -1 ] ;;
	aur) [ "$(vercmp "$1" "$2")" -lt 0 ] ;;
	esac
}

# pm_installed: the package is installed.
pm_installed() {
	case $FORMAT in
	deb) dpkg-query -W -f '${db:Status-Status}' polywan 2>/dev/null | grep -qx installed ;;
	rpm) rpm -q polywan >/dev/null 2>&1 ;;
	aur) pacman -Q polywan-bin >/dev/null 2>&1 ;;
	esac
}

# pm_known: the manager knows the package at all (installed, or removed
# with its configuration files still recorded: dpkg's config-files).
pm_known() {
	case $FORMAT in
	deb) dpkg-query -W -f '${db:Status-Status}' polywan 2>/dev/null | grep -qv not-installed ;;
	*) pm_installed ;;
	esac
}

# rpm, with PM_SHIM (a directory) first in the scriptlets' PATH, which
# rpm sets from _install_script_path.
pm_rpm() {
	if [ -n "${PM_SHIM:-}" ]; then
		rpm --define "_install_script_path $PM_SHIM:/usr/sbin:/usr/bin:/sbin:/bin" "$@"
	else
		rpm "$@"
	fi
}

# pm_install FILE: installs FILE, or upgrades the installed package to it,
# as the distribution's users install a downloaded package.
pm_install() {
	case $FORMAT in
	deb) dpkg -i "$1" ;;
	rpm) pm_rpm -U "$1" ;;
	aur) pacman -U --noconfirm "$1" ;;
	esac
}

# pm_reinstall FILE: FILE again over the same installed version.
pm_reinstall() {
	case $FORMAT in
	deb) dpkg -i "$1" ;;
	rpm) pm_rpm -U --replacepkgs "$1" ;;
	aur) pacman -U --noconfirm "$1" ;;
	esac
}

# pm_downgrade FILE: FILE over a later installed version.
pm_downgrade() {
	case $FORMAT in
	deb) dpkg -i "$1" ;;
	rpm) pm_rpm -U --oldpackage "$1" ;;
	aur) pacman -U --noconfirm "$1" ;;
	esac
}

pm_remove() {
	case $FORMAT in
	deb) dpkg -r polywan ;;
	rpm) pm_rpm -e polywan ;;
	aur) pacman -R --noconfirm polywan-bin ;;
	esac
}

# pm_purge: dpkg's purge; the other managers have none.
pm_purge() {
	case $FORMAT in
	deb) dpkg -P polywan ;;
	*) pm_known && pm_remove || true ;;
	esac
}

# pm_save_scripts DIR: the installed package's maintainer scripts, kept
# for pm_script (removal deletes them from the database).
pm_save_scripts() {
	local t
	mkdir -p "$1"
	case $FORMAT in
	deb)
		for t in postinst prerm postrm; do cp "/var/lib/dpkg/info/polywan.$t" "$1/$t"; done
		;;
	rpm)
		for t in POSTIN PREUN POSTUN; do
			# Their interpreter is the shell (build.sh writes them so).
			[ "$(rpm -q --qf "%{${t}PROG}" polywan)" = /bin/sh ] || return 1
			rpm -q --qf "%{$t}" polywan >"$1/$t"
		done
		;;
	aur)
		cp /var/lib/pacman/local/polywan-bin-*/install "$1/install"
		;;
	esac
}

# pm_script DIR NAME ARG...: one saved maintainer script run again as its
# manager runs it: a Debian script by name (postinst, prerm, postrm), an
# rpm scriptlet by tag (POSTIN, PREUN, POSTUN), an install-script function
# (post_upgrade, pre_remove).
pm_script() {
	local dir=$1 name=$2
	shift 2
	case $FORMAT in
	deb) DPKG_MAINTSCRIPT_PACKAGE=polywan DPKG_MAINTSCRIPT_NAME=$name sh "$dir/$name" "$@" ;;
	rpm) sh "$dir/$name" "$@" ;;
	aur) sh -c '. "$1"; shift; "$@"' sh "$dir/install" "$name" "$@" ;;
	esac
}

# The files every package installs (DIST-1), at each format's paths.
pm_payload() {
	echo /usr/bin/polywan
	echo /usr/lib/systemd/system/polywan.service
	echo /usr/lib/sysusers.d/polywan.conf
	echo /usr/share/doc/polywan/examples/config.toml
	echo /usr/share/man/man8/polywan.8.gz
	echo /usr/share/bash-completion/completions/polywan
	echo /usr/share/fish/vendor_completions.d/polywan.fish
	case $FORMAT in
	deb)
		echo /usr/share/zsh/vendor-completions/_polywan
		echo /usr/share/doc/polywan/copyright
		echo /usr/share/doc/polywan/changelog.gz
		echo /usr/share/doc/polywan/THIRD-PARTY-LICENSES.gz
		echo /usr/share/doc/polywan/rust-std-copyright.html.gz
		;;
	rpm)
		echo /usr/share/zsh/site-functions/_polywan
		echo /usr/share/doc/polywan/CHANGELOG.md
		echo /usr/share/licenses/polywan/LICENSE-MIT
		echo /usr/share/licenses/polywan/LICENSE-APACHE
		echo /usr/share/licenses/polywan/THIRD-PARTY-LICENSES
		echo /usr/share/licenses/polywan/rust-std-copyright.html
		;;
	aur)
		echo /usr/share/zsh/site-functions/_polywan
		echo /usr/share/doc/polywan/changelog.gz
		echo /usr/share/licenses/polywan-bin/copyright
		echo /usr/share/licenses/polywan-bin/THIRD-PARTY-LICENSES.gz
		echo /usr/share/licenses/polywan-bin/rust-std-copyright.html.gz
		;;
	esac
}
