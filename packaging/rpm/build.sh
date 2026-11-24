#!/bin/sh
# build.sh ARCH BINARY OUTDIR: the PolyWAN .rpm for ARCH (x86_64 or
# aarch64, the PLAT-3 architectures that Fedora and RHEL 10 support) from
# the static BINARY of that architecture (SPEC.md DIST-1), for Fedora and
# for RHEL 10 and its derivatives, written to OUTDIR. The same
# functional files as the Debian package (packaging/deb/build.sh), at the
# paths those distributions use; the scriptlets give the lifecycle DIST-1
# describes (scriptlets.sh). Needs cargo (the man page, the shell
# completions and the third-party notices come from `cargo xtask`),
# rpmbuild, gzip and GNU coreutils.
# Timestamps come from SOURCE_DATE_EPOCH, or the last commit's.
set -eu

if [ $# -ne 3 ]; then
	echo "usage: $0 ARCH BINARY OUTDIR" >&2
	exit 2
fi
arch=$1 binary=$2 out=$3
case $arch in
x86_64 | aarch64) ;;
*)
	echo "$0: unknown architecture $arch (x86_64 or aarch64)" >&2
	exit 2
	;;
esac
umask 022
root=$(cd "$(dirname "$0")/../.." && pwd)
binary=$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")
# POLYWAN_PACKAGE_VERSION: another version for the package (the package
# lifecycle test's earlier release, tests/package/lifecycle.sh).
version=${POLYWAN_PACKAGE_VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)}
# A pre-release sorts before its release: 2.0.0-rc.1 is 2.0.0~rc.1.
rpmversion=$(printf %s "$version" | sed 's/-/~/')
: "${SOURCE_DATE_EPOCH:=$(git -C "$root" log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tree=$work/tree
doc=$tree/usr/share/doc/polywan
licenses=$tree/usr/share/licenses/polywan

install -D -m 0755 "$binary" "$tree/usr/bin/polywan"
install -D -m 0644 "$root/packaging/polywan.service" "$tree/usr/lib/systemd/system/polywan.service"
# The systemd generator: a symbolic link to the binary (DIST-1, FR-GRP-2).
install -d -m 0755 "$tree/usr/lib/systemd/system-generators"
ln -s ../../../bin/polywan "$tree/usr/lib/systemd/system-generators/polywan-generator"
install -D -m 0644 "$root/packaging/sysusers.d/polywan.conf" "$tree/usr/lib/sysusers.d/polywan.conf"
# The example is the file `generate-config` prints, copied (DIST-1).
install -D -m 0644 "$root/crates/polywan/src/config/example.toml" "$doc/examples/config.toml"
install -D -m 0644 "$root/CHANGELOG.md" "$doc/CHANGELOG.md"
install -D -m 0644 "$root/LICENSE-MIT" "$licenses/LICENSE-MIT"
install -D -m 0644 "$root/LICENSE-APACHE" "$licenses/LICENSE-APACHE"

(cd "$root" && cargo xtask man "$work/gen" && cargo xtask completions "$work/gen" && cargo xtask licenses "$work/gen")
# The notices of the statically linked third-party software (P8 of M4).
install -D -m 0644 "$work/gen/THIRD-PARTY-LICENSES" "$licenses/THIRD-PARTY-LICENSES"
install -D -m 0644 "$work/gen/rust-std-copyright.html" "$licenses/rust-std-copyright.html"
install -D -m 0644 "$work/gen/polywan.8" "$tree/usr/share/man/man8/polywan.8"
gzip -9n "$tree/usr/share/man/man8/polywan.8"
install -D -m 0644 "$work/gen/polywan" "$tree/usr/share/bash-completion/completions/polywan"
install -D -m 0644 "$work/gen/_polywan" "$tree/usr/share/zsh/site-functions/_polywan"
install -D -m 0644 "$work/gen/polywan.fish" "$tree/usr/share/fish/vendor_completions.d/polywan.fish"
find "$tree" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

# The scriptlets: one shell file, its functions called by each. A
# scriptlet's failure would stop the transaction (a failing %preun blocks
# the removal): each ends with success, its failures reported.
scriptlets=$root/packaging/rpm/scriptlets.sh
script() { # FUNCTION: the scriptlet's body
	printf '%s\n' "$(sed -n '/^# BEGIN/,$p' "$scriptlets")" "$1 \"\$1\"" "exit 0"
}

cat >"$work/polywan.spec" <<EOF
Name: polywan
Version: $rpmversion
Release: 1
Summary: Multi-WAN routing and failover for Linux
License: MIT OR Apache-2.0
URL: https://github.com/drsound/polywan
Requires: nftables >= 1.0.6
Requires: systemd
Suggests: msmtp
AutoReqProv: no

%description
PolyWAN balances new connections across the healthy internet uplinks of
a Linux router, server or laptop with hash-based multipath routing,
pins tracked connections to their selected path, and probes every
uplink for IPv4 and IPv6 independently. It routes through declared
WireGuard and Tailscale VPNs with an optional kill switch, accelerates
forwarded connections with flow offload, and applies policies to
forwarded traffic and to the machine's own services and programs. It
manages its own policy routing rules, routing tables and nftables table,
and offers a status API, a command line interface, Prometheus metrics,
event hooks and email notifications.

The service is installed neither enabled nor started; the example
configuration is /usr/share/doc/polywan/examples/config.toml.

%install
cp -a "$tree/." "%{buildroot}/"

%post
$(script post)

%preun
$(script preun)

%postun
$(script postun)

%files
/usr/bin/polywan
/usr/lib/systemd/system/polywan.service
/usr/lib/systemd/system-generators/polywan-generator
/usr/lib/sysusers.d/polywan.conf
%doc /usr/share/doc/polywan
%license /usr/share/licenses/polywan
/usr/share/man/man8/polywan.8.gz
/usr/share/bash-completion/completions/polywan
/usr/share/zsh/site-functions/_polywan
/usr/share/fish/vendor_completions.d/polywan.fish
EOF

mkdir -p "$out"
# The binary is the release's, as built: no stripping, no debug package,
# no build identifiers, dependencies as declared above.
rpmbuild -bb "$work/polywan.spec" \
	--define "_topdir $work/rpmbuild" \
	--define "_rpmdir $work/rpms" \
	--define "debug_package %{nil}" \
	--define "__os_install_post %{nil}" \
	--define "_build_id_links none" \
	--define "use_source_date_epoch_as_buildtime 1" \
	--define "clamp_mtime_to_source_date_epoch 1" \
	--define "_buildhost reproducible" \
	--target "$arch-linux" >"$work/rpmbuild.log" 2>&1 || {
	cat "$work/rpmbuild.log" >&2
	exit 1
}
cp "$work/rpms/$arch/polywan-$rpmversion-1.$arch.rpm" "$out/"
