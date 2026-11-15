#!/bin/sh
# build.sh OUTDIR DEB...: the AUR package polywan-bin (SPEC.md DIST-1) as
# published in the Arch User Repository: OUTDIR gets its PKGBUILD, with the
# checksums of the given Debian packages of the release (one per
# architecture: amd64, arm64, armhf), and its install script, next to the
# Debian packages under the names the release publishes, so that makepkg
# finds them there instead of downloading them. The package installs the
# release's files from its Debian package for the architecture, at Arch
# Linux's paths: the same functional files as every package of the release.
# Needs GNU coreutils.
set -eu

if [ $# -lt 2 ]; then
	echo "usage: $0 OUTDIR DEB..." >&2
	exit 2
fi
out=$1
shift
root=$(cd "$(dirname "$0")/../.." && pwd)
# POLYWAN_PACKAGE_VERSION: another version for the package (the package
# lifecycle test's earlier release, tests/package/lifecycle.sh).
version=${POLYWAN_PACKAGE_VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)}
# The Debian package's version, as the release names its file (GitHub
# would rename a pre-release's ~, so the release writes a dot).
debver=$(printf %s "$version" | sed 's/-/./')-1
# pacman's version: a pre-release sorts before its release, 2.0.0-rc.1 is
# 2.0.0rc1.
pkgver=$(printf %s "$version" | sed 's/-//; s/\([a-z]\)\./\1/g')

mkdir -p "$out"
arches=
sources=
sums=
for deb in "$@"; do
	case $deb in
	*_amd64.deb) debarch=amd64 arch=x86_64 ;;
	*_arm64.deb) debarch=arm64 arch=aarch64 ;;
	*_armhf.deb) debarch=armhf arch=armv7h ;;
	*)
		echo "$0: $deb is not a Debian package of amd64, arm64 or armhf" >&2
		exit 2
		;;
	esac
	name=polywan_${debver}_$debarch.deb
	cp "$deb" "$out/$name"
	sum=$(sha256sum "$out/$name" | cut -d ' ' -f 1)
	arches="$arches '$arch'"
	sources="${sources}source_$arch=(\"\$_release/polywan_\${_debver}_$debarch.deb\")
"
	sums="${sums}sha256sums_$arch=('$sum')
"
done
install -m 0644 "$root/packaging/aur/polywan-bin.install" "$out/polywan-bin.install"

cat >"$out/PKGBUILD" <<EOF
# Maintainer: Alessandro Zarrilli <alessandro@zarrilli.net>
# PolyWAN's release for Arch Linux and its derivatives: the release's
# Debian package for the architecture, its checksum checked, unpacked at
# Arch Linux's paths. The same files as every package of the release: the
# static binary, the systemd unit and sysusers file, the example
# configuration, the man page, the completions, the licences and notices.
pkgname=polywan-bin
_version=$version
_debver=$debver
pkgver=$pkgver
pkgrel=1
pkgdesc='Multi-uplink policy routing daemon for Linux routers'
arch=(${arches# })
url='https://github.com/drsound/polywan'
license=('MIT OR Apache-2.0')
depends=('nftables>=1.0.6' 'systemd')
optdepends=('msmtp: email notifications')
provides=('polywan')
conflicts=('polywan')
# The release's binary as built and attested.
options=('!strip' '!debug')
install=polywan-bin.install
_release=https://github.com/drsound/polywan/releases/download/v\$_version
$sources$sums
package() {
	bsdtar -xf data.tar.xz -C "\$pkgdir"
	cd "\$pkgdir"
	# Debian's own files.
	rm -r usr/share/lintian
	rm usr/share/doc/polywan/changelog.Debian.gz
	# zsh's completions where Arch Linux's zsh reads them.
	mv usr/share/zsh/vendor-completions usr/share/zsh/site-functions
	install -d "usr/share/licenses/\$pkgname"
	mv usr/share/doc/polywan/copyright "usr/share/licenses/\$pkgname/"
	ln -s ../../doc/polywan/THIRD-PARTY-LICENSES.gz "usr/share/licenses/\$pkgname/"
	ln -s ../../doc/polywan/rust-std-copyright.html.gz "usr/share/licenses/\$pkgname/"
}
EOF
