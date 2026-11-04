#!/bin/sh
# Target alma10: AlmaLinux 10 (a RHEL 10 derivative) from its boot ISO with
# the Server environment, SELinux enforcing under the default policy,
# firewalld, NetworkManager configuring the lines, as shipped; the
# harness's tools (EPEL for those RHEL lacks); the `.rpm`. The lines'
# PPPoE is NetworkManager's (its PPP plugin, AppStream). RHEL 10 and EPEL
# 10 have no rp-pppoe: the fixture's PPPoE server (provider C, a harness
# tool) is built from Fedora's source archive, checked, into /usr/local,
# and the compiler removed again.
set -eu
. "$(dirname "$0")/../common.sh"
first_boot_done
dnf -y -q install epel-release
dnf -y -q install NetworkManager-ppp iproute nftables dnsmasq ppp busybox iputils conntrack-tools tcpdump kea dhcpcd msmtp wireguard-tools openvpn jq ethtool util-linux socat
ln -sf "$(command -v busybox)" /usr/local/sbin/udhcpc
rp_pppoe() {
  v=4.0 sum=faebe543988b1ffacd4d9bf55a3ec21f3a541f9232ba6c7b6fa0e8103d6c2b7b1c358e7f7bc8f99bebb24b2f7bdcc2f46ba1ef4c23e6dd34062f8f28114e7aea
  d=$(mktemp -d)
  curl -fsSL -o "$d/rp-pppoe.tar.gz" "https://src.fedoraproject.org/repo/pkgs/rp-pppoe/rp-pppoe-$v.tar.gz/sha512/$sum/rp-pppoe-$v.tar.gz"
  echo "$sum  $d/rp-pppoe.tar.gz" | sha512sum -c --quiet
  tar -xzf "$d/rp-pppoe.tar.gz" -C "$d"
  # The missing build tools in a transaction of their own, undone after
  # the build.
  missing=$(for p in gcc make; do rpm -q --quiet "$p" || echo "$p"; done)
  [ -z "$missing" ] || dnf -y -q install $missing
  (cd "$d/rp-pppoe-$v/src" && ./configure -q --prefix=/usr/local >/dev/null && make -s pppoe pppoe-server)
  install -m 755 "$d/rp-pppoe-$v/src/pppoe" "$d/rp-pppoe-$v/src/pppoe-server" /usr/local/sbin/
  [ -z "$missing" ] || dnf -y -q history undo last
  rm -rf "$d"
}
[ -x /usr/local/sbin/pppoe-server ] || rp_pppoe
[ "$(getenforce)" = Enforcing ] || { echo "SELinux is not enforcing" >&2; exit 1; }
harness_services_off
root_login
test_users
persistent_journal
netconsole_loader
no_background_updates
management_network nm
dnf -q clean all
