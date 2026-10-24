#!/bin/sh
# Target debian12-k6127: Debian 12 from the netinst ISO (standard system
# utilities and an SSH server), booting Linux 6.1.27 (Debian 12.0's kernel,
# from snapshot.debian.org), below PLAT-6's 6.1.32 boundary, with nftables
# 1.0.6: the minimum platform under a real boot; router profile, ifupdown
# configuring the lines; the `.deb`.
set -eu
. "$(dirname "$0")/../common.sh"
if [ "${1:-}" = post ]; then
  # Booted into 6.1.27: the installer's newer kernel goes, the boundary
  # kernel stays the only one.
  export DEBIAN_FRONTEND=noninteractive
  [ "$(uname -r)" = 6.1.0-9-amd64 ] || { echo "not on 6.1.27" >&2; exit 1; }
  apt-get purge -y -q linux-image-amd64 $(dpkg-query -W -f '${Package}\n' 'linux-image-6.1.0-*-amd64' | grep -v '^linux-image-6.1.0-9-amd64$')
  update-grub
  exit 0
fi
first_boot_done
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends curl ca-certificates python3 iproute2 nftables dnsmasq-base ppp pppoe udhcpc iputils-ping conntrack tcpdump kea-dhcp6-server isc-dhcp-client msmtp wireguard-tools openvpn jq ethtool util-linux socat hostapd iw
# The boundary kernel, by its snapshot's file hash (the archive no longer has it).
pkg=linux-image-6.1.0-9-amd64 ver=6.1.27-1
hash=$(curl -fsSL "https://snapshot.debian.org/mr/binary/$pkg/$ver/binfiles?fileinfo=1" |
  python3 -c 'import json,sys; d=json.load(sys.stdin); print([r["hash"] for r in d["result"] if r["architecture"]=="amd64"][0])')
curl -fsSL -o /tmp/kernel.deb "https://snapshot.debian.org/file/$hash"
apt-get install -y -q /tmp/kernel.deb
rm -f /tmp/kernel.deb
# Boot it by default (GRUB's submenu entry names the version).
root=$(grub-probe --target=fs_uuid /)
sed -i "s/^GRUB_DEFAULT=.*/GRUB_DEFAULT=\"gnulinux-advanced-$root>gnulinux-6.1.0-9-amd64-advanced-$root\"/" /etc/default/grub
update-grub
harness_services_off
root_login
test_users
persistent_journal
netconsole_loader
no_background_updates
management_network ifupdown
apt-get clean
