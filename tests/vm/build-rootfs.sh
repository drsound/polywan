#!/bin/sh
# Builds the Debian 12 root filesystem used to run the namespace suite on the
# minimum supported platform (SPEC.md PLAT-1, PLAT-2): Linux 6.1 and
# nftables 1.0.6, booted with virtme-ng by run-suite.sh.
#
# Usage: sudo tests/vm/build-rootfs.sh DEST
# Needs mmdebstrap (and debian-archive-keyring on non-Debian hosts). DEBIAN_MIRROR overrides http://deb.debian.org/debian.
set -eu

dest=${1:?usage: build-rootfs.sh DEST}
mirror=${DEBIAN_MIRROR:-http://deb.debian.org/debian}
security=${DEBIAN_SECURITY_MIRROR:-http://security.debian.org/debian-security}

# Test tools of the harness, plus "mount" which virtme-ng's guest init needs,
# and netbase, which a Debian installation has (nftables recommends it, and
# nft 1.0.6 resolves names such as ipv6-icmp through its /etc/protocols).
# The DHCPv6 client of AS-44 is ISC dhclient here, dhcpcd elsewhere. The
# topology sets offloads with ethtool; iptables (its nft variant), bpftool and
# python3 serve the kernel tests and scenarios that read rules, pinned
# programs or sockets; host (bind9-host) asks the DNS of the overlay
# scenarios; systemd brings systemd-networkd and its account (AS-92's
# networkd_manages_foreign) and journalctl (AS-101's report), not as PID 1.
packages="linux-image-amd64,mount,kmod,procps,netbase,iproute2,ethtool,nftables,iptables,bpftool,python3,bind9-host,systemd,dnsmasq-base,ppp,pppoe,udhcpc,iputils-ping,iputils-arping,conntrack,tcpdump,kea-dhcp6-server,isc-dhcp-client,wireguard-tools,openvpn"

# Hosts that are not Debian (for example Ubuntu CI runners) need the Debian
# archive keyring to verify the suite.
keyring=
[ -f /usr/share/keyrings/debian-archive-keyring.gpg ] && keyring=--keyring=/usr/share/keyrings/debian-archive-keyring.gpg

mmdebstrap --variant=apt --include="$packages" $keyring \
  --dpkgopt='path-exclude=/usr/share/doc/*' --dpkgopt='path-exclude=/usr/share/man/*' \
  bookworm "$dest" \
  "deb $mirror bookworm main" \
  "deb $mirror bookworm-updates main" \
  "deb $security bookworm-security main"

kernel=$(ls "$dest"/boot/vmlinuz-* | sort -V | tail -n 1)
echo "kernel: $kernel"
chroot "$dest" nft --version

# Tailscale and headscale, not packaged by Debian: the release files,
# checked against their SHA-256 (never copied unchecked from this host).
sh "$(dirname "$0")/../ci/install-tailscale.sh" "$dest/usr/local/bin"
