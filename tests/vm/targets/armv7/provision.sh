#!/bin/sh
# Target armv7: Debian 13 armhf as a router administrator sets it up
# (standard system utilities and an SSH server), Debian's generic LPAE
# kernel, ifupdown configuring the lines; the harness's tools; the armhf
# `.deb`. Runs once inside the emulated machine that build-image.sh boots
# with temporary internet access through QEMU's user network, whose host
# address is the driving host's management address (10.98.0.1), as on the
# other targets. The management NIC is QEMU's user network with the
# targets' management MAC and address; the four NIC pairs (QEMU's NICs
# joined by UDP, crates/testbed/src/machine/qemu.rs) are absent during
# provisioning.
# No netconsole (QEMU's user network reaches no collector; the serial
# console is the pre-SSH log) and no test users.
set -eu
. "$(dirname "$0")/../common.sh"
first_boot_done
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends curl ca-certificates iproute2 nftables dnsmasq-base ppp pppoe busybox iputils-ping conntrack tcpdump kea-dhcp6-server dhcpcd-base msmtp wireguard-tools openvpn jq ethtool util-linux socat
harness_services_off
persistent_journal
no_background_updates
management_network ifupdown
# build-image.sh's provisioning stanza (the gateway to the internet) goes:
# from the next boot on, management only.
rm -f /etc/network/interfaces.d/00-polywan-provision
apt-get clean
