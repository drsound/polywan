#!/bin/sh
# Target ubuntu2604-server: Ubuntu Server from the live-server ISO with the installer's
# defaults (LVM, OpenSSH, ufw inactive, snapd), netplan with
# systemd-networkd and systemd-resolved configuring the lines, as Ubuntu
# ships; the harness's tools; the `.deb`.
set -eu
. "$(dirname "$0")/../common.sh"
first_boot_done
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends iproute2 nftables dnsmasq-base ppp pppoe udhcpc iputils-ping conntrack tcpdump kea-dhcp6-server dhcpcd-base msmtp wireguard-tools openvpn jq ethtool util-linux socat hostapd iw
harness_services_off
root_login
test_users
persistent_journal
netconsole_loader
no_background_updates
management_network netplan
apt-get clean
