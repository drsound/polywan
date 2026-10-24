#!/bin/sh
# Target omarchy: the real Omarchy, installed unattended from its official
# ISO (manual "Unattended installs"), left as Omarchy ships it:
# NetworkManager configures the lines, its firewall (incoming closed but
# LocalSend's port, SSH opened with rate limiting by the install) and its
# locked-down Docker stay on, uwsm and Hyprland, Omarchy's kernel. Added
# only what the harness needs to run (its tools, the management
# connection, two more test users, the netconsole loader); the AUR package.
set -eu
. "$(dirname "$0")/../common.sh"
# Omarchy's supported full update first (never a partial upgrade). It runs
# as the installing user (ftr) and calls sudo itself, which would ask for the
# password: passwordless for the update only (its keepalive's `sudo -v`
# asks unless verifypw=any, since ftr's own rule keeps the password).
trap 'rm -f /etc/sudoers.d/zz-vmlevel-update' EXIT
printf 'Defaults:ftr verifypw=any\nftr ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/zz-vmlevel-update
chmod 440 /etc/sudoers.d/zz-vmlevel-update
runuser -l ftr -c 'omarchy-update -y </dev/null'
rm /etc/sudoers.d/zz-vmlevel-update
pacman -S --noconfirm --needed hostapd iw iproute2 nftables dnsmasq ppp rp-pppoe busybox iputils \
  conntrack-tools tcpdump kea dhcpcd msmtp wireguard-tools openvpn jq ethtool util-linux socat
ln -sf "$(command -v busybox)" /usr/local/sbin/udhcpc

harness_services_off
root_login
test_users
persistent_journal
netconsole_loader
management_network nm
pacman -Scc --noconfirm >/dev/null
