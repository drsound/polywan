#!/bin/sh
# Target fedora44-workstation: Fedora Workstation (the Workstation
# environment from the Everything netinstall ISO, Fedora's automated path),
# SELinux enforcing under the default policy, firewalld with the
# FedoraWorkstation zone, NetworkManager configuring the lines,
# systemd-resolved, as shipped; the harness's tools, the simulated Wi-Fi's
# module (kernel-modules-internal, installed by the kickstart) and access
# point (hostapd); a Flatpak application (Neovim); the `.rpm`.
set -eu
. "$(dirname "$0")/../common.sh"
first_boot_done
dnf -y -q install iproute nftables dnsmasq ppp rp-pppoe busybox iputils conntrack-tools tcpdump kea dhcpcd msmtp wireguard-tools openvpn jq ethtool util-linux socat hostapd iw
ln -sf "$(command -v busybox)" /usr/local/sbin/udhcpc
modinfo mac80211_hwsim >/dev/null
[ "$(getenforce)" = Enforcing ] || { echo "SELinux is not enforcing" >&2; exit 1; }
# The graphical login, as Fedora Workstation's own installer leaves it: the
# kickstart's text install set multi-user.target.
systemctl set-default graphical.target
# A Flatpak application for the applications and following cells (AS-91,
# AS-99): Neovim from Flathub, a terminal program that runs without a
# display (`flatpak run` puts it in app-flatpak-io.neovim.nvim-PID.scope).
flatpak remote-add --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak remote-modify --no-filter --enable flathub
flatpak install -y --noninteractive flathub io.neovim.nvim
harness_services_off
root_login
test_users
persistent_journal
netconsole_loader
no_background_updates
management_network nm
dnf -q clean all
