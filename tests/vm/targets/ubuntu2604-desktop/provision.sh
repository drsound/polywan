#!/bin/sh
# Target ubuntu2604-desktop: Ubuntu Desktop from its ISO with the
# installer's default installation (GNOME, NetworkManager configuring the
# lines with wpa_supplicant, systemd-resolved, Firefox as a snap); the
# NetworkManager VPN plugins a user adds (OpenVPN, openconnect; WireGuard is
# native), Tailscale and headscale, Flatpak, the simulated Wi-Fi's access
# point (hostapd, in a provider namespace) and the harness's tools; the
# `.deb`. Tailscale and headscale are installed but off.
set -eu
. "$(dirname "$0")/../common.sh"
first_boot_done
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends curl ca-certificates iproute2 nftables dnsmasq-base ppp pppoe udhcpc iputils-ping conntrack tcpdump kea-dhcp6-server dhcpcd-base msmtp wireguard-tools openvpn jq ethtool util-linux socat hostapd iw \
  network-manager-openvpn network-manager-openvpn-gnome network-manager-openconnect \
  network-manager-openconnect-gnome openconnect ocserv flatpak
# mac80211_hwsim: in linux-modules on Ubuntu 26.04 (no linux-modules-extra).
modinfo mac80211_hwsim >/dev/null
TS_DIST=ubuntu TS_CODENAME=resolute
install -d -m 0755 /etc/apt/keyrings
curl -fsSL "https://pkgs.tailscale.com/stable/$TS_DIST/$TS_CODENAME.noarmor.gpg" -o /etc/apt/keyrings/tailscale.gpg
printf 'deb [signed-by=/etc/apt/keyrings/tailscale.gpg] https://pkgs.tailscale.com/stable/%s %s main\n' "$TS_DIST" "$TS_CODENAME" > /etc/apt/sources.list.d/tailscale.list
apt-get update -q
apt-get install -y -q tailscale
headscale=0.29.4
curl -fsSL -o /tmp/headscale.deb "https://github.com/juanfont/headscale/releases/download/v$headscale/headscale_${headscale}_linux_amd64.deb"
apt-get install -y -q /tmp/headscale.deb
rm -f /tmp/headscale.deb
for u in tailscaled headscale; do systemctl disable --now "$u.service" 2>/dev/null || true; done
harness_services_off
root_login
test_users
persistent_journal
netconsole_loader
no_background_updates
management_network nm
apt-get clean
