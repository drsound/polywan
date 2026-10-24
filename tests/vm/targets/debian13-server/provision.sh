#!/bin/sh
# Target debian13-server: Debian 13 as a router administrator installs it
# from the netinst ISO (standard system utilities and an SSH server), its
# stock kernel, ifupdown configuring the lines; strongSwan for IPsec on an
# uplink, Tailscale and headscale (a subnet router), the harness's tools;
# the `.deb`. strongSwan, Tailscale and headscale are installed but off: a
# case starts what it exercises. No `udhcpc` in PATH (BusyBox's client is
# run as `busybox udhcpc`): ifupdown runs the first DHCP client it finds in
# PATH, and a `udhcpc` would take the lines from the installer's dhcpcd
# (one default route for all DHCP uplinks, `metric` ignored).
set -eu
. "$(dirname "$0")/../common.sh"
first_boot_done
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends curl ca-certificates iproute2 nftables dnsmasq-base ppp pppoe busybox iputils-ping conntrack tcpdump kea-dhcp6-server dhcpcd-base msmtp wireguard-tools openvpn jq ethtool util-linux socat hostapd iw strongswan-swanctl charon-systemd
TS_DIST=debian TS_CODENAME=trixie
install -d -m 0755 /etc/apt/keyrings
curl -fsSL "https://pkgs.tailscale.com/stable/$TS_DIST/$TS_CODENAME.noarmor.gpg" -o /etc/apt/keyrings/tailscale.gpg
printf 'deb [signed-by=/etc/apt/keyrings/tailscale.gpg] https://pkgs.tailscale.com/stable/%s %s main\n' "$TS_DIST" "$TS_CODENAME" > /etc/apt/sources.list.d/tailscale.list
apt-get update -q
apt-get install -y -q tailscale
headscale=0.29.4
curl -fsSL -o /tmp/headscale.deb "https://github.com/juanfont/headscale/releases/download/v$headscale/headscale_${headscale}_linux_amd64.deb"
apt-get install -y -q /tmp/headscale.deb
rm -f /tmp/headscale.deb
for u in tailscaled headscale strongswan; do systemctl disable --now "$u.service" 2>/dev/null || true; done
harness_services_off
root_login
test_users
persistent_journal
netconsole_loader
no_background_updates
management_network ifupdown
apt-get clean
