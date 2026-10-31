#!/bin/sh
# Target debian13-homelab: debian13-server's machine (Debian 13 from the
# netinst ISO, its stock kernel, ifupdown, the harness's tools, the `.deb`)
# as a home-lab host runs it: Docker Engine from Docker's repository with
# its default bridge, a user-defined network named like Home Assistant
# Supervised's (`hassio`), a Compose-style network (`br-…`) and a container
# publishing a port; libvirt with its default NAT network (no guest: a
# case relays a TAP port to a namespace); Incus with its default bridge and
# an Alpine container. Every engine starts at boot, as installed. strongSwan, Tailscale and headscale are installed but off: a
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
# Docker Engine (Docker's documented installation for Debian).
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
printf 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian trixie stable\n' > /etc/apt/sources.list.d/docker.list
apt-get update -q
apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker.service
docker pull -q alpine:3.22
docker pull -q nginx:alpine
docker network create --subnet 172.30.32.0/23 -o com.docker.network.bridge.name=hassio hassio
docker network create homelab
docker run -d -q --restart unless-stopped --name web -p 8080:80 nginx:alpine
docker run -d -q --restart unless-stopped --name observer --network hassio --ip 172.30.32.6 -p 4357:80 nginx:alpine
docker run -d -q --restart unless-stopped --name app --network homelab alpine:3.22 sleep infinity
# libvirt and its default network (NAT on virbr0).
apt-get install -y -q --no-install-recommends libvirt-daemon-system libvirt-clients
virsh net-autostart default
virsh net-start default 2>/dev/null || true
# Incus, its default bridge and one container.
apt-get install -y -q incus
incus admin init --minimal
incus launch -q images:alpine/3.22 c1
incus config set c1 boot.autostart=true
harness_services_off
root_login
test_users
persistent_journal
netconsole_loader
no_background_updates
management_network ifupdown
apt-get clean
