# Recipes

Complete configurations for common setups, each with the operating system's side. Every PolyWAN configuration shown in these pages is validated by the test suite against the parser, and each page says what was tested and what is guidance only.

- [Debian with systemd-networkd](systemd-networkd.md): the drop-in systemd-networkd needs (two settings), with a compatibility table by systemd version.
- [NetworkManager](networkmanager.md): profiles for the uplinks and the LAN, and the routing tables to stay away from.
- [PPPoE](pppoe.md): pppd or NetworkManager for a DSL or fibre line, IPv6 over PPP, MTU and flow offload.
- [Starlink, 5G and other uplinks behind CGNAT](cgnat.md): what changes, health checks for unstable links, a metered backup.
- [Port forwarding](port-forwarding.md): DNAT to LAN servers through every uplink, with a forwarding firewall.
- [IPv6 choices](ipv6.md): masquerade with ULA, no translation, source NAT, lines without their own IPv6 address, Router Advertisements on the uplinks, DHCPv6 servers that ask for unicast.
- [Reverse-path filtering](reverse-path-filtering.md): the IPv4 settings PolyWAN uses, a rule against spoofed LAN addresses, and an nftables filter for IPv6, with what changes on Linux 7.1.
- [Larger setups](larger-setups.md): four uplinks, a DMZ, policies, notifications and metrics.
- [A VPN and the kill switch](vpn.md): WireGuard with wg-quick or NetworkManager, a Tailscale exit node, the local network, a program that bypasses the VPN.
- [A laptop with several connections](laptop.md): host mode with Ethernet, Wi-Fi and a phone's tethering, policies for applications and users.
- [Containers and virtual machines](home-lab.md): Docker, libvirt and Incus bridges as downlinks or in host mode, their NAT, published ports and flow offload.
