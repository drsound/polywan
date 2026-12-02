# Recipes

These pages provide complete configurations for common setups, including the operating system side for each. The test suite validates every PolyWAN configuration shown here against the parser. Each page states what was tested and what is guidance only.

- [Debian with systemd-networkd](systemd-networkd.md): the two settings that systemd-networkd needs in a drop-in, and a compatibility table by systemd version.
- [NetworkManager](networkmanager.md): profiles for the uplinks and the LAN, and the routing tables to avoid.
- [PPPoE](pppoe.md): pppd or NetworkManager for a DSL or fibre line, IPv6 over PPP, MTU and flow offload.
- [Starlink, 5G and other uplinks behind CGNAT](cgnat.md): what changes, health checks for unstable links and a metered backup.
- [Port forwarding](port-forwarding.md): DNAT to LAN servers through every uplink, with a forwarding firewall.
- [IPv6 choices](ipv6.md): masquerade with ULA, no translation and source NAT; lines without their own IPv6 address, Router Advertisements on the uplinks and DHCPv6 servers that ask for unicast.
- [Reverse-path filtering](reverse-path-filtering.md): the IPv4 settings PolyWAN uses, a rule against spoofed LAN addresses and an nftables filter for IPv6, including what changes on Linux 7.1.
- [Larger setups](larger-setups.md): four uplinks, a DMZ, policies, notifications and metrics.
- [A VPN and the kill switch](vpn.md): WireGuard with wg-quick or NetworkManager, a Tailscale exit node, the local network and a program that bypasses the VPN.
- [A laptop with several connections](laptop.md): host mode with Ethernet, Wi-Fi and phone tethering, along with policies for applications and users.
- [Containers and virtual machines](home-lab.md): Docker, libvirt and Incus bridges as downlinks or in host mode, covering their NAT, published ports and flow offload.
