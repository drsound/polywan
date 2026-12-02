# IPv6 choices

Using IPv6 with several providers leaves open a question that IPv4 answers by default: which addresses hosts on the LAN use, and what happens to them when an uplink fails. Each provider usually assigns its own prefix, valid only through its own network. PolyWAN supports three approaches, chosen per path with `nat`, which has no default for IPv6 (see [NAT](../how-it-works.md#nat)).

## Masquerade with a ULA prefix (the usual choice)

The LAN uses a unique local prefix (ULA) from `fd00::/8`, for example `fd00:1::/64`, which never changes. PolyWAN masquerades it behind the address of whichever uplink each connection leaves through. This matches what IPv4 does with private addresses, with the same trade-off. Failover is transparent to hosts, and new connections simply use another uplink. However, hosts are not reachable from the internet at their own addresses, and protocols that embed addresses suffer as they do with IPv4 NAT.

```toml
[[uplink]]
name = "fibre"
interface = "wan0"
priority = 1

[uplink.ipv4]
nat = "masquerade"

# IPv6 from the LAN's ULA prefix, translated to this line's address.
[uplink.ipv6]
nat = "masquerade"
```

Announce the ULA prefix on the LAN with your Router Advertisement daemon (systemd-networkd with `IPv6SendRA=`, radvd, or dnsmasq). Under the default policy of RFC 6724, hosts prefer IPv4 over IPv6 when their only IPv6 address is a ULA. Many will therefore keep using IPv4 for internet destinations, which is harmless.

## No translation

With `nat = "none"`, LAN hosts use public addresses and PolyWAN only routes. This works only when every uplink in use accepts traffic from those addresses, which is rare with several providers:

- a prefix of your own (provider-independent space) announced through every provider;
- a single provider with IPv6 among several uplinks: configure IPv6 only on that uplink, so that IPv6 never leaves through another.

When a connection leaves through one provider with a source address from another provider's prefix, that provider's filtering normally drops it. PolyWAN does not handle several delegated prefixes automatically: it does not announce each prefix to the LAN and withdraw it when its uplink fails.

## Source NAT to a fixed address

With `nat = "snat"`, PolyWAN translates traffic to a static `source` address, for example a stable address on a business line.

## Lines without their own IPv6 address

Some providers assign no IPv6 address to the uplink interface and only delegate a prefix: a block of addresses for your networks, which the router's DHCPv6 client requests. Source NAT to a fixed address is the only way to use such a line. Take an address from the delegated prefix, assign it to the LAN interface, and use it as the path's source with `nat = "snat"`:

```toml
[[uplink]]
name = "cable"
interface = "wan1"
priority = 1

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
# An address of the delegated prefix, assigned to the LAN interface:
# IPv6 leaving through this line is translated to it.
source = "2001:db8:20:1::1"
nat = "snat"
```

The path is ready only while that address is present on the router. Requesting and assigning the delegated prefix is the job of your DHCPv6 client or network manager.

## Router Advertisements on the uplinks

On a router (a configuration with downlinks), PolyWAN enables IPv6 forwarding. A forwarding Linux system ignores Router Advertisements on interfaces with the kernel's default `accept_ra = 1`. Uplinks configured by the kernel's own SLAAC (ifupdown's `inet6 auto`, or no network manager at all) therefore need `accept_ra = 2`, for example in `/etc/sysctl.d/90-uplinks.conf`:

```text
net.ipv6.conf.wan0.accept_ra = 2
net.ipv6.conf.wan1.accept_ra = 2
```

For interfaces created later, such as PPP links, set `net.ipv6.conf.default.accept_ra = 2` instead (see [PPPoE](pppoe.md)). systemd-networkd and NetworkManager process Router Advertisements themselves with `accept_ra = 0` and require no changes.

PolyWAN never changes `accept_ra`. Both `check-config` and the daemon warn about every uplink with `gateway = "auto"` where `accept_ra = 1` would leave it without a default route.

## DHCPv6 servers with the Server Unicast option

When a provider's DHCPv6 server tells clients to send their requests by unicast, some clients can fail to acquire or renew their addresses and prefixes through PolyWAN. The cases, the affected clients and the remedies are covered in [troubleshooting](../troubleshooting.md#dhcp-leases-not-renewed-or-not-acquired).

## What was tested

The test suite validates the configurations on this page against the parser. The acceptance suite configures its IPv6 uplinks through kernel SLAAC with `accept_ra = 2`, including over PPP, and masquerades its LAN prefix behind every uplink.
