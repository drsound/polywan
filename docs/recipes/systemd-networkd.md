# Debian with systemd-networkd

This example uses systemd-networkd on a Debian router to configure two uplinks with DHCP and Router Advertisements, and a LAN. PolyWAN works with any systemd-networkd configuration that leaves PolyWAN's rules and routes alone. That takes one drop-in with two settings.

## Keep systemd-networkd off PolyWAN's rules and routes

By default, systemd-networkd deletes every routing rule and route that its `.network` files do not describe, including PolyWAN's. PolyWAN refuses to start while systemd-networkd runs with that behaviour, and `polywan check-config` reports it ([`networkd_manages_foreign`](../limits.md#networkd_manages_foreign)). Disable this behaviour with a drop-in at `/etc/systemd/networkd.conf.d/polywan.conf`:

```ini
[Network]
ManageForeignRoutingPolicyRules=no
ManageForeignRoutes=no
```

Restart systemd-networkd (`systemctl restart systemd-networkd`) before starting PolyWAN. With the default settings, a restart is itself one of the moments when systemd-networkd deletes foreign rules and routes.

The table below shows what each setting does by systemd version:

| systemd | `ManageForeignRoutingPolicyRules` | `ManageForeignRoutes` | `ManageForeignNextHops` |
|---|---|---|---|
| 246–248 | does not exist | default `yes`: deletes PolyWAN's routes | does not exist |
| 249–255 (Debian 12: 252) | default `yes`: deletes PolyWAN's rules whenever a link is reconfigured | default `yes`: deletes PolyWAN's routes | does not exist |
| 256 and later (Debian 13: 257) | default `yes`: deletes PolyWAN's rules when systemd-networkd restarts and whenever a link is reconfigured | default `yes`: deletes PolyWAN's routes when systemd-networkd restarts | default `yes`: Router Advertisement default routes use nexthop objects |

Set both `ManageForeignRoutingPolicyRules=no` and `ManageForeignRoutes=no` on every version that has them. On versions 246–248, set `ManageForeignRoutes=no`; those versions are older than any distribution with Linux 6.1 and were not tested. The behaviour of the 252 and 257 rows was observed during PolyWAN's development, while the other rows come from systemd's release notes.

`ManageForeignNextHops` needs no change. PolyWAN owns no nexthop objects, and it follows Router Advertisement default routes through the single nexthop objects that systemd-networkd 256 and later creates.

Whenever systemd-networkd runs in PolyWAN's network namespace, PolyWAN reads the effective configuration (`networkd.conf` and its drop-ins in `/etc`, `/run`, `/usr/local/lib` and `/usr/lib`) at startup and in `check-config`.

## The interfaces

Configure the first uplink in `/etc/systemd/network/10-wan0.network`:

```ini
[Match]
Name=wan0

[Network]
DHCP=ipv4
IPv6AcceptRA=yes

[DHCPv4]
RouteMetric=100

[IPv6AcceptRA]
RouteMetric=100
```

Configure the second uplink in `/etc/systemd/network/10-wan1.network` with the same settings, using `Name=wan1` and route metrics of 200. Distinct metrics keep the main table tidy; PolyWAN finds each uplink's default route by its interface, whatever the metric.

systemd-networkd handles Router Advertisements itself, with the kernel's `accept_ra = 0`, so the IPv6 forwarding that PolyWAN enables does not stop it. Its DHCPv4 client sends renewals from the leased address. PolyWAN routes those renewals through the uplink that holds that address, even while no uplink is in the active set.

Configure the LAN in `/etc/systemd/network/20-lan0.network` with a private IPv4 network and a unique local (ULA) IPv6 prefix that systemd-networkd announces to LAN hosts:

```ini
[Match]
Name=lan0

[Network]
Address=192.168.1.1/24
Address=fd00:1::1/64
IPv6SendRA=yes

[IPv6Prefix]
Prefix=fd00:1::/64
```

LAN hosts then receive IPv6 addresses from the ULA prefix, which PolyWAN masquerades behind each uplink's address. A DHCPv4 server for the LAN (`DHCPServer=yes` or another server) is up to you.

## PolyWAN

Configure PolyWAN in `/etc/polywan/config.toml`:

```toml
# The LAN configured above.
[[downlink]]
interface = "lan0"

# wan0, with weight 10: twice the new connections of wan1.
[[uplink]]
name = "fibre"
interface = "wan0"
priority = 1
weight = 10

[uplink.ipv4]
nat = "masquerade"

# The LAN's ULA prefix (fd00:1::/64) is translated to the uplink's address.
[uplink.ipv6]
nat = "masquerade"

# wan1, same priority, weight 5.
[[uplink]]
name = "cable"
interface = "wan1"
priority = 1
weight = 5

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
nat = "masquerade"
```

Then run `polywan check-config` and `systemctl enable --now polywan`.

## What was tested

PolyWAN's rules and routes were observed with these settings through every operation of systemd-networkd 252 (Debian 12) and 257 (Debian 13): restarts, `networkctl reload`, `networkctl reconfigure`, `renew` and `forcerenew`, and links going down and up. With the drop-in above, systemd-networkd deleted none of PolyWAN's rules or routes. The only removals were those the kernel makes itself when an address or a link goes away, which PolyWAN expects and handles.

The acceptance suite checks that PolyWAN refuses to start without the drop-in, starts with it, and follows Router Advertisement routes through nexthop objects as systemd-networkd 257 installs them.
