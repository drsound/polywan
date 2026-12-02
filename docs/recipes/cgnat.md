# Starlink, 5G and other uplinks behind CGNAT

Satellite and mobile providers, along with some fixed providers, give the router a private IPv4 address, typically from `100.64.0.0/10`, and translate it again in their network through carrier-grade NAT. Their equipment usually acts as a router towards yours, with DHCP. PolyWAN handles such an uplink like any other DHCP uplink; what changes is what the uplink can do.

## What to expect

- **No inbound IPv4.** Connections from the internet cannot reach an address behind the provider's NAT, so port forwarding through this uplink works only if the provider offers it. Inbound IPv6 may work if the provider gives you public IPv6 addresses.
- **Outbound works normally.** PolyWAN masquerades your LAN behind the uplink's private address, and the provider translates it again.
- **Addresses change.** A new DHCP lease, a reboot of the provider's equipment, or a satellite handover can change the uplink's address. With masquerade, connections that used the old address break when it changes; new connections use the new address within a second.
- **Probes work.** ICMP and TCP probes leave through the uplink like any outgoing connection; CGNAT translates their replies back.

## The provider's equipment

Use the provider's equipment as a plain router towards yours. Your router's uplink interface receives its address and default route by DHCP and, where the provider supports IPv6, by Router Advertisements and DHCPv6. If the equipment has a bridge or bypass mode, as Starlink's router does, your router receives the provider's addresses directly, with the same behaviour. Double NAT through the equipment's own router mode also works, at the cost of one more translation.

## Health checks for unstable links

Satellite and mobile links have higher and more variable latency than fixed lines. They also experience brief interruptions, such as satellite handovers and cell changes, that last a few seconds.

With the defaults, an uplink in use goes down after two failed rounds, the second starting 2 s after the start of the first: within about 9 seconds of a silent failure (see [health checks](../how-it-works.md#health-checks)). That is usually right, because an interruption long enough to fail two rounds also breaks connections. For an uplink that should ride out short interruptions, raise `fall`; for high latency, raise `timeout`, keeping `timeout × attempts` below `interval`:

```toml
[[uplink]]
name = "starlink"
description = "Starlink, backup"
interface = "wan1"
# A backup: used only when every priority-1 uplink has failed.
priority = 2

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
nat = "masquerade"

# Allow for the link's latency: 2 s per attempt (2 attempts, 4 s, below the 5 s interval),
# and ride out short interruptions: three failed rounds instead of two.
[uplink.health]
timeout = "2s"
fall = 3
```

These values are a starting point, not a measured recommendation. Watch `polywan events` for transitions and `polywan status` for the measured round-trip times and loss before tuning further.

## A metered backup

A mobile uplink with a data cap is best given a worse priority, in a later tier, so that it is used only when every uplink in the better tier fails:

```toml
[[downlink]]
interface = "lan0"

[[uplink]]
name = "fibre"
interface = "wan0"
priority = 1

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
nat = "masquerade"

# The metered backup, used only when fibre has failed.
[[uplink]]
name = "fwa5g"
description = "5G, metered"
interface = "wan1"
priority = 2

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
nat = "masquerade"
```

Probes for the backup uplink still run while it is idle, at the standby pace (`health.standby_interval`, 60 s by default). With the default targets, that amounts to about 0.5 MB a day for IPv4 and 0.55 MB for IPv6, before link headers and the provider's own overhead. Usage is higher while the fixed line is failing, when the backup is probed every 5 seconds like a line in use; [health checks](../how-it-works.md#health-checks) gives the figures. On a plan billed by the megabyte, configuring fewer targets or a longer `standby_interval` in this uplink's `[uplink.health]` reduces that traffic.

With the default `all_down_policy = "ready"`, if every uplink fails its health checks at once, for example because the probe targets are unreachable, PolyWAN keeps using the best tier rather than switching to the metered uplink.

## What was tested

The test suite validates the configurations on this page against the parser. One of the acceptance suite's three providers is behind carrier-grade NAT: a DHCP server handing out an address from `100.64.0.0/10` behind a NAT. The exact behaviour of each provider's equipment varies, including which addresses it hands out, whether it delegates an IPv6 prefix, and how long its leases last. This behaviour was not tested with real equipment.
