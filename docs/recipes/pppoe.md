# PPPoE

This recipe covers a DSL or fibre line that needs a PPPoE session from the router alongside other uplinks. pppd establishes the session and creates a PPP interface. PolyWAN follows that interface by name, including when pppd recreates it after a reconnection.

## pppd

The peer file `/etc/ppp/peers/dsl` configures a PPPoE session over the Ethernet interface `wan2` (the modem's port) and always names the resulting PPP interface `ppp0`:

```text
plugin pppoe.so
nic-wan2
user "customer@provider.example"
noauth
unit 0
noipdefault
nodefaultroute
+ipv6
persist
maxfail 0
holdoff 5
mtu 1492
mru 1492
lcp-echo-interval 10
lcp-echo-failure 3
```

The password goes in `/etc/ppp/chap-secrets` (or `pap-secrets`), readable only by root:

```text
"customer@provider.example" * "SECRET"
```

Start the session with `pon dsl`, or start it at boot from `/etc/network/interfaces` (`auto dsl` / `iface dsl inet ppp` / `provider dsl`) or a systemd unit of your own.

- `noauth`: the router authenticates itself to the provider with the password in `chap-secrets`, without asking the provider to authenticate itself, which providers normally do not do. Without this option, pppd demands that authentication whenever the router already has a default route, as it does through the other uplinks, and the session never comes up.
- `unit 0` names the interface `ppp0`, so that it continues to match PolyWAN's configuration across reconnections. Another PPP link on the router takes another unit number.
- `nodefaultroute`: PolyWAN needs no default route for IPv4 over a point-to-point link because it routes through `ppp0` directly. pppd's `defaultroute` is harmless if you want a default route for the router's own use when PolyWAN is stopped.
- `persist`, `maxfail 0` and `holdoff` make pppd reconnect indefinitely. `lcp-echo-interval` and `lcp-echo-failure` make it detect a dead session in about 30 seconds, though PolyWAN's probes usually notice it first and take the uplink out of use.
- Debian 12's pppd (2.4.9) also accepts `plugin rp-pppoe.so`; `pppoe.so` is the name since pppd 2.5.

## IPv6 over PPP

With `+ipv6`, pppd negotiates link-local addresses. The provider then sends Router Advertisements over the link, and the kernel must process them to configure an address and the default route. Because PolyWAN enables IPv6 forwarding on a router, the kernel ignores Router Advertisements on interfaces with the default `accept_ra = 1`; see [Router Advertisements on the uplinks](ipv6.md#router-advertisements-on-the-uplinks). Since `ppp0` is created anew at each connection, the setting must be the default for new interfaces. Set it in `/etc/sysctl.d/90-ppp-ra.conf`:

```text
net.ipv6.conf.default.accept_ra = 2
```

This setting applies to every interface created afterwards, which is normally what a router wants on its uplinks. Interfaces where a network manager configures IPv6 with `accept_ra = 0` are unaffected. PolyWAN's IPv6 path on `ppp0` becomes ready once the provider's router has announced itself, with its link-local address as the gateway.

## With NetworkManager

Where NetworkManager manages the router's interfaces, it starts and restarts pppd itself. Because the profile holds the password, `/etc/NetworkManager/system-connections/dsl.nmconnection` must be owned by root with mode 0600. The profile below targets the modem's port by its hardware address, `02:00:5E:10:00:01`:

```ini
[connection]
id=dsl
type=pppoe
autoconnect=true

# The Ethernet device itself, found by its hardware address whatever its
# name. No pppoe.parent: the session replaces whatever else the device ran
# (a desktop's automatic DHCP connection, whose failure would take a
# session on top of it down).
[ethernet]
mac-address=02:00:5E:10:00:01

[pppoe]
username=customer@provider.example
password=SECRET

[ipv4]
method=auto
# Higher than the other lines' metrics: the session's default route is
# then not the one the router itself prefers while PolyWAN is stopped.
route-metric=300

[ipv6]
method=auto
# Needed when the file is written by hand: without it, NetworkManager
# 1.54 and 1.56 configure no IPv6 address on the PPP link.
addr-gen-mode=default
route-metric=300
```

Load and activate the profile with `nmcli connection reload` followed by `nmcli connection up dsl`. Alternatively, `nmcli connection add type pppoe ifname wan2 con-name dsl username customer@provider.example password SECRET` creates a similar profile that finds the Ethernet device by name instead of hardware address and writes `addr-gen-mode` itself.

When this is the only PPP link, NetworkManager names the PPP interface `ppp0`, matching the name used in PolyWAN's configuration below. NetworkManager also handles Router Advertisements on the interface, so the `accept_ra` setting above is not needed. See also the [NetworkManager recipe](networkmanager.md).

## PolyWAN

This configuration adds the PPPoE line as a third uplink, used only while both Ethernet uplinks are unusable:

```toml
# The LAN.
[[downlink]]
interface = "lan0"

# wan0 and wan1 share the preferred priority.
[[uplink]]
name = "fibre"
interface = "wan0"
priority = 1

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
nat = "masquerade"

[[uplink]]
name = "cable"
interface = "wan1"
priority = 1

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
nat = "masquerade"

# The PPPoE line, used only while wan0 and wan1 are unusable.
[[uplink]]
name = "dsl"
interface = "ppp0"
priority = 2

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
nat = "masquerade"
```

The uplink's interface is `ppp0`, not `wan2`: the Ethernet interface under the session carries no IP traffic of its own and is neither an uplink nor a downlink.

## MTU

A PPPoE session has an MTU of 1492. Path MTU discovery works through PolyWAN: the ICMP errors that report a smaller MTU belong to their connection and follow its uplink. Many routers also clamp the TCP maximum segment size of connections through the PPPoE link, which avoids depending on those ICMP errors. That is the firewall's job and was not part of PolyWAN's tests:

```text
table inet mss {
	chain forward {
		type filter hook forward priority mangle; policy accept;
		oifname "ppp0" tcp flags syn tcp option maxseg size set rt mtu
	}
}
```

## Flow offload

With [flow offload](../flow-offload.md#flow-offload) in effect (`routing.flow_offload = "auto"`, the default), PolyWAN accelerates the line's established connections once it knows the Ethernet device under the session, which the kernel does not report. In the pppd example above, PolyWAN reads that device from the line's pppd options (`plugin pppoe.so` and `nic-wan2` in `/etc/ppp/peers/dsl`). A line managed by NetworkManager is identified through NetworkManager instead. The daemon's log confirms this:

```text
ppp0: a PPPoE line over wan2, as its pppd's options say
```

`polywan status --json` also shows the uplink's `offload` as `eligible`. After editing the line's options, restart the connection (`poff dsl`, then `pon dsl`), because PolyWAN does not trust options files changed after pppd started.

On Linux 6.19 to 7.0, including Ubuntu 26.04's kernel, the line is not accelerated, with the reason `kernel_pppoe`. Those kernels send accelerated PPPoE packets without the provider's hardware address, so the line's connections take the normal path. From Linux 7.1, the line is accelerated. [PPPoE lines](../flow-offload.md#pppoe-lines) lists the cases PolyWAN cannot identify.

## What was tested

The acceptance suite runs a PPPoE uplink with pppd (`plugin pppoe.so`, `unit 0`, `noipdefault`, `+ipv6`, `persist`, MTU 1492) against an rp-pppoe server on Debian 12, Debian 13 and Ubuntu 26.04, using kernel SLAAC through `net.ipv6.conf.default.accept_ra = 2`. The tests cover IPv4 and IPv6 over the session, a path joining and leaving a multi-member active set, reconnections that recreate `ppp0`, ICMP errors and path MTU discovery through the 1492-byte link. In the suite, pppd's `ip-up` script also installs a default route through `ppp0`, as `defaultroute` would.

With flow offload on, a Raspberry Pi 4 (Linux 6.18) and a laptop (Linux 7.3.4) routed two PPPoE lines (one over an 802.1Q VLAN) and a third line on real network cards over gigabit links, against a provider's PPPoE server on another computer. In both address families, every connection was accelerated and no frame had a bad checksum. When the provider ended a session under traffic, no frame with that session's number left after its end, and new connections went to the other lines at once. The line had a new session with a new address about 3 s later and carried traffic again once its probes confirmed it, about 13 s after the session ended.

The NetworkManager profile above, with the test's own address and credentials, runs on Ubuntu 26.04 (NetworkManager 1.54.3), Fedora 44 (1.56.1) and Arch Linux (1.58.1) virtual machines, carrying the router's traffic over three uplinks.
