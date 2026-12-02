# Containers and virtual machines

This page covers a machine with two or more lines that also runs containers or virtual machines, such as a home server with Docker, libvirt or Incus, or a Proxmox VE host. Their engines create bridges (`docker0`, `br-…` for a Compose network, `virbr0`, `incusbr0`, `vmbr0`) and translate guest traffic themselves. PolyWAN routes that traffic over the lines like any other.

## Router or host

Two setups work, and they differ in what PolyWAN does for guest traffic.

**With a LAN, or with the bridges declared**: the machine is a router, because any `[[downlink]]` makes it one. Declare as downlinks the bridges whose guests should be treated like the LAN. Their traffic can then be chosen by forwarded policies, translated by PolyWAN, moved by [UDP recovery](../flow-offload.md#udp-recovery) when its line fails, and accelerated by [flow offload](../flow-offload.md#flow-offload):

```toml
# The LAN.
[[downlink]]
interface = "lan0"

# Docker's default bridge and libvirt's default network.
[[downlink]]
interface = "docker0"

[[downlink]]
interface = "virbr0"

[[uplink]]
name = "fibre"
interface = "wan0"
priority = 1

[uplink.ipv4]
nat = "masquerade"

[[uplink]]
name = "backup"
interface = "wan1"
priority = 2

[uplink.ipv4]
nat = "masquerade"
```

Traffic from an undeclared bridge is still routed and balanced over the lines, and each connection stays on the line it started on. However, its UDP flows are not moved when their line fails. The status counts these flows by interface ([`udp_undeclared_flows`](../limits.md#udp_undeclared_flows)) and names the bridges to declare.

Bridges whose name the engine chooses each time, such as Docker Compose's `br-…`, cannot be declared by name. If the network needs to be a downlink, give it a fixed bridge name in its definition (Docker's `com.docker.network.bridge.name` option).

**Without any downlink** (host mode): PolyWAN routes traffic from the guests like the machine's own, and their engine translates it. That traffic is balanced over the lines, keeps its line and follows the kill switch. Forwarded policies, UDP recovery and flow offload do not apply. See [host mode](../configuration.md#host-mode).

## Docker's forward policy

When Docker enables forwarding itself, it sets the policy of the iptables `FORWARD` chain to `drop`, which stops LAN traffic from passing through the router. Allow that traffic in Docker's `DOCKER-USER` chain and set Docker's `ip-forward-no-drop`, as [`forwarding_blocked`](../limits.md#forwarding_blocked) explains. Meanwhile, the status shows that finding.

## NAT

Docker, libvirt and Incus translate traffic from their own networks with `masquerade`, to the address of the line it leaves through, just as PolyWAN's `masquerade` does. Whichever of the two translates a connection, the address is the same, and PolyWAN says nothing about it.

When PolyWAN's setting would give another outcome (`snat` to another address, or `nat = "none"`), the order of the NAT chains determines which translation applies ([`nat_priority`](../configuration.md#firewall)). In that case, `check-config` warns, naming the networks and what to change ([`foreign_nat`](../limits.md#foreign_nat)).

## Published ports

Ports that Docker publishes (`-p 8080:80`) answer through each line in both families. Replies leave through the line the connection arrived on, as they do for the router's own services. Forwarding a port to a virtual machine works in the same way as for a LAN server; see [port forwarding](port-forwarding.md).

## Flow offload

Flow offload can accelerate Docker bridges, libvirt networks and bridges for virtual machine TAP devices. Bridges that filter VLANs, as the VLAN-aware bridges in Incus and Proxmox VE do, can be accelerated when their ports send the bridge's own VLAN untagged. Those engines set them up that way; see [bridges that filter VLANs](../flow-offload.md#interfaces-that-can-be-accelerated). To exclude a bridge from acceleration, set `offload = false` on its `[[downlink]]`.

## Bridge filtering

Where a bridge passes its traffic through the firewall (`br_netfilter`, which Kubernetes distributions and the Proxmox VE firewall load), traffic between two guests on the same bridge stays on the bridge. PolyWAN does not mark it, and it reaches no line. Traffic from the guests to the internet is routed as described above.

## What was tested

The tested environment was a Debian 13 virtual machine with two lines and a LAN, running Docker 29.9.2 (its default bridge, a Compose network and a Home Assistant Supervised network), libvirt with its default network and Incus 6.0.4 with its default bridge.

On that machine, guest connections left through both lines in both families across three configurations: with only the LAN declared, with every bridge declared and in host mode. Published ports answered through each line, and the Docker and libvirt bridges were accelerated. With `br_netfilter` loaded, guest-to-guest traffic passed and internet traffic from the guests was balanced.

Incus's VLAN-filtering bridge was measured in a namespace test with the same kernel path. Proxmox VE itself was not tested.
