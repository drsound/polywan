# Containers and virtual machines

A machine with two or more lines that also runs containers or virtual machines, such as a home server with Docker, libvirt or Incus, or a Proxmox VE host. Their engines create bridges (`docker0`, a Compose network's `br-…`, `virbr0`, `incusbr0`, `vmbr0`) and translate their guests' traffic themselves; PolyWAN routes it over the lines like any other.

## Router or host

Two ways work, and they differ in what PolyWAN does for the guests' traffic.

**With a LAN, or with the bridges declared**: the machine is a router (any `[[downlink]]` makes it one). Declare as downlinks the bridges whose guests should be treated like the LAN: their traffic can then be chosen by forwarded policies, translated by PolyWAN, moved by [UDP recovery](../flow-offload.md#udp-recovery) when its line fails, and accelerated by [flow offload](../flow-offload.md#flow-offload):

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

A bridge that is not declared is still routed over the lines, balanced and kept on the line each connection started on, but its UDP flows are not moved when their line fails: the status counts them by interface ([`udp_undeclared_flows`](../limits.md#udp_undeclared_flows)) and names the bridges to declare. Bridges whose name the engine chooses each time (Docker Compose's `br-…`) cannot be declared by name: give the network a fixed bridge name in its definition (Docker's `com.docker.network.bridge.name` option) if it needs to be a downlink.

**Without any downlink** (host mode): PolyWAN routes the guests' traffic like the machine's own, and their engine translates it. It is balanced over the lines, keeps its line and follows the kill switch; forwarded policies, UDP recovery and flow offload do not apply. See [host mode](../configuration.md#host-mode).

## Docker's forward policy

Docker sets the policy of iptables' `FORWARD` chain to `drop` when it enables forwarding itself, which stops the LAN's traffic through the router: allow it in Docker's `DOCKER-USER` chain and set Docker's `ip-forward-no-drop`, as [`forwarding_blocked`](../limits.md#forwarding_blocked) explains; the status shows that finding meanwhile.

## NAT

Docker, libvirt and Incus translate their own networks' traffic with `masquerade`, to the address of the line it leaves through, as PolyWAN's `masquerade` does: whichever of the two translates a connection, the address is the same, and PolyWAN says nothing about it. When PolyWAN's setting would give another outcome (`snat` to another address, or `nat = "none"`), which translation applies depends on the order of the NAT chains ([`nat_priority`](../configuration.md#firewall)), and `check-config` warns, naming the networks and what to change ([`foreign_nat`](../limits.md#foreign_nat)).

## Published ports

Ports that Docker publishes (`-p 8080:80`) answer through each line, in both families: the replies leave through the line the connection arrived on, as for the router's own services. Forwarding a port to a virtual machine works as for a LAN server: see [port forwarding](port-forwarding.md).

## Flow offload

Docker's bridges, libvirt's networks and the bridges of virtual machines' TAP devices can be accelerated. Bridges that filter VLANs, as Incus's and Proxmox VE's VLAN-aware bridges do, can be accelerated when their ports send the bridge's own VLAN untagged, which is how those engines set them up; see [bridges that filter VLANs](../flow-offload.md#interfaces-that-can-be-accelerated). A bridge you do not want accelerated takes `offload = false` on its `[[downlink]]`.

## Bridge filtering

Where the bridge passes its traffic through the firewall (`br_netfilter`, which Kubernetes distributions and Proxmox VE's firewall load), traffic between two guests of the same bridge stays on the bridge: PolyWAN does not mark it and it reaches no line. The guests' traffic to the internet is routed as above.

## What was tested

A Debian 13 virtual machine with two lines and a LAN, running Docker 29.9.2 (its default bridge, a Compose network and a Home Assistant Supervised network), libvirt with its default network and Incus 6.0.4 with its default bridge: the guests' connections left through both lines in both families, with only the LAN declared, with every bridge declared and in host mode; published ports answered through each line; Docker's and libvirt's bridges were accelerated; with `br_netfilter` loaded, guest-to-guest traffic passed and their internet traffic was balanced. Incus's VLAN-filtering bridge was measured in a namespace test with the same kernel path. Proxmox VE itself was not tested.
