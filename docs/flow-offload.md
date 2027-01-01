# Flow offload and UDP recovery

This page describes how PolyWAN accelerates forwarded connections with the kernel's flowtable, what that changes, and how it ends the UDP flows of a failed line. The [configuration reference](configuration.md#flow-offload) lists the keys, with `routing.udp_recovery` under [routing](configuration.md#routing); [limits and compatibility](limits.md#flow-offload) lists the kernels and interfaces each needs.

## Flow offload

Flow offload lets the kernel forward the packets of established connections through a software flowtable instead of the whole forwarding path, which saves processor time on a router that forwards a lot of traffic. With `routing.flow_offload = "auto"`, which is the default (see [configuration](configuration.md#flow-offload)), PolyWAN installs its own flowtable in its table. It accelerates established TCP and UDP connections between a downlink and an uplink, or between two downlinks, while they keep the line, the filtering and the address translation they had on the normal path.

PolyWAN uses software offload only and never asks network cards to offload traffic (`flags offload`). Flow offload works only in managed firewall mode, on a router with downlinks, and on a kernel that has the fixes it relies on (see [limits and compatibility](limits.md#flow-offload)). In external mode it stays off with a note in the status, and in host mode there is nothing to accelerate.

`polywan status --details` shows the offload state: `active`, `suspended` with every reason, `inactive` with the reason, or `removal_failed`. While the engine runs, `polywan status --json` shows in `uplinks[].offload` and `downlinks[].offload` whether each uplink and downlink can be accelerated and why not. The [troubleshooting](troubleshooting.md#a-line-or-a-downlink-is-not-accelerated) page explains each reason.

**Which connections.** A connection is accelerated only after an established packet of it has passed every forward chain, including your own, and has left the router in each direction through the interfaces the flowtable will use. PolyWAN's admission rule is the last rule of the forward hook, and the rules that record that evidence run after every NAT chain. A connection that your firewall drops, in either direction, is therefore never accelerated.

The following traffic is also never accelerated:

- the router's own traffic and PolyWAN's probes;
- connections through an interface that is not eligible (see below), including a VPN or an overlay;
- connections with a conntrack helper;
- connections in a conntrack zone other than the default;
- connections protected by IPsec (see [IPsec](#ipsec-and-flow-offload));
- UDP flows whose data travel only in the reply direction.

When a rule in your ruleset or in another program's ruleset needs to see every packet of established connections, PolyWAN suspends offload by itself with `"auto"` (see [flow offload is suspended](troubleshooting.md#flow-offload-is-suspended)). Keep other programs' flowtables off these interfaces; see [`foreign_flowtable`](limits.md#foreign_flowtable) for the diagnosis and the remedy.

### Interfaces that can be accelerated

Offload accelerates plain Ethernet and Wi-Fi devices, bridges whose ports are such devices or TAP devices (those of virtual machines), 802.1Q VLANs over plain Ethernet, and kernel-mode PPPoE over plain Ethernet or over such a VLAN. PolyWAN lists the whole stack of each interface in its flowtable: the ports of a bridge, the Ethernet device of a VLAN, and the Ethernet device of a PPPoE line (and its VLAN). Everything else works as it is on the normal path: bonds, VLANs over a bridge, stacked VLANs, 802.1ad VLANs, VRF devices, macvlan, ports of DSA switches, tunnels, WireGuard, Tailscale and other VPN interfaces. Setting `offload = false` on an `[[uplink]]` or a `[[downlink]]` keeps that interface on the normal path, for example a bridge whose clients move between ports all the time.

**Bridges that filter VLANs.** A VLAN-aware bridge is eligible on every kernel when its ports send the bridge's own VLAN untagged, as Proxmox VE's VLAN-aware bridges and Incus's bridges do. That VLAN is the bridge's default VLAN (the PVID), which is the VLAN of the traffic PolyWAN routes; trunking other VLANs tagged on the same ports changes nothing. A port that sends the bridge's own VLAN tagged needs Linux 6.19 or later. Earlier kernels would send the accelerated packets out of that port without the tag, into another network, so the bridge is not eligible there (`kernel_tagged_vlan`, naming the port and the VLAN) until the kernel is updated or the port sends that VLAN untagged. When PolyWAN cannot know the bridge's own VLAN, any VLAN that a port sends tagged makes the bridge ineligible before Linux 6.19, for the same reason. PolyWAN reads the bridge's VLANs from the kernel and reads them again at every change, and each change returns the bridge's accelerated connections to the normal path.

### PPPoE lines

The kernel does not expose which Ethernet device a PPP device runs over, yet offload must list that device. PolyWAN therefore identifies it from the program that started the line, in this order:

1. **NetworkManager**: PolyWAN looks for an active PPPoE connection whose interface is the PPP device and uses the connection's parent device, as applied, as the Ethernet device.
2. **pppd**: PolyWAN locates the line's pppd process through the pid file that pppd writes for the device (`ppp0.pid` in `/run` or `/run/pppd`, depending on pppd's version and the distribution, or `/run/pppdppp0.pid` for pppd 2.5.0, the version of RHEL 10 and its derivatives) or through the file of its `linkname` option (`ppp-NAME.pid` in the same places). PolyWAN checks that the process is a pppd started no later than the file was written, and reads its options as pppd read them: `/etc/ppp/options`, the `~/.ppprc` of the account that started it, its command line, and the files named by its `call` option (in `/etc/ppp/peers`) and its `file` option. The line is recognised as PPPoE when those options load the kernel-mode PPPoE plugin (`pppoe.so` or `rp-pppoe.so`) on a device that `/proc/net/pppoe` lists for a session. This is how lines started with `pon NAME`, from `/etc/network/interfaces` (`provider NAME`), or by a systemd unit running `pppd call NAME` are identified.

PolyWAN identifies the device again at every change to its link, its addresses, or NetworkManager's connections, so that a pid file written late is still found. Whenever a PPP device's identification changes, the daemon logs the result at the info level, stating the source:

```text
ppp0: a PPPoE line over wan2, as NetworkManager's connection says
ppp0: a PPPoE line over wan2, as its pppd's options say
ppp0: a PPP link other than kernel-mode PPPoE
ppp0: a PPP link neither NetworkManager nor a pppd process identifies
```

A NetworkManager line can show the last message for a moment before NetworkManager's connection is active. A line identified as another kind of PPP link (a serial line, L2TP, PPTP, or PPPoE run by a user-mode client through `pty`) is not eligible, with the reason `ppp_not_pppoe`. A line that neither source identifies is not eligible with `ppp_unidentified`, whose remedy is: "To accelerate this line, start its PPPoE connection with NetworkManager, or with pppd and its kernel-mode PPPoE plugin, with the options on pppd's command line or in a file of /etc/ppp/peers, and restart the connection after editing them." Identification is best effort, and a PPPoE line stays unidentified in the following cases:

- pppd's options use a plugin or an option that PolyWAN does not recognise, or name a file it cannot read, or a file that pppd read changed after pppd started (restart the connection after editing its options).
- The Ethernet device is named in `~/.ppprc`, or the line relies on pppd's default terminal set in `/etc/ppp/options`. The packaged unit hides home directories from PolyWAN (`ProtectHome=`), so PolyWAN cannot tell what `~/.ppprc` changes; options on pppd's command line or in a file of `/etc/ppp/peers` come after `~/.ppprc` and are always read.
- The PPP device was renamed after pppd started.
- `/proc/net/pppoe` cannot be read, or lists more sessions than PolyWAN reads (about 1 500): any local account can open PPPoE sessions, so PolyWAN keeps the sessions it last read and logs a warning once. A session that another account opens on a plain Ethernet device or a VLAN also adds that device to the flowtable's devices.
- The system clock was set after the line came up (a router without a real-time clock, before its first time synchronisation) and PolyWAN first started in that boot after the clock was set. PolyWAN compares the pid file's time with the process's start time through the clock offsets it has seen during the boot; restarting the line or the machine identifies it again.

On Linux 6.19 to 7.0 (including Ubuntu 26.04's kernel), the kernel sends a PPPoE line's accelerated packets with an empty destination hardware address, which the provider's equipment discards. On those kernels, an identified PPPoE line is not eligible, with the reason `kernel_pppoe`, and its connections take the normal path while the rest of offload is unaffected. Linux 7.1 has the fix, and kernels before 6.19 are not affected.

### Returning connections to the normal path

An accelerated connection keeps the route, the next hop's hardware address and the address translation it had when it was admitted. Whenever a change could route or filter it differently, PolyWAN returns every accelerated connection to the normal path once (a retirement). Each connection is accelerated again once its packets have passed in both directions anew.

PolyWAN triggers a retirement on its own changes (reloads, policy and selection changes, path withdrawals, the kill switch, UDP recovery and `reset-udp-flows`), on every route, rule or nexthop change made by other software in any table (including a Router Advertisement route that expires), on every change to the nftables ruleset by other software, and on every change to IPsec policies and security associations (including rekeys). It also retires when a neighbour's hardware address changes or a bridge's client moves to another port, on link changes in an eligible interface's stack (its state, master, MTU, address, name or VLAN settings), at startup, and after lost notifications. Events arriving within 20 ms are handled together. The status counts retirements by cause (`offload.retirements`); with `"auto"`, more than 60 retirements in 30 s suspend offload (`offload_retirement_storm`), since they cost more than offload saves.

A forwarded connection thus moves between the two paths, as often as changes require:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
    new(["New eligible forwarded connection"]) --> normal
    normal["<b>Normal path</b><br/>every packet passes PolyWAN's marks,<br/>the routing, every forward chain and the NAT"]
    fast["<b>Accelerated</b><br/>its packets go through the flowtable, with<br/>the route and the NAT it had when admitted"]
    normal -- "<b>admission</b><br/>its next packet in the<br/>original direction, after<br/>established packets passed<br/>both ways on this pair<br/>of interfaces" --> fast
    fast -- "<b>retirement</b><br/>a change could route<br/>or filter it differently" --> normal
    classDef pw fill:#dbeafe,stroke:#2563eb,color:#111827
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#111827
    class normal pw
    class fast ok
```

What this means for connections:

- **The routing interval.** After a change that requires a retirement, connections that are already accelerated may keep following their previous route until the first step of the retirement is applied; new connections are not affected. The [benchmark study](../spikes/s8b-offload-benchmark/README.md) measured the interval from the end of another program's route insertion to the last packet on the previous route on a Raspberry Pi 4 (Linux 6.18, nftables 1.1.3) with 1 000 accelerated connections and background load: for IPv6, the median was 69 ms, the 99th percentile 176 ms and the maximum 413 ms; for IPv4, in 300 attempts, no packet took the previous route after the insertion returned. Measuring the release candidate again on the same board, with 300 attempts per family, gave the same result for IPv4 and a similar median with a shorter tail for IPv6. In production, add up to 20 ms while PolyWAN gathers events, and more when a retirement or another change to PolyWAN's table is already running. The interval depends on the hardware, the number of connections and the load; there is no fixed maximum.
- Connections that only receive are not accelerated again after a retirement; sparse ones are accelerated again at their next exchange in both directions.
- **UDP on kernels before 6.14.** Each retirement, and every other removal of the flowtable (a suspension, a stop, `cleanup` or `remove-offload`), leaves an accelerated UDP connection's conntrack entry alive for only `net.netfilter.nf_conntrack_udp_timeout_stream` minus `net.netfilter.nf_flowtable_udp_timeout`: 90 s of silence with the defaults instead of 120 s, renewed by its next packet. A UDP connection silent for longer loses its entry, its line and its address translation. PolyWAN suspends offload when these settings leave less than 60 s (`offload_udp_timeout`).
- A new connection that reuses the exact addresses and ports of one that ended less than 30 s earlier, through the same interfaces, inherits that connection's evidence until the next retirement.
- A change affecting offload alone (a suspension or its end, an interface becoming eligible or ineligible, or a changed ruleset whose inspection holds the objects back) replaces only offload's objects. The rest of PolyWAN's table stays in place, keeping the kill switch's unread record of blocked destinations and the counters that the status shows.

### A kernel defect and its workaround

Every supported kernel, up to at least Linux 7.3-rc7, has a defect: after a route change, a connection admitted into a new flowtable while the old one still exists loses its conntrack offload flag when the old flowtable is destroyed, and stays accelerated without it. Conntrack then no longer extends the connection's entry, which expires about one day after admission while traffic continues, and the router forgets the connection's line and address translation. Before Linux 6.14, the same teardown also shortens the entry's timeout, so a UDP flow loses its entry about 90 s later with the default timeouts.

PolyWAN works around this defect by retiring in two steps, each in its own run of `nft`: the first removes the flowtable, returning every accelerated connection to the normal path, and the second creates it again, so that the new flowtable never exists alongside the old one. Two rare cases remain, with the same consequence for the affected connection (its entry expires while it is still in use):

- a connection that the kernel ends after about 30 s of silence, right before a route change, is ended a second time in the same flowtable, which clears the flag of its successor with the same addresses and ports;
- another program deletes PolyWAN's table through a netfilter socket that it keeps open, and that socket is released only after PolyWAN's next change.

The count of accelerated connections in the status (`offload.flowtable.connections`) reads the offload flag, so any connection hit by the defect is not counted and the count is approximate.

### What offload changes for you

- A rule in your ruleset that drops a whole direction of established connections applies to accelerated connections from the retirement that its installation causes, normally within a few tens of milliseconds. A rule that acts on some packets of established connections (rate limits, quotas, TCP flags or packet lengths) suspends offload while it is in place; see [flow offload is suspended](troubleshooting.md#flow-offload-is-suspended), which also states the two accepted residuals: rules that match only TCP SYN packets, and drops of IPv6 packets with a type 0 routing header.
- Counters and logging in other tables miss accelerated packets. The flowtable's own counters are shown in the status (`offload.flowtable`; packets and bytes with `net.netfilter.nf_conntrack_acct = 1`).
- Accelerated TCP connections are tracked with relaxed window checking for the rest of their lifetime, including after a retirement.
- Connections with a conntrack helper (FTP, SIP) are never accelerated.
- The kill switch keeps its full guarantee: accelerated connections were admitted only after passing it in both directions, and every change to it triggers a retirement.
- On a bridge downlink, the flowtable sends packets towards a client directly to its port. A client that changes its hardware address or moves to another port recovers through the retirement triggered by the neighbour or forwarding-database notification; on networks where this happens all the time, set `offload = false` on that interface. Because accelerated frames skip the bridge's learning, the client's forwarding entry can age out while its connections run: PolyWAN keeps the last port of each address after its entry ages out, and frames from other hosts to that client are flooded until the bridge learns it again. PolyWAN follows up to 16 384 addresses of each kind (neighbours and forwarding entries) on the eligible interfaces; beyond that it warns with `offload_neighbour_overflow`.
- From Linux 6.19, accelerated traffic does not keep a client's hardware address in the kernel's neighbour table. When the table has 128 entries or more in a family (`net.ipv4.neigh.default.gc_thresh1` and its IPv6 counterpart), the kernel removes the address of a client whose only traffic is accelerated about once a minute. PolyWAN asks the kernel to resolve it again at once for the addresses that accelerated connections use and, while any connection is accelerated, for the gateways of the routes; the others leave the table as usual. An address that does not answer is asked for again every few seconds while a connection needs it, as on the normal path. Packets sent in between are lost: usually a few milliseconds of them, more with hundreds of thousands of tracked connections. TCP sends them again, after a pause that stayed under a second in PolyWAN's tests.
- PolyWAN records the evidence of each connection in sets of 16 384 entries per interface, family, protocol and direction. A full set leaves new connections on the normal path, drops nothing, and warns with `offload_evidence_pressure` when the condition lasts.
- Fragments, path MTU signalling and IPv6 extension headers take the normal path; the signal of a smaller path MTU reaches the sender of an accelerated connection.
- Static source NAT (`nat = "snat"`) works with offload: accelerated connections leave with the static address, translated exactly as without offload.
- Connections protected by IPsec are never accelerated; see the next section.

### IPsec and flow offload

PolyWAN never accelerates a connection whose packets the kernel routes into an IPsec policy, in either direction, regardless of what installed the policies (strongSwan, libreswan or `ip xfrm`): its admission and evidence rules both require that the packet is not routed into IPsec. If accelerated, such a connection would let through a cleartext packet spoofed as the protected peer, and with translation before IPsec (policies that name the uplink's address) the flowtable would send the connection in cleartext. Other connections on the same line are accelerated as usual. Every change to IPsec policies and security associations, including rekeys, triggers a retirement (counted as `ipsec`), so that evidence recorded before a tunnel came up cannot admit its connections.

PolyWAN learns of those changes from the kernel's IPsec netlink interface (the `xfrm_user` module). On a kernel without it, where policies are set through the older PF_KEY interface (racoon or strongSwan's `kernel-pfkey` plugin), no change is noticed, and a connection accelerated before a tunnel came up keeps its cleartext path until another retirement or until it ends. PolyWAN warns about this with `offload_ipsec_unfollowed` in the status and in `check-config` while the kernel has PF_KEY loaded (`/proc/net/pfkey` exists) and no `xfrm_user`. In that case, make `xfrm_user` available (load it, or install the package that provides it) and restart PolyWAN, or set `flow_offload = "off"`; if nothing uses PF_KEY, unload it (`modprobe -r af_key`) and the warning ends at the next full reconciliation. What remains:

- A tunnel that comes up while a connection to its networks is accelerated lets that connection's packets through in cleartext until the retirement caused by its policies (the routing interval above).
- With policies written by hand that protect only packets arriving from the peer (which IKE daemons never install), PolyWAN looks at where packets are routed, so such a connection is accelerated; its packets towards the peer leave unprotected, as the policies say, and its accelerated packets from the peer skip the policy check.

strongSwan's own routing rule, which PolyWAN warns about, is described in [rules of other tools](how-it-works.md#rules-of-other-tools).

### Stopping, crashes and other service managers

At every stop, PolyWAN attempts to remove the flowtable and its admission and evidence rules, whatever `on_shutdown` keeps. A successful removal returns accelerated connections to the normal path, so nothing is accelerated while PolyWAN is not there to retire. If the removal fails, offload objects can remain, and both the packaged post-exit helper and the next start attempt the removal again. After any exit of the daemon, including a crash or SIGKILL, the packaged unit runs `polywan remove-offload` (`ExecStopPost=`), which applies the removal that PolyWAN prepared at startup in its runtime directory; when that fails, the unit ends in the failed state.

Empty offload chains and sets, which accelerate nothing, may remain until the next start replaces them. `remove-offload` does nothing while another PolyWAN process holds the instance lock (`/run/polywan/lock`): a running daemon owns its flowtable, and when another command holds the lock after the daemon exits, the next start attempts to remove what is left. A kernel panic or a power loss leaves nothing behind.

Under another service manager (see [installation](installation.md#without-systemd)), run `polywan remove-offload` as root after every exit of `polywan run`, whatever its exit status, before starting it again. Otherwise, the flowtable of a daemon that crashed keeps accelerating connections along routes and filtering that nothing updates any more.

Right after a start, the status can show offload as `active` a moment before the flowtable is installed: `active` means that offload is allowed, and connections are accelerated once the objects are in place. When the kernel refuses PolyWAN's table with the offload objects but accepts it without them, PolyWAN keeps the table without them and suspends offload (`offload_install_failed`). When the table fails by itself (`apply_failed`), PolyWAN retries it without the offload objects until it applies, then offers them again.

## UDP recovery

UDP has no end that a client notices: a call, a game or a QUIC session pinned to a line that fails keeps sending into it. With `routing.udp_recovery = true` (the default) on a router with downlinks, PolyWAN ends forwarded UDP flows pinned to a failed path when another line can carry them. Each flow's next packet is then classified as a new connection and routed again. UDP recovery never touches TCP, inbound connections or the router's own traffic, including a WireGuard overlay's transport, which WireGuard moves by itself at its next handshake.

Here, a call from a device behind the router follows the balancing and is pinned to a line whose probes fail while another line in the active set can carry it:

```mermaid
sequenceDiagram
    participant D as LAN device
    participant R as Router
    participant A as Line A
    participant B as Line B
    D->>R: UDP flow (a call, a game)
    R->>A: pinned to line A
    Note over A: line A fails
    D->>R: keeps sending
    R-xA: still pinned to line A
    Note over R: A is still down at least 15 s<br/>after the failure, and B can carry it:<br/>PolyWAN ends the flow
    D->>R: next packet
    R->>B: a new connection, pinned to line B
```

**When.** Recovery runs when a path went `down` because its probes failed or it lost readiness (carrier, address or gateway) and is still `down` 15 s later. It also runs when a path was `down` for a quality gate, then failed a probe round or lost readiness, and is still `down` 15 s later. A quality gate alone never triggers recovery, and a probe that answers again while the path stays `down` does not restart the 15 s period. PolyWAN first waits until its own route and table updates are applied. A path that recovers within those 15 s loses nothing. While the path stays down, any change in the healthy lines or in the default stage (described below) causes PolyWAN to evaluate the path again at once. A reload that removes an uplink, or a family on one, counts as a failure of that path, which PolyWAN evaluates as soon as the reload is applied.

**Which flows.** PolyWAN judges each flow by how it was classified when it started, using labels in its conntrack entry rather than the current configuration. A flow is ended if one of the lines its policy allowed is healthy. It is also ended if it reached the default stage (unmatched traffic, or a policy with `last_resort = "default"` or `fallback = "balance"`) and the default stage, as installed, now provides a usable path other than the failed one.

The default stage is checked in its order: first, a portal-login window's line; then overlays that together cover the whole family (overlays covering only part of the family make the default stage unusable here); then a VPN default, which also makes the default stage unusable here; with the kill switch on, nothing else; and otherwise a healthy line of the active set. During a portal-login window with the kill switch on, a flow that fell through to the default stage without a line is ended when the window's line is healthy. Its next packet starts again like any new flow in the window, through that line, for the flow's whole life. When every line of the family is down, nothing is ended. The status (`udp_recovery`) reports that recovery is in effect and that it is a best-effort reselection.

**Effects.** The next packet of an ended flow may leave with another address and port, although PolyWAN's masquerade keeps the port when it is free. On IPv6 without NAT, the client's address belongs to the failed line's prefix, which another provider generally does not route, so such IPv6 flows recover only with NAT. If the main table routes a destination through the failed line (a static route or a route pushed by a DHCP server), the flow comes back to that line; such flows are counted by `polywan_udp_recovery_reselected_total`. A probe that fails while the line is working (a false positive) ends working flows, which then start again through another line.

**Not recovered.** PolyWAN does not end flows with a conntrack helper (the kernel's SIP and FTP helpers) or the connections they expect. It warns (`sip_helper`) when a SIP helper may apply to forwarded traffic; turn the helper off unless a device needs it.

Flows that started before PolyWAN's label rules were in place (before PolyWAN started or before `udp_recovery` was turned on) carry no labels. When their line fails, the status counts them (`udp_unlabelled_flows`) and names `polywan reset-udp-flows`, which ends them once. Flows from interfaces that are not downlinks, such as the bridge of a container engine or a hypervisor left undeclared, are routed by PolyWAN but also carry no labels. When their line fails, the status counts them by interface (`udp_undeclared_flows`) and asks you to declare those interfaces as downlinks.

On Linux 6.1.0 to 6.1.31, every 6.2 release and 6.3.0 to 6.3.5, the kernel refuses to end an accelerated (offloaded) flow, which on those kernels can only come from another program's flowtable. PolyWAN counts each such flow and tries again at the next evaluation.

**Limits.** An evaluation reads the conntrack table once per failed line, and its counts are per entry read. An entry that the kernel returns twice while its table is resized can be counted twice. A flow that is ended and started again with the same identity in between can be ended once more. Turning recovery off stops every deletion at the next batch. A batch already sent, containing at most a few hundred entries, completes. With `udp_recovery = false`, IPv6 flows can stay on an uplink that lost its address: their new connections are translated to another interface's address and remain pinned.

Each evaluation emits the event `udp_flows_recovered` with its counts (examined, deleted, ended meanwhile, refused, failed) and adds them to the `polywan_udp_recovery_*` metrics.
