# Limits and compatibility

What PolyWAN does not do, or does only under conditions, with the remedy where one exists. The codes that `polywan status` and `check-config` report are explained in [troubleshooting](troubleshooting.md).

## Flow offload

How offload works is in [how it works](how-it-works.md#flow-offload), its setting in [configuration](configuration.md#flow-offload).

### Kernels

| Kernel | What happens | Remedy |
|---|---|---|
| Before 6.1.56 within 6.1, every 6.2.y to 6.4.y, before 6.5.6 within 6.5 | Offload is `inactive` with the reason `kernel`, in every mode: these kernels lack nf_tables fixes that offload relies on. | Update the kernel to 6.1.56 or later within 6.1, 6.5.6 or later within 6.5, or any release from 6.6. |
| Distribution kernels whose name hides the upstream release | PolyWAN reads the upstream release from `/proc/version_signature` (Ubuntu), then from the `Debian x.y.z` part of the kernel's version string (Debian's `6.1.0-54-amd64` is 6.1.190), then from the release name. Kernels that keep an earlier release number while carrying later fixes, such as openSUSE Leap 15.6's `6.4.0-150600.*`, stay below the floor. | A kernel whose release is 6.6 or later. |
| Before 6.14 | Each retirement, and every removal of the flowtable, leaves an accelerated UDP connection 90 s of silence with the default timeouts instead of 120 s; with `"auto"`, offload is suspended when the two UDP timeouts leave less than 60 s (`offload_udp_timeout`). See [returning connections to the normal path](how-it-works.md#returning-connections-to-the-normal-path). | Keep `net.netfilter.nf_conntrack_udp_timeout_stream` at least 60 s above `net.netfilter.nf_flowtable_udp_timeout` (the defaults, 120 s and 30 s, do). |
| Before 6.14 | A retirement can end the connection tracking of a TCP connection that is closing at that moment, once both sides have sent their FIN: on 6.1 any connection that closed in about the previous second and still waits for its last acknowledgement, on 6.6 and 6.12 only one whose closing packets cross the retirement itself. The connection's remaining packets, usually the last acknowledgement or a repeated FIN, are then invalid: they take the normal routing without the connection's path, and with NAT those from the internet are not translated back and reach the router itself, whose TCP stack answers with a reset. Usually only the end of the connection changes: the remote side ends it with that reset instead of the acknowledgement. Data still waiting to be repeated at that moment, for example after a loss just before the close, is lost with the reset. | Usually none. Where that loss matters, a kernel from 6.14, which keeps such a connection's tracking, or `flow_offload = "off"`. |
| Before 6.19 | A VLAN-aware bridge with a port that sends the bridge's own VLAN tagged is not eligible (`kernel_tagged_vlan`): the kernel would send the accelerated packets out of that port without the tag. Bridges whose ports send their own VLAN untagged, as Proxmox VE's VLAN-aware bridges and Incus's bridges do, are eligible on every kernel. | A kernel from 6.19, or the bridge's own VLAN untagged on that port. |
| 6.19 to 7.0, Ubuntu 26.04's kernel among them | A PPPoE line is not eligible (`kernel_pppoe`): the kernel sends its accelerated packets with an empty destination hardware address, which the provider discards. | Linux 7.1 or later. |
| 6.1.0 to 6.1.31, every 6.2.y, 6.3.0 to 6.3.5 | The kernel refuses to delete an accelerated conntrack entry. PolyWAN's own offload is inactive on these kernels, so such entries can only come from another program's flowtable; UDP recovery and `reset-udp-flows` count them as refused and try again. | A kernel at or above offload's floor. |
| Every supported kernel, up to at least 7.3-rc7 | A defect can make a connection accelerated again after a route change lose its conntrack entry about a day later; PolyWAN avoids it by retiring in two steps, and two rare paths remain. See [a kernel defect and its workaround](how-it-works.md#a-kernel-defect-and-its-workaround). | None needed; the status's count of accelerated connections is approximate. |

### Interfaces

- Bonds, VLANs over a bridge, stacked VLANs, 802.1ad VLANs, VRF devices, macvlan, ports of DSA switches, tunnels and VPN interfaces are never accelerated (`unsupported_device`); their traffic takes the normal path. See [interfaces that can be accelerated](how-it-works.md#interfaces-that-can-be-accelerated).
- PPPoE run by a user-mode client, and PPP links that are not PPPoE, are never accelerated (`ppp_not_pppoe`).
- A kernel-mode PPPoE line is accelerated only when PolyWAN can tell which Ethernet device it runs over, from NetworkManager or from the line's pppd (`ppp_unidentified` otherwise). It cannot for options it does not know or cannot read (`~/.ppprc` under the packaged unit included), for options files changed after pppd started, for a PPP device renamed after pppd started, and after a clock step that happened before PolyWAN first started in that boot. See [PPPoE lines](how-it-works.md#pppoe-lines). Remedy: start the line with NetworkManager, or with pppd and its options on the command line or in `/etc/ppp/peers`, and restart it after editing them.
- To identify a line, PolyWAN reads, as root, the options files of its pppd, the `~/.ppprc` of the account that started it included, also when that file is a link to another file; what it reads shows only in whether the line is identified.
- On a bridge whose clients change their hardware address or port very often, each change returns accelerated connections to the normal path; set `offload = false` on that interface. Beyond 16 384 addresses of each kind on the eligible interfaces, every new address does the same (`offload_neighbour_overflow`).

### Connections

- Accelerated packets skip the firewall's rules after a connection's first packets: rules that act on some packets of established connections suspend offload with `"auto"` (see [flow offload is suspended](troubleshooting.md#flow-offload-is-suspended)). Two kinds are deliberately not reported: rules that match only TCP SYN packets, which a SYN arriving on an already accelerated connection skips, and drops of IPv6 packets with a type 0 routing header (RH0), which an already accelerated connection's RH0 packets skip.
- Counters and logging in other tables miss accelerated packets; accelerated TCP connections are tracked with relaxed window checking for the rest of their life.
- After a change that moves connections, those already accelerated may keep their previous route for a short interval (median 69 ms, maximum 413 ms measured on a Raspberry Pi 4 with 1 000 connections); see [the routing interval](how-it-works.md#returning-connections-to-the-normal-path).
- A new connection that reuses the exact addresses and ports of one that ended less than 30 s earlier inherits its evidence until the next retirement.
- Connections with a conntrack helper, UDP flows whose data travel only in the reply direction, fragments, path MTU signalling and IPv6 extension headers take the normal path. After a retirement, connections that only receive never return to the shortcut.
- A full evidence set (16 384 entries per interface, family, protocol and direction) leaves new connections on the normal path (`offload_evidence_pressure`).

### IPsec

- Connections that IPsec protects are never accelerated; other connections on the same line are.
- Without the kernel's `xfrm_user` module, with IPsec policies set through PF_KEY (racoon, strongSwan's `kernel-pfkey` plugin), PolyWAN does not notice a tunnel coming up: a connection accelerated before it keeps its cleartext path until another retirement or until it ends. PolyWAN warns with `offload_ipsec_unfollowed` while PF_KEY is loaded and `xfrm_user` is not available. Make `xfrm_user` available and restart PolyWAN, or set `flow_offload = "off"`. See [IPsec and flow offload](how-it-works.md#ipsec-and-flow-offload).
- A tunnel that comes up while a connection to its networks is accelerated lets that connection's packets through in cleartext until the retirement that its policies cause.
- Policies written by hand that protect only the packets arriving from the peer (IKE daemons never install them) do not keep their connections off the shortcut, whose accelerated packets from the peer then skip the policy check.
- strongSwan's routing rule at priority 220 is reported as a rule before PolyWAN's (`foreign_rule_before_range`); `charon.routing_table = 0` removes it. See [IPsec and flow offload](how-it-works.md#ipsec-and-flow-offload).

### Starting and stopping

- After any exit of the daemon, `polywan remove-offload` must run, which the packaged unit does; under another service manager, run it yourself after every exit (see [stopping, crashes and other service managers](how-it-works.md#stopping-crashes-and-other-service-managers)). It does nothing while another PolyWAN process holds the instance lock; the next start then removes what is left. A kernel panic or a power loss leaves nothing behind.
- Empty offload chains and sets may remain after `remove-offload` until the next start; they accelerate nothing.
- Right after a start, the status can show offload `active` a moment before the flowtable is installed.
- Offload needs the managed firewall mode and at least one downlink: in external mode and in host mode it is `inactive`.

## Kill switch

How the kill switch works is in [how it works](how-it-works.md#the-kill-switch).

- A program on the router that binds its socket by name to an interface that is not a line (`SO_BINDTODEVICE`, `ping -I usb0`) still sends IPv4 through it, kill switch or not: the kernel treats a bound IPv4 lookup that finds no route as a destination on that interface's link. Bound IPv6 traffic is blocked.
- In a family no line enables, a cached IPv6 route to one destination (a path MTU exception or a redirect) under the default route of an interface that is not a line gets past the kill switch's rules for that destination. PolyWAN deletes them when the kill switch is installed and at each full reconciliation; one created meanwhile by traffic allowed to use that route (a declared overlay's transport, another program's rule before priority 32500) lasts until the next deletion, and none is deleted while PolyWAN is stopped. One the kernel cannot delete (it hangs under a default route that is not the first of its kind, a kernel limitation) is not used by ordinary traffic unless those default routes are multipath, only by programs bound to that interface, until it expires.

## Groups

How local policies select services and slices is in [services and slices](how-it-works.md#services-and-slices), programs in [the launcher](how-it-works.md#programs-the-launcher), and applications in [applications](how-it-works.md#applications).

- Groups need cgroup v2 (the only hierarchy at `/sys/fs/cgroup`), the kernel's BPF support, and the `bpf` system call and `CAP_BPF` in the unit's sandbox, which the packaged unit grants (`SystemCallFilter=@system-service bpf`, `CapabilityBoundingSet=` with `CAP_BPF`). Without them, PolyWAN reports `groups_unavailable` with what is missing; a terminal policy on a slice then makes startup exit with status 78.
- **Raspberry Pi OS**: groups are unavailable. The BPF loader this release uses (aya 0.14.0) misreads Raspberry Pi OS's kernel version (its Debian epoch, `1:6.12…`) as a kernel older than 5.7, which cannot pin the links PolyWAN needs; PolyWAN detects it and reports `groups_unavailable`, saying that the loader of this release cannot create pinnable links there. Kernels whose version carries no such epoch are not affected.
- Groups selected by `unit` need the system message bus (`dbus` or `dbus-broker`); without it they are unavailable, with the remedy: install and enable D-Bus, then restart PolyWAN.
- A registered service's handshake covers what runs after it: earlier `ExecStartPre=` lines of the service and sockets that systemd creates for it (socket activation) are not covered, and neither are the older sockets of processes that the service's `KillMode=` kept from an earlier run.
- A service attached while running (`attached_in_place`) keeps its older sockets unmarked until it restarts; with a terminal policy, restart it to have every connection follow it.
- A registered service with `Restart=` that is kept from starting while PolyWAN is down can use up its start limit; start it again once PolyWAN runs.
- The services that `polywan.service` is ordered after, and the message bus's own services, cannot be registered; for systemd-resolved, use `user = "systemd-resolve"`. A cycle that only the running system shows, or a refused configuration left on disk, can still reach a boot, where systemd breaks it by dropping a job.
- `unit` selects system services and slices, not the units of a user's own manager (`systemctl --user`).
- A slice that contains `polywan.service` cannot be selected: PolyWAN's own connections would follow its policies. `check-config`, startup and `reload` refuse it when the system manager answers them in time; otherwise PolyWAN leaves it unattached and reports `config_invalid` in the status.
- `polywan launch` needs the user's session message bus (`dbus-user-session` on Debian and Ubuntu servers) and a user manager; a launched program ends with the user manager when its user logs out of the last session, unless lingering is on (`loginctl enable-linger USER`).
- A launched program's group does not cover sockets it inherits, processes that leave its scope through `uwsm-app` or `systemd-run --scope`, a program's own `SO_MARK`, a single-instance program that hands the launch to an instance already running outside the group, or name lookups through systemd-resolved (they follow the resolver's classification, also under a terminal policy).
- `polywan attach NAME --pid PID` marks the new sockets of the whole control group, not only PID, and never its existing sockets; pooled connections keep their path. A running Chromium-based browser needs both of its control groups attached.
- A launched program that moves to a scope of its own (Chromium, Electron programs, Snap and Flatpak applications) is followed eventually: its sockets created between the move and the attachment, usually a few milliseconds, are not marked, and under a terminal policy they follow the default stage. A move whose chain from the launch is gone (a wrapper that exited first) is not followed, only reported (`unmatched_scope`) when it happens within a minute of the launch and PolyWAN has not restarted since; programs attached with `polywan attach --pid` and root's launches are not followed, and a program that an `application` policy also names stays in the application's group. Following continues across a restart of PolyWAN only for launches whose record was written.
- An `application` policy attaches its control groups eventually: one already running when PolyWAN finds it keeps its older sockets unmarked, and a program that connects at once and exits may not be marked. Application ids are names the user's programs choose, not proofs: under the kill switch, a policy that sends an `application` group directly through a line can be claimed by any user for any of their programs. A program started from a terminal is not an application.
- At most 4096 control groups are attached at once; launches, `polywan attach`, followed scopes and applications share 3584 of them (at most 256 applications and 256 launches, `--pid` attachments and followed scopes per user), and 512 remain for services and slices.
- PolyWAN looks for applications only in slices systemd could have made: names of the characters systemd allows in unit names, at most 16 levels below `app.slice` or `app-graphical.slice` (deeper slices are logged once per user and not looked into).
- PolyWAN watches at most 1024 control groups of user managers (64 per user) and uses the kernel's inotify watches (`fs.inotify.max_user_watches`, shared with every program of root); beyond them it looks every 30 seconds, so applications and moved programs are attached up to 30 seconds late (`scope_watch_limit`).

## IPv4 through translation (CLAT)

On an IPv6-only network, NetworkManager (1.58 and later) can translate IPv4 over IPv6 (CLAT): it gives the line the address 192.0.0.5 and an IPv4 default route through the provider's IPv6 router. PolyWAN does not route IPv4 through such a line: its IPv4 path is not ready and the status shows `clat_unsupported`. While another line has IPv4, your IPv4 traffic uses that line. On a router or laptop whose only IPv4 comes through translation, remove `[uplink.ipv4]` from every line: the system then routes IPv4 through the translation itself, without PolyWAN's health checks and failover for IPv4. With the kill switch on, that IPv4 traffic is blocked.
