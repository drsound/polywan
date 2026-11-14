# Troubleshooting

This page is organised by symptom. Most problems show up in one of four places:

- `polywan status`: the overall status and its reasons, the active set of each family, and for every path its health, the reason of its last transition, whether it is ready and active, its source, gateway and probe statistics.
- `polywan events`: what changed and when, for the last 1000 events (`--follow` to watch).
- The daemon's log: `journalctl -u polywan` under systemd, standard error otherwise. Errors carry the failed operation, the errno and the kernel's own message.
- `polywan check-config`, as root: validates the configuration and the system (kernel, nftables, sysctls, systemd-networkd, rules and routes of other tools, flowtables, your nftables ruleset), without changing anything. `--offline` checks only the file.

What PolyWAN installed can be read with `ip rule show`, `ip -6 rule show`, `ip route show table 1000` (and the other tables of [how it works](how-it-works.md#routing-tables-and-rules)), `nft list table inet polywan`, and `conntrack -L` for the connection marks.

## The daemon does not start

`systemctl status polywan` shows how it exited, and `journalctl -u polywan -b` why.

**Exit status 78** (`status=78/CONFIG`): the configuration refuses startup, and systemd does not restart the daemon until you start it again. Fix the cause, check with `polywan check-config`, then `systemctl start polywan`. The causes:

- The file cannot be read, parsed or validated: the message gives the file, line and key. Unknown keys are errors, often a misspelling or a key in the wrong table.
- The file, a directory above it, `state_dir`, `firewall.nft_path` or `notify.email.sendmail` is not owned by root or is writable by group or others: fix ownership and mode (`chown root:root`, `chmod go-w`), also of the targets of symbolic links.
- A group (`api.group`, `api.status_group`) or the hook user does not exist, or `notify.hook_user` has UID 0 or primary group GID 0. The `polywan` group comes with the package; from the static binary it must be created (see [installation](installation.md)). Accounts must be local (see [users and groups](api.md#users-and-groups)).
- The configuration changes a structural setting (`fwmark_mask`, `table_base`, `rule_priority_base`, `route_protocol`, `firewall.mode`) against what is installed: run `polywan cleanup`, which removes the installed objects with the recorded settings, then start.
- The manifest in the state directory cannot be used (`state_unrecognised`): it cannot be read, is corrupt, was written by another major version of PolyWAN, or by a later release (a downgrade). PolyWAN never uses, changes or removes it, and `--reset-state` does not either; `polywan cleanup` refuses to run with it. To start clean, move the file out of the state directory, run `polywan cleanup` (without a manifest it removes PolyWAN's tagged rules and routes in the configured ranges, the `inet polywan` table in managed firewall mode and PolyWAN's pinned group links; it cannot remove objects in other ranges or with another route protocol, nor restore system settings, which a reboot clears), then start. In external firewall mode, load the output of `polywan export-nft` again after the start: the numbers PolyWAN uses may have changed. After moving the state directory (see [state_dir](configuration.md)), move it back instead.
- The manifest is missing, but PolyWAN's rules or routes are in the configured ranges, or PolyWAN's pinned group links exist, or, in managed firewall mode, the `inet polywan` table exists (in external mode you load it yourself, also before the first start): they are never adopted without the manifest that records which uplink each number belongs to. Run `polywan cleanup`, then start.

**Exit status 1**: other failures that end startup. The common ones:

- Linux older than 6.1, or nftables older than 1.0.6 in managed firewall mode.
- systemd-networkd runs with `ManageForeignRoutingPolicyRules` or `ManageForeignRoutes` enabled (the default): it would delete PolyWAN's rules and routes. The message gives the fix, a drop-in `/etc/systemd/networkd.conf.d/polywan.conf` with both set to `no` in `[Network]`, followed by a restart of systemd-networkd.
- A collision: a rule in PolyWAN's priority range, or a route in its table range, that another tool installed. Move PolyWAN's range (`rule_priority_base`, `table_base`) or the other tool's. The priorities 32500 to 32503 are PolyWAN's in both families, for the kill switch: give another tool's rule there a priority below 32500.
- A flowtable that covers a configured uplink or downlink.
- A probe target that is an address of the router, or inside the network of a downlink.
- The instance lock is held: another `polywan run`, or a `cleanup`, an offline `forget` or `notify-test --offline`, is running.
- The drain state in `/var/lib/polywan` is corrupt. `polywan run --reset-state` discards the drain state and the health checkpoint, never the manifest; see [upgrades and downgrades](installation.md#upgrades-and-downgrades).
- A socket path is occupied by something PolyWAN cannot identify as its own: remove it by hand.

## No internet for the LAN

Start with `polywan status`.

**The active set is empty** (`active ipv4: none`): new connections are rejected with ICMP unreachable (clients usually report "network unreachable"). With the default `all_down_policy = "ready"`, an empty active set means that no uplink with a `priority` is both ready and not drained. Look at the paths:

- `carrier_lost`, `interface_removed`: the interface is down or missing.
- `address_lost`: no usable global address; for a DHCP or PPP uplink, the client has no lease yet, or lost it (see [DHCP](#dhcp-leases-not-renewed-or-not-acquired)).
- `gateway_lost`: no default route was found for the interface in the `discovery_tables` (default `main`); see [IPv6 paths that never become ready](#an-ipv6-path-never-becomes-ready) for IPv6. For a static gateway, the gateway must be inside a connected network of the interface, or `gateway_onlink = true` set.
- `route_install_failed`: the kernel refused the path's routes or an interface setting; the log has `apply_failed` lines with the kernel's message.
- `address_conflict`: the same address is on two uplinks of one family.
- Every uplink drained: `polywan undrain NAME`.

**The active set is not empty, but connections fail**:

- Your firewall drops the traffic: PolyWAN never accepts anything on your behalf. With a `forward` chain whose policy is `drop`, the traffic between the downlinks and the uplinks must be accepted there. When new connections from a downlink reach PolyWAN for 60 s while none leaves the router, the status shows `forwarding_blocked` for that downlink and family (a suspicion, never a proof), naming the forward chains whose policy is `drop`. Docker sets the policy of iptables' `FORWARD` chain to `drop` when it enables forwarding itself: allow the LAN's traffic in Docker's `DOCKER-USER` chain, which Docker keeps; Docker's `ip-forward-no-drop` setting prevents the change at Docker's next start. The finding clears once the downlink's new connections leave again for 60 s. PolyWAN counts the downlink's connections in the forward hook at priority −150, before forward chains at the usual priorities (a chain that drops them at a lower priority is outside this detection), so connections that the router redirects to itself (a DNS redirect to a local resolver, a transparent proxy) or that its routing rejects are not counted.
- `nat = "none"` on a path whose provider does not route your LAN prefix, or a second source NAT in your own tables (see [NAT](how-it-works.md#nat)).
- The destination is covered by a route of the main table, for example a VPN or a static route, and does not use PolyWAN at all (the [main bypass](how-it-works.md#the-main-bypass)).
- A foreign rule with a priority below `rule_priority_base` matches the traffic: `check-config` lists them.
- A path is `up` and active but its uplink does not carry traffic beyond what the probes reach: see [an uplink is up although it does not work](#an-uplink-is-up-although-it-does-not-work).

## Services of the router stop working when every uplink is down

DNS resolution, time synchronisation, package downloads and VPN clients of the router open connections that are not bound to an uplink. Like the LAN's, they use the active set, and they are rejected while it is empty. This is intended: no default route of the operating system is ever used behind PolyWAN's back. They work again as soon as a path is usable. A program that must reach a host through a given uplink whatever its health can bind to that uplink's address (for example `ping -I 203.0.113.10`): such traffic follows that uplink while it is ready, also when drained.

Traffic bound to an interface instead of an address (`ping -I wan0`, `SO_BINDTODEVICE`) behaves differently: PolyWAN only guarantees that it does not leave through another interface. When the uplink's table has no usable route, the kernel sends IPv4 traffic bound to the interface on-link, as if the destination were on the local network (so ARP requests for an internet address appear on the uplink and the packets are lost), and IPv6 traffic fails with "network unreachable" or picks a source address of another interface; see [traffic of the router itself](how-it-works.md#traffic-of-the-router-itself).

## An uplink goes down although it works

The path is `down` with reason `probe_failed` (fewer than `required_reachable` targets answered in `fall` rounds in a row) or `degraded` (a quality gate was violated). Look at its statistics in `polywan status`, and at `polywan_probe_samples_total` by target if metrics are enabled.

- The provider filters ICMP, or the targets drop it from your addresses: use TCP targets, such as `tcp:1.1.1.1:443`. When every ping of a path that is down goes unanswered, PolyWAN tries TCP connections to port 443 of the same targets, 30 seconds after the path went down and every 10 minutes after that, without changing its health; if enough of them succeed, the status shows `ping_unanswered` (info) with the TCP targets to configure. A network with a login page can also answer TCP connections to any address, which is why the default targets stay ICMP: run `polywan portal-login` with the line's name in that case instead.
- One target is unreachable through this provider: replace it, or keep more targets than `required_reachable`.
- High-latency links (satellite, some 5G and LTE): raise `timeout`, keeping `timeout × attempts` below `interval`.
- `max_loss`, `max_rtt` or `max_jitter` are too strict for the link.
- After a gate took a path down, it comes back only after `rise` passed rounds **and** once the window of the last `quality_window` rounds no longer violates the gate, which with the defaults can take up to 30 seconds after the link recovered.

## An uplink is up although it does not work

- The targets are too close: the provider's own router, its DNS servers, or anything inside its network answer while the provider is cut off from the internet. Use distant anycast services of several operators, as the defaults do.
- `required_reachable = 1` lets a link that loses most packets pass whenever one probe of one target gets through; keep it at 2 or more, with more targets than that.
- A partly broken link: quality gates (`max_loss`, `max_rtt`) turn a high loss or latency into a failure.
- The statistics shown without gates may look better than the link: rounds end as soon as their outcome is certain, so late answers and slower targets are under-represented. The configuration reference explains this.

## An uplink flaps up and down

Look at the transitions in `polywan events`. Raise `fall` and `rise`, or `required_reachable` with more targets; if `degraded` alternates with `probes_recovered`, the gate is close to the link's normal behaviour. Carrier flaps (`carrier_lost`) come from the link itself, its cable or the modem.

## An IPv6 path never becomes ready

The path is `down` and not ready with reason `gateway_lost` or `address_lost`. PolyWAN reads the IPv6 default route and addresses that the kernel or the network manager installed from the provider's Router Advertisements; it does not configure them.

- `check-config` and the daemon warn when an uplink has `accept_ra = 1`: once forwarding is enabled (PolyWAN enables it), the kernel ignores Router Advertisements on such interfaces. Set `net.ipv6.conf.IFACE.accept_ra = 2`, or let systemd-networkd or NetworkManager handle Router Advertisements (they use `accept_ra = 0` and install the routes themselves).
- When no IPv6 default route appears within 30 seconds of startup or of the link coming up, the log says `no IPv6 default route discovered on IFACE ...` with the likely cause: `accept_ra = 1` with forwarding; `accept_ra = 0` with no user-space client installing the route; or no Router Advertisement with a non-zero router lifetime arrived at all. A static `gateway` (usually the provider router's link-local address, for example `fe80::1`) avoids depending on Router Advertisements.
- The log says `the only default routes on IFACE use a nexthop group`: something installed the default route through a nexthop group, which PolyWAN does not use. Configure a static `gateway`, or install the route differently. Routes through a single nexthop object, which systemd-networkd installs for Router Advertisements, work.
- The provider gives only a delegated prefix and no address on the uplink: the uplink has no source of its own. This works only with a static `source` assigned to another interface (typically the router's LAN address from the delegated prefix) and `nat = "snat"`.

## The status is degraded

`polywan status` shows the reasons in parentheses:

- `apply_failed`: a route, rule, sysctl or nftables operation failed and is retried with backoff (1 s to 60 s). The log's `apply_failed` lines and the events name the operation, the errno and the kernel's message. The status returns to `ok` when the desired generation is fully applied. A special case: if the kernel fails while replacing the IPv6 multipath route after its first member, it removes the whole route, and new IPv6 connections are rejected until the retry succeeds; pinned connections are not affected.
- `ownership_conflict`: another program removed PolyWAN's rules, routes or nftables table more than 3 times in 5 minutes, so PolyWAN repairs them only every `reconcile_interval`. Find the program: systemd-networkd with foreign rule management (which also prevents startup, but may have been changed afterwards), NetworkManager using PolyWAN's tables as `route-table` values, a firewall manager or script that flushes the whole nftables ruleset (`flush ruleset`: Debian's default `/etc/nftables.conf` does it on every start and reload of `nftables.service`, and stopping the service flushes everything), or another script. `ip monitor rule route` shows the removals as they happen. The reason clears after two full reconciliations in a row without a removal.
- `foreign_flowtable`: another program's flowtable covers a configured uplink or downlink, or a device below one: a port of a bridge, the device below a VLAN, the Ethernet device of a PPPoE line (OpenWrt's software flow offloading lists the bridge's ports, for example). The log names the flowtable, the selector, the interface and the device below it. Turn off that program's flow offload (on OpenWrt: Network → Firewall → Software flow offloading), or remove the interfaces and devices from the flowtable; PolyWAN never touches it. The devices below an interface are compared as they are when the check runs (a port added later is found at the next full reconciliation, within `reconcile_interval`), and only where PolyWAN knows them: nothing is compared below a PPP line whose Ethernet device PolyWAN cannot tell, or below a bond.
- `offload_removal_failed` ("offload removal failed: guarantees unavailable"): PolyWAN could not remove its flowtable, or could not verify by reading it back that it is gone, so connections accelerated before may still skip its line choice and the kill switch. The log names the nftables error; PolyWAN retries under the same backoff as `apply_failed`, and the reason clears when a removal is verified. If the error cannot be fixed while PolyWAN runs, stop PolyWAN: its stop, then the `polywan remove-offload` its service runs afterwards, try the removal again (while PolyWAN runs, `remove-offload` does nothing); `nft list flowtables` shows whether it is gone (see [flow offload](how-it-works.md#stopping-crashes-and-other-service-managers)).
- `external_ruleset_missing`: in external firewall mode, the table printed by `polywan export-nft` is not loaded. Load it, and reload it whenever the configuration changes.
- `external_ruleset_mismatch`: in external firewall mode, the loaded table carries numbers or policies that differ from the configuration (see [the nftables table](how-it-works.md#the-nftables-table)): load the output of `polywan export-nft` again, then reload your firewall. `polywan status --details` and `check-config` name each difference.
- `groups_unavailable`: local policies on services, slices or programs cannot mark their sockets; the message says what is missing and what to do: a sandbox without `CAP_BPF` or the `bpf` system call (restore the packaged unit's `CapabilityBoundingSet=` and `SystemCallFilter=`), a kernel or platform without the support (see [groups](limits.md#groups)), or, for `unit` policies, no system message bus (install and enable D-Bus, then restart PolyWAN). A transient cause (memory, a busy resource, a system manager that does not answer) is retried by itself.
- `handshake_mismatch`: a registered service's start-up handshake is missing, hidden by a drop-in of your own, ignores failures or has wrong arguments, so its next starts are not attached before its main process; the detail says what to change (see [services and slices](how-it-works.md#services-and-slices)). `systemctl cat NAME.service` shows the drop-ins.
- `group_conflict`: two groups would mark one control group: a service moved into another group's slice (`Slice=`), or two names of one service in two policies. The existing attachment stays; remove one of the policies, or move the service out of the slice.
- `config_invalid` (in the status): a `unit` policy names a slice that contains PolyWAN itself, which PolyWAN never attaches, so the group's processes follow none of its policies. The configuration was accepted because the system manager did not answer startup's or the reload's check in time. Name a narrower slice, or the services themselves, then reload; `polywan check-config` shows the same error.
- `service_unattached` (degraded when its policy is terminal): a registered service runs without its group, started while PolyWAN was unreachable or refused it; restart it with PolyWAN running.
- `kill_switch_unmanaged_family`: the kill switch is on and a line offers a family that the configuration does not enable on it (it has global addresses or a default route of that family, or the kill switch blocked such traffic in the last 10 minutes). That family stays blocked on that line. Add an `[uplink.ipv6]` (or `[uplink.ipv4]`) section to the line to use it, or turn the family off on the line. `check-config` reports it as an error when the line has global addresses of the family; a reload that would introduce it is rejected, but the daemon keeps running when a provider adds an address.

## Flow offload is suspended

`polywan status` shows flow offload's state; while it is `suspended`, every reason with its code and since when, and `check-config` reports the same causes for a candidate configuration, as causes that would suspend it. Each finding names the rule, interface or route and its remedy. With `flow_offload = "auto"` (the default) every cause below suspends offload until it is gone; with `"on"`, only those marked "also with on" suspend, and the others are warnings: offload stays active and accelerated connections skip what the warning names. PolyWAN notices a change of your ruleset, traffic control or routing within a second, and resumes offload by itself once no cause is left; changes of iptables-legacy rules and of the UDP timeouts below give no notification and are noticed at the next full reconciliation (`reconcile_interval`).

- `offload_established_rule`, `offload_iptables_legacy`: a rule of your ruleset (nftables, iptables-nft or iptables-legacy) acts on some packets of established forwarded connections: TCP flags, length, rate limits, quotas, meters, sets updated from traffic, `ct count`, time of day, payload matches, DSCP, priority or TTL rewriting. Accelerated packets skip the firewall's rules after a connection's first packets, so the rule would stop applying to them. Change it to act on whole connections (for example only on new ones, `ct state new`) or remove it. Not reported: rules for new connections only, `ct state invalid drop`, `ct state established,related accept`, `limit` used for logging, `fib` reverse-path checks, counters, rules that match only TCP SYN packets with MSS clamping, `accept`, `drop` or `reject` (a SYN that arrives on an already accelerated connection skips them), and drops or rejects of IPv6 packets with a type 0 routing header (RH0, deprecated), as ufw ships them (an RH0 packet of an already accelerated connection is not dropped).
- `offload_nfqueue` (also with on): a rule passes established traffic to a program through NFQUEUE (an IPS, for example), which would stop seeing accelerated packets. Limit the rule to new connections if the program needs only their first packets, or keep offload suspended.
- `offload_chain_priority`: a chain of another table runs at the priority of PolyWAN's offload chains (2147483647), in an order that depends on when each was registered. Give it a lower priority.
- `offload_tc_mark_filter`: traffic control on a line or downlink classifies on the way out by the packet mark (`fw`, `flow` with key `mark`, `u32` with a mark match, `basic` or `cgroup` with a `meta(nf_mark)` ematch, CAKE with `fwmark`) or by conntrack fields (flower's `ct_*` keys, `flow` with `nfct-*` keys, CAKE with `nat` and a per-host isolation such as `dual-srchost`). Accelerated packets skip the firewall rules that set the mark and leave without their conntrack entry, so they would go to the class of unmarked packets, or CAKE would see every host behind the NAT as one. Classify by DSCP (CAKE's `diffserv`) or by addresses instead; for CAKE's `fwmark`, delete the qdisc and add it again without it (`tc qdisc change` keeps the option); for CAKE's `nat`, `tc qdisc change dev IFACE root cake nonat` if per-host fairness is not needed. Filters on the way in are not reported: they run before the flowtable, which accelerated packets meet like the others.
- `offload_foreign_routing`: a rule of another program routes by protocol, ports, input or output interface (`lo` included) or TOS/DSCP, or a route has a TOS. The flowtable chooses an accelerated connection's return route once, with a lookup that does not reproduce these selectors. Route by source or destination address instead, or remove the rule or the TOS.
- `offload_conntrack_zone` (also with on), `conntrack_zone_unsupported`: a rule gives a line's or downlink's traffic a conntrack zone other than the default (Proxmox's firewall does this for its bridges). PolyWAN keeps connections on their line only in the default zone, and the flowtable finds connections only there; `conntrack_zone_unsupported` is reported also with offload off. Remove the rule (on Proxmox, the firewall setting that adds it), or run PolyWAN in a routed virtual machine.
- `offload_bridge_filter` (also with on; that bridge only): nftables `bridge` rules or ebtables filter or change frames on a bridge declared as a downlink, which accelerated packets would skip. Remove the bridge filtering for the traffic PolyWAN routes through the bridge, or set `offload = false` on its downlink.
- `foreign_flowtable` (also with on): another program's flowtable covers a configured interface or a device below it; see [the status is degraded](#the-status-is-degraded).
- `offload_retirement_storm`: accelerated connections were returned to the normal path more than 60 times in 30 s, which costs more processor time than offload saves. PolyWAN returns them at each change that could move a connection to another line or filter (routes, rules, nftables changes, devices whose addresses move); the status's `offload.retirements` counts them by cause. Stop the cause that keeps recurring; offload resumes by itself after a minute with at most 6 returns.
- `offload_udp_timeout`: on kernels before 6.14, `net.netfilter.nf_conntrack_udp_timeout_stream` is less than 60 s above `net.netfilter.nf_flowtable_udp_timeout`, so an accelerated UDP connection silent for longer than the difference would lose its entry. It is read at startup and at each full reconciliation, so a change in between takes effect at the next one, and the suspension itself removes the flowtable one last time, which gives the accelerated UDP connections of that moment the short silence once more. Restore the defaults (120 s and 30 s) or keep the difference at 60 s or more.
- `offload_retirement_failed` (also with on): returning accelerated connections to the normal path failed twice, so they could keep a line or a filter that no longer applies. The log names the nftables error; offload resumes by itself at the next full check that finds PolyWAN's table consistent (`reconcile_interval`).
- `offload_install_failed` (also with on): the kernel refused PolyWAN's table with the offload objects twice and accepted it without them, so PolyWAN keeps it without them rather than hold back routing and the kill switch. The log names the nftables error; offload tries again at the next full check.
- `offload_resync` (also with on): the kernel dropped notifications that tell PolyWAN when to return accelerated connections to the normal path. Nothing to do: offload resumes once PolyWAN has read the system again.
- `ownership_conflict` (also with on): while another program keeps removing PolyWAN's rules, routes or table, PolyWAN repairs them only at full reconciliations and keeps offload suspended; see [the status is degraded](#the-status-is-degraded).

These only warn, and never suspend:

- `offload_fwmark_rule`: a rule of another program routes by `fwmark` (neither PolyWAN's nor a declared overlay's). If the mark is set once per connection and restored from the connection mark, nothing needs changing; otherwise route by address, or set `flow_offload = "off"`.
- `offload_mark_write`: a rule writes the packet or connection mark of established traffic, which accelerated packets skip. If the mark needs setting once per connection, limit the rule to new connections and restore it with `meta mark set ct mark`; otherwise set `flow_offload = "off"`.
- `offload_inspection_incomplete`: PolyWAN cannot tell whether a rule or a traffic-control filter suits offload: an expression it does not classify, a `bpf` classifier, an `ipt` ematch, a set or a table it could not read, or traffic control it could not read. Check that the rule does not need every packet of established connections, or that the filter does not classify by the packet mark; if it does, set `flow_offload = "off"`.
- `offload_evidence_pressure`: offload cannot record every new connection, so some stay unaccelerated: an evidence set (16 384 entries per interface, family, protocol and direction) is full. Nothing to do if it is brief: those connections work normally, only without acceleration. If it lasts, `offload.evidence` in the status names the interface whose sets are full, usually many short connections from one device (a scan or a flood). The warning ends after 5 minutes without refusals.
- `offload_neighbour_overflow`: an eligible interface has more addresses (neighbours or bridge forwarding entries) than the 16 384 of each kind that PolyWAN follows to notice a client that moves, so each new one returns accelerated connections to the normal path, and with `"auto"` a storm of these suspends offload. Look for a device that sends from many hardware addresses (a faulty or hostile device), limit the addresses the bridge learns (`ip link set BRIDGE type bridge fdb_max_learned 4096`, Linux 6.8 or later), or set `offload = false` on the interface.
- `offload_ipsec_unfollowed`: the kernel has no IPsec netlink interface (the `xfrm_user` module) but has the older PF_KEY interface (`af_key`), so PolyWAN cannot notice an IPsec tunnel set up through PF_KEY coming up, and a connection accelerated before it keeps its cleartext path until the next retirement or until it ends; offload stays active. If IPsec on the machine is set up through PF_KEY (racoon, strongSwan's `kernel-pfkey` plugin), make `xfrm_user` available (`modprobe xfrm_user`, or install the package that has it) and restart PolyWAN, or set `flow_offload = "off"`. If nothing uses PF_KEY, unload it (`modprobe -r af_key`): the warning ends at the next full check, within `reconcile_interval`.

## A line or a downlink is not accelerated

`polywan status` shows flow offload's state and, for every uplink and downlink, whether offload can use it. While offload is `inactive`, nothing is accelerated, for the first of these reasons that holds (`offload_inactive`, information):

- `off`: `flow_offload = "off"` in `[routing]`.
- `external_mode`: in the external firewall mode you load PolyWAN's table yourself, and PolyWAN installs no flowtable. Use `firewall.mode = "managed"` to use offload.
- `host_mode`: offload accelerates only connections of declared downlinks, and there are none. Declare the bridges of the machine's containers or virtual machines as `[[downlink]]`; offload then starts by itself. `flow_offload = "on"` in host mode also gives the warning `flow_offload_ignored`.
- `kernel`: the running kernel lacks nf_tables fixes that offload relies on, or PolyWAN cannot read its release. Update it to 6.1.56 or later within 6.1, to 6.5.6 or later within 6.5, or to any release from 6.6 (no 6.2, 6.3 or 6.4 release has them all); see [limits and compatibility](limits.md#flow-offload) for distribution kernels. With `flow_offload = "on"`, startup and `check-config` also warn with `flow_offload_ignored`.

While offload is active, an interface that is not eligible keeps its connections on the normal path, with one of these reasons (its message says what to do):

- `disabled`: `offload = false` on its `[[uplink]]` or `[[downlink]]`.
- `absent`: the interface does not exist.
- `unsupported_device`: the interface, or a device below it (a bridge's port, a VLAN's lower device, a PPPoE session's device), is of a kind offload does not accelerate: a bond, a VLAN over a bridge, a stacked or 802.1ad VLAN, a VRF device, macvlan, a DSA switch port, a tunnel or a VPN, a TAP device outside a bridge; or it is a port of another device, lives in another network namespace, has a name nftables cannot list, or its stack has more devices than offload can list. See [interfaces that can be accelerated](how-it-works.md#interfaces-that-can-be-accelerated).
- `ppp_unidentified`: PolyWAN cannot tell which Ethernet device the PPP device runs over. Start its PPPoE connection with NetworkManager, or with pppd and its kernel-mode PPPoE plugin, with the options on pppd's command line or in a file of `/etc/ppp/peers`, and restart the connection after editing them. The daemon's log says what each source found (`ppp0: a PPP link neither NetworkManager nor a pppd process identifies`); [PPPoE lines](how-it-works.md#pppoe-lines) lists the cases that stay unidentified.
- `ppp_not_pppoe`: the PPP device is a serial, L2TP or PPTP link, or PPPoE run by a user-mode client, and offload accelerates kernel-mode PPPoE only.
- `kernel_pppoe`: on Linux 6.19 to 7.0 (Ubuntu 26.04's kernel among them) offload sends PPPoE packets with an empty destination address, which the provider's equipment discards. Update the kernel to 7.1 or later to accelerate the line; everything else is accelerated as usual.
- `kernel_tagged_vlan`: before Linux 6.19, offload leaves out the VLAN tag that a VLAN-aware bridge adds on a port, so the packets would reach another network; the message names the port and the VLAN. Update the kernel to 6.19 or later, or send the bridge's own VLAN (its PVID) untagged on that port.

## Connections break

- **At failover**: connections pinned to an uplink that stops being ready are rejected, not moved, and break; clients reconnect through another uplink. Connections pinned to an uplink that is only `down` (probes failing, link still ready) keep using it.
- **On a reload that removes an uplink**: its connections are rejected until they expire; forwarded UDP flows are moved at once by [UDP recovery](how-it-works.md#udp-recovery) when another line can carry them.
- **UDP flows on a failed line**: they are moved 15 s after the failure by [UDP recovery](how-it-works.md#udp-recovery), unless they started before PolyWAN's label rules (`udp_unlabelled_flows`: run `polywan reset-udp-flows`), come from an interface that is not a downlink (`udp_undeclared_flows`: declare it as a `[[downlink]]`) or use a conntrack helper (`sip_helper`).
- **When the uplink's address changes** (a new DHCP lease, a PPP reconnection): with masquerade, the connections' translated source address is gone, and they break.
- **Conntrack**: a flushed or expired conntrack entry forgets the connection's uplink, and its next packet may be balanced to another uplink, which breaks it. A full conntrack table (the kernel logs `nf_conntrack: table full, dropping packet`) makes the kernel drop packets; raise `net.netfilter.nf_conntrack_max`. Packets conntrack considers invalid are not marked. `notrack` rules in your ruleset for data traffic disable pinning for it, and `check-config` warns about them.
- **The nftables table was flushed**: a `flush ruleset` deletes PolyWAN's table too: Debian's default `/etc/nftables.conf` starts with one, so reloading `nftables.service` with it, or stopping the service, removes PolyWAN's marking. PolyWAN replaces it at the next full reconciliation (every `reconcile_interval`, default 60 s); meanwhile new connections are not assigned an uplink id and established ones are not restored. Delete only your own tables in your ruleset file instead of flushing everything.
- **Flow offload**: offloaded traffic bypasses the marking (see [the status is degraded](#the-status-is-degraded)).
- **Local-network connections when PolyWAN starts or reloads, with the kill switch on, on Linux 7.0 to 7.2**: these kernels briefly treat a newly created interval set as empty while they commit a ruleset (fixed upstream by commit 1e3b9e1c77fe, "netfilter: nf_tables: call set ops .commit when building new ruleset blob", in no release yet). PolyWAN creates its table again at each start, restart or upgrade and at each reload that changes its structure, so a packet of a connection to an uplink's local network (the modem, a NAS behind it) that leaves during those few microseconds is rejected as if it were not local, and a TCP connection is reset. Nothing leaves outside the VPN: the error is on the blocking side. A connection with traffic in flight at that instant (a large copy to the modem's network) breaks and must be started again; interactive sessions are rarely affected. Other kernels are not affected.

## Port forwarding or inbound connections do not work

- Inbound connections work on every ready uplink, also one without `priority` or drained: if they fail, check your DNAT rules and your `forward` and `input` chains first.
- DNAT must run after PolyWAN's prerouting chain (priority −150): the usual `dstnat` priority −100 does.
- `src_valid_mark` must be 1 on the uplink (PolyWAN sets it with `manage_sysctls = true`); otherwise the reverse-path check drops inbound forwarded packets.
- `check-config` warns when a downlink's prefix is not in the main table: replies towards that network would then follow an uplink instead.
- An nftables `fib`-based reverse-path filter must include the mark and run after PolyWAN's prerouting chain.

## DHCP leases not renewed or not acquired

PolyWAN does not need any exception for DHCP, DHCPv6, Router Advertisements, neighbour discovery or PPP: discovery, requests and rebinding of DHCPv4 use packet sockets, link-local and on-link traffic is routed by the main bypass, IPv6 multicast by the local table, and PPP control traffic is not routed. This was tested with systemd-networkd, NetworkManager, ISC dhclient, dhcpcd, the kernel's SLAAC, pppd and Kea, with an empty active set. Two cases of unicast traffic to a server that is not on the link are exceptions.

**DHCPv4 renewal through a provider relay.** When the DHCP server is not on the link (the provider uses a relay), the renewal at T1 is a unicast message to it. ISC dhclient and dhcpcd send it without binding it to the leased address, so for PolyWAN it is a new connection of the router: it is rejected while the active set is empty, and balanced over the active set otherwise, possibly through another uplink, where the server does not answer. The client then falls back to the broadcast rebind at T2, which succeeds if the provider answers rebinds. With very short leases a client may let the lease expire before rebinding; this was observed with ISC dhclient and 2-minute leases, also without PolyWAN. systemd-networkd and NetworkManager bind the renewal to the leased address: it then follows the uplink's `from` rule and is not affected.

**DHCPv6 with the Server Unicast option.** A DHCPv6 server can tell clients to send later messages by unicast to its address (the Server Unicast option, obsoleted by RFC 9915). Those messages follow ordinary routing, and PolyWAN does not guarantee their delivery independently of the active set. This can prevent the **initial acquisition** of an address or a delegated prefix, not only its renewal:

- dhcpcd 10.1.0 and 10.3.0 in manager mode (one dhcpcd for every interface) send Request and Renew by unicast, specifying neither a source address nor an interface. They are rejected while the active set is empty, and balanced otherwise. If the Request is hashed to another uplink, through which the server is unreachable, acquisition fails, and retransmissions keep the same addresses and ports, so they keep choosing that uplink. Acquisition has no rebind to fall back to; an empty active set can also block it until a suitable uplink becomes active.
- ISC dhclient 4.4.3-P1 sends Request by multicast, so acquisition works, but Renew by unicast, bound to the interface and with a link-local source. It goes through the interface's member of the balancing route while that uplink is active, and is rejected otherwise; it never leaves through another interface. Binding to the interface therefore does not by itself guarantee delivery outside the active set.
- After a failed renewal, the tested clients send a multicast Rebind at T2; addresses and prefixes are then kept only if the server answers before they expire.
- NetworkManager 1.52.1's internal client ignored the option in our tests. systemd-networkd's handling of it was not tested.

Remedies: configure the DHCPv6 server without the Server Unicast option, if it is yours or your provider can change it; or use a client or mode that ignores the option, as NetworkManager 1.52.1's internal client and dhcpcd outside manager mode (one dhcpcd per interface, for example `dhcpcd wan0`) were observed to do. ISC dhclient avoids the acquisition problem, but keeps the renewal limitation described above.

Symptoms: the client's log shows repeated Renew or Request messages without answers, then Rebind, or an interface that never gets its DHCPv6 address or prefix while another uplink is active.

## systemctl reload fails

`systemctl reload polywan` runs `polywan reload`, which succeeds only when the new configuration is applied. `journalctl -u polywan` shows its message:

- The configuration is invalid: the errors are listed, and the running configuration is kept. `polywan check-config` shows the same errors before you reload.
- A step failed while applying: PolyWAN keeps retrying it, and the status is `degraded` (`apply_failed`) meanwhile. Nothing is rolled back.
- Not applied within 8 seconds: PolyWAN keeps applying it; `polywan status` shows when the applied generation catches up with the desired one.
- The outcome is unknown: the reload changed the control socket's path or access, which closes the connection that asked for it. `polywan events` shows `config_reloaded` or `reload_failed`. Restart the daemon for such changes instead.
- A structural setting or `state_dir` changed: they cannot change on reload (see [the daemon does not start](#the-daemon-does-not-start) for structural settings, and the configuration reference for moving the state directory).

With a non-default `api.socket`, the unit's `ExecReload=` needs a drop-in with `--socket`, as described in [installation](installation.md).

## Stopping or removing left routing behind

With the default `on_shutdown = "keep"`, stopping the daemon leaves its routing in place on purpose: routing keeps working, without health checks. To remove it, run `polywan cleanup` while the daemon is stopped.

If a cleanup was interrupted (the unit's stop timeout of 30 s expired, the system lost power, a kernel operation failed), the manifest in `/var/lib/polywan` is kept: run `polywan cleanup` again; it removes what is left, with the same configuration or the recorded settings, and deletes the manifest only when everything is gone. If the package was removed while the cleanup was skipped (the daemon was still running, or the configuration was missing or not at the default path), the removal printed instructions; with the binary gone, install it again (package or static binary) and run `polywan cleanup --config PATH`.

## polywan status cannot connect

- `No such file or directory` or `Connection refused`: the daemon is not running, or the status socket is disabled (`api.status_socket = ""`) or at another path (`--socket`).
- `Permission denied`: the status socket is restricted to `api.status_group`, or, for commands of the control socket, you are not in `api.group` (log in again after being added to it).
- `404 Not Found` from `drain`, `reload` and the other commands: they were sent to the status socket with `--socket`; use the control socket.

## Email does not arrive

See [email](email.md): run `polywan notify-test`, which tests through the daemon, inside its sandbox, and prints the mail program's exit status and error output.

While the mail program fails, nothing is lost: PolyWAN keeps the notifications and sends them as one `PolyWAN delayed notifications` message once it is accepted ([retries until accepted](email.md#retries-until-accepted)). The status shows it with these warnings:

- `email_failing`: the last attempt failed; the status gives the number of delayed messages and since when sending fails, the log the mail program's error.
- `email_state_not_persisted`: `state_dir/email` cannot be written (a full or read-only file system); email is still sent, but what waits would not survive a restart.
- `email_state_unreadable`: the saved email state could not be read at startup and was ignored; shown until the next start.

## Hooks do not run

Each hook's end, with its exit status and output, is in the log (`journalctl -u polywan`, lines `hook finished` and `hook failed`); `polywan notify-test` runs every hook once and prints how each ended. A hook runs only for the event types in its `events`, as `notify.hook_user`, inside the service's sandbox (see [hooks](configuration.md#hooks)).

- `hook_user_invalid` in the status: the account `notify.hook_user` names now has UID 0 or primary group GID 0, which would run hooks with root's privileges, so no hook runs. Give the account another UID and primary group, or set `notify.hook_user` to another unprivileged account such as `nobody` and run `polywan reload`; hooks run again at the next event, and the warning goes away.
- `hooks not run: hook user "NAME" not found` in the log: the account was removed after PolyWAN started. Create it again, or name another one and reload.

## Behind a hotel or café login page

A network that shows a login page first (a captive portal) lets nothing through until you log in, and a browser on a router or a laptop that also has other lines cannot reach the page, because PolyWAN sends new connections through the line that works. Open a window for the line behind the portal:

```sh
# "wifi" is the name of the line in your configuration. The window lasts
# 5 minutes unless you give --for (10 seconds to 30 minutes).
polywan portal-login wifi
```

Then open an ordinary `http://` page in a browser (a page that is not `https://` and not a site your browser forces to `https://`, so that the portal can redirect it to its login page), log in, and end the window:

```sh
polywan portal-login wifi --end
```

The window also ends by itself after its time. If the login needs longer, run the command again: it extends the window and never shortens it. The browser must not be covered by a local policy of its own: a program under a terminal local policy follows its policy, not the window, so use another browser. While the window is open, other programs' new connections that no policy claims also go through that line and may fail until you have logged in. See [portal-login](api.md#portal-login) for the refusals and what the window does with the kill switch on.

Where NetworkManager runs, `polywan status` shows `portal_detected` (info) when NetworkManager reports a login page on a line's device, with the command to run; it disappears when NetworkManager's connectivity for the device changes. With the kill switch on, NetworkManager's own connectivity check is blocked, so `portal_detected` cannot appear, and a WireGuard overlay that never connects shows `overlay_not_connecting` instead, naming the line when it can: run the command above for that line. A line behind a portal that lets your probe targets through shows `up` while web pages do not load; try a TCP probe target that the portal does not pass, or look at the connectivity state NetworkManager shows for the device.

## A service does not start, or starts without its group

A service that a local policy names with `unit` runs PolyWAN's start-up handshake before its main process (see [services and slices](how-it-works.md#services-and-slices)). Its journal says what happened: `journalctl -u NAME.service`.

- `does not start: start PolyWAN first`: the service's policy is terminal (`--fail-closed`), and PolyWAN was not running. Start PolyWAN, then the service (`systemctl reset-failed NAME.service` first if it used up its start limit).
- `may not start (groups_unavailable)`: groups are unavailable and the policy is terminal; `polywan status` says what is missing.
- `may not start (not_registered)`: no policy names the service by this name: the drop-in is left from an earlier configuration. Run `systemctl daemon-reload`.
- `may not start (peer_mismatch)`: the handshake does not run inside the service it names: a drop-in copied to another service, or a command run by hand. Remove the copied line.
- `may not start (manager_unreachable)`, or `starts without its group` with the same reason: the system manager did not answer PolyWAN in time, as can happen early at boot; a running service is attached in place once it answers; start a terminal one again (`systemctl start NAME.service`).
- `starts without its group`: PolyWAN let the service start outside its group (groups unavailable for a policy that falls through, a service added to the file but not reloaded yet, a conflict, or PolyWAN not running). Fix the cause, then restart the service.

`polywan status` shows each registered service's attachment and handshake: `kept_from_starting` and `service_kept_from_starting` name a service its handshake stopped, until it runs.

## A launched program does not start

`polywan launch NAME -- PROGRAM` runs PROGRAM only once PolyWAN has attached its scope (see [the launcher](how-it-works.md#programs-the-launcher)); otherwise it exits with status 1 and says why and what to do on standard error:

- `your session has no message bus`: install `dbus-user-session` (Debian and Ubuntu), log out and in again. Typical of servers reached over SSH.
- `you have no user manager` (`no_user_manager`), or `the process is not in a scope of your user manager` (`invalid_scope`): log in through a session that starts `systemd --user` (an SSH or desktop login does), and launch from it.
- `no answer on /run/polywan/api.sock`: PolyWAN is not running, or you are not a member of `api.group` (`polywan` by default): `sudo usermod -aG polywan USER`, then log in again.
- `unknown_launcher`: no policy names the group: check `launcher =` in the configuration and reload.
- `groups_unavailable`: groups are unavailable and a policy of the group is terminal; `polywan status` says what is missing.
- `attachment_failed`: the kernel refused the attachment, or PolyWAN already attaches 4096 control groups; the daemon's log has the kernel's error. Launch again once fixed: PolyWAN does not retry a launch by itself.

A program that started but ended when you logged out was stopped with your user manager: enable lingering (`loginctl enable-linger USER`).

## An application or a launched program does not follow its policy

`polywan status` lists the control groups of each group under `attached`; `polywan applications` lists the applications running, their ids and the group that has attached them.

- An `application` policy matches nothing: the id is not the one the program's control group carries. Run the program, then `polywan applications`, and copy its id (see [applications](how-it-works.md#applications)). A program started from a terminal runs in the terminal's control group and is no application: start it with `polywan launch`. A program listed as "not an application id" cannot be named by a policy either.
- Some connections of an application or a launched program are not marked: those it opened before PolyWAN attached its control group (an application already running when the policy was added, or before PolyWAN started), or right after it moved to a scope of its own. Restart the program.
- `launch_not_followed` with reason `group_conflict` after `polywan launch` of a program that an `application` policy also names: the application policy attached the program's scope first, and it stays. Remove one of the two policies for that program.
- `launch_not_followed`: a launched program moved to a scope of its own (as Chromium, Electron programs, Snap and Flatpak applications do), PolyWAN proved it comes from the launch, but could not attach the scope; the message says why (another group has it, PolyWAN's bound of attachments, the kernel's error) and gives the command that attaches it by hand, `polywan attach NAME --pid PID`. PolyWAN keeps trying while the scope lives.
- `unmatched_scope` (info): a scope of this kind appeared within a minute of a launch of the same user, but PolyWAN cannot prove it comes from a launch, typically because the program was started by a wrapper that exited before it moved. If it is a program you launched, attach it with the command the message gives; otherwise it is an unrelated application of the same user started in that minute, and the message goes after 10 minutes. Applications started later, while a launched program stays open, are not reported, nor are the scopes of programs launched before PolyWAN restarted. To avoid it, have the wrapper `exec` the program, or launch the program itself.
- `launch_not_followable`: a launch's moved programs are not followed. With reason `unrecorded`, PolyWAN could not write its record in `/run/polywan` (its log says why): following works until PolyWAN restarts; free space in `/run` if it lasts. With `record_missing`, PolyWAN found the launch at its start without its record (`polywan attach --pid` attachments are listed the same way, although they are never followed). With `bound`, more than 256 launches of the user, or 1024 in all, awaited following. Attach a moved program by hand, or launch it again.
- `scope_watch_limit`: PolyWAN cannot watch every control group of the user managers, so applications and moved programs are attached up to 30 seconds late. The message says which limit: the kernel's `fs.inotify.max_user_watches` or `fs.inotify.max_user_instances` (raise it with `sysctl`, and in a file in `/etc/sysctl.d` to keep it), PolyWAN's descriptor limit (`LimitNOFILE=` in a drop-in of `polywan.service`), or PolyWAN's own bounds (1024 control groups of user managers, 64 per user), which nothing raises.

## Warnings at startup

`check-config` and the daemon print warnings for conditions that do not prevent operation but that you should know about:

- `the rule at priority N precedes PolyWAN's rules`: a rule of another tool comes before PolyWAN's; PolyWAN's guarantees do not cover the traffic it matches. The kernel's VRF rule is listed too, and matches only traffic of VRF devices. strongSwan adds one at priority 220 for its own routing table; `charon.routing_table = 0` removes it (see [IPsec and flow offload](how-it-works.md#ipsec-and-flow-offload)).
- `downlink IFACE: the prefix ... is not in the main table`: replies towards that network would follow an uplink; add the prefix route to the main table.
- `clat_unsupported`, `family_not_enabled`, `line_family_unused`: a line offers a family PolyWAN does not use on it, or offers IPv4 only through NetworkManager's translation (CLAT); the message gives the setting to change, see [discovery](how-it-works.md#discovery).
- `chain ... contains notrack statements`: untracked traffic is not pinned.
- `foreign_nat`: a chain of your ruleset translates the source address of connections from a downlink's network leaving through a line, and its outcome can differ from PolyWAN's `nat` setting for that line: the first NAT chain that matches a connection decides its address. The warning names the chain, the networks and the lines, and the remedy: change that rule to `masquerade` or remove it for those lines when PolyWAN masquerades; remove it for those lines when PolyWAN uses `snat`; remove it unless those networks must be translated there when PolyWAN uses `none`. A masquerade over PolyWAN's masquerade, such as Docker's, libvirt's or Incus's for their bridges declared as downlinks, gives the same address and is not reported.
- `foreign_mark_writer`, `make chain ... keep the bits ...`: a rule of another tool writes the packet or connection mark without keeping PolyWAN's bits (`fwmark_mask`), which can send connections through the wrong line. Change the rule to write only its own bits, or move PolyWAN's with `fwmark_mask`.
- `foreign_label_writer`, `change chain ... to use conntrack label bits below 63`: a rule of another tool sets connection label bits that PolyWAN uses for UDP recovery and the kill switch.
- `unmanaged_egress_interface`: with the kill switch on, the main table routes internet destinations through an interface that is neither a line, a downlink nor a declared overlay, by routes to specific networks (longer than `/1`, `/7` for IPv6), so the kill switch does not cover that traffic. Declare it as an `[[overlay]]` if it is a VPN. Default routes through such an interface are never used under the kill switch.
- `kill_switch_unmanaged_default`: with the kill switch on, an interface that is neither a line nor a declared overlay has a default route of a family no line enables (a USB tethering, a modem, an undeclared PPPoE line, an OpenVPN tunnel, another router announcing itself on your LAN); the kill switch blocks the traffic that would use it (see [families no line enables](how-it-works.md#families-no-line-enables)). Declare the interface as a line with that family enabled to use it, or turn the family off on it. A VPN other than a declared WireGuard or Tailscale overlay cannot carry all your traffic while the kill switch is on.
- `wireguard_endpoint_name`: with the kill switch on, a WireGuard overlay's server is given by name, which cannot be resolved before the VPN is up. Give it as an IP address in `Endpoint`, or set `bootstrap_dns = true` on the overlay (see [servers given by name](how-it-works.md#vpn-servers-and-control-servers-given-by-name)).
- `bootstrap_record_missing`: the window record in the state directory could not be read, or was missing beside a manifest, so no DNS bootstrap window opens during the first 10 minutes after startup. Nothing to do; it is written again at the next opening.
- `tailscale_not_connected`: with the kill switch on, `tailscaled` has not been running for more than a minute; the status shows its state and its own health message. When its control server is not on port 443 and its connections were blocked, restart it (`systemctl restart tailscaled`) and consider serving the control server on 443.
- `local_network_blocked`, `local_network_dns_blocked`, `local_network_not_covered` (info): the kill switch rejected traffic to a line's own network; the message names the destination and the setting or local policy that reaches it (see [the local network](how-it-works.md#the-local-network)).
- `connectivity_check_blocked` (info): NetworkManager's connectivity check cannot pass the kill switch, so the desktop may show limited connectivity while the VPN works; harmless, and the message says how to turn the check off.
- `portal_detected` (info): NetworkManager reports that a line is behind a login page; run `polywan portal-login` with the line's name, see [behind a hotel or café login page](#behind-a-hotel-or-café-login-page).
- `provider_resolver_unpinned` (info): a DNS server a line received may be reached through another line by a forwarder on the router; the message gives the local policy that keeps its queries on the line, see [DNS servers of a line](how-it-works.md#dns-servers-of-a-line).
- `overlay_not_connecting` (info): a WireGuard overlay keeps trying to connect without an answer; a login page on the network (hotel, airport) is a likely cause: run `polywan portal-login` with the line's name. The message names the line when every connection of the overlay's transport leaves through one uplink; this is read from the conntrack table, so a WireGuard device whose socket lives in another network namespace (created there, then moved) gives the message without a line.
- `sip_helper`: a rule of your ruleset (nftables, or iptables-nft's `-j CT --helper sip`) may give forwarded traffic the kernel's SIP helper, whose flows [UDP recovery](how-it-works.md#udp-recovery) cannot move. Remove the rule, or limit it to interfaces that are not downlinks, unless a phone or a provider needs the helper. iptables-nft's rules are read with `iptables-nft-save`; without it they are not reported.
- `unknown_service`: a policy names a service the system manager does not know: a typing error, a service not installed yet, or an alias declared with `Alias=` that `systemctl disable` removed. The policy is accepted and applies once the service exists.
- `unit_alias` (info): a policy names a service by an alias; the group follows the unit the alias designates, and `systemctl disable` removes an alias declared with `Alias=`.
- `service_ordering_cycle`: a policy names a service that PolyWAN starts after (`nftables.service`, `systemd-networkd.service`, `NetworkManager.service`, `systemd-resolved.service`, the message bus, or a service `polywan.service` is ordered after through other units), whose handshake would wait for PolyWAN; startup and `reload` refuse it. For systemd-resolved, use `user = "systemd-resolve"`.
- `groups_check_incomplete`: `check-config` ran without a daemon to ask, so it tested groups outside the unit's sandbox and read the unit's settings instead.
- `udp_unlabelled_flows`: UDP flows on a failed line started before PolyWAN's label rules, so recovery cannot judge them; `polywan reset-udp-flows LINE` ends them once.
- `udp_undeclared_flows`: UDP flows on a failed line come from interfaces that are not downlinks (a container engine's or a hypervisor's bridge, for example), so recovery cannot move them; declare those interfaces as `[[downlink]]` and the next failure moves their flows.
- `uplink NAME: the IPv6 path with gateway = "auto" would get no default route`: see [IPv6 paths](#an-ipv6-path-never-becomes-ready).
- With `manage_sysctls = false`, every system setting that differs from what PolyWAN needs.
- `nft_path_forks`, `End the script at firewall.nft_path (...) with exec nft "$@"`: `firewall.nft_path` is a script that runs `nft` as a separate child process. PolyWAN recognises the script at its first change to its table (inside a container with a process namespace of its own, after three changes in a row, with as many extra replacements of the table), then counts the one change made while the script runs as its own and repairs any other program's; with `exec nft "$@"` as the script's last command, `nft` replaces the script and every change is recognised by its process. The warning clears at the next change made through `exec`. A script must wait for `nft` and return its exit status; any process it leaves running is stopped with it.
