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

- The file cannot be read, parsed or validated: the message gives the file, line and key where available (an unreadable file has no line or key). Unknown keys are errors, often a misspelling or a key in the wrong table ([`config_invalid`](limits.md#config_invalid)).
- The file, a directory above it, `state_dir`, `firewall.nft_path` or `notify.email.sendmail` is not owned by root or is writable by group or others: fix ownership and mode (`chown root:root`, `chmod go-w`), also of the targets of symbolic links ([`untrusted_path`](limits.md#untrusted_path)).
- An account does not exist: `api.group`, `api.status_group` (checked only while the status socket is enabled), `notify.hook_user` (checked only while hooks are configured), or a user named in a policy's `user`. Or `notify.hook_user` has UID 0 or primary group GID 0. The `polywan` group comes with the package; from the static binary it must be created (see [from the static binary](installation.md#from-the-static-binary)). Accounts must be local (see [users and groups](api.md#users-and-groups)) ([`account_invalid`](limits.md#account_invalid)).
- The configuration changes a structural setting (`fwmark_mask`, `table_base`, `rule_priority_base`, `route_protocol`, `firewall.mode`) against what is installed ([`manifest_conflict`](limits.md#manifest_conflict)): run `polywan cleanup`, which removes the installed objects with the recorded settings, then start.
- The manifest in the state directory cannot be used, or PolyWAN's objects exist without one ([`state_unrecognised`](limits.md#state_unrecognised)): PolyWAN never uses, changes or removes the file, and `--reset-state` does not either. Its entry gives the clean start.
- More uplinks, overlays, selections, groups or local policies than PolyWAN has numbers for, reserved numbers of removed keys included ([`config_capacity`](limits.md#config_capacity)): remove the excess entries, or, for reserved numbers that nothing uses any more, run the `polywan forget` commands the message suggests.
- A local policy on groups that cannot work as configured: a service PolyWAN itself starts after ([`service_ordering_cycle`](limits.md#service_ordering_cycle)), two names of one service in two policies ([`group_conflict`](limits.md#group_conflict)), a `unit` slice that holds PolyWAN ([`config_invalid`](limits.md#config_invalid)), or groups definitively unavailable while a terminal policy names an `application` or a slice ([`groups_unavailable`](limits.md#groups_unavailable); a transient failure of the group check exits with status 1 instead).
- A socket path (`api.socket`, `api.status_socket`) is occupied by something PolyWAN cannot identify as its own ([`listener_failed`](limits.md#listener_failed)): if it is a socket left by an earlier run that PolyWAN's record no longer names, remove it by hand.

**Exit status 1**: other failures that end startup. systemd starts the daemon again 5 seconds later, without limit, so `systemctl status polywan` shows it restarting and the log repeats the same message until the cause is gone: `systemctl stop polywan` while you fix it, then start it again. The common ones:

- Linux older than 6.1, or nftables older than 1.0.6 in managed firewall mode ([`platform_unsupported`](limits.md#platform_unsupported)).
- systemd-networkd runs with `ManageForeignRoutingPolicyRules` or `ManageForeignRoutes` enabled (the default): it would delete PolyWAN's rules and routes. The message gives the fix, a drop-in `/etc/systemd/networkd.conf.d/polywan.conf` with both set to `no` in `[Network]`, followed by a restart of systemd-networkd ([`networkd_manages_foreign`](limits.md#networkd_manages_foreign)).
- A collision: a rule in PolyWAN's priority range, or a route in its table range, that another tool installed ([`foreign_rule_in_range`](limits.md#foreign_rule_in_range), [`foreign_route_in_range`](limits.md#foreign_route_in_range)). Move PolyWAN's range (`rule_priority_base`, `table_base`) or the other tool's. The priorities 32500 to 32503 are reserved for PolyWAN's kill switch in both families, also where it installs nothing there: give another tool's rule there a priority below 32500.
- A flowtable that covers a configured uplink or downlink ([`foreign_flowtable`](limits.md#foreign_flowtable)).
- A probe target that is an address of the router, or inside the network of a downlink ([`probe_target_local`](limits.md#probe_target_local)).
- The routing rule at priority 0 that looks up the `local` table is missing ([`local_rule_missing`](limits.md#local_rule_missing)): `ip rule add priority 0 lookup local` (`ip -6 rule` for IPv6).
- The instance lock is held: another `polywan run`, or a `cleanup`, an offline `forget` or `notify-test --offline`, is running.
- The group check fails transiently while a terminal policy on an `application` or a slice requires groups ([`groups_unavailable`](limits.md#groups_unavailable)). Start PolyWAN again; if the failure persists, see its entry.
- The drain state in `/var/lib/polywan` cannot be read (one of another format is discarded at startup, with a line in the log, and does not stop it). `polywan run --reset-state` discards the drain state and the health checkpoint, never the manifest; [run](api.md#run) gives the steps under the packaged unit.
- A socket's clients could not reach it (`listener_failed`): a directory on its path does not let them search it. The message names the directory and the command to run (for example `chmod o+x /srv/run`), or choose a socket path elsewhere; see [socket paths](api.md#socket-paths).
- The metrics address cannot be bound (`listener_failed` for `metrics.listen`): another program uses it, or the address is not on this machine.

## No internet for the LAN

Start with `polywan status`.

**The active set is empty** (`active ipv4: none`): PolyWAN rejects with ICMP unreachable the new connections that no policy, portal-login window, VPN or more specific route carries. Clients usually report "network unreachable". With the default `all_down_policy = "ready"`, an empty active set means that no uplink with a `priority` is both ready and not drained. Look at the paths:

- `carrier_lost`, `interface_removed`: the interface is down or missing.
- `address_lost`: no usable global address; for a DHCP or PPP uplink, the client has no lease yet, or lost it (see [DHCP](#dhcp-leases-not-renewed-or-not-acquired)).
- `gateway_lost`: no default route was found for the interface in the `discovery_tables` (default `main`); see [IPv6 paths that never become ready](#an-ipv6-path-never-becomes-ready) for IPv6. For a static gateway, the gateway must be inside a connected network of the interface, or `gateway_onlink = true` set.
- `route_install_failed`: the kernel refused the path's routes or an interface setting; the log has `apply_failed` lines with the kernel's message.
- `address_conflict`: this line has an address that another line of the same family already holds (the same address on two lines: two identical provider routers handing out the same private address, a cloned configuration, or a hostile network). The first line to hold the address while ready keeps working. This line remains not ready while both have the address. When neither held it (both got it while PolyWAN was not running, or after `polywan run --reset-state`), the line declared first in the configuration keeps it. If the holder's own address goes away (a PPPoE reconnect) while this line still has it, this line becomes the holder. Remedy: give the lines different addresses, for example by changing the subnet of one provider router.
- Every uplink drained: `polywan undrain NAME`.

**The active set is not empty, but connections fail**:

- Your firewall drops the traffic: PolyWAN never accepts anything on your behalf. With a `forward` chain whose policy is `drop`, accept the traffic between the downlinks and the uplinks there; with Docker, in its `DOCKER-USER` chain. When PolyWAN suspects this, the status shows [`forwarding_blocked`](limits.md#forwarding_blocked) for the downlink and family, naming the chains whose policy is `drop`.
- `nat = "none"` on a path whose provider does not route your LAN prefix, or a second source NAT in your own tables (see [NAT](how-it-works.md#nat)).
- The destination is covered by a route of the main table longer than /1 (/7 for IPv6), for example a VPN's or a static route, and does not use PolyWAN at all (the [main bypass](how-it-works.md#the-main-bypass)).
- A foreign rule with a priority below `rule_priority_base` matches the traffic: `check-config` lists them.
- A path is `up` and active but its uplink does not carry traffic beyond what the probes reach: see [an uplink is up although it does not work](#an-uplink-is-up-although-it-does-not-work).

## Services of the router stop working when every uplink is down

DNS resolution, time synchronisation, package downloads and VPN clients of the router open connections that are not bound to an uplink. Like the LAN's, they use the active set unless a local policy, a portal-login window or a VPN routes them, and those that reach an empty active set are rejected (the kernel can retry an IPv6 connection from another address: [IPv6 traffic of the router leaves through a drained line](#ipv6-traffic-of-the-router-leaves-through-a-drained-line)). This is intended: no default route of the operating system is ever used behind PolyWAN's back. They work again as soon as a path is usable. A program that must reach a host through a given uplink whatever its health can bind to that uplink's address (for example `ping -I 203.0.113.10`): such traffic follows that uplink while it is ready, also when drained.

Traffic bound to an interface instead of an address (`ping -I wan0`, `SO_BINDTODEVICE`) behaves differently: PolyWAN only guarantees that it does not leave through another interface. If no route answers the lookup through the bound interface, the kernel treats an IPv4 destination as on-link. On Ethernet, the router sends ARP requests for the destination and generally loses the packet; on a point-to-point link, it sends the packet to the peer. An IPv6 lookup can fail with "network unreachable" or be retried with a source address from another interface. See [traffic of the router itself](how-it-works.md#traffic-of-the-router-itself).

## An uplink goes down although it works

The path is `down` with reason `probe_failed` (in the round that took it down, fewer than `required_reachable` targets answered) or `quality_degraded` (that round violated a quality gate). Look at its statistics in `polywan status`, and at `polywan_probe_samples_total` by target if metrics are enabled.

- The provider filters ICMP, or the targets drop it from your addresses: use TCP targets, such as `tcp:1.1.1.1:443`. When every ping of a path that is down goes unanswered, PolyWAN tries TCP connections to port 443 of the same targets, 30 seconds after the path went down and every 10 minutes after that, without changing its health; if enough of them succeed, the status shows [`ping_unanswered`](limits.md#ping_unanswered) with the TCP targets to configure. A network with a login page can also answer TCP connections to any address, which is why the default targets stay ICMP: run `polywan portal-login` with the line's name in that case instead.
- One target is unreachable through this provider: replace it, or keep more targets than `required_reachable`.
- High-latency links (satellite, some 5G and LTE): raise `timeout`, keeping `timeout × attempts` below `interval`.
- `max_loss`, `max_rtt` or `max_jitter` are too strict for the link.
- After a quality gate takes a path down, a round counts as passed only when the last `quality_window` rounds no longer violate the gate, and the path needs `rise` passed rounds in a row to return. With the defaults, that takes up to 8 rounds after the link recovers for good: about 40 seconds for a line probed every 5 seconds, and about 8 minutes for a standby line probed every 60 seconds (`standby_interval`). See [quality gates](configuration.md#quality-gates).

## An uplink is up although it does not work

- The targets are too close: the provider's own router, its DNS servers, or anything inside its network answer while the provider is cut off from the internet. Use distant anycast services of several operators, as the defaults do.
- `required_reachable = 1` lets a link that loses most packets pass whenever one probe of one target gets through; keep it at 2 or more, with more targets than that.
- A partly broken link: quality gates (`max_loss`, `max_rtt`) turn a high loss or latency into a failure.
- The statistics shown without gates may look better than the link: rounds end as soon as their outcome is certain, so late answers and slower targets are under-represented. [Quality gates](configuration.md#quality-gates) explains this.

## An uplink flaps up and down

Look at the transitions in `polywan events`. Raise `fall` and `rise`, or add targets so that more of them than `required_reachable` remain; if `quality_degraded` alternates with `probes_recovered`, the gate is close to the link's normal behaviour. Carrier flaps (`carrier_lost`) come from the link itself, its cable or the modem.

## An IPv6 path never becomes ready

The path is `down` and not ready with reason `gateway_lost` or `address_lost`. PolyWAN reads the IPv6 default route and addresses that the kernel or the network manager installed from the provider's Router Advertisements; it does not configure them.

- [`accept_ra_disabled`](limits.md#accept_ra_disabled): the uplink has `accept_ra = 1`, which the kernel ignores once forwarding is on (PolyWAN enables it on a router with downlinks). Set `net.ipv6.conf.IFACE.accept_ra = 2`, or let systemd-networkd or NetworkManager handle Router Advertisements ([Router Advertisements on the uplinks](recipes/ipv6.md#router-advertisements-on-the-uplinks)).
- When no IPv6 default route appears within 30 seconds of startup or of the link coming up, the status shows [`ipv6_gateway_missing`](limits.md#ipv6_gateway_missing) with the likely cause: `accept_ra = 1` with forwarding; `accept_ra = 0` with no user-space client installing the route; or no Router Advertisement with a non-zero router lifetime arrived at all. A static `gateway` (usually the provider router's link-local address, for example `fe80::1`) avoids depending on Router Advertisements.
- The log says `the only default routes on IFACE use a nexthop group`: something installed the default route through a nexthop group, which PolyWAN does not use. Configure a static `gateway`, or install the route differently. Routes through a single nexthop object, which systemd-networkd installs for Router Advertisements, work.
- The provider gives only a prefix for your LAN (DHCPv6 prefix delegation) and no address on the uplink: the uplink has no source of its own. This works only with a static `source` assigned to another interface (typically the router's LAN address from the delegated prefix) and `nat = "snat"`.
- A previously ready path can stay `address_lost` for a few seconds after `ip link set IFACE down` followed by `ip link set IFACE up`. With the kernel default `net.ipv6.conf.IFACE.keep_addr_on_down = 0`, the interface loses its IPv6 addresses when it goes down. The path becomes ready again once the next Router Advertisement configures the address and duplicate address detection finishes. Nothing needs fixing: the path comes back by itself.

## The status is degraded

`polywan status` shows the overall status on its first line, then the reduced features, each with its findings, and the other findings. Each finding names its object and its code; `polywan status --details` adds the remedy, and the code's entry in [limits and compatibility](limits.md#finding-codes) says what it means. The degraded findings you are most likely to meet:

- [`apply_failed`](limits.md#apply_failed): an operation on a route, rule, sysctl or the nftables table failed and is retried; the log names it.
- [`ownership_conflict`](limits.md#ownership_conflict): another program keeps removing PolyWAN's rules, routes or table.
- [`policy_transition`](limits.md#policy_transition): a failed replacement of the local policies' rules leaves a temporary rule that refuses the router's own new connections; PolyWAN retries.
- [`foreign_flowtable`](limits.md#foreign_flowtable): another program's flowtable covers a configured interface or a device below one.
- [`offload_removal_failed`](limits.md#offload_removal_failed): PolyWAN could not remove its own flowtable.
- [`external_ruleset_missing`](limits.md#external_ruleset_missing): in external firewall mode, the table of `polywan export-nft` is not loaded.
- [`external_ruleset_mismatch`](limits.md#external_ruleset_mismatch): in external firewall mode, the loaded table differs from the configuration.
- [`foreign_rule_in_range`](limits.md#foreign_rule_in_range): another program's rule is among PolyWAN's.
- [`foreign_route_in_range`](limits.md#foreign_route_in_range): another program's route is in one of PolyWAN's tables.
- [`foreign_rule_after_guard`](limits.md#foreign_rule_after_guard): a tool's rule after PolyWAN's, usually a VPN in automatic mode.
- [`overlay_not_derived`](limits.md#overlay_not_derived): PolyWAN cannot derive a declared overlay's routing.
- [`kill_switch_compromised`](limits.md#kill_switch_compromised): another program changed what the kill switch relies on; PolyWAN repairs it.
- [`kill_switch_unmanaged_family`](limits.md#kill_switch_unmanaged_family): with the kill switch on, a line offers a family the configuration does not enable on it.
- [`groups_unavailable`](limits.md#groups_unavailable): groups cannot mark their programs' sockets.
- [`group_conflict`](limits.md#group_conflict): two groups would mark one control group.
- [`handshake_mismatch`](limits.md#handshake_mismatch): a registered service's start-up handshake is missing or altered.
- [`config_invalid`](limits.md#config_invalid): (in the status) a `unit` policy names a slice that holds PolyWAN itself.
- [`service_unattached`](limits.md#service_unattached): a registered service runs without its group.

## Flow offload is suspended

`polywan status --details` shows flow offload's state; while offload is `suspended`, it also lists every reason with its code and the time it began. For a candidate configuration, `check-config` reports the causes it can detect as conditions that would suspend offload. It cannot predict runtime failures and retirement storms, which the running daemon reports in its status and events. Each finding names the rule, interface or route and its remedy. With `flow_offload = "auto"` (the default) every cause suspends offload until it is gone, and offload resumes by itself; with `"on"`, only the causes whose entry says "also with `on`" suspend it (confirmed incompatibilities, PolyWAN's own failures and an ownership conflict), and the others are warnings. What each code means and what to do is in its entry. The list of [flow offload codes](limits.md#flow-offload-codes) says which suspend also with `"on"`.

These suspend offload:

- [`offload_established_rule`](limits.md#offload_established_rule)
- [`offload_iptables_legacy`](limits.md#offload_iptables_legacy)
- [`offload_nfqueue`](limits.md#offload_nfqueue)
- [`offload_chain_priority`](limits.md#offload_chain_priority)
- [`offload_tc_mark_filter`](limits.md#offload_tc_mark_filter)
- [`offload_foreign_routing`](limits.md#offload_foreign_routing)
- [`offload_conntrack_zone`](limits.md#offload_conntrack_zone)
- [`offload_bridge_filter`](limits.md#offload_bridge_filter)
- [`foreign_flowtable`](limits.md#foreign_flowtable)
- [`offload_retirement_storm`](limits.md#offload_retirement_storm)
- [`offload_udp_timeout`](limits.md#offload_udp_timeout)
- [`offload_retirement_failed`](limits.md#offload_retirement_failed)
- [`offload_install_failed`](limits.md#offload_install_failed)
- [`offload_resync`](limits.md#offload_resync)
- [`ownership_conflict`](limits.md#ownership_conflict)

These only warn, and never suspend:

- [`offload_fwmark_rule`](limits.md#offload_fwmark_rule)
- [`offload_mark_write`](limits.md#offload_mark_write)
- [`offload_inspection_incomplete`](limits.md#offload_inspection_incomplete)
- [`offload_evidence_pressure`](limits.md#offload_evidence_pressure)
- [`offload_neighbour_overflow`](limits.md#offload_neighbour_overflow)
- [`offload_ipsec_unfollowed`](limits.md#offload_ipsec_unfollowed)

## A line or a downlink is not accelerated

`polywan status --details` shows flow offload's state and `polywan status --json` shows, in `uplinks[].offload` and `downlinks[].offload` while the engine runs, whether offload can use each uplink and downlink. While offload is `inactive`, nothing is accelerated: the status gives the reason (`off`, `external_mode`, `host_mode` or `kernel`), and [`offload_inactive`](limits.md#offload_inactive) gives the remedy for each; the kernel releases offload needs are in [kernels](limits.md#kernels). With `flow_offload = "on"`, host mode and old kernels also give [`flow_offload_ignored`](limits.md#flow_offload_ignored).

While offload is active, an interface that is not eligible keeps its connections on the normal path, with one of these reasons (its message says what to do):

- `disabled`: `offload = false` on its `[[uplink]]` or `[[downlink]]`.
- `absent`: the interface does not exist.
- `unsupported_device`: the interface, or a device below it (a bridge's port, a VLAN's lower device or a PPPoE session's device), is of a kind offload does not accelerate: a bond, a VLAN over a bridge, a stacked or 802.1ad VLAN, a VRF device, macvlan, a DSA switch port, a tunnel, a VPN or a TAP device outside a bridge. This reason also applies when the interface is itself a port of another device, when a lower device lives in another network namespace, or when either has a name nftables cannot list or belongs to a stack with more devices than offload can list. See [interfaces that can be accelerated](flow-offload.md#interfaces-that-can-be-accelerated).
- `ppp_unidentified`: PolyWAN cannot tell which Ethernet device the PPP device runs over. Start its PPPoE connection with NetworkManager, or with pppd and its kernel-mode PPPoE plugin, with the options on pppd's command line or in a file of `/etc/ppp/peers`, and restart the connection after editing them. The daemon's log says what each source found (`ppp0: a PPP link neither NetworkManager nor a pppd process identifies`); [PPPoE lines](flow-offload.md#pppoe-lines) lists the cases that stay unidentified.
- `ppp_not_pppoe`: the PPP device is a serial, L2TP or PPTP link, or PPPoE run by a user-mode client, and offload accelerates kernel-mode PPPoE only.
- `kernel_pppoe`: on Linux 6.19 to 7.0 (Ubuntu 26.04's kernel among them) offload sends PPPoE packets with an empty destination address, which the provider's equipment discards. Update the kernel to 7.1 or later to accelerate the line; everything else is accelerated as usual.
- `kernel_tagged_vlan`: before Linux 6.19, offload leaves out the VLAN tag that a VLAN-aware bridge adds on a port, so the packets would reach another network; the message names the port and the VLAN. Update the kernel to 6.19 or later, or send the bridge's own VLAN (its PVID) untagged on that port.

## Connections break

- **At failover**: ordinary connections pinned to an uplink that stops being ready are rejected, not moved, and break; clients must reconnect through another uplink. A declared overlay's own transport can continue through another line, and IPv4 traffic bound to an interface can still be sent on-link through that interface. Connections pinned to an uplink that is only `down` (probes failing, link still ready) keep using it.
- **On a reload that removes an uplink**: while another line carries the same address family, connections still pinned to it are rejected until they expire, with the same exceptions as at failover. With [UDP recovery](flow-offload.md#udp-recovery) enabled, PolyWAN evaluates eligible forwarded UDP flows without the usual 15-second delay once the removal is applied. If a usable alternative exists, PolyWAN tries to end those flows; the next packet of each flow it ends is routed again.
- **UDP flows on a failed line**: with [UDP recovery](flow-offload.md#udp-recovery) enabled, PolyWAN evaluates eligible forwarded UDP flows after a path has remained down for 15 s following a failed reachability check or loss of readiness, once the routing changes have been applied. A quality gate alone does not trigger recovery. If a usable alternative exists, PolyWAN tries to end those flows; the next packet of each flow it ends is routed again. Recovery excludes local and inbound traffic, flows tracked or expected by a conntrack helper, and flows without the required labels. For `udp_unlabelled_flows` (flows that started before PolyWAN's label rules), run `polywan reset-udp-flows UPLINK`, or, for an uplink no longer configured, the command without a name, which covers every line (`--dry-run` shows the flows first); for `udp_undeclared_flows` (flows from an interface that is not a downlink), declare the interface as a `[[downlink]]`; and for `sip_helper`, disable the helper unless a device needs it.
- **When the uplink's address changes** (a new DHCP lease, a PPP reconnection): with masquerade, the connections' translated source address is gone, and they break.
- **Conntrack**: a flushed or expired conntrack entry forgets the connection's uplink, and its next packet may be balanced to another uplink, which breaks it. A full conntrack table (the kernel logs `nf_conntrack: table full, dropping packet`) makes the kernel drop packets; raise `net.netfilter.nf_conntrack_max`. Packets conntrack considers invalid are not marked. `notrack` rules in your ruleset for data traffic disable pinning for it, and `check-config` warns about them.
- **The nftables table was flushed**: a `flush ruleset` deletes PolyWAN's table too: Debian's default `/etc/nftables.conf` starts with one, so reloading `nftables.service` with it, or stopping the service, removes PolyWAN's marking. PolyWAN notices the deletion and restores its table within a second; connections that start in that second are not kept on their line. After more than 3 removals in 5 minutes, PolyWAN restores it only at each full reconciliation (every `reconcile_interval`, 60 s by default) and once 5 s after the last removal, and the status shows [`ownership_conflict`](limits.md#ownership_conflict); with the kill switch on, it is always restored at once. Delete only your own tables in your ruleset file instead of flushing everything.
- **Another program's flow offload**: a flowtable of another program (a firewall manager's, OpenWrt's software offloading) accelerates connections past PolyWAN's line choice and kill switch; the status shows [`foreign_flowtable`](limits.md#foreign_flowtable). PolyWAN's own flow offload keeps each connection on its line.
- **Local-network connections when PolyWAN starts or reloads, with the kill switch on**: Linux 6.18.50, 7.0 and 7.1 (measured) briefly treat a newly created interval set as empty while committing a ruleset. It is fixed upstream by commit `1e3b9e1c77fe` ("netfilter: nf_tables: call set ops .commit when building new ruleset blob"). PolyWAN recreates its table at each start, restart or upgrade, and at each reload that changes the table's structure. If a packet on a connection to an uplink's local network (the modem, or a NAS behind it) leaves during those few microseconds, it is rejected as if it were not local, and a TCP connection is reset. Nothing leaves outside the VPN: the error is on the blocking side. A connection with traffic in flight at that instant (a large copy to the modem's network) breaks and must be started again; interactive sessions are rarely affected. Linux 6.1 and 6.12 (Debian 12 and 13) are not affected; the releases between 6.12 and 6.18 were not measured, and later releases are affected until they carry the fix.

## A rejected connection waits for its timeout

A connection that PolyWAN rejects (an empty active set, a terminal policy without a usable line, a pinned uplink that is no longer ready, the kill switch) normally fails at once, with "Network is unreachable", "No route to host" or a reset. Sometimes the same program waits for its own timeout instead. The kernel limits how many of these errors it sends to one host in a short time (for IPv4, `net.ipv4.route.error_cost` and `net.ipv4.route.error_burst`), and a client can miss an error that arrives while it is still connecting: its attempt then times out. The connection was rejected all the same, and nothing left through another line.

**What to do:** run `polywan status --details` to find out why it is rejected; check the active set, the line's health, the policy's selection and the destinations blocked by the kill switch. A program that retries gets its error at a later attempt.

## IPv6 traffic of the router leaves through a drained line

The router's own IPv6 connections that are not bound to an address normally follow the balancing. When their first lookup is rejected (for example while the active set is empty), the kernel picks a source address among those of all interfaces and tries again, and that address's rule then sends the connection through its line while that line is ready, even when it is drained, has no `priority` or is outside every selection: see [the IPv6 retry](how-it-works.md#traffic-of-the-router-itself). PolyWAN cannot tell this retry from a program that chose the address.

**What to do:** nothing, if the traffic may use that line. To keep the router's traffic off a line entirely, bind the program to another line's address or interface, or turn the kill switch on: the retry then leaves directly through a line only where one of the kill switch's exceptions applies.

## Port forwarding or inbound connections do not work

- Inbound connections work on every ready uplink, also one without `priority` or drained: if they fail, check your DNAT rules and your `forward` and `input` chains first.
- DNAT must run after PolyWAN's prerouting chain (priority −150): the usual `dstnat` priority −100 does.
- `src_valid_mark` must be 1 on the uplink (PolyWAN sets it with `manage_sysctls = true`); otherwise the reverse-path check drops inbound forwarded packets.
- `check-config` warns when a downlink's prefix is not in the main table: replies towards that network would then follow an uplink instead.
- An nftables `fib`-based reverse-path filter must include the mark and run after PolyWAN's prerouting chain, and on Linux 7.1 it needs a main table without IPv6 default routes: see the [reverse-path filtering recipe](recipes/reverse-path-filtering.md).

## DHCP leases not renewed or not acquired

**Symptoms:** the client's log shows repeated Renew or Request messages without answers, then Rebind, or an interface that never gets its DHCPv6 address or prefix while another uplink is active.

**DHCPv4 through a provider relay:** nothing is needed where the provider answers the broadcast rebind at T2, which the client falls back to. To keep renewals on their line, use a client that binds the renewal to the leased address: systemd-networkd and NetworkManager do, ISC dhclient and dhcpcd do not.

**DHCPv6 with the Server Unicast option:** configure the DHCPv6 server without the option, if it is yours or your provider can change it; or use a client or mode that ignores the option, as NetworkManager 1.52.1's internal client and dhcpcd outside manager mode (one dhcpcd per interface, for example `dhcpcd wan0`) were observed to do. ISC dhclient avoids the acquisition problem, but keeps the renewal limitation described below.

Why, and which clients are affected:

Ordinary DHCP, DHCPv6, Router Advertisement, neighbour discovery and PPP traffic needs no special routing rule. The generated firewall has separate filtering exceptions for the router's own DHCP and neighbour discovery traffic, including under the kill switch. For routing, DHCPv4 discovery, requests and rebinding use packet sockets; the main bypass routes link-local and on-link traffic, the local table routes IPv6 multicast, and PPP control traffic is not routed. This was tested with systemd-networkd, NetworkManager, ISC dhclient, dhcpcd, the kernel's SLAAC and pppd as clients, and Kea as the DHCPv6 server, with an empty active set. Two cases of unicast traffic to a server that is not on the link are exceptions.

**DHCPv4 renewal through a provider relay.** When the DHCP server is not on the link (the provider uses a relay), the renewal at T1 is a unicast message to it. ISC dhclient and dhcpcd send it without binding it to the leased address, so for PolyWAN it is a new connection of the router: it is rejected while the active set is empty, and balanced over the active set otherwise, possibly through another uplink, where the server does not answer. The client then falls back to the broadcast rebind at T2, which succeeds if the provider answers rebinds. With very short leases a client may let the lease expire before rebinding; this was observed with ISC dhclient and 2-minute leases, also without PolyWAN. systemd-networkd and NetworkManager bind the renewal to the leased address: it then follows the uplink's `from` rule and is not affected.

**DHCPv6 with the Server Unicast option.** A DHCPv6 server can tell clients to send later messages by unicast to its address (the Server Unicast option, obsoleted by RFC 9915). Those messages follow ordinary routing, and PolyWAN does not guarantee their delivery independently of the active set. This can prevent the **initial acquisition** of an address or a delegated prefix, not only its renewal:

- dhcpcd 10.1.0 and 10.3.0 in manager mode (a single process managing all interfaces) send Request and Renew by unicast without specifying a source address or an interface. They are rejected while the active set is empty, and balanced otherwise. If the Request is hashed to another uplink, through which the server is unreachable, acquisition fails, and retransmissions keep the same addresses and ports, so they keep choosing that uplink. Acquisition has no rebind to fall back to; an empty active set can also block it until a suitable uplink becomes active.
- ISC dhclient 4.4.3-P1 sends Request by multicast, so acquisition works, but Renew by unicast, bound to the interface and with a link-local source. It goes through the interface's member of the balancing route while that uplink is active, and is rejected otherwise; it never leaves through another interface. Binding to the interface therefore does not by itself guarantee delivery outside the active set.
- After a failed renewal, the tested clients send a multicast Rebind at T2; addresses and prefixes are then kept only if the server answers before they expire.
- NetworkManager 1.52.1's internal client ignored the option in PolyWAN's tests. systemd-networkd's handling of it was not tested.

## systemctl reload fails

`systemctl reload polywan` runs `polywan reload`, which succeeds only when the new configuration is applied. `journalctl -u polywan` shows its message:

- The configuration is invalid: the errors are listed, and the running configuration is kept. `polywan check-config` shows the same errors before you reload.
- A step failed while applying: PolyWAN keeps retrying it, and the status is `degraded` (`apply_failed`) meanwhile. Nothing is rolled back.
- `reload: unknown`: the command could not confirm the outcome. Possible causes: the daemon was busy and may or may not have accepted the request; the daemon accepted the reload and is still applying it after failing to confirm it within 8 seconds; or the reload changed the control socket's path or access, closing the connection that sent the request. `polywan events --json` shows the outcome: a `config_reloaded` event whose `new` is the file's digest (its `reason` is `applied`, `partial` or `superseded`), or a `reload_failed` event with that digest; `polywan status --json` shows the digest the daemon runs (`daemon.config_digest`). Check both before you run the reload again. For changes of the control socket, restart the daemon instead.
- A structural setting or `state_dir` changed: they cannot change on reload (see [the daemon does not start](#the-daemon-does-not-start) for structural settings, and [state directory](configuration.md#state-directory) for moving it).

With a non-default `api.socket`, the unit's `ExecReload=` needs a drop-in with `--socket`, as described in [changing the unit](installation.md#changing-the-unit).

## Stopping or removing left routing behind

With the default `on_shutdown = "keep"`, stopping the daemon leaves its routing in place on purpose: routing keeps working, without health checks. To remove it, run `polywan cleanup` while the daemon is stopped.

PolyWAN's flowtable (flow offload) is different: the service removes it after every exit of the daemon, a crash included. If it is left (the whole service killed, a failed removal), run `polywan remove-offload`; to end a stuck daemon without stopping that removal, use `systemctl kill --kill-whom=main --signal=KILL polywan` ([stopping, crashes and other service managers](flow-offload.md#stopping-crashes-and-other-service-managers)).

If a cleanup was interrupted (the unit's stop timeout of 30 s expired, the system lost power, a kernel operation failed), the manifest in `/var/lib/polywan` is kept: run `polywan cleanup` again; it removes what is left, with the same configuration or the recorded settings, and deletes the manifest only when everything is gone. If the package was removed while the cleanup was skipped (the daemon was still running, or the configuration was missing or not at the default path), the removal printed instructions; with the binary gone, install it again (package or static binary) and run `polywan cleanup --config PATH`.

## polywan status cannot connect

- `No such file or directory` or `Connection refused`: the daemon is not running, or the status socket is disabled (`api.status_socket = ""`) or at another path (`--socket`).
- `Permission denied`: the status socket is restricted to `api.status_group`, or, for commands of the control socket, you are not in `api.group` (log in again after being added to it).
- `404 Not Found` from `drain`, `reload` and the other commands: they were sent to the status socket with `--socket`; use the control socket.

## Email does not arrive

See [email](email.md): run `polywan notify-test`, which tests through the daemon, inside its sandbox, and prints the mail program's exit status and error output.

While the mail program fails, PolyWAN queues the notifications and sends them together as one `PolyWAN delayed notifications` message once the mail program accepts mail again, or within the `PolyWAN outage summary` when an outage ends meanwhile. PolyWAN drops and counts the oldest changes only when the queue exceeds the limits in [retries until accepted](email.md#retries-until-accepted). The status shows [`email_failing`](limits.md#email_failing) while sending fails, [`email_state_not_persisted`](limits.md#email_state_not_persisted) when the waiting notifications cannot be saved, and [`email_state_unreadable`](limits.md#email_state_unreadable) when the saved ones could not be read at startup.

## Hooks do not run

Each hook's end, with its exit status and output, is in the log (`journalctl -u polywan`, lines `hook finished` and `hook failed`); `polywan notify-test` runs every hook once and prints how each ended. A hook runs only for the event types in its `events`, as `notify.hook_user`, inside the service's sandbox (see [hooks](configuration.md#hooks)); a hook that works from a shell but fails under the service may be stopped by the sandbox (see [below](#a-hook-or-the-mail-program-fails-only-under-the-service)).

- `hook_user_invalid` in the status: the account `notify.hook_user` names now has UID 0 or primary group GID 0, which would run hooks with root's privileges, so no hook runs. Give the account another UID and primary group, or set `notify.hook_user` to another unprivileged account such as `nobody` and run `polywan reload`; hooks run again at the next event, and the warning goes away.
- `hooks not run: hook user "NAME" not found` in the log: the account was removed after PolyWAN started. Create it again, or name another one and reload.

## A hook or the mail program fails only under the service

Under the packaged unit, hooks and the mail program run inside the service's sandbox (`systemctl cat polywan`), which can block a program that works from your shell. Read the error first: `polywan notify-test` runs every channel through the daemon and prints how each ended, with its error output. Errors such as `Permission denied`, `Operation not permitted` or `Read-only file system`, or a program killed by signal 31, point to the sandbox; other differences from your shell (the hook runs as `notify.hook_user`, with no supplementary groups, from `/` and with a minimal environment) can explain the failure too, so check those as well. `polywan notify-test --offline`, run with the service stopped, tests outside the sandbox: a success there does not prove that the sandbox is the cause, only that it may be.

What the sandbox forbids hooks, and what to do:

- Writing outside PolyWAN's own directories, because the rest of the file system is read-only: give hooks their own account and a directory that account can write. Avoid `nobody`, which other software shares; any directory `nobody` can write is writable by all of that software.

  1. Create the account and the directory:

     ```sh
     useradd --system --user-group --no-create-home --shell /usr/sbin/nologin polywan-hook
     install -d -o polywan-hook -g polywan-hook -m 0700 /var/lib/myhook
     ```

  2. Allow the directory with a drop-in (`systemctl edit polywan`):

     ```ini
     [Service]
     ReadWritePaths=/var/lib/myhook
     ```

  3. Set `notify.hook_user = "polywan-hook"` in the configuration.
  4. Restart the service, which applies both: `systemctl restart polywan`.

  Use that directory instead of `/tmp`, which is private to the service, to leave files for other programs.
- Runtimes with a just-in-time compiler (Node.js, Java, .NET, LuaJIT), which need memory both writable and executable; shell and Python scripts are not affected. The drop-in:

  ```ini
  [Service]
  MemoryDenyWriteExecute=no
  ```

- Reading files under `/home` or `/root`, which are hidden: keep the hook's files elsewhere, for example under `/etc` or `/usr/local`.
- Files readable by others: the service creates files readable by their owner alone (umask 0077); set the mode in the hook itself (`umask 022` at its start, or `chmod`).
- Anything that needs privileges or other system access (sudo or setuid programs, devices, containers, sockets other than IPv4, IPv6, Unix and netlink): hooks run unprivileged by design, so hand the work to another service. With the directory above, a path unit starts it whenever the hook writes a file there:

  ```ini
  # /etc/systemd/system/myhook.path
  [Path]
  PathChanged=/var/lib/myhook/request

  [Install]
  WantedBy=multi-user.target
  ```

  ```ini
  # /etc/systemd/system/myhook.service
  [Service]
  Type=oneshot
  ExecStart=/usr/local/sbin/myhook-privileged
  ```

  Then `systemctl daemon-reload && systemctl enable --now myhook.path`, and let the hook write `/var/lib/myhook/request`. The privileged program runs as root on a request that the hook account can write: treat the file's contents as untrusted input (better, use it only as a trigger and read nothing from it).

Each drop-in loosens the sandbox for PolyWAN too: add only what the hook needs. For the mail program, see [email](email.md): msmtp submitting to a server works inside the sandbox unchanged, while local mail servers' `sendmail` commands need what the sandbox forbids.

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

The window also ends by itself after its time. If the login needs longer, run the command again: it extends the window and never shortens it. Use a browser whose connections reach the default stage. A matching local policy takes precedence while it has a selected line, whether terminal or falling through; if its selection is empty, a terminal policy refuses the connection, whereas a falling-through policy lets it reach the portal-login stage; with the kill switch on, it may then leave through the portal line only if that line is one of the policy's. Using a browser with no matching local policy avoids both restrictions. While the window is open, other programs' new connections that no policy claims also go through that line and may fail until you have logged in. See [portal-login](api.md#portal-login) for the refusals and what the window does with the kill switch on.

Where NetworkManager runs, `polywan status` shows [`portal_detected`](limits.md#portal_detected) when NetworkManager reports a login page on a line's device, with the command to run; it disappears when NetworkManager's connectivity for the device changes. With the kill switch on, NetworkManager's own connectivity check is blocked, so `portal_detected` cannot appear, and a WireGuard overlay that never connects shows `overlay_not_connecting` instead, naming the line when it can: run the command above for that line. A line behind a portal that lets your probe targets through shows `up` while web pages do not load; try a TCP probe target that the portal does not pass, or look at the connectivity state NetworkManager shows for the device.

## A service does not start, or starts without its group

A service that a local policy names with `unit` runs PolyWAN's start-up handshake before its main process (see [services and slices](local-policies.md#services-and-slices)). Its journal says what happened: `journalctl -u NAME.service`.

- `does not start: start PolyWAN first`: the service's policy is terminal (`--fail-closed`), and PolyWAN was not running. Start PolyWAN, then the service (`systemctl reset-failed NAME.service` first if it used up its start limit).
- `may not start (groups_unavailable)`: groups are unavailable and the policy is terminal; `polywan status` says what is missing.
- `may not start (not_registered)`: no policy names the service by this name: the drop-in is left from an earlier configuration. Run `systemctl daemon-reload`.
- `may not start (peer_mismatch)`: the handshake does not run inside the service it names: a drop-in copied to another service, or a command run by hand. Remove the copied line.
- `may not start (manager_unreachable)`, or `starts without its group` with the same reason: the system manager did not answer PolyWAN in time, as can happen early at boot or on a very busy host. For a service with a terminal policy, the handshake starts new attempts for up to 30 seconds; an attempt already in progress can finish later, so the handshake can take about 45 seconds in all. Start the service again with `systemctl start NAME.service`, and if it keeps failing, check that D-Bus is running with `systemctl status dbus`. Any other service that started without its group is attached in place once the manager answers.
- `starts without its group`: PolyWAN let the service start outside its group (groups unavailable for a policy that falls through, a service added to the file but not reloaded yet, a conflict, or PolyWAN not running). Fix the cause, then restart the service.

`polywan status` shows each registered service's attachment and handshake: `kept_from_starting` and `service_kept_from_starting` name a service its handshake stopped, until it runs.

## A launched program does not start

`polywan launch NAME -- PROGRAM` normally runs PROGRAM only after PolyWAN has attached its scope (see [the launcher](local-policies.md#programs-the-launcher)). If groups are unavailable and every policy of the group falls through, the launcher runs PROGRAM without its group and prints a warning. It exits with status 127 if PROGRAM cannot be found, or with status 126 if PROGRAM cannot be executed for another reason. When a launch is refused or attachment fails, it exits with status 1 and explains the cause and remedy on standard error:

- `your session has no message bus`: install `dbus-user-session` (Debian and Ubuntu), log out and in again. Typical of servers reached over SSH.
- `you have no user manager` (`no_user_manager`), or `the process is not in a scope of your user manager` (`invalid_scope`): log in through a session that starts `systemd --user` (an SSH or desktop login does), and launch from it.
- `no answer on /run/polywan/api.sock`: PolyWAN is not running, or you are not a member of `api.group` (`polywan` by default): `sudo usermod -aG polywan USER`, then log in again.
- `covered_by_unit`: your session runs inside a slice or service that has a policy of its own (`unit = "user.slice"`, for example), which applies to everything in it and takes precedence over the launcher group. Run the program without `polywan launch`: it follows that policy. Only the administrator can change this, by narrowing or removing the `unit` policy ([`group_covered_by_unit`](limits.md#group_covered_by_unit)).
- `unknown_launcher`: no policy names the group: check `launcher =` in the configuration and reload.
- `groups_unavailable`: groups are unavailable and a policy of the group is terminal; `polywan status` says what is missing.
- `attachment_failed`: the kernel refused the attachment, the request timed out or an attachment limit was reached. Launches, `--pid` attachments and followed scopes share a limit of 256 per non-root user, and together with applications they share 3584 of 4096 total attachments. The message identifies the cause; for a kernel refusal, the daemon's log has the kernel's error. Launch again once fixed: PolyWAN does not retry a launch by itself.

A program that started but ended when you logged out was stopped with your user manager: enable lingering (`loginctl enable-linger USER`).

## An application or a launched program does not follow its policy

`polywan status --json` lists each group's control groups under `attached`. `polywan applications` lists the running applications, their ids and the group that has attached them.

- An `application` policy matches nothing: the id is not the one the program's control group carries. Run the program, then `polywan applications`, and copy its id (see [applications](local-policies.md#applications)). A program started from a terminal runs in the terminal's control group and is no application: start it with `polywan launch`. A program listed as "not an application id" cannot be named by a policy either.
- Some connections of an application or a launched program are not marked: those it opened before PolyWAN attached its control group (an application already running when the policy was added, or before PolyWAN started), or right after it moved to a scope of its own. Restart the program.
- [`group_covered_by_unit`](limits.md#group_covered_by_unit): the program runs inside a slice or service that PolyWAN has attached for a `unit` policy (`unit = "user.slice"` covers every user's session), and that policy takes precedence over `application` and `launcher` policies there. `polywan status --json` lists the affected control groups under `covered`, together with the group that covers each one. Narrow or remove the `unit` policy if the application should follow its own.
- [`launch_not_followed`](limits.md#launch_not_followed) with reason `group_conflict` after `polywan launch` of a program that an `application` policy also names: the application policy attached the program's scope first, and it stays. Remove one of the two policies for that program.
- `launch_not_followed`: a launched program moved to a scope of its own (as Chromium, Electron programs, Snap and Flatpak applications do), and PolyWAN proved the program came from the launch but could not attach the scope. The message states the cause (another group already holds the scope, PolyWAN reached its attachment bound, or the kernel returned an error) and gives the manual attachment command, `polywan attach NAME --pid PID`. PolyWAN keeps trying while the scope lives.
- [`unmatched_scope`](limits.md#unmatched_scope): a scope of this kind appeared within a minute of a launch by the same user, but PolyWAN cannot prove the scope comes from a launch, typically because a wrapper started the program and exited before the program moved. If it is a program you launched, attach it with the command the message gives; otherwise it is an unrelated application of the same user started in that minute, and the message goes after 10 minutes. Applications started later, while a launched program stays open, are not reported, nor are the scopes of programs launched before PolyWAN restarted. To avoid it, have the wrapper `exec` the program, or launch the program itself.
- [`launch_not_followable`](limits.md#launch_not_followable): PolyWAN does not follow a launch's moved programs into a new scope when the launch record was missing at startup (`record_missing`) or while the limit on launches awaiting following is reached (`bound`). If PolyWAN could not write the record (`unrecorded`), it continues following moved programs in the current run and tries to save the record again at the next change; following is lost if PolyWAN restarts before a later write succeeds. Attach a moved program by hand with `polywan attach NAME --pid PID`, or launch it again.
- [`scope_watch_limit`](limits.md#scope_watch_limit): applications and moved programs can be attached up to 30 seconds late, and the message identifies the cause. Raise `fs.inotify.max_user_watches`, `fs.inotify.max_user_instances` or `LimitNOFILE=` if indicated; PolyWAN's own watch limits cannot be raised. For any other watch failure, check the kernel log.

## Other findings in check-config and the status

`check-config` and the daemon report conditions that do not stop PolyWAN but that you should know about, each with its code, the object it concerns and, first, what to do. Each code's entry in [limits and compatibility](limits.md#finding-codes) gives its severity, what it means and the remedy. The ones met most often:

- Routing and the system: [`foreign_rule_before_range`](limits.md#foreign_rule_before_range) (a rule of another tool comes before PolyWAN's, such as strongSwan's at priority 220), [`downlink_prefix_missing`](limits.md#downlink_prefix_missing), [`accept_ra_disabled`](limits.md#accept_ra_disabled) (see also [an IPv6 path never becomes ready](#an-ipv6-path-never-becomes-ready)), [`sysctl_differs`](limits.md#sysctl_differs), [`clat_unsupported`](limits.md#clat_unsupported), [`family_not_enabled`](limits.md#family_not_enabled), [`line_family_unused`](limits.md#line_family_unused), [`notrack_rules`](limits.md#notrack_rules), [`foreign_nat`](limits.md#foreign_nat), [`foreign_mark_writer`](limits.md#foreign_mark_writer), [`foreign_label_writer`](limits.md#foreign_label_writer), [`sip_helper`](limits.md#sip_helper), [`nft_path_forks`](limits.md#nft_path_forks).
- With the kill switch: [`unmanaged_egress_interface`](limits.md#unmanaged_egress_interface), [`kill_switch_unmanaged_default`](limits.md#kill_switch_unmanaged_default), [`wireguard_endpoint_name`](limits.md#wireguard_endpoint_name), [`tailscale_not_connected`](limits.md#tailscale_not_connected), [`bootstrap_record_missing`](limits.md#bootstrap_record_missing), [`local_network_blocked`](limits.md#local_network_blocked), [`local_network_dns_blocked`](limits.md#local_network_dns_blocked), [`local_network_not_covered`](limits.md#local_network_not_covered), [`connectivity_check_blocked`](limits.md#connectivity_check_blocked), [`overlay_not_connecting`](limits.md#overlay_not_connecting).
- With groups: [`unknown_service`](limits.md#unknown_service), [`unit_alias`](limits.md#unit_alias), [`groups_check_incomplete`](limits.md#groups_check_incomplete).
- When a line fails, for UDP recovery: [`udp_unlabelled_flows`](limits.md#udp_unlabelled_flows), [`udp_undeclared_flows`](limits.md#udp_undeclared_flows).
- Explanations: [`portal_detected`](limits.md#portal_detected) (see [behind a hotel or café login page](#behind-a-hotel-or-café-login-page)), [`provider_resolver_unpinned`](limits.md#provider_resolver_unpinned).

## Asking for help: the diagnostic report

When you ask for help, attach a diagnostic report:

```sh
# Writes polywan-report-YYYYMMDD-HHMMSS.txt (the time in UTC) in the current
# directory, readable by you only. Run it with sudo: as root it also reads the
# journal, PolyWAN's nftables table and the system checks.
sudo polywan bug-report
```

`--output PATH` writes it elsewhere and `--output -` to standard output; an existing file is never overwritten, nor a symbolic link followed. `--config PATH` and `--socket PATH` are those of `check-config` and `status`. The daemon need not run: a part that cannot be read says why in one line, for example that the daemon does not answer or that permission was denied ("run it with sudo"), and the report goes on. PolyWAN never sends the report anywhere. When it is written, the command prints its path with a reminder to read it before sharing.

**What it holds**, each part under a heading line `== NAME ==`:

1. *Report*: the report format's version, the time, the options given and what each placeholder below stands for.
2. *Versions*: PolyWAN's version and build, the kernel, the distribution, nftables and systemd.
3. *Status*: `polywan status --details`, then the status document.
4. *Recent events*: the newest 200 events, one JSON object per line, with how many older ones were left out.
5. *Configuration check*: `check-config` (with the system checks as root, of the file only otherwise). Diagnostics of the configuration file itself are shown as code, severity, line and key only, since their texts can repeat what the file holds; run `polywan check-config` on the machine for the full texts.
6. *Configuration*: the file without comments, with its secrets removed (below), its digest, and whether the daemon runs a different one. Line numbers match the diagnostics. A file larger than 1 MiB, not UTF-8 text or not valid TOML is left out, with its size or the position of the parse error.
7. *Interfaces*: `polywan interfaces`.
8. *Rules and routes*: every policy rule and the routes of every table but `local`, both families, in the style of `ip rule` and `ip route`.
9. *nftables*: PolyWAN's table, without the elements of its sets (needs root).
10. *Journal*: PolyWAN's journal of the current boot, its last 2000 lines (time, priority and message).

**What it removes**, in every part, the same value always with the same placeholder:

- secrets, wherever they appear: `<credential removed>` replaces the value after `PrivateKey`, `PresharedKey`, `password`, `passwd`, `secret`, `token`, `apikey`, `api_key` or `authorization`, the user information of a URL (`https://user:password@host`), `Bearer` tokens, and WireGuard keys (44-character base64 ending in `=`); `<private key removed>` replaces private keys in PEM form;
- every argument of a `notify.hook` command after the program: `<argument removed>`;
- the configured mail addresses, and any other address with a dotted domain: `<email-1>`, `<email-2>`… (systemd unit names such as `user@1000.service` stay);
- the names of the WireGuard overlays' servers and of tailscaled's control server: `<name-1>`… (Tailscale's own `controlplane.tailscale.com` and `login.tailscale.com` stay);
- the machine's host name, its short form and the names `/etc/hosts` gives it: `<hostname>`, as whole words in any case, also as the first part of a dotted name (`myhost.lan`) and inside interface or object names that the report otherwise keeps;
- public IP addresses: `<ipv4-1>`, `<ipv6-1>`…, with their port, prefix length and zone kept; `--keep-addresses` keeps them;
- hardware addresses, even with `--keep-addresses`: replaced by `<mac-1>`…, including the hardware address embedded in a link-local or private IPv6 address (`fe80::<mac-1>`) and the hardware address in an interface name that systemd derives from it (`enx<mac-1>`, the usual name of USB adapters and a phone's tethering);
- the USB serial number that the fixed-name advice of `polywan interfaces` shows (the value after `ID_SERIAL_SHORT=`): `<serial number>`, also with `--keep-addresses`.

**What it keeps**: interface names, private and link-local addresses (apart from that hardware address), the names of your lines, overlays, policies and groups, user ids, unit names and process names. It does not attempt to recognise other domain names, user names, mail addresses without a dotted domain that the configuration does not name, nor secrets that other programs write without one of the labels above: read the report before you share it.

Two side effects of removing whole words: a short hook argument, such as `-v`, is also removed wherever the same word appears elsewhere in the report; and a host name that is a common word or the distribution's name (a machine called `router` or `debian`) is replaced wherever that word appears, the distribution's name in *Versions* included.

**Bounds**: each section has a 1 MiB limit, except for status and events at 2 MiB each; the combined section limits total 12 MiB. When a section exceeds its limit, PolyWAN omits whole lines, rules, routes or events and reports how many it omitted when the count is available. If the status JSON document does not fit, PolyWAN omits the entire document and reports its size. Reading the journal may take up to 30 seconds on a large journal.
