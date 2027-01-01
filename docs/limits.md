# Limits and compatibility

What PolyWAN does not do, or does only under conditions, with the remedy where one exists: first the limits that no message reports, then [what PolyWAN leaves unreported](#not-reported-or-not-detected-reliably), then one entry per [code](#finding-codes) that `polywan status`, `check-config`, `reload` and the log report.

## Flow offload

Which interfaces and connections offload accelerates, what it changes for you, IPsec, and what runs after a crash are in [flow offload](flow-offload.md#flow-offload); its setting is in [configuration](configuration.md#flow-offload). Under a service manager other than the packaged systemd unit, run `polywan remove-offload` after every exit of the daemon ([stopping, crashes and other service managers](flow-offload.md#stopping-crashes-and-other-service-managers)).

### Kernels

| Kernel | What happens | Remedy |
|---|---|---|
| Before 6.1.56 within 6.1, every 6.2.y to 6.4.y, before 6.5.6 within 6.5 | Offload is `inactive` with the reason `kernel`, in every mode: these kernels lack nf_tables fixes that offload relies on. | Update the kernel to 6.1.56 or later within 6.1, 6.5.6 or later within 6.5, or any release from 6.6. |
| Distribution kernels whose name hides the upstream release | PolyWAN reads the upstream release from `/proc/version_signature` (Ubuntu), then from the `Debian x.y.z` part of the kernel's version string (Debian's `6.1.0-54-amd64` is 6.1.190), then from the release name. Kernels that keep an earlier release number while carrying later fixes, such as openSUSE Leap 15.6's `6.4.0-150600.*`, stay below the floor. | A kernel whose release is 6.6 or later. |
| Before 6.14 | Each retirement, and every removal of the flowtable, leaves an accelerated UDP connection 90 s of silence with the default timeouts instead of 120 s; with `"auto"`, offload is suspended when the two UDP timeouts leave less than 60 s (`offload_udp_timeout`). See [returning connections to the normal path](flow-offload.md#returning-connections-to-the-normal-path). | Keep `net.netfilter.nf_conntrack_udp_timeout_stream` at least 60 s above `net.netfilter.nf_flowtable_udp_timeout` (the defaults, 120 s and 30 s, do). |
| Before 6.14 | A retirement can remove a TCP connection's conntrack entry after both sides have sent their FIN. On Linux 6.1, this can affect any connection that began closing in roughly the previous second and still awaits its final acknowledgement. On 6.6 and 6.12, it affects only a connection whose closing packets arrive during the retirement. The connection's remaining packets, usually the last acknowledgement or a repeated FIN, are then invalid: they take the normal routing without the connection's path, and with NAT those from the internet are not translated back and reach the router itself, whose TCP stack answers with a reset. Usually only the end of the connection changes: the remote side ends it with that reset instead of the acknowledgement. Data still waiting to be repeated at that moment, for example after a loss just before the close, is lost with the reset. | Usually none. Where that loss matters, a kernel from 6.14, which keeps such a connection's tracking, or `flow_offload = "off"`. |
| Before 6.19 | A VLAN-aware bridge with a port that sends the bridge's own VLAN tagged is not eligible (`kernel_tagged_vlan`): the kernel would send the accelerated packets out of that port without the tag. Bridges whose ports send their own VLAN untagged, as Proxmox VE's VLAN-aware bridges and Incus's bridges do, are eligible on every kernel. | A kernel from 6.19, or the bridge's own VLAN untagged on that port. |
| 6.19 to 7.0, Ubuntu 26.04's kernel among them | A PPPoE line is not eligible (`kernel_pppoe`): the kernel sends its accelerated packets with an empty destination hardware address, which the provider discards. | Linux 7.1 or later. |
| From 6.19, up to at least 7.2.6 | The kernel no longer keeps the hardware address of a client whose only traffic is accelerated: on a network with about 128 neighbours or more, it forgets it after about a minute. PolyWAN asks the kernel to find the address again at once, so that the connection continues after a short loss instead of stopping. See [what offload changes for you](flow-offload.md#what-offload-changes-for-you). | None needed. |
| 6.1.0 to 6.1.31, every 6.2.y, 6.3.0 to 6.3.5 | The kernel refuses to delete an accelerated conntrack entry. PolyWAN's own offload is inactive on these kernels, so such entries can only come from another program's flowtable; UDP recovery counts them as refused and tries again at the path's next evaluation; `reset-udp-flows` reports them as refused and does not try again by itself: run it again later. | A kernel at or above offload's floor. |
| Every supported kernel, up to at least 7.3-rc7 | A defect can make a connection accelerated again after a route change lose its conntrack entry about a day later; PolyWAN avoids it by retiring in two steps, and two rare paths remain. See [a kernel defect and its workaround](flow-offload.md#a-kernel-defect-and-its-workaround). | None needed; the status's count of accelerated connections is approximate. |

### Many lines

Each retirement destroys the flowtable and creates it again, which takes longer the more interfaces it lists: with 62 lines and one downlink, about 2 s on an x86 server (Linux 7.1) and about 3 s on a Raspberry Pi 4. In a test with that configuration where every reload moved every policy to another strategy, the replacement of PolyWAN's table, which is itself a retirement, was followed by two more. Those reloads were answered in 4 to 6 s on the server, against about 1 s there with `flow_offload = "off"`. In the watchdog's test for 2.1, using the same configuration alongside its other loads, the longest of 24 consecutive reloads was answered in about 8 s on both a Raspberry Pi 4 and a virtual machine with four x86 processors. On each machine, one of the 24 reloads was not confirmed in time. When the daemon cannot confirm a reload within 8 s of the request, `polywan reload` and `systemctl reload polywan` fail and report that the outcome is unknown: the daemon goes on applying a reload it has taken, and the same report covers a busy daemon that did not take it. **Remedy:** after such a report, look in `polywan events --json` for the `config_reloaded` event whose `new` digest is the configuration's: its `reason` says whether the reload was applied, partially applied, or superseded by a later one; where reloads must be confirmed in time with that many lines on a small board, set `flow_offload = "off"`.

## Kill switch

How the kill switch works is in [VPNs and the kill switch](vpns-and-kill-switch.md#the-kill-switch).

- Programs with `CAP_NET_RAW` or `CAP_NET_ADMIN` on the router itself can bypass the kill switch, as can anyone able to run such a program and choose the mark or packet it sends. They can make traffic look like the VPN's own or send packets below the firewall ([security](security.md#what-the-kill-switch-cannot-hold-back)). Nothing is reported: PolyWAN cannot tell such traffic from what it imitates.
- The DHCP exception is by port: a program on the router that may bind UDP port 68 or 546 (root, or a service with `CAP_NET_BIND_SERVICE`) can send from it to port 67 or 547 of any address outside the VPN. A lowered `net.ipv4.ip_unprivileged_port_start` (common on hosts that run rootless containers) lets every local account bind those ports, so every local account then has this exception.
- A program on the router that binds its socket by name to an interface that is not a line (`SO_BINDTODEVICE`, `ping -I usb0`) still sends IPv4 through it, kill switch or not: the kernel treats a bound IPv4 lookup that finds no route as a destination on that interface's link. Bound IPv6 traffic is blocked.
- In a family no line enables, a cached IPv6 route to one destination (a path MTU exception or a redirect) under the default route of an interface that is not a line gets past the kill switch's rules for that destination. PolyWAN deletes them when the kill switch is installed and at each full reconciliation; one created meanwhile by traffic allowed to use that route (a declared overlay's transport, another program's rule before priority 32500) lasts until the next deletion, and none is deleted while PolyWAN is stopped. Due to a kernel limitation, the kernel cannot delete a cached route that hangs under a default route other than the first of its kind. Until that cached route expires, only programs bound to that interface use it; ordinary traffic does not use it unless those default routes are multipath.

## Cached IPv6 routes

With the kill switch off, anyone who can send the router an ICMPv6 Packet Too Big on a line (any internet host can) can make the kernel cache a route for one destination under that line's default route in `main`. That destination's traffic, the router's and your devices', then leaves through that line, whatever policies, balancing and a VPN say, and connections opened meanwhile stay there. Such a route lasts up to 10 minutes, renewed by each new message. PolyWAN does not delete it with the kill switch off: it cannot be told from a real path MTU, and deleting the real ones too would slow every IPv6 connection behind a smaller MTU. Nothing is reported, for the same reason.

**Remedy:** where a WireGuard or Tailscale overlay is declared, turn the kill switch on: the cached route then lands in the line's own table, where it changes nothing but the packet size. The kill switch needs a declared overlay, so on a router without a VPN this remedy does not exist. In every case, your firewall can drop, on the lines, the ICMPv6 Packet Too Big and redirect messages that connection tracking classifies as invalid (`ct state invalid`). A message that connection tracking takes as related to an existing connection still passes, and for redirects that depends on the kernel. It stays this way with the kill switch off because NetworkManager's VPNs depend on the rule that makes it possible: NetworkManager reaches a VPN server through a line only when the main table answers for it.

## Groups

How local policies select services, slices, programs and applications, and the cases they do not cover, are in [local policies](local-policies.md) (see [limits of local policies](local-policies.md#limits-of-local-policies)). Here: what groups need, and their bounds.

- Groups need cgroup v2 (the only hierarchy at `/sys/fs/cgroup`), the kernel's BPF support, and the `bpf` system call and `CAP_BPF` in the unit's sandbox, which the packaged unit grants (`SystemCallFilter=@system-service bpf`, `CapabilityBoundingSet=` with `CAP_BPF`). Without them, PolyWAN reports `groups_unavailable` with what is missing; a terminal policy on an `application` or a slice then makes startup exit with status 78.
- **Raspberry Pi OS**: groups are unavailable. The BPF loader this release uses (aya 0.14.0) misreads Raspberry Pi OS's kernel version (its Debian epoch, `1:6.12…`) as a kernel older than 5.7, which cannot pin the links PolyWAN needs; PolyWAN detects it and reports `groups_unavailable`, saying that the loader of this release cannot create pinnable links there. Kernels whose version carries no such epoch are not affected. Local policies by `user` need no groups and work there.
- Groups selected by `unit` need the system message bus (`dbus` or `dbus-broker`); without it they are unavailable, with the remedy: install and enable D-Bus, then restart PolyWAN.
- `unit` selects system services and slices, not the units of a user's own manager (`systemctl --user`).
- For an ordinary user, `polywan launch` needs a user manager and the user's session message bus (`dbus-user-session` on Debian and Ubuntu servers). A launched program ends with the user manager when the user's last session closes, unless lingering is enabled (`loginctl enable-linger USER`). Launches by root use the system manager and the system message bus instead.
- PolyWAN attaches at most 4096 control groups at once. Applications, launches, `polywan attach --pid` and followed scopes share 3584 of them, leaving at least 512 for services and slices. Each user may have at most 256 application attachments, and each non-root user at most 256 launch, `--pid` and followed-scope attachments combined.
- PolyWAN looks for applications only in slices whose names consist of characters allowed in systemd unit names, at most 16 levels below `app.slice` or `app-graphical.slice`. It logs deeper slices once per user and does not search them.
- PolyWAN watches at most 1024 control groups of user managers (64 per user) and uses the kernel's inotify watches (`fs.inotify.max_user_watches`, shared with every program of root); beyond them it looks every 30 seconds, so applications and moved programs are attached up to 30 seconds late (`scope_watch_limit`).

## IPv4 through translation (CLAT)

On an IPv6-only network, NetworkManager (1.58 and later) can translate IPv4 over IPv6 (CLAT): it gives the line the address 192.0.0.5 and an IPv4 default route through the provider's IPv6 router. PolyWAN does not route IPv4 through such a line: its IPv4 path is not ready and the status shows `clat_unsupported`. While another line has IPv4, your IPv4 traffic uses that line. On a router or laptop whose only IPv4 comes through translation, remove `[uplink.ipv4]` from every line: the system then routes IPv4 through the translation itself, without PolyWAN's health checks and failover for IPv4. With the kill switch on, that IPv4 traffic is blocked.

## Very large routing tables

PolyWAN keeps in memory every route of the routing tables of other software and reads them again as they change, to follow the lines' gateways and local networks and the overlays' routes. A table with very many routes, such as a full Internet routing table from a BGP daemon in a VRF, therefore costs memory, and some time at each change PolyWAN handles. Measured on an x86 server with 100 000 routes in another table: about 50 MB more memory (some 530 bytes per route), and a line that lost its carrier left the balancing after about a tenth of a second instead of a few milliseconds; while another program changed them in batches of 1 000 replacements of 250 routes, one second apart, the daemon used at most about 2 % of a processor core. Nothing is reported.

## Not reported, or not detected reliably

PolyWAN warns about what it can detect reliably: a warning that can be wrong teaches you to ignore warnings. PolyWAN leaves the following cases unreported on purpose, either because they change nothing or because it cannot detect them reliably.

Not reported, because it changes nothing:

- Another program's `masquerade` where PolyWAN masquerades too, as Docker, libvirt and Incus do for their bridges: the address is the same (see [`foreign_nat`](#foreign_nat)).
- A tie between the lines' own default routes in the main table: the VPN default is not concerned (see [the VPN default](vpns-and-kill-switch.md#the-vpn-default)).
- The rules with which Tailscale copies and restores its own byte of the mark, while a Tailscale overlay is declared: PolyWAN never gives a path a mark in that byte (see [`foreign_mark_writer`](#foreign_mark_writer)).
- Under the kill switch, rules of other tools that send only their own traffic (by source, mark or another selector) through an interface that is not a line: a tool's own transport.
- For flow offload, PolyWAN does not report TCP SYN-only rules whose sole effects are MSS clamping or verdicts, including those with an anonymous limit. It also does not report rules that only drop or reject IPv6 packets with a type 0 routing header, provided no other condition varies between packets of the connection. Accelerated packets can skip these rules (see [what offload changes for you](flow-offload.md#what-offload-changes-for-you)).

Not detected reliably, so not reported:

- Programs on the router that mark their sockets for a very short time, or mark each packet: only sockets that last long enough to be read are reported (see [`foreign_mark_socket`](#foreign_mark_socket)).
- On a kernel that cannot list UDP sockets (built without `udp_diag`, as Raspberry Pi OS's is; Debian's and Ubuntu's own kernels include `udp_diag` as a module), programs that mark their UDP sockets are not reported ([`foreign_mark_socket`](#foreign_mark_socket)). When the kill switch blocks a destination of such a program and nothing else explains the block, PolyWAN reports it as one an undeclared VPN may have tried, or as blocked DNS, with a sentence saying why the program is not named. In addition, `polywan forget group` reports that it cannot tell whether sockets still carry the released number, unless it finds a TCP socket carrying that number. Routing is not affected, and there is nothing to do. PolyWAN logs this once, the first time it reads the socket tables after starting.
- Software that writes connection labels through ctnetlink, without a rule PolyWAN can read, outside its own bits: it can clear or set PolyWAN's (see [conntrack, in practice](how-it-works.md#conntrack-in-practice)). PolyWAN reports only the nftables rules that write them ([`foreign_label_writer`](#foreign_label_writer)).
- Under the kill switch, a destination rejected in the seconds before PolyWAN's table is replaced (a reload, a repair) may not be listed in the status; a program that tries again is listed at its next attempt.
- UDP recovery can end, a second time, a flow that ended and started again with the same identity during an evaluation (see [UDP recovery](flow-offload.md#udp-recovery)).
- A socket's directories are checked by their mode bits only: an access control list that denies the search they allow is not seen (see [socket paths](api.md#socket-paths)).
- A PPPoE line whose Ethernet device PolyWAN cannot tell is not accelerated, without an error (`ppp_unidentified`, see [PPPoE lines](flow-offload.md#pppoe-lines)).
- With a site-to-site IPsec tunnel whose policies match the downlinks' addresses, connections translated before the tunnel came up keep their translation because the kernel decides it on the first packet. They no longer match the policies and continue outside the tunnel until they end. Once the tunnel is up, delete their conntrack entries by remote destination network so that they reconnect through the tunnel, for example `conntrack -D -d 10.20.0.0/16` ([NAT](how-it-works.md#nat)).

## Finding codes

Every condition PolyWAN reports, in the status, in `check-config`, in `reload`'s answer, in an event or in the log, carries a code, the same everywhere. Each code has an entry here, under its name: what it means, its consequences and its remedy. The detail of a finding (`polywan status --details`, `check-config`) starts with the same remedy, for the object it names.

Each entry gives the code's severity: `degraded` means that a routing or protection guarantee the configuration asks for does not hold, and the overall status is `degraded` while such a finding is active; `warning`, that you should act or check while PolyWAN works as configured (a safe automatic fallback, such as offload suspended, is a warning); `info`, an explanation; `error`, that `check-config`, startup or a reload refuses the configuration. Where the code appears: the status (from startup on, with a log line when it starts and ends), `check-config` (online, as root), the startup log (a check that runs only at startup), `reload`'s answer. The feature is the one the finding shows as reduced in the status (see [the status](api.md#get-v1status)); the event, when it is not `detection_changed`, is the one that reports the code's start and end ([events](api.md#get-v1events)).

### Configuration and startup codes

#### `config_invalid`

*Severity:* error; degraded in the status for a `unit` group whose slice holds PolyWAN. *Reported in:* the status, check-config, the startup log. *Feature:* groups.

A value of the configuration is refused, the file could not be read or checked completely, or a reload could not be completed: the message names the file, the line and the key where there is one. Startup then exits with status 78, a reload is rejected and the running configuration stays, and `check-config` fails. In the status the code also appears for a group selected with `unit` whose slice contains PolyWAN's own control group: PolyWAN leaves that group unattached, because attaching it would send its own connections (health checks, DNS, email) through the group's policies, and the group's processes follow none of its policies until the configuration is corrected.

**Remedy:** Correct the key the message names, check the file with `polywan check-config`, then start or reload PolyWAN. For a slice that holds PolyWAN, name a slice that does not hold `polywan.service`, or the services themselves, in `unit`, then run `polywan reload`.

#### `config_capacity`

*Severity:* error. *Reported in:* check-config, the startup log.

The configuration needs more numbers than PolyWAN has room for: 62 path ids shared by uplinks and overlays (at most 16 of them overlays), 31 numbers for selections, 31 for groups, and at most 39 local policies. The number of a key that left the configuration stays reserved until it is forgotten, so a configuration that fits on paper can still be refused; the message then names the reserved keys. The configuration is refused: startup exits, a reload is rejected, `check-config` fails.

**Remedy:** Remove what exceeds the limit from the configuration, or release the numbers of keys you no longer use with the `polywan forget` commands the message lists (see [forget](api.md#forget)).

#### `untrusted_path`

*Severity:* error. *Reported in:* check-config, the startup log.

A file or directory that PolyWAN trusts and acts on as root is not owned by root, is writable by group or others, is not the kind of object it must be (`state_dir` a directory, a program an executable regular file), or could not be checked. This covers the configuration file and every directory above it, `state_dir`, `firewall.nft_path`, `notify.email.sendmail` when email is enabled, and the targets of symbolic links on the way. Startup and `check-config` refuse the configuration; a reload is rejected and the running configuration stays.

**Remedy:** Give the path the message names to root (`chown root:root PATH`) and remove the write permission of group and others (`chmod go-w PATH`), for it and for every directory and link target above it. When the message says the check itself failed, make the path exist and readable by root, or correct the setting.

#### `account_invalid`

*Severity:* error. *Reported in:* check-config, the startup log.

An account that the configuration names does not exist, cannot be looked up, or is not allowed: the Unix group of the control socket or the status socket (`api.group`, `api.status_group`), the hook user (`notify.hook_user` must not be UID 0 or have group 0 as its primary group), or a user that a local policy names. The configuration is refused: startup exits, a reload is rejected, `check-config` fails. Accounts must be local ([users and groups](api.md#users-and-groups)).

**Remedy:** Create the account, or name an existing one in the setting the message gives. The `polywan` group comes with the package; with the static binary, create it yourself ([installation](installation.md)). The hook user must be an unprivileged user, for example a system user created with `useradd --system`.

#### `manifest_conflict`

*Severity:* error. *Reported in:* check-config, the startup log.

The configuration changes a structural setting (`fwmark_mask`, `table_base`, `rule_priority_base`, `route_protocol`, `firewall.mode`) against what PolyWAN has installed and recorded in its state directory. PolyWAN cannot move installed rules, tables and marks in place, so startup refuses the configuration, and a reload that changes one of these settings is rejected and the running configuration stays.

**Remedy:** Put back the installed value, or stop PolyWAN, run `polywan cleanup` (which removes what is installed), then start it with the new setting.

#### `state_unrecognised`

*Severity:* error. *Reported in:* check-config, the startup log.

PolyWAN cannot use the manifest in the state directory because it is unreadable or corrupt, belongs to another major version of PolyWAN, or uses a later format. The same code covers PolyWAN's own objects (tagged rules and routes in its ranges, its pinned group links, or in managed firewall mode the `inet polywan` table) found without any manifest: PolyWAN never adopts objects whose numbers it cannot bind to keys. Startup exits with status 78 so that systemd does not restart it in a loop, and `polywan cleanup` refuses to run while an unrecognised manifest is there. PolyWAN never uses, changes or removes that file, and `--reset-state` does not either.

**Remedy:** If the state directory was moved or `state_dir` changed, put the directory or the setting back and do nothing else ([the state directory](how-it-works.md#the-state-directory)). Otherwise, move the manifest (`/var/lib/polywan/manifest.json` with the default `state_dir`; the message gives the path) out of the state directory, run `polywan cleanup`, then start PolyWAN. When the manifest is missing, only run `polywan cleanup` and start. In external firewall mode, load the output of `polywan export-nft` again after the start, since the numbers may have changed. Without a manifest, `polywan cleanup` removes PolyWAN's tagged rules and routes in the configured ranges, its pinned group links and, in managed firewall mode, the `inet polywan` table. It cannot remove objects in other ranges or with another route protocol, nor restore system settings, which a reboot clears.

#### `platform_unsupported`

*Severity:* error. *Reported in:* check-config, the startup log.

The kernel is older than Linux 6.1, or, in the managed firewall mode, `nft` is older than 1.0.6. PolyWAN relies on routing, nftables and conntrack features that earlier versions lack, so it refuses to start rather than route connections wrongly.

**Remedy:** Run PolyWAN on Linux 6.1 or later (Debian 12 and Ubuntu 24.04 and later releases qualify), and install nftables 1.0.6 or later, or point `firewall.nft_path` at such a build.

#### `networkd_manages_foreign`

*Severity:* error. *Reported in:* check-config, the startup log.

systemd-networkd is running in PolyWAN's network namespace with `ManageForeignRoutingPolicyRules` or `ManageForeignRoutes` enabled, which is the default. With them enabled, networkd deletes the rules and routes it did not create, PolyWAN's included, whenever it reconfigures a link or restarts. Startup and `check-config` refuse the configuration until the cause is gone.

**Remedy:** Set both options to `no` in `[Network]` of a drop-in such as `/etc/systemd/networkd.conf.d/polywan.conf`, then restart systemd-networkd and start PolyWAN.

#### `local_rule_missing`

*Severity:* error. *Reported in:* check-config, the startup log.

The routing rule at priority 0 that looks up the `local` table is missing in one address family. PolyWAN's rules follow it: without it, traffic to the router's own addresses would be looked up in PolyWAN's tables and could be sent out through a line. Startup and `check-config` refuse the configuration.

**Remedy:** Restore the rule with `ip rule add priority 0 lookup local` (`ip -6 rule add priority 0 lookup local` for IPv6), then start PolyWAN.

#### `overlay_type_unsupported`

*Severity:* error. *Reported in:* check-config, the startup log.

An `[[overlay]]` block names an existing interface that is neither a WireGuard nor a Tailscale interface. PolyWAN routes an overlay through WireGuard's or Tailscale's own marks and tables; other VPNs are routed through their VPN default while the kill switch is off, and are blocked while it is on ([the VPN default](vpns-and-kill-switch.md#the-vpn-default)). The configuration is refused.

**Remedy:** Remove the `[[overlay]]` block of that interface, or name a WireGuard or Tailscale interface.

#### `service_ordering_cycle`

*Severity:* error. *Reported in:* check-config, the startup log.

A policy selects, with `unit`, a service that PolyWAN itself starts after (for example `nftables.service`, `systemd-networkd.service`, `NetworkManager.service`, `systemd-resolved.service` or the message bus), directly or through other units. The service's start-up handshake would wait for PolyWAN, which waits for the service. Startup, reload and `check-config` refuse the configuration.

**Remedy:** Select that service's traffic another way, with `user`, or remove the ordering. For systemd-resolved, write `user = "systemd-resolve"` instead of `unit`.

#### `digest_mismatch`

*Severity:* error. *Reported in:* reload's answer.

A reload asked with `--if-digest` found that the configuration file no longer has the digest the caller expected, so the file changed after the caller read it. Nothing of the reload happened: the running configuration stays, so that a program never applies a version of the file it did not write ([programs that edit the configuration](configuration.md#programs-that-edit-the-configuration)).

**Remedy:** Read the file again and reload with its new digest (`polywan reload --if-digest DIGEST`), or reload without `--if-digest` to apply whatever the file now holds.

#### `listener_failed`

*Severity:* error. *Reported in:* the startup log, reload's answer.

PolyWAN cannot prepare one of its listeners: `api.socket`, `api.status_socket` or `metrics.listen`. The socket path is occupied by something PolyWAN cannot identify as its own, the socket's clients could not reach it (a directory on its path does not let them search it), or the bind failed; the message carries the cause. At startup PolyWAN exits, with status 78 for an occupied socket path and 1 otherwise; in a reload, the reload is rejected and PolyWAN keeps serving its earlier listeners ([socket paths](api.md#socket-paths)).

**Remedy:** Correct the setting the message names, or the path or address it gives, then start or reload again. When something unknown occupies the socket path, remove it by hand; when a directory does not let the clients search it, run the `chmod` the message gives or choose a socket path elsewhere.

### Reconciliation and ownership codes

#### `apply_failed`

*Severity:* degraded; error for a failed step in reload's answer. *Reported in:* the status, reload's answer.

A step of applying the configuration failed: a route, a rule, a system setting, an nftables operation or the system manager's reload. The status is `degraded` until everything the configuration asks for is applied; PolyWAN keeps the step, retries it with a backoff of 1 s to 60 s and rolls nothing back. In a reload's answer, a failed step makes the result `partial`. The log's `apply_failed` lines and the events give the operation, the errno and the kernel's message.

**Remedy:** Read the failed operation and its error in the log (`journalctl -u polywan`) and correct its cause; PolyWAN applies the step by itself at the next retry and the status returns to `ok` once every step is applied. A failure of the system manager's reload: run `systemctl daemon-reload`, then check `polywan status`.

#### `policy_transition`

*Severity:* degraded. *Reported in:* the status.

While PolyWAN replaces the rules of its local policies, a temporary rule rejects the router's own traffic that falls through the incomplete set, so that no connection is routed by half a configuration. A failed step leaves that rule in place: new connections of the router that are not bound to an address or interface are refused until the local policy rules are complete again (the kernel can retry an IPv6 connection from another address, which then follows that address's rule: [the IPv6 retry](how-it-works.md#traffic-of-the-router-itself)). PolyWAN retries the step and removes the rule by itself.

**Remedy:** Read the failed rule operation in the log (`journalctl -u polywan`) and correct its cause; PolyWAN removes the temporary rule once the local policy rules are consistent.

#### `ownership_conflict`

*Severity:* degraded. *Reported in:* the status.

Another program removed PolyWAN's rules, routes or nftables table more than 3 times in 5 minutes. PolyWAN then no longer repairs that kind of object at once, to avoid fighting over it: it repairs it only at each full reconciliation (every `reconcile_interval`) and by one trial repair after 5 s without a removal. With the kill switch on, PolyWAN's nftables table and the kill switch's own rules are never held: they are repaired at once every time. Routing may not follow the configuration while the objects are missing, and while the table's repairs are held, flow offload is suspended in every mode. The code clears after two full reconciliations in a row without a removal.

**Remedy:** Find and stop the program that removes the objects: systemd-networkd with foreign rule management, NetworkManager using PolyWAN's tables as `route-table` values, a firewall manager or script that runs `flush ruleset` (Debian's default `/etc/nftables.conf` does on every start and reload of `nftables.service`), or another script. `ip monitor rule route` shows the removals as they happen.

#### `external_ruleset_missing`

*Severity:* degraded. *Reported in:* the status.

In the external firewall mode, the nftables table that `polywan export-nft` prints is not loaded. In this mode the administrator loads it; until it is present, marking, NAT and the kill switch's filter are missing, so PolyWAN's guarantees do not hold ([the nftables table](how-it-works.md#the-nftables-table)).

**Remedy:** Load the ruleset: for example `polywan export-nft > /etc/polywan.nft`, then load it with `nft -f /etc/polywan.nft` or `include "/etc/polywan.nft"` in your firewall's ruleset file. Load it again whenever the configuration changes.

#### `foreign_rule_in_range`

*Severity:* degraded; error at startup and in check-config, where a rule in the range is a collision. *Reported in:* the status, check-config.

A routing rule that PolyWAN did not install (other than the kernel's VRF rule) falls within PolyWAN's priority range at or above its first required rule, or at the fixed priorities 32500 to 32503 reserved for the kill switch in both families. PolyWAN reserves those priorities even where it installs no rule: it installs the kill switch's fixed rules only when the kill switch is on and no line enables that family. PolyWAN's rules decide which line each connection takes, and another rule among them changes where connections go. While PolyWAN runs it leaves the rule in place and the status is `degraded`; at the next start, and in check-config, the rule is a collision and PolyWAN refuses to start ([rules of other tools](how-it-works.md#rules-of-other-tools)).

**Remedy:** Remove the rule, or have the program that installs it use a priority outside the range the message names (below 32500 for the kill switch's priorities). For a collision in PolyWAN's configurable range, you can also move that range with `rule_priority_base`; the kill switch's priorities 32500 to 32503 are fixed.

#### `foreign_route_in_range`

*Severity:* degraded; error at startup and in check-config, where a route in the range is a collision. *Reported in:* the status, check-config.

A route that PolyWAN did not install is in one of its routing tables. PolyWAN routes connections through its own tables, and another route in one of them changes where they go. While PolyWAN runs it leaves the route in place and the status is `degraded`; at the next start, and in check-config, the route is a collision and PolyWAN refuses to start ([rules of other tools](how-it-works.md#rules-of-other-tools)).

**Remedy:** Remove the route, or have the program that installs it use a table outside PolyWAN's range. Alternatively move PolyWAN's own range with `table_base`.

#### `foreign_rule_after_guard`

*Severity:* degraded; warning in check-config. *Reported in:* the status, check-config.

A rule of another program has a priority after PolyWAN's last rule and looks up a table other than `main` and `default`. PolyWAN's last rule stops every lookup, so the rule never sees the traffic PolyWAN routes and its table routes nothing; the usual cause is `wg-quick`'s `Table = auto`, a NetworkManager WireGuard profile, or Tailscale. The traffic the rule was meant to route follows PolyWAN's routing instead, and PolyWAN changes no routing for it. The message names the tool and the interface.

**Remedy:** To route through the interface with PolyWAN, declare it as an `[[overlay]]` and apply the settings the message gives (for WireGuard, its own table and a firewall mark outside PolyWAN's bits). To route without PolyWAN, remove the rule, or give it a priority below the one the message names if its traffic must bypass PolyWAN.

#### `foreign_rule_before_range`

*Severity:* warning. *Reported in:* the status, check-config.

A rule of another program has a priority before PolyWAN's rules, so the traffic it matches is routed before PolyWAN's rules see it, and PolyWAN's line choice and failover do not cover it. Usual cases are the kernel's VRF rule, strongSwan's rule at priority 220, and a VPN's own rule. The same code covers a rule that, in a family no line enables, sends traffic out through an interface that is neither a line nor a declared VPN before the kill switch's rules, outside the VPN ([families no line enables](vpns-and-kill-switch.md#families-no-line-enables)). PolyWAN leaves the rule in place.

**Remedy:** None needed if the traffic may bypass PolyWAN. Otherwise remove the rule, or narrow its selectors to the traffic that must bypass PolyWAN. Moving it after PolyWAN's rules does not help: no lookup that reaches PolyWAN's last rule gets past it, and PolyWAN reports the foreign lookup rules it recognises there as [`foreign_rule_after_guard`](#foreign_rule_after_guard). If the interface is a WireGuard or Tailscale VPN, declare it as an `[[overlay]]`.

#### `default_config_differs`

*Severity:* warning. *Reported in:* the status.

The daemon runs a configuration given with `--config`, and the file at the default path, `/etc/polywan/config.toml`, differs from it. What reads the default path does not see the running configuration: the systemd generator, which writes the registered services' handshakes from it, the package's removal, and a start of the service without your `--config`.

**Remedy:** Run one file. Either move the configuration to the default path and remove `--config` from the unit's drop-in, or, if it must live elsewhere, make the default path a symbolic link to it, which the generator follows.

#### `forget_incomplete`

*Severity:* warning. *Reported in:* the status.

`polywan forget uplink` could not yet clear the uplink's conntrack label bit on every connection, so its id is not released: the id stays reserved, and the command answers `incomplete` and exits with status 1. PolyWAN retries the clear at each full reconciliation, also after a restart ([forget](api.md#forget)).

**Remedy:** Run `polywan forget uplink NAME` again later.

#### `nft_path_forks`

*Severity:* warning. *Reported in:* the status.

`firewall.nft_path` is a script that runs `nft` as a child process and waits for it, instead of replacing itself with `nft`. PolyWAN tells its own table changes from other programs' by the process that makes them; with such a script it can only count them. Everything works, with one limit: when another program changes the ruleset at the same moment as the script, PolyWAN cannot tell which of the two changes was its own; it sees one change too many and repairs its table. PolyWAN recognises the script at its first change to its table (inside a container with a process namespace of its own, after three changes in a row, with as many extra replacements of the table). A script must wait for `nft` and return its exit status; any process it leaves running is stopped with it.

**Remedy:** End the script with `exec nft "$@"`, so that `nft` replaces the script. The warning clears at the next change made that way.

#### `health_checkpoint_ignored`

*Severity:* warning. *Reported in:* the startup log.

At startup PolyWAN could not use the saved health checkpoint (it could not be read, decoded or interpreted). Every path starts cold, as on a first start: a path that was unhealthy before the restart starts as `up` until the first probe rounds show otherwise ([health checks](how-it-works.md#health-checks)).

**Remedy:** None needed. The paths warm up by themselves, and PolyWAN writes a new checkpoint. `polywan run --reset-state` discards the checkpoint on purpose.

#### `config_not_reloaded`

*Severity:* info. *Reported in:* the status.

The configuration file changed on disk and has differed from the running configuration for 60 s without a reload. PolyWAN keeps running with what it loaded; the next start, a reboot included, reads the file as it is now.

**Remedy:** Check the edited file with `polywan check-config`, then apply it with `polywan reload`.

#### `config_file_invalid`

*Severity:* warning. *Reported in:* the status.

The configuration file is invalid, missing or unreadable while PolyWAN runs with the configuration it loaded. PolyWAN keeps running, but the next start, a reboot included, would fail.

**Remedy:** Fix the file the message names (it gives the line and the problem), or restore the running version, before the next start; restore the file if it is missing or unreadable.

#### `forwarding_blocked`

*Severity:* warning. *Reported in:* the status.

For 60 s, new connections of a downlink in one address family reached PolyWAN's forward chain while none left the router, and a path of that family is up. The likely cause is a rule of another firewall that drops forwarded traffic, such as a `forward` chain with policy `drop` (Docker sets this when it enables forwarding itself); the finding is a suspicion, never a proven cause. PolyWAN counts the downlink's connections in the forward hook at priority −150, before forward chains at the usual priorities: a chain that drops them at a lower priority is outside this detection, and connections that the router redirects to itself (a DNS redirect to a local resolver, a transparent proxy) or that its routing rejects are not counted. The downlink's devices have no connectivity in that family meanwhile. PolyWAN routes this traffic but never accepts it on your behalf. The finding clears when the downlink's connections leave again for 60 s.

**Remedy:** Allow the downlink's traffic in the forwarding rules of your own firewall, in the chain the message names; with Docker, for example in its `DOCKER-USER` chain, and set Docker's `ip-forward-no-drop` so that the change is not undone at Docker's next start ([living with your own ruleset](how-it-works.md#living-with-your-own-ruleset)).

#### `conntrack_zone_unsupported`

*Severity:* warning. *Reported in:* the status, check-config.

A rule gives the traffic of an uplink or downlink interface a conntrack zone other than the default one (Proxmox's firewall does this for its bridges). PolyWAN keeps connections on their line only in the default conntrack zone, so its connection pinning does not hold for that traffic. It is reported whether or not flow offload is on; with offload, the same rule also suspends it (see `offload_conntrack_zone`).

**Remedy:** Remove the rule that gives the interface's traffic a conntrack zone (on Proxmox, the firewall setting that adds it), or run PolyWAN in a routed virtual machine.

### Discovery and health codes

#### `identity_conflict`

*Severity:* degraded while the kill switch is on and leaves one of the devices unguarded (see below); warning otherwise. *Reported in:* the status, check-config.

Two devices have the permanent address that a block of the configuration names, or one device is named by `interface` in one block and by its permanent address in another. PolyWAN cannot tell which device is meant and uses neither: an uplink's paths are not ready until the conflict ends, and a downlink matches no device ([discovery](how-it-works.md#discovery)). With the kill switch on, the devices that match a line's identity stay guarded: nothing leaves through them but the router's own neighbour discovery and DHCP. The message names two exceptions. First, a device that a downlink also names is not guarded, because blocking it would cut the router off from that network; traffic that a route sends through it then leaves outside the VPN. Second, a device with a name PolyWAN does not accept (up to 15 characters from A-Z a-z 0-9 _ - . : +) is never written into the firewall; only a program allowed to rename network devices can create such a name.

**Remedy:** Remove one of the two devices or give it another address, or name the right device with `interface = "NAME"`. Name a device in one block only.

#### `identity_hint_inherited_address`

*Severity:* info. *Reported in:* the status.

A block identified by `permanent_mac` has no device, and a bond, bridge or VLAN carries that address, but only as its current address (inherited from the adapter, or set by an administrator). PolyWAN matches permanent addresses only, so the device is not used for that block; nothing else changes. When the adapter is present and a bond or bridge took it in, [`interface_is_port`](#interface_is_port) is reported instead.

**Remedy:** To use that device, write `interface = "NAME"` in the block instead of `permanent_mac`.

#### `identity_hint_replaced_device`

*Severity:* info. *Reported in:* the status.

A block identified by `permanent_mac` has no device, and another device now carries the name the adapter last had, with another permanent address: typically a replaced adapter. Because this block uses `permanent_mac`, PolyWAN matches it only by permanent address. The block stays unused until a device with that address appears, even if another device has the old name.

**Remedy:** If the new device replaced the old adapter, write its permanent address in `permanent_mac` for that block; the finding gives the address.

#### `interface_is_port`

*Severity:* warning. *Reported in:* the status, check-config.

An uplink or downlink names a device that is a port of another one: it has a master that is not a VRF, such as a bridge (`vmbr0` on Proxmox VE, `br0` with libvirt), a bond, a team, Open vSwitch or a virtual function's paired device. A port's traffic goes through the device it belongs to, which carries the line's addresses and routes, so PolyWAN's routes and rules on the port would not be the line's. PolyWAN still uses the device as configured; the finding stays while the device is a port, and follows changes.

**Remedy:** Identify the device the finding names instead, with `interface = "NAME"`: the bridge or bond at the top (the bridge over a bond, not the bond), or the VLAN device over it that carries the line's addresses. For a port of Open vSwitch, name the internal interface of its bridge that carries the line's addresses, often the bridge's own; `ovs-vsctl iface-to-br PORT` names the bridge. `polywan interfaces` shows the same advice for every port.

#### `interface_name_follows_address`

*Severity:* info. *Reported in:* check-config, the startup log.

An uplink is identified by a name of the form `enx` followed by twelve hexadecimal digits, the name systemd gives a USB network device after its hardware address, and that address is locally administered: the device chose it itself, as a phone's USB tethering does. Such a device may choose another address when it restarts, and then gets another name, which the configuration no longer matches. PolyWAN uses the device as configured while the name stays.

**Remedy:** Give the device a fixed name and write that name in `interface`. `polywan interfaces` shows how while the device is plugged in: a systemd link file that matches the device by its USB serial number (or its vendor) and names it, for example `phone0`; then unplug the device and plug it in again.

#### `gateway_hidden_by_vpn`

*Severity:* warning. *Reported in:* the status, check-config.

A VPN took over the line's default route before PolyWAN first saw the line (or before its interface was last recreated), so there is no default route through the line and PolyWAN cannot learn its gateway. The line's path is not ready (reason `gateway_lost`) and carries no traffic ([the VPN default](vpns-and-kill-switch.md#the-vpn-default)).

**Remedy:** Add `gateway = "ADDRESS"` under the line's `[uplink.ipv4]` or `[uplink.ipv6]` section, with the line's gateway; when a host route through the line shows a gateway, the finding offers it, to be checked first.

#### `ra_observation_unavailable`

*Severity:* warning. *Reported in:* the status.

PolyWAN cannot open or keep the raw ICMPv6 socket it uses to watch Router Advertisements. Changes of advertised IPv6 default routes that the kernel does not announce are then found late, at the next full reconciliation (every `reconcile_interval`, 60 s by default). PolyWAN tries to open the socket again every 30 s.

**Remedy:** Check that PolyWAN may open a raw ICMPv6 socket: it runs as root with `CAP_NET_RAW`, which a seccomp or SELinux policy can refuse.

#### `gateway_nexthop_group`

*Severity:* warning. *Reported in:* the status, check-config.

The only default routes through the line's interface, for one family, use a nexthop group (`ip nexthop`). PolyWAN resolves single nexthop objects only, so it learns no gateway and the line's path is not ready.

**Remedy:** Add `gateway = "ADDRESS"` under the line's `[uplink.ipv4]` or `[uplink.ipv6]` section, with the line's gateway, or install the default route without a nexthop group ([an IPv6 path never becomes ready](troubleshooting.md#an-ipv6-path-never-becomes-ready)).

#### `ipv6_gateway_missing`

*Severity:* warning. *Reported in:* the status.

A line's IPv6 path uses `gateway = "auto"`, and no IPv6 default route appeared 30 s after startup or after the link came up. The path cannot become ready. The message names the likely cause: `accept_ra = 1` while the router forwards, `accept_ra = 0` without a client that installs the route, or no Router Advertisement with a non-zero router lifetime reaching the interface.

**Remedy:** Set a static `gateway` for the path (usually the provider router's link-local address), or make Router Advertisements reach the interface as the message says ([an IPv6 path never becomes ready](troubleshooting.md#an-ipv6-path-never-becomes-ready)).

#### `accept_ra_disabled`

*Severity:* warning. *Reported in:* check-config, the startup log.

A line with `gateway = "auto"` for IPv6 has `accept_ra = 1` on its interface. While IPv6 forwarding is enabled (with `manage_sysctls = true`, PolyWAN enables it on a router with downlinks), the kernel ignores Router Advertisements there, so the line's IPv6 gateway would never be learnt and its path could not become ready.

**Remedy:** Set `net.ipv6.conf.IFACE.accept_ra = 2` (for example in a file of `/etc/sysctl.d`), or let a user-space client (systemd-networkd, NetworkManager) handle Router Advertisements with `accept_ra = 0`.

#### `sysctl_differs`

*Severity:* warning. *Reported in:* check-config, the startup log.

With `manage_sysctls = false`, a system setting that PolyWAN's routing relies on has another value than the one it needs. PolyWAN leaves the setting alone, and routing may not work as designed. Each differing setting is its own warning. (With `manage_sysctls = true`, see [`sysctl_changes_planned`](#sysctl_changes_planned).)

**Remedy:** Set the value the message names (`sysctl -w KEY=VALUE`, and in a file of `/etc/sysctl.d` to keep it after a reboot), or set `manage_sysctls = true`.

#### `sysctl_changes_planned`

*Severity:* info. *Reported in:* check-config, the startup log.

With `manage_sysctls = true` (the default), some system settings that PolyWAN's routing relies on have other values than the ones it needs: PolyWAN sets them as it starts and records the earlier values, which `cleanup` restores while they are still PolyWAN's (forwarding stays on). A single finding reports how many settings differ, and its detail in `check-config --json` lists each setting with its current and new values (combining several interfaces that share a setting onto one line). On a host whose lines' settings differ in many unrelated ways, this list can exceed the 4096-byte detail limit; PolyWAN then counts the omitted settings, and `sysctl -a` lists every setting on the host. The human `check-config` shows it as one line.

**Remedy:** None needed.

#### `downlink_prefix_missing`

*Severity:* warning. *Reported in:* the status, check-config.

A downlink has an address whose network is not in the main routing table (the address is configured with `noprefixroute`, or its route is in another table). Replies towards that network would follow a line's routing table to a provider instead of reaching the downlink.

**Remedy:** Configure the downlink's address so that the route to its network is in the main table, without `noprefixroute` and not in another table.

#### `probe_target_local`

*Severity:* warning; error in check-config, where the configuration is refused. *Reported in:* the status, check-config.

A health-check target is an address of the router, or lies inside the network of a downlink, so its probes test the router or your local network instead of the line. At runtime (a target that became local after startup) PolyWAN keeps probing it and judges the line's health wrongly; the next start or reload, and check-config, refuse the configuration.

**Remedy:** Replace the target with an address on the internet, where the configuration lists it: `targets` in `[health.ipv4]` or `[health.ipv6]`, or in the line's own `[uplink.health.ipv4]` or `[uplink.health.ipv6]`.

#### `notrack_rules`

*Severity:* warning. *Reported in:* check-config.

A chain of your ruleset contains `notrack` statements. PolyWAN keeps each connection on its line through connection tracking; the packets of untracked traffic are routed one by one and can take different lines, which breaks connections behind address translation ([conntrack in practice](how-it-works.md#conntrack-in-practice)).

**Remedy:** Remove the `notrack` statements from the chain the message names, or limit them to traffic that crosses none of PolyWAN's lines.

#### `foreign_nat`

*Severity:* warning. *Reported in:* check-config.

A chain of another table translates (`masquerade` or `snat`) the source address of connections from a downlink's network that leave through a line, and its result can differ from the `nat` setting PolyWAN uses for that line. The first NAT chain that matches a connection decides its address, so connections can leave with either address. The detection is best effort; a masquerade over PolyWAN's masquerade, such as Docker's, libvirt's or Incus's for bridges declared as downlinks, gives the same address and is not reported.

**Remedy:** Depending on the line's `nat` setting: with `"masquerade"`, change the source NAT of the chain to `masquerade` or remove it for those lines; with `"snat"`, remove it for those lines; with `"none"`, remove it unless those networks must be translated there. The message names the chain, the networks and the lines.

#### `ping_unanswered`

*Severity:* info. *Reported in:* the status.

The path is down because its ICMP probes get no replies, but test TCP connections through the line succeed and NetworkManager reports no login page. The line probably works and filters ICMP, as some corporate and hotel networks do; the path stays down while its ICMP probes fail.

**Remedy:** If the line works for you, give it TCP targets, for example `targets = ["tcp:1.1.1.1:443", "tcp:8.8.8.8:443", "tcp:9.9.9.9:443"]` under `[uplink.health.ipv4]` of the line. If the line needs a login page, run `polywan portal-login UPLINK` ([an uplink goes down although it works](troubleshooting.md#an-uplink-goes-down-although-it-works)).

#### `portal_detected`

*Severity:* info. *Reported in:* the status.

NetworkManager reports that a line is behind a login page (a captive portal). Until you log in, connections through the line fail. The finding ends when NetworkManager no longer reports the portal.

**Remedy:** Run `polywan portal-login UPLINK`, then open an ordinary `http://` page in a browser (one that no terminal local policy covers) to reach the login page ([behind a hotel or café login page](troubleshooting.md#behind-a-hotel-or-café-login-page)).

#### `clat_unsupported`

*Severity:* warning. *Reported in:* the status, check-config.

The line's only IPv4 default route goes through translation over IPv6 (CLAT), which PolyWAN does not route through: the line has no IPv4 path ([IPv4 through translation](#ipv4-through-translation-clat)).

**Remedy:** None needed while another line carries your IPv4 traffic. Otherwise, with the kill switch off, remove `[uplink.ipv4]` from every line so that the system routes IPv4 through the translation itself, without PolyWAN's health checks and failover for IPv4.

#### `provider_resolver_unpinned`

*Severity:* info. *Reported in:* the status, check-config.

A line received a DNS server from its provider, and nothing keeps the queries that a forwarder on the router (dnsmasq, unbound) sends to it on that line. Providers' DNS servers often answer only their own customers, so those queries can leave through another line and fail ([DNS servers of a line](how-it-works.md#dns-servers-of-a-line)).

**Remedy:** If a forwarder on the router uses that server, add the local policy the message gives, for example `[[policy]]` with `name = "dns-fibre"`, `scope = "local"`, `unit = "dnsmasq.service"`, `destination = "SERVER/32"`, `uplink = "fibre"` and `fallback = "block"`; update it when the line's DNS server changes.

### Routing, policies and VPNs codes

#### `overlay_not_derived`

*Severity:* degraded; warning in check-config. *Reported in:* the status, check-config. *Event:* `overlay_changed`. *Feature:* overlays.

A declared overlay's interface exists, but PolyWAN cannot derive its routing from the running system; the detail names the reason: no firewall mark, a mark inside PolyWAN's own bits, no routing table or several tables holding the tunnel's routes, a table shared with another interface, nexthop objects, a rejecting route of `/1` or shorter (`/7` for IPv6), the tool's automatic mode (`Table = auto`), or Tailscale's mask. PolyWAN changes no routing for the overlay and does not use it. With the kill switch on, the overlay's transport is not excepted either, so the VPN cannot connect and nothing leaves in clear ([the kill switch](vpns-and-kill-switch.md#the-kill-switch)). A rule of the tool's automatic mode is reported together as `foreign_rule_after_guard`.

**Remedy:** Make the change the message gives, then restart the VPN. For wg-quick, set `Table = N` and `FwMark = 0xV` under `[Interface]` in `/etc/wireguard/INTERFACE.conf` (the message gives the values, free of PolyWAN's bits); for a NetworkManager profile, run the `nmcli connection modify` command it prints. For a rejecting route, remove the route and set `overlay_kill_switch = true` in `[routing]` instead. For Tailscale, set `fwmark_mask` in `[routing]` to a value disjoint from `0x00ff0000`, such as `0xff000000` (changing it needs `polywan cleanup` with PolyWAN stopped).

#### `overlay_mtu_missing`

*Severity:* warning. *Reported in:* check-config, the startup log. *Feature:* overlays.

A Tailscale overlay and a WireGuard overlay are declared together, and the WireGuard overlay's wg-quick file sets no `MTU`. When a Tailscale exit node is active, wg-quick picks its packet size from the route it sees at start, which then goes through Tailscale and gives a size too small for IPv6, so the WireGuard VPN may fail to start. NetworkManager's WireGuard profiles are not concerned.

**Remedy:** Add the line the message gives under `[Interface]` in `/etc/wireguard/INTERFACE.conf`: `MTU = N`, where N is the smallest MTU of your lines minus 80 (1412 for a PPPoE line at 1492, 1420 for Ethernet at 1500). When that result is below 1280, the message says that IPv6 cannot run inside the tunnel on these lines.

#### `policy_bypasses_overlay`

*Severity:* info. *Reported in:* check-config, the startup log.

A policy sends its connections directly through lines while a declared overlay can carry traffic (it is set up with a default or split-default route, even while it waits for its server's address). Policies keep precedence over overlays, so those connections leave outside the VPN.

**Remedy:** None needed if that is intended. To send them into the VPN, remove the policy or narrow it.

#### `overlay_waiting_for_endpoint`

*Severity:* warning in two cases, and info otherwise. With the kill switch off, it is a warning when the VPN's default or split-default routes (`/1` or shorter for IPv4, `/7` or shorter for IPv6) cover destinations of a family your lines carry. With the kill switch on, it is a warning when no other VPN's DNS bootstrap window is open and either this VPN's window has expired without a server address or a new window could not open because the previous one opened less than 10 minutes earlier (after a restart of PolyWAN, for example). *Reported in:* the status. *Event:* `overlay_changed`. *Feature:* overlays.

A WireGuard VPN has had no server address (`Endpoint`) for 30 seconds: none of its peers has one, so it cannot send anything. NetworkManager, for example, sets up a WireGuard profile whose server name does not resolve yet with no server address and retries the name later. Meanwhile PolyWAN sends the VPN no connection that would use it as the default route: they go through another VPN or through the lines, and with the kill switch on, those that would leave through the lines are blocked. Connections to networks routed specifically through the VPN still go into it and fail until it has a server address. The status shows `waiting_for_endpoint` at once; the finding comes after 30 seconds, so that a normal start shows nothing, and clears as soon as a server address is set. With the kill switch off, connections opened through the lines while the VPN waits stay there until they close, even after the VPN starts.

With the kill switch on and `bootstrap_dns = true`, the finding becomes a warning if the VPN still has no server address when its 2-minute DNS bootstrap window closes, unless another VPN's window is still open (an open window lets the router's DNS out for every VPN). Once no window is open, the kill switch blocks the router's DNS queries that would leave through the lines, unless another of its exceptions applies, until a new window opens. A new window opens for a VPN at most once in 10 minutes, and only when PolyWAN starts, when `bootstrap_dns` or the kill switch is enabled on reload, when the VPN's interface appears or when a line becomes ready. This happens with NetworkManager when the name keeps failing to resolve for more than about a minute after the window opens: NetworkManager 1.56 retries a failed lookup 1, 3, 7, 15, 31, 63 and 127 seconds after the first failure, and its retry after 127 seconds comes after the window has closed. It is also a warning when one of those events, PolyWAN starting for example, comes less than 10 minutes after the last opening while the VPN has no server address: no window opens before the time the message names. The message names the time from which a new window may open.

**Remedy:** If the server is given by name, check that this machine can resolve it; with the kill switch on, give it as an IP address or set `bootstrap_dns = true`, and after an expired or refused window take the VPN down and up again from the time the message names (for a NetworkManager profile: `nmcli connection down`, then `nmcli connection up`, with the profile's name; `nmcli connection up` alone keeps the interface and opens no window) ([VPN servers and control servers given by name](vpns-and-kill-switch.md#vpn-servers-and-control-servers-given-by-name)). If the other side is the one that connects to this machine, nothing is wrong. To keep traffic from leaving outside the VPN meanwhile, turn the kill switch on.

#### `vpn_default_in_use`

*Severity:* info. *Reported in:* the status, check-config. *Event:* `vpn_default_changed`.

The new connections that no policy or overlay claims go through a VPN that is not a declared overlay: PolyWAN follows the main table's default route, or split routes, through it ([the VPN default](vpns-and-kill-switch.md#the-vpn-default)). PolyWAN follows that route, it does not guard it: when the VPN fails, those connections leave through your lines without it, and the kill switch does not cover them.

**Remedy:** None needed if this is intended. To keep traffic from leaving outside a VPN when it fails, declare a WireGuard or Tailscale VPN as an `[[overlay]]` and set `overlay_kill_switch = true`.

#### `vpn_default_not_chosen`

*Severity:* info. *Reported in:* the status. *Event:* `vpn_default_changed`.

A VPN's default route is not used because the main table prefers another route for the same prefix, usually a line's default route with a lower metric. PolyWAN follows a VPN's route only where the main table itself chooses it, so the connections that no policy claims do not go through the VPN ([the VPN default](vpns-and-kill-switch.md#the-vpn-default)).

**Remedy:** To use the VPN for those connections, give its route a lower metric than the route the message names, in the VPN's settings.

#### `vpn_default_not_copied`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `vpn_default_changed`. *Feature:* overlays.

PolyWAN cannot copy a VPN's default route, and so copies nothing for the family: the main table's choice is a tie or a multipath route involving the VPN, the chosen routes go through more than one VPN interface, a VPN route has a source prefix or a TOS, or the VPN route the main table chooses has a nexthop object, a gateway of the other family or an encapsulation (MPLS, segment routing). New connections that no policy or overlay claims go through your lines without the VPN ([the VPN default](vpns-and-kill-switch.md#the-vpn-default)).

**Remedy:** Make the change the message names in the VPN's settings: a metric different from the other routes' for a tie, one next hop for a multipath route, the default routes of one VPN only, or a route without the source prefix, TOS, nexthop object, gateway of the other family or encapsulation.

#### `vpn_default_blocked`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `vpn_default_changed`. *Feature:* overlays.

The kill switch is on, so PolyWAN copies nothing from a VPN's default route, and the traffic of a VPN that is not a declared overlay cannot reach its server through the lines: it is blocked ([what the kill switch blocks that you may not expect](vpns-and-kill-switch.md#what-the-kill-switch-blocks-that-you-may-not-expect)).

**Remedy:** Declare a WireGuard or Tailscale VPN as an `[[overlay]]`, or turn the kill switch off.

#### `unused_default_route`

*Severity:* warning. *Reported in:* the status, check-config.

The main table's default route goes through an interface that is neither a line nor a VPN (a bridge, a GRE tunnel, an Ethernet device that is not an uplink). PolyWAN's rules skip that route, so new connections are balanced over your lines instead.

**Remedy:** To route through that interface, declare it as an `[[uplink]]`; otherwise remove the route.

#### `unused_short_route`

*Severity:* warning. *Reported in:* the status, check-config.

A route of `/1` or shorter (`/7` or shorter for IPv6) in the main table goes through an interface that is neither a line nor a VPN, or through a line. PolyWAN's rules skip such routes so that its balancing, policies and VPNs decide, so traffic to that prefix does not follow the route.

**Remedy:** Remove the route if it is not needed; a route that must take precedence over PolyWAN needs a prefix longer than `/1` (`/7` for IPv6).

#### `borrowed_source_address`

*Severity:* warning. *Reported in:* the status, check-config.

A VPN route that PolyWAN copied has no gateway, and the VPN interface has no global address of the family. Connections through it take the source address of one of your lines, and the kernel's own replies for them (TCP resets, ICMP errors) leave through that line, outside the VPN.

**Remedy:** Give the VPN interface an address of that family, in the VPN's settings.

#### `foreign_mark_socket`

*Severity:* info. *Reported in:* the status, check-config.

A socket of a program on the router carries a firewall mark outside PolyWAN's mark bits. New local traffic with that mark skips PolyWAN's overlay stages, the declared overlays and the VPN default; it is balanced over the lines, or blocked by the kill switch ([traffic of the router itself](how-it-works.md#traffic-of-the-router-itself)).

**Remedy:** None needed if the program's traffic is meant to bypass PolyWAN's VPN stages. Otherwise make the program stop marking its sockets.

#### `foreign_mark_writer`

*Severity:* warning. *Reported in:* the status, check-config.

A rule of another tool writes the packet or connection mark without keeping the bits that PolyWAN uses (`fwmark_mask`). PolyWAN records each connection's line in those bits, and a rule that overwrites them can send connections through the wrong line.

**Remedy:** Change the rule to write only its own bits, for example `meta mark set meta mark & MASK | VALUE` (the message gives the exact line), or move PolyWAN's bits with `fwmark_mask` ([living with your own ruleset](how-it-works.md#living-with-your-own-ruleset)).

#### `wireguard_mark_in_field`

*Severity:* warning. *Reported in:* the status, check-config. *Feature:* overlays.

A WireGuard interface that is not declared as an overlay has a firewall mark that uses PolyWAN's bits. The interface marks its own encrypted packets with it and PolyWAN routes packets by those bits, so the packets can leave through the wrong line or be rejected.

**Remedy:** Give the interface a firewall mark outside PolyWAN's bits (`FwMark` under `[Interface]` for wg-quick, `wireguard.fwmark` for NetworkManager), or move PolyWAN's bits with `fwmark_mask`.

#### `strategy_unused`

*Severity:* warning. *Reported in:* check-config, the startup log.

A `[[strategy]]` is defined, but no policy names it. Until one does, it installs nothing.

**Remedy:** Name it in a policy (`strategy = "NAME"`) or remove the `[[strategy]]` block.

#### `no_default_lines`

*Severity:* warning. *Reported in:* the status, check-config.

No line has a `priority`, so no line takes part in the fallback for connections that no policy or VPN route handles: those connections are refused, a declared VPN's own encrypted connection to its server among them.

**Remedy:** Give `priority = 1` to the lines that should carry that traffic.

#### `family_not_enabled`

*Severity:* warning. *Reported in:* the status, check-config.

A line offers IPv4 or IPv6 (global addresses, or a default route that does not go through translation), but no line enables that family in the configuration. That family's connections follow the system's own routes, without PolyWAN's health checks and failover, and programs that prefer it can hang when the line fails. With the kill switch on, [`kill_switch_unmanaged_family`](#kill_switch_unmanaged_family) reports it instead.

**Remedy:** Add an `[uplink.ipv4]` or `[uplink.ipv6]` section to each line that offers the family, or turn the family off on the line: for IPv6, `net.ipv6.conf.IFACE.disable_ipv6 = 1` in a file of `/etc/sysctl.d`, or turn IPv6 off in the line's network manager.

#### `line_family_unused`

*Severity:* info. *Reported in:* the status, check-config.

A line offers a family that is not enabled for it, while other lines enable it. That family's connections use your other lines only.

**Remedy:** To use the family on this line too, add an `[uplink.ipv4]` or `[uplink.ipv6]` section to it.

#### `uid0_policy`

*Severity:* warning. *Reported in:* check-config.

A local policy selects user 0. The kernel's own sockets also carry user 0, so the lookups of traffic the kernel originates (ICMP errors, TCP resets, tunnels the kernel creates) follow that policy too; declared overlays' transports skip it ([limits of local policies](local-policies.md#limits-of-local-policies)).

**Remedy:** Keep the policy only if the kernel's own traffic may follow it too, or select root's programs by group instead (a `unit`, a slice or an `application`).

#### `terminal_policy_lost_destinations`

*Severity:* info. *Reported in:* check-config.

The main table routes some destinations of a terminal local policy through a line outside the policy's selection, and the policy rejects its new connections through such lines. Those destinations are unreachable for the policy's programs.

**Remedy:** To let them through that line, add an earlier local policy for those destinations.

#### `terminal_policy_unmanaged_family`

*Severity:* warning. *Reported in:* the status, check-config.

A terminal forwarded policy says "these lines, or nothing", and PolyWAN can enforce it only in the families it manages. Here the policy specifies no `family`, its other conditions do not restrict it to a single address family, and the kill switch is off. The router forwards traffic in a family that no line enables in the configuration, although a line holds global addresses or a default route for it. The operating system, not PolyWAN, routes your devices' connections in that family, so the policy cannot keep them off that line.

**Remedy:** Enable the family on the policy's lines (an `[uplink.ipv4]` or `[uplink.ipv6]` section), or turn off forwarding of that family.

#### `policy_destination_shadowed`

*Severity:* info. *Reported in:* check-config.

A local policy's destination is covered by a more specific route of the main table (longer than `/1` for IPv4, `/7` for IPv6), which wins: connections to that destination follow the main table's route, not the policy.

**Remedy:** To send them through the policy's lines, remove the main-table route that wins. If that route is meant to win, nothing is needed and the policy can stay as it is; to end the finding, restrict the policy's `destination` to a prefix that does not overlap the reported route.

### Kill switch codes

#### `kill_switch_compromised`

*Severity:* degraded. *Reported in:* the status. *Feature:* kill_switch.

Another program removed or changed an artifact the kill switch depends on (one of its rules, or its part of PolyWAN's nftables table), and PolyWAN is repairing it. The status is `degraded` from the removal until the repair completes; until then the kill switch may not stop traffic that should leave only through an overlay. The incident stays in the status afterwards.

**Remedy:** Find and stop the program that changes PolyWAN's nftables table or rules; the log shows each repair (`journalctl -u polywan`). PolyWAN never holds back the kill switch's repairs.

#### `external_ruleset_mismatch`

*Severity:* degraded; warning in check-config. *Reported in:* the status, check-config. *Feature:* kill_switch.

In the external firewall mode, the table you loaded differs from what the configuration asks for: a different path id for an interface, a missing or extra interface, different policy rules, other VPN transports, or another set of devices in an identity conflict with a line. Marking, NAT and the kill switch's filter may then not match what PolyWAN routes, so its guarantees do not hold ([the nftables table](how-it-works.md#the-nftables-table)).

**Remedy:** Load the output of `polywan export-nft` again, then reload your firewall. `polywan status --details` and check-config name each difference.

#### `kill_switch_unmanaged_family`

*Severity:* degraded; in check-config, error when the line holds global addresses of the family, warning otherwise. *Reported in:* the status, check-config. *Feature:* kill_switch.

The kill switch is on and a line offers a family that the configuration does not enable on it: it holds global addresses or a default route of that family, or the kill switch rejected such traffic within the last 10 minutes. The kill switch lets nothing leave a line unprotected, so that family's new connections through the line are blocked, your devices' included. Startup continues with the status `degraded`; a reload that introduces the conflict is rejected, but one that merely finds a provider adding an address is not ([families no line enables](vpns-and-kill-switch.md#families-no-line-enables)).

**Remedy:** To use the family on the line, add an `[uplink.ipv6]` (or `[uplink.ipv4]`) section to it. To silence the finding, turn that family off on the line: for IPv6, `net.ipv6.conf.IFACE.disable_ipv6 = 1` in a file of `/etc/sysctl.d`, or turn IPv6 off in the line's network manager.

#### `unmanaged_egress_interface`

*Severity:* warning. *Reported in:* the status, check-config. *Feature:* kill_switch.

With the kill switch on, the main table routes internet destinations through an interface that is neither a line, a downlink nor a declared overlay, by routes to specific networks (longer than `/1`, `/7` for IPv6). The kill switch guards the lines and the declared overlays only, so traffic that leaves through that interface is outside its protection. Under the kill switch, ordinary traffic cannot normally use a default route through such an interface. In a family no line enables, however, declared overlays' transports retain the main table's routing. [Kill switch](#kill-switch) describes the exceptions for interface-bound traffic and cached IPv6 routes.

**Remedy:** If the interface is a VPN, declare it as an `[[overlay]]`; otherwise check why the main table routes internet destinations through it, and remove the routes if they are not wanted.

#### `kill_switch_unmanaged_default`

*Severity:* warning. *Reported in:* the status, check-config. *Feature:* kill_switch.

With the kill switch on, an interface that is neither a line nor a declared overlay has a default route of a family that no line enables: a USB tethering, a modem, an undeclared PPPoE line, an OpenVPN tunnel, another router announcing itself on your LAN. The kill switch blocks the traffic that would use that default route; routes to specific networks through the interface still work ([families no line enables](vpns-and-kill-switch.md#families-no-line-enables)).

**Remedy:** To use the interface, declare it as a line with that family enabled (`[uplink.ipv4]` or `[uplink.ipv6]`). To silence the finding, turn the family off on the interface (for IPv6, `net.ipv6.conf.IFACE.disable_ipv6 = 1` in a file of `/etc/sysctl.d`), or, for an announcing device, turn its announcements off. A VPN other than a declared WireGuard or Tailscale overlay cannot carry all your traffic while the kill switch is on.

#### `wireguard_endpoint_name`

*Severity:* warning. *Reported in:* the status, check-config. *Feature:* kill_switch.

With the kill switch on, a WireGuard overlay's server (`Endpoint`) is given by name. If the server's name needs a DNS query and neither another usable VPN nor a kill-switch exception lets the query reach the resolver, the name cannot be resolved and the VPN cannot connect. The status also shows this as a hint when the kill switch rejected the router's DNS queries while the overlay waited for its tunnel ([VPN servers given by name](vpns-and-kill-switch.md#vpn-servers-and-control-servers-given-by-name)).

**Remedy:** Give the server as an IP address in `Endpoint` (the message names the file), or set `bootstrap_dns = true` in the overlay's `[[overlay]]` block, which lets the router resolve names for at most 2 minutes while the overlay starts.

#### `tailscale_not_connected`

*Severity:* warning. *Reported in:* the status. *Feature:* kill_switch.

With the kill switch on, `tailscaled` has reported a state other than running (starting, stopped, or waiting for a login) for more than a minute. The Tailscale overlay carries no traffic. The message gives tailscaled's state, its own health message and how many of its packets the kill switch rejected. If its control server is not on port 443 and its connections were blocked, a blocked connection can make it retry on port 443 only.

**Remedy:** Do what the state in the message asks: `tailscale up` connects it when it is stopped, and asks for the login when it waits for one. When the message says that one of its connections was blocked and its control server is not on port 443, restart it (`systemctl restart tailscaled`), and consider serving the control server on port 443. If the network needs a login page, run `polywan portal-login UPLINK`.

#### `bootstrap_record_missing`

*Severity:* warning. *Reported in:* the status. *Feature:* kill_switch.

The record of the DNS bootstrap window in the state directory could not be read, or was missing beside a manifest. PolyWAN cannot tell when each overlay's window last opened, so it opens none during the first 10 minutes after startup, so that a restart cannot open one earlier than allowed ([VPN servers given by name](vpns-and-kill-switch.md#vpn-servers-and-control-servers-given-by-name)).

**Remedy:** None needed. PolyWAN writes the record again at the next opening.

#### `connectivity_check_blocked`

*Severity:* info. *Reported in:* the status.

The kill switch is on and NetworkManager's connectivity check is enabled. The check goes through each line outside the VPN, and the kill switch has no exception for it, so the desktop may show limited connectivity while the VPN works. This is harmless.

**Remedy:** None needed. To silence it, create `/etc/NetworkManager/conf.d/90-polywan.conf` with the two lines `[connectivity]` and `enabled=false`, then run `nmcli general reload conf`; this also stops the desktop and PolyWAN from detecting hotel login pages, even with the kill switch off.

#### `overlay_not_connecting`

*Severity:* info. *Reported in:* the status.

With the kill switch on, a WireGuard overlay has been sending handshake initiations without an answer for 30 seconds. A login page on the network (hotel, airport) is a likely cause: the kill switch blocks NetworkManager's connectivity check, so NetworkManager cannot detect one. The message names the line when every connection of the overlay's transport leaves through one line ([what the kill switch tells you](vpns-and-kill-switch.md#what-the-kill-switch-tells-you)).

**Remedy:** If the network needs a login, run `polywan portal-login UPLINK`, then open an ordinary `http://` page in a browser. Otherwise check the VPN's server and keys.

#### `kill_switch_setting_inactive`

*Severity:* info. *Reported in:* the status, check-config.

`bootstrap_dns` or `overlay_kill_switch_allow_local_network` is set while the kill switch is off. The setting is accepted, without effect, while the kill switch is off, so that turning the kill switch off and on again is a one-line change.

**Remedy:** None needed if you plan to turn the kill switch on. Otherwise remove the setting.

#### `local_network_blocked`

*Severity:* info. *Reported in:* the status.

The kill switch rejected traffic to a device on a line's own network (a printer, a NAS, the modem's web page), because `overlay_kill_switch_allow_local_network` is off. The finding is info because the kill switch works as configured. It clears 10 minutes after the last such rejection ([the local network](vpns-and-kill-switch.md#the-local-network)).

**Remedy:** To reach local devices while the kill switch is on, set `overlay_kill_switch_allow_local_network = true` in `[routing]`. It then allows private local destinations on every network the line joins, public networks included; a proxy on the local network can still carry internet traffic outside the VPN.

#### `local_network_not_covered`

*Severity:* info. *Reported in:* the status.

The kill switch rejected traffic to an address that the local-network exception never covers: a public IPv4 or global IPv6 address, an address inside a declared overlay's routes, or an address of a network that announces internet addresses as local (a prefix shorter than `/16` or `/48`, which is how the attack known as CVE-2024-3661 tries to take traffic out of a VPN). It clears 10 minutes after the last such rejection ([the local network](vpns-and-kill-switch.md#the-local-network)).

**Remedy:** For a device you reached by a global IPv6 address, use its private IPv4 address instead; otherwise add a local policy that sends that destination through the line; that traffic then bypasses the VPN. For a network that announces internet addresses as local, nothing is to be done: PolyWAN keeps that traffic in the VPN, and you should treat the network as untrusted.

#### `local_network_dns_blocked`

*Severity:* info. *Reported in:* the status.

The kill switch rejected DNS traffic (TCP or UDP port 53 or 853) to a resolver on a line's local network; allowing the local network does not allow DNS. While the kill switch is on, the router cannot resolve names through that resolver unless a policy authorises DNS queries to it, a DNS bootstrap window is open, or a portal-login window is open on that line. It clears 10 minutes after the last such rejection ([the local network](vpns-and-kill-switch.md#the-local-network)).

**Remedy:** Use the VPN's DNS server (for wg-quick, `DNS =` in the interface's file). For a resolver you trust, add a local policy with `scope = "local"`, the resolver's `user`, `destination = "ADDRESS/32"`, `uplink = "LINE"` and `fallback = "block"`; every name the system looks up then reaches that resolver.

### Flow offload codes

With `flow_offload = "auto"` (the default) every `offload_` code below except the ones that say they only warn suspends flow offload until its cause is gone, and offload resumes by itself; with `"on"`, only the causes that say "also with `on`" suspend it. PolyWAN notices a change of your ruleset, traffic control or routing within a second; changes of iptables-legacy rules and of the UDP timeouts are noticed at the next full reconciliation (`reconcile_interval`). How offload works is in [flow offload](flow-offload.md#flow-offload), what it changes for you in [what offload changes for you](flow-offload.md#what-offload-changes-for-you).

#### `foreign_flowtable`

*Severity:* degraded; error in check-config and at startup. *Reported in:* the status, check-config. *Feature:* offload.

Another program's flowtable covers a configured line or downlink, or a device below one (a port of a bridge, the device below a VLAN, the Ethernet device of a PPPoE line; OpenWrt's software flow offloading lists the bridge's ports, for example). The connections it accelerates skip PolyWAN's line choice and its kill switch. The same code reports a flowtable of PolyWAN's own left over from an earlier run in managed firewall mode while the external mode is in use. It suspends offload also with `"on"`. At startup and in check-config the finding is an error, and PolyWAN refuses to start while the flowtable is there. The devices below an interface are compared as they are when the check runs (a port added later is found at the next full reconciliation, within `reconcile_interval`), and only where PolyWAN knows them: nothing is compared below a PPP line whose Ethernet device PolyWAN cannot tell, or below a bond.

**Remedy:** Turn off that program's flow offload (on OpenWrt: Network, Firewall, Software flow offloading), or remove the interface or device the message names from the flowtable, or change its device selector; PolyWAN never touches it. For PolyWAN's own leftover flowtable, stop PolyWAN, run `polywan remove-offload` (or `polywan cleanup`), then start it again.

#### `flowtable_inspection_failed`

*Severity:* warning. *Reported in:* the status. *Feature:* offload.

PolyWAN could not read the flowtables of other programs. Until an inspection succeeds, a flowtable that accelerates a configured interface past PolyWAN's line choice and kill switch would go unnoticed. PolyWAN inspects again at each change of the ruleset and at each full reconciliation.

**Remedy:** Look in the log (`journalctl -u polywan`) for the `nft` error, and check that `firewall.nft_path` runs `nft`.

#### `offload_removal_failed`

*Severity:* degraded. *Reported in:* the status. *Event:* `offload_changed`. *Feature:* offload.

PolyWAN could not remove its flowtable, or could not verify by reading it back that it is gone, so connections accelerated before may still skip its line choice and the kill switch ("offload removal failed: guarantees unavailable"). The status is `degraded` in every mode. PolyWAN retries under the same backoff as `apply_failed`, and the finding ends when a removal is verified.

**Remedy:** None needed while it retries; if it lasts, fix the `nft` error the log names. If it cannot be fixed while PolyWAN runs, stop PolyWAN: its stop, then the `polywan remove-offload` its service runs afterwards, try the removal again (while PolyWAN runs, `remove-offload` does nothing). `nft list flowtables` shows whether the flowtable is gone ([stopping, crashes and other service managers](flow-offload.md#stopping-crashes-and-other-service-managers)).

#### `offload_foreign_routing`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

A rule of another program routes by protocol, ports, input or output interface (`lo` included) or TOS/DSCP, or a route has a TOS. The flowtable chooses an accelerated connection's return route once, with a lookup that does not reproduce these selectors, so its packets can take another route than the rule gives them. With `"auto"` it suspends offload; with `"on"`, accelerated connections may not follow the rule.

**Remedy:** Route by source or destination address instead, or remove the rule, or the TOS of the route.

#### `offload_established_rule`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

A rule of your ruleset acts on some packets of established forwarded connections: TCP flags, length, rate limits, quotas, meters, sets updated from traffic, `ct count`, time of day, payload matches, a chain at the ingress hook, or a rewrite of DSCP, priority or TTL. Accelerated packets skip the firewall's rules after a connection's first packets, so the rule would stop applying to them. With `"auto"` offload is suspended; with `"on"`, accelerated connections skip the rule. Rules for new connections only, `ct state invalid drop`, `ct state established,related accept`, counters and `limit` used for logging are not reported.

**Remedy:** Change the rule to act on whole connections, for example only on new ones (`ct state new`), or remove it.

#### `offload_nfqueue`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

A rule passes established traffic to a program through NFQUEUE (an IPS, for example). Accelerated packets never reach the queue, so the program would stop seeing the connections' traffic. This is a confirmed incompatibility: offload is suspended also with `"on"`.

**Remedy:** Limit the rule to new connections (`ct state new`) if the program needs only their first packets, or keep offload suspended.

#### `offload_tc_mark_filter`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

Traffic control on a line or downlink classifies on the way out by the packet mark (`fw`, `flow` with key `mark`, `u32` with a mark match, `basic` or `cgroup` with a `meta(nf_mark)` ematch, CAKE with `fwmark`) or by conntrack fields (flower's `ct_*` keys, `flow` with `nfct-*` keys, CAKE with `nat` and a per-host isolation). Accelerated packets skip the firewall rules that set the mark and leave without their conntrack entry, so they would go to the class of unmarked packets, or CAKE would see every host behind the NAT as one. Filters on the way in are not reported.

**Remedy:** Classify by DSCP (CAKE's `diffserv`) or by addresses instead, or remove the filter. For CAKE's `fwmark`, delete the qdisc and add it again without it (`tc qdisc change` keeps the option); for CAKE's `nat`, run `tc qdisc change dev IFACE root cake nonat` if per-host fairness is not needed.

#### `offload_chain_priority`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

A chain of another table runs at the priority of PolyWAN's offload chains (2147483647). Chains of equal priority run in an order that depends on when they were registered, so PolyWAN cannot tell whether connections are accelerated before or after that chain.

**Remedy:** Give the chain a priority below 2147483647.

#### `offload_iptables_legacy`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

An iptables-legacy rule acts on some packets of established forwarded connections. After a connection's first packets, accelerated packets skip that rule. With `"auto"` offload is suspended; with `"on"` the rule no longer applies to accelerated connections. Changes of iptables-legacy rules give no notification, so they are noticed at the next full reconciliation.

**Remedy:** Change the rule to act on whole connections, for example only on new ones, or remove it.

#### `offload_conntrack_zone`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

A rule gives a line's or downlink's traffic a conntrack zone other than the default (Proxmox's firewall does this for its bridges). The flowtable finds connections only in the default zone, so PolyWAN suspends flow offload on all interfaces, even with `flow_offload = "on"`. See [`conntrack_zone_unsupported`](#conntrack_zone_unsupported), which is reported also when offload is off.

**Remedy:** Remove the rule that gives the interface's traffic a conntrack zone (on Proxmox, the firewall setting that adds it), or run PolyWAN in a routed virtual machine.

#### `offload_bridge_filter`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

nftables `bridge` rules or ebtables filter or change frames on a bridge declared as a downlink. Accelerated packets enter the flowtable at the bridge's ports and skip the bridge's own filtering, so offload is suspended for that bridge, also with `"on"`.

**Remedy:** Remove the bridge filtering for the traffic PolyWAN routes through the bridge, or set `offload = false` on its `[[downlink]]` to make the choice explicit.

#### `offload_retirement_storm`

*Severity:* warning. *Reported in:* the status. *Event:* `offload_changed`. *Feature:* offload.

Accelerated connections were returned to the normal path more than 60 times in 30 s. PolyWAN returns them at each change that could move a connection to another line or filter (routes, rules, nftables changes, devices whose addresses move); more than about two returns a second cost more processor time than offload saves. With `"auto"` offload is suspended until a minute passes with at most 6 returns; with `"on"` it stays active and only warns.

**Remedy:** Look in the status (`offload.retirements`) for the cause that keeps recurring, usually routes or rules that another program changes again and again, nftables changes, or devices whose addresses move, and stop it from repeating.

#### `offload_udp_timeout`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

On a kernel before 6.14, `net.netfilter.nf_conntrack_udp_timeout_stream` is less than 60 s above `net.netfilter.nf_flowtable_udp_timeout`. Each time PolyWAN returns accelerated connections to the normal path, an accelerated UDP connection's conntrack entry then lives only for the difference of the two settings, so a connection silent for longer loses its entry and its next packet starts a new one with a new address translation: calls, games and tunnels can drop. With `"auto"` offload is suspended; with `"on"` it stays active. It is read at startup and at each full reconciliation ([returning connections to the normal path](flow-offload.md#returning-connections-to-the-normal-path)).

**Remedy:** Restore the kernel's defaults (`net.netfilter.nf_conntrack_udp_timeout_stream = 120` and `net.netfilter.nf_flowtable_udp_timeout = 30`), or keep the first at least 60 s above the second, for example in a file of `/etc/sysctl.d`.

#### `offload_retirement_failed`

*Severity:* warning. *Reported in:* the status. *Event:* `offload_changed`. *Feature:* offload.

Returning accelerated connections to the normal path failed twice, so they could keep a line or a filter that no longer applies. Offload is suspended also with `"on"` and resumes by itself at the next full reconciliation that finds PolyWAN's table consistent.

**Remedy:** None needed; look in the log for the nftables error if it lasts.

#### `offload_install_failed`

*Severity:* warning. *Reported in:* the status. *Event:* `offload_changed`. *Feature:* offload.

The kernel refused PolyWAN's table with the offload objects twice and accepted it without them. PolyWAN keeps the table without them rather than hold back routing and the kill switch, so offload is suspended also with `"on"`, and everything else works. It tries again at the next full reconciliation.

**Remedy:** None needed; look in the log for the nftables error if it lasts.

#### `offload_resync`

*Severity:* warning. *Reported in:* the status. *Event:* `offload_changed`. *Feature:* offload.

The kernel dropped notifications that tell PolyWAN when to return accelerated connections to the normal path. Offload is suspended, also with `"on"`, while PolyWAN reads the system again.

**Remedy:** None needed. Offload resumes once the reading completes.

#### `offload_fwmark_rule`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

A rule of another program (neither PolyWAN's nor a declared overlay's) routes by `fwmark`. Accelerated packets skip the firewall rules that set the mark, and the flowtable keeps the routes it chose when it admitted the connection, so they may not follow the rule. This code only warns: it never suspends offload.

**Remedy:** None needed if the mark is set once per connection and restored from the connection mark. Otherwise route by address, or set `flow_offload = "off"`.

#### `offload_mark_write`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

A rule writes the packet or connection mark of established traffic. Accelerated packets skip the rule, so what reads the mark later (routing, shaping, other rules) sees the connection's first value. This code only warns: it never suspends offload.

**Remedy:** If the mark needs setting once per connection, limit the rule to new connections and restore it with `meta mark set ct mark`; otherwise set `flow_offload = "off"`.

#### `offload_inspection_incomplete`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

PolyWAN cannot tell whether a rule or a traffic-control filter suits offload. The causes are an expression PolyWAN does not classify, a `bpf` classifier, an `ipt` ematch, a set, table or traffic-control configuration it could not read, or a BPF program attached via TCX to the egress of an accelerated device (Linux 6.6 and later). A TCX program is not a traffic-control object and PolyWAN cannot inspect its purpose; attaching one raises no notification, so PolyWAN discovers it at the next full reconciliation (`routing.reconcile_interval`). Offload stays active, and accelerated packets skip the rule after a connection's first packets. This code only warns: it never suspends offload.

**Remedy:** Check that the rule does not need to see every packet of established connections, or that the filter does not classify by the packet mark; if it does, set `flow_offload = "off"`. When traffic control could not be read, check the system log for the cause; PolyWAN reads it again at the next change.

#### `offload_evidence_pressure`

*Severity:* warning. *Reported in:* the status. *Event:* `offload_changed`. *Feature:* offload.

Offload cannot record every new connection, so some stay unaccelerated: it accelerates a connection only after recording that its packets passed in both directions, in sets of 16 384 entries per interface, family, protocol and direction, and a full set refuses new records. Those connections work normally, only without acceleration. This code only warns: it never suspends offload. The warning ends after 5 minutes without refusals.

**Remedy:** None needed if it is brief. If it lasts, `offload.evidence` in the status names the interface whose sets are full, usually many short connections from one device (a scan or a flood); stop that device.

#### `offload_neighbour_overflow`

*Severity:* warning. *Reported in:* the status. *Event:* `offload_changed`. *Feature:* offload.

An eligible interface has more addresses (neighbours or bridge forwarding entries) than the 16 384 of each kind that PolyWAN follows to notice a client that moves. Beyond that, every address it forgot counts as possibly moved and returns accelerated connections to the normal path, and with `"auto"` a storm of these suspends offload: many such returns in a short time are a retirement storm ([`offload_retirement_storm`](#offload_retirement_storm)). This code itself never suspends offload.

**Remedy:** Look for a device that sends from many hardware addresses (a faulty or hostile device), limit the addresses the bridge learns (`ip link set BRIDGE type bridge fdb_max_learned 4096`, Linux 6.8 or later), or set `offload = false` on the interface.

#### `offload_ipsec_unfollowed`

*Severity:* warning. *Reported in:* the status, check-config. *Event:* `offload_changed`. *Feature:* offload.

The kernel has no IPsec netlink interface (the `xfrm_user` module) but has the older PF_KEY interface (`af_key`), so PolyWAN cannot notice an IPsec tunnel set up through PF_KEY coming up. A connection accelerated before the tunnel comes up keeps its cleartext path until the next retirement or until the connection ends. New connections are protected. This code only warns: it never suspends offload ([IPsec and flow offload](flow-offload.md#ipsec-and-flow-offload)).

**Remedy:** If IPsec on the machine is set up through PF_KEY (racoon, strongSwan's `kernel-pfkey` plugin), make `xfrm_user` available (`modprobe xfrm_user`, or install the package that has it) and restart PolyWAN, or set `flow_offload = "off"`. If nothing uses PF_KEY, unload it with `modprobe -r af_key`; the warning ends at the next full reconciliation.

#### `offload_inactive`

*Severity:* info. *Reported in:* the status, check-config. *Event:* `offload_changed`.

Flow offload is not running, for the reason in the finding's object: `off` (`flow_offload = "off"`), `external_mode` (the external firewall mode, where you load PolyWAN's table and PolyWAN installs no flowtable), `host_mode` (offload accelerates only the traffic of declared downlinks, and there are none), or `kernel` (the running kernel lacks nf_tables fixes offload relies on, or PolyWAN cannot read its release). Nothing is accelerated and everything else works as it is ([limits: kernels](#kernels)).

**Remedy:** None needed if this is intended. Otherwise: for `off`, set `flow_offload = "auto"` in `[routing]`. For `external_mode`, use `firewall.mode = "managed"`. For `host_mode`, declare the bridges of the machine's containers or virtual machines as `[[downlink]]`; offload then starts by itself. For `kernel`, update the kernel to 6.1.56 or later within 6.1, 6.5.6 or later within 6.5, or any release from 6.6.

#### `flow_offload_ignored`

*Severity:* warning. *Reported in:* check-config, the startup log. *Feature:* offload.

`flow_offload = "on"` has no effect: either there is no `[[downlink]]` (host mode forwards nothing, so nothing is accelerated), or the running kernel is below offload's floor, where offload stays inactive in every mode. Everything else works as it is.

**Remedy:** Remove `flow_offload = "on"`, or add the `[[downlink]]` whose traffic PolyWAN should forward; on an old kernel, update it to the release the message names, or set `flow_offload = "auto"` to drop the warning.

### UDP recovery and conntrack codes

#### `udp_unlabelled_flows`

*Severity:* warning. *Reported in:* the status. *Feature:* udp_recovery.

When a line failed, some of its UDP flows started before PolyWAN's label rules were in place (before PolyWAN started, or before UDP recovery was turned on). PolyWAN cannot tell which lines such flows may use, so it leaves them on the failed line until they end ([UDP recovery](flow-offload.md#udp-recovery)).

**Remedy:** Run `polywan reset-udp-flows UPLINK` to end them once; their next packet then starts a new flow that PolyWAN classifies and can move.

#### `udp_undeclared_flows`

*Severity:* warning. *Reported in:* the status. *Feature:* udp_recovery.

When a line failed, some of its UDP flows came from interfaces that are not declared as downlinks, such as a container engine's or a hypervisor's bridge. PolyWAN routes the traffic of such interfaces but records which lines a flow may use only for downlinks, and moves only flows it has recorded, so these flows stay on the failed line until they end ([UDP recovery](flow-offload.md#udp-recovery)).

**Remedy:** Declare those interfaces as `[[downlink]]` (the message names them); the next failure then moves their flows to a working line.

#### `sip_helper`

*Severity:* warning. *Reported in:* the status, check-config. *Feature:* udp_recovery.

A rule of your ruleset may give forwarded traffic the kernel's SIP helper: an nftables rule with `ct helper set` of a helper of type `sip`, or an iptables-nft rule with `-j CT --helper sip` in table `raw`. UDP recovery cannot move a flow that a conntrack helper tracks, nor the connections it expects, so such calls stay on a failed line until they end. iptables-nft rules are read with `iptables-nft-save`; without it they are not reported.

**Remedy:** Remove the SIP helper from the rule the message names, or limit the rule to interfaces that are not downlinks (`-i` for iptables), unless a phone or a provider needs the helper.

#### `foreign_label_writer`

*Severity:* warning. *Reported in:* the status, check-config. *Feature:* udp_recovery.

A rule of another tool sets conntrack label bits in the range PolyWAN uses (bits 63 to 127). PolyWAN records in them which lines a connection may use for UDP recovery and the kill switch, so another writer can move a connection to the wrong line or let it through the kill switch.

**Remedy:** Change the chain the message names to use conntrack label bits below 63.

### Groups codes

How local policies select services and slices is in [services and slices](local-policies.md#services-and-slices), programs in [the launcher](local-policies.md#programs-the-launcher), and applications in [applications](local-policies.md#applications).

#### `groups_unavailable`

*Severity:* degraded; in check-config and at startup, error when terminal policies on an `application` or a slice need groups, warning otherwise. *Reported in:* the status, check-config. *Feature:* groups.

Local policies on groups (services, slices, programs or applications) cannot mark their sockets, because PolyWAN's group test fails: the packaged unit's sandbox lacks `CAP_BPF`, `CAP_NET_ADMIN` or the `bpf` system call, a security module refuses the eBPF program, the system has no cgroup v2 or BPF file system, the kernel or platform does not support what groups need (Raspberry Pi OS, see [limits](#groups)), or, for `unit` groups, the system message bus is missing. The sockets of the groups' programs and services are not marked, so falling-through policies are skipped and terminal ones refuse their services. When the cause is transient (memory, a busy resource, a system manager that does not answer), PolyWAN runs the test again with growing intervals up to a minute. When a terminal policy applies to an `application` or a slice, PolyWAN exits on startup with status 78 if the required group support is missing and with status 1 if the group test fails transiently. In either case, a reload fails.

**Remedy:** Do what the message says. For a sandbox, restore the packaged unit's `CapabilityBoundingSet=` and `SystemCallFilter=` (the first includes `CAP_BPF`, the second allows `bpf`); for a security module, allow `bpf` for `polywan.service`; for a missing bus, install and enable D-Bus (on Debian, `apt install dbus`), then restart PolyWAN. For a kernel or platform without the support, groups cannot be used there; `user` policies can. For a transient cause, none needed unless it lasts.

#### `group_conflict`

*Severity:* degraded; error in check-config and at startup. *Reported in:* the status, check-config. *Feature:* groups.

Two groups would mark one control group, and one control group can be in one group only: a service moved into another group's slice with `Slice=`, or two names of one service (a service and its alias) in two policies. PolyWAN keeps the existing attachment and does not make the other, so the group it did not attach follows none of its policies. When a policy is terminal, the service's start-up handshake is refused.

**Remedy:** Keep the policies of one of the two groups, or move the unit out of the other's slice (`Slice=` in its unit); name a service by one name only, the unit's own name being the safer one.

#### `handshake_mismatch`

*Severity:* degraded; error in reload's answer, warning in check-config. *Reported in:* the status, check-config, reload's answer. *Feature:* groups.

The start-up handshake of a registered service (the `ExecStartPre=` line that PolyWAN's generator adds to it) is missing, hidden by a drop-in of the same name, ignores failures (a `-` in front of the line) or has wrong arguments for the running configuration. The service's next starts are not attached to its group before its main process, so its first connections can leave outside the group, and a terminal policy does not hold. In a reload's answer the mismatch is a failed step.

A configuration file that cannot be parsed (a missing quote or bracket) makes the generator write no handshake at the next `systemctl daemon-reload` or boot: every registered service is then reported here.

**Remedy:** Do what the message says, then restart the service: usually run `systemctl daemon-reload`, after repairing the configuration if `polywan check-config` refuses it; remove or rename the shadowing drop-in (`/etc/systemd/system/NAME.service.d/…`); remove the `-` in front of PolyWAN's `ExecStartPre=` line; or remove the drop-in that rewrites it. `systemctl cat NAME.service` shows the drop-ins ([services and slices](local-policies.md#services-and-slices)).

#### `groups_check_incomplete`

*Severity:* warning. *Reported in:* check-config. *Feature:* groups.

check-config could not check the groups completely: no running PolyWAN had tested them yet, so it ran the test outside the service's sandbox, or it could not check the unit groups against the system manager (the system manager did not answer, or the system bus is missing). The result for groups is incomplete, and the running service could still find groups unavailable.

**Remedy:** Run `polywan check-config` while PolyWAN runs, and check that the system manager answers (`systemctl status`); if the bus is missing, install and enable D-Bus.

#### `service_unattached`

*Severity:* degraded when a policy of its group is terminal, warning otherwise. *Reported in:* the status. *Feature:* groups.

A registered service runs outside its group: it started while groups were unavailable, while PolyWAN was unreachable or refused it, or after a conflict with another group. Its connections do not follow the group's policies, its terminal policy included.

**Remedy:** Restart the service once the cause is gone, with PolyWAN running, so that it starts in its group.

#### `service_kept_from_starting`

*Severity:* warning. *Reported in:* the status. *Feature:* groups.

A service's last start was stopped because PolyWAN refused its handshake, or could not attach it while the handshake has `--fail-closed` (which the generator adds when a policy of the group is terminal). The service is not running; its journal says why. With `Restart=`, its start limit may already be exhausted.

**Remedy:** Start the service again once PolyWAN can attach it to its group (`systemctl reset-failed NAME.service` first if it used up its start limit).

#### `service_attached_in_place`

*Severity:* info. *Reported in:* the status.

A service was attached while it was already running. Its sockets created before PolyWAN attached it keep their path, which matters for a terminal policy ([services and slices](local-policies.md#services-and-slices)).

**Remedy:** Restart the service so that every connection it makes is in its group.

#### `coverage_unknown`

*Severity:* warning. *Reported in:* the status. *Feature:* groups.

PolyWAN found a service's attachment after a crash without the record of when it was made, so sockets older than the attachment may be unmarked, and whether all the service's connections follow its group's policies is unknown.

**Remedy:** Restart the service if its connections must all follow the group's policies.

#### `unknown_service`

*Severity:* warning. *Reported in:* check-config, the startup log. *Feature:* groups.

A policy names with `unit` a service that the system manager does not know: a typing error, a service not installed yet, or an alias declared with `Alias=` that `systemctl disable` removed. The policy is accepted and applies once the service exists.

**Remedy:** None needed if the service is installed later. Otherwise correct the name; write the unit's own name rather than an alias.

#### `unit_alias`

*Severity:* info. *Reported in:* check-config, the startup log.

A policy names a service by an alias. The group follows the unit the alias designates, but an alias declared with `Alias=` is created by `systemctl enable` and removed by `systemctl disable`.

**Remedy:** Write `unit = "NAME"` with the unit's own name, which the message gives.

#### `group_attachment_failed`

*Severity:* warning. *Reported in:* the status. *Feature:* groups.

PolyWAN could not attach a group to its control group: the kernel refused the attachment, or PolyWAN reached one of its attachment limits. The limits are 4096 attachments overall and 3584 shared by applications, launches, `polywan attach --pid` and followed scopes. Each user may have 256 application attachments, and each non-root user may also have 256 launch, `--pid` and followed-scope attachments combined ([limits](#groups)). The message identifies the cause. The group's programs follow none of its policies until the attachment succeeds. PolyWAN retries with growing intervals up to a minute; an attachment that a launch or `polywan attach NAME --pid PID` asked for is not retried.

**Remedy:** Read the failure message and check the kernel log if the problem persists. PolyWAN retries automatically except for attachments requested by `polywan launch` or `polywan attach --pid`. For those, run the command again after correcting the cause.

#### `foreign_bpf_pin`

*Severity:* warning. *Reported in:* the status. *Feature:* groups.

Files in the directory where PolyWAN pins its group attachments are not PolyWAN's; they were found at startup and the warning is shown until the next start. PolyWAN leaves them alone, and operation is not affected.

**Remedy:** Remove the files the message lists if nothing of yours uses them.

#### `scope_watch_limit`

*Severity:* warning. *Reported in:* the status. *Feature:* groups.

PolyWAN cannot watch every user-manager control group. The usual reasons are that the kernel's inotify watches or instances are exhausted (limits shared by every program running as root), PolyWAN's descriptor limit is reached, or PolyWAN reaches its own bounds of 1024 user-manager control groups in total and 64 per user. It then looks for the scopes it cannot watch every 30 s, so applications and the programs moved out of a launch are attached up to 30 s after they start, and sockets created before are not marked ([limits](#groups)).

**Remedy:** Raise the limit the message names: `fs.inotify.max_user_watches` or `fs.inotify.max_user_instances` with `sysctl` (and a file in `/etc/sysctl.d` to keep it), or `LimitNOFILE=` in a drop-in of `polywan.service`. PolyWAN's own bounds cannot be raised.

#### `launch_not_followed`

*Severity:* warning. *Reported in:* the status. *Feature:* groups.

A program of a launch (`polywan launch`) moved to a scope of its own, as Chromium, Electron, Snap and Flatpak applications do. PolyWAN proved it comes from the launch but could not attach the scope: another group has it, PolyWAN's bound on attachments is reached, or the kernel refused. The moved program's connections do not follow the group's policies. PolyWAN keeps trying while the scope lives ([the launcher](local-policies.md#programs-the-launcher)).

**Remedy:** Attach it by hand with the command the message gives, `polywan attach NAME --pid PID`. For a conflict with an `application` policy that also names the program, keep only one of the two policies, then run `polywan reload`.

#### `launch_not_followable`

*Severity:* warning. *Reported in:* the status. *Feature:* groups.

PolyWAN does not follow a launch's moved programs, or may stop following them at its next restart. With the reason `unrecorded`, PolyWAN could not write its record in `/run/polywan` (it goes on following in this run, and across a restart if a later write succeeds); with `record_missing`, it found the launch at its start without its record (attachments made with `polywan attach --pid` are listed the same way, although they are never followed); with `bound`, more launches await following than PolyWAN keeps (256 per user, 1024 in all), and this one is followed only once a place is free. A program that is not followed and moves to a scope of its own is not attached by itself.

**Remedy:** Attach a moved program by hand with `polywan attach NAME --pid PID`, or launch it again. If the record could not be written, free space in `/run`.

#### `group_covered_by_unit`

*Severity:* info; warning in check-config when `user.slice` is selected beside an `application` or `launcher` policy. *Reported in:* the status, check-config. *Feature:* groups.

An `application` or `launcher` policy does not apply to programs that run inside a slice or service that PolyWAN has attached for a `unit` policy: a policy on a slice or service applies to everything inside it and takes precedence over application and launcher policies there. While the slice or service is attached, PolyWAN does not attach the application's control groups inside it and refuses `polywan launch` and `polywan attach NAME --pid PID` there with the reason `covered_by_unit`; the attachments it had made there before are removed once the slice's or service's own attachment exists, never earlier (their existing connections keep their path until they close). Until the slice's or service's attachment exists, PolyWAN attaches applications and launches inside that slice or service as if the `unit` policy were absent. This applies right after startup before the system manager has answered, while the attachment fails and is retried, and for a slice that holds PolyWAN itself (which is never attached). `polywan status --json` lists the covered control groups under `covered` for each group. A launched program's scope remains listed until PolyWAN restarts. An attachment inside it that PolyWAN cannot remove stays, listed among the attached control groups and not as covered, and its removal is retried. In check-config it is a warning for `unit = "user.slice"`, which holds every user's session, so that an application or launcher policy beside it can never apply to a user's programs (root's own launches, which run outside `user.slice`, still follow their launcher policy). Coverage by a `unit` policy does not itself cause a conflict or degrade the status. PolyWAN does not retry the covered attachment, but it does retry removing an earlier attachment if removal failed.

**Remedy:** None needed if the slice's or service's policy is meant for everything inside it. Otherwise narrow or remove the `unit` policy: to send the users' other traffic the same way, use `user` policies placed after the application's or launcher's, which leave those programs to their own policy. When nothing covers them any more, PolyWAN attaches the applications by itself; a launched program is launched again, or attached with `polywan attach NAME --pid PID`.

#### `unmatched_scope`

*Severity:* info. *Reported in:* the status.

A scope of a user appeared within a minute of a launch of that user, and no launch explains it, typically because a wrapper exited before the program moved. PolyWAN does not attach the scope, because the program is not proven to come from a launch. The finding is shown for 10 minutes.

**Remedy:** If it is a program you launched, attach it with the command the message gives, `polywan attach NAME --pid PID`; otherwise ignore it. To avoid it, have the wrapper `exec` the program, or launch the program itself.

### Notifications codes

#### `email_failing`

*Severity:* warning. *Reported in:* the status. *Feature:* notifications.

The mail program (`notify.email.sendmail`) did not accept the last attempt, so email cannot be sent. PolyWAN keeps the notifications and sends them as one message once the program accepts it ([retries until accepted](email.md#retries-until-accepted)). The status gives the number of delayed notifications and since when sending fails.

**Remedy:** Check the mail program and its configuration; its error is in the log (`journalctl -u polywan`), and `polywan notify-test` tries it now.

#### `hook_user_invalid`

*Severity:* warning. *Reported in:* the status. *Feature:* notifications.

`notify.hook_user` resolves, at run time, to an account with UID 0 or with primary group GID 0, which would run hooks with root's privileges, so no hook runs. Hooks run again as soon as the account resolves correctly ([hooks](configuration.md#hooks)).

**Remedy:** Set `notify.hook_user` to an account without UID 0 whose primary group is not GID 0, such as `nobody`, or give the account another UID and primary group; then run `polywan reload`.

#### `email_state_not_persisted`

*Severity:* warning. *Reported in:* the status. *Feature:* notifications.

PolyWAN cannot write its email state (`state_dir/email`), for example on a full or read-only file system. Email is still sent, but notifications that wait would not survive a restart. PolyWAN keeps trying ([what survives a restart](email.md#what-survives-a-restart)).

**Remedy:** Check that the state directory is writable and has free space; the error is in the log (`journalctl -u polywan`).

#### `email_state_unreadable`

*Severity:* warning. *Reported in:* the status. *Feature:* notifications.

The saved email state could not be read or decoded at startup and was ignored, so the delayed notifications and outage records that file held are lost. PolyWAN writes a new file, and the warning is shown until the next start ([what survives a restart](email.md#what-survives-a-restart)).

**Remedy:** None needed. The log (`journalctl -u polywan`) says why the file could not be read.
