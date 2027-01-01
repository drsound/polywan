# Security model

PolyWAN changes the routing of a whole machine, so it runs as root. This page says what runs with which privileges, what the systemd unit's sandbox takes away, what PolyWAN reads from other software and the little it changes there, which inputs come from outside and how they are bounded, and what happens when PolyWAN stops, crashes or hangs. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Who PolyWAN is for, and what it assumes

PolyWAN is meant for routers and servers whose local accounts are administrators and service accounts, not for machines where untrusted people log in. Its defaults follow from that:

- **Members of `api.group`** (default `polywan`, created with no members) control the daemon ([the command line](api.md#the-command-line)). They can drain every line, reload the configuration, launch any program in a `launcher` group with that group's policies, run the notification tests (whose hooks and mail program then run), and open a portal-login window (which lets traffic leave a line outside the VPN under the kill switch). Treat membership like root access to the network.
- **Every local user can read the status** through the status socket, which shows the lines' addresses, their health, recent events and, with the kill switch on, the destinations it blocked. Where accounts you do not trust exist, restrict it with `api.status_group` or turn it off: see [who can do what](api.md#who-can-do-what).
- **The metrics listener** is off by default and has no access control when you turn it on: bind it to a loopback or management address.
- **The configuration and the state directory** must belong to root and not be writable by others; PolyWAN refuses them otherwise, so another account cannot steer it through its files.

## What the kill switch cannot hold back

The kill switch is a filter in the firewall: it decides by the interface a packet leaves through and by the marks it carries. Two operations fall outside the filter's control, each requiring a capability on the router itself (in its own network namespace). Setting a packet mark requires `CAP_NET_ADMIN` or, since Linux 5.17, `CAP_NET_RAW`, and creating a packet socket requires `CAP_NET_RAW`.

- **Marks.** A program with either capability can put any mark on its packets (with `CAP_NET_RAW` alone since Linux 5.17). PolyWAN recognises the VPN's own encrypted traffic, its health checks and the groups of local policies by their marks, so such a program can pass for any of them and leave through a line.
- **Packet sockets.** A program with `CAP_NET_RAW` can hand frames straight to an interface (`AF_PACKET`, as capture tools and DHCP clients do), below the firewall.

So the kill switch's promise is about programs that have neither capability and cannot use a socket made with one: ordinary accounts and services, and everything behind the router. The following are therefore trusted not to send outside the VPN: root; services that keep either capability (network managers, VPN and routing daemons, DHCP clients, capture tools); and containers that share the host's network namespace and hold either capability. The same trust extends to anyone allowed to run a program that carries either capability and lets its caller choose the mark or the packet (such as a `ping` installed with the capability and an option to set a mark). A container or a virtual machine with a network of its own is inside the promise whatever it holds there: its traffic is forwarded, and filtered.

PolyWAN cannot restrict these exceptions to sockets owned by root. The kernel's WireGuard can send a tunnelled packet using the socket of the program that sent the inner packet, as it does for UDP. A check for root ownership would therefore block other users' traffic through the VPN.

To see what holds the capabilities: `getcap -r / 2>/dev/null` lists the programs installed with them, and `systemctl show -p User,CapabilityBoundingSet,AmbientCapabilities UNIT` shows a service's (a service that runs as root without a bounding set has them all).

## What runs, as whom

| Component | Started by | Runs as | Confined by |
|---|---|---|---|
| The daemon (`polywan run`) | `polywan.service` | root, with the capabilities listed below | the unit's sandbox |
| `polywan remove-offload` (`ExecStopPost=`) and `polywan reload` (`ExecReload=`) | `polywan.service`, after every exit of the daemon and at `systemctl reload` | root | the unit's sandbox |
| Hooks (`[[notify.hook]]`) | the daemon, for each selected event and at `notify-test` | `notify.hook_user` (default `nobody`), without capabilities or supplementary groups | the unit's sandbox |
| The mail program (`notify.email.sendmail`) | the daemon, for each message | root, without supplementary groups | the unit's sandbox |
| The generator (`polywan-generator`) | systemd, at boot and at every `systemctl daemon-reload` | root | the restrictions systemd applies to every generator, not the unit's sandbox; it reads only `/etc/polywan/config.toml`, writes only the drop-ins of registered services into the directory systemd gives it, and its diagnostics into the kernel log |
| The start-up handshake (`polywan attach --unit`) | systemd, as `ExecStartPre=+` of each [registered service](local-policies.md#services-and-slices) | root, without the service's user, capability and file system restrictions (that is what `+` means); settings that apply to the service's whole control group still apply | it only asks the daemon, over the control socket, to attach the service, and exits |
| `polywan launch`, `polywan attach --pid` | the caller | the caller's account (control-socket access requires `api.group` membership for non-root callers) | the caller's rights; the daemon limits non-root callers to attaching their own processes, while root can attach any user's eligible process and uses the system manager for launches |
| Other commands (`status`, `drain`, `check-config`...) | you | your account | the sockets' permissions; offline commands that change the system need root |
| The packages' installation scripts | the package manager | root | none |

The generator reads the configuration offline: it opens no network connection, does not talk to the daemon and does not read the state directory. If the file is missing, the generator exits silently without writing any drop-ins. If the file is untrusted, larger than 1 MiB or cannot be parsed, it writes no drop-ins and logs the reason in the kernel log. When the file parses but fails validation, the generator logs the error there and writes the handshakes it can recover for the named services, skipping services with known ordering conflicts (see [services and slices](local-policies.md#services-and-slices)).

## The unit's sandbox

`polywan.service` keeps only the capabilities PolyWAN needs:

| Capability | Why |
|---|---|
| `CAP_NET_ADMIN` | routes, rules, the nftables table, network settings (sysctls), conntrack entries, marks on sockets |
| `CAP_NET_RAW` | the raw ICMP and ICMPv6 sockets of the health checks, and the one that receives Router Advertisements |
| `CAP_SETUID`, `CAP_SETGID` | running hooks as `notify.hook_user` |
| `CAP_KILL` | ending the process group of a hook (which runs as another user) or of the mail program when it times out |
| `CAP_CHOWN` | giving the API sockets their groups |
| `CAP_BPF` (with the `bpf` system call) | loading and attaching the programs of [local policies on services and programs](local-policies.md#services-and-slices), and pinning them in `/sys/fs/bpf/polywan`; without groups in the configuration, nothing is loaded |

Root's other capabilities are removed from the service's bounding set; the seven it keeps are still powerful over the network, and root still owns most files. The other settings of the unit, each of which also applies to hooks and the mail program:

- `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`: no process of the service gains privileges through set-user-ID programs or file capabilities, and none can create such files.
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`: the file system is read-only except `/var/lib/polywan`, `/run/polywan`, the BPF pins, a private `/tmp` and the kernel's interfaces in `/proc` and `/sys` that the settings below leave writable; home directories are hidden.
- `ReadOnlyPaths=/proc/sys /proc/sysrq-trigger /sys/kernel /sys/module /sys/power /sys/firmware`, `ReadWritePaths=/proc/sys/net`: the kernel's settings stay read-only except the network's, which PolyWAN writes. Root can change those non-network settings through their file modes without any capability, and some of them make the kernel run a program as unrestricted root (`kernel.core_pattern`, `kernel.modprobe`, `uevent_helper`, module parameters). Keeping them read-only keeps a compromised daemon, hook or mail program inside the sandbox.
- `PrivateDevices=yes`: only pseudo devices (`/dev/null`, `/dev/zero`, `/dev/random`...) can be opened.
- `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes`: no module loading by the service (the kernel still loads the nftables modules it needs), no kernel log access, control groups read-only, no clock or host name changes.
- `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`: no new namespaces, no real-time scheduling, no execution domain changes, no memory both writable and executable.
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`: no packet sockets, Bluetooth or other families.
- `SystemCallFilter=@system-service bpf`: the system calls of ordinary services, plus `bpf`; calls outside the list end the process with SIGSYS.
- `UMask=0077`: files are created for root alone, unless PolyWAN sets their mode itself (the API sockets).

What the sandbox means for your hooks and mail program, how to tell whether it is the cause of a failure, and the tested exceptions are in [troubleshooting](troubleshooting.md#a-hook-or-the-mail-program-fails-only-under-the-service). Do not weaken it with `NoNewPrivileges=no` or by removing `ProtectSystem=`: such drop-ins are untested and not supported.

### Its score

`systemd-analyze security polywan` measures which of systemd's protections a unit turns on; it is not an audit of the program inside. It rates the installed unit **3.2** ("OK", on a scale where 0 is the most restricted and 10 the least) on systemd 252, 257, 259 and 262, measured on Debian 12 and 13, Ubuntu 26.04, Fedora 44, AlmaLinux 10 and Arch Linux. The same command on the unit file alone (`--offline=yes`) gives 3.2 with systemd 257 and 259, 3.4 with 252, which evaluates a few settings differently. Every change to PolyWAN's source is checked against this baseline: the release gate fails when any setting in the committed list ([packaging/polywan.service.security](../packaging/polywan.service.security)) stops passing or the exposure rises above 3.2, so a weaker sandbox cannot ship unnoticed.

What the score still counts against the unit, and why it stays:

| Not restricted | Why |
|---|---|
| Runs as root (`User=`, `PrivateUsers=`) | routes, rules, nftables and sysctls belong to root; capabilities are limited instead |
| Host network, IP addresses, Internet and netlink sockets (`PrivateNetwork=`, `IPAddressDeny=`, `RestrictAddressFamilies=`) | PolyWAN routes the host's network and probes the internet |
| `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`, `CAP_CHOWN`, `CAP_BPF` | see the table above |
| Kernel tunables (`ProtectKernelTunables=`) | PolyWAN writes network sysctls (see [system settings](how-it-works.md#system-settings)), and the setting would also make the BPF pins read-only; the paths above keep every other kernel setting read-only instead |
| The process tree (`ProtectProc=`, `ProcSubset=`) | to tell which program a socket belongs to, PolyWAN reads other processes' `/proc` entries |
| System call architectures (`SystemCallArchitectures=`) | the armv7 binary may run under a 64-bit Arm system manager, whose native architecture it is not |
| `@privileged` and `@resources` system calls inside `@system-service` | part of the standard service set; `chown` of the sockets and the hooks' identity change need them |
| The host's root directory (`RootDirectory=`) | PolyWAN reads the configuration of other software (WireGuard, NetworkManager, pppd) where it lives |
| Read access to the real-time clock device | implied by `ProtectClock=yes` |

## What PolyWAN reads from other software, and what it changes

**The kernel.** PolyWAN reads the network state through netlink (links, addresses, routes, rules, neighbours, WireGuard, conntrack, sockets) and nftables listings. What it changes falls in three kinds:

- **Artifacts it owns**: its rules in its priority range, its routing tables and route protocol, its nftables table `inet polywan`, the flowtable of [flow offload](flow-offload.md#flow-offload) and the BPF programs of groups. Other software's rules, routes, tables and chains are never modified or deleted: conflicts with them are reported as findings.
- **Shared settings**: the network sysctls listed in [system settings](how-it-works.md#system-settings), which affect the whole machine. PolyWAN records their previous values and restores them at cleanup only where the current value still matches the one it set. Forwarding is the exception: in a configuration with downlinks, PolyWAN turns it on for each managed family and never turns it off. `routing.manage_sysctls = false` leaves them all to you.
- **Connection state**: conntrack entries that PolyWAN deletes so that UDP flows choose a working line again ([UDP recovery](flow-offload.md#udp-recovery), `polywan reset-udp-flows`) or whose uplink label it clears (`polywan forget uplink`), connections the kill switch resets, and cached IPv6 route exceptions that would let a destination bypass PolyWAN's routing or the kill switch. From Linux 6.19, PolyWAN also asks the kernel to resolve again the neighbours that accelerated connections use and the routes' gateways, with ARP or neighbour discovery on the local networks ([flow offload](flow-offload.md#what-offload-changes-for-you)).

**NetworkManager and systemd-resolved**, over the system message bus: read only. PolyWAN reads devices, their IPv6 addresses, name servers and active connections (a PPPoE line's parent device), to identify lines and their resolvers. It never changes a connection or a setting.

**The system manager (systemd)**, over the system message bus, only when local policies select services or slices (`unit`): the daemon reads units' control groups and their start-up commands, and subscribes to the manager's signals. The daemon asks the manager to load a unit's definition whenever it needs to read that unit, and makes only one kind of change in systemd: calling `Manager.Reload()` (what `systemctl daemon-reload` does) so that the generator's drop-ins take effect. It triggers that reload only at startup when a registered service's start-up handshake is missing or wrong, and after a reload of PolyWAN's configuration that registers or deregisters a service or changes its handshake. The daemon never starts, stops or restarts a unit; the generator adds `After=polywan.service` and the handshake, never `Wants=` or `Requires=`.

**The user manager (or the system manager for root)**, only for `polywan launch`, which runs as the caller: for an ordinary user, it asks that user's systemd manager over the session message bus for a scope to run the program in, as any program started from a desktop does. For root, it asks the system manager for a scope over the system message bus.

**tailscaled**, over its local socket, only while a Tailscale overlay is declared and the kill switch is on: read only (`/localapi/v0/status` and `/localapi/v0/prefs`, every 5 seconds, 2 seconds to answer, answers above 1 MiB discarded), to know whether it is logging in or running. PolyWAN never changes Tailscale's state.

**Files of other software**, read only: WireGuard (`wg-quick`) and NetworkManager connection files of declared overlays, to find their servers; pppd's options for PPPoE lines; `/proc` and control group files, to attribute sockets and processes.

## Inputs from outside, and their bounds

- **The network.** PolyWAN accepts an ICMP echo reply only when it comes from the target, matches an outstanding probe's identifier, sequence number and 16 random bytes, and (for IPv4) carries a valid checksum; anything else is ignored. For a TCP probe, either a successful handshake or a TCP reset counts as a reply. Someone who sees the probes on the path can still answer them, which is true of every health check: PolyWAN cannot tell a forged reply from a real one. Router Advertisements received on a line make PolyWAN read the kernel's routes again, even when the kernel itself ignores the advertisement: this includes fragmented ones (which a switch's advertisement guard may not filter) and all advertisements on a line that does not accept them. A well-formed advertisement, ignored by the kernel or not, can also affect gateway retention: when PolyWAN remembers a line's last gateway learnt from the same router, the advertised router lifetime refreshes, shortens or ends that retention ([gateway retention](how-it-works.md#discovery)). The advertised routes themselves count only once the kernel or the network manager has installed them. DHCP and PPP reach PolyWAN only as the addresses and routes their clients install. A network that hands a second line an address already held by an existing line cannot take the existing line down: the line that held the address first keeps it, and only the newcomer is not ready ([`address_conflict`](troubleshooting.md#no-internet-for-the-lan)). ICMPv6 Packet Too Big messages, which any internet host can send, make the kernel cache routes; with the kill switch on they change nothing but the packet size, with it off they can steer one destination through a line for up to 10 minutes per message ([cached IPv6 routes](limits.md#cached-ipv6-routes)).
- **Local users**, through the API sockets: control and status are separate sockets with their own permissions; connections, time, headers and bodies are bounded per request, with the exceptions and the queueing of commands listed in [limits and overload](api.md#limits-and-overload); status requests never wait for the routing.
- **The configuration**, read only from a file that root owns and others cannot write, through directories with the same property; it is validated whole before anything changes, and a reload that fails validation changes nothing.
- **The state directory** (`/var/lib/polywan` by default) and runtime directory (`/run/polywan`): PolyWAN creates the state directory with mode 0700 and preserves the mode of an existing directory. In both directories, it reads only regular files owned by root that other users cannot write, never following symbolic links and never exceeding a size limit per file type. A data file of another format is discarded, never interpreted; a manifest that cannot be used stops the start and is kept untouched, for the [clean start](installation.md#upgrades-and-downgrades).
- **D-Bus peers** (NetworkManager, systemd-resolved, the system manager): the system bus's own policy decides who may own those names; PolyWAN decodes their values into the types it expects, and a value it cannot decode is left out or fails that reading.
- **tailscaled's answers**: PolyWAN limits the size of each response and keeps only the fields it uses. If a status response is unreadable, PolyWAN treats the connection state as unknown and resets the timer for `tailscale_not_connected`; an unreadable preferences response leaves the control server unknown.

### Fuzzing

The parsers of these inputs are fuzzed with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer), ten targets that call the production code directly:

| Target | What it feeds |
|---|---|
| `network` | ICMP and ICMPv6 echo replies, Router Advertisements |
| `api` | API requests after HTTP framing: the route, the events query, every write body |
| `config` | the configuration file (validation, resolution, the generated ruleset) and the diagnostic report's redaction of it |
| `state` | the state files: their header, each kind's decoder, round trips |
| `dbus` | NetworkManager, systemd-resolved and system manager values as D-Bus wire bytes |
| `tailscale` | tailscaled's answers |
| `local` | `/proc` entries, unit and control group names, PPPoE sessions, pppd options, BPF link information, `resolv.conf` records, WireGuard and NetworkManager files |
| `netlink` | the kernel's notifications and answers: routes, nexthops, bridge VLANs, traffic control, WireGuard, conntrack, socket diagnostics, nftables, error details |
| `rules` | `nft -j` listings and `iptables-save`, legacy and ebtables texts of other software's rules |
| `answers` | the daemon's answers as the command line and a service's start-up handshake read them |

Every push to a branch and every pull request runs each target for 30 seconds in CI; before each feature release each target runs for hours ([how PolyWAN is tested](testing.md#fuzzing) gives the run before 2.1). An input that once made a target fail is kept in the source tree and replayed by the ordinary tests on every build, with a test of its expected outcome. How to run them is in [fuzz/README.md](../fuzz/README.md).

PolyWAN's own code is Rust that forbids `unsafe` (`#![forbid(unsafe_code)]` in every crate of the project), so a memory error could only come from the standard library or a dependency; the fuzzing looks mainly for panics, which would restart the daemon, and for broken invariants where a target checks one.

## When PolyWAN stops, crashes or hangs

| What happens | Routing and filtering | Kill switch | What brings PolyWAN back |
|---|---|---|---|
| Stop, `on_shutdown = "keep"` (the default) | remain installed, without health checks or repair; the daemon attempts to end portal-login and DNS bootstrap windows and to remove flow offload's flowtable | its filter stays, unrepaired | the next start adopts what is intact |
| Stop with `on_shutdown = "cleanup"`, or `polywan cleanup` | removed | protection ends when the cleanup begins | the next start installs everything |
| Crash | stay as last installed; flow offload's flowtable can remain (see below) | stays where installed and intact | systemd after 5 seconds; the new daemon adopts what is intact and repairs the rest |
| Hang | stay as they were | stays | the [watchdog](installation.md#the-watchdog) after 30 seconds |
| Kernel panic or power loss | gone; the machine routes as the operating system configures it | none until PolyWAN starts | the enabled service at boot |
| Configuration error at a start | stay as they were | stays, unrepaired | nothing: exit status 78; fix the configuration and start it, or remove the routing with `polywan cleanup`. A configuration rejected on reload changes nothing: the daemon continues with the running one. |

The packaged unit runs `polywan remove-offload` after the daemon exits. If the instance lock is busy or the removal fails, the offload objects can remain until a later removal succeeds; the next start attempts the removal again (see [stopping, crashes and other service managers](flow-offload.md#stopping-crashes-and-other-service-managers)). The core dump of a hang holds the configuration and the queued email: share it only with someone you trust. The kill switch while PolyWAN is stopped is described in [the kill switch](vpns-and-kill-switch.md#the-kill-switch), the order of a stop and a cleanup in [starting, stopping and cleaning up](how-it-works.md#starting-stopping-and-cleaning-up).
