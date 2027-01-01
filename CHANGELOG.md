# Changelog

The notable changes of every PolyWAN release. Versions follow [Semantic Versioning](https://semver.org/): from 2.1 on, within a major version, the configuration, the command line, the `/v1` API and the metric names stay compatible; 2.1.0 is the one release of 2.x that changed them (see its entry). Fault Tolerant Router 1.x, the Ruby daemon, has no entries here; it is preserved on the `legacy/ruby` branch.

## 2.1.3 (2027-01-02)

A corrective release: on Linux 6.19 or later, accelerated connections could stop on larger networks. Nothing changes in the configuration, the command line, the API or the state files, so upgrade from any earlier 2.1 release by installing the new package ([upgrades](docs/installation.md#upgrades-and-downgrades)).

### Fixed

- Accelerated connections no longer stop when the kernel forgets a client's hardware address. From Linux 6.19, accelerated traffic does not keep that address in the kernel's neighbour table. When the table holds about 128 entries or more, the kernel removes the address of a client whose only traffic is accelerated after about a minute, and the client then receives nothing until something else makes the kernel look for the address again; in our tests the stalls lasted more than 90 seconds. PolyWAN now asks the kernel to find the address again at once, so the connection continues after a short loss ([what offload changes for you](docs/flow-offload.md#what-offload-changes-for-you)). The earlier 2.1 releases are affected on these kernels, with flow offload active, which is the default on a router. If you cannot upgrade yet, set `flow_offload = "off"` in `[routing]`.
- The D-Bus library (zbus) is updated from 6.10.0 to 6.12.0 for the security advisory [RUSTSEC-2026-0752](https://rustsec.org/advisories/RUSTSEC-2026-0752). The advisory concerns programs that offer a service on D-Bus; PolyWAN offers none, so it is not affected as far as we can tell from the code.

## 2.1.2 (2026-12-30)

A corrective release: a second security update of the D-Bus library, for an advisory published on the eve of 2.1.1. Nothing changes in the configuration, the command line, the API or the state files, so upgrade from 2.1.0 or 2.1.1 by installing the new package ([upgrades](docs/installation.md#upgrades-and-downgrades)).

### Fixed

- The D-Bus library (zbus) is updated from 6.9.0 to 6.10.0 for the security advisory [RUSTSEC-2026-0740](https://rustsec.org/advisories/RUSTSEC-2026-0740). A local user allowed to send messages to PolyWAN on the system bus could interrupt one of its D-Bus connections with a single invalid message, if the bus passes it on; dbus-daemon, which Debian and Ubuntu use, passes on some. The daemon reconnects on its own, but repeated messages could keep interrupting it. The advisory also describes messages that use up memory in programs that offer a service on D-Bus; PolyWAN offers none, but an effect on it was not ruled out. PolyWAN checks the lines, switches between them and enforces the kill switch without D-Bus.

### Documentation

- After an outage, changes that happen shortly after its end, such as another path recovering a few seconds later, can follow the outage summary in an ordinary notification ([email](docs/email.md#outages)).

## 2.1.1 (2026-12-30)

A corrective release: a security update of the D-Bus library. Nothing changes in the configuration, the command line, the API or the state files, so upgrade from 2.1.0 by installing the new package ([upgrades](docs/installation.md#upgrades-and-downgrades)).

### Fixed

- The D-Bus library (zbus) is updated from 6.3.0 to 6.9.0 for the security advisory [RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724). On systems with dbus-broker, or with dbus-daemon before 1.13, any local user could interrupt one of PolyWAN's D-Bus connections with a single message. The daemon reconnects on its own, but repeated messages could keep interrupting it. PolyWAN uses D-Bus to read the state of NetworkManager and systemd-resolved and, for local policies on services, slices and launched programs, to talk to systemd. It checks the lines, switches between them and enforces the kill switch without D-Bus.

### Documentation

- An overlay's WireGuard tunnel can move to another active line on its own when WireGuard retries a handshake, even with every line healthy; the connections inside it continue ([VPNs and the kill switch](docs/vpns-and-kill-switch.md)).
- If the log goes to a file and its disk stops responding, the daemon stops working until the disk responds again. The packaged unit uses the systemd journal, which buffers thousands of lines ([installation](docs/installation.md#without-systemd)).

## 2.1.0 (2026-12-27)

PolyWAN 2.1 extends 2.0 from the uplinks to the whole path of a connection. It adds VPNs that PolyWAN routes into, a kill switch that keeps their traffic inside them, policies for the machine's own services, programs and applications, accelerated forwarding, the recovery of UDP flows from a failed line, and routing on machines without downlinks. This is the one release of 2.x that breaks compatibility in the configuration, the command line, the API and a metric label, and it does not read 2.0 state. Read [Changes from 2.0](#changes-from-20) before upgrading.

### New

- **Host mode**: without any `[[downlink]]`, PolyWAN routes the machine's own connections on a laptop or a server. In this mode, `nat` is refused because a host translates nothing.
- **VPNs as overlays**: WireGuard and Tailscale interfaces declared as `[[overlay]]` carry the traffic covered by their routes, while their own encrypted packets continue to use the lines. A VPN's default route is used as the VPN default. See [VPNs and the kill switch](docs/vpns-and-kill-switch.md).
- **The kill switch** (`routing.overlay_kill_switch`): no traffic, forwarded or the machine's own, leaves directly through an uplink in either family, except inside a declared overlay or under the exceptions listed in the documentation. `routing.overlay_kill_switch_allow_local_network` allows access to devices on the lines' private networks, such as a printer or a NAS, and an overlay's `bootstrap_dns` allows a bounded window for a VPN server or control server given by name. Connections blocked by the kill switch are reported by destination, with the reason when it is an undeclared VPN. The documentation sets out its promise, its exceptions and its limits (programs able to set any mark or send below nftables, and a device that a downlink also names or whose name PolyWAN refuses).
- **Local policies** (`scope = "local"`): policies can match the machine's own connections by `user`, or, through control groups and eBPF, by systemd service or slice (`unit`), by a program started with `polywan launch` (`launcher`) or by desktop application (`application`). The services named by a policy are attached before their main process starts, through a handshake (`polywan attach`) that a systemd generator adds to them. See [Local policies](docs/local-policies.md).
- **Strategies** (`[[strategy]]`): strategies define named orders of tiers that policies choose with `strategy`, and `last_resort` sets what new connections get while no tier has a healthy line.
- **Flow offload** (`routing.flow_offload`, `"auto"` by default, and `offload` per uplink and downlink): forwarded connections are accelerated through the kernel's flowtable while keeping their uplink, filtering and address translation. Changes that could move them (in routing, rules, IPsec policies or the configuration) return them to the normal path. After a change made by another program, accelerated packets can follow the previous route for the short interval stated in the documentation. See [Flow offload and UDP recovery](docs/flow-offload.md).
- **UDP recovery** (`routing.udp_recovery`, on by default): when another line can take them, PolyWAN ends the forwarded UDP flows of a failed line, such as calls and games, so that their next packet is routed again. Recovery is best effort; a route in the main table can send the packet back. On demand, `polywan reset-udp-flows` ends the eligible flows that carry no PolyWAN labels because they started before PolyWAN first ran or while recovery was off.
- **Captive portals**: `polywan portal-login UPLINK` opens a window of up to 30 minutes in which new connections that no policy claims, from the machine and the downlinks, go through that line, under the kill switch as well. This lets a browser log in to a hotel or café network while the other lines keep working.
- **Identity by hardware address**: `permanent_mac` identifies an uplink or a downlink by its adapter's permanent address across renames and replugs. If a device is named twice, or two devices share one address, PolyWAN reports `identity_conflict`. The kill switch keeps guarding them, except for a device that a downlink also names or whose name PolyWAN refuses, which makes the finding `degraded`.
- **Probing by need**: lines not currently in use are normally probed every `health.standby_interval` (60 s), while a failing line is probed faster. After a suspend, a probing round runs for every ready line at once.
- **Findings**: every condition that PolyWAN reports in `polywan status`, `check-config` and the log has a stable code, a severity (`degraded`, `warning` or `info`; `check-config` also reports errors) and a remedy first. Each code is explained in [Limits and compatibility](docs/limits.md). Findings come with lifecycle events, the `polywan_findings` metric and many new metrics.
- **Notifications**: when `outage_ended` is among the mailed events, PolyWAN emails the end of an outage with its summary. Mail that the mail program did not accept is kept within the bounds of its queue, saved to the state directory so that a restart does not lose what could be written, and retried until it is accepted or `[notify.email]` is removed ([email](docs/email.md#retries-until-accepted)).
- **Commands**: `polywan interfaces` lists the machine's network devices along with the configuration line that identifies each, where one can, and explains how to give a fixed name to a device whose address changes, such as a phone's tethering. `polywan applications` lists the applications that a policy can name. `polywan bug-report` writes a redacted diagnostic report. `polywan remove-offload` removes the flowtable after a crash outside systemd.
- **The unit**: the systemd unit enables systemd's watchdog (`WatchdogSec=30s`) and uses a stricter sandbox, and `daemon_started` reports the reason the previous run ended, including a power loss.
- **Coexistence**: NetworkManager's VPNs and OpenVPN continue to work alongside PolyWAN, and PolyWAN reports rules, routes and NAT from other programs that would change its routing. If another program removes anything of PolyWAN's own, PolyWAN repairs it within a second unless removals of that kind of object keep happening, whichever programs make them. In the managed firewall mode, the kill switch's parts are always repaired within a second.
- **Packages**: alongside the `.deb`, PolyWAN now provides an `.rpm` for Fedora and for RHEL 10 and its derivatives, and the `polywan-bin` package for Arch Linux. The unit and the `systemd-sysusers` file are published and attested with the other release files. The release carries the files for building `polywan-bin` ([installation](docs/installation.md#from-the-aur-package)).
- **Validation**: each of the specification's 106 acceptance scenarios is covered by a test, a test script or the release's validation record. The checks that need hardware or an external service (a Raspberry Pi 4, real network cards with PPPoE lines and Tailscale's official service) were validated on a release candidate's files and are recorded in [tests/records/2.1-hardware.md](tests/records/2.1-hardware.md). From this release on, the release procedure also runs the daemon's processor and memory workloads in a virtual machine before every release, as a step of the virtual machine test level rather than a CI job; the release fails above fixed limits. See [how PolyWAN is tested](docs/testing.md).

### Fixed

- A link notification that does not change the carrier, the addresses or the device (such as an alias or a queue length) no longer takes the uplink's paths out while its settings are checked again, and a Wi-Fi scan notification no longer causes a line identified by `permanent_mac` to lose its device (GitHub issue #29).

### Changes from 2.0

- **State**: 2.1 does not read 2.0 state. Upgrade with a clean start: while 2.0 is still installed, run `systemctl stop polywan` and `polywan cleanup`, then install 2.1, run `polywan check-config` and start PolyWAN ([Installation](docs/installation.md#upgrades-and-downgrades)). Every state file now starts with a line naming its kind and format, and from 2.1 on the manifest keeps one format across all of 2.x.
- **Commands**: `polywan forget-uplink NAME` is now `polywan forget KIND NAME` (where KIND is `uplink`, `overlay`, `selection` or `group`). `polywan run --reset-state` discards the drain state, the health checkpoint and the record of which line holds a duplicated local address (the line declared first then takes it), but never the manifest. If this release does not recognise the manifest, startup stops with the steps for a clean start.
- **Exit status 78**: in addition to a configuration that prevents startup, PolyWAN now exits with status 78 for a manifest that this release does not recognise (2.0 exited with 1) and for a feature needed by the configuration that the system lacks (control groups or eBPF for terminal policies). The unit does not restart the daemon after this exit status.
- **Settings**: `uplink.id` has been removed; numbers are assigned automatically and kept for each name, with 62 for uplinks and overlays together (2.0 allowed 63 uplinks) and 31 for selections. `policy.family` is optional (using both families, or the one implied by its addresses or protocol), and a policy names `uplink` or `strategy`. `routing.fwmark_mask` defaults to `0xff000000` (was `0x00ff0000`), and `routing.rule_priority_base` accepts up to 31800 (was 31066). The multipath hash spreads by addresses only (`routing.multipath_hash = "addresses"`; 2.0 hashed ports too, `"layer4"`). Flow offload and UDP recovery are on by default. `health.standby_interval` (60 s) may not be shorter than `health.interval`, so a configuration with a longer `interval` sets it too. PolyWAN now also uses rule priorities 32500 to 32503 in both families and conntrack label bits 63 to 127.
- **API**: in the status document, `status` is now an object whose `state` holds the 2.0 value, and the generation has moved into `daemon`. A reload returns `result: "applied"` instead of `reloaded: true`, the forget endpoint is `POST /v1/forget` with a kind, and events carry their object and findings in a new envelope. The documents gained fields (findings, overlays, groups, offload and more), and the API gained endpoints (portal-login, UDP reset, attach and launch); [the schema](docs/api/schema.json) describes every document. The 2.0 metric names and event names stay; the `channel` label on `polywan_notifications_failed_total` now uses `hooks` instead of `hook`.
- **Requirements**: the managed firewall mode requires nftables 1.0.6 or later, and local policies on services, programs and applications require control group v2 and eBPF.

## 2.0.0 (2026-10-07)

PolyWAN 2.0 is a ground-up rewrite in Rust of Fault Tolerant Router, under a new name. It keeps the idea of 1.x, new connections spread over the healthy uplinks with the kernel's multipath routing and every connection kept on the uplink it started on, and brings it up to date with the Linux networking of 2026. The contract it is built and tested against is `SPEC.md` in the source tree.

### What it does

- Balances new outgoing connections across the healthy uplinks of the best priority group, by weight, with hash-based multipath routing; keeps every connection on its uplink with connection marks and policy routing, and answers inbound connections through the uplink they arrived on.
- Treats IPv4 and IPv6 as independent: an uplink can be healthy for one family and failed for the other. IPv6 with masquerade, source NAT to a static address, or no NAT.
- Works with static, DHCP, SLAAC and PPP uplinks without per-type configuration: it observes through netlink what systemd-networkd, NetworkManager, ifupdown or pppd configure, and coexists with the operating system's own default routes.
- Probes every uplink through its own interface (ICMP echo or TCP handshakes) with configurable thresholds, and optional quality gates on loss, latency and jitter.
- Marks packets and applies optional source NAT in an nftables table it owns and replaces atomically, or, in external mode, in a ruleset the administrator loads (`polywan export-nft`); it never adds filtering verdicts.
- Policies that route selected traffic through a chosen uplink; drain and undrain of an uplink.
- A status API on Unix sockets (a read-only status socket and a control socket for the `polywan` group), the commands `status`, `events`, `drain`, `undrain`, `reload`, `notify-test`, `cleanup` and `forget-uplink`, Prometheus metrics, event hooks, and email through the system's sendmail interface (msmtp is the documented configuration).
- A sandboxed systemd unit with readiness notification, synchronous `systemctl reload` and exit status 78 for a configuration that refuses startup.
- Static binaries for x86_64, aarch64 and armv7 (musl), and Debian packages for amd64, arm64 and armhf with the unit, the `polywan` group, a man page, shell completions and a commented example configuration (also printed by `polywan generate-config`).
- Measured on a Raspberry Pi 4 (Raspberry Pi OS based on Debian 13, Linux 6.18) with four uplinks, both families and the default settings, under the packaged unit: 0.18% of one core and 8 MB of resident memory with the arm64 build, 0.18% and 7 MB with the armv7 build.

### Coming from 1.x

- The configuration is TOML at `/etc/polywan/config.toml`, written anew from the example: 1.x YAML is not read, and there is no migration guide.
- iptables rules integrated by hand and a main table without default routes are no longer needed.
- Names, paths, the nftables table, the API group, environment variables and metrics are all `polywan`; no alias with the old name is installed.
- The license is MIT OR Apache-2.0; 1.x was GPL-2.0.
- The `fault_tolerant_router` Ruby gem is not developed any more.

### Upgrades and downgrades

- An upgrade within 2.x keeps the routing in place: the default `routing.on_shutdown = "keep"` leaves the artifacts installed while the daemon restarts, and the package restarts only a running daemon.
- The state files (`/var/lib/polywan`) carry a format version. A daemon that finds a manifest or a drain state of a version it does not know refuses to start (exit status 1), so a downgrade to an older release that does not know the newer format needs `polywan cleanup` with the newer release first, then the older release, which starts from an empty state. `polywan run --reset-state` discards such files instead, at the cost of the recorded sysctl baseline.
- Changing a structural setting (`fwmark_mask`, `table_base`, `rule_priority_base`, `route_protocol`, `firewall.mode`) or an uplink's identity needs `polywan cleanup` and a restart, as the refused startup explains.
