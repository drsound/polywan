# Changelog

The notable changes of every PolyWAN release. Versions follow [Semantic Versioning](https://semver.org/): from 2.1 on, within a major version, the configuration, the command line, the `/v1` API and the metric names stay compatible; 2.1.0 is the one release of 2.x that changed them (see its entry). Fault Tolerant Router 1.x, the Ruby daemon, has no entries here; it is preserved on the `legacy/ruby` branch.

## 2.1.0 (unreleased)

PolyWAN 2.1 extends 2.0 from the uplinks to the whole path of a connection: VPNs it routes into and a kill switch that keeps their traffic inside them, policies on the machine's own services, programs and applications, accelerated forwarding, the recovery of UDP flows from a failed line, and machines without downlinks. It is the one release of 2.x that breaks the compatibility of the configuration, the command line, the API and a metric label, and it does not read the state of 2.0: read [Changes from 2.0](#changes-from-20) before upgrading.

### New

- **Host mode**: without any `[[downlink]]`, PolyWAN routes the machine's own connections, on a laptop or a server; `nat` is refused there, since a host translates nothing.
- **VPNs as overlays**: WireGuard and Tailscale interfaces declared as `[[overlay]]` carry the traffic their routes ask for, while their own encrypted packets keep using the lines; a VPN's default route is used as the VPN default. See [VPNs and the kill switch](docs/vpns-and-kill-switch.md).
- **The kill switch** (`routing.overlay_kill_switch`): no traffic leaves directly through an uplink, forwarded or the machine's own, in both families, except inside a declared overlay and the exceptions the documentation lists; `routing.overlay_kill_switch_allow_local_network` allows the private networks of the lines (the printer, the NAS), and an overlay's `bootstrap_dns` a bounded window for a VPN server or control server given by name. Connections the kill switch blocks are reported by destination, with the reason when it is an undeclared VPN. Its promise, its exceptions and its limits (programs able to set any mark or send below nftables, a device that a downlink also names or whose name PolyWAN refuses) are in the documentation.
- **Local policies** (`scope = "local"`): the machine's own connections chosen by `user`, or, through control groups and eBPF, by systemd service or slice (`unit`), by a program started with `polywan launch` (`launcher`) or by desktop application (`application`); the services a policy names are attached before their main process by a systemd generator (`polywan attach`). See [Local policies](docs/local-policies.md).
- **Strategies** (`[[strategy]]`): named orders of tiers that policies choose with `strategy`, and `last_resort`, what new connections get while no tier has a healthy line.
- **Flow offload** (`routing.flow_offload`, `"auto"` by default, and `offload` per uplink and downlink): forwarded connections are accelerated through the kernel's flowtable and keep their uplink, filtering and address translation; the changes that could move them (routing, rules, IPsec policies, the configuration) return them to the normal path; after another program's change, accelerated packets can follow the previous route for the short interval the documentation states. See [Flow offload and UDP recovery](docs/flow-offload.md).
- **UDP recovery** (`routing.udp_recovery`, on by default): when another line can take them, the forwarded UDP flows of a failed line, such as calls and games, are ended so that their next packet is routed again, best effort (a route of the main table can send it back); `polywan reset-udp-flows` ends, on demand, the eligible flows that carry no PolyWAN labels, because they started before PolyWAN first ran or while recovery was off.
- **Captive portals**: `polywan portal-login UPLINK` opens a window of up to 30 minutes in which new connections of the machine and the downlinks that no policy claims go through that line, under the kill switch too, so that a browser can log in to a hotel or café network while the other lines keep working.
- **Identity by hardware address**: `permanent_mac` identifies an uplink or a downlink by its adapter's permanent address, across renames and replugs; a device named twice, or two devices with one address, are reported (`identity_conflict`) and the kill switch keeps guarding them, except a device that a downlink also names or whose name PolyWAN refuses, which makes the finding `degraded`.
- **Probing by need**: lines not in use at the moment are normally probed every `health.standby_interval` (60 s), and a failing line faster; a round runs for every ready line at once after a suspend.
- **Findings**: every condition PolyWAN reports in `polywan status`, `check-config` and the log has a stable code, a severity (`degraded`, `warning` or `info`; `check-config` also reports errors) and a remedy first; each code is explained in [Limits and compatibility](docs/limits.md). They come with lifecycle events, the `polywan_findings` metric and many new metrics.
- **Notifications**: with `outage_ended` among the mailed events, the end of an outage is mailed with its summary; mail that waits is kept across restarts and retried until the mail program accepts it.
- **Commands**: `polywan interfaces` and `polywan applications` list what policies can name, `polywan bug-report` writes a redacted diagnostic report, and `polywan remove-offload` removes the flowtable after a crash outside systemd.
- **The unit**: systemd's watchdog (`WatchdogSec=30s`), a stricter sandbox, and the reason the previous run ended in `daemon_started` (a power loss included).
- **Coexistence**: NetworkManager's VPNs and OpenVPN keep working beside PolyWAN, and other programs' rules, routes and NAT that would change its routing are reported; what another program removes of PolyWAN's own is repaired within a second, unless it keeps removing it, and the kill switch's parts always, in the managed firewall mode.
- **Packages**: an `.rpm` for Fedora and RHEL 10 and the AUR package `polywan-bin` besides the `.deb`; the unit and the `systemd-sysusers` file are published and attested with the other release files.

### Fixed

- A link notification that changes neither the carrier, the addresses nor the device (an alias, a queue length) no longer takes the uplink's paths out while its settings are checked again, and a Wi-Fi scan's notification no longer makes a line identified by `permanent_mac` lose its device (GitHub issue #29).

### Changes from 2.0

- **State**: 2.1 does not read the state of 2.0. Upgrade with a clean start: with 2.0 still installed, `systemctl stop polywan` and `polywan cleanup`; then install 2.1, run `polywan check-config` and start it ([Installation](docs/installation.md#upgrades-and-downgrades)). Every state file now starts with a line naming its kind and format, and from 2.1 on the manifest keeps one format for all of 2.x.
- **Commands**: `polywan forget-uplink NAME` became `polywan forget KIND NAME` (KIND `uplink`, `overlay`, `selection` or `group`). `polywan run --reset-state` discards the drain state, the health checkpoint and the record of which line holds a duplicated local address (the line declared first then takes it), and never the manifest; a manifest this release does not recognise stops the start with the steps of a clean start.
- **Exit status 78**: besides a configuration that refuses startup, also a manifest this release does not recognise (2.0 exited with 1) and a feature the configuration needs that the system lacks (control groups or eBPF for terminal policies); the unit does not restart the daemon after it.
- **Settings**: `uplink.id` is gone, numbers are assigned automatically and kept for each name, 62 for uplinks and overlays together (2.0 allowed 63 uplinks) and 31 for selections; `policy.family` is optional (both families, or the one its addresses or protocol imply); a policy names `uplink` or `strategy`; `routing.fwmark_mask` defaults to `0xff000000` (was `0x00ff0000`); `routing.rule_priority_base` accepts up to 31800 (was 31066); the multipath hash spreads by addresses only (`routing.multipath_hash = "addresses"`; 2.0 hashed ports too, `"layer4"`); flow offload and UDP recovery are on by default; `health.standby_interval` (60 s) may not be shorter than `health.interval`, so a configuration with a longer `interval` sets it too. PolyWAN now also uses the rule priorities 32500 to 32503 in both families and the conntrack label bits 63 to 127.
- **API**: the status's `status` is an object (its `state` is 2.0's value), the generation moved into `daemon`, a reload answers `result: "applied"` instead of `reloaded: true`, forget is `POST /v1/forget` with a kind, and events carry their object and findings in a new envelope; the documents gained fields (findings, overlays, groups, offload and more) and endpoints (portal-login, UDP reset, attach, launch); every document is described by [the schema](docs/api/schema.json). The 2.0 metric names and event names stay; `polywan_notifications_failed_total`'s `channel` label says `hooks` instead of `hook`.
- **Requirements**: nftables 1.0.6 or later for the managed firewall mode; local policies on services, programs and applications need control group v2 and eBPF.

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
