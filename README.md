# PolyWAN

[![CI](https://github.com/drsound/polywan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/drsound/polywan/actions/workflows/ci.yml?query=branch%3Amain) [![Latest release](https://img.shields.io/github/v/release/drsound/polywan)](https://github.com/drsound/polywan/releases/latest) [![crates.io](https://img.shields.io/crates/v/polywan.svg)](https://crates.io/crates/polywan) [![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license) [![PayPal donate button](https://img.shields.io/badge/paypal-donate-yellow.svg)](https://www.paypal.com/cgi-bin/webscr?cmd=_donations&business=96LFVQRFGRPFW&lc=GB&item_name=Alessandro%20Zarrilli&item_number=polywan&currency_code=EUR&bn=PP%2dDonationsBF%3abtn_donate_SM%2egif%3aNonHosted "Donate once-off to this project using PayPal")

*Formerly Fault Tolerant Router.*

## In brief

Multi-WAN routing and failover for Linux.

PolyWAN spreads new connections over several uplinks (interfaces connected to internet lines, usually from different providers). It takes a failed uplink out of use and puts it back when it recovers.

## What it does

PolyWAN runs as a daemon on a general-purpose Linux distribution (Debian, Ubuntu, Fedora, Arch, Raspberry Pi OS, a virtual machine, etc.) with two or more internet uplinks: fibre with a 5G or Starlink backup, two lines in an office, a laptop's Wi-Fi and a phone's tethering, or a metered line kept for emergencies.

On a router or firewall, it routes the traffic of its internal networks (downlinks) and the router's own connections. On a single machine without downlinks, such as a laptop (host mode), it routes the machine's own connections.

For example, with two fixed lines and a metered backup:

```mermaid
flowchart LR
    lan["LAN devices<br/>(downlinks)"] --> polywan
    own["The machine's<br/>own connections"] --> polywan
    polywan["<b>PolyWAN</b><br/>health checks,<br/>balancing,<br/>failover, policies"]
    subgraph tier1["Tier 1: shared by weight"]
        fibre["fibre"]
        cable["cable"]
    end
    subgraph tier2["Tier 2: the backup"]
        backup["5G, metered"]
    end
    polywan -- "new<br/>connections" --> fibre
    polywan -- "new<br/>connections" --> cable
    polywan -. "only when no uplink<br/>of tier 1 is usable" .-> backup
    fibre & cable & backup --> internet(["Internet"])
    classDef pw fill:#dbeafe,stroke:#2563eb,color:#111827
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#111827
    classDef wait fill:#fef3c7,stroke:#d97706,color:#111827
    class polywan pw
    class fibre,cable ok
    class backup wait
```

- **Load balancing**: PolyWAN spreads new outgoing connections over the healthy uplinks with the kernel's *multipath routing*, according to weights and priorities. Uplinks with the same priority form a tier, and a worse tier is used only when no uplink in a better tier is usable; this keeps a metered line idle until it is needed.
- **Failover**: when an uplink fails its health checks, PolyWAN takes it out of use for new connections while another line that can take them is healthy, and puts it back when it recovers. New connections go over the remaining uplinks. Connections already on the failed line stay on it: those it no longer carries must reconnect, and when another line can take them, UDP recovery ends its eligible forwarded UDP flows, such as calls and games, so their next packet is routed again.
- **Health checks**: PolyWAN probes each uplink through its own interface, using ICMP echo or TCP handshakes to well-known public hosts. This way, an uplink that looks "up" while its provider is cut off from the internet is detected as failed. Optional quality gates also take out an uplink that loses too many packets or is too slow.
- **Pinned connections**: PolyWAN pins tracked connections to their selected path, and inbound connections are answered through the uplink they arrived on. UDP recovery can end eligible flows on a failed line so their next packet is routed again.
- **Dual stack**: IPv4 and IPv6 are independent, so an uplink can be healthy for one family and failed for the other.
- **Dynamic uplinks**: uplinks can be static, DHCP, SLAAC or PPP. PolyWAN does not configure interfaces; it observes what systemd-networkd, NetworkManager, ifupdown or pppd configure, and coexists with the operating system's own default routes.
- **Policies**: PolyWAN routes selected traffic through the uplinks you choose, matching forwarded traffic by address, port or protocol, and the machine's own connections by user, systemd service, launched program or desktop application.
- **VPNs and the kill switch**: declared WireGuard and Tailscale VPNs (overlays) carry the traffic routed to them, and the optional kill switch prevents that traffic from leaving through the lines outside the VPN.
- **Flow offload**: forwarded connections are accelerated through the kernel's flowtable while keeping their uplink, filtering and address translation.
- **Maintenance and captive portals**: an uplink can be drained before working on it, and `polywan portal-login` opens a short window to log in to a hotel or café network on one line while the others keep working.
- **Firewall**: marking and optional source NAT live in an nftables table owned by PolyWAN or, in external mode, in a ruleset you load yourself. PolyWAN adds no filtering verdicts except those of the kill switch and of local policies that block, and never touches other programs' rules, routes or tables. The few connection tracking entries and cached routes it removes are listed in the [security model](docs/security.md#what-polywan-reads-from-other-software-and-what-it-changes).
- **Observability**: a status API and command line (`polywan status`, `events`, `drain`, `reload`, etc.), Prometheus metrics, event hooks, email notifications, and a redacted diagnostic report to attach when asking for help (`polywan bug-report`).
- **Packaging**: one static binary, packages for Debian and Ubuntu, Fedora and RHEL, and Arch Linux, and a sandboxed systemd unit.

The details are in [How PolyWAN works](docs/how-it-works.md).

## Requirements

- Linux 6.1 or later, on x86_64, aarch64 or armv7.
- nftables 1.0.6 or later, for the managed firewall mode.
- Root privileges. systemd is the supported service manager, but it is not required.

## Quick start

On Debian or Ubuntu, download the package for your architecture from the releases page, then:

```sh
apt install ./polywan_2.1.0-1_amd64.deb
install -D -m 0600 /usr/share/doc/polywan/examples/config.toml /etc/polywan/config.toml
# edit /etc/polywan/config.toml: your uplinks, and on a router your downlinks
polywan check-config
systemctl enable --now polywan
polywan status
```

For Fedora and RHEL, Arch Linux, and other distributions using the static binary, see [Installation](docs/installation.md).

**Before you deploy**, read [Limits and compatibility](docs/limits.md) (what PolyWAN does not do or does only under conditions) and the [security model](docs/security.md) (what it runs with which privileges).

## Documentation

- [Installation](docs/installation.md): requirements, packages and the static binary, verifying downloads, the systemd unit, upgrades, removal, debugging a crash.
- [Configuration reference](docs/configuration.md): every setting, with its default.
- [How PolyWAN works](docs/how-it-works.md): the routing model and its guarantees, health checks, discovery, policies, NAT, nftables, the router's own traffic, the lifecycle.
- [VPNs and the kill switch](docs/vpns-and-kill-switch.md): the VPN default, WireGuard and Tailscale overlays, the kill switch.
- [Local policies](docs/local-policies.md): routing the machine's own connections by service, program or application.
- [Flow offload and UDP recovery](docs/flow-offload.md): accelerated forwarding, and moving UDP flows off a failed line.
- [Recipes](docs/recipes/): systemd-networkd, NetworkManager, PPPoE, CGNAT uplinks, port forwarding, IPv6, reverse-path filtering, larger setups, containers and virtual machines, a VPN with the kill switch, a laptop.
- [API, command line and access](docs/api.md): the sockets, every command and endpoint, metrics.
- [Email notifications](docs/email.md): msmtp and how sending works.
- [Troubleshooting](docs/troubleshooting.md): by symptom, and the diagnostic report.
- [Limits and compatibility](docs/limits.md): what PolyWAN does not do or does only under conditions, and every finding's code, with the remedies.
- [How PolyWAN is tested](docs/testing.md): the specification and its checks, the studies behind the features, the test levels with their distributions, kernels and hardware, intermittent failures, reviews, fuzzing and CI.
- [Security model](docs/security.md): privileges, the sandbox, inputs and their bounds, crashes and hangs.
- `man 8 polywan`: every command and option.

## Releases

The [releases page](https://github.com/drsound/polywan/releases) provides `.deb` and `.rpm` packages, the files for the Arch Linux package `polywan-bin`, static binaries and their debugging symbols, with checksums and attestations. The crate is on [crates.io](https://crates.io/crates/polywan), and [CHANGELOG.md](CHANGELOG.md) lists the changes in each release.

## Building

With a Rust toolchain (1.89 or later), `cargo install --locked polywan` builds and installs the latest release from crates.io using the dependency versions it was tested with.

From source:

```sh
cargo build --release -p polywan
target/release/polywan generate-config > config.toml   # the commented example
target/release/polywan check-config --offline --config config.toml
```

## Testing

PolyWAN is built against a written specification, [SPEC.md](SPEC.md), frozen before the implementation of 2.1 began and amended as the work found new cases. It defines 196 numbered requirements and 106 acceptance scenarios. Every scenario is carried by a test, a test script or a recorded validation, and each of the 134 conditions PolyWAN can report is expected by a test; CI fails when one is left without.

The scenarios move real packets through network namespaces: a router, clients, three dual-stack providers with DHCP, carrier-grade NAT and PPPoE, and an internet with the probe targets and VPN servers. They run on the current and the minimum supported kernels and under the packaged unit. A second level runs 50 cases across ten virtual machine targets, each case on the targets it needs and from a clean state: Debian, Ubuntu, Fedora, AlmaLinux and Arch Linux, servers and desktops, x86_64 and emulated 32-bit ARM. What needs real hardware was validated once for 2.1 and recorded: a Raspberry Pi 4, real network cards with PPPoE lines, a laptop's adapters and a phone's tethering, and Tailscale's official service.

Sixteen studies measured the behaviour of the kernel and of other software that the design relies on, each before the code that depends on it. Ten fuzz targets feed the parsers for external inputs ([fuzz/README.md](fuzz/README.md) lists them, and what is not fuzzed).

[How PolyWAN is tested](docs/testing.md) describes each level, what the failures taught, and how to run the tests.

## Coming from Fault Tolerant Router 1.x

PolyWAN, since 2.0, is a ground-up rewrite of Fault Tolerant Router in Rust by the same author. It keeps the purpose of 1.x, not its interface.

PolyWAN does not read 1.x YAML configurations, so the configuration has to be written anew, starting from the example it ships. However, it no longer needs hand-integrated iptables rules or a main routing table without default routes.

Version 1.x, the Ruby daemon published as the `fault_tolerant_router` gem, is preserved on the `legacy/ruby` branch and the `v1-ruby-final` tag. It is no longer developed.

## License

PolyWAN is licensed under either of the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license ([LICENSE-MIT](LICENSE-MIT)), at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions. Fault Tolerant Router 1.x (the Ruby code on the `legacy/ruby` branch) was released under the GNU General Public License v2.0.

## Contact

Bugs, setup questions and feature requests go to [issues](https://github.com/drsound/polywan/issues), with the diagnostic report from `polywan bug-report` when it applies. Security reports go privately, as described in [SECURITY.md](SECURITY.md).

Alessandro Zarrilli (Firenze, Italy) designs and maintains PolyWAN, a continuation of Fault Tolerant Router, which he wrote. Under his direction, Anthropic's Claude Fable wrote the specification, and Claude Opus wrote the code and the tests. OpenAI's Codex reviewed every part of the implementation, as well as the specification, the plans and the documentation ([how the work was reviewed](docs/testing.md#reviews)).
