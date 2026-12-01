# How PolyWAN is tested

PolyWAN changes a machine's routing, firewall and system settings while other software (network managers, VPNs, containers, firewalls) changes them too, and it must keep working while lines fail in every way a line can fail. This page describes how 2.1 was validated: by tests that move real packets through real kernels, on the distributions and kernels it supports, on real hardware, and by studies that measured the kernel's behaviour before the code relied on it.

## Acceptance scenarios in network namespaces

The [specification](../SPEC.md) lists 101 acceptance scenarios, and every one has a test; each of the 133 finding codes PolyWAN can report is expected by at least one test. The tests run the real daemon in a topology of network namespaces: a router, clients on its downlinks, three dual-stack providers (DHCP, a provider behind carrier-grade NAT, and PPPoE) and an internet with the probe targets, VPN servers and a Tailscale control server. They fail lines by carrier loss, silent loss of the upstream, packet loss and delay, one family only, and flapping, and check what reaches the providers packet by packet.

A run on one machine first executes 53 tests of the harness and of the kernel interfaces; then the 378 scenario tests three times, once for each of three placements of PolyWAN's bits in the packet mark, so that no test passes because of where the bits happen to be; then, for each placement, 26 timing tests one at a time, on an otherwise idle machine: 1,265 tests in all. The suite runs on the current kernels (Debian 13 with Linux 7.1, Ubuntu 26.04 with Linux 7.0) and on the minimum supported system (Debian 12 with Linux 6.1 and nftables 1.0.6). On Debian 13 and Ubuntu 26.04 the scenarios also run with the daemon under the packaged systemd unit, together with the tests that need the unit.

- `tests/vm/run-suite.sh --host` builds and runs the whole suite on the running kernel, as root (through sudo).
- `tests/vm/run-suite.sh --host --unit` runs the scenarios and the cases that need the unit with the daemon under the packaged systemd unit, without the first phase, on one placement of the mark bits by default.
- `tests/vm/run-suite.sh --vm ROOTFS` runs the suite in a virtme-ng virtual machine, booted from a root filesystem made by `tests/vm/build-rootfs.sh`. That's how CI covers Debian 12 (Linux 6.1, nftables 1.0.6).

The test harness is described in [crates/testbed/README.md](../crates/testbed/README.md).

## Distributions in virtual machines

Some behaviour depends on the whole system: the network manager, the service manager, SELinux, Secure Boot, the desktop, the packages. A second level of tests installs PolyWAN's packages on ten virtual machine targets, each restored to a clean snapshot before a run, and checks 45 cases across them, each on the machines whose capabilities it needs:

| Machine | Kernel | Role |
|---|---|---|
| Debian 13 server | 6.12 | router |
| Debian 13 with Docker, libvirt and Incus | 6.12 | router hosting containers and virtual machines |
| Debian 12 | 6.1 | router on the minimum kernel |
| Ubuntu Server 24.04 | 6.8 | router |
| Ubuntu Server 26.04 | 7.0 | router |
| Ubuntu Desktop 26.04 (GNOME, Secure Boot) | 7.0 | desktop in host mode |
| Fedora 44 Workstation (SELinux, Secure Boot) | 7.2 | desktop in host mode |
| AlmaLinux 10 (SELinux) | 6.12 | router |
| Omarchy (Arch Linux, Hyprland) | 7.2 | desktop in host mode |
| Debian 13 on 32-bit ARM (emulated) | 6.12 | router |

The cases cover the lines as each distribution configures them (systemd-networkd, NetworkManager, ifupdown, pppd), Wi-Fi through a simulated radio, suspend and resume, power loss, WireGuard VPNs started by NetworkManager, tailscaled's service started and queried before its login, the packages' installation, upgrade and removal for `.deb`, `.rpm` and the AUR, and desktop applications under local policies.

Before every release, the processor and memory workloads measured on the Raspberry Pi also run on the Debian 13 server machine: the daemon with four lines for ten minutes, and the largest configuration under reloads, route floods, line flaps and offloaded traffic. A release fails if the daemon's memory with four lines exceeds 30 MiB or its watchdog keep-alives fall more than 10 seconds behind, and a corrective release also fails if a value exceeds 125% of what 2.1 measured on the same machine, twice in a row.

A kernel canary runs the tests that depend most on the kernel's interfaces on a release candidate of the next Linux release, so that a change of behaviour is found before users meet it; for 2.1 it passed on Linux 7.4-rc3.

## Packages and the service

Each package's lifecycle is tested on its own: installation and its files, upgrades from an earlier version of a running, stopped, disabled or masked service, reinstallation, removal with a valid, missing or broken configuration, a cleanup that fails halfway, purging (for the Debian package), two package operations at once, and installation into another root. The security checks of the service's sandbox run against the installed unit.

## Real hardware

- **Raspberry Pi 4** (Raspberry Pi OS, 64-bit and 32-bit packages): the daemon's processor and memory use with four uplinks in both families, the flow offload's effect on forwarding, the watchdog under load, and the namespace suite.
- **A laptop** with built-in Ethernet, a USB Ethernet dock, a phone's USB tethering, Wi-Fi with a randomised address and a bridge: how each kind of interface is recognised and followed.
- **A cabled bench** for flow offload: the Raspberry Pi as a router between two computers over gigabit links, measuring throughput and processor use with and without offload; then three lines from a provider computer, two of them PPPoE (one over a VLAN), with the Raspberry Pi and a laptop in turn as the router: every connection accelerated, every frame's checksum checked, and a PPPoE session ended by the provider under traffic.
- **Tailscale's official service**, on the Raspberry Pi as a router with three lines, the kill switch and an exit node: a cold start, restarts, and the loss of the line carrying its control connection.

## Studies before the code

Before a feature was built on a kernel or tool behaviour, a study measured that behaviour on the kernels concerned and recorded the results: five for 2.0 (routing, the connection marks' lifecycle, netlink, coexistence, probes) and eleven for 2.1 (VPN coexistence, laptops, the kill switch, selectors for the machine's own traffic, desktop integration, flow offload's correctness and its benchmark, UDP recovery, address-only multipath hashing, NetworkManager's VPNs and OpenVPN, the kernel releases offload needs). Their reports, scripts and raw results are in [spikes/](../spikes/README.md).

## Repeated runs and load

The records of 2.1's development count at least 20 full validation runs and at least 20 shorter ones. A test that failed once and passed again was not dismissed: such failures were recorded and run again under load, and the investigations found defects both in the daemon and in the tests. To reproduce them, the suites also ran under load: the scenarios in a loop, three at a time, with namespaces created and destroyed around them, beside repeated runs of the cases under suspicion with the daemon's full log kept.

## Fuzzing

Ten cargo-fuzz targets feed the production parsers of the inputs that come from outside the process (probe replies, API requests, the configuration file, the state files, D-Bus values, tailscaled's answers, netlink messages, other software's rules); [fuzz/README.md](../fuzz/README.md) describes them and what is not fuzzed. Every push to a branch runs each for 30 seconds; before the release, all ten ran side by side for six hours each, more than 2.5 billion inputs in all, with no crash and no memory exhaustion. The 17 inputs reported as slow or timed out, all within a few minutes while the machine was also building the project, each ran in under 40 milliseconds when run again on its own.

## Unit tests and CI

More than 900 unit tests cover the parsers, the routing planner, the generated nftables rules against recorded expected outputs, and the state files. Every push to a branch runs the formatting and lint checks, the unit tests, the dependency audit, the fuzzing smoke run, the namespace suite on the runner's kernel and, in a virtual machine, on Linux 6.1 with nftables 1.0.6 for each of the three mark placements, and the release build for x86_64, 64-bit ARM and 32-bit ARM with each package's checks.
