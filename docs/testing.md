# How PolyWAN is tested

PolyWAN changes a machine's routing, firewall and system settings while other software (network managers, VPNs, containers, firewalls) changes them too, and it must keep working while lines fail in every way a line can fail. Unit tests alone cannot show that it does. This page describes how 2.1 was specified, tested and reviewed: a specification written before the code and traced to its tests, studies that measured the kernel's behaviour before the code relied on it, tests that move real packets through real kernels on the distributions PolyWAN supports, validations on real hardware, and what was done with the failures that all of this produced.

## In figures

| | PolyWAN 2.1 |
|---|---|
| Numbered requirements in the [specification](../SPEC.md) | 196 |
| Acceptance scenarios (AS-01 to AS-106), each carried by a test, a test script or the release's validation record | 106 |
| Conditions PolyWAN reports by code, each expected by at least one test | 134 |
| Studies of the kernel and of other software, each made before the code that relies on it | 16 |
| Tests in one full run of the namespace suite on one machine | more than 1,300 |
| Kernels the namespace suite runs on | Linux 6.1, 7.0 and 7.1 |
| Virtual machine targets, and the cases run across them | 10 and 50 |
| Unit tests of the daemon | more than 950 |
| Fuzz targets, and the inputs they ran before the release | 10 and more than 2.5 billion |
| Full validation runs during development | at least 20 |

The sections below say what each figure counts.

## The specification comes first

The behaviour of 2.1 was written down before it was implemented. [SPEC.md](../SPEC.md) states what the daemon does and what it guarantees in 196 numbered requirements, from the routing invariants (`INV-1` to `INV-8`) to the fields of the status document, and it defines acceptance by tests: "Correctness of a routing daemon can only be demonstrated by moving packets" (§14). Its 106 acceptance scenarios each say what is done to the system and what must then be observed.

Every push is checked against that document mechanically (§14.4; `tests/gate.sh checks` runs the same commands on any machine):

- every acceptance scenario is carried: by a test that bears its identifier in its name (`as73_…` verifies AS-73), by a test script annotated with it, or, for what needs hardware, by the release's validation record; a scenario that nothing carries fails the checks;
- every code PolyWAN can report is expected by at least one test, so that no code exists that no test ever asked for;
- the daemon's registries of codes, events, metrics and configuration keys are generated from the specification's tables, and the checks fail when the committed code differs from them, so the code cannot drift from the document;
- the JSON Schema of the API is generated from the types that produce the documents and must equal the [published one](api/schema.json), and the documentation's examples of its answers validate against it;
- every configuration shown in the documentation is validated as `polywan check-config --offline` validates a file, and every key the parser accepts must be described in the [configuration reference](configuration.md).

The specification was frozen before the implementation of 2.1 began, with 99 acceptance scenarios. What the implementation then found (a kernel behaviour, a case the text had not foreseen, a decision that changed) went back into the document as a named amendment with its reason, before or together with the code; the other seven scenarios came that way. The specification in the source tree is therefore the one this release was tested against, not a plan the code later left behind.

## Studies before the code

Before a requirement was built on a behaviour of the kernel, of nftables or of another program, a study measured that behaviour on the kernels concerned and recorded what it saw. There are sixteen: five for 2.0 (the routing core, the connection marks' lifecycle, netlink from Rust, coexistence with network managers, probes) and eleven for 2.1 (coexistence with WireGuard and Tailscale, laptops, the kill switch, selectors for the machine's own traffic, desktop integration, flow offload's correctness and its benchmark, UDP recovery, address-only multipath hashing, NetworkManager's VPNs and OpenVPN, the kernel releases offload needs). Each has a report with its environment, what was run, what was observed and which requirements it changed; the reports, their scripts and their raw results are in [spikes/](../spikes/README.md), and the specification cites each observation by its study (§15).

What they found shaped the design before the code that relies on it existed. A few examples:

- wg-quick's automatic mode, started before PolyWAN 2.0, let traffic leave the lines unencrypted while the tunnel looked healthy: declared overlays and the kill switch come from there.
- Linux 7.1 delivers accelerated packets wrongly when a flowtable lists only the upper device of a VLAN or PPPoE stack, so PolyWAN lists every stack whole.
- Every supported kernel has a defect that makes a connection accelerated across a route change lose its tracking entry about a day later: PolyWAN's two-step retirement avoids it ([a kernel defect and its workaround](flow-offload.md#a-kernel-defect-and-its-workaround)).
- A forwarded UDP flow pinned to a line that fails silently stays dead for as long as its own keep-alives continue, which is what [UDP recovery](flow-offload.md#udp-recovery) ends.

The benchmark of flow offload ran on a Raspberry Pi 4 as the router, first between network namespaces and then on a cabled bench through real network cards.

## Acceptance scenarios in network namespaces

The acceptance scenarios run the real daemon in a topology of network namespaces (§14.2): a router; a LAN behind it with a client and, behind a bridge, a container; three dual-stack providers that configure the router's lines as real ones do (DHCP and Router Advertisements, a provider behind carrier-grade NAT, and PPPoE); and an internet with the probe targets, test servers, WireGuard and OpenVPN servers and a Tailscale control server with an exit node. In host mode the same nodes serve a machine without a LAN, whose programs run in the control groups of users, services and scopes. The router's main table always holds the operating system's own default routes, so that traffic leaking past PolyWAN's routing has somewhere to go and is seen. The tests fail lines by carrier loss, silent loss of the upstream, packet loss and delay, one family only, and flapping.

What a scenario checks is what leaves the router, packet by packet on the provider side of every line, and whether flows continue, not only the routing state. A rejection is verified by the absence of packets, not by the error the client sees. Balancing is verified on five independent samples of 1,000 connections each, with a range for the 5,000 together and a wider one for each sample (§14.3).

A run on one machine first executes the tests of the harness itself and of the kernel interfaces the daemon uses; then every scenario test three times, once for each of three placements of PolyWAN's bits in the packet mark, so that no test passes because of where the bits happen to be; then, for each placement, the tests with the tightest time bounds one at a time, on an otherwise idle machine: more than 1,300 tests in all. The suite runs on the current kernels (Debian 13 with Linux 7.1, Ubuntu 26.04 with Linux 7.0) and on the minimum supported system (Debian 12 with Linux 6.1 and nftables 1.0.6). On Debian 13 and Ubuntu 26.04 the scenarios also run with the daemon under the packaged systemd unit, together with the tests that need the unit.

- `tests/vm/run-suite.sh --host` builds and runs the whole suite on the running kernel, as root (through sudo).
- `tests/vm/run-suite.sh --host --unit` runs the scenarios and the cases that need the unit with the daemon under the packaged systemd unit, without the first phase, on one placement of the mark bits by default.
- `tests/vm/run-suite.sh --vm ROOTFS` runs the suite in a virtme-ng virtual machine, booted from a root filesystem made by `tests/vm/build-rootfs.sh`. That's how CI covers Debian 12 (Linux 6.1, nftables 1.0.6); the scenarios on groups, which need the host's systemd, and two timing-dependent flow offload cases do not run in that guest, and run on a booted Debian 12 instead.

The test harness, about half the size of the daemon it tests, is described in [crates/testbed/README.md](../crates/testbed/README.md).

## Distributions in virtual machines

Some behaviour depends on the whole system: the network manager, the service manager, SELinux, Secure Boot, the desktop, the packages. A second level of tests installs PolyWAN's packages on ten virtual machine targets and checks 50 cases across them, each on the machines whose capabilities it needs:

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

The cases cover the lines as each distribution configures them (systemd-networkd, NetworkManager, ifupdown, pppd), network cards unplugged and plugged into another port while the machine runs, Wi-Fi through a simulated radio, suspend and resume, power loss, WireGuard VPNs started by NetworkManager, strongSwan tunnels, tailscaled's service started and queried before its login, the packages' installation, upgrade and removal for `.deb`, `.rpm` and the AUR package, registered services across cold boots, and desktop applications under local policies.

The machines are persistent virtual machines on a dedicated hypervisor host, each restored to a clean snapshot before every case, so that no case inherits what another left (the emulated ARM machine boots a fresh overlay of a pristine disk instead). Their networks are their own and reach no other: one virtual bridge carries a management network and, on separate VLANs, four pairs of network cards per machine, each pair joined like a cable, with spare VLANs for the cards that cases plug in and pull out. The lines of the machine under test are therefore virtual network cards with permanent hardware addresses, and their other ends go to the namespaces that play the providers and the LAN, inside the same machine. The harness reaches the hypervisor only through an API token limited to the power, the network configuration and the snapshots of these machines. A lease service runs one machine at a time, restores it before and after each case, collects its kernel log (over the network, where the machine's console allows it), and stops it when the test that holds it ends, dies or falls silent. The 32-bit ARM machine is emulated by QEMU with the same network shape, and the desktops' Wi-Fi is a simulated radio (`mac80211_hwsim`) with the test's own access points.

A case does not name a machine: it states the capabilities it needs (a desktop session, SELinux, Secure Boot, a network manager's PPPoE, Docker, suspend to RAM, hot-plugged cards). The one exception is the resource regression check below, which runs on the x86-64 machines its baseline lists and on those named to record a baseline (`POLYWAN_PERF_RECORD`). One of the 50 cases exercises every capability each machine declares, so that the list ([tests/vm/targets/capabilities.toml](../tests/vm/targets/capabilities.toml)) cannot say more, or less, than the machine has. `tests/vm/run-vm.sh` runs the level on machines described in a file like [tests/vm/machines.example.toml](../tests/vm/machines.example.toml).

**The resource regression check.** Before every release, as a step of the release procedure on this level (it is not a CI job), the processor and memory workloads measured on the Raspberry Pi also run on the Debian 13 server machine, under fixed conditions: the daemon with four lines for ten minutes, and the largest supported configuration under reloads, route floods, line flaps and offloaded traffic. Both runs record the daemon's processor time and its memory at the end and at its peak; the second also records the time from launch to readiness and the watchdog's longest delay in each phase. A release fails if the daemon's memory with four lines exceeds 30 MiB or its keep-alives fall more than 10 seconds behind, and a corrective release also fails if a value exceeds 125% of what 2.1 recorded on the same machine, twice in a row. This check guards against regressions; the targets on the Raspberry Pi are established only by the validation on the board itself.

**The kernel canary** runs the tests that depend most on the kernel's interfaces on a release candidate of the next Linux release, so that a change of behaviour is found before users meet it; for 2.1 it passed on Linux 7.4-rc3.

## Packages and the service

Each package's lifecycle is tested on its own: installation and its files, upgrades from a package of a lower version (the same build, packaged under an earlier version number) of a running, stopped, disabled or masked service, reinstallation, removal with a valid, missing or broken configuration, a cleanup that fails halfway, purging (for the Debian package), two package operations at once, and installation into another root. The security checks of the service's sandbox run against the installed unit, and the release checks fail if its `systemd-analyze security` score gets worse ([its score](security.md#its-score)).

## Real hardware

What needs physical hardware, cabling or an external service is validated once for every feature release, on the release candidate's files, and recorded. The record of 2.1 is [tests/records/2.1-hardware.md](../tests/records/2.1-hardware.md): it names the revision validated, the scenarios it covers, the components it exercised and the versions of the other software involved. CI reports, without failing, a later change to a recorded component, so that the validation is repeated when a change touches what it measured. For 2.1:

- **A Raspberry Pi 4** running Raspberry Pi OS with its 64-bit kernel, with the 64-bit build, the 32-bit build on the same system, and the 64-bit package under its unit: the daemon's processor and memory use with four uplinks in both families, against the specification's limits; the watchdog's margin with the largest supported configuration under every load of the release validation; the routing interval of flow offload, 300 attempts for each family; and the namespace suite, with the three placements of the mark bits and under the packaged unit.
- **Real network cards**, with the Raspberry Pi and then an x86-64 laptop as the router (an onboard Ethernet card, USB 3 Ethernet adapters), a second computer as the LAN and three lines from a provider computer, two of them PPPoE (one over a VLAN): the lines and a bridge LAN recognised as eligible for flow offload, traffic on every line and in both families accelerated in both directions with no bad checksum among the frames captured, and a PPPoE session ended by the provider under traffic.
- **Tailscale's official service** (Tailscale 1.104.7), on the Raspberry Pi as a router with the three lines, the kill switch and an exit node: a cold start, restarts of `tailscaled` and of PolyWAN, and the loss of the line carrying its control connection.
- **A laptop's interfaces**: built-in Ethernet, a USB Ethernet dock, Wi-Fi with a randomised address, a bridge, and a phone's USB tethering across toggles, a replug, another USB port and a restart of the phone: how each kind of interface is recognised and followed. The fixed name advised for the phone was added after the release candidate was built, and was validated with a later development build.

## Failures that come and go

The records of 2.1's development count at least 20 full validation runs and at least 20 shorter ones. A full run is the checks, the dependency audit, the three release builds with their packages, and the namespace suite on three machines, with the three placements running at the same time.

A test that fails once and passes when run again is the cheapest failure to ignore and, for a daemon that races with the kernel and with other software, one of the most telling: a race that shows on a loaded test machine also reaches a slow or busy router. So no such failure was dismissed. Each was entered in a register with what was known about it. When a failure's report could not tell a defect of the test from a defect of the daemon, the test was first extended until it could. Then the case ran again, many times, under the kind of load that had provoked it: the scenarios in a loop, three placements at a time, with namespaces created and destroyed around them, beside repeated runs of the cases under suspicion with the daemon's full log kept. A test whose only failures under load were its time bound moved to the phase that runs on an idle machine, with the bound unchanged.

The investigations found defects on both sides. In the daemon, for example: the instance lock refused for a few tens of milliseconds after a crash, because a child process being started still held it; a reload's time limit counted from the wrong instant; a mail queue that kept reporting its state file as unwritable after a write had succeeded. In the tests: readings taken an instant before the daemon applied what it had just decided, counters that also counted the last packets of an earlier connection, and a third default route that the test topology's own PPPoE line had put in the router's main table. One failure changed the product: a kill-switch test that failed three times in ninety runs under load was showing a real gap, traffic of a family no line enables leaving through an interface the configuration did not declare, and the rules described in [families no line enables](vpns-and-kill-switch.md#families-no-line-enables) came from it.

Not every failure was reproduced. Those that were not stay in the register as open, each with a test that now records what is needed to explain it at its next occurrence.

## Reviews

Review was part of every step of 2.1. The specification was reviewed before it was frozen, and so were the plans and the reports of the studies behind it. Each part of the implementation was then reviewed against the requirements it implements, in rounds, until no finding remained open: every finding was checked against the code before it was accepted or refused, and a refusal had to be argued with evidence. The routing core and the riskier parts had two independent reviews; for the core, neither saw the other's findings before giving its own first answer. Before the release, the whole of 2.1 had a security review of its own, whose fixes were validated again with the full suite; the kernel measurements it led to are in the specification (§15). A final review read the release as a whole.

## Fuzzing

Ten cargo-fuzz targets feed the production parsers of the inputs that come from outside the process (probe replies, API requests, the configuration file, the state files, D-Bus values, tailscaled's answers, netlink messages, other software's rules); [fuzz/README.md](../fuzz/README.md) describes them and what is not fuzzed. Every push to a branch runs each for 30 seconds; before the release, all ten ran side by side for six hours each, more than 2.5 billion inputs in all, with no crash and no memory exhaustion. The 17 inputs reported as slow or timed out, all within a few minutes while the machine was also building the project, each ran in under 40 milliseconds when run again on its own. An input that once made a target fail is kept in the source tree and replayed by the ordinary tests.

## Unit tests and CI

More than 950 unit tests cover the parsers, the routing planner, the generated nftables rules against recorded expected outputs, which the nftables of both environments must also accept, and the state files. Every push to a branch runs the formatting and lint checks, the unit tests, the specification checks above, the dependency audit, the fuzzing smoke run, the namespace suite on the runner's kernel and, in a virtual machine, on Linux 6.1 with nftables 1.0.6 for each of the three mark placements, and the release build for x86_64, 64-bit ARM and 32-bit ARM with each package's checks. A release is built by the same build workflow from its tag, and drafted only once that build has succeeded and CI has passed on the tagged commit, and its files are signed with attestations that anyone can check ([verifying a download](installation.md#verifying-a-download)).

## What was not tested

- Providers' own equipment: the suite's carrier-grade NAT provider is a DHCP server behind a NAT, and the bench's PPPoE provider a PPPoE server on another computer, not a satellite terminal, a 5G modem or a provider's line ([CGNAT](recipes/cgnat.md), [PPPoE](recipes/pppoe.md)).
- Proxmox VE as the machine PolyWAN runs on, and the larger recipe's configuration run as a whole: each recipe ends by saying what was tested and what is guidance only ([recipes](recipes/)).
- Mail programs other than msmtp ([email](email.md)).
- Tailscale versions other than those named in [what the kill switch blocks](vpns-and-kill-switch.md#what-the-kill-switch-blocks-that-you-may-not-expect): its start under the kill switch depends on Tailscale's own behaviour, which another version may change.

What PolyWAN does not do, or does only under conditions, is in [limits and compatibility](limits.md).
