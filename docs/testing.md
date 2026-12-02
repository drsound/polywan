# How PolyWAN is tested

PolyWAN modifies a machine's routing, firewall and system settings while network managers, VPNs, containers and firewalls modify them too, and it must keep working while lines fail in every way they can. Unit tests alone cannot show that it does. This page describes how 2.1 was specified, tested and reviewed: a specification written before the code and traced to its tests, studies that measured the kernel's behaviour before the code relied on it, tests that move real packets through real kernels on the distributions PolyWAN supports, validations on real hardware, and what was done with the failures this work produced.

How the parts fit together (every step was also [reviewed](#reviews)):

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
    studies["<b>16 studies</b><br/>how the kernel and other<br/>software behave, measured first"]
    spec["<b>Specification</b><br/>196 requirements, 106 acceptance scenarios,<br/>and named amendments for what the work found"]
    daemon["<b>The daemon</b>"]
    studies --> spec
    spec -- "codes, events, metrics and<br/>keys generated from its tables" --> daemon
    spec -- "every scenario carried by<br/>a test, a test script or a<br/>recorded validation" --> levels
    daemon --> levels
    subgraph levels["Test levels, each closer to what users run"]
        direction LR
        unit["<b>Unit tests</b><br/>more than 950"]
        ns["<b>Network namespaces</b><br/>the real daemon, real packets<br/>Linux 6.1, 7.0 and 7.1<br/>more than 1,300 tests a run"]
        vm["<b>Virtual machines</b><br/>whole distributions<br/>10 targets, 50 cases, each<br/>from a clean state"]
        hw["<b>Real hardware</b><br/>a Raspberry Pi 4, network<br/>cards, PPPoE lines, a laptop<br/>once for each feature release"]
        unit ~~~ ns ~~~ vm ~~~ hw
    end
    classDef pw fill:#dbeafe,stroke:#2563eb,color:#111827
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#111827
    class spec,daemon pw
    class unit,ns,vm,hw ok
```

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

The behaviour of 2.1 was written down before implementation began. [SPEC.md](../SPEC.md) states what the daemon does and what it guarantees in 196 numbered requirements, from the routing invariants (`INV-1` to `INV-8`) to the fields of the status document. It defines acceptance by tests: "Correctness of a routing daemon can only be demonstrated by moving packets" (§14). Each of its 106 acceptance scenarios states what is done to the system and what must then be observed.

Every push is checked against that document mechanically (§14.4; `tests/gate.sh checks` runs the same commands on any machine):

- Every acceptance scenario is carried by a test bearing its identifier in its name (`as73_…` verifies AS-73), by a test script annotated with that identifier, or, where hardware is needed, by the release's validation record. A scenario that nothing carries fails the checks.
- Every code PolyWAN can report is expected by at least one test, so no code exists that no test ever asked for.
- The daemon's registries of codes, events, metrics and configuration keys are generated from the specification's tables. The checks fail when the committed code differs from them, so the code cannot drift from the document.
- The JSON Schema of the API is generated from the types that produce the documents and must match the [published one](api/schema.json). The documentation's examples of API answers validate against it.
- Every configuration shown in the documentation is validated in the same way `polywan check-config --offline` validates a file, and every key the parser accepts must be described in the [configuration reference](configuration.md).

The specification was frozen with 99 acceptance scenarios before 2.1's implementation began. Findings from implementation (a kernel behaviour, a case the text had not foreseen, or a changed decision) returned to the document as named amendments with their reasons, before or alongside the code. The other seven scenarios came that way. The specification in the source tree is therefore the document this release was tested against, not a plan the code later left behind.

## Studies before the code

Before a requirement relied on a behaviour of the kernel, nftables or another program, a study measured that behaviour on the kernels concerned and recorded what it observed. Sixteen studies exist in all. Five were made for 2.0: the routing core, the lifecycle of connection marks, netlink from Rust, coexistence with network managers, and probes. Eleven followed for 2.1: coexistence with WireGuard and Tailscale, laptops, the kill switch, selectors for the machine's own traffic, desktop integration, flow offload's correctness and its benchmark, UDP recovery, address-only multipath hashing, NetworkManager's VPNs and OpenVPN, and the kernel releases offload needs. Each study has a report recording its environment, what was run, what was observed and which requirements it changed. The reports, their scripts and their raw results are in [spikes/](../spikes/README.md), and the specification cites each observation by its study (§15).

Those findings shaped the design before the code relying on them existed. A few examples:

- When it was started before PolyWAN 2.0, wg-quick's automatic mode let traffic leave the lines unencrypted while the tunnel looked healthy; declared overlays and the kill switch come from that finding.
- Linux 7.1 delivers accelerated packets wrongly when a flowtable lists only the upper device of a VLAN or PPPoE stack, so PolyWAN lists every stack whole.
- Every supported kernel has a defect that causes a connection accelerated across a route change to lose its tracking entry about a day later; PolyWAN's two-step retirement avoids it ([a kernel defect and its workaround](flow-offload.md#a-kernel-defect-and-its-workaround)).
- A forwarded UDP flow pinned to a line that fails silently stays dead for as long as its own keep-alives continue; [UDP recovery](flow-offload.md#udp-recovery) ends that flow.

The flow offload benchmark ran on a Raspberry Pi 4 acting as the router, first between network namespaces and then on a cabled bench through real network cards.

## Acceptance scenarios in network namespaces

The acceptance scenarios run the real daemon inside a topology of network namespaces (§14.2). It consists of a router; a LAN behind it with a client and, behind a bridge, a container; three dual-stack providers that configure the router's lines as real ones do (DHCP and Router Advertisements, a provider behind carrier-grade NAT, and PPPoE); and an internet holding the probe targets, test servers, WireGuard and OpenVPN servers, and a Tailscale control server with an exit node. In host mode the same nodes serve a machine without a LAN, whose programs run in the control groups of users, services and scopes. The router's main table always holds the operating system's own default routes, so traffic leaking past PolyWAN's routing has somewhere to go and is seen. The tests fail lines through carrier loss, silent loss of the upstream, packet loss and delay, failure of one family only, and flapping.

The routing scenarios check what leaves the router on the provider side of every line, packet by packet, and whether flows continue, rather than the routing state alone. A rejection is verified by the absence of packets rather than by the error the client sees. Balancing is verified across five independent samples of 1,000 connections each, with one range for the 5,000 together and a wider one for each sample (§14.3).

A full run on one machine proceeds in three phases, totalling more than 1,300 tests. First come the tests of the harness itself and of the kernel interfaces the daemon uses. Next, every scenario test runs three times, once for each of three placements of PolyWAN's bits in the packet mark, so no test passes because of where the bits happen to sit. Finally, for each placement, the tests with the tightest time bounds run one at a time on an otherwise idle machine. The suite runs on current kernels (Debian 13 with Linux 7.1 from its backports, and Ubuntu 26.04 with Linux 7.0) and on the minimum supported system (Debian 12 with Linux 6.1 and nftables 1.0.6). On Debian 13 and Ubuntu 26.04, the scenarios also run with the daemon under the packaged systemd unit, alongside the tests that need the unit.

- `tests/vm/run-suite.sh --host` builds and runs the whole suite on the running kernel as root, through sudo.
- `tests/vm/run-suite.sh --host --unit` skips the first phase and runs the scenarios and the cases that need the unit with the daemon under the packaged systemd unit, on one placement of the mark bits by default.
- `tests/vm/run-suite.sh --vm ROOTFS` runs the suite in a virtme-ng virtual machine booted from a root filesystem made by `tests/vm/build-rootfs.sh`. That is how CI covers Debian 12 (Linux 6.1, nftables 1.0.6). The scenarios on groups, which need the host's systemd, and two timing-dependent flow offload cases do not run in that guest; they run on a booted Debian 12 instead.

The test harness, about half the size of the daemon it tests, is described in [crates/testbed/README.md](../crates/testbed/README.md).

## Distributions in virtual machines

Some behaviour depends on the whole system: the network manager, the service manager, SELinux, Secure Boot, the desktop and the packages. A second level of tests installs PolyWAN's packages on ten virtual machine targets and checks 50 cases across them, each on the machines whose capabilities it needs:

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

The cases cover lines as each distribution configures them (systemd-networkd, NetworkManager, ifupdown and pppd), network cards unplugged and plugged into another port while the machine runs, Wi-Fi over a simulated radio, suspend and resume, and power loss. They also test WireGuard VPNs started by NetworkManager, strongSwan tunnels, tailscaled's service started and queried before its login, installation, upgrade and removal of the `.deb`, `.rpm` and AUR packages, registered services across cold boots, and desktop applications under local policies.

These are persistent virtual machines on a dedicated hypervisor host. Before each case, the machine is restored to a clean snapshot so no case inherits what another left; the emulated ARM machine boots a fresh overlay of a pristine disk instead. Their networks are isolated and reach no other: one virtual bridge carries a management network and, on separate VLANs, four pairs of network cards per machine, each pair joined like a cable, with spare VLANs for the cards that cases plug in and pull out. The machine under test therefore sees virtual network cards with permanent hardware addresses, wired to the namespaces that play the providers and the LAN inside the same machine.

The harness reaches the hypervisor only through an API token limited to power, network configuration and snapshots for these machines. A lease service runs one machine at a time, restores it before and after each case, collects its kernel log (over the network, where the machine's console allows it), and stops it when the test holding it ends, dies or falls silent. QEMU emulates the 32-bit ARM machine with the same network shape, and the desktops' Wi-Fi uses a simulated radio (`mac80211_hwsim`) with the test's own access points.

Cases do not name a machine; they state the capabilities they need, such as a desktop session, SELinux, Secure Boot, a network manager's PPPoE, Docker, suspend to RAM or hot-plugged cards. The one exception is the resource regression check below, which runs on the x86-64 machines listed in its baseline and on those named to record a baseline (`POLYWAN_PERF_RECORD`). One of the 50 cases exercises every capability each machine declares, so [tests/vm/targets/capabilities.toml](../tests/vm/targets/capabilities.toml) cannot state more or less than the machine has. `tests/vm/run-vm.sh` runs this level on machines described in a file like [tests/vm/machines.example.toml](../tests/vm/machines.example.toml).

**The resource regression check.** Before every release, as a step of the release procedure on this level rather than a CI job, the processor and memory workloads measured on the Raspberry Pi also run on the Debian 13 server machine under fixed conditions. One run tests the daemon with four lines for ten minutes; the second runs the largest supported configuration under reloads, route floods, line flaps and offloaded traffic. Both runs record the daemon's processor time and its memory at the end and at its peak; the second also records the time from launch to readiness and the watchdog's longest delay in each phase. A release fails if the daemon's memory with four lines exceeds 30 MiB or its keep-alives fall more than 10 seconds behind. A corrective release also fails if a value exceeds 125% of what 2.1 recorded on the same machine, twice in a row. This check guards against regressions; the targets on the Raspberry Pi are established only by the validation on the board itself.

**The kernel canary** runs the tests that depend most on the kernel's interfaces against a release candidate of the next Linux release, so that a change of behaviour is found before users meet it. For 2.1 it passed on Linux 7.4-rc3.

## Packages and the service

Each package's lifecycle is tested on its own. Tests cover installation and its files, reinstallation, purging for the Debian package, two package operations at once, and installation into another root. They also cover upgrades from a package of a lower version (the same build packaged under an earlier version number) of a running, stopped, disabled or masked service, removal with a valid, missing or broken configuration, and a cleanup that fails halfway. The security checks of the service's sandbox run against the installed unit, and the release checks fail if its `systemd-analyze security` score gets worse ([its score](security.md#its-score)).

## Real hardware

Anything that needs physical hardware, cabling or an external service is validated once for every feature release, on the release candidate's files, and recorded. The record of 2.1 is [tests/records/2.1-hardware.md](../tests/records/2.1-hardware.md): it names the validated revision, the scenarios it covers, the components it exercised and the versions of the other software involved. CI reports, without failing, a later change to a recorded component, so that the validation is repeated when a change touches what it measured. For 2.1:

- **A Raspberry Pi 4** running Raspberry Pi OS with its 64-bit kernel, tested with the 64-bit build, the 32-bit build on the same system, and the 64-bit package under its unit. Checks covered the daemon's processor and memory use with four uplinks in both families against the specification's limits, the watchdog's margin with the largest supported configuration under every load of the release validation, the routing interval of flow offload across 300 attempts for each family, and the namespace suite with the three placements of the mark bits and under the packaged unit.
- **Real network cards**, using the Raspberry Pi and then an x86-64 laptop as the router (an onboard Ethernet card and USB 3 Ethernet adapters), a second computer as the LAN, and three lines from a provider computer, two of them PPPoE, including one over a VLAN. Checks verified that the lines and a bridge LAN were recognised as eligible for flow offload, and that traffic on every line and in both families was accelerated in both directions with no bad checksum among the captured frames; they also exercised a PPPoE session ended by the provider under traffic.
- **Tailscale's official service** (Tailscale 1.104.7) on the Raspberry Pi as a router with the three lines, the kill switch and an exit node. Checks covered a cold start, restarts of `tailscaled` and of PolyWAN, and the loss of the line carrying its control connection.
- **A laptop's interfaces**, checking how built-in Ethernet, a USB Ethernet dock, Wi-Fi with a randomised address, a bridge, and a phone's USB tethering (across toggles, a replug, another USB port and a restart of the phone) are recognised and followed. The fixed name advised for the phone was added after the release candidate was built and was validated with a later development build.

## Failures that come and go

The records of 2.1's development count at least 20 full validation runs and at least 20 shorter ones. A full run consists of the checks, the dependency audit, the three release builds with their packages, and the namespace suite on three machines with the three placements running at the same time.

A test that fails once and passes when run again is the cheapest failure to ignore and, for a daemon that races with the kernel and with other software, one of the most telling: a race that appears on a loaded test machine also reaches a slow or busy router. No such failure was dismissed. Each went into a register with what was known about it. When a failure report could not distinguish a defect of the test from a defect of the daemon, the test was extended until it could. The case then ran again, many times, under the kind of load that had provoked it: scenarios in a loop across three placements at a time while namespaces were created and destroyed around them, alongside repeated runs of the suspect cases with the daemon's full log kept. A test whose only failures under load were its time bound moved to the phase that runs on an idle machine, with the bound unchanged.

The investigations found defects on both sides. In the daemon, for example, the instance lock was refused for a few tens of milliseconds after a crash because a child process being started still held it; a reload's time limit was counted from the wrong instant; and a mail queue kept reporting its state file as unwritable after a write had succeeded. In the tests, readings were taken an instant before the daemon applied what it had just decided, counters also counted the last packets of an earlier connection, and the test topology's own PPPoE line had placed a third default route in the router's main table. One failure changed the product: a kill-switch test that failed three times in ninety runs under load showed a real gap, with traffic of a family no line enables leaving through an interface the configuration did not declare. The rules described in [families no line enables](vpns-and-kill-switch.md#families-no-line-enables) came from it.

Not every failure was reproduced. Those that were not remain open in the register, each with a test that now records what is needed to explain it at its next occurrence.

## Reviews

The author maintains PolyWAN and decides its scope, design and defaults. The reports of the [studies](../spikes/README.md) made before the code record some of those decisions next to the data behind them. Under the author's direction, Anthropic's Claude Fable wrote the specification, and Claude Opus wrote the code, tests and documentation. OpenAI's Codex was the main reviewer; it reviewed every part of the implementation, along with the specification, plans and documentation. Claude Fable was also the second reviewer of the plans, the routing core and the riskier parts of the implementation. Both reviewers worked in sessions separate from the writing. Google's Gemini edited the prose of the main documentation pages for readability.

Reviews were part of every step of 2.1. The specification was reviewed before it was frozen, and so were the plans and the reports of the studies behind it. Each part of the implementation was then reviewed against the requirements it implements, in rounds, until no finding remained open. Every finding was checked against the code before being accepted or refused, and any refusal had to be argued with evidence. The routing core and the riskier parts received two independent reviews; for the core, neither reviewer saw the other's findings before giving its first answer. Before the release, the whole of 2.1 had a security review of its own, and its fixes were validated again with the full suite; the kernel measurements it led to are in the specification (§15). A final review read the release as a whole.

## Fuzzing

Ten cargo-fuzz targets feed the production parsers that handle inputs from outside the process: probe replies, API requests, the configuration file, the state files, D-Bus values, tailscaled's answers, netlink messages and other software's rules. [fuzz/README.md](../fuzz/README.md) describes them and what is not fuzzed. Every push to a branch runs each target for 30 seconds. Before the release, all ten ran side by side for six hours each, processing more than 2.5 billion inputs in all with no crash and no memory exhaustion. All 17 inputs reported as slow or timed out occurred within a few minutes while the machine was also building the project; each ran in under 40 milliseconds when run again on its own. Any input that once made a target fail is kept in the source tree and replayed by the ordinary tests.

## Unit tests and CI

More than 950 unit tests cover the parsers, the routing planner, the state files, and the generated nftables rules. Those generated rules are checked against recorded expected outputs, and the nftables of both environments must also accept those recorded outputs. Every push to a branch runs formatting and lint checks, the unit tests, the specification checks above, the dependency audit, and the fuzzing smoke run. It also runs the namespace suite on the runner's kernel and, in a virtual machine, on Linux 6.1 with nftables 1.0.6 for each of the three mark placements, along with the release build for x86_64, 64-bit ARM and 32-bit ARM with each package's checks. A release is built by the same build workflow from its tag and drafted only once that build has succeeded and CI has passed on the tagged commit. Its files are signed with attestations that anyone can check ([verifying a download](installation.md#verifying-a-download)).

## What was not tested

- Providers' own equipment: the suite's carrier-grade NAT provider is a DHCP server behind a NAT, and the bench's PPPoE provider is a PPPoE server on another computer, not a satellite terminal, a 5G modem or a provider's line ([CGNAT](recipes/cgnat.md), [PPPoE](recipes/pppoe.md)).
- Proxmox VE as the machine PolyWAN runs on, and the larger recipe's configuration run as a whole: each recipe ends by saying what was tested and what is guidance only ([recipes](recipes/)).
- Mail programs other than msmtp ([email](email.md)).
- Tailscale versions other than those named in [what the kill switch blocks](vpns-and-kill-switch.md#what-the-kill-switch-blocks-that-you-may-not-expect): its start under the kill switch depends on Tailscale's own behaviour, which another version may change.

What PolyWAN does not do, or does only under conditions, is in [limits and compatibility](limits.md).
