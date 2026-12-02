# Spikes

These experiments were run before the code was written to establish the kernel, nftables and Rust library behaviour that [SPEC.md](../SPEC.md) relies on (§15, "Experimental basis"). From S6 on, they also establish the cost of new features and the behaviour of the software PolyWAN meets on real systems: WireGuard tools, Tailscale, NetworkManager, OpenVPN and desktops. Requirements that rest on one of these observations cite it by identifier (S1, S6a, S8b, ...). S1–S5 were the basis of 2.0. S6–S11 prepare 2.1: some run the released PolyWAN 2.0.0 next to other software, while others emulate 2.1's rules by script, as S1 and S2 did.

Each spike lives in its own directory with the scripts or crates that reproduce it and a `README.md`. That `README.md` records the environment, what was tested, the observed behaviour and the conclusions, including the resulting changes to the specification by requirement identifier. The conclusions are incorporated in SPEC.md. Because the READMEs record the findings as they were observed, a requirement may since have been refined. S1–S5 were written before the project was renamed PolyWAN; "FTR", `fault-tolerant-router` and the `ftr` names in the scripts are the names of that time.

In the 2.1 reports, "the owner" is the project's author, and "the reviewers" are the two AI models that reviewed the plans and reports: OpenAI's Codex and Anthropic's Claude Fable.

## 2.0

| Spike | Directory | Question |
|---|---|---|
| S1 Routing core | `s1-routing-core/` | The rule layout with guard rules and encoded marks, device-bound lookups, IPv4 and IPv6 multipath updates and their failures, hashing, pinning, the installation and cleanup orders |
| S2 Mark lifecycle | `s2-mark-lifecycle/` | The nftables chains with constant-only mark operations, foreign bits, retransmissions, one-way UDP, RELATED ICMP, reverse-path filtering, non-unicast traffic, flowtables |
| S3 Rust netlink | `s3-netlink/` | Rules, multipath routes, notifications, errors and interrupted dumps with the Rust netlink crates |
| S4 Coexistence and control plane | `s4-control-plane/` | The main bypass with operating-system default routes, systemd-networkd and NetworkManager, DHCP, Router Advertisements and PPPoE with every guard rule installed |
| S5 Probes | `s5-probes/` | ICMP and TCP probes bound to an interface, a mark and a source, from safe Rust, with reply validation |

## 2.1

| Spike | Directory | Question |
|---|---|---|
| S6a Coexistence with overlay VPNs | `s6-coexistence/` (rounds 1–3) | PolyWAN 2.0.0 next to a `wg-quick` full tunnel and Tailscale (with headscale): rule placement, mark collisions, plaintext egress, recipes, an overlay position inside PolyWAN's layout, policies versus overlays, a kill switch without reject verdicts, two overlays, and deriving each overlay's mark and table |
| S6b PolyWAN on a laptop | `s6b-laptop/` | PolyWAN 2.0.0 on a NetworkManager desktop: lifecycle events against the health timing contracts, interface naming, Wi-Fi roaming, forwarding with Docker, IPv6 in host mode, and what can be learnt about the current network without privilege |
| S6c Kill-switch gate | `s6-coexistence/` (rounds 4–5) | The kill switch as a filter in forward, output and postrouting with the overlay as a path of its own: leaks, exceptions, repair timing, WireGuard and Tailscale start-up under the filter, and the configuration contract before the SPEC froze |
| S7 Selectors for the machine's own traffic | `s7-local-selectors/` (S7a, S7b) | S7a: marking every socket of a control group with an eBPF program loaded from safe Rust; S7b: how rules by user and by socket mark select the router's own traffic, and the rule layout "H" against 2.0's |
| S7c Desktop integration | `s7-local-selectors/` (S7c) | Putting applications and units into a selected control group on a desktop: per-launch scopes, browsers and Electron moving their processes, restarted units |
| S8a Flow offload correctness | `s8-flow-offload/` | Whether a flow offload that PolyWAN owns keeps its invariants: admission evidence, retirement, other programs' routing changes, firewall semantics and the eligible device stacks |
| S8b Flow offload benchmark | `s8b-offload-benchmark/` | What that offload saves and costs on a Raspberry Pi 4, over veth and over real network cards: forwarding cycles per packet, retirement cost, the routing interval under load, evidence sets under pressure, and the kernel defect F3b |
| S9 UDP recovery | `s9-udp-recovery/` | Deleting the conntrack entries of forwarded UDP flows stuck on a silently failed uplink, with conntrack labels recording what each flow may use |
| S10 Address-only multipath hash | `s10-address-hash/` | Whether hashing the balancing route on addresses only gives every address pair a stable uplink without hurting the distribution |
| S11 NetworkManager VPNs and OpenVPN | `s11-vpn-coexistence/` | VPNs that install an ordinary default route (NetworkManager's plugins, OpenVPN, openconnect, PPP) next to PolyWAN 2.0.0, a VPN default limited to VPN-type interfaces, Tailscale under the kill switch, and ARP settings per uplink |
| S11a Kernel gates of the flow offload | `s11a-kernel-gates/` | Run during implementation (package 11), before the offload engine's code: the retirement transaction under concurrent evidence insertion with a foreign change in the same transaction, the four-statement prepared removal, the kernel's refusal of connections with a helper, the flowtable at priority 2147483647, and what a retirement does to UDP conntrack timeouts |

## Environments

The namespace spikes ran on two environments:

| Environment | Distribution | Kernel | nftables | iproute2 |
|---|---|---|---|---|
| minimum | Debian 12 | 6.1.0-53 | 1.0.6 | 6.1.0 |
| latest | Debian 13 with trixie-backports | 7.1.13 | 1.1.3 for S1–S5, 1.1.7 for S6–S11 | 6.15.0 |

The 2.1 READMEs record the Debian version of the minimum kernel, 6.1.187-1, because kernel facts that changed within the 6.1 stable series depend on it.

Some spikes also ran on other machines:

| Machine | Spikes | Kernel | nftables |
|---|---|---|---|
| Debian 13 virtual machines | S4 (routers with systemd-networkd and NetworkManager and real providers: DHCPv4, DHCPv6, RA, PPPoE) | 6.12.111 | 1.1.3 |
| a Debian 13 virtual machine with NetworkManager 1.52.1 | S11 (NetworkManager cells) | 6.12.113 (cloud kernel) | not recorded |
| the latest environment booted once into Ubuntu's mainline build | S8a | 7.2.6 | 1.1.7 |
| Raspberry Pi 4, 4 GB, Raspberry Pi OS (Debian 13), arm64 | S7a, S8b | 6.18.50+rpt-rpi-v8 | 1.1.3 |
| a notebook (Intel i7-1065G7) running Omarchy (Arch Linux) | S6b, S7c, and the LAN side of S8b's real-NIC arm | 7.2.5-3-omarchy | 1.1.7 |
| an older laptop (Intel i7-3630QM), Debian 13 | the uplink side of S8b's real-NIC arm | 6.12.111+deb13-amd64 | 1.1.3 |

Each README states the exact versions of the other software it used.

## Running them

The scripts must run as root on a disposable Linux host. They create network namespaces whose names start with the spike identifier, such as `s1-router`, and remove them on exit. They never touch the host namespace unless their README says so: S6b and S7c run in the host namespace of a desktop, and the real-NIC arm of S8b moves physical devices into its namespaces and back.

The Rust crates are standalone and not part of the workspace. They use edition 2024 and declare `#![forbid(unsafe_code)]`, with one exception: the aya-ebpf variant of the eBPF program in S7a, which was written to find out whether it can do without `unsafe`. It cannot.

Before publication, comments in the scripts were edited to remove private names, paths and host names, and host names in raw records were replaced by neutral ones. For the same reason, a few personal defaults were turned into variables before publication: the desktop user, Wi-Fi profile names, an access point's BSSID and a guard's probe addresses. The SHA-256 recorded in each spike's `REVISION`, `MANIFEST` and output headers is that of the files as executed. Revisions cited as short commit hashes belong to the unpublished development history of the spikes; the files here are their final state.

## Open points

Each 2.1 spike lists its own open points. The 2.0 spikes left the following items open, none of them needed for 2.0:

- Upstream contributions to offer (S3): reply matching by port id in `netlink-proto`, extended-ack parsing in `netlink-packet-core`, and documentation for `RuleAddRequest::replace()` in `rtnetlink`.
- Relaxing FR-CT-2 for software flowtables (S2), since taken up by S8a and S8b. First, on both environments and families, with full-interface and downlink-only flowtables, and with egress assertions instead of client timeouts:
  1. AS-37 with the FR-REC-3 intermediate states;
  2. gateway and source replacement, path withdrawal and re-creation, and main-bypass routes;
  3. policies, drain and UDP (AS-15, AS-16, AS-22) with re-admission after invalidation;
  4. AS-30 and router traffic with fast-path hits, and IPv6 mark-aware reverse-path filtering;
  5. bridge, VLAN and PPPoE setups, including the direct transmit mode that skips route validation.
