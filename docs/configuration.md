# Configuration reference

PolyWAN reads one TOML file, `/etc/polywan/config.toml` by default (`--config PATH` selects another). The packages install a commented example as `/usr/share/doc/polywan/examples/config.toml`, and `polywan generate-config` prints the same text. The [recipes](recipes/) show complete configurations for common setups. 1.x YAML configurations are not read: write the configuration anew, starting from the example.

- The file and every directory above it must be owned by root and not writable by group or others; otherwise the daemon refuses to start. The same applies to `firewall.nft_path` and `notify.email.sendmail`, and to the targets of symbolic links on the way.
- Unknown keys and invalid values are errors, reported with the file, line and key. An unknown key stops parsing; once the file parses, `polywan check-config` reports the validation errors together. `polywan check-config --offline` checks the file alone, without looking at the system.
- Durations are strings of one or more numbers with a unit, `ms`, `s`, `m` or `h`: `"500ms"`, `"5s"`, `"1m30s"`.
- The file has no version key.

## Reloading

`systemctl reload polywan` (or `polywan reload`, or SIGHUP) applies a changed file without a restart. The new configuration is validated completely first; if anything is wrong, the running configuration is kept and a `reload_failed` event is emitted. When the configuration is valid, PolyWAN applies only the differences. Probes keep running on unchanged paths, and established connections on unchanged uplinks continue unless the reload changes a protection that applies to them, such as the kill switch or a terminal policy. [reload](api.md#reload) lists its outcomes.

Every key can change on reload except:

- the **structural settings** `routing.fwmark_mask`, `routing.table_base`, `routing.rule_priority_base`, `routing.route_protocol` and `firewall.mode`: they define the objects PolyWAN owns, and are recorded in the state directory. To change one, stop the daemon, run `polywan cleanup` (which removes everything with the recorded settings), change the file and start again. This interrupts routing through PolyWAN, and established connections break.
- `state_dir`: see [state directory](#state-directory).

`polywan check-config --config PATH` checks the candidate against the current system without applying its routing configuration: it allocates no number and writes nothing in the state directory. With `--json`, it prints one object containing `result` (`"accepted"` or `"rejected"`), `findings` and, if it could read the file, `digest` (the SHA-256 of its bytes). Each finding has `code`, `severity` (`error`, `warning` or `info`), `object`, `summary` and `detail`, with `related`, `file`, `line` and `key` where they apply. It exits with status 1 when a finding is an error.

PolyWAN prepares changes to the control socket, the status socket and the metrics listener before accepting the new configuration; if it cannot create a socket, it rejects the reload. When the reload takes effect, PolyWAN closes existing connections to the changed endpoints. For changes of the control socket, restart instead of reloading (see [API](api.md#reload)).

## A minimal configuration

```toml
# The LAN, whose traffic goes out through the uplinks.
[[downlink]]
interface = "lan0"

# The main line.
[[uplink]]
name = "fibre"
interface = "wan0"
priority = 1

# IPv4 on the main line, translated to its address.
[uplink.ipv4]
nat = "masquerade"

# The backup line, used only when the main line fails.
[[uplink]]
name = "lte"
interface = "wwan0"
priority = 2

# IPv4 on the backup line, translated to its address.
[uplink.ipv4]
nat = "masquerade"
```

Two IPv4 uplinks, the second used only when the first fails, with addresses and gateways discovered from the operating system and default health checks. Everything else has defaults.

How the tables nest: each `[[uplink]]` (double brackets) starts a new uplink, and the `[uplink.ipv4]` (single brackets) that follows it belongs to that uplink, the one just started. An uplink has its own `[uplink.ipv4]` table when it carries IPv4 and its own `[uplink.ipv6]` table when it carries IPv6. Each table enables that family on the uplink and holds its settings. `[uplink.health]` belongs to the uplink just started in the same way. `[[downlink]]` and `[[policy]]` repeat like `[[uplink]]`, once per downlink or policy.

## routing

| Key | Default | Values |
|---|---|---|
| `routing.all_down_policy` | `"ready"` | `"ready"`, `"keep"` |
| `routing.discovery_tables` | `["main"]` | table names `"main"`, `"default"` or numbers; not in PolyWAN's range |
| `routing.manage_sysctls` | `true` | |
| `routing.reconcile_interval` | `"60s"` | 10 s to 1 h |
| `routing.on_shutdown` | `"keep"` | `"keep"`, `"cleanup"` |
| `routing.table_base` | `1000` | 1 to 4294967103, the 192 tables from it excluding 253–255; structural |
| `routing.rule_priority_base` | `1000` | 1 to 31800 (the 700 priorities starting at this base end below 32500, where the kill switch starts its rules for any family that no line enables); structural |
| `routing.route_protocol` | `249` | 5 to 255; structural |
| `routing.fwmark_mask` | `0xff000000` | exactly 8 contiguous bits; structural; disjoint from `0x00ff0000` with a Tailscale overlay |
| `routing.arp_interfaces` | `"uplinks"` | `"uplinks"`, `"all"`: where the ARP settings are written, on each uplink interface or through `net.ipv4.conf.all` |
| `routing.multipath_hash` | `"addresses"` | `"addresses"`, `"layer4"`: what spreads new connections over the members of a multipath route |
| `routing.flow_offload` | `"auto"` | `"auto"`, `"on"`, `"off"`; `"on"` needs `firewall.mode = "managed"` |
| `routing.udp_recovery` | `true` | ends eligible forwarded UDP flows on a failed path when an alternative is available, so that their next packet is routed again |
| `routing.overlay_kill_switch` | `false` | needs at least one `[[overlay]]`; see [the kill switch](vpns-and-kill-switch.md#the-kill-switch) |
| `routing.overlay_kill_switch_allow_local_network` | `false` | lets the kill switch pass traffic to the private local networks of the lines, excluding TCP and UDP ports 53 and 853; needs `firewall.mode = "managed"`; see [the local network](vpns-and-kill-switch.md#the-local-network) |

`all_down_policy` decides what happens when no candidate uplink of a family passes its health checks: `"ready"` uses the ready uplinks of the best tier anyway (if every check fails at once, the probes may be the problem), `"keep"` keeps the previous active set, restricted to the uplinks that are still candidates (ready and not drained). See [the active set](how-it-works.md#the-active-set).

`discovery_tables` lists the routing tables where PolyWAN looks for each uplink's default route, to discover its gateway: by default the main table, where DHCP clients, Router Advertisements and network managers put them. Add a table if your network manager installs the uplinks' default routes elsewhere; PolyWAN only reads them.

`manage_sysctls` lets PolyWAN set forwarding, the multipath hash policy and the per-interface reverse-path, mark and link-down settings it needs (see [system settings](how-it-works.md#system-settings)). With `false`, PolyWAN changes none of them and warns at startup about every value that differs from what it needs.

`reconcile_interval` is the period of the full reconciliation: PolyWAN re-reads its rules, routes and nftables table, repairs what differs, sets again the system settings another program changed, and looks for other programs' flowtables. PolyWAN normally restores its rules, routes and, in managed mode, its nftables table within a second of their removal, without waiting for the next full reconciliation. Repeated removals can suspend immediate repairs (see [keeping the kernel in line](how-it-works.md#keeping-the-kernel-in-line)).

`on_shutdown = "keep"` leaves routing in place when the daemon stops, so that a restart or an upgrade causes no outage; `"cleanup"` removes everything at every stop, which interrupts routing through PolyWAN. At every stop, PolyWAN also attempts to remove the flowtable used for flow offload. See [starting, stopping and cleaning up](how-it-works.md#starting-stopping-and-cleaning-up).

`table_base`, `rule_priority_base`, `route_protocol` and `fwmark_mask` only need changing when another tool already uses the same tables, rule priorities, routing protocol number or mark bits. PolyWAN refuses to start when it finds another tool's routes in its tables or conflicting rules in its priority range. The kernel's VRF rule and any rule below the lowest priority PolyWAN needs produce a warning instead. Rules of other tools with a priority between 1 and `rule_priority_base` come before PolyWAN's, and PolyWAN's guarantees do not cover the traffic they match; startup and `check-config` list them. Nothing else may write the 8 mark bits of `fwmark_mask`, in packet or connection marks.

## firewall

| Key | Default | Values |
|---|---|---|
| `firewall.mode` | `"managed"` | `"managed"`, `"external"`; structural |
| `firewall.nat_priority` | `100` | −149 to 400 |
| `firewall.nft_path` | `"/usr/sbin/nft"` | absolute path, owned by root and not writable by others; a wrapper script ends with `exec nft "$@"` and in any case lets `nft` exit before returning, because flow offload relies on Linux having destroyed a removed flowtable by the time `nft` exits |

In `managed` mode PolyWAN installs and maintains the nftables table `inet polywan`. In `external` mode, PolyWAN never changes nftables. You load the output of `polywan export-nft` yourself and load it again whenever that output changes: after a configuration change that alters it, and with overlays whenever an overlay's transport changes. If the loaded table has numbers or policies that differ from the configuration, PolyWAN reports `external_ruleset_mismatch`. PolyWAN still runs `nft` in both modes, to read the ruleset for its checks. See [the nftables table](how-it-works.md#the-nftables-table).

`nat_priority` is the priority of PolyWAN's source NAT chain in the postrouting hook; it must come after the marking chain at −150. At that hook, source NAT chains from all tables run in order of increasing priority number; chains with equal priority run in an order that depends on when they were registered. The first chain that translates a connection fixes its address for the lifetime of the connection. A NAT rule in your own ruleset with a priority number smaller than `nat_priority` runs before PolyWAN's and takes precedence, while one with a larger number applies only to connections that PolyWAN does not translate.

## Flow offload

```toml
[routing]
# "auto" (the default): accelerate established forwarded connections where
# possible, and suspend by itself while something incompatible is present.
# "on": accelerate also where "auto" suspends on a finding it cannot confirm.
# "off": never accelerate.
flow_offload = "auto"

[[downlink]]
interface = "br-lan"

[[downlink]]
# A guest network whose clients move between access points all the time:
# its traffic stays on the normal path.
interface = "br-guest"
offload = false
```

`flow_offload` controls PolyWAN's software flow offload. It saves processor time by forwarding eligible established TCP and UDP connections through the kernel's flowtable, either between a downlink and an uplink or between two downlinks. [Flow offload](flow-offload.md#flow-offload) explains what it accelerates and what it changes.

- `"auto"` (the default) accelerates where it can, and suspends the acceleration by itself, with a warning, while it detects something incompatible (the causes are in [troubleshooting](troubleshooting.md#flow-offload-is-suspended)) and during storms of route or ruleset changes; it resumes by itself once the cause is gone.
- `"on"` also accelerates where `"auto"` would suspend on a storm or on a finding that PolyWAN cannot confirm. Use `"on"` only after checking that the rules PolyWAN warns about do not need every packet of established connections. In both `"auto"` and `"on"` modes, PolyWAN still suspends offload globally for conditions it can confirm: NFQUEUE rules reached by established forwarded traffic, conntrack zones other than the default, or another program's flowtable covering a configured interface. Filtering in the bridge family on a listed bridge suspends offload only on that bridge.
- `"off"` never accelerates.

Offload needs `firewall.mode = "managed"`, at least one `[[downlink]]`, and a kernel that has the fixes it relies on (see [kernels](limits.md#kernels) for the versions). In external mode `"auto"` stays off with a note in the status and `"on"` is refused. In host mode there is nothing to accelerate, and `"on"` gives the warning `flow_offload_ignored`. `offload = false` on an `[[uplink]]` or a `[[downlink]]` keeps that interface's traffic on the normal path; which interfaces can be accelerated is in [Interfaces that can be accelerated](flow-offload.md#interfaces-that-can-be-accelerated).

Keep other programs' flowtables off these interfaces and the devices below them: see [`foreign_flowtable`](limits.md#foreign_flowtable) for the diagnosis and the remedy.

## Downlinks

```toml
# The two internal networks whose traffic PolyWAN routes: the LAN and a DMZ.
[[downlink]]
interface = "lan0"

[[downlink]]
interface = "dmz0"
```

| Key | Default | Values |
|---|---|---|
| `downlink.interface` | | an interface name |
| `downlink.permanent_mac` | | the device's permanent hardware address; exactly one of `interface` and `permanent_mac` |
| `downlink.offload` | `true` | `false`: the interface's traffic is never accelerated |

Downlinks are the interfaces whose traffic PolyWAN routes through the uplinks and translates (NAT), and where policies apply. Their networks must be routed by the main table, as the operating system does for addresses configured normally; `check-config` warns when a downlink's prefix is not there. Interfaces that are neither uplinks nor downlinks (a VPN, a management network) are left alone: traffic towards them is routed by the main table.

### Host mode

A configuration without `[[downlink]]` is in **host mode**: PolyWAN routes only the machine's own connections (a laptop, a desktop, a server) and never changes IP forwarding. Every policy must then be a local one (write `scope = "local"`: a forwarded policy is refused, since it could match nothing), and `nat` must not be set on the uplinks (it is refused: nothing is translated). `flow_offload` and `udp_recovery` have no effect: `polywan status` shows flow offload inactive with the reason, and `flow_offload = "on"` gets a warning.

Containers and virtual machines on the machine reach the internet through bridges whose traffic their engine or hypervisor forwards and translates. In host mode PolyWAN routes that traffic like the machine's own: it is balanced over the lines, keeps the line it started on, and is kept off the lines by the kill switch. This works when the engine's or hypervisor's NAT covers the line or VPN the traffic leaves through, or when the VPN routes the bridge's network. To write forwarded policies for a bridge, to let PolyWAN translate its traffic, or for UDP recovery and flow offload of its flows, declare the bridge as a `[[downlink]]`, which takes the configuration out of host mode. Bridges that an engine re-creates under changing names (Docker Compose's `br-…`) cannot be declared by name.

## Uplinks

```toml
# The main line: preferred (priority 1), with 10 shares of the new connections against the weights of the other priority-1 uplinks.
[[uplink]]
name = "fibre"
description = "Fibre 1 Gbps (provider A)"
interface = "wan0"
priority = 1
weight = 10

# IPv4 on this line, translated to its current address.
[uplink.ipv4]
nat = "masquerade"

# IPv6 on this line, translated to its current address (IPv6 has no default).
[uplink.ipv6]
nat = "masquerade"
```

| Key | Default | Values |
|---|---|---|
| `uplink.name` | required | 1 to 32 characters among `a-z 0-9 _ -`, unique |
| `uplink.description` | the name | free text, for messages |
| `uplink.interface` | | an interface name, unique among uplinks, downlinks and overlays |
| `uplink.permanent_mac` | | the device's permanent hardware address, unique; exactly one of `interface` and `permanent_mac` |
| `uplink.offload` | `true` | `false`: the interface's traffic is never accelerated |
| `uplink.priority` | none | 1 to 1000; lower numbers are preferred; absent: excluded from default balancing, but available to the policies and strategies that name the uplink |
| `uplink.weight` | `1` | 1 to 256 |
| `uplink.ipv4`, `uplink.ipv6` | absent | a table per family the uplink carries; at least one |
| `uplink.health` | absent | overrides of the [health](#health) settings for this uplink |

`polywan interfaces` lists the machine's network devices with the line that identifies each one, `permanent_mac = "…"` when the device has a permanent hardware address of its own, `interface = "…"` otherwise, and says which devices change their address (Wi-Fi adapters that randomise it per network); see [interfaces](api.md#interfaces). The same holds for downlinks.

**Identity.** The `name` identifies the uplink for good. PolyWAN gives each uplink a number of its own (its id, stored in the marks of its connections) and records it in its state directory: new uplinks are numbered in the order of their blocks, and reordering the blocks never changes a number. When an uplink is removed from the configuration, its id stays reserved, because connections that still carry it are rejected rather than routed elsewhere; it comes back if the uplink returns under the same name, and `polywan forget uplink NAME` releases it (see [forget](api.md#forget)). Renaming an uplink is removing it and adding a new one with another id. Changing its `interface`, `priority`, `weight` or family tables is a normal reload.

**Priority and weight.** For balancing, PolyWAN distributes new connections by weight across the healthy, eligible uplinks of the best tier (the lowest `priority` value that has at least one). With weights 10 and 3 and the default hash over addresses, about 10 of every 13 pairs of source and destination addresses go to the first uplink. Weights split connections, not traffic: one large download stays on the uplink it started on. An uplink without `priority` carries only inbound connections, its probes, the policies that name it and traffic bound to its address: use it for an uplink reserved to inbound services or to policies (see [the active set](how-it-works.md#the-active-set)).

### uplink.ipv4 and uplink.ipv6

| Key | Default | Values |
|---|---|---|
| `uplink.ipv4.source`, `uplink.ipv6.source` | `"auto"` | `"auto"` or an address of the family |
| `uplink.ipv4.gateway`, `uplink.ipv6.gateway` | `"auto"` | `"auto"` or an address of the family |
| `uplink.ipv4.gateway_onlink`, `uplink.ipv6.gateway_onlink` | `false` | only with a static `gateway` |
| `uplink.ipv4.nat`, `uplink.ipv6.nat` | IPv4: `"masquerade"`; IPv6: required; in host mode: not allowed | `"masquerade"`, `"snat"`, `"none"` |

An empty `[uplink.ipv4]` table enables IPv4 with every default; with downlinks, `[uplink.ipv6]` needs `nat`. In host mode (no `[[downlink]]`) `nat` is refused in both families: nothing is translated.

`source = "auto"` uses one of the interface's global addresses, preferring permanent over dynamic and primary over secondary addresses. PolyWAN uses the virtual address that an IPsec client such as strongSwan installs on the line (a permanent `/32` or `/128` address, without a peer, outside the line's networks) only when the line has no address of its own. If the line's own address is of the same kind, PolyWAN cannot distinguish the two (see [addresses](how-it-works.md#discovery)); set `source` explicitly in that case. A static `source` must be present on the router; the path is ready only while it is. It may belong to another interface: an IPv6 provider that gives only a delegated prefix, and no address on the uplink, works with a static `source` taken from that prefix on the LAN interface and `nat = "snat"`. Two uplinks cannot share a static source.

`gateway = "auto"` takes the next hop from the uplink's default route in `routing.discovery_tables`; IPv4 point-to-point interfaces (PPP) need none. An IPv6 gateway is normally the link-local address of the provider's router, learnt from Router Advertisements. A static `gateway` must be inside a network connected to the interface, unless `gateway_onlink = true` declares it reachable on the link anyway.

`nat` chooses the translation of traffic from the downlinks leaving through this uplink: `"masquerade"` to the uplink's current address, `"snat"` to the static `source` (required), `"none"` for routed setups. IPv6 has no default: [NAT](how-it-works.md#nat) explains the trade-off, and the [IPv6 recipe](recipes/ipv6.md) shows each choice. If your own nftables tables also translate traffic on the uplink interfaces, set `nat = "none"` on those paths: the first NAT chain that matches decides, and `check-config` warns about such rules. Site-to-site IPsec tunnels need no exception. If connections were opened before a tunnel came up, [NAT](how-it-works.md#nat) says how to move them into the tunnel.

## health

```toml
[health]
interval = "5s"
timeout = "1s"
attempts = 2
required_reachable = 2
fall = 2
rise = 3

[health.ipv4]
targets = ["icmp:1.1.1.1", "icmp:8.8.8.8", "icmp:9.9.9.9", "icmp:208.67.222.222"]

[health.ipv6]
targets = ["icmp:2606:4700:4700::1111", "icmp:2001:4860:4860::8888", "icmp:2620:fe::fe"]
```

| Key | Default | Values |
|---|---|---|
| `health.interval` | `"5s"` | 1 s to 5 min; the probing interval of lines in use |
| `health.standby_interval` | `"60s"` | from `interval` to 1 h, compared on each uplink's effective values; the probing interval of lines not needed at the moment |
| `health.timeout` | `"1s"` | greater than zero; `timeout × attempts` shorter than `interval` |
| `health.attempts` | `2` | 1 to 5 |
| `health.required_reachable` | `2` | 1 to the number of distinct target addresses |
| `health.fall` | `2` | 1 to 20 |
| `health.rise` | `3` | 1 to 20 |
| `health.ipv4.targets` | four anycast resolvers (above) | `icmp:ADDRESS` or `tcp:ADDRESS:PORT` |
| `health.ipv6.targets` | three anycast resolvers (above) | `icmp:ADDRESS` or `tcp:[ADDRESS]:PORT` |
| `health.quality.max_loss` | none | 0 to 1 |
| `health.quality.max_rtt` | none | a duration |
| `health.quality.max_jitter` | none | a duration |
| `health.quality_window` | `6` | 2 to 100 rounds |
| `health.quality_min_samples` | `10` | 1 to 10000; at most targets × `quality_window` when `max_loss` is set |

Every `interval` (the normal cadence; a standby line and fast probing use other periods), each ready path runs a **round** that probes all its targets at once, each with up to `attempts` attempts of `timeout` each; the round passes if at least `required_reachable` targets replied. A path goes down after `fall` failed rounds in a row and up again after `rise` passed rounds in a row. With the defaults, a silent failure of a line in use is detected within 9.1 seconds and a carrier loss within a second: [health checks](how-it-works.md#health-checks) explains the cadences of the lines in use and on standby, and how these bounds follow from them.

`icmp:` targets are probed with ICMP or ICMPv6 echo; `tcp:` targets with a TCP handshake, for links that filter ICMP: a SYN-ACK or a reset is a reply. The defaults stay ICMP because captive portals often complete TCP handshakes to any address, and rejecting firewalls answer with resets, so TCP targets can make a line behind a login page look healthy. Targets must be global unicast addresses of the family, and must be neither addresses of the router (the router would answer its own probes) nor inside a downlink's network (the probes would test the LAN, not the internet): `check-config`, startup and reload refuse such targets, compared with the router's addresses at that moment.

**Choosing targets.** Probe hosts that are far away and highly available, operated by different organisations: the defaults are anycast DNS resolvers of Cloudflare, Google, Quad9 and OpenDNS. Do not probe the provider's own router or anything inside its network: a provider can be cut off from the internet while its router still answers, and the uplink would look healthy while it is useless. Do not require every target to answer either: single probes get lost and single targets go down. Several targets with `required_reachable` below their number tolerate both.

**Per uplink.** An `[uplink.health]` table after an `[[uplink]]` overrides any of these keys for that uplink, for example a longer `timeout` for a satellite link or TCP targets for a provider that filters ICMP; keys it does not set come from `[health]`, also inside `quality`.

```toml
[[uplink]]
name = "satellite"
interface = "wan2"
priority = 2

[uplink.ipv4]
nat = "masquerade"

[uplink.health]
timeout = "2s"

[uplink.health.ipv4]
targets = ["tcp:1.1.1.1:443", "tcp:8.8.8.8:443", "tcp:9.9.9.9:443"]
```

### Quality gates

`max_loss`, `max_rtt` and `max_jitter` make a round fail, with the reason `quality_degraded`, when the link answers but badly. At the end of each round, PolyWAN evaluates the gates over the samples from the last `quality_window` rounds, where every completed attempt counts as either a reply or a loss. It computes loss as the fraction of lost samples, round-trip time as the median round-trip time of the replies, and jitter as the median of the absolute differences between consecutive round-trip times for the same target. The loss gate needs at least `quality_min_samples` samples, the round-trip and jitter gates at least 5 replies or 5 differences; until then they do not fail a round. With `max_loss` set, `quality_min_samples` must not exceed `quality_window` times the smallest number of distinct target addresses among the enabled families; otherwise a window in which every target answers at the first attempt might not hold enough samples. Without `max_loss`, the value is not used.

A round counts as passed only when at least `required_reachable` targets reply and no gate is violated, and each violating round resets the count of passed rounds. Because old samples stay in the window, a path taken down by a gate comes back only after `rise` consecutive passed rounds: once the link is good again and stays so, that takes at most `quality_window + rise - 1` rounds (8 with the defaults). The window counts rounds whatever their cadence: the statistics of a standby line span about `quality_window × standby_interval` (six minutes with the defaults), and the fast rounds after a failure fill the window faster.

The statistics (loss, round-trip time, jitter) are computed and shown by `polywan status` and the metrics with or without gates. Without gates, a round ends as soon as its outcome is certain, so attempts still running then are not counted: the statistics describe completed attempts only, and favour faster targets. With gates enabled on a path, every attempt runs to its reply or its timeout, so that the samples are not biased.

## Policies

```toml
# Mail from the server 192.168.1.25 leaves only through fibre, whose address has the right reverse DNS; while fibre is down it is refused.
[[policy]]
name = "smtp-via-fibre"
family = "ipv4"
source = "192.168.1.25/32"
protocol = "tcp"
destination_port = 25
uplink = "fibre"
fallback = "block"
```

| Key | Default | Values |
|---|---|---|
| `policy.name` | required | unique |
| `policy.scope` | `"forwarded"` | `"forwarded"`: connections forwarded from downlinks; `"local"`: the machine's own connections |
| `policy.family` | both, or the family its addresses or protocol imply | `"ipv4"`, `"ipv6"`; at least one uplink of the selection must carry it |
| `policy.input_interface` | any downlink | a downlink, written as its `interface` or `permanent_mac`; forwarded only |
| `policy.source` | any | an address or prefix; forwarded only |
| `policy.destination` | any | an address or prefix |
| `policy.protocol` | any | `"tcp"`, `"udp"`, `"sctp"`, `"icmp"` (IPv4), `"icmpv6"` (IPv6) |
| `policy.destination_port` | any | a port 1–65535 or a range `"A-B"`; only with `tcp`, `udp` or `sctp` |
| `policy.user` | | local only: a user name, or a numeric uid |
| `policy.unit` | | local only: a system service (`NAME.service`, `NAME@INSTANCE.service`) or a slice (`NAME.slice`); see [services and slices](local-policies.md#services-and-slices) |
| `policy.application` | | local only: an application id, as `polywan applications` lists it |
| `policy.launcher` | | local only: a launcher group, 1 to 32 characters among `a-z 0-9 _ -`; programs started with `polywan launch NAME -- PROGRAM` |
| `policy.uplink` | | an uplink name; exactly one of `uplink` and `strategy` |
| `policy.strategy` | | a strategy name |
| `policy.fallback` | `"balance"` | `"balance"`, `"block"`; only with `uplink` |

A local policy has exactly one of `user`, `unit`, `application` and `launcher`; at most 39 policies are local.

A policy sends the new connections that match all of its conditions through its `uplink` or `strategy`: with `scope = "forwarded"` (the default) the connections forwarded from the downlinks, with `scope = "local"` the machine's own, selected by `user`, `unit`, `application` or `launcher`. Within each scope, policies are evaluated in order and the first that matches wins. While the uplink is unhealthy or drained, `fallback = "balance"` sends matching connections to the default stage: an applicable portal-login window first, then a VPN, then balancing over the active set. `fallback = "block"` rejects those connections. Routes of the main table and of overlays longer than `/1` for IPv4 or `/7` for IPv6, such as those to local networks and to a VPN's own networks, take precedence over a policy's choice of line. Policies do precede a VPN's default route, split or not. See [policies](how-it-works.md#policies) and [local policies](local-policies.md).

## Strategies

```toml
# Policies that name "voice" use fibre, then fwa5g while fibre has failed; with neither healthy, their new connections are refused.
[[strategy]]
name = "voice"
tiers = [["fibre"], ["fwa5g"]]
last_resort = "block"
```

| Key | Default | Values |
|---|---|---|
| `strategy.name` | required | 1 to 32 characters among `a-z 0-9 _ -`, unique among strategies |
| `strategy.tiers` | required | a list of tiers, each a non-empty list of uplink names; each uplink at most once |
| `strategy.last_resort` | `"default"` | `"default"`, `"block"`, `"ready"`: what new connections get while no tier has a healthy line |

A strategy ranks lines for the traffic of the policies that name it: the tiers are tried in order, and the lines inside a tier share the traffic by weight. A strategy no policy names is accepted with a warning and installs nothing.

## Overlays

An overlay is a WireGuard or Tailscale VPN that you declare, so that PolyWAN routes into it and keeps its own encrypted packets on the lines; with `routing.overlay_kill_switch`, the traffic meant for it never leaves through the lines outside it. [VPNs and the kill switch](vpns-and-kill-switch.md#overlays) explains both.

```toml
# The WireGuard interface wg0, declared as a VPN that PolyWAN routes into.
[[overlay]]
interface = "wg0"
```

| Key | Default | Values |
|---|---|---|
| `overlay.interface` | required | a WireGuard or Tailscale interface, not an uplink's or a downlink's; at most 16 overlays |
| `overlay.bootstrap_dns` | `false` | lets the router's own DNS queries leave outside the VPN for at most 2 minutes while this overlay starts, at most once in 10 minutes, for a server or control server given by name; needs `firewall.mode = "managed"`; without effect while the kill switch is off; see [servers given by name](vpns-and-kill-switch.md#vpn-servers-and-control-servers-given-by-name) |

## notify

| Key | Default | Values |
|---|---|---|
| `notify.coalesce` | `"30s"` | a duration |
| `notify.hook_user` | `"nobody"` | an existing local user other than UID 0, whose primary group is not GID 0 |
| `notify.email` | absent | see [email](email.md) |
| `notify.email.from` | required | one plain address, `local-part@domain` |
| `notify.email.to` | required | a non-empty list of plain addresses |
| `notify.email.sendmail` | `"/usr/sbin/sendmail"` | absolute path of a sendmail-compatible program, without arguments; owned by root |
| `notify.email.max_per_hour` | `20` | 1 to 10000 |
| `notify.email.events` | see [email](email.md) | a non-empty list of event types |
| `notify.hook` | none | a list of hooks |
| `notify.hook.command` | required | the absolute path of a program, then its arguments |
| `notify.hook.events` | every event type | a non-empty list of event types |
| `notify.hook.timeout` | `"10s"` | greater than zero |

`coalesce` is the time email waits to collect changes into one message. Email, its limits and the supported mail configuration are described in [email](email.md).

### Hooks

```toml
# Run this program for every change of a line's state or of the lines in use, with the event as JSON on its standard input; stop it after 5 s.
[[notify.hook]]
command = ["/usr/local/bin/polywan-to-ntfy", "--topic", "router"]
events = ["path_state_changed", "active_set_changed"]
timeout = "5s"
```

A hook is a program run for every event of the selected types (the types are listed in [events](api.md#get-v1events)); it cannot delay or veto routing changes. It runs:

- without a shell: `command` is the program and its arguments, as written;
- as `notify.hook_user` with that user's primary group, no supplementary groups and no capabilities; the user must be a local account (see [users and groups](api.md#users-and-groups)), looked up again for each event: while it resolves to UID 0 or to primary group GID 0, no hook runs and the status shows the warning `hook_user_invalid`;
- with the event as JSON on standard input and a minimal environment that contains `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `POLYWAN_EVENT` (the event type) and `POLYWAN_OBJECT` (`KIND:NAME`). PolyWAN sets `POLYWAN_UPLINK`, `POLYWAN_FAMILY`, `POLYWAN_OLD`, `POLYWAN_NEW`, `POLYWAN_REASON` and `POLYWAN_CODE` (the finding's code) only when the event has the corresponding field, and sets no other variables; for the test event of `polywan notify-test` it sets only `PATH` and `POLYWAN_EVENT`. Split `POLYWAN_OBJECT` at the first colon because a name can contain one, and in scripts using `set -u`, allow for unset variables as in `${POLYWAN_UPLINK:-}`;
- in a new process group, killed as a whole when `timeout` expires;
- at most 4 at a time; events that find the queue full are dropped and counted (`polywan_events_dropped_total`).

`detection_changed` and `offload_changed` reach hooks damped, as in the log and the event history: at most one event per object every 10 seconds, summing up the changes in between (see [events](api.md#get-v1events)). A hook selected for every type receives them; list the types you want in `events` to leave them out.

Its standard output and error, up to 64 KiB each, and its exit status are logged. Under the packaged unit, a hook runs inside the service's sandbox, which among other things makes the file system read-only, hides home directories and forbids memory that is both writable and executable (runtimes with a just-in-time compiler, such as Node.js and Java, need an exception); [the unit's sandbox](security.md#the-units-sandbox) lists every restriction. [A hook or the mail program fails only under the service](troubleshooting.md#a-hook-or-the-mail-program-fails-only-under-the-service) says how to check whether the sandbox is the cause and what to do. `polywan notify-test` runs every hook once with a test event, inside the sandbox.

## api

| Key | Default | Values |
|---|---|---|
| `api.socket` | `"/run/polywan/api.sock"` | absolute path |
| `api.group` | `"polywan"` | an existing local group |
| `api.status_socket` | `"/run/polywan/status.sock"` | absolute path, distinct from `api.socket`, or `""` to disable it |
| `api.status_group` | absent | an existing local group |

The control socket gives full control of the daemon to the members of `api.group`. The status socket shows the status and the event history, including addresses, gateways and the health of every uplink, **to every local user** unless `status_group` restricts it to a group or `status_socket = ""` disables it. See [who can do what](api.md#who-can-do-what), and, for socket paths outside `/run/polywan`, [changing the unit](installation.md#changing-the-unit).

## metrics

| Key | Default | Values |
|---|---|---|
| `metrics.listen` | absent (disabled) | an address and port, such as `"127.0.0.1:9750"` or `"[::1]:9750"` |

The metrics listener serves Prometheus metrics at `/metrics`, without access control: bind it to a loopback or management address. The metrics are listed in [metrics](api.md#metrics).

## State directory

| Key | Default | Values |
|---|---|---|
| `state_dir` | `"/var/lib/polywan"` | absolute path without `..`, of a directory owned by root, not writable by group or others, as is every directory above it |

`state_dir` is a top-level key: in TOML it must come before the first table of the file. It holds the manifest of what PolyWAN installed, the drain state and the health checkpoint (see [the state directory](how-it-works.md#the-state-directory)). Because `cleanup` runs as root and uses the manifest to decide what to remove and restore, PolyWAN trusts this directory like the configuration file. The state directory and every directory above it must be owned by root and must not be writable by group or others. Startup, reload, online `check-config`, `cleanup` and offline `forget` enforce these requirements. If the state directory does not exist yet, PolyWAN checks the existing directories above its intended location. It cannot change on reload. To move it:

1. Stop the daemon, with `routing.on_shutdown = "keep"` so that routing stays in place.
2. Move the whole directory, keeping its ownership (root), permissions (0700) and contents.
3. Change `state_dir` in the configuration and, under systemd, give the service write access to the new location (the packaged unit only allows `/var/lib/polywan`; see [changing the unit](installation.md#changing-the-unit)).
4. Start the daemon.

No cleanup is needed: the daemon finds its installation and adopts it, and established connections continue if nothing else changed meanwhile.

## Programs that edit the configuration

The file is the only source of the configuration: the API has no operation that changes it. A program that edits it (a desktop companion, a provisioning tool) follows this protocol, so that two cooperating writers never lose each other's changes and PolyWAN applies exactly the file the program wrote:

1. Take the advisory lock `/run/polywan/config.lock` (an exclusive `flock`), shared by every cooperating writer; it is not the daemon's instance lock. Hold it until the reload's result.
2. Read the file and its digest (`polywan check-config --json` prints it, or compute the SHA-256 of the bytes). Change only the keys the program manages, keep the comments, and write policies as `[[policy]]` tables.
3. In the same directory as the file that `/etc/polywan/config.toml` resolves to, create a new file owned by root and not writable by group or others. Write the candidate to this file and flush it to disk. If the configuration path is a symbolic link, keep the link and replace its target in step 5.
4. Validate it with `polywan check-config --config CANDIDATE`.
5. Rename the candidate over the file only if the file's digest is still the one read in step 2, then flush the directory.
6. Run `polywan reload --if-digest DIGEST --json` with the candidate's digest: the daemon refuses the reload, before doing anything, when the file it reads has another digest (`digest_mismatch`), so that it never applies a file the program did not write.
7. Show the result as applied, partially applied, rejected or unknown; never roll back blindly over the file, which someone may have edited since.

The protocol does not protect against editors that do not take the lock.
