# Configuration reference

PolyWAN reads one TOML file, `/etc/polywan/config.toml` by default (`--config PATH` selects another). The packages install a commented example as `/usr/share/doc/polywan/examples/config.toml`, and `polywan generate-config` prints the same text. The [recipes](recipes/) show complete configurations for common setups. 1.x YAML configurations are not read: a 2.0 configuration is written anew from the example.

- The file and every directory above it must be owned by root and not writable by group or others; otherwise the daemon refuses to start. The same applies to `firewall.nft_path` and `notify.email.sendmail`, and to the targets of symbolic links on the way.
- Unknown keys are errors, reported with the file, line and key, as are invalid values: `polywan check-config` reports every problem at once, and `polywan check-config --offline` checks the file alone, without looking at the system.
- Durations are strings of one or more numbers with a unit, `ms`, `s`, `m` or `h`: `"500ms"`, `"5s"`, `"1m30s"`.
- The file has no version key.

## Reloading

`systemctl reload polywan` (or `polywan reload`, or SIGHUP) applies a changed file without a restart. The new configuration is validated completely first; if anything is wrong, the running configuration is kept and a `reload_failed` event is emitted. A valid configuration is applied as a set of differences: uplinks whose settings did not change keep their connections, and their probes keep running.

Every key can change on reload except:

- the **structural settings** `routing.fwmark_mask`, `routing.table_base`, `routing.rule_priority_base`, `routing.route_protocol` and `firewall.mode`: they define the objects PolyWAN owns, and are recorded in the state directory. To change one, stop the daemon, run `polywan cleanup` (which removes everything with the recorded settings), change the file and start again. This interrupts routing through PolyWAN, and established connections break.
- `state_dir`: see [state directory](#state-directory).

`polywan check-config --config PATH` validates a candidate file as completely as the next reload would, without changing anything: it allocates no number, writes nothing in the state directory and touches neither the kernel nor systemd. With `--json` it prints one object: `result` (`"accepted"` or `"rejected"`), `digest` (the SHA-256 of the bytes it read) and `findings`, each with its `code`, `severity` (`error`, `warning` or `info`), `object`, `summary`, `detail` and, where they apply, `file`, `line` and `key`. It exits with status 1 when a finding is an error.

### Programs that edit the configuration

The file is the only source of the configuration: the API has no operation that changes it. A program that edits it (a desktop companion, a provisioning tool) follows this protocol, so that two cooperating writers never lose each other's changes and PolyWAN applies exactly the file the program wrote:

1. Take the advisory lock `/run/polywan/config.lock` (an exclusive `flock`), shared by every cooperating writer; it is not the daemon's instance lock. Hold it until the reload's result.
2. Read the file and its digest (`polywan check-config --json` prints it, or compute the SHA-256 of the bytes). Change only the keys the program manages, keep the comments, and write policies as `[[policy]]` tables.
3. Write the candidate into a new file in the same directory as the file `/etc/polywan/config.toml` resolves to (when the default path is a symbolic link, the link is kept and its target is replaced), owned by root and not writable by group or others, and flush it to disk.
4. Validate it with `polywan check-config --config CANDIDATE`.
5. Rename the candidate over the file only if the file's digest is still the one read in step 2, then flush the directory.
6. Run `polywan reload --if-digest DIGEST --json` with the candidate's digest: the daemon refuses the reload, before doing anything, when the file it reads has another digest (`digest_mismatch`), so that it never applies a file the program did not write.
7. Show the result as applied, partially applied, rejected or unknown; never roll back blindly over the file, which someone may have edited since.

The protocol does not protect against editors that do not take the lock.

Changes of the API sockets and of the metrics listener are prepared before the new configuration is accepted (a socket that cannot be created rejects the reload) and close the connections of the endpoints they change. For changes of the control socket, restart instead of reloading (see [API](api.md#reload)).

## A minimal configuration

```toml
# The LAN, whose traffic goes out through the uplinks.
[[downlink]]
interface = "lan0"

# The main line.
[[uplink]]
name = "fiber"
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

How the tables nest: each `[[uplink]]` (double brackets) starts a new uplink, and the `[uplink.ipv4]` (single brackets) that follows it belongs to that uplink, the one just started. That is why every uplink has its own `[uplink.ipv4]`, and `[uplink.ipv6]` when it carries IPv6: the table enables that family on the uplink and holds its settings. `[uplink.health]` belongs to the uplink just started in the same way. `[[downlink]]` and `[[policy]]` repeat like `[[uplink]]`, once per downlink or policy.

## routing

| Key | Default | Values |
|---|---|---|
| `routing.all_down_policy` | `"ready"` | `"ready"`, `"keep"` |
| `routing.discovery_tables` | `["main"]` | table names `"main"`, `"default"` or numbers; not in PolyWAN's range |
| `routing.manage_sysctls` | `true` | |
| `routing.reconcile_interval` | `"60s"` | 10 s to 1 h |
| `routing.on_shutdown` | `"keep"` | `"keep"`, `"cleanup"` |
| `routing.table_base` | `1000` | 1 to 4294967103, the 192 tables from it excluding 253–255; structural |
| `routing.rule_priority_base` | `1000` | 1 to 31800 (the 700 priorities from it end below 32500, where the kill switch's rules for a family no line enables begin); structural |
| `routing.route_protocol` | `249` | 5 to 255; structural |
| `routing.fwmark_mask` | `0xff000000` | exactly 8 contiguous bits; structural; disjoint from `0x00ff0000` with a Tailscale overlay |
| `routing.arp_interfaces` | `"uplinks"` | `"uplinks"`, `"all"`: where the ARP settings are written, on each uplink interface or through `net.ipv4.conf.all` |
| `routing.multipath_hash` | `"addresses"` | `"addresses"`, `"layer4"`: what spreads new connections over the members of a multipath route |
| `routing.flow_offload` | `"auto"` | `"auto"`, `"on"`, `"off"`; `"on"` needs `firewall.mode = "managed"` |
| `routing.udp_recovery` | `true` | ends the forwarded UDP flows of a failed line so that they resume through another |
| `routing.overlay_kill_switch` | `false` | needs at least one `[[overlay]]` |
| `routing.overlay_kill_switch_allow_local_network` | `false` | lets the kill switch pass traffic to the private local networks of the lines, never DNS; needs `firewall.mode = "managed"`; see [the local network](how-it-works.md#the-local-network) |

`all_down_policy` decides what happens when no candidate uplink of a family passes its health checks: `"ready"` uses the uplinks of the best priority group that are ready anyway (if every check fails at once, the probes may be the problem), `"keep"` keeps the previous active set, restricted to the uplinks still ready. See [the active set](how-it-works.md#the-active-set).

`discovery_tables` lists the routing tables where PolyWAN looks for each uplink's default route, to discover its gateway: by default the main table, where DHCP clients, Router Advertisements and network managers put them. Add a table if your network manager installs the uplinks' default routes elsewhere; PolyWAN only reads them.

`manage_sysctls` lets PolyWAN set forwarding, the multipath hash policy and the per-interface reverse-path, mark and link-down settings it needs (see [system settings](how-it-works.md#system-settings)). With `false`, PolyWAN changes none of them and warns at startup about every value that differs from what it needs.

`reconcile_interval` is the period of the full comparison of PolyWAN's rules, routes and nftables table with what they should be, which also repairs a removed nftables table and looks for flowtables.

`on_shutdown = "keep"` leaves routing in place when the daemon stops, so that a restart or an upgrade causes no outage; `"cleanup"` removes everything at every stop, which interrupts routing through PolyWAN.

`table_base`, `rule_priority_base`, `route_protocol` and `fwmark_mask` only need changing when another tool already uses the same tables, rule priorities, routing protocol number or mark bits. PolyWAN refuses to start when it finds rules or routes of another tool in its ranges. Rules of other tools with a priority between 1 and `rule_priority_base` come before PolyWAN's, and PolyWAN's guarantees do not cover the traffic they match; startup and `check-config` list them. Nothing else may write the 8 mark bits of `fwmark_mask`, in packet or connection marks.

## firewall

| Key | Default | Values |
|---|---|---|
| `firewall.mode` | `"managed"` | `"managed"`, `"external"`; structural |
| `firewall.nat_priority` | `100` | −149 to 400 |
| `firewall.nft_path` | `"/usr/sbin/nft"` | absolute path, owned by root and not writable by others; a wrapper script ends with `exec nft "$@"`, and in any case lets `nft` exit before it returns (flow offload relies on it: the end of `nft` is when Linux has destroyed a removed flowtable) |

In `managed` mode PolyWAN installs and maintains the nftables table `inet polywan`. In `external` mode it never changes nftables: you load the output of `polywan export-nft` yourself, and again after every change of the configuration that changes it; PolyWAN reports a loaded table whose numbers or policies differ from the configuration as `external_ruleset_mismatch`. PolyWAN still runs `nft` in both modes, to read the ruleset for its checks. See [the nftables table](how-it-works.md#the-nftables-table).

`nat_priority` is the priority of PolyWAN's source NAT chain in the postrouting hook; it must come after the marking chain at −150. Source NAT chains of all tables at that hook run in order of priority, the lowest first (chains of equal priority in an order that depends on when they were registered), and the first one that translates a connection decides its address for the connection's whole life: a NAT rule of your own ruleset at a priority below `nat_priority` takes precedence over PolyWAN's, and one above it applies only to connections PolyWAN does not translate.

## Downlinks

```toml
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

A configuration without `[[downlink]]` is in **host mode**: PolyWAN routes only the machine's own connections (a laptop, a desktop, a server) and never changes IP forwarding. Every policy is then a local one (`scope = "local"`); a forwarded policy is refused, since it could match nothing, and `nat` is not set on the uplinks (IPv6 needs none). `flow_offload` and `udp_recovery` have no effect: `polywan status` shows flow offload inactive with the reason, and `flow_offload = "on"` gets a warning.

Containers and virtual machines on the machine reach the internet through bridges whose traffic their engine or hypervisor forwards and translates. In host mode PolyWAN routes that traffic like the machine's own: it is balanced over the lines, keeps the line it started on, and is kept off the lines by the kill switch. This works when the engine's or hypervisor's NAT covers the line or VPN the traffic leaves through, or when the VPN routes the bridge's network. To write forwarded policies for a bridge, to let PolyWAN translate its traffic, or for UDP recovery and flow offload of its flows, declare the bridge as a `[[downlink]]`, which takes the configuration out of host mode. Bridges that an engine re-creates under changing names (Docker Compose's `br-…`) cannot be declared by name.

## Uplinks

```toml
[[uplink]]
name = "fiber"
description = "Fiber 1 Gbps (provider A)"
interface = "wan0"
priority = 1
weight = 10

[uplink.ipv4]
nat = "masquerade"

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
| `uplink.priority` | none | 1 to 1000; lower numbers are preferred; absent: never used for new connections |
| `uplink.weight` | `1` | 1 to 256 |
| `uplink.ipv4`, `uplink.ipv6` | absent | a table per family the uplink carries; at least one |
| `uplink.health` | absent | overrides of the [health](#health) settings for this uplink |

`polywan interfaces` lists the machine's network devices with the line that identifies each one, `permanent_mac = "…"` when the device has a permanent hardware address of its own, `interface = "…"` otherwise, and says which devices change their address (Wi-Fi adapters that randomise it per network); see [interfaces](api.md#interfaces). The same holds for downlinks.

**Identity.** The `name` identifies the uplink for good. PolyWAN gives each uplink a number of its own (its id, stored in the marks of its connections) and records it in its state directory: new uplinks are numbered in the order of their blocks, and reordering the blocks never changes a number. When an uplink is removed from the configuration, its id stays reserved, because connections that still carry it are rejected rather than routed elsewhere; it comes back if the uplink returns under the same name, and `polywan forget uplink NAME` releases it (see [forget](api.md#forget)). Renaming an uplink is removing it and adding a new one with another id. Changing its `interface`, `priority`, `weight` or family tables is a normal reload.

**Priority and weight.** New connections use the healthy uplinks of the best priority group, spread by weight: with weights 10 and 3, about 10 of every 13 new connections go to the first. Weights split connections, not traffic: one large download stays on the uplink it started on. An uplink without `priority` is never used for new outgoing connections, but inbound connections, its probes, policies that name it and traffic of the router bound to its address keep working: use it for an uplink reserved to inbound services or to policies.

### uplink.ipv4 and uplink.ipv6

| Key | Default | Values |
|---|---|---|
| `uplink.ipv4.source`, `uplink.ipv6.source` | `"auto"` | `"auto"` or an address of the family |
| `uplink.ipv4.gateway`, `uplink.ipv6.gateway` | `"auto"` | `"auto"` or an address of the family |
| `uplink.ipv4.gateway_onlink`, `uplink.ipv6.gateway_onlink` | `false` | only with a static `gateway` |
| `uplink.ipv4.nat`, `uplink.ipv6.nat` | IPv4: `"masquerade"`; IPv6: required | `"masquerade"`, `"snat"`, `"none"` |

An empty `[uplink.ipv4]` table enables IPv4 with every default; IPv6 always needs `nat`.

`source = "auto"` uses one of the interface's global addresses, preferring permanent over dynamic and primary over secondary addresses. The virtual address an IPsec client such as strongSwan installs on the line (a single permanent address outside the line's networks) is chosen only when the line has no address of its own. A static `source` must be present on the router; the path is ready only while it is. It may belong to another interface: an IPv6 provider that gives only a delegated prefix, and no address on the uplink, works with a static `source` taken from that prefix on the LAN interface and `nat = "snat"`. Two uplinks cannot share a static source.

`gateway = "auto"` takes the next hop from the uplink's default route in `routing.discovery_tables`; IPv4 point-to-point interfaces (PPP) need none. An IPv6 gateway is normally the link-local address of the provider's router, learnt from Router Advertisements. A static `gateway` must be inside a network connected to the interface, unless `gateway_onlink = true` declares it reachable on the link anyway.

`nat` chooses the translation of traffic from the downlinks leaving through this uplink: `"masquerade"` to the uplink's current address, `"snat"` to the static `source` (required), `"none"` for routed setups. For IPv6 it must be chosen explicitly:

- `"none"` keeps end-to-end addressing, but with several providers it works only if every provider routes your LAN prefix, which is rare: a connection that leaves through one provider with a source address of another provider's prefix is usually dropped by the provider's filtering.
- `"masquerade"` with a unique local (ULA) prefix on the LAN gives transparent failover, like IPv4, at the cost of end-to-end addressing.

Traffic that the kernel sends into an IPsec tunnel before the translation is never translated: a site-to-site tunnel whose policies name your LAN's addresses keeps working with `"masquerade"` or `"snat"`, without an exception of your own. Tunnels whose policies name the uplink's own address are translated first, as usual. Connections opened before the tunnel came up were translated at their first packet and keep leaving unprotected, translated, until they end: once the tunnel is up, delete them so that they reconnect through it, for example with `conntrack -D -d 10.20.0.0/16` for the remote network (strongSwan can run that in its `updown` script).

If you also translate traffic on the uplink interfaces in your own nftables tables, the first NAT chain that matches decides: set `nat = "none"` on those paths. `check-config` warns when it finds source NAT in other tables that can translate traffic from the downlinks leaving through an uplink.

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

Every `interval`, each ready path runs a round: all its targets are probed at once, each with up to `attempts` attempts of `timeout` each. A target is reachable if one attempt got a reply; the round passes if at least `required_reachable` targets were reachable. A path goes down after `fall` failed rounds in a row and up again after `rise` passed rounds in a row. With the defaults, a silent failure of a line in use is detected within `interval + (fall − 1) × (F + 0.1 s) + timeout × attempts`, where F is `max(timeout × attempts, 1 s)` (the fast rounds that follow a failed round, see [health checks](how-it-works.md#health-checks)), 9.1 seconds; carrier loss within a second, without probes.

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

`max_loss`, `max_rtt` and `max_jitter` make a round fail, as `degraded`, when the link answers but badly. They are evaluated at the end of each round over the samples of the last `quality_window` rounds (every attempt that got a reply or timed out is a sample): the loss ratio over all samples, the median round-trip time of the replies, and the jitter, the median of the differences between consecutive round-trip times of the same target. The loss gate needs at least `quality_min_samples` samples, the round-trip and jitter gates at least 5 replies or 5 differences; until then they do not fail a round. With `max_loss` set, `quality_min_samples` must not exceed the number of targets times `quality_window`, or the loss gate could never be evaluated; without it the value is not used.

Because old samples stay in the window, a path taken down by a gate comes back only after `rise` passed rounds **and** once the window no longer violates the gate: recovery takes at least `rise` rounds and can take up to the whole window. The window counts rounds whatever their cadence: the statistics of a standby line span about `quality_window × standby_interval` (six minutes with the defaults), and the fast rounds after a failure fill the window faster.

The statistics (loss, round-trip time, jitter) are computed and shown by `polywan status` and the metrics with or without gates. Without gates, a round ends as soon as its outcome is certain, so attempts still running then are not counted: the statistics describe completed attempts only, and favour faster targets. With gates enabled on a path, every attempt runs to its reply or its timeout, so that the samples are not biased.

## Policies

```toml
[[policy]]
name = "smtp-via-fiber"
family = "ipv4"
source = "192.168.1.25/32"
protocol = "tcp"
destination_port = 25
uplink = "fiber"
fallback = "block"
```

| Key | Default | Values |
|---|---|---|
| `policy.name` | required | unique |
| `policy.scope` | `"forwarded"` | `"forwarded"`: connections forwarded from downlinks; `"local"`: the machine's own connections |
| `policy.family` | both, or the family the selectors imply | `"ipv4"`, `"ipv6"`; at least one uplink of the selection must carry it |
| `policy.input_interface` | any downlink | a downlink, written as its `interface` or `permanent_mac`; forwarded only |
| `policy.source` | any | an address or prefix; forwarded only |
| `policy.destination` | any | an address or prefix |
| `policy.protocol` | any | `"tcp"`, `"udp"`, `"sctp"`, `"icmp"` (IPv4), `"icmpv6"` (IPv6) |
| `policy.destination_port` | any | a port 1–65535 or a range `"A-B"`; only with `tcp`, `udp` or `sctp` |
| `policy.user` | | local only: a user name, or a numeric uid |
| `policy.unit` | | local only: a system service (`NAME.service`, `NAME@INSTANCE.service`) or a slice (`NAME.slice`); see [services and slices](how-it-works.md#services-and-slices) |
| `policy.application` | | local only: an application id, as `polywan applications` lists it |
| `policy.launcher` | | local only: a launcher group, 1 to 32 characters among `a-z 0-9 _ -`; programs started with `polywan launch NAME -- PROGRAM` |
| `policy.uplink` | | an uplink name; exactly one of `uplink` and `strategy` |
| `policy.strategy` | | a strategy name |
| `policy.fallback` | `"balance"` | `"balance"`, `"block"`; only with `uplink` |

A local policy has exactly one of `user`, `unit`, `application` and `launcher`; at most 39 policies are local.

A policy sends new forwarded connections that match all of its conditions through `uplink`; policies are evaluated in order, and the first that matches wins. While the uplink is not healthy or is drained, `fallback = "balance"` spreads the matching connections over the active set and `"block"` rejects them. Policies do not apply to traffic of the router itself, nor to destinations routed by the main table (local networks, VPNs). See [policies](how-it-works.md#policies).

## Strategies

```toml
[[strategy]]
name = "voice"
tiers = [["fiber"], ["fwa5g"]]
last_resort = "block"
```

| Key | Default | Values |
|---|---|---|
| `strategy.name` | required | 1 to 32 characters among `a-z 0-9 _ -`, unique among strategies |
| `strategy.tiers` | required | a list of tiers, each a non-empty list of uplink names; each uplink at most once |
| `strategy.last_resort` | `"default"` | `"default"`, `"block"`, `"ready"`: what new connections get while no tier has a healthy line |

A strategy ranks lines for the traffic of the policies that name it: the tiers are tried in order, and the lines inside a tier share the traffic by weight. A strategy no policy names is accepted with a warning and installs nothing.

## Overlays

```toml
[[overlay]]
interface = "wg0"
```

| Key | Default | Values |
|---|---|---|
| `overlay.interface` | required | a WireGuard or Tailscale interface, not an uplink's or a downlink's; at most 16 overlays |
| `overlay.bootstrap_dns` | `false` | lets the router's own DNS queries leave outside the VPN for at most 2 minutes while this overlay starts, at most once in 10 minutes, for a server or control server given by name; needs `firewall.mode = "managed"`; without effect while the kill switch is off; see [servers given by name](how-it-works.md#vpn-servers-and-control-servers-given-by-name) |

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
[[notify.hook]]
command = ["/usr/local/bin/polywan-to-ntfy", "--topic", "router"]
events = ["path_state_changed", "active_set_changed"]
timeout = "5s"
```

A hook is a program run for every event of the selected types (the types are listed in [events](api.md#get-v1events)); it cannot delay or veto routing changes. It runs:

- without a shell: `command` is the program and its arguments, as written;
- as `notify.hook_user` with that user's primary group, no supplementary groups and no capabilities; the user must be a local account (see [users and groups](api.md#users-and-groups)), looked up again for each event: while it resolves to UID 0 or to primary group GID 0, no hook runs and the status shows the warning `hook_user_invalid`;
- with the event as JSON on standard input, and in the environment `POLYWAN_EVENT` (the type), `POLYWAN_OBJECT` (`KIND:NAME`, split it at the first colon: a name can contain one), and `POLYWAN_UPLINK`, `POLYWAN_FAMILY`, `POLYWAN_OLD`, `POLYWAN_NEW`, `POLYWAN_REASON` and `POLYWAN_CODE` (the finding's code) each only when the event has that field, plus `PATH=/usr/sbin:/usr/bin:/sbin:/bin`; nothing else (a script that runs with `set -u` tests a variable before using it: `${POLYWAN_UPLINK:-}`);
- in a new process group, killed as a whole when `timeout` expires;
- at most 4 at a time; events that find the queue full are dropped and counted (`polywan_events_dropped_total`).

`detection_changed` and `offload_changed` reach hooks damped, as in the log and the event history: at most one event per object every 10 seconds, summing up the changes in between (see [events](api.md#get-v1events)). A hook selected for every type receives them; list the types you want in `events` to leave them out.

Its standard output and error, up to 64 KiB each, and its exit status are logged. Under the packaged unit, a hook runs inside the service's sandbox: the file system is read-only except for PolyWAN's own directories, home directories are hidden, `/tmp` is private, only pseudo devices such as `/dev/null` can be opened, only IPv4, IPv6, Unix and netlink sockets can be created, no namespaces can be created, memory cannot be both writable and executable (runtimes with a just-in-time compiler, such as Node.js and Java, need an exception), and the files it creates are readable by their owner alone. [A hook or the mail program fails only under the service](troubleshooting.md#a-hook-or-the-mail-program-fails-only-under-the-service) says how to check whether the sandbox is the cause and what to do. `polywan notify-test` runs every hook once with a test event, inside the sandbox.

## api

| Key | Default | Values |
|---|---|---|
| `api.socket` | `"/run/polywan/api.sock"` | absolute path |
| `api.group` | `"polywan"` | an existing local group |
| `api.status_socket` | `"/run/polywan/status.sock"` | absolute path, distinct from `api.socket`, or `""` to disable it |
| `api.status_group` | absent | an existing local group |

The control socket gives full control of the daemon to the members of `api.group`. The status socket shows the status and the event history, including addresses, gateways and the health of every uplink, **to every local user** unless `status_group` restricts it to a group or `status_socket = ""` disables it. See [who can do what](api.md#who-can-do-what), and, for socket paths outside `/run/polywan`, [installation](installation.md).

## metrics

| Key | Default | Values |
|---|---|---|
| `metrics.listen` | absent (disabled) | an address and port, such as `"127.0.0.1:9750"` or `"[::1]:9750"` |

The endpoint serves Prometheus metrics at `/metrics`, without access control: bind it to a loopback or management address. The metrics are listed in [metrics](api.md#metrics).

## State directory

| Key | Default | Values |
|---|---|---|
| `state_dir` | `"/var/lib/polywan"` | absolute path without `..`, of a directory owned by root, not writable by group or others, as is every directory above it |

`state_dir` is a top-level key: in TOML it must come before the first table of the file. It holds the manifest of what PolyWAN installed, the drain state and the health checkpoint (see [the state directory](how-it-works.md#the-state-directory)). Because `cleanup` removes and restores, as root, what the manifest records, the directory is trusted like the configuration: when it, or a directory above it, is not owned by root or is writable by group or others, startup, reload, online `check-config`, `cleanup` and offline `forget` refuse it; a directory that does not exist yet is checked through the one that will hold it. It cannot change on reload. To move it:

1. Stop the daemon, with `routing.on_shutdown = "keep"` so that routing stays in place.
2. Move the whole directory, keeping its ownership (root), permissions (0700) and contents.
3. Change `state_dir` in the configuration and, under systemd, give the service write access to the new location (the packaged unit only allows `/var/lib/polywan`; see [installation](installation.md)).
4. Start the daemon.

No cleanup is needed: the daemon finds its installation and adopts it, and established connections continue if nothing else changed meanwhile.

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

`flow_offload` chooses PolyWAN's own software flow offload, which forwards the packets of established connections between the downlinks and the uplinks through a shortcut that saves processor time; [how it works](how-it-works.md#flow-offload) explains what it accelerates and what it changes.

- `"auto"` (the default) accelerates where it can, and suspends the acceleration by itself, with a warning, while it detects something incompatible (the causes are in [troubleshooting](troubleshooting.md#flow-offload-is-suspended)) and during storms of route or ruleset changes; it resumes by itself once the cause is gone.
- `"on"` accelerates also where `"auto"` would suspend on a finding that PolyWAN cannot confirm, or on a storm: use it only after checking that the rules it warns about do not need every packet of established connections. What PolyWAN can confirm keeps offload off in every mode: NFQUEUE rules reached by established forwarded traffic, filtering of the bridge family on a listed bridge, conntrack zones other than the default, and another program's flowtable over a configured interface.
- `"off"` never accelerates.

Offload needs `firewall.mode = "managed"` (in external mode `"auto"` stays off with a note in the status, and `"on"` is refused), at least one `[[downlink]]` (in host mode there is nothing to accelerate, and `"on"` gives the warning `flow_offload_ignored`), and a kernel that has the fixes it relies on: 6.1.56 or later within 6.1, 6.5.6 or later within 6.5, or any release from 6.6 (see [limits and compatibility](limits.md#flow-offload)). `offload = false` on an `[[uplink]]` or a `[[downlink]]` keeps that interface's traffic on the normal path; which interfaces can be accelerated is in [how it works](how-it-works.md#interfaces-that-can-be-accelerated).

**Flowtables of other programs** must not offload traffic between downlinks and uplinks: packets they offload skip PolyWAN's marking and the retirements that keep accelerated connections on the current routing, and PolyWAN's guarantees do not hold for them. Startup, reload and `check-config` refuse a flowtable of another program whose devices name a configured uplink or downlink, whatever its flags, and a running daemon that finds one reports the status `degraded` (`foreign_flowtable`); while one is there, PolyWAN's own offload stays off. A flowtable listing a device below a configured interface (a bridge's port, the device below a VLAN, a PPPoE line's Ethernet device) is refused and reported the same way; below a bond, or a PPP line PolyWAN cannot identify, it is just as forbidden but not detected. See [living with your own ruleset](how-it-works.md#living-with-your-own-ruleset).
