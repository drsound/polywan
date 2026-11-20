# How PolyWAN works

This page explains what PolyWAN does to a Linux router, so that an administrator can predict its behaviour, read what it installs and integrate it with the rest of the system. The contract the code is built and tested against is [SPEC.md](../SPEC.md); this page describes the behaviour it specifies.

## The picture

A router has two kinds of interfaces that PolyWAN cares about:

- **Uplinks**, each connected to an internet provider: a fibre line, a 5G or Starlink router, a PPPoE link, an LTE stick. Each has a `name`, and PolyWAN gives it a stable number, its id (1 to 63).
- **Downlinks**, connected to internal networks: a LAN, a DMZ, a VLAN for guests.

Everything is tracked per **path**, an (uplink, family) pair: IPv4 and IPv6 are independent, so an uplink can be healthy for IPv4 and failed for IPv6. A path is **ready** when its interface is up with carrier and has a usable source address and next hop; it is **healthy** (`up`) when its probes pass. A **selection** decides, for each family, which paths new connections use: an ordered list of tiers of uplinks, of which the healthy ones of the first tier that has any are used. The selection built from the uplinks' `priority` values is the **default strategy**, and its selected paths are the **active set**: the paths that new outgoing connections are spread over when no policy claims them.

PolyWAN does not configure interfaces, addresses or DHCP, PPP or Router Advertisement clients: that remains the job of systemd-networkd, NetworkManager, ifupdown, pppd and the kernel. It observes them through netlink and builds its routing on what they configured.

## New connections, established connections, inbound connections

The idea is the one of Fault Tolerant Router 1.x: the kernel's multipath routing chooses an uplink for each new outgoing connection, and connection marks keep every connection on the uplink it started on.

**New outgoing connections** from the downlinks (and from the router itself, see [traffic of the router](#traffic-of-the-router-itself)) that no policy claims go through the **default stage**: first a VPN, if one applies (a declared overlay or a VPN default of the main table, see [the main bypass](#the-main-bypass); this page only follows the case without one), and otherwise the **balancing table**, which holds one multipath default route over the active set, each member with its uplink's `weight`. The kernel chooses a member by hashing the connection's source and destination addresses (`routing.multipath_hash = "addresses"`, the default; `"layer4"` also hashes protocol and ports, see [system settings](#system-settings)). This is not round-robin, as the 1.x README described: weights split address pairs statistically, over many of them; all connections between the same two addresses go the same way while the active set does not change; and a client that reaches many servers is spread over the uplinks. Just before the first packet leaves, in nftables' postrouting hook, PolyWAN writes the id of the uplink it actually left through into the connection's conntrack mark.

**Established connections**: for every later packet, in both directions, PolyWAN copies the uplink id from the conntrack mark into the packet mark before routing (prerouting for forwarded traffic, output for the router's own). A routing rule per uplink sends packets carrying that mark to the uplink's **path table**, whose only route goes through that uplink. A connection therefore stays on its uplink for its whole life, whatever happens later to health, weights, selections or drain.

**Inbound connections**: a new connection that arrives on an uplink, to a port forwarded to a LAN host or to a service of the router, gets that uplink's id in its conntrack mark on arrival. Its replies, from the LAN host after DNAT or from the router itself, are routed back through the same uplink, also when that uplink is not in the active set or is drained, as long as it is ready.

The path of a forwarded packet, leaving out the main bypass, policies and VPN stages (described below), with the rule priorities of the default bases:

```mermaid
flowchart LR
    A[packet from a downlink] --> B{does its connection<br/>have an uplink id?}
    B -- "yes, N" --> C[prerouting copies N<br/>into the packet mark]
    C --> D[rule 1200 + N:<br/>path table of uplink N]
    B -- no --> E[rule 1602:<br/>balancing table]
    E --> F[the multipath route<br/>hashes it to uplink N]
    F --> G[postrouting stores N<br/>in the conntrack mark]
    D --> H[leaves through uplink N]
    G --> H
```

If the uplink of an established connection stops being ready (carrier lost, address gone) or is removed from the configuration, its packets are rejected with ICMP unreachable rather than moved to another uplink: another uplink would change the source address after NAT, and the server would not recognise the connection anyway. Connections on a failed uplink generally break and are re-established by the client, as new connections, on another uplink.

## Routing tables and rules

PolyWAN installs its own routing tables and policy routing rules, separately for each family it manages (a family is managed when at least one uplink enables it: an IPv4-only installation installs nothing for IPv6 routing). The tables are numbered from `table_base` (default 1000, written T below) and the rule priorities from `rule_priority_base` (default 1000, written B); PolyWAN owns T to T + 191 and B to B + 699, and, with the kill switch on, the priorities 32500 to 32503 in a family no line enables (see [families no line enables](#families-no-line-enables)). The numbers below are those of the defaults. `id` is the uplink's number (1 to 63) and `s` the number of a selection (1 to 31); both are allocated by PolyWAN and shown by `polywan status --details`.

| Table | Holds a default route through | When |
|---|---|---|
| T (1000) | the active set (multipath, by weight) | the active set is not empty |
| T + id (1000 + id) | uplink `id` | the path is ready, healthy or not |
| T + 64 + s (1064 + s) | the selected members of selection `s` (multipath, by weight) | the selection has selected members in the family |
| T + 96 (1096) | the portal uplink | during a portal-login window, while that path is ready |
| T + 97 (1097) | the VPN default: copies of the main table's routes through a VPN-type interface | the kill switch is off and the family has a VPN default |

The tables from T + 98 are reserved. The path tables of ids that belong to overlays stay empty: an overlay's routes stay in the table of its own tool, which PolyWAN reads and never changes.

The rules, in the order the kernel evaluates them (the lowest priority first):

| Priority | Matches | Does |
|---|---|---|
| 1000 + id | probe packets of uplink `id` | look up table 1000 + id |
| 1064 | probe packets that found no route above | reject (unreachable) |
| 1100 | everything | look up `main`, bypassing every route longer than /1 (/7 for IPv6): the [main bypass](#the-main-bypass) |
| 1101 to 1199 | VPN overlays: the escape for the overlays' own encrypted traffic, the foreign-mark pair, and the overlay bypass (one rule per overlay) | see [the main bypass](#the-main-bypass); the range ends at the landing 1199 |
| 1200 + id | connections pinned to uplink `id` (or to an overlay) | look up table 1000 + id (or the overlay's table) |
| 1264 | the overlays' own encrypted traffic (the transport) pinned to a line that found no route above | jump to 1578 (default stage): the tunnel continues through another line |
| 1265 | pinned connections that found no route above (uplink not ready, id no longer configured, any other id) | reject |
| 1300 + id | traffic the router originates (`iif lo`) from an address of uplink `id` | look up table 1000 + id |
| 1364 | the overlays' transport that no source rule answered (its address's line without a route, or no uplink address) | jump to 1578 (default stage) |
| 1365 | the same, for any other traffic from an uplink address that found no route above | reject (source guard) |
| 1400 + s | new forwarded connections of selection `s`, falling through or terminal | look up table 1064 + s |
| 1464 | terminal selections that found no route, and unused selection values | reject (terminal guard) |
| 1465 | falling-through selections that found no route | jump to the landing 1578 (default stage) |
| 1466 | lookups constrained to an uplink's interface (`oif`) | look up `main` |
| 1467, 1468 | transports of overlays skip the local policies; a transition guard that exists only while local policy rules are being replaced | jump to 1578; reject |
| 1500 + 2k | new connections of the router that match local policy k | look up table 1064 + s of its selection |
| 1501 + 2k | the same, when that selection has no route | jump to 1578 (falling through) or reject (terminal) |
| 1578 | everything | landing of the default stage (does nothing) |
| 1579 | everything | look up table 1096: the portal-login window |
| 1580 to 1599 | the escape of the overlays' own encrypted traffic (1580), the foreign-mark pair (1581, 1582, landing 1583), and the default of overlay i (1584 + i, a lookup in its table) | jump past the VPN stages, or look up the overlay's table |
| 1600 | everything | look up table 1097: the VPN default |
| 1601 | everything | landing of the escapes (does nothing) |
| 1602 | everything | look up table 1000: balancing |
| 1699 | everything that got this far | reject (final guard) |

Some rules are `goto` jumps to a rule that does nothing (`nop`) and only marks a landing place: 1104, 1199, 1578, 1583 and 1601. They let a class of traffic skip a group of rules, for example the overlays' own encrypted traffic, which must leave through the uplinks and never enter a tunnel. A jump is installed only after its landing exists, and PolyWAN repairs the landings like every other rule.

The six rules at 1265 are one guard: together they match every non-zero uplink or overlay id, including ids that are unused or retired, so that a connection carrying an id with no route is rejected instead of being routed somewhere else. The probe rules and the pinned and source rules precede the selection and local policy rules, so that probes, established connections and traffic bound to an uplink's address are never reclassified by a policy: policies decide only new connections.

Each PolyWAN table, except the VPN default table, holds at most one route, a default route with metric 100. A lookup that finds no route in a table continues with the next rule, and ends at the reject rule of its class or at the final one at 1699, so that nothing PolyWAN handles can leak to a table it does not own. You can see all of it with `ip rule show`, `ip -6 rule show` and `ip route show table 1001`; every rule and route carries the routing protocol `route_protocol` (default 249), which is how PolyWAN recognises its own objects.

Changes at runtime (health, drain, selections, addresses, gateways, the portal-login window, the VPN default) only replace or delete routes and add or remove the source rules at 1300 + id and their guards at 1365; the rules for interface-bound lookups at 1466 follow the current name of each uplink's interface; all other rules depend only on the configuration.

### The main bypass

The rule at 1100 looks up the main table but ignores its short routes: it uses only the routes longer than /1 for IPv4 and longer than /7 for IPv6 (`suppress_prefixlength 1`, respectively `7`), whatever their interface. Every destination covered by such a route is therefore routed as the operating system intends, before any PolyWAN mark is consulted: connected networks, downlinks, static routes, VPN routes, routes pushed by DHCP option 121. This keeps internal and VPN traffic working, and it is why routes towards the downlinks and other internal networks must be in the main table: a downlink address configured with `noprefixroute`, or into another table, makes replies towards that network follow an uplink, and `check-config` warns about it.

Routes of `/1` or shorter (`/7` or shorter for IPv6), default routes included, never bypass PolyWAN. Those through a VPN-type interface (a `tun`, TAP or `ovpn` device, or a `ppp` device that is not an uplink: OpenVPN, openconnect, vpnc, NetworkManager's VPN plugins) form the **VPN default**, which PolyWAN copies into table 1097 and uses at the default stage, after the declared overlays and before balancing, while the kill switch is off. Other short routes (through a bridge, an Ethernet device that is not an uplink, or an uplink) are not used for traffic that enters PolyWAN's rules, and `check-config` and the status report them. A VPN that installs `0.0.0.0/1` and `128.0.0.0/1` is thus the VPN default; a VPN that installs a route longer than /1, such as a `/2`, bypasses PolyWAN for the destinations it covers.

Declared overlays have a bypass of their own at 1105 + i, which routes into an overlay the destinations covered by its routes longer than /1 (/7); its shorter routes, its default included, are used at the default stage (1584 + i, before the VPN default at 1600). Policies precede the default stage, so a policy keeps its traffic on its uplinks even when a VPN is usable.

The default routes in `main`, installed by DHCP clients, Router Advertisements or the administrator, stay there and are what PolyWAN reads to discover each uplink's gateway; because of the final reject rule they are never used for traffic that enters PolyWAN's rules, except by lookups constrained to an uplink's interface (rule 1466, see [traffic of the router](#traffic-of-the-router-itself)) and through the copies that form the VPN default. 1.x required a main table without default routes; 2.0 and later do not.

### The VPN default

For each managed family, while the kill switch is off, PolyWAN copies into table 1097 the routes of the main table that the main table itself would choose through a VPN-type interface: its default route, or the split routes such VPNs install instead (`0.0.0.0/1` and `128.0.0.0/1` for IPv4, prefixes up to `/7` for IPv6, such as OpenVPN's `::/3` and `2000::/4`). For each prefix PolyWAN computes the main table's own choice among all its routes of that prefix, the lines' default routes included: the lowest metric, then for IPv6 the highest router preference. A VPN whose default route has a higher metric than the lines' is therefore not used, as without PolyWAN, and the status says so (`vpn_default_not_chosen`). The copies follow the main table within a second: when the VPN goes down or its routes go, so do the copies, and new connections are balanced over the lines again.

PolyWAN copies nothing for the family, and the status and `check-config` say why (`vpn_default_not_copied`), when the main table's choice is a tie or a multipath route that involves the VPN, when the routes chosen go through more than one VPN interface, when a VPN's route has a source prefix or a TOS, or when the VPN route the main table chooses has a nexthop object, a gateway of the other family or an encapsulation (MPLS, segment routing). A tie between the lines' own default routes changes nothing. While a VPN default is in use, the status and `check-config` say so as information (`vpn_default_in_use`), and the metric `polywan_vpn_default_active` is 1.

What the VPN default does not do:

- This version protects only the traffic of the declared overlays. The VPN default is followed, not guarded: when the VPN fails, new connections that no policy claims leave through the lines without it. To keep traffic from ever leaving outside a VPN, declare a WireGuard or Tailscale VPN as an `[[overlay]]` and turn the [kill switch](#the-kill-switch) on.
- With the kill switch on, nothing is copied and the VPN's own traffic is blocked; the status and `check-config` say so (`vpn_default_blocked`).
- On a router, PolyWAN translates addresses only on the lines: forwarded traffic that leaves through the VPN default is translated only by your own NAT on the VPN's interface (for example `oifname "tun0" masquerade` in your nftables ruleset), unless the VPN server routes the downlinks' networks back to the router.
- A VPN that replaces a line's default route by its own while PolyWAN runs (OpenVPN's `redirect-gateway` without `def1`, openconnect) leaves the line usable: PolyWAN keeps the line's last gateway, see [gateway retention](#discovery). One that does so before PolyWAN first sees the line leaves PolyWAN without a gateway for that line: the status and `check-config` say so (`gateway_hidden_by_vpn`) with the static `gateway` to configure.
- Policies and rules placed before PolyWAN's keep precedence over the VPN default.
- A copied route without a gateway through a VPN interface that has no address of the family makes connections take a line's source address, and the kernel's own replies for them (TCP resets, ICMP errors) then leave through that line; the status and `check-config` warn about it (`borrowed_source_address`).

Other short routes of the main table are reported as unused: a default route that the main table chooses through an interface that is neither a line nor a VPN (a bridge, a GRE tunnel, an Ethernet device that is not an uplink; `unused_default_route`), and the other routes of `/1` or shorter (`/7` for IPv6) through such interfaces or through a line (`unused_short_route`).

### Overlays

A declared `[[overlay]]` is a WireGuard or Tailscale VPN whose routing PolyWAN reads from the running system: its tool (wg-quick, NetworkManager, tailscaled) keeps owning the interface, its table and its routes, and PolyWAN adds its own rules around them, as the rule table above shows. An overlay counts as up for a destination while its table has a default route, or split routes of `/1` or shorter (`/7` for IPv6) that cover the destination; there is no tunnel health check beyond that.

What follows from how overlays are routed:

- **An overlay inside another overlay is not supported.** Every overlay's own encrypted traffic (its transport) skips every overlay's rules and leaves through the lines, so one tunnel cannot be carried inside another.
- **A VPN cannot be a tier of a strategy**: strategies and policies choose among lines only, and policies come before the overlays, so a policy's traffic stays on its lines even while a VPN is up. `check-config` lists the policies whose traffic leaves directly while an overlay is usable.
- **A route of the main table that covers part of an overlay's routes wins**, through the [main bypass](#the-main-bypass): a static route, a connected network or another VPN's route longer than /1 is used for those destinations instead of the overlay.
- **Replies follow the overlay's routes**: a connection that arrives on a line from an address inside an overlay's routed prefixes is answered into the overlay, since the overlay bypass comes before the rules that send replies back through the line they arrived on.
- **Connections opened before an overlay's default route appears** stay on the line they started on, while the kill switch is off; only new connections enter the tunnel.
- **Drain, an empty active set and a failed health check do not move an overlay's transport** while its line still has a route: the tunnel keeps the line it uses. When that line loses its route (its cable or its provider's link down, or its router no longer offering a default route while the line keeps its address), the tunnel's encrypted traffic continues through another line at once (rules 1264 and 1364), still carrying the first line's address until WireGuard picks the new line's: at once for IPv4; for IPv6 only when WireGuard renews its endpoint. Meanwhile IPv6 packets leave the other line with the first line's address, and their replies return to the first line, which works for as long as that line still receives (until its route returns); when they cannot (its cable is out, or the other line's provider discards packets with a foreign address), the tunnel moves at WireGuard's timer, about 15 to 25 seconds later, as on Linux without PolyWAN. If that provider discards them and traffic keeps arriving from the tunnel's server on the first line (it still receives), WireGuard keeps learning the first line's address from that traffic and the tunnel can stay down for up to about three minutes, until its keys are renewed; a download stops by itself soon after, a one-way stream does not. When a line fails silently (its link up, its provider cut off), its route stays and the tunnel moves when WireGuard itself renews its endpoint, about 15 seconds after the failure while traffic flows. Either way the tunnel's new connection to the server follows the balancing like any other; when neither the balancing (no line in the active set) nor an open portal-login window offers a route, its packets are rejected until one does.
- **A rejecting route in the overlay's table** (`blackhole`, `unreachable` or `prohibit`) of `/1` or shorter (`/7` for IPv6), typically a `blackhole default` added in wg-quick's `PostUp` as a leak guard, would end every lookup that reaches the overlay before PolyWAN's pinned connections, source rules and policies, for every destination it covers. PolyWAN refuses to derive such an overlay (`overlay_not_derived`, naming the route): remove the route and set `routing.overlay_kill_switch = true`, which gives the same protection without blocking policies and the replies of the router's services. A longer rejecting route is accepted: a destination it covers is rejected there, as the overlay would route it.
- **wg-quick next to a Tailscale exit node** needs an explicit `MTU` in its file (see [`overlay_mtu_missing`](limits.md#overlay_mtu_missing)): wg-quick computes its packet size from the route towards its server when it starts, which then goes through Tailscale; the result is too small for IPv6, so a dual-stack tunnel fails to start and an IPv4-only one runs with the smaller size.

**Marks outside PolyWAN's field.** A tunnel's transport sets its own mark before PolyWAN has derived it (WireGuard can send its first handshake as soon as its device comes up), so new connections of the router that carry mark bits outside PolyWAN's field skip the overlays and the VPN default, and are balanced over the lines. The same applies to any program on the router that marks its own sockets that way, for classification or accounting: dnsmasq with `--conntrack`, Squid's `tcp_outgoing_mark`, HAProxy's `set-mark`, systemd's `SocketMark=`. The rules before the overlays keep their precedence for such traffic (probes, the main bypass, so a main-table route can still send it through a tunnel, pinned connections, source rules, selections, interface-bound lookups, local policies, the portal-login window); under the kill switch it passes only where an exception of the kill switch allows it. Forwarded traffic is not affected, whatever its marks. The status lists such sockets as information ([`foreign_mark_socket`](limits.md#foreign_mark_socket)).

### Rules of other tools

Only rules with a priority between 1 and `rule_priority_base` and the local table's rule at priority 0 come before PolyWAN's rules. PolyWAN's invariants do not cover traffic that such a foreign rule matches: if you add your own rules there (for example for a VPN or another routing tool), PolyWAN routes nothing of what they match. `check-config` and the daemon at startup list them in a warning. The kernel's VRF rule (`l3mdev`, priority 1000 by default) only matches traffic of VRF devices and is listed in the same warning. A rule in PolyWAN's priority range, or a route in its table range, that does not carry PolyWAN's protocol is a collision with another tool: the daemon refuses to start, and `check-config` reports it, until you move one of the two ranges.

A VPN tool started after PolyWAN may add rules without a priority. The kernel gives such a rule a priority just below the first rule of the whole list, which is PolyWAN's lowest rule (1001 when uplink 1 exists) if no foreign rule precedes it. PolyWAN treats a rule below the lowest priority at which the configuration requires one of its own rules as a foreign rule before PolyWAN's rules (a warning, the same as above), never as a collision, so that restarting such a tool does not stop the next start of the daemon. PolyWAN's invariants do not cover the traffic that such a rule matches. Any other foreign rule that appears inside the range at runtime is reported, never deleted, and makes the next startup fail.

At runtime PolyWAN looks at other software's rules and routes within a second of each change and at each full reconciliation, and never deletes or adopts them: a foreign rule before its range is a warning; a foreign rule inside its range, or a foreign route in one of its tables, makes the status `degraded` (reasons `foreign_rule_in_range`, `foreign_route_in_range`); and a rule of other software placed after PolyWAN's final rule at 1699 that looks up a table other than `main` and `default` makes the status `degraded` with reason `foreign_rule_after_guard`, since every lookup ends at 1699 and that table routes nothing. A typical one is the automatic mode of wg-quick (`Table = auto`) or of NetworkManager's WireGuard profiles; the finding names the device and the settings that make it a declared overlay. The rules of a declared overlay's own tool (tailscaled's) are not reported. An undeclared WireGuard device whose firewall mark has bits of `fwmark_mask` is a warning too (`wireguard_mark_in_field`).

## What PolyWAN guarantees

While PolyWAN is installed and running, for traffic of a managed family that reaches its rules:

- **Main bypass**: destinations covered by a route of the main table longer than /1 (/7 for IPv6) are routed by the main table.
- **Pinning**: a connection that has been assigned an uplink is routed through that uplink for its whole conntrack lifetime, in both directions; if the uplink is not ready or no longer configured, its packets are rejected, never moved.
- **No leak**: everything else is routed by a PolyWAN table, a declared overlay's table, or rejected; it never uses a default route of the operating system, except through the copies that form the VPN default.
- **New connections**: new forwarded connections that no policy matches, and new connections of the router that are not bound to an uplink address or an interface, go through the default stage: a VPN if one applies, otherwise only the active set; they are rejected with ICMP unreachable when the active set is empty. A connection that a policy matches uses only the selected members of the policy's selection or, while there are none, what the policy's empty-selection behaviour says.
- **Inbound symmetry**: replies to a connection that arrived on an uplink leave through that uplink while it is ready.
- **Probes**: each uplink's probes leave through that uplink, with its gateway and source, whenever it is ready.
- **Non-interference**: PolyWAN uses only the 8 bits of the packet and connection marks selected by `fwmark_mask` (default `0xff000000`), never deletes or changes objects it does not own, never adds `drop`, `reject` or `accept` verdicts to nftables except those of the kill switch and of terminal local policies that the configuration asks for, and changes only the sysctls listed [below](#system-settings).
- **Decoupling**: notifications, hooks, API clients and metrics scrapes never delay routing decisions.

These hold from the end of installation, during reloads and partial failures (PolyWAN orders every change so that a half-applied change never breaks them), and stop when cleanup starts. While a third party has deleted PolyWAN's rules or routes they cannot hold; they hold again once PolyWAN has restored them, normally within a second. Continuity is promised only to connections whose uplink stays ready and keeps the same source address and conntrack entry. With [flow offload](#flow-offload), connections already accelerated may keep following their previous route for a short interval after a change that moves them (the [routing interval](#returning-connections-to-the-normal-path)); new connections are not affected.

## The active set

For each family independently, every selection computes its **selected members** from its **candidates**: the member paths whose uplink is eligible (not drained), enables the family and is ready. There are three kinds of selection: the default strategy, the strategies you declare, and the selection of a policy's `uplink = "x"`, which is a strategy with the single tier `["x"]`.

**The default strategy** is formed by the uplinks' `priority` values (one tier per value, lowest first), their weights and `all_down_policy`. Its selected members are the active set:

| Situation | Active set |
|---|---|
| At least one candidate is healthy | the healthy candidates of the best (lowest-numbered) priority group that has one |
| No candidate is healthy, `all_down_policy = "ready"` (default) | the candidates of the best priority group, healthy or not |
| No candidate is healthy, `all_down_policy = "keep"` | the previous active set, restricted to the current candidates |
| No candidate, or the result above is empty | empty: new connections are rejected |

Priority groups keep a metered or slow uplink out of use until every uplink of a better group has failed. The `ready` default exists because if every uplink fails its checks at once, the probes themselves may be the problem (the probe targets may be unreachable, for example), and the best group is then still the best guess.

**A strategy** (`[[strategy]]`) is an ordered list of tiers, each a set of uplinks. Its selected members are the healthy candidates of the first tier that has any. When no tier has a healthy candidate, its `last_resort` decides:

| `last_resort` | New connections of policies using the strategy, while no tier has a healthy candidate |
|---|---|
| `"default"` (default) | go to the default stage: a VPN if one applies, otherwise balancing over the active set |
| `"block"` | are rejected |
| `"ready"` | use the ready candidates of the first tier that has any, healthy or not; rejected if there are none |

`ready` is never applied tier by tier: a tier whose candidates are only ready is skipped while a later tier has a healthy candidate. A policy's `uplink = "x"` is a single tier whose last resort is `default` with `fallback = "balance"` and `block` with `fallback = "block"`, never `ready`. A strategy that no policy names installs nothing.

An uplink without `priority` is never a candidate of the default strategy, but it can be a member of a strategy or of a policy's `uplink`, and everything else keeps working for it: inbound connections, probes, and traffic of the router bound to its address. Use it for an uplink reserved to inbound services or to policies.

**Drain** (`polywan drain NAME`) makes an uplink not eligible in any selection, for maintenance: it receives no new connections, neither through balancing nor through policies (a selection without another candidate then behaves as with no candidate), while existing connections, inbound connections, probes and traffic of the router explicitly bound to its address or interface continue. Drain is written to the state directory before it is applied, and survives restarts and upgrades until `polywan undrain NAME` or until the uplink is removed from the configuration. Draining the last candidate of a family of the default strategy needs `--force`. Draining the last candidate of a strategy needs no `--force`: the answer names, per family, each strategy left without candidates and its `last_resort`.

The status shows, for every selection and family, its selected tier, its selected members and why (for example "tier 1 has no healthy candidate" or "last resort: block"). A move from one tier to the next follows from health and readiness changes and is applied within a second of the decision.

## Health checks

Each ready path is probed through its own interface, from its own source address, with packets marked so that the probe rules send them through the path's own table whatever the active set, the drain state or the main table say. Probes are ICMP echo (`icmp:ADDRESS`) or TCP handshakes (`tcp:ADDRESS:PORT`, for links that filter ICMP; a SYN-ACK or a reset counts as a reply), sent from inside the daemon, without external programs.

Every `interval` (default 5 s) a **round** probes all targets of the family at once, each with up to `attempts` attempts (default 2) of `timeout` each (default 1 s). A target is reachable if any attempt got a valid reply; the round passes if at least `required_reachable` targets (default 2) were reachable. A healthy path goes `down` after `fall` failed rounds in a row (default 2) and comes back `up` after `rise` passed rounds in a row (default 3). With the defaults, a silent upstream failure of a line in use takes the path down within 9.1 s (see the cadence below); loss of carrier or of the interface takes it down, and its routes out of the active set, within a second, without waiting for the probes.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> up: ready at a cold start
    [*] --> down: not ready
    up --> down: fall failed rounds in a row, or not ready
    down --> up: rise passed rounds in a row, or carrier back within 5 s
```

A path that lost readiness needs `rise` passed rounds to come back, with one exception, the **roaming hold**: a Wi-Fi client roaming between access points loses its carrier for a fraction of a second up to about 3 s, with its addresses and its gateway unchanged. A path that was `up` when its carrier went, and whose carrier comes back within 5 s (counted on the clock that includes suspend, so a suspend never looks short) on the same device, with none of its addresses removed meanwhile and its gateway kept throughout, comes back `up` at once (reason `carrier_restored`), and a round runs at once to check it: if that round fails, the path goes `down` again at once, without waiting for `fall`. The loss itself still takes the path's routes out within a second, and the return puts them back within a second. Anything else during the loss, such as an address or the default route removed and added again (even with the same value), the device replaced, or a carrier loss longer than 5 s, means the ordinary `rise`. Once a path has come back through the hold, a later carrier loss is held only if the path has been `up` without interruption for at least a minute: a cable or a modem that drops the link every few seconds is held once, then stays `down` until it is stable for `rise` rounds, instead of coming back and dropping its connections at every reconnection. The same applies to roaming: a laptop that changes access point more than once a minute, walking through an office with many of them, gets the hold at most once a minute, and the other roams cost the ordinary `rise`. PolyWAN forgets past holds when it restarts. What that costs depends on the other lines. With the Wi-Fi line alone, under the default `all_down_policy = "ready"`, PolyWAN uses the line again as soon as it is ready again (carrier, addresses and gateway back), although it shows it `down` until the passed rounds: traffic does not wait. With another healthy line, new connections go through that one until the Wi-Fi line is `up` again: about 10 to 16 s with the default timers when the Wi-Fi line is one PolyWAN uses (the same or a better priority); a Wi-Fi line on standby behind a better one would carry no new connections meanwhile anyway, and comes back `up` at the pace of `health.standby_interval`, about two minutes with the defaults. On a router, a Wi-Fi line that stays `down` for 15 s from the loss (the loss and the passed rounds together) can also have its eligible forwarded UDP flows, such as calls, games and VPN tunnels of the devices behind the router, reselected through a usable alternative by UDP recovery (when it is on, as by default), which can interrupt them; with the default timers the line usually comes back `up` about 10 s after it is ready again, so this happens when a round fails meanwhile or the loss itself lasts long. A computer's own traffic, such as a laptop's, is never moved this way.

**Cadence.** A path's rounds start at a fixed rate, which depends on its role:

- **normal**, every `interval` (5 s by default): lines in use, and standby lines while a line in use of the same family is suspected;
- **standby**, every `standby_interval` (60 s by default): the other lines, which carry no new connections chosen by a selection;
- **fast**: after a failed round of a path that is `up`, the next round starts after `max(timeout × attempts, 1 s)` (2 s by default) instead of waiting for the interval, until the path goes `down` or a round passes.

A round starts at once when the answer to a change is wanted at once: when a standby line enters use (undrain, a line in use going down), when a line in use becomes suspected (its first failed round, while it is still `up`), and for every ready path when the system resumes from a suspend. With the defaults a silent failure of a line in use is detected within `interval + (fall − 1) × (fast delay + 0.1 s) + timeout × attempts`, 9.1 s; of a standby line, within `standby_interval + …`, 64.1 s, and 4.2 s once an immediate round was started for it. A standby line believed `up` takes over at once on the result of its last round, which can be older than a normal round: failover is bounded in staleness, not in freshness. A standby line that is `down` and works again is `up` after `rise` passed rounds at the standby pace, 182 s with the defaults at most.

**The cost of the fast failover.** While a line in use is suspected or flaps, the standby lines of its family are probed at the normal cadence too, so that a good one is known when it is needed; with the defaults that is one round every 5 s instead of every 60 s for each of them, for as long as the suspicion lasts.

**Probe traffic.** Each round sends about one echo per target (a second one only for a lost reply) and receives its answer; an echo and its answer are about 88 bytes of IPv4 (128 of IPv6) with the 16-byte token each probe carries, link headers excluded. With the four IPv4 default targets that is about 6 MB a day at the normal cadence (17 280 rounds) and about 0.5 MB at the standby cadence (1 440 rounds); with the three IPv6 default targets, about 6.6 MB and 0.55 MB. A path in fast cadence, which only lasts while it is failing, sends a round every 2 s, 43 200 a day. Fewer rounds (a longer `interval` or `standby_interval`) reduce this probe traffic only, without a proportional saving of data or battery, and they lengthen the detection bounds above.

Targets should be far away and highly available: the defaults are well-known anycast DNS resolvers of different operators. A nearby host, such as the provider's own router, is a bad target: the provider can be cut off from the rest of the internet while its router still answers, and the uplink would look healthy while it is useless. Requiring every target to answer is also a bad idea, because single probes get lost and single targets go down.

Optional **quality gates** (`max_loss`, `max_rtt`, `max_jitter`) treat a link that answers but loses too many packets or is too slow as failed. They are evaluated over the samples of the last `quality_window` rounds, so a path taken down by a gate comes back only after `rise` passed rounds and once the window no longer violates the gate. The configuration reference explains the details and the limits of the statistics shown without gates.

After a restart, a path starts in the state it had before when a health checkpoint from the same boot, less than 10 minutes old, describes it (a **warm start**), so that a restart does not briefly re-activate an uplink that was down. Otherwise (**cold start**, for example after a reboot) a ready path starts `up` and its first round decides. A running daemon keeps its health across a suspend and probes every ready path as soon as the system resumes; a daemon that was stopped before a suspend and is started after it, more than 10 minutes later on the clock that includes suspend time, cold-starts.

## Discovery

PolyWAN follows each uplink's and downlink's device as the configuration identifies it: by name (`interface`), or by its permanent hardware address (`permanent_mac`) whatever its name. `polywan interfaces` gives the line that identifies each device (see [interfaces](api.md#interfaces)). A device identified by `permanent_mac` that is renamed (an adapter plugged into another port, a rename by a udev rule) is followed under its new name within a second, without taking its paths out of use; a device identified by `interface` that is renamed is no longer that uplink's. When the device disappears its paths become not ready (`interface_removed`; the status says whether a matching device was seen since the start), and when a matching device appears (a PPP interface recreated by pppd, an adapter plugged in, a device renamed to the configured name) discovery starts over: when the device's name is not in PolyWAN's nftables table yet, the table is replaced first, and when flow offload's objects list the name for the device that had it (on Linux 6.12 and earlier a flowtable stays on that device after it is renamed away), they are re-created for the new one first, then the paths become ready as discovery allows. PolyWAN's rules match interfaces by name, so a table that needs nothing else covers the new device at once. Until PolyWAN has seen a device identified by `permanent_mac`, the table has no rule for it: a device brought up and addressed within the second after it appears is not covered by PolyWAN's rules for that moment.

- **Identity conflicts**: two devices with the configured permanent address (a cloned adapter, two virtual devices given one address), or one device named by `interface` in one block and by its permanent address in another, are used by neither block: the paths are not ready (`identity_conflict`), and the status, a `detection_changed` event and `check-config` name the devices and the blocks until one of them goes.
- **Ports**: an uplink or downlink whose device is a port of another one (a bridge such as Proxmox VE's `vmbr0`, a bond, a team, Open vSwitch) is still used as configured, but the status and `check-config` warn (`interface_is_port`) and name the device to identify instead, since the port's traffic goes through the device it belongs to; `polywan interfaces` gives the same advice.
- **Hints**, never used for matching: while a block identified by `permanent_mac` has no device, a bond, bridge or VLAN that carries the adapter's address as its current address, not as its own permanent one, is named (`identity_hint_inherited_address`) with the advice to identify it by `interface`; when an adapter identified by `permanent_mac` is gone and another device has its last name with another permanent address (a replaced adapter), the status names that device and its address (`identity_hint_replaced_device`), also after a restart or a reboot.

- **Addresses**: every global address of the interface that is not tentative or failed duplicate address detection gets a source rule (`from` the address, `iif lo`, priority 1300 + N) and a source guard (1365), so that traffic the router originates with that source address uses that uplink. The rules match only traffic of the router (`iif lo`): a forwarded packet whose source happens to equal a router address is never caught by them. The **source** of the path (`source = "auto"`) is one of the addresses, preferring permanent over dynamic, primary over secondary, then the lowest; or a static address you configure. The virtual address that an IPsec client such as strongSwan installs on the line (a single permanent address outside the line's networks) is chosen only when the line has no address of its own: while an IKEv2 client on the router is connected, the line's probes and translated traffic keep the line's own address. On a line whose own address is also a single permanent address outside its networks (some hosting providers give a /32 with an on-link gateway), PolyWAN cannot tell the two apart: set the line's `source` to its own address there.
- **Gateway** (`gateway = "auto"`): IPv4 point-to-point interfaces such as PPP need none. Otherwise PolyWAN takes the default route of the family that uses the uplink interface from the tables listed in `discovery_tables` (default `main`), choosing the lowest metric. A static `gateway` must be covered by a connected route of the interface, or declared with `gateway_onlink = true`. An IPv6 path always needs a gateway, typically the link-local address of the provider's router learnt from its Router Advertisements.
- Routes that use a single nexthop object (systemd-networkd 256 and later can install Router Advertisement routes this way) are resolved; routes that use nexthop groups are not, and a warning recommends a static `gateway`.
- **Gateway retention**: some VPN clients replace a line's default route by their own and keep only a host route to their server through the line (OpenVPN's `redirect-gateway` without `def1`, openconnect's `vpnc-script`). With lines balanced, OpenVPN 2.7 and later takes the line to which PolyWAN's balance sends its server's address, so the line whose default it replaces can change at each reboot of the machine; retention works the same on any line, and `redirect-gateway def1` leaves every line's default in place. While the line has no default route of the family and the main table holds a VPN's default route (or its split routes) of that family, PolyWAN keeps using the last gateway it discovered on the line, as long as the interface was not replaced, the path's source address and its prefix are unchanged, the gateway is still reachable the way it was (a connected route of the same network, or an IPv6 link-local gateway) and, for a gateway learnt from Router Advertisements, its router lifetime has not run out (advertisements received later refresh or shorten it; a zero lifetime ends it). The status shows `gateway_origin = "retained"` with the VPN's interface, and `path_gateway_changed` records the start and the end of the retention (reason `gateway_retained`). A default route that disappears is replaced within half a second without touching the line's routes (the VPN's own steps follow each other within milliseconds); after a longer gap without a VPN default the path is not ready (`gateway_lost`) until the line's default route or a VPN default comes back. A carrier loss alone does not end retention, and a restart of PolyWAN within the same boot keeps it, never after the gateway's lifetime ran out. Network managers that handle Router Advertisements themselves (NetworkManager, for example) install the default route without its lifetime; PolyWAN then takes it from the advertisements it hears itself, also the one that created the route. Until it has heard one (after PolyWAN starts on a line already configured, routers advertise every few minutes), a retained gateway is kept at most 65535 s (the largest router lifetime) after its route was last present, or until the router advertises a zero lifetime.
  - Removing a line's default route on purpose while a VPN runs does not take the line out of use: PolyWAN keeps it usable through the retained gateway. To stop using the line, drain it (`polywan drain`) or change the configuration.
  - During retention, a program that binds its socket to the line's interface finds no default route in the main table (PolyWAN's rule for such lookups reads the main table), exactly as without PolyWAN; PolyWAN's own probes and the line's policies use the retained gateway.
  - When the VPN started before PolyWAN first saw the line, or before the line's interface was last recreated, there is no gateway to retain: the path is not ready (`gateway_lost`) and the status, the startup log and `check-config` give the static `gateway` to configure (`gateway_hidden_by_vpn`), offering the gateway of a host route through the line (typically the VPN's route to its server) as a value to check when there is exactly one. `check-config` cannot see a gateway the running daemon retains: the daemon's status is the reference there.

What discovery points out, in the status within a second of the change (cleared when it ends, each start and end a `detection_changed` event) and in `check-config`; none of them changes routing or health:

- `downlink_prefix_missing`: an address of a downlink whose network is not in the main table (configured with `noprefixroute`, or into another table): replies towards that network would follow a line. A downlink that is down is not checked; one that comes up with its route raises nothing.
- `probe_target_local`: a probe target that became an address of the router, or entered the network of a downlink's address, so its probes no longer test the line. It is still probed; the next start or reload refuses it, so replace it.
- `clat_unsupported`: the line's only IPv4 default route goes through IPv6 translation (NetworkManager's CLAT on an IPv6-only network, `default via inet6 …`). PolyWAN does not route IPv4 through it: the line has no IPv4 path. The message says whether another line carries your IPv4 traffic, and otherwise how to let the system route IPv4 through the translation without PolyWAN (remove `[uplink.ipv4]` from every line; not offered with the kill switch on). A native IPv4 default route on the line clears it.
- `family_not_enabled` (no line enables the family) and `line_family_unused` (other lines do): a line offers IPv4 or IPv6 (global addresses, or a default route not through translation) that the configuration does not enable on it. With the kill switch on, `kill_switch_unmanaged_family` reports it instead, as that traffic is blocked. The CLAT's own address (192.0.0.0/29) and its translated route do not count as IPv4 offered.

Discovery is driven by netlink notifications: a change of carrier, address or gateway is reflected in PolyWAN's routes within a second, and Router Advertisement lifetimes are tracked even when the kernel does not notify their refresh or expiry. A path whose routes the kernel refuses is not ready, with reason `route_install_failed`, and is retried.

## Policies

A policy sends the matching new connections to a selection: for example SMTP from the mail server through the line whose address has the right PTR record, a VoIP phone through the low-latency line, or the connections of a backup user or service through a given line. A policy names its selection with `uplink = "x"` or `strategy = "name"` (see [the active set](#the-active-set)). Policies have one of two scopes, and within each scope they are evaluated in declaration order and the first match wins, whatever the state of its selection. A matching connection is pinned to whatever uplink its first packet actually used, like any other, so later changes of selections never move it.

**Forwarded policies** match new connections forwarded from the downlinks by family, input downlink, source and destination prefixes, protocol and destination port or port range. The nftables prerouting chain writes the selection's value into the packet mark (only the packet mark, not the connection's): `0x80 + s` for a policy that falls through, `0xc0 + s` for a terminal one, where `s` is the selection's number (1 to 31), shifted into the PolyWAN field of the mark. The rule at 1400 + s routes both to the selection's table.

**Local policies** match new connections that the router itself originates, by exactly one *who* selector (a user, or a group: a systemd service or slice, an application or a launcher) and any combination of destination prefix, protocol and destination port or range. No mark is written for them: routing rules evaluate them in declaration order, at 1500 + 2k for the lookup of policy k and 1501 + 2k for its empty-selection behaviour (at most 39 local policies). A `user` policy matches the sockets that uid creates, at their creation; a group policy matches the sockets that the group's program marked when they were created in the group's control groups, with the group's value `0xa0 + g` (`g` from 1 to 31). Both require `iif lo`. Because the source rules, the pinned rules and the rule for interface-bound lookups precede them, local policies decide only new connections not bound to an address or to an uplink's interface, and unconnected sends without a source address: an explicit binding wins. In host mode only local policies apply.

**While the selection has no selected member in the family**, a policy is either *falling through*, and its connections go to the default stage (a VPN if one applies, otherwise balancing), or *terminal*, and they are rejected with ICMP unreachable (forwarded connections) or `ENETUNREACH` (local connections). A policy is falling through with `last_resort = "default"` or `fallback = "balance"` (the default of `uplink`), and terminal with `last_resort = "block"` or `"ready"` or `fallback = "block"`. A family that no member of the selection enables is an empty selection too.

**Precedence.** Policies do not override the main bypass or the overlay bypass. They do precede the default stage: a policy keeps its traffic on its selection's uplinks while a declared overlay is usable or a VPN default exists, and only a falling-through policy whose selection is empty reaches the overlay, the VPN default or balancing. `check-config` and the daemon at startup list the policies whose traffic leaves directly through an uplink while a declared overlay is usable.

### Limits of local policies

A local policy classifies a socket when it is created, so:

- Sockets created before their process joined a group, and sockets the kernel creates (a WireGuard transport, for example), are not marked, and existing sockets are never re-marked.
- Accepted sockets inherit the listener's mark.
- A program that sets its own `SO_MARK` overrides its group's value.
- A service that answers on unconnected UDP sockets without `IP_PKTINFO` has no source address at its lookup, so its replies follow its group's policies rather than the uplink the request arrived on.
- A policy classifies the socket's creator, so work done for it by a shared service (systemd-resolved, for example) follows that service's own classification.
- The sockets of a group that left the configuration keep a value that matches no group rule, so they follow later `user` policies or the default stage, and after `polywan forget group` the number's next group.
- The kernel's own sockets also carry uid 0, so a `user` policy for uid 0 classifies their lookups too; `check-config` warns about it. The overlays' transports are never classified by local policies.

A program that sets `SO_MARK` itself can join a group by writing that group's encoded value into the PolyWAN field of the mark (a supported interface for advanced users; `polywan status --details` shows the numbers). Any other value written into the field is not a supported selector: a selection value, for instance, routes like a forwarded selection and never reaches a local policy.

### Services and slices

A local policy with `unit = "NAME.service"` **registers** that system service; with `unit = "NAME.slice"` it covers every service and scope that runs in the slice. PolyWAN attaches a small kernel program to the unit's control group, which gives every socket created there the group's value; the system manager says which control group that is, over the system message bus (D-Bus).

```toml
# Send the connections of backup.service through the line called "fiber".
# With fallback = "block", they are refused while fiber is down, and the
# service does not start without PolyWAN.
[[policy]]
name = "backup-via-fiber"
scope = "local"
unit = "backup.service"
uplink = "fiber"
fallback = "block"
```

**The start-up handshake.** So that a registered service's first connection is already in its group, PolyWAN's systemd generator (`/usr/lib/systemd/system-generators/polywan-generator`, installed by the packages) reads `/etc/polywan/config.toml` at every `systemctl daemon-reload` and at boot, and adds to each registered service a drop-in, `/run/systemd/generator/NAME.service.d/polywan-attach.conf`:

```ini
[Unit]
After=polywan.service

[Service]
ExecStartPre=+/usr/bin/polywan attach --unit backup.service --fail-closed
```

Before the service's main process starts, `polywan attach --unit` asks the daemon to attach the service's control group, so its main process starts inside the group. The daemon recognises the service by the control group of the process that asks, never by the name alone: another service cannot borrow a group by naming it. `--fail-closed` is there when a policy of the group is terminal, and `--socket PATH` when `api.socket` is not the default. The drop-in adds no `Wants=` or `Requires=`: PolyWAN never starts a service. `systemctl cat NAME.service` shows it.

What the handshake does when it cannot attach:

- PolyWAN is starting or restarting: `attach` starts new attempts for up to 30 seconds; an attempt already under way may finish after that, so the handshake can take up to about 45 seconds in all. systemd's default start timeout (90 seconds) leaves room for it; a service with a shorter `TimeoutStartSec=`, or with slow commands before the handshake, may need more.
- PolyWAN is stopped, failed, masked or not installed: `attach` decides at once, without waiting.
- The system manager does not give PolyWAN the service's control group within about 7 seconds (a busy or slow boot): for a service whose group is terminal, `attach` asks again within the same 30 seconds, and the service starts in its group as soon as the manager answers; any other service gets its answer at once and, unless its handshake has `--fail-closed`, starts without its group and is attached in place when the manager answers.
- In both cases, and whenever PolyWAN answers that the service starts without its group (groups unavailable, a conflict, a service added to the file but not reloaded yet), a service whose group is terminal does not start: its journal says `does not start` or `may not start`, with the reason and what to do. Any other service starts without its group, with a warning in its journal (`starts without its group`), and its connections follow the default stage until it is restarted with PolyWAN running.

PolyWAN attaches a registered service that is already running when it is registered, and at every start of the daemon, *in place*: its new sockets are marked, those it already has are not. A slice has no handshake: its control group is attached when the system manager reports it, and everything below it is covered from then on.

**When PolyWAN starts**, it reads every registered service's handshake as systemd loaded it, and asks systemd to reload its units (as `systemctl daemon-reload` does) when one is missing or out of date, so that a service registered by an edit of the file gets its handshake without your help. A reload that registers or deregisters a service, or changes its class (falling through or terminal), asks for it too, and is confirmed only once those services' handshakes match; otherwise `polywan reload` reports a partial application naming them (`handshake_mismatch`). PolyWAN reads the handshakes again after every reload of systemd's units, yours included.

**What the status shows.** `polywan status` lists every registered service with its handshake and its attachment:

| Handshake | Meaning |
|---|---|
| `effective` | systemd runs PolyWAN's handshake with the right arguments |
| `missing` | no handshake: the generator did not run since the service was registered, is not installed, or a drop-in that sorts after `polywan-attach.conf` resets `ExecStartPre=` |
| `shadowed` | a drop-in of your own named `polywan-attach.conf`, in `/etc/systemd/system/NAME.service.d/` for example, hides the generated one |
| `ignored` | the line has the `-` flag, so a refused handshake no longer stops the service |
| `wrong_arguments` | the line runs another binary, names another unit, socket or `--fail-closed`, or lacks the `+` flag |

Any handshake other than `effective` makes the status `degraded` with `handshake_mismatch`, whose detail says what to change. A drop-in named `override.conf` (what `systemctl edit` writes) sorts before `polywan-attach.conf`, so the handshake still runs after its `ExecStartPre=` lines.

| Attachment | Meaning |
|---|---|
| `attached` | attached by its handshake: every socket of its main process is marked |
| `attached_in_place` | attached while running: sockets older than the attachment are not marked, which matters for a terminal policy; restart the service to cover them (`service_attached_in_place`) |
| `coverage_unknown` | attached before a crash of PolyWAN whose record was lost: whether older sockets are marked is not known |
| `unattached` | running without its group, with the reason (`service_unattached`) |
| `kept_from_starting` | its handshake stopped it, until it runs (`service_kept_from_starting`). With `Restart=`, a service kept from starting while PolyWAN is down can use up its start limit (`StartLimitBurst=`): start it again with `systemctl reset-failed NAME.service` and `systemctl start NAME.service` once PolyWAN runs |
| `stopped` | not running |

**Names and aliases.** A group is keyed by the name as the configuration writes it. A name that is an alias (`Alias=` in the unit's `[Install]` section, or a symbolic link) designates the unit systemd resolves it to now: `check-config` says so (`unit_alias`), the status shows the unit, and when an alias is pointed at another unit the group follows it at the next `systemctl daemon-reload`. `systemctl disable` removes an alias declared with `Alias=`: the name then designates no unit, and `check-config` warns about an unknown service. Two names of one service in two policies are refused (`group_conflict`), because a control group can carry only one group's value.

**Services the generator leaves alone.** Some services start before PolyWAN or are needed for its start, so a handshake would wait for PolyWAN while PolyWAN waits for them. The generator writes nothing for `nftables.service`, `systemd-networkd.service`, `NetworkManager.service`, `systemd-resolved.service`, `dbus.service` and `dbus-broker.service`, and `check-config`, startup and `reload` refuse a policy that names one of them, under any of its names, or any service that `polywan.service` is ordered after, directly or through other units (`service_ordering_cycle`). For systemd-resolved, select its user instead: `user = "systemd-resolve"`. A cycle that only the running system shows, or a refused file left on disk, can still reach a boot, where systemd breaks the cycle by dropping one of the jobs and says so in its journal.

**The message bus.** Groups selected by `unit` need the system message bus (the `dbus` or `dbus-broker` package), which every desktop and most servers run. Without it, those groups are unavailable: the status is `degraded` with `groups_unavailable` and the remedy (install and enable D-Bus, then restart PolyWAN), each handshake is answered at once without an attachment, and a terminal slice makes startup exit with status 78. When the bus is late at boot, PolyWAN does not wait for it, except with a terminal slice (up to 30 seconds); the services that start meanwhile are attached in place once the system manager answers. After `systemctl daemon-reexec` or a restart of the bus, PolyWAN subscribes again and attaches what started meanwhile.

**Not covered:**

- commands of the service that run before PolyWAN's handshake (earlier `ExecStartPre=` lines) and sockets that systemd creates for it (socket activation);
- processes of an earlier run that the service's `KillMode=` left in its control group: the sockets they created before the attachment stay unmarked, although the status shows the service as `attached` once its handshake reuses that attachment;
- the user's own services (`systemctl --user`): `unit` selects system services and slices only.

**A slice that holds PolyWAN.** `check-config`, startup and `reload` refuse a `unit` that names a slice containing `polywan.service` (`system.slice`, for example), because PolyWAN's own connections (line checks, DNS, email) would then follow that group's policies. They ask the system manager, which may not answer in time on a busy system or early at boot; whatever they could see, PolyWAN never attaches a control group that holds its own process: such a group stays unattached, its processes follow none of its policies, and the status is `degraded` with `config_invalid`, naming the group, until you correct the configuration. Name a narrower slice, or the services themselves.

### Programs: the launcher

A local policy with `launcher = "NAME"` covers the programs you start with `polywan launch`, from a terminal, a script or a desktop shortcut:

```toml
# Programs started with "polywan launch work -- PROGRAM" use the line
# called "fiber"; with fallback = "balance" they use the others while
# fiber is down.
[[policy]]
name = "work-via-fiber"
scope = "local"
launcher = "work"
uplink = "fiber"
fallback = "balance"
```

```sh
polywan launch work -- firefox --new-instance --profile ~/.work-profile
```

`polywan launch NAME -- PROGRAM [ARGS]` asks your user manager (`systemd --user`) for a scope of its own, `polywan-NAME-XXXXXXXX.scope` (eight random hexadecimal digits; `systemctl --user status` shows it), moves itself into it, and asks PolyWAN to attach that scope to the group. Only then does it replace itself with PROGRAM, so every socket that PROGRAM and its children create is marked from the first. It needs membership of `api.group` (`polywan` by default), which gives every control operation, not only launches (see [the API](api.md)). Run by root, it uses a scope of the system manager instead.

PolyWAN checks the scope itself, never the name you give: it must be the caller's own scope, below the caller's user manager (for root, a scope of the system manager), and must not hold or nest another group's control group or PolyWAN's own. When it refuses, or the attachment fails, PROGRAM does not run and `polywan launch` exits with status 1, saying why and what to do (the reasons are listed under [launch](api.md#launch)); a failed launch is not tried again later. When groups are unavailable, a group whose policies all fall through runs PROGRAM without its group, with a warning; a terminal one refuses. Once PolyWAN accepts, a PROGRAM that does not exist exits with status 127, and one that cannot be run with 126, as `env` does.

The launcher reaches your user manager through your session's message bus, `$XDG_RUNTIME_DIR/bus`. Desktop sessions have it; a server reached over SSH may not: install the package `dbus-user-session` (Debian and Ubuntu), then log out and in again. `sudo -u USER` and `runuser` keep the caller's `XDG_RUNTIME_DIR`, so when that directory is not the user's own, the launcher uses `/run/user/UID/bus` of the user it runs as.

**Programs that move to a scope of their own.** Chromium and the programs built on it (Electron programs such as Visual Studio Code, Slack or Discord) move their main process into a scope of their own, `app-ID-PID.scope`, soon after they start, `snap run` moves a Snap application (Ubuntu's Firefox, for example) into its `snap.NAME.APP-UUID.scope`, and `flatpak run` a Flatpak application into its `app-flatpak-ID-NUMBER.scope`. PolyWAN follows such a move into the launch's group: while a launcher group exists it watches the slices where user managers put applications, and when a scope of this kind appears it attaches the scope to the group of a launch of the same user if it can prove that the moved process comes from that launch: the process is the launched program itself, or it descends from a process still in the launch scope, and it started after the launch. A followed scope is attached for as long as it lives, also after the launch scope ends. A launch awaits such moves for at least a minute, and for as long as its scope or its launched program lives; a launched program that moves again later is followed again.

Following is eventual: the sockets the program creates between its move and the attachment, usually a few milliseconds, are not marked, and are never re-marked. Under a terminal policy those few connections follow the default stage instead of being refused.

Nothing is guessed. When the chain from the launch is gone, typically because a wrapper script started the program in the background and exited before the program moved, PolyWAN cannot prove where the scope comes from and does not attach it: when the scope appears within a minute of a launch of that user, the status lists the scope under `unmatched_scopes` for 10 minutes (`unmatched_scope`, an information), with the command that attaches it by hand, `polywan attach NAME --pid PID`. It can also be an unrelated application of the same user that started in that minute; applications started later, for example from the desktop's menu while a launched browser stays open, are not reported, nor are the scopes of programs launched before PolyWAN restarted. PolyWAN judges a new scope within a few seconds of its appearance; one it finds only later, for example after its watches overflowed, is not reported. When the proof holds but the attachment fails (another group already has the scope, typically an [application](#applications) policy that names the same program, PolyWAN's bound on attachments is reached, the kernel refuses), the launch is `launch_not_followed` with the reason and the same command, and PolyWAN keeps trying while the scope lives; a `launch_not_followed` event says so once per scope.

PolyWAN records each launch in its runtime directory (`/run/polywan/attachments.json`, readable by root only) before it acknowledges it, so that following continues across a restart of PolyWAN. When the record cannot be written, the launch still runs in its group and is followed while PolyWAN runs: the launcher prints a warning, and the status lists the launch under `launches_not_followable` (`launch_not_followable`) until a later write records it. A launch found at PolyWAN's start without its record is listed the same way: its own scope stays in its group, but its moves are not followed. Programs attached with `polywan attach --pid` and programs that root launches are not followed.

**A program that already runs.** `polywan attach NAME --pid PID` attaches the control group of a running process: a scope or service of your user manager (for root, of any user manager, or a scope of the system manager). Only your own processes can be attached, except by root. The whole control group is attached, so every process in it is marked, not only PID; its new sockets are marked, its existing ones are not, and pooled connections it already holds keep their path. A system service is refused: select it with `unit =` instead. A running Chromium-based browser has two control groups, its launch scope (where its network service runs until it restarts) and its `app-ID-PID.scope`: attach a process of each.

**Logging out.** A launched program lives in your user manager, which systemd stops when you log out of your last session unless lingering is on, so a program started over SSH with `polywan launch work -- PROGRAM &` ends at logout (logind's `UserStopDelaySec=` can delay it), like any `systemd-run --user` program. To keep it running, enable lingering for the user: `loginctl enable-linger USER`. Desktop sessions are not affected in practice.

**Not covered:**

- sockets PROGRAM inherits from the shell or program that started the launcher;
- processes that leave the scope in other ways: a program started from inside it through `uwsm-app` or `systemd-run --scope` runs in a scope of its own whose name gives no process, which PolyWAN cannot tie to the launch (an [application](#applications) policy can select it by its id);
- the sockets a moving program creates before PolyWAN follows it, the moves of a launch whose chain is gone (see above), and a program that an `application` policy also names (see [applications](#applications));
- a program that sets its own `SO_MARK`;
- a single-instance program (a browser, an Electron or GApplication program) that hands the launch to an instance already running outside the group: the launch is attached, but the window belongs to the other instance. Web applications and links opened with `xdg-open` go to the browser that receives them. Attach the running instance (`polywan attach`), or start a separate instance (for Chromium-based browsers, `--user-data-dir` with a profile of its own);
- name lookups made through a shared resolver (systemd-resolved): they follow the resolver's own classification, also under a terminal policy; the program's own DNS, DNS-over-HTTPS and DNS-over-TLS sockets follow its group.

PolyWAN attaches at most 4096 control groups at once; launch scopes, the control groups attached with `polywan attach`, the scopes followed from launches and those of [applications](#applications) share 3584 of them, so that 512 always remain for services and slices; a user's launch scopes, `polywan attach --pid` attachments and followed scopes together are at most 256. A launcher group removed from the configuration by a reload is detached; programs already running keep the marks of the sockets they created. PolyWAN keeps a launch's attachment across its own restarts and removes it when the scope ends. Under the kill switch, a policy that sends a launcher group directly through a line is an authorisation that any member of `api.group` can claim for any program.

### Applications

A local policy with `application = "ID"` covers an application however the desktop starts it: from its menu or dock, a key binding, a link opened by another program, or D-Bus activation. Desktops start each application in a control group of its own, named after the application by systemd's scheme, and PolyWAN puts those control groups in the group.

```toml
# Chromium, however the desktop starts it, uses the line called "fiber";
# with fallback = "balance" it uses the others while fiber is down.
# "polywan applications" shows the id to write while the program runs.
[[policy]]
name = "browser-via-fiber"
scope = "local"
application = "org.chromium.Chromium"
uplink = "fiber"
fallback = "balance"
```

**The id.** Run the application, then `polywan applications`: it lists, per user, the id of each application running and how many instances run (see [applications](api.md#applications)). The id is the one the desktop or the program's launcher writes into the name of its control group, which is often, but not always, the name of its desktop file: Arch Linux's Chromium, whose desktop file is `chromium.desktop`, runs as `org.chromium.Chromium`. The names it reads:

| Control group | Id |
|---|---|
| `app-ID-RANDOM.scope`, `app-LAUNCHER-ID-RANDOM.scope` (GNOME writes `app-gnome-…`, Hyprland's bindings `app-Hyprland-…`, Flatpak `app-flatpak-…`, `app-flatpak-io.neovim.nvim-155856213.scope` for example) | `ID` |
| `app-ID@RANDOM.service`, `app-LAUNCHER-ID@RANDOM.service`, `app-ID.service` | `ID` |
| `dbus-:1.9-ID@0.service`, an application D-Bus starts (`org.gnome.Nautilus`, for example) | `ID` |
| `snap.NAME.APP-UUID.scope`, a Snap application (Ubuntu's Firefox) | `snap.NAME.APP` (`snap.firefox.firefox`) |

systemd writes a `-` inside an id as `\x2d` in the control group's name; write the id as `polywan applications` shows it, with the plain `-`. A name that starts like an application's but does not follow the scheme is listed as "not an application id": no policy can name it, so start that program with [the launcher](#programs-the-launcher) instead.

**When it applies.** PolyWAN watches the slices where the user managers of every user put applications, and attaches a matching control group as soon as it appears, usually before the application's process is in it, so its sockets are marked from the first. Attachment is still eventual: a control group that PolyWAN finds already running (at its start, or at a reload that adds the policy) is attached in place, with its older sockets unmarked, and a program that connects at once and exits before PolyWAN has seen its control group may not be marked at all. An `application` policy covers that application for every user of the machine; a program started from a terminal runs in the terminal's control group, not as an application, so it is not covered: start it with `polywan launch`. The status lists each attached control group under its group.

**Ids are labels, not proofs.** The id is a name the user's programs choose: any user can start a program of theirs under any id (`systemd-run --user --scope --unit=app-ID-1.scope PROGRAM`), so an `application` policy selects what the user's session calls that application, not a verified program. PolyWAN checks only that the control group is a scope or service of a user manager, never a system service, another group's control group or PolyWAN's own. So under the kill switch, a policy that sends an `application` group directly through a line is an authorisation that every user with a user manager can claim for any of their programs; `unit` and `user` policies cannot be claimed this way.

**Conflicts and bounds.** A control group carries one group's value, and the first attachment stays. An application policy attaches its control group as soon as it appears, before a launch can be followed into it: so a program that moves to a scope of its own (Chromium, an Electron program, a Snap application) stays in its `application` group when you also start it with `polywan launch`, and the launch is reported as not followed (`launch_not_followed`, reason `group_conflict`). To have such a program follow a launcher group, do not also name it in an `application` policy. The other way round holds too: when you add the `application` policy (and reload) while a launched program already follows its launcher group, it stays there, and the status shows the application's `group_conflict` until that program ends. PolyWAN attaches at most 256 application control groups per user (one per running instance); a user's further failures of one kind are reported once (a warning and an event), the status listing each. It looks only at slices systemd could have made (names of unit characters, at most 16 levels below `app.slice` or `app-graphical.slice`), and watches at most 1024 control groups of user managers, 64 per user; when a watch is refused by these bounds or by the kernel (`fs.inotify.max_user_watches`, shared with every program of root), the status shows `scope_watch_limit` with the remedy, and PolyWAN looks for the control groups it cannot watch every 30 seconds, so an application started meanwhile is attached up to 30 seconds late.

## NAT

For each path, `nat` chooses what happens to traffic from the downlinks leaving through the uplink:

- `masquerade`: source NAT to the uplink's current address; works with dynamic addresses, and is the IPv4 default.
- `snat`: source NAT to the static `source` address.
- `none`: no translation, for routed setups.

IPv6 has no default and must be chosen explicitly: with several providers, `none` works only if every provider routes your LAN prefix, which is rare; masquerade with a ULA prefix on the LAN gives transparent failover at the cost of end-to-end addressing. Traffic between downlinks and traffic of the router are never translated, nor is traffic that the kernel routes into an IPsec tunnel before the translation (a site-to-site tunnel whose policies name the LAN's addresses): translated, it would no longer match the tunnel's policies and would leave unprotected. Connections opened before such a tunnel came up were translated at their first packet and leave unprotected until they end; [uplink.ipv4 and uplink.ipv6](configuration.md#uplinkipv4-and-uplinkipv6) shows how to end them once the tunnel is up. Port forwarding (DNAT) remains yours to configure, and inbound symmetry makes the replies leave through the uplink the connection arrived on. If you also translate traffic on the uplink interfaces in your own tables, the first NAT chain that matches decides: set `nat = "none"` for those paths (`check-config` warns when it finds such rules).

## The nftables table

The marking described above, and the NAT, live in one nftables table, `inet polywan`, generated from the configuration and from the current names of the interfaces it names, never from health, addresses or the active set. `polywan export-nft` prints it, with a comment on every chain and on every rule of an uplink, an overlay or a policy. Its chains:

| Chain | Hook and priority | Does |
|---|---|---|
| `prerouting` | filter, prerouting, −150 | restores the uplink id of known connections; assigns it to new connections arriving on an uplink or an overlay; applies forwarded policies to new connections from the downlinks, with their connection labels |
| `output` | route, output, −150 | restores the uplink id for the router's own packets, so that the restored mark triggers a new routing decision |
| `output_filter` | filter, output, 0 | only with a terminal local policy or the kill switch: the local policies' filter (`local_policies`) and the kill switch's output stage |
| `forward_count` | filter, forward, −150 | only with downlinks: counts the new connections each downlink forwards, before your own forward chains |
| `forward_filter` | filter, forward, 0 | only with the kill switch: its forward stage |
| `postrouting` | filter, postrouting, −150 | assigns new outgoing connections the uplink or the overlay they actually left through |
| `ks_final` | filter, postrouting, 0 | only with the kill switch: its final stage |
| `nat` | nat, postrouting, `firewall.nat_priority` (default 100) | source NAT of traffic from the downlinks |

The kill switch's stages are the regular chains `ks_forward`, `ks_output` and `ks_post`. Named sets hold the current interface names of the downlinks and uplinks, replaced with the table when a name changes, and what changes at runtime without a new table: the overlays' transport selectors, the lines' local networks and the windows of the portal login and of the DNS bootstrap. Named counters count, per downlink, new forwarded connections (to report [forwarding blocked by another firewall](troubleshooting.md#no-internet-for-the-lan)) and, per line and family, what each stage of the kill switch blocked.

Every chain has policy `accept`, and PolyWAN never writes an `accept` verdict: its rules end with `return`, so that your own firewall keeps deciding what passes. Marking skips untracked packets and multicast and broadcast traffic. There are two exceptions to "PolyWAN never drops", both present only when the configuration asks for them: the kill switch, whose forward and output stages reject (a TCP reset for TCP, an "administratively prohibited" ICMP error otherwise) and whose final stage drops; and terminal local policies, whose filter rejects their new connections through lines outside their selection. If you rely on PolyWAN never discarding traffic, leave the kill switch off and use no terminal local policy.

With `firewall.mode = "managed"` (the default) PolyWAN creates the table and replaces it atomically, in one transaction, at startup, on reload and whenever it finds it missing or changed. With `firewall.mode = "external"` it never changes nftables: you load the output of `polywan export-nft` yourself, together with your own ruleset, and load it again whenever the configuration changes, and, with overlays, whenever an overlay's transport changes (`export-nft` writes the transports it derives from the running VPNs, so run it once they are up); the daemon's log says at startup that marking, NAT and, with the kill switch, its filter are your responsibility. Until PolyWAN sees the table, its status is `degraded` with reason `external_ruleset_missing`. PolyWAN also compares the loaded table with what it would generate now, but only the rules that carry its numbers: the rules that give an interface its uplink or overlay id (the assignments, and the kill switch's exceptions for replies and authorised connections) and the policies' rules, with their order, selectors and labels; with the kill switch, it checks that the three stages exist, and with overlays that the transport sets hold what it derives. Anything else in the table is yours to merge or adjust. A difference makes the status `degraded` with reason `external_ruleset_mismatch` ("firewall table out of date: load polywan export-nft again"), and `polywan status --details` and `check-config` name each difference. This happens when the table was exported before an uplink was renamed, forgotten and added again, before a reset of the state directory, before a policy was edited, added or reordered, or before a line was added: such a table marks connections with numbers PolyWAN no longer uses, so they can stay on the wrong line or be rejected. Features that need PolyWAN to change nftables while it runs are not available in external mode: flow offload, `bootstrap_dns`, `overlay_kill_switch_allow_local_network` and, with the kill switch on, the portal-login window.

### Living with your own ruleset

PolyWAN's table coexists with yours; what to keep in mind:

- Chains of different tables attached to the same hook all run, in priority order; chains of equal priority run in an order that depends on when they were registered (the chain registered last runs first). A `drop` in any of them drops the packet: PolyWAN's `accept` policy does not override your filtering, and PolyWAN's exceptions (the kill switch's, for example) only `return`, they never accept on your behalf. If your forward chain drops by default, accept the traffic between the downlinks and the uplinks there; when new connections from a downlink reach PolyWAN but none leaves the router, the status shows `forwarding_blocked` for that downlink and family, naming the forward chains whose policy is `drop`.
- DNAT in prerouting at the usual priority −100 runs after PolyWAN's marking at −150, which is what inbound symmetry needs.
- Nothing else may write the mark bits selected by `fwmark_mask`. Another writer of those bits, or of the whole mark, at −150 breaks pinning and policies in one of the two registration orders, and a writer later in the pipeline breaks pinning; the startup log, `check-config` and the status report rules that write the mark without keeping PolyWAN's bits (`foreign_mark_writer`). Rules that read or write connection marks must run at priorities above −200: at −200 they can run before the conntrack entry exists.
- Connection labels: PolyWAN uses label bits 63 to 127 (UDP recovery, the kill switch's authorisations). Rules of other software must leave them alone; the startup log, `check-config` and the status report rules that set them (`foreign_label_writer`). PolyWAN reads only nftables rules: iptables-legacy's `-m connlabel --set`, tc's `ct` action, Open vSwitch and programs that write conntrack entries over netlink (conntrackd among them) are not reported, and must leave those bits alone too; otherwise the bit of a forgotten uplink can come back after its clear and pass old connections to the next uplink given its id.
- Connections must be tracked by conntrack for pinning to work. `notrack` rules for data traffic break it, and `check-config` warns when your ruleset contains them. Conntrack zones other than the default zone are not supported on uplink and downlink interfaces.
- PolyWAN's inspections of your ruleset (`notrack`, source NAT, mark and label writers, flowtables, forward chains) read what `nft` lists, the rules of iptables-nft included; they cannot see the rules of iptables-legacy, which only flow offload's scanner reads (see [flow offload is suspended](troubleshooting.md#flow-offload-is-suspended)). Of iptables-nft's targets, these inspections interpret only `MASQUERADE` and `SNAT`: its `MARK`, `CONNMARK`, `CONNLABEL` and `CT --notrack` targets are not, so they never report such rules; flow offload's scanner reads every iptables-nft rule through `iptables-nft-save`, and, for a table that `iptables-nft-save` cannot list (for example Docker's `ip filter` once Tailscale has added its own nftables rules there), reads the options it needs from the kernel. The source NAT check reports a rule only when it can translate traffic from the downlinks leaving through a line: a rule limited to other source networks (a container engine's or a hypervisor's bridge) is left out, as is a rule for marked traffic without a source (Tailscale's).
- **Flow offload** other than PolyWAN's own (see [flow offload](#flow-offload) for PolyWAN's own and what it changes) must not be used for traffic between PolyWAN's downlinks and uplinks. Offloaded packets skip PolyWAN's prerouting and postrouting chains and the normal forwarding path, so PolyWAN does not restore their packet mark, and counters or packet-mark readers in the skipped chains do not see them; a test that kept TCP flows on their uplink through a software flowtable does not make offload compatible with PolyWAN's guarantees. Startup, reload and `check-config` refuse a flowtable whose devices name a configured uplink or downlink (a flowtable listing only downlinks can still offload uplink traffic), and a running daemon that finds one reports the status `degraded` with reason `foreign_flowtable` until it is gone. These checks compare the configured interfaces' names and the devices PolyWAN finds below them when the check runs (a bridge's ports, the device below a VLAN, a PPPoE line's Ethernet device); offload attached anywhere below a configured interface is just as forbidden where the check cannot see it (below a bond, or a PPP line PolyWAN cannot identify), and passing the check does not establish compatibility.

### Conntrack, in practice

PolyWAN keeps connections on their uplink through their conntrack entries, so what happens to the entries matters:

- An entry that expires or is flushed (`conntrack -F`, a timeout shorter than the connection's silences) forgets the uplink. The next packet that conntrack accepts as new is routed as a new connection, possibly through another uplink, and the connection usually breaks.
- When the conntrack table is full, the kernel may drop packets of new connections; raise `nf_conntrack_max` on busy routers.
- Packets that conntrack classifies as invalid are not tracked as new and not marked.

PolyWAN does not recover from any of these; they are listed so that their effects can be recognised.

UDP recovery and the kill switch record, in each connection's conntrack entry, labels that say how PolyWAN classified it. The kernel attaches the labels to an entry only when it creates it, and only while some rule uses labels, so PolyWAN keeps a rule that sets labels whenever UDP recovery or the kill switch is in effect. Once that happens, every conntrack entry of every protocol takes 16 bytes more memory. Connections that existed before the labels were in use (a first installation with traffic already flowing, the time after `polywan cleanup`, a reload that turns them on) never get them: PolyWAN never reclassifies an existing entry. `polywan cleanup` removes PolyWAN's rules, but neither the kernel's label extension nor the bits of the entries that survive it. Software that writes connection labels through ctnetlink without a mask, or with bits outside its mask, can clear or set PolyWAN's bits, which breaks both UDP recovery and the kill switch's authorisations: it is incompatible with PolyWAN.

### UDP recovery

UDP has no end that a client notices: a call, a game or a QUIC session pinned to a line that fails keeps sending into it. With `routing.udp_recovery = true` (the default) on a router with downlinks, PolyWAN ends the forwarded UDP flows pinned to a failed path when another line can carry them, so that their next packet is classified as a new connection and routed again. TCP, the router's own traffic (a WireGuard overlay's transport included, which WireGuard moves by itself at its next handshake) and inbound connections are never touched.

**When.** A path that went `down` because its probes failed or it lost readiness (carrier, address, gateway), or that was `down` for a quality gate and then failed a probe round or lost readiness, and is still `down` 15 s later. A quality gate alone never triggers it, and a probe that answers again while the path stays `down` does not restart the 15 s. PolyWAN first waits until its own route and table updates are applied; a path that recovers within the 15 s loses nothing. While the path stays down, a change of the healthy lines or of the default stage (below) evaluates it again at once. A reload that removes an uplink, or a family on one, counts as a failure of that path, evaluated as soon as the reload is applied.

**Which flows.** Each flow is judged by how it was classified when it started, from labels in its conntrack entry, not by the current configuration: a flow is ended when one of the lines its policy allowed is healthy, or when it reached the default stage (unmatched traffic, or a policy with `last_resort = "default"` or `fallback = "balance"`) and the default stage, as installed, now gives a usable path other than the failed one. The default stage counts in its order: a portal-login window's line; overlays that together cover the whole family (overlays covering only part of it make it unusable here); a VPN default, which makes it unusable here; with the kill switch on, nothing else; otherwise a healthy line of the active set. During a portal-login window with the kill switch on, a flow that fell through to the default stage without a line is ended when the window's line is healthy: its next packet starts again like any new flow in the window, through that line, for the flow's whole life. When every line of the family is down, nothing is ended. The status (`udp_recovery`) says that recovery is in effect and that it is a best-effort reselection.

**Effects.** An ended flow's next packet may leave with another address and port (PolyWAN's masquerade keeps the port when it is free). With IPv6 without NAT the client's address belongs to the failed line's prefix, which another provider generally does not route, so such IPv6 flows recover only with NAT. A destination that the main table routes through the failed line (a static route, a route a DHCP server pushed) comes back to it: such flows are counted by `polywan_udp_recovery_reselected_total`. A probe that fails while the line works (a false positive) ends working flows, which start again through another line.

**Not recovered.** Flows with a conntrack helper (the kernel's SIP and FTP helpers) and the connections they expect: PolyWAN warns when a SIP helper may apply to forwarded traffic (`sip_helper`; turn the helper off unless a device needs it). Flows that started before PolyWAN's label rules were in place (before PolyWAN started, or before `udp_recovery` was turned on) carry no labels: when their line fails, the status counts them (`udp_unlabelled_flows`) and names `polywan reset-udp-flows`, which ends them once. Flows from interfaces that are not downlinks, such as the bridge of a container engine or a hypervisor left undeclared, are routed by PolyWAN but carry no labels either: when their line fails, the status counts them by interface (`udp_undeclared_flows`) and asks you to declare those interfaces as downlinks. On Linux 6.1.0 to 6.1.31, every 6.2 release and 6.3.0 to 6.3.5 the kernel refuses to end an accelerated (offloaded) flow, which can only come from another program's flowtable there: it is counted and tried again at the next evaluation.

**Limits.** An evaluation reads the conntrack table once per failed line, and its counts are per entry read: an entry the kernel returns twice while its table is resized can be counted twice. A flow ended and started again with the same identity in between can be ended once more. Turning recovery off stops every deletion at the next batch (a batch already sent, at most a few hundred entries, completes). With `udp_recovery = false`, IPv6 flows can stay on an uplink that lost its address: their new connections are translated to another interface's address and remain pinned.

Each evaluation emits the event `udp_flows_recovered` with its counts (examined, deleted, ended meanwhile, refused, failed) and adds them to the `polywan_udp_recovery_*` metrics.

## Flow offload

Flow offload lets the kernel forward the packets of established connections through a shortcut, a software flowtable, instead of the whole forwarding path, which saves processor time on a router that forwards a lot of traffic. With `routing.flow_offload = "auto"` (the default, see [configuration](configuration.md#flow-offload)) PolyWAN installs its own flowtable in its table and accelerates the established TCP and UDP connections between a downlink and an uplink, or between two downlinks, while they keep the line, the filtering and the address translation they had on the normal path. It is software offload only: PolyWAN never asks network cards to offload traffic (`flags offload`). It works in the managed firewall mode only (in external mode it stays off, with a note in the status), on a router with downlinks (in host mode there is nothing to accelerate), and on a kernel that has the fixes it relies on (see [limits and compatibility](limits.md#flow-offload)). `polywan status` shows its state (`active`, `suspended` with every reason, or `inactive` with the reason) and, for every uplink and downlink, whether it can be accelerated and why not; [troubleshooting](troubleshooting.md#a-line-or-a-downlink-is-not-accelerated) explains each reason.

**Which connections.** A connection is accelerated only after an established packet of it has passed every forward chain, yours included, and has left the router in each direction through the interfaces the shortcut will use: PolyWAN's admission rule is the last rule of the forward hook, and the rules that record that evidence run after every NAT chain. A connection that your firewall drops, in either direction, is therefore never accelerated. Never accelerated either: the router's own traffic and PolyWAN's probes; connections through an interface that is not eligible (below), a VPN or an overlay among them; connections with a conntrack helper; connections in a conntrack zone other than the default; connections protected by IPsec (see [IPsec](#ipsec-and-flow-offload)); UDP flows whose data travel only in the reply direction. When a rule of your ruleset or of another program needs to see every packet of established connections, PolyWAN suspends offload by itself with `"auto"` (see [flow offload is suspended](troubleshooting.md#flow-offload-is-suspended)).

### Interfaces that can be accelerated

Offload accelerates plain Ethernet and Wi-Fi devices, bridges whose ports are such devices or TAP devices (those of virtual machines), 802.1Q VLANs over plain Ethernet, and kernel-mode PPPoE over plain Ethernet or over such a VLAN. PolyWAN lists the whole stack of each interface in its flowtable: a bridge's ports, a VLAN's Ethernet device, a PPPoE line's Ethernet device (and its VLAN). Everything else works as it is, on the normal path: bonds, VLANs over a bridge, stacked VLANs, 802.1ad VLANs, VRF devices, macvlan, ports of DSA switches, tunnels, WireGuard, Tailscale and other VPN interfaces. `offload = false` on an `[[uplink]]` or a `[[downlink]]` keeps its interface on the normal path, for example a bridge whose clients move between ports all the time.

**Bridges that filter VLANs.** A VLAN-aware bridge is eligible on every kernel when its ports send the bridge's own VLAN (its default VLAN, the PVID, which is the VLAN of the traffic PolyWAN routes) untagged, as Proxmox VE's VLAN-aware bridges and Incus's bridges do; trunking other VLANs tagged on the same ports changes nothing. A port that sends the bridge's own VLAN tagged needs Linux 6.19 or later: earlier kernels would send the accelerated packets out of that port without the tag, into another network, so the bridge is not eligible there (`kernel_tagged_vlan`, naming the port and the VLAN) until the kernel is updated or the port sends that VLAN untagged. When PolyWAN cannot know the bridge's own VLAN, any VLAN that a port sends tagged makes it ineligible before 6.19, for the same reason. PolyWAN reads the bridge's VLANs from the kernel and again at every change, and each change returns the bridge's accelerated connections to the normal path.

### PPPoE lines

The kernel does not say which Ethernet device a PPP device runs over, and offload must list that device, so PolyWAN asks the program that started the line, in this order:

1. **NetworkManager**: an active PPPoE connection whose interface is the PPP device; the Ethernet device is the connection's parent device, as applied.
2. **pppd**: the line's pppd process, found through the pid file pppd writes for the device (`ppp0.pid` in `/run` or in `/run/pppd`, depending on pppd's version and the distribution; `/run/pppdppp0.pid` for pppd 2.5.0, the version of RHEL 10 and its derivatives) or through the file of its `linkname` option (`ppp-NAME.pid` in the same places). PolyWAN checks that the process is a pppd started no later than the file was written, and reads its options as pppd read them: `/etc/ppp/options`, the `~/.ppprc` of the account that started it, its command line, and the files that its `call` option (in `/etc/ppp/peers`) and its `file` option name. The line is PPPoE when they load the kernel-mode PPPoE plugin (`pppoe.so` or `rp-pppoe.so`) on a device that `/proc/net/pppoe` lists for a session. This is how lines started with `pon NAME`, from `/etc/network/interfaces` (`provider NAME`) or by a systemd unit running `pppd call NAME` are identified.

PolyWAN identifies the device again at every change of its link, of its addresses and of NetworkManager's connections, so that a pid file written late is found, and the daemon logs (at the info level) each PPP device's identification when it changes, saying which source told:

```text
ppp0: a PPPoE line over wan2, as NetworkManager's connection says
ppp0: a PPPoE line over wan2, as its pppd's options say
ppp0: a PPP link other than kernel-mode PPPoE
ppp0: a PPP link neither NetworkManager nor a pppd process identifies
```

A line of NetworkManager can show the last one for a moment, before NetworkManager's connection is active. A line identified as another kind of PPP link (a serial line, L2TP, PPTP, or PPPoE run by a user-mode client through `pty`) is not eligible, with the reason `ppp_not_pppoe`, and one that neither source identifies is not eligible with `ppp_unidentified`, whose remedy is: "To accelerate this line, start its PPPoE connection with NetworkManager, or with pppd and its kernel-mode PPPoE plugin, with the options on pppd's command line or in a file of /etc/ppp/peers, and restart the connection after editing them." The identification is best effort, and a PPPoE line stays unidentified in these cases:

- pppd's options use a plugin or an option PolyWAN does not know, or name a file it cannot read, or a file pppd read changed after pppd started (restart the connection after editing its options).
- The Ethernet device is named in `~/.ppprc`, or the line relies on pppd's default terminal set in `/etc/ppp/options`: the packaged unit hides home directories from PolyWAN (`ProtectHome=`), so it cannot tell what `~/.ppprc` changes. Options on pppd's command line or in a file of `/etc/ppp/peers` come after `~/.ppprc` and are always read.
- The PPP device was renamed after pppd started.
- The system clock was set after the line came up (a router without a real-time clock, before its first time synchronisation) and PolyWAN first started in that boot after the clock was set: PolyWAN compares the pid file's time with the process's start through the clock offsets it has seen during the boot. A restart of the line or of the machine identifies it again.

On Linux 6.19 to 7.0 (Ubuntu 26.04's kernel among them) the kernel sends a PPPoE line's accelerated packets with an empty destination hardware address, which the provider's equipment discards: there an identified PPPoE line is not eligible, with the reason `kernel_pppoe`, and its connections take the normal path; the rest of offload is unaffected. Linux 7.1 has the fix, and kernels before 6.19 are not affected.

### Returning connections to the normal path

An accelerated connection keeps the route, the next hop's hardware address and the address translation it had when it was admitted. Whenever something changes that could route or filter it differently, PolyWAN returns every accelerated connection to the normal path once (a retirement); each is accelerated again once its packets have passed in both directions anew. PolyWAN retires at its own changes (reloads, policy and selection changes, path withdrawals, the kill switch, UDP recovery and `reset-udp-flows`), at every route, rule or nexthop change of other software in any table (a Router Advertisement route that expires included), at every change of the nftables ruleset by other software, at every change of IPsec policies and security associations (rekeys included), when a neighbour's hardware address changes or a bridge's client moves to another port, at link changes in an eligible interface's stack (its state, master, MTU, address, name, VLAN settings), and at startup and after lost notifications. Events arriving within 20 ms are handled together. The status counts the retirements by cause (`offload.retirements`); with `"auto"`, more than 60 in 30 s suspend offload (`offload_retirement_storm`), since they cost more than offload saves.

What this means for connections:

- **The routing interval.** After a change that requires a retirement, connections already accelerated may keep following their previous route until the retirement's first step is applied; new connections are not affected. Measured on a Raspberry Pi 4 (Linux 6.18, nftables 1.1.3) with 1 000 accelerated connections and background load, from the end of another program's route insertion to the last packet on the previous route: IPv6, median 69 ms, 99th percentile 176 ms, maximum 413 ms; IPv4, no packet on the previous route after the insertion returned, in 300 attempts. In production add up to 20 ms during which PolyWAN gathers events, and more when a retirement or another change of PolyWAN's table is already running. The interval depends on the hardware, the number of connections and the load; there is no fixed maximum.
- Connections that only receive never return to the shortcut after a retirement; sparse ones return at their next exchange in both directions.
- **UDP on kernels before 6.14.** Each retirement, and every other removal of the flowtable (a suspension, a stop, `cleanup`, `remove-offload`), lets an accelerated UDP connection's conntrack entry live only for `net.netfilter.nf_conntrack_udp_timeout_stream` minus `net.netfilter.nf_flowtable_udp_timeout`: 90 s of silence with the defaults instead of 120 s, renewed by its next packet. A UDP connection silent for longer loses its entry, its line and its address translation. PolyWAN suspends offload when these settings leave less than 60 s (`offload_udp_timeout`).
- A new connection that reuses the exact addresses and ports of one that ended less than 30 s earlier, through the same interfaces, inherits that connection's evidence until the next retirement.
- A change of offload alone (a suspension or its end, an interface that becomes eligible or stops being so, a changed ruleset whose inspection holds the objects back) replaces only offload's objects: the rest of PolyWAN's table stays, with the kill switch's record of blocked destinations not read yet and the counters the status shows.

### A kernel defect and its workaround

Every supported kernel, up to at least Linux 7.3-rc7, has a defect: after a route change, a connection admitted into a new flowtable while the old one still exists loses its conntrack offload flag when the old one is destroyed, and stays accelerated without it. Conntrack then no longer extends the connection's entry, which expires about one day after the admission while the traffic goes on, and the router forgets the connection's line and address translation; before Linux 6.14 the same teardown also shortens the entry's timeout, so that a UDP flow loses its entry about 90 s later with the default timeouts. PolyWAN works around it by retiring in two steps, each its own run of `nft`: the first removes the flowtable, returning every accelerated connection to the normal path, and the second creates it again, so that the new flowtable never exists beside the old one. The workaround will be removed once every supported kernel has a fix. Two rare paths remain, with the same consequence for the connection concerned (its entry expires while it is still in use):

- a connection that the kernel ends after about 30 s of silence, right before a route change, is ended a second time in the same flowtable, which clears the flag of its successor with the same addresses and ports;
- another program deletes PolyWAN's table through a netfilter socket that it keeps open, and that socket is released only after PolyWAN's next change.

The status's count of accelerated connections (`offload.flowtable.connections`) reads the offload flag, so a connection hit by the defect is not counted: the count is approximate.

### What offload changes for you

- A rule of your ruleset that drops a whole direction of established connections applies to accelerated connections from the retirement that its installation causes, normally within a few tens of milliseconds. A rule that acts on some packets of established connections (rate limits, quotas, TCP flags, packet lengths) suspends offload while it is there; see [flow offload is suspended](troubleshooting.md#flow-offload-is-suspended), which also states the two residuals accepted there: rules that match only TCP SYN packets, and drops of IPv6 packets with a type 0 routing header.
- Counters and logging in other tables miss accelerated packets. The flowtable's own counters are in the status (`offload.flowtable`; packets and bytes with `net.netfilter.nf_conntrack_acct = 1`).
- Accelerated TCP connections are tracked with relaxed window checking for the rest of their life, also after a retirement.
- Connections with a conntrack helper (FTP, SIP) are never accelerated.
- The kill switch keeps its full guarantee: accelerated connections were admitted only after passing it in both directions, and every change of it retires.
- On a bridge downlink, the shortcut sends the downlink direction directly to the client's port. A client that changes its hardware address or moves to another port is restored by the retirement on the neighbour or forwarding-database notification; on networks where this happens all the time, set `offload = false` on that interface. Accelerated frames skip the bridge's learning, so the client's forwarding entry can age out while its connections run: PolyWAN keeps the last port of each address after its entry ages out, and other hosts' frames to that client are flooded until the bridge learns it again. PolyWAN follows up to 16 384 addresses of each kind (neighbours, forwarding entries) on the eligible interfaces; beyond that it warns with `offload_neighbour_overflow`.
- PolyWAN records the evidence of each connection in sets of 16 384 entries per interface, family, protocol and direction; a full set leaves new connections on the normal path, drops nothing, and warns with `offload_evidence_pressure` when it lasts.
- Fragments, path MTU signalling and IPv6 extension headers take the normal path; the signal of a smaller path MTU reaches the sender of an accelerated connection.
- Static source NAT (`nat = "snat"`) works with offload: accelerated connections leave with the static address, translated exactly as without offload.
- Connections protected by IPsec are never accelerated, below.

### IPsec and flow offload

PolyWAN never accelerates a connection whose packets the kernel routes into an IPsec policy, in either direction, whatever installed the policies (strongSwan, libreswan or `ip xfrm`): its admission and evidence rules both require that the packet is not routed into IPsec. Accelerated, such a connection would let through a cleartext packet spoofed as the protected peer, and with the translation before IPsec (policies that name the uplink's address) the shortcut would send the connection in cleartext. Other connections on the same line are accelerated as usual. Every change of IPsec policies and security associations, rekeys included, is a retirement (counted as `ipsec`), so that evidence recorded before a tunnel came up cannot admit its connections. PolyWAN learns of those changes from the kernel's IPsec netlink interface (the `xfrm_user` module); on a kernel without it, with policies set through the older PF_KEY interface (racoon, strongSwan's `kernel-pfkey` plugin), no change is noticed, and a connection accelerated before a tunnel came up keeps its cleartext path until another retirement or until it ends. PolyWAN warns about it with `offload_ipsec_unfollowed` in the status and in `check-config` while the kernel has PF_KEY loaded (`/proc/net/pfkey` exists) and no `xfrm_user`: there, make `xfrm_user` available (load it, or install the package that has it) and restart PolyWAN, or set `flow_offload = "off"`; if nothing uses PF_KEY, unload it (`modprobe -r af_key`) and the warning ends at the next full check. What remains:

- A tunnel that comes up while a connection to its networks is accelerated lets that connection's packets through in cleartext until the retirement its policies cause (the routing interval above).
- Policies written by hand that protect only the packets arriving from the peer, which IKE daemons never install: PolyWAN looks at where packets are routed, so such a connection is accelerated; its packets towards the peer leave unprotected, as the policies say, and its accelerated packets from the peer skip the policy check.

With strongSwan on the router:

- A site-to-site tunnel whose policies name your LAN's networks works on a masqueraded line: PolyWAN does not translate traffic that the kernel routes into the tunnel (see [NAT](#nat)).
- An IKEv2 client on the router that receives a virtual address does not change the line's source: PolyWAN does not choose that address as the line's source while the line has an address inside one of its networks (see [discovery](#discovery); on a line with only a single /32 of its own, set `source`).
- charon adds a routing rule of its own at priority 220 for its routing table, in both families, also with `install_routes = no`, and `check-config` and startup warn about it (`foreign_rule_before_range`: "ipv4: the rule at priority 220 precedes PolyWAN's rules; PolyWAN's invariants do not cover the traffic it matches"). The rule sends to strongSwan's table only the traffic that matches a route there, the routes charon installs for its tunnels; with `install_routes = no` the table stays empty, and `routing_table = 0` makes charon add neither table nor rule, which ends the warning. In strongSwan's configuration, for example a file of `/etc/strongswan.d` on Debian and Ubuntu:

```text
charon {
    # No routes of strongSwan's own for the tunnels: the kernel's IPsec policies decide.
    install_routes = no
    # No routing table and no routing rule of strongSwan's own
    # (its rule at priority 220 would come before PolyWAN's rules).
    routing_table = 0
}
```

### Stopping, crashes and other service managers

Every stop of the daemon removes the flowtable and the admission and evidence rules, whatever `on_shutdown` keeps: accelerated connections return to the normal path, and nothing is accelerated while PolyWAN is not there to retire. After any exit of the daemon, a crash or SIGKILL included, the packaged unit runs `polywan remove-offload` (`ExecStopPost=`), which applies the removal PolyWAN prepared at startup in its runtime directory; when that fails, the unit ends in the failed state. Empty offload chains and sets, which accelerate nothing, may remain until the next start replaces them. `remove-offload` does nothing while another PolyWAN process holds the instance lock (`/run/polywan/lock`): a running daemon owns its flowtable, and when another command holds the lock after the daemon's exit, the next start removes what is left. A kernel panic or a power loss leaves nothing behind.

Under another service manager (see [installation](installation.md#without-systemd)), run `polywan remove-offload` as root after every exit of `polywan run`, whatever its exit status, before starting it again: otherwise the flowtable of a daemon that crashed keeps accelerating connections along routes and filtering that nothing updates any more.

Right after a start, the status can show offload `active` a moment before the flowtable is installed: `active` means that offload is allowed, and connections are accelerated once the objects are in place. When the kernel refuses PolyWAN's table with the offload objects but accepts it without them, PolyWAN keeps it without them and suspends offload (`offload_install_failed`); when the table fails by itself (`apply_failed`), PolyWAN retries it without the offload objects until it applies, then offers them again.

## System settings

With `routing.manage_sysctls = true` (the default) PolyWAN sets, for each managed family, and records the previous values in its state directory (forwarding excepted, see below):

- forwarding, in a configuration with downlinks: `net.ipv4.ip_forward = 1`, `net.ipv6.conf.all.forwarding = 1`;
- the multipath hash: with `routing.multipath_hash = "addresses"` (the default), `fib_multipath_hash_policy = 3` and `fib_multipath_hash_fields = 0x0003` (source and destination addresses only); with `"layer4"`, `fib_multipath_hash_policy = 1` (addresses, protocol and ports);
- ARP, while IPv4 is managed: `arp_ignore = 1` and `arp_announce = 2`, always as a pair;
- on each uplink interface: IPv4 `rp_filter = 2` (loose) and `src_valid_mark = 1`, and `ignore_routes_with_linkdown = 1` for each managed family.

Per-interface settings are re-applied when the interface is recreated, and a path is not ready while they could not be applied. `ignore_routes_with_linkdown` makes the kernel stop choosing a multipath member as soon as its interface loses carrier, before PolyWAN withdraws it. `src_valid_mark` makes the reverse-path check of inbound packets use the mark PolyWAN set in prerouting; without it, port forwarding fails the check. Probe replies carry no mark: their IPv4 reverse-path check succeeds through the source rule of the probe's source address, so do not remove or override those rules (the difference is visible only with an empty active set, because loose mode accepts a packet for which any route exists). PolyWAN never changes `net.ipv4.conf.all.rp_filter` or `accept_ra`. IPv6 has no `rp_filter`: an nftables `fib`-based reverse-path filter must include the mark in its lookup and run after PolyWAN's prerouting chain, and on Linux 7.1 it needs a main table without IPv6 default routes (see the [reverse-path filtering recipe](recipes/reverse-path-filtering.md)).

**Forwarding.** In a configuration with downlinks, PolyWAN turns it on while the family is managed, and it never turns it off: not in host mode, where it never changes it, not at stop or `cleanup`, and not after a reload that removes the last downlink or a family. It is not recorded as a value to restore. The consequences: the host forwards whatever its firewall allows; IPv6 forwarding left on keeps the kernel's Router Advertisement processing off on interfaces with `accept_ra = 1`; a reboot, or you setting the sysctl, undoes it.

**Multipath hash.** The setting is global to the network namespace: it applies to every multipath route, the router's own traffic included, never to a single policy. With `"addresses"`, connections between the same two addresses use the same member as long as the members and their weights do not change; affinity is per address pair, not per client, so a client that reaches several servers is spread over the members. A change of members or weights remaps part of the address pairs for new connections: about a quarter when the weights go from 1:1 to 3:1, about half when a third member is added. With `"layer4"` the ports are hashed too, which spreads the connections of one pair; on Linux 6.1 the router's own TCP connections to one destination then all take one member, because the first lookup sees port 0.

**ARP.** `arp_ignore = 1` stops an uplink from answering ARP for the addresses of other interfaces (wrong-MAC replies when two lines share a subnet) and from answering a network manager's duplicate-address probes for an address that is already local; `arp_announce = 2` completes it. With `routing.arp_interfaces = "uplinks"` (the default) the pair is set on each uplink interface and re-applied when the interface is recreated; with `"all"` it is set on `net.ipv4.conf.all`, which the kernel combines with each interface's own value by taking the larger, so that every interface, uplink or not, is covered from its creation. `net.ipv4.conf.default` is never changed. What `arp_ignore = 1` breaks: replies through the paired interfaces for addresses configured on the loopback or on another interface (LVS direct routing, anycast on the loopback, some high-availability set-ups). With `"uplinks"`, a recreated uplink answers as before until the pair is re-applied, a window as long as the re-application takes (about half a second in tests), which `"all"` does not have.

With `manage_sysctls = false`, PolyWAN changes nothing and warns at startup about every value that differs (the ARP pair is compared in the scope `arp_interfaces` selects, forwarding only in a configuration with downlinks). On cleanup, a value is restored only if it still is the one PolyWAN set; a reload that relinquishes a setting (a change of `arp_interfaces`, `manage_sysctls` turned off, an uplink or a family removed) restores it the same way, after the settings that take its place are applied. A value that someone changes while PolyWAN manages it is set again at the next full reconciliation (`routing.reconcile_interval`), and counts as a removal by another program (see [Keeping the kernel in line](#keeping-the-kernel-in-line)).

## Traffic of the router itself

Connections that the router itself opens (DNS lookups, package downloads, a VPN client) follow three cases:

- **Not bound** to an address or an interface: they are new connections like the forwarded ones: local policies first, then the default stage, balanced over the active set and pinned to the uplink they left through; while the active set is empty they are rejected, so services of the router that need the internet stop working until an uplink is usable again.
- **Bound to an uplink address** (the program chose the source address): the source rule of that address (1300 + N) sends them through its uplink, whatever the active set, also when the uplink is drained. If the uplink is not ready they are rejected, except an overlay's transport, which continues through another line (rule 1364). Replies of the router's services to inbound connections take this route, or the pinned one, too.
- **Bound to an interface**: the program made an explicit egress decision, by `SO_BINDTODEVICE` (any socket), by `IP_UNICAST_IF` or `IPV6_UNICAST_IF` (datagram and raw sockets only: the kernel ignores them for TCP), or by the interface index given with `IP_PKTINFO` or `IPV6_PKTINFO` on a send (for example `ping -I wan0`). PolyWAN guarantees only that such traffic never leaves through another interface, not that it reaches its destination, because the kernel treats it specially. A lookup constrained to an uplink's interface that no earlier rule answers is answered by the rule at 1466 from the main table's routes through that interface, so it uses the next hop the operating system configured for that line (NetworkManager depends on it to reach a VPN server); an overlay's transport instead goes on to the default stage (rules 1264 and 1364), still restricted to that interface, and is rejected there when that line is outside the active set or has no route, unless the line's portal-login window is open. When the main table has no such route:
  - IPv4: when the lookup constrained to the interface fails (no route, or a reject rule or route), the kernel treats the destination as on-link on that interface. On Ethernet the router then sends ARP requests for the destination itself and the packet is generally lost; on a point-to-point link it goes to the peer. PolyWAN's reject rules do not stop this traffic, and pinned connections bound to an interface are not rejected either.
  - IPv6: a lookup constrained to the interface that finds no route fails with `ENETUNREACH`. For connected sockets and datagrams without a source address the kernel then selects a source and repeats the lookup; that selection is not restricted to the bound interface and may pick another interface's address. If the address belongs to an uplink, the second lookup uses that path's table (or its source guard); otherwise the lookup fails again. Source selection itself can fail too.
  - IPv4 connected sockets behave like IPv6 for the second lookup: the source chosen by the on-link fallback is matched by its source rule.

  Traffic bound to an interface is exempt from drain, and outside the guarantees of new connections and of no leak.

**Programs that mark their own sockets.** A program of the router that marks its sockets (`SO_MARK`) with bits outside PolyWAN's field skips the declared overlays and the VPN default: its new connections are balanced over the lines, or blocked by the kill switch. While an overlay is declared or a VPN default is in use, PolyWAN reads the kernel's socket tables at startup, at each full reconciliation and whenever a derivation or the VPN default changes, and reports such sockets as information (`foreign_mark_socket`), naming the program that holds each one when the descriptors in `/proc` show it, and its systemd unit. Sockets that live only between two reads, and marks that firewall rules write on each packet, are not seen. When the kill switch rejects the connections of such a socket, its blocked destinations in `polywan status --details` name the program.

**The IPv6 retry.** Unbound IPv6 traffic that has no source address and whose first lookup is rejected (for example because the active set is empty) takes the same kernel retry: the kernel selects a source among the addresses of every interface and repeats the lookup, and the source rule of that address then routes the connection through that address's path while it is ready, also when that uplink is drained, has no `priority` or is outside every selection. PolyWAN cannot tell this retry from traffic bound to the address. With the kill switch on, the retry leaves directly through an uplink only where one of the kill switch's exceptions applies.

DHCP, DHCPv6, Router Solicitations and Advertisements, neighbour discovery and PPP negotiation keep working with an empty active set, with two exceptions that can prevent initial acquisition of a lease as well as its renewal:

- a unicast DHCPv4 renewal towards an off-link server (a provider relay) whose route lookup is not bound to the leased address (ISC dhclient and dhcpcd do this) is unbound traffic: it is rejected while the active set is empty and balanced otherwise, and the client then depends on the broadcast rebind at T2;
- DHCPv6 messages sent to a unicast address announced by the Server Unicast option follow ordinary routing, and PolyWAN does not guarantee their delivery independently of the active set. If a Request goes out through an uplink from which the server is unreachable, acquisition of an address or delegated prefix can fail, and retransmissions can keep choosing that uplink.

The remedies are to omit the Server Unicast option at the server, or to use a client or mode that ignores it (NetworkManager's internal client and dhcpcd outside manager mode do). Clients that bind the renewal to the leased address (systemd-networkd, NetworkManager) use the address's source rule and are not affected. See [troubleshooting](troubleshooting.md#dhcp-leases-not-renewed-or-not-acquired).

### DNS servers of a line

Providers' DNS servers often answer only their own customers. A DNS forwarder on the router, such as dnsmasq or unbound, that was given the DNS server of one line (by DHCP, by a PPP session or by hand) sends its queries as unbound traffic of the router, and PolyWAN balances them like any new connection: some of them can leave through another line, where that server does not answer, and names then fail to resolve now and then.

With downlinks, PolyWAN reads the DNS servers each line received, from:

- systemd-resolved, per link;
- NetworkManager, from the configuration of the line's device;
- resolvconf, the per-interface records of Debian's resolvconf and of openresolv;
- dhcpcd's own per-interface records;
- pppd's `usepeerdns` file, only when a single line is a PPP interface, because that file names no interface.

A server it cannot attribute to one line raises nothing. For a server that is not on the line's own network, and that no local policy keeps on that line (a local policy that matches the traffic to it, comes first among those that do, and selects only that line, by `uplink` with `fallback = "block"` or by a single-tier strategy with `last_resort = "block"`), the status shows `provider_resolver_unpinned` (info), naming the server and giving the remedy: if a DNS forwarder on this router uses that server, keep its queries on the line with a local policy.

```toml
# Keep the queries of dnsmasq to fiber's DNS server (203.0.113.53) on fiber.
# Update the destination if fiber's DNS server changes.
[[policy]]
name = "dns-fiber"
scope = "local"
unit = "dnsmasq.service"            # the forwarder's systemd unit
destination = "203.0.113.53/32"     # the DNS server the provider gave fiber
uplink = "fiber"
fallback = "block"                  # never send them through another line
```

With `fallback = "block"` the forwarder's queries to that server fail while fiber is down, instead of leaving through a line where the server does not answer; the forwarder then needs another server to fall back to, which is the alternative below. The queries that systemd-resolved sends bound to the link they belong to are not affected: they already leave through that link's line (see "bound to an interface" above), and need no policy.

The alternative is to give the forwarder public resolvers (the ones of several operators that the default health targets name are reachable from every line) instead of, or beside, the provider's server: they answer through any line, so no policy is needed, and the finding does not apply to servers you configure yourself that are not a line's own.

## Living with NetworkManager

Whether NetworkManager configures the uplinks of a router or the Wi-Fi of a desktop, these points apply. The [NetworkManager recipe](recipes/networkmanager.md) has a complete router setup.

- **Routing tables.** NetworkManager removes routes only in the tables it manages. PolyWAN's tables (with the default `routing.table_base`, 1000 to 1191 for each family) must never be used as the `route-table` of a NetworkManager profile.
- **WireGuard.** A WireGuard profile is configured with the settings PolyWAN prints when it cannot derive the overlay (`overlay_not_derived`, in the status and in `check-config`): a firewall mark that is not zero and outside PolyWAN's mark bits, and the tunnel's routes in a single routing table; the message names what to change.
- **Renamed devices.** NetworkManager's automatic profiles follow a device across renames, as an uplink named by `permanent_mac` does; an uplink named by `interface` needs the new name in the configuration.
- **Restarts.** NetworkManager reactivates a device you disconnected by hand when it restarts, so a line you took down with `nmcli device disconnect` comes back; to stop using a line without it, drain it (`polywan drain`).
- **Address conflict detection.** Without the ARP settings PolyWAN applies (`arp_ignore = 1` and `arp_announce = 2`, see [system settings](#system-settings)), a line can stay connected without IPv4: NetworkManager's address conflict detection mistakes the machine's other interface on the same network for another host. Leave `routing.manage_sysctls` on, or set the pair yourself.
- **Connections that a line loses.** Programs replace the connections of a line that goes down; PolyWAN never moves an established connection to another line. A call or a game in progress continues on another line only when the application reconnects, because UDP recovery covers forwarded flows only, not the machine's own.
- **IPv6.** Privacy addresses keep working.
- **Login pages.** NetworkManager's connectivity state of each device, which any user can read, tells a program such as a desktop companion that a line is behind a captive portal (`portal`). PolyWAN reads it as well and shows `portal_detected`; see [portal-login](api.md#portal-login) and [behind a hotel or café login page](troubleshooting.md#behind-a-hotel-or-café-login-page). Turning the connectivity check off also turns that detection off.
- **A VPN started before PolyWAN.** A VPN that replaced a line's default route before PolyWAN started leaves no gateway to retain: give the line a static `gateway` (see [discovery](#discovery)).

## The kill switch

With `routing.overlay_kill_switch = true`, no traffic leaves directly through a line: it leaves only inside a declared overlay (a WireGuard or Tailscale VPN), apart from a short list of exceptions (the replies of connections that arrived on the line, PolyWAN's probes, the overlays' own transport, neighbour discovery and DHCP, ICMP errors, the connections a policy authorises on the line, and, when you allow it, the local network). While no overlay is usable, new connections that would leave directly are rejected; nothing falls back to the lines.

**Who can claim a policy's authorisation.** A local policy that sends a group directly through a line lets that group's connections out of the line while the kill switch is on. For a `user` or `unit` policy, only that user's or that service's programs get it. For a `launcher` policy, any member of `api.group` can launch any program in the group, and for an `application` policy, any user can give any of their programs the application's id (see [applications](#applications)): such a policy lets those users send any program's connections directly through the line.

**Stopping and booting.** With `routing.on_shutdown = "keep"` (the default) the kill switch's filter stays in place while PolyWAN is stopped, without repair; with `"cleanup"` it is removed with PolyWAN's other objects at every stop, and protection ends when the cleanup begins. The log line at the stop and `polywan cleanup` say which. Nothing is protected during boot before PolyWAN first installs the filter, its own installation steps before it included, nor while the filter or the rules that let the VPN's own traffic out are missing, between another program's removal and PolyWAN's repair.

### What the kill switch blocks that you may not expect

- Destinations on the lines' own networks: the printer, the NAS, the modem's web page, and the providers' DNS resolvers. `overlay_kill_switch_allow_local_network = true` allows the private ones; a local policy that sends a destination through a line authorises it too.
- Traffic of the router bound to a line (a program that binds its socket to `wan0` or to the line's address), and destinations that the main table routes through a line with a specific route, unless a policy authorises them.
- Connections that existed before the kill switch was turned on, without an authorisation: they are reset.
- The fallback of a falling-through policy onto lines outside its selection while no overlay is usable: those connections are rejected.
- Programs that send UDP on unconnected sockets: when the final stage drops their packets, they wait for a timeout instead of failing at once.
- VPNs other than the declared overlays (OpenVPN, IPsec, a WireGuard interface that is not an `[[overlay]]`): their transport is blocked like any other traffic, so they cannot connect.
- A family that no line enables (IPv6 on an IPv4-only configuration) through the default route of any other interface: a phone's USB tethering, a modem, a PPPoE line you did not declare, an OpenVPN tunnel, another router on your LAN that announces itself as the IPv6 gateway (see [families no line enables](#families-no-line-enables)).
- The kernel's IPv6 retry (see [traffic of the router itself](#traffic-of-the-router-itself)) is covered only while the kill switch is on.
- Tailscale: its start depends on the marks it sets on its own connections. Its unmarked connections can use another usable overlay, and those routed directly through a line are blocked unless an exception permits them. Once PolyWAN has recognised the Tailscale overlay, its marked connections leave the lines directly as its transport, which includes its DNS over HTTPS through Tailscale's relay servers and its relay and STUN attempts. Marked connections it opens in the first milliseconds after `tailscaled` starts, before PolyWAN has recognised it, are rejected and retried; in tests Tailscale was running 6 to 7 seconds after `tailscaled` started, against about 5 seconds without the kill switch. This behaviour depends on Tailscale's own: it was tested with Tailscale 1.104.1, with a self-hosted control server in the automated tests and with Tailscale's official control service once per feature release; another version may mark its connections differently.

### Families no line enables

When no line enables a family (IPv6 on an IPv4-only configuration, for example), PolyWAN does not route that family: without the kill switch it follows the system's own routes. With the kill switch on, the lines block it (the status says so with `kill_switch_unmanaged_family` when a line offers it), and PolyWAN adds four policy routing rules for that family just before the system's main table, at priorities 32500 to 32503: they let the family use the main table's routes to specific networks and the declared overlays' transport, and stop everything that would follow a default route (or a route of `/1` or shorter, `/7` for IPv6). So nothing of that family leaves through the default route of an interface PolyWAN does not know: a phone plugged in for USB tethering, a modem stick, a PPPoE line you did not declare, an OpenVPN tunnel, another router announcing itself on your LAN. The rules exist before any such interface appears, so there is no moment, when it arrives or when its default route comes seconds later, in which traffic slips out. Programs get "network unreachable" at once, and the devices behind the router an ICMPv6 "destination unreachable".

Routes to specific networks keep working, through any interface: a tunnel to another office, a connected network, your downlinks. Rules other software installs before priority 32500 keep their effect (Tailscale's own rules, for example, which carry its addresses and its exit node); when such a rule applies to all traffic and its table sends the family out through the default route of an interface that is neither a line nor a declared overlay, the status and `check-config` warn (`foreign_rule_before_range`), naming the rule and the interface; rules placed after the main table, like those `wg-quick` or systemd-networkd add without a priority before PolyWAN first started, are never reached, and the status names each with the remedy (give it a priority below 32500). The status and `check-config` name each interface whose default route of that family is blocked (`kill_switch_unmanaged_default`), with what to do: declare it as a line with the family enabled, or turn the family off on it.

Two cases are not covered, both from how the kernel works:

- A program on the router that binds its socket to such an interface by name (`SO_BINDTODEVICE`, `ping -I ppp0`, an "outgoing interface" option) still sends IPv4 through it: the kernel treats an IPv4 lookup bound to an interface that finds no route as a destination on that interface's link. Over IPv6 the same socket gets "network unreachable". The same holds in a family PolyWAN manages, for every interface that is not a line.
- For IPv6 the kernel keeps, for some minutes, a cached route to a single destination when a path needs smaller packets or a router redirects (a path MTU exception). Such a cached route would get past the rules for its destination, so PolyWAN deletes the ones that hang under these default routes when the kill switch is installed and at each full reconciliation (every minute by default, `reconcile_interval`). Traffic that legitimately uses such a default route (a declared overlay's transport, a rule of another program placed before 32500) can create a new one meanwhile, which then lets other traffic to that same destination through until the next deletion: in practice the VPN's server or Tailscale's servers. Nothing is deleted while PolyWAN is stopped. The kernel cannot delete a cached route that hangs under a default route other than the first of its kind; ordinary traffic does not use those (unless those default routes are multipath), only programs bound to that interface, until they expire.

### The local network

By default the kill switch also blocks the devices on a line's own network: the printer, the NAS, the modem's web page. To reach them, allow the local network:

```toml
[routing]
overlay_kill_switch = true
# Let traffic to the private devices on each line's own network pass
# outside the VPN (never DNS). Off by default.
overlay_kill_switch_allow_local_network = true

[[overlay]]
interface = "wg0"
```

PolyWAN derives each line's local networks from the routes the system holds for it, and follows them as they change: the main table's routes through the line without a gateway (the subnet a DHCP server gives the line, a PPP peer, the on-link prefix of a Router Advertisement), kept only where they lie in the private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `fc00::/7`), plus the IPv6 link-local range `fe80::/10`, the discovery groups (`224.0.0.0/24`, `239.255.255.250`, `239.255.255.253`, `255.255.255.255`, `ff02::/16`, `ff05::c`) and the private broadcast address of the line's subnet. Every prefix that a declared overlay's tables route is cut out, discovery and broadcasts included: what the VPN carries stays in the VPN. While the VPN is down (its interface gone: restarting, reconnecting, not started yet), PolyWAN keeps cutting what it routed when last up, remembered in the state directory across restarts, together with the `AllowedIPs` of its wg-quick file and NetworkManager profiles, and Tailscale's own ranges (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`); a VPN PolyWAN has never seen up and that has no readable file cuts nothing until it comes up. So a VPN whose range also holds your local network (`AllowedIPs = 192.168.0.0/16` beside a network `192.168.1.0/24`) keeps that network out of the exception while the VPN is up as while it is down, since PolyWAN cannot tell your network from one that announces the VPN's addresses to take that traffic; the status says so (`local_network_not_covered`), and a local policy for a device reaches it directly through the line. Prefixes of `/1` or shorter (`/7` for IPv6) never count. DNS never passes this way, on TCP or UDP port 53 or 853. `polywan status --details` shows, per line, the local networks allowed and the on-link prefixes left out with the reason (`public`, `overlay_routes` with the overlay, `default_like`), and how many packets the exception let through; online `check-config` lists the same prefixes.

What this setting trusts: the network each line is attached to, within these bounds, on every network the line joins (a laptop's Wi-Fi in a hotel too). Beyond unicast to local devices it lets out discovery traffic, which carries names (mDNS, LLMNR, NetBIOS), and the site-scoped discovery groups, which can reach beyond the link and carry more than discovery. A proxy on the local network, configured or announced by WPAD, carries web traffic outside the VPN, and DNS over HTTPS to a local address cannot be told apart from other web traffic and passes. Names that only the local network's DNS serves (`printer.lan`) do not resolve through this exception, while `.local` names that mDNS resolves can. A hostile network can still claim private ranges that no declared overlay routes; no public IPv4 address and no global IPv6 address ever counts as local, whatever a network announces (a DHCP option 121 route, a short subnet mask, a Router Advertisement's on-link prefix: the technique of CVE-2024-3661). Devices on a public IPv4 local network, or reached by a global IPv6 address, need a local policy that sends them through the line.

With `on_shutdown = "keep"` the allowed local networks stay in place while PolyWAN is stopped, so that a restart or an upgrade does not cut a running file transfer; a destination that stops being local meanwhile stays allowed, for any traffic routed to it through that line, until PolyWAN starts again and derives them anew, indefinitely if the restart fails or is disabled.

When the kill switch rejects traffic to a line's own network, the status says why and what to do, with severity `info`, since the kill switch works as configured: `local_network_blocked` (the setting is off), `local_network_dns_blocked` (DNS to a local address; use the VPN's DNS server, or a local policy for a resolver you trust) and `local_network_not_covered` (a public address, or one inside an overlay's routes; when the line's network announces internet addresses as local, with a prefix shorter than `/16` or `/48`, the status says so instead: this is how the attack known as CVE-2024-3661 tries to take traffic out of a VPN, and PolyWAN keeps that traffic in the VPN). Each clears 10 minutes after the last such rejection.

### VPN servers and control servers given by name

With the kill switch on, nothing leaves the lines before the VPN is up, so a WireGuard `Endpoint` given by name cannot be resolved, and neither can a Tailscale control server given by name when no other declared overlay is usable. PolyWAN warns about it at startup, in `check-config` and in the status (`wireguard_endpoint_name`), from `/etc/wireguard/INTERFACE.conf` and from NetworkManager's WireGuard profiles in `/etc/NetworkManager/system-connections` (it reads only the files owned by root and not writable by others, and keeps nothing of them but the names); without a name in these files, the status also gives the hint when the kill switch rejects the router's DNS while the overlay waits for its tunnel. There are two remedies: give the server as an IP address, or let the router resolve names for a short time while the overlay starts:

```toml
[[overlay]]
interface = "wg0"
# While wg0 starts and its server's name is not resolved yet, let the
# router's own DNS queries leave the lines outside the VPN, for at most
# 2 minutes, at most once in 10 minutes. Off by default.
bootstrap_dns = true
```

A window opens, with the kill switch on and a line ready, when the overlay's interface exists with no peer or with a peer that has no endpoint (for Tailscale: while `tailscaled` needs to log in or is starting), at startup, when the option is turned on, when the interface appears and when a line becomes ready. While it is open, new DNS queries of the router itself (TCP and UDP ports 53 and 853) pass through any line; DNS of the devices behind the router, and every other port, never do. It closes as soon as every peer has its endpoint (Tailscale: once `tailscaled` runs), after 2 minutes, when the option or the overlay goes, and at a stop; DNS connections still open then lose the exception. `polywan status --details` names each overlay that keeps it open and until when ("DNS bootstrap open for wg0 until …"), and when the next window may open. Each opening is written to the window record in the state directory first; while that record cannot be written, or was found missing at startup, no window opens.

The privacy cost: while a window is open, every name the host resolves leaves the machine outside the VPN (in clear on port 53, encrypted to the resolver on port 853), including unrelated programs' queries and, on a router, the local resolver's upstream queries for the downlinks. Peers deliberately without an endpoint keep the window open for its 2 minutes. Not covered: resolvers that are reachable only inside the tunnel, a name resolved again while the tunnel's routes are already installed, and managers that install routes before they resolve; an IP address as `Endpoint` avoids all of these. For WireGuard the window relies on the tool retrying a name resolution that failed while the kill switch rejected it: wireguard-tools retries a temporary failure; a tool that gives up at once fails before the window opens. Port numbers do not prove that traffic is DNS. In a family no line enables, the window does not open the default route (see [families no line enables](#families-no-line-enables)): on an IPv4-only configuration, IPv6 resolvers that a line announces and that are reached through a default route stay unusable while the kill switch is on; give the server as an IP address, or use a resolver reached over IPv4 or through a route to its network.

### What the kill switch tells you

`polywan status --details` lists the destinations the kill switch blocked, most recent first, with the line, the counts of rejected packets (a program's retries count each time) and when it first and last saw them, and says what explains each: the local network, a family the line does not enable, a program on the router marking its sockets outside PolyWAN's field (named from the kernel's socket tables), a declared overlay's own connections before PolyWAN recognised it, DNS blocked while the VPN is not up yet, or nothing known. Each destination of the last two kinds is reported once with the event `kill_switch_blocked`, at most 16 destinations in any 10 minutes; beyond that, one log line counts the others, and the status lists the most recent. Blocked DNS (TCP and UDP ports 53 and 853) gets this message: "The kill switch blocked the router's DNS queries to ADDRESS:PORT/PROTOCOL: names cannot be resolved through the lines until the VPN is up. If this is your VPN's server, use a supported declared overlay, or turn off the kill switch to allow unprotected uplink traffic." ("DNS queries from the downlinks" for your devices' queries); this is expected while the VPN connects. Any other destination gets this one: "The kill switch blocked connections to ADDRESS:PORT/PROTOCOL. Undeclared VPNs cannot establish their transport under this configuration. If this is your VPN, use a supported declared overlay, or turn off the kill switch to allow unprotected uplink traffic." A port alone never names a program. PolyWAN reads the kernel's record of blocked destinations about every 10 seconds; a configuration reload, or the repair of PolyWAN's table after another program changed it, replaces the whole table and empties the record, so a destination blocked only once in the few seconds before may go unlisted (a program that retries is recorded again at its next attempt). Changes confined to offload's objects (a suspension, a resumption) keep the record; a recovery that replaces the whole table, after one of them failed, does not.

For a Tailscale overlay, when `tailscaled` has not been running for more than a minute under the kill switch, the status shows its state and its own health message, with how many of its packets the kill switch rejected (`tailscale_not_connected`). When its control server is not on port 443 and such rejections were counted, it adds a possible cause, remedy first: restart `tailscaled`; serving the control server on port 443 avoids it. It also suggests `polywan portal-login` in case the network needs a login.

While Tailscale starts, the kill switch may occasionally report a destination on port 443 with the undeclared-VPN message above: in tests, a connection of the router to port 443 of the address its control and relay servers shared left without Tailscale's mark and was blocked. If Tailscale then connects (`tailscale status` shows it connected), there is nothing to do; a destination whose count of blocked packets keeps growing in `polywan status --details`, or one on another port, is not this case. When `tailscaled`'s settings give the control server by IP address (`--login-server http://192.0.2.10:8080`), PolyWAN, as long as it can read them from `tailscaled`, lists the router's blocked TCP connections to that address on the control server's port, 80 and 443 (the ports `tailscaled` may use to reach it) as Tailscale's own instead of reporting an undeclared VPN; its other blocked connections to that address are reported like those to any other destination. Tailscale's own control servers, and any given by name, are reached at addresses that `tailscaled` can learn without the system's DNS (from the control server itself, or through its relay servers), so PolyWAN cannot tell those connections from another VPN's.

NetworkManager checks connectivity with a name lookup and an HTTP request through each device. The kill switch has no exception for that check, so the desktop may show limited connectivity while the VPN works; this is harmless, and the status says so (`connectivity_check_blocked`). To turn the check off, create `/etc/NetworkManager/conf.d/90-polywan.conf` with the two lines `[connectivity]` and `enabled=false`, then run `nmcli general reload conf`; this also stops the desktop and PolyWAN from detecting hotel login pages, even with the kill switch off. When a WireGuard overlay's handshake initiations keep leaving without an answer for 30 seconds, the status suggests a login page as a possible cause (`overlay_not_connecting`). PolyWAN reads NetworkManager over the system message bus, without changing anything; when there is no bus or no NetworkManager, these findings do not appear.

## Keeping the kernel in line

PolyWAN keeps a desired state (the routes, rules, sysctls and nftables table that the configuration and the observed system call for) and applies the differences. Each desired state has a **generation** number; `polywan status` shows the desired and the last fully applied one.

- **Failures**: a kernel operation that fails is logged with the operation, the errno and the kernel's message, reported as an `apply_failed` event, and retried with exponential backoff from 1 s to 60 s. Operations that depend on it wait; routes of different tables do not depend on each other, so a failing route never holds back the withdrawal of an unhealthy uplink elsewhere. The status is `degraded` until the desired generation is fully applied.
- **Full reconciliation**: every `reconcile_interval` (default 60 s) PolyWAN re-reads its rules, routes and nftables table, compares them with the desired state and repairs differences.
- **Repairs**: when another program deletes or changes a PolyWAN rule or route, or its nftables table (in managed firewall mode), PolyWAN restores it within a second; a system setting another program changed is set again at the next full reconciliation. Each emits `artifact_repaired`. If artifacts of one kind are removed more than 3 times in 5 minutes, PolyWAN stops repairing them immediately, sets the status `degraded` with reason `ownership_conflict` and repairs them at full reconciliations, plus once 5 s after the last removal it saw, so that a program that removes something once per action does not leave it missing for long; if that repair is removed too, the next is at the full reconciliation. The conflict ends after two full reconciliations in a row that find nothing removed. With the kill switch on, its table and the rules that let the VPN's own traffic out are always repaired at once, and the status is `degraded` with reason `kill_switch_compromised` from their removal to their repair. A typical cause of conflicts is systemd-networkd with foreign rule management enabled, which PolyWAN refuses at startup; see the recipes.
- **Updating the balancing route**: for IPv4 the multipath route is replaced in one atomic operation. For IPv6 the kernel replaces it member by member, so during an update new connections may briefly use a subset of the new active set (never a member outside it). If the kernel fails while adding the second or a later member, it removes the whole route: the IPv6 balancing table is then empty although the active set is not, and new IPv6 connections are rejected until the retry succeeds. PolyWAN re-reads the table after every failed IPv6 update to notice it, and the status is `degraded` (`apply_failed`) meanwhile. Pinned connections are not affected.

## Starting, stopping and cleaning up

**Startup** takes an exclusive lock (`/run/polywan/lock`), checks the configuration, the kernel, nftables and the system, and inventories what is already installed in its ranges:

- Nothing: **cold installation**, in an order that keeps traffic on the previous routing or on PolyWAN's until the end: the manifest of what will be installed, sysctls, routes, reject rules, lookup rules from the most to the least specific, the final reject rule, and the nftables table last.
- A complete, compatible installation (the daemon was restarted with `on_shutdown = "keep"`): **warm adoption**: PolyWAN takes it over and applies only the differences, and pinned connections continue without interruption.
- A partial installation: the missing parts are added in the same order, without removing what is there.

The order of installation, which cleanup follows from right to left:

```mermaid
flowchart LR
    M[manifest] --> S[sysctls] --> R[routes] --> G[reject rules<br/>of the classes] --> L[lookup rules,<br/>most specific first] --> F[final<br/>reject rule] --> N[nftables table]
```

**Stopping** with the default `routing.on_shutdown = "keep"` leaves everything installed, so that a restart or an upgrade causes no outage; routing keeps working as it was, without health checks, until the daemon is back. With `on_shutdown = "cleanup"`, or with `polywan cleanup` while the daemon is stopped, PolyWAN removes everything in the reverse order: the nftables table, the final reject rule, the lookup rules from the least to the most specific, the other reject rules, the routes, the sysctls it changed (only those still at the value it set), and the manifest last. `cleanup` reads both the manifest and the configuration, so a changed configuration does not hide what an older one installed. Cleanup is disruptive: connections pinned to an uplink lose their routing. Every stop, whatever `on_shutdown`, removes [flow offload](#stopping-crashes-and-other-service-managers)'s flowtable, so that nothing is accelerated while the daemon is not running.

Every stop, whatever `on_shutdown`, ends an open portal-login window and the kill switch's DNS bootstrap windows, and a start removes any that a crash left before changing anything else. With the kill switch on and `on_shutdown = "keep"`, its filter stays in place while PolyWAN is stopped, but nothing repairs it then; cleanup removes it, and protection ends there.

When a reload removes the last uplink of a family, PolyWAN hands that family back to the operating system in the same order, keeping the other family untouched.

**Reloads that change local policies.** A reload that adds or removes a local policy at the end of the list changes only that policy's rules. Any other change (a policy inserted, reordered, edited or removed in the middle) is applied behind a transition rule: while it is in place, new connections of the router that are not bound to an address or an interface are refused (`ENETUNREACH`) instead of following a mixture of the old and the new policies; it lasts as long as the change takes, usually milliseconds. If a step fails, the transition rule stays until the policies are consistent again, and the status is `degraded` with reason `policy_transition`.

## The state directory

`/var/lib/polywan` (`state_dir`, mode 0700) holds these files, each written atomically and starting with a line that names its kind and format:

- the **manifest**: the structural settings, the ranges and the protocol PolyWAN owns, every number PolyWAN gave out with what it belongs to (uplinks and overlays share the path ids 1 to 63, selections and groups have 1 to 31 each; numbers of keys no longer configured stay reserved until `polywan forget`), each uplink's last `nat` setting per family, the label clears that `forget uplink` still has to complete, and the original values of the sysctls it changed. It is written before the objects it describes are created, and removed by a successful cleanup.
- the **window record**: when each overlay's bootstrap window last opened.
- the **drain state**: which uplinks are drained.
- the **health checkpoint**: the state of every path, written at every transition and at least every 30 s, used for warm starts.

The structural settings (`fwmark_mask`, `table_base`, `rule_priority_base`, `route_protocol`, `firewall.mode`) in the manifest cannot change while it exists: a configuration that differs is refused at startup and on reload, and the change needs `polywan cleanup` first. A number identifies connections in their marks, and a group's sockets in theirs, which is why it is never given to another key while connections or sockets that carry it may exist: see [forget](api.md#forget).

While the daemon runs, `/run/polywan/state-dir` records the state directory it uses, so that `polywan check-config` can refuse a candidate configuration that moves it.
