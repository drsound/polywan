# How PolyWAN works

This page explains what PolyWAN does to a Linux router, so that an administrator can predict its behaviour, read what it installs and integrate it with the rest of the system. [SPEC.md](../SPEC.md) is the contract the code is built and tested against; this page describes the behaviour it specifies. Three topics have pages of their own: [VPNs and the kill switch](vpns-and-kill-switch.md), [flow offload and UDP recovery](flow-offload.md) and [local policies](local-policies.md) on services, programs and applications.

## The picture

PolyWAN distinguishes two kinds of interfaces on a router:

- **Uplinks** are interfaces connected to internet lines: a fibre line, a 5G or Starlink router, a PPPoE link or an LTE stick. Each has a `name`, and PolyWAN assigns it a stable number, its id (1 to 62).
- **Downlinks** are interfaces connected to internal networks: a LAN, a DMZ or a VLAN for guests.

A configuration with downlinks runs in **router mode**. One without downlinks runs in **host mode**, for a machine such as a laptop, a desktop or a server: PolyWAN routes only the machine's own connections and forwards nothing; see [host mode](configuration.md#host-mode).

PolyWAN tracks everything per **path**, an (uplink, family) pair. IPv4 and IPv6 are independent, so an uplink can be healthy for IPv4 and failed for IPv6. A path is **ready** when its interface is up with carrier and has a usable source address and next hop; it is **healthy** (`up`) when its probes pass.

A **selection** decides, for each family, which paths new connections use. It is an ordered list of tiers of uplinks, and uses the healthy ones of the first tier that has any. The selection built from the uplinks' `priority` values is the **default strategy**, and its selected paths are the **active set**: the paths that new outgoing connections are spread over when no policy claims them.

PolyWAN does not configure interfaces or addresses, nor DHCP, PPP or Router Advertisement clients. That remains the job of systemd-networkd, NetworkManager, ifupdown, pppd and the kernel; PolyWAN observes them through netlink and builds its routing on what they configured.

PolyWAN itself forwards no packets. The kernel does the forwarding, using the rules, routes and nftables table that PolyWAN keeps in line with what it observes. The diagram below shows the parts of the daemon and what flows between them ([SPEC.md](../SPEC.md) §12.2 names the components):

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
    sys["The system's interfaces,<br/>addresses and routes"]
    lines["The lines"]
    cmd["Commands: drain, reload..."]
    sys -- "discovery (netlink)" --> state
    lines -- "health checks (probes)" --> state
    cmd --> state
    state["<b>State</b><br/>each path's readiness<br/>and health, drain"]
    state --> plan["<b>Desired state</b><br/>selections, active set, artifacts"]
    plan --> rec["<b>Reconciliation</b><br/>applies the differences, repairs"]
    rec --> kernel
    subgraph kernel["What the kernel routes packets with"]
        direction LR
        rules["Routing rules<br/>and tables"]
        nft["nftables table:<br/>marks, NAT"]
        sysctl["System settings"]
        rules ~~~ nft ~~~ sysctl
    end
    state -. "events" .-> out["Log, status API,<br/>metrics, hooks, email"]
    classDef pw fill:#dbeafe,stroke:#2563eb,color:#111827
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#111827
    class state,plan,rec pw
    class rules,nft,sysctl ok
```

## New connections, established connections, inbound connections

The design follows Fault Tolerant Router 1.x: the kernel's multipath routing chooses an uplink for each new outgoing connection, and connection marks keep each tracked connection on the path chosen for it. For an eligible forwarded flow on a failed line, [UDP recovery](flow-offload.md#udp-recovery) can end the flow so that its next packet is routed again.

**New outgoing connections** from the downlinks or from the router itself (see [traffic of the router](#traffic-of-the-router-itself)) enter the **default stage** when no policy claims them and no specific route of the bypasses below answers them first. The default stage tries three options in order. First comes an open [portal-login window](api.md#portal-login), when its line is ready in the connection's family. Next comes a VPN, if one applies: a declared overlay or a VPN default of the main table (see [VPNs and the kill switch](vpns-and-kill-switch.md); this page follows the case without one). Otherwise, traffic goes to the **balancing table**, which holds one multipath default route over the active set, each member with its uplink's `weight`.

**New outgoing connections** from the downlinks (and from the router itself, see [traffic of the router](#traffic-of-the-router-itself)) that no policy claims go through the **default stage**: first an open [portal-login window](api.md#portal-login), when its line is ready in the connection's family, then a VPN, if one applies (a declared overlay or a VPN default of the main table, see [VPNs and the kill switch](vpns-and-kill-switch.md); this page follows the case without one), and otherwise the **balancing table**, which holds one multipath default route over the active set, each member with its uplink's `weight`. The kernel chooses a member by hashing the connection's source and destination addresses (`routing.multipath_hash = "addresses"`, the default; `"layer4"` also hashes protocol and ports, see [system settings](#system-settings)). This is not round-robin, as the 1.x README described: weights split address pairs statistically, over many of them; all connections between the same two addresses go the same way while the active set does not change; and a client that reaches many servers is spread over the uplinks. Just before the first packet leaves, in nftables' postrouting hook, PolyWAN writes the id of the uplink it actually left through into the connection's conntrack mark.

**Established connections**: for every later packet, in both directions, PolyWAN copies the uplink id from the conntrack mark into the packet mark before routing (prerouting for forwarded traffic, output for the router's own). A routing rule per uplink sends packets carrying that mark to the uplink's **path table**, whose only route goes through that uplink. A connection therefore stays on its uplink for its whole life, whatever happens later to health, weights, selections or drain.

**Inbound connections**: a new connection arriving on an uplink, whether to a port forwarded to a LAN host or to a service of the router, receives that uplink's id in its conntrack mark on arrival. Its replies, from the LAN host after DNAT or from the router itself, are routed back through the same uplink, even when that uplink is not in the active set or is drained, as long as it is ready.

The diagram below traces a forwarded packet, leaving out the main bypass, policies and VPN stages (described below), with the rule priorities of the default bases:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
    A(["Packet from a downlink"]) --> B{{"Does its connection<br/>have an uplink id?"}}
    B -- "yes, N" --> C["prerouting copies N<br/>into the packet mark"]
    C --> D["rule 1200 + N:<br/>path table of uplink N"]
    B -- "no: a new connection" --> E["rule 1602:<br/>balancing table"]
    E --> F["the multipath route<br/>hashes it to uplink N"]
    F --> G["postrouting stores N<br/>in the conntrack mark"]
    D --> H(["Leaves through uplink N"])
    G --> H
    classDef pw fill:#dbeafe,stroke:#2563eb,color:#111827
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#111827
    class B pw
    class H ok
```

If the uplink of an established connection stops being ready (carrier lost, address gone) or is removed from the configuration, its packets are rejected with ICMP unreachable rather than moved to another uplink. Another uplink would change the source address after NAT, and the server would not recognise the connection anyway. Connections on a failed uplink generally break and are re-established by the client, as new connections, on another uplink.

## Routing tables and rules

PolyWAN installs its own routing tables and policy routing rules separately for each family it manages. A family is managed when at least one uplink enables it: an IPv4-only installation installs nothing for IPv6 routing, apart from the kill switch's rules at 32500 to 32503 described next.

Tables are numbered from `table_base` (default 1000, written T below) and rule priorities from `rule_priority_base` (default 1000, written B). PolyWAN owns tables T to T + 191 and priorities B to B + 699. It also reserves priorities 32500 to 32503 in both families for the kill switch, which installs rules there only in a family that no line enables (see [families no line enables](vpns-and-kill-switch.md#families-no-line-enables)); another program's rule at those priorities is refused like one inside the range. The numbers below are those of the defaults. Throughout, `id` is the uplink's number (1 to 62) and `s` is the number of a selection (1 to 31); both are allocated by PolyWAN and shown by `polywan status --details`.

| Table | Holds a default route through | When |
|---|---|---|
| T (1000) | the active set (multipath, by weight) | the active set is not empty |
| T + id (1000 + id) | uplink `id` | the path is ready, healthy or not |
| T + 64 + s (1064 + s) | the selected members of selection `s` (multipath, by weight) | the selection has selected members in the family |
| T + 96 (1096) | the portal uplink | during a portal-login window, while that path is ready |
| T + 97 (1097) | the VPN default: copies of the main table's routes through a VPN-type interface | the kill switch is off and the family has a VPN default |

The tables from T + 98 are reserved. The path tables of ids that belong to overlays stay empty: an overlay's routes stay in the table of its own tool, which PolyWAN reads and never changes.

In outline, a lookup passes through three groups of rules: first, rules for traffic whose route no policy may change; next, policies, which decide new connections only; and finally, the default stage. In the diagram below, each box represents a rule or a class of rules with its priority, and anything it does not claim moves on to the next. The table after it lists every rule, including the guards that reject the traffic of a class whose table holds no route:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart LR
    subgraph s1["1. Before any policy"]
        direction TB
        probes["<b>Probes</b><br/>to their uplink's path table<br/>1000 + id"]
        bypass["<b>Main bypass</b><br/>specific routes of the main table<br/>1100"]
        obypass["<b>Overlay bypass</b><br/>specific routes of each overlay<br/>from 1105"]
        pinned["<b>Pinned connections</b><br/>to their uplink's path table<br/>or their overlay's table<br/>1200 + id"]
        source["<b>Router's traffic from<br/>an uplink address</b><br/>to that uplink's path table<br/>1300 + id"]
        probes --> bypass --> obypass --> pinned --> source
    end
    subgraph s2["2. Policies: new connections"]
        direction TB
        fwd["<b>Forwarded policies</b><br/>to their selection's table<br/>1400 + s"]
        oif["<b>Lookups bound to<br/>an uplink's interface</b><br/>to the main table, or for IPv6<br/>under the kill switch the<br/>line's path table<br/>1466"]
        local["<b>Local policies</b><br/>to their selection's table<br/>1500 + 2k"]
        fwd --> oif --> local
    end
    subgraph s3["3. The default stage"]
        direction TB
        portal["<b>Portal-login window</b><br/>1579"]
        overlay["<b>Overlays' default routes</b><br/>1584 + i"]
        vpn["<b>VPN default</b><br/>1600"]
        bal["<b>Balancing over the active set</b><br/>1602"]
        rej["<b>Final guard: reject</b><br/>1699"]
        portal --> overlay --> vpn --> bal --> rej
    end
    s1 --> s2 --> s3
    classDef pw fill:#dbeafe,stroke:#2563eb,color:#111827
    classDef no fill:#fee2e2,stroke:#dc2626,color:#111827
    class fwd,local pw
    class rej no
```

The rules, in the order the kernel evaluates them (lowest priority first):

| Priority | Matches | Does |
|---|---|---|
| 1000 + id | probe packets of uplink `id` | look up table 1000 + id |
| 1064 | probe packets that found no route above | reject (unreachable) |
| 1100 | everything | look up `main`, using only its routes longer than /1 (/7 for IPv6) and ignoring the shorter ones, default routes included: the [main bypass](#the-main-bypass) |
| 1101 to 1199 | VPN overlays: the escape for the overlays' transport (their encrypted packets), the foreign-mark pair with its landing at 1104, and the overlay bypass (one rule per overlay, from 1105) | see [the main bypass](#the-main-bypass); the range ends at the landing 1199 |
| 1200 + id | connections pinned to uplink `id` (or to an overlay) | look up table 1000 + id (or the overlay's table) |
| 1264 | an overlay's transport pinned to a line that found no route above | jump to 1578 (default stage): the tunnel continues through another line |
| 1265 | pinned connections that found no route above (uplink not ready, id no longer configured, any other id) | reject |
| 1300 + id | traffic the router originates (`iif lo`) from an address of uplink `id` | look up table 1000 + id |
| 1364 | the overlays' transport that no source rule answered (its address's line without a route, or no uplink address) | jump to 1578 (default stage) |
| 1365 | the same, for any other traffic from an uplink address that found no route above | reject (source guard) |
| 1400 + s | new forwarded connections of selection `s`, falling through or terminal | look up table 1064 + s |
| 1464 | terminal selections that found no route, and unused selection values | reject (terminal guard) |
| 1465 | falling-through selections that found no route | jump to the landing 1578 (default stage) |
| 1466 | lookups constrained to an uplink's interface (`oif`) | look up `main`; for IPv6 with the kill switch on, the line's own table (1000 + id) |
| 1467, 1468 | transports of overlays skip the local policies; a transition guard that exists only while local policy rules are being replaced | jump to 1578; reject |
| 1500 + 2k | new connections of the router that match local policy k | look up table 1064 + s of its selection |
| 1501 + 2k | the same, when that selection has no route | jump to 1578 (falling through) or reject (terminal) |
| 1578 | everything | landing of the default stage (does nothing) |
| 1579 | everything | look up table 1096: the portal-login window |
| 1580 to 1599 | the escape of the overlays' transport (1580), the foreign-mark pair (1581, 1582, landing 1583), and the default of overlay i (1584 + i, a lookup in its table) | jump past the VPN stages, or look up the overlay's table |
| 1600 | everything | look up table 1097: the VPN default |
| 1601 | everything | landing of the escapes (does nothing) |
| 1602 | everything | look up table 1000: balancing |
| 1699 | everything that got this far | reject (final guard) |

Some rules are `goto` jumps to a `nop` rule that does nothing except mark a landing: 1104, 1199, 1578, 1583 and 1601. They let a class of traffic skip a group of rules, for example the overlays' transport, which must leave through the uplinks and never enter a tunnel. PolyWAN installs a jump only after its landing exists, and it repairs landings like every other rule.

The guard at 1265 consists of six rules, one for each bit of an id, because a rule matches a mark only by value and mask. Together they match every non-zero uplink or overlay id, including ids that are unused or retired, so that a connection carrying an id with no route is rejected instead of being routed somewhere else. The probe rules, pinned rules and source rules precede the selection and local policy rules. As a result, probes, established connections and traffic bound to an uplink's address are never reclassified by a policy: policies decide only new connections.

Every PolyWAN table except the VPN default table holds at most one route: a default route with metric 100. A lookup that finds no route in a table continues with the next rule and ends at the reject rule of its class or at the final guard at 1699, so nothing PolyWAN handles can leak to a table it does not own. You can inspect these objects with `ip rule show`, `ip -6 rule show` and `ip route show table 1001`. Every rule and route carries the routing protocol `route_protocol` (default 249), which is how PolyWAN recognises its own objects.

At runtime, changes to health, drain, selections, addresses, gateways, the portal-login window or the VPN default only replace or delete routes, and add or remove the source rules at 1300 + id and their guards at 1365. The rules for interface-bound lookups at 1466 follow the current name of each uplink's interface. An overlay's rules follow what PolyWAN derives from the running VPN, and its default-stage lookup is absent while a WireGuard overlay waits for its server's address. All other rules depend only on the configuration.

### The main bypass

The rule at 1100 looks up the main table while ignoring its short routes: it uses only routes longer than /1 for IPv4 and longer than /7 for IPv6 (`suppress_prefixlength 1` and `7`, respectively), regardless of interface. Every destination covered by such a route is therefore routed as the operating system intends, before any PolyWAN mark is consulted. This covers connected networks, downlinks, static routes, VPN routes and routes pushed by DHCP option 121. It keeps internal and VPN traffic working, and it is why routes towards the downlinks and other internal networks must be in the main table: if a downlink address is configured with `noprefixroute`, or placed in another table, replies towards that network follow an uplink instead, and `check-config` warns about it.

Routes of `/1` or shorter (`/7` or shorter for IPv6), default routes included, never bypass PolyWAN. Those through a VPN-type interface form the **VPN default**; this applies to a `tun`, TAP or `ovpn` device, or a `ppp` device that is not an uplink (OpenVPN, openconnect, vpnc, NetworkManager's VPN plugins). While the kill switch is off, PolyWAN copies the VPN default into table 1097 and uses it at the default stage, after the declared overlays and before balancing. Other short routes (through a bridge, an Ethernet device that is not an uplink, or an uplink) are not used for traffic that enters PolyWAN's rules, and both `check-config` and the status report them. A VPN that installs `0.0.0.0/1` and `128.0.0.0/1` is therefore the VPN default, whereas a VPN that installs a route longer than /1, such as a `/2`, bypasses PolyWAN for the destinations it covers.

Declared overlays have a bypass of their own at 1105 + i. For each overlay, this bypass sends into the overlay the destinations covered by its routes longer than /1 (/7 for IPv6), while its shorter routes, default included, are used at the default stage (1584 + i, before the VPN default at 1600). Policies precede the default stage, so a policy keeps its traffic on its uplinks even when a VPN is usable.

The default routes in `main`, installed by DHCP clients, Router Advertisements or the administrator, stay in place, and PolyWAN reads them to discover each uplink's gateway. Because of the final guard, they are not used for traffic that enters PolyWAN's rules, with three exceptions. The first is lookups bound to an uplink's interface at rule 1466 (see [traffic of the router](#traffic-of-the-router-itself); for IPv6 with the kill switch on, that rule uses the line's own table instead). The second is the copies that form the VPN default. The third, for IPv6, is a route the kernel cached for a single destination under one of those default routes (a path MTU exception or a redirect), which gets past rule 1100 for that destination; see [cached IPv6 routes](limits.md#cached-ipv6-routes). 1.x required a main table without default routes; 2.0 and later do not.

### VPNs and the kill switch

The VPN default (VPNs that PolyWAN does not manage) and declared overlays add rules and tables of their own, and the kill switch (`routing.overlay_kill_switch`) prevents traffic meant for an overlay from leaving through the lines outside it; see [VPNs and the kill switch](vpns-and-kill-switch.md).

### Rules of other tools

Only the local table's rule at priority 0 and rules with a priority between 1 and `rule_priority_base` come before PolyWAN's rules. PolyWAN's invariants do not cover traffic matched by such a foreign rule: if you add your own rules there (for example, for a VPN or another routing tool), PolyWAN does not route any of the traffic they match. Both `check-config` and the daemon at startup list these rules in a warning. The kernel's VRF rule (`l3mdev`, priority 1000 by default) matches only traffic of VRF devices and is listed in the same warning. A rule in PolyWAN's priority range, or a route in its table range, that does not carry PolyWAN's protocol is a collision with another tool: `check-config` reports it and the daemon refuses to start until you move one of the two ranges.

A VPN tool started after PolyWAN may add rules without specifying a priority. The kernel gives such a rule a priority just below the first rule of the whole list, which is PolyWAN's lowest rule (1001 when uplink 1 exists) if no foreign rule precedes it. If a rule sits below the lowest priority at which the configuration requires one of PolyWAN's own rules, PolyWAN treats it as a foreign rule before PolyWAN's rules (a warning, as above) rather than as a collision, so restarting such a tool does not stop the next start of the daemon. PolyWAN's invariants do not cover the traffic that such a rule matches. Any other foreign rule that appears inside the range at runtime is reported, never deleted, and causes the next startup to fail.

At runtime, PolyWAN inspects rules and routes of other software within a second of each change and at each full reconciliation, without ever deleting or adopting them. A foreign rule before its range is a warning. A foreign rule inside its range, or a foreign route in one of its tables, makes the status `degraded` (reasons `foreign_rule_in_range` and `foreign_route_in_range`). A rule of other software placed after PolyWAN's final guard at 1699 that looks up a table other than `main` and `default` also makes the status `degraded` with reason `foreign_rule_after_guard`, because every lookup ends at 1699 and that table routes nothing. Typical examples are the automatic modes of wg-quick (`Table = auto`) and of NetworkManager's WireGuard profiles; the finding names the device and the settings that make it a declared overlay. The rules of a declared overlay's own tool (tailscaled's) are not reported. An undeclared WireGuard device whose firewall mark uses bits of `fwmark_mask` is a warning too (`wireguard_mark_in_field`).

strongSwan's charon adds a routing rule of its own at priority 220 for its routing table in both families, even with `install_routes = no`. Both `check-config` and startup warn about it (`foreign_rule_before_range`: "ipv4: the rule at priority 220 precedes PolyWAN's rules; PolyWAN's invariants do not cover the traffic it matches"). The rule sends to strongSwan's table only traffic that matches a route there, namely the routes charon installs for its tunnels. With `install_routes = no` the table stays empty, and `routing_table = 0` stops charon from adding either table or rule, which ends the warning. In strongSwan's configuration, for example a file in `/etc/strongswan.d` on Debian and Ubuntu:

```text
charon {
    # No routes of strongSwan's own for the tunnels: the kernel's IPsec policies decide.
    install_routes = no
    # No routing table and no routing rule of strongSwan's own
    # (its rule at priority 220 would come before PolyWAN's rules).
    routing_table = 0
}
```

## What PolyWAN guarantees

While PolyWAN is installed and running, the following guarantees hold for traffic of a managed family that reaches its rules:

- **Main bypass**: destinations covered by a route in the main table longer than /1 (/7 for IPv6) are routed by the main table.
- **Pinning**: outside the bypasses, a connection that has been assigned an uplink is routed through that uplink in both directions for its whole conntrack lifetime. If that uplink is not ready or is no longer configured, its packets are rejected and never moved. There are two exceptions: a declared overlay's own transport continues through another line ([when the overlay's line fails](vpns-and-kill-switch.md#when-the-overlays-line-fails)), and IPv4 packets of the router's own connections bound to an interface can be sent on-link through that interface, never through another ([traffic of the router](#traffic-of-the-router-itself)).
- **No leak**: everything else is either routed by a PolyWAN table or a declared overlay's table, or rejected. It never uses a default route of the operating system, except through the copies that form the VPN default. Traffic of the router bound to an interface is outside this guarantee ([traffic of the router](#traffic-of-the-router-itself)).
- **New connections**: a new forwarded connection, or a new connection of the router that is not bound to an uplink address or an interface, follows the decision of its first matching policy. It uses only the selected members of that policy's selection or, while there are none, follows the policy's empty-selection behaviour. Without a matching policy, the connection goes through the default stage: the line of an open portal-login window while that line's path is ready, otherwise a VPN if one applies, and otherwise only the active set. A connection that reaches an empty active set is rejected with ICMP unreachable; for the router's own IPv6 connections, the kernel can then retry from another address ([the IPv6 retry](#traffic-of-the-router-itself)).
- **Inbound symmetry**: outside the bypasses, replies to a connection that arrived on an uplink leave through that uplink while it is ready. A service that answers from an unconnected UDP socket without choosing its source address is outside this guarantee ([limits of local policies](local-policies.md#limits-of-local-policies)).
- **Probes**: each uplink's probes leave through that uplink, with its gateway and source, whenever it is ready.
- **Non-interference**: PolyWAN uses only the 8 bits of the packet and connection marks selected by `fwmark_mask` (default `0xff000000`). It never deletes or changes objects it does not own, except connection tracking entries and cached IPv6 routes in the cases listed in [security](security.md#what-polywan-reads-from-other-software-and-what-it-changes): UDP recovery, `polywan reset-udp-flows`, the end of a portal-login window, a forgotten uplink's label, and the kill switch. It never adds `drop`, `reject` or `accept` verdicts to nftables except those of the kill switch and of terminal local policies requested in the configuration. It changes only the sysctls listed [below](#system-settings).
- **Decoupling**: notifications, hooks, API clients and metrics scrapes never delay routing decisions.

These guarantees hold from the end of installation until cleanup starts, including during reloads and partial failures; PolyWAN orders every change so that a half-applied change never breaks them. If a third party deletes PolyWAN's rules or routes, these guarantees cannot hold; they hold again once PolyWAN restores them, normally within a second.

Continuity is promised only to connections whose uplink stays ready and keeps the same source address and conntrack entry. With [flow offload](flow-offload.md#flow-offload), connections already accelerated may keep following their previous route for a short interval after a change that moves them (the [routing interval](flow-offload.md#returning-connections-to-the-normal-path)); new connections are not affected.

## The active set

For each family independently, every selection computes its **selected members** from its **candidates**: the member paths whose uplink is eligible (not drained), has the family enabled and is ready. There are three kinds of selection: the default strategy, declared strategies, and the selection of a policy's `uplink = "x"`, which is a strategy with the single tier `["x"]`.

**The default strategy** is built from the uplinks' `priority` values (one tier per value, lowest first), their weights and `all_down_policy`. Its selected members are the active set:

| Situation | Active set |
|---|---|
| At least one candidate is healthy | the healthy candidates of the best (lowest-numbered) tier that has one |
| No candidate is healthy, `all_down_policy = "ready"` (default) | the candidates of the best tier, healthy or not |
| No candidate is healthy, `all_down_policy = "keep"` | the previous active set, restricted to the current candidates |
| No candidate, or the result above is empty | empty: new connections are rejected |

Tiers keep a metered or slow uplink out of use until every uplink in a better tier has failed. The `ready` default exists because if every uplink fails its checks at once, the probes themselves may be the problem: the probe targets may be unreachable, for example. In that case, the best tier is still the best guess.

**A strategy** (`[[strategy]]`) is an ordered list of tiers, each a set of uplinks. Its selected members are the healthy candidates of the first tier that has any. When no tier has a healthy candidate, its `last_resort` decides:

| `last_resort` | New connections of policies using the strategy, while no tier has a healthy candidate |
|---|---|
| `"default"` (default) | go to the default stage: a VPN if one applies, otherwise balancing over the active set |
| `"block"` | are rejected |
| `"ready"` | use the ready candidates of the first tier that has any, healthy or not; rejected if there are none |

`ready` is never applied tier by tier: a tier whose candidates are only ready is skipped while a later tier has a healthy candidate. A policy's `uplink = "x"` is a single tier whose last resort is `default` with `fallback = "balance"` and `block` with `fallback = "block"`, never `ready`. A strategy that no policy names installs nothing.

An uplink without `priority` is never a candidate of the default strategy, but it can be a member of a strategy or of a policy's `uplink`. Everything else keeps working for it: inbound connections, probes, and traffic of the router bound to its address. Omit `priority` for an uplink reserved for inbound services or for policies.

**Drain** (`polywan drain NAME`) makes an uplink not eligible in any selection, for maintenance. It receives no new connections, neither through balancing nor through policies, and a selection without another candidate behaves as it does with no candidate. Existing connections, inbound connections, probes and traffic of the router explicitly bound to its address or interface continue. Drain state is written to the state directory before it is applied, and survives restarts and upgrades until `polywan undrain NAME` is run or the uplink is removed from the configuration. Draining the last candidate of a family in the default strategy requires `--force`. Draining the last candidate of a strategy requires no `--force`; the response names, per family, each strategy left without candidates and its `last_resort`.

For every selection and family, the status shows the selected tier, the selected members and the reason (for example, "tier 1 has no healthy candidate" or "last resort: block"). A move from one tier to the next follows from health and readiness changes and is applied within a second of the decision.

## Health checks

PolyWAN probes each ready path through its own interface and from its own source address. The probe packets are marked so that the probe rules route them through the path's own table, regardless of the active set, the drain state or the main table. Probes are either ICMP echo (`icmp:ADDRESS`) or TCP handshakes (`tcp:ADDRESS:PORT`, for links that filter ICMP; a SYN-ACK or a reset counts as a reply). The daemon sends them itself, without external programs.

Every `interval` (default 5 s), a **round** probes all targets of the family at once, with up to `attempts` attempts (default 2) per target and `timeout` (default 1 s) per attempt. A target counts as reachable if any attempt receives a valid reply, and the round passes if at least `required_reachable` targets (default 2) are reachable. A healthy path goes `down` after `fall` failed rounds in a row (default 2) and comes back `up` after `rise` passed rounds in a row (default 3). With the defaults, a silent upstream failure of a line in use takes the path down within 9.1 s (see the cadence below). Loss of carrier or of the interface takes the path down, and removes its routes from the active set, within a second, without waiting for the probes.

The diagram below shows the two states, including the fast rounds that follow a failed round on a path that is `up` (see the cadence below):

```mermaid
stateDiagram-v2
    state up {
        direction LR
        passing: every round passes
        failing: a round failed (fast rounds)
        passing --> failing: a round fails,<br/>the path stays up
        failing --> passing: a round passes
    }
    [*] --> up: ready at a cold start,<br/>its first round decides
    [*] --> down: not ready
    up --> down: fall failed rounds<br/>in a row, a failed<br/>deciding round,<br/>or not ready
    down --> up: rise passed rounds<br/>in a row, or a<br/>roaming hold (carrier<br/>back within 5 s)
```

```mermaid
stateDiagram-v2
    state up {
        direction LR
        passing: every round passes
        failing: a round failed (fast rounds)
        passing --> failing: a round fails
        failing --> passing: a round passes
    }
    [*] --> up: ready at a cold start,<br/>its first round decides
    [*] --> down: not ready
    up --> down: fall failed rounds in a row, a failed deciding round,<br/>or not ready
    down --> up: rise passed rounds in a row,<br/>or a roaming hold: carrier back within 5 s
```

Once a path has come back through the hold, a later carrier loss is held only if the path has been `up` without interruption for at least a minute. A cable or modem that drops the link every few seconds is therefore held once, then stays `down` until it is stable for `rise` rounds, instead of coming back and dropping its connections on every reconnection. The same applies to roaming: a laptop that changes access point more than once a minute while walking through an office with many of them gets the hold at most once a minute, and the other roams cost the ordinary `rise`. PolyWAN forgets past holds when it restarts.

What that costs depends on the other lines. With the Wi-Fi line alone, under the default `all_down_policy = "ready"`, PolyWAN uses the line again as soon as it is ready (carrier, addresses and gateway back). Although PolyWAN shows it `down` until the required rounds pass, traffic does not wait. With another healthy line, new connections go through that line until the Wi-Fi line is `up` again. When the Wi-Fi line is one PolyWAN uses (with the same or a better priority), that takes about 10 to 16 s with the default timers. A Wi-Fi line on standby behind a better line would carry no new connections in the meantime anyway; it comes back `up` at the pace of `health.standby_interval`, about two minutes with the defaults, with its first round running when it is ready again and the next two a minute apart.

On a router, if a Wi-Fi line stays `down` for 15 s from the loss (the loss and the passed rounds together), UDP recovery, when enabled as it is by default, can also reselect its eligible forwarded UDP flows through a usable alternative. This applies to flows such as calls, games and VPN tunnels of the devices behind the router, and reselecting them can interrupt them. With the default timers, the line usually comes back `up` about 10 s after it is ready again, so this happens when a round fails in the meantime or the loss itself lasts long. A computer's own traffic, such as a laptop's, is never moved this way.

**Cadence.** A path's rounds start at a fixed rate that depends on its role:

- **normal**, every `interval` (5 s by default): lines in use, and standby lines while a line in use of the same family is suspected;
- **standby**, every `standby_interval` (60 s by default): the other lines, which carry no new connections chosen by a selection;
- **fast**: after a failed round on a path that is `up`, the next round starts `max(timeout × attempts, 1 s)` (2 s by default) after the start of the failed round instead of waiting for the interval, continuing until the path goes `down` or a round passes. A path that is `down` is probed at its role's cadence, never fast.

A round starts immediately when a change requires an immediate check: when a standby line enters use (after an undrain or when a line in use goes down), when a line in use becomes suspected (on its first failed round, while it is still `up`), and for every ready path when the system resumes from a suspend. With the defaults, a silent failure of a line in use is detected within `interval + (fall − 1) × (fast delay + 0.1 s) + timeout × attempts`, or 9.1 s. For a standby line, detection takes up to `standby_interval + …`, or 64.1 s, dropping to 4.2 s once an immediate round has been started for it. A standby line believed `up` takes over at once based on the result of its last round, which can be older than a normal round: failover is bounded in staleness, not in freshness. A standby line that is `down` and works again returns to `up` after `rise` passed rounds at the standby pace, at most 182 s with the defaults.

**The cost of the fast failover.** While a line in use is suspected or flaps, the standby lines of its family are probed at the normal cadence as well, so that a good one is known when it is needed. With the defaults, that means one round every 5 s instead of every 60 s for each standby line, for as long as the suspicion lasts.

**Probe traffic.** Each round sends about one echo per target (a second is sent only when a reply is lost) and receives its reply. An echo and its reply total about 88 bytes for IPv4, or 128 bytes for IPv6, including the 16-byte token each probe carries and excluding link headers. With the four default IPv4 targets, that comes to about 6 MB a day at the normal cadence (17 280 rounds) and about 0.5 MB at the standby cadence (1 440 rounds); with the three default IPv6 targets, the figures are about 6.6 MB and 0.55 MB. A path in fast cadence, which lasts only while it is failing, sends a round every 2 s, or 43 200 a day. Running fewer rounds by lengthening `interval` or `standby_interval` reduces only this probe traffic: the line's data use and a laptop's battery use do not fall in proportion, and the detection bounds above lengthen.

Guidance on choosing targets (far away, highly available, from different operators, never the provider's own router, and never all required) is in [the configuration reference](configuration.md#health).

Optional **quality gates** (`max_loss`, `max_rtt`, `max_jitter`) treat a link as failed if it answers but loses too many packets or is too slow. They are evaluated over the samples of the last `quality_window` rounds, so a round counts as passed only once the window no longer violates the gate, and a path taken down by a gate comes back only after `rise` such rounds in a row. [Quality gates](configuration.md#quality-gates) explains the details and the limits of the statistics shown without gates.

After a restart, if a health checkpoint from the same boot is less than 10 minutes old and describes a path, that path starts in its previous state (a **warm start**). This prevents a restart from briefly reactivating an uplink that was down. Otherwise, in a **cold start** (for example, after a reboot), a ready path starts `up` and its first round decides once the routes and rules used by its health checks are installed; a slow installation delays that round instead of failing it. A running daemon keeps its health state across a suspend and probes every ready path as soon as the system resumes. A daemon stopped before a suspend and started after it, more than 10 minutes later on the clock that includes suspend time, cold-starts.

## Discovery

PolyWAN follows each uplink and downlink device according to how the configuration identifies it: by name (`interface`), or by its permanent hardware address (`permanent_mac`) whatever its name. `polywan interfaces` gives the line that identifies each device (see [interfaces](api.md#interfaces)). When a device identified by `permanent_mac` is renamed, for instance after an adapter is plugged into another port or renamed by a udev rule, PolyWAN follows it under its new name within a second without taking its paths out of use. A device identified by `interface` that is renamed no longer belongs to that uplink.

When a device disappears, its paths become not ready (`interface_removed`), and the status reports whether a matching device has been seen since the start. When a matching device appears (a PPP interface recreated by pppd, an adapter plugged in, or a device renamed to the configured name), discovery starts over. If the device's name is not yet in PolyWAN's nftables table, PolyWAN replaces the table first. If flow offload objects still list that name for the device that previously had it (on Linux 6.12 and earlier, a flowtable stays on a device after it is renamed away), PolyWAN recreates them for the new device first. The paths then become ready as discovery allows.

Because PolyWAN's rules match interfaces by name, a table that needs no other change covers the new device at once. Until PolyWAN has seen a device identified by `permanent_mac`, however, the table has no rule for it. A device brought up and addressed within the second after it appears is therefore not covered by PolyWAN's rules during that moment, including those of the kill switch.

- **Identity conflicts**: when two devices share the configured permanent address (a cloned adapter, or two virtual devices given one address), or when one device is named by `interface` in one block and by its permanent address in another, no block uses them. The paths are not ready (`identity_conflict`), and the status, a `detection_changed` event and `check-config` name the devices and the blocks until one of them goes. With the kill switch on, every device that matches a line's identity stays guarded during the conflict: nothing leaves through it apart from the router's own neighbour discovery and DHCP, and the kill switch's list of blocked destinations shows what it rejected there under the line's name. A device also named by a downlink is not guarded, so that the router keeps reaching that network, and the status says so.
- **Names PolyWAN cannot use**: if a device identified by `permanent_mac` has a name containing characters outside what `interface` accepts (1 to 15 characters among A–Z, a–z, 0–9 and `_ - . : +`), PolyWAN treats it as absent (`no_device`), and the log says to rename it. Such a name, with a quote or a `*` for example, would change how nftables parses PolyWAN's rules.
- **Ports**: if an uplink or downlink device is a port of another device (a bridge such as Proxmox VE's `vmbr0`, a bond, a team or Open vSwitch), PolyWAN still uses it as configured. However, the status and `check-config` warn (`interface_is_port`) and name the device to identify instead, because the port's traffic passes through the device it belongs to. `polywan interfaces` gives the same advice.
- **Hints** (never used for matching): while a block identified by `permanent_mac` has no device, any bond, bridge or VLAN that carries the adapter's address as its current address rather than its own permanent one is named (`identity_hint_inherited_address`), with the advice to identify it by `interface`. When an adapter identified by `permanent_mac` is gone and another device has its last name with another permanent address (a replaced adapter), the status names that device and its address (`identity_hint_replaced_device`), including after a restart or a reboot.

For each device it has matched, PolyWAN then discovers:

- **Addresses**: every global address on the interface that is not tentative and has not failed duplicate address detection gets a source rule (`from` the address, `iif lo`, priority 1300 + N) and a source guard (1365), so that traffic the router originates with that source address uses that uplink. These rules match only traffic of the router (`iif lo`): a forwarded packet whose source happens to equal a router address is never caught by them. With `source = "auto"`, the **source** of the path is chosen from these addresses, preferring permanent over dynamic, primary over secondary and then the lowest; alternatively, you can configure a static address. The virtual address that an IPsec client such as strongSwan installs on the line (a single permanent address outside the line's networks) is chosen only when the line has no address of its own, so while an IKEv2 client on the router is connected, the line's probes and translated traffic keep the line's own address. On a line whose own address is also a single permanent address outside its networks (some hosting providers give a /32 with an on-link gateway), PolyWAN cannot tell the two apart; set the line's `source` to its own address there. When two lines of the same family hold the same address (two identical provider routers handing out the same private address, for example), the line that held it first while ready keeps it and the other is not ready (`address_conflict`, see [no internet for the LAN](troubleshooting.md#no-internet-for-the-lan)), because a single address cannot identify which line its traffic belongs to.
- **Gateway** (`gateway = "auto"`): IPv4 point-to-point interfaces such as PPP need no gateway. Otherwise, PolyWAN takes the default route of the family that uses the uplink interface from the tables listed in `discovery_tables` (default `main`), choosing the lowest metric. A static `gateway` must be covered by a connected route of the interface, or declared with `gateway_onlink = true`. An IPv6 path always needs a gateway, typically the link-local address of the provider's router learnt from its Router Advertisements.
- **Nexthop objects**: PolyWAN resolves routes that use a single nexthop object (systemd-networkd 256 and later can install Router Advertisement routes this way). Routes that use nexthop groups are not resolved, and a warning recommends a static `gateway`.
- **Gateway retention**: some VPN clients replace a line's default route with their own and keep only a host route to their server through the line (OpenVPN's `redirect-gateway` without `def1`, openconnect's `vpnc-script`). With lines balanced, OpenVPN 2.7 and later takes the line to which PolyWAN's balance sends its server's address, so the line whose default route it replaces can change at each reboot of the machine. Retention works the same on any line, and `redirect-gateway def1` leaves every line's default route in place.

  While the line has no default route for that family and the main table holds a VPN's default route (or its split routes) for that family, PolyWAN keeps using the last gateway it discovered on the line. This holds as long as the interface has not been replaced, the path's source address and its prefix are unchanged, the gateway remains reachable in the same way (a connected route of the same network, or an IPv6 link-local gateway) and, for a gateway learnt from Router Advertisements, its router lifetime has not run out. Advertisements received later refresh or shorten that lifetime, and a zero lifetime ends it.

  The status shows `gateway_origin = "retained"` alongside the VPN's interface, and `path_gateway_changed` records the start and the end of retention (reason `gateway_retained`). When the line's default route disappears, PolyWAN keeps the current gateway for half a second, leaving the line's routes unchanged in the meantime, and decides at the end of that window (the VPN's own steps follow each other within milliseconds). A default route through the line that is found again is used at once; after a longer gap without a VPN default, the path is not ready (`gateway_lost`) until the line's default route or a VPN default comes back. Carrier loss alone does not end retention, and restarting PolyWAN within the same boot preserves it, though never after the gateway's lifetime has run out.

  Network managers that handle Router Advertisements themselves, such as NetworkManager, install the default route without its lifetime. PolyWAN then takes the lifetime from the advertisements it hears itself, including the one that created the route. Until it has heard an advertisement (after PolyWAN starts on a line already configured, routers advertise every few minutes), a retained gateway is kept for at most 65535 s (the largest router lifetime) after its route was last present, or until the router advertises a zero lifetime.
  - Removing a line's default route on purpose while a VPN runs does not take the line out of use: PolyWAN keeps it usable through the retained gateway. To stop using the line, drain it (`polywan drain`) or change the configuration.
  - During retention, a program that binds its socket to the line's interface finds no default route in the main table (PolyWAN's rule for such lookups reads the main table), exactly as without PolyWAN. PolyWAN's own probes and the line's policies use the retained gateway. For IPv6 with the kill switch on, that rule reads the line's own table instead, so bound programs use the retained gateway too.
  - When the VPN started before PolyWAN first saw the line, or before the line's interface was last recreated, there is no gateway to retain. The path is not ready (`gateway_lost`), and the status, the startup log and `check-config` advise configuring a static `gateway` (`gateway_hidden_by_vpn`), offering the gateway of a host route through the line (typically the VPN's route to its server) as a value to check when there is exactly one. Because `check-config` cannot see a gateway that the running daemon retains, the daemon's status is the reference there.

Discovery also reports the following conditions, in the status within a second of a change and in `check-config` when you run it. Each condition clears when it ends, each start and end produces a `detection_changed` event, and none of them changes routing or health:

- `downlink_prefix_missing`: a downlink address has a network that is not in the main table (configured with `noprefixroute`, or placed in another table), so replies towards that network would follow a line. A downlink that is down is not checked, and one that comes up with its route raises nothing.
- `probe_target_local`: a probe target has become an address of the router, or has entered the network of a downlink's address, so its probes no longer test the line. PolyWAN continues to probe it, but the next start or reload refuses it, so replace it.
- `clat_unsupported`: the line's only IPv4 default route goes through IPv6 translation (NetworkManager's CLAT on an IPv6-only network, `default via inet6 …`). PolyWAN does not route IPv4 through it, so the line has no IPv4 path. The message states whether another line carries your IPv4 traffic, and otherwise explains how to let the system route IPv4 through the translation without PolyWAN by removing `[uplink.ipv4]` from every line (not offered with the kill switch on). A native IPv4 default route on the line clears it.
- `family_not_enabled` (when no line enables the family) and `line_family_unused` (when other lines do): a line offers IPv4 or IPv6, through global addresses or a default route not using translation, that the configuration does not enable on it. With the kill switch on, `kill_switch_unmanaged_family` reports this instead, as that traffic is blocked. The CLAT's own address (192.0.0.0/29) and its translated route do not count as offered IPv4.

Discovery is driven by netlink notifications: a change of carrier, address or gateway is reflected in PolyWAN's routes within a second, and Router Advertisement lifetimes are tracked even when the kernel does not notify their refresh or expiry. If the kernel refuses a path's routes, the path is not ready (reason `route_install_failed`) and PolyWAN retries it.

## Policies

A policy sends matching new connections to a selection. For example, it can send SMTP from the mail server through the line whose address has the right PTR record, a VoIP phone through the low-latency line, or the connections of a backup user or service through a given line. A policy names its selection with `uplink = "x"` or `strategy = "name"` (see [the active set](#the-active-set)). Policies have one of two scopes. Within each scope, they are evaluated in declaration order and the first match wins, whatever the state of its selection. Like any other connection, a matching connection is pinned to whatever uplink its first packet actually used, so later changes to selections never move it.

**Forwarded policies** match new connections forwarded from the downlinks by family, input downlink, source and destination prefixes, protocol and destination port or port range. The nftables prerouting chain writes the selection's value into the packet mark only, not the connection mark. That value is `0x80 + s` for a policy that falls through or `0xc0 + s` for a terminal policy, in either case shifted into the PolyWAN field of the mark, where `s` is the selection's number from 1 to 31. The rule at 1400 + s routes both to the selection's table.

**Local policies** (`scope = "local"`) match new connections that the router itself originates. Each policy selects who opens the connection with exactly one of a `user` or a **group** (the sockets of a systemd service or slice, of a desktop application, or of the programs started with a launcher), and can add any combination of destination prefix, protocol and destination port or range.

For local policies, nftables writes no selection mark. Instead, routing rules evaluate them in declaration order, at 1500 + 2k for the lookup of policy k and 1501 + 2k for its empty-selection behaviour, with at most 39 local policies. A `user` policy matches sockets created by that uid, at their creation; a group policy matches the sockets that the group's program marked with the group's value `0xa0 + g` (`g` from 1 to 31) when they were created in the group's control groups. Both require `iif lo`. Because the source rules, the pinned rules and the rule for interface-bound lookups precede them, local policies decide only new connections not bound to an address or to an uplink's interface, and unconnected sends without a source address. An explicit binding wins. In host mode, only local policies apply.

**While the selection has no selected member in the family**, a policy behaves in one of two ways. If it is *falling through*, its connections go to the default stage (a VPN if one applies, otherwise balancing). If it is *terminal*, its connections are rejected with ICMP unreachable for forwarded connections or `ENETUNREACH` for local connections. A policy is falling through with `last_resort = "default"` or `fallback = "balance"` (the default for `uplink`), and terminal with `last_resort = "block"` or `"ready"`, or with `fallback = "block"`. A family that no member of the selection enables is also an empty selection.

**Precedence.** Policies do not override the main bypass or the overlay bypass, though they do precede the default stage. A policy keeps its traffic on its selection's uplinks while a declared overlay is usable or a VPN default exists. Only a falling-through policy whose selection is empty reaches the overlay, the VPN default or balancing. `check-config` and the daemon at startup list the policies whose traffic leaves directly through an uplink while a declared overlay is usable.

See [local policies](local-policies.md) for how services and slices, programs started with the launcher and desktop applications are placed in their groups, and for what local policies cannot cover.

## NAT

For each path, `nat` chooses what happens to traffic from the downlinks leaving through the uplink:

- `masquerade`: source NAT to the uplink's current address; works with dynamic addresses, and is the IPv4 default.
- `snat`: source NAT to the static `source` address.
- `none`: no translation, for routed setups.

IPv6 has no default and must be chosen explicitly. With several providers, `none` works only if every provider routes your LAN prefix, which is rare. Masquerade with a ULA prefix on the LAN gives transparent failover at the cost of end-to-end addressing.

Traffic between downlinks and the router's own traffic are never translated. Nor is traffic that the kernel routes into an IPsec tunnel before translation, such as a site-to-site tunnel whose policies name the LAN's addresses: if it were translated, it would no longer match the tunnel's policies and would leave unprotected. Traffic for tunnels whose policies name the uplink's own address is translated first, as usual. Connections opened before such a site-to-site tunnel came up were translated at their first packet and leave unprotected until they end. Once the tunnel is up, delete those connections so that they reconnect through it, for example with `conntrack -D -d 10.20.0.0/16` for the tunnel's remote network; strongSwan can run that command in its `updown` script.

Port forwarding (DNAT) remains yours to configure, and inbound symmetry ensures that replies leave through the uplink the connection arrived on.

If you also translate traffic on the uplink interfaces in your own tables, the first NAT chain that matches decides. Set `nat = "none"` for those paths; `check-config` warns when it finds such rules.

## The nftables table

The marking described above and the NAT live in a single nftables table, `inet polywan`. PolyWAN generates this table from the configuration and from the current names of the interfaces it references, never from health, addresses or the active set. `polywan export-nft` prints the table, with a comment on every chain and on every rule of an uplink, an overlay or a policy. Its chains are:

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

The kill switch's stages are regular chains (`ks_forward`, `ks_output` and `ks_post`) to which the base chains `forward_filter`, `output_filter` and `ks_final` jump. The `ks_conflict_` chains implement the same stages for devices in an identity conflict (see [discovery](#discovery)). Named sets hold the current interface names of the downlinks and uplinks, which are replaced with the table when a name changes, as well as values that change at runtime without replacing the table: the overlays' transport selectors, the lines' local networks, and the windows for portal login and DNS bootstrap. Named counters count new forwarded connections per downlink to report [forwarding blocked by another firewall](troubleshooting.md#no-internet-for-the-lan), and count, per line and family, what each stage of the kill switch blocked.

Every chain has policy `accept`, and PolyWAN never writes an `accept` verdict: its rules end with `return`, so your own firewall keeps deciding what passes. Marking skips untracked packets, as well as multicast and broadcast traffic. PolyWAN discards traffic in only two cases, both present only when the configuration asks for them. The first is the kill switch, whose forward and output stages reject traffic (with a TCP reset for TCP, or an "administratively prohibited" ICMP error otherwise) and whose final stage drops it. The second is terminal local policies, whose filter rejects their new connections through lines outside their selection. If you rely on PolyWAN never discarding traffic, leave the kill switch off and use no terminal local policy.

With `firewall.mode = "managed"` (the default), PolyWAN creates the table and replaces it atomically, in a single transaction, at startup, on reload and whenever it finds the table missing or changed.

With `firewall.mode = "external"`, PolyWAN never changes nftables. You load the output of `polywan export-nft` yourself, together with your own ruleset, and load it again whenever the configuration changes. With overlays, load it again whenever an overlay's transport changes: `export-nft` writes the transports it derives from the running VPNs, so run it once they are up. At startup, the daemon logs that marking, NAT and, with the kill switch, its filter are your responsibility. Until PolyWAN sees the table, its status is `degraded` with reason `external_ruleset_missing`.

PolyWAN also compares the loaded table with what it would generate now, checking only the rules that carry its numbers: the rules that give an interface its uplink or overlay id (the assignments, as well as the kill switch's exceptions for replies and authorised connections) and the policy rules, including their order, selectors and labels. With the kill switch, it checks that the three stages exist and that the set of devices in an identity conflict holds the ones it sees now, so export the table again when such a conflict starts or ends. With overlays, it checks that the transport sets hold what it derives. Anything else in the table is yours to merge or adjust.

Any difference sets the status to `degraded` with reason `external_ruleset_mismatch` ("firewall table out of date: load polywan export-nft again"), and both `polywan status --details` and `check-config` name each difference. This happens when the table was exported before an uplink was renamed or forgotten and added again, before a reset of the state directory, before a policy was edited, added or reordered, or before a line was added. Such a table marks connections with numbers PolyWAN no longer uses, so they can stay on the wrong line or be rejected.

Features that need PolyWAN to change nftables while it runs are not available in external mode:

- flow offload;
- `bootstrap_dns`;
- `overlay_kill_switch_allow_local_network`;
- with the kill switch on, the portal-login window.

### Living with your own ruleset

PolyWAN's table coexists with yours. Keep the following points in mind:

- Chains from different tables attached to the same hook all run in priority order; chains of equal priority run in reverse registration order (the chain registered last runs first). A `drop` in any of them drops the packet: PolyWAN's `accept` policy does not override your filtering, and PolyWAN's exceptions (such as those of the kill switch) only `return` and never accept on your behalf. If your forward chain drops by default, accept traffic between the downlinks and the uplinks there. When new connections from a downlink reach PolyWAN but none leaves the router, the status shows `forwarding_blocked` for that downlink and family, naming the forward chains whose policy is `drop`.
- DNAT in prerouting at the usual priority −100 runs after PolyWAN's marking at −150, which is what inbound symmetry needs.
- Nothing else may write the mark bits selected by `fwmark_mask`. Another writer of those bits, or of the whole mark, at priority −150 breaks pinning and policies in one of the two registration orders, and a writer later in the pipeline breaks pinning. The startup log, `check-config` and the status report rules that write the mark without preserving PolyWAN's bits (`foreign_mark_writer`). Rules that read or write connection marks must run at priorities above −200, because at −200 they can run before the conntrack entry exists.
- Connection labels: PolyWAN uses label bits 63 to 127 for UDP recovery and the kill switch's authorisations. Rules of other software must leave these bits alone; the startup log, `check-config` and the status report rules that set them (`foreign_label_writer`). Because PolyWAN reads only nftables rules, iptables-legacy's `-m connlabel --set`, tc's `ct` action, Open vSwitch and programs that write conntrack entries over netlink (including conntrackd) are not reported, and they must leave those bits alone as well. Otherwise, the bit of a forgotten uplink can reappear after being cleared and pass old connections to the next uplink given its id.
- Connections must be tracked by conntrack for pinning to work. `notrack` rules for data traffic break it, and `check-config` warns when your ruleset contains them. Conntrack zones other than the default zone are not supported on uplink and downlink interfaces.
- PolyWAN's inspections of your ruleset (`notrack`, source NAT, mark and label writers, flowtables and forward chains) read what `nft` lists, including iptables-nft rules. They cannot see iptables-legacy rules, which only flow offload's scanner reads (see [flow offload is suspended](troubleshooting.md#flow-offload-is-suspended)). Among iptables-nft's targets, these inspections interpret only `MASQUERADE` and `SNAT`; they do not interpret `MARK`, `CONNMARK`, `CONNLABEL` or `CT --notrack`, so they never report such rules. By contrast, flow offload's scanner reads every iptables-nft rule through `iptables-nft-save`, and for a table that `iptables-nft-save` cannot list (for example, Docker's `ip filter` once Tailscale has added its own nftables rules there), it reads the options it needs from the kernel. The source NAT check reports a rule only when it can translate traffic from the downlinks leaving through a line: it leaves out rules limited to other source networks (a container engine's or a hypervisor's bridge) as well as rules for marked traffic without a source (Tailscale's).
- **Flow offload** of other programs: keep flowtables other than PolyWAN's own off these interfaces, since their packets skip PolyWAN's marking (see [`foreign_flowtable`](limits.md#foreign_flowtable) for the diagnosis and the remedy). PolyWAN's own offload is covered in [Flow offload](flow-offload.md#flow-offload).

### Conntrack, in practice

PolyWAN keeps connections on their uplink through their conntrack entries, so what happens to those entries matters:

- An entry that expires or is flushed (through `conntrack -F` or a timeout shorter than the connection's silences) forgets the uplink. The next packet that conntrack accepts as new is routed as a new connection, possibly through another uplink, and the connection usually breaks.
- When the conntrack table is full, the kernel may drop packets of new connections; raise `nf_conntrack_max` on busy routers.
- Packets that conntrack classifies as invalid are not tracked as new and not marked.

PolyWAN does not recover from any of these conditions; they are listed so that their effects can be recognised.

UDP recovery and the kill switch record labels in each connection's conntrack entry to show how PolyWAN classified it. The kernel attaches labels to an entry only when it creates the entry, and only while some rule uses labels, so PolyWAN keeps a rule that sets labels whenever UDP recovery or the kill switch is in effect. Once that happens, every conntrack entry of every protocol takes 16 bytes more memory.

Connections that existed before labels were in use (a first installation with traffic already flowing, the period after `polywan cleanup`, or a reload that turns them on) never receive them: PolyWAN never reclassifies an existing entry. `polywan cleanup` removes PolyWAN's rules, but it does not remove the kernel's label extension or the bits on entries that survive cleanup. Software that writes connection labels through ctnetlink without a mask, or with bits outside its mask, can clear or set PolyWAN's bits. Doing so breaks both UDP recovery and the kill switch's authorisations, so such software is incompatible with PolyWAN.

## Flow offload and UDP recovery

PolyWAN can accelerate forwarded connections through the kernel's flowtable, and it ends the forwarded UDP flows pinned to a failed line so that they start again on another. See [flow offload and UDP recovery](flow-offload.md).

## System settings

With `routing.manage_sysctls = true` (the default), PolyWAN sets the following settings for each managed family and records their previous values in its state directory, except for forwarding (see below):

- forwarding, in a configuration with downlinks: `net.ipv4.ip_forward = 1`, `net.ipv6.conf.all.forwarding = 1`;
- the multipath hash: with `routing.multipath_hash = "addresses"` (the default), `fib_multipath_hash_policy = 3` and `fib_multipath_hash_fields = 0x0003` (source and destination addresses only); with `"layer4"`, `fib_multipath_hash_policy = 1` (addresses, protocol and ports);
- ARP, while IPv4 is managed: `arp_ignore = 1` and `arp_announce = 2`, always as a pair;
- on each uplink interface: IPv4 `rp_filter = 2` (loose) and `src_valid_mark = 1`, and `ignore_routes_with_linkdown = 1` for each managed family.

PolyWAN re-applies per-interface settings when an interface is recreated, and a path is not ready while they could not be applied. `ignore_routes_with_linkdown` makes the kernel stop choosing a multipath member as soon as its interface loses carrier, before PolyWAN withdraws it.

`src_valid_mark` makes the reverse-path check of inbound packets use the mark PolyWAN set in prerouting; without it, port forwarding fails the check. Probe replies carry no mark. Their IPv4 reverse-path check succeeds through the source rule of the probe's source address, so do not remove or override those rules. The difference is visible only when the active set is empty, because loose mode accepts a packet for which any route exists. PolyWAN never changes `net.ipv4.conf.all.rp_filter` or `accept_ra`. IPv6 has no `rp_filter`: an nftables `fib`-based reverse-path filter must include the mark in its lookup and run after PolyWAN's prerouting chain, and on Linux 7.1 it also needs a main table without IPv6 default routes (see the [reverse-path filtering recipe](recipes/reverse-path-filtering.md)).

**Forwarding.** In a configuration with downlinks, PolyWAN enables forwarding while the family is managed and never turns it off: not in host mode, where it leaves forwarding untouched, not at stop or `cleanup`, and not after a reload that removes the last downlink or a family. Forwarding is not recorded as a value to restore. As a result, the host forwards whatever its firewall allows, and IPv6 forwarding left on keeps the kernel's Router Advertisement processing off on interfaces with `accept_ra = 1`. A reboot, or setting the sysctl yourself, undoes it.

**Multipath hash.** This setting is global to the network namespace: it applies to every multipath route, including the router's own traffic, and never to a single policy. With `"addresses"`, connections between the same two addresses use the same member as long as the members and their weights do not change. Because affinity is per address pair rather than per client, a client reaching several servers is spread over the members. Changing the members or their weights remaps part of the address pairs for new connections: about a quarter when the weights go from 1:1 to 3:1, and about half when a third member is added. With `"layer4"`, ports are hashed too, which spreads the connections of one address pair. On Linux 6.1, however, the router's own TCP connections to one destination then all take one member, because the first lookup sees port 0.

**ARP.** `arp_ignore = 1` stops an uplink from answering ARP requests for the addresses of other interfaces, preventing wrong-MAC replies when two lines share a subnet, and stops it from answering a network manager's duplicate-address probes for an address that is already local. `arp_announce = 2` completes it. With `routing.arp_interfaces = "uplinks"` (the default), PolyWAN sets the pair on each uplink interface and re-applies it when the interface is recreated. With `"all"`, PolyWAN sets the pair on `net.ipv4.conf.all`; the kernel combines this with each interface's own value by taking the larger, so every interface, uplink or not, is covered from its creation. PolyWAN never changes `net.ipv4.conf.default`.

`arp_ignore = 1` breaks replies through the interfaces where the pair is set for addresses configured on the loopback or on another interface (LVS direct routing, anycast on the loopback, some high-availability set-ups). With `"uplinks"`, a recreated uplink answers as before until the pair is re-applied, leaving a window as long as re-application takes (about half a second in tests); `"all"` does not have this window.

With `manage_sysctls = false`, PolyWAN changes nothing and warns at startup about every value that differs. It compares the ARP pair in the scope `arp_interfaces` selects, and compares forwarding only in a configuration with downlinks. On cleanup, PolyWAN restores a value only if it still matches the one PolyWAN set. A reload that relinquishes a setting (a change of `arp_interfaces`, turning `manage_sysctls` off, or removing an uplink or a family) restores it in the same way, after the settings that take its place are applied. If a value is changed while PolyWAN manages it, PolyWAN sets it again at the next full reconciliation (`routing.reconcile_interval`), and the change counts as a removal by another program (see [Keeping the kernel in line](#keeping-the-kernel-in-line)).

## Traffic of the router itself

Connections that the router itself opens (DNS lookups, package downloads, a VPN client) fall into three cases:

- **Not bound** to an address or an interface: these are handled as new connections, just like forwarded ones. Local policies are evaluated first, then the default stage. Connections that reach balancing are spread over the active set and pinned to the uplink they leave through. While the active set is empty they are rejected, so services of the router that need the internet stop working until an uplink is usable again.
- **Bound to an uplink address** (the program chose the source address): the source rule of that address (1300 + N) sends these connections through its uplink regardless of the active set, including when the uplink is drained. If the uplink is not ready they are rejected, except for an overlay's transport, which continues through another line (rule 1364). Replies of the router's services to inbound connections also take this route, or the pinned one.
- **Bound to an interface**: the program made an explicit egress decision, using `SO_BINDTODEVICE` (any socket), `IP_UNICAST_IF` or `IPV6_UNICAST_IF` (datagram and raw sockets only, as the kernel ignores them for TCP), or the interface index given with `IP_PKTINFO` or `IPV6_PKTINFO` on a send (for example `ping -I wan0`). Because the kernel treats this traffic specially, PolyWAN guarantees only that it never leaves through another interface, not that it reaches its destination. When no earlier rule answers a lookup constrained to an uplink's interface, the rule at 1466 answers it from the main table's routes through that interface, using the next hop the operating system configured for that line (NetworkManager depends on this to reach a VPN server). For IPv6 with the kill switch on, the lookup is answered from the line's own table instead, through the gateway PolyWAN uses for that line, so that a forged ICMPv6 message cannot redirect other traffic (see [cached IPv6 routes](limits.md#cached-ipv6-routes)). An overlay's transport instead continues to the default stage (rules 1264 and 1364), still restricted to that interface, and is rejected there when that line is outside the active set or has no route, unless the line's portal-login window is open. When the main table has no such route:
  - IPv4: when the lookup constrained to the interface fails (no route, or a reject rule or route), the kernel treats the destination as on-link on that interface. On Ethernet, the router then sends ARP requests for the destination itself and the packet is generally lost; on a point-to-point link, it goes to the peer. PolyWAN's reject rules do not stop this traffic, and pinned connections bound to an interface are not rejected either.
  - IPv6: a lookup constrained to the interface that finds no route fails with `ENETUNREACH`. For connected sockets and datagrams without a source address, the kernel then selects a source address and repeats the lookup. That selection is not restricted to the bound interface and may pick another interface's address. If that address belongs to an uplink, the second lookup uses that path's table (or its source guard); otherwise the lookup fails again. Source selection itself can also fail.
  - IPv4 connected sockets behave like IPv6 for the second lookup: the source chosen by the on-link fallback is matched by its source rule.

  Traffic bound to an interface is exempt from drain, and is outside the guarantees of new connections and of no leak.

**Programs that mark their own sockets.** A program on the router that marks its sockets (`SO_MARK`) with bits outside PolyWAN's field skips the declared overlays and the VPN default: its new connections are balanced over the lines, or blocked by the kill switch. While an overlay is declared or a VPN default is in use, PolyWAN reads the kernel's socket tables at startup, at each full reconciliation and whenever a derivation or the VPN default changes. It reports such sockets as information (`foreign_mark_socket`), naming the program that holds each one when the descriptors in `/proc` show it, as well as its systemd unit. PolyWAN does not see sockets that live only between two reads, nor marks that firewall rules write on each packet. When the kill switch rejects the connections of such a socket, its blocked destinations in `polywan status --details` name the program.

**The IPv6 retry.** Unbound IPv6 traffic that has no source address and whose first lookup is rejected (for example because the active set is empty) goes through the same kernel retry. The kernel selects a source address from among the addresses of every interface and repeats the lookup. The source rule of that address then routes the connection through that address's path while the path is ready, even when that uplink is drained, has no `priority` or is outside every selection. PolyWAN cannot distinguish this retry from traffic bound to the address. With the kill switch on, the retry leaves directly through an uplink only where one of the kill switch's exceptions applies.

DHCP, DHCPv6, Router Solicitations and Advertisements, neighbour discovery and PPP negotiation keep working when the active set is empty, with two exceptions that can prevent initial acquisition of a lease as well as its renewal:

- A unicast DHCPv4 renewal towards an off-link server (a provider relay) is unbound traffic when its route lookup is not bound to the leased address, which is the behaviour of ISC dhclient and dhcpcd. It is rejected while the active set is empty and balanced otherwise, so the client then depends on the broadcast rebind at T2.
- DHCPv6 messages sent to a unicast address announced by the Server Unicast option follow ordinary routing, and PolyWAN does not guarantee their delivery independently of the active set. If a Request goes out through an uplink from which the server is unreachable, acquisition of an address or delegated prefix can fail, and retransmissions can keep choosing that uplink.

For DHCPv6, the remedies are to omit the Server Unicast option at the server, or to use a client or mode that ignores it (NetworkManager's internal client and dhcpcd outside manager mode do). For DHCPv4, clients that bind the renewal to the leased address (systemd-networkd and NetworkManager) use the address's source rule and are not affected; the others depend on the rebind. See [troubleshooting](troubleshooting.md#dhcp-leases-not-renewed-or-not-acquired).

### DNS servers of a line

Providers' DNS servers often answer only their own customers. When a DNS forwarder on the router, such as dnsmasq or unbound, is given one line's DNS server (by DHCP, by a PPP session or by hand), it sends its queries as unbound traffic of the router. PolyWAN balances those queries like any new connection, so some of them can leave through another line where that server does not answer, and names then fail to resolve from time to time.

With downlinks, PolyWAN learns which DNS servers each line received from these sources:

- systemd-resolved, per link;
- NetworkManager, from the configuration of the line's device;
- resolvconf, using the per-interface records of Debian's resolvconf and of openresolv;
- dhcpcd's own per-interface records;
- pppd's `usepeerdns` file, only when a single line is a PPP interface, because that file names no interface.

A server that PolyWAN cannot attribute to one line raises nothing. When a server is not on the line's own network and no local policy keeps it on that line, the status shows `provider_resolver_unpinned` (info). This finding names the server and gives the remedy: if a DNS forwarder on this router uses that server, keep its queries on the line with a local policy. To count as keeping the server on that line, a local policy must match traffic to the server, come first among the policies that do, and select only that line, either by `uplink` with `fallback = "block"` or by a single-tier strategy with `last_resort = "block"`.

```toml
# Keep the queries of dnsmasq to fibre's DNS server (203.0.113.53) on fibre.
# Update the destination if fibre's DNS server changes.
[[policy]]
name = "dns-fibre"
scope = "local"
unit = "dnsmasq.service"            # the forwarder's systemd unit
destination = "203.0.113.53/32"     # the DNS server the provider gave fibre
uplink = "fibre"
fallback = "block"                  # never send them through another line
```

With `fallback = "block"`, the forwarder's queries to that server fail while fibre is down instead of leaving through a line where the server does not answer. The forwarder then needs another server to fall back to, which is the alternative below. Queries that systemd-resolved sends bound to the link they belong to are not affected: they already leave through that link's line (see "bound to an interface" above) and need no policy.

The alternative is to give the forwarder public resolvers instead of, or alongside, the provider's server. The public resolvers of several operators that the default health targets name are reachable from every line. Because public resolvers answer through any line, no policy is needed, and the finding does not apply to servers you configure yourself that are not a line's own.

## Living with NetworkManager

These points apply whether NetworkManager configures the uplinks of a router or the Wi-Fi of a desktop. The [NetworkManager recipe](recipes/networkmanager.md) has a complete router setup.

- **Routing tables.** NetworkManager removes routes only in the tables it manages. Never set the `route-table` of a NetworkManager profile to one of PolyWAN's tables, which span 1000 to 1191 for each family with the default `routing.table_base`.
- **WireGuard.** Configure a WireGuard profile with a firewall mark that is not zero and lies outside PolyWAN's mark bits, and keep the tunnel's routes in a single routing table. When PolyWAN cannot derive the overlay, it prints the settings to change under `overlay_not_derived` in the status and in `check-config`.
- **Renamed devices.** NetworkManager's automatic profiles follow a device across renames, as does an uplink named by `permanent_mac`. An uplink named by `interface` needs the new name in the configuration.
- **Restarts.** When NetworkManager restarts, it reactivates any device that was disconnected by hand, so a line taken down with `nmcli device disconnect` comes back. To stop using a line without disconnecting it, drain it with `polywan drain`.
- **Address conflict detection.** Without the ARP settings PolyWAN applies (`arp_ignore = 1` and `arp_announce = 2`; see [system settings](#system-settings)), a line can stay connected without IPv4. NetworkManager's address conflict detection mistakes the machine's other interface on the same network for another host. Leave `routing.manage_sysctls` on, or set the pair yourself.
- **Connections that a line loses.** An ordinary tracked connection of the machine stays pinned to its line; a declared overlay's own transport is the exception (see [what PolyWAN guarantees](#what-polywan-guarantees)). A connection can resume if the interruption ends while its address, its tracking entry and the state of both ends are still valid. Otherwise, the program has to reconnect, and its new connection follows the routing in effect then. A call or a game in progress therefore continues on another line only when the application reconnects, because [UDP recovery](flow-offload.md#udp-recovery) covers forwarded flows only, not the machine's own.
- **IPv6.** Temporary (privacy) addresses keep working. Every global address of a line gets its own source rule, so a connection from a temporary address leaves through its line.
- **Login pages.** NetworkManager's per-device connectivity state is readable by any user and tells a program such as a desktop companion that a line is behind a captive portal (`portal`). PolyWAN reads it as well and shows `portal_detected`; see [portal-login](api.md#portal-login) and [behind a hotel or café login page](troubleshooting.md#behind-a-hotel-or-café-login-page). Turning the connectivity check off also turns that detection off.
- **A VPN started before PolyWAN.** A VPN that replaced a line's default route before PolyWAN started leaves no gateway to retain: give the line a static `gateway` (see [discovery](#discovery)).

## Keeping the kernel in line

PolyWAN maintains a desired state of its **artifacts** (the rules, routes, tables, nftables objects and settings it installs) according to the configuration and the observed system, and applies the differences. Each desired state has a **generation** number; `polywan status` shows both the desired generation and the last fully applied one.

- **Failures**: when a kernel operation fails, PolyWAN logs the operation, the errno and the kernel's message, emits an `apply_failed` event, and retries with exponential backoff from 1 s to 60 s. Operations that depend on the failed step wait. Routes in different tables do not depend on each other, so a failing route never holds back the withdrawal of an unhealthy uplink elsewhere. The status stays `degraded` until the desired generation is fully applied.
- **Full reconciliation**: every `reconcile_interval` (default 60 s), PolyWAN re-reads its rules, routes and nftables table, compares them with the desired state and repairs any differences.
- **Repairs**: when another program deletes or changes a PolyWAN rule, a PolyWAN route, or its nftables table (in managed firewall mode, including after a `flush ruleset`), PolyWAN restores it within a second. A system setting changed by another program is restored at the next full reconciliation. Each repair emits `artifact_repaired`. If artifacts of one kind are removed more than 3 times in 5 minutes, PolyWAN stops repairing them at once and sets the status to `degraded` with reason `ownership_conflict`. It then repairs them at full reconciliations, plus once 5 s after the last removal it observed, so that a program that removes an artifact once per action does not leave it missing for long; if that repair is removed too, the next waits for the full reconciliation. The conflict ends after two consecutive full reconciliations that find nothing removed. With the kill switch on, its table and the rules that let the VPN's own traffic out are always repaired at once, and the status is `degraded` with reason `kill_switch_compromised` from their removal until their repair. A typical cause of conflicts is systemd-networkd with foreign rule management enabled, which PolyWAN refuses at startup; see [the systemd-networkd recipe](recipes/systemd-networkd.md).
- **Updating the balancing route**: for IPv4, the multipath route is replaced in one atomic operation. For IPv6, the kernel replaces it member by member, so during an update new connections may briefly use a subset of the new active set, never a member outside it. If the kernel fails while adding the second or a later member, it removes the whole route: the IPv6 balancing table is then empty even though the active set is not, and new IPv6 connections are rejected until the retry succeeds. PolyWAN re-reads the table after every failed IPv6 update to detect this, and the status is `degraded` (`apply_failed`) in the meantime. Pinned connections are not affected.

## Starting, stopping and cleaning up

**Startup.** PolyWAN takes an exclusive lock (`/run/polywan/lock`), checks the configuration, the kernel, nftables and the system, and inventories what is already installed in its ranges:

- Nothing: **cold installation**. PolyWAN installs its artifacts in an order that keeps traffic on the previous routing or on PolyWAN's until the end: the manifest of what will be installed, sysctls, routes, reject rules, lookup rules from the most to the least specific, the final reject rule, and the nftables table last.
- A complete, compatible installation (the daemon was restarted with `on_shutdown = "keep"`): **warm adoption**. PolyWAN takes it over and applies only the differences, and pinned connections continue without interruption.
- A partial installation: PolyWAN adds the missing parts in the same order without removing what is already there.

The order of installation, which cleanup follows in reverse:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart LR
    M["manifest"] --> S["sysctls"] --> R["routes"] --> rules --> N["nftables<br/>table"]
    subgraph rules["Rules"]
        direction TB
        G["reject rules of the classes"] --> L["lookup rules,<br/>most specific first"] --> F["final reject rule"]
    end
```

**Stopping.** With the default `routing.on_shutdown = "keep"`, PolyWAN leaves everything installed so that a restart or an upgrade causes no outage; routing keeps working as it was, without health checks, until the daemon is back. With `on_shutdown = "cleanup"`, or with `polywan cleanup` while the daemon is stopped, PolyWAN removes everything in the reverse order: the nftables table, the final reject rule, the lookup rules from the least to the most specific, the other reject rules, the routes, the sysctls it changed and recorded (only those still at the value it set; forwarding stays on, see [system settings](#system-settings)), and the manifest last. Because `cleanup` reads both the manifest and the configuration, a changed configuration does not hide what an older one installed. Cleanup is disruptive: connections pinned to an uplink lose their routing.

At every stop, whatever `on_shutdown`, PolyWAN attempts to remove the flowtable of [flow offload](flow-offload.md#stopping-crashes-and-other-service-managers) so that nothing is accelerated while the daemon is not running. If the removal fails, offload objects can remain, and both the packaged post-exit helper and the next start attempt it again. Every stop also ends an open portal-login window and the kill switch's DNS bootstrap windows, and a start removes any that a crash left before changing anything else. With the kill switch on and `on_shutdown = "keep"`, its filter stays in place while PolyWAN is stopped, though nothing repairs it then; cleanup removes it, and protection ends there.

When a reload removes the last uplink of a family, PolyWAN hands that family back to the operating system in the same cleanup order, keeping the other family untouched. With the kill switch on, the family then gets the rules of [a family no line enables](vpns-and-kill-switch.md#families-no-line-enables).

**Reloads that change local policies.** A reload that adds or removes a local policy at the end of the list changes only that policy's rules. Any other change (inserting, reordering, editing or removing a policy in the middle) is applied behind a transition rule. While that rule is in place, new connections of the router that are not bound to an address or an interface are refused (`ENETUNREACH`) instead of following a mixture of the old and the new policies. For IPv6, the kernel can retry a connection from another address, which then follows that address's rule (see [the IPv6 retry](#traffic-of-the-router-itself)). The transition rule lasts as long as the change takes, usually milliseconds. If a step fails, the transition rule stays until the policies are consistent again, and the status is `degraded` with reason `policy_transition`.

## The state directory

The state directory is `/var/lib/polywan` (`state_dir`). PolyWAN creates it with mode 0700, and an existing directory keeps its mode. It holds these files, each written atomically and starting with a line that names its kind and format:

- The **manifest** (`manifest.json`): the structural settings, the ranges and the protocol PolyWAN owns, every number PolyWAN allocated and what it belongs to, each uplink's last `nat` setting per family, the label clears that `forget uplink` still has to complete, and the original values of the sysctls it changed, except forwarding. Uplinks and overlays share the path ids 1 to 62, while selections and groups have 1 to 31 each; numbers of keys no longer configured stay reserved until `polywan forget`. PolyWAN writes the manifest before creating the objects it describes, and a successful cleanup removes it.
- The **window record** (`window.json`): when each overlay's bootstrap window last opened.
- The **overlay record** (`overlays.json`): what each declared overlay's routes covered when it last routed anything, which the kill switch's [local-network exception](vpns-and-kill-switch.md#the-local-network) keeps cutting out while the VPN is down.
- The **drain state** (`drain.json`): which uplinks are drained.
- The **health checkpoint** (`health.json`): the state of every path, written at every transition and at least every 30 s, and used for warm starts.
- The **run record** (`run.json`): that the daemon is running, and later how it ended, which the next `daemon_started` event reports.
- The **email state** (`email`, mode 0600): the outages and, while mail waits, the notifications with their recipients and texts (see [what survives a restart](email.md#what-survives-a-restart)). Treat a copy of the state directory as holding both.

The structural settings in the manifest (`fwmark_mask`, `table_base`, `rule_priority_base`, `route_protocol`, `firewall.mode`) cannot change while the manifest exists. At startup and on reload, PolyWAN refuses a configuration that differs; changing them requires `polywan cleanup` first. A number identifies connections in their marks, and a group's sockets in theirs, which is why it is never reassigned to another key while connections or sockets that carry it may exist; see [forget](api.md#forget).

While the daemon runs, `/run/polywan/state-dir` records the state directory it uses, so that `polywan check-config` can refuse a candidate configuration that moves it. Two more records in `/run/polywan` last until the next boot. The `holders` record tracks which line holds each local address when two lines have the same one ([`address_conflict`](troubleshooting.md#no-internet-for-the-lan)), so that a restart keeps it with the same line; `polywan run --reset-state` discards it. The `portal` record lists the lines whose ended portal-login window may still have connections to remove, so that a restart after a crash removes them.
