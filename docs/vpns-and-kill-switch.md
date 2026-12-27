# VPNs and the kill switch

PolyWAN routes through VPNs in two ways. A WireGuard or Tailscale VPN declared as an `[[overlay]]` carries new connections from the router and from the devices behind it; with the kill switch on, direct traffic through the lines is blocked except for the exceptions listed under [the kill switch](#the-kill-switch). PolyWAN follows any other VPN (OpenVPN, openconnect, a VPN of NetworkManager) while it holds the default route, but never guards it: when that VPN fails, traffic leaves through the lines (the VPN default). To keep traffic in a VPN, declare it and turn the kill switch on. The keys are in [overlays](configuration.md#overlays) and [routing](configuration.md#routing); the rules and tables these features add are in [routing tables and rules](how-it-works.md#routing-tables-and-rules). [The VPN recipe](recipes/vpn.md) shows complete setups.

A new connection reaches the default stage when no specific route of the main table or of an overlay answers it first, and either no policy claims it or its policy falls through because its selection has no line. There it meets these stages in order. An overlay's own encrypted traffic is the exception: it skips the two VPN stages and leaves through the lines.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
    new(["New connection at the default stage"]) --> portal
    portal["Is a portal-login window open,<br/>its line ready in the family?"]
    overlay["Is a declared overlay up<br/>for the destination?"]
    vpn["Is the kill switch off, and has the VPN<br/>default a route for this destination?"]
    bal["Is there a line in the active set?"]
    portal -- "yes" --> pline["Through the window's line"]
    portal -- "no" --> overlay
    overlay -- "yes" --> tunnel(["Into its tunnel"])
    overlay -- "no" --> vpn
    vpn -- "yes" --> vpnout(["Through that VPN"])
    vpn -- "no" --> bal
    bal -- "yes" --> bline["Balanced over the<br/>active set's lines"]
    bal -- "no" --> guard(["Rejected by the final guard"])
    pline & bline --> ks["Is the kill switch on?"]
    ks -- "no" --> out(["Leaves through the line"])
    ks -- "yes" --> rej(["Leaves only if an exception<br/>of the kill switch lets it"])
    classDef pw fill:#dbeafe,stroke:#2563eb,color:#111827
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#111827
    classDef wait fill:#fef3c7,stroke:#d97706,color:#111827
    classDef no fill:#fee2e2,stroke:#dc2626,color:#111827
    class portal,overlay,vpn,bal,ks pw
    class tunnel,vpnout,out ok
    class rej wait
    class guard no
```

## Overlays

A declared `[[overlay]]` is a WireGuard or Tailscale VPN whose routing PolyWAN reads from the running system. Its tool (wg-quick, NetworkManager or tailscaled) keeps owning the interface, its table and its routes, while PolyWAN adds its own rules around them, as the [rule table](how-it-works.md#routing-tables-and-rules) shows. An overlay counts as up for a destination while its table has either a default route or split routes of `/1` or shorter (`/7` for IPv6) that cover the destination, and, for a WireGuard VPN, while at least one of its peers has an endpoint. There is no tunnel health check beyond that.

PolyWAN derives a WireGuard VPN's routing from two settings of its tool: a firewall mark (`FwMark` in a wg-quick file, `wireguard.fwmark` in NetworkManager) outside the bits PolyWAN uses (`fwmark_mask`, by default `0xff000000`), and one routing table of its own that holds all of the tunnel's routes and is shared with no other interface (`Table = N` in a wg-quick file, not the default `auto`). Use the free nonzero mark and the dedicated table that `check-config` reports. For NetworkManager, set the route table of both address families, disable `wireguard.ip4-auto-default-route` and `wireguard.ip6-auto-default-route`, and restart the VPN; the table must have no routes through nexthop objects. Without these settings, `check-config` and the status report [`overlay_not_derived`](limits.md#overlay_not_derived) with the settings to add. A Tailscale interface needs no such setting: PolyWAN reads the mark and table `tailscaled` uses, as long as `fwmark_mask` does not overlap `0x00ff0000`.

What follows from how overlays are routed:

- **An overlay inside another overlay is not supported.** Every overlay's own encrypted traffic (its transport) skips every overlay's rules and leaves through the lines, so one tunnel cannot be carried inside another.
- **An overlay cannot be a tier of a strategy**: strategies and policies choose among lines only. Because policies come before the overlays, a policy's traffic stays on its lines even while an overlay is up. `check-config` lists the policies whose traffic leaves directly while an overlay is usable.
- **A route in the main table that covers part of an overlay's routes wins**, through the [main bypass](how-it-works.md#the-main-bypass): a static route, a connected network or another VPN's route longer than /1 is used for those destinations instead of the overlay.
- **Replies follow the overlay's routes**: a connection that arrives on a line from an address inside an overlay's routed prefixes is answered into the overlay, since the overlay bypass comes before the rules that send replies back through the line they arrived on.
- **Connections opened before an overlay's default route appears** stay on the line they started on while the kill switch is off; only new connections enter the tunnel.
- **Drain, an empty active set and a failed health check do not move an overlay's transport** while its line still has a route: the tunnel keeps the line it uses. WireGuard itself can choose a line again when it retries a handshake, even with every line healthy. The tunnel can then move to another active line, and the connections inside it continue; if no line is active and no `portal-login` window is open, the tunnel can stop carrying traffic until one is. When that line loses its route, the tunnel continues through another line (see [when the overlay's line fails](#when-the-overlays-line-fails)).
- **A rejecting route in the overlay's table** (`blackhole`, `unreachable` or `prohibit`) of `/1` or shorter (`/7` for IPv6), typically a `blackhole default` added in wg-quick's `PostUp` as a leak guard, would end every lookup that reaches the overlay before PolyWAN's pinned connections, source rules and policies for every destination it covers. PolyWAN refuses to derive such an overlay (`overlay_not_derived`, naming the route). Remove the route and set `routing.overlay_kill_switch = true`, which gives the same protection without blocking policies or the replies of the router's services. A longer rejecting route is accepted: a destination it covers is rejected there, as the overlay would route it.
- **wg-quick next to a Tailscale exit node** needs an explicit `MTU` in its file (see [`overlay_mtu_missing`](limits.md#overlay_mtu_missing)). When wg-quick starts, it computes its packet size from the route towards its server, which at that point goes through Tailscale. The result is too small for IPv6, so a dual-stack tunnel fails to start and an IPv4-only one runs with the smaller size.

**Marks outside PolyWAN's field.** A tunnel's transport sets its own mark before PolyWAN has derived it: WireGuard can send its first handshake as soon as its device comes up. New connections from the router that carry mark bits outside PolyWAN's field (the bits of `fwmark_mask`, by default `0xff000000`) therefore skip the overlays and the VPN default, and are balanced over the lines. The same applies to any program on the router that marks its own sockets in this way for classification or accounting: dnsmasq with `--conntrack`, Squid's `tcp_outgoing_mark`, HAProxy's `set-mark` and systemd's `SocketMark=`. The rules before the overlays keep their precedence for such traffic: probes, the main bypass (so a main-table route can still send it through a tunnel), pinned connections, source rules, selections, interface-bound lookups, local policies and the portal-login window. Under the kill switch, this traffic passes only where an exception of the kill switch allows it. Forwarded traffic is not affected, whatever its marks. The status lists such sockets as information ([`foreign_mark_socket`](limits.md#foreign_mark_socket)).

### When the overlay's line fails

When an overlay's line loses its route (because its cable or its provider's link is down, or because its router no longer offers a default route while the line keeps its address), the tunnel's encrypted traffic continues through another line at once, via rules 1264 and 1364 with the default `rule_priority_base`. Those packets still carry the first line's address until WireGuard picks the new line's address: at once for IPv4, and for IPv6 only when WireGuard renews its endpoint.

Meanwhile, IPv6 packets leave the other line with the first line's address, and their replies return to the first line. This works for as long as the first line still receives, until its route returns. When replies cannot return (because the first line's cable is out, or the other line's provider discards packets with a foreign address), the tunnel moves at WireGuard's timer, about 15 to 25 seconds later, as on Linux without PolyWAN. If that provider discards them while traffic keeps arriving from the tunnel's server on the first line (which still receives), WireGuard keeps learning the first line's address from that traffic. The tunnel can then stay down for up to about three minutes, until its keys are renewed; a download stops by itself soon after, while a one-way stream does not.

When a line fails silently (its link stays up, while its provider is cut off), its route stays and the tunnel moves when WireGuard itself renews its endpoint, about 15 seconds after the failure while traffic flows. Either way, the tunnel's new connection to the server follows the balancing like any other. When neither the balancing (no line in the active set) nor an open portal-login window offers a route, its packets are rejected until one does.

## The kill switch

With `routing.overlay_kill_switch = true`, no traffic leaves directly through a line: it leaves only inside a declared overlay (a WireGuard or Tailscale VPN), apart from a short list of exceptions. Those exceptions are the replies of connections that arrived on the line, PolyWAN's probes, the overlays' own transport, the router's own neighbour discovery and DHCP (recognised by message type and by port, never for your devices' traffic), ICMP errors, the connections a policy authorises on the line, the windows below and, when you allow it, the local network.

Two windows open for a limited time and let new traffic out directly. The first is an operator's [portal-login window](api.md#portal-login), lasting from 10 seconds to 30 minutes: during this window, new connections that no policy claims leave through the chosen line, and they may use that line only while the window lasts. The second, with `bootstrap_dns = true`, is an overlay's [DNS bootstrap window](#vpn-servers-and-control-servers-given-by-name), lasting at most 2 minutes: during this window, the router's own DNS queries (TCP and UDP ports 53 and 853) leave outside the VPN. While no overlay is usable, new connections that would leave directly are rejected; nothing falls back to the lines.

The diagram below outlines what the kill switch lets leave directly through a line and when. The conditions and limits of each exception are in the text above and in the sections below; a device that remains guarded during an [identity conflict](limits.md#identity_conflict) lets only the router's own neighbour discovery and DHCP through.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
    pkt(["A packet about to leave<br/>directly through a line"])
    pkt --> always & allow & window & rest
    subgraph always["Always let through"]
        direction TB
        a1["Replies of connections<br/>that arrived on the line"]
        a2["PolyWAN's probes"]
        a3["The overlays' own transport"]
        a4["The router's own neighbour<br/>discovery and DHCP"]
        a5["ICMP errors of<br/>known connections"]
        a1 ~~~ a2 ~~~ a3 ~~~ a4 ~~~ a5
    end
    subgraph allow["When you allow it"]
        direction TB
        b1["Connections a policy<br/>authorises on the line"]
        b2["The local network,<br/>DNS excluded"]
        b1 ~~~ b2
    end
    subgraph window["For a limited time"]
        direction TB
        c1["New connections in a<br/>portal-login window, through<br/>the window's line"]
        c2["The router's DNS in a<br/>DNS bootstrap window"]
        c1 ~~~ c2
    end
    subgraph rest["Anything else"]
        blocked["Blocked"]
    end
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#111827
    classDef wait fill:#fef3c7,stroke:#d97706,color:#111827
    classDef no fill:#fee2e2,stroke:#dc2626,color:#111827
    class a1,a2,a3,a4,a5 ok
    class b1,b2,c1,c2 wait
    class blocked no
```

```toml
[routing]
# Nothing leaves the lines outside a declared overlay, apart from the
# exceptions above. Off by default.
overlay_kill_switch = true

# The VPN the traffic must use.
[[overlay]]
interface = "wg0"
```

**Who can claim a policy's authorisation.** A local policy that sends a group directly through a line lets that group's connections leave through the line while the kill switch is on. For a `user` or `unit` policy, only that user's or that service's programs receive this authorisation. For a `launcher` policy, any member of `api.group` can launch any program in the group, and for an `application` policy, any user can give any of their programs the application's id (see [applications](local-policies.md#applications)); such a policy lets those users send any program's connections directly through the line. A `unit` policy on a slice cannot be escaped through an application's id or a launch, because it takes precedence inside the slice.

**What it does not hold back.** The kill switch stops ordinary programs on the router and the devices behind it. A program that holds `CAP_NET_RAW` or `CAP_NET_ADMIN` on the router itself (root, a network manager, a capture tool) can mark its traffic as the VPN's own or send below the firewall: see [what the kill switch cannot hold back](security.md#what-the-kill-switch-cannot-hold-back).

**Connections that arrive on a line.** The replies of a connection that arrived on a line leave through that line, so services that the router or a device behind it offers on the line keep working. The first packet decides: whoever sends first through the line opens the way back. Because of this, peer-to-peer programs (video calls, games, file sharing) on the router, or on devices with their own routed IPv6 address, can carry their traffic outside the VPN when the other side sends first. A program on the router can also agree with an outside host to communicate this way on any port it can open. In addition, a host on the line's network that guesses a flow's addresses and ports can send a forged first packet and turn that flow's next packets into direct traffic.

If nothing on the router or behind it should be reached from the lines, drop unsolicited traffic from them in your own firewall: a packet dropped there never opens the way back. The table below does this for a router with lines `wana` and `wanb` in both families: its `input` chain covers traffic to the router itself, and its `forward` chain covers traffic to the devices behind it. It lets in what the lines must still deliver: the packets of connections that already exist, ICMP and ICMPv6 (neighbour discovery, router advertisements, path MTU discovery and errors), and the answers to the router's own DHCP and DHCPv6 clients. The requests leave through output, which this table does not filter, and a DHCP server for your LAN listens on the LAN, not on the lines. Add the ports of the services you do expose, and a WireGuard server's listening port when the router is one, before the `drop` lines: rules are read in order, and a `drop` in any chain drops whatever another chain accepted.

```
table inet lines_inbound {
    chain input {
        type filter hook input priority 0; policy accept;
        iifname { "wana", "wanb" } ct state established,related accept
        # ICMP and ICMPv6: neighbour discovery, router advertisements,
        # path MTU. Then the replies to the router's DHCP and DHCPv6
        # clients (from the servers' ports 67 and 547 to the clients'
        # 68 and 546).
        iifname { "wana", "wanb" } meta l4proto { icmp, ipv6-icmp } accept
        iifname { "wana", "wanb" } meta nfproto ipv4 udp sport 67 udp dport 68 accept
        iifname { "wana", "wanb" } meta nfproto ipv6 udp sport 547 udp dport 546 accept
        iifname { "wana", "wanb" } drop
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
        iifname { "wana", "wanb" } ct state established,related accept
        iifname { "wana", "wanb" } drop
    }
}
```

Tailscale then reaches its peers through its relay servers when they cannot answer it directly.

**When a policy changes.** Connections keep the authorisation they received when they opened: a reload that removes a policy, or takes a line out of its selection, leaves its existing connections allowed through that line until they end. To end them at once, delete them from the connection tracking table (`conntrack -D` with the policy's addresses or ports). `polywan forget uplink NAME` is broader and works only once the line is removed from the configuration: it ends that line's authorisation for every connection, whichever policy gave it.

**Stopping and booting.** With `routing.on_shutdown = "keep"` (the default), the kill switch's filter stays in place while PolyWAN is stopped, without repair. With `"cleanup"`, it is removed with PolyWAN's other artifacts at every stop, and protection ends when the cleanup begins. The log line at the stop and `polywan cleanup` say which. Nothing is protected during boot before PolyWAN first installs the filter, including its own installation steps before that point, nor while the filter or the rules that let the VPN's own traffic out are missing between another program's removal and PolyWAN's repair.

### What the kill switch blocks that you may not expect

- Destinations on the lines' own networks: the printer, the NAS, the modem's web page and the providers' DNS resolvers. `overlay_kill_switch_allow_local_network = true` allows the private ones; a local policy that sends a destination through a line authorises it too.
- Traffic of the router bound to a line (a program that binds its socket to `wan0` or to the line's address), and destinations that the main table routes through a line with a specific route, unless a policy authorises them.
- Connections that existed before the kill switch was turned on and have no authorisation: they are reset.
- The fallback of a policy that falls through (see [policies](how-it-works.md#policies)) onto lines outside its selection while no overlay is usable: those connections are rejected.
- Programs that send UDP on unconnected sockets: when the kill switch's last stage drops their packets instead of rejecting them (see [the nftables table](how-it-works.md#the-nftables-table)), they wait for a timeout instead of failing at once.
- Name lookups on a machine using systemd-resolved (Fedora, for example) after the VPN goes down: they can wait for more than a minute instead of failing at once. Running `resolvectl reset-server-features` makes them fail at once again, and they work again as soon as the VPN is back. While the VPN is up, resolved first sends each query bound to a line, which the kill switch rejects, and then sends it over TCP on a connection it keeps open, which the VPN carries. When the VPN's interface disappears, that connection stops working without being closed, and resolved keeps sending its queries into it. No DNS query leaves outside the VPN in either case. Measured on Fedora 44 with systemd 259.
- VPNs other than the declared overlays (OpenVPN, IPsec, a WireGuard interface that is not an `[[overlay]]`): their transport is blocked like any other traffic, so they cannot connect.
- A family that no line enables (IPv6 on an IPv4-only configuration) through the default route of any other interface: a phone's USB tethering, a modem, a PPPoE line you did not declare, an OpenVPN tunnel, or another router on your LAN that announces itself as the IPv6 gateway (see [families no line enables](#families-no-line-enables)).
- The kernel's IPv6 retry (see [traffic of the router itself](how-it-works.md#traffic-of-the-router-itself)) is covered only while the kill switch is on.
- Tailscale: its start depends on the marks it sets on its own connections. Its unmarked connections can use another usable overlay, while those routed directly through a line are blocked unless an exception permits them. Once PolyWAN has recognised the Tailscale overlay, Tailscale's marked connections leave the lines directly as its transport; this includes its DNS over HTTPS through Tailscale's relay servers, as well as its relay and STUN attempts. Marked connections opened in the first milliseconds after `tailscaled` starts, before PolyWAN has recognised it, are rejected and retried. In tests, Tailscale was running 6 to 7 seconds after `tailscaled` started, compared with about 5 seconds without the kill switch. This behaviour depends on Tailscale itself: it was tested with Tailscale 1.104.1 and a self-hosted control server in the automated tests, and with Tailscale 1.104.7 and Tailscale's official control service on a Raspberry Pi 4 router before this release; another version may mark its connections differently.

### Families no line enables

When no line enables a family (IPv6 on an IPv4-only configuration, for example), PolyWAN does not route that family; without the kill switch, it follows the system's own routes. With the kill switch on, the lines block it (the status says so with `kill_switch_unmanaged_family` when a line offers it), and PolyWAN adds policy routing rules for that family just before the system's main table, at priorities 32500 to 32503, with one rule at 32501 for each declared overlay's transport. These rules let the family use the main table's routes to specific networks and the declared overlays' transport, and stop everything that would follow a default route or a route of `/1` or shorter (`/7` for IPv6).

Nothing of that family therefore leaves through the default route of an interface PolyWAN does not know: a phone plugged in for USB tethering, a modem stick, a PPPoE line you did not declare, an OpenVPN tunnel or another router announcing itself on your LAN. Because the rules exist before any such interface appears, there is no moment when the interface arrives, or when its default route comes seconds later, in which traffic slips out. Programs get "network unreachable" at once, and the devices behind the router get an ICMPv6 "destination unreachable".

Routes to specific networks keep working through any interface: a tunnel to another office, a connected network or your downlinks. Rules that other software installs before priority 32500 keep their effect (Tailscale's own rules, for example, which carry its addresses and its exit node). When such a rule applies to all traffic and its table sends the family out through the default route of an interface that is neither a line nor a declared overlay, the status and `check-config` warn (`foreign_rule_before_range`), naming the rule and the interface. Rules placed after the main table, such as those `wg-quick` or systemd-networkd add without a priority before PolyWAN first started, are never reached; the status names each one with the remedy: give it a priority below 32500 ([`foreign_rule_after_guard`](limits.md#foreign_rule_after_guard)). The status and `check-config` also name each interface whose default route of that family is blocked (`kill_switch_unmanaged_default`), along with what to do: declare it as a line with the family enabled, or turn the family off on it. These four priorities are PolyWAN's in both families, and a rule of another program at one of them is reported ([`foreign_rule_in_range`](limits.md#foreign_rule_in_range)).

Two cases are not covered, both from how the kernel works:

- A program on the router that binds its socket to such an interface by name (`SO_BINDTODEVICE`, `ping -I ppp0` or an "outgoing interface" option) still sends IPv4 through it: when an interface-bound IPv4 lookup finds no route, the kernel treats the destination as being on that interface's link. Over IPv6, the same socket gets "network unreachable". The same holds in a family PolyWAN manages for every interface that is not a line.
- For IPv6, the kernel keeps a cached route to a single destination for some minutes when a path needs smaller packets or a router redirects (a path MTU exception). Because such a cached route would get past the rules for its destination, PolyWAN deletes the ones that hang under these default routes when the kill switch is installed and at each full reconciliation (every minute by default, `reconcile_interval`). Traffic that legitimately uses such a default route (a declared overlay's transport, or a rule of another program placed before 32500) can create a new one in the meantime, which then lets other traffic to that same destination through until the next deletion; in practice, this means the VPN's server or Tailscale's servers. Nothing is deleted while PolyWAN is stopped. The kernel cannot delete a cached route that hangs under a default route other than the first of its kind; ordinary traffic does not use those routes (unless those default routes are multipath), only programs bound to that interface, until those cached routes expire.

### The local network

By default the kill switch also blocks the devices on a line's own network: the printer, the NAS, the modem's web page. To reach them, allow the local network:

```toml
[routing]
overlay_kill_switch = true
# Let traffic to the private devices on each line's own network pass
# outside the VPN (DNS on ports 53 and 853 excluded). Off by default.
overlay_kill_switch_allow_local_network = true

[[overlay]]
interface = "wg0"
```

PolyWAN derives each line's local networks from the routes the system holds for it and follows them as they change. It takes the main table's routes through the line without a gateway (the subnet a DHCP server gives the line, a PPP peer or the on-link prefix of a Router Advertisement) and keeps them only where they lie in the private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `fc00::/7`). It adds the IPv6 link-local range `fe80::/10`, the discovery groups (`224.0.0.0/24`, `239.255.255.250`, `239.255.255.253`, `255.255.255.255`, `ff02::/16`, `ff05::c`) and the private broadcast address of the line's subnet.

Every prefix routed by a declared overlay's tables is cut out, discovery and broadcasts included: what the VPN carries stays in the VPN. While the VPN is down (its interface gone because it is restarting, reconnecting or not started yet), PolyWAN keeps cutting out what it routed when last up, remembered in the state directory across restarts, together with the `AllowedIPs` of its wg-quick file and NetworkManager profiles, and Tailscale's own ranges (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`). A VPN that PolyWAN has never seen up and that has no readable file cuts nothing until it comes up. As a result, a VPN whose range also holds your local network (`AllowedIPs = 192.168.0.0/16` beside a network `192.168.1.0/24`) keeps that network out of the exception while the VPN is up as well as while it is down, because PolyWAN cannot tell your network from one that announces the VPN's addresses to take that traffic. The status says so (`local_network_not_covered`), and a local policy for a device reaches it directly through the line.

Prefixes of `/1` or shorter (`/7` for IPv6) never count, and DNS never passes this way on TCP or UDP port 53 or 853. `polywan status --details` shows, per line, the local networks allowed, the on-link prefixes left out with the reason (`public`, `overlay_routes` with the overlay, `default_like`), and how many packets the exception let through. Online `check-config` lists the same prefixes.

This setting trusts the network each line is attached to, within these bounds, on every network the line joins, including a laptop's Wi-Fi in a hotel. Beyond unicast to local devices, it lets out discovery traffic, which carries names (mDNS, LLMNR, NetBIOS), and the site-scoped discovery groups, which can reach beyond the link and carry more than discovery. A proxy on the local network, configured or announced by WPAD, carries web traffic outside the VPN, and DNS over HTTPS to a local address cannot be told apart from other web traffic and passes. Names served only by the local network's DNS (`printer.lan`) do not resolve through this exception, while `.local` names that mDNS resolves can.

A hostile network can still claim private ranges that no declared overlay routes. No public IPv4 address and no global IPv6 address ever counts as local, whatever a network announces (a DHCP option 121 route, a short subnet mask or a Router Advertisement's on-link prefix: the technique of CVE-2024-3661). Devices on a public IPv4 local network, or reached by a global IPv6 address, need a local policy that sends them through the line.

With `on_shutdown = "keep"`, the allowed local networks stay in place while PolyWAN is stopped so that a restart or an upgrade does not cut a running file transfer. A destination that stops being local in the meantime stays allowed for any traffic routed to it through that line until PolyWAN starts again and derives them anew, or indefinitely if the restart fails or is disabled.

When the kill switch rejects traffic to a line's own network, the status says why and what to do, with severity `info`, since the kill switch works as configured. It reports `local_network_blocked` when the setting is off, `local_network_dns_blocked` for DNS to a local address (use the VPN's DNS server, or a local policy for a resolver you trust), and `local_network_not_covered` for a public address or one inside an overlay's routes. Under `local_network_not_covered`, when the line's network announces internet addresses as local with a prefix shorter than `/16` or `/48`, the status says so instead: this is how the attack known as CVE-2024-3661 tries to take traffic out of a VPN, and PolyWAN keeps that traffic in the VPN. Each clears 10 minutes after the last such rejection.

### VPN servers and control servers given by name

With the kill switch on, the router's DNS queries do not leave the lines before the VPN is up, unless another usable overlay carries them or one of the exceptions above (a policy, or the local network for a resolver on it) lets them reach the resolver. As a result, a WireGuard `Endpoint` given by a name that needs a DNS query (not one in `/etc/hosts`), or a self-hosted Tailscale control server whose name needs the system's resolver, cannot be resolved. The tested version of Tailscale reached its official service through its own marked connections, without the system's DNS.

PolyWAN warns about this at startup, in `check-config` and in the status (`wireguard_endpoint_name`), from `/etc/wireguard/INTERFACE.conf` and from NetworkManager's WireGuard profiles in `/etc/NetworkManager/system-connections`. It reads only files owned by root and not writable by others, and keeps nothing from them except the names. Without a name in these files, the status also gives the hint when the kill switch rejects the router's DNS while the overlay waits for its tunnel. There are two remedies: give the server as an IP address, or let the router resolve names for a short time while the overlay starts:

```toml
[[overlay]]
interface = "wg0"
# While wg0 starts and its server's name is not resolved yet, let the
# router's own DNS queries leave the lines outside the VPN, for at most
# 2 minutes, at most once in 10 minutes. Off by default.
bootstrap_dns = true
```

With the kill switch on and a line ready, a window opens when the overlay's interface exists with no peer or with a peer that has no endpoint (for Tailscale, while `tailscaled` needs to log in or is starting). This happens at startup, when the option is turned on, when the interface appears and when a line becomes ready. While the window is open, new DNS queries of the router itself (TCP and UDP ports 53 and 853) pass through any line; DNS of the devices behind the router, and every other port, never do. The window closes as soon as every peer has its endpoint (for Tailscale, once `tailscaled` runs), after 2 minutes, when the option or the overlay goes, or at a stop; DNS connections still open then lose the exception. `polywan status --details` names each overlay that keeps it open, shows until when ("DNS bootstrap open for wg0 until …") and shows when the next window may open. Each opening is written to the window record in the state directory first; while that record cannot be written, or was found missing at startup, no window opens.

The privacy cost is that while a window is open, every name the host resolves may leave the machine outside the VPN, unless another VPN or a more specific route carries the query. The queries that leave this way travel in clear on port 53 and encrypted to the resolver on port 853. They include unrelated programs' queries and, on a router, the local resolver's upstream queries for the downlinks. Peers deliberately without an endpoint keep the window open for its 2 minutes. Several cases are not covered: resolvers reachable only inside the tunnel; routes longer than /1 (IPv4) or /7 (IPv6), in the VPN's table or in the main table, that send the resolver's address into a tunnel; a VPN on which another peer already has a server address; and a name resolved again while the tunnel's routes are already installed. Giving an IP address as `Endpoint` avoids all of these. Tools that install the tunnel's routes before resolving the name, such as NetworkManager, are covered, because PolyWAN does not use a WireGuard VPN that has no server address yet as the default route (below).

For WireGuard, the window relies on the tool retrying a name resolution that failed while the kill switch rejected it: wireguard-tools retries a temporary failure, whereas a tool that gives up at once fails before the window opens. The retry must also come before the window closes. NetworkManager 1.56 retries a failed lookup 1, 3, 7, 15, 31, 63 and 127 seconds after the first failure, so when the name keeps failing for more than about a minute after the window opens (the line ready but its DNS not answering, for example), the next retry comes after the 2 minutes and the VPN stays without a server address. PolyWAN does not reopen the window for that retry; it reopens it only on the events above, at most once in 10 minutes. The status then shows [`overlay_waiting_for_endpoint`](limits.md#overlay_waiting_for_endpoint) as a warning with the time from which taking the VPN down and up again opens a new window (for a NetworkManager profile, run `nmcli connection down` and then `nmcli connection up` with the profile's name; `nmcli connection up` alone keeps the interface and opens no window). The same warning appears when one of those events, such as a restart of PolyWAN, comes less than 10 minutes after the last opening while the VPN waits.

Port numbers do not prove that traffic is DNS. In a family no line enables, the window does not open the default route (see [families no line enables](#families-no-line-enables)). On an IPv4-only configuration, IPv6 resolvers that a line announces and that are reached through a default route stay unusable while the kill switch is on; give the server as an IP address, or use a resolver reached over IPv4 or through a route to its network.

A WireGuard VPN cannot send anything when none of its peers has a server address yet. A tool may set the tunnel up in that state and resolve the name later: NetworkManager does this when the name does not resolve at activation, and installs the tunnel's routes at once. With the kill switch on or off, PolyWAN therefore sends such a VPN no connection that would use it as the default route (its default route, or its routes of /1 or shorter for IPv4 and /7 or shorter for IPv6). Those connections go through your other VPNs or through the lines. With the kill switch on, connections that would leave through the lines are blocked, while the window above lets the router's DNS out. Either way, the name can be resolved and the VPN starts. Connections to networks routed specifically through the VPN (its longer routes) still go into it and fail until it has a server address. PolyWAN reads the VPN's peers once a second while it waits, and sends traffic into it within about 2 seconds of a server address being set.

The status shows `waiting_for_endpoint` at once and, after 30 seconds, [`overlay_waiting_for_endpoint`](limits.md#overlay_waiting_for_endpoint). With the kill switch off, this is a warning when the VPN would carry connections using it as the default route, because those connections may then leave outside the VPN; they stay where they were opened until they close, even after the VPN starts. With the kill switch on, it is a warning once the VPN's DNS bootstrap window has expired without a server address, or could not open again within 10 minutes of the last one (above), and no other VPN's window is open, because nothing then lets the name be resolved until another window opens. Otherwise, it is shown as information (with the kill switch on before that point, or for a VPN with only longer routes). The same applies to a VPN whose server is the side that connects, until it connects, and to a peer that the VPN's tool replaces with one without a server address, from the next time PolyWAN reads the peers (until then, new connections still go into the tunnel and fail). If nothing may leave outside the VPN, turn the kill switch on.

### What the kill switch tells you

`polywan status --details` lists the destinations the kill switch blocked, most recent first, with the line, the counts of rejected packets (a program's retries count each time) and when it first and last saw them. It also explains each entry: the local network, a family the line does not enable, a program on the router marking its sockets outside PolyWAN's field (named from the kernel's socket tables), a declared overlay's own connections before PolyWAN recognised it, DNS blocked while the VPN is not up yet, or nothing known. Each destination of the last two kinds is reported once with the event `kill_switch_blocked`, for at most 16 destinations in any 10 minutes. Beyond that, one log line counts the others, which get their event once the limit allows while the record still holds them. The record keeps at most 256 destinations per check, each for 10 minutes after its last rejected packet: while more are blocked at once, a newer destination is blocked but not recorded, so it is neither listed nor reported.

Blocked DNS (TCP and UDP ports 53 and 853) receives this message: "The kill switch blocked the router's DNS queries to ADDRESS:PORT/PROTOCOL: names cannot be resolved through the lines until the VPN is up. If this is your VPN's server, use a supported declared overlay, or turn off the kill switch to allow unprotected uplink traffic." For your devices' queries, this reads "DNS queries from the downlinks"; this is expected while the VPN connects. Any other destination receives this message: "The kill switch blocked connections to ADDRESS:PORT/PROTOCOL. Undeclared VPNs cannot establish their transport under this configuration. If this is your VPN, use a supported declared overlay, or turn off the kill switch to allow unprotected uplink traffic." A port alone never names a program.

The kill switch's first checks (for your devices' traffic and for the router's own) block TCP resets without listing or counting them: a reset never opens a connection, and the system sends some for connections that have already closed, a VPN's own included, without the marks that would let them through. The final check counts every packet it drops. PolyWAN reads the kernel's record of blocked destinations about every 10 seconds. A configuration reload, or the repair of PolyWAN's table after another program changed it, replaces the whole table and empties the record, so a destination blocked only once in the few seconds before may go unlisted (a program that retries is recorded again at its next attempt). Changes confined to flow offload's objects (a suspension or a resumption) keep the record, whereas a recovery that replaces the whole table after one of them failed does not.

For a Tailscale overlay, when `tailscaled` has not been running for more than a minute under the kill switch, the status shows its state, its own health message and how many of its packets the kill switch rejected (`tailscale_not_connected`). When its control server is not on port 443 and such rejections were counted, it adds a possible cause, remedy first: restart `tailscaled`; serving the control server on port 443 avoids it. It also suggests `polywan portal-login` in case the network needs a login.

When `tailscaled`'s settings give the control server by IP address (`--login-server http://192.0.2.10:8080`), as long as PolyWAN can read them from `tailscaled`, it lists the router's blocked TCP connections to that address on the control server's port, 80 and 443 (the ports `tailscaled` may use to reach it) as Tailscale's own instead of reporting an undeclared VPN. Its other blocked connections to that address are reported like those to any other destination. Tailscale's own control servers, and any given by name, are reached at addresses that `tailscaled` can learn without the system's DNS (from the control server itself, or through its relay servers), so PolyWAN cannot tell those connections apart from another VPN's.

NetworkManager checks connectivity with a name lookup and an HTTP request through each device. The kill switch has no exception for that check, so the desktop may show limited connectivity while the VPN works; this is harmless, and the status says so (`connectivity_check_blocked`). Its entry, [`connectivity_check_blocked`](limits.md#connectivity_check_blocked), explains how to turn the check off and what that costs (no detection of hotel login pages). When a WireGuard overlay's handshake initiations keep leaving without an answer for 30 seconds, the status suggests a login page as a possible cause (`overlay_not_connecting`). PolyWAN reads NetworkManager over the system message bus without changing anything; when there is no bus or no NetworkManager, these findings do not appear.

## The VPN default

For each family a line enables, while the kill switch is off, PolyWAN copies from the main table the routes that the main table itself would choose through a VPN-type interface: the default route, or the split routes such VPNs install instead (`0.0.0.0/1` and `128.0.0.0/1` for IPv4, and prefixes up to `/7` for IPv6, such as OpenVPN's `::/3` and `2000::/4`). It places these copies in one of its own tables (1097 with the default `table_base`; see [routing tables and rules](how-it-works.md#routing-tables-and-rules)).

For each prefix, PolyWAN computes the main table's own choice among all of its routes for that prefix, including the lines' default routes: lowest metric first, then highest router preference for IPv6. A VPN whose default route has a higher metric than the lines' default routes is therefore not used, just as without PolyWAN, and the status reports this (`vpn_default_not_chosen`). The copies follow the main table within a second. When the VPN goes down or its routes disappear, the copies disappear too, and new connections are balanced over the lines again.

PolyWAN copies nothing for the family, and the status and `check-config` report why (`vpn_default_not_copied`), when any of the following applies:

- the main table's choice is a tie or a multipath route that involves the VPN;
- the chosen routes go through more than one VPN interface;
- a VPN's route has a source prefix or a TOS;
- the VPN route that the main table chooses has a nexthop object, a gateway of the other family, or an encapsulation (MPLS, segment routing).

A tie between the lines' own default routes changes nothing. While a VPN default is in use, the status and `check-config` report it as information (`vpn_default_in_use`), and the metric `polywan_vpn_default_active` is 1.

What the VPN default does not do:

- PolyWAN protects only the traffic of the declared overlays. The VPN default is followed, not guarded: when the VPN fails, new connections that no policy claims leave through the lines without it. To keep traffic from ever leaving outside a VPN, declare a WireGuard or Tailscale VPN as an `[[overlay]]` and turn the [kill switch](#the-kill-switch) on.
- With the kill switch on, PolyWAN copies nothing and the VPN's own traffic is blocked; the status and `check-config` report this (`vpn_default_blocked`).
- On a router, PolyWAN translates addresses only on the lines. Unless the VPN server routes the downlinks' networks back to the router, forwarded traffic leaving through the VPN default is translated only by your own NAT on the VPN's interface (for example, `oifname "tun0" masquerade` in your nftables ruleset).
- A VPN that replaces a line's default route with its own while PolyWAN is running (OpenVPN's `redirect-gateway` without `def1`, openconnect) leaves the line usable, because PolyWAN keeps the line's last gateway (see [gateway retention](how-it-works.md#discovery)). If a VPN does so before PolyWAN first sees the line, PolyWAN has no gateway for that line; the status and `check-config` report this (`gateway_hidden_by_vpn`) along with the static `gateway` to configure.
- Policies and rules placed before PolyWAN's keep precedence over the VPN default.
- If a copied route has no gateway and goes through a VPN interface that has no address of the family, connections take a line's source address, and the kernel's own replies for them (TCP resets, ICMP errors) then leave through that line. The status and `check-config` warn about this (`borrowed_source_address`).

PolyWAN reports other short routes in the main table as unused. This applies to a default route chosen by the main table through an interface that is neither a line nor a VPN, such as a bridge, a GRE tunnel, or an Ethernet device that is not an uplink (`unused_default_route`). It also applies to other routes of `/1` or shorter (`/7` for IPv6) through such interfaces or through a line (`unused_short_route`).
