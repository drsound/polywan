# Port forwarding

PolyWAN does not forward ports itself: you write the DNAT rules in your own nftables table, as on any Linux router. PolyWAN ensures that replies always leave through the uplink the connection arrived on. A server on the LAN can therefore be reached through every uplink at once, including uplinks that are not in the active set or are drained, as long as they are ready.

## The ruleset

The ruleset below makes a web server on the LAN host `192.168.1.10` (`fd00:1::10` for IPv6) reachable on port 8080 of both uplinks, with a forwarding policy that drops what it does not allow:

```nft
table inet router {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname { "wan0", "wan1" } tcp dport 8080 dnat ip to 192.168.1.10:80
		iifname { "wan0", "wan1" } tcp dport 8080 dnat ip6 to [fd00:1::10]:80
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		ct status dnat accept
		iifname "lan0" accept
	}
}
```

Load this table with your other rules, for example from `/etc/nftables.conf`, and make sure that file does not delete PolyWAN's table. With `flush ruleset` at the top, as in Debian's default file, every start, reload and stop of `nftables.service` removes PolyWAN's table as well. PolyWAN restores it within a second, but new connections during that interval get no uplink. When this happens more than three times in five minutes, PolyWAN restores the table only at its full reconciliations (see [keeping the kernel in line](../how-it-works.md#keeping-the-kernel-in-line)).

Delete and recreate only your own tables instead:

```nft
table inet router
delete table inet router
```

Follow these two lines with the table itself. The first line makes the second work even when the table does not exist yet.

What matters for PolyWAN:

- DNAT runs at priority `dstnat` (−100), after PolyWAN's marking at −150. This order is what makes replies follow the arrival uplink; do not move DNAT before −150.
- The forward chain accepts the forwarded connections (`ct status dnat`) and outgoing traffic from the LAN. PolyWAN never accepts anything itself, and it drops or rejects only with the kill switch or a terminal local policy (see [the nftables table](../how-it-works.md#the-nftables-table)).
- PolyWAN's own source NAT (`nat` of each path) applies only to connections from the downlinks, so it does not touch these inbound connections. If you also write source NAT rules for the uplinks yourself, set `nat = "none"` on those paths, because the first NAT chain that matches decides.

## Through the uplinks

- **IPv4 behind CGNAT**: An uplink whose provider translates your address again, as with most 5G and satellite services, cannot receive inbound IPv4 connections unless the provider forwards a port to you.
- **IPv6**: With masquerade, LAN hosts are reached through the uplinks' own addresses, as above. With `nat = "none"` and public addresses on the LAN, forward traffic to the host's own address and only accept it in the forward chain.
- **Uplinks reserved for inbound traffic**: An uplink without `priority` carries no new outgoing connections, but it receives inbound ones, and their replies leave through it (see [the active set](../how-it-works.md#the-active-set)).
- **The router's own services**: Services such as a VPN server or SSH need no DNAT. PolyWAN answers connections to an uplink's address through that uplink.

## What was tested

This exact ruleset, with the interface names, addresses and ports of the test topology, runs in the acceptance suite for both address families. Inbound connections through two uplinks reach the LAN server, and each is answered through the uplink it arrived on, while the LAN's own connections keep working through the forward chain. DNAT rules in the same form are also part of the scenarios that check inbound replies through every uplink, including an uplink outside the active set, and when the active set is empty.
