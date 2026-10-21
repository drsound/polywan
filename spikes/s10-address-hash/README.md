# S10 — Address-only multipath hash

Spike S10 of the 2.1 plan, for BL-26 (source affinity): whether hashing the balancing route on addresses only, instead of 2.0's layer-4 hash, gives every pair of source and destination addresses a stable uplink without hurting the distribution, so that two connections of one client to one site leave with the same public address. Like S1, the 2.0 rule layout is installed by script in network namespaces; no daemon runs.

## Result in one paragraph

With `fib_multipath_hash_policy = 3` and `fib_multipath_hash_fields = 0x0003` (source and destination addresses), every flow of an address pair leaves through the same uplink: 10 000 UDP flows from fresh sockets and 1 000 TCP connections per pair, forwarded and originated by the router, IPv4 and IPv6, on Linux 6.1 and 7.1; under the 2.0 hash the same flows spread. The distribution over 1 200 distinct pairs stays within AS-01 (45–55% with equal weights) and AS-02 (70–80% with weights 3:1), like the layer-4 hash, and so does a LAN of 50 hosts each talking to 20 destinations. Affinity holds only while the route does not change: a weight change moves about a quarter of the pairs, adding a third member about half, and swapping the order of the two members of an equal-weight route moves every pair; removing the added member restores the previous mapping exactly, and a strategy table with the same members maps every pair like the balancing table. Ten established connections keep their uplink, and keep echoing, when the hash policy and the weights change under them (conntrack pinning). The decision criteria fixed in the plan are met: BL-26's cheap alternative is viable as a per-installation option, called address-pair affinity, with the caveats below.

## Environment

| Environment | Distribution | Kernel | nftables | iproute2 |
|---|---|---|---|---|
| minimum | Debian 12 | 6.1.0-53 | 1.0.6 | 6.1.0 |
| latest | Debian 13 with trixie-backports | 7.1.13 | 1.1.7 | 6.15.0 |

## Method

The results below are those of round 2 (after the review): every measurement phase starts with the router's conntrack table flushed and sends UDP from distinct source ports, so that every flow is a fresh routing decision (in round 1 a reused tuple could be restored to an old path by the prerouting rules, which explains the 0.1% moves it reported for two cases that should not move); sent datagrams, completed TCP connections, coverage of every pair and the absence of split pairs are asserted rather than assumed; pinning compares each connection's uplink before and after the change and asserts that no connection is split over two uplinks (round 3, after the verification review). 60 checks pass on each kernel.

The S1/S2 topology (`spikes/lib/netns.sh`), the 2.0 layout and mark lifecycle (`ftr_install`, `ftr_nft`, NAT included), a balancing route over uplinks a and b; the internet namespace answers on `198.18.0.0/15` and `2001:db8:100::/64`. Evidence: a dynamic nftables set in the router's postrouting keyed by destination and output interface; every flow of a "pair" case goes to one destination, every pair of a distribution case to its own destination. `s10count.py` reads the set. Script `t1-hash.sh`, results in `results/linux-{6.1,7.1}/`.

## Results

### Stickiness

| Traffic (one pair) | Address hash | Layer-4 hash (2.0, control) |
|---|---|---|
| 10 000 UDP flows from the LAN, IPv4 / IPv6 | one uplink / one uplink | about 50/50 |
| 1 000 TCP connections from the LAN | one uplink / one uplink | about 50/50 |
| 10 000 UDP flows of the router | one uplink / one uplink | about 50/50 |
| 1 000 TCP connections of the router | one uplink / one uplink | 7.1: about 50/50; 6.1: **one uplink** |

For each pair, the UDP flows and the TCP connections took the same uplink. The last cell is a property of 2.0 on the baseline kernel: a local TCP connection's first lookup happens before its source port is chosen, so with the layer-4 hash all connections of the router to one destination take the same member; the source chosen then pins the rest of the connection through its source rule. On 7.1 they spread. A control with IPv6 policy 0 (addresses and flow label) spread the flows; the router recorded 1 999 distinct flow labels in 2 000 flows (automatic flow labels, one per socket), so the control is meaningful.

### Distribution

| | IPv4 a share | IPv6 a share |
|---|---|---|
| 1 200 pairs, weights 1:1, address hash | 51.3% (7.1), 49.1% (6.1) | 50.1%, 47.2% |
| 1 200 pairs, weights 3:1, address hash | 74.8%, 74.9% | 75.0%, 72.8% |
| 50 sources × 20 destinations, 1:1 / 3:1, address hash | 50.2% / 75.1% (7.1), 48.0% / 73.6% (6.1) | 49.4% / 73.1%, 51.1% / 73.1% |
| 1 200 pairs, 1:1 / 3:1, layer-4 hash (reference) | 50.6% / 74.7%, 49.8% / 75.4% | 47.5% / 76.6%, 50.2% / 72.7% |

### Changes (address hash, 1 000 pairs, fraction of pairs whose uplink changed)

| Change | IPv4 (7.1 / 6.1) | IPv6 (7.1 / 6.1) |
|---|---|---|
| none (fresh flows) | 0% / 0% | 0% / 0% |
| weights 1:1 → 3:1 | 23.0% / 26.4% | 25.1% / 24.3% |
| member c added | 47.5% / 50.6% | 51.1% / 51.6% |
| member c removed again (back to the start) | 0% / 0% | 0% / 0% |
| order of the two equal-weight members swapped | 100% / 100% | 100% / 100% |
| a strategy table with the same members | 0% / 0% | 0% / 0% |

The kernel's multipath selection is hash-threshold, not consistent hashing: the hash space is divided among the members in route order, so a change of weights or members moves the boundaries, and a different order reassigns the ranges (with two equal-weight members, a swap moved every pair).

### Pinning

Ten connections from the LAN, opened under the layer-4 hash and spread over both uplinks, were recorded once established; the hash policy then changed to addresses and the weights to 3:1. Five seconds later (longer than the client's three-second failure threshold) each connection was still echoing with no error and no gap over a second, on the same uplink as before the change, with none of them split over two uplinks before or after, on both kernels and families.

## Consequences for BL-26

- Viable as a per-installation option (`routing.multipath_hash = "addresses"` or similar), at cost S: two sysctls per managed family instead of FR-ROUTE-5's layer-4 policy, saved and restored like the others.
- The sysctls are per network namespace, not per route: the option applies to every multipath route of the host, the router's own traffic included, and cannot be scoped to one policy. A per-policy affinity remains the nftables map of BL-26.
- PolyWAN must write the members of every multipath route in a stable order (for example by uplink id), whatever produced the change; otherwise a re-render can move most pairs (every pair in the measured two-member swap). The same order is needed by every selection table, so that a strategy and the balancing route with the same members agree.
- Affinity is per address pair, not per client: a login on one site and an API on another may leave with different addresses. With NAT on the uplinks, every connection of a pair keeps the public address as long as the route is unchanged; a health or weight change moves part of the pairs for new connections (existing ones stay pinned).
- FR-ROUTE-5 would become "layer 4 by default, addresses when configured".
- The 6.1 observation above (the router's TCP connections to one destination do not spread under the layer-4 hash) is a 2.0 property worth one line in the documentation of AS-01: it concerns the router's own traffic, not forwarded traffic.
