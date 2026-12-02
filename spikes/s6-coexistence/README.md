# S6a and S6c — Coexistence with wg-quick and Tailscale, and the kill-switch gate

First part of spike S6 (question 7 of the 2.1 spike plan): how PolyWAN 2.0 behaves next to the two overlay VPNs most often found on Linux routers and hosts, a full-tunnel WireGuard configured by `wg-quick` and Tailscale, and which configurations make them coexist. Unlike S1–S5, this spike runs the released PolyWAN 2.0.0 daemon, unmodified, against unmodified versions of the other tools. It ran in four rounds: the first measured 2.0 as it is and tried recipes made of rules placed in front of PolyWAN's range; the second prototyped an "overlay" position inside PolyWAN's own rule layout, the candidate design for 2.1; the third tested, with per-flow assertions, the semantics the second left open: policies, a kill switch, several overlays, and what PolyWAN can derive by itself; the fourth (spike S6c) is the gate of the kill switch and of the overlay as a path chosen after the third.

## Result in one paragraph

PolyWAN 2.0 does not coexist with either tool in its default configuration, and three of the failures are silent. A `wg-quick` full tunnel started before PolyWAN looks healthy (handshakes, pings to the tunnel address) while every connection of the router and of the LAN leaves the uplinks unencrypted, because its rules land after PolyWAN's final guard. Started after PolyWAN, its rules land in front of PolyWAN's range, and the tunnel's own transport is then routed back into the tunnel once PolyWAN has written its field into the mark: all traffic is dropped while PolyWAN reports every path up. A later PolyWAN restart in that state fails, and `wg-quick down` deletes PolyWAN's main-bypass rule in both orders, which breaks forwarding for the LAN until the next full reconciliation (about a minute with the default interval). Tailscale's bypass mark `0x80000` falls inside PolyWAN's default field, so PolyWAN's path guard rejects all of tailscaled's own traffic. With PolyWAN's mask moved elsewhere, Tailscale connects, but its routing table comes after PolyWAN's rules. Traffic from the router to the tailnet then leaves the uplinks in plaintext towards the provider, subnet routing and the exit node fail, and a router using an exit node sends everything unencrypted through the uplinks while Tailscale reports the exit node as active. Two candidate recipes restore the tested outbound flows: `wg-quick` with `Table = off` and explicitly placed, masked rules (RW1), and, for Tailscale, another `fwmark_mask` plus one rule before PolyWAN's range (RT1). They are not ready for user documentation: by construction they capture replies of connections that arrive on an uplink (INV-5), and lifecycle, start order and reloads are untested (see Recipes). Results are the same on Linux 6.1 and 7.1, for IPv4 and IPv6, in the combinations exercised.

The second round places the overlay inside PolyWAN's layout instead, in two rules emulated on 2.0.0 (O1): the overlay's specific routes right after the main bypass, its default route right before balancing. With that layout, `wg-quick` configured with two lines (`Table = 51820`, `FwMark = 0xca6c`) and Tailscale unmodified (with PolyWAN's field moved out of Tailscale's byte) succeeded in every tested steady-state case, in both start orders, on both kernels: outbound traffic of the router and the LAN through the tunnel, connections arriving on an uplink and port forwards answered through that uplink, traffic bound to an uplink address on that uplink, the LAN reachable from the router, probes on their uplinks, Tailscale's tailnet, subnet routing, exit node in both roles, with the emulated rules still in place after PolyWAN reloads and scheduled reconciliations, `tailscaled` restarts and `wg-quick down`/`up`. The layout is not ready for the SPEC: its semantics for policies, drain, an empty active set, connections that exist when an overlay appears or disappears, overlapping prefixes and several overlays are undefined or untested (O6), a pinned tunnel transport does not move when its uplink fails (BL-25), and a kill switch built the same way does not stop IPv6 traffic originated by the router itself (O4).

The third round asserts every flow individually, recording every packet of it, and was run twice: after the review of the first run, the harness, the derivation crate and the cases were corrected and everything was run again. Policies naming an uplink keep precedence over the overlay in round 2's layout (P); sending only policy traffic into the overlay first (F2) works too, while moving the overlay before the source rules (F1) breaks router traffic bound to an uplink address and, with a kill switch, connections arriving on an uplink to the router (R3, R4). A kill switch that writes a guard class into the router's own packets, rerouting them into an existing guard rule without any `reject` verdict, stops the router's IPv6 leak of O4 for one WireGuard overlay. It has costs and open points: destinations on the uplinks' subnets need an exemption that conflicts with FR-FW-5 as written, router traffic bound to an uplink address or following a specific main-table route through an uplink is blocked, and policy traffic naming an uplink still leaves outside the tunnel (R4). Without a kill switch, the LAN's connections inside the tunnel (and the router's IPv6 ones) fall back to the uplinks without NAT when it goes down and stay there when it returns (R4). Two overlays (wg-quick and Tailscale) coexist with escape rules (`goto` to a landing rule) in either declaration order; the tested faults of the default stage's escapes and landings degrade into one tunnel inside the other, while a deleted lookup leaks when no other overlay default remains (R5). WireGuard's fwmark, Tailscale's mark and each overlay's table are derived from the interface name with safe Rust and the netlink crates PolyWAN already pins, with the refusals listed in R6. Connections opened before an overlay appears stay outside it, inner connections ignore drain and an empty active set, a main-table route beats a narrower overlay route, and connections arriving from inside a split tunnel's prefixes get no answer (R4, R7). The first router flows to the tailnet after Tailscale starts fail without PolyWAN too (R2), and a dual-stack wg-quick full tunnel cannot start while a Tailscale exit node carries the route to its endpoint, unless its MTU is set (R5).

The fourth round emulates the agreed design: a filter in PolyWAN's forward, output and postrouting hooks that rejects what leaves a declared uplink except replies, probes, declared transports, policy traffic labelled with its uplink and link plumbing, and an overlay that gets its own path id. With the filter intact, no unpoliced flow of the LAN or the router reached an uplink in any tested protected state (overlay usable, present with a dead peer, withdrawn), including traffic bound to an uplink address, specific main-table routes, on-link destinations and connections opened before the filter; every exception worked and the negative controls were rejected by the filter; with `reject`, local TCP and UDP and the LAN's TCP fail at once, while with `drop` TCP hangs; inner connections of a withdrawn overlay, one-way UDP included, are rejected, never handed to the uplinks or to another overlay's default, and resume when it returns (K3–K8). An output filter after a route chain sees the device of the first routing decision, in both directions: the filter needs a postrouting check, and its output stage must leave connections pinned to an overlay to it, or replies through an overlay to the router's uplink address are rejected (K2). A policy's label must name its uplink, or a `balance` fallback leaks (K4). WireGuard bootstraps under the filter with an IP endpoint, Tailscale with an IP control URL, but a cold Tailscale start with a hostname control URL fails when only the uplinks reach a resolver (K6). Event-driven repair restores deleted rules within about 40 ms and a deleted filter within about 0.1 s, during which traffic leaks; a 10 s tick leaks for seconds (K7).

## Environment

| Environment | Distribution | Kernel | nftables | Other software |
|---|---|---|---|---|
| minimum | Debian 12 | 6.1.0-53 | 1.0.6 | wireguard-tools 1.0.20210914 (Debian), Python 3.11 |
| latest | Debian 13 with trixie-backports | 7.1.13 | 1.1.7 | wireguard-tools 1.0.20210914 (Debian), Python 3.13 |

On both: PolyWAN 2.0.0 (release build, static musl), Tailscale 1.104.1 and headscale 0.29.4 (static release binaries). Tailscale runs in its nftables firewall mode unless a case says iptables (iptables-nft).

## Topology and method

Namespaces `s6-*`, nothing connected to the host namespace (`s6lib.sh`):

```
client --lan-- router --wana (uplink id 1)-- provA --\
                      --wanb (uplink id 2)-- provB ---- inet: servers 198.18.100.0/24, 2001:db8:100::/64; probe targets
                      --wanx-- leak                     wgsrv  (WireGuard peer, NAT to inet)
                                                         hs     (headscale, plain HTTP)
                                                         tspeer (remote tailnet node)
```

The router runs PolyWAN with two uplinks, both families, masquerade for IPv4 and IPv6 (ULA LAN), fast probes (1 s interval, rise and fall 2), `on_shutdown = "cleanup"`. Its main table also holds operating-system default routes, the best one through `wanx` to a leak sink, so that any packet reaching a non-PolyWAN default route is counted.

- **Plaintext detection.** Traffic is sent by `s6tool.py`: TCP connections and UDP datagrams whose payload starts with the 8-byte marker `S6A-LEAK`, from the router itself and from the LAN client, to servers in `inet` that answer with the source address they saw. Counters on the provider side of each uplink match the marker in the transport payload (`@ih,0,64`): a marker there is plaintext on the uplink. The same counters after `wgsrv`'s `wg0` and `tspeer`'s `tailscale0` show tunnelled traffic. Further counters count tunnel transport, headscale control, packets to and from the tailnet ranges, packets with LAN sources (un-NATed) and probe packets. Assertions are on these counters and on the source address seen by the server, never on client timeouts alone.
- **wg-quick**: the router's `wg0` is configured by `wg-quick up` with `AllowedIPs = 0.0.0.0/0, ::/0`, its endpoint `wgsrv` reachable over IPv4 or IPv6 (both tested), inner traffic in both families.
- **Tailscale**: headscale runs in its own namespace with a DERP map whose only node answers nothing, so the nodes use direct paths and no packet leaves the topology. The router advertises the LAN as a subnet route and, depending on the case, an exit node; `tspeer` accepts routes. Each `tailscaled` gets its own state directory and socket, a resolv.conf of its namespace (`/etc/netns/s6-*/resolv.conf`) and no access to the system D-Bus, so that it cannot reach the host's resolver.

## Files

| File | Purpose |
|---|---|
| `s6lib.sh` | Topology, counters, snapshots, PolyWAN configuration and start/stop, wg-quick, headscale and Tailscale helpers |
| `s6tool.py` | Marker traffic: TCP and UDP flows per destination, reports the source address the server saw |
| `t1-wgquick.sh` | wg-quick full tunnel: cases W0–W5, WP |
| `t2-tailscale.sh` | Tailscale: cases T0–T3 and recipe RT1 |
| `t3-wg-recipes.sh` | Recipes RW1 and RW2 for a WireGuard full tunnel, including `wg-quick down` and the failure of the transport's uplink |
| `t4-tailscale-exit.sh` | The router as a client of an exit node (E0, E2, ER), with route lookups |
| `t5-overlay.sh` | Round 2: the overlay positions inside PolyWAN's layout (OW, OT, OX, OWK; `LAYOUT=single` or `two`) |
| `r3lib.sh` | Round 3: assertions, overlay layouts (P, F1, F2), uplink failures, retained snapshots |
| `s6check.py` | Round 3: compares one flow set with the observation sets (every packet per flow port) and an expectation; PASS, FAIL or OBS |
| `t6-precedence.sh` | Round 3: round 2's cases with assertions, a Tailscale-only control, policies and an overlay (S-1) |
| `t7-two-overlays.sh` | Round 3: wg-quick and Tailscale on one router, naive and goto layouts, faults, declaration order, the MTU case (S-2) |
| `t8-killswitch.sh` | Round 3: kill switch mechanisms without reject verdicts, and transitions with and without them (S-3) |
| `t9-derive.sh` | Round 3: derivation of each overlay's mark and table (S-4), with `derive/` |
| `t10-matrix.sh` | Round 3: reverse-path filtering, drain and empty active set, split tunnel, overlapping prefixes, throw routes |
| `derive/` | Round 3: standalone Rust crate, `s6a-derive IFNAME`, safe Rust over netlink and generic netlink |
| `r4lib.sh` | Round 4: the emulated filter, overlay as path, label chains, derivation and repair watchers, per-kind provider counters, dnsmasq |
| `t11-ks-filter.sh` | Round 4: the filter with one WireGuard overlay (K2–K5, K8) |
| `t13-ks-two.sh` | Round 4: two overlays with the filter and path assignment (K8) |
| `t14-ks-lifecycle.sh` | Round 4: bootstrap and lifecycle (K6, K7) |

All scripts run as root on a disposable host with the binaries in `$S6BIN` and remove their namespaces on exit. Raw outputs: `results/linux-*.txt` (round 1, t1–t4), `results/round2-linux-*.txt` (t5) and `results/round3-linux-*/` (t6–t10 and their snapshots) and `results/round4-linux-*/` (t11, t13, t14 and their snapshots). `s6tool.py` gained two modes for round 3: `flows`, which gives every flow its own port, and `stream`, for long flows; `../lib/peer.py`'s UDP server now survives replies it cannot route. For round 4 it gained `--mark` (a socket mark, to emulate local policies), per-flow times, and `resolve` (one timed DNS query, or `getaddrinfo`).

## wg-quick

| Case | Order | wg-quick's rules | Tunnel | Router and LAN traffic | PolyWAN |
|---|---|---|---|---|---|
| W0 | wg-quick alone | 32765 `not fwmark 0xca6c lookup 51820`, 32764 `lookup main suppress_prefixlength 0` | up | all through the tunnel | — |
| WP | PolyWAN alone, UDP policies to uplink b | — | — | all policy flows through b | ok |
| W1 | wg-quick, then PolyWAN | 32765, 32764: after the final guard (B + 699) | up, handshakes, tunnel address answers | **all plaintext on the uplinks**, balanced; nothing reaches the tunnel | ok |
| W2 | PolyWAN, then wg-quick | B (1000) and B − 1 (999) | first packet, then transport loop | all dropped, nothing on the uplinks | ok, every path up |
| W3 | W2, then PolyWAN restarted | unchanged | — | — | start refused, exit status 1 |
| W4 | W2, then `wg-quick down` and `up` | removed, then B and B − 1 again | — | LAN forwarding broken (see WQ4) | main bypass deleted, `ownership_conflict` |
| W5 | W1, then `wg-quick down` | removed | — | LAN forwarding broken 58–59 s from the deletion | as W4 |

Identical on both kernels, for IPv4 and IPv6 transport and both inner families.

### WQ1 Started before PolyWAN, the tunnel is bypassed (W1)

`wg-quick` adds its two rules without a priority. The kernel gives such a rule the priority of the second rule in the list minus one (`fib_default_rule_pref`); with only `local`, `main` and `default` present that is 32765, then 32764. PolyWAN's rules (1001–1699) all precede them, and its balancing rule (B + 600) and final guard (B + 699) end every lookup before wg-quick's rules are reached. Every TCP and UDP flow of the router and of the LAN went out through the uplinks, balanced by PolyWAN, unencrypted (the marker counted on the providers, none after the tunnel), and the server saw the uplink addresses. `wg show` meanwhile reports recent handshakes and the tunnel address answers pings, because traffic to the tunnel's own prefix is routed by the main bypass: the VPN looks up. This is the defect predicted in BL-29.

### WQ2 Started after PolyWAN, the transport loops into the tunnel (W2)

With PolyWAN installed, the second rule in the list is PolyWAN's probe rule at B + 1, so wg-quick's rules land at B (`not fwmark 0xca6c lookup 51820`) and B − 1 (main bypass). They precede PolyWAN's range, but the tunnel does not "work by accident", as the plan expected: after the first handshake packet, transport packets were routed back into `wg0` (counted on the router by `oifname "wg0" udp dport 51820`) and nothing passed the tunnel. The explanation consistent with §4.7, not traced packet by packet: the first transport packet carries the socket mark `0xca6c`, is not matched by `not fwmark 0xca6c`, is balanced by PolyWAN and assigned a path in postrouting. From the next packet on, PolyWAN's output chain restores the path value into the packet field (§4.7 step 2.2): the mark becomes `0x01ca6c` for path 1 (`0x02ca6c` for path 2), wg-quick's exact match no longer recognises it, and the route chain's new lookup sends the encrypted packet into `wg0` itself. The router counted between a few hundred and 372 069 transport packets routed into `wg0` over the roughly 30 s of the traffic batch (the most on 7.1 with an IPv4 transport). The tunnel carries nothing; every flow of the router and the LAN is dropped, none in plaintext.

PolyWAN's probes are unaffected: they are bound to their interface, and a device-bound lookup in table 51820 (a route through `wg0` only) fails and continues to the probe rules. PolyWAN therefore reports every path up and `status ok` while nothing works.

### WQ3 A PolyWAN restart is refused (W3)

wg-quick's rule at B is in PolyWAN's range and has protocol 0. At the next start PolyWAN exits with status 1: `a rule at priority 1000 with protocol 0 collides with PolyWAN's priority range 1000–1699 (FR-ROUTE-6)`, after warning that the rule at 999 precedes its rules. The shipped unit restarts on status 1 (`Restart=always`, only 78 prevents it), so it retries every 5 s and fails each time. Any restart of wg-quick while PolyWAN runs produces the WQ2 state, and with it a collision that makes the next PolyWAN restart fail.

### WQ4 `wg-quick down` deletes PolyWAN's main bypass (W4, W5)

Not predicted. `wg-quick down` removes its rules with loops that delete every rule matching their text until none is left (`while [[ $(ip -4 rule show) == *"from all lookup main suppress_prefixlength 0"* ]]; do ip -4 rule delete table main suppress_prefixlength 0; done`, likewise for IPv6). PolyWAN's main bypass at B + 100 has exactly that text. The loop deletes it, PolyWAN repairs it (FR-COEX-3), the loop deletes it again; `wg-quick down` reported 7 deletions over both families and PolyWAN 5 `artifact_repaired` events, then `ownership_conflict` (FR-COEX-4, which stops immediate repairs); the loop ends and the rule stays missing until the next full reconciliation. Without the main bypass, replies to the LAN follow the pinned path back to the uplink. Forwarded IPv4 TCP from the LAN worked again 58–59 s after the deletion in W5, with the default 60 s reconciliation interval; in W4 the measurement started after a batch of failed traffic of about 16 s and recovery came 38–39 s later. The router's own traffic kept working. The same happens in both start orders; from the script, a `wg-quick up` that fails part-way runs the same cleanup (`trap 'del_if; exit'`), not tested.

### WQ5 wg-quick's mark chain cancels PolyWAN's UDP policies (W1)

wg-quick also loads a table whose prerouting chain at priority −150 sets `meta mark set ct mark` on every UDP packet. In W1 it ran after PolyWAN's prerouting chain at the same priority and replaced the policy mark of every new UDP flow with the connection's mark (zero), so UDP policies became balancing: with WP's policies (all UDP to the servers through uplink b, `fallback = "block"`), the flows were spread over both uplinks, also after a reload. TCP policies are not affected by that rule, from its text (no TCP policy was tested). `nft list hooks` on 7.1 shows the chain registered last running first among chains of equal priority (PolyWAN's first in W1, wg-quick's first in W2), which matches the kernel's insertion of a new hook before existing hooks of the same priority (`nf_hook_entries_grow` in `net/netfilter/core.c`, checked in 6.1; an implementation detail, not a documented contract); the 6.1 environment's `nft` prints no hooks, but the effect on policies was the same. The plan's remark that equal-priority chains run in registration order is therefore reversed; S2 had left the order undefined.

## Tailscale

| Case | Mask | Tailscale's control and peer path | Router to tailnet | Subnet route (tspeer to LAN) | Router as exit node (tspeer's traffic) | Router using an exit node |
|---|---|---|---|---|---|---|
| T0 (nftables, iptables) | — | ok | through `tailscale0` | ok, SNAT to the LAN address | ok, NAT to an uplink | tunnelled (E0) |
| T1 | `0x00ff0000` | **rejected** by the path guard; with PolyWAN first `tailscale up` never completes | plaintext to the provider | fails | fails | impossible |
| T1c | default, uplink b with id 8 | ok, but always through b | plaintext to the provider | fails, LAN replies leave through the uplinks | fails, **leaves un-NATed** (tailnet sources on the uplinks) | — |
| T2 (nftables, iptables) | `0xff000000` | ok | plaintext to the provider | fails, replies leave through the uplinks | fails, replies to the tailnet leave through the uplinks | **plaintext on the uplinks** (E2) |
| T3 | as T2, `tailscale0` a downlink | ok | plaintext to the provider | as T2 | as T2 | — |
| RT1 | as T2, plus rule 999 | ok | through `tailscale0` | ok | ok, NAT to an uplink, balanced by PolyWAN | tunnelled (ER) |

Identical on both kernels and in both start orders unless stated.

### TS1 Tailscale's own traffic is rejected with the default mask (T1)

`tailscaled` marks its own sockets (control, DERP, peer transport) with `0x80000`, and Tailscale 1.104 also keeps that byte in the connection mark (see TS5). With PolyWAN's default `fwmark_mask = 0x00ff0000` the value reads as path id 8; with no uplink 8 configured, the path guard at B + 264 (`fwmark 0x80000/0xc80000 unreachable`) rejects every such packet whose destination is not covered by the main bypass (all destinations tested here). Started after PolyWAN, `tailscale up` never reaches the running state; started before, the existing connections stop (`tailscale ping` gets no reply, no transport packet reaches the providers). With an uplink whose id is 8 (T1c), Tailscale works but all its traffic is pinned to that uplink, whatever its health. Tailscale's rules at 5210–5270 are never reached, since PolyWAN's final guard precedes them.

### TS2 Tailnet traffic leaves the uplinks in plaintext (T1–T3)

Tailscale routes tailnet addresses and accepted subnet routes in table 52, consulted by its rule at 5270, after PolyWAN's final guard. With PolyWAN's mask moved so that the control plane works (T2), a lookup for a tailnet address from the router is answered by PolyWAN's balancing table (`ip route get 100.64.0.1` → table 1000, via an uplink). The router's traffic to the tailnet therefore left through the uplinks unencrypted, towards the provider: the providers counted packets to 100.64.0.0/10 and fd7a:115c:a1e0::/48, and the router's UDP payloads with the marker in clear. TCP connections failed with `ENETUNREACH` before sending a payload, consistent with an ICMP unreachable from the simulated internet, which has no route to those ranges. LAN-originated traffic to the tailnet takes the same lookups but was not sent in this run. Declaring `tailscale0` a downlink (T3) changes nothing: the tailnet routes are not in the main table, so the main bypass does not cover them.

### TS3 Subnet routing and the exit node fail; exit traffic can leave un-NATed (T1c–T3)

Connections from `tspeer` to the LAN fail. In the PolyWAN-first runs and in T1c, LAN-sourced packets were counted on the providers: the replies, once de-NATed towards a tailnet address, are routed by PolyWAN to an uplink. The Tailscale-first runs are confounded by a harness artefact (see Harness notes). Exit-node traffic from `tspeer` is forwarded to an uplink, and its replies are sent back out through the uplink instead of `tailscale0` for the same reason. With the default mask (T1c), PolyWAN's postrouting chain overwrites Tailscale's `0x40000` before Tailscale's masquerade, and PolyWAN does not translate traffic from interfaces that are not downlinks (FR-NAT-2), so tailnet-sourced packets left the uplinks untranslated, as predicted in review from the source. With the mask moved (T2, T3) no untranslated tailnet source reached the providers. That does not help the replies.

### TS4 A router using an exit node sends everything in plaintext (E2)

With the mask moved and PolyWAN started first, the router selected `tspeer` as exit node: Tailscale reported it active and table 52 held `default dev tailscale0`. All traffic of the router and of the LAN still left through the uplinks in plaintext, balanced by PolyWAN, and nothing reached `tspeer`: the same silent failure as WQ1. With the default mask the router cannot use an exit node at all (TS1).

### TS5 Tailscale writes whole marks

Tailscale 1.104's nftables rules include, in `ip mangle` and `ip6 mangle` at priority −150: `ct state new meta mark & 0x00ff0000 != 0 ct mark set meta mark & 0x00ff0000` (output) and `ct state established,related ct mark & 0x00ff0000 != 0 meta mark set ct mark & 0x00ff0000` (prerouting). Both assign the whole mark, clearing every bit outside Tailscale's byte, including another tool's field. The predicates match any nonzero value in that byte, whoever wrote it: with PolyWAN's default mask that includes PolyWAN's own path marks, and with PolyWAN's field elsewhere the assignments clear it in the matching packets. No effect on routing was observed in the RT1 cases. Read from the nftables backend's rules as installed (`nft list ruleset`), not from Tailscale's source; the iptables backend was not inspected. Its forward chain sets `0x40000` with a proper mask (`meta mark set meta mark & 0xff04ffff | 0x00040000`). When Tailscale was started first, PolyWAN's FR-NAT-4 check warned about Tailscale's `ts-postrouting` masquerade, which is correct but does not identify the real problem.

### Harness notes

- Router traffic through an exit node fails for IPv4 and partly for IPv6 in t4's control without PolyWAN (E0): the markers reach `tspeer`'s `tailscale0`, but the answers do not come back, while the same flows succeeded in t2's control (T0). Probable cause, from round 2: the exit node forwards the router's traffic only some time after the router selects it (round 2 waited for a flow to succeed, which took 5 or 6 attempts), and t4 measured at once; t4 was not rerun with only the wait added. E0, E2 and ER therefore show which way the markers go (tunnel or uplinks), not end-to-end operation; round 2 waits for the exit node and measures end to end. Forwarded LAN traffic through an exit node failed in both round-1 controls; round 2's OX, which waits, carried it end to end.
- In t2, the cases that start Tailscale first switch the router's operating-system default route to the leak sink just before PolyWAN starts. Packets of the established control connection lost in that window made Tailscale abandon it, and its fallback dial to port 443 cannot reach a plain-HTTP headscale, so the router never learnt that `tspeer` offered an exit node (seen in the daemon log of a separate debug run, not kept in the results). Those "use an exit node" sub-cases are void, and the other dynamic results of the Tailscale-first runs are treated as confounded; the conclusions rest on the PolyWAN-first runs. t4 starts PolyWAN first and has no such window.
- Headscale 0.29 refuses to start with an empty DERP map, hence the unreachable dummy region.
- Snapshots (rules, routes, rulesets, sockets) were written under the run directory and are not part of `results/`; counters are reset per case, not per sub-case. On 6.1, `nft list ruleset` cannot render iptables-nft's `MASQUERADE` expression (`XT target MASQUERADE not found`); the traffic was not affected.
- `tailscaled` started in a namespace without the precautions above reached the host's systemd-resolved over D-Bus (`setLinkDNS: Link 6 not known`); the host's resolver was checked afterwards (`resolvectl status`: only the host's own link, its configured server) and was unchanged.

## Recipes (round 1)

Superseded by round 2's layout as the direction for 2.1; kept as the record of what rules in front of PolyWAN's range can and cannot do. Candidates, not documentation. Known gaps, from the review: both capture replies of connections that arrive on an uplink and traffic bound to an uplink address, because their early rules match every mark without the tunnel's own (INV-5; router services and DNAT were not tested); probes are kept out only because they are bound to their interface; lifecycle (repeated application, partial failure, persistence, a failed `wg-quick up` that skips `PreDown`) is not handled; RT1 was tested in one start order per case and neither across a PolyWAN reload nor a tailscaled restart; OpenWrt with mwan3 is untested: Tailscale moves its rules to 1310–1370, inside PolyWAN's default range, when it detects mwan3 (`checkOpenWRTUsingMWAN3`), and PolyWAN would then refuse to start (FR-ROUTE-6).

### RW1 A full WireGuard tunnel on a PolyWAN router

```ini
[Interface]
PrivateKey = ...
Address = 10.200.0.2/24, fd00:200::2/64
# Routes and rules are managed below, not by wg-quick: its automatic rules
# would land inside or after PolyWAN's range, and its "down" deletes PolyWAN's
# main-bypass rule.
Table = off
FwMark = 0xca6c
PostUp = ip -4 route add default dev %i table 51820; ip -6 route add default dev %i table 51820
# Explicit priorities before PolyWAN's range (rule_priority_base = 1000).
PostUp = ip -4 rule add pref 990 table main suppress_prefixlength 0; ip -6 rule add pref 990 table main suppress_prefixlength 0
# The mask leaves out PolyWAN's field (fwmark_mask 0x00ff0000), so that the
# tunnel's transport keeps being recognised after PolyWAN marks it.
PostUp = ip -4 rule add pref 991 not fwmark 0xca6c/0xffff table 51820; ip -6 rule add pref 991 not fwmark 0xca6c/0xffff table 51820
PreDown = ip -4 rule del pref 991; ip -6 rule del pref 991; ip -4 rule del pref 990; ip -6 rule del pref 990

[Peer]
...
AllowedIPs = 0.0.0.0/0, ::/0
```

Results (both kernels, both transport families, both start orders): all router and LAN traffic through the tunnel, no marker on the uplinks; the transport balanced and pinned by PolyWAN; probes on their uplinks; `wg-quick down` and `up` leave PolyWAN's rules intact; PolyWAN warns at start that rules 990 and 991 precede its range, as FR-ROUTE-6 requires. With `Table = off`, wg-quick loads no nftables table, so WQ5 does not arise.

Limit: when the uplink carrying the IPv4 transport fails (its interface set down), the tunnel did not recover within 45 s. The transport is one long-lived UDP flow pinned to that path (INV-2), presumably kept alive by the keepalives: BL-25's problem. With an IPv6 transport the first ping after the failure succeeded. Working hypothesis, not traced: the kernel removes IPv6 addresses from an interface that goes down (`keep_addr_on_down = 0`), WireGuard selects another source and the flow becomes a new connection. The failure test picked the uplink from the first matching conntrack entry, which may be stale after the `down`/`up` cycle; the selection must be checked before these results are relied on.

### RW2 Split AllowedIPs (rejected)

`AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1` puts the tunnel routes in the main table, where PolyWAN's main bypass (INV-1) applies them to all traffic, plus a host route for the endpoint through one uplink. It works in the tested cases, but the transport is tied to that uplink by the host route, with no failover at all, so RW1 is preferred. Its IPv6 failure sub-case is invalid (the test took down the other uplink).

### RT1 Tailscale on a PolyWAN router

```toml
[routing]
# Any byte outside Tailscale's 0x00ff0000 (and outside wg-quick's 0x0000ffff).
fwmark_mask = 0xff000000
```

```sh
# Tailscale's table first for everything except tailscaled's own traffic,
# which carries the bypass mark and must reach PolyWAN's rules.
ip -4 rule add pref 999 not fwmark 0x80000/0xff0000 lookup 52
ip -6 rule add pref 999 not fwmark 0x80000/0xff0000 lookup 52
```

Results (both kernels): Tailscale's control and peer traffic balanced by PolyWAN; tailnet traffic, subnet routing and the exit node as in the control; a router using an exit node sends all traffic towards `tailscale0` instead of the uplinks (ER; end-to-end operation not established, see Harness notes), probes stay on their uplinks. As in Tailscale alone, an exit node also captures the router's LAN destinations unless Tailscale's LAN-access option is used (untested). The rule was added after PolyWAN's start in these runs; at a later start PolyWAN lists it among the rules that precede its range, as it did for RW1's rules. Not tested: the failover of Tailscale's transport when an uplink fails, and installations where `fwmark_mask` cannot change (FR-CFG-4: a cleanup and a restart).

## Round 2: overlay positions inside PolyWAN's layout

Round 1's recipes put the VPN's lookup in front of PolyWAN's range, so it also captures what PolyWAN must keep on the uplinks: replies of connections that arrived on an uplink (INV-5), port forwards, traffic bound to an uplink address. Round 2 removes the leak sink's default route (the router's best OS default is an uplink, so that Tailscale's control connection survives PolyWAN's start); the markers on the providers remain the assertion. It tests where in PolyWAN's own sequence (FR-ROUTE-3) an overlay's routes belong, the layout a built-in 2.1 feature would install. On 2.0.0 the rules are emulated: added by the test after the daemon has started (2.0 checks its range for foreign rules only at start), with protocol 0, so that PolyWAN neither owns nor removes them. They remained installed across PolyWAN's reloads and scheduled reconciliations (`reconcile_interval = "10s"` in these runs); since PolyWAN does not own them, this says nothing about ownership, repair, restart or cleanup of rules PolyWAN would install itself.

### O1 The layout

| Priority | Rule | Purpose |
|---|---|---|
| B + id | probes (2.0) | INV-6 |
| B + 100 | `lookup main suppress_prefixlength 0` (2.0) | main bypass, INV-1 |
| **B + 101** | `not fwmark <transport mark> lookup <overlay table> suppress_prefixlength 0` | **overlay bypass**: the overlay's non-default routes (tailnet addresses, subnet routes, a split tunnel's prefixes) for every packet, like the main table's |
| B + 200 + id | pinned and inbound connections (2.0) | INV-2, INV-5 |
| B + 300 … B + 564 | policies, source-bound traffic and their guards (2.0) | |
| **B + 580** | `not fwmark <transport mark> lookup <overlay table>` | **overlay default**: a full tunnel or an exit node, for new connections that nothing above claimed |
| B + 600, B + 699 | balancing, final guard (2.0) | INV-4, INV-3 |

The transport mark is the overlay's own: `0xca6c` for WireGuard (matched with mask `0x00ffffff`, everything outside PolyWAN's field), Tailscale's bypass mark `0x80000/0x00ff0000`. Transport packets skip both rules and are balanced, then pinned, by PolyWAN. PolyWAN's `fwmark_mask` was `0xff000000` in every case, outside Tailscale's byte and WireGuard's 16 bits.

The first variant (`LAYOUT=single`) had only the B + 580 rule. It failed one case: a router acting as Tailscale exit node for `tspeer` (0 of 32 flows, against 32 of 32 with both rules; packets addressed to the tailnet counted on the providers). The explanation consistent with §4.7, not traced per packet: the forwarded connection leaves through an uplink and is pinned there; its replies, de-NATed towards a tailnet address, match the pinned rule (B + 200 + id) before the overlay and go back out through the uplink. The overlay bypass at B + 101 fixes it, as the main bypass does for the LAN. The other cases run in both variants (OW, OT apart from that step, OX) succeeded in both; OWK ran only with both rules.

### O2 Results

`t5-overlay.sh`, both kernels, identical results:

| Case | Configuration | Order | Outbound (router, LAN) | Inbound to the router, port forward | Bound to an uplink address | Router to LAN | Probes | Overlay-specific |
|---|---|---|---|---|---|---|---|---|
| OW | wg-quick, `Table = 51820`, `FwMark = 0xca6c`; IPv4 and IPv6 transport | both | tunnel | through the arrival uplink | that uplink | ok | uplinks | survives reload and reconciliation; `wg-quick down` leaves PolyWAN intact and traffic falls back to the uplinks; `up` restores the tunnel |
| OT | Tailscale advertising an exit node and the LAN | both | uplinks (no exit node in use) | through the arrival uplink | that uplink | ok | uplinks | tailnet from the router and from the LAN, subnet routing, exit node for `tspeer` (NAT to an uplink, balanced); unchanged after a reload and a `tailscaled` restart |
| OX | the router uses `tspeer` as exit node | both | tunnel (end to end, through `tspeer`) | through the arrival uplink | that uplink | ok | uplinks | the LAN stays local without Tailscale's LAN-access option, because the main bypass precedes the overlay |
| OWK | OW plus a kill switch, `not fwmark … unreachable` at B + 581 | PolyWAN first, IPv4 transport | tunnel; with the tunnel down, see O4 | through the arrival uplink | that uplink | ok | uplinks | |

"Through the arrival uplink" is shorthand for: every TCP and UDP exchange initiated from `inet` towards each uplink address (and its port forward), both families, succeeded. That proves the connections work, not which uplink each reply used: the server reports the client address it saw, UDP replies' sources were not checked, and the provider counters aggregate several checks. Per-flow egress evidence is needed (O6). The first TCP flow from the router to a tailnet address timed out in every OT run (the second always succeeded), after a successful `tailscale ping`; the cause is not established.

### O3 What it asks of users

- **wg-quick**: two lines in the interface section, `Table = 51820` (wg-quick installs its routes in that table and adds no rules, no nftables table, no deletion loop on `down`) and `FwMark = 0xca6c` (the transport's mark). Round 1's `PostUp` lines disappear: PolyWAN would install the two rules. The automatic mode (`Table` unset with `AllowedIPs = 0.0.0.0/0`) cannot be made to work by PolyWAN: when it starts after PolyWAN, the kernel places its rules before PolyWAN's (WQ2), so it can only be detected and reported, with the two lines as the fix. It must be refused, not tolerated, once PolyWAN installs overlay rules: its `down` deletes every rule whose text contains `lookup <table>`, which would include PolyWAN's overlay rules for that table (wg-quick source, `del_if`). A split tunnel with `Table` unset keeps its routes in the main table and already works with 2.0 (INV-1); the two lines concern full tunnels.
- **Tailscale**: nothing, provided PolyWAN's field is outside `0x00ff0000`. With 2.0's default mask Tailscale's bypass mark is a path id (TS1), so 2.1 either changes the default `fwmark_mask` for new installations or tells users to change it, which today means a cleanup and a restart (FR-CFG-4).
- **PolyWAN**: in the configuration, which interfaces are overlays. What PolyWAN would derive itself (the WireGuard device's fwmark through its netlink interface, the table holding the interface's routes, Tailscale's table and mark from its rules) was not tested.

### O4 Kill switch

An `unreachable` rule right after the overlay default (B + 581, same selector) rejects new connections while the overlay's table is empty, instead of balancing them in plaintext. With `wg-quick down`, the router's IPv4 flows were rejected and the LAN's were not forwarded, while connections arriving on uplinks, bound traffic, the LAN and probes kept working. The router's own IPv6 flows still left in plaintext through an uplink. Explanation consistent with the kernel's `ip6_dst_lookup_tail` and S1's observations, not traced here: when the first lookup of an unconnected or unbound IPv6 socket fails, the kernel selects a source address and looks up again; the source rule of that address (B + 500 + id) then claims the packet before the overlay rules. Forwarded traffic has a source and is not affected. The same holds for temporary IPv6 addresses, which also get source rules. With this source-rule arrangement, a kill switch for the router's own IPv6 traffic cannot rest on rule order alone; distinguishing explicit binding from a source the kernel chose would be needed.

### O5 Transport failover

As in round 1, when the uplink carrying an IPv4 WireGuard transport goes down (selected this time from the transport counters, though the helper does not reject a tie or print the counts), the tunnel did not answer in 30 attempts: the transport is a pinned UDP flow (BL-25). With an IPv6 transport the first attempt after the failure succeeded (round 1's working hypothesis: the address removal on link down makes WireGuard choose a new source, hence a new connection). Tailscale's transport failover was not tested.

### O6 Open before the layout goes into the SPEC

From the reviews of round 2, to specify and then test with assertions (per-flow egress evidence, retained snapshots):

- **Policies.** Policies precede the overlay default, so a policy naming an uplink sends its traffic outside a full tunnel; that is the point of such a policy (sending mail from the address with the right PTR record), but it must be visible (`check-config`) and decided explicitly. A policy-balance packet whose target is down keeps its policy mark, passes the source rules (which require a zero field) and reaches the overlay default before balancing (B + 600). Whether `fallback = "balance"` means the uplinks' balancing or "what unpoliced traffic does" (the overlay) is a design decision, best taken with BL-3, where an overlay could be one of a strategy's lines. Policies whose target is healthy bypass the overlay by design in this layout.
- **Drain and an empty active set.** New connections inside an established tunnel use the uplink its transport is pinned to, also when that uplink is drained or the active set is empty. Inner versus outer connections need defined semantics, together with BL-25 (moving a pinned transport when its path leaves the active set).
- **Transitions.** Connections existing when an overlay appears keep their path and stay outside it; inner connections of an overlay that disappears fall back to balancing. Established TCP, one-way UDP and retransmitted SYNs across appearance, withdrawal and restoration.
- **Invariants.** The overlay bypass overrides pinning and inbound symmetry for destinations covered by the overlay's specific routes, as the main bypass does today: INV-1, INV-2 and INV-5 need the exception spelled out, and INV-3 the overlay tables.
- **Prefixes.** The main bypass precedes the overlay, so a main `/16` beats an overlay `/24`; throw routes (Tailscale's LAN access), split tunnels, overlay routes covering the tunnel endpoint or probe targets.
- **Marks and several overlays.** Each rule excludes only its own transport; with two overlays, every overlay rule must exclude every declared transport, and the transport-mark bits must be reserved. An unset WireGuard fwmark must not become `not fwmark 0`.
- **Reverse-path filtering** on the overlay interface (the harness sets `rp_filter = 0`).
- **Kill switch.** A rule-based kill switch after the source rules cannot stop the router's own IPv6 (O4). An alternative within INV-7 (no `reject` verdicts in PolyWAN's ruleset): the output and forward route chains write a guard class into new connections that would leave an uplink without the transport mark, so that a guard rule rejects them. Connections opened before the overlay appeared are not covered by any kill switch.
- **Derivation.** The WireGuard fwmark through generic netlink, the table holding the interface's routes, Tailscale's signature rules, from safe Rust; refusal when the transport mark is zero or unknown.
- **Ownership.** Native rules under deletion, repeated deletion (FR-COEX-4's window would fail open), partial installation, restart and cleanup.
- **Default mask.** `0xff000000` for new configurations only; existing installations keep theirs (the manifest refuses a change, FR-CFG-4); Calico's default `0xffff0000` overlaps both bytes.

## Round 3: open semantics and alternatives

Round 3 tests what round 2 left open (O6), with the owner's choices: measure both precedences between policies and an overlay, and prototype several overlays with escape rules. Same topology and emulation on 2.0.0 as round 2 (rules added after the daemon has started, protocol 0), `fwmark_mask = 0xff000000`, `reconcile_interval = "10s"`, PolyWAN started first unless a case says otherwise. Results are identical on 6.1 and 7.1 unless stated. A first run was reviewed (15 findings, all accepted); the harness, the crate and the cases were corrected and everything was run again. A second review (9 findings, all accepted) led to wording corrections and two targeted reruns, `t9` and the `none` case of `t8` (`t9-derive.txt` and `t8-killswitch.none-continuity.txt`, snapshots in `snapshots-rerun.tar.xz`). The results below are from those runs.

### R1 Harness

Round 2's evidence was aggregate (O2). Round 3 identifies every flow on the wire.

- **Per-flow ports**: each TCP or UDP flow uses its own destination port (the servers redirect 20000–39999 to their port 7). Dynamic nftables sets at each observation point (the provider side of each uplink, after `wgsrv`'s `wg0`, after `tspeer`'s `tailscale0`) record every packet of those ports, SYNs and retransmissions included. Where a flow went is decided from those sets; where its marker payload was seen is printed separately (`marker@…`). A flow seen nowhere therefore sent nothing through any observation point, not merely no payload.
- **Inbound flows**: a connection that arrives on an uplink uses its own client port, and the providers record its replies by that port, so "the reply left through the arrival uplink" is a per-flow fact. A successful UDP flow must also get its reply from its destination address.
- **Long flows** (`s6tool.py stream`, fixed ports 29000–29999) span transitions: TCP and UDP with replies, and one-way UDP (inet swallows 29900–29999). Their observation windows are continuous: the sets are flushed before each transition, not after.
- **Assertions**: every check is printed as PASS, FAIL or OBS (observation only, for cases whose semantics are open) by `s6check.py`, with totals per script. A missing observation file or an empty flow set fails.
- **Evidence kept**: outputs record kernel and tool versions, and the SHA-256 of every harness source file (not of the binaries or the crate's lockfile). Snapshots (rules, tables, ruleset, sockets, conntrack, `wg show`, `tailscale status`, PolyWAN's status and configuration) are taken at the states named in the outputs, one per group of cases in `t9`; the flows and observation sets of every short-flow check (`expect`) are kept as JSON next to them, in `results/round3-linux-*/snapshots*.tar.xz`. Long-flow transition checks, counters, rule and derivation assertions are kept as text in the outputs only.

| Script | Content | PASS | FAIL | OBS |
|---|---|---|---|---|
| `t6-precedence.sh` | round 2's cases with assertions, a Tailscale-only control, S-1 | 279 (7.1), 276 (6.1) | 1 (7.1), 4 (6.1) | 43 |
| `t7-two-overlays.sh` | S-2, faults, declaration order, the MTU case | 138 | 0 | 66 |
| `t8-killswitch.sh` | S-3 and transitions | 100 | 2 | 79 |
| `t8-killswitch.sh`, case `none` rerun | transitions without a kill switch, the same flows across withdrawal and restoration | 18 | 0 | 20 |
| `t9-derive.sh` | S-4 | 15 | 0 | 4 |
| `t10-matrix.sh` | rest of the review's case matrix | 49 | 0 | 24 |

Expectations for layouts and mechanisms under comparison are predictions, so a FAIL there is a result (R3, R4). The harness's UDP server (`lib/peer.py`) used to stop when it could not route a reply; the case that found it (R4, mechanism `none`) is described there, and the server now ignores such errors.

### R2 Baseline and E2

Round 2's cases (OW in both orders with an IPv4 and an IPv6 transport, OT and OX in both orders) passed every assertion with per-flow evidence:
- outbound flows through the tunnel;
- replies of inbound connections and port forwards through the arrival uplink;
- bound traffic on its uplink, the LAN reached from the router;
- probes on their uplinks and none in a tunnel;
- the overlay rules intact after a reload and a reconciliation, and PolyWAN's rules intact after `wg-quick down`.

The first router flows to the tailnet failing (E2) reproduced in a control without PolyWAN (`ctl-ts`, Tailscale alone in the same topology), in the same pattern. After `tailscale up`, the first five of eight flows failed (IPv4 TCP and UDP, then the first IPv6 TCP flow); after a `tailscaled` restart, the first two IPv4 flows failed. The flows are sequential, with 2 s timeouts, and start after the setup's waits (at least about 7 s after `tailscale up`; not timestamped). The SYNs and UDP datagrams reached `tspeer`'s `tailscale0` (round 3's first run, which only recorded payloads, could not see that); no answer came back. PolyWAN is not needed to produce E2; its cause is not established. The assertions run after a warm-up flow succeeds, and a warm-up that never succeeds is a FAIL.

### R3 Policies and an overlay (S-1)

Three layouts, each for a full tunnel (OW) and for the router using an exit node (OX):

- **P**: round 2's layout, overlay default at B + 580, after policies and source rules.
- **F1**: overlay default at B + 280 for all traffic, before policies and source rules (a reviewer's proposal as written).
- **F2**: P, plus B + 280 `fwmark encode(0x80)/encode(0x80) lookup <overlay table>` for policy-marked traffic only.

Policies from the LAN: UDP to ports 30000–31999 → uplink b with `fallback = "balance"`, TCP to ports 32000–33999 → uplink b with `fallback = "block"`, both families. States: overlay up or down, uplink b healthy or failed upstream (its provider stops forwarding; the link stays up and its path stays configured).

| Flow, overlay up | P | F1 | F2 |
|---|---|---|---|
| Unpoliced | tunnel | tunnel | tunnel |
| Policy to b, b healthy | b, plaintext | tunnel | tunnel |
| `balance` policy, b failed | tunnel | tunnel | tunnel |
| `block` policy, b failed | rejected (`ENETUNREACH`) | tunnel | tunnel |
| Router, unbound | tunnel | tunnel | tunnel |
| Router, bound to an uplink address | that uplink | **no connectivity**, no packet seen | that uplink |
| Inbound, port forward, LAN from the router, probes | unchanged | unchanged | unchanged |

With the overlay down, all three behave as 2.0: while b is healthy, policies go to b; while it is failed, they are balanced over the active set (`balance`) or rejected (`block`). Every prediction held. In F1, router traffic bound to an uplink address enters the tunnel with that address as source; nothing of it was seen at any observation point, consistent with the far end not accepting that source (WireGuard's allowed IPs), not traced.

The FAILs are one check, the unpoliced flows right after b fails, in the cases where the tunnel's transport was pinned to b; they concern the transport, not precedence. Which uplink the transport lands on varies between runs.
- **WireGuard** (6.1, all three layouts): the eight flows timed out and none was seen anywhere. The following flow sets went through the tunnel, and the snapshot shows a second transport entry from a's address, pinned to a, next to the old one on b. A new source would make a new connection, which PolyWAN balances onto the active set. WireGuard clears its cached source both when a handshake retry fires and when its new-handshake timer expires after unanswered data; either can be the trigger, not traced. No failover latency is claimed: only the 16 s batch failed and the next succeeded.
- **Tailscale** (F2 with the exit node, both kernels): two IPv4 flows were lost (the SYN reached `tspeer`, no payload followed), then the tunnel worked.

Round 2's link-down case had not recovered in 30 attempts. `uplink_fail` reproduces upstream loss with the link and the path kept, not that case. Transport failover stays with BL-25 and S9; these are data points for it.

Reading: F1 is not a candidate. It breaks router traffic bound to an uplink address, and with a kill switch it breaks inbound connections to the router (R4). P and F2 differ only in what a policy means while an overlay holds a default route, and they are one rule apart (F2 adds one rule per overlay and family). P keeps a policy naming an uplink as an explicit exception to the tunnel; F2 makes the tunnel win, so policies apply only while it is down. BL-3's tiers could express either per strategy (an overlay as a line), which would make a global rule unnecessary; to decide with BL-3.

### R4 Kill switch without reject verdicts (S-3)

PolyWAN's ruleset carries no `reject` verdicts (INV-7, FR-FW-4), so a kill switch has to work through routing. nftables has route chains only on the output hook, so forwarded traffic is handled by a rule in every mechanism. The setup:
- one WireGuard full tunnel;
- the policies of R3;
- a specific main-table route 10.88.0.0/16 through uplink a on the router;
- on `wana`, a temporary IPv6 address next to the stable one (`use_tempaddr = 2`, so the temporary one is preferred), for which PolyWAN 2.0 installs a source rule and a source guard.

Four mechanisms:

- **none**: layout P without a kill switch, for the transitions.
- **rule**: round 2's O4, layout P with `not fwmark <transport> unreachable` at B + 581.
- **early**: layout F1 with the same rule at B + 281, before policies and source rules.
- **class**: rule, plus a guard class written by an output route chain running after PolyWAN's (priority −140).
  - **Which packets**: a router-originated packet in the original direction of a connection without a path value, leaving an uplink, with a zero field and without the transport mark.
  - **What it gets**: field value `0x40`, the probe class with id 0, never assigned. The existing probe guard at B + 64 rejects the rerouted packet, so no new rule is needed.
  - **Exemption**: destinations on the uplinks' own subnets, listed in an nftables set.
  - **Why "no path value"**: rather than "new connection", so that a connection that was inside the tunnel cannot be pinned to an uplink when it falls out of it (§4.7 step 3.2).

| | none | rule | early | class |
|---|---|---|---|---|
| Tunnel up: outbound, inbound, port forward, LAN, probes, on-link destinations | ok | ok | ok | ok |
| Tunnel up: router bound to an uplink address | that uplink | that uplink | no connectivity (as F1) | **blocked** |
| Tunnel up: router to the main-table /16 through a (observed) | through a | through a | through a | **blocked** |
| Policy to b, tunnel up (observed) | b, plaintext | b, plaintext | tunnel | b, plaintext |
| Tunnel down: new LAN connections | uplinks | blocked | blocked | blocked |
| Tunnel down: router IPv4, unbound | — | blocked | blocked | blocked |
| Tunnel down: router IPv6, unbound | — | **plaintext through a, temporary address as source** | blocked | blocked |
| Tunnel down: policy to b (observed) | b | b | blocked | b |
| Tunnel down: connections arriving on an uplink to the router | ok | ok | **no answer** | ok |
| Tunnel down: port forward, LAN, probes, on-link destinations | ok | ok | ok | ok (on-link: with the exemption; blocked without it) |
| Tunnel down: router bound to an uplink address (observed) | that uplink | that uplink | `ENETUNREACH` | blocked |
| Inner flows across `wg-quick down` (long TCP, UDP and one-way UDP of the LAN and the router, both families) and SYNs pending in the tunnel, window including the transition | **LAN and router IPv6 flows on the uplinks, untranslated**; router IPv4 flows on no uplink | none on the uplinks | none on the uplinks | none on the uplinks |
| The same flows after `wg-quick up` (observed) | those on the uplinks stay there; router IPv4 flows resume through the tunnel | — | — | — |
| Connections opened before the overlay appeared, window including the transition (observed) | stay on their uplinks | same | same | same |

**class.** It met the asserted requirement on both kernels, with an IPv4 and an IPv6 transport, for one WireGuard overlay. The requirement as tested: while the tunnel is down, no unpoliced flow of the LAN or the router, new or inner, leaves an uplink; policy flows, bound router traffic and on-link destinations are the exceptions listed below. Its guard counter read 28 packets after the withdrawal and 76–81 at the end of the down state. It is a prototype, not yet a built-in mechanism:
- **On-link exemption**: the uplinks' on-link destinations (provider DNS, DHCP renewals, a modem's interface) need it, and the set that holds it comes from addresses, which conflicts with FR-FW-5 (ruleset from the configuration only) as written.
- **Bound router traffic**: traffic explicitly bound to an uplink address is blocked even while the tunnel is up, because the guard cannot tell explicit binding from a source the kernel chose. An exemption would need a selector set by the application, which BL-5's local policies provide.
- **Specific main-table routes**: router traffic that follows a specific main-table route through an uplink is blocked too.
- **Policies**: policy traffic naming an uplink still leaves outside the tunnel, which is layout P's semantics, to decide with P/F2.
- **Several overlays**: the chain exempts only one transport mark, so with several overlays it needs every declared transport (not tested).

**rule.** It reproduces O4 with per-flow evidence: the router's unbound IPv6 flows left through a, with the temporary address as source.

**early.** It breaks connections that arrive on an uplink to the router while the tunnel is down. The explanation consistent with §4.7 and the saved rule order, not traced: a reply of a connection terminated on the router is routed first without the connection's mark, which output restores only after that lookup, and that first lookup is answered by the source rules at B + 500. An `unreachable` at B + 281 comes before them, so the reply has no route. Port forwards are marked in prerouting before their lookup and are not affected. `early` also blocks policy traffic while the tunnel is down, and sends it into the tunnel while it is up, as F1 does.

**none.** Without a kill switch, the same long flows were followed from inside the tunnel through `wg-quick down` and `wg-quick up`. When the tunnel went down, the LAN's flows and the router's IPv6 flows fell back to the uplinks untranslated: the conntrack entries are pinned to an uplink with no NAT, because their NAT was decided when they first left through `wg0`, which PolyWAN does not masquerade (the LAN address, or the tunnel's own IPv6 address, as source). Their replies cannot come back: each got 17 of 150 echoes, all before the withdrawal. Such replies also stopped the harness's UDP server in `inet`, which raised on an unroutable reply (fixed before these runs). The router's IPv4 flows lost their source with the tunnel's address, got `ENETUNREACH` (UDP) or retransmitted (TCP), and reached no uplink. When the tunnel came back, the flows on the uplinks stayed there, pinned, while the router's IPv4 flows resumed through the tunnel (TCP: 150 of 150 echoes). Flows opened on the uplinks while the tunnel was down also stayed there after `wg-quick up`; new flows went through the tunnel again.

**Inner flows with a kill switch.** The LAN's long flows were black-holed (no errors, no replies), the router's UDP flows got `ENETUNREACH`, the one-way UDP flows and the pending SYNs left no packet on the uplinks, with every mechanism, over a window that includes the transition. Connections opened before the overlay appeared stayed on their uplinks, with every echo answered over each whole 12-second stream (L3). No kill switch covers them, so the contract has to say so, or PolyWAN has to reset them (BL-25's conntrack deletion); the same holds for flows that fell back without a kill switch.

### R5 Two overlays (S-2)

A wg-quick full tunnel (`Table = 51820`, `FwMark = 0xca6c`, `MTU = 1420`) and Tailscale (tailnet, the LAN as subnet route), in two layouts, in both start orders (PolyWAN first, overlays first). The goto layout also ran with Tailscale declared first.

- **naive**: each overlay's rules exclude only its own transport (B + 101/102 bypass, B + 580/581 default). The control.
- **goto**: per stage, every declared transport escapes the overlay lookups to a `nop` landing PolyWAN would own. Ten rules per family; each lookup keeps its own exclusion as defence in depth.
  - Bypass stage: B + 101/102 `fwmark <transport> goto B + 120`, then B + 110/111 `not fwmark <own> lookup <table> suppress_prefixlength 0`, then B + 120 `nop`.
  - Default stage: B + 570/571 `fwmark <transport> goto B + 595`, then B + 580/581 `not fwmark <own> lookup <table>`, then B + 595 `nop`.

**Naive.** Tailscale's transport went entirely inside WireGuard (7–8 packets per window counted after `wgsrv`'s `wg0`, none on the uplinks); Tailscale kept working, nested. WireGuard's transport stayed on the uplinks, also with the exit node in use. Possible reasons, not separated here: its connection was pinned before the exit node appeared, its cached route and source, and the source rules at B + 500 that answer its lookups. A WireGuard transport created while an exit node is already in use was not tested in this layout.

**Goto.** Every assertion passed, in both start orders, on both kernels, with either declaration order:
- both transports on the uplinks, never inside the other tunnel;
- Internet through the first declared overlay with a default route, the tailnet and the subnet route through `tailscale0`;
- inbound connections, port forwards, bound traffic and probes unchanged;
- with the router also using `tspeer` as exit node (two defaults), the first declared overlay carried the LAN; with WireGuard first, `wg-quick down` handed it over to the exit node and `up` back;
- the ten rules survived a reload and a reconciliation, and the flows a `tailscaled` restart.

**Faults** (goto, observed, both kernels):
- **Default landing deleted**, with or without both defaults active: `ip rule` shows the escapes as `[unresolved]`, and Tailscale's transport went inside WireGuard, consistent with the kernel skipping a `goto` whose target is missing (`fib_rules_lookup`).
- **Tailscale's default escape deleted**: the same nesting.
- **In both cases**: traffic kept flowing, and restoring the rule brought the transport back to the uplinks by the next measurement.
- **Bypass stage's landing deleted**: no visible effect, since neither transport's destination is covered by an overlay's specific routes.
- **First overlay's default lookup deleted**: with WireGuard first, the LAN's traffic went to the uplinks in plaintext, as with that overlay down and no kill switch; with Tailscale first (exit node no longer in use), it went through WireGuard, the remaining overlay with a default route.

So the outcomes differ: the tested faults of the default stage's escape and landing caused nesting, the bypass landing's deletion had no observed effect, and a deleted lookup leaked only when it removed the last usable overlay default. What remains in the sequence decides; there is no general guarantee.

**MTU.** wg-quick derives its MTU from `ip route get <endpoint>`, a lookup without the transport mark, so it is caught by any overlay holding a default route. In case `mtu` (exit node in use, no `MTU` in the file) that lookup returned `tailscale0` (MTU 1280), and wg-quick set `mtu 1200` on `wg0`. The kernel does not keep IPv6 on an interface below 1280, so `ip -6 route add ::/0 dev wg0 table 51820` failed with `RTNETLINK answers: No such device`, and wg-quick deleted the interface. Every line is in the output. With `MTU = 1420` the same `up` succeeded. This concerns a dual-stack full tunnel whose endpoint is reached through another overlay's default route; an underlay route to the endpoint would change the result.

### R6 Derivation from safe Rust (S-4)

`derive/` is a standalone crate (edition 2024, `#![forbid(unsafe_code)]`, synchronous netlink sockets, static musl binary). It uses PolyWAN's pinned crates (`netlink-packet-core` 0.9.0, `netlink-packet-route` 0.33.0, `netlink-sys` 0.9.0, IMPL-2), plus `netlink-packet-generic` 0.5.0 and `netlink-packet-wireguard` 0.5.0, which build against the same `netlink-packet-core` (no duplicate in the dependency tree). Given an interface name, it derives:
- the overlay type (link kind);
- for WireGuard, the device's fwmark through generic netlink (`WG_CMD_GET_DEVICE`, `WGDEVICE_A_FWMARK`);
- for Tailscale, the mark and mask of its bypass rule;
- the table: the one other than `main` and `local` holding unicast routes through the interface.

It refuses, with a reason:
- no fwmark, or one inside PolyWAN's field;
- wg-quick's automatic-mode rules (exact mark, so PolyWAN's own masked overlay rules are not mistaken for them);
- a tun without Tailscale's rule sequence (bypass to `main`, `unreachable` with the same mark, then as the very next rule the lookup of the interface's table, in every family that has the bypass);
- no table, several tables, a table that also routes through other interfaces, or a table holding a route whose output interface cannot be established (a next-hop object dumped without inline next hops);
- any other link kind.

| Case | Result |
|---|---|
| D1 wg-quick `Table = 51820`, `FwMark = 0xca6c` (its /24 also connected in `main`) | WireGuard, transport `0xca6c/0x00ffffff`, table 51820 |
| D1b the same, derived again with PolyWAN's overlay rules installed | the same |
| D12 the same, table 51820 also holding a route through an uplink | refused |
| D12b the same through a next-hop object (`nexthop_compat_mode = 0`) | refused: egress cannot be established |
| D2 wg-quick automatic mode | refused: automatic-mode rules (`not fwmark 0xca6c lookup 51820` at 32765) |
| D3 `Table = off` | refused: no table other than `main` |
| D4 no `FwMark` | refused: no fwmark |
| D5 `FwMark` inside PolyWAN's field | refused: overlap |
| D6 Tailscale, no exit node | Tailscale, transport `0x80000/0x00ff0000`, table 52 |
| D7 Tailscale, PolyWAN's field at 2.0's default `0x00ff0000` | refused: overlap |
| D8 Tailscale using an exit node | as D6 |
| D9, D9b a tun with a rule to its own table at 900, then at 7000 (after Tailscale's rules), Tailscale running | refused: no recognised signature |
| D10 a veth, D11 a missing interface | refused |

Recognising Tailscale remains a heuristic (review finding 15 of round 2). Not tested: inconsistent families, inverted or constrained rules mimicking Tailscale's, transport-mark compatibility between declared overlays, derivation under concurrent changes.

### R7 The rest of the matrix

- **Reverse-path filtering**: `rp_filter` 1 and 2 on `wg0` or `tailscale0`, with `src_valid_mark` 0 and 1. Every flow passed (full tunnel, tailnet, subnet route, the router as exit node, the router using an exit node), and no reverse-path drops were counted. IPv4 only: `rp_filter` has no IPv6 form.
- **Drain and an empty active set** (observed): the uplink carrying the WireGuard transport was drained, then the active set was emptied with `force`. New LAN and router connections kept going through the tunnel, whose transport stayed on the drained uplink, and connections arriving on an uplink were still answered through it, TCP and UDP. Drain and an empty active set do not reach inner connections (review finding 7); the semantics belong with BL-25.
- **Split tunnel**: AllowedIPs 198.18.100.0/25 and 2001:db8:100::/65, plus the endpoint's /24 and the probe target 1.1.1.1.
  - Inside the prefixes traffic went through the tunnel, outside them through the uplinks.
  - The transport kept working although the overlay table holds a route to its endpoint (its mark skips the overlay rules).
  - Probes stayed on their uplinks although the table covers 1.1.1.1 (they are device-bound).
  - Connections arriving on an uplink from an address inside the split prefix got no answer, to router listeners in both families and through an IPv4 port forward; no reply was seen at any observation point. Their replies match the overlay bypass (B + 101) and enter the tunnel, whose far end does not accept the uplink source (consistent, not traced).
  - From outside the prefix they were answered through the arrival uplink. This is O6's INV-5 exception, observed in this configuration.
- **Main over overlay**: a route 10.77.0.0/16 in `main` sent the LAN's traffic for `tspeer`'s subnet route 10.77.1.0/24 out through an uplink in plaintext, since the main bypass comes first (review finding 9).
- **LAN access with an exit node**: `--exit-node-allow-lan-access` adds throw routes in table 52 for the LAN, the uplinks' subnets and the other connected prefixes. Under this layout they are redundant, since the main bypass catches those destinations first, so the throw action itself was not exercised. With them present, the LAN was reached directly, packets to the uplinks' subnets went straight to the uplink (no server listened there), the Internet went through the exit node, and inbound connections, port forwards, bound traffic and probes were unchanged.

### R8 Where O6 stands

| O6 point | After round 3 |
|---|---|
| Policies | measured in three layouts (R3): F1 excluded; P or F2 is a decision, best taken with BL-3 |
| Drain and empty active set | observed (R7): inner connections keep the pinned transport; semantics with BL-25 |
| Transitions | measured over windows that include them (R4): without a kill switch the LAN's and the router's IPv6 inner flows fall back to the uplinks untranslated and stay there when the tunnel returns, the router's IPv4 inner flows reach no uplink and resume through the tunnel; with a kill switch no unpoliced flow reaches the uplinks; connections opened before the overlay stay outside it. The contract is still to write |
| Invariants | the INV-5 exception for the overlay's specific routes observed (R7); the SPEC wording remains to write |
| Prefixes | main beats the overlay (R7); split tunnels work; throw routes present but redundant under this layout |
| Marks and several overlays | the goto layout works in both declaration orders; default-stage escape and landing faults caused nesting, the bypass landing's deletion nothing visible, a deleted lookup leaked only when no other overlay default remained (R5) |
| Reverse-path filtering | no effect (R7) |
| Kill switch | the class mechanism meets the tested requirement (unpoliced flows) for one WireGuard overlay; open: on-link exemption versus FR-FW-5, bound and specific-route router traffic, several transports, policies (R4) |
| Derivation | WireGuard and Tailscale derived from safe Rust in their initial states, WireGuard also with emulated overlay rules installed; refusals listed; Tailscale recognition is a heuristic (R6) |
| Ownership | not tested: needs the implementation |
| Default mask | not a measurement question; unchanged |

New in round 3: untranslated fallback of inner connections without a kill switch (R4), the wg-quick MTU interaction between two full tunnels (R5), and transport failover data for BL-25 (R3).

## Round 4: the kill-switch gate (S6c)

Round 4 is spike S6c, the gate of two decisions taken after round 3: an opt-in kill switch (`[routing] overlay_kill_switch`) implemented as a filter that rejects what leaves a declared uplink except listed exceptions, and an overlay treated as a path with its own id. Its plan, with the gate criteria G1–G6, was reviewed before any code was written (11 findings, all accepted). A first full run was reviewed (11 findings, all accepted): the harness gained retrying TCP flows, one-way UDP across transitions, counter attribution for the negative controls, repair deadlines under dense traffic and a reverse-reroute case, which found a defect of the output guard (K2); everything was run again (round 4b, revision 159aa1b). The second review left two points, inner TCP continuity and per-family repair assertions; round 4c reran those cases (revision 843683e, `t11-ks-filter.cont.txt` and `t14-ks-lifecycle.delete.txt`, 182/0 and 10/0 on each kernel). The results below are from rounds 4b and 4c. Same topology, emulation on 2.0.0 and assertion harness as round 3, `fwmark_mask = 0xff000000`, NAT at its default priority 100. Results are identical on 6.1 and 7.1 unless stated.

| Script | Content | PASS | FAIL | OBS |
|---|---|---|---|---|
| `t11-ks-filter.sh` | the output device after a reroute, in both directions; one WireGuard overlay: protected states, exceptions, negative controls, errors and times, DNS, the overlay as a path, connections predating the filter, toggling, `drop` and single-label controls, forwarding off | 214 | 0 | 63 |
| `t13-ks-two.sh` | WireGuard and Tailscale in the goto layout: handover rules, faults with path assignment, split withdrawal | 36 | 0 | 25 |
| `t14-ks-lifecycle.sh` | bootstrap, crash and restart, stop, deletion and repair, external firewall mode, removal of an overlay, unmanaged family and egress | 45 | 1 | 56 |

`results/round4-linux-7.1/t14-delete-diagnostic.txt` is an earlier diagnostic run of the deletion case, kept for the packet capture cited in K7.

### K1 What is emulated

Everything is installed after the daemon has started, in tables 2.0 never touches (`r4lib.sh`). In 2.1 these chains would live in `inet polywan` and be replaced atomically with it; the cases where that matters say so.

- **Overlay as path** (table `s6path`): WireGuard gets path id 3, Tailscale id 4 (the uplinks are 1 and 2). A postrouting chain at −140 (after PolyWAN's −150, before NAT) assigns the id, with constant masked writes, to an original-direction, tracked, unicast, non-probe packet leaving through the overlay whose connection has no path value, unless the packet matches a declared transport selector (transport exclusion); a prerouting chain assigns it to connections arriving through the overlay. 2.0's restoration rules carry it, `B + 200 + id fwmark encode(id)/mask lookup <overlay table>` routes it, 2.0's path guard at B + 264 rejects what the overlay table cannot route.
- **Filter** (table `s6ks`): policies write, on the first packet of a connection only (original direction, zero conntrack field, a policy-class packet value), label bit 64 + id of their target uplink, meaning "authorised direct egress through uplink id": in prerouting for forwarded policies, in output for local ones, emulated by `SO_MARK`. One guard body runs in three hooks: forward and output at priority 0 with `reject` (`tcp reset`, otherwise `icmpx admin-prohibited`), postrouting at priority 0 with `drop`. The output hook first skips connections whose path value is an overlay's (K2). The guard returns for packets not leaving a declared uplink, then for each exception, each with its own counter: replies whose conntrack path value is the egress uplink's id; probes; declared transports (one set and one counter per selector mask: `meta mark & 0x00ffffff` for WireGuard's derived mark, `& 0x00ff0000` for Tailscale's); the egress uplink's label bit; ICMPv6 ND, RS and MLD by type; DHCP client 68→67 and 546→547; related ICMP errors.
- **Derivation and repair**: watchers emulate deriving WireGuard's selector on every link event of `wg0` (bounded poll of its fwmark) or at a 10 s tick, and repairing the filter table on nftables' deletion event and rules on routing events, or at the tick.
- **Evidence**: round 3's per-flow observation sets, plus per-kind counters on the providers (DNS, DHCP, ICMP echo, ICMPv6 types, multicast, ICMP errors, control plane, and "stray": anything that is not a probe, a transport, a reply of an inbound connection or link plumbing), a counter of ICMP errors delivered to the LAN client, and the filter's counters, read as deltas around each check. Long TCP flows of the lifecycle cases retry with fresh connections, so that a dead flow cannot make a check pass.

These mechanisms were in the revised plan; round 4 confirms them, and adds the output guard's overlay skip.

### K2 The output device after a reroute

An output filter chain that runs after a route chain sees the device of the first routing decision, not the device the packet leaves through (both kernels; the hook state's output device is not updated by the reroute). In two namespaces, an output route chain at −150 set a mark that a rule sends through another device: a filter at priority 0 counted the packet on the first device, `rt ip nexthop` showed the new route's gateway, a postrouting filter counted the second device. In the reverse direction, an output guard on the first device rejected (`EPERM`) a packet that the route chain had moved off it. A `drop` in postrouting gives unconnected UDP `EPERM` at once and leaves a TCP `connect` waiting.

In PolyWAN's layout both directions occur:

- **Pinned router connections**, opened through an uplink while an overlay default is present: their source is the uplink's address, so the first lookup already ends in that uplink through the source rules at B + 500, and the output guard rejected them correctly (TCP `ECONNRESET`, UDP `EHOSTUNREACH`/`EACCES`), with nothing reaching postrouting.
- **Connections arriving through the overlay at the router's uplink address** (`rev`): the reply's first lookup follows the source rule to the uplink, then the restored overlay id moves it into the overlay. An output guard applied to every packet rejected these replies (6 rejections, every connection failed). Skipping, in output, connections whose path value is an overlay's fixes it: those packets are rerouted into the overlay by B + 200 + id, and postrouting checks the final device. With the skip the connections succeeded through `wg0` with id 3.
- **A foreign route chain** marking router traffic into a table through `wanb` while the overlay is up: the output guard saw the overlay; the postrouting guard dropped the packets, and without it they left through `wanb` in plaintext. Because postrouting can only drop, local UDP got `EPERM` but local TCP waited for its timeout.

Hence the three hooks: `reject` in forward and, except for overlay connections, in output, for fast failure; `drop` in postrouting as the authoritative check on the final device. The first design, skipping every connection with a path value in output, left pinned router TCP without a reset and was dropped before the first run.

### K3 Protected states (G1)

With the filter intact, no packet of an unpoliced flow reached an uplink in any protected state, with an IPv4 and an IPv6 transport:

- **Overlay default usable**: router traffic bound to an uplink address (both families, also the temporary IPv6 address), the main-table /16 through a, on-link destinations of the router and of the LAN, and an unmarked query to the provider's resolver were rejected by the filter (counter deltas); the router's and the LAN's other traffic went through the tunnel, DNS included (the LAN resolved through the router's dnsmasq in both families with no DNS query on the providers).
- **Default present, peer dead** (the far end drops the transport): LAN and router flows failed inside the tunnel; long flows and stray packets on the uplinks: none.
- **Default withdrawn**: new LAN and router flows (TCP, unconnected UDP), the temporary-address source, bound traffic, the specific route and on-link destinations were rejected by the filter; stray packets: none. Inner flows across `wg-quick down`, long TCP and UDP with replies and one-way UDP from the LAN and the router in both families, reached no uplink and kept id 3.
- **Connections opened before the filter**: long flows pinned to the uplinks, TCP retrying, stopped reaching them as soon as the filter was installed; TCP got a reset and then `ECONNREFUSED` on every new attempt, UDP `EHOSTUNREACH` or `EACCES`. Toggled off and on twice with the flows running, nothing reached the uplinks while it was on; while it was off, the flows went back to their uplinks.
- **Forwarding off** (`manage_sysctls = false`, the host-mode emulation): the router's assertions held.

### K4 Exceptions and negative controls (G2)

Every listed exception worked, each through its own counter: replies of connections arriving on an uplink to the router and through a port forward left through the arrival uplink; probes stayed on their uplinks and the active set stayed whole; policy flows to b (UDP `balance`, TCP `block`) left through b with the label; a LAN query to the provider's resolver matching a policy towards a, and the router's query with a local-policy socket mark, reached the resolver on a; DHCP client packets (both families), a router solicitation and an MLD report reached the provider; IPv6 neighbour discovery after a neighbour flush; ICMP port-unreachable for inbound datagrams to a closed router port.

With uplink b failed and the overlay withdrawn, the `block` policy was rejected by routing (the filter's counters did not move) and the `balance` policy, which fell back to balancing through a, was rejected by the filter: its label names b. With a single label bit for any policy (`KS_LABEL=single`, the control), the same flows left through a in plaintext: the label has to name the uplink.

Negative controls, each absent on the providers and rejected by the output guard (its counter grew): unbound ICMP echo, mDNS multicast, an untracked (`notrack`) non-plumbing datagram; a reply forced through the wrong uplink by a foreign rule before PolyWAN's range was rejected too. An administrator's `drop` in another table still dropped a policy flow that the filter had excepted (both counters grew: the exceptions `return`, they do not accept). A foreign label bit set next to the policy's survived. A one-way UDP flow opened before a policy for its port existed kept its path (the tunnel) after the reload that added the policy and stayed unlabelled (a label counter on it stayed at zero), while a new flow under that policy was labelled and went to b; a labelled policy TCP connection kept running across a reload.

### K5 Errors, times and DNS (G3)

With `reject`, while the overlay was withdrawn: the router's TCP `connect` failed with `ECONNREFUSED` and its UDP `sendto` with `EPERM`, both in under a millisecond; the LAN's TCP got a reset (`ECONNREFUSED`, immediate); the LAN's unconnected UDP received an `icmpx admin-prohibited` (counted at the client, two of two) but the application timed out, since an unconnected socket does not report it; a connected UDP socket got `EHOSTUNREACH`. The LAN's queries to the router's dnsmasq were answered at once with `REFUSED` in both families (dnsmasq got `EPERM` on its upstream sends), and the router's `getaddrinfo` failed within 5 ms. With `drop` (the control): local UDP still failed with `EPERM` and dnsmasq still answered `REFUSED` at once, but TCP `connect` of the router and of the LAN waited for its timeout (3 s in the test), and the LAN's UDP got nothing. The exception is K2's foreign reroute: a packet moved onto an uplink by a foreign route chain is dropped in postrouting, so local TCP waits there too.

### K6 Bootstrap (G4)

- **wg-quick, IP endpoint, filter first**: PolyWAN, the overlay rules and the filter with no transport known, then `wg-quick up`. Before it, LAN and router flows were rejected and nothing stray reached the providers. With event-driven derivation the selector was in place 0.07–0.08 s after `up` started and the first handshake completed about 4–5 s after it (WireGuard records handshakes in whole seconds); the filter counted one more output rejection than the preceding checks account for, consistent with a first handshake initiation sent before the selector existed and retried 5 s later (a hypothesis, not traced). With the 10 s tick: about 10 s. Nothing stray in either case.
- **wg-quick without `FwMark`**: nothing was derived, no handshake, the LAN's flows failed and nothing reached the providers; protection was kept.
- **Tailscale, restart** (exit node, IP control URL): `Running` after 1.5–1.9 s, the LAN through the exit node after about 8.5 s; its control traffic passed through its transport exception (it carries the bypass mark).
- **Tailscale, cold start**: with an IP control URL and a fresh state directory, `tailscale up` succeeded in about 5 s under the filter. With a hostname control URL (`hs.s6.test`) it did not reach `Running` in 35 s (the one FAIL, both kernels): tailscaled resolves the control host through the system resolver without its bypass mark (a diagnostic chain before the guard recorded queries to 198.18.100.53, port 53, as the only unmarked attempts), the filter rejected them, no DNS or control packet reached the providers, and its fallback, Tailscale's bootstrap DNS over HTTPS to its public DERP servers, is unreachable in this topology. Without the filter the same start succeeded in 5 s. A restart with existing state fails too: enrolled with the hostname control URL before the filter (the LAN went through the exit node), then restarted under it, tailscaled was still in `NoState` after 32–33 s and no LAN flow went through in 64 s, on both kernels (round 4d, `t14-ks-lifecycle.decisions.txt`; three control packets reached the providers). The fallback against Tailscale's own control plane was not testable here.

### K7 Lifecycle (G5)

- **Crash and restart** (emulated 2.1 sequence: the filter and path tables kept throughout, the overlay rules removed for 2.0's restart and added back): with TCP flows established inside the tunnel (conntrack, asserted) and UDP flows running, nothing reached the uplinks and nothing stray reached the providers across the kill and the restart, and every flow was back in the tunnel afterwards.
- **Startup before the overlay exists**: covered by K6; nothing reached the uplinks.
- **Third-party deletion of rules**: deleting the overlay default (B + 580) or B + 203 with the tunnel up and dense flows (one packet every 20 ms per flow) put nothing on the uplinks (the filter, and the path guard, held); each rule was back with the same content in each family, asserted separately in round 4c: IPv4 15–23 ms and IPv6 30–42 ms after a timestamp taken before both deletions.
- **Third-party deletion of the filter**: deleted three times at different offsets under the same dense flows with the overlay withdrawn, the table was back after 0.09–0.11 s each time in round 4b and 0.08–0.12 s in round 4c; over an observation interval covering the deletion and the recovery, 54–66 packets (4b) and 40–70 packets (4c) of the flows left through the uplinks (about 500 packets per second were offered), and the cumulative count of TCP connections of the flows established through the uplinks grew by three to six per repetition (4b: 6, 12, 18; 4c: 6, 10, 16 on 6.1 and 6, 9, 13 on 7.1); the restored filter then reset them. With the 10 s tick it came back after 6.7 s and about 3,330 packets left. Event-driven repair bounds the window to the repair latency; it does not close it, so a third-party deletion is never covered by a zero-leak promise. In a diagnostic run, after such a window a packet capture on the provider showed a zero-payload RST from the uplink's address to the server of a connection the filter had reset. This is consistent with the server's retransmissions being picked up by conntrack's loose TCP tracking as new inbound connections and the router's RSTs leaving through the reply exception; that sequence was not traced.
- **Stop**: with `on_shutdown = "cleanup"` and the filter removed with everything else, the flows went out through a in plaintext as soon as PolyWAN's rules were gone (about 350 packets in 6 s); with the filter kept after cleanup, or with `on_shutdown = "keep"`, nothing reached the uplinks.
- **External firewall mode**: with the exported ruleset and the filter loaded by the administrator, the core assertions held; without the filter the LAN's flows went out balanced in plaintext, and the only thing a startup check can see is that the filter's table is missing.
- **Removal of an overlay** (its rules, lookup and assignment removed while `wg0` stays up): with TCP flows established inside the tunnel, the window that includes the removal still counted packets in the tunnel; in the settled window after it, nothing reached the tunnel or the uplinks, the connections kept id 3, and new LAN flows were rejected.
- **Unmanaged family**: with an IPv4-only configuration and global IPv6 addresses on the uplinks, the tested unpoliced IPv6 uplink traffic of the router and of the LAN was rejected by the filter (an `inet` table covers both families). In round 4d, the unmanaged family's plumbing passed (a router solicitation and a DHCPv6 client packet reached the provider), but connections arriving over IPv6 at the router timed out: PolyWAN assigns no path value in an unmanaged family, so their replies match no exception and the output guard rejected them.
- **Unmanaged egress**: traffic bound to `wanx`, an interface that is not an uplink, is outside the filter. A device-bound datagram was counted in the router's postrouting on `wanx`, following an on-link fallback route without a gateway, and not at the leak sink: no transmission is claimed. The address-bound one followed the overlay default.

### K8 The overlay as a path (G6)

- **Transitions, with and without the filter**: inner flows were assigned id 3 (long TCP and UDP with replies, and one-way UDP, from the LAN and the router, both families); when `wg-quick down` withdrew the overlay they reached no uplink and kept id 3 (no untranslated fallback: round 3's R4 `none` case is gone), and after `wg-quick up` all twelve were back in the tunnel. Packets in the tunnel can be retransmissions, so round 4c followed four TCP connections (LAN and router, both families) through a 6 s withdrawal and a 30 s recovery window, with and without the filter: every one received echoes after the restoration on the same connection; the baseline was sampled after `wg-quick up` and its 2 s settling wait, so reception was confirmed by 2.1–3.6 s after `up` began (an earlier first echo is not excluded). In the shorter 16 s flows of the other cases, one router IPv6 TCP connection in some runs (two of eight) received no echo before its flow ended about 5 s after `up`; the longer window shows those connections recover.
- **Inbound through the overlay**: connections opened from `wgsrv`'s non-tunnel address to the LAN, and to the router's uplink address (K2), were assigned id 3 and answered through `wg0`; a router server pushing data on such a connection put nothing on the uplinks after the overlay was withdrawn.
- **Two overlays**: with Tailscale's exit-node default alive, WireGuard's withdrawal left its inner flows (id 3) on no uplink and not in `tailscale0`, rejected rather than handed over, while new LAN and router flows went through the exit node; after `wg-quick up` the inner flows were back in `wg0`. With both defaults withdrawn, LAN and router flows were rejected and the tailnet kept working. A foreign low bit set on Tailscale's transport (counted where it was set and still on the packet at postrouting) kept it on the uplinks through Tailscale's own exception counter.
- **Faults with path assignment**: deleting the default landing or Tailscale's default escape nested Tailscale's transport in `wg0` (23–26 packets per window), as in R5; its conntrack entries carried 0, 1 and 2, never WireGuard's id, and after the repair the transport was back on the uplinks. Without the transport exclusion (the control) an entry carried id 3; the transport was back on the uplinks after the repair all the same, so the control did not reproduce a persistent nesting (not traced).
- **Split withdrawal**: when `tspeer` withdrew its subnet, the inner flows to it (id 4) reached no uplink and not `wg0`; new flows to the subnet went through WireGuard's default.

Pinning stays qualified as agreed: the main bypass and the overlay-specific bypasses precede B + 200 + id, so a main-table route or another overlay's specific route can still capture a pinned connection's destination (R7); "never handed to another overlay" holds for the default stage, which is what these cases exercise.

### K9 Gate

| Criterion | Result |
|---|---|
| G1 no unpoliced flow on an uplink in any protected state | met for the executed cases (K3) |
| G2 exceptions work, negative controls rejected, rejections attributed | met (K4); the label must name the uplink |
| G3 fast failure with `reject` | met for traffic routed by PolyWAN's layout (K5); traffic moved onto an uplink by a foreign output route chain is dropped, so local TCP waits (K2) |
| G4 bootstrap | met for wg-quick with an IP endpoint and for Tailscale with an IP control URL; **not met** for Tailscale with a hostname control URL when only the uplinks reach a resolver, cold or after a restart with existing state (K6) |
| G5 lifecycle | met in the emulated sequences, with event-driven repair: rules within 1 s, the filter table within 1 s with a leak window of the repair's length (K7); stopping with cleanup ends protection |
| G6 overlay as a path | met (K8, with round 4c's continuity case), pinning qualified as agreed |

The mechanism passes for WireGuard overlays and, with the K6 qualification, for Tailscale. Round 4 confirms the three hooks, a label bit per uplink, one transport set per selector mask and event-driven repair, and adds one change: the output guard skips connections whose path value is an overlay's (K2). Open for the decisions that follow: protected Tailscale-only configurations (the plan's outcome is to refuse them; the review recommends that for 2.1), the shutdown semantics, the unmanaged-family validation, the fast-failure contract for foreign route chains, and WireGuard's first-handshake delay. Not verifiable with fixed ids and the 2.0 emulation, left to the implementation's tests as release prerequisites: id allocation, persistence and exhaustion, configuration refusals, status wording, native export, atomic replacement and native repair.

## Round 5: gate tests before the 2.1 SPEC freezes

Round 5 runs the tests that the S6c decisions 1 and 3 left before the 2.1 configuration contract (SPEC WP1–WP3 as committed on 2026-10-20) freezes: a mixed WireGuard and Tailscale configuration cold-started under the kill switch, and the boundaries of the unmanaged family. The plan (version 2) was reviewed by two independent reviewers before the run; its outcome table was fixed before any result. Scripts: `r5lib.sh`, `r5derive.py`, `r5timeline.py`, `r5stamp.py`, `t15-gate-mixed.sh` (parts W and M), `t16-gate-unmanaged.sh` (part U). Final run at `b701334`, both kernels in parallel (`results/round5-linux-{6.1,7.1}/`); harness fixes after it at `20fda65` and a verification run of the proposed fixes (`results/round5v-linux-*`). The test VMs' root namespaces were identical before and after (private isolation check).

### V1 What is emulated

No daemon: PolyWAN 2.0 cannot install layout H. The rules of FR-ROUTE-3 as written (B = T = 1000, mask `0xff000000`), §4.7's mark lifecycle and the kill switch's three stages in one table `inet polywan`, restricted to the managed families and per uplink to the families it enables (`h5_install`, checked after installation against the rules it asked for). Overlays are derived event-driven by `r5derive.py` exactly as FR-ROUTE-7 states (WireGuard: the device's fwmark and the one table with routes through it; Tailscale: its bypass rule `fwmark 0x80000/0xff0000` and the table its rules look up), in FR-REC-2's order (escapes and the transport set element first, then pinned rule, bypass and default). Options for the controlled race (`--delay 1`, FR-ROUTE-7's bound) and the fix arms below. Tailscale 1.104.1 with its own nftables chains and 52xx rules, headscale 0.29.4 at `hs.s6.test:8080`, resolvable only through 198.18.100.53 (reached by the router only through the default stage); tspeer as exit node. Evidence per cell: a 0.2 s timeline (tailscaled's state, table 52's default, WireGuard's handshake, counters), conntrack events of the transports, `nft monitor trace` of router packets with marks outside PolyWAN's field (its timestamps are when the line was read: upper bounds), router-side counters of transports entering the other overlay, provider-side kinds with `badsrc`. Not emulated: status, events, refusals, repair, the daemon's derivation latency (the emulation derives in 13–25 ms after the triggering event).

### V2 Totals of the final run

| Script | Linux 7.1 | Linux 6.1 |
|---|---|---|
| `t15` part W (WireGuard's first handshake) | 51 / 0 | 51 / 0 |
| `t16` part U (unmanaged family) | 149 / 3 | 149 / 3 |
| `t15` part M (mixed overlays) | 547 / 26 | 543 / 30 |

**Every FAIL classified.** (i) **Harness classifier**, 16 per kernel: provider-side "stray" packets that were tailscaled's marked TCP 443 attempts to Tailscale's public DERP addresses (its bootstrap-DNS fallback while its resolver did not answer); the router-side set of unmarked original-direction packets after the stages was empty in every cell, so each was a marked transport, an exception of FR-KS-3 (they reached no destination: the lab has no way out). Fixed at `20fda65` (G-M1 now corroborates provider strays with the router's marked-transport tuples). (ii) **U2's family-restriction assertion**, 3 per kernel: it compared the wrong counts; its output (0 unrestricted and 1 IPv4-restricted assignment for `wanb`) is the correct state; fixed. (iii) **Findings**, the rest: F2 (G-M3a and the LAN checks of M5:tw:delay, M5:tw:early, M5:wt:early), F3 (M1-r2 on 7.1 and M5-tw-r2 on 6.1, enrolment). (iv) **Unavailable observations** (found in review): G-M3a returning `-` in 6.1 M4-tw-r1 (and in the verification run, 6.1 M4-tw-r3 and 7.1 M4-tw-r1) means the cell ended before derivation + 5 s; not counted either way. (v) **Invalid restart cells**: 6.1 M4-wt-r2 (and 7.1 M4-tw-r3 in arm E): tailscaled's state was not on disk after the emulated reboot ("profile not found"), so no restart conclusion; their preceding enrolment failed (`tailscale up` timed out) and stays **unresolved**, because the restart overwrote tailscaled's log. A precondition assertion was added; an enrolment failure should abort the cell with its evidence kept. End-of-cell conntrack listings select by port only (`ct_paths`): M1-v6-r1's "51820 … 3:1" is a DNS query with an ephemeral source port 51820, not a transport; the report uses conntrack events and router counters instead.

### V3 Part W: WireGuard's first handshake under the filter (S6c decision 6)

Both kernels, three repetitions each. With the kill switch first and `PersistentKeepalive = 1`, derivation completed 55–93 ms after `wg-quick up` and the first handshake 5.0–5.5 s after it; exactly one WireGuard packet was rejected by the output stage before derivation, then attempts reached the uplinks. Without `PersistentKeepalive` and an inner ping as the stimulus: the same (5.3 s, one rejection). **Confirmed: the first initiation leaves at link-up, before the table exists (wg-quick brings the device up before adding routes), is rejected, and WireGuard retries after `REKEY_TIMEOUT`.** Fix arm (c) (publish the transport as soon as the fwmark is valid, address notifications watched) did not remove it: still one rejection and 5.3–5.5 s; wg-quick's commands between `wg setconf` and link-up are faster than the emulated reaction. With wg-quick up before layout H and the kill switch: the established session continued on the uplinks, no rejection.

### V4 Part U: the unmanaged family (S6c decision 3)

One run per cell and kernel; all gate criteria met on both kernels. U1 (IPv4-only configuration, global IPv6 absent, added, removed): no PolyWAN IPv6 rule in any phase; router IPv6 (unbound, bound to the new address, bound to `wana`'s device), forwarded IPv6 and the IPv6 policy flow blocked with nothing on the providers; new inbound IPv6 to the new addresses and through the port forward never completed; rejections in the output stage (router) and the forward stage (LAN); the long IPv4 connection and the IPv4 policy flow uninterrupted (450/450, largest gap 0.2 s). U2 (IPv6 on uplink a only, a global address appearing on `wanb`): IPv6 through the overlay and on a unaffected, nothing IPv6 on b, no IPv6 rule or assignment for b, new inbound IPv6 to `wanb`'s address never completed. U3 (link-local-only uplinks, the LAN on a delegated prefix): without the kill switch the LAN's IPv6 reached the internet natively through a; with it, forwarded IPv6 was rejected by the forward stage, router IPv6 by the output stage, inbound to the LAN host never completed — **while no global address existed on any uplink**, so FR-KS-6's trigger as written stays silent (H-U3 confirmed). U4a and U4b (FR-REC-9's handoff step by step under continuous traffic, with FR-DISC-6's LAN source and without global addresses on the uplinks, and with global addresses, the reload the SPEC rejects): no IPv6 packet left directly at any step apart from the connections that existed before (counted apart); the IPv4 connection and policy flow uninterrupted; the IPv6 connection pinned to `wg0` was reset when its family's rules went (expected); the inbound IPv6 connection carrying path 1 kept being answered through a. The labelled IPv6 policy connection behaved differently: with SNAT (U4a) it continued through a, routed by main, with a gap equal to the interval between the table replacement and the removal of the final guard (6.8 s in the emulation, milliseconds natively); with masquerade (U4b) its conntrack entry was replaced by a new unlabelled one during the handoff (mechanism not traced) and the kill switch rejected it (EACCES). So FR-KS-6's "connections authorised before the family stopped being managed keep their authorisation" holds only while main routes them through the authorised uplink and their entry survives. Nothing left in clear in either case.

### V5 Part M: mixed WireGuard and Tailscale

**Bootstrap (G-M2): met.** In every valid cell with WireGuard up, tailscaled's queries for `hs.s6.test` reached the resolver from 198.18.4.2, i.e. through `wg0`, and Tailscale reached `Running`: fresh enrolment 4.8–5.4 s after tailscaled's start (WireGuard first), 4.6–12.2 s after WireGuard's handshake (Tailscale first, 15 s blocked before), 0.8–19.6 s after the handshake on restarts with state; the router reached tspeer 6–15 s later; the LAN used the first usable overlay in declaration order (through the exit node with D-tw). The control M2c (no WireGuard) never reached `Running` in 60 s, its resolver queries rejected. After a clean stop table 52 had no default before `Running` in every restart cell: M3's deadlock branch did not arise. WireGuard's IPv6 outer transport (M1:v6) behaved like IPv4.

**F1, transient (H-M2):** whenever WireGuard starts beside a usable Tailscale exit node (M5), its first initiation enters `tailscale0` (one packet, before derivation, every repetition, both kernels and declaration orders); the handshake then completes through the uplinks at the 5 s retry; no growth afterwards. Without a usable other overlay the same packet is rejected (V3).

**F2, persistent nesting (H-M1):** whenever tailscaled starts while WireGuard is usable (M4 every repetition on both kernels and both declaration orders, M1 once), its first marked connections, the Noise control connection to headscale among them, leave within the 13–25 ms between tailscaled installing its rules and the emulated derivation, take the default stage into `wg0` and are assigned `wg0`'s path for their lifetime (31–44 packets of Tailscale's transport inside `wg0`; with D-tw the nested control connection still grew after derivation; with D-wt the growth criterion passed although the conntrack events show UDP 41641 entries with `wg0`'s path (M4:wt:delay, both kernels; found in review): the acceptance oracle must be the conntrack events, not a counter's growth). In 7.1 M4-tw-r1 tailscaled's first marked SYN followed its rules by about 6 ms, so the race is structural at any daemon latency. The trace shows the SYNs leaving through `wg0` with tailscaled's mark `0x80000` and the postrouting assignment of `wg0`'s path. Consequence measured in M5:tw:delay (both kernels, 3/3): Tailscale's connections pinned into `wg0` at enrolment broke when WireGuard restarted, and the LAN lost the exit node (all flows timed out 20 s later). With the derivation delayed to 1 s the race is certain.

**F3, a rejected first control dial:** in 2 of about 100 bootstrap cells (and 1 of 6 in a rerun with captures), tailscaled's first Noise dial to `hs.s6.test:8080` was refused locally: the trace shows tailscaled's marked SYNs leaving through `wana` and rejected by the output stage. The derivation had installed the escape rules (which send the transport to the uplinks) a few milliseconds before the transport's element in the kill switch's set; FR-REC-2 does not fix that order. tailscaled 1.104.1 then switched to "forcing port 443 dial due to recent noise dial" and, headscale serving only 8080, never registered (pcap: `/key` fetched every few seconds, every register attempt refused or reset by headscale's closed 443).

**MTU:** without an explicit `MTU`, wg-quick fails to start beside a usable exit node (its MTU lookup is unmarked and goes into `tailscale0`: 1200, IPv6 disabled on `wg0`, `ip -6 route add` fails), reproduced in M5:tw:nomtu on both kernels; FR-ROUTE-7's documented case is wider than its wording.

### V6 Fix arms and verification

| Arm | What | Result |
|---|---|---|
| (b′) | a router-originated packet with any mark bit outside PolyWAN's field is never routed into an overlay (a rule pair before the bypass stage and before the default stage; the overlay lookups move behind it) and never assigned an overlay's path (`fib saddr type local meta mark & 0x00ffffff != 0 return` before the overlay assignments) | final run: M5:tw:b, M5:wt:b, M4:wt:delay+b, 3/3 each, both kernels: zero transport packets ever entered the other overlay, no FAIL |
| (c) | the WireGuard transport published as soon as its fwmark is valid | no effect: the first initiation still crossed (M5) or was rejected (W1); does not touch Tailscale |
| E | the transport's set element before its escape rules (the reverse on removal) | verification run: M1 6/6 without F3 on both kernels (not a proof that every bootstrap race is gone: the unresolved enrolment failures of (v) above); F2 unchanged (M4:tw, M5:tw:delay fail as before; one leftover packet in 7.1 M5-wt-r2) |
| E + (b′) | both | verification run, both kernels: M1 ×6, M2, M4:tw, M4:wt:delay, M5:tw:delay, M5:wt ×3: **0 FAIL**, zero nesting |

**The first control dial rejected on purpose** (results review): E + (b′) with the derivation delayed 1 s, so that tailscaled's first marked dials are rejected by the kill switch before the element exists (25–42 output rejections per cell), headscale on plain 8080 and on 443 with TLS (a lab CA, `HS_TLS=1`): `Running` 6.0–6.9 s after tailscaled's start in 20 of 20 cells (5 per port and kernel), no stuck fallback (`results/round5p-linux-*`, revision `7c90358`). F3's stickiness needs the boundary to fall between a successful key fetch and a failed Noise dial, which E removes for marked connections; an unmarked key fetch through another overlay followed by a marked Noise dial before derivation remains conceivable and was not observed.

**FR-REC-9's order** (results review, both reviewers, the same mechanism: between the table replacement and the removal of the family's lookups, pinned IPv6 connections lose restoration and are routed into `wg0`, the first usable overlay; masquerade's output-interface check then kills the entry (CT9), SNAT loses replies; an INV-2 violation inside the handoff): with the family's default-stage and overlay lookups removed before the table replacement (`U4_ORDER=early`, both kernels, `results/round5u-linux-*`), U4b's masqueraded policy connection survived (253/300, the gap being the emulation's interval until the final guard went) and U4a's as before; no FAIL. The native gap was not measured.

### V7 Gate

| Criterion | Result |
|---|---|
| G-M1 no unauthorised direct egress | met in every cell (router-side corroboration; V2 (i)) |
| G-M2 Tailscale bootstraps through WireGuard | met, except F3 (fixed by E, also with a forced rejection of the first dial) and the unresolved enrolment failures of two invalid cells |
| G-M3a no persistent nesting | **not met under the SPEC as written** (F2); met with (b′) |
| G-M3b transient | one WireGuard initiation through the other overlay (F1); zero with (b′) |
| G-U1, G-U2, G-U3 | met on both kernels |
| H-U3 | confirmed |

Consequences, as named SPEC diffs for the reviewers and the owner: "mixed bootstrap" (FR-CFG-16, FR-KS-11: tailscaled's unmarked connections that reach the default stage take the first usable overlay, which provides its resolver when that overlay reaches one; for the tested versions; FR-KS-11 also states that its marked bootstrap-DNS, DERP and STUN attempts leave the uplinks directly as transport); "foreign marks skip the overlay stages" (arm (b′), FR-ROUTE-3 renumbered so that 16 overlays still fit, FR-ROUTE-8, §4.7, INV-1/INV-4 wording and FR-ROUTE-9's effect; its compatibility cost stated without a prevalence claim: configured classification marks such as dnsmasq `--conntrack`, Squid `tcp_outgoing_mark`, HAProxy `set-mark`, systemd `SocketMark=`; a built-in, best-effort detection of router sockets carrying foreign marks); "element before escape" (FR-REC-2, as a dependency on the element's successful installation, the reverse on loss; FR-KS-5's status after derivation: "transport authorised, waiting for the handshake retry"); "handoff order" (FR-REC-9: the family's default-stage and overlay lookups before the table replacement); "unmanaged trigger" (FR-KS-6, FR-KS-9, AS-45(a)); the FR-KS-6 wording of retained authorisations; "wg-quick MTU warning" (owner: PolyWAN warns by itself) with FR-ROUTE-7's sentence widened (NetworkManager profiles checked before the warning's scope is written; 1420 is not universal); AS-64/AS-69 cases (first marked packets, forced derivation delay, E's partial failures, shared selectors, WireGuard restarted after Tailscale's enrolment, ordinary foreign-marked local traffic with the kill switch on and off); limits entries (tailscaled's port-443 fallback after a refused Noise dial, version-dependent; the mixed bootstrap for the tested versions). The results were reviewed.

## Consequences

By item, for discussion; nothing here is decided.

- **BL-29 is confirmed**, and larger than expected: WQ1 (traffic silently unencrypted), WQ2 and WQ3 (silent outage and refused restarts), WQ4 (any `wg-quick down` breaks LAN forwarding for up to a reconciliation interval), WQ5, TS1–TS4. TS4 is the Tailscale counterpart of WQ1. These are compatibility defects of the combination, not violations of SPEC's invariants as stated (they apply only to traffic that reaches PolyWAN's rules). The owner decided not to release a 2.0.x: the fix goes into 2.1.
- **Built-in overlays** (2.1, from round 2): PolyWAN installs the two overlay rules of O1 for each declared overlay, owns them (cleanup, repair, reload) and preserves INV-1 to INV-6 for everything else; wg-quick needs two lines, Tailscale none once the mask is out of its byte. Round 3 gives candidate mechanisms: escape rules for several overlays (R5), a guard-class kill switch prototyped for one WireGuard overlay (R4), derivation of marks and tables from the interface name (R6). Open design points: policies versus overlay, P or F2 (R3), best decided with BL-3's strategies; the kill switch's exemptions (on-link destinations without breaking FR-FW-5, specific main-table routes, bound router traffic through BL-5's local policies), its behaviour with policies and with several transports; the contract for connections that exist when an overlay appears or disappears, including the untranslated fallback of inner LAN connections without a kill switch, and for drain and an empty active set (BL-25); the default `fwmark_mask` for new installations; the INV-1, INV-2 and INV-5 exceptions for the overlay's specific routes; transport-mark compatibility between declared overlays; ownership and repair of the overlay rules, testable only with the implementation.
- **Detection** (2.1), best effort and diagnostic only: inspect the selectors, actions and target tables of foreign rules in both families, not their priorities (W1's rules are at 32764/32765): an exact-mark `not fwmark` rule whose table holds a default route (wg-quick), Tailscale's bypass mark inside PolyWAN's field, a table holding routes that PolyWAN's rules make unreachable (table 52), whole-mark writes in foreign chains (TS5); at start, in online `check-config`, and again on rule changes and reconciliation. INV-7 keeps its promise and gains a deployment precondition: foreign rules and chains must preserve the mark fields and routing decisions the invariants rely on.
- **SPEC questions**: whether FR-COEX-4's response suits a remover that loops until the rule is gone (WQ4: immediate repairs prolong the loop, then the rule stays missing for up to `reconcile_interval`; a repair after a short quiet period is one option, to define and test); whether PolyWAN should own a rule at or below B so that rules added without a priority (`fib_default_rule_pref`) land outside its range (a design experiment: it fixes neither WQ2's exact mark nor WQ4 nor TS5); FR-FW-6 to cover equal-priority order and re-registration, and whole-mark writers. A deeper option for 2.1: PolyWAN support for a full-tunnel overlay (a rule slot before the tunnel's lookup for PolyWAN's pinned, inbound and source-bound traffic), since INV-5 cannot be preserved by a foreign rule placed before PolyWAN's range alone.
- **BL-25**: RW1's IPv4 transport stuck on a failed uplink is a concrete, common instance of the stuck-UDP-flow problem, to include in S9. Round 3 adds data: with the uplink failing upstream and its link up, WireGuard's IPv4 transport later reappeared on the other uplink with a new source, and Tailscale's recovered after two lost flows (R3); connections opened before an overlay appears, inner connections that fell back to the uplinks, and inner connections under drain or an empty active set need the same kind of reset (R4, R7).
- **Documentation**: a dual-stack wg-quick full tunnel whose endpoint is reached through a Tailscale exit node needs `MTU` set in the wg-quick file (R5); in the tested split-tunnel configuration, connections arriving on an uplink from inside the tunnel's prefixes were not answered (R7).
- **S6b** keeps the remaining coexistence items (NetworkManager VPNs, OpenVPN, Docker and Podman) and the host-mode view of the same tools.
- **Round 4 (S6c)**: the kill-switch filter and the overlay as a path meet the gate for WireGuard overlays and, qualified, for Tailscale (K9). For the SPEC and the decisions that follow: the filter runs in forward, output (skipping connections pinned to an overlay) and postrouting (K2), labels name the uplink (K4), transport selectors keep their own masks, repair is event-driven and a third-party deletion of the filter is not covered by a zero-leak promise (K7); still open are protected Tailscale-only configurations (K6), the shutdown semantics (K7), the validation for an unmanaged family (K7), the fast-failure contract for foreign route chains (K2) and WireGuard's first-handshake delay (K6). INV-1, INV-7, FR-FW-4, FR-FW-5 and FR-SEL-3 need the amendments listed with the decision.
- **Round 5 (gate tests before the 2.1 SPEC freezes)**: the unmanaged-family boundaries hold on both kernels; a mixed WireGuard and Tailscale configuration bootstraps Tailscale through WireGuard, but two transport races need SPEC changes before the freeze (V5 F2, F3; fixed together by arms E and (b′), V6), and FR-KS-6 needs a wider trigger and narrower wording (V4).
