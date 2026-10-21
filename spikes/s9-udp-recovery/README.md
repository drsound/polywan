# S9 — Recovery of UDP flows stuck on a failed uplink

Spike S9 of the 2.1 plan, for BL-25: whether PolyWAN can delete the conntrack entries of forwarded UDP flows pinned to a silently failed uplink, so that their next packet is classified again and leaves through a healthy one, without touching anything it must not. The design under test is the provenance design of the BL-3 draft, §9 version 7 (conntrack labels recording, at classification, the allowed members M, the recovery bit R and the fall-through bit F; the deletion predicate of §9.4; the explicit reset of §9.9), with the configuration shape agreed in S9's plan version 2: one key, `[routing] udp_recovery = true` by default, no per-policy key, a fixed 15 s trigger delay. Like S1, S2, S7 and S8a, the spike installs PolyWAN's rules by script in network namespaces; no PolyWAN daemon runs. A standalone tool, `s9ct`, does what the daemon's deleter would do over raw ctnetlink.

Two rounds. The first full run (9366bcc, in the git history with its report at 4386b32) passed every check; the review of that report (15 findings, triaged) found claims beyond the assertions, weak fixtures (the offload arm without retirement, the packet accounting, the natural stale-id control), harness gaps (ICMP tuples in `s9ct`, an unenforced routing read-back, unchecked dump completion) and coverage to state. This report describes the second round, after those fixes. The verification review of round 2: S9 supports the recommendation with the declared reductions; its wording corrections are applied, and no further run was needed.

## Result in one paragraph

The mechanism works as designed, on both kernels and families: 386 checks on 6.1 and 395 on 7.1 in the final run, no failure, nothing received by the leak sink in any group. **The problem is real** (q2): a WireGuard client pinned to a silently failed uplink stays dead for as long as its keepalives refresh the entry (observed for 137 s, past the 120 s stream timeout), with the failed uplink's path value throughout. An address removal ends it through masquerade's own cleanup for IPv4, but not reliably for IPv6: an IPv6 packet sent between the removal and the routing change creates a new entry pinned to the uplink without an address, masqueraded to another interface's address, and it stays stuck until the deleter, triggered by the loss of readiness, removes it. **Recovery** (q3): deleting the entry at failure + 17 s + 15 s gives the next packet a new entry on the healthy uplink with its masquerade address. Authenticated tunnel traffic returns 9–195 ms after the deletion's acknowledgement (both families with NAT). At 1 000 pps, none of the packets generated after the acknowledgement reached the failed provider, and every packet generated in the window both captures share was seen at the healthy one. **Provenance** (q5): every row of the decision table behaves as §9.4 predicts on both kernels, every fixture's labels are exactly what §9.2 compiles, and policies edited or deleted while their entries survive, a total outage followed by a partial recovery, and `forget-uplink`'s clearing (ICMP entries included) behave as designed. **Controls** (q6): no deletion of inbound, port-forwarded, hairpin, router-originated, TCP, helper-managed or expected entries, of entries older than the label rules, or of anything when every path is unhealthy. The `dnat` and `expected` tests each keep an entry that carries R. A late reply from the dead uplink does not disturb the recovered flow. Offloaded entries in active use on the fast path are deleted with a retirement and without one (routes unchanged, asserted), and the recreated flows are offloaded again on the new uplink. **Reset** (q7): exactly the eight candidates of its fixture, none of the nine non-candidates, and every recreated entry labelled, on its uplink, with its external port. **Cost** (q8): one mark-filtered dump over 272 150 entries took 0.12 s, and 10 005 deletions in batches of 256 took 0.15 s. Saved records with a wrong `CTA_ID` and records of entries recreated with a new id are refused, the recreated entries intact (20 of 20). **The overlay transport moves by itself** (q4, OV23): WireGuard's handshake timer clears its cached source and the next lookup takes balancing on a new tuple. The first inner reply came 15.1–15.5 s after the failure with continuous traffic, and as long after the resumption when only keepalives ran, on both kernels and families, for the router's own traffic and for a LAN host's forwarded traffic alike. Deleting the transport's entry changes nothing in any arm, so OV23 needs no exception to "never local traffic". **VoIP** (q9): without the SIP helper, media returns in both directions 10 ms after the deletion's acknowledgement, and the registrar's binding moves at the phone's next REGISTER. With the helper attached, the session is excluded by design and nothing recovers while the failure lasts.

## Environment

| Environment | Distribution | Kernel | nftables | iproute2 | Other software |
|---|---|---|---|---|---|
| minimum | Debian 12 | 6.1.0-53 (Debian 6.1.187-1) | 1.0.6 | 6.1.0 | conntrack-tools 1.4.7, tcpdump 4.99.3, wireguard-tools 1.0.20210914, Python 3.11 |
| latest | Debian 13 with trixie-backports | 7.1.13 | 1.1.7 | 6.15.0 | conntrack-tools 1.4.8, tcpdump 4.99.5, wireguard-tools 1.0.20210914, Python 3.13 |

WireGuard is the in-kernel implementation on both. `s9ct` is built once on the latest machine as a static musl binary (Rust edition 2024, `netlink-sys` 0.9.0, the daemon's pinned version) and runs unchanged on both. Both kernels are past 6.1.32, so offloaded entries are deletable on both; the refusal below 6.1.32 (`EBUSY`, §9.6) is source-verified and not run. 6.18 is not in the matrix: by the source reading of the provenance design, the label, ctnetlink and identity functions S9 relies on are the same in 6.18.57 and 7.1, and S8a covered 6.18's flowtable. That is an inference from shared implementations. The two tested endpoints agree on every check, so no targeted 6.18 run was added.

## Method

The namespace topology of S1, S2 and S8a (`spikes/lib/netns.sh`): a router with uplinks a, b and c (ids 1, 2, 3), a LAN client namespace holding the client hosts `10.1.0.X` and `fd00:1::X`, and three providers. An internet namespace answers on `198.18.100.0/24` and `2001:db8:100::/64` (UDP echo on port 5009, WireGuard peers, a minimal SIP server), and a leak sink sits behind the operating system's default route. `s9lib.sh` builds on S8a's emulation (`s8lib.sh`: layout H, the 2.0 mark lifecycle, masquerade, a port forwarding, balancing over a and b, `fwmark_mask 0xff000000`) and adds:

- seven selections with their `last_resort` and eight policies by client source address (hosts 11–18), plus the unmatched hosts 2 and 10: `[["a", "b"]]` `"default"`, `[["a"], ["b"]]` `"block"`, `[["a"], ["c"]]` with `"default"`, `"block"` and `"ready"`, `uplink = "a"` with `"balance"` and `"block"`, `[["a"], ["b"]]` `"default"`; the selection rules at B + 400 + slot;
- the label rules of §9.2 in their own table (`inet s9lab`, prerouting priority −149, after the mark lifecycle's classification at −150, never an equal priority), compiled per policy in declaration order: a UDP rule setting M, R and, when the policy falls through, F, then a general rule setting M, each ending in `return`. After the policies, a UDP rule sets F and R for unmatched connections. One `ct label set` statement per bit; q1 shows that both accepted forms work;
- a setup assertion before any traffic: the selection rules, the number of label rules and the policy marks, read back from `ip rule` and `nft list`. The labels themselves are checked per flow in q5's fixtures;
- **silent failure** of path p: a forward-drop table in provider p's namespace. The uplink stays up, its address and gateway stay, and the provider still answers neighbour discovery;
- **health emulation**: the health state (healthy per family, ready, drained) as id lists. `apply_health` fills the path tables (a route only for ready uplinks), every selection table (the first tier with a healthy member; `"ready"` falls back to ready members) and balancing (`all_down_policy = "ready"`). `verify_routes` reads every path table, selection table and balancing back and compares their devices with the state. H4/H6 and D4/D6 come from the same state (D = 0 with the kill switch active and the overlay down) and are passed to the deleter, which `recover` runs only when the read-back matches (otherwise `REFUSED`).

`s9ct` (Rust, `#![forbid(unsafe_code)]`, raw ctnetlink over `netlink-sys`) uses one socket for dumps and another for mutations. A dump is one `AF_UNSPEC` request filtered in the kernel by mark and mask; the tool checks the sequence numbers and the final status, and an interrupted dump (`NLM_F_DUMP_INTR`) makes `recover` and `reset` report `INCOMPLETE` and makes `clear-member` refuse. §9.4's predicate runs in user space: UDP, default zone, path value, R, no destination NAT, no helper, not expected, and M ∩ H ≠ ∅ or F and D for the entry's family, with a reason printed for every kept entry. Deletion goes by original tuple and `CTA_ID`, one request per entry with an ACK, in batches, with an optional pause FIFO between batches; targeted deletion of saved records (`--wrong-id` for the stale-id control) uses the same path. Label writes are 16-byte masked updates, with raw attributes for q1's negative controls. The reset of §9.9 takes explicit inputs (local host addresses, downlink routes, the NAT map, the recovery and rules-ready guards), and `clear-member` implements `forget-uplink`, restarting a full enumeration after an interruption. Tuples carry ports, or type, code and identifier for ICMP and ICMPv6. Spike simplification: the whole dump is read before the first deletion; a daemon would delete while streaming, keeping the time between the dump and each deletion short.

Clients: LAN WireGuard tunnels (kernel WireGuard, `PersistentKeepalive = 25`, the peer in the internet namespace, outer IPv4 and IPv6) with inner pings every 0.2 s, plus a keepalive-only variant; UDP echo flows with fixed source ports and sequence-numbered payloads (`s9udp.py`), captured at the customer side of the providers for the packet accounting (`s9trace.py`: decoding errors are fatal, and the accounting covers every packet generated in a window both captures share); the router's own WireGuard overlay with inner traffic from the router and from a LAN host (q4); a minimal SIP phone and server (q9). UDP timeouts are the kernel defaults, set explicitly: 30 s, stream 120 s. Each check prints PASS, FAIL or OBS; observations are recorded, not asserted. Every group starts from a new topology and ends with the leak sink's count.

Limits of the emulation, stated:

- Health detection itself (S5's subject) and the daemon's scheduler are not tested. The trigger delay is a `sleep`. The scheduler's cancellation is represented by two cases: the deleter's pause barrier (a stop between batches leaves the remaining entries untouched) and the read-back guard (a routing mismatch refuses the deleter). The causes that would trigger them (p recovering, recovery turned off, the replacement disappearing) are not run, and neither is coalescing.
- The kill switch is represented by its effect on D, not by S6c's guard. The TCP authorisation that would survive enabling it later is shown by the M bits on TCP entries, not by a guard admitting them.
- The overlay is a plain WireGuard interface with S6a's escapes. The 2.1 overlay as a path with its own id and a default-overlay table is not emulated (q4).

These remain implementation obligations, not completed integration tests.

## Files

| File | Purpose |
|---|---|
| `s9lib.sh` | selections, policies, label rules, setup assertion, silent failure, emulated health and read-back, the guarded deleter call, flows, WireGuard clients, captures, teardown (over `../s8-flow-offload/s8lib.sh`) |
| `s9ct/` | the deleter, label writer, reset and `clear-member` over raw ctnetlink (header of `src/main.rs`) |
| `s9udp.py` | UDP echo server and clients with logs, a capture decoder, the minimal SIP server (registrar, callee, symmetric media) and phone |
| `s9trace.py` | where a flow's identifiable packets went around a deletion (captures at both providers) |
| `t1-labels.sh` | q1: label semantics, negative controls, the labels extension |
| `t2-stuck.sh` | q2: reproduce the stuck tunnels; the address-removal control and its IPv6 window |
| `t3-recovery.sh` | q3: recovery with the deleter, timing, packet accounting at 1 000 pps |
| `t4-transport.sh` | q4: the router's overlay transport, routing change alone against routing change plus deletion |
| `t5-provenance.sh` | q5: the decision table, exact labels, lifetime, total outage, TCP labels, pause barrier, read-back guard, `clear-member`, a dropped first packet |
| `t6-controls.sh` | q6: zero-deletion controls, predicate controls, late reply, INV-1, offload with and without a retirement |
| `t7-reset.sh` | q7: the explicit reset's candidates, exclusions, guards and recreations |
| `t8-races.sh` | q8: stale ids; scale (`SCALE=1`) |
| `t9-voip.sh` | q9: one VoIP scenario, without and with the SIP helper |
| `run.sh` | runs the scripts in sequence, one output file each |
| `REVISION` | the commit and SHA-256 of the executed files; each output's first header lines repeat them |
| `results/linux-{6.1,7.1}/` | raw outputs of the final run at d3c6e46 on each kernel (t8's scale part and t9 on 7.1 only), except `t2-stuck.txt`, rerun on both at e997ae2 (only `t2-stuck.sh` changed, q2). Also on 7.1, `t9-voip-reg10.txt`: a development run at 8b4b484 with a 10 s REGISTER interval (q9; times measured from the deleter's start) |

## Q1 Labels and the extension (`t1-labels.sh`, 22/0 on each kernel)

In fresh namespaces with loopback UDP, so that no other rule holds the labels reference.

- **Text forms**: nft 1.0.6 and 1.1.7 both accept several `ct label set` statements in one rule and the `64 | 65` form, and both refuse `64,65` and `{ 64, 65 }`. Either accepted form sets both bits.
- **OR semantics**: a foreign rule's bit 5 and PolyWAN's bits 64 and 65 coexist, and repeated writes change nothing. A 16-byte masked ctnetlink update sets or clears one bit and keeps every other bit.
- **Negative controls**, as §9.3 reads the kernel: data outside the mask is accepted and toggles the bit; a 12-byte masked update is accepted and clears bits 96–127; an unmasked update replaces all 128 bits. So PolyWAN's write rule (16-byte data and mask, no data outside the mask) is necessary, not cosmetic.
- **The extension**: an entry created before any label rule has none (a masked update fails with `ENOSPC`, an nft set on it is a silent no-op), and an entry created after a set rule has it. After an atomic replacement of the label table, new entries still get it and older ones stay updatable: the reference survives the replacement. After the table's removal (`cleanup`), new entries have none and surviving entries keep their bits. With `on_shutdown = "keep"` the table stays, so nothing changes and no separate case was run.
- **The reference**: a match-only rule takes the reference on 7.1 and not on 6.1, as the source reading said. Entries get the extension only while some label user holds the reference. PolyWAN's own guarantee comes from a set rule, which §9.2's compilation always installs.

## Q2 Reproduction (`t2-stuck.sh`, 25/0 on each kernel)

Five WireGuard clients pinned to a: unmatched (outer IPv4 and IPv6, masqueraded), under `[["a"], ["b"]]` (both families, masqueraded), and IPv6 without NAT from a prefix the internet routes back through a. Then a silent failure of a, and at +17 s the routing of the healthy-set change (a out of the healthy selections and balancing; its path table stays while it is ready). Every tunnel stayed dead for the 137 s observed, sampled every 10 s. Each entry was `ASSURED`, its stream timeout refreshed to 119–120 s by the keepalives, its path value a throughout. The routing change does nothing for them, because the conntrack field restores the path in prerouting before any lookup.

**Control: a's address removed** instead, with the routing a removal produces applied 1 s later (standing for the daemon's reaction to the address loss), and no deleter. Masquerade's own cleanup deletes the masqueraded entries, and both IPv4 tunnels answer again on b (first reply 0.05–1.23 s after the removal), without the deleter. IPv6 behaves differently. A packet sent in the second before the routing change creates a new entry. While the tunnel's selection still holds a (always for `[["a"], ["b"]]`; for the unmatched tunnel when the balancing hash of its tuple chooses a, which happened on 6.1 and not on 7.1), that entry is pinned to a and masqueraded to another interface's global address: here the router's LAN address `2001:db8:1::1`, catalogue CT10's behaviour. The provider routes the replies to that address back, but once the routing change removes a's path table, the path guard rejects the tunnel's packets, and the tunnel stays dead. The deleter, run after the nominal 15 s delay as the readiness-loss trigger would run it, deleted these entries (3 on 6.1, 2 on 7.1, the no-NAT tunnel included), and both masqueraded IPv6 tunnels then answered on b. With the routing applied right after the removal (about 0.6 s of `ip route` calls), the window caught no tunnel in the first full run (9366bcc). In the full run at d3c6e46 it caught IPv6 tunnels on both kernels; that output was replaced by the rerun and is not kept, so its counts are a development observation, and its FAILs led to this case. The 1 s is a deliberate reproduction condition, not a claim about the daemon's reaction time. The IPv6 tunnel without NAT stays on a until the deleter; what happens to it after a deletion is q3's case (no reply on b: its source belongs to a's provider), not recorded here.

## Q3 Recovery (`t3-recovery.sh`, 34/0 on each kernel)

The same tunnels with the deleter at +32 s (the 17 s detection bound plus the 15 s trigger delay), plus one keepalive-only tunnel and two UDP flows at 1 000 pps under `[["a", "b"]]`. Timing in parts:

| Part | 6.1 | 7.1 |
|---|---|---|
| imposed: detection bound + trigger delay | 17 s + 15 s | 17 s + 15 s |
| routing application (the script's `ip route` calls, not a daemon's) | 0.653 s | 0.621 s |
| deleter call, of which the harness's route read-back is almost all | 0.438 s | 0.437 s |
| `s9ct` itself: dump of 8 entries, 8 deletions | 5.9 ms, 0.3 ms | 5.8 ms, 0.3 ms |
| first authenticated inner packet after the deletion's acknowledgement, per tunnel | 0.009–0.153 s | 0.059–0.195 s |

Every deletion was acknowledged, and every new entry is on b with b's masquerade address. BL-25's budget of 42 s (32 s imposed plus 10 s) is met with about 8.7 s to spare, after the harness's own routing and read-back costs. The keepalive-only tunnel is deleted too, and the server sees its endpoint at b's address once it sends again; its latency from the next send opportunity was not measured. IPv6 without NAT is deleted (R set, b healthy) and gets a new entry on b, but no reply: in this fixture its source belongs to a's provider, which is §9.7's documented case. A prefix accepted and routed by both providers would behave differently, and is not tested. Under 1 000 pps, per flow and family:

- packets generated after the acknowledgement: 13 806–16 871, none of them seen at provider a;
- every one of the 12 116–12 229 generated in the window both captures cover was seen at b (`missing=0`);
- the old capture held about 34 000 packets before the acknowledgement, the last captured 0–1 ms before it; the first new packet reached b 0–1 ms after it;
- no in-flight packet reached a after the acknowledgement.

## Q4 The overlay transport (`t4-transport.sh`, 48/0 on each kernel)

A WireGuard overlay on the router, its transport established on a, with a's address and source rule kept; S6a's goto layout lets the transport mark escape the overlay lookups to B + 120 and B + 595. Inner traffic: pings from the router and from a LAN host (10.1.0.10, forwarded into the overlay; the peer accepts and routes the LAN prefix). A silent failure of a, the routing change scheduled at +17 s (completed at +17.6–17.7 s), and in the delete arm the deletion of the transport's entry at +32 s, identified by its tuple. Two traffic patterns: continuous inner traffic, and keepalives only with inner traffic resumed at +40 s. Both families, both arms. All times are wall-clock offsets from the failure. Each run checks, at the failure itself, that the server sees a's address. Each run also asserts that inner traffic recovered (router and LAN host); the times are observations.

| Cell (first inner reply, router / LAN host) | 6.1 | 7.1 |
|---|---|---|
| IPv4, routing only, continuous | 15.43 / 15.43 s after the failure | 15.37 / 15.39 s |
| IPv4, routing + deletion, continuous | 15.41 / 15.40 s | 15.34 / 15.32 s |
| IPv6, routing only, continuous | 15.38 / 15.39 s | 15.54 / 15.54 s |
| IPv6, routing + deletion, continuous | 15.37 / 15.37 s | 15.12 / 15.11 s |
| IPv4, routing only, keepalives | 15.52 / 15.51 s after the resumption | 15.32 / 15.31 s |
| IPv4, routing + deletion, keepalives | 15.30 / 15.30 s | 15.12 / 15.31 s |
| IPv6, routing only, keepalives | 15.10 / 15.12 s | 15.32 / 15.32 s |
| IPv6, routing + deletion, keepalives | 15.51 / 15.51 s | 15.32 / 15.32 s |

Observed: with continuous traffic, the transport answered on a new tuple through b about 15 s after the failure; with keepalives only, it stayed on a until data was sent, and answered about 15 s after the resumption. In every arm, the deletion at +32 s made no difference. With continuous traffic the transport had already moved; with keepalives, the next keepalive recreated an entry on a, the cached source still being a's.

The mechanism is inferred from the WireGuard source (`timers.c`, both kernels), not traced. Data sent without a reply arms the new-handshake timer, which fires 10 s plus 5 s later; it clears the cached endpoint source and sends a handshake initiation. Without a source, the initiation's route lookup misses a's source rule and takes balancing. In these runs the move came before the routing change completed at +17.6 s, when balancing still held a and b: each new tuple hashed to b. An earlier run (9366bcc, before the wall-clock timeline) recorded one cell at 17.50 s (7.1, IPv4, routing only), without the timing needed to explain it. So about 15 s is the first opportunity WireGuard gives, observed here. It is not a bound independent of when balancing stops offering the failed path. The keepalive arm moves only once data is sent, because keepalives do not arm the timer.

One observation from the first full run: in one of 16 cells, the transport had moved to b before the failure, while a and b were both healthy and balanced. A handshake event chose b; the cause was not established. The precondition at the failure, now checked in every run, guards against that. The router's own WireGuard transport is not sticky to one uplink while several are healthy: a handshake retry can move it, a harmless roam of the encrypted transport.

Consequence: OV23's transport needs no deletion. BL-25's "never local traffic" stays absolute, and the conditional local-UDP exception in §9.4's transport paragraph is dropped. Reduction, stated: the overlay is not emulated as a 2.1 path with its own id and default-overlay table. The transport's movement does not depend on where the inner traffic comes from (the router's and the LAN host's traffic recovered together), and a transport move does not touch inner entries.

## Q5 Provenance (`t5-provenance.sh`, 153/0 on each kernel)

One UDP flow per client (unmatched host 2 and policy hosts 11–18), both families, all pinned to a before a fails silently. Then, per group, a health state, the routing, the read-back and the deleter for path a. Every fixture first checks each UDP flow's labels against the bits §9.2 compiles for its policy (10 fixtures, 18 flows each). The expected outcome per flow and family was written in the script before the run: `d:P` (deleted, the new entry on path P) or `k` (kept, same conntrack id). Every cell matched on both kernels.

| Group | Health after a fails | Deleted (new path) | Kept |
|---|---|---|---|
| A | b, c healthy | unmatched, `[[a, b]]`, `[[a], [b]]` block, `[[a], [b]]` default, uplink a balance (b); every `[[a], [c]]` (c) | uplink a block |
| B | b healthy, c down | unmatched, `[[a, b]]`, `[[a], [b]]` both, `[[a], [c]]` default (b, through the default stage), uplink a balance (b) | `[[a], [c]]` block and ready, uplink a block |
| C | b healthy but drained, c down | none: a drained b counts in neither H nor D, and balancing has no other path | every flow |
| D | b healthy for IPv4 only, c down | as B, IPv4 only | every IPv6 flow; IPv4 as B |
| E | b, c healthy, kill switch on with the overlay down (D = 0) | every row that succeeds through M ∩ H: `[[a, b]]`, `[[a], [b]]` both, every `[[a], [c]]` | unmatched and uplink a balance (F and D only), uplink a block |
| F | lifetime: `[[a, b]]` edited to `[[a]]` ready, `[[a], [c]]` block edited to `[[a], [b]]` block, `[[a], [b]]` default deleted; b healthy | the old `[[a, b]]` entry (back on a: reclassified `[[a]]` ready, whose table holds a); the deleted policy's entry (b, now unmatched) | the old `[[a], [c]]` block entry (its bits have no healthy member; the new policy would move it) |
| G | total outage: a and b failed, c healthy | `[[a], [c]]` rows (c) | unmatched, `[[a, b]]`, `[[a], [b]]`, uplink a (no healthy member, and D = 0: balancing has no healthy path) |
| G, then b recovers while a stays failed | re-evaluation | unmatched, `[[a, b]]`, `[[a], [b]]` both, uplink a balance (b) | uplink a block (still on a) |

The deleter's counts match the table; in group A, for example, 16 entries were deleted, 2 kept without a replacement, and 4 TCP entries kept as not UDP.

- **TCP**: the TCP connections of policy hosts 11 and 12, in both families, carry exactly their M bits (no R, no F), so enabling the kill switch later finds them authorised.
- **Pause barrier**: with batches of 4, a stop after the first batch leaves the other entries on a untouched.
- **Read-back guard**: a selection route removed behind the script's back makes the deleter refuse (`REFUSED`), and no entry is deleted.
- **`clear-member 2`**: stopped after 3 updates (a simulated crash after a complete dump; no kill during the dump), then run again, it completes. Afterwards no entry keeps bit 66 (member b), ICMP and ICMPv6 entries of a policy host included, which keep their member a. A host 19 entry carrying a foreign bit 5 keeps it, together with R and F.
- **Dropped first packet**: a flow whose first packet is dropped in forward leaves no entry. The retry's entry carries R and F, as an unmatched flow should.

## Q6 Controls and offload (`t6-controls.sh`, 63/0 on each kernel)

Fixtures, each precondition asserted before the failure:

- inbound UDP through the port forwarding, both families (on a, destination NAT, no labels);
- inbound IPv6 without NAT to the client (on a, no labels);
- TCP from a policy host;
- UDP from the router itself, both families (on a, no labels);
- a DNAT hairpin from the LAN to a's address, both families (destination NAT, no uplink path);
- a SIP call with the helper attached by explicit assignment: the master entry carries `helper=sip` and labels M, R, F; its expected media entry has `IPS_EXPECTED` and a master tuple, and gets R and F from an extra rule;
- a LAN flow to an internet address with destination NAT, both families (on a, R and F, `dnat=1`);
- flows created before the label rules (no labels);
- a destination with a main-table route through a (INV-1).

Then a fails, with b and c healthy. The deleter kept every control and gave its reason. Inbound flows and flows older than the rules are `no-labels`, TCP is `not-udp`, the SIP master `helper`, the SIP media `expected` and the LAN flows with destination NAT `dnat`; the last two carry R, so only their own test keeps them. The hairpin was never a candidate. The deleter deleted the ordinary flow in both families and the INV-1 flow. As §9.4 documents, the INV-1 flow comes back on a through the main-table route and is deleted again at the next evaluation. With every path unhealthy (`all_down_policy = "ready"`), nothing is deleted.

**Late reply.** After the recovery, a datagram spoofed from the peer to the old masquerade tuple, arriving on a once a heals, creates a separate inbound entry pinned to a. The client's new entry on b keeps its id, its path and its traffic (replies in the following 2 s).

**Offload** uses S8a's (S) flowtable over every device, with a forward-chain counter: offloaded packets skip the forward hook, so a counter that stays still shows the fast path.

- **Arm R**: the stuck flows are offloaded on a, with both directions on the fast path, before the failure. The health transition's retirement (`ft_recreate`) leaves them on the slow path, where no reply re-admits them, and the deleter removes them.
- **Arm N**: a is first drained, which takes it out of every selection and of balancing while its path table stays. PolyWAN retires at its own change, and the still-pinned flows are admitted again on a with both directions on the fast path. Then a fails: no route changes (the routing tables before and after compared), and nothing is retired. The deleter removes the flows while they are offloaded and their original direction is still on the fast path towards the failed a.

In both arms and both families, the deletion is acknowledged. No packet generated after the acknowledgement reaches provider a (187–197 generated after it per flow, no in-flight packet), and every packet generated in the shared window (115–160 per flow) reaches b. The first new packet reaches b 0–19 ms after the acknowledgement. The recreated flows are on b and offloaded again.

## Q7 The explicit reset (`t7-reset.sh`, 38/0 on each kernel)

Candidates, created before the label rules or carrying only a foreign label: an unmatched host and a policy host, both families; a host with only the foreign bit 5, both families; a client in a prefix routed behind a LAN router (`10.5.0.0/24` and `fd00:5::/64`, via a LAN host).

Non-candidates:

- masqueraded UDP from the router's LAN address, through a foreign masquerade rule; it carries `IPS_SRC_NAT`, so only the local-address test excludes it;
- the router's own IPv6 LAN source;
- a DNAT hairpin;
- inbound port forwarding;
- inbound IPv6 without NAT;
- entries labelled while recovery was off (M but no R).

The guards refuse with recovery off and without the label rules. The dry run lists exactly the 8 candidates, with every exclusion counted (`dnat=1 has-provenance=4 local-source=2 not-downlink-source=1 not-uplink-path=1`), and the reset deletes them. Each of the eight recreated entries is checked. It is on a with its classification unchanged, and it carries exactly the labels of a new connection: R and F for unmatched hosts, M with R and F for the policy host, and the foreign bit 5 again for host 19, set anew by the foreign rule, which is still installed (the deletion does not carry old labels over). It keeps its external port, in this collision-free fixture.

Harness note: the first development run gave 2 candidates instead of 8. The local-address file held `10.1.0.1/24` (`ip -o addr` prints prefixes), and the tool treated the whole LAN as local. The daemon must pass host addresses, not their prefixes.

## Q8 Races and scale (`t8-races.sh`; stale ids 3/0 on each kernel, scale 1/0 on 7.1)

**Stale ids.**

- Saved records whose `CTA_ID` is deliberately wrong are refused with `ENOENT`, and the entries stay.
- Natural recreation, 20 rounds at 20 pps: each round deletes an entry between the dump and the deletion, asserts that the flow's next packet recreated the same tuple with a new id, then sends the saved record. Every time the record was refused with `ENOENT`, and the recreated entry stayed with its new id. No id was reused (the residual of §9.6 stays documented, not observed).

**Scale** (7.1). `nf_conntrack_max` 600 000, 262 144 buckets. The population: 262 144 one-packet flows on b (8 source hosts × 32 768 ports, one destination per source, because masquerade to one address allows one entry per port and destination) plus about 10 000 on a, 272 150 entries in all, counts asserted. With a failed:

| Population | `s9ct` dump (kernel-filtered to the entries on a) | `s9ct` deletions (batches of 256) |
|---|---|---|
| 272 150 entries, 10 005 on a | 0.123 s | 10 005 in 0.154 s |
| 10 000 entries, all on a | 0.053 s | 10 000 in 0.181 s |

The filter bounds what the dump returns, not what the kernel walks: the unrelated quarter-million entries cost about 70 ms of dump time. No dump was interrupted. The wall-clock and CPU figures in the output (0.67 s and 0.63 s wall) include the harness's route read-back before the deleter (the `ip` processes of `verify_routes`); without it, at 9366bcc, the same call took 0.28 s wall, 0.11 s user and 0.17 s system CPU. Harness note: the first scale run used one destination for every source; masquerade then could not allocate more than about 64 000 tuples and the count fell short, which the script now asserts.

## Q9 VoIP (`t9-voip.sh`, 8/0 on 7.1)

A phone on the LAN (unmatched host 2) registers every 60 s, the REGISTER interval being stated as the fixture's, and holds one call. The server answers REGISTER and INVITE and records each REGISTER's source: the binding an incoming call would be sent to. It sends symmetric RTP-like datagrams (50 pps) to the source it last received media from. The run: a silent failure of a, the routing at +17 s, the deleter at +32 s. Times are measured from the last deletion's acknowledgement, or from the deleter's start when nothing was deleted.

The plan named `sipp`. A minimal SIP phone and server (`s9udp.py`) were used instead, because what is measured is conntrack and NAT behaviour with fixed ports; the SIP helper's parsing of the INVITE's SDP worked, as the expected media entry shows. Not tested: a real phone's SIP stack, a complete dialog, an incoming call attempt, and far ends that do not follow the media source.

| | Without the helper | With the helper (explicit assignment) |
|---|---|---|
| Entries on a before the failure | signalling and media, both with R and F | signalling with `helper=sip` and R, F; media as an expected connection without labels |
| Deleter | the media entry deleted; the signalling entry had already expired (no traffic for 30 s with a 60 s interval) | both kept (`helper`, `no-labels`) |
| During the failure | no media in either direction | the same |
| Outbound media at the server | +0.01 s, from b's address | none while the failure lasted |
| Inbound media at the phone | +0.01 s | none |
| REGISTER answered, the registrar's binding | at the next REGISTER, +23.4 s, from b's address | none |

The development run at 8b4b484 with a 10 s interval (`t9-voip-reg10.txt`, times from the deleter's start) shows the other case for signalling. Refreshed every 10 s, the signalling entry stays on a and is deleted together with the media (2 deletions); the next REGISTER is answered 9.9 s after the deleter's start, and media returns at +0.03–0.04 s.

Observed, then: recovery restores the media flows at once in both directions, given a far end that follows the media source. The registrar's binding, which incoming calls would use, moves at the phone's next REGISTER, as after any NAT binding change: within one interval, which the phone chooses. A phone that also sends NAT keepalives (CRLF or OPTIONS every 15–30 s) keeps its signalling entry alive, and stuck, through a failure; recovery then frees it, as in the 10 s run. With the SIP helper attached, §9.7's exclusion holds as designed, and the session stays dead until the failure ends or the phone gives up.

## Against the decision criteria

The criteria were fixed in the plan before the runs.

| Criterion | Result |
|---|---|
| Zero deletions in every control | Held on both kernels for every control: inbound and port-forwarded UDP, IPv6 inbound without NAT, TCP, router-originated UDP, the DNAT hairpin, LAN flows with destination NAT, the SIP master and its expected media, entries older than the label rules, every path unhealthy, no allowed alternative (q5's kept rows, q6), and the reset's non-candidates (q7) |
| The policy-specific alternative respected | Every row of the decision table on both kernels and families: `last_resort` variants, drain, family-specific health, the kill switch's effect on D, edits while entries survive, and re-evaluation after a total outage (q5) |
| Bounded work | One kernel-filtered dump per failed path, and deletions in batches with a working stop between them; 10 005 deletions among 272 150 entries took 0.28 s of the tool's time (q8) |
| Recovery within the stated deadline (17 s + 15 s + 10 s) | Inner traffic within 0.009–0.195 s of the deletion's acknowledgement, about 33.3 s after the failure including the harness's routing and read-back (q3); VoIP media within 0.01 s (q9) |
| A label reservation simple enough to explain | Bits 63–127 are PolyWAN's and 0–62 stay untouched; foreign bits survive every write, and the write rule fits in one sentence (q1, q5's `clear-member`) |

Verdict: passes. Every check of the final run passed on both kernels. The one control whose expectation was wrong (q2's IPv6 address removal) is now a finding: the deleter covers it. The plan's expected outcome holds, and the report recommends BL-25 as §9 describes, on by default for forwarded UDP. q4 removes the overlay-transport exception, and q9 supports the default-on decision for the media of the common call case. The reductions stated in Method, q4, q9 and Open points remain implementation obligations.

## Consequences

- **BL-25.** Recovery as the provenance design describes it (§9.2's labels, §9.4's decision, §9.6's enumeration, §9.9's reset), on by default for forwarded UDP with `[routing] udp_recovery`, behaves as specified on both kernels. The implementation can follow the design without changes, except the transport exception below. The recovery evaluation starts only after the routing update has succeeded and reads back, as the harness's guard does before invoking the deleter; cancellation and state checks between batches remain the daemon's.
- **Address loss (BL-25's text, the CT10 entry).** BL-25 says that "when the interface disappears or loses its address, MASQUERADE already deletes the affected entries, so the strong case is the silent upstream failure". Masquerade's cleanup removes the old entries in both families, and in this fixture the IPv4 tunnels recovered with it alone; for IPv6 the cleanup does not prevent new entries created between the address loss and PolyWAN's routing change, which stay pinned to the uplink, masqueraded to another interface's global address, and only recovery, triggered by the loss of readiness, frees them (q2). The documentation of `udp_recovery = false` must say that, with recovery off, such IPv6 flows can stay stuck after an uplink loses its address. CT10's entry gains the consequence (a stuck flow, not only a wrong source address) and its remedy (recovery).
- **OV23 (overlay transport).** No deletion is needed: WireGuard moves its own transport at its next handshake opportunity, about 15 s after the first unanswered data in these runs (q4). In §9.4, the transport paragraph's conditional exception is replaced by this finding, and BL-25's "never local traffic" stays absolute. OV23's catalogue entry changes from "deletion, conditional on S9" to "documented: the transport moves by WireGuard's timers; inner flows recover when it does".
- **Write rule (INV-7).** q1 confirms that a short or unmasked ctnetlink label update destroys other software's bits, and that data outside the mask toggles them. The 16-byte data-and-mask rule of §9.3 is required.
- **Labels extension.** Confirmed: entries created while no label user holds the reference never acquire the extension, so recovery never touches them, and the reset of §9.9 converts them (q1, q6, q7). On 6.1 only a set rule takes the reference (q1).
- **Tuples and inputs.** The deleter and `forget-uplink` must encode every protocol's tuple, ICMP and ICMPv6 included, because protocol-unspecified policies label ICMP entries too (q5). The reset takes the router's interface addresses as host addresses (q7).
- **Offload (BL-8).** Recovery and offload are compatible from 6.1.32. Offloaded entries in active use on the fast path are deleted with or without a retirement, and the recreated flows are admitted again on the new uplink (q6).
- **Documentation (§9.7), confirmed.** IPv6 from a provider-specific prefix without NAT is deleted but does not recover (q2, q3). The INV-1 case returns to the failed path and is deleted again at each evaluation (q6). SIP with an attached helper is excluded and does not recover (q9). After a recovery, a phone's registrar binding moves at its next REGISTER (q9).

## Open points

- **SIP with the helper attached: decided by the owner (2026-10-19).** Helper-managed sessions and their expected connections stay excluded (§9.7), and a phone whose session `nf_conntrack_sip` tracks stays unreachable while the line is silently failed (q9). With the helper, every SIP message refreshes the signalling entry to `sip_timeout` (3600 s by default), so such a session can stay stuck for up to an hour after the phone stops. The kernel no longer assigns helpers automatically, so this takes an explicit `ct helper` rule. The exclusion is documented with the advice to leave the SIP helper off, and `check-config` and `polywan status` warn when a SIP helper assignment applies to forwarded traffic. Including these flows (the master and its expected children as one group) was not chosen: the ongoing call would still fail, because the far end sends media to the address the helper wrote into the SDP.
- **A real phone and a real far end.** The fixture establishes recovery when the far end follows the new media source. Real-PBX interoperability remains implementation validation (a `sipp` scenario can take part in it; what decides is the endpoint behaviour exercised); these results support, but do not guarantee, application recovery. A deletion also replaces the NAT binding, which can matter when the original uplink returns, and a probe false positive deletes flows that still worked; both are the accepted cost of the default, not a reason for more machinery.
- Not tested:
  - health detection and the daemon's scheduler (the trigger delay, cancellation by its causes, coalescing), beyond their effects through the pause barrier and the read-back guard;
  - S6c's kill-switch guard itself (only its effect on D);
  - the 2.1 overlay as a path (q4);
  - kernels below 6.1.32 (refusal source-verified) and 6.18 (inference from shared implementations);
  - IPsec NAT-T;
  - conntrack zones other than the default;
  - the labels extension's memory (16 bytes per entry by construction; no allocator measurement);
  - an interruption of `clear-member` during its dump;
  - the keepalive-only tunnel's latency from its next send opportunity;
  - deletion while streaming the dump (the tool buffers it).
