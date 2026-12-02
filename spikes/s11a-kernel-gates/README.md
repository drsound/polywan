# S11a — Kernel gates for the flow offload engine

Kernel tests that gate session 11a of package 11 (flow offload) before its code is written. The design of package 11 ports shape (S) of S8a and S8b into PolyWAN's own table with fixed object names, retires accelerated connections with one transaction that replaces the offload objects (`Change::Retire`), and removes the offload at a stop or by `polywan remove-offload` with a four-statement prepared script. Four claims of that design rest on kernel and nftables behaviour; each is a gate, run on the minimum and the latest supported environments. Like S8a, no PolyWAN daemon runs: `kg.py` installs the rules by script in network namespaces.

## Result in one paragraph

Every gate passes on both kernels, 63 of 63 checks on each (cases 1–4), and case 5 16 of 16. **Retirement** (`Change::Retire`, case 1): 400 transactions per kernel, each replacing every offload object while about 300 short TCP and 300 short UDP connections per second kept recording evidence and entering the flowtable, half of them carrying a foreign drop in the same `nft -f`: every transaction succeeded (median 36 ms on 7.1, 51 ms on 6.1), the rest of the table (mark chain, kill-switch-like chain, named sets with their elements, failure counters) and the offload objects' structure came back identical, no evidence element written before a commit survived it, accelerated probes left the fast path after every commit and were never admitted again while the foreign drop blocked their replies, and the controls (the same transaction keeping the sets) showed that the detector sees a re-admission. **Prepared removal** (case 2): the four statements succeed with live accelerated traffic and leave nothing that admits, records evidence or accelerates, while traffic keeps flowing; run again, on a table without offload objects, or with no table, the whole transaction fails with `ENOENT` and changes nothing. **Helper refusal** (case 3): FTP and TFTP connections with their helper pass every admission rule and reach `flow add` about 97 times per second, and the kernel never offloads them; plain connections on the same path are offloaded. **Priority 2147483647** (case 4): accepted and listed back by nft 1.0.6 and 1.1.7, round trip included, and offload works with it; foreign ingress chains at priority 0 see accelerated packets; a foreign ingress chain at exactly 2147483647 runs before or after the flowtable according to which was registered last, so its order flips at every retirement. No kernel warning in `dmesg` in any case. Besides the gates, a harness defect led to a finding (case 5): on kernels before 6.14, when `nf_conntrack_udp_timeout_stream` is at or below `nf_flowtable_udp_timeout` (not the defaults), every retirement ends the conntrack entries of accelerated UDP connections.

## Environment

| Environment | Distribution | Kernel | nftables | conntrack-tools | Python |
|---|---|---|---|---|---|
| minimum | Debian 12 | 6.1.0-54 (Debian 6.1.190) | 1.0.6 | 1.4.7 | 3.11.2 |
| latest | Debian 13 with trixie-backports | 7.1.13 | 1.1.7 | 1.4.8 | 3.13.5 |

Both are virtual machines with generic distribution kernels (not cloud flavours). 6.1.190 is past every 6.1.y fix the package's kernel floor names (6.1.56), so the pre-6.1.36 `EBUSY` of the retirement transaction is not reachable here; below the floor PolyWAN never installs the offload objects.

## Method

Three namespaces: a router `kg-r` with a downlink `dn0` (veth to the client namespace `kg-c`, 10.10.1.0/24, fd10:1::/64) and an uplink `up0` (veth to the server namespace `kg-s`, 10.10.2.0/24, fd10:2::/64); IPv4 and IPv6 forwarding, no NAT. Router conntrack timeouts are shortened (TIME_WAIT and CLOSE 2 s, UDP 3 s and 10 s) so that the connection churn keeps the conntrack table small.

Table `inet polywan` holds, in this order:

- **the rest of the table**, which a retirement must keep: a prerouting chain `mark_pre` (priority −150) that writes the path value `0x100` in the path field `0xff00` of new connections from the downlink, a kill-switch-like forward chain `ks_forward` (priority 0) dropping downlink sources outside the named interval sets `ks_local4` (two elements) and `ks_local6` (one element), and the sixteen named failure counters `ofl_f_<o|r>_<slot>_<4|6><tcp|udp>` (outside `Retire`, as the design keeps them);
- **the offload objects** of design D2 with its fixed names: the flowtable `ofl_ft` (`hook ingress priority 2147483647`, devices `dn0` and `up0`, `counter`); the admission base chain `ofl_admit` (forward, priority 2147483647: `ct state established ct direction original meta l4proto { tcp, udp } ct zone 0 iifname vmap { … }`), the per-slot chains `ofl_a_<n>` (`oifname vmap`), the pair chains `ofl_a_<n>_<m>` (per family and protocol: path value, original evidence of the input interface keyed by `oif`, reply evidence of the output interface keyed by `iif`, `jump ofl_add`), `ofl_add` with the only `flow add @ofl_ft`; the evidence base chain `ofl_evidence` (postrouting, priority 2147483647, dispatch by `iifname vmap`), the per-slot chains `ofl_e_<n>` (dispatch by family, protocol and direction) and the leaf chains `ofl_e_<n>_<4|6><tcp|udp><o|r>` (`meta l4proto P update @set { key } return`, then `counter name ofl_f_…`; the protocol match is there for nft 1.0.6, see the findings); sixteen evidence sets `ofl_<o|r>_<n>_<4|6><tcp|udp>` (`type ipv4_addr . ipv4_addr . inet_service . inet_service . iface_index` or the IPv6 form, `flags dynamic,timeout; timeout 30s; size 16384`). Slots: `dn0` is 0, `up0` is 1 (the sorted eligible ends).

`python3 kg.py text` prints the generated table, the retirement and the removal. Traffic (`kg.py` roles):

- **probes**: four long-lived flows from the client to the server's port 7000 with fixed source ports (UDP and TCP, both families; 32 bytes every 10 ms, echoed);
- **load** (case 1 and 2): short connections to port 6000 at 300 TCP and 300 UDP connections per second, split over both families (TCP: connect, two exchanges, close; UDP: a new socket, three exchanges), plus eight long-lived paced flows. Every short connection records evidence and most are admitted, so evidence insertion and flowtable additions and teardowns run continuously;
- **helper flows** (case 3): TCP to port 2121 and UDP to port 6969, both families, with an FTP and a TFTP conntrack helper assigned by `ct helper set` from a separate table.

Acceleration is proven as in S8a: the conntrack entry's `[OFFLOAD]` flag (queried per flow in the router namespace, by family, protocol and ports) together with a per-flow counter in a test forward chain (`inet kgtest`, counters only) that stops increasing. Every case compares `dmesg` before and after for warnings, `BUG`, call traces and similar splats.

## Cases and results

Results per environment: `results/min-6.1/log.txt` and `results/cur-7.1/log.txt` (cases 1–4), `results/*-case5/log.txt` (case 5), `results/*-case6/log.txt` (case 6). PASS lines are asserted checks, OBS lines recorded observations.

### Case 1 — `Change::Retire` under concurrent evidence insertion

The design's retirement (D4) as one `nft -f`: `flush chain` of the 25 offload chains, `delete chain` of each, `delete set` of the 16 evidence sets, `delete flowtable`, then the flowtable, the sets and the chains with their rules again (12 746 bytes). Rounds alternate: A appends to the same transaction a foreign change `add rule inet foreign filt ct direction reply meta l4proto { tcp, udp } th sport 7000 counter drop` (a forward chain of another table, priority 0), B appends `flush chain inet foreign filt`. Before every transaction one sentinel element is added to each evidence set from user space; the load (above) runs throughout.

The A rounds reproduce S8b's G0 argument inside PolyWAN's real shape: once the drop is in force, the probes' replies cannot reach the evidence chain, so a probe admitted again after the commit could only have been admitted from evidence written before it. The probes must be accelerated before each A round and keep their original conntrack entries (same `id`) throughout, so that the check is about the same connections. A conntrack id can survive a deletion and re-creation at the same address with the same tuple (it hashes both), so the id check is supporting evidence; with the default timeouts the source (case 5) leaves the entries 90 s after a retirement, refreshed by the probes every 10 ms.

| Check, per transaction | 6.1.190 / 1.0.6 | 7.1.13 / 1.1.7 |
|---|---|---|
| transactions, all succeeded (no `EBUSY`, `ENOENT`, `EEXIST`) | 400 / 400 | 400 / 400 |
| transaction time, median / max | 51 / 82 ms | 36 / 62 ms |
| kept objects identical (JSON listing without handles, counter values and elements) | 400 | 400 |
| offload objects re-created with the same structure; listing order unchanged | 400; 400 | 400; 400 |
| sentinel elements gone (sets replaced, not left) | 400 | 400 |
| evidence elements in the listing taken right after the commit (inserted since), min / median / max | 65 / 90 / 132 | 20 / 70 / 110 |
| A: probes off the fast path (OFFLOAD cleared) | 200 / 200 | 200 / 200 |
| A: no probe admitted again during 0.4 s with the drop in force; drop counter growing | 200 / 200 | 200 / 200 |
| B: probes admitted again (drop removed) | 200 / 200 | 200 / 200 |
| probes' conntrack entries never replaced | yes | yes |
| controls (3): the same transaction keeping the sets lets the probes be admitted again despite the drop, sentinels kept | 3 / 3 | 3 / 3 |
| quiescent: a retirement with no traffic leaves every evidence set at 0 elements | yes | yes |
| short connections (TCP / UDP) completed, failures | 861 810 / 861 809, 0 | 442 292 / 442 292, 0 |

The elements present right after each commit show that the dataplane was inserting into the new sets within milliseconds of the commit, so insertion was concurrent with every transaction. The time a probe takes to be admitted again in B rounds (seconds on 6.1) is the TCP probe's retransmission backoff after its replies were dropped plus the slower conntrack polling on a table of about 70 000 entries, not a kernel delay.

### Case 2 — the four-statement prepared removal

`flush chain inet polywan ofl_admit; flush chain inet polywan ofl_add; flush chain inet polywan ofl_evidence; delete flowtable inet polywan ofl_ft` as one `nft -f`.

- **(a) objects present, live accelerated traffic** (both kernels): exit 0 (50 ms on 6.1, 84 ms on 7.1); the flowtable is gone (`nft -j list flowtables` empty); `ofl_admit`, `ofl_add`, `ofl_evidence` have no rules; the rest of the table is unchanged; the four probes leave the fast path within 70 ms and none is admitted again over 2 s; the evidence count does not grow (5 178 → 5 178 on 6.1, 5 128 → 5 128 on 7.1) and a UDP connection started after the removal gets no element; probes keep receiving every reply and short connections keep completing. Left behind, unreferenced: `ofl_a_<n>` (dispatch to the pair chains), the pair chains `ofl_a_<n>_<m>` (lookups in the evidence sets and `jump ofl_add`, now empty), `ofl_e_<n>` and the leaf chains (set updates and the failure counters), the 16 sets with their elements until they time out, the 16 counters. Nothing outside the flushed base chains jumps into them, so they are inert until the next start's replacement removes them (FR-OFL-9's clarification).
- **(a2) the same script again** (flowtable absent, chains present): exit 1, `Error: Could not process rule: No such file or directory` on `delete flowtable inet polywan ofl_ft`; the transaction is atomic, nothing changed.
- **(b) table `inet polywan` without offload objects**: exit 1, `No such file or directory` reported on all four statements; table unchanged.
- **(c) no table**: exit 1, the same error on all four statements (the table position marked); nothing created.

Hence `remove-offload` must establish the flowtable's absence first (D10, a review finding): with the flowtable absent the script always fails. `nft -j list flowtables` lists `{"flowtable": {"family": "inet", "name": "ofl_ft", "table": "polywan", …, "prio": 2147483647, …}}` while it exists and only the `metainfo` object after the removal (exit 0 both times); `nft list flowtable inet polywan ofl_ft` exits 1 with `No such file or directory` once it is gone.

### Case 3 — helper refusal

A separate table assigns conntrack helpers to new connections (`ct helper ftp-std { type "ftp" protocol tcp; }` for TCP port 2121, `ct helper tftp-std { type "tftp" protocol udp; }` for UDP port 6969); four helper flows (TCP and UDP, both families) run beside the four plain probes on the same path. For this case only, `ofl_add` carries per-flow counters before `flow add` (packets that passed every admission rule).

| | 6.1.190 | 7.1.13 |
|---|---|---|
| helper flows: `helper=ftp` / `helper=tftp` in conntrack, both evidences present, packets reaching `flow add` in 3 s, OFFLOAD | yes, 291 each, never | yes, 290 each, never |
| helper flows on the slow path (test forward counter, 3 s) | +290 each | +290 each |
| plain flows: OFFLOAD, slow-path and `flow add` counters in 3 s | yes, +0, +0 | yes, +0, +0 |

The kernel's check, identical in both versions (`net/netfilter/nft_flow_offload.c`, line 355 in 6.1.190, line 98 in 7.1.13, in `nft_flow_offload_eval`):

```c
	if (nf_ct_ext_exist(ct, NF_CT_EXT_HELPER) ||
	    ct->status & (IPS_SEQ_ADJUST | IPS_NAT_CLASH))
		goto out;
```

It tests the helper extension, not `nfct_help(ct)`, and also refuses connections whose sequence numbers are adjusted (NAT helpers) or that lost a NAT clash. PolyWAN needs no rule of its own for helpers.

### Case 4 — flowtable at priority 2147483647 on the ingress hook

| | 6.1.190 / 1.0.6 | 7.1.13 / 1.1.7 |
|---|---|---|
| accepted; `nft list` shows `hook ingress priority 2147483647`; JSON `prio` | yes; yes; 2147483647 | yes; yes; 2147483647 |
| the table's own listing loads back with the same priority | yes | yes |
| probes OFFLOAD, per-flow forward counters +0 over 1.5 s | yes, +0 | yes, +0 |
| foreign `netdev` / `inet` ingress chain at priority 0 on `dn0`: sees the accelerated packets | yes, about 147 per probe in 1.5 s, both | yes, both |
| foreign `netdev` / `inet` ingress chain at 2147483647 on `dn0`: accepted | yes, both | yes, both |
| … created after the flowtable / after a retirement re-created the flowtable / re-created after the flowtable | sees them / sees nothing / sees them | the same |

At equal priority the most recently registered hook runs first (`nf_hook_entries_grow` in `net/netfilter/core.c` inserts a new hook before the first existing one whose priority is not lower: line 142 in 6.1.190, 147 in 7.1.13). A foreign chain at exactly 2147483647 therefore sees accelerated packets only until PolyWAN's next retirement, which re-registers the flowtable after it. This is why FR-OFL-7 counts ingress chains "at or after the flowtable's priority": with the flowtable at 2147483647 that means exactly that priority, and the order there is not stable. The same insertion rule governs PolyWAN's admission and evidence chains at 2147483647 on the forward and postrouting hooks (inferred from the same function, not run here): a foreign base chain at that priority changes position relative to them at every retirement, the "undefined order" of `offload_chain_priority`.

### Case 5 — conntrack timeouts at a retirement (added after a harness defect)

The first full run shortened the router's conntrack timeouts (UDP stream 10 s among them) to keep the table small. On 6.1, after about 220 retirements, the UDP IPv6 probe's entry had been re-created in the reverse direction (original direction server to client, mark 0), so it could never be admitted again and the run stopped making valid rounds. The cause is `flow_offload_fixup_ct` (`net/netfilter/nf_flow_table_core.c`), called at every flowtable teardown: up to 6.13, and in every stable tag checked (6.1.150, 6.1.190, 6.6.110, 6.6.130, 6.12.50, 6.12.80, 6.12.111), it sets a UDP entry's timeout to `nf_conntrack_udp_timeout_stream − nf_flowtable_udp_timeout`, at least 0; from 6.14 (checked 6.14, 6.15, 6.16, 6.18, 7.1.13) it subtracts only for flows that expired. The full runs above use the default timeouts and assert that the probes keep their entries.

The change from "always" to "only when expired" is mainline commit fdbaf5163331 ("netfilter: flowtable: add CLOSING state"), in 6.14; the stable tags above do not carry it.

Case 5 measures it on purpose: five retirements per setting of the stream timeout in the router namespace, each asserted (transaction succeeded, probes accelerated before it, and the expected set of replaced entries: both UDP probes on a kernel before 6.14 with the stream timeout at or below the flowtable's UDP timeout, none otherwise).

| `nf_conntrack_udp_timeout_stream` (flowtable UDP timeout 30 s) | 6.1.190 | 7.1.13 |
|---|---|---|
| 120 s (default) | no entry replaced, 5 / 5 | no entry replaced, 5 / 5 |
| 30 s | both UDP probes' entries replaced at every retirement, TCP kept, 5 / 5 | no entry replaced, 5 / 5 |
| 20 s | the same, 5 / 5 | no entry replaced, 5 / 5 |

(The "UDP entry timeouts" field of the OBS lines reads `offloaded`: 1.5 s after the retirement the probes were already accelerated again, and conntrack prints no timeout for offloaded entries.)

On an affected kernel the fixup sets the entry's expiry to now, so it expires and the next packet creates a new one: classified again with a new NAT binding, or in the reverse direction when a reply comes first (the first run's IPv6 probe). With the defaults it shortens a UDP entry's remaining lifetime to 90 s, refreshed by the next packet. Every path that destroys the flowtable or its entries goes through the same teardown: a retirement, a whole-table replacement, a suspension, the stop and `remove-offload`. This contradicts the assumption that a retirement keeps conntrack entries, marks and NAT bindings, for that configuration only.

## Findings for the implementation

- **Generator (D2)**: nft 1.0.6 refuses the evidence leaf rule `update @set { ct original ip saddr . ct original ip daddr . ct original proto-src . ct original proto-dst . oif } return` without protocol context (`Error: datatype mismatch: expected concatenation of (IPv4 address, IPv4 address, internet network service, internet network service, network interface index), expression has type concatenation of (IPv4 address, IPv4 address)`); `meta l4proto P` in the same rule fixes it, and 1.1.7 accepts both. `kg.py` generates the leaf rule with it.
- **Retirement (D4)**: the transaction works as designed on both kernels under load, keeps the rest of the table and the listing's order, and needs no read-back for the comparison.
- **Removal (D10)**: as designed; the absence check before running it is necessary, not a refinement.
- **Helpers (D2)**: the design note's reference should read `nf_ct_ext_exist(ct, NF_CT_EXT_HELPER)`; the conclusion (no rule needed) stands.
- **Priority (D8)**: the flowtable at 2147483647 works on both; a foreign ingress chain at exactly that priority on a listed device is ordered by registration time and flips at every retirement.
- **Retirement and UDP timeouts**: cases 5 and 6. Decided by the owner: with `"auto"` offload is suspended while the remaining lifetime (`nf_conntrack_udp_timeout_stream` minus `nf_flowtable_udp_timeout`) is below 60 s on a kernel before 6.14; `"on"` only warns.

### Case 6 — a silent UDP flow across a retirement (added 2026-10-30, for the margin of the owner's decision above)

One IPv4 UDP flow sends every 100 ms until accelerated, then falls silent; a retirement follows at once (or none, the control); after the silence it sends again, and the conntrack id tells whether its entry survived. On 6.1.190: with the stream timeout at 45 s (15 s remaining after a retirement) a 10 s silence keeps the entry and a 20 s one ends it, and without a retirement 20 s keeps it; with the defaults (120 s, 90 s remaining) a 60 s silence keeps it and a 100 s one ends it, and without a retirement 100 s keeps it (the flowtable's own expiry after 30 s leaves the entry 90 s more, 120 s in all). On 7.1.13 every entry stays. So the remaining lifetime is exactly the difference, and with the defaults a retirement shortens a UDP connection's tolerated silence from 120 s to 90 s on kernels before 6.14 (a documented residual). 7 of 7 checks on each kernel, no kernel warning.

## Files

| File | Purpose |
|---|---|
| `kg.py` | the whole test: topology, generated nftables text, traffic roles, the four cases (`kg.py run OUTDIR [case …]`, root, disposable host) |
| `run.sh` | copies `kg.py` to a host, runs it as a transient systemd unit and copies the results back (`run.sh HOST NAME [CASE …]`) |
| `results/cur-7.1/`, `results/min-6.1/` | cases 1–4: `log.txt` (every check and observation), `case1.json` (per-transaction timings and counts), `REVISION` (sha256 of the `kg.py` that ran: ccf5fca8…, this file without case 5) |
| `results/cur-7.1-case5/`, `results/min-6.1-case5/` | case 5, run with `kg.py` c8a223e7… |
| `results/cur-7.1-case6/`, `results/min-6.1-case6/` | case 6, run with this `kg.py` (06bb98ac…) |

Reproduce: `KG_ITERS=400 ./run.sh HOST NAME` (all cases, case 4 first; cases 2–5 take seconds each; case 1 took 25 minutes on 7.1 and 48 on 6.1, mostly conntrack polling).
