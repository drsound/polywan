# S8b — Flow offload benchmark

Spike S8 of the 2.1 plan, second stage: whether the flow offload that S8a found correct under stated conditions is worth shipping. S8a established shape (S), an offload that PolyWAN owns (its own flowtable, an admission rule last in the forward hook that requires evidence of both directions, and a retirement that replaces the offload objects). S8b measures what it saves and what it costs on a small router: the forwarding CPU cycles per packet with and without it, the cost of retirements, the interval during which accelerated connections follow an old route after another program's routing change, the evidence sets under pressure, and sparse connections after a retirement. It ran on a Raspberry Pi 4, first between network namespaces over virtual Ethernet devices (veth) inside the Pi, then over its real network cards with two other machines as traffic generators. Like S8a, no PolyWAN daemon runs: the rules are installed by script (`../s8-flow-offload/s8lib.sh`), and two small Rust programs stand in for the daemon's retirement watcher and for a short-connection workload.

The plan, the run budget, the scope reductions and every result set were reviewed before they were used. The decision criteria were fixed before measuring; on 2026-10-18 the owner made them evidence for the decision rather than a gate: whether offload enters 2.1 is judged on the gains and costs of the common cases, not on stress or marginal cases. The measurements ran from 2026-10-15 to 2026-10-19.

## Result in one paragraph

On the Pi over veth, PolyWAN with its offload (arm A2) spends 78–84% fewer forwarding cycles per packet than PolyWAN without it (A1) for long TCP flows (both families, 1, 4 and 16 streams, both directions, at 50% and 80% of A1's saturation), 28–30% fewer for small paced UDP datagrams at 80% (32–35% at 50%), 45% fewer per request/response exchange on a mixed workload (four long downloads beside 100 short connections per second, no penalty) and 26–31% fewer for short connections alone (IPv4 only, incomplete). On real network cards (the built-in Ethernet port and a USB 3 adapter, with VLAN and bridge stacks checked functionally), UDP upload gains 33–43%, one TCP upload stream 25–30%, and inbound port-forwarded UDP 10–15% with the router near full CPU. One retirement per second with 1 000 accelerated connections keeps 74% of the gain (median, 95% interval 54–79%); about ten per second cost more than no offload; a retirement transaction takes 58–65 ms (median per run). After another program's IPv6 route insertion, accelerated connections keep the old route for a median of 69.5 ms (99th percentile 169 ms, maximum 413 ms over 300 runs under load); for IPv4 no stale packet was observed after the insertion returned. Evidence sets cost about 165 bytes per element; a full set keeps new connections on the slow path without dropping anything; receive-only UDP is not accelerated again after a retirement, while connections that send are, after their next exchanges (within 1–27 s in the tested cases). Reply-direction-only traffic is never admitted. The spike also found a kernel defect (F3b, reproduced on 6.18, the same code in 7.1 and mainline 7.3-rc7): a route change followed by a flowtable replacement can leave a connection accelerated without its conntrack offload flag, so that its conntrack entry expires one day after the admission while the flow continues. The owner's decisions: offload enters 2.1 with `flow_offload = "auto"` by default, IPv6 included with the measured interval stated (2026-10-18), and UDP included (2026-10-19); the defect gets a periodic safety retirement (SPEC FR-OFL-10).

## Questions

- **G0** (gate): does S8a's correctness suite pass on the Pi's kernel and architecture, against an expectation manifest written before running, together with S8b's retirement operation, a concurrent-insertion test of that retirement, the production rules without diagnostics, and PPPoE over a VLAN?
- **Q1** (gain, deciding): forwarding cycles per packet, A2 against A1, over veth, for long TCP flows (a), paced UDP (b), short TCP connections (c) and a mix (d).
- **Q2** (real network cards): the same comparison on physical devices, which prevails over veth where both ran; scoped after Q1 to the UDP question, with one TCP stream as an anchor and an inbound UDP check.
- **Q3** (short connections and the slow path's extra cost): workloads (c) and (d) were measured inside Q1; the diagnostic ablations (A2 without its evidence chain or its admission dispatch) were dropped, since they could not change a decision.
- **Q4** (retirement cost): what one retirement per second costs the gain with 1 000 accelerated connections.
- **Q5** (routing interval under load): how long accelerated connections follow their old route after another program's route insertion, with a watcher like the daemon's.
- **Q6** (evidence sets under pressure): what happens when an evidence set is full, and the memory per element.
- **Q7** (sparse and one-way connections after a retirement): whether and when each is admitted again.

## Environment

| Host | Hardware | Software |
|---|---|---|
| Router (every question) | Raspberry Pi 4, 4 GB (four Cortex-A72 cores at 1.5 GHz with the `performance` governor) | Raspberry Pi OS (Debian 13), arm64, kernel 6.18.50+rpt-rpi-v8, nftables 1.1.3, iproute2 6.15.0, libbpf 1.5.0, linux-perf 6.18.50 (PMU `armv8_cortex_a72`), iperf3 3.18 |
| Uplink side of Q2 | an older laptop, Intel i7-3630QM, 16 GB, built-in Atheros AR8161 (`alx`) gigabit port | Debian 13, kernel 6.12.111+deb13-amd64, nftables 1.1.3, iperf3 3.18 |
| LAN side of Q2 | a notebook, Intel i7-1065G7 (S6b's), with a RTL8156B USB-C gigabit adapter at 5000M | Omarchy (Arch Linux), kernel 7.2.5-3-omarchy, nftables 1.1.7, iperf3 3.21 |

The Pi was managed over Wi-Fi, so its Ethernet port stayed free for Q2. Q2's cabling: the Pi's built-in port (`bcmgenet`) to the laptop's built-in port (uplink side), and a TP-Link UE300 (`r8152`) on a USB 3 port of the Pi, at 5000M, to the notebook's adapter (LAN side); both links point to point at 1000 Mb/s full duplex, never through another network. On the Pi every network interrupt was on CPU 0; the built-in port's receive coalescing was at its default (57 µs, one frame).

How the numbers were taken:

- **Veth attribution (Q1, Q4–Q7).** The client is pinned to CPU 0, the server to CPU 3; GRO, GSO and TSO are off on every veth, so that `veth_xmit` delivers through `__netif_rx`, which applies receive packet steering (RPS); RPS steers the router's receive to CPU 2 and the endpoints' to CPUs 1 and 3; the harness itself never runs on CPU 2. The dry run validated it with tracepoints: the router's receive and transmit ran on CPU 2 only, a generator-only control (no router) left CPU 2 at 0.3%, endpoint receive matched router egress within 0.999–1.0005, and the PMU counted the whole window. The Q1 metric is `perf stat -C 2` cycles per forwarded packet (forwarding work only; the sender's work before RPS and control-plane work on other cores are excluded, Q4 counts them). The denominator is the forwarded packets counted at the router's egress devices, with aggregation off so that one skb is one packet.
- **Real network cards (Q2).** The Pi only routes; its whole system is measured (`perf stat -a`, all four CPUs), raw and with an adjacent 10 s idle baseline subtracted, per forwarded frame, the frames being the physical transmit frames of the two cards (the netdev counters agreed with the cards' hardware counters within 1e-4). GRO, GSO, TSO and LRO were off and verified on every device of the three hosts; IRQ placement and coalescing were recorded and frozen.
- **Statistics.** Paired blocks in ABBA order (A1 A2 A2 A1), 60 s windows (the duration chosen by a pilot under a rule fixed before it: the 20 s alternative was rejected for every class, interquartile ratios 2.71 for long TCP, 1.68 for UDP, 1.95 for churn), every run from the same reset (rules re-applied, conntrack flushed, A2's offload objects replaced). The block gain is `1 − (c(A2a) + c(A2b)) / (c(A1a) + c(A1b))`; a cell reports the median of its block gains and a bootstrap 95% interval of the median (10 000 resamples over blocks), with every block shown.
- **Validity.** Every run was checked before it counted, and an invalid run was repeated: perf counted the whole window without multiplexing, the window lasted its duration within 1%, endpoint receive within 0.5% of router egress, the generator reached 98% of its target, no flow arrived through another provider than its own (a per-provider tuple check in the provider and internet namespaces, so not on the router's CPU), no evidence update failed, the leak sink behind the operating system's default route received nothing, and no current throttling or under-voltage (`vcgencmd get_throttled` bits 0–3). Q2 adds remote sampling alignment, the clock at 1.5 GHz, endpoint headroom, equal forwarded work between the arms, and every data stream offloaded in A2 and none in A1. Timed runs carry no router-side diagnostics (no diagnostic sets, probes or tracing).

## Arms

| Arm | Rules |
|---|---|
| A0 | plain router: forwarding, masquerade, one default route; no PolyWAN |
| A1 | PolyWAN 2.1 emulated without offload: layout H, the mark lifecycle chains for 63 path values, masquerade, port forwarding, balancing over two uplinks |
| A2 | A1 plus shape (S) with S8a's final predicate: the flowtable (with its `counter` flag), evidence sets keyed by the exact original tuple and output interface per input interface, admission dispatch; production rules only (`FT_DIAG=0`) |
| A3 | A0 plus a plain administrator flowtable (`flow add` for established TCP and UDP): the reference for attributing (S)'s own overhead |

The retirement is S8b's `ft_replace`: one `nft -f` transaction, prepared once, that deletes every rule of the offload chains first, then the chains, the evidence sets and the flowtable, and creates them again (17 947 bytes for this topology). The evidence sets are replaced, never flushed: a flush walks a set in the transaction's preparation phase while the dataplane can still insert, so evidence inserted after the walk would survive.

## Files

| File | Purpose |
|---|---|
| `g0-expected.md` | G0's expectation manifest, written before running (parts 2–5 before their outputs were read) |
| `g0-run.sh`, `g0-concurrent.sh` | G0: S8a's suite and its variants; the concurrent-insertion test |
| `s8blib.sh` | the S8a topology tuned for attribution, the four arms, one measured run (over `../s8-flow-offload/s8lib.sh`) |
| `s8bsnap.py`, `s8bsum.py`, `s8bvalid.py` | one aligned measurement window (perf and counters), its summary line, its validity |
| `q1-dry.sh`, `q1-mixdry.sh`, `q1-warm.sh` | Q1 dry runs and the warm-up characterisation of (c) and (d) |
| `q1-sweep.sh`, `q1-sat.py`, `q1-confirm.sh` | A1's saturation sweep, the plateau rule and the 80% loads, a confirmation after harness fixes |
| `q1-blocks.sh`, `q1-pilot.py`, `q1-result.py`, `q1-status.py`, `q1-night.sh` | ABBA blocks (resumable), the duration pilot, the production summary, a console progress display, the pilot chain |
| `q1-ipi.sh`, `q1-udpprof.sh`, `q1-idlecheck.sh` | diagnostics of the low UDP gain over veth |
| `q1-pathtest.sh` | the injection test of the per-provider path check |
| `q1-latdiag.sh`, `q1-twrepro.sh` | diagnostics of the short connections' latency and of the client's TIME_WAIT limit (Q1) |
| `s8bconn/` | Rust, std only: `s8bconn`, short TCP connections at a fixed rate and their server (workload (c)); `s8bhold`, many long-lived paced TCP and UDP flows and their echo server (Q4–Q7) |
| `s8bwatch/` | Rust: the minimal retirement watcher (Q5), over `netlink-sys` 0.9.0, the daemon's pinned version |
| `q4-blocks.sh`, `q4retire.py`, `q4sum.py`, `q4-result.py` | Q4: blocks A1 A2 A2R A2R A2 A1, retirements at a fixed rate inside the router's namespace, run summary and validity, criterion 3 |
| `q5-interval.sh`, `q5sum.py`, `q5-result.py` | Q5: functional checks, exploration and validation of the interval; per-attempt summary; criterion 4 |
| `q67.sh` | Q6 and Q7 |
| `q2lib.sh`, `q2-remote.sh` | Q2: the S8a topology split over three hosts with the physical devices moved into the namespaces, the driver on the router reaching the generator hosts by SSH |
| `q2-func.sh` | Q2-F: functional checks on the physical devices |
| `q2-sweep.sh`, `q2sat.py` | Q2's saturation sweep and its classifier (router-, link-, generator- or receiver-limited) |
| `q2-blocks.sh`, `q2-inconfirm.sh`, `q2snap.py`, `q2samp.py`, `q2sum.py`, `q2valid.py`, `q2work.py`, `q2-recover.py`, `q2-result.py` | Q2's ABBA blocks, the inbound check's load confirmation, router window and remote samplers, run summary, validity, equal-work rule, re-selection of TCP attempts under the corrected rule, production summary |
| `cells/` | the frozen cell files of every execution (name, blocks, duration, warm-up, workload, family, rate) |
| `results/` | raw outputs, below |

## G0: correctness on the Pi's kernel (`g0-run.sh`, all parts as the manifest stated)

`g0-expected.md` derived the expectations from S8a's outputs on 6.1, 7.1 and 7.2.6 and from the v6.18 source, in which the flowtable's forward-path logic is 6.1's (DIRECT output only when the bottom device is listed), not 7.1's. Every output matched it at 06ba4df, with nothing received by the leak sink:

| Part | Result |
|---|---|
| 1: S8a's suite | t1 70/0 and PPPoE 46/0 (upper-only VLAN listings work, as on 6.1), t2 37/0, t3 144/5 (exactly the five expected IPv6 FAILs: four covering routes without a retirement and the device-removal tool), t4 57/0 paused and continuous, t5 113/0, t6 81/0 paused and continuous, t7 11/0 |
| 2: S8b's retirement (`FT_RETIRE=replace`) through t3–t6 | t3 144/5 (the same five), t4 57/0 twice, t5 113/0, t6 81/0 twice |
| 3: concurrent insertion (`g0-concurrent.sh`, 52/0) | connections with traffic both ways while the retirement runs, and in the same transaction a postrouting drop of their replies: no successful `flow_offload_add` return after the commit and nothing offloaded in 10 rounds per family; the control (sets kept) re-admitted all 8 connections in every round, so the detector works. The return probe on `flow_offload_add` (successful returns only) was validated on 6.18 here |
| 4: production rules (`FT_DIAG=ext`) | t2 37/0, t5 113/0 |
| 5: PPPoE over a VLAN over veth, whole stack listed | 14/0: offloaded in both directions (the ingress parses the VLAN tag and the PPPoE header), NEIGH both ways, no bare frame on the provider's devices |

The first run of t4 leaked retransmissions of ended flows: a harness defect (the table that drops packets of sockets surviving an ended flow, needed because the Pi's kernel lacks `CONFIG_INET_DIAG_DESTROY` so `ss -K` does nothing, had a syntax error), fixed before the recorded run. PPPoE over a VLAN was validated over veth only: Q2 did not run it on physical devices.

## Q1: the gain over veth

**Saturation** (`q1-sweep.sh`, `q1-sat.py`): A1 is router-limited in all 16 series (CPU 2 busy at the plateau, almost all in softirq, endpoint CPUs with headroom): about 113–118 thousand forwarded packets per second for TCP upload, 130–141 for TCP download, 138–139 for UDP. So the veth arm could decide. A loss-based saturation definition for UDP proved unusable (loss non-monotonic, present at low load, no router drops); UDP uses the forwarding plateau like TCP. The 80% loads come from these plateaus.

**Deciding cells** (`results/q1-prod/q1-prod-decide.txt`, 10 A1/A2 blocks per cell and three A0/A3 groups, 234 blocks, no invalid run; `q1-result.py` FINAL). Gain = fewer CPU-2 cycles per forwarded packet; for the mix, the cost ratio per completed exchange (lower is better):

| Workload at 80% of A1's saturation | IPv4: A2 against A1 [95%] | IPv6: A2 against A1 [95%] | A3 against A0, IPv4 / IPv6 |
|---|---|---|---|
| (a) TCP, 1 stream, upload | 0.817 [0.817, 0.818] | 0.834 [0.834, 0.835] | 0.767 / 0.788 |
| (a) TCP, 1 stream, download | 0.782 [0.781, 0.783] | 0.793 [0.791, 0.793] | 0.705 / 0.742 |
| (a) TCP, 4 streams, upload | 0.826 [0.826, 0.827] | 0.839 [0.839, 0.839] | 0.779 / 0.801 |
| (a) TCP, 4 streams, download | 0.782 [0.782, 0.783] | 0.793 [0.792, 0.793] | 0.710 / 0.744 |
| (a) TCP, 16 streams, upload | 0.828 [0.827, 0.828] | 0.839 [0.837, 0.839] | 0.785 / 0.805 |
| (a) TCP, 16 streams, download | 0.785 [0.785, 0.786] | 0.792 [0.792, 0.793] | 0.718 / 0.750 |
| (b) UDP, 64-byte payload | 0.296 [0.294, 0.298] | 0.297 [0.295, 0.300] | 0.092 / 0.126 |
| (b) UDP, 512-byte payload | 0.288 [0.287, 0.289] | 0.284 [0.283, 0.285] | 0.079 / 0.109 |
| (d) mix: cost ratio per exchange | 0.550 [0.547, 0.555] | 0.549 [0.543, 0.557] | 0.582 / 0.556 |

The mix (d) is four long download streams carrying 80% of the application payload (4 × 7 193 600 b/s) beside workload (c) at 100 connections per second, with a 125 s warm-up (A1's conntrack is steady only after TCP's TIME_WAIT). The long flows' delivered payload was equal between the arms within 1% in every block.

**Reported cells** (`q1-prod-report.txt`, 5 blocks each, exploratory): at 50% of A1's saturation, TCP gains 0.780–0.837 and UDP 0.321–0.345 (64 bytes 0.330 / 0.345, 512 bytes 0.321 / 0.334, IPv4 / IPv6).

**Why UDP gains less over veth.** In A2 and A3 the router's CPU receives one RPS inter-processor interrupt per forwarded UDP packet (1.000 per packet, against 0.060 in A1 and 0.016–0.033 for TCP, `q1-ipi.sh`): with a paced single-datagram sender over veth, each packet wakes the CPU on its own. A2 and A3 cost the same there (7 798 and 7 756 cycles per packet), so (S)'s admission machinery adds nothing in this steady state; the per-packet wake-up is the cost. Q2 was required to establish a prevailing UDP result on real devices.

**Short connections (c)** (`q1-prod-conn.txt`, incomplete): one HTTP-like exchange size, 4 exchanges of 200-byte requests and 2 KB responses per connection. At 100 connections per second, IPv4, 5 blocks: 0.255 [0.155, 0.342] per packet, 0.259 per completed connection. At 300 per second, IPv4, 2 of 5 blocks (0.315 and 0.299; 0.308 per connection) before the execution stopped on the measurement-timing check (perf control above 50 ms in about half the runs at that rate, explained below). IPv6 (c) was not measured. Two client-side artefacts, both outside PolyWAN and offload, shaped this: the client namespace's `tcp_max_tw_buckets` (16 384) was below the about 18 000 sockets in TIME_WAIT that 300 connections per second need, so 6.18 closed connections without TIME_WAIT and reused ports at once (reproduced by `q1-twrepro.sh`: overflow from 55 s; with 65 536 the count settles near 18 300), fixed in the harness before the (c) rerun; and with the default local port range, `connect()` scans the 14 116 ports of one parity first, so from about 47 s every connection walked that half, completions stalled then burst, the server's accept queue overflowed and SYNs were retransmitted after 1 s: a connection-latency 99th percentile of 0.60–1.01 s in A0 and A1 alike, 1.9–2.1 ms with `ip_local_port_range = 1024 65535` (`q1-latdiag.sh`). The port scan also loaded the client's CPU 0, which explains the timing failures. From Q4 on, the client's port range is 1024–65535.

## Q2: real network cards

**Stacks and functional checks** (`q2-func.sh`, 203 passed, 0 failed): the LAN on the USB adapter, uplink a untagged on the built-in port, uplink b a VLAN (20) over it, uplink c and the leak sink local veths on the Pi; three stacks, each with the whole stack listed: plain (LAN adapter to the built-in port), the VLAN uplink, and a bridge LAN over the adapter's port. Per stack and family, TCP and UDP flows (and, on the plain stack, both inbound through the port forwarding) were admitted, offloaded in both directions through their own provider only, retired under traffic and admitted again, kept off every uplink after a path withdrawal with a retirement, and re-admitted after the path's return; the leak sink stayed at zero. On 6.18 the VLAN uplink's fast path transmits through the VLAN device; the bridge LAN's direction is DIRECT on the port. PPPoE over a VLAN was not run on this hardware.

**Loads** (`q2-sweep.sh`, `q2sat.py`). The deciding arrangement is the two-port plain-Ethernet path (USB adapter LAN to the built-in uplink, the VLAN uplink present, timed traffic pinned to uplink a). Past A1's upload limit the forwarded rate collapses (root-qdisc drops on the uplink device) instead of reaching a plateau, so most upload loads are 80% of A1's demonstrated throughput, not of a saturation: UDP 64 bytes 80.2 kpps (IPv4) and 64.0 (IPv6), 512 bytes 64.2 and 64.4; TCP one stream 554 Mb/s (IPv4) and 505 (IPv6) at a plateau. Where A1's highest clean step had loss only in the receiver's FIFO on a saturated router's bursts, that loss was not counted as a receiver limit; production runs with any endpoint drop stayed invalid. From A1's utilisation, the upload loads sit at an estimated 67% (64 bytes IPv6) to 80% (512 bytes IPv6) of the true limit. The client host's generator reached about 175 kpps at 64 bytes. Cycles per frame fall strongly with the rate on these devices (interrupt coalescing), so the gains below hold at these loads. A2's upload capacity was not established (receiver socket errors and CPU at 115–150 kpps); its highest clean rates were 150 kpps (64 bytes, IPv4), 115 (64 bytes, IPv6), 100 (512 bytes, IPv4) and 115 (512 bytes, IPv6).

**Results** (`q2-result.py`, FINAL; gain = fewer whole-system cycles per forwarded frame, A2 against A1):

| Cell | Load | Gain [95%] | Baseline-adjusted | Cycles per frame, A1 → A2 | Busiest router CPU, A1 → A2 |
|---|---|---|---|---|---|
| UDP 64 B IPv4 upload, 10 blocks | 80.2 kpps | 0.3995 [0.389, 0.405] | 0.392 | 14 232 → 8 570 | 0.75 → 0.45 |
| UDP 64 B IPv6 upload, 10 blocks | 64.0 kpps | 0.432 [0.429, 0.438] | 0.436 | 16 530 → 9 353 | 0.70 → 0.39 |
| UDP 512 B IPv4 upload, 10 blocks | 64.2 kpps | 0.326 [0.322, 0.333] | 0.334 | 17 717 → 11 898 | 0.75 → 0.50 |
| UDP 512 B IPv6 upload, 10 blocks | 64.4 kpps | 0.384 [0.379, 0.392] | 0.388 | 19 238 → 11 827 | 0.82 → 0.50 |
| TCP 1 stream IPv4 upload, 5 blocks (anchor) | 554 Mb/s | 0.246 [0.228, 0.266] | 0.257 (per delivered MB 0.258) | 21 875 → 16 384 | 0.82 → 0.60 |
| TCP 1 stream IPv6 upload, 5 blocks (anchor) | 505 Mb/s | 0.301 [0.282, 0.307] | 0.313 (per delivered MB 0.309) | 23 591 → 16 438 | 0.82 → 0.56 |
| UDP 64 B IPv4 inbound, 3 blocks | 128.4 kpps | 0.131 [0.130, 0.132] | 0.148 | 11 557 → 10 037 | 0.98 → 0.85 |
| UDP 512 B IPv4 inbound, 3 blocks | 104.0 kpps | 0.102 [0.102, 0.103] | 0.096 | 14 233 → 12 778 | 0.98 → 0.88 |

On these devices UDP upload gains more than one TCP stream, the opposite of the veth arm; the cause of TCP's lower gain was not investigated. Every UDP cell is positive. The download direction (inbound port-forwarded UDP: built-in port receive, USB adapter transmit) gains much less, with A1 near full CPU at those loads; A2's advantage there is 10–13 points of lower CPU utilisation, not convertible into a throughput figure (utilisation is not linear in rate here). TCP download was not measured on these devices.

Three corrections were made before the results were final. The production stopped after 48 of 56 blocks on the TCP equal-work check: the forwarded frame count includes the reverse frames (ACKs among them), which vary by 20–30% between runs while data frames and delivered bytes matched within 1.4e-4; TCP's equal work became the data direction's frames within 1% and the delivered bytes within 0.1% (`q2work.py`), TCP attempts were re-selected under that rule (`q2-recover.py`, earliest passing attempt, to avoid choosing by the old rule) and one missing IPv6 block was run alone. The planned reverse UDP cells (`iperf3 -R`) admitted nothing in A2: iperf3 sends the data in the connection's reply direction, and admission is by original-direction packets only. They were replaced by inbound port-forwarded UDP (router port 8201 to the client, the generator on the uplink host), at the loads of the `-R` sweep reused as fixed comparison loads after three A1 confirmations and an A2 admission check (`q2-inconfirm.sh`, 8 of 8 passed, A1 utilisation 0.975–0.98).

## Q4: retirement cost (`q4-blocks.sh`, `q4-result.py`, FINAL)

1 000 flows (per family 400 TCP connections and 100 answered UDP flows, each exchanging a 200-byte message 10 times per second, about 28 000 forwarded packets per second), blocks A1 A2 A2R A2R A2 A1 on identical traffic, A2R being A2 with retirements at a fixed rate run inside the router's namespace (`q4retire.py`: `ip netns exec` alone costs 23–31 ms per call on the Pi, which a daemon never pays). Every run valid, no loss in any window or run, every flow offloaded before the retirements started. The metric is all-core cycles per forwarded packet, CPU 2's beside it.

| Retirements per second | Blocks | Retention of the gain, all cores: median [95%] | Per block | CPU 2 alone (median) |
|---|---|---|---|---|
| 1 (deciding) | 5 | 0.743 [0.535, 0.794] | 0.781, 0.535, 0.554, 0.743, 0.794 | 0.769 |
| 10 (exploratory) | 1 | negative: the gain becomes −0.27 (all cores), −0.46 (CPU 2) | | |

The gain without retirements is 0.11–0.16 on all cores (the 1 000 generator threads dominate all-core cycles; that cost cancels in the retention) and 0.59–0.62 on CPU 2; the absolute saving is 291–450 million cycles per second for A2 and 156–351 for A2R. A retirement (`nft -f` of the prepared 17.9 KB transaction) takes 58–65 ms median per run, 69–94 ms at most. At ten per second the Pi achieved 9.8 retirements per second, skipping 9–12 slots: the rate at which offload stops paying lies between 1 and 10 per second for this workload, an exploratory bracket, not a threshold. A lighter routing-event retirement (`FT_LIGHT=1`, keeping the dispatch chains and rules that refer to no set and no flowtable) proved only 2.7% smaller (17 462 against 17 947 bytes: all 24 sets and 48 evidence and admission rules remain), so its interval was not measured.

## Q5: the routing interval under load (`q5-interval.sh`, `s8bwatch`, `q5-result.py`, FINAL)

The watcher (`s8bwatch`) subscribes to route, rule, nexthop, link and neighbour notifications of both families and to nftables generation notifications; it starts the prepared retirement after a coalescing delay, recognises its own transactions by the PID of the `nft` child it started (never by the process name), and answers events arriving during a retirement with exactly one more. Its functional checks passed (`q5-func.txt`, 0 FAIL): a foreign nftables transaction retires once, its own generation notification does not loop, an event during a retirement gets exactly one follow-up after the first completes (3 of 3 trials), a new neighbour entry or a state change does not retire, a new link-layer address does. Exploration chose no coalescing delay (0 ms) by a rule fixed before it.

Validation: 300 attempts per family in A2, with Q4's 1 000 flows and four TCP upload streams totalling 635.5 Mb/s in the background, time synchronisation stopped. In each attempt a paced sender (1 000 sequence-numbered datagrams per second) runs through one uplink, a program in the router's namespace inserts a covering route through the other uplink, and captures on both uplinks give the last packet on the old one, measured from the insertion command's return.

| Family | Interval (stale packets after the insertion returned) | Watcher milestones, medians from the insertion's return |
|---|---|---|
| IPv4 | no stale egress packet observed after the insertion's return in any of the 300 accepted attempts (the kernel invalidates the offloaded routes itself) | notification −6.5 ms, retirement completed 102.5 ms, first packet on the new uplink −5.0 ms |
| IPv6 | median 69.5 ms, 99th percentile 169.2 ms, maximum 412.8 ms; 291 of 300 at or above 50 ms, 2 above 200 ms | notification −6.7 ms (before `ip` returned), retirement started −6.5 ms and completed 106.3 ms, first packet on the new uplink 74.8 ms |

The insertion command itself took about 21 ms. The IPv6 interval is the time `nft -f` takes before the transaction is published, preparation and checking included; whether a prepared netlink batch would shorten it was not measured. 70 attempts were measurement failures and were repeated (clock-offset drift above 0.1 ms despite the stopped synchronisation, the flow not seen offloaded on its uplink beforehand, sender errors). The "not offloaded beforehand" exclusions turned out to be lookup collisions with background flows sharing a source port, as were 16 IPv6 attempts, 13 of them accepted; separating them, 287 IPv6 attempts with a verified precondition give a median of 69.4 ms, a 99th percentile of 175.6 ms and a maximum of 412.8 ms, the other 13 a median of 76.4 ms and a maximum of 124.1 ms: no material change. In each attempt one datagram sent around the change appeared in neither capture; its cause was not shown. Criterion 4 as frozen (at most 200 ms in every run and a median under 50 ms) passes for IPv4 and fails for IPv6, whose measured distribution is stated instead.

Harness finding: a packet capture that toggles promiscuous mode emits a link notification, on which the watcher retires; the captures use `-p`, and a daemon must ignore promiscuity changes.

## Q6: evidence sets under pressure (`q67.sh`, `PHASE=q6`)

The evidence sets at 4 096 elements, each evidence update in its own chain followed by an update-failure counter, filled by short IPv4 TCP connections at 300 per second for 70 s from one client. The LAN's original-direction set was full after 12 s; its failure counter counted about 138 000 refused updates, the uplinks' reply sets 12 000–15 000, while IPv6 TCP and UDP and IPv4 UDP traffic during the full set left their counters at zero (negative controls). Connections started while the set was full were all delivered, with no TCP retransmission in the probe window; nothing was dropped. A set of size 2 confirmed that an existing element is still refreshed when the set is full (expiry renewed, failure counter unchanged). After the flood the set was empty within 30 s and new connections were admitted again. The counts of probe, fresh and control connections flagged offloaded are inconclusive: the harness looked their conntrack entries up by source port, which also matched closed flood connections. Memory: about 165 bytes per element (Slab; 164 and 163 bytes unreclaimable for IPv4 and IPv6 keys), about 9.5 MB for 60 000 elements, so about 10.8 MB for a full set of 65 536; returned after the set's deletion (IPv6: all but 148 KiB 20 s later).

## Q7: sparse and one-way connections after a retirement (`q67.sh`, `PHASE=q7`)

Four connections, each verified offloaded, then one retirement and 150 one-second polls of the conntrack offload flag over 182.5 s, egress asserted per connection, captures without drops:

| Connection | Admitted again |
|---|---|
| U0: UDP, the client silent (receive only) | never in 150 s |
| U: UDP, the client sends every 9 s | after 13.20–14.42 s (its second datagram) |
| T: TCP, the server pushes every 20 ms, the client acknowledges | within 0–1.02 s |
| S: TCP, one exchange every 45 s | after 25.37–26.59 s (its first exchange), then in and out with the flowtable's 30 s idle timeout |

Every connection's egress stayed on its uplink. A connection that only receives stays on the slow path after a retirement, because its evidence needs an original-direction packet that never comes.

## Kernel defect F3b

Found in Q5 on 6.18.50+rpt-rpi-v8 and confirmed by reading `nf_flow_table_core.c`:

1. Connection C is offloaded in flowtable FT1 (entry E1, `IPS_OFFLOAD` set in its conntrack).
2. A route change makes E1's route stale; the datapath tears E1 down (`flow_offload_teardown` clears `IPS_OFFLOAD` and sets `NF_FLOW_TEARDOWN`); E1 stays in FT1 until FT1's garbage collection.
3. Before that, a retirement replaces FT1 by FT2. C's next packet passes `flow add @FT2` (the bit is clear), and C is accelerated by FT2.
4. FT1's destruction (`nf_flow_table_free` → `nf_flow_table_do_cleanup`) calls `flow_offload_teardown` on E1 again, which clears `IPS_OFFLOAD` unconditionally, on the same conntrack that FT2's entry now owns.

Reproduced with 1 000 flows and a host route added and deleted plus a flowtable replacement per iteration: one connection in this state within 1–4 iterations, its prerouting and forward counters at zero over 3 s while its conntrack packet count grew by 60; in Q5's background, about 0.5% of 1 004 flows after 20 route changes. The path is right (the connection was re-admitted after the change), but conntrack no longer shows it as offloaded, and the flowtable's garbage collection extends a conntrack's timeout only while the bit is set (`nf_flow_table_extend_ct_timeout`). So the conntrack keeps the one day that `flow_offload_add` gave it; if no retirement re-admits the connection before then, the entry expires while the flow is still accelerated, and the connection may be disrupted or lose its NAT binding. Any retirement before the expiry repairs it; growing counters on an unflagged entry do not tell it from an ordinary slow-path one, so it cannot be detected through conntrack. `flow_offload_teardown`, `nf_flow_table_free` and `nf_flow_table_do_cleanup` are unchanged in 7.1 and mainline 7.3-rc7 (source reading), so every supported kernel is affected until fixed; 6.18 is a longterm series. A possible fix: clear the bit only in the teardown that sets `NF_FLOW_TEARDOWN`. Not yet reported upstream.

## Against the decision criteria

The criteria were fixed in the plan before measuring, with the real-device arm prevailing where it ran. Before Q2 ran, the owner made them evidence for the decision, not a gate (2026-10-18).

| Criterion | Result |
|---|---|
| G0 passes | Yes, every part as the manifest stated |
| 1. Gain: median block gain at least 40%, both families, (a) and (b) at 80% of A1's saturation | Veth: (a) met in every cell (0.78–0.84); (b) not met (0.28–0.30). Real devices, scoped to UDP: 64 bytes IPv6 met (0.432), 64 bytes IPv4 at 0.3995 with an interval straddling 0.40, 512 bytes not met (0.326, 0.384); one TCP stream, measured as an anchor, 0.25–0.30 |
| 2. No penalty in the common case: on the mix, the upper bound of the cost ratio at most 1.05, long-flow bytes equal within 1% | Met: 0.555 (IPv4) and 0.557 (IPv6), every block within the byte check |
| 3. Retirement: no loss; with 1 000 connections and one retirement per second, at least half the gain kept | Met: 0.743 [0.535, 0.794], no loss |
| 4. Interval: no run above 200 ms and a median under 50 ms; the SPEC promises "under 50 ms" only if all 300 runs are | IPv4 met (no stale packet observed); IPv6 not met (median 69.5 ms, 2 runs above 200 ms): the distribution is stated |
| 5. Correctness during the benchmark: egress unchanged, leak sink zero | Met in every counted run |

## Decisions and consequences

- **Offload in 2.1** (owner, 2026-10-18): shape (S) enters 2.1 with `flow_offload = "auto"` as the default, judged on the common cases (long flows and the mix). IPv6 is included with the measured interval stated (SPEC FR-OFL-6): a few tenths of a second on a route that is no longer the preferred one do not matter, only dropped connections or hanging applications would, and the interval drops none.
- **UDP** (owner, 2026-10-19): offloaded with TCP, on the real-device results (every UDP cell positive, no penalty in the mix, identical complexity); no further measurement of the inbound direction or of the loads.
- **Retirement storms** (FR-OFL-7): one retirement per second keeps about three quarters of the gain, about ten per second cost more than no offload; the suspension threshold, window and hysteresis are implementation values to validate.
- **The watcher** (FR-OFL-5): own nftables transactions recognised by the `nft` child's PID and the transaction's completion; link notifications that only toggle promiscuity ignored; events during a retirement answered by one more.
- **F3b** (FR-OFL-10): a periodic safety retirement every 6 hours of uptime without another one, named as a workaround until every supported kernel has a fix; documented for connections that last more than a day.
- **Documentation**: reply-direction-only traffic is never admitted; connections that only receive stay on the slow path after a retirement; a full evidence set keeps new connections on the slow path; PPPoE over a VLAN was validated over veth only (FR-OFL-3).

## Limits and what was not established

- One router: a Raspberry Pi 4 on 6.18. Gains depend on the hardware, the drivers, interrupt coalescing and the rate; the veth arm compares software forwarding cost, not line rate, and on the real devices every statement is limited to this two-port arrangement. No x86 arm was run (the Pi's measurements were valid). Hardware offload is out of scope: no available card supports it.
- Throughput headroom with offload: Q1 swept A1 only; on the real devices A2's upload capacity was not established.
- Q2: upload loads are 80% of A1's demonstrated throughput, not of a saturation; TCP download and short connections were not measured on real devices; the inbound check is IPv4 UDP only, 3 blocks, near A1's full CPU; larger datagrams (for example QUIC at about 1 350 bytes) were not tested; PPPoE over a VLAN on physical devices is functionally unverified.
- Q1 (c): IPv6 not measured, 300 connections per second incomplete; Q3's ablations not run.
- Q4: one workload, one deciding rate; the storm threshold only bracketed; the per-connection cost of re-admission after a retirement not measured.
- Q5: one load, no coalescing delay (production adds up to its delay, FR-OFL-6), serial attempts sharing one watcher and one background, independence assumed; a prepared netlink batch instead of `nft -f` not tried.
- Q6: one partition (IPv4 TCP, original direction) at a reduced size; Q7: one observation per connection kind.
- Assigned to implementation validation: PMTU discovery, static SNAT and IPsec through offloaded flows, the firewall scanner against common rulesets, failure recovery and resynchronisation.
- F3b: reproduced on 6.18 only; 7.1 and 7.3-rc7 by source.

## Rerunning

Everything runs as root on a disposable Raspberry Pi 4 (four CPUs: the client on CPU 0, the router's forwarding on CPU 2, the server on CPU 3, the harness on 0, 1 and 3), with the rest of the `spikes/` tree beside this directory (the scripts source `../s8-flow-offload/s8lib.sh`, which sources S2's and S7's libraries). Packages: `linux-perf` matching the running kernel (with a readable PMU), `iperf3`, `ppp`, `pppoe`, `wireguard-tools`, `ethtool`, `conntrack`, `tcpdump`, `trace-cmd`, Python 3. Build the two crates (`cargo build --release` in `s8bconn/` and `s8bwatch/`, edition 2024) for the Pi and copy `s8bconn`, `s8bhold` and `s8bwatch` into `bin/` here; the scripts run them from there. Outputs go to `OUT` (defaults under `/root/spikes/s8/out/`); the block runners are resumable and refuse to resume at another revision; each output's header records the revision and the SHA-256 of the executed files. Cell files are read from the working directory.

- G0: `bash g0-run.sh OUTDIR`, compared with `g0-expected.md`.
- Q1: `bash q1-dry.sh`; `SERIES=... bash q1-sweep.sh`, then `python3 q1-sat.py OUTPUT` for the plateaus and the 80% loads; `AB_AFTER="3 6 9" CELLS=cells/prod-decide.txt OUT=... bash q1-blocks.sh`, then `CELLS=cells/prod-report.txt` and `CELLS=cells/prod-report-conn.txt`; `python3 q1-result.py --cells cells/prod-decide.txt --ab 3 -- OUT` (`--ab 0` for the reported cells). Diagnostics: `q1-ipi.sh`, `q1-udpprof.sh`, `q1-idlecheck.sh`, `RATE=300 DUR=100 PORTS="1024 65535" bash q1-latdiag.sh`, `bash q1-twrepro.sh [RATE [DUR [TW]]]`.
- Q4: `CELLS=cells/q4.txt OUT=... bash q4-blocks.sh`; `python3 q4-result.py --cells cells/q4.txt -- OUT`.
- Q5: `PHASE=func bash q5-interval.sh`, `PHASE=explore`, then `PHASE=validate DELAY_MS=0 RUNS=300`; `python3 q5-result.py OUT`. The phase stops time synchronisation and needs nothing else running.
- Q6 and Q7: `PHASE=q6 bash q67.sh`, `PHASE=q7 bash q67.sh`.
- Q2 needs three hosts and two cables as in Environment, the repository at `/root/spikes/s8/spikes` on each, and an SSH key on the Pi authorised for root on the two generator hosts. Bring the bench up on each host with `q2-remote.sh ROLE q2_up ROLE` (the router with `Q2_LAN` and `Q2_WAN` naming the USB adapter and the built-in port, the others with `Q2_DEV`), then drive from the Pi with `Q2_HOST_uplink`, `Q2_HOST_client`, `Q2_DEV_uplink`, `Q2_DEV_client` and `Q2_KEY` set: `bash q2-func.sh`; `bash q2-sweep.sh` (`ARMS`, `SERIES`), then `python3 q2sat.py OUTPUT`; `CELLS=cells/q2-prod.txt OUT=... bash q2-blocks.sh`; `CELLS=cells/q2-inbound.txt bash q2-inconfirm.sh`, then the same cells through `q2-blocks.sh`; `python3 q2-result.py --cells CELLFILE -- OUT...`. Finally `q2-remote.sh ROLE q2_down` on each host gives the physical devices back their names. The driver checks the bench's drivers (`r8152`, `bcmgenet`, `alx`) and that aggregation is off everywhere, binds a resumable execution to the three hosts' configuration, and holds `systemd-inhibit` on the client host while it runs.

## Raw outputs

In `results/`, as fetched from the Pi (`.txt` the accepted lines, `.log` the execution's log with its revision header, `.done` the completed blocks, `.invalid` the rejected runs with their reasons, `.conf` the three hosts' configuration for Q2):

| Directory | Contents |
|---|---|
| `g0-6.18/` | G0 at 06ba4df: part 1 in `part1/`, parts 2–5 beside it, `summary.txt` |
| `q1-dry/`, `q1-mixdry/` | dry runs (686aaf2) and the warm-up characterisation |
| `q1-sweep/` | A1's saturation sweep with the aligned window |
| `q1-pilot/` | duration pilot, saturation confirmation, smoke test, IPI, UDP profile and idle diagnostics |
| `q1-prod/` | production: deciding cells and reported cells at 733f789, the (c) rerun at fdaccb8 (stopped at 300 connections per second, block 3) |
| `q1-latdiag/`, `q1-latdiag-ports/` | the short-connection latency diagnosis, default and widened port range |
| `q4-smoke/`, `q4-prod/` | Q4's smoke test and production (5bf0bc8) |
| `q5/` | Q5's functional checks (e7b0c60), exploration and validation (b624a5c), with the decoded per-attempt captures of every attempt not ok or not under 50 ms (archived per phase in `q5-func.txt.d.tar.xz`, `q5-explore.txt.d.tar.xz` and `q5-validate.txt.d.tar.xz`) |
| `q67/` | Q6 and Q7 (14b12eb); Q6's per-phase records (flow lists, JSON records, the `mem4.nft` and `mem6.nft` listings) archived in `q67-q6.txt.d.tar.xz` |
| `q2-2026-10-18/` | Q2: functional checks, sweep at 97f231d, smoke, production at e17626c (`q2-blocks.txt`) and its TCP re-selection (`q2-blocks-selected.txt`), the missing IPv6 TCP block and the inbound check at ab4ad5c (`q2-blocks-tcp.txt`, `q2-inconfirm.txt`, `q2-blocks-in.txt`) |

Q5's per-attempt records and Q6's per-phase records (`q5-*.txt.d`, `q67-q6.txt.d`) are archived beside their outputs: extract them with `tar -xJf NAME.txt.d.tar.xz` in their directory before rerunning `q5sum.py` or `q5-result.py` on them. The host names in Q2's `.conf` records are replaced by `pi`, `laptop` and `notebook`, so those files' SHA-256 no longer matches the configuration hash in the logs and the `.done` files.
