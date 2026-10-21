# G0 expectation manifest (written before the run)

Gate G0, part 1: S8a's suite (`../s8-flow-offload/run.sh`, scripts at 19bfa81) on the benchmark machine's kernel, 6.18 (arm64, Raspberry Pi OS build), nftables 1.1.3. Expectations derived from S8a's results on 6.1, 7.1 and 7.2.6 (`../s8-flow-offload/results/`) and from the v6.18 source (torvalds tag).

Source basis: in v6.18, `nft_flow_offload.c` keeps 6.1's forward-path logic (`nft_dev_path_info` identical to v6.1; `nft_dev_forward_path` sets the input interface and the DIRECT output only when the bottom device is listed, as in v6.1), unlike 7.1 (`nf_flow_table_path.c`, NEIGH output device set before the listing check) and 7.2 (partial stacks refused). Differences from v6.1 that the suite may touch: the reverse lookup carries the DSCP (`flowi4_dscp`) instead of `RT_TOS`; flowtable hooks are found by ops (`nft_hook_find_ops_rcu`), so a re-created device of the same name may be re-attached as on 7.1; the IPv6 rule-change cache flush is present (from v6.9); ctnetlink deletes offloaded entries (from 6.1.32).

| Output | Expected | Basis |
|---|---|---|
| `t1-modes` | all PASS (6.1: 70/0), upper-only `[l3]` VLAN listings working as on 6.1 | v6.18 forward path as v6.1 |
| `t1-modes-pppoe` | all PASS (6.1: 46/0), PPPoE with the lower listed NEIGH as on 6.1 | idem |
| `t2-admission` | all PASS (37/0 on 6.1 and 7.1) | admission predicate kernel-independent |
| `t3-inv1` | exactly the five IPv6 FAILs of 6.1 and 7.1: `v6 host`, `split`, `ovl`, `ovltab` route added without a retirement, and `v6 tool dev` (device removal does not retire); every other check PASS | cached IPv6 route validation per table; device removal |
| `t4-retire`, `t4-retire-cont` | all PASS (57/0) | |
| `t5-firewall` | all PASS (113/0) | |
| `t6-transitions`, `t6-transitions-cont` | all PASS (81/0) | |
| `t7-as30` | all PASS (11/0) | |

OBS lines are recorded, not asserted. Any FAIL outside this table stops S8b until explained. If the `[l3]` listings fail as on 7.1 (misdelivery) the source basis above is wrong for the Raspberry Pi build and is re-read in its tree (`rpi-6.18.y`) before going on; PolyWAN never uses upper-only listings, so such a FAIL does not by itself invalidate the gate.

## Parts 2–5 (written 2026-10-15, before reading their results)

Part 1 passed on 6.18 once a harness defect was fixed: the table that drops the packets of sockets surviving an ended flow (`s8gone`, needed where `ss -K` does nothing because the kernel lacks `CONFIG_INET_DIAG_DESTROY`) had a syntax error, so retransmissions of ended flows reached the leak sink in t4. With the fix, t4 and t4-cont pass 57/0. Parts 2 and 4 were started before this section was written, and it was written before their outputs were read. Part 3 had already run: its row restates the expectation fixed by the S8b plan, not a new one.

| Part | Output | Expected | Basis |
|---|---|---|---|
| 2 | `t3-inv1-replace` | as part 1: exactly the five IPv6 FAILs (`v6 host`, `split`, `ovl`, `ovltab` without a retirement, `v6 tool dev`) | the retirement releases every flowtable entry either way |
| 2 | `t4-retire-replace`, `t4-retire-cont-replace` | all PASS (57/0) | idem |
| 2 | `t5-firewall-replace` | all PASS (113/0); the kill-switch case `ks_on_retire` keeps S8a's table re-creation (its own transaction text) | idem |
| 2 | `t6-transitions-replace`, `t6-transitions-cont-replace` | all PASS (81/0) | idem |
| 3 | `g0-concurrent` | control: every connection re-admitted after the commit; test: zero successful `flow_offload_add` returns after the commit and nothing offloaded, every round, both families | sets replaced, not flushed |
| 4 | `t2-admission-nodiag`, `t5-firewall-nodiag` | all PASS (37/0, 113/0), the slow path counted in the separate table `s8diag` | the diagnostic set changes no verdict |
| 5 | `t1-modes-vlan-pppoe` | observe: hits in both directions (the flowtable's ingress parses an outer VLAN tag, accelerated on veth, and the PPPoE session header: up to two encapsulations, `NF_FLOW_TABLE_ENCAP_MAX`), LAN NEIGH and uplink NEIGH as for PPPoE with the lower listed on 6.1, no bare IP frame on the provider's VLAN and no untagged frame on its lower device | v6.18 forward path as v6.1; whether the order of the encapsulations in the route's tuple matches the order parsed from the packet is not established from the source: the steady-state check in both directions decides it |

Note: t1's kernel test `[[ $(uname -r) == 6.1* ]]` also matches 6.18, which gives 6.18 the 6.1 expectations, the ones this manifest states.
