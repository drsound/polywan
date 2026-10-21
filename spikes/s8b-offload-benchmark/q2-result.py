#!/usr/bin/env python3
"""S8b Q2 production summary (Q2 operating plan; Q2 plan review, findings
4 and 7).

  q2-result.py --cells CELLFILE... -- OUT...   (q2-blocks.sh outputs)

The experimental unit is the block (labels blk-CELL-bK-POS, POS 1..4 = A1
A2 A2 A1): gain = 1 - (c(A2a) + c(A2b)) / (c(A1a) + c(A1b)), with c the
router's whole-system cycles per forwarded frame (physical TX frames of
the two NICs), raw (cyc_frame) and baseline-adjusted (cyc_frame_adj: the
run's adjacent idle baseline subtracted); for TCP also cycles per
delivered megabyte, raw and adjusted (cyc_mb, cyc_mb_adj: each run's
cycles over its delivered bytes, recv_bps x window), reported, not
deciding (production review). Per cell and metric: median and
a bootstrap 95% percentile interval of the median, resampling blocks
(10 000 resamples, fixed seed), and every block's value. A sign that the
two metrics do not share (raw against adjusted median) is reported as
indeterminate: a noisy baseline must not set it. Also per cell: the
frames each arm forwarded (A2/A1; TCP also the data direction's and the
reverse direction's frames), the median
cycles per frame of each arm, the router's busiest CPU.

How a (b) cell maps to the UDP decision (for the owner, not a gate; agreed
2026-10-16): gain at least 0.40, UDP as TCP; positive below 0.40, "both
protocols, TCP decides"; zero or negative, TCP-only offload.

Completeness: the cell files give the prescribed blocks (exactly 1..N)
and the definition of every cell; a run whose kind, family, arguments or
window warm-up differ from its cell's is not used; a block whose arms
forwarded unequal work (q2work.py: UDP forwarded frame rate A2/A1 beyond
1%; TCP the data direction's frame rate beyond 1% or the delivered bytes
beyond 0.1%) is listed. The summary is FINAL only when every cell has all
its blocks, every block its four positions exactly once and in the arm
order, and nothing is listed; otherwise PROVISIONAL with the gaps listed.
A median whose interval includes zero is reported as uncertain, without a
protocol mapping.
"""
import argparse
import os
import random
import re
import statistics
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import q2work  # noqa: E402


def boot(xs, n=10000, seed=1):
    rnd = random.Random(seed)
    meds = sorted(statistics.median(rnd.choices(xs, k=len(xs))) for _ in range(n))
    return meds[int(0.025 * n)], meds[int(0.975 * n) - 1]


def udp_map(g):
    if g >= 0.40:
        return "UDP as TCP"
    if g > 0:
        return "both protocols, TCP decides"
    return "TCP-only offload"


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--cells", nargs="+", required=True)
    a.add_argument("outs", nargs="+")
    o = a.parse_args()
    expect = {}
    for path in o.cells:
        for line in open(path):
            if line.strip() and not line.startswith("#"):
                f = line.split()
                # name -> blocks, and the definition every run must carry (driver review, finding 8)
                expect[f[0]] = (int(f[1]), {"dur": float(f[2]), "warm": f[3], "kind": f[4], "fam": f[5], "args": "/".join(f[6:])})
    runs, gaps = defaultdict(dict), []
    for path in o.outs:
        for line in open(path, errors="replace"):
            if not line.startswith("label=blk-"):
                continue
            d = dict(x.split("=", 1) for x in line.split() if "=" in x)
            m = re.fullmatch(r"blk-(.+?)-b(\d+)-(\d)", d["label"])
            key, pos = (m.group(1), int(m.group(2))), int(m.group(3))
            want = expect.get(m.group(1), (0, None))[1]
            if want and (d["kind"], d["fam"], d["args"], d.get("warm")) != (want["kind"], want["fam"], want["args"], want["warm"]) \
                    or want and abs(float(d["window_s"]) - want["dur"]) > 0.01 * want["dur"]:
                gaps.append(f"{d['label']}: not the cell's definition ({d['kind']} v{d['fam']} {d['args']} {d['window_s']} s)")
                continue
            if pos in runs[key]:
                gaps.append(f"duplicate {d['label']}")
            runs[key][pos] = d
    cells = defaultdict(list)
    for (cell, k), r in sorted(runs.items()):
        if sorted(r) != [1, 2, 3, 4] or [r[p]["arm"] for p in (1, 2, 3, 4)] != ["A1", "A2", "A2", "A1"]:
            gaps.append(f"incomplete or misordered blk-{cell}-b{k}")
            continue
        cells[cell].append((k, r))
    for cell, (n, _) in sorted(expect.items()):   # exactly blocks 1..N (production review, round 5)
        got = sorted(k for k, _ in cells.get(cell, []))
        if got != list(range(1, n + 1)):
            gaps.append(f"{cell}: blocks {','.join(map(str, got)) or 'none'} of 1..{n}")
    for cell in cells:
        if cell not in expect:
            gaps.append(f"{cell}: not in the cell files")
    for cell, bl in cells.items():   # equal work between the arms (driver review, finding 4)
        for k, r in bl:
            for why in q2work.problems(r, r[1]["kind"]):
                gaps.append(f"blk-{cell}-b{k}: {why}")
    state = "PROVISIONAL" if gaps else "FINAL"
    for cell, bl in sorted(cells.items()):
        kind = bl[0][1][1]["kind"]
        print(f"== {cell} ({kind}, args {bl[0][1][1]['args']}): {len(bl)} blocks")
        med, ci = {}, {}
        if kind == "tcp":
            for _, r in bl:
                for d in r.values():
                    mb = float(d["recv_bps"]) * float(d["window_s"]) / 8e6
                    d["cyc_mb"], d["cyc_mb_adj"] = float(d["cycles"]) / mb, float(d["cyc_adj"]) / mb
        for metric in ("cyc_frame", "cyc_frame_adj") + (("cyc_mb", "cyc_mb_adj") if kind == "tcp" else ()):
            vals = []
            for k, r in bl:
                c = {p: float(r[p][metric]) for p in r}
                vals.append(1 - (c[2] + c[3]) / (c[1] + c[4]))
            m = statistics.median(vals)
            lo, hi = boot(vals) if len(vals) > 1 else (m, m)
            if metric.startswith("cyc_frame"):   # the deciding metrics
                med[metric], ci[metric] = m, (lo, hi)
            print(f"  gain {metric:13s} median {m:.4f}, 95% [{lo:.4f}, {hi:.4f}]; blocks " + " ".join(f"{v:.3f}" for v in vals))
        work = [q2work.ratio(r, lambda d: float(d["fwd_pps"])) for _, r in bl]
        c1 = statistics.median(float(r[p]["cyc_frame"]) for _, r in bl for p in (1, 4))
        c2 = statistics.median(float(r[p]["cyc_frame"]) for _, r in bl for p in (2, 3))
        util = lambda p: statistics.median(max(float(v) for k, v in r[p].items() if k.startswith("util_cpu")) for _, r in bl)
        print(f"  forwarded frame rate A2/A1 per block: min {min(work):.4f} max {max(work):.4f}; cycles/frame median A1 {c1:.0f} A2 {c2:.0f}; "
              f"busiest router CPU median A1 {util(1):.3f} A2 {util(2):.3f}")
        if kind == "tcp":
            e = q2work.egress(bl[0][1])
            data = [q2work.ratio(r, lambda d: float(d[e]) / float(d["window_s"])) for _, r in bl]
            rev = [q2work.reverse_ratio(r) for _, r in bl]
            byt = [q2work.ratio(r, lambda d: float(d["recv_bps"])) for _, r in bl]
            print(f"  data-direction frame rate A2/A1: min {min(data):.4f} max {max(data):.4f}; "
                  f"delivered bytes: min {min(byt):.5f} max {max(byt):.5f}; "
                  f"reverse-direction frames (not gating): min {min(rev):.4f} max {max(rev):.4f}")
        raw, adj = med["cyc_frame"], med["cyc_frame_adj"]
        crosses = [m for m in ci if ci[m][0] <= 0 <= ci[m][1]]
        if (raw > 0) != (adj > 0):
            print(f"  sign indeterminate (raw {raw:.4f}, adjusted {adj:.4f}) [{state}]")
        elif crosses:
            print(f"  uncertain: the interval of {', '.join(crosses)} includes zero [{state}]")
        elif kind == "udp":
            print(f"  UDP mapping (owner decides): {udp_map(min(raw, adj, key=abs))} [{state}]")
    print(state + "".join(f"\n  {g}" for g in gaps))


if __name__ == "__main__":
    main()
