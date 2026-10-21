#!/usr/bin/env python3
"""S8b Q1/Q3 production summary (plan: Q1 statistics, criteria 1 and 2).

  q1-result.py --cells CELLFILE... --ab N -- OUT...   (q1-blocks.sh outputs)

The experimental unit is the block. A1/A2 blocks (labels blk-CELL-bK-POS,
POS 1..4 = A1 A2 A2 A1): gain = 1 - (c(A2a) + c(A2b)) / (c(A1a) + c(A1b)),
c = cycles per forwarded packet; for the mix (kind=mix) the cost ratio
(c(A2a) + c(A2b)) / (c(A1a) + c(A1b)) with c = cycles per completed
exchange, plus the long-flow check (A2's payload rate within 1% of A1's,
per block). A0/A3 groups (blk-CELL-ab-bK-POS, A0 A3 A3 A0): the same
statistics for A3 against A0, over their own groups. Per cell: median and
a bootstrap 95% percentile interval of the median, resampling blocks
(10 000 resamples, fixed seed), and every block's value.

Criterion 1 (cells of kinds tcp and udp named with "-80"): median gain at
least 0.40. Criterion 2 (mix cells): upper bound of the interval of the
cost ratio at most 1.05 and every block within the long-flow check.

Completeness (pilot results review): the cell files give the
prescribed blocks per cell, --ab the A0/A3 groups per A1/A2 cell (0 for
reported cells run without AB_AFTER). A verdict is FINAL only when every
cell of the manifest has all its blocks, every block has its four
positions exactly once and in the arm order; otherwise every line says
PROVISIONAL and the gaps are listed.
"""
import argparse
import random
import re
import statistics
import sys
from collections import defaultdict


def boot(xs, n=10000, seed=1):
    rnd = random.Random(seed)
    meds = sorted(statistics.median(rnd.choices(xs, k=len(xs))) for _ in range(n))
    return meds[int(0.025 * n)], meds[int(0.975 * n) - 1]


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--cells", nargs="+", required=True)
    a.add_argument("--ab", type=int, required=True)
    a.add_argument("outs", nargs="+")
    o = a.parse_args()
    expect = {}
    for path in o.cells:
        for line in open(path):
            if line.strip() and not line.startswith("#"):
                f = line.split()
                expect[(f[0], False)] = int(f[1])
                if o.ab:
                    expect[(f[0], True)] = o.ab
    runs, gaps = defaultdict(dict), []
    for path in o.outs:
        for line in open(path, errors="replace"):
            if not line.startswith("label=blk-"):
                continue
            d = dict(x.split("=", 1) for x in line.split() if "=" in x)
            m = re.fullmatch(r"blk-(.+?)(-ab)?-b(\d+)-(\d)", d["label"])
            key, pos = (m.group(1), bool(m.group(2)), int(m.group(3))), int(m.group(4))
            if pos in runs[key]:
                gaps.append(f"duplicate {d['label']}")
            runs[key][pos] = d
    order = {False: ["A1", "A2", "A2", "A1"], True: ["A0", "A3", "A3", "A0"]}
    cells = defaultdict(list)
    for (cell, ab, k), r in sorted(runs.items()):
        if sorted(r) != [1, 2, 3, 4] or [r[p]["arm"] for p in (1, 2, 3, 4)] != order[ab]:
            gaps.append(f"incomplete or misordered blk-{cell}{'-ab' if ab else ''}-b{k}")
            continue
        mix = r[1]["kind"] == "mix"
        key = "cyc_exch" if mix else "cyc_pkt"
        c = {p: float(r[p][key]) for p in r}
        ratio = (c[2] + c[3]) / (c[1] + c[4])
        lf_ok = True
        if mix:
            lf = {p: float(r[p].get("lf_bps", 0)) for p in r}
            lf_ok = abs((lf[2] + lf[3]) / (lf[1] + lf[4]) - 1) <= 0.01
        cells[(cell, ab)].append((k, ratio, mix, lf_ok, r[1]["kind"]))
    for key, n in sorted(expect.items()):
        if len(cells.get(key, [])) != n:
            gaps.append(f"{key[0]}{' A0/A3' if key[1] else ''}: {len(cells.get(key, []))} of {n} blocks")
    for key in cells:
        if key not in expect:
            gaps.append(f"{key[0]}: not in the manifest")
    state = "PROVISIONAL" if gaps else "FINAL"
    for (cell, ab), bl in sorted(cells.items()):
        mix, kind = bl[0][2], bl[0][4]
        vals = [x[1] if mix else 1 - x[1] for x in bl]
        what = "cost ratio" if mix else "gain"
        arms = "A3/A0" if ab else "A2/A1"
        med = statistics.median(vals)
        lo, hi = boot(vals) if len(vals) > 1 else (med, med)
        verdict = ""
        if not ab and mix:
            bad = [x[0] for x in bl if not x[3]]
            verdict = f" criterion 2 {state}: {'PASS' if hi <= 1.05 and not bad else 'FAIL'} (upper {hi:.4f}, long-flow check failing in blocks {bad or 'none'})"
        elif not ab and kind in ("tcp", "udp") and "-80" in cell:
            verdict = f" criterion 1 {state}: {'PASS' if med >= 0.40 else 'FAIL'}"
        print(f"{cell} {arms}: {len(vals)} blocks, median {what} {med:.4f}, 95% [{lo:.4f}, {hi:.4f}]{verdict}")
        print("    blocks " + " ".join(f"{v:.3f}" for v in vals))
    print(f"{state}" + "".join(f"\n  {g}" for g in gaps))


if __name__ == "__main__":
    main()
