#!/usr/bin/env python3
"""S8b Q1 duration pilot (run budget item 2): 20 s or 60 s per class.

  q1-pilot.py OUT   (q1-blocks.sh output, PILOT=1, cells NAME-20 / NAME-60)

Per block (labels blk-NAME-bK-POS, POS 1..4 = A1 A2 A2 A1) the gain is
1 - (c(A2a) + c(A2b)) / (c(A1a) + c(A1b)), with c the cycles per forwarded
packet, or for the mix (kind=mix) the cycles per completed exchange
(criterion 2's cost; there the ratio is reported as cost ratio = 1 - gain).
Per cell: median and IQR of the block gains, and the medians of completed
exchanges per second and long-flow payload rate (mix, lf_bps), with the
per-block check that A2's long-flow rate is within 1% of A1's. Rule, frozen in
the spike plan: 20 s is kept for a class if IQR(20) <= 1.5 x IQR(60) and the
medians differ by at most 2 points (gain or cost ratio; for the mix also
the completed-exchange and long-flow rates, relative); otherwise 60 s.
"""
import re
import statistics
import sys
from collections import defaultdict


def quart(xs):
    q = statistics.quantiles(xs, n=4, method="inclusive")
    return q[0], q[2]


def main():
    runs = defaultdict(dict)   # (name, block) -> pos -> row
    for line in open(sys.argv[1], errors="replace"):
        if not line.startswith("label=blk-"):
            continue
        d = dict(x.split("=", 1) for x in line.split() if "=" in x)
        m = re.fullmatch(r"blk-(.+)-b(\d+)-(\d)", d["label"])
        runs[(m.group(1), int(m.group(2)))][int(m.group(3))] = d
    cells = defaultdict(list)
    for (name, k), r in sorted(runs.items()):
        if len(r) < 4:
            continue
        mix = r[1]["kind"] == "mix"
        key = "cyc_exch" if mix else "cyc_pkt"
        c = {p: float(r[p][key]) for p in r}
        gain = 1 - (c[2] + c[3]) / (c[1] + c[4])
        exch = statistics.mean(int(r[p].get("exch_win", 0)) / float(r[p]["window_s"]) for p in r)
        lf = {p: float(r[p].get("lf_bps", 0)) for p in r}
        byts = statistics.mean(lf.values()) / 8
        lf_ok = not mix or abs((lf[2] + lf[3]) / (lf[1] + lf[4]) - 1) <= 0.01
        cells[name].append((k, gain, exch, byts, mix, lf_ok))
    summ = {}
    for name, bl in sorted(cells.items()):
        g = [x[1] for x in bl]
        lo, hi = quart(g) if len(g) >= 2 else (g[0], g[0])
        s = {"n": len(g), "med": statistics.median(g), "iqr": hi - lo, "mix": bl[0][4],
             "lf_bad": [x[0] for x in bl if not x[5]],
             "exch": statistics.median(x[2] for x in bl), "bytes": statistics.median(x[3] for x in bl)}
        summ[name] = s
        what = "cost ratio" if s["mix"] else "gain"
        val = 1 - s["med"] if s["mix"] else s["med"]
        print(f"{name}: blocks {s['n']}, median {what} {val:.4f}, IQR {s['iqr']:.4f}"
              + (f", exchanges/s {s['exch']:.1f}, long flows {s['bytes'] * 8 / 1e6:.2f} Mb/s,"
                 f" blocks failing the 1% long-flow check: {s['lf_bad'] or 'none'}" if s["mix"] else "")
              + "; per block " + " ".join(f"{x[1]:+.3f}" for x in bl))
    for name in sorted(summ):
        if not name.endswith("-20") or name[:-3] + "-60" not in summ:
            continue
        a, b = summ[name], summ[name[:-3] + "-60"]
        iqr_ok = a["iqr"] <= 1.5 * b["iqr"]
        med_d = abs(a["med"] - b["med"]) * 100
        ok = iqr_ok and med_d <= 2
        extra = ""
        if a["mix"]:
            ed = abs(a["exch"] / b["exch"] - 1) * 100
            bd = abs(a["bytes"] / b["bytes"] - 1) * 100
            lf_bad = a["lf_bad"] + b["lf_bad"]
            ok = ok and ed <= 2 and bd <= 2 and not lf_bad
            extra = f", exchanges differ {ed:.2f}%, long flows differ {bd:.2f}%, blocks failing the long-flow check {lf_bad or 'none'}"
        print(f"DECISION {name[:-3]}: IQR20/IQR60 = {a['iqr'] / b['iqr'] if b['iqr'] else float('inf'):.2f}"
              f" (<= 1.5: {iqr_ok}), medians differ {med_d:.2f} points{extra} -> {'20 s' if ok else '60 s'}")


if __name__ == "__main__":
    main()
