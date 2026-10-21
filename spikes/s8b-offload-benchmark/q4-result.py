#!/usr/bin/env python3
"""S8b Q4: criterion 3 from q4-blocks.sh outputs.

  q4-result.py --cells CELLFILE -- OUT...

Per block (A1 A2 A2R A2R A2 A1), with C the all-core cycles per forwarded
packet of a run: G0 = 1 - (C(A2a) + C(A2b)) / (C(A1a) + C(A1b)), G1 the
same with the A2R runs, retention R = G1 / G0 = (C(A1) - C(A2R)) /
(C(A1) - C(A2)) with each arm's two runs summed; the same with CPU 2's
cycles beside it (reported, not deciding). Also per block: the absolute
saving of A2 and of A2R against A1 (all-core cycles per second), each
arm's forwarded packets per second, the loss observations in the window
(UDP echoes lost, TCP segments retransmitted) and over the run, the
retirements' achieved rate, wall time and offloaded counts.

Criterion 3 (frozen 2026-10-18), on the cell of kind "decide" (one
retirement per second, 10 messages/s per flow): PASS if G0 > 0 in every
block, the median R >= 0.5, and no loss observed in any A2R run's window
while every A1 and A2 window is clean; if a baseline window has a loss
observation, the loss part is NEEDS-ATTRIBUTION and the verdict is not
PASS. The median R comes with a bootstrap 95% interval over blocks (10 000
resamples). FINAL only when the deciding cell's blocks are all present,
each exactly once with six runs in arm order and one configuration across
the cell matching the frozen one (FROZEN); duplicates, unexpected labels or
other configurations are errors. Cells of kind "explore" get no verdict.
"""
import argparse
import random
import statistics
import sys

FROZEN = "tcp:400,udp:100,msg:10,size:200,w:20,settle:5,d:60"
ORDER = ["A1", "A2", "A2R", "A2R", "A2", "A1"]


def rows(paths):
    for p in paths:
        for line in open(p):
            if line.startswith("label="):
                yield dict(x.split("=", 1) for x in line.split() if "=" in x)


def lossw(r):
    return int(r["udp_lost_win_v4"]) + int(r["udp_lost_win_v6"]) + int(r["retrans_win"])


def lossr(r):
    return int(r["udp_lost_run_v4"]) + int(r["udp_lost_run_v6"]) + int(r["retrans_run"])


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--cells", required=True)
    a.add_argument("--any-cfg", action="store_true", help="smoke tests: accept another configuration (never FINAL)")
    a.add_argument("outs", nargs="+")
    o = a.parse_args()
    cells = [l.split() for l in open(o.cells) if l.strip() and not l.startswith("#")]
    names = {c[0] for c in cells}
    blocks, errors = {}, []
    for r in rows(o.outs):
        base, pos = r["label"].rsplit("-", 1)
        name = base[len("blk-"):].rsplit("-b", 1)[0]
        if name not in names:
            errors.append(f"unexpected label {r['label']}")
            continue
        b = blocks.setdefault(base, {})
        if int(pos) in b:
            errors.append(f"duplicate {r['label']}")
        b[int(pos)] = r
    final = not errors and not o.any_cfg
    decided = False
    for name, nb, rate, kind in cells:
        res = []
        for k in range(1, int(nb) + 1):
            b = blocks.get(f"blk-{name}-b{k}")
            if not b:
                continue
            if sorted(b) != list(range(1, 7)) or [b[p]["arm"] for p in range(1, 7)] != ORDER:
                errors.append(f"blk-{name}-b{k}: positions or arm order")
                continue
            cfgs = {b[p]["cfg"] for p in b}
            if len(cfgs) != 1 or (cfgs != {FROZEN} and not o.any_cfg):
                errors.append(f"blk-{name}-b{k}: configuration {cfgs}")
                continue
            if any(float(b[p]["rate"]) != float(rate) or b[p]["kind"] != kind for p in b):
                errors.append(f"blk-{name}-b{k}: rate or kind differs from the cell")
                continue
            out = {"k": k}
            for m in ("cyc_pkt_all", "cyc_pkt_cpu2"):
                c = {p: float(b[p][m]) for p in b}
                a1, a2, a2r = c[1] + c[6], c[2] + c[5], c[3] + c[4]
                g0, g1 = 1 - a2 / a1, 1 - a2r / a1
                out[m] = (g0, g1, g1 / g0 if g0 > 0 else None)
            cs = {p: float(b[p]["cyc_all"]) / float(b[p]["window_s"]) for p in b}
            out["save"] = ((cs[1] + cs[6] - cs[2] - cs[5]) / 2e6, (cs[1] + cs[6] - cs[3] - cs[4]) / 2e6)
            out["pps"] = [int(b[p]["fwd_pps"]) for p in range(1, 7)]
            out["lw"] = [lossw(b[p]) for p in range(1, 7)]
            out["lr"] = [lossr(b[p]) for p in range(1, 7)]
            out["ret"] = [(b[p]["ret_rate"], b[p]["ret_ms_p50"], b[p]["ret_ms_max"], b[p]["ret_skipped"]) for p in (3, 4)]
            out["off"] = [(b[p]["off0"], b[p]["off1"]) for p in (2, 3, 4, 5)]
            res.append(out)
        print(f"{name} ({kind}, retirements {rate}/s): {len(res)} of {nb} blocks")
        for x in res:
            g0, g1, r = x["cyc_pkt_all"]
            h0, h1, hr = x["cyc_pkt_cpu2"]
            fr = lambda v: "n/a" if v is None else f"{v:.3f}"
            print(f"  b{x['k']}: all cores G0 {g0:.4f} G1 {g1:.4f} R {fr(r)} | CPU 2 G0 {h0:.4f} G1 {h1:.4f} R {fr(hr)}")
            print(f"      saving vs A1, M cycles/s: A2 {x['save'][0]:.1f}, A2R {x['save'][1]:.1f}; fwd_pps {x['pps']}")
            print(f"      loss in window {x['lw']}, over the run {x['lr']}; A2R rate/p50/max ms/skipped {x['ret']}; off0/off1 A2,A2R,A2R,A2 {x['off']}")
        if kind != "decide":
            continue
        decided = True
        complete = len(res) == int(nb)
        final = final and complete
        if not res:
            print("  criterion 3: no complete block")
            continue
        g0_ok = all(x["cyc_pkt_all"][0] > 0 for x in res)
        rs = [x["cyc_pkt_all"][2] for x in res]
        if g0_ok:
            med = statistics.median(rs)
            rnd = random.Random(1)
            boot = sorted(statistics.median(rnd.choices(rs, k=len(rs))) for _ in range(10000))
            print(f"  median R (all cores) {med:.3f}, 95% [{boot[249]:.3f}, {boot[9749]:.3f}]; CPU 2 median R {statistics.median(x['cyc_pkt_cpu2'][2] or 0 for x in res):.3f}")
        else:
            med = float("nan")
            print("  G0 <= 0 in some block: R undefined there")
        base_clean = all(x["lw"][p] == 0 for x in res for p in (0, 1, 4, 5))
        a2r_clean = all(x["lw"][p] == 0 for x in res for p in (2, 3))
        loss = "clean" if a2r_clean and base_clean else ("NEEDS-ATTRIBUTION" if not base_clean else "FAIL")
        verdict = "PASS" if g0_ok and med >= 0.5 and loss == "clean" else ("NOT-PASS (loss needs attribution)" if loss == "NEEDS-ATTRIBUTION" and g0_ok and med >= 0.5 else "FAIL")
        print(f"  criterion 3 {'FINAL' if complete and final else 'PROVISIONAL'}: {verdict} (G0 > 0 in every block: {g0_ok}; median R >= 0.5: {g0_ok and med >= 0.5}; loss: {loss})")
    for e in errors:
        print("ERROR " + e)
    print("FINAL" if final and decided else "PROVISIONAL")


if __name__ == "__main__":
    sys.exit(main())
