#!/usr/bin/env python3
"""S8b Q5: criterion 4 from q5-interval.sh's validation output.

  q5-result.py [--runs N] OUT

Validation observations only (labels v4-dD-aK, v6-dD-aK; exploratory rows,
other delays or duplicates are errors). Per family: observations, their
outcomes, the interval's median, p99 and maximum over the ok outcomes, runs
at or above 50 ms and above 200 ms (unrounded values; every non-ok outcome
counts as a failure above both), the medians of the watcher's milestones
(notification, retirement start and completion) and of the first packet
through the new uplink, the largest probe spacing around the transition, and the
interval in run order (first, middle and last third), all in ms from the
insertion's return.

Criterion 4 (owner, 2026-10-13; evidence for the owner's decision, not a
gate, owner 2026-10-18): acceptance FAIL if any observation exceeds 200 ms
or fails, or the median exceeds 50 ms; target: all N under 50 ms supports
"p99 under 50 ms with 95% confidence for this measured workload" (0.99^300
= 0.049, assuming independent observations: serial attempts sharing one
watcher and one background load, stated so), otherwise the distribution is
stated. FINAL only with exactly N observations per family at one delay.
"""
import argparse
import statistics
import sys


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--runs", type=int, default=300)
    a.add_argument("out")
    o = a.parse_args()
    rows = [dict(x.split("=", 1) for x in l.split()) for l in open(o.out) if l.startswith("label=")]
    errors = []
    labels = [r["label"] for r in rows]
    if len(set(labels)) != len(labels):
        errors.append("duplicate labels")
    if any(not (r["label"].startswith("v4-d") or r["label"].startswith("v6-d")) for r in rows):
        errors.append("rows other than validation observations")
    delays = {r["delay_ms"] for r in rows}
    if len(delays) != 1:
        errors.append(f"several delays {sorted(delays)}")
    final = not errors
    for f in ("4", "6"):
        r = [x for x in rows if x["fam"] == f]
        if not r:
            print(f"v{f}: no observations"); final = False; continue
        outs = {k: sum(1 for x in r if x["outcome"] == k) for k in sorted({x["outcome"] for x in r})}
        good = [x for x in r if x["outcome"] == "ok"]
        iv = sorted(float(x["interval_ms"]) for x in good)
        failed = len(r) - len(good)
        q = lambda p: iv[min(len(iv) - 1, round(p * (len(iv) - 1)))] if iv else float("nan")
        med = lambda k: statistics.median(float(x[k]) for x in good if x[k] != "-")
        ge50 = sum(v >= 50 for v in iv) + failed
        gt200 = sum(v > 200 for v in iv) + failed
        print(f"v{f}: {len(r)} observations, outcomes {outs}; interval (ok) median {statistics.median(iv):.3f} ms, p99 {q(0.99):.3f}, max {iv[-1]:.3f}; "
              f">= 50 ms or failed: {ge50}, > 200 ms or failed: {gt200}; stale packets median {statistics.median(int(x['stale']) for x in good)}")
        print(f"    medians from the insertion's return: notification {med('notify_ms'):.3f}, retirement start {med('submit_ms'):.3f}, "
              f"completion {med('done_ms'):.3f}, first through the new uplink {med('first_new_ms'):.3f} ms; insertion command {med('insert_ms'):.3f} ms; "
              f"probe spacing around the transition max {max(float(x['gap_ms']) for x in good if x['gap_ms'] != '-'):.3f} ms; "
              f"missing datagrams within 0.5 s of the return median {statistics.median(int(x['missing_near']) for x in r)}, max {max(int(x['missing_near']) for x in r)} (whole attempt median {statistics.median(int(x['missing']) for x in r)}); "
              f"retirements per insertion {sorted({x['nsubmit'] for x in r})}")
        thirds = [r[i * len(r) // 3:(i + 1) * len(r) // 3] for i in range(3)]
        print("    run order, interval median per third: " + ", ".join(
            f"{statistics.median(float(x['interval_ms']) for x in t):.3f}" for t in thirds if t))
        acc = "FAIL" if gt200 or statistics.median(iv) > 50 else "PASS"
        tgt = (f"all {len(r)} under 50 ms: p99 under 50 ms with 95% confidence for this measured workload (independence assumed)"
               if ge50 == 0 and len(r) >= 300 else f"{ge50} at or above 50 ms or failed: the distribution is stated")
        complete = len(r) == o.runs
        final = final and complete
        print(f"    criterion 4 v{f} {'FINAL' if complete else 'PROVISIONAL'}: acceptance {acc}; target: {tgt}")
    for e in errors:
        print("ERROR " + e)
    print("FINAL" if final else "PROVISIONAL")


if __name__ == "__main__":
    sys.exit(main())
