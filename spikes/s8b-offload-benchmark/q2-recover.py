#!/usr/bin/env python3
"""S8b Q2: block attempts re-selected under the current equal-work rule
(production review, point 3).

  q2-recover.py --cellfile CELLFILE --cells NAME... --out SELECTED OUT

The rule of q2-blocks.sh's first production revision (e17626c) gated TCP
on the forwarded frame rate, which includes the reverse direction's frames
(an outcome: their count varies between runs), so its accepted attempts
were selected on it. For every block of the named cells, this takes the
earliest complete attempt (four positions, every line of the block the
group names, arm order A1 A2 A2 A1) whose runs all pass q2valid.py
(unchanged, with the cell's prescribed duration from CELLFILE) and whose
arms pass q2work.py (the current rule); attempts come from OUT.invalid ("block BASE not comparable"
groups, in file order) and then OUT (the accepted one, always the last).
Retries are never counted as further blocks. SELECTED gets every other
line of OUT unchanged and, per block of the named cells, the selected
attempt's lines after a manifest comment (a block without a passing
attempt gets its comment alone); the manifest is also printed.
"""
import argparse
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import q2work  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def base(label):
    return label.rsplit("-", 1)[0]


def valid(line, dur):
    out = subprocess.run([sys.executable, os.path.join(HERE, "q2valid.py"), "--dur", dur, "--base", "10"],
                         input=line, capture_output=True, text=True)
    return out.returncode == 0 and not out.stdout.strip()


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--cellfile", required=True)
    a.add_argument("--cells", nargs="+", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("src")
    o = a.parse_args()
    dur = {}
    for line in open(o.cellfile):
        if line.strip() and not line.startswith("#"):
            dur[line.split()[0]] = line.split()[2]
    missing = [c for c in o.cells if c not in dur]
    if missing:
        sys.exit(f"not in {o.cellfile}: {' '.join(missing)}")
    ours = lambda label: any(label.startswith(f"blk-{c}-b") for c in o.cells)
    attempts = {}   # block base -> [(source, [lines])]
    group = None
    for line in open(o.src + ".invalid", errors="replace"):
        m = re.match(r"(\S+) block (\S+) not comparable \((.*)\):$", line.strip())
        if m:
            group = (f".invalid {m.group(1)} ({m.group(3)})", [])
            attempts.setdefault(m.group(2), []).append(group)
        elif line.startswith("label=") and group:
            group[1].append(line.strip())
        else:
            group = None   # a per-run invalid line: not part of a block attempt
    kept, accepted = [], {}
    for line in open(o.src, errors="replace"):
        if line.startswith("label=") and ours(q2work.parse(line)["label"]):
            accepted.setdefault(base(q2work.parse(line)["label"]), []).append(line.strip())
        else:
            kept.append(line.rstrip("\n"))
    for b, lines in accepted.items():
        attempts.setdefault(b, []).append(("accepted", lines))
    manifest, chosen = [], []
    for b in sorted(attempts, key=lambda b: (b.rsplit("-b", 1)[0], int(b.rsplit("-b", 1)[1]))):
        if not ours(b + "-1"):
            continue
        pick = None
        for i, (src, lines) in enumerate(attempts[b]):
            if any(base(q2work.parse(x)["label"]) != b for x in lines):
                continue
            r = {int(q2work.parse(x)["label"].rsplit("-", 1)[1]): q2work.parse(x) for x in lines}
            if len(lines) != 4 or sorted(r) != [1, 2, 3, 4] or [r[p]["arm"] for p in (1, 2, 3, 4)] != ["A1", "A2", "A2", "A1"]:
                continue
            if all(valid(x, dur[b[4:].rsplit("-b", 1)[0]]) for x in lines) and not q2work.problems(r, r[1]["kind"]):
                pick = (i, src, lines)
                break
        if pick is None:
            manifest.append(f"# q2-recover: {b}: no attempt passes ({len(attempts[b])} attempts)")
            chosen.append(manifest[-1])
            continue
        manifest.append(f"# q2-recover: {b}: attempt {pick[0] + 1} of {len(attempts[b])}, {pick[1]}")
        chosen += [manifest[-1]] + pick[2]
    with open(o.out, "w") as f:
        f.write("\n".join(kept + chosen) + "\n")
    print("\n".join(manifest))


if __name__ == "__main__":
    main()
