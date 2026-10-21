#!/usr/bin/env python3
"""S8b Q1: production progress on the Pi's text console (tty1).

  q1-status.py PHASE=CELLFILE=OUT[=AB] ...   (one argument per phase)

Every 60 s redraws /dev/tty1: per phase, the blocks done out of the
blocks planned (cells x blocks, plus A0/A3 groups when AB is given), the
invalid runs repeated so far, the last block finished, and an estimate of
the remaining time from the cells' durations (4 runs of warm-up + window
+ 10 s each). Reads only the runner's files; run pinned off the router's
CPU (taskset -c 0), with the console cursor blink off.
"""
import os
import sys
import time


def plan(cellfile, ab):
    cells = []
    for line in open(cellfile):
        if line.strip() and not line.startswith("#"):
            f = line.split()
            per_block = 4 * (int(f[3]) + int(f[2]) + 10) + (10 if f[4] in ("conn", "mix") else 0)
            cells.append((f[0], int(f[1]), per_block))
    total = sum(n + ab for _, n, _ in cells)
    return cells, total


def done_blocks(out):
    try:
        return [line.split()[-1] for line in open(out + ".done")]
    except OSError:
        return []


def phase_status(name, cellfile, out, ab):
    cells, total = plan(cellfile, ab)
    done = set(done_blocks(out))
    remaining_s = 0
    for cell, n, per_block in cells:
        for k in range(1, n + 1):
            if f"blk-{cell}-b{k}" not in done:
                remaining_s += per_block
        remaining_s += per_block * max(0, ab - sum(1 for d in done if d.startswith(f"blk-{cell}-ab-")))
    try:
        invalid = sum(1 for _ in open(out + ".invalid"))
    except OSError:
        invalid = 0
    last = ""
    try:
        with open(out.rsplit(".", 1)[0] + ".log", errors="replace") as f:
            for line in f:
                if " block " in line or "GIVING-UP" in line or "NO-CELLS" in line or "REVISION" in line:
                    last = line.strip()
    except OSError:
        pass
    return len(done), total, invalid, last, remaining_s


def bar(frac, width=40):
    n = int(frac * width)
    return "[" + "#" * n + "." * (width - n) + "]"


def main():
    phases = []
    for arg in sys.argv[1:]:
        p = arg.split("=")
        phases.append((p[0], p[1], p[2], int(p[3]) if len(p) > 3 else 0))
    while True:
        lines = ["", "  PolyWAN S8b Q1 - production on this Pi", "  " + time.strftime("%a %d %b %Y  %H:%M"), ""]
        eta = 0
        for name, cellfile, out, ab in phases:
            d, t, inv, last, rem = phase_status(name, cellfile, out, ab)
            eta += rem
            lines += [f"  {name}: {d} / {t} blocks  {bar(d / t if t else 0)}",
                      f"    invalid runs repeated: {inv}",
                      f"    last: {last[:70]}", ""]
        active = os.system("systemctl is-active -q s8r-q1-prod") == 0
        lines += [f"  runner: {'RUNNING' if active else 'STOPPED'}",
                  f"  estimated time left: {eta // 3600} h {eta % 3600 // 60:02d} min"
                  + (f"  (about {time.strftime('%a %H:%M', time.localtime(time.time() + eta))})" if active else ""),
                  "", "  Please do not touch the Pi or its cables until this finishes."]
        try:
            with open("/dev/tty1", "w") as tty:
                tty.write("\033[2J\033[H\033[?25l" + "\n".join(lines) + "\n")
        except OSError:
            pass
        time.sleep(60)


if __name__ == "__main__":
    main()
