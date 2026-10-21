#!/usr/bin/env python3
"""S8b Q4: retirements at a fixed rate until SIGTERM.

  ip netns exec ROUTER q4retire.py --rate R --file RETIRE.nft --log LOG

Started inside the router's namespace, as the daemon runs: every 1/R s on
an absolute schedule (a late retirement does not shift the next), one
retirement: `nft -f RETIRE.nft`, the prepared transaction (ft_replace_text),
as the daemon applies nftables (`nft -f` with prepared text, one process
per transaction). Not `ip netns exec` per retirement: that alone takes
23-31 ms on the Pi (it remounts /sys), which a daemon never pays. One log
line per retirement: "START END RC", CLOCK_MONOTONIC seconds (the clock of
s8bsnap.py's m0/m1). The schedule stays on its original grid (slot k at
start + k/R): if a retirement outlasts its period, the slots already past
are skipped, never caught up, and the next retirement waits for the next
slot of the grid; each skipped slot is logged as "SKIP SLOT_TIME".
"""
import argparse
import signal
import subprocess
import time

stop = False


def on_term(*_):
    global stop
    stop = True


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--rate", type=float, required=True)
    a.add_argument("--file", required=True)
    a.add_argument("--log", required=True)
    o = a.parse_args()
    signal.signal(signal.SIGTERM, on_term)
    period = 1.0 / o.rate
    start = time.monotonic()
    k = 0
    with open(o.log, "w") as log:
        while not stop:
            due = start + k * period
            now = time.monotonic()
            if due > now:
                time.sleep(due - now)
                if stop:
                    break
            t0 = time.monotonic()
            rc = subprocess.run(["nft", "-f", o.file]).returncode
            t1 = time.monotonic()
            log.write(f"{t0:.6f} {t1:.6f} {rc}\n")
            k += 1
            while start + k * period < t1:   # slots already past: skipped
                log.write(f"SKIP {start + k * period:.6f}\n")
                k += 1
            log.flush()


if __name__ == "__main__":
    main()
