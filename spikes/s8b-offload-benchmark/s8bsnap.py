#!/usr/bin/env python3
"""S8b: one measurement window with aligned counters (Q1 sweep review).

  s8bsnap.py --ctl FIFO --ack FIFO --secs D --pids R C I

perf stat runs with its events disabled (-D -1) and a control channel. This
program enables the events, takes snapshot 0, sleeps D seconds, takes
snapshot 1 and disables the events: cycles and packets cover the same
interval, the skew being the time between the perf acknowledgement and a
snapshot (recorded). A snapshot reads, in one process: /proc/PID/net/dev of
a process inside the router (R), client (C) and internet (I) namespaces,
/proc/stat and /proc/net/softnet_stat; each snapshot's start and end times
are recorded. The long-flow delivery counters (table inet s8blf, in the
client and internet namespaces) are read through nft outside perf's
window: right after snapshot 0 and right after perf is disabled, so both
reads lag their snapshot by about the same time (lf_t0, lf_t1); --no-lf
skips them (S8b Q4: no long-flow counters, and nothing extra inside perf's
window). Each snapshot also records CLOCK_MONOTONIC at its start and end
(m0, m1). Prints one JSON object.
"""
import argparse
import json
import subprocess
import time


def netdev(pid):
    out = {}
    with open(f"/proc/{pid}/net/dev") as f:
        for line in f.readlines()[2:]:
            name, rest = line.split(":", 1)
            v = rest.split()
            out[name.strip()] = {"rx_bytes": int(v[0]), "rx_packets": int(v[1]),
                                 "tx_bytes": int(v[8]), "tx_packets": int(v[9])}
    return out


def snapshot(pids):
    m0, t0 = time.monotonic(), time.time()
    s = {"r": netdev(pids[0]), "c": netdev(pids[1]), "i": netdev(pids[2])}
    with open("/proc/stat") as f:
        s["cpu"] = {l.split()[0]: [int(x) for x in l.split()[1:8]] for l in f if l[:3] == "cpu" and l[3].isdigit()}
    with open("/proc/net/softnet_stat") as f:
        s["softnet"] = [[int(x, 16) for x in l.split()[:3]] for l in f]
    s["t0"], s["t1"] = t0, time.time()
    s["m0"], s["m1"] = m0, time.monotonic()
    return s


def longflow(s, pids):
    s["lf_t0"], s["lf"] = time.time(), {}
    for ns, pid in (("c", pids[1]), ("i", pids[2])):
        out = subprocess.run(["nsenter", f"--net=/proc/{pid}/ns/net", "nft", "-j", "list", "counters", "table", "inet", "s8blf"],
                             capture_output=True, text=True).stdout
        try:
            s["lf"][ns] = {o["counter"]["name"]: [o["counter"]["packets"], o["counter"]["bytes"]]
                           for o in json.loads(out)["nftables"] if "counter" in o}
        except (ValueError, KeyError):
            s["lf"][ns] = {}
    s["lf_t1"] = time.time()


def cmd(ctl, ack, word):
    t = time.time()
    ctl.write(word + "\n")
    ctl.flush()
    reply = ack.readline().strip("\0 \n")   # perf terminates each reply with a NUL
    return reply, time.time() - t


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--ctl", required=True)
    a.add_argument("--ack", required=True)
    a.add_argument("--secs", type=float, required=True)
    a.add_argument("--pids", nargs=3, required=True)
    a.add_argument("--no-lf", action="store_true")
    o = a.parse_args()
    with open(o.ctl, "w") as ctl, open(o.ack) as ack:
        r_on, lat_on = cmd(ctl, ack, "enable")
        s0 = snapshot(o.pids)
        if not o.no_lf:
            longflow(s0, o.pids)
        time.sleep(o.secs)
        s1 = snapshot(o.pids)
        r_off, lat_off = cmd(ctl, ack, "disable")
        if not o.no_lf:
            longflow(s1, o.pids)
    print(json.dumps({"s0": s0, "s1": s1, "ack": [r_on, r_off],
                      "enable_s": lat_on, "disable_s": lat_off}))


if __name__ == "__main__":
    main()
