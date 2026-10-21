#!/usr/bin/env python3
"""S8b Q2: one measured window on the router host (s8bsnap.py for three hosts).

  q2snap.py --ctl FIFO --ack FIFO --secs D --ns NS --nics DEV...

perf stat runs system-wide with its events disabled (-D -1) and a control
channel. Order: the NICs' own counters (ethtool -S, followed by the
namespace's /proc/net/dev so that both cover the same interval; read
outside perf's window: a USB device answers through control transfers;
the read's start and end recorded; the root qdisc's drops with them),
enable, snapshot 0, D seconds, snapshot 1, disable, the
NICs' counters again. A snapshot reads, in one process: /proc/net/dev of
the router namespace NS (entered with setns), /proc/stat, the softnet
counters and /proc/interrupts; each snapshot's start and end times are
recorded (realtime t0/t1, monotonic m0/m1). Prints one JSON object.
"""
import argparse
import json
import os
import subprocess
import time


def netdev():
    out = {}
    with open("/proc/self/net/dev") as f:
        for line in f.readlines()[2:]:
            name, rest = line.split(":", 1)
            v = [int(x) for x in rest.split()]
            out[name.strip()] = {"rx_bytes": v[0], "rx_packets": v[1], "rx_drop": v[3], "rx_fifo": v[4],
                                 "tx_bytes": v[8], "tx_packets": v[9], "tx_drop": v[11]}
    return out


def irqs():
    out = {}
    with open("/proc/interrupts") as f:
        ncpu = len(f.readline().split())
        for line in f:
            p = line.split()
            if p and p[0].rstrip(":").isdigit():
                out[p[0].rstrip(":") + ":" + p[-1]] = [int(x) for x in p[1:1 + ncpu]]
    return out


def snapshot():
    m0, t0 = time.monotonic(), time.time()
    s = {"r": netdev()}
    with open("/proc/stat") as f:
        s["cpu"] = {l.split()[0]: [int(x) for x in l.split()[1:8]] for l in f if l[:3] == "cpu" and l[3].isdigit()}
    with open("/proc/net/softnet_stat") as f:
        s["softnet"] = [[int(x, 16) for x in l.split()[:3]] for l in f]
    s["irq"] = irqs()
    s["t0"], s["t1"] = t0, time.time()
    s["m0"], s["m1"] = m0, time.monotonic()
    return s


def nic(ns, devs, target, root):
    """The NICs' own counters, with the namespace's /proc/net/dev read right after (same interval)."""
    out = {"t": time.time()}
    for d in devs:
        txt = subprocess.run(["ip", "netns", "exec", ns, "ethtool", "-S", d], capture_output=True, text=True).stdout
        out[d] = {k.strip(): int(v) for k, v in (l.split(":", 1) for l in txt.splitlines()[1:] if ":" in l)}
        q = subprocess.run(["ip", "netns", "exec", ns, "tc", "-s", "-j", "qdisc", "show", "dev", d], capture_output=True, text=True).stdout
        out[d]["qdisc_drops"] = sum(x.get("drops", 0) for x in json.loads(q or "[]") if x.get("root"))
    os.setns(target, os.CLONE_NEWNET)
    out["netdev"] = netdev()
    os.setns(root, os.CLONE_NEWNET)
    out["t1"] = time.time()
    return out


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
    a.add_argument("--ns", required=True)
    a.add_argument("--nics", nargs="+", required=True)
    o = a.parse_args()
    root = os.open("/proc/self/ns/net", os.O_RDONLY)
    target = os.open(f"/run/netns/{o.ns}", os.O_RDONLY)
    hw0 = nic(o.ns, o.nics, target, root)
    with open(o.ctl, "w") as ctl, open(o.ack) as ack:
        os.setns(target, os.CLONE_NEWNET)
        r_on, lat_on = cmd(ctl, ack, "enable")
        s0 = snapshot()
        time.sleep(o.secs)
        s1 = snapshot()
        r_off, lat_off = cmd(ctl, ack, "disable")
        os.setns(root, os.CLONE_NEWNET)
    hw1 = nic(o.ns, o.nics, target, root)
    print(json.dumps({"s0": s0, "s1": s1, "hw0": hw0, "hw1": hw1, "ack": [r_on, r_off],
                      "enable_s": lat_on, "disable_s": lat_off}))


if __name__ == "__main__":
    main()
