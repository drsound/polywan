#!/usr/bin/env python3
"""S8b Q2: counter sampler on a generator host (Q2 plan review, finding 9).

  q2samp.py --out FILE [--period S] NS...

Started by the driver before the warm-up (and before the idle baseline),
stopped after the generator ended; the driver aligns its samples to the
router's measured window with the measured clock offset. Every PERIOD
seconds (default 0.2) one JSON line: t (realtime) and m (monotonic) at the
sample's start, dt (its duration), per namespace NS the /proc/net/dev
counters of every device ([rx_bytes, rx_packets, rx_drop, rx_fifo,
tx_bytes, tx_packets, tx_drop]) and the UDP counters of both families
([InDatagrams, InErrors, RcvbufErrors, SndbufErrors]), /proc/stat per CPU
(user nice system idle iowait irq softirq) and the softnet drops and
squeezes per CPU. The namespaces are entered with setns (one thread).
SIGTERM ends the loop after one last sample.
"""
import argparse
import json
import os
import signal
import time

STOP = False


def stop(*_):
    global STOP
    STOP = True


def netdev():
    out = {}
    with open("/proc/self/net/dev") as f:
        for line in f.readlines()[2:]:
            name, rest = line.split(":", 1)
            v = [int(x) for x in rest.split()]
            out[name.strip()] = [v[0], v[1], v[3], v[4], v[8], v[9], v[11]]
    return out


def udp():
    want = ("InDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors")
    out = {}
    with open("/proc/self/net/snmp") as f:
        rows = [l.split() for l in f if l.startswith("Udp:")]
    h, v = rows[0][1:], [int(x) for x in rows[1][1:]]
    out["udp4"] = [v[h.index(k)] for k in want]
    with open("/proc/self/net/snmp6") as f:
        kv = dict(l.split() for l in f if l.strip())
    out["udp6"] = [int(kv["Udp6" + k]) for k in want]
    return out


def sample(fds, root):
    t, m = time.time(), time.monotonic()
    s = {"t": t, "m": m, "ns": {}}
    for ns, fd in fds.items():
        os.setns(fd, os.CLONE_NEWNET)
        s["ns"][ns] = {"dev": netdev(), **udp()}
    os.setns(root, os.CLONE_NEWNET)
    with open("/proc/stat") as f:
        s["cpu"] = {l.split()[0]: [int(x) for x in l.split()[1:8]] for l in f if l[:3] == "cpu" and l[3].isdigit()}
    with open("/proc/net/softnet_stat") as f:
        s["softnet"] = [[int(x, 16) for x in l.split()[1:3]] for l in f]
    s["dt"] = time.monotonic() - m
    return s


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--out", required=True)
    a.add_argument("--period", type=float, default=0.2)
    a.add_argument("ns", nargs="+")
    o = a.parse_args()
    signal.signal(signal.SIGTERM, stop)
    root = os.open("/proc/self/ns/net", os.O_RDONLY)
    fds = {ns: os.open(f"/run/netns/{ns}", os.O_RDONLY) for ns in o.ns}
    nxt = time.monotonic()
    with open(o.out, "w") as out:
        while True:
            out.write(json.dumps(sample(fds, root), separators=(",", ":")) + "\n")
            out.flush()
            if STOP:
                break
            nxt += o.period
            time.sleep(max(0.0, nxt - time.monotonic()))


if __name__ == "__main__":
    main()
