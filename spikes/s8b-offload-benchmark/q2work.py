#!/usr/bin/env python3
"""S8b Q2: equal delivered work between the arms of a block (driver
review, finding 4; production round for TCP), shared by q2-blocks.sh,
q2-result.py and q2-recover.py.

  q2work.py PARTFILE KIND   the block's four run lines; prints the reasons
                            it is not comparable (nothing when it is)

The A2 runs (positions 2, 3) against the A1 runs (1, 4). UDP: the forwarded
frame rate (fwd_pps) within 1%. TCP: the data direction's frame rate (TX
frames of its egress, wana upload, lan reverse and inbound, over the
window) within 1% and the delivered bytes (recv_bps) within 0.1%; the
reverse direction's frames (ACKs among them, whose count varies between
runs) are reported by q2-result.py, not gating.
"""
import sys


def ratio(r, v):
    return (v(r[2]) + v(r[3])) / (v(r[1]) + v(r[4]))


def egress(r):
    return "tx_lan" if r[1]["args"].endswith(("/R", "/IN")) else "tx_wana"   # IN: inbound, the data towards the LAN


def reverse_ratio(r):
    rev = "tx_wana" if egress(r) == "tx_lan" else "tx_lan"
    return ratio(r, lambda d: float(d[rev]) / float(d["window_s"]))


def problems(r, kind):
    """r: position -> run (key=value dict)."""
    if kind == "udp":
        x = ratio(r, lambda d: float(d["fwd_pps"]))
        return [] if abs(x - 1) <= 0.01 else [f"work-ratio={x:.4f}"]
    e = egress(r)
    x = ratio(r, lambda d: float(d[e]) / float(d["window_s"]))
    y = ratio(r, lambda d: float(d["recv_bps"]))
    return ([f"data-ratio={x:.4f}"] if abs(x - 1) > 0.01 else []) + ([f"bytes-ratio={y:.5f}"] if abs(y - 1) > 0.001 else [])


def parse(line):
    return dict(x.split("=", 1) for x in line.split() if "=" in x)


if __name__ == "__main__":
    r = {}
    for line in open(sys.argv[1]):
        if line.startswith("label="):
            d = parse(line)
            r[int(d["label"].rsplit("-", 1)[1])] = d
    print(" ".join(problems(r, sys.argv[2])))
