#!/usr/bin/env python3
"""S8a evidence readers.

eg PORT     nft JSON on stdin (table netdev s8eg, then set inet s8ft fw):
            per direction and device, the flow's packets with the PolyWAN
            field empty/set ("o:wana=0/12"), and the slow-path packets
            ("slow_o=3 slow_r=2"). The direction is original when PORT (the
            client port) is the source port.
rx PORT     nft JSON on stdin (a table netdev s8rx_*): "MAC=n,..." of the
            flow's untagged IP frames, then "tagged=N pppoe=N".
log FILE T0 T1
            a s7sock long-flow log: "echo=N error=N gap=S first_error=S"
            for events between T0 and T1 (gap: the longest interval without
            an echo, from T0; first_error: seconds from T0, or -).
"""
import json
import sys


def docs(text):
    dec = json.JSONDecoder()
    i, out = 0, []
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        obj, i = dec.raw_decode(text, i)
        out.append(obj)
    return out


def sets(text):
    for d in docs(text):
        for o in d.get("nftables", []):
            if "set" in o:
                yield o["set"]


def elems(st):
    for e in st.get("elem", []) or []:
        el = e.get("elem", e)
        v = el.get("val", el)
        if isinstance(v, dict) and "concat" in v:
            yield v["concat"], el.get("counter", {}).get("packets", 0)


def eg(port):
    text = sys.stdin.read()
    per, slow = {}, {"o": 0, "r": 0}
    for st in sets(text):
        name = st["name"]
        for c, n in elems(st):
            sp, dp = int(c[1]), int(c[2])
            d = "o" if sp == port else "r" if dp == port else None
            if d is None:
                continue
            if name == "fw":
                slow[d] += n
                continue
            dev, kind = name.rsplit("_", 1)
            z, m = per.get((d, dev), (0, 0))
            per[(d, dev)] = (z + n, m) if kind == "z" else (z, m + n)
    words = [f"{d}:{dev}={z}/{m}" for (d, dev), (z, m) in sorted(per.items())]
    words += [f"slow_o={slow['o']}", f"slow_r={slow['r']}"]
    print(" ".join(words))


def rx(port):
    text = sys.stdin.read()
    macs, cnt = {}, {}
    for d in docs(text):
        for o in d.get("nftables", []):
            if "counter" in o:
                cnt[o["counter"]["name"]] = o["counter"]["packets"]
    for st in sets(text):
        for c, n in elems(st):
            if int(c[1]) == port or int(c[2]) == port:
                macs[c[0]] = macs.get(c[0], 0) + n
    m = ",".join(f"{k}={v}" for k, v in sorted(macs.items())) or "none"
    print(f"{m} tagged={cnt.get('tagged', 0)} pppoe={cnt.get('pppoe', 0)} pppip={cnt.get('pppip', 0)}")


def log(path, t0, t1):
    echo = err = 0
    last, gap, first_err = t0, 0.0, None
    for line in open(path):
        ev = json.loads(line)
        t = ev["t"]
        if t < t0 or t > t1:
            continue
        if ev["ev"] == "echo":
            echo += 1
            gap = max(gap, t - last)
            last = t
        elif ev["ev"] == "error":
            err += 1
            if first_err is None:
                first_err = t - t0
    if t1 < 9e12:
        gap = max(gap, t1 - last)
    fe = f"{first_err:.2f}" if first_err is not None else "-"
    print(f"echo={echo} error={err} gap={gap:.2f} first_error={fe}")


def main():
    mode = sys.argv[1]
    if mode == "eg":
        eg(int(sys.argv[2]))
    elif mode == "rx":
        rx(int(sys.argv[2]))
    else:
        log(sys.argv[2], float(sys.argv[3]), float(sys.argv[4]))


if __name__ == "__main__":
    main()
