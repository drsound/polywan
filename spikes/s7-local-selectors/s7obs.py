#!/usr/bin/env python3
"""Egress evidence of one destination, from the router's s7obs set.

nft -j list set inet s7obs e4|e6 | s7obs.py DST
nft -j list set inet s7obs e4|e6 | s7obs.py --all

Prints "IF/SRC:packets" for every (output interface, source) pair seen for
DST, joined by "," in a stable order, or "none". Interfaces and sources are
shortened to the uplink letter (wana/192.0.2.2 -> a, wanb -> b, wanc -> c,
wanx and the leak sink's side -> x); anything else is printed as is.
With --all: every destination, summed per (interface, source) pair, then
"mismatch=N", the packets whose source belongs to another uplink than the
interface they left through.
"""
import json
import sys

IFS = {"wana": "a", "wanb": "b", "wanc": "c", "wanx": "x"}
SRCS = {
    "192.0.2.2": "a", "2001:db8:a::2": "a",
    "198.51.100.2": "b", "2001:db8:b::2": "b",
    "203.0.113.2": "c", "2001:db8:c::2": "c",
    "100.127.0.2": "x", "2001:db8:dead::2": "x",
}


def main():
    dst = sys.argv[1]
    every = dst == "--all"
    data = json.load(sys.stdin)
    seen = {}
    for obj in data["nftables"]:
        for e in obj.get("set", {}).get("elem", []) or []:
            elem = e.get("elem", e)
            val = elem.get("val", elem)
            if not isinstance(val, dict) or "concat" not in val:
                continue
            d, oif, src = val["concat"]
            if not every and d != dst:
                continue
            if every and not (d.startswith("198.18.100.") or d.startswith("2001:db8:100:")):
                continue  # the test servers only (not GRE's outer packets)
            n = elem.get("counter", {}).get("packets", 0)
            key = f"{IFS.get(oif, oif)}/{SRCS.get(src, src)}"
            seen[key] = seen.get(key, 0) + n
    out = ",".join(f"{k}:{v}" for k, v in sorted(seen.items())) or "none"
    if every:
        bad = sum(v for k, v in seen.items() if k.split("/")[0] != k.split("/")[1])
        out += f" mismatch={bad}"
    print(out)


if __name__ == "__main__":
    main()
