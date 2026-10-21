#!/usr/bin/env python3
"""Egress per destination, from the router's s10obs set.

nft -j list set inet s10obs e4|e6 | s10count.py summary
    "pairs=N split=M a=X b=Y c=Z": destinations seen, destinations seen on
    more than one uplink, and destinations per uplink (by the uplink that
    carried most of their packets)
nft -j list set inet s10obs e4|e6 | s10count.py packets
    "a=X b=Y c=Z": packets per uplink over every destination
nft -j list set inet s10obs e4|e6 | s10count.py map
    one "DESTINATION UPLINK" line per destination (the majority uplink)
"""
import json
import sys

IFS = {"wana": "a", "wanb": "b", "wanc": "c", "wanx": "x"}


def main():
    mode = sys.argv[1]
    per = {}
    for obj in json.load(sys.stdin)["nftables"]:
        for e in obj.get("set", {}).get("elem", []) or []:
            elem = e.get("elem", e)
            val = elem.get("val", elem)
            if not isinstance(val, dict) or "concat" not in val:
                continue
            d, oif = val["concat"][0], val["concat"][1]
            if not (d.startswith("198.1") or d.startswith("2001:db8:100:")):
                continue
            n = elem.get("counter", {}).get("packets", 0)
            per.setdefault(d, {})
            u = IFS.get(oif, oif)
            per[d][u] = per[d].get(u, 0) + n
    if mode == "packets":
        tot = {}
        for m in per.values():
            for u, n in m.items():
                tot[u] = tot.get(u, 0) + n
        print(" ".join(f"{u}={tot[u]}" for u in sorted(tot)) or "none")
        return
    major = {d: max(m, key=m.get) for d, m in per.items()}
    if mode == "map":
        for d in sorted(major):
            print(d, major[d])
        return
    split = sum(1 for m in per.values() if len([u for u, n in m.items() if n]) > 1)
    cnt = {}
    for u in major.values():
        cnt[u] = cnt.get(u, 0) + 1
    print(f"pairs={len(per)} split={split} " + " ".join(f"{u}={cnt[u]}" for u in sorted(cnt)))


if __name__ == "__main__":
    main()
