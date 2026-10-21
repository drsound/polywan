#!/usr/bin/env python3
"""S11 q2: the candidate's route manager, emulated (not PolyWAN's code).

s11fd.py --mode A|B --table N --uplinks IF,IF [--overlays IF,...]
         [--killswitch] [--tick S] [--log FILE]

For each family, main's own choice of default route is computed as the
kernel makes it: among main's default routes (type unicast, not installed by
PolyWAN, protocol 249), nexthops flagged dead or linkdown excluded, the
lowest metric wins, then (IPv6) the highest router preference; two or more
candidates still equal are a tie. When that choice goes through one device
and, in mode A, the device is VPN-type (link kind tun, tap or ovpn, or link
type ppp) and is neither a declared uplink nor a declared overlay, or, in
mode B (the control), the device is anything but an uplink, an overlay or
lo, the route is copied into table N (gateway, device, onlink flag and
preferred source kept); otherwise table N is emptied. With --killswitch the
copy is never installed and the refusal is reported.

Event-driven: link and route notifications of both families (rtnetlink
multicast groups) trigger an evaluation after a 20 ms coalescing window;
--tick adds a periodic re-read (0 = none, to measure what the events alone
do). Every decision that changes something is logged as
"<epoch> v4|v6 <decision>" (install, withdraw, none, tie, refused,
unsupported).
"""
import argparse
import json
import select
import socket
import subprocess
import sys
import time

RTMGRP_LINK = 0x1
RTMGRP_IPV4_ROUTE = 0x40
RTMGRP_IPV6_ROUTE = 0x400
VPN_KINDS = {"tun", "ovpn"}   # tun covers tap (info_data type tap)
PREF = {"high": 3, "medium": 2, "low": 1}


def ipj(*args):
    r = subprocess.run(["ip", "-j", *args], capture_output=True, text=True)
    try:
        return json.loads(r.stdout or "[]")
    except ValueError:
        return []


def link_kinds():
    out = {}
    for l in ipj("-d", "link", "show"):
        kind = (l.get("linkinfo") or {}).get("info_kind")
        sub = ((l.get("linkinfo") or {}).get("info_data") or {}).get("type")
        out[l["ifname"]] = (kind, sub, l.get("link_type"))
    return out


def is_vpn(kinds, dev):
    kind, sub, ltype = kinds.get(dev, (None, None, None))
    return kind in VPN_KINDS or ltype == "ppp"


def describe(kinds, dev):
    kind, sub, ltype = kinds.get(dev, (None, None, None))
    return sub or kind or ltype or "?"


def main_choice(fam):
    """(state, route): state 'one' with the route, 'none', 'tie' or 'multipath'."""
    routes = ipj(f"-{fam}", "route", "show", "table", "main", "default")
    cands = []
    for r in routes:
        if r.get("type", "unicast") != "unicast" or r.get("protocol") == "249":
            continue
        flags = set(r.get("flags", []))
        if "nexthops" in r:
            live = [n for n in r["nexthops"] if not ({"dead", "linkdown"} & set(n.get("flags", [])))]
            if not live:
                continue
        elif {"dead", "linkdown"} & flags:
            continue
        cands.append(r)
    if not cands:
        return "none", None
    key = lambda r: (r.get("metric", 0), -PREF.get(r.get("pref", "medium"), 2))
    cands.sort(key=key)
    best = [r for r in cands if key(r) == key(cands[0])]
    if len(best) > 1:
        return "tie", best
    if "nexthops" in best[0]:
        return "multipath", best[0]
    return "one", best[0]


def route_args(r):
    a = ["default"]
    if r.get("gateway"):
        a += ["via", r["gateway"]]
    a += ["dev", r["dev"]]
    if "onlink" in r.get("flags", []):
        a.append("onlink")
    if r.get("prefsrc"):
        a += ["src", r["prefsrc"]]
    return a


class Manager:
    def __init__(self, a):
        self.a = a
        self.uplinks = set(filter(None, a.uplinks.split(",")))
        self.overlays = set(filter(None, a.overlays.split(",")))
        self.state = {4: None, 6: None}
        self.split_state = {}
        self.log = open(a.log, "a", buffering=1) if a.log else sys.stdout

    def say(self, fam, text):
        self.log.write("%.6f v%d %s\n" % (time.time(), fam, text))

    def table_route(self, fam):
        r = ipj(f"-{fam}", "route", "show", "table", str(self.a.table), "default")
        return r[0] if r else None

    def evaluate(self):
        kinds = link_kinds()
        for fam in (4, 6):
            st, r = main_choice(fam)
            want, why = None, None
            if st == "tie":
                why = "tie: %s, no copy" % " ".join("%s/%s" % (x.get("dev", "multipath"), x.get("metric", 0)) for x in r)
            elif st == "multipath":
                why = "unsupported: main's default is a multipath route, no copy"
            elif st == "none":
                why = "none: main has no default"
            else:
                dev = r["dev"]
                if dev in self.uplinks:
                    why = "none: main's choice is the uplink %s" % dev
                elif dev in self.overlays or dev == "lo":
                    why = "none: main's choice is %s (declared overlay or lo)" % dev
                elif self.a.mode == "A" and not is_vpn(kinds, dev):
                    why = "none: main's choice %s is not VPN-type (%s): not honoured" % (dev, describe(kinds, dev))
                elif self.a.killswitch:
                    why = "refused: %s's default (%s) is not used, kill switch on (its transport would be blocked)" % (dev, describe(kinds, dev))
                else:
                    want = route_args(r)
            key = " ".join(want) if want else why
            cur = self.table_route(fam)
            if want:
                if self.state[fam] != key or cur is None:
                    p = subprocess.run(["ip", f"-{fam}", "route", "replace", *want, "table", str(self.a.table), "proto", "249"],
                                       capture_output=True, text=True)
                    self.say(fam, ("install %s (metric %s in main)" % (" ".join(want), r.get("metric", 0)))
                             + ("" if p.returncode == 0 else " FAILED: " + p.stderr.strip()))
            else:
                if cur is not None:
                    subprocess.run(["ip", f"-{fam}", "route", "flush", "table", str(self.a.table)], capture_output=True)
                    self.say(fam, "withdraw (%s)" % why)
                elif self.state[fam] != key:
                    self.say(fam, why)
            self.state[fam] = key
            if self.a.split:
                self.sync_split(fam, kinds)

    def sync_split(self, fam, kinds):
        """Main's routes of prefix length 1..L (L = 1 IPv4, 7 IPv6) through VPN-type devices, mirrored in the table."""
        lim = 1 if fam == 4 else 7
        want = {}
        if not self.a.killswitch:
            for r in ipj(f"-{fam}", "route", "show", "table", "main"):
                dst, dev = r.get("dst", ""), r.get("dev")
                if "/" not in dst or not dev or dev in self.uplinks or dev in self.overlays:
                    continue
                if 1 <= int(dst.split("/")[1]) <= lim and is_vpn(kinds, dev):
                    want[dst] = [dst] + route_args(r)[1:]
        have = {r["dst"] for r in ipj(f"-{fam}", "route", "show", "table", str(self.a.table)) if r.get("dst", "default") != "default"}
        for dst, args in want.items():
            if dst not in have or self.split_state.get((fam, dst)) != args:
                subprocess.run(["ip", f"-{fam}", "route", "replace", *args, "table", str(self.a.table), "proto", "249"], capture_output=True)
                self.split_state[(fam, dst)] = args
                self.say(fam, "install split %s" % " ".join(args))
        for dst in have - set(want):
            subprocess.run(["ip", f"-{fam}", "route", "del", dst, "table", str(self.a.table)], capture_output=True)
            self.split_state.pop((fam, dst), None)
            self.say(fam, "withdraw split %s" % dst)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=["A", "B"], required=True)
    p.add_argument("--table", type=int, required=True)
    p.add_argument("--uplinks", required=True)
    p.add_argument("--overlays", default="")
    p.add_argument("--killswitch", action="store_true")
    p.add_argument("--tick", type=float, default=10.0)
    p.add_argument("--log", default=None)
    p.add_argument("--split", action="store_true",
                   help="also copy main's split defaults (IPv4 prefixes up to /1, IPv6 up to /7, as OpenVPN's def1 "
                        "and ipv6 flags install them) through VPN-type devices; the main bypass must then suppress them")
    a = p.parse_args()
    m = Manager(a)
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    s.bind((0, RTMGRP_LINK | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    m.evaluate()
    last = time.monotonic()
    while True:
        timeout = None if a.tick <= 0 else max(0.0, last + a.tick - time.monotonic())
        r, _, _ = select.select([s], [], [], timeout)
        if r:
            # Coalesce: drain for 20 ms, then evaluate once.
            end = time.monotonic() + 0.02
            while True:
                left = end - time.monotonic()
                if left <= 0:
                    break
                if select.select([s], [], [], left)[0]:
                    try:
                        s.recv(1 << 16)
                    except OSError:
                        pass
        m.evaluate()
        last = time.monotonic()


if __name__ == "__main__":
    main()
