#!/usr/bin/env python3
"""Round 5 (S6c gate tests): event-driven overlay derivation of the 2.1 SPEC
(FR-ROUTE-7, FR-REC-2), emulated in the router's namespace.

r5derive.py --overlays wg0:3:0,tailscale0:4:1 --fams "4 6" --log FILE [--base 1000] [--tick 10]
            [--delay SECONDS] [--early]

Each overlay is IFACE:PATH_ID:INDEX (INDEX = position in declaration order).
Re-evaluated at every link, route and rule notification (`ip -o monitor`,
coalesced over 20 ms) and every --tick seconds:

  WireGuard (link kind wireguard): selector = the device's fwmark under
    0x00ffffff (zero or inside the PolyWAN field: not derived); table = the
    one table other than local, main and PolyWAN's own (1000-1191) holding
    routes through the device (none or several: not derived).
  Tailscale (no WireGuard link kind): derived while tailscaled's bypass rule
    `fwmark 0x80000/0xff0000` exists; selector 0x80000/0x00ff0000, table = the
    one table its other rules look up (52 by default).

On derivation, in FR-REC-2's order: the escapes for the selector (B + 101
goto B + 199, B + 467 goto B + 578, B + 580 goto B + 598) and its element in
the transport set of its mask, then the pinned rule (B + 200 + id), the
bypass (B + 102 + i, suppress_prefixlength 1 / 7) and the default
(B + 581 + i). On loss, the reverse. Every change is logged as
"<epoch> derived|lost IFACE SELECTOR TABLE" (or "refused IFACE REASON"),
with "valid" when the state was observed and "escapes" when the escapes and
the set element are in place.

--delay: wait that long between observing a valid derivation and installing
anything (the controlled race, within FR-ROUTE-7's 1 s).
--early: a candidate fix, not the SPEC as written: publish the transport
(escapes and set element) as soon as the selector alone is valid (a
WireGuard device's fwmark; tailscaled's bypass rule), before the table is
known; the lookups follow with the full derivation. Address notifications
are watched too, since wg-quick adds addresses after setting the mark and
before bringing the device up.
"""
import argparse
import json
import re
import select
import subprocess
import sys
import time

MASKS = {"wireguard": 0x00FFFFFF, "tailscale": 0x00FF0000}
FIELD = 0xFF000000


def sh(*args, check=False):
    r = subprocess.run(list(args), capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError("%s: %s" % (" ".join(args), r.stderr.strip()))
    return r


def link_kind(ifc):
    r = sh("ip", "-d", "-j", "link", "show", "dev", ifc)
    if r.returncode != 0:
        return None
    try:
        info = json.loads(r.stdout)[0].get("linkinfo", {})
    except (ValueError, IndexError):
        return None
    return info.get("info_kind", "")


def wg_selector(ifc):
    m = sh("wg", "show", ifc, "fwmark").stdout.strip()
    if not m or m == "off":
        return None, "no fwmark"
    mark = int(m, 0)
    if mark & FIELD:
        return None, "fwmark inside the PolyWAN field"
    return "0x%08x/0x%08x" % (mark, MASKS["wireguard"]), None


def wg_derive(ifc, base):
    sel, why = wg_selector(ifc)
    if not sel:
        return None, why
    tables = set()
    for fam in ("-4", "-6"):
        for line in sh("ip", fam, "route", "show", "table", "all", "dev", ifc).stdout.splitlines():
            t = re.search(r"\btable (\S+)", line)
            name = t.group(1) if t else "main"
            if name in ("local", "main"):
                continue
            if name.isdigit() and base <= int(name) <= base + 191:
                continue
            tables.add(name)
    if len(tables) != 1:
        return None, "%d tables" % len(tables)
    return (sel, tables.pop()), None


def ts_derive(base):
    rules = sh("ip", "-4", "rule", "show").stdout
    if not re.search(r"fwmark 0x80000/0xff0000 lookup main", rules):
        return None, "no bypass rule"
    # tailscaled's own table: looked up by a rule of its own, outside PolyWAN's table range.
    tables = {t for t in re.findall(r"^\d+:\s+from all lookup (\d+)", rules, re.M) if not base <= int(t) <= base + 191}
    if len(tables) != 1:
        return None, "%d tables" % len(tables)
    return ("0x%08x/0x%08x" % (0x80000, MASKS["tailscale"]), tables.pop()), None


class Deriver:
    def __init__(self, a):
        self.base = a.base
        self.fams = a.fams.split()
        self.ovs = []
        for spec in a.overlays.split(","):
            ifc, pid, idx = spec.split(":")
            self.ovs.append({"ifc": ifc, "id": int(pid), "i": int(idx), "state": None, "pub": None, "why": None})
        self.log = open(a.log, "a", buffering=1)
        self.delay = a.delay
        self.byp, self.dfl = a.byp, a.dfl
        self.elem_first = a.elem_first
        self.early = a.early

    def rule(self, op, fam, pref, *sel):
        args = ["ip", "-" + fam, "rule", op, "pref", str(pref)] + list(sel)
        if op == "add":
            args += ["protocol", "249"]
        return sh(*args)

    def sel_users(self, sel, skip):
        return [o for o in self.ovs if o is not skip and o["pub"] == sel]

    def w(self, what, o, *rest):
        self.log.write("%.6f %s %s %s\n" % (time.time(), what, o["ifc"], " ".join(rest)))

    def publish(self, o, sel):
        """The transport's escapes and set element (FR-REC-2: first on derivation, last on loss)."""
        if o["pub"] == sel:
            return
        if o["pub"]:
            old = o["pub"]
            o["pub"] = None
            if not self.sel_users(old, o):
                self.escapes("del", old)
            self.w("unpublished", o, old)
        if sel:
            if self.delay:
                time.sleep(self.delay)
            if not self.sel_users(sel, o):
                self.escapes("add", sel)
            o["pub"] = sel
            self.w("escapes", o, sel)

    def escapes(self, op, sel):
        """The transport's escape rules and its element in the kill switch's set. --elem-first (the fix of the
        round-5 finding): on add the element before the rules, on delete the rules before the element, so that a
        transport packet that an escape sends to the uplinks is always excepted. Without it, the rules first (the
        order the first final run used; FR-REC-2 does not fix it)."""
        b = self.base
        mark, mask = sel.split("/")
        verb = "add" if op == "add" else "delete"
        elem = lambda: sh("nft", verb, "element", "inet", "polywan", "tr_" + mask, "{ %s }" % mark)
        if self.elem_first and op == "add":
            elem()
        for f in self.fams:
            # Landings are already present (installed with the base layout).
            for pref, target in ((b + 101, b + 199), (b + 467, b + 578), (b + 580, b + 598)):
                self.rule(op, f, pref, "fwmark", sel, "goto", str(target))
        if not (self.elem_first and op == "add"):
            elem()

    def lookups(self, op, o, sel, table):
        b = self.base
        for f in self.fams:
            plen = "1" if f == "4" else "7"
            enc = "0x%08x/0xff000000" % (o["id"] << 24)
            if op == "add":
                self.rule("add", f, b + 200 + o["id"], "fwmark", enc, "lookup", table)
                self.rule("add", f, b + self.byp + o["i"], "not", "fwmark", sel, "lookup", table, "suppress_prefixlength", plen)
                self.rule("add", f, b + self.dfl + o["i"], "not", "fwmark", sel, "lookup", table)
            else:
                self.rule("del", f, b + self.dfl + o["i"], "not", "fwmark", sel, "lookup", table)
                self.rule("del", f, b + self.byp + o["i"], "not", "fwmark", sel, "lookup", table, "suppress_prefixlength", plen)
                self.rule("del", f, b + 200 + o["id"], "fwmark", enc, "lookup", table)

    def evaluate(self):
        for o in self.ovs:
            kind = link_kind(o["ifc"])
            early_sel = None
            if kind is None:
                new, why = None, "absent"
            elif kind == "wireguard":
                new, why = wg_derive(o["ifc"], self.base)
                if self.early:
                    early_sel = wg_selector(o["ifc"])[0]
            else:
                new, why = ts_derive(self.base)
                if self.early and new:
                    early_sel = new[0]
            want_pub = new[0] if new else early_sel
            if new == o["state"] and want_pub == o["pub"]:
                if new is None and why != o["why"]:
                    self.w("refused", o, why)
                    o["why"] = why
                continue
            if new and new != o["state"]:
                self.w("valid", o, *new)
            # Loss or change: lookups first, then the transport (FR-REC-2).
            if o["state"] and new != o["state"]:
                sel, table = o["state"]
                self.lookups("del", o, sel, table)
                o["state"] = None
                self.w("lost", o, sel, table)
            self.publish(o, want_pub)
            if new and new != o["state"]:
                self.lookups("add", o, *new)
                o["state"] = new
                self.w("derived", o, *new)
            o["why"] = why
            if not new:
                self.w("refused", o, why)

    def run(self, tick):
        mon = subprocess.Popen(["ip", "-o", "monitor", "link", "address", "route", "rule"], stdout=subprocess.PIPE, text=True, bufsize=1)
        self.evaluate()
        last = time.monotonic()
        while True:
            r, _, _ = select.select([mon.stdout], [], [], max(0.0, tick - (time.monotonic() - last)))
            if r:
                if not mon.stdout.readline():
                    return
                # Coalesce a burst of notifications (20 ms window).
                end = time.monotonic() + 0.02
                while True:
                    r2, _, _ = select.select([mon.stdout], [], [], max(0.0, end - time.monotonic()))
                    if not r2:
                        break
                    mon.stdout.readline()
            self.evaluate()
            if not r:
                last = time.monotonic()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--overlays", required=True)
    p.add_argument("--fams", default="4 6")
    p.add_argument("--log", required=True)
    p.add_argument("--base", type=int, default=1000)
    p.add_argument("--tick", type=float, default=10.0)
    p.add_argument("--delay", type=float, default=0.0)
    p.add_argument("--early", action="store_true")
    p.add_argument("--elem-first", action="store_true", help="set element before the escape rules (and after them on removal)")
    p.add_argument("--byp", type=int, default=102, help="offset of the first overlay bypass lookup (B + 102 + i)")
    p.add_argument("--def", dest="dfl", type=int, default=581, help="offset of the first overlay default lookup (B + 581 + i)")
    a = p.parse_args()
    try:
        Deriver(a).run(a.tick)
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
