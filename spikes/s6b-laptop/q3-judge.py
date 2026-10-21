#!/usr/bin/env python3
"""S6b q3: each case's contract measured from the recorder's timeline.

  q3-judge.py RUNDIR [--uplinks "name:interface ..."]

RUNDIR holds events.jsonl (recorder), cli-*.jsonl (clients), ev-CASE-*.json
(egress counters), q8-watch.txt and, when a router job ran, router-*.log.
A case's start marker carries its contract ("key=value ... :: text"):

  loss=IF uplink=U     carrier, address or interface lost on IF: every family
                       of U active at that moment leaves the active set and
                       its path goes down within 1 s (FR-HEALTH-5), and its
                       route leaves the balancing table and the path's three
                       tables within 1 s: measured from the notification, or
                       INFERRED from the kernel line of an unnotified IPv4
                       flush and confirmed by the next snapshot
  silent=IF uplink=U fam=F
                       silent upstream failure: the onset is bracketed by
                       PolyWAN's own probes on IF (earliest: the last answered
                       probe's send time; latest: the first probe never
                       answered, after which none is); PASS if down within
                       17 s of the earliest onset, FAIL if later than 17 s
                       after the latest, otherwise inconclusive
  recover=U[,U...]     a path that became ready again (as PolyWAN defines
                       readiness, from the kernel's state) is up within
                       rise x interval + timeout x attempts = 17 s of
                       readiness (FR-HEALTH-2/3); every ready interval of a
                       not-up path is judged
  plug=IF uplink=U     the device appeared: readiness then recovery
  stable=U[,U...]      no path of these uplinks changes state during the
                       case (both lines on one subnet: ARP flux)
  watch=U[,U...]       observed only: every state change of these uplinks'
                       paths during the case, with its time from the start
  suspend=1            the sleep: order and timing of what disappears and
                       returns, BOOTTIME against MONOTONIC (not judged)

In every case: PolyWAN's address and gateway events against the kernel's
(FR-DISC-5, within 1 s), the clients (the persistent connection's fate, the
outage seen by fresh connections, the source addresses applications used),
egress by device, NetworkManager's device and connectivity signals.
"""
import collections
import glob
import json
import os
import re
import sys

RUN = sys.argv[1]
# uplink name -> interface, as q3-life.sh's UPLINKS ("name:interface ...")
IFOF = dict(u.split(":")[:2] for u in (sys.argv[sys.argv.index("--uplinks") + 1] if "--uplinks" in sys.argv else "wifi:wlp0s20f3 eth:enp0s13f0u1").split())
BOUND_LOSS = 1.0
BOUND_SILENT = 17.0   # (fall + 1) x interval + timeout x attempts
BOUND_RISE = 17.0     # rise x interval + timeout x attempts
BOUND_DISC = 1.0
TARGETS = {"ipv4": {"1.1.1.1", "9.9.9.9"}, "ipv6": {"2606:4700:4700::1111", "2620:fe::9"}}
TABLE_BAL = "table 1000"

npass = nfail = nobs = ninc = ninf = 0


def out(kind, msg):
    """PASS and FAIL are measured; INFERRED is a bound met by a kernel removal
    that has no notification, dated by the kernel line it depends on (a
    source-supported inference, confirmed by the next snapshot)."""
    global npass, nfail, nobs, ninc, ninf
    if kind == "PASS":
        npass += 1
    elif kind == "FAIL":
        nfail += 1
    elif kind == "INC":
        ninc += 1
        kind = "INCONCLUSIVE"
    elif kind == "INF":
        ninf += 1
        kind = "INFERRED"
    else:
        nobs += 1
    print("%-4s %s" % (kind, msg))


ev = [json.loads(l) for l in open(os.path.join(RUN, "events.jsonl")) if l.strip()]
offs = [(r["mono"], r["rt"] - r["mono"]) for r in ev if r["src"] == "clock"]


def rt2mono(rt):
    """Realtime to monotonic with the clock line nearest in realtime (the
    offset changes across a suspend)."""
    best = min(offs, key=lambda o: abs(o[0] + o[1] - rt)) if offs else (0, 0)
    return rt - best[1]


# Cases from the markers.
cases = []
cur = None
for r in ev:
    if r["src"] != "mark":
        continue
    d = r["data"]
    if d["what"] == "start":
        head, _, text = d["text"].partition(" :: ")
        con = dict(kv.split("=", 1) for kv in head.split() if "=" in kv)
        cur = {"case": d["case"], "t_start": r["mono"], "con": con, "text": text, "acts": [], "events": [], "t_end": None}
        cases.append(cur)
    elif cur and d["case"] == cur["case"]:
        if d["what"] == "act":
            cur["acts"].append((r["mono"], d["text"]))
        elif d["what"] == "event":
            cur["events"].append((r["mono"], d["text"]))
        elif d["what"] == "end":
            cur["t_end"] = r["mono"]

pw = [r for r in ev if r["src"] == "polywan" and "type" in r["data"]]
ipl = [(r["mono"], r["data"]) for r in ev if r["src"] == "ip" and isinstance(r["data"], str)]
# ip monitor keeps printing a renamed device under its old name in route and
# address lines (a recreated USB adapter is "eth0" until udev renames it): the
# names are normalised through the interface index, which link and address
# lines carry, to the index's latest link name.
_idx2name, _alias, _norm = {}, {}, []
for _t, _l in ipl:
    _m = re.search(r"\[(LINK|ADDR)\](?:Deleted )?(\d+): (\S+?):?\s", _l)
    if _m and _m.group(1) == "LINK":
        _idx, _name = _m.group(2), _m.group(3)
        _old = _idx2name.get(_idx)
        if _old and _old != _name:
            _alias[_old] = _name
        _alias.pop(_name, None)
        _idx2name[_idx] = _name
    elif _m:   # an address line names the device by index
        _name = _idx2name.get(_m.group(2))
        if _name and _name != _m.group(3):
            _alias[_m.group(3)] = _name
    for _a, _b in _alias.items():
        _l = re.sub(r"(dev |\d+: )%s\b" % re.escape(_a), r"\g<1>%s" % _b, _l)
    _norm.append((_t, _l))
ipl = _norm
icmp = []
for r in ev:
    if r["src"] != "icmp" or not isinstance(r["data"], str):
        continue
    m = re.match(r"^(\d+\.\d+) (\S+) (In|Out) +IP6? (\S+) > (\S+): (.*)$", r["data"])
    if not m:
        continue
    ts, ifc, dirn, src, dst, rest = m.groups()
    e = {"t": rt2mono(float(ts)), "if": ifc, "dir": dirn, "src": src, "dst": dst.rstrip(":"), "rest": rest}
    mm = re.search(r"echo (request|reply), id (\d+), seq (\d+)", rest)
    if mm:
        e["echo"], e["id"], e["seq"] = mm.group(1), int(mm.group(2)), int(mm.group(3))
    icmp.append(e)
clk = [r for r in ev if r["src"] == "clock"]


def pw_in(t0, t1, typ=None, **kw):
    for r in pw:
        if t0 <= r["mono"] <= t1 and (typ is None or r["data"]["type"] == typ) and all(r["data"].get(k) == v for k, v in kw.items()):
            yield r


def active_at(t):
    """PolyWAN's active sets just before t, from active_set_changed."""
    act = {}
    for r in pw:
        if r["mono"] >= t:
            break
        if r["data"]["type"] == "active_set_changed":
            act[r["data"]["family"]] = set(r["data"]["new"])
        if r["data"]["type"] == "daemon_started":
            act = {}
    return act


TIMEOUT = 1.0        # health.timeout: a probe without a reply after this is lost
RISE = 3


def on_if(ifc, l):
    return re.search(r"\b%s\b" % re.escape(ifc), l)


UPID = {u: n + 1 for n, u in enumerate(IFOF)}   # uplink ids in configuration order
TOL = 0.05   # the recorder's streams arrive with a few tens of milliseconds of jitter


def route_fam(l):
    via = re.search(r"via (\S+)", l)
    return None if not via else ("ipv6" if ":" in via.group(1) else "ipv4")


def logical_routes(text):
    """`ip route` text output: continuation lines (nexthops) joined."""
    out_, cur = [], None
    for line in (text or "").splitlines():
        if line[:1] in (" ", "\t") and cur is not None:
            cur += " " + line.strip()
        else:
            if cur is not None:
                out_.append(cur)
            cur = line
    if cur is not None:
        out_.append(cur)
    return out_


# The state at the recording's start, from the recorder's first snapshot:
# links, addresses with their flags, every routing table.
SNAP0 = None
_snaps = sorted(glob.glob(os.path.join(RUN, "snaps", "*.json")))
if _snaps:
    SNAP0 = json.load(open(_snaps[0]))
SNAP_T = SNAP0["mono"] if SNAP0 else -1e18
ELIGIBLE_BAD = ("tentative", "deprecated", "dadfailed", "temporary")


def link_state(flags):
    """(usable, nexthops linkdown per family) from a link's flags. Usable is
    PolyWAN's link condition, UP and LOWER_UP for both families (msg.rs
    `usable`). The kernel marks a route's nexthops linkdown without a
    notification (SPEC FR-DISC-3): IPv4 when the device has neither
    IFF_RUNNING nor IFF_LOWER_UP (fib_netdev_event, NETDEV_CHANGE), IPv6
    when it is not operational (addrconf_notify: addrconf_link_ready is
    netif_oper_up, shown as IFF_RUNNING); ip prints NO-CARRIER for UP
    without RUNNING. A Wi-Fi link is dormant, LOWER_UP but not RUNNING,
    until its handshake completes: its IPv6 gateway is linkdown meanwhile,
    its IPv4 gateway is not (observed in R1)."""
    up, lower = "UP" in flags, "LOWER_UP" in flags
    running = up and "NO-CARRIER" not in flags
    return up and lower, {"ipv4": not (running or lower), "ipv6": not running}


def seed_kernel(ifc, fam):
    """(link usable, nexthops linkdown, {address: eligible},
    {(gateway, metric)}, administratively up) at the snapshot; None when
    there is no snapshot."""
    if not SNAP0:
        return None
    usable, linkdown, addrs, gws, adm = False, True, {}, set(), False
    try:
        for x in json.loads(SNAP0["link"]):
            if x.get("ifname") == ifc:
                usable, ld = link_state(x.get("flags", []))
                linkdown, adm = ld[fam], "UP" in x.get("flags", [])
        for x in json.loads(SNAP0["addr"]):
            if x.get("ifname") != ifc:
                continue
            for a in x.get("addr_info", []):
                if a.get("family") == ("inet6" if fam == "ipv6" else "inet") and a.get("scope") == "global":
                    addrs[a["local"]] = not any(a.get(k) for k in ELIGIBLE_BAD)
    except (ValueError, KeyError, TypeError):
        return None
    for l in logical_routes(SNAP0.get("route6" if fam == "ipv6" else "route4", "")):
        if l.startswith("default via") and "table " not in l and re.search(r"dev %s\b" % re.escape(ifc), l):
            gws.add((re.search(r"via (\S+)", l).group(1), (re.search(r"metric (\d+)", l) or [None, ""])[1]))
    return usable, linkdown, addrs, gws, adm


def link_lost(l):
    """A link line showing the link not usable (or removed)."""
    if "[LINK]" not in l:
        return False
    m = re.search(r"<([^>]*)>", l)
    return "[LINK]Deleted" in l or bool(m and not link_state(m.group(1).split(","))[0])


ROUTE_FLAG_CHECK = collections.Counter()   # printed linkdown against link_state's


def k_timeline(ifc, fam):
    """The kernel's readiness inputs of (ifc, fam) over time, independent of
    PolyWAN, seeded from the snapshot and then from the monitor's lines:
    [(t, link usable, eligible addresses, gateways, gateways usable)] at
    every change, as PolyWAN defines readiness (discover.rs): a usable link
    (UP and LOWER_UP), an eligible address, and a default route of main
    through ifc whose nexthop is neither dead nor linkdown (link_state). An
    eligible address is global and neither tentative, deprecated, DAD-failed
    nor temporary; gateways are kept by gateway and metric (NetworkManager
    adds a route's new metric before deleting the old one); an interface's
    removal clears everything."""
    seed = seed_kernel(ifc, fam)
    usable, linkdown, addrs, gws, adm = seed if seed else (False, True, {}, set(), False)
    inet = "inet6 " if fam == "ipv6" else "inet "
    tl = [(SNAP_T, usable, frozenset(a for a, ok in addrs.items() if ok), frozenset(gws), not linkdown)]
    for t, l in ipl:
        if t <= SNAP_T or not on_if(ifc, l) or "proto 249" in l:
            continue
        if "[LINK]" in l:
            m = re.search(r"<([^>]*)>", l)
            if "[LINK]Deleted" in l:
                usable, linkdown, addrs, gws, adm = False, True, {}, set(), False
            elif m:
                usable, ld = link_state(m.group(1).split(","))
                linkdown, adm = ld[fam], "UP" in m.group(1).split(",")
        elif "[ADDR]" in l and inet in l and "scope global" in l and "mcast" not in l:
            m = re.search(r"inet6? (\S+)/", l)
            if m:
                if "Deleted" in l:
                    addrs.pop(m.group(1), None)
                else:
                    addrs[m.group(1)] = not any(k in l for k in ELIGIBLE_BAD)
        elif "default via" in l and "table " not in l and route_fam(l) == fam:
            key = (re.search(r"via (\S+)", l).group(1), (re.search(r"metric (\d+)", l) or [None, ""])[1])
            if adm:   # administratively down: the kernel deletes the routes instead (fib6_ifdown)
                ROUTE_FLAG_CHECK[(fam, ("linkdown" in l.split()) == linkdown)] += 1
            if "Deleted" in l:
                gws.discard(key)
            else:
                gws.add(key)
        else:
            continue
        st = (t, usable, frozenset(a for a, ok in addrs.items() if ok), frozenset(gws), not linkdown)
        if st[1:] != tl[-1][1:]:
            tl.append(st)
    return tl


def k_at(tl, t):
    cur = tl[0]
    for x in tl:
        if x[0] > t:
            break
        cur = x
    return cur


def k_isready(x):
    return bool(x[1] and x[2] and x[3] and x[4])


def k_transitions(tl, t0, t1):
    """Readiness transitions (t, ready) in (t0, t1]."""
    out_, last = [], k_isready(k_at(tl, t0))
    for x in tl:
        if t0 < x[0] <= t1 and k_isready(x) != last:
            last = k_isready(x)
            out_.append((x[0], last))
    return out_


# PolyWAN's routing tables that carry a path: the balancing table (1000) and
# the path's own tables (1000 + id, 1000 + 64 + id, 1000 + 128 + id), per
# family, each as the set of its route's nexthops (device, gateway, source),
# seeded from the snapshot and replayed from the monitor (a table holds at
# most one route, printed whole when added or replaced; IPv6 prints one
# deletion line per removed nexthop). IPv4 routes are also removed by the
# kernel without a notification: when a device loses its last IPv4 address
# (fib_inetaddr_event) or goes administratively down (fib_netdev_event),
# fib_disable_ip marks its nexthops dead and flushes the routes whose
# nexthops are all dead (fib_sync_down_dev); when it is removed, every route
# with a nexthop through it (NETDEV_UNREGISTER, multipath included);
# fib_table_flush notifies only the routes whose preferred source was
# removed, a rule that applies to main only (fib_sync_down_addr: tb_id
# main). The replay applies these flushes as inferences dated by their
# kernel line; a multipath route keeping a live nexthop stays, its dead
# nexthop until PolyWAN replaces the route.
def tables_of(u):
    i = UPID.get(u, 0)
    return [1000, 1000 + i, 1064 + i, 1128 + i]


def route_hops(l):
    src = re.search(r"\bsrc (\S+)", l)
    hops = re.findall(r"via (?:inet6? )?(\S+) dev (\S+)", l)
    if not hops:
        hops = [(None, d) for d in re.findall(r"\bdev (\S+)", l)]
    return frozenset((d, v, src.group(1) if src else None) for v, d in hops)


def pw_table(l):
    m = re.search(r"\btable (\d+)", l)
    return int(m.group(1)) if m and 1000 <= int(m.group(1)) <= 1191 else None


def snap_tables(sn):
    """{(table, family): nexthops} of PolyWAN's tables in a snapshot."""
    res = {}
    for fam, key in (("ipv4", "route4"), ("ipv6", "route6")):
        for l in logical_routes(sn.get(key, "")):
            if l.startswith("default") and pw_table(l) is not None:
                res[(pw_table(l), fam)] = route_hops(l)
    return res


TBL = {}       # (table, family) -> [(time, nexthops, how)], how "seed", "notified" or the kernel line of an inference
_cur = snap_tables(SNAP0) if SNAP0 else {}
for _k, _v in _cur.items():
    TBL[_k] = [(SNAP_T, _v, "seed")]
_v4 = collections.defaultdict(set)   # device -> its IPv4 addresses, any scope (the kernel's ifa_list)
_admin = {}                          # device -> administratively up
if SNAP0:
    try:
        for _x in json.loads(SNAP0["addr"]):
            _v4[_x["ifname"]] |= {a["local"] for a in _x.get("addr_info", []) if a.get("family") == "inet"}
        for _x in json.loads(SNAP0["link"]):
            _admin[_x["ifname"]] = "UP" in _x.get("flags", [])
    except (ValueError, KeyError, TypeError):
        pass


_dead = collections.defaultdict(set)   # (table, family) -> its IPv4 nexthops marked dead


def _set(k, t, hops, how):
    _cur[k] = hops
    _dead[k] &= hops
    TBL.setdefault(k, []).append((t, hops, how))


def _flush4(t, dev, why, unregister=False):
    """The device's nexthops marked dead; a route flushed once all its
    nexthops are dead, dead ones on other devices included (fib_sync_down_dev
    counts them), or at once on the device's removal."""
    for k, hops in list(_cur.items()):
        if k[1] == "ipv4" and any(h[0] == dev for h in hops):
            _dead[k] |= {h for h in hops if h[0] == dev}
            if unregister or _dead[k] >= hops:
                _set(k, t, frozenset(), why)


def _revive4(dev):
    """fib_sync_up(RTNH_F_DEAD) on an address or the device coming up."""
    for k in _dead:
        _dead[k] = {h for h in _dead[k] if h[0] != dev}


for _t, _l in ipl:
    if _t <= SNAP_T:
        continue
    if "[ROUTE]" in _l and re.search(r"\](Deleted )?default", _l) and pw_table(_l) is not None:
        _k = (pw_table(_l), route_fam(_l) or "ipv4")
        _h = route_hops(_l)
        if "Deleted" in _l:
            _gone = {(d, v) for d, v, _ in _h}
            _set(_k, _t, frozenset(h for h in _cur.get(_k, frozenset()) if (h[0], h[1]) not in _gone), "notified")
        else:
            _dead[_k] = set()
            _set(_k, _t, _h, "notified")
        continue
    _m = re.search(r"\[ADDR\](Deleted )?\d+: (\S+)\s+inet (\S+)/", _l)
    if _m:
        _dev, _a = _m.group(2), _m.group(3)
        if _m.group(1):
            _v4[_dev].discard(_a)
            if not _v4[_dev]:
                _flush4(_t, _dev, "%s's last IPv4 address %s removed" % (_dev, _a))
        else:
            _v4[_dev].add(_a)
            if _admin.get(_dev):
                _revive4(_dev)
        continue
    _m = re.search(r"\[LINK\](Deleted )?\d+: (\S+?):? <([^>]*)>", _l)
    if _m:
        _dev = _m.group(2)
        if _m.group(1):
            _v4.pop(_dev, None)
            _admin[_dev] = False
            _flush4(_t, _dev, "%s removed" % _dev, unregister=True)
        else:
            _up = "UP" in _m.group(3).split(",")
            if _admin.get(_dev) and not _up:
                _flush4(_t, _dev, "%s administratively down" % _dev)
            elif _up and not _admin.get(_dev):
                _revive4(_dev)
            _admin[_dev] = _up


def tbl_at(table, fam, t):
    cur = frozenset()
    for tt, h, _ in TBL.get((table, fam), []):
        if tt > t:
            break
        cur = h
    return cur


def tbl_withdrawn(table, fam, old, t0, t1):
    """The first change from t0 - TOL to t1 after which the table keeps none
    of the nexthops `old`, and keeps none at t0 (a removal undone before the
    loss does not count): (time, nexthops after it, how). A route through the
    same device with another gateway or source is a restoration, not the old
    route surviving."""
    for tt, h, how in TBL.get((table, fam), []):
        if t0 - TOL <= tt <= t1 and not (h & old) and not (tbl_at(table, fam, max(tt, t0)) & old):
            return tt, h, how
    return None


def snap_after(t):
    """(time, PolyWAN's tables) of the first snapshot after t."""
    for f in _snaps:
        sn = json.load(open(f))
        if sn["mono"] > t:
            return sn["mono"], snap_tables(sn)
    return None


MISMATCH = []   # (table, family, time) where the replay disagrees with a snapshot


def model_check():
    """The replay against every snapshot: tables whose nexthops differ both
    TOL before and TOL after the snapshot."""
    n = bad = 0
    for f in _snaps[1:]:
        sn = json.load(open(f))
        st = snap_tables(sn)
        for k in set(st) | {k for k in TBL if tbl_at(k[0], k[1], sn["mono"])}:
            n += 1
            want = st.get(k, frozenset())
            if tbl_at(k[0], k[1], sn["mono"] - TOL) != want and tbl_at(k[0], k[1], sn["mono"] + TOL) != want:
                bad += 1
                MISMATCH.append((k[0], k[1], sn["mono"]))
                out("OBS", "model: table %d %s at %.3f: replay %s, snapshot %s" % (k[0], k[1], sn["mono"], sorted(tbl_at(k[0], k[1], sn["mono"])), sorted(want)))
    out("OBS", "model: PolyWAN's tables replayed from the monitor agree with %d of %d table states in %d snapshots" % (n - bad, n, len(_snaps) - 1))
    ROUTE_FLAG_CHECK.clear()
    for ifc in IFOF.values():
        for fam in ("ipv4", "ipv6"):
            k_timeline(ifc, fam)
    for (fam, agree), cnt in sorted(ROUTE_FLAG_CHECK.items()):
        out("OBS", "model: %s default routes of main printed with the linkdown flag the link's state predicts: %s in %d lines" % (fam, "yes" if agree else "NO", cnt))


def k_lost(ifc, fam, l):
    """A kernel line removing a readiness input of (ifc, fam)."""
    if not on_if(ifc, l) or "proto 249" in l:
        return False
    if "[LINK]" in l:
        # the link unusable, or the family's gateway linkdown
        m = re.search(r"<([^>]*)>", l)
        return link_lost(l) or bool(m and link_state(m.group(1).split(","))[1][fam])
    if "[ADDR]Deleted" in l:
        return ("inet6 " if fam == "ipv6" else "inet ") in l and "scope global" in l and "mcast" not in l
    if "[ROUTE]Deleted default" in l and "table " not in l:
        return route_fam(l) == fam
    return False


def pw_state_at(u, fam, t):
    """PolyWAN's path state just before t: the last path_state_changed, or, at
    the daemon's start, up for a path in the first active set (startup) and
    down otherwise."""
    st = None
    for r in pw:
        if r["mono"] >= t:
            break
        d = r["data"]
        if d["type"] == "daemon_started":
            st = "start"
        elif d["type"] == "active_set_changed" and d.get("family") == fam and st == "start":
            st = "up" if u in d["new"] else "down"
        elif d["type"] == "path_state_changed" and d.get("uplink") == u and d.get("family") == fam:
            st = d["new"]
    return "down" if st in (None, "start") else st


def pw_reported(u, fam, typ, t):
    """The address or gateway PolyWAN last reported for the path before t
    (None if none since the daemon's start; "?" if unknown)."""
    val = "?"
    for r in pw:
        if r["mono"] >= t:
            break
        d = r["data"]
        if d["type"] == "daemon_started":
            val = "?"
        elif d["type"] == typ and d.get("uplink") == u and d.get("family") == fam:
            val = d.get("new")
    return val


def loss_onset(c, ifc):
    t_act = c["acts"][0][0] if c["acts"] else c["t_start"]
    t_end = c["t_end"] or 1e18
    # link and address lines only: a neighbour entry's deletion is not a loss
    cand = [t for t, l in ipl if t_act <= t <= t_end and re.search(r"\b%s\b" % re.escape(ifc), l)
            and (link_lost(l) or ("[ADDR]Deleted" in l and " scope global" in l))]
    cand += [r["mono"] for r in ev if r["src"] == "rfkill" and t_act <= r["mono"] <= t_end and isinstance(r["data"], str) and "soft 1" in r["data"]]
    cand += [r["mono"] for r in ev if r["src"] == "udev" and t_act <= r["mono"] <= t_end and isinstance(r["data"], dict)
             and r["data"].get("ACTION") == "remove" and r["data"].get("INTERFACE") == ifc]
    return min(cand) if cand else None


def judge_loss(c):
    ifc, u = c["con"]["loss"], c["con"]["uplink"]
    t0 = loss_onset(c, ifc)
    if t0 is None:
        out("FAIL", "%s: no loss event on %s in the case" % (c["case"], ifc))
        return None
    if "suspend" in c["con"]:
        out("OBS", "%s: loss on %s at %.3f (during or around the sleep, not judged)" % (c["case"], ifc, t0))
        return t0
    act = active_at(t0)
    te = min(t0 + 30, c["t_end"] or 1e18)   # never into the next case
    for fam in ("ipv4", "ipv6"):
        in_act = u in act.get(fam, set())
        tabs = [(tb, frozenset(h for h in tbl_at(tb, fam, t0 - TOL) if h[0] == ifc)) for tb in tables_of(u)]
        tabs = [(tb, old) for tb, old in tabs if old]
        if not in_act and not tabs:
            out("OBS", "%s: %s %s was neither active nor in PolyWAN's tables at the loss" % (c["case"], u, fam))
            continue
        # the state: a path already down (kept active by all_down_policy when
        # no candidate is healthy) cannot go down again; its withdrawal is
        # still required, it is no longer ready
        last = [r for r in pw if r["mono"] < t0 and r["data"]["type"] == "path_state_changed"
                and r["data"].get("uplink") == u and r["data"].get("family") == fam]
        if last and last[-1]["data"]["new"] != "up":
            out("OBS", "%s: %s %s was already %s at the loss" % (c["case"], u, fam, last[-1]["data"]["new"]))
        else:
            d = next(pw_in(t0 - 0.5, te, "path_state_changed", uplink=u, family=fam, new="down"), None)
            if d is None:
                out("FAIL", "%s: %s %s never went down after the loss" % (c["case"], u, fam))
            else:
                dt = d["mono"] - t0
                out("PASS" if dt <= BOUND_LOSS else "FAIL", "%s: %s %s down %.3f s after the loss (reason %s; bound 1 s)" % (c["case"], u, fam, dt, d["data"].get("reason")))
        if in_act:
            a = next((r for r in pw_in(t0 - 0.5, te, "active_set_changed", family=fam) if u not in r["data"]["new"]), None)
            if a is None:
                out("FAIL", "%s: %s %s never left the active set after the loss" % (c["case"], u, fam))
            else:
                out("PASS" if a["mono"] - t0 <= BOUND_LOSS else "FAIL", "%s: %s %s out of the active set %.3f s after the loss (bound 1 s)" % (c["case"], u, fam, a["mono"] - t0))
        for tb, old in tabs:
            w = tbl_withdrawn(tb, fam, old, t0, te)
            what = "the balancing table" if tb == 1000 else ("path table %d" % tb if tb < 1064 else "policy table %d" % tb)
            if w is None:
                # neither notified nor explained by a kernel flush: a later
                # snapshot without it leaves the deadline unestablished
                sn = snap_after(t0)
                if sn and sn[0] <= te and not (sn[1].get((tb, fam), frozenset()) & old):
                    out("INC", "%s: %s's %s route absent from %s in the snapshot %.1f s after the loss, with no notification and no kernel flush to date it" % (c["case"], ifc, fam, what, sn[0] - t0))
                else:
                    out("FAIL", "%s: %s's %s route never left %s after the loss" % (c["case"], ifc, fam, what))
                continue
            tw, after, how = w
            rest = sorted(h for h in after if h[0] == ifc)
            note = "; replaced by %s" % rest if rest else ""
            # a later route through ifc, after the withdrawal, is a restoration
            back = next(((tt, h) for tt, h, hw in TBL.get((tb, fam), []) if tw < tt <= te and hw == "notified"
                         and any(x[0] == ifc for x in h)), None) if not rest else None
            if back:
                note += "; restored %.3f s after the loss with %s" % (back[0] - t0, sorted(x for x in back[1] if x[0] == ifc))
            if how == "notified":
                out("PASS" if tw - t0 <= BOUND_LOSS else "FAIL", "%s: %s's %s route withdrawn from %s %.3f s after the loss, notified%s (bound 1 s)" % (c["case"], ifc, fam, what, tw - t0, note))
                continue
            # an unnotified kernel flush: the next snapshot must not hold the
            # old nexthops, unless a notified addition restored them meanwhile
            sn = snap_after(tw)
            readd = next((tt for tt, h, hw in TBL.get((tb, fam), []) if tw < tt <= (sn[0] if sn else 1e18) and hw == "notified" and h & old), None)
            if sn and sn[1].get((tb, fam), frozenset()) & old and readd is None:
                out("FAIL", "%s: %s's %s route in %s: flush inferred %.3f s after the loss (%s), but the snapshot %.1f s after the loss still holds it" % (c["case"], ifc, fam, what, tw - t0, how, sn[0] - t0))
                continue
            if sn is None or any(m[:2] == (tb, fam) and tw <= m[2] <= sn[0] + TOL for m in MISMATCH):
                out("INC", "%s: %s's %s route in %s: flush inferred %.3f s after the loss (%s), not confirmed (%s)" % (c["case"], ifc, fam, what, tw - t0, how, "no later snapshot" if sn is None else "the replay disagrees with the snapshot"))
                continue
            conf = ("restored by a notified addition %.3f s after the loss, before the snapshot" % (readd - t0)) if readd is not None else (
                "absent from the snapshot %.1f s after the loss" % (sn[0] - t0))
            out("INF" if tw - t0 <= BOUND_LOSS else "FAIL", "%s: %s's %s route flushed from %s by the kernel %.3f s after the loss, unnotified: %s (source-supported inference; %s%s; bound 1 s)" % (c["case"], ifc, fam, what, tw - t0, how, conf, note))
    return t0


def judge_silent(c):
    ifc, u, fam = c["con"]["silent"], c["con"]["uplink"], c["con"].get("fam", "ipv4")
    t_arm = c["acts"][0][0] if c["acts"] else c["t_start"]
    d = next(pw_in(t_arm, c["t_end"] or 1e18, "path_state_changed", uplink=u, family=fam, new="down"), None)
    if d is None:
        out("FAIL", "%s: %s %s never went down" % (c["case"], u, fam))
        return None
    td = d["mono"]
    reqs = [e for e in icmp if e["if"] == ifc and e["dir"] == "Out" and e.get("echo") == "request" and e["dst"] in TARGETS[fam] and t_arm - 30 <= e["t"] <= td]
    reps = {(e["src"], e["id"], e["seq"]): e["t"] for e in icmp if e["if"] == ifc and e["dir"] == "In" and e.get("echo") == "reply" and e["src"] in TARGETS[fam]}
    ans = [(q, reps.get((q["dst"], q["id"], q["seq"]))) for q in reqs]
    # The last answered probe, then the first one after which no probe is answered.
    last = max((i for i, (_, r) in enumerate(ans) if r is not None), default=None)
    if last is None or last + 1 >= len(ans):
        out("INC", "%s: no probe bracket on %s (requests %d)" % (c["case"], ifc, len(reqs)))
        return td
    lq, lr = ans[last]
    fq = ans[last + 1][0]
    # earliest: the last answered probe's send time; latest: the first
    # unanswered probe's timeout (the failure may come while it or its reply
    # is in flight)
    early, late = lq["t"], fq["t"] + TIMEOUT
    errs = [e for e in icmp if e["if"] == ifc and e["dir"] == "In" and "echo" not in e and early - 1 <= e["t"] <= td]
    lost = [(t, l) for t, l in ipl if early <= t <= td and k_lost(ifc, fam, l)]
    verdict = "PASS" if td - early <= BOUND_SILENT else ("FAIL" if td - late > BOUND_SILENT else "INC")
    if lost:
        verdict = "INC"   # readiness changed: not a silent failure
    out(verdict, "%s: %s %s down %.3f s after the earliest onset, %.3f s after the latest (onset bracket %.3f s: last answered probe sent %.3f, its reply %.3f, first unanswered sent %.3f, its timeout %.3f; reason %s; bound 17 s%s)"
        % (c["case"], u, fam, td - early, td - late, late - early, early, lr, fq["t"], late, d["data"].get("reason"), "; readiness changed in the bracket: not a silent failure" if lost else ""))
    unanswered = sum(1 for q, r in ans[last + 1:] if r is None)
    out("OBS", "%s: %d probes unanswered before down; ICMP errors received on %s: %d%s" % (c["case"], unanswered, ifc, len(errs), (" (" + "; ".join(sorted({e["src"] + " " + e["rest"][:60] for e in errs})) + ")") if errs else ""))
    out("OBS", "%s: readiness inputs lost on %s between the onset and down: %d (%s)" % (c["case"], ifc, len(lost), "unchanged: probe-detected" if not lost else "changed"))
    for f in sorted(glob.glob(os.path.join(RUN, "router-*.log"))):
        for line in open(f):
            m = re.match(r"^(\d+) up=\S+ silent (on|off)", line)
            if m:
                tm = rt2mono(float(m.group(1)))
                out("OBS", "%s: router job 'silent %s' at %.0f (1 s resolution): %+.1f s from the earliest onset" % (c["case"], m.group(2), tm, tm - early))
    return early


def probe_rounds(ifc, fam, t0, t1):
    """PolyWAN's probe rounds on ifc sent in [t0, t1]: requests to the family's
    targets grouped by gaps over 2 s (retries come 1 s apart). A reply counts
    only if it matches the request's endpoints, identifier and sequence on the
    same interface and arrives within the attempt's timeout. A round passes
    when every target answered (required_reachable = 2); its time is when the
    outcome was known (the last needed reply)."""
    reqs = sorted((e for e in icmp if e["if"] == ifc and e["dir"] == "Out" and e.get("echo") == "request"
                   and e["dst"] in TARGETS[fam] and t0 <= e["t"] <= t1), key=lambda e: e["t"])
    reps = {}
    for e in icmp:
        if e["if"] == ifc and e["dir"] == "In" and e.get("echo") == "reply":
            reps.setdefault((e["src"], e["dst"], e["id"], e["seq"]), e["t"])
    rounds, cur = [], []
    for q in reqs:
        if cur and q["t"] - cur[-1]["t"] > 2.0:
            rounds.append(cur); cur = []
        cur.append(q)
    if cur:
        rounds.append(cur)
    res = []
    for r in rounds:
        got = {}
        for q in r:
            t = reps.get((q["dst"], q["src"], q["id"], q["seq"]))
            if t is not None and t - q["t"] <= TIMEOUT + TOL and q["dst"] not in got:
                got[q["dst"]] = t
        ok = set(got) >= TARGETS[fam]
        res.append((max(got.values()) if ok else r[-1]["t"] + TIMEOUT, ok))
    return res


def judge_recover(c, t0):
    """Episodes, enumerated from PolyWAN's state, not from its `up` events:
    every interval of the case in which a listed path is not up (from the
    state at the case's start or from a `down`), split at the kernel's
    readiness transitions into ready intervals, each judged on its own: an
    `up` must come after `rise` consecutive passed rounds since readiness
    and within 1 s of the last of them, and within 17 s of the kernel's
    readiness when the rounds passed (FR-HEALTH-2/3); `rise` passed rounds
    more than 1 s before the interval ends (an `up`, readiness lost, or the
    case's end) without an `up` is a FAIL; ready without passed rounds is
    reported (probes failing). A ready interval that began before the path
    went down, with no readiness input lost, is a silent failure's
    recovery."""
    ts, te = c["t_start"], c["t_end"] or 1e18
    for u in c["con"]["recover"].split(","):
        ifc = IFOF.get(u, "?")
        for fam in ("ipv4", "ipv6"):
            tl = k_timeline(ifc, fam)
            # not-up intervals in the case
            marks = [(r["mono"], r["data"]["new"]) for r in pw if ts <= r["mono"] <= te and r["data"]["type"] == "path_state_changed"
                     and r["data"].get("uplink") == u and r["data"].get("family") == fam]
            eps, start = [], (ts if pw_state_at(u, fam, ts) != "up" else None)
            for t, st in marks:
                if st == "up" and start is not None:
                    eps.append((start, t)); start = None
                elif st != "up" and start is None:
                    start = t
            if start is not None:
                eps.append((start, None))
            for a, b in eps:
                end = b if b is not None else te
                # ready intervals (start, end, began at a kernel transition)
                segs, rs, silent = [], (a if k_isready(k_at(tl, a - 1)) else None), True
                for t, r in k_transitions(tl, a - 1, end):
                    if r:
                        rs, silent = t, False
                    elif rs is not None:
                        if t > rs:
                            segs.append((rs, t, silent, "lost"))
                        rs, silent = None, False
                if rs is not None:
                    segs.append((rs, end, silent, "end"))
                if b is not None and not k_isready(k_at(tl, end)):
                    out("FAIL", "%s: %s %s up at %.3f while the kernel shows it not ready" % (c["case"], u, fam, b))
                if not segs or segs[-1][3] != "end":
                    if b is None:
                        out("OBS", "%s: %s %s not ready (kernel: usable link, eligible address or usable default route of main missing) at the case's end" % (c["case"], u, fam))
                for rk, re_, silent, how in segs:
                    final = how == "end"
                    rounds = probe_rounds(ifc, fam, rk, re_ + TOL)
                    if not final:
                        rounds = [(t, ok) for t, ok in rounds if t <= re_]
                    t3, run = None, 0
                    for t, ok in rounds:
                        run = run + 1 if ok else 0
                        if run >= RISE:
                            t3 = t
                            break
                    kind = "in a silent failure's recovery" if silent else "after kernel readiness"
                    if not final or b is None:
                        until = "readiness was lost again at %.3f" % re_ if not final else "the case's end"
                        if t3 is not None and re_ - t3 > 1.0:
                            out("FAIL", "%s: %s %s passed %d rounds %s, %.1f s before %s, but is not up" % (c["case"], u, fam, RISE, kind, re_ - t3, until))
                        else:
                            out("OBS", "%s: %s %s ready (kernel) %.1f s from %.3f until %s, not up: %d of %d rounds passed" % (c["case"], u, fam, re_ - rk, rk, until, sum(1 for _, ok in rounds if ok), len(rounds)))
                        continue
                    if t3 is None or b < t3 - TOL:
                        out("FAIL", "%s: %s %s up at %.3f without %d consecutive passed rounds %s" % (c["case"], u, fam, b, RISE, kind))
                        continue
                    out("PASS" if b - t3 <= BOUND_DISC else "FAIL", "%s: %s %s up %.3f s after the last of %d consecutive passed rounds %s (bound 1 s)" % (c["case"], u, fam, b - t3, RISE, kind))
                    if not silent:
                        out("PASS" if b - rk <= BOUND_RISE else "FAIL", "%s: %s %s up %.3f s after kernel readiness (bound 17 s)" % (c["case"], u, fam, b - rk))
                    else:
                        first_ok = next((t for t, ok in rounds if ok), None)
                        out("OBS", "%s: %s %s recovered from a silent failure: up %.3f s after its first passed round" % (c["case"], u, fam, b - first_ok if first_ok else float("nan")))


def judge_discovery(c):
    """FR-DISC-5 from the kernel's side: at every readiness transition of an
    uplink's interface in the case, PolyWAN must report the path's address and
    gateway (to none when it stops being ready, to a value when it becomes
    ready) within 1 s; while ready, the loss of the reported address or
    gateway must be reported within 1 s. Address or gateway changes without a
    readiness transition otherwise are not judged here."""
    ts, te = c["t_start"], c["t_end"] or 1e18
    for u, ifc in IFOF.items():
        for fam in ("ipv4", "ipv6"):
            tl = k_timeline(ifc, fam)
            for t, ready in k_transitions(tl, ts, te):
                for typ in ("path_address_changed", "path_gateway_changed"):
                    before = pw_reported(u, fam, typ, t - TOL)
                    if ready:
                        want = lambda d: d.get("new") is not None
                    else:
                        if before is None:
                            continue   # nothing reported: nothing to withdraw
                        want = lambda d: d.get("new") is None
                    hit = next((r for r in pw_in(t - TOL, t + BOUND_DISC, typ, uplink=u, family=fam) if want(r["data"])), None)
                    what = "%s %s %s %s" % (u, fam, typ[5:], "-> value" if ready else "-> none")
                    if hit is None:
                        # the same value may already be reported (a blip PolyWAN did not see as a change)
                        later = next((r for r in pw_in(t + BOUND_DISC, te, typ, uplink=u, family=fam) if want(r["data"])), None)
                        out("FAIL", "%s: %s not reported within 1 s of the kernel's readiness %s at %.3f%s" % (c["case"], what, "return" if ready else "loss", t, " (reported %.3f s later)" % (later["mono"] - t) if later else ""))
                    else:
                        out("PASS", "%s: %s reported %.3f s after the kernel's readiness %s (bound 1 s)" % (c["case"], what, hit["mono"] - t, "return" if ready else "loss"))
            # while ready: the reported address or gateway disappears
            for x_prev, x in zip(tl, tl[1:]):
                t = x[0]
                if not (ts < t <= te) or not k_isready(x) or not k_isready(x_prev):
                    continue
                src = pw_reported(u, fam, "path_address_changed", t - TOL)
                if src not in (None, "?") and src in x_prev[2] and src not in x[2]:
                    hit = next((r for r in pw_in(t - TOL, t + BOUND_DISC, "path_address_changed", uplink=u, family=fam) if r["data"].get("old") == src), None)
                    out("PASS" if hit else "FAIL", "%s: %s %s source %s lost while ready: %s" % (c["case"], u, fam, src, "reported %.3f s after the kernel" % (hit["mono"] - t) if hit else "not reported within 1 s"))
                gw = pw_reported(u, fam, "path_gateway_changed", t - TOL)
                if gw not in (None, "?") and any(g == gw for g, _ in x_prev[3]) and not any(g == gw for g, _ in x[3]):
                    hit = next((r for r in pw_in(t - TOL, t + BOUND_DISC, "path_gateway_changed", uplink=u, family=fam) if r["data"].get("old") == gw), None)
                    out("PASS" if hit else "FAIL", "%s: %s %s gateway %s lost while ready: %s" % (c["case"], u, fam, gw, "reported %.3f s after the kernel" % (hit["mono"] - t) if hit else "not reported within 1 s"))


def judge_disc(c):
    """FR-DISC-5: each address or gateway event of PolyWAN against the kernel
    event it reports, among the ip monitor lines naming the value since that
    path's previous event of the same type: the first for an addition (later
    lines are consequences), the last for a removal.
    A tentative address is not usable yet: the reference is its DAD
    completion. A gateway reported together with the path's address (within
    50 ms) is measured from the address's reference when that is later: the
    path had no usable source before."""
    t_end = c["t_end"] or 1e18
    refs = {}
    for r in pw_in(c["t_start"], t_end):
        d = r["data"]
        if d["type"] not in ("path_address_changed", "path_gateway_changed"):
            continue
        val = d.get("new") or d.get("old")
        if not val:
            continue
        deleted = not d.get("new")
        prev = max((q["mono"] for q in pw if q["mono"] < r["mono"] and q["data"]["type"] == d["type"]
                    and q["data"].get("uplink") == d["uplink"] and q["data"].get("family") == d["family"]), default=0)
        if d["type"] == "path_address_changed":
            # the address itself; a tentative one is not usable yet
            ok = lambda l: "[ADDR]" in l and re.search(r"inet6? %s/" % re.escape(val), l) and (deleted or "tentative" not in l)
        else:
            # the default route through that gateway in main (not PolyWAN's own)
            ok = lambda l: "[ROUTE]" in l and "default via %s " % val in l and "proto 249" not in l and "table " not in l
        ifc = IFOF.get(d["uplink"], "?")
        # a removal can also come from the uplink's carrier or interface
        lost = lambda l: on_if(ifc, l) and link_lost(l)
        k = [t for t, l in ipl if max(prev, r["mono"] - 30) < t <= r["mono"]
             and ((ok(l) and ("Deleted" in l) == deleted) or (deleted and lost(l)))]
        if not k:
            out("OBS", "%s: %s %s %s %s -> %s: no kernel line names it" % (c["case"], d["uplink"], d["family"], d["type"][5:], d.get("old"), d.get("new")))
            continue
        # An addition is reported from its first kernel line; a removal from
        # the last one (main can drop and re-add a default route, as NM does
        # with RA routes, without the gateway being gone).
        ref, note = (k[-1] if deleted else k[0]), ""
        key = (d["uplink"], d["family"])
        if d["type"] == "path_address_changed":
            refs[key] = (r["mono"], ref)
        elif key in refs and abs(refs[key][0] - r["mono"]) <= 0.05 and refs[key][1] > ref:
            note = " (reported with the address: %.3f s after the gateway's own kernel line)" % (r["mono"] - ref)
            ref = refs[key][1]
        dt = r["mono"] - ref
        out("PASS" if dt <= BOUND_DISC else "FAIL", "%s: %s %s %s %s -> %s reported %.3f s after the kernel%s (bound 1 s)" % (c["case"], d["uplink"], d["family"], d["type"][5:], d.get("old"), d.get("new"), dt, note))


def judge_suspend(c):
    gaps = [r for r in clk if c["t_start"] <= r["mono"] <= (c["t_end"] or 1e18) and "suspend_gap" in r["data"]]
    if not gaps:
        out("FAIL", "%s: no suspend gap in the clock lines" % c["case"])
        return None
    g = gaps[0]
    prev = max((r for r in clk if r["mono"] < g["mono"]), key=lambda r: r["mono"])
    out("OBS", "%s: slept %.1f s of BOOTTIME (MONOTONIC advanced %.1f s across the gap): the daemon could not run meanwhile" % (c["case"], g["data"]["suspend_gap"], g["mono"] - prev["mono"]))
    t_res = g["mono"]
    t_end = c["t_end"] or 1e18
    lines = []
    for r in pw:
        if prev["mono"] - 30 <= r["mono"] <= t_end and r["data"]["type"] in ("path_state_changed", "active_set_changed", "path_address_changed", "path_gateway_changed"):
            lines.append((r["mono"], "polywan " + r["data"]["message"]))
    for t, l in ipl:
        if prev["mono"] - 30 <= t <= t_end and ("LINK" in l[:40] or "NO-CARRIER" in l) and "s6b-dl0" not in l:
            m = re.search(r"\d+: (\S+?):? <([^>]*)>", l)
            lines.append((t, "kernel link %s <%s>%s" % (m.group(1), m.group(2), " Deleted" if "Deleted" in l else "") if m else "kernel " + l[:100]))
    for r in ev:
        if r["src"] == "journal" and prev["mono"] - 30 <= r["mono"] <= t_end and isinstance(r["data"], dict):
            msg = r["data"].get("MESSAGE", "")
            if re.search(r"sleep|wake|suspend|resum", msg, re.I) and r["data"].get("_SYSTEMD_UNIT", "").startswith(("NetworkManager", "systemd-logind")):
                lines.append((r["mono"], "%s %s" % (r["data"].get("SYSLOG_IDENTIFIER", "?"), msg[:120])))
    for t, l in sorted(lines)[:60]:
        out("OBS", "%s: %+8.3f s from resume  %s" % (c["case"], t - t_res, l))
    return t_res


def judge_clients(c, t0):
    files = glob.glob(os.path.join(RUN, "cli-*.jsonl"))
    if not files:
        return
    recs = [json.loads(l) for f in files for l in open(f) if l.strip()]
    ts, te = c["t_start"], c["t_end"] or 1e18
    t0 = t0 or ts
    for fam in (4, 6):
        p = [r for r in recs if r.get("kind") == "persistent" and r.get("fam") == fam and ts - 5 <= r["mono"] <= te]
        if not p:
            continue
        before = [r for r in p if r["mono"] < t0 and r.get("ok")]
        after = [r for r in p if r["mono"] >= t0 and r.get("ok")]
        c0 = before[-1]["conn"] if before else None
        c1 = after[-1]["conn"] if after else None
        fails = [r for r in p if r["mono"] >= t0 and r.get("ok") is False]
        first_ok = next((r for r in after if r["conn"] == c1), None)
        fate = "no answer by the end" if c1 is None else ("survived (same connection)" if c0 == c1 else "replaced (connection %s -> %s, first answer on the new one %.1f s after the start event)" % (c0, c1, first_ok["mono"] - t0))
        srcs = sorted({"%s" % r.get("local") for r in after})
        out("OBS", "%s: persistent IPv%d: %s; %d failed requests; source after: %s" % (c["case"], fam, fate, len(fails), ",".join(srcs)))
        for kind in ("fresh-ip", "fresh-name"):
            f = [r for r in recs if r.get("kind") == kind and r.get("fam") == fam and t0 <= r["mono"] <= te]
            bad = [r for r in f if not r.get("ok")]
            if not f:
                continue
            first_bad = bad[0]["mono"] if bad else None
            ok_after = next((r for r in f if r.get("ok") and first_bad and r["mono"] > first_bad), None)
            outage = ("%.1f s (first failure %+.1f s, first success after it %+.1f s)" % (ok_after["mono"] - first_bad, first_bad - t0, ok_after["mono"] - t0)) if ok_after else ("none" if not bad else "not recovered by the end")
            errs = collections.Counter(r.get("err") for r in bad)
            out("OBS", "%s: %s IPv%d: %d attempts, %d failed %s, outage %s; sources %s" % (c["case"], kind, fam, len(f), len(bad), dict(errs) if bad else "", outage, ",".join(sorted({str(r.get("local")) for r in f if r.get("ok")}))))


def ev_counts(path):
    try:
        j = json.load(open(path))
    except (OSError, ValueError):
        return {}
    cnt = collections.Counter()
    for o in j.get("nftables", []):
        s = o.get("set")
        if not s:
            continue
        for e in s.get("elem", []) or []:
            el = e.get("elem", e) if isinstance(e, dict) else e
            k = el["val"]["concat"] if isinstance(el, dict) and isinstance(el.get("val"), dict) else None
            n = el.get("counter", {}).get("packets", 0) if isinstance(el, dict) else 0
            if k:
                cnt["%s %s" % (s["name"], k[0])] += n
    return cnt


def judge_egress(c):
    a = ev_counts(os.path.join(RUN, "ev-%s-start.json" % c["case"]))
    b = ev_counts(os.path.join(RUN, "ev-%s-end.json" % c["case"]))
    delta = {k: b[k] - a.get(k, 0) for k in b if b[k] - a.get(k, 0)}
    out("OBS", "%s: clients' packets to port 443 by output device during the case: %s" % (c["case"], delta or "none"))


def judge_nm(c, t0):
    t0 = t0 or c["t_start"]
    lines = []
    for r in ev:
        if r["src"] != "nm" or not (c["t_start"] <= r["mono"] <= (c["t_end"] or 1e18)):
            continue
        d = r["data"]
        if d.get("member") == "StateChanged" and "/Devices/" in d.get("path", ""):
            st = d.get("payload", {}).get("data", [])
            lines.append((r["mono"], "device %s state %s -> %s (reason %s)" % (d["path"].rsplit("/", 1)[-1], st[1] if len(st) > 1 else "?", st[0] if st else "?", st[2] if len(st) > 2 else "?")))
        elif d.get("member") == "PropertiesChanged":
            pl = d.get("payload", {}).get("data", [None, {}])
            props = pl[1] if len(pl) > 1 and isinstance(pl[1], dict) else {}
            for k in ("Connectivity", "Ip4Connectivity", "Ip6Connectivity"):
                if k in props:
                    lines.append((r["mono"], "%s %s = %s" % (d["path"].replace("/org/freedesktop/NetworkManager", "NM"), k, props[k].get("data"))))
    for t, l in lines[:25]:
        out("OBS", "%s: NM %+8.3f s  %s" % (c["case"], t - t0, l))
    q8 = os.path.join(RUN, "q8-watch.txt")
    if os.path.exists(q8):
        n = sum(1 for l in open(q8) if l[:1].isdigit() and c["t_start"] <= float(l.split()[0]) <= (c["t_end"] or 1e18))
        out("OBS", "%s: signals seen by the desktop user (q8 watch): %d lines" % (c["case"], n))


print("== model")
model_check()
for c in cases:
    print("\n== %s: %s  [%s]" % (c["case"], c["text"], " ".join("%s=%s" % kv for kv in c["con"].items())))
    for t, txt in c["events"]:
        out("OBS", "%s: %s" % (c["case"], txt))
    t0 = None
    if "suspend" in c["con"]:
        t0 = judge_suspend(c)
    if "loss" in c["con"]:
        tl = judge_loss(c)
        t0 = t0 or tl
    if "silent" in c["con"]:
        t0 = judge_silent(c)
    if "plug" in c["con"]:
        t0 = next((t for t, l in ipl if t >= c["t_start"] and re.search(r"\b%s\b" % re.escape(c["con"]["plug"]), l) and "LINK" in l[:40]), None)
        if t0:
            out("OBS", "%s: %s appeared %.1f s after the prompt" % (c["case"], c["con"]["plug"], t0 - (c["acts"][0][0] if c["acts"] else c["t_start"])))
    if "recover" in c["con"]:
        judge_recover(c, t0)
    if "watch" in c["con"]:
        ta = c["acts"][0][0] if c["acts"] else c["t_start"]
        for u in c["con"]["watch"].split(","):
            ch = list(pw_in(ta, c["t_end"] or 1e18, "path_state_changed", uplink=u))
            out("OBS", "%s: %s's path changes: %s" % (c["case"], u, "; ".join("%+.1f s %s" % (r["mono"] - ta, r["data"]["message"]) for r in ch) or "none"))
    if "stable" in c["con"]:
        ta = c["acts"][0][0] if c["acts"] else c["t_start"]
        for u in c["con"]["stable"].split(","):
            ch = list(pw_in(ta, c["t_end"] or 1e18, "path_state_changed", uplink=u))
            out("PASS" if not ch else "FAIL", "%s: %s's paths kept their state for the whole case%s" % (c["case"], u, "" if not ch else ": " + "; ".join("%+.1f s %s" % (r["mono"] - ta, r["data"]["message"]) for r in ch)))
        # Where the probes' replies arrived: on the path's own interface or not.
        for u, ifc in IFOF.items():
            srcs = {e["src"] for e in icmp if e["if"] == ifc and e["dir"] == "Out" and e.get("echo") == "request" and ta <= e["t"] <= (c["t_end"] or 1e18) and e["dst"] in TARGETS["ipv4"]}
            got = collections.Counter(e["if"] for e in icmp if e.get("echo") == "reply" and e["dir"] == "In" and e["dst"] in srcs and ta <= e["t"] <= (c["t_end"] or 1e18))
            if srcs:
                out("OBS", "%s: replies to %s's probes (source %s) arrived on: %s" % (c["case"], u, ",".join(sorted(srcs)), dict(got)))
    judge_discovery(c)
    judge_disc(c)
    judge_clients(c, t0)
    judge_egress(c)
    judge_nm(c, t0)
    if c["t_end"] is None:
        out("FAIL", "%s: the case did not end" % c["case"])

print("\nq3-judge: %d passed, %d inferred, %d failed, %d inconclusive, %d observed (%s)" % (npass, ninf, nfail, ninc, nobs, RUN))
sys.exit(1 if nfail else 0)
