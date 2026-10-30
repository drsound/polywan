#!/usr/bin/env python3
"""S11a kernel gates for package 11 (flow offload).

Builds a router namespace with a downlink (dn0, to the client namespace)
and an uplink (up0, to the server namespace), installs table inet polywan
with the offload objects of the package 11 design (D2: flowtable ofl_ft,
base chains ofl_admit and ofl_evidence, ofl_add, per-slot chains, evidence
sets of size 16384, failure counters) beside a small "rest of the table"
(a mark chain, a kill-switch-like chain, two named sets with elements), and
runs four cases:

  case1  Change::Retire (D4) repeated under concurrent evidence insertion,
         with a foreign change (a reply-direction drop in table inet
         foreign) in the same nft -f transaction
  case2  the four-statement prepared removal (D10) with live accelerated
         traffic, again after it, on a table without offload objects, and
         with no table at all
  case3  the kernel's refusal to offload a connection with a conntrack
         helper (FTP over TCP, TFTP over UDP) that passes every admission
         rule, beside plain connections on the same path
  case4  the flowtable at priority 2147483647 (i32::MAX) on the ingress
         hook: listing round trip, acceleration, foreign netdev and inet
         ingress chains at a lower priority and at exactly i32::MAX
  case5  (added after a harness defect) what a retirement does to the
         probes' conntrack entries with the default UDP stream timeout and
         with one at or below the flowtable's UDP timeout

Usage (root, on a disposable host):  kg.py run OUTDIR [case ...]
Internal roles:  kg.py server | kg.py load STATS | kg.py probes SET STATS
"""
import ctypes, json, os, re, selectors, signal, socket, subprocess, sys, threading, time

HERE = os.path.abspath(__file__)
NS_R, NS_C, NS_S = "kg-r", "kg-c", "kg-s"
DEVS = ["dn0", "up0"]                 # slot order: the sorted eligible ends
DOWN, UP = {"dn0"}, {"up0"}
MASK, PATHV = 0x0000FF00, 0x00000100  # the path field and the one path value
PRIO = 2147483647                     # i32::MAX
C4, S4, C6, S6 = "10.10.1.2", "10.10.2.2", "fd10:1::2", "fd10:2::2"
RUNDIR = "/run/kg"
# Probes: (name, family, protocol, client source port, server port)
PROBES = [("u4", 4, "udp", 7100, 7000), ("t4", 4, "tcp", 7101, 7000),
          ("u6", 6, "udp", 7102, 7000), ("t6", 6, "tcp", 7103, 7000)]
HELPERS = [("hf4", 4, "tcp", 7110, 2121), ("ht4", 4, "udp", 7111, 6969),
           ("hf6", 6, "tcp", 7112, 2121), ("ht6", 6, "udp", 7113, 6969)]
LOAD_PORT = 6000
BAD = re.compile(r"WARNING|BUG|Call Trace|general protection|refcount_t|KASAN|UBSAN|"
                 r"list_(add|del) corruption|Oops|RIP:|lockdep|use-after-free|stack-protector")

# ------------------------------------------------------------- nft text

def key(f, i):
    a = "ip" if f == 4 else "ip6"
    return (f"ct original {a} saddr . ct original {a} daddr . "
            f"ct original proto-src . ct original proto-dst . {i}")

def styp(f):
    a = "ipv4_addr" if f == 4 else "ipv6_addr"
    return f"{a} . {a} . inet_service . inet_service . iface_index"

def evsets():
    """(name, slot, family, protocol, direction) of every evidence set."""
    for n in range(len(DEVS)):
        for f in (4, 6):
            for p in ("tcp", "udp"):
                for d in ("o", "r"):
                    yield f"ofl_{d}_{n}_{f}{p}", n, f, p, d

def admissible(i, o):
    return ((i in DOWN and o in UP) or (i in UP and o in DOWN)
            or (i in DOWN and o in DOWN))

def q(s):
    return '"' + s + '"'

def offload_chains(addcount=False):
    """[(name, base-chain header or None, [rules])], shape (S) as D2 states it."""
    C = []
    vm = ", ".join(q(d) + " : jump ofl_a_" + str(n) for n, d in enumerate(DEVS))
    C.append(("ofl_admit", f"type filter hook forward priority {PRIO}; policy accept;",
              ["ct state established ct direction original meta l4proto { tcp, udp } "
               f"ct zone 0 iifname vmap {{ {vm} }}"]))
    for i, di in enumerate(DEVS):
        pairs = [(o, do) for o, do in enumerate(DEVS) if o != i and admissible(di, do)]
        disp = ", ".join(q(do) + f" : jump ofl_a_{i}_{o}" for o, do in pairs)
        C.append((f"ofl_a_{i}", None, [f"oifname vmap {{ {disp} }}"] if pairs else []))
        for o, do in pairs:
            mk = (f"ct mark & {MASK:#010x} {{ {PATHV:#010x} }}" if (di in UP or do in UP)
                  else f"ct mark & {MASK:#010x} == 0x00000000")
            rules = []
            for f in (4, 6):
                for p in ("tcp", "udp"):
                    rules.append(f"meta l4proto {p} {mk} {key(f, 'oif')} @ofl_o_{i}_{f}{p} "
                                 f"{key(f, 'iif')} @ofl_r_{o}_{f}{p} jump ofl_add")
            C.append((f"ofl_a_{i}_{o}", None, rules))
    add = []
    if addcount:  # case 3 only: per-flow counters of packets that reached flow add
        for _, _, p, sp, _ in PROBES + HELPERS:
            add.append(f"meta l4proto {p} th sport {sp} counter")
    add.append("flow add @ofl_ft")
    C.append(("ofl_add", None, add))
    ends = ", ".join(q(d) for d in DEVS)
    evm = ", ".join(q(d) + " : jump ofl_e_" + str(n) for n, d in enumerate(DEVS))
    C.append(("ofl_evidence", f"type filter hook postrouting priority {PRIO}; policy accept;",
              [f"ct state established meta l4proto {{ tcp, udp }} oifname {{ {ends} }} "
               f"ct mark & {MASK:#010x} {{ 0x00000000, {PATHV:#010x} }} iifname vmap {{ {evm} }}"]))
    for n in range(len(DEVS)):
        C.append((f"ofl_e_{n}", None,
                  [f"meta nfproto ipv{f} meta l4proto {p} ct direction "
                   f"{'original' if d == 'o' else 'reply'} jump ofl_e_{n}_{f}{p}{d}"
                   for s, m, f, p, d in evsets() if m == n]))
        for s, m, f, p, d in evsets():
            if m == n:
                C.append((f"ofl_e_{n}_{f}{p}{d}", None,
                          # meta l4proto: nft 1.0.6 needs the protocol context in the
                          # same rule to type ct original proto-src/proto-dst
                          [f"meta l4proto {p} update @{s} {{ {key(f, 'oif')} }} return",
                           f'counter name "ofl_f_{d}_{n}_{f}{p}"']))
    return C

def offload_objects(addcount=False, keepsets=False, prio=PRIO):
    L = [f"  flowtable ofl_ft {{ hook ingress priority {prio}; devices = {{ {', '.join(DEVS)} }}; counter; }}"]
    if not keepsets:
        for s, n, f, p, d in evsets():
            L.append(f"  set {s} {{ type {styp(f)}; flags dynamic,timeout; timeout 30s; size 16384; }}")
    for name, hdr, rules in offload_chains(addcount):
        L.append(f"  chain {name} {{")
        if hdr:
            L.append("    " + hdr)
        L += ["    " + r for r in rules]
        L.append("  }")
    return L

def rest_objects():
    """The rest of PolyWAN's table: what Retire must keep."""
    L = ["  set ks_local4 { type ipv4_addr; flags interval; elements = { 10.10.1.0/24, 192.168.77.0/24 }; }",
         "  set ks_local6 { type ipv6_addr; flags interval; elements = { fd10:1::/64 }; }",
         "  chain mark_pre {",
         "    type filter hook prerouting priority -150; policy accept;",
         f'    ct state new iifname "dn0" ct mark set {PATHV:#010x}',
         "  }",
         "  chain ks_forward {",
         "    type filter hook forward priority 0; policy accept;",
         '    iifname "dn0" meta nfproto ipv4 ip saddr != @ks_local4 counter drop',
         '    iifname "dn0" meta nfproto ipv6 ip6 saddr != @ks_local6 counter drop',
         "  }"]
    for s, n, f, p, d in evsets():  # failure counters stay outside Retire (Fable F14)
        L.append(f"  counter ofl_f_{d}_{n}_{f}{p} {{ }}")
    return L

def table_text(addcount=False, offload=True):
    L = ["table inet polywan {"] + rest_objects()
    if offload:
        L += offload_objects(addcount)
    return "\n".join(L + ["}"]) + "\n"

def retire_text(addcount=False, keepsets=False, extra=""):
    """D4: flush and delete every offload chain, delete every evidence set and
    the flowtable, then create them again, in one transaction."""
    names = [c[0] for c in offload_chains(addcount)]
    L = [f"flush chain inet polywan {c}" for c in names]
    L += [f"delete chain inet polywan {c}" for c in names]
    if not keepsets:
        L += [f"delete set inet polywan {s[0]}" for s in evsets()]
    L += ["delete flowtable inet polywan ofl_ft", "table inet polywan {"]
    L += offload_objects(addcount, keepsets) + ["}"]
    if extra:
        L.append(extra)
    return "\n".join(L) + "\n"

REMOVAL = ("flush chain inet polywan ofl_admit\n"
           "flush chain inet polywan ofl_add\n"
           "flush chain inet polywan ofl_evidence\n"
           "delete flowtable inet polywan ofl_ft\n")

FOREIGN = ("table inet foreign {\n  chain filt {\n"
           "    type filter hook forward priority 0; policy accept;\n  }\n}\n")
FOREIGN_DROP = "add rule inet foreign filt ct direction reply meta l4proto { tcp, udp } th sport 7000 counter drop"
FOREIGN_UNDROP = "flush chain inet foreign filt"

def sentinel_text():
    L = []
    for s, n, f, p, d in evsets():
        v = "192.0.2.1 . 192.0.2.2 . 1 . 2" if f == 4 else "2001:db8::1 . 2001:db8::2 . 1 . 2"
        L.append(f'add element inet polywan {s} {{ {v} . "up0" }}')
    return "\n".join(L) + "\n"

def has_sentinel(elems):
    t = json.dumps(elems)
    return "192.0.2.1" in t or "2001:db8::1" in t

# ------------------------------------------------------------- helpers

LOG = None
COUNTS = {"PASS": 0, "FAIL": 0}

def log(msg):
    line = time.strftime("%H:%M:%S ") + msg
    print(line, flush=True)
    if LOG:
        LOG.write(line + "\n"); LOG.flush()

def check(name, ok, detail=""):
    tag = "PASS" if ok else "FAIL"
    COUNTS[tag] += 1
    log(f"{tag} {name}" + (f" -- {detail}" if detail else ""))
    return ok

def obs(msg):
    log("OBS " + msg)

def sh(*cmd, inp=None, check_rc=False, timeout=60):
    r = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout)
    if check_rc and r.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={r.returncode} {r.stderr.strip()}")
    return r

def nsx(ns, *cmd, **kw):
    return sh("ip", "netns", "exec", ns, *cmd, **kw)

def nft(text):
    """nft -f - in the router namespace (the driver lives there): (rc, stderr, seconds)."""
    t0 = time.monotonic()
    r = sh("nft", "-f", "-", inp=text)
    return r.returncode, r.stderr.strip(), time.monotonic() - t0

def nftj(*args):
    r = sh("nft", "-j", *args)
    if r.returncode != 0:
        return None
    return json.loads(r.stdout)["nftables"]

def snapshot():
    """The table as comparable objects: {key: canonical json}, the key order,
    and the evidence sets' elements. Handles, counter values and set elements
    are dropped (FR-REC-6's comparison excludes the evidence contents)."""
    data = nftj("list", "table", "inet", "polywan")
    if data is None:
        return None
    objs, order, elems, idx = {}, [], {}, {}
    def strip(x):
        if isinstance(x, dict):
            if "counter" in x and isinstance(x["counter"], dict):
                return {"counter": "anon"}
            return {k: strip(v) for k, v in x.items() if k not in ("handle",)}
        if isinstance(x, list):
            return [strip(v) for v in x]
        return x
    for item in data:
        (kind, body), = item.items()
        if kind in ("metainfo", "table"):
            continue
        body = dict(body)
        body.pop("handle", None)
        if kind == "set":
            elems[body["name"]] = body.pop("elem", [])
            body.pop("count", None)
            k = ("set", body["name"])
        elif kind == "counter":
            body.pop("packets", None); body.pop("bytes", None)
            k = ("counter", body["name"])
        elif kind == "rule":
            c = body["chain"]; idx[c] = idx.get(c, 0) + 1
            k = ("rule", c, idx[c])
        else:
            k = (kind, body.get("name"))
        objs[k] = json.dumps(strip(body), sort_keys=True)
        order.append(k)
    return objs, order, elems

def is_offload(k):
    """Objects Retire replaces: offload chains, their rules, evidence sets, the flowtable."""
    name = k[1]
    return name.startswith("ofl_") and not (k[0] == "counter")

def ev_count(elems):
    return sum(len(v) for s, v in elems.items() if s.startswith("ofl_"))

def ct_lines(f, p, sport, dport):
    r = sh("conntrack", "-L", "-f", f"ipv{f}", "-p", p, "--sport", str(sport), "--dport", str(dport), "-o", "id")
    return [l for l in r.stdout.splitlines() if "sport=" in l]

def offloaded(probe):
    _, f, p, sp, dp = probe
    return any("[OFFLOAD]" in l for l in ct_lines(f, p, sp, dp))

def ct_ids():
    """{probe: conntrack ids of its original-direction entries}: the probes
    must keep the same entry through a case, or a check could pass on a
    replacement entry (a new entry is not established until a reply passes)."""
    out = {}
    for pr in PROBES:
        out[pr[0]] = sorted(m for l in ct_lines(*pr[1:]) for m in re.findall(r"id=(\d+)", l))
    return out

def wait_for(pred, timeout, step=0.02):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if pred():
            return time.monotonic() - t0
        time.sleep(step)
    return None

def rule_counters(fam, table, chain):
    """[(rule text summary, packets)] of anonymous counters in a chain."""
    data = nftj("list", "chain", fam, table, chain) or []
    out = []
    for item in data:
        r = item.get("rule")
        if not r:
            continue
        pk = None
        for e in r["expr"]:
            if "counter" in e and isinstance(e["counter"], dict):
                pk = e["counter"]["packets"]
        out.append((json.dumps(r["expr"])[:120], pk))
    return out

def read_stats(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}

def dmesg_lines():
    return sh("dmesg").stdout.splitlines()

def dmesg_check(name, n0):
    new = dmesg_lines()[n0:]
    bad = [l for l in new if BAD.search(l)]
    check(f"{name}: no kernel warning in dmesg", not bad,
          f"{len(new)} new lines" + (": " + " | ".join(bad[:5]) if bad else ""))

# ------------------------------------------------------------- topology

def setns(path):
    libc = ctypes.CDLL(None, use_errno=True)
    fd = os.open(path, os.O_RDONLY)
    if libc.setns(fd, 0x40000000) != 0:  # CLONE_NEWNET
        raise OSError(ctypes.get_errno(), "setns " + path)
    os.close(fd)

PROCS = []

def spawn(ns, *args, out=None):
    fh = open(out, "a") if out else subprocess.DEVNULL
    p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, HERE, *args],
                         stdout=fh, stderr=fh, start_new_session=True)
    PROCS.append(p)
    return p

def stop(p):
    if p in PROCS:
        PROCS.remove(p)
    if p.poll() is None:
        try:
            os.killpg(p.pid, 15)
        except ProcessLookupError:
            pass
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, 9)

def teardown():
    for p in list(PROCS):
        stop(p)
    for ns in (NS_R, NS_C, NS_S):
        sh("ip", "netns", "del", ns)

def setup():
    teardown()
    for m in ("nf_conntrack", "nf_flow_table", "nf_flow_table_inet", "nf_conntrack_ftp", "nf_conntrack_tftp"):
        sh("modprobe", m)
    for ns in (NS_R, NS_C, NS_S):
        sh("ip", "netns", "add", ns, check_rc=True)
        nsx(ns, "ip", "link", "set", "lo", "up", check_rc=True)
        nsx(ns, "sysctl", "-qw", "net.ipv6.conf.all.accept_dad=0", "net.ipv6.conf.default.accept_dad=0")
    sh("ip", "link", "add", "dn0", "netns", NS_R, "type", "veth", "peer", "name", "c0", "netns", NS_C, check_rc=True)
    sh("ip", "link", "add", "up0", "netns", NS_R, "type", "veth", "peer", "name", "s0", "netns", NS_S, check_rc=True)
    for ns, dev, a4, a6 in ((NS_R, "dn0", "10.10.1.1/24", "fd10:1::1/64"), (NS_R, "up0", "10.10.2.1/24", "fd10:2::1/64"),
                            (NS_C, "c0", C4 + "/24", C6 + "/64"), (NS_S, "s0", S4 + "/24", S6 + "/64")):
        nsx(ns, "ip", "addr", "add", a4, "dev", dev, check_rc=True)
        nsx(ns, "ip", "-6", "addr", "add", a6, "dev", dev, "nodad", check_rc=True)
        nsx(ns, "ip", "link", "set", dev, "up", check_rc=True)
    nsx(NS_C, "ip", "route", "add", "default", "via", "10.10.1.1", check_rc=True)
    nsx(NS_C, "ip", "-6", "route", "add", "default", "via", "fd10:1::1", check_rc=True)
    nsx(NS_S, "ip", "route", "add", "default", "via", "10.10.2.1", check_rc=True)
    nsx(NS_S, "ip", "-6", "route", "add", "default", "via", "fd10:2::1", check_rc=True)
    nsx(NS_R, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", check_rc=True)
    # Conntrack timeouts stay at their defaults. A first version shortened
    # them; on 6.1 a UDP stream timeout below the flowtable's UDP timeout
    # makes flow_offload_fixup_ct expire the entry at every teardown, so a
    # retirement destroyed the probes' entries (README, harness notes).
    nsx(NS_C, "sysctl", "-qw", "net.ipv4.ip_local_port_range=20000 60999", "net.ipv4.tcp_tw_reuse=1", check_rc=True)
    os.makedirs(RUNDIR, exist_ok=True)
    # neighbours resolved before any timing
    nsx(NS_C, "ping", "-c1", "-W2", S4); nsx(NS_C, "ping", "-6", "-c1", "-W2", S6)

def install(addcount=False, offload=True):
    sh("nft", "delete", "table", "inet", "polywan")
    sh("nft", "delete", "table", "inet", "foreign")
    rc, err, _ = nft(table_text(addcount, offload))
    if rc != 0:
        raise RuntimeError("table install failed: " + err)
    rc, err, _ = nft(FOREIGN)
    if rc != 0:
        raise RuntimeError("foreign install failed: " + err)

# ------------------------------------------------------------- case 1

def case1(out, iters, controls):
    log(f"== case1: Retire under concurrent evidence insertion, {iters} transactions, {controls} control rounds")
    install()
    sh("nft", "delete", "table", "inet", "kgtest")
    rc, err, _ = nft(slowpath_table())
    base = snapshot()
    rest0 = {k: v for k, v in base[0].items() if not is_offload(k)}
    off0 = {k: v for k, v in base[0].items() if is_offload(k)}
    obs(f"table: {len(rest0)} kept objects, {len(off0)} offload objects (rules included), "
        f"retire text {len(retire_text())} bytes")
    srv = spawn(NS_S, "server", out=f"{out}/server.log")
    time.sleep(0.5)
    load = spawn(NS_C, "load", f"{RUNDIR}/load.json", out=f"{out}/load.log")
    prb = spawn(NS_C, "probes", "main", f"{RUNDIR}/probes.json", out=f"{out}/probes.log")
    time.sleep(5)
    n0 = len(dmesg_lines())
    snap = snapshot()
    obs(f"evidence elements with the load running, before the first retirement: {ev_count(snap[2])}")
    t = wait_for(lambda: all(offloaded(p) for p in PROBES), 10)
    if not check("case1 setup: every probe accelerated before the first round", t is not None):
        return
    ids0 = ct_ids()
    obs(f"probe conntrack ids at the start: {ids0}")
    # Controls: the same retirement keeping the sets must let the probes be
    # admitted again despite the drop (the detector works), and keep the sentinels
    for c in range(controls):
        rc, err, _ = nft(sentinel_text())
        s = snapshot()
        check(f"control {c}: sentinels present before", all(has_sentinel(s[2][x[0]]) for x in evsets()))
        k0 = slow_packets()
        rc, err, dt = nft(retire_text(keepsets=True, extra=FOREIGN_DROP))
        check(f"control {c}: transaction (sets kept) succeeds", rc == 0, err)
        s = snapshot()
        check(f"control {c}: sentinels survive when the sets are kept",
              all(has_sentinel(s[2][x[0]]) for x in evsets()))
        # Re-admission is faster than conntrack polling, so leaving the fast
        # path is shown by the per-flow forward counters (test table kgtest,
        # counters only) growing after the commit, and the return to it by
        # those counters standing still with OFFLOAD set
        time.sleep(0.3)
        back = wait_for(lambda: all(offloaded(p) for p in PROBES), 5)
        k1 = slow_packets(); time.sleep(0.5); k2 = slow_packets()
        check(f"control {c}: probes left the fast path, then were re-admitted despite the drop (evidence kept)",
              back is not None and k1 - k0 > 0 and k2 - k1 <= 2 and all(offloaded(p) for p in PROBES),
              f"probe packets on the slow path after the commit {k1 - k0}, then +{k2 - k1} in 0.5 s; "
              f"all accelerated after {back} s")
        rc, err, _ = nft(FOREIGN_UNDROP)
        wait_for(lambda: all(offloaded(p) for p in PROBES), 8)
    # Test rounds: A adds the drop, B removes it; every transaction is a full Retire
    stats = {"rc_fail": 0, "rest_diff": 0, "off_diff": 0, "order_diff": 0, "sentinel": 0,
             "not_cleared": 0, "readmitted": 0, "drop_ineffective": 0, "not_back": 0,
             "foreign_wrong": 0, "invalid": 0, "entry_replaced": 0}
    durs, clear_t, back_t, ev_after = [], [], [], []
    errs = []
    for i in range(iters):
        phase = "A" if i % 2 == 0 else "B"
        if phase == "A" and not all(offloaded(p) for p in PROBES):
            if wait_for(lambda: all(offloaded(p) for p in PROBES), 8) is None:
                stats["invalid"] += 1
                log(f"round {i}: probes not all accelerated before A, round invalid")
                nft(FOREIGN_UNDROP)
                continue
        nft(sentinel_text())
        if i < 4:
            s = snapshot()
            check(f"round {i}: sentinels present before", all(has_sentinel(s[2][x[0]]) for x in evsets()))
        rc, err, dt = nft(retire_text(extra=FOREIGN_DROP if phase == "A" else FOREIGN_UNDROP))
        s = snapshot()
        durs.append(dt)
        if rc != 0:
            stats["rc_fail"] += 1; errs.append(f"round {i}: {err}")
            log(f"FAILDETAIL round {i} rc={rc}: {err}")
            continue
        rest = {k: v for k, v in s[0].items() if not is_offload(k)}
        off = {k: v for k, v in s[0].items() if is_offload(k)}
        if rest != rest0:
            stats["rest_diff"] += 1
            log(f"FAILDETAIL round {i}: kept objects differ: {sorted(set(rest.items()) ^ set(rest0.items()))[:3]}")
        if off != off0:
            stats["off_diff"] += 1
            log(f"FAILDETAIL round {i}: offload structure differs: {sorted(set(off.items()) ^ set(off0.items()))[:3]}")
        if s[1] != base[1]:
            stats["order_diff"] += 1
        if any(has_sentinel(s[2][x[0]]) for x in evsets()):
            stats["sentinel"] += 1
            log(f"FAILDETAIL round {i}: a sentinel element survived")
        ev_after.append(ev_count(s[2]))
        fr = rule_counters("inet", "foreign", "filt")
        if (phase == "A") != (len(fr) == 1):
            stats["foreign_wrong"] += 1
        if phase == "A":
            c = wait_for(lambda: not any(offloaded(p) for p in PROBES), 3, 0.005)
            if c is None:
                stats["not_cleared"] += 1; log(f"FAILDETAIL round {i}: a probe kept OFFLOAD 3 s after the commit")
                continue
            clear_t.append(c)
            re_adm = False
            for _ in range(8):
                time.sleep(0.05)
                if any(offloaded(p) for p in PROBES):
                    re_adm = True
            if re_adm:
                stats["readmitted"] += 1
                log(f"FAILDETAIL round {i}: a probe was re-admitted after the commit: "
                    + "; ".join(l for p in PROBES for l in ct_lines(*p[1:])))
            if drop_packets() <= 0:
                stats["drop_ineffective"] += 1
            if ct_ids() != ids0:
                stats["entry_replaced"] += 1
                log(f"FAILDETAIL round {i}: a probe's conntrack entry changed: {ct_ids()} (start {ids0})")
                ids0 = ct_ids()
        else:
            b = wait_for(lambda: all(offloaded(p) for p in PROBES), 8)
            if b is None:
                stats["not_back"] += 1; log(f"round {i}: probes not re-admitted within 8 s after B")
            else:
                back_t.append(b)
        if i % 50 == 49:
            ls = read_stats(f"{RUNDIR}/load.json")
            log(f"progress {i + 1}/{iters}: {stats}; load {ls}")
    ls = read_stats(f"{RUNDIR}/load.json")
    durs.sort(); clear_t.sort(); back_t.sort(); ev_after.sort()
    med = lambda v: v[len(v) // 2] if v else None
    obs(f"transaction time median {med(durs):.4f} s, max {durs[-1]:.4f} s; probes left the fast path "
        f"median {med(clear_t)} s max {clear_t[-1] if clear_t else None}; re-admitted (B) median {med(back_t)} "
        f"max {back_t[-1] if back_t else None}")
    obs(f"evidence elements in the listing right after each commit: min {ev_after[0] if ev_after else None} "
        f"median {med(ev_after)} max {ev_after[-1] if ev_after else None} (inserted between the commit and the listing)")
    obs(f"load at the end: {ls}")
    obs(f"listing order changed after Retire in {stats['order_diff']} of {len(durs)} transactions")
    n = len(durs)
    check(f"case1: every Retire transaction succeeds ({n} run)", stats["rc_fail"] == 0, "; ".join(errs[:3]))
    check("case1: kept objects (mark chain, kill-switch chain, named sets and elements, failure counters) unchanged",
          stats["rest_diff"] == 0, str(stats["rest_diff"]))
    check("case1: offload objects re-created with the same structure", stats["off_diff"] == 0, str(stats["off_diff"]))
    check("case1: every evidence set replaced (no sentinel element survives)", stats["sentinel"] == 0, str(stats["sentinel"]))
    check("case1: accelerated probes return to the slow path after every A commit", stats["not_cleared"] == 0, str(stats["not_cleared"]))
    check("case1: no probe re-admitted while the foreign drop holds (pre-commit evidence gone)", stats["readmitted"] == 0, str(stats["readmitted"]))
    check("case1: the foreign drop in effect after every A commit (its counter grows)", stats["drop_ineffective"] == 0, str(stats["drop_ineffective"]))
    check("case1: the foreign chain holds exactly what each transaction left", stats["foreign_wrong"] == 0, str(stats["foreign_wrong"]))
    check("case1: probes re-admitted after every B commit", stats["not_back"] == 0, str(stats["not_back"]))
    check("case1: no invalid round (probes accelerated before each A)", stats["invalid"] == 0, str(stats["invalid"]))
    check("case1: every A round observed the probes' original conntrack entries (none replaced)",
          stats["entry_replaced"] == 0 and ct_ids() == ids0, str(stats["entry_replaced"]))
    check("case1: the load kept running (short connections succeeded)", ls.get("tcp_ok", 0) > 0 and ls.get("udp_ok", 0) > 0, str(ls))
    stop(prb); stop(load)
    # Quiescent: with no traffic, a retirement leaves every evidence set empty
    time.sleep(1)
    nft(sentinel_text())
    rc, err, _ = nft(retire_text(extra=FOREIGN_UNDROP))
    s = snapshot()
    check("case1 quiescent: Retire with no traffic leaves every evidence set empty",
          rc == 0 and ev_count(s[2]) == 0, f"rc={rc} elements={ev_count(s[2])} {err}")
    stop(srv)
    dmesg_check("case1", n0)
    with open(f"{out}/case1.json", "w") as fh:
        json.dump({"stats": stats, "durations": durs, "clear": clear_t, "back": back_t, "ev_after": ev_after, "load": ls}, fh)

def slow_packets():
    return sum(v or 0 for sp, v in counters_by_port("inet", "kgtest", "filt").items()
               if sp in {x[3] for x in PROBES})

def drop_packets():
    fr = rule_counters("inet", "foreign", "filt")
    return sum(pk or 0 for _, pk in fr)

# ------------------------------------------------------------- case 2

def chain_summary(s):
    """Per offload chain: rule count and the objects its rules reference."""
    out = {}
    for k, v in s[0].items():
        if k[0] == "chain" and k[1].startswith("ofl_"):
            out.setdefault(k[1], [0, set()])
    for k, v in s[0].items():
        if k[0] == "rule" and k[1].startswith("ofl_"):
            e = out.setdefault(k[1], [0, set()])
            e[0] += 1
            for m in re.findall(r'"target": "([a-z0-9_]+)"', v):
                e[1].add("jump " + m)
            for m in re.findall(r'"@([a-z0-9_]+)"', v):
                e[1].add("@" + m)
            for m in re.findall(r'"set": "@([a-z0-9_]+)"', v):
                e[1].add("@" + m)
    return out

def case2(out):
    log("== case2: the four-statement prepared removal")
    install()
    srv = spawn(NS_S, "server", out=f"{out}/server.log")
    time.sleep(0.5)
    load = spawn(NS_C, "load", f"{RUNDIR}/load.json", out=f"{out}/load.log")
    prb = spawn(NS_C, "probes", "main", f"{RUNDIR}/probes.json", out=f"{out}/probes.log")
    time.sleep(4)
    n0 = len(dmesg_lines())
    t = wait_for(lambda: all(offloaded(p) for p in PROBES), 10)
    check("case2a setup: every probe accelerated before the removal", t is not None)
    before = snapshot()
    nb = sum(1 for p in PROBES if offloaded(p))
    rc, err, dt = nft(REMOVAL)
    s = snapshot()
    check("case2a: removal on a table with offload objects and live traffic succeeds", rc == 0, f"rc={rc} {err} ({dt:.3f} s)")
    check("case2a: flowtable gone", not any(k[0] == "flowtable" for k in s[0]),
          str(sh("nft", "list", "flowtables").stdout.strip()))
    cs = chain_summary(s)
    check("case2a: ofl_admit, ofl_add, ofl_evidence have no rules",
          all(cs[c][0] == 0 for c in ("ofl_admit", "ofl_add", "ofl_evidence")),
          str({c: cs[c][0] for c in ("ofl_admit", "ofl_add", "ofl_evidence")}))
    left = {c: (v[0], sorted(v[1])) for c, v in sorted(cs.items()) if v[0]}
    obs("case2a: chains left with rules (unreachable: no rule jumps into ofl_a_*/ofl_e_*): " + json.dumps(left))
    refs_in = [c for c, v in cs.items() for r in v[1] if r in ("jump ofl_a_0", "jump ofl_a_1", "jump ofl_e_0", "jump ofl_e_1")
               and c not in ("ofl_admit", "ofl_evidence")]
    check("case2a: nothing outside the flushed base chains jumps into the per-slot chains (inert)", not refs_in, str(refs_in))
    rest_b = {k: v for k, v in before[0].items() if not is_offload(k)}
    rest_a = {k: v for k, v in s[0].items() if not is_offload(k)}
    check("case2a: the rest of the table unchanged", rest_a == rest_b)
    ev0 = ev_count(s[2])
    c = wait_for(lambda: not any(offloaded(p) for p in PROBES), 3, 0.005)
    check("case2a: accelerated probes back on the slow path", c is not None, f"after {c} s ({nb} accelerated before)")
    p0 = read_stats(f"{RUNDIR}/probes.json"); l0 = read_stats(f"{RUNDIR}/load.json")
    # a new UDP connection after the removal: no evidence may be recorded for it
    nsx(NS_C, sys.executable, HERE, "oneflow", "4", "udp", "7300", "7000")
    readm = 0
    for _ in range(20):
        time.sleep(0.1)
        readm += any(offloaded(p) for p in PROBES)
    s2 = snapshot()
    ev2 = ev_count(s2[2])
    newev = [x[0] for x in evsets() if ev_has(s2[2], x[0], 7300)]
    p1 = read_stats(f"{RUNDIR}/probes.json"); l1 = read_stats(f"{RUNDIR}/load.json")
    check("case2a: no admission afterwards (no probe accelerated again over 2 s)", readm == 0, str(readm))
    check("case2a: no evidence recorded afterwards (count does not grow, no element for a new flow)",
          ev2 <= ev0 and not newev, f"elements {ev0} -> {ev2}, new-flow elements {len(newev)}")
    grow = {n: p1.get(n, {}).get("recv", 0) - p0.get(n, {}).get("recv", 0) for n, *_ in PROBES}
    check("case2a: traffic keeps flowing (every probe receives replies, short connections succeed)",
          all(v > 50 for v in grow.values()) and l1.get("tcp_ok", 0) > l0.get("tcp_ok", 0) and l1.get("udp_ok", 0) > l0.get("udp_ok", 0),
          f"probe replies in 2 s {grow}, tcp_ok +{l1.get('tcp_ok', 0) - l0.get('tcp_ok', 0)}, udp_ok +{l1.get('udp_ok', 0) - l0.get('udp_ok', 0)}")
    # a2: the same removal again (flowtable absent, chains present)
    rc, err, _ = nft(REMOVAL)
    s3 = snapshot()
    obs(f"case2a2: the removal run again: rc={rc}; stderr: {err!r}")
    check("case2a2: a second removal fails as a whole and changes nothing (why remove-offload checks the flowtable first)",
          rc != 0 and s3[0] == s2[0], f"rc={rc}")
    stop(prb); stop(load); stop(srv)
    # b: table without offload objects
    install(offload=False)
    sb = snapshot()
    rc, err, _ = nft(REMOVAL)
    sb2 = snapshot()
    obs(f"case2b: the removal on inet polywan without offload objects: rc={rc}; stderr: {err!r}")
    check("case2b: fails as a whole (ENOENT) and leaves the table unchanged", rc != 0 and sb2[0] == sb[0]
          and "No such file or directory" in err, f"rc={rc}")
    # c: no table
    sh("nft", "delete", "table", "inet", "polywan")
    rc, err, _ = nft(REMOVAL)
    obs(f"case2c: the removal with no table inet polywan: rc={rc}; stderr: {err!r}")
    check("case2c: fails (ENOENT) and creates nothing", rc != 0 and snapshot() is None
          and "No such file or directory" in err, f"rc={rc}")
    # the JSON listing of flowtables that remove-offload reads (F8)
    install()
    r1 = sh("nft", "-j", "list", "flowtables")
    nft(REMOVAL)
    r2 = sh("nft", "-j", "list", "flowtables")
    r3 = sh("nft", "list", "flowtable", "inet", "polywan", "ofl_ft")
    obs(f"case2: nft -j list flowtables with the flowtable: rc={r1.returncode} {r1.stdout.strip()[:300]}")
    obs(f"case2: after the removal: rc={r2.returncode} {r2.stdout.strip()[:300]}; "
        f"nft list flowtable inet polywan ofl_ft: rc={r3.returncode} {r3.stderr.strip()!r}")
    dmesg_check("case2", n0)

# ------------------------------------------------------------- case 3

HELPER_TABLE = """table inet kghelp {
  ct helper ftp-std { type "ftp" protocol tcp; }
  ct helper tftp-std { type "tftp" protocol udp; }
  chain pre {
    type filter hook prerouting priority 0; policy accept;
    ct state new tcp dport 2121 ct helper set "ftp-std"
    ct state new udp dport 6969 ct helper set "tftp-std"
  }
}
"""

def slowpath_table():
    L = ["table inet kgtest {", "  chain filt {", "    type filter hook forward priority 0; policy accept;"]
    for n, f, p, sp, dp in PROBES + HELPERS:
        L.append(f"    meta l4proto {p} th sport {sp} counter")
    L += ["  }", "}"]
    return "\n".join(L) + "\n"

def counters_by_port(fam, table, chain):
    """{sport: packets} from rules of the form 'meta l4proto P th sport N counter'."""
    out = {}
    for item in nftj("list", "chain", fam, table, chain) or []:
        r = item.get("rule")
        if not r:
            continue
        sp, pk = None, None
        for e in r["expr"]:
            m = e.get("match")
            if m and isinstance(m.get("left"), dict) and "payload" in m["left"] and m["left"]["payload"].get("field") == "sport":
                sp = m["right"]
            if "counter" in e and isinstance(e["counter"], dict):
                pk = e["counter"]["packets"]
        if sp is not None:
            out[sp] = pk
    return out

def ev_has(elems, setname, sport):
    for e in elems.get(setname, []):
        t = json.dumps(e)
        if re.search(r"[\[,] ?%d[,\]]" % sport, t):
            return True
    return False

def case3(out):
    log("== case3: helper refusal")
    install(addcount=True)
    sh("nft", "delete", "table", "inet", "kghelp"); sh("nft", "delete", "table", "inet", "kgtest")
    rc, err, _ = nft(HELPER_TABLE)
    check("case3 setup: ct helper objects (ftp, tftp) accepted", rc == 0, err)
    rc, err, _ = nft(slowpath_table())
    n0 = len(dmesg_lines())
    srv = spawn(NS_S, "server", out=f"{out}/server.log")
    time.sleep(0.5)
    prb = spawn(NS_C, "probes", "all", f"{RUNDIR}/probes.json", out=f"{out}/probes.log")
    t = wait_for(lambda: all(offloaded(p) for p in PROBES), 10)
    check("case3: plain connections on the same path are accelerated", t is not None, f"after {t} s")
    time.sleep(2)
    a0 = counters_by_port("inet", "polywan", "ofl_add"); w0 = counters_by_port("inet", "kgtest", "filt")
    time.sleep(3)
    a1 = counters_by_port("inet", "polywan", "ofl_add"); w1 = counters_by_port("inet", "kgtest", "filt")
    s = snapshot()
    for h in HELPERS:
        n, f, p, sp, dp = h
        lines = ct_lines(f, p, sp, dp)
        hl = " ".join(lines)
        helper = re.search(r"helper=(\S+)", hl)
        ev_o = ev_has(s[2], f"ofl_o_0_{f}{p}", sp)
        ev_r = ev_has(s[2], f"ofl_r_1_{f}{p}", sp)
        da, dw = (a1.get(sp) or 0) - (a0.get(sp) or 0), (w1.get(sp) or 0) - (w0.get(sp) or 0)
        check(f"case3 {n} ({p} v{f} to {dp}): helper attached, both evidences present, packets reach flow add, never offloaded",
              helper is not None and ev_o and ev_r and da > 100 and "[OFFLOAD]" not in hl and dw > 100,
              f"helper={helper.group(1) if helper else None} evidence o/r={ev_o}/{ev_r} "
              f"reached flow add +{da} in 3 s, slow path +{dw}; ct: {hl[:220]}")
    for pr in PROBES:
        n, f, p, sp, dp = pr
        da, dw = (a1.get(sp) or 0) - (a0.get(sp) or 0), (w1.get(sp) or 0) - (w0.get(sp) or 0)
        check(f"case3 {n} (plain {p} v{f}): accelerated, no longer on the slow path",
              offloaded(pr) and dw <= 2 and da <= 2, f"slow path +{dw}, flow add +{da} in 3 s")
    stop(prb); stop(srv)
    sh("nft", "delete", "table", "inet", "kghelp"); sh("nft", "delete", "table", "inet", "kgtest")
    dmesg_check("case3", n0)

# ------------------------------------------------------------- case 4

def ingress_table(fam, name, prio):
    L = [f"table {fam} {name} {{", "  chain c {",
         f'    type filter hook ingress device "dn0" priority {prio}; policy accept;']
    for n, f, p, sp, dp in PROBES:
        L.append(f"    meta l4proto {p} th sport {sp} counter")
    L += ["  }", "}"]
    return "\n".join(L) + "\n"

def delta(fn, secs=1.5):
    a = fn(); time.sleep(secs); b = fn()
    return {k: (b.get(k) or 0) - (a.get(k) or 0) for k in b}

def case4(out):
    log("== case4: flowtable at priority i32::MAX on the ingress hook")
    install()
    for t in ("kgtest", "ing0", "ingmax"):
        sh("nft", "delete", "table", "inet", t); sh("nft", "delete", "table", "netdev", t)
    ft = sh("nft", "list", "flowtable", "inet", "polywan", "ofl_ft").stdout
    fj = nftj("list", "flowtable", "inet", "polywan", "ofl_ft") or []
    prio = [x["flowtable"].get("prio") for x in fj if "flowtable" in x]
    obs("case4: listing: " + " ".join(ft.split()))
    check("case4: flowtable at 2147483647 accepted and listed back with that priority", prio == [PRIO], f"json prio {prio}")
    # round trip: the listing loads again
    sh("nft", "list", "table", "inet", "polywan")
    lt = sh("nft", "list", "table", "inet", "polywan").stdout
    sh("nft", "delete", "table", "inet", "polywan")
    rc, err, _ = nft(lt)
    fj2 = nftj("list", "flowtable", "inet", "polywan", "ofl_ft") or []
    check("case4: the table's own listing loads back (round trip) with the same priority",
          rc == 0 and [x["flowtable"].get("prio") for x in fj2 if "flowtable" in x] == [PRIO], err)
    rc, err, _ = nft(slowpath_table())
    n0 = len(dmesg_lines())
    srv = spawn(NS_S, "server", out=f"{out}/server.log")
    time.sleep(0.5)
    prb = spawn(NS_C, "probes", "main", f"{RUNDIR}/probes.json", out=f"{out}/probes.log")
    t = wait_for(lambda: all(offloaded(p) for p in PROBES), 10)
    check("case4: probes accelerated (conntrack OFFLOAD)", t is not None, f"after {t} s")
    time.sleep(1)
    d = delta(lambda: counters_by_port("inet", "kgtest", "filt"))
    check("case4: per-flow forward counters stop increasing (fast path)",
          all(d.get(sp, 0) <= 2 for _, _, _, sp, _ in PROBES), str({sp: d.get(sp) for *_, sp, _ in PROBES}))
    # foreign ingress chains at a lower priority
    for fam in ("netdev", "inet"):
        rc, err, _ = nft(ingress_table(fam, "ing0", 0))
        if rc != 0:
            obs(f"case4: {fam} ingress chain at priority 0 refused: {err}")
            continue
        d = delta(lambda: counters_by_port(fam, "ing0", "c"))
        check(f"case4: a foreign {fam} ingress chain at priority 0 on dn0 sees the accelerated packets",
              all(d.get(sp, 0) > 50 for _, _, _, sp, _ in PROBES) and all(offloaded(p) for p in PROBES), str(d))
        sh("nft", "delete", "table", fam, "ing0")
    # a foreign ingress chain at exactly i32::MAX
    for fam in ("netdev", "inet"):
        rc, err, _ = nft(ingress_table(fam, "ingmax", PRIO))
        obs(f"case4: {fam} ingress chain at {PRIO} on dn0, created after the flowtable: rc={rc} {err}")
        if rc != 0:
            continue
        d1 = delta(lambda: counters_by_port(fam, "ingmax", "c"))
        obs(f"case4: {fam} chain at i32::MAX created after the flowtable, counter deltas over 1.5 s (accelerated probes): {d1}")
        rc, err, _ = nft(retire_text())
        wait_for(lambda: not all(offloaded(p) for p in PROBES), 1, 0.005)
        b = wait_for(lambda: all(offloaded(p) for p in PROBES), 10)
        time.sleep(0.5)
        d2 = delta(lambda: counters_by_port(fam, "ingmax", "c"))
        obs(f"case4: after a Retire (flowtable re-registered after the chain; rc={rc}, probes back after {b} s): {d2}")
        sh("nft", "delete", "table", fam, "ingmax")
        nft(ingress_table(fam, "ingmax", PRIO))
        d3 = delta(lambda: counters_by_port(fam, "ingmax", "c"))
        obs(f"case4: chain re-created after the flowtable again: {d3}")
        sh("nft", "delete", "table", fam, "ingmax")
        order = ("after" if all(v <= 2 for v in d1.values()) else "before") + "/" + \
                ("after" if all(v <= 2 for v in d2.values()) else "before") + "/" + \
                ("after" if all(v <= 2 for v in d3.values()) else "before")
        obs(f"case4: {fam} chain at i32::MAX ran (relative to the flowtable) created-after/after-Retire/re-created: {order}")
    stop(prb); stop(srv)
    sh("nft", "delete", "table", "inet", "kgtest")
    dmesg_check("case4", n0)

# ------------------------------------------------------------- case 5

def ct_rev_lines(f, p, sport, dport):
    """Entries whose ORIGINAL direction is server -> client for this probe."""
    r = sh("conntrack", "-L", "-f", f"ipv{f}", "-p", p, "--sport", str(dport), "--dport", str(sport), "-o", "id")
    return [l for l in r.stdout.splitlines() if "sport=" in l]

def case5(out):
    """What a retirement does to the probes' conntrack entries with the
    default UDP stream timeout and with one at or below the flowtable's UDP
    timeout (flow_offload_fixup_ct: before 6.14 the flowtable timeout is
    always subtracted from the state's timeout at a teardown)."""
    log("== case5: conntrack timeout after a retirement (flow_offload_fixup_ct)")
    install()
    stream0 = sh("sysctl", "-n", "net.netfilter.nf_conntrack_udp_timeout_stream").stdout.strip()
    # flow_offload_fixup_ct subtracts the flowtable timeout from live flows
    # before 6.14 (mainline fdbaf5163331, "netfilter: flowtable: add CLOSING state")
    major, minor = (int(x) for x in re.match(r"(\d+)\.(\d+)", os.uname().release).groups())
    old_fixup = (major, minor) < (6, 14)
    ftudp = sh("sysctl", "-n", "net.netfilter.nf_flowtable_udp_timeout").stdout.strip()
    obs(f"case5: defaults: nf_conntrack_udp_timeout_stream={stream0}, nf_flowtable_udp_timeout={ftudp}")
    n0 = len(dmesg_lines())
    srv = spawn(NS_S, "server", out=f"{out}/server.log")
    time.sleep(0.5)
    prb = spawn(NS_C, "probes", "main", f"{RUNDIR}/probes.json", out=f"{out}/probes.log")
    try:
        for stream in (stream0, "30", "20"):
            sh("sysctl", "-qw", f"net.netfilter.nf_conntrack_udp_timeout_stream={stream}")
            for k in range(5):
                t = wait_for(lambda: all(offloaded(p) for p in PROBES), 10)
                ids = ct_ids()
                rc, err, _ = nft(retire_text())
                time.sleep(1.5)
                ids2 = ct_ids()
                rev = {p[0]: len(ct_rev_lines(*p[1:])) for p in PROBES}
                timeouts = {p[0]: [(l.split()[2] if l.split()[2].isdigit() else "offloaded") for l in ct_lines(*p[1:])]
                            for p in PROBES if p[2] == "udp"}
                changed = [n for n in ids if ids[n] != ids2[n]]
                obs(f"case5 stream={stream} retirement {k}: rc={rc} accelerated before={t is not None}; "
                    f"entries replaced: {changed or 'none'}; reversed entries: {rev}; UDP entry timeouts now {timeouts}")
                udp = sorted(p[0] for p in PROBES if p[2] == "udp")
                expired = old_fixup and int(stream) <= int(ftudp)
                expect = udp if expired else []
                check(f"case5 stream={stream} retirement {k}: "
                      + ("both UDP entries end, TCP kept (kernel before 6.14, stream <= flowtable UDP timeout)" if expired
                         else "every probe keeps its conntrack entry"),
                      rc == 0 and t is not None and sorted(changed) == expect, f"replaced {changed}, reversed {rev}")
                # back to a clean state: drop reversed or replaced entries of the probes
                for p in PROBES:
                    sh("conntrack", "-D", "-f", f"ipv{p[1]}", "-p", p[2], "--sport", str(p[4]), "--dport", str(p[3]))
                time.sleep(0.5)
    finally:
        sh("sysctl", "-qw", f"net.netfilter.nf_conntrack_udp_timeout_stream={stream0}")
        stop(prb); stop(srv)
    dmesg_check("case5", n0)

# ------------------------------------------------------------- traffic roles

def gapflow(sport):
    """A UDP flow to the server that sends every 100 ms while RUNDIR/send
    exists and is silent otherwise (case6)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((C4, int(sport))); s.connect((S4, 7000)); s.setblocking(False)
    while True:
        if os.path.exists(f"{RUNDIR}/send"):
            try:
                s.send(b"g" * 32)
            except OSError:
                pass
        try:
            while s.recv(256):
                pass
        except OSError:
            pass
        time.sleep(0.1)

def case6(out):
    """Night decision 22's margin: after a retirement, kernels before 6.14
    leave an accelerated UDP entry nf_conntrack_udp_timeout_stream minus
    nf_flowtable_udp_timeout seconds; a flow silent longer than that loses
    its entry, a shorter silence keeps it; without a retirement the same
    silences keep it (the flowtable's own 30 s)."""
    log("== case6: a silent UDP flow across a retirement (the remaining lifetime)")
    install()
    major, minor = (int(x) for x in re.match(r"(\d+)\.(\d+)", os.uname().release).groups())
    old_fixup = (major, minor) < (6, 14)
    stream0 = sh("sysctl", "-n", "net.netfilter.nf_conntrack_udp_timeout_stream").stdout.strip()
    ftudp = int(sh("sysctl", "-n", "net.netfilter.nf_flowtable_udp_timeout").stdout.strip())
    n0 = len(dmesg_lines())
    srv = spawn(NS_S, "server", out=f"{out}/server.log")
    time.sleep(0.5)
    sport = 7200
    flag = f"{RUNDIR}/send"
    try:
        for stream, gap, retire in ((45, 10, True), (45, 20, True), (45, 20, False), (120, 60, True), (120, 100, True), (120, 100, False)):
            sport += 1
            sh("sysctl", "-qw", f"net.netfilter.nf_conntrack_udp_timeout_stream={stream}")
            open(flag, "w").close()
            flow = spawn(NS_C, "gapflow", str(sport), out=f"{out}/gapflow.log")
            probe = ("g", 4, "udp", sport, 7000)
            t = wait_for(lambda: offloaded(probe), 15)
            ids = sorted(m for l in ct_lines(4, "udp", sport, 7000) for m in re.findall(r"id=(\d+)", l))
            os.unlink(flag)
            time.sleep(0.3)
            rc = 0
            if retire:
                rc, err, _ = nft(retire_text())
            time.sleep(gap)
            open(flag, "w").close()
            time.sleep(1.5)
            ids2 = sorted(m for l in ct_lines(4, "udp", sport, 7000) for m in re.findall(r"id=(\d+)", l))
            os.unlink(flag)
            stop(flow)
            remaining = max(stream - ftudp, 0)
            ends = retire and old_fixup and gap > remaining
            obs(f"case6 stream={stream} silence={gap}s retirement={retire}: accelerated before={t is not None} rc={rc} "
                f"ids before {ids} after {ids2}; remaining lifetime after a retirement {remaining}s")
            check(f"case6 stream={stream} silence={gap}s retirement={retire}: "
                  + ("the entry ends (silence longer than the remaining lifetime)" if ends else "the entry stays"),
                  t is not None and rc == 0 and bool(ids) and ((ids2 != ids) == ends), f"{ids} -> {ids2}")
            sh("conntrack", "-D", "-f", "ipv4", "-p", "udp", "--sport", str(sport), "--dport", "7000")
    finally:
        sh("sysctl", "-qw", f"net.netfilter.nf_conntrack_udp_timeout_stream={stream0}")
        if os.path.exists(flag):
            os.unlink(flag)
        stop(srv)
    dmesg_check("case6", n0)

def server():
    sel = selectors.DefaultSelector()
    for fam, addr in ((socket.AF_INET, S4), (socket.AF_INET6, S6)):
        for port in (LOAD_PORT, 7000, 2121):
            l = socket.socket(fam, socket.SOCK_STREAM)
            l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if fam == socket.AF_INET6:
                l.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            l.bind((addr, port)); l.listen(4096); l.setblocking(False)
            sel.register(l, selectors.EVENT_READ, "acc")
        for port in (LOAD_PORT, 7000, 6969):
            u = socket.socket(fam, socket.SOCK_DGRAM)
            if fam == socket.AF_INET6:
                u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            u.bind((addr, port)); u.setblocking(False)
            sel.register(u, selectors.EVENT_READ, "udp")
    while True:
        for k, _ in sel.select():
            s = k.fileobj
            if k.data == "acc":
                try:
                    c, _ = s.accept()
                    c.setblocking(False)
                    sel.register(c, selectors.EVENT_READ, "tcp")
                except OSError:
                    pass
            elif k.data == "tcp":
                try:
                    d = s.recv(65536)
                except OSError:
                    d = b""
                if not d:
                    sel.unregister(s); s.close()
                else:
                    try:
                        s.send(d)
                    except OSError:
                        pass
            else:
                for _ in range(64):
                    try:
                        d, a = s.recvfrom(65536)
                    except OSError:
                        break
                    try:
                        s.sendto(d, a)
                    except OSError:
                        pass

def load(stats):
    """Short TCP and UDP connections at a fixed rate per family, plus long-lived
    paced flows: keeps evidence insertion going during every transaction."""
    rate_tcp = float(os.environ.get("KG_RATE_TCP", "300"))
    rate_udp = float(os.environ.get("KG_RATE_UDP", "300"))
    nlong = int(os.environ.get("KG_LONG", "8"))
    st = {"tcp_ok": 0, "tcp_fail": 0, "udp_ok": 0, "udp_fail": 0, "long_recv": 0}
    lock = threading.Lock()
    def bump(k):
        with lock:
            st[k] += 1
    def short(fam, dst, proto, rate):
        iv, nxt = 1.0 / rate, time.monotonic()
        while True:
            try:
                if proto == "tcp":
                    s = socket.create_connection((dst, LOAD_PORT), timeout=1)
                    for _ in range(2):
                        s.sendall(b"a" * 64); s.recv(256)
                else:
                    s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(0.5)
                    s.connect((dst, LOAD_PORT))
                    for _ in range(3):
                        s.send(b"u" * 64); s.recv(256)
                s.close(); bump(proto + "_ok")
            except OSError:
                bump(proto + "_fail")
                try:
                    s.close()
                except Exception:
                    pass
            nxt = max(nxt + iv, time.monotonic() - 1)
            time.sleep(max(0, nxt - time.monotonic()))
    for fam, dst in ((socket.AF_INET, S4), (socket.AF_INET6, S6)):
        for proto, rate in (("tcp", rate_tcp), ("udp", rate_udp)):
            for _ in range(2):
                threading.Thread(target=short, args=(fam, dst, proto, rate / 4), daemon=True).start()
    socks = []
    for fam, dst in ((socket.AF_INET, S4), (socket.AF_INET6, S6)):
        for _ in range(nlong // 2):
            t = socket.create_connection((dst, LOAD_PORT)); t.setblocking(False); socks.append(t)
            u = socket.socket(fam, socket.SOCK_DGRAM); u.connect((dst, LOAD_PORT)); u.setblocking(False); socks.append(u)
    last = 0
    while True:
        for s in socks:
            try:
                s.send(b"l" * 64)
            except OSError:
                pass
            try:
                while s.recv(65536):
                    st["long_recv"] += 1
            except OSError:
                pass
        if time.monotonic() - last > 0.5:
            last = time.monotonic()
            with lock:
                tmp = stats + ".tmp"
                with open(tmp, "w") as fh:
                    json.dump(st, fh)
                os.replace(tmp, stats)
        time.sleep(0.02)

def probes(which, stats):
    flows = PROBES + (HELPERS if which == "all" else [])
    st = {n: {"sent": 0, "recv": 0, "err": 0, "reconnect": 0} for n, *_ in flows}
    socks = {}
    def connect(n, f, p, sp, dp):
        fam = socket.AF_INET if f == 4 else socket.AF_INET6
        dst = S4 if f == 4 else S6
        s = socket.socket(fam, socket.SOCK_STREAM if p == "tcp" else socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((C4 if f == 4 else C6, sp))
        if p == "tcp":
            s.settimeout(3)
        s.connect((dst, dp)); s.setblocking(False)
        socks[n] = s
    for n, f, p, sp, dp in flows:
        connect(n, f, p, sp, dp)
    last = 0
    while True:
        for n, f, p, sp, dp in flows:
            s = socks[n]
            try:
                s.send(b"p" * 32); st[n]["sent"] += 1
            except BlockingIOError:
                pass
            except OSError:
                st[n]["err"] += 1
                if p == "tcp":
                    try:
                        s.close(); connect(n, f, p, sp, dp); st[n]["reconnect"] += 1
                    except OSError:
                        pass
            try:
                while True:
                    d = s.recv(65536)
                    if not d:
                        break
                    st[n]["recv"] += 1
            except OSError:
                pass
        if time.monotonic() - last > 0.1:
            last = time.monotonic()
            tmp = stats + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(st, fh)
            os.replace(tmp, stats)
        time.sleep(0.01)

def oneflow(f, p, sp, dp):
    fam = socket.AF_INET if f == "4" else socket.AF_INET6
    s = socket.socket(fam, socket.SOCK_DGRAM if p == "udp" else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((C4 if f == "4" else C6, int(sp))); s.settimeout(0.5)
    s.connect((S4 if f == "4" else S6, int(dp)))
    for _ in range(10):
        s.send(b"o" * 32)
        try:
            s.recv(256)
        except OSError:
            pass
        time.sleep(0.02)

# ------------------------------------------------------------- main

def run(out, cases):
    global LOG
    os.makedirs(out, exist_ok=True)
    LOG = open(f"{out}/log.txt", "a")
    root_ns = os.open("/proc/self/ns/net", os.O_RDONLY)
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(143))
    uname = os.uname().release
    nftv = sh("nft", "--version").stdout.strip()
    ctv = sh("conntrack", "--version").stdout.strip() or sh("conntrack", "--version").stderr.strip()
    log(f"== host kernel {uname}; {nftv}; {ctv}; python {sys.version.split()[0]}")
    iters = int(os.environ.get("KG_ITERS", "400")); controls = int(os.environ.get("KG_CONTROLS", "3"))
    try:
        setup()
        setns(f"/run/netns/{NS_R}")
        for c in cases:
            try:
                if c == "case1":
                    case1(out, iters, controls)
                elif c == "case2":
                    case2(out)
                elif c == "case3":
                    case3(out)
                elif c == "case4":
                    case4(out)
                elif c == "case5":
                    case5(out)
                elif c == "case6":
                    case6(out)
            except Exception as e:  # a harness error is a failure of that case
                check(f"{c}: ran without a harness error", False, repr(e))
            for p in list(PROCS):
                stop(p)
    finally:
        libc = ctypes.CDLL(None, use_errno=True); libc.setns(root_ns, 0x40000000)
        teardown()
        log(f"== summary: {COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL")

def main():
    a = sys.argv[1:]
    if not a:
        print(__doc__); sys.exit(2)
    if a[0] == "run":
        run(a[1], a[2:] or ["case4", "case3", "case2", "case1", "case5"])
    elif a[0] == "server":
        server()
    elif a[0] == "load":
        load(a[1])
    elif a[0] == "probes":
        probes(a[1], a[2])
    elif a[0] == "oneflow":
        oneflow(*a[1:5])
    elif a[0] == "gapflow":
        gapflow(a[1])
    elif a[0] == "text":   # print the generated nft texts for inspection
        print(table_text(), "\n# --- retire\n", retire_text(extra=FOREIGN_DROP), "\n# --- removal\n", REMOVAL, sep="")
    elif a[0] == "clean":
        teardown()
    else:
        sys.exit(2)

if __name__ == "__main__":
    main()
