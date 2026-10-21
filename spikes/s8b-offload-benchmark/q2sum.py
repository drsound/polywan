#!/usr/bin/env python3
"""S8b Q2: one measured run as one line of key=value (q2lib.sh q2_measure).

  q2sum.py --dir RAWDIR --label L --arm A --kind K --fam F --args ARGS ...

Router host (the window in which perf counted, run.snap/run.perf):
window_s; frames forwarded = physical TX frames of the two NICs (netdev
tx_packets of lan and wana; wanb is a VLAN on wana and is not added:
Q2 plan review, finding 5), pkts, fwd_pps, per NIC tx/rx; cycles summed
over the CPUs and per CPU, cyc_frame (raw); the idle baseline (base.*,
same arm, no traffic): base_cyc_s, cyc_adj = cycles - base_cyc_s x
window, cyc_frame_adj; util_cpuN (each CPU's cycles over clock x
window); hw_ratio: the NICs' own TX frame counters
(r8152 tx_packets, bcmgenet tx_pkts) over netdev's for the same
interval; the router's drops (NIC, netdev, softnet), per CPU busy, irq and
softirq shares, NIC interrupts in the window.
Generator hosts (q2samp.py samples aligned to the window with the clock
offset measured before and after, linear interpolation between samples):
sent and erx (packets sent and received by the endpoints: client lan,
internet pa + pb), erx_ratio (endpoint receive / router TX frames),
loss_win; per host the busiest CPU in the window (busy, softirq), the
endpoints' drops (NIC and netdev drops, UDP receive and send buffer
errors); sampling coverage around the window. The generator's whole-test
summary is kept apart (gen_*, whole test, not the window).
Added after the driver review: the test's data streams' offload
state after the warm-up and after the window (offl_pre, offl_post:
offloaded/streams, matched by client port with iperf3's report; the
other entries, the control connection, in offl_*_other), the router's
drop counters one per field (drop_DEV_COUNTER), the
window's offered rate against the target (rate_ratio, UDP), the router's
own loss in the data direction (rloss, aligned locally), the window loss
over the offsets' uncertainty (loss_sens_lo, loss_sens_hi: a sampled
sensitivity range, not extrema), sampling defects
(c_samp_err, u_samp_err), the generator hosts' softnet drops and NIC
counters (c_sndrop, c_nicerr, ...), sparse counters from the bracketing
samples, the baseline's timing, a failed driver step (measure_fail).
"""
import argparse
import bisect
import json
import math
import os


def perf(path):
    v = {}
    for line in open(path):
        f = line.strip().split(",")
        if len(f) >= 6 and f[0].startswith("CPU") and f[1] and f[1][0].isdigit():
            ev = f[3].split(":")[0]
            v.setdefault(ev, {})[f[0]] = int(float(f[1]))
            v[ev + "_run_pct"] = min(v.get(ev + "_run_pct", 100.0), float(f[5]) if f[5] else 100.0)
    return v


def mid(s):
    return (s["t0"] + s["t1"]) / 2


def cpu_shares(c0, c1):
    out = {}
    for c in sorted(c1):
        d = [y - x for x, y in zip(c0[c], c1[c])]
        tot = sum(d)
        # user nice system idle iowait irq softirq
        out[c] = (round(1 - (d[3] + d[4]) / tot, 3), round(d[5] / tot, 3), round(d[6] / tot, 3)) if tot else (0, 0, 0)
    return out


def offset(d, role):
    vals = {}
    for k in ("off0", "off1"):
        try:
            vals[k] = dict(x.split("=") for x in open(os.path.join(d, f"{k}-{role}")).read().split())
        except (OSError, ValueError):
            vals[k] = {"off": "nan", "bound": "nan"}
    o0, o1 = float(vals["off0"]["off"]), float(vals["off1"]["off"])
    return (o0 + o1) / 2, max(float(vals["off0"]["bound"]), float(vals["off1"]["bound"])), abs(o1 - o0)


class Series:
    """A remote host's samples; counters interpolated at a router-clock time."""

    def __init__(self, path, off):
        self.s = []
        for line in open(path):
            try:
                self.s.append(json.loads(line))
            except ValueError:
                pass   # a truncated last line (stopped while writing)
        self.t = [x["t"] for x in self.s]
        self.off = off

    def at(self, T, get):
        t = T + self.off
        i = bisect.bisect_right(self.t, t) - 1
        if i < 0 or i + 1 >= len(self.s):
            raise ValueError("window outside the samples")
        a, b = get(self.s[i]), get(self.s[i + 1])
        w = (t - self.t[i]) / (self.t[i + 1] - self.t[i])
        return a + (b - a) * w

    def delta(self, T0, T1, get):
        return self.at(T1, get) - self.at(T0, get)

    def outer(self, T0, T1, get):
        """A sparse counter's increase between the samples bracketing the window (conservative: never rounded away)."""
        t0, t1 = T0 + self.off, T1 + self.off
        i = max(bisect.bisect_right(self.t, t0) - 1, 0)
        j = min(bisect.bisect_left(self.t, t1), len(self.s) - 1)
        return get(self.s[j]) - get(self.s[i])

    def check(self, getters):
        """Sampling defects (driver review, finding 5): unordered or
        nonfinite times, a realtime step against the monotonic clock above
        5 ms, a sample taking over 50 ms, a counter going backwards."""
        bad = []
        if any(b <= a for a, b in zip(self.t, self.t[1:])):
            bad.append("unordered")
        rel = [x["t"] - x["m"] for x in self.s]
        if not all(math.isfinite(x) for x in rel) or max(rel) - min(rel) > 0.005:
            bad.append("clock-step")
        if max(x["dt"] for x in self.s) > 0.05:
            bad.append("slow-sample")
        for name, get in getters.items():
            v = [get(x) for x in self.s]
            if any(b < a for a, b in zip(v, v[1:])):
                bad.append("backwards-" + name)
        return "+".join(bad)

    def coverage(self, T0, T1):
        """Seconds of samples before and after the window, largest gap inside it."""
        t0, t1 = T0 + self.off, T1 + self.off
        inside = [x for x in self.t if t0 - 1 <= x <= t1 + 1]
        gap = max((b - a for a, b in zip(inside, inside[1:])), default=1e9)
        return round(t0 - self.t[0], 2), round(self.t[-1] - t1, 2), round(gap, 3)

    def busiest(self, T0, T1):
        """(cpu, busy, softirq) of the busiest CPU between the first and last samples inside the window."""
        t0, t1 = T0 + self.off, T1 + self.off
        inside = [x for x in self.s if t0 <= x["t"] <= t1]
        if len(inside) < 2:
            raise ValueError("no samples inside the window")
        sh = cpu_shares(inside[0]["cpu"], inside[-1]["cpu"])
        c = max(sh, key=lambda k: sh[k][0])
        return c, sh[c][0], sh[c][2]


def dev(ns, d, k):
    idx = {"rx_bytes": 0, "rx_packets": 1, "rx_drop": 2, "rx_fifo": 3, "tx_bytes": 4, "tx_packets": 5, "tx_drop": 6}[k]
    return lambda s: s["ns"][ns]["dev"][d][idx]


def udp(ns, k):
    idx = {"in": 0, "inerr": 1, "rcvbuf": 2, "sndbuf": 3}[k]
    return lambda s: s["ns"][ns]["udp4"][idx] + s["ns"][ns]["udp6"][idx]


NIC_DEV = {"client": "lan", "uplink": "cust"}


def nicerr(d, role):
    """Increase of the generator host's NIC error, drop and miss counters
    over the run (ethtool -S at its ends). The physical device must be in
    both snapshots with the same counters, each never decreasing (a reset
    cannot cancel an increase): otherwise "missing" or "reset"."""
    def load(k):
        out = {}
        for line in open(os.path.join(d, f"{k}-{role}.txt")):
            n, key, v = line.split()
            out[(n, key)] = int(v)
        return out
    a, b = load("nic0"), load("nic1")
    if set(a) != set(b) or not any(n.endswith("/" + NIC_DEV[role]) for n, _ in a):
        return "missing"
    if any(b[k] < a[k] for k in a):
        return "reset"
    words = ("err", "drop", "miss", "abort", "underrun", "over", "fifo", "crc", "align")
    return sum(b[k] - a[k] for k in a if any(w in k[1].lower() for w in words))


def offl(path, ports):
    """'offloaded/streams' of the data streams' conntrack entries (by their
    client port, the original source port), and the other entries' states."""
    flag = {}
    for line in open(path):
        m = [x for x in line.split() if x.startswith("sport=")]
        if m:
            flag.setdefault(int(m[0].split("=")[1]), "OFFLOAD" in line)
    data = sum(1 for p in ports if flag.get(p))
    others = sum(1 for p, v in flag.items() if p not in ports and v)
    return f"{data}/{len(ports)}", f"{others}/{len(flag) - sum(1 for p in ports if p in flag)}"


def gen(path, kind, rc):
    out = {"gen_rc": rc}
    try:
        g = json.load(open(path))
    except (OSError, ValueError):
        out["gen"] = "unparsed"
        return out
    if "error" in g:
        out["gen"] = "error:" + g["error"].replace(" ", "_")
        return out
    e = g.get("end", {})
    cpu = e.get("cpu_utilization_percent", {})
    out.update(gen_cpu_host=round(cpu.get("host_total", 0), 1), gen_cpu_remote=round(cpu.get("remote_total", 0), 1))
    if kind == "udp":
        s, r = e.get("sum_sent", e.get("sum", {})), e.get("sum_received", e.get("sum", {}))
        out.update(gen_bps=round(s.get("bits_per_second", 0)), gen_pkts=s.get("packets", 0),
                   recv_bps=round(r.get("bits_per_second", 0)), lost_pct=round(r.get("lost_percent", 0), 4))
    else:
        out.update(sent_bps=round(e.get("sum_sent", {}).get("bits_per_second", 0)),
                   recv_bps=round(e.get("sum_received", {}).get("bits_per_second", 0)),
                   retrans=e.get("sum_sent", {}).get("retransmits", 0))
    return out


def main():
    a = argparse.ArgumentParser()
    for k in ("dir", "label", "arm", "kind", "fam", "args", "c0", "c1", "prov", "gen-rc", "leak", "inhibit", "id", "fail", "warm"):
        a.add_argument("--" + k, default="")
    o = a.parse_args()
    d = o.dir
    kv = {"label": o.label, "arm": o.arm, "kind": o.kind, "fam": o.fam, "args": o.args.replace(" ", "/"), "id": o.id, "warm": o.warm}
    sn = json.load(open(os.path.join(d, "run.snap")))
    s0, s1 = sn["s0"], sn["s1"]
    T0, T1 = mid(s0), mid(s1)
    dt = T1 - T0
    r = lambda dv, k: s1["r"][dv][k] - s0["r"][dv][k]
    kv.update(window_s=round(dt, 4), tx_lan=r("lan", "tx_packets"), tx_wana=r("wana", "tx_packets"),
              tx_wanb=r("wanb", "tx_packets"), rx_lan=r("lan", "rx_packets"), rx_wana=r("wana", "rx_packets"))
    pkts = kv["tx_lan"] + kv["tx_wana"]
    kv.update(pkts=pkts, fwd_pps=round(pkts / dt), in_pps=round((kv["rx_lan"] + kv["rx_wana"]) / dt))
    for x in ("lan", "wana"):
        for k in ("rx_drop", "rx_fifo", "tx_drop"):
            kv[f"drop_nd_{x}_{k}"] = r(x, k)
    # the NICs' own counters over the same interval as netdev's (q2snap.py)
    h0, h1 = sn["hw0"], sn["hw1"]
    hd = lambda dv, k: h1[dv][k] - h0[dv][k]   # a missing counter fails the run (driver review, finding 10)
    try:
        hw_tx = hd("lan", "tx_packets") + hd("wana", "tx_pkts")
        nd_tx = sum(h1["netdev"][x]["tx_packets"] - h0["netdev"][x]["tx_packets"] for x in ("lan", "wana"))
        kv["hw_ratio"] = round(hw_tx / nd_tx, 5) if nd_tx else 0
        # separate observations, not added: their accounting may overlap (finding 3)
        for dv, keys in (("lan", ("rx_missed", "rx_errors", "tx_errors", "qdisc_drops")),
                         ("wana", ("rx_dropped", "rbuf_ovflow_cnt", "rx_missed_errors", "tx_dropped", "qdisc_drops"))):
            for k in keys:
                kv[f"drop_{dv}_{k}"] = hd(dv, k)   # one field per counter (driver review 2, finding 6)
    except KeyError as e:
        kv["hw_ratio"] = "missing:" + str(e).strip("'")
    kv["hw_read_ms"] = round(max(h0.get("t1", h0["t"]) - h0["t"], h1.get("t1", h1["t"]) - h1["t"]) * 1000, 1)
    p = perf(os.path.join(d, "run.perf"))
    cyc = p.get("cycles", {})
    kv.update(cycles=sum(cyc.values()), instr=sum(p.get("instructions", {}).values()),
              cyc_run_pct=p.get("cycles_run_pct", 0), ins_run_pct=p.get("instructions_run_pct", 0),
              perf_cpus=f"{len(cyc)}/{len(p.get('instructions', {}))}")
    # per CPU utilisation from its cycles at the fixed clock (the counter
    # stops in WFI); /proc/stat's softirq share undercounts on this kernel
    hz = float(dict(x.split("=") for x in o.c0.split()).get("arm_hz", 1.5e9))
    for c in sorted(cyc):
        kv["cyc_" + c.lower()] = cyc[c]
        kv["util_" + c.lower()] = round(cyc[c] / (hz * dt), 3)
    kv["cyc_frame"] = round(kv["cycles"] / pkts, 1) if pkts else 0
    kv["ipc"] = round(kv["instr"] / kv["cycles"], 3) if kv["cycles"] else 0
    if os.path.exists(os.path.join(d, "base.snap")):
        bs = json.load(open(os.path.join(d, "base.snap")))
        bw = mid(bs["s1"]) - mid(bs["s0"])
        bp = perf(os.path.join(d, "base.perf"))
        kv.update(base_s=round(bw, 3), base_cyc_s=round(sum(bp.get("cycles", {}).values()) / bw),
                  base_run_pct=bp.get("cycles_run_pct", 0), base_ack="+".join(bs["ack"]).replace(" ", ""),
                  base_cpus=len(bp.get("cycles", {})),
                  base_skew_ms=round(max(bs["s0"]["t1"] - bs["s0"]["t0"], bs["s1"]["t1"] - bs["s1"]["t0"]) * 1000, 2),
                  base_ctl_ms=round(max(bs["enable_s"], bs["disable_s"]) * 1000, 2),
                  base_pkts=sum(bs["s1"]["r"][x]["tx_packets"] - bs["s0"]["r"][x]["tx_packets"] for x in ("lan", "wana")))
        kv["cyc_adj"] = round(kv["cycles"] - kv["base_cyc_s"] * dt)
        kv["cyc_frame_adj"] = round(kv["cyc_adj"] / pkts, 1) if pkts else 0
    for c, (busy, irq, sirq) in cpu_shares(s0["cpu"], s1["cpu"]).items():
        kv["busy_" + c], kv["irq_" + c], kv["sirq_" + c] = busy, irq, sirq
    for i, (a0, a1) in enumerate(zip(s0["softnet"], s1["softnet"])):
        kv[f"sn_drop{i}"], kv[f"sn_sq{i}"] = a1[1] - a0[1], a1[2] - a0[2]
    for k in s1["irq"]:
        name = k.split(":", 1)[1]
        if name in ("wana", "xhci_hcd", "mmc0", "mmc1"):
            n = [y - x for x, y in zip(s0["irq"].get(k, [0] * len(s1["irq"][k])), s1["irq"][k])]
            kv["irqs_" + k.replace(":", "_")] = "/".join(map(str, n))
    kv["skew_ms"] = round(max(s0["t1"] - s0["t0"], s1["t1"] - s1["t0"]) * 1000, 2)
    kv["ctl_ms"] = round(max(sn["enable_s"], sn["disable_s"]) * 1000, 2)
    kv["ack"] = "+".join(x.replace(" ", "").replace(",", "") for x in sn["ack"])
    # generator hosts, aligned to the router's window
    try:
        oc, bc, dc = offset(d, "client")
        ou, bu, du = offset(d, "uplink")
        kv.update(off_c=round(oc, 4), bound_c=round(bc, 4), drift_c=round(dc, 4),
                  off_u=round(ou, 4), bound_u=round(bu, 4), drift_u=round(du, 4))
        C = Series(os.path.join(d, "samp-client.jsonl"), oc)
        U = Series(os.path.join(d, "samp-uplink.jsonl"), ou)
        P = os.environ.get("P", "s8")
        nc, ni, na = f"{P}-c", f"{P}-i", f"{P}-a"
        used_c = {f"{dv}.{k}": dev(nc, "lan", k) for dv in ("lan",) for k in ("rx_packets", "tx_packets")}
        used_u = {f"{dv}.{k}": dev(ns, dv, k) for ns, dv in ((ni, "pa"), (ni, "pb"), (na, "cust")) for k in ("rx_packets", "tx_packets")}
        kv["c_samp_err"], kv["u_samp_err"] = C.check(used_c) or "none", U.check(used_u) or "none"

        def counts(sh_c, sh_u):
            C.off, U.off = oc + sh_c, ou + sh_u
            dl = lambda S, ns, dv, k: S.delta(T0, T1, dev(ns, dv, k))
            c_tx, c_rx = dl(C, nc, "lan", "tx_packets"), dl(C, nc, "lan", "rx_packets")
            i_tx = dl(U, ni, "pa", "tx_packets") + dl(U, ni, "pb", "tx_packets")
            i_rx = dl(U, ni, "pa", "rx_packets") + dl(U, ni, "pb", "rx_packets")
            return c_tx, c_rx, i_tx, i_rx, dl(U, na, "cust", "tx_packets")
        c_tx, c_rx, i_tx, i_rx, u_wire = counts(0, 0)
        sent, erx = c_tx + i_tx, c_rx + i_rx
        kv.update(c_tx=round(c_tx), c_rx=round(c_rx), i_tx=round(i_tx), i_rx=round(i_rx), sent=round(sent), erx=round(erx),
                  erx_ratio=round(erx / pkts, 4) if pkts else 0, loss_win=round(1 - erx / sent, 5) if sent else 0,
                  wire_c_pps=round(c_tx / dt), wire_u_pps=round(u_wire / dt))
        # the window loss over the offsets' uncertainty (each host shifted by -bound, 0, +bound)
        losses = []
        for sc in (-bc, 0, bc):
            for su in (-bu, 0, bu):
                x = counts(sc, su)
                losses.append(1 - (x[1] + x[3]) / (x[0] + x[2]) if x[0] + x[2] else 0)
        C.off, U.off = oc, ou
        # a sampled sensitivity range, not guaranteed extrema (driver review 2, finding 5)
        kv.update(loss_sens_lo=round(min(losses), 5), loss_sens_hi=round(max(losses), 5))
        # sparse counters: bracketing samples, never rounded away (finding 6)
        ol = lambda S, ns, dv, k: S.outer(T0, T1, dev(ns, dv, k))
        kv["c_drop"] = sum(ol(C, nc, "lan", k) for k in ("rx_drop", "rx_fifo", "tx_drop"))
        kv["u_drop"] = sum(ol(U, ns, dv, k) for ns, dv in ((na, "cust"), (ni, "pa"), (ni, "pb")) for k in ("rx_drop", "rx_fifo", "tx_drop"))
        kv["c_sockerr"] = sum(C.outer(T0, T1, udp(nc, k)) for k in ("inerr", "rcvbuf", "sndbuf"))
        kv["u_sockerr"] = sum(U.outer(T0, T1, udp(ni, k)) for k in ("inerr", "rcvbuf", "sndbuf"))
        sn_drop = lambda x: sum(c[0] for c in x["softnet"])
        kv["c_sndrop"], kv["u_sndrop"] = C.outer(T0, T1, sn_drop), U.outer(T0, T1, sn_drop)
        for tag, role in (("c", "client"), ("u", "uplink")):
            try:
                kv[f"{tag}_nicerr"] = nicerr(d, role)
            except (OSError, ValueError):
                kv[f"{tag}_nicerr"] = "missing"
        for tag, S in (("c", C), ("u", U)):
            cpu, busy, sirq = S.busiest(T0, T1)
            kv[f"{tag}_busy"], kv[f"{tag}_busy_cpu"], kv[f"{tag}_sirq"] = busy, cpu, sirq
            before, after, gap = S.coverage(T0, T1)
            kv[f"{tag}_samp"] = f"{before}/{after}/{gap}"
    except (OSError, ValueError, KeyError, IndexError, ZeroDivisionError) as e:
        kv["remote"] = "error:" + type(e).__name__ + ":" + str(e).replace(" ", "_")[:60]
    if o.leak:
        v = [int(x) for x in o.leak.split()]
        kv["leak"] = (v[2] - v[0]) + (v[3] - v[1])
    kv["prov"] = o.prov.replace(" ", ",")
    # the test's data streams (iperf3's own list of their client ports) offloaded or not, after the warm-up and after the window
    try:
        ports = [c["local_port"] for c in json.load(open(os.path.join(d, "gen.json")))["start"]["connected"]]
        for k, fn in (("pre", "ct-pre.txt"), ("post", "ct-post.txt")):
            kv[f"offl_{k}"], kv[f"offl_{k}_other"] = offl(os.path.join(d, fn), ports)
    except (OSError, ValueError, KeyError) as e:
        kv["offl_pre"] = kv["offl_post"] = "missing:" + type(e).__name__
    # the timed window against the target, and the router's own loss in the
    # data direction (aligned locally; driver review, findings 4, 5)
    args = o.args.split()
    rev = args[-1:] in (["R"], ["IN"])   # the data towards the LAN (IN: inbound, port-forwarded)
    if o.kind == "udp" and "wire_c_pps" in kv:
        target = float(args[1]) / (float(args[0]) * 8)
        kv["rate_ratio"] = round((kv["wire_u_pps"] if rev else kv["wire_c_pps"]) / target, 4)
    i_dir, o_dir = ("rx_wana", "tx_lan") if rev else ("rx_lan", "tx_wana")
    kv["rloss"] = round(1 - kv[o_dir] / kv[i_dir], 5) if kv[i_dir] else 0
    if o.fail:
        kv["measure_fail"] = o.fail
    kv["inhibit"] = o.inhibit.replace(" ", "/")
    kv.update(gen(os.path.join(d, "gen.json"), o.kind, o.gen_rc))
    kv["c0"] = o.c0.replace(" ", ",")
    kv["c1"] = o.c1.replace(" ", ",")
    print(" ".join(f"{k}={v}" for k, v in kv.items()))


if __name__ == "__main__":
    main()
