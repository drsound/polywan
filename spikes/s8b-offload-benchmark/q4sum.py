#!/usr/bin/env python3
"""S8b Q4: one measured run as one line of key=value, or its validity.

  q4sum.py --label L --arm A --rate R --kind decide|explore --cfg CFG ... (one line)
  q4sum.py --valid --dur SECS < LINE   (nothing if valid, else the reasons)

The window is s8bsnap.py's (cycles counted only between its snapshots).
perf counts every CPU separately (-C 0-3 -A): cyc_all is the sum (the
deciding cost, all cores: router, endpoints, the retirements' nft
processes), cyc_cpu0..3 each CPU (CPU 2 the router's). pkts: forwarded
packets, the router's egress on lan, wana, wanb.

Traffic in the window, per family (one generator each, s8bhold --seconds):
the generator's per-second counts over the wall-clock seconds wholly inside
the window: TCP exchanges and UDP datagrams sent per second (the offered
and completed work), UDP echoes received, lost and late slots.

Loss observations (results, never validity conditions): UDP echoes lost in
the window and over the run, TCP segments retransmitted by client and
server in the window (nstat read right outside it) and over the run.

Retirements (CLOCK_MONOTONIC, the clock of q4retire.py and s8bsnap.py's
m0/m1): started, completed and straddling the window, skipped slots in it,
the achieved rate (completed in the window per second of window), wall
time p50 and max, failures. off0/off1: conntrack entries flagged OFFLOAD
before the window (for A2R before the first retirement; rechecked for up
to 10 s, off_wait_s) and right after it.
"""
import argparse
import json
import sys


def perf(path):
    cyc, ins, run = {}, {}, []
    for line in open(path):
        f = line.strip().split(",")
        if len(f) >= 6 and f[0].startswith("CPU") and f[1] and f[1][0].isdigit():
            cpu, v, ev = int(f[0][3:]), int(float(f[1])), f[3].split(":")[0]
            (cyc if ev == "cycles" else ins)[cpu] = v
            run.append(float(f[5]) if f[5] else 100.0)
    return cyc, ins, run


def gen(path, secpath, w0, w1):
    """One family's generator: whole-run summary and the window's per-second rates."""
    g = json.loads(open(path).read().strip().splitlines()[-1])
    out = {"tcp_flows": g["tcp"]["flows"], "tcp_failed": g["tcp"]["failed"],
           "udp_flows": g["udp"]["flows"], "udp_open_failed": g["udp"]["open_failed"],
           "udp_lost_run": g["udp"]["lost"], "late_run": g["late"],
           "lat_p99": g["lat_ms"]["p99"], "lat_max": g["lat_ms"]["max"]}
    tot = [0] * 5
    n = 0
    for line in open(secpath):
        f = [int(x) for x in line.split()]
        if f[0] >= w0 and f[0] + 1 <= w1:
            n += 1
            tot = [a + b for a, b in zip(tot, f[1:])]
    out["win_secs"] = n
    for k, v in zip(("tcp_exch_ps", "udp_sent_ps", "udp_recv_ps"), tot[:3]):
        out[k] = round(v / n, 1) if n else 0
    out["udp_lost_win"], out["late_win"] = tot[3], tot[4]
    return out


def nstat(s):
    return dict((k, int(v)) for k, v in (x.split("=") for x in s.split()))


def summary(o):
    sn = json.load(open(o.snap))
    s0, s1 = sn["s0"], sn["s1"]
    t0, t1 = (s0["t0"] + s0["t1"]) / 2, (s1["t0"] + s1["t1"]) / 2
    dt = t1 - t0
    d = lambda ns, dev, k: s1[ns][dev][k] - s0[ns][dev][k]
    pkts = sum(d("r", dev, "tx_packets") for dev in ("lan", "wana", "wanb"))
    erx = d("c", "lan", "rx_packets") + d("i", "pa", "rx_packets") + d("i", "pb", "rx_packets")
    cyc, ins, run = perf(o.perf)
    kv = {"label": o.label, "arm": o.arm, "rate": o.rate, "kind": o.kind, "cfg": o.cfg,
          "window_s": round(dt, 4), "pkts": pkts, "fwd_pps": round(pkts / dt),
          "erx_ratio": round(erx / pkts, 4) if pkts else 0,
          "cyc_all": sum(cyc.values()), "instr_all": sum(ins.values()),
          "run_pct_min": min(run) if run else 0, "perf_cpus": len(cyc)}
    for c in range(4):
        kv[f"cyc_cpu{c}"] = cyc.get(c, 0)
    kv["cyc_pkt_all"] = round(kv["cyc_all"] / pkts, 1) if pkts else 0
    kv["cyc_pkt_cpu2"] = round(kv["cyc_cpu2"] / pkts, 1) if pkts else 0
    kv["skew_ms"] = round(max(s0["t1"] - s0["t0"], s1["t1"] - s1["t0"]) * 1000, 2)
    kv["ctl_ms"] = round(max(sn["enable_s"], sn["disable_s"]) * 1000, 2)
    kv["ack"] = "+".join(x.replace(" ", "").replace(",", "").replace("\0", "") for x in sn["ack"])
    try:
        for fam, (gp, sp) in zip(("v4", "v6"), zip(o.gen, o.sec)):
            for k, v in gen(gp, sp, s0["t1"], s1["t0"]).items():
                kv[f"{k}_{fam}"] = v
    except (OSError, ValueError, KeyError, IndexError):
        kv["gen"] = "unparsed"
    n0, n1, w0, w1 = nstat(o.nstat0), nstat(o.nstat1), nstat(o.nw0), nstat(o.nw1)
    kv["retrans_win"] = (w1["c"] - w0["c"]) + (w1["i"] - w0["i"])
    kv["retrans_run"] = (n1["c"] - n0["c"]) + (n1["i"] - n0["i"])
    m0, m1 = s0["m0"], s1["m1"]
    ret, skip = [], []
    if o.retlog:
        for line in open(o.retlog):
            f = line.split()
            if f[0] == "SKIP":
                skip.append(float(f[1]))
            else:
                ret.append((float(f[0]), float(f[1]), int(f[2])))
    kv["ret_started"] = sum(1 for a, _, _ in ret if m0 <= a <= m1)
    done = [(a, b) for a, b, _ in ret if m0 <= a and b <= m1]
    kv["ret_done"] = len(done)
    kv["ret_straddle"] = sum(1 for a, b, _ in ret if (a < m0 < b) or (a < m1 < b))
    kv["ret_skipped"] = sum(1 for t in skip if m0 <= t <= m1)
    kv["ret_rate"] = round(len(done) / (m1 - m0), 3)
    walls = sorted((b - a) * 1000 for a, b in done)
    kv["ret_ms_p50"] = round(walls[len(walls) // 2], 1) if walls else 0
    kv["ret_ms_max"] = round(walls[-1], 1) if walls else 0
    kv["ret_fail"] = sum(1 for r in ret if r[2] != 0)
    kv["off0"], kv["off_wait_s"], kv["off1"] = o.off0, o.off_wait, o.off1
    v = [int(x) for x in o.leak.split()]
    kv["leak"] = (v[2] - v[0]) + (v[3] - v[1])
    kv["prov"] = o.prov.replace(" ", ",")
    kv["c0"], kv["c1"] = o.c0.replace(" ", ","), o.c1.replace(" ", ",")
    return " ".join(f"{k}={v}" for k, v in kv.items())


def valid(dur):
    line = [x for x in sys.stdin.read().splitlines() if x.startswith("label=")]
    if not line:
        return ["no-result-line"]
    d = dict(x.split("=", 1) for x in line[-1].split() if "=" in x)
    f = lambda k, default=-1.0: float(d.get(k, default))
    cfg = dict(x.split(":") for x in d["cfg"].split(","))
    bad = []
    if d.get("ack") != "ack+ack":
        bad.append("ack=" + d.get("ack", "missing"))
    if f("perf_cpus") != 4 or f("run_pct_min") != 100.0:
        bad.append("pmu")
    if abs(f("window_s") - dur) > 0.01 * dur:
        bad.append("window=" + d.get("window_s", "missing"))
    if f("skew_ms", 1e9) > 20 or f("ctl_ms", 1e9) > 50:
        bad.append("skew")
    if f("pkts") <= 0 or not 0.995 <= f("erx_ratio") <= 1.005:
        bad.append("erx_ratio=" + d.get("erx_ratio", "missing"))
    if "gen" in d:
        bad.append("generator=" + d["gen"])
    else:
        tcp, udp, mr = float(cfg["tcp"]), float(cfg["udp"]), float(cfg["msg"])
        for fam in ("v4", "v6"):
            if f(f"tcp_flows_{fam}") != tcp or f(f"udp_flows_{fam}") != udp:
                bad.append(f"flows-{fam}")
            if f(f"tcp_failed_{fam}") != 0 or f(f"udp_open_failed_{fam}") != 0:
                bad.append(f"flows-failed-{fam}")
            if f(f"win_secs_{fam}") < dur - 2:
                bad.append(f"window-not-covered-{fam}")
            # offered and completed work in the window, within 1% of nominal
            if abs(f(f"tcp_exch_ps_{fam}") - tcp * mr) > 0.01 * tcp * mr:
                bad.append(f"tcp-rate-{fam}={d.get(f'tcp_exch_ps_{fam}')}")
            if abs(f(f"udp_sent_ps_{fam}") - udp * mr) > 0.01 * udp * mr:
                bad.append(f"udp-rate-{fam}={d.get(f'udp_sent_ps_{fam}')}")
    prov = dict(x.split("=") for x in d.get("prov", "").split(",") if "=" in x)
    if prov.get("cross") != "0" or prov.get("full") != "0":
        bad.append("path=" + d.get("prov", "missing"))
    if d.get("leak") != "0":
        bad.append("leak=" + d.get("leak", "missing"))
    for c in ("c0", "c1"):
        thr = dict(x.split("=") for x in d.get(c, "").split(",") if "=" in x).get("thr", "0x0")
        if int(thr, 16) & 0xF:
            bad.append(f"throttled-{c}={thr}")
    flows = 2 * (float(cfg["tcp"]) + float(cfg["udp"]))
    if d.get("arm") == "A1" and f("off0") != 0:
        bad.append("offloaded-in-A1=" + d.get("off0"))
    if d.get("arm") in ("A2", "A2R") and f("off0") < flows:
        bad.append("not-all-accelerated=" + d.get("off0", "missing"))
    if d.get("arm") == "A2R":
        if f("ret_fail") != 0:
            bad.append("ret_fail=" + d.get("ret_fail"))
        # the deciding cell must achieve its rate; an exploratory cell's
        # shortfall is an overload observation, kept
        if d.get("kind") == "decide" and (abs(f("ret_rate") - f("rate")) > 0.05 * f("rate") or f("ret_skipped") != 0):
            bad.append(f"ret_rate={d.get('ret_rate')},skipped={d.get('ret_skipped')}")
    elif f("ret_started") != 0 or f("ret_done") != 0:
        bad.append("retirements-outside-A2R")
    return bad


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--valid", action="store_true")
    a.add_argument("--dur", type=float)
    for k in ("label", "arm", "rate", "kind", "cfg", "snap", "perf", "c0", "c1", "prov", "off0", "off_wait", "off1",
              "nstat0", "nstat1", "nw0", "nw1", "retlog", "leak"):
        a.add_argument("--" + k.replace("_", "-"), dest=k, default="")
    a.add_argument("--gen", nargs=2, default=[])
    a.add_argument("--sec", nargs=2, default=[])
    o = a.parse_args()
    if o.valid:
        try:
            bad = valid(o.dur)
        except Exception as e:   # never accept a run the checks could not read
            bad = ["validator-exception:" + type(e).__name__]
        if bad:
            print(" ".join(bad))
            sys.exit(1)
        return
    print(summary(o))


if __name__ == "__main__":
    main()
