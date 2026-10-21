#!/usr/bin/env python3
"""S8b: one measured run as one line of key=value (see s8blib.sh measure).

Every quantity comes from s8bsnap.py's two snapshots, the window in which
perf counted (Q1 sweep review): pkts (forwarded packets, router
egress on lan, wana, wanb), cyc_pkt, ipc; sent and erx (packets sent and
received by the endpoints: client lan, internet pa + pb), erx_ratio
(endpoint receive / router egress), loss_win (1 - erx / sent); fwd_pps;
rx_bps_c and rx_bps_i (bytes received by the client and by the internet
side, as bit rates: the delivered rate per direction); busy and softirq
share per CPU; softnet drops and squeezes per CPU; the snapshot and perf
control skews. The generator's own whole-test summary is kept apart
(gen_*, sent_bps, recv_bps, lost_pct: whole test, not the window).
"""
import argparse
import json


def perf(s):
    v = {}
    for line in s.strip().splitlines():
        f = line.split(",")
        if len(f) >= 5 and f[0] and f[0][0].isdigit():
            ev = f[2].split(":")[0]
            v[ev] = int(float(f[0]))
            v[ev + "_run_pct"] = float(f[4]) if f[4] else 100.0
    return v


def gen(path, kind):
    try:
        txt = open(path).read()
    except OSError:
        return {"gen": "missing"}
    if kind == "conn":
        try:
            g = json.loads(txt.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"gen": "unparsed"}
        return {"conn_sched": g["scheduled"], "conn_done": g["completed"], "conn_fail": g["failed"],
                "exch": g["exchanges"], "lat_p50": g["lat_ms"]["p50"], "lat_p99": g["lat_ms"]["p99"]}
    try:
        g = json.loads(txt)
    except ValueError:
        return {"gen": "unparsed"}
    if "error" in g:
        return {"gen": "error:" + g["error"].replace(" ", "_")}
    e = g.get("end", {})
    out = {}
    if kind == "udp":
        s = e.get("sum", {})
        out.update(gen_bps=round(s.get("bits_per_second", 0)), lost_pct=round(s.get("lost_percent", 0), 4),
                   gen_pkts=s.get("packets", 0))
    else:
        out.update(sent_bps=round(e.get("sum_sent", {}).get("bits_per_second", 0)),
                   recv_bps=round(e.get("sum_received", {}).get("bits_per_second", 0)),
                   retrans=e.get("sum_sent", {}).get("retransmits", 0))
    return out


def main():
    a = argparse.ArgumentParser()
    for k in ("label", "arm", "kind", "fam", "args", "perf", "c0", "c1", "prov", "offloaded", "gen", "gen2", "times", "snap", "leak"):
        a.add_argument("--" + k, default="")
    o = a.parse_args()
    sn = json.load(open(o.snap))
    s0, s1 = sn["s0"], sn["s1"]
    t0, t1 = (s0["t0"] + s0["t1"]) / 2, (s1["t0"] + s1["t1"]) / 2
    dt = t1 - t0
    d = lambda ns, dev, k: s1[ns][dev][k] - s0[ns][dev][k]
    tx = {dev: d("r", dev, "tx_packets") for dev in ("lan", "wana", "wanb")}
    pkts = sum(tx.values())
    erx = d("c", "lan", "rx_packets") + d("i", "pa", "rx_packets") + d("i", "pb", "rx_packets")
    sent = d("c", "lan", "tx_packets") + d("i", "pa", "tx_packets") + d("i", "pb", "tx_packets")
    p = perf(o.perf)
    kv = {"label": o.label, "arm": o.arm, "kind": o.kind, "fam": o.fam, "args": o.args.replace(" ", "/"),
          "window_s": round(dt, 4), "pkts": pkts, "fwd_pps": round(pkts / dt), "tx_lan": tx["lan"],
          "tx_wana": tx["wana"], "tx_wanb": tx["wanb"], "sent": sent, "erx": erx,
          "erx_ratio": round(erx / pkts, 4) if pkts else 0,
          "loss_win": round(1 - erx / sent, 5) if sent else 0,
          "rx_bps_c": round(d("c", "lan", "rx_bytes") * 8 / dt),
          "rx_bps_i": round((d("i", "pa", "rx_bytes") + d("i", "pb", "rx_bytes")) * 8 / dt)}
    kv.update(cycles=p.get("cycles", 0), instr=p.get("instructions", 0),
              cyc_run_pct=p.get("cycles_run_pct", 0), ins_run_pct=p.get("instructions_run_pct", 0))
    kv["cyc_pkt"] = round(kv["cycles"] / pkts, 1) if pkts else 0
    kv["ipc"] = round(kv["instr"] / kv["cycles"], 3) if kv["cycles"] else 0
    for c in sorted(s1["cpu"]):
        dd = [y - x for x, y in zip(s0["cpu"][c], s1["cpu"][c])]
        tot = sum(dd)
        # user nice system idle iowait irq softirq
        kv["busy_" + c] = round(1 - (dd[3] + dd[4]) / tot, 3) if tot else 0
        kv["sirq_" + c] = round(dd[6] / tot, 3) if tot else 0
    for i, (r0, r1) in enumerate(zip(s0["softnet"], s1["softnet"])):
        kv[f"drop{i}"] = r1[1] - r0[1]
        kv[f"sq{i}"] = r1[2] - r0[2]
    kv["skew_ms"] = round(max(s0["t1"] - s0["t0"], s1["t1"] - s1["t0"]) * 1000, 2)
    kv["ctl_ms"] = round(max(sn["enable_s"], sn["disable_s"]) * 1000, 2)
    kv["ack"] = "+".join(x.replace(" ", "").replace(",", "").replace("\0", "") for x in sn["ack"])
    # long-flow TCP payload delivered in the window (both directions' receivers)
    hdr = {"lf4": 52, "lf6": 72}
    lf = 0
    for ns in ("c", "i"):
        for name, h in hdr.items():
            p0, p1 = s0.get("lf", {}).get(ns, {}).get(name), s1.get("lf", {}).get(ns, {}).get(name)
            if p0 and p1:
                lf += (p1[1] - p0[1]) - (p1[0] - p0[0]) * h
    if "lf_t1" in s0:
        lf_dt = (s1["lf_t0"] + s1["lf_t1"]) / 2 - (s0["lf_t0"] + s0["lf_t1"]) / 2
        kv["lf_bps"] = round(lf * 8 / lf_dt)
        kv["lf_lag_ms"] = round(max(s0["lf_t1"] - s0["t1"], s1["lf_t1"] - s1["t1"]) * 1000, 2)
    if o.leak:
        v = [int(x) for x in o.leak.split()]
        kv["leak"] = (v[2] - v[0]) + (v[3] - v[1])
    kv["prov"] = o.prov.replace(" ", ",")
    kv["offloaded"] = o.offloaded
    if o.kind in ("conn", "mix"):
        cw = ew = 0
        try:
            for line in open(o.times):
                end, ex, ok = line.split()
                if s0["t0"] <= float(end) <= s1["t1"]:
                    cw += int(ok)
                    ew += int(ex)
        except OSError:
            pass
        kv.update(conn_win=cw, exch_win=ew)
        kv["cyc_conn"] = round(kv["cycles"] / cw, 1) if cw else 0
    if o.kind == "mix":
        kv.update(gen(o.gen, "tcp"))
        kv.update(gen(o.gen2, "conn"))
        # criterion 2's cost: forwarding cycles per completed exchange
        kv["cyc_exch"] = round(kv["cycles"] / kv["exch_win"], 1) if kv.get("exch_win") else 0
    else:
        kv.update(gen(o.gen, o.kind))
    kv["c0"] = o.c0.replace(" ", ",")
    kv["c1"] = o.c1.replace(" ", ",")
    print(" ".join(f"{k}={v}" for k, v in kv.items()))


if __name__ == "__main__":
    main()
