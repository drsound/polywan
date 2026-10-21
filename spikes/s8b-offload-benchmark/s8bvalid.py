#!/usr/bin/env python3
"""S8b: is one measured run valid? (pilot review, finding 8)

  s8bvalid.py --dur SECS [--no-leak] < LINE   (one s8bsum.py line)

Prints nothing if the run is valid, else the reasons, space-separated.
Checks: both perf control acknowledgements; PMU counted the whole window
(no multiplexing); the window lasted DUR within 1%; snapshot skew at most
20 ms and perf control at most 50 ms; traffic forwarded and endpoint
receive within 0.5% of router egress; the generator's summary parsed; no
packet crossed providers and no evidence update failed during the run
(cross=0 full=0; lines before the run-long check: both=0 full=0); leak
sink zero during the run; no throttling
or under-voltage now (get_throttled bits 0-3); the generator reached 98% of
its target (TCP: whole-test sent rate; UDP: whole-test rate; short
connections: no failure and 98% of the scheduled connections completed in
the window; the mix: both, and the long flows' payload in the window).
--no-leak: for lines written before the per-run leak field (the leak sink
is then checked over the whole execution, at its end). Any malformed field
or exception rejects the run (exit status 1 with a reason on stdout).
"""
import argparse
import sys


def main():
    try:
        check()
    except Exception as e:   # never accept a run the checks could not read
        print("validator-exception:" + type(e).__name__)
        sys.exit(1)


def check():
    a = argparse.ArgumentParser()
    a.add_argument("--dur", type=float, required=True)
    a.add_argument("--no-leak", action="store_true")
    o = a.parse_args()
    line = sys.stdin.read().strip().splitlines()
    line = [x for x in line if x.startswith("label=")]
    if not line:
        print("no-result-line")
        return
    d = dict(x.split("=", 1) for x in line[-1].split() if "=" in x)
    bad = []
    f = lambda k, default=0.0: float(d.get(k, default))
    if d.get("ack", "").replace("\0", "") != "ack+ack":
        bad.append("ack=" + d.get("ack", "missing"))
    if f("cyc_run_pct") != 100.0 or f("ins_run_pct") != 100.0:
        bad.append("pmu-multiplexed")
    if abs(f("window_s") - o.dur) > 0.01 * o.dur:
        bad.append("window=" + d.get("window_s", "missing"))
    if f("skew_ms", 1e9) > 20 or f("ctl_ms", 1e9) > 50:
        bad.append("skew")
    if f("pkts") <= 0 or not 0.995 <= f("erx_ratio") <= 1.005:
        bad.append("erx_ratio=" + d.get("erx_ratio", "missing"))
    if "gen" in d:
        bad.append("generator=" + d["gen"])
    prov = dict(x.split("=") for x in d.get("prov", "").split(",") if "=" in x)
    path = "cross" if "cross" in prov else "both"
    if prov.get(path) != "0":
        bad.append(f"path-{path}={prov.get(path, 'missing')}")
    if prov.get("full") != "0":
        bad.append(f"evidence-full={prov.get('full', 'missing')}")
    if not o.no_leak and d.get("leak") != "0":
        bad.append("leak=" + d.get("leak", "missing"))
    for c in ("c0", "c1"):
        thr = dict(x.split("=") for x in d.get(c, "").split(",") if "=" in x).get("thr", "0x0")
        if int(thr, 16) & 0xF:
            bad.append(f"throttled-{c}={thr}")
    args = d.get("args", "").split("/")
    kind = d.get("kind")
    if kind == "tcp" and f("sent_bps") < 0.98 * float(args[1]):
        bad.append("tcp-rate=" + d.get("sent_bps", "missing"))
    if kind == "udp" and f("gen_bps") < 0.98 * float(args[1]):
        bad.append("udp-rate=" + d.get("gen_bps", "missing"))
    if kind in ("conn", "mix"):
        rate = float(args[0] if kind == "conn" else args[2])
        if f("conn_fail", 1) != 0:
            bad.append("conn-failed=" + d.get("conn_fail", "missing"))
        if f("conn_win") < 0.98 * rate * f("window_s"):
            bad.append("conn-window=" + d.get("conn_win", "missing"))
    if kind == "mix" and f("lf_bps") < 0.98 * float(args[1]):
        bad.append("long-flow-rate=" + d.get("lf_bps", "missing"))
    print(" ".join(bad))


if __name__ == "__main__":
    main()
