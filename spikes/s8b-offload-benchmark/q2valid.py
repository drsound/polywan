#!/usr/bin/env python3
"""S8b Q2: is one measured run valid? (s8bvalid.py for three hosts; Q2
plan review, findings 4, 5, 8, 9)

  q2valid.py --dur SECS [--base SECS] [--sweep] < LINE   (one q2sum.py line)

Prints nothing if the run is valid, else the reasons, space-separated.
Integrity (every run): both perf control acknowledgements (window and
baseline); PMU counted the whole window (no multiplexing); the window (and
the baseline) lasted its duration within 1%; snapshot skew at most 20 ms
and perf control at most 50 ms; the remote samples aligned (no alignment
error, samples at least 1 s before and after the window, no gap above
1 s inside it, clock offset bound at most 50 ms and drift at most 20 ms
on both hosts); counters consistent (traffic forwarded; endpoint receive
within 0.5% of the router's TX frames; the NICs' own TX frame counters
within 0.5% of netdev's); the generator's summary parsed and its exit
status 0; no packet crossed providers and no evidence update failed; leak
sink zero; no throttling or under-voltage now (get_throttled bits 0-3) and
the clock at 1.5 GHz; the client host's sleep inhibitor held before and
after.
Also (driver review): no failed driver step; perf counted all four
CPUs (window and baseline); the baseline's timing, no residual traffic in
it (at most 100 frames) and positive adjusted cycles; no sampling defect;
every data stream (matched by its client port with iperf3's report)
offloaded after the warm-up and after the window in A2, no entry
offloaded in A1.
Load and headroom (block runs, not --sweep): the generator reached 98% of
its target (UDP: whole-test sent rate and the window's offered rate
within 2% of the target; TCP: whole-test sent rate); the router's own
loss in the data direction at most 0.1% (equal delivered work); headroom
at both endpoints (busiest CPU below 0.90; no netdev, softnet, NIC or UDP
socket drop or error on either generator host).
Any malformed field or exception rejects the run (exit status 1).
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
    a.add_argument("--base", type=float, default=0)
    a.add_argument("--sweep", action="store_true")
    o = a.parse_args()
    lines = [x for x in sys.stdin.read().strip().splitlines() if x.startswith("label=")]
    if not lines:
        print("no-result-line")
        return
    d = dict(x.split("=", 1) for x in lines[-1].split() if "=" in x)
    bad = []
    f = lambda k, default=0.0: float(d.get(k, default))
    kv = lambda k: dict(x.split("=") for x in d.get(k, "").split(",") if "=" in x)
    if d.get("ack") != "ack+ack":
        bad.append("ack=" + d.get("ack", "missing"))
    if "measure_fail" in d:
        bad.append("measure-failed=" + d["measure_fail"])
    if f("cyc_run_pct") != 100.0 or f("ins_run_pct") != 100.0:
        bad.append("pmu-multiplexed")
    if d.get("perf_cpus") != "4/4":
        bad.append("perf-cpus=" + d.get("perf_cpus", "missing"))
    if abs(f("window_s") - o.dur) > 0.01 * o.dur:
        bad.append("window=" + d.get("window_s", "missing"))
    if o.base:
        if d.get("base_ack") != "ack+ack" or f("base_run_pct") != 100.0:
            bad.append("baseline-perf")
        if abs(f("base_s") - o.base) > 0.01 * o.base:
            bad.append("baseline-window=" + d.get("base_s", "missing"))
        if f("base_cpus") != 4 or f("base_skew_ms", 1e9) > 20 or f("base_ctl_ms", 1e9) > 50:
            bad.append("baseline-timing")
        if f("base_pkts", 1e9) > 100:   # ARP/ND only: no residual test traffic
            bad.append("baseline-traffic=" + d.get("base_pkts", "missing"))
        if f("cyc_adj") <= 0:
            bad.append("adjusted-cycles=" + d.get("cyc_adj", "missing"))
    if f("skew_ms", 1e9) > 20 or f("ctl_ms", 1e9) > 50:
        bad.append("skew")
    if "remote" in d:
        bad.append("remote=" + d["remote"])
    for h in ("c", "u"):
        if d.get(f"{h}_samp_err") != "none":
            bad.append(f"{h}-samples={d.get(h + '_samp_err', 'missing')}")
    for h in ("c", "u"):
        before, after, gap = (float(x) for x in d.get(f"{h}_samp", "0/0/1e9").split("/"))
        if before < 1 or after < 1 or gap > 1:
            bad.append(f"{h}-sampling={d.get(h + '_samp', 'missing')}")
        if f(f"bound_{h}", 1e9) > 0.05 or f(f"drift_{h}", 1e9) > 0.02:
            bad.append(f"{h}-clock")
    if f("pkts") <= 0 or not 0.995 <= f("erx_ratio") <= 1.005:
        bad.append("erx_ratio=" + d.get("erx_ratio", "missing"))
    if not 0.995 <= f("hw_ratio") <= 1.005:
        bad.append("hw_ratio=" + d.get("hw_ratio", "missing"))
    args = d.get("args", "").split("/")
    kind = d.get("kind")
    streams = int(args[2] if kind == "udp" else args[0])
    for k in ("offl_pre", "offl_post"):   # the data streams accelerated in A2 only (driver reviews 1 and 2, finding 2)
        off, n = (int(x) for x in d.get(k, "-1/-1").split("/"))
        other = int(d.get(k + "_other", "-1/0").split("/")[0])
        if n != streams:
            bad.append(f"{k}-streams={off}/{n}")
        elif d.get("arm") == "A1" and (off != 0 or other != 0):
            bad.append(f"{k}-A1={off}/{n}+{other}")
        elif d.get("arm") == "A2" and off != streams:
            bad.append(f"{k}-A2={off}/{n}")
    if "gen" in d:
        bad.append("generator=" + d["gen"])
    if d.get("gen_rc") != "0":
        bad.append("generator-rc=" + d.get("gen_rc", "missing"))
    prov = kv("prov")
    if prov.get("cross") != "0":
        bad.append("path-cross=" + prov.get("cross", "missing"))
    if prov.get("full") != "0":
        bad.append("evidence-full=" + prov.get("full", "missing"))
    if d.get("leak") != "0":
        bad.append("leak=" + d.get("leak", "missing"))
    for c in ("c0", "c1"):
        cond = kv(c)
        if int(cond.get("thr", "0xff"), 16) & 0xF:
            bad.append(f"throttled-{c}={cond.get('thr')}")
        if abs(float(cond.get("arm_hz", 0)) - 1.5e9) > 0.01e9:
            bad.append(f"clock-{c}={cond.get('arm_hz')}")
    if d.get("inhibit") != "1/1":
        bad.append("inhibit=" + d.get("inhibit", "missing"))
    if not o.sweep:
        if kind == "udp":
            if f("gen_bps") < 0.98 * float(args[1]):
                bad.append("udp-rate=" + d.get("gen_bps", "missing"))
            if not 0.98 <= f("rate_ratio") <= 1.02:   # the window's offered rate (finding 4)
                bad.append("udp-window-rate=" + d.get("rate_ratio", "missing"))
        elif kind == "tcp":
            if f("sent_bps") < 0.98 * float(args[1]):
                bad.append("tcp-rate=" + d.get("sent_bps", "missing"))
        else:
            bad.append("kind=" + str(kind))
        if f("rloss", 1) > 0.001:   # equal delivered work: the router's own loss, aligned locally
            bad.append("router-loss=" + d.get("rloss", "missing"))
        for h in ("c", "u"):
            if f(f"{h}_busy", 1) >= 0.90:
                bad.append(f"{h}-headroom={d.get(h + '_busy', 'missing')}")
            drops = [d.get(f"{h}_{k}", "missing") for k in ("drop", "sockerr", "sndrop", "nicerr")]
            if any(x != "0" for x in drops):
                bad.append(f"{h}-drops={'/'.join(drops)}")
    print(" ".join(bad))


if __name__ == "__main__":
    main()
