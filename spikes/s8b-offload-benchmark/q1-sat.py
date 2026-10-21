#!/usr/bin/env python3
"""S8b Q1: saturation per series from q1-sweep.sh's output.

Definition (the spike plan's "S8b Q1/Q3 run budget", item 3, amended in
review after the first sweep): the saturated step is the FIRST step that
  - has CPU 2 busy >= 0.95,
  - leaves every endpoint CPU (0, 1, 3) below 0.90, and
  - is followed by a step whose target is at least 10% higher and whose
    forwarded packet rate (router egress, aligned window) is less than 2%
    higher.
Both TCP and UDP use the forwarding plateau; loss is reported, not used.
The 80% load: TCP 0.8 x the step's delivered data rate (iperf3's
whole-test receiver rate, for the generator's -b); UDP 0.8 x the step's
forwarded packet rate (one forwarded packet per datagram), also given as
the iperf3 -b for its payload. A series without such a step is reported
as not demonstrated.
Usage: q1-sat.py OUTPUT
"""
import re
import sys


def runs(path):
    for line in open(path):
        if line.startswith("label=sweep-"):
            yield dict(x.split("=", 1) for x in line.split() if "=" in x)


def main():
    series = {}
    for r in runs(sys.argv[1]):
        m = re.match(r"sweep-(.+)-v([46])-(\d+)([Mk])$", r["label"])
        series.setdefault((m.group(1), m.group(2)), []).append((int(m.group(3)), m.group(4), r))
    for (s, f), steps in series.items():
        udp = s.startswith("udp")
        print(f"== {s} v{f}")
        sat = None
        for i, (t, unit, r) in enumerate(steps):
            c2 = float(r["busy_cpu2"])
            ends = max(float(r[f"busy_cpu{c}"]) for c in (0, 1, 3))
            flat = False
            if i + 1 < len(steps):
                t2, _, r2 = steps[i + 1]
                flat = t2 >= 1.1 * t and float(r2["fwd_pps"]) < 1.02 * float(r["fwd_pps"])
            ok = c2 >= 0.95 and ends < 0.9 and flat
            if ok and sat is None:
                sat = i
            data = r.get("rx_bps_i") if s.endswith("up") or udp else r.get("rx_bps_c")
            print(f"  target {t}{unit}: fwd {int(r['fwd_pps']) / 1e3:6.1f} kpps, data {int(data) / 1e6:7.1f} Mb/s, "
                  f"loss_win {float(r['loss_win']) * 100:.3f}%, cpu0 {r['busy_cpu0']} cpu1 {r['busy_cpu1']} "
                  f"cpu2 {c2} (sirq {r['sirq_cpu2']}) cpu3 {r['busy_cpu3']}, drop2 {r['drop2']}, "
                  f"erx_ratio {r['erx_ratio']}, skew {r['skew_ms']} ms{' <- saturated' if i == sat else ''}")
        if sat is None:
            print("  -> plateau not demonstrated")
            continue
        t, unit, r = steps[sat]
        fwd = int(r["fwd_pps"])
        if udp:
            payload = int(s.split("-")[1])
            load = 0.8 * fwd
            print(f"  -> plateau {fwd / 1e3:.1f} kpps forwarded; 80% = {load / 1e3:.1f} kpps = -b {round(load * payload * 8)}")
        else:
            recv = float(r.get("recv_bps", 0))
            print(f"  -> plateau {fwd / 1e3:.1f} kpps forwarded, {recv / 1e6:.1f} Mb/s delivered; 80% = -b total {round(0.8 * recv)}")


if __name__ == "__main__":
    main()
