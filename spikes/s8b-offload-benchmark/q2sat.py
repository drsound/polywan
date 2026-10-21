#!/usr/bin/env python3
"""S8b Q2: the saturation classifier (Q2 plan review, finding 3; driver
review, finding 3), per series of q2-sweep.sh's output.

  q2sat.py OUTPUT...

Every step (one run at a target rate) is classified, in this order:
  receiver   the receiving host's busiest CPU at 0.90 or above, or any
             netdev, softnet, NIC or UDP socket drop or error there; in
             UDP upload, the uplink host's RX FIFO overflow alone (alx
             rx_rxf_ov_drop_packets, every other NIC counter unchanged)
             does not count with a router CPU at 0.95 or above, and the
             step is annotated "downstream FIFO loss" (agreed in review,
             sweep round: at A1's rates it overflows only on a saturated
             router's bursts, downstream of the router's TX counter, and
             the Pi's built-in NIC has pause RX off, so it cannot slow the
             router; a production run with it stays invalid);
  generator  the sending host's busiest CPU at 0.90 or above, or any drop
             or error there;
  link       the egress NIC carried at least 95% of the line's maximum for
             this payload and family (Ethernet: frame + FCS + preamble and
             gap; UDP: 64 B 0.962 / 0.833 Mpps v4 / v6, 512 B 0.216 /
             0.209; TCP: goodput 941 / 928 Mb/s, MSS 1448 / 1428);
  router     a router CPU at 0.95 or above (its cycles over clock x window;
             every NIC interrupt is on CPU 0), or the router losing more
             than 0.1% of its input: its own loss in the data direction
             (rloss, input frames against output frames, aligned locally)
             or any single drop counter (drop_DEV_COUNTER: the USB
             adapter's and the built-in NIC's own counters and root qdiscs,
             one field each; netdev's, one field each; softnet), above 0.1% of
             its input;
  short      the sender's wire rate below 98% of the target with the router
             not saturated and no endpoint limit seen (the generator could
             not reach the target);
  below      none of these.
A wire rate below the target in a "router" step is reported, not held
against the step: the router is saturated and the sender is the one that
gives way.
The plateau (Q1's definition, stated on the actual input): a "router" step
whose actual input (the sender's wire rate in the window; TCP, whose
sender yields to the network: its target, at least 10% higher) is at
least 5% above that of the step before it, while its forwarded rate (router TX
frames) is less than 2% above that step's; or, if the step before does not
qualify, the step after it does so against it. Both steps of the pair must
be free of endpoint limits. The saturation rate is the higher forwarded
rate of the pair (a pair whose forwarded rate falls by more than 2% is
reported as a collapse past the lossless step: the capacity lies in the
step gap, and the load derives from the throughput before the collapse);
the 80% load is 0.8 x that (UDP: frames per second, one
per datagram, also given as iperf3's total -b; TCP: 0.8 x the delivered
data rate of the step with that forwarded rate).
Outcomes per series: router-limited (plateau), link-limited (a "link"
step first: 80% of the demonstrated line capacity, the highest forwarded
rate among link steps; an amendment to Q1's rule), endpoint-limited (a
generator, receiver or short step before any router step: not
demonstrated), unresolved (no router step with a qualifying plateau pair
among all of them). For an unresolved series the predeclared fallback
(driver review 2): 80% of the router-forwarded throughput below
the router-loss threshold (the highest forwarded rate without router
loss; downstream FIFO loss there is disclosed, so not end-to-end
lossless) below the first step whose loss is localised at the router,
labelled FALLBACK, not a saturation. Integrity failures (q2valid.py
--sweep, 10 s windows) are listed, and such a step is not classified.
"""
import os
import re
import subprocess
import sys

LINE = {("64", "4"): 961538, ("64", "6"): 833333, ("512", "4"): 216263, ("512", "6"): 209030}
GOODPUT = {"4": 941e6, "6": 928e6}
HERE = os.path.dirname(os.path.abspath(__file__))
FIFO = ("s8-a/cust", "rx_rxf_ov_drop_packets")


def runs(paths):
    for p in paths:
        for line in open(p, errors="replace"):
            if line.startswith("label=sweep-"):
                r = dict(x.split("=", 1) for x in line.split() if "=" in x)
                r["fifo"] = fifo(os.path.join(p + ".raw", r["label"]))
                yield line.strip(), r


def fifo(d):
    """The uplink host's RX FIFO overflow over the run (its ethtool -S at
    the run's ends), None without both snapshots."""
    snap = []
    for i in (0, 1):
        try:
            snap.append({(n, k): int(v) for n, k, v in (l.split() for l in open(os.path.join(d, f"nic{i}-uplink.txt")))})
        except (OSError, ValueError):
            return None
    return snap[1][FIFO] - snap[0][FIFO] if all(FIFO in s for s in snap) else None


def downstream_fifo(r, util):
    """UDP upload with a router CPU at 0.95 or above, the receiver's whole
    NIC increase in its RX FIFO overflow counter."""
    nic = r.get("u_nicerr", "0")
    return (direction(r)[0] and r["kind"] == "udp" and util >= 0.95 and bool(r["fifo"])
            and nic not in ("missing", "reset") and float(nic) == r["fifo"])


def f(r, k):
    return float(r.get(k, 0))


def direction(r):
    up = not r["args"].endswith(("/R", "/IN"))
    return up, ("c", "u") if up else ("u", "c")


def wire(r):
    up, _ = direction(r)
    return f(r, "wire_c_pps") if up else f(r, "wire_u_pps")


def endpoint(r, h, nic_counts=True):
    errs = sum(f(r, f"{h}_{k}") for k in ("drop", "sockerr", "sndrop") if r.get(f"{h}_{k}", "0") != "missing")
    nic = r.get(f"{h}_nicerr", "0")
    return f(r, f"{h}_busy") >= 0.90 or errs > 0 or (nic_counts and nic != "missing" and nic != "0")


def router_loss(r):
    pi_in = f(r, "in_pps") * f(r, "window_s")
    worst = max([f(r, k) for k in r if k.startswith("drop_")] + [sum(f(r, k) for k in r if k.startswith("sn_drop"))])
    return f(r, "rloss") > 0.001 or worst > 0.001 * pi_in


def classify(r, target_pps):
    up, (snd, rcv) = direction(r)
    util = max(f(r, k) for k in r if k.startswith("util_cpu"))
    if endpoint(r, rcv, nic_counts=not downstream_fifo(r, util)):
        return "receiver", util
    if endpoint(r, snd):
        return "generator", util
    payload = r["args"].split("/")[0]
    if r["kind"] == "udp":
        egress = (f(r, "tx_wana") if up else f(r, "tx_lan")) / f(r, "window_s")
        if egress >= 0.95 * LINE[(payload, r["fam"])]:
            return "link", util
    elif f(r, "recv_bps") >= 0.95 * GOODPUT[r["fam"]]:
        return "link", util
    if util >= 0.95 or router_loss(r):
        return "router", util
    if r["kind"] == "udp" and wire(r) < 0.98 * target_pps:
        return "short", util
    return "below", util


def plateau(a, b):
    """b's actual input at least 5% above a's (TCP, whose sender yields to
    the network: b's target at least 10% above a's), b's forwarded rate
    less than 2% above a's."""
    more = wire(b[2]) >= 1.05 * wire(a[2]) if a[2]["kind"] == "udp" else b[0] >= 1.1 * a[0]
    return more and f(b[2], "fwd_pps") < 1.02 * f(a[2], "fwd_pps")


def main():
    series = {}
    for line, r in runs(sys.argv[1:]):
        m = re.match(r"sweep-(A\d)-(.+)-v([46])-(\d+)([Mk])$", r["label"])
        bad = subprocess.run([sys.executable, os.path.join(HERE, "q2valid.py"), "--dur", "10", "--sweep"],
                             input=line, capture_output=True, text=True).stdout.strip()
        series.setdefault((m.group(1), m.group(2), m.group(3)), []).append((int(m.group(4)), m.group(5), r, bad))
    for (arm, s, fam), steps in sorted(series.items()):
        print(f"== {arm} {s} v{fam}")
        cls = []
        for t, unit, r, bad in steps:
            target = t * 1000 if unit == "k" else t * 1e6
            c, util = classify(r, target) if not bad else ("invalid", 0)
            cls.append(c)
            drops = ",".join(f"{k[5:]}={r[k]}" for k in r if k.startswith("drop_") and r[k] != "0") or "none"
            print(f"  target {t}{unit}: {c:9s} wire {wire(r) / 1e3:6.1f}k, in {f(r, 'in_pps') / 1e3:6.1f}, fwd {f(r, 'fwd_pps') / 1e3:6.1f} kpps, "
                  f"cyc/frame {r.get('cyc_frame')}, util {util:.3f}, rloss {f(r, 'rloss') * 100:.3f}%, drops {drops}, "
                  f"recv {f(r, 'recv_bps') / 1e6:.1f} Mb/s, busy c {r.get('c_busy')} u {r.get('u_busy')}, offl {r.get('offl_post')}"
                  f"{' INVALID ' + bad if bad else ''}"
                  f"{f' (downstream FIFO loss {r['fifo']})' if not bad and downstream_fifo(r, util) else ''}")
        ok = lambda i: cls[i] not in ("generator", "receiver", "short", "invalid")
        routers = [i for i, c in enumerate(cls) if c == "router"]
        first = next((i for i, c in enumerate(cls) if c != "below"), None)
        if first is None:
            print("  -> no router, link or endpoint limit within the steps")
        elif cls[first] in ("generator", "receiver", "short", "invalid"):
            print(f"  -> endpoint-limited or invalid ({cls[first]}) at {steps[first][0]}{steps[first][1]} before any router step: not demonstrated")
        elif cls[first] == "link":
            best = max((x for x, k in zip(steps, cls) if k == "link"), key=lambda x: f(x[2], "fwd_pps"))[2]
            load(s, best, "link-limited: 80% of the demonstrated line capacity")
        else:
            # every router step's neighbouring pairs, in order (driver review 2, finding 3)
            pair = None
            for i in routers:
                for a, b in ((i - 1, i), (i, i + 1)):
                    if 0 <= a and b < len(steps) and ok(a) and ok(b) and plateau(steps[a], steps[b]):
                        pair = (steps[a][2], steps[b][2], steps[i])
                        break
                if pair:
                    break
            if pair:
                at = f"{pair[2][0]}{pair[2][1]}"
                if f(pair[1], "fwd_pps") < 0.98 * f(pair[0], "fwd_pps"):
                    why = f"router-limited, collapse past the lossless step (pair at {at}; capacity in the step gap)"
                else:
                    why = f"router-limited, plateau at {at}"
                load(s, max(pair[:2], key=lambda x: f(x, "fwd_pps")), why)
            else:
                # the predeclared fallback (accepted in driver review 2): 80% of
                # the router-forwarded throughput below the router-loss threshold, below
                # a step whose loss is localised at the router; labelled as such, not
                # as a saturation
                lossy = [i for i in routers if router_loss(steps[i][2])]
                below = [steps[j][2] for j in range(lossy[0]) if cls[j] in ("below", "router") and not router_loss(steps[j][2])] if lossy else []
                if below:
                    load(s, max(below, key=lambda x: f(x, "fwd_pps")),
                         f"unresolved plateau; FALLBACK: router-forwarded throughput below the router-loss threshold, "
                         f"below the router-loss step {steps[lossy[0]][0]}{steps[lossy[0]][1]}")
                else:
                    print("  -> unresolved: no plateau pair and no lossless throughput below a router-loss step")


def load(s, r, why):
    fwd = f(r, "fwd_pps")
    if r["fifo"]:
        why += f" (that step with downstream FIFO loss {r['fifo']}: not end-to-end lossless)"
    if s.startswith("udp"):
        payload = int(s.split("-")[1])
        l = 0.8 * fwd
        print(f"  -> {why}: {fwd / 1e3:.1f} kpps forwarded; 80% = {l / 1e3:.1f} kpps = -b {round(l * payload * 8)}")
    else:
        recv = f(r, "recv_bps")
        print(f"  -> {why}: {fwd / 1e3:.1f} kpps forwarded, {recv / 1e6:.1f} Mb/s delivered; 80% = -b total {round(0.8 * recv)}")


if __name__ == "__main__":
    main()
