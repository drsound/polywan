#!/usr/bin/env python3
"""S8b Q5: one interval attempt as one line of key=value, and its class.

  q5sum.py --label L --fam F --delay MS --a A.txt --b B.txt --cap-a S --cap-b S --sender S
           --ins INS --end-off OFF --del-t T --watch LOG --ct CT --idle 0|1
  q5sum.py --check < LINE   (prints "valid", or "invalid REASONS", or "stop REASONS")

A.txt, B.txt: the paced sender's packets leaving the router through a and b
(--from: the uplink the flow used before the insertion; the covering route
goes through the other one)
("REALTIME SEQ", s8push.py pcap); --cap-a/--cap-b: tcpdump's closing
statistics; --sender: s8push.py seq's "sent=N ok=N err=N". INS: the
inserting program's "M_BEFORE M_AFTER OFF_BEFORE OFF_AFTER RC" (CLOCK_MONOTONIC
around the foreign route insertion; OFF = CLOCK_REALTIME - CLOCK_MONOTONIC);
END-OFF: the same offset at the end; DEL-T: CLOCK_MONOTONIC when the route's
deletion started. Capture times are converted with OFF_AFTER. LOG: the
watcher's log. --idle: whether the watcher was idle before the deletion.

Times in ms from the insertion's return (M_AFTER), unrounded to 1 us:
interval_ms, the last packet through the first uplink after it (0: no stale packet
observed after the return, which bounds the interval by the probe spacing,
gap_ms); first_new_ms, the first packet through the other uplink; notify_ms (the insertion's first event), submit_ms and
done_ms (the first retirement started after that event, and its completion
by PID, done_rc its exit status); nsubmit, retirements started between the
event and the deletion. pre, stale: packets through the first uplink before and after the
insertion; missing: datagrams sent successfully but seen on neither uplink;
missing_near: those absent within 0.5 s of the return; gap_ms: the largest spacing between consecutive egress packets from 100 ms
before to 300 ms after the return; drift_us: the largest change of the
clock offset over the attempt.

Classes. Measurement failures (the attempt is repeated): a failed insertion,
a capture that dropped packets or did not close cleanly, sender errors, a
clock offset change above 0.1 ms, the flow not offloaded through a before
the insertion (fewer than 100 packets through a, or the entry not
offloaded), the watcher not idle when the run ended. System outcomes (kept
in the distribution; outcome=): ok; no-retirement (no retirement started
within 1 s of the event); retirement-failed (its exit status non-zero);
no-switch (no packet through the other uplink after the insertion); no-event (the watcher
saw nothing). A lost notification (OVERRUN) stops the campaign.
"""
import argparse
import re
import sys


def pkts(path):
    out = []
    for line in open(path):
        t, s = line.split()
        out.append((float(t), int(s)))
    return out


def cap_ok(s):
    m = re.search(r"(\d+) packets? dropped by kernel", s)
    return m is not None and m.group(1) == "0"


def summary(o):
    m0, m1, off0, off1, rc = o.ins.split()
    m0, m1, off0, off1 = float(m0), float(m1), float(off0), float(off1)
    endoff, del_t = float(o.end_off), float(o.del_t)
    a = [(t - off1, s) for t, s in pkts(o.a)]
    b = [(t - off1, s) for t, s in pkts(o.b)]
    old, new = (a, b) if o.frm == "a" else (b, a)
    pre = sum(1 for t, _ in old if t < m0)
    stale = [t for t, _ in old if t > m1]
    first_b = min((t for t, _ in new if t >= m0), default=None)
    snd = dict(x.split("=") for x in o.sender.split() if "=" in x)
    missing = int(snd.get("ok", -1)) - len(a) - len(b) if "ok" in snd else -1
    # missing around the transition: sequence numbers absent between the last
    # one seen 0.5 s before the return and the first one seen 0.5 s after it
    seen = {s: t for t, s in a + b}
    lo = max((s for s, t in seen.items() if t <= m1 - 0.5), default=None)
    hi = min((s for s, t in seen.items() if t >= m1 + 0.5), default=None)
    near = sum(1 for k in range(lo, hi) if k not in seen) if lo is not None and hi is not None else -1
    win = sorted(t for t, _ in a + b if m1 - 0.1 <= t <= m1 + 0.3)
    gap = max((y - x for x, y in zip(win, win[1:])), default=None)
    ev = sub = sub_pid = done = done_rc = None
    nsub = overrun = 0
    for line in open(o.watch):
        f = line.split()
        if len(f) < 2 or float(f[0]) < m0:
            continue
        t = float(f[0])
        if f[1] == "OVERRUN" and t <= del_t:
            overrun += 1
        if f[1] == "EV" and ev is None and t <= del_t:
            ev = t
        elif f[1] == "SUBMIT" and ev is not None and t <= del_t:
            nsub += 1
            if sub is None:
                sub, sub_pid = t, f[2]
        elif f[1] == "DONE" and sub_pid is not None and f[2] == sub_pid and done is None:
            done, done_rc = t, f[3]
    ms = lambda x: "-" if x is None else f"{(x - m1) * 1000:.3f}"
    if ev is None:
        outcome = "no-event"
    elif sub is None or sub - ev > 1.0:
        outcome = "no-retirement"
    elif done is None or done_rc != "0":
        outcome = "retirement-failed"
    elif first_b is None:
        outcome = "no-switch"
    else:
        outcome = "ok"
    kv = {"label": o.label, "fam": o.fam, "delay_ms": o.delay, "from": o.frm, "outcome": outcome, "pre": pre, "stale": len(stale),
          "interval_ms": f"{(max(stale) - m1) * 1000:.3f}" if stale else "0.000",
          "first_new_ms": ms(first_b), "notify_ms": ms(ev), "submit_ms": ms(sub), "done_ms": ms(done),
          "done_rc": done_rc if done_rc is not None else "-", "nsubmit": nsub, "overrun": overrun,
          "missing": missing, "missing_near": near, "gap_ms": f"{gap * 1000:.3f}" if gap is not None else "-",
          "sent_ok": snd.get("ok", "-"), "sent_err": snd.get("err", "-"),
          "cap_a": "ok" if cap_ok(o.cap_a) else "bad", "cap_b": "ok" if cap_ok(o.cap_b) else "bad",
          "insert_ms": f"{(m1 - m0) * 1000:.3f}", "insert_rc": rc, "m0": f"{m0:.6f}", "m1": f"{m1:.6f}",
          "off0": f"{off0:.6f}", "off1": f"{off1:.6f}", "endoff": f"{endoff:.6f}",
          "drift_us": f"{max(abs(off1 - off0), abs(endoff - off0)) * 1e6:.1f}", "idle": o.idle,
          "ct": o.ct.replace(" ", ",")}
    return " ".join(f"{k}={v}" for k, v in kv.items())


def check():
    line = [x for x in sys.stdin.read().splitlines() if x.startswith("label=")]
    if not line:
        return "invalid", ["no-result-line"]
    d = dict(x.split("=", 1) for x in line[-1].split() if "=" in x)
    if d.get("overrun", "1") != "0":
        return "stop", ["overrun=" + d.get("overrun", "missing")]
    bad = []
    if d.get("insert_rc") != "0":
        bad.append("insertion-failed")
    if d.get("cap_a") != "ok" or d.get("cap_b") != "ok":
        bad.append(f"capture={d.get('cap_a')}/{d.get('cap_b')}")
    if d.get("sent_err") != "0":
        bad.append("sender-errors=" + d.get("sent_err", "missing"))
    if float(d.get("drift_us", 1e9)) > 100:
        bad.append("clock-drift=" + d.get("drift_us", "missing"))
    if not d.get("ct", "").startswith("offload=1") or int(d.get("pre", 0)) < 100:
        bad.append("not-offloaded-before=" + d.get("ct", "missing"))
    if d.get("idle") != "1":
        bad.append("watcher-not-idle")
    return ("invalid", bad) if bad else ("valid", [])


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--check", action="store_true")
    a.add_argument("--from", dest="frm", choices=["a", "b"], required=False, default="a")
    for k in ("label", "fam", "delay", "a", "b", "cap_a", "cap_b", "sender", "ins", "end_off", "del_t", "watch", "ct", "idle"):
        a.add_argument("--" + k.replace("_", "-"), dest=k, default="")
    o = a.parse_args()
    if o.check:
        try:
            cls, bad = check()
        except Exception as e:   # never accept an attempt the checks could not read
            cls, bad = "invalid", ["validator-exception:" + type(e).__name__]
        print(" ".join([cls] + bad))
        return
    print(summary(o))


if __name__ == "__main__":
    main()
