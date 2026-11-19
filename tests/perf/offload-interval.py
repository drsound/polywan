#!/usr/bin/env python3
"""offload-interval.sh's helper: the daemon's log and metrics, one attempt
as one line of key=value, its class, and the report.

  offload-interval.py metric ADDRESS NAME [LABEL=VALUE]
                                               the sum of NAME's samples (with LABEL=VALUE)
  offload-interval.py idle LOG OFFSET          exit 0 and print the new offset
                                               when no retirement runs or waits
  offload-interval.py summary --label L --fam F --from a|b --a A --b B
      --cap-a S --cap-b S --sender S --ins INS --end-off OFF --del-t T
      --log LOG --log-from OFFSET --ct CT --idle-before 0|1 --idle-after 0|1
      --retired "BEFORE AFTER" [--control]
  offload-interval.py check < LINE             "valid", "invalid REASONS" or "stop REASONS"
  offload-interval.py rows OUTPUT PREFIX       the rows labelled PREFIX..., after
                                               checking that every row is whole and unique
  offload-interval.py report OUTPUT

The daemon's log (POLYWAN_LOG=debug) in CLOCK_REALTIME: "offload retirement
event: cause C" for every event while the offload objects are installed,
"offload retirement begins" (with phased=true when it runs in phases: the
removal, on kernels whose flush is conditional a barrier, then the
installation), then "offload retirement completed: cause C", "offload
retirement failed: cause C" or "offload retirement failed after its
removal: cause C"; lost notifications log "netlink notifications were lost
(ENOBUFS)" or "nftables notifications were lost (ENOBUFS)", a dump still
interrupted after its retries "a netlink dump was still interrupted".

summary: A and B are the paced sender's packets leaving through a and b
("REALTIME SEQ", s8push.py pcap); --from the uplink the flow used before
the insertion (the covering route goes through the other one); S the
captures' closing statistics; --sender s8push.py seq's "sent=N ok=N err=N";
INS "M_BEFORE M_AFTER OFF_BEFORE OFF_AFTER RC" (CLOCK_MONOTONIC around the
insertion; OFF = CLOCK_REALTIME - CLOCK_MONOTONIC); --end-off the offset at
the end; --del-t CLOCK_MONOTONIC when the deletion started; CT the flow's
conntrack entry before the insertion ("offload=0|1 via=a|b|- matches=N");
--idle-before and --idle-after whether the daemon was idle before the
attempt and after the deletion. Realtime stamps are converted with
OFF_AFTER. --retired: the daemon's completed retirements of cause
foreign_routing (polywan_offload_retirements_total) before the insertion
and 1 s after the sender's end, before the deletion ("x": a failed read,
the attempt invalid). It counts successful completions only, under the
first cause of their batch: a cross-check, never an outcome. --control:
the daemon ran with its normal log (no debug records): the outcome is the
packets' alone.

Times in ms from the insertion's return, unrounded to 1 us: interval_ms,
the last packet through the first uplink after it (0: none observed, which
bounds the interval by the probe spacing gap_ms); first_new_ms, the first
packet through the other uplink; notify_ms, the daemon's first retirement
event of cause foreign_routing (the insertion's) after the insertion
began, first_cause the cause of its first event of any cause; submit_ms
and done_ms, the first retirement begun at or after the insertion's event
and its end (end: completed, failed, failed-after-removal, or none when
none was logged by the time the daemon was idle again); nsubmit,
retirements begun between that event and the deletion; phased, whether the
first ran in phases; causes, the events' causes in that window; overrun,
the daemon's records of lost notifications in it; resync, those of an
interrupted dump; warnings, the daemon's warnings and errors in it.
pre, stale: packets through the first uplink before and after the
insertion; missing: datagrams sent successfully but seen on neither uplink;
missing_near: those absent within 0.5 s of the return; drift_us: the
largest change of the clock offset over the attempt.

Classes. Measurement failures (repeated): a failed insertion, a capture
that dropped packets, sender errors, a clock offset change above 0.1 ms,
the flow not offloaded or not through its uplink before the insertion (the
entry not offloaded, not unique, its translation on neither uplink, or
fewer than 100 packets through it), the daemon not idle before the attempt
(after the deletion it is recorded: the next attempt waits for it). A lost
notification stops the execution, as in S8b. System outcomes (kept;
outcome=): ok; no-event (no event of the insertion's cause); no-retirement
(none begun after it before the deletion); late-retirement (begun more
than 1 s after it); retirement-failed (its end failed, or none was logged);
no-switch (no packet through the other uplink after the insertion).
With --control: ok (a packet through the other uplink after the
insertion) or no-switch; the counter's change is reported beside it.
"""
import argparse
import datetime
import os
import re
import statistics
import sys
import time

LINE = re.compile(r"^(\d{4}-\d\d-\d\dT[0-9:.]+(?:Z|[+-]\d\d:?\d\d))\s+([A-Z]+)\s+(.*)$")


def stamp(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def log_lines(path, offset):
    """(realtime, level, text, end offset) of every complete line from offset."""
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read()
    pos = offset
    for raw in data.split(b"\n")[:-1]:
        pos += len(raw) + 1
        m = LINE.match(raw.decode(errors="replace"))
        if m:
            yield stamp(m.group(1)), m.group(2), m.group(3), pos


def kind(text):
    # Only the daemon's lifecycle records: "offload retirement failed,
    # retried at once" (a warning) is not an end of its own.
    if "offload retirement event: cause " in text:
        return "event", text.split("offload retirement event: cause ", 1)[1].split()[0]
    if "offload retirement begins" in text:
        return "begin", "phased=true" in text
    if "offload retirement completed: cause " in text:
        return "end", "completed"
    if "offload retirement failed: cause " in text:
        return "end", "failed"
    if "offload retirement failed after its removal: cause " in text:
        return "end", "failed-after-removal"
    if "netlink notifications were lost (ENOBUFS)" in text or "nftables notifications were lost (ENOBUFS)" in text:
        return "overrun", None
    if "a netlink dump was still interrupted" in text:
        return "resync", None
    return None, None


def metric(address, name, label=None):
    import urllib.request
    text = urllib.request.urlopen(f"http://{address}/metrics", timeout=5).read().decode()
    total = None
    want = None
    if label:
        k, v = label.split("=", 1)
        want = f'{k}="{v}"'
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.split("{")[0].split(" ")[0] == name and (want is None or want in line.split(" ")[0]):
            total = (total or 0) + float(line.rsplit(" ", 1)[1])
    if total is None:
        sys.exit(1)
    print(f"{total:g}")


def idle(path, offset):
    begun = ended = 0
    last_begin = last_event = last = None
    end = int(offset)
    for t, _, text, pos in log_lines(path, int(offset)):
        end = pos
        k, _ = kind(text)
        if k in (None, "overrun", "resync"):
            continue
        last = t
        if k == "event":
            last_event = t
        elif k == "begin":
            begun += 1
            last_begin = t
        else:
            ended += 1
    pending = last_event is not None and (last_begin is None or last_event > last_begin)
    if begun != ended or pending or (last is not None and time.time() - last <= 0.3):
        sys.exit(1)
    print(end)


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
    first_new = min((t for t, _ in new if t >= m0), default=None)
    snd = dict(x.split("=") for x in o.sender.split() if "=" in x)
    missing = int(snd.get("ok", -1)) - len(a) - len(b) if "ok" in snd else -1
    seen = {s: t for t, s in a + b}
    lo = max((s for s, t in seen.items() if t <= m1 - 0.5), default=None)
    hi = min((s for s, t in seen.items() if t >= m1 + 0.5), default=None)
    near = sum(1 for k in range(lo, hi) if k not in seen) if lo is not None and hi is not None else -1
    win = sorted(t for t, _ in a + b if m1 - 0.1 <= t <= m1 + 0.3)
    gap = max((y - x for x, y in zip(win, win[1:])), default=None)
    ev = sub = done = first_cause = None
    end = phased = None
    nsub = warnings = overrun = resync = 0
    causes = {}
    for rt, level, text, _ in log_lines(o.log, int(o.log_from)):
        t = rt - off1
        if t < m0 or (t > del_t and sub is None):
            continue
        k, v = kind(text)
        if t <= del_t and level in ("WARN", "ERROR"):
            warnings += 1
        if k == "overrun" and t <= del_t:
            overrun += 1
        if k == "resync" and t <= del_t:
            resync += 1
        if k == "event" and t <= del_t:
            causes[v] = causes.get(v, 0) + 1
            first_cause = first_cause or v
            if ev is None and v == "foreign_routing":
                ev = t
        elif k == "begin" and ev is not None and t <= del_t:
            nsub += 1
            if sub is None:
                sub, phased = t, v
        elif k == "end" and sub is not None and done is None:
            done, end = t, v
    ms = lambda x: "-" if x is None else f"{(x - m1) * 1000:.3f}"
    r0, r1 = o.retired.split()
    retired = int(float(r1)) - int(float(r0)) if "x" not in (r0, r1) else "-"
    if o.control:
        outcome = "no-switch" if first_new is None else "ok"
    elif ev is None:
        outcome = "no-event"
    elif sub is None:
        outcome = "no-retirement"
    elif sub - ev > 1.0:
        outcome = "late-retirement"
    elif end != "completed":
        outcome = "retirement-failed"
    elif first_new is None:
        outcome = "no-switch"
    else:
        outcome = "ok"
    kv = {"label": o.label, "fam": o.fam, "from": o.frm, "outcome": outcome, "pre": pre, "stale": len(stale),
          "interval_ms": f"{(max(stale) - m1) * 1000:.3f}" if stale else "0.000",
          "first_new_ms": ms(first_new), "notify_ms": ms(ev), "submit_ms": ms(sub), "done_ms": ms(done),
          "end": end or "none", "phased": "-" if phased is None else int(phased),
          "nsubmit": nsub, "retired": retired, "first_cause": first_cause or "-", "overrun": overrun, "resync": resync, "causes": ",".join(f"{k}:{v}" for k, v in sorted(causes.items())) or "-",
          "warnings": warnings, "missing": missing, "missing_near": near,
          "gap_ms": f"{gap * 1000:.3f}" if gap is not None else "-",
          "sent_ok": snd.get("ok", "-"), "sent_err": snd.get("err", "-"),
          "cap_a": "ok" if cap_ok(o.cap_a) else "bad", "cap_b": "ok" if cap_ok(o.cap_b) else "bad",
          "insert_ms": f"{(m1 - m0) * 1000:.3f}", "insert_rc": rc, "m1": f"{m1:.6f}",
          "drift_us": f"{max(abs(off1 - off0), abs(endoff - off0)) * 1e6:.1f}",
          "idle_before": o.idle_before, "idle_after": o.idle_after,
          "ct": o.ct.replace(" ", ",")}
    print(" ".join(f"{k}={v}" for k, v in kv.items()))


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
    ct = d.get("ct", "")
    if "offload=1" not in ct or "matches=1" not in ct or "via=-" in ct or int(d.get("pre", 0)) < 100:
        bad.append(f"not-offloaded-before={ct},pre={d.get('pre')}")
    if d.get("idle_before") != "1":
        bad.append("daemon-not-idle")
    if d.get("retired") == "-":
        bad.append("metric-read-failed")
    return ("invalid", bad) if bad else ("valid", [])


KEYS = ("label", "fam", "from", "outcome", "pre", "stale", "interval_ms", "first_new_ms", "notify_ms", "submit_ms",
        "done_ms", "end", "phased", "nsubmit", "retired", "first_cause", "overrun", "resync", "causes", "warnings", "missing",
        "missing_near", "gap_ms", "sent_ok", "sent_err", "cap_a", "cap_b", "insert_ms", "insert_rc", "m1", "drift_us",
        "idle_before", "idle_after", "ct")
OUTCOMES = ("ok", "no-event", "no-retirement", "late-retirement", "retirement-failed", "no-switch")


def rows(path, prefix):
    """The valid rows labelled PREFIX..., and the highest attempt number of
    any label in OUTPUT or OUTPUT.invalid; exits on a row that is not whole
    or valid, or a label used twice."""
    seen = set()
    n = top = 0
    data = open(path).read()
    if data and not data.endswith("\n"):
        sys.exit(f"{path}: the last row is not whole")
    for i, l in enumerate(data.splitlines(), 1):
        d = dict(x.split("=", 1) for x in l.split() if "=" in x)
        m = re.fullmatch(r"v([46])-a(\d+)", d.get("label", ""))
        if (tuple(d) != KEYS or not m or d["fam"] != m.group(1) or d["outcome"] not in OUTCOMES
                or d["idle_before"] != "1" or not d["ct"].startswith("offload=1,") or "matches=1" not in d["ct"]):
            sys.exit(f"{path}:{i}: not a whole valid row")
        float(d["interval_ms"])
        if d["label"] in seen:
            sys.exit(f"{path}:{i}: label {d['label']} twice")
        seen.add(d["label"])
        n += d["label"].startswith(prefix)
        top = max(top, int(m.group(2)))
    if os.path.exists(path + ".invalid"):
        for l in open(path + ".invalid"):
            top = max([top] + [int(x) for x in re.findall(r"label=v[46]-a(\d+)", l)])
    print(n, top)


def report(path):
    rows = [dict(x.split("=", 1) for x in l.split()) for l in open(path) if l.startswith("label=")]
    labels = [r["label"] for r in rows]
    if len(set(labels)) != len(labels):
        print("ERROR duplicate labels")
    for f in ("4", "6"):
        r = [x for x in rows if x["fam"] == f]
        if not r:
            continue
        outs = {k: sum(1 for x in r if x["outcome"] == k) for k in sorted({x["outcome"] for x in r})}
        good = [x for x in r if x["outcome"] == "ok"]
        iv = sorted(float(x["interval_ms"]) for x in good)
        q = lambda p: iv[min(len(iv) - 1, round(p * (len(iv) - 1)))] if iv else float("nan")
        med = lambda k: statistics.median(v) if (v := [float(x[k]) for x in good if x[k] != "-"]) else float("nan")
        causes = {}
        for x in r:
            for c in x["causes"].split(","):
                if ":" in c:
                    k, v = c.split(":")
                    causes[k] = causes.get(k, 0) + int(v)
        failed = len(r) - len(good)
        print(f"v{f}: {len(r)} observations, outcomes {outs}; "
              f">= 50 ms or not ok {sum(v >= 50 for v in iv) + failed}, > 200 ms or not ok {sum(v > 200 for v in iv) + failed}")
        if iv:
            print(f"    interval (ok): median {statistics.median(iv):.3f} ms, p99 {q(0.99):.3f}, max {iv[-1]:.3f}; "
                  f"no stale packet after the return {sum(1 for x in good if x['stale'] == '0')}")
            milestones = (f"first event {med('notify_ms'):.3f}, retirement begun {med('submit_ms'):.3f}, ended {med('done_ms'):.3f}, "
                          if any(x["notify_ms"] != "-" for x in good) else "daemon milestones not logged (CONTROL=1), ")
            print(f"    medians from the insertion's return: {milestones}"
                  f"first packet through the new uplink {med('first_new_ms'):.3f} ms; insertion command {med('insert_ms'):.3f} ms")
            thirds = [good[i * len(good) // 3:(i + 1) * len(good) // 3] for i in range(3)]
            print("    run order, interval median per third: " + ", ".join(
                f"{statistics.median(float(x['interval_ms']) for x in t):.3f}" for t in thirds if t))
        print(f"    retirements begun per insertion {dict(sorted({k: sum(1 for x in r if x['nsubmit'] == k) for k in {x['nsubmit'] for x in r}}.items()))}; "
              f"completed retirements of the insertion's cause (counter) {dict(sorted({k: sum(1 for x in r if x['retired'] == k) for k in {x['retired'] for x in r}}.items()))}; in phases {sum(1 for x in r if x['phased'] == '1')} of {len(r)}; first cause other than foreign_routing {sum(1 for x in r if x['first_cause'] not in ('foreign_routing', '-'))}; event causes {causes}; "
              f"attempts with daemon warnings {sum(1 for x in r if x['warnings'] != '0')}, with an interrupted dump {sum(1 for x in r if x['resync'] != '0')}, "
              f"not idle after the deletion {sum(1 for x in r if x['idle_after'] != '1')}")
        print(f"    missing datagrams within 0.5 s of the return: median {statistics.median(int(x['missing_near']) for x in r)}, "
              f"max {max(int(x['missing_near']) for x in r)}; whole attempt median {statistics.median(int(x['missing']) for x in r)}")
    inv = path + ".invalid"
    if os.path.exists(inv):
        n = sum(1 for _ in open(inv))
        print(f"measurement failures repeated: {n} (in {inv})")


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "metric":
        metric(*args)
    elif cmd == "idle":
        idle(*args)
    elif cmd == "check":
        try:
            cls, bad = check()
        except Exception as e:  # never accept an attempt the checks could not read
            cls, bad = "invalid", ["validator-exception:" + type(e).__name__]
        print(" ".join([cls] + bad))
    elif cmd == "rows":
        rows(*args)
    elif cmd == "report":
        report(*args)
    elif cmd == "summary":
        a = argparse.ArgumentParser()
        a.add_argument("--from", dest="frm", choices=["a", "b"], default="a")
        a.add_argument("--control", action="store_true")
        for k in ("label", "fam", "a", "b", "cap_a", "cap_b", "sender", "ins", "end_off", "del_t", "log", "log_from", "ct",
                  "idle_before", "idle_after", "retired"):
            a.add_argument("--" + k.replace("_", "-"), dest=k, default="")
        summary(a.parse_args(args))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
