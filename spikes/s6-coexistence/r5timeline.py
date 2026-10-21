#!/usr/bin/env python3
"""Round 5: a timeline of the router, sampled every --interval seconds (run in
the router's namespace). One line per sample:

  <epoch> st=<tailscaled BackendState> t52=<IPv4 default in table 52: 0/1>
  wghs=<WireGuard's latest handshake epoch> <s5obs counters> rej=<stages' rejections>

r5timeline.py --tailscale BIN --socket SOCK --out FILE [--interval 0.2]
"""
import argparse
import json
import subprocess
import time


def run(*args, timeout=2):
    try:
        return subprocess.run(list(args), capture_output=True, text=True, timeout=timeout).stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def counters(table):
    try:
        d = json.loads(run("nft", "-j", "list", "counters", "table", "inet", table) or "{}")
    except ValueError:
        return None
    return {o["counter"]["name"]: o["counter"]["packets"] for o in d.get("nftables", []) if "counter" in o}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tailscale", required=True)
    p.add_argument("--socket", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--interval", type=float, default=0.2)
    a = p.parse_args()
    out = open(a.out, "a", buffering=1)
    while True:
        t = time.time()
        st = "-"
        try:
            st = json.loads(run(a.tailscale, "--socket=" + a.socket, "status", "--json", timeout=1) or "{}").get("BackendState", "-") or "-"
        except ValueError:
            pass
        t52 = 1 if "default" in run("ip", "-4", "route", "show", "table", "52", "default") else 0
        hs = (run("wg", "show", "wg0", "latest-handshakes").split() or ["-", "-"])[-1]
        obs = counters("s5obs")
        ks = counters("polywan") or {}
        rej = sum(v for k, v in ks.items() if k.startswith(("rej_", "drop_")))
        obs_s = " ".join("%s=%d" % kv for kv in sorted(obs.items())) if obs is not None else "s5obs=missing"
        out.write("%.3f st=%s t52=%d wghs=%s %s rej=%d\n" % (t, st, t52, hs, obs_s, rej))
        time.sleep(max(0.0, a.interval - (time.time() - t)))


if __name__ == "__main__":
    main()
