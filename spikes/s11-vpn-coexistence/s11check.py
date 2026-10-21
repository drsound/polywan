#!/usr/bin/env python3
"""S11 assertions (S6a round 3's s6check.py with S11's observation points):
compare the flows of one s6tool "flows" run with the observation sets and an
expectation.

s11check.py LABEL EXPECTATION FLOWS.json OBS_DIR

OBS_DIR holds one JSON file per observation point (a = provider of uplink a,
b = provider of uplink b, v = after the VPN server's tunnels, t = after the
WireGuard peer's wg0, x = the leak sink, an undeclared line), each
{"out": [keys of marker packets], "any": [keys of any packet of the flow's
port, SYNs included], "in": [keys of replies to connections that arrived on
an uplink]}, keys "proto:port". Where a flow went is decided by "any"
(outbound) or "in" (inbound); points where its marker payload was seen are
printed as "marker@...". A missing observation file or an empty flow set is
a FAIL.

EXPECTATION, space-separated:
  ok | fail | any | obs
                      every flow succeeds | every flow fails | either, only
                      via is checked | observe only
  via=SPEC            where every flow was seen:
                        -        nowhere (no observation point)
                        a, b, v, t, x, or several joined by "|": exactly one
                                 of them ("-" in the list also allows nowhere)
                        uplink   exactly one of a, b
                        arrival  replies of inbound flows: the provider of the
                                 destination address, and only there
A successful UDP flow must also get its reply from its destination address.
Prints PASS, FAIL or OBS with the flows; exit status 1 on FAIL.
"""
import ipaddress
import json
import os
import sys

POINTS = ("a", "b", "v", "t", "x")
ARRIVAL = {"192.0.2.2": "a", "2001:db8:a::2": "a", "198.51.100.2": "b", "2001:db8:b::2": "b"}
# S11_ARRIVAL="ADDR=POINT,...": more uplink addresses (the NetworkManager VM's).
ARRIVAL.update(dict(kv.split("=", 1) for kv in os.environ.get("S11_ARRIVAL", "").split(",") if "=" in kv))


def norm(addr):
    try:
        return str(ipaddress.ip_address(addr.split("%")[0].removeprefix("::ffff:")))
    except (ValueError, AttributeError):
        return addr


def main():
    label, expectation, flows_file, obs_dir = sys.argv[1:5]
    flows = json.load(open(flows_file))
    obs, missing = {}, []
    for p in POINTS:
        path = os.path.join(obs_dir, p + ".json")
        if os.path.exists(path):
            obs[p] = json.load(open(path))
        else:
            obs[p] = {"out": [], "any": [], "in": []}
            missing.append(p)
    tokens = expectation.split()
    mode = tokens[0]
    via = next((t[4:] for t in tokens if t.startswith("via=")), None)
    problems, lines = [], []
    for f in flows:
        # Flows of pool "in" arrived on an uplink: where their replies left is in the "in" sets.
        inbound = f.get("pool") == "in"
        where = sorted(p for p in POINTS if f["key"] in obs[p]["in" if inbound else "any"])
        marker = sorted(p for p in POINTS if f["key"] in obs[p]["out"])
        state = "ok" if f["ok"] else f["error"]
        extra = ""
        if f["ok"] and f["proto"] == "udp" and norm(f["reply_src"]) != norm(f["dst"]):
            state = "badsrc"
            extra = " reply from %s" % f["reply_src"]
        if not inbound and marker != where:
            extra += " marker@" + ("+".join(marker) or "-")
        lines.append("%s %s %s@%s%s%s" % (f["proto"], f["dst"], state, "+".join(where) or "-",
                                         " seen " + f["seen_as"] if f["seen_as"] else "", extra))
        if mode == "ok" and state != "ok":
            problems.append(f)
        if mode == "fail" and f["ok"]:
            problems.append(f)
        if mode in ("ok", "fail", "any") and via is not None:
            if via == "-":
                good = not where
            elif via == "arrival":
                good = where == [ARRIVAL.get(norm(f["dst"]), "?")]
            else:
                allowed = {"a", "b"} if via == "uplink" else set(via.split("|"))
                good = (len(where) == 1 and where[0] in allowed) or (not where and "-" in allowed)
            if not good and f not in problems:
                problems.append(f)
    if missing:
        lines.insert(0, "observation files missing: " + ",".join(missing))
    if not flows:
        lines.insert(0, "no flows")
    verdict = "FAIL" if missing or not flows else ("OBS" if mode == "obs" else ("FAIL" if problems else "PASS"))
    print("%s [%s] %s (%d flows): %s" % (verdict, label, expectation, len(flows), "; ".join(lines)))
    sys.exit(1 if verdict == "FAIL" else 0)


if __name__ == "__main__":
    main()
