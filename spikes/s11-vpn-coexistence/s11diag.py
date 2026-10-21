#!/usr/bin/env python3
"""S11 q3: the diagnostics prototype (not PolyWAN's code). Reads the
namespace's rules, routes, links and nftables ruleset and prints one finding
per line, "CODE family subject: message":

  D1  a lookup rule PolyWAN's sequence never reaches (after the final guard
      at B + 699), with the remedy when the rule is NetworkManager's
      WireGuard automatic mode
  D2  a rule that is not PolyWAN's inside its range B ... B + 699
  D3  main's own default (per family) through a device that is not an
      uplink or a declared overlay: used (VPN-type), refused (kill switch),
      or ignored (any other kind)
  D4  a mark writer outside PolyWAN that does not preserve its field
  I1  (informational) a foreign rule before B: it takes precedence
  I2  (informational) large specific routes in main through a non-uplink:
      honoured before policies and pinned connections (INV-1)
  I3  (informational) a VPN-type default in main that main does not select

s11diag.py --base B --mask M --uplinks IF,... [--overlays IF,...]
           [--killswitch] [--ignore-tables NAME,...]
"""
import argparse
import ipaddress
import json
import subprocess

VPN_KINDS = {"tun", "ovpn"}
OWN_TABLES = {"polywan", "fault_tolerant_router",
              "s11path", "s6path", "s6ks", "s11ks", "s11bprime"}   # the emulation's tables stand for inet polywan


def ipj(*args):
    r = subprocess.run(["ip", "-j", *args], capture_output=True, text=True)
    try:
        return json.loads(r.stdout or "[]")
    except ValueError:
        return []


def kinds():
    out = {}
    for l in ipj("-d", "link", "show"):
        li = l.get("linkinfo") or {}
        sub = (li.get("info_data") or {}).get("type")
        out[l["ifname"]] = {"kind": li.get("info_kind"), "sub": sub, "ltype": l.get("link_type"),
                            "wg": li.get("info_kind") == "wireguard"}
    return out


def kind_name(k):
    return k.get("sub") or k.get("kind") or k.get("ltype") or "?"


def is_vpn(k):
    return k.get("kind") in VPN_KINDS or k.get("ltype") == "ppp"


def main_choice(fam):
    PREF = {"high": 3, "medium": 2, "low": 1}
    c = []
    for r in ipj(f"-{fam}", "route", "show", "table", "main", "default"):
        if r.get("protocol") == "249":
            continue
        if "nexthops" not in r and {"dead", "linkdown"} & set(r.get("flags", [])):
            continue
        c.append(r)
    key = lambda r: (r.get("metric", 0), -PREF.get(r.get("pref", "medium"), 2))
    c.sort(key=key)
    return c


def nm_active():
    try:
        r = subprocess.run(["nmcli", "-t", "-f", "NAME,DEVICE", "connection", "show", "--active"], capture_output=True, text=True)
    except FileNotFoundError:
        return {}
    out = {}
    for line in (r.stdout or "").splitlines():
        if ":" in line:
            n, d = line.rsplit(":", 1)
            out[d] = n
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base", type=int, default=1000)
    p.add_argument("--mask", type=lambda v: int(v, 0), default=0xff000000)
    p.add_argument("--uplinks", required=True)
    p.add_argument("--overlays", default="")
    p.add_argument("--killswitch", action="store_true")
    p.add_argument("--ignore-tables", default="")
    a = p.parse_args()
    B = a.base
    uplinks = set(filter(None, a.uplinks.split(",")))
    overlays = set(filter(None, a.overlays.split(",")))
    ignore = set(filter(None, a.ignore_tables.split(",")))
    K = kinds()
    nm = None
    out = []

    for fam in (4, 6):
        rules = ipj(f"-{fam}", "rule", "show")
        for r in rules:
            pr = r.get("priority", 0)
            ours = r.get("protocol") == "249"
            table = str(r.get("table", ""))
            if ours or table in ("local",) or (pr in (32766, 32767) and table in ("main", "default")):
                continue
            sel = " ".join(f"{k} {r[k]}" for k in ("src", "dst", "fwmark", "iif", "oif", "uidrange") if k in r)
            if r.get("not"):
                sel = "not " + sel
            if B <= pr <= B + 699:
                out.append(f"D2 v{fam} rule {pr}: a rule that is not PolyWAN's ({sel or 'all'} lookup {table}) sits inside PolyWAN's range {B}-{B + 699}; move it outside or change rule_priority_base")
            elif pr > B + 699 and table not in ("main", "default", "local"):
                msg = f"D1 v{fam} rule {pr}: lookup {table} ({sel or 'all'}) comes after PolyWAN's final rule ({B + 699}): traffic PolyWAN routes never reaches it"
                devs = {x.get("dev") for x in ipj(f"-{fam}", "route", "show", "table", table)}
                wg = [d for d in devs if d and K.get(d, {}).get("wg")]
                if wg:
                    nm = nm if nm is not None else nm_active()
                    prof = nm.get(wg[0], "<profile>")
                    msg += (f"; {wg[0]} is a WireGuard VPN in automatic mode (NetworkManager profile '{prof}'): run "
                            f"nmcli connection modify '{prof}' wireguard.fwmark 0xca6c wireguard.ip4-auto-default-route no "
                            f"wireguard.ip6-auto-default-route no ipv4.route-table 51820 ipv6.route-table 51820, "
                            f"reactivate it and declare it as an [[overlay]]")
                out.append(msg)
            elif pr < B and table not in ("main", "default", "local"):
                out.append(f"I1 v{fam} rule {pr}: lookup {table} ({sel or 'all'}) comes before PolyWAN's rules and takes precedence over them")

        choice = main_choice(fam)
        famname = "IPv4" if fam == 4 else "IPv6"
        if choice:
            best = choice[0]
            dev = best.get("dev")
            tie = len(choice) > 1 and (choice[1].get("metric", 0), choice[1].get("pref")) == (best.get("metric", 0), best.get("pref"))
            if dev and dev not in uplinks and dev not in overlays and dev != "lo" and not tie:
                k = K.get(dev, {})
                kn = kind_name(k)
                if is_vpn(k):
                    what = "a PPP device (VPN provenance unknown: a dial-up line or a PPP-based VPN)" if k.get("ltype") == "ppp" else f"a VPN-type device ({kn})"
                    if a.killswitch:
                        out.append(f"D3 v{fam} {dev}: main's {famname} default route through {dev}, {what}, is not used: the kill switch is on and {dev}'s VPN transport is blocked; declare a WireGuard VPN as an [[overlay]] or turn the kill switch off")
                    else:
                        out.append(f"D3 v{fam} {dev}: main's {famname} default route through {dev}, {what}, is used for traffic that reaches the default stage; earlier policies and rules keep precedence; PolyWAN does not protect against {dev} failing")
                else:
                    out.append(f"D3 v{fam} {dev}: main's {famname} default route through {dev} ({kn}) is ignored: {dev} is not an uplink; declare it as an uplink or remove the route")
            for r in choice[1:]:
                d = r.get("dev")
                if d and d not in uplinks and is_vpn(K.get(d, {})):
                    out.append(f"I3 v{fam} {d}: {d}'s {famname} default route (metric {r.get('metric', 0)}) is not main's choice and is not used")
            tied = [x.get("dev", "?") for x in choice if (x.get("metric", 0), x.get("pref")) == (best.get("metric", 0), best.get("pref"))]
            if tie and dev and any(d not in uplinks for d in tied):
                out.append(f"D3 v{fam} {dev}: main has several {famname} default routes with the same metric ({' '.join(x.get('dev', '?') for x in choice if x.get('metric') == best.get('metric'))}): none is used")
        # Large specific routes through non-uplinks (INV-1).
        big = []
        for r in ipj(f"-{fam}", "route", "show", "table", "main"):
            dst = r.get("dst", "")
            dev = r.get("dev")
            if dst in ("default", "") or not dev or dev in uplinks or dev in overlays:
                continue
            try:
                n = ipaddress.ip_network(dst, strict=False)
            except ValueError:
                continue
            if n.prefixlen <= (7 if fam == 6 else 8):
                big.append(f"{dst}")
        if big:
            out.append(f"I2 v{fam} main: routes {' '.join(sorted(big))} through non-uplinks are honoured before policies and pinned connections (INV-1); they also carry replies of connections arriving on the uplinks and traffic bound to an uplink address")

    # D4: mark writers outside PolyWAN's tables.
    r = subprocess.run(["nft", "-j", "list", "ruleset"], capture_output=True, text=True)
    try:
        rs = json.loads(r.stdout)["nftables"]
    except (ValueError, KeyError):
        rs = []
    for o in rs:
        rule = o.get("rule")
        if not rule or rule.get("table") in OWN_TABLES | ignore:
            continue
        for st in rule.get("expr", []):
            m = st.get("mangle")
            if not m:
                continue
            key = m.get("key", {})
            which = "packet mark" if key.get("meta", {}).get("key") == "mark" else ("conntrack mark" if key.get("ct", {}).get("key") == "mark" else None)
            if not which:
                continue
            val = m.get("value")
            safe = False
            if isinstance(val, int):
                safe = False
            elif isinstance(val, dict) and "|" in val:
                left, orv = val["|"]
                if isinstance(left, dict) and "&" in left and isinstance(left["&"][1], int) and isinstance(orv, int):
                    keep = left["&"][1]
                    safe = (keep & a.mask) == a.mask and (orv & a.mask) == 0
            if not safe:
                out.append(f"D4 - {rule.get('family')} {rule.get('table')} {rule.get('chain')} handle {rule.get('handle')}: writes the {which} without preserving PolyWAN's field ({a.mask:#010x})")
    for line in subprocess.run(["wg", "show", "all", "fwmark"], capture_output=True, text=True).stdout.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] != "off":
            v = int(parts[1], 0)
            if v & a.mask:
                out.append(f"D4 - {parts[0]}: WireGuard's fwmark {v:#x} overlaps PolyWAN's field ({a.mask:#010x})")
    print("\n".join(out) if out else "(no findings)")


if __name__ == "__main__":
    main()
