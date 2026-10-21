#!/usr/bin/env python3
"""S6b q8: what the companion can learn about the current network from
NetworkManager's D-Bus API, as the desktop user (no root).

  q8-identity.py snapshot      one JSON object: global state and, per device,
                               the identity candidates and per-device connectivity
  q8-identity.py check         snapshot plus PASS/FAIL/OBS lines

The watch part (signals during W1-W3, E1-E2, A1-A2) is `gdbus monitor --system
--dest org.freedesktop.NetworkManager`, run as the user by q8-watch.sh: it
uses match rules, not eavesdropping, so it needs no privilege.
"""
import json
import os
import subprocess
import sys

import dbus

NM = "org.freedesktop.NetworkManager"
P = "org.freedesktop.DBus.Properties"
bus = dbus.SystemBus()
CONN = {0: "unknown", 1: "none", 2: "portal", 3: "limited", 4: "full"}
DEVTYPE = {1: "ethernet", 2: "wifi", 14: "generic", 29: "wireguard", 30: "wifi-p2p", 13: "bridge", 5: "bt", 8: "modem", 32: "loopback"}


def props(path, iface):
    o = bus.get_object(NM, path)
    return o.GetAll(iface, dbus_interface=P)


def py(v):
    if isinstance(v, (dbus.Array, list)):
        return [py(x) for x in v]
    if isinstance(v, (dbus.Dictionary, dict)):
        return {str(k): py(x) for k, x in v.items()}
    if isinstance(v, dbus.Boolean):
        return bool(v)
    if isinstance(v, (dbus.Byte,)):
        return int(v)
    if isinstance(v, (dbus.Int32, dbus.UInt32, dbus.Int64, dbus.UInt64, dbus.Int16, dbus.UInt16)):
        return int(v)
    if isinstance(v, dbus.ObjectPath):
        return str(v)
    if isinstance(v, dbus.String):
        return str(v)
    return v


def gateway_mac(ifname, gw):
    if not gw:
        return None
    r = subprocess.run(["ip", "-j", "neigh", "show", "dev", ifname, gw], capture_output=True, text=True)
    try:
        n = json.loads(r.stdout or "[]")
        return n[0].get("lladdr") if n else None
    except ValueError:
        return None


def snapshot():
    m = props("/org/freedesktop/NetworkManager", NM)
    out = {
        "uid": os.getuid(),
        "nm_version": str(m.get("Version")),
        "connectivity": CONN.get(int(m["Connectivity"]), int(m["Connectivity"])),
        "connectivity_check_available": bool(m.get("ConnectivityCheckAvailable", False)),
        "connectivity_check_enabled": bool(m.get("ConnectivityCheckEnabled", False)),
        "connectivity_check_uri": str(m.get("ConnectivityCheckUri", "")),
        "primary_connection": str(m.get("PrimaryConnection")),
        "devices": [],
    }
    for dp in m["Devices"]:
        d = props(dp, NM + ".Device")
        dt = int(d["DeviceType"])
        if dt == 32:
            continue
        dev = {
            "path": str(dp),
            "interface": str(d["Interface"]),
            "ip_interface": str(d["IpInterface"]),
            "type": DEVTYPE.get(dt, dt),
            "state": int(d["State"]),
            "hw_address": str(d.get("HwAddress", "")),
            "ip4_connectivity": CONN.get(int(d.get("Ip4Connectivity", 0))),
            "ip6_connectivity": CONN.get(int(d.get("Ip6Connectivity", 0))),
        }
        if dt == 1:
            w = props(dp, NM + ".Device.Wired")
            dev["perm_hw_address"] = str(w.get("PermHwAddress", ""))
        if dt == 2:
            w = props(dp, NM + ".Device.Wireless")
            dev["perm_hw_address"] = str(w.get("PermHwAddress", ""))
            ap = str(w.get("ActiveAccessPoint", "/"))
            if ap != "/":
                a = props(ap, NM + ".AccessPoint")
                dev["ssid"] = bytes(int(b) for b in a["Ssid"]).decode("utf-8", "replace")
                dev["bssid"] = str(a["HwAddress"])
                dev["frequency"] = int(a["Frequency"])
                dev["wpa_flags"] = int(a["WpaFlags"])
                dev["rsn_flags"] = int(a["RsnFlags"])
        ac = str(d.get("ActiveConnection", "/"))
        if ac != "/":
            c = props(ac, NM + ".Connection.Active")
            dev["connection_id"] = str(c["Id"])
            dev["connection_uuid"] = str(c["Uuid"])
            dev["connection_type"] = str(c["Type"])
            dev["is_primary"] = ac == out["primary_connection"]
        i4 = str(d.get("Ip4Config", "/"))
        if i4 != "/":
            dev["gateway4"] = str(props(i4, NM + ".IP4Config").get("Gateway", ""))
            dev["gateway4_mac"] = gateway_mac(dev["ip_interface"], dev["gateway4"])
        i6 = str(d.get("Ip6Config", "/"))
        if i6 != "/":
            dev["gateway6"] = str(props(i6, NM + ".IP6Config").get("Gateway", ""))
            dev["gateway6_mac"] = gateway_mac(dev["ip_interface"], dev["gateway6"])
        d4 = str(d.get("Dhcp4Config", "/"))
        if d4 != "/":
            opts = py(props(d4, NM + ".DHCP4Config")["Options"])
            dev["dhcp4_server_identifier"] = opts.get("dhcp_server_identifier")
            dev["dhcp4_domain_name"] = opts.get("domain_name")
            dev["dhcp4_lease_time"] = opts.get("dhcp_lease_time")
        d6 = str(d.get("Dhcp6Config", "/"))
        dev["dhcp6"] = d6 != "/"
        out["devices"].append(dev)
    return out


if __name__ == "__main__":
    s = snapshot()
    if sys.argv[1:] == ["snapshot"]:
        print(json.dumps(s, indent=1))
        sys.exit(0)
    ok = lambda c, t: print(("PASS " if c else "FAIL ") + t)
    ok(s["uid"] != 0, "q8: read as an unprivileged user (uid %d)" % s["uid"])
    ok(bool(s["devices"]), "q8: NetworkManager's devices readable without privilege")
    print("OBS  q8: global connectivity %s, check available %s, enabled %s, uri %s" % (s["connectivity"], s["connectivity_check_available"], s["connectivity_check_enabled"], s["connectivity_check_uri"]))
    for d in s["devices"]:
        keys = ("interface", "type", "connection_id", "connection_uuid", "ssid", "bssid", "frequency", "rsn_flags", "gateway4", "gateway4_mac", "gateway6", "gateway6_mac", "dhcp4_server_identifier", "dhcp4_domain_name", "dhcp4_lease_time", "dhcp6", "ip4_connectivity", "ip6_connectivity", "hw_address", "perm_hw_address", "is_primary")
        print("OBS  q8 device: " + ", ".join("%s=%s" % (k, d.get(k)) for k in keys if k in d))
        if d.get("connection_uuid"):
            ok(d.get("ip4_connectivity") is not None, "q8: per-device IPv4 connectivity readable on %s (%s)" % (d["interface"], d.get("ip4_connectivity")))
