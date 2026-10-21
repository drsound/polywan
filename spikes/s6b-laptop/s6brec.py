#!/usr/bin/env python3
"""S6b recorder: every event stream of the desktop network stack, timestamped
at arrival with three clocks, plus debounced snapshots for diagnosis.

  s6brec.py OUTDIR [--polywan PATH]

Streams (one thread each, never blocked by snapshots): ip monitor, NetworkManager
D-Bus signals (access-point property noise dropped), kernel and unit journals,
udev net events, rfkill, PolyWAN's event stream (reconnected across restarts,
gaps recorded), ICMP echo and error packets and ARP on every interface (tcpdump). A clock line every second carries CLOCK_REALTIME, MONOTONIC,
BOOTTIME and the boot id, so that a suspend shows as BOOTTIME advancing more
than MONOTONIC. Everything goes to OUTDIR/events.jsonl; snapshots to
OUTDIR/snaps/NNNNN.json. Stops on SIGTERM.
"""
import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time

OUT = sys.argv[1]
POLYWAN = sys.argv[sys.argv.index("--polywan") + 1] if "--polywan" in sys.argv else "/root/spikes/s6b/bin/polywan"
os.makedirs(os.path.join(OUT, "snaps"), exist_ok=True)
BOOT_ID = open("/proc/sys/kernel/random/boot_id").read().strip()
lock = threading.Lock()
evf = open(os.path.join(OUT, "events.jsonl"), "a", buffering=1)
kick = queue.Queue()
stop = threading.Event()


def clocks():
    return {
        "rt": round(time.clock_gettime(time.CLOCK_REALTIME), 6),
        "mono": round(time.clock_gettime(time.CLOCK_MONOTONIC), 6),
        "boot": round(time.clock_gettime(time.CLOCK_BOOTTIME), 6),
    }


def emit(src, data, snap=True):
    rec = clocks()
    rec["src"] = src
    rec["data"] = data
    with lock:
        evf.write(json.dumps(rec, separators=(",", ":")) + "\n")
    if snap:
        kick.put(rec["mono"])


def stream(src, argv, parse=None, keep=None, snap=True, restart=False):
    """Repeated failures (a daemon not running yet) are recorded once, as one
    gap, until the stream delivers a line again."""
    in_gap = False
    while not stop.is_set():
        lines = 0
        try:
            p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        except OSError as e:
            if not in_gap:
                emit(src, {"gap": "spawn failed", "error": str(e)}, snap=False)
            in_gap = True
            p = None
        if p:
            for line in p.stdout:
                line = line.rstrip("\n")
                if not line:
                    continue
                if in_gap or lines == 0:
                    emit(src, {"stream": "up", "pid": p.pid}, snap=False)
                    in_gap = False
                lines += 1
                data = parse(line) if parse else line
                if data is None or (keep and not keep(data)):
                    continue
                emit(src, data, snap)
                if stop.is_set():
                    break
            p.wait()
            if not in_gap:
                emit(src, {"gap": "stream ended", "rc": p.returncode, "lines": lines}, snap=False)
                in_gap = True
        if not restart:
            return
        stop.wait(1.0)


def jparse(line):
    try:
        return json.loads(line)
    except ValueError:
        return {"raw": line}


JKEYS = ("MESSAGE", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER", "PRIORITY", "__MONOTONIC_TIMESTAMP", "__REALTIME_TIMESTAMP", "_BOOT_ID")


def journal_parse(line):
    d = jparse(line)
    if "raw" in d:
        return d
    m = d.get("MESSAGE")
    if isinstance(m, list):  # non-UTF-8 message as bytes
        d["MESSAGE"] = bytes(m).decode("utf-8", "replace")
    return {k: d[k] for k in JKEYS if k in d}


def nm_keep(d):
    """NetworkManager's own signals only: the method calls and returns on the
    bus (the snapshots' nmcli among them) would feed back into snapshots."""
    path = d.get("path", "")
    return (d.get("type") == "signal" and path.startswith("/org/freedesktop/NetworkManager")
            and not path.startswith("/org/freedesktop/NetworkManager/AccessPoint/"))


def udev_thread():
    """udevadm prints blocks separated by blank lines; one event per block."""
    argv = ["udevadm", "monitor", "--udev", "--property", "--subsystem-match=net", "--subsystem-match=usb/usb_device"]
    while not stop.is_set():
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        emit("udev", {"started": "udevadm", "pid": p.pid}, snap=False)
        block = {}
        for line in p.stdout:
            line = line.rstrip("\n")
            if not line:
                if "ACTION" in block:
                    emit("udev", block)
                block = {}
            elif "=" in line and not line.startswith("UDEV "):
                k, v = line.split("=", 1)
                block[k] = v
            elif line.startswith("UDEV "):
                block["_head"] = line
        p.wait()
        emit("udev", {"gap": "stream ended", "rc": p.returncode}, snap=False)
        stop.wait(1.0)


def clock_thread():
    last = clocks()
    while not stop.wait(1.0):
        now = clocks()
        d = {"boot_id": BOOT_ID}
        dm = now["mono"] - last["mono"]
        db = now["boot"] - last["boot"]
        if db - dm > 1.0:
            d["suspend_gap"] = round(db - dm, 3)
        rec = dict(now, src="clock", data=d)
        with lock:
            evf.write(json.dumps(rec, separators=(",", ":")) + "\n")
        if "suspend_gap" in d:
            kick.put(now["mono"])
        last = now


SNAP_CMDS = {
    "link": ["ip", "-d", "-j", "link"],
    "addr": ["ip", "-j", "addr"],
    "route4": ["ip", "-4", "route", "show", "table", "all"],
    "route6": ["ip", "-6", "route", "show", "table", "all"],
    "rule4": ["ip", "-4", "rule"],
    "rule6": ["ip", "-6", "rule"],
    "status": None,  # filled below
    "rfkill": ["rfkill", "-J"],
    "nmdev": ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev"],
    "nmactive": ["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE,STATE", "con", "show", "--active"],
    "resolved": ["resolvectl", "status", "--no-pager"],
    "ev": ["nft", "-j", "list", "table", "inet", "s6bev"],
}
SNAP_CMDS["status"] = [POLYWAN, "status", "--json"]


def snap_thread():
    n = 0
    while not stop.is_set():
        try:
            kick.get(timeout=1.0)
        except queue.Empty:
            continue
        first = time.monotonic()
        # Quiet for 1 s, at most 3 s after the first event of the burst.
        while time.monotonic() - first < 3.0:
            try:
                kick.get(timeout=1.0)
            except queue.Empty:
                break
        n += 1
        snap = clocks()
        for k, argv in SNAP_CMDS.items():
            try:
                r = subprocess.run(argv, capture_output=True, text=True, timeout=5)
                snap[k] = r.stdout if r.returncode == 0 else {"rc": r.returncode, "err": r.stderr.strip()}
            except (OSError, subprocess.TimeoutExpired) as e:
                snap[k] = {"error": str(e)}
        with open(os.path.join(OUT, "snaps", "%05d.json" % n), "w") as f:
            json.dump(snap, f)
        emit("snap", {"n": n}, snap=False)


def term(*_):
    stop.set()
    emit("recorder", {"stop": True}, snap=False)
    os._exit(0)


signal.signal(signal.SIGTERM, term)
signal.signal(signal.SIGINT, term)
emit("recorder", {"start": True, "boot_id": BOOT_ID, "argv": sys.argv}, snap=True)
threads = [
    threading.Thread(target=stream, args=("ip", ["ip", "-ts", "-o", "monitor", "all"]), kwargs={"restart": True}),
    threading.Thread(target=stream, args=("nm", ["busctl", "--system", "monitor", "--json=short", "org.freedesktop.NetworkManager"]), kwargs={"parse": jparse, "keep": nm_keep, "restart": True}),
    threading.Thread(target=stream, args=("kernel", ["journalctl", "-f", "-n", "0", "-k", "-o", "json"]), kwargs={"parse": journal_parse, "restart": True}),
    threading.Thread(target=stream, args=("journal", ["journalctl", "-f", "-n", "0", "-o", "json", "-u", "NetworkManager", "-u", "systemd-resolved", "-u", "s6b-polywan", "-u", "systemd-logind", "-u", "wpa_supplicant", "-u", "docker", "-u", "ModemManager"]), kwargs={"parse": journal_parse, "restart": True}),
    threading.Thread(target=stream, args=("rfkill", ["rfkill", "event"]), kwargs={"restart": True}),
    threading.Thread(target=stream, args=("polywan", [POLYWAN, "events", "--follow", "--json"]), kwargs={"parse": jparse, "restart": True}),
    # PolyWAN's probes and any ICMP error, on every interface (survives a
    # device's removal): the bracket of a silent failure's onset; ARP, for
    # the interface that answers for each address (ARP flux).
    threading.Thread(target=stream, args=("icmp", ["tcpdump", "-i", "any", "-n", "-tt", "-l", "--immediate-mode", "-Q", "inout",
                                                    "arp or icmp or (icmp6 and ip6[40] != 133 and ip6[40] != 134 and ip6[40] != 135 and ip6[40] != 136)"]),
                     kwargs={"snap": False, "restart": True}),
    threading.Thread(target=udev_thread),
    threading.Thread(target=clock_thread),
    threading.Thread(target=snap_thread),
]
for t in threads:
    t.daemon = True
    t.start()
while True:
    time.sleep(3600)
