#!/usr/bin/env python3
"""S7c: an emulation of the daemon's side of group attachment (BL-5).

  s7cd.py BINDIR LOGFILE

A control socket (/run/s7c/ctl.sock, mode 0666) takes one JSON request per
connection and answers one JSON line. The caller is identified by
SO_PEERCRED, never by what it claims:

  {"op": "attach-self", "group": G, "level": "scope"|"slice"|"unit", "follow": bool}
      attach group G to the cgroup the caller lives in ("scope", "unit") or to
      its parent slice ("slice", which must be polywan-g-G.slice). A caller
      that is not root must live in its own user manager's subtree
      (user.slice/user-UID.slice/user@UID.service/..., checked by component).
      With "follow", the caller's PID is remembered: when a new scope named
      app-<id>-<that pid>.scope appears in the caller's user manager (Chromium
      and Electron move their browser process there for xdg-desktop-portal),
      the group is attached to it too.
  {"op": "attach-unit", "group": G, "unit": U, "watch": "dbus"|"inotify"|"none"}
      root only: attach to a system unit's current cgroup, and re-attach when
      the unit's cgroup is recreated, watched through systemd's D-Bus signals
      or through inotify on the parent directory.
      With "user": the unit belongs to that user's manager.
  {"op": "watch-app", "group": G, "user": U, "pattern": RE}
      root only: an application selector: every new scope of U's manager
      (app.slice, app-graphical.slice) whose name matches RE gets G.
  {"op": "status"}, {"op": "fail-next"} (root only: the next attachment fails)

Attachment: the target directory is opened, its inode checked against a
fresh resolution of the caller's cgroup, and the loader attaches through that
descriptor (/proc/self/fd/N, inherited), pinning the link under /sys/fs/bpf/s7c/ by inode.
A pin counts as live only while bpftool lists a sock_create program on that
cgroup. Groups are refused on a cgroup that holds another group, or that is an
ancestor or a descendant of another group's cgroup. Requests are serialised.
Every action is logged as a JSON line with CLOCK_MONOTONIC.
"""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time

import dbus
import dbus.mainloop.glib
from gi.repository import GLib

BINDIR, LOG = sys.argv[1], sys.argv[2]
LOADER = os.path.join(BINDIR, "s7a-loader")
CG = "/sys/fs/cgroup"
PINS = "/sys/fs/bpf/s7c"
SOCK = "/run/s7c/ctl.sock"
MASK = 0xFF000000
GROUPS = {"g1": 0xA1000000, "g2": 0xA2000000, "g3": 0xA3000000}
lock = threading.Lock()
logf = open(LOG, "a", buffering=1)
attached = {}  # inode -> {"group", "path"}
follow = {}  # pid -> (group, uid)
units = {}  # unit -> {"group", "watch", "inode"}
fail_next = [False]


def log(**kw):
    kw["mono"] = round(time.clock_gettime(time.CLOCK_MONOTONIC), 6)
    logf.write(json.dumps(kw, separators=(",", ":")) + "\n")


def cgroup_of(pid):
    with open("/proc/%d/cgroup" % pid) as f:
        for line in f:
            if line.startswith("0::"):
                return line[3:].strip()
    raise OSError("no cgroup v2 entry")


def live(path):
    r = subprocess.run(["bpftool", "cgroup", "show", path], capture_output=True, text=True)
    return "sock_create" in r.stdout


def related(a, b):
    a, b = a.rstrip("/") + "/", b.rstrip("/") + "/"
    return a.startswith(b) or b.startswith(a)


def attach_safe(rel, group):
    """For the watchers: a cgroup that vanished before it could be opened is
    an outcome (the program ended first), not a crash of the watcher."""
    try:
        return attach(rel, group)
    except OSError as e:
        return {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}


def attach(rel, group, check_inode=None):
    """Attach GROUP to the cgroup REL (relative to /sys/fs/cgroup)."""
    path = os.path.join(CG, rel.lstrip("/"))
    if fail_next[0]:
        fail_next[0] = False
        return {"ok": False, "error": "injected failure"}
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        st = os.fstat(fd)
        if check_inode is not None and st.st_ino != check_inode:
            return {"ok": False, "error": "cgroup changed during the request"}
        cur = attached.get(st.st_ino)
        if cur and live(path):
            if cur["group"] == group:
                return {"ok": True, "already": True, "path": rel, "inode": st.st_ino}
            return {"ok": False, "error": "cgroup holds group %s" % cur["group"]}
        for ino, a in attached.items():
            if a["group"] != group and related(a["path"], rel) and live(os.path.join(CG, a["path"].lstrip("/"))):
                return {"ok": False, "error": "nested with group %s at %s" % (a["group"], a["path"])}
        os.makedirs(PINS, exist_ok=True)
        pin = os.path.join(PINS, str(st.st_ino))
        if os.path.exists(pin):
            os.unlink(pin)  # a stale pin of a removed cgroup
        r = subprocess.run([LOADER, "attach", "asm", "/proc/self/fd/%d" % fd, hex(MASK), hex(GROUPS[group]), "--pin-link", pin],
                           pass_fds=(fd,), capture_output=True, text=True)
        if r.returncode != 0:
            return {"ok": False, "error": "loader: " + (r.stderr or r.stdout).strip()[-200:]}
        attached[st.st_ino] = {"group": group, "path": rel}
        return {"ok": True, "path": rel, "inode": st.st_ino}
    finally:
        os.close(fd)


def handle(conn):
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, _gid = struct.unpack("3i", creds)
    req = json.loads(conn.makefile().readline() or "{}")
    op = req.get("op")
    t0 = time.clock_gettime(time.CLOCK_MONOTONIC)
    with lock:
        if op == "status":
            return {"ok": True, "attached": {str(k): v for k, v in attached.items()}, "follow": {str(k): v for k, v in follow.items()}, "units": units}
        if op == "fail-next":
            if uid != 0:
                return {"ok": False, "error": "root only"}
            fail_next[0] = True
            return {"ok": True}
        group = req.get("group")
        if group not in GROUPS:
            return {"ok": False, "error": "unknown group"}
        if op == "attach-self":
            rel = cgroup_of(pid)
            parts = rel.strip("/").split("/")
            if uid != 0:
                base = ["user.slice", "user-%d.slice" % uid, "user@%d.service" % uid]
                if parts[:3] != base or len(parts) < 4:
                    return {"ok": False, "error": "caller not in its own user manager's subtree", "cgroup": rel}
            level = req.get("level", "scope")
            if level in ("scope", "unit"):
                leaf = parts[-1]
                if not (leaf.endswith(".scope") or leaf.endswith(".service")):
                    return {"ok": False, "error": "caller not in a scope or service", "cgroup": rel}
                target = rel
            elif level == "slice":
                if len(parts) < 2 or parts[-2] != "polywan-g-%s.slice" % group:
                    return {"ok": False, "error": "caller's slice is not polywan-g-%s.slice" % group, "cgroup": rel}
                target = "/" + "/".join(parts[:-1])
            else:
                return {"ok": False, "error": "unknown level"}
            # The caller is still where it was when the request was resolved.
            if cgroup_of(pid) != rel:
                return {"ok": False, "error": "caller moved during the request"}
            ino = os.stat(os.path.join(CG, target.lstrip("/"))).st_ino
            res = attach(target, group, check_inode=ino)
            if res.get("ok") and req.get("follow"):
                follow[pid] = (group, uid)
                watch_user(uid)
        elif op == "attach-unit":
            if uid != 0:
                return {"ok": False, "error": "root only"}
            unit = req["unit"]
            rel = subprocess.run(sysctl_cmd(req.get("user")) + ["show", "-p", "ControlGroup", "--value", unit], capture_output=True, text=True).stdout.strip()
            if not rel:
                return {"ok": False, "error": "unit has no cgroup"}
            res = attach(rel, group)
            if res.get("ok"):
                units[unit] = {"group": group, "watch": req.get("watch", "none"), "inode": res.get("inode"), "user": req.get("user")}
                if units[unit]["watch"] == "dbus":
                    GLib.idle_add(dbus_watch, unit)
                elif units[unit]["watch"] == "inotify":
                    inotify_watch(unit, os.path.dirname(os.path.join(CG, rel.lstrip("/"))))
        elif op == "watch-app":
            # An application selector: attach GROUP to every new scope of
            # USER's manager whose name matches PATTERN, as it appears.
            if uid != 0:
                return {"ok": False, "error": "root only"}
            app_watch(group, req["user"], req["pattern"])
            res = {"ok": True}
        else:
            return {"ok": False, "error": "unknown op"}
    res["pid"], res["uid"], res["dt"] = pid, uid, round(time.clock_gettime(time.CLOCK_MONOTONIC) - t0, 4)
    return res


def server():
    os.makedirs(os.path.dirname(SOCK), exist_ok=True)
    try:
        os.unlink(SOCK)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(SOCK)
    os.chmod(SOCK, 0o666)
    s.listen(16)
    log(event="listening", sock=SOCK)
    while True:
        conn, _ = s.accept()
        try:
            res = handle(conn)
        except Exception as e:  # noqa: BLE001 - report every failure to the caller
            res = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
        log(event="request", result=res)
        try:
            conn.sendall((json.dumps(res) + "\n").encode())
        except OSError:
            pass
        conn.close()


# --- re-attachment watchers -------------------------------------------------

def sysctl_cmd(user):
    return ["systemctl", "--user", "-M", "%s@" % user] if user else ["systemctl"]


def app_watch(group, user, pattern):
    import pwd
    u = pwd.getpwnam(user).pw_uid
    dirs = [os.path.join(CG, "user.slice/user-%d.slice/user@%d.service/app.slice" % (u, u)),
            os.path.join(CG, "user.slice/user-%d.slice/user@%d.service/app.slice/app-graphical.slice" % (u, u))]
    rx = re.compile(pattern)

    def run():
        p = subprocess.Popen(["inotifywait", "-m", "-q", "-e", "create", "--format", "%w %e %f"] + dirs, stdout=subprocess.PIPE, text=True)
        log(event="app-watch", group=group, pattern=pattern, dirs=dirs)
        for line in p.stdout:
            d, ev, name = line.rstrip("\n").split(" ", 2)
            if "ISDIR" in ev and rx.search(name):
                log(event="app-seen", scope=name)
                with lock:
                    res = attach_safe(os.path.join(d, name)[len(CG):], group)
                log(event="app-attached", scope=name, result=res)
    threading.Thread(target=run, daemon=True).start()

def reattach(unit, how):
    u = units[unit]
    rel = subprocess.run(sysctl_cmd(u.get("user")) + ["show", "-p", "ControlGroup", "--value", unit], capture_output=True, text=True).stdout.strip()
    if not rel:
        return
    with lock:
        res = attach_safe(rel, u["group"])
    if res.get("ok") and not res.get("already"):
        u["inode"] = res["inode"]
        log(event="reattached", unit=unit, how=how, result=res)


def dbus_watch(unit):
    bus = dbus.SystemBus()
    mgr = dbus.Interface(bus.get_object("org.freedesktop.systemd1", "/org/freedesktop/systemd1"), "org.freedesktop.systemd1.Manager")
    mgr.Subscribe()
    path = mgr.GetUnit(unit)

    def changed(iface, props, _inv, **_kw):
        st = props.get("ActiveState")
        if st is not None:
            log(event="dbus", unit=unit, iface=str(iface), active_state=str(st))
            if str(st) in ("activating", "active"):
                reattach(unit, "dbus")

    bus.add_signal_receiver(changed, signal_name="PropertiesChanged", dbus_interface="org.freedesktop.DBus.Properties", path=path)
    log(event="dbus-watch", unit=unit, path=str(path))
    return False


def inotify_watch(unit, parent):
    def run():
        p = subprocess.Popen(["inotifywait", "-m", "-q", "-e", "create", "--format", "%e %f", parent], stdout=subprocess.PIPE, text=True)
        log(event="inotify-watch", unit=unit, dir=parent)
        for line in p.stdout:
            ev, name = line.split(" ", 1)
            if name.strip() == unit and "ISDIR" in ev:
                log(event="inotify", unit=unit, name=name.strip())
                reattach(unit, "inotify")
    threading.Thread(target=run, daemon=True).start()


watched_users = set()


def watch_user(uid):
    """Scopes an application creates for itself land in its user manager's
    app.slice (systemd's default for transient units there)."""
    if uid in watched_users:
        return
    watched_users.add(uid)
    d = os.path.join(CG, "user.slice/user-%d.slice/user@%d.service/app.slice" % (uid, uid)) if uid else os.path.join(CG, "system.slice")

    def run():
        p = subprocess.Popen(["inotifywait", "-m", "-q", "-e", "create", "--format", "%e %f", d], stdout=subprocess.PIPE, text=True)
        log(event="follow-watch", dir=d)
        for line in p.stdout:
            ev, name = line.split(" ", 1)
            name = name.strip()
            m = re.match(r"app-.+-(\d+)\.scope$", name)
            if "ISDIR" in ev and m and int(m.group(1)) in follow:
                group, _ = follow[int(m.group(1))]
                log(event="follow-seen", scope=name)
                with lock:
                    res = attach_safe(os.path.join(d, name)[len(CG):], group)
                log(event="followed", scope=name, result=res)
    threading.Thread(target=run, daemon=True).start()


dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
threading.Thread(target=server, daemon=True).start()
GLib.MainLoop().run()
