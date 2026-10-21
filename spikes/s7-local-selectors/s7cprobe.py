#!/usr/bin/env python3
"""S7c probe: sockets whose marks and cgroups are reported, one JSON line each.

  s7cprobe.py connect DST [--tag T]        one TCP connection attempt to DST:7
  s7cprobe.py tree DST1 DST2 DST3          a child and a double-forked daemon connect
  s7cprobe.py inherit DST                  connect with the inherited socket on fd 3
  s7cprobe.py setmark VALUE DST            set SO_MARK after creation (root), connect
  s7cprobe.py loop DST INTERVAL            connect every INTERVAL s (a service), forever
  s7cprobe.py listen PORT DST              socket-activated: accept on fd 3, connect to DST per accept

The mark is read back with SO_MARK right after socket(); the SYN's mark is
what the nft table inet s7c records per destination (127.77.0.0/16, port 7,
no listener: the connection is refused at once).
"""
import json
import os
import socket
import sys
import time

SO_MARK = 36


def cgroup():
    with open("/proc/self/cgroup") as f:
        return f.read().strip().split("::", 1)[1]


def out(**kw):
    kw.update(pid=os.getpid(), cgroup=cgroup(), mono=round(time.clock_gettime(time.CLOCK_MONOTONIC), 6))
    print(json.dumps(kw), flush=True)


def mark(s):
    return s.getsockopt(socket.SOL_SOCKET, SO_MARK) & 0xFFFFFFFF


def connect(dst, tag="", s=None):
    s = s or socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    m = mark(s)
    s.settimeout(2)
    try:
        s.connect((dst, 7))
        r = "connected"
    except OSError as e:
        r = type(e).__name__
    out(op="connect", dst=dst, tag=tag, mark=hex(m), result=r)
    s.close()


a = sys.argv
if a[1] == "connect":
    connect(a[2], a[a.index("--tag") + 1] if "--tag" in a else "")
elif a[1] == "tree":
    connect(a[2], "parent")
    if os.fork() == 0:
        connect(a[3], "child")
        os._exit(0)
    os.wait()
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            time.sleep(0.2)
            connect(a[4], "daemon")
            os._exit(0)
        os._exit(0)
    os.wait()
    time.sleep(0.6)
elif a[1] == "inherit":
    connect(a[2], "inherited", socket.socket(fileno=3))
elif a[1] == "setmark":
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    before = mark(s)
    s.setsockopt(socket.SOL_SOCKET, SO_MARK, int(a[2], 0))
    out(op="setmark", before=hex(before), after=hex(mark(s)))
    connect(a[3], "setmark", s)
elif a[1] == "loop":
    while True:
        connect(a[2], "loop")
        time.sleep(float(a[3]))
elif a[1] == "listen":
    ls = socket.socket(fileno=3)
    out(op="listener", mark=hex(mark(ls)))
    while True:
        c, _ = ls.accept()
        out(op="accepted", mark=hex(mark(c)))
        connect(a[3], "per-accept")
        c.close()
