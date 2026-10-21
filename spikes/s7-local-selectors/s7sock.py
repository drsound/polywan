#!/usr/bin/env python3
"""Socket helper for S7 (servers: peer.py serve on port 7 in inet).

One-shot modes print one JSON object; long modes append one JSON line per
event to --log and stop on SIGTERM.

tcp DST              one TCP connection: peer seen by the server, local
                     address, errno, elapsed time
udp DST              one connected UDP socket, one datagram and its reply
sendto DST           one unconnected UDP socket, one datagram, its reply
icmp DST             one echo over an ICMP datagram socket (ping socket)
tcplong DST          long TCP flow: a line every --period, echo expected
udpconn DST          long connected UDP flow, one datagram every --period
udpunconn DST        long unconnected UDP flow (sendto every --period)
uidswap DST          TCP socket created under euid --create-uid, connected
                     under euid --connect-uid (both from root)
scm DST              TCP socket created by a child running as --create-uid,
                     passed over SCM_RIGHTS, connected by the root parent
listen PORT          TCP echo server with SO_MARK on the listening socket;
                     logs the mark of every accepted socket
getmark FAMILY       create a TCP and a UDP socket, print their SO_MARK
Common options: --mark, --src, --device, --unicast-if, --tos, --sport,
--port (7), --period, --timeout, --log.
"""
import argparse
import array
import errno
import json
import os
import signal
import socket
import struct
import sys
import time

SO_MARK = socket.SO_MARK


def fam(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def err_name(e):
    if isinstance(e, socket.timeout):
        return "timeout"
    if isinstance(e, OSError) and e.errno:
        return errno.errorcode.get(e.errno, str(e.errno))
    return type(e).__name__


def prepare(s, dst, a):
    if a.mark:
        s.setsockopt(socket.SOL_SOCKET, SO_MARK, struct.pack("I", int(a.mark, 0)))  # u32: values above INT_MAX
    if a.device:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, a.device.encode())
    if a.unicast_if:
        idx = socket.if_nametoindex(a.unicast_if)
        if ":" in dst:
            s.setsockopt(socket.IPPROTO_IPV6, 76, struct.pack("!I", idx))  # IPV6_UNICAST_IF
        else:
            s.setsockopt(socket.IPPROTO_IP, 50, struct.pack("!I", idx))  # IP_UNICAST_IF
    if a.tos is not None:
        if ":" in dst:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, int(a.tos, 0))
        else:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, int(a.tos, 0))
    if a.transparent:  # a non-local source (IPv4 routing needs FLOWI_FLAG_ANYSRC)
        if ":" in dst:
            s.setsockopt(socket.IPPROTO_IPV6, 75, 1)  # IPV6_TRANSPARENT
        else:
            s.setsockopt(socket.IPPROTO_IP, 19, 1)  # IP_TRANSPARENT
    if a.src or a.sport:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((a.src or ("::" if ":" in dst else "0.0.0.0"), a.sport))
    s.settimeout(a.timeout)
    return s


def new(dst, kind, a, proto=0):
    return prepare(socket.socket(fam(dst), kind, proto), dst, a)


def local_of(s):
    try:
        return s.getsockname()[0]
    except OSError:
        return None


def out(obj):
    print(json.dumps(obj, sort_keys=True))
    sys.stdout.flush()


# ------------------------------------------------------------- one-shot
def tcp(a):
    t0 = time.monotonic()
    r = {"peer": None, "local": None, "error": None}
    s = new(a.dst, socket.SOCK_STREAM, a)
    try:
        s.connect((a.dst, a.port))
        r["local"] = local_of(s)
        r["peer"] = s.makefile().readline().strip()
    except Exception as e:  # noqa: BLE001 - spike tool
        r["error"] = err_name(e)
        r["local"] = local_of(s)
    finally:
        s.close()
    r["elapsed"] = round(time.monotonic() - t0, 3)
    out(r)


def udp_once(a, connected):
    t0 = time.monotonic()
    r = {"peer": None, "local": None, "error": None, "reply_from": None}
    s = new(a.dst, socket.SOCK_DGRAM, a)
    try:
        if connected:
            s.connect((a.dst, a.port))
            s.send(b"x")
        else:
            s.sendto(b"x", (a.dst, a.port))
        r["local"] = local_of(s)
        data, frm = s.recvfrom(4096)
        r["peer"], r["reply_from"] = data.decode().strip(), frm[0]
    except Exception as e:  # noqa: BLE001
        r["error"] = err_name(e)
        r["local"] = r["local"] or local_of(s)
    finally:
        s.close()
    r["elapsed"] = round(time.monotonic() - t0, 3)
    out(r)


def icmp(a):
    t0 = time.monotonic()
    v6 = ":" in a.dst
    proto = socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP
    r = {"type": None, "reply": False, "local": None, "error": None}
    try:
        s = new(a.dst, socket.SOCK_DGRAM, a, proto)
        r["type"] = "SOCK_DGRAM" if s.type == socket.SOCK_DGRAM else str(s.type)
        hdr = struct.pack("!BBHHH", 128 if v6 else 8, 0, 0, 0, 1) + b"s7"
        s.sendto(hdr, (a.dst, 0))
        r["local"] = local_of(s)
        data, _ = s.recvfrom(4096)
        r["reply"] = data[0] == (129 if v6 else 0)
        s.close()
    except Exception as e:  # noqa: BLE001
        r["error"] = err_name(e)
    r["elapsed"] = round(time.monotonic() - t0, 3)
    out(r)


def uidswap(a):
    r = {"local": None, "peer": None, "error": None}
    os.seteuid(a.create_uid)
    s = socket.socket(fam(a.dst), socket.SOCK_STREAM)
    os.seteuid(0)
    prepare(s, a.dst, a)
    os.seteuid(a.connect_uid)
    try:
        s.connect((a.dst, a.port))
        r["local"] = local_of(s)
        r["peer"] = s.makefile().readline().strip()
    except Exception as e:  # noqa: BLE001
        r["error"] = err_name(e)
    finally:
        os.seteuid(0)
        s.close()
    out(r)


def scm(a):
    p, c = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    pid = os.fork()
    if pid == 0:
        p.close()
        os.setgid(a.create_uid)
        os.setuid(a.create_uid)
        s = socket.socket(fam(a.dst), socket.SOCK_STREAM)
        c.sendmsg([b"fd"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [s.fileno()]))])
        os._exit(0)
    c.close()
    _msg, anc, _f, _addr = p.recvmsg(16, socket.CMSG_LEN(4))
    os.waitpid(pid, 0)
    fd = array.array("i", anc[0][2][:4])[0]
    s = prepare(socket.socket(fileno=fd), a.dst, a)
    r = {"local": None, "peer": None, "error": None}
    try:
        s.connect((a.dst, a.port))
        r["local"] = local_of(s)
        r["peer"] = s.makefile().readline().strip()
    except Exception as e:  # noqa: BLE001
        r["error"] = err_name(e)
    finally:
        s.close()
    out(r)


def getmark(a):
    f = socket.AF_INET6 if a.dst == "6" else socket.AF_INET
    r = {}
    for name, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
        s = socket.socket(f, kind)
        r[name] = hex(s.getsockopt(socket.SOL_SOCKET, SO_MARK) & 0xffffffff)
        s.close()
    out(r)


# ----------------------------------------------------------------- long
class Log:
    def __init__(self, path):
        self.f = open(path, "a", buffering=1) if path else sys.stdout

    def __call__(self, **kw):
        kw["t"] = round(time.time(), 3)
        self.f.write(json.dumps(kw, sort_keys=True) + "\n")


def run_until_term(step, a):
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    end = time.monotonic() + a.duration if a.duration else None
    while not stop and (end is None or time.monotonic() < end):
        step()
        time.sleep(a.period)


def tcplong(a):
    log = Log(a.log)
    s = new(a.dst, socket.SOCK_STREAM, a)
    try:
        s.connect((a.dst, a.port))
        f = s.makefile("rb")
        log(ev="connected", local=local_of(s), peer=f.readline().decode().strip())
    except Exception as e:  # noqa: BLE001
        log(ev="connect_error", error=err_name(e))
        return
    if a.ready:
        open(a.ready, "w").close()

    def step():
        try:
            s.sendall(b"ping\n")
            line = f.readline()
            if not line:
                raise ConnectionResetError(errno.ECONNRESET, "closed")
            log(ev="echo")
        except Exception as e:  # noqa: BLE001
            log(ev="error", error=err_name(e))

    run_until_term(step, a)
    s.close()
    log(ev="end")


def udplong(a, connected):
    log = Log(a.log)
    s = new(a.dst, socket.SOCK_DGRAM, a)
    if connected:
        try:
            s.connect((a.dst, a.port))
        except Exception as e:  # noqa: BLE001
            log(ev="connect_error", error=err_name(e))
            return
    log(ev="start", local=local_of(s))
    if a.ready:
        open(a.ready, "w").close()

    def step():
        try:
            if connected:
                s.send(b"x")
            else:
                s.sendto(b"x", (a.dst, a.port))
            data, frm = s.recvfrom(4096)
            log(ev="echo", peer=data.decode().strip(), local=local_of(s), reply_from=frm[0])
        except Exception as e:  # noqa: BLE001
            log(ev="error", error=err_name(e), local=local_of(s))

    run_until_term(step, a)
    s.close()
    log(ev="end")


def listen(a):
    log = Log(a.log)
    port = int(a.dst)
    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    if a.mark:
        srv.setsockopt(socket.SOL_SOCKET, SO_MARK, struct.pack("I", int(a.mark, 0)))
    srv.bind(("::", port))
    srv.listen(64)
    if a.ready:
        open(a.ready, "w").close()
    while True:
        c, peer = srv.accept()
        log(ev="accepted", peer=peer[0], mark=hex(c.getsockopt(socket.SOL_SOCKET, SO_MARK) & 0xffffffff), local=c.getsockname()[0])
        if os.fork() == 0:
            srv.close()
            try:
                c.sendall((peer[0].removeprefix("::ffff:") + "\n").encode())
                while True:
                    data = c.recv(4096)
                    if not data:
                        break
                    c.sendall(data)
            except OSError as e:
                log(ev="server_error", error=err_name(e))
            os._exit(0)
        c.close()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["tcp", "udp", "sendto", "icmp", "tcplong", "udpconn", "udpunconn",
                                    "uidswap", "scm", "listen", "getmark"])
    p.add_argument("dst")
    p.add_argument("--port", type=int, default=7)
    p.add_argument("--sport", type=int, default=0)
    p.add_argument("--src")
    p.add_argument("--mark")
    p.add_argument("--device")
    p.add_argument("--unicast-if")
    p.add_argument("--tos")
    p.add_argument("--transparent", action="store_true")
    p.add_argument("--timeout", type=float, default=1.0)
    p.add_argument("--period", type=float, default=0.2)
    p.add_argument("--duration", type=float, default=0)
    p.add_argument("--log")
    p.add_argument("--ready")
    p.add_argument("--create-uid", type=int, default=0)
    p.add_argument("--connect-uid", type=int, default=0)
    a = p.parse_args()
    if a.mode == "listen":
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    {
        "tcp": tcp,
        "udp": lambda a: udp_once(a, True),
        "sendto": lambda a: udp_once(a, False),
        "icmp": icmp,
        "tcplong": tcplong,
        "udpconn": lambda a: udplong(a, True),
        "udpunconn": lambda a: udplong(a, False),
        "uidswap": uidswap,
        "scm": scm,
        "listen": listen,
        "getmark": getmark,
    }[a.mode](a)


if __name__ == "__main__":
    main()
