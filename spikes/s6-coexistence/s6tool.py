#!/usr/bin/env python3
"""Marker traffic for spike S6a.

send DST... [--count N] [--tag T] [--port P] [--src ADDR]
    For each destination, N TCP connections and N UDP datagrams (each from a
    new ephemeral port, so N flows per protocol) to port 7 of a server run by
    ../lib/peer.py serve. Every payload starts with the 8-byte marker
    "S6A-LEAK", which the provider counters match (@ih,0,64): seen on an
    uplink, it is plaintext; seen after a tunnel, it was tunnelled. The
    server answers with the source address it saw, so the summary also
    says whether the flow arrived NATed to an uplink, through the tunnel
    endpoint or untranslated.

flows DST... --state FILE [--pool P] [--proto tcp|udp|both] [--count N]
         [--port P] [--src ADDR] [--tag T] [--timeout S]
    Round 3: the same flows, each identifiable on the wire. Pools "out"
    (20000-28999), "pb" (30000-31999) and "pk" (32000-33999) give every
    flow its own destination port (servers redirect 20000-39999 to port 7),
    so that the observation sets record where each flow left; pool "in"
    (40000-59999) gives every flow its own source port towards --port, for
    connections that arrive on an uplink, whose replies are recorded by
    destination port. FILE keeps the next free port of each pool. Prints a
    JSON list, one object per flow: key, proto, dst, ok, seen_as, reply_src
    (UDP: the source of the reply, which must be the destination), error,
    elapsed (seconds until success or error).

Round 4: --mark M sets SO_MARK on every socket of flows and stream (a local
policy emulated by the application's mark); stream --retry keeps a TCP flow
trying with fresh connections until its end; stream --progress FILE appends
"elapsed sent received epoch" after every interval.

resolve NAME [--server ADDR] [--qtype A|AAAA] [--mark M] [--timeout S]
    One DNS lookup, timed: with --server, a single query over UDP to that
    server (no retry); without it, getaddrinfo through the namespace's
    resolv.conf (the C library's own retries and timeouts). Prints JSON:
    ok, answers or rcode, error, elapsed.
"""
import argparse
import errno
import json
import socket
import struct
import sys
import time
from collections import Counter

MARKER = b"S6A-LEAK"
PORT = 7


def err_name(e):
    if isinstance(e, socket.timeout):
        return "timeout"
    if isinstance(e, OSError) and e.errno:
        return errno.errorcode.get(e.errno, str(e.errno))
    return type(e).__name__


def family_of(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def bind_src(s, src):
    if src:
        s.bind((src, 0))


def one_tcp(dst, tag, timeout, port=PORT, src=None):
    s = socket.socket(family_of(dst), socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        bind_src(s, src)
        s.connect((dst, port))
        s.sendall(MARKER + b" " + tag.encode() + b"\n")
        data = b""
        while data.count(b"\n") < 2:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.split(b"\n")[0].decode(), None
    except OSError as e:
        return None, err_name(e)
    finally:
        s.close()


def one_udp(dst, tag, timeout, port=PORT, src=None):
    s = socket.socket(family_of(dst), socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        bind_src(s, src)
        s.sendto(MARKER + b" " + tag.encode(), (dst, port))
        data, _ = s.recvfrom(4096)
        return data.split(b"\n")[0].decode(), None
    except OSError as e:
        return None, err_name(e)
    finally:
        s.close()


POOLS = {"out": (20000, 28999), "pb": (30000, 31999), "pk": (32000, 33999), "in": (40000, 59999)}


def stream(a):
    """One long flow to a fixed port (29000-29999 by convention): a marker
    every --interval seconds for --seconds; TCP reads the echoes, UDP is
    connected and reads replies when they come. Prints sent, received and
    error counts."""
    import time
    s = socket.socket(family_of(a.dst[0]), socket.SOCK_STREAM if a.proto == "tcp" else socket.SOCK_DGRAM)
    res = {"proto": a.proto, "dst": a.dst[0], "port": a.port, "sent": 0, "received": 0, "errors": Counter()}
    prog = open(a.progress, "a") if a.progress else None
    t_start = time.monotonic()
    try:
        if a.mark:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, struct.pack("I", a.mark))
        if a.src:
            s.bind((a.src, 0))
        s.settimeout(a.timeout)
        s.connect((a.dst[0], a.port))
        s.setblocking(False)
        end = time.monotonic() + a.seconds
        while time.monotonic() < end:
            try:
                s.send(MARKER + b" " + a.tag.encode() + b"\n")
                res["sent"] += 1
            except OSError as e:
                res["errors"][err_name(e)] += 1
                if a.proto == "tcp" and e.errno not in (errno.EAGAIN, errno.ENOBUFS):
                    break
            time.sleep(a.interval)
            if prog:
                prog.write("%.2f %d %d %.3f\n" % (time.monotonic() - t_start, res["sent"], res["received"], time.time()))
                prog.flush()
            try:
                while True:
                    data = s.recv(4096)
                    if not data:
                        raise ConnectionResetError(errno.ECONNRESET, "closed")
                    res["received"] += max(1, data.count(b"\n")) if a.proto == "udp" else data.count(MARKER)
            except BlockingIOError:
                pass
            except OSError as e:
                res["errors"][err_name(e)] += 1
                if a.proto == "tcp":
                    break
    except OSError as e:
        res["errors"][err_name(e)] += 1
    finally:
        s.close()
    print(json.dumps(res, sort_keys=True))


def stream_retry(a):
    """Round 4: a long TCP flow that keeps trying for --seconds. Each attempt is a fresh connection
    that sends a marker every --interval seconds while it lasts; after an error it reconnects one
    --interval later. Prints attempts, established connections, sent, received and errors."""
    import time
    res = {"proto": "tcp", "dst": a.dst[0], "port": a.port, "retry": True, "attempts": 0, "established": 0,
           "sent": 0, "received": 0, "errors": Counter()}
    end = time.monotonic() + a.seconds
    while time.monotonic() < end:
        res["attempts"] += 1
        s = socket.socket(family_of(a.dst[0]), socket.SOCK_STREAM)
        try:
            if a.mark:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, struct.pack("I", a.mark))
            if a.src:
                s.bind((a.src, 0))
            s.settimeout(max(0.2, min(a.timeout, end - time.monotonic())))
            s.connect((a.dst[0], a.port))
            res["established"] += 1
            s.settimeout(max(0.2, a.interval * 5))
            while time.monotonic() < end:
                s.sendall(MARKER + b" " + a.tag.encode() + b"\n")
                res["sent"] += 1
                data = s.recv(4096)
                if not data:
                    raise ConnectionResetError(errno.ECONNRESET, "closed")
                res["received"] += data.count(MARKER)
                time.sleep(a.interval)
        except OSError as e:
            res["errors"][err_name(e)] += 1
            time.sleep(a.interval)
        finally:
            s.close()
    print(json.dumps(res, sort_keys=True))


def take_ports(state, pool, n):
    try:
        with open(state) as f:
            nxt = json.load(f)
    except (OSError, ValueError):
        nxt = {}
    lo, hi = POOLS[pool]
    first = nxt.get(pool, lo)
    if first + n - 1 > hi:
        raise SystemExit(f"pool {pool} exhausted")
    nxt[pool] = first + n
    with open(state, "w") as f:
        json.dump(nxt, f)
    return range(first, first + n)


def one_flow(proto, dst, tag, timeout, port, sport, src, mark=0, dev=None):
    s = socket.socket(family_of(dst), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    s.settimeout(timeout)
    reply_src = None
    try:
        if mark:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, struct.pack("I", mark))
        if dev:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
        if sport or src:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((src or ("::" if ":" in dst else "0.0.0.0"), sport))
        payload = MARKER + b" " + tag.encode()
        if proto == "tcp":
            s.connect((dst, port))
            s.sendall(payload + b"\n")
            data = b""
            while b"\n" not in data:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        else:
            s.sendto(payload, (dst, port))
            data, addr = s.recvfrom(4096)
            reply_src = addr[0]
        return data.split(b"\n")[0].decode(), reply_src, None
    except OSError as e:
        return None, reply_src, err_name(e)
    finally:
        s.close()


def flows(a):
    protos = ["tcp", "udp"] if a.proto == "both" else [a.proto]
    n = len(a.dst) * a.count
    ports = iter(take_ports(a.state, a.pool, n))
    plan = [(d, next(ports)) for d in a.dst for _ in range(a.count)]
    out = []
    for dst, p in plan:
        for proto in protos:
            if a.pool == "in":
                key, port, sport = f"{proto}:{p}", a.port, p
            else:
                key, port, sport = f"{proto}:{p}", p, 0
            t0 = time.monotonic()
            peer, reply_src, err = one_flow(proto, dst, a.tag, a.timeout, port, sport, a.src, a.mark, a.dev)
            out.append({"key": key, "pool": a.pool, "proto": proto, "dst": dst, "ok": err is None, "seen_as": peer,
                        "reply_src": reply_src, "error": err, "elapsed": round(time.monotonic() - t0, 3)})
    print(json.dumps(out))


def dns_query(name, qtype, server, timeout, mark):
    """One query, one datagram, no retry: (answers, rcode)."""
    qt = {"A": 1, "AAAA": 28}[qtype]
    qid = int(time.monotonic() * 1000) & 0xffff
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(l)]) + l.encode() for l in name.rstrip(".").split(".")) + b"\0"
    q += struct.pack(">HH", qt, 1)
    s = socket.socket(family_of(server), socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        if mark:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, struct.pack("I", mark))
        s.connect((server, 53))
        s.send(q)
        r = s.recv(4096)
    finally:
        s.close()
    rid, flags, qd, an = struct.unpack(">HHHH", r[:8])
    i = 12
    for _ in range(qd):  # skip the question
        while r[i]:
            i += r[i] + 1
        i += 5
    answers = []
    for _ in range(an):
        if r[i] & 0xc0 == 0xc0:
            i += 2
        else:
            while r[i]:
                i += r[i] + 1
            i += 1
        t, _, _, ln = struct.unpack(">HHIH", r[i:i + 10])
        i += 10
        if t == qt:
            answers.append(socket.inet_ntop(socket.AF_INET if t == 1 else socket.AF_INET6, r[i:i + ln]))
        i += ln
    return answers, flags & 0xf


def resolve(a):
    t0 = time.monotonic()
    res = {"name": a.name, "server": a.server, "ok": False, "answers": [], "rcode": None, "error": None}
    try:
        if a.server:
            res["answers"], res["rcode"] = dns_query(a.name, a.qtype, a.server, a.timeout, a.mark)
            res["ok"] = res["rcode"] == 0 and bool(res["answers"])
        else:
            fam = socket.AF_INET6 if a.qtype == "AAAA" else socket.AF_INET
            res["answers"] = sorted({x[4][0] for x in socket.getaddrinfo(a.name, 7, fam, socket.SOCK_DGRAM)})
            res["ok"] = bool(res["answers"])
    except socket.gaierror as e:
        res["error"] = "gai:%s" % (e.strerror or e.errno)
    except OSError as e:
        res["error"] = err_name(e)
    res["elapsed"] = round(time.monotonic() - t0, 3)
    print(json.dumps(res, sort_keys=True))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "resolve":
        p = argparse.ArgumentParser()
        p.add_argument("mode", choices=["resolve"])
        p.add_argument("name")
        p.add_argument("--server", default=None)
        p.add_argument("--qtype", choices=["A", "AAAA"], default="A")
        p.add_argument("--mark", type=lambda v: int(v, 0), default=0)
        p.add_argument("--timeout", type=float, default=3.0)
        resolve(p.parse_args())
        return
    if len(sys.argv) > 1 and sys.argv[1] == "flows":
        p = argparse.ArgumentParser()
        p.add_argument("mode", choices=["flows"])
        p.add_argument("dst", nargs="+")
        p.add_argument("--state", required=True)
        p.add_argument("--pool", choices=sorted(POOLS), default="out")
        p.add_argument("--proto", choices=["tcp", "udp", "both"], default="both")
        p.add_argument("--count", type=int, default=2)
        p.add_argument("--port", type=int, default=PORT, help="destination port of pool 'in'")
        p.add_argument("--src", default=None)
        p.add_argument("--tag", default="")
        p.add_argument("--timeout", type=float, default=2.0)
        p.add_argument("--mark", type=lambda v: int(v, 0), default=0)
        p.add_argument("--dev", default=None, help="S11: SO_BINDTODEVICE to this interface")
        flows(p.parse_args())
        return
    if len(sys.argv) > 1 and sys.argv[1] == "stream":
        p = argparse.ArgumentParser()
        p.add_argument("mode", choices=["stream"])
        p.add_argument("dst", nargs=1)
        p.add_argument("--proto", choices=["tcp", "udp"], required=True)
        p.add_argument("--port", type=int, required=True)
        p.add_argument("--seconds", type=float, default=10)
        p.add_argument("--interval", type=float, default=0.2)
        p.add_argument("--timeout", type=float, default=10)
        p.add_argument("--src", default=None)
        p.add_argument("--tag", default="")
        p.add_argument("--mark", type=lambda v: int(v, 0), default=0)
        p.add_argument("--retry", action="store_true", help="TCP: reconnect after every failure until --seconds")
        p.add_argument("--progress", default=None, help="append 'elapsed sent received epoch' after every interval")
        a = p.parse_args()
        if a.retry and a.proto == "tcp":
            stream_retry(a)
        else:
            stream(a)
        return
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["send"])
    p.add_argument("dst", nargs="+")
    p.add_argument("--count", type=int, default=4)
    p.add_argument("--tag", default="")
    p.add_argument("--timeout", type=float, default=1.0)
    p.add_argument("--port", type=int, default=PORT)
    p.add_argument("--src", default=None, help="bind to this source address (same family as every destination)")
    a = p.parse_args()
    out = {}
    for dst in a.dst:
        for proto, fn in (("tcp", one_tcp), ("udp", one_udp)):
            peers, errs = Counter(), Counter()
            for _ in range(a.count):
                peer, err = fn(dst, a.tag, a.timeout, a.port, a.src)
                if err:
                    errs[err] += 1
                else:
                    peers[peer] += 1
            out[f"{proto} {dst}"] = {"ok": sum(peers.values()), "seen_as": dict(peers), "errors": dict(errs)}
    print(json.dumps(out, sort_keys=True))


if __name__ == "__main__":
    main()
