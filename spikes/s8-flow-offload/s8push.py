#!/usr/bin/env python3
"""S8a round 2 helpers: endpoints that transmit on their own, a paced
sequence-numbered sender, a capture reader.

serve [--port 9] [--hold S]
    in the internet namespace: UDP (both families) and TCP on PORT. UDP: every
    peer that sent a datagram in the last S seconds (--hold, 10) receives a
    datagram every --period from the address it sent to (IP_PKTINFO),
    whatever it sends.
    TCP: every accepted connection receives a line every --period; what the
    client sends is read and discarded.
client DST --proto udp|tcp --sport P [--port 9] [--period S] --log FILE [--ready F] [--src A]
    a client that sends every --period (independently of what it receives)
    and logs one "echo" event per datagram or line received (s7sock's log
    format, read by s8eg.py log); errors are logged and do not stop it.
    Stops on SIGTERM.
seq DST --sport P [--port 7] [--rate N] [--duration S] [--src A]
    one connected UDP socket sending "S%08d" sequence-numbered datagrams at N
    per second (paced on the monotonic clock), replies ignored; prints the
    scheduled count and the sends that succeeded and failed.
pcap FILE
    "TIME SEQ" for every UDP datagram of FILE (a tcpdump -w capture,
    Ethernet or Linux cooked) whose payload is a sequence number of seq.
"""
import argparse
import errno
import json
import os
import signal
import socket
import struct
import sys
import threading
import time

IP_PKTINFO, IPV6_RECVPKTINFO, IPV6_PKTINFO = 8, 49, 50


def fam(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def serve(a):
    peers = {}  # (v6, peer) -> (pktinfo ancillary, last seen)
    lock = threading.Lock()

    def udp_rx(sock, v6):
        level = socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP
        sock.setsockopt(level, IPV6_RECVPKTINFO if v6 else IP_PKTINFO, 1)
        while True:
            _d, anc, _f, peer = sock.recvmsg(4096, 256)
            info = [v for _l, t, v in anc if t == (IPV6_PKTINFO if v6 else IP_PKTINFO)]
            if not info:
                continue
            if v6:
                reply = [(level, IPV6_PKTINFO, info[0][:16] + struct.pack("i", 0))]
            else:
                reply = [(level, IP_PKTINFO, struct.pack("i4s4s", 0, info[0][8:12], b"\0" * 4))]
            with lock:
                peers[(v6, peer)] = (reply, time.monotonic())

    def udp_tx(socks):
        while True:
            now = time.monotonic()
            with lock:
                items = [(k, v) for k, v in peers.items() if now - v[1] < a.hold]
            for (v6, peer), (reply, _t) in items:
                try:
                    socks[v6].sendmsg([b"p\n"], reply, 0, peer)
                except OSError:
                    pass
            time.sleep(a.period)

    def tcp_conn(conn):
        def drain():
            try:
                while conn.recv(4096):
                    pass
            except OSError:
                pass
        threading.Thread(target=drain, daemon=True).start()
        try:
            while True:
                conn.sendall(b"p\n")
                time.sleep(a.period)
        except OSError:
            conn.close()

    u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u4.bind(("0.0.0.0", a.port))
    u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    u6.bind(("::", a.port))
    for s, v6 in ((u4, False), (u6, True)):
        threading.Thread(target=udp_rx, args=(s, v6), daemon=True).start()
    threading.Thread(target=udp_tx, args=({False: u4, True: u6},), daemon=True).start()
    t = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    t.bind(("::", a.port))
    t.listen(256)
    while True:
        c, _p = t.accept()
        threading.Thread(target=tcp_conn, args=(c,), daemon=True).start()


class Log:
    def __init__(self, path):
        self.f = open(path, "a", buffering=1)
        self.lock = threading.Lock()

    def __call__(self, **kw):
        kw["t"] = round(time.time(), 3)
        with self.lock:
            self.f.write(json.dumps(kw, sort_keys=True) + "\n")


def bound(a, kind):
    s = socket.socket(fam(a.dst), kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    src = a.src or ("::" if ":" in a.dst else "0.0.0.0")
    s.bind((src, a.sport))
    return s


def client(a):
    log = Log(a.log)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    kind = socket.SOCK_STREAM if a.proto == "tcp" else socket.SOCK_DGRAM
    s = bound(a, kind)
    try:
        s.connect((a.dst, a.port))
    except OSError as e:
        log(ev="connect_error", error=errno.errorcode.get(e.errno, str(e)))
        return
    log(ev="connected")
    if a.ready:
        open(a.ready, "w").close()

    def rx():
        f = s.makefile("rb") if kind == socket.SOCK_STREAM else None
        while not stop:
            try:
                if f:
                    if not f.readline():
                        log(ev="error", error="closed")
                        return
                else:
                    s.recv(4096)
                log(ev="echo")
            except OSError as e:
                log(ev="error", error=errno.errorcode.get(e.errno, str(e)))
                time.sleep(a.period)

    threading.Thread(target=rx, daemon=True).start()
    while not stop:
        try:
            s.send(b"c\n")
        except OSError as e:
            log(ev="error", error=errno.errorcode.get(e.errno, str(e)))
        time.sleep(a.period)
    log(ev="end")
    os._exit(0)


def seq(a):
    s = bound(a, socket.SOCK_DGRAM)
    s.connect((a.dst, a.port))
    s.setblocking(False)
    n, step = int(a.rate * a.duration), 1.0 / a.rate
    t0 = time.monotonic()
    ok = err = 0
    for i in range(n):
        d = t0 + i * step - time.monotonic()
        if d > 0:
            time.sleep(d)
        try:
            s.send(b"S%08d" % i)
            ok += 1
        except OSError:
            err += 1
        try:
            while True:
                s.recv(4096)
        except OSError:
            pass
    print(f"sent={n} ok={ok} err={err}")


def pcap(path):
    # Exits non-zero when the capture cannot be decoded (no file header,
    # an unknown link type, a truncated record), so that an empty decoding
    # never passes for an empty capture.
    data = open(path, "rb").read()
    if len(data) < 24:
        sys.exit(f"{path}: no pcap header")
    magic = struct.unpack("<I", data[:4])[0]
    e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
    link = struct.unpack(e + "I", data[20:24])[0]
    i = 24
    while i + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack(e + "IIII", data[i:i + 16])
        pkt = data[i + 16:i + 16 + incl]
        if len(pkt) < incl:
            sys.exit(f"{path}: truncated record")
        i += 16 + incl
        if link == 1:
            et, off = struct.unpack("!H", pkt[12:14])[0], 14
            if et == 0x8100:
                et, off = struct.unpack("!H", pkt[16:18])[0], 18
        elif link == 113:
            et, off = struct.unpack("!H", pkt[14:16])[0], 16
        elif link == 276:
            et, off = struct.unpack("!H", pkt[0:2])[0], 20
        else:
            sys.exit(f"{path}: link type {link} not decoded")
        if et == 0x0800 and pkt[off + 9] == 17:
            udp = off + (pkt[off] & 0xF) * 4
        elif et == 0x86DD and pkt[off + 6] == 17:
            udp = off + 40
        else:
            continue
        pl = pkt[udp + 8:udp + 17]
        if len(pl) == 9 and pl[:1] == b"S" and pl[1:].isdigit():
            ts = sec + frac / (1e9 if nano else 1e6)
            print(f"{ts:.6f} {int(pl[1:])}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["serve", "client", "seq", "pcap"])
    p.add_argument("dst", nargs="?")
    p.add_argument("--proto", default="udp")
    p.add_argument("--sport", type=int, default=0)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--period", type=float, default=0.02)
    p.add_argument("--rate", type=float, default=1000)
    p.add_argument("--duration", type=float, default=3)
    p.add_argument("--hold", type=float, default=10)
    p.add_argument("--src")
    p.add_argument("--log")
    p.add_argument("--ready")
    a = p.parse_args()
    if a.mode == "pcap":
        pcap(a.dst)
        return
    if a.port is None:
        a.port = 7 if a.mode == "seq" else 9
    {"serve": serve, "client": client, "seq": seq}[a.mode](a)


if __name__ == "__main__":
    main()
