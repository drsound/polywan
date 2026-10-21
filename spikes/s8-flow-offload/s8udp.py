#!/usr/bin/env python3
"""S8a UDP helpers.

mix DST --sport P [--port 7]
    one connected UDP socket: 20 small datagrams (the flow is admitted after
    the first reply), then 5 large ones (3000 bytes, fragmented), then, for
    IPv6, 5 small ones carrying a destination options header; prints
    "small=N large=N dstopts=N" (answers received per phase).
spoof SRC SPORT DST DPORT
    one UDP datagram with a forged source address, payload "SPOOF", sent from
    a raw socket (IPv4 header included; IPv6 by IPPROTO_RAW).
"""
import argparse
import socket
import struct
import time


def phase(s, n, send):
    got = 0
    for _ in range(n):
        send()
        try:
            s.recv(4096)
            got += 1
        except OSError:
            pass
        time.sleep(0.05)
    return got


def mix(a):
    v6 = ":" in a.dst
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("::" if v6 else "0.0.0.0", a.sport))
    s.connect((a.dst, a.port))
    s.settimeout(1.0)
    out = {"small": phase(s, 20, lambda: s.send(b"x")), "large": phase(s, 5, lambda: s.send(b"L" * 3000))}
    if v6:
        # Destination options header: next header and length are set by the
        # kernel's layout; one PadN option fills the 8 bytes.
        opts = bytes([0, 0, 1, 4, 0, 0, 0, 0])
        anc = [(socket.IPPROTO_IPV6, socket.IPV6_DSTOPTS, opts)]
        out["dstopts"] = phase(s, 5, lambda: s.sendmsg([b"d"], anc))
    print(" ".join(f"{k}={v}" for k, v in out.items()))


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def spoof(a):
    payload = b"SPOOF"
    if ":" in a.src:
        src, dst = socket.inet_pton(socket.AF_INET6, a.src), socket.inet_pton(socket.AF_INET6, a.dst)
        ulen = 8 + len(payload)
        udp = struct.pack("!HHHH", a.sport, a.dport, ulen, 0) + payload
        pseudo = src + dst + struct.pack("!I3xB", ulen, 17)
        udp = udp[:6] + struct.pack("!H", csum(pseudo + udp) or 0xFFFF) + udp[8:]
        ip = struct.pack("!IHBB", 6 << 28, ulen, 17, 64) + src + dst
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
        s.sendto(ip + udp, (a.dst, 0))
    else:
        src, dst = socket.inet_aton(a.src), socket.inet_aton(a.dst)
        ulen = 8 + len(payload)
        udp = struct.pack("!HHHH", a.sport, a.dport, ulen, 0) + payload
        pseudo = src + dst + struct.pack("!BBH", 0, 17, ulen)
        udp = udp[:6] + struct.pack("!H", csum(pseudo + udp) or 0xFFFF) + udp[8:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + ulen, 0, 0, 64, 17, 0, src, dst)
        ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        s.sendto(ip + udp, (a.dst, 0))
    print("sent")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["mix", "spoof"])
    p.add_argument("args", nargs="*")
    p.add_argument("--sport", type=int, default=0)
    p.add_argument("--port", type=int, default=7)
    a = p.parse_args()
    if a.mode == "mix":
        a.dst = a.args[0]
        mix(a)
    else:
        a.src, a.sport, a.dst, a.dport = a.args[0], int(a.args[1]), a.args[2], int(a.args[3])
        spoof(a)


if __name__ == "__main__":
    main()
