#!/usr/bin/env python3
"""One unconnected UDP socket marked at creation (argv[1]), kept open: for
every destination read on stdin, send a datagram to port 7 and print "ok"
or "error ERRNO" when the reply arrives or fails (S7b q11)."""
import socket
import struct
import sys

s = None
for line in sys.stdin:
    d = line.strip()
    if s is None:
        s = socket.socket(socket.AF_INET6 if ":" in d else socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, struct.pack("I", int(sys.argv[1], 0)))
        s.settimeout(1)
    try:
        s.sendto(b"x", (d, 7))
        s.recvfrom(100)
        print("ok", flush=True)
    except OSError as e:
        print("error", e.errno, flush=True)
