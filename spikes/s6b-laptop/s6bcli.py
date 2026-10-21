#!/usr/bin/env python3
"""S6b clients: what an ordinary application sees, per family, never bound to
an interface.

  s6bcli.py OUTFILE [--families 4,6] [--period 1.0]

- persistent: one HTTPS connection to Cloudflare's trace endpoint by IP
  literal, one request per period over the same socket; its local address
  and port are logged with every answer. When it fails, it is replaced: the
  replacement is logged as a new connection (conn increments), never as the
  same one surviving.
- fresh-ip and fresh-name: a new connection per period, to the IP literal and
  by name (getaddrinfo for the family, so DNS takes part), 3 s timeout.

Each line of OUTFILE is a JSON record with the three clocks. Stops on SIGTERM.
"""
import json
import signal
import socket
import ssl
import sys
import threading
import time

OUT = sys.argv[1]
FAMS = [int(x) for x in (sys.argv[sys.argv.index("--families") + 1] if "--families" in sys.argv else "4,6").split(",")]
PERIOD = float(sys.argv[sys.argv.index("--period") + 1]) if "--period" in sys.argv else 1.0
HOST = "one.one.one.one"
LIT = {4: "1.1.1.1", 6: "2606:4700:4700::1111"}
AF = {4: socket.AF_INET, 6: socket.AF_INET6}
TIMEOUT = 3.0
CTX = ssl.create_default_context()
lock = threading.Lock()
outf = open(OUT, "a", buffering=1)
stop = threading.Event()


def clocks():
    return {
        "rt": round(time.clock_gettime(time.CLOCK_REALTIME), 6),
        "mono": round(time.clock_gettime(time.CLOCK_MONOTONIC), 6),
        "boot": round(time.clock_gettime(time.CLOCK_BOOTTIME), 6),
    }


def log(**kw):
    rec = clocks()
    rec.update(kw)
    with lock:
        outf.write(json.dumps(rec, separators=(",", ":")) + "\n")


def connect(fam, addr):
    raw = socket.socket(AF[fam], socket.SOCK_STREAM)
    raw.settimeout(TIMEOUT)
    raw.connect((addr, 443))
    s = CTX.wrap_socket(raw, server_hostname=HOST)
    return s


def request(s):
    s.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: keep-alive\r\n\r\n")
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise ConnectionError("closed by peer")
        buf += chunk
    head, body = buf.split(b"\r\n\r\n", 1)
    length = 0
    for h in head.split(b"\r\n"):
        if h.lower().startswith(b"content-length:"):
            length = int(h.split(b":")[1])
    while len(body) < length:
        chunk = s.recv(4096)
        if not chunk:
            raise ConnectionError("closed by peer")
        body += chunk
    for line in body.decode("ascii", "replace").splitlines():
        if line.startswith("ip="):
            return line[3:]
    return None


def persistent(fam):
    conn = 0
    s = None
    local = None
    while not stop.is_set():
        t0 = time.monotonic()
        try:
            if s is None:
                conn += 1
                s = connect(fam, LIT[fam])
                local = s.getsockname()[:2]
                log(kind="persistent", fam=fam, conn=conn, event="connected", local=local[0], lport=local[1])
            pub = request(s)
            log(kind="persistent", fam=fam, conn=conn, ok=True, local=local[0], lport=local[1], pub=pub, rtt=round(time.monotonic() - t0, 4))
        except (OSError, ConnectionError, ssl.SSLError) as e:
            log(kind="persistent", fam=fam, conn=conn, ok=False, local=local[0] if local else None, lport=local[1] if local else None, err=type(e).__name__, errno=getattr(e, "errno", None), msg=str(e)[:120], dt=round(time.monotonic() - t0, 4))
            try:
                if s:
                    s.close()
            except OSError:
                pass
            s = None
        stop.wait(max(0.0, PERIOD - (time.monotonic() - t0)))


def fresh(fam, by_name):
    kind = "fresh-name" if by_name else "fresh-ip"
    while not stop.is_set():
        t0 = time.monotonic()
        s = None
        try:
            if by_name:
                addr = socket.getaddrinfo(HOST, 443, AF[fam], socket.SOCK_STREAM)[0][4][0]
            else:
                addr = LIT[fam]
            s = connect(fam, addr)
            local = s.getsockname()[:2]
            pub = request(s)
            log(kind=kind, fam=fam, ok=True, dst=addr, local=local[0], lport=local[1], pub=pub, dt=round(time.monotonic() - t0, 4))
        except (OSError, ConnectionError, ssl.SSLError) as e:
            log(kind=kind, fam=fam, ok=False, err=type(e).__name__, errno=getattr(e, "errno", None), msg=str(e)[:120], dt=round(time.monotonic() - t0, 4))
        finally:
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        stop.wait(max(0.0, PERIOD - (time.monotonic() - t0)))


def term(*_):
    stop.set()
    log(kind="clients", event="stop")
    outf.flush()
    sys.exit(0)


signal.signal(signal.SIGTERM, term)
signal.signal(signal.SIGINT, term)
log(kind="clients", event="start", fams=FAMS, period=PERIOD)
for fam in FAMS:
    for target, args in ((persistent, (fam,)), (fresh, (fam, False)), (fresh, (fam, True))):
        threading.Thread(target=target, args=args, daemon=True).start()
while not stop.is_set():
    time.sleep(1)
