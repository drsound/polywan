#!/usr/bin/env python3
"""S9 UDP flows with identifiable packets.

serve [--port 5009]
    echo server on every address (IPv4 and IPv6), replying from the address
    each datagram was sent to (IP_PKTINFO / IPV6_PKTINFO), payload unchanged.
client --src A --sport P --dst D [--dport 5009] [--pps N] [--log FILE]
    one UDP socket bound to (A, P), connected to (D, dport), sending
    "s9 SRC:SPORT SEQ" at N packets per second until SIGTERM; the log gets
    "T S SEQ" for each send and "T R SEQ" for each reply (CLOCK_REALTIME
    seconds, the clock of the harness's other logs); a send error is logged
    as "T E ERRNO". SIGSTOP/SIGCONT pause it (keepalive-only phases).
sipserve --dst SERVER --dport MEDIA [--pps N] [--log FILE]
    a minimal SIP registrar and callee on SERVER:5060: every INVITE gets a
    200 OK whose SDP offers media at SERVER:MEDIA (enough for the kernel's
    SIP helper), every REGISTER a 200 OK; symmetric media (see the function).
sipcall --src A --sport MEDIA --dst SERVER [--pps N] [--log FILE] [--reg S]
    INVITE from A:5060 with media at A:MEDIA; on the 200 OK, RTP-like
    datagrams from A:MEDIA to the answer's media address, logged as client
    (the server's media arriving are the "R" lines); with --reg, a REGISTER
    every S seconds on the signalling socket, logged "T G ok|bad|timeout".
pcap FILE MARK
    reads a tcpdump capture (Ethernet or Linux cooked, IPv4/IPv6 UDP) and
    prints "T SRC DST SPORT DPORT SEQ" for every datagram whose payload
    starts with "s9 MARK " (MARK is SRC:SPORT of the client).
"""
import argparse
import signal
import socket
import struct
import sys
import time

IP_PKTINFO, IPV6_RECVPKTINFO, IPV6_PKTINFO = 8, 49, 50


def serve(args):
    import threading

    def loop(sock, v6):
        level = socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP
        sock.setsockopt(level, IPV6_RECVPKTINFO if v6 else IP_PKTINFO, 1)
        while True:
            data, anc, _flags, peer = sock.recvmsg(4096, 256)
            info = [(lvl, typ, val) for lvl, typ, val in anc if typ == (IPV6_PKTINFO if v6 else IP_PKTINFO)]
            if info and not v6:
                info = [(level, IP_PKTINFO, struct.pack("i4s4s", 0, info[0][2][8:12], b"\0" * 4))]
            elif info:
                info = [(level, IPV6_PKTINFO, info[0][2][:16] + struct.pack("i", 0))]
            try:
                sock.sendmsg([data], info, 0, peer)
            except OSError:
                pass

    u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u4.bind(("0.0.0.0", args.port))
    u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    u6.bind(("::", args.port))
    threading.Thread(target=loop, args=(u6, True), daemon=True).start()
    loop(u4, False)


def client(args):
    fam = socket.AF_INET6 if ":" in args.src else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((args.src, args.sport))
    s.connect((args.dst, args.dport))
    s.setblocking(False)
    log = open(args.log, "a", buffering=1) if args.log else sys.stdout
    mark = f"{args.src}:{args.sport}"
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    seq, period = 0, 1.0 / args.pps
    nxt = time.monotonic()
    while not stop:
        now = time.monotonic()
        if now >= nxt:
            try:
                s.send(f"s9 {mark} {seq}".encode())
                log.write(f"{time.time():.6f} S {seq}\n")
            except OSError as e:
                log.write(f"{time.time():.6f} E {e.errno}\n")
            seq += 1
            nxt += period
            if nxt < now:
                nxt = now + period
        try:
            while True:
                data = s.recv(4096)
                parts = data.split()
                if len(parts) == 3 and parts[0] == b"s9":
                    log.write(f"{time.time():.6f} R {int(parts[2])}\n")
        except BlockingIOError:
            pass
        except OSError as e:
            log.write(f"{time.time():.6f} E {e.errno}\n")
        time.sleep(min(0.002, max(0.0, nxt - time.monotonic())))


def sip_msg(first, src, sport, dst, callid, body, extra=""):
    return (f"{first}\r\n"
            f"Via: SIP/2.0/UDP {src}:{sport};branch=z9hG4bK{callid}\r\n"
            f"From: <sip:caller@{src}>;tag=1\r\n"
            f"To: <sip:callee@{dst}>{extra}\r\n"
            f"Call-ID: {callid}@{src}\r\n"
            f"CSeq: 1 INVITE\r\n"
            f"Contact: <sip:caller@{src}:{sport}>\r\n"
            f"Content-Type: application/sdp\r\n"
            f"Content-Length: {len(body)}\r\n\r\n{body}")


def sdp(addr, port):
    ip = "IP6" if ":" in addr else "IP4"
    return (f"v=0\r\no=- 1 1 IN {ip} {addr}\r\ns=-\r\nc=IN {ip} {addr}\r\nt=0 0\r\n"
            f"m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n")


def sipserve(args):
    """answer every INVITE with 200 OK (media at --dst:--dport, the server's)
    and every REGISTER with 200 OK; media: symmetric RTP, "s9 srv SEQ" at
    --pps to the source the server last received media from; --log gets
    "T RX SEQ SRC:PORT" per received media datagram and "T REG SRC:PORT" per
    REGISTER (the binding incoming calls would be sent to)"""
    import threading
    fam = socket.AF_INET6 if ":" in args.dst else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((args.dst, 5060))
    m = socket.socket(fam, socket.SOCK_DGRAM)
    m.bind((args.dst, args.dport))
    log = open(args.log, "a", buffering=1) if args.log else open("/dev/null", "w")
    peer = []

    def media_rx():
        while True:
            data, src = m.recvfrom(4096)
            parts = data.split()
            if len(parts) == 3 and parts[0] == b"s9":
                log.write(f"{time.time():.6f} RX {int(parts[2])} {src[0]}:{src[1]}\n")
                peer[:] = [src]

    def media_tx():
        seq = 0
        while True:
            if peer:
                try:
                    m.sendto(f"s9 srv {seq}".encode(), peer[0])
                except OSError:
                    pass
                seq += 1
            time.sleep(1.0 / args.pps)

    threading.Thread(target=media_rx, daemon=True).start()
    threading.Thread(target=media_tx, daemon=True).start()
    while True:
        data, src = s.recvfrom(8192)
        head = data.decode(errors="replace").split("\r\n")
        callid = next((h.split(":", 1)[1].strip().split("@")[0] for h in head if h.startswith("Call-ID:")), "x")
        if data.startswith(b"INVITE"):
            s.sendto(sip_msg("SIP/2.0 200 OK", args.dst, 5060, src[0], callid, sdp(args.dst, args.dport), ";tag=2").encode(), src)
        elif data.startswith(b"REGISTER"):
            log.write(f"{time.time():.6f} REG {src[0]}:{src[1]}\n")   # the binding incoming calls would use
            s.sendto(sip_msg("SIP/2.0 200 OK", args.dst, 5060, src[0], callid, "", ";tag=2").replace("CSeq: 1 INVITE", "CSeq: 1 REGISTER").encode(), src)


def sipcall(args):
    """INVITE from (--src, 5060) with media at --sport; on 200 OK, media to the
    server's SDP address and port at --pps until SIGTERM, logged as client()"""
    fam = socket.AF_INET6 if ":" in args.src else socket.AF_INET
    sig = socket.socket(fam, socket.SOCK_DGRAM)
    sig.bind((args.src, 5060))
    sig.settimeout(5)
    host = f"[{args.dst}]" if ":" in args.dst else args.dst
    sig.sendto(sip_msg(f"INVITE sip:callee@{host} SIP/2.0", args.src, 5060, args.dst, "s9call", sdp(args.src, args.sport)).encode(), (args.dst, 5060))
    data, _ = sig.recvfrom(8192)
    text = data.decode(errors="replace")
    maddr = next(l.split()[-1] for l in text.split("\r\n") if l.startswith("c=IN"))
    mport = int(next(l.split()[1] for l in text.split("\r\n") if l.startswith("m=audio")))
    print(f"200 OK: media {maddr}:{mport}", flush=True)
    if args.reg:
        import threading
        log = open(args.log, "a", buffering=1) if args.log else sys.stdout

        def register():
            n = 0
            sig.settimeout(2)
            while True:
                n += 1
                msg = sip_msg(f"REGISTER sip:{host} SIP/2.0", args.src, 5060, args.dst, f"s9reg{n}", "").replace("CSeq: 1 INVITE", "CSeq: 1 REGISTER")
                try:
                    sig.sendto(msg.encode(), (args.dst, 5060))
                    ok = sig.recv(8192).startswith(b"SIP/2.0 200")
                    log.write(f"{time.time():.6f} G {'ok' if ok else 'bad'}\n")
                except OSError:
                    log.write(f"{time.time():.6f} G timeout\n")
                time.sleep(args.reg)

        threading.Thread(target=register, daemon=True).start()
    args.dst, args.dport = maddr, mport
    client(args)


def pcap(args):
    want = f"s9 {args.mark} ".encode()
    with open(args.file, "rb") as f:
        magic = f.read(4)
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        # header: magic, version (2 x u16), thiszone, sigfigs, snaplen, linktype
        link = struct.unpack(endian + "HHiIII", f.read(20))[5]
        while True:
            hdr = f.read(16)
            if len(hdr) < 16:
                break
            sec, frac, incl, _orig = struct.unpack(endian + "IIII", hdr)
            pkt = f.read(incl)
            t = sec + frac / (1e9 if nano else 1e6)
            if link == 1:  # Ethernet
                off, etype = 14, struct.unpack(">H", pkt[12:14])[0]
                while etype == 0x8100:
                    etype = struct.unpack(">H", pkt[off + 2:off + 4])[0]
                    off += 4
            elif link == 113:  # Linux cooked v1
                off, etype = 16, struct.unpack(">H", pkt[14:16])[0]
            elif link == 276:  # Linux cooked v2
                off, etype = 20, struct.unpack(">H", pkt[0:2])[0]
            elif link == 101:  # raw IP
                off, etype = 0, (0x86DD if pkt[0] >> 4 == 6 else 0x0800)
            else:
                sys.exit(f"pcap: unsupported link type {link}")
            if etype == 0x0800:
                ihl = (pkt[off] & 15) * 4
                if pkt[off + 9] != 17:
                    continue
                src = socket.inet_ntop(socket.AF_INET, pkt[off + 12:off + 16])
                dst = socket.inet_ntop(socket.AF_INET, pkt[off + 16:off + 20])
                u = off + ihl
            elif etype == 0x86DD:
                if pkt[off + 6] != 17:
                    continue
                src = socket.inet_ntop(socket.AF_INET6, pkt[off + 8:off + 24])
                dst = socket.inet_ntop(socket.AF_INET6, pkt[off + 24:off + 40])
                u = off + 40
            else:
                continue
            sport, dport = struct.unpack(">HH", pkt[u:u + 4])
            payload = pkt[u + 8:]
            if payload.startswith(want):
                print(f"{t:.6f} {src} {dst} {sport} {dport} {payload.split()[2].decode()}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["serve", "client", "pcap", "sipserve", "sipcall"])
    p.add_argument("file", nargs="?")
    p.add_argument("mark", nargs="?")
    p.add_argument("--port", type=int, default=5009)
    p.add_argument("--src")
    p.add_argument("--sport", type=int)
    p.add_argument("--dst")
    p.add_argument("--dport", type=int, default=5009)
    p.add_argument("--pps", type=float, default=10)
    p.add_argument("--log")
    p.add_argument("--reg", type=float, default=0)
    a = p.parse_args()
    {"serve": serve, "client": client, "pcap": pcap, "sipserve": sipserve, "sipcall": sipcall}[a.mode](a)


if __name__ == "__main__":
    main()
