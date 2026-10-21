#!/usr/bin/env python3
"""S9: where a flow's identifiable packets went around a deletion.

s9trace.py LOG PCAP_OLD PCAP_NEW MARK T_ACK
    LOG: the client's s9udp.py log ("T S SEQ" per send); PCAP_OLD, PCAP_NEW:
    captures at the customer side of the old and the new provider; MARK:
    SRC:SPORT of the client; T_ACK: the deletion's acknowledgement time.
    Prints one line: generated_after (sent after T_ACK), after_on_old (of
    those, seen at the old provider: must be 0), inflight_on_old (sent
    before T_ACK, seen at the old provider after it), old_before (packets
    seen at the old provider before T_ACK: the old capture worked), last_old
    (the last old packet's capture time minus T_ACK), first_new (the first
    packet sent after T_ACK seen at the new provider, minus T_ACK), new_seen
    (packets sent after T_ACK seen at the new provider), and over a window
    both counts share, from T_ACK to 0.1 s before the new capture's last
    packet: window (packets sent in it) and missing (of those, seen at
    neither provider: capture loss or a third path; must be 0). Only
    outbound packets (to the echo server's port 5009) are counted. A capture
    that cannot be decoded is an error (exit 1), never zero packets.
"""
import subprocess
import sys

log, old, new, mark, t_ack = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], float(sys.argv[5])
here = __file__.rsplit("/", 1)[0]
sent = {}
for line in open(log):
    p = line.split()
    if len(p) == 3 and p[1] == "S":
        sent[int(p[2])] = float(p[0])


def seen(pcap):
    r = subprocess.run([sys.executable, f"{here}/s9udp.py", "pcap", pcap, mark], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"error: cannot decode {pcap}: {r.stderr.strip()}")
    # outbound only: towards the echo server's port (replies carry the same payload)
    return [(float(p[0]), int(p[5])) for p in (l.split() for l in r.stdout.splitlines()) if len(p) == 6 and p[4] == "5009"]


o, n = seen(old), seen(new)
after = {s for s, t in sent.items() if t > t_ack}
after_old = [s for t, s in o if s in after]
inflight = [s for t, s in o if s not in after and t > t_ack]
old_before = sum(1 for t, _ in o if t <= t_ack)
last_old = max((t for t, _ in o), default=None)
first_new = min((t for t, s in n if s in after), default=None)
end = max((t for t, _ in n), default=t_ack) - 0.1
window = {s for s, t in sent.items() if t_ack < t <= end}
missing = window - {s for _, s in n} - {s for _, s in o}
fmt = lambda x: "-" if x is None else f"{x - t_ack:+.3f}"
print(f"generated_after={len(after)} after_on_old={len(after_old)} inflight_on_old={len(inflight)} old_before={old_before} "
      f"last_old={fmt(last_old)} first_new={fmt(first_new)} new_seen={sum(1 for t, s in n if s in after)} "
      f"window={len(window)} missing={len(missing)}")
