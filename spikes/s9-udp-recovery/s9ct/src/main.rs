//! S9: the recovery deleter, label writer and reset of the provenance design
//! (`bl3-slots-draft.md` §9), over raw ctnetlink.
//!
//!   s9ct dump [--mark V --mask M] [--save FILE]
//!   s9ct recover --mark V --mask M --h4 IDS --d4 0|1 --h6 IDS --d6 0|1
//!                [--batch N] [--pause FIFO]
//!   s9ct delete --from FILE [--wrong-id]
//!   s9ct label --from FILE (--set BITS | --clear BITS | --raw HEX [--rawmask HEX])
//!   s9ct reset --mask M --uplinks IDS [--uplink ID] --local-addrs FILE
//!              --downlink-routes FILE --nat MAP --recovery 0|1 --rules-ready 0|1
//!              [--dry-run] [--batch N]
//!   s9ct clear-member ID [--stop-after N]
//!
//! IDS: comma-separated uplink ids (1-63), or "-" for none. BITS:
//! comma-separated label bit numbers. MAP: "ID:4+6,ID:4" (the families each
//! uplink translates). Records (`dump`, `--save`, `--from`): one line per
//! entry, `key=value` fields separated by spaces, the original tuple first.
//!
//! Label layout (§9.2): member bit 64 + id, R = bit 64, F = bit 63; PolyWAN
//! owns bits 63-127. Labels are 16 bytes, bit n in byte n / 8, bit n % 8
//! (the kernel's `unsigned long` words, little-endian on the test VMs).
//!
//! Recovery predicate (§9.4): UDP, default zone, path value as given, R set,
//! no destination NAT, no helper, not expected, and
//! (M & H_family != 0) or (F and D_family). Deletion by original tuple and
//! CTA_ID, one request per entry with an ACK, in batches; with --pause the
//! deleter prints "PAUSE n" after each batch and reads one line from FIFO:
//! "go" continues, anything else stops (the scheduler's cancellation).
//!
//! Every mutation uses its own socket, separate from the dump socket. A dump
//! is read to NLMSG_DONE (sequence and final status checked); NLM_F_DUMP_INTR
//! on any part makes recover and reset report INCOMPLETE (exit 4) and
//! clear-member refuse. Spike simplification: the whole dump is read before
//! the first deletion (a daemon would delete while streaming). ICMP and
//! ICMPv6 tuples carry type, code and identifier (records: `icmp=T/C/ID`).
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use netlink_sys::{Socket, SocketAddr};

const NETLINK_NETFILTER: isize = 12;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLA_F_NESTED: u16 = 0x8000;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_HELP: u16 = 5;
const CTA_MARK: u16 = 8;
const CTA_ID: u16 = 12;
const CTA_TUPLE_MASTER: u16 = 14;
const CTA_ZONE: u16 = 18;
const CTA_MARK_MASK: u16 = 21;
const CTA_LABELS: u16 = 22;
const CTA_LABELS_MASK: u16 = 23;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTO_ICMP_ID: u16 = 4;
const CTA_PROTO_ICMP_TYPE: u16 = 5;
const CTA_PROTO_ICMP_CODE: u16 = 6;
const CTA_PROTO_ICMPV6_ID: u16 = 7;
const CTA_PROTO_ICMPV6_TYPE: u16 = 8;
const CTA_PROTO_ICMPV6_CODE: u16 = 9;
const CTA_HELP_NAME: u16 = 1;

const IPS_EXPECTED: u32 = 1 << 0;
const IPS_SRC_NAT: u32 = 1 << 4;
const IPS_DST_NAT: u32 = 1 << 5;
const IPS_OFFLOAD: u32 = 1 << 14;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;
const BIT_F: usize = 63;
const BIT_R: usize = 64;

/// CLOCK_REALTIME seconds, the clock of the harness's logs and captures.
fn epoch() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn die(msg: &str) -> ! {
    eprintln!("s9ct: {msg}");
    std::process::exit(2)
}

fn usage() -> ! {
    die("usage: see the header of s9ct/src/main.rs")
}

// ---- netlink framing ----------------------------------------------------

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_ne_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Attributes (type without flags, payload) from `off` to the end of `b`.
fn attrs(b: &[u8], mut off: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while off + 4 <= b.len() {
        let len = u16_at(b, off) as usize;
        if len < 4 || off + len > b.len() {
            break;
        }
        out.push((u16_at(b, off + 2) & 0x3fff, &b[off + 4..off + len]));
        off += (len + 3) & !3;
    }
    out
}

/// Messages of one datagram: (type, flags, seq, body after the 16-byte header).
fn messages(b: &[u8]) -> Vec<(u16, u16, u32, &[u8])> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 16 <= b.len() {
        let len = u32_at(b, off) as usize;
        if len < 16 || off + len > b.len() {
            break;
        }
        out.push((u16_at(b, off + 4), u16_at(b, off + 6), u32_at(b, off + 8), &b[off + 16..off + len]));
        off += (len + 3) & !3;
    }
    out
}

struct Msg {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Msg {
    /// A ctnetlink request: nlmsghdr, then nfgenmsg (family, version 0, res_id 0).
    fn new(kind: u16, flags: u16, seq: u32, family: u8) -> Msg {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | kind).to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&[family, 0, 0, 0]);
        Msg { buf, nests: Vec::new() }
    }
    fn attr(&mut self, kind: u16, payload: &[u8]) -> &mut Msg {
        let len = 4 + payload.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        while self.buf.len() % 4 != 0 {
            self.buf.push(0);
        }
        self
    }
    fn begin(&mut self, kind: u16) -> &mut Msg {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
        self
    }
    fn end(&mut self) -> &mut Msg {
        let at = self.nests.pop().expect("nest");
        let len = (self.buf.len() - at) as u16;
        self.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
        self
    }
    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

fn socket() -> Socket {
    let mut s = Socket::new(NETLINK_NETFILTER).unwrap_or_else(|e| die(&format!("netlink socket: {e}")));
    s.bind_auto().unwrap_or_else(|e| die(&format!("bind: {e}")));
    let _ = s.set_rx_buf_sz(8 << 20);
    s
}

fn send(s: &Socket, buf: &[u8]) {
    s.send_to(buf, &SocketAddr::new(0, 0), 0).unwrap_or_else(|e| die(&format!("send: {e}")));
}

// ---- conntrack records --------------------------------------------------

#[derive(Clone)]
struct Tuple {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    sport: u16,
    dport: u16,
    /// ICMP and ICMPv6 tuples: (type, code, identifier) instead of ports
    icmp: Option<(u8, u8, u16)>,
}

impl Tuple {
    fn parse(b: &[u8]) -> Option<Tuple> {
        let (mut src, mut dst, mut proto, mut sport, mut dport) = (None, None, 0, 0, 0);
        let (mut itype, mut icode, mut iid) = (None, None, None);
        for (t, p) in attrs(b, 0) {
            match t {
                CTA_TUPLE_IP => {
                    for (t, a) in attrs(p, 0) {
                        match (t, a.len()) {
                            (CTA_IP_V4_SRC, 4) => src = Some(IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))),
                            (CTA_IP_V4_DST, 4) => dst = Some(IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))),
                            (CTA_IP_V6_SRC, 16) => src = Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(a).ok()?))),
                            (CTA_IP_V6_DST, 16) => dst = Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(a).ok()?))),
                            _ => {}
                        }
                    }
                }
                CTA_TUPLE_PROTO => {
                    for (t, a) in attrs(p, 0) {
                        match t {
                            CTA_PROTO_NUM if !a.is_empty() => proto = a[0],
                            CTA_PROTO_SRC_PORT if a.len() >= 2 => sport = be16(a),
                            CTA_PROTO_DST_PORT if a.len() >= 2 => dport = be16(a),
                            CTA_PROTO_ICMP_ID | CTA_PROTO_ICMPV6_ID if a.len() >= 2 => iid = Some(be16(a)),
                            CTA_PROTO_ICMP_TYPE | CTA_PROTO_ICMPV6_TYPE if !a.is_empty() => itype = Some(a[0]),
                            CTA_PROTO_ICMP_CODE | CTA_PROTO_ICMPV6_CODE if !a.is_empty() => icode = Some(a[0]),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        let icmp = match (itype, icode, iid) {
            (Some(t), Some(c), Some(i)) => Some((t, c, i)),
            _ => None,
        };
        Some(Tuple { src: src?, dst: dst?, proto, sport, dport, icmp })
    }
    fn family(&self) -> u8 {
        if self.src.is_ipv4() { AF_INET } else { AF_INET6 }
    }
    fn put(&self, m: &mut Msg, kind: u16) {
        m.begin(kind).begin(CTA_TUPLE_IP);
        match (self.src, self.dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                m.attr(CTA_IP_V4_SRC, &s.octets()).attr(CTA_IP_V4_DST, &d.octets());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                m.attr(CTA_IP_V6_SRC, &s.octets()).attr(CTA_IP_V6_DST, &d.octets());
            }
            _ => die("mixed-family tuple"),
        }
        m.end().begin(CTA_TUPLE_PROTO).attr(CTA_PROTO_NUM, &[self.proto]);
        match (self.proto, self.icmp) {
            (IPPROTO_ICMP, Some((t, c, i))) => {
                m.attr(CTA_PROTO_ICMP_ID, &i.to_be_bytes()).attr(CTA_PROTO_ICMP_TYPE, &[t]).attr(CTA_PROTO_ICMP_CODE, &[c]);
            }
            (IPPROTO_ICMPV6, Some((t, c, i))) => {
                m.attr(CTA_PROTO_ICMPV6_ID, &i.to_be_bytes()).attr(CTA_PROTO_ICMPV6_TYPE, &[t]).attr(CTA_PROTO_ICMPV6_CODE, &[c]);
            }
            _ => {
                m.attr(CTA_PROTO_SRC_PORT, &self.sport.to_be_bytes()).attr(CTA_PROTO_DST_PORT, &self.dport.to_be_bytes());
            }
        }
        m.end().end();
    }
    fn text(&self, prefix: &str) -> String {
        format!(
            "{prefix}src={} {prefix}dst={} {prefix}proto={} {prefix}sport={} {prefix}dport={}",
            self.src, self.dst, self.proto, self.sport, self.dport
        )
    }
    /// The ICMP part of a record, after every positional field ("" otherwise).
    fn icmp_text(&self) -> String {
        self.icmp.map(|(t, c, i)| format!(" icmp={t}/{c}/{i}")).unwrap_or_default()
    }
}

#[derive(Clone)]
struct Entry {
    orig: Tuple,
    reply: Option<Tuple>,
    status: u32,
    mark: u32,
    id: u32,
    zone: u16,
    labels: Option<[u8; 16]>,
    helper: Option<String>,
    master: bool,
}

impl Entry {
    fn parse(body: &[u8]) -> Option<Entry> {
        // body: nfgenmsg (4 bytes), then attributes
        let mut e = Entry {
            orig: Tuple { src: IpAddr::V4(Ipv4Addr::UNSPECIFIED), dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED), proto: 0, sport: 0, dport: 0, icmp: None },
            reply: None,
            status: 0,
            mark: 0,
            id: 0,
            zone: 0,
            labels: None,
            helper: None,
            master: false,
        };
        let mut have_orig = false;
        for (t, p) in attrs(body, 4) {
            match t {
                CTA_TUPLE_ORIG => {
                    e.orig = Tuple::parse(p)?;
                    have_orig = true;
                }
                CTA_TUPLE_REPLY => e.reply = Tuple::parse(p),
                CTA_STATUS if p.len() >= 4 => e.status = be32(p),
                CTA_MARK if p.len() >= 4 => e.mark = be32(p),
                CTA_ID if p.len() >= 4 => e.id = be32(p),
                CTA_ZONE if p.len() >= 2 => e.zone = be16(p),
                CTA_LABELS => {
                    let mut l = [0u8; 16];
                    for (i, b) in p.iter().take(16).enumerate() {
                        l[i] = *b;
                    }
                    e.labels = Some(l);
                }
                CTA_HELP => {
                    for (t, a) in attrs(p, 0) {
                        if t == CTA_HELP_NAME {
                            e.helper = Some(String::from_utf8_lossy(a).trim_end_matches('\0').to_string());
                        }
                    }
                }
                CTA_TUPLE_MASTER => e.master = true,
                _ => {}
            }
        }
        if have_orig { Some(e) } else { None }
    }
    fn bit(&self, n: usize) -> bool {
        self.labels.is_some_and(|l| l[n / 8] & (1 << (n % 8)) != 0)
    }
    /// Member uplink ids (bits 65-127) as a bitmask over ids 1-63.
    fn members(&self) -> u64 {
        (1..=63).filter(|id| self.bit(64 + id)).fold(0, |m, id| m | (1u64 << id))
    }
    fn any_polywan_bit(&self) -> bool {
        (BIT_F..128).any(|n| self.bit(n))
    }
    fn text(&self) -> String {
        let labels = match self.labels {
            Some(l) => l.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            None => "-".into(),
        };
        let reply = match &self.reply {
            Some(r) => r.text("r"),
            None => "rsrc=- rdst=- rproto=- rsport=- rdport=-".into(),
        };
        format!(
            "{} {} status=0x{:x} mark=0x{:08x} id={} zone={} labels={} helper={} master={} offload={} snat={} dnat={}{}",
            self.orig.text(""),
            reply,
            self.status,
            self.mark,
            self.id,
            self.zone,
            labels,
            self.helper.as_deref().unwrap_or("-"),
            self.master as u8,
            (self.status & IPS_OFFLOAD != 0) as u8,
            (self.status & IPS_SRC_NAT != 0) as u8,
            (self.status & IPS_DST_NAT != 0) as u8,
            self.orig.icmp_text(),
        )
    }
    /// A record line back into the fields needed to target the entry.
    fn from_record(line: &str) -> Option<Entry> {
        let f: HashMap<&str, &str> = line.split_whitespace().filter_map(|w| w.split_once('=')).collect();
        let orig = Tuple {
            src: f.get("src")?.parse().ok()?,
            dst: f.get("dst")?.parse().ok()?,
            proto: f.get("proto")?.parse().ok()?,
            sport: f.get("sport")?.parse().ok()?,
            dport: f.get("dport")?.parse().ok()?,
            icmp: f.get("icmp").and_then(|v| {
                let mut p = v.split('/');
                Some((p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?))
            }),
        };
        Some(Entry {
            orig,
            reply: None,
            status: 0,
            mark: 0,
            id: f.get("id")?.parse().ok()?,
            zone: f.get("zone").and_then(|z| z.parse().ok()).unwrap_or(0),
            labels: None,
            helper: None,
            master: false,
        })
    }
}

// ---- dump ---------------------------------------------------------------

struct Dump {
    entries: Vec<Entry>,
    intr: bool,
    secs: f64,
}

/// One AF_UNSPEC dump, filtered in the kernel by mark under mask when given.
fn dump(mark: Option<(u32, u32)>) -> Dump {
    let s = socket();
    let mut m = Msg::new(IPCTNL_MSG_CT_GET, NLM_F_REQUEST | NLM_F_DUMP, 1, 0);
    if let Some((v, mask)) = mark {
        m.attr(CTA_MARK, &v.to_be_bytes()).attr(CTA_MARK_MASK, &mask.to_be_bytes());
    }
    let t0 = Instant::now();
    send(&s, &m.finish());
    let (mut entries, mut intr) = (Vec::new(), false);
    loop {
        let (buf, _) = s.recv_from_full().unwrap_or_else(|e| die(&format!("dump recv: {e}")));
        for (kind, flags, seq, body) in messages(&buf) {
            if seq != 1 {
                die(&format!("dump: message with sequence {seq}, expected 1"));
            }
            if flags & NLM_F_DUMP_INTR != 0 {
                intr = true;
            }
            match kind {
                NLMSG_DONE => {
                    // the DONE payload is the dump's final status
                    let err = if body.len() >= 4 { i32::from_ne_bytes([body[0], body[1], body[2], body[3]]) } else { 0 };
                    if err < 0 {
                        die(&format!("dump ended with error {err}"));
                    }
                    return Dump { entries, intr, secs: t0.elapsed().as_secs_f64() };
                }
                NLMSG_ERROR => {
                    let err = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                    die(&format!("dump error {err}"));
                }
                _ if flags & NLM_F_MULTI != 0 || kind >> 8 == NFNL_SUBSYS_CTNETLINK => {
                    if let Some(e) = Entry::parse(body) {
                        entries.push(e);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Send one request and wait for its ACK; the errno (0 on success).
fn request(s: &Socket, msg: Vec<u8>, seq: u32) -> i32 {
    send(s, &msg);
    loop {
        let (buf, _) = s.recv_from_full().unwrap_or_else(|e| die(&format!("recv: {e}")));
        for (kind, _flags, rseq, body) in messages(&buf) {
            if kind == NLMSG_ERROR && rseq == seq && body.len() >= 4 {
                return -i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
            }
        }
    }
}

fn errname(e: i32) -> String {
    match e {
        0 => "ok".into(),
        2 => "ENOENT".into(),
        16 => "EBUSY".into(),
        22 => "EINVAL".into(),
        28 => "ENOSPC".into(),
        _ => format!("errno{e}"),
    }
}

fn delete(s: &Socket, e: &Entry, id: u32, seq: u32) -> i32 {
    let mut m = Msg::new(IPCTNL_MSG_CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, seq, e.orig.family());
    e.orig.put(&mut m, CTA_TUPLE_ORIG);
    m.attr(CTA_ID, &id.to_be_bytes());
    if e.zone != 0 {
        m.attr(CTA_ZONE, &e.zone.to_be_bytes());
    }
    request(s, m.finish(), seq)
}

/// A label update of an existing entry (IPCTNL_MSG_CT_NEW without
/// NLM_F_CREATE: never creates one), with the attributes exactly as given.
fn label_update(s: &Socket, e: &Entry, data: &[u8], mask: Option<&[u8]>, seq: u32) -> i32 {
    let mut m = Msg::new(IPCTNL_MSG_CT_NEW, NLM_F_REQUEST | NLM_F_ACK, seq, e.orig.family());
    e.orig.put(&mut m, CTA_TUPLE_ORIG);
    if e.zone != 0 {
        m.attr(CTA_ZONE, &e.zone.to_be_bytes());
    }
    m.attr(CTA_LABELS, data);
    if let Some(mask) = mask {
        m.attr(CTA_LABELS_MASK, mask);
    }
    request(s, m.finish(), seq)
}

fn bits_bytes(bits: &[usize]) -> [u8; 16] {
    let mut b = [0u8; 16];
    for n in bits {
        if *n > 127 {
            die("label bit > 127");
        }
        b[n / 8] |= 1 << (n % 8);
    }
    b
}

fn hex_bytes(s: &str) -> Vec<u8> {
    if s.len() % 2 != 0 {
        die("odd hex length");
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|_| die("bad hex"))).collect()
}

// ---- arguments ----------------------------------------------------------

struct Args(HashMap<String, String>, Vec<String>);

impl Args {
    fn parse(v: &[String]) -> Args {
        let (mut m, mut pos) = (HashMap::new(), Vec::new());
        let mut i = 0;
        while i < v.len() {
            if let Some(k) = v[i].strip_prefix("--") {
                if matches!(k, "dry-run" | "wrong-id") {
                    m.insert(k.to_string(), "1".into());
                    i += 1;
                } else {
                    let val = v.get(i + 1).unwrap_or_else(|| usage()).clone();
                    m.insert(k.to_string(), val);
                    i += 2;
                }
            } else {
                pos.push(v[i].clone());
                i += 1;
            }
        }
        Args(m, pos)
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(|s| s.as_str())
    }
    fn req(&self, k: &str) -> &str {
        self.get(k).unwrap_or_else(|| die(&format!("--{k} required")))
    }
    fn num(&self, k: &str) -> u32 {
        parse_num(self.req(k))
    }
    fn flag(&self, k: &str) -> bool {
        self.get(k) == Some("1")
    }
}

fn parse_num(s: &str) -> u32 {
    let r = match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16),
        None => s.parse(),
    };
    r.unwrap_or_else(|_| die(&format!("bad number {s}")))
}

fn ids(s: &str) -> u64 {
    if s == "-" {
        return 0;
    }
    s.split(',').map(|x| x.parse::<u32>().unwrap_or_else(|_| die("bad id"))).fold(0, |m, id| {
        if !(1..=63).contains(&id) {
            die("uplink id out of 1-63");
        }
        m | (1u64 << id)
    })
}

fn records(path: &str) -> Vec<Entry> {
    let f = fs::File::open(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    BufReader::new(f).lines().map_while(Result::ok).filter_map(|l| Entry::from_record(&l)).collect()
}

/// The path id held in the field of a mark under mask (0 if the field is empty).
fn field(mark: u32, mask: u32) -> u32 {
    if mask == 0 { 0 } else { (mark & mask) >> mask.trailing_zeros() }
}

// ---- subcommands --------------------------------------------------------

fn cmd_dump(a: &Args) {
    let mark = a.get("mark").map(|v| (parse_num(v), a.num("mask")));
    let d = dump(mark);
    let mut out: Box<dyn Write> = match a.get("save") {
        Some(p) => Box::new(fs::File::create(p).unwrap_or_else(|e| die(&format!("{p}: {e}")))),
        None => Box::new(std::io::stdout()),
    };
    for e in &d.entries {
        let _ = writeln!(out, "{}", e.text());
    }
    eprintln!("DUMP entries={} intr={} secs={:.6}", d.entries.len(), d.intr as u8, d.secs);
}

/// Why an entry is not recovered, or None when the predicate holds.
fn keep_reason(e: &Entry, h4: u64, d4: bool, h6: u64, d6: bool) -> Option<&'static str> {
    if e.orig.proto != IPPROTO_UDP {
        return Some("not-udp");
    }
    if e.zone != 0 {
        return Some("zone");
    }
    if e.labels.is_none() {
        return Some("no-labels");
    }
    if !e.bit(BIT_R) {
        return Some("no-r");
    }
    if e.status & IPS_DST_NAT != 0 {
        return Some("dnat");
    }
    if e.helper.is_some() {
        return Some("helper");
    }
    if e.status & IPS_EXPECTED != 0 || e.master {
        return Some("expected");
    }
    let (h, d) = if e.orig.family() == AF_INET { (h4, d4) } else { (h6, d6) };
    if e.members() & h != 0 || (e.bit(BIT_F) && d) {
        None
    } else {
        Some("no-replacement")
    }
}

/// Delete `targets` in batches, with the optional pause barrier; counts by outcome.
fn delete_batches(targets: &[Entry], batch: usize, pause: Option<&str>, wrong_id: bool) -> HashMap<String, usize> {
    let s = socket();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut seq = 100;
    for (n, chunk) in targets.chunks(batch.max(1)).enumerate() {
        if n > 0 {
            if let Some(fifo) = pause {
                println!("PAUSE {n}");
                let _ = std::io::stdout().flush();
                let mut line = String::new();
                let f = fs::File::open(fifo).unwrap_or_else(|e| die(&format!("{fifo}: {e}")));
                let _ = BufReader::new(f).read_line(&mut line);
                if line.trim() != "go" {
                    println!("STOPPED before batch {n}: {}", line.trim());
                    *counts.entry("stopped".into()).or_default() += targets.len() - n * batch;
                    return counts;
                }
            }
        }
        for e in chunk {
            seq += 1;
            let id = if wrong_id { e.id ^ 1 } else { e.id };
            let t = Instant::now();
            let r = delete(&s, e, id, seq);
            println!("DEL {} us={} t={:.6} {}", errname(r), t.elapsed().as_micros(), epoch(), e.orig.text(""));
            *counts.entry(errname(r)).or_default() += 1;
        }
    }
    counts
}

fn print_counts(prefix: &str, c: &HashMap<String, usize>) {
    let mut v: Vec<_> = c.iter().collect();
    v.sort();
    println!("{prefix} {}", v.iter().map(|(k, n)| format!("{k}={n}")).collect::<Vec<_>>().join(" "));
}

fn cmd_recover(a: &Args) {
    let (h4, h6) = (ids(a.req("h4")), ids(a.req("h6")));
    let (d4, d6) = (a.num("d4") != 0, a.num("d6") != 0);
    let d = dump(Some((a.num("mark"), a.num("mask"))));
    println!("DUMP entries={} intr={} secs={:.6}", d.entries.len(), d.intr as u8, d.secs);
    let mut keep: HashMap<String, usize> = HashMap::new();
    let mut targets = Vec::new();
    let intr = d.intr;
    for e in d.entries {
        match keep_reason(&e, h4, d4, h6, d6) {
            Some(r) => {
                println!("KEEP {r} {}", e.orig.text(""));
                *keep.entry(r.into()).or_default() += 1;
            }
            None => targets.push(e),
        }
    }
    print_counts("KEPT", &keep);
    let batch = a.get("batch").map(parse_num).unwrap_or(256) as usize;
    let t = Instant::now();
    let c = delete_batches(&targets, batch, a.get("pause"), false);
    print_counts("DELETED", &c);
    println!("SECS {:.6}", t.elapsed().as_secs_f64());
    incomplete(intr);
}

/// An interrupted dump may have missed entries: the deletions made are
/// identity-checked and stand, the evaluation is reported incomplete.
fn incomplete(intr: bool) {
    if intr {
        println!("INCOMPLETE: the dump was interrupted, evaluate again");
        std::process::exit(4);
    }
}

fn cmd_delete(a: &Args) {
    let targets = records(a.req("from"));
    let c = delete_batches(&targets, usize::MAX, None, a.flag("wrong-id"));
    print_counts("DELETED", &c);
}

fn cmd_label(a: &Args) {
    let targets = records(a.req("from"));
    let (data, mask): (Vec<u8>, Option<Vec<u8>>) = if let Some(bits) = a.get("set") {
        let b = bits_bytes(&bits.split(',').map(|x| x.parse().unwrap_or_else(|_| die("bad bit"))).collect::<Vec<_>>());
        (b.to_vec(), Some(b.to_vec()))
    } else if let Some(bits) = a.get("clear") {
        let b = bits_bytes(&bits.split(',').map(|x| x.parse().unwrap_or_else(|_| die("bad bit"))).collect::<Vec<_>>());
        (vec![0u8; 16], Some(b.to_vec()))
    } else if let Some(raw) = a.get("raw") {
        (hex_bytes(raw), a.get("rawmask").map(hex_bytes))
    } else {
        usage()
    };
    let s = socket();
    let mut c: HashMap<String, usize> = HashMap::new();
    for (i, e) in targets.iter().enumerate() {
        let r = label_update(&s, e, &data, mask.as_deref(), 1000 + i as u32);
        println!("LABEL {} {}", errname(r), e.orig.text(""));
        *c.entry(errname(r)).or_default() += 1;
    }
    print_counts("LABELLED", &c);
}

fn prefixes(path: &str) -> Vec<(IpAddr, u8)> {
    fs::read_to_string(path)
        .unwrap_or_else(|e| die(&format!("{path}: {e}")))
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (a, p) = l.trim().split_once('/').unwrap_or((l.trim(), if l.contains(':') { "128" } else { "32" }));
            (a.parse().unwrap_or_else(|_| die(&format!("bad prefix {l}"))), p.parse().unwrap_or_else(|_| die("bad length")))
        })
        .collect()
}

fn contains(net: &(IpAddr, u8), a: &IpAddr) -> bool {
    match (net.0, a) {
        (IpAddr::V4(n), IpAddr::V4(x)) => {
            let m = if net.1 == 0 { 0 } else { u32::MAX << (32 - net.1 as u32) };
            u32::from(n) & m == u32::from(*x) & m
        }
        (IpAddr::V6(n), IpAddr::V6(x)) => {
            let m = if net.1 == 0 { 0 } else { u128::MAX << (128 - net.1 as u32) };
            u128::from(n) & m == u128::from(*x) & m
        }
        _ => false,
    }
}

/// "1:4+6,2:4" -> uplink id -> (translates IPv4, translates IPv6)
fn nat_map(s: &str) -> HashMap<u32, (bool, bool)> {
    s.split(',')
        .filter(|x| !x.is_empty())
        .map(|x| {
            let (id, fams) = x.split_once(':').unwrap_or_else(|| die("bad --nat"));
            (id.parse().unwrap_or_else(|_| die("bad --nat id")), (fams.contains('4'), fams.contains('6')))
        })
        .collect()
}

/// Why an entry is not a reset candidate (§9.9), or None.
fn reset_reason(e: &Entry, mask: u32, ups: u64, local: &[(IpAddr, u8)], down: &[(IpAddr, u8)], nat: &HashMap<u32, (bool, bool)>) -> Option<&'static str> {
    let id = field(e.mark, mask);
    if e.orig.proto != IPPROTO_UDP {
        return Some("not-udp");
    }
    if e.zone != 0 {
        return Some("zone");
    }
    if id == 0 || id > 63 || ups & (1u64 << id) == 0 {
        return Some("not-uplink-path");
    }
    if e.any_polywan_bit() {
        return Some("has-provenance");
    }
    if e.status & IPS_DST_NAT != 0 {
        return Some("dnat");
    }
    if e.helper.is_some() {
        return Some("helper");
    }
    if e.status & IPS_EXPECTED != 0 || e.master {
        return Some("expected");
    }
    if local.iter().any(|n| contains(n, &e.orig.src)) {
        return Some("local-source");
    }
    if !down.iter().any(|n| contains(n, &e.orig.src)) {
        return Some("not-downlink-source");
    }
    let (n4, n6) = nat.get(&id).copied().unwrap_or((false, false));
    let translates = if e.orig.family() == AF_INET { n4 } else { n6 };
    if translates && e.status & IPS_SRC_NAT == 0 {
        return Some("no-snat");
    }
    None
}

fn cmd_reset(a: &Args) {
    if a.num("recovery") == 0 {
        die("refused: recovery is off (no policy and not the default strategy has it)");
    }
    if a.num("rules-ready") == 0 {
        die("refused: the label rules are not installed");
    }
    let mask = a.num("mask");
    let ups = match a.get("uplink") {
        Some(u) => ids(u) & ids(a.req("uplinks")),
        None => ids(a.req("uplinks")),
    };
    let (local, down, nat) = (prefixes(a.req("local-addrs")), prefixes(a.req("downlink-routes")), nat_map(a.req("nat")));
    let d = dump(None);
    println!("DUMP entries={} intr={} secs={:.6}", d.entries.len(), d.intr as u8, d.secs);
    let (mut skip, mut targets): (HashMap<String, usize>, Vec<Entry>) = (HashMap::new(), Vec::new());
    let intr = d.intr;
    for e in d.entries {
        match reset_reason(&e, mask, ups, &local, &down, &nat) {
            Some(r) => *skip.entry(r.into()).or_default() += 1,
            None => {
                println!("CANDIDATE {}", e.text());
                targets.push(e);
            }
        }
    }
    print_counts("EXCLUDED", &skip);
    println!("CANDIDATES {}", targets.len());
    if a.flag("dry-run") {
        incomplete(intr);
        return;
    }
    let batch = a.get("batch").map(parse_num).unwrap_or(256) as usize;
    let c = delete_batches(&targets, batch, None, false);
    print_counts("RESET", &c);
    incomplete(intr);
}

fn cmd_clear_member(a: &Args) {
    let id = a.1.get(1).map(|s| parse_num(s)).unwrap_or_else(|| usage()) as usize;
    if !(1..=63).contains(&id) {
        die("uplink id out of 1-63");
    }
    let stop_after = a.get("stop-after").map(parse_num).map(|n| n as usize);
    let d = dump(None);
    println!("DUMP entries={} intr={} secs={:.6}", d.entries.len(), d.intr as u8, d.secs);
    if d.intr {
        die("interrupted dump: the id stays reserved, run again");
    }
    let mask = bits_bytes(&[64 + id]);
    let s = socket();
    let mut c: HashMap<String, usize> = HashMap::new();
    let mut done = 0;
    for (i, e) in d.entries.iter().filter(|e| e.bit(64 + id)).enumerate() {
        if stop_after == Some(done) {
            println!("STOP after {done} updates (simulated crash)");
            std::process::exit(3);
        }
        let r = label_update(&s, e, &[0u8; 16], Some(&mask), 2000 + i as u32);
        *c.entry(errname(r)).or_default() += 1;
        done += 1;
    }
    print_counts("CLEARED", &c);
    let failed: usize = c.iter().filter(|(k, _)| !matches!(k.as_str(), "ok" | "ENOENT" | "ENOSPC")).map(|(_, n)| n).sum();
    if failed > 0 {
        println!("INCOMPLETE {failed}: the id stays reserved");
        std::process::exit(1);
    }
    println!("COMPLETE");
}

fn main() {
    let v: Vec<String> = std::env::args().skip(1).collect();
    let a = Args::parse(&v);
    match a.1.first().map(|s| s.as_str()) {
        Some("dump") => cmd_dump(&a),
        Some("recover") => cmd_recover(&a),
        Some("delete") => cmd_delete(&a),
        Some("label") => cmd_label(&a),
        Some("reset") => cmd_reset(&a),
        Some("clear-member") => cmd_clear_member(&a),
        _ => usage(),
    }
}
