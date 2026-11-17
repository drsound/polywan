//! Conntrack through ctnetlink (FR-UDP-4, FR-UDP-6, FR-MARK-4, INV-7;
//! design note 10 D2, PK10-D14 to D19): PolyWAN's own messages over
//! `NETLINK_NETFILTER`, as spike S9's `s9ct` sent them. A [`Dump`] streams
//! the entries of both families, filtered in the kernel by mark under a
//! mask, or of one family by protocol and ports; a [`Mutator`] deletes
//! entries by original tuple and id, and clears one of PolyWAN's label bits
//! with a 16-byte mask, one batch of requests per call, one acknowledgement
//! each, so that the caller decides between batches whether to go on.
//! Requests carry the original tuple exactly as the dump gave it, so that
//! every protocol's tuple (ports, ICMP identifiers, GRE keys, a directional
//! zone) is matched without being re-encoded.

#[cfg(target_endian = "big")]
compile_error!("conntrack labels are laid out for little-endian machines (PLAT-3)");

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::time::Instant;

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN,
};
use netlink_sys::protocols::NETLINK_NETFILTER;
use netlink_sys::{AsyncSocket, AsyncSocketExt, TokioSocket};

use super::{KernelError, attributes, parse_extack};

const NLMSG_HEADER: usize = 16;
/// `nfgenmsg`: family, version, resource id.
const NFGEN_HEADER: usize = 4;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NLA_F_NESTED: u16 = 0x8000;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_HELP: u16 = 5;
const CTA_MARK: u16 = 8;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_ID: u16 = 12;
const CTA_TUPLE_MASTER: u16 = 14;
const CTA_ZONE: u16 = 18;
const CTA_MARK_MASK: u16 = 21;
const CTA_LABELS: u16 = 22;
const CTA_LABELS_MASK: u16 = 23;
const CTA_FILTER: u16 = 25;
const CTA_STATUS_MASK: u16 = 26;
const CTA_COUNTERS_PACKETS: u16 = 1;
const CTA_COUNTERS_BYTES: u16 = 2;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_TUPLE_ZONE: u16 = 3;
const CTA_FILTER_ORIG_FLAGS: u16 = 1;
/// The filter's bits (`nf_internals.h`, not attribute numbers): protocol,
/// source port, destination port. The address bits are not used: 6.1 to
/// 7.1 compare IPv6 addresses inverted (PK10-D14).
const FILTER_PROTO_NUM: u32 = 1 << 3;
const FILTER_SRC_PORT: u32 = 1 << 4;
const FILTER_DST_PORT: u32 = 1 << 5;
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

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_TCP: u8 = 6;

pub use super::ENOENT;
pub const EBUSY: i32 = 16;
pub const ENOSPC: i32 = 28;

/// How long a dump, and a batch's acknowledgements, may take.
pub const DUMP_DEADLINE: Duration = Duration::from_secs(60);
pub const BATCH_DEADLINE: Duration = Duration::from_secs(10);
/// Requests sent together at most (S9: 10 005 deletions in batches of 256
/// took 0.15 s); fewer when the receive buffer is smaller
/// ([`Mutator::batch`]).
pub const BATCH: usize = 256;
/// What one acknowledgement is assumed to cost in the receive buffer: the
/// kernel charges its whole buffer (256 overflowed 208 KiB on 7.1).
const ACK_COST: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Io(String),
    Kernel(KernelError),
    /// `NLM_F_DUMP_INTR`: the enumeration may have missed entries.
    Interrupted,
    Malformed(&'static str),
    TimedOut,
    /// More requests than one batch, or a label bit outside PolyWAN's.
    Refused(&'static str),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e.to_string())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Kernel(e) => write!(f, "{e}"),
            Error::Interrupted => write!(f, "the dump was interrupted"),
            Error::Malformed(what) => write!(f, "malformed answer ({what})"),
            Error::TimedOut => write!(f, "no answer in time"),
            Error::Refused(why) => write!(f, "{why}"),
        }
    }
}

/// PolyWAN's conntrack label bits (FR-UDP-2, FR-KS-4): F, R, then the
/// member bit of uplink `id` at 64 + id.
pub const BIT_F: u8 = 63;
pub const BIT_R: u8 = 64;

/// An entry's 128 label bits as the kernel stores them: bit n in byte
/// n / 8 at bit n % 8 (its `unsigned long` array on a little-endian
/// machine, whatever the word size).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Labels(pub [u8; 16]);

impl Labels {
    pub fn of(bits: impl IntoIterator<Item = u8>) -> Labels {
        let mut l = Labels::default();
        for n in bits {
            l.0[usize::from(n / 8)] |= 1 << (n % 8);
        }
        l
    }

    pub fn has(&self, n: u8) -> bool {
        n < 128 && self.0[usize::from(n / 8)] & (1 << (n % 8)) != 0
    }

    /// The member bits as uplink ids (FR-UDP-2's M).
    pub fn members(&self) -> impl Iterator<Item = u8> + '_ {
        (1..=63).filter(|id| self.has(64 + id))
    }

    /// Whether any of PolyWAN's bits (63 to 127, INV-7) is set.
    pub fn any_polywan(&self) -> bool {
        (BIT_F..128).any(|n| self.has(n))
    }
}

/// A tuple's protocol part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ports {
    Ports { src: u16, dst: u16 },
    Icmp { kind: u8, code: u8, id: u16 },
    None,
}

/// A conntrack tuple as parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tuple {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub ports: Ports,
}

impl std::fmt::Display for Tuple {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self.protocol {
            6 => "tcp".to_owned(),
            IPPROTO_UDP => "udp".to_owned(),
            1 => "icmp".to_owned(),
            58 => "ipv6-icmp".to_owned(),
            p => format!("protocol {p}"),
        };
        match self.ports {
            Ports::Ports { src, dst } => {
                let s = std::net::SocketAddr::new(self.src, src);
                let d = std::net::SocketAddr::new(self.dst, dst);
                write!(f, "{name} {s} -> {d}")
            }
            Ports::Icmp { kind, code, id } => {
                write!(f, "{name} {} -> {} type {kind} code {code} id {id}", self.src, self.dst)
            }
            Ports::None => write!(f, "{name} {} -> {}", self.src, self.dst),
        }
    }
}

/// One conntrack entry of a dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub original: Tuple,
    pub reply: Option<Tuple>,
    pub id: u32,
    pub status: u32,
    pub mark: u32,
    /// `CTA_ZONE`, a zone of both directions; 0 when the kernel gave none.
    pub zone: u16,
    /// The zones of one direction only, inside the original and reply
    /// tuples (PK10-D4).
    pub tuple_zones: (Option<u16>, Option<u16>),
    /// `None` when no bit is set: ctnetlink writes `CTA_LABELS` only when
    /// at least one bit is set, so a missing extension shows only as
    /// `ENOSPC` on an update.
    pub labels: Option<Labels>,
    pub helper: Option<String>,
    /// The master tuple's presence: an expected connection.
    pub master: bool,
    /// The packets and bytes of both directions, with conntrack
    /// accounting (`nf_conntrack_acct` when the entry was created).
    pub counters: Option<(u64, u64)>,
    /// `CTA_TUPLE_ORIG`'s payload as the kernel wrote it, sent back to
    /// name the entry.
    raw_original: Vec<u8>,
}

/// What names an entry when a dump repeats it (PK10-D2): the original
/// tuple, the zones and the id.
pub type Identity = (Tuple, (Option<u16>, Option<u16>), u16, u32);

impl Entry {
    pub fn is_ipv4(&self) -> bool {
        self.original.src.is_ipv4()
    }

    /// The default zone in both directions.
    pub fn default_zone(&self) -> bool {
        self.zone == 0 && self.tuple_zones.0.unwrap_or(0) == 0 && self.tuple_zones.1.unwrap_or(0) == 0
    }

    pub fn expected(&self) -> bool {
        self.master || self.status & IPS_EXPECTED != 0
    }

    pub fn source_nat(&self) -> bool {
        self.status & IPS_SRC_NAT != 0
    }

    pub fn destination_nat(&self) -> bool {
        self.status & IPS_DST_NAT != 0
    }

    /// What recovery and the reset may move (FR-UDP-3, FR-UDP-6): the
    /// default zone, no destination NAT, no helper, not expected.
    pub fn movable(&self) -> bool {
        self.default_zone() && !self.destination_nat() && self.helper.is_none() && !self.expected()
    }

    pub fn offloaded(&self) -> bool {
        self.status & IPS_OFFLOAD != 0
    }

    fn family(&self) -> u8 {
        if self.is_ipv4() { AF_INET } else { AF_INET6 }
    }

    pub fn identity(&self) -> Identity {
        (self.original, self.tuple_zones, self.zone, self.id)
    }

    /// An entry for tests, with its tuple encoded as the kernel would.
    #[cfg(test)]
    pub fn for_tests(original: Tuple, id: u32, mark: u32, labels: Option<Labels>) -> Entry {
        let mut raw = Vec::new();
        put_tuple(&mut raw, &original);
        Entry {
            original,
            reply: None,
            id,
            status: 0,
            mark,
            zone: 0,
            tuple_zones: (None, None),
            labels,
            helper: None,
            master: false,
            counters: None,
            raw_original: raw,
        }
    }
}

/// The outcome of one request of a batch.
pub type Outcome = Result<(), KernelError>;

/// A batch's outcomes, one per request in order: `None` for a request
/// whose acknowledgement did not come (its effect is unknown), with the
/// error that ended the wait (PK10-D17).
#[derive(Debug)]
pub struct Batch {
    pub outcomes: Vec<Option<Outcome>>,
    pub error: Option<Error>,
}

/// A ctnetlink request: header, `nfgenmsg`, attributes.
fn message(kind: u16, flags: u16, seq: u32, family: u8, attrs: &[u8]) -> Vec<u8> {
    nfnetlink_message(NFNL_SUBSYS_CTNETLINK, kind, flags, seq, family, attrs)
}

/// A request of nfnetlink's `subsystem`: header, `nfgenmsg`, attributes.
pub(super) fn nfnetlink_message(subsystem: u16, kind: u16, flags: u16, seq: u32, family: u8, attrs: &[u8]) -> Vec<u8> {
    let len = NLMSG_HEADER + NFGEN_HEADER + attrs.len();
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&((subsystem << 8) | kind).to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[family, 0, 0, 0]);
    m.extend_from_slice(attrs);
    m
}

/// Appends an attribute, padded to four bytes.
pub(super) fn attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn nested(out: &mut Vec<u8>, kind: u16, inner: &[u8]) {
    attribute(out, kind | NLA_F_NESTED, inner);
}

/// A tuple's attributes as the kernel writes them (tests only send back
/// what a dump gave).
#[cfg(test)]
fn put_tuple(out: &mut Vec<u8>, t: &Tuple) {
    let mut ip = Vec::new();
    match (t.src, t.dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            attribute(&mut ip, CTA_IP_V4_SRC, &s.octets());
            attribute(&mut ip, CTA_IP_V4_DST, &d.octets());
        }
        (s, d) => {
            let v6 = |a: IpAddr| match a {
                IpAddr::V6(a) => a.octets(),
                IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
            };
            attribute(&mut ip, CTA_IP_V6_SRC, &v6(s));
            attribute(&mut ip, CTA_IP_V6_DST, &v6(d));
        }
    }
    let mut proto = Vec::new();
    attribute(&mut proto, CTA_PROTO_NUM, &[t.protocol]);
    match t.ports {
        Ports::Ports { src, dst } => {
            attribute(&mut proto, CTA_PROTO_SRC_PORT, &src.to_be_bytes());
            attribute(&mut proto, CTA_PROTO_DST_PORT, &dst.to_be_bytes());
        }
        Ports::Icmp { kind, code, id } => {
            attribute(&mut proto, CTA_PROTO_ICMP_ID, &id.to_be_bytes());
            attribute(&mut proto, CTA_PROTO_ICMP_TYPE, &[kind]);
            attribute(&mut proto, CTA_PROTO_ICMP_CODE, &[code]);
        }
        Ports::None => {}
    }
    nested(out, CTA_TUPLE_IP, &ip);
    nested(out, CTA_TUPLE_PROTO, &proto);
}

/// What a dump returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    /// Every entry of both families.
    All,
    /// Both families, the mark under the mask equal to the value.
    Mark { value: u32, mask: u32 },
    /// Both families, the entries a flowtable holds (`IPS_OFFLOAD`): a
    /// kernel that knows `CTA_STATUS_MASK` filters by status, an older one
    /// ignores the attribute, so the caller checks [`Entry::offloaded`]
    /// too.
    Offloaded,
    /// One family's entries of a protocol from a source port to a
    /// destination port, original direction (FR-KS-13's transport
    /// entries, design note 10 D13); the addresses are the caller's to
    /// compare.
    Ports {
        ipv6: bool,
        protocol: u8,
        src: u16,
        dst: u16,
    },
}

/// The dump request.
fn dump_request(seq: u32, filter: Filter) -> Vec<u8> {
    let mut attrs = Vec::new();
    let mut family = AF_UNSPEC;
    match filter {
        Filter::All => {}
        Filter::Mark { value, mask } => {
            attribute(&mut attrs, CTA_MARK, &value.to_be_bytes());
            attribute(&mut attrs, CTA_MARK_MASK, &mask.to_be_bytes());
        }
        Filter::Offloaded => {
            attribute(&mut attrs, CTA_STATUS, &IPS_OFFLOAD.to_be_bytes());
            attribute(&mut attrs, CTA_STATUS_MASK, &IPS_OFFLOAD.to_be_bytes());
        }
        Filter::Ports {
            ipv6,
            protocol,
            src,
            dst,
        } => {
            family = if ipv6 { AF_INET6 } else { AF_INET };
            let mut proto = Vec::new();
            attribute(&mut proto, CTA_PROTO_NUM, &[protocol]);
            attribute(&mut proto, CTA_PROTO_SRC_PORT, &src.to_be_bytes());
            attribute(&mut proto, CTA_PROTO_DST_PORT, &dst.to_be_bytes());
            let mut tuple = Vec::new();
            nested(&mut tuple, CTA_TUPLE_PROTO, &proto);
            nested(&mut attrs, CTA_TUPLE_ORIG, &tuple);
            let mut f = Vec::new();
            let flags = FILTER_PROTO_NUM | FILTER_SRC_PORT | FILTER_DST_PORT;
            attribute(&mut f, CTA_FILTER_ORIG_FLAGS, &flags.to_ne_bytes());
            nested(&mut attrs, CTA_FILTER, &f);
        }
    }
    message(IPCTNL_MSG_CT_GET, NLM_F_REQUEST | NLM_F_DUMP, seq, family, &attrs)
}

/// The original tuple and, outside the default zone, the zone.
fn naming(e: &Entry) -> Vec<u8> {
    let mut attrs = Vec::new();
    nested(&mut attrs, CTA_TUPLE_ORIG, &e.raw_original);
    if e.zone != 0 {
        attribute(&mut attrs, CTA_ZONE, &e.zone.to_be_bytes());
    }
    attrs
}

/// Deletion by original tuple and id (FR-UDP-4): a tuple re-created with
/// another id is refused (`ENOENT`).
fn delete_request(seq: u32, e: &Entry) -> Vec<u8> {
    let mut attrs = naming(e);
    attribute(&mut attrs, CTA_ID, &e.id.to_be_bytes());
    message(IPCTNL_MSG_CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, seq, e.family(), &attrs)
}

/// A label update that never creates an entry (no `NLM_F_CREATE`) and
/// clears one bit: 16-byte data, all zero, under a 16-byte mask holding
/// that bit only (INV-7). The bit is checked by [`Mutator::clear_bit`].
fn clear_request(seq: u32, e: &Entry, bit: u8) -> Vec<u8> {
    let mut attrs = naming(e);
    attribute(&mut attrs, CTA_LABELS, &[0u8; 16]);
    attribute(&mut attrs, CTA_LABELS_MASK, &Labels::of([bit]).0);
    message(IPCTNL_MSG_CT_NEW, NLM_F_REQUEST | NLM_F_ACK, seq, e.family(), &attrs)
}

fn u16_of(v: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(v.get(..2)?.try_into().ok()?))
}

fn u32_of(v: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(v.get(..4)?.try_into().ok()?))
}

fn u64_of(v: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(v.get(..8)?.try_into().ok()?))
}

/// A tuple and the zone of its direction, when it carries one.
fn parse_tuple(payload: &[u8]) -> Result<(Tuple, Option<u16>), Error> {
    let bad = |_| Error::Malformed("tuple attribute");
    let mut zone = None;
    let (mut src, mut dst, mut protocol) = (None, None, None);
    let (mut sport, mut dport) = (None, None);
    let (mut kind, mut code, mut id) = (None, None, None);
    for a in attributes(payload, 0) {
        let (k, v) = a.map_err(bad)?;
        match k {
            CTA_TUPLE_IP => {
                for a in attributes(v, 0) {
                    let (k, v) = a.map_err(bad)?;
                    let v4 = || <[u8; 4]>::try_from(v).ok().map(|a| IpAddr::V4(Ipv4Addr::from(a)));
                    let v6 = || <[u8; 16]>::try_from(v).ok().map(|a| IpAddr::V6(Ipv6Addr::from(a)));
                    match k {
                        CTA_IP_V4_SRC => src = v4(),
                        CTA_IP_V4_DST => dst = v4(),
                        CTA_IP_V6_SRC => src = v6(),
                        CTA_IP_V6_DST => dst = v6(),
                        _ => {}
                    }
                }
            }
            CTA_TUPLE_PROTO => {
                for a in attributes(v, 0) {
                    let (k, v) = a.map_err(bad)?;
                    match k {
                        CTA_PROTO_NUM => protocol = v.first().copied(),
                        CTA_PROTO_SRC_PORT => sport = u16_of(v),
                        CTA_PROTO_DST_PORT => dport = u16_of(v),
                        CTA_PROTO_ICMP_ID | CTA_PROTO_ICMPV6_ID => id = u16_of(v),
                        CTA_PROTO_ICMP_TYPE | CTA_PROTO_ICMPV6_TYPE => kind = v.first().copied(),
                        CTA_PROTO_ICMP_CODE | CTA_PROTO_ICMPV6_CODE => code = v.first().copied(),
                        _ => {}
                    }
                }
            }
            CTA_TUPLE_ZONE => zone = Some(u16_of(v).ok_or(Error::Malformed("tuple zone"))?),
            _ => {}
        }
    }
    let (Some(src), Some(dst), Some(protocol)) = (src, dst, protocol) else {
        return Err(Error::Malformed("tuple without addresses or protocol"));
    };
    if src.is_ipv4() != dst.is_ipv4() {
        return Err(Error::Malformed("tuple of two families"));
    }
    let ports = match (sport, dport, kind, code, id) {
        (Some(src), Some(dst), ..) => Ports::Ports { src, dst },
        (_, _, Some(kind), Some(code), Some(id)) => Ports::Icmp { kind, code, id },
        _ => Ports::None,
    };
    Ok((
        Tuple {
            src,
            dst,
            protocol,
            ports,
        },
        zone,
    ))
}

/// One entry message's payload (after `nfgenmsg`).
fn parse_entry(payload: &[u8]) -> Result<Entry, Error> {
    let bad = |_| Error::Malformed("entry attribute");
    let mut e = Entry {
        original: Tuple {
            src: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            protocol: 0,
            ports: Ports::None,
        },
        reply: None,
        id: 0,
        status: 0,
        mark: 0,
        zone: 0,
        tuple_zones: (None, None),
        labels: None,
        helper: None,
        master: false,
        counters: None,
        raw_original: Vec::new(),
    };
    let (mut original, mut id) = (false, false);
    for a in attributes(payload, NFGEN_HEADER) {
        let (k, v) = a.map_err(bad)?;
        match k {
            CTA_TUPLE_ORIG => {
                (e.original, e.tuple_zones.0) = parse_tuple(v)?;
                e.raw_original = v.to_vec();
                original = true;
            }
            CTA_TUPLE_REPLY => {
                let (t, z) = parse_tuple(v)?;
                e.reply = Some(t);
                e.tuple_zones.1 = z;
            }
            CTA_STATUS => e.status = u32_of(v).ok_or(Error::Malformed("status"))?,
            CTA_MARK => e.mark = u32_of(v).ok_or(Error::Malformed("mark"))?,
            CTA_ID => {
                e.id = u32_of(v).ok_or(Error::Malformed("id"))?;
                id = true;
            }
            CTA_ZONE => e.zone = u16_of(v).ok_or(Error::Malformed("zone"))?,
            CTA_LABELS => {
                let l = <[u8; 16]>::try_from(v).map_err(|_| Error::Malformed("labels of another length"))?;
                e.labels = Some(Labels(l));
            }
            CTA_HELP => {
                for a in attributes(v, 0) {
                    let (k, v) = a.map_err(bad)?;
                    if k == CTA_HELP_NAME {
                        let name = v.split(|b| *b == 0).next().unwrap_or_default();
                        e.helper = Some(String::from_utf8_lossy(name).into_owned());
                    }
                }
            }
            CTA_TUPLE_MASTER => e.master = true,
            CTA_COUNTERS_ORIG | CTA_COUNTERS_REPLY => {
                let (mut packets, mut bytes) = e.counters.unwrap_or_default();
                // Other attributes, `CTA_COUNTERS_PAD` among them (empty,
                // where 64-bit values need aligning: armv7), are skipped.
                for a in attributes(v, 0) {
                    let (k, v) = a.map_err(bad)?;
                    let counter = match k {
                        CTA_COUNTERS_PACKETS => &mut packets,
                        CTA_COUNTERS_BYTES => &mut bytes,
                        _ => continue,
                    };
                    *counter = counter.saturating_add(u64_of(v).ok_or(Error::Malformed("counter"))?);
                }
                e.counters = Some((packets, bytes));
            }
            _ => {}
        }
    }
    if !original || !id {
        return Err(Error::Malformed("entry without its original tuple or id"));
    }
    Ok(e)
}

/// One message of a datagram.
pub(super) struct Part<'a> {
    pub kind: u16,
    pub flags: u16,
    pub seq: u32,
    pub payload: &'a [u8],
}

/// Hands each message of a datagram to `each` in order, so that the
/// messages before a malformed one are kept (PK10-D23).
pub(super) fn each_part<'a>(
    datagram: &'a [u8],
    mut each: impl FnMut(Part<'a>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut off = 0;
    while off + NLMSG_HEADER <= datagram.len() {
        let word = |at: usize| u32::from_ne_bytes(datagram[off + at..off + at + 4].try_into().expect("four bytes"));
        let len = word(0) as usize;
        if len < NLMSG_HEADER || off + len > datagram.len() {
            return Err(Error::Malformed("message length"));
        }
        each(Part {
            kind: u16::from_ne_bytes([datagram[off + 4], datagram[off + 5]]),
            flags: u16::from_ne_bytes([datagram[off + 6], datagram[off + 7]]),
            seq: word(8),
            payload: &datagram[off + NLMSG_HEADER..off + len],
        })?;
        off += (len + 3) & !3;
    }
    if off < datagram.len() {
        return Err(Error::Malformed("trailing bytes"));
    }
    Ok(())
}

fn status(payload: &[u8]) -> Result<i32, Error> {
    payload
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(i32::from_ne_bytes)
        .ok_or(Error::Malformed("error message"))
}

/// An `NLMSG_ERROR`'s errno, with the extended acknowledgement's message
/// after the echoed request header (`NETLINK_CAP_ACK`).
pub(super) fn ack_error(payload: &[u8]) -> Result<Option<KernelError>, Error> {
    let code = status(payload)?;
    Ok((code != 0).then(|| KernelError {
        errno: code.wrapping_neg(),
        extack: parse_extack(&payload[4..]),
    }))
}

/// An `NLMSG_DONE`'s status, whose extended acknowledgement follows it
/// directly.
pub(super) fn done_error(payload: &[u8]) -> Result<Option<KernelError>, Error> {
    let code = status(payload)?;
    Ok((code != 0).then(|| KernelError {
        errno: code.wrapping_neg(),
        extack: super::extack_at(payload, 4),
    }))
}

pub(super) fn socket() -> Result<TokioSocket, Error> {
    let mut socket = TokioSocket::new(NETLINK_NETFILTER)?;
    let s = socket.socket_mut();
    s.bind_auto()?;
    s.set_ext_ack(true)?;
    s.set_cap_ack(true)?;
    Ok(socket)
}

/// The kernel charges each acknowledgement's whole buffer, not its few
/// bytes, to the receive buffer: a batch's acknowledgements overflowed the
/// usual 208 KiB (`ENOBUFS` at 256 deletions on 7.1). 2 MiB, past
/// `rmem_max` with `SO_RCVBUFFORCE` (the daemon has `CAP_NET_ADMIN`); the
/// batch is sized to what the kernel granted.
fn mutation_socket() -> Result<(TokioSocket, usize), Error> {
    use nix::sys::socket::{getsockopt, sockopt::RcvBuf};
    let socket = socket()?;
    super::set_receive_buffer(socket.socket_ref(), 2 << 20)?;
    let granted = getsockopt(socket.socket_ref(), RcvBuf).map_err(|e| Error::Io(e.to_string()))?;
    Ok((socket, (granted / ACK_COST).clamp(1, BATCH)))
}

/// The next datagram before `deadline`; past it, none, even one already
/// queued (PK10-D22: a ready receive would win over the timer).
pub(super) async fn recv(socket: &mut TokioSocket, deadline: Instant) -> Result<Vec<u8>, Error> {
    if Instant::now() >= deadline {
        return Err(Error::TimedOut);
    }
    match tokio::time::timeout_at(deadline, socket.recv_from_full()).await {
        Ok(r) => Ok(r?.0),
        Err(_) => Err(Error::TimedOut),
    }
}

/// A dump in progress on its own socket, within [`DUMP_DEADLINE`]. The
/// kernel prepares about one datagram ahead of the reader, so a caller
/// that stops reading (to send a batch of deletions) pauses the dump. An
/// abandoned dump drops its socket with it.
pub struct Dump {
    socket: TokioSocket,
    seq: u32,
    deadline: Instant,
    done: bool,
}

impl Dump {
    pub fn start(filter: Filter) -> Result<Dump, Error> {
        let socket = socket()?;
        let seq = 1;
        socket.socket_ref().send(&dump_request(seq, filter), 0)?;
        Ok(Dump {
            socket,
            seq,
            deadline: Instant::now() + DUMP_DEADLINE,
            done: false,
        })
    }

    /// The entries of the next datagram; `None` once the dump has ended.
    pub async fn next(&mut self) -> Result<Option<Vec<Entry>>, Error> {
        if self.done {
            return Ok(None);
        }
        let datagram = recv(&mut self.socket, self.deadline).await?;
        let mut out = Vec::new();
        self.done = parse_dump(&datagram, self.seq, &mut out)?;
        Ok(Some(out))
    }
}

/// Every entry `filter` selects in the calling thread's network
/// namespace, read to the dump's end on a runtime of its own: the test
/// harness's reader of a namespace's entries (it enters the namespace in a
/// thread of its own first).
pub fn dump_blocking(filter: Filter) -> Result<Vec<Entry>, Error> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(dump_all(filter))
}

/// Every entry `filter` selects, read to the dump's end.
pub async fn dump_all(filter: Filter) -> Result<Vec<Entry>, Error> {
    let mut dump = Dump::start(filter)?;
    let mut out = Vec::new();
    while let Some(entries) = dump.next().await? {
        out.extend(entries);
    }
    Ok(out)
}

/// The entries a flowtable holds (FR-API-6's flowtable counters, design
/// note 11 D12).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offloaded {
    pub connections: u64,
    /// Conntrack's totals of the entries with accounting: the packets and
    /// bytes of both directions since each connection began, the slow
    /// path's included.
    pub packets: u64,
    pub bytes: u64,
}

/// Counts the entries a flowtable holds, by a dump that must end within
/// `within`.
pub async fn offloaded(within: Duration) -> Result<Offloaded, Error> {
    let mut dump = Dump::start(Filter::Offloaded)?;
    dump.deadline = Instant::now() + within;
    let mut out = Offloaded::default();
    while let Some(entries) = dump.next().await? {
        for e in entries.iter().filter(|e| e.offloaded()) {
            out.connections += 1;
            if let Some((packets, bytes)) = e.counters {
                out.packets = out.packets.saturating_add(packets);
                out.bytes = out.bytes.saturating_add(bytes);
            }
        }
    }
    Ok(out)
}

/// Parses one datagram of the dump of `seq` into `out`; whether the dump
/// ended.
pub(crate) fn parse_dump(datagram: &[u8], seq: u32, out: &mut Vec<Entry>) -> Result<bool, Error> {
    let mut done = false;
    each_part(datagram, |p| {
        if p.seq != seq || done {
            return Ok(());
        }
        if p.flags & NLM_F_DUMP_INTR != 0 {
            return Err(Error::Interrupted);
        }
        match p.kind {
            NLMSG_DONE => match done_error(p.payload)? {
                None => done = true,
                Some(e) => return Err(Error::Kernel(e)),
            },
            // A dump asks for no acknowledgement: only an error ends it.
            NLMSG_ERROR => {
                return Err(match ack_error(p.payload)? {
                    Some(e) => Error::Kernel(e),
                    None => Error::Malformed("an acknowledgement in a dump"),
                });
            }
            NLMSG_OVERRUN => return Err(Error::Io("receive buffer overrun".into())),
            k if k >> 8 == NFNL_SUBSYS_CTNETLINK => out.push(parse_entry(p.payload)?),
            _ => {}
        }
        Ok(())
    })?;
    Ok(done)
}

/// The mutation socket: deletions and label clears, one batch per call.
pub struct Mutator {
    /// `None` after an error left acknowledgements behind: a new one
    /// before the next batch.
    socket: Option<TokioSocket>,
    batch: usize,
    seq: u32,
}

impl Mutator {
    pub fn new() -> Result<Mutator, Error> {
        let (socket, batch) = mutation_socket()?;
        Ok(Mutator {
            socket: Some(socket),
            batch,
            seq: 0,
        })
    }

    /// The most entries one call takes.
    pub fn batch(&self) -> usize {
        self.batch
    }

    /// Deletes each entry by original tuple and id (FR-UDP-4).
    pub async fn delete(&mut self, entries: &[&Entry]) -> Result<Batch, Error> {
        self.send(entries, delete_request).await
    }

    /// Clears label bit `bit`, one of PolyWAN's (63 to 127), on each entry
    /// (FR-MARK-4); nothing else can be written (INV-7).
    pub async fn clear_bit(&mut self, entries: &[&Entry], bit: u8) -> Result<Batch, Error> {
        if !(BIT_F..128).contains(&bit) {
            return Err(Error::Refused("a label bit outside PolyWAN's range"));
        }
        self.send(entries, |seq, e| clear_request(seq, e, bit)).await
    }

    /// Sends one batch and collects its acknowledgements: an error keeps
    /// the outcomes already acknowledged (PK10-D17, PK10-D21); `Err` only
    /// when nothing was sent.
    async fn send(&mut self, entries: &[&Entry], request: impl Fn(u32, &Entry) -> Vec<u8>) -> Result<Batch, Error> {
        let mut batch = Batch {
            outcomes: vec![None; entries.len()],
            error: None,
        };
        if entries.is_empty() {
            return Ok(batch);
        }
        if self.socket.is_none() {
            let (s, size) = mutation_socket()?;
            self.socket = Some(s);
            self.batch = size;
        }
        if entries.len() > self.batch {
            return Err(Error::Refused("more requests than one batch"));
        }
        let mut socket = self.socket.take().expect("created above");
        let first = self.seq.wrapping_add(1);
        let mut datagram = Vec::new();
        for e in entries {
            self.seq = self.seq.wrapping_add(1);
            datagram.extend_from_slice(&request(self.seq, e));
        }
        let deadline = Instant::now() + BATCH_DEADLINE;
        if let Err(e) = socket.socket_ref().send(&datagram, 0) {
            batch.error = Some(e.into());
            return Ok(batch);
        }
        let mut left = entries.len();
        while left > 0 {
            let read = match recv(&mut socket, deadline).await {
                Ok(d) => each_part(&d, |p| {
                    let i = p.seq.wrapping_sub(first) as usize;
                    if p.kind == NLMSG_ERROR && i < entries.len() && batch.outcomes[i].is_none() {
                        batch.outcomes[i] = Some(match ack_error(p.payload)? {
                            None => Ok(()),
                            Some(e) => Err(e),
                        });
                        left -= 1;
                    }
                    Ok(())
                }),
                Err(e) => Err(e),
            };
            if let Err(e) = read {
                // Acknowledgements left behind must never be taken for the
                // next batch's: this socket is dropped.
                batch.error = Some(e);
                return Ok(batch);
            }
        }
        self.socket = Some(socket);
        Ok(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp(src: &str, dst: &str, sport: u16, dport: u16) -> Tuple {
        Tuple {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            protocol: IPPROTO_UDP,
            ports: Ports::Ports { src: sport, dst: dport },
        }
    }

    /// An entry message as ctnetlink writes it.
    fn entry_message(seq: u32, flags: u16, e: &Entry, extra: &[u8]) -> Vec<u8> {
        let mut attrs = Vec::new();
        nested(&mut attrs, CTA_TUPLE_ORIG, &e.raw_original);
        if let Some(r) = &e.reply {
            let mut raw = Vec::new();
            put_tuple(&mut raw, r);
            nested(&mut attrs, CTA_TUPLE_REPLY, &raw);
        }
        attribute(&mut attrs, CTA_STATUS, &e.status.to_be_bytes());
        attribute(&mut attrs, CTA_MARK, &e.mark.to_be_bytes());
        attribute(&mut attrs, CTA_ID, &e.id.to_be_bytes());
        if let Some(l) = e.labels {
            attribute(&mut attrs, CTA_LABELS, &l.0);
        }
        attrs.extend_from_slice(extra);
        let family = if e.is_ipv4() { AF_INET } else { AF_INET6 };
        let mut m = message(IPCTNL_MSG_CT_NEW, flags, seq, family, &attrs);
        m[6..8].copy_from_slice(&flags.to_ne_bytes());
        m
    }

    #[test]
    fn counters_of_both_directions_are_summed_and_the_offloaded_filter_asks_by_status() {
        let mut e = Entry::for_tests(udp("192.0.2.1", "198.51.100.1", 1000, 53), 7, 0, None);
        e.status = IPS_OFFLOAD;
        // With the empty padding attribute (`CTA_COUNTERS_PAD`, 3) that
        // `nla_put_be64` adds where 64-bit values need aligning (armv7).
        let counters = |packets: u64, bytes: u64| {
            let mut c = Vec::new();
            attribute(&mut c, 3, &[]);
            attribute(&mut c, CTA_COUNTERS_PACKETS, &packets.to_be_bytes());
            attribute(&mut c, 3, &[]);
            attribute(&mut c, CTA_COUNTERS_BYTES, &bytes.to_be_bytes());
            c
        };
        let mut extra = Vec::new();
        nested(&mut extra, CTA_COUNTERS_ORIG, &counters(3, 300));
        nested(&mut extra, CTA_COUNTERS_REPLY, &counters(2, 1000));
        let mut out = Vec::new();
        parse_dump(&entry_message(1, 0, &e, &extra), 1, &mut out).unwrap();
        assert!(out[0].offloaded());
        assert_eq!(out[0].counters, Some((5, 1300)));
        // Without accounting the kernel writes no counters.
        out.clear();
        parse_dump(&entry_message(1, 0, &e, &[]), 1, &mut out).unwrap();
        assert_eq!(out[0].counters, None);
        let request = dump_request(1, Filter::Offloaded);
        let attrs: Vec<(u16, Vec<u8>)> = attributes(&request, NLMSG_HEADER + NFGEN_HEADER)
            .map(|a| a.map(|(k, v)| (k, v.to_vec())).unwrap())
            .collect();
        let offload = IPS_OFFLOAD.to_be_bytes().to_vec();
        assert_eq!(attrs, [(CTA_STATUS, offload.clone()), (CTA_STATUS_MASK, offload)]);
    }

    fn done(seq: u32, code: i32) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&20u32.to_ne_bytes());
        m.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        m.extend_from_slice(&2u16.to_ne_bytes());
        m.extend_from_slice(&seq.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(&code.to_ne_bytes());
        m
    }

    #[test]
    fn labels_follow_the_kernels_layout() {
        let l = Labels::of([BIT_F, BIT_R, 64 + 3, 5]);
        assert_eq!(l.0[7], 0x80, "bit 63 is the top bit of byte 7");
        assert_eq!(l.0[8], 0x01 | 0x08, "bits 64 and 67 in byte 8");
        assert_eq!(l.0[0], 0x20);
        assert!(l.has(67) && l.has(BIT_R) && !l.has(66) && !l.has(200));
        assert_eq!(l.members().collect::<Vec<_>>(), [3]);
        assert!(l.any_polywan());
        assert!(!Labels::of([5, 62]).any_polywan());
        assert_eq!(Labels::of([127]).0[15], 0x80);
    }

    #[test]
    #[ignore = "rewrites the fuzz seeds: cargo test -p polywan --lib fuzz_seeds -- --ignored"]
    fn fuzz_seeds() {
        let mut e = Entry::for_tests(
            udp("10.1.0.2", "198.18.100.1", 40000, 5009),
            77,
            0x0100_0000,
            Some(Labels::of([BIT_R, 65])),
        );
        e.reply = Some(udp("198.18.100.1", "192.0.2.10", 5009, 40000));
        e.status = IPS_SRC_NAT | IPS_OFFLOAD;
        let mut help = Vec::new();
        attribute(&mut help, CTA_HELP_NAME, b"sip\0");
        let mut extra = Vec::new();
        nested(&mut extra, CTA_HELP, &help);
        attribute(&mut extra, CTA_ZONE, &3u16.to_be_bytes());
        let mut d = entry_message(1, 2, &e, &extra);
        d.extend_from_slice(&done(1, 0));
        crate::fuzzing::seed("netlink", "conntrack-dump", Some(2), &d);
    }

    #[test]
    fn an_error_code_of_i32_min_is_reported_not_negated_into_a_panic() {
        // Fuzzing (tests/fuzz/netlink/crash-ba35e1c6…): an NLMSG_ERROR or
        // NLMSG_DONE status of i32::MIN overflowed its negation in builds
        // with overflow checks; it is reported as it is read.
        let code = i32::MIN.to_ne_bytes();
        assert_eq!(ack_error(&code).unwrap().map(|e| e.errno), Some(i32::MIN));
        assert_eq!(done_error(&code).unwrap().map(|e| e.errno), Some(i32::MIN));
    }

    #[test]
    fn a_dump_gives_its_entries_and_ends() {
        let mut e = Entry::for_tests(
            udp("10.1.0.2", "198.18.100.1", 40000, 5009),
            77,
            0x0100_0000,
            Some(Labels::of([BIT_R, 65])),
        );
        e.reply = Some(udp("198.18.100.1", "192.0.2.10", 5009, 40000));
        e.status = IPS_SRC_NAT | IPS_OFFLOAD;
        let mut help = Vec::new();
        attribute(&mut help, CTA_HELP_NAME, b"sip\0");
        let mut extra = Vec::new();
        nested(&mut extra, CTA_HELP, &help);
        attribute(&mut extra, CTA_ZONE, &3u16.to_be_bytes());
        let mut d = entry_message(4, 2, &e, &extra);
        d.extend_from_slice(&done(4, 0));
        let mut out = Vec::new();
        assert_eq!(parse_dump(&d, 4, &mut out), Ok(true));
        let got = &out[0];
        assert_eq!(got.original, e.original);
        assert_eq!(got.reply, e.reply);
        assert_eq!((got.id, got.mark, got.zone), (77, 0x0100_0000, 3));
        assert_eq!(got.labels, e.labels);
        assert_eq!(got.helper.as_deref(), Some("sip"));
        assert!(got.source_nat() && got.offloaded() && !got.destination_nat() && !got.expected());
        assert_eq!(
            got.raw_original, e.raw_original,
            "the tuple is kept as the kernel wrote it"
        );
        // Another request's parts are skipped.
        let mut out = Vec::new();
        assert_eq!(parse_dump(&d, 5, &mut out), Ok(false));
        assert!(out.is_empty());
    }

    #[test]
    fn interrupted_failed_and_malformed_dumps_are_refused() {
        let e = Entry::for_tests(udp("fd00:1::2", "2001:db8:100::1", 1, 2), 1, 0, None);
        let mut out = Vec::new();
        assert_eq!(
            parse_dump(&entry_message(1, 2 | NLM_F_DUMP_INTR, &e, &[]), 1, &mut out),
            Err(Error::Interrupted)
        );
        assert!(matches!(
            parse_dump(&done(1, -12), 1, &mut out),
            Err(Error::Kernel(KernelError { errno: 12, .. }))
        ));
        // An entry without its id cannot be named.
        let mut attrs = Vec::new();
        nested(&mut attrs, CTA_TUPLE_ORIG, &e.raw_original);
        let m = message(IPCTNL_MSG_CT_NEW, 2, 1, AF_INET6, &attrs);
        assert!(matches!(parse_dump(&m, 1, &mut out), Err(Error::Malformed(_))));
        // Labels of another length are not PolyWAN's layout.
        let mut attrs = Vec::new();
        nested(&mut attrs, CTA_TUPLE_ORIG, &e.raw_original);
        attribute(&mut attrs, CTA_ID, &1u32.to_be_bytes());
        attribute(&mut attrs, CTA_LABELS, &[0u8; 12]);
        let m = message(IPCTNL_MSG_CT_NEW, 2, 1, AF_INET6, &attrs);
        assert!(matches!(parse_dump(&m, 1, &mut out), Err(Error::Malformed(_))));
    }

    #[test]
    fn icmp_and_portless_tuples_are_parsed() {
        let t = Tuple {
            src: "10.1.0.2".parse().unwrap(),
            dst: "198.18.100.1".parse().unwrap(),
            protocol: 1,
            ports: Ports::Icmp {
                kind: 8,
                code: 0,
                id: 4242,
            },
        };
        let e = Entry::for_tests(t, 9, 0, None);
        let mut out = Vec::new();
        parse_dump(&entry_message(1, 2, &e, &[]), 1, &mut out).unwrap();
        assert_eq!(out[0].original, t);
        assert_eq!(t.to_string(), "icmp 10.1.0.2 -> 198.18.100.1 type 8 code 0 id 4242");
        let gre = Tuple {
            protocol: 47,
            ports: Ports::None,
            ..t
        };
        let mut raw = Vec::new();
        put_tuple(&mut raw, &gre);
        assert_eq!(parse_tuple(&raw).unwrap(), (gre, None));
    }

    #[test]
    fn directional_zones_are_read_from_the_tuples() {
        let t = udp("10.1.0.2", "198.18.100.1", 1, 2);
        let mut e = Entry::for_tests(t, 5, 0, None);
        assert!(e.default_zone());
        // A reply-only zone: the reply tuple carries CTA_TUPLE_ZONE.
        let mut reply = Vec::new();
        put_tuple(&mut reply, &udp("198.18.100.1", "10.1.0.2", 2, 1));
        attribute(&mut reply, CTA_TUPLE_ZONE, &7u16.to_be_bytes());
        let mut extra = Vec::new();
        nested(&mut extra, CTA_TUPLE_REPLY, &reply);
        let mut out = Vec::new();
        parse_dump(&entry_message(1, 2, &e, &extra), 1, &mut out).unwrap();
        assert_eq!(out[0].tuple_zones, (None, Some(7)));
        assert!(!out[0].default_zone());
        // An original-only zone stays in the tuple sent back.
        let mut orig = e.raw_original.clone();
        attribute(&mut orig, CTA_TUPLE_ZONE, &9u16.to_be_bytes());
        e.raw_original = orig;
        let mut out = Vec::new();
        parse_dump(&entry_message(1, 2, &e, &[]), 1, &mut out).unwrap();
        assert_eq!(out[0].tuple_zones, (Some(9), None));
        assert!(!out[0].default_zone());
        let d = delete_request(1, &out[0]);
        assert!(
            attributes(&d, 20)
                .map(Result::unwrap)
                .any(|(k, v)| k == CTA_TUPLE_ORIG && v == e.raw_original)
        );
    }

    #[test]
    fn messages_before_a_malformed_tail_are_kept() {
        let mut ack = done(9, 0);
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        let mut d = ack.clone();
        d.extend_from_slice(&[1u8, 2, 3]);
        let mut seen = Vec::new();
        let r = each_part(&d, |p| {
            seen.push(p.seq);
            Ok(())
        });
        assert!(matches!(r, Err(Error::Malformed(_))));
        assert_eq!(seen, [9], "the acknowledgement before the tail was handed out");
    }

    #[tokio::test]
    async fn no_datagram_is_read_past_the_deadline() {
        let mut s = socket().unwrap();
        let past = Instant::now() - Duration::from_millis(1);
        assert_eq!(recv(&mut s, past).await, Err(Error::TimedOut));
    }

    #[test]
    fn acknowledgements_and_trailing_bytes_do_not_end_a_dump() {
        let mut out = Vec::new();
        let mut ack = done(1, 0);
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        assert!(matches!(parse_dump(&ack, 1, &mut out), Err(Error::Malformed(_))));
        let mut d = done(1, 0);
        d.extend_from_slice(&[0u8; 8]);
        assert!(matches!(parse_dump(&d, 1, &mut out), Err(Error::Malformed(_))));
        // DONE's extended acknowledgement follows its status directly.
        let mut d = done(1, -22);
        attribute(&mut d, 1, b"bad filter\0");
        let len = d.len() as u32;
        d[0..4].copy_from_slice(&len.to_ne_bytes());
        match parse_dump(&d, 1, &mut out) {
            Err(Error::Kernel(k)) => assert_eq!((k.errno, k.extack.as_deref()), (22, Some("bad filter"))),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn requests_name_the_entry_by_its_tuple_and_id() {
        let mut e = Entry::for_tests(udp("10.1.0.2", "198.18.100.1", 40000, 5009), 0xdead_beef, 0, None);
        let d = delete_request(7, &e);
        assert_eq!(
            u16::from_ne_bytes([d[4], d[5]]),
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE
        );
        assert_eq!(u16::from_ne_bytes([d[6], d[7]]), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(d[16], AF_INET);
        let attrs: Vec<_> = attributes(&d, NLMSG_HEADER + NFGEN_HEADER)
            .map(Result::unwrap)
            .collect();
        assert_eq!(attrs[0], (CTA_TUPLE_ORIG, e.raw_original.as_slice()));
        assert_eq!(attrs[1], (CTA_ID, &0xdead_beefu32.to_be_bytes()[..]));
        assert_eq!(attrs.len(), 2, "no zone in the default zone");
        e.zone = 4;
        let d = delete_request(7, &e);
        assert!(
            attributes(&d, 20)
                .map(Result::unwrap)
                .any(|(k, v)| k == CTA_ZONE && v == 4u16.to_be_bytes())
        );
        // A clear never creates (no NLM_F_CREATE), never names an id (an
        // update ignores it), writes zero data under one bit.
        let l = clear_request(8, &e, 67);
        assert_eq!(u16::from_ne_bytes([l[6], l[7]]), NLM_F_REQUEST | NLM_F_ACK);
        let attrs: Vec<_> = attributes(&l, 20).map(Result::unwrap).collect();
        assert!(attrs.contains(&(CTA_LABELS, &[0u8; 16][..])));
        assert!(attrs.contains(&(CTA_LABELS_MASK, &Labels::of([67]).0[..])));
        assert!(!attrs.iter().any(|(k, _)| *k == CTA_ID));
        // The dump filters.
        let r = dump_request(
            1,
            Filter::Ports {
                ipv6: true,
                protocol: IPPROTO_UDP,
                src: 51820,
                dst: 443,
            },
        );
        assert_eq!(r[16], AF_INET6);
        let attrs: Vec<_> = attributes(&r, 20).map(Result::unwrap).collect();
        assert_eq!(attrs[0].0, CTA_TUPLE_ORIG);
        let filter = attributes(attrs[1].1, 0).map(Result::unwrap).collect::<Vec<_>>();
        assert_eq!(
            (attrs[1].0, filter),
            (CTA_FILTER, vec![(CTA_FILTER_ORIG_FLAGS, &0x38u32.to_ne_bytes()[..])])
        );
        let r = dump_request(
            1,
            Filter::Mark {
                value: 0x0100_0000,
                mask: 0xff00_0000,
            },
        );
        assert_eq!(u16::from_ne_bytes([r[6], r[7]]), NLM_F_REQUEST | NLM_F_DUMP);
        assert_eq!(r[16], AF_UNSPEC);
        let attrs: Vec<_> = attributes(&r, 20).map(Result::unwrap).collect();
        assert_eq!(
            attrs,
            [(CTA_MARK, &[1u8, 0, 0, 0][..]), (CTA_MARK_MASK, &[0xffu8, 0, 0, 0][..])]
        );
    }
}
