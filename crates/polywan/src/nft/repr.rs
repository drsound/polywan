//! The rule representation (SPEC.md §4.7, §7): tables, sets, counters,
//! chains and rules as values, rendered in the layout of `nft list ruleset`
//! (FR-FW-3). The text is the contract (goldens, `export-nft`); the values
//! make the ruleset's properties structural: there is no accept verdict
//! (INV-7, FR-FW-4), a mark write is only a constant write of the PolyWAN
//! field (FR-MARK-3) and a label write only a bit of PolyWAN's range.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ipnet::IpNet;

use crate::model::{Family, FieldValue, FwMask, UplinkId};

use super::{FLOWTABLE, OFFLOAD_PRIORITY, TABLE};

/// The nftables limit of a comment, in bytes (`NFTNL_UDATA_COMMENT_MAXLEN`).
pub const COMMENT_MAX: usize = 128;

/// A conntrack label bit PolyWAN owns (63–127, INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(u8);

impl Label {
    /// F: classified by the default stage (FR-UDP-2).
    pub const F: Label = Label(63);
    /// R: UDP recovery applies (FR-UDP-2).
    pub const R: Label = Label(64);
    /// W: authorised by a portal-login window (FR-KS-4); 64 + 63, an id
    /// never allocated.
    pub const W: Label = Label(127);

    /// Refuses bits outside PolyWAN's range.
    pub fn new(bit: u8) -> Option<Label> {
        (63..=127).contains(&bit).then_some(Label(bit))
    }

    /// M: the bit of uplink `id`, 64 + id (FR-KS-4, FR-UDP-2), for an
    /// allocated id (never W's).
    pub fn member(id: UplinkId) -> Label {
        debug_assert!(id.get() <= UplinkId::ALLOCATED, "id {id} is never allocated");
        Label(64 + id.get())
    }

    pub fn bit(self) -> u8 {
        self.0
    }
}

/// A table: named counters, sets, the flowtable and chains, listed in that
/// order as `nft list ruleset` does.
#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    pub mask: FwMask,
    pub counters: Vec<Counter>,
    pub sets: Vec<Set>,
    /// PolyWAN's flowtable while offload is active (FR-OFL-2).
    pub flowtable: Option<Flowtable>,
    pub chains: Vec<Chain>,
}

/// PolyWAN's flowtable [`FLOWTABLE`] (FR-OFL-2, design note 11 D2): software
/// offload on the ingress hook at [`OFFLOAD_PRIORITY`], never `flags
/// offload`, with `counter` so that conntrack accounting includes the
/// accelerated packets (FR-OFL-11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flowtable {
    /// Every device of every eligible stack, sorted: Linux 6.1 refuses a
    /// flowtable that names a missing device.
    pub devices: Vec<String>,
    /// The eligible interfaces in slot order: the inputs of the evidence
    /// sets ([`super::evidence_sets`]); not rendered.
    pub inputs: Vec<String>,
    /// The managed families, whose connections are admitted; not rendered.
    pub families: Vec<Family>,
    /// The ifindex of each listed device when planned
    /// ([`super::OffloadPlan::incarnations`]); not rendered, nor listed
    /// ([`Table::same_listing`]), but part of the structure: another device
    /// under a listed name re-creates the objects.
    pub incarnations: BTreeMap<String, u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Counter {
    pub name: String,
    pub comment: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Set {
    pub name: String,
    pub kind: SetKind,
    pub comment: String,
    pub elements: Vec<Element>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetKind {
    /// Interface names, regenerated with the table (FR-FW-5).
    Ifname,
    /// Marks (transport selectors, FR-KS-5).
    Mark,
    /// Constant mark values and ranges, regenerated with the table: one
    /// named set instead of an anonymous one in every rule that tests them
    /// (Linux 6.1 destroys each interval set of a replaced table after an
    /// RCU barrier that every `nft` of the host waits for).
    MarkIntervals,
    /// Address intervals of a family (local networks, FR-KS-12).
    Addresses(Family),
    /// Families with a kernel timeout (portal-login and bootstrap windows,
    /// FR-KS-4, FR-KS-10).
    Window,
    /// An evidence set of FR-OFL-4 (design note 11 D2): written by the
    /// evidence chain's `update` rules, never by PolyWAN, each element
    /// keyed by the conntrack original tuple and an interface index, with
    /// a timeout of [`EVIDENCE_TIMEOUT_S`] and at most [`EVIDENCE_SIZE`]
    /// elements. Emptied only by being replaced (FR-OFL-5).
    Evidence(Family),
    /// The kill switch's record of rejected packets of a stage and family
    /// (FR-KS-9, design note 9 D10): written by the ruleset's `update`
    /// rules, never by PolyWAN, each element with its counter and a
    /// timeout of [`RECORD_TIMEOUT_S`]; keyed by the output interface,
    /// the destination, the protocol, the destination port when `port`,
    /// and the mark's bits outside the PolyWAN field.
    Record { family: Family, port: bool },
}

/// The elements of a record set (FR-KS-9's bound): a full set keeps its
/// elements, and the packets it cannot record are still rejected. Small:
/// the record is read whole every 10 s and after every application, and
/// eight full sets of 4,096 took 1.9 s of `nft` and 105 MB of JSON values
/// (Linux 7.1, nftables 1.1.7); the status shows 64 destinations.
pub const RECORD_SIZE: u32 = 256;

/// A record element's timeout, refreshed by every packet it counts: the
/// time since its last packet is the timeout less what remains.
pub const RECORD_TIMEOUT_S: u64 = 600;

/// The elements of an evidence set (FR-OFL-4, design note 11 PK11-D Q2):
/// `size` preallocates the hash buckets (256 KiB here), re-allocated at
/// every retirement; a full set keeps new connections on the slow path.
pub const EVIDENCE_SIZE: u32 = 16_384;

/// The evidence sets' size: [`EVIDENCE_SIZE`], or a scenario's
/// (`crate::test_hooks::evidence_size`).
pub fn evidence_size() -> u32 {
    crate::test_hooks::evidence_size(EVIDENCE_SIZE)
}

/// An evidence element expires 30 s after the last packet that refreshed
/// it (FR-OFL-4).
pub const EVIDENCE_TIMEOUT_S: u64 = 30;

impl SetKind {
    /// Whether the elements are derived at runtime and updated in their own
    /// transactions (FR-FW-5): they are compared with the desired elements,
    /// never with a recorded listing (FR-REC-6).
    pub fn runtime(self) -> bool {
        matches!(self, SetKind::Mark | SetKind::Addresses(_) | SetKind::Window)
    }

    /// For the sets the ruleset writes (records and evidence): their size,
    /// whether each element counts its packets, and their timeout in
    /// seconds.
    fn ruleset_written(self) -> Option<(u32, bool, u64)> {
        match self {
            SetKind::Record { .. } => Some((RECORD_SIZE, true, RECORD_TIMEOUT_S)),
            SetKind::Evidence(_) => Some((evidence_size(), false, EVIDENCE_TIMEOUT_S)),
            _ => None,
        }
    }

    fn declaration(self) -> (&'static str, Option<&'static str>) {
        match self {
            SetKind::Ifname => ("ifname", None),
            SetKind::Mark => ("mark", None),
            SetKind::MarkIntervals => ("mark", Some("interval")),
            SetKind::Addresses(Family::V4) => ("ipv4_addr", Some("interval")),
            SetKind::Addresses(Family::V6) => ("ipv6_addr", Some("interval")),
            SetKind::Window => ("nf_proto", Some("timeout")),
            SetKind::Record { family, port } => (record_type(family, port), Some("dynamic,timeout")),
            SetKind::Evidence(Family::V4) => (
                "ipv4_addr . ipv4_addr . inet_service . inet_service . iface_index",
                Some("dynamic,timeout"),
            ),
            SetKind::Evidence(Family::V6) => (
                "ipv6_addr . ipv6_addr . inet_service . inet_service . iface_index",
                Some("dynamic,timeout"),
            ),
        }
    }
}

fn record_type(family: Family, port: bool) -> &'static str {
    match (family, port) {
        (Family::V4, true) => "ifname . ipv4_addr . inet_proto . inet_service . mark",
        (Family::V4, false) => "ifname . ipv4_addr . inet_proto . mark",
        (Family::V6, true) => "ifname . ipv6_addr . inet_proto . inet_service . mark",
        (Family::V6, false) => "ifname . ipv6_addr . inet_proto . mark",
    }
}

/// A set element. A window element carries its absolute deadline on the
/// daemon's `CLOCK_BOOTTIME`: its remaining time is computed when the text
/// is rendered, right before `nft` runs, and an element past its deadline
/// is omitted (FR-KS-7).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Element {
    Name(String),
    Mark(u32),
    /// An inclusive range of marks (a value is a range of one).
    MarkRange(u32, u32),
    Net(IpNet),
    Window {
        family: Family,
        timeout_ms: u64,
        deadline_ms: u64,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Chain {
    /// An identifier, never an nftables keyword (`fwd` is one): fixed, or
    /// numbered by the offload plan's slots (`ofl_a_0`).
    pub name: String,
    pub purpose: String,
    pub base: Option<Base>,
    pub lines: Vec<Line>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Base {
    pub kind: ChainType,
    pub hook: Hook,
    pub priority: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainType {
    Filter,
    Route,
    Nat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hook {
    Prerouting,
    Output,
    Forward,
    Postrouting,
}

/// A rule, or a `#` line that nftables does not retain (FR-FW-3).
#[derive(Clone, Debug, PartialEq)]
pub enum Line {
    Note(&'static str),
    Rule(Rule),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rule {
    pub matches: Vec<Match>,
    pub statements: Vec<Statement>,
    pub verdict: Option<Verdict>,
    pub comment: Option<String>,
}

/// The matches the generator uses.
#[derive(Clone, Debug, PartialEq)]
pub enum Match {
    NfProto(Family),
    NotNfProto(Family),
    /// `meta nfproto @SET` (the windows' gates).
    NfProtoIn(String),
    Iif(Ifaces),
    Oif(Ifaces),
    /// `oifname != @SET`.
    OifNotIn(&'static str),
    /// `meta iif 0`: no input interface, router-originated in postrouting.
    IifZero,
    CtState(CtState),
    Direction(Direction),
    NotDirection(Direction),
    NotPktTypeHost,
    CtMark(MarkTest),
    Mark(MarkTest),
    Saddr(IpNet),
    /// Destinations of one family.
    Daddr(Vec<IpNet>),
    /// Destinations of one family excluded.
    NotDaddr(Vec<IpNet>),
    DaddrIn(Family, String),
    FibDaddr(Vec<AddrType>),
    /// `fib daddr . oif type broadcast`.
    FibDaddrOifBroadcast,
    L4(Vec<L4>),
    NotL4(Vec<L4>),
    Dport(Ports),
    /// `tcp flags & rst == rst`: a TCP reset (with or without ACK).
    TcpRst,
    UdpSport(u16),
    UdpDport(u16),
    /// Neighbour discovery, router solicitations and multicast listener
    /// reports (FR-KS-3, FR-POL-6).
    RouterIcmpv6,
    /// The router's neighbour discovery and router solicitations alone.
    Icmpv6Discovery,
    /// The router's multicast listener reports alone.
    Icmpv6Reports,
    /// `ip6 hoplimit N`.
    HopLimit(u8),
    Skuid(u32),
    CtLabel(Label),
    /// `ct zone 0`.
    CtZone(u16),
    /// A packet not routed into an IPsec policy (FR-OFL-4, FR-NAT-2): `rt
    /// ipsec missing`, at the end of postrouting also a policy that matches
    /// only after the source translation (`nf_xfrm_me_harder`); in the NAT
    /// chain, before it.
    NoIpsecRoute,
    /// The connection's evidence (FR-OFL-4): its conntrack original tuple
    /// and the packet's interface `on`, in evidence set `set` of `family`.
    Evidence {
        set: String,
        family: Family,
        on: Side,
    },
}

/// The interface of a packet a key or a map reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// `iif`, `iifname`.
    Input,
    /// `oif`, `oifname`.
    Output,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Ifaces {
    One(String),
    Any(Vec<String>),
    In(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtState {
    New,
    Established,
    Related,
    Untracked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Original,
    Reply,
}

/// `X & MASK OP`: the mask and the values are encoded (FR-MARK-3).
#[derive(Clone, Debug, PartialEq)]
pub struct MarkTest {
    pub mask: u32,
    pub op: MarkOp,
}

#[derive(Clone, Debug, PartialEq)]
pub enum MarkOp {
    Eq(u32),
    Ne(u32),
    /// Values and inclusive ranges (a value is a range of one).
    In(Vec<(u32, u32)>),
    InSet(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrType {
    Broadcast,
    Multicast,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L4 {
    Tcp,
    Udp,
    Sctp,
    Icmp,
    Icmpv6,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Ports {
    Range(u16, u16),
    In(Vec<u16>),
    NotIn(Vec<u16>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Statement {
    /// The constant write of the PolyWAN field (FR-MARK-3).
    SetField {
        what: Field,
        value: FieldValue,
    },
    SetLabel(Label),
    /// A named counter.
    Count(String),
    Masquerade,
    Snat(std::net::IpAddr),
    /// `update @SET { KEY }` of a record set (FR-KS-9): in a rule of its
    /// own and without a verdict, so that a full set, which ends only the
    /// rule it is in, never skips the reject that follows.
    Update {
        set: String,
        family: Family,
        port: bool,
    },
    /// `update @SET { KEY }` of an evidence set (FR-OFL-4): the conntrack
    /// original tuple and the output interface. In a rule of its own that
    /// returns, followed by its failure counter: a full set, which ends
    /// only the rule it is in, is then counted (S8b Q6).
    Evidence {
        set: String,
        family: Family,
    },
    /// `flow add @ofl_ft` (FR-OFL-4): only in chain `ofl_add`.
    FlowAdd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Packet,
    Conntrack,
}

/// No accept (INV-7): rules end with `return`, or with the kill switch's and
/// the terminal local policies' verdicts (FR-FW-4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Return,
    Jump(String),
    /// `iifname vmap { "NAME" : jump CHAIN, … }`, or `oifname`: a jump by
    /// the packet's interface name (the offload's dispatch, design note 11
    /// D2).
    Vmap {
        on: Side,
        to: Vec<(String, String)>,
    },
    Reject(Reject),
    Drop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    TcpReset,
    AdminProhibited,
}

impl Rule {
    pub fn new(matches: Vec<Match>) -> Rule {
        Rule {
            matches,
            ..Rule::default()
        }
    }

    pub fn set(mut self, s: Statement) -> Rule {
        self.statements.push(s);
        self
    }

    pub fn then(mut self, v: Verdict) -> Rule {
        self.verdict = Some(v);
        self
    }

    pub fn returns(self) -> Rule {
        self.then(Verdict::Return)
    }

    pub fn comment(mut self, text: impl Into<String>) -> Rule {
        self.comment = Some(text.into());
        self
    }
}

/// A `comment` attribute (FR-FW-3): an nftables quoted string cannot hold a
/// double quote, and control characters would break the line, so both are
/// replaced; the text is cut to the limit on a character boundary.
pub fn comment(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = match c {
            '"' => '\'',
            c if c.is_control() => ' ',
            c => c,
        };
        if out.len() + c.len_utf8() > COMMENT_MAX {
            break;
        }
        out.push(c);
    }
    format!("comment \"{out}\"")
}

/// Quotes an interface name. Names are validated
/// (`config::validate::check_interface_name`) and contain no quote or
/// backslash; quoting keeps names such as `dnat` from being parsed as
/// keywords (IMPL-3).
fn quote(s: &str) -> String {
    debug_assert!(!s.contains(['"', '\\']));
    format!("\"{s}\"")
}

fn hex(v: u32) -> String {
    format!("{v:#010x}")
}

fn ip_word(f: Family) -> &'static str {
    match f {
        Family::V4 => "ip",
        Family::V6 => "ip6",
    }
}

/// A prefix as `nft` lists it: a host without its length.
fn net(n: &IpNet) -> String {
    if n.prefix_len() == n.max_prefix_len() {
        n.addr().to_string()
    } else {
        n.to_string()
    }
}

/// `x` or `{ x, y }`.
fn list<T>(items: &[T], f: impl Fn(&T) -> String) -> String {
    match items {
        [one] => f(one),
        _ => format!("{{ {} }}", items.iter().map(f).collect::<Vec<_>>().join(", ")),
    }
}

/// A duration as `nft` writes it (`1m35s92ms`).
pub fn duration(ms: u64) -> String {
    let mut out = String::new();
    let mut rest = ms;
    for (unit, size) in [
        ("d", 86_400_000),
        ("h", 3_600_000),
        ("m", 60_000),
        ("s", 1000),
        ("ms", 1),
    ] {
        if rest >= size {
            let _ = write!(out, "{}{unit}", rest / size);
            rest %= size;
        }
    }
    if out.is_empty() { "0ms".into() } else { out }
}

impl L4 {
    /// The protocol's name as nftables writes it.
    pub fn word(self) -> &'static str {
        match self {
            L4::Tcp => "tcp",
            L4::Udp => "udp",
            L4::Sctp => "sctp",
            L4::Icmp => "icmp",
            L4::Icmpv6 => "ipv6-icmp",
        }
    }
}

impl Ifaces {
    fn render(&self) -> String {
        match self {
            Ifaces::One(n) => quote(n),
            Ifaces::Any(names) => list(names, |n| quote(n)),
            Ifaces::In(set) => format!("@{set}"),
        }
    }
}

impl MarkTest {
    fn render(&self, what: &str) -> String {
        let m = hex(self.mask);
        match &self.op {
            MarkOp::Eq(v) => format!("{what} & {m} == {}", hex(*v)),
            MarkOp::Ne(v) => format!("{what} & {m} != {}", hex(*v)),
            MarkOp::In(ranges) => format!(
                "{what} & {m} {{ {} }}",
                ranges
                    .iter()
                    .map(|(a, b)| if a == b {
                        hex(*a)
                    } else {
                        format!("{}-{}", hex(*a), hex(*b))
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            MarkOp::InSet(set) => format!("{what} & {m} @{set}"),
        }
    }
}

impl Match {
    fn render(&self) -> String {
        match self {
            Match::NfProto(f) => format!("meta nfproto {}", f.key()),
            Match::NotNfProto(f) => format!("meta nfproto != {}", f.key()),
            Match::NfProtoIn(set) => format!("meta nfproto @{set}"),
            Match::Iif(i) => format!("iifname {}", i.render()),
            Match::Oif(i) => format!("oifname {}", i.render()),
            Match::OifNotIn(set) => format!("oifname != @{set}"),
            Match::IifZero => "meta iif 0".into(),
            Match::CtState(s) => format!(
                "ct state {}",
                match s {
                    CtState::New => "new",
                    CtState::Established => "established",
                    CtState::Related => "related",
                    CtState::Untracked => "untracked",
                }
            ),
            Match::Direction(d) => format!("ct direction {}", d.word()),
            Match::NotDirection(d) => format!("ct direction != {}", d.word()),
            Match::NotPktTypeHost => "meta pkttype != host".into(),
            Match::CtMark(t) => t.render("ct mark"),
            Match::Mark(t) => t.render("meta mark"),
            Match::Saddr(n) => format!("{} saddr {}", ip_word(Family::of(n.addr())), net(n)),
            Match::Daddr(nets) => format!(
                "{} daddr {}",
                ip_word(nets.first().map_or(Family::V4, |n| Family::of(n.addr()))),
                list(nets, net)
            ),
            Match::NotDaddr(nets) => format!(
                "{} daddr != {}",
                ip_word(nets.first().map_or(Family::V4, |n| Family::of(n.addr()))),
                list(nets, net)
            ),
            Match::DaddrIn(f, set) => format!("{} daddr @{set}", ip_word(*f)),
            Match::FibDaddr(types) => format!(
                "fib daddr type {}",
                list(types, |t| match t {
                    AddrType::Broadcast => "broadcast".into(),
                    AddrType::Multicast => "multicast".into(),
                })
            ),
            Match::FibDaddrOifBroadcast => "fib daddr . oif type broadcast".into(),
            Match::L4(p) => format!("meta l4proto {}", list(p, |p| p.word().into())),
            Match::NotL4(p) => format!("meta l4proto != {}", list(p, |p| p.word().into())),
            Match::Dport(Ports::Range(a, b)) if a == b => format!("th dport {a}"),
            Match::Dport(Ports::Range(a, b)) => format!("th dport {a}-{b}"),
            Match::Dport(Ports::In(p)) => format!("th dport {}", list(p, u16::to_string)),
            Match::Dport(Ports::NotIn(p)) => format!("th dport != {}", list(p, u16::to_string)),
            Match::TcpRst => "tcp flags & rst == rst".into(),
            Match::UdpSport(p) => format!("udp sport {p}"),
            Match::UdpDport(p) => format!("udp dport {p}"),
            Match::RouterIcmpv6 => "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, \
                                   mld-listener-report, mld2-listener-report }"
                .into(),
            Match::Icmpv6Discovery => {
                "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }".into()
            }
            Match::Icmpv6Reports => "icmpv6 type { mld-listener-report, mld2-listener-report }".into(),
            Match::HopLimit(h) => format!("ip6 hoplimit {h}"),
            Match::Skuid(u) => format!("meta skuid {u}"),
            Match::CtLabel(l) => format!("ct label {}", l.bit()),
            Match::CtZone(z) => format!("ct zone {z}"),
            Match::NoIpsecRoute => "rt ipsec missing".into(),
            Match::Evidence { set, family, on } => format!("{} @{set}", evidence_key(*family, *on)),
        }
    }
}

impl Side {
    fn word(self) -> &'static str {
        match self {
            Side::Input => "iif",
            Side::Output => "oif",
        }
    }
}

/// An evidence element's key (FR-OFL-4): the conntrack original tuple,
/// which NAT does not change, and an interface index.
fn evidence_key(family: Family, on: Side) -> String {
    let a = ip_word(family);
    format!(
        "ct original {a} saddr . ct original {a} daddr . ct original proto-src . ct original proto-dst . {}",
        on.word()
    )
}

impl Direction {
    /// The direction as nftables writes it.
    pub fn word(self) -> &'static str {
        match self {
            Direction::Original => "original",
            Direction::Reply => "reply",
        }
    }
}

impl Statement {
    fn render(&self, mask: FwMask) -> String {
        match self {
            Statement::SetField { what, value } => {
                let w = match what {
                    Field::Packet => "meta mark",
                    Field::Conntrack => "ct mark",
                };
                format!("{w} set {w} & {} | {}", hex(!mask.mask()), hex(mask.encode(*value)))
            }
            Statement::SetLabel(l) => format!("ct label set {}", l.bit()),
            Statement::Count(name) => format!("counter name {name}"),
            Statement::Masquerade => "masquerade".into(),
            Statement::Snat(std::net::IpAddr::V4(a)) => format!("snat ip to {a}"),
            Statement::Snat(std::net::IpAddr::V6(a)) => format!("snat ip6 to {a}"),
            Statement::Update { set, family, port } => format!(
                "update @{set} {{ oifname . {} daddr . meta l4proto . {}meta mark & {} }}",
                ip_word(*family),
                if *port { "th dport . " } else { "" },
                hex(!mask.mask())
            ),
            Statement::Evidence { set, family } => {
                format!("update @{set} {{ {} }}", evidence_key(*family, Side::Output))
            }
            Statement::FlowAdd => format!("flow add @{FLOWTABLE}"),
        }
    }
}

impl Verdict {
    fn render(&self) -> String {
        match self {
            Verdict::Return => "return".into(),
            Verdict::Jump(chain) => format!("jump {chain}"),
            Verdict::Vmap { on, to } => format!(
                "{}name vmap {{ {} }}",
                on.word(),
                to.iter()
                    .map(|(name, chain)| format!("{} : jump {chain}", quote(name)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Verdict::Reject(Reject::TcpReset) => "reject with tcp reset".into(),
            Verdict::Reject(Reject::AdminProhibited) => "reject with icmpx admin-prohibited".into(),
            Verdict::Drop => "drop".into(),
        }
    }
}

impl Rule {
    pub fn render(&self, mask: FwMask) -> String {
        let mut parts: Vec<String> = self.matches.iter().map(Match::render).collect();
        parts.extend(self.statements.iter().map(|s| s.render(mask)));
        parts.extend(self.verdict.as_ref().map(Verdict::render));
        parts.extend(self.comment.as_deref().map(comment));
        parts.join(" ")
    }
}

impl Element {
    /// `None` for a window element past its deadline.
    fn render(&self, now_ms: u64) -> Option<String> {
        Some(match self {
            Element::Name(n) => quote(n),
            Element::Mark(m) => hex(*m),
            Element::MarkRange(a, b) if a == b => hex(*a),
            Element::MarkRange(a, b) => format!("{}-{}", hex(*a), hex(*b)),
            Element::Net(n) => net(n),
            Element::Window {
                family,
                timeout_ms,
                deadline_ms,
            } => {
                let left = deadline_ms.checked_sub(now_ms).filter(|l| *l > 0)?;
                format!(
                    "{} timeout {} expires {}",
                    family.key(),
                    duration(*timeout_ms),
                    duration(left.min(*timeout_ms))
                )
            }
        })
    }
}

impl Set {
    /// The elements' text at `now_ms`, `None` when no element remains.
    pub fn elements_text(&self, now_ms: u64) -> Option<String> {
        elements_text(&self.elements, now_ms)
    }
}

/// `elements`' text at `now_ms`, `None` when none remains.
pub fn elements_text(elements: &[Element], now_ms: u64) -> Option<String> {
    let e: Vec<String> = elements.iter().filter_map(|e| e.render(now_ms)).collect();
    (!e.is_empty()).then(|| format!("{{ {} }}", e.join(", ")))
}

impl Flowtable {
    /// What the kernel is given and lists: the structure's part of the
    /// flowtable, without the incarnations.
    pub fn listed(&self) -> (&[String], &[String], &[Family]) {
        (&self.devices, &self.inputs, &self.families)
    }

    fn render(&self) -> String {
        let devices = self.devices.iter().map(|d| quote(d)).collect::<Vec<_>>().join(", ");
        format!(
            "\tflowtable {FLOWTABLE} {{\n\t\thook ingress priority {OFFLOAD_PRIORITY}\n\t\tdevices = {{ {devices} }}\n\t\tcounter\n\t}}\n"
        )
    }
}

impl ChainType {
    /// The type's name as nftables writes it.
    pub fn word(self) -> &'static str {
        match self {
            ChainType::Filter => "filter",
            ChainType::Route => "route",
            ChainType::Nat => "nat",
        }
    }
}

impl Hook {
    /// The hook's name as nftables writes it.
    pub fn word(self) -> &'static str {
        match self {
            Hook::Prerouting => "prerouting",
            Hook::Output => "output",
            Hook::Forward => "forward",
            Hook::Postrouting => "postrouting",
        }
    }
}

impl Base {
    fn render(self) -> String {
        format!(
            "type {} hook {} priority {}; policy accept;",
            self.kind.word(),
            self.hook.word(),
            self.priority
        )
    }
}

impl Table {
    /// The table definition, with the windows' remaining time at `now_ms`
    /// (`CLOCK_BOOTTIME`, milliseconds).
    pub fn render(&self, now_ms: u64) -> String {
        let mut blocks: Vec<String> = Vec::new();
        for c in &self.counters {
            blocks.push(format!("\tcounter {} {{\n\t\t{}\n\t}}\n", c.name, comment(&c.comment)));
        }
        for s in &self.sets {
            let (kind, flags) = s.kind.declaration();
            let mut b = format!("\tset {} {{\n\t\ttype {kind}\n", s.name);
            let written = s.kind.ruleset_written();
            if let Some((size, ..)) = written {
                let _ = writeln!(b, "\t\tsize {size}");
            }
            if let Some(f) = flags {
                let _ = writeln!(b, "\t\tflags {f}");
            }
            if let Some((_, counter, timeout_s)) = written {
                if counter {
                    b.push_str("\t\tcounter\n");
                }
                let _ = writeln!(b, "\t\ttimeout {}", duration(timeout_s * 1000));
            }
            let _ = writeln!(b, "\t\t{}", comment(&s.comment));
            if let Some(e) = s.elements_text(now_ms) {
                let _ = writeln!(b, "\t\telements = {e}");
            }
            b.push_str("\t}\n");
            blocks.push(b);
        }
        if let Some(ft) = &self.flowtable {
            blocks.push(ft.render());
        }
        for c in &self.chains {
            let mut b = format!("\tchain {} {{\n\t\t{}\n", c.name, comment(&c.purpose));
            if let Some(base) = c.base {
                let _ = writeln!(b, "\t\t{}", base.render());
            }
            for l in &c.lines {
                match l {
                    Line::Note(n) => {
                        let _ = writeln!(b, "\t\t# {n}");
                    }
                    Line::Rule(r) => {
                        let _ = writeln!(b, "\t\t{}", r.render(self.mask));
                    }
                }
            }
            b.push_str("\t}\n");
            blocks.push(b);
        }
        format!("table inet {TABLE} {{\n{}}}\n", blocks.join("\n"))
    }

    pub fn rules(&self) -> impl Iterator<Item = (&Chain, &Rule)> {
        self.chains.iter().flat_map(|c| {
            c.lines.iter().filter_map(move |l| match l {
                Line::Rule(r) => Some((c, r)),
                Line::Note(_) => None,
            })
        })
    }

    pub fn set(&self, name: &str) -> Option<&Set> {
        self.sets.iter().find(|s| s.name == name)
    }

    pub fn chain(&self, name: &str) -> Option<&Chain> {
        self.chains.iter().find(|c| c.name == name)
    }
}
