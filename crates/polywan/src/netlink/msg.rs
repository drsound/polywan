//! Construction and parsing of rule, route, link and address messages, with
//! the normalisation that dumps need (FR-REC-6, S3): `FRA_SUPPRESS_PREFIXLEN`
//! `0xffffffff` means unset; a zero mark is dumped with `FRA_FWMASK` only;
//! `unreachable`, `goto` and `nop` rules carry table 0; the kernel's status
//! flags of a rule (an unresolved `goto`, a detached interface) are not part
//! of it; a single-nexthop route equals a one-member multipath route.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use netlink_packet_core::DecodeError;
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use netlink_packet_route::link::{
    InfoBridge, InfoData, InfoVlan, LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteNextHop, RouteNextHopFlags,
    RoutePreference, RouteProtocol, RouteScope, RouteType, RouteVia,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange, RuleUidRange};
use netlink_packet_route::{AddressFamily, IpProtocol, RouteNetlinkMessage};

use ipnet::IpNet;

use crate::model::Family;
use crate::plan::{Action, NextHop, ROUTE_METRIC, Route, RouteKey, Rule, Selector};

pub const TABLE_MAIN: u32 = 254;
/// The kernel's `local` table: its local and broadcast routes.
pub const TABLE_LOCAL: u32 = 255;
/// The kernel's `default` table, looked up after `main`.
pub const TABLE_DEFAULT: u32 = 253;

/// The link kind of WireGuard devices, as `InfoKind` displays it.
const WIREGUARD: &str = "wireguard";

pub fn address_family(f: Family) -> AddressFamily {
    match f {
        Family::V4 => AddressFamily::Inet,
        Family::V6 => AddressFamily::Inet6,
    }
}

pub fn family(af: AddressFamily) -> Option<Family> {
    match af {
        AddressFamily::Inet => Some(Family::V4),
        AddressFamily::Inet6 => Some(Family::V6),
        _ => None,
    }
}

pub(crate) fn host_len(a: IpAddr) -> u8 {
    match a {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// `rta_expires` of `RTA_CACHEINFO`: clock ticks (`USER_HZ`, 100 on every
/// supported architecture) until expiry, negative once past, 0 without
/// expiry.
fn expiry(ticks: u32) -> Option<Instant> {
    let ticks = ticks as i32;
    let left = Duration::from_millis(u64::from(ticks.unsigned_abs()) * 10);
    let now = Instant::now();
    match ticks {
        0 => None,
        t if t > 0 => Some(now + left),
        _ => Some(now.checked_sub(left).unwrap_or(now)),
    }
}

fn ip(a: &RouteAddress) -> Option<IpAddr> {
    match a {
        RouteAddress::Inet(v) => Some(IpAddr::V4(*v)),
        RouteAddress::Inet6(v) => Some(IpAddr::V6(*v)),
        _ => None,
    }
}

/// `RTA_VIA`: a gateway that may be of the other family (an IPv4 route
/// through an IPv6 gateway, as NetworkManager's CLAT installs it,
/// FR-DISC-10).
fn via(v: &RouteVia) -> Option<IpAddr> {
    match v {
        RouteVia::Inet(a) => Some(IpAddr::V4(*a)),
        RouteVia::Inet6(a) => Some(IpAddr::V6(*a)),
        _ => None,
    }
}

// ------------------------------------------------------------------ rules

/// The message that creates (or, as a `DelRule`, deletes) a planned rule.
pub fn rule_message(r: &Rule, protocol: u8) -> RuleMessage {
    let mut m = RuleMessage::default();
    m.header.family = address_family(r.family);
    m.header.table = 0;
    m.attributes.push(RuleAttribute::Priority(r.priority));
    m.attributes
        .push(RuleAttribute::Protocol(RouteProtocol::from(protocol)));
    match r.action {
        Action::Lookup(t) => {
            m.header.action = RuleAction::ToTable;
            m.attributes.push(RuleAttribute::Table(t));
        }
        Action::LookupSuppress { table, prefixlen } => {
            m.header.action = RuleAction::ToTable;
            m.attributes.push(RuleAttribute::Table(table));
            m.attributes
                .push(RuleAttribute::SuppressPrefixLen(u32::from(prefixlen)));
        }
        Action::Goto(p) => {
            m.header.action = RuleAction::Goto;
            m.attributes.push(RuleAttribute::Goto(p));
        }
        Action::Nop => m.header.action = RuleAction::Nop,
        Action::Unreachable => m.header.action = RuleAction::Unreachable,
    }
    let s = &r.selector;
    if s.invert {
        m.header.flags |= RuleFlags::Invert;
    }
    if let Some((mark, mask)) = s.fwmark {
        m.attributes.push(RuleAttribute::FwMark(mark));
        m.attributes.push(RuleAttribute::FwMask(mask));
    }
    if let Some(a) = s.source {
        m.header.src_len = host_len(a);
        m.attributes.push(RuleAttribute::Source(a));
    }
    if let Some(d) = s.destination {
        m.header.dst_len = d.prefix_len();
        m.attributes.push(RuleAttribute::Destination(d.network()));
    }
    if s.iif_lo {
        m.attributes.push(RuleAttribute::Iifname("lo".into()));
    }
    if let Some(o) = &s.oif {
        m.attributes.push(RuleAttribute::Oifname(o.clone()));
    }
    if let Some((start, end)) = s.uid {
        m.attributes.push(RuleAttribute::UidRange(RuleUidRange { start, end }));
    }
    if let Some(p) = s.ipproto {
        m.attributes.push(RuleAttribute::IpProtocol(IpProtocol::from(p)));
    }
    if let Some((start, end)) = s.dport {
        m.attributes
            .push(RuleAttribute::DestinationPortRange(RulePortRange { start, end }));
    }
    m
}

/// A dumped rule, normalised.
#[derive(Clone, Debug)]
pub struct ObservedRule {
    pub family: Family,
    pub priority: u32,
    pub protocol: u8,
    /// The rule in PolyWAN's vocabulary (FR-ROUTE-3); `None` when it uses
    /// anything else (a TOS, an input interface other than `lo`, source
    /// ports, a source prefix, realms, `l3mdev`, another action…).
    pub shape: Option<(Selector, Action)>,
    /// The kernel's VRF rule (`l3mdev`), not a collision (FR-ROUTE-6).
    pub l3mdev: bool,
    pub message: RuleMessage,
}

/// `FRA_SPORT_MASK` (28) or `FRA_DPORT_MASK` (29) of `0xffff`: the whole
/// port, which recent kernels dump with every port range (no mask).
fn full_port_mask(nla: &netlink_packet_core::DefaultNla) -> bool {
    use netlink_packet_core::Nla;
    let mut value = [0u8; 2];
    matches!(nla.kind(), 28 | 29) && nla.value_len() == 2 && {
        nla.emit_value(&mut value);
        value == [0xff, 0xff]
    }
}

/// The kernel's status flags of a dumped rule, which describe its state, not
/// the rule: a `goto` whose target is missing, an interface that does not
/// exist.
fn status_flags() -> RuleFlags {
    RuleFlags::Unresolved | RuleFlags::IifDetached | RuleFlags::OifDetached | RuleFlags::DevDetached
}

impl ObservedRule {
    pub fn parse(m: &RuleMessage) -> Option<ObservedRule> {
        let family = family(m.header.family)?;
        let (mut priority, mut protocol, mut table) = (0, 0, u32::from(m.header.table));
        let (mut mark, mut mask, mut spl, mut target) = (None, None, None, None);
        let mut sel = Selector {
            invert: m.header.flags.contains(RuleFlags::Invert),
            ..Selector::default()
        };
        let mut foreign = m.header.tos != 0 || !(status_flags() | RuleFlags::Invert).contains(m.header.flags);
        let mut l3mdev = false;
        for a in &m.attributes {
            match a {
                RuleAttribute::Priority(p) => priority = *p,
                RuleAttribute::Protocol(p) => protocol = u8::from(*p),
                RuleAttribute::Table(t) => table = *t,
                RuleAttribute::FwMark(v) => mark = Some(*v),
                RuleAttribute::FwMask(v) => mask = Some(*v),
                RuleAttribute::Source(a) if m.header.src_len == host_len(*a) => sel.source = Some(*a),
                RuleAttribute::Destination(a) => match IpNet::new(*a, m.header.dst_len) {
                    // `to 0/0`: no selector, as the planner writes it.
                    Ok(n) if n.prefix_len() == 0 => {}
                    Ok(n) if n.network() == *a => sel.destination = Some(n),
                    _ => foreign = true,
                },
                RuleAttribute::Iifname(n) if n == "lo" => sel.iif_lo = true,
                RuleAttribute::Oifname(n) => sel.oif = Some(n.clone()),
                RuleAttribute::UidRange(u) => sel.uid = Some((u.start, u.end)),
                RuleAttribute::IpProtocol(p) => sel.ipproto = Some(u8::from(*p)),
                RuleAttribute::DestinationPortRange(r) => sel.dport = Some((r.start, r.end)),
                RuleAttribute::Goto(p) => target = Some(*p),
                RuleAttribute::SuppressPrefixLen(v) => spl = (*v != u32::MAX).then_some(*v),
                RuleAttribute::SuppressIfGroup(u32::MAX) | RuleAttribute::L3MDev(false) => {}
                RuleAttribute::Other(nla) if full_port_mask(nla) => {}
                RuleAttribute::L3MDev(true) => l3mdev = true,
                _ => foreign = true,
            }
        }
        // A prefix length without its address, or an address without its
        // length.
        foreign |= (m.header.dst_len != 0) != sel.destination.is_some();
        foreign |= (m.header.src_len != 0) != sel.source.is_some();
        sel.fwmark = match (mark, mask) {
            (None, None) => None,
            (m, k) => Some((m.unwrap_or(0), k.unwrap_or(u32::MAX))),
        };
        let action = match (m.header.action, spl, target) {
            (RuleAction::ToTable, None, None) if table != 0 => Some(Action::Lookup(table)),
            (RuleAction::ToTable, Some(n), None) if table != 0 => u8::try_from(n)
                .ok()
                .map(|prefixlen| Action::LookupSuppress { table, prefixlen }),
            (RuleAction::Goto, None, Some(p)) if table == 0 => Some(Action::Goto(p)),
            (RuleAction::Nop, None, None) if table == 0 => Some(Action::Nop),
            (RuleAction::Unreachable, None, None) if table == 0 => Some(Action::Unreachable),
            _ => None,
        };
        Some(ObservedRule {
            family,
            priority,
            protocol,
            shape: action.filter(|_| !foreign && !l3mdev).map(|a| (sel, a)),
            l3mdev,
            message: m.clone(),
        })
    }

    /// Whether this dumped rule is the planned rule (same identity,
    /// protocol included).
    pub fn is(&self, r: &Rule, protocol: u8) -> bool {
        self.family == r.family
            && self.priority == r.priority
            && self.protocol == protocol
            && self
                .shape
                .as_ref()
                .is_some_and(|(s, a)| *s == r.selector && *a == r.action)
    }

    /// Whether it is `from all lookup TABLE`, with no other selector.
    pub fn looks_up(&self, table: u32) -> bool {
        self.shape
            .as_ref()
            .is_some_and(|(s, a)| *s == Selector::default() && *a == Action::Lookup(table))
    }
}

/// Dump filter for the rules of a family.
pub fn rule_dump(f: Family) -> RouteNetlinkMessage {
    let mut m = RuleMessage::default();
    m.header.family = address_family(f);
    RouteNetlinkMessage::GetRule(m)
}

// ----------------------------------------------------------------- routes

fn route_header(m: &mut RouteMessage, family: Family, table: u32, protocol: u8) {
    m.header.address_family = address_family(family);
    m.header.table = RouteHeader::RT_TABLE_UNSPEC;
    m.header.protocol = RouteProtocol::from(protocol);
    m.header.scope = RouteScope::Universe;
    m.header.kind = RouteType::Unicast;
    m.attributes.push(RouteAttribute::Table(table));
    m.attributes.push(RouteAttribute::Priority(ROUTE_METRIC));
}

fn route_destination(m: &mut RouteMessage, destination: Option<IpNet>) {
    if let Some(d) = destination {
        m.header.destination_prefix_length = d.prefix_len();
        m.attributes.push(RouteAttribute::Destination(d.network().into()));
    }
}

/// The message that installs a planned route (with `NLM_F_REPLACE`).
pub fn route_message(r: &Route, protocol: u8) -> RouteMessage {
    let mut m = RouteMessage::default();
    route_header(&mut m, r.family, r.table, protocol);
    route_destination(&mut m, r.destination);
    if let Some(s) = r.source {
        m.attributes.push(RouteAttribute::PrefSource(s.into()));
    }
    match r.nexthops.as_slice() {
        [h] => {
            if let Some(g) = h.gateway {
                m.attributes.push(RouteAttribute::Gateway(g.into()));
            }
            m.attributes.push(RouteAttribute::Oif(h.ifindex));
            if h.onlink {
                m.header.flags |= RouteFlags::Onlink;
            }
        }
        hops => {
            let hops = hops
                .iter()
                .map(|h| {
                    let mut n = RouteNextHop::default();
                    n.interface_index = h.ifindex;
                    // `weight − 1` is the kernel's representation (S3).
                    n.hops = u8::try_from(h.weight.clamp(1, 256) - 1).unwrap_or(u8::MAX);
                    if h.onlink {
                        n.flags |= RouteNextHopFlags::Onlink;
                    }
                    if let Some(g) = h.gateway {
                        n.attributes.push(RouteAttribute::Gateway(g.into()));
                    }
                    n
                })
                .collect();
            m.attributes.push(RouteAttribute::MultiPath(hops));
        }
    }
    m
}

/// The exact key that deletes a route of a PolyWAN table (§4.3): family,
/// table, destination, metric, protocol.
pub fn route_delete_key(key: RouteKey, protocol: u8) -> RouteMessage {
    let (family, table, destination) = key;
    let mut m = RouteMessage::default();
    route_header(&mut m, family, table, protocol);
    route_destination(&mut m, destination);
    m
}

/// Strict dump filter: the routes of one table, or of every table.
pub fn route_dump(f: Family, table: Option<u32>) -> RouteNetlinkMessage {
    let mut m = RouteMessage::default();
    m.header.address_family = address_family(f);
    m.header.kind = RouteType::Unspec;
    m.header.scope = RouteScope::Universe;
    m.header.protocol = RouteProtocol::Unspec;
    if let Some(t) = table {
        m.attributes.push(RouteAttribute::Table(t));
    }
    RouteNetlinkMessage::GetRoute(m)
}

/// A next hop of a dumped route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedHop {
    pub ifindex: u32,
    pub gateway: Option<IpAddr>,
    pub weight: u16,
    pub onlink: bool,
    pub dead: bool,
    pub linkdown: bool,
}

/// A dumped or notified route, normalised.
#[derive(Clone, Debug)]
pub struct ObservedRoute {
    pub family: Family,
    pub table: u32,
    pub protocol: u8,
    pub metric: u32,
    /// `None` for a default route.
    pub destination: Option<(IpAddr, u8)>,
    pub kind: RouteType,
    pub source: Option<IpAddr>,
    /// `RTA_SRC`: a source prefix the route is restricted to, a shape
    /// PolyWAN never installs nor copies (FR-ROUTE-9).
    pub source_prefix: Option<(IpAddr, u8)>,
    /// The route's TOS, another shape PolyWAN never reproduces.
    pub tos: u8,
    pub nexthops: Vec<ObservedHop>,
    /// `RTA_NH_ID`: the route uses a nexthop object (FR-DISC-3); the kernel
    /// also reports the resolved gateway and interface.
    pub nexthop_id: Option<u32>,
    /// `RTA_ENCAP` on the route or one of its next hops: a lightweight
    /// tunnel encapsulation (MPLS, seg6, an IP tunnel…), a shape PolyWAN
    /// never reproduces (FR-ROUTE-9).
    pub encap: bool,
    /// IPv6 router preference: -1 low, 0 medium, 1 high.
    pub preference: i8,
    /// When the route expires (Router Advertisement routes), as of the
    /// message's parsing. The kernel collects an expired route without a
    /// deletion notification and refreshes the expiry without a
    /// notification either (FR-DISC-5).
    pub expires_at: Option<Instant>,
}

impl ObservedRoute {
    pub fn parse(m: &RouteMessage) -> Option<ObservedRoute> {
        let family = family(m.header.address_family)?;
        let mut table = u32::from(m.header.table);
        let (mut metric, mut dst, mut source, mut gateway, mut oif, mut nh_id) = (0, None, None, None, None, None);
        let mut src = None;
        let mut multipath = None;
        let mut preference = 0;
        let mut expires_at = None;
        let mut encap = false;
        for a in &m.attributes {
            match a {
                RouteAttribute::CacheInfo(c) => expires_at = expiry(c.expires),
                RouteAttribute::Table(t) => table = *t,
                RouteAttribute::Priority(p) => metric = *p,
                RouteAttribute::Destination(d) => dst = ip(d),
                RouteAttribute::Source(s) => src = ip(s),
                RouteAttribute::PrefSource(s) => source = ip(s),
                RouteAttribute::Gateway(g) => gateway = ip(g),
                RouteAttribute::Via(v) => gateway = via(v),
                RouteAttribute::Oif(i) => oif = Some(*i),
                RouteAttribute::NhId(i) => nh_id = Some(*i),
                RouteAttribute::MultiPath(h) => multipath = Some(h),
                RouteAttribute::Encap(_) => encap = true,
                RouteAttribute::Preference(p) => {
                    preference = match p {
                        RoutePreference::High => 1,
                        RoutePreference::Low => -1,
                        _ => 0,
                    }
                }
                _ => {}
            }
        }
        let flags = m.header.flags;
        encap |= multipath.is_some_and(|hops| {
            hops.iter()
                .any(|h| h.attributes.iter().any(|a| matches!(a, RouteAttribute::Encap(_))))
        });
        let nexthops = match multipath {
            Some(hops) => hops
                .iter()
                .map(|h| ObservedHop {
                    ifindex: h.interface_index,
                    gateway: h.attributes.iter().find_map(|a| match a {
                        RouteAttribute::Gateway(g) => ip(g),
                        RouteAttribute::Via(v) => via(v),
                        _ => None,
                    }),
                    weight: u16::from(h.hops) + 1,
                    onlink: h.flags.contains(RouteNextHopFlags::Onlink),
                    dead: h.flags.contains(RouteNextHopFlags::Dead),
                    linkdown: h.flags.contains(RouteNextHopFlags::Linkdown),
                })
                .collect(),
            None => oif
                .map(|i| ObservedHop {
                    ifindex: i,
                    gateway,
                    weight: 1,
                    onlink: flags.contains(RouteFlags::Onlink),
                    dead: flags.contains(RouteFlags::Dead),
                    linkdown: flags.contains(RouteFlags::Linkdown),
                })
                .into_iter()
                .collect(),
        };
        let destination = match (dst, m.header.destination_prefix_length) {
            (_, 0) => None,
            (Some(d), len) => Some((d, len)),
            (None, len) => Some((
                if family == Family::V4 {
                    [0u8; 4].into()
                } else {
                    [0u8; 16].into()
                },
                len,
            )),
        };
        Some(ObservedRoute {
            family,
            table,
            protocol: u8::from(m.header.protocol),
            metric,
            destination,
            kind: m.header.kind,
            source,
            source_prefix: match (src, m.header.source_prefix_length) {
                (_, 0) => None,
                (Some(a), len) => Some((a, len)),
                (None, len) => Some((
                    if family == Family::V4 {
                        [0u8; 4].into()
                    } else {
                        [0u8; 16].into()
                    },
                    len,
                )),
            },
            tos: m.header.tos,
            nexthops,
            nexthop_id: nh_id,
            encap,
            preference,
            expires_at,
        })
    }

    /// Whether the route has expired (an expired route can stay listed for
    /// a moment before the kernel collects it).
    pub fn expired(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|t| t <= now)
    }

    pub fn is_default(&self) -> bool {
        self.destination.is_none()
    }

    /// Whether a next hop's gateway is of the other family (`RTA_VIA`):
    /// a route through translation, such as NetworkManager's CLAT IPv4
    /// default through an IPv6 gateway (FR-DISC-10). Never a connected
    /// route, never a gateway of the route's family.
    pub fn translated(&self) -> bool {
        self.nexthops
            .iter()
            .any(|h| h.gateway.is_some_and(|g| Family::of(g) != self.family))
    }

    /// Of `/1` or shorter (IPv4) or `/7` or shorter (IPv6), default routes
    /// included: the routes of `main` that never bypass PolyWAN (INV-1).
    pub fn short(&self) -> bool {
        self.destination.is_none_or(|(_, len)| len <= self.family.short_len())
    }

    /// The destination as a prefix; `None` for a default route.
    pub fn prefix(&self) -> Option<IpNet> {
        self.destination.and_then(|(a, len)| IpNet::new(a, len).ok())
    }

    /// Its key, as [`Route::key`].
    pub fn key(&self) -> RouteKey {
        (self.family, self.table, self.prefix())
    }

    /// The planned form of a PolyWAN route, for comparison with the desired
    /// state; `None` if it is not a usable PolyWAN-shaped route (metric
    /// 100, unicast). The members keep the kernel's order: a route whose
    /// members are in another order than planned differs (FR-ROUTE-5).
    pub fn as_planned(&self) -> Option<Route> {
        if self.destination.is_some() && self.prefix().is_none()
            || self.kind != RouteType::Unicast
            || self.metric != ROUTE_METRIC
            || self.nexthops.is_empty()
        {
            return None;
        }
        let single = self.nexthops.len() == 1;
        let nexthops: Vec<NextHop> = self
            .nexthops
            .iter()
            .map(|h| NextHop {
                ifindex: h.ifindex,
                gateway: h.gateway,
                onlink: h.onlink,
                weight: if single { 1 } else { h.weight },
            })
            .collect();
        Some(Route {
            family: self.family,
            table: self.table,
            destination: self.prefix(),
            source: self.source,
            nexthops,
        })
    }
}

// ------------------------------------------------------------------ links

/// A wireless event (WEXT: a Wi-Fi scan's results, an association's IEs):
/// an RTM_NEWLINK the kernel fills with the header, the name and
/// `IFLA_WIRELESS` only (net/wireless/wext-core.c, `rtnetlink_ifinfo_prep`),
/// no device's state; `rtnl_fill_ifinfo` never adds `IFLA_WIRELESS`, so the
/// attribute tells it apart (2.0.0's issue #29, Codex PK19-E1).
pub fn is_wireless_event(m: &LinkMessage) -> bool {
    m.attributes.iter().any(|a| matches!(a, LinkAttribute::Wireless(_)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedLink {
    pub index: u32,
    pub name: String,
    pub up: bool,
    pub lower_up: bool,
    pub point_to_point: bool,
    /// `IFLA_INFO_KIND` as the kernel names it (`wireguard`, `tun`, `ovpn`,
    /// …); `None` for devices without one (physical interfaces).
    pub kind: Option<String>,
    /// Link type `ppp` (`ARPHRD_PPP`).
    pub ppp: bool,
    pub mtu: Option<u32>,
    /// The device's place in a stack of devices (FR-OFL-3).
    pub stack: LinkStack,
    /// `IFLA_PERM_ADDRESS` when the kernel reports one and it is not zero:
    /// the address a device identified by `permanent_mac` is matched by
    /// (FR-DISC-1). Its current address is `stack.address`.
    pub permanent_address: Option<Vec<u8>>,
}

/// `ETH_P_8021Q`: an IEEE 802.1Q VLAN's protocol.
pub const ETH_P_8021Q: u16 = 0x8100;

/// `ETH_P_8021AD`: an IEEE 802.1ad (QinQ) VLAN's protocol.
pub const ETH_P_8021AD: u16 = 0x88a8;

/// What the offload's eligibility reads about a device besides its kind
/// (FR-OFL-3, design note 11 D3), and what its link trigger compares
/// (FR-OFL-5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkStack {
    /// Link type Ethernet (`ARPHRD_ETHER`): Ethernet cards, Wi-Fi, veth,
    /// TAP devices, bridges, VLANs, DSA ports and other virtual devices.
    pub ether: bool,
    /// `IFLA_LINK` when it names another device: a VLAN's lower device, a
    /// veth's peer, a DSA port's conduit.
    pub link: Option<u32>,
    /// `IFLA_LINK_NETNSID` present: the device `IFLA_LINK` names is in
    /// another network namespace, its index not one of this namespace's.
    pub link_elsewhere: bool,
    /// `IFLA_MASTER`: the bridge, bond or VRF the device is a port of.
    pub master: Option<u32>,
    /// `IFLA_ADDRESS`, the link-layer address.
    pub address: Vec<u8>,
    /// `IFLA_OPERSTATE` (RFC 2863's values), `None` when not reported.
    pub operstate: Option<u8>,
    /// A VLAN device's id and protocol.
    pub vlan: Option<Vlan>,
    /// A bridge's `IFLA_BR_VLAN_FILTERING`, `IFLA_BR_VLAN_PROTOCOL` and
    /// `IFLA_BR_VLAN_DEFAULT_PVID`: the link trigger compares them, since
    /// they change the VLAN a bridge's frames carry (FR-OFL-5).
    pub vlan_filtering: Option<bool>,
    pub vlan_protocol: Option<u16>,
    pub vlan_default_pvid: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vlan {
    pub id: u16,
    /// `ETH_P_8021Q` or `ETH_P_8021AD`.
    pub protocol: u16,
}

impl Vlan {
    fn parse(attributes: &[InfoVlan]) -> Vlan {
        attributes.iter().fold(
            Vlan {
                id: 0,
                protocol: ETH_P_8021Q,
            },
            |v, a| match a {
                InfoVlan::Id(id) => Vlan { id: *id, ..v },
                InfoVlan::Protocol(p) => Vlan {
                    protocol: u16::from(*p),
                    ..v
                },
                _ => v,
            },
        )
    }
}

impl LinkStack {
    /// Reads the stack's part of one attribute of link `index`'s message:
    /// a later attribute overrides an earlier one.
    fn read(&mut self, index: u32, a: &LinkAttribute) {
        match a {
            LinkAttribute::Link(l) if *l != index => self.link = Some(*l),
            LinkAttribute::LinkNetNsId(_) => self.link_elsewhere = true,
            LinkAttribute::Controller(c) => self.master = Some(*c),
            LinkAttribute::Address(a) => self.address.clone_from(a),
            LinkAttribute::OperState(o) => self.operstate = Some(u8::from(*o)),
            LinkAttribute::LinkInfo(infos) => {
                for i in infos {
                    match i {
                        LinkInfo::Data(InfoData::Vlan(v)) => self.vlan = Some(Vlan::parse(v)),
                        LinkInfo::Data(InfoData::Bridge(b)) => {
                            for x in b {
                                match x {
                                    InfoBridge::VlanFiltering(on) => self.vlan_filtering = Some(*on),
                                    InfoBridge::VlanProtocol(p) => self.vlan_protocol = Some(u16::from(*p)),
                                    InfoBridge::VlanDefaultPvid(v) => self.vlan_default_pvid = Some(*v),
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

impl ObservedLink {
    /// The link of a message, its attributes read in one walk; `None`
    /// without a name. The first name, kind, MTU and non-zero permanent
    /// address count; the stack's values are the last ones.
    pub fn parse(m: &LinkMessage) -> Option<ObservedLink> {
        let mut name: Option<String> = None;
        let mut kind: Option<String> = None;
        let mut mtu: Option<u32> = None;
        let mut permanent_address: Option<Vec<u8>> = None;
        let mut stack = LinkStack {
            ether: m.header.link_layer_type == LinkLayerType::Ether,
            ..LinkStack::default()
        };
        for a in &m.attributes {
            match a {
                LinkAttribute::IfName(n) if name.is_none() => name = Some(n.clone()),
                LinkAttribute::Mtu(n) if mtu.is_none() => mtu = Some(*n),
                LinkAttribute::PermAddress(b) if permanent_address.is_none() && b.iter().any(|x| *x != 0) => {
                    permanent_address = Some(b.clone());
                }
                LinkAttribute::LinkInfo(infos) => {
                    if kind.is_none() {
                        kind = infos.iter().find_map(|i| match i {
                            LinkInfo::Kind(k) => Some(k.to_string()),
                            _ => None,
                        });
                    }
                    stack.read(m.header.index, a);
                }
                _ => stack.read(m.header.index, a),
            }
        }
        let f = m.header.flags;
        Some(ObservedLink {
            index: m.header.index,
            name: name?,
            up: f.contains(LinkFlags::Up),
            lower_up: f.contains(LinkFlags::LowerUp),
            point_to_point: f.contains(LinkFlags::Pointopoint),
            kind,
            ppp: m.header.link_layer_type == LinkLayerType::Ppp,
            mtu,
            stack,
            permanent_address,
        })
    }

    /// A WireGuard device (FR-ROUTE-7).
    pub fn is_wireguard(&self) -> bool {
        self.kind.as_deref() == Some(WIREGUARD)
    }

    /// Of a VPN-type kind or type (SPEC.md §2): `tun` (TAP devices
    /// included), `ovpn` or `ppp`. Whether it is an uplink or an overlay is
    /// the caller's question.
    pub fn vpn_type(&self) -> bool {
        self.ppp || matches!(self.kind.as_deref(), Some("tun" | "ovpn"))
    }

    /// Up with carrier (SPEC.md §2, "ready").
    pub fn usable(&self) -> bool {
        self.up && self.lower_up
    }
}

pub fn link_dump() -> RouteNetlinkMessage {
    RouteNetlinkMessage::GetLink(LinkMessage::default())
}

/// The bridge family's dump: one message per bridge port (and bridge),
/// with its VLANs (`RTEXT_FILTER_BRVLAN_COMPRESSED`, as the bridge's own
/// notifications carry them).
pub fn bridge_vlan_dump() -> RouteNetlinkMessage {
    let mut m = LinkMessage::default();
    m.header.interface_family = AddressFamily::Bridge;
    m.attributes.push(LinkAttribute::ExtMask(vec![
        netlink_packet_route::link::LinkExtentMask::BrvlanCompressed,
    ]));
    RouteNetlinkMessage::GetLink(m)
}

/// A device's VLANs on its bridge, from a bridge-family link message
/// (FR-OFL-3): its PVID, and the VLAN ranges it sends tagged (entries
/// without `BRIDGE_VLAN_INFO_UNTAGGED`). For the bridge itself, its PVID is
/// the VLAN of the traffic it routes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgeVlans {
    pub pvid: Option<u16>,
    pub tagged: Vec<(u16, u16)>,
}

impl BridgeVlans {
    /// Whether it sends `vid` tagged.
    pub fn sends_tagged(&self, vid: u16) -> bool {
        self.tagged.iter().any(|(a, b)| (*a..=*b).contains(&vid))
    }

    /// The VLANs of a bridge-family link message (ranges as
    /// `RTEXT_FILTER_BRVLAN_COMPRESSED` gives them). `None` when it lists
    /// none: the bridge's own messages and dumps list them whenever there
    /// are some, but a driver's own message about the device
    /// (`rtnl_bridge_notify`, its embedded switch's mode) lists none
    /// whatever the bridge holds.
    pub fn parse(m: &LinkMessage) -> Option<BridgeVlans> {
        use netlink_packet_route::link::{AfSpecBridge, BridgeVlanInfoFlags as F};
        let mut v: Option<BridgeVlans> = None;
        let mut begin = None;
        for a in &m.attributes {
            let LinkAttribute::AfSpecBridge(spec) = a else { continue };
            for x in spec {
                let AfSpecBridge::VlanInfo(info) = x else { continue };
                let v = v.get_or_insert_with(BridgeVlans::default);
                if info.flags.contains(F::RangeBegin) {
                    begin = Some(info.vid);
                    continue;
                }
                let first = if info.flags.contains(F::RangeEnd) {
                    begin.take().unwrap_or(info.vid)
                } else {
                    info.vid
                };
                if info.flags.contains(F::Pvid) {
                    v.pvid = Some(info.vid);
                }
                if !info.flags.contains(F::Untagged) {
                    v.tagged.push((first, info.vid));
                }
            }
        }
        if let Some(v) = v.as_mut() {
            v.normalize();
        }
        v
    }

    /// Sorts and merges the tagged ranges, so that a list read from a dump
    /// and one built from VLAN notifications compare equal.
    fn normalize(&mut self) {
        self.tagged.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(self.tagged.len());
        for (a, b) in self.tagged.drain(..) {
            match merged.last_mut() {
                Some(last) if u32::from(a) <= u32::from(last.1) + 1 => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        self.tagged = merged;
    }

    /// Removes `first..=last` from the tagged ranges.
    fn untag(&mut self, first: u16, last: u16) {
        let mut out = Vec::with_capacity(self.tagged.len() + 1);
        for &(a, b) in &self.tagged {
            if b < first || a > last {
                out.push((a, b));
                continue;
            }
            if a < first {
                out.push((a, first - 1));
            }
            if b > last {
                out.push((last + 1, b));
            }
        }
        self.tagged = out;
    }

    /// Applies a VLAN notification (`RTNLGRP_BRVLAN`) about this device.
    /// The kernel sets an entry's PVID flag when its first VLAN is the
    /// device's PVID, and then gives no range (`br_vlan_notify`): a flagged
    /// entry sets the PVID, an unflagged one starting at the PVID known
    /// clears it, and a deletion covering it clears it. An unflagged range
    /// that covers the PVID further in leaves it: only an option change
    /// sends such a range alone (`bridge vlan set … state`), the other
    /// changes being followed by the bridge's link message with the whole
    /// list (`br_ifinfo_notify`). All of an entry's VLANs share its
    /// untagged flag (the kernel groups only equal flags into a range).
    pub fn apply(&mut self, m: &BridgeVlanMessage) {
        for e in &m.entries {
            self.untag(e.first, e.last);
            let covered = self.pvid.is_some_and(|p| (e.first..=e.last).contains(&p));
            if m.deleted {
                if covered {
                    self.pvid = None;
                }
                continue;
            }
            if !e.untagged {
                self.tagged.push((e.first, e.last));
            }
            if e.pvid {
                self.pvid = Some(e.first);
            } else if self.pvid == Some(e.first) {
                self.pvid = None;
            }
        }
        self.normalize();
    }
}

/// `RTM_NEWVLAN` and `RTM_DELVLAN`: the bridge's VLAN notifications
/// (`RTNLGRP_BRVLAN`). The only notification of a change of the bridge's
/// default PVID (`__br_vlan_set_default_pvid`) and of a VLAN's options
/// (`bridge vlan set … state blocking`, `BRIDGE_VLAN_INFO_ONLY_OPTS`): no
/// link message follows either (Codex PK11B-T86, T87, measured on 7.1).
pub const RTM_NEWVLAN: u16 = 112;
pub const RTM_DELVLAN: u16 = 113;

/// One VLAN entry (`BRIDGE_VLANDB_ENTRY`) of a VLAN notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlanEntry {
    pub first: u16,
    pub last: u16,
    pub pvid: bool,
    pub untagged: bool,
}

/// A VLAN notification about one device: a bridge (its own VLANs) or a
/// port. Global options (`BRIDGE_VLANDB_GLOBAL_OPTIONS`) leave `entries`
/// empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeVlanMessage {
    pub index: u32,
    pub deleted: bool,
    pub entries: Vec<VlanEntry>,
}

impl BridgeVlanMessage {
    /// Parses the payload after the netlink header: a `br_vlan_msg`
    /// (family, two reserved fields, the device's index), then attributes.
    pub fn parse(message_type: u16, payload: &[u8]) -> Result<BridgeVlanMessage, DecodeError> {
        const ENTRY: u16 = 1;
        const ENTRY_INFO: u16 = 1;
        const ENTRY_RANGE: u16 = 2;
        const PVID: u16 = 1 << 1;
        const UNTAGGED: u16 = 1 << 2;
        let index = payload
            .get(4..8)
            .map(|b| u32::from_ne_bytes(b.try_into().expect("four bytes")))
            .ok_or_else(|| DecodeError::from("a short br_vlan_msg"))?;
        let mut entries = Vec::new();
        let malformed = |e: String| DecodeError::from(format!("bridge VLAN {e}"));
        for a in super::attributes(payload, 8) {
            let (kind, value) = a.map_err(malformed)?;
            if kind != ENTRY {
                continue;
            }
            let mut info = None;
            let mut range = None;
            for a in super::attributes(value, 0) {
                match a.map_err(malformed)? {
                    (ENTRY_INFO, [f0, f1, v0, v1, ..]) => {
                        info = Some((u16::from_ne_bytes([*f0, *f1]), u16::from_ne_bytes([*v0, *v1])));
                    }
                    (ENTRY_RANGE, [r0, r1, ..]) => range = Some(u16::from_ne_bytes([*r0, *r1])),
                    _ => {}
                }
            }
            let (flags, vid) = info.ok_or_else(|| DecodeError::from("a VLAN entry without its information"))?;
            entries.push(VlanEntry {
                first: vid,
                last: range.filter(|r| *r > vid).unwrap_or(vid),
                pvid: flags & PVID != 0,
                untagged: flags & UNTAGGED != 0,
            });
        }
        Ok(BridgeVlanMessage {
            index,
            deleted: message_type == RTM_DELVLAN,
            entries,
        })
    }
}

// -------------------------------------------------------------- addresses

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedAddress {
    pub index: u32,
    pub family: Family,
    pub address: IpAddr,
    pub prefix_len: u8,
    /// The peer of a point-to-point address (IFA_ADDRESS differing from
    /// IFA_LOCAL: a PPP link's remote end).
    pub peer: Option<IpAddr>,
    /// `RT_SCOPE_*`: 0 universe (global), 253 link, 254 host.
    pub scope: u8,
    pub flags: AddressFlags,
}

impl ObservedAddress {
    pub fn parse(m: &AddressMessage) -> Option<ObservedAddress> {
        let family = family(m.header.family)?;
        let (mut local, mut address, mut flags) = (None, None, None);
        for a in &m.attributes {
            match a {
                AddressAttribute::Local(l) => local = Some(*l),
                AddressAttribute::Address(a) => address = Some(*a),
                AddressAttribute::Flags(f) => flags = Some(*f),
                _ => {}
            }
        }
        // IFA_LOCAL is the local address; on IPv4 point-to-point links
        // IFA_ADDRESS is the peer.
        let peer = local.and(address).filter(|a| Some(*a) != local);
        let address = local.or(address)?;
        let flags = flags.unwrap_or_else(|| AddressFlags::from_bits_retain(u32::from(m.header.flags.bits())));
        Some(ObservedAddress {
            index: m.header.index,
            family,
            address,
            prefix_len: m.header.prefix_len,
            peer,
            scope: u8::from(m.header.scope),
            flags,
        })
    }

    pub fn global(&self) -> bool {
        self.scope == 0
    }

    /// Of global or site scope: neither link-local nor host.
    pub fn routable(&self) -> bool {
        self.scope < 253
    }

    pub fn tentative(&self) -> bool {
        self.flags.contains(AddressFlags::Tentative)
    }

    pub fn dad_failed(&self) -> bool {
        self.flags.contains(AddressFlags::Dadfailed)
    }

    pub fn deprecated(&self) -> bool {
        self.flags.contains(AddressFlags::Deprecated)
    }

    /// IPv6 temporary (privacy) address: `IFA_F_TEMPORARY` shares bit 0x01
    /// with `IFA_F_SECONDARY` (S3).
    pub fn temporary(&self) -> bool {
        self.family == Family::V6 && self.flags.contains(AddressFlags::Secondary)
    }

    /// IPv4 secondary address.
    pub fn secondary(&self) -> bool {
        self.family == Family::V4 && self.flags.contains(AddressFlags::Secondary)
    }

    pub fn permanent(&self) -> bool {
        self.flags.contains(AddressFlags::Permanent)
    }
}

pub fn address_dump(f: Family) -> RouteNetlinkMessage {
    let mut m = AddressMessage::default();
    m.header.family = address_family(f);
    RouteNetlinkMessage::GetAddress(m)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use netlink_packet_core::NetlinkMessage;

    use super::*;
    use crate::plan::RuleKind;

    #[test]
    fn links_carry_their_kind_type_and_mtu() {
        // Design note 9 D2: what the derivation and the VPN default read.
        let link = |kind: Option<netlink_packet_route::link::InfoKind>, ppp: bool| {
            let mut m = LinkMessage::default();
            m.header.index = 7;
            if ppp {
                m.header.link_layer_type = LinkLayerType::Ppp;
            }
            m.attributes.push(LinkAttribute::IfName("x0".into()));
            m.attributes.push(LinkAttribute::Mtu(1420));
            if let Some(k) = kind {
                m.attributes.push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(k)]));
            }
            let RouteNetlinkMessage::NewLink(m) = reparse(RouteNetlinkMessage::NewLink(m)) else {
                panic!("a link");
            };
            ObservedLink::parse(&m).unwrap()
        };
        use netlink_packet_route::link::InfoKind;
        let wg = link(Some(InfoKind::Wireguard), false);
        assert!(wg.is_wireguard() && !wg.vpn_type());
        assert_eq!(wg.mtu, Some(1420));
        assert!(link(Some(InfoKind::Tun), false).vpn_type());
        let ovpn = link(Some(InfoKind::Other("ovpn".into())), false);
        assert_eq!(ovpn.kind.as_deref(), Some("ovpn"));
        assert!(ovpn.vpn_type());
        assert!(link(None, true).vpn_type(), "a PPP device");
        assert!(!link(None, false).vpn_type(), "an Ethernet device");
    }

    /// FR-DISC-1 (design note 12, PK12-D3): the permanent address as the
    /// kernel sends it, kept only when it is not zero; never the current
    /// address in its place.
    #[test]
    fn links_carry_a_non_zero_permanent_address() {
        let parse = |attributes: Vec<LinkAttribute>| {
            let mut m = LinkMessage::default();
            m.header.index = 7;
            m.attributes.push(LinkAttribute::IfName("x0".into()));
            m.attributes.extend(attributes);
            let RouteNetlinkMessage::NewLink(m) = reparse(RouteNetlinkMessage::NewLink(m)) else {
                panic!("a link");
            };
            ObservedLink::parse(&m).unwrap().permanent_address
        };
        let current = LinkAttribute::Address(vec![2, 0, 0, 0, 0, 1]);
        assert_eq!(
            parse(vec![
                current.clone(),
                LinkAttribute::PermAddress(vec![0x52, 0x54, 0, 1, 2, 3])
            ]),
            Some(vec![0x52, 0x54, 0, 1, 2, 3])
        );
        assert_eq!(
            parse(vec![current.clone(), LinkAttribute::PermAddress(vec![0; 6])]),
            None
        );
        assert_eq!(parse(vec![current]), None, "the current address never stands in");
    }

    /// FR-DISC-10 (design note 12, PK12-D14, Fable PK12-F5): `RTA_VIA`'s
    /// gateway of the other family is the hop's gateway, at top level and
    /// in a multipath hop, so that the route is through translation and
    /// never a connected route.
    #[test]
    fn routes_through_another_family_carry_their_gateway() {
        let router: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
        let parse = |m: RouteMessage| {
            let RouteNetlinkMessage::NewRoute(m) = reparse(RouteNetlinkMessage::NewRoute(m)) else {
                panic!("a route");
            };
            ObservedRoute::parse(&m).unwrap()
        };
        let mut m = RouteMessage::default();
        m.header.address_family = AddressFamily::Inet;
        m.header.table = 254;
        m.header.kind = RouteType::Unicast;
        m.attributes.push(RouteAttribute::Oif(4));
        m.attributes.push(RouteAttribute::Via(RouteVia::Inet6(router)));
        let r = parse(m.clone());
        assert_eq!(r.nexthops[0].gateway, Some(IpAddr::V6(router)));
        assert!(r.translated() && r.is_default());
        let mut hop = RouteNextHop::default();
        hop.interface_index = 4;
        hop.attributes.push(RouteAttribute::Via(RouteVia::Inet6(router)));
        m.attributes = vec![RouteAttribute::MultiPath(vec![hop])];
        let r = parse(m);
        assert_eq!(r.nexthops[0].gateway, Some(IpAddr::V6(router)));
        assert!(r.translated());
        // A native gateway is not through translation.
        let mut n = RouteMessage::default();
        n.header.address_family = AddressFamily::Inet;
        n.header.table = 254;
        n.header.kind = RouteType::Unicast;
        n.attributes.push(RouteAttribute::Oif(4));
        n.attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(!parse(n).translated());
    }

    /// Design note 11 D3: what the offload's eligibility reads about a
    /// device's stack, as the kernel sends it.
    #[test]
    fn links_carry_their_stack() {
        use netlink_packet_route::link::{InfoKind, State, VlanProtocol};
        let parse = |attributes: Vec<LinkAttribute>, ether: bool| {
            let mut m = LinkMessage::default();
            m.header.index = 7;
            if ether {
                m.header.link_layer_type = LinkLayerType::Ether;
            }
            m.attributes.push(LinkAttribute::IfName("x0".into()));
            m.attributes.extend(attributes);
            let RouteNetlinkMessage::NewLink(m) = reparse(RouteNetlinkMessage::NewLink(m)) else {
                panic!("a link");
            };
            ObservedLink::parse(&m).unwrap().stack
        };
        let vlan = parse(
            vec![
                LinkAttribute::Link(3),
                LinkAttribute::Controller(9),
                LinkAttribute::Address(vec![2, 0, 0, 0, 0, 1]),
                LinkAttribute::OperState(State::Up),
                LinkAttribute::LinkInfo(vec![
                    LinkInfo::Kind(InfoKind::Vlan),
                    LinkInfo::Data(InfoData::Vlan(vec![
                        InfoVlan::Id(7),
                        InfoVlan::Protocol(VlanProtocol::Ieee8021Ad),
                    ])),
                ]),
            ],
            true,
        );
        assert_eq!(
            vlan,
            LinkStack {
                ether: true,
                link: Some(3),
                link_elsewhere: false,
                master: Some(9),
                address: vec![2, 0, 0, 0, 0, 1],
                operstate: Some(u8::from(State::Up)),
                vlan: Some(Vlan {
                    id: 7,
                    protocol: ETH_P_8021AD
                }),
                vlan_filtering: None,
                vlan_protocol: None,
                vlan_default_pvid: None,
            }
        );
        let bridge = parse(
            vec![
                LinkAttribute::Link(7),
                LinkAttribute::LinkInfo(vec![
                    LinkInfo::Kind(InfoKind::Bridge),
                    LinkInfo::Data(InfoData::Bridge(vec![
                        InfoBridge::VlanFiltering(true),
                        InfoBridge::VlanProtocol(VlanProtocol::Ieee8021Ad),
                        InfoBridge::VlanDefaultPvid(10),
                    ])),
                ]),
            ],
            true,
        );
        assert_eq!(bridge.link, None, "a link to itself is no lower device");
        assert_eq!(
            (bridge.vlan_filtering, bridge.vlan_protocol, bridge.vlan_default_pvid),
            (Some(true), Some(ETH_P_8021AD), Some(10))
        );
        assert!(!parse(Vec::new(), false).ether);
    }

    /// Serialises and parses a message, as the kernel would see and echo it.
    fn reparse(m: RouteNetlinkMessage) -> RouteNetlinkMessage {
        let mut nl = NetlinkMessage::from(m);
        nl.finalize();
        let mut buf = vec![0u8; nl.buffer_len()];
        nl.serialize(&mut buf);
        match NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf)
            .unwrap()
            .payload
        {
            netlink_packet_core::NetlinkPayload::InnerMessage(i) => i,
            p => panic!("unexpected payload {p:?}"),
        }
    }

    fn reparse_rule(m: &RuleMessage) -> RuleMessage {
        match reparse(RouteNetlinkMessage::NewRule(m.clone())) {
            RouteNetlinkMessage::NewRule(r) => r,
            o => panic!("{o:?}"),
        }
    }

    fn reparse_route(m: &RouteMessage) -> RouteMessage {
        match reparse(RouteNetlinkMessage::NewRoute(m.clone())) {
            RouteNetlinkMessage::NewRoute(r) => r,
            o => panic!("{o:?}"),
        }
    }

    fn rule(priority: u32, selector: Selector, action: Action) -> Rule {
        Rule {
            family: Family::V4,
            priority,
            selector,
            action,
            kind: RuleKind::FinalGuard,
        }
    }

    #[test]
    fn planned_rules_survive_a_round_trip() {
        let a: IpAddr = Ipv4Addr::new(192, 0, 2, 2).into();
        let mark = Selector::mark;
        let local = Selector::local();
        for r in [
            rule(1001, mark(0x41_0000, 0xff_0000), Action::Lookup(1001)),
            rule(
                1100,
                Selector::default(),
                Action::LookupSuppress {
                    table: 254,
                    prefixlen: 1,
                },
            ),
            rule(
                1102,
                Selector {
                    fwmark: Some((0, 0xff00_ffff)),
                    ..local.clone()
                },
                Action::Goto(1104),
            ),
            rule(1104, Selector::default(), Action::Nop),
            rule(
                1105,
                Selector {
                    invert: true,
                    ..mark(0xca6c, 0xffff)
                },
                Action::LookupSuppress {
                    table: 51820,
                    prefixlen: 1,
                },
            ),
            rule(
                1301,
                Selector {
                    source: Some(a),
                    ..local.clone()
                },
                Action::Lookup(1001),
            ),
            rule(
                1466,
                Selector {
                    oif: Some("wana".into()),
                    ..Selector::default()
                },
                Action::Lookup(254),
            ),
            rule(
                1500,
                Selector {
                    destination: Some("198.51.100.0/24".parse().unwrap()),
                    uid: Some((1000, 1000)),
                    ipproto: Some(6),
                    dport: Some((25, 25)),
                    ..local.clone()
                },
                Action::Lookup(1065),
            ),
            rule(1501, local, Action::Unreachable),
            rule(1699, Selector::default(), Action::Unreachable),
        ] {
            let o = ObservedRule::parse(&reparse_rule(&rule_message(&r, 249))).unwrap();
            assert!(o.is(&r, 249), "{r:?} vs {o:?}");
            assert!(!o.is(&r, 4), "the protocol is part of the identity");
        }
    }

    /// A local policy `to` a whole family (`0.0.0.0/0`, `::/0`) is planned
    /// without a destination selector and reads back as the planned rule.
    #[test]
    fn local_policies_to_a_whole_family_survive_a_round_trip() {
        use crate::config::{LocalWho, ResolvedLocalPolicy};
        use crate::model::{FwMask, Number};
        let layout = crate::plan::Layout {
            table_base: 1000,
            priority_base: 1000,
            mask: FwMask::DEFAULT,
        };
        for (family, all) in [(Family::V4, "0.0.0.0/0"), (Family::V6, "::/0")] {
            let p = ResolvedLocalPolicy {
                name: "all".into(),
                index: 0,
                family,
                managed: true,
                who: LocalWho::Uid(1000),
                destination: Some(all.parse().unwrap()),
                protocol: None,
                destination_port: None,
                selection: Number::new(1).unwrap(),
                terminal: false,
            };
            for r in layout.local_policy_rules(&p) {
                assert_eq!(r.selector.destination, None, "{r}");
                let o = ObservedRule::parse(&reparse_rule(&rule_message(&r, 249))).unwrap();
                assert!(o.is(&r, 249), "{r:?} vs {o:?}");
            }
        }
    }

    #[test]
    fn dumped_rules_are_normalised() {
        // The kernel's dump of `iif lo from 192.0.2.2 unreachable`: table 0,
        // suppress_prefixlen unset (0xffffffff).
        let a: IpAddr = Ipv4Addr::new(192, 0, 2, 2).into();
        let guard = rule(
            1364,
            Selector {
                source: Some(a),
                iif_lo: true,
                ..Selector::default()
            },
            Action::Unreachable,
        );
        let mut m = RuleMessage::default();
        m.header.family = AddressFamily::Inet;
        m.header.action = RuleAction::Unreachable;
        m.header.src_len = 32;
        m.attributes = vec![
            RuleAttribute::Priority(1364),
            RuleAttribute::Protocol(RouteProtocol::from(249)),
            RuleAttribute::Iifname("lo".into()),
            RuleAttribute::Source(a),
            RuleAttribute::SuppressPrefixLen(u32::MAX),
            RuleAttribute::Table(0),
        ];
        let o = ObservedRule::parse(&m).unwrap();
        assert!(o.is(&guard, 249));
        // The kernel's status flags are not part of the rule.
        let mut detached = m.clone();
        detached.header.flags = RuleFlags::IifDetached | RuleFlags::Unresolved;
        assert!(ObservedRule::parse(&detached).unwrap().is(&guard, 249));
        // A zero mark is dumped with its mask only.
        let mut zero = m.clone();
        zero.attributes.push(RuleAttribute::FwMask(0xff_0000));
        let marked = Rule {
            selector: Selector {
                fwmark: Some((0, 0xff_0000)),
                ..guard.selector.clone()
            },
            ..guard.clone()
        };
        assert!(ObservedRule::parse(&zero).unwrap().is(&marked, 249));
        // Another input interface, a source prefix, a TOS: never ours.
        let mut other = m.clone();
        other.attributes[2] = RuleAttribute::Iifname("lan".into());
        let mut prefix = m.clone();
        prefix.header.src_len = 24;
        let mut tos = m.clone();
        tos.header.tos = 4;
        for f in [other, prefix, tos] {
            let o = ObservedRule::parse(&f).unwrap();
            assert!(o.shape.is_none() && !o.is(&guard, 249), "{f:?}");
        }
        // A full port mask, which recent kernels dump with a port range, is
        // no mask; a partial one is not ours.
        let ranged = rule(
            1500,
            Selector {
                dport: Some((25, 25)),
                ..Selector::default()
            },
            Action::Lookup(1065),
        );
        let mut m = rule_message(&ranged, 249);
        m.attributes
            .push(RuleAttribute::Other(netlink_packet_core::DefaultNla::new(
                29,
                vec![0xff, 0xff],
            )));
        assert!(ObservedRule::parse(&m).unwrap().is(&ranged, 249));
        m.attributes.pop();
        m.attributes
            .push(RuleAttribute::Other(netlink_packet_core::DefaultNla::new(
                29,
                vec![0xf0, 0xff],
            )));
        assert!(ObservedRule::parse(&m).unwrap().shape.is_none());
        // A `goto` names its target; one without is not ours.
        let mut goto = RuleMessage::default();
        goto.header.family = AddressFamily::Inet;
        goto.header.action = RuleAction::Goto;
        goto.attributes = vec![RuleAttribute::Priority(1465), RuleAttribute::Table(0)];
        assert!(ObservedRule::parse(&goto).unwrap().shape.is_none());
        goto.attributes.push(RuleAttribute::Goto(1578));
        assert_eq!(
            ObservedRule::parse(&goto).unwrap().shape.map(|(_, a)| a),
            Some(Action::Goto(1578))
        );
    }

    #[test]
    fn routes_survive_a_round_trip_and_single_equals_one_member() {
        let gw: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        let gw2: IpAddr = Ipv4Addr::new(100, 64, 0, 1).into();
        let multi = Route {
            family: Family::V4,
            table: 1000,
            destination: None,
            source: None,
            nexthops: vec![
                NextHop {
                    ifindex: 5,
                    gateway: Some(gw),
                    onlink: false,
                    weight: 10,
                },
                NextHop {
                    ifindex: 6,
                    gateway: Some(gw2),
                    onlink: true,
                    weight: 256,
                },
                NextHop {
                    ifindex: 7,
                    gateway: None,
                    onlink: false,
                    weight: 1,
                },
            ],
        };
        let o = ObservedRoute::parse(&reparse_route(&route_message(&multi, 249))).unwrap();
        assert_eq!(o.as_planned().unwrap(), multi);
        assert_eq!((o.table, o.protocol, o.metric), (1000, 249, 100));
        let single = Route {
            family: Family::V4,
            table: 1001,
            destination: None,
            source: Some(Ipv4Addr::new(192, 0, 2, 2).into()),
            nexthops: vec![NextHop {
                ifindex: 5,
                gateway: Some(gw),
                onlink: true,
                weight: 1,
            }],
        };
        let o = ObservedRoute::parse(&reparse_route(&route_message(&single, 249))).unwrap();
        assert_eq!(o.as_planned().unwrap(), single);
        // A one-member RTA_MULTIPATH dump compares equal to the single route.
        let mut m = route_message(&single, 249);
        m.header.flags = RouteFlags::empty();
        m.attributes
            .retain(|a| !matches!(a, RouteAttribute::Gateway(_) | RouteAttribute::Oif(_)));
        let mut hop = RouteNextHop::default();
        hop.interface_index = 5;
        hop.hops = 4;
        hop.flags = RouteNextHopFlags::Onlink | RouteNextHopFlags::Linkdown;
        hop.attributes.push(RouteAttribute::Gateway(gw.into()));
        m.attributes.push(RouteAttribute::MultiPath(vec![hop]));
        let o = ObservedRoute::parse(&m).unwrap();
        assert!(o.nexthops[0].linkdown);
        assert_eq!(o.as_planned().unwrap(), single);
        // A copy of a split route keeps its destination (FR-ROUTE-9).
        let split = Route {
            table: 1097,
            destination: Some("128.0.0.0/1".parse().unwrap()),
            source: None,
            ..single.clone()
        };
        let o = ObservedRoute::parse(&reparse_route(&route_message(&split, 249))).unwrap();
        assert_eq!(o.as_planned().unwrap(), split);
        assert_eq!(o.key(), split.key());
    }

    /// `RTA_ENCAP` on the route or on a multipath member, through the wire
    /// (a member's is decoded without its type, as an opaque encapsulation).
    #[test]
    fn an_encapsulation_on_the_route_or_a_member_is_seen() {
        use netlink_packet_route::route::{MplsLabel, RouteLwEnCapType, RouteLwTunnelEncap, RouteMplsIpTunnel};
        let gw: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        let single = Route {
            family: Family::V4,
            table: 1001,
            destination: None,
            source: None,
            nexthops: vec![NextHop {
                ifindex: 5,
                gateway: Some(gw),
                onlink: false,
                weight: 1,
            }],
        };
        let encap = |attributes: &mut Vec<RouteAttribute>| {
            attributes.push(RouteAttribute::EncapType(RouteLwEnCapType::Mpls));
            attributes.push(RouteAttribute::Encap(vec![RouteLwTunnelEncap::Mpls(
                RouteMplsIpTunnel::Destination(vec![MplsLabel {
                    label: 100,
                    traffic_class: 0,
                    bottom_of_stack: true,
                    ttl: 0,
                }]),
            )]));
        };
        let seen = |m: &RouteMessage| ObservedRoute::parse(&reparse_route(m)).unwrap();
        let m = route_message(&single, 249);
        assert!(!seen(&m).encap);
        let mut top = m.clone();
        encap(&mut top.attributes);
        assert!(seen(&top).encap);
        let mut members = m.clone();
        members
            .attributes
            .retain(|a| !matches!(a, RouteAttribute::Gateway(_) | RouteAttribute::Oif(_)));
        let mut plain = RouteNextHop::default();
        plain.interface_index = 5;
        plain.attributes.push(RouteAttribute::Gateway(gw.into()));
        let mut other = plain.clone();
        other.interface_index = 6;
        let mut without = members.clone();
        without
            .attributes
            .push(RouteAttribute::MultiPath(vec![plain.clone(), other.clone()]));
        assert!(!seen(&without).encap);
        encap(&mut other.attributes);
        members.attributes.push(RouteAttribute::MultiPath(vec![plain, other]));
        let o = seen(&members);
        assert_eq!(o.nexthops.len(), 2);
        assert!(o.encap);
    }

    #[test]
    fn route_members_keep_their_order() {
        let gw: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        let hop = |ifindex| NextHop {
            ifindex,
            gateway: Some(gw),
            onlink: true,
            weight: 2,
        };
        let r = Route {
            family: Family::V4,
            table: 1000,
            destination: None,
            source: None,
            nexthops: vec![hop(9), hop(5)],
        };
        let o = ObservedRoute::parse(&reparse_route(&route_message(&r, 249))).unwrap();
        assert_eq!(o.as_planned().unwrap(), r, "the kernel's order, not sorted");
        let swapped = Route {
            nexthops: vec![hop(5), hop(9)],
            ..r
        };
        assert_ne!(
            o.as_planned().unwrap(),
            swapped,
            "another order is another route (FR-ROUTE-5)"
        );
    }

    #[test]
    fn route_expiry_follows_the_cache_info_ticks() {
        let before = Instant::now();
        assert_eq!(expiry(0), None, "no expiry");
        let t = expiry(1800 * 100).unwrap();
        assert!(t >= before + Duration::from_secs(1800));
        assert!(t <= Instant::now() + Duration::from_secs(1800));
        // Listed after its expiry, before the kernel collects it.
        assert!(expiry((-150i32) as u32).unwrap() < before);
        let gw: IpAddr = "fe80::1".parse().unwrap();
        let route = Route {
            family: Family::V6,
            table: 254,
            destination: None,
            source: None,
            nexthops: vec![NextHop {
                ifindex: 5,
                gateway: Some(gw),
                onlink: false,
                weight: 1,
            }],
        };
        let mut o = ObservedRoute::parse(&route_message(&route, 9)).unwrap();
        assert!(!o.expired(Instant::now()));
        o.expires_at = expiry(100);
        assert!(!o.expired(before));
        assert!(o.expired(before + Duration::from_secs(2)));
    }

    #[test]
    fn delete_key_has_no_next_hop() {
        let m = route_delete_key((Family::V6, 1003, None), 249);
        let o = ObservedRoute::parse(&m).unwrap();
        assert!(o.nexthops.is_empty() && o.is_default());
        assert_eq!((o.table, o.metric), (1003, 100));
    }
}
