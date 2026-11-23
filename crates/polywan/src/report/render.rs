//! FR-API-9 (8): policy rules and routes, one line each, in the style of
//! `ip rule` and `ip route` (raw text: the report redacts it).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use netlink_packet_route::route::RouteType;
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};

use crate::model::Family;
use crate::netlink::msg::{self, ObservedRoute};

/// A table's number as `ip` names the reserved ones.
fn table(t: u32) -> String {
    match t {
        msg::TABLE_DEFAULT => "default".to_owned(),
        msg::TABLE_MAIN => "main".to_owned(),
        msg::TABLE_LOCAL => "local".to_owned(),
        t => t.to_string(),
    }
}

/// A rule as `ip rule` prints it (`PRIORITY: [not] from SRC to DST …`),
/// with the family in front.
pub fn rule(m: &RuleMessage) -> String {
    let h = &m.header;
    let family = msg::family(h.family).map_or("?", Family::key);
    let (mut prio, mut src, mut dst, mut tbl) = (0u32, None, None, u32::from(h.table));
    let mut rest = String::new();
    let (mut mark, mut mask, mut goto, mut spl, mut proto) = (None, None, None, None, None);
    let mut other = 0;
    for a in &m.attributes {
        match a {
            RuleAttribute::Priority(p) => prio = *p,
            RuleAttribute::Source(a) => src = Some(*a),
            RuleAttribute::Destination(a) => dst = Some(*a),
            RuleAttribute::Table(t) => tbl = *t,
            RuleAttribute::FwMark(v) => mark = Some(*v),
            RuleAttribute::FwMask(v) => mask = Some(*v),
            RuleAttribute::Goto(p) => goto = Some(*p),
            RuleAttribute::SuppressPrefixLen(v) if *v != u32::MAX => spl = Some(*v),
            RuleAttribute::SuppressIfGroup(v) if *v != u32::MAX => {
                let _ = write!(rest, " suppress_ifgroup {v}");
            }
            RuleAttribute::SuppressPrefixLen(_) | RuleAttribute::SuppressIfGroup(_) | RuleAttribute::L3MDev(false) => {}
            RuleAttribute::Iifname(n) => {
                let _ = write!(rest, " iif {n}");
            }
            RuleAttribute::Oifname(n) => {
                let _ = write!(rest, " oif {n}");
            }
            RuleAttribute::UidRange(u) => {
                let _ = write!(rest, " uidrange {}-{}", u.start, u.end);
            }
            RuleAttribute::IpProtocol(p) => {
                let _ = write!(rest, " ipproto {}", i32::from(*p));
            }
            RuleAttribute::SourcePortRange(r) => {
                let _ = write!(rest, " sport {}-{}", r.start, r.end);
            }
            RuleAttribute::DestinationPortRange(r) => {
                let _ = write!(rest, " dport {}-{}", r.start, r.end);
            }
            RuleAttribute::Protocol(p) => proto = Some(u8::from(*p)),
            RuleAttribute::L3MDev(true) => rest.push_str(" l3mdev"),
            RuleAttribute::TunId(id) => {
                let _ = write!(rest, " tun_id {id}");
            }
            RuleAttribute::Realm(r) => {
                let _ = write!(rest, " realms {r:?}");
            }
            _ => other += 1,
        }
    }
    let addr = |a: Option<std::net::IpAddr>, len: u8| match a {
        Some(a) if len != 0 => format!("{a}/{len}"),
        Some(a) => a.to_string(),
        None => "all".to_owned(),
    };
    let mut s = format!("{family} {prio}:\t");
    if h.flags.contains(RuleFlags::Invert) {
        s.push_str("not ");
    }
    let _ = write!(s, "from {}", addr(src, h.src_len));
    if dst.is_some() {
        let _ = write!(s, " to {}", addr(dst, h.dst_len));
    }
    if h.tos != 0 {
        let _ = write!(s, " tos {:#04x}", h.tos);
    }
    match (mark, mask) {
        (None, None) => {}
        (m, k) => {
            let _ = write!(s, " fwmark {:#x}/{:#x}", m.unwrap_or(0), k.unwrap_or(u32::MAX));
        }
    }
    s.push_str(&rest);
    match h.action {
        RuleAction::ToTable => {
            let _ = write!(s, " lookup {}", table(tbl));
        }
        RuleAction::Goto => {
            let _ = write!(s, " goto {}", goto.map_or("?".to_owned(), |g| g.to_string()));
        }
        RuleAction::Nop => s.push_str(" nop"),
        RuleAction::Blackhole => s.push_str(" blackhole"),
        RuleAction::Unreachable => s.push_str(" unreachable"),
        RuleAction::Prohibit => s.push_str(" prohibit"),
        a => {
            let _ = write!(s, " action {a:?}");
        }
    }
    if let Some(n) = spl {
        let _ = write!(s, " suppress_prefixlength {n}");
    }
    if let Some(p) = proto {
        let _ = write!(s, " proto {p}");
    }
    if other > 0 {
        let _ = write!(s, " (and {other} other attributes)");
    }
    s
}

/// A route as `ip route` prints it, with its table and family.
pub fn route(r: &ObservedRoute, names: &BTreeMap<u32, String>) -> String {
    let family = r.family.key();
    let dev = |i: u32| names.get(&i).cloned().unwrap_or_else(|| format!("if{i}"));
    let mut s = format!("{family} ");
    match r.kind {
        RouteType::Unicast => {}
        RouteType::BlackHole => s.push_str("blackhole "),
        RouteType::Unreachable => s.push_str("unreachable "),
        RouteType::Prohibit => s.push_str("prohibit "),
        RouteType::Local => s.push_str("local "),
        RouteType::Broadcast => s.push_str("broadcast "),
        RouteType::Multicast => s.push_str("multicast "),
        RouteType::Anycast => s.push_str("anycast "),
        RouteType::Throw => s.push_str("throw "),
        k => {
            let _ = write!(s, "{k:?} ");
        }
    }
    match r.destination {
        None => s.push_str("default"),
        Some((a, len)) => {
            let _ = write!(s, "{a}/{len}");
        }
    }
    if let Some((a, len)) = r.source_prefix {
        let _ = write!(s, " from {a}/{len}");
    }
    if r.tos != 0 {
        let _ = write!(s, " tos {:#04x}", r.tos);
    }
    if let Some(id) = r.nexthop_id {
        let _ = write!(s, " nhid {id}");
    }
    if r.encap {
        s.push_str(" encap");
    }
    match r.nexthops.as_slice() {
        [h] => {
            if let Some(g) = h.gateway {
                let _ = write!(s, " via {g}");
            }
            let _ = write!(s, " dev {}", dev(h.ifindex));
            if h.onlink {
                s.push_str(" onlink");
            }
            if h.linkdown {
                s.push_str(" linkdown");
            }
            if h.dead {
                s.push_str(" dead");
            }
        }
        hops => {
            for h in hops {
                s.push_str(" nexthop");
                if let Some(g) = h.gateway {
                    let _ = write!(s, " via {g}");
                }
                let _ = write!(s, " dev {} weight {}", dev(h.ifindex), h.weight);
                if h.dead {
                    s.push_str(" dead");
                }
            }
        }
    }
    let _ = write!(s, " proto {}", r.protocol);
    if let Some(src) = r.source {
        let _ = write!(s, " src {src}");
    }
    if r.metric != 0 {
        let _ = write!(s, " metric {}", r.metric);
    }
    if r.preference != 0 {
        s.push_str(if r.preference > 0 { " pref high" } else { " pref low" });
    }
    let _ = write!(s, " table {}", table(r.table));
    s
}
