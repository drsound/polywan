//! The kill switch's local networks (SPEC.md FR-KS-12; design note 9 D12,
//! as amended in rounds 1 and 2): per uplink and family, from the whole
//! current view, the private destinations of the uplink's on-link routes,
//! its link-local range, the discovery destinations and its private
//! directed broadcasts, less every prefix a declared overlay's tables
//! route; with the on-link prefixes left out and why, for the status and
//! for the classification of the kill switch's rejections. Pure: the table
//! builder calls it synchronously before every table build (CG-F2).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Instant;

use ipnet::IpNet;
use netlink_packet_route::route::RouteType;

use crate::config::Resolved;
use crate::model::{Family, UplinkId};
use crate::netlink::msg::{ObservedRoute, TABLE_MAIN};
use crate::overlay::Overlay;
use crate::system::{Scope, System};

/// The private ranges of FR-KS-12.
const PRIVATE: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
];

/// The link-local range, local on every uplink.
const LINK_LOCAL: &str = "fe80::/10";

/// The discovery destinations of FR-KS-12, by address.
const DISCOVERY: [&str; 6] = [
    "224.0.0.0/24",
    "239.255.255.250/32",
    "239.255.255.253/32",
    "255.255.255.255/32",
    "ff02::/16",
    "ff05::c/128",
];

fn nets(v: &[&str]) -> Vec<IpNet> {
    v.iter().map(|n| n.parse().expect("prefix")).collect()
}

static PRIVATE_NETS: std::sync::LazyLock<Vec<IpNet>> = std::sync::LazyLock::new(|| nets(&PRIVATE));
static DISCOVERY_NETS: std::sync::LazyLock<Vec<IpNet>> = std::sync::LazyLock::new(|| nets(&DISCOVERY));

/// Why an on-link prefix is not a local network (FR-API-6).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Excluded {
    /// Outside the private ranges, wholly or in part.
    Public,
    /// Routed by a declared overlay's tables (named).
    OverlayRoutes(String),
    /// Of `/1` or shorter (`/7` for IPv6).
    DefaultLike,
}

impl Excluded {
    pub fn reason(&self) -> &'static str {
        match self {
            Excluded::Public => "public",
            Excluded::OverlayRoutes(_) => "overlay_routes",
            Excluded::DefaultLike => "default_like",
        }
    }
}

/// One uplink's local networks in one family.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Local {
    /// The set's elements (FR-FW-5): the local networks with the discovery
    /// destinations and the private directed broadcasts, less the
    /// overlays' prefixes, aggregated.
    pub elements: Vec<IpNet>,
    /// The local networks alone, less the overlays' prefixes (the status's
    /// allowed networks).
    pub allowed: Vec<IpNet>,
    /// The uplink's on-link prefixes longer than `/1` (`/7`), public ones
    /// included, and its link-local range: where a rejected destination
    /// is the local network's (FR-KS-12's findings).
    pub onlink: Vec<IpNet>,
    /// The on-link prefixes left out, with why.
    pub excluded: Vec<(IpNet, Excluded)>,
    /// The overlays' prefixes that cut the local networks, by overlay.
    pub overlays: Vec<(IpNet, String)>,
    /// The directed broadcast addresses of the uplink's IPv4 addresses
    /// (never unicast).
    pub broadcasts: Vec<IpAddr>,
}

impl Local {
    /// Whether `a` lies in the local networks.
    pub fn allows(&self, a: IpAddr) -> bool {
        self.allowed.iter().any(|n| n.contains(&a))
    }

    /// Whether `a` lies on the uplink's on-link prefixes.
    pub fn onlink(&self, a: IpAddr) -> bool {
        self.onlink.iter().any(|n| n.contains(&a))
    }

    /// The overlay whose routes hold `a`, among those cutting the local
    /// networks.
    pub fn overlay_of(&self, a: IpAddr) -> Option<&str> {
        self.overlays
            .iter()
            .find(|(n, _)| n.contains(&a))
            .map(|(_, o)| o.as_str())
    }
}

/// Whether a prefix of this length is default-like (never local, INV-1).
fn default_like(n: &IpNet) -> bool {
    n.prefix_len() <= if n.addr().is_ipv4() { 1 } else { 7 }
}

/// The parts of `n` outside `cut`.
fn subtract(n: IpNet, cut: &IpNet) -> Vec<IpNet> {
    if cut.contains(&n) {
        return Vec::new();
    }
    if !n.contains(cut) {
        return vec![n];
    }
    // Walk from `n` towards `cut`, keeping each half that does not hold it.
    let mut out = Vec::new();
    let mut at = n;
    while at.prefix_len() < cut.prefix_len() {
        let Ok(mut halves) = at.subnets(at.prefix_len() + 1) else {
            break;
        };
        let (Some(a), Some(b)) = (halves.next(), halves.next()) else {
            break;
        };
        let (keep, next) = if a.contains(cut) { (b, a) } else { (a, b) };
        out.push(keep);
        at = next;
    }
    out
}

/// `nets` less every prefix of `cuts`.
fn less(nets: Vec<IpNet>, cuts: &[IpNet]) -> Vec<IpNet> {
    let mut v = nets;
    for c in cuts {
        v = v.into_iter().flat_map(|n| subtract(n, c)).collect();
    }
    IpNet::aggregate(&v)
}

/// A main-table route through `ifindex` without a gateway, of one hop
/// (through a nexthop object only when it has none: the kernel reports its
/// resolved hop), not expired.
fn onlink_route(r: &ObservedRoute, ifindex: u32, now: Instant) -> bool {
    r.table == TABLE_MAIN
        && r.kind == RouteType::Unicast
        && !r.expired(now)
        && matches!(r.nexthops.as_slice(), [h] if h.ifindex == ifindex && h.gateway.is_none())
}

/// The prefixes every declared overlay's tables route, longer than `/1`
/// (`/7`), reject routes included, by overlay: conservatively, every table
/// holding a route through the overlay's interface, derived or not, and
/// the derived table; in `main`, only the routes through the interface.
fn overlay_prefixes(system: &System, scope: &Scope, overlays: &[Overlay], family: Family) -> Vec<(IpNet, String)> {
    let mut out = Vec::new();
    for o in overlays {
        let Some(ifindex) = o.ifindex else { continue };
        let through = |r: &ObservedRoute| r.nexthops.iter().any(|h| h.ifindex == ifindex);
        let mut tables: BTreeSet<u32> = system
            .routes
            .values()
            .filter(|r| r.family == family && r.table != TABLE_MAIN && !scope.is_polywan(r.table) && through(r))
            .map(|r| r.table)
            .collect();
        tables.extend(o.outcome.derived().map(|d| d.table));
        let routes = system
            .routes
            .values()
            .filter(|r| r.family == family && (tables.contains(&r.table) || (r.table == TABLE_MAIN && through(r))));
        for p in routes.filter_map(ObservedRoute::prefix) {
            let p = p.trunc();
            if !default_like(&p) {
                out.push((p, o.interface.clone()));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Every configured uplink's local networks in both families, whether
/// managed or not, on the system as observed at `now`; an uplink whose
/// interface is absent has none.
pub fn derive(
    cfg: &Resolved,
    system: &System,
    scope: &Scope,
    overlays: &[Overlay],
    now: Instant,
) -> BTreeMap<(UplinkId, Family), Local> {
    let mut out = BTreeMap::new();
    for family in Family::ALL {
        let cuts = overlay_prefixes(system, scope, overlays, family);
        let cut_nets: Vec<IpNet> = cuts.iter().map(|(n, _)| *n).collect();
        for u in &cfg.uplinks {
            let Some(link) = system.link_by_name(&u.interface) else {
                continue;
            };
            let mut onlink = Vec::new();
            let mut excluded = Vec::new();
            let mut local = Vec::new();
            let routes = system
                .routes_in(family, TABLE_MAIN)
                .filter(|r| onlink_route(r, link.index, now));
            for p in routes.filter_map(|r| r.prefix().or_else(|| IpNet::new(unspecified(family), 0).ok())) {
                let p = p.trunc();
                if default_like(&p) {
                    excluded.push((p, Excluded::DefaultLike));
                    continue;
                }
                onlink.push(p);
                let private: Vec<IpNet> = PRIVATE_NETS
                    .iter()
                    .filter_map(|r| {
                        if r.contains(&p) {
                            Some(p)
                        } else if p.contains(r) {
                            Some(*r)
                        } else {
                            None
                        }
                    })
                    .collect();
                if !PRIVATE_NETS.iter().any(|r| r.contains(&p)) {
                    excluded.push((p, Excluded::Public));
                }
                local.extend(private);
            }
            if family == Family::V6 {
                let ll: IpNet = LINK_LOCAL.parse().expect("prefix");
                onlink.push(ll);
                local.push(ll);
            }
            let local = IpNet::aggregate(&local);
            // The overlays' prefixes that cut a local network, as excluded.
            let overlays_in: Vec<(IpNet, String)> = cuts
                .iter()
                .filter(|(c, _)| local.iter().any(|l| l.contains(c) || c.contains(l)))
                .cloned()
                .collect();
            for (c, o) in &overlays_in {
                for l in local.iter().filter(|l| l.contains(c) || c.contains(*l)) {
                    let part = if l.contains(c) { *c } else { *l };
                    excluded.push((part, Excluded::OverlayRoutes(o.clone())));
                }
            }
            let mut elements = local.clone();
            elements.extend(DISCOVERY_NETS.iter().filter(|n| Family::of(n.addr()) == family));
            let broadcasts = if family == Family::V4 {
                broadcasts(system, link.index)
            } else {
                Vec::new()
            };
            elements.extend(
                broadcasts
                    .iter()
                    .filter(|b| PRIVATE_NETS.iter().any(|r| r.contains(*b)))
                    .map(|b| IpNet::from(*b)),
            );
            let allowed = less(local, &cut_nets);
            excluded.sort();
            excluded.dedup();
            out.insert(
                (u.id, family),
                Local {
                    elements: less(elements, &cut_nets),
                    allowed,
                    onlink: IpNet::aggregate(&onlink),
                    excluded,
                    overlays: overlays_in,
                    broadcasts,
                },
            );
        }
    }
    out
}

fn unspecified(family: Family) -> IpAddr {
    match family {
        Family::V4 => IpAddr::from([0u8; 4]),
        Family::V6 => IpAddr::from([0u16; 8]),
    }
}

/// The directed broadcast addresses of the IPv4 addresses on `ifindex`.
fn broadcasts(system: &System, ifindex: u32) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = system
        .addresses
        .values()
        .filter(|a| a.index == ifindex && a.prefix_len <= 30)
        .filter_map(|a| match a.address {
            IpAddr::V4(v) => ipnet::Ipv4Net::new(v, a.prefix_len).ok(),
            IpAddr::V6(_) => None,
        })
        .map(|n| IpAddr::V4(n.broadcast()))
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// The configured uplinks' local-network elements by uplink and family,
/// for the table (FR-FW-5).
pub fn elements(local: &BTreeMap<(UplinkId, Family), Local>) -> BTreeMap<(UplinkId, Family), Vec<IpNet>> {
    local.iter().map(|(k, l)| (*k, l.elements.clone())).collect()
}

#[cfg(test)]
mod tests;
