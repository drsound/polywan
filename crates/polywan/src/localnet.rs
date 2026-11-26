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
use crate::identify::Identification;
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

/// The on-link prefixes left out that the status and `check-config` list.
const EXCLUDED_SHOWN: usize = crate::status::bound::EXCLUDED;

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
static LINK_LOCAL_NET: std::sync::LazyLock<IpNet> = std::sync::LazyLock::new(|| LINK_LOCAL.parse().expect("prefix"));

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

/// The parts of `n` outside `cut` (the tests' oracle for [`less`]).
#[cfg(test)]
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

/// `nets` less every prefix of `cuts`: the cuts merged, then each net's
/// gaps between the cuts it holds written as prefixes, in time linear in
/// the cuts after their sort (Mythos L13: subtracting one cut at a time
/// from every piece was quadratic, seconds on the State's thread for an
/// overlay with thousands of routes inside a wide on-link prefix).
fn less(nets: Vec<IpNet>, cuts: &[IpNet]) -> Vec<IpNet> {
    let cuts = IpNet::aggregate(&cuts.to_vec());
    let by_family = [sorted(&cuts, true), sorted(&cuts, false)];
    let mut out = Vec::new();
    for n in nets {
        let (first, last) = span(&n);
        // The merged cuts are disjoint and sorted: those overlapping `n`
        // are found by a search (Codex: no scan of every cut per net).
        let mut inside: Vec<(u128, u128)> = Vec::new();
        let mut covered = false;
        for (a, b, _) in overlapping(&by_family[usize::from(!v4(&n))], first, last) {
            if *a <= first && *b >= last {
                covered = true;
                break;
            }
            inside.push((*a, *b));
        }
        if covered {
            continue;
        }
        let bits = n.max_prefix_len();
        let mut at = Some(first);
        for (a, b) in inside {
            if let Some(from) = at
                && a > from
            {
                prefixes(from, a - 1, bits, n, &mut out);
            }
            at = b.checked_add(1);
        }
        if let Some(from) = at
            && from <= last
        {
            prefixes(from, last, bits, n, &mut out);
        }
    }
    IpNet::aggregate(&out)
}

fn v4(n: &IpNet) -> bool {
    matches!(n, IpNet::V4(_))
}

/// The spans of `nets` of one family (IPv4 when `v4`), each with its
/// prefix, sorted by their first address.
fn sorted(nets: &[IpNet], is_v4: bool) -> Vec<(u128, u128, IpNet)> {
    let mut v: Vec<(u128, u128, IpNet)> = nets
        .iter()
        .filter(|n| v4(n) == is_v4)
        .map(|n| {
            let (a, b) = span(n);
            (a, b, *n)
        })
        .collect();
    v.sort_unstable();
    v
}

/// The spans of `sorted` (disjoint, from [`sorted`]) that overlap the
/// addresses `first` to `last`.
fn overlapping(sorted: &[(u128, u128, IpNet)], first: u128, last: u128) -> impl Iterator<Item = &(u128, u128, IpNet)> {
    let from = sorted.partition_point(|(_, b, _)| *b < first);
    sorted[from..].iter().take_while(move |(a, _, _)| *a <= last)
}

/// The first and last addresses of `n`, as numbers.
fn span(n: &IpNet) -> (u128, u128) {
    match n {
        IpNet::V4(n) => (u32::from(n.network()).into(), u32::from(n.broadcast()).into()),
        IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast())),
    }
}

/// The fewest prefixes covering the addresses `from` to `to` of the family
/// of `like` (`bits` long), appended to `out`.
fn prefixes(mut from: u128, to: u128, bits: u8, like: IpNet, out: &mut Vec<IpNet>) {
    loop {
        // The largest block aligned at `from` that ends by `to`.
        let mut size = from.trailing_zeros().min(u32::from(bits));
        while size > 0 && (size >= 128 || from + ((1u128 << size) - 1) > to) {
            if size >= 128 && from == 0 && to == u128::MAX {
                break;
            }
            size -= 1;
        }
        let len = bits - u8::try_from(size).unwrap_or(bits);
        let net = match like {
            IpNet::V4(_) => u32::try_from(from)
                .ok()
                .and_then(|a| ipnet::Ipv4Net::new(a.into(), len).ok())
                .map(IpNet::V4),
            IpNet::V6(_) => ipnet::Ipv6Net::new(from.into(), len).ok().map(IpNet::V6),
        };
        out.extend(net);
        let Some(next) = 1u128.checked_shl(size).and_then(|s| from.checked_add(s)) else {
            return;
        };
        if next > to {
            return;
        }
        from = next;
    }
}

/// A main-table unicast route of one hop without a gateway (through a
/// nexthop object only when it has none: the kernel reports its resolved
/// hop): an on-link prefix of the hop's interface, a local network's
/// candidate. Its expiry is tracked like a default route's (FR-DISC-5).
pub fn onlink_hop(r: &ObservedRoute) -> Option<u32> {
    match r.nexthops.as_slice() {
        [h] if r.table == TABLE_MAIN && r.kind == RouteType::Unicast && h.gateway.is_none() => Some(h.ifindex),
        _ => None,
    }
}

/// [`onlink_hop`] through `ifindex`, not expired at `now`, or expired
/// while its table's re-read is awaited (`held`, FR-KS-12: excluded only
/// once the re-read still shows it expired).
fn onlink_route(r: &ObservedRoute, ifindex: u32, now: Instant, held: bool) -> bool {
    (held || !r.expired(now)) && onlink_hop(r) == Some(ifindex)
}

/// An IPv6 link-local prefix: the kernel's own fe80::/64 on every device
/// with a carrier, scoped to the device, so an overlay's says nothing of
/// what the lines carry (PK9-R19). A multicast prefix an overlay routes
/// still cuts the discovery groups (AS-97).
fn link_scoped(p: &IpNet) -> bool {
    matches!(p, IpNet::V6(n) if n.network().segments()[0] & 0xffc0 == 0xfe80)
}

/// The prefixes every declared overlay's tables route, longer than `/1`
/// (`/7`), reject routes included, `throw` routes not (the lookup goes on
/// past them: tailscaled's for the local subnets it leaves to the LAN,
/// PK9-F52), by overlay: conservatively, every table holding a route
/// through the overlay's interface, derived or not, and the derived table;
/// in `main`, only the routes through the interface. One walk of the
/// family's tables other than `main`, then `main` and the overlays'
/// tables, whatever the number of overlays. An overlay that
/// routes nothing of the family, absent or present before its routes
/// (Tailscale before its login, wg-quick resolving its endpoint), is cut
/// by what `remembered` gives for it (what it routed when last routing
/// any, its files' `AllowedIPs`, already filtered as cuts; PK9-F48).
fn overlay_prefixes(
    system: &System,
    scope: &Scope,
    overlays: &[Overlay],
    remembered: &BTreeMap<String, Vec<IpNet>>,
    family: Family,
) -> Vec<(IpNet, String)> {
    let cuts = |p: &IpNet| crate::detect::bypasses(p) && !link_scoped(p);
    let present: Vec<(usize, u32)> = overlays
        .iter()
        .enumerate()
        .filter_map(|(i, o)| Some((i, o.ifindex?)))
        .collect();
    let mut out: Vec<(IpNet, usize)> = Vec::new();
    if !present.is_empty() {
        // Every table but `main`, by key range: `main` is read below.
        let routes = system
            .routes_in_tables(family, 0..=TABLE_MAIN - 1)
            .chain(system.routes_in_tables(family, TABLE_MAIN + 1..=u32::MAX))
            .filter(|r| r.kind != RouteType::Throw);
        let through = |r: &ObservedRoute| {
            present
                .iter()
                .filter(|(_, x)| r.nexthops.iter().any(|h| h.ifindex == *x))
                .map(|(i, _)| *i)
                .collect::<Vec<_>>()
        };
        let mut tables: BTreeMap<u32, BTreeSet<usize>> = BTreeMap::new();
        for r in routes.filter(|r| !scope.is_polywan(r.table)) {
            for i in through(r) {
                tables.entry(r.table).or_default().insert(i);
            }
        }
        for (i, _) in &present {
            if let Some(d) = overlays[*i].outcome.derived() {
                tables.entry(d.table).or_default().insert(*i);
            }
        }
        // Then only `main` and the tables found above: a full table
        // elsewhere (RT27) is walked once, `main` once.
        for r in system
            .routes_in(family, TABLE_MAIN)
            .filter(|r| r.kind != RouteType::Throw)
        {
            let p = crate::detect::prefix(r);
            if cuts(&p) {
                out.extend(through(r).into_iter().map(|i| (p, i)));
            }
        }
        for (t, owners) in tables.iter().filter(|(t, _)| **t != TABLE_MAIN) {
            for r in system.routes_in(family, *t).filter(|r| r.kind != RouteType::Throw) {
                let p = crate::detect::prefix(r);
                if cuts(&p) {
                    out.extend(owners.iter().map(|i| (p, *i)));
                }
            }
        }
    }
    let routing: BTreeSet<usize> = out.iter().map(|(_, i)| *i).collect();
    let mut out: Vec<(IpNet, String)> = out
        .into_iter()
        .map(|(p, i)| (p, overlays[i].interface.clone()))
        .collect();
    // Remembered prefixes are cuts already: an aggregate such as fc00::/7
    // stays one (PK9-R22).
    for (_, o) in overlays.iter().enumerate().filter(|(i, _)| !routing.contains(i)) {
        out.extend(
            remembered
                .get(&o.interface)
                .into_iter()
                .flatten()
                .filter(|p| Family::of(p.addr()) == family && !link_scoped(p))
                .map(|p| (*p, o.interface.clone())),
        );
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The prefixes an overlay record keeps at most for one overlay: past it,
/// the ranges they touch (PK9-R21).
const RECORDED: usize = 1024;

/// What the overlay record keeps of an overlay's prefixes (PK9-R21): only
/// their parts inside the private and discovery ranges, the only ones a
/// local network's element can hold, aggregated; past [`RECORDED`], those
/// ranges whole (a wider cut, never a narrower one).
pub fn recordable(prefixes: &[IpNet]) -> Vec<IpNet> {
    let ranges = || PRIVATE_NETS.iter().chain(DISCOVERY_NETS.iter());
    let parts: Vec<IpNet> = prefixes
        .iter()
        .flat_map(|p| {
            ranges()
                .filter(|r| crate::detect::overlap(p, r))
                .map(|r| if r.contains(p) { *p } else { *r })
                .collect::<Vec<_>>()
        })
        .collect();
    let parts = IpNet::aggregate(&parts);
    if parts.len() <= RECORDED {
        return parts;
    }
    let whole: Vec<IpNet> = ranges()
        .filter(|r| parts.iter().any(|p| crate::detect::overlap(p, r)))
        .copied()
        .collect();
    IpNet::aggregate(&whole)
}

/// What the overlay record keeps for an overlay that routes `present`
/// now, having kept `before`: per family, what it routes now, or, routing
/// nothing of the family yet (Tailscale before its login, a tunnel whose
/// routes come later, its IPv4 routes arriving first), what it kept
/// (PK9-R17, PK9-R23); trimmed by [`recordable`].
pub fn remembered(present: &[IpNet], before: &[IpNet]) -> Vec<IpNet> {
    let of =
        |v: &[IpNet], f: Family| -> Vec<IpNet> { v.iter().filter(|p| Family::of(p.addr()) == f).copied().collect() };
    let merged: Vec<IpNet> = Family::ALL
        .into_iter()
        .flat_map(|f| {
            let now = of(present, f);
            if now.is_empty() { of(before, f) } else { now }
        })
        .collect();
    recordable(&merged)
}

/// The prefixes each present declared overlay routes, both families: what
/// the overlay record remembers for it (FR-KS-12).
pub fn present_cuts(system: &System, scope: &Scope, overlays: &[Overlay]) -> BTreeMap<String, Vec<IpNet>> {
    let mut out: BTreeMap<String, Vec<IpNet>> = overlays
        .iter()
        .filter(|o| o.ifindex.is_some())
        .map(|o| (o.interface.clone(), Vec::new()))
        .collect();
    for family in Family::ALL {
        for (p, o) in overlay_prefixes(system, scope, overlays, &BTreeMap::new(), family) {
            out.entry(o).or_default().push(p);
        }
    }
    out
}

/// Every configured uplink's local networks in both families, whether
/// managed or not, on the system as observed at `now`; an uplink whose
/// interface is absent has none.
#[allow(clippy::too_many_arguments)]
pub fn derive(
    cfg: &Resolved,
    identification: &Identification,
    system: &System,
    scope: &Scope,
    overlays: &[Overlay],
    remembered: &BTreeMap<String, Vec<IpNet>>,
    now: Instant,
    held: &BTreeSet<Family>,
) -> BTreeMap<(UplinkId, Family), Local> {
    let mut out = BTreeMap::new();
    for family in Family::ALL {
        let cuts = overlay_prefixes(system, scope, overlays, remembered, family);
        let cut_nets: Vec<IpNet> = cuts.iter().map(|(n, _)| *n).collect();
        for u in &cfg.uplinks {
            let device = identification.device(crate::identify::Block::Uplink(u.id));
            let Some(link) = device.and_then(|d| system.links.get(&d.index)) else {
                continue;
            };
            let mut onlink = Vec::new();
            let mut excluded = Vec::new();
            let mut local = Vec::new();
            let routes = system
                .routes_in(family, TABLE_MAIN)
                .filter(|r| onlink_route(r, link.index, now, held.contains(&family)));
            for p in routes.map(crate::detect::prefix) {
                if !crate::detect::bypasses(&p) {
                    excluded.push((p, Excluded::DefaultLike));
                    continue;
                }
                // The kernel's link-local route: the whole range is local
                // below, never a prefix left out as public.
                if link_scoped(&p) {
                    continue;
                }
                onlink.push(p);
                if PRIVATE_NETS.iter().any(|r| r.contains(&p)) {
                    local.push(p);
                } else {
                    // Only the private ranges a short prefix holds.
                    excluded.push((p, Excluded::Public));
                    local.extend(PRIVATE_NETS.iter().filter(|r| p.contains(*r)));
                }
            }
            if family == Family::V6 {
                onlink.push(*LINK_LOCAL_NET);
                local.push(*LINK_LOCAL_NET);
            }
            let local = IpNet::aggregate(&local);
            let local_spans = [sorted(&local, true), sorted(&local, false)];
            // The overlays' prefixes that cut a local network, as excluded.
            let mut overlays_in: Vec<(IpNet, String)> = Vec::new();
            for (c, o) in &cuts {
                let (first, last) = span(c);
                for (_, _, l) in overlapping(&local_spans[usize::from(!v4(c))], first, last) {
                    let part = if l.contains(c) { *c } else { *l };
                    excluded.push((part, Excluded::OverlayRoutes(o.clone())));
                    overlays_in.push((*c, o.clone()));
                }
            }
            overlays_in.dedup();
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
            // Only the cuts that touch an element change anything.
            let merged = IpNet::aggregate(&elements);
            let element_spans = [sorted(&merged, true), sorted(&merged, false)];
            let relevant: Vec<IpNet> = cut_nets
                .iter()
                .filter(|c| {
                    let (first, last) = span(c);
                    overlapping(&element_spans[usize::from(!v4(c))], first, last)
                        .next()
                        .is_some()
                })
                .copied()
                .collect();
            let allowed = less(local, &relevant);
            excluded.sort();
            excluded.dedup();
            out.insert(
                (u.id, family),
                Local {
                    elements: less(elements, &relevant),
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

/// FR-API-6's local networks of each uplink that has some; `permitted`
/// gives an uplink's count of permitted packets (with the key on).
pub fn status(
    cfg: &Resolved,
    local: &BTreeMap<(UplinkId, Family), Local>,
    permitted: impl Fn(UplinkId) -> Option<u64>,
) -> Vec<crate::status::LocalNetworkStatus> {
    use crate::status::{ExcludedPrefix, LocalFamilyStatus, LocalNetworkStatus};
    cfg.uplinks
        .iter()
        .filter(|u| Family::ALL.iter().any(|f| local.contains_key(&(u.id, *f))))
        .map(|u| LocalNetworkStatus {
            uplink: u.name.clone(),
            families: Family::ALL
                .into_iter()
                .filter_map(|f| {
                    let l = local.get(&(u.id, f))?;
                    Some((
                        f.key(),
                        LocalFamilyStatus {
                            allowed: l.allowed.iter().map(ToString::to_string).collect(),
                            excluded: l
                                .excluded
                                .iter()
                                .map(|(n, why)| ExcludedPrefix {
                                    prefix: n.to_string(),
                                    reason: why.reason(),
                                    overlay: match why {
                                        Excluded::OverlayRoutes(o) => Some(o.clone()),
                                        _ => None,
                                    },
                                })
                                .collect(),
                        },
                    ))
                })
                .collect(),
            permitted: permitted(u.id),
        })
        .collect()
}

/// Online `check-config`'s lines: each uplink's local networks and the
/// on-link prefixes left out, with their reason.
pub fn notes(cfg: &Resolved, local: &BTreeMap<(UplinkId, Family), Local>) -> Vec<String> {
    let mut out = Vec::new();
    for ((id, family), l) in local {
        let Some(u) = cfg.uplink(*id) else { continue };
        let allowed = if l.allowed.is_empty() {
            "none".to_owned()
        } else {
            l.allowed.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        };
        let mut excluded: Vec<String> = l
            .excluded
            .iter()
            .take(EXCLUDED_SHOWN)
            .map(|(n, why)| match why {
                Excluded::OverlayRoutes(o) => format!("{n} (overlay_routes: {o})"),
                other => format!("{n} ({})", other.reason()),
            })
            .collect();
        if l.excluded.len() > EXCLUDED_SHOWN {
            excluded.push(format!("{} more", l.excluded.len() - EXCLUDED_SHOWN));
        }
        let left = if excluded.is_empty() {
            String::new()
        } else {
            format!("; on-link prefixes left out: {}", excluded.join(", "))
        };
        out.push(format!("uplink {}, {family}: local networks {allowed}{left}", u.name));
    }
    out
}

#[cfg(test)]
mod tests;
