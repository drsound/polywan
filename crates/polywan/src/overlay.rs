//! Overlays (SPEC.md FR-ROUTE-7, FR-ROUTE-8, FR-KS-5; design note 9 D4):
//! the derivation of each declared overlay's transport selector and table
//! from the observed system, the refusals with their exact remedy, and what
//! its table offers in each family. Pure: the State calls it in every pass
//! with the view and the WireGuard devices last read (no I/O), and keeps
//! the state that lasts across passes (the default-route history, the
//! refusal grace, the events).

use std::collections::{BTreeMap, BTreeSet};

use ipnet::IpNet;
use netlink_packet_route::route::RouteType;

use crate::config::Resolved;
use crate::model::{Family, UplinkId};
use crate::netlink::msg::{ObservedLink, ObservedRoute, ObservedRule, TABLE_DEFAULT, TABLE_LOCAL, TABLE_MAIN};
use crate::netlink::wireguard::Header;
use crate::plan::{Action, Derivation, Layout, OverlayInput, Selector};
use crate::system::System;

/// The mask of Tailscale's transport selector: tailscaled keeps its own
/// marks in this byte (FR-ROUTE-7, S6a).
pub const TAILSCALE_MASK: u32 = 0x00ff_0000;

/// tailscaled's own mark on its connections, its bypass mark (S6a), under
/// [`TAILSCALE_MASK`]: its rejected packets before PolyWAN derives it are
/// its own (FR-KS-9).
pub const TAILSCALE_MARK: u32 = 0x0008_0000;

/// tailscaled's routing table, fixed like its mark.
pub const TAILSCALE_TABLE: u32 = 52;

/// wg-quick's own default mark and table, where the free mark and table
/// of a remedy start (design note 9 D4).
const FREE_FROM: u32 = 51820;

/// The kind of an overlay, as the running system shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    WireGuard,
    Tailscale,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::WireGuard => "wireguard",
            Kind::Tailscale => "tailscale",
        }
    }
}

/// What the State knows of a WireGuard device's settings, for the
/// incarnation it was read on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Device {
    /// No read has completed yet.
    #[default]
    Unread,
    Read(Header),
    /// Reads failed and none succeeded: retried.
    Unreadable,
}

/// The WireGuard devices of the declared overlays, by interface name: the
/// index they were read on and what was read.
pub type Devices = BTreeMap<String, (u32, Device)>;

/// Why an overlay present in the system is not derived (FR-ROUTE-7,
/// FR-API-8's sub-reasons).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The tool's own rules for the overlay (wg-quick's or NetworkManager's
    /// automatic mode), with the highest of their priorities.
    AutomaticMode {
        priority: u32,
    },
    ZeroMark,
    MarkInField {
        mark: u32,
    },
    NoTable,
    SeveralTables(Vec<u32>),
    /// The table also routes through another interface.
    SharedTable {
        table: u32,
        other: String,
    },
    NexthopObjects {
        table: u32,
    },
    /// A reject route of `/1` or shorter (`/7` for IPv6).
    RejectDefault {
        table: u32,
        family: Family,
        route: String,
    },
    /// Tailscale's marks are not in `0x00ff0000`, or the PolyWAN field
    /// overlaps that byte.
    TailscaleMask {
        mask: u32,
    },
    /// Several groups of Tailscale's rules, or several candidate tables.
    Ambiguous,
    /// Neither a WireGuard device nor a `tun` device with Tailscale's rules.
    Type {
        kind: Option<String>,
    },
    /// Its WireGuard settings cannot be read.
    Unreadable,
}

impl Refusal {
    /// The sub-reason's word (FR-API-8).
    pub fn reason(&self) -> &'static str {
        match self {
            Refusal::AutomaticMode { .. } => "automatic_mode",
            Refusal::ZeroMark => "zero_mark",
            Refusal::MarkInField { .. } => "mark_in_field",
            Refusal::NoTable => "no_table",
            Refusal::SeveralTables(_) => "several_tables",
            Refusal::SharedTable { .. } => "shared_table",
            Refusal::NexthopObjects { .. } => "nexthop_objects",
            Refusal::RejectDefault { .. } => "reject_default",
            Refusal::TailscaleMask { .. } => "tailscale_mask",
            Refusal::Ambiguous => "ambiguous",
            Refusal::Type { .. } => "type",
            Refusal::Unreadable => "unreadable",
        }
    }
}

/// An overlay's derivation, or why there is none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Absent,
    /// A WireGuard device whose settings were not read yet.
    Waiting,
    Derived(Kind, Derivation),
    Refused(Option<Kind>, Refusal),
}

impl Outcome {
    pub fn derived(&self) -> Option<Derivation> {
        match self {
            Outcome::Derived(_, d) => Some(*d),
            _ => None,
        }
    }

    pub fn kind(&self) -> Option<Kind> {
        match self {
            Outcome::Derived(k, _) => Some(*k),
            Outcome::Refused(k, _) => *k,
            _ => None,
        }
    }
}

/// How much of a family an overlay's table covers (FR-ROUTE-7, FR-API-6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Coverage {
    #[default]
    None,
    Partial,
    WholeFamily,
}

impl Coverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Coverage::None => "none",
            Coverage::Partial => "partial",
            Coverage::WholeFamily => "whole_family",
        }
    }
}

/// What a derived overlay's table offers in one family.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Offer {
    pub coverage: Coverage,
    /// A default route through the interface.
    pub default_route: bool,
    /// The prefixes of its accepted reject routes (longer than `/1` or
    /// `/7`), rejected at the overlay bypass when a lookup selects them.
    pub rejecting: Vec<IpNet>,
}

/// One declared overlay as derived in a pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Overlay {
    pub id: UplinkId,
    pub interface: String,
    /// Its link's index, when present.
    pub ifindex: Option<u32>,
    pub outcome: Outcome,
    /// Per family, for a derived overlay only.
    pub offers: BTreeMap<Family, Offer>,
    /// The mark and table a remedy proposes (WireGuard refusals).
    pub remedy: Option<(u32, u32)>,
    /// A derived WireGuard overlay whose device's last complete read
    /// showed no peer with an endpoint: it waits for an endpoint, usable
    /// for no destination (FR-ROUTE-7; set by [`mark_waiting`]).
    pub waiting: bool,
}

impl Overlay {
    /// Usable at the default stage for some destination of `family`:
    /// derived, with a default or split-default route, and not waiting for
    /// an endpoint (FR-ROUTE-7, `polywan_overlay_usable`).
    pub fn usable(&self, family: Family) -> bool {
        !self.waiting && self.covers(family)
    }

    /// Derived with a default or split-default route of `family`, whether
    /// or not it waits for an endpoint (FR-ROUTE-7's policy listing).
    pub fn covers(&self, family: Family) -> bool {
        self.offers.get(&family).is_some_and(|o| o.coverage != Coverage::None)
    }

    /// The planner's input (FR-ROUTE-7).
    pub fn input(&self) -> OverlayInput {
        OverlayInput {
            id: self.id,
            derived: self.outcome.derived(),
            waits: self.waiting,
        }
    }

    /// A WireGuard device present: read or not, derived or refused.
    pub fn is_wireguard(&self) -> bool {
        matches!(self.outcome, Outcome::Waiting) || self.outcome.kind() == Some(Kind::WireGuard)
    }

    /// A `tun` device without Tailscale's rules, which tailscaled installs
    /// milliseconds after creating its device.
    pub fn maybe_starting(&self) -> bool {
        matches!(&self.outcome, Outcome::Refused(None, Refusal::Type { kind }) if kind.as_deref() == Some("tun"))
    }
}

/// Derives every declared overlay, in declaration order.
pub fn derive(cfg: &Resolved, system: &System, devices: &Devices) -> Vec<Overlay> {
    let layout = Layout::of(cfg);
    let links: Vec<Option<&ObservedLink>> = cfg.overlays.iter().map(|o| system.link_by_name(&o.interface)).collect();
    // Tailscale's candidate tables come from its rules: the WireGuard
    // links' only.
    let wireguard = links
        .iter()
        .flatten()
        .filter(|l| l.is_wireguard())
        .map(|l| l.index)
        .collect();
    let through = tables_through(layout, system, wireguard);
    let mut out: Vec<Overlay> = cfg
        .overlays
        .iter()
        .zip(links)
        .map(|(o, link)| {
            let outcome = match link {
                None => Outcome::Absent,
                Some(l) => {
                    let tables = through.get(&l.index).cloned().unwrap_or_default();
                    one(cfg, layout, system, l, &tables, devices.get(&o.interface))
                }
            };
            let offers = match (&outcome, link) {
                (Outcome::Derived(_, d), Some(l)) => Family::ALL
                    .into_iter()
                    .map(|f| (f, offer(system, f, d.table, l.index)))
                    .collect(),
                _ => BTreeMap::new(),
            };
            Overlay {
                id: o.id,
                interface: o.interface.clone(),
                ifindex: link.map(|l| l.index),
                outcome,
                offers,
                remedy: None,
                waiting: false,
            }
        })
        .collect();
    remedies(cfg, system, devices, &mut out);
    out
}

/// Sets each overlay's wait for an endpoint (FR-ROUTE-7): a derived
/// WireGuard overlay whose device's last complete read, on its current
/// index, showed no peer with an endpoint. Unknown peers (no complete read,
/// or the latest read was not complete: `stale`) never wait.
pub fn mark_waiting(overlays: &mut [Overlay], peers: &track::PeerReads, stale: &BTreeSet<String>) {
    for o in overlays {
        o.waiting = o.outcome.kind() == Some(Kind::WireGuard)
            && o.outcome.derived().is_some()
            && !stale.contains(&o.interface)
            && o.ifindex.is_some_and(|i| {
                peers
                    .get(&o.interface)
                    .is_some_and(|(at, p)| *at == i && p.cannot_send())
            });
    }
}

/// The derivation of one present overlay; `tables`: those holding unicast
/// routes through its link.
fn one(
    cfg: &Resolved,
    layout: Layout,
    system: &System,
    link: &ObservedLink,
    tables: &BTreeSet<u32>,
    device: Option<&(u32, Device)>,
) -> Outcome {
    if link.is_wireguard() {
        let device = match device {
            Some((i, d)) if *i == link.index => *d,
            _ => Device::Unread,
        };
        return match device {
            Device::Unread => Outcome::Waiting,
            Device::Unreadable => Outcome::Refused(Some(Kind::WireGuard), Refusal::Unreadable),
            Device::Read(h) => match wireguard(cfg, layout, system, link, tables, h) {
                Ok(d) => Outcome::Derived(Kind::WireGuard, d),
                Err(r) => Outcome::Refused(Some(Kind::WireGuard), r),
            },
        };
    }
    if link.kind.as_deref() == Some("tun")
        && let Some(r) = tailscale(cfg, layout, system, link)
    {
        return match r {
            Ok(d) => Outcome::Derived(Kind::Tailscale, d),
            Err(r) => Outcome::Refused(Some(Kind::Tailscale), r),
        };
    }
    Outcome::Refused(
        None,
        Refusal::Type {
            kind: link.kind.clone(),
        },
    )
}

fn rejecting(r: &ObservedRoute) -> bool {
    matches!(
        r.kind,
        RouteType::Unreachable | RouteType::BlackHole | RouteType::Prohibit
    )
}

/// The tables other than `local`, `main` and PolyWAN's holding unicast
/// routes through each of `ifindexes`, from one walk over those tables
/// (`main`'s routes cost nothing).
fn tables_through(layout: Layout, system: &System, ifindexes: BTreeSet<u32>) -> BTreeMap<u32, BTreeSet<u32>> {
    let mut out: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    if ifindexes.is_empty() {
        return out;
    }
    let routes = Family::ALL.into_iter().flat_map(|f| {
        system
            .routes_in_tables(f, 0..=TABLE_MAIN - 1)
            .chain(system.routes_in_tables(f, TABLE_LOCAL + 1..=u32::MAX))
    });
    for r in routes.filter(|r| r.kind == RouteType::Unicast && !layout.tables().contains(&r.table)) {
        for h in r.nexthops.iter().filter(|h| ifindexes.contains(&h.ifindex)) {
            out.entry(h.ifindex).or_default().insert(r.table);
        }
    }
    out
}

/// The routes of `table` in both families.
fn routes_of(system: &System, table: u32) -> impl Iterator<Item = &ObservedRoute> {
    Family::ALL.into_iter().flat_map(move |f| system.routes_in(f, table))
}

/// A route as `ip route` writes it, for the messages.
fn describe(r: &ObservedRoute) -> String {
    let kind = match r.kind {
        RouteType::Unreachable => "unreachable",
        RouteType::BlackHole => "blackhole",
        RouteType::Prohibit => "prohibit",
        _ => "unicast",
    };
    match r.prefix() {
        Some(p) => format!("{kind} {p}"),
        None => format!("{kind} default"),
    }
}

/// FR-ROUTE-7's WireGuard derivation, refusals in design note 9 D4's order;
/// `tables`: those holding unicast routes through its link.
fn wireguard(
    cfg: &Resolved,
    layout: Layout,
    system: &System,
    link: &ObservedLink,
    tables: &BTreeSet<u32>,
    h: Header,
) -> Result<Derivation, Refusal> {
    let field = cfg.routing.fwmark_mask.mask();
    if let Some(priority) = automatic_mode(cfg, layout, system, h.fwmark) {
        return Err(Refusal::AutomaticMode { priority });
    }
    if h.fwmark == 0 {
        return Err(Refusal::ZeroMark);
    }
    if h.fwmark & field != 0 {
        return Err(Refusal::MarkInField { mark: h.fwmark });
    }
    let mut it = tables.iter();
    let table = match (it.next(), it.next()) {
        (None, _) => return Err(Refusal::NoTable),
        (Some(t), None) => *t,
        _ => return Err(Refusal::SeveralTables(tables.iter().copied().collect())),
    };
    for r in routes_of(system, table) {
        if r.kind == RouteType::Unicast
            && let Some(other) = r.nexthops.iter().find(|h| h.ifindex != link.index)
        {
            let other = system
                .links
                .get(&other.ifindex)
                .map_or_else(|| format!("interface {}", other.ifindex), |l| l.name.clone());
            return Err(Refusal::SharedTable { table, other });
        }
    }
    if routes_of(system, table).any(|r| r.nexthop_id.is_some()) {
        return Err(Refusal::NexthopObjects { table });
    }
    if let Some(r) = routes_of(system, table).find(|r| rejecting(r) && r.short()) {
        return Err(Refusal::RejectDefault {
            table,
            family: r.family,
            route: describe(r),
        });
    }
    Ok(Derivation {
        transport: (h.fwmark, !field),
        table,
    })
}

/// The automatic mode of wg-quick and of NetworkManager's WireGuard
/// profiles: a rule looking up some table for every mark but the device's
/// (`not fwmark V lookup T`) and a same-family rule with
/// `suppress_prefixlength 0` looking up a table not PolyWAN's (design note
/// 9, rounds 1 and 2): the highest priority of the pair. PolyWAN's own
/// rules never count.
fn automatic_mode(cfg: &Resolved, layout: Layout, system: &System, mark: u32) -> Option<u32> {
    if mark == 0 {
        return None;
    }
    let protocol = cfg.routing.route_protocol;
    let foreign = || {
        system
            .rules
            .iter()
            .filter(move |r| !crate::reconcile::is_own_rule(r, layout, protocol))
    };
    foreign()
        .filter(|r| inverted(r).is_some_and(|(v, m, _)| v == mark & m))
        .filter_map(|inv| {
            let suppress = foreign()
                .find(|r| r.family == inv.family && suppress_all(r).is_some_and(|t| !layout.tables().contains(&t)))?;
            Some(inv.priority.max(suppress.priority))
        })
        .max()
}

/// An automatic mode's inverted rule, `not fwmark V/M lookup T`: (V, M, T).
pub(crate) fn inverted(r: &ObservedRule) -> Option<(u32, u32, u32)> {
    match &r.shape {
        Some((s, Action::Lookup(t))) if s.invert => {
            let (v, m) = s.fwmark?;
            (*s == Selector {
                invert: true,
                ..Selector::mark(v, m)
            })
            .then_some((v, m, *t))
        }
        _ => None,
    }
}

/// An unconditional `suppress_prefixlength 0` lookup: its table.
pub(crate) fn suppress_all(r: &ObservedRule) -> Option<u32> {
    match &r.shape {
        Some((s, Action::LookupSuppress { table, prefixlen: 0 })) if *s == Selector::default() => Some(*table),
        _ => None,
    }
}

/// The table a rule of a recognised shape looks up, whatever its
/// selectors.
pub(crate) fn looked_up(r: &ObservedRule) -> Option<u32> {
    match &r.shape {
        Some((_, Action::Lookup(t) | Action::LookupSuppress { table: t, .. })) => Some(*t),
        _ => None,
    }
}

/// Tailscale's derivation: `None` when tailscaled's rules are not there
/// (not a Tailscale interface, as far as the system shows). Its rule group:
/// an unconditional lookup of a table holding the interface's routes (or,
/// before its login, of the one empty such table), and the bypass rule
/// `fwmark V/M lookup main` (PK9-D6).
fn tailscale(
    cfg: &Resolved,
    layout: Layout,
    system: &System,
    link: &ObservedLink,
) -> Option<Result<Derivation, Refusal>> {
    let through = |t: u32| {
        Family::ALL.into_iter().any(|f| {
            system
                .routes_in(f, t)
                .any(|r| r.nexthops.iter().any(|h| h.ifindex == link.index))
        })
    };
    let candidates: BTreeSet<u32> = system
        .rules
        .iter()
        .filter_map(|r| match &r.shape {
            Some((s, Action::Lookup(t)))
                if *s == Selector::default()
                    && ![TABLE_DEFAULT, TABLE_MAIN, TABLE_LOCAL].contains(t)
                    && !layout.tables().contains(t) =>
            {
                Some(*t)
            }
            _ => None,
        })
        .collect();
    let mut tables: BTreeSet<u32> = candidates.iter().copied().filter(|t| through(*t)).collect();
    // Before its login tailscaled's table holds no route yet, so the tie to
    // the interface cannot hold: on a `tun` device, the one table looked up
    // unconditionally that routes nothing (empty, or holding only `throw`
    // routes, which end its lookup without an outcome: a tailscaled that
    // was killed leaves its `throw 127.0.0.0/8`, measured with 1.104.1, and
    // the next one needs its login before it routes again). Its transport
    // is authorised, so that tailscaled can log in under the kill switch
    // (FR-CFG-16). Only tailscaled's own shape: its bypass mark and its
    // table, so that other software's empty table and mark rule on a `tun`
    // device authorise nothing.
    let pre_login = tables.is_empty();
    // A logged-out tailscale0 has neither a route nor an address of its
    // own, only what the kernel gives every device with a carrier (an IPv6
    // link-local address, its fe80::/64 and multicast routes); another
    // `tun` device that is up has both (PK9-F45).
    // Evaluated only before a login: it walks every route of every table.
    let kernels = |r: &ObservedRoute| {
        r.table == TABLE_LOCAL || {
            let p = crate::detect::prefix(r);
            p.network().is_multicast() || matches!(p, IpNet::V6(n) if n.network().is_unicast_link_local())
        }
    };
    let bare = || {
        !crate::detect::discovery::addresses_of(system, link.index)
            .any(|a| !matches!(a.address, std::net::IpAddr::V6(v) if v.is_unicast_link_local()))
            && Family::ALL.into_iter().all(|f| {
                !system
                    .routes_in_tables(f, 0..=u32::MAX)
                    .any(|r| !kernels(r) && r.nexthops.iter().any(|h| h.ifindex == link.index))
            })
    };
    let tun = link.kind.as_deref() == Some("tun");
    let is_bare = pre_login && tun && bare();
    if is_bare {
        let empty: Vec<u32> = candidates
            .iter()
            .copied()
            .filter(|t| {
                Family::ALL
                    .into_iter()
                    .all(|f| system.routes_in(f, *t).all(|r| r.kind == RouteType::Throw))
            })
            .collect();
        if let [one] = empty[..] {
            tables.insert(one);
        }
    }
    if tables.is_empty() {
        if tun {
            tracing::debug!(overlay = %link.name, bare = is_bare, ?candidates, "tailscale not derived: no candidate table routes through the device, and the bare-device fallback did not select a unique candidate that routes nothing");
        }
        return None;
    }
    let bypass: BTreeSet<(u32, u32)> = system
        .rules
        .iter()
        .filter_map(|r| match &r.shape {
            Some((s, Action::Lookup(TABLE_MAIN))) => s.fwmark.filter(|(v, m)| *v != 0 && *s == Selector::mark(*v, *m)),
            _ => None,
        })
        .collect();
    let field = cfg.routing.fwmark_mask.mask();
    if field & TAILSCALE_MASK != 0 {
        return Some(Err(Refusal::TailscaleMask { mask: field }));
    }
    let mut ours = bypass.iter().filter(|(_, m)| *m == TAILSCALE_MASK);
    Some(match (ours.next(), ours.next(), tables.len()) {
        (Some((v, _)), None, 1) if pre_login && (*v != TAILSCALE_MARK || tables.first() != Some(&TAILSCALE_TABLE)) => {
            tracing::debug!(overlay = %link.name, mark = format_args!("{v:#x}"), ?tables, "tailscale not derived: empty-table fallback, but the observed mark and table differ from Tailscale's own");
            return None;
        }
        (Some((v, _)), None, 1) => Ok(Derivation {
            transport: (*v, TAILSCALE_MASK),
            table: *tables.first().expect("one table"),
        }),
        (None, _, _) => match bypass.first() {
            Some((_, m)) => Err(Refusal::TailscaleMask { mask: *m }),
            None => {
                if tun {
                    tracing::debug!(overlay = %link.name, ?tables, "tailscale not derived: no bypass rule to the main table");
                }
                return None;
            }
        },
        _ => Err(Refusal::Ambiguous),
    })
}

/// What `table` offers in `family` through `ifindex`.
fn offer(system: &System, family: Family, table: u32, ifindex: u32) -> Offer {
    let mut o = Offer::default();
    let mut covered = vec![false; 1usize << family.short_len()];
    o.default_route = cover(system, family, table, ifindex, &mut covered, Some(&mut o.rejecting));
    o.coverage = coverage(o.default_route, &covered);
    o
}

/// How much of `family` the default or split-default routes through their
/// overlay's interface cover together, over every `(table, ifindex)` of
/// `overlays`: UDP recovery's D (FR-UDP-3, design note 10 D7), the union
/// over the view rather than each overlay's coverage.
pub fn union_coverage(system: &System, family: Family, overlays: impl IntoIterator<Item = (u32, u32)>) -> Coverage {
    let mut covered = vec![false; 1usize << family.short_len()];
    let mut default = false;
    for (table, ifindex) in overlays {
        default |= cover(system, family, table, ifindex, &mut covered, None);
    }
    coverage(default, &covered)
}

fn coverage(default_route: bool, covered: &[bool]) -> Coverage {
    if default_route || covered.iter().all(|c| *c) {
        Coverage::WholeFamily
    } else if covered.iter().any(|c| *c) {
        Coverage::Partial
    } else {
        Coverage::None
    }
}

/// Marks the `/len` blocks that `table`'s split-default routes through
/// `ifindex` cover, and collects its accepted reject routes' prefixes;
/// whether it holds a default route through `ifindex`.
fn cover(
    system: &System,
    family: Family,
    table: u32,
    ifindex: u32,
    covered: &mut [bool],
    mut rejects: Option<&mut Vec<IpNet>>,
) -> bool {
    let len = family.short_len();
    let mut default = false;
    for r in system.routes_in(family, table) {
        if rejecting(r) {
            if !r.short()
                && let Some(p) = r.prefix()
                && let Some(out) = rejects.as_deref_mut()
            {
                out.push(p);
            }
            continue;
        }
        if r.kind != RouteType::Unicast || !r.nexthops.iter().any(|h| h.ifindex == ifindex) {
            continue;
        }
        match r.destination {
            None => default = true,
            Some((a, l)) if l <= len => {
                let first = block(a, len);
                let span = 1usize << (len - l);
                let start = first & !(span - 1);
                covered[start..start + span].iter_mut().for_each(|c| *c = true);
            }
            _ => {}
        }
    }
    default
}

/// The index of the `/len` block holding `a`.
fn block(a: std::net::IpAddr, len: u8) -> usize {
    let top = match a {
        std::net::IpAddr::V4(v) => v.octets()[0],
        std::net::IpAddr::V6(v) => v.octets()[0],
    };
    usize::from(top >> (8 - len))
}

/// The smallest value at least `v` with no bit of `forbidden`.
fn clear_of(mut v: u32, forbidden: u32) -> Option<u32> {
    while v & forbidden != 0 {
        let b = 31 - (v & forbidden).leading_zeros();
        v = ((v >> b).checked_add(1)?).checked_shl(b)?;
    }
    Some(v)
}

/// The lowest mark from 51820 without a bit of `forbidden` and not in
/// `used`.
fn free_mark(used: &BTreeSet<u32>, forbidden: u32) -> Option<u32> {
    let mut v = FREE_FROM;
    loop {
        let m = clear_of(v, forbidden)?;
        if !used.contains(&m) {
            return Some(m);
        }
        v = m.checked_add(1)?;
    }
}

/// The free marks and tables remedies propose (design note 9 D4, PK9-F15):
/// the lowest from 51820 that no overlay has or was proposed and no
/// observed rule uses (the mark outside the PolyWAN field and Tailscale's
/// byte; the table outside PolyWAN's range, with no route and no rule
/// looking it up), one pair at a time.
pub(crate) struct Free<'a> {
    layout: Layout,
    system: &'a System,
    forbidden: u32,
    marks: BTreeSet<u32>,
    taken: BTreeSet<u32>,
}

impl<'a> Free<'a> {
    pub(crate) fn new(cfg: &Resolved, system: &'a System, devices: &Devices) -> Free<'a> {
        let mut marks: BTreeSet<u32> = devices
            .values()
            .filter_map(|(_, d)| match d {
                Device::Read(h) => Some(h.fwmark),
                _ => None,
            })
            .collect();
        marks.extend(
            system
                .rules
                .iter()
                .filter_map(|r| r.shape.as_ref().and_then(|(s, _)| s.fwmark).map(|(v, _)| v)),
        );
        let taken: BTreeSet<u32> = system.rules.iter().filter_map(looked_up).collect();
        Free {
            layout: Layout::of(cfg),
            system,
            forbidden: cfg.routing.fwmark_mask.mask() | TAILSCALE_MASK,
            marks,
            taken,
        }
    }

    /// A pair already proposed elsewhere.
    pub(crate) fn reserve(&mut self, (mark, table): (u32, u32)) {
        self.marks.insert(mark);
        self.taken.insert(table);
    }

    /// The next free pair.
    pub(crate) fn take(&mut self) -> Option<(u32, u32)> {
        let mark = free_mark(&self.marks, self.forbidden)?;
        let mut table = FREE_FROM;
        while self.taken.contains(&table)
            || self.layout.tables().contains(&table)
            || Family::ALL
                .into_iter()
                .any(|f| self.system.routes_in(f, table).next().is_some())
        {
            table += 1;
        }
        self.reserve((mark, table));
        Some((mark, table))
    }
}

/// The free mark and table each WireGuard refusal proposes, in
/// declaration order.
fn remedies(cfg: &Resolved, system: &System, devices: &Devices, out: &mut [Overlay]) {
    if !out.iter().any(wants_remedy) {
        return;
    }
    let mut free = Free::new(cfg, system, devices);
    for o in out.iter_mut().filter(|o| wants_remedy(o)) {
        o.remedy = free.take();
    }
}

/// A WireGuard refusal whose remedy sets a mark and a table.
fn wants_remedy(o: &Overlay) -> bool {
    matches!(
        &o.outcome,
        Outcome::Refused(
            _,
            Refusal::AutomaticMode { .. }
                | Refusal::ZeroMark
                | Refusal::MarkInField { .. }
                | Refusal::NoTable
                | Refusal::SeveralTables(_)
                | Refusal::SharedTable { .. }
                | Refusal::NexthopObjects { .. }
        )
    )
}

/// The settings that make a WireGuard overlay derivable, for wg-quick and
/// for a NetworkManager profile (FR-ROUTE-7).
pub(crate) fn settings(interface: &str, mark: u32, table: u32) -> String {
    format!(
        "for wg-quick, set these two lines under [Interface] in /etc/wireguard/{interface}.conf: Table = {table} and FwMark = {mark:#x}; for a NetworkManager profile, run: nmcli connection modify {interface} wireguard.fwmark {mark:#x} ipv4.route-table {table} ipv6.route-table {table} wireguard.ip4-auto-default-route false wireguard.ip6-auto-default-route false. Then restart the VPN"
    )
}

/// What a device of another kind is, for the type refusal's messages.
fn kind_text(kind: Option<&str>) -> String {
    match kind {
        Some("tun") => "a tun device without Tailscale's routing rules".to_owned(),
        Some(k) => format!("a device of kind {k}"),
        None => "a device of no VPN kind".to_owned(),
    }
}

/// The finding's summary and detail for a refusal: remedy first, then why
/// (FR-ROUTE-7's message).
pub fn message(o: &Overlay, cfg: &Resolved) -> Option<(String, String)> {
    let Outcome::Refused(_, r) = &o.outcome else {
        return None;
    };
    let i = &o.interface;
    let summary = format!("{i}: VPN not used, PolyWAN cannot derive its routing ({})", r.reason());
    let remedy = o
        .remedy
        .map(|(m, t)| format!("To use {i}, {}. ", settings(i, m, t)))
        .unwrap_or_default();
    let field = cfg.routing.fwmark_mask.mask();
    let detail = match r {
        Refusal::AutomaticMode { .. } => format!(
            "{remedy}Why: the VPN's tool installed its own routing rules for {i} (the automatic mode of wg-quick, Table = auto, or of NetworkManager), which bypass PolyWAN's rules."
        ),
        Refusal::ZeroMark => format!(
            "{remedy}Why: {i} has no firewall mark, so PolyWAN cannot keep the VPN's own encrypted traffic on the lines."
        ),
        Refusal::MarkInField { mark } => format!(
            "{remedy}Why: {i}'s firewall mark {mark:#x} uses bits that PolyWAN reserves (fwmark_mask = {field:#010x})."
        ),
        Refusal::NoTable => format!(
            "{remedy}Why: no routing table of its own holds {i}'s routes, so PolyWAN has no table to send traffic into the VPN with."
        ),
        Refusal::SeveralTables(t) => format!(
            "{remedy}Why: several tables ({}) hold routes through {i}; PolyWAN needs exactly one.",
            crate::detect::list(t)
        ),
        Refusal::SharedTable { table, other } => format!(
            "{remedy}Why: table {table}, which holds {i}'s routes, also routes through {other}, so its traffic would not stay inside the VPN."
        ),
        Refusal::NexthopObjects { table } => format!(
            "{remedy}Why: table {table} holds routes through nexthop objects, whose interface PolyWAN cannot establish."
        ),
        Refusal::RejectDefault { table, family, route } => format!(
            "Remove the route {route} from table {table} ({family}; for wg-quick, the PostUp line that adds it), and to keep traffic from leaving outside the VPN set overlay_kill_switch = true in [routing] instead: it gives the same protection without blocking policies and the replies of the router's services. Why: a lookup that selects that route ends there, before PolyWAN's pinned connections, source rules and policies, so the whole router would stop working whenever the tunnel's own default route is gone."
        ),
        Refusal::TailscaleMask { mask } if *mask == field => format!(
            "Set fwmark_mask in [routing] to a value disjoint from 0x00ff0000, such as 0xff000000 (the default; changing it needs polywan cleanup with PolyWAN stopped). Why: Tailscale keeps its own marks in 0x00ff0000, which the PolyWAN field {field:#010x} overlaps."
        ),
        Refusal::TailscaleMask { mask } => format!(
            "Use a Tailscale version whose rules mark with the mask 0x00ff0000 (the tested versions are in the documentation). Why: tailscaled's rules on this system use the mask {mask:#010x}."
        ),
        Refusal::Ambiguous => format!(
            "Make sure only one tailscaled runs and that {i} is its interface. Why: the system holds several groups of Tailscale's routing rules or tables, so PolyWAN cannot tell which belongs to {i}."
        ),
        Refusal::Type { kind } => format!(
            "Remove the [[overlay]] block of {i}: overlays are WireGuard or Tailscale interfaces. Why: {i} is {}; other VPNs are routed through their VPN default while the kill switch is off and are blocked while it is on.",
            kind_text(kind.as_deref())
        ),
        Refusal::Unreadable => format!(
            "PolyWAN retries. Why: {i}'s WireGuard settings cannot be read through the kernel's WireGuard interface."
        ),
    };
    Some((summary, detail))
}

/// Reads the WireGuard devices of the declared overlays present, once
/// (startup, before the first pass, so that a restart's first table
/// carries their transports, CG-F2, and no overlay default of an overlay
/// that waits for an endpoint, FR-ROUTE-7; online `check-config`), with
/// their peers, and the undeclared ones' marks (FR-ROUTE-10). A declared
/// device whose complete read fails is read again without its peers, so
/// that a failure to read the peers never undoes its derivation (its peers
/// stay unknown).
pub async fn read_devices(cfg: &Resolved, system: &System) -> (Devices, track::PeerReads) {
    let mut out = Devices::new();
    let mut peers = track::PeerReads::new();
    let declared: Vec<(String, u32)> = cfg
        .overlays
        .iter()
        .filter_map(|o| {
            system
                .link_by_name(&o.interface)
                .filter(|l| l.is_wireguard())
                .map(|l| (o.interface.clone(), l.index))
        })
        .collect();
    let present = declared
        .into_iter()
        .map(|(i, x)| (i, x, true))
        .chain(track::undeclared(cfg, system).into_iter().map(|(i, x)| (i, x, false)))
        .collect::<Vec<_>>();
    if present.is_empty() {
        return (out, peers);
    }
    let mut reader = match crate::netlink::wireguard::Reader::new() {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("cannot read WireGuard devices: {e}");
            return (out, peers);
        }
    };
    use crate::netlink::wireguard::ReadError;
    for (interface, ifindex, complete) in present {
        let result = if complete {
            let (result, peers_failed) = reader.read_or_settings(ifindex).await;
            if let Some(e) = peers_failed {
                tracing::warn!(overlay = %interface, "reading the WireGuard device's peers: {e}");
            }
            result
        } else {
            reader.read(ifindex, false).await
        };
        let device = match result {
            Ok(d) => {
                if let Some(p) = &d.peers {
                    peers.insert(interface.clone(), (ifindex, track::Peers::of(p)));
                }
                Device::Read(d.header)
            }
            Err(ReadError::Absent) => Device::Unread,
            Err(e) => {
                tracing::warn!(overlay = %interface, "reading the WireGuard device: {e}");
                Device::Unreadable
            }
        };
        out.insert(interface, (ifindex, device));
    }
    (out, peers)
}

/// The overlays' checks against the observed system (FR-CFG-16,
/// FR-ROUTE-7): the refusals of startup, `reload` and `check-config` (a
/// present interface that is neither WireGuard nor Tailscale; a Tailscale
/// overlay with a PolyWAN field overlapping its byte); with `listing`
/// (startup and `check-config`), the policies that bypass a usable overlay
/// and the missing MTU; with `check_config`, the other refusals as
/// warnings.
pub fn checks(
    cfg: &Resolved,
    identification: &crate::identify::Identification,
    system: &System,
    derived: &[Overlay],
    listing: bool,
    check_config: bool,
) -> crate::checks::Findings {
    use crate::doc::{Code, Object, ObjectKind};
    let mut f = crate::checks::Findings::default();
    let field = cfg.routing.fwmark_mask.mask();
    for o in derived {
        let object = Object::new(ObjectKind::Overlay, &o.interface);
        match &o.outcome {
            Outcome::Refused(None, Refusal::Type { kind }) => f.error(
                Code::OverlayTypeUnsupported,
                object,
                format!(
                    "{i} is {}, which PolyWAN cannot use as an overlay",
                    kind_text(kind.as_deref()),
                    i = o.interface
                ),
                format!(
                    "Remove the [[overlay]] block of {i}, or name a WireGuard or Tailscale interface. Why: PolyWAN routes an overlay through WireGuard's or Tailscale's own marks and tables; other VPNs are routed through their VPN default while the kill switch is off and are blocked while it is on.",
                    i = o.interface
                ),
            ),
            Outcome::Refused(Some(Kind::Tailscale), Refusal::TailscaleMask { mask }) if *mask == field => {
                f.items.push(crate::config::Diagnostic::error(
                    Code::ConfigInvalid,
                    Object::daemon(),
                    "routing.fwmark_mask",
                    format!(
                        "routing.fwmark_mask: PolyWAN's field overlaps the marks of the Tailscale interface {}",
                        o.interface
                    ),
                    "Set fwmark_mask to a value disjoint from 0x00ff0000, such as 0xff000000 (the default). Why: Tailscale keeps its own marks in 0x00ff0000, and PolyWAN's field there would overwrite them.",
                ))
            }
            Outcome::Refused(..) if check_config => {
                if let Some((summary, detail)) = message(o, cfg) {
                    f.warning(Code::OverlayNotDerived, object, summary, detail);
                }
            }
            _ => {}
        }
    }
    if !listing {
        return f;
    }
    // FR-ROUTE-7, FR-POL-5: policies keep precedence over overlays (listed
    // whether or not the overlay waits for an endpoint).
    if let Some(usable) = derived
        .iter()
        .find(|o| Family::ALL.into_iter().any(|fam| o.covers(fam)))
    {
        let names = cfg
            .policies
            .iter()
            .map(|p| (&p.name, p.selection, p.family))
            .chain(cfg.local_policies.iter().map(|p| (&p.name, p.selection, p.family)));
        for (name, selection, family) in names {
            let lines = cfg.members(selection);
            let (lines, vpn) = (cfg.uplink_names(lines.iter()).join(", "), &usable.interface);
            f.info(
                Code::PolicyBypassesOverlay,
                Object::new(ObjectKind::Policy, name),
                format!("policy {name:?} sends its {family} connections directly through {lines}, outside the VPN {vpn}"),
                format!(
                    "Nothing to do if that is intended. To send them into the VPN, remove the policy or narrow it. Why: the VPN {vpn} is set up to carry the connections that no policy claims, but policies keep precedence over overlays, so the policy's connections leave directly through {lines}."
                ),
            );
        }
    }
    // FR-ROUTE-7: a wg-quick tunnel without MTU beside Tailscale.
    let tailscale = derived.iter().any(|o| o.outcome.kind() == Some(Kind::Tailscale));
    if tailscale {
        let mtu = cfg
            .uplinks
            .iter()
            .filter_map(|u| {
                let d = identification.device(crate::identify::Block::Uplink(u.id))?;
                system.links.get(&d.index)?.mtu
            })
            .min()
            .unwrap_or(1500)
            .saturating_sub(80);
        for o in derived.iter().filter(|o| o.is_wireguard()) {
            if wg_quick_has_mtu(&o.interface) == Some(false) {
                let i = &o.interface;
                let ipv6 = if mtu < 1280 {
                    " On these lines IPv6 cannot run inside the tunnel: the size is below IPv6's minimum of 1280."
                } else {
                    ""
                };
                f.warning(
                    Code::OverlayMtuMissing,
                    Object::new(ObjectKind::Overlay, i),
                    format!("{i} may fail to start while a Tailscale exit node is active: /etc/wireguard/{i}.conf sets no MTU"),
                    format!(
                        "WireGuard ({i}) may fail to start while a Tailscale exit node is active. To prevent it, add this line under [Interface] in /etc/wireguard/{i}.conf: MTU = {mtu}. Why: wg-quick picks its packet size from the route it sees when it starts, which then goes through Tailscale and gives a size too small for IPv6.{ipv6}"
                    ),
                );
            }
        }
    }
    f
}

/// Whether wg-quick's file of `interface` sets `MTU` under `[Interface]`;
/// `None` without a trusted file (design note 9 D11: owner, mode, no link,
/// at most 64 KiB; nothing of it is kept or printed).
fn wg_quick_has_mtu(interface: &str) -> Option<bool> {
    if interface.is_empty() || interface.contains('/') || interface.starts_with('.') {
        return None;
    }
    let path = std::path::PathBuf::from(format!("/etc/wireguard/{interface}.conf"));
    let text = crate::state::file::read_bounded(&path, 64 << 10).ok()??;
    Some(has_mtu(&String::from_utf8_lossy(&text)))
}

/// Whether an `MTU` key is set in the `[Interface]` section.
fn has_mtu(text: &str) -> bool {
    let mut interface = false;
    text.lines().map(str::trim).any(|l| {
        if l.starts_with('[') {
            interface = l.eq_ignore_ascii_case("[interface]");
            return false;
        }
        interface
            && l.split_once('=')
                .is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("mtu") && !v.trim().is_empty())
    })
}

pub mod track;

#[cfg(test)]
mod tests;
