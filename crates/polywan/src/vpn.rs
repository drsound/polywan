//! The VPN default (SPEC.md FR-ROUTE-9, design note 9 D7 as amended in
//! round 1): for each managed family, the main-table routes through a
//! VPN-type interface (§2) that the main table itself chooses, copied into
//! table T + 97 while the kill switch is off; why nothing is copied
//! otherwise; the routes the main table does not choose. Pure: the State
//! evaluates it in every pass from the view, and keeps only what it
//! published (its events).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use ipnet::IpNet;
use netlink_packet_route::route::RouteType;
use serde::Serialize;

use crate::config::Resolved;
use crate::detect::Detection;
use crate::doc::event::VpnDefaultChange;
use crate::doc::{Code, Object, ObjectKind, VpnDefaultState};
use crate::events::{EventBody, NewEvent};
use crate::identify::Identification;
use crate::model::Family;
use crate::netlink::msg::{ObservedLink, ObservedRoute, TABLE_MAIN};
use crate::plan::NextHop;
use crate::system::System;

/// A VPN-type interface that is neither an uplink (by its current name,
/// FR-CFG-12) nor a declared overlay (§2): its default routes can form a
/// VPN default.
pub fn vpn_interface(cfg: &Resolved, identification: &Identification, link: &ObservedLink) -> bool {
    link.vpn_type() && undeclared(cfg, identification, &link.name)
}

/// An interface that is neither `lo`, an uplink (by its current name) nor
/// a declared overlay: outside the kill switch's lines and overlays
/// (FR-KS-1, FR-KS-6, FR-ROUTE-10).
pub fn undeclared(cfg: &Resolved, identification: &Identification, name: &str) -> bool {
    name != "lo" && identification.uplink_named(name).is_none() && !cfg.overlays.iter().any(|o| o.interface == name)
}

/// Why nothing is copied for a family (FR-API-8's sub-reasons of
/// `vpn_default_not_copied`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotCopied {
    /// The main table's choice for `prefix` is a tie involving a VPN-type
    /// interface: the routes tied.
    Tie { prefix: String, routes: Vec<String> },
    /// The main table's choice for `prefix` is a multipath route through a
    /// VPN-type interface and the interfaces named.
    Multipath { prefix: String, interfaces: Vec<String> },
    /// The routes chosen go through several interfaces.
    SeveralInterfaces { interfaces: Vec<String> },
    /// A route through a VPN-type interface of a shape PolyWAN does not
    /// reproduce: `shape` says which.
    UnsupportedShape { route: String, shape: &'static str },
}

impl NotCopied {
    /// The sub-reason's word (FR-API-8).
    pub fn reason(&self) -> &'static str {
        match self {
            NotCopied::Tie { .. } => "tie",
            NotCopied::Multipath { .. } => "multipath",
            NotCopied::SeveralInterfaces { .. } => "several_interfaces",
            NotCopied::UnsupportedShape { .. } => "unsupported_shape",
        }
    }
}

/// A route through a VPN-type interface that the main table chooses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chosen {
    pub destination: Option<IpNet>,
    pub hop: NextHop,
    pub interface: String,
    /// The route as `ip route` writes it, for the messages.
    pub route: String,
}

/// A route through a VPN-type interface that the main table does not
/// choose for its prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unchosen {
    pub route: String,
    pub interface: String,
    /// What the main table chooses instead.
    pub winner: String,
}

/// A family's VPN default as the main table shows it, whatever the kill
/// switch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyDefault {
    pub chosen: Vec<Chosen>,
    pub refusal: Option<NotCopied>,
    /// The VPN-type interfaces of the routes a refusal concerns.
    pub refused: Vec<String>,
    pub unchosen: Vec<Unchosen>,
}

impl FamilyDefault {
    /// The interfaces of the routes chosen, in order.
    fn interfaces(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for c in &self.chosen {
            if !v.contains(&c.interface) {
                v.push(c.interface.clone());
            }
        }
        v
    }

    /// The prefixes copied, as `ip route` writes them.
    fn prefixes(&self) -> Vec<String> {
        self.chosen.iter().map(|c| prefix_text(c.destination)).collect()
    }
}

fn prefix_text(p: Option<IpNet>) -> String {
    p.map_or_else(|| "default".to_owned(), |p| p.to_string())
}

/// A route as `ip route` writes it, with its interfaces' names.
pub fn describe(system: &System, r: &ObservedRoute) -> String {
    let mut s = prefix_text(r.prefix());
    match r.kind {
        RouteType::Unicast => {}
        RouteType::BlackHole => s = format!("blackhole {s}"),
        RouteType::Unreachable => s = format!("unreachable {s}"),
        RouteType::Prohibit => s = format!("prohibit {s}"),
        _ => s = format!("{:?} {s}", r.kind).to_lowercase(),
    }
    if let Some((a, len)) = r.source_prefix {
        s += &format!(" from {a}/{len}");
    }
    if r.tos != 0 {
        s += &format!(" tos {:#x}", r.tos);
    }
    if let Some(id) = r.nexthop_id {
        s += &format!(" nhid {id}");
    }
    if r.encap {
        s += " encap";
    }
    for h in &r.nexthops {
        match h.gateway {
            // `ip route`'s form of `RTA_VIA`.
            Some(g) if crate::model::Family::of(g) != r.family => {
                s += &format!(" via {} {g}", if g.is_ipv6() { "inet6" } else { "inet" });
            }
            Some(g) => s += &format!(" via {g}"),
            None => {}
        }
        s += &format!(" dev {}", link_name(system, h.ifindex));
    }
    s + &format!(" metric {}", r.metric)
}

/// The name of the link of `ifindex`, `ifN` when the view has none.
pub(crate) fn link_name(system: &System, ifindex: u32) -> String {
    system
        .links
        .get(&ifindex)
        .map_or_else(|| format!("if{ifindex}"), |l| l.name.clone())
}

/// Whether a route can carry traffic as FR-DISC-3 counts it: a route
/// without next hops (a reject route) always, one with next hops while one
/// of them is neither `dead` nor `linkdown`.
fn live(r: &ObservedRoute) -> bool {
    r.nexthops.is_empty() || r.nexthops.iter().any(|h| !h.dead && !h.linkdown)
}

/// The routes of `f`'s default and split-default prefixes in the main table
/// (the default route or /1 for IPv4, up to /7 for IPv6) that the main
/// table can choose: not PolyWAN's, not expired, live.
pub(crate) fn main_short<'a>(
    cfg: &Resolved,
    system: &'a System,
    f: Family,
    now: Instant,
) -> impl Iterator<Item = &'a ObservedRoute> {
    let protocol = cfg.routing.route_protocol;
    system
        .routes_in(f, TABLE_MAIN)
        .filter(move |r| r.short() && r.protocol != protocol && !r.expired(now) && live(r))
}

/// The order of the main table's own choice among routes of one prefix:
/// lowest metric, then (IPv6) highest router preference; equal keys tie
/// (FR-DISC-3).
pub(crate) fn choice_key(r: &ObservedRoute) -> (u32, i16) {
    (r.metric, -i16::from(r.preference))
}

/// The VPN-type interface of a VPN-default candidate of `f` in the main
/// table (FR-ROUTE-9's candidate shapes, chosen or not, whatever the kill
/// switch), which gateway retention needs (FR-DISC-3): the first in the
/// view's order.
pub fn candidate<'a>(
    cfg: &Resolved,
    identification: &Identification,
    system: &'a System,
    f: Family,
    now: Instant,
) -> Option<&'a str> {
    main_short(cfg, system, f, now)
        .filter(|r| r.kind == RouteType::Unicast)
        .flat_map(|r| r.nexthops.iter().filter(|h| !h.dead && !h.linkdown))
        .filter_map(|h| system.links.get(&h.ifindex))
        .find(|l| vpn_interface(cfg, identification, l))
        .map(|l| l.name.as_str())
}

/// Each managed family's VPN default as the main table shows it (FR-ROUTE-9),
/// at `now` (expired routes are gone).
pub fn compute(
    cfg: &Resolved,
    identification: &Identification,
    system: &System,
    now: Instant,
) -> BTreeMap<Family, FamilyDefault> {
    let vpn_links: BTreeSet<u32> = system
        .links
        .values()
        .filter(|l| vpn_interface(cfg, identification, l))
        .map(|l| l.index)
        .collect();
    Family::ALL
        .into_iter()
        .filter(|f| cfg.manages(*f))
        .map(|f| (f, family(cfg, system, &vpn_links, f, now)))
        .collect()
}

fn family(cfg: &Resolved, system: &System, vpn_links: &BTreeSet<u32>, f: Family, now: Instant) -> FamilyDefault {
    let mut out = FamilyDefault::default();
    // A unicast route through a VPN-type interface: other types take part
    // in the main table's choice, never as candidates (PK9-R9).
    let vpn =
        |r: &ObservedRoute| r.kind == RouteType::Unicast && r.nexthops.iter().any(|h| vpn_links.contains(&h.ifindex));
    let name = |i: u32| link_name(system, i);
    let mut refusal = None;
    // A refusal: the first one is reported, every one names its VPN-type
    // interfaces.
    let mut refuse = |r: &ObservedRoute, why: NotCopied, out: &mut FamilyDefault| {
        for h in r.nexthops.iter().filter(|h| vpn_links.contains(&h.ifindex)) {
            let n = name(h.ifindex);
            if !out.refused.contains(&n) {
                out.refused.push(n);
            }
        }
        refusal.get_or_insert(why);
    };
    let routes: Vec<&ObservedRoute> = main_short(cfg, system, f, now).collect();
    // A source prefix or a TOS restricts the route to some traffic, where
    // it wins whatever the other routes' metrics.
    for r in routes.iter().filter(|r| vpn(r)) {
        let shape = if r.source_prefix.is_some() {
            "a source prefix"
        } else if r.tos != 0 {
            "a TOS"
        } else {
            continue;
        };
        let why = NotCopied::UnsupportedShape {
            route: describe(system, r),
            shape,
        };
        refuse(r, why, &mut out);
    }
    let mut by_prefix: BTreeMap<Option<IpNet>, Vec<&ObservedRoute>> = BTreeMap::new();
    for r in routes.iter().filter(|r| r.source_prefix.is_none() && r.tos == 0) {
        by_prefix.entry(r.prefix()).or_default().push(r);
    }
    for (prefix, rs) in &by_prefix {
        if !rs.iter().any(|r| vpn(r)) {
            continue;
        }
        let best = rs.iter().map(|r| choice_key(r)).min().expect("not empty");
        let winners: Vec<&ObservedRoute> = rs.iter().copied().filter(|r| choice_key(r) == best).collect();
        let winner_text = if let [w] = winners.as_slice() {
            describe(system, w)
        } else {
            format!(
                "a tie between {}",
                winners
                    .iter()
                    .map(|w| describe(system, w))
                    .collect::<Vec<_>>()
                    .join(" and ")
            )
        };
        for r in rs.iter().filter(|r| vpn(r) && choice_key(r) != best) {
            let h = r
                .nexthops
                .iter()
                .find(|h| vpn_links.contains(&h.ifindex))
                .expect("VPN-type");
            out.unchosen.push(Unchosen {
                route: describe(system, r),
                interface: name(h.ifindex),
                winner: winner_text.clone(),
            });
        }
        match winners.as_slice() {
            [w] if vpn(w) && w.nexthops.len() > 1 => {
                let why = NotCopied::Multipath {
                    prefix: prefix_text(*prefix),
                    interfaces: w.nexthops.iter().map(|h| name(h.ifindex)).collect(),
                };
                refuse(w, why, &mut out);
            }
            [w] if vpn(w) && w.nexthop_id.is_some() => {
                let why = NotCopied::UnsupportedShape {
                    route: describe(system, w),
                    shape: "a nexthop object",
                };
                refuse(w, why, &mut out);
            }
            // A gateway of the other family (`RTA_VIA`, Fable PK12-F5).
            [w] if vpn(w) && w.translated() => {
                let why = NotCopied::UnsupportedShape {
                    route: describe(system, w),
                    shape: "a gateway of the other family",
                };
                refuse(w, why, &mut out);
            }
            // A lightweight tunnel encapsulation, which the copy would
            // leave out.
            [w] if vpn(w) && w.encap => {
                let why = NotCopied::UnsupportedShape {
                    route: describe(system, w),
                    shape: "an encapsulation",
                };
                refuse(w, why, &mut out);
            }
            [w] if vpn(w) => {
                let h = w.nexthops[0];
                out.chosen.push(Chosen {
                    destination: *prefix,
                    hop: NextHop {
                        ifindex: h.ifindex,
                        gateway: h.gateway,
                        onlink: h.onlink,
                        weight: 1,
                    },
                    interface: name(h.ifindex),
                    route: describe(system, w),
                });
            }
            [_] => {}
            ws if ws.iter().any(|w| vpn(w)) => {
                let why = NotCopied::Tie {
                    prefix: prefix_text(*prefix),
                    routes: ws.iter().map(|w| describe(system, w)).collect(),
                };
                for w in ws {
                    refuse(w, why.clone(), &mut out);
                }
            }
            // A tie between other routes (the uplinks' defaults) is not
            // reported and changes nothing.
            _ => {}
        }
    }
    let interfaces = out.interfaces();
    if refusal.is_none() && interfaces.len() > 1 {
        refusal = Some(NotCopied::SeveralInterfaces { interfaces });
    }
    out.refusal = refusal;
    out
}

/// FR-API-6's `vpn_default` of a family, and what `vpn_default_changed`
/// reports (FR-EV-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Published {
    pub state: VpnDefaultState,
    /// While `in_use`: the interface and the prefixes copied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub prefixes: crate::doc::BoundedList<String, { crate::status::bound::PREFIXES }>,
    /// While `not_used`: the codes of the findings that say why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Code>,
}

/// What the State takes from a family's VPN default in a pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The copies for table T + 97 (`plan::Input::vpn_default`).
    pub copies: Vec<(Option<IpNet>, NextHop)>,
    pub published: Published,
    pub detections: Vec<Detection>,
}

/// The outcome of a family's VPN default with the kill switch `kill_switch`.
pub fn outcome(system: &System, f: Family, d: &FamilyDefault, kill_switch: bool) -> Outcome {
    let mut detections = Vec::new();
    let fam = f.title();
    let interfaces = d.interfaces();
    // The interfaces chosen, or those a refusal concerns.
    let who = if interfaces.is_empty() {
        d.refused.join(" and ")
    } else {
        interfaces.join(" and ")
    };
    for u in &d.unchosen {
        let i = &u.interface;
        detections.push(Detection {
            code: Code::VpnDefaultNotChosen,
            object: route_object(f, &u.route),
            summary: format!("{i}'s {fam} route {} is not used: the main table prefers {}", u.route, u.winner),
            detail: format!(
                "To send the connections that no policy claims through {i}, give its route a lower metric than {} in the VPN's settings. Why: PolyWAN follows a VPN's default route only when the main table itself chooses it, so that it follows the main table's own choice for each prefix; the main table chooses {} over {i}'s route {}.",
                u.winner, u.winner, u.route
            ),
        });
    }
    let used = !kill_switch && d.refusal.is_none() && !d.chosen.is_empty();
    if kill_switch && (!d.chosen.is_empty() || d.refusal.is_some()) {
        let route = if interfaces.len() > 1 {
            "default routes are"
        } else {
            "default route is"
        };
        detections.push(Detection {
            code: Code::VpnDefaultBlocked,
            object: Object::family(f),
            summary: format!("{who}'s {fam} {route} not used: the kill switch is on"),
            detail: format!(
                "{who}'s {fam} {route} not used: the kill switch is on and {who}'s VPN cannot reach its server; declare a WireGuard VPN as an [[overlay]] or turn the kill switch off."
            ),
        });
    } else if let Some(r) = &d.refusal {
        let lost = "so new connections that no policy or overlay claims go through your lines without the VPN";
        let detail = match r {
            NotCopied::Tie { prefix, routes } => format!(
                "Give the VPN's route for {prefix} a metric different from the other routes' in the VPN's settings. Why: the main table holds several routes for {prefix} with the same metric{}: {}; which one the kernel uses cannot be reproduced, {lost}.",
                if f == Family::V6 { " and preference" } else { "" },
                routes.join(", ")
            ),
            NotCopied::Multipath { prefix, interfaces } => format!(
                "Configure the VPN's route for {prefix} with one next hop. Why: the main table's route for {prefix} is a multipath route through {}, which PolyWAN does not copy, {lost}.",
                interfaces.join(" and ")
            ),
            NotCopied::SeveralInterfaces { interfaces } => format!(
                "Keep the default routes of one VPN only. Why: the main table chooses routes through {} for {}; PolyWAN copies a VPN default only when it goes through one interface, {lost}.",
                interfaces.join(" and "),
                d.prefixes().join(", ")
            ),
            NotCopied::UnsupportedShape { route, shape } => format!(
                "Configure the VPN to install its route {route} without {shape}. Why: PolyWAN does not reproduce a route with {shape}, so it copies none of the VPN's routes, {lost}."
            ),
        };
        detections.push(Detection {
            code: Code::VpnDefaultNotCopied,
            object: Object::family(f),
            summary: format!(
                "{fam}: {who}'s VPN default is not used, PolyWAN cannot copy it ({})",
                r.reason()
            ),
            detail,
        });
    }
    let prefixes = d.prefixes();
    if used {
        let link = system.link_by_name(&who);
        let ppp = link.is_some_and(|l| l.ppp);
        let what = if ppp {
            format!("{who}, a dial-up line or PPP-based VPN not declared as a line,")
        } else {
            format!("{who}'s VPN")
        };
        let hint = if ppp {
            format!(" If {who} is a dial-up or PPPoE line rather than a VPN, declare it as an [[uplink]] instead.")
        } else {
            String::new()
        };
        detections.push(Detection {
            code: Code::VpnDefaultInUse,
            object: Object::family(f),
            summary: format!(
                "{fam}: the connections that no policy or overlay claims go through {what} ({})",
                prefixes.join(", ")
            ),
            detail: format!(
                "Nothing to do if this is intended; to make sure no traffic leaves outside a VPN when it fails, use a WireGuard or Tailscale VPN declared as an [[overlay]] with overlay_kill_switch = true.{hint} Why: PolyWAN follows the main table's {fam} routes through {who} ({}) for the new connections that no policy or overlay claims; policies and rules placed before PolyWAN's keep precedence, and PolyWAN does not protect against the VPN failing: when {who}'s route goes, those connections leave through your lines without the VPN.",
                prefixes.join(", ")
            ),
        });
        // A route without a gateway through an interface without a global
        // address of the family borrows a line's source address.
        let own = link.is_some_and(|l| {
            system
                .addresses
                .values()
                .any(|a| a.index == l.index && a.family == f && a.global())
        });
        if !own {
            for c in d.chosen.iter().filter(|c| c.hop.gateway.is_none()) {
                detections.push(Detection {
                    code: Code::BorrowedSourceAddress,
                    object: route_object(f, &c.route),
                    summary: format!(
                        "{who} has no {fam} address of its own: connections through its route {} take a line's address",
                        prefix_text(c.destination)
                    ),
                    detail: format!(
                        "Give {who} an {fam} address in the VPN's settings. Why: {who}'s route {} has no gateway and {who} has no global {fam} address, so connections through it use the source address of one of your lines, and the kernel's own replies for them (TCP resets, ICMP errors) leave through that line, outside the VPN.",
                        c.route
                    ),
                });
            }
        }
    }
    let mut findings: Vec<Code> = detections
        .iter()
        .map(|d| d.code)
        .filter(|c| {
            matches!(
                c,
                Code::VpnDefaultNotChosen | Code::VpnDefaultNotCopied | Code::VpnDefaultBlocked
            )
        })
        .collect();
    findings.dedup();
    let state = match (used, findings.is_empty()) {
        (true, _) => VpnDefaultState::InUse,
        (false, true) => VpnDefaultState::None,
        (false, false) => VpnDefaultState::NotUsed,
    };
    let published = Published {
        state,
        interface: used.then_some(who),
        prefixes: if used { prefixes } else { Vec::new() }.into_iter().collect(),
        findings,
    };
    Outcome {
        copies: if used {
            d.chosen.iter().map(|c| (c.destination, c.hop)).collect()
        } else {
            Vec::new()
        },
        published,
        detections,
    }
}

/// A route's object: its family and the route as `ip route` writes it.
pub(crate) fn route_object(f: Family, route: &str) -> Object {
    Object {
        family: Some(f),
        ..Object::new(ObjectKind::Route, &format!("{} {route}", f.key()))
    }
}

/// The VPN default as the State tracks it across passes: each managed
/// family's outcome of the last pass, for `vpn_default_changed`.
#[derive(Debug, Default)]
pub struct Tracker {
    last: BTreeMap<Family, Outcome>,
}

impl Tracker {
    /// Takes a pass's evaluation; returns the events of what changed.
    pub fn observe(
        &mut self,
        cfg: &Resolved,
        identification: &Identification,
        system: &System,
        now: Instant,
    ) -> Vec<NewEvent> {
        let kill_switch = cfg.routing.overlay_kill_switch;
        let mut events = Vec::new();
        let mut last = BTreeMap::new();
        // FR-EV-1, FR-API-7: the findings whose lifecycle this event is,
        // each by its code and object (one `vpn_default_not_chosen` per
        // route), with its substance: a material change (a tie that
        // becomes a multipath route) is reported, also under one code.
        let findings = |ds: &[Detection]| -> crate::events::Substances {
            ds.iter()
                .filter(|d| d.code.meta().lifecycle == Some(crate::doc::EventType::VpnDefaultChanged))
                .filter_map(|d| {
                    let severity = *d.code.meta().runtime.first()?;
                    Some(((d.code, d.object.clone()), (severity, d.substance())))
                })
                .collect()
        };
        for (f, d) in compute(cfg, identification, system, now) {
            let o = outcome(system, f, &d, kill_switch);
            let old = self.last.get(&f);
            // FR-EV-1, FR-API-7: the findings whose lifecycle this event is,
            // each by its code and object (one `vpn_default_not_chosen` per
            // route), with its substance: a material change (a tie that
            // becomes a multipath route) is reported, also under one code.
            let before = old.map(|o| findings(&o.detections)).unwrap_or_default();
            let active = findings(&o.detections);
            if old.map(|o| &o.published) != Some(&o.published) || before != active {
                let mut e = NewEvent::new(
                    EventBody::VpnDefaultChanged {
                        old: old.map(|o| o.published.state),
                        new: Some(o.published.state),
                        vpn_default: VpnDefaultChange {
                            old: old.map(|o| o.published.clone()),
                            new: Some(o.published.clone()),
                        },
                    },
                    event_message(f, &o.published),
                )
                .object(Object::family(f));
                e.findings = crate::events::finding_changes(&before, &active);
                events.push(e);
            }
            last.insert(f, o);
        }
        // A family no longer managed ends what it had, its findings
        // included (FR-EV-1).
        for (f, old) in &self.last {
            let ended = findings(&old.detections);
            if !last.contains_key(f) && (old.published.state != VpnDefaultState::None || !ended.is_empty()) {
                let mut e = NewEvent::new(
                    EventBody::VpnDefaultChanged {
                        old: Some(old.published.state),
                        new: None,
                        vpn_default: VpnDefaultChange {
                            old: Some(old.published.clone()),
                            new: None,
                        },
                    },
                    format!("{} VPN default: no longer managed", f.title()),
                )
                .object(Object::family(*f));
                e.findings = crate::events::finding_changes(&ended, &crate::events::Substances::new());
                events.push(e);
            }
        }
        self.last = last;
        events
    }

    /// What each managed family published.
    pub fn published(&self) -> impl Iterator<Item = (Family, &Published)> {
        self.last.iter().map(|(f, o)| (*f, &o.published))
    }

    /// Whether some family's VPN default is in use.
    pub fn in_use(&self) -> bool {
        self.last.values().any(|o| o.published.state == VpnDefaultState::InUse)
    }

    /// The copies for table T + 97 (`plan::Input::vpn_default`).
    pub fn copies(&self) -> BTreeMap<Family, Vec<(Option<IpNet>, NextHop)>> {
        self.last
            .iter()
            .filter(|(_, o)| !o.copies.is_empty())
            .map(|(f, o)| (*f, o.copies.clone()))
            .collect()
    }

    /// The findings of the last pass.
    pub fn detections(&self) -> impl Iterator<Item = &Detection> {
        self.last.values().flat_map(|o| &o.detections)
    }
}

/// `vpn_default_changed`'s message.
fn event_message(f: Family, p: &Published) -> String {
    let fam = f.title();
    match p.state {
        VpnDefaultState::InUse => format!(
            "{fam} VPN default in use through {} ({})",
            p.interface.as_deref().unwrap_or_default(),
            p.prefixes.entries().join(", ")
        ),
        VpnDefaultState::None => format!("{fam} VPN default: none"),
        VpnDefaultState::NotUsed => format!(
            "{fam} VPN default not used ({})",
            p.findings.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", ")
        ),
    }
}

#[cfg(test)]
mod tests;
