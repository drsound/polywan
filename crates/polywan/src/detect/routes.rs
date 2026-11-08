//! FR-ROUTE-10's detections over the observed rules and routes (design
//! note 9 D8): other software's lookup rules after PolyWAN's final guard,
//! main-table default and short routes PolyWAN's rules never use, an
//! undeclared WireGuard device marking inside the PolyWAN field. Pure:
//! startup, online `check-config` and every pass evaluate them; they never
//! delete nor adopt what they report.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use netlink_packet_route::route::RouteType;
use netlink_packet_route::rule::{RuleAction, RuleAttribute};

use super::Detection;
use crate::config::Resolved;
use crate::doc::{Code, Object, ObjectKind};
use crate::identify::Identification;
use crate::model::Family;
use crate::netlink::msg::{ObservedRoute, ObservedRule, TABLE_MAIN};
use crate::overlay::{Device, Devices, Free, Kind, Outcome, Overlay, Refusal, TAILSCALE_MASK, settings};
use crate::plan::{Action, Layout, Selector};
use crate::system::System;
use crate::vpn::{choice_key, describe, link_name, main_short, route_object};

/// The kernel's `default` table.
const TABLE_DEFAULT: u32 = 253;

/// The table a rule looks up, whatever its selectors.
fn lookup_table(r: &ObservedRule) -> Option<u32> {
    match &r.shape {
        Some((_, Action::Lookup(t) | Action::LookupSuppress { table: t, .. })) => Some(*t),
        Some(_) => None,
        None if r.message.header.action == RuleAction::ToTable => r
            .message
            .attributes
            .iter()
            .find_map(|a| match a {
                RuleAttribute::Table(t) => Some(*t),
                _ => None,
            })
            .or(Some(u32::from(r.message.header.table)))
            .filter(|t| *t != 0),
        None => None,
    }
}

fn rule_object(r: &ObservedRule) -> Object {
    Object::new(ObjectKind::Rule, &format!("{} priority {}", r.family, r.priority))
}

/// The detections over the observed rules and routes besides FR-ROUTE-6's
/// range checks: [`after_guard`], [`unused_routes`], [`wireguard_marks`].
pub fn observed(
    cfg: &Resolved,
    identification: &Identification,
    system: &System,
    devices: &Devices,
    overlays: &[Overlay],
    now: Instant,
) -> Vec<Detection> {
    let mut v = after_guard(cfg, system, devices, overlays);
    v.extend(before_tail(cfg, identification, system, now));
    v.extend(unused_routes(cfg, identification, system, now));
    v.extend(wireguard_marks(cfg, system, devices));
    v
}

/// The kernel's own rules: `32766: lookup main`, `32767: lookup default`.
fn kernel_rule(r: &ObservedRule) -> bool {
    matches!(
        (r.priority, &r.shape),
        (32766, Some((s, Action::Lookup(TABLE_MAIN)))) | (32767, Some((s, Action::Lookup(TABLE_DEFAULT))))
            if *s == Selector::default()
    )
}

/// An automatic mode's inverted rule, `not fwmark V/M lookup T`: (V, M, T).
fn inverted(r: &ObservedRule) -> Option<(u32, u32, u32)> {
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
fn suppress_all(r: &ObservedRule) -> Option<u32> {
    match &r.shape {
        Some((s, Action::LookupSuppress { table, prefixlen: 0 })) if *s == Selector::default() => Some(*table),
        _ => None,
    }
}

/// tailscaled's bypass rules, `fwmark V/0x00ff0000 lookup main` or
/// `lookup default`: V.
fn tailscale_bypass(r: &ObservedRule) -> Option<u32> {
    match &r.shape {
        Some((s, Action::Lookup(TABLE_MAIN | TABLE_DEFAULT))) => match s.fwmark {
            Some((v, TAILSCALE_MASK)) if v != 0 && *s == Selector::mark(v, TAILSCALE_MASK) => Some(v),
            _ => None,
        },
        _ => None,
    }
}

/// Lookup rules of other software after PolyWAN's final guard
/// (`foreign_rule_after_guard`), in the managed families, and, with the
/// kill switch on, after the unmanaged-family tail's guard in the others
/// (FR-KS-6). Not reported
/// (PK9-R10), each rule identified by its whole shape and family: the
/// kernel's rules at their priorities; the rules of a declared overlay's
/// tool: tailscaled's (its bypass mark's lookups of `main` and `default`,
/// the unconditional lookup of its table) while its overlay is derived, and
/// a declared WireGuard overlay's automatic mode, which
/// `overlay_not_derived` reports with this code as related (the inverted
/// rule of its device's mark looking up a table with its routes, and the
/// family's `suppress_prefixlength 0` lookup of `main` or of that table).
/// An undeclared tool's group is one finding, on its inverted rule (an
/// automatic mode, naming the device with FR-ROUTE-7's settings) or on the
/// lookup of its table (tailscaled's); `overlays` gives the remedies the
/// overlays already propose, so that the pairs differ.
pub fn after_guard(cfg: &Resolved, system: &System, devices: &Devices, overlays: &[Overlay]) -> Vec<Detection> {
    let layout = Layout::of(cfg);
    // The family's last PolyWAN rule, and the priority below which a rule
    // precedes PolyWAN's.
    let guard_of = |f: Family| {
        if cfg.manages(f) {
            Some((*layout.priorities().end(), layout.priority_base))
        } else if cfg.has_tail(f) {
            Some((*Layout::TAIL.end(), *Layout::TAIL.start()))
        } else {
            None
        }
    };
    let protocol = cfg.routing.route_protocol;
    // The interfaces a table's routes of a family go through, read once
    // and only for the rules concerned: another table may hold a full
    // routing table.
    let mut through: BTreeMap<(Family, u32), BTreeSet<u32>> = BTreeMap::new();
    let mut through_of = |f: Family, table: u32| -> BTreeSet<u32> {
        through
            .entry((f, table))
            .or_insert_with(|| {
                system
                    .routes_in(f, table)
                    .flat_map(|r| r.nexthops.iter().map(|h| h.ifindex))
                    .collect()
            })
            .clone()
    };
    let derived_tailscale: Vec<(u32, u32)> = overlays
        .iter()
        .filter_map(|o| match o.outcome {
            Outcome::Derived(Kind::Tailscale, d) => Some((d.transport.0, d.table)),
            _ => None,
        })
        .collect();
    // Declared WireGuard overlays in automatic mode: their link and mark.
    let automatic: Vec<(u32, u32)> = overlays
        .iter()
        .filter(|o| matches!(o.outcome, Outcome::Refused(_, Refusal::AutomaticMode { .. })))
        .filter_map(|o| match devices.get(&o.interface) {
            Some((i, Device::Read(h))) if o.ifindex == Some(*i) => Some((*i, h.fwmark)),
            _ => None,
        })
        .collect();
    let bypass_values: BTreeSet<(Family, u32)> = system
        .rules
        .iter()
        .filter_map(|q| Some((q.family, tailscale_bypass(q)?)))
        .collect();
    // Each foreign lookup rule after its family's guard, with that guard
    // and the priority below which it would precede PolyWAN's rules.
    let after: Vec<(&ObservedRule, u32, u32)> = system
        .rules
        .iter()
        .filter(|r| !r.l3mdev && !kernel_rule(r) && !crate::reconcile::is_own_rule(r, layout, protocol))
        .filter_map(|r| {
            let (guard, before) = guard_of(r.family)?;
            (r.priority > guard).then_some((r, guard, before))
        })
        .collect();
    // The groups' tables per family: an automatic mode's (declared or
    // not) and tailscaled's; their companion rules belong to them.
    let mut automatic_tables: BTreeSet<(Family, u32)> = BTreeSet::new();
    let mut tailscale_found: BTreeSet<(Family, u32)> = BTreeSet::new();
    let mut free: Option<Free<'_>> = None;
    let mut proposals: BTreeMap<String, Option<(u32, u32)>> = BTreeMap::new();
    let mut found: Vec<(&ObservedRule, String, String)> = Vec::new();
    for &(r, guard, before) in &after {
        let Some(table) = lookup_table(r) else {
            continue;
        };
        let f = r.family;
        // A derived Tailscale overlay's own rules.
        if derived_tailscale.iter().any(|(v, t)| {
            tailscale_bypass(r) == Some(*v)
                || (r
                    .shape
                    .as_ref()
                    .is_some_and(|(s, a)| *s == Selector::default() && *a == Action::Lookup(*t)))
        }) {
            continue;
        }
        let links = through_of(f, table);
        if let Some((v, m, t)) = inverted(r) {
            // A declared overlay's automatic mode.
            if automatic.iter().any(|(i, mark)| mark & m == v && links.contains(i)) {
                automatic_tables.insert((f, t));
                continue;
            }
        }
        let p = r.priority;
        let why = format!(
            "the rule at priority {p} looks up table {table}, but PolyWAN's rules end at priority {guard} with a rule that stops every lookup, so the rule never sees the traffic PolyWAN routes"
        );
        let link_of = |pred: &dyn Fn(&crate::netlink::msg::ObservedLink) -> bool| {
            links.iter().filter_map(|i| system.links.get(i)).find(|l| pred(l))
        };
        let (tool, detail) = if let (Some(l), Some(_)) = (link_of(&|l| l.is_wireguard()), inverted(r)) {
            let i = &l.name;
            automatic_tables.insert((f, table));
            let pair = *proposals.entry(i.clone()).or_insert_with(|| {
                let fr = free.get_or_insert_with(|| {
                    let mut fr = Free::new(cfg, system, devices);
                    overlays.iter().filter_map(|o| o.remedy).for_each(|p| fr.reserve(p));
                    fr
                });
                fr.take()
            });
            let remedy = pair.map_or_else(
                || format!("To route through {i} with PolyWAN, declare it as an [[overlay]] and give it its own table and a firewall mark outside PolyWAN's bits"),
                |(m, t)| format!("To route through {i} with PolyWAN, declare it as an [[overlay]] and, {}", settings(i, m, t)),
            );
            (
                format!("{i}'s automatic mode"),
                format!(
                    "{remedy}; to route without it, remove the rule. Why: {why}; it is the automatic mode of wg-quick (Table = auto) or of NetworkManager for {i}."
                ),
            )
        } else if let Some(l) = link_of(&|l| l.kind.as_deref() == Some("tun"))
            .filter(|_| bypass_values.iter().any(|(bf, _)| *bf == f))
            .filter(|_| r.shape.as_ref().is_some_and(|(s, _)| *s == Selector::default()))
        {
            let i = &l.name;
            tailscale_found.insert((f, table));
            (
                format!("Tailscale's rule for {i}"),
                format!(
                    "To route through Tailscale with PolyWAN, declare it as an [[overlay]] (interface = \"{i}\"). Why: {why}; it is tailscaled's rule for {i}."
                ),
            )
        } else {
            (
                format!("table {table}"),
                format!(
                    "Remove the rule, or give it a priority below {before} if its traffic must bypass PolyWAN (which then warns that its rules do not cover that traffic). Why: {why}."
                ),
            )
        };
        found.push((r, tool, detail));
    }
    found
        .into_iter()
        .filter(|(r, _, _)| {
            // An automatic mode's suppress rule (of main or of its table),
            // and tailscaled's bypass rules beside its table's rule, belong
            // to their group.
            let f = r.family;
            let automatic_companion = suppress_all(r).is_some_and(|t| {
                automatic_tables
                    .iter()
                    .any(|(af, at)| *af == f && (t == TABLE_MAIN || t == *at))
            });
            let tailscale_companion = tailscale_bypass(r).is_some() && tailscale_found.iter().any(|(tf, _)| *tf == f);
            !automatic_companion && !tailscale_companion
        })
        .map(|(r, tool, detail)| Detection {
            code: Code::ForeignRuleAfterGuard,
            object: rule_object(r),
            summary: format!(
                "{}: the rule at priority {} comes after PolyWAN's rules and is never reached ({tool})",
                r.family.title(),
                r.priority
            ),
            detail,
        })
        .collect()
}

/// FR-KS-6: in a family with the unmanaged-family tail, each foreign rule
/// before it that applies to every lookup (or every router-originated one)
/// and looks up a table holding a default-like route of the family that it
/// does not suppress, through an interface that is neither an uplink nor
/// a declared overlay (`foreign_rule_before_range`): that family leaves
/// there outside the VPN. Rules restricted to a source, a mark or another
/// selector (a tool's own transport) are not reported.
pub fn before_tail(cfg: &Resolved, identification: &Identification, system: &System, now: Instant) -> Vec<Detection> {
    let layout = Layout::of(cfg);
    let protocol = cfg.routing.route_protocol;
    let mut out = Vec::new();
    for r in system.rules.iter().filter(|r| {
        cfg.has_tail(r.family)
            && r.priority > 0
            && r.priority < *Layout::TAIL.start()
            && !r.l3mdev
            && !crate::reconcile::is_own_rule(r, layout, protocol)
    }) {
        let Some((s, action)) = &r.shape else { continue };
        if *s != Selector::default() && *s != Selector::local() {
            continue;
        }
        let (table, suppress) = match *action {
            Action::Lookup(t) => (t, None),
            Action::LookupSuppress { table, prefixlen } => (table, Some(prefixlen)),
            _ => continue,
        };
        let through = system
            .routes_in(r.family, table)
            .filter(|route| {
                route.kind == RouteType::Unicast
                    && route.short()
                    && !route.expired(now)
                    && suppress.is_none_or(|p| route.prefix().is_some_and(|n| n.prefix_len() > p))
            })
            .flat_map(|route| route.nexthops.iter().filter(|h| !h.dead && !h.linkdown))
            .find_map(|h| {
                system
                    .links
                    .get(&h.ifindex)
                    .filter(|l| crate::vpn::undeclared(cfg, identification, &l.name))
            });
        let Some(l) = through else { continue };
        let (fam, i, p) = (r.family.title(), &l.name, r.priority);
        let table = if table == TABLE_MAIN {
            "main".to_owned()
        } else {
            table.to_string()
        };
        out.push(Detection {
            code: Code::ForeignRuleBeforeRange,
            object: rule_object(r),
            summary: format!("{fam}: the rule at priority {p} sends traffic out through {i} before the kill switch's rules"),
            detail: format!(
                "If {i} is a WireGuard or Tailscale VPN, declare it as an [[overlay]]; otherwise remove the rule. Why: no line has {fam} enabled, so the kill switch stops the {fam} traffic that would follow a default route through an interface that is neither a line nor a declared VPN, but the rule at priority {p} (table {table}) comes before its rules at priorities 32500 to 32503 and sends {fam} traffic out through {i}, outside the VPN."
            ),
        });
    }
    out
}

/// Main-table routes PolyWAN's rules never use (INV-1): a default route
/// the main table chooses through an interface that is neither an uplink,
/// a VPN-type interface nor a declared overlay (`unused_default_route`),
/// and other routes of `/1` or shorter (`/7` for IPv6) through such
/// interfaces or through uplinks (`unused_short_route`).
pub fn unused_routes(cfg: &Resolved, identification: &Identification, system: &System, now: Instant) -> Vec<Detection> {
    let uplink = |i: u32| {
        system
            .links
            .get(&i)
            .is_some_and(|l| identification.uplink_named(&l.name).is_some())
    };
    // Neither an uplink, VPN-type nor a declared overlay, nor `lo`.
    let other = |i: u32| {
        system
            .links
            .get(&i)
            .is_some_and(|l| !l.vpn_type() && crate::vpn::undeclared(cfg, identification, &l.name))
    };
    let name = |i: u32| link_name(system, i);
    let mut out = Vec::new();
    for f in Family::ALL.into_iter().filter(|f| cfg.manages(*f)) {
        let fam = f.title();
        let short = if f == Family::V4 { "/1" } else { "/7" };
        let routes: Vec<&ObservedRoute> = main_short(cfg, system, f, now).collect();
        // The main table's choice of default route, among those without a
        // source prefix or a TOS.
        let defaults: Vec<&ObservedRoute> = routes
            .iter()
            .copied()
            .filter(|r| r.is_default() && r.source_prefix.is_none() && r.tos == 0)
            .collect();
        if let Some(best) = defaults.iter().map(|r| choice_key(r)).min() {
            for r in defaults
                .iter()
                .filter(|r| choice_key(r) == best && r.kind == RouteType::Unicast)
            {
                let Some(h) = r.nexthops.iter().find(|h| other(h.ifindex)) else {
                    continue;
                };
                let (i, route) = (name(h.ifindex), describe(system, r));
                out.push(Detection {
                    code: Code::UnusedDefaultRoute,
                    object: route_object(f, &route),
                    summary: format!("{fam}: the main table's default route through {i} is not used"),
                    detail: format!(
                        "To route through {i}, declare it as an [[uplink]]; otherwise remove the route. Why: {i} is neither a line nor a VPN, and PolyWAN's rules skip the main table's default route ({route}): new connections are balanced over your lines instead."
                    ),
                });
            }
        }
        for r in routes
            .iter()
            .filter(|r| !r.is_default() && r.kind == RouteType::Unicast)
        {
            let Some(h) = r.nexthops.iter().find(|h| other(h.ifindex) || uplink(h.ifindex)) else {
                continue;
            };
            let (i, route) = (name(h.ifindex), describe(system, r));
            let declare = if uplink(h.ifindex) {
                String::new()
            } else {
                format!(", or declare {i} as an [[uplink]] to route through it")
            };
            let p = r.prefix().map(|p| p.to_string()).unwrap_or_default();
            out.push(Detection {
                code: Code::UnusedShortRoute,
                object: route_object(f, &route),
                summary: format!("{fam}: the main table's route {p} through {i} is not used"),
                detail: format!(
                    "Remove the route if it is not needed{declare}; a route that must take precedence over PolyWAN needs a prefix longer than {short}. Why: PolyWAN's rules skip the main table's routes of {short} or shorter so that its balancing, policies and VPNs decide, so traffic to {p} does not follow {route}."
                ),
            });
        }
    }
    out
}

/// An undeclared WireGuard device whose firewall mark has bits of the
/// PolyWAN field (`wireguard_mark_in_field`), from the reads of `devices`
/// (by interface: the index read and what was read).
pub fn wireguard_marks(cfg: &Resolved, system: &System, devices: &Devices) -> Vec<Detection> {
    let field = cfg.routing.fwmark_mask.mask();
    let mut out = Vec::new();
    for l in system.links.values().filter(|l| l.is_wireguard()) {
        if cfg.overlays.iter().any(|o| o.interface == l.name) {
            continue;
        }
        let Some((at, Device::Read(h))) = devices.get(&l.name) else {
            continue;
        };
        if *at != l.index || h.fwmark & field == 0 {
            continue;
        }
        let (i, mark) = (&l.name, h.fwmark);
        out.push(Detection {
            code: Code::WireguardMarkInField,
            object: Object::new(ObjectKind::Interface, i),
            summary: format!("{i}'s firewall mark {mark:#x} uses PolyWAN's bits"),
            detail: format!(
                "Give {i} a firewall mark outside {field:#010x} (wg-quick: FwMark under [Interface]; NetworkManager: wireguard.fwmark), or move PolyWAN's bits with fwmark_mask. Why: {i} marks its own encrypted packets with {mark:#x}, and PolyWAN routes packets by the bits {field:#010x}, so they can leave through the wrong line or be rejected."
            ),
        });
    }
    out
}

#[cfg(test)]
mod tests;
