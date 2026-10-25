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
use crate::model::Family;
use crate::netlink::msg::{ObservedRoute, ObservedRule, TABLE_MAIN};
use crate::overlay::{Device, Devices, Free, Kind, Outcome, Overlay, Refusal, TAILSCALE_MASK, settings};
use crate::plan::{Action, Layout, Selector};
use crate::system::System;
use crate::vpn::{choice_key, describe, link_name, main_short, route_object};

/// The kernel's `default` and `local` tables.
const TABLE_DEFAULT: u32 = 253;
const TABLE_LOCAL: u32 = 255;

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
    system: &System,
    devices: &Devices,
    overlays: &[Overlay],
    now: Instant,
) -> Vec<Detection> {
    let mut v = after_guard(cfg, system, devices, overlays);
    v.extend(unused_routes(cfg, system, now));
    v.extend(wireguard_marks(cfg, system, devices));
    v
}

/// Lookup rules of other software after PolyWAN's final guard
/// (`foreign_rule_after_guard`), in the managed families. Not reported
/// (PK9-R10): the kernel's rules (an unconditional lookup of `main` or
/// `default`) and the rules of a declared overlay's tool: tailscaled's
/// (its byte of the mark, its table) while its overlay is derived, and a
/// WireGuard overlay's automatic mode, which `overlay_not_derived` reports
/// with this code as related (the inverted rule of its device's mark and
/// the family's `suppress_prefixlength 0` rule). An undeclared device's
/// automatic mode is one finding, on its inverted rule, naming the device
/// with FR-ROUTE-7's settings; `overlays` gives the remedies the overlays
/// already propose, so that the pairs differ.
pub fn after_guard(cfg: &Resolved, system: &System, devices: &Devices, overlays: &[Overlay]) -> Vec<Detection> {
    let layout = Layout::of(cfg);
    let guard = *layout.priorities().end();
    let protocol = cfg.routing.route_protocol;
    let tailscale_tables: BTreeSet<u32> = overlays
        .iter()
        .filter_map(|o| match o.outcome {
            Outcome::Derived(Kind::Tailscale, d) => Some(d.table),
            _ => None,
        })
        .collect();
    let automatic: BTreeSet<u32> = overlays
        .iter()
        .filter(|o| matches!(o.outcome, Outcome::Refused(_, Refusal::AutomaticMode { .. })))
        .filter_map(|o| match devices.get(&o.interface) {
            Some((_, Device::Read(h))) => Some(h.fwmark),
            _ => None,
        })
        .collect();
    let inverted_mark = |r: &ObservedRule| match &r.shape {
        Some((s, Action::Lookup(_))) if s.invert => s.fwmark.map(|(v, _)| v),
        _ => None,
    };
    let suppress_all = |r: &ObservedRule| matches!(&r.shape, Some((s, Action::LookupSuppress { prefixlen: 0, .. })) if *s == Selector::default());
    let tailscale_rules = system.rules.iter().any(|q| {
        matches!(&q.shape, Some((s, Action::Lookup(TABLE_MAIN)))
            if s.fwmark.is_some_and(|(v, m)| v != 0 && m == TAILSCALE_MASK))
    });
    let candidates: Vec<(&ObservedRule, u32)> = system
        .rules
        .iter()
        .filter(|r| {
            cfg.manages(r.family)
                && r.priority > guard
                && !r.l3mdev
                && !crate::reconcile::is_own_rule(r, layout, protocol)
        })
        .filter_map(|r| Some((r, lookup_table(r)?)))
        .filter(|(r, table)| {
            let kernel =
                matches!(&r.shape, Some((s, Action::Lookup(TABLE_MAIN | TABLE_DEFAULT))) if *s == Selector::default());
            let tailscaled = !tailscale_tables.is_empty()
                && (tailscale_tables.contains(table)
                    || r.shape
                        .as_ref()
                        .is_some_and(|(s, _)| s.fwmark.is_some_and(|(_, m)| m == TAILSCALE_MASK)));
            !kernel && *table != TABLE_LOCAL && !tailscaled && !inverted_mark(r).is_some_and(|m| automatic.contains(&m))
        })
        .collect();
    // The interfaces each table's routes of a family go through, read once
    // and only for the rules concerned: another table may hold a full
    // routing table.
    let mut through: BTreeMap<(Family, u32), BTreeSet<u32>> = BTreeMap::new();
    let mut through_of = |f: Family, table: u32| -> Vec<&crate::netlink::msg::ObservedLink> {
        through
            .entry((f, table))
            .or_insert_with(|| {
                system
                    .routes_in(f, table)
                    .flat_map(|r| r.nexthops.iter().map(|h| h.ifindex))
                    .collect()
            })
            .iter()
            .filter_map(|i| system.links.get(i))
            .collect()
    };
    let mut free: Option<Free<'_>> = None;
    let mut proposals: BTreeMap<String, Option<(u32, u32)>> = BTreeMap::new();
    let mut out = Vec::new();
    // The families of an automatic mode, whose suppress rule is part of it.
    let mut automatic_families: BTreeSet<Family> = system
        .rules
        .iter()
        .filter(|r| inverted_mark(r).is_some_and(|m| automatic.contains(&m)))
        .map(|r| r.family)
        .collect();
    // The families of tailscaled's rules found, whose mark rules are part
    // of that finding.
    let mut tailscale_families: BTreeSet<Family> = BTreeSet::new();
    let mut found: Vec<(&ObservedRule, String, String)> = Vec::new();
    for &(r, table) in &candidates {
        let p = r.priority;
        let why = format!(
            "the rule at priority {p} looks up table {table}, but PolyWAN's rules end at priority {guard} with a rule that stops every lookup, so the rule never sees the traffic PolyWAN routes"
        );
        let links = through_of(r.family, table);
        let found_one = if let Some(l) = links
            .iter()
            .find(|l| l.is_wireguard())
            .filter(|_| inverted_mark(r).is_some())
        {
            let i = &l.name;
            automatic_families.insert(r.family);
            let pair = *proposals.entry(i.clone()).or_insert_with(|| {
                let f = free.get_or_insert_with(|| {
                    let mut f = Free::new(cfg, system, devices);
                    overlays.iter().filter_map(|o| o.remedy).for_each(|p| f.reserve(p));
                    f
                });
                f.take()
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
        } else if let Some(l) = links
            .iter()
            .find(|l| l.kind.as_deref() == Some("tun"))
            .filter(|_| tailscale_rules)
        {
            let i = &l.name;
            tailscale_families.insert(r.family);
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
                    "Remove the rule, or give it a priority below {} if its traffic must bypass PolyWAN (which then warns that its rules do not cover that traffic). Why: {why}.",
                    layout.priority_base
                ),
            )
        };
        found.push((r, found_one.0, found_one.1));
    }
    for (r, tool, detail) in found {
        // An automatic mode's suppress rule, and tailscaled's mark rules,
        // belong to their tool's finding.
        let tailscale_mark = r
            .shape
            .as_ref()
            .is_some_and(|(s, _)| s.fwmark.is_some_and(|(_, m)| m == TAILSCALE_MASK));
        if (suppress_all(r) && automatic_families.contains(&r.family))
            || (tailscale_mark && tailscale_families.contains(&r.family))
        {
            continue;
        }
        out.push(Detection {
            code: Code::ForeignRuleAfterGuard,
            object: rule_object(r),
            summary: format!(
                "{}: the rule at priority {} comes after PolyWAN's rules and is never reached ({tool})",
                r.family.title(),
                r.priority
            ),
            detail,
        });
    }
    out
}

/// Main-table routes PolyWAN's rules never use (INV-1): a default route
/// the main table chooses through an interface that is neither an uplink,
/// a VPN-type interface nor a declared overlay (`unused_default_route`),
/// and other routes of `/1` or shorter (`/7` for IPv6) through such
/// interfaces or through uplinks (`unused_short_route`).
pub fn unused_routes(cfg: &Resolved, system: &System, now: Instant) -> Vec<Detection> {
    let uplink = |i: u32| {
        system
            .links
            .get(&i)
            .is_some_and(|l| cfg.uplinks.iter().any(|u| u.interface == l.name))
    };
    // Neither an uplink, VPN-type nor a declared overlay, nor `lo`.
    let other = |i: u32| {
        system.links.get(&i).is_some_and(|l| {
            l.name != "lo"
                && !l.vpn_type()
                && !cfg.uplinks.iter().any(|u| u.interface == l.name)
                && !cfg.overlays.iter().any(|o| o.interface == l.name)
        })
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
