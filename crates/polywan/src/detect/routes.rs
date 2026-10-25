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
use crate::overlay::{Device, Devices, Free, Overlay, TAILSCALE_MASK, settings};
use crate::plan::{Action, Layout};
use crate::system::System;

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

/// Lookup rules of other software after PolyWAN's final guard
/// (`foreign_rule_after_guard`), in the managed families: never the
/// lookups of `main` and `default` (the kernel's rules; PolyWAN's own
/// rules look up `main`) nor of a table holding a declared overlay's
/// routes (its tool's rules: tailscaled's, or an automatic mode that
/// `overlay_not_derived` already reports). The tool is named where the
/// table's routes show it, with FR-ROUTE-7's settings; `overlays` gives
/// the remedies the overlays already propose, so that the pairs differ.
pub fn after_guard(cfg: &Resolved, system: &System, devices: &Devices, overlays: &[Overlay]) -> Vec<Detection> {
    let layout = Layout::of(cfg);
    let guard = *layout.priorities().end();
    let protocol = cfg.routing.route_protocol;
    let declared: BTreeSet<u32> = cfg
        .overlays
        .iter()
        .filter_map(|o| system.link_by_name(&o.interface).map(|l| l.index))
        .collect();
    // Only the tables of the rules concerned are read: another table may
    // hold a full routing table.
    let overlay_table = |table: u32| {
        Family::ALL.into_iter().any(|f| {
            system
                .routes_in(f, table)
                .any(|r| r.nexthops.iter().any(|h| declared.contains(&h.ifindex)))
        })
    };
    let mut free: Option<Free<'_>> = None;
    let mut proposals: BTreeMap<String, Option<(u32, u32)>> = BTreeMap::new();
    let mut out = Vec::new();
    for r in system.rules.iter().filter(|r| {
        cfg.manages(r.family) && r.priority > guard && !r.l3mdev && !crate::reconcile::is_own_rule(r, layout, protocol)
    }) {
        let Some(table) = lookup_table(r) else {
            continue;
        };
        if [TABLE_MAIN, TABLE_DEFAULT, TABLE_LOCAL].contains(&table) || overlay_table(table) {
            continue;
        }
        let (p, fam) = (r.priority, r.family.title());
        let why = format!(
            "the rule at priority {p} looks up table {table}, but PolyWAN's rules end at priority {guard} with a rule that stops every lookup, so table {table} routes no traffic"
        );
        // The interfaces of the table's routes tell the tool.
        let through: Vec<&crate::netlink::msg::ObservedLink> = {
            let mut v: Vec<u32> = Family::ALL
                .into_iter()
                .flat_map(|f| system.routes_in(f, table))
                .flat_map(|r| r.nexthops.iter().map(|h| h.ifindex))
                .collect();
            v.sort_unstable();
            v.dedup();
            v.iter().filter_map(|i| system.links.get(i)).collect()
        };
        let tailscale_rules = system.rules.iter().any(|q| {
            matches!(&q.shape, Some((s, Action::Lookup(TABLE_MAIN)))
                if s.fwmark.is_some_and(|(v, m)| v != 0 && m == TAILSCALE_MASK))
        });
        let (tool, detail) = if let Some(l) = through.iter().find(|l| l.is_wireguard()) {
            let i = &l.name;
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
        } else if let Some(l) = through
            .iter()
            .find(|l| l.kind.as_deref() == Some("tun"))
            .filter(|_| tailscale_rules)
        {
            let i = &l.name;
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
        out.push(Detection {
            code: Code::ForeignRuleAfterGuard,
            object: rule_object(r),
            summary: format!("{fam}: the rule at priority {p} comes after PolyWAN's rules and routes nothing ({tool})"),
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
    let protocol = cfg.routing.route_protocol;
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
    let name = |i: u32| {
        system
            .links
            .get(&i)
            .map_or_else(|| format!("if{i}"), |l| l.name.clone())
    };
    let mut out = Vec::new();
    for f in Family::ALL.into_iter().filter(|f| cfg.manages(*f)) {
        let fam = f.title();
        let short = if f == Family::V4 { "/1" } else { "/7" };
        let routes: Vec<&ObservedRoute> = system
            .routes_in(f, TABLE_MAIN)
            .filter(|r| {
                r.short()
                    && r.protocol != protocol
                    && !r.expired(now)
                    && r.source_prefix.is_none()
                    && r.tos == 0
                    && (r.nexthops.is_empty() || r.nexthops.iter().any(|h| !h.dead && !h.linkdown))
            })
            .collect();
        // The main table's choice of default route.
        let key = |r: &ObservedRoute| (r.metric, -i16::from(r.preference));
        let defaults: Vec<&ObservedRoute> = routes.iter().copied().filter(|r| r.is_default()).collect();
        if let Some(best) = defaults.iter().map(|r| key(r)).min() {
            for r in defaults
                .iter()
                .filter(|r| key(r) == best && r.kind == RouteType::Unicast)
            {
                let Some(h) = r.nexthops.iter().find(|h| other(h.ifindex)) else {
                    continue;
                };
                let (i, route) = (name(h.ifindex), crate::vpn::describe(system, r));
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
            let (i, route) = (name(h.ifindex), crate::vpn::describe(system, r));
            let declare = if other(h.ifindex) {
                format!(", or declare {i} as an [[uplink]] to route through it")
            } else {
                String::new()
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

fn route_object(f: Family, route: &str) -> Object {
    Object {
        family: Some(f),
        ..Object::new(ObjectKind::Route, &format!("{} {route}", f.key()))
    }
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
