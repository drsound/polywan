//! The applied-routing snapshot (design note 7, D7): what PolyWAN's routing
//! artifacts in the kernel show, read from the State's view, which follows
//! the notifications and dumps (§12.2). Later packages read it for
//! decisions that must rest on what is installed rather than on what is
//! desired: the UDP recovery decision first (package 10), the overlays and
//! the VPN default (9), the portal-login window (12).
//!
//! Identities are the observed ones (next hops by interface and gateway,
//! overlay rules by slot, transport selector and table); the configuration
//! names nothing here, so that a reload that reorders or removes objects
//! cannot make an old rule read as a new object. While work is in flight
//! or an outcome is uncertain, `settling` says that what is shown may
//! change at once.

use std::collections::BTreeMap;

use crate::model::{Family, Number};
use crate::plan::{Action, Layout, NextHop, Route, RuleKind};
use crate::reconcile::observed_rules;
use crate::system::System;

/// An overlay's bypass or default lookup as observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverlayRule {
    /// Its slot `i` (B + 105 + i, B + 584 + i).
    pub slot: u8,
    /// Whether it is the bypass lookup (otherwise the default stage's).
    pub bypass: bool,
    /// The transport selector it excludes.
    pub transport: (u32, u32),
    /// The overlay's table it looks up.
    pub table: u32,
}

/// One family's applied routing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyRouting {
    /// The balancing route's members.
    pub balancing: Vec<NextHop>,
    /// Each selection table's route's members.
    pub selections: BTreeMap<Number, Vec<NextHop>>,
    pub overlays: Vec<OverlayRule>,
    /// The portal-login table's route's members, while one is installed.
    pub portal: Vec<NextHop>,
    /// The VPN default table's routes and whether its rule (B + 600) is
    /// present.
    pub vpn_default: Vec<Route>,
    pub vpn_default_rule: bool,
    /// The default stage's balancing lookup (B + 602) and the portal-login
    /// lookup (B + 579): a route without its lookup carries nothing
    /// (FR-UDP-3, CG-R9).
    pub balancing_rule: bool,
    pub portal_rule: bool,
    /// The transition guard (B + 468).
    pub transition_guard: bool,
}

/// The open windows of the installed table (FR-KS-4, FR-KS-10): by set
/// name, each family's deadline on `CLOCK_BOOTTIME` (milliseconds).
pub type Windows = BTreeMap<String, Vec<(Family, u64)>>;

/// The applied routing of every family that has any of PolyWAN's
/// artifacts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Routing {
    pub families: BTreeMap<Family, FamilyRouting>,
    /// A batch, an nftables change or an uncertain outcome is outstanding:
    /// what is shown may change at once (IMPL-4).
    pub settling: bool,
    /// The installed table's open windows, unexpired; `None` while the
    /// table is not known to be the one applied (missing, altered, held,
    /// owed a replacement or being changed, CG-R12).
    pub windows: Option<Windows>,
}

/// What the State has outstanding when the snapshot is taken (IMPL-4,
/// CG-F3): the one definition of `settling` for every consumer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outstanding {
    /// A batch of netlink operations in flight.
    pub batch: bool,
    /// An nftables transaction in flight.
    pub nft_change: bool,
    /// An ended `nft` child's retirement in transit (PK7-D27).
    pub retirement: bool,
    /// A replacement owed for lost nftables notifications.
    pub overrun: bool,
    /// A confirming read of an uncertain outcome owed.
    pub confirmation: bool,
    /// Rule re-reads owed or in flight.
    pub rule_reads: bool,
    /// Re-reads of PolyWAN's own tables owed or in flight.
    pub own_rereads: bool,
    /// A resynchronisation of the view in flight.
    pub resync: bool,
    /// PolyWAN's table missing or altered, its replacement owed.
    pub nft_missing: bool,
    /// The table's repair held by an ownership conflict (FR-COEX-4).
    pub held_table: bool,
}

impl Outstanding {
    /// Whether what the snapshot shows may change at once.
    pub fn settling(self) -> bool {
        self.batch
            || self.nft_change
            || self.retirement
            || self.overrun
            || self.confirmation
            || self.rule_reads
            || self.own_rereads
            || self.resync
    }

    /// Whether the table last applied is known to be the one installed
    /// (CG-R12).
    pub fn table_known(self) -> bool {
        !(self.nft_change || self.retirement || self.overrun || self.nft_missing || self.held_table)
    }
}

/// The applied routing in `system` of `layout`'s artifacts with `protocol`,
/// with the windows of `table`, the table last applied, open at `now_ms`.
pub fn routing(
    system: &System,
    layout: Layout,
    protocol: u8,
    outstanding: Outstanding,
    table: Option<&crate::nft::Table>,
    now_ms: u64,
) -> Routing {
    let mut out = Routing {
        families: BTreeMap::new(),
        settling: outstanding.settling(),
        windows: table
            .filter(|_| outstanding.table_known())
            .map(|t| t.open_windows(now_ms)),
    };
    for r in system.routes.values() {
        if !crate::reconcile::is_own_route(r, layout, protocol) {
            continue;
        }
        let Some(route) = r.as_planned() else { continue };
        let f = out.families.entry(r.family).or_default();
        if r.table == layout.balancing_table() {
            f.balancing = route.nexthops;
        } else if r.table == layout.portal_table() {
            f.portal = route.nexthops;
        } else if r.table == layout.vpn_default_table() {
            f.vpn_default.push(route);
        } else if let Some(n) = layout.selection_of(r.table) {
            f.selections.insert(n, route.nexthops);
        }
    }
    for o in observed_rules(system, layout, protocol) {
        let Some((selector, action)) = o.shape.as_ref() else {
            continue;
        };
        let f = out.families.entry(o.family).or_default();
        let lookup = |a: &Action| match a {
            Action::Lookup(t) | Action::LookupSuppress { table: t, .. } => Some(*t),
            _ => None,
        };
        match layout.kind(o.priority) {
            Some(k @ (RuleKind::OverlayBypass(slot) | RuleKind::OverlayDefault(slot))) => {
                if let (Some(transport), Some(table)) = (selector.fwmark, lookup(action)) {
                    f.overlays.push(OverlayRule {
                        slot,
                        bypass: matches!(k, RuleKind::OverlayBypass(_)),
                        transport,
                        table,
                    });
                }
            }
            Some(RuleKind::VpnDefault) => f.vpn_default_rule = true,
            Some(RuleKind::Balance) => f.balancing_rule = true,
            Some(RuleKind::PortalLookup) => f.portal_rule = true,
            Some(RuleKind::TransitionGuard) => f.transition_guard = true,
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use crate::model::{PathKey, UplinkId};
    use crate::netlink::msg;
    use crate::plan::{self, Derivation, Input, OverlayInput, PathInput, ReadyPath};
    use crate::system::Scope;
    use netlink_packet_route::RouteNetlinkMessage;

    const CONFIG: &str = "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n[[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n[[policy]]\nname = \"to-b\"\ndestination = \"203.0.113.0/24\"\nuplink = \"b\"\n";

    #[test]
    fn the_snapshot_shows_what_is_installed() {
        let cfg = config::resolved(CONFIG);
        let layout = Layout::of(&cfg);
        let mut input = Input::default();
        for n in [1u8, 2] {
            let id = UplinkId::new(n).unwrap();
            let src = std::net::IpAddr::from([192, 0, 2 + n, 2]);
            input.paths.insert(
                PathKey {
                    uplink: id,
                    family: Family::V4,
                },
                PathInput {
                    ready: Some(ReadyPath {
                        ifindex: 4 + u32::from(n),
                        gateway: Some(std::net::IpAddr::from([192, 0, 2 + n, 1])),
                        onlink: false,
                        source: src,
                    }),
                    local_addresses: [src].into(),
                    healthy: true,
                    drained: false,
                },
            );
        }
        let ids = |v: &[u8]| v.iter().map(|n| UplinkId::new(*n).unwrap()).collect();
        input.active.insert(Family::V4, ids(&[1, 2]));
        let selection = cfg.selections[0].number;
        input.selected.insert((selection, Family::V4), ids(&[2]));
        input.overlays = vec![OverlayInput {
            waits: false,
            id: UplinkId::new(6).unwrap(),
            derived: Some(Derivation {
                transport: (0xca6c, 0xff00_ffff),
                table: 51820,
            }),
        }];
        input.portal = Some(UplinkId::new(1).unwrap());
        let desired = plan::plan(&cfg, &input);
        let scope = Scope {
            polywan_tables: vec![layout.tables()],
            ..Default::default()
        };
        let mut system = System::default();
        for r in desired.routes.values() {
            system.apply(&scope, &RouteNetlinkMessage::NewRoute(msg::route_message(r, 249)));
        }
        for r in &desired.rules {
            system.apply(&scope, &RouteNetlinkMessage::NewRule(msg::rule_message(r, 249)));
        }
        let applied = routing(&system, layout, 249, Outstanding::default(), None, 0);
        let v4 = &applied.families[&Family::V4];
        assert_eq!(v4.balancing.iter().map(|h| h.ifindex).collect::<Vec<_>>(), [5, 6]);
        assert_eq!(
            v4.selections[&selection].iter().map(|h| h.ifindex).collect::<Vec<_>>(),
            [6]
        );
        assert_eq!(v4.portal.iter().map(|h| h.ifindex).collect::<Vec<_>>(), [5]);
        assert_eq!(v4.overlays.len(), 2, "bypass and default");
        assert!(
            v4.overlays
                .iter()
                .all(|o| o.slot == 0 && o.table == 51820 && o.transport == (0xca6c, 0xff00_ffff))
        );
        assert!(v4.vpn_default_rule && !v4.transition_guard);
        assert!(v4.balancing_rule && v4.portal_rule);
        // Another protocol's routes and rules are not PolyWAN's.
        assert!(
            routing(&system, layout, 250, Outstanding::default(), None, 0)
                .families
                .is_empty()
        );
    }

    /// CG-F3, CG-R12: every outstanding state settles the snapshot or hides
    /// the windows of a table not known to be installed; nothing
    /// outstanding shows the unexpired windows.
    #[test]
    fn outstanding_work_settles_the_snapshot_and_hides_unknown_windows() {
        let cfg = config::resolved(CONFIG);
        let layout = Layout::of(&cfg);
        let window = |family, deadline_ms| crate::nft::Element::Window {
            family,
            timeout_ms: 1_000,
            deadline_ms,
        };
        let table = crate::nft::Table {
            mask: cfg.routing.fwmark_mask,
            counters: Vec::new(),
            sets: vec![crate::nft::Set {
                name: "portal_1".into(),
                kind: crate::nft::SetKind::Window,
                comment: String::new(),
                elements: vec![window(Family::V4, 5_000), window(Family::V6, 1_000)],
            }],
            flowtable: None,
            chains: Vec::new(),
        };
        let system = System::default();
        let quiet = routing(&system, layout, 249, Outstanding::default(), Some(&table), 2_000);
        assert!(!quiet.settling);
        assert_eq!(
            quiet.windows,
            Some([("portal_1".to_owned(), vec![(Family::V4, 5_000)])].into())
        );
        type Set = fn(&mut Outstanding);
        let cases: [(&str, Set, bool, bool); 10] = [
            ("batch", |o| o.batch = true, true, true),
            ("nft_change", |o| o.nft_change = true, true, false),
            ("retirement", |o| o.retirement = true, true, false),
            ("overrun", |o| o.overrun = true, true, false),
            ("confirmation", |o| o.confirmation = true, true, true),
            ("rule_reads", |o| o.rule_reads = true, true, true),
            ("own_rereads", |o| o.own_rereads = true, true, true),
            ("resync", |o| o.resync = true, true, true),
            ("nft_missing", |o| o.nft_missing = true, false, false),
            ("held_table", |o| o.held_table = true, false, false),
        ];
        for (name, set, settling, known) in cases {
            let mut o = Outstanding::default();
            set(&mut o);
            let r = routing(&system, layout, 249, o, Some(&table), 2_000);
            assert_eq!((r.settling, r.windows.is_some()), (settling, known), "{name}");
        }
    }
}
