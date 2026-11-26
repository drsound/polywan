use std::net::IpAddr;

use super::*;
use crate::config::{self, Resolved};
use crate::model::PathKey;
use crate::plan::{self, Input, PathInput, ReadyPath};
use crate::system::Scope;

const CONFIG: &str = r#"[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wana"
priority = 1
[uplink.ipv4]
[[uplink]]
name = "b"
interface = "wanb"
priority = 1
[uplink.ipv4]
"#;

fn id(n: u8) -> UplinkId {
    UplinkId::new(n).unwrap()
}

fn ready(ifindex: u32, src: [u8; 4]) -> PathInput {
    PathInput {
        ready: Some(ReadyPath {
            ifindex,
            gateway: Some(IpAddr::from([src[0], src[1], src[2], 1])),
            onlink: false,
            source: IpAddr::from(src),
        }),
        local_addresses: [IpAddr::from(src)].into(),
        healthy: true,
        drained: false,
    }
}

fn input(ids: &[u8]) -> Input {
    let mut i = Input::default();
    for n in ids {
        i.paths.insert(
            PathKey {
                uplink: id(*n),
                family: Family::V4,
            },
            ready(4 + u32::from(*n), [192, 0, 2 + n, 2]),
        );
    }
    i.active.insert(Family::V4, ids.iter().map(|n| id(*n)).collect());
    i
}

fn scope(cfg: &Resolved) -> Scope {
    Scope {
        polywan_tables: vec![Layout::of(cfg).tables()],
        ..Default::default()
    }
}

/// Applies the netlink operations to the view, as a successful execution would.
fn apply(system: &mut System, cfg: &Resolved, ops: &[Op]) {
    for op in ops {
        if !matches!(op, Op::ApplyNft) {
            let (m, _, _) = netlink_op(op, 249);
            system.apply(&scope(cfg), &m);
        }
    }
}

fn diff_for(system: &System, cfg: &Resolved, before: &Desired, desired: &Desired, nft_pending: bool) -> Vec<Op> {
    diff(
        system,
        &DiffInput {
            layout: Layout::of(cfg),
            protocol: 249,
            families: &[Family::V4],
            before_nft: before,
            desired,
            nft_pending,
            phase: Phase::Active,
            managed: true,
            elements: &BTreeSet::new(),
            withdrawals_only: false,
        },
    )
}

fn rule_kinds(ops: &[Op]) -> Vec<String> {
    ops.iter()
        .map(|o| match o {
            Op::ReplaceRoute(r) => format!("route {}", r.table),
            Op::AddRule(r) => format!("+{:?}", r.kind),
            Op::ApplyNft => "nft".into(),
            Op::DeleteRule(r) => format!("-{}", r.priority),
            Op::DeleteRoute { key: (_, table, _), .. } => format!("-route {table}"),
        })
        .collect()
}

fn position(v: &[String], s: &str) -> usize {
    v.iter()
        .position(|x| x == s)
        .unwrap_or_else(|| panic!("{s} not in {v:?}"))
}

#[test]
fn cold_installation_follows_fr_rec_1() {
    let cfg = config::resolved(CONFIG);
    let desired = plan::plan(&cfg, &input(&[1, 2]));
    let ops = diff_for(&System::default(), &cfg, &desired, &desired, true);
    let v = rule_kinds(&ops);
    // Routes first, then guards, lookups in decreasing precedence, the final
    // guard, and the nftables table last.
    let last_route = v.iter().rposition(|s| s.starts_with("route")).unwrap();
    let first_rule = v.iter().position(|s| s.starts_with('+')).unwrap();
    assert!(last_route < first_rule);
    assert_eq!(v.last().unwrap(), "nft");
    assert_eq!(v[v.len() - 2], "+FinalGuard");
    let guards = ["+ProbeGuard", "+PathGuard", "+TerminalGuard", "+DefaultLanding"].map(|g| position(&v, g));
    let lookups = [
        "+ProbeLookup(UplinkId(1))",
        "+MainBypass",
        "+BypassLocal",
        "+PinnedLookup(UplinkId(1))",
        "+SourceLookup(UplinkId(1))",
        "+StopRule",
        "+PortalLookup",
        "+VpnDefault",
        "+Balance",
    ]
    .map(|g| position(&v, g));
    assert!(guards.iter().all(|g| lookups.iter().all(|l| g < l)));
    assert!(lookups.windows(2).all(|w| w[0] < w[1]), "{v:?}");
    // Each source rule is followed by its source guard.
    for (i, op) in ops.iter().enumerate() {
        if let Op::AddRule(r) = op
            && let RuleKind::SourceLookup(_) = r.kind
        {
            match &ops[i + 1] {
                Op::AddRule(g) => assert!(g.kind == RuleKind::SourceGuard && g.selector.source == r.selector.source),
                o => panic!("{o:?} after a source rule"),
            }
        }
    }
    // Once applied, nothing is left to do.
    let mut s = System::default();
    apply(&mut s, &cfg, &ops);
    assert!(diff_for(&s, &cfg, &desired, &desired, false).is_empty());
}

#[test]
fn teardown_withdraws_every_route_after_the_rules() {
    let cfg = config::resolved(CONFIG);
    let desired = plan::plan(&cfg, &input(&[1, 2]));
    let install = diff_for(&System::default(), &cfg, &desired, &desired, true);
    let mut s = System::default();
    apply(&mut s, &cfg, &install);
    // FR-REC-4: final guard first, class guards last among the rules, then
    // every route.
    let v = rule_kinds(&teardown(&s, &[(Layout::of(&cfg), 249)]));
    let last_rule = v.iter().rposition(|x| !x.starts_with("-route")).unwrap();
    let first_route = v.iter().position(|x| x.starts_with("-route")).unwrap();
    assert!(last_rule < first_route, "{v:?}");
    assert_eq!(v[0], "-1699");
    assert!(position(&v, "-1602") < position(&v, "-1064"), "{v:?}");
    // Each `goto` before its landing.
    assert!(position(&v, "-1465") < position(&v, "-1578"), "{v:?}");
    assert!(position(&v, "-1102") < position(&v, "-1104"), "{v:?}");
    // A family handed back loses its balancing route before the rules,
    // its path routes after them (FR-REC-9).
    let empty = Desired::default();
    let handoff = DiffInput {
        layout: Layout::of(&cfg),
        protocol: 249,
        families: &[],
        before_nft: &empty,
        desired: &empty,
        nft_pending: false,
        phase: Phase::Active,
        managed: true,
        elements: &BTreeSet::new(),
        withdrawals_only: false,
    };
    let v = rule_kinds(&diff(&s, &handoff));
    assert!(position(&v, "-route 1000") < position(&v, "-1699"), "{v:?}");
    assert!(position(&v, "-1064") < position(&v, "-route 1001"), "{v:?}");
}

/// FR-REC-3: a removed selection's table is emptied after the last rules
/// that use it, its forwarded policies' nftables rules included, so that
/// its connections follow the old or the new first match, never the
/// default stage (PK5-D1); an emptied selection loses its route at once.
#[test]
fn a_removed_selection_keeps_its_route_until_its_rules_are_gone() {
    let policies = |names: &[&str]| -> String {
        names
            .iter()
            .map(|u| format!("[[policy]]\nname = \"to {u}\"\nprotocol = \"tcp\"\nuplink = \"{u}\"\n"))
            .collect()
    };
    let old = config::resolved(&format!("{CONFIG}{}", policies(&["a", "b"])));
    let new = config::resolved_after(&format!("{CONFIG}{}", policies(&["b"])), &old);
    let mut i = input(&[1, 2]);
    i.selected = [(1, 1), (2, 2)]
        .into_iter()
        .map(|(s, u)| ((crate::model::Number::new(s).unwrap(), Family::V4), [id(u)].into()))
        .collect();
    let before = plan::plan(&old, &i);
    let mut s = System::default();
    apply(
        &mut s,
        &old,
        &diff_for(&System::default(), &old, &before, &before, false),
    );
    let after = plan::plan(&new, &i);
    let v = rule_kinds(&diff_for(&s, &new, &after, &after, true));
    let nft = position(&v, "nft");
    assert!(
        nft < position(&v, "-1401") && position(&v, "-1401") < position(&v, "-route 1065"),
        "{v:?}"
    );
    assert!(!v.iter().any(|x| x == "-route 1066"), "{v:?}");
    // At runtime, a selection without members loses its route before the
    // nftables step a pass may wait for.
    let mut empty = i.clone();
    empty.selected.clear();
    let emptied = plan::plan(&old, &empty);
    let v = rule_kinds(&diff_for(&s, &old, &emptied, &emptied, true));
    assert!(position(&v, "-route 1065") < position(&v, "nft"), "{v:?}");
}

/// IMPL-7: cleanup removes the union of the installed layout and the
/// configured one, each with its own protocol, with overlapping ranges:
/// every rule of both first, in removal order, then every route; what both
/// share once; objects of another protocol in both ranges stay.
#[test]
fn teardown_covers_the_union_of_layouts_and_keeps_other_protocols() {
    let installed = config::resolved(CONFIG);
    let configured = config::resolved(&format!(
        "[routing]\ntable_base = 1100\nrule_priority_base = 1300\nroute_protocol = 250\n{CONFIG}"
    ));
    let layouts = [(Layout::of(&installed), 249), (Layout::of(&configured), 250)];
    let scope = Scope {
        polywan_tables: layouts.iter().map(|(l, _)| l.tables()).collect(),
        ..Default::default()
    };
    let mut s = System::default();
    let mut install = |cfg: &Resolved, protocol: u8, table: Option<u32>, priority: Option<u32>| {
        let desired = plan::plan(cfg, &input(&[1, 2]));
        for r in desired.routes.values() {
            let r = Route {
                table: table.unwrap_or(r.table),
                ..r.clone()
            };
            s.apply(&scope, &RouteNetlinkMessage::NewRoute(msg::route_message(&r, protocol)));
        }
        for r in &desired.rules {
            let r = Rule {
                priority: priority.unwrap_or(r.priority),
                ..r.clone()
            };
            s.apply(&scope, &RouteNetlinkMessage::NewRule(msg::rule_message(&r, protocol)));
        }
    };
    install(&installed, 249, None, None);
    install(&configured, 250, None, None);
    // Another protocol in both ranges: tables 1100 to 1191 and priorities
    // 1300 to 1699.
    install(&installed, 251, Some(1150), Some(1650));
    let foreign = |s: &System| {
        (
            s.rules.iter().filter(|r| r.protocol == 251).count(),
            s.routes.values().filter(|r| r.protocol == 251).count(),
        )
    };
    let before = foreign(&s);
    assert!(before.0 > 0 && before.1 > 0);
    let ops = teardown(&s, &layouts);
    let v = rule_kinds(&ops);
    let last_rule = v.iter().rposition(|x| !x.starts_with("-route")).unwrap();
    let first_route = v.iter().position(|x| x.starts_with("-route")).unwrap();
    assert!(last_rule < first_route, "{v:?}");
    let mut finals = v[..2].to_vec();
    finals.sort();
    assert_eq!(finals, ["-1699", "-1999"], "both final guards first: {v:?}");
    // Each route with its layout's protocol.
    let tables = |cfg: &Resolved, protocol: u8| {
        plan::plan(cfg, &input(&[1, 2]))
            .routes
            .into_keys()
            .map(move |key| (protocol, key))
    };
    let expected: BTreeSet<_> = tables(&installed, 249).chain(tables(&configured, 250)).collect();
    let deleted: BTreeSet<_> = ops
        .iter()
        .filter_map(|op| match op {
            Op::DeleteRoute { key, protocol } => Some((*protocol, *key)),
            _ => None,
        })
        .collect();
    assert_eq!(deleted, expected);
    for op in &ops {
        let (m, _, _) = netlink_op(op, 0);
        s.apply(&scope, &m);
    }
    assert_eq!(s.rules.len(), before.0, "only the other protocol's rules stay");
    assert_eq!(s.routes.len(), before.1, "only the other protocol's routes stay");
    assert_eq!(foreign(&s), before);
    // A layout counted twice is removed once.
    let mut s = System::default();
    let desired = plan::plan(&installed, &input(&[1, 2]));
    apply(
        &mut s,
        &installed,
        &diff_for(&System::default(), &installed, &desired, &desired, true),
    );
    let once = teardown(&s, &layouts[..1]).len();
    assert_eq!(teardown(&s, &[layouts[0], layouts[0]]).len(), once);
}

/// IMPL-7 with overlapping priority ranges and one protocol: a rule in the
/// overlap is removed in the order of the role it has in the layout that
/// installed it (FR-REC-4), not in the order of its priority's role in the
/// other layout.
#[test]
fn teardown_orders_overlapping_layouts_by_each_rules_own_role() {
    let installed = config::resolved(CONFIG);
    let configured = config::resolved(&format!("[routing]\nrule_priority_base = 700\n{CONFIG}"));
    let layouts = [(Layout::of(&installed), 249), (Layout::of(&configured), 249)];
    let mut s = System::default();
    let mut desired_rules = Vec::new();
    for cfg in [&installed, &configured] {
        let desired = plan::plan(cfg, &input(&[1, 2]));
        apply(
            &mut s,
            cfg,
            &diff_for(&System::default(), cfg, &desired, &desired, true),
        );
        desired_rules.extend(desired.rules);
    }
    // The role of every deleted rule in the layout that installed it.
    type Role = (RuleKind, Option<IpAddr>, u32);
    let roles: Vec<Role> = teardown(&s, &layouts)
        .iter()
        .filter_map(|op| match op {
            Op::DeleteRule(o) => {
                let r = desired_rules.iter().find(|r| o.is(r, 249)).expect("a rule of a layout");
                Some((r.kind, o.shape.as_ref().and_then(|(s, _)| s.source), o.priority))
            }
            _ => None,
        })
        .collect();
    assert_eq!(roles.len(), desired_rules.len(), "every rule once");
    let ranks: Vec<(u8, u8)> = roles.iter().map(|(k, _, _)| removal_rank(Some(*k))).collect();
    assert!(ranks.is_sorted(), "removal order of FR-REC-4: {roles:?}");
    for (i, (kind, source, priority)) in roles.iter().enumerate() {
        if let RuleKind::SourceLookup(_) = kind {
            // The guard of the same address in the same layout comes first.
            let guard = priority - priority % 100 + 65;
            let g = roles
                .iter()
                .position(|(k, s, p)| *k == RuleKind::SourceGuard && s == source && *p == guard)
                .unwrap();
            assert!(g < i, "source guard {guard} before source rule {priority}: {roles:?}");
        }
    }
}

#[test]
fn a_replaced_only_uplink_leaves_the_balancing_route_before_its_assignments() {
    let block =
        |name: &str| format!("[[uplink]]\nname = \"{name}\"\ninterface = \"wan{name}\"\npriority = 1\n[uplink.ipv4]\n");
    let full = config::resolved(CONFIG);
    // B keeps its id 2 when A is removed: the manifest remembers it.
    let only_a = config::resolved_after(&CONFIG.replace(&block("b"), ""), &full);
    let only_b = config::resolved_after(&CONFIG.replace(&block("a"), ""), &full);
    let a = plan::plan(&only_a, &input(&[1]));
    let install = diff_for(&System::default(), &only_a, &a, &a, true);
    let mut s = System::default();
    apply(&mut s, &only_a, &install);
    // B is new: before its assignments, the active set is empty.
    let b = plan::plan(&only_b, &input(&[2]));
    let mut pending = input(&[2]);
    pending.active.insert(Family::V4, BTreeSet::new());
    let before = plan::plan(&only_b, &pending);
    let v = rule_kinds(&diff_for(&s, &only_b, &before, &b, true));
    let nft = position(&v, "nft");
    assert!(
        position(&v, "-route 1000") < nft,
        "A leaves before its assignments: {v:?}"
    );
    assert!(nft < position(&v, "route 1000"), "B joins after its assignments: {v:?}");
}

#[test]
fn an_added_uplink_joins_the_balancing_route_after_its_assignments() {
    let cfg = config::resolved(CONFIG);
    let mut s = System::default();
    let only_a = config::resolved(&CONFIG[..CONFIG.find("[[uplink]]\nname = \"b\"").unwrap()]);
    let one = plan::plan(&only_a, &input(&[1]));
    apply(
        &mut s,
        &only_a,
        &diff_for(&System::default(), &only_a, &one, &one, false),
    );
    let two = plan::plan(&cfg, &input(&[1, 2]));
    // Before nftables: B's path table but not B in the balancing route.
    let mut before = two.clone();
    before
        .routes
        .insert((Family::V4, 1000, None), one.routes[&(Family::V4, 1000, None)].clone());
    let v = rule_kinds(&diff_for(&s, &cfg, &before, &two, true));
    let nft = position(&v, "nft");
    assert!(position(&v, "route 1002") < position(&v, "+PinnedLookup(UplinkId(2))"));
    assert!(position(&v, "+PinnedLookup(UplinkId(2))") < nft);
    assert!(nft < position(&v, "route 1000"), "{v:?}");
}

#[test]
fn a_path_no_longer_ready_loses_its_route_before_the_nftables_step() {
    let cfg = config::resolved(CONFIG);
    let mut s = System::default();
    let two = plan::plan(&cfg, &input(&[1, 2]));
    apply(&mut s, &cfg, &diff_for(&System::default(), &cfg, &two, &two, false));
    // B's path is not ready while a transaction is pending: its rules stay,
    // its path route goes before the step the pass may wait for.
    let one = plan::plan(&cfg, &input(&[1]));
    let v = rule_kinds(&diff_for(&s, &cfg, &one, &one, true));
    assert!(position(&v, "-route 1002") < position(&v, "nft"), "{v:?}");
    assert!(!v.iter().any(|x| x == "-1002"), "B's path rule stays: {v:?}");
}

#[test]
fn a_removed_uplink_loses_rules_in_increasing_precedence_then_routes() {
    let cfg = config::resolved(CONFIG);
    let mut s = System::default();
    let two = plan::plan(&cfg, &input(&[1, 2]));
    apply(&mut s, &cfg, &diff_for(&System::default(), &cfg, &two, &two, false));
    let only_a = config::resolved(&CONFIG[..CONFIG.find("[[uplink]]\nname = \"b\"").unwrap()]);
    let one = plan::plan(&only_a, &input(&[1]));
    let v = rule_kinds(&diff_for(&s, &only_a, &one, &one, true));
    // Balancing route first (B excluded), nftables without B's assignments,
    // then B's rules (source guard before source rule), then its routes.
    assert_eq!(v[0], "route 1000");
    let nft = position(&v, "nft");
    let guard = position(&v, "-1365");
    let source = position(&v, "-1302");
    assert!(nft < guard && guard < source, "{v:?}");
    assert!(position(&v, "-1302") < position(&v, "-1202") && position(&v, "-1202") < position(&v, "-1002"));
    assert!(position(&v, "-1002") < position(&v, "-route 1002"));
    assert!(!v.iter().any(|x| x == "-1265" || x == "-1699"), "guards stay: {v:?}");
}

#[test]
fn an_address_change_adds_new_rules_before_removing_old_ones() {
    let cfg = config::resolved(CONFIG);
    let mut s = System::default();
    let old = plan::plan(&cfg, &input(&[1, 2]));
    apply(&mut s, &cfg, &diff_for(&System::default(), &cfg, &old, &old, false));
    let mut i = input(&[1, 2]);
    i.paths.insert(
        PathKey {
            uplink: id(1),
            family: Family::V4,
        },
        ready(5, [192, 0, 3, 77]),
    );
    let new = plan::plan(&cfg, &i);
    let ops = diff_for(&s, &cfg, &new, &new, false);
    let v = rule_kinds(&ops);
    let adds: Vec<usize> = v
        .iter()
        .enumerate()
        .filter(|(_, x)| x.starts_with('+'))
        .map(|(i, _)| i)
        .collect();
    let dels: Vec<usize> = v
        .iter()
        .enumerate()
        .filter(|(_, x)| x.starts_with("-1"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!((adds.len(), dels.len()), (2, 2), "{v:?}");
    assert!(adds.iter().max() < dels.iter().min());
    assert!(position(&v, "-1365") < position(&v, "-1301"));
    assert!(
        position(&v, "route 1001") < adds[0],
        "the path route with the new source comes first"
    );
}

#[test]
fn foreign_rules_and_routes_are_never_touched() {
    let cfg = config::resolved(CONFIG);
    let mut s = System::default();
    let desired = plan::plan(&cfg, &input(&[1]));
    apply(
        &mut s,
        &cfg,
        &diff_for(&System::default(), &cfg, &desired, &desired, false),
    );
    // A foreign rule in PolyWAN's range (a collision, refused at startup) and a
    // foreign route in a PolyWAN table are left alone at runtime.
    let mut foreign = crate::netlink::msg::rule_message(
        &plan::Rule {
            family: Family::V4,
            priority: 1650,
            selector: Default::default(),
            action: plan::Action::Lookup(5),
            kind: RuleKind::Balance,
        },
        4,
    );
    foreign.header.tos = 0;
    s.apply(&scope(&cfg), &RouteNetlinkMessage::NewRule(foreign));
    let mut r = desired.routes[&(Family::V4, 1001, None)].clone();
    r.table = 1010;
    s.apply(
        &scope(&cfg),
        &RouteNetlinkMessage::NewRoute(crate::netlink::msg::route_message(&r, 4)),
    );
    assert!(diff_for(&s, &cfg, &desired, &desired, false).is_empty());
}

#[test]
fn classification_by_offset() {
    let l = Layout {
        table_base: 1000,
        priority_base: 1000,
        mask: crate::model::FwMask::DEFAULT,
    };
    let n = |v| crate::model::Number::new(v).unwrap();
    for (p, k) in [
        (1001, Some(RuleKind::ProbeLookup(id(1)))),
        (1263, Some(RuleKind::PinnedLookup(id(63)))),
        (1301, Some(RuleKind::SourceLookup(id(1)))),
        (1264, Some(RuleKind::PathEscape)),
        (1265, Some(RuleKind::PathGuard)),
        (1364, Some(RuleKind::SourceEscape)),
        (1365, Some(RuleKind::SourceGuard)),
        (1105, Some(RuleKind::OverlayBypass(0))),
        (1120, Some(RuleKind::OverlayBypass(15))),
        (1121, None),
        (1401, Some(RuleKind::SelectionLookup(n(1)))),
        (1431, Some(RuleKind::SelectionLookup(n(31)))),
        (1432, None),
        (1465, Some(RuleKind::StopRule)),
        (1500, Some(RuleKind::LocalPolicyLookup(0))),
        (1501, Some(RuleKind::LocalPolicyEnd(0))),
        (1576, Some(RuleKind::LocalPolicyLookup(38))),
        (1577, Some(RuleKind::LocalPolicyEnd(38))),
        (1599, Some(RuleKind::OverlayDefault(15))),
        (1602, Some(RuleKind::Balance)),
        (1200, None),
        (1400, None),
        (999, None),
    ] {
        assert_eq!(l.kind(p), k, "{p}");
    }
}

const DUAL: &str = r#"[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wana"
priority = 1
[uplink.ipv4]
[uplink.ipv6]
nat = "masquerade"
[[uplink]]
name = "b"
interface = "wanb"
priority = 1
[uplink.ipv4]
[uplink.ipv6]
nat = "masquerade"
"#;

fn dual_input() -> Input {
    let mut i = input(&[1, 2]);
    for n in [1u8, 2] {
        let src: IpAddr = format!("2001:db8:{n}::2").parse().unwrap();
        i.paths.insert(
            PathKey {
                uplink: id(n),
                family: Family::V6,
            },
            PathInput {
                ready: Some(ReadyPath {
                    ifindex: 4 + u32::from(n),
                    gateway: Some("fe80::1".parse().unwrap()),
                    onlink: false,
                    source: src,
                }),
                local_addresses: [src].into(),
                healthy: true,
                drained: false,
            },
        );
    }
    i.active.insert(Family::V6, [id(1), id(2)].into());
    i
}

#[test]
fn family_handoff_follows_fr_rec_9_and_leaves_the_other_family_alone() {
    let dual = config::resolved(DUAL);
    let before = plan::plan(&dual, &dual_input());
    let mut s = System::default();
    let install = diff(
        &System::default(),
        &DiffInput {
            layout: Layout::of(&dual),
            protocol: 249,
            families: &[Family::V4, Family::V6],
            before_nft: &before,
            desired: &before,
            nft_pending: true,
            phase: Phase::Active,
            managed: true,
            elements: &BTreeSet::new(),
            withdrawals_only: false,
        },
    );
    apply(&mut s, &dual, &install);
    let v4_only = config::resolved(&DUAL.replace("[uplink.ipv6]\nnat = \"masquerade\"\n", ""));
    assert!(!v4_only.manages(Family::V6));
    let mut i = dual_input();
    i.paths.retain(|k, _| k.family == Family::V4);
    i.active.remove(&Family::V6);
    let after = plan::plan(&v4_only, &i);
    let ops = diff(
        &s,
        &DiffInput {
            layout: Layout::of(&v4_only),
            protocol: 249,
            families: &[Family::V4],
            before_nft: &after,
            desired: &after,
            nft_pending: true,
            phase: Phase::Active,
            managed: true,
            elements: &BTreeSet::new(),
            withdrawals_only: false,
        },
    );
    // Nothing of IPv4 is touched.
    let family = |o: &Op| match o {
        Op::ReplaceRoute(r) => Some(r.family),
        Op::AddRule(r) => Some(r.family),
        Op::DeleteRule(r) => Some(r.family),
        Op::DeleteRoute { key: (family, ..), .. } => Some(*family),
        Op::ApplyNft => None,
    };
    assert!(ops.iter().all(|o| family(o) != Some(Family::V4)), "{ops:?}");
    // (1) balancing and selection tables, (2) the default stage's portal,
    // VPN default and balancing rules, (3) nftables, (4) the other rules,
    // then path tables (FR-REC-9).
    let v = rule_kinds(&ops);
    let nft = position(&v, "nft");
    assert!(position(&v, "-route 1000") < position(&v, "-1579"), "{v:?}");
    for step2 in ["-1579", "-1600", "-1602"] {
        assert!(position(&v, step2) < nft, "{step2} before the table: {v:?}");
    }
    assert!(nft < position(&v, "-1699"));
    assert!(
        position(&v, "-1064") < position(&v, "-route 1001"),
        "class guards before path routes: {v:?}"
    );
    assert!(
        v.iter().filter(|x| x.starts_with("-1")).count()
            == before.rules.iter().filter(|r| r.family == Family::V6).count()
    );
    let mut done = s.clone();
    apply(&mut done, &v4_only, &ops);
    let again = diff(
        &done,
        &DiffInput {
            layout: Layout::of(&v4_only),
            protocol: 249,
            families: &[Family::V4],
            before_nft: &after,
            desired: &after,
            nft_pending: false,
            phase: Phase::Active,
            managed: true,
            elements: &BTreeSet::new(),
            withdrawals_only: false,
        },
    );
    assert!(again.is_empty(), "converged: {again:?}");
}

// ------------------------------------------------- design note 7, D3 to D6

/// A router with two uplinks and local `user` policies (FR-POL-4).
fn local_config(policies: &[(&str, u32, &str)]) -> Resolved {
    let mut text = CONFIG.to_owned();
    for (name, uid, uplink) in policies {
        text += &format!(
            "[[policy]]\nname = \"{name}\"\nscope = \"local\"\nuser = {uid}\nuplink = \"{uplink}\"\nfallback = \"block\"\n"
        );
    }
    config::resolved(&text)
}

fn diff_in(
    system: &System,
    cfg: &Resolved,
    desired: &Desired,
    phase: Phase,
    managed: bool,
    nft_pending: bool,
    elements: &BTreeSet<(u32, u32)>,
) -> Vec<Op> {
    diff(
        system,
        &DiffInput {
            layout: Layout::of(cfg),
            protocol: 249,
            families: &[Family::V4],
            before_nft: desired,
            desired,
            nft_pending,
            phase,
            managed,
            elements,
            withdrawals_only: false,
        },
    )
}

/// The desired state of `cfg` with the guard the State adds (FR-REC-3).
fn guarded(system: &System, cfg: &Resolved, phase: Phase) -> Desired {
    let mut i = input(&[1, 2]);
    i.interfaces = Input::configured_interfaces(cfg);
    let mut d = plan::plan(cfg, &i);
    for f in guarded_families(system, Layout::of(cfg), 249, &d, phase, &BTreeSet::new(), None) {
        d.rules.insert(Layout::of(cfg).transition_guard(f));
    }
    d
}

/// The view after a cold installation of `cfg`.
fn installed(cfg: &Resolved) -> System {
    let d = guarded(&System::default(), cfg, Phase::Installing);
    let mut s = System::default();
    let ops = diff_in(&s, cfg, &d, Phase::Installing, true, true, &BTreeSet::new());
    apply(&mut s, cfg, &ops);
    s
}

/// FR-REC-1: at a cold installation the local policy pairs are step 5's,
/// before the final guard and the table, each second rule before its
/// lookup rule, and no transition guard.
#[test]
fn cold_installation_installs_local_policies_before_the_table() {
    let cfg = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let d = guarded(&System::default(), &cfg, Phase::Installing);
    let v = rule_kinds(&diff_in(
        &System::default(),
        &cfg,
        &d,
        Phase::Installing,
        true,
        true,
        &BTreeSet::new(),
    ));
    assert!(!v.iter().any(|x| x == "+TransitionGuard"), "{v:?}");
    assert!(position(&v, "+LocalPolicyEnd(1)") < position(&v, "+LocalPolicyLookup(1)"));
    assert!(position(&v, "+LocalPolicyLookup(1)") < position(&v, "+FinalGuard"));
    assert_eq!(v.last().unwrap(), "nft");
}

/// FR-REC-3: a policy appended at the end needs no guard; its rules follow
/// the replacement that adds its filter, the second rule first.
#[test]
fn an_appended_local_policy_follows_the_table_without_the_guard() {
    let before = local_config(&[("a", 34, "a")]);
    let s = installed(&before);
    let after = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let d = guarded(&s, &after, Phase::Active);
    assert!(!d.rules.iter().any(|r| r.kind == RuleKind::TransitionGuard));
    let v = rule_kinds(&diff_in(&s, &after, &d, Phase::Active, true, true, &BTreeSet::new()));
    let nft = position(&v, "nft");
    assert!(nft < position(&v, "+LocalPolicyEnd(1)"), "{v:?}");
    assert!(position(&v, "+LocalPolicyEnd(1)") < position(&v, "+LocalPolicyLookup(1)"));
    // External mode: no table, no deferral.
    let v = rule_kinds(&diff_in(&s, &after, &d, Phase::Active, false, false, &BTreeSet::new()));
    // (The selection of b's policy comes first, FR-REC-3.)
    assert_eq!(
        v,
        [
            "+SelectionLookup(Number(2))",
            "+LocalPolicyEnd(1)",
            "+LocalPolicyLookup(1)"
        ]
    );
}

/// FR-REC-3: removing the last policy needs no guard; its rules go before
/// the replacement that removes its filter, the lookup rule first.
#[test]
fn a_trailing_local_policy_is_removed_before_the_table() {
    let before = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let s = installed(&before);
    let after = local_config(&[("a", 34, "a")]);
    let d = guarded(&s, &after, Phase::Active);
    assert!(!d.rules.iter().any(|r| r.kind == RuleKind::TransitionGuard));
    let v = rule_kinds(&diff_in(&s, &after, &d, Phase::Active, true, true, &BTreeSet::new()));
    // The lookup rule before its second rule; the selection that only b
    // used goes after the table (FR-REC-3).
    assert_eq!(v, ["-1502", "-1503", "nft", "-1402"]);
}

/// FR-REC-3: a rewrite installs the guard first, replaces the table, then
/// changes the policy rules, and removes the guard only once they are
/// consistent; the guard stays through every intermediate state, a
/// restart included, though the remaining change then reads as an append.
#[test]
fn a_local_policy_rewrite_is_guarded_until_consistent() {
    let before = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let mut s = installed(&before);
    // A policy inserted first: every slot changes.
    let after = local_config(&[("z", 36, "b"), ("a", 34, "a"), ("b", 35, "b")]);
    let d = guarded(&s, &after, Phase::Active);
    assert!(d.rules.iter().any(|r| r.kind == RuleKind::TransitionGuard));
    let ops = diff_in(&s, &after, &d, Phase::Active, true, true, &BTreeSet::new());
    let v = rule_kinds(&ops);
    let nft = position(&v, "nft");
    assert!(position(&v, "+TransitionGuard") < nft, "{v:?}");
    assert!(
        v[..nft]
            .iter()
            .all(|x| !x.contains("LocalPolicy") && !x.starts_with("-15")),
        "{v:?}"
    );
    // Up to the table, then the table applied.
    let at = ops.iter().position(|o| matches!(o, Op::ApplyNft)).unwrap();
    apply(&mut s, &after, &ops[..at]);
    let d = guarded(&s, &after, Phase::Active);
    let ops = diff_in(&s, &after, &d, Phase::Active, true, false, &BTreeSet::new());
    // The deletions only (as if the additions failed): still guarded.
    let deletes: Vec<Op> = ops.iter().filter(|o| matches!(o, Op::DeleteRule(_))).cloned().collect();
    let mut partial = s.clone();
    apply(&mut partial, &after, &deletes);
    assert!(
        guarded(&partial, &after, Phase::Active)
            .rules
            .iter()
            .any(|r| r.kind == RuleKind::TransitionGuard),
        "a prefix of the new policies with the guard observed stays guarded"
    );
    // Everything applied: the guard goes, last.
    apply(&mut s, &after, &ops);
    let d = guarded(&s, &after, Phase::Active);
    assert!(!d.rules.iter().any(|r| r.kind == RuleKind::TransitionGuard));
    let v = rule_kinds(&diff_in(&s, &after, &d, Phase::Active, true, false, &BTreeSet::new()));
    assert_eq!(v, ["-1468"]);
}

/// The transport of the next tests' WireGuard overlay (id 6, routed through
/// table 51820) under CONFIG's default `fwmark_mask`: the fixed mask is
/// every bit outside the field (FR-ROUTE-7, `nft::transport_masks`).
const TRANSPORT: (u32, u32) = (0x0000_ca6c, 0x00ff_ffff);

fn with_overlay(cfg: &Resolved, derived: bool) -> Desired {
    let mut i = input(&[1, 2]);
    i.interfaces = Input::configured_interfaces(cfg);
    i.overlays = vec![plan::OverlayInput {
        waits: false,
        id: id(6),
        derived: derived.then_some(Derivation {
            transport: TRANSPORT,
            table: 51820,
        }),
    }];
    plan::plan(cfg, &i)
}

/// FR-REC-2: a derived overlay's rules wait for its transport's set
/// element; then the bypass, local and default escapes precede its pinned
/// rule and lookups, and the path and source escapes follow its pinned rule
/// (their places of FR-REC-1 step 5).
#[test]
fn a_derived_overlay_follows_its_element_then_its_escapes() {
    let cfg = config::resolved(CONFIG);
    let s = installed(&cfg);
    let d = with_overlay(&cfg, true);
    let v = rule_kinds(&diff_in(&s, &cfg, &d, Phase::Active, true, true, &BTreeSet::new()));
    assert_eq!(v, ["nft"], "only the element first: {v:?}");
    let v = rule_kinds(&diff_in(&s, &cfg, &d, Phase::Active, true, false, &[TRANSPORT].into()));
    let pinned = position(&v, "+PinnedLookup(UplinkId(6))");
    for e in ["+BypassEscape", "+LocalEscape", "+DefaultEscape"] {
        assert!(position(&v, e) < pinned, "{e} before the pinned rule: {v:?}");
    }
    assert!(pinned < position(&v, "+OverlayDefault(0)"));
    for e in ["+PathEscape", "+SourceEscape"] {
        assert!(pinned < position(&v, e), "{e} after the pinned rule: {v:?}");
    }
    // A repair or a partial adoption never opens the gate; external mode
    // has no element to wait for.
    assert_eq!(
        rule_kinds(&diff_in(&s, &cfg, &d, Phase::Repairing, true, true, &BTreeSet::new())),
        ["nft"]
    );
    assert!(diff_in(&s, &cfg, &d, Phase::Active, false, false, &BTreeSet::new()).len() > 3);
}

/// FR-REC-2: a lost overlay's lookups and pinned rule go first, then its
/// escapes, all before the table; the element stays while an escape is
/// observed.
#[test]
fn a_lost_overlay_loses_lookups_then_escapes_then_its_element() {
    let cfg = config::resolved(CONFIG);
    let mut s = installed(&cfg);
    let d = with_overlay(&cfg, true);
    let ops = diff_in(&s, &cfg, &d, Phase::Active, true, false, &[TRANSPORT].into());
    apply(&mut s, &cfg, &ops);
    let layout = Layout::of(&cfg);
    assert_eq!(escaped_transports(&s, layout, 249), [TRANSPORT].into());
    let lost = with_overlay(&cfg, false);
    let ops = diff_in(&s, &cfg, &lost, Phase::Active, true, true, &[TRANSPORT].into());
    let v = rule_kinds(&ops);
    let nft = position(&v, "nft");
    let escapes = ["-1101", "-1467", "-1580"].map(|e| position(&v, e));
    for l in ["-1105", "-1206", "-1584"] {
        assert!(
            escapes.iter().all(|e| position(&v, l) < *e),
            "{l} before the escapes: {v:?}"
        );
    }
    assert!(escapes.iter().all(|e| *e < nft), "{v:?}");
    apply(&mut s, &cfg, &ops);
    assert!(escaped_transports(&s, layout, 249).is_empty());
}

/// PKC-15: rules at the escapes' priorities without an escape's shape (a
/// guard-shaped rule, an unreachable one) or with a zero selector never
/// contribute a transport selector, so that no such element enters the
/// kill switch's transport sets.
#[test]
fn a_malformed_escape_contributes_no_transport() {
    let cfg = config::resolved(CONFIG);
    let mut s = installed(&cfg);
    let layout = Layout::of(&cfg);
    for (priority, action, fwmark) in [
        // Guard-shaped, with a non-zero transport part: has_role alone
        // refuses it.
        (1264, plan::Action::Unreachable, (0x0100_ca6c, 0xc1ff_ffff)),
        (1364, plan::Action::Unreachable, (0, 0x00ff_ffff)),
        // Escape-shaped, with a zero selector: the non-zero rule alone
        // refuses it.
        (1467, plan::Action::Goto(1578), (0, 0x00ff_ffff)),
    ] {
        let rule = plan::Rule {
            family: Family::V4,
            priority,
            selector: plan::Selector {
                fwmark: Some(fwmark),
                ..Default::default()
            },
            action,
            kind: RuleKind::PathEscape,
        };
        s.apply(
            &scope(&cfg),
            &RouteNetlinkMessage::NewRule(crate::netlink::msg::rule_message(&rule, 249)),
        );
    }
    assert_eq!(
        observed_rules(&s, layout, 249)
            .iter()
            .filter(|o| [1264, 1364, 1467].contains(&o.priority))
            .count(),
        3
    );
    assert!(escaped_transports(&s, layout, 249).is_empty());
}

/// FR-REC-8: in a partial state the missing landing comes first, before
/// the deletions and lookup rules of the configuration's change, which
/// keep their runtime order (PK7-D18).
#[test]
fn a_partial_state_installs_its_missing_landing_first() {
    let before = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let mut s = installed(&before);
    let after = local_config(&[("a", 34, "a")]);
    let landing = s
        .rules
        .iter()
        .position(|r| Layout::of(&before).kind(r.priority) == Some(RuleKind::DefaultLanding))
        .unwrap();
    s.rules.remove(landing);
    let d = guarded(&s, &after, Phase::Repairing);
    let v = rule_kinds(&diff_in(&s, &after, &d, Phase::Repairing, true, true, &BTreeSet::new()));
    assert_eq!(v, ["+DefaultLanding", "-1502", "-1503", "nft", "-1402"], "{v:?}");
}

/// FR-REC-8: what a partial state misses comes in its order (routes,
/// guards and landings, lookup rules, the final guard) before the
/// configuration's change (PK7-D23).
#[test]
fn a_partial_state_restores_in_fr_rec_8_order() {
    let before = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let mut s = installed(&before);
    let after = local_config(&[("a", 34, "a")]);
    let layout = Layout::of(&before);
    let kind = |r: &crate::netlink::msg::ObservedRule| layout.kind(r.priority);
    s.rules.retain(|r| {
        !matches!(
            kind(r),
            Some(RuleKind::PathGuard | RuleKind::SelectionLookup(_) | RuleKind::FinalGuard)
        )
    });
    let route = s.routes.keys().find(|k| layout.is_path_table(k.1)).copied().unwrap();
    s.routes.remove(&route);
    let d = guarded(&s, &after, Phase::Repairing);
    let v = rule_kinds(&diff_in(&s, &after, &d, Phase::Repairing, true, true, &BTreeSet::new()));
    let route = position(&v, &format!("route {}", route.1));
    let guard = position(&v, "+PathGuard");
    let lookup = v.iter().position(|x| x.starts_with("+SelectionLookup")).unwrap();
    let last = position(&v, "+FinalGuard");
    let change = position(&v, "-1502");
    assert!(
        route < guard && guard < lookup && lookup < last && last < change,
        "{v:?}"
    );
}

/// FR-REC-2, AS-79's order: when an uplink's interface changes name, the
/// rule for its interface-bound lookups under the new name is added before
/// the old one is removed, and the table is replaced between them.
#[test]
fn a_renamed_interface_gets_its_new_rule_before_the_old_one_goes() {
    let before = config::resolved(CONFIG);
    let s = installed(&before);
    let after = config::resolved(&CONFIG.replace("\"wana\"", "\"wana2\""));
    let mut i = input(&[1, 2]);
    i.interfaces = Input::configured_interfaces(&after);
    let d = plan::plan(&after, &i);
    let ops = diff_in(&s, &after, &d, Phase::Active, true, true, &BTreeSet::new());
    let v = rule_kinds(&ops);
    let add = position(&v, "+InterfaceLookup");
    let nft = position(&v, "nft");
    let del = v.iter().position(|x| x == "-1466").expect("the old rule removed");
    assert!(add < nft && nft < del, "{v:?}");
}

/// PK7-D16: a guard a third party deleted in the middle of a rewrite comes
/// back by the State's intent, although the rest then reads as an append.
#[test]
fn a_deleted_guard_comes_back_by_intent() {
    let before = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let mut s = installed(&before);
    let after = local_config(&[("z", 36, "b"), ("a", 34, "a"), ("b", 35, "b")]);
    let d = guarded(&s, &after, Phase::Active);
    let ops = diff_in(&s, &after, &d, Phase::Active, true, false, &BTreeSet::new());
    // The guard, the table (applied), then only the deletions.
    let done: Vec<Op> = ops
        .into_iter()
        .filter(|o| match o {
            Op::AddRule(r) => r.kind == RuleKind::TransitionGuard,
            o => matches!(o, Op::DeleteRule(_)),
        })
        .collect();
    apply(&mut s, &after, &done);
    let layout = Layout::of(&after);
    s.rules
        .retain(|r| layout.kind(r.priority) != Some(RuleKind::TransitionGuard));
    let plain = plan::plan(&after, &{
        let mut i = input(&[1, 2]);
        i.interfaces = Input::configured_interfaces(&after);
        i
    });
    let none = BTreeSet::new();
    assert!(
        guarded_families(&s, layout, 249, &plain, Phase::Active, &none, None).is_empty(),
        "without the intent the rest reads as an append"
    );
    assert_eq!(
        guarded_families(&s, layout, 249, &plain, Phase::Active, &[Family::V4].into(), None),
        [Family::V4].into()
    );
}

/// PK7-F11, PK7-R7: rules of a local policy that the last applied
/// generation already had, deleted by a third party, are a repair, not a
/// rewrite: no guard (also for a whole middle policy). Without that
/// generation (a start), or when a reload changes the missing policy, the
/// change is guarded.
#[test]
fn a_repaired_local_policy_rule_needs_no_guard() {
    let cfg = local_config(&[("a", 34, "a"), ("b", 35, "b"), ("c", 36, "a")]);
    let mut s = installed(&cfg);
    let layout = Layout::of(&cfg);
    let desired = |cfg: &Resolved| {
        plan::plan(cfg, &{
            let mut i = input(&[1, 2]);
            i.interfaces = Input::configured_interfaces(cfg);
            i
        })
    };
    let plain = desired(&cfg);
    let none = BTreeSet::new();
    let take = |s: &mut System, kind: RuleKind| {
        let i = s
            .rules
            .iter()
            .position(|r| layout.kind(r.priority) == Some(kind))
            .expect("installed");
        s.rules.remove(i);
    };
    let guards = |s: &System, d: &Desired, applied: Option<&BTreeSet<Rule>>| {
        guarded_families(s, layout, 249, d, Phase::Active, &none, applied)
    };
    take(&mut s, RuleKind::LocalPolicyLookup(1));
    assert!(guards(&s, &plain, Some(&plain.rules)).is_empty(), "a repair");
    assert_eq!(guards(&s, &plain, None), [Family::V4].into(), "at a start");
    take(&mut s, RuleKind::LocalPolicyEnd(1));
    assert!(
        guards(&s, &plain, Some(&plain.rules)).is_empty(),
        "a whole middle policy repaired"
    );
    // A reload changing the policy whose lookup rule is missing: guarded.
    let mut s = installed(&cfg);
    take(&mut s, RuleKind::LocalPolicyLookup(1));
    let changed = desired(&local_config(&[("a", 34, "a"), ("b", 35, "a"), ("c", 36, "a")]));
    assert_eq!(
        guards(&s, &changed, Some(&plain.rules)),
        [Family::V4].into(),
        "a change of the policy"
    );
}

/// PK7-R6, PK7-R11: while the global settings are not applied (FR-DISC-7),
/// a pass only withdraws: the balancing route loses the members no longer
/// wanted (one member left is a single-path route), or goes when none is
/// left; nothing is added, no rule changes, no nftables step.
#[test]
fn a_gated_pass_only_withdraws() {
    let cfg = config::resolved(CONFIG);
    let gated = |system: &System, d: &Desired| {
        diff(
            system,
            &DiffInput {
                layout: Layout::of(&cfg),
                protocol: 249,
                families: &[Family::V4],
                before_nft: d,
                desired: d,
                nft_pending: true,
                phase: Phase::Active,
                managed: true,
                elements: &BTreeSet::new(),
                withdrawals_only: true,
            },
        )
    };
    let mut s = System::default();
    let two = plan::plan(&cfg, &input(&[1, 2]));
    apply(&mut s, &cfg, &diff_for(&System::default(), &cfg, &two, &two, false));
    // [A, B] to [B]: B alone, as a single-path route.
    let mut b_only = input(&[1, 2]);
    b_only.active.insert(Family::V4, [id(2)].into());
    let d = plan::plan(&cfg, &b_only);
    let ops = gated(&s, &d);
    let balancing: Vec<&Route> = ops
        .iter()
        .filter_map(|o| match o {
            Op::ReplaceRoute(r) if r.table == 1000 => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(balancing.len(), 1, "{ops:?}");
    assert_eq!(balancing[0], &d.routes[&(Family::V4, 1000, None)], "{ops:?}");
    assert!(
        ops.iter()
            .all(|o| matches!(o, Op::ReplaceRoute(_) | Op::DeleteRoute { .. })),
        "{ops:?}"
    );
    // [A] to [B]: B waits, A goes: the route is deleted.
    let mut s = System::default();
    let mut a_only = input(&[1, 2]);
    a_only.active.insert(Family::V4, [id(1)].into());
    let a = plan::plan(&cfg, &a_only);
    apply(&mut s, &cfg, &diff_for(&System::default(), &cfg, &a, &a, false));
    let v = rule_kinds(&gated(&s, &d));
    assert_eq!(v, ["-route 1000"], "{v:?}");
    // Nothing to withdraw: nothing at all.
    assert!(gated(&s, &a).is_empty());
}

/// An append interrupted after the new policy's second rule (its lookup
/// rule failed) is still an append: no guard. At a start (no applied
/// generation) the same state is guarded, and so is the last policy whose
/// lookup rule is missing when a reload changes it (PK7-R16).
#[test]
fn an_interrupted_append_needs_no_guard() {
    let before = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let after = local_config(&[("a", 34, "a"), ("b", 35, "b"), ("c", 36, "a")]);
    let desired = |cfg: &Resolved| {
        plan::plan(cfg, &{
            let mut i = input(&[1, 2]);
            i.interfaces = Input::configured_interfaces(cfg);
            i
        })
    };
    let mut s = installed(&before);
    let d = guarded(&s, &after, Phase::Active);
    let ops = diff_in(&s, &after, &d, Phase::Active, true, false, &BTreeSet::new());
    let end: Vec<Op> = ops
        .into_iter()
        .filter(|o| matches!(o, Op::AddRule(r) if r.kind == RuleKind::LocalPolicyEnd(2)))
        .collect();
    assert_eq!(end.len(), 1);
    apply(&mut s, &after, &end);
    let layout = Layout::of(&after);
    let none = BTreeSet::new();
    let old = desired(&before);
    let new = desired(&after);
    let guards = |s: &System, d: &Desired, applied: Option<&BTreeSet<Rule>>| {
        guarded_families(s, layout, 249, d, Phase::Active, &none, applied)
    };
    assert!(guards(&s, &new, Some(&old.rules)).is_empty(), "an append");
    assert_eq!(guards(&s, &new, None), [Family::V4].into(), "at a start");
    // The last policy's lookup rule deleted, then the policy changed.
    let mut s = installed(&before);
    let i = s
        .rules
        .iter()
        .position(|r| layout.kind(r.priority) == Some(RuleKind::LocalPolicyLookup(1)))
        .expect("installed");
    s.rules.remove(i);
    let changed = desired(&local_config(&[("a", 34, "a"), ("b", 35, "a")]));
    assert_eq!(guards(&s, &changed, Some(&old.rules)), [Family::V4].into(), "a change");
}

/// Transport selectors, `(value, mask)`.
type Elements = BTreeSet<(u32, u32)>;

/// A scenario of the orders golden, run pass by pass as the State runs it
/// (CG-R10, CG-F4): each pass's operations up to and including the
/// nftables step are applied, and the step completes before the next pass,
/// which then has the table applied (with `elements.1`). The installation
/// phase ends with the table; the repair phase with the first pass that
/// has no addition left (design note 7, the classification).
struct Passes<'a> {
    cfg: &'a Resolved,
    families: &'a [Family],
    phase: Phase,
    /// Whether the desired table differs from the applied one, in the view
    /// before its step (a lost overlay's element stays while its escapes
    /// are observed, FR-REC-2).
    nft_pending: &'a dyn Fn(&System) -> bool,
    /// The transport elements the applied table holds before and after its
    /// step.
    elements: (Elements, Elements),
    /// The desired state counted on before the step, when it differs
    /// (FR-REC-3: paths whose assignments the table does not hold yet).
    before: Option<Desired>,
    withdrawals_only: bool,
}

impl Passes<'_> {
    fn new<'a>(cfg: &'a Resolved, phase: Phase, nft_pending: &'a dyn Fn(&System) -> bool) -> Passes<'a> {
        Passes {
            cfg,
            families: &[Family::V4],
            phase,
            nft_pending,
            elements: (BTreeSet::new(), BTreeSet::new()),
            before: None,
            withdrawals_only: false,
        }
    }

    /// Runs the passes from `s` to the desired state that `desired` gives
    /// for the view, the phase and the guard's intent (FR-REC-3, PK7-D16);
    /// the passes until nothing is left.
    fn run(
        mut self,
        s: &mut System,
        desired: &dyn Fn(&System, Phase, &mut BTreeSet<Family>) -> Desired,
    ) -> Vec<Vec<Op>> {
        let mut out = Vec::new();
        let mut applied = false;
        let mut intent = BTreeSet::new();
        for _ in 0..12 {
            let d = desired(s, self.phase, &mut intent);
            let pending = !applied && (self.nft_pending)(s);
            let ops = diff(
                s,
                &DiffInput {
                    layout: Layout::of(self.cfg),
                    protocol: 249,
                    families: self.families,
                    before_nft: if pending {
                        self.before.as_ref().unwrap_or(&d)
                    } else {
                        &d
                    },
                    desired: &d,
                    nft_pending: pending,
                    phase: self.phase,
                    managed: true,
                    elements: if applied { &self.elements.1 } else { &self.elements.0 },
                    withdrawals_only: self.withdrawals_only,
                },
            );
            if ops.is_empty() {
                if self.phase == Phase::Repairing {
                    self.phase = Phase::Active;
                    continue;
                }
                return out;
            }
            let ops: Vec<Op> = match ops.iter().position(|o| matches!(o, Op::ApplyNft)) {
                Some(at) => {
                    applied = true;
                    if self.phase == Phase::Installing {
                        self.phase = Phase::Active;
                    }
                    ops[..=at].to_vec()
                }
                None => ops,
            };
            if self.phase == Phase::Repairing && !ops.iter().any(|o| matches!(o, Op::AddRule(_))) {
                self.phase = Phase::Active;
            }
            apply(s, self.cfg, &ops);
            out.push(ops);
            if self.withdrawals_only {
                return out;
            }
        }
        panic!("the passes do not converge: {out:?}");
    }
}

/// The desired state of `cfg` for every path of `input(&[1, 2])`, with the
/// transition guard while the State's intent holds it (FR-REC-3).
fn guarded_plan(
    cfg: &Resolved,
    applied: Option<&BTreeSet<Rule>>,
) -> impl Fn(&System, Phase, &mut BTreeSet<Family>) -> Desired {
    let layout = Layout::of(cfg);
    let mut i = input(&[1, 2]);
    i.interfaces = Input::configured_interfaces(cfg);
    let plain = plan::plan(cfg, &i);
    let applied = applied.cloned();
    move |s, phase, intent| {
        let mut d = plain.clone();
        *intent = guarded_families(s, layout, 249, &d, phase, intent, applied.as_ref());
        for f in intent.iter() {
            d.rules.insert(layout.transition_guard(*f));
        }
        d
    }
}

/// The orders of FR-REC-1 to FR-REC-4, FR-REC-8 and FR-REC-9 and FR-DISC-7's
/// withdrawals, pass by pass, as the operations' text: the golden file
/// `tests/golden/orders.ops` pins them for the core freeze (a change to an
/// order is a named diff; `POLYWAN_BLESS=1` rewrites the file).
#[test]
fn orders_match_the_golden() {
    let mut out = String::new();
    let mut section = |title: &str, passes: &[Vec<Op>]| {
        out.push_str(&format!("## {title}\n"));
        for (n, ops) in passes.iter().enumerate() {
            out.push_str(&format!("# pass {}\n", n + 1));
            for op in ops {
                out.push_str(&format!("{op}\n"));
            }
        }
        out.push('\n');
    };
    let fixed = |d: Desired| move |_: &System, _: Phase, _: &mut BTreeSet<Family>| d.clone();
    let yes = |_: &System| true;
    let no = |_: &System| false;
    // FR-REC-1: cold installations.
    let cfg = config::resolved(CONFIG);
    let both = plan::plan(&cfg, &input(&[1, 2]));
    let mut s = System::default();
    let p = Passes::new(&cfg, Phase::Installing, &yes).run(&mut s, &fixed(both.clone()));
    section("cold installation, two uplinks (FR-REC-1)", &p);
    // With local policies and a derived overlay: the policies' pairs and
    // the overlay's rules in FR-REC-1 step 5's order before the table,
    // which brings the transport's element (no gate, no guard).
    let locals = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let mut i = input(&[1, 2]);
    i.interfaces = Input::configured_interfaces(&locals);
    i.overlays = vec![plan::OverlayInput {
        waits: false,
        id: id(6),
        derived: Some(Derivation {
            transport: TRANSPORT,
            table: 51820,
        }),
    }];
    let d = plan::plan(&locals, &i);
    let mut p = Passes::new(&locals, Phase::Installing, &yes);
    p.elements.1 = [TRANSPORT].into();
    section(
        "cold installation, local policies and a derived overlay (FR-REC-1)",
        &p.run(&mut System::default(), &fixed(d)),
    );
    // Both families: the family before the priority in each step.
    let dual = config::resolved(DUAL);
    let dual_desired = plan::plan(&dual, &dual_input());
    let mut dual_system = System::default();
    let mut p = Passes::new(&dual, Phase::Installing, &yes);
    p.families = &[Family::V4, Family::V6];
    section(
        "cold installation, both families (FR-REC-1)",
        &p.run(&mut dual_system, &fixed(dual_desired)),
    );
    // FR-REC-2: a path no longer ready, an address change.
    let one = plan::plan(&cfg, &input(&[1]));
    let mut t = s.clone();
    section(
        "uplink b no longer ready (FR-REC-2)",
        &Passes::new(&cfg, Phase::Active, &no).run(&mut t, &fixed(one)),
    );
    let mut i = input(&[1, 2]);
    i.paths.insert(
        PathKey {
            uplink: id(1),
            family: Family::V4,
        },
        ready(5, [192, 0, 3, 77]),
    );
    let mut t = s.clone();
    section(
        "uplink a's address changed (FR-REC-2)",
        &Passes::new(&cfg, Phase::Active, &no).run(&mut t, &fixed(plan::plan(&cfg, &i))),
    );
    // FR-REC-2, AS-79: an interface renamed by a reload.
    let renamed = config::resolved(&CONFIG.replace("\"wana\"", "\"wana2\""));
    let mut i = input(&[1, 2]);
    i.interfaces = Input::configured_interfaces(&renamed);
    let mut t = installed(&cfg);
    section(
        "uplink a's interface renamed (FR-REC-2)",
        &Passes::new(&renamed, Phase::Active, &yes).run(&mut t, &fixed(plan::plan(&renamed, &i))),
    );
    // FR-REC-3: an uplink added, then removed, by reloads.
    let only_a = config::resolved(&CONFIG[..CONFIG.find("[[uplink]]\nname = \"b\"").unwrap()]);
    let a = plan::plan(&only_a, &input(&[1]));
    let mut t = System::default();
    Passes::new(&only_a, Phase::Installing, &yes).run(&mut t, &fixed(a.clone()));
    let mut before = both.clone();
    before
        .routes
        .insert((Family::V4, 1000, None), a.routes[&(Family::V4, 1000, None)].clone());
    let mut p = Passes::new(&cfg, Phase::Active, &yes);
    p.before = Some(before);
    section(
        "uplink b added by reload (FR-REC-3)",
        &p.run(&mut t, &fixed(both.clone())),
    );
    section(
        "uplink b removed by reload (FR-REC-3)",
        &Passes::new(&only_a, Phase::Active, &yes).run(&mut t, &fixed(a)),
    );
    // FR-REC-3: a selection added, then removed, by reloads.
    let policies = |names: &[&str]| -> String {
        names
            .iter()
            .map(|u| format!("[[policy]]\nname = \"to {u}\"\nprotocol = \"tcp\"\nuplink = \"{u}\"\n"))
            .collect()
    };
    let one_policy = config::resolved(&format!("{CONFIG}{}", policies(&["b"])));
    let two_policies = config::resolved_after(&format!("{CONFIG}{}", policies(&["b", "a"])), &one_policy);
    let back = config::resolved_after(&format!("{CONFIG}{}", policies(&["b"])), &two_policies);
    let selected = |cfg: &Resolved| {
        let mut i = input(&[1, 2]);
        i.selected = cfg
            .selections
            .iter()
            .map(|sel| ((sel.number, Family::V4), [sel.tiers[0][0]].into()))
            .collect();
        plan::plan(cfg, &i)
    };
    let mut t = System::default();
    Passes::new(&one_policy, Phase::Installing, &yes).run(&mut t, &fixed(selected(&one_policy)));
    section(
        "selection uplink:a added by reload (FR-REC-3)",
        &Passes::new(&two_policies, Phase::Active, &yes).run(&mut t, &fixed(selected(&two_policies))),
    );
    section(
        "selection uplink:a removed by reload (FR-REC-3)",
        &Passes::new(&back, Phase::Active, &yes).run(&mut t, &fixed(selected(&back))),
    );
    section("cleanup (FR-REC-4)", &[teardown(&s, &[(Layout::of(&cfg), 249)])]);
    // FR-REC-9: IPv6 handed back.
    let v4_only = config::resolved(&DUAL.replace("[uplink.ipv6]\nnat = \"masquerade\"\n", ""));
    let mut i = dual_input();
    i.paths.retain(|k, _| k.family == Family::V4);
    i.active.remove(&Family::V6);
    let after = plan::plan(&v4_only, &i);
    section(
        "IPv6 handed back (FR-REC-9)",
        &Passes::new(&v4_only, Phase::Active, &yes).run(&mut dual_system, &fixed(after)),
    );
    // FR-REC-3's local policies: appended and removed at the end without
    // the guard; one inserted first, guarded until the guard's removal.
    let one = local_config(&[("a", 34, "a")]);
    let two = local_config(&[("a", 34, "a"), ("b", 35, "b")]);
    let three = local_config(&[("z", 36, "b"), ("a", 34, "a"), ("b", 35, "b")]);
    let rules = |cfg: &Resolved| guarded_plan(cfg, None)(&System::default(), Phase::Active, &mut BTreeSet::new()).rules;
    let mut t = installed(&one);
    section(
        "local policy appended, no guard (FR-REC-3)",
        &Passes::new(&two, Phase::Active, &yes).run(&mut t, &guarded_plan(&two, Some(&rules(&one)))),
    );
    section(
        "local policy inserted first, guarded (FR-REC-3)",
        &Passes::new(&three, Phase::Active, &yes).run(&mut t, &guarded_plan(&three, Some(&rules(&two)))),
    );
    let mut t = installed(&two);
    section(
        "trailing local policy removed, no guard (FR-REC-3)",
        &Passes::new(&one, Phase::Active, &yes).run(&mut t, &guarded_plan(&one, Some(&rules(&two)))),
    );
    // FR-REC-2: an overlay derived from its element, then lost: lookups,
    // escapes, then the element once no escape is observed.
    let mut t = installed(&cfg);
    let mut p = Passes::new(&cfg, Phase::Active, &yes);
    p.elements.1 = [TRANSPORT].into();
    section(
        "overlay derived (FR-REC-2)",
        &p.run(&mut t, &fixed(with_overlay(&cfg, true))),
    );
    // Design note 9 (PK9-D13): an overlay derived from the view, the pass's
    // one producer snapshot giving both the planner's overlays and the
    // table's transport element: the element in the deriving pass, the
    // escapes and lookups once it is applied.
    let wg = config::resolved(&format!("{CONFIG}[[overlay]]\ninterface = \"wg0\"\n"));
    let mut w = installed(&wg);
    w.links.insert(
        9,
        crate::netlink::msg::ObservedLink {
            index: 9,
            name: "wg0".into(),
            up: true,
            lower_up: true,
            point_to_point: true,
            kind: Some("wireguard".into()),
            ppp: false,
            mtu: Some(1420),
            stack: Default::default(),
            permanent_address: None,
        },
    );
    let mut tunnel = crate::netlink::msg::ObservedRoute::parse(&crate::netlink::msg::route_message(
        &plan::Route {
            family: Family::V4,
            table: 51820,
            destination: None,
            source: None,
            nexthops: vec![plan::NextHop {
                ifindex: 9,
                gateway: None,
                onlink: false,
                weight: 1,
            }],
        },
        3,
    ))
    .unwrap();
    tunnel.metric = 0;
    w.insert_route(&crate::system::Scope::of(&wg), tunnel);
    let header = crate::netlink::wireguard::Header {
        fwmark: 0xca6c,
        listen_port: 51820,
    };
    let mut producers =
        crate::overlay::track::Tracker::new([("wg0".to_owned(), (9, crate::overlay::Device::Read(header)))].into());
    producers.derive(&wg, &w);
    let mut i = input(&[1, 2]);
    i.interfaces = Input::configured_interfaces(&wg);
    i.overlays = producers.inputs();
    let mut p = Passes::new(&wg, Phase::Active, &yes);
    p.elements.1 = producers.transports();
    assert_eq!(p.elements.1, [(0xca6c, 0x00ff_ffff)].into());
    section(
        "overlay derived from the view, one producer snapshot (PK9-D13)",
        &p.run(&mut w, &fixed(plan::plan(&wg, &i))),
    );
    let layout = Layout::of(&cfg);
    let escapes_gone = |s: &System| escaped_transports(s, layout, 249).is_empty();
    let mut p = Passes::new(&cfg, Phase::Active, &escapes_gone);
    p.elements.0 = [TRANSPORT].into();
    section(
        "overlay lost (FR-REC-2)",
        &p.run(&mut t, &fixed(with_overlay(&cfg, false))),
    );
    // FR-REC-3: an overlay added by a reload (its assignments and sets with
    // the table, no rule before its derivation), then removed by one while
    // derived: lookups and escapes before the table that drops its sets.
    let mut t = installed(&cfg);
    section(
        "overlay added by reload (FR-REC-3)",
        &Passes::new(&cfg, Phase::Active, &yes).run(&mut t, &fixed(with_overlay(&cfg, false))),
    );
    let mut p = Passes::new(&cfg, Phase::Active, &yes);
    p.elements.1 = [TRANSPORT].into();
    p.run(&mut t, &fixed(with_overlay(&cfg, true)));
    let mut no_overlay = input(&[1, 2]);
    no_overlay.interfaces = Input::configured_interfaces(&cfg);
    let no_overlay = plan::plan(&cfg, &no_overlay);
    let mut p = Passes::new(&cfg, Phase::Active, &yes);
    p.elements = ([TRANSPORT].into(), BTreeSet::new());
    section(
        "derived overlay removed by reload (FR-REC-3)",
        &p.run(&mut t, &fixed(no_overlay)),
    );
    // FR-REC-8: a partial state restored before the change of a reload.
    let mut t = installed(&two);
    t.rules.retain(|r| {
        !matches!(
            Layout::of(&two).kind(r.priority),
            Some(RuleKind::PathGuard | RuleKind::SelectionLookup(_) | RuleKind::FinalGuard | RuleKind::DefaultLanding)
        )
    });
    let route = t
        .routes
        .keys()
        .find(|k| Layout::of(&two).is_path_table(k.1))
        .copied()
        .unwrap();
    t.routes.remove(&route);
    section(
        "partial state restored, then a trailing policy removed (FR-REC-8)",
        &Passes::new(&one, Phase::Repairing, &yes).run(&mut t, &guarded_plan(&one, None)),
    );
    // FR-DISC-7: before the global settings, only withdrawals.
    let mut a_only = input(&[1, 2]);
    a_only.active.insert(Family::V4, [id(1)].into());
    let mut t = installed(&cfg);
    let mut p = Passes::new(&cfg, Phase::Active, &yes);
    p.withdrawals_only = true;
    section(
        "uplink b withdrawn before the global settings (FR-DISC-7)",
        &p.run(&mut t, &fixed(plan::plan(&cfg, &a_only))),
    );
    // FR-FW-5: the nftables change an element makes, a structure change
    // and a repair.
    let overlay = config::resolved(&format!("{CONFIG}[[overlay]]\ninterface = \"wg0\"\n"));
    let mut snapshot = crate::nft::Snapshot::from_config(&overlay);
    let applied = crate::nft::generate(&overlay, &snapshot);
    let mask = crate::nft::transport_masks(overlay.routing.fwmark_mask)[0];
    snapshot.transports.entry(mask).or_default().insert(0xca6c);
    let derived = std::sync::Arc::new(crate::nft::generate(&overlay, &snapshot));
    let structure = std::sync::Arc::new(crate::nft::generate(&cfg, &crate::nft::Snapshot::from_config(&cfg)));
    let change = |c: crate::nft::Change| match c {
        crate::nft::Change::Replace(_) => "replace the table".to_owned(),
        crate::nft::Change::Elements(_, sets) => format!(
            "elements of {}",
            sets.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")
        ),
        crate::nft::Change::Retire(_) => "retire the offload objects".to_owned(),
        crate::nft::Change::RemoveOffload => "remove the offload objects".to_owned(),
        crate::nft::Change::Offload { .. } => "change the offload objects".to_owned(),
    };
    out.push_str("## nftables changes (FR-FW-5, FR-REC-2)\n");
    out.push_str(&format!(
        "transport element added: {}\n",
        change(crate::nft::Change::between(Some(&applied), &derived, false))
    ));
    out.push_str(&format!(
        "configuration changed: {}\n",
        change(crate::nft::Change::between(Some(&applied), &structure, false))
    ));
    out.push_str(&format!(
        "repair: {}\n",
        change(crate::nft::Change::between(Some(&applied), &derived, true))
    ));
    out.push_str(&format!(
        "nothing applied: {}\n\n",
        change(crate::nft::Change::between(None, &derived, false))
    ));
    let path = format!("{}/tests/golden/orders.ops", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("POLYWAN_BLESS").is_some() {
        std::fs::write(&path, &out).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_default();
    if out != expected {
        eprintln!("{out}");
    }
    assert_eq!(out, expected, "the orders differ from tests/golden/orders.ops");
}

/// FR-REC-9 with the kill switch on (FR-KS-6): a family handed back gets
/// the unmanaged-family tail before its final guard goes, and keeps it; a
/// family managed again loses the tail only after its final guard is in
/// place; the tail is a kill-switch artifact and cleanup removes it, its
/// guard first.
#[test]
fn fr_ks_6_the_tail_follows_the_family_handoffs() {
    let ks = |t: &str| format!("[routing]\noverlay_kill_switch = true\n{t}[[overlay]]\ninterface = \"wg0\"\n");
    let dual = config::resolved(&ks(DUAL));
    let v4_only = config::resolved(&ks(&DUAL.replace("[uplink.ipv6]\nnat = \"masquerade\"\n", "")));
    let mut v4_input = dual_input();
    v4_input.paths.retain(|k, _| k.family == Family::V4);
    v4_input.active.remove(&Family::V6);
    let run = |s: &System, cfg: &Resolved, d: &Desired, families: &[Family]| {
        diff(
            s,
            &DiffInput {
                layout: Layout::of(cfg),
                protocol: 249,
                families,
                before_nft: d,
                desired: d,
                nft_pending: true,
                phase: Phase::Active,
                managed: true,
                elements: &BTreeSet::new(),
                withdrawals_only: false,
            },
        )
    };
    let before = plan::plan(&dual, &dual_input());
    let mut s = System::default();
    let install = run(&s, &dual, &before, &[Family::V4, Family::V6]);
    apply(&mut s, &dual, &install);
    // Handed back: the tail is added before the table, the final guard
    // removed after it.
    let after = plan::plan(&v4_only, &v4_input);
    let ops = run(&s, &v4_only, &after, &[Family::V4]);
    let v = rule_kinds(&ops);
    for k in ["+TailAnchor", "+TailBypass", "+TailGuard"] {
        assert!(
            position(&v, k) < position(&v, "-1699"),
            "{k} before the final guard goes: {v:?}"
        );
    }
    assert!(position(&v, "+TailBypass") < position(&v, "+TailGuard"), "{v:?}");
    assert!(!v.iter().any(|x| x.starts_with("-325")), "the tail is kept: {v:?}");
    apply(&mut s, &v4_only, &ops);
    assert!(
        run(&s, &v4_only, &after, &[Family::V4])
            .iter()
            .all(|o| matches!(o, Op::ApplyNft))
    );
    // Managed again: its final guard first, the tail after.
    let ops = run(&s, &dual, &before, &[Family::V4, Family::V6]);
    let v = rule_kinds(&ops);
    let guard = ops
        .iter()
        .position(|o| matches!(o, Op::AddRule(r) if r.kind == RuleKind::FinalGuard && r.family == Family::V6))
        .expect("the final guard");
    let tail = ops
        .iter()
        .position(|o| matches!(o, Op::DeleteRule(r) if r.priority == 32503))
        .expect("the tail's guard removed");
    assert!(guard < tail, "{v:?}");
    apply(&mut s, &dual, &ops);
    // Kill-switch artifacts, and cleanup.
    let kinds = kill_switch_kinds(Layout::of(&dual));
    for k in [
        RuleKind::FinalGuard,
        RuleKind::TailAnchor,
        RuleKind::TailBypass,
        RuleKind::TailGuard,
        RuleKind::TailTransport,
    ] {
        assert!(kinds.contains(&k), "{k:?}");
    }
    let mut s = System::default();
    let ops = run(&s, &v4_only, &after, &[Family::V4]);
    apply(&mut s, &v4_only, &ops);
    let down = rule_kinds(&teardown(&s, &[(Layout::of(&v4_only), 249)]));
    assert!(position(&down, "-32503") < position(&down, "-32502"), "{down:?}");
    assert!(position(&down, "-32502") < position(&down, "-32500"), "{down:?}");
    assert!(position(&down, "-32500") < position(&down, "-1699"), "{down:?}");
}

/// FR-KS-8 (Codex D38-R3): while a pass makes only withdrawals (the global
/// settings not applied), the unmanaged-family tail's static rules are
/// still installed, and nothing else is added.
#[test]
fn fr_ks_8_the_tail_is_repaired_while_only_withdrawals_run() {
    let cfg = config::resolved(&format!(
        "[routing]\noverlay_kill_switch = true\n{CONFIG}[[overlay]]\ninterface = \"wg0\"\n"
    ));
    let desired = plan::plan(&cfg, &input(&[1, 2]));
    let ops = diff(
        &System::default(),
        &DiffInput {
            layout: Layout::of(&cfg),
            protocol: 249,
            families: &[Family::V4],
            before_nft: &desired,
            desired: &desired,
            nft_pending: false,
            phase: Phase::Active,
            managed: true,
            elements: &BTreeSet::new(),
            withdrawals_only: true,
        },
    );
    let v = rule_kinds(&ops);
    assert_eq!(v, ["+TailAnchor", "+TailBypass", "+TailGuard"], "{v:?}");
}
