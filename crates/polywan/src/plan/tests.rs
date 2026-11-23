use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;
use crate::config;

const ROUTER: &str = include_str!("../../tests/golden/router.toml");
const LAPTOP: &str = include_str!("../../tests/golden/laptop.toml");

fn id(n: u8) -> UplinkId {
    UplinkId::new(n).unwrap()
}

fn num(n: u8) -> Number {
    Number::new(n).unwrap()
}

/// Every configured path ready and healthy: uplink `id` on ifindex
/// `10 + id`, with the selections the State would compute.
fn all_up(cfg: &Resolved) -> Input {
    let mut i = Input {
        interfaces: Input::configured_interfaces(cfg),
        ..Input::default()
    };
    for u in &cfg.uplinks {
        let n = u.id.get();
        for family in u.families() {
            let (gw, src): (IpAddr, IpAddr) = match family {
                Family::V4 => (
                    Ipv4Addr::new(192, 0, 2 + n, 1).into(),
                    Ipv4Addr::new(192, 0, 2 + n, 2).into(),
                ),
                Family::V6 => (
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into(),
                    Ipv6Addr::new(0x2001, 0xdb8, u16::from(n), 0, 0, 0, 0, 2).into(),
                ),
            };
            i.paths.insert(
                PathKey { uplink: u.id, family },
                PathInput {
                    ready: Some(ReadyPath {
                        ifindex: 10 + u32::from(n),
                        gateway: Some(gw),
                        onlink: false,
                        source: src,
                    }),
                    local_addresses: [src].into(),
                    healthy: true,
                    drained: false,
                },
            );
        }
    }
    for family in Family::ALL.into_iter().filter(|f| cfg.manages(*f)) {
        let candidates = crate::select::default_candidates(cfg, &i.paths, family);
        let active = crate::select::active_set(&candidates, cfg.routing.all_down_policy, &BTreeSet::new());
        i.active.insert(family, active);
        for (n, s) in crate::select::selections(cfg, &i.paths, family) {
            i.selected.insert((n, family), s.members);
        }
    }
    i
}

/// The planned layout as text: rules in `ip rule show` form, then routes,
/// each family in turn.
fn layout_text(d: &Desired) -> String {
    let mut out = String::new();
    for family in Family::ALL {
        let mut rules: Vec<&Rule> = d.rules.iter().filter(|r| r.family == family).collect();
        if rules.is_empty() {
            continue;
        }
        rules.sort_by_key(|r| (r.priority, r.to_string()));
        out += &format!("# {family} rules\n");
        for r in rules {
            out += &format!("{r}\n");
        }
        out += &format!("# {family} routes\n");
        for r in d.routes.values().filter(|r| r.family == family) {
            let dst = r.destination.map_or("default".to_owned(), |d| d.to_string());
            let mut line = format!("table {} {dst}", r.table);
            if let Some(s) = r.source {
                line += &format!(" src {s}");
            }
            for h in &r.nexthops {
                line += &format!(" nexthop dev {}", h.ifindex);
                if let Some(g) = h.gateway {
                    line += &format!(" via {g}");
                }
                if h.onlink {
                    line += " onlink";
                }
                if r.nexthops.len() > 1 {
                    line += &format!(" weight {}", h.weight);
                }
            }
            out += &line;
            out += "\n";
        }
    }
    out
}

fn golden(name: &str, got: &str, expected: &str) {
    if got != expected {
        // Print the generated text to make updating the golden file easy.
        println!("--- {name} ---\n{got}--- end ---");
    }
    assert_eq!(got, expected, "{name} differs from the golden file");
}

#[test]
fn layout_h_matches_the_golden_router() {
    let cfg = config::resolved(ROUTER);
    let d = plan(&cfg, &all_up(&cfg));
    golden(
        "router.layout",
        &layout_text(&d),
        include_str!("../../tests/golden/router.layout"),
    );
}

/// The inputs later packages produce: two derived overlays sharing a
/// transport selector and a third not derived, a portal-login window on a,
/// VPN default copies, the transition guard.
#[test]
fn layout_h_renders_every_producer_slot() {
    let cfg = config::resolved(ROUTER);
    let mut i = all_up(&cfg);
    let wg = Derivation {
        transport: (0x0000_ca6c, 0xff00_ffff),
        table: 51820,
    };
    i.overlays = vec![
        OverlayInput {
            waits: false,
            id: id(4),
            derived: Some(wg),
        },
        OverlayInput {
            waits: false,
            id: id(5),
            derived: None,
        },
        OverlayInput {
            waits: false,
            id: id(6),
            derived: Some(Derivation { table: 52, ..wg }),
        },
    ];
    i.portal = Some(id(1));
    let tun = NextHop {
        ifindex: 40,
        gateway: None,
        onlink: false,
        weight: 1,
    };
    i.vpn_default.insert(
        Family::V4,
        vec![
            (Some("0.0.0.0/1".parse().unwrap()), tun),
            (Some("128.0.0.0/1".parse().unwrap()), tun),
        ],
    );
    let mut d = plan(&cfg, &i);
    // The transition guard, which the State adds while local policy rules
    // change (FR-REC-3).
    for f in Family::ALL.into_iter().filter(|f| cfg.manages(*f)) {
        d.rules.insert(Layout::of(&cfg).transition_guard(f));
    }
    golden(
        "router-producers.layout",
        &layout_text(&d),
        include_str!("../../tests/golden/router-producers.layout"),
    );
}

/// Where a lookup ends, walking the planned rules in priority order as the
/// kernel does (first match; a lookup that finds no route continues).
#[derive(Debug, PartialEq, Eq)]
enum End {
    Table(u32),
    Rejected(u32),
    /// Ran past the last rule (never, with a final guard).
    Fell,
}

/// The kernel's walk for a lookup with mark `mark`, router-originated or
/// not, no source address and no output interface; `routed` says whether a
/// table has a route for the destination (main: only its default, which
/// the bypass suppresses).
fn walk(d: &Desired, family: Family, mark: u32, local: bool, routed: impl Fn(u32) -> bool) -> End {
    walk_as(d, family, mark, local, None, routed)
}

/// [`walk`] for a socket of `uid` (`None`: uid 0 as forwarded lookups
/// carry), a lookup with no destination-dependent selector matched.
fn walk_as(d: &Desired, family: Family, mark: u32, local: bool, uid: Option<u32>, routed: impl Fn(u32) -> bool) -> End {
    let mut rules: Vec<&Rule> = d.rules.iter().filter(|r| r.family == family).collect();
    rules.sort_by_key(|r| r.priority);
    let mut from = 0;
    let mut i = 0;
    while i < rules.len() {
        let r = rules[i];
        i += 1;
        if r.priority < from {
            continue;
        }
        let s = &r.selector;
        let mut matched = s.fwmark.is_none_or(|(m, k)| mark & k == m)
            && (!s.iif_lo || local)
            && s.source.is_none()
            && s.oif.is_none()
            && s.uid.is_none_or(|(a, b)| (a..=b).contains(&uid.unwrap_or(0)))
            && s.destination.is_none()
            && s.ipproto.is_none()
            && s.dport.is_none();
        if s.invert {
            matched = !matched;
        }
        if !matched {
            continue;
        }
        match r.action {
            Action::Lookup(t) if t == 254 || !routed(t) => {}
            Action::Lookup(t) => return End::Table(t),
            Action::LookupSuppress { .. } => {}
            Action::Goto(p) => from = p,
            Action::Nop => {}
            Action::Unreachable => return End::Rejected(r.priority),
        }
    }
    End::Fell
}

#[test]
fn every_field_value_meets_its_rule_or_guard() {
    let cfg = config::resolved(ROUTER);
    let mask = cfg.routing.fwmark_mask;
    let d = plan(&cfg, &all_up(&cfg));
    let b = cfg.routing.rule_priority_base;
    let t = cfg.routing.table_base;
    let has = |table: u32| d.routes.keys().any(|(f, tb, _)| *f == Family::V4 && *tb == table);
    // Selections: 1 = uplink:a (smtp), 2 = c-first, 3 = uplink:b.
    let a_sel = cfg
        .selections
        .iter()
        .find(|s| s.key.to_string() == "uplink:a")
        .unwrap()
        .number;
    for local in [false, true] {
        for v in 0..=255u8 {
            let end = walk(&d, Family::V4, mask.encode(FieldValue::raw(v)), local, has);
            let configured = |n: u8| {
                cfg.uplinks
                    .iter()
                    .any(|u| u.id.get() == n && u.path(Family::V4).is_some())
            };
            let selection = |n: u8| cfg.selections.iter().any(|s| s.number.get() == n);
            let want = match v {
                0 => End::Table(t),
                1..=0x3f if configured(v) => End::Table(t + u32::from(v)),
                1..=0x3f => End::Rejected(b + 265),
                0x41..=0x7f if configured(v - 0x40) => End::Table(t + u32::from(v - 0x40)),
                0x40..=0x7f => End::Rejected(b + 64),
                0x81..=0x9f if selection(v - 0x80) => End::Table(t + 64 + u32::from(v - 0x80)),
                // Falling-through values without a route, the zero member
                // and unallocated numbers: the default stage, balancing.
                0x80..=0x9f => End::Table(t),
                // Group values reach the local policies (none), then the
                // default stage.
                0xa0..=0xbf => End::Table(t),
                0xc1..=0xdf if selection(v - 0xc0) => End::Table(t + 64 + u32::from(v - 0xc0)),
                _ => End::Rejected(b + 464),
            };
            assert_eq!(end, want, "value {v:#x}, local {local}");
        }
    }
    // An empty terminal selection rejects; an empty falling-through one
    // reaches balancing; an empty active set meets the final guard.
    let no_a = |table: u32| table != t + 64 + u32::from(a_sel.get()) && table != t && has(table);
    let terminal = mask.encode(FieldValue::selection(a_sel, true));
    assert_eq!(walk(&d, Family::V4, terminal, false, no_a), End::Rejected(b + 464));
    let falling = mask.encode(FieldValue::selection(a_sel, false));
    assert_eq!(walk(&d, Family::V4, falling, false, no_a), End::Rejected(b + 699));
    // Foreign mark bits outside the field change nothing for these rules.
    let foreign = mask.encode(FieldValue::NONE) | 0x0000_0001;
    assert_eq!(walk(&d, Family::V4, foreign, true, has), End::Table(t));
}

#[test]
fn derived_overlays_take_the_default_stage_and_transports_escape() {
    let cfg = config::resolved(ROUTER);
    let mut i = all_up(&cfg);
    let wg = Derivation {
        transport: (0x0000_ca6c, 0xff00_ffff),
        table: 51820,
    };
    i.overlays = vec![OverlayInput {
        waits: false,
        id: id(4),
        derived: Some(wg),
    }];
    let d = plan(&cfg, &i);
    let t = cfg.routing.table_base;
    let b = cfg.routing.rule_priority_base;
    let overlay = |table: u32| table == 51820 || d.routes.keys().any(|(f, tb, _)| *f == Family::V4 && *tb == table);
    // Unmarked traffic, forwarded or local: into the overlay (B + 584).
    assert_eq!(walk(&d, Family::V4, 0, false, overlay), End::Table(51820));
    assert_eq!(walk(&d, Family::V4, 0, true, overlay), End::Table(51820));
    // The transport, and local traffic with foreign mark bits, skip it.
    assert_eq!(walk(&d, Family::V4, 0x0000_ca6c, true, overlay), End::Table(t));
    assert_eq!(walk(&d, Family::V4, 0x0000_0001, true, overlay), End::Table(t));
    // Forwarded traffic with foreign bits is not affected (FR-ROUTE-8).
    assert_eq!(walk(&d, Family::V4, 0x0000_0001, false, overlay), End::Table(51820));
    // A connection pinned to the overlay without a route meets the path
    // guard, never an uplink.
    let pinned = cfg.routing.fwmark_mask.encode(FieldValue::path(id(4)));
    let has = |table: u32| d.routes.keys().any(|(f, tb, _)| *f == Family::V4 && *tb == table);
    assert_eq!(walk(&d, Family::V4, pinned, false, overlay), End::Table(51820));
    assert_eq!(walk(&d, Family::V4, pinned, false, has), End::Rejected(b + 265));
    // A local transport pinned to an uplink whose path has no route goes to
    // the default stage, skipping the overlay (B + 264, INV-2); a forwarded
    // packet with the same marks still meets the path guard.
    let a = cfg.routing.fwmark_mask.encode(FieldValue::path(id(1)));
    let no_a = |table: u32| table != t + 1 && overlay(table);
    assert_eq!(walk(&d, Family::V4, a | 0x0000_ca6c, true, no_a), End::Table(t));
    assert_eq!(
        walk(&d, Family::V4, a | 0x0000_ca6c, false, no_a),
        End::Rejected(b + 265)
    );
    assert_eq!(walk(&d, Family::V4, a, true, no_a), End::Rejected(b + 265));
    // With its path's route, the pinned transport stays on it.
    assert_eq!(walk(&d, Family::V4, a | 0x0000_ca6c, true, overlay), End::Table(t + 1));
}

#[test]
fn an_overlay_waiting_for_an_endpoint_loses_only_its_default_lookup() {
    // FR-ROUTE-7: B + 584 + i alone goes, in each managed family; the
    // bypass, the pinned rule and the escapes stay.
    let cfg = config::resolved(ROUTER);
    let mut i = all_up(&cfg);
    let wg = Derivation {
        transport: (0x0000_ca6c, 0xff00_ffff),
        table: 51820,
    };
    i.overlays = vec![OverlayInput {
        waits: false,
        id: id(4),
        derived: Some(wg),
    }];
    let ready = plan(&cfg, &i);
    i.overlays[0].waits = true;
    let waiting = plan(&cfg, &i);
    let b = cfg.routing.rule_priority_base;
    let gone: Vec<_> = ready.rules.difference(&waiting.rules).collect();
    assert!(!gone.is_empty() && gone.iter().all(|r| r.priority == b + 584));
    assert_eq!(
        gone.iter().map(|r| r.family).collect::<BTreeSet<_>>(),
        Family::ALL.into_iter().filter(|f| cfg.manages(*f)).collect()
    );
    assert!(waiting.rules.is_subset(&ready.rules));
    assert_eq!(waiting.routes, ready.routes);
    // Unmarked traffic now reaches balancing; a pinned connection still
    // enters the overlay.
    let t = cfg.routing.table_base;
    let overlay =
        |table: u32| table == 51820 || waiting.routes.keys().any(|(f, tb, _)| *f == Family::V4 && *tb == table);
    assert_eq!(walk(&waiting, Family::V4, 0, true, overlay), End::Table(t));
    let pinned = cfg.routing.fwmark_mask.encode(FieldValue::path(id(4)));
    assert_eq!(walk(&waiting, Family::V4, pinned, false, overlay), End::Table(51820));
}

#[test]
fn layout_h_is_consistent_for_every_mask() {
    for mask in [0xff00_0000u32, 0x00ff_0000, 0x0000_00ff] {
        let text = ROUTER.replace("fwmark_mask = 0x00ff0000", &format!("fwmark_mask = {mask:#010x}"));
        let cfg = config::resolved(&text);
        let layout = Layout::of(&cfg);
        let d = plan(&cfg, &all_up(&cfg));
        let mut by_priority: BTreeMap<(Family, u32), Action> = BTreeMap::new();
        for r in &d.rules {
            assert!(layout.owns(r.priority), "{r}");
            assert_eq!(layout.kind(r.priority), Some(r.kind), "{r}");
            // Rules sharing a priority have identical actions (their
            // selectors are disjoint), so their order is irrelevant.
            let prev = by_priority.insert((r.family, r.priority), r.action);
            assert!(prev.is_none_or(|a| a == r.action), "{r}");
            if let Action::Goto(p) = r.action {
                assert!(
                    d.rules
                        .iter()
                        .any(|n| n.family == r.family && n.priority == p && n.action == Action::Nop),
                    "{r}: the target landing exists"
                );
            }
            if let Some((m, k)) = r.selector.fwmark
                && r.kind != RuleKind::BypassLocal
                && r.kind != RuleKind::DefaultLocal
            {
                assert_eq!(k & !mask, 0, "{r}: only the PolyWAN field");
                assert_eq!(m & !k, 0, "{r}");
            }
        }
        for r in d.routes.values() {
            assert!(layout.tables().contains(&r.table));
            assert!(
                r.nexthops.windows(2).all(|w| w[0].ifindex < w[1].ifindex),
                "uplink id order"
            );
        }
    }
}

#[test]
fn as36_selection_and_balancing_members_follow_uplink_ids() {
    let cfg = config::resolved(ROUTER);
    let i = all_up(&cfg);
    let d = plan(&cfg, &i);
    let t = cfg.routing.table_base;
    let bal = &d.routes[&(Family::V4, t, None)];
    // a (id 1, weight 3) then b (id 2); c has no priority.
    assert_eq!(
        bal.nexthops.iter().map(|h| (h.ifindex, h.weight)).collect::<Vec<_>>(),
        [(11, 3), (12, 1)]
    );
    // c-first: c alone while healthy; a single member has weight 1.
    let cfirst = cfg
        .selections
        .iter()
        .find(|s| s.key.to_string() == "c-first")
        .unwrap()
        .number;
    let r = &d.routes[&(Family::V4, t + 64 + u32::from(cfirst.get()), None)];
    assert_eq!(
        r.nexthops.iter().map(|h| (h.ifindex, h.weight)).collect::<Vec<_>>(),
        [(13, 1)]
    );
}

#[test]
fn paths_without_assignments_stay_out_of_balancing_and_selections() {
    let cfg = config::resolved(ROUTER);
    let i = all_up(&cfg);
    let a4 = PathKey {
        uplink: id(1),
        family: Family::V4,
    };
    let d = plan(&cfg, &without(&i, &[a4].into()));
    let t = cfg.routing.table_base;
    assert!(d.routes.contains_key(&(Family::V4, t + 1, None)), "path table kept");
    assert_eq!(d.routes[&(Family::V4, t, None)].nexthops.len(), 1);
    let a_sel = cfg
        .selections
        .iter()
        .find(|s| s.key.to_string() == "uplink:a")
        .unwrap()
        .number;
    assert!(
        !d.routes
            .contains_key(&(Family::V4, t + 64 + u32::from(a_sel.get()), None))
    );
    assert!(
        d.routes.contains_key(&(Family::V6, t + 1, None)),
        "the other family unaffected"
    );
    assert_eq!(num(1), a_sel);
}

/// A path that is not ready (FR-DISC-7) loses its path route but keeps the
/// source rules of its local addresses, so that replies from its address
/// keep their path; an empty active set installs no balancing route (the
/// lookups fall through to the final guard), and one member gets weight 1.
#[test]
fn a_path_not_ready_keeps_its_source_rules_and_an_empty_active_set_has_no_balancing_route() {
    let cfg = config::resolved(ROUTER);
    let mut i = all_up(&cfg);
    let a4 = PathKey {
        uplink: id(1),
        family: Family::V4,
    };
    let source = i.paths[&a4].ready.unwrap().source;
    i.paths.get_mut(&a4).unwrap().ready = None;
    let t = cfg.routing.table_base;
    let d = plan(&cfg, &i);
    assert!(!d.routes.contains_key(&(Family::V4, t + 1, None)), "no path route");
    for rule in Layout::of(&cfg).source_rules(Family::V4, id(1), source) {
        assert!(
            d.rules.contains(&rule),
            "A's source rule and source guard stay: {rule:?}"
        );
    }
    // One member left: weight 1.
    i.active.insert(Family::V4, [id(2)].into());
    let d = plan(&cfg, &i);
    let balancing = &d.routes[&(Family::V4, t, None)];
    assert_eq!(balancing.nexthops.len(), 1);
    assert_eq!(balancing.nexthops[0].weight, 1);
    // None: no balancing route; the other family unaffected.
    i.active.insert(Family::V4, BTreeSet::new());
    let d = plan(&cfg, &i);
    assert!(!d.routes.contains_key(&(Family::V4, t, None)), "no balancing route");
    assert!(d.routes.contains_key(&(Family::V6, t, None)), "IPv6 balancing kept");
}

#[test]
fn local_policies_and_host_mode_match_the_golden_laptop() {
    let cfg = config::resolved(LAPTOP);
    assert!(cfg.downlinks.is_empty(), "host mode");
    let d = plan(&cfg, &all_up(&cfg));
    golden(
        "laptop.layout",
        &layout_text(&d),
        include_str!("../../tests/golden/laptop.layout"),
    );
}

/// AS-61 (planner part): a `user` policy's lookups go to its selection,
/// a terminal one's are rejected while its selection is empty, a falling
/// one's take the default stage; a group's value reaches its rule, a value
/// matching no group the default stage; forwarded lookups never match a
/// local policy, whatever their mark.
#[test]
fn as61_local_policies_route_their_who_only() {
    let cfg = config::resolved(LAPTOP);
    let d = plan(&cfg, &all_up(&cfg));
    let (b, t) = (cfg.routing.rule_priority_base, cfg.routing.table_base);
    let mask = cfg.routing.fwmark_mask;
    let sel = |key: &str| cfg.selections.iter().find(|s| s.key.to_string() == key).unwrap().number;
    let table = |key: &str| t + 64 + u32::from(sel(key).get());
    let has = |table: u32| d.routes.keys().any(|(f, tb, _)| *f == Family::V4 && *tb == table);
    // uid 34, terminal on wifi: its selection, or rejected at B + 503.
    assert_eq!(
        walk_as(&d, Family::V4, 0, true, Some(34), has),
        End::Table(table("uplink:wifi"))
    );
    let no_wifi = |tb: u32| tb != table("uplink:wifi") && has(tb);
    assert_eq!(
        walk_as(&d, Family::V4, 0, true, Some(34), no_wifi),
        End::Rejected(b + 503)
    );
    // The group of apt-daily.service, falling through on phone.
    let g = cfg.local_policies.iter().find_map(|p| match p.who {
        crate::config::LocalWho::Group(g) => Some(g),
        _ => None,
    });
    let value = mask.encode(FieldValue::group(g.unwrap()));
    assert_eq!(
        walk_as(&d, Family::V4, value, true, None, has),
        End::Table(table("uplink:phone"))
    );
    let no_phone = |tb: u32| tb != table("uplink:phone") && has(tb);
    assert_eq!(walk_as(&d, Family::V4, value, true, None, no_phone), End::Table(t));
    // A group value no rule names, other users, forwarded lookups: the
    // default stage.
    let stale = mask.encode(FieldValue::group(num(31)));
    assert_eq!(walk_as(&d, Family::V4, stale, true, None, has), End::Table(t));
    assert_eq!(walk_as(&d, Family::V4, 0, true, Some(1001), has), End::Table(t));
    assert_eq!(walk_as(&d, Family::V4, value, false, Some(34), has), End::Table(t));
    // The IPv6 rules exist for the policies without a family; uid 34's
    // selection has wifi's IPv6 path.
    assert!(
        d.rules
            .iter()
            .any(|r| r.family == Family::V6 && r.kind == RuleKind::LocalPolicyEnd(1))
    );
    assert!(
        !d.rules
            .iter()
            .any(|r| r.family == Family::V6 && r.kind == RuleKind::LocalPolicyEnd(0)),
        "198.51.100.0/24 fixes IPv4"
    );
}

/// FR-ROUTE-3, FR-KS-6: with the kill switch on, the family the
/// configuration does not manage gets the unmanaged-family tail: an
/// unmarked lookup ends at its guard (its main-table lookup suppresses the
/// default), a declared transport at the main table's choice; nothing of
/// it without the kill switch, and nothing in the managed family.
#[test]
fn fr_ks_6_an_unmanaged_family_gets_the_tail_under_the_kill_switch() {
    let text = include_str!("../../tests/golden/ks-ipv4.toml");
    let cfg = config::resolved(text);
    let layout = Layout::of(&cfg);
    let mut i = all_up(&cfg);
    let transport = (0x0000_ca6c, 0xff00_ffff);
    i.overlays = vec![OverlayInput {
        waits: false,
        id: id(3),
        derived: Some(Derivation {
            transport,
            table: 51820,
        }),
    }];
    let d = plan(&cfg, &i);
    let v6: Vec<&Rule> = d.rules.iter().filter(|r| r.family == Family::V6).collect();
    let mut expected: Vec<Rule> = Layout::tail_rules(Family::V6).into();
    expected.push(Layout::tail_transport(Family::V6, transport));
    assert_eq!(v6.len(), expected.len(), "{v6:?}");
    assert!(expected.iter().all(|r| d.rules.contains(r)), "{v6:?}");
    assert!(
        !d.rules
            .iter()
            .any(|r| r.family == Family::V4 && Layout::TAIL.contains(&r.priority))
    );
    for r in &v6 {
        assert_eq!(layout.kind(r.priority), Some(r.kind), "{r}");
        assert!(layout.owns(r.priority) && !layout.priorities().contains(&r.priority));
    }
    let none = |_: u32| false;
    assert_eq!(walk(&d, Family::V6, 0, false, none), End::Rejected(32503));
    assert_eq!(walk(&d, Family::V6, 0, true, none), End::Rejected(32503));
    let mut no_overlay = i.clone();
    no_overlay.overlays.clear();
    let d = plan(&cfg, &no_overlay);
    assert_eq!(d.rules.iter().filter(|r| r.family == Family::V6).count(), 3);
    let off = config::resolved(&text.replace("overlay_kill_switch = true\n", ""));
    assert!(plan(&off, &all_up(&off)).rules.iter().all(|r| r.family == Family::V4));
}
