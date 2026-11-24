//! Derivation cases (design note 9 D4, D18): each refusal, coverage,
//! Tailscale, the remedies' free marks and tables.

use netlink_packet_route::route::RouteType;

use super::*;
use crate::netlink::msg::{self, ObservedHop, ObservedRule};
use crate::plan::{Rule, RuleKind};

const WG: u32 = 9;
const UPLINK: u32 = 5;
const TUN: u32 = 11;

fn cfg(overlays: &[&str], extra_routing: &str) -> Resolved {
    let mut text = format!(
        "[routing]\n{extra_routing}\n[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n"
    );
    for o in overlays {
        text += &format!("[[overlay]]\ninterface = \"{o}\"\n");
    }
    crate::config::resolved(&text)
}

fn link(index: u32, name: &str, kind: Option<&str>) -> ObservedLink {
    ObservedLink {
        index,
        name: name.into(),
        up: true,
        lower_up: true,
        point_to_point: false,
        kind: kind.map(Into::into),
        ppp: false,
        mtu: Some(1420),
        stack: Default::default(),
        permanent_address: None,
    }
}

/// A route of `table` to `dst` (`None`: default) of `kind` through
/// `ifindex` (none for reject routes).
fn route(table: u32, dst: Option<&str>, kind: RouteType, ifindex: Option<u32>) -> ObservedRoute {
    let net: Option<IpNet> = dst.map(|d| d.parse().unwrap());
    let family = match net {
        Some(IpNet::V6(_)) => Family::V6,
        _ => Family::V4,
    };
    ObservedRoute {
        family,
        table,
        protocol: 4,
        metric: 0,
        destination: net.filter(|n| n.prefix_len() > 0).map(|n| (n.addr(), n.prefix_len())),
        kind,
        source: None,
        source_prefix: None,
        tos: 0,
        nexthops: ifindex
            .map(|i| ObservedHop {
                ifindex: i,
                gateway: None,
                weight: 1,
                onlink: false,
                dead: false,
                linkdown: false,
            })
            .into_iter()
            .collect(),
        nexthop_id: None,
        encap: false,
        preference: 0,
        expires_at: None,
    }
}

fn v6(mut r: ObservedRoute) -> ObservedRoute {
    r.family = Family::V6;
    r
}

fn rule(family: Family, priority: u32, selector: Selector, action: Action, protocol: u8) -> ObservedRule {
    let r = Rule {
        family,
        priority,
        selector,
        action,
        kind: RuleKind::Balance,
    };
    ObservedRule::parse(&msg::rule_message(&r, protocol)).unwrap()
}

/// wana (5), wg0 (9), tailscale0 (11); `routes` added to the view.
fn system(routes: Vec<ObservedRoute>, rules: Vec<ObservedRule>) -> System {
    let scope = crate::system::Scope::default();
    let mut s = System::default();
    for l in [
        link(UPLINK, "wana", None),
        link(WG, "wg0", Some("wireguard")),
        link(TUN, "tailscale0", Some("tun")),
    ] {
        s.links.insert(l.index, l);
    }
    for r in routes {
        s.insert_route(&scope, r);
    }
    s.rules = rules;
    s
}

fn read(fwmark: u32) -> Devices {
    [(
        "wg0".to_owned(),
        (
            WG,
            Device::Read(Header {
                fwmark,
                listen_port: 51820,
            }),
        ),
    )]
    .into_iter()
    .collect()
}

fn tunnel_defaults(table: u32) -> Vec<ObservedRoute> {
    vec![
        route(table, None, RouteType::Unicast, Some(WG)),
        v6(route(table, None, RouteType::Unicast, Some(WG))),
    ]
}

fn outcome(cfg: &Resolved, s: &System, d: &Devices) -> Outcome {
    derive(cfg, s, d).remove(0).outcome
}

#[test]
fn a_wg_quick_overlay_with_table_and_fwmark_is_derived() {
    let c = cfg(&["wg0"], "");
    let s = system(tunnel_defaults(51820), Vec::new());
    let o = derive(&c, &s, &read(0xca6c)).remove(0);
    assert_eq!(
        o.outcome,
        Outcome::Derived(
            Kind::WireGuard,
            Derivation {
                transport: (0xca6c, 0x00ff_ffff),
                table: 51820
            }
        )
    );
    for f in Family::ALL {
        assert_eq!(o.offers[&f].coverage, Coverage::WholeFamily);
        assert!(o.offers[&f].default_route);
        assert!(o.usable(f));
    }
    assert_eq!(o.remedy, None);
}

#[test]
fn every_wireguard_refusal_in_its_order() {
    let c = cfg(&["wg0"], "");
    let wg = |routes: Vec<ObservedRoute>, mark: u32| outcome(&c, &system(routes, Vec::new()), &read(mark));
    let refused = |r: Refusal| Outcome::Refused(Some(Kind::WireGuard), r);
    assert_eq!(wg(tunnel_defaults(51820), 0), refused(Refusal::ZeroMark));
    assert_eq!(
        wg(tunnel_defaults(51820), 0x0100_0000),
        refused(Refusal::MarkInField { mark: 0x0100_0000 })
    );
    assert_eq!(
        wg(vec![route(TABLE_MAIN, None, RouteType::Unicast, Some(WG))], 0xca6c),
        refused(Refusal::NoTable),
        "main is not the overlay's table"
    );
    let mut two = tunnel_defaults(100);
    two.push(route(200, Some("10.0.0.0/8"), RouteType::Unicast, Some(WG)));
    assert_eq!(wg(two, 0xca6c), refused(Refusal::SeveralTables(vec![100, 200])));
    let mut shared = tunnel_defaults(100);
    shared.push(route(100, Some("192.0.2.0/24"), RouteType::Unicast, Some(UPLINK)));
    assert_eq!(
        wg(shared, 0xca6c),
        refused(Refusal::SharedTable {
            table: 100,
            other: "wana".into()
        })
    );
    let mut object = tunnel_defaults(100);
    object[0].nexthop_id = Some(7);
    assert_eq!(wg(object, 0xca6c), refused(Refusal::NexthopObjects { table: 100 }));
    let mut blackhole = tunnel_defaults(100);
    blackhole.push(route(100, None, RouteType::BlackHole, None));
    assert_eq!(
        wg(blackhole, 0xca6c),
        refused(Refusal::RejectDefault {
            table: 100,
            family: Family::V4,
            route: "blackhole default".into()
        })
    );
}

#[test]
fn reject_routes_are_refused_up_to_the_split_lengths_and_listed_beyond() {
    let c = cfg(&["wg0"], "");
    let with = |r: ObservedRoute| {
        let mut routes = tunnel_defaults(100);
        routes.push(r);
        derive(&c, &system(routes, Vec::new()), &read(0xca6c)).remove(0)
    };
    // IPv6: /7 refused (IPv6's IPv4-shaped loopback hop does not count as
    // another interface), /8 accepted.
    let mut r7 = v6(route(100, Some("fe00::/7"), RouteType::Unreachable, Some(1)));
    r7.family = Family::V6;
    assert!(matches!(
        with(r7).outcome,
        Outcome::Refused(_, Refusal::RejectDefault { family: Family::V6, .. })
    ));
    let o = with(v6(route(100, Some("2000::/8"), RouteType::Prohibit, Some(1))));
    assert!(o.outcome.derived().is_some());
    assert_eq!(o.offers[&Family::V6].rejecting, ["2000::/8".parse::<IpNet>().unwrap()]);
    let o = with(route(100, Some("0.0.0.0/1"), RouteType::BlackHole, None));
    assert!(matches!(o.outcome, Outcome::Refused(_, Refusal::RejectDefault { .. })));
    let o = with(route(100, Some("10.20.0.0/16"), RouteType::BlackHole, None));
    assert_eq!(
        o.offers[&Family::V4].rejecting,
        ["10.20.0.0/16".parse::<IpNet>().unwrap()]
    );
    assert_eq!(
        o.offers[&Family::V4].coverage,
        Coverage::WholeFamily,
        "it counts for no coverage"
    );
}

#[test]
fn the_automatic_mode_is_refused_with_its_rules_priority() {
    let c = cfg(&["wg0"], "");
    let rules = vec![
        rule(
            Family::V4,
            32764,
            Selector {
                invert: true,
                fwmark: Some((51820, u32::MAX)),
                ..Selector::default()
            },
            Action::Lookup(51820),
            3,
        ),
        rule(
            Family::V4,
            32763,
            Selector::default(),
            Action::LookupSuppress {
                table: TABLE_MAIN,
                prefixlen: 0,
            },
            3,
        ),
    ];
    let s = system(tunnel_defaults(51820), rules.clone());
    let o = derive(&c, &s, &read(51820)).remove(0);
    assert_eq!(
        o.outcome,
        Outcome::Refused(Some(Kind::WireGuard), Refusal::AutomaticMode { priority: 32764 })
    );
    assert!(o.remedy.is_some(), "the settings to switch to");
    // The inverted rule alone is FR-ROUTE-10's, not a refusal.
    let s = system(tunnel_defaults(51820), rules[..1].to_vec());
    assert!(outcome(&c, &s, &read(51820)).derived().is_some());
}

#[test]
fn absent_waiting_unreadable_and_a_stale_read() {
    let c = cfg(&["wg9"], "");
    assert_eq!(
        outcome(&c, &system(Vec::new(), Vec::new()), &Devices::new()),
        Outcome::Absent
    );
    let c = cfg(&["wg0"], "");
    let s = system(tunnel_defaults(100), Vec::new());
    assert_eq!(outcome(&c, &s, &Devices::new()), Outcome::Waiting);
    let mut d = read(0xca6c);
    d.get_mut("wg0").unwrap().0 = 99;
    assert_eq!(outcome(&c, &s, &d), Outcome::Waiting, "read on another incarnation");
    d.insert("wg0".into(), (WG, Device::Unreadable));
    assert_eq!(
        outcome(&c, &s, &d),
        Outcome::Refused(Some(Kind::WireGuard), Refusal::Unreadable)
    );
}

#[test]
fn split_defaults_cover_the_family_or_part_of_it() {
    let c = cfg(&["wg0"], "");
    let offer_of = |routes: Vec<ObservedRoute>, f: Family| {
        derive(&c, &system(routes, Vec::new()), &read(0xca6c)).remove(0).offers[&f].clone()
    };
    let r = |d: &str| route(100, Some(d), RouteType::Unicast, Some(WG));
    let o = offer_of(vec![r("0.0.0.0/1"), r("128.0.0.0/1")], Family::V4);
    assert_eq!((o.coverage, o.default_route), (Coverage::WholeFamily, false));
    assert_eq!(offer_of(vec![r("0.0.0.0/1")], Family::V4).coverage, Coverage::Partial);
    assert_eq!(
        offer_of(vec![r("10.0.0.0/8")], Family::V4).coverage,
        Coverage::None,
        "a longer route is a bypass, not a split default"
    );
    let o = offer_of(vec![v6(r("::/1")), v6(r("8000::/1"))], Family::V6);
    assert_eq!(o.coverage, Coverage::WholeFamily);
    let o = offer_of(vec![r("0.0.0.0/1"), v6(r("2000::/3"))], Family::V6);
    assert_eq!(o.coverage, Coverage::Partial);
}

fn tailscale_rules(mark: u32, mask: u32, table: u32) -> Vec<ObservedRule> {
    let mut out = Vec::new();
    for f in Family::ALL {
        out.push(rule(
            f,
            5210,
            Selector {
                fwmark: Some((mark, mask)),
                ..Selector::default()
            },
            Action::Lookup(TABLE_MAIN),
            4,
        ));
        out.push(rule(f, 5270, Selector::default(), Action::Lookup(table), 4));
    }
    out
}

#[test]
fn tailscale_is_derived_from_tailscaleds_rules() {
    let c = cfg(&["tailscale0"], "");
    let routes = vec![
        route(52, Some("100.64.0.0/10"), RouteType::Unicast, Some(TUN)),
        route(52, Some("100.100.0.0/24"), RouteType::Throw, None),
    ];
    let s = system(routes.clone(), tailscale_rules(0x80000, TAILSCALE_MASK, 52));
    let o = derive(&c, &s, &Devices::new()).remove(0);
    assert_eq!(
        o.outcome,
        Outcome::Derived(
            Kind::Tailscale,
            Derivation {
                transport: (0x80000, TAILSCALE_MASK),
                table: 52
            }
        )
    );
    assert!(!o.usable(Family::V4), "no exit node: a bypass only");
    // Before tailscaled's rules: not recognised.
    let s = system(routes.clone(), Vec::new());
    assert_eq!(
        outcome(&c, &s, &Devices::new()),
        Outcome::Refused(
            None,
            Refusal::Type {
                kind: Some("tun".into())
            }
        )
    );
    // Before its login: its rules, its table still empty (tailscaled
    // 1.104.1 creates tailscale0 and installs its rules at its start).
    let s = system(Vec::new(), tailscale_rules(0x80000, TAILSCALE_MASK, 52));
    assert_eq!(
        outcome(&c, &s, &Devices::new()),
        Outcome::Derived(
            Kind::Tailscale,
            Derivation {
                transport: (0x80000, TAILSCALE_MASK),
                table: 52
            }
        )
    );
    // Before the login of a tailscaled started after another was killed:
    // the killed one's `throw 127.0.0.0/8` is left in table 52 (measured,
    // 1.104.1) and routes nothing, so the table counts as empty.
    let left = vec![route(52, Some("127.0.0.0/8"), RouteType::Throw, None)];
    let s = system(left.clone(), tailscale_rules(0x80000, TAILSCALE_MASK, 52));
    assert_eq!(
        outcome(&c, &s, &Devices::new()),
        Outcome::Derived(
            Kind::Tailscale,
            Derivation {
                transport: (0x80000, TAILSCALE_MASK),
                table: 52
            }
        ),
        "a table holding only throw routes"
    );
    // A throw route beside a route that routes (through another device, in
    // the other family; or a terminal one without a device): not empty.
    for other in [
        route(52, Some("2001:db8:60::/48"), RouteType::Unicast, Some(UPLINK)),
        route(52, Some("10.60.0.0/16"), RouteType::Unreachable, None),
    ] {
        let mut routes = left.clone();
        routes.push(other.clone());
        let s = system(routes, tailscale_rules(0x80000, TAILSCALE_MASK, 52));
        assert!(
            matches!(
                outcome(&c, &s, &Devices::new()),
                Outcome::Refused(None, Refusal::Type { .. })
            ),
            "{other:?}"
        );
    }
    // Two candidate tables that route nothing: not told apart.
    let mut two = left.clone();
    two.push(route(53, Some("127.0.0.0/8"), RouteType::Throw, None));
    let mut rules = tailscale_rules(0x80000, TAILSCALE_MASK, 52);
    rules.extend(tailscale_rules(0x80000, TAILSCALE_MASK, 53));
    let s = system(two, rules);
    assert!(matches!(
        outcome(&c, &s, &Devices::new()),
        Outcome::Refused(None, Refusal::Type { .. })
    ));
    // Before its login, only tailscaled's own mark and table: another
    // program's empty table and mark rule on a `tun` device are not it.
    for (mark, table) in [(0x30000, 52), (0x80000, 53)] {
        let s = system(Vec::new(), tailscale_rules(mark, TAILSCALE_MASK, table));
        assert!(
            matches!(
                outcome(&c, &s, &Devices::new()),
                Outcome::Refused(None, Refusal::Type { .. })
            ),
            "{mark:#x} {table}"
        );
    }
    // What the kernel gives tailscale0 once tailscaled opens it (an IPv6
    // link-local route, multicast in the local table) does not count.
    let kernel = vec![
        route(254, Some("fe80::/64"), RouteType::Unicast, Some(TUN)),
        route(255, Some("ff00::/8"), RouteType::Multicast, Some(TUN)),
    ];
    let s = system(kernel, tailscale_rules(0x80000, TAILSCALE_MASK, 52));
    assert!(
        matches!(outcome(&c, &s, &Devices::new()), Outcome::Derived(Kind::Tailscale, _)),
        "a logged-out tailscale0 with the kernel's link-local state"
    );
    // Before its login, a `tun` device that carries routes is another
    // VPN's, beside a logged-out tailscaled (PK9-F45).
    let busy = vec![route(254, Some("10.60.0.0/16"), RouteType::Unicast, Some(TUN))];
    let s = system(busy, tailscale_rules(0x80000, TAILSCALE_MASK, 52));
    assert!(
        matches!(
            outcome(&c, &s, &Devices::new()),
            Outcome::Refused(None, Refusal::Type { .. })
        ),
        "a tun device with routes"
    );
    // An empty table beside another program's: not told apart.
    let other = vec![route(60, Some("10.60.0.0/16"), RouteType::Unicast, Some(5))];
    let mut rules = tailscale_rules(0x80000, TAILSCALE_MASK, 52);
    rules.extend(tailscale_rules(0x80000, TAILSCALE_MASK, 53));
    let s = system(other, rules);
    assert!(matches!(
        outcome(&c, &s, &Devices::new()),
        Outcome::Refused(None, Refusal::Type { .. })
    ));
    // Another mask in tailscaled's rules, and a field overlapping its byte.
    let s = system(routes.clone(), tailscale_rules(0x80000, 0x000f_0000, 52));
    assert!(matches!(
        outcome(&c, &s, &Devices::new()),
        Outcome::Refused(Some(Kind::Tailscale), Refusal::TailscaleMask { mask: 0x000f_0000 })
    ));
    let overlapping = cfg(&["tailscale0"], "fwmark_mask = 0x00ff0000");
    let s = system(routes.clone(), tailscale_rules(0x80000, TAILSCALE_MASK, 52));
    assert!(matches!(
        outcome(&overlapping, &s, &Devices::new()),
        Outcome::Refused(Some(Kind::Tailscale), Refusal::TailscaleMask { .. })
    ));
    // Two candidate tables.
    let mut two = routes;
    two.push(route(53, Some("100.65.0.0/16"), RouteType::Unicast, Some(TUN)));
    let mut rules = tailscale_rules(0x80000, TAILSCALE_MASK, 52);
    rules.push(rule(Family::V4, 5271, Selector::default(), Action::Lookup(53), 4));
    let s = system(two, rules);
    assert_eq!(
        outcome(&c, &s, &Devices::new()),
        Outcome::Refused(Some(Kind::Tailscale), Refusal::Ambiguous)
    );
}

#[test]
fn another_kind_is_refused_as_a_type() {
    let c = cfg(&["eth9"], "");
    let mut s = system(Vec::new(), Vec::new());
    s.links.insert(13, link(13, "eth9", None));
    assert_eq!(
        outcome(&c, &s, &Devices::new()),
        Outcome::Refused(None, Refusal::Type { kind: None })
    );
    s.links.insert(13, link(13, "eth9", Some("dummy")));
    let o = derive(&c, &s, &Devices::new()).remove(0);
    let (_, detail) = message(&o, &c).unwrap();
    assert!(detail.contains("eth9 is a device of kind dummy"), "{detail}");
}

#[test]
fn remedies_propose_distinct_free_marks_and_tables() {
    let c = cfg(&["wg0", "wg1"], "");
    let mut s = system(
        Vec::new(),
        vec![rule(
            Family::V4,
            900,
            Selector {
                fwmark: Some((0xca6c, u32::MAX)),
                ..Selector::default()
            },
            Action::Lookup(51820),
            3,
        )],
    );
    s.links.insert(12, link(12, "wg1", Some("wireguard")));
    let mut d = read(0);
    d.insert(
        "wg1".into(),
        (
            12,
            Device::Read(Header {
                fwmark: 0,
                listen_port: 1,
            }),
        ),
    );
    let o = derive(&c, &s, &d);
    assert_eq!(
        o[0].remedy,
        Some((0xca6d, 51821)),
        "skips the mark and the table a rule uses"
    );
    assert_eq!(o[1].remedy, Some((0xca6e, 51822)), "distinct across overlays");
    let (summary, detail) = message(&o[0], &c).unwrap();
    assert!(summary.contains("zero_mark"), "{summary}");
    assert!(detail.starts_with("To use wg0, for wg-quick"), "{detail}");
    assert!(detail.contains("Table = 51821 and FwMark = 0xca6d"), "{detail}");
    assert!(
        detail.contains("nmcli connection modify wg0 wireguard.fwmark 0xca6d"),
        "{detail}"
    );
    // A field in the low bytes moves the mark past it.
    assert_eq!(clear_of(0xca6c, 0x0000_ff00 | TAILSCALE_MASK), Some(0x0100_0000));
    assert_eq!(clear_of(0xca6c, 0x0000_00ff | TAILSCALE_MASK), Some(0xcb00));
}

#[test]
fn the_tailscale_mask_matches_the_rulesets_transport_set() {
    let masks = crate::nft::transport_masks(crate::model::FwMask::new(0xff00_0000).unwrap());
    assert_eq!(masks, [0x00ff_ffff, TAILSCALE_MASK]);
}

#[test]
fn an_mtu_counts_only_under_interface() {
    assert!(has_mtu("[Interface]\nPrivateKey = x\n mtu = 1412\n[Peer]\n"));
    assert!(!has_mtu("[Interface]\nPrivateKey = x\n[Peer]\nMTU = 1412\n"));
    assert!(!has_mtu("[Interface]\nMTU =\n"));
}

#[test]
fn startup_lists_bypassing_policies_and_refuses_other_tunnels() {
    // A policy naming uplink a beside a usable wg0.
    let c = crate::config::resolved(
        "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n[[overlay]]\ninterface = \"wg0\"\n[[overlay]]\ninterface = \"tun0\"\n[[policy]]\nname = \"web\"\nprotocol = \"tcp\"\ndestination_port = 443\nuplink = \"a\"\n",
    );
    let mut s = system(tunnel_defaults(51820), Vec::new());
    s.links.insert(14, link(14, "tun0", Some("tun")));
    let d = derive(&c, &s, &read(0xca6c));
    let f = checks(
        &c,
        &crate::identify::identify(&c, &s.links, &Default::default()),
        &s,
        &d,
        true,
        false,
    );
    let codes: Vec<_> = f.items.iter().map(|d| d.code).collect();
    assert_eq!(
        codes,
        [
            crate::doc::Code::OverlayTypeUnsupported,
            crate::doc::Code::PolicyBypassesOverlay
        ]
    );
    assert!(f.has_errors());
    assert!(
        f.items[1].summary().contains("directly through a, outside the VPN wg0"),
        "{}",
        f.items[1].summary()
    );
    // A reload checks the refusals only.
    assert_eq!(
        checks(
            &c,
            &crate::identify::identify(&c, &s.links, &Default::default()),
            &s,
            &d,
            false,
            false
        )
        .items
        .len(),
        1
    );
}
