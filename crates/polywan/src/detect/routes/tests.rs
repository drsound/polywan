//! FR-ROUTE-10's detections against fixtures (AS-66's cases and
//! controls).

use netlink_packet_route::route::RouteType;

use super::*;
use crate::netlink::msg::{self, ObservedHop, ObservedLink};
use crate::netlink::wireguard::Header;
use crate::plan::{Rule, RuleKind, Selector};

const WANA: u32 = 2;
const BR0: u32 = 4;
const GRE: u32 = 5;
const ETH: u32 = 6;
const WG1: u32 = 7;
const TS: u32 = 8;
const LO: u32 = 1;

fn cfg_with(overlays: &[&str]) -> Resolved {
    cfg(overlays)
}

fn cfg(overlays: &[&str]) -> Resolved {
    let mut text = "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n"
        .to_owned();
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
        mtu: Some(1500),
        stack: Default::default(),
        permanent_address: None,
    }
}

fn route(table: u32, dst: Option<&str>, ifindex: u32, metric: u32) -> ObservedRoute {
    let net: Option<ipnet::IpNet> = dst.map(|d| d.parse().unwrap());
    ObservedRoute {
        family: Family::V4,
        table,
        protocol: 3,
        metric,
        destination: net.map(|n| (n.addr(), n.prefix_len())),
        kind: RouteType::Unicast,
        source: None,
        source_prefix: None,
        tos: 0,
        nexthops: vec![ObservedHop {
            ifindex,
            gateway: None,
            weight: 1,
            onlink: false,
            dead: false,
            linkdown: false,
        }],
        nexthop_id: None,
        encap: false,
        preference: 0,
        expires_at: None,
    }
}

fn rule(priority: u32, selector: Selector, action: Action) -> ObservedRule {
    let r = Rule {
        family: Family::V4,
        priority,
        selector,
        action,
        kind: RuleKind::Balance,
    };
    ObservedRule::parse(&msg::rule_message(&r, 3)).unwrap()
}

fn system(routes: Vec<ObservedRoute>, rules: Vec<ObservedRule>) -> System {
    let mut s = System::default();
    for l in [
        link(LO, "lo", None),
        link(WANA, "wana", None),
        link(BR0, "br0", Some("bridge")),
        link(GRE, "gre1", Some("gre")),
        link(ETH, "eth1", None),
        link(WG1, "wg1", Some("wireguard")),
        link(TS, "tailscale0", Some("tun")),
    ] {
        s.links.insert(l.index, l);
    }
    for r in routes {
        s.insert_route(&crate::system::Scope::default(), r);
    }
    s.rules = rules;
    s
}

fn codes(d: &[Detection]) -> Vec<Code> {
    d.iter().map(|d| d.code).collect()
}

#[test]
fn an_automatic_mode_after_the_guard_names_its_device_and_settings() {
    let cfg = cfg(&[]);
    // wg-quick's automatic mode for wg1, after PolyWAN's rules (B + 699 is
    // 1699 by default).
    let rules = vec![
        rule(
            32764,
            Selector {
                invert: true,
                ..Selector::mark(0xca6c, u32::MAX)
            },
            Action::Lookup(51820),
        ),
        rule(
            32763,
            Selector::default(),
            Action::LookupSuppress {
                table: TABLE_MAIN,
                prefixlen: 0,
            },
        ),
        rule(32766, Selector::default(), Action::Lookup(TABLE_MAIN)),
        rule(32767, Selector::default(), Action::Lookup(TABLE_DEFAULT)),
    ];
    let s = system(vec![route(51820, None, WG1, 0)], rules);
    let d = after_guard(&cfg, &s, &Devices::new(), &[]);
    assert_eq!(
        codes(&d),
        [Code::ForeignRuleAfterGuard],
        "only the lookup of 51820: {d:?}"
    );
    assert_eq!(d[0].object.name.as_str(), "ipv4 priority 32764");
    assert!(d[0].summary.contains("wg1's automatic mode"), "{}", d[0].summary);
    assert!(
        d[0].detail.starts_with(
            "To route through wg1 with PolyWAN, declare it as an [[overlay]] and, for wg-quick, set these two lines"
        ),
        "{}",
        d[0].detail
    );
    // The free table skips 51820, which holds routes and is looked up.
    assert!(d[0].detail.contains("Table = 51821"), "{}", d[0].detail);
    // Declared, the overlay's own refusal reports it (PK9-R10).
    let declared_cfg = cfg_with(&["wg1"]);
    let devices: Devices = [(
        "wg1".to_owned(),
        (
            WG1,
            Device::Read(Header {
                fwmark: 0xca6c,
                listen_port: 51820,
            }),
        ),
    )]
    .into_iter()
    .collect();
    let overlays = crate::overlay::derive(&declared_cfg, &s, &devices);
    assert!(matches!(
        overlays[0].outcome,
        Outcome::Refused(_, Refusal::AutomaticMode { .. })
    ));
    let declared = after_guard(&declared_cfg, &s, &devices, &overlays);
    assert!(declared.is_empty(), "{declared:?}");
    // Not the group's (PK9-R10): a conditional lookup of main, an
    // administrator's lookup of default at another priority than the
    // kernel's, a suppress rule of an unrelated table.
    let mut s = s;
    s.rules
        .push(rule(30001, Selector::mark(0x5, u32::MAX), Action::Lookup(TABLE_MAIN)));
    s.rules
        .push(rule(20000, Selector::default(), Action::Lookup(TABLE_DEFAULT)));
    s.rules.push(rule(
        30002,
        Selector::default(),
        Action::LookupSuppress {
            table: 300,
            prefixlen: 0,
        },
    ));
    let d = after_guard(&declared_cfg, &s, &devices, &overlays);
    let mut names: Vec<&str> = d.iter().map(|d| d.object.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["ipv4 priority 20000", "ipv4 priority 30001", "ipv4 priority 30002"],
        "{d:?}"
    );
}

#[test]
fn tailscale_rules_are_reported_only_without_its_overlay() {
    let rules = vec![
        rule(
            5210,
            Selector::mark(0x80000, TAILSCALE_MASK),
            Action::Lookup(TABLE_MAIN),
        ),
        rule(5270, Selector::default(), Action::Lookup(52)),
    ];
    let s = system(vec![route(52, Some("100.64.0.0/10"), TS, 0)], rules);
    let d = after_guard(&cfg(&[]), &s, &Devices::new(), &[]);
    assert_eq!(codes(&d), [Code::ForeignRuleAfterGuard]);
    assert!(d[0].detail.contains("interface = \"tailscale0\""), "{}", d[0].detail);
    let declared = cfg(&["tailscale0"]);
    let overlays = crate::overlay::derive(&declared, &s, &Devices::new());
    assert!(matches!(overlays[0].outcome, Outcome::Derived(Kind::Tailscale, _)));
    assert!(after_guard(&declared, &s, &Devices::new(), &overlays).is_empty());
    // A rule with Tailscale's mask but neither its mark nor its lookups.
    let mut other = s.clone();
    other
        .rules
        .push(rule(5300, Selector::mark(0x10000, TAILSCALE_MASK), Action::Lookup(300)));
    let d = after_guard(&declared, &other, &Devices::new(), &overlays);
    assert_eq!(d.len(), 1, "{d:?}");
    assert_eq!(d[0].object.name.as_str(), "ipv4 priority 5300");
    // An unknown table: the generic remedy.
    let s = system(
        vec![route(300, Some("10.0.0.0/8"), ETH, 0)],
        vec![rule(30000, Selector::default(), Action::Lookup(300))],
    );
    let d = after_guard(&cfg(&[]), &s, &Devices::new(), &[]);
    assert!(
        d[0].detail
            .starts_with("Remove the rule, or give it a priority below 1000"),
        "{}",
        d[0].detail
    );
}

#[test]
fn defaults_and_short_routes_that_polywan_never_uses() {
    let cfg = cfg(&["wg9"]);
    let routes = vec![
        route(TABLE_MAIN, None, WANA, 100),
        // A bridge's default chosen over the uplink's.
        route(TABLE_MAIN, None, BR0, 50),
        route(TABLE_MAIN, Some("0.0.0.0/1"), GRE, 0),
        route(TABLE_MAIN, Some("128.0.0.0/1"), WANA, 0),
        route(TABLE_MAIN, Some("128.0.0.0/1"), ETH, 5),
        // Longer prefixes win under INV-1: not reported.
        route(TABLE_MAIN, Some("10.0.0.0/8"), ETH, 0),
        route(TABLE_MAIN, Some("0.0.0.0/1"), LO, 9),
        // A TOS-specific one too (PK9-R11).
        {
            let mut r = route(TABLE_MAIN, Some("128.0.0.0/1"), ETH, 9);
            r.tos = 4;
            r
        },
    ];
    let s = system(routes, Vec::new());
    let d = unused_routes(
        &cfg,
        &crate::identify::identify(&cfg, &s.links, &Default::default()),
        &s,
        Instant::now(),
    );
    crate::doc::testing::expect_code(&d, Code::UnusedDefaultRoute);
    crate::doc::testing::expect_code(&d, Code::UnusedShortRoute);
    assert_eq!(
        codes(&d),
        [
            Code::UnusedDefaultRoute,
            Code::UnusedShortRoute,
            Code::UnusedShortRoute,
            Code::UnusedShortRoute,
            Code::UnusedShortRoute
        ],
        "{d:?}"
    );
    assert_eq!(d[0].object.name.as_str(), "ipv4 default dev br0 metric 50");
    assert!(
        d[0].detail
            .starts_with("To route through br0, declare it as an [[uplink]]")
    );
    assert!(d[1].detail.contains("declare gre1 as an [[uplink]]"), "{}", d[1].detail);
    assert!(!d[2].detail.contains("declare wana"), "an uplink: {}", d[2].detail);
    assert_eq!(d[4].object.name.as_str(), "ipv4 128.0.0.0/1 tos 0x4 dev eth1 metric 9");
    // Controls: the uplink's default alone, ties between uplinks.
    let s = system(vec![route(TABLE_MAIN, None, WANA, 100)], Vec::new());
    assert!(
        unused_routes(
            &cfg,
            &crate::identify::identify(&cfg, &s.links, &Default::default()),
            &s,
            Instant::now()
        )
        .is_empty()
    );
}

#[test]
fn an_undeclared_wireguard_mark_inside_the_field() {
    let cfg = cfg(&[]);
    let s = system(Vec::new(), Vec::new());
    let read = |mark: u32, at: u32| -> Devices {
        [(
            "wg1".to_owned(),
            (
                at,
                Device::Read(Header {
                    fwmark: mark,
                    listen_port: 51820,
                }),
            ),
        )]
        .into_iter()
        .collect()
    };
    let d = wireguard_marks(&cfg, &s, &read(0x0100_0000, WG1));
    assert_eq!(codes(&d), [Code::WireguardMarkInField]);
    assert!(d[0].detail.contains("outside 0xff000000"), "{}", d[0].detail);
    assert!(wireguard_marks(&cfg, &s, &read(0xca6c, WG1)).is_empty());
    assert!(
        wireguard_marks(&cfg, &s, &read(0x0100_0000, 99)).is_empty(),
        "read on another incarnation"
    );
}

/// FR-KS-6: with IPv6 unmanaged and the kill switch on, a foreign rule
/// before the tail that every lookup meets and whose table holds a
/// default-like IPv6 route through an undeclared interface is reported; a
/// declared overlay's, a marked rule's and a suppressed default are not.
#[test]
fn fr_ks_6_foreign_rules_before_the_tail() {
    let ks = |overlays: &[&str]| {
        let mut text = "[routing]\noverlay_kill_switch = true\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n".to_owned();
        for o in overlays {
            text += &format!("[[overlay]]\ninterface = \"{o}\"\n");
        }
        crate::config::resolved(&text)
    };
    let v6 = |table: u32, dst: &str, ifindex: u32| {
        let net: ipnet::IpNet = dst.parse().unwrap();
        ObservedRoute {
            family: Family::V6,
            destination: (net.prefix_len() > 0).then(|| (net.addr(), net.prefix_len())),
            ..route(table, None, ifindex, 1024)
        }
    };
    let rule6 = |priority: u32, selector: Selector, action: Action| {
        let r = Rule {
            family: Family::V6,
            priority,
            selector,
            action,
            kind: RuleKind::Balance,
        };
        ObservedRule::parse(&msg::rule_message(&r, 3)).unwrap()
    };
    let rules = vec![
        rule6(5270, Selector::default(), Action::Lookup(52)),
        rule6(5210, Selector::mark(0x80000, 0xff0000), Action::Lookup(TABLE_MAIN)),
        rule6(
            32764,
            Selector::default(),
            Action::LookupSuppress {
                table: TABLE_MAIN,
                prefixlen: 0,
            },
        ),
    ];
    let s = system(vec![v6(52, "::/0", TS), v6(TABLE_MAIN, "::/0", ETH)], rules.clone());
    let cfg = ks(&["wg1"]);
    let id = crate::identify::identify(&cfg, &s.links, &Default::default());
    let d = before_tail(&cfg, &id, &s, Instant::now());
    assert_eq!(codes(&d), [Code::ForeignRuleBeforeRange], "{d:?}");
    assert!(
        d[0].summary.contains("priority 5270") && d[0].summary.contains("tailscale0"),
        "{d:?}"
    );
    assert!(
        d[0].detail.starts_with("If tailscale0 is a WireGuard or Tailscale VPN"),
        "{d:?}"
    );
    // tailscale0 declared: its own rule is not reported.
    let cfg = ks(&["wg1", "tailscale0"]);
    let id = crate::identify::identify(&cfg, &s.links, &Default::default());
    assert!(before_tail(&cfg, &id, &s, Instant::now()).is_empty());
    // A split default that suppress_prefixlength 0 does not hide, before
    // the tail (a rule at 32764 would be after it: its own report).
    let mut rules = rules;
    rules.push(rule6(
        3000,
        Selector::default(),
        Action::LookupSuppress {
            table: TABLE_MAIN,
            prefixlen: 0,
        },
    ));
    let s = system(vec![v6(TABLE_MAIN, "::/0", ETH), v6(TABLE_MAIN, "::/1", ETH)], rules);
    let cfg = ks(&["wg1"]);
    let id = crate::identify::identify(&cfg, &s.links, &Default::default());
    let d = before_tail(&cfg, &id, &s, Instant::now());
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(
        d[0].summary.contains("priority 3000") && d[0].summary.contains("eth1"),
        "{d:?}"
    );
    // Without the kill switch, nothing.
    let off = crate::config::resolved("[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n");
    let id = crate::identify::identify(&off, &s.links, &Default::default());
    assert!(before_tail(&off, &id, &s, Instant::now()).is_empty());
}
