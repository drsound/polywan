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
    // Declared, the overlay's own refusal reports it.
    let declared = after_guard(
        &crate::config::resolved(&format!(
            "{}[[overlay]]\ninterface = \"wg1\"\n",
            "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n"
        )),
        &s,
        &Devices::new(),
        &[],
    );
    assert!(declared.is_empty(), "{declared:?}");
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
    assert!(after_guard(&cfg(&["tailscale0"]), &s, &Devices::new(), &[]).is_empty());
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
    ];
    let s = system(routes, Vec::new());
    let d = unused_routes(&cfg, &s, Instant::now());
    assert_eq!(
        codes(&d),
        [
            Code::UnusedDefaultRoute,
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
    // Controls: the uplink's default alone, ties between uplinks.
    let s = system(vec![route(TABLE_MAIN, None, WANA, 100)], Vec::new());
    assert!(unused_routes(&cfg, &s, Instant::now()).is_empty());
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
