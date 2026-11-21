//! The VPN default's choice against fixtures (design note 9 D7, D18):
//! NetworkManager's and OpenVPN's shapes, the refusals, the routes not
//! chosen, the kill switch, the borrowed source address.

use std::net::IpAddr;

use netlink_packet_route::address::AddressFlags;

use super::*;
use crate::netlink::msg::{ObservedAddress, ObservedHop};

const WANA: u32 = 2;
const WANB: u32 = 3;
const TUN0: u32 = 5;
const TUN1: u32 = 6;
const BR0: u32 = 7;
const PPP0: u32 = 8;
const WG0: u32 = 9;

/// The devices the configuration identifies in `s` (FR-DISC-1).
fn ident(cfg: &Resolved, s: &System) -> Identification {
    crate::identify::identify(cfg, &s.links, &BTreeMap::new())
}

fn cfg(extra_routing: &str) -> Resolved {
    crate::config::resolved(&format!(
        "[routing]\n{extra_routing}\n[[downlink]]\ninterface = \"lan\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n\
         [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n\
         [[overlay]]\ninterface = \"wg0\"\n"
    ))
}

fn link(index: u32, name: &str, kind: Option<&str>, ppp: bool) -> ObservedLink {
    ObservedLink {
        index,
        name: name.into(),
        up: true,
        lower_up: true,
        point_to_point: kind.is_some() || ppp,
        kind: kind.map(Into::into),
        ppp,
        mtu: Some(1500),
        stack: Default::default(),
        permanent_address: None,
    }
}

/// A main-table route to `dst` (`None`: default, IPv4 unless the gateway
/// is IPv6) through `hops` (interface and gateway), with `metric`.
fn route(dst: Option<&str>, hops: &[(u32, Option<&str>)], metric: u32) -> ObservedRoute {
    let net: Option<IpNet> = dst.map(|d| d.parse().unwrap());
    let gateway = hops.iter().find_map(|(_, g)| g.map(|g| g.parse::<IpAddr>().unwrap()));
    let family = match (net, gateway) {
        (Some(n), _) => Family::of(n.addr()),
        (None, Some(g)) => Family::of(g),
        (None, None) => Family::V4,
    };
    ObservedRoute {
        family,
        table: TABLE_MAIN,
        protocol: 3,
        metric,
        destination: net.map(|n| (n.addr(), n.prefix_len())),
        kind: RouteType::Unicast,
        source: None,
        source_prefix: None,
        tos: 0,
        nexthops: hops
            .iter()
            .map(|(i, g)| ObservedHop {
                ifindex: *i,
                gateway: g.map(|g| g.parse().unwrap()),
                weight: 1,
                onlink: false,
                dead: false,
                linkdown: false,
            })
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

/// wana and wanb (uplinks), tun0 and tun1 (tun), br0 (bridge), ppp0, wg0
/// (the declared overlay); tun0 holds 10.8.0.2/24 and fd00:8::2/64.
fn system(routes: Vec<ObservedRoute>) -> System {
    let scope = crate::system::Scope::default();
    let mut s = System::default();
    for l in [
        link(WANA, "wana", None, false),
        link(WANB, "wanb", None, false),
        link(TUN0, "tun0", Some("tun"), false),
        link(TUN1, "tun1", Some("tun"), false),
        link(BR0, "br0", Some("bridge"), false),
        link(PPP0, "ppp0", None, true),
        link(WG0, "wg0", Some("wireguard"), false),
    ] {
        s.links.insert(l.index, l);
    }
    for a in ["10.8.0.2/24", "fd00:8::2/64"] {
        let n: IpNet = a.parse().unwrap();
        let a = ObservedAddress {
            index: TUN0,
            family: Family::of(n.addr()),
            address: n.addr(),
            prefix_len: n.prefix_len(),
            peer: None,
            scope: 0,
            flags: AddressFlags::Permanent,
        };
        s.addresses.insert((a.index, a.address), a);
    }
    for r in routes {
        s.insert_route(&scope, r);
    }
    s
}

/// The uplinks' IPv4 defaults at metric 100.
fn uplinks4() -> Vec<ObservedRoute> {
    vec![
        route(None, &[(WANA, Some("192.0.2.1"))], 100),
        route(None, &[(WANB, Some("198.51.100.1"))], 101),
    ]
}

fn eval(cfg: &Resolved, routes: Vec<ObservedRoute>) -> (FamilyDefault, Outcome) {
    let s = system(routes);
    let d = compute(cfg, &ident(cfg, &s), &s, Instant::now())
        .remove(&Family::V4)
        .unwrap();
    let o = outcome(&s, Family::V4, &d, cfg.routing.overlay_kill_switch);
    (d, o)
}

fn codes(o: &Outcome) -> Vec<Code> {
    o.detections.iter().map(|d| d.code).collect()
}

#[test]
fn a_tunnel_default_below_the_uplinks_is_copied() {
    // NetworkManager's shape: the tunnel's /0 at metric 50, its host route
    // to the server through the uplink.
    let cfg = cfg("");
    let mut routes = uplinks4();
    routes.push(route(None, &[(TUN0, None)], 50));
    routes.push(route(Some("203.0.113.9/32"), &[(WANA, Some("192.0.2.1"))], 50));
    let (_, o) = eval(&cfg, routes);
    assert_eq!(
        o.copies,
        [(
            None,
            NextHop {
                ifindex: TUN0,
                gateway: None,
                onlink: false,
                weight: 1
            }
        )]
    );
    assert_eq!(o.published.state, VpnDefaultState::InUse);
    assert_eq!(o.published.interface.as_deref(), Some("tun0"));
    assert_eq!(o.published.prefixes.entries(), ["default"]);
    assert_eq!(codes(&o), [Code::VpnDefaultInUse], "tun0 has its own address");
    let d = &o.detections[0];
    assert!(d.summary.contains("go through tun0's VPN (default)"), "{}", d.summary);
    assert!(
        d.detail.contains("does not protect against the VPN failing"),
        "{}",
        d.detail
    );
}

#[test]
fn openvpn_def1_split_routes_are_copied_together_with_their_gateway() {
    let cfg = cfg("");
    let mut routes = uplinks4();
    for p in ["0.0.0.0/1", "128.0.0.0/1"] {
        routes.push(route(Some(p), &[(TUN0, Some("10.8.0.1"))], 0));
    }
    // A /0 through the same tunnel too: copied together.
    routes.push(route(None, &[(TUN0, Some("10.8.0.1"))], 10));
    let (_, o) = eval(&cfg, routes);
    assert_eq!(o.published.prefixes.entries(), ["default", "0.0.0.0/1", "128.0.0.0/1"]);
    assert!(
        o.copies
            .iter()
            .all(|(_, h)| h.ifindex == TUN0 && h.gateway == Some("10.8.0.1".parse().unwrap()))
    );
}

#[test]
fn ipv6_split_prefixes_up_to_7_are_candidates() {
    let cfg = cfg("");
    let mut routes = vec![v6(route(None, &[(WANA, Some("fe80::1"))], 1024))];
    for p in ["::/3", "2000::/4", "3000::/4", "fc00::/7"] {
        routes.push(v6(route(Some(p), &[(TUN0, None)], 1024)));
    }
    // A /8 is not a split default: it bypasses PolyWAN (INV-1).
    routes.push(v6(route(Some("fd00::/8"), &[(TUN0, None)], 1024)));
    let s = system(routes);
    let d = compute(&cfg, &ident(&cfg, &s), &s, Instant::now())
        .remove(&Family::V6)
        .unwrap();
    let o = outcome(&s, Family::V6, &d, false);
    assert_eq!(
        o.published.prefixes.entries(),
        ["::/3", "2000::/4", "3000::/4", "fc00::/7"]
    );
}

#[test]
fn a_tunnel_default_above_the_uplinks_is_not_chosen() {
    let cfg = cfg("");
    let mut routes = uplinks4();
    routes.push(route(None, &[(TUN0, None)], 200));
    let (d, o) = eval(&cfg, routes);
    assert!(o.copies.is_empty() && d.refusal.is_none());
    assert_eq!(codes(&o), [Code::VpnDefaultNotChosen]);
    assert_eq!(o.published.state, VpnDefaultState::NotUsed);
    assert_eq!(o.published.findings, [Code::VpnDefaultNotChosen]);
    let n = &o.detections[0];
    assert_eq!(n.object.kind, ObjectKind::Route);
    assert_eq!(n.object.name.as_str(), "ipv4 default dev tun0 metric 200");
    assert!(
        n.summary
            .contains("the main table prefers default via 192.0.2.1 dev wana metric 100"),
        "{}",
        n.summary
    );
}

#[test]
fn ties_multipath_two_interfaces_and_shapes_refuse_the_family() {
    let cfg = cfg("");
    let refusal = |routes: Vec<ObservedRoute>| {
        let (d, o) = eval(&cfg, routes);
        assert!(o.copies.is_empty());
        assert_eq!(codes(&o).last(), Some(&Code::VpnDefaultNotCopied), "{o:?}");
        assert_eq!(o.published.state, VpnDefaultState::NotUsed);
        d.refusal.unwrap().reason()
    };
    // A tie between the tunnel and an uplink.
    let mut tie = uplinks4();
    tie.push(route(None, &[(TUN0, None)], 100));
    assert_eq!(refusal(tie), "tie");
    // A multipath default through the tunnel and an uplink, chosen.
    let mut multi = uplinks4();
    multi.push(route(None, &[(TUN0, None), (WANA, Some("192.0.2.1"))], 50));
    assert_eq!(refusal(multi), "multipath");
    // Split routes through two VPN interfaces.
    let mut two = uplinks4();
    two.push(route(Some("0.0.0.0/1"), &[(TUN0, None)], 0));
    two.push(route(Some("128.0.0.0/1"), &[(TUN1, None)], 0));
    assert_eq!(refusal(two), "several_interfaces");
    // A source prefix, wherever its metric.
    let mut source = uplinks4();
    let mut r = route(None, &[(TUN0, None)], 500);
    r.source_prefix = Some(("10.1.0.0".parse().unwrap(), 16));
    source.push(r);
    assert_eq!(refusal(source), "unsupported_shape");
    // A nexthop object chosen.
    let mut object = uplinks4();
    let mut r = route(None, &[(TUN0, None)], 50);
    r.nexthop_id = Some(7);
    object.push(r);
    assert_eq!(refusal(object), "unsupported_shape");
    // Even when every route of the tie is through one interface.
    let mut same = uplinks4();
    same.push(route(None, &[(TUN0, None)], 50));
    same.push(route(None, &[(TUN0, Some("10.8.0.1"))], 50));
    assert_eq!(refusal(same), "tie");
}

/// A chosen route with an encapsulation is refused, decoded from the wire
/// beside a congestion-control metric (a string since netlink-packet-route
/// 0.34); the same route without the encapsulation is copied.
#[test]
fn an_encapsulated_route_is_not_copied() {
    use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
    use netlink_packet_route::route::{
        MplsLabel, RouteAttribute, RouteLwEnCapType, RouteLwTunnelEncap, RouteMessage, RouteMetric, RouteMplsIpTunnel,
        RouteProtocol,
    };
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
    let wire = |encap: bool| {
        let mut m = RouteMessage::default();
        m.header.address_family = AddressFamily::Inet;
        m.header.table = 254;
        m.header.protocol = RouteProtocol::Boot;
        m.header.kind = RouteType::Unicast;
        m.attributes = vec![
            RouteAttribute::Table(TABLE_MAIN),
            RouteAttribute::Priority(50),
            RouteAttribute::Metrics(vec![RouteMetric::CcAlgo("cubic".into())]),
            RouteAttribute::Oif(TUN0),
        ];
        if encap {
            m.attributes.push(RouteAttribute::EncapType(RouteLwEnCapType::Mpls));
            m.attributes.push(RouteAttribute::Encap(vec![RouteLwTunnelEncap::Mpls(
                RouteMplsIpTunnel::Destination(vec![MplsLabel {
                    label: 100,
                    traffic_class: 0,
                    bottom_of_stack: true,
                    ttl: 0,
                }]),
            )]));
        }
        let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewRoute(m));
        nl.finalize();
        let mut buf = vec![0; nl.buffer_len()];
        nl.serialize(&mut buf);
        match NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf)
            .unwrap()
            .payload
        {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(m)) => ObservedRoute::parse(&m).unwrap(),
            p => panic!("{p:?}"),
        }
    };
    let cfg = cfg("");
    let mut plain = uplinks4();
    plain.push(wire(false));
    let (d, o) = eval(&cfg, plain);
    assert!(d.refusal.is_none());
    assert_eq!(o.published.prefixes.entries(), ["default"]);
    let mut encapsulated = uplinks4();
    encapsulated.push(wire(true));
    let (d, o) = eval(&cfg, encapsulated);
    assert!(o.copies.is_empty());
    assert_eq!(codes(&o).last(), Some(&Code::VpnDefaultNotCopied), "{o:?}");
    assert!(
        matches!(
            &d.refusal,
            Some(NotCopied::UnsupportedShape {
                route,
                shape: "an encapsulation",
            }) if route == "default encap dev tun0 metric 50"
        ),
        "{:?}",
        d.refusal
    );
}

#[test]
fn a_tie_between_the_uplinks_alone_changes_nothing() {
    let cfg = cfg("");
    let mut routes = vec![
        route(None, &[(WANA, Some("192.0.2.1"))], 100),
        route(None, &[(WANB, Some("198.51.100.1"))], 100),
    ];
    // Beside a tunnel /1 chosen for its own prefix.
    routes.push(route(Some("0.0.0.0/1"), &[(TUN0, None)], 0));
    let (d, o) = eval(&cfg, routes);
    assert!(d.refusal.is_none());
    assert_eq!(o.published.prefixes.entries(), ["0.0.0.0/1"]);
    assert_eq!(codes(&o), [Code::VpnDefaultInUse]);
}

#[test]
fn other_devices_and_dead_routes_are_no_candidates() {
    let cfg = cfg("");
    let mut routes = uplinks4();
    // A bridge, the declared overlay: not VPN-type interfaces.
    routes.push(route(None, &[(BR0, None)], 10));
    routes.push(route(Some("0.0.0.0/1"), &[(WG0, None)], 0));
    let mut down = route(Some("128.0.0.0/1"), &[(TUN0, None)], 0);
    down.nexthops[0].linkdown = true;
    routes.push(down);
    let (_, o) = eval(&cfg, routes);
    assert_eq!(o.published.state, VpnDefaultState::None);
    assert!(o.detections.is_empty() && o.copies.is_empty());
}

#[test]
fn the_kill_switch_copies_nothing_and_says_why() {
    let cfg = cfg("overlay_kill_switch = true");
    let mut routes = uplinks4();
    routes.push(route(None, &[(TUN0, None)], 50));
    let (_, o) = eval(&cfg, routes);
    assert!(o.copies.is_empty());
    assert_eq!(codes(&o), [Code::VpnDefaultBlocked]);
    assert_eq!(o.published.findings, [Code::VpnDefaultBlocked]);
    assert_eq!(
        o.detections[0].detail,
        "tun0's IPv4 default route is not used: the kill switch is on and tun0's VPN cannot reach its server; declare a WireGuard VPN as an [[overlay]] or turn the kill switch off."
    );
}

#[test]
fn a_gateway_less_default_without_an_address_borrows_a_lines_source() {
    let cfg = cfg("");
    let mut routes = uplinks4();
    routes.push(route(Some("0.0.0.0/1"), &[(TUN1, None)], 0));
    routes.push(route(Some("128.0.0.0/1"), &[(TUN1, None)], 0));
    let (_, o) = eval(&cfg, routes);
    crate::doc::testing::expect_code(&o.detections, Code::BorrowedSourceAddress);
    assert_eq!(
        codes(&o),
        [
            Code::VpnDefaultInUse,
            Code::BorrowedSourceAddress,
            Code::BorrowedSourceAddress
        ]
    );
    assert_eq!(o.detections[1].object.name.as_str(), "ipv4 0.0.0.0/1 dev tun1 metric 0");
    // With a gateway the route borrows nothing.
    let mut routes = uplinks4();
    routes.push(route(None, &[(TUN1, Some("10.9.0.1"))], 50));
    let (_, o) = eval(&cfg, routes);
    assert_eq!(codes(&o), [Code::VpnDefaultInUse]);
}

#[test]
fn an_undeclared_ppp_device_is_named_as_a_line_or_a_vpn() {
    let cfg = cfg("");
    let mut routes = uplinks4();
    routes.push(route(None, &[(PPP0, None)], 50));
    let (_, o) = eval(&cfg, routes);
    let d = &o.detections[0];
    assert_eq!(d.code, Code::VpnDefaultInUse);
    assert!(
        d.summary.contains("ppp0, a dial-up line or PPP-based VPN"),
        "{}",
        d.summary
    );
    assert!(d.detail.contains("declare it as an [[uplink]]"), "{}", d.detail);
}

#[test]
fn the_tracker_reports_each_change_once() {
    let cfg = cfg("");
    let mut t = Tracker::default();
    let s = system(uplinks4());
    let e = t.observe(&cfg, &ident(&cfg, &s), &s, Instant::now());
    assert_eq!(e.len(), 2, "both families published: {e:?}");
    assert!(t.observe(&cfg, &ident(&cfg, &s), &s, Instant::now()).is_empty());
    let mut routes = uplinks4();
    routes.push(route(None, &[(TUN0, None)], 50));
    let s = system(routes);
    let e = t.observe(&cfg, &ident(&cfg, &s), &s, Instant::now());
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].object, Object::family(Family::V4));
    assert_eq!(e[0].message, "IPv4 VPN default in use through tun0 (default)");
    assert_eq!(e[0].findings.len(), 1, "vpn_default_in_use appeared");
    assert_eq!(t.copies()[&Family::V4].len(), 1);
    assert!(!t.copies().contains_key(&Family::V6));
    // Package 17e (AS-93): a change of the diagnosis alone, nothing copied
    // before or after and the code unchanged, is reported once.
    let mut tie = uplinks4();
    tie.push(route(None, &[(TUN0, None)], 100));
    let s = system(tie);
    assert_eq!(t.observe(&cfg, &ident(&cfg, &s), &s, Instant::now()).len(), 1);
    let mut multi = uplinks4();
    multi.push(route(None, &[(TUN0, None), (WANA, Some("192.0.2.1"))], 50));
    let s = system(multi);
    let e = t.observe(&cfg, &ident(&cfg, &s), &s, Instant::now());
    assert_eq!(e.len(), 1, "the tie became a multipath route: {e:?}");
    assert_eq!(e[0].findings.len(), 1, "{e:?}");
    assert_eq!(e[0].findings[0].code, Code::VpnDefaultNotCopied);
    assert!(t.observe(&cfg, &ident(&cfg, &s), &s, Instant::now()).is_empty());
}

/// A family no longer managed (a reload) ends its findings in its event
/// (PK17-1, FR-EV-1).
#[test]
fn a_family_no_longer_managed_ends_its_findings() {
    let both = cfg("");
    let mut t = Tracker::default();
    let mut multi = uplinks4();
    multi.push(route(None, &[(TUN0, None), (WANA, Some("192.0.2.1"))], 50));
    let s = system(multi);
    let _ = t.observe(&both, &ident(&both, &s), &s, Instant::now());
    let v6_only = crate::config::resolved(
        "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv6]\nnat = \"masquerade\"\n",
    );
    let e = t.observe(&v6_only, &ident(&v6_only, &s), &s, Instant::now());
    let ended = e
        .iter()
        .find(|e| e.object == Object::family(Family::V4))
        .expect("the family's event");
    assert_eq!(ended.findings.len(), 1, "{ended:?}");
    assert_eq!(
        (ended.findings[0].code, ended.findings[0].new),
        (Code::VpnDefaultNotCopied, None)
    );
}
