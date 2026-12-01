use std::net::Ipv4Addr;

use netlink_packet_route::address::AddressFlags;
use netlink_packet_route::route::RouteType;

use super::*;
use crate::config;
use crate::model::UplinkId;
use crate::netlink::NexthopMessage;
use crate::netlink::msg::{ObservedHop, ObservedLink};

const CONFIG: &str = r#"[routing]
discovery_tables = ["main", 200]
[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wana"
priority = 1
[uplink.ipv4]
[[uplink]]
name = "c"
interface = "ppp0"
priority = 1
[uplink.ipv4]
"#;

fn v4(a: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(a))
}

fn link(index: u32, name: &str, up: bool, ptp: bool) -> ObservedLink {
    ObservedLink {
        index,
        name: name.into(),
        up,
        lower_up: up,
        point_to_point: ptp,
        kind: None,
        ppp: false,
        mtu: None,
        stack: Default::default(),
        permanent_address: None,
    }
}

fn addr(index: u32, a: [u8; 4], flags: AddressFlags) -> ObservedAddress {
    ObservedAddress {
        index,
        family: Family::V4,
        address: v4(a),
        prefix_len: 24,
        peer: None,
        scope: 0,
        flags,
    }
}

fn default_route(table: u32, metric: u32, hops: &[(u32, [u8; 4])]) -> ObservedRoute {
    ObservedRoute {
        family: Family::V4,
        table,
        protocol: 16, // dhcp
        metric,
        destination: None,
        kind: RouteType::Unicast,
        source: None,
        source_prefix: None,
        tos: 0,
        nexthops: hops
            .iter()
            .map(|(i, g)| ObservedHop {
                ifindex: *i,
                gateway: Some(v4(*g)),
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

fn connected_route(ifindex: u32, net: [u8; 4], len: u8) -> ObservedRoute {
    let mut r = default_route(254, 0, &[]);
    r.destination = Some((v4(net), len));
    r.protocol = 2;
    r.nexthops = vec![ObservedHop {
        ifindex,
        gateway: None,
        weight: 1,
        onlink: false,
        dead: false,
        linkdown: false,
    }];
    r
}

fn system() -> System {
    let mut s = System::default();
    s.links.insert(5, link(5, "wana", true, false));
    s.links.insert(9, link(9, "ppp0", true, true));
    s.links.insert(3, link(3, "lan", true, false));
    for a in [
        addr(5, [192, 0, 2, 20], AddressFlags::empty()),
        addr(5, [192, 0, 2, 2], AddressFlags::Permanent),
        addr(5, [192, 0, 2, 99], AddressFlags::Permanent | AddressFlags::Secondary),
        addr(9, [203, 0, 113, 10], AddressFlags::Permanent),
        addr(3, [198, 51, 100, 1], AddressFlags::Permanent),
    ] {
        s.addresses.insert((a.index, a.address), a);
    }
    for r in [
        default_route(254, 200, &[(5, [192, 0, 2, 1])]),
        default_route(200, 100, &[(5, [192, 0, 2, 254])]),
        connected_route(5, [192, 0, 2, 0], 24),
    ] {
        s.insert_route(&scope(), r);
    }
    s
}

fn scope() -> crate::system::Scope {
    crate::system::Scope {
        polywan_tables: std::iter::once(1000..=1191).collect(),
        ..Default::default()
    }
}

fn key(id: u8) -> PathKey {
    PathKey {
        uplink: UplinkId::new(id).unwrap(),
        family: Family::V4,
    }
}

fn run(cfg: &Resolved, s: &System) -> BTreeMap<PathKey, Discovered> {
    discover(
        cfg,
        &crate::identify::identify(cfg, &s.links, &Default::default()),
        s,
        249,
        &Default::default(),
    )
}

#[test]
fn ethernet_and_point_to_point_paths_are_ready() {
    let cfg = config::resolved(CONFIG);
    let d = run(&cfg, &system());
    let a = d[&key(1)].ready.unwrap();
    // Permanent before dynamic, primary before secondary, then lowest.
    assert_eq!(a.source, v4([192, 0, 2, 2]));
    // Lowest metric wins across the discovery tables.
    assert_eq!(a.gateway, Some(v4([192, 0, 2, 254])));
    assert_eq!(
        d[&key(1)].local_addresses.len(),
        3,
        "secondary and dynamic addresses get source rules"
    );
    let c = d[&key(2)].ready.unwrap();
    assert_eq!((c.gateway, c.source, c.ifindex), (None, v4([203, 0, 113, 10]), 9));
}

#[test]
fn readiness_reasons() {
    let cfg = config::resolved(CONFIG);
    let mut s = system();
    s.links.get_mut(&5).unwrap().lower_up = false;
    assert_eq!(run(&cfg, &s)[&key(1)].ready, Err(Reason::CarrierLost));
    s.links.remove(&5);
    let d = run(&cfg, &s);
    assert_eq!(d[&key(1)].ready, Err(Reason::InterfaceRemoved));
    assert_eq!(d[&key(1)].ifindex, None);

    let mut s = system();
    s.routes.retain(|_, r| !r.is_default());
    assert_eq!(run(&cfg, &s)[&key(1)].ready, Err(Reason::GatewayLost));

    let mut s = system();
    s.addresses.retain(|(i, _), _| *i != 5);
    assert_eq!(run(&cfg, &s)[&key(1)].ready, Err(Reason::AddressLost));

    // Tentative and deprecated addresses are not source candidates.
    let mut s = system();
    s.addresses.retain(|(i, _), _| *i != 5);
    for a in [
        addr(5, [192, 0, 2, 7], AddressFlags::Tentative),
        addr(5, [192, 0, 2, 8], AddressFlags::Deprecated),
    ] {
        s.addresses.insert((a.index, a.address), a);
    }
    let d = run(&cfg, &s);
    assert_eq!(d[&key(1)].ready, Err(Reason::AddressLost));
    assert_eq!(
        d[&key(1)].local_addresses,
        [v4([192, 0, 2, 8])].into(),
        "deprecated addresses keep their rules"
    );
}

/// FR-HEALTH-3: with the carrier lost alone, the path's values ignoring
/// the flags the loss sets; none when the link is set down or another
/// condition fails.
#[test]
fn values_without_the_carrier() {
    let cfg = config::resolved(CONFIG);
    let ready = run(&cfg, &system())[&key(1)].ready.unwrap();
    let mut s = system();
    s.links.get_mut(&5).unwrap().lower_up = false;
    for r in s.routes.values_mut() {
        for h in &mut r.nexthops {
            h.linkdown = true;
            h.dead = true;
        }
    }
    let d = &run(&cfg, &s)[&key(1)];
    assert_eq!((d.ready, d.carrier_only), (Err(Reason::CarrierLost), Some(ready)));
    assert_eq!(d.route, None, "no route is learnt without the carrier");
    let support = Some(Support::Default {
        table: 200,
        metric: 100,
        nexthop: None,
    });
    assert_eq!((d.support, d.carrier_alone), (support, true), "the route it rests on");
    assert_eq!(run(&cfg, &system())[&key(1)].support, support, "the same when ready");
    let p = &run(&cfg, &s)[&key(2)];
    assert_eq!(p.carrier_only, None, "ppp0 has its carrier");
    // The carrier back, the flags not re-read yet: still the carrier loss,
    // no gateway missing.
    let mut back = s.clone();
    back.links.get_mut(&5).unwrap().lower_up = true;
    let d = &run(&cfg, &back)[&key(1)];
    assert_eq!((d.ready, d.carrier_only), (Err(Reason::CarrierLost), Some(ready)));
    assert!(!d.gateway_missing);
    // Set down: not a carrier loss alone.
    let mut down = s.clone();
    down.links.get_mut(&5).unwrap().up = false;
    let d = &run(&cfg, &down)[&key(1)];
    assert_eq!(
        (d.ready, d.carrier_only, d.carrier_alone),
        (Err(Reason::CarrierLost), None, false)
    );
    // The default routes gone, or the addresses.
    let mut gone = s.clone();
    gone.routes.retain(|_, r| !r.is_default());
    assert_eq!(run(&cfg, &gone)[&key(1)].carrier_only, None);
    let mut gone = s.clone();
    gone.addresses.retain(|(i, _), _| *i != 5);
    assert_eq!(run(&cfg, &gone)[&key(1)].carrier_only, None);
}

#[test]
fn dead_and_linkdown_members_and_own_routes_are_ignored() {
    let cfg = config::resolved(CONFIG);
    let mut s = system();
    for r in s.routes.values_mut() {
        if r.table == 200 {
            r.nexthops[0].linkdown = true;
        }
    }
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().gateway, Some(v4([192, 0, 2, 1])));
    for r in s.routes.values_mut() {
        if r.is_default() {
            r.protocol = 249;
        }
    }
    assert_eq!(run(&cfg, &s)[&key(1)].ready, Err(Reason::GatewayLost));
}

#[test]
fn multipath_defaults_and_nexthop_objects() {
    let cfg = config::resolved(CONFIG);
    let mut s = system();
    s.routes.retain(|_, r| !r.is_default());
    let r = default_route(254, 50, &[(7, [10, 0, 0, 1]), (5, [192, 0, 2, 33])]);
    s.insert_route(&scope(), r);
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().gateway, Some(v4([192, 0, 2, 33])));

    // A route with RTA_NH_ID is used only through a resolved single object.
    let mut r = default_route(254, 10, &[(5, [192, 0, 2, 44])]);
    r.nexthop_id = Some(7);
    s.insert_route(&scope(), r);
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().gateway, Some(v4([192, 0, 2, 33])));
    let object = NexthopMessage {
        id: 7,
        ifindex: Some(5),
        gateway: Some(v4([192, 0, 2, 45])),
        ..NexthopMessage::default()
    };
    s.nexthops.insert(7, object.clone());
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().gateway, Some(v4([192, 0, 2, 45])));
    // A dead or linkdown object is not used.
    s.nexthops.insert(
        7,
        NexthopMessage {
            dead: true,
            ..object.clone()
        },
    );
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().gateway, Some(v4([192, 0, 2, 33])));
    s.nexthops.insert(
        7,
        NexthopMessage {
            linkdown: true,
            ..object
        },
    );
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().gateway, Some(v4([192, 0, 2, 33])));
    // An IPv6 gateway for an IPv4 route (RFC 5549) is not used either.
    s.nexthops.insert(
        7,
        NexthopMessage {
            id: 7,
            ifindex: Some(5),
            gateway: Some(v6("fe80::1")),
            ..NexthopMessage::default()
        },
    );
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().gateway, Some(v4([192, 0, 2, 33])));
}

#[test]
fn nexthop_groups_are_never_used() {
    let cfg = config::resolved(CONFIG_V6);
    let mut s = system6();
    s.routes.retain(|_, r| !r.is_default());
    // `default nhid 20` over the members 10 (wana) and 11 (wanb), as the
    // kernel dumps it: the resolved members as multipath next hops.
    let mut r = ra_route(5, "fe80::1", 600, 0);
    r.nexthops.push(ObservedHop {
        ifindex: 6,
        gateway: Some(v6("fe80::2")),
        weight: 1,
        onlink: false,
        dead: false,
        linkdown: false,
    });
    r.nexthop_id = Some(20);
    s.insert_route(&scope(), r);
    s.nexthops.insert(
        20,
        NexthopMessage {
            id: 20,
            group: vec![10, 11],
            ..NexthopMessage::default()
        },
    );
    let d = run(&cfg, &s);
    assert_eq!(d[&key6(1)].ready, Err(Reason::GatewayLost));
    assert!(d[&key6(1)].group_only && d[&key6(2)].group_only && !d[&key6(3)].group_only);
    // A single object on A makes A ready; the group stays unused for B.
    let mut r = ra_route(5, "fe80::1", 512, 0);
    r.nexthop_id = Some(10);
    s.insert_route(&scope(), r);
    s.nexthops.insert(
        10,
        NexthopMessage {
            id: 10,
            ifindex: Some(5),
            gateway: Some(v6("fe80::9")),
            ..NexthopMessage::default()
        },
    );
    let d = run(&cfg, &s);
    assert_eq!(d[&key6(1)].ready.unwrap().gateway, Some(v6("fe80::9")));
    assert!(!d[&key6(1)].group_only && d[&key6(2)].group_only);
    // With nexthop_compat_mode = 0 the group's route carries no resolved
    // next hops: its members' objects tell the interfaces.
    for r in s.routes.values_mut().filter(|r| r.nexthop_id == Some(20)) {
        r.nexthops.clear();
    }
    s.nexthops.insert(
        11,
        NexthopMessage {
            id: 11,
            ifindex: Some(6),
            gateway: Some(v6("fe80::2")),
            ..NexthopMessage::default()
        },
    );
    let d = run(&cfg, &s);
    assert!(!d[&key6(1)].group_only && d[&key6(2)].group_only && !d[&key6(3)].group_only);
}

#[test]
fn static_gateway_needs_a_connected_route_or_onlink() {
    let text = CONFIG.replace(
        "[uplink.ipv4]\n[[uplink]]",
        "[uplink.ipv4]\ngateway = \"198.18.0.1\"\n[[uplink]]",
    );
    let cfg = config::resolved(&text);
    assert_eq!(run(&cfg, &system())[&key(1)].ready, Err(Reason::GatewayLost));
    let cfg = config::resolved(&text.replace(
        "gateway = \"198.18.0.1\"",
        "gateway = \"198.18.0.1\"\ngateway_onlink = true",
    ));
    let r = run(&cfg, &system())[&key(1)].ready.unwrap();
    assert_eq!((r.gateway, r.onlink), (Some(v4([198, 18, 0, 1])), true));
    let cfg = config::resolved(&text.replace("198.18.0.1", "192.0.2.5"));
    assert_eq!(
        run(&cfg, &system())[&key(1)].ready.unwrap().gateway,
        Some(v4([192, 0, 2, 5]))
    );
}

#[test]
fn static_source_on_another_interface_and_conflicts() {
    let text = CONFIG.replace(
        "[uplink.ipv4]\n[[uplink]]",
        "[uplink.ipv4]\nsource = \"198.51.100.1\"\nnat = \"snat\"\n[[uplink]]",
    );
    let cfg = config::resolved(&text);
    let d = run(&cfg, &system());
    assert_eq!(d[&key(1)].ready.unwrap().source, v4([198, 51, 100, 1]));
    assert!(d[&key(1)].local_addresses.contains(&v4([198, 51, 100, 1])));

    // The same address on both uplinks, no holder: the uplink declared
    // first keeps it, the other path is not ready.
    let mut s = system();
    let dup = addr(9, [192, 0, 2, 2], AddressFlags::Permanent);
    s.addresses.insert((9, dup.address), dup);
    let cfg = config::resolved(CONFIG);
    let d = run(&cfg, &s);
    assert!(d[&key(1)].ready.is_ok(), "{:?}", d[&key(1)].ready);
    assert_eq!(d[&key(2)].ready, Err(Reason::AddressConflict));
    // c holding it: c keeps it, a is not ready.
    let ident = crate::identify::identify(&cfg, &s.links, &Default::default());
    let mut holders = Holders::default();
    holders.by_address.insert(v4([192, 0, 2, 2]), "c".into());
    let d = discover(&cfg, &ident, &s, 249, &holders);
    assert_eq!(d[&key(1)].ready, Err(Reason::AddressConflict));
    assert_ne!(d[&key(2)].ready, Err(Reason::AddressConflict));
}

/// FR-DISC-2's holders: acquired by a ready path, kept while the path has
/// the address whatever its readiness, dropped when the address leaves
/// it, and only for configured uplinks.
#[test]
fn holders_follow_the_paths() {
    let cfg = config::resolved(CONFIG);
    let mut d = run(&cfg, &system());
    let a = v4([192, 0, 2, 2]);
    let mut h = Holders::default();
    h.update(&cfg, &d);
    assert_eq!(
        h.holder(&cfg, a),
        Some(UplinkId::new(1).unwrap()),
        "acquired when ready"
    );
    d.get_mut(&key(1)).unwrap().ready = Err(Reason::CarrierLost);
    h.update(&cfg, &d);
    assert_eq!(
        h.holder(&cfg, a),
        Some(UplinkId::new(1).unwrap()),
        "kept while not ready"
    );
    d.get_mut(&key(1)).unwrap().local_addresses.remove(&a);
    h.update(&cfg, &d);
    assert_eq!(h.holder(&cfg, a), None, "dropped with the address");
    h.by_address.insert(a, "gone".into());
    h.update(&cfg, &d);
    assert_eq!(h.by_address.get(&a), None, "an uplink no longer configured");
}

const CONFIG_V6: &str = r#"[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wana"
priority = 1
[uplink.ipv6]
nat = "masquerade"
[[uplink]]
name = "b"
interface = "wanb"
priority = 1
[uplink.ipv6]
nat = "masquerade"
[[uplink]]
name = "c"
interface = "ppp0"
priority = 1
[uplink.ipv6]
nat = "masquerade"
"#;

fn v6(a: &str) -> IpAddr {
    a.parse().unwrap()
}

fn addr6(index: u32, a: &str, scope: u8, flags: AddressFlags) -> ObservedAddress {
    ObservedAddress {
        index,
        family: Family::V6,
        address: v6(a),
        prefix_len: 64,
        peer: None,
        scope,
        flags,
    }
}

/// An IPv6 default route of main with a single next hop.
fn ra_route(ifindex: u32, gw: &str, metric: u32, preference: i8) -> ObservedRoute {
    let mut r = default_route(254, metric, &[]);
    r.family = Family::V6;
    r.protocol = 9; // ra
    r.preference = preference;
    r.nexthops = vec![ObservedHop {
        ifindex,
        gateway: Some(v6(gw)),
        weight: 1,
        onlink: false,
        dead: false,
        linkdown: false,
    }];
    r
}

fn key6(id: u8) -> PathKey {
    PathKey {
        uplink: UplinkId::new(id).unwrap(),
        family: Family::V6,
    }
}

fn system6() -> System {
    let mut s = System::default();
    s.links.insert(5, link(5, "wana", true, false));
    s.links.insert(6, link(6, "wanb", true, false));
    s.links.insert(9, link(9, "ppp0", true, true));
    for a in [
        addr6(5, "fe80::5", 253, AddressFlags::Permanent),
        addr6(5, "2001:db8:a:ffff::1234", 0, AddressFlags::empty()),
        addr6(6, "fe80::6", 253, AddressFlags::Permanent),
        addr6(6, "2001:db8:b:ffff::99", 0, AddressFlags::empty()),
        addr6(9, "fe80::9", 253, AddressFlags::Permanent),
    ] {
        s.addresses.insert((a.index, a.address), a);
    }
    // Router Advertisements of both providers from the same link-local
    // address and with the kernel's default metric (AS-28).
    for r in [ra_route(5, "fe80::1", 1024, 0), ra_route(6, "fe80::1", 1024, 0)] {
        s.insert_route(&scope(), r);
    }
    s
}

#[test]
fn a_refreshed_expiry_is_no_change_of_values() {
    use std::time::{Duration, Instant};
    let cfg = config::resolved(CONFIG_V6);
    let mut s = system6();
    let expiry = |s: &mut System, left: Duration| {
        let route = s.routes.values_mut().find(|r| r.nexthops[0].ifindex == 5).unwrap();
        route.expires_at = Some(Instant::now() + left);
    };
    expiry(&mut s, Duration::from_secs(1800));
    let before = run(&cfg, &s).remove(&key6(1)).unwrap();
    assert!(
        before.route.is_some_and(|r| r.advertised && r.expires_at.is_some()),
        "{before:?}"
    );
    // A Router Advertisement refreshed the lifetime.
    expiry(&mut s, Duration::from_secs(1804));
    let refreshed = run(&cfg, &s).remove(&key6(1)).unwrap();
    assert_ne!(before, refreshed);
    assert!(before.same_values(&refreshed));
    // Another value is a change.
    let mut other = refreshed.clone();
    other.route = other.route.map(|r| ChosenRoute { advertised: false, ..r });
    assert!(!before.same_values(&other));
    let mut other = refreshed;
    other.local_addresses.clear();
    assert!(!before.same_values(&other));
}

#[test]
fn identical_link_local_gateways_on_two_uplinks_are_distinct() {
    let cfg = config::resolved(CONFIG_V6);
    let d = run(&cfg, &system6());
    let a = d[&key6(1)].ready.unwrap();
    let b = d[&key6(2)].ready.unwrap();
    assert_eq!((a.ifindex, a.gateway), (5, Some(v6("fe80::1"))));
    assert_eq!((b.ifindex, b.gateway), (6, Some(v6("fe80::1"))));
    assert_eq!(a.source, v6("2001:db8:a:ffff::1234"));
    // Link-local addresses are neither local addresses nor sources.
    assert_eq!(d[&key6(1)].local_addresses, [v6("2001:db8:a:ffff::1234")].into());
}

#[test]
fn ipv6_sources_exclude_temporary_deprecated_and_tentative_addresses() {
    let cfg = config::resolved(CONFIG_V6);
    let mut s = system6();
    // IFA_F_TEMPORARY shares its bit with IFA_F_SECONDARY (S3).
    for a in [
        addr6(5, "2001:db8:a:ffff::1", 0, AddressFlags::Secondary),
        addr6(5, "2001:db8:a:ffff::2", 0, AddressFlags::Deprecated),
        addr6(5, "2001:db8:a:ffff::3", 0, AddressFlags::Tentative),
        addr6(5, "2001:db8:a:ffff::4", 0, AddressFlags::Dadfailed),
    ] {
        s.addresses.insert((a.index, a.address), a);
    }
    let d = &run(&cfg, &s)[&key6(1)];
    assert_eq!(d.ready.unwrap().source, v6("2001:db8:a:ffff::1234"));
    // Temporary and deprecated addresses keep their source rules.
    assert_eq!(
        d.local_addresses,
        [
            v6("2001:db8:a:ffff::1"),
            v6("2001:db8:a:ffff::2"),
            v6("2001:db8:a:ffff::1234")
        ]
        .into()
    );
    // A permanent address is preferred over a dynamic one.
    let p = addr6(5, "2001:db8:a:ffff::ffff", 0, AddressFlags::Permanent);
    s.addresses.insert((p.index, p.address), p);
    assert_eq!(
        run(&cfg, &s)[&key6(1)].ready.unwrap().source,
        v6("2001:db8:a:ffff::ffff")
    );
    // Only temporary or deprecated addresses: no source.
    s.addresses
        .retain(|(i, a), _| *i != 5 || ["2001:db8:a:ffff::1", "2001:db8:a:ffff::2"].contains(&a.to_string().as_str()));
    assert_eq!(run(&cfg, &s)[&key6(1)].ready, Err(Reason::AddressLost));
}

#[test]
fn ipv6_router_preference_breaks_metric_ties() {
    let cfg = config::resolved(CONFIG_V6);
    let mut s = system6();
    s.insert_route(&scope(), ra_route(5, "fe80::2", 1024, 1));
    s.insert_route(&scope(), ra_route(5, "fe80::3", 1024, -1));
    assert_eq!(run(&cfg, &s)[&key6(1)].ready.unwrap().gateway, Some(v6("fe80::2")));
    // A lower metric wins over a higher preference.
    s.insert_route(&scope(), ra_route(5, "fe80::4", 512, -1));
    assert_eq!(run(&cfg, &s)[&key6(1)].ready.unwrap().gateway, Some(v6("fe80::4")));
}

#[test]
fn ipv6_point_to_point_paths_need_a_gateway() {
    let cfg = config::resolved(CONFIG_V6);
    let mut s = system6();
    assert_eq!(run(&cfg, &s)[&key6(3)].ready, Err(Reason::AddressLost));
    // No Router Advertisement: neither address nor gateway (FR-SYS-3).
    assert!(run(&cfg, &s)[&key6(3)].gateway_missing);
    assert!(!run(&cfg, &s)[&key6(1)].gateway_missing);
    let g = addr6(9, "2001:db8:c:ffff::10", 0, AddressFlags::empty());
    s.addresses.insert((g.index, g.address), g);
    // Unlike IPv4, no device-only next hop (Q12).
    assert_eq!(run(&cfg, &s)[&key6(3)].ready, Err(Reason::GatewayLost));
    s.insert_route(&scope(), ra_route(9, "fe80::1", 1024, 0));
    let r = run(&cfg, &s)[&key6(3)].ready.unwrap();
    assert_eq!((r.ifindex, r.gateway), (9, Some(v6("fe80::1"))));
    assert!(!run(&cfg, &s)[&key6(3)].gateway_missing);
    // Without carrier, nothing is awaited.
    s.links.get_mut(&9).unwrap().lower_up = false;
    s.routes.clear();
    assert!(!run(&cfg, &s)[&key6(3)].gateway_missing);
}

#[test]
fn static_link_local_gateway_uses_the_interface_s_connected_route() {
    let text = CONFIG_V6.replacen("nat = \"masquerade\"", "nat = \"masquerade\"\ngateway = \"fe80::1\"", 1);
    let cfg = config::resolved(&text);
    let mut s = system6();
    s.routes.retain(|_, r| !r.is_default());
    assert_eq!(run(&cfg, &s)[&key6(1)].ready, Err(Reason::GatewayLost));
    // fe80::/64 exists on every interface with the same metric: only A's
    // covers A's gateway.
    for i in [6, 9, 5] {
        let mut r = ra_route(i, "fe80::1", 256, 0);
        r.protocol = 2;
        r.destination = Some((v6("fe80::"), 64));
        r.nexthops[0].gateway = None;
        s.insert_route(&scope(), r);
    }
    let r = run(&cfg, &s)[&key6(1)].ready.unwrap();
    assert_eq!((r.ifindex, r.gateway, r.onlink), (5, Some(v6("fe80::1")), false));
}

#[test]
fn expired_router_advertisement_routes_are_not_used() {
    let cfg = config::resolved(CONFIG_V6);
    let mut s = system6();
    let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
    for r in s.routes.values_mut().filter(|r| r.nexthops[0].ifindex == 5) {
        r.expires_at = Some(past);
    }
    assert_eq!(run(&cfg, &s)[&key6(1)].ready, Err(Reason::GatewayLost));
    let future = std::time::Instant::now() + std::time::Duration::from_secs(60);
    for r in s.routes.values_mut().filter(|r| r.nexthops[0].ifindex == 5) {
        r.expires_at = Some(future);
    }
    assert!(run(&cfg, &s)[&key6(1)].ready.is_ok());
}

/// FR-DISC-2: the virtual addresses an IKE client installs on the line
/// (permanent, of a host's length, without a peer, at most with their own
/// host route) are not chosen as the source over the line's own
/// addresses: dynamic ones, ones whose network has no connected route (a
/// DHCPv6 address, an RA's prefix without the on-link flag) and a PPP
/// address with its peer.
#[test]
fn an_ike_client_s_virtual_address_is_not_the_source() {
    let cfg = config::resolved(CONFIG);
    let mut s = system();
    let host = |index, a| ObservedAddress {
        prefix_len: 32,
        ..addr(index, a, AddressFlags::Permanent)
    };
    for a in [host(5, [10, 99, 0, 1]), host(9, [10, 99, 0, 2])] {
        s.addresses.insert((a.index, a.address), a);
    }
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().source, v4([192, 0, 2, 2]));
    // Without the line's permanent addresses, its dynamic one.
    s.addresses
        .retain(|_, a| ![v4([192, 0, 2, 2]), v4([192, 0, 2, 99])].contains(&a.address));
    s.insert_route(&scope(), connected_route(5, [10, 99, 0, 1], 32));
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().source, v4([192, 0, 2, 20]));
    // Still with no connected network at all.
    s.routes.retain(|_, r| r.destination != Some((v4([192, 0, 2, 0]), 24)));
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().source, v4([192, 0, 2, 20]));
    // A permanent host address inside a connected network is the line's.
    s.insert_route(&scope(), connected_route(5, [192, 0, 2, 0], 24));
    let alias = host(5, [192, 0, 2, 30]);
    s.addresses.insert((alias.index, alias.address), alias);
    assert_eq!(run(&cfg, &s)[&key(1)].ready.unwrap().source, v4([192, 0, 2, 30]));
    // PPP: the local address with its peer (only the peer has a connected
    // route), permanent like the virtual address and numerically higher.
    let ppp = ObservedAddress {
        peer: Some(v4([203, 0, 113, 1])),
        ..host(9, [203, 0, 113, 10])
    };
    s.addresses.insert((ppp.index, ppp.address), ppp);
    s.insert_route(&scope(), connected_route(9, [203, 0, 113, 1], 32));
    assert_eq!(run(&cfg, &s)[&key(2)].ready.unwrap().source, v4([203, 0, 113, 10]));

    let cfg = config::resolved(CONFIG_V6);
    let mut s = system6();
    let vip = addr6(5, "fd99::1", 0, AddressFlags::Permanent);
    s.addresses
        .insert((vip.index, vip.address), ObservedAddress { prefix_len: 128, ..vip });
    let mut r = ra_route(5, "fe80::1", 256, 0);
    r.destination = Some((v6("fd99::1"), 128));
    r.protocol = 2;
    r.nexthops[0].gateway = None;
    s.insert_route(&scope(), r.clone());
    // The line's dynamic address, its prefix not on-link (no connected
    // route), beside a ULA address whose prefix is: the numerically lowest.
    let ula = addr6(5, "fd00:a::1234", 0, AddressFlags::empty());
    s.addresses.insert((ula.index, ula.address), ula);
    r.destination = Some((v6("fd00:a::"), 64));
    s.insert_route(&scope(), r);
    assert_eq!(
        run(&cfg, &s)[&key6(1)].ready.unwrap().source,
        v6("2001:db8:a:ffff::1234")
    );
    // A DHCPv6 address (of a host's length, dynamic) is the line's too.
    s.addresses
        .retain(|_, a| a.address != v6("2001:db8:a:ffff::1234") && a.address != v6("fd00:a::1234"));
    let dhcp = addr6(5, "2001:db8:a::99", 0, AddressFlags::empty());
    s.addresses.insert(
        (dhcp.index, dhcp.address),
        ObservedAddress {
            prefix_len: 128,
            ..dhcp
        },
    );
    assert_eq!(run(&cfg, &s)[&key6(1)].ready.unwrap().source, v6("2001:db8:a::99"));
}

/// Gateway retention and settling (FR-DISC-3, AS-83's unit cases).
mod retention {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::discover::retain::{Context, Edge, Learnt, Memory, UNKNOWN_VALIDITY_MS};

    const RETAIN: &str = r#"[[uplink]]
name = "a"
interface = "wana"
[uplink.ipv4]
"#;

    const STATIC: &str = r#"[[uplink]]
name = "a"
interface = "wana"
[uplink.ipv4]
gateway = "192.0.2.1"
"#;

    /// One evaluation of uplink a's IPv4 path at `t` ms after `t0`.
    fn eval(
        mem: &mut Memory,
        cfg: &Resolved,
        s: &System,
        t0: Instant,
        t: u64,
        vpn: Option<&str>,
    ) -> (Discovered, Option<Edge>) {
        let mut d = run(cfg, s).remove(&key(1)).unwrap();
        let learnt = last_gateway(s, Family::V4, &d, 1_000_000 + t);
        let cx = Context {
            system: s,
            now: t0 + Duration::from_millis(t),
            boottime_ms: 1_000_000 + t,
            vpn,
        };
        let e = mem.apply(&mut d, learnt, &cx);
        (d, e)
    }

    fn without_default(mut s: System) -> System {
        s.routes.retain(|_, r| !r.is_default());
        s
    }

    fn gw(d: &Discovered) -> Option<IpAddr> {
        d.ready.as_ref().ok().and_then(|r| r.gateway)
    }

    #[test]
    fn a_replacement_within_the_settling_period_keeps_the_gateway() {
        let cfg = config::resolved(RETAIN);
        let (with, without) = (system(), without_default(system()));
        let g1 = v4([192, 0, 2, 1]);
        let one = Some(g1);
        let t0 = Instant::now();
        let mut m = Memory::default();
        let (d, e) = eval(&mut m, &cfg, &with, t0, 0, None);
        assert_eq!((gw(&d), e), (one, None));
        assert_eq!(
            m.last.as_ref().map(|l| &l.basis),
            Some(&Reachability::Connected {
                prefix: Prefix {
                    address: v4([192, 0, 2, 0]),
                    len: 24
                }
            })
        );
        // OpenVPN deletes the line's default, then adds its own: the
        // settling period keeps the gateway, then retention takes over.
        let (d, e) = eval(&mut m, &cfg, &without, t0, 10, None);
        assert_eq!((gw(&d), e, d.retained.clone()), (one, None, None));
        let (d, e) = eval(&mut m, &cfg, &without, t0, 20, Some("tun0"));
        assert_eq!(gw(&d), one);
        assert_eq!(d.retained.as_deref(), Some("tun0"));
        assert_eq!(
            e,
            Some(Edge::Started {
                old: one,
                new: g1,
                vpn: "tun0".into()
            })
        );
        // The VPN default goes: settled again, still shown retained.
        let (d, e) = eval(&mut m, &cfg, &without, t0, 30, None);
        assert_eq!((gw(&d), e, d.retained.as_deref()), (one, None, Some("tun0")));
        assert_eq!(m.next_wake(t0, 0), Some(t0 + Duration::from_millis(530)));
        // Later notifications do not extend the period; at its end the
        // path has no gateway.
        let (d, e) = eval(&mut m, &cfg, &without, t0, 529, None);
        assert_eq!((gw(&d), e), (one, None));
        let (d, e) = eval(&mut m, &cfg, &without, t0, 530, None);
        assert_eq!(d.ready, Err(Reason::GatewayLost));
        assert_eq!(e, Some(Edge::Ended { old: g1, new: None }));
        // A later VPN default gives it the gateway again, at once.
        let (d, e) = eval(&mut m, &cfg, &without, t0, 2000, Some("tun1"));
        assert_eq!(gw(&d), one);
        assert!(matches!(e, Some(Edge::Started { old: None, .. })));
        // The line's default back ends retention.
        let (d, e) = eval(&mut m, &cfg, &with, t0, 2100, Some("tun1"));
        assert_eq!((gw(&d), d.retained.clone()), (one, None));
        assert_eq!(e, Some(Edge::Ended { old: g1, new: one }));
    }

    #[test]
    fn a_longer_gap_withdraws_the_gateway_once_settled() {
        let cfg = config::resolved(RETAIN);
        let (with, without) = (system(), without_default(system()));
        let t0 = Instant::now();
        let mut m = Memory::default();
        eval(&mut m, &cfg, &with, t0, 0, None);
        assert!(eval(&mut m, &cfg, &without, t0, 100, None).0.ready.is_ok());
        assert_eq!(
            eval(&mut m, &cfg, &without, t0, 600, None).0.ready,
            Err(Reason::GatewayLost)
        );
        // One period per loss episode.
        assert_eq!(
            eval(&mut m, &cfg, &without, t0, 700, None).0.ready,
            Err(Reason::GatewayLost)
        );
        assert_eq!(m.next_wake(t0, 0), None);
    }

    #[test]
    fn retention_ends_with_the_source_or_the_basis_and_survives_a_carrier_loss() {
        let cfg = config::resolved(RETAIN);
        let without = without_default(system());
        let one = v4([192, 0, 2, 1]);
        let t0 = Instant::now();
        let retained = |m: &mut Memory| {
            *m = Memory::default();
            eval(m, &cfg, &system(), t0, 0, None);
            let (d, _) = eval(m, &cfg, &without, t0, 10, Some("tun0"));
            assert_eq!(d.retained.as_deref(), Some("tun0"));
        };
        let mut m = Memory::default();
        // The carrier lost and back: readiness withdrawn, retention kept.
        retained(&mut m);
        let mut down = without.clone();
        down.links.get_mut(&5).unwrap().lower_up = false;
        let (d, e) = eval(&mut m, &cfg, &down, t0, 20, Some("tun0"));
        assert_eq!((d.ready, e), (Err(Reason::CarrierLost), None));
        assert_eq!(
            gw(&Discovered {
                ready: Ok(d.carrier_only.unwrap()),
                ..d.clone()
            }),
            Some(one),
            "the retained hop without the carrier"
        );
        let (d, e) = eval(&mut m, &cfg, &without, t0, 3000, Some("tun0"));
        assert_eq!((gw(&d), e), (Some(one), None));
        // The source changes: ended at once, no settling.
        retained(&mut m);
        let mut other = without.clone();
        other.addresses.remove(&(5, v4([192, 0, 2, 2])));
        let (d, e) = eval(&mut m, &cfg, &other, t0, 20, Some("tun0"));
        assert_eq!(d.ready, Err(Reason::GatewayLost));
        assert_eq!(e, Some(Edge::Ended { old: one, new: None }));
        // The old source back does not revive it (PK12-D5).
        assert_eq!(
            eval(&mut m, &cfg, &without, t0, 30, Some("tun0")).0.ready,
            Err(Reason::GatewayLost)
        );
        // The connected route goes: the basis changed.
        retained(&mut m);
        let mut unconnected = without.clone();
        unconnected.routes.retain(|_, r| r.destination.is_none());
        assert_eq!(
            eval(&mut m, &cfg, &unconnected, t0, 20, Some("tun0")).0.ready,
            Err(Reason::GatewayLost)
        );
        // A static gateway is never retained.
        let cfg = config::resolved(STATIC);
        let mut m = Memory::default();
        eval(&mut m, &cfg, &system(), t0, 0, None);
        assert!(m.last.is_none());
    }

    #[test]
    fn an_advertised_gateway_follows_its_router_lifetime() {
        let cfg = config::resolved(CONFIG_V6);
        let mut with = system6();
        let route = with.routes.values_mut().find(|r| r.nexthops[0].ifindex == 5).unwrap();
        route.expires_at = Some(Instant::now() + Duration::from_secs(1800));
        let without = without_default(with.clone());
        let ll = v6("fe80::1");
        let t0 = Instant::now();
        let mut m = Memory::default();
        let eval6 = |m: &mut Memory, s: &System, t: u64, vpn: Option<&str>| {
            let mut d = run(&cfg, s).remove(&key6(1)).unwrap();
            let learnt = last_gateway(s, Family::V6, &d, t);
            let cx = Context {
                system: s,
                now: t0 + Duration::from_millis(t),
                boottime_ms: t,
                vpn,
            };
            let e = m.apply(&mut d, learnt, &cx);
            (d, e)
        };
        eval6(&mut m, &with, 0, None);
        let l = m.last.clone().unwrap();
        assert_eq!(l.basis, Reachability::LinkLocal);
        assert!(
            l.ra_expiry_ms.is_some_and(|e| (1_799_000..=1_800_000).contains(&e)),
            "{l:?}"
        );
        let (d, _) = eval6(&mut m, &without, 10, Some("tun0"));
        assert_eq!(gw(&d), Some(ll));
        // Shortened by an advertisement, then ended by its expiry.
        let router = "fe80::1".parse().unwrap();
        assert!(m.advertisement(5, router, 30, 1000, false));
        assert!(!m.advertisement(6, router, 30, 1000, false), "another interface's");
        assert_eq!(m.next_wake(t0, 1000), Some(t0 + Duration::from_secs(30)));
        assert!(eval6(&mut m, &without, 30_999, Some("tun0")).0.ready.is_ok());
        let (d, e) = eval6(&mut m, &without, 31_000, Some("tun0"));
        assert_eq!(d.ready, Err(Reason::GatewayLost));
        assert!(matches!(e, Some(Edge::Ended { .. })));
        // Never revived by a later advertisement.
        assert!(!m.advertisement(5, router, 1800, 32_000, false));
        // A zero lifetime ends it at once, even within a settling period.
        let mut m = Memory::default();
        eval6(&mut m, &with, 0, None);
        assert!(eval6(&mut m, &without, 10, None).0.ready.is_ok(), "settling");
        m.advertisement(5, router, 1800, 20, true);
        assert_eq!(
            eval6(&mut m, &without, 30, Some("tun0")).0.ready,
            Err(Reason::GatewayLost)
        );
    }

    #[test]
    fn a_vpn_started_first_gets_the_static_gateway_remedy() {
        let cfg = config::resolved(RETAIN);
        let mut s = without_default(system());
        let mut tun = link(11, "tun0", true, true);
        tun.kind = Some("tun".into());
        s.links.insert(11, tun);
        let mut vpn = default_route(254, 0, &[]);
        vpn.nexthops = vec![ObservedHop {
            ifindex: 11,
            gateway: None,
            weight: 1,
            onlink: false,
            dead: false,
            linkdown: false,
        }];
        s.insert_route(&scope(), vpn);
        let host = |dest: [u8; 4], gw: [u8; 4]| {
            let mut r = default_route(254, 0, &[(5, gw)]);
            r.destination = Some((v4(dest), 32));
            r
        };
        s.insert_route(&scope(), host([198, 51, 100, 7], [192, 0, 2, 1]));
        let hidden = |s: &System| {
            let id = crate::identify::identify(&cfg, &s.links, &Default::default());
            crate::checks::gateway_hidden(&cfg, &id, s, &run(&cfg, s)).items
        };
        let f = hidden(&s);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(format!("{:?}", f[0]).contains("a has no IPv4 gateway"), "{f:?}");
        let text = f[0].to_string();
        assert!(text.contains(r#"gateway = "192.0.2.1""#), "{text}");
        assert!(text.contains("the VPN tun0"), "{text}");
        // Two distinct gateways in host routes: none offered.
        s.insert_route(&scope(), host([198, 51, 100, 8], [192, 0, 2, 254]));
        let text = hidden(&s)[0].to_string();
        assert!(text.contains(r#"gateway = "ADDRESS""#), "{text}");
        // Without the VPN default, or with the line's default, nothing.
        assert!(hidden(&system()).is_empty());
        s.routes.retain(|_, r| !r.is_default());
        assert!(hidden(&s).is_empty());
    }

    #[test]
    fn codex_c13_c14_c17_conditions_end_settling_and_retention_at_once() {
        let cfg = config::resolved(RETAIN);
        let without = without_default(system());
        let g1 = v4([192, 0, 2, 1]);
        let t0 = Instant::now();
        let mut unconnected = without.clone();
        unconnected.routes.retain(|_, r| r.destination.is_none());
        // C13: the basis goes during a settling period: ended at once.
        let mut m = Memory::default();
        eval(&mut m, &cfg, &system(), t0, 0, None);
        assert!(eval(&mut m, &cfg, &without, t0, 10, None).0.ready.is_ok(), "settling");
        assert_eq!(
            eval(&mut m, &cfg, &unconnected, t0, 20, None).0.ready,
            Err(Reason::GatewayLost)
        );
        // C14: the source removed and restored while the carrier is lost:
        // never revived.
        let mut m = Memory::default();
        eval(&mut m, &cfg, &system(), t0, 0, None);
        assert!(eval(&mut m, &cfg, &without, t0, 10, Some("tun0")).0.retained.is_some());
        let mut down = without.clone();
        down.links.get_mut(&5).unwrap().lower_up = false;
        let mut down_gone = down.clone();
        down_gone.addresses.remove(&(5, v4([192, 0, 2, 2])));
        eval(&mut m, &cfg, &down, t0, 20, Some("tun0"));
        let (_, e) = eval(&mut m, &cfg, &down_gone, t0, 30, Some("tun0"));
        assert_eq!(e, Some(Edge::Ended { old: g1, new: None }));
        eval(&mut m, &cfg, &down, t0, 40, Some("tun0"));
        assert_eq!(
            eval(&mut m, &cfg, &without, t0, 50, Some("tun0")).0.ready,
            Err(Reason::GatewayLost)
        );
        // C17: the device goes while retained: the end is recorded.
        let mut m = Memory::default();
        eval(&mut m, &cfg, &system(), t0, 0, None);
        eval(&mut m, &cfg, &without, t0, 10, Some("tun0"));
        let mut gone = without.clone();
        gone.links.remove(&5);
        let (d, e) = eval(&mut m, &cfg, &gone, t0, 20, Some("tun0"));
        assert_eq!(d.ready, Err(Reason::InterfaceRemoved));
        assert_eq!(e, Some(Edge::Ended { old: g1, new: None }));
        // ... and on a new incarnation.
        let mut m = Memory::default();
        eval(&mut m, &cfg, &system(), t0, 0, None);
        eval(&mut m, &cfg, &without, t0, 10, Some("tun0"));
        m.new_incarnation();
        let (d, e) = eval(&mut m, &cfg, &without, t0, 20, Some("tun0"));
        assert_eq!(d.ready, Err(Reason::GatewayLost));
        assert_eq!(e, Some(Edge::Ended { old: g1, new: None }));
    }

    #[test]
    fn codex_c15_c16_a_late_advertisement_or_an_overflow_never_keeps_an_expired_gateway() {
        let cfg = config::resolved(CONFIG_V6);
        let mut with = system6();
        let route = with.routes.values_mut().find(|r| r.nexthops[0].ifindex == 5).unwrap();
        route.expires_at = Some(Instant::now() + Duration::from_secs(10));
        let without = without_default(with.clone());
        let router = "fe80::1".parse().unwrap();
        let t0 = Instant::now();
        let eval6 = |m: &mut Memory, s: &System, t: u64, vpn: Option<&str>| {
            let mut d = run(&cfg, s).remove(&key6(1)).unwrap();
            let learnt = last_gateway(s, Family::V6, &d, t);
            let cx = Context {
                system: s,
                now: t0 + Duration::from_millis(t),
                boottime_ms: t,
                vpn,
            };
            m.apply(&mut d, learnt, &cx).map(|_| ()).unwrap_or(());
            d
        };
        let mut m = Memory::default();
        eval6(&mut m, &with, 0, None);
        // The settling period ends without a VPN default; the gateway
        // expires unevaluated; a late advertisement does not revive it.
        eval6(&mut m, &without, 10, None);
        assert_eq!(eval6(&mut m, &without, 600, None).ready, Err(Reason::GatewayLost));
        assert!(m.advertisement(5, router, 1800, 20_000, false));
        assert!(m.last.is_none());
        assert_eq!(
            eval6(&mut m, &without, 20_100, Some("tun0")).ready,
            Err(Reason::GatewayLost)
        );
        // An overflow on the interface ends a retained gateway.
        let mut m = Memory::default();
        eval6(&mut m, &with, 0, None);
        assert!(eval6(&mut m, &without, 10, Some("tun0")).retained.is_some());
        assert!(!m.overflow(6, 20), "another interface");
        assert!(m.overflow(5, 20));
        assert_eq!(
            eval6(&mut m, &without, 30, Some("tun0")).ready,
            Err(Reason::GatewayLost)
        );
    }

    #[test]
    fn fable_f13_f14_f16_f17_advertised_validity_and_restart_inputs() {
        let cfg = config::resolved(CONFIG_V6);
        // An advertised route installed without an expiry (F14).
        let with = system6();
        let without = without_default(with.clone());
        let router: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
        let t0 = Instant::now();
        let eval6 = |m: &mut Memory, s: &System, t: u64, vpn: Option<&str>| {
            let mut d = run(&cfg, s).remove(&key6(1)).unwrap();
            let learnt = last_gateway(s, Family::V6, &d, t);
            let cx = Context {
                system: s,
                now: t0 + Duration::from_millis(t),
                boottime_ms: t,
                vpn,
            };
            m.apply(&mut d, learnt, &cx);
            d
        };
        let mut m = Memory::default();
        eval6(&mut m, &with, 0, None);
        let l = m.last.clone().unwrap();
        assert!(l.advertised && l.ra_expiry_ms.is_none(), "{l:?}");
        // Settling and retention apply; the listener's validity survives a
        // ready pass; a zero lifetime ends it.
        assert!(eval6(&mut m, &without, 10, None).ready.is_ok(), "settling");
        assert!(eval6(&mut m, &without, 20, Some("tun0")).retained.is_some());
        assert!(m.advertisement(5, router, 60, 30, false));
        eval6(&mut m, &with, 40, None);
        assert_eq!(m.last.as_ref().unwrap().ra_expiry_ms, Some(60_030));
        // F13: a passed expiry wakes in the past, not at once.
        assert!(eval6(&mut m, &without, 50, Some("tun0")).retained.is_some());
        let woke = m.next_wake(t0 + Duration::from_secs(70), 70_000).unwrap();
        assert!(woke < t0 + Duration::from_secs(70), "{woke:?}");
        // F17: a revocation seen before the route's deletion stays.
        let mut m = Memory::default();
        eval6(&mut m, &with, 0, None);
        assert!(m.advertisement(5, router, 0, 5, true));
        eval6(&mut m, &with, 10, None);
        assert_eq!(
            eval6(&mut m, &without, 20, Some("tun0")).ready,
            Err(Reason::GatewayLost)
        );
        // F16: the source with its prefix also while the carrier is lost.
        let mut down = with.clone();
        down.links.get_mut(&5).unwrap().lower_up = false;
        let d = run(&cfg, &down).remove(&key6(1)).unwrap();
        assert_eq!(d.ready, Err(Reason::CarrierLost));
        assert_eq!(
            d.source.map(|p| (p.address, p.len)),
            Some((v6("2001:db8:a:ffff::1234"), 64))
        );
    }

    /// Fable PK12A-F21, F23, F24 and Codex PK12A-C21: a lifetime heard
    /// before the route exists gives its validity; an unknown validity
    /// ends RFC 8319's largest Router Lifetime after the route was last
    /// seen, also across a checkpoint.
    #[test]
    fn unknown_validity_is_bounded_and_heard_before_the_route() {
        let cfg = config::resolved(CONFIG_V6);
        let with = system6();
        let without = without_default(with.clone());
        let router: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
        let t0 = Instant::now();
        let eval6 = |m: &mut Memory, s: &System, t: u64, vpn: Option<&str>| {
            let mut d = run(&cfg, s).remove(&key6(1)).unwrap();
            let learnt = last_gateway(s, Family::V6, &d, t);
            let cx = Context {
                system: s,
                now: t0 + Duration::from_millis(t),
                boottime_ms: t,
                vpn,
            };
            m.apply(&mut d, learnt, &cx);
            d
        };
        // F21: the advertisement precedes its route.
        let mut m = Memory::default();
        assert!(!m.advertisement(5, router, 1800, 100, false), "no last gateway yet");
        eval6(&mut m, &with, 200, None);
        assert_eq!(m.last.as_ref().unwrap().ra_expiry_ms, Some(1_800_100));
        // C22: one already passed is kept, not taken as unknown.
        let mut m = Memory::default();
        m.advertisement(5, router, 10, 100, false);
        eval6(&mut m, &with, 20_000, None);
        assert_eq!(m.last.as_ref().unwrap().ra_expiry_ms, Some(10_100));
        // Another router's lifetime is not this gateway's, nor does it
        // replace the one heard from this gateway's router (security
        // review of 12a).
        let mut m = Memory::default();
        m.advertisement(5, "fe80::9".parse().unwrap(), 1800, 100, false);
        eval6(&mut m, &with, 200, None);
        assert_eq!(m.last.as_ref().unwrap().ra_expiry_ms, None);
        let mut m = Memory::default();
        m.advertisement(5, router, 1800, 100, false);
        for i in 0..20u16 {
            m.advertisement(
                5,
                std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 9, i),
                3600,
                150,
                false,
            );
        }
        eval6(&mut m, &with, 200, None);
        assert_eq!(m.last.as_ref().unwrap().ra_expiry_ms, Some(1_800_100));
        // F23: seen at 0, lost at 10 h: retained until 65535 s.
        let h = 3_600_000;
        let mut m = Memory::default();
        eval6(&mut m, &with, 0, None);
        assert!(eval6(&mut m, &without, 10 * h, Some("tun0")).retained.is_some());
        assert!(
            eval6(&mut m, &without, UNKNOWN_VALIDITY_MS - 1, Some("tun0"))
                .retained
                .is_some()
        );
        assert_eq!(
            eval6(&mut m, &without, UNKNOWN_VALIDITY_MS, Some("tun0")).ready,
            Err(Reason::GatewayLost)
        );
        // Seen again at 10 h, lost at 11 h: the bound follows the sighting.
        let mut m = Memory::default();
        eval6(&mut m, &with, 0, None);
        eval6(&mut m, &with, 10 * h, None);
        assert!(eval6(&mut m, &without, 11 * h, Some("tun0")).retained.is_some());
        assert!(
            eval6(&mut m, &without, 10 * h + UNKNOWN_VALIDITY_MS - 1, Some("tun0"))
                .retained
                .is_some()
        );
        let wake = m.next_wake(t0 + Duration::from_millis(11 * h), 11 * h).unwrap();
        assert_eq!(wake, t0 + Duration::from_millis(10 * h + UNKNOWN_VALIDITY_MS));
        // F24: the checkpoint carries the sighting.
        let l = m.last.clone().unwrap();
        let r = l.record();
        assert_eq!(r.seen_boottime_ms, 10 * h);
        assert!(Learnt::restored(5, &r, 10 * h + UNKNOWN_VALIDITY_MS - 1).is_some());
        assert!(Learnt::restored(5, &r, 10 * h + UNKNOWN_VALIDITY_MS).is_none());
    }

    #[test]
    fn codex_c19_c20_revocations_follow_the_router() {
        let cfg = config::resolved(CONFIG_V6);
        let with = system6();
        let without = without_default(with.clone());
        let router: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
        let t0 = Instant::now();
        let eval6 = |m: &mut Memory, s: &System, t: u64, vpn: Option<&str>| {
            let mut d = run(&cfg, s).remove(&key6(1)).unwrap();
            let learnt = last_gateway(s, Family::V6, &d, t);
            let cx = Context {
                system: s,
                now: t0 + Duration::from_millis(t),
                boottime_ms: t,
                vpn,
            };
            m.apply(&mut d, learnt, &cx);
            d
        };
        // C19: an overflow's revocation survives a ready pass.
        let mut m = Memory::default();
        eval6(&mut m, &with, 0, None);
        assert!(m.overflow(5, 5));
        eval6(&mut m, &with, 10, None);
        assert_eq!(
            eval6(&mut m, &without, 20, Some("tun0")).ready,
            Err(Reason::GatewayLost)
        );
        // C20: a lifetime advertised again lifts it, even with no last
        // gateway kept meanwhile.
        assert!(!m.advertisement(5, router, 1800, 30, false));
        eval6(&mut m, &with, 40, None);
        assert!(eval6(&mut m, &without, 50, Some("tun0")).retained.is_some());
    }
}
