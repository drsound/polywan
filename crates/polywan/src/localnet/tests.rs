//! Local networks' set arithmetic (design note 9 D12, D18): private
//! on-link prefixes, the shapes of CVE-2024-3661 (public prefixes, short
//! masks, Router Advertisements' on-link prefixes), the overlays' cuts,
//! discovery and broadcast destinations, expiry.

use std::time::Duration;

use netlink_packet_route::route::RouteType;

use super::*;
use crate::netlink::msg::{ObservedAddress, ObservedHop, ObservedLink};
use crate::overlay::{Device, Devices};

const UPLINK: u32 = 5;
const WG: u32 = 9;

/// [`super::derive`] with the devices the configuration identifies in `s`.
#[allow(clippy::too_many_arguments)]
fn derive(
    c: &Resolved,
    s: &System,
    scope: &Scope,
    overlays: &[Overlay],
    remembered: &BTreeMap<String, Vec<IpNet>>,
    now: Instant,
    held: &BTreeSet<Family>,
) -> BTreeMap<(UplinkId, Family), Local> {
    let identification = crate::identify::identify(c, &s.links, &BTreeMap::new());
    super::derive(c, &identification, s, scope, overlays, remembered, now, held)
}

fn cfg() -> Resolved {
    crate::config::resolved(
        "[routing]\noverlay_kill_switch = true\noverlay_kill_switch_allow_local_network = true\n\
         [[uplink]]\nname = \"wifi\"\ninterface = \"wlan0\"\npriority = 1\n[uplink.ipv4]\n\
         [[overlay]]\ninterface = \"wg0\"\n",
    )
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

/// A unicast route of `table` to `dst` through `ifindex`, with `gateway`.
fn route(table: u32, dst: &str, ifindex: u32, gateway: Option<&str>) -> ObservedRoute {
    let net: IpNet = dst.parse().unwrap();
    ObservedRoute {
        family: Family::of(net.addr()),
        table,
        protocol: 2,
        metric: 0,
        destination: (net.prefix_len() > 0).then(|| (net.addr(), net.prefix_len())),
        kind: RouteType::Unicast,
        source: None,
        source_prefix: None,
        tos: 0,
        nexthops: vec![ObservedHop {
            ifindex,
            gateway: gateway.map(|g| g.parse().unwrap()),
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

fn address(ifindex: u32, a: &str) -> ObservedAddress {
    let n: IpNet = a.parse().unwrap();
    ObservedAddress {
        index: ifindex,
        family: Family::of(n.addr()),
        address: n.addr(),
        prefix_len: n.prefix_len(),
        peer: None,
        scope: 0,
        flags: netlink_packet_route::address::AddressFlags::empty(),
    }
}

fn system(routes: Vec<ObservedRoute>, addresses: &[&str]) -> System {
    let scope = Scope::default();
    let mut s = System::default();
    for l in [link(UPLINK, "wlan0", None), link(WG, "wg0", Some("wireguard"))] {
        s.links.insert(l.index, l);
    }
    for r in routes {
        s.insert_route(&scope, r);
    }
    for a in addresses {
        let a = address(UPLINK, a);
        s.addresses.insert((a.index, a.address), a);
    }
    s
}

fn local(s: &System) -> BTreeMap<(UplinkId, Family), Local> {
    let c = cfg();
    let devices: Devices = [(
        "wg0".to_owned(),
        (
            WG,
            Device::Read(crate::netlink::wireguard::Header {
                fwmark: 51820,
                listen_port: 51820,
            }),
        ),
    )]
    .into_iter()
    .collect();
    let overlays = crate::overlay::derive(&c, s, &devices);
    derive(
        &c,
        s,
        &Scope::of(&c),
        &overlays,
        &BTreeMap::new(),
        Instant::now(),
        &BTreeSet::new(),
    )
}

fn of(l: &BTreeMap<(UplinkId, Family), Local>, f: Family) -> &Local {
    &l[&(UplinkId::new(1).unwrap(), f)]
}

fn n(s: &str) -> IpNet {
    s.parse().unwrap()
}

#[test]
fn private_on_link_prefixes_with_discovery_and_broadcast() {
    let s = system(
        vec![
            route(TABLE_MAIN, "192.168.1.0/24", UPLINK, None),
            route(TABLE_MAIN, "0.0.0.0/0", UPLINK, Some("192.168.1.1")),
            route(TABLE_MAIN, "10.20.0.0/16", UPLINK, Some("192.168.1.1")),
            // A PPP-like peer route.
            route(TABLE_MAIN, "10.0.0.1/32", UPLINK, None),
        ],
        &["192.168.1.20/24"],
    );
    let l = local(&s);
    let v4 = of(&l, Family::V4);
    assert_eq!(v4.allowed, vec![n("10.0.0.1/32"), n("192.168.1.0/24")]);
    for e in [
        "224.0.0.0/24",
        "239.255.255.250/32",
        "239.255.255.253/32",
        "255.255.255.255/32",
    ] {
        assert!(v4.elements.contains(&n(e)), "{e}: {:?}", v4.elements);
    }
    // The directed broadcast lies inside the /24 already.
    assert!(v4.elements.iter().any(|e| e.contains(&n("192.168.1.255/32"))));
    assert!(v4.excluded.is_empty(), "{:?}", v4.excluded);
    assert!(v4.allows("192.168.1.20".parse().unwrap()));
    assert!(
        !v4.onlink("10.20.1.1".parse().unwrap()),
        "a gateway route is not on-link"
    );
    let v6 = of(&l, Family::V6);
    assert_eq!(v6.allowed, vec![n("fe80::/10")]);
    assert!(v6.elements.contains(&n("ff02::/16")) && v6.elements.contains(&n("ff05::c/128")));
}

#[test]
fn public_and_default_like_on_link_prefixes_are_never_local() {
    // CVE-2024-3661's shapes: option 121 pushing 0.0.0.0/2 and 8.8.8.0/24
    // on-link, a /8 mask, Router Advertisements' 2000::/3 and a server's
    // /64, a public IPv4 on-link prefix.
    let s = system(
        vec![
            route(TABLE_MAIN, "0.0.0.0/2", UPLINK, None),
            route(TABLE_MAIN, "8.8.8.0/24", UPLINK, None),
            route(TABLE_MAIN, "10.0.0.0/8", UPLINK, None),
            route(TABLE_MAIN, "203.0.113.0/24", UPLINK, None),
            route(TABLE_MAIN, "0.0.0.0/1", UPLINK, None),
            route(TABLE_MAIN, "2000::/3", UPLINK, None),
            route(TABLE_MAIN, "2001:db8:1::/64", UPLINK, None),
            route(TABLE_MAIN, "fd00:1::/64", UPLINK, None),
            // The kernel's own link-local route on the line.
            route(TABLE_MAIN, "fe80::/64", UPLINK, None),
        ],
        &[],
    );
    let l = local(&s);
    let v4 = of(&l, Family::V4);
    // Only the private part of the short prefixes.
    assert_eq!(v4.allowed, vec![n("10.0.0.0/8")]);
    for a in ["8.8.8.8", "1.1.1.1", "203.0.113.5", "100.64.0.1"] {
        assert!(!v4.allows(a.parse().unwrap()), "{a}");
    }
    assert!(v4.onlink("8.8.8.8".parse().unwrap()) && v4.onlink("203.0.113.5".parse().unwrap()));
    assert!(v4.excluded.contains(&(n("0.0.0.0/2"), Excluded::Public)));
    assert!(v4.excluded.contains(&(n("8.8.8.0/24"), Excluded::Public)));
    assert!(v4.excluded.contains(&(n("203.0.113.0/24"), Excluded::Public)));
    assert!(v4.excluded.contains(&(n("0.0.0.0/1"), Excluded::DefaultLike)));
    let v6 = of(&l, Family::V6);
    assert_eq!(v6.allowed, vec![n("fd00:1::/64"), n("fe80::/10")]);
    assert!(v6.excluded.contains(&(n("2000::/3"), Excluded::DefaultLike)));
    assert!(v6.excluded.contains(&(n("2001:db8:1::/64"), Excluded::Public)));
    assert!(
        !v6.excluded.iter().any(|(p, _)| *p == n("fe80::/64")),
        "the link-local route is never a prefix left out: {:?}",
        v6.excluded
    );
    assert!(!v6.allows("2001:db8:1::20".parse().unwrap()));
    assert!(v6.onlink("2001:db8:1::20".parse().unwrap()));
}

#[test]
fn an_overlays_routes_cut_the_local_networks_and_discovery() {
    let s = system(
        vec![
            route(TABLE_MAIN, "192.168.0.0/16", UPLINK, None),
            route(51820, "0.0.0.0/0", WG, None),
            route(51820, "192.168.50.0/24", WG, None),
            route(51820, "224.0.0.0/24", WG, None),
            route(51820, "192.168.255.255/32", WG, None),
            // wg0's own subnet in main.
            route(TABLE_MAIN, "10.8.0.0/24", WG, None),
        ],
        &["192.168.1.20/16"],
    );
    let l = local(&s);
    let v4 = of(&l, Family::V4);
    assert!(!v4.allows("192.168.50.20".parse().unwrap()));
    assert!(v4.allows("192.168.49.20".parse().unwrap()));
    assert_eq!(v4.overlay_of("192.168.50.20".parse().unwrap()), Some("wg0"));
    for e in &v4.elements {
        assert!(!e.contains(&n("224.0.0.251/32")), "{e}");
        assert!(!e.contains(&n("192.168.255.255/32")), "{e}");
        assert!(!e.contains(&n("192.168.50.1/32")), "{e}");
    }
    assert!(v4.elements.iter().any(|e| e.contains(&n("239.255.255.250/32"))));
    assert!(
        v4.excluded
            .contains(&(n("192.168.50.0/24"), Excluded::OverlayRoutes("wg0".into())))
    );
    // The default route of wg0's table cuts nothing.
    assert!(v4.allows("192.168.1.1".parse().unwrap()));
}

#[test]
fn an_absent_overlay_cuts_what_it_routed_when_last_present() {
    // wg0 present: its prefixes are what the overlay record remembers.
    let present = system(
        vec![
            route(TABLE_MAIN, "192.168.0.0/16", UPLINK, None),
            route(51820, "192.168.50.0/24", WG, None),
        ],
        &["192.168.1.20/16"],
    );
    let c = cfg();
    let overlays = crate::overlay::derive(&c, &present, &Devices::new());
    let cuts = present_cuts(&present, &Scope::of(&c), &overlays);
    assert_eq!(cuts.get("wg0"), Some(&vec![n("192.168.50.0/24")]), "{cuts:?}");
    // The kernel's link-local route on the overlay cuts nothing: neither
    // the lines' fe80::/10 nor what is remembered (PK9-R19).
    let mut linked = present.clone();
    linked.insert_route(&Scope::default(), route(TABLE_MAIN, "fe80::/64", WG, None));
    let cuts = present_cuts(&linked, &Scope::of(&c), &overlays);
    assert_eq!(cuts.get("wg0"), Some(&vec![n("192.168.50.0/24")]), "{cuts:?}");
    let l = derive(
        &c,
        &linked,
        &Scope::of(&c),
        &overlays,
        &BTreeMap::new(),
        Instant::now(),
        &BTreeSet::new(),
    );
    assert!(of(&l, Family::V6).allows("fe80::1".parse().unwrap()));
    // wg0 gone, a hostile network announcing its prefix on-link: the
    // remembered prefix (and a file's AllowedIPs) still cut it (PK9-R14).
    let mut gone = system(
        vec![
            route(TABLE_MAIN, "192.168.0.0/16", UPLINK, None),
            route(TABLE_MAIN, "192.168.50.0/24", UPLINK, None),
        ],
        &["192.168.1.20/16"],
    );
    gone.links.remove(&WG);
    let overlays = crate::overlay::derive(&c, &gone, &Devices::new());
    let absent: BTreeMap<String, Vec<IpNet>> = [("wg0".to_owned(), vec![n("192.168.50.0/24")])].into();
    let l = derive(
        &c,
        &gone,
        &Scope::of(&c),
        &overlays,
        &absent,
        Instant::now(),
        &BTreeSet::new(),
    );
    let v4 = of(&l, Family::V4);
    assert!(!v4.allows("192.168.50.20".parse().unwrap()));
    assert!(v4.allows("192.168.1.1".parse().unwrap()));
    // Without what it remembered, nothing is cut.
    let l = derive(
        &c,
        &gone,
        &Scope::of(&c),
        &overlays,
        &BTreeMap::new(),
        Instant::now(),
        &BTreeSet::new(),
    );
    assert!(of(&l, Family::V4).allows("192.168.50.20".parse().unwrap()));
}

#[test]
fn expired_and_gatewayed_routes_do_not_count() {
    let mut expired = route(TABLE_MAIN, "fd00:2::/64", UPLINK, None);
    expired.expires_at = Some(Instant::now() - Duration::from_secs(1));
    let mut later = route(TABLE_MAIN, "fd00:3::/64", UPLINK, None);
    later.expires_at = Some(Instant::now() + Duration::from_secs(60));
    let mut multipath = route(TABLE_MAIN, "10.9.0.0/24", UPLINK, None);
    multipath.nexthops.push(multipath.nexthops[0]);
    let s = system(vec![expired, later, multipath], &[]);
    let l = local(&s);
    assert_eq!(of(&l, Family::V6).allowed, vec![n("fd00:3::/64"), n("fe80::/10")]);
    assert!(of(&l, Family::V4).allowed.is_empty());
    // While main's IPv6 re-read is awaited, the expired route stays
    // (PK9-F44); a route gone from the view goes at once (PK9-R18).
    let c = cfg();
    let overlays = crate::overlay::derive(&c, &s, &Devices::new());
    let held: BTreeSet<Family> = [Family::V6].into();
    let l = derive(
        &c,
        &s,
        &Scope::of(&c),
        &overlays,
        &BTreeMap::new(),
        Instant::now(),
        &held,
    );
    assert_eq!(
        of(&l, Family::V6).allowed,
        vec![n("fd00:2::/64"), n("fd00:3::/64"), n("fe80::/10")]
    );
}

#[test]
fn subtraction_keeps_what_lies_outside() {
    assert_eq!(subtract(n("10.0.0.0/8"), &n("10.0.0.0/8")), Vec::<IpNet>::new());
    assert_eq!(subtract(n("10.0.0.0/24"), &n("192.168.0.0/16")), vec![n("10.0.0.0/24")]);
    let parts = subtract(n("10.0.0.0/22"), &n("10.0.1.0/24"));
    assert_eq!(IpNet::aggregate(&parts), vec![n("10.0.0.0/24"), n("10.0.2.0/23")]);
    assert_eq!(
        less(vec![n("10.0.0.0/22")], &[n("10.0.0.0/23"), n("10.0.2.0/24")]),
        vec![n("10.0.3.0/24")]
    );
}

/// Mythos L13: [`less`] gives what subtracting one cut at a time gives,
/// on random nets and cuts of both families, and stays fast with
/// thousands of host cuts inside one wide prefix.
#[test]
fn subtraction_matches_one_cut_at_a_time() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let oracle = |nets: Vec<IpNet>, cuts: &[IpNet]| {
        let mut v = nets;
        for c in cuts {
            v = v.into_iter().flat_map(|n| subtract(n, c)).collect();
        }
        IpNet::aggregate(&v)
    };
    for round in 0..400 {
        let v6 = round % 2 == 1;
        let net = |r: u64, len: u8| -> IpNet {
            if v6 {
                let a = 0xfd00_0000_0000_0000_0000_0000_0000_0000u128 | (u128::from(r) << 64 >> 16);
                ipnet::Ipv6Net::new(a.into(), len).unwrap().trunc().into()
            } else {
                let a = 0x0a00_0000u32 | (u32::try_from(r & 0xff_ffff).unwrap());
                ipnet::Ipv4Net::new(a.into(), len).unwrap().trunc().into()
            }
        };
        // IPv6 cuts up to /72: the oracle's pieces grow with the length.
        let (lo, hi) = if v6 { (8u8, 72u8) } else { (8, 32) };
        let span = u64::from(hi - lo + 1);
        let nets: Vec<IpNet> = (0..1 + next() % 3)
            .map(|_| net(next(), lo + u8::try_from(next() % (span / 2)).unwrap()))
            .collect();
        let cuts: Vec<IpNet> = (0..next() % 12)
            .map(|_| net(next(), lo + u8::try_from(next() % span).unwrap()))
            .collect();
        assert_eq!(
            less(nets.clone(), &cuts),
            oracle(nets.clone(), &cuts),
            "{nets:?} less {cuts:?}"
        );
    }
    // Every address of the family, and the whole space less one host.
    assert_eq!(less(vec![n("0.0.0.0/0")], &[]), vec![n("0.0.0.0/0")]);
    assert_eq!(less(vec![n("::/0")], &[n("::/0")]), Vec::<IpNet>::new());
    assert_eq!(
        less(vec![n("::/0")], &[n("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")]),
        oracle(vec![n("::/0")], &[n("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")])
    );
    // 10 000 host cuts inside 10.0.0.0/8.
    let cuts: Vec<IpNet> = (0..10_000u32)
        .map(|i| ipnet::Ipv4Net::new((0x0a00_0000 | (i * 37)).into(), 32).unwrap().into())
        .collect();
    let started = std::time::Instant::now();
    let left = less(vec![n("10.0.0.0/8")], &cuts);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    let addresses: u64 = left.iter().map(|l| 1u64 << (32 - l.prefix_len())).sum();
    assert_eq!(addresses, (1 << 24) - 10_000);
    assert!(left.iter().all(|l| n("10.0.0.0/8").contains(l)));
}

#[test]
fn an_overlay_present_without_routes_keeps_its_remembered_cut() {
    // wg0 present (its interface, no route yet: wg-quick resolving its
    // endpoint), a network announcing its prefix on-link: the remembered
    // prefix cuts it as while wg0 was absent (PK9-F48).
    let s = system(
        vec![
            route(TABLE_MAIN, "192.168.0.0/16", UPLINK, None),
            route(TABLE_MAIN, "192.168.50.0/24", UPLINK, None),
        ],
        &["192.168.1.20/16"],
    );
    let c = cfg();
    let overlays = crate::overlay::derive(&c, &s, &Devices::new());
    assert!(overlays.iter().any(|o| o.interface == "wg0" && o.ifindex.is_some()));
    let remembered: BTreeMap<String, Vec<IpNet>> = [("wg0".to_owned(), vec![n("192.168.50.0/24")])].into();
    let l = derive(
        &c,
        &s,
        &Scope::of(&c),
        &overlays,
        &remembered,
        Instant::now(),
        &BTreeSet::new(),
    );
    let v4 = of(&l, Family::V4);
    assert!(!v4.allows("192.168.50.20".parse().unwrap()));
    assert!(v4.allows("192.168.1.1".parse().unwrap()));
    // Routing one prefix of the family, it is cut by its routes alone.
    let mut routing = s.clone();
    routing.insert_route(&Scope::default(), route(TABLE_MAIN, "192.168.60.0/24", WG, None));
    let overlays = crate::overlay::derive(&c, &routing, &Devices::new());
    let l = derive(
        &c,
        &routing,
        &Scope::of(&c),
        &overlays,
        &remembered,
        Instant::now(),
        &BTreeSet::new(),
    );
    let v4 = of(&l, Family::V4);
    assert!(v4.allows("192.168.50.20".parse().unwrap()));
    assert!(!v4.allows("192.168.60.20".parse().unwrap()));
}

#[test]
fn a_throw_route_in_an_overlays_table_cuts_nothing() {
    // tailscaled's throw route for a local subnet that a subnet router
    // also advertises: the LAN keeps it (PK9-F52).
    let mut throw = route(51820, "192.168.1.0/24", WG, None);
    throw.kind = RouteType::Throw;
    throw.nexthops.clear();
    let s = system(
        vec![
            route(TABLE_MAIN, "192.168.1.0/24", UPLINK, None),
            route(51820, "192.168.50.0/24", WG, None),
            throw,
        ],
        &["192.168.1.20/24"],
    );
    let v4 = of(&local(&s), Family::V4).clone();
    assert!(v4.allows("192.168.1.1".parse().unwrap()), "{v4:?}");
}

#[test]
fn the_record_keeps_the_parts_a_local_network_can_hold() {
    assert_eq!(
        recordable(&[
            n("0.0.0.0/1"),
            n("192.168.50.0/24"),
            n("8.8.8.0/24"),
            n("2001:db8::/32")
        ]),
        vec![n("10.0.0.0/8"), n("100.64.0.0/10"), n("192.168.50.0/24")]
    );
    // Past the bound, the ranges they touch, whole (PK9-R21).
    let many: Vec<IpNet> = (0..2000u32)
        .map(|i| IpNet::from(std::net::IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i * 2))))
        .collect();
    assert_eq!(recordable(&many), vec![n("10.0.0.0/8")]);
}

#[test]
fn the_record_keeps_each_family_and_its_aggregates() {
    // Both ULA halves aggregate to fc00::/7, which still cuts once
    // remembered (PK9-R22).
    let kept = remembered(&[n("fc00::/8"), n("fd00::/8"), n("10.20.0.0/16")], &[]);
    assert_eq!(kept, vec![n("10.20.0.0/16"), n("fc00::/7")]);
    // The IPv4 routes back first: the IPv6 prefixes stay (PK9-R23).
    let again = remembered(&[n("10.20.0.0/16")], &kept);
    assert_eq!(again, kept);
    // Routing nothing: everything stays; routing another IPv6 prefix:
    // that family follows it.
    assert_eq!(remembered(&[], &kept), kept);
    assert_eq!(
        remembered(&[n("fd20::/48")], &kept),
        vec![n("10.20.0.0/16"), n("fd20::/48")]
    );
    // The remembered aggregate cuts an overlapping ULA on-link prefix
    // while the overlay is absent.
    let mut s = system(vec![route(TABLE_MAIN, "fd71::/64", UPLINK, None)], &[]);
    s.links.remove(&WG);
    let c = cfg();
    let overlays = crate::overlay::derive(&c, &s, &Devices::new());
    let r: BTreeMap<String, Vec<IpNet>> = [("wg0".to_owned(), kept)].into();
    let l = derive(&c, &s, &Scope::of(&c), &overlays, &r, Instant::now(), &BTreeSet::new());
    assert!(!of(&l, Family::V6).allows("fd71::1".parse().unwrap()));
}
