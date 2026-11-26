//! The record's reading and attribution (design note 9 D10, D11, D18):
//! both nft versions' listings, counts across a table replacement and an
//! element's return, the 10 minutes, each report's choice and texts.

use std::time::Duration;

use super::*;

/// A listing with one record set `name` (handle `handle`) holding
/// `elems` (JSON elements), in nft 1.0.6's form when `old`.
fn listing(name: &str, handle: u64, elems: &[String], old: bool) -> Value {
    let flags = if old {
        r#"["timeout"]"#
    } else {
        r#"["timeout","dynamic"]"#
    };
    let count = if old {
        String::new()
    } else {
        format!(r#","count":{}"#, elems.len())
    };
    serde_json::from_str(&format!(
        r#"{{"nftables":[{{"metainfo":{{"version":"1"}}}},{{"counter":{{"name":"ks_output_1_ipv4","packets":9}}}},{{"set":{{"family":"inet","name":"{name}","table":"polywan","type":["ifname","ipv4_addr","inet_proto","inet_service","mark"],"handle":{handle},"size":4096{count},"flags":{flags},"timeout":600,"elem":[{}],"stmt":[{{"counter":null}}]}}}}]}}"#,
        elems.join(",")
    ))
    .unwrap()
}

fn elem(parts: &str, packets: u64, expires: u64, old: bool) -> String {
    let timeout = if old { r#""timeout":600,"# } else { "" };
    format!(
        r#"{{"elem":{{"val":{{"concat":[{parts}]}},{timeout}"expires":{expires},"counter":{{"packets":{packets},"bytes":1}}}}}}"#
    )
}

fn key(address: &str, protocol: &str, port: Option<u16>, mark: u32) -> Key {
    let address: IpAddr = address.parse().unwrap();
    Key {
        stage: Stage::Output,
        family: Family::of(address),
        interface: "wana".into(),
        address,
        protocol: protocol.into(),
        port,
        mark,
    }
}

#[test]
fn both_listing_forms_read_the_same() {
    for old in [false, true] {
        let l = listing(
            "rejected_output_v4",
            7,
            &[
                elem(r#""wana","192.0.2.7","udp",1194,0"#, 3, 590, old),
                elem(r#""wana","192.0.2.8","tcp",443,4660"#, 1, 600, old),
                // Not a record element: left out.
                elem(r#""wana","2001:db8::1","udp",53,0"#, 1, 600, old),
            ],
            old,
        );
        let (handles, s) = samples(&l);
        assert_eq!(handles, vec![7]);
        assert_eq!(s.len(), 2, "{s:?}");
        assert_eq!(s[0].key, key("192.0.2.7", "udp", Some(1194), 0));
        assert_eq!((s[0].packets, s[0].idle), (3, Duration::from_secs(10)));
        assert_eq!(s[1].key.mark, 4660);
    }
    let proto = serde_json::json!({"nftables":[{"set":{"name":"rejected_forward_v6_proto","handle":3,
        "elem":[{"elem":{"val":{"concat":["lan0","2001:db8::9","ipv6-icmp",0]},"expires":1,"counter":{"packets":2,"bytes":1}}}]}}]});
    let (_, s) = samples(&proto);
    assert_eq!(s[0].key.stage, Stage::Forward);
    assert_eq!((s[0].key.port, s[0].key.protocol.as_str()), (None, "ipv6-icmp"));
    assert_eq!(s[0].key.destination(), "2001:db8::9/ipv6-icmp");
    assert_eq!(
        key("2001:db8::1", "udp", Some(53), 0).destination(),
        "[2001:db8::1]:53/udp"
    );
}

fn sample(k: &Key, packets: u64, idle: u64) -> Sample {
    Sample {
        key: k.clone(),
        packets,
        idle: Duration::from_secs(idle),
    }
}

#[test]
fn counts_survive_replacements_and_expire_after_ten_minutes() {
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let at = |s: u64| t0 + Duration::from_secs(s);
    let k = key("192.0.2.7", "udp", Some(1194), 0);
    let mut r = Record::default();
    r.read(at(0), vec![1], vec![sample(&k, 2, 0)]);
    r.read(at(10), vec![1], vec![sample(&k, 5, 0)]);
    let e = |r: &Record| r.entries().next().unwrap().1.clone();
    assert_eq!((e(&r).packets(), e(&r).first), (5, at(0)));
    // A first reading of a packet older than itself.
    let mut late = Record::default();
    late.read(at(10), vec![1], vec![sample(&k, 1, 7)]);
    assert_eq!(e(&late).since(), at(3));
    assert_eq!(r.live(Stage::Output), 5);
    // A replaced table (new handles): its element starts again, also when
    // its count is higher.
    r.read(at(20), vec![2], vec![sample(&k, 6, 0)]);
    assert_eq!(e(&r).packets(), 11);
    // Gone from the kernel's set, then back with a lower count.
    r.read(at(30), vec![2], vec![]);
    assert_eq!((e(&r).packets(), r.live(Stage::Output)), (11, 0));
    r.read(at(40), vec![2], vec![sample(&k, 1, 0)]);
    assert_eq!(e(&r).packets(), 12);
    assert_eq!(e(&r).last, at(40));
    // Ten minutes after its last packet, it goes.
    r.read(at(640), vec![2], vec![]);
    assert!(!r.is_empty());
    r.read(at(641), vec![2], vec![]);
    assert!(r.is_empty());
}

#[test]
fn a_destination_is_reported_once_while_recorded() {
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let k = key("192.0.2.7", "udp", Some(1194), 0);
    let mut other_uplink = k.clone();
    other_uplink.interface = "wanb".into();
    let mut r = Record::default();
    r.read(t0, vec![1], vec![sample(&k, 1, 0), sample(&other_uplink, 1, 0)]);
    assert!(r.report(&k));
    assert!(!r.report(&other_uplink), "the same destination through another uplink");
    r.read(t0 + KEEP + Duration::from_secs(1), vec![1], vec![]);
    assert!(r.is_empty());
    r.read(t0 + KEEP * 2, vec![1], vec![sample(&k, 1, 0)]);
    assert!(r.report(&k), "back after it left the record");
}

fn context(allow_local: bool) -> Context {
    let mut local = Local {
        allowed: vec!["192.168.1.0/24".parse().unwrap(), "fe80::/10".parse().unwrap()],
        onlink: vec![
            "192.168.1.0/24".parse().unwrap(),
            "203.0.113.0/24".parse().unwrap(),
            "192.168.50.0/24".parse().unwrap(),
        ],
        overlays: vec![("192.168.50.0/24".parse().unwrap(), "wg0".into())],
        broadcasts: vec!["192.168.1.255".parse().unwrap()],
        ..Local::default()
    };
    local.elements = local.allowed.clone();
    let mut v6 = Local {
        allowed: vec!["fe80::/10".parse().unwrap()],
        onlink: vec!["2001:db8:1::/64".parse().unwrap(), "fe80::/10".parse().unwrap()],
        ..Local::default()
    };
    v6.elements = v6.allowed.clone();
    let id = UplinkId::new(1).unwrap();
    Context {
        uplinks: vec![Uplink {
            id,
            name: "wifi".into(),
            interface: "wana".into(),
            families: [Family::V4].into(),
        }],
        local: [((id, Family::V4), local), ((id, Family::V6), v6)].into(),
        allow_local,
        transports: vec![("tailscale0".into(), 0x80000, 0x00ff_0000)],
        sockets: vec![Marked {
            protocol: "tcp",
            remote: "198.51.100.4:443".parse().unwrap(),
            mark: 0x1234,
            program: "squid (squid.service)".into(),
        }],
        control: Some(("tailscale0".into(), "198.51.100.252".parse().unwrap(), [8080, 80, 443])),
        absent: BTreeSet::new(),
        udp_unreadable: false,
        conflicted: [("wanx".to_owned(), "wifi".to_owned())].into(),
    }
}

/// FR-KS-1: a destination rejected through a device in an identity
/// conflict is the conflict's, never an undeclared VPN's, and names the
/// line that claims the device.
#[test]
fn a_conflicted_device_is_attributed_to_the_conflict() {
    let cx = context(false);
    let mut k = key("203.0.113.9", "udp", Some(51820), 0);
    k.interface = "wanx".into();
    assert_eq!(classify(&k, &cx), Attribution::IdentityConflict);
    assert_eq!(cx.uplink_name("wanx"), "wifi");
    assert_eq!(cx.uplink_name("other0"), "other0");
}

#[test]
fn each_destination_has_one_report() {
    let off = context(false);
    let on = context(true);
    let c = |k: &Key, cx: &Context| classify(k, cx);
    assert_eq!(
        c(&key("192.168.1.20", "tcp", Some(631), 0), &off),
        Attribution::LocalBlocked
    );
    assert_eq!(c(&key("192.168.1.20", "tcp", Some(631), 0), &on), Attribution::Local);
    assert_eq!(c(&key("192.168.1.1", "udp", Some(53), 0), &on), Attribution::LocalDns);
    assert_eq!(c(&key("192.168.1.1", "tcp", Some(853), 0), &off), Attribution::LocalDns);
    assert_eq!(
        c(&key("203.0.113.5", "tcp", Some(80), 0), &on),
        Attribution::LocalNotCovered(NotCovered::Public)
    );
    assert_eq!(
        c(&key("192.168.50.20", "tcp", Some(445), 0), &on),
        Attribution::LocalNotCovered(NotCovered::Overlay("wg0".into()))
    );
    let mut down = on.clone();
    down.absent.insert("wg0".into());
    let k = key("192.168.50.20", "tcp", Some(445), 0);
    assert_eq!(
        c(&k, &down),
        Attribution::LocalNotCovered(NotCovered::OverlayDown("wg0".into()))
    );
    let (u, l) = (&down.uplinks[0], &down.local[&(down.uplinks[0].id, Family::V4)]);
    let (_, d) = local_texts(&c(&k, &down), &k, u, l, None).unwrap();
    assert!(
        d.contains("while wg0 is down") && d.contains("add a local policy"),
        "{d}"
    );
    assert_eq!(
        c(&key("2001:db8:1::20", "tcp", Some(80), 0), &on),
        Attribution::LocalNotCovered(NotCovered::Public),
        "an unmanaged family's on-link destination is the local network's"
    );
    assert_eq!(c(&key("192.168.1.255", "udp", Some(137), 0), &off), Attribution::Local);
    assert_eq!(c(&key("224.0.0.251", "udp", Some(5353), 0), &off), Attribution::Local);
    assert_eq!(c(&key("255.255.255.255", "udp", Some(67), 0), &on), Attribution::Local);
    assert_eq!(
        c(&key("2001:db8:9::1", "udp", Some(1194), 0), &on),
        Attribution::UnmanagedFamily
    );
    assert_eq!(
        c(&key("198.51.100.9", "tcp", Some(443), 0x80000), &on),
        Attribution::Overlay("tailscale0".into())
    );
    assert_eq!(
        c(&key("198.51.100.4", "tcp", Some(443), 0x1234), &on),
        Attribution::ForeignMark("squid (squid.service)".into())
    );
    assert_eq!(
        c(&key("198.51.100.4", "tcp", Some(8443), 0x1234), &on),
        Attribution::Undeclared,
        "another port: no program named"
    );
    assert_eq!(c(&key("192.0.2.7", "udp", Some(1194), 0), &on), Attribution::Undeclared);
    // tailscaled's unmarked attempts at its control server: TCP to the
    // URL's port, 80 and 443 only (night decision 35).
    let mut v6 = on.clone();
    v6.uplinks[0].families.insert(Family::V6);
    v6.control = Some(("tailscale0".into(), "2001:db8:5::1".parse().unwrap(), [443, 80, 443]));
    let ts = Attribution::Overlay("tailscale0".into());
    for (cx, address, protocol, port, expected) in [
        (&on, "198.51.100.252", "tcp", Some(8080), &ts),
        (&on, "198.51.100.252", "tcp", Some(80), &ts),
        (&on, "198.51.100.252", "tcp", Some(443), &ts),
        (&on, "198.51.100.252", "udp", Some(8080), &Attribution::Undeclared),
        (&on, "198.51.100.252", "udp", Some(3478), &Attribution::Undeclared),
        (&on, "198.51.100.252", "tcp", Some(1194), &Attribution::Undeclared),
        (&on, "198.51.100.252", "icmp", None, &Attribution::Undeclared),
        (&on, "198.51.100.253", "tcp", Some(8080), &Attribution::Undeclared),
        (&v6, "2001:db8:5::1", "tcp", Some(443), &ts),
        (&v6, "2001:db8:5::1", "tcp", Some(80), &ts),
        (&v6, "2001:db8:5::1", "udp", Some(443), &Attribution::Undeclared),
        (&v6, "2001:db8:5::1", "tcp", Some(8080), &Attribution::Undeclared),
    ] {
        assert_eq!(
            &c(&key(address, protocol, port, 0), cx),
            expected,
            "{address} {protocol} {port:?}"
        );
    }
    let mut forwarded = key("198.51.100.252", "tcp", Some(443), 0);
    forwarded.stage = Stage::Forward;
    assert_eq!(c(&forwarded, &on), Attribution::Undeclared, "a downlink host's");
    let mut unknown = key("192.168.1.20", "tcp", Some(631), 0);
    unknown.interface = "eth9".into();
    assert_eq!(c(&unknown, &on), Attribution::Undeclared);
    assert_eq!(c(&key("8.8.8.8", "udp", Some(53), 0), &on), Attribution::Dns);
    assert_eq!(c(&key("9.9.9.9", "tcp", Some(853), 0), &on), Attribution::Dns);
    assert_eq!(
        c(&key("8.8.8.8", "udp", Some(53), 0x80000), &on),
        Attribution::Overlay("tailscale0".into()),
        "a transport's DNS stays its overlay's"
    );
}

#[test]
fn texts_follow_fr_ks_9_and_fr_ks_12() {
    let cx = context(false);
    let u = &cx.uplinks[0];
    let l = &cx.local[&(u.id, Family::V4)];
    assert_eq!(
        undeclared_text(&key("192.0.2.7", "udp", Some(1194), 0)),
        "The kill switch blocked connections to 192.0.2.7:1194/udp. Undeclared VPNs cannot establish their transport under this configuration. If this is your VPN, use a supported declared overlay, or turn off the kill switch to allow unprotected uplink traffic."
    );
    let mut dns = key("8.8.8.8", "udp", Some(53), 0);
    assert_eq!(
        dns_text(&dns),
        "The kill switch blocked the router's DNS queries to 8.8.8.8:53/udp: names cannot be resolved through the lines until the VPN is up. If this is your VPN's server, use a supported declared overlay, or turn off the kill switch to allow unprotected uplink traffic."
    );
    dns.stage = Stage::Forward;
    assert!(dns_text(&dns).starts_with("The kill switch blocked DNS queries from the downlinks to 8.8.8.8:53/udp: "));
    // Without udp_diag, a marked UDP packet of the router says why no
    // program is named; unmarked, TCP or forwarded ones do not.
    let mut blind = context(false);
    let marked_udp = key("192.0.2.7", "udp", Some(1194), 0x1);
    assert_eq!(unnamed_note(&marked_udp, &blind), "");
    blind.udp_unreadable = true;
    assert!(unnamed_note(&marked_udp, &blind).starts_with(" PolyWAN cannot name the program that sent them: "));
    assert_eq!(unnamed_note(&key("192.0.2.7", "udp", Some(1194), 0), &blind), "");
    assert_eq!(unnamed_note(&key("192.0.2.7", "tcp", Some(443), 0x1), &blind), "");
    dns.mark = 0x1;
    assert_eq!(unnamed_note(&dns, &blind), "", "forwarded");
    // A forwarded packet never takes a router socket's program.
    let mut fwd = key("198.51.100.4", "tcp", Some(443), 0x1234);
    assert_eq!(
        classify(&fwd, &blind),
        Attribution::ForeignMark("squid (squid.service)".into())
    );
    fwd.stage = Stage::Forward;
    assert_eq!(classify(&fwd, &blind), Attribution::Undeclared);
    let k = key("192.168.1.20", "tcp", Some(631), 0);
    let (s, d) = local_texts(&Attribution::LocalBlocked, &k, u, l, Some("wg0")).unwrap();
    assert_eq!(s, "wifi: local network blocked by the kill switch");
    assert!(d.starts_with("To reach devices on wifi's local network (192.168.1.0/24) while the kill switch is on, set overlay_kill_switch_allow_local_network = true in [routing]."), "{d}");
    assert!(d.ends_with("(blocked: 192.168.1.20, TCP port 631)."), "{d}");
    let k = key("192.168.1.1", "udp", Some(53), 0);
    let (_, d) = local_texts(&Attribution::LocalDns, &k, u, l, Some("wg0")).unwrap();
    assert!(d.starts_with("To resolve names while the kill switch is on, use the VPN's DNS server (for wg-quick, DNS = in wg0.conf); if 192.168.1.1 is a resolver you trust"), "{d}");
    assert!(d.contains("destination = \"192.168.1.1/32\", uplink = \"wifi\""), "{d}");
    let k6 = key("2001:db8:1::20", "tcp", Some(80), 0);
    let (_, d) = local_texts(&Attribution::LocalNotCovered(NotCovered::Public), &k6, u, l, None).unwrap();
    assert_eq!(
        d,
        "To reach 2001:db8:1::20 on wifi's network, use the device's IPv4 address, or add a local policy that sends that destination through wifi. Why: allowing the local network covers only private addresses, so that no internet destination can leave outside the VPN, and 2001:db8:1::20 is a global IPv6 address."
    );
    let k = key("192.168.50.20", "tcp", Some(445), 0);
    let (_, d) = local_texts(
        &Attribution::LocalNotCovered(NotCovered::Overlay("wg0".into())),
        &k,
        u,
        l,
        None,
    )
    .unwrap();
    assert_eq!(
        d,
        "192.168.50.20 is inside wg0's routes: the VPN carries it. To reach it directly through wifi instead, add a local policy for it; that traffic then bypasses the VPN."
    );
    assert!(local_texts(&Attribution::Undeclared, &k, u, l, None).is_none());
}

#[test]
fn reports_are_rate_limited_and_survive_the_cut() {
    let cx = context(true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let at = |s: u64| t0 + Duration::from_secs(s);
    let elems = |from: u32, n: u32| -> Vec<String> {
        (from..from + n)
            .map(|i| {
                elem(
                    &format!(r#""wana","198.51.100.{}","udp",{},0"#, i % 250, 2000 + i),
                    1,
                    600,
                    false,
                )
            })
            .collect()
    };
    let mut t = Tracker::default();
    // 40 destinations at once: 16 reported one by one.
    t.read(
        at(0),
        &listing("rejected_output_v4", 1, &elems(0, 40), false),
        BTreeMap::new(),
    );
    let (events, _) = t.refresh(&cx, None, "");
    assert_eq!(events.len(), REPORTS);
    // The others wait for the budget (Mythos L7: they were marked reported
    // and never had their event).
    t.read(
        at(10),
        &listing("rejected_output_v4", 1, &elems(0, 40), false),
        BTreeMap::new(),
    );
    assert!(t.refresh(&cx, None, "").0.is_empty());
    // The budget comes back after 10 minutes: those still recorded are
    // reported then, the earlier ones never again.
    t.read(
        at(611),
        &listing("rejected_output_v4", 1, &elems(0, 40), false),
        BTreeMap::new(),
    );
    assert_eq!(t.refresh(&cx, None, "").0.len(), REPORTS);
    t.read(
        at(1222),
        &listing("rejected_output_v4", 1, &[elems(0, 40), elems(100, 3)].concat(), false),
        BTreeMap::new(),
    );
    assert_eq!(t.refresh(&cx, None, "").0.len(), 40 - 2 * REPORTS + 3);
}

#[test]
fn a_reported_destination_stays_reported_when_the_cut_drops_it() {
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let k = key("192.0.2.7", "udp", Some(1194), 0);
    let mut r = Record::default();
    r.read(t0, vec![1], vec![sample(&k, 1, 0)]);
    assert!(r.report(&k));
    // KEPT newer destinations push it out of the entries.
    let newer: Vec<Sample> = (0..KEPT as u32)
        .map(|i| {
            let mut n = key("198.51.100.1", "tcp", Some(1), 0);
            n.port = Some(u16::try_from(1000 + i).unwrap());
            sample(&n, 1, 0)
        })
        .collect();
    r.read(t0 + Duration::from_secs(5), vec![1], newer);
    assert!(r.entries().all(|(e, _)| *e != k));
    r.read(t0 + Duration::from_secs(10), vec![1], vec![sample(&k, 2, 0)]);
    assert!(!r.report(&k), "still reported");
}

#[test]
fn a_replaced_table_is_told_by_its_handle_not_its_sets() {
    // The kernel numbers sets per table: a table deleted and created again
    // with the same layout gives its sets the same handles (PK9-R15).
    let listing = |table: u64, packets: u64| {
        serde_json::json!({"nftables":[
            {"table":{"family":"inet","name":"polywan","handle":table}},
            {"set":{"name":"rejected_output_v4","handle":41,"elem":[{"elem":{"val":{"concat":["wana","192.0.2.7","udp",1194,0]},"expires":600,"counter":{"packets":packets,"bytes":1}}}]}}]})
    };
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let mut t = Tracker::default();
    t.read(t0, &listing(1, 5), BTreeMap::new());
    t.read(t0 + Duration::from_secs(10), &listing(2, 6), BTreeMap::new());
    let (_, e) = t.record.entries().next().unwrap();
    assert_eq!(e.packets(), 11, "5 before the replacement, 6 after");
}

#[test]
fn a_network_announcing_internet_addresses_gets_no_policy_remedy() {
    let mut cx = context(true);
    let id = cx.uplinks[0].id;
    let l = cx.local.get_mut(&(id, Family::V4)).unwrap();
    l.onlink.push("0.0.0.0/2".parse().unwrap());
    l.onlink.push("8.8.8.0/24".parse().unwrap());
    let announced = classify(&key("1.1.1.1", "tcp", Some(443), 0), &cx);
    assert_eq!(
        announced,
        Attribution::LocalNotCovered(NotCovered::Announced("0.0.0.0/2".parse().unwrap()))
    );
    // A /24 inside it is a plausible LAN: the usual text.
    assert_eq!(
        classify(&key("8.8.8.8", "tcp", Some(80), 0), &cx),
        Attribution::LocalNotCovered(NotCovered::Public)
    );
    let (u, l) = (&cx.uplinks[0], &cx.local[&(id, Family::V4)]);
    let (summary, detail) = local_texts(&announced, &key("1.1.1.1", "tcp", Some(443), 0), u, l, None).unwrap();
    assert_eq!(summary, "wifi announces internet addresses as local (0.0.0.0/2)");
    assert!(
        detail.contains("CVE-2024-3661") && !detail.contains("local policy"),
        "{detail}"
    );
}
