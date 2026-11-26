use super::*;

const A: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
const B: [u8; 6] = [2, 0, 0, 0, 0, 0xb];

fn cfg(extra: &str) -> Resolved {
    crate::config::resolved(&format!(
        "[[uplink]]\nname = \"fibre\"\npermanent_mac = \"02:00:00:00:00:0A\"\npriority = 1\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"lte\"\ninterface = \"wwan0\"\npriority = 2\n[uplink.ipv4]\n{extra}"
    ))
}

fn link(index: u32, name: &str, permanent: Option<[u8; 6]>, current: [u8; 6]) -> ObservedLink {
    let mut l = ObservedLink {
        index,
        name: name.into(),
        up: true,
        lower_up: true,
        point_to_point: false,
        kind: None,
        ppp: false,
        mtu: Some(1500),
        stack: Default::default(),
        permanent_address: permanent.map(|p| p.to_vec()),
    };
    l.stack.address = current.to_vec();
    l
}

fn links(ls: Vec<ObservedLink>) -> BTreeMap<u32, ObservedLink> {
    ls.into_iter().map(|l| (l.index, l)).collect()
}

fn ids(c: &Resolved) -> (UplinkId, UplinkId) {
    (c.uplinks[0].id, c.uplinks[1].id)
}

fn none() -> BTreeMap<String, String> {
    BTreeMap::new()
}

#[test]
fn a_permanent_address_matches_its_device_and_follows_renames() {
    let c = cfg("");
    let (fibre, lte) = ids(&c);
    let i = identify(
        &c,
        &links(vec![link(3, "enp1s0", Some(A), A), link(4, "wwan0", None, B)]),
        &none(),
    );
    assert_eq!(i.uplink(fibre), Some("enp1s0"));
    assert_eq!(i.uplink(lte), Some("wwan0"));
    assert_eq!(i.uplink_on(3), Some(fibre));
    assert!(i.conflicts.is_empty() && i.hints.is_empty(), "{i:?}");
    let renamed = identify(&c, &links(vec![link(3, "wan0", Some(A), A)]), &none());
    assert_eq!(
        renamed.uplink(fibre),
        Some("wan0"),
        "the device keeps its role under its new name"
    );
    assert_eq!(renamed.device(Block::Uplink(fibre)).map(|d| d.index), Some(3));
}

#[test]
fn a_device_whose_name_the_configuration_would_refuse_is_not_used() {
    // 19h B L-3: a quote or `*` would change what nftables reads.
    let c = cfg("");
    let (fibre, _) = ids(&c);
    for name in ["wan\"0", "wan*", "wan\\0"] {
        let i = identify(&c, &links(vec![link(3, name, Some(A), A)]), &none());
        assert_eq!(i.uplink(fibre), None, "{name}");
        assert_eq!(i.device(Block::Uplink(fibre)), None, "{name}");
        assert_eq!(i.uplink_on(3), None, "{name}");
    }
}

#[test]
fn absent_devices_have_a_name_only_when_identified_by_interface() {
    let c = cfg("");
    let (fibre, lte) = ids(&c);
    let i = Identification::configured(&c);
    assert_eq!(
        i.uplink(fibre),
        None,
        "a permanent address without a device names nothing"
    );
    assert_eq!(
        i.uplink(lte),
        Some("wwan0"),
        "an interface name is the identity, present or not"
    );
    assert_eq!(i.device(Block::Uplink(lte)), None);
    assert_eq!(i.uplink_on(4), None);
}

#[test]
fn only_the_permanent_address_is_compared() {
    let c = cfg("");
    let (fibre, _) = ids(&c);
    // The current address equal, the permanent one different or absent:
    // never matched, named as a hint (a bond inheriting the adapter's
    // address).
    let l = links(vec![link(5, "bond0", None, A), link(6, "eth1", Some(B), A)]);
    let i = identify(&c, &l, &none());
    assert_eq!(i.uplink(fibre), None);
    let hinted: Vec<&str> = i
        .hints
        .iter()
        .map(|h| match h {
            Hint::InheritedAddress { device, .. } => device.name.as_str(),
            Hint::Replaced { .. } => panic!("{h:?}"),
        })
        .collect();
    assert_eq!(hinted, ["bond0", "eth1"]);
    // The adapter present: a VLAN on it is no hint, a bond that took it in
    // is.
    let mut vlan = link(10, "wan0.7", None, A);
    vlan.stack.link = Some(3);
    let i = identify(&c, &links(vec![link(3, "enp1s0", Some(A), A), vlan]), &none());
    assert!(i.hints.is_empty(), "{:?}", i.hints);
    // A bond that took it in: the matched port is reported as a port
    // (FR-CFG-12), not as a hint.
    let mut port = link(3, "enp1s0", Some(A), A);
    port.stack.master = Some(5);
    let i = identify(&c, &links(vec![port, link(5, "bond0", None, A)]), &none());
    assert_eq!(i.uplink(fibre), Some("enp1s0"));
    assert!(i.hints.is_empty(), "{:?}", i.hints);
    // A permanent address of another length is never equal.
    let mut long = link(7, "ib0", None, B);
    long.permanent_address = Some([2, 0, 0, 0, 0, 0xa, 0].to_vec());
    assert_eq!(identify(&c, &links(vec![long]), &none()).uplink(fibre), None);
}

#[test]
fn two_devices_with_one_permanent_address_match_neither() {
    let c = cfg("");
    let (fibre, _) = ids(&c);
    let l = links(vec![link(3, "enp1s0", Some(A), A), link(8, "veth9", Some(A), A)]);
    let i = identify(&c, &l, &none());
    assert_eq!(i.uplink(fibre), None);
    assert!(i.in_conflict(Block::Uplink(fibre)));
    assert_eq!(i.uplink_on(3), None);
    match &i.conflicts[..] {
        [Conflict::SharedAddress { block, devices, .. }] => {
            assert_eq!(*block, Block::Uplink(fibre));
            assert_eq!(devices.iter().map(|d| d.index).collect::<Vec<_>>(), [3, 8]);
        }
        other => panic!("{other:?}"),
    }
    // One goes: the other is matched.
    let i = identify(&c, &links(vec![link(8, "veth9", Some(A), A)]), &none());
    assert_eq!(i.uplink(fibre), Some("veth9"));
    assert!(i.conflicts.is_empty());
}

#[test]
fn one_device_named_by_two_blocks_matches_neither() {
    // The downlink names by interface the device the uplink names by its
    // permanent address.
    let c = cfg("[[downlink]]\ninterface = \"enp1s0\"\n");
    let (fibre, _) = ids(&c);
    let i = identify(&c, &links(vec![link(3, "enp1s0", Some(A), A)]), &none());
    assert!(i.in_conflict(Block::Uplink(fibre)) && i.in_conflict(Block::Downlink(0)));
    assert_eq!(i.uplink(fibre), None);
    assert_eq!(i.downlink(0), None, "no configured-name fallback in a conflict");
    assert_eq!(i.downlinks().count(), 0);
    match &i.conflicts[..] {
        [Conflict::SharedDevice { device, blocks }] => {
            assert_eq!(device.index, 3);
            assert_eq!(blocks, &[Block::Uplink(fibre), Block::Downlink(0)]);
        }
        other => panic!("{other:?}"),
    }
    // A rename ends it: the device now matches the uplink only.
    let i = identify(&c, &links(vec![link(3, "wan0", Some(A), A)]), &none());
    assert_eq!(i.uplink(fibre), Some("wan0"));
    assert_eq!(i.downlink(0), Some("enp1s0"));
    assert!(i.conflicts.is_empty());
}

/// FR-KS-1 (Mythos L3): the devices of an uplink's identity conflict are
/// guarded by the kill switch, attributed to the first uplink claiming
/// them; one a downlink also claims, or whose name the configuration would
/// refuse, is left out, the downlink's reported.
#[test]
fn conflicted_devices_are_guarded_unless_a_downlink_claims_them() {
    let c = cfg("");
    let (fibre, lte) = ids(&c);
    // Two devices with fibre's permanent address, and wwan0 also claimed
    // by fibre's address: lte (by name) and fibre (by address) on one.
    let i = identify(
        &c,
        &links(vec![
            link(3, "enp1s0", Some(A), A),
            link(4, "enp2s0", Some(A), A),
            link(5, "wan*", Some(A), A),
        ]),
        &none(),
    );
    let (guarded, unguarded) = i.conflicted(&c);
    assert_eq!(guarded, [("enp1s0".into(), fibre), ("enp2s0".into(), fibre)].into());
    assert_eq!(unguarded, [("wan*".to_owned(), Unguarded::Name)].into());
    let i = identify(&c, &links(vec![link(4, "wwan0", Some(A), A)]), &none());
    assert_eq!(
        i.conflicted(&c).0,
        [("wwan0".into(), fibre)].into(),
        "the first declared"
    );
    // A downlink named like a device with fibre's address.
    let d = cfg("[[downlink]]\ninterface = \"lan0\"\n");
    let i = identify(
        &d,
        &links(vec![link(3, "lan0", Some(A), A), link(4, "wwan0", None, B)]),
        &none(),
    );
    let (guarded, unguarded) = i.conflicted(&d);
    assert!(guarded.is_empty(), "{guarded:?}");
    assert_eq!(unguarded, [("lan0".to_owned(), Unguarded::Downlink)].into());
    assert_eq!(i.uplink(lte), Some("wwan0"));
    // The finding: degraded with the kill switch on (the device is left
    // unguarded), a warning without it (the owner's choice, 2026-11-26).
    let severities = |cfg: &Resolved| -> Vec<crate::doc::Severity> {
        crate::checks::identification(cfg, &i)
            .status_findings("2026-11-26T00:00:00Z")
            .iter()
            .filter(|f| f.code() == crate::doc::Code::IdentityConflict)
            .map(|f| f.severity())
            .collect()
    };
    assert!(severities(&d).iter().all(|s| *s == crate::doc::Severity::Warning));
    let ks = cfg(
        "[routing]\noverlay_kill_switch = true\n[[overlay]]\ninterface = \"wg0\"\n[[downlink]]\ninterface = \"lan0\"\n",
    );
    let s = severities(&ks);
    assert!(
        !s.is_empty() && s.iter().all(|s| *s == crate::doc::Severity::Degraded),
        "{s:?}"
    );
}

#[test]
fn a_shared_address_keeps_its_devices_from_other_blocks() {
    // A device of a shared address is unused whichever block names it.
    let c = cfg("[[downlink]]\ninterface = \"veth9\"\n");
    let (fibre, _) = ids(&c);
    let l = links(vec![link(3, "enp1s0", Some(A), A), link(8, "veth9", Some(A), A)]);
    let i = identify(&c, &l, &none());
    assert!(i.in_conflict(Block::Uplink(fibre)) && i.in_conflict(Block::Downlink(0)));
    assert_eq!(i.conflicts.len(), 2, "{:?}", i.conflicts);
}

#[test]
fn a_replaced_device_is_named_from_the_last_name_only_while_absent() {
    let c = cfg("");
    let (fibre, _) = ids(&c);
    let last = BTreeMap::from([("02:00:00:00:00:0a".to_owned(), "enp1s0".to_owned())]);
    let i = identify(&c, &links(vec![link(9, "enp1s0", Some(B), B)]), &last);
    assert_eq!(i.uplink(fibre), None, "the last name is never used for matching");
    assert_eq!(
        i.hints,
        [Hint::Replaced {
            block: Block::Uplink(fibre),
            device: Device {
                index: 9,
                name: "enp1s0".into(),
                permanent_address: Some(B.to_vec()),
            },
        }]
    );
    let back = identify(
        &c,
        &links(vec![link(9, "enp1s0", Some(B), B), link(3, "eth5", Some(A), A)]),
        &last,
    );
    assert!(
        back.hints.is_empty(),
        "the hint clears once the block matches: {:?}",
        back.hints
    );
    let i = identify(&c, &links(vec![link(3, "eth5", Some(A), A)]), &none());
    assert_eq!(
        i.last_names().collect::<Vec<_>>(),
        [("02:00:00:00:00:0a".to_owned(), "eth5")]
    );
}

#[test]
fn matches_is_the_scope_s_matcher_too() {
    let c = cfg("");
    let blocks = blocks(&c);
    let l = links(vec![link(3, "enp1s0", Some(A), A)]);
    let (m, conflicts) = matches(blocks.iter().map(|(b, i)| (*b, i)), &l);
    assert!(conflicts.is_empty());
    assert_eq!(
        identify(&c, &l, &none())
            .entries
            .values()
            .map(|e| &e.matched)
            .collect::<Vec<_>>(),
        m.values().collect::<Vec<_>>()
    );
}

#[test]
fn the_status_and_the_findings_name_what_is_matched_and_why_not() {
    let c = cfg("[[downlink]]\ninterface = \"enp1s0\"\n");
    let (fibre, lte) = ids(&c);
    let i = identify(&c, &links(vec![link(3, "enp1s0", Some(A), A)]), &none());
    let (name, s) = crate::status::IdentityStatus::of(&i, Block::Uplink(fibre), true);
    assert_eq!(name, None);
    assert_eq!(
        (s.identity, s.configured.as_str()),
        ("permanent_mac", "02:00:00:00:00:0a")
    );
    assert_eq!(
        (s.unmatched, s.seen, s.conflicting.as_slice()),
        (
            Some(crate::doc::Code::IdentityConflict.as_str()),
            None,
            &["enp1s0".to_owned()][..]
        )
    );
    let (name, s) = crate::status::IdentityStatus::of(&i, Block::Uplink(lte), false);
    assert_eq!(
        name.as_deref(),
        Some("wwan0"),
        "an absent interface keeps its configured name"
    );
    assert_eq!((s.unmatched, s.seen), (Some("no_device"), Some(false)));
    let f = crate::checks::identification(&c, &i);
    let codes: Vec<_> = f.items.iter().map(|d| (d.code, d.object.name.to_string())).collect();
    assert_eq!(
        codes,
        [
            (crate::doc::Code::IdentityConflict, "fibre".to_owned()),
            (crate::doc::Code::IdentityConflict, "enp1s0".to_owned()),
        ],
        "both blocks named"
    );
    assert!(!f.has_errors(), "reported without refusing");
    let ok = identify(&c, &links(vec![link(3, "wan0", Some(A), A)]), &none());
    let (name, s) = crate::status::IdentityStatus::of(&ok, Block::Uplink(fibre), true);
    assert_eq!(name.as_deref(), Some("wan0"));
    assert_eq!(
        s.device.map(|d| d.permanent_address),
        Some(Some("02:00:00:00:00:0a".to_owned()))
    );
    assert!(crate::checks::identification(&c, &ok).items.is_empty());
}

fn kind(mut l: ObservedLink, kind: &str) -> ObservedLink {
    l.kind = Some(kind.to_owned());
    l
}

fn under(mut l: ObservedLink, master: u32) -> ObservedLink {
    l.stack.master = Some(master);
    l
}

fn vlan_on(mut l: ObservedLink, lower: u32) -> ObservedLink {
    l.kind = Some("vlan".to_owned());
    l.stack.link = Some(lower);
    l.stack.vlan = Some(crate::netlink::msg::Vlan {
        id: 100,
        protocol: crate::netlink::msg::ETH_P_8021Q,
    });
    l
}

fn address(index: u32, a: &str, scope: u8) -> ObservedAddress {
    let address: std::net::IpAddr = a.parse().unwrap();
    ObservedAddress {
        index,
        family: if address.is_ipv4() {
            crate::model::Family::V4
        } else {
            crate::model::Family::V6
        },
        address,
        prefix_len: 24,
        peer: None,
        scope,
        flags: netlink_packet_route::address::AddressFlags::empty(),
    }
}

/// §9 `interfaces`, FR-CFG-12: a port is a device whose master is not a
/// VRF; the device to name is the top of the chain of masters, with the
/// VLAN devices over it that carry IP addresses (not a link-local one),
/// or for Open vSwitch the internal interfaces that carry addresses.
#[test]
fn a_port_names_the_device_to_identify_instead() {
    let none_addressed = BTreeSet::new();
    let c = |ls: Vec<ObservedLink>| links(ls);
    // A bridge port.
    let l = c(vec![
        under(link(3, "eno1", Some(A), A), 5),
        kind(link(5, "vmbr0", None, A), "bridge"),
    ]);
    let p = port_of(&l[&3], &l, &none_addressed).unwrap();
    assert_eq!(p.master, "vmbr0");
    assert_eq!(p.advice("eno1"), "identify vmbr0 instead");
    assert_eq!(port_of(&l[&5], &l, &none_addressed), None, "the bridge is no port");
    // A bond under a bridge: the bridge, not the bond; port_of the bond.
    let l = c(vec![
        under(link(3, "eno1", Some(A), A), 4),
        under(kind(link(4, "bond0", None, A), "bond"), 5),
        kind(link(5, "vmbr0", None, A), "bridge"),
        vlan_on(link(6, "vmbr0.100", None, A), 5),
        vlan_on(link(7, "vmbr0.200", None, A), 5),
        vlan_on(link(8, "vmbr0.300", None, A), 5),
        vlan_on(link(9, "eno1.5", None, A), 3),
    ]);
    let set = addressed(&[
        address(6, "192.0.2.2", 0),
        address(7, "2001:db8::2", 0),
        address(8, "fe80::1", 253),
        address(9, "198.51.100.2", 0),
    ]);
    let p = port_of(&l[&3], &l, &set).unwrap();
    assert_eq!(p.master, "bond0");
    assert_eq!(
        p.instead,
        Instead::Device {
            top: "vmbr0".into(),
            vlans: vec!["vmbr0.100".into(), "vmbr0.200".into()],
        },
        "VLANs over the top carrying addresses, a link-local one is none"
    );
    assert_eq!(
        p.advice("eno1"),
        "identify vmbr0, or the VLAN device over it that carries the line's addresses (vmbr0.100 or vmbr0.200), instead"
    );
    // A VRF master ends the walk: a device in a VRF is no port, a bridge
    // in a VRF is the top.
    let l = c(vec![
        under(link(3, "eno1", Some(A), A), 5),
        under(kind(link(5, "br0", None, A), "bridge"), 6),
        kind(link(6, "red", None, A), "vrf"),
        under(link(7, "eno2", Some(B), B), 6),
    ]);
    assert_eq!(port_of(&l[&7], &l, &none_addressed), None);
    let p = port_of(&l[&3], &l, &none_addressed).unwrap();
    assert_eq!(p.advice("eno1"), "identify br0 instead");
    // Open vSwitch: the datapath is no bridge to name; the internal
    // interfaces are not ports.
    let l = c(vec![
        under(link(3, "eno1", Some(A), A), 4),
        kind(link(4, "ovs-system", None, A), "openvswitch"),
        kind(link(5, "br-ex", None, A), "openvswitch"),
        kind(link(6, "br-int", None, B), "openvswitch"),
        under(link(7, "eth'1", Some(B), B), 4),
    ]);
    let set = addressed(&[address(5, "192.0.2.2", 0)]);
    let p = port_of(&l[&3], &l, &set).unwrap();
    assert_eq!(p.master, "ovs-system");
    assert_eq!(
        p.instead,
        Instead::OpenVswitch,
        "no bridge named: the kernel does not say which"
    );
    assert!(p.names().is_empty() && p.target().is_none());
    assert!(
        p.advice("eno1")
            .contains("(ovs-vsctl iface-to-br eno1 names the bridge)"),
        "{}",
        p.advice("eno1")
    );
    let odd = port_of(&l[&7], &l, &set).unwrap();
    assert!(
        odd.advice("eth'1").contains("iface-to-br 'eth'\\''1' names"),
        "{}",
        odd.advice("eth'1")
    );
    assert_eq!(port_of(&l[&5], &l, &set), None, "an internal interface");
    // A master outside the view: undescribed.
    let l = c(vec![under(link(3, "eno1", Some(A), A), 40)]);
    assert_eq!(port_of(&l[&3], &l, &none_addressed), None);
}

/// FR-CFG-12, FR-DISC-1: a block whose matched device is a port is
/// reported (`interface_is_port`, a warning) naming the device to identify
/// instead, while it is one; the inherited-address hint only without a
/// device.
#[test]
fn a_block_matching_a_port_is_reported_while_it_is_one() {
    let c = cfg("[[downlink]]\ninterface = \"lan0\"\n");
    let (fibre, _) = ids(&c);
    let mut s = crate::system::System {
        links: links(vec![
            under(link(3, "enp1s0", Some(A), A), 5),
            kind(link(5, "br0", None, A), "bridge"),
            under(link(6, "lan0", Some(B), B), 7),
            kind(link(7, "bond1", None, B), "bond"),
        ]),
        ..Default::default()
    };
    let i = identify_in(&c, &s, &none());
    assert_eq!(i.uplink(fibre), Some("enp1s0"), "matching is unchanged");
    assert!(i.hints.is_empty(), "{:?}", i.hints);
    assert_eq!(
        i.ports.keys().copied().collect::<Vec<_>>(),
        [Block::Uplink(fibre), Block::Downlink(0)]
    );
    let f = crate::checks::identification(&c, &i);
    crate::doc::testing::expect_code(&f, crate::doc::Code::InterfaceIsPort);
    let ports: Vec<_> = f
        .items
        .iter()
        .filter(|d| d.code == crate::doc::Code::InterfaceIsPort)
        .collect();
    assert_eq!(ports.len(), 2, "{f:?}");
    assert_eq!(ports[0].severity, crate::doc::CheckSeverity::Warning);
    assert_eq!(ports[0].object.name.as_str(), "fibre");
    assert_eq!(ports[0].summary(), "uplink fibre names enp1s0, which is a port of br0");
    assert!(
        ports[0]
            .detail()
            .starts_with("Identify br0 instead: write interface = \"br0\" for uplink fibre in the PolyWAN configuration, replacing its interface or permanent_mac line."),
        "{}",
        ports[0].detail()
    );
    assert_eq!(ports[1].summary(), "downlink lan0 names lan0, which is a port of bond1");
    // The status's finding is allowed by the registry (S).
    let since = "2026-11-20T00:00:00Z";
    assert!(ports.iter().all(|d| d.status_finding(since).is_some()));
    // No longer a port: no finding; the device to name follows changes.
    s.links.get_mut(&6).unwrap().stack.master = None;
    s.links.get_mut(&3).unwrap().stack.master = Some(7);
    let j = identify_in(&c, &s, &none());
    assert_eq!(j.ports.len(), 1);
    assert_eq!(j.ports[&Block::Uplink(fibre)].master, "bond1");
    assert_ne!(i, j, "a change the daemon sees");
    // Without a device, the hint: a bridge carrying the absent adapter's
    // address.
    s.links = links(vec![kind(link(5, "br0", None, A), "bridge")]);
    let k = identify_in(&c, &s, &none());
    assert!(k.ports.is_empty());
    assert!(matches!(&k.hints[..], [Hint::InheritedAddress { device, .. }] if device.name == "br0"));
}
