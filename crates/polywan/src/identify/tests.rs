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
    let mut port = link(3, "enp1s0", Some(A), A);
    port.stack.master = Some(5);
    let i = identify(&c, &links(vec![port, link(5, "bond0", None, A)]), &none());
    assert_eq!(i.uplink(fibre), Some("enp1s0"));
    assert!(matches!(&i.hints[..], [Hint::InheritedAddress { device, .. }] if device.name == "bond0"));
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
        (Some("identity_conflict"), None, &["enp1s0".to_owned()][..])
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
