use std::collections::{BTreeMap, BTreeSet};

use super::eligible::{Eligibility, Inputs, Reason, Unsupported};
use super::kernel::Release;
use super::ppp::{self, Finding, PppIdentity};
use super::*;
use crate::netlink::msg::{BridgeVlans, ETH_P_8021AD, ETH_P_8021Q, LinkStack, ObservedLink, Vlan};

/// No bridge VLANs known.
static NO_TAGGED: BTreeMap<u32, BridgeVlans> = BTreeMap::new();

/// A link of `kind`, Ethernet unless `kind` says otherwise.
fn link(index: u32, name: &str, kind: Option<&str>) -> ObservedLink {
    ObservedLink {
        index,
        name: name.into(),
        up: true,
        lower_up: true,
        point_to_point: false,
        kind: kind.map(str::to_owned),
        ppp: false,
        mtu: Some(1500),
        stack: LinkStack {
            ether: true,
            ..LinkStack::default()
        },
        permanent_address: None,
    }
}

fn bridge(index: u32, name: &str) -> ObservedLink {
    let mut l = link(index, name, Some("bridge"));
    l.stack.vlan_filtering = Some(false);
    l
}

fn port(mut l: ObservedLink, master: u32) -> ObservedLink {
    l.stack.master = Some(master);
    l
}

fn over(mut l: ObservedLink, lower: u32) -> ObservedLink {
    l.stack.link = Some(lower);
    l
}

fn vlan(index: u32, name: &str, lower: u32, protocol: u16) -> ObservedLink {
    let mut l = over(link(index, name, Some("vlan")), lower);
    l.stack.vlan = Some(Vlan { id: 7, protocol });
    l
}

fn ppp_link(index: u32, name: &str) -> ObservedLink {
    let mut l = link(index, name, Some("ppp"));
    l.ppp = true;
    l.stack.ether = false;
    l
}

/// The test system: every device kind FR-OFL-3 names.
fn links() -> BTreeMap<u32, ObservedLink> {
    let mut tun = link(13, "tun0", Some("tun"));
    tun.stack.ether = false;
    let mut filtering = link(17, "br-vf", Some("bridge"));
    filtering.stack.vlan_filtering = Some(true);
    let mut gre = link(19, "gre1", None);
    gre.stack.ether = false;
    [
        link(1, "eth0", None),
        link(2, "eth1", None),
        port(link(3, "eth2", None), 10),
        port(link(4, "wlan0", None), 10),
        port(link(5, "tap0", Some("tun")), 10),
        over(link(6, "veth0", Some("veth")), 99),
        over(link(7, "lan1", None), 1),
        link(8, "lan2", Some("dsa")),
        link(9, "bond0", Some("bond")),
        bridge(10, "br-lan"),
        vlan(11, "eth1.7", 2, ETH_P_8021Q),
        vlan(12, "eth1.8", 2, ETH_P_8021AD),
        tun,
        link(14, "tap1", Some("tun")),
        port(link(15, "eth3", None), 9),
        vlan(16, "br-lan.7", 10, ETH_P_8021Q),
        filtering,
        bridge(18, "br-bad"),
        gre,
        port(link(20, "bond1", Some("bond")), 18),
        vlan(21, "eth1.7.9", 11, ETH_P_8021Q),
        ppp_link(30, "ppp0"),
        ppp_link(31, "ppp1"),
        ppp_link(32, "ppp2"),
        link(40, "wg0", Some("wireguard")),
        // A VLAN moved into this namespace: its lower device's index (1)
        // is another namespace's, whatever device 1 is here (PK11A-R1).
        {
            let mut v = vlan(41, "vlan.far", 1, ETH_P_8021Q);
            v.stack.link_elsewhere = true;
            v
        },
        // A kind-less device naming a device of another namespace is no
        // DSA port of this one (PK11A-F15).
        {
            let mut l = over(link(42, "far0", None), 1);
            l.stack.link_elsewhere = true;
            l
        },
    ]
    .into_iter()
    .map(|l| (l.index, l))
    .collect()
}

fn check(name: &str, ppp: &BTreeMap<String, PppIdentity>, sessions: &[&str]) -> Eligibility {
    let links = links();
    let sessions: BTreeSet<String> = sessions.iter().map(|s| (*s).to_owned()).collect();
    Inputs {
        links: &links,
        ppp,
        pppoe_devices: &sessions,
        bridge_vlans: &NO_TAGGED,
    }
    .eligibility(name, true, None)
}

fn eligible(names: &[&str]) -> Eligibility {
    Eligibility::Eligible(names.iter().map(|s| (*s).to_owned()).collect())
}

fn unsupported(u: Unsupported) -> Eligibility {
    Eligibility::NotEligible(Reason::Unsupported(u))
}

fn below(device: &str, why: Unsupported) -> Unsupported {
    Unsupported::below(device, why)
}

/// FR-OFL-3 per device kind (design note 11 D3, F12, owner O1).
#[test]
fn eligibility_follows_the_device_kind() {
    let none = BTreeMap::new();
    let c = |name| check(name, &none, &[]);
    // Plain Ethernet: a card, a veth, Wi-Fi as a bridge port.
    assert_eq!(c("eth0"), eligible(&["eth0"]));
    assert_eq!(c("veth0"), eligible(&["veth0"]), "a veth names its peer");
    // A bridge: its ports, Ethernet, Wi-Fi and TAP; VLAN filtering or not
    // (owner 2026-11-01, measured in 11c).
    assert_eq!(c("br-lan"), eligible(&["br-lan", "eth2", "wlan0", "tap0"]));
    assert_eq!(c("br-vf"), eligible(&["br-vf"]));
    assert_eq!(
        c("br-bad"),
        unsupported(below("bond1", Unsupported::Kind("bond".into())))
    );
    // VLANs: 802.1Q over plain Ethernet only.
    assert_eq!(c("eth1.7"), eligible(&["eth1.7", "eth1"]));
    assert_eq!(c("eth1.8"), unsupported(Unsupported::VlanProtocol(ETH_P_8021AD)));
    assert_eq!(
        c("br-lan.7"),
        unsupported(below("br-lan", Unsupported::Kind("bridge".into())))
    );
    assert_eq!(
        c("eth1.7.9"),
        unsupported(below("eth1.7", Unsupported::Kind("vlan".into())))
    );
    assert_eq!(
        c("far0"),
        unsupported(below("its lower device", Unsupported::OtherNamespace))
    );
    assert_eq!(
        c("vlan.far"),
        unsupported(below("its lower device", Unsupported::OtherNamespace))
    );
    // Every other kind, with the reason.
    assert_eq!(c("lan1"), unsupported(Unsupported::DsaPort), "DSA before Linux 6.2");
    assert_eq!(c("lan2"), unsupported(Unsupported::DsaPort));
    assert_eq!(c("bond0"), unsupported(Unsupported::Kind("bond".into())));
    assert_eq!(c("tun0"), unsupported(Unsupported::Kind("tun".into())));
    assert_eq!(
        c("tap1"),
        unsupported(Unsupported::Kind("tun".into())),
        "TAP only as a port"
    );
    assert_eq!(c("gre1"), unsupported(Unsupported::NotEthernet));
    assert_eq!(c("wg0"), unsupported(Unsupported::Kind("wireguard".into())));
    // A configured interface that is a port of another device.
    assert_eq!(c("eth3"), unsupported(Unsupported::Port("bond0".into())));
    assert_eq!(c("eth2"), unsupported(Unsupported::Port("br-lan".into())));
    assert_eq!(c("missing0"), Eligibility::NotEligible(Reason::Absent));
    let links = links();
    let empty = BTreeSet::new();
    let inputs = Inputs {
        links: &links,
        ppp: &none,
        pppoe_devices: &empty,
        bridge_vlans: &NO_TAGGED,
    };
    assert_eq!(
        inputs.eligibility("eth0", false, None),
        Eligibility::NotEligible(Reason::Disabled)
    );
    assert_eq!(
        Reason::Unsupported(below("bond1", Unsupported::Kind("bond".into()))).code(),
        "unsupported_device"
    );
}

/// FR-CT-2, night decision 26: the devices below a configured interface,
/// whatever its eligibility: a bridge's ports (a bond among them), a
/// VLAN's lower device, an identified PPPoE line's session device, and
/// theirs in turn; nothing below a plain device, an unidentified PPP
/// device, a VLAN over another namespace's device or a missing one.
#[test]
fn devices_below_a_configured_interface() {
    use super::eligible::{Below, Relation};
    let links = links();
    let ppp = BTreeMap::from([
        (
            "ppp0".to_owned(),
            PppIdentity::Pppoe {
                parent: "eth1.7".into(),
                source: ppp::Source::NetworkManager,
            },
        ),
        ("ppp1".to_owned(), PppIdentity::Unidentified),
    ]);
    let sessions = BTreeSet::new();
    let inputs = Inputs {
        links: &links,
        ppp: &ppp,
        pppoe_devices: &sessions,
        bridge_vlans: &NO_TAGGED,
    };
    let below = |name: &str| -> Vec<(String, Relation, bool)> {
        inputs
            .below(name)
            .into_iter()
            .map(|b| (b.device, b.relation, b.direct))
            .collect()
    };
    let at = |d: &str, r, direct| (d.to_owned(), r, direct);
    use Relation::{Port, Pppoe, VlanLower};
    assert_eq!(
        below("br-lan"),
        [at("eth2", Port, true), at("wlan0", Port, true), at("tap0", Port, true)]
    );
    assert_eq!(below("br-bad"), [at("bond1", Port, true)], "not eligible");
    assert_eq!(below("eth1.7"), [at("eth1", VlanLower, true)]);
    assert_eq!(
        below("eth1.7.9"),
        [at("eth1.7", VlanLower, true), at("eth1", VlanLower, false)]
    );
    assert_eq!(
        below("br-lan.7"),
        [
            at("br-lan", VlanLower, true),
            at("eth2", VlanLower, false),
            at("wlan0", VlanLower, false),
            at("tap0", VlanLower, false)
        ]
    );
    assert_eq!(below("ppp0"), [at("eth1.7", Pppoe, true), at("eth1", Pppoe, false)]);
    for name in ["ppp1", "ppp2", "eth0", "bond0", "vlan.far", "missing0"] {
        assert!(below(name).is_empty(), "{name}");
    }
    assert_eq!(
        inputs.below_each(["br-bad", "eth0"]).keys().collect::<Vec<_>>(),
        ["br-bad"]
    );
    let text = |relation, direct| {
        Below {
            device: String::new(),
            relation,
            direct,
        }
        .relation_text()
    };
    assert_eq!(text(Port, true), "a port of the bridge");
    assert_eq!(text(Port, false), "a device below the bridge");
    assert_eq!(text(VlanLower, true), "the device below the VLAN");
    assert_eq!(text(Pppoe, false), "a device of the PPPoE line");
}

/// FR-OFL-3, owner O6: an identified PPPoE device lists every session's
/// device that offload can list, its own session's required; otherwise
/// the PPP device is not eligible, with the reason. Another session on a
/// device offload cannot list leaves the line eligible (security review
/// 11a 3a, L1).
#[test]
fn pppoe_devices_list_every_session_device() {
    let over = |parent: &str| PppIdentity::Pppoe {
        parent: parent.into(),
        source: ppp::Source::Pppd,
    };
    let mut ppp: BTreeMap<String, PppIdentity> = [
        ("ppp0".to_owned(), over("eth0")),
        ("ppp1".to_owned(), PppIdentity::NotPppoe),
        ("ppp2".to_owned(), PppIdentity::Unidentified),
    ]
    .into();
    assert_eq!(
        check("ppp0", &ppp, &["eth0", "eth1.7"]),
        eligible(&["ppp0", "eth0", "eth1.7", "eth1"])
    );
    for sessions in [&[][..], &["eth1.7"]] {
        assert_eq!(
            check("ppp0", &ppp, sessions),
            Eligibility::NotEligible(Reason::PppUnidentified),
            "the line's own session is not listed: {sessions:?}"
        );
    }
    assert_eq!(
        check("ppp0", &ppp, &["eth0", "bond0", "eth9"]),
        eligible(&["ppp0", "eth0"]),
        "other sessions on devices offload cannot list"
    );
    ppp.insert("ppp0".into(), over("bond0"));
    assert_eq!(
        check("ppp0", &ppp, &["eth0", "bond0"]),
        unsupported(below("bond0", Unsupported::Kind("bond".into())))
    );
    ppp.insert("ppp0".into(), over("eth1.8"));
    assert_eq!(
        check("ppp0", &ppp, &["eth1.8"]),
        unsupported(below("eth1.8", Unsupported::VlanProtocol(ETH_P_8021AD)))
    );
    ppp.insert("ppp0".into(), over("eth9"));
    assert_eq!(
        check("ppp0", &ppp, &["eth9"]),
        unsupported(below("eth9", Unsupported::Missing))
    );
    assert_eq!(
        check("ppp1", &ppp, &["eth0"]),
        Eligibility::NotEligible(Reason::PppNotPppoe)
    );
    for name in ["ppp2", "ppp3"] {
        assert_eq!(
            check(name, &ppp, &["eth0"]),
            Eligibility::NotEligible(if name == "ppp3" {
                Reason::Absent
            } else {
                Reason::PppUnidentified
            })
        );
    }
}

/// FR-OFL-3's order of sources: NetworkManager, then pppd on a listed
/// device.
#[test]
fn ppp_identification_takes_the_first_source_that_knows() {
    let listed: BTreeSet<String> = ["eth0".to_owned()].into();
    let pppoe = |d: &str| Finding::Pppoe { device: d.into() };
    use Finding::{NotPppoe, Unknown};
    let over = |parent: &str, source| PppIdentity::Pppoe {
        parent: parent.into(),
        source,
    };
    assert_eq!(
        ppp::identify(&pppoe("eth9"), &NotPppoe, &listed),
        over("eth9", ppp::Source::NetworkManager)
    );
    assert_eq!(ppp::identify(&NotPppoe, &pppoe("eth0"), &listed), PppIdentity::NotPppoe);
    assert_eq!(
        ppp::identify(&Unknown, &pppoe("eth0"), &listed),
        over("eth0", ppp::Source::Pppd)
    );
    assert_eq!(
        ppp::identify(&Unknown, &pppoe("eth1"), &listed),
        PppIdentity::Unidentified,
        "pppd's plugin on a device no session uses"
    );
    assert_eq!(ppp::identify(&Unknown, &NotPppoe, &listed), PppIdentity::NotPppoe);
    assert_eq!(ppp::identify(&Unknown, &Unknown, &listed), PppIdentity::Unidentified);
}

#[test]
fn pppoe_sessions_are_read_from_the_kernel_table() {
    let header = "Id       Address              Device\n";
    assert_eq!(ppp::session_devices(header), Some(BTreeSet::new()));
    let two = format!("{header}0000A1B2 52:54:00:12:34:56     eth0\n00000007 52:54:00:12:34:57   eth1.7\n");
    assert_eq!(
        ppp::session_devices(&two),
        Some(["eth0".to_owned(), "eth1.7".to_owned()].into())
    );
    for bad in [
        "",
        "Id Device\n",
        &format!("{header}0000A1B2 eth0\n"),
        &format!("{header}zz 52:54:00:12:34:56 eth0\n"),
        &format!("{header}0000A1B2 52:54:00:12:34 eth0\n"),
    ] {
        assert_eq!(ppp::session_devices(bad), None, "{bad:?}");
    }
}

/// PLAT-6 (owner O4): the upstream release from its sources in order, and
/// the floor.
#[test]
fn kernel_floor_reads_the_upstream_release() {
    let r = |sig: Option<&str>, version: &str, name: &str| Release::from_sources(sig, version, name).unwrap();
    // Debian 12 (min): the release name says 6.1.0, the version 6.1.190.
    let min = r(
        None,
        "#1 SMP PREEMPT_DYNAMIC Debian 6.1.190-1 (2026-10-16)\n",
        "6.1.0-54-amd64\n",
    );
    assert_eq!(min.version, (6, 1, 190));
    assert!(min.offload_supported());
    assert_eq!(min.to_string(), "6.1.190 (6.1.0-54-amd64)");
    // Debian 13 backports (cur).
    let cur = r(
        None,
        "#1 SMP PREEMPT_DYNAMIC Debian 7.1.13-1~bpo13+1 (2026-09-15)",
        "7.1.13+deb13-amd64",
    );
    assert_eq!((cur.version, cur.to_string().as_str()), ((7, 1, 13), "7.1.13"));
    // Ubuntu: the signature's last word.
    let ubuntu = r(
        Some("Ubuntu 7.0.0-38.38-generic 7.0.14\n"),
        "#38-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep  4 09:10:14 UTC 2026",
        "7.0.0-38-generic",
    );
    assert_eq!(ubuntu.version, (7, 0, 14));
    // Raspberry Pi OS: an epoch.
    let pi = r(
        None,
        "#1 SMP PREEMPT Debian 1:6.12.25-1+rpt1 (2025-04-30)",
        "6.12.25+rpt-rpi-v8",
    );
    assert_eq!(pi.version, (6, 12, 25));
    // The release name otherwise: Debian 12's first release.
    // A suffix never gives the patch number (PK11A-R3).
    assert_eq!(r(None, "", "6.1-custom56").version, (6, 1, 0));
    let old = r(None, "#1 SMP PREEMPT_DYNAMIC", "6.1.0-9-amd64");
    assert_eq!(old.version, (6, 1, 0));
    assert!(!old.offload_supported());
    assert_eq!(old.floor(), Some((6, 1, 56)));
    assert_eq!(Release::from_sources(None, "", ""), None);
    let at = |v: (u32, u32, u32)| {
        Release {
            version: v,
            name: String::new(),
        }
        .offload_supported()
    };
    for (v, ok) in [
        ((6, 1, 55), false),
        ((6, 1, 56), true),
        ((6, 2, 99), false),
        ((6, 4, 16), false),
        ((6, 5, 5), false),
        ((6, 5, 6), true),
        ((6, 6, 0), true),
        ((6, 18, 0), true),
        ((7, 0, 0), true),
        ((6, 0, 99), false),
        ((5, 15, 0), false),
    ] {
        assert_eq!(at(v), ok, "{v:?}");
    }
    // The barrier of the two-phase retirement (FR-OFL-5): below 6.1.98,
    // 6.6.39 and 6.10 in their series; Ubuntu 24.04's 6.8 (backported, not
    // shown by its upstream version) included.
    let conditional = |v: (u32, u32, u32)| {
        Release {
            version: v,
            name: String::new(),
        }
        .conditional_flush()
    };
    for (v, barrier) in [
        ((6, 1, 56), true),
        ((6, 1, 97), true),
        ((6, 1, 98), false),
        ((6, 1, 190), false),
        ((6, 5, 6), true),
        ((6, 6, 38), true),
        ((6, 6, 39), false),
        ((6, 7, 12), true),
        ((6, 9, 12), true),
        ((6, 10, 0), false),
        ((6, 12, 60), false),
        ((7, 1, 13), false),
    ] {
        assert_eq!(conditional(v), barrier, "{v:?}");
    }
    let noble = r(
        Some("Ubuntu 6.8.0-90.91-generic 6.8.12\n"),
        "#91-Ubuntu SMP PREEMPT_DYNAMIC",
        "6.8.0-90-generic",
    );
    assert!(noble.conditional_flush());
    assert!(!min.conditional_flush());
    // PPPoE transmission by the flowtable (PLAT-6): broken on every 6.19
    // and 7.0 release, Ubuntu 26.04's read from its signature (u2604).
    let pppoe = |v: (u32, u32, u32)| {
        Release {
            version: v,
            name: String::new(),
        }
        .pppoe_transmission_broken()
    };
    for (v, broken) in [
        ((6, 1, 190), false),
        ((6, 12, 60), false),
        ((6, 18, 99), false),
        ((6, 19, 0), true),
        ((6, 19, 14), true),
        ((7, 0, 0), true),
        ((7, 0, 14), true),
        ((7, 1, 0), false),
        ((7, 2, 6), false),
    ] {
        assert_eq!(pppoe(v), broken, "{v:?}");
    }
    let resolute = r(
        Some("Ubuntu 7.0.0-38.38-generic 7.0.14\n"),
        "#38-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep  4 09:10:14 UTC 2026",
        "7.0.0-38-generic",
    );
    assert_eq!(resolute.version, (7, 0, 14));
    assert!(resolute.pppoe_transmission_broken());
    let sles = r(None, "", "6.4.0-150600.23.25-default");
    assert_eq!(
        (sles.offload_supported(), sles.floor()),
        (false, None),
        "no 6.4 release qualifies"
    );
}

fn cfg(extra: &str) -> Resolved {
    crate::config::resolved(&format!(
        "{extra}[[downlink]]\ninterface = \"br-lan\"\n[[downlink]]\ninterface = \"eth1.7\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"eth0\"\npriority = 1\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"b\"\ninterface = \"ppp0\"\npriority = 2\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"c\"\ninterface = \"bond0\"\npriority = 3\n[uplink.ipv4]\n"
    ))
}

/// The plan with the configured names and nothing suspended.
fn plan_of(c: &Resolved, k: Option<&Release>, inputs: &Inputs) -> Plan {
    plan(c, &nft::Snapshot::from_config(c), k, inputs, &BTreeSet::new())
}

fn supported() -> Release {
    Release {
        version: (6, 1, 190),
        name: "6.1.0-54-amd64".into(),
    }
}

/// FR-OFL-1, FR-OFL-2: the plan's devices are every eligible stack, its
/// ends the eligible interfaces; inactive reasons in their order.
#[test]
fn plan_lists_the_eligible_stacks() {
    let links = links();
    let ppp = [(
        "ppp0".to_owned(),
        PppIdentity::Pppoe {
            parent: "eth0".into(),
            source: ppp::Source::Pppd,
        },
    )]
    .into();
    let sessions: BTreeSet<String> = ["eth0".to_owned()].into();
    let inputs = Inputs {
        links: &links,
        ppp: &ppp,
        pppoe_devices: &sessions,
        bridge_vlans: &NO_TAGGED,
    };
    let c = cfg("");
    let k = supported();
    let p = plan_of(&c, Some(&k), &inputs);
    assert_eq!(p.inactive, None);
    let names: Vec<(&str, bool)> = p
        .interfaces
        .iter()
        .map(|i| (i.name.as_str(), matches!(i.eligibility, Eligibility::Eligible(_))))
        .collect();
    assert_eq!(
        names,
        [
            ("eth0", true),
            ("ppp0", true),
            ("bond0", false),
            ("br-lan", true),
            ("eth1.7", true)
        ]
    );
    let objects = p.objects.unwrap();
    let id = |name: &str| c.uplinks.iter().find(|u| u.name == name).unwrap().id;
    assert_eq!(
        objects.ends,
        [
            ("br-lan".to_owned(), End::Downlink),
            ("eth0".to_owned(), End::Uplink([id("a")].into())),
            ("eth1.7".to_owned(), End::Downlink),
            ("ppp0".to_owned(), End::Uplink([id("b")].into())),
        ]
        .into()
    );
    assert_eq!(
        objects.devices,
        ["br-lan", "eth0", "eth1", "eth1.7", "eth2", "ppp0", "tap0", "wlan0"]
            .into_iter()
            .map(String::from)
            .collect()
    );
    // Each listed device with its index, so that another device taking a
    // listed name changes the objects (FR-DISC-1, AS-82).
    assert_eq!(
        objects.incarnations,
        [
            ("br-lan", 10),
            ("eth0", 1),
            ("eth1", 2),
            ("eth1.7", 11),
            ("eth2", 3),
            ("ppp0", 30),
            ("tap0", 5),
            ("wlan0", 4)
        ]
        .into_iter()
        .map(|(n, i)| (n.to_owned(), i))
        .collect()
    );
    let mut taken = links.clone();
    let mut old = taken.remove(&1).unwrap();
    old.name = "eth9".into();
    taken.insert(1, old);
    taken.insert(50, link(50, "eth0", None));
    let inputs_taken = Inputs {
        links: &taken,
        ..inputs
    };
    let after = plan_of(&c, Some(&k), &inputs_taken).objects.unwrap();
    assert_eq!(after.devices, objects.devices, "the same names");
    assert_eq!(after.incarnations.get("eth0"), Some(&50), "another device");
    // Without a pair (a single eligible downlink) nothing is installed.
    let single = crate::config::resolved(
        "[[downlink]]\ninterface = \"br-lan\"\n[[uplink]]\nname = \"c\"\ninterface = \"bond0\"\n[uplink.ipv4]\n",
    );
    let p = plan_of(&single, Some(&k), &inputs);
    assert_eq!((p.inactive, p.objects), (None, None));
    // The inactive reasons, the configuration's first.
    let old = Release {
        version: (6, 1, 27),
        name: "6.1.0-9-amd64".into(),
    };
    let reason = |c: &Resolved, k: Option<&Release>| plan_of(c, k, &inputs).inactive.map(|i| i.code());
    assert_eq!(reason(&c, Some(&old)), Some("kernel"));
    assert_eq!(reason(&c, None), Some("kernel"), "no release read");
    assert_eq!(
        reason(&cfg("[routing]\nflow_offload = \"off\"\n"), Some(&old)),
        Some("off")
    );
    assert_eq!(
        reason(&cfg("[firewall]\nmode = \"external\"\n"), Some(&old)),
        Some("external_mode")
    );
    let host = crate::config::resolved("[[uplink]]\nname = \"a\"\ninterface = \"eth0\"\n[uplink.ipv4]\n");
    assert_eq!(reason(&host, Some(&old)), Some("host_mode"));
    let p = plan_of(&c, Some(&old), &inputs);
    assert!(
        p.objects.is_none() && p.interfaces.len() == 5,
        "eligibility shown while inactive"
    );
    // `offload = false` on a downlink.
    let off = crate::config::resolved(
        "[[downlink]]\ninterface = \"br-lan\"\noffload = false\n[[downlink]]\ninterface = \"eth1.7\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"eth0\"\n[uplink.ipv4]\n",
    );
    let p = plan_of(&off, Some(&k), &inputs);
    assert_eq!(p.interfaces[1].eligibility, Eligibility::NotEligible(Reason::Disabled));
    assert!(!p.objects.unwrap().ends.contains_key("br-lan"));
    // PLAT-6: on 7.0 the PPPoE line alone is not eligible, its stack's
    // other devices listed only for the interfaces that need them.
    let resolute = Release {
        version: (7, 0, 14),
        name: "7.0.0-38-generic".into(),
    };
    let p = plan_of(&c, Some(&resolute), &inputs);
    assert_eq!(p.inactive, None);
    assert_eq!(
        p.interfaces[1].eligibility,
        Eligibility::NotEligible(Reason::KernelPppoe(resolute.clone()))
    );
    let objects = p.objects.unwrap();
    assert!(!objects.ends.contains_key("ppp0") && objects.ends.contains_key("eth0"));
    assert!(!objects.devices.contains("ppp0"));
    let reason = Reason::KernelPppoe(resolute);
    assert_eq!(reason.code(), "kernel_pppoe");
    assert_eq!(
        reason.summary("ppp0"),
        "not accelerated: Linux 7.0.14 (7.0.0-38-generic) sends accelerated PPPoE packets without the provider's hardware address"
    );
    // The other reasons first: their remedies apply on any kernel.
    let unidentified = BTreeMap::from([("ppp0".to_owned(), PppIdentity::Unidentified)]);
    let p = plan_of(
        &c,
        Some(&Release {
            version: (7, 0, 14),
            name: String::new(),
        }),
        &Inputs {
            ppp: &unidentified,
            ..inputs
        },
    );
    assert_eq!(
        p.interfaces[1].eligibility,
        Eligibility::NotEligible(Reason::PppUnidentified)
    );
}

/// Fable PK11A-F17: the plan names interfaces as the generator's snapshot
/// does (an interface it does not name is absent); FR-OFL-7: a suspended
/// bridge stays eligible but leaves the objects with its stack.
#[test]
fn plan_follows_the_snapshot_names_and_suspended_bridges() {
    let links = links();
    let ppp = BTreeMap::new();
    let sessions = BTreeSet::new();
    let inputs = Inputs {
        links: &links,
        ppp: &ppp,
        pppoe_devices: &sessions,
        bridge_vlans: &NO_TAGGED,
    };
    let c = cfg("");
    let k = supported();
    let mut names = nft::Snapshot::from_config(&c);
    // The second downlink (eth1.7) now shows as eth1 (a renamed device the
    // snapshot follows); the first is not named at all.
    names.downlinks.insert(1, "eth1".into());
    names.downlinks.remove(&0);
    let p = plan(&c, &names, Some(&k), &inputs, &BTreeSet::new());
    let shown: Vec<(&str, &Eligibility)> = p.interfaces.iter().map(|i| (i.name.as_str(), &i.eligibility)).collect();
    assert_eq!(shown[3], ("br-lan", &Eligibility::NotEligible(Reason::Absent)));
    assert_eq!(shown[4], ("eth1", &Eligibility::Eligible(["eth1".to_owned()].into())));
    let objects = p.objects.unwrap();
    assert!(objects.ends.contains_key("eth1") && !objects.ends.contains_key("eth1.7"));
    let suspended: BTreeSet<String> = ["br-lan".to_owned()].into();
    let p = plan(&c, &nft::Snapshot::from_config(&c), Some(&k), &inputs, &suspended);
    assert!(matches!(p.interfaces[3].eligibility, Eligibility::Eligible(_)));
    let objects = p.objects.unwrap();
    assert!(!objects.ends.contains_key("br-lan"));
    assert!(!objects.devices.contains("tap0") && !objects.devices.contains("br-lan"));
}

/// FR-OFL-5's link trigger: operational state, master, MTU, address,
/// name and a bridge's VLAN settings retire; promiscuity and other
/// attributes do not.
#[test]
fn link_changes_that_retire() {
    let old = link(2, "eth0", None);
    let changed = |f: &dyn Fn(&mut ObservedLink)| {
        let mut l = old.clone();
        f(&mut l);
        link_retires(&old, &l)
    };
    assert!(changed(&|l| l.name = "wan0".into()));
    assert!(changed(&|l| l.mtu = Some(1400)));
    assert!(changed(&|l| l.stack.operstate = Some(2)));
    assert!(changed(&|l| l.stack.master = Some(9)));
    assert!(changed(&|l| l.stack.address = vec![2, 0, 0, 0, 0, 9]));
    assert!(changed(&|l| l.stack.vlan_filtering = Some(true)));
    assert!(changed(&|l| l.stack.vlan_protocol = Some(ETH_P_8021AD)));
    assert!(changed(&|l| l.stack.vlan_default_pvid = Some(10)));
    assert!(
        !changed(&|l| l.up = !l.up),
        "flags such as promiscuity are not compared"
    );
    assert!(!changed(&|_| {}));
}

/// Security review M2 of block 11a-3a: a device name nftables cannot list,
/// or more devices than a flowtable takes, make the interface not
/// eligible, never the whole table fail; a bridge whose VLAN filtering the
/// kernel does not report is eligible like any other (the setting no
/// longer matters, 11c).
#[test]
fn unlistable_stacks_are_not_eligible() {
    let mut links = links();
    for (index, name) in [(50, "br-odd"), (52, "br-none")] {
        let mut b = bridge(index, name);
        if name == "br-none" {
            b.stack.vlan_filtering = None;
        }
        links.insert(index, b);
    }
    links.insert(51, port(link(51, "odd\"0", None), 50));
    let big = 60;
    links.insert(big, bridge(big, "br-big"));
    for p in 0..255 {
        links.insert(1000 + p, port(link(1000 + p, &format!("vm{p}"), Some("tun")), big));
    }
    let (ppp, sessions) = (BTreeMap::new(), BTreeSet::new());
    let inputs = Inputs {
        links: &links,
        ppp: &ppp,
        pppoe_devices: &sessions,
        bridge_vlans: &NO_TAGGED,
    };
    assert_eq!(
        inputs.eligibility("br-odd", true, None),
        unsupported(below("odd\"0", Unsupported::Name))
    );
    assert_eq!(inputs.eligibility("br-none", true, None), eligible(&["br-none"]));
    // 256 devices: the bridge alone is beyond the flowtable's limit.
    let c = crate::config::resolved(
        "[[downlink]]\ninterface = \"br-big\"\n[[downlink]]\ninterface = \"br-lan\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"eth0\"\n[uplink.ipv4]\n",
    );
    let p = plan_of(&c, Some(&supported()), &inputs);
    assert_eq!(
        p.interfaces[1].eligibility,
        unsupported(Unsupported::TooManyDevices),
        "{:?}",
        p.interfaces[1]
    );
    let objects = p.objects.unwrap();
    assert!(objects.installable() && !objects.ends.contains_key("br-big"));
}

/// Night decision 22: read before 6.14 only; short below the 60 s margin.
#[test]
fn udp_timeouts_are_read_before_6_14_only() {
    let k = |v| {
        Some(Release {
            version: v,
            name: String::new(),
        })
    };
    let read = |name: &str| match name {
        "nf_conntrack_udp_timeout_stream" => Some(80),
        "nf_flowtable_udp_timeout" => Some(30),
        _ => None,
    };
    assert_eq!(super::udp_timeouts(k((6, 1, 190)).as_ref(), read), Some((80, 30)));
    assert_eq!(super::udp_timeouts(k((6, 14, 0)).as_ref(), read), None);
    assert_eq!(super::udp_timeouts(None, read), None);
    assert_eq!(super::udp_timeouts(k((6, 12, 1)).as_ref(), |_| None), None);
    assert!(super::udp_timeouts_short((80, 30)) && super::udp_timeouts_short((30, 30)));
    assert!(!super::udp_timeouts_short((90, 30)) && !super::udp_timeouts_short((120, 30)));
}

/// Codex PK11A-R37, R38: PPP findings go by name and index, so that a
/// device created again under the same name waits for its own read; a
/// failed read leaves the devices it read unidentified, not pending.
#[test]
fn ppp_findings_belong_to_one_device() {
    let mut rt = Runtime::new(None);
    let ppp0 = ("ppp0".to_owned(), 5);
    let configured: BTreeSet<PppDevice> = [ppp0.clone()].into();
    assert!(rt.read_pending(&configured), "before the first read");
    let read = Read {
        pppd: [(("ppp0".to_owned(), 4), Finding::Pppoe { device: "eth0".into() })].into(),
        sessions: Some(["eth0".to_owned()].into()),
        clock: pppd::Clock::default(),
        udp_timeouts: None,
        pfkey: false,
    };
    rt.take_read(read.clone());
    assert!(rt.read_pending(&configured), "the read was the earlier ppp0's");
    // Mythos L11: sessions that cannot be read (beyond the bound) keep the
    // last ones.
    rt.take_read(Read { sessions: None, ..read });
    assert_eq!(rt.pppoe_sessions, BTreeSet::from(["eth0".to_owned()]));
    rt.read_failed(configured.clone());
    assert!(!rt.read_pending(&configured));
    assert_eq!(rt.ppp_identities(&configured, None)["ppp0"], PppIdentity::Unidentified);
}

/// FR-OFL-9's sequence (owner, 2026-10-31): a replacement carrying the
/// objects retried once, then the same table without them, whose outcome
/// tells the kernel's refusal of the objects from the table's own failure;
/// a table failing without them keeps them out of its retries until one
/// applies (Fable PK11A-F41); another table's outcome attributes nothing
/// (Codex PK11A-R46); each kind of retirement has its own retry (Fable
/// PK11A-F37), which a table without the objects ends (Codex PK11A-R47);
/// a failed `Retire` keeps a pending withhold (Fable PK11A-F38).
#[test]
fn own_failures_follow_fr_ofl_9s_sequence() {
    let cfg = |extra: &str| {
        crate::config::resolved(&format!(
            "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n{extra}"
        ))
    };
    let table = |c: &Resolved| std::sync::Arc::new(nft::generate(c, &nft::Snapshot::from_config(c)));
    let a = table(&cfg(""));
    let b = table(&cfg("[[uplink]]\nname = \"b\"\ninterface = \"wanb\"\n[uplink.ipv4]\n"));
    assert!(!a.same_structure(&b));
    let seq = |retry, withhold, probe| Sequence {
        retry,
        withhold,
        suspend: false,
        probe,
    };
    // (replace, objects, retirement): the three kinds of application.
    const WITH: (bool, bool, bool) = (true, true, true);
    const WITHOUT: (bool, bool, bool) = (true, false, false);
    const RETIRE: (bool, bool, bool) = (false, false, true);
    let run = |rt: &mut Runtime, t: &std::sync::Arc<nft::Table>, (r, o, x): (bool, bool, bool), ok| {
        rt.sequence(rt.epoch, t, r, o, x, ok)
    };
    let refused_twice = |rt: &mut Runtime| {
        assert_eq!(run(rt, &a, WITH, false), seq(true, false, None));
        assert_eq!(run(rt, &a, WITH, false), seq(false, true, None));
        assert!(matches!(rt.withheld, Some(Withheld::Probe(_))));
    };

    // The objects refused.
    let mut rt = Runtime::new(None);
    refused_twice(&mut rt);
    assert_eq!(run(&mut rt, &a, WITHOUT, true), seq(false, false, Some(true)));
    assert!(rt.withheld.is_none());

    // The table refused: its retries go without the objects until one
    // applies, then the objects are offered again.
    let mut rt = Runtime::new(None);
    refused_twice(&mut rt);
    assert_eq!(run(&mut rt, &a, WITHOUT, false), seq(false, false, Some(false)));
    assert!(matches!(rt.withheld, Some(Withheld::TableFailed)));
    assert_eq!(run(&mut rt, &a, WITHOUT, false), Sequence::default());
    assert!(matches!(rt.withheld, Some(Withheld::TableFailed)));
    assert_eq!(run(&mut rt, &a, WITHOUT, true), Sequence::default());
    assert!(rt.withheld.is_none());

    // Another table without the objects (a reload meanwhile): nothing
    // attributed.
    let mut rt = Runtime::new(None);
    refused_twice(&mut rt);
    assert_eq!(run(&mut rt, &b, WITHOUT, true), Sequence::default());
    assert!(rt.withheld.is_none());

    // A `Retire` failing twice suspends.
    let mut rt = Runtime::new(None);
    assert_eq!(run(&mut rt, &a, RETIRE, false), seq(true, false, None));
    assert!(run(&mut rt, &a, RETIRE, false).suspend);

    // A failed `Retire`, then a replacement's first failure: retried too.
    let mut rt = Runtime::new(None);
    assert_eq!(run(&mut rt, &a, RETIRE, false), seq(true, false, None));
    assert_eq!(run(&mut rt, &a, WITH, false), seq(true, false, None));
    // A `Retire` whose second transaction failed is retried by a
    // replacement, which counts as the retirement's retry: its failure
    // suspends (Codex PK11B-T17).
    let mut rt = Runtime::new(None);
    assert_eq!(run(&mut rt, &a, RETIRE, false), seq(true, false, None));
    rt.retry_by_replacement = true;
    let s = run(&mut rt, &a, WITH, false);
    assert!(s.suspend && !s.retry && !s.withhold, "{s:?}");
    assert!(!rt.retry_by_replacement);
    // A suspension's replacement without the objects in between ends that
    // identity: a later replacement's first failure is retried as its own
    // (Codex PK11B-T24).
    let mut rt = Runtime::new(None);
    assert_eq!(run(&mut rt, &a, RETIRE, false), seq(true, false, None));
    rt.retry_by_replacement = true;
    assert_eq!(run(&mut rt, &a, WITHOUT, true), Sequence::default());
    assert!(!rt.retry_by_replacement);
    assert_eq!(run(&mut rt, &a, WITH, false), seq(true, false, None));
    // The first installation keeps the barrier where the flush is
    // conditional, an unknown kernel included (Codex PK11B-T23).
    let release = |v| Release {
        version: v,
        name: String::new(),
    };
    assert!(Runtime::new(None).unfenced);
    assert!(Runtime::new(Some(release((6, 1, 90)))).unfenced);
    assert!(!Runtime::new(Some(release((6, 1, 190)))).unfenced);
    // A table without the objects applied ends the retry.
    let mut rt = Runtime::new(None);
    assert_eq!(run(&mut rt, &a, RETIRE, false), seq(true, false, None));
    assert_eq!(run(&mut rt, &a, WITHOUT, true), Sequence::default());
    assert_eq!(run(&mut rt, &a, RETIRE, false), seq(true, false, None));

    // A failed `Retire` keeps the withhold.
    let mut rt = Runtime::new(None);
    refused_twice(&mut rt);
    run(&mut rt, &a, RETIRE, false);
    assert!(matches!(rt.withheld, Some(Withheld::Probe(_))));

    // A reload commits while a replacement is in flight: its failure leaves
    // the new configuration's sequence alone, whose first failure is
    // retried (Codex PK11A-R50).
    let mut rt = Runtime::new(None);
    let before = rt.epoch;
    rt.restart_sequence();
    assert_eq!(rt.sequence(before, &a, true, true, true, false), Sequence::default());
    assert_eq!(rt.retry, None);
    assert_eq!(run(&mut rt, &b, WITH, false), seq(true, false, None));
    // Nor does a `Retire` of the earlier epoch suspend (PK11A-R51).
    let mut rt = Runtime::new(None);
    let before = rt.epoch;
    rt.restart_sequence();
    assert_eq!(rt.sequence(before, &a, false, false, true, false), Sequence::default());
}

/// FR-OFL-3, PLAT-6 (owner 2026-11-03): a VLAN-filtering bridge with a
/// port that sends the bridge's own VLAN (its PVID) tagged is not eligible
/// before 6.19, whose flowtable leaves that tag out; from 6.19 it is. A
/// port that sends the bridge's VLAN untagged and trunks others tagged
/// (Proxmox VE) holds nothing back; with the bridge's PVID unknown any
/// tagged VLAN does. A bridge without VLAN filtering ignores its ports'
/// VLANs.
#[test]
fn a_tagged_port_holds_a_vlan_filtering_bridge_back_before_6_19() {
    let mut links = links();
    links.insert(70, port(link(70, "eth9", None), 17));
    let vlans = |pvid: Option<u16>, tagged: &[(u16, u16)]| BridgeVlans {
        pvid,
        tagged: tagged.to_vec(),
    };
    let trunk = vlans(Some(1), &[(2, 4094)]);
    let mut bridge_vlans = BTreeMap::from([
        (17, vlans(Some(1), &[])),
        (70, trunk.clone()),
        (3, vlans(None, &[(1, 1)])),
    ]);
    let (ppp, sessions) = (BTreeMap::new(), BTreeSet::new());
    let release = |v| Release {
        version: v,
        name: String::new(),
    };
    let old = release((6, 12, 113));
    let check =
        |bridge_vlans: &BTreeMap<u32, BridgeVlans>, links: &BTreeMap<u32, ObservedLink>, name: &str, k: &Release| {
            Inputs {
                links,
                ppp: &ppp,
                pppoe_devices: &sessions,
                bridge_vlans,
            }
            .eligibility(name, true, Some(k))
        };
    // Proxmox's trunk: the bridge's VLAN 1 untagged.
    assert_eq!(
        check(&bridge_vlans, &links, "br-vf", &old),
        eligible(&["br-vf", "eth9"])
    );
    // The bridge's own VLAN tagged on the port.
    bridge_vlans.insert(70, vlans(Some(10), &[(1, 1), (20, 30)]));
    let reason = Reason::KernelTaggedVlan {
        kernel: old.clone(),
        port: "eth9".into(),
        vlan: Some(1),
    };
    assert_eq!(
        check(&bridge_vlans, &links, "br-vf", &old),
        Eligibility::NotEligible(reason.clone())
    );
    assert_eq!(
        check(&bridge_vlans, &links, "br-vf", &release((6, 19, 0))),
        eligible(&["br-vf", "eth9"])
    );
    assert_eq!(reason.code(), "kernel_tagged_vlan");
    assert_eq!(
        reason.summary("br-vf"),
        "not accelerated: eth9 sends VLAN 1, this bridge's own, tagged, and Linux 6.12.113 sends accelerated packets there without the tag"
    );
    assert!(
        reason
            .detail()
            .is_some_and(|d| d.starts_with("Update the kernel to 6.19 or later"))
    );
    // The bridge's PVID unknown: any tagged VLAN holds it back.
    bridge_vlans.remove(&17);
    bridge_vlans.insert(70, trunk);
    assert_eq!(
        check(&bridge_vlans, &links, "br-vf", &old),
        Eligibility::NotEligible(Reason::KernelTaggedVlan {
            kernel: old.clone(),
            port: "eth9".into(),
            vlan: None
        })
    );
    // No VLAN filtering: index 3, a port of br-lan, sends VLAN 1 tagged.
    assert_eq!(
        check(&bridge_vlans, &links, "br-lan", &old),
        eligible(&["br-lan", "eth2", "wlan0", "tap0"])
    );
    links.get_mut(&17).unwrap().stack.vlan_filtering = Some(false);
    assert_eq!(
        check(&bridge_vlans, &links, "br-vf", &old),
        eligible(&["br-vf", "eth9"])
    );
}
