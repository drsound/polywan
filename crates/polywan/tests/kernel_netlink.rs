//! Netlink layer against the running kernel. These tests change rules and
//! routes, so they refuse to run in the initial network namespace: run them
//! as root under `unshare -n`, for example
//! `sudo unshare -n cargo test -p polywan --test kernel_netlink -- --ignored`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};

use netlink_packet_route::RouteNetlinkMessage;
use polywan::config;
use polywan::model::{Family, PathKey, UplinkId};
use polywan::netlink::msg::{self, ObservedAddress, ObservedLink, ObservedRoute, ObservedRule};
use polywan::netlink::{Client, EEXIST, Mutation};
use polywan::plan::{self, Input, PathInput, ReadyPath};
use polywan::select;

mod common;
use common::{notice, private_netns, sh, unshared_sleeper};

/// The validated and resolved configuration (ids in configuration order).
fn resolved(text: &str) -> config::Resolved {
    config::resolve(std::sync::Arc::new(config::parse(text).unwrap()), &[]).unwrap()
}

fn ip(args: &str) {
    let ok = Command::new("ip")
        .args(args.split_whitespace())
        .status()
        .expect("ip")
        .success();
    assert!(ok, "ip {args}");
}

/// Two dummy uplinks with IPv4 and IPv6 addresses.
fn topology() -> (u32, u32) {
    ip("link set lo up");
    for (n, v4, v6) in [
        ("d1", "192.0.2.2/24", "2001:db8:1::2/64"),
        ("d2", "198.51.100.2/24", "2001:db8:2::2/64"),
    ] {
        let _ = Command::new("ip")
            .args(["link", "del", n])
            .stderr(Stdio::null())
            .status();
        ip(&format!("link add {n} type dummy"));
        ip(&format!("addr add {v4} dev {n}"));
        ip(&format!("addr add {v6} dev {n} nodad"));
        ip(&format!("link set {n} up"));
    }
    (ifindex("d1"), ifindex("d2"))
}

fn ifindex(name: &str) -> u32 {
    // /sys/class/net shows the namespace sysfs was mounted in, not ours.
    let out = Command::new("ip")
        .args(["-o", "link", "show", name])
        .output()
        .expect("ip");
    let text = String::from_utf8_lossy(&out.stdout);
    text.split(':')
        .next()
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or_else(|| panic!("no interface {name}"))
}

const CONFIG: &str = r#"[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "d1"
priority = 1
weight = 3
[uplink.ipv4]
[uplink.ipv6]
nat = "masquerade"
[[uplink]]
name = "b"
interface = "d2"
priority = 1
[uplink.ipv4]
[uplink.ipv6]
nat = "masquerade"
[[strategy]]
name = "b-first"
tiers = [["b"], ["a"]]
[[policy]]
name = "smtp"
protocol = "tcp"
destination_port = 25
uplink = "a"
fallback = "block"
[[policy]]
name = "voip"
protocol = "udp"
strategy = "b-first"
"#;

async fn rules(c: &Client, f: Family) -> Vec<ObservedRule> {
    let d = c.dump(msg::rule_dump(f).into()).await.unwrap();
    d.routing()
        .filter_map(|m| match m {
            RouteNetlinkMessage::NewRule(r) => ObservedRule::parse(r),
            _ => None,
        })
        .collect()
}

async fn routes(c: &Client, f: Family, table: u32) -> Vec<ObservedRoute> {
    let d = c.dump(msg::route_dump(f, Some(table)).into()).await.unwrap();
    d.routing()
        .filter_map(|m| match m {
            RouteNetlinkMessage::NewRoute(r) => ObservedRoute::parse(r),
            _ => None,
        })
        .filter(|r| r.table == table)
        .collect()
}

/// `ip rule show` of PolyWAN's range, whitespace collapsed, without the
/// protocol.
/// The links of a dump, by index.
async fn links(c: &Client) -> std::collections::BTreeMap<u32, ObservedLink> {
    c.dump(msg::link_dump().into())
        .await
        .unwrap()
        .routing()
        .filter_map(|m| match m {
            RouteNetlinkMessage::NewLink(l) => ObservedLink::parse(l),
            _ => None,
        })
        .map(|l| (l.index, l))
        .collect()
}

fn ip_rules(f: Family) -> BTreeSet<String> {
    let flag = if f == Family::V4 { "-4" } else { "-6" };
    let out = Command::new("ip").args([flag, "rule", "show"]).output().expect("ip");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| {
            l.split(':')
                .next()
                .and_then(|p| p.parse::<u32>().ok())
                .is_some_and(|p| (1000..=1699).contains(&p))
        })
        .map(|l| {
            let mut words = l.split_whitespace();
            let mut kept = Vec::new();
            while let Some(w) = words.next() {
                if w == "proto" {
                    words.next();
                } else {
                    kept.push(w);
                }
            }
            kept.join(" ")
        })
        .collect()
}

fn path(ifindex: u32, gw: IpAddr, src: IpAddr) -> PathInput {
    PathInput {
        ready: Some(ReadyPath {
            ifindex,
            gateway: Some(gw),
            onlink: false,
            source: src,
        }),
        local_addresses: [src].into(),
        healthy: true,
        drained: false,
    }
}

/// The complete layout H of `CONFIG` with every path ready and healthy, and
/// every producer of later packages filled: a derived overlay, a
/// portal-login window, VPN default copies, the transition guard.
fn full_input(cfg: &config::Resolved, d1: u32, d2: u32) -> Input {
    let id = |n| UplinkId::new(n).unwrap();
    let mut input = Input {
        interfaces: Input::configured_interfaces(cfg),
        ..Input::default()
    };
    let ll: IpAddr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into();
    for (n, ifindex, gw4, src4, src6) in [
        (1, d1, [192, 0, 2, 1], [192, 0, 2, 2], "2001:db8:1::2"),
        (2, d2, [198, 51, 100, 1], [198, 51, 100, 2], "2001:db8:2::2"),
    ] {
        input.paths.insert(
            PathKey {
                uplink: id(n),
                family: Family::V4,
            },
            path(ifindex, IpAddr::from(gw4), IpAddr::from(src4)),
        );
        input.paths.insert(
            PathKey {
                uplink: id(n),
                family: Family::V6,
            },
            path(ifindex, ll, src6.parse().unwrap()),
        );
    }
    for f in Family::ALL {
        input.active.insert(f, [id(1), id(2)].into());
        for (n, s) in select::selections(cfg, &input.paths, f) {
            input.selected.insert((n, f), s.members);
        }
    }
    input.overlays = vec![plan::OverlayInput {
        waits: false,
        id: id(3),
        derived: Some(plan::Derivation {
            transport: (0xca6c, 0x00ff_ffff),
            table: 51820,
        }),
    }];
    input.portal = Some(id(1));
    let tun = plan::NextHop {
        ifindex: d2,
        gateway: None,
        onlink: false,
        weight: 1,
    };
    input.vpn_default.insert(
        Family::V4,
        vec![
            (Some("0.0.0.0/1".parse().unwrap()), tun),
            (Some("128.0.0.0/1".parse().unwrap()), tun),
        ],
    );
    input
}

#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn planned_layout_is_installed_dumped_and_removed() {
    private_netns();
    let (d1, d2) = topology();
    let cfg = resolved(CONFIG);
    let input = full_input(&cfg, d1, d2);
    let mut desired = plan::plan(&cfg, &input);
    // The transition guard, which the State adds while local policy rules
    // change (FR-REC-3).
    for f in Family::ALL {
        desired.rules.insert(plan::Layout::of(&cfg).transition_guard(f));
    }
    // Local policies: their rules,
    // a user's with every what selector, a group's, and users' `to` a whole
    // family (planned without a destination selector).
    let layout = plan::Layout::of(&cfg);
    let n = |v| polywan::model::Number::new(v).unwrap();
    for (index, family, who, destination) in [
        (0, Family::V4, config::LocalWho::Uid(1000), Some("198.51.100.0/24")),
        (1, Family::V6, config::LocalWho::Group(n(1)), None),
        (2, Family::V4, config::LocalWho::Uid(1001), Some("0.0.0.0/0")),
        (3, Family::V6, config::LocalWho::Uid(1001), Some("::/0")),
    ] {
        let p = config::ResolvedLocalPolicy {
            name: format!("local {index}"),
            index,
            family,
            managed: true,
            who,
            destination: destination.map(|d| d.parse().unwrap()),
            protocol: destination.map(|_| config::Protocol::Udp),
            destination_port: destination.map(|_| (1194, 1194)),
            selection: n(1),
            terminal: index == 1,
        };
        desired.rules.extend(layout.local_policy_rules(&p));
    }
    let proto = cfg.routing.route_protocol;
    let c = Client::new().unwrap();

    for r in desired.routes.values() {
        c.mutate(
            RouteNetlinkMessage::NewRoute(msg::route_message(r, proto)),
            Mutation::Replace,
        )
        .await
        .unwrap();
    }
    for r in &desired.rules {
        c.mutate(
            RouteNetlinkMessage::NewRule(msg::rule_message(r, proto)),
            Mutation::Create,
        )
        .await
        .unwrap_or_else(|e| panic!("{r}: {e}"));
    }

    for f in Family::ALL {
        // Every planned rule is found exactly once, in PolyWAN's
        // vocabulary; nothing else carries our protocol.
        let dumped = rules(&c, f).await;
        let planned: Vec<_> = desired.rules.iter().filter(|r| r.family == f).collect();
        for r in &planned {
            assert_eq!(
                dumped.iter().filter(|o| o.is(r, proto)).count(),
                1,
                "{r}: {:?}",
                dumped
                    .iter()
                    .filter(|o| o.priority == r.priority)
                    .map(|o| (&o.shape, &o.message))
                    .collect::<Vec<_>>()
            );
        }
        let ours: Vec<_> = dumped.iter().filter(|o| o.protocol == proto).collect();
        assert_eq!(ours.len(), planned.len());
        assert!(ours.iter().all(|o| o.shape.is_some()), "{ours:?}");
        // The kernel's rules (local, main, default) are not ours.
        assert!(dumped.iter().any(|o| o.priority == 0 && o.protocol != proto));
        // iproute2 prints what FR-ROUTE-3 writes (plan::Rule's text).
        let text: BTreeSet<String> = planned
            .iter()
            .map(|r| r.to_string().split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(ip_rules(f), text, "{f}");
    }

    // Duplicates are refused (NLM_F_EXCL) without an extended ack message.
    let any = desired.rules.iter().next().unwrap();
    let e = c
        .mutate(
            RouteNetlinkMessage::NewRule(msg::rule_message(any, proto)),
            Mutation::Create,
        )
        .await
        .unwrap_err();
    assert_eq!(e.errno, EEXIST);

    // Routes compare equal to the plan, including the weighted multipath
    // and the VPN default's split copies.
    for ((f, t, dst), r) in &desired.routes {
        let got = routes(&c, *f, *t).await;
        let got: Vec<_> = got.iter().filter(|o| o.prefix() == *dst).collect();
        assert_eq!(got.len(), 1, "table {t} {dst:?}");
        assert_eq!(got[0].as_planned().as_ref(), Some(r), "table {t}");
    }

    // A gateway off the interface's subnet carries an extended ack (PLAT-1).
    let mut bad = desired.routes[&(Family::V4, 1001, None)].clone();
    bad.nexthops[0].gateway = Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)));
    let e = c
        .mutate(
            RouteNetlinkMessage::NewRoute(msg::route_message(&bad, proto)),
            Mutation::Replace,
        )
        .await
        .unwrap_err();
    assert!(e.extack.is_some(), "{e}");

    // Deletion by key, then by rule message.
    for key in desired.routes.keys() {
        c.mutate(
            RouteNetlinkMessage::DelRoute(msg::route_delete_key(*key, proto)),
            Mutation::Delete,
        )
        .await
        .unwrap();
        assert!(!routes(&c, key.0, key.1).await.iter().any(|o| o.prefix() == key.2));
    }
    for r in &desired.rules {
        c.mutate(
            RouteNetlinkMessage::DelRule(msg::rule_message(r, proto)),
            Mutation::Delete,
        )
        .await
        .unwrap();
    }
    for f in Family::ALL {
        assert_eq!(rules(&c, f).await.iter().filter(|o| o.protocol == proto).count(), 0);
    }
}

/// FR-ROUTE-5 (PK5-D4): the kernel keeps the members of a multipath route
/// in the order written, for both families, through replacements to fewer
/// members and back, in two tables with the same members.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn multipath_members_keep_the_written_order() {
    private_netns();
    let (d1, d2) = topology();
    let c = Client::new().unwrap();
    let ll: IpAddr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into();
    for f in Family::ALL {
        let gw = |n: u8| match f {
            Family::V4 => IpAddr::from([
                if n == 1 { 192 } else { 198 },
                if n == 1 { 0 } else { 51 },
                if n == 1 { 2 } else { 100 },
                1,
            ]),
            Family::V6 => ll,
        };
        let hop = |ifindex, n, weight| plan::NextHop {
            ifindex,
            gateway: Some(gw(n)),
            onlink: false,
            weight,
        };
        // Written in decreasing ifindex order, so that a kernel sorting by
        // interface would be seen.
        let both = vec![hop(d2, 2, 1), hop(d1, 1, 3)];
        for table in [1000, 1065] {
            let route = |nexthops: Vec<plan::NextHop>| plan::Route {
                family: f,
                table,
                destination: None,
                source: None,
                nexthops,
            };
            for step in [
                both.clone(),
                vec![hop(d1, 1, 1)],
                both.clone(),
                vec![hop(d2, 2, 1)],
                both.clone(),
            ] {
                let r = route(step);
                c.mutate(
                    RouteNetlinkMessage::NewRoute(msg::route_message(&r, 249)),
                    Mutation::Replace,
                )
                .await
                .unwrap();
                let got = routes(&c, f, table).await;
                assert_eq!(got.len(), 1, "{f} table {table}");
                assert_eq!(got[0].as_planned().as_ref(), Some(&r), "{f} table {table}");
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn ipv6_multipath_with_link_local_gateways() {
    private_netns();
    let (d1, d2) = topology();
    let c = Client::new().unwrap();
    let ll: IpAddr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into();
    let hop = |ifindex, weight| plan::NextHop {
        ifindex,
        gateway: Some(ll),
        onlink: false,
        weight,
    };
    let r = plan::Route {
        family: Family::V6,
        table: 1000,
        destination: None,
        source: None,
        nexthops: vec![hop(d1, 10), hop(d2, 3)],
    };
    c.mutate(
        RouteNetlinkMessage::NewRoute(msg::route_message(&r, 249)),
        Mutation::Replace,
    )
    .await
    .unwrap();
    let got = routes(&c, Family::V6, 1000).await;
    assert_eq!(got.len(), 1, "one message with RTA_MULTIPATH");
    assert_eq!(got[0].as_planned().as_ref(), Some(&r));
    c.mutate(
        RouteNetlinkMessage::DelRoute(msg::route_delete_key((Family::V6, 1000, None), 249)),
        Mutation::Delete,
    )
    .await
    .unwrap();
    assert!(routes(&c, Family::V6, 1000).await.is_empty());
}

#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn links_and_addresses_are_parsed() {
    private_netns();
    let (d1, _) = topology();
    let c = Client::new().unwrap();
    let links = links(&c).await;
    let l = links.values().find(|l| l.name == "d1").unwrap();
    assert_eq!(l.index, d1);
    assert!(l.up && !l.point_to_point);
    let mut seen = BTreeSet::new();
    for f in Family::ALL {
        for m in c.dump(msg::address_dump(f).into()).await.unwrap().routing() {
            if let RouteNetlinkMessage::NewAddress(a) = m {
                let a = ObservedAddress::parse(a).unwrap();
                if a.index == d1 && a.global() {
                    assert!(!a.tentative(), "nodad");
                    seen.insert(a.address.to_string());
                }
            }
        }
    }
    assert_eq!(seen, ["192.0.2.2", "2001:db8:1::2"].map(String::from).into());
}

/// FR-OFL-3 (design note 11 D3) on the kernel's own link dump: the
/// attributes the offload's eligibility reads, and its verdicts for the
/// device kinds a namespace can hold (a physical card is a veth here).
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn offload_eligibility_reads_the_kernels_links() {
    use polywan::offload::eligible::{Eligibility, Inputs, Reason, Unsupported};
    private_netns();
    sh(
        "ip link add ofa0 type veth peer name ofa1 && ip link add ofb0 type veth peer name ofb1 \
        && ip link add ofbr type bridge && ip link set ofb0 master ofbr \
        && ip tuntap add oftap mode tap && ip link set oftap master ofbr \
        && ip tuntap add oftun mode tun && ip link add ofdm type dummy \
        && ip link add link ofa0 name ofv7 type vlan id 7 \
        && ip link add link ofa1 name ofq8 type vlan proto 802.1ad id 8 \
        && ip link add ofvf type bridge vlan_filtering 1 vlan_protocol 802.1ad vlan_default_pvid 10 \
        && ip link add ofp0 type veth peer name ofp1 && ip link set ofp0 master ofvf \
        && bridge vlan add vid 20 dev ofp0 \
        && ip link add ofr0 type veth peer name ofr1 && ip link set ofr0 master ofvf \
        && bridge vlan add vid 10 dev ofr0 \
        && ip link add ofvt type bridge vlan_filtering 1 \
        && ip link add ofs0 type veth peer name ofs1 && ip link set ofs0 master ofvt \
        && bridge vlan add vid 2-4094 dev ofs0 \
        && for d in ofa0 ofa1 ofb0 ofb1 ofbr oftap ofv7; do ip link set $d up; done",
    );
    // A VLAN whose lower device stays in another namespace (PK11A-R1, F15).
    let mut far = unshared_sleeper();
    sh(&format!(
        "ip link add ofc0 type veth peer name ofc1 netns {pid} \
         && nsenter -t {pid} -n sh -c 'ip link add link ofc1 name ofvfar type vlan id 9 && ip link set ofvfar netns {me}'",
        pid = far.id(),
        me = std::process::id()
    ));
    let links = links(&Client::new().unwrap()).await;
    let by = |n: &str| links.values().find(|l| l.name == n).unwrap();
    assert_eq!(by("ofv7").stack.link, Some(by("ofa0").index));
    assert_eq!(by("ofa0").stack.link, Some(by("ofa1").index), "a veth's peer");
    assert_eq!(by("ofb0").stack.master, Some(by("ofbr").index));
    assert_eq!(by("ofbr").stack.vlan_filtering, Some(false));
    let vf = &by("ofvf").stack;
    assert_eq!(
        (vf.vlan_filtering, vf.vlan_protocol, vf.vlan_default_pvid),
        (Some(true), Some(0x88a8), Some(10)),
        "what the link trigger compares"
    );
    assert_eq!(by("ofa0").stack.address.len(), 6);
    assert!(by("ofa0").stack.operstate.is_some());
    assert!(by("oftap").stack.ether && !by("oftun").stack.ether);
    // The bridge family's dump: ofvf's own VLAN (PVID) is 10, which ofp0
    // sends untagged beside VLAN 20 tagged, and ofr0 tagged; ofs0 trunks 2
    // to 4094 tagged beside ofvt's VLAN 1 untagged (Proxmox VE); ofb0, a
    // port of a bridge without VLAN filtering, only its default VLAN
    // untagged.
    let mut system = polywan::system::System::default();
    for m in Client::new()
        .unwrap()
        .dump(msg::bridge_vlan_dump().into())
        .await
        .unwrap()
        .routing()
    {
        system.apply(&Default::default(), m);
    }
    let v = |n: &str| system.bridge_vlans.get(&by(n).index).cloned().unwrap_or_default();
    assert_eq!(v("ofvf").pvid, Some(10), "{:?}", system.bridge_vlans);
    assert!(
        v("ofp0").sends_tagged(20) && !v("ofp0").sends_tagged(10),
        "{:?}",
        v("ofp0")
    );
    assert!(v("ofr0").sends_tagged(10), "{:?}", v("ofr0"));
    assert!(
        v("ofs0").sends_tagged(4094) && !v("ofs0").sends_tagged(1),
        "{:?}",
        v("ofs0")
    );
    assert!(
        v("ofb0").tagged.is_empty() && v("ofb0").pvid == Some(1),
        "{:?}",
        v("ofb0")
    );
    let (ppp, sessions) = (Default::default(), Default::default());
    let inputs = Inputs {
        links: &links,
        ppp: &ppp,
        pppoe_devices: &sessions,
        bridge_vlans: &system.bridge_vlans,
    };
    let set = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect();
    let no = |u| Eligibility::NotEligible(Reason::Unsupported(u));
    assert_eq!(
        inputs.eligibility("ofa0", true, None),
        Eligibility::Eligible(set(&["ofa0"]))
    );
    assert_eq!(
        inputs.eligibility("ofbr", true, None),
        Eligibility::Eligible(set(&["ofbr", "ofb0", "oftap"]))
    );
    assert_eq!(
        inputs.eligibility("ofv7", true, None),
        Eligibility::Eligible(set(&["ofv7", "ofa0"]))
    );
    assert_eq!(
        inputs.eligibility("ofq8", true, None),
        no(Unsupported::VlanProtocol(0x88a8))
    );
    assert_eq!(
        inputs.eligibility("ofvf", true, None),
        Eligibility::Eligible(set(&["ofvf", "ofp0", "ofr0"])),
        "a VLAN-filtering bridge too (11c)"
    );
    // The port that sends its own VLAN tagged holds it back before 6.19,
    // not from 6.19; a trunk port does not (PLAT-6).
    let release = |v| polywan::offload::kernel::Release {
        version: v,
        name: String::new(),
    };
    assert_eq!(
        inputs.eligibility("ofvf", true, Some(&release((6, 12, 113)))),
        Eligibility::NotEligible(Reason::KernelTaggedVlan {
            kernel: release((6, 12, 113)),
            port: "ofr0".into(),
            vlan: Some(10)
        })
    );
    assert_eq!(
        inputs.eligibility("ofvf", true, Some(&release((6, 19, 0)))),
        Eligibility::Eligible(set(&["ofvf", "ofp0", "ofr0"]))
    );
    assert_eq!(
        inputs.eligibility("ofvt", true, Some(&release((6, 12, 113)))),
        Eligibility::Eligible(set(&["ofvt", "ofs0"])),
        "Proxmox VE's trunk"
    );
    assert_eq!(
        inputs.eligibility("ofbr", true, Some(&release((6, 12, 113)))),
        Eligibility::Eligible(set(&["ofbr", "ofb0", "oftap"])),
        "no VLAN filtering: its ports' VLANs do not matter"
    );
    assert_eq!(
        inputs.eligibility("oftap", true, None),
        no(Unsupported::Port("ofbr".into()))
    );
    assert_eq!(
        inputs.eligibility("oftun", true, None),
        no(Unsupported::Kind("tun".into()))
    );
    assert_eq!(
        inputs.eligibility("ofdm", true, None),
        no(Unsupported::Kind("dummy".into()))
    );
    assert!(by("ofvfar").stack.link_elsewhere && !by("ofv7").stack.link_elsewhere);
    assert_eq!(
        inputs.eligibility("ofvfar", true, None),
        no(Unsupported::below("its lower device", Unsupported::OtherNamespace))
    );
    let _ = far.kill();
    let _ = far.wait();
}

/// Nexthop object messages, which PolyWAN parses itself (FR-DISC-3, IMPL-2):
/// a dump and the notifications of creation, replacement and deletion of
/// single objects and groups, and the routes that use them.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn nexthop_objects_are_dumped_and_notified() {
    use polywan::netlink::{Message, Notification, Subscription, groups};
    private_netns();
    let (d1, d2) = topology();
    let mut sub = Subscription::new(&groups::ALL, 1 << 20).unwrap();
    ip("nexthop add id 10 via fe80::1 dev d1");
    ip("nexthop add id 11 via fe80::2 dev d2 onlink");
    ip("nexthop add id 20 group 10/11");
    ip("nexthop add id 30 via 192.0.2.1 dev d1");
    ip("-6 route add default nhid 10 metric 512");
    let c = Client::new().unwrap();
    let dump = c.dump(Message::GetNexthops).await.unwrap();
    let objects: Vec<_> = dump
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::NewNexthop(n) => Some(n.clone()),
            _ => None,
        })
        .collect();
    let by_id = |id: u32| {
        objects
            .iter()
            .find(|n| n.id == id)
            .unwrap_or_else(|| panic!("{id} in {objects:?}"))
    };
    let ll1: IpAddr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into();
    assert_eq!((by_id(10).ifindex, by_id(10).gateway), (Some(d1), Some(ll1)));
    assert!(by_id(11).onlink && by_id(11).ifindex == Some(d2));
    assert_eq!(by_id(20).group, vec![10, 11]);
    assert_eq!(by_id(30).gateway, Some(Ipv4Addr::new(192, 0, 2, 1).into()));
    // The route that uses object 10 carries its id and its resolved hop.
    let r = routes(&c, Family::V6, 254).await;
    let def = r.iter().find(|r| r.is_default()).expect("default route");
    assert_eq!(def.nexthop_id, Some(10));
    // Notifications: replacement of the gateway, then deletion.
    ip("nexthop replace id 10 via fe80::9 dev d1");
    ip("nexthop del id 10");
    let mut seen = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, sub.next()).await {
        if let Notification::Message { message, .. } = n {
            match message {
                Message::NewNexthop(m) if m.id == 10 => seen.push(format!("new {:?}", m.gateway)),
                Message::DelNexthop(m) if m.id == 10 => seen.push("del".into()),
                _ => {}
            }
        }
    }
    let ll9: IpAddr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9).into();
    assert!(seen.contains(&format!("new {:?}", Some(ll1))), "{seen:?}");
    assert!(seen.contains(&format!("new {:?}", Some(ll9))), "{seen:?}");
    assert_eq!(seen.last().map(String::as_str), Some("del"), "{seen:?}");
    ip("nexthop flush");
}

/// Design note 7 D2's observation fence: once a mutation is acknowledged,
/// its notification is already queued on the subscribed socket, and so is
/// that of a deletion made after the acknowledgement: draining the socket
/// before handing the completion on shows both, in order. The drain stops
/// at its marker: a change made after it waits for the next one (PK7-D14).
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn the_fence_sees_a_mutation_and_a_later_deletion() {
    use polywan::netlink::{Notification, Subscription, groups, nftables};
    private_netns();
    topology();
    let mut sub = Subscription::new(&groups::ALL, 1 << 20).unwrap();
    let c = Client::new().unwrap();
    let layout = plan::Layout::of(&resolved(CONFIG));
    let rule = layout
        .static_rules(Family::V4)
        .into_iter()
        .find(|r| r.priority % 1000 == 699)
        .unwrap();
    for round in 0..50 {
        c.mutate(
            RouteNetlinkMessage::NewRule(msg::rule_message(&rule, 249)),
            Mutation::Create,
        )
        .await
        .unwrap();
        // A third party's deletion right after the acknowledgement.
        ip(&format!("rule del pref {} protocol 249", rule.priority));
        sub.mark().unwrap();
        ip(&format!("rule add pref {} protocol 249 table 7", rule.priority));
        let kinds = |all: Vec<Notification>| -> Vec<&'static str> {
            all.into_iter()
                .filter_map(|n| match n {
                    Notification::Message {
                        message: polywan::netlink::Message::Route(RouteNetlinkMessage::NewRule(_)),
                        port,
                        ..
                    } => Some(if port == c.port() { "new" } else { "late" }),
                    Notification::Message {
                        message: polywan::netlink::Message::Route(RouteNetlinkMessage::DelRule(_)),
                        ..
                    } => Some("del"),
                    _ => None,
                })
                .collect()
        };
        let (all, done) = sub.drain(usize::MAX).unwrap();
        assert!(done);
        assert_eq!(kinds(all), ["new", "del"], "round {round}");
        assert_eq!(kinds(sub.drain(usize::MAX).unwrap().0), ["late"], "round {round}");
        ip(&format!("rule del pref {} protocol 249", rule.priority));
        let _ = sub.drain(usize::MAX).unwrap();
    }
    // nf_tables: a transaction of `nft` is attributed to its process.
    let mut nft = nftables::Subscription::new(1 << 20).unwrap();
    let child = Command::new("nft")
        .args(["add", "table", "inet", "fence_test"])
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(child.wait_with_output().unwrap().status.success());
    // The drain stops at its marker, before a later transaction.
    nft.mark().unwrap();
    assert!(
        Command::new("nft")
            .args(["add", "table", "inet", "fence_late"])
            .status()
            .unwrap()
            .success()
    );
    let (mut events, done) = nft.drain(usize::MAX).unwrap();
    assert!(done);
    assert_eq!(events.len(), 1, "{events:?}");
    let e = events.remove(0);
    let late = tokio::time::timeout(std::time::Duration::from_secs(2), nft.next())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(&late, nftables::Event::Transaction { tables, .. } if tables[0].name == "fence_late"),
        "{late:?}"
    );
    let nftables::Event::Transaction {
        port,
        pid: committed,
        tables,
    } = e
    else {
        panic!("{e:?}")
    };
    assert_eq!(committed, pid, "the committing process");
    assert_eq!(port, pid, "the port id from the process id");
    assert_eq!(
        tables,
        [nftables::Table {
            family: nftables::INET,
            name: "fence_test".into()
        }]
    );
    for t in ["fence_test", "fence_late"] {
        let _ = Command::new("nft").args(["delete", "table", "inet", t]).status();
    }
}

/// PK7-D28: with routing notifications queued, a token sent after a
/// pending retirement is acknowledged only once the retirement is
/// forwarded: a pending retirement holds back the State's applications, so
/// the heartbeat must not report progress past it (IMPL-12).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root in a private network namespace"]
async fn a_token_waits_for_a_pending_retirement() {
    use polywan::heartbeat::Token;
    use polywan::inbox::Item;
    use polywan::netlink::{Subscription, groups, nftables};
    use polywan::observer::task::{Observed, Observer, Request, run};
    use tokio::sync::mpsc;
    private_netns();
    topology();
    let (requests, requests_rx) = mpsc::channel(16);
    // A State inbox of one item, not read yet: the Observer stays busy
    // forwarding the burst while the retirement and the token arrive.
    let (state, mut inbox) = mpsc::channel(1);
    let (retire, retired) = mpsc::unbounded_channel();
    let (_advertise, advertisements) = mpsc::channel(1);
    let o = Observer {
        routes: Subscription::new(&groups::ALL, 16 << 20).unwrap(),
        nftables: nftables::Subscription::new(1 << 20).unwrap(),
        advertisements,
        dumper: Client::new().unwrap(),
        retired,
    };
    tokio::spawn(run(o, requests_rx, state));
    let text: String = (0..4000u32)
        .map(|i| format!("route add {}/32 dev lo table 5000\n", Ipv4Addr::from(0x0a63_0000 + i)))
        .collect();
    let mut c = Command::new("ip");
    c.args(["-batch", "-"]).stdin(Stdio::piped());
    let mut child = c.spawn().unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    assert!(child.wait().unwrap().success());
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    retire.send((4242, true)).unwrap();
    let (ack, mut acked) = mpsc::unbounded_channel();
    requests.send(Request::Token(Token::new(7, 0, ack))).await.unwrap();
    let retirement = |i: &Item| matches!(i, Item::Observed(Observed::Retired(4242, true)));
    let mut seen = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        tokio::select! {
            biased;
            e = acked.recv() => {
                assert_eq!(e.map(|a| (a.epoch, a.acked)), Some((7, true)));
                break;
            }
            Some(i) = inbox.recv() => seen.push(retirement(&i)),
            () = tokio::time::sleep_until(deadline) => panic!("the token was never acknowledged"),
        }
    }
    // What the Observer had sent when it acknowledged the token.
    for _ in 0..inbox.len() {
        if let Ok(i) = inbox.try_recv() {
            seen.push(retirement(&i));
        }
    }
    assert!(
        seen.contains(&true),
        "the retirement before the token's acknowledgement"
    );
    ip("route flush table 5000");
}

/// PK7-R2: a stream of routing notifications does not hold back an nftables
/// transaction queued behind it (FR-KS-8's repair must not wait for the
/// routing churn to end): it is forwarded after the next routing item, not
/// after all of them.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root in a private network namespace"]
async fn nftables_events_are_not_starved_by_routing_notifications() {
    use polywan::inbox::Item;
    use polywan::netlink::{Subscription, groups, nftables};
    use polywan::observer::task::{Observed, Observer, run};
    use tokio::sync::mpsc;
    private_netns();
    topology();
    let (_requests, requests_rx) = mpsc::channel(16);
    // A State inbox of one item, not read yet: the routing burst stays
    // queued on the socket while the transaction arrives behind it.
    let (state, mut inbox) = mpsc::channel(1);
    let (_retire, retired) = mpsc::unbounded_channel();
    let (_advertise, advertisements) = mpsc::channel(1);
    let o = Observer {
        routes: Subscription::new(&groups::ALL, 16 << 20).unwrap(),
        nftables: nftables::Subscription::new(1 << 20).unwrap(),
        advertisements,
        dumper: Client::new().unwrap(),
        retired,
    };
    tokio::spawn(run(o, requests_rx, state));
    let text: String = (0..16000u32)
        .map(|i| format!("route add {}/32 dev lo table 5001\n", Ipv4Addr::from(0x0a64_0000 + i)))
        .collect();
    let mut c = Command::new("ip");
    c.args(["-batch", "-"]).stdin(Stdio::piped());
    let mut child = c.spawn().unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(
        Command::new("nft")
            .args(["add", "table", "inet", "starve_test"])
            .status()
            .unwrap()
            .success()
    );
    // Items in order: routing items until the transaction, then the rest.
    let mut before = 0;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let i = tokio::time::timeout_at(deadline, inbox.recv())
            .await
            .expect("the transaction was never forwarded")
            .unwrap();
        match i {
            Item::Observed(Observed::Nftables(_)) => break,
            Item::Observed(Observed::Notifications(_)) => before += 1,
            _ => {}
        }
    }
    let mut after = 0;
    while let Ok(Some(i)) = tokio::time::timeout(std::time::Duration::from_millis(500), inbox.recv()).await {
        if matches!(i, Item::Observed(Observed::Notifications(_))) {
            after += 1;
        }
    }
    assert!(
        after > 0 && before <= 5,
        "the transaction came after {before} routing items, {after} after it"
    );
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", "starve_test"])
        .status();
    ip("route flush table 5001");
}

/// Design note 9 D3: a WireGuard device read through PolyWAN's own generic
/// netlink messages, its mark and port from the first part and its peers
/// merged across the parts of a dump too large for one message (each peer
/// with many allowed addresses); another device's index is no WireGuard
/// device; the header-only read stops after the first part.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn wireguard_devices_are_read_in_parts() {
    use polywan::netlink::wireguard::{ReadError, Reader};
    private_netns();
    let (d1, _) = topology();
    let _ = Command::new("ip")
        .args(["link", "del", "wgt"])
        .stderr(Stdio::null())
        .status();
    ip("link add wgt type wireguard");
    let dir = std::env::temp_dir().join(format!("polywan-wg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = |n: usize| {
        let private = Command::new("wg").arg("genkey").output().expect("wg genkey").stdout;
        let mut c = Command::new("wg")
            .arg("pubkey")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("wg pubkey");
        use std::io::Write;
        c.stdin.take().unwrap().write_all(&private).unwrap();
        let public = String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap();
        let p = dir.join(format!("k{n}"));
        std::fs::write(&p, &private).unwrap();
        (p, public.trim().to_owned())
    };
    let (own, _) = key(0);
    let mut conf = format!("[Interface]\nPrivateKey = {}\nListenPort = 51820\nFwMark = 0xca6c\n", {
        std::fs::read_to_string(&own).unwrap().trim().to_owned()
    });
    const PEERS: usize = 40;
    for n in 1..=PEERS {
        let (_, public) = key(n);
        // 64 allowed /32s each: several peers per message, some split.
        let ips: Vec<String> = (0..64).map(|i| format!("10.{n}.{i}.1/32")).collect();
        conf += &format!("[Peer]\nPublicKey = {public}\nAllowedIPs = {}\n", ips.join(", "));
        if n % 2 == 0 {
            conf += &format!("Endpoint = 192.0.2.{n}:51820\n");
        }
    }
    let file = dir.join("wgt.conf");
    std::fs::write(&file, conf).unwrap();
    // A copy of wg: Ubuntu confines /usr/bin/wg by its path (AppArmor) to
    // configurations under /etc/wireguard.
    sh(&format!(
        "cp \"$(command -v wg)\" {d}/wg && {d}/wg setconf wgt {}",
        file.display(),
        d = dir.display()
    ));
    let wg = ifindex("wgt");
    let mut r = Reader::new().unwrap();
    let dev = r.read(wg, true).await.unwrap();
    assert_eq!((dev.header.fwmark, dev.header.listen_port), (0xca6c, 51820));
    let peers = dev.peers.unwrap();
    assert_eq!(peers.len(), PEERS, "every peer once, continuations merged");
    assert_eq!(peers.iter().filter(|p| p.endpoint.is_some()).count(), PEERS / 2);
    assert!(peers.iter().all(|p| p.last_handshake.is_none()));
    let header = r.read(wg, false).await.unwrap();
    assert_eq!((header.header, header.peers), (dev.header, None));
    // The socket stays usable after a header-only read.
    assert_eq!(r.read(wg, true).await.unwrap().peers.unwrap().len(), PEERS);
    assert_eq!(r.read(d1, false).await, Err(ReadError::Absent));
    sh("wg set wgt fwmark 0");
    assert_eq!(r.read(wg, false).await.unwrap().header.fwmark, 0);
    ip("link del wgt");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The kernel's socket tables (design note 9 D9): the mark filter keeps
/// the sockets with a bit outside the field, in both families and both
/// protocols, and reports each one's mark and inode.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn marked_sockets_are_read_through_the_kernels_filter() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    private_netns();
    ip("link set lo up");
    let inode = |fd: i32| u32::try_from(std::fs::metadata(format!("/proc/self/fd/{fd}")).unwrap().ino()).unwrap();
    let mark = |fd: &dyn std::os::fd::AsFd, m: u32| {
        nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::Mark, &m).unwrap();
    };
    let outside = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    mark(&outside, 0x1);
    let inside = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    mark(&inside, 0x0100_0000);
    let unmarked = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let tcp6 = std::net::TcpListener::bind("[::1]:0").unwrap();
    mark(&tcp6, 0x0102_0000);
    let read = polywan::netlink::sockdiag::marked(0x00ff_ffff).await.unwrap();
    let found = &read.sockets;
    let by_inode = |fd: i32| found.iter().find(|s| s.inode == inode(fd));
    // Without udp_diag (Raspberry Pi OS) the UDP part is skipped, and the
    // read must say that it could not list UDP sockets.
    if read.unreadable.contains(&polywan::netlink::sockdiag::Protocol::Udp) {
        notice("no udp_diag on this kernel: the UDP part skipped");
        assert!(by_inode(outside.as_raw_fd()).is_none());
    } else {
        let s = by_inode(outside.as_raw_fd()).expect("the socket marked outside the field");
        assert_eq!(s.mark, 0x1);
        assert_eq!(s.local, outside.local_addr().unwrap());
        assert_eq!(s.protocol, polywan::netlink::sockdiag::Protocol::Udp);
    }
    let t = by_inode(tcp6.as_raw_fd()).expect("the IPv6 listener with a bit outside");
    assert_eq!(t.mark, 0x0102_0000);
    assert_eq!(t.local, tcp6.local_addr().unwrap());
    assert!(by_inode(inside.as_raw_fd()).is_none(), "inside the field only");
    assert!(by_inode(unmarked.as_raw_fd()).is_none(), "unmarked");
}

/// FR-OFL-7, owners O7 and O10: the traffic-control reading of a device,
/// from the kernel's dumps, finds every classifier by mark or conntrack
/// fields on the way out, a shared egress block's included, and none on
/// the ingress side; CAKE's `fwmark` once the qdisc carries it.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn traffic_control_classifiers_by_mark_are_read() {
    use polywan::netlink::tc::{self, Verdict};
    private_netns();
    let read = |index: u32| {
        tc::read(
            index,
            tokio::time::Instant::now() + std::time::Duration::from_secs(2),
            polywan::groups::tcx::Gate::Query,
        )
    };
    ip("link add tcd0 type dummy");
    let t = |args: &str| sh(&format!("tc {args}"));
    t("qdisc add dev tcd0 root handle 1: htb default 10");
    t("class add dev tcd0 parent 1: classid 1:10 htb rate 10mbit");
    t("qdisc add dev tcd0 parent 1:10 handle 10: fq_codel");
    t("filter add dev tcd0 parent 1: protocol ip prio 1 handle 5 fw classid 1:10");
    t("filter add dev tcd0 parent 1:10 protocol ip prio 2 u32 match mark 0x1 0xff flowid 1:10");
    t("filter add dev tcd0 parent 10: protocol all prio 3 handle 1 flow hash keys mark divisor 1024");
    t("filter add dev tcd0 parent 10: protocol all prio 8 handle 2 flow hash keys nfct-src divisor 1024");
    t("filter add dev tcd0 parent 1: protocol ip prio 7 u32 match ip dst 192.0.2.0/24 flowid 1:10");
    t("qdisc add dev tcd0 clsact");
    t("filter add dev tcd0 ingress protocol ip prio 4 handle 6 fw action pass");
    t("filter add dev tcd0 egress protocol ip prio 5 basic match 'meta(nf_mark eq 3)' action pass");
    t("filter add dev tcd0 egress protocol ip prio 6 matchall action pass");
    // Not /sys/class/net: sysfs shows the namespace it was mounted in.
    let index = nix::net::if_::if_nametoindex("tcd0").unwrap();
    let got = read(index).await.unwrap();
    let objects: Vec<&str> = got.iter().map(|c| c.object.as_str()).collect();
    assert_eq!(
        objects,
        [
            "filter basic, parent egress, priority 5",
            "filter flow, parent 10:, priority 3",
            "filter flow, parent 10:, priority 8",
            "filter fw, parent 1:, priority 1",
            "filter u32, parent 1:10, priority 2",
        ],
        "{got:?}"
    );
    assert!(got.iter().all(|c| c.verdict == Verdict::Mark));
    // A shared egress block: its filters come with the block's index
    // (Codex PK11B-T56).
    ip("link add tcd1 type dummy");
    t("qdisc add dev tcd1 egress_block 7 clsact");
    t("filter add block 7 protocol ip prio 9 handle 3 fw action pass");
    let shared = nix::net::if_::if_nametoindex("tcd1").unwrap();
    let got = read(shared).await.unwrap();
    let objects: Vec<&str> = got.iter().map(|c| c.object.as_str()).collect();
    assert_eq!(objects, ["filter fw, block 7, priority 9"], "{got:?}");
    ip("link del tcd1");
    t("qdisc del dev tcd0 root");
    t("qdisc add dev tcd0 root handle 2: cake bandwidth 10mbit");
    assert!(
        read(index)
            .await
            .unwrap()
            .iter()
            .all(|c| !c.object.starts_with("qdisc"))
    );
    t("qdisc del dev tcd0 root");
    t("qdisc add dev tcd0 root handle 2: cake bandwidth 10mbit fwmark 0xf0");
    let got = read(index).await.unwrap();
    assert!(
        got.iter()
            .any(|c| c.object == "qdisc cake 2:" && c.what == "fwmark 0xf0"),
        "{got:?}"
    );
    // CAKE's nat with per-host isolation (owner 2026-11-02), cleared by
    // `nonat`; with per-flow isolation nothing.
    t("qdisc del dev tcd0 root");
    t("qdisc add dev tcd0 root handle 3: cake bandwidth 10mbit dual-srchost nat");
    let got = read(index).await.unwrap();
    assert!(
        got.iter().any(|c| c.object == "qdisc cake 3:" && c.what == "nat"),
        "{got:?}"
    );
    // The clsact filters above stay: only the qdisc's verdicts change.
    let qdiscs = |got: Vec<tc::Classifier>| got.into_iter().filter(|c| c.object.starts_with("qdisc")).count();
    t("qdisc change dev tcd0 root cake nonat");
    assert_eq!(qdiscs(read(index).await.unwrap()), 0);
    t("qdisc change dev tcd0 root cake nat flows");
    assert_eq!(qdiscs(read(index).await.unwrap()), 0);
    ip("link del tcd0");
}

#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn a_table_the_kernel_does_not_hold_reads_as_empty() {
    private_netns();
    let c = Client::new().unwrap();
    // Never used in either family: the kernel ends the dump with ENOENT.
    let t = 4242;
    for f in Family::ALL {
        let e = c.dump(msg::route_dump(f, Some(t)).into()).await.unwrap_err();
        assert_eq!(
            e.errno,
            polywan::netlink::ENOENT,
            "{f:?}: the dump's end carries the kernel's error"
        );
    }
    let tables: Vec<_> = Family::ALL
        .into_iter()
        .map(|f| polywan::observer::Reread {
            table: (f, t),
            known: Vec::new(),
        })
        .collect();
    let read = polywan::observer::reread(&c, &polywan::system::Scope::default(), &tables)
        .await
        .unwrap();
    assert!(
        read.iter().all(|(_, m)| m.is_empty()),
        "a re-read finds it empty: {read:?}"
    );
}
