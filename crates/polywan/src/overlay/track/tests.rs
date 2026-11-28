//! The tracker: coalesced reads, the refusal's grace, the default-route
//! history, the kill switch's waiting states, `overlay_changed`.

use std::time::{Duration, Instant, SystemTime};

use super::*;
use crate::netlink::msg::{ObservedHop, ObservedLink, ObservedRoute};
use crate::netlink::wireguard::{Header, Peer};

const WG: u32 = 9;

fn cfg(kill_switch: bool) -> Resolved {
    let ks = if kill_switch {
        "overlay_kill_switch = true\n"
    } else {
        ""
    };
    crate::config::resolved(&format!(
        "[routing]\n{ks}[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n[[overlay]]\ninterface = \"wg0\"\n"
    ))
}

fn system(default: bool) -> System {
    let mut s = System::default();
    s.links.insert(
        WG,
        ObservedLink {
            index: WG,
            name: "wg0".into(),
            up: true,
            lower_up: true,
            point_to_point: true,
            kind: Some("wireguard".into()),
            ppp: false,
            mtu: Some(1420),
            stack: Default::default(),
            permanent_address: None,
        },
    );
    let route = |dst: Option<(std::net::IpAddr, u8)>| ObservedRoute {
        family: Family::V4,
        table: 51820,
        protocol: 3,
        metric: 0,
        destination: dst,
        kind: netlink_packet_route::route::RouteType::Unicast,
        source: None,
        source_prefix: None,
        tos: 0,
        nexthops: vec![ObservedHop {
            ifindex: WG,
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
    };
    let scope = crate::system::Scope::default();
    s.insert_route(&scope, route(Some(("10.9.0.0".parse().unwrap(), 24))));
    if default {
        s.insert_route(&scope, route(None));
    }
    s
}

/// The read numbered `seq` of wg0.
fn job(seq: u64) -> Job {
    Job {
        seq,
        interface: "wg0".into(),
        ifindex: WG,
        incarnation: 0,
        peers: true,
    }
}

fn device(fwmark: u32, peers: Option<Vec<Peer>>) -> wireguard::Device {
    wireguard::Device {
        header: Header {
            fwmark,
            listen_port: 51820,
        },
        peers,
    }
}

#[test]
fn reads_are_coalesced_and_follow_their_completion() {
    let c = cfg(false);
    let s = system(true);
    let mut t = Tracker::default();
    t.derive(&c, &s);
    let now = Instant::now();
    let mut n = 0;
    let mut seq = || {
        n += 1;
        n
    };
    let jobs = t.jobs(now, &mut seq);
    assert_eq!(jobs.len(), 1, "a device not read yet is read");
    assert!(jobs[0].peers, "the peers too, in either mode (FR-ROUTE-7)");
    t.touched("wg0");
    assert!(t.jobs(now, &mut seq).is_empty(), "one in flight");
    // A complete read (no peers yet).
    assert!(t.completed(&job(1), Ok(device(0xca6c, Some(vec![]))), now));
    let again = t.jobs(now, &mut seq);
    assert_eq!(again.len(), 1, "the read asked for meanwhile follows");
    assert!(!t.completed(&job(99), Ok(device(1, None)), now), "a stale completion");
    assert!(!t.completed(&job(again[0].seq), Ok(device(0xca6c, Some(vec![]))), now));
    t.derive(&c, &s);
    assert!(t.current[0].outcome.derived().is_some());
    // A failed read keeps the settings the incarnation's last read gave,
    // makes the peers unknown (a pass is due: the wait for an endpoint
    // ends), and retries after a second.
    t.touched("wg0");
    let j = t.jobs(now, &mut seq);
    assert!(t.completed(&job(j[0].seq), Err(ReadError::TimedOut), now));
    assert!(t.jobs(now, &mut seq).is_empty());
    assert_eq!(t.next_wake(), Some(now + Duration::from_secs(1)));
    assert_eq!(t.jobs(now + Duration::from_secs(1), &mut seq).len(), 1);
}

#[test]
fn only_the_finding_waits_for_the_grace() {
    let c = cfg(false);
    let s = system(true);
    let mut t = Tracker::default();
    t.derive(&c, &s);
    let now = Instant::now();
    let j = t.jobs(now, || 1);
    t.completed(&job(j[0].seq), Ok(device(0, None)), now);
    t.derive(&c, &s);
    assert!(t.inputs()[0].derived.is_none(), "the refusal withdraws at once");
    let (events, changed) = t.observe(&c, now, &BTreeSet::new(), &BTreeMap::new());
    assert!(!changed && t.findings.is_empty());
    assert_eq!(
        (
            t.published("wg0").unwrap().derivation,
            t.published("wg0").unwrap().finding
        ),
        ("not_derived", None)
    );
    assert_eq!(events.len(), 1);
    assert_eq!(t.next_wake(), Some(now + GRACE));
    let (events, changed) = t.observe(&c, now + GRACE, &BTreeSet::new(), &BTreeMap::new());
    assert!(changed);
    assert_eq!(t.findings[0].code(), Code::OverlayNotDerived);
    let p = t.published("wg0").unwrap();
    assert_eq!((p.derivation, p.reason), ("not_derived", Some("zero_mark")));
    assert_eq!(
        events[0].findings.len(),
        1,
        "the finding's change rides on overlay_changed"
    );
    // The overlay removed (a reload) while its finding is active: its end
    // rides on overlay_changed, `new` absent (PK17-1).
    let without = crate::config::resolved(
        "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n",
    );
    t.derive(&without, &s);
    let (events, changed) = t.observe(&without, now + GRACE, &BTreeSet::new(), &BTreeMap::new());
    assert!(changed && t.findings.is_empty());
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(matches!(events[0].body, EventBody::OverlayChanged { new: None, .. }));
    assert_eq!(
        (events[0].findings[0].code, events[0].findings[0].new),
        (Code::OverlayNotDerived, None)
    );
    assert!(
        t.observe(&without, now + GRACE, &BTreeSet::new(), &BTreeMap::new())
            .0
            .is_empty()
    );
}

#[test]
fn the_default_route_is_present_withdrawn_or_never_present() {
    let c = cfg(false);
    let mut t = Tracker::new(
        [(
            "wg0".to_owned(),
            (
                WG,
                Device::Read(Header {
                    fwmark: 0xca6c,
                    listen_port: 1,
                }),
            ),
        )]
        .into(),
    );
    let now = Instant::now();
    t.derive(&c, &system(false));
    t.observe(&c, now, &BTreeSet::new(), &BTreeMap::new());
    assert_eq!(
        t.published("wg0").unwrap().families["ipv4"].default_route,
        "never_present"
    );
    t.derive(&c, &system(true));
    t.observe(&c, now, &BTreeSet::new(), &BTreeMap::new());
    let f = &t.published("wg0").unwrap().families["ipv4"];
    assert_eq!((f.coverage, f.default_route), ("whole_family", "present"));
    t.derive(&c, &system(false));
    let (events, _) = t.observe(&c, now, &BTreeSet::new(), &BTreeMap::new());
    assert_eq!(t.published("wg0").unwrap().families["ipv4"].default_route, "withdrawn");
    assert_eq!(events.len(), 1);
    let (events, _) = t.observe(&c, now, &BTreeSet::new(), &BTreeMap::new());
    assert!(events.is_empty(), "nothing changed");
}

#[test]
fn under_the_kill_switch_an_overlay_waits_for_its_transport_then_its_tunnel() {
    let c = cfg(true);
    let s = system(true);
    let mut t = Tracker::default();
    let now = Instant::now();
    t.derive(&c, &s);
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_derivation"));
    let j = t.jobs(now, || 1);
    assert!(j[0].peers, "the peers are read under the kill switch");
    // With an endpoint: a device without one waits for it first.
    let peer = |handshake: Option<SystemTime>, rx: u64| Peer {
        key: test_key(),
        endpoint: Some("192.0.2.9:51820".parse().unwrap()),
        last_handshake: handshake,
        rx_bytes: rx,
        tx_bytes: 0,
    };
    t.completed(&job(1), Ok(device(0xca6c, Some(vec![peer(None, 0)]))), now);
    t.derive(&c, &s);
    t.observe(&c, now, &BTreeSet::new(), &BTreeMap::new());
    assert_eq!(
        t.waiting(&c, "wg0"),
        Some("waiting_for_derivation"),
        "its element not applied yet"
    );
    t.observe(&c, now, &t.transports(), &BTreeMap::new());
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_tunnel"));
    // Polled every 5 s while it waits.
    assert_eq!(t.next_wake(), Some(now + TUNNEL_POLL));
    let j = t.jobs(now + TUNNEL_POLL, || 2);
    assert_eq!(j.len(), 1);
    t.completed(&job(2), Ok(device(0xca6c, Some(vec![peer(None, 0)]))), now);
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_tunnel"));
    t.observe(&c, now, &t.transports(), &BTreeMap::new());
    let j = t.jobs(now + TUNNEL_POLL * 2, || 3);
    let later = SystemTime::now() + Duration::from_secs(1);
    t.completed(
        &job(j[0].seq),
        Ok(device(0xca6c, Some(vec![peer(Some(later), 92)]))),
        now,
    );
    assert_eq!(t.waiting(&c, "wg0"), None, "a handshake after the authorisation");
}

/// A peer key for the tests.
fn test_key() -> wireguard::PeerKey {
    wireguard::PeerKey::for_tests(7)
}

#[test]
fn a_device_unread_at_startup_is_read_without_a_notification() {
    // PK9-R1: startup's read failed, or found no device yet.
    let c = cfg(false);
    let s = system(true);
    for d in [Device::Unreadable, Device::Unread] {
        let mut t = Tracker::new([("wg0".to_owned(), (WG, d))].into());
        t.derive(&c, &s);
        let now = Instant::now();
        let j = t.jobs(now, || 1);
        assert_eq!(j.len(), 1, "{d:?}: read at once");
        // Absent again: retried after a second, not in every pass.
        t.completed(&j[0], Err(ReadError::Absent), now);
        t.derive(&c, &s);
        assert!(t.jobs(now, || 2).is_empty());
        assert_eq!(t.jobs(now + Duration::from_secs(1), || 3).len(), 1);
    }
}

#[test]
fn a_new_incarnation_drops_the_old_read_and_its_completion() {
    // PK9-R3: the link deleted and created again with the same index.
    let c = cfg(false);
    let s = system(true);
    let mut t = Tracker::new(
        [(
            "wg0".to_owned(),
            (
                WG,
                Device::Read(Header {
                    fwmark: 0xca6c,
                    listen_port: 1,
                }),
            ),
        )]
        .into(),
    );
    t.derive(&c, &s);
    assert!(t.current[0].outcome.derived().is_some());
    t.touch_all();
    let now = Instant::now();
    let old = t.jobs(now, || 1);
    t.new_incarnation(WG);
    t.derive(&c, &s);
    assert_eq!(t.current[0].outcome, Outcome::Waiting, "the old header is gone");
    assert!(
        !t.completed(&old[0], Ok(device(0xca6c, None)), now),
        "the late completion is dropped"
    );
    let new = t.jobs(now, || 2);
    assert_eq!(new[0].incarnation, 1);
    assert!(t.completed(&new[0], Ok(device(0xca6c, None)), now));
}

#[test]
fn a_recreated_device_is_read_at_once_not_after_the_old_ones_retry() {
    // as64: the link deleted, then created again with another index; a
    // read dispatched before the next derivation went to the old index,
    // failed, and held the new device's first read for a second.
    let c = cfg(false);
    let s = system(true);
    let header = Device::Read(Header {
        fwmark: 0xca6c,
        listen_port: 1,
    });
    let mut t = Tracker::new([("wg0".to_owned(), (WG, header))].into());
    t.derive(&c, &s);
    t.new_incarnation(WG);
    let now = Instant::now();
    assert!(t.jobs(now, || 1).is_empty(), "no read of the deleted index");
    let mut s2 = system(true);
    let mut link = s2.links.remove(&WG).unwrap();
    link.index = WG + 1;
    s2.links.insert(WG + 1, link);
    t.derive(&c, &s2);
    let j = t.jobs(now, || 2);
    assert_eq!(j.len(), 1, "the new device is read at once");
    assert_eq!((j[0].ifindex, j[0].incarnation), (WG + 1, 1));
}

#[test]
fn traffic_is_a_growth_on_one_peer_and_authorisation_follows_the_element() {
    let c = cfg(true);
    let s = system(true);
    let mut t = Tracker::new(
        [(
            "wg0".to_owned(),
            (
                WG,
                Device::Read(Header {
                    fwmark: 0xca6c,
                    listen_port: 1,
                }),
            ),
        )]
        .into(),
    );
    let now = Instant::now();
    t.derive(&c, &s);
    let applied = t.transports();
    t.observe(&c, now, &applied, &BTreeMap::new());
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_tunnel"));
    let peer = |key: u8, rx: u64| Peer {
        key: wireguard::PeerKey::for_tests(key),
        endpoint: None,
        last_handshake: None,
        rx_bytes: rx,
        tx_bytes: 0,
    };
    let mut seq = 0;
    let mut read = |t: &mut Tracker, peers: Vec<Peer>| {
        seq += 1;
        t.touch_all();
        let j = t.jobs(now, || seq);
        t.completed(&j[0], Ok(device(0xca6c, Some(peers))), now);
    };
    // A peer with a large counter goes; the other's traffic stays below
    // the old total (PK9-R6).
    read(&mut t, vec![peer(1, 1_000_000), peer(2, 10)]);
    read(&mut t, vec![peer(2, 10)]);
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_tunnel"));
    read(&mut t, vec![peer(2, 500)]);
    assert_eq!(t.waiting(&c, "wg0"), None, "peer 2 received traffic");
    // The element lost (a missing table): the evidence starts again
    // (PK9-R7).
    t.observe(&c, now, &BTreeSet::new(), &BTreeMap::new());
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_derivation"));
    t.observe(&c, now, &applied, &BTreeMap::new());
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_tunnel"));
}

#[test]
fn a_failing_device_touched_by_notifications_keeps_its_backoff() {
    // PK9-F35.
    let c = cfg(false);
    let s = system(true);
    let mut t = Tracker::default();
    t.derive(&c, &s);
    let now = Instant::now();
    let j = t.jobs(now, || 1);
    t.completed(&j[0], Err(ReadError::TimedOut), now);
    t.touch_all();
    assert!(t.jobs(now, || 2).is_empty(), "the hint waits for the retry");
    assert_eq!(t.jobs(now + Duration::from_secs(1), || 3).len(), 1);
}

#[test]
fn a_tunnel_poll_waits_for_a_failures_retry() {
    // PK9-R8: a waiting tunnel's 5 s poll never reads before the backoff.
    let c = cfg(true);
    let s = system(true);
    let mut t = Tracker::new(
        [(
            "wg0".to_owned(),
            (
                WG,
                Device::Read(Header {
                    fwmark: 0xca6c,
                    listen_port: 1,
                }),
            ),
        )]
        .into(),
    );
    let now = Instant::now();
    t.derive(&c, &s);
    let applied = t.transports();
    t.observe(&c, now, &applied, &BTreeMap::new());
    // Failures until the backoff exceeds the poll's 5 s.
    let mut at = now;
    for n in 1..=4 {
        let j = t.jobs(at + TUNNEL_POLL, || n);
        t.completed(&j[0], Err(ReadError::TimedOut), at + TUNNEL_POLL);
        at += TUNNEL_POLL;
    }
    t.observe(&c, at, &applied, &BTreeMap::new());
    let wake = t.next_wake().unwrap();
    assert!(wake > at + TUNNEL_POLL, "the retry's time, not the poll's");
    assert!(t.jobs(at + TUNNEL_POLL, || 9).is_empty());
    assert_eq!(t.jobs(wake, || 10).len(), 1);
}

#[test]
fn an_undeclared_wireguard_device_is_read_for_its_mark_only() {
    // FR-ROUTE-10's `wireguard_mark_in_field` (design note 9 D8).
    let c = cfg(false);
    let mut s = system(true);
    let other = ObservedLink {
        index: 12,
        name: "wg7".into(),
        ..s.links[&WG].clone()
    };
    s.links.insert(12, other);
    let mut t = Tracker::default();
    t.derive(&c, &s);
    let now = Instant::now();
    let jobs = t.jobs(now, || 7);
    let undeclared = jobs.iter().find(|j| j.interface == "wg7").expect("read");
    assert!(!undeclared.peers, "the first part only, even under the kill switch");
    assert!(t.completed(undeclared, Ok(device(0x0100_0000, None)), now));
    assert_eq!(
        t.devices.get("wg7").copied(),
        Some((
            12,
            Device::Read(Header {
                fwmark: 0x0100_0000,
                listen_port: 51820
            })
        ))
    );
    // A full reconciliation reads it again; a deleted link forgets it.
    t.touch_all();
    assert!(t.jobs(now, || 8).iter().any(|j| j.interface == "wg7"));
    t.new_incarnation(12);
    assert!(!t.devices.contains_key("wg7"));
    s.links.remove(&12);
    t.derive(&c, &s);
    assert!(!t.devices.contains_key("wg7"));
}

#[test]
fn fr_ks_13_initiations_without_a_handshake_for_30_s() {
    let c = cfg(true);
    let s = system(true);
    let mut t = Tracker::new(
        [(
            "wg0".to_owned(),
            (
                WG,
                Device::Read(Header {
                    fwmark: 0xca6c,
                    listen_port: 1,
                }),
            ),
        )]
        .into(),
    );
    let start = Instant::now();
    t.derive(&c, &s);
    let applied = t.transports();
    t.observe(&c, start, &applied, &BTreeMap::new());
    let peer = |tx: u64, handshake: Option<SystemTime>| Peer {
        key: test_key(),
        endpoint: None,
        last_handshake: handshake,
        rx_bytes: 0,
        tx_bytes: tx,
    };
    let mut seq = 0;
    let mut read = |t: &mut Tracker, at: Instant, p: Peer| {
        seq += 1;
        t.touch_all();
        let j = t.jobs(at, || seq);
        t.completed(&j[0], Ok(device(0xca6c, Some(vec![p]))), at);
    };
    let names = |v: Vec<NotConnecting>| v.into_iter().map(|n| n.interface).collect::<Vec<_>>();
    // The first read is a baseline; sending without a handshake starts it.
    read(&mut t, start, peer(148, None));
    read(&mut t, start, peer(296, None));
    assert!(t.not_connecting(start + Duration::from_secs(29)).is_empty());
    assert_eq!(names(t.not_connecting(start + NOT_CONNECTING)), ["wg0"]);
    // Nothing new at one read: a read between two initiations, still
    // failing.
    read(&mut t, start, peer(296, None));
    assert_eq!(names(t.not_connecting(start + NOT_CONNECTING)), ["wg0"]);
    // Nothing sent for longer than QUIET: not failing.
    for (since, last) in t.tunnels.get_mut("wg0").unwrap().failing.values_mut() {
        *last = start - QUIET - Duration::from_secs(1);
        *since = *last;
    }
    read(&mut t, start, peer(296, None));
    assert!(t.not_connecting(start + NOT_CONNECTING).is_empty());
    // A handshake older than 180 s while initiations leave: failing again.
    let old = SystemTime::now() - Duration::from_secs(200);
    read(&mut t, start, peer(444, Some(old)));
    assert_eq!(names(t.not_connecting(start + NOT_CONNECTING)), ["wg0"]);
    // A fresh handshake ends it.
    read(&mut t, start, peer(592, Some(SystemTime::now())));
    assert!(t.not_connecting(start + NOT_CONNECTING * 2).is_empty());
    // Per peer (PK9-R16): a healthy peer does not hide a failing one.
    let healthy = |tx: u64| Peer {
        key: wireguard::PeerKey::for_tests(9),
        endpoint: Some("192.0.2.9:51820".parse().unwrap()),
        last_handshake: Some(SystemTime::now()),
        rx_bytes: 0,
        tx_bytes: tx,
    };
    let mut both = |t: &mut Tracker, tx: u64| {
        seq += 1;
        t.touch_all();
        let j = t.jobs(start, || seq);
        t.completed(
            &j[0],
            Ok(device(
                0xca6c,
                Some(vec![
                    Peer {
                        endpoint: Some("192.0.2.1:51820".parse().unwrap()),
                        ..peer(tx, None)
                    },
                    healthy(tx),
                ]),
            )),
            start,
        );
    };
    both(&mut t, 700);
    both(&mut t, 800);
    let failing = t.not_connecting(start + NOT_CONNECTING);
    assert_eq!(names(failing.clone()), ["wg0"]);
    // Design note 10 D13: where the transport goes, every peer's endpoint
    // (a line is named only when all leave through it, PK10-R11).
    assert_eq!(failing[0].listen_port, Some(51820), "from the latest read");
    assert_eq!(
        failing[0].endpoints,
        ["192.0.2.1:51820".parse().unwrap(), "192.0.2.9:51820".parse().unwrap()]
    );
}

#[test]
fn fr_ks_13_a_tunnel_up_before_the_authorisation_that_receives_is_not_failing() {
    // A restart of PolyWAN with wg0 up: the latest handshake predates this
    // run's authorisation and still counts, whether the peer receives
    // data or only sends keepalives (PK9-F49).
    let c = cfg(true);
    let s = system(true);
    let mut t = Tracker::new(
        [(
            "wg0".to_owned(),
            (
                WG,
                Device::Read(Header {
                    fwmark: 0xca6c,
                    listen_port: 1,
                }),
            ),
        )]
        .into(),
    );
    let before = SystemTime::now() - Duration::from_secs(60);
    let start = Instant::now();
    t.derive(&c, &s);
    let applied = t.transports();
    t.observe(&c, start, &applied, &BTreeMap::new());
    let peer = |rx: u64, tx: u64| Peer {
        key: test_key(),
        endpoint: None,
        last_handshake: Some(before),
        rx_bytes: rx,
        tx_bytes: tx,
    };
    let mut seq = 0;
    let mut read = |t: &mut Tracker, p: Peer| {
        seq += 1;
        t.touch_all();
        let j = t.jobs(start, || seq);
        t.completed(&j[0], Ok(device(0xca6c, Some(vec![p]))), start);
    };
    for i in 1..=8 {
        read(&mut t, peer(i * 1000, i * 1000));
    }
    for i in 9..=12 {
        read(&mut t, peer(8000, i * 1000));
    }
    assert!(t.not_connecting(start + NOT_CONNECTING * 2).is_empty());
}

#[test]
fn a_device_read_without_peers_is_read_again() {
    // PK9-F55: a read before the first pass that gave the header only (its
    // peers failed); the first pass asks for the peers at once, in either
    // mode (the bootstrap window's startup trigger, FR-ROUTE-7's wait).
    let s = system(true);
    let header = Device::Read(Header {
        fwmark: 0xca6c,
        listen_port: 1,
    });
    let mut t = Tracker::new([("wg0".to_owned(), (WG, header))].into());
    t.derive(&cfg(false), &s);
    assert_eq!(t.jobs(Instant::now(), || 1).len(), 1);
    let mut t = Tracker::new([("wg0".to_owned(), (WG, header))].into());
    t.derive(&cfg(true), &s);
    let now = Instant::now();
    let j = t.jobs(now, || 2);
    assert_eq!(j.len(), 1);
    t.completed(&j[0], Ok(device(0xca6c, Some(Vec::new()))), now);
    t.derive(&cfg(true), &s);
    assert!(t.jobs(now, || 3).is_empty(), "read once");
}

/// A peer of wg0, with an endpoint or not.
fn peer(byte: u8, endpoint: bool) -> Peer {
    Peer {
        key: wireguard::PeerKey::for_tests(byte),
        endpoint: endpoint.then(|| "192.0.2.9:51820".parse().unwrap()),
        last_handshake: None,
        rx_bytes: 0,
        tx_bytes: 0,
    }
}

/// A tracker whose wg0 was read once with `peers`, derived and observed.
fn read_with(c: &Resolved, s: &System, peers: Vec<Peer>, now: Instant) -> Tracker {
    let mut t = Tracker::default();
    t.derive(c, s);
    let j = t.jobs(now, || 1);
    assert!(j[0].peers);
    t.completed(&j[0], Ok(device(0xca6c, Some(peers))), now);
    t.derive(c, s);
    t.observe(c, now, &t.transports(), &BTreeMap::new());
    t
}

#[test]
fn an_overlay_waits_while_no_peer_has_an_endpoint() {
    // FR-ROUTE-7: no peer, one or two peers without an endpoint wait; a
    // device with any endpointed peer does not.
    let (c, s, now) = (cfg(false), system(true), Instant::now());
    for (peers, waits) in [
        (vec![], true),
        (vec![peer(1, false)], true),
        (vec![peer(1, false), peer(2, false)], true),
        (vec![peer(1, true), peer(2, false)], false),
        (vec![peer(1, true)], false),
    ] {
        let n = peers.len();
        let t = read_with(&c, &s, peers, now);
        assert_eq!(t.current[0].waiting, waits, "{n} peers");
        assert_eq!(t.inputs()[0].waits, waits);
        assert_eq!(!t.current[0].usable(Family::V4), waits);
        assert_eq!(t.waits_for_endpoint("wg0"), waits);
        assert_eq!(t.waiting(&c, "wg0"), waits.then_some("waiting_for_endpoint"));
        assert_eq!(t.published("wg0").unwrap().waiting_for_endpoint, waits);
    }
}

#[test]
fn a_waiting_overlay_is_read_every_second_until_an_endpoint_appears() {
    let (c, s, now) = (cfg(false), system(true), Instant::now());
    let mut t = read_with(&c, &s, vec![peer(1, false)], now);
    assert_eq!(t.next_read(), Some(now + Duration::from_secs(1)));
    assert!(t.jobs(now, || 2).is_empty());
    let j = t.jobs(now + Duration::from_secs(1), || 2);
    assert_eq!(j.len(), 1);
    // The endpoint set: a pass is due, the overlay stops waiting, an
    // overlay_changed reports it, and the fast reads stop.
    assert!(t.completed(&j[0], Ok(device(0xca6c, Some(vec![peer(1, true)]))), now));
    t.derive(&c, &s);
    assert!(!t.current[0].waiting);
    let (events, _) = t.observe(&c, now, &t.transports(), &BTreeMap::new());
    assert_eq!(events.len(), 1, "overlay_changed at the transition");
    assert!(t.next_read().is_none_or(|w| w > now + Duration::from_secs(5)));
}

#[test]
fn a_failed_read_leaves_the_peers_unknown_and_the_overlay_not_waiting() {
    // An unknown state never waits (FR-ROUTE-7), and the derivation stays.
    let (c, s, now) = (cfg(false), system(true), Instant::now());
    let mut t = read_with(&c, &s, vec![peer(1, false)], now);
    assert!(t.current[0].waiting);
    let j = t.jobs(now + Duration::from_secs(1), || 2);
    assert!(t.completed(&j[0], Err(ReadError::TimedOut), now), "a pass is due");
    t.derive(&c, &s);
    assert!(!t.current[0].waiting);
    assert!(t.current[0].outcome.derived().is_some());
    // The next complete read decides again.
    let j = t.jobs(now + Duration::from_secs(2), || 3);
    t.completed(&j[0], Ok(device(0xca6c, Some(vec![]))), now);
    t.derive(&c, &s);
    assert!(t.current[0].waiting, "no peer at all");
}

#[test]
fn a_replaced_peer_without_endpoint_makes_the_overlay_wait_again() {
    let (c, s, now) = (cfg(false), system(true), Instant::now());
    let mut t = read_with(&c, &s, vec![peer(1, true)], now);
    assert!(!t.current[0].waiting);
    t.touch_all();
    let j = t.jobs(now, || 2);
    t.completed(&j[0], Ok(device(0xca6c, Some(vec![peer(2, false)]))), now);
    t.derive(&c, &s);
    assert!(t.current[0].waiting);
}

#[test]
fn the_wait_is_reported_after_30_s_with_the_severity_of_the_kill_switch() {
    // A warning while the kill switch is off and the overlay covers the
    // default stage; info with it on, or without a default-stage route.
    for (kill_switch, default, severity) in [
        (false, true, Severity::Warning),
        (true, true, Severity::Info),
        (false, false, Severity::Info),
    ] {
        let (c, s, now) = (cfg(kill_switch), system(default), Instant::now());
        let mut t = read_with(&c, &s, vec![peer(1, false)], now);
        assert!(t.findings.is_empty());
        assert!(
            t.next_wake().is_some_and(|w| w <= now + ENDPOINT_GRACE),
            "the report's deadline at the latest"
        );
        let (_, changed) = t.observe(
            &c,
            now + ENDPOINT_GRACE - Duration::from_millis(1),
            &t.transports(),
            &BTreeMap::new(),
        );
        assert!(!changed && t.findings.is_empty());
        let (events, changed) = t.observe(&c, now + ENDPOINT_GRACE, &t.transports(), &BTreeMap::new());
        assert!(changed);
        assert_eq!(
            t.findings.iter().map(|f| (f.code(), f.severity())).collect::<Vec<_>>(),
            [(Code::OverlayWaitingForEndpoint, severity)],
            "kill switch {kill_switch}, default route {default}"
        );
        assert_eq!(events.len(), 1, "its lifecycle event is overlay_changed");
        // Cleared as soon as an endpoint is read.
        t.touch_all();
        let j = t.jobs(now + ENDPOINT_GRACE, || 9);
        t.completed(&j[0], Ok(device(0xca6c, Some(vec![peer(1, true)]))), now);
        t.derive(&c, &s);
        let (_, changed) = t.observe(&c, now + ENDPOINT_GRACE, &t.transports(), &BTreeMap::new());
        assert!(changed && t.findings.is_empty());
    }
}

#[test]
fn under_the_kill_switch_the_derivation_comes_first_then_the_endpoint() {
    let (c, s, now) = (cfg(true), system(true), Instant::now());
    let mut t = Tracker::default();
    t.derive(&c, &s);
    let j = t.jobs(now, || 1);
    t.completed(&j[0], Ok(device(0xca6c, Some(vec![peer(1, false)]))), now);
    t.derive(&c, &s);
    t.observe(&c, now, &BTreeSet::new(), &BTreeMap::new());
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_derivation"));
    assert!(t.waits_for_endpoint("wg0"), "whatever the status shows first");
    t.observe(&c, now, &t.transports(), &BTreeMap::new());
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_endpoint"));
}

#[test]
fn a_device_found_waiting_at_startup_is_read_every_second() {
    // Seeded by the reads before the first pass: no runtime read ran, the
    // once-a-second read starts at once (Codex NM-I1).
    let (c, s, now) = (cfg(false), system(true), Instant::now());
    let header = Device::Read(Header {
        fwmark: 0xca6c,
        listen_port: 1,
    });
    let peers: PeerReads = [("wg0".to_owned(), (WG, Peers::of(&[peer(1, false)])))].into();
    let mut t = Tracker::new([("wg0".to_owned(), (WG, header))].into()).with_peers(peers);
    t.derive(&c, &s);
    assert!(t.current[0].waiting);
    let j = t.jobs(now, || 1);
    assert_eq!(j.len(), 1, "read at once");
    t.completed(&j[0], Ok(device(0xca6c, Some(vec![peer(1, false)]))), now);
    assert_eq!(t.next_read(), Some(now + Duration::from_secs(1)), "then every second");
}

#[test]
fn a_failed_read_keeps_the_last_peers_for_the_window_and_restarts_the_report() {
    // The bootstrap window still sees the last complete read (Codex NM-I8);
    // the wait's 30 s start again after an unknown interval (NM-I6).
    let (c, s, now) = (cfg(false), system(true), Instant::now());
    let mut t = read_with(&c, &s, vec![peer(1, false)], now);
    let j = t.jobs(now + Duration::from_secs(1), || 2);
    t.completed(&j[0], Err(ReadError::TimedOut), now);
    assert_eq!(t.peers("wg0", WG).map(|p| p.count), Some(1), "kept for the window");
    t.derive(&c, &s);
    assert!(!t.current[0].waiting);
    let later = now + ENDPOINT_GRACE;
    let j = t.jobs(later, || 3);
    t.completed(&j[0], Ok(device(0xca6c, Some(vec![peer(1, false)]))), later);
    t.derive(&c, &s);
    t.observe(&c, later, &t.transports(), &BTreeMap::new());
    assert!(t.findings.is_empty(), "a new wait: its 30 s start again");
    // Settings alone (the peers failed, the header read): unknown too.
    let j = t.jobs(later + Duration::from_secs(1), || 4);
    assert!(t.completed(&j[0], Ok(device(0xca6c, None)), later));
    t.derive(&c, &s);
    assert!(!t.current[0].waiting && t.current[0].outcome.derived().is_some());
    assert!(t.next_wake().is_some(), "read again after the retry's delay");
}

#[test]
fn a_window_newly_possible_waits_for_a_fresh_read_of_the_peers() {
    // Codex NM-I11: the peers read before the kill switch or bootstrap_dns
    // was turned on decide nothing for the window; a read in flight then is
    // superseded by the owed one. NM-I17: the wait for an endpoint keeps
    // what was read meanwhile.
    let (c, s, now) = (cfg(false), system(true), Instant::now());
    let mut t = read_with(&c, &s, vec![peer(1, false)], now);
    assert!(t.current[0].waiting);
    t.touch_all();
    let in_flight = t.jobs(now, || 2);
    t.read_peers_again(&["wg0".to_owned()]);
    assert_eq!(t.peers("wg0", WG), None, "nothing for the window until a fresh read");
    t.derive(&c, &s);
    assert!(t.current[0].waiting, "the wait continues");
    t.completed(&in_flight[0], Ok(device(0xca6c, Some(vec![peer(1, false)]))), now);
    assert_eq!(
        t.peers("wg0", WG),
        None,
        "the read in flight decides nothing for the window"
    );
    let owed = t.jobs(now, || 3);
    assert_eq!(owed.len(), 1, "the owed read");
    assert!(
        t.completed(&owed[0], Ok(device(0xca6c, Some(vec![peer(1, false)]))), now),
        "the window's input known again: a pass is due (NM-I19)"
    );
    assert_eq!(t.peers("wg0", WG).map(Peers::all_endpointed), Some(false));
    t.derive(&c, &s);
    assert!(t.current[0].waiting);
}

#[test]
fn the_reports_deadline_stays_due_until_a_pass_evaluates_it() {
    // Codex NM-I21: past its 30 s and not yet published, the wait's report
    // is still a deadline (the State drops those before its last pass).
    let (c, s, now) = (cfg(false), system(true), Instant::now());
    let t = read_with(
        &c,
        &s,
        vec![peer(1, false)],
        now - ENDPOINT_GRACE - Duration::from_secs(1),
    );
    assert!(t.findings.is_empty());
    assert!(t.next_wake().is_some_and(|w| w <= Instant::now()));
}

#[test]
fn a_published_report_hides_no_other_deadline_and_a_tunnel_poll_no_read() {
    // Codex NM-I24: the deadline of a report already published leaves
    // next_wake. NM-I25: under the kill switch, the tunnel's 5 s poll leaves
    // the once-a-second read of a waiting overlay in place.
    let (c, s, now) = (cfg(true), system(true), Instant::now());
    let mut t = read_with(&c, &s, vec![peer(1, false)], now);
    t.observe(&c, now + ENDPOINT_GRACE, &t.transports(), &BTreeMap::new());
    assert_eq!(t.findings.len(), 1);
    let j = t.jobs(now + ENDPOINT_GRACE, || 5);
    t.completed(
        &j[0],
        Ok(device(0xca6c, Some(vec![peer(1, false)]))),
        now + ENDPOINT_GRACE,
    );
    // Without NM-I24 the published report's past deadline (now + 30 s)
    // would come first; with it, the tunnel's next poll does.
    assert_eq!(t.next_wake(), Some(now + ENDPOINT_GRACE + TUNNEL_POLL));
    assert_eq!(
        t.next_read(),
        Some((now + ENDPOINT_GRACE + Duration::from_secs(1)).max(Instant::now() + Duration::from_millis(100)))
    );
}

#[test]
fn under_the_kill_switch_an_expired_bootstrap_makes_the_wait_a_warning() {
    // FR-ROUTE-7: info under the kill switch, a warning naming the next
    // opening once the overlay's DNS bootstrap window has expired.
    let (c, s, now) = (cfg(true), system(true), Instant::now());
    let mut t = read_with(&c, &s, vec![peer(1, false)], now);
    t.observe(&c, now + ENDPOINT_GRACE, &t.transports(), &BTreeMap::new());
    assert_eq!(t.findings[0].severity(), Severity::Info);
    let next = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let expired = BTreeMap::from([("wg0".to_owned(), next)]);
    let (events, changed) = t.observe(&c, now + ENDPOINT_GRACE, &t.transports(), &expired);
    assert!(changed);
    assert_eq!(events.len(), 1, "overlay_changed reports the new severity");
    assert_eq!(
        t.findings.iter().map(|f| (f.code(), f.severity())).collect::<Vec<_>>(),
        [(Code::OverlayWaitingForEndpoint, Severity::Warning)]
    );
    let (_, detail) = waiting_texts("wg0", WaitReport::Expired(next));
    assert!(
        detail.starts_with("Restart wg0 at 2027-01-15T08:00:00.000Z or later"),
        "{detail}"
    );
    // With the kill switch off the expiry no longer applies.
    let off = cfg(false);
    t.derive(&off, &s);
    t.observe(&off, now + ENDPOINT_GRACE, &t.transports(), &expired);
    let (_, d) = waiting_texts("wg0", WaitReport::Outside);
    assert_eq!(t.findings[0].detail(), d);
}
