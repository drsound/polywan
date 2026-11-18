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
    let jobs = t.jobs(now, false, &mut seq);
    assert_eq!(jobs.len(), 1, "a device not read yet is read");
    assert!(!jobs[0].peers, "the header only without the kill switch");
    t.touched("wg0");
    assert!(t.jobs(now, false, &mut seq).is_empty(), "one in flight");
    assert!(t.completed(&job(1), Ok(device(0xca6c, None)), now));
    let again = t.jobs(now, false, &mut seq);
    assert_eq!(again.len(), 1, "the read asked for meanwhile follows");
    assert!(!t.completed(&job(99), Ok(device(1, None)), now), "a stale completion");
    assert!(!t.completed(&job(again[0].seq), Ok(device(0xca6c, None)), now));
    t.derive(&c, &s);
    assert!(t.current[0].outcome.derived().is_some());
    // A failed read keeps what the incarnation's last read gave, and
    // retries after a second.
    t.touched("wg0");
    let j = t.jobs(now, false, &mut seq);
    assert!(!t.completed(&job(j[0].seq), Err(ReadError::TimedOut), now));
    assert!(t.jobs(now, false, &mut seq).is_empty());
    assert_eq!(t.next_wake(), Some(now + Duration::from_secs(1)));
    assert_eq!(t.jobs(now + Duration::from_secs(1), false, &mut seq).len(), 1);
}

#[test]
fn only_the_finding_waits_for_the_grace() {
    let c = cfg(false);
    let s = system(true);
    let mut t = Tracker::default();
    t.derive(&c, &s);
    let now = Instant::now();
    let j = t.jobs(now, false, || 1);
    t.completed(&job(j[0].seq), Ok(device(0, None)), now);
    t.derive(&c, &s);
    assert!(t.inputs()[0].derived.is_none(), "the refusal withdraws at once");
    let (events, changed) = t.observe(&c, now, &BTreeSet::new());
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
    let (events, changed) = t.observe(&c, now + GRACE, &BTreeSet::new());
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
    let (events, changed) = t.observe(&without, now + GRACE, &BTreeSet::new());
    assert!(changed && t.findings.is_empty());
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(matches!(events[0].body, EventBody::OverlayChanged { new: None, .. }));
    assert_eq!(
        (events[0].findings[0].code, events[0].findings[0].new),
        (Code::OverlayNotDerived, None)
    );
    assert!(t.observe(&without, now + GRACE, &BTreeSet::new()).0.is_empty());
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
    t.observe(&c, now, &BTreeSet::new());
    assert_eq!(
        t.published("wg0").unwrap().families["ipv4"].default_route,
        "never_present"
    );
    t.derive(&c, &system(true));
    t.observe(&c, now, &BTreeSet::new());
    let f = &t.published("wg0").unwrap().families["ipv4"];
    assert_eq!((f.coverage, f.default_route), ("whole_family", "present"));
    t.derive(&c, &system(false));
    let (events, _) = t.observe(&c, now, &BTreeSet::new());
    assert_eq!(t.published("wg0").unwrap().families["ipv4"].default_route, "withdrawn");
    assert_eq!(events.len(), 1);
    let (events, _) = t.observe(&c, now, &BTreeSet::new());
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
    let j = t.jobs(now, true, || 1);
    assert!(j[0].peers, "the peers are read under the kill switch");
    let peer = |handshake: Option<SystemTime>, rx: u64| Peer {
        key: test_key(),
        endpoint: None,
        last_handshake: handshake,
        rx_bytes: rx,
        tx_bytes: 0,
    };
    t.completed(&job(1), Ok(device(0xca6c, Some(vec![peer(None, 0)]))), now);
    t.derive(&c, &s);
    t.observe(&c, now, &BTreeSet::new());
    assert_eq!(
        t.waiting(&c, "wg0"),
        Some("waiting_for_derivation"),
        "its element not applied yet"
    );
    t.observe(&c, now, &t.transports());
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_tunnel"));
    // Polled every 5 s while it waits.
    assert_eq!(t.next_wake(), Some(now + TUNNEL_POLL));
    let j = t.jobs(now + TUNNEL_POLL, true, || 2);
    assert_eq!(j.len(), 1);
    t.completed(&job(2), Ok(device(0xca6c, Some(vec![peer(None, 0)]))), now);
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_tunnel"));
    t.observe(&c, now, &t.transports());
    let j = t.jobs(now + TUNNEL_POLL * 2, true, || 3);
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
        let j = t.jobs(now, false, || 1);
        assert_eq!(j.len(), 1, "{d:?}: read at once");
        // Absent again: retried after a second, not in every pass.
        t.completed(&j[0], Err(ReadError::Absent), now);
        t.derive(&c, &s);
        assert!(t.jobs(now, false, || 2).is_empty());
        assert_eq!(t.jobs(now + Duration::from_secs(1), false, || 3).len(), 1);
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
    let old = t.jobs(now, false, || 1);
    t.new_incarnation(WG);
    t.derive(&c, &s);
    assert_eq!(t.current[0].outcome, Outcome::Waiting, "the old header is gone");
    assert!(
        !t.completed(&old[0], Ok(device(0xca6c, None)), now),
        "the late completion is dropped"
    );
    let new = t.jobs(now, false, || 2);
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
    assert!(t.jobs(now, false, || 1).is_empty(), "no read of the deleted index");
    let mut s2 = system(true);
    let mut link = s2.links.remove(&WG).unwrap();
    link.index = WG + 1;
    s2.links.insert(WG + 1, link);
    t.derive(&c, &s2);
    let j = t.jobs(now, false, || 2);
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
    t.observe(&c, now, &applied);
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
        let j = t.jobs(now, true, || seq);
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
    t.observe(&c, now, &BTreeSet::new());
    assert_eq!(t.waiting(&c, "wg0"), Some("waiting_for_derivation"));
    t.observe(&c, now, &applied);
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
    let j = t.jobs(now, false, || 1);
    t.completed(&j[0], Err(ReadError::TimedOut), now);
    t.touch_all();
    assert!(t.jobs(now, false, || 2).is_empty(), "the hint waits for the retry");
    assert_eq!(t.jobs(now + Duration::from_secs(1), false, || 3).len(), 1);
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
    t.observe(&c, now, &applied);
    // Failures until the backoff exceeds the poll's 5 s.
    let mut at = now;
    for n in 1..=4 {
        let j = t.jobs(at + TUNNEL_POLL, true, || n);
        t.completed(&j[0], Err(ReadError::TimedOut), at + TUNNEL_POLL);
        at += TUNNEL_POLL;
    }
    t.observe(&c, at, &applied);
    let wake = t.next_wake().unwrap();
    assert!(wake > at + TUNNEL_POLL, "the retry's time, not the poll's");
    assert!(t.jobs(at + TUNNEL_POLL, true, || 9).is_empty());
    assert_eq!(t.jobs(wake, true, || 10).len(), 1);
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
    let jobs = t.jobs(now, true, || 7);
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
    assert!(t.jobs(now, false, || 8).iter().any(|j| j.interface == "wg7"));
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
    t.observe(&c, start, &applied);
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
        let j = t.jobs(at, true, || seq);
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
        let j = t.jobs(start, true, || seq);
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
    t.observe(&c, start, &applied);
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
        let j = t.jobs(start, true, || seq);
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
fn a_device_read_without_peers_is_read_again_under_the_kill_switch() {
    // PK9-F55: the read before the first pass has the header only; with
    // the kill switch on, the first pass asks for the peers at once (the
    // bootstrap window's startup trigger), without the kill switch not.
    let s = system(true);
    let header = Device::Read(Header {
        fwmark: 0xca6c,
        listen_port: 1,
    });
    let mut t = Tracker::new([("wg0".to_owned(), (WG, header))].into());
    t.derive(&cfg(false), &s);
    assert!(t.jobs(Instant::now(), false, || 1).is_empty());
    let mut t = Tracker::new([("wg0".to_owned(), (WG, header))].into());
    t.derive(&cfg(true), &s);
    let now = Instant::now();
    let j = t.jobs(now, true, || 2);
    assert_eq!(j.len(), 1);
    t.completed(&j[0], Ok(device(0xca6c, Some(Vec::new()))), now);
    t.derive(&cfg(true), &s);
    assert!(t.jobs(now, true, || 3).is_empty(), "read once");
}
