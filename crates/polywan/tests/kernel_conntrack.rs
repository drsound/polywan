//! PolyWAN's ctnetlink messages against the running kernel (FR-UDP-4,
//! FR-MARK-4, FR-CT-6, INV-7; design note 10 D2, PK10-D14): a dump
//! filtered by mark in both families, and by protocol and ports in one; an
//! entry created before any label rule has no labels extension
//! (`ENOSPC`); a clear keeps the other bits, foreign ones included;
//! deletion by tuple and id refuses a stale id; full batches. Loopback UDP
//! gives the entries. Run as root under `unshare -n`
//! (see kernel_netlink.rs); one test, since the labels extension, once in
//! use, stays in use for the namespace.

use std::net::UdpSocket;

use polywan::netlink::conntrack::{
    BIT_R, Batch, Dump, ENOENT, ENOSPC, Entry, Filter, IPPROTO_UDP, Labels, Mutator, Ports,
};

mod common;
use common::{private_netns, sh};

const MARK: u32 = 0x0100_0000;
const MASK: u32 = 0xff00_0000;

/// One datagram from `from` to `to`, which creates an entry.
fn flow(from: &str, to: &str) {
    let s = UdpSocket::bind(from).expect("bind");
    s.send_to(b"x", to).expect("send");
}

async fn dump(filter: Filter) -> Vec<Entry> {
    let mut d = Dump::start(filter).expect("dump");
    let mut out = Vec::new();
    while let Some(v) = d.next().await.expect("dump part") {
        out.extend(v);
    }
    out
}

fn by_port(entries: &[Entry], port: u16) -> Option<&Entry> {
    entries
        .iter()
        .find(|e| matches!(e.original.ports, Ports::Ports { src, .. } if src == port))
}

/// Each outcome's errno, 0 for success; a batch must have ended.
fn errnos(b: &Batch) -> Vec<i32> {
    assert!(b.error.is_none(), "{:?}", b.error);
    b.outcomes
        .iter()
        .map(|o| match o.as_ref().expect("acknowledged") {
            Ok(()) => 0,
            Err(e) => e.errno,
        })
        .collect()
}

#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn conntrack_entries_are_dumped_cleared_and_deleted() {
    private_netns();
    sh("ip link set lo up && ip -6 addr add fd00::2/128 dev lo nodad");
    let marked = Filter::Mark {
        value: MARK,
        mask: MASK,
    };
    // Marks only: entries get no labels extension.
    sh("nft -f - <<'EOF'
table inet ct10 {
  chain out {
    type filter hook output priority 0; policy accept;
    meta l4proto udp udp dport 6000 ct mark set 0x01000000
    meta l4proto udp udp dport 6001 ct mark set 0x02000000
  }
}
EOF");
    flow("127.0.0.1:40000", "127.0.0.1:6000");
    let entries = dump(marked).await;
    let bare = by_port(&entries, 40000).expect("the marked entry");
    assert_eq!(bare.labels, None, "created before any label rule");
    let mut m = Mutator::new().expect("mutator");
    assert!(
        m.batch() >= 64,
        "receive buffer granted for {} acknowledgements",
        m.batch()
    );
    assert_eq!(
        errnos(&m.clear_bit(&[bare], BIT_R).await.unwrap()),
        [ENOSPC],
        "no extension"
    );
    assert!(
        m.clear_bit(&[bare], 62).await.is_err(),
        "a foreign bit is never written"
    );

    // A label rule in use: new entries get the extension, with a foreign
    // bit (5) and PolyWAN's R (64) and 70.
    sh("nft add rule inet ct10 out meta l4proto udp udp dport 6000 ct label set 5 ct label set 64 ct label set 70");
    flow("127.0.0.1:40001", "127.0.0.1:6000");
    flow("[::1]:40002", "[::1]:6000");
    flow("127.0.0.1:40003", "127.0.0.1:6001");
    let entries = dump(marked).await;
    assert!(
        by_port(&entries, 40003).is_none(),
        "another mark is filtered out in the kernel"
    );
    let v4 = by_port(&entries, 40001).expect("IPv4 entry").clone();
    let v6 = by_port(&entries, 40002).expect("IPv6 entry").clone();
    assert!(!v6.is_ipv4() && v4.default_zone());
    assert_eq!(v4.labels, Some(Labels::of([5, BIT_R, 70])));

    // Clearing 70 keeps 5 and R (INV-7); clearing it again changes nothing.
    for _ in 0..2 {
        assert_eq!(errnos(&m.clear_bit(&[&v4, &v6], 70).await.unwrap()), [0, 0]);
    }
    let entries = dump(marked).await;
    for port in [40001, 40002] {
        assert_eq!(by_port(&entries, port).unwrap().labels, Some(Labels::of([5, BIT_R])));
    }

    // A stale id is refused and the entry stays; the right one deletes it.
    let mut stale = v4.clone();
    stale.id = stale.id.wrapping_add(1);
    assert_eq!(errnos(&m.delete(&[&stale]).await.unwrap()), [ENOENT]);
    assert!(by_port(&dump(marked).await, 40001).is_some());
    assert_eq!(errnos(&m.delete(&[&v4, &v6]).await.unwrap()), [0, 0]);
    let entries = dump(marked).await;
    assert!(by_port(&entries, 40001).is_none() && by_port(&entries, 40002).is_none());
    assert_eq!(errnos(&m.delete(&[&v4]).await.unwrap()), [ENOENT], "gone");

    // Full batches, and one more than a batch refused whole.
    for port in 41000..41600 {
        flow(&format!("127.0.0.1:{port}"), "127.0.0.1:6000");
    }
    let entries = dump(marked).await;
    let many: Vec<&Entry> = entries
        .iter()
        .filter(|e| matches!(e.original.ports, Ports::Ports { src: 41000..41600, .. }))
        .collect();
    assert_eq!(many.len(), 600);
    assert!(m.delete(&many[..m.batch() + 1]).await.is_err());
    let mut deleted = 0;
    for chunk in many.chunks(m.batch()) {
        deleted += errnos(&m.delete(chunk).await.unwrap())
            .iter()
            .filter(|e| **e == 0)
            .count();
    }
    assert_eq!(deleted, 600);
    assert!(
        dump(marked)
            .await
            .iter()
            .all(|e| !matches!(e.original.ports, Ports::Ports { src: 41000..41600, .. }))
    );
    // The unfiltered dump still sees the other mark's entry.
    assert!(by_port(&dump(Filter::All).await, 40003).is_some());

    // By protocol and ports in one family (PK10-D14): both destinations on
    // the same ports come back, the address being the caller's to compare;
    // another source port does not.
    flow("[::1]:51820", "[::1]:7000");
    flow("[fd00::2]:51820", "[fd00::2]:7000");
    flow("[::1]:51821", "[::1]:7000");
    flow("127.0.0.1:51820", "127.0.0.1:7000");
    let found = dump(Filter::Ports {
        ipv6: true,
        protocol: IPPROTO_UDP,
        src: 51820,
        dst: 7000,
    })
    .await;
    let mut dsts: Vec<String> = found.iter().map(|e| e.original.dst.to_string()).collect();
    dsts.sort();
    assert_eq!(dsts, ["::1", "fd00::2"]);
    // Directional zones (PK10-D4, PK10-D24): set before conntrack; the
    // entries are named by the tuple the kernel wrote, zone included.
    sh("nft -f - <<'EOF'
table inet ct10zones {
  chain raw {
    type filter hook output priority -300; policy accept;
    udp dport 6002 ct original zone set 5
    udp dport 6003 ct reply zone set 6
  }
}
EOF");
    sh("nft add rule inet ct10 out meta l4proto udp udp dport { 6002, 6003 } ct mark set 0x01000000 ct label set 70");
    flow("127.0.0.1:42002", "127.0.0.1:6002");
    flow("127.0.0.1:42003", "127.0.0.1:6003");
    let entries = dump(marked).await;
    let orig = by_port(&entries, 42002).expect("original-zone entry").clone();
    let reply = by_port(&entries, 42003).expect("reply-zone entry").clone();
    assert_eq!((orig.tuple_zones, orig.default_zone()), ((Some(5), None), false));
    assert_eq!((reply.tuple_zones, reply.default_zone()), ((None, Some(6)), false));
    assert_eq!(errnos(&m.clear_bit(&[&orig], 70).await.unwrap()), [0]);
    let entries = dump(marked).await;
    assert_eq!(by_port(&entries, 42002).unwrap().labels, None, "its only bit cleared");
    assert_eq!(
        by_port(&entries, 42003).unwrap().labels,
        Some(Labels::of([70])),
        "the other untouched"
    );
    assert_eq!(errnos(&m.clear_bit(&[&reply], 70).await.unwrap()), [0]);
    assert_eq!(by_port(&dump(marked).await, 42003).unwrap().labels, None);
    assert_eq!(errnos(&m.delete(&[&orig, &reply]).await.unwrap()), [0, 0]);
    let entries = dump(marked).await;
    assert!(by_port(&entries, 42002).is_none() && by_port(&entries, 42003).is_none());
    sh("nft delete table inet ct10 && nft delete table inet ct10zones");
}

/// A dump of many entries returns each once (FR-UDP-6's 10 000-candidate
/// list): about a hundred entries per datagram, the kernel continuing at
/// each read.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn a_large_dump_returns_every_entry() {
    private_netns();
    sh("ip link set lo up");
    sh("nft -f - <<'EOF'
table inet ct10many {
  chain out {
    type filter hook output priority 0; policy accept;
    meta l4proto udp udp dport 6100 ct mark set 0x03000000
  }
}
EOF");
    for port in 20000..30001 {
        flow(&format!("127.0.0.1:{port}"), "127.0.0.1:6100");
    }
    let entries = dump(Filter::Mark {
        value: 0x0300_0000,
        mask: MASK,
    })
    .await;
    let ports: std::collections::BTreeSet<u16> = entries
        .iter()
        .filter_map(|e| match e.original.ports {
            Ports::Ports { src, .. } => Some(src),
            _ => None,
        })
        .collect();
    assert_eq!((entries.len(), ports.len()), (10_001, 10_001));
}
