//! Prober against the running kernel: a peer namespace answers ICMP echo and
//! resets TCP connections. Run as root under `unshare -n` (see
//! kernel_netlink.rs).

use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use polywan::config::Target;
use polywan::model::{Family, FieldValue, FwMask, PathKey, UplinkId};
use polywan::probe::{self, Report, Spec};
use tokio::sync::mpsc;

mod common;
use common::{private_netns, sh, unshared_sleeper};

/// A peer namespace on the other end of veth `p0`, with the targets on its
/// loopback interface.
struct Peer(Child);

impl Peer {
    fn start() -> Peer {
        let _ = Command::new("ip")
            .args(["link", "del", "p0"])
            .stderr(Stdio::null())
            .status();
        let child = unshared_sleeper();
        let pid = child.id();
        let peer = |c: &str| sh(&format!("nsenter -t {pid} -n sh -c '{c}'"));
        sh(&format!(
            "ip link set lo up && ip link add p0 type veth peer name p1 && ip link set p1 netns {pid}"
        ));
        sh("ip addr add 192.0.2.2/24 dev p0 && ip addr add 2001:db8::2/64 dev p0 nodad && ip link set p0 up");
        peer("ip link set lo up && ip addr add 198.18.0.1/32 dev lo && ip addr add 2001:db8:ff::1/128 dev lo");
        peer("ip addr add 192.0.2.1/24 dev p1 && ip addr add 2001:db8::1/64 dev p1 nodad && ip link set p1 up");
        // Probe-marked traffic of uplink 1 uses its path table (FR-ROUTE-3).
        sh("ip rule add fwmark 0x410000/0xff0000 lookup 1001 priority 1001");
        sh("ip -6 rule add fwmark 0x410000/0xff0000 lookup 1001 priority 1001");
        // Probe replies are unmarked: with rp_filter (inherited from the
        // host on some distributions) their reverse-path check needs the
        // source rule of the probe source (FR-SYS-2).
        sh("ip rule add from 192.0.2.2 lookup 1001 priority 1501");
        sh("ip route add default via 192.0.2.1 dev p0 table 1001");
        sh("ip -6 route add default via 2001:db8::1 dev p0 table 1001");
        Peer(child)
    }

    /// A TCP listener on `address` port 443 in the peer, which completes
    /// handshakes from its backlog, until the value is dropped.
    fn listen_443(&self, address: &str) -> Listener {
        let script = format!(
            "import socket,time\ns=socket.socket(socket.AF_INET6 if ':' in '{address}' else socket.AF_INET)\ns.bind(('{address}',443))\ns.listen(16)\nprint('listening',flush=True)\ntime.sleep(60)"
        );
        let mut child = Command::new("nsenter")
            .args(["-t", &self.0.id().to_string(), "-n", "python3", "-c", &script])
            .stdout(Stdio::piped())
            .spawn()
            .expect("python3 in the peer");
        // Listening before the batch connects: python3's start takes more
        // than half a second in a small virtual machine.
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("piped"))
            .read_line(&mut line)
            .expect("the listener's line");
        assert_eq!(line.trim(), "listening", "the listener on {address}");
        Listener(child)
    }
}

struct Listener(Child);

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = Command::new("ip").args(["rule", "del", "priority", "1001"]).status();
        let _ = Command::new("ip").args(["rule", "del", "priority", "1501"]).status();
        let _ = Command::new("ip").args(["route", "flush", "table", "1001"]).status();
        let _ = Command::new("ip")
            .args(["-6", "route", "flush", "table", "1001"])
            .status();
        let _ = Command::new("ip")
            .args(["-6", "rule", "del", "priority", "1001"])
            .status();
    }
}

fn spec(family: Family, targets: &[&str], run_to_completion: bool) -> Spec {
    let id = UplinkId::new(1).unwrap();
    let source: IpAddr = if family == Family::V4 {
        "192.0.2.2"
    } else {
        "2001:db8::2"
    }
    .parse()
    .unwrap();
    Spec {
        path: PathKey { uplink: id, family },
        generation: 7,
        interface: "p0".into(),
        ifindex: 0,
        source,
        mark: FwMask::new(0x00ff_0000).unwrap().encode(FieldValue::probe(id)),
        targets: targets
            .iter()
            .map(|t| polywan::config::parse_target(t).unwrap())
            .collect(),
        timeout: Duration::from_millis(300),
        attempts: 2,
        required_reachable: 2,
        run_to_completion,
    }
}

/// Round 1 of a new prober; with `cancel_after`, cancelled that long after
/// its start.
async fn one_round(s: Spec) -> probe::RoundReport {
    round_cancelled(s, None).await
}

async fn round_cancelled(s: Spec, cancel_after: Option<Duration>) -> probe::RoundReport {
    let (tx, mut rx) = mpsc::channel(4);
    let prober = probe::spawn(s, tx);
    prober
        .command(probe::Command::Start {
            round: 1,
            offset: polywan::clock::suspend_offset_ms(),
        })
        .unwrap();
    if let Some(after) = cancel_after {
        tokio::time::sleep(after).await;
        prober.command(probe::Command::Cancel(1)).unwrap();
    }
    let r = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a round")
        .expect("a report");
    drop(prober);
    match r {
        Report::Round(r) => r,
        Report::Batch(_) => panic!("a batch, not a round"),
        Report::Failed(e) => panic!("prober failed: {:?}", e.error),
        Report::Ended(..) => panic!("prober ended"),
    }
}

/// Diagnostic batch 1 of a new prober (FR-PROBE-6).
async fn one_batch(s: Spec) -> probe::BatchReport {
    let (tx, mut rx) = mpsc::channel::<Report>(4);
    let mut prober = probe::spawn(s, tx.clone());
    prober.batch(1, tx);
    let r = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a batch")
        .expect("a report");
    drop(prober);
    match r {
        Report::Batch(b) => b,
        _ => panic!("not a batch"),
    }
}

#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn rounds_validate_replies_and_cancel_open_attempts() {
    private_netns();
    let _peer = Peer::start();
    for (family, up, tcp, down) in [
        (Family::V4, "icmp:198.18.0.1", "tcp:198.18.0.1:9", "icmp:198.18.0.2"),
        (
            Family::V6,
            "icmp:2001:db8:ff::1",
            "tcp:[2001:db8:ff::1]:9",
            "icmp:2001:db8:ff::2",
        ),
    ] {
        // Early end: the unreachable target's open attempt is canceled.
        let r = one_round(spec(family, &[up, tcp, down], false)).await;
        assert_eq!((r.generation, r.round, r.cancelled), (7, 1, false));
        assert!(r.passed, "{family}: {r:?}");
        assert_eq!(r.reachable, 2);
        let replied: Vec<Target> = r.samples.iter().filter(|s| s.rtt.is_some()).map(|s| s.target).collect();
        assert_eq!(replied.len(), 2, "{family}: ICMP reply and TCP RST: {r:?}");
        assert!(r.canceled >= 1, "{family}: {r:?}");
        // Run to completion (quality gates): every attempt is a sample.
        let r = one_round(spec(family, &[up, tcp, down], true)).await;
        assert!(r.passed);
        assert_eq!(r.canceled, 0, "{family}: {r:?}");
        assert_eq!(
            r.samples.iter().filter(|s| s.rtt.is_none()).count(),
            2,
            "{family}: two lost attempts"
        );
        // A failing round: one reachable target out of two required.
        let r = one_round(spec(family, &[up, down], false)).await;
        assert!(!r.passed, "{family}: {r:?}");
        // A round cancelled while its unreachable target waits (a resume,
        // FR-PROBE-4): no outcome, no sample, its attempts cancelled.
        let r = round_cancelled(spec(family, &[up, down], true), Some(Duration::from_millis(100))).await;
        assert!(r.cancelled && !r.passed, "{family}: {r:?}");
        assert!(r.samples.is_empty() && r.canceled >= 1, "{family}: {r:?}");
    }
}

/// FR-PROBE-6: the diagnostic batch connects to port 443 of each `icmp`
/// target, from the path's source and marked like a probe; only a SYN-ACK
/// counts (a reset or a timeout does not), and it succeeds with
/// `required_reachable` of them.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn the_diagnostic_batch_counts_syn_acks_only() {
    private_netns();
    let peer = Peer::start();
    // A TCP target is no part of the batch.
    for (family, listening, absent, tcp) in [
        (Family::V4, "198.18.0.1", "198.18.0.2", "tcp:198.18.0.1:9"),
        (Family::V6, "2001:db8:ff::1", "2001:db8:ff::2", "tcp:[2001:db8:ff::1]:9"),
    ] {
        let targets = [format!("icmp:{listening}"), format!("icmp:{absent}"), tcp.to_owned()];
        let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
        let mut s = spec(family, &targets, false);
        s.required_reachable = 1;
        // Nothing listens: the peer resets, the other target is silent.
        let b = one_batch(s.clone()).await;
        assert_eq!((b.batch, b.reached, b.succeeded), (1, 0, false), "{family}: {b:?}");
        let _l = peer.listen_443(listening);
        let b = one_batch(s.clone()).await;
        assert_eq!((b.reached, b.succeeded), (1, true), "{family}: {b:?}");
        s.required_reachable = 2;
        let b = one_batch(s).await;
        assert_eq!((b.reached, b.succeeded), (1, false), "{family}: {b:?}");
    }
}

/// FR-PROBE-3 (Mythos L2): an ICMP port unreachable from a router on the
/// path, quoting the SYN, is a loss, not a reply, although the kernel ends
/// the attempt with ECONNREFUSED as for the target's RST.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn an_icmp_port_unreachable_from_the_path_is_a_loss() {
    private_netns();
    let peer = Peer::start();
    let pid = peer.0.id();
    let in_peer = |c: &str| sh(&format!("nsenter -t {pid} -n sh -c '{c}'"));
    // Beyond the peer, which forwards to a dummy device and rejects port 9
    // there as nftables' and iptables' REJECT do by default.
    in_peer(
        "ip link add d0 type dummy && ip link set d0 up && ip route add 198.18.0.3/32 dev d0 && ip -6 route add 2001:db8:ff::3/128 dev d0 && sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1",
    );
    in_peer(
        "nft add table inet t && nft add chain inet t f { type filter hook forward priority 0 \\; } && nft add rule inet t f meta nfproto ipv4 tcp dport 9 reject with icmp type port-unreachable && nft add rule inet t f meta nfproto ipv6 tcp dport 9 reject with icmpv6 type port-unreachable",
    );
    for (family, up, rejected) in [
        (Family::V4, "icmp:198.18.0.1", "tcp:198.18.0.3:9"),
        (Family::V6, "icmp:2001:db8:ff::1", "tcp:[2001:db8:ff::3]:9"),
    ] {
        let r = one_round(spec(family, &[up, rejected], true)).await;
        assert!(!r.passed, "{family}: the rejected target counted as reachable: {r:?}");
        assert_eq!(r.reachable, 1, "{family}: {r:?}");
        let rejected = polywan::config::parse_target(rejected).unwrap();
        assert!(
            r.samples
                .iter()
                .filter(|s| s.target == rejected)
                .all(|s| s.rtt.is_none()),
            "{family}: {r:?}"
        );
    }
}
