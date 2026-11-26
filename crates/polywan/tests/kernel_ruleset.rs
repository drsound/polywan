//! The generated ruleset against the running kernel (SPEC.md §4.7, §7):
//! every golden table loads; the terminal local policies' filter
//! (FR-POL-6); the kill switch's output and forward stages with their
//! exceptions (FR-KS-2, FR-KS-3); windows keeping their remaining time
//! across replacements (FR-KS-7); the record of rejected destinations
//! (FR-KS-9) and the resets it blocks unrecorded; the portal window's labels on unclaimed
//! UDP (FR-KS-4, FR-UDP-2); FR-FW-7's counts in the forward hook; the
//! readiness barrier reading the generated
//! assignments. Run as root under `unshare -n` (see kernel_netlink.rs).
//! The tests of this file share one namespace: each uses its own interfaces
//! and replaces PolyWAN's table.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use polywan::config::{self, Resolved};
use polywan::model::{Family, FieldValue, UplinkId};
use polywan::nft::{self, Snapshot, Window, WindowKind};
use polywan::nftctl;
use polywan::state::boottime_ms;

mod common;
use common::{private_netns, sh, unshared_sleeper};

const GOLDENS: [(&str, &str); 8] = [
    ("ipv4", include_str!("golden/ipv4.nft")),
    ("dual", include_str!("golden/dual.nft")),
    ("policies", include_str!("golden/policies.nft")),
    ("ks-router", include_str!("golden/ks-router.nft")),
    ("ks-laptop", include_str!("golden/ks-laptop.nft")),
    ("ks-ipv4", include_str!("golden/ks-ipv4.nft")),
    ("external", include_str!("golden/external.nft")),
    ("offload", include_str!("golden/offload.nft")),
];

fn nft_path() -> PathBuf {
    ["/usr/local/sbin/nft", "/usr/sbin/nft", "/sbin/nft"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .expect("nft")
}

/// `nft -f -` with `text`; the error output on failure.
fn nft(text: &str) -> Result<(), String> {
    let mut child = Command::new(nft_path())
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("nft");
    child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

fn nft_out(args: &[&str]) -> String {
    let out = Command::new(nft_path()).args(args).output().expect("nft");
    assert!(
        out.status.success(),
        "nft {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn resolved(text: &str) -> Resolved {
    config::resolve(Arc::new(config::parse(text).unwrap()), &[]).unwrap()
}

fn now() -> u64 {
    boottime_ms().unwrap()
}

fn install(table: &nft::Table) {
    nft(&table.transaction(now())).unwrap();
}

fn uplink(cfg: &Resolved, name: &str) -> UplinkId {
    cfg.uplinks.iter().find(|u| u.name == name).unwrap().id
}

/// The packet counts of a table's named counters.
fn counters(table: &str) -> BTreeMap<String, u64> {
    let v: serde_json::Value =
        serde_json::from_str(&nft_out(&["-j", "list", "counters", "table", "inet", table])).unwrap();
    v["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o.get("counter"))
        .map(|c| (c["name"].as_str().unwrap().to_owned(), c["packets"].as_u64().unwrap()))
        .collect()
}

fn dummy(name: &str, address: &str) {
    let _ = Command::new("ip")
        .args(["link", "del", name])
        .stderr(Stdio::null())
        .status();
    sh(&format!(
        "ip link set lo up && ip link add {name} type dummy && ip addr add {address} dev {name} && ip link set {name} up"
    ));
}

/// Dummy devices `names`, created if missing.
fn links(names: &[&str]) {
    for name in names {
        let _ = Command::new("ip")
            .args(["link", "add", name, "type", "dummy"])
            .stderr(Stdio::null())
            .status();
        sh(&format!("ip link set {name} up"));
    }
}

/// An observation table after every other chain: a named counter per
/// rule, counting what leaves.
fn observe(rules: &[(&str, &str)]) {
    let mut t = String::from("add table inet obs\ndelete table inet obs\ntable inet obs {\n");
    for (name, _) in rules {
        t += &format!("counter {name} {{ }}\n");
    }
    t += "chain post {\ntype filter hook postrouting priority 300; policy accept;\n";
    for (name, rule) in rules {
        t += &format!("{rule} counter name {name}\n");
    }
    t += "}\n}\n";
    nft(&t).unwrap();
}

/// A TCP connection attempt from a program running as `uid`: `refused`,
/// `timeout` (the SYN left and nobody answered) or bash's error.
fn tcp_as(uid: u32, destination: &str) -> String {
    let (ip, port) = destination.rsplit_once(':').unwrap();
    let out = Command::new("timeout")
        .args(["1", "bash", "-c", &format!("exec 3<>/dev/tcp/{ip}/{port}")])
        .uid(uid)
        .gid(uid)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    match out.status.code() {
        Some(124) => "timeout".into(),
        _ if err.contains("Connection refused") => "refused".into(),
        _ => format!("{:?}: {err}", out.status.code()),
    }
}

/// A UDP datagram from a program running as `uid`: `sent` or bash's error.
fn udp_as(uid: u32, destination: &str) -> String {
    let (ip, port) = destination.rsplit_once(':').unwrap();
    let out = Command::new("timeout")
        .args(["1", "bash", "-c", &format!("echo x > /dev/udp/{ip}/{port}")])
        .uid(uid)
        .gid(uid)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        "sent".into()
    } else if err.contains("Operation not permitted") {
        "EPERM".into()
    } else {
        format!("{:?}: {err}", out.status.code())
    }
}

/// A TCP connection attempt of root with a socket mark.
fn tcp_marked(mark: u32, destination: &str) -> String {
    let addr: SocketAddr = destination.parse().unwrap();
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    s.set_mark(mark).unwrap();
    match s.connect_timeout(&addr.into(), Duration::from_millis(300)) {
        Ok(()) => "connected".into(),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => "refused".into(),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.raw_os_error() == Some(115) => "timeout".into(),
        Err(e) => format!("{e}"),
    }
}

#[test]
#[ignore = "needs root in a private network namespace"]
fn goldens_load_into_the_kernel() {
    private_netns();
    for (name, text) in GOLDENS {
        // A flowtable's devices must exist on Linux 6.1.
        for devices in text.lines().filter_map(|l| l.trim().strip_prefix("devices = { ")) {
            for d in devices.trim_end_matches(" }").split(", ") {
                links(&[d.trim_matches('"')]);
            }
        }
        nft(&format!("add table inet polywan\ndelete table inet polywan\n{text}"))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        nft_out(&["list", "table", "inet", "polywan"]);
    }
}

/// FR-POL-6, AS-62's kernel half: a terminal `user` policy's new
/// connections leave only through its tiers; other users are not
/// concerned.
#[test]
#[ignore = "needs root in a private network namespace"]
fn terminal_local_policy_rejects_outside_its_tiers() {
    private_netns();
    dummy("kr1", "10.71.1.2/24");
    dummy("kr2", "10.71.2.2/24");
    let cfg = resolved(
        "[[uplink]]\nname = \"a\"\ninterface = \"kr1\"\npriority = 1\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"b\"\ninterface = \"kr2\"\npriority = 1\n[uplink.ipv4]\n\
         [[policy]]\nname = \"backups\"\nscope = \"local\"\nuser = 34\nuplink = \"a\"\nfallback = \"block\"\n",
    );
    install(&nft::generate(&cfg, &Snapshot::from_config(&cfg)));
    observe(&[
        ("a", "oifname \"kr1\" tcp flags syn"),
        ("b", "oifname \"kr2\" tcp flags syn"),
    ]);
    assert_eq!(tcp_as(34, "10.71.2.1:80"), "refused", "through a non-member");
    assert_eq!(udp_as(34, "10.71.2.1:9"), "EPERM", "UDP through a non-member");
    assert_eq!(counters("obs")["b"], 0, "nothing of the policy's who left through b");
    assert_eq!(tcp_as(34, "10.71.1.1:80"), "timeout", "through its tier");
    assert!(counters("obs")["a"] >= 1);
    assert_eq!(tcp_as(4242, "10.71.2.1:80"), "timeout", "another user");
    assert!(counters("obs")["b"] >= 1);
}

/// The outcome of a datagram `socket` sends to `destination`: `sent`,
/// `EPERM` or the error.
fn sent(socket: &socket2::Socket, destination: &str, payload: &[u8]) -> String {
    let addr: SocketAddr = destination.parse().unwrap();
    match socket.send_to(payload, &addr.into()) {
        Ok(_) => "sent".into(),
        Err(e) if e.raw_os_error() == Some(1) => "EPERM".into(),
        Err(e) => format!("{e}"),
    }
}

/// A UDP socket of root bound to `local`.
fn udp_from(local: &str) -> socket2::Socket {
    let addr: SocketAddr = local.parse().unwrap();
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, None).unwrap();
    s.set_reuse_address(true).unwrap();
    s.bind(&addr.into()).unwrap();
    s
}

/// An ICMPv6 message of `kind` (type, then code 0, a zero checksum the
/// kernel fills in, and 20 zero bytes: room for a neighbour solicitation's
/// target) from root's raw socket to `destination`.
fn icmpv6(kind: u8, destination: &str) -> String {
    let s = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::RAW,
        Some(socket2::Protocol::ICMPV6),
    )
    .unwrap();
    let mut message = [0u8; 24];
    message[0] = kind;
    sent(&s, &format!("[{destination}]:0"), &message)
}

/// FR-POL-6, AS-62's kernel half: a terminal policy of root (uid 0, the
/// test's own user) to a, both families. Unmarked, its TCP through b is
/// refused and its UDP gets `EPERM`; packets carrying b's probe value,
/// b's path value or a selection value never meet the filter; traffic the
/// router needs passes whatever the policy: DHCP client datagrams (UDP 68
/// to 67, 546 to 547), neighbour solicitations, router solicitations and
/// multicast listener reports, broadcast and multicast destinations.
/// Conntrack leaves neighbour solicitations, router solicitations and
/// multicast listener reports untracked (measured on Linux 7.1; the echo
/// request is `new`), so the rejection, which needs `ct state new`, would
/// spare them without the filter's return for them: their passage is
/// checked, not that return; the DHCP and non-unicast sends are new
/// connections and depend on their returns.
#[test]
#[ignore = "needs root in a private network namespace"]
fn terminal_local_policy_spares_other_values_and_router_plumbing() {
    private_netns();
    dummy("kr8", "10.74.1.2/24");
    dummy("kr9", "10.74.2.2/24");
    sh("ip -6 addr add fd74:1::2/64 dev kr8 nodad && ip -6 addr add fd74:2::2/64 dev kr9 nodad");
    let cfg = resolved(
        "[[uplink]]\nname = \"a\"\ninterface = \"kr8\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\n\
         [[uplink]]\nname = \"b\"\ninterface = \"kr9\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\n\
         [[policy]]\nname = \"root\"\nscope = \"local\"\nuser = 0\nuplink = \"a\"\nfallback = \"block\"\n",
    );
    install(&nft::generate(&cfg, &Snapshot::from_config(&cfg)));
    // Root's packets only: the kernel's own multicast listener reports for
    // the new addresses have no owner.
    observe(&[("b", "oifname \"kr9\" meta skuid 0")]);
    let left = || counters("obs")["b"];
    let mask = cfg.routing.fwmark_mask;
    let b = uplink(&cfg, "b");

    // The policy holds for root's unmarked sockets.
    assert_eq!(tcp_marked(0, "10.74.2.1:80"), "refused", "unmarked");
    assert_eq!(sent(&udp_from("0.0.0.0:0"), "10.74.2.1:67", b"x"), "EPERM", "UDP to 67");
    assert_eq!(
        sent(&udp_from("[::]:0"), "[fd74:2::1]:547", b"x"),
        "EPERM",
        "UDP to 547"
    );
    assert_eq!(icmpv6(128, "fd74:2::1"), "EPERM", "an echo request");
    assert_eq!(left(), 0, "nothing of root's left through b");

    // Probe, path and selection values never meet the filter.
    let selection = FieldValue::selection(polywan::model::Number::new(1).unwrap(), true);
    for (what, value, port) in [
        ("b's probe", FieldValue::probe(b), 81),
        ("b's path", FieldValue::path(b), 82),
        ("a selection", selection, 83),
    ] {
        let before = left();
        assert_eq!(
            tcp_marked(mask.encode(value), &format!("10.74.2.1:{port}")),
            "timeout",
            "{what}"
        );
        assert!(left() > before, "{what} left through b");
    }

    // The router's plumbing passes.
    let before = left();
    assert_eq!(sent(&udp_from("0.0.0.0:68"), "10.74.2.1:67", b"x"), "sent", "DHCP");
    assert_eq!(sent(&udp_from("[::]:546"), "[fd74:2::1]:547", b"x"), "sent", "DHCPv6");
    for (what, kind) in [
        ("a neighbour solicitation", 135),
        ("a router solicitation", 133),
        ("a multicast listener report", 143),
    ] {
        assert_eq!(icmpv6(kind, "fd74:2::1"), "sent", "{what}");
    }
    let broadcast = udp_from("0.0.0.0:0");
    broadcast.set_broadcast(true).unwrap();
    assert_eq!(sent(&broadcast, "10.74.2.255:9", b"x"), "sent", "broadcast");
    let multicast = udp_from("[::]:0");
    multicast
        .set_multicast_if_v6(nix::net::if_::if_nametoindex("kr9").unwrap())
        .unwrap();
    assert_eq!(sent(&multicast, "[ff02::1]:9", b"x"), "sent", "multicast");
    assert_eq!(left(), before + 7, "the plumbing left through b");
}

/// FR-POL-6, AS-62's kernel half: a terminal group policy to a declared
/// before a terminal policy of root to b. Root's sockets carrying the
/// group's value meet the group policy's filter (refused through b);
/// those carrying another group's value, which no policy names, meet the
/// `user` policy's (refused through a), like unmarked ones.
#[test]
#[ignore = "needs root in a private network namespace"]
fn terminal_group_and_user_policies_filter_their_own_values() {
    private_netns();
    dummy("kr10", "10.74.3.2/24");
    dummy("kr11", "10.74.4.2/24");
    let cfg = resolved(
        "[[uplink]]\nname = \"a\"\ninterface = \"kr10\"\npriority = 1\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"b\"\ninterface = \"kr11\"\npriority = 1\n[uplink.ipv4]\n\
         [[policy]]\nname = \"sync\"\nscope = \"local\"\nunit = \"sync.service\"\nuplink = \"a\"\nfallback = \"block\"\n\
         [[policy]]\nname = \"root\"\nscope = \"local\"\nuser = 0\nuplink = \"b\"\nfallback = \"block\"\n",
    );
    install(&nft::generate(&cfg, &Snapshot::from_config(&cfg)));
    let mask = cfg.routing.fwmark_mask;
    let group = |n| mask.encode(FieldValue::group(polywan::model::Number::new(n).unwrap()));
    // The group policy's number is 1, the first declared. nftables 1.0.6
    // lists a contiguous mask as a prefix (`meta mark 0xa1000000/8`),
    // later versions as `& mask == value`.
    let chain = nft_out(&["list", "chain", "inet", "polywan", "local_policies"]);
    let value = format!("{:#010x}", group(1));
    assert!(
        chain.contains(&format!("== {value}")) || chain.contains(&format!("mark {value}/")),
        "group 1 is sync's: {chain}"
    );
    assert_eq!(
        tcp_marked(group(1), "10.74.4.1:80"),
        "refused",
        "sync's value through b"
    );
    assert_eq!(
        tcp_marked(group(1), "10.74.3.1:80"),
        "timeout",
        "sync's value through a"
    );
    assert_eq!(
        tcp_marked(group(2), "10.74.3.1:80"),
        "refused",
        "another group's value through a"
    );
    assert_eq!(
        tcp_marked(group(2), "10.74.4.1:80"),
        "timeout",
        "another group's value through b"
    );
    assert_eq!(tcp_marked(0, "10.74.3.1:80"), "refused", "unmarked through a");
}

const KILL_SWITCH: &str = "[routing]\noverlay_kill_switch = true\n\
    [[uplink]]\nname = \"a\"\ninterface = \"kr3\"\npriority = 1\n[uplink.ipv4]\n\
    [[uplink]]\nname = \"b\"\ninterface = \"kr4\"\npriority = 1\n[uplink.ipv4]\n\
    [[overlay]]\ninterface = \"krwg\"\nbootstrap_dns = true\n\
    [[strategy]]\nname = \"s\"\ntiers = [[\"a\"], [\"b\"]]\n\
    [[policy]]\nname = \"vpn\"\nscope = \"local\"\nuser = 1000\nprotocol = \"udp\"\ndestination_port = 1194\nstrategy = \"s\"\n";

/// FR-KS-2, FR-KS-3: the output stage rejects router traffic leaving an
/// uplink, except its own probes, a transport and connections a policy
/// authorised (FR-KS-4).
#[test]
#[ignore = "needs root in a private network namespace"]
fn kill_switch_output_stage_and_its_exceptions() {
    private_netns();
    dummy("kr3", "10.72.1.2/24");
    dummy("kr4", "10.72.2.2/24");
    let cfg = resolved(KILL_SWITCH);
    let mask = cfg.routing.fwmark_mask;
    let mut snap = Snapshot::from_config(&cfg);
    let transport = nft::transport_masks(mask)[0];
    snap.transports.insert(transport, [0xca6c].into());
    install(&nft::generate(&cfg, &snap));
    observe(&[("b", "oifname \"kr4\"")]);
    let b = uplink(&cfg, "b");
    let a = uplink(&cfg, "a");
    let rejected = || counters("polywan")[&format!("ks_output_{b}_ipv4")];
    let left = || counters("obs")["b"];
    assert_eq!(tcp_marked(0, "10.72.2.1:80"), "refused", "unauthorised");
    assert_eq!(rejected(), 1);
    let before = left();
    assert_eq!(
        tcp_marked(mask.encode(FieldValue::probe(b)), "10.72.2.1:81"),
        "timeout",
        "b's probe"
    );
    assert_eq!(tcp_marked(0xca6c, "10.72.2.1:82"), "timeout", "the transport");
    assert!(left() >= before + 2);
    assert_eq!(rejected(), 1);
    assert_eq!(
        tcp_marked(mask.encode(FieldValue::probe(a)), "10.72.2.1:83"),
        "refused",
        "another uplink's probe"
    );
    assert_eq!(
        udp_as(1000, "10.72.2.1:1194"),
        "sent",
        "authorised by its policy's label"
    );
    assert_eq!(udp_as(4242, "10.72.2.1:1194"), "EPERM", "no policy");
    assert_eq!(
        counters("polywan")[&format!("ks_post_{b}_ipv4")],
        0,
        "nothing reached the final drop"
    );
}

/// The elements of a record set: each key's parts as text, with its
/// packets.
fn record(set: &str) -> BTreeMap<String, u64> {
    let v: serde_json::Value = serde_json::from_str(&nft_out(&["-j", "list", "set", "inet", "polywan", set])).unwrap();
    v["nftables"][1]["set"]["elem"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            let key: Vec<String> = e["elem"]["val"]["concat"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().map_or_else(|| p.to_string(), str::to_owned))
                .collect();
            (key.join(" "), e["elem"]["counter"]["packets"].as_u64().unwrap())
        })
        .collect()
}

/// FR-KS-9, design note 9 D10: the output stage records each rejected
/// packet's destination with the mark's bits outside the field, counting
/// the packets; a full record set keeps rejecting, the reject's counter
/// counting what the set could not record.
#[test]
#[ignore = "needs root in a private network namespace"]
fn kill_switch_records_rejected_destinations() {
    private_netns();
    let text = KILL_SWITCH.replace("kr3", "kr5").replace("kr4", "kr6");
    dummy("kr5", "10.73.1.2/24");
    dummy("kr6", "10.73.2.2/24");
    let cfg = resolved(&text);
    install(&nft::generate(&cfg, &Snapshot::from_config(&cfg)));
    let b = uplink(&cfg, "b");
    assert_eq!(tcp_marked(0x1234, "10.73.2.1:443"), "refused");
    assert_eq!(udp_as(4242, "10.73.2.1:1194"), "EPERM");
    assert_eq!(udp_as(4242, "10.73.2.1:1194"), "EPERM");
    let seen = record("rejected_output_v4");
    assert_eq!(seen["kr6 10.73.2.1 tcp 443 4660"], 1, "{seen:?}");
    assert_eq!(seen["kr6 10.73.2.1 udp 1194 0"], 2, "{seen:?}");
    assert_eq!(seen.len(), 2);
    sh("ping -c 1 -W 1 10.73.2.1 >/dev/null 2>&1 || true");
    assert_eq!(record("rejected_output_v4_proto")["kr6 10.73.2.1 icmp 0"], 1);
    // Fill the set: every packet is still rejected.
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let full = nft::RECORD_SIZE as u16 + 10;
    let refused = (1..=full)
        .filter(|p| socket.send_to(b"x", ("10.73.2.1", 20_000 + p)).is_err())
        .count();
    assert_eq!(refused, usize::from(full));
    assert_eq!(record("rejected_output_v4").len(), nft::RECORD_SIZE as usize);
    assert_eq!(
        counters("polywan")[&format!("ks_output_{b}_ipv4")],
        4 + u64::from(full),
        "every packet rejected"
    );
    assert_eq!(counters("polywan")[&format!("ks_post_{b}_ipv4")], 0);
}

/// A TCP segment with `flags` (0x02 SYN, 0x04 RST, 0x14 RST and ACK) from
/// a raw socket marked `mark`, in the network namespace of `pid` when
/// given: `sent`, or `EPERM` when a filter rejected it on its way out.
fn raw_tcp(pid: Option<u32>, destination: &str, flags: u8, mark: u32) -> String {
    let addr: SocketAddr = destination.parse().unwrap();
    let family = if addr.is_ipv4() { "AF_INET" } else { "AF_INET6" };
    let (ip, port) = (addr.ip(), addr.port());
    // SO_MARK is 36 on Linux (not every python3 names it).
    let script = [
        "import socket, struct".to_owned(),
        format!("s = socket.socket(socket.{family}, socket.SOCK_RAW, socket.IPPROTO_TCP)"),
        format!("s.setsockopt(socket.SOL_SOCKET, 36, {mark})"),
        format!(
            "h = struct.pack('!HHIIBBHHH', 40000, {port}, 1, {}, 5 << 4, {flags}, 1024, 0, 0)",
            u8::from(flags & 0x10 != 0)
        ),
        "try:".to_owned(),
        format!("    s.sendto(h, ('{ip}', 0))"),
        "    print('sent')".to_owned(),
        "except PermissionError:".to_owned(),
        "    print('EPERM')".to_owned(),
    ]
    .join("\n");
    let mut cmd = match pid {
        Some(p) => {
            let mut c = Command::new("nsenter");
            c.args(["-t", &p.to_string(), "-n", "python3", "-c", &script]);
            c
        }
        None => {
            let mut c = Command::new("python3");
            c.args(["-c", &script]);
            c
        }
    };
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// FR-KS-9: TCP resets the output and forward stages block are neither
/// recorded nor counted (the kernel sends a closed socket's resets without
/// the socket's mark, a declared transport's included); a reset carrying
/// an authorised mark still leaves, and a SYN is still recorded and
/// counted. The output stage in both families, the forward stage in IPv4
/// (the reset's rule matches no family).
#[test]
#[ignore = "needs root in a private network namespace"]
fn kill_switch_blocks_resets_without_recording_them() {
    private_netns();
    dummy("kr10", "10.74.1.2/24");
    dummy("kr11", "10.74.2.2/24");
    sh("ip -6 addr add 2001:db8:74::2/64 dev kr11 nodad");
    let client = Client::start();
    sh("sysctl -qw net.ipv4.conf.all.forwarding=1");
    sh("ip route replace 203.0.113.0/24 via 10.74.2.1 dev kr11 onlink");
    let cfg = resolved(
        "[routing]\noverlay_kill_switch = true\n\
         [[downlink]]\ninterface = \"krlan\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"kr10\"\npriority = 1\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"b\"\ninterface = \"kr11\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"none\"\n\
         [[overlay]]\ninterface = \"krwg3\"\n",
    );
    let mut snap = Snapshot::from_config(&cfg);
    snap.transports
        .insert(nft::transport_masks(cfg.routing.fwmark_mask)[0], [0xca6c].into());
    install(&nft::generate(&cfg, &snap));
    observe(&[("rst", "oifname \"kr11\" tcp flags & rst == rst")]);
    let b = uplink(&cfg, "b");
    let counted = |stage: &str, f: &str| counters("polywan")[&format!("ks_{stage}_{b}_{f}")];
    for flags in [0x04, 0x14] {
        assert_eq!(raw_tcp(None, "10.74.2.1:443", flags, 0), "EPERM", "{flags:#x}");
        assert_eq!(raw_tcp(None, "[2001:db8:74::1]:443", flags, 0), "EPERM", "{flags:#x}");
        assert_eq!(raw_tcp(Some(client.0.id()), "203.0.113.5:443", flags, 0), "sent");
    }
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(counters("obs")["rst"], 0, "no reset left");
    for set in ["rejected_output_v4", "rejected_output_v6", "rejected_forward_v4"] {
        assert!(record(set).is_empty(), "{set}: {:?}", record(set));
    }
    for (stage, f) in [
        ("output", "ipv4"),
        ("output", "ipv6"),
        ("forward", "ipv4"),
        ("post", "ipv4"),
        ("post", "ipv6"),
    ] {
        assert_eq!(counted(stage, f), 0, "{stage} {f}");
    }
    // A reset with the transport's mark passes, like the rest of it.
    assert_eq!(raw_tcp(None, "10.74.2.1:443", 0x04, 0xca6c), "sent");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(counters("obs")["rst"], 1, "the transport's reset left");
    // A SYN is still recorded and counted, in both stages.
    assert_eq!(raw_tcp(None, "10.74.2.1:443", 0x02, 0), "EPERM");
    assert_eq!(raw_tcp(Some(client.0.id()), "203.0.113.5:443", 0x02, 0), "sent");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(record("rejected_output_v4")["kr11 10.74.2.1 tcp 443 0"], 1);
    assert_eq!(record("rejected_forward_v4")["kr11 203.0.113.5 tcp 443 0"], 1);
    assert_eq!((counted("output", "ipv4"), counted("forward", "ipv4")), (1, 1));
    sh("ip route del 203.0.113.0/24");
}

/// `1m35s92ms` in milliseconds.
fn parse_duration(text: &str) -> u64 {
    let mut total = 0;
    let mut n = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(d) = c.to_digit(10) {
            n = n * 10 + u64::from(d);
            continue;
        }
        let unit = match c {
            'd' => 86_400_000,
            'h' => 3_600_000,
            'm' if chars.peek() == Some(&'s') => {
                chars.next();
                1
            }
            'm' => 60_000,
            's' => 1000,
            _ => panic!("{text}"),
        };
        total += n * unit;
        n = 0;
    }
    total
}

/// The remaining time of a window set's IPv4 element, in milliseconds.
fn expires(set: &str) -> Option<u64> {
    let text = nft_out(&["list", "set", "inet", "polywan", set]);
    let after = text.split("ipv4 timeout 2m expires ").nth(1)?;
    Some(parse_duration(after.split([',', ' ', '\n', '}']).next().unwrap()))
}

/// FR-KS-7: a replacement, and an element transaction, re-add each window
/// element with its timeout and the expiry of its deadline; the kernel
/// honours it (Linux 6.1 with nftables 1.0.6 included); an element past its
/// deadline is not added again.
#[test]
#[ignore = "needs root in a private network namespace"]
fn windows_keep_their_remaining_time() {
    private_netns();
    let cfg = resolved(KILL_SWITCH);
    let b = uplink(&cfg, "b");
    let mut snap = Snapshot::from_config(&cfg);
    let t0 = now();
    snap.windows = vec![
        Window {
            kind: WindowKind::Portal(b),
            timeout_ms: 120_000,
            deadline_ms: t0 + 100_000,
        },
        Window {
            kind: WindowKind::Bootstrap(cfg.overlays[0].id),
            timeout_ms: 120_000,
            deadline_ms: t0 + 50_000,
        },
    ];
    let table = nft::generate(&cfg, &snap);
    nft(&table.transaction(now())).unwrap();
    let portal = format!("portal_{b}");
    let first = expires(&portal).unwrap();
    assert!((97_000..=100_000).contains(&first), "{first}");
    let boot = expires("bootstrap").unwrap();
    assert!((47_000..=50_000).contains(&boot), "{boot}");
    std::thread::sleep(Duration::from_millis(1500));
    // The replacement carries the deadline's remaining time, not the
    // window's length.
    nft(&table.transaction(now())).unwrap();
    let again = expires(&portal).unwrap();
    assert!(again + 1400 <= first && again >= 95_000, "{first} then {again}");
    nft(&table
        .elements_transaction(std::slice::from_ref(&portal), now())
        .unwrap())
    .unwrap();
    let elements = expires(&portal).unwrap();
    assert!(elements <= again && elements >= 95_000, "{again} then {elements}");
    // Past its deadline, an element is not written again.
    nft(&table.transaction(t0 + 100_000)).unwrap();
    assert_eq!(expires(&portal), None);
}

/// A client namespace on the other end of veth `krlan`.
struct Client(Child);

impl Client {
    fn start() -> Client {
        let _ = Command::new("ip")
            .args(["link", "del", "krlan"])
            .stderr(Stdio::null())
            .status();
        let child = unshared_sleeper();
        let pid = child.id();
        sh(&format!(
            "ip link add krlan type veth peer name krc && ip link set krc netns {pid}"
        ));
        sh("ip addr add 10.9.0.1/24 dev krlan && ip link set krlan up");
        sh(&format!(
            "nsenter -t {pid} -n sh -c 'ip link set lo up && ip addr add 10.9.0.2/24 dev krc && ip link set krc up && ip route add default via 10.9.0.1'"
        ));
        Client(child)
    }

    fn udp(&self, destination: &str) {
        let (ip, port) = destination.rsplit_once(':').unwrap();
        sh(&format!(
            "nsenter -t {} -n bash -c 'echo x > /dev/udp/{ip}/{port}' || true",
            self.0.id()
        ));
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// FR-KS-1 (Mythos L3): with the kill switch on, a device in an identity
/// conflict with a declared uplink is guarded: forwarded traffic that a
/// main-table route sends through it is recorded, counted and rejected.
/// Control: the same device not in the conflicted set lets it out.
#[test]
#[ignore = "needs root in a private network namespace"]
fn kill_switch_guards_a_device_in_an_identity_conflict() {
    private_netns();
    dummy("kr7", "10.73.3.2/24");
    dummy("kr8", "10.73.4.2/24");
    let client = Client::start();
    sh("sysctl -qw net.ipv4.conf.all.forwarding=1");
    // A hostile network's longer route through the conflicted device.
    sh("ip route replace 203.0.113.0/24 via 10.73.4.1 dev kr8 onlink");
    let cfg = resolved(
        "[routing]\noverlay_kill_switch = true\n\
         [[downlink]]\ninterface = \"krlan\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"kr7\"\npriority = 1\n[uplink.ipv4]\n\
         [[overlay]]\ninterface = \"krwg3\"\n",
    );
    observe(&[("left", "oifname \"kr8\"")]);
    // Control: kr8 unknown to PolyWAN leaves the kill switch's stages.
    install(&nft::generate(&cfg, &Snapshot::from_config(&cfg)));
    client.udp("203.0.113.7:5000");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(counters("obs")["left"], 1, "control: {:?}", counters("polywan"));
    // kr8 in an identity conflict: rejected.
    let mut snap = Snapshot::from_config(&cfg);
    snap.conflicted.insert("kr8".into());
    install(&nft::generate(&cfg, &snap));
    client.udp("203.0.113.7:5001");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(counters("obs")["left"], 1, "{:?}", counters("polywan"));
    assert_eq!(counters("polywan")["ks_forward_conflict_ipv4"], 1);
    let record = nft_out(&["list", "set", "inet", "polywan", "rejected_forward_v4"]);
    assert!(record.contains("\"kr8\" . 203.0.113.7"), "{record}");
    sh("ip route del 203.0.113.0/24");
}

/// PK6-F1, FR-KS-4, FR-UDP-2: during a portal-login window an unclaimed
/// forwarded UDP connection carries W, F and R, and passes the forward
/// stage; once the window's element is gone, a new one is rejected.
#[test]
#[ignore = "needs root in a private network namespace"]
fn portal_window_labels_unclaimed_forwarded_udp() {
    private_netns();
    dummy("kr5", "10.73.1.2/24");
    dummy("kr6", "10.73.2.2/24");
    let client = Client::start();
    sh("sysctl -qw net.ipv4.conf.all.forwarding=1");
    sh("ip route replace 203.0.113.0/24 via 10.73.2.1 dev kr6 onlink");
    let cfg = resolved(
        "[routing]\noverlay_kill_switch = true\n\
         [[downlink]]\ninterface = \"krlan\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"kr5\"\npriority = 1\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"b\"\ninterface = \"kr6\"\npriority = 1\n[uplink.ipv4]\n\
         [[overlay]]\ninterface = \"krwg2\"\n",
    );
    let b = uplink(&cfg, "b");
    let mut snap = Snapshot::from_config(&cfg);
    snap.windows.push(Window {
        kind: WindowKind::Portal(b),
        timeout_ms: 120_000,
        deadline_ms: now() + 100_000,
    });
    install(&nft::generate(&cfg, &snap));
    observe(&[
        ("labelled", "oifname \"kr6\" ct label 63 ct label 64 ct label 127"),
        ("left", "oifname \"kr6\""),
    ]);
    client.udp("203.0.113.5:5000");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(counters("obs")["labelled"], 1, "{:?}", counters("polywan"));
    // The window closes: a new unclaimed connection is rejected.
    nft(&format!("flush set inet polywan portal_{b}\n")).unwrap();
    client.udp("203.0.113.5:5001");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(counters("obs")["left"], 1);
    assert_eq!(counters("polywan")[&format!("ks_forward_{b}_ipv4")], 1);
    assert_eq!(counters("polywan")["fw_ks_0_ipv4"], 1);
    assert_eq!(counters("polywan")["fw_seen_0_ipv4"], 2);
    assert_eq!(counters("polywan")["fw_left_0_ipv4"], 1);
    sh("ip route del 203.0.113.0/24");
}

/// FR-FW-7 (§4.7 step 4.1): new forwarded connections are counted in the
/// forward hook before other firewalls, so a connection the router
/// redirects to itself (a DNS redirect to a local resolver) is neither
/// seen nor left, and one a foreign forward chain drops is seen and never
/// leaves.
#[test]
#[ignore = "needs root in a private network namespace"]
fn forwarded_counts_leave_out_redirected_connections() {
    private_netns();
    dummy("kr7", "10.73.3.2/24");
    let client = Client::start();
    sh("sysctl -qw net.ipv4.conf.all.forwarding=1");
    sh("ip route replace 203.0.113.0/24 via 10.73.3.1 dev kr7 onlink");
    let cfg = resolved(
        "[[downlink]]\ninterface = \"krlan\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"kr7\"\npriority = 1\n[uplink.ipv4]\n",
    );
    install(&nft::generate(&cfg, &Snapshot::from_config(&cfg)));
    nft("add table ip pk6redir\ndelete table ip pk6redir\n\
         table ip pk6redir {\nchain pre {\ntype nat hook prerouting priority -100;\nudp dport 53 redirect\n}\n}\n")
    .unwrap();
    let seen_left = || {
        let c = counters("polywan");
        (c["fw_seen_0_ipv4"], c["fw_left_0_ipv4"])
    };
    client.udp("203.0.113.5:53");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(seen_left(), (0, 0), "redirected to the router");
    client.udp("203.0.113.5:5000");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(seen_left(), (1, 1), "forwarded");
    // Docker's FORWARD chain with policy drop.
    nft("add table ip pk6drop\ndelete table ip pk6drop\n\
         table ip pk6drop {\nchain FORWARD {\ntype filter hook forward priority 0; policy drop;\n}\n}\n")
    .unwrap();
    client.udp("203.0.113.5:5001");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(seen_left(), (2, 1), "dropped by another firewall");
    nft("delete table ip pk6drop\ndelete table ip pk6redir\n").unwrap();
    sh("ip route del 203.0.113.0/24");
}

/// The readiness barrier (`nftctl::assigns`) finds the generator's own
/// assignments in the kernel's listing, with both families managed and one
/// (PK6-F7).
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn readiness_barrier_reads_the_generated_assignments() {
    private_netns();
    for text in [
        "[[downlink]]\ninterface = \"lan\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n\
         [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n",
        "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n\
         [[overlay]]\ninterface = \"wg0\"\n",
    ] {
        let cfg = resolved(text);
        let mask = cfg.routing.fwmark_mask;
        install(&nft::generate(&cfg, &Snapshot::from_config(&cfg)));
        let listing = nftctl::table(&nft_path()).await.unwrap().unwrap();
        for u in &cfg.uplinks {
            for f in Family::ALL {
                for v in &cfg.uplinks {
                    let found = nftctl::assigns(
                        &listing.structure,
                        f.key(),
                        &u.identity.to_string(),
                        mask.encode(FieldValue::path(v.id)),
                    );
                    assert_eq!(found, u.id == v.id && u.path(f).is_some(), "{} {f} {}", u.name, v.name);
                }
            }
        }
        // The listing of an installed table compares equal to the next one,
        // and its runtime sets hold the desired elements (FR-REC-6).
        let again = nftctl::table(&nft_path()).await.unwrap().unwrap();
        assert_eq!(listing, again);
        let table = nft::generate(&cfg, &Snapshot::from_config(&cfg));
        assert!(nftctl::element_drift(&table, &again.elements, now()).is_empty());
    }
}

/// External firewall mode (FR-FW-2, FR-KS-8, design D11): every golden
/// table, loaded and listed by this nftables, compares equal to its
/// derivation, an administrator's additions included; a table exported
/// before the ids, the lines, the policies or the kill switch changed does
/// not.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn external_comparison_finds_stale_tables() {
    use polywan::external::{self, Mismatch};
    private_netns();
    let compare = async |loaded: &Resolved, now: &Resolved| {
        install(&nft::generate(loaded, &Snapshot::from_config(loaded)));
        let listing = nftctl::table(&nft_path()).await.unwrap().unwrap();
        let snap = Snapshot::from_config(now);
        external::compare(now, &snap, &nft::generate(now, &snap), &listing.structure, false)
    };
    for (name, text) in [
        ("dual", include_str!("golden/dual.toml")),
        ("policies", include_str!("golden/policies.toml")),
        ("ks-router", include_str!("golden/ks-router.toml")),
        ("ks-laptop", include_str!("golden/ks-laptop.toml")),
        ("ks-ipv4", include_str!("golden/ks-ipv4.toml")),
        ("external", include_str!("golden/external.toml")),
    ] {
        let cfg = resolved(text);
        assert_eq!(compare(&cfg, &cfg).await, [], "{name}");
    }
    // The user policies' field values edited in the loaded table.
    let laptop = resolved(include_str!("golden/ks-laptop.toml"));
    let snap = Snapshot::from_config(&laptop);
    install(&nft::generate(&laptop, &snap));
    nft("flush set inet polywan user_fields\nadd element inet polywan user_fields { 0x00000000 }\n").unwrap();
    let listing = nftctl::table(&nft_path()).await.unwrap().unwrap();
    let found = external::compare(
        &laptop,
        &snap,
        &nft::generate(&laptop, &snap),
        &listing.structure,
        false,
    );
    assert!(
        found.iter().any(|m| matches!(m, Mismatch::Policies { .. })),
        "{found:?}"
    );
    let base = "[[downlink]]\ninterface = \"pk6lan\"\n\
        [[uplink]]\nname = \"a\"\ninterface = \"pk6a\"\npriority = 1\n[uplink.ipv4]\n\
        [[uplink]]\nname = \"b\"\ninterface = \"pk6b\"\npriority = 1\n[uplink.ipv4]\n";
    let web = "[[policy]]\nname = \"web\"\nprotocol = \"tcp\"\ndestination_port = 443\nuplink = \"b\"\n";
    let dns = "[[policy]]\nname = \"dns\"\nprotocol = \"udp\"\ndestination_port = 53\nuplink = \"a\"\n";
    let loaded = resolved(&format!("{base}{web}{dns}"));
    // An administrator's own rules and chains are no difference.
    install(&nft::generate(&loaded, &Snapshot::from_config(&loaded)));
    nft("add rule inet polywan prerouting meta mark 0x1 counter\nadd rule inet polywan prerouting meta skuid 1000 counter\n\
         add chain inet polywan mine\nadd rule inet polywan mine counter\n")
        .unwrap();
    let listing = nftctl::table(&nft_path()).await.unwrap().unwrap();
    let snap = Snapshot::from_config(&loaded);
    assert_eq!(
        external::compare(
            &loaded,
            &snap,
            &nft::generate(&loaded, &snap),
            &listing.structure,
            false
        ),
        []
    );
    // The lines declared in the other order: other ids (a reset state
    // directory), and other label bits in the policies.
    let swapped = "[[downlink]]\ninterface = \"pk6lan\"\n\
        [[uplink]]\nname = \"b\"\ninterface = \"pk6b\"\npriority = 1\n[uplink.ipv4]\n\
        [[uplink]]\nname = \"a\"\ninterface = \"pk6a\"\npriority = 1\n[uplink.ipv4]\n";
    let now = resolved(&format!("{swapped}{web}{dns}"));
    assert_eq!(uplink(&now, "a").get(), 2);
    let found = compare(&loaded, &now).await;
    assert!(found.contains(&Mismatch::StaleId {
        line: "a".into(),
        interface: "pk6a".into(),
        listed: 1,
        id: 2
    }));
    assert!(
        found.iter().any(|m| matches!(m, Mismatch::Policies { .. })),
        "{found:?}"
    );
    // A line added after the export.
    let added =
        format!("{base}[[uplink]]\nname = \"c\"\ninterface = \"pk6c\"\npriority = 1\n[uplink.ipv4]\n{web}{dns}");
    assert_eq!(
        compare(&loaded, &resolved(&added)).await,
        [Mismatch::Missing { line: "c".into() }]
    );
    // A line removed, with its policy.
    let removed = format!(
        "[[downlink]]\ninterface = \"pk6lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"pk6a\"\npriority = 1\n[uplink.ipv4]\n{dns}"
    );
    let found = compare(&loaded, &resolved(&removed)).await;
    assert_eq!(
        found[0],
        Mismatch::UnknownInterface {
            interface: "pk6b".into(),
            listed: 2
        },
        "{found:?}"
    );
    // A downlink renamed after the export: the policies' interface set.
    let renamed = format!("{}{web}{dns}", base.replace("pk6lan", "pk6lan2"));
    assert_eq!(
        compare(&loaded, &resolved(&renamed)).await,
        [Mismatch::Policies {
            policy: Some("web".into())
        }]
    );
    // The policies reordered.
    assert_eq!(
        compare(&loaded, &resolved(&format!("{base}{dns}{web}"))).await,
        [Mismatch::Policies {
            policy: Some("dns".into())
        }]
    );
    // The kill switch turned on after the export.
    let ks = resolved(&format!(
        "[routing]\noverlay_kill_switch = true\n{base}[[overlay]]\ninterface = \"pk6wg\"\n{web}{dns}"
    ));
    let plain = resolved(&format!("{base}[[overlay]]\ninterface = \"pk6wg\"\n{web}{dns}"));
    assert!(compare(&plain, &ks).await.contains(&Mismatch::Stages));
    // FR-KS-1: a device in an identity conflict since the export.
    install(&nft::generate(&ks, &Snapshot::from_config(&ks)));
    let listing = nftctl::table(&nft_path()).await.unwrap().unwrap();
    let mut snap = Snapshot::from_config(&ks);
    snap.conflicted.insert("pk6z".into());
    let found = external::compare(&ks, &snap, &nft::generate(&ks, &snap), &listing.structure, false);
    assert_eq!(found, [Mismatch::Conflicted], "{found:?}");
}

/// The listing of PolyWAN's table as JSON objects, with their handles.
fn listed() -> Vec<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(&nft_out(&["-j", "list", "table", "inet", "polywan"])).unwrap();
    v["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o.get("metainfo").is_none())
        .cloned()
        .collect()
}

/// The name of a listed object, if it is a counter, set, flowtable or
/// chain.
fn object_name(o: &serde_json::Value) -> Option<String> {
    ["counter", "set", "flowtable", "chain"]
        .into_iter()
        .find_map(|k| o.get(k).and_then(|x| x["name"].as_str()).map(|n| format!("{k} {n}")))
}

/// FR-OFL-2, FR-OFL-5 (design note 11 D2, D4), on this kernel and
/// nftables: the offload objects load; the retirement empties every
/// evidence set by replacing it, re-creates the offload objects with the
/// same structure, and leaves every other object as it was (the same
/// handles: never re-created), the failure counters included; the listing
/// recorded before it still compares equal after it (FR-REC-6), the
/// evidence excluded; and the retirement's change applies on the installed
/// table only.
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn retirement_replaces_the_offload_objects_only() {
    private_netns();
    links(&["ko-lan", "ko-p1", "ko-gst", "ko-wan", "ko-ppp", "ko-eth"]);
    let cfg = resolved(
        "[routing]\noverlay_kill_switch = true\n\
         [[downlink]]\ninterface = \"ko-lan\"\n[[downlink]]\ninterface = \"ko-gst\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"ko-wan\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"none\"\n\
         [[uplink]]\nname = \"b\"\ninterface = \"ko-ppp\"\npriority = 2\n[uplink.ipv4]\n\
         [[overlay]]\ninterface = \"ko-wg\"\n",
    );
    let mut snap = Snapshot::from_config(&cfg);
    let id = |name| nft::End::Uplink([uplink(&cfg, name)].into());
    snap.offload = Some(nft::OffloadPlan {
        devices: ["ko-lan", "ko-p1", "ko-gst", "ko-wan", "ko-ppp", "ko-eth"]
            .into_iter()
            .map(String::from)
            .collect(),
        ends: [
            ("ko-lan".to_owned(), nft::End::Downlink),
            ("ko-gst".to_owned(), nft::End::Downlink),
            ("ko-ppp".to_owned(), id("b")),
            ("ko-wan".to_owned(), id("a")),
        ]
        .into(),
        ..Default::default()
    });
    let table = Arc::new(nft::generate(&cfg, &snap));
    install(&table);
    let recorded = nftctl::table(&nft_path()).await.unwrap().unwrap();
    let before = listed();
    let evidence: Vec<&str> = table
        .sets
        .iter()
        .map(|s| s.name.as_str())
        .filter(|s| nft::evidence_set(s))
        .collect();
    assert_eq!(evidence.len(), 32);
    // A sentinel in every evidence set, as the dataplane would write it.
    let sentinels: String = evidence
        .iter()
        .map(|s| {
            let tuple = if s.contains("_4") {
                "192.0.2.1 . 192.0.2.2 . 1 . 2"
            } else {
                "2001:db8::1 . 2001:db8::2 . 1 . 2"
            };
            format!("add element inet polywan {s} {{ {tuple} . \"ko-wan\" }}\n")
        })
        .collect();
    nft(&sentinels).unwrap();
    let count = |set: &str| {
        let v: serde_json::Value =
            serde_json::from_str(&nft_out(&["-j", "list", "set", "inet", "polywan", set])).unwrap();
        v["nftables"][1]["set"]["elem"].as_array().map_or(0, Vec::len)
    };
    assert!(evidence.iter().all(|s| count(s) == 1));
    // The status's occupancy counts them by PolyWAN's own dump (design
    // note 11 D12).
    let elements = async |set: &str| {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        polywan::netlink::nftables::count_elements(nft::TABLE, set, deadline)
            .await
            .unwrap()
    };
    for s in &evidence {
        assert_eq!(elements(s).await, 1, "{s}");
    }
    let change = nft::Change::retirement(Some(&table), &table, false).unwrap();
    assert_eq!(change, nft::Change::Retire(Arc::clone(&table)));
    nft(&change.render(now()).unwrap()).unwrap();
    for s in &evidence {
        assert_eq!(count(s), 0, "{s}");
        assert_eq!(elements(s).await, 0, "{s}");
    }
    // A dump over many datagrams.
    let many: Vec<String> = (0..3000u32)
        .map(|i| format!("10.0.{}.{} . 192.0.2.2 . 1 . 2 . \"ko-wan\"", i >> 8, i & 255))
        .collect();
    let v4 = evidence.iter().find(|s| s.contains("_4")).unwrap();
    nft(&format!("add element inet polywan {v4} {{ {} }}\n", many.join(", "))).unwrap();
    assert_eq!(elements(v4).await, 3000);
    nft(&format!("flush set inet polywan {v4}\n")).unwrap();
    let after = listed();
    // Every object other than the offload ones keeps its handle; the
    // offload objects come back with the same definitions.
    let handles = |l: &[serde_json::Value]| -> BTreeMap<String, serde_json::Value> {
        l.iter()
            .filter_map(|o| {
                let name = object_name(o)?;
                let kind = name.split(' ').next().unwrap();
                Some((name.clone(), o[kind]["handle"].clone()))
            })
            .collect()
    };
    let (b, a) = (handles(&before), handles(&after));
    assert_eq!(b.keys().collect::<Vec<_>>(), a.keys().collect::<Vec<_>>());
    for (name, handle) in &b {
        let offload = name == "flowtable ofl_ft"
            || name.strip_prefix("chain ").is_some_and(nft::offload_chain)
            || name.strip_prefix("set ").is_some_and(nft::evidence_set);
        assert_eq!(offload, a[name] != *handle, "{name}");
    }
    assert!(b.contains_key("counter ofl_f_o_0_4tcp"));
    let again = nftctl::table(&nft_path()).await.unwrap().unwrap();
    assert_eq!(again.structure, recorded.structure, "the recorded listing stays valid");
    // FR-CT-2: the flowtable is PolyWAN's own.
    let flowtables = nftctl::flowtables(&nft_path()).await.unwrap();
    assert!(
        polywan::checks::flowtables(
            &flowtables,
            &cfg,
            &polywan::identify::Identification::configured(&cfg),
            &Default::default()
        )
        .errors()
        .is_empty()
    );
    // The removal by fixed names (FR-OFL-9, design note 11 D10): the
    // flowtable goes, the base chains are empty, the per-slot chains and
    // the evidence sets stay; the read-back tells it.
    assert!(again.holds_flowtable());
    nft(&nft::offload_removal()).unwrap();
    let removed = nftctl::table(&nft_path()).await.unwrap().unwrap();
    assert!(!removed.holds_flowtable());
    let left = handles(&listed());
    assert!(!left.contains_key("flowtable ofl_ft"));
    assert!(left.contains_key("chain ofl_a_0") && left.contains_key("set ofl_o_0_4tcp"));
    for c in nft::OFFLOAD_REMOVAL_CHAINS {
        let rules = nft_out(&["list", "chain", "inet", "polywan", c]);
        assert!(
            !rules.contains("jump ") && !rules.contains("flow add @") && !rules.contains("update @"),
            "{rules}"
        );
    }
    // Again: nothing to remove, the whole transaction fails, nothing changes.
    assert!(nft(&nft::offload_removal()).is_err());
    assert_eq!(handles(&listed()), left);
    // A retirement of objects the installed table does not have fails as
    // a whole and changes nothing.
    let plain = nft::generate(&cfg, &Snapshot::from_config(&cfg));
    install(&plain);
    let without = listed();
    assert!(nft(&table.retirement().unwrap()).is_err());
    assert_eq!(handles(&listed()), handles(&without));
    assert!(nft(&nft::offload_removal()).is_err(), "no offload objects");
    assert_eq!(handles(&listed()), handles(&without));
    // Leftovers missing a chain (another release's, Codex PK11A-R44): the
    // flowtable still goes.
    nft("delete table inet polywan\ntable inet polywan {\n  flowtable ofl_ft { hook ingress priority 0; }\n  chain ofl_add { }\n}\n").unwrap();
    nft(&nft::offload_removal()).unwrap();
    assert!(!handles(&listed()).contains_key("flowtable ofl_ft"));
}

/// A difference of the offload objects alone (FR-OFL-7; Codex
/// PK11B-T81..T85, as97), on this kernel and nftables: in two phases (the
/// removal by fixed names, then the installation over the inventory), the
/// objects become the new plan's (another slot layout, a failure counter
/// of each changed slot declared again, the others kept), and every other
/// object keeps its handle, so that the kill switch's records and every
/// counter stay; after a removal by name, the objects installed over its
/// inert leftovers in one transaction. A leftover evidence set whose
/// definition is not the inventory's (only another program's change, which
/// PolyWAN repairs by a whole replacement, could make it so) fails the
/// transaction as a whole, changing nothing (T83: nft 1.0.6 on 6.1 passes
/// it and the kernel refuses it with `EEXIST`; nft 1.1.7 refuses it).
#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn a_change_of_the_offload_objects_alone_keeps_the_rest() {
    private_netns();
    links(&["ko-lan", "ko-p1", "ko-gst", "ko-wan", "ko-ppp", "ko-eth"]);
    let cfg = resolved(
        "[routing]\noverlay_kill_switch = true\n\
         [[downlink]]\ninterface = \"ko-lan\"\n[[downlink]]\ninterface = \"ko-gst\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"ko-wan\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"none\"\n\
         [[uplink]]\nname = \"b\"\ninterface = \"ko-ppp\"\npriority = 2\n[uplink.ipv4]\n\
         [[overlay]]\ninterface = \"ko-wg\"\n",
    );
    let id = |name| nft::End::Uplink([uplink(&cfg, name)].into());
    // The ends without `drop` (sorted by name: dropping the last keeps
    // the other slots, dropping the first moves them all).
    let plan = |drop: Option<&str>| {
        let mut snap = Snapshot::from_config(&cfg);
        let ends: BTreeMap<String, nft::End> = [
            ("ko-gst".to_owned(), nft::End::Downlink),
            ("ko-lan".to_owned(), nft::End::Downlink),
            ("ko-ppp".to_owned(), id("b")),
            ("ko-wan".to_owned(), id("a")),
        ]
        .into_iter()
        .filter(|(n, _)| Some(n.as_str()) != drop)
        .collect();
        snap.offload = Some(nft::OffloadPlan {
            devices: ["ko-lan", "ko-p1", "ko-gst", "ko-wan", "ko-ppp", "ko-eth"]
                .into_iter()
                .filter(|d| Some(*d) != drop)
                .map(String::from)
                .collect(),
            ends,
            ..Default::default()
        });
        Arc::new(nft::generate(&cfg, &snap))
    };
    let t = plan(None);
    install(&t);
    let handles = || -> BTreeMap<String, serde_json::Value> {
        listed()
            .iter()
            .filter_map(|o| {
                let name = object_name(o)?;
                let kind = name.split(' ').next().unwrap();
                Some((name.clone(), o[kind]["handle"].clone()))
            })
            .collect()
    };
    let offload = |name: &str| {
        name == "flowtable ofl_ft"
            || name.strip_prefix("chain ").is_some_and(nft::offload_chain)
            || name.strip_prefix("set ").is_some_and(nft::evidence_set)
            || name.strip_prefix("counter ").is_some_and(nft::offload_chain)
    };
    let core = |h: &BTreeMap<String, serde_json::Value>| -> BTreeMap<String, serde_json::Value> {
        h.iter()
            .filter(|(n, _)| !offload(n))
            .map(|(n, v)| (n.clone(), v.clone()))
            .collect()
    };
    let names = |t: &nft::Table| -> BTreeSet<String> {
        let mut n: BTreeSet<String> = t.chains.iter().map(|c| format!("chain {}", c.name)).collect();
        n.extend(t.sets.iter().map(|s| format!("set {}", s.name)));
        n.extend(t.counters.iter().map(|c| format!("counter {}", c.name)));
        n.extend(t.flowtable.iter().map(|_| "flowtable ofl_ft".to_owned()));
        n.into_iter().filter(|n| offload(n)).collect()
    };
    let devices = || -> Vec<String> {
        let v: serde_json::Value =
            serde_json::from_str(&nft_out(&["-j", "list", "flowtable", "inet", "polywan", "ofl_ft"])).unwrap();
        let mut d: Vec<String> = v["nftables"][1]["flowtable"]["dev"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect();
        d.sort();
        d
    };
    let first = handles();
    // Applies the change from the inventory `from` to `to`, in two phases
    // or one, the first removing the flowtable when one is `held` (else
    // the barrier's, as on a kernel whose flush is conditional after a
    // removal by name), and checks what it kept: every
    // other object, and a failure counter exactly when the inventory held
    // it as `to` declares it. Returns the next inventory.
    let apply = |from: &Arc<nft::Table>, to: &Arc<nft::Table>, phased: bool, held: bool| -> Arc<nft::Table> {
        let before = handles();
        let change = nft::Change::Offload {
            from: Arc::clone(from),
            to: Arc::clone(to),
            held,
        };
        if phased {
            nft(&change.render_phase(nft::Phase::Removal, now()).unwrap()).unwrap();
            nft(&change.render_phase(nft::Phase::Installation, now()).unwrap()).unwrap();
        } else {
            nft(&change.render(now()).unwrap()).unwrap();
        }
        let after = handles();
        assert_eq!(core(&after), core(&first), "every other object kept");
        let next = Arc::new(to.offload_inventory(Some(from)));
        assert_eq!(
            after.keys().filter(|n| offload(n)).cloned().collect::<BTreeSet<_>>(),
            names(&next),
            "the new objects, and the counters of slots gone"
        );
        for c in to.counters.iter().filter(|c| nft::offload_chain(&c.name)) {
            let key = format!("counter {}", c.name);
            assert_eq!(
                before.get(&key) == Some(&after[&key]),
                from.counters.contains(c),
                "{key}"
            );
        }
        let mut wanted = to.flowtable.as_ref().unwrap().devices.clone();
        wanted.sort();
        assert_eq!(devices(), wanted);
        next
    };
    let inventory = Arc::new(t.offload_inventory(None));
    // The last end gone: the other slots keep their counters.
    let next = apply(&inventory, &plan(Some("ko-wan")), true, true);
    // A removal by name, then all four again over its leftovers, in one
    // transaction (no flowtable left), and again in two after another.
    nft(&nft::offload_removal()).unwrap();
    let next = apply(&next, &t, false, false);
    nft(&nft::offload_removal()).unwrap();
    let next = apply(&next, &t, true, false);
    // The first end gone: every slot moves.
    let next = apply(&next, &plan(Some("ko-gst")), true, true);
    // The inventory wrong about a leftover evidence set's definition.
    nft(&nft::offload_removal()).unwrap();
    let flush: String = next
        .chains
        .iter()
        .filter(|c| nft::offload_chain(&c.name))
        .map(|c| format!("flush chain inet polywan {}\n", c.name))
        .collect();
    nft(&format!(
        "{flush}delete set inet polywan ofl_o_0_4tcp\nadd set inet polywan ofl_o_0_4tcp {{ type ipv4_addr; }}\n"
    ))
    .unwrap();
    let held = handles();
    let outcome = nft(&nft::Change::Offload {
        from: Arc::clone(&next),
        to: Arc::clone(&t),
        held: false,
    }
    .render(now())
    .unwrap());
    assert!(outcome.is_err());
    assert_eq!(handles(), held, "nothing changed");
}

/// iptables-nft's rules whose `xt` options the offload scanner reads
/// (iptables 1.8.9 and 1.8.11 write conntrack 3, tcp 0, rt 0, MARK 2,
/// CONNMARK 2 and CT 2; `-m state` as conntrack, `-j NOTRACK` as CT).
const XT_RULES: [&str; 23] = [
    "iptables-nft -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
    "iptables-nft -A FORWARD -m conntrack ! --ctstate INVALID --ctexpire 10:20 -j ACCEPT",
    "iptables-nft -A FORWARD -m conntrack --ctstate NEW --ctorigdstport 1000:2000 -j ACCEPT",
    "iptables-nft -A FORWARD -m conntrack --ctdir REPLY -j ACCEPT",
    "iptables-nft -A FORWARD -m state --state ESTABLISHED -j ACCEPT",
    "iptables-nft -A FORWARD -m mark --mark 0x10/0xff -j ACCEPT",
    "iptables-nft -A FORWARD -p tcp -m tcp --dport 22 --tcp-option 2 -j ACCEPT",
    "iptables-nft -A FORWARD -p tcp -m tcp --tcp-option 2 ! --tcp-flags SYN,RST SYN -j ACCEPT",
    "iptables-nft -A FORWARD -j MARK --set-xmark 0x1/0xffffffff",
    "iptables-nft -A FORWARD -j MARK --set-mark 0x1/0xf",
    "iptables-nft -A FORWARD -j CONNMARK --save-mark",
    "iptables-nft -A FORWARD -j CONNMARK --restore-mark --nfmask 0xff --ctmask 0xff",
    "iptables-nft -A FORWARD -j CONNMARK --set-xmark 0x5/0xffffffff",
    "iptables-nft -A FORWARD -j CONNMARK --set-xmark 0x5 --left-shift-mark 4",
    "iptables-nft -t raw -A PREROUTING -j CT --zone 5",
    "iptables-nft -t raw -A PREROUTING -j CT --zone-orig mark",
    "iptables-nft -t raw -A PREROUTING -j CT --notrack",
    "iptables-nft -t raw -A PREROUTING -j NOTRACK",
    "iptables-nft -t raw -A PREROUTING -p udp -j CT --helper tftp",
    "iptables-nft -t raw -A PREROUTING -j CT --ctevents new,destroy",
    "ip6tables-nft -A FORWARD -m rt --rt-type 0 -j DROP",
    "ip6tables-nft -A FORWARD -m rt --rt-type 0 --rt-segsleft 1 -j DROP",
    "ip6tables-nft -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
];

/// The tables [`XT_RULES`] write: (family, table).
const XT_TABLES: [(&str, &str); 3] = [("ip", "filter"), ("ip", "raw"), ("ip6", "filter")];

/// Deletes iptables-nft's tables of [`XT_RULES`] when dropped.
struct XtTables;

impl Drop for XtTables {
    fn drop(&mut self) {
        for (f, t) in XT_TABLES {
            let _ = Command::new(nft_path())
                .args(["delete", "table", f, t])
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// The scanner's conditions and statements of each rule of `chains` in
/// [`XT_TABLES`] (the namespace may hold other tests' tables).
fn meanings(chains: &[polywan::offload::scan::Chain]) -> Vec<(String, String, String)> {
    chains
        .iter()
        .filter(|c| {
            XT_TABLES
                .iter()
                .any(|(f, t)| c.table == ((*f).to_owned(), (*t).to_owned()))
        })
        .flat_map(|c| {
            c.rules
                .iter()
                .map(|r| (c.place.clone(), format!("{:?}", r.conds), format!("{:?}", r.stmts)))
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Owner (2026-11-03): the options of iptables-nft's `xt` expressions read
/// from the kernel mean what `iptables-nft-save`'s lines say, rule by rule,
/// on this machine's kernel and architecture; with a native rule that
/// `iptables-nft-save` cannot list in the same table (as Tailscale writes
/// beside Docker), the scanner's sources read them from the kernel; a
/// ruleset changed since its listing is not read. With
/// `POLYWAN_XT_FIXTURE=FILE`, the listing, the saved tables and the raw
/// dumps are written to FILE (the unit tests' fixtures per architecture).
#[tokio::test]
#[ignore = "needs root and a network namespace"]
async fn xt_options_from_the_kernel_mean_what_the_saved_lines_say() {
    use polywan::netlink::nftables::{self as nl, IPV4, IPV6};
    use polywan::offload::scan::json;
    private_netns();
    assert!(
        Command::new("iptables-nft").arg("--version").output().is_ok(),
        "iptables-nft is not installed"
    );
    // A previous run's tables, then this run's at its end.
    drop(XtTables);
    let _cleanup = XtTables;
    for r in XT_RULES {
        sh(r);
    }
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
    let generation = nl::generation(deadline()).await.expect("generation");
    let ruleset: serde_json::Value = serde_json::from_str(&nft_out(&["-j", "-t", "list", "ruleset"])).unwrap();
    let mut saved = Vec::new();
    let mut dumps = Vec::new();
    for (f, t) in XT_TABLES {
        let program = if f == "ip6" {
            "ip6tables-nft-save"
        } else {
            "iptables-nft-save"
        };
        let out = Command::new(program).args(["-t", t]).output().expect(program);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(&format!("*{t}")), "{program} -t {t}: {text}");
        saved.push((f.to_owned(), t.to_owned(), Ok(text)));
        let family = if f == "ip6" { IPV6 } else { IPV4 };
        dumps.push((f, t, nl::rule_datagrams(family, t, deadline()).await.expect("dump")));
    }
    let kernel: Vec<_> = dumps
        .iter()
        .map(|(f, t, d)| {
            (
                (*f).to_owned(),
                (*t).to_owned(),
                nl::table_xt(d, generation).map_err(|e| e.to_string()),
            )
        })
        .collect();
    let from_lines = json::chains(&ruleset, &[], &saved, &[]);
    let from_kernel = json::chains(&ruleset, &[], &[], &kernel);
    let (lines, dumped) = (meanings(&from_lines), meanings(&from_kernel));
    assert_eq!(lines.len(), XT_RULES.len(), "{lines:#?}");
    for m in &lines {
        assert!(
            !m.1.contains("could not read") && !m.2.contains("could not read"),
            "{m:?}"
        );
    }
    assert_eq!(lines, dumped);
    if let Ok(path) = std::env::var("POLYWAN_XT_FIXTURE") {
        let version = |p: &str, a: &str| {
            Command::new(p)
                .arg(a)
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .unwrap_or_default()
        };
        let fixture = serde_json::json!({
            "source": format!(
                "{} {}, {}, {}",
                version("uname", "-m"),
                version("uname", "-r"),
                version("iptables-nft", "--version"),
                version(nft_path().to_str().unwrap(), "--version"),
            ),
            "generation": generation,
            "ruleset": ruleset,
            "saves": saved.iter().map(|(f, t, s)| serde_json::json!([f, t, s.as_ref().unwrap()])).collect::<Vec<_>>(),
            "dumps": dumps.iter().map(|(f, t, d)| serde_json::json!([f, t, d.iter().map(|x| hex(x)).collect::<Vec<_>>()])).collect::<Vec<_>>(),
        });
        std::fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
    }
    // A native rule iptables-nft-save cannot list, in the same table: the
    // scanner's sources read the table's options from the kernel.
    nft("add rule ip filter FORWARD meta mark set ct mark\n").unwrap();
    let generation = nl::generation(deadline()).await.expect("generation");
    let ruleset: serde_json::Value = serde_json::from_str(&nft_out(&["-j", "-t", "list", "ruleset"])).unwrap();
    let sources = nftctl::scan_sources(&nft_path(), &ruleset, Some(generation)).await;
    assert!(!sources.failed.iter().any(|p| p == "ip filter"), "{:?}", sources.failed);
    let read: Vec<_> = sources
        .nft_kernel
        .iter()
        .map(|(f, t, r)| (f.as_str(), t.as_str(), r.is_ok()))
        .collect();
    assert_eq!(
        read,
        [("ip", "filter", true)],
        "{:?} {:?}",
        sources.nft_kernel,
        sources
            .nft_saved
            .iter()
            .map(|(f, t, r)| (f, t, r.as_ref().err()))
            .collect::<Vec<_>>()
    );
    let chains = json::chains(&ruleset, &[], &sources.nft_saved, &sources.nft_kernel);
    let mut now = meanings(&chains);
    // The native rule last in ip filter FORWARD.
    let native = now.iter().rposition(|m| m.0 == "ip filter FORWARD").unwrap();
    now.remove(native);
    assert_eq!(lines, now);
    // A ruleset changed since its listing: not read.
    sh("iptables-nft -A FORWARD -j ACCEPT");
    let sources = nftctl::scan_sources(&nft_path(), &ruleset, Some(generation)).await;
    assert!(
        sources.nft_kernel.iter().all(|(_, _, r)| r.is_err()),
        "{:?}",
        sources.nft_kernel
    );
    // Unseen: its earlier findings stand (Codex PK11B-T75).
    assert!(sources.failed.iter().any(|p| p == "ip filter"), "{:?}", sources.failed);
}
