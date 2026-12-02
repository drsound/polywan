//! Integration tests of the harness itself, with real namespaces and traffic.
//!
//! They need root, iproute2, nftables, dnsmasq, udhcpc, pppd and
//! pppoe-server: `sudo -E cargo test -p testbed -- --ignored`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use testbed::plan::{self, Family, Node, Uplink};
use testbed::traffic::tally;
use testbed::{Options, Outcome, PingOutcome, Topology, netns, topology};

fn options() -> Options {
    let bin = std::env::var_os("POLYWAN_TESTBED_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_polywan-testbed")));
    Options {
        agent_bin: bin,
        ..Options::default()
    }
}

fn build() -> Topology {
    build_with(Options::default())
}

/// `opts` with this build's agent.
fn build_with(opts: Options) -> Topology {
    assert!(
        testbed::is_root(),
        "these tests need root: sudo -E cargo test -p testbed -- --ignored"
    );
    Topology::build(Options {
        agent_bin: options().agent_bin,
        ..opts
    })
    .unwrap_or_else(|e| panic!("{e:#}"))
}

/// Ping from the router bound to the uplink's interface, as a probe would.
fn router_ping(t: &Topology, uplink: Uplink, dst: IpAddr) -> Result<bool> {
    let out = t.router().output(
        "ping",
        ["-n", "-c", "1", "-W", "1", "-I", uplink.l3_iface(), &dst.to_string()],
    )?;
    Ok(out.status.success())
}

/// Steers LAN traffic of both families through one uplink with a rule and
/// a table outside PolyWAN's default ranges (priority 90, table 90), and
/// masquerades it: these checks of the harness run without the daemon,
/// which at that point routes only IPv4.
fn steer_lan(t: &Topology, uplink: Uplink) -> Result<()> {
    let r = t.router();
    clear_steering(t)?;
    for f in t.families(uplink) {
        let gw = t
            .os_default_route(uplink, f)?
            .with_context(|| format!("no {f} default route on {uplink}"))?;
        let via = gw.map(|g| format!("via {g} ")).unwrap_or_default();
        r.ip(&format!(
            "{} route replace default {via}dev {} table 90",
            f.flag(),
            uplink.l3_iface()
        ))?;
        r.ip(&format!("{} rule add pref 90 iif lan lookup 90", f.flag()))?;
    }
    r.nft(&format!(
        "table inet tb_steer {{\n  chain post {{\n    type nat hook postrouting priority 100;\n    iifname \"lan\" oifname \"{}\" masquerade\n  }}\n}}\n",
        uplink.l3_iface()
    ))
}

/// Removes what [`steer_lan`] installed.
fn clear_steering(t: &Topology) -> Result<()> {
    let r = t.router();
    for f in Family::ALL {
        while r
            .output("ip", [f.flag(), "rule", "del", "pref", "90"])?
            .status
            .success()
        {}
        let _ = r.output("ip", [f.flag(), "route", "flush", "table", "90"])?;
    }
    let _ = r.output("nft", ["delete", "table", "inet", "tb_steer"])?;
    Ok(())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn topology_comes_up_with_os_default_routes_and_tears_down() -> Result<()> {
    let mut t = build();
    for u in t.uplinks() {
        for f in t.families(u) {
            assert!(t.uplink_address(u, f)?.is_some(), "{u} {f} address");
            assert!(t.os_default_route(u, f)?.is_some(), "{u} {f} default route");
            for target in plan::probe_targets(f) {
                assert!(router_ping(&t, u, target)?, "router ping {target} via {u}");
            }
        }
    }
    let a = t.uplink_address(Uplink::A, Family::V4)?.unwrap();
    assert!(plan::attribute(a) == Some(Uplink::A), "A got {a} from DHCP");
    let mtu = t.router().ip_json("link show dev ppp0")?[0]["mtu"].as_u64();
    assert_eq!(mtu, Some(1492), "PPPoE MTU");

    // Daemon handle, exercised with a stand-in process.
    let d = t.start_daemon(Path::new("/bin/sleep"), &["30"], &[])?;
    assert!(d.pid().is_some());
    let status = d.stop()?;
    assert!(!status.success(), "sleep ends by SIGTERM");

    let id = t.run_id().to_owned();
    let dir = t.dir().to_path_buf();
    t.teardown()?;
    let left: Vec<String> = netns::list()?
        .into_iter()
        .filter(|n| n.starts_with(&topology::prefix(&id)))
        .collect();
    assert!(left.is_empty(), "namespaces left behind: {left:?}");
    assert!(!dir.exists(), "{} left behind", dir.display());
    Ok(())
}

#[test]
#[ignore = "needs root"]
fn a_work_root_another_user_controls_is_refused() -> Result<()> {
    assert!(testbed::is_root(), "this test needs root");
    let base = PathBuf::from(format!("/tmp/polywan-testbed-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base)?;
    let taken = base.join("taken");
    std::fs::create_dir(&taken)?;
    std::os::unix::fs::chown(&taken, Some(65534), Some(65534))?;
    let link = base.join("link");
    std::os::unix::fs::symlink(&base, &link)?;
    for root in [&taken, &link] {
        let err = Topology::build(Options {
            work_root: root.clone(),
            ..options()
        })
        .err()
        .with_context(|| format!("{} accepted", root.display()))?;
        assert!(
            format!("{err:#}").contains("must be a directory owned by root"),
            "{err:#}"
        );
    }
    assert_eq!(std::fs::read_dir(&taken)?.count(), 0, "a run directory was created");
    // `down` does not remove a run directory in such a work root either.
    std::fs::create_dir(taken.join("run"))?;
    let err = topology::destroy("run", &taken).err().context("destroyed")?;
    assert!(
        format!("{err:#}").contains("must be a directory owned by root"),
        "{err:#}"
    );
    assert!(taken.join("run").is_dir(), "the run directory was removed");
    std::fs::remove_dir_all(&base)?;
    Ok(())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn lan_traffic_is_attributed_to_the_steered_uplink() -> Result<()> {
    let t = build();
    // LAN traffic routed by an operating-system route. The harness's leak
    // counter also sees the router's own packets (resets or ICMP errors for
    // connections already closed), which these checks do not steer.
    t.router().nft(&format!(
        "table ip t_lan_leak {{\n  counter c {{}}\n  chain post {{\n    type filter hook postrouting priority 400; policy accept;\n    iifname \"lan\" meta rtclassid {} counter name c\n  }}\n}}\n",
        plan::OS_ROUTE_REALM
    ))?;
    let lan_leaks = || t.router().counter("ip", "t_lan_leak", "c");
    for u in t.uplinks() {
        steer_lan(&t, u)?;
        t.reset_counters()?;
        // From here: steer_lan replaces the steering, and a late packet of
        // the previous uplink's connections can meet the gap.
        let leaks = lan_leaks()?;
        for f in t.families(u) {
            let tcp = t.connect_many(Node::Client, f, 50, 200, false)?;
            assert_eq!(
                tally(&tcp).get(&Some(u)).copied(),
                Some(200),
                "{u} {f} TCP: {:?}",
                tally(&tcp)
            );
            let distinct: std::collections::HashSet<_> = tcp.iter().map(|r| (r.dst, r.local)).collect();
            assert_eq!(distinct.len(), 200, "distinct 5-tuples");
            // UDP has no retransmission: a single unanswered datagram (seen
            // once in 50 for IPv6 on a loaded 6.1 guest) is not a routing
            // error; any datagram attributed to another uplink is.
            let udp = t.connect_many(Node::Client, f, 50, 50, true)?;
            let counts = tally(&udp);
            assert!(
                counts.get(&Some(u)).copied().unwrap_or(0) >= 48 && counts.keys().all(|k| k.is_none() || *k == Some(u)),
                "{u} {f} UDP: {counts:?}"
            );
            assert!(t.egress_packets(u, f)? >= 250, "{u} {f} egress counter");
        }
        assert_eq!(lan_leaks()? - leaks, 0, "steering routes carry no OS realm");
    }

    // One-way UDP flow, attributed from the server log.
    steer_lan(&t, Uplink::B)?;
    t.udp_send(
        Node::Client,
        plan::server(Family::V4, 7),
        40000,
        5,
        Duration::from_millis(20),
    )?;
    // The server's thread logs each datagram when it gets to run, possibly
    // after the sender has exited.
    let mut seen = Vec::new();
    t.wait_for("the 5 datagrams in the server log", Duration::from_secs(5), || {
        seen = t
            .server_events()?
            .into_iter()
            .filter(|e| e.proto == "udp" && e.port == plan::UDP_SINK_PORT)
            .collect();
        Ok(seen.len() >= 5)
    })?;
    assert_eq!(seen.len(), 5);
    assert!(seen.iter().all(|e| e.uplink() == Some(Uplink::B)));

    // Leak detection: without the steering rule, LAN traffic follows the
    // operating-system default route of the main table.
    clear_steering(&t)?;
    t.router().nft("table inet tb_steer {\n  chain post {\n    type nat hook postrouting priority 100;\n    iifname \"lan\" masquerade\n  }\n}\n")?;
    t.reset_counters()?;
    let r = t.connect_many(Node::Client, Family::V4, 5, 5, false)?;
    assert!(r.iter().all(|c| c.outcome == Outcome::Ok));
    assert!(t.ipv4_leaks()? > 0, "OS default route use is counted");
    Ok(())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn failure_injection() -> Result<()> {
    let t = build();
    let target = IpAddr::V4(plan::PROBE_TARGETS_V4[0]);

    // Deterministic loss: every third echo request towards the targets.
    t.drop_probe_echoes(Uplink::A, 3)?;
    let replies: Vec<bool> = (0..9)
        .map(|_| router_ping(&t, Uplink::A, target))
        .collect::<Result<_>>()?;
    assert_eq!(replies, [false, true, true, false, true, true, false, true, true]);
    let v6 = IpAddr::V6(plan::PROBE_TARGETS_V6[0]);
    let replies6: Vec<bool> = (0..3).map(|_| router_ping(&t, Uplink::A, v6)).collect::<Result<_>>()?;
    assert_eq!(replies6, [false, true, true]);
    t.clear_provider_rules(Uplink::A)?;
    assert!(router_ping(&t, Uplink::A, target)?);

    // netem.
    t.netem(Uplink::B, "loss 100%")?;
    assert!(!router_ping(&t, Uplink::B, target)?);
    t.clear_netem(Uplink::B)?;
    // The gateway's neighbour entry may have failed meanwhile: the first
    // ping can be spent resolving it again.
    t.wait_for("B answers again", Duration::from_secs(5), || {
        router_ping(&t, Uplink::B, target)
    })?;

    // Provider disconnected upstream, link up.
    t.upstream_down(Uplink::A)?;
    assert!(!router_ping(&t, Uplink::A, target)?);
    assert!(t.router().ip("link show dev wana")?.contains("LOWER_UP"));
    t.upstream_up(Uplink::A)?;
    t.wait_for("A upstream back", Duration::from_secs(5), || {
        router_ping(&t, Uplink::A, target)
    })?;

    // A long-lived flow on A survives failures of B, and stalls when A loses carrier.
    steer_lan(&t, Uplink::A)?;
    let flow = t.start_flow(Node::Client, plan::server(Family::V4, 1), Duration::from_millis(20))?;
    std::thread::sleep(Duration::from_millis(300));
    t.carrier_down(Uplink::B)?;
    t.wait_for("B carrier lost", Duration::from_secs(2), || {
        Ok(t.router().ip("link show dev wanb")?.contains("NO-CARRIER"))
    })?;
    t.carrier_up(Uplink::B)?;
    std::thread::sleep(Duration::from_millis(300));
    let rep = flow.stop()?;
    assert_eq!(rep.uplink(), Some(Uplink::A));
    assert!(rep.continuous(Duration::from_millis(500)), "{rep:?}");

    let flow = t.start_flow(Node::Client, plan::server(Family::V4, 2), Duration::from_millis(20))?;
    std::thread::sleep(Duration::from_millis(300));
    t.carrier_down(Uplink::A)?;
    std::thread::sleep(Duration::from_millis(1500));
    t.carrier_up(Uplink::A)?;
    std::thread::sleep(Duration::from_millis(1500));
    let rep = flow.stop()?;
    assert!(
        !rep.continuous(Duration::from_millis(1000)),
        "carrier loss must show as a gap: {rep:?}"
    );
    assert!(rep.max_gap_ms >= 1400, "{rep:?}");

    // PPPoE session reset: new ppp0 ifindex, default route restored.
    let before = t.ifindex("ppp0").expect("ppp0");
    t.pppoe_reset()?;
    t.wait_for("PPPoE reconnection", Duration::from_secs(20), || {
        Ok(t.ifindex("ppp0").is_some_and(|i| i != before) && t.os_default_route(Uplink::C, Family::V4)?.is_some())
    })?;
    Ok(())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn unreachable_is_detected() -> Result<()> {
    let t = build();
    steer_lan(&t, Uplink::A)?;
    // IPv4 ICMP errors for packets rejected by routing are rate-limited per
    // source host by the host-wide net.ipv4.route.error_cost/error_burst
    // sysctls (one per second after a small burst), which no namespace can
    // change: keep the attempts a second apart.
    let gap = Duration::from_millis(1100);
    for f in Family::ALL {
        t.router()
            .ip(&format!("{} rule add pref 80 iif lan unreachable", f.flag()))?;
        for n in 1..=2 {
            let r = t.connect_many(Node::Client, f, n, 1, false)?;
            assert_eq!(r[0].outcome, Outcome::Unreachable, "{f}: {r:?}");
            assert!(r[0].millis < 500, "{f}: the ICMP error is immediate: {r:?}");
            std::thread::sleep(gap);
        }
        assert_eq!(t.ping(Node::Client, plan::server(f, 1))?, PingOutcome::Unreachable);
        t.router().ip(&format!("{} rule del pref 80", f.flag()))?;
        assert_eq!(t.ping(Node::Client, plan::server(f, 1))?, PingOutcome::Reply);
    }
    Ok(())
}

/// The packets of `uplink`, then the others.
fn by_uplink(
    all: &[(Uplink, testbed::capture::Packet)],
    uplink: Uplink,
) -> (Vec<testbed::capture::Packet>, Vec<testbed::capture::Packet>) {
    let (mine, others): (Vec<_>, Vec<_>) = all.iter().cloned().partition(|(u, _)| *u == uplink);
    (
        mine.into_iter().map(|(_, p)| p).collect(),
        others.into_iter().map(|(_, p)| p).collect(),
    )
}

/// The UDP datagrams to the sink of test server `n` in `packets`.
fn to_sink(packets: &[testbed::capture::Packet], fam: Family, n: u8) -> usize {
    packets
        .iter()
        .filter(|p| p.is_udp() && p.dst == Some(plan::server(fam, n)) && p.dport == Some(plan::UDP_SINK_PORT))
        .count()
}

#[test]
#[ignore = "needs root and network namespaces"]
fn egress_capture_sees_and_attributes_traffic() -> Result<()> {
    use testbed::capture::{Direction, Kind, listing};

    let t = build();
    let mut egress = t.capture_uplinks()?;
    let mut wana = t.capture(Node::Router, &["wana"], Direction::Out)?;
    let gap = Duration::from_millis(5);
    // Uplink, family, test server, datagrams.
    let cases = [
        (Uplink::A, Family::V4, 11, 5),
        (Uplink::B, Family::V6, 12, 4),
        (Uplink::C, Family::V4, 13, 3),
    ];
    for (u, fam, n, count) in cases {
        steer_lan(&t, u)?;
        t.udp_send(Node::Client, plan::server(fam, n), 40000 + u16::from(n), count, gap)?;
    }
    // Every datagram is seen once, on the provider of its uplink only, and
    // provider C's arrive inside PPPoE frames.
    let all = egress.packets()?;
    for (u, fam, n, count) in cases {
        let (mine, others) = by_uplink(&all, u);
        assert_eq!(to_sink(&mine, fam, n), count as usize, "{u}: {}", listing(&mine));
        assert_eq!(
            to_sink(&others, fam, n),
            0,
            "server {n} seen beside {u}: {}",
            listing(&others)
        );
        let seen: Vec<_> = mine.iter().filter(|p| p.dst == Some(plan::server(fam, n))).collect();
        assert!(
            seen.iter()
                .all(|p| p.family() == Some(fam) && !p.out && p.iface == "wan" && !p.is_plumbing())
        );
        assert!(
            seen.iter().all(|p| plan::attribute(p.src.unwrap()) == Some(u)),
            "{u} sources"
        );
    }
    assert_eq!(to_sink(&wana.packets()?, Family::V4, 11), 5, "router-side egress");
    // pppd sends an LCP echo request every second.
    let c = egress.uplink(Uplink::C).context("C's capture")?;
    t.wait_for("an LCP echo request on C", Duration::from_secs(3), || {
        Ok(c.packets()?.iter().any(|p| p.kind == Kind::PppControl))
    })?;

    // Plumbing: address resolution after a neighbour flush, and an ICMP
    // echo that is not plumbing.
    let mark = egress.mark()?;
    t.router().ip("neigh flush dev wana")?;
    assert!(router_ping(&t, Uplink::A, IpAddr::V4(plan::PROBE_TARGETS_V4[0]))?);
    let (a, _) = by_uplink(&egress.since(&mark)?, Uplink::A);
    assert!(
        a.iter().any(|p| p.kind == Kind::Arp && p.is_plumbing()),
        "{}",
        listing(&a)
    );
    assert!(
        a.iter().any(|p| p.icmp_type == Some(8)
            && !p.is_plumbing()
            && p.dst == Some(IpAddr::V4(plan::PROBE_TARGETS_V4[0]))),
        "{}",
        listing(&a)
    );

    // A frame held back in the router is not there at once, and is after
    // the delay: absence checks wait for the slowest frame.
    t.router()
        .run("tc", ["qdisc", "add", "dev", "wanb", "root", "netem", "delay", "400ms"])?;
    steer_lan(&t, Uplink::B)?;
    let mark = egress.mark()?;
    t.udp_send(Node::Client, plan::server(Family::V4, 14), 40100, 1, gap)?;
    let soon = egress.since(&mark)?;
    assert_eq!(
        soon.iter()
            .filter(|(_, p)| p.dst == Some(plan::server(Family::V4, 14)))
            .count(),
        0
    );
    std::thread::sleep(Duration::from_millis(800));
    let (b, _) = by_uplink(&egress.since(&mark)?, Uplink::B);
    assert_eq!(to_sink(&b, Family::V4, 14), 1, "{}", listing(&b));
    t.router().run("tc", ["qdisc", "del", "dev", "wanb", "root"])?;
    assert!(wana.finish()?.len() >= 5);
    Ok(())
}

/// Packets of `all` that are not plumbing and go to a test server: what
/// must never appear on an uplink while a tunnel carries that traffic.
fn server_traffic(all: &[(Uplink, testbed::capture::Packet)]) -> Vec<testbed::capture::Packet> {
    let servers: [plan::Prefix; 2] = [plan::SERVERS_V4.parse().unwrap(), plan::SERVERS_V6.parse().unwrap()];
    all.iter()
        .filter(|(_, p)| !p.is_plumbing() && servers.iter().any(|s| p.to(s)))
        .map(|(_, p)| p.clone())
        .collect()
}

/// Steers the router's own traffic to the test servers into `table`.
fn steer_servers(t: &Topology, pref: u32, table: u32) -> Result<()> {
    t.router()
        .ip(&format!("rule add pref {pref} to {} lookup {table}", plan::SERVERS_V4))?;
    t.router().ip(&format!(
        "-6 rule add pref {pref} to {} lookup {table}",
        plan::SERVERS_V6
    ))?;
    Ok(())
}

/// Removes what [`steer_servers`] installed.
fn unsteer_servers(t: &Topology, pref: u32) -> Result<()> {
    for f in Family::ALL {
        t.router().ip(&format!("{} rule del pref {pref}", f.flag()))?;
    }
    Ok(())
}

/// Connections from the router to test servers, each attributed to `tunnel`.
fn through_tunnel(t: &Topology, tunnel: plan::Tunnel) -> Result<()> {
    for f in Family::ALL {
        let r = t.connect_many(Node::Router, f, 3, 3, false)?;
        for c in &r {
            assert_eq!(c.outcome, Outcome::Ok, "{f} {tunnel:?}: {r:?}");
            assert_eq!(
                c.observed.map(|o| plan::tunnel_of(o.ip())),
                Some(Some(tunnel)),
                "{f}: {r:?}"
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn wireguard_peers_carry_router_traffic() -> Result<()> {
    use testbed::vpn::WgClient;

    let t = build_with(Options {
        ipv6_leak_sink: false,
        ..Options::default()
    });
    let mut egress = t.capture_uplinks()?;
    // Two servers at once (distinct ports), reached over IPv4 and IPv6.
    for (n, endpoint, ifname, table) in [(1, Family::V4, "wg0", 100), (2, Family::V6, "wg1", 101)] {
        let peer = t.start_wireguard_peer(n)?;
        t.wireguard_client(
            &peer,
            &WgClient {
                ifname: ifname.to_owned(),
                endpoint,
                fwmark: Some(0x51820 + u32::from(n)),
                table: Some(table),
                keepalive: Some(1),
                ..WgClient::default()
            },
        )?;
        t.wait_wireguard_handshake(ifname, Duration::from_secs(10))?;
        steer_servers(&t, 95 - u32::from(n), table)?;
        through_tunnel(&t, plan::Tunnel::Wireguard(n))?;
        unsteer_servers(&t, 95 - u32::from(n))?;
        // The transport alone is on the uplinks, to the server's port.
        let all = egress.packets()?;
        let inner = server_traffic(&all);
        assert!(
            inner.is_empty(),
            "inner traffic on an uplink: {}",
            testbed::capture::listing(&inner)
        );
        let transport = all
            .iter()
            .filter(|(_, p)| p.is_udp() && p.dst == Some(plan::wg_endpoint(n, endpoint)))
            .collect::<Vec<_>>();
        assert!(!transport.is_empty(), "no WireGuard transport for server {n}");
        assert!(transport.iter().all(|(_, p)| p.dport == Some(plan::wg_port(n))));
    }
    Ok(())
}

/// Whether OpenVPN can use the kernel's data channel offload here
/// (Linux 6.16's `ovpn` device and OpenVPN 2.7).
fn dco_available() -> bool {
    netns::host("modprobe", ["ovpn"]).is_ok()
        // `openvpn --version` exits with status 1.
        && std::process::Command::new("openvpn")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.stdout.starts_with(b"OpenVPN 2.") && !o.stdout.starts_with(b"OpenVPN 2.6"))
}

#[test]
#[ignore = "needs root and network namespaces"]
fn openvpn_servers_carry_router_traffic() -> Result<()> {
    use testbed::vpn::{OvpnClient, OvpnPki, OvpnRoutes};

    let mut t = build_with(Options {
        ipv6_leak_sink: false,
        ..Options::default()
    });
    let pki = OvpnPki::new()?;
    let mut egress = t.capture_uplinks()?;

    // Routes left to the scenario: a table of its own.
    let s1 = t.start_openvpn_server(1, &pki)?;
    let c1 = t.openvpn_client(&s1, &pki, &OvpnClient::default())?;
    for f in Family::ALL {
        t.router()
            .ip(&format!("{} route replace default dev vpn0 table 102", f.flag()))?;
    }
    steer_servers(&t, 95, 102)?;
    through_tunnel(&t, plan::Tunnel::Openvpn(1))?;
    unsteer_servers(&t, 95)?;
    drop(c1);

    // A full tunnel over IPv6 (`def1`): its split routes in the main table
    // take the router's traffic with no rule at all.
    let s2 = t.start_openvpn_server(2, &pki)?;
    let _c2 = t.openvpn_client(
        &s2,
        &pki,
        &OvpnClient {
            ifname: "vpn1".to_owned(),
            endpoint: Family::V6,
            routes: OvpnRoutes::Def1,
            ..OvpnClient::default()
        },
    )?;
    let main4 = t.router().ip("route show table main")?;
    assert!(main4.contains("0.0.0.0/1") && main4.contains("128.0.0.0/1"), "{main4}");
    let main6 = t.router().ip("-6 route show table main")?;
    assert!(main6.contains("2000::/4") && main6.contains("dev vpn1"), "{main6}");
    through_tunnel(&t, plan::Tunnel::Openvpn(2))?;

    let all = egress.packets()?;
    let inner = server_traffic(&all);
    assert!(
        inner.is_empty(),
        "inner traffic on an uplink: {}",
        testbed::capture::listing(&inner)
    );
    for (n, f) in [(1, Family::V4), (2, Family::V6)] {
        assert!(
            all.iter().any(|(_, p)| p.is_udp()
                && p.dst == Some(plan::ovpn_endpoint(n, f))
                && p.dport == Some(plan::ovpn_port(n))),
            "no OpenVPN transport for server {n}"
        );
    }

    // The kernel's data channel offload (the `ovpn` device), where the
    // kernel and OpenVPN have it.
    let dco = dco_available();
    if dco {
        let s3 = t.start_openvpn_server(3, &pki)?;
        let _c3 = t.openvpn_client(
            &s3,
            &pki,
            &OvpnClient {
                ifname: "vpn2".to_owned(),
                dco: true,
                ..OvpnClient::default()
            },
        )?;
        let link = t.router().ip("-d link show dev vpn2")?;
        assert!(link.contains("ovpn"), "{link}");
    } else {
        eprintln!("no kernel data channel offload for OpenVPN here: its case is skipped");
    }
    drop(egress);
    let id = t.run_id().to_owned();
    t.teardown()?;
    let left: Vec<String> = netns::list()?
        .into_iter()
        .filter(|n| n.starts_with(&topology::prefix(&id)))
        .collect();
    assert!(left.is_empty(), "namespaces left behind: {left:?}");
    Ok(())
}

/// The control group of a process, relative to the cgroup2 mount.
fn cgroup_of(pid: u32) -> Result<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    Ok(text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .context("no cgroup2 entry")?
        .to_owned())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn host_mode_runs_local_users_in_their_cgroups_and_tears_down() -> Result<()> {
    use testbed::Local;

    let mut t = build_with(Options::host());
    let h = t.host();
    assert!(
        h.output("ip", ["link", "show", "dev", "lan"])?.status.code() != Some(0),
        "no downlink"
    );
    assert!(!netns::list()?.contains(&t.client().name().to_owned()), "no client");
    for k in ["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"] {
        assert_eq!(h.sysctl_get(k)?, "0", "{k}");
    }
    for u in t.uplinks() {
        for f in t.families(u) {
            assert!(t.os_default_route(u, f)?.is_some(), "{u} {f} default route");
        }
    }

    // A user's process in a session scope and a service's, each in its
    // own control group, with that user's identity.
    let user = Local {
        uid: 1000,
        gid: 1000,
        cgroup: Some("user.slice/user-1000.slice/session-1.scope".to_owned()),
    };
    let service = Local {
        uid: 0,
        gid: 0,
        cgroup: Some("system.slice/example.service".to_owned()),
    };
    let log = t.dir().join("local.log");
    let mut sleepers = Vec::new();
    for l in [&user, &service] {
        let child = t.spawn_as(Node::Router, l, "sleep", &["60"], &log)?;
        // The shell has exec'd `ip netns exec`, which exec'd setpriv, then sleep.
        t.wait_for("the local process to start", Duration::from_secs(5), || {
            Ok(std::fs::read_to_string(format!("/proc/{}/comm", child.id()))?.trim() == "sleep")
        })?;
        let cg = cgroup_of(child.id())?;
        assert!(cg.ends_with(l.cgroup.as_deref().unwrap()), "{cg}");
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()))?;
        let uid = status
            .lines()
            .find(|x| x.starts_with("Uid:"))
            .unwrap_or_default()
            .to_owned();
        assert_eq!(uid.split_whitespace().nth(1), Some(l.uid.to_string().as_str()), "{uid}");
        assert!(t.host().pids()?.contains(&child.id()), "in the host's namespace");
        sleepers.push(child);
    }

    // Steered by user: the uid's connections leave through B, root's through A.
    for f in Family::ALL {
        h.ip(&format!("{} rule add pref 90 uidrange 1000-1000 lookup 90", f.flag()))?;
        let gw = t.os_default_route(Uplink::B, f)?.context("B default route")?;
        let via = gw.map(|g| format!("via {g} ")).unwrap_or_default();
        h.ip(&format!("{} route replace default {via}dev wanb table 90", f.flag()))?;
        let dsts: Vec<String> = plan::servers(f, 3)
            .into_iter()
            .map(|a| std::net::SocketAddr::new(a, plan::TCP_PORT).to_string())
            .collect();
        let r = t.connect_as(
            Node::Router,
            &user,
            &dsts,
            3,
            false,
            Duration::from_secs(2),
            &Default::default(),
        )?;
        assert_eq!(tally(&r).get(&Some(Uplink::B)).copied(), Some(3), "{f} as 1000: {r:?}");
        let r = t.connect_as(
            Node::Router,
            &service,
            &dsts,
            3,
            false,
            Duration::from_secs(2),
            &Default::default(),
        )?;
        assert!(r.iter().all(|c| c.uplink() != Some(Uplink::B)), "{f} as root: {r:?}");
    }

    // A Docker-like bridge added at run time, then removed.
    t.add_bridge_downlink()?;
    assert!(netns::list()?.contains(&t.container().name().to_owned()));
    for f in Family::ALL {
        let dst = if f == Family::V4 {
            plan::LAN_CONTAINER_V4.to_string()
        } else {
            plan::LAN_CONTAINER_V6.to_string()
        };
        assert!(
            h.output("ping", ["-n", "-c", "1", "-W", "2", &dst])?.status.success(),
            "{f}"
        );
    }
    t.remove_bridge_downlink()?;
    assert!(!netns::list()?.contains(&t.container().name().to_owned()));
    assert!(h.output("ip", ["link", "show", "dev", "lan"])?.status.code() != Some(0));

    let id = t.run_id().to_owned();
    let cgroups = t.cgroup("")?;
    t.teardown()?;
    assert!(!cgroups.exists(), "{} left behind", cgroups.display());
    for mut child in sleepers {
        assert!(child.try_wait()?.is_some(), "local process {} left behind", child.id());
    }
    let left: Vec<String> = netns::list()?
        .into_iter()
        .filter(|n| n.starts_with(&topology::prefix(&id)))
        .collect();
    assert!(left.is_empty(), "namespaces left behind: {left:?}");
    Ok(())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn bridge_downlink_carries_client_and_container() -> Result<()> {
    let t = build_with(Options {
        downlink: testbed::Downlink::Bridge,
        ..Options::default()
    });
    let link = t.router().ip("-d link show dev lan")?;
    assert!(link.contains("bridge"), "{link}");
    steer_lan(&t, Uplink::A)?;
    for node in [Node::Client, Node::Container] {
        for f in Family::ALL {
            let r = t.connect_many(node, f, 5, 10, false)?;
            assert_eq!(
                tally(&r).get(&Some(Uplink::A)).copied(),
                Some(10),
                "{node:?} {f}: {r:?}"
            );
        }
    }
    // The two LAN hosts reach each other through the bridge, not the router.
    let c = t.client();
    assert!(
        c.output(
            "ping",
            ["-n", "-c", "1", "-W", "2", &plan::LAN_CONTAINER_V4.to_string()]
        )?
        .status
        .success()
    );
    Ok(())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn capture_follows_a_renamed_device() -> Result<()> {
    use testbed::capture::Direction;

    let t = build_with(Options {
        pppoe: false,
        ..Options::default()
    });
    let r = t.router();
    let dummy = |name: &str, net: u8| -> Result<()> {
        r.ip(&format!("link add {name} type dummy"))?;
        r.ip(&format!("link set {name} up"))?;
        r.ip(&format!("route add 10.99.{net}.0/24 dev {name}"))?;
        Ok(())
    };
    let ping = |net: u8| r.output("ping", ["-n", "-c", "1", "-W", "1", &format!("10.99.{net}.5")]);
    let echoes = |c: &mut testbed::capture::Capture, net: u8| -> Result<usize> {
        let dst: IpAddr = format!("10.99.{net}.5").parse()?;
        Ok(c.packets()?
            .iter()
            .filter(|p| p.dst == Some(dst) && p.icmp_type == Some(8))
            .count())
    };
    dummy("cap0", 1)?;
    let mut c = t.capture(Node::Router, &["cap0"], Direction::Out)?;
    ping(1)?;
    assert_eq!(echoes(&mut c, 1)?, 1);
    // Renamed, then another device appears and sends: the capture keeps
    // the renamed device and does not take the new one.
    r.ip("link set cap0 down")?;
    r.ip("link set cap0 name cap1")?;
    r.ip("link set cap1 up")?;
    r.ip("route replace 10.99.1.0/24 dev cap1")?;
    dummy("cap2", 2)?;
    ping(2)?;
    ping(1)?;
    assert_eq!(echoes(&mut c, 1)?, 2, "the renamed device is still captured");
    assert_eq!(echoes(&mut c, 2)?, 0, "an unrelated device is not");
    Ok(())
}

#[test]
#[ignore = "needs root"]
fn a_cgroup_record_naming_another_cgroup_is_refused() -> Result<()> {
    assert!(testbed::is_root(), "this test needs root");
    let base = PathBuf::from(format!("/tmp/polywan-testbed-record-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base)?;
    let run = base.join("run");
    std::fs::create_dir(&run)?;
    // A directory that exists and is not this run's cgroup (a real cgroup
    // here would be killed if the check failed).
    let other = base.join("elsewhere");
    std::fs::create_dir(&other)?;
    std::fs::write(run.join("cgroup-root"), other.to_string_lossy().as_bytes())?;
    let err = topology::destroy("run", &base).err().context("destroyed")?;
    assert!(
        format!("{err:#}").contains("does not name this run's cgroup"),
        "{err:#}"
    );
    assert!(other.exists(), "{} removed", other.display());
    assert!(run.join("cgroup-root").exists(), "the record is kept for a retry");
    std::fs::remove_dir_all(&base)?;
    Ok(())
}

/// A namespace standing for a machine's root namespace, with what its
/// system set up before a run: loopback up, four NIC pairs (veth pairs
/// with fixed addresses, as a virtual machine's pairs on one network
/// each), a device, address, route, rule and nftables table of its own, a
/// per-device setting that differs from the run's, and a process.
struct Machine {
    ns: testbed::Ns,
    sleeper: std::process::Child,
}

impl Machine {
    fn new(tag: &str) -> Result<Machine> {
        let name = format!("tbt-{}-{tag}", std::process::id());
        netns::host("ip", ["netns", "add", &name])?;
        let ns = testbed::Ns::new(name);
        ns.ip("link set lo up")?;
        for (nic, n) in [("a", 1), ("b", 2), ("c", 3), ("l", 4)] {
            ns.ip(&format!(
                "link add nic{nic}1 address 02:00:00:00:{n:02x}:01 type veth peer name nic{nic}2 address 02:00:00:00:{n:02x}:02"
            ))?;
        }
        ns.sysctl_set("net.ipv6.conf.nica1.accept_ra", "0")?;
        ns.ip("link add sys0 type dummy")?;
        ns.ip("addr add 10.99.0.1/24 dev sys0")?;
        ns.ip("link set sys0 up")?;
        ns.ip("route add 10.98.0.0/24 dev sys0")?;
        ns.ip("rule add pref 1234 lookup 1234")?;
        ns.nft(
            "table inet system {\n  chain input {\n    type filter hook input priority 0; policy accept;\n  }\n}\n",
        )?;
        let mut sleeper = ns
            .command("sleep")
            .arg("600")
            .stdin(std::process::Stdio::null())
            .spawn()?;
        // `ip netns exec` enters the namespace after the spawn: until then
        // the process is in the root namespace, which a test must never
        // take for the machine's.
        let id = netns::NsId::named(ns.name())?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while netns::NsId::of_pid(sleeper.id()).ok() != Some(id) {
            if std::time::Instant::now() > deadline {
                let _ = sleeper.kill();
                bail!("the machine's process did not enter {}", ns.name());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Ok(Machine { ns, sleeper })
    }

    fn pid(&self) -> u32 {
        self.sleeper.id()
    }

    /// Everything a run must leave as it found it: links (names, states,
    /// addresses), addresses, routes and rules of both families, the
    /// nftables ruleset, the IPv4 and IPv6 settings.
    fn snapshot(&self) -> Result<String> {
        let mut s = String::new();
        for cmd in [
            "-br link",
            "-br addr",
            "route show table all",
            "-6 route show table all",
            "rule",
            "-6 rule",
        ] {
            s += &format!("== ip {cmd}\n{}", self.ns.ip(cmd)?);
        }
        s += &format!("== nft\n{}", self.ns.run("nft", ["list", "ruleset"])?);
        s += &self
            .ns
            .sh(r"sysctl -a 2>/dev/null | grep -E '^net\.(ipv4\.(conf\.|ip_forward|icmp)|ipv6\.(conf\.|icmp\.))'")?;
        Ok(s)
    }

    /// The settings of the whole namespace (`all`, `default`, forwarding,
    /// ICMP), which a run never writes in a borrowed namespace.
    fn globals(&self) -> Result<String> {
        self.ns.sh(
            r"sysctl -a 2>/dev/null | grep -E '^net\.(ipv4\.(conf\.(all|default)\.|ip_forward|icmp)|ipv6\.(conf\.(all|default)\.|icmp\.))'",
        )
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.sleeper.kill();
        let _ = self.sleeper.wait();
        let _ = netns::host("ip", ["netns", "del", self.ns.name()]);
    }
}

/// The NIC pairs of [`Machine`].
fn machine_devices() -> testbed::Devices {
    let pair = |n: u8| testbed::Pair {
        router: format!("02:00:00:00:{n:02x}:01"),
        peer: format!("02:00:00:00:{n:02x}:02"),
    };
    testbed::Devices {
        a: pair(1),
        b: pair(2),
        c: Some(pair(3)),
        lan: Some(pair(4)),
    }
}

#[test]
#[ignore = "needs root and network namespaces"]
fn a_borrowed_router_namespace_is_left_as_found() -> Result<()> {
    let m = Machine::new("borrowed")?;
    let before = m.snapshot()?;
    let globals = m.globals()?;
    let mut t = build_with(Options {
        router: testbed::RouterNs::Process(m.pid()),
        uplink_devices: Some(machine_devices()),
        ..Options::default()
    });
    let r = t.router();
    assert_eq!(
        netns::NsId::named(r.name())?,
        netns::NsId::named(m.ns.name())?,
        "the router is the borrowed namespace"
    );
    // The NIC pairs: router sides renamed, peers moved into the providers
    // and the client under the topology's names.
    for (dev, mac) in [("wana", 1), ("wanb", 2), ("wanc", 3), ("lan", 4)] {
        let link = r.ip_json(&format!("link show dev {dev}"))?;
        assert_eq!(link[0]["address"], format!("02:00:00:00:{mac:02x}:01"), "{dev}");
    }
    for (node, mac) in [(Node::IspA, 1), (Node::IspB, 2), (Node::IspC, 3)] {
        let link = t.ns(node).ip_json("link show dev wan")?;
        assert_eq!(link[0]["address"], format!("02:00:00:00:{mac:02x}:02"), "{node:?}");
    }
    let link = t.client().ip_json("link show dev lan")?;
    assert_eq!(link[0]["address"], "02:00:00:00:04:02");
    // The fixture's own device carries the prefix the managers ignore.
    assert_eq!(t.leak_sink(), "tbxleak6");
    assert!(r.output("ip", ["link", "show", "dev", "tbxleak6"])?.status.success());
    assert!(!r.output("ip", ["link", "show", "dev", "leak6"])?.status.success());
    // The harness's lines came up (DHCP, SLAAC with per-device accept_ra,
    // PPPoE with ppp0's own) without a namespace-wide setting.
    assert_eq!(m.globals()?, globals, "namespace-wide settings changed");
    let pre: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(t.dir().join("prerequisites.json"))?)?;
    assert_eq!(pre["devices"]["wana"]["accept_ra"], "2", "{pre:#}");
    assert_eq!(pre["devices"]["ppp0"]["accept_ra"], "2", "{pre:#}");
    assert!(
        router_ping(&t, Uplink::A, "1.1.1.1".parse()?)?,
        "the router reaches the internet over A"
    );
    assert!(router_ping(&t, Uplink::C, "1.1.1.1".parse()?)?, "and over C");
    let helpers = m.ns.pids()?;
    assert!(
        helpers.len() > 1,
        "udhcpc and pppd run in the borrowed namespace: {helpers:?}"
    );
    let dir = t.dir().to_owned();
    t.teardown()?;
    assert!(!dir.exists(), "the run directory is removed");
    assert_eq!(m.ns.pids()?, vec![m.pid()], "only the machine's own process is left");
    assert!(!netns::exited(m.pid()), "the machine's process lives");
    assert!(
        !netns::list()?
            .iter()
            .any(|n| n.starts_with(&topology::prefix(t.run_id()))),
        "no name of the run is left"
    );
    // Lines compared as sets: a device that came back may have another
    // index, and so another place in the listings.
    let after = m.snapshot()?;
    let diff: Vec<String> = after
        .lines()
        .filter(|l| !before.lines().any(|b| b == *l))
        .map(|l| format!("+ {l}"))
        .chain(
            before
                .lines()
                .filter(|b| !after.lines().any(|l| l == *b))
                .map(|l| format!("- {l}")),
        )
        .collect();
    assert!(diff.is_empty(), "the borrowed namespace changed:\n{}", diff.join("\n"));
    Ok(())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn the_root_namespace_without_a_record_is_never_emptied() -> Result<()> {
    assert!(testbed::is_root(), "this test needs root");
    // PID 1's namespace through a name of its own is the root namespace.
    let probe = format!("tbt-{}-init", std::process::id());
    netns::host("ip", ["netns", "attach", &probe, "1"])?;
    let same = netns::NsId::named(&probe)? == netns::NsId::init()?;
    netns::host("ip", ["netns", "del", &probe])?;
    assert!(same, "a name attached to PID 1 is the root namespace");
    // A run whose router name holds the "root" namespace (a machine
    // standing for it) and whose record is lost: its processes stay, its
    // own namespaces go.
    let m = Machine::new("lost")?;
    let run = format!("lost{:x}", std::process::id() & 0xffff);
    let router = format!("{}router", topology::prefix(&run));
    let owned = format!("{}ispa", topology::prefix(&run));
    netns::host("ip", ["netns", "attach", &router, &m.pid().to_string()])?;
    if netns::NsId::named(&router).ok() != Some(netns::NsId::named(m.ns.name())?) {
        let _ = netns::host("ip", ["netns", "del", &router]);
        bail!("the router name does not hold the machine's namespace");
    }
    netns::host("ip", ["netns", "add", &owned])?;
    let base = PathBuf::from(format!("/tmp/polywan-testbed-lost-{}", std::process::id()));
    std::fs::create_dir_all(&base)?;
    let err = topology::destroy_protecting(&run, &base, netns::NsId::named(m.ns.name())?)
        .err()
        .context("destroyed")?;
    let kept = netns::list()?;
    let _ = netns::host("ip", ["netns", "del", &router]);
    std::fs::remove_dir_all(&base)?;
    assert!(format!("{err:#}").contains("no record of borrowing it"), "{err:#}");
    assert!(!netns::exited(m.pid()), "the root namespace's process lives");
    assert!(kept.contains(&router), "its name is left for the operator");
    assert!(!kept.contains(&owned), "the run's own namespace is deleted");
    Ok(())
}
