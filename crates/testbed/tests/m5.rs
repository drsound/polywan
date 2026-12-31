//! Acceptance scenarios (SPEC.md §14.3): overlays, the VPN
//! default and the kill switch at run time, with the daemon under test
//! (`POLYWAN_DAEMON_BIN`) in the router namespace. WireGuard
//! overlays derived from the running system, their refusals, the overlay
//! types at startup and reload, the kill switch's waiting states. The
//! VPN default (AS-65's namespace part) and the detections of
//! other software's rules, routes, marks and sockets (AS-66).
//! Tailscale's own daemon runs in its own scenarios; here its rule
//! shapes are written by hand.
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use testbed::plan::{Family, Node, TCP_PORT, TCP_PORT_HTTPS, Tunnel, Uplink, tunnel_of};
use testbed::polywan::{self, HealthSpec};
use testbed::vpn::{OvpnClient, OvpnPki, OvpnRoutes, OvpnServer, OvpnTunnel, WgClient};
use testbed::{Outcome, Topology};

#[macro_use]
mod common;
use ::polywan::doc::Code;
use ::polywan::doc::testing::{expect_code, expect_code_in_log};
use common::*;

/// Tailscale's byte of the mark.
const TAILSCALE: u32 = ::polywan::overlay::TAILSCALE_MASK;

/// The first overlay of the status.
fn overlay(s: &serde_json::Value) -> &serde_json::Value {
    &s["overlays"][0]
}

/// Waits until the first overlay's derivation is `derivation` (and its
/// sub-reason `reason`, when given).
fn wait_derivation(
    t: &Topology,
    f: &polywan::Polywan,
    derivation: &str,
    reason: Option<&str>,
    timeout: Duration,
) -> Result<Duration> {
    f.wait_status(t, &format!("wg0 {derivation} {reason:?}"), timeout, |s| {
        // `not_derived` waited for is the reported one, with its finding.
        overlay(s)["derivation"] == derivation
            && reason.is_none_or(|r| overlay(s)["reason"] == r)
            && (derivation != "not_derived" || overlay(s)["finding"] == "overlay_not_derived")
    })
    .with_context(|| format!("status: {}\nlog:\n{}", f.status().unwrap_or_default(), f.log()))
}

/// The detail of the active `overlay_not_derived` finding.
fn not_derived_detail(f: &polywan::Polywan) -> Result<String> {
    let s = f.status()?;
    Ok(finding(&s, Code::OverlayNotDerived)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned())
}

per_family!(as64_a_wireguard_overlay_takes_the_default_stage);

/// AS-64 (namespace part, WireGuard): a wg-quick overlay with `Table` and
/// `FwMark`, PolyWAN started after it, then the overlay restarted while
/// PolyWAN runs. Unmatched forwarded and router traffic goes into the
/// tunnel, its transport on the uplinks; a forwarded policy naming an
/// uplink stays on it and is listed at startup and by `check-config`
/// (`policy_bypasses_overlay`); while the tunnel's default route is
/// withdrawn, flows pinned to the overlay never leave in clear and resume
/// once it returns, and the status distinguishes `withdrawn`; the
/// derivation after the interface is configured completes within 1 s
/// (FR-ROUTE-7).
fn as64_a_wireguard_overlay_takes_the_default_stage(fam: Family) -> Result<()> {
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let policy = format!(
        "[[policy]]\nname = \"web-a\"\nprotocol = \"tcp\"\ndestination_port = {TCP_PORT_HTTPS}\nuplink = \"a\"\n"
    );
    let config = overlay_config(&[fam], &["wg0"], "", &policy);
    let mut f = t.prepare_polywan(&config)?;
    let check = f.cli_config(&["check-config"])?;
    let text = polywan::output_text(&check);
    expect_code_in_log(&text, Code::PolicyBypassesOverlay);
    assert!(text.contains("outside the VPN wg0"), "{text}");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    expect_code_in_log(&f.log(), Code::PolicyBypassesOverlay);
    let s = f.status()?;
    let o = overlay(&s);
    assert_eq!(o["type"], "wireguard");
    assert_eq!(
        o["selector"],
        format!("{:#x}/{:#010x}", transport_mark(), !polywan::mask())
    );
    assert_eq!(o["table"], TABLE);
    assert_eq!(o["families"][fam.to_string().as_str()]["coverage"], "whole_family");
    assert_eq!(o["families"][fam.to_string().as_str()]["default_route"], "present");
    t.wait_wireguard_handshake("wg0", Duration::from_secs(10))?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let dsts = servers(fam, 1, 6, TCP_PORT);
    let timeout = Duration::from_secs(3);
    let r = t.connect_to(Node::Client, &dsts, 6, false, timeout)?;
    assert!(through_tunnel(&r), "{fam}: forwarded traffic into wg0: {r:?}");
    let r = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(through_tunnel(&r), "{fam}: router traffic into wg0: {r:?}");
    let web = servers(fam, 7, 3, TCP_PORT_HTTPS);
    let r = t.connect_to(Node::Client, &web, 3, false, timeout)?;
    assert!(
        r.iter()
            .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::A)),
        "{fam}: the policy stays on A: {r:?}"
    );
    std::thread::sleep(Duration::from_millis(200));
    // The tunnel's traffic left as its transport only.
    let seen: Vec<_> = egress
        .since(&mark)?
        .into_iter()
        .filter(|(_, p)| !p.dport.is_some_and(|d| d == TCP_PORT_HTTPS))
        .collect();
    no_server_traffic(&seen, &format!("{fam}: the tunnel's traffic"));

    // Pinned flows across a withdrawal of the tunnel's default route.
    let flows = t.start_flows(
        Node::Client,
        (11..14).map(|n| testbed::plan::server(fam, n)),
        Duration::from_millis(50),
    )?;
    let mark = egress.mark()?;
    let flag = fam.flag();
    t.router()
        .ip(&format!("{flag} route del default dev wg0 table {TABLE}"))?;
    f.wait_status(&t, "the default route withdrawn", Duration::from_secs(2), |s| {
        overlay(s)["families"][fam.to_string().as_str()]["default_route"] == "withdrawn"
    })?;
    std::thread::sleep(Duration::from_millis(800));
    t.router()
        .ip(&format!("{flag} route add default dev wg0 table {TABLE}"))?;
    std::thread::sleep(Duration::from_secs(3));
    let gap: Vec<_> = egress.since(&mark)?;
    no_server_traffic(&gap, &format!("{fam}: pinned flows while withdrawn"));
    for r in flows.into_iter().map(|f| f.stop()).collect::<Result<Vec<_>>>()? {
        assert!(
            r.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(1))),
            "{fam}: the flow ran in wg0: {r:?}"
        );
        assert!(
            r.error.is_none() && r.received > 0 && r.max_gap_ms < 5000,
            "{fam}: the flow resumed: {r:?}"
        );
    }

    // The overlay restarted while PolyWAN runs: derived again within 1 s of
    // its table's route.
    t.router().ip("link del wg0")?;
    wait_derivation(&t, &f, "interface_absent", None, Duration::from_secs(2))?;
    let peer = t.start_wireguard_peer(2)?;
    t.wireguard_client(
        &peer,
        &WgClient {
            endpoint: fam,
            fwmark: Some(transport_mark()),
            ..WgClient::default()
        },
    )?;
    // Timed by the notifications of the route and of the rule, not by the
    // scenario's polling, which a loaded machine delays.
    let monitor = t.router().monitor_routing()?;
    t.router()
        .ip(&format!("{flag} route add default dev wg0 table {TABLE}"))?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(2))?;
    t.wait_for("the overlay's rules", Duration::from_secs(2), || {
        Ok(polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1105:")))
    })?;
    // The lines may come late on a loaded machine; their arrival times are
    // what is compared.
    let route = monitor.wait_first(
        &["default", "dev wg0", &format!("table {TABLE}")],
        Duration::from_secs(10),
    )?;
    let rule = monitor.wait_first(&["1105:", &format!("lookup {TABLE}")], Duration::from_secs(10))?;
    let took = rule.saturating_duration_since(route);
    eprintln!("{fam}: derived and installed in {took:?}");
    assert!(
        took < Duration::from_secs(1),
        "{fam}: derived and installed in {took:?}\n{}",
        f.log()
            .lines()
            .filter(|l| !l.contains("probe round") && !l.contains("pass waits") && !l.contains("NetworkManager"))
            .rev()
            .take(60)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(())
}

per_family!(as62d_a_terminal_policy_reaches_an_overlay);

/// AS-62 (FR-POL-6), egress through an overlay: a terminal policy of user
/// 1001 to A, and wg0 (wg-quick, table 51820) whose table also routes a
/// `/28` (IPv4) or `/124` (IPv6) of test servers, which the overlay bypass
/// sends into the tunnel ahead of the policies (INV-1). User 1001's
/// connections to that prefix pass the policy's filter (an overlay is not a
/// rejecting interface) and run in wg0, nothing of them leaving in clear
/// through an uplink; to other servers they leave through A.
fn as62d_a_terminal_policy_reaches_an_overlay(fam: Family) -> Result<()> {
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    // Test servers 160 to 175.
    let covered = match fam {
        Family::V4 => "198.18.100.160/28",
        Family::V6 => "2001:db8:ff00::a0/124",
    };
    t.router()
        .ip(&format!("{} route add {covered} dev wg0 table {TABLE}", fam.flag()))?;
    let policy = "[[policy]]\nname = \"u1\"\nscope = \"local\"\nuser = 1001\nuplink = \"a\"\nfallback = \"block\"\n";
    let f = t.start_polywan(&overlay_config(&[fam], &["wg0"], "", policy))?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(10))?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let user = testbed::Local {
        uid: 1001,
        gid: 1001,
        cgroup: None,
    };
    let timeout = Duration::from_secs(3);
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let r = t.connect_as(
        Node::Router,
        &user,
        &servers(fam, 160, 6, TCP_PORT),
        6,
        false,
        timeout,
        &Default::default(),
    )?;
    assert!(through_tunnel(&r), "{fam}: user 1001 into wg0: {r:?}");
    let r = t.connect_as(
        Node::Router,
        &user,
        &servers(fam, 180, 6, TCP_PORT),
        6,
        false,
        timeout,
        &Default::default(),
    )?;
    assert!(
        r.iter()
            .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::A)),
        "{fam}: user 1001 elsewhere through A: {r:?}"
    );
    std::thread::sleep(Duration::from_millis(200));
    let prefix: testbed::plan::Prefix = covered.parse()?;
    let clear: Vec<_> = egress
        .since(&mark)?
        .into_iter()
        .filter(|(_, p)| p.to(&prefix))
        .collect();
    no_server_traffic(&clear, &format!("{fam}: the tunnelled connections in clear"));
    Ok(())
}

per_family!(as61c_a_falling_through_policy_reaches_the_overlay);

/// AS-61 (FR-POL-5), a falling-through local policy with a usable overlay:
/// user 1001 to B (`fallback = "balance"`) and wg0 (wg-quick, table 51820,
/// the overlay default). While B is healthy, user 1001's connections stay
/// on B, the policy keeping precedence over the overlay, and root's go into
/// wg0; with B's probes failing the selection is empty and user 1001's
/// connections reach the overlay, nothing of them leaving in clear through
/// an uplink. Without an overlay the policy falls through to balancing
/// (as61a).
fn as61c_a_falling_through_policy_reaches_the_overlay(fam: Family) -> Result<()> {
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let policy = "[[policy]]\nname = \"u1\"\nscope = \"local\"\nuser = 1001\nuplink = \"b\"\n";
    let f = t.start_polywan(&overlay_config(&[fam], &["wg0"], "", policy))?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(10))?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let user = testbed::Local {
        uid: 1001,
        gid: 1001,
        cgroup: None,
    };
    let timeout = Duration::from_secs(3);
    let dsts = servers(fam, 160, 6, TCP_PORT);
    let r = t.connect_as(Node::Router, &user, &dsts, 6, false, timeout, &Default::default())?;
    assert!(
        r.iter()
            .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::B)),
        "{fam}: user 1001 on B while it is healthy: {r:?}"
    );
    let r = t.connect_to(Node::Router, &dsts, 6, false, timeout)?;
    assert!(through_tunnel(&r), "{fam}: root into wg0: {r:?}");

    t.drop_probe_echoes(Uplink::B, 1)?;
    wait_members(&t, fam, &["wana"], Duration::from_secs(10))?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let r = t.connect_as(Node::Router, &user, &dsts, 6, false, timeout, &Default::default())?;
    assert!(
        through_tunnel(&r),
        "{fam}: the selection empty, user 1001 into wg0: {r:?}"
    );
    std::thread::sleep(Duration::from_millis(200));
    let prefix: testbed::plan::Prefix = match fam {
        Family::V4 => "198.18.100.160/28",
        Family::V6 => "2001:db8:ff00::a0/124",
    }
    .parse()?;
    let clear: Vec<_> = egress
        .since(&mark)?
        .into_iter()
        .filter(|(_, p)| p.to(&prefix))
        .collect();
    no_server_traffic(&clear, &format!("{fam}: user 1001's connections in clear"));
    Ok(())
}

per_family!(as19_reordered_overlays_keep_their_ids);

/// AS-19 (FR-MARK-4), overlays among the blocks reordered: wg0 and wg1
/// declared after the uplinks take ids 3 and 4; a reload that lists wg1
/// before wg0, and both before the uplinks' blocks, moves no id, and flows
/// through A and B continue across it.
fn as19_reordered_overlays_keep_their_ids(fam: Family) -> Result<()> {
    let t = build();
    for wg in ["wg0", "wg1"] {
        t.router().ip(&format!("link add {wg} type wireguard"))?;
    }
    let f = t.start_polywan(&overlay_config(&[fam], &["wg0", "wg1"], "", ""))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let expected = |what: &str| -> Result<()> {
        assert_eq!(
            bindings(&f, "uplink")?,
            [("a".into(), 1, true), ("b".into(), 2, true)],
            "{what}: uplinks"
        );
        assert_eq!(
            bindings(&f, "overlay")?,
            [("wg0".into(), 3, true), ("wg1".into(), 4, true)],
            "{what}: overlays"
        );
        Ok(())
    };
    expected("at the start")?;
    let flows = start_flows(&t, fam, 20, 20)?;
    std::thread::sleep(Duration::from_millis(500));
    // The overlays' blocks first, wg1 before wg0.
    let config = overlay_config(&[fam], &[], "", "");
    let (head, uplinks) = config.split_at(config.find("[[uplink]]").context("an uplink block")?);
    f.reload_with(&format!(
        "{head}[[overlay]]\ninterface = \"wg1\"\n[[overlay]]\ninterface = \"wg0\"\n{uplinks}"
    ))?;
    expected("after the reload")?;
    std::thread::sleep(Duration::from_secs(1));
    flows_on_continuous(flows, &[Uplink::A, Uplink::B])?;
    Ok(())
}

/// The kill switch's chains of PolyWAN's table and the chains that jump to
/// its stages, their counters left out.
fn stage_chains(t: &Topology) -> Result<String> {
    let table = t.router().run("nft", ["list", "table", "inet", "polywan"])?;
    let mut out = String::new();
    let mut inside = false;
    for line in table.lines() {
        let l = line.trim();
        if l.starts_with("chain ") {
            inside = ["chain ks_", "chain forward_filter ", "chain output_filter "]
                .iter()
                .any(|c| l.starts_with(c));
        }
        if inside {
            let l = match l.find("counter packets") {
                Some(i) => {
                    let rest = &l[i..];
                    let end = rest.find(" bytes ").map_or(rest.len(), |b| {
                        let after = &rest[b + 7..];
                        b + 7 + after.find(' ').unwrap_or(after.len())
                    });
                    format!("{}counter{}", &l[..i], &rest[end..])
                }
                None => l.to_owned(),
            };
            out += &l;
            out.push('\n');
        }
    }
    Ok(out)
}

per_family!(as47_partial_artifacts_of_each_2_1_kind_are_repaired);

/// AS-47 (FR-REC-8, FR-REC-1), partial artifacts of 2.1's kinds with live
/// marks and a recent checkpoint, per family: wg0 (wg-quick) with the kill switch
/// on, a forwarded policy (TCP 443 to A) and a local one (user 1001 to B).
/// Killed, then each kind removed in turn before the restart: the
/// selection rules, the `nop` landings, the local policy pairs, the overlay
/// rules (bypass, pinned, default), the overlay's pinned rule alone, the
/// kill switch's stages, the jump to its forward stage alone, its final
/// stage's hook alone (the chain and its jump kept). Each start
/// is `repaired`, with the rules and the stages as before; a connection of
/// user 1001 pinned to B, whose artifacts stay intact, runs uninterrupted
/// across the eight restarts; after each repair, new connections are routed
/// as configured (user 1001 on B, 443 from the LAN on A, the router's own
/// into wg0); a LAN flow pinned to wg0 across the overlay rules' removal,
/// a damaged path, resumes once repaired.
fn as47_partial_artifacts_of_each_2_1_kind_are_repaired(fam: Family) -> Result<()> {
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let policies = format!(
        "[[policy]]\nname = \"https-a\"\nprotocol = \"tcp\"\ndestination_port = {TCP_PORT_HTTPS}\nuplink = \"a\"\n\
         [[policy]]\nname = \"u1\"\nscope = \"local\"\nuser = 1001\nuplink = \"b\"\n"
    );
    let mut f = t.start_polywan(&overlay_config(
        &[fam],
        &["wg0"],
        "overlay_kill_switch = true",
        &policies,
    ))?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(10))?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    t.wait_for("the kill switch's stages", Duration::from_secs(10), || {
        Ok(stages_installed(&t))
    })?;
    let rules = polywan_rules(&t, fam)?;
    let stages = stage_chains(&t)?;
    let pref = |r: &str| r.split(':').next().and_then(|p| p.trim().parse::<u32>().ok());
    let user = testbed::Local {
        uid: 1001,
        gid: 1001,
        cgroup: None,
    };
    let timeout = Duration::from_secs(3);
    let routed = |when: &str| -> Result<()> {
        let r = t.connect_as(
            Node::Router,
            &user,
            &servers(fam, 60, 4, TCP_PORT),
            4,
            false,
            timeout,
            &Default::default(),
        )?;
        assert!(
            r.iter()
                .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::B)),
            "{when}: user 1001 on B: {r:?}"
        );
        let r = t.connect_to(Node::Client, &servers(fam, 70, 4, TCP_PORT_HTTPS), 4, false, timeout)?;
        assert!(
            r.iter()
                .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::A)),
            "{when}: 443 from the LAN on A: {r:?}"
        );
        let r = t.connect_to(Node::Router, &servers(fam, 80, 4, TCP_PORT), 4, false, timeout)?;
        assert!(through_tunnel(&r), "{when}: the router's own into wg0: {r:?}");
        Ok(())
    };
    routed("at the start")?;
    let pinned = t.start_flow_as(
        Node::Router,
        &user,
        std::net::SocketAddr::new(testbed::plan::server(fam, 90), TCP_PORT),
        Duration::from_millis(50),
    )?;
    std::thread::sleep(Duration::from_millis(500));

    type Damage<'a> = Box<dyn Fn() -> Result<()> + 'a>;
    // Inclusive ranges of priorities.
    let delete_rules = |range: &'static [(u32, u32)]| -> Damage<'_> {
        let rules = &rules;
        let t = &t;
        Box::new(move || {
            let mut n = 0;
            for r in rules {
                if let Some(p) = pref(r)
                    && range.iter().any(|(a, b)| (*a..=*b).contains(&p))
                {
                    t.router().ip(&format!("{} rule del pref {p}", fam.flag()))?;
                    n += 1;
                }
            }
            anyhow::ensure!(n > 0, "no rule in {range:?}");
            Ok(())
        })
    };
    let kinds: Vec<(&str, Damage<'_>)> = vec![
        ("selection rules", delete_rules(&[(1401, 1431)])),
        (
            "landings",
            delete_rules(&[(1104, 1104), (1199, 1199), (1578, 1578), (1583, 1583), (1601, 1601)]),
        ),
        ("local policy pairs", delete_rules(&[(1500, 1577)])),
        (
            "overlay rules",
            delete_rules(&[(1105, 1120), (1203, 1203), (1584, 1599)]),
        ),
        ("overlay's pinned rule alone", delete_rules(&[(1203, 1203)])),
        (
            "kill switch stages",
            Box::new(|| {
                t.router().nft(
                    "flush chain inet polywan ks_post\nflush chain inet polywan ks_output\n\
                     flush chain inet polywan ks_forward\ndelete chain inet polywan ks_final\n",
                )
            }),
        ),
        // The forward stage intact but unreached.
        (
            "forward stage's jump alone",
            Box::new(|| t.router().nft("flush chain inet polywan forward_filter\n")),
        ),
        // The final stage's chain and jump kept, its hook gone.
        (
            "final stage's hook alone",
            Box::new(|| {
                t.router().nft(
                    "delete chain inet polywan ks_final\nadd chain inet polywan ks_final\n\
                     add rule inet polywan ks_final jump ks_post\n",
                )
            }),
        ),
    ];
    for (kind, damage) in &kinds {
        let tunnelled = if *kind == "overlay rules" {
            let flow = t.start_flow(Node::Client, testbed::plan::server(fam, 95), Duration::from_millis(50))?;
            std::thread::sleep(Duration::from_millis(500));
            Some(flow)
        } else {
            None
        };
        f.kill()?;
        damage().with_context(|| format!("removing the {kind}"))?;
        std::thread::sleep(Duration::from_secs(1));
        f.start(&t)?;
        f.wait_installed(&t)?;
        t.wait_for(&format!("{kind}: the layout repaired"), Duration::from_secs(5), || {
            Ok(polywan_rules(&t, fam)? == rules && stage_chains(&t)? == stages)
        })
        .with_context(|| {
            format!(
                "rules {:?}\nstages {}",
                polywan_rules(&t, fam).unwrap_or_default(),
                stage_chains(&t).unwrap_or_default()
            )
        })?;
        assert_eq!(f.started()?, "repaired", "{kind}");
        wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(5))?;
        routed(kind)?;
        if let Some(flow) = tunnelled {
            std::thread::sleep(Duration::from_secs(1));
            let r = flow.stop()?;
            assert!(
                r.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(1)))
                    && r.error.is_none()
                    && r.received > 0,
                "{kind}: the flow pinned to wg0 resumed once repaired: {r:?}"
            );
        }
    }
    let r = pinned.stop()?;
    assert!(
        r.uplink() == Some(Uplink::B) && r.continuous(Duration::from_secs(1)),
        "the connection pinned to B, its artifacts intact, uninterrupted: {r:?}"
    );
    Ok(())
}

/// AS-64's derivation refusals, IPv4 (the family plays no part): each with
/// FR-ROUTE-7's remedy, its finding only after half a second,
/// the rules withdrawn at once; zero mark, mark inside the field, no
/// table, two tables, a table routing through an uplink, a nexthop object,
/// a `blackhole` default beside the tunnel's default, wg-quick's automatic
/// mode (with `foreign_rule_after_guard` as related code); a `blackhole`
/// route of a `/24` accepted and listed; online `check-config` names the
/// remedy.
#[test]
#[ignore = "needs root and network namespaces"]
fn as64_wireguard_refusals_name_their_remedy() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let peer = t.start_wireguard_peer(1)?;
    t.wireguard_client(
        &peer,
        &WgClient {
            endpoint: fam,
            table: Some(TABLE),
            ..WgClient::default()
        },
    )?;
    let mut f = t.prepare_polywan(&overlay_config(&[fam], &["wg0"], "", ""))?;
    let check = polywan::output_text(&f.cli_config(&["check-config"])?);
    let m = transport_mark();
    expect_code_in_log(&check, Code::OverlayNotDerived);
    assert!(check.contains(&format!("FwMark = {m:#x}")), "{check}");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "not_derived", Some("zero_mark"), Duration::from_secs(3))?;
    let s = f.status()?;
    expect_code(&s, Code::OverlayNotDerived);
    // The status is degraded for it.
    expect_code(
        &serde_json::json!({ "reasons": s["status"]["reasons"] }),
        Code::OverlayNotDerived,
    );
    let detail = not_derived_detail(&f)?;
    assert!(
        detail.starts_with(&format!("To use wg0, for wg-quick, set these two lines under [Interface] in /etc/wireguard/wg0.conf: Table = 51821 and FwMark = {m:#x}"))
            && detail.contains(&format!("nmcli connection modify wg0 wireguard.fwmark {m:#x} ipv4.route-table 51821")),
        "{detail}"
    );
    let r = t.router();
    let derived = |what: &str| -> Result<()> {
        wait_derivation(&t, &f, "derived", None, Duration::from_secs(3))
            .map(|_| ())
            .map_err(|e| e.context(what.to_owned()))
    };
    t.router_wg(&format!("set wg0 fwmark {m:#x}"))?;
    // WireGuard notifies no change of its mark: a route change makes
    // PolyWAN read it again.
    r.ip(&format!("route add 10.97.0.0/16 dev wg0 table {TABLE}"))?;
    derived("the mark set")?;
    let refused = |reason: &str| -> Result<()> {
        // The rules go at once, the finding after the grace.
        t.wait_for(&format!("{reason}: rules withdrawn"), Duration::from_secs(2), || {
            Ok(!polywan_rules(&t, fam)?.iter().any(|l| l.starts_with("1105:")))
        })?;
        wait_derivation(&t, &f, "not_derived", Some(reason), Duration::from_secs(3))?;
        Ok(())
    };
    let cases: Vec<(&str, Vec<String>, Vec<String>)> = vec![
        ("mark_in_field", vec![], vec![]),
        (
            "several_tables",
            vec!["route add 10.99.0.0/16 dev wg0 table 51900".into()],
            vec!["route del 10.99.0.0/16 dev wg0 table 51900".into()],
        ),
        (
            "shared_table",
            vec![format!(
                "route add 198.51.99.0/24 via {} dev wana table {TABLE}",
                gateway(&t, fam, Uplink::A)?
            )],
            vec![format!("route del 198.51.99.0/24 table {TABLE}")],
        ),
        (
            "nexthop_objects",
            vec![
                "nexthop add id 77 dev wg0".into(),
                format!("route add 10.98.0.0/16 nhid 77 table {TABLE}"),
            ],
            vec![
                format!("route del 10.98.0.0/16 table {TABLE}"),
                "nexthop del id 77".into(),
            ],
        ),
        (
            "reject_default",
            vec![format!("route add blackhole default metric 300 table {TABLE}")],
            vec![format!("route del blackhole default metric 300 table {TABLE}")],
        ),
        (
            "automatic_mode",
            vec![
                format!("rule add not fwmark {m:#x} table {TABLE} priority 32000"),
                "rule add table main suppress_prefixlength 0 priority 31999".into(),
            ],
            vec!["rule del priority 32000".into(), "rule del priority 31999".into()],
        ),
    ];
    for (reason, set, undo) in cases {
        if reason == "mark_in_field" {
            t.router_wg(&format!("set wg0 fwmark {:#x}", polywan::encode(1)))?;
            r.ip(&format!("route add 10.96.0.0/16 dev wg0 table {TABLE}"))?;
        }
        for c in &set {
            r.ip(c)?;
        }
        refused(reason)?;
        let detail = not_derived_detail(&f)?;
        match reason {
            "reject_default" => assert!(
                detail.contains("Remove the route blackhole default from table 51820")
                    && detail.contains("overlay_kill_switch = true"),
                "{detail}"
            ),
            _ => assert!(detail.contains("FwMark = 0x"), "{reason}: {detail}"),
        }
        if reason == "automatic_mode" {
            let s = f.status()?;
            expect_code(
                finding(&s, Code::OverlayNotDerived).unwrap_or(&serde_json::Value::Null),
                Code::ForeignRuleAfterGuard,
            );
        }
        for c in &undo {
            r.ip(c)?;
        }
        if reason == "mark_in_field" {
            t.router_wg(&format!("set wg0 fwmark {m:#x}"))?;
            r.ip(&format!("route del 10.96.0.0/16 dev wg0 table {TABLE}"))?;
        }
        derived(&format!("after {reason}"))?;
    }
    // No table at all.
    for flag in ["-4", "-6"] {
        r.ip(&format!("{flag} route flush table {TABLE}"))?;
    }
    refused("no_table")?;
    r.ip(&format!("route add default dev wg0 table {TABLE}"))?;
    derived("its table back")?;
    // A blackhole /24 beside the tunnel's default is accepted and listed.
    r.ip(&format!("route add blackhole 10.95.0.0/24 table {TABLE}"))?;
    f.wait_status(&t, "the rejecting prefix listed", Duration::from_secs(2), |s| {
        overlay(s)["derivation"] == "derived"
            && overlay(s)["families"]["ipv4"]["rejecting"]["entries"][0] == "10.95.0.0/24"
    })?;
    assert!(
        finding(&f.status()?, Code::OverlayNotDerived).is_none(),
        "the finding clears once derived"
    );
    Ok(())
}

/// AS-57's runtime cases: a declared interface that does not exist yet is
/// accepted; an existing tunnel that is neither WireGuard nor Tailscale (a
/// `tun` device without Tailscale's rules) is refused at startup, by
/// `check-config` and by a reload, with FR-CFG-16's message; a Tailscale
/// interface (tailscaled's rule shapes, written by hand) is refused with a
/// `fwmark_mask` overlapping `0x00ff0000`, and accepted and derived with
/// one disjoint from it (the scenario's own mask, unless it overlaps);
/// beside it, a wg-quick file without `MTU` is warned about with the line
/// to add (AS-69's MTU case).
#[test]
#[ignore = "needs root and network namespaces"]
fn as57_overlay_types_at_startup_and_reload() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let r = t.router();
    r.ip("tuntap add dev tun0 mode tun")?;
    r.ip("link set tun0 up")?;
    let check = t.prepare_polywan(&overlay_config(&[fam], &["tun0"], "", ""))?;
    expect_code_in_log(
        &polywan::output_text(&check.cli_config(&["check-config"])?),
        Code::OverlayTypeUnsupported,
    );
    // Refused starts write nothing, so that the mask can change after.
    assert_refused(
        &t,
        &overlay_config(&[fam], &["tun0"], "", ""),
        "Remove the [[overlay]] block of tun0",
    )?;
    // tailscaled's shapes: its bypass mark rule and its table 52.
    for c in [
        "rule add fwmark 0x80000/0xff0000 table main priority 5210",
        "rule add table 52 priority 5270",
        "route add 100.64.0.0/10 dev tun0 table 52",
    ] {
        r.ip(c)?;
    }
    let config = overlay_config(&[fam], &["tun0", "wg9"], "", "");
    let overlapping = match polywan::mask() {
        TAILSCALE => config.clone(),
        0xff00_0000 => format!("[routing]\nfwmark_mask = 0xff0000\n{config}"),
        m => config.replace(&format!("fwmark_mask = {m:#x}"), "fwmark_mask = 0xff0000"),
    };
    assert_refused(&t, &overlapping, "disjoint from 0x00ff0000")?;
    if polywan::mask() == TAILSCALE {
        return Ok(());
    }
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "tun0 derived as Tailscale", Duration::from_secs(5), |s| {
        overlay(s)["derivation"] == "derived"
            && overlay(s)["type"] == "tailscale"
            && overlay(s)["selector"] == "0x80000/0x00ff0000"
            && overlay(s)["table"] == 52
            && s["overlays"][1]["derivation"] == "interface_absent"
    })?;
    // A reload declaring a tun device without Tailscale's rules is refused.
    r.ip("tuntap add dev tun1 mode tun")?;
    f.write_config(&overlay_config(&[fam], &["tun0", "wg9", "tun1"], "", ""))?;
    let out = f.reload_cli()?;
    let text = polywan::output_text(&out);
    assert!(
        !out.status.success() && text.contains("Remove the [[overlay]] block of tun1"),
        "{text}"
    );
    f.stop()?;
    // AS-69's MTU warning: a wg-quick tunnel without `MTU` beside the
    // Tailscale interface, at startup and in check-config (FR-ROUTE-7).
    let wg = format!("wgm{}", std::process::id() % 100_000);
    r.ip(&format!("link add {wg} type wireguard"))?;
    let file = std::path::PathBuf::from(format!("/etc/wireguard/{wg}.conf"));
    std::fs::create_dir_all("/etc/wireguard")?;
    let write = |text: &str| -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&file);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true).mode(0o600);
        std::io::Write::write_all(&mut o.open(&file)?, text.as_bytes())?;
        Ok(())
    };
    write("[Interface]\nListenPort = 51999\n[Peer]\nAllowedIPs = 0.0.0.0/0\n")?;
    let both = t.prepare_polywan(&overlay_config(&[fam], &["tun0", &wg], "", ""))?;
    let text = polywan::output_text(&both.cli_config(&["check-config"])?);
    let _ = std::fs::remove_file(&file);
    expect_code_in_log(&text, Code::OverlayMtuMissing);
    assert!(
        text.contains(&format!(
            "add this line under [Interface] in /etc/wireguard/{wg}.conf: MTU = 1420"
        )),
        "{text}"
    );
    write("[Interface]\nMTU = 1380\n")?;
    let text = polywan::output_text(&both.cli_config(&["check-config"])?);
    let _ = std::fs::remove_file(&file);
    assert!(!text.contains(Code::OverlayMtuMissing.as_str()), "{text}");
    Ok(())
}

/// AS-69's waiting states (namespace part): with the kill switch on, an
/// overlay declared before it exists waits for its transport's derivation;
/// a WireGuard tunnel whose server does not answer waits for its tunnel,
/// its transport authorised, and after 30 s of initiations without a
/// handshake `overlay_not_connecting` says so (FR-KS-13); nothing leaves in
/// clear meanwhile; once the tunnel carries traffic the waiting state and
/// the finding end and traffic flows through it (FR-KS-5).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_the_kill_switch_waits_for_the_transport_then_the_tunnel() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let config = overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", "");
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "waiting for the derivation", Duration::from_secs(5), |s| {
        overlay(s)["derivation"] == "interface_absent" && overlay(s)["waiting"] == "waiting_for_derivation"
    })?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    // The server is up, but the client's endpoint is an address nobody
    // answers on: its transport is authorised, its tunnel never comes up.
    let peer = wg_quick(&t, fam, Some(1))?;
    let real = format!("{}:{}", testbed::plan::wg_endpoint(1, fam), testbed::plan::wg_port(1));
    t.router_wg(&format!(
        "set wg0 peer {} endpoint 192.0.2.99:{}",
        peer.server.public,
        testbed::plan::wg_port(1)
    ))?;
    f.wait_status(&t, "waiting for the tunnel", Duration::from_secs(10), |s| {
        overlay(s)["derivation"] == "derived" && overlay(s)["waiting"] == "waiting_for_tunnel"
    })?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let r = t.connect_to(Node::Client, &dsts, 3, false, Duration::from_secs(2))?;
    assert!(r.iter().all(|c| c.outcome != Outcome::Ok), "nothing passes yet: {r:?}");
    no_server_traffic(&egress.since(&mark)?, "while the tunnel is down");
    // FR-KS-13: its initiations keep leaving without a handshake for 30 s.
    f.wait_status(
        &t,
        "the overlay reported as not connecting",
        Duration::from_secs(50),
        |s| has(s, Code::OverlayNotConnecting, "wg0"),
    )?;
    // Its line, from the transport's entries, all on one uplink.
    f.wait_status(&t, "the line named", Duration::from_secs(5), |s| {
        s["findings"]["entries"].as_array().into_iter().flatten().any(|x| {
            x["code"] == Code::OverlayNotConnecting.as_str()
                && ["through a:", "through b:"]
                    .iter()
                    .any(|l| x["summary"].as_str().is_some_and(|m| m.contains(l)))
                && x["detail"].as_str().is_some_and(|d| {
                    d.contains("run polywan portal-login a,") || d.contains("run polywan portal-login b,")
                })
        })
    })?;
    ::polywan::doc::testing::expect_code(&f.status()?, Code::OverlayNotConnecting);
    t.router_wg(&format!("set wg0 peer {} endpoint {real}", peer.server.public))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    f.wait_status(&t, "the tunnel up", Duration::from_secs(12), |s| {
        overlay(s)["waiting"].is_null() && !has(s, Code::OverlayNotConnecting, "wg0")
    })?;
    let r = t.connect_to(Node::Client, &dsts, 3, false, Duration::from_secs(3))?;
    assert!(through_tunnel(&r), "through the tunnel under the kill switch: {r:?}");
    no_server_traffic(&egress.since(&mark)?, "the whole run");
    Ok(())
}

/// The kill switch's blocked destinations in the status.
fn blocked(s: &serde_json::Value) -> Vec<serde_json::Value> {
    s["kill_switch"]["blocked"]["entries"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// A blocked destination of the status as `ADDRESS:PORT/PROTOCOL`.
fn destination_of(b: &serde_json::Value) -> String {
    format!(
        "{}:{}/{}",
        b["address"].as_str().unwrap_or(""),
        b["port"],
        b["protocol"].as_str().unwrap_or("")
    )
}

/// The status's blocked destination `destination` (`ADDRESS:PORT/PROTOCOL`).
fn blocked_entry(s: &serde_json::Value, destination: &str) -> Option<serde_json::Value> {
    blocked(s).into_iter().find(|b| destination_of(b) == destination)
}

/// AS-69's undeclared OpenVPN tunnel, its client retrying: with the kill
/// switch on and only an absent overlay declared, the client's packets to
/// its server are rejected through the uplinks, the destination is
/// reported once with FR-KS-9's text (event `kill_switch_blocked`), its
/// count of rejected packets grows with the retries, and nothing reaches
/// the server (FR-KS-9).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_an_undeclared_openvpn_is_reported_once() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let f = t.start_polywan(&overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", ""))?;
    f.wait_installed(&t)?;
    let after = f.latest_event()?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let pki = OvpnPki::new()?;
    let server = t.start_openvpn_server(1, &pki)?;
    let _client = t.openvpn_client(
        &server,
        &pki,
        &OvpnClient {
            wait: false,
            ..OvpnClient::default()
        },
    )?;
    let destination = format!(
        "{}:{}/udp",
        testbed::plan::ovpn_endpoint(1, fam),
        testbed::plan::ovpn_port(1)
    );
    f.wait_event(after, "kill_switch_blocked", &destination, 1, Duration::from_secs(25))?;
    let s = f.status()?;
    let first = blocked_entry(&s, &destination).context("the destination in the status")?;
    assert_eq!(first["report"], "undeclared_vpn", "{first}");
    assert!(
        first["uplink"].as_str().is_some_and(|u| u == "a" || u == "b"),
        "{first}"
    );
    let before = first["packets"].as_u64().unwrap_or(0);
    f.wait_status(&t, "the count growing with the retries", Duration::from_secs(30), |s| {
        blocked_entry(s, &destination).is_some_and(|e| e["packets"].as_u64().unwrap_or(0) > before)
    })?;
    let message = format!(
        "The kill switch blocked connections to {destination}. Undeclared VPNs cannot establish their transport under this configuration. If this is your VPN, use a supported declared overlay, or turn off the kill switch to allow unprotected uplink traffic."
    );
    let reports: Vec<_> = f
        .events()?
        .into_iter()
        .filter(|(seq, kind, line)| *seq > after && kind == "kill_switch_blocked" && line.contains(&destination))
        .collect();
    assert_eq!(reports.len(), 1, "reported once: {reports:?}");
    assert!(reports[0].2.contains(&message), "{}", reports[0].2);
    let server_ip: IpAddr = testbed::plan::ovpn_endpoint(1, fam);
    let leaked: Vec<_> = egress
        .since(&mark)?
        .into_iter()
        .filter(|(_, p)| p.dst == Some(server_ip))
        .collect();
    assert!(leaked.is_empty(), "nothing reaches the server: {leaked:?}");
    Ok(())
}

/// AS-70 (namespace part): `bootstrap_dns = true` with libc DNS: wg-quick's
/// phase with no peer (the interface down, `wg` retrying the endpoint's
/// name) opens wg0's window; the router's DNS to the provider's resolver
/// passes while it is open; the peer set with its endpoint closes it
/// (`complete`), the next one allowed 10 minutes after the opening; the
/// tunnel then carries traffic under the kill switch (FR-KS-10).
#[test]
#[ignore = "needs root and network namespaces"]
fn as70_a_bootstrap_window_lets_wireguard_resolve_its_endpoint() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let peer = t.start_wireguard_peer(1)?;
    let host = "wg1.vpn.test";
    let dns = t.start_dns(&[(host, testbed::plan::wg_endpoint(1, fam))])?;
    let config = overlay_config(
        &[fam],
        &[],
        "overlay_kill_switch = true",
        "[[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = true\n",
    );
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    let after = f.latest_event()?;
    let client = WgClient {
        endpoint: fam,
        fwmark: Some(transport_mark()),
        table: Some(TABLE),
        keepalive: Some(1),
        ..WgClient::default()
    };
    let mut wg = t.wireguard_client_resolving(&peer, &client, host)?;
    f.wait_event(
        after,
        "bootstrap_window_changed",
        "DNS bootstrap open for wg0",
        1,
        Duration::from_secs(10),
    )?;
    t.wait_for("wg to resolve the endpoint", Duration::from_secs(20), || {
        Ok(wg.exited()?.is_some())
    })?;
    assert_eq!(
        wg.exited()?,
        Some(true),
        "{}\n== dns\n{}\n== polywan\n{}",
        std::fs::read_to_string(&wg.log).unwrap_or_default(),
        std::fs::read_to_string(&dns.log).unwrap_or_default(),
        f.log()
            .lines()
            .filter(|l| l.contains("bootstrap") || l.contains("kill_switch"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let queries = std::fs::read_to_string(&dns.log)?;
    assert!(
        queries.contains(host),
        "the router's query reached the resolver: {queries}"
    );
    t.wg_finish(&peer, &client)?;
    f.wait_event(
        after,
        "bootstrap_window_changed",
        "closed (complete)",
        1,
        Duration::from_secs(10),
    )?;
    let s = f.status()?;
    let w = &s["kill_switch"]["bootstrap"][0];
    assert_eq!(
        (w["overlay"].as_str(), w["state"].as_str()),
        (Some("wg0"), Some("closed")),
        "{w}"
    );
    assert!(w["next_allowed"].is_string(), "{w}");
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    t.router().nft(
        "table inet wgnat {\n  chain post {\n    type nat hook postrouting priority 100; policy accept;\n    oifname \"wg0\" masquerade\n  }\n}\n",
    )?;
    // The overlay's rules come after the nftables change that lets the
    // handshake out (FR-REC-2), with a listing of the table in between (up
    // to 0.9 s on a loaded host); until then the kill switch rejects the
    // LAN's traffic.
    t.wait_for("the overlay default", Duration::from_secs(10), || {
        Ok(polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1584:")))
    })?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let r = t.connect_to(Node::Client, &dsts, 3, false, Duration::from_secs(3))?;
    assert!(through_tunnel(&r), "through the tunnel under the kill switch: {r:?}");
    Ok(())
}

/// Whether every connection succeeded through the Tailscale exit node (the
/// server saw a tailnet source).
fn through_tailscale(r: &[testbed::traffic::ConnResult]) -> bool {
    // 100.64.0.0/10.
    let tailnet = |a: IpAddr| matches!(a, IpAddr::V4(v) if v.octets()[0] == 100 && v.octets()[1] & 0xc0 == 64);
    !r.is_empty()
        && r.iter()
            .all(|c| c.outcome == Outcome::Ok && c.observed.is_some_and(|o| tailnet(o.ip())))
}

/// The router's tailscaled logged in to `hs` through the exit node
/// `exit`, with the administrator's masquerade on tailscale0 so that the
/// exit node accepts the downlinks' forwarded traffic; with the running
/// PolyWAN `f`, its derivation measured during the login
/// ([`tailscale_up_derived`]).
fn tailscale_router(
    t: &Topology,
    hs: &testbed::tailscale::Headscale,
    exit: IpAddr,
    f: Option<&polywan::Polywan>,
) -> Result<testbed::tailscale::Tailscaled> {
    let extra = ["--exit-node", &exit.to_string()];
    let ts = match f {
        Some(f) => tailscale_up_derived(t, f, hs, &extra)?,
        None => {
            let ts = t.start_tailscaled(Node::Router, "tailscale0", 41641)?;
            t.tailscale_up(&ts, hs, "router", &extra)?;
            ts
        }
    };
    t.router().nft(
        "table inet tsnat {\n  chain post {\n    type nat hook postrouting priority 100; policy accept;\n    oifname \"tailscale0\" masquerade\n  }\n}\n",
    )?;
    Ok(ts)
}

/// PolyWAN's derivation of the router's tailscale0 under the kill switch,
/// sampled while tailscaled starts (through
/// [`Topology::start_tailscaled_polling`]) and while it logs in
/// ([`Derivation::login`]): every 100 ms, the kernel state the derivation
/// reads ([`tailscale_derivable`]) and the status's derivation. The
/// longest stretch in which that kernel state held without `derived` must
/// stay within 5 s, from its first appearance and again after any loss
/// (measured 55 ms once; a 17 s delay was hidden by a login slower than
/// 20 s on min's load, since the derivation was awaited only after the
/// login). Stretches between samples taken elsewhere (a
/// test's own waits) count whole, so the figure is an upper bound. One
/// line with the times, tailscaled's state and the kill switch's
/// rejections goes to the gate's output on every run, failures included.
struct Derivation {
    began: Instant,
    first_state: Option<Duration>,
    first_derived: Option<Duration>,
    waiting_since: Option<Instant>,
    longest: Duration,
    losses: u32,
    was_derived: bool,
}

impl Derivation {
    const BOUND: Duration = Duration::from_secs(5);

    fn new() -> Self {
        Derivation {
            began: Instant::now(),
            first_state: None,
            first_derived: None,
            waiting_since: None,
            longest: Duration::ZERO,
            losses: 0,
            was_derived: false,
        }
    }

    /// One sample.
    fn poll(&mut self, t: &Topology, f: &polywan::Polywan) -> Result<()> {
        let state = tailscale_derivable(t)?;
        let derived = overlay_named(&f.status()?, "tailscale0")["derivation"] == "derived";
        let now = Instant::now();
        if state {
            self.first_state.get_or_insert(now - self.began);
        }
        if derived {
            self.first_derived.get_or_insert(now - self.began);
        } else if self.was_derived {
            self.losses += 1;
        }
        self.was_derived = derived;
        if let Some(w) = self.waiting_since {
            self.longest = self.longest.max(now - w);
        }
        self.waiting_since = match (state && !derived, self.waiting_since) {
            (true, w) => w.or(Some(now)),
            (false, _) => None,
        };
        Ok(())
    }

    /// Logs `ts` in to `hs` with `extra` flags (`tailscale up`, at most the
    /// CLI's 60 s), sampling until it has exited and tailscale0 is derived
    /// (at most 70 s), then checks the bound and the login.
    fn login(
        mut self,
        t: &Topology,
        f: &polywan::Polywan,
        ts: &testbed::tailscale::Tailscaled,
        hs: &testbed::tailscale::Headscale,
        extra: &[&str],
    ) -> Result<()> {
        let mut up = t.tailscale_up_child(ts, hs, "router", extra, 60)?;
        let started = Instant::now();
        let mut exited = None;
        let polled = (|| -> Result<()> {
            loop {
                self.poll(t, f)?;
                if exited.is_none() {
                    exited = up.exited()?.map(|ok| (started.elapsed(), ok));
                }
                if self.longest > Self::BOUND
                    || (exited.is_some() && self.was_derived)
                    || started.elapsed() > Duration::from_secs(70)
                {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })();
        let blocked = f
            .status()
            .map(|s| s["kill_switch"]["blocked"]["entries"].clone())
            .unwrap_or_default();
        let packets: u64 = blocked
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e["packets"].as_u64())
            .sum();
        let backend = backend_state(t, ts).unwrap_or_else(|e| format!("unreadable ({e})"));
        let Derivation {
            first_state,
            first_derived,
            longest,
            losses,
            ..
        } = self;
        notice(&format!(
            "MEASURE tailscale0 derivation from tailscaled's start: kernel state at {first_state:?}, derived at {first_derived:?}, longest wait {longest:?}, derivation lost {losses} times; tailscale up {exited:?} (elapsed, success), backend state {backend}, {packets} rejected packets in {} blocked entries",
            blocked.as_array().map_or(0, Vec::len)
        ));
        let report = || {
            let keys = [
                "overlay",
                "tailscale",
                "derivation",
                "lost",
                "overrun",
                "resync",
                "full reconciliation",
                "re-reading",
            ];
            format!(
                "== tailscale up\n{}\n== tailscaled's dials\n{}\n== blocked\n{blocked}\n== rules, tailscale0, table 52\n{}\n== PolyWAN's log\n{}",
                std::fs::read_to_string(&up.log).unwrap_or_default(),
                tailscaled_dials(&ts.daemon.log),
                t.router()
                    .sh("ip rule; ip -br addr show dev tailscale0; ip route show table 52")
                    .unwrap_or_default(),
                f.log()
                    .lines()
                    .filter(|l| keys.iter().any(|k| l.contains(k)))
                    .take(400)
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        };
        polled.with_context(report)?;
        if longest > Self::BOUND || first_derived.is_none() {
            anyhow::bail!(
                "tailscale0 not derived within {:?} of the kernel state its derivation reads (longest wait {longest:?}, kernel state at {first_state:?}, derived at {first_derived:?})\n{}",
                Self::BOUND,
                report()
            );
        }
        match exited {
            Some((_, true)) => Ok(()),
            Some((after, false)) => anyhow::bail!("tailscale up failed after {after:?}\n{}", report()),
            None => anyhow::bail!("tailscale up still running after 70 s\n{}", report()),
        }
    }
}

/// The router's tailscaled started and logged in to `hs` with `extra`
/// flags, PolyWAN's derivation sampled throughout ([`Derivation`]).
fn tailscale_up_derived(
    t: &Topology,
    f: &polywan::Polywan,
    hs: &testbed::tailscale::Headscale,
    extra: &[&str],
) -> Result<testbed::tailscale::Tailscaled> {
    let mut d = Derivation::new();
    let ts = t.start_tailscaled_polling(Node::Router, "tailscale0", 41641, &mut || d.poll(t, f))?;
    d.login(t, f, &ts, hs, extra)?;
    Ok(ts)
}

/// Whether the router's kernel holds what PolyWAN's derivation of a
/// Tailscale overlay reads (FR-ROUTE-7, overlay.rs `tailscale`): the
/// device tailscale0, a rule looking up table 52 with no selector, and
/// table 52 routing through tailscale0, or (before the login) routing
/// nothing but `throw` routes while tailscale0 has no address other than
/// an IPv6 link-local one.
fn tailscale_derivable(t: &Topology) -> Result<bool> {
    let out = t.router().sh(
        "for c in 'link show dev tailscale0' 'addr show dev tailscale0' '-4 rule' '-6 rule' '-4 route show table 52' '-6 route show table 52'; do printf @; ip -j $c 2>/dev/null | tr -d '\\n'; echo; done",
    )?;
    // One line per command, each marked, an absent object's empty.
    let parsed: Vec<serde_json::Value> = out
        .lines()
        .filter_map(|l| l.strip_prefix('@'))
        .map(|l| serde_json::from_str(l).unwrap_or(serde_json::Value::Array(Vec::new())))
        .collect();
    let [link, addrs, rules4, rules6, routes4, routes6] = &parsed[..] else {
        anyhow::bail!("unexpected output: {out}");
    };
    let all = |v: &serde_json::Value| v.as_array().cloned().unwrap_or_default();
    if all(link).is_empty() {
        return Ok(false);
    }
    let rule = all(rules4).into_iter().chain(all(rules6)).any(|r| {
        r["table"] == "52"
            && r["src"] == "all"
            && r.as_object().is_some_and(|o| {
                o.keys()
                    .all(|k| ["priority", "src", "table", "protocol"].contains(&k.as_str()))
            })
    });
    let routes: Vec<_> = all(routes4).into_iter().chain(all(routes6)).collect();
    let through = routes.iter().any(|r| r["dev"] == "tailscale0");
    let bare = all(addrs)
        .iter()
        .flat_map(|a| all(&a["addr_info"]))
        .all(|a| a["family"] == "inet6" && a["scope"] == "link");
    let nothing = routes.iter().all(|r| r["type"] == "throw");
    Ok(rule && (through || (bare && nothing)))
}

/// FR-OFL-8's validation corpus, run by hand:
/// tailscaled's own rules on the router in each firewall mode, logged in to
/// headscale, dumped by the script `POLYWAN_D15_DUMP` (run in the router's
/// namespace with the prefix `POLYWAN_D15_OUT/NAME`); with
/// `POLYWAN_D15_DOCKER`, an `iptables-nft-save` of Docker's rules, also
/// beside them: loaded after tailscaled in nftables mode, and before it in
/// its `auto` mode (which chooses its backend from what it finds). The case
/// does nothing without the first two.
#[test]
#[ignore = "needs root and network namespaces"]
fn tailscale_rulesets() -> Result<()> {
    let (Ok(dump), Ok(out)) = (std::env::var("POLYWAN_D15_DUMP"), std::env::var("POLYWAN_D15_OUT")) else {
        return Ok(());
    };
    let docker = std::env::var("POLYWAN_D15_DOCKER").ok();
    let mut runs = vec![
        ("tailscale-nftables", "nftables", None),
        ("tailscale-iptables", "iptables", None),
    ];
    if let Some(d) = &docker {
        runs.push(("tailscale-nftables-docker-after", "nftables", Some((d.as_str(), false))));
        runs.push(("tailscale-auto-docker-before", "auto", Some((d.as_str(), true))));
        runs.push(("tailscale-iptables-docker-before", "iptables", Some((d.as_str(), true))));
    }
    for (name, mode, docker) in runs {
        let t = build();
        let load = |d: &str| t.router().sh(&format!("iptables-nft-restore --noflush < {d}"));
        if let Some((d, true)) = docker {
            load(d)?;
        }
        let hs = t.start_headscale(8080, None)?;
        let ts = t.start_tailscaled_mode(Node::Router, "tailscale0", 41641, mode)?;
        t.tailscale_up(&ts, &hs, "router", &[])?;
        // Its rules are written once the engine is configured.
        std::thread::sleep(Duration::from_secs(3));
        if let Some((d, false)) = docker {
            load(d)?;
        }
        // The generation before the listings, the kernel's dumps of
        // iptables-nft's tables after them.
        let generation = nft_generation(&t)?;
        t.router().sh(&format!("sh {dump} {out}/{name}"))?;
        let xt = serde_json::json!({"generation": generation, "dumps": xt_dumps(&t)?});
        std::fs::write(format!("{out}/{name}.xt.json"), xt.to_string())?;
        drop(ts);
    }
    Ok(())
}

/// AS-64 and AS-69 with tailscaled itself (namespace part): headscale and
/// an exit node on the internet node, the control server by address on a
/// port other than 443 (on 443: the next test); with the kill switch on, tailscaled started after
/// PolyWAN comes up (its first marked connections, rejected before the
/// derivation, are retried), the Tailscale overlay is derived from its own
/// rules, the router's and the downlink's new flows go through the exit
/// node, nothing leaves in clear, and tailscaled's packets rejected before
/// the derivation are attributed to its overlay, never reported as an
/// undeclared VPN (FR-ROUTE-7, FR-KS-5, FR-KS-9, FR-KS-11).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_a_tailscale_overlay_comes_up_under_the_kill_switch() -> Result<()> {
    tailscale_under_the_kill_switch(8080)
}

/// The same with the control server on port 443, the port tailscaled
/// falls back to after a blocked attempt (S6c).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_a_tailscale_overlay_with_its_control_server_on_443() -> Result<()> {
    tailscale_under_the_kill_switch(443)
}

fn tailscale_under_the_kill_switch(port: u16) -> Result<()> {
    // FR-CFG-16: a field overlapping Tailscale's byte refuses its overlay
    // (as57 covers the refusal).
    if polywan::mask() & TAILSCALE != 0 {
        return Ok(());
    }
    let fam = Family::V4;
    let t = build();
    let hs = t.start_headscale(port, None)?;
    let (_exit, exit_ip) = t.start_exit_node(&hs)?;
    let mut f = t.prepare_polywan(&overlay_config(
        &[fam],
        &["tailscale0"],
        "overlay_kill_switch = true",
        "",
    ))?;
    let socket = t.dir().join("tailscaled-tailscale0").join("sock");
    f.set_env("POLYWAN_TEST_TAILSCALE_SOCKET", &socket.display().to_string());
    // A failed read of tailscaled's state is logged at debug level: the
    // reports below list them (an unknown state forgets the control
    // server's address for the record's classification).
    f.set_env("POLYWAN_LOG", "debug");
    f.start(&t)?;
    f.wait_installed(&t)?;
    let after = f.latest_event()?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let started = Instant::now();
    let up = tailscale_router(&t, &hs, exit_ip, Some(&f));
    eprintln!("tailscale up after {:?}", started.elapsed());
    let dials = || tailscaled_dials(&t.dir().join("tailscaled-tailscale0/log"));
    let _ts = up.with_context(|| {
        format!(
            "== tailscaled\n{}\n== status\n{}",
            dials(),
            f.status()
                .map(|s| format!("{}\n{}", s["overlays"], s["kill_switch"]["blocked"]["entries"]))
                .unwrap_or_default()
        ) + &format!(
            "\n== links\n{}\n== rules\n{}\n== record\n{}",
            t.router()
                .sh("ip -br link; ip route show table 52 || true")
                .unwrap_or_default()
                + &f.log()
                    .lines()
                    .filter(|l| l.contains("overlay") || l.contains("tailscale"))
                    .take(30)
                    .collect::<Vec<_>>()
                    .join("\n"),
            t.router().ip("rule").unwrap_or_default(),
            t.router()
                .sh("nft list set inet polywan rejected_output_v4")
                .unwrap_or_default()
        )
    })?;
    f.wait_status(&t, "the Tailscale overlay derived", Duration::from_secs(30), |s| {
        overlay(s)["derivation"] == "derived" && overlay(s)["type"] == "tailscale"
    })?;
    f.wait_status(&t, "whole family", Duration::from_secs(30), |s| {
        overlay(s)["families"]["ipv4"]["coverage"] == "whole_family"
    })?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let timeout = Duration::from_secs(3);
    t.wait_for("traffic through the exit node", Duration::from_secs(30), || {
        Ok(through_tailscale(&t.connect_to(
            Node::Client,
            &dsts,
            3,
            false,
            timeout,
        )?))
    })?;
    let r = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(through_tailscale(&r), "the router's own flows: {r:?}");
    no_server_traffic(&egress.since(&mark)?, "the whole run");
    no_tailscale_reports(&f, after, &dials())?;
    only_tailscaleds_ports_at_its_control_server(&t, &f, port)
}

/// At the address of a control server given by address,
/// only TCP to its port, 80 and 443 is tailscaled's. The router's
/// connections bound to wana (past the exit node's route, without
/// tailscaled's mark) to the control server's port are listed as
/// Tailscale's, without an event; to another TCP port, or over UDP to the
/// same port, they are reported for an undeclared VPN.
fn only_tailscaleds_ports_at_its_control_server(t: &Topology, f: &polywan::Polywan, port: u16) -> Result<()> {
    let ctrl = testbed::plan::control_server(Family::V4);
    let after = f.latest_event()?;
    let bound = testbed::agent::Binding {
        source: None,
        device: Some("wana".into()),
    };
    let at = |p| std::net::SocketAddr::new(ctrl, p).to_string();
    let (own, tcp, udp) = (at(port) + "/tcp", at(1194) + "/tcp", at(port) + "/udp");
    // tailscaled's own rejected attempts may already be listed, with
    // another uplink or mark (seen: its marked attempts at the control
    // server through b before the derivation): the probes' entries are
    // a's, and the probe's packets must add to the control port's.
    let on_a = |s: &serde_json::Value, d: &str| {
        blocked(s)
            .into_iter()
            .filter(|b| b["uplink"] == "a" && destination_of(b) == d)
            .collect::<Vec<_>>()
    };
    let packets = |s: &serde_json::Value| -> u64 { on_a(s, &own).iter().filter_map(|e| e["packets"].as_u64()).sum() };
    let before = packets(&f.status()?);
    let timeout = Duration::from_millis(500);
    t.connect_bound(Node::Router, &[at(port), at(1194)], 2, false, timeout, &bound)?;
    t.connect_bound(Node::Router, &[at(port)], 1, true, timeout, &bound)?;
    for d in [&tcp, &udp] {
        f.wait_event(after, "kill_switch_blocked", d, 1, Duration::from_secs(25))?;
    }
    f.wait_status(
        t,
        "the control server's port listed as Tailscale's",
        Duration::from_secs(25),
        |s| packets(s) > before && on_a(s, &own).iter().all(|e| e["report"] == "overlay_transport"),
    )
    .with_context(|| {
        let at_ctrl = |v: &serde_json::Value| v.to_string().contains(&ctrl.to_string());
        format!(
            "{before} packets before\n== blocked, overlays\n{:?}\n== events\n{:?}\n== set\n{}\n== log\n{}",
            f.status()
                .map(|s| (
                    blocked(&s).into_iter().filter(at_ctrl).collect::<Vec<_>>(),
                    s["overlays"].clone()
                ))
                .unwrap_or_default(),
            f.events_json(after).unwrap_or_default(),
            t.router()
                .sh("nft list set inet polywan rejected_output_v4")
                .unwrap_or_default(),
            f.log()
                .lines()
                .filter(|l| l.contains("tailscale") || l.contains("kill switch"))
                .rev()
                .take(20)
                .collect::<Vec<_>>()
                .join("\n"),
        )
    })?;
    let s = f.status()?;
    for d in [&tcp, &udp] {
        let e = on_a(&s, d);
        assert!(
            !e.is_empty() && e.iter().all(|e| e["report"] == "undeclared_vpn"),
            "{d}: {e:?}"
        );
    }
    let events = f.events_json(after)?;
    assert!(
        !events
            .iter()
            .any(|e| e["type"] == "kill_switch_blocked" && e.to_string().contains(&own)),
        "{events:?}"
    );
    Ok(())
}

/// tailscaled's lines about its control and relay connections in `log`,
/// for a failure's report.
fn tailscaled_dials(log: &std::path::Path) -> String {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|l| {
            ["control", "dial", "443", "noise", "bootstrapDNS", "derp"]
                .iter()
                .any(|w| l.contains(w))
        })
        .take(80)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Nothing of tailscaled's reported as an undeclared VPN after event
/// `after`: neither in the status's blocked destinations nor as a
/// `kill_switch_blocked` event other than DNS. The router's DNS (the
/// host's resolver, where the namespace inherits it) is not tailscaled's
/// transport: FR-KS-9 reports it as DNS. Nor is the cloud's metadata
/// service, which tailscaled asks on a cloud host (a GitHub runner on
/// Azure): the namespace sees the host's firmware tables, and the request
/// to 169.254.169.254 is blocked and reported as any other destination of
/// the VPN's process outside its transport.
fn no_tailscale_reports(f: &polywan::Polywan, after: u64, dials: &str) -> Result<()> {
    let undeclared: Vec<_> = blocked(&f.status()?)
        .into_iter()
        .filter(|b| b["report"] == "undeclared_vpn" && b["address"] != "169.254.169.254")
        .collect();
    assert!(
        undeclared.is_empty(),
        "tailscaled's own packets are its overlay's: {undeclared:?}\n== tailscaled's dials\n{dials}"
    );
    let events = f.events()?;
    assert!(
        !events.iter().any(|(seq, kind, line)| {
            *seq > after
                && kind == "kill_switch_blocked"
                && !line.contains("DNS queries")
                && !line.contains("169.254.169.254")
        }),
        "{events:?}\n== tailscaled's dials\n{dials}\n== PolyWAN's failed reads of tailscaled's state\n{}",
        f.log()
            .lines()
            .filter(|l| l.contains("tailscaled's local interface"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(())
}

/// AS-69's first control connection, its port-443 fallback provoked: the
/// control server on 8080 by address, every new connection to 8080 after the
/// first (the key's fetch) dropped until the
/// attempt on 443 has reached the internet node, so that the Noise dial
/// waits and tailscaled also tries port 443 half a second later; no
/// login, hence no relay connection, can happen before. tailscaled
/// 1.104.1 marks that attempt like its others: it leaves as the overlay's
/// transport, nothing is blocked, and tailscaled logs in once 8080
/// answers again. The router counts the attempt's SYNs by mark before
/// PolyWAN's stages and the internet node those that arrive, so a version
/// that leaves it unmarked fails with the counts.
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_tailscaleds_port_443_fallback_leaves_as_its_transport() -> Result<()> {
    if polywan::mask() & TAILSCALE != 0 {
        return Ok(());
    }
    let fam = Family::V4;
    let t = build();
    let hs = t.start_headscale(8080, None)?;
    let (_exit, exit_ip) = t.start_exit_node(&hs)?;
    let ctrl = testbed::plan::control_server(fam);
    let mut f = t.prepare_polywan(&overlay_config(
        &[fam],
        &["tailscale0"],
        "overlay_kill_switch = true",
        "",
    ))?;
    let socket = t.dir().join("tailscaled-tailscale0").join("sock");
    f.set_env("POLYWAN_TEST_TAILSCALE_SOCKET", &socket.display().to_string());
    // A report gives the reads of tailscaled's state (debug lines).
    f.set_env("POLYWAN_LOG", "debug");
    f.start(&t)?;
    f.wait_installed(&t)?;
    let after = f.latest_event()?;
    t.router().nft(&format!(
        "table inet tb_syn443 {{\n  counter unmarked {{}}\n  counter marked {{}}\n  counter not_transport {{}}\n  counter unmarked_rst {{}}\n  counter unmarked_other {{}}\n  chain out {{\n    type filter hook output priority -400; policy accept;\n    ip daddr {ctrl} tcp dport 443 tcp flags syn meta mark & {TAILSCALE:#x} == 0 counter name unmarked\n    ip daddr {ctrl} tcp dport 443 tcp flags syn meta mark & {TAILSCALE:#x} != 0 counter name marked\n    ip daddr {ctrl} tcp dport 443 tcp flags syn meta mark & {TAILSCALE:#x} != 0x80000 counter name not_transport\n    ip daddr {ctrl} tcp dport 443 tcp flags & rst == rst meta mark & {TAILSCALE:#x} == 0 counter name unmarked_rst\n    ip daddr {ctrl} tcp dport 443 tcp flags & (syn | rst) == 0 meta mark & {TAILSCALE:#x} == 0 counter name unmarked_other\n  }}\n}}\n"
    ))?;
    t.inet().nft(
        "table inet tb_slow8080 {\n  counter arrived443 {}\n  set seen {\n    type ipv4_addr\n    flags dynamic\n  }\n  chain in {\n    type filter hook input priority -400; policy accept;\n    iifname != \"lo\" tcp dport 443 tcp flags syn counter name arrived443\n    iifname != \"lo\" ip daddr @seen tcp dport 8080 ct state new drop\n    iifname != \"lo\" tcp dport 8080 ct state new add @seen { ip daddr }\n  }\n}\n",
    )?;
    let ts = t.start_tailscaled(Node::Router, "tailscale0", 41641)?;
    let mut up = t.tailscale_up_child(&ts, &hs, "router", &["--exit-node", &exit_ip.to_string()], 60)?;
    let syns = |which: &str| t.router().counter("inet", "tb_syn443", which);
    t.wait_for("tailscaled's attempt on port 443", Duration::from_secs(15), || {
        Ok(syns("unmarked")? + syns("marked")? > 0)
    })?;
    assert_eq!(
        syns("unmarked")?,
        0,
        "the attempt without tailscaled's mark\n== tailscaled's dials\n{}",
        tailscaled_dials(&ts.daemon.log)
    );
    t.wait_for("the attempt at the internet node", Duration::from_secs(5), || {
        Ok(t.inet().counter("inet", "tb_slow8080", "arrived443")? > 0)
    })?;
    assert_ne!(backend_state(&t, &ts)?, "Running", "no login before 8080 answers");
    t.inet().sh("nft delete table inet tb_slow8080")?;
    t.wait_for("tailscale up", Duration::from_secs(60), || Ok(up.exited()?.is_some()))?;
    assert_eq!(
        up.exited()?,
        Some(true),
        "{}",
        std::fs::read_to_string(&up.log).unwrap_or_default()
    );
    // The record is read about every 10 s.
    std::thread::sleep(Duration::from_secs(12));
    let (unmarked, marked) = (syns("unmarked")?, syns("marked")?);
    assert_eq!(
        (unmarked, syns("not_transport")?),
        (0, 0),
        "tailscaled's port-443 SYNs: (without its mark, without the transport's value 0x80000), {marked} with a Tailscale mark\n== tailscaled's dials\n{}",
        tailscaled_dials(&ts.daemon.log)
    );
    // A report gives the router's SYNs to port 443 with the transport's
    // exact value, its unmarked non-SYN packets there (a kernel reset for a
    // socket tailscaled closed carries no mark), PolyWAN's log lines about
    // tailscaled and the record, and the kill switch's status (a gate run of
    // 2026-11-23 on min: a `kill_switch_blocked` for port 443 with every SYN
    // marked; hypothesis: an unmarked packet classified before tailscaled's
    // control address was known).
    let lines: Vec<_> = f
        .log()
        .lines()
        .filter(|l| l.contains("tailscale") || l.contains("kill_switch_blocked") || l.contains("record"))
        .map(str::to_owned)
        .collect();
    let context = format!(
        "{}\n== SYNs to {ctrl}:443 without the transport's value {}, with any Tailscale mark {marked}\n== unmarked packets there other than SYNs: resets {}, others {}\n== PolyWAN's lines about tailscaled and the record (last 60)\n{}\n== the kill switch: {}",
        tailscaled_dials(&ts.daemon.log),
        syns("not_transport")?,
        syns("unmarked_rst")?,
        syns("unmarked_other")?,
        lines[lines.len().saturating_sub(60)..].join("\n"),
        f.status().unwrap_or_default()["kill_switch"]
    );
    no_tailscale_reports(&f, after, &context)
}

/// AS-69, tailscaled killed and started again under the kill switch: the
/// killed one leaves its `throw 127.0.0.0/8` in table 52 (tailscaled 1.104.1
/// with an exit node, measured) and the new one, here without its state,
/// routes nothing before its login. Its tailscale0 is still recognised
/// before the login, from tailscaled's rules on a table that routes
/// nothing, so its transport is authorised and it logs in (the lockout of
/// the 2026-11-24 load campaign, where a restart under load needed its
/// control server before routing).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_a_killed_tailscaled_logs_in_again_under_the_kill_switch() -> Result<()> {
    if polywan::mask() & TAILSCALE != 0 {
        return Ok(());
    }
    let fam = Family::V4;
    let t = build();
    let hs = t.start_headscale(8080, None)?;
    let (_exit, exit_ip) = t.start_exit_node(&hs)?;
    let mut f = t.prepare_polywan(&overlay_config(
        &[fam],
        &["tailscale0"],
        "overlay_kill_switch = true",
        "",
    ))?;
    let dir = t.dir().join("tailscaled-tailscale0");
    f.set_env("POLYWAN_TEST_TAILSCALE_SOCKET", &dir.join("sock").display().to_string());
    f.set_env("POLYWAN_LOG", "debug");
    f.start(&t)?;
    f.wait_installed(&t)?;
    let exit = exit_ip.to_string();
    let ts = tailscale_up_derived(&t, &f, &hs, &["--exit-node", &exit])?;
    let derived = |s: &serde_json::Value| overlay_named(s, "tailscale0")["derivation"] == "derived";
    // Table 52's routes of both families, one line each (`TYPE DESTINATION`):
    // every route read, then those of table 52 (a family without it has none).
    let table52 = || -> Result<String> {
        let mut out = Vec::new();
        for f in ["-4", "-6"] {
            let routes = t.router().ip_json(&format!("{f} route show table all"))?;
            for r in routes.as_array().into_iter().flatten().filter(|r| r["table"] == "52") {
                out.push(format!(
                    "{} {}",
                    r["type"].as_str().unwrap_or("unicast"),
                    r["dst"].as_str().unwrap_or("?")
                ));
            }
        }
        Ok(out.join("\n"))
    };
    let element = || -> Result<bool> {
        Ok(t.router()
            .sh("nft list set inet polywan transport_00ff0000")?
            .contains("0x00080000"))
    };
    // Killed: its routes go with its device, its throw route stays.
    drop(ts);
    t.wait_for("tailscale0 gone", Duration::from_secs(10), || {
        Ok(t.router().sh("ip link show tailscale0").is_err())
    })?;
    let left = table52()?;
    assert!(
        !left.trim().is_empty() && left.lines().all(|l| l.starts_with("throw ")),
        "table 52 after the kill:\n{left}"
    );
    // PolyWAN has withdrawn the old one, so that what follows is the new
    // one's.
    f.wait_status(&t, "tailscale0 absent", Duration::from_secs(15), |s| {
        overlay_named(s, "tailscale0")["derivation"] == "interface_absent"
    })?;
    t.wait_for("its transport's element withdrawn", Duration::from_secs(10), || {
        Ok(!element()?)
    })?;
    // Without its state the next tailscaled needs its login before it
    // routes anything.
    std::fs::remove_dir_all(&dir)?;
    let mut d = Derivation::new();
    let ts = t.start_tailscaled_polling(Node::Router, "tailscale0", 41641, &mut || d.poll(&t, &f))?;
    let lines = || {
        f.log()
            .lines()
            .filter(|l| l.contains("tailscale") || l.contains("overlay"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
            .join("\n")
    };
    f.wait_status(
        &t,
        "the new tailscale0 derived before its login",
        Duration::from_secs(15),
        derived,
    )
    .with_context(|| {
        format!(
            "== table 52\n{}\n== PolyWAN's lines\n{}",
            table52().unwrap_or_default(),
            lines()
        )
    })?;
    t.wait_for("its transport's element", Duration::from_secs(5), element)?;
    assert_ne!(backend_state(&t, &ts)?, "Running", "before its login");
    d.login(&t, &f, &ts, &hs, &["--exit-node", &exit]).with_context(|| {
        format!(
            "== tailscaled's dials\n{}\n== PolyWAN's lines\n{}",
            tailscaled_dials(&ts.daemon.log),
            lines()
        )
    })?;
    assert_eq!(backend_state(&t, &ts)?, "Running");
    Ok(())
}

/// FR-KS-9: a declared transport's TCP connection closed with unread data:
/// the kernel answers the server's segments still in flight with resets
/// that carry no mark (measured on 7.1); the kill switch blocks them and
/// reports nothing (the "undeclared VPN" reports of tailscaled's closed
/// relay and control connections on port 443, 2026-11-24 campaign). The
/// internet node delays its packets by 30 ms so that segments are in flight
/// when the client closes.
#[test]
#[ignore = "needs root and network namespaces"]
fn ks_a_transports_closed_connection_is_not_reported() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let mut f = t.prepare_polywan(&overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", ""))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "wg0 derived", Duration::from_secs(15), |s| {
        overlay_named(s, "wg0")["derivation"] == "derived"
    })?;
    let after = f.latest_event()?;
    let server = testbed::plan::server(fam, 1);
    let port = 7443;
    // The server streams until its peer goes.
    struct Killed(std::process::Child);
    impl Drop for Killed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _stream = Killed(t.inet().spawn_ready(
        "python3",
        [
            "-c",
            &format!(
                "import socket, threading\n\
                 s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
                 s.bind(('0.0.0.0', {port})); s.listen(16); print('ready', flush=True)\n\
                 def serve(c):\n    try:\n        while True: c.send(b'x' * 1400)\n    except OSError: pass\n\
                 while True:\n    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()\n"
            ),
        ],
        &t.dir().join("stream.log"),
        "ready",
    )?);
    t.inet().sh(
        "set -e; for i in $(ip -o link show | cut -d: -f2 | cut -d@ -f1); do [ $i = lo ] || tc qdisc replace dev $i root netem delay 30ms; done",
    )?;
    // Resets to the server: without any mark where they start (before
    // PolyWAN's output chain writes its field), and, leaving an uplink,
    // without mark bits outside PolyWAN's field, or with the transport's.
    let mark = transport_mark();
    let outside = !polywan::mask();
    let uplinks = [Uplink::A, Uplink::B]
        .map(|u| format!("\"{}\"", u.l3_iface()))
        .join(", ");
    t.router().nft(&format!(
        "table inet tb_rst {{\n  counter unmarked_rst {{}}\n  counter left_rst {{}}\n  counter left_marked_rst {{}}\n  chain out {{\n    type filter hook output priority -400; policy accept;\n    ip daddr {server} tcp dport {port} tcp flags & rst == rst meta mark 0 counter name unmarked_rst\n  }}\n  chain post {{\n    type filter hook postrouting priority 300; policy accept;\n    oifname {{ {uplinks} }} ip daddr {server} tcp dport {port} tcp flags & rst == rst meta mark & {outside:#x} == 0 counter name left_rst\n    oifname {{ {uplinks} }} ip daddr {server} tcp dport {port} tcp flags & rst == rst meta mark & {outside:#x} == {mark:#x} counter name left_marked_rst\n  }}\n}}\n"
    ))?;
    // Reading until it closes, so that the server's segments are in flight.
    let client = format!(
        "import socket, time\n\
         for _ in range(10):\n\
         \x20   c = socket.socket(); c.setsockopt(socket.SOL_SOCKET, 36, {mark}); c.settimeout(5)\n\
         \x20   c.connect(('{server}', {port}))\n\
         \x20   end = time.time() + 0.3\n\
         \x20   while time.time() < end: c.recv(65536)\n\
         \x20   c.close(); time.sleep(0.2)\n"
    );
    let script = t.dir().join("closing-client.py");
    std::fs::write(&script, client)?;
    t.router().sh(&format!("python3 {}", script.display()))?;
    let rst = |n: &str| t.router().counter("inet", "tb_rst", n);
    assert!(
        rst("unmarked_rst")? > 0,
        "no unmarked reset was sent: the case did not happen"
    );
    assert!(
        rst("left_marked_rst")? > 0,
        "the observer saw no reset of the transport leave"
    );
    assert_eq!(rst("left_rst")?, 0, "an unmarked reset left");
    // An ordinary rejection after them, to another port (a connection
    // bound to a line, which the kill switch rejects; an unbound one would
    // take wg0): once the status lists it, the record has been read since
    // the resets.
    let later = format!("{server}:7444");
    let bound = format!(
        "import socket\n\
         c = socket.socket(); c.setsockopt(socket.SOL_SOCKET, 25, b'{}'); c.settimeout(5)\n\
         try:\n    c.connect(('{server}', 7444)); print('connected')\n\
         except ConnectionRefusedError:\n    print('refused')\n",
        Uplink::A.l3_iface()
    );
    let script = t.dir().join("bound-client.py");
    std::fs::write(&script, bound)?;
    assert_eq!(
        t.router().sh(&format!("python3 {}", script.display()))?.trim(),
        "refused",
        "rejected by the kill switch"
    );
    f.wait_status(&t, "the later rejection listed", Duration::from_secs(30), |s| {
        blocked_entry(s, &format!("{later}/tcp")).is_some()
    })?;
    let destination = format!("{server}:{port}/tcp");
    assert_eq!(blocked_entry(&f.status()?, &destination), None);
    let reported: Vec<_> = f
        .events()?
        .into_iter()
        .filter(|(seq, kind, line)| *seq > after && kind == "kill_switch_blocked" && line.contains(&destination))
        .collect();
    assert!(reported.is_empty(), "{reported:?}");
    Ok(())
}

/// Whether `prefix` is listed in `list` (an array of strings, or of
/// objects with `prefix` and `reason`).
fn lists(list: &serde_json::Value, prefix: &str, reason: Option<&str>) -> bool {
    list.as_array().into_iter().flatten().any(|e| match reason {
        None => e == prefix,
        Some(r) => e["prefix"] == prefix && e["reason"] == r,
    })
}

/// A TCP connection from the router to `dst` (`ADDRESS:PORT`).
fn router_tcp(t: &Topology, dst: &str) -> Result<Outcome> {
    Ok(t.connect_to(Node::Router, &[dst.to_owned()], 1, false, Duration::from_secs(2))?[0].outcome)
}

/// The detail of the finding of `code` on uplink `object`.
fn detail_of(s: &serde_json::Value, code: Code, object: &str) -> String {
    s["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|f| f["code"] == code.as_str() && f["object"]["name"] == object)
        .and_then(|f| f["detail"].as_str())
        .unwrap_or_default()
        .to_owned()
}

/// The objects of PolyWAN's table other than offload's, with their
/// handles: equal before and after a change only if none was re-created.
fn core_handles(t: &Topology) -> Result<Vec<(String, u64)>> {
    let v: serde_json::Value = serde_json::from_str(&t.router().sh("nft -j -a list table inet polywan")?)?;
    Ok(v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| {
            let (kind, x) = ["counter", "set", "chain"]
                .into_iter()
                .find_map(|k| o.get(k).map(|x| (k, x)))?;
            let name = x["name"].as_str()?;
            (!name.starts_with("ofl_")).then(|| (format!("{kind} {name}"), x["handle"].as_u64().unwrap_or(0)))
        })
        .collect())
}

/// as97's defect, in a case of its own: with the
/// kill switch on and offload active, a change of the offload objects alone
/// (a foreign forward rule queueing established traffic suspends offload,
/// its removal resumes it) re-creates nothing else of the table: the
/// record of a rejected router connection made just before keeps it until
/// it is read and reported, and every other object keeps its handle (the
/// counters theirs counts). Before, each such change replaced the whole
/// table, emptying the records not read yet (FR-KS-9).
#[test]
#[ignore = "needs root and network namespaces"]
fn a_change_of_the_offload_objects_alone_keeps_the_kill_switch_record() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let f = t.start_polywan(&overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", ""))?;
    f.wait_installed(&t)?;
    let flowtable = || -> Result<bool> {
        Ok(t.router()
            .output("nft", ["list", "flowtable", "inet", "polywan", "ofl_ft"])?
            .status
            .success())
    };
    let state = |want: &'static str| move |s: &serde_json::Value| s["offload"]["state"] == want;
    f.wait_status(&t, "offload active", Duration::from_secs(10), state("active"))?;
    // The status may say so while a change of the objects is being applied,
    // the old flowtable removed first.
    t.wait_for("the objects present", Duration::from_secs(5), flowtable)?;
    let before = core_handles(&t)?;
    let server = testbed::plan::server(fam, 1);
    assert_eq!(router_tcp(&t, &format!("{server}:8080"))?, Outcome::Refused);
    let recorded = || -> Result<bool> {
        Ok(t.router()
            .sh("nft list set inet polywan rejected_output_v4")?
            .contains(&server.to_string()))
    };
    assert!(recorded()?, "rejected and recorded");
    t.router().sh(
        "nft add table inet m5q && nft add chain inet m5q f '{ type filter hook forward priority 0; }' \
         && nft add rule inet m5q f ct state established queue num 7 bypass",
    )?;
    f.wait_status(&t, "offload suspended", Duration::from_secs(10), state("suspended"))?;
    t.wait_for("the objects removed", Duration::from_secs(5), || Ok(!flowtable()?))?;
    assert!(recorded()?, "the record kept through the suspension");
    assert_eq!(core_handles(&t)?, before, "nothing else re-created");
    t.router().sh("nft delete table inet m5q")?;
    f.wait_status(&t, "offload active again", Duration::from_secs(15), state("active"))?;
    t.wait_for("the objects back", Duration::from_secs(5), flowtable)?;
    assert!(recorded()?, "the record kept through the resumption");
    assert_eq!(core_handles(&t)?, before, "nothing else re-created");
    f.wait_status(&t, "the rejection reported", Duration::from_secs(25), |s| {
        blocked(s).iter().any(|b| b["address"] == server.to_string())
    })?;
    Ok(())
}

/// AS-97 (namespace part): `overlay_kill_switch_allow_local_network` with
/// wg0 declared and absent. Derived from the view: a private on-link IPv4
/// /24 and ULA /64 allowed, A's public IPv4 /24 and global IPv6 /64 left
/// out as `public`; the router reaches the private host by TCP and ICMP
/// echo; DNS (TCP 53) to it is rejected with `local_network_dns_blocked`;
/// the public on-link host, a pushed 8.8.8.0/24 and a pushed 0.0.0.0/2 are
/// rejected with `local_network_not_covered` and never the undeclared-VPN
/// text; a private /25 that wg0's table routes is cut out
/// (`overlay_routes`); a failed elements transaction is `apply_failed` and
/// retried; with the key off, the private host is rejected with
/// `local_network_blocked` (FR-KS-12).
#[test]
#[ignore = "needs root and network namespaces"]
fn as97_the_local_network_is_derived_and_its_rejections_explained() -> Result<()> {
    let t = build();
    private_on_a(&t)?;
    let families = [Family::V4, Family::V6];
    let config = |key: bool| {
        overlay_config(
            &families,
            &["wg0"],
            &format!("overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = {key}"),
            "",
        )
    };
    let mut f = t.prepare_polywan(&config(true))?;
    let faults = f.dir.join("faults");
    f.set_env("POLYWAN_TEST_FAULTS", &faults.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "the local networks", Duration::from_secs(5), |s| {
        lists(
            &local_of(s, "a", Family::V4)["allowed"]["entries"],
            "10.71.0.0/24",
            None,
        ) && lists(&local_of(s, "a", Family::V6)["allowed"]["entries"], "fd71::/64", None)
    })?;
    let s = f.status()?;
    assert!(
        lists(
            &local_of(&s, "a", Family::V4)["excluded"]["entries"],
            "192.0.2.0/24",
            Some("public")
        ),
        "{s}"
    );
    assert!(lists(
        &local_of(&s, "a", Family::V6)["allowed"]["entries"],
        "fe80::/10",
        None
    ));
    assert!(
        lists(
            &local_of(&s, "a", Family::V6)["excluded"]["entries"],
            "2001:db8:a:ffff::/64",
            Some("public")
        ),
        "{s}"
    );
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    // The private host passes, by TCP and ICMP echo, in both families.
    assert_eq!(
        router_tcp(&t, "10.71.0.1:8080")?,
        Outcome::Refused,
        "the provider's closed port answers"
    );
    assert_eq!(router_tcp(&t, "[fd71::1]:8080")?, Outcome::Refused);
    assert_eq!(
        t.ping(Node::Router, "10.71.0.1".parse()?)?,
        testbed::traffic::PingOutcome::Reply
    );
    let seen = egress.since(&mark)?;
    for dst in ["10.71.0.1", "fd71::1"] {
        let dst: IpAddr = dst.parse()?;
        assert!(
            seen.iter()
                .any(|(u, p)| *u == Uplink::A && p.dst == Some(dst) && p.dport == Some(8080)),
            "{dst}: {}",
            testbed::capture::listing(seen.iter().map(|(_, p)| p))
        );
    }
    // DNS to it, the public on-link host and pushed prefixes: rejected.
    let mark = egress.mark()?;
    assert_eq!(router_tcp(&t, "10.71.0.1:53")?, Outcome::Refused);
    assert_eq!(router_tcp(&t, "192.0.2.1:8080")?, Outcome::Refused);
    t.router().ip("route add 8.8.8.0/24 dev wana")?;
    t.router().ip("route add 0.0.0.0/2 dev wana")?;
    for dst in ["8.8.8.8:80", "1.1.1.1:443"] {
        assert_eq!(router_tcp(&t, dst)?, Outcome::Refused, "{dst}");
    }
    let leaked: Vec<_> = egress
        .since(&mark)?
        .into_iter()
        .filter(|(_, p)| p.is_syn() && p.dport != Some(8080))
        .collect();
    assert!(leaked.is_empty(), "nothing rejected left: {leaked:?}");
    f.wait_status(&t, "the local network's findings", Duration::from_secs(25), |s| {
        has(s, Code::LocalNetworkDnsBlocked, "a") && has(s, Code::LocalNetworkNotCovered, "a")
    })?;
    let s = f.status()?;
    expect_code(&s, Code::LocalNetworkDnsBlocked);
    expect_code(&s, Code::LocalNetworkNotCovered);
    assert!(
        detail_of(&s, Code::LocalNetworkDnsBlocked, "a")
            .contains("connections to DNS port 53 of 10.71.0.1 on a's local network were blocked"),
        "{s}"
    );
    assert!(
        blocked(&s).iter().all(|b| b["report"] != "undeclared_vpn"),
        "{}",
        s["kill_switch"]["blocked"]["entries"]
    );
    t.router().ip("route del 0.0.0.0/2 dev wana")?;
    t.router().ip("route del 8.8.8.0/24 dev wana")?;
    // A private /25 that wg0's table routes is cut out of the /24.
    wg_quick(&t, Family::V4, Some(1))?;
    t.router()
        .ip(&format!("route add 10.71.0.128/25 dev wg0 table {TABLE}"))?;
    f.wait_status(&t, "wg0's prefix cut out", Duration::from_secs(10), |s| {
        lists(
            &local_of(s, "a", Family::V4)["excluded"]["entries"],
            "10.71.0.128/25",
            Some("overlay_routes"),
        ) && lists(
            &local_of(s, "a", Family::V4)["allowed"]["entries"],
            "10.71.0.0/25",
            None,
        )
    })?;
    // The kernel's set follows in its own transaction.
    t.wait_for("the set without the /25", Duration::from_secs(5), || {
        let set = t.router().sh("nft list set inet polywan local_1_v4")?;
        Ok(set.contains("10.71.0.0/25") && !set.contains("10.71.0.0/24"))
    })?;
    // The VPN carries it (INV-1); bound to wana, it is rejected.
    let bound = testbed::agent::Binding {
        source: None,
        device: Some("wana".into()),
    };
    let r = t.connect_bound(
        Node::Router,
        &["10.71.0.200:8080".to_owned()],
        1,
        false,
        Duration::from_secs(2),
        &bound,
    )?;
    assert_eq!(
        r[0].outcome,
        Outcome::Refused,
        "{r:?}\n{}",
        t.router()
            .sh("nft list set inet polywan local_1_v4; nft list chain inet polywan ks_output; ip route get 10.71.0.200 oif wana; ip rule")
            .unwrap_or_default()
    );
    f.wait_status(&t, "inside wg0's routes", Duration::from_secs(25), |s| {
        detail_of(s, Code::LocalNetworkNotCovered, "a").contains("is inside wg0's routes")
            || blocked(s)
                .iter()
                .any(|b| b["address"] == "10.71.0.200" && b["report"] == Code::LocalNetworkNotCovered.as_str())
    })
    .with_context(|| {
        let s = f.status().unwrap_or_default();
        format!(
            "blocked: {}\nfindings: {}\nkernel:\n{}\nlog tail:\n{}",
            s["kill_switch"]["blocked"]["entries"],
            s["findings"]["entries"],
            t.router()
                .sh("nft list chain inet polywan ks_output; nft list sets inet | grep -v '^ *ofl_' | grep -A12 'set rejected_'; ip route get 10.71.0.200 oif wana")
                .unwrap_or_default(),
            f.log()
                .lines()
                .filter(|l| !l.contains("probe round") && !l.contains("NetworkManager"))
                .rev()
                .take(80)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n")
        )
    })?;
    // A failed elements transaction is reported and retried.
    std::fs::write(&faults, "match:apply the nftables elements")?;
    t.router().ip("route add 10.72.0.0/24 dev wana")?;
    f.wait_status(&t, Code::ApplyFailed.as_str(), Duration::from_secs(10), |s| {
        s["status"]["reasons"]
            .as_array()
            .is_some_and(|r| r.iter().any(|x| x == Code::ApplyFailed.as_str()))
    })?;
    expect_code(&f.status()?, Code::ApplyFailed);
    std::fs::write(&faults, "")?;
    f.wait_status(&t, "retried", Duration::from_secs(30), |s| {
        lists(
            &local_of(s, "a", Family::V4)["allowed"]["entries"],
            "10.72.0.0/24",
            None,
        ) && !s["status"]["reasons"]
            .as_array()
            .is_some_and(|r| r.iter().any(|x| x == Code::ApplyFailed.as_str()))
    })?;
    // The key off: the private host is blocked, and said so.
    f.write_config(&config(false))?;
    let out = f.reload_cli()?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    assert_eq!(router_tcp(&t, "10.71.0.1:8080")?, Outcome::Refused);
    f.wait_status(&t, Code::LocalNetworkBlocked.as_str(), Duration::from_secs(25), |s| {
        has(s, Code::LocalNetworkBlocked, "a")
    })?;
    let s = f.status()?;
    expect_code(&s, Code::LocalNetworkBlocked);
    assert!(
        detail_of(&s, Code::LocalNetworkBlocked, "a")
            .starts_with("To reach devices on a's local network (10.71.0.0/25) while the kill switch is on"),
        "{s}"
    );
    Ok(())
}

/// Every connection failed at once (rejected, not timed out), within 1 s
/// (AS-68).
fn rejected_fast(r: &[testbed::traffic::ConnResult]) -> bool {
    !r.is_empty()
        && r.iter()
            .all(|c| c.outcome != Outcome::Ok && c.outcome != Outcome::Timeout && c.millis < 1000)
}

/// AS-68 (namespace part), the protected states besides the core's
/// withdrawn one (m3::ks_core_*): a usable WireGuard overlay carries the
/// router's and the downlink's new flows, while flows bound to an
/// uplink's address or interface, to a main-table prefix through an uplink
/// and to the provider's resolver are rejected at once; with the peer dead
/// (its endpoint answers nothing) new flows enter the tunnel and get
/// nowhere; withdrawn (the overlay's default deleted), new local and
/// forwarded flows are rejected within 1 s; restored, they pass again; no
/// packet of an unpoliced flow reaches a provider in any state (FR-KS-1 to
/// FR-KS-3, INV-1).
#[test]
#[ignore = "needs root and network namespaces"]
fn as68_the_kill_switch_protects_the_usable_dead_and_withdrawn_states() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let peer = wg_quick(&t, fam, Some(1))?;
    let f = t.start_polywan(&overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", ""))?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let timeout = Duration::from_secs(2);
    // Usable.
    t.wait_for("traffic through the tunnel", Duration::from_secs(20), || {
        Ok(through_tunnel(&t.connect_to(Node::Client, &dsts, 3, false, timeout)?))
    })?;
    assert!(through_tunnel(&t.connect_to(Node::Router, &dsts, 3, false, timeout)?));
    let source = address(&t, fam, Uplink::A)?;
    for binding in [
        testbed::agent::Binding {
            source: Some(source.parse()?),
            device: None,
        },
        testbed::agent::Binding {
            source: None,
            device: Some("wana".into()),
        },
    ] {
        let r = t.connect_bound(Node::Router, &dsts, 3, false, timeout, &binding)?;
        assert!(rejected_fast(&r), "bound {binding:?}: {r:?}");
    }
    let gw = gateway(&t, fam, Uplink::A)?;
    t.router().ip(&format!(
        "route add {}/32 via {gw} dev wana",
        testbed::plan::server(fam, 9)
    ))?;
    let r = t.connect_to(Node::Router, &servers(fam, 9, 1, TCP_PORT), 1, false, timeout)?;
    assert!(rejected_fast(&r), "a main-table route through an uplink: {r:?}");
    let r = t.connect_to(Node::Router, &[endpoint(&gw, 53)], 1, false, timeout)?;
    assert!(rejected_fast(&r), "the provider's resolver: {r:?}");
    // The peer dead: into the tunnel, nowhere. The server's own packets
    // are dropped too: an authenticated one would make the router's
    // WireGuard roam back to the server's real endpoint (measured on
    // 7.0: the connections then went through the tunnel).
    t.inet().nft(&format!(
        "table inet m5dead {{\n  chain out {{\n    type filter hook output priority 0; policy accept;\n    udp sport {} drop\n  }}\n}}\n",
        testbed::plan::wg_port(1)
    ))?;
    t.router_wg(&format!(
        "set wg0 peer {} endpoint 192.0.2.99:{}",
        peer.server.public,
        testbed::plan::wg_port(1)
    ))?;
    let r = t.connect_to(Node::Client, &dsts, 3, false, timeout)?;
    // No packet to a server through a provider so far, checked here too:
    // a failure of the next assertion must say whether anything left
    // outside the tunnel.
    no_server_traffic(&egress.since(&mark)?, "up to the dead peer");
    assert!(
        r.iter().all(|c| c.outcome != Outcome::Ok),
        "nothing passes with the peer dead: {r:?}\nthrough the tunnel: {:?}\nwg0's endpoint now: {}",
        r.iter()
            .filter(|c| c.outcome == Outcome::Ok)
            .map(|c| c.observed.map(|o| tunnel_of(o.ip())))
            .collect::<Vec<_>>(),
        t.router()
            .sh("wg show wg0 endpoints; wg show wg0 latest-handshakes")
            .unwrap_or_default()
    );
    // Withdrawn.
    t.router().ip(&format!("route del default dev wg0 table {TABLE}"))?;
    f.wait_status(&t, "withdrawn", Duration::from_secs(2), |s| {
        overlay(s)["families"]["ipv4"]["default_route"] == "withdrawn"
    })?;
    assert!(
        rejected_fast(&t.connect_to(Node::Router, &dsts, 3, false, timeout)?),
        "router, withdrawn"
    );
    assert!(
        rejected_fast(&t.connect_to(Node::Client, &dsts, 3, false, timeout)?),
        "downlink, withdrawn"
    );
    // Restored with a live peer.
    t.inet().sh("nft delete table inet m5dead")?;
    t.router_wg(&format!(
        "set wg0 peer {} endpoint {}:{}",
        peer.server.public,
        testbed::plan::wg_endpoint(1, fam),
        testbed::plan::wg_port(1)
    ))?;
    t.router().ip(&format!("route add default dev wg0 table {TABLE}"))?;
    t.wait_for("traffic through the tunnel again", Duration::from_secs(20), || {
        Ok(through_tunnel(&t.connect_to(Node::Client, &dsts, 3, false, timeout)?))
    })?;
    no_server_traffic(&egress.since(&mark)?, "every state");
    let to_gw: Vec<_> = egress
        .since(&mark)?
        .into_iter()
        .filter(|(_, p)| p.dst == gw.parse().ok() && p.dport == Some(53))
        .collect();
    assert!(to_gw.is_empty(), "the resolver: {to_gw:?}");
    Ok(())
}

/// AS-69's lifecycle (namespace part) with a WireGuard overlay: PolyWAN
/// started before the overlay exists, wg-quick's tunnel then derived (the
/// first handshake's delay printed); a long-lived downlink flow through the
/// tunnel survives the kill switch turned off and on by reloads, a SIGKILL
/// and restart (the filter stays meanwhile) and a clean stop with `keep`;
/// the deletion of PolyWAN's table and of the overlay's rule under traffic
/// is repaired within 1 s, three times; a clean stop with `cleanup`
/// removes the filter; nothing leaves in clear outside the measured repair
/// windows (FR-KS-7, FR-KS-8, INV-3).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_the_kill_switch_lifecycle_under_traffic() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let config = |ks: bool, extra: &str| {
        overlay_config(
            &Family::ALL,
            &["wg0"],
            &format!("overlay_kill_switch = {ks}\n{extra}"),
            "",
        )
    };
    // Both families: turning the kill switch on with IPv6 offered and not
    // enabled is a reload FR-KS-6 rejects.
    let mut f = t.prepare_polywan(&config(true, ""))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let created = Instant::now();
    wg_quick(&t, fam, Some(1))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    eprintln!("first handshake {:?} after wg-quick's tunnel", created.elapsed());
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let timeout = Duration::from_secs(2);
    t.wait_for("traffic through the tunnel", Duration::from_secs(20), || {
        Ok(through_tunnel(&t.connect_to(Node::Client, &dsts, 3, false, timeout)?))
    })?;
    let flow = t.start_flow(Node::Client, testbed::plan::server(fam, 1), Duration::from_millis(100))?;
    // Reloads turning the kill switch off and on.
    for ks in [false, true] {
        f.write_config(&config(ks, ""))?;
        let out = f.reload_cli()?;
        assert!(out.status.success(), "{}", polywan::output_text(&out));
        t.wait_for("the stages follow", Duration::from_secs(5), || {
            Ok(stages_installed(&t) == ks)
        })?;
    }
    // A crash: the filter stays; the restart adopts.
    f.kill()?;
    assert!(stages_installed(&t), "the filter stays while PolyWAN is down");
    assert!(
        through_tunnel(&t.connect_to(Node::Client, &dsts, 3, false, timeout)?),
        "routing stays too"
    );
    f.start(&t)?;
    f.wait_installed(&t)?;
    // A clean stop with `keep`, and a start again.
    let status = f.stop()?;
    assert!(status.success(), "{status}");
    assert!(stages_installed(&t), "keep: the filter stays");
    assert!(
        f.log()
            .contains("the kill switch's filter stays in place while PolyWAN is stopped")
    );
    f.start(&t)?;
    f.wait_installed(&t)?;
    no_server_traffic(&egress.since(&mark)?, "starts, reloads, a crash and a stop");
    // Third-party deletions under traffic, repaired within 1 s.
    let lookup = t
        .router()
        .ip("rule")?
        .lines()
        .find(|l| l.contains(&format!("lookup {TABLE}")) && l.contains("proto 249"))
        .and_then(|l| l.split(':').next())
        .context("the overlay's lookup rule")?
        .to_owned();
    for _ in 0..3 {
        let deleted = Instant::now();
        t.router().sh("nft delete table inet polywan")?;
        t.wait_for("the table repaired", Duration::from_secs(1), || {
            Ok(stages_installed(&t))
        })?;
        eprintln!("table repaired after {:?}", deleted.elapsed());
        let deleted = Instant::now();
        t.router().ip(&format!("rule del priority {lookup}"))?;
        t.wait_for("the overlay's rule repaired", Duration::from_secs(1), || {
            Ok(t.router()
                .ip("rule")?
                .lines()
                .any(|l| l.starts_with(&format!("{lookup}:"))))
        })?;
        eprintln!("rule repaired after {:?}", deleted.elapsed());
        std::thread::sleep(Duration::from_millis(500));
    }
    let report = flow.stop()?;
    assert!(
        report.continuous(Duration::from_secs(3)),
        "the flow through the tunnel: {report:?}"
    );
    // `cleanup`: the filter goes with the table.
    f.write_config(&config(true, "on_shutdown = \"cleanup\""))?;
    let out = f.reload_cli()?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    let status = f.stop()?;
    assert!(status.success(), "{status}");
    assert!(!stages_installed(&t), "cleanup removes the filter");
    Ok(())
}

/// AS-69's WireGuard `Endpoint` given by name and AS-70's strict mode
/// (namespace part): without `bootstrap_dns`, startup, the status and
/// `check-config` warn with both remedies (`wireguard_endpoint_name`, from
/// wg-quick's file); the tunnel's name cannot resolve, no window opens and
/// no query reaches the resolver; with the file gone (a reload reads the
/// files again), the router's rejected DNS while the overlay waits keeps
/// the hint (FR-KS-9, FR-KS-10).
#[test]
#[ignore = "needs root and network namespaces"]
fn as70_strict_mode_names_the_remedies_for_a_server_given_by_name() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let run = t
        .dir()
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("x")
        .chars()
        .take(6)
        .collect::<String>();
    let name = format!("wgn{run}");
    let host = "wg1.vpn.test";
    let file = WgQuickFile::write(&name, &format!("{host}:{}", testbed::plan::wg_port(1)))?;
    let peer = t.start_wireguard_peer(1)?;
    let dns = t.start_dns(&[(host, testbed::plan::wg_endpoint(1, fam))])?;
    let config = overlay_config(&[fam], &[&name], "overlay_kill_switch = true", "");
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    expect_code_in_log(&f.log(), Code::WireguardEndpointName);
    f.wait_status(&t, "the warning", Duration::from_secs(5), |s| {
        has(s, Code::WireguardEndpointName, &name)
    })?;
    let s = f.status()?;
    let detail = finding(&s, Code::WireguardEndpointName)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(
        detail.contains("as an IP address in Endpoint") && detail.contains("bootstrap_dns = true"),
        "{detail}"
    );
    expect_code_in_log(
        &polywan::output_text(&f.cli_config(&["check-config"])?),
        Code::WireguardEndpointName,
    );
    let after = f.latest_event()?;
    let client = WgClient {
        ifname: name.clone(),
        endpoint: fam,
        fwmark: Some(transport_mark()),
        ..WgClient::default()
    };
    let _wg = t.wireguard_client_resolving(&peer, &client, host)?;
    // The file gone, a reload reads the files again: the rejected DNS while
    // the overlay waits keeps the hint.
    drop(file);
    f.wait_status(&t, "the router's DNS rejected", Duration::from_secs(25), |s| {
        blocked(s).iter().any(|b| b["port"] == 53)
    })?;
    let out = f.reload_cli()?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    f.wait_status(&t, "the hint from the rejected DNS", Duration::from_secs(25), |s| {
        finding(s, Code::WireguardEndpointName)
            .and_then(|x| x["detail"].as_str())
            .is_some_and(|d| d.contains("rejected the router's DNS queries"))
    })?;
    let windows: Vec<_> = f
        .events()?
        .into_iter()
        .filter(|(seq, kind, _)| *seq > after && kind == "bootstrap_window_changed")
        .collect();
    assert!(windows.is_empty(), "no window without bootstrap_dns: {windows:?}");
    let queries = std::fs::read_to_string(&dns.log)?;
    assert!(!queries.contains(host), "no query reached the resolver: {queries}");
    Ok(())
}

/// The bootstrap window's element's remaining time, in milliseconds.
fn window_left(t: &Topology) -> Result<Option<u64>> {
    let v: serde_json::Value = serde_json::from_str(&t.router().sh("nft -j list set inet polywan bootstrap")?)?;
    Ok(v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o["set"]["elem"].as_array())
        .flatten()
        .filter_map(|e| e["elem"]["expires"].as_u64())
        .max()
        .map(|s| s * 1000))
}

/// wg0's open bootstrap window listed once, in [`testbed::capture::now_ms`]'s
/// milliseconds: the times around the listing, the element's remaining time
/// (whole seconds, rounded down) and the daemon's deadline from the status.
struct Listed {
    from: i64,
    to: i64,
    left: i64,
    until: i64,
}

impl Listed {
    /// How far two readings of the same deadline may disagree on a loaded
    /// host: the status gives it on the wall clock.
    const SLACK: i64 = 1000;

    /// How late the kernel may end the element. The daemon computes the
    /// remaining time before `nft` runs, the kernel counts it from the
    /// element's creation, so each application ends it late by what it
    /// took, and the next one puts it back: two listings can differ by
    /// seconds more than the time between them (a reload's nft slowed to
    /// 2.5 s, 2026-12-31: 5 s in 2.1 s).
    const LATE: i64 = 5000;

    fn of(t: &Topology, f: &polywan::Polywan, what: &str) -> Result<Listed> {
        let now = || i64::try_from(testbed::capture::now_ms());
        let from = now()?;
        let left = window_left(t)?.with_context(|| format!("the window {what}"))?;
        let to = now()?;
        let s = f.status()?;
        let until = window_of(&s, "wg0")["until"]
            .as_str()
            .and_then(::polywan::events::parse_rfc3339)
            .with_context(|| format!("the window open in the status {what}: {s}"))?;
        let ahead = until.duration_since(std::time::SystemTime::now())?;
        Ok(Listed {
            from,
            to,
            left: i64::try_from(left)?,
            until: now()? + i64::try_from(ahead.as_millis())?,
        })
    }

    /// The window ends at `until`, in the daemon and in the kernel.
    fn assert_ends_at(&self, until: i64, what: &str) {
        let moved = self.until - until;
        assert!(
            moved.abs() <= Listed::SLACK,
            "{what}: the daemon's deadline moved by {moved} ms"
        );
        let earliest = self.from + self.left - self.until;
        let latest = self.to + self.left + 1000 - self.until;
        assert!(
            latest >= -Listed::SLACK && earliest <= Listed::LATE,
            "{what}: the element ends {earliest} to {latest} ms after the daemon's deadline, with {} ms left",
            self.left
        );
    }
}

/// The status's bootstrap window of `overlay`.
fn window_of<'a>(s: &'a serde_json::Value, overlay: &str) -> &'a serde_json::Value {
    s["kill_switch"]["bootstrap"]
        .as_array()
        .and_then(|v| v.iter().find(|w| w["overlay"] == overlay))
        .unwrap_or(&serde_json::Value::Null)
}

/// AS-70's window lifecycle (namespace part), with a peer without an
/// endpoint (wg-quick's phase before its name resolves): a window record
/// that cannot be written opens nothing; the interface appearing again
/// opens the window; a table replacement during it keeps its remaining
/// time; every uplink's readiness lost and regained neither ends nor
/// extends it; an open TCP DNS connection loses the exception when the
/// window closes (the peer given its endpoint: `complete`); after a
/// restart within 10 minutes no window opens and the wait is a warning
/// naming the next allowed opening, and after the limit
/// (`CLOCK_BOOTTIME` moved 11 minutes on) one opens again (FR-KS-10);
/// with the record deleted, none opens and the status says why (IMPL-5).
#[test]
#[ignore = "needs root and network namespaces"]
fn as70_the_bootstrap_window_lifecycle() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let peer = t.start_wireguard_peer(1)?;
    let _dns = t.start_dns(&[])?;
    let dns = testbed::plan::dns_server(fam);
    let config = |extra: &str| {
        overlay_config(
            &[fam],
            &[],
            "overlay_kill_switch = true",
            &format!("[[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = true\n{extra}"),
        )
    };
    let mut f = t.prepare_polywan(&config(""))?;
    let faults = f.dir.join("faults");
    f.set_env("POLYWAN_TEST_FAULTS", &faults.display().to_string());
    std::fs::write(&faults, "match:persist the window record")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let client = WgClient {
        endpoint: fam,
        fwmark: Some(transport_mark()),
        table: Some(TABLE),
        keepalive: Some(1),
        ..WgClient::default()
    };
    t.wireguard_client_without_endpoint(&peer, &client)?;
    f.wait_log(&t, "the window record could not be written", 1, Duration::from_secs(10))?;
    assert!(window_left(&t)?.is_none(), "no window without its record");
    // The interface appears again, the record writable: the window opens.
    std::fs::write(&faults, "")?;
    t.router().ip("link del wg0")?;
    let after = f.latest_event()?;
    t.wireguard_client_without_endpoint(&peer, &client)?;
    f.wait_event(
        after,
        "bootstrap_window_changed",
        "DNS bootstrap open for wg0",
        1,
        Duration::from_secs(10),
    )?;
    // The event comes with the decision, the element with the next
    // application: under the gate's load an nft run takes 1 to 2 s
    // (measured on min, 2026-11-08), and one of offload's can come first.
    t.wait_for("the window's element", Duration::from_secs(20), || {
        Ok(window_left(&t)?.is_some())
    })?;
    let first = Listed::of(&t, &f, "at its opening")?;
    assert!((100_000..=120_000).contains(&first.left), "{}", first.left);
    let until = first.until;
    first.assert_ends_at(until, "at its opening");
    // A timeout started again would end this much late: more than LATE.
    std::thread::sleep(Duration::from_secs(10));
    // A table replacement keeps its remaining time.
    let policy = "[[policy]]\nname = \"web\"\nuplink = \"a\"\nprotocol = \"tcp\"\ndestination_port = 8443\n";
    f.reload_with(&config(policy))?;
    Listed::of(&t, &f, "after the replacement")?.assert_ends_at(until, "after the replacement");
    // Readiness lost and regained: the same window.
    for u in [Uplink::A, Uplink::B] {
        t.carrier_down(u)?;
    }
    std::thread::sleep(Duration::from_secs(2));
    for u in [Uplink::A, Uplink::B] {
        t.carrier_up(u)?;
    }
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(20))?;
    let s = f.status()?;
    assert_eq!(window_of(&s, "wg0")["state"], "open", "{s}");
    Listed::of(&t, &f, "after the outage")?.assert_ends_at(until, "after the outage");
    // An open TCP DNS connection loses the exception at the closing.
    let flag = t.dir().join("dns-flag");
    let log = t.dir().join("dns-tcp.log");
    let script = format!(
        "exec 3<>/dev/tcp/{dns}/53 || exit 3; while [ ! -e {f} ]; do sleep 0.1; done; printf '\\000\\034' >&3 || exit 4; sleep 1; printf 'x' >&3 || exit 5; sleep 1; printf 'x' >&3 || exit 6; exit 0",
        f = flag.display()
    );
    // The connection's frames on every interface, for the report.
    use testbed::capture::{Direction, now_ms};
    let mut frames = t.capture(Node::Router, &[], Direction::Both)?;
    let mut local = t.capture(Node::Router, &["lo"], Direction::Both)?;
    let mut tcp = t.router().spawn("bash", ["-c", &script], &log)?;
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        tcp.try_wait()?.is_none(),
        "connected during the window: {}",
        std::fs::read_to_string(&log)?
    );
    let after = f.latest_event()?;
    t.wg_set_endpoint(&peer, &client)?;
    t.wg_finish(&peer, &client)?;
    f.wait_event(
        after,
        "bootstrap_window_changed",
        "closed (complete)",
        1,
        Duration::from_secs(10),
    )?;
    let closed = now_ms();
    let element = window_left(&t).ok().flatten();
    // The exception ends with its element, which the application after the
    // event removes: seen 1.4 to 2.4 s after the event under the gate's
    // load (2026-11-08), the connection's writes passing meanwhile.
    t.wait_for("the window's element removed", Duration::from_secs(5), || {
        Ok(window_left(&t)?.is_none())
    })?;
    let removed = now_ms();
    std::fs::write(&flag, "")?;
    let flagged = now_ms();
    let code = tcp.wait()?.code();
    if !matches!(code, Some(4..=6)) {
        // Whether the writes after the closing left and were answered
        // (the exception still in place) or went unanswered without a
        // reset, against the event's and the flag's times.
        let mut dns53: Vec<_> = frames.packets()?;
        dns53.extend(local.packets()?);
        dns53.retain(|p| {
            [p.sport, p.dport].contains(&Some(53))
                || p.quoted
                    .as_ref()
                    .is_some_and(|q| [q.sport, q.dport].contains(&Some(53)))
        });
        dns53.sort_by_key(|p| p.ms);
        anyhow::bail!(
            "the connection reset after the closing: {code:?}; closing seen at {closed} ms (window element then: {element:?}), the element gone at {removed} ms, flag at {flagged} ms, ended at {} ms; frames:{}\n{}",
            now_ms(),
            testbed::capture::listing(&dns53),
            f.log()
        );
    }
    drop((frames, local));
    // A restart within 10 minutes: no window.
    f.stop()?;
    t.router().ip("link del wg0")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    t.wireguard_client_without_endpoint(&peer, &client)?;
    t.wg_finish(&peer, &client)?;
    std::thread::sleep(Duration::from_secs(3));
    assert!(window_left(&t)?.is_none(), "within 10 minutes, restarts included");
    let s = f.status()?;
    assert!(window_of(&s, "wg0")["next_allowed"].is_string(), "{s}");
    // Waiting meanwhile, with no window until then: the warning of an
    // expiry, naming that time (FR-ROUTE-7).
    let mut shown = serde_json::Value::Null;
    f.wait_status(
        &t,
        "the warning after the refused opening",
        Duration::from_secs(40),
        |s| {
            let found = has(s, Code::OverlayWaitingForEndpoint, "wg0");
            if found {
                shown = s.clone();
            }
            found
        },
    )?;
    let entry = shown["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["code"] == Code::OverlayWaitingForEndpoint.as_str())
        .cloned()
        .unwrap_or_default();
    assert_eq!(entry["severity"], "warning", "{entry}");
    // Its last window completed: the text claims no failed bootstrap.
    let summary = entry["summary"].as_str().unwrap_or_default();
    assert!(summary.contains("DNS bootstrap is closed"), "{entry}");
    let next = window_of(&shown, "wg0")["next_allowed"]
        .as_str()
        .unwrap_or("?")
        .to_owned();
    assert!(entry.to_string().contains(&next), "names {next}: {entry}");
    // After the limit, a window opens again.
    f.stop()?;
    t.router().ip("link del wg0")?;
    f.set_env("POLYWAN_TEST_BOOTTIME_SHIFT_MS", "660000");
    f.start(&t)?;
    f.wait_installed(&t)?;
    t.wireguard_client_without_endpoint(&peer, &client)?;
    t.wait_for("a window after the limit", Duration::from_secs(10), || {
        Ok(window_left(&t)?.is_some())
    })?;
    // The record missing while a manifest exists (IMPL-5): no window for
    // 10 minutes, and the status says until when.
    f.stop()?;
    t.router().ip("link del wg0")?;
    std::fs::remove_file(f.state.join(::polywan::state::WINDOW))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    t.wireguard_client_without_endpoint(&peer, &client)?;
    let mut shown = serde_json::Value::Null;
    f.wait_status(&t, "the missing record in the status", Duration::from_secs(10), |s| {
        let missing = ::polywan::doc::testing::has_code(s, Code::BootstrapRecordMissing);
        if missing {
            shown = s.clone();
        }
        missing
    })?;
    expect_code(&shown, Code::BootstrapRecordMissing);
    std::thread::sleep(Duration::from_secs(3));
    assert!(window_left(&t)?.is_none(), "no window without the record");
    Ok(())
}

/// tailscaled's `BackendState`.
fn backend_state(t: &Topology, ts: &testbed::tailscale::Tailscaled) -> Result<String> {
    let v: serde_json::Value = serde_json::from_str(&t.tailscale(ts, &["status", "--json", "--peers=false"])?)?;
    Ok(v["BackendState"].as_str().unwrap_or_default().to_owned())
}

/// The topology of AS-69's mixed bootstrap: the test's DNS answering the
/// control server's name, headscale reached by that name on 8080, an exit
/// node, and PolyWAN with wg0 then tailscale0 declared, the kill switch on
/// and no `bootstrap_dns`.
fn mixed_bootstrap(
    t: &Topology,
) -> Result<(
    testbed::vpn::DnsServer,
    testbed::tailscale::Headscale,
    (testbed::tailscale::Tailscaled, IpAddr),
    polywan::Polywan,
)> {
    let host = "hs.vpn.test";
    let dns = t.start_dns(&[(host, testbed::plan::control_server(Family::V4))])?;
    let hs = t.start_headscale(8080, Some(host))?;
    let exit = t.start_exit_node(&hs)?;
    let mut f = t.prepare_polywan(&overlay_config(
        &[Family::V4],
        &["wg0", "tailscale0"],
        "overlay_kill_switch = true",
        "",
    ))?;
    let socket = t.dir().join("tailscaled-tailscale0").join("sock");
    f.set_env("POLYWAN_TEST_TAILSCALE_SOCKET", &socket.display().to_string());
    // The overlays' derivation and the observer's resynchronisations are
    // logged at debug level: the reports read them.
    f.set_env("POLYWAN_LOG", "debug");
    f.start(t)?;
    f.wait_installed(t)?;
    Ok((dns, hs, exit, f))
}

/// The status's overlay on `interface`.
fn overlay_named<'a>(s: &'a serde_json::Value, interface: &str) -> &'a serde_json::Value {
    s["overlays"]
        .as_array()
        .and_then(|v| v.iter().find(|o| o["interface"] == interface))
        .unwrap_or(&serde_json::Value::Null)
}

/// AS-69's WireGuard and Tailscale overlays with a control server given by
/// name and no `bootstrap_dns` (namespace part), WireGuard first:
/// tailscaled's unmarked lookups take the usable WireGuard overlay, so it
/// resolves its control server's name, logs in and is derived; restarted
/// with its state, it runs again; no bootstrap window and nothing in clear
/// (FR-CFG-16, FR-KS-11).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_tailscale_beside_wireguard_resolves_its_control_server_through_it() -> Result<()> {
    if polywan::mask() & TAILSCALE != 0 {
        return Ok(());
    }
    let t = build();
    let (dns, hs, (_exit, exit_ip), f) = mixed_bootstrap(&t)?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    wg_quick(&t, Family::V4, Some(1))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    let mut d = Derivation::new();
    let ts = t.start_tailscaled_polling(Node::Router, "tailscale0", 41641, &mut || d.poll(&t, &f))?;
    d.login(&t, &f, &ts, &hs, &["--exit-node", &exit_ip.to_string()])
        // Seen under the gate's kind of load (2026-11-08): the first login
        // not running within its 20 s, tailscaled's marked dials rejected
        // as tailscale0's transport while PolyWAN derived tailscale0 only
        // 17 s later. Whether the name was resolved through wg0, what
        // tailscaled dialled, what the kill switch blocked, the router's
        // rules and table 52, and PolyWAN's lines on the overlays, the
        // observer and the reconciliations.
        .with_context(|| {
            let keys = ["overlay", "tailscale", "derivation", "lost", "overrun", "resync", "full reconciliation", "re-reading"];
            format!(
                "backend state {:?}\n== DNS queries\n{}\n== tailscaled's dials\n{}\n== blocked\n{}\n== rules and table 52\n{}\n== PolyWAN's log\n{}",
                backend_state(&t, &ts),
                std::fs::read_to_string(&dns.log).unwrap_or_default(),
                tailscaled_dials(&ts.daemon.log),
                f.status()
                    .map(|s| s["kill_switch"]["blocked"]["entries"].to_string())
                    .unwrap_or_default(),
                t.router()
                    .sh("ip rule; ip -br addr show dev tailscale0; ip route show table 52")
                    .unwrap_or_default(),
                f.log()
                    .lines()
                    .filter(|l| keys.iter().any(|k| l.contains(k)))
                    .take(400)
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        })?;
    f.wait_status(&t, "tailscale0 derived", Duration::from_secs(15), |s| {
        overlay_named(s, "tailscale0")["derivation"] == "derived"
    })?;
    let queries = std::fs::read_to_string(&dns.log)?;
    assert!(queries.contains("hs.vpn.test"), "resolved through wg0: {queries}");
    // Restarted with its state.
    drop(ts);
    let ts = t.start_tailscaled(Node::Router, "tailscale0", 41641)?;
    t.wait_for("tailscaled running again", Duration::from_secs(30), || {
        Ok(backend_state(&t, &ts).is_ok_and(|s| s == "Running"))
    })
    .with_context(|| {
        // Where tailscaled stopped: its state, its log's end, PolyWAN's log.
        let log = std::fs::read_to_string(&ts.daemon.log).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        let tail = &lines[lines.len().saturating_sub(40)..];
        format!(
            "backend state {:?}; tailscaled's log, last lines:\n{}\nPolyWAN's log:\n{}",
            backend_state(&t, &ts),
            tail.join("\n"),
            f.log()
        )
    })?;
    no_server_traffic(&egress.since(&mark)?, "the mixed bootstrap");
    assert!(
        !f.events()?
            .iter()
            .any(|(_, kind, _)| kind == "bootstrap_window_changed"),
        "no window without bootstrap_dns"
    );
    Ok(())
}

/// The same with tailscaled started first: it cannot resolve its control
/// server's name until wg0 is usable, then its retries do and it logs in.
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_tailscale_started_before_wireguard_logs_in_once_it_is_usable() -> Result<()> {
    if polywan::mask() & TAILSCALE != 0 {
        return Ok(());
    }
    let t = build();
    let (_dns, hs, (_exit, exit_ip), f) = mixed_bootstrap(&t)?;
    let ts = t.start_tailscaled(Node::Router, "tailscale0", 41641)?;
    let mut up = t.tailscale_up_child(&ts, &hs, "router", &["--exit-node", &exit_ip.to_string()], 60)?;
    std::thread::sleep(Duration::from_secs(5));
    assert_ne!(backend_state(&t, &ts)?, "Running", "not before wg0 is usable");
    wg_quick(&t, Family::V4, Some(1))?;
    t.wait_for("tailscale up", Duration::from_secs(60), || Ok(up.exited()?.is_some()))?;
    assert_eq!(
        up.exited()?,
        Some(true),
        "{}",
        std::fs::read_to_string(&up.log).unwrap_or_default()
    );
    f.wait_status(&t, "tailscale0 derived", Duration::from_secs(15), |s| {
        overlay_named(s, "tailscale0")["derivation"] == "derived"
    })?;
    Ok(())
}

/// AS-70's Tailscale overlay with a control server given by name
/// (namespace part): `bootstrap_dns = true`, Tailscale the only overlay:
/// tailscaled needs to log in, so its window opens; its lookup passes, it
/// logs in, and once it runs the window closes (FR-KS-10).
#[test]
#[ignore = "needs root and network namespaces"]
fn as70_a_tailscale_window_lets_it_resolve_its_control_server() -> Result<()> {
    if polywan::mask() & TAILSCALE != 0 {
        return Ok(());
    }
    let t = build();
    let host = "hs.vpn.test";
    let dns = t.start_dns(&[(host, testbed::plan::control_server(Family::V4))])?;
    let hs = t.start_headscale(8080, Some(host))?;
    let (_exit, exit_ip) = t.start_exit_node(&hs)?;
    let mut f = t.prepare_polywan(&overlay_config(
        &[Family::V4],
        &[],
        "overlay_kill_switch = true",
        "[[overlay]]\ninterface = \"tailscale0\"\nbootstrap_dns = true\n",
    ))?;
    let socket = t.dir().join("tailscaled-tailscale0").join("sock");
    f.set_env("POLYWAN_TEST_TAILSCALE_SOCKET", &socket.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    let after = f.latest_event()?;
    let ts = t.start_tailscaled(Node::Router, "tailscale0", 41641)?;
    let mut up = t.tailscale_up_child(&ts, &hs, "router", &["--exit-node", &exit_ip.to_string()], 60)?;
    f.wait_event(
        after,
        "bootstrap_window_changed",
        "DNS bootstrap open for tailscale0",
        1,
        Duration::from_secs(20),
    )?;
    t.wait_for("tailscale up", Duration::from_secs(60), || Ok(up.exited()?.is_some()))?;
    assert_eq!(
        up.exited()?,
        Some(true),
        "{}",
        std::fs::read_to_string(&up.log).unwrap_or_default()
    );
    f.wait_event(
        after,
        "bootstrap_window_changed",
        "closed (complete)",
        1,
        Duration::from_secs(15),
    )?;
    let queries = std::fs::read_to_string(&dns.log)?;
    assert!(queries.contains(host), "{queries}");
    Ok(())
}

/// FR-KS-9's `tailscale_not_connected` (namespace part): Tailscale the
/// only overlay, its control server given by name and no `bootstrap_dns`:
/// tailscaled cannot log in, and after a minute the status shows its state
/// and its own health message, with the portal-login hint.
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_tailscaled_not_connected_is_shown_with_its_state() -> Result<()> {
    if polywan::mask() & TAILSCALE != 0 {
        return Ok(());
    }
    let t = build();
    let host = "hs.vpn.test";
    let _dns = t.start_dns(&[(host, testbed::plan::control_server(Family::V4))])?;
    let hs = t.start_headscale(8080, Some(host))?;
    let mut f = t.prepare_polywan(&overlay_config(
        &[Family::V4],
        &["tailscale0"],
        "overlay_kill_switch = true",
        "",
    ))?;
    let socket = t.dir().join("tailscaled-tailscale0").join("sock");
    f.set_env("POLYWAN_TEST_TAILSCALE_SOCKET", &socket.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    let ts = t.start_tailscaled(Node::Router, "tailscale0", 41641)?;
    let _up = t.tailscale_up_child(&ts, &hs, "router", &[], 120)?;
    f.wait_status(&t, Code::TailscaleNotConnected.as_str(), Duration::from_secs(90), |s| {
        has(s, Code::TailscaleNotConnected, "tailscale0")
    })?;
    let s = f.status()?;
    expect_code(&s, Code::TailscaleNotConnected);
    let ts_status = &s["kill_switch"]["tailscale"];
    assert_eq!(ts_status["overlay"], "tailscale0", "{s}");
    assert_ne!(ts_status["state"], "Running", "{ts_status}");
    let detail = finding(&s, Code::TailscaleNotConnected)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(
        detail.contains("tailscaled reports") && detail.contains("polywan portal-login"),
        "{detail}"
    );
    Ok(())
}

/// Whether the status shows `external_ruleset_mismatch` with `text` in its
/// detail.
fn mismatch(s: &serde_json::Value, text: &str) -> bool {
    finding(s, Code::ExternalRulesetMismatch)
        .and_then(|x| x["detail"].as_str())
        .is_some_and(|d| d.contains(text))
}

/// AS-69's external mode (namespace part): with the kill switch on and a
/// derived WireGuard overlay, the loaded `export-nft` output, its
/// transport's element included, matches; without the final stage, and
/// with a transport set that differs, the status is `degraded` with
/// `external_ruleset_mismatch` naming each (FR-KS-8, FR-FW-2).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_external_mode_reports_missing_stages_and_differing_transports() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let config = overlay_config(
        &[fam],
        &["wg0"],
        "overlay_kill_switch = true",
        "[firewall]\nmode = \"external\"\n",
    );
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    let load = || -> Result<()> {
        let out = f.cli_config(&["export-nft"])?;
        anyhow::ensure!(out.status.success(), "{}", polywan::output_text(&out));
        t.router().nft(&format!(
            "add table inet polywan\ndelete table inet polywan\n{}",
            String::from_utf8_lossy(&out.stdout)
        ))?;
        Ok(())
    };
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    load()?;
    let transport = t
        .router()
        .sh("nft list sets table inet polywan")?
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("set transport_")
                .map(|n| format!("transport_{}", n.trim_end_matches(" {")))
        })
        .context("the transport set")?;
    let element = t.router().sh(&format!("nft list set inet polywan {transport}"))?;
    assert!(
        element.contains(&format!("{:#010x}", transport_mark())),
        "the export carries the derived transport: {element}"
    );
    f.wait_status(&t, "the loaded table matches", Duration::from_secs(15), |s| {
        finding(s, Code::ExternalRulesetMismatch).is_none()
            && !s["status"]["reasons"]
                .as_array()
                .is_some_and(|r| r.iter().any(|x| x == Code::ExternalRulesetMissing.as_str()))
    })?;
    // Without the final stage.
    t.router().sh("nft delete chain inet polywan ks_final")?;
    f.wait_status(&t, "the stages missing", Duration::from_secs(15), |s| {
        mismatch(s, "has no kill switch")
    })?;
    // A transport set that differs.
    load()?;
    f.wait_status(&t, "matching again", Duration::from_secs(15), |s| {
        finding(s, Code::ExternalRulesetMismatch).is_none()
    })?;
    t.router()
        .sh(&format!("nft add element inet polywan {transport} {{ 0x00001234 }}"))?;
    f.wait_status(&t, "the transports differ", Duration::from_secs(15), |s| {
        mismatch(s, "sets of VPN transports differ")
    })?;
    assert_eq!(f.status()?["status"]["state"], "degraded");
    Ok(())
}

/// The view keeps every route of the tables of
/// other software, so a router with a full table in another table (a VRF)
/// holds it in memory. With 100 000 routes in such a table and a WireGuard
/// overlay derived, a line's failure still changes the active set, also
/// under churn of 1 000 route replacements a second, and the overlay stays
/// derived; the cost of deriving from those routes in every pass is
/// measured. The resident memory
/// before and after the table and the times are printed for the limits
/// catalogue.
#[test]
#[ignore = "needs root and network namespaces"]
fn a_large_foreign_table_under_churn() -> Result<()> {
    const ROUTES: u32 = 100_000;
    let fam = Family::V4;
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let r = t.router();
    r.ip("link add big type dummy")?;
    r.ip("link set big up")?;
    let proc_field = |f: &polywan::Polywan, file: &str, pick: &dyn Fn(&str) -> Option<u64>| -> u64 {
        f.pid()
            .and_then(|p| std::fs::read_to_string(format!("/proc/{p}/{file}")).ok())
            .and_then(|s| pick(&s))
            .unwrap_or(0)
    };
    let rss = |f: &polywan::Polywan| {
        proc_field(f, "status", &|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmRSS:"))
                .and_then(|v| v.split_whitespace().next()?.parse().ok())
        })
    };
    // User and system time, in clock ticks (100 a second).
    let tick = |f: &polywan::Polywan, field: usize| {
        proc_field(f, "stat", &|s| {
            let w: Vec<&str> = s.rsplit(')').next()?.split_whitespace().collect();
            w.get(field)?.parse::<u64>().ok()
        })
    };
    let cpu = |f: &polywan::Polywan| (tick(f, 11), tick(f, 12));
    let provider = t.ns(Uplink::B.provider());
    // A line's failure: the time until its path leaves the active set.
    let fail = || -> Result<Duration> {
        wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(15))?;
        provider.ip("link set wan down")?;
        let took = wait_members(&t, fam, &["wana"], Duration::from_secs(5))?;
        provider.ip("link set wan up")?;
        Ok(took)
    };
    // Offload off: it retires at every route notification of another
    // program, and each retirement's completions are passes of their own,
    // each paying the derivation over every route (measured with 100 000
    // routes, debug build, 4 s of churn: 14 passes and 4.4 s of CPU with
    // offload, 7 and 2.5 s without, counted by uprobes, 2026-11-04). The
    // bound below is the core's cost per pass; offload's share is in the
    // limits catalogue.
    let mut f = t.start_polywan(&overlay_config(&[fam], &["wg0"], "flow_offload = \"off\"", ""))?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    let before = rss(&f);
    let baseline = fail()?;
    f.stop()?;
    // 100 000 distinct /24s: 10.a.b.0 for the first 65 536, 11.a.b.0 after.
    let batch = t.dir().join("big.batch");
    let lines: String = (0..ROUTES)
        .map(|n| {
            format!(
                "route add {}.{}.{}.0/24 dev big table 5000\n",
                10 + (n >> 16),
                n >> 8 & 0xff,
                n & 0xff
            )
        })
        .collect();
    std::fs::write(&batch, lines)?;
    r.run("ip", ["-batch", &batch.display().to_string()])?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(10))?;
    let loaded = rss(&f);
    let idle = fail()?;
    // Churn: replacements of 1 000 routes a second.
    let churn = t.dir().join("churn.sh");
    std::fs::write(
        &churn,
        "while :; do for m in 7 8; do i=0; : > /tmp/polywan-churn.$$; while [ $i -lt 1000 ]; do echo \"route replace 10.0.$((i % 250)).0/24 dev big table 5000 metric $m\" >> /tmp/polywan-churn.$$; i=$((i+1)); done; ip -batch /tmp/polywan-churn.$$; sleep 1; done; done\n",
    )?;
    let mut churning = r.spawn("sh", [churn.display().to_string()], &t.dir().join("churn.log"))?;
    std::thread::sleep(Duration::from_secs(2));
    let (user0, system0) = cpu(&f);
    let window = std::time::Instant::now();
    std::thread::sleep(Duration::from_secs(4));
    let (user1, system1) = cpu(&f);
    let window = window.elapsed();
    let (user, system) = (user1 - user0, system1 - system0);
    let busy = user + system;
    let churned = fail();
    let _ = churning.kill();
    let _ = churning.wait();
    let churned = churned?;
    println!(
        "large foreign table: {ROUTES} routes, resident memory {before} KiB without, {loaded} KiB with ({} bytes per route); a line's failure left the active set after {baseline:?} without the table, {idle:?} with it, {churned:?} with it under churn; the daemon used {} ms of CPU in 4 s of churn ({} ms user, {} ms system, measured over {window:?})",
        (loaded.saturating_sub(before) * 1024) / u64::from(ROUTES),
        busy * 10,
        user * 10,
        system * 10
    );
    // The State derives the overlays from the other tables' routes in
    // every pass: a cost proportional to them, which the suite's debug
    // build and the gate's parallel runs magnify (up to 1.3 s measured on
    // 6.1 with three suites at once). The bounds below catch a cost per
    // notification rather than per pass, and the numbers go to the limits
    // catalogue.
    assert!(
        idle < Duration::from_secs(2),
        "{idle:?} with the table, {baseline:?} without"
    );
    assert!(churned < Duration::from_secs(2), "{churned:?} under churn");
    assert!(busy * 10 < 3000, "the daemon used {} ms of CPU in 4 s", busy * 10);
    assert_eq!(overlay(&f.status()?)["derivation"], "derived");
    Ok(())
}

/// Table T + 97, the VPN default's, with the default bases.
const VPN_TABLE: u32 = 1097;

/// The status's VPN default of `fam`.
fn vpn_default(s: &serde_json::Value, fam: Family) -> &serde_json::Value {
    &s["vpn_default"][fam.to_string().as_str()]
}

/// [`copies`] once `done` holds, within FR-ROUTE-9's second: the status
/// shows the VPN default's choice as evaluated, and the copy follows when
/// that pass is applied (measured under load: a copy still there when the
/// status had changed, gone at the next read, milliseconds later).
fn copies_when(t: &Topology, fam: Family, what: &str, done: impl Fn(&[String]) -> bool) -> Result<Vec<String>> {
    let mut last = Vec::new();
    t.wait_for(what, Duration::from_secs(1), || {
        last = copies(t, fam)?;
        Ok(done(&last))
    })
    .with_context(|| format!("copies: {last:?}"))?;
    Ok(last)
}

/// The routes of table T + 97 of `fam`, as `ip route` lists them.
fn copies(t: &Topology, fam: Family) -> Result<Vec<String>> {
    Ok(t.router()
        .ip(&format!("{} route show table {VPN_TABLE}", fam.flag()))?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

/// OpenVPN server `n` and the router's client on `ifname`.
fn openvpn(t: &Topology, pki: &OvpnPki, n: u8, ifname: &str, routes: OvpnRoutes) -> Result<(OvpnServer, OvpnTunnel)> {
    let server = t.start_openvpn_server(n, pki)?;
    let client = t.openvpn_client(
        &server,
        pki,
        &OvpnClient {
            ifname: ifname.to_owned(),
            routes,
            ..OvpnClient::default()
        },
    )?;
    Ok((server, client))
}

/// Whether every connection succeeded through OpenVPN tunnel `n`.
fn through_openvpn(r: &[testbed::traffic::ConnResult], n: u8) -> bool {
    !r.is_empty()
        && r.iter().all(|c| {
            c.outcome == Outcome::Ok && c.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Openvpn(n)))
        })
}

/// The codes of the active findings.
fn codes(s: &serde_json::Value) -> Vec<String> {
    s["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f["code"].as_str().map(str::to_owned))
        .collect()
}

/// Whether the VPN default of `fam` is not used, among its reasons
/// `code` (the router's PPPoE line C, when not declared, is a VPN-type
/// interface whose default route the main table does not choose).
fn not_used_for(s: &serde_json::Value, fam: Family, code: Code) -> bool {
    let v = vpn_default(s, fam);
    v["state"] == "not_used"
        && v["findings"]
            .as_array()
            .is_some_and(|c| c.iter().any(|c| c == code.as_str()))
}

/// Whether a finding of `code` names `object`.
fn has(s: &serde_json::Value, code: Code, object: &str) -> bool {
    s["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|f| f["code"] == code.as_str() && f["object"]["name"] == object)
}

per_family!(as65_an_openvpn_full_tunnel_is_the_vpn_default);

/// AS-65 (namespace part), OpenVPN's full tunnel: `--redirect-gateway
/// def1 ipv6` installs both families' split routes through vpn0, which
/// PolyWAN copies together, equal to the main table's own choice (`ip
/// route get` before PolyWAN starts); the router's unmatched new
/// connections go through the tunnel, its transport on a line; forwarded
/// ones only with the administrator's masquerade on vpn0 (the server does
/// not route the LAN's prefix); a policy, bound and inbound flows keep
/// their lines; a deleted split route loses its copy within 1 s, and the
/// tunnel set down loses every copy at the re-read, after which traffic is
/// balanced over the lines.
fn as65_an_openvpn_full_tunnel_is_the_vpn_default(fam: Family) -> Result<()> {
    let t = build();
    let pki = OvpnPki::new()?;
    let (_server, _client) = openvpn(&t, &pki, 1, "vpn0", OvpnRoutes::Def1)?;
    let r = t.router();
    // The main table's own choice, without PolyWAN: the oracle.
    for n in 1..=3 {
        let got = r.ip(&format!("{} route get {}", fam.flag(), testbed::plan::server(fam, n)))?;
        assert!(got.contains("dev vpn0"), "{fam}: without PolyWAN through vpn0: {got}");
    }
    let longest = if fam == Family::V4 { 1 } else { 7 };
    let split: BTreeSet<String> = r
        .ip_json(&format!("{} route show table main dev vpn0", fam.flag()))?
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x["dst"].as_str())
        .filter(|d| {
            d.split_once('/')
                .and_then(|(_, l)| l.parse::<u8>().ok())
                .is_some_and(|l| l <= longest)
        })
        .map(str::to_owned)
        .collect();
    if fam == Family::V4 {
        assert_eq!(
            split,
            BTreeSet::from(["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()])
        );
    }
    assert!(!split.is_empty(), "{fam}: OpenVPN's split routes");
    let policy = format!(
        "[[policy]]\nname = \"web-a\"\nprotocol = \"tcp\"\ndestination_port = {TCP_PORT_HTTPS}\nuplink = \"a\"\n"
    );
    let config = polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", &policy);
    let mut f = t.prepare_polywan(&config)?;
    expect_code_in_log(
        &polywan::output_text(&f.cli_config(&["check-config"])?),
        Code::VpnDefaultInUse,
    );
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "the VPN default in use", Duration::from_secs(5), |s| {
        vpn_default(s, fam)["state"] == "in_use"
    })?;
    let s = f.status()?;
    let v = vpn_default(&s, fam);
    assert_eq!(v["interface"], "vpn0");
    let prefixes: BTreeSet<String> = v["prefixes"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_str().map(str::to_owned))
        .collect();
    assert_eq!(prefixes, split, "{fam}: copied together");
    expect_code(&s, Code::VpnDefaultInUse);
    let table = copies_when(&t, fam, "the split routes copied", |c| {
        split.iter().all(|p| c.iter().any(|l| l.starts_with(p.as_str())))
    })?;
    for p in &split {
        assert!(
            table
                .iter()
                .any(|l| l.starts_with(p.as_str()) && l.contains("dev vpn0") && l.contains("metric 100")),
            "{fam}: {p} copied: {table:?}"
        );
    }
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let timeout = Duration::from_secs(3);
    let rr = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(through_openvpn(&rr, 1), "{fam}: router traffic into vpn0: {rr:?}");
    // Forwarded traffic needs the administrator's masquerade on vpn0.
    let fwd = t.connect_to(Node::Client, &dsts, 2, false, Duration::from_secs(2))?;
    assert!(
        fwd.iter().all(|c| c.outcome != Outcome::Ok),
        "{fam}: without the masquerade: {fwd:?}"
    );
    r.nft(
        "table inet vpnnat {\n  chain post {\n    type nat hook postrouting priority 100; policy accept;\n    oifname \"vpn0\" masquerade\n  }\n}\n",
    )?;
    let fwd = t.connect_to(Node::Client, &dsts, 3, false, timeout)?;
    assert!(through_openvpn(&fwd, 1), "{fam}: forwarded traffic into vpn0: {fwd:?}");
    std::thread::sleep(Duration::from_millis(200));
    let seen = egress.since(&mark)?;
    no_server_traffic(&seen, &format!("{fam}: the tunnel's traffic"));
    assert!(
        seen.iter().any(|(_, p)| p.is_udp()
            && p.dst == Some(testbed::plan::ovpn_endpoint(1, Family::V4))
            && p.dport == Some(testbed::plan::ovpn_port(1))),
        "{fam}: the transport on a line"
    );
    // A policy, bound and inbound flows keep their lines.
    let web = servers(fam, 7, 2, TCP_PORT_HTTPS);
    let r_web = t.connect_to(Node::Client, &web, 2, false, timeout)?;
    assert!(
        r_web
            .iter()
            .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::A)),
        "{fam}: the policy stays on A: {r_web:?}"
    );
    let a: IpAddr = address(&t, fam, Uplink::A)?.parse()?;
    let bound = t.connect_bound(
        Node::Router,
        &dsts,
        2,
        false,
        timeout,
        &testbed::agent::Binding {
            source: Some(a),
            device: None,
        },
    )?;
    assert!(
        bound
            .iter()
            .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::A)),
        "{fam}: bound to A's address: {bound:?}"
    );
    let _served = serve_in(&t, Node::Router)?;
    let inbound = t.connect_to(Node::Inet, &[endpoint(&a.to_string(), TCP_PORT)], 2, false, timeout)?;
    assert!(
        inbound.iter().all(|c| c.outcome == Outcome::Ok),
        "{fam}: inbound through A: {inbound:?}"
    );
    // A deleted split route loses its copy within 1 s.
    let first = split.first().expect("one").clone();
    let start = Instant::now();
    r.ip(&format!("{} route del {first} dev vpn0", fam.flag()))?;
    t.wait_for("the copy withdrawn", Duration::from_secs(2), || {
        Ok(!copies(&t, fam)?.iter().any(|l| l.starts_with(first.as_str())))
    })?;
    let took = start.elapsed();
    assert!(took < Duration::from_secs(1), "{fam}: withdrawn in {took:?}");
    // Set down: the kernel removes the IPv4 routes without a notification;
    // the re-read after the link's notification finds it.
    r.ip("link set vpn0 down")?;
    f.wait_status(&t, "no VPN default", Duration::from_secs(3), |s| {
        vpn_default(s, fam)["state"] != "in_use"
    })?;
    copies_when(&t, fam, "nothing copied once vpn0 is down", <[String]>::is_empty)?;
    let rr = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(
        rr.iter()
            .all(|c| c.outcome == Outcome::Ok && matches!(c.uplink(), Some(Uplink::A | Uplink::B))),
        "{fam}: balanced over the lines: {rr:?}"
    );
    Ok(())
}

/// AS-65 (namespace part): OpenVPN's full tunnel through the kernel's
/// data channel offload, the `ovpn` device, is a VPN default like a `tun`
/// device's; skipped where the kernel or OpenVPN lacks it (Linux 6.16,
/// OpenVPN 2.7).
#[test]
#[ignore = "needs root and network namespaces"]
fn as65_an_offloaded_openvpn_tunnel_is_the_vpn_default() -> Result<()> {
    let dco = testbed::netns::host("modprobe", ["ovpn"]).is_ok()
        && std::process::Command::new("openvpn")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.stdout.starts_with(b"OpenVPN 2.") && !o.stdout.starts_with(b"OpenVPN 2.6"));
    if !dco {
        eprintln!("no kernel data channel offload for OpenVPN here: skipped");
        return Ok(());
    }
    let fam = Family::V4;
    let t = build();
    let pki = OvpnPki::new()?;
    let server = t.start_openvpn_server(3, &pki)?;
    let _client = t.openvpn_client(
        &server,
        &pki,
        &OvpnClient {
            ifname: "vpn2".to_owned(),
            routes: OvpnRoutes::Def1,
            dco: true,
            ..OvpnClient::default()
        },
    )?;
    let link = t.router().ip("-d link show dev vpn2")?;
    assert!(link.contains("ovpn"), "{link}");
    let f = t.start_polywan(&polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", ""))?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "vpn2's VPN default", Duration::from_secs(5), |s| {
        vpn_default(s, fam)["state"] == "in_use" && vpn_default(s, fam)["interface"] == "vpn2"
    })?;
    let rr = t.connect_to(
        Node::Router,
        &servers(fam, 1, 3, TCP_PORT),
        3,
        false,
        Duration::from_secs(3),
    )?;
    assert!(through_openvpn(&rr, 3), "router traffic into vpn2: {rr:?}");
    Ok(())
}

/// AS-65 (namespace part), the main table's choice: NetworkManager's
/// shape (the tunnel's default at metric 50, its host route to the server
/// through a line) is copied, equal to `ip route get` before the start;
/// the default moved above the lines' metrics at runtime is not chosen,
/// and chosen again, each within 1 s; a tie between the lines' own
/// defaults beside it changes nothing; a tie with another tunnel, a
/// multipath default, split routes through two VPN interfaces, a nexthop
/// object and (IPv6) a source prefix copy nothing and say why; a route
/// without a gateway through a device without an IPv4 address borrows a
/// line's source; short routes through a GRE device and an Ethernet device
/// that is not a line, and a bridge's default, are reported unused and
/// left as they are.
#[test]
#[ignore = "needs root and network namespaces"]
fn as65_the_main_tables_choice_decides_the_copy() -> Result<()> {
    let v4 = Family::V4;
    let t = build();
    let pki = OvpnPki::new()?;
    let (_s1, _c1) = openvpn(&t, &pki, 1, "vpn0", OvpnRoutes::None)?;
    let (_s2, _c2) = openvpn(&t, &pki, 2, "vpn1", OvpnRoutes::None)?;
    let r = t.router();
    let (gw_a, gw_b) = (gateway(&t, v4, Uplink::A)?, gateway(&t, v4, Uplink::B)?);
    r.ip(&format!(
        "route add {}/32 via {gw_a} dev wana metric 50",
        testbed::plan::ovpn_endpoint(1, v4)
    ))?;
    r.ip("route add default dev vpn0 metric 50")?;
    let oracle = r.ip(&format!("route get {}", testbed::plan::server(v4, 1)))?;
    assert!(oracle.contains("dev vpn0"), "{oracle}");
    let config = polywan::config(&ab(), &[Family::V4, Family::V6], &HealthSpec::fast(), "", "");
    let mut f = t.prepare_polywan(&config)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let in_use = |s: &serde_json::Value| vpn_default(s, v4)["state"] == "in_use";
    f.wait_status(&t, "vpn0's default in use", Duration::from_secs(5), in_use)?;
    let table = copies_when(&t, v4, "vpn0's default copied", |c| !c.is_empty())?;
    assert!(
        matches!(table.as_slice(), [l] if l.starts_with("default dev vpn0") && l.contains("metric 100")),
        "{table:?}"
    );
    let dsts = servers(v4, 1, 3, TCP_PORT);
    let timeout = Duration::from_secs(3);
    assert!(through_openvpn(
        &t.connect_to(Node::Router, &dsts, 3, false, timeout)?,
        1
    ));

    // Above the lines' metrics at runtime, then back, each within 1 s.
    let start = Instant::now();
    r.ip("route del default dev vpn0 metric 50")?;
    r.ip("route add default dev vpn0 metric 500")?;
    f.wait_status(&t, "not chosen", Duration::from_secs(2), |s| {
        has(s, Code::VpnDefaultNotChosen, "ipv4 default dev vpn0 metric 500")
    })?;
    let took = start.elapsed();
    assert!(took < Duration::from_secs(1), "not chosen after {took:?}");
    copies_when(&t, v4, "nothing copied when not chosen", <[String]>::is_empty)?;
    // The copy's withdrawal within the same second (FR-ROUTE-9).
    let took = start.elapsed();
    assert!(took < Duration::from_secs(1), "the copy withdrawn after {took:?}");
    let s = f.status()?;
    expect_code(&s, Code::VpnDefaultNotChosen);
    assert!(not_used_for(&s, v4, Code::VpnDefaultNotChosen));
    let start = Instant::now();
    r.ip("route del default dev vpn0 metric 500")?;
    r.ip("route add default dev vpn0 metric 50")?;
    f.wait_status(&t, "chosen again", Duration::from_secs(2), in_use)?;
    let took = start.elapsed();
    assert!(took < Duration::from_secs(1), "chosen again after {took:?}");

    // A tie between the lines' own defaults beside it changes nothing.
    r.ip(&format!("route append default via {gw_b} dev wanb metric 100"))?;
    std::thread::sleep(Duration::from_millis(500));
    let s = f.status()?;
    assert!(
        in_use(&s) && !codes(&s).iter().any(|c| c == Code::VpnDefaultNotCopied.as_str()),
        "{s}"
    );
    r.ip(&format!("route del default via {gw_b} dev wanb metric 100"))?;

    // Each refusal copies nothing and says why.
    let refused = |fam: Family, setup: &[&str], undo: &[&str], reason: &str| -> Result<()> {
        for c in setup {
            r.ip(c)?;
        }
        f.wait_status(&t, reason, Duration::from_secs(2), |s| {
            not_used_for(s, fam, Code::VpnDefaultNotCopied)
        })?;
        let s = f.status()?;
        expect_code(&s, Code::VpnDefaultNotCopied);
        let summary = finding(&s, Code::VpnDefaultNotCopied)
            .and_then(|x| x["summary"].as_str())
            .unwrap_or_default()
            .to_owned();
        assert!(summary.ends_with(&format!("({reason})")), "{summary}");
        copies_when(&t, fam, &format!("nothing copied: {reason}"), <[String]>::is_empty)?;
        for c in undo {
            r.ip(c)?;
        }
        f.wait_status(&t, "back in use", Duration::from_secs(2), in_use)
            .map(|_| ())
    };
    refused(
        v4,
        &["route append default dev vpn1 metric 50"],
        &["route del default dev vpn1 metric 50"],
        "tie",
    )?;
    let multipath = format!("route add default metric 50 nexthop dev vpn0 nexthop via {gw_a} dev wana");
    refused(
        v4,
        &["route del default dev vpn0 metric 50", &multipath],
        &["route del default metric 50", "route add default dev vpn0 metric 50"],
        "multipath",
    )?;
    refused(
        v4,
        &[
            "route del default dev vpn0 metric 50",
            "route add 0.0.0.0/1 dev vpn0",
            "route add 128.0.0.0/1 dev vpn1",
        ],
        &[
            "route del 0.0.0.0/1 dev vpn0",
            "route del 128.0.0.0/1 dev vpn1",
            "route add default dev vpn0 metric 50",
        ],
        "several_interfaces",
    )?;
    refused(
        v4,
        &[
            "route del default dev vpn0 metric 50",
            "nexthop add id 9001 dev vpn0",
            "route add default nhid 9001 metric 50",
        ],
        &[
            "route del default nhid 9001 metric 50",
            "nexthop del id 9001",
            "route add default dev vpn0 metric 50",
        ],
        "unsupported_shape",
    )?;
    // IPv6: a source prefix (the IPv4 default stays in use meanwhile).
    r.ip("-6 route add default from 2001:db8:77::/64 dev vpn0 metric 50")?;
    f.wait_status(&t, "a source prefix", Duration::from_secs(2), |s| {
        not_used_for(s, Family::V6, Code::VpnDefaultNotCopied)
    })?;
    assert!(copies(&t, Family::V6)?.is_empty());
    r.ip("-6 route del default from 2001:db8:77::/64 dev vpn0")?;

    // No IPv4 address on vpn1: its gateway-less default borrows a line's.
    r.ip("-4 addr flush dev vpn1")?;
    r.ip("route del default dev vpn0 metric 50")?;
    r.ip("route add default dev vpn1 metric 50")?;
    f.wait_status(&t, "the borrowed source", Duration::from_secs(2), |s| {
        vpn_default(s, v4)["interface"] == "vpn1"
            && has(s, Code::BorrowedSourceAddress, "ipv4 default dev vpn1 metric 50")
    })?;
    r.ip("route del default dev vpn1 metric 50")?;
    r.ip("route add default dev vpn0 metric 50")?;
    f.wait_status(&t, "vpn0 again", Duration::from_secs(2), |s| {
        vpn_default(s, v4)["interface"] == "vpn0" && finding(s, Code::BorrowedSourceAddress).is_none()
    })?;

    // Devices that are neither lines nor VPNs; a GRE device where the
    // kernel has its module (Ubuntu ships it in linux-modules-extra).
    let a = address(&t, v4, Uplink::A)?;
    let gre = r
        .ip(&format!("link add gre9 type gre local {a} remote 203.0.113.77"))
        .is_ok();
    let short = if gre { "gre9" } else { "d8" };
    if !gre {
        eprintln!("no GRE device here: a dummy device stands in for it");
        r.ip("link add d8 type dummy")?;
    }
    for c in [
        "link add br9 type bridge".to_owned(),
        "link add d9 type dummy".into(),
        "link set d9 master br9".into(),
        "link set d9 up".into(),
        "link set br9 up".into(),
        format!("link set {short} up"),
        "link add eth9 type dummy".into(),
        "link set eth9 up".into(),
        format!("route add 0.0.0.0/1 dev {short}"),
        "route add 128.0.0.0/1 dev eth9".into(),
    ] {
        r.ip(&c)?;
    }
    f.wait_status(&t, "short routes unused", Duration::from_secs(2), |s| {
        has(
            s,
            Code::UnusedShortRoute,
            &format!("ipv4 0.0.0.0/1 dev {short} metric 0"),
        ) && has(s, Code::UnusedShortRoute, "ipv4 128.0.0.0/1 dev eth9 metric 0")
    })?;
    // INV-1: they route nothing; the VPN default still does.
    assert!(through_openvpn(
        &t.connect_to(Node::Router, &dsts, 3, false, timeout)?,
        1
    ));
    r.ip("route add default dev br9 metric 10")?;
    f.wait_status(&t, "a bridge's default unused", Duration::from_secs(2), |s| {
        has(s, Code::UnusedDefaultRoute, "ipv4 default dev br9 metric 10")
            && not_used_for(s, v4, Code::VpnDefaultNotChosen)
    })?;
    copies_when(&t, v4, "nothing copied for a bridge", <[String]>::is_empty)?;
    // Never deleted nor adopted; cleared once removed.
    let main = r.ip("route show table main")?;
    assert!(
        main.contains("default dev br9") && main.contains(&format!("0.0.0.0/1 dev {short}")),
        "{main}"
    );
    for c in [
        "route del default dev br9 metric 10".to_owned(),
        format!("route del 0.0.0.0/1 dev {short}"),
        "route del 128.0.0.0/1 dev eth9".into(),
    ] {
        r.ip(&c)?;
    }
    f.wait_status(&t, "cleared", Duration::from_secs(2), |s| {
        in_use(s)
            && !has(s, Code::UnusedDefaultRoute, "ipv4 default dev br9 metric 10")
            && !has(
                s,
                Code::UnusedShortRoute,
                &format!("ipv4 0.0.0.0/1 dev {short} metric 0"),
            )
            && !has(s, Code::UnusedShortRoute, "ipv4 128.0.0.0/1 dev eth9 metric 0")
    })?;
    Ok(())
}

/// AS-65 (namespace part): a declared overlay precedes the VPN default
/// while usable, the VPN default takes over while the overlay's default
/// route is withdrawn; with the kill switch on, nothing is copied and
/// FR-KS-9's text says why (status and `check-config`).
#[test]
#[ignore = "needs root and network namespaces"]
fn as65_an_overlay_precedes_it_and_the_kill_switch_blocks_it() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let pki = OvpnPki::new()?;
    let (_server, _client) = openvpn(&t, &pki, 1, "vpn0", OvpnRoutes::None)?;
    let r = t.router();
    let gw_a = gateway(&t, fam, Uplink::A)?;
    r.ip(&format!(
        "route add {}/32 via {gw_a} dev wana metric 50",
        testbed::plan::ovpn_endpoint(1, fam)
    ))?;
    r.ip("route add default dev vpn0 metric 50")?;
    let families = [Family::V4, Family::V6];
    let mut f = t.prepare_polywan(&overlay_config(&families, &["wg0"], "", ""))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    f.wait_status(&t, "the VPN default in use", Duration::from_secs(5), |s| {
        vpn_default(s, fam)["state"] == "in_use"
    })?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(10))?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let timeout = Duration::from_secs(3);
    let rr = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(through_tunnel(&rr), "the overlay first: {rr:?}");
    r.ip(&format!("route del default dev wg0 table {TABLE}"))?;
    f.wait_status(&t, "the overlay's default withdrawn", Duration::from_secs(2), |s| {
        overlay(s)["families"]["ipv4"]["default_route"] == "withdrawn"
    })?;
    let rr = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(through_openvpn(&rr, 1), "then the VPN default: {rr:?}");
    r.ip(&format!("route add default dev wg0 table {TABLE}"))?;
    f.wait_status(&t, "the overlay's default back", Duration::from_secs(2), |s| {
        overlay(s)["families"]["ipv4"]["default_route"] == "present"
    })?;
    let rr = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(through_tunnel(&rr), "the overlay again: {rr:?}");
    // The kill switch on: nothing copied, FR-KS-9's report.
    let ks = overlay_config(&families, &["wg0"], "overlay_kill_switch = true", "");
    f.write_config(&ks)?;
    let out = f.reload_cli()?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    f.wait_status(&t, "blocked", Duration::from_secs(3), |s| {
        not_used_for(s, fam, Code::VpnDefaultBlocked)
    })?;
    copies_when(&t, fam, "nothing copied while blocked", <[String]>::is_empty)?;
    let s = f.status()?;
    let detail = finding(&s, Code::VpnDefaultBlocked)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert_eq!(
        detail,
        "vpn0's IPv4 default route is not used: the kill switch is on and vpn0's VPN cannot reach its server; declare a WireGuard VPN as an [[overlay]] or turn the kill switch off."
    );
    expect_code_in_log(
        &polywan::output_text(&f.cli_config(&["check-config"])?),
        Code::VpnDefaultBlocked,
    );
    Ok(())
}

/// AS-66: a chain writing the whole mark at −150 and Tailscale's mark
/// writer modified to write PolyWAN's field are reported, Tailscale's own
/// shape is not (startup and `check-config`); a NetworkManager WireGuard
/// profile in automatic mode (its rules after PolyWAN's) is `degraded`,
/// naming the device and the settings; an undeclared WireGuard device
/// marking inside the field is a warning; a wg-quick automatic mode
/// started after PolyWAN puts its rules before the range (warnings); a
/// foreign rule added at runtime before the range is a warning, one inside
/// it and a foreign route in a PolyWAN table are `degraded`, each within
/// 1 s, never changed, and cleared once removed; a socket marked outside
/// the field names its program; controls: the declared Tailscale overlay's
/// rules, `lo`, a bridge without a default route, a tie between the
/// lines' defaults.
#[test]
#[ignore = "needs root and network namespaces"]
fn as66_detections_of_other_softwares_rules_routes_and_marks() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let r = t.router();
    let field = polywan::mask();
    let tailscale = field & TAILSCALE == 0;
    // Mark writers: the whole mark at -150; Tailscale's byte with the
    // rest kept, and the same modified to clear PolyWAN's field (regular
    // chains, which the scan reads too, so that the router's own traffic
    // keeps its marks).
    let keep = !TAILSCALE;
    r.nft(&format!(
        "table inet foreign {{\n  chain whole {{\n    type filter hook prerouting priority -150; policy accept;\n    meta mark set 0x1\n  }}\n  chain tsown {{\n    meta mark set meta mark and {keep:#x} or 0x40000\n  }}\n  chain tsmod {{\n    meta mark set meta mark and {:#x} or 0x40000\n  }}\n}}\n",
        keep & !field
    ))?;
    let mut overlays = Vec::new();
    if tailscale {
        // A declared Tailscale overlay with tailscaled's rules after PolyWAN's.
        r.ip("tuntap add dev tun0 mode tun")?;
        r.ip("link set tun0 up")?;
        for c in [
            "rule add fwmark 0x80000/0xff0000 table main priority 5210",
            "rule add table 52 priority 5270",
            "route add 100.64.0.0/10 dev tun0 table 52",
        ] {
            r.ip(c)?;
        }
        overlays.push("tun0");
    }
    // NetworkManager's WireGuard profile in automatic mode, wg1.
    r.ip("link add wg1 type wireguard")?;
    t.router_wg("set wg1 fwmark 0xcabd")?;
    r.ip("link set wg1 up")?;
    for c in [
        "route add default dev wg1 table 51900",
        "rule add not fwmark 0xcabd table 51900 priority 31900",
        "rule add table main suppress_prefixlength 0 priority 31899",
    ] {
        r.ip(c)?;
    }
    // An undeclared WireGuard device marking inside the field.
    let inside = field & field.wrapping_neg();
    r.ip("link add wg2 type wireguard")?;
    t.router_wg(&format!("set wg2 fwmark {inside:#x}"))?;
    // Controls: a bridge without a default route, a tie between the
    // lines' defaults.
    for c in [
        "link add br8 type bridge".to_owned(),
        "link set br8 up".into(),
        "addr add 10.88.0.1/24 dev br8".into(),
        format!(
            "route append default via {} dev wanb metric 100",
            gateway(&t, fam, Uplink::B)?
        ),
    ] {
        r.ip(&c)?;
    }
    // A program of the router marking its socket outside the field (the
    // lowest bit outside it): a TCP listener, which every kernel lists
    // (UDP needs udp_diag, which Raspberry Pi OS lacks; kernel_netlink
    // covers reading UDP sockets).
    let outside = !field & (!field).wrapping_neg();
    let log = t.dir().join("marked-socket.log");
    let mut marked = r.spawn(
        "python3",
        [
            "-c",
            &format!(
                "import socket, time\ns = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\ns.setsockopt(socket.SOL_SOCKET, 36, {outside:#x})\ns.bind(('0.0.0.0', 4999))\ns.listen()\nprint('bound', flush=True)\ntime.sleep(300)\n"
            ),
        ],
        &log,
    )?;
    t.wait_for("the marked socket", Duration::from_secs(5), || {
        Ok(std::fs::read_to_string(&log).unwrap_or_default().contains("bound"))
    })?;
    let config = overlay_config(&[fam], &overlays, "", "");
    let mut f = t.prepare_polywan(&config)?;
    let check = polywan::output_text(&f.cli_config(&["check-config"])?);
    for code in [
        Code::ForeignMarkWriter,
        Code::ForeignRuleAfterGuard,
        Code::WireguardMarkInField,
    ] {
        expect_code_in_log(&check, code);
    }
    expect_code_in_log(&check, Code::WireguardMarkInField);
    assert!(check.contains("inet foreign whole"), "{check}");
    if tailscale {
        assert!(check.contains("inet foreign tsmod"), "{check}");
        assert!(!check.contains("inet foreign tsown"), "Tailscale's own shape: {check}");
        expect_code_in_log(&check, Code::ForeignMarkSocket);
        assert!(check.contains("tcp 0.0.0.0:4999"), "{check}");
    }
    f.start(&t)?;
    f.wait_installed(&t)?;
    expect_code_in_log(&f.log(), Code::ForeignMarkWriter);
    f.wait_status(&t, "the automatic mode after the guard", Duration::from_secs(5), |s| {
        s["status"]["state"] == "degraded"
            && s["status"]["reasons"]
                .as_array()
                .is_some_and(|r| r.iter().any(|x| x == Code::ForeignRuleAfterGuard.as_str()))
            && has(s, Code::ForeignRuleAfterGuard, "ipv4 priority 31900")
            && has(s, Code::WireguardMarkInField, "wg2")
    })?;
    let s = f.status()?;
    let detail = finding(&s, Code::ForeignRuleAfterGuard)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(
        detail.starts_with("To route through wg1 with PolyWAN, declare it as an [[overlay]] and, for wg-quick"),
        "{detail}"
    );
    // Controls: nothing reported for them.
    for x in s["findings"]["entries"].as_array().into_iter().flatten() {
        let name = x["object"]["name"].as_str().unwrap_or_default();
        assert!(
            !(name.contains("5270")
                || name.contains("5210")
                || name.contains("31899")
                || name.contains("br8")
                || name.contains(" lo ")
                || name.contains("wanb")),
            "a control reported: {x}"
        );
    }
    if tailscale {
        f.wait_status(&t, "the marked socket", Duration::from_secs(5), |s| {
            s["findings"]["entries"].as_array().into_iter().flatten().any(|x| {
                x["code"] == Code::ForeignMarkSocket.as_str()
                    && x["object"]["name"] == "tcp 0.0.0.0:4999"
                    && x["summary"].as_str().is_some_and(|m| m.contains("python3"))
            })
        })?;
    }
    // wg-quick's automatic mode started after PolyWAN: rules without a
    // priority land before PolyWAN's.
    r.ip("link add wg3 type wireguard")?;
    t.router_wg("set wg3 fwmark 0xca6c")?;
    r.ip("link set wg3 up")?;
    r.ip("route add default dev wg3 table 51820")?;
    let before = |s: &serde_json::Value| {
        codes(s)
            .iter()
            .filter(|c| *c == Code::ForeignRuleBeforeRange.as_str())
            .count()
    };
    let base = before(&f.status()?);
    let start = Instant::now();
    r.ip("rule add not fwmark 0xca6c table 51820")?;
    r.ip("rule add table main suppress_prefixlength 0")?;
    f.wait_status(&t, "wg-quick's rules before the range", Duration::from_secs(2), |s| {
        before(s) == base + 2
    })?;
    assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
    r.ip("rule del not fwmark 0xca6c table 51820")?;
    r.ip("rule del table main suppress_prefixlength 0")?;
    f.wait_status(&t, "cleared", Duration::from_secs(2), |s| before(s) == base)?;
    // At runtime: before the range, inside it, a route in a PolyWAN table.
    for (cmd, code, object) in [
        (
            "rule add from 10.99.0.0/16 table 300 priority 500",
            Code::ForeignRuleBeforeRange,
            "ipv4 priority 500",
        ),
        (
            "rule add from 10.98.0.0/16 table 300 priority 1650",
            Code::ForeignRuleInRange,
            "ipv4 priority 1650",
        ),
        (
            "route add 10.97.0.0/16 dev wana table 1050",
            Code::ForeignRouteInRange,
            "ipv4 table 1050",
        ),
    ] {
        let start = Instant::now();
        r.ip(cmd)?;
        f.wait_status(&t, cmd, Duration::from_secs(2), |s| has(s, code, object))?;
        let took = start.elapsed();
        assert!(took < Duration::from_secs(1), "{cmd}: reported after {took:?}");
    }
    let s = f.status()?;
    let reasons = s["status"]["reasons"].to_string();
    assert!(
        reasons.contains(Code::ForeignRuleInRange.as_str()) && reasons.contains(Code::ForeignRouteInRange.as_str()),
        "{reasons}"
    );
    expect_code(&s, Code::ForeignRuleInRange);
    expect_code(&s, Code::ForeignRouteInRange);
    assert!(
        f.events()?
            .iter()
            .any(|(_, kind, line)| kind == "detection_changed" && line.contains(Code::ForeignRuleInRange.as_str())),
        "detection_changed"
    );
    // Never changed by PolyWAN.
    let rules = r.ip("rule show")?;
    assert!(
        rules.contains("500:") && rules.contains("1650:") && rules.contains("31900:"),
        "{rules}"
    );
    assert!(r.ip("route show table 1050")?.contains("10.97.0.0/16"));
    for c in [
        "rule del priority 500",
        "rule del priority 1650",
        "route del 10.97.0.0/16 dev wana table 1050",
        "rule del priority 31900",
        "rule del priority 31899",
    ] {
        r.ip(c)?;
    }
    f.wait_status(&t, "cleared", Duration::from_secs(2), |s| {
        !codes(s)
            .iter()
            .any(|c| c.starts_with("foreign_rule") || c == Code::ForeignRouteInRange.as_str())
            && !s["status"]["reasons"].to_string().contains("foreign_r")
    })?;
    let _ = marked.kill();
    let _ = marked.wait();
    Ok(())
}

/// One UDP datagram from `node` to `dst`, bound to `device` (broadcast
/// allowed): the link's own discovery and broadcast traffic, which no
/// route of the policy stages sends through an uplink.
fn udp_on(t: &Topology, node: Node, device: &str, dst: &str, port: u16) -> Result<()> {
    let family = if dst.contains(':') { 10 } else { 2 };
    t.ns(node).run(
        "python3",
        [
            "-c",
            &format!(
                "import socket\ns = socket.socket({family}, socket.SOCK_DGRAM)\ns.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'{device}')\ns.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)\ntry:\n    s.sendto(b'polywan-testbed', ('{dst}', {port}))\nexcept OSError:\n    pass\n"
            ),
        ],
    )?;
    Ok(())
}

/// A mark bit outside the PolyWAN field, Tailscale's byte and the
/// overlay's transport mark: another program's.
fn foreign_bit() -> u32 {
    let taken = polywan::mask() | TAILSCALE | transport_mark();
    (0..32).map(|b| 1u32 << b).find(|b| b & taken == 0).expect("a free bit")
}

/// AS-68 (namespace part), the flows the kill switch finds in place and
/// DNS through the router: a downlink TCP flow and a one-way UDP flow
/// opened in clear before the kill switch is enabled (the UDP flow's
/// policy added by the same reload) send nothing more through an uplink
/// once the stages are installed, the TCP flow reset, while a new UDP flow
/// of that policy leaves through A; an inner flow through the tunnel
/// crosses the overlay's withdrawal without a packet in clear and resumes;
/// the downlink's DNS through the router's forwarder, and the router's own
/// upstream DNS, go through the tunnel while it is usable and are
/// rejected, never in clear, while it is withdrawn (FR-KS-1 to FR-KS-4,
/// INV-1, INV-2).
#[test]
#[ignore = "needs root and network namespaces"]
fn as68_flows_in_place_and_dns_through_the_router() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let sink = testbed::plan::server(fam, 12);
    let sink_port = testbed::plan::UDP_SINK_PORT;
    let config = |ks: bool| {
        let policy = if ks {
            format!(
                "[[policy]]\nname = \"sink-a\"\nfamily = \"ipv4\"\nuplink = \"a\"\nprotocol = \"udp\"\ndestination_port = {sink_port}\n"
            )
        } else {
            String::new()
        };
        // Both families: turning the kill switch on with IPv6 offered and
        // not enabled is a reload FR-KS-6 rejects.
        overlay_config(&Family::ALL, &["wg0"], &format!("overlay_kill_switch = {ks}"), &policy)
    };
    let mut f = t.prepare_polywan(&config(false))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    // The names the queries below ask, each served (the server answers
    // exact names only).
    let svc = testbed::plan::server(fam, 5);
    let dns = t.start_dns(&[
        ("u1.svc.test", svc),
        ("u2.svc.test", svc),
        ("w1.svc.test", svc),
        ("w2.svc.test", svc),
    ])?;
    let upstream = testbed::plan::dns_server(fam);
    // Flows in clear before the kill switch.
    let tcp = t.start_flow(Node::Client, testbed::plan::server(fam, 1), Duration::from_millis(100))?;
    let old_port = 41500;
    let mut udp = t.ns(Node::Client).spawn(
        &t.agent_bin().to_string_lossy(),
        [
            "agent".to_owned(),
            "udp-send".into(),
            "--src-port".into(),
            old_port.to_string(),
            // Longer than every wait below: stopped after the capture.
            "--count".into(),
            "900".into(),
            "--interval-ms".into(),
            "100".into(),
            format!("{sink}:{sink_port}"),
        ],
        &t.dir().join("udp-old.log"),
    )?;
    wg_quick(&t, fam, Some(1))?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    let mut egress = t.capture_uplinks()?;
    f.write_config(&config(true))?;
    let out = f.reload_cli()?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    t.wait_for("the stages", Duration::from_secs(5), || Ok(stages_installed(&t)))?;
    let mut lan = t.capture(Node::Router, &["lan"], testbed::capture::Direction::In)?;
    let mark = egress.mark()?;
    std::thread::sleep(Duration::from_millis(1500));
    t.udp_send(Node::Client, sink, 41501, 3, Duration::from_millis(5))?;
    std::thread::sleep(Duration::from_millis(300));
    let seen = egress.since(&mark)?;
    // What the assertion on the old flow is about: it still sends.
    let offered = lan
        .since(0)?
        .iter()
        .filter(|p| p.dst == Some(sink) && p.sport == Some(old_port))
        .count();
    anyhow::ensure!(
        offered >= 5,
        "the one-way UDP flow sent {offered} datagrams meanwhile: nothing tested"
    );
    let report = tcp.stop()?;
    assert!(
        report.error.is_some(),
        "the TCP flow opened before is reset: {report:?}"
    );
    let old: Vec<_> = seen
        .iter()
        .filter(|(_, p)| p.dst == Some(sink) && p.sport == Some(old_port))
        .collect();
    assert!(old.is_empty(), "the one-way UDP flow opened before: {old:?}");
    let new = seen
        .iter()
        .filter(|(u, p)| *u == Uplink::A && p.dst == Some(sink) && p.sport == Some(41501))
        .count();
    assert_eq!(new, 3, "a new flow of the policy");
    let to_server_1: Vec<_> = seen
        .iter()
        .filter(|(_, p)| p.dst == Some(testbed::plan::server(fam, 1)))
        .collect();
    assert!(to_server_1.is_empty(), "the TCP flow opened before: {to_server_1:?}");
    let _ = udp.kill();
    let _ = udp.wait();

    // An inner flow across the withdrawal.
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let timeout = Duration::from_secs(2);
    t.wait_for("traffic through the tunnel", Duration::from_secs(20), || {
        Ok(through_tunnel(&t.connect_to(Node::Client, &dsts, 3, false, timeout)?))
    })?;
    let inner = t.start_flow(Node::Client, testbed::plan::server(fam, 2), Duration::from_millis(100))?;
    let mark = egress.mark()?;
    t.router().ip(&format!("route del default dev wg0 table {TABLE}"))?;
    f.wait_status(&t, "withdrawn", Duration::from_secs(2), |s| {
        overlay(s)["families"]["ipv4"]["default_route"] == "withdrawn"
    })?;
    // The router's forwarder and the router's own DNS, withdrawn.
    let forwarder = testbed::plan::LAN_ROUTER_V4;
    let log = t.dir().join("forwarder.log");
    let mut fwd = t.router().spawn(
        "dnsmasq",
        [
            "--keep-in-foreground".to_owned(),
            format!("--pid-file={}", t.dir().join("forwarder.pid").display()),
            "--conf-file=/dev/null".into(),
            "--no-resolv".into(),
            "--no-hosts".into(),
            "--port=53".into(),
            "--user=root".into(),
            "--bind-interfaces".into(),
            format!("--listen-address={forwarder}"),
            format!("--server={upstream}"),
            "--cache-size=0".into(),
            "--log-queries".into(),
            "--log-facility=-".into(),
        ],
        &log,
    )?;
    std::thread::sleep(Duration::from_millis(500));
    let query = |node: Node, name: &str, server: &str| -> Result<bool> {
        Ok(t.ns(node)
            .output("host", ["-W", "2", "-t", "A", name, server])?
            .status
            .success())
    };
    assert!(
        !query(Node::Client, "w1.svc.test", &forwarder.to_string())?,
        "downlink DNS, withdrawn"
    );
    assert!(
        !query(Node::Router, "w2.svc.test", &upstream.to_string())?,
        "router DNS, withdrawn"
    );
    t.router().ip(&format!("route add default dev wg0 table {TABLE}"))?;
    std::thread::sleep(Duration::from_secs(4));
    let gap = egress.since(&mark)?;
    no_server_traffic(&gap, "the inner flow while withdrawn");
    let to_dns: Vec<_> = gap.iter().filter(|(_, p)| p.dst == Some(upstream)).collect();
    assert!(to_dns.is_empty(), "DNS in clear: {to_dns:?}");
    let r = inner.stop()?;
    assert!(
        r.error.is_none() && r.received > 0 && r.max_gap_ms < 8000,
        "the inner flow resumed: {r:?}"
    );
    // Usable again: both through the tunnel.
    t.wait_for("DNS through the tunnel", Duration::from_secs(10), || {
        query(Node::Client, "u1.svc.test", &forwarder.to_string())
    })?;
    assert!(
        query(Node::Router, "u2.svc.test", &upstream.to_string())?,
        "router DNS, usable"
    );
    let queries = std::fs::read_to_string(&dns.log)?;
    assert!(
        queries.contains("u1.svc.test") && queries.contains("u2.svc.test"),
        "{queries}"
    );
    assert!(
        !queries.contains("w1.svc.test") && !queries.contains("w2.svc.test"),
        "{queries}"
    );
    let _ = fwd.kill();
    let _ = fwd.wait();
    Ok(())
}

/// AS-68 (namespace part), the negative controls beyond the core's subset,
/// with a usable WireGuard overlay and the local-network key off: a
/// foreign route chain that moves the router's tunnel traffic onto an
/// uplink after the output stage is dropped by the final stage; a reply
/// that a foreign rule forces through the wrong uplink never leaves, and
/// the inbound connection does not complete; mDNS from the router is
/// rejected; a router flow from a temporary IPv6 address of A is rejected
/// within 1 s; no packet of these reaches a provider (FR-KS-2, INV-1,
/// INV-5).
#[test]
#[ignore = "needs root and network namespaces"]
fn as68_foreign_steering_and_the_remaining_negative_controls() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let f = t.start_polywan(&overlay_config(
        &Family::ALL,
        &["wg0"],
        "overlay_kill_switch = true",
        "",
    ))?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    let _servers = serve_in(&t, Node::Router)?;
    let r = t.router();
    let mut egress = t.capture_uplinks()?;
    let timeout = Duration::from_secs(2);
    let dsts = servers(fam, 1, 3, TCP_PORT);
    t.wait_for("traffic through the tunnel", Duration::from_secs(20), || {
        Ok(through_tunnel(&t.connect_to(Node::Router, &dsts, 3, false, timeout)?))
    })?;
    let mark = egress.mark()?;

    // A foreign route chain after the output stage steers server 9 onto A.
    let bit = foreign_bit();
    let gw = gateway(&t, fam, Uplink::A)?;
    let target = testbed::plan::server(fam, 9);
    r.ip(&format!("route add default via {gw} dev wana table 1234"))?;
    r.ip(&format!("rule add fwmark {bit:#x}/{bit:#x} lookup 1234 priority 50"))?;
    r.nft(&format!(
        "table inet steer {{\n  chain out {{\n    type route hook output priority 10; policy accept;\n    ip daddr {target} meta mark set meta mark | {bit:#x}\n  }}\n}}\n"
    ))?;
    let dropped = r.counter("inet", "polywan", "ks_post_1_ipv4")?;
    let c = t.connect_to(Node::Router, &servers(fam, 9, 1, TCP_PORT), 2, false, timeout)?;
    assert!(c.iter().all(|c| c.outcome != Outcome::Ok), "steered onto A: {c:?}");
    assert!(
        r.counter("inet", "polywan", "ks_post_1_ipv4")? > dropped,
        "the final stage dropped the steered packets"
    );
    r.run("nft", ["delete", "table", "inet", "steer"])?;
    r.ip(&format!("rule del fwmark {bit:#x}/{bit:#x} lookup 1234 priority 50"))?;

    // A reply forced through B by a foreign rule.
    let a = address(&t, fam, Uplink::A)?;
    let gw_b = gateway(&t, fam, Uplink::B)?;
    r.ip(&format!("route add default via {gw_b} dev wanb table 1235"))?;
    r.ip(&format!("rule add from {a} lookup 1235 priority 51"))?;
    let c = t.connect_to(Node::Inet, &[endpoint(&a, TCP_PORT)], 1, false, timeout)?;
    assert_ne!(
        c[0].outcome,
        Outcome::Ok,
        "the inbound connection with its replies on B: {c:?}"
    );
    r.ip(&format!("rule del from {a} lookup 1235 priority 51"))?;

    // mDNS from the router, through A.
    udp_on(&t, Node::Router, "wana", "224.0.0.251", 5353)?;

    // A temporary IPv6 address of A.
    r.run("sysctl", ["-qw", "net.ipv6.conf.wana.use_tempaddr=2"])?;
    t.ns(Node::IspA).run(
        &t.agent_bin().to_string_lossy(),
        [
            "agent",
            "send-ra",
            "--device",
            "wan",
            "--lifetime",
            "1800",
            "--flags",
            "192",
            "--prefix",
            "2001:db8:a:ffff::",
        ],
    )?;
    let mut temporary = String::new();
    t.wait_for("a temporary address on wana", Duration::from_secs(10), || {
        temporary = r
            .ip("-6 -o addr show dev wana scope global temporary")?
            .split_whitespace()
            .skip_while(|w| *w != "inet6")
            .nth(1)
            .and_then(|a| a.split('/').next())
            .unwrap_or_default()
            .to_owned();
        Ok(!temporary.is_empty())
    })?;
    let bound = testbed::agent::Binding {
        source: Some(temporary.parse()?),
        device: None,
    };
    let c = t.connect_bound(
        Node::Router,
        &servers(Family::V6, 1, 3, TCP_PORT),
        3,
        false,
        timeout,
        &bound,
    )?;
    assert!(rejected_fast(&c), "from the temporary address {temporary}: {c:?}");

    std::thread::sleep(Duration::from_millis(300));
    let seen = egress.since(&mark)?;
    no_server_traffic(&seen, "steered, wrong uplink, temporary address");
    let on_b: Vec<_> = seen
        .iter()
        .filter(|(u, p)| *u == Uplink::B && p.src == a.parse().ok() && p.sport == Some(TCP_PORT))
        .collect();
    // The transport's own packets from A's address may take B too (the
    // foreign rule matches them): an exception on every line.
    assert!(on_b.is_empty(), "A's replies on B: {on_b:?}");
    let mdns: Vec<_> = seen
        .iter()
        .filter(|(_, p)| p.dst == "224.0.0.251".parse().ok())
        .collect();
    assert!(mdns.is_empty(), "mDNS with the key off: {mdns:?}");
    Ok(())
}

/// AS-69's cold starts of a wg-quick overlay with an IP endpoint and
/// without `PersistentKeepalive` (namespace part), in both orders: the
/// tunnel before PolyWAN, and PolyWAN before the tunnel; with the kill
/// switch on, the first handshake (started by traffic alone) completes and
/// the downlink's and the router's flows go through the tunnel; nothing
/// leaves in clear (the first handshake's delay printed; FR-KS-5, INV-3).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_wg_quick_cold_starts_without_keepalive() -> Result<()> {
    let fam = Family::V4;
    for tunnel_first in [true, false] {
        let t = build();
        let config = overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", "");
        if tunnel_first {
            wg_quick(&t, fam, None)?;
        }
        let f = t.start_polywan(&config)?;
        f.wait_installed(&t)?;
        let mut egress = t.capture_uplinks()?;
        let mark = egress.mark()?;
        let created = Instant::now();
        if !tunnel_first {
            wg_quick(&t, fam, None)?;
        }
        wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
        let dsts = servers(fam, 1, 3, TCP_PORT);
        let timeout = Duration::from_secs(3);
        t.wait_for("traffic through the tunnel", Duration::from_secs(30), || {
            Ok(through_tunnel(&t.connect_to(Node::Client, &dsts, 3, false, timeout)?))
        })?;
        eprintln!(
            "tunnel first: {tunnel_first}; traffic through the tunnel {:?} after the later start",
            created.elapsed()
        );
        assert!(
            through_tunnel(&t.connect_to(Node::Router, &dsts, 3, false, timeout)?),
            "the router's flows, tunnel first: {tunnel_first}"
        );
        no_server_traffic(&egress.since(&mark)?, &format!("tunnel first: {tunnel_first}"));
    }
    Ok(())
}

/// The elements of the transport set of WireGuard's selector.
fn transport_elements(t: &Topology) -> Result<usize> {
    let name = format!("transport_{:08x}", !polywan::mask());
    let v: serde_json::Value = serde_json::from_str(&t.router().sh(&format!("nft -j list set inet polywan {name}"))?)?;
    Ok(v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o["set"]["elem"].as_array())
        .map(Vec::len)
        .sum())
}

/// The router's transport escapes (B + 101, 264, 364, 467, 580, the
/// overlay's only), by priority: B + 264 combines the transport's mark with
/// a path class.
fn escapes(t: &Topology) -> Result<Vec<String>> {
    Ok(t.router()
        .ip("rule")?
        .lines()
        .filter(|l| {
            ["1101:", "1264:", "1364:", "1467:", "1580:"]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .map(str::to_owned)
        .collect())
}

/// AS-69's injected failures around a transport (namespace part), with
/// the kill switch on: while the nftables transactions fail, the derived
/// transport has neither its set element nor its escapes, and its packets
/// never reach a provider; with the element installed and the escapes
/// failing, nothing leaves in clear; once both succeed, the escapes
/// appear and the tunnel carries traffic (FR-REC-1, FR-KS-5, INV-3).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_a_transport_never_escapes_without_its_element() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let mut f = t.prepare_polywan(&overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", ""))?;
    let faults = f.dir.join("faults");
    f.set_env("POLYWAN_TEST_FAULTS", &faults.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let steps = |text: &str| -> bool {
        std::fs::read_to_string(faults.with_extension("steps"))
            .unwrap_or_default()
            .lines()
            .any(|l| l.contains(text) && l.ends_with(" failed"))
    };
    // Every nftables transaction fails: no element, no escapes.
    std::fs::write(&faults, "match:apply the nftables")?;
    wg_quick(&t, fam, Some(1))?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    t.wait_for("the transaction's failure", Duration::from_secs(10), || {
        Ok(steps("apply the nftables"))
    })?;
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(transport_elements(&t)?, 0, "no element while its transaction fails");
    assert!(
        escapes(&t)?.is_empty(),
        "no escape without its element: {:?}",
        escapes(&t)?
    );
    let endpoint_ip = testbed::plan::wg_endpoint(1, fam);
    let transport: Vec<_> = egress
        .since(&mark)?
        .into_iter()
        .filter(|(_, p)| p.dst == Some(endpoint_ip))
        .collect();
    assert!(transport.is_empty(), "the transport without its element: {transport:?}");
    // The element installed, its escapes failing.
    std::fs::write(&faults, "match:Escape")?;
    t.wait_for("the element", Duration::from_secs(30), || {
        Ok(transport_elements(&t)? > 0)
    })?;
    t.wait_for("the escapes' failure", Duration::from_secs(10), || Ok(steps("Escape")))?;
    assert!(escapes(&t)?.is_empty(), "{:?}", escapes(&t)?);
    let r = t.connect_to(
        Node::Client,
        &servers(fam, 1, 3, TCP_PORT),
        3,
        false,
        Duration::from_secs(2),
    )?;
    assert!(r.iter().all(|c| c.outcome != Outcome::Ok), "nothing passes yet: {r:?}");
    no_server_traffic(&egress.since(&mark)?, "the failures");
    // Both succeed: the escapes follow, the tunnel carries traffic.
    std::fs::write(&faults, "")?;
    t.wait_for("the escapes", Duration::from_secs(30), || Ok(!escapes(&t)?.is_empty()))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    t.wait_for("traffic through the tunnel", Duration::from_secs(20), || {
        Ok(through_tunnel(&t.connect_to(
            Node::Client,
            &dsts,
            3,
            false,
            Duration::from_secs(2),
        )?))
    })?;
    no_server_traffic(&egress.since(&mark)?, "the whole run");
    Ok(())
}

/// AS-69's MTU case with tailscaled itself (namespace part): with a
/// Tailscale exit node in use, PolyWAN restarted beside a wg-quick tunnel
/// whose file sets no `MTU` warns with the line to add, at startup and in
/// `check-config` (`overlay_mtu_missing`, FR-ROUTE-7).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_a_wireguard_overlay_without_mtu_beside_a_tailscale_exit_node() -> Result<()> {
    if polywan::mask() & TAILSCALE != 0 {
        return Ok(());
    }
    let fam = Family::V4;
    let t = build();
    let hs = t.start_headscale(8080, None)?;
    let (_exit, exit_ip) = t.start_exit_node(&hs)?;
    let _ts = tailscale_router(&t, &hs, exit_ip, None)?;
    // A name of its own: /etc/wireguard is the host's.
    let wg = format!("wgm{}", std::process::id() % 100_000);
    let peer = t.start_wireguard_peer(1)?;
    t.wireguard_client(
        &peer,
        &WgClient {
            ifname: wg.clone(),
            endpoint: fam,
            fwmark: Some(transport_mark()),
            table: Some(TABLE),
            keepalive: Some(1),
            ..WgClient::default()
        },
    )?;
    let _file = WgQuickFile::write(
        &wg,
        &format!("{}:{}", testbed::plan::wg_endpoint(1, fam), testbed::plan::wg_port(1)),
    )?;
    let mut f = t.prepare_polywan(&overlay_config(&[fam], &["tailscale0", &wg], "", ""))?;
    let socket = t.dir().join("tailscaled-tailscale0").join("sock");
    f.set_env("POLYWAN_TEST_TAILSCALE_SOCKET", &socket.display().to_string());
    for start in ["first", "restart"] {
        f.start(&t)?;
        f.wait_installed(&t)?;
        f.wait_status(&t, "both derived", Duration::from_secs(15), |s| {
            overlay_named(s, "tailscale0")["derivation"] == "derived"
                && overlay_named(s, &wg)["derivation"] == "derived"
        })?;
        f.wait_log(&t, Code::OverlayMtuMissing.as_str(), 1, Duration::from_secs(5))
            .with_context(|| format!("{start}: {}", f.log()))?;
        expect_code_in_log(&f.log(), Code::OverlayMtuMissing);
        f.stop()?;
    }
    let text = polywan::output_text(&f.cli_config(&["check-config"])?);
    expect_code_in_log(&text, Code::OverlayMtuMissing);
    assert!(
        text.contains(&format!(
            "add this line under [Interface] in /etc/wireguard/{wg}.conf: MTU = "
        )),
        "{text}"
    );
    Ok(())
}

/// AS-70 (namespace part), the window under other DNS transports, reloads,
/// a stall and a crash, with a peer without an endpoint holding wg0's
/// window open: the router's DNS over TCP and its connections to port 853
/// leave through a line, its port 443 and the downlink's DNS never do;
/// five reloads in a row neither reopen nor extend the window; while the
/// daemon is stopped (SIGSTOP) and after a SIGKILL, the kernel's timeout
/// keeps counting down; the next start removes the crashed run's window
/// (no window within 10 minutes); once the tunnel's routes are installed,
/// a name resolved again is observed, not required (FR-KS-10).
#[test]
#[ignore = "needs root and network namespaces"]
fn as70_the_window_under_tcp_tls_reloads_a_stall_and_a_crash() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let peer = t.start_wireguard_peer(1)?;
    let host = "wg1.vpn.test";
    let dns = t.start_dns(&[(host, testbed::plan::wg_endpoint(1, fam))])?;
    let server = testbed::plan::dns_server(fam);
    let config = overlay_config(
        &[fam],
        &[],
        "overlay_kill_switch = true",
        "[[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = true\n",
    );
    let mut f = t.prepare_polywan(&config)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let client = WgClient {
        endpoint: fam,
        fwmark: Some(transport_mark()),
        table: Some(TABLE),
        keepalive: Some(1),
        ..WgClient::default()
    };
    t.wireguard_client_without_endpoint(&peer, &client)?;
    t.wait_for("the window", Duration::from_secs(10), || Ok(window_left(&t)?.is_some()))?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    // DNS over TCP and port 853 from the router; 443 and the downlink's DNS.
    let tcp = t
        .router()
        .output("host", ["-T", "-W", "2", "-t", "A", host, &server.to_string()])?;
    assert!(tcp.status.success(), "DNS over TCP: {}", polywan::output_text(&tcp));
    t.connect_to(
        Node::Router,
        &[endpoint(&server.to_string(), 853)],
        1,
        false,
        Duration::from_secs(2),
    )?;
    t.connect_to(
        Node::Router,
        &[endpoint(&server.to_string(), 443)],
        1,
        false,
        Duration::from_secs(2),
    )?;
    let fwd = t
        .ns(Node::Client)
        .output("host", ["-W", "1", "-t", "A", "fwd.vpn.test", &server.to_string()])?;
    assert!(
        !fwd.status.success(),
        "the downlink's DNS: {}",
        polywan::output_text(&fwd)
    );
    std::thread::sleep(Duration::from_millis(300));
    let seen = egress.since(&mark)?;
    let syn_to = |port: u16| {
        seen.iter()
            .any(|(_, p)| p.dst == Some(server) && p.dport == Some(port) && p.is_syn())
    };
    assert!(
        syn_to(53) && syn_to(853) && !syn_to(443),
        "{}",
        testbed::capture::listing(seen.iter().map(|(_, p)| p))
    );
    let queries = std::fs::read_to_string(&dns.log)?;
    assert!(!queries.contains("fwd.vpn.test"), "{queries}");

    // Reloads in a row.
    let before = window_left(&t)?.context("the window before the reloads")?;
    let after = f.latest_event()?;
    for _ in 0..5 {
        let out = f.reload_cli()?;
        assert!(out.status.success(), "{}", polywan::output_text(&out));
    }
    let left = window_left(&t)?.context("the window after the reloads")?;
    assert!(left <= before, "{before} then {left}");
    let opened: Vec<_> = f
        .events()?
        .into_iter()
        .filter(|(seq, kind, line)| *seq > after && kind == "bootstrap_window_changed" && line.contains("open"))
        .collect();
    assert!(opened.is_empty(), "reopened by reloads: {opened:?}");

    // A stall, then a crash: the kernel counts down meanwhile.
    let before = window_left(&t)?.context("the window before the stall")?;
    f.signal("STOP")?;
    std::thread::sleep(Duration::from_secs(3));
    let stalled = window_left(&t)?.context("the window during the stall")?;
    f.signal("CONT")?;
    assert!(stalled + 2000 <= before, "{before} then {stalled}");
    f.kill()?;
    let crashed = window_left(&t)?.context("the window after the crash")?;
    std::thread::sleep(Duration::from_secs(2));
    let later = window_left(&t)?.context("the crashed run's window")?;
    assert!(later + 1000 <= crashed && crashed <= 120_000, "{crashed} then {later}");
    f.start(&t)?;
    f.wait_installed(&t)?;
    t.wait_for("the crashed run's window removed", Duration::from_secs(5), || {
        Ok(window_left(&t)?.is_none())
    })?;
    no_server_traffic(&egress.since(&mark)?, "the window's run");

    // The tunnel up: a name resolved again, observed only.
    t.wg_set_endpoint(&peer, &client)?;
    t.wg_finish(&peer, &client)?;
    t.router_wg(&format!("set wg0 peer {} persistent-keepalive 1", peer.server.public))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))
        .with_context(|| {
            format!(
                "{}\n{}\n{}",
                f.status()
                    .map(|s| format!("{}\n{}", s["overlays"], s["kill_switch"]))
                    .unwrap_or_default(),
                t.router()
                    .sh("wg show wg0; ip rule; nft list set inet polywan bootstrap")
                    .unwrap_or_default(),
                f.log()
            )
        })?;
    let again = t.router_wg(&format!(
        "set wg0 peer {} endpoint {host}:{}",
        peer.server.public,
        testbed::plan::wg_port(1)
    ));
    eprintln!("a name resolved again with the tunnel's routes installed: {again:?}");
    Ok(())
}

/// The provider's link-local address on A's link.
fn provider_link_local(t: &Topology) -> Result<String> {
    t.ns(Node::IspA)
        .ip("-6 -o addr show dev wan scope link")?
        .split_whitespace()
        .skip_while(|w| *w != "inet6")
        .nth(1)
        .and_then(|a| a.split('/').next())
        .map(str::to_owned)
        .context("the provider's link-local address")
}

/// Whether a SYN to `dst` port 8080 left through A since `mark`.
fn syn_on_a(egress: &mut testbed::capture::Egress, mark: &[usize], dst: &str) -> Result<bool> {
    let dst: IpAddr = dst.parse()?;
    Ok(egress
        .since(mark)?
        .iter()
        .any(|(u, p)| *u == Uplink::A && p.dst == Some(dst) && p.dport == Some(8080) && p.is_syn()))
}

/// AS-97 (namespace part), on-link shapes and their changes with the key
/// on: a DHCPv6 `/128` address with an on-link `/64` route, and the
/// provider's link-local address, pass; an on-link prefix whose lifetime
/// expires passes until it expires, then stops within FR-DISC-5's bound;
/// renumbering moves the exception to the new prefix; a removed address
/// takes its prefix with it; the uplink's interface renamed and back keeps
/// nothing stale and derives again; a route added during a burst of
/// thousands of route notifications is found (FR-KS-12, FR-DISC-5).
#[test]
#[ignore = "needs root and network namespaces"]
fn as97_on_link_shapes_and_their_changes() -> Result<()> {
    let t = build();
    let families = [Family::V4, Family::V6];
    let f = t.start_polywan(&overlay_config(
        &families,
        &["wg0"],
        "overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = true",
        "",
    ))?;
    f.wait_installed(&t)?;
    let (r, isp) = (t.router(), t.ns(Node::IspA));
    let mut egress = t.capture_uplinks()?;
    let allowed = |fam: Family, prefix: &str| -> Result<bool> {
        let s = f.status()?;
        Ok(lists(&local_of(&s, "a", fam)["allowed"]["entries"], prefix, None))
    };
    // The status, then the kernel's set in its own transaction.
    let wait_allowed = |fam: Family, prefix: &str, yes: bool, within: Duration| {
        let set = format!(
            "nft list set inet polywan local_1_{}",
            if fam == Family::V4 { "v4" } else { "v6" }
        );
        t.wait_for(&format!("{prefix} allowed: {yes}"), within, || {
            Ok(allowed(fam, prefix)? == yes && t.router().sh(&set)?.contains(prefix) == yes)
        })
        // Seen once under the gate's kind of load (2026-11-08, the
        // DHCPv6 network): which of the two lagged, and the daemon's log.
        .with_context(|| {
            let log = f.log();
            let lines: Vec<&str> = log.lines().collect();
            format!(
                "the status lists it: {:?}; the kernel's set: {}\nlog tail:\n{}",
                allowed(fam, prefix),
                t.router().sh(&set).unwrap_or_default(),
                lines[lines.len().saturating_sub(60)..].join("\n")
            )
        })
    };

    // A DHCPv6 /128 with an on-link /64.
    isp.ip("-6 addr add fd75::1/64 dev wan nodad")?;
    r.ip("-6 addr add fd75::5/128 dev wana nodad")?;
    r.ip("-6 route add fd75::/64 dev wana proto ra")?;
    wait_allowed(Family::V6, "fd75::/64", true, Duration::from_secs(5))?;
    let mark = egress.mark()?;
    router_tcp(&t, "[fd75::1]:8080")?;
    assert!(syn_on_a(&mut egress, &mark, "fd75::1")?, "the DHCPv6 network's host");
    // The provider's link-local address.
    let ll = provider_link_local(&t)?;
    let out = r.output("ping", ["-6", "-n", "-c", "1", "-W", "1", &format!("{ll}%wana")])?;
    assert!(out.status.success(), "link-local {ll}: {}", polywan::output_text(&out));

    // An on-link prefix that expires (an advertised prefix's lifetime).
    isp.ip("-6 addr add fd76::1/64 dev wan nodad")?;
    r.ip("-6 route add fd76::/64 dev wana expires 6")?;
    wait_allowed(Family::V6, "fd76::/64", true, Duration::from_secs(5))?;
    let mark = egress.mark()?;
    router_tcp(&t, "[fd76::1]:8080")?;
    assert!(syn_on_a(&mut egress, &mark, "fd76::1")?, "before its expiry");
    wait_allowed(Family::V6, "fd76::/64", false, Duration::from_secs(12))?;
    let mark = egress.mark()?;
    router_tcp(&t, "[fd76::1]:8080")?;
    assert!(!syn_on_a(&mut egress, &mark, "fd76::1")?, "after its expiry");

    // Renumbering.
    isp.ip("addr add 10.71.0.1/24 dev wan")?;
    isp.ip("addr add 10.73.0.1/24 dev wan")?;
    r.ip("route add 10.71.0.0/24 dev wana")?;
    wait_allowed(Family::V4, "10.71.0.0/24", true, Duration::from_secs(5))?;
    r.ip("route del 10.71.0.0/24 dev wana")?;
    r.ip("route add 10.73.0.0/24 dev wana")?;
    wait_allowed(Family::V4, "10.73.0.0/24", true, Duration::from_secs(5))?;
    assert!(!allowed(Family::V4, "10.71.0.0/24")?, "the old prefix goes");
    let mark = egress.mark()?;
    router_tcp(&t, "10.73.0.1:8080")?;
    router_tcp(&t, "10.71.0.1:8080")?;
    assert!(syn_on_a(&mut egress, &mark, "10.73.0.1")?, "the new prefix");
    assert!(!syn_on_a(&mut egress, &mark, "10.71.0.1")?, "the old prefix");

    // An address removed takes its prefix.
    isp.ip("addr add 10.74.0.1/24 dev wan")?;
    r.ip("addr add 10.74.0.2/24 dev wana")?;
    wait_allowed(Family::V4, "10.74.0.0/24", true, Duration::from_secs(5))?;
    r.ip("addr del 10.74.0.2/24 dev wana")?;
    wait_allowed(Family::V4, "10.74.0.0/24", false, Duration::from_secs(5))?;

    // The interface renamed and back: derived again from what it holds.
    r.ip("link set wana down")?;
    r.ip("link set wana name wanx")?;
    wait_allowed(Family::V4, "10.73.0.0/24", false, Duration::from_secs(5))?;
    r.ip("link set wanx name wana")?;
    r.ip("link set wana up")?;
    r.ip("route replace 10.73.0.0/24 dev wana")?;
    wait_allowed(Family::V4, "10.73.0.0/24", true, Duration::from_secs(10))?;
    let mark = egress.mark()?;
    router_tcp(&t, "10.73.0.1:8080")?;
    assert!(syn_on_a(&mut egress, &mark, "10.73.0.1")?, "after the rename");

    // A route added among a burst of notifications.
    r.ip("link add pwburst type dummy")?;
    r.ip("link set pwburst up")?;
    let batch = t.dir().join("burst.batch");
    let mut text = String::new();
    for i in 0..4000u32 {
        text += &format!("route add 10.200.{}.{}/32 dev pwburst\n", i / 250, i % 250);
        if i == 2000 {
            text += "route add 10.77.0.0/24 dev wana\n";
        }
    }
    std::fs::write(&batch, text)?;
    r.ip(&format!("-batch {}", batch.display()))?;
    wait_allowed(Family::V4, "10.77.0.0/24", true, Duration::from_secs(10))?;
    eprintln!(
        "burst: the daemon re-read its tables {} times",
        f.log().matches("re-reading tables").count()
    );
    Ok(())
}

/// AS-97 (namespace part), discovery and broadcasts: with the key on, the
/// router's mDNS, SSDP and SLP, the limited broadcast and the directed
/// broadcast of A's private network leave through A; with the key off
/// they are rejected and stay silent (no finding, no `kill_switch_blocked`
/// event, listed as the link's own traffic) (FR-KS-12).
#[test]
#[ignore = "needs root and network namespaces"]
fn as97_discovery_and_broadcasts_with_the_key_on_and_off() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let config = |key: bool| {
        overlay_config(
            &[fam],
            &["wg0"],
            &format!("overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = {key}"),
            "",
        )
    };
    t.ns(Node::IspA).ip("addr add 10.71.0.1/24 dev wan")?;
    t.router().ip("addr add 10.71.0.2/24 dev wana")?;
    let mut f = t.prepare_polywan(&config(true))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "the local network", Duration::from_secs(5), |s| {
        lists(&local_of(s, "a", fam)["allowed"]["entries"], "10.71.0.0/24", None)
    })?;
    let targets = [
        ("224.0.0.251", 5353),
        ("239.255.255.250", 1900),
        ("239.255.255.253", 427),
        ("255.255.255.255", 427),
        ("10.71.0.255", 137),
    ];
    let mut egress = t.capture_uplinks()?;
    let send = |egress: &mut testbed::capture::Egress| -> Result<Vec<&str>> {
        let mark = egress.mark()?;
        for (dst, port) in targets {
            udp_on(&t, Node::Router, "wana", dst, port)?;
        }
        std::thread::sleep(Duration::from_millis(300));
        let seen = egress.since(&mark)?;
        Ok(targets
            .iter()
            .map(|(d, _)| *d)
            .filter(|d| seen.iter().any(|(u, p)| *u == Uplink::A && p.dst == d.parse().ok()))
            .collect())
    };
    let on = send(&mut egress)?;
    assert_eq!(on.len(), targets.len(), "with the key on, seen: {on:?}");
    f.write_config(&config(false))?;
    let out = f.reload_cli()?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    let after = f.latest_event()?;
    let off = send(&mut egress)?;
    assert!(off.is_empty(), "with the key off, seen: {off:?}");
    f.wait_status(&t, "the record read", Duration::from_secs(25), |s| {
        blocked(s).iter().any(|b| b["address"] == "224.0.0.251")
    })?;
    let s = f.status()?;
    for b in blocked(&s) {
        assert_eq!(b["report"], "local_network", "{b}");
    }
    for code in [
        Code::LocalNetworkBlocked,
        Code::LocalNetworkDnsBlocked,
        Code::LocalNetworkNotCovered,
    ] {
        assert!(!has(&s, code, "a"), "{code:?}: {s}");
    }
    let events: Vec<_> = f
        .events()?
        .into_iter()
        .filter(|(seq, kind, _)| *seq > after && kind == "kill_switch_blocked")
        .collect();
    assert!(events.is_empty(), "{events:?}");
    Ok(())
}

/// AS-97 (namespace part), a long-lived TCP connection to port 445 of the
/// local network's host (the transport of an SMB session) across a restart
/// and an upgrade (a stop and a start of the daemon; the package's own
/// upgrade is pkg.rs's) with `"keep"`: the filter and the exception stay,
/// the connection survives (FR-KS-7, FR-KS-12).
#[test]
#[ignore = "needs root and network namespaces"]
fn as97_a_local_session_survives_restarts_with_keep() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    private_on_a(&t)?;
    let _servers = serve_in(&t, Node::IspA)?;
    let mut f = t.prepare_polywan(&overlay_config(
        &[fam],
        &["wg0"],
        "overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = true",
        "",
    ))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "the local network", Duration::from_secs(5), |s| {
        lists(&local_of(s, "a", fam)["allowed"]["entries"], "10.71.0.0/24", None)
    })?;
    let dst = std::net::SocketAddr::new("10.71.0.1".parse()?, testbed::plan::TCP_PORT_SMB);
    let session = t.start_flow_to(Node::Router, dst, Duration::from_millis(100))?;
    for _ in ["restart", "upgrade"] {
        let status = f.stop()?;
        assert!(status.success(), "{status}");
        assert!(stages_installed(&t), "keep: the filter stays");
        std::thread::sleep(Duration::from_millis(500));
        f.start(&t)?;
        f.wait_installed(&t)?;
    }
    std::thread::sleep(Duration::from_secs(1));
    let r = session.stop()?;
    // Linux 6.18 and later see a new interval set empty while they commit the
    // table that each start creates again, so a packet leaving at that
    // instant can be rejected (fixed upstream by 1e3b9e1c77fe; a limit in
    // docs/troubleshooting.md): the session survives only usually.
    if set_commit_bug() && r.errno == Some(104) {
        notice(&format!(
            "the session was reset at a start (Linux 6.18 and later): {r:?}"
        ));
        return Ok(());
    }
    assert!(r.continuous(Duration::from_secs(2)), "the session: {r:?}");
    Ok(())
}

/// AS-97 (namespace part), a PPP peer: line C's peer route (a `/32` with
/// no network around it) is an on-link prefix like any other: its public
/// address is left out as `public`, and the router's connection to it is
/// rejected with `local_network_not_covered`, never the undeclared-VPN
/// text (FR-KS-12).
#[test]
#[ignore = "needs root and network namespaces"]
fn as97_a_ppp_peer_is_an_on_link_prefix() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let f = t.start_polywan(&polywan::config(
        &abc(),
        &[fam],
        &HealthSpec::fast(),
        "overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = true",
        "[[overlay]]\ninterface = \"wg0\"\n",
    ))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["ppp0", "wana", "wanb"], Duration::from_secs(30))?;
    f.wait_status(&t, "the peer left out", Duration::from_secs(5), |s| {
        lists(
            &local_of(s, "c", fam)["excluded"]["entries"],
            "203.0.113.1/32",
            Some("public"),
        )
    })?;
    assert_eq!(router_tcp(&t, "203.0.113.1:8080")?, Outcome::Refused);
    f.wait_status(
        &t,
        Code::LocalNetworkNotCovered.as_str(),
        Duration::from_secs(25),
        |s| has(s, Code::LocalNetworkNotCovered, "c"),
    )?;
    let s = f.status()?;
    assert!(
        blocked(&s).iter().all(|b| b["report"] != "undeclared_vpn"),
        "{}",
        s["kill_switch"]["blocked"]["entries"]
    );
    Ok(())
}

/// AS-97 (namespace part), Docker in host mode: a host (no downlink) with
/// a Docker-like bridge (the container namespace on `lan`, forwarding on,
/// the engine's NAT masquerading the bridge's network out of every other
/// interface, wg0 included) and the kill switch with the key on: the
/// container's flows reach the internet only through wg0, and its local
/// network as the key allows; nothing leaves in clear (FR-KS-2,
/// FR-KS-12).
#[test]
#[ignore = "needs root and network namespaces"]
fn as97_a_docker_like_container_on_a_host_under_the_kill_switch() -> Result<()> {
    let fam = Family::V4;
    let t = build_with(testbed::Options::host());
    let r = t.router();
    t.ns(Node::IspA).ip("addr add 10.71.0.1/24 dev wan")?;
    r.ip("route add 10.71.0.0/24 dev wana")?;
    wg_quick(&t, fam, Some(1))?;
    // The engine's NAT stands for the administrator's on wg0.
    r.run("nft", ["delete", "table", "inet", "wgnat"])?;
    let config = overlay_config(
        &[fam],
        &["wg0"],
        "overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = true",
        "",
    )
    .replace("[[downlink]]\ninterface = \"lan\"\n", "");
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    t.add_bridge_downlink()?;
    r.run("sysctl", ["-qw", "net.ipv4.ip_forward=1"])?;
    r.nft(
        "table ip dockernat {\n  chain post {\n    type nat hook postrouting priority 100; policy accept;\n    ip saddr 198.51.100.0/24 oifname != \"lan\" masquerade\n  }\n}\n",
    )?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let c = t.connect_to(Node::Container, &dsts, 3, false, Duration::from_secs(3))?;
    assert!(
        through_tunnel(&c),
        "the container through wg0: {c:?}\n{}",
        r.sh("ip rule; ip route show table all | grep -v ^local; nft list ruleset | grep -c .")
            .unwrap_or_default()
    );
    t.connect_to(
        Node::Container,
        &["10.71.0.1:8080".to_owned()],
        1,
        false,
        Duration::from_secs(2),
    )?;
    assert!(
        syn_on_a(&mut egress, &mark, "10.71.0.1")?,
        "the container's local network"
    );
    no_server_traffic(&egress.since(&mark)?, "the container");
    Ok(())
}

/// FR-KS-12 with the VPN down: wg0 carries
/// a private prefix; once wg0 is gone, a hostile network announcing that
/// prefix on-link does not get it through the local-network exception, and
/// neither after a restart while wg0 is still absent (the overlay record).
#[test]
#[ignore = "needs root and network namespaces"]
fn as97_an_absent_overlay_keeps_its_cut() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let mut f = t.prepare_polywan(&overlay_config(
        &[fam],
        &["wg0"],
        "overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = true",
        "",
    ))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wg_quick(&t, fam, Some(1))?;
    t.router().ip("route add 10.20.0.0/24 dev wg0")?;
    let cut = |s: &serde_json::Value| {
        lists(
            &local_of(s, "a", fam)["excluded"]["entries"],
            "10.20.0.0/24",
            Some("overlay_routes"),
        )
    };
    let wait_cut = |f: &polywan::Polywan, what: &str| {
        f.wait_status(&t, what, Duration::from_secs(10), |s| {
            cut(s) && !lists(&local_of(s, "a", fam)["allowed"]["entries"], "10.20.0.0/24", None)
        })
    };
    // Present: wg0's route; the hostile on-link prefix beside it.
    t.ns(Node::IspA).ip("addr add 10.20.0.1/24 dev wan")?;
    t.router().ip("route add 10.20.0.0/24 dev wana metric 50")?;
    wait_cut(&f, "cut while wg0 is present")?;
    // Gone.
    t.router().ip("link del wg0")?;
    wait_cut(&f, "cut while wg0 is absent")?;
    let set = || t.router().sh("nft list set inet polywan local_1_v4");
    assert!(!set()?.contains("10.20.0.0/24"), "{}", set()?);
    // A restart while wg0 is absent.
    f.stop()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_cut(&f, "cut after a restart")?;
    assert!(!set()?.contains("10.20.0.0/24"), "{}", set()?);
    // Back, before its routes (wg-quick resolving its endpoint): the cut
    // holds.
    t.router().ip("link add wg0 type wireguard")?;
    t.router().ip("link set wg0 up")?;
    std::thread::sleep(Duration::from_secs(1));
    wait_cut(&f, "cut while wg0 has no route")?;
    assert!(!set()?.contains("10.20.0.0/24"), "{}", set()?);
    Ok(())
}

/// How AS-102's cases fail the transport's line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// Its provider announces a zero router lifetime (IPv6): the line keeps
    /// its address and loses its default route.
    ZeroRouterLifetime,
    /// Its carrier goes down.
    Carrier,
    /// Its provider loses its upstream; the link stays up.
    Silent,
}

/// AS-102's overlay: a wg-quick overlay over A and B in `fam` with
/// `PersistentKeepalive = 1`, its transport established, and a counter of
/// the transport's packets per line.
struct TransportCase {
    t: Topology,
    f: polywan::Polywan,
    fam: Family,
    /// The line the transport uses once established.
    line: Uplink,
    /// The other line.
    other: Uplink,
    dsts: Vec<String>,
}

/// The state of a `TransportCase` from which its transport must not move.
struct Watch {
    /// The transport's packets through the other line.
    sent: u64,
    /// The handshake initiations, through both lines.
    initiations: u64,
    /// The latest event.
    cursor: u64,
}

impl TransportCase {
    fn start(fam: Family, routing: &str) -> Result<TransportCase> {
        let t = build();
        wg_quick(&t, fam, Some(1))?;
        let mut f = t.prepare_polywan(&overlay_config(&[fam], &["wg0"], routing, ""))?;
        f.start(&t)?;
        f.wait_installed(&t)?;
        wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
        t.wait_wireguard_handshake("wg0", Duration::from_secs(10))?;
        let dsts = servers(fam, 1, 1, TCP_PORT);
        for u in [Uplink::A, Uplink::B] {
            counter(
                &t,
                &format!("transport_{u}"),
                &format!("oifname \"{}\" udp dport 51820", u.carrier_iface()),
            )?;
            counter(
                &t,
                &format!("initiations_{u}"),
                &format!(
                    "oifname \"{}\" udp dport 51820 udp length {WG_INITIATION}",
                    u.carrier_iface()
                ),
            )?;
        }
        wait_no_retry(&t, &dsts)?;
        // The transport's line: the one whose counter a successful exchange
        // moves (conntrack may already hold entries through both).
        let sent = |u: Uplink| counter_value(&t, &format!("transport_{u}"));
        let (a0, b0) = (sent(Uplink::A)?, sent(Uplink::B)?);
        let r = t.connect_to(Node::Client, &dsts, 1, false, Duration::from_secs(3))?;
        anyhow::ensure!(through_tunnel(&r), "through the tunnel before: {r:?}");
        let (da, db) = (sent(Uplink::A)? - a0, sent(Uplink::B)? - b0);
        let ct = transport_entries(&t, fam)?;
        let line = match (da > 0, db > 0) {
            (true, false) => Uplink::A,
            (false, true) => Uplink::B,
            _ => anyhow::bail!("the transport's line before: {da} packets through A, {db} through B: {ct}"),
        };
        let other = if line == Uplink::A { Uplink::B } else { Uplink::A };
        eprintln!("the transport on {line:?} ({da} through A, {db} through B): {ct}");
        Ok(TransportCase {
            t,
            f,
            fam,
            line,
            other,
            dsts,
        })
    }

    /// The transport's packets through `u` since the start.
    fn sent(&self, u: Uplink) -> Result<u64> {
        counter_value(&self.t, &format!("transport_{u}"))
    }

    /// The handshake initiations through `u` since the start.
    fn initiations(&self, u: Uplink) -> Result<u64> {
        counter_value(&self.t, &format!("initiations_{u}"))
    }

    /// What `expect_kept` compares with, taken before the change it watches.
    fn watch(&self) -> Result<Watch> {
        Ok(Watch {
            sent: self.sent(self.other)?,
            initiations: self.initiations(self.line)? + self.initiations(self.other)?,
            cursor: self.f.latest_event()?,
        })
    }

    /// Drains `u` (`force` for the last line of the active set).
    fn drain(&self, u: Uplink, force: bool) -> Result<()> {
        polywan::succeeded(self.f.drain(&u.to_string().to_ascii_lowercase(), true, force)?)?;
        Ok(())
    }

    /// The transport's line fails as `how` says; the tunnel carries traffic
    /// again within `limit`, its transport through the other line. After a
    /// silent failure WireGuard itself moves it, with a new handshake.
    fn expect_moved(&self, how: Failure, limit: Duration) -> Result<()> {
        let before = self.sent(self.other)?;
        let initiations = self.initiations(self.other)?;
        let failed = Instant::now();
        match how {
            Failure::ZeroRouterLifetime => self.t.set_router_lifetime(self.line, 0)?,
            Failure::Carrier => self.t.carrier_down(self.line)?,
            Failure::Silent => self.t.upstream_down(self.line)?,
        }
        // Timed from the moment the daemon sees the failure (the line not
        // ready, its routes gone); the silent failure, which leaves the
        // routes, from the failure itself.
        let silent = how == Failure::Silent;
        let name = self.line.to_string().to_ascii_lowercase();
        self.f.wait_path_where(
            &self.t,
            &name,
            self.fam,
            "the failure seen",
            Duration::from_secs(30),
            |p| {
                // A silent failure leaves the path its routes (ready).
                if silent {
                    p["state"] == "down" && p["ready"] == true
                } else {
                    p["ready"] == false
                }
            },
        )?;
        // A first success can precede the move (seen once on min under load:
        // the tunnel working 12 ms after the line showed not ready, no
        // transport packet through the other line yet). The status shows a
        // decision before the routing applies it: a pass hands its batch to
        // the reconciler task and the same loop iteration publishes the
        // status (daemon.rs, `step` then `flush_events`), so the route
        // leaves the table a few milliseconds later, more under load. The
        // move is the tunnel working once the transport has left through
        // the other line.
        let started = if silent {
            // Health alone does not move the transport (INV-2, FR-ROUTE-7).
            anyhow::ensure!(
                self.sent(self.other)? == before,
                "{how:?}: the transport moved when health went down"
            );
            failed
        } else {
            Instant::now()
        };
        let route = format!(
            "{} route get {} from {} mark {:#x}",
            self.fam.flag(),
            testbed::plan::wg_endpoint(1, self.fam),
            address(&self.t, self.fam, self.line)?,
            transport_mark()
        );
        let wait = (limit + Duration::from_secs(5)).saturating_sub(started.elapsed());
        self.t
            .wait_for("traffic through the tunnel after the move", wait, || {
                // The connection first: it is what makes the router send
                // through the tunnel. An inbound stream keeps resetting
                // WireGuard's persistent keepalive and the router may send
                // nothing else until the passive keepalive that inbound data
                // arms expires, 10 s later.
                let tunnel =
                    through_tunnel(
                        &self
                            .t
                            .connect_to(Node::Client, &self.dsts, 1, false, Duration::from_secs(1))?,
                    );
                let moved = self.sent(self.other)? > before;
                if silent {
                    // The path is down but keeps its routes: a transport
                    // that keeps its source address stays on it.
                    let route = self.t.router().ip(&route)?;
                    anyhow::ensure!(
                        route.contains(&format!("dev {} ", self.line.carrier_iface())),
                        "{how:?}: the transport's route from its line's address: {route}"
                    );
                }
                if silent && moved && self.initiations(self.other)? == initiations {
                    // WireGuard's timer forgets the source address and queues
                    // an initiation; a data packet can leave just before it.
                    std::thread::sleep(Duration::from_secs(2));
                    anyhow::ensure!(
                        self.initiations(self.other)? > initiations,
                        "{how:?}: the transport moved after {:?} without a new handshake: not by WireGuard",
                        failed.elapsed()
                    );
                }
                Ok(tunnel && moved)
            })
            .with_context(|| {
                format!(
                    "{how:?}: the tunnel did not carry traffic again: {}\n== routes\n{}\n== wg\n{}",
                    transport_entries(&self.t, self.fam).unwrap_or_default(),
                    self.t
                        .router()
                        .sh(&format!("ip {} route show table all proto 249", self.fam.flag()))
                        .unwrap_or_default(),
                    self.t.router().sh("wg show wg0").unwrap_or_default()
                )
            })?;
        let back = started.elapsed();
        eprintln!(
            "{how:?}: back after {back:?}; transport entries: {}",
            transport_entries(&self.t, self.fam)?
        );
        anyhow::ensure!(back <= limit, "{how:?}: back after {back:?}, more than {limit:?}");
        Ok(())
    }

    /// For `hold`, the tunnel keeps working, and since `from` no transport
    /// packet has left through the other line.
    fn expect_kept(&self, what: &str, from: &Watch, hold: Duration) -> Result<()> {
        let started = Instant::now();
        while started.elapsed() < hold {
            let r = self
                .t
                .connect_to(Node::Client, &self.dsts, 1, false, Duration::from_secs(2))?;
            anyhow::ensure!(through_tunnel(&r), "{what}: the tunnel failed: {r:?}");
            std::thread::sleep(Duration::from_secs(1));
        }
        let moved = self.sent(self.other)? - from.sent;
        if moved > 0 {
            // What the daemon changed meanwhile, to tell a line that left
            // the active set (a lost probe under load) from a transport
            // that moved while nothing changed.
            let changes: Vec<String> = self
                .f
                .events_json(from.cursor)?
                .iter()
                .filter(|e| {
                    ["path_state_changed", "path_link_changed", "active_set_changed"]
                        .iter()
                        .any(|k| e["type"].as_str().is_some_and(|t| t.starts_with(k)))
                })
                .map(|e| format!("{} {} {}", e["time"], e["type"], e["message"]))
                .collect();
            anyhow::bail!(
                "{what}: {moved} transport packets through {:?}, {} handshake initiations meanwhile: {}\nevents since the hold began: {changes:#?}\nthe daemon's log, last lines:\n{}",
                self.other,
                self.initiations(self.line)? + self.initiations(self.other)? - from.initiations,
                transport_entries(&self.t, self.fam)?,
                self.f
                    .log()
                    .lines()
                    .rev()
                    .take(40)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
        Ok(())
    }
}

/// The UDP length of WireGuard's handshake initiation: 148 bytes and the UDP
/// header. The transport's other packets here have other lengths: 100 bytes a
/// handshake response, 8 and a multiple of 16 a data packet.
const WG_INITIATION: u32 = 156;

/// Waits for 7 s of working inner traffic without a handshake initiation on
/// the lines, so that WireGuard has, in all likelihood, no retry of a finished
/// handshake ahead.
///
/// The kernel (read in Linux 6.1, 6.12 and 7.1, `drivers/net/wireguard/send.c`)
/// arms the timer that retries a handshake, 5 s and up to a third of a
/// second, after it has sent the initiation. In the testbed the response can
/// arrive in under a millisecond, before the sender arms the timer: the
/// response finds no timer to stop, and the timer then runs for a handshake
/// that has succeeded. When it expires, WireGuard forgets its source address
/// and sends another initiation, and the transport may take the other line
/// although both are healthy.
///
/// The 7 s, from the `initiations_` counters, start again at each initiation
/// seen.
fn wait_no_retry(t: &Topology, dsts: &[String]) -> Result<()> {
    let initiations = || -> Result<u64> {
        Ok(counter_value(t, &format!("initiations_{}", Uplink::A))?
            + counter_value(t, &format!("initiations_{}", Uplink::B))?)
    };
    let start = Instant::now();
    let mut seen = initiations()?;
    let mut since = start;
    while since.elapsed() < Duration::from_secs(7) {
        anyhow::ensure!(
            start.elapsed() < Duration::from_secs(60),
            "WireGuard's handshakes never settled: {seen} initiations in 60 s"
        );
        let r = t.connect_to(Node::Client, dsts, 1, false, Duration::from_secs(3))?;
        anyhow::ensure!(
            through_tunnel(&r),
            "through the tunnel, waiting for it to settle: {r:?}"
        );
        std::thread::sleep(Duration::from_millis(500));
        let now = initiations()?;
        if now != seen {
            (seen, since) = (now, Instant::now());
        }
    }
    Ok(())
}

/// The router's conntrack entries of the WireGuard transport in `fam`.
fn transport_entries(t: &Topology, fam: Family) -> Result<String> {
    t.router()
        .sh(&format!("conntrack -L -f {fam} -p udp --dport 51820 2>/dev/null"))
}

/// A one-way stream from WireGuard server 1 to the router through the
/// tunnel, 50 packets a second, dropped on the router's input without an
/// answer: traffic that keeps arriving on the failed line while the router
/// sends little (for at most 5 minutes). Stopped when dropped.
fn inbound_stream(t: &Topology, fam: Family) -> Result<testbed::traffic::UdpFlows> {
    t.router().nft(&format!(
        "table inet t_stream {{\n  counter c {{}}\n  chain input {{\n    type filter hook input priority -300; policy accept;\n    iifname \"wg0\" udp dport {} counter name c drop\n  }}\n}}\n",
        testbed::plan::UDP_SINK_PORT
    ))?;
    let dst = testbed::plan::wg_router_addr(1, fam);
    let flows = t.udp_flows(Node::Inet, None, dst, 40100..40101, 15_000, Duration::from_millis(20))?;
    t.wait_for("the inbound stream", Duration::from_secs(10), || {
        Ok(counter_value(t, "stream")? > 0)
    })?;
    Ok(flows)
}

/// AS-102 (INV-2, FR-ROUTE-3): the provider of the transport's line
/// announces a zero router lifetime, so that the line keeps its address
/// and loses its default route: the transport leaves through the other
/// line at once (B + 264), keeping its source address until WireGuard
/// changes it; before the transport escapes it stalled until WireGuard's
/// key renewal (126 s measured).
#[test]
#[ignore = "needs root and network namespaces"]
fn as102_a_zero_router_lifetime_moves_the_transport_at_once() -> Result<()> {
    let c = TransportCase::start(Family::V6, "")?;
    c.expect_moved(Failure::ZeroRouterLifetime, Duration::from_secs(5))?;
    // Negative control: router traffic bound to the routeless line's
    // address is still rejected by the source guard (B + 365), never sent
    // through the other line.
    let source: IpAddr = address(&c.t, c.fam, c.line)?.parse()?;
    let server = testbed::plan::server(c.fam, 2);
    counter(
        &c.t,
        "bound",
        &format!(
            "oifname \"{}\" {} daddr {server} tcp dport {TCP_PORT}",
            c.other.carrier_iface(),
            ip(c.fam)
        ),
    )?;
    let r = c.t.connect_bound(
        Node::Router,
        &servers(c.fam, 2, 1, TCP_PORT),
        3,
        false,
        Duration::from_secs(2),
        &testbed::agent::Binding {
            source: Some(source),
            device: None,
        },
    )?;
    anyhow::ensure!(r.iter().all(|c| c.outcome != Outcome::Ok), "bound to {source}: {r:?}");
    let leaked = counter_value(&c.t, "bound")?;
    anyhow::ensure!(leaked == 0, "{leaked} bound packets through {:?}", c.other);
    Ok(())
}

/// AS-102: the same with a one-way stream from the server through the
/// tunnel, which keeps WireGuard relearning the failed line's address as
/// its source (why clearing that source once was not enough).
#[test]
#[ignore = "needs root and network namespaces"]
fn as102_the_transport_moves_under_an_inbound_stream() -> Result<()> {
    let c = TransportCase::start(Family::V6, "")?;
    let _stream = inbound_stream(&c.t, c.fam)?;
    let before = counter_value(&c.t, "stream")?;
    c.expect_moved(Failure::ZeroRouterLifetime, Duration::from_secs(5))?;
    // The stream still arrives on the failed line while its route is absent.
    let moved = counter_value(&c.t, "stream")?;
    anyhow::ensure!(moved > before, "the stream stopped: {before} packets, then {moved}");
    c.t.wait_for("the stream after the move", Duration::from_secs(5), || {
        Ok(counter_value(&c.t, "stream")? > moved)
    })?;
    Ok(())
}

/// AS-102: the same with the other line's provider discarding packets whose
/// source address is not its own: the transport's packets with the failed
/// line's source are lost there until WireGuard's new-handshake timer
/// (15 s) clears the source, then a new tuple leaves with the other line's.
/// The server's passive keepalive, 10 s after the last data it received,
/// still arrives on the failed line (it receives) and restarts that timer:
/// 25.6 s measured three times.
#[test]
#[ignore = "needs root and network namespaces"]
fn as102_a_filtering_provider_waits_for_wireguards_timer() -> Result<()> {
    let c = TransportCase::start(Family::V6, "")?;
    let own = address(&c.t, c.fam, c.other)?;
    let prefix = c
        .other
        .public_prefixes()
        .into_iter()
        .find(|p| Family::of(p.addr) == c.fam)
        .context("the provider's prefix")?;
    c.t.ns(c.other.provider()).nft(&format!(
        "table inet t_filter {{\n  chain forward {{\n    type filter hook forward priority 0; policy accept;\n    iifname \"wan\" ip6 saddr != {prefix} drop\n  }}\n}}\n"
    ))?;
    c.expect_moved(Failure::ZeroRouterLifetime, Duration::from_secs(30))?;
    let ct = transport_entries(&c.t, c.fam)?;
    anyhow::ensure!(
        ct.contains(&format!("src={own} ")),
        "a transport tuple from {own}: {ct}"
    );
    Ok(())
}

/// AS-102: the transport's line loses its carrier: the path loses its
/// routes and the transport leaves through the other line at once. IPv4
/// moves at once (WireGuard drops its source when the output device
/// changes); IPv6 keeps the failed line's source, whose replies cannot
/// return, until WireGuard's 15 s timer (15.1–16.6 s measured), as Linux
/// without PolyWAN; before the transport escapes the source guard rejected
/// it locally and the timer never started.
fn as102_a_lost_carrier_moves_the_transport_at_once(fam: Family) -> Result<()> {
    let c = TransportCase::start(fam, "")?;
    c.expect_moved(
        Failure::Carrier,
        Duration::from_secs(if fam == Family::V4 { 5 } else { 20 }),
    )
}

per_family!(as102_a_lost_carrier_moves_the_transport_at_once);

/// How long AS-102's negative controls watch the transport stay on its line,
/// each in a topology of its own: one after another in the same one, they
/// could reach WireGuard's key renewal (120 s), whose handshake could be
/// retried too (`wait_no_retry`).
const KEPT: Duration = Duration::from_secs(30);

per_family!(as102_healthy_lines_keep_the_transport);

/// AS-102, negative control: with healthy lines the transport stays on its
/// line (INV-2).
fn as102_healthy_lines_keep_the_transport(fam: Family) -> Result<()> {
    let c = TransportCase::start(fam, "")?;
    c.expect_kept("healthy lines", &c.watch()?, KEPT)
}

per_family!(as102_a_drained_line_keeps_the_transport);

/// AS-102, negative control: the transport's line drained: the transport
/// stays on it, whose path keeps its routes (INV-2, FR-SEL-3).
fn as102_a_drained_line_keeps_the_transport(fam: Family) -> Result<()> {
    let c = TransportCase::start(fam, "")?;
    let from = c.watch()?;
    c.drain(c.line, false)?;
    wait_members(&c.t, fam, &[c.other.carrier_iface()], Duration::from_secs(10))?;
    c.expect_kept("its line drained", &from, KEPT)
}

per_family!(as102_an_empty_active_set_keeps_the_transport);

/// AS-102, negative control: every line drained (an empty active set): the
/// transport stays on its line (INV-2, FR-SEL-3).
fn as102_an_empty_active_set_keeps_the_transport(fam: Family) -> Result<()> {
    let c = TransportCase::start(fam, "")?;
    let from = c.watch()?;
    c.drain(c.line, false)?;
    c.drain(c.other, true)?;
    wait_members(&c.t, fam, &[], Duration::from_secs(10))?;
    c.expect_kept("every line drained", &from, KEPT)
}

per_family!(as102_connections_survive_wireguards_own_change_of_line);

/// AS-102: WireGuard forgets its source address while the tunnel works, as
/// when it retries a handshake (here, its mark set again to the same value):
/// the transport takes the line that the balancing gives, the one left in
/// the active set, and the connections inside the tunnel go on. Under the
/// kill switch, no traffic to the test servers leaves outside the tunnel
/// meanwhile, and the drain alone does not move the transport.
fn as102_connections_survive_wireguards_own_change_of_line(fam: Family) -> Result<()> {
    let c = TransportCase::start(fam, "overlay_kill_switch = true\n")?;
    let flow =
        c.t.start_flow(Node::Client, testbed::plan::server(c.fam, 2), Duration::from_millis(50))?;
    let mut egress = c.t.capture_uplinks()?;
    let mark = egress.mark()?;
    let before = c.sent(c.other)?;
    c.drain(c.line, false)?;
    wait_members(&c.t, fam, &[c.other.carrier_iface()], Duration::from_secs(10))?;
    std::thread::sleep(Duration::from_secs(1));
    let early = c.sent(c.other)? - before;
    anyhow::ensure!(
        early == 0,
        "{early} transport packets through {:?} at the drain",
        c.other
    );
    // Again until the transport stays there: WireGuard takes its source
    // address from the authenticated packets it receives too, so that a reply
    // under way on the first line can undo one change.
    let mut changes = 0;
    c.t.wait_for("the transport on the other line alone", Duration::from_secs(15), || {
        c.t.router_wg(&format!("set wg0 fwmark {:#x}", transport_mark()))?;
        changes += 1;
        std::thread::sleep(Duration::from_millis(200));
        let (line, other) = (c.sent(c.line)?, c.sent(c.other)?);
        std::thread::sleep(Duration::from_millis(500));
        Ok(c.sent(c.line)? == line && c.sent(c.other)? > other)
    })?;
    eprintln!("MEASURE the transport on the other line after {changes} changes");
    let left = c.sent(c.line)?;
    std::thread::sleep(Duration::from_secs(3));
    let after = c.sent(c.line)? - left;
    anyhow::ensure!(after == 0, "{after} transport packets still through {:?}", c.line);
    let r =
        c.t.connect_to(Node::Client, &c.dsts, 1, false, Duration::from_secs(2))?;
    anyhow::ensure!(through_tunnel(&r), "a new connection after the change: {r:?}");
    let r = flow.stop()?;
    anyhow::ensure!(
        r.error.is_none()
            && r.max_gap_ms < 3000
            && r.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(1))),
        "the connection opened before the change: {r:?}"
    );
    no_server_traffic(&egress.since(&mark)?, "WireGuard's change of line");
    Ok(())
}

per_family!(as102_a_silent_failure_moves_the_transport_by_wireguards_timer);

/// AS-102, negative control: a silent upstream failure leaves the path its
/// routes, so the transport moves by WireGuard's own timer, as before the
/// transport escapes (16.7 s measured).
fn as102_a_silent_failure_moves_the_transport_by_wireguards_timer(fam: Family) -> Result<()> {
    let c = TransportCase::start(fam, "")?;
    c.expect_moved(Failure::Silent, Duration::from_secs(20))
}

/// AS-102: under the kill switch the escaped transport leaves through the
/// other line, which FR-KS-5 admits by its selector, and inner traffic
/// stays in the tunnel.
#[test]
#[ignore = "needs root and network namespaces"]
fn as102_the_transport_moves_under_the_kill_switch() -> Result<()> {
    let c = TransportCase::start(Family::V6, "overlay_kill_switch = true\n")?;
    let mut egress = c.t.capture_uplinks()?;
    let mark = egress.mark()?;
    c.expect_moved(Failure::ZeroRouterLifetime, Duration::from_secs(5))?;
    no_server_traffic(&egress.since(&mark)?, "the transport's move under the kill switch");
    Ok(())
}

per_family!(as64_an_overlay_waiting_for_its_endpoint_takes_no_default_traffic);

/// AS-64 (FR-ROUTE-7), kill switch off: a WireGuard overlay whose only
/// peer has no endpoint, its routes installed first (NetworkManager's
/// order when the server's name does not resolve yet). The overlay waits:
/// no overlay default (B + 584), the bypass kept; router and forwarded
/// traffic and DNS to a resolver beyond the lines' networks leave through
/// the lines; `polywan_overlay_usable` 0; `overlay_waiting_for_endpoint`
/// after 30 s, a warning. Once the endpoint is set, the overlay default
/// appears within 2 s and new connections enter the tunnel, while a flow
/// opened during the wait stays on its uplink.
fn as64_an_overlay_waiting_for_its_endpoint_takes_no_default_traffic(fam: Family) -> Result<()> {
    let t = build();
    let peer = t.start_wireguard_peer(1)?;
    let _dns = t.start_dns(&[("wg.vpn.test", testbed::plan::wg_endpoint(1, fam))])?;
    let config = overlay_config(&[fam], &["wg0"], "", "[metrics]\nlisten = \"127.0.0.1:9770\"\n");
    let mut f = t.prepare_polywan(&config)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let client = WgClient {
        endpoint: fam,
        fwmark: Some(transport_mark()),
        table: Some(TABLE),
        keepalive: Some(1),
        ..WgClient::default()
    };
    let started = Instant::now();
    t.wireguard_client_without_endpoint(&peer, &client)?;
    t.wg_finish(&peer, &client)?;
    f.wait_status(&t, "waiting for its endpoint", Duration::from_secs(5), |s| {
        overlay(s)["derivation"] == "derived" && overlay(s)["waiting"] == "waiting_for_endpoint"
    })?;
    // overlay_changed reports the wait at once (FR-EV-1).
    let wait_changed = |after: u64, old: bool, new: bool| -> Result<bool> {
        Ok(f.events_json(after)?.iter().any(|e| {
            e["type"] == "overlay_changed"
                && e["object"]["name"] == "wg0"
                && (e["old"]["waiting_for_endpoint"] == true) == old
                && e["new"]["waiting_for_endpoint"] == new
        }))
    };
    assert!(
        wait_changed(0, false, true)?,
        "{fam}: overlay_changed at the wait's start"
    );
    // The escapes and the bypass follow the transport's element.
    t.wait_for("the overlay's bypass", Duration::from_secs(3), || {
        Ok(polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1105:")))
    })?;
    let rules = polywan_rules(&t, fam)?;
    assert!(
        !rules.iter().any(|r| r.starts_with("1584:")),
        "{fam}: no overlay default: {rules:#?}"
    );
    let (code, metrics) = t.http(std::path::Path::new("tcp:127.0.0.1:9770"), "GET", "/metrics")?;
    let usable = format!("polywan_overlay_usable{{overlay=\"wg0\",family=\"{fam}\"}} 0");
    assert!(
        code == 200 && metrics.contains(&usable),
        "{fam}: {usable}\n{code} {metrics}"
    );
    let timeout = Duration::from_secs(3);
    let dsts = servers(fam, 1, 6, TCP_PORT);
    let on_lines = |r: &[testbed::traffic::ConnResult]| {
        !r.is_empty() && r.iter().all(|c| c.outcome == Outcome::Ok && c.uplink().is_some())
    };
    let r = t.connect_to(Node::Client, &dsts, 6, false, timeout)?;
    assert!(on_lines(&r), "{fam}: forwarded traffic through the lines: {r:?}");
    let r = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(on_lines(&r), "{fam}: router traffic through the lines: {r:?}");
    let server = testbed::plan::dns_server(fam).to_string();
    let dns = t.router().output(
        "host",
        [
            "-W",
            "2",
            "-t",
            if fam == Family::V4 { "A" } else { "AAAA" },
            "wg.vpn.test",
            &server,
        ],
    )?;
    assert!(
        dns.status.success(),
        "{fam}: the router's DNS: {}",
        polywan::output_text(&dns)
    );
    let flows = t.start_flows(
        Node::Client,
        [testbed::plan::server(fam, 11)],
        Duration::from_millis(50),
    )?;
    let mut shown = serde_json::Value::Null;
    f.wait_status(&t, "the finding of the wait", Duration::from_secs(40), |s| {
        let found = has(s, Code::OverlayWaitingForEndpoint, "wg0");
        if found {
            shown = s.clone();
        }
        found
    })?;
    assert!(started.elapsed() >= Duration::from_secs(30), "{fam}: after 30 s");
    ::polywan::doc::testing::expect_code(&shown, Code::OverlayWaitingForEndpoint);
    let entry = shown["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["code"] == Code::OverlayWaitingForEndpoint.as_str())
        .cloned()
        .unwrap_or_default();
    assert_eq!(entry["severity"], "warning", "{fam}: {entry}");

    // The endpoint set: the overlay default within 2 s, timed by the
    // notification of the rule.
    let cursor = f.latest_event()?;
    let monitor = t.router().monitor_routing()?;
    let set = Instant::now();
    t.wg_set_endpoint(&peer, &client)?;
    t.router_wg(&format!("set wg0 peer {} persistent-keepalive 1", peer.server.public))?;
    let rule = monitor.wait_first(&["1584:", &format!("lookup {TABLE}")], Duration::from_secs(10))?;
    let took = rule.saturating_duration_since(set);
    eprintln!("{fam}: the overlay default {took:?} after the endpoint");
    assert!(
        took < Duration::from_secs(2),
        "{fam}: installed after {took:?}\n{}",
        f.log()
    );
    f.wait_status(&t, "no longer waiting", Duration::from_secs(5), |s| {
        overlay(s)["waiting"].is_null() && !has(s, Code::OverlayWaitingForEndpoint, "wg0")
    })?;
    t.wait_for("overlay_changed at the wait's end", Duration::from_secs(5), || {
        wait_changed(cursor, true, false)
    })?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(10))?;
    // The router's new connections enter the tunnel (the server routes only
    // the router's tunnel address back).
    let r = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(through_tunnel(&r), "{fam}: router traffic into wg0: {r:?}");
    for r in flows.into_iter().map(|f| f.stop()).collect::<Result<Vec<_>>>()? {
        assert!(
            r.error.is_none() && r.observed.is_some_and(|o| tunnel_of(o.ip()).is_none()),
            "{fam}: the flow opened during the wait stayed on its uplink: {r:?}"
        );
    }
    Ok(())
}

/// A WireGuard public key no device holds, for peers added by hand.
fn spare_key(byte: u8) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode([byte; 32])
}

/// AS-64 (FR-ROUTE-7), IPv4, kill switch off: two peers without an
/// endpoint wait like one; a device with one endpointed peer beside a
/// passive one does not; a device without peers waits; a failed read of
/// the peers ends the wait (unknown) and the next complete read restores
/// it; the passive peer gets its endpoint from the remote side's handshake;
/// a peer replaced by one without endpoint withdraws the overlay default at
/// the next read, a pinned inner flow rejected, never moved; a start with
/// the device waiting never installs the overlay default, and one after a
/// run that stopped while it did not removes it.
#[test]
#[ignore = "needs root and network namespaces"]
fn as64_the_wait_for_an_endpoint_follows_the_peers() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let peer = t.start_wireguard_peer(1)?;
    let config = overlay_config(&[fam], &["wg0"], "", "");
    let mut f = t.prepare_polywan(&config)?;
    let faults = f.dir.join("faults");
    f.set_env("POLYWAN_TEST_FAULTS", &faults.display().to_string());
    std::fs::write(&faults, "")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let client = WgClient {
        endpoint: fam,
        fwmark: Some(transport_mark()),
        table: Some(TABLE),
        ..WgClient::default()
    };
    t.wireguard_client_without_endpoint(&peer, &client)?;
    t.wg_finish(&peer, &client)?;
    let default = |t: &Topology| -> Result<bool> { Ok(polywan_rules(t, fam)?.iter().any(|r| r.starts_with("1584:"))) };
    let waits = |f: &polywan::Polywan, what: &str, yes: bool| {
        f.wait_status(&t, what, Duration::from_secs(5), |s| {
            (overlay(s)["waiting"] == "waiting_for_endpoint") == yes
        })?;
        t.wait_for(what, Duration::from_secs(3), || Ok(default(&t)? != yes))
    };
    waits(&f, "one peer without endpoint", true)?;
    // AS-64's bound, repeated with the endpoint set at different points of
    // the once-a-second read: the overlay default within 2 s.
    for k in 0..5u64 {
        if k > 0 {
            t.router_wg(&format!("set wg0 peer {} remove", peer.server.public))?;
            t.router_wg(&format!(
                "set wg0 peer {} allowed-ips 0.0.0.0/0,::/0",
                peer.server.public
            ))?;
            t.router()
                .ip(&format!("route add 10.123.0.0/24 dev wg0 table {TABLE}"))?;
            t.router()
                .ip(&format!("route del 10.123.0.0/24 dev wg0 table {TABLE}"))?;
            waits(&f, "waiting again", true)?;
        }
        std::thread::sleep(Duration::from_millis(k * 230));
        let monitor = t.router().monitor_routing()?;
        let set = Instant::now();
        t.router_wg(&format!(
            "set wg0 peer {} endpoint 192.0.2.79:51820",
            peer.server.public
        ))?;
        let rule = monitor.wait_first(&["1584:", &format!("lookup {TABLE}")], Duration::from_secs(10))?;
        let took = rule.saturating_duration_since(set);
        eprintln!("round {k}: the overlay default {took:?} after the endpoint");
        assert!(took < Duration::from_secs(2), "round {k}: {took:?}");
    }
    t.router_wg(&format!("set wg0 peer {} remove", peer.server.public))?;
    t.router_wg(&format!(
        "set wg0 peer {} allowed-ips 0.0.0.0/0,::/0",
        peer.server.public
    ))?;
    // A route notification in the overlay's table: the device is read again.
    let touch = |t: &Topology| -> Result<()> {
        t.router()
            .ip(&format!("route add 10.123.0.0/24 dev wg0 table {TABLE}"))?;
        t.router()
            .ip(&format!("route del 10.123.0.0/24 dev wg0 table {TABLE}"))?;
        Ok(())
    };
    let (two, live) = (spare_key(7), spare_key(8));
    t.router_wg(&format!("set wg0 peer {two} allowed-ips 10.97.0.0/24"))?;
    touch(&t)?;
    std::thread::sleep(Duration::from_secs(2));
    waits(&f, "two peers without endpoint", true)?;
    t.router_wg(&format!(
        "set wg0 peer {live} endpoint 192.0.2.77:51820 allowed-ips 10.98.0.0/24"
    ))?;
    touch(&t)?;
    waits(&f, "an endpointed peer beside the passive one", false)?;
    // A failed read while it does not wait changes nothing.
    std::fs::write(&faults, "match:read the WireGuard peers")?;
    touch(&t)?;
    std::thread::sleep(Duration::from_secs(2));
    waits(&f, "a failed read while not waiting", false)?;
    std::fs::write(&faults, "")?;
    t.router_wg(&format!(
        "set wg0 peer {live} remove peer {two} remove peer {} remove",
        peer.server.public
    ))?;
    touch(&t)?;
    waits(&f, "no peer at all", true)?;
    // A failed read of the peers: unknown, not waiting; then read again.
    std::fs::write(&faults, "match:read the WireGuard peers")?;
    touch(&t)?;
    waits(&f, "the peers unknown", false)?;
    std::fs::write(&faults, "")?;
    waits(&f, "read again", true)?;

    // The passive peer: the remote side connects, its handshake gives the
    // peer its endpoint and the overlay default appears.
    t.router_wg(&format!(
        "set wg0 listen-port 51999 peer {} allowed-ips 0.0.0.0/0,::/0",
        peer.server.public
    ))?;
    let router = t.uplink_address(Uplink::A, fam)?.context("A's address")?;
    t.inet_wg(&format!(
        "set {} peer {} endpoint {router}:51999 persistent-keepalive 1",
        peer.ifname, peer.router.public
    ))?;
    waits(&f, "the remote side connected", false)?;
    // A flow pinned to the overlay, then the peer replaced by one without
    // endpoint: withdrawn at the next read, the flow rejected, never moved.
    let flows = t.start_flows(
        Node::Router,
        [testbed::plan::server(fam, 12)],
        Duration::from_millis(50),
    )?;
    std::thread::sleep(Duration::from_secs(1));
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    t.inet_wg(&format!("set {} peer {} remove", peer.ifname, peer.router.public))?;
    t.router_wg(&format!("set wg0 peer {} remove", peer.server.public))?;
    t.router_wg(&format!(
        "set wg0 peer {} allowed-ips 0.0.0.0/0,::/0",
        peer.server.public
    ))?;
    touch(&t)?;
    waits(&f, "the replaced peer", true)?;
    std::thread::sleep(Duration::from_secs(2));
    let seen = egress.since(&mark)?;
    no_server_traffic(&seen, "the pinned flow after the replacement");
    for r in flows.into_iter().map(|f| f.stop()).collect::<Result<Vec<_>>>()? {
        assert!(
            r.observed.is_some_and(|o| tunnel_of(o.ip()).is_some()),
            "the flow ran in wg0 and was never moved: {r:?}"
        );
    }

    // A start with the peers unreadable: derived, not waiting, the overlay
    // default in place; once the peers are read, the wait withdraws it.
    f.stop()?;
    std::fs::write(&faults, "match:read the WireGuard peers")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "derived with its peers unknown", Duration::from_secs(5), |s| {
        overlay(s)["derivation"] == "derived" && overlay(s)["waiting"].is_null()
    })?;
    t.wait_for(
        "the overlay default with the peers unknown",
        Duration::from_secs(3),
        || default(&t),
    )?;
    std::fs::write(&faults, "")?;
    // The next complete read comes after the failed reads' backoff (at most
    // 30 s).
    f.wait_status(&t, "the peers read after the start", Duration::from_secs(35), |s| {
        overlay(s)["waiting"] == "waiting_for_endpoint"
    })?;
    waits(&f, "the peers read after the start", true)?;
    // Starts: the device waiting, the overlay default never installed.
    f.stop()?;
    let monitor = t.router().monitor_routing()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    waits(&f, "waiting at the start", true)?;
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        monitor.wait_first(&["1584:"], Duration::from_millis(100)).is_err(),
        "the overlay default installed at a start while waiting"
    );
    // The endpoint set on the device found waiting at the start, with no
    // other notification: the once-a-second read finds it.
    let quiet = Instant::now();
    t.router_wg(&format!(
        "set wg0 peer {} endpoint 192.0.2.78:51820",
        peer.server.public
    ))?;
    t.wait_for(
        "the overlay default after a quiet endpoint",
        Duration::from_secs(3),
        || default(&t),
    )?;
    eprintln!("the overlay default {:?} after a quiet endpoint", quiet.elapsed());
    // A run that stopped while it did not wait, the device waiting at the
    // next start: the overlay default left by the old run is removed.
    f.stop()?;
    assert!(default(&t)?, "kept by the stop");
    t.router_wg(&format!("set wg0 peer {} remove", peer.server.public))?;
    t.router_wg(&format!(
        "set wg0 peer {} allowed-ips 0.0.0.0/0,::/0",
        peer.server.public
    ))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    waits(&f, "waiting after the restart", true)?;
    // Only routes longer than /1: the wait is reported as information.
    t.router().ip(&format!("route del default dev wg0 table {TABLE}"))?;
    t.router().ip(&format!("-6 route del default dev wg0 table {TABLE}"))?;
    t.router()
        .ip(&format!("route add 10.66.0.0/24 dev wg0 table {TABLE}"))?;
    let mut shown = serde_json::Value::Null;
    f.wait_status(
        &t,
        "the information of a wait without default-stage routes",
        Duration::from_secs(40),
        |s| {
            let found = has(s, Code::OverlayWaitingForEndpoint, "wg0");
            if found {
                shown = s.clone();
            }
            found
        },
    )?;
    let entry = shown["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["code"] == Code::OverlayWaitingForEndpoint.as_str())
        .cloned()
        .unwrap_or_default();
    assert_eq!(entry["severity"], "info", "{entry}");
    Ok(())
}

/// AS-70 (FR-KS-10, FR-ROUTE-7), kill switch on: a tunnel whose routes
/// come before its endpoint (NetworkManager's order when the server's name
/// does not resolve yet). The overlay waits for its endpoint, so with
/// `bootstrap_dns` the router's DNS leaves through the window instead of
/// entering the tunnel, and the window closes at the endpoint; without it
/// the DNS is blocked, and `overlay_waiting_for_endpoint` is info.
#[test]
#[ignore = "needs root and network namespaces"]
fn as70_the_window_serves_a_tunnel_whose_routes_come_first() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let peer = t.start_wireguard_peer(1)?;
    let _dns = t.start_dns(&[("wg.vpn.test", testbed::plan::wg_endpoint(1, fam))])?;
    let config = |bootstrap: bool| {
        overlay_config(
            &[fam],
            &[],
            "overlay_kill_switch = true",
            &format!(
                "[[overlay]]\ninterface = \"wg0\"\n{}",
                if bootstrap { "bootstrap_dns = true\n" } else { "" }
            ),
        )
    };
    let mut f = t.prepare_polywan(&config(true))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let client = WgClient {
        endpoint: fam,
        fwmark: Some(transport_mark()),
        table: Some(TABLE),
        ..WgClient::default()
    };
    let routes_first = |t: &Topology| -> Result<()> {
        t.wireguard_client_without_endpoint(&peer, &client)?;
        t.wg_finish(&peer, &client)
    };
    routes_first(&t)?;
    t.wait_for("the window", Duration::from_secs(10), || Ok(window_left(&t)?.is_some()))?;
    // Shown once the transport's element is applied: with the tunnel's
    // routes late, in an nft run of its own after the window's (injected,
    // 2026-12-31: 5.2 s with runs of 5 s).
    let waits = |f: &polywan::Polywan, what: &str| {
        f.wait_status(&t, what, Duration::from_secs(20), |s| {
            overlay(s)["waiting"] == "waiting_for_endpoint"
        })
        .with_context(|| format!("overlays: {}\n{}", f.status().unwrap_or_default()["overlays"], f.log()))
    };
    waits(&f, "waiting for its endpoint")?;
    let server = testbed::plan::dns_server(fam).to_string();
    let lookup = |t: &Topology| {
        t.router()
            .output("host", ["-W", "2", "-t", "A", "wg.vpn.test", &server])
    };
    let dns = lookup(&t)?;
    assert!(
        dns.status.success(),
        "the router's DNS through the window: {}\n{}",
        polywan::output_text(&dns),
        t.router()
            .sh("ip rule; ip route show table all | grep wg0")
            .unwrap_or_default()
    );
    let after = f.latest_event()?;
    t.wg_set_endpoint(&peer, &client)?;
    f.wait_event(
        after,
        "bootstrap_window_changed",
        "closed (complete)",
        1,
        Duration::from_secs(10),
    )?;

    // Strict mode: the same order blocks the DNS; the wait is info.
    f.reload_with(&config(false))?;
    t.router().ip("link del wg0")?;
    routes_first(&t)?;
    waits(&f, "waiting for its endpoint again")?;
    // A protected state (AS-68): nothing of the router's or the downlink's
    // ordinary traffic leaves through the lines while the overlay waits.
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    t.connect_to(Node::Router, &dsts, 3, false, Duration::from_secs(2))?;
    t.connect_to(Node::Client, &dsts, 3, false, Duration::from_secs(2))?;
    let dns = lookup(&t)?;
    assert!(!dns.status.success(), "strict mode: {}", polywan::output_text(&dns));
    std::thread::sleep(Duration::from_millis(300));
    no_server_traffic(&egress.since(&mark)?, "strict mode while the overlay waits");
    let mut shown = serde_json::Value::Null;
    f.wait_status(&t, "the finding of the wait", Duration::from_secs(40), |s| {
        let found = has(s, Code::OverlayWaitingForEndpoint, "wg0");
        if found {
            shown = s.clone();
        }
        found
    })?;
    let entry = shown["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["code"] == Code::OverlayWaitingForEndpoint.as_str())
        .cloned()
        .unwrap_or_default();
    assert_eq!(entry["severity"], "info", "{entry}");
    Ok(())
}

/// AS-64 (FR-ROUTE-7), IPv4, kill switch off: two overlays, the first
/// waiting for its endpoint (its routes installed first), the second
/// usable: the router's new connections enter the second.
#[test]
#[ignore = "needs root and network namespaces"]
fn as64_the_next_overlay_takes_the_traffic_while_the_first_waits() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let (one, two) = (t.start_wireguard_peer(1)?, t.start_wireguard_peer(2)?);
    let mut f = t.prepare_polywan(&overlay_config(&[fam], &["wg0", "wg1"], "", ""))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let waiting = WgClient {
        endpoint: fam,
        fwmark: Some(transport_mark()),
        table: Some(TABLE),
        ..WgClient::default()
    };
    t.wireguard_client_without_endpoint(&one, &waiting)?;
    t.wg_finish(&one, &waiting)?;
    t.wireguard_client(
        &two,
        &WgClient {
            ifname: "wg1".into(),
            endpoint: fam,
            fwmark: Some(free_mark(transport_mark() + 1)),
            table: Some(TABLE + 1),
            keepalive: Some(1),
            ..WgClient::default()
        },
    )?;
    f.wait_status(&t, "wg0 waits, wg1 derived", Duration::from_secs(10), |s| {
        let o = |i: usize| &s["overlays"][i];
        o(0)["waiting"] == "waiting_for_endpoint" && o(1)["derivation"] == "derived" && o(1)["waiting"].is_null()
    })
    .with_context(|| {
        format!(
            "overlays: {}
{}",
            f.status().unwrap_or_default()["overlays"],
            f.log()
        )
    })?;
    // wg1's default lookup (B + 585) once its transport's element is in.
    t.wait_for("wg1's overlay default", Duration::from_secs(5), || {
        Ok(polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1585:")))
    })?;
    t.wait_wireguard_handshake("wg1", Duration::from_secs(10))?;
    let dsts = servers(fam, 1, 6, TCP_PORT);
    let r = t.connect_to(Node::Router, &dsts, 3, false, Duration::from_secs(3))?;
    assert!(
        r.iter()
            .all(|c| c.outcome == Outcome::Ok
                && c.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(2)))),
        "the router's connections into wg1: {r:?}"
    );
    Ok(())
}

/// AS-70 (FR-KS-10): the kill switch turned on by a reload
/// while the peers read before (with the kill switch off) show an
/// endpoint, the peer since replaced by one without, with no notification:
/// the window's trigger waits for a fresh read and the window opens.
#[test]
#[ignore = "needs root and network namespaces"]
fn as70_turning_the_kill_switch_on_reads_the_peers_again() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let peer = t.start_wireguard_peer(1)?;
    let config = |kill_switch: &str| {
        overlay_config(
            &[Family::V4, Family::V6],
            &[],
            kill_switch,
            "[[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = true\n",
        )
    };
    let mut f = t.prepare_polywan(&config(""))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let client = WgClient {
        endpoint: fam,
        fwmark: Some(transport_mark()),
        table: Some(TABLE),
        ..WgClient::default()
    };
    t.wireguard_client(&peer, &client)?;
    f.wait_status(&t, "derived with its endpoint", Duration::from_secs(5), |s| {
        overlay(s)["derivation"] == "derived" && overlay(s)["waiting"].is_null()
    })?;
    std::thread::sleep(Duration::from_secs(1));
    t.router_wg(&format!("set wg0 peer {} remove", peer.server.public))?;
    t.router_wg(&format!(
        "set wg0 peer {} allowed-ips 0.0.0.0/0,::/0",
        peer.server.public
    ))?;
    f.write_config(&config("overlay_kill_switch = true"))?;
    let out = f.reload_cli()?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    t.wait_for("the window", Duration::from_secs(10), || Ok(window_left(&t)?.is_some()))
        .with_context(|| f.log())?;
    Ok(())
}

/// AS-106 (FR-KS-1's boundary), the kill switch on, a WireGuard overlay:
/// a non-root user's traffic through the tunnel passes, and its outer
/// packets on the uplinks carry that user's socket (counted by `meta skuid
/// != 0` with the transport's mark), which is why no exception is tied to
/// the socket's owner. The control: a rule admitting only root's and the
/// kernel's sockets as the transport (the owner gate the design rejected)
/// drops every outer packet of that user's tunnelled UDP, root's still
/// passing.
#[test]
#[ignore = "needs root and network namespaces"]
fn as106_a_non_root_users_tunnelled_traffic_passes_the_kill_switch() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let config = overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", "");
    let mut f = t.prepare_polywan(&config)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(5))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(10))?;
    let r = t.router();
    let (mark, mask) = (transport_mark(), !polywan::mask());
    let transport = format!("oifname {{ \"wana\", \"wanb\" }} meta mark & {mask:#010x} == {mark:#010x}");
    r.sh(&format!(
        "nft -f - <<'EOF'\ntable inet as106 {{\n chain post {{ type filter hook postrouting priority 100;\n  {transport} meta skuid != 0 counter\n }}\n}}\nEOF"
    ))?;
    let dst = testbed::plan::server(fam, 1);
    let connect = |user: &str| -> Result<bool> {
        let out = r.sh(&format!(
            "setpriv --reuid={user} --regid={user} --clear-groups python3 -c \"import socket; s = socket.create_connection(('{dst}', {TCP_PORT}), timeout=3); print('connected')\" 2>&1 || true"
        ))?;
        Ok(out.contains("connected"))
    };
    let counted = || -> Result<u64> {
        let out = r.sh("nft list chain inet as106 post")?;
        Ok(out
            .split("packets ")
            .skip(1)
            .filter_map(|s| s.split_whitespace().next()?.parse::<u64>().ok())
            .sum())
    };
    assert!(connect("65534")?, "a non-root user's connection through wg0");
    assert!(counted()? > 0, "its outer packets carry a non-root socket");
    // The control: the owner gate. The tunnelled UDP of the non-root user
    // meets it, every outer packet.
    // The user's datagrams are counted before it whoever owns them, by the
    // length of their outer packet (one byte of payload: 72 bytes of UDP; a
    // keepalive has 40), so that a failure tells datagrams that left without
    // an owner from datagrams that never left.
    r.sh(&format!(
        "nft -f - <<'EOF'\nadd chain inet as106 sent {{ type filter hook postrouting priority 99; }}\nadd rule inet as106 sent {transport} udp length 72 counter\nadd rule inet as106 post {transport} meta skuid != 0 counter drop\nEOF"
    ))?;
    let dropped = || -> Result<u64> {
        let out = r.sh("nft list chain inet as106 post")?;
        Ok(out
            .lines()
            .filter(|l| l.contains(" drop"))
            .filter_map(|l| {
                l.split("packets ")
                    .nth(1)?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .sum())
    };
    let sink = testbed::plan::UDP_SINK_PORT;
    // The sender keeps its socket open until its standard input ends:
    // WireGuard sends the outer packets later, from a worker, and a packet
    // whose socket was closed meanwhile has no owner for `meta skuid`.
    let mut sender = r
        .command("setpriv")
        .args(["--reuid=65534", "--regid=65534", "--clear-groups", "python3", "-c"])
        .arg(format!(
            "import socket, sys; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); [s.sendto(b'x', ('{dst}', {sink})) for _ in range(3)]; sys.stdin.read()"
        ))
        .stdin(std::process::Stdio::piped())
        .spawn()
        .context("spawning the non-root sender")?;
    let drops = t
        .wait_for("the owner gate's drops", Duration::from_secs(3), || Ok(dropped()? >= 3))
        .with_context(|| r.sh("nft list table inet as106").unwrap_or_default());
    drop(sender.stdin.take());
    let status = sender.wait()?;
    drops?;
    assert!(status.success(), "the non-root sender: {status}");
    assert!(connect("0")?, "root's still passes");
    drop(f);
    Ok(())
}
