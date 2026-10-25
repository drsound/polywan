//! Package 9 acceptance scenarios (SPEC.md §14.3): overlays, the VPN
//! default and the kill switch at run time, with the daemon under test
//! (`POLYWAN_DAEMON_BIN`) in the router namespace. Session 9a: WireGuard
//! overlays derived from the running system, their refusals, the overlay
//! types at startup and reload, the kill switch's waiting states.
//! Tailscale's own daemon runs in package 9c's scenarios; here its rule
//! shapes are written by hand.
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use testbed::plan::{Family, Node, TCP_PORT, TCP_PORT_HTTPS, Tunnel, Uplink, tunnel_of};
use testbed::polywan::{self, HealthSpec};
use testbed::vpn::WgClient;
use testbed::{Outcome, Topology};

#[macro_use]
mod common;
use ::polywan::doc::Code;
use ::polywan::doc::testing::{expect_code, expect_code_in_log};
use common::*;

/// The overlay's table, as a wg-quick file sets it.
const TABLE: u32 = 51820;

/// Tailscale's byte of the mark.
const TAILSCALE: u32 = 0x00ff_0000;

/// The overlay's transport mark: the lowest from wg-quick's 51820 outside
/// the PolyWAN field and Tailscale's byte, the one FR-ROUTE-7's remedy
/// proposes first (`0xca6c` with the default field).
fn transport_mark() -> u32 {
    let forbidden = polywan::mask() | TAILSCALE;
    let mut v: u32 = 51820;
    while v & forbidden != 0 {
        let b = 31 - (v & forbidden).leading_zeros();
        v = ((v >> b) + 1) << b;
    }
    v
}

/// A configuration over A and B in `families` declaring the overlays
/// `overlays`, with `routing` keys and `extra` appended.
fn overlay_config(families: &[Family], overlays: &[&str], routing: &str, extra: &str) -> String {
    let mut text = String::new();
    for o in overlays {
        text += &format!("[[overlay]]\ninterface = \"{o}\"\n");
    }
    text += extra;
    polywan::config(&ab(), families, &HealthSpec::fast(), routing, &text)
}

/// The router's wg0 to WireGuard server 1 over `fam`, like a wg-quick
/// file with `Table = 51820` and `FwMark = 0xca6c`, and the administrator's
/// masquerade on wg0 so that the server routes the replies of forwarded
/// traffic (FR-ROUTE-9's documentation).
fn wg_quick(t: &Topology, fam: Family, keepalive: Option<u16>) -> Result<testbed::vpn::WgPeer> {
    let peer = t.start_wireguard_peer(1)?;
    t.wireguard_client(
        &peer,
        &WgClient {
            endpoint: fam,
            fwmark: Some(transport_mark()),
            table: Some(TABLE),
            keepalive,
            ..WgClient::default()
        },
    )?;
    t.router().nft(
        "table inet wgnat {\n  chain post {\n    type nat hook postrouting priority 100; policy accept;\n    oifname \"wg0\" masquerade\n  }\n}\n",
    )?;
    Ok(peer)
}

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
        overlay(s)["derivation"] == derivation && reason.is_none_or(|r| overlay(s)["reason"] == r)
    })
    .with_context(|| format!("status: {}\nlog:\n{}", f.status().unwrap_or_default(), f.log()))
}

/// The detail of the active `overlay_not_derived` finding.
fn not_derived_detail(f: &polywan::Polywan) -> Result<String> {
    let s = f.status()?;
    Ok(s["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|x| x["code"] == Code::OverlayNotDerived.as_str())
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned())
}

/// Whether every connection succeeded through WireGuard tunnel 1.
fn through_tunnel(r: &[testbed::traffic::ConnResult]) -> bool {
    !r.is_empty()
        && r.iter().all(|c| {
            c.outcome == Outcome::Ok && c.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(1)))
        })
}

/// Nothing to a test server left in clear on an uplink: no TCP SYN, UDP
/// datagram or ICMP echo request to the servers' prefixes.
fn no_server_traffic(all: &[(Uplink, testbed::capture::Packet)], what: &str) {
    let servers: [testbed::plan::Prefix; 2] = [
        testbed::plan::SERVERS_V4.parse().unwrap(),
        testbed::plan::SERVERS_V6.parse().unwrap(),
    ];
    let leaked: Vec<&testbed::capture::Packet> = all
        .iter()
        .map(|(_, p)| p)
        .filter(|p| servers.iter().any(|s| p.to(s)) && !p.is_plumbing())
        .collect();
    assert!(
        leaked.is_empty(),
        "{what}: {}",
        testbed::capture::listing(leaked.into_iter())
    );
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
    let start = Instant::now();
    t.router()
        .ip(&format!("{flag} route add default dev wg0 table {TABLE}"))?;
    wait_derivation(&t, &f, "derived", None, Duration::from_secs(2))?;
    t.wait_for("the overlay's rules", Duration::from_secs(2), || {
        Ok(polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1105:")))
    })?;
    let took = start.elapsed();
    assert!(
        took < Duration::from_secs(1),
        "{fam}: derived and installed in {took:?}"
    );
    Ok(())
}

/// AS-64's derivation refusals, IPv4 (the family plays no part): each with
/// FR-ROUTE-7's remedy, its finding only after half a second (PK9-D14),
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
    expect_code(&serde_json::json!({ "reasons": s["reasons"] }), Code::OverlayNotDerived);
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
            let finding = s["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|x| x["code"] == Code::OverlayNotDerived.as_str())
                .cloned()
                .unwrap_or_default();
            expect_code(&finding, Code::ForeignRuleAfterGuard);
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
        overlay(s)["derivation"] == "derived" && overlay(s)["families"]["ipv4"]["rejecting"][0] == "10.95.0.0/24"
    })?;
    assert!(
        !f.status()?["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|x| x["code"] == Code::OverlayNotDerived.as_str()),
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
        "remove the [[overlay]] block of tun0",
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
        !out.status.success() && text.contains("remove the [[overlay]] block of tun1"),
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
    assert!(!text.contains("overlay_mtu_missing"), "{text}");
    Ok(())
}

/// AS-69's waiting states (namespace part): with the kill switch on, an
/// overlay declared before it exists waits for its transport's derivation;
/// a WireGuard tunnel whose server does not answer waits for its tunnel,
/// its transport authorised; nothing leaves in clear meanwhile; once the
/// tunnel carries traffic the waiting state ends and traffic flows through
/// it (FR-KS-5).
#[test]
#[ignore = "needs root and network namespaces"]
fn as69_the_kill_switch_waits_for_the_transport_then_the_tunnel() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let config = overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", "");
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "waiting for the derivation", Duration::from_secs(5), |s| {
        overlay(s)["derivation"] == "interface_absent" && overlay(s)["kill_switch"] == "waiting_for_derivation"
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
        overlay(s)["derivation"] == "derived" && overlay(s)["kill_switch"] == "waiting_for_tunnel"
    })?;
    let dsts = servers(fam, 1, 3, TCP_PORT);
    let r = t.connect_to(Node::Client, &dsts, 3, false, Duration::from_secs(2))?;
    assert!(r.iter().all(|c| c.outcome != Outcome::Ok), "nothing passes yet: {r:?}");
    no_server_traffic(&egress.since(&mark)?, "while the tunnel is down");
    t.router_wg(&format!("set wg0 peer {} endpoint {real}", peer.server.public))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    f.wait_status(&t, "the tunnel up", Duration::from_secs(12), |s| {
        overlay(s)["kill_switch"].is_null()
    })?;
    let r = t.connect_to(Node::Client, &dsts, 3, false, Duration::from_secs(3))?;
    assert!(through_tunnel(&r), "through the tunnel under the kill switch: {r:?}");
    no_server_traffic(&egress.since(&mark)?, "the whole run");
    Ok(())
}

/// Design note 9 D2 (Codex Q2): the view keeps every route of the tables of
/// other software, so a router with a full table in another table (a VRF)
/// holds it in memory. With 100 000 routes in such a table and a WireGuard
/// overlay derived, a line's failure changes the active set within
/// FR-DISC-5's bound; under churn of 1 000 route replacements a second it
/// still does (the replacements hold the kernel's
/// routing lock, which delays everyone's operations), while the daemon
/// itself stays nearly idle; the overlay stays derived. The resident memory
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
    let cpu = |f: &polywan::Polywan| {
        proc_field(f, "stat", &|s| {
            let w: Vec<&str> = s.rsplit(')').next()?.split_whitespace().collect();
            Some(w.get(11)?.parse::<u64>().ok()? + w.get(12)?.parse::<u64>().ok()?)
        })
    };
    let provider = t.ns(Uplink::B.provider());
    // A line's failure: the time until its path leaves the active set.
    let fail = || -> Result<Duration> {
        wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(15))?;
        provider.ip("link set wan down")?;
        let took = wait_members(&t, fam, &["wana"], Duration::from_secs(5))?;
        provider.ip("link set wan up")?;
        Ok(took)
    };
    let mut f = t.start_polywan(&overlay_config(&[fam], &["wg0"], "", ""))?;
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
    let ticks = cpu(&f);
    std::thread::sleep(Duration::from_secs(4));
    let busy = cpu(&f) - ticks;
    let churned = fail();
    let _ = churning.kill();
    let _ = churning.wait();
    let churned = churned?;
    println!(
        "large foreign table: {ROUTES} routes, resident memory {before} KiB without, {loaded} KiB with ({} bytes per route); a line's failure left the active set after {baseline:?} without the table, {idle:?} with it, {churned:?} with it under churn; the daemon used {} ms of CPU in 4 s of churn",
        (loaded.saturating_sub(before) * 1024) / u64::from(ROUTES),
        busy * 10
    );
    // The State derives the overlays from the whole view in every pass, at
    // a cost proportional to the other tables' routes (which the suite's
    // debug build exaggerates): within the bound.
    assert!(
        idle < Duration::from_secs(1),
        "{idle:?} with the table, {baseline:?} without"
    );
    assert!(churned < Duration::from_secs(1), "{churned:?} under churn");
    assert!(busy * 10 < 1000, "the daemon used {} ms of CPU in 4 s", busy * 10);
    assert_eq!(overlay(&f.status()?)["derivation"], "derived");
    Ok(())
}
