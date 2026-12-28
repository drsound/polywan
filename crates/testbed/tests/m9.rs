//! Acceptance scenarios (SPEC.md §14.3): the
//! portal-login window (AS-71, AS-84) and the managers' explanations
//! (AS-98's NetworkManager cases), with the daemon under test
//! (`POLYWAN_DAEMON_BIN`) in the router namespace.
//!
//! The namespace testbed runs no message bus: the managers' view comes
//! from the test hook `POLYWAN_TEST_MANAGERS`, a control file holding the
//! JSON view that the reader would build from NetworkManager and
//! systemd-resolved; the real bus runs at the `vm`
//! level (`tests/vm.rs`). A suspend is injected with
//! `POLYWAN_TEST_SUSPEND_FILE`, the real one runs at the `vm` level too.
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

use std::process::Output;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use testbed::plan::{Family, Node, TCP_PORT_HTTPS, UDP_PORT, Uplink};
use testbed::polywan::{self, HealthSpec, Polywan, UplinkSpec};
use testbed::traffic::ConnResult;
use testbed::{Options, Topology};

#[macro_use]
mod common;
use ::polywan::doc::Code;
use common::*;

/// The portal-login table, T + 96 (§4.3).
const PORTAL_TABLE: u32 = 1096;

/// The topology without line C (its `ppp0` is not part of these cases).
fn topology() -> Topology {
    build_with(Options {
        pppoe: false,
        ..Options::default()
    })
}

/// A preferred (priority 1), B behind it (priority 2): the default stage
/// uses A alone while it is up, so a window on B is visible in where new
/// connections go.
fn a_then_b() -> Vec<UplinkSpec> {
    vec![UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B).priority(Some(2))]
}

/// The kill switch on, with a declared overlay that is absent.
const KILL_SWITCH: &str = "overlay_kill_switch = true";
const OVERLAY: &str = "[[overlay]]\ninterface = \"wg9\"\n";

fn json(out: Output) -> Result<serde_json::Value> {
    serde_json::from_slice(&polywan::succeeded(out)?.stdout).context("the answer")
}

/// A refused request: exit status 1 and the error's code in its message.
fn refused_with(out: Output, code: &str) -> Result<()> {
    refused(&out, 1, code)
}

/// Seconds from now to an RFC 3339 time.
fn from_now(text: &str) -> f64 {
    let at = ::polywan::events::parse_rfc3339(text).unwrap_or_else(|| panic!("not RFC 3339: {text}"));
    match at.duration_since(SystemTime::now()) {
        Ok(d) => d.as_secs_f64(),
        Err(e) => -e.duration().as_secs_f64(),
    }
}

/// Whether two RFC 3339 ends are the same end: the daemon converts its
/// `CLOCK_BOOTTIME` end to the wall clock at each answer, a few
/// milliseconds apart.
fn same_end(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    let at = |v: &serde_json::Value| from_now(v.as_str().unwrap_or_default());
    (at(a) - at(b)).abs() < 0.5
}

/// The portal-login table's route of `fam` (empty without one).
fn portal_route(t: &Topology, fam: Family) -> Result<String> {
    path_route(t, fam, PORTAL_TABLE)
}

fn wait_route(t: &Topology, fam: Family, dev: Option<&str>, timeout: Duration) -> Result<Duration> {
    t.wait_for(&format!("{fam} portal route through {dev:?}"), timeout, || {
        let r = portal_route(t, fam)?;
        Ok(match dev {
            Some(d) => r.contains(&format!("dev {d}")),
            None => r.is_empty(),
        })
    })
}

/// The `portal_login_*` events after `after`, as `(type, reason)`.
fn portal_events(f: &Polywan, after: u64) -> Result<Vec<(String, String)>> {
    Ok(f.events_json(after)?
        .into_iter()
        .filter(|e| e["type"].as_str().is_some_and(|k| k.starts_with("portal_login_")))
        .map(|e| {
            (
                e["type"].as_str().unwrap_or_default().to_owned(),
                e["reason"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect())
}

fn wait_ended(f: &Polywan, after: u64, reason: &str, timeout: Duration) -> Result<Duration> {
    f.wait_event(after, "portal_login_ended", &format!(" ({reason})"), 1, timeout)
}

/// Where `count` new TCP connections from `node` leave, by uplink.
fn egress(t: &Topology, node: Node, fam: Family, count: usize) -> Result<Vec<Option<Uplink>>> {
    let results = t.connect_many(node, fam, 4, count, false)?;
    Ok(results.iter().map(ConnResult::uplink).collect())
}

fn all_through(t: &Topology, node: Node, fam: Family, uplink: Option<Uplink>, what: &str) -> Result<()> {
    let e = egress(t, node, fam, 8)?;
    assert!(
        e.iter().all(|u| *u == uplink),
        "{what}: {e:?}, all expected through {uplink:?}"
    );
    Ok(())
}

/// Connections from the LAN client to `port` on the test servers (TCP
/// 443, or UDP 7001), by uplink.
fn egress_port(t: &Topology, fam: Family, port: u16, count: usize) -> Result<Vec<Option<Uplink>>> {
    let dsts = servers(fam, 1, 4, port);
    let results = t.connect_to(Node::Client, &dsts, count, port == UDP_PORT, Duration::from_secs(2))?;
    Ok(results.iter().map(ConnResult::uplink).collect())
}

/// AS-84 (FR-PORTAL-1, FR-PORTAL-2, FR-PORTAL-3): every refusal before any
/// change, with its code; a window opened with the default length and the
/// families it routes; another uplink refused while it lasts; an
/// extension that is shorter keeps the end, a longer one moves it; ended by
/// `--end` (again: nothing to end), by its end, by a drain and by a reload
/// that removes its uplink; the probes passing meanwhile end nothing; a
/// clean stop with each `on_shutdown` ends it and removes its route.
#[test]
#[ignore = "needs root and network namespaces"]
fn as84_portal_login_window_lifecycle() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let config = polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", "");
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;

    // Refusals, before any change.
    let cursor = f.latest_event()?;
    refused_with(f.portal_login("z", &[])?, "not_found")?;
    refused_with(f.portal_login("a", &["--for", "5s"])?, "invalid_duration")?;
    refused_with(f.portal_login("a", &["--for", "31m"])?, "invalid_duration")?;
    polywan::succeeded(f.drain("b", true, false)?)?;
    refused_with(f.portal_login("b", &[])?, "uplink_drained")?;
    polywan::succeeded(f.drain("b", false, false)?)?;
    assert!(portal_events(&f, cursor)?.is_empty(), "refused: no window");
    assert_eq!(portal_route(&t, fam)?, "", "refused: no route");

    // Opened with the default length.
    let cursor = f.latest_event()?;
    let a = json(f.portal_login("a", &[])?)?;
    assert_eq!(a["result"], "applied", "{a}");
    let left = from_now(a["end"].as_str().unwrap_or_default());
    assert!((295.0..=301.0).contains(&left), "5 minutes by default: {left} s ({a})");
    assert_eq!(a["routed"], serde_json::json!(["ipv4"]), "{a}");
    assert_eq!(a["suspended"], serde_json::json!([]), "{a}");
    assert!(a.get("direct_traffic_allowed").is_none(), "no kill switch: {a}");
    assert!(
        portal_route(&t, fam)?.contains("dev wana"),
        "the route is applied before the answer"
    );
    let s = f.status()?;
    assert_eq!(s["portal_login"]["uplink"], "a", "{}", s["portal_login"]);
    assert!(same_end(&s["portal_login"]["end"], &a["end"]), "{}", s["portal_login"]);
    assert_eq!(
        portal_events(&f, cursor)?,
        [("portal_login_started".to_owned(), "started".to_owned())]
    );

    // One window at a time.
    refused(&f.portal_login("b", &[])?, 1, "is open on a")?;

    // A shorter extension keeps the end, a longer one moves it.
    let cursor = f.latest_event()?;
    let shorter = json(f.portal_login("a", &["--for", "1m"])?)?;
    assert!(same_end(&shorter["end"], &a["end"]), "never shortened: {shorter} {a}");
    let longer = json(f.portal_login("a", &["--for", "10m"])?)?;
    let left = from_now(longer["end"].as_str().unwrap_or_default());
    assert!((595.0..=601.0).contains(&left), "{left} s");
    let started: Vec<serde_json::Value> = f
        .events_json(cursor)?
        .into_iter()
        .filter(|e| e["type"] == "portal_login_started")
        .collect();
    assert_eq!(started.len(), 2, "{started:?}");
    assert!(
        started
            .iter()
            .all(|e| e["reason"] == "extended" && e.get("previous_end").is_some())
    );
    assert!(same_end(&started[1]["end"], &longer["end"]));

    // The probes passing meanwhile end nothing (FR-PORTAL-2).
    std::thread::sleep(Duration::from_secs(3));
    assert!(f.status()?["portal_login"].is_object(), "still open");

    // Ended by --end; again, nothing to end.
    let cursor = f.latest_event()?;
    let end = json(f.portal_login("a", &["--end"])?)?;
    assert_eq!(end["ended"], true, "{end}");
    wait_route(&t, fam, None, Duration::from_secs(1))?;
    assert!(f.status()?["portal_login"].is_null());
    wait_ended(&f, cursor, "ended", Duration::from_secs(1))?;
    let again = json(f.portal_login("a", &["--end"])?)?;
    assert_eq!(again["ended"], false, "{again}");

    // Ended by its end.
    let cursor = f.latest_event()?;
    let opened = Instant::now();
    json(f.portal_login("b", &["--for", "10s"])?)?;
    wait_route(&t, fam, Some("wanb"), Duration::from_secs(1))?;
    wait_ended(&f, cursor, "expired", Duration::from_secs(12))?;
    let took = opened.elapsed();
    assert!(took >= Duration::from_secs(10), "not before its end: {took:?}");
    wait_route(&t, fam, None, Duration::from_secs(1))?;

    // Ended by a drain.
    let cursor = f.latest_event()?;
    json(f.portal_login("a", &[])?)?;
    polywan::succeeded(f.drain("a", true, false)?)?;
    wait_ended(&f, cursor, "drained", Duration::from_secs(1))?;
    wait_route(&t, fam, None, Duration::from_secs(1))?;
    polywan::succeeded(f.drain("a", false, false)?)?;

    // Ended by a reload that removes its uplink.
    let cursor = f.latest_event()?;
    json(f.portal_login("b", &[])?)?;
    f.reload_with(&polywan::config(
        &[UplinkSpec::new(Uplink::A)],
        &[fam],
        &HealthSpec::fast(),
        "",
        "",
    ))?;
    wait_ended(&f, cursor, "config", Duration::from_secs(1))?;
    wait_route(&t, fam, None, Duration::from_secs(1))?;
    f.reload_with(&config)?;

    // A clean stop with each `on_shutdown`.
    for on_shutdown in ["keep", "cleanup"] {
        f.reload_with(&polywan::config(
            &ab(),
            &[fam],
            &HealthSpec::fast(),
            &format!("on_shutdown = \"{on_shutdown}\""),
            "",
        ))?;
        json(f.portal_login("a", &[])?)?;
        f.stop()?;
        let log = f.log();
        assert!(
            log.lines()
                .any(|l| l.contains("portal-login window ended") && l.contains("stopped")),
            "{on_shutdown}: the window ended with the stop\n{log}"
        );
        assert_eq!(portal_route(&t, fam)?, "", "{on_shutdown}: no route left");
        f.start(&t)?;
        f.wait_installed(&t)?;
        assert!(f.status()?["portal_login"].is_null());
    }
    f.stop()?;
    Ok(())
}

/// AS-84's families (FR-PORTAL-1): a window opened while A's IPv6 path is
/// not ready routes IPv4 and suspends IPv6 with the path's reason, until
/// the path is ready; a window opened during a loss of carrier opens
/// suspended; a 2 s loss of carrier during the window suspends both
/// families and the window goes on, routed again once A is ready.
#[test]
#[ignore = "needs root and network namespaces"]
fn as84_families_suspended_while_not_ready() -> Result<()> {
    let t = topology();
    let config = polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", "");
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;

    // A's IPv6 path not ready at the start of the window.
    t.router().run("sysctl", ["-qw", "net.ipv6.conf.wana.disable_ipv6=1"])?;
    f.wait_path_where(&t, "a", Family::V6, "not ready", Duration::from_secs(3), |p| {
        p["ready"] == false
    })?;
    let cursor = f.latest_event()?;
    let a = json(f.portal_login("a", &[])?)?;
    assert_eq!(a["routed"], serde_json::json!(["ipv4"]), "{a}");
    assert_eq!(a["suspended"][0]["family"], "ipv6", "{a}");
    assert!(
        a["suspended"][0]["reason"].as_str().is_some_and(|r| !r.is_empty()),
        "{a}"
    );
    assert!(portal_route(&t, Family::V4)?.contains("dev wana"));
    assert_eq!(portal_route(&t, Family::V6)?, "");
    t.router().run("sysctl", ["-qw", "net.ipv6.conf.wana.disable_ipv6=0"])?;
    wait_route(&t, Family::V6, Some("wana"), Duration::from_secs(20))?;
    f.wait_status(&t, "both families routed", Duration::from_secs(2), |s| {
        s["portal_login"]["routed"] == serde_json::json!(["ipv4", "ipv6"])
    })?;

    // A 2 s loss of carrier: both suspended, the window goes on.
    t.carrier_down(Uplink::A)?;
    for fam in Family::ALL {
        wait_route(&t, fam, None, Duration::from_secs(1))?;
    }
    f.wait_status(&t, "both families suspended", Duration::from_secs(1), |s| {
        s["portal_login"]["suspended"].as_array().is_some_and(|v| v.len() == 2)
    })?;
    std::thread::sleep(Duration::from_secs(2));
    t.carrier_up(Uplink::A)?;
    for fam in Family::ALL {
        wait_route(&t, fam, Some("wana"), Duration::from_secs(20))?;
    }
    assert!(
        !portal_events(&f, cursor)?
            .iter()
            .any(|(k, _)| k == "portal_login_ended"),
        "a loss of carrier ends no window"
    );

    // Opened while A has no carrier: every family suspended.
    json(f.portal_login("a", &["--end"])?)?;
    t.carrier_down(Uplink::A)?;
    f.wait_path_where(&t, "a", Family::V4, "not ready", Duration::from_secs(2), |p| {
        p["ready"] == false
    })?;
    let a = json(f.portal_login("a", &[])?)?;
    assert_eq!(a["routed"], serde_json::json!([]), "{a}");
    assert_eq!(a["suspended"].as_array().map(Vec::len), Some(2), "{a}");
    t.carrier_up(Uplink::A)?;
    for fam in Family::ALL {
        wait_route(&t, fam, Some("wana"), Duration::from_secs(20))?;
    }
    Ok(())
}

/// The window's authorisation in PolyWAN's table: the `portal_ID` set's
/// elements, as `nft list set` prints them.
fn portal_elements(t: &Topology, id: u8) -> Result<String> {
    let out = t
        .router()
        .output("nft", ["list", "set", "inet", "polywan", &format!("portal_{id}")])?;
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text
        .lines()
        .filter(|l| l.contains("elements") || l.contains("expires"))
        .collect::<Vec<_>>()
        .join("\n"))
}

/// AS-84 with the kill switch on (FR-KS-4, FR-PORTAL-1): the answer says
/// that direct traffic through the line is allowed, once the table holding
/// the window's element is installed; a reload turning the kill switch
/// off removes the element and keeps the window, one turning it on adds
/// it again for the remaining time; an injected suspend past the window's
/// end ends it at once on `CLOCK_BOOTTIME`; `kill -9` during a window,
/// then a restart: no window, route or authorisation left. With the kill
/// switch on in external mode, a window is refused.
#[test]
#[ignore = "needs root and network namespaces"]
fn as84_kill_switch_reloads_suspend_and_crash() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    // Both families: the kill switch with a family the lines offer but
    // the configuration leaves out would be refused at the reload.
    let on = polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), KILL_SWITCH, OVERLAY);
    let off = polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", OVERLAY);
    let mut f = t.prepare_polywan(&on)?;
    let suspend = t.dir().join("suspend");
    std::fs::write(&suspend, "0")?;
    f.set_env("POLYWAN_TEST_SUSPEND_FILE", &suspend.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;

    let a = json(f.portal_login("a", &["--for", "20m"])?)?;
    assert_eq!(a["direct_traffic_allowed"], true, "{a}");
    let elements = portal_elements(&t, 1)?;
    assert!(elements.contains("expires"), "the authorisation: {elements}");
    let s = f.status()?;
    assert_eq!(s["kill_switch"]["portal_login"]["uplink"], "a", "{}", s["kill_switch"]);
    assert_eq!(
        s["portal_login"]["direct_traffic"],
        "direct traffic through this line allowed for the portal-login window"
    );

    // The kill switch turned off, then on again.
    f.reload_with(&off)?;
    let s = f.status()?;
    assert_eq!(s["portal_login"]["uplink"], "a", "kept by the reload");
    assert!(
        s["portal_login"].get("direct_traffic").is_none(),
        "{}",
        s["portal_login"]
    );
    f.reload_with(&on)?;
    let elements = portal_elements(&t, 1)?;
    assert!(elements.contains("expires"), "added again: {elements}");
    let expires = elements
        .split("expires ")
        .nth(1)
        .and_then(|e| e.split('m').next())
        .and_then(|m| m.trim().parse::<u64>().ok())
        .context("the element's expiry in minutes")?;
    assert!(expires < 20, "the remaining time: {elements}");

    // An injected suspend past the window's end.
    let cursor = f.latest_event()?;
    json(f.portal_login("a", &["--end"])?)?;
    json(f.portal_login("a", &["--for", "30s"])?)?;
    std::fs::write(&suspend, "40000")?;
    wait_ended(&f, cursor, "expired", Duration::from_secs(3))?;
    t.wait_for("the authorisation removed", Duration::from_secs(2), || {
        Ok(!portal_elements(&t, 1)?.contains("expires"))
    })?;
    wait_route(&t, fam, None, Duration::from_secs(1))?;

    // kill -9 during a window, then a restart.
    json(f.portal_login("b", &[])?)?;
    f.kill()?;
    assert!(
        portal_route(&t, fam)?.contains("dev wanb"),
        "the route stays after a crash"
    );
    f.start(&t)?;
    f.wait_installed(&t)?;
    assert_eq!(portal_route(&t, fam)?, "", "removed at the start");
    assert!(!portal_elements(&t, 2)?.contains("expires"), "no authorisation left");
    assert!(f.status()?["portal_login"].is_null());
    f.stop()?;

    // External firewall mode with the kill switch on.
    polywan::succeeded(f.cli_config(&["cleanup"])?)?;
    let external = polywan::config(
        &ab(),
        &Family::ALL,
        &HealthSpec::fast(),
        KILL_SWITCH,
        &format!("{OVERLAY}[firewall]\nmode = \"external\"\n"),
    );
    let g = t.start_polywan(&external)?;
    g.wait_status(&t, "running", Duration::from_secs(10), |_| true)?;
    refused_with(g.portal_login("a", &[])?, "kill_switch_external")?;
    Ok(())
}

/// AS-71 (§9's window, routing; INV-4): with a window on B, the unclaimed
/// new connections of the LAN and of the router go through B, also while
/// B is `down` but ready (health ignored); a policy whose selection has a
/// member (A) is unaffected; a falling-through policy whose selection is
/// empty goes through B.
#[test]
#[ignore = "needs root and network namespaces"]
fn as71_the_window_routes_unclaimed_connections() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    // The test servers answer on TCP 7000 (unclaimed), TCP 443 and UDP
    // 7001.
    let (pinned, falls) = (TCP_PORT_HTTPS, UDP_PORT);
    let policies = format!(
        "[[policy]]\nname = \"pin-a\"\nprotocol = \"tcp\"\ndestination_port = {pinned}\nuplink = \"a\"\n\
         [[strategy]]\nname = \"only-a\"\ntiers = [[\"a\"]]\n\
         [[policy]]\nname = \"falls\"\nprotocol = \"udp\"\ndestination_port = {falls}\nstrategy = \"only-a\"\n"
    );
    let f = t.start_polywan(&polywan::config(
        &a_then_b(),
        &[fam],
        &HealthSpec::fast(),
        "",
        &policies,
    ))?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    all_through(&t, Node::Client, fam, Some(Uplink::A), "before the window")?;

    json(f.portal_login("b", &[])?)?;
    all_through(
        &t,
        Node::Client,
        fam,
        Some(Uplink::B),
        "the LAN's unclaimed connections",
    )?;
    all_through(
        &t,
        Node::Router,
        fam,
        Some(Uplink::B),
        "the router's unclaimed connections",
    )?;
    let e = egress_port(&t, fam, pinned, 6)?;
    assert!(
        e.iter().all(|u| *u == Some(Uplink::A)),
        "the policy with a member: {e:?}"
    );

    // B down by its probes, still ready: the window ignores health.
    t.provider_rules(Uplink::B, &[format!("{} type echo-request drop", icmp(fam))])?;
    f.wait_path_where(&t, "b", fam, "down", Duration::from_secs(10), |p| {
        p["state"] == "down" && p["ready"] == true
    })?;
    all_through(&t, Node::Client, fam, Some(Uplink::B), "B down, ready")?;

    // A down too: `falls` has no member left and falls through to B.
    t.provider_rules(Uplink::A, &[format!("{} type echo-request drop", icmp(fam))])?;
    f.wait_path_where(&t, "a", fam, "down", Duration::from_secs(10), |p| p["state"] == "down")?;
    let e = egress_port(&t, fam, falls, 6)?;
    assert!(
        e.iter().all(|u| *u == Some(Uplink::B)),
        "the falling-through policy: {e:?}"
    );
    Ok(())
}

/// The UDP entry from the LAN client's source port `port`.
fn from_port(
    entries: &[::polywan::netlink::conntrack::Entry],
    port: u16,
) -> Option<&::polywan::netlink::conntrack::Entry> {
    use ::polywan::netlink::conntrack::{IPPROTO_UDP, Ports};
    entries.iter().find(|e| {
        e.original.protocol == IPPROTO_UDP && matches!(e.original.ports, Ports::Ports { src, .. } if src == port)
    })
}

/// Whether an entry carries W, a portal-login window's authorisation.
fn has_w(e: &::polywan::netlink::conntrack::Entry) -> bool {
    e.labels.is_some_and(|l| l.has(::polywan::netlink::conntrack::BIT_W))
}

/// AS-71 with the kill switch on (FR-KS-4): with a window on B, unclaimed
/// connections through B are authorised; a falling-through policy whose
/// empty selection does not hold B is routed to B and blocked, one whose
/// selection holds B is allowed. The window's authorisations end with it:
/// a TCP flow opened during the window is reset after its end, a
/// fixed-port UDP flow's entry is deleted, later connections are blocked,
/// while a single-line UDP policy's flow through B keeps its entry across
/// the end and a restart; a window reopened at once keeps what it
/// authorises; the daemon killed during a window, the kernel's element
/// ends the authorisations at the deadline, an open TCP flow's included.
#[test]
#[ignore = "needs root and network namespaces"]
fn as71_the_window_under_the_kill_switch() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let (outside, member) = (TCP_PORT_HTTPS, UDP_PORT);
    let policies = format!(
        "{OVERLAY}\
         [[strategy]]\nname = \"only-a\"\ntiers = [[\"a\"]]\n\
         [[policy]]\nname = \"outside\"\nprotocol = \"tcp\"\ndestination_port = {outside}\nstrategy = \"only-a\"\n\
         [[strategy]]\nname = \"a-b\"\ntiers = [[\"a\"], [\"b\"]]\n\
         [[policy]]\nname = \"member\"\nprotocol = \"udp\"\ndestination_port = {member}\nstrategy = \"a-b\"\n\
         [[policy]]\nname = \"via-b\"\nprotocol = \"udp\"\ndestination = \"{}/32\"\nuplink = \"b\"\n",
        testbed::plan::server(fam, 2)
    );
    let config = polywan::config(&a_then_b(), &[fam], &HealthSpec::fast(), KILL_SWITCH, &policies);
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    all_through(
        &t,
        Node::Client,
        fam,
        None,
        "the kill switch blocks unclaimed connections",
    )?;

    json(f.portal_login("b", &[])?)?;
    all_through(&t, Node::Client, fam, Some(Uplink::B), "authorised during the window")?;
    // A and B down by their probes, both ready: both selections empty.
    for u in [Uplink::A, Uplink::B] {
        t.provider_rules(u, &[format!("{} type echo-request drop", icmp(fam))])?;
    }
    for u in ["a", "b"] {
        f.wait_path_where(&t, u, fam, "down", Duration::from_secs(10), |p| p["state"] == "down")?;
    }
    let e = egress_port(&t, fam, outside, 4)?;
    assert!(
        e.iter().all(Option::is_none),
        "B is not the policy's member: blocked: {e:?}"
    );
    let e = egress_port(&t, fam, member, 4)?;
    assert!(e.iter().all(|u| *u == Some(Uplink::B)), "B is a member: {e:?}");
    for u in [Uplink::A, Uplink::B] {
        t.provider_rules(u, &[])?;
    }
    for u in ["a", "b"] {
        f.wait_path_where(&t, u, fam, "up", Duration::from_secs(15), |p| p["state"] == "up")?;
    }

    // The window's authorisations end with it (FR-KS-4).
    let (window_port, policy_port, reopened_port) = (41000, 41100, 41200);
    let tick = Duration::from_millis(100);
    json(f.portal_login("b", &[])?)?;
    let flow = t.start_flow(Node::Client, testbed::plan::server(fam, 1), tick)?;
    let _window_udp = t.udp_flows(
        Node::Client,
        None,
        testbed::plan::server(fam, 1),
        window_port..window_port + 1,
        900,
        tick,
    )?;
    let _policy_udp = t.udp_flows(
        Node::Client,
        None,
        testbed::plan::server(fam, 2),
        policy_port..policy_port + 1,
        900,
        tick,
    )?;
    t.wait_for(
        "the window's and the policy's UDP entries",
        Duration::from_secs(5),
        || {
            let e = conntrack(&t)?;
            Ok(from_port(&e, window_port).is_some_and(has_w)
                && from_port(&e, policy_port)
                    .is_some_and(|x| !has_w(x) && x.labels.is_some_and(|l| l.members().next().is_some())))
        },
    )?;
    let policy_id = from_port(&conntrack(&t)?, policy_port)
        .context("the policy's entry")?
        .id;
    json(f.portal_login("b", &["--end"])?)?;
    t.wait_for("the window's UDP entry deleted", Duration::from_secs(10), || {
        Ok(!from_port(&conntrack(&t)?, window_port).is_some_and(has_w))
    })?;
    all_through(&t, Node::Client, fam, None, "after the window")?;
    let report = flow
        .wait_reset(Duration::from_secs(2))
        .context("the flow after the window")?;
    assert_eq!(report.uplink(), Some(Uplink::B), "{report:?}");
    let kept = |what: &str| -> Result<()> {
        let e = conntrack(&t)?;
        let id = from_port(&e, policy_port)
            .with_context(|| format!("the policy's entry {what}"))?
            .id;
        assert_eq!(id, policy_id, "the policy's entry kept {what}");
        Ok(())
    };
    kept("after the window's end")?;
    f.stop()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    std::thread::sleep(Duration::from_secs(2));
    kept("after a restart")?;

    // A window ended and reopened at once keeps what it authorises.
    json(f.portal_login("b", &[])?)?;
    let _reopened_udp = t.udp_flows(
        Node::Client,
        None,
        testbed::plan::server(fam, 1),
        reopened_port..reopened_port + 1,
        900,
        tick,
    )?;
    t.wait_for("the window's UDP entry", Duration::from_secs(5), || {
        Ok(from_port(&conntrack(&t)?, reopened_port).is_some_and(has_w))
    })?;
    json(f.portal_login("b", &["--end"])?)?;
    json(f.portal_login("b", &[])?)?;
    std::thread::sleep(Duration::from_secs(1));
    let id = from_port(&conntrack(&t)?, reopened_port)
        .filter(|e| has_w(e))
        .context("authorised again")?
        .id;
    std::thread::sleep(Duration::from_secs(3));
    let again = from_port(&conntrack(&t)?, reopened_port)
        .filter(|e| has_w(e))
        .map(|e| e.id);
    assert_eq!(again, Some(id), "kept by the reopened window");
    json(f.portal_login("b", &["--end"])?)?;

    // The daemon killed during a window: the element ends the
    // authorisations at its deadline, an open TCP flow's included.
    json(f.portal_login("b", &["--for", "15s"])?)?;
    let opened = Instant::now();
    let flow = t.start_flow(Node::Client, testbed::plan::server(fam, 1), tick)?;
    f.kill()?;
    all_through(
        &t,
        Node::Client,
        fam,
        Some(Uplink::B),
        "after the kill, before the deadline",
    )?;
    std::thread::sleep((opened + Duration::from_secs(16)).saturating_duration_since(Instant::now()));
    all_through(&t, Node::Client, fam, None, "after the deadline")?;
    let report = flow.stop()?;
    assert!(report.error.is_some(), "reset after the deadline: {report:?}");
    Ok(())
}

/// The managers' view of the test hook.
fn managers(t: &Topology, f: &mut Polywan) -> Result<std::path::PathBuf> {
    let path = t.dir().join("managers.json");
    std::fs::write(&path, "{}")?;
    f.set_env("POLYWAN_TEST_MANAGERS", &path.display().to_string());
    Ok(path)
}

fn nm_devices(devices: serde_json::Value) -> String {
    serde_json::json!({"network_manager": {"devices": devices}}).to_string()
}

/// AS-98 (FR-PORTAL-3): NetworkManager reporting `portal` for A's device
/// shows `portal_detected` with the login remedy, opens no window, and
/// clears when the device's connectivity changes; `limited` (what the kill
/// switch makes of NetworkManager's check) shows nothing.
#[test]
#[ignore = "needs root and network namespaces"]
fn as98_portal_detected_from_network_manager() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", ""))?;
    let view = managers(&t, &mut f)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let shown = |s: &serde_json::Value| finding(s, Code::PortalDetected).is_some_and(|x| x["object"]["name"] == "a");
    std::fs::write(&view, nm_devices(serde_json::json!({"wana": {"ip4": "portal"}})))?;
    f.wait_status(&t, "portal_detected for a", Duration::from_secs(2), shown)?;
    let s = f.status()?;
    let detail = finding(&s, Code::PortalDetected)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(detail.starts_with("Run polywan portal-login a, then open"), "{detail}");
    assert!(s["portal_login"].is_null(), "PolyWAN opens no window by itself");
    std::fs::write(&view, nm_devices(serde_json::json!({"wana": {"ip4": "limited"}})))?;
    f.wait_status(&t, "cleared", Duration::from_secs(2), |s| !shown(s))?;
    std::fs::write(&view, nm_devices(serde_json::json!({"wana": {"ip6": "portal"}})))?;
    f.wait_status(&t, "IPv6's portal", Duration::from_secs(2), shown)?;
    std::fs::write(
        &view,
        nm_devices(serde_json::json!({"wana": {"ip4": "full", "ip6": "full"}})),
    )?;
    f.wait_status(&t, "cleared by full", Duration::from_secs(2), |s| !shown(s))?;
    Ok(())
}

/// AS-98 (FR-PROBE-6): the network that drops ICMP echo but completes TCP
/// handshakes, behind a captive portal that NetworkManager reports: no
/// `ping_unanswered` while the portal is reported; once NetworkManager
/// reports full connectivity, the finding appears at the next batch.
#[test]
#[ignore = "needs root and network namespaces"]
fn as98_ping_unanswered_behind_a_reported_portal() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", ""))?;
    let view = managers(&t, &mut f)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_path_where(&t, "a", fam, "up", Duration::from_secs(20), |p| p["state"] == "up")?;
    std::fs::write(&view, nm_devices(serde_json::json!({"wana": {"ip4": "portal"}})))?;
    t.provider_rules(Uplink::A, &[format!("{} type echo-request drop", icmp(fam))])?;
    f.wait_path_where(&t, "a", fam, "down", Duration::from_secs(10), |p| p["state"] == "down")?;
    let unanswered = |s: &serde_json::Value| finding(s, Code::PingUnanswered).is_some();
    // The first batch comes 30 s after the `down`.
    std::thread::sleep(Duration::from_secs(33));
    let s = f.status()?;
    assert!(
        !unanswered(&s),
        "a reported portal explains it: {}",
        s["findings"]["entries"]
    );
    assert!(finding(&s, Code::PortalDetected).is_some());
    std::fs::write(&view, nm_devices(serde_json::json!({"wana": {"ip4": "full"}})))?;
    f.wait_status(
        &t,
        "ping_unanswered once no portal is reported",
        Duration::from_secs(2),
        unanswered,
    )?;
    t.provider_rules(Uplink::A, &[])?;
    Ok(())
}

/// AS-98 (FR-COEX-5): a router whose uplink A received a provider resolver
/// that is not on A's network shows `provider_resolver_unpinned` naming
/// it, remedy first; the remedy's local policy clears it; a server on A's
/// own network, and one no source attributes to one uplink, raise
/// nothing; systemd-resolved's per-link servers count by the device's
/// index.
#[test]
#[ignore = "needs root and network namespaces"]
fn as98_a_provider_resolver_off_the_line() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let config = polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", "");
    let mut f = t.prepare_polywan(&config)?;
    let view = managers(&t, &mut f)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let on_link = gateway(&t, fam, Uplink::A)?;
    let off = "203.0.113.53";
    std::fs::write(
        &view,
        nm_devices(serde_json::json!({"wana": {"servers": [off, on_link]}, "unknown0": {"servers": ["198.18.0.1"]}})),
    )?;
    let shown =
        |s: &serde_json::Value| finding(s, Code::ProviderResolverUnpinned).is_some_and(|x| x["object"]["name"] == "a");
    f.wait_status(&t, "provider_resolver_unpinned for a", Duration::from_secs(2), shown)?;
    let s = f.status()?;
    let x = finding(&s, Code::ProviderResolverUnpinned).context("found")?;
    let detail = x["detail"].as_str().unwrap_or_default();
    assert!(
        detail.starts_with(&format!(
            "If a DNS forwarder on this router (dnsmasq, unbound) uses {off}, keep its queries on a with a local policy"
        )),
        "{detail}"
    );
    assert!(!detail.contains(&on_link), "the on-link server is not named: {detail}");
    let unpinned: Vec<&serde_json::Value> = s["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|x| x["code"] == Code::ProviderResolverUnpinned.as_str())
        .collect();
    assert_eq!(unpinned.len(), 1, "nothing for an unattributed server: {unpinned:?}");

    // The remedy's policy (for root's connections: a unit's group is not
    // used here).
    let remedy = format!(
        "[[policy]]\nname = \"dns-a\"\nscope = \"local\"\nuser = \"root\"\ndestination = \"{off}/32\"\nuplink = \"a\"\nfallback = \"block\"\n"
    );
    f.reload_with(&polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", &remedy))?;
    f.wait_status(&t, "cleared by the policy", Duration::from_secs(2), |s| !shown(s))?;

    // systemd-resolved's servers, by B's device index.
    let index = t.ifindex("wanb").context("wanb's index")?;
    std::fs::write(
        &view,
        serde_json::json!({"resolved": {index.to_string(): ["192.0.2.153"]}}).to_string(),
    )?;
    f.wait_status(&t, "resolved's server on b", Duration::from_secs(2), |s| {
        finding(s, Code::ProviderResolverUnpinned).is_some_and(|x| x["object"]["name"] == "b")
    })?;
    Ok(())
}

/// AS-98 (FR-CFG-18): the configuration file edited without a reload:
/// valid, `config_not_reloaded` once it has differed for 60 s (at a full
/// reconciliation, every 10 s here), never before; invalid,
/// `config_file_invalid` naming the line; removed, `config_file_invalid`
/// with the restore remedy; the running version restored, both cleared.
#[test]
#[ignore = "needs root and network namespaces"]
fn as98_the_configuration_file_changed_but_not_applied() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let config = polywan::config(&ab(), &[fam], &HealthSpec::fast(), "reconcile_interval = \"10s\"", "");
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    let running = std::fs::read_to_string(&f.config)?;
    let has = |code: Code| move |s: &serde_json::Value| finding(s, code).is_some();
    // Before the write: the daemon can see the edit as soon as it is made.
    let edited = Instant::now();
    std::fs::write(&f.config, format!("{running}# edited\n"))?;
    f.wait_status(
        &t,
        Code::ConfigNotReloaded.as_str(),
        Duration::from_secs(80),
        has(Code::ConfigNotReloaded),
    )?;
    let took = edited.elapsed();
    assert!(took >= Duration::from_secs(60), "not before 60 s: {took:?}");
    let detail = finding(&f.status()?, Code::ConfigNotReloaded)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(
        detail.starts_with("Check the edited configuration with polywan check-config"),
        "{detail}"
    );
    std::fs::write(&f.config, format!("{running}[routing]\nprioriy = 1\n"))?;
    f.wait_status(
        &t,
        Code::ConfigFileInvalid.as_str(),
        Duration::from_secs(15),
        has(Code::ConfigFileInvalid),
    )?;
    let s = f.status()?;
    assert!(finding(&s, Code::ConfigNotReloaded).is_none(), "one or the other");
    let detail = finding(&s, Code::ConfigFileInvalid)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(detail.starts_with("Fix ") && detail.contains("line "), "{detail}");
    std::fs::remove_file(&f.config)?;
    f.wait_status(
        &t,
        "config_file_invalid for a missing file",
        Duration::from_secs(15),
        |s| {
            finding(s, Code::ConfigFileInvalid)
                .and_then(|x| x["detail"].as_str())
                .is_some_and(|d| d.starts_with("Restore "))
        },
    )?;
    std::fs::write(&f.config, &running)?;
    f.wait_status(&t, "both cleared", Duration::from_secs(15), |s| {
        finding(s, Code::ConfigFileInvalid).is_none() && finding(s, Code::ConfigNotReloaded).is_none()
    })?;
    Ok(())
}

/// AS-98 (FR-CFG-14): no uplink with a priority, without and with an
/// overlay: `no_default_lines` in the status and in `check-config`, and
/// the connections no policy claims are refused.
#[test]
#[ignore = "needs root and network namespaces"]
fn as98_no_line_with_a_priority() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let lines = [
        UplinkSpec::new(Uplink::A).priority(None),
        UplinkSpec::new(Uplink::B).priority(None),
    ];
    for extra in ["", OVERLAY] {
        let mut f = t.start_polywan(&polywan::config(&lines, &[fam], &HealthSpec::fast(), "", extra))?;
        f.wait_installed(&t)?;
        assert!(
            finding(&f.status()?, Code::NoDefaultLines).is_some(),
            "{extra:?}: no_default_lines in the status"
        );
        let out = f.cli_config(&["check-config"])?;
        ::polywan::doc::testing::expect_code_in_log(&polywan::output_text(&out), Code::NoDefaultLines);
        all_through(&t, Node::Client, fam, None, "no default line")?;
        f.stop()?;
        polywan::succeeded(f.cli_config(&["cleanup"])?)?;
    }
    Ok(())
}

/// AS-98 (FR-ROUTE-6): a rule without a priority added while PolyWAN runs
/// (as a VPN tool restarted during operation adds its own) gets one less
/// than PolyWAN's lowest rule: a warning naming it, no collision, and the
/// next start succeeds, with uplink id 1 present and with ids starting at
/// 2 (id 1 forgotten).
#[test]
#[ignore = "needs root and network namespaces"]
fn as98_a_rule_without_priority_added_while_running() -> Result<()> {
    let fam = Family::V4;
    // With line C (PPPoE), whose id is forgotten in the second run.
    let t = build();
    let three = [
        UplinkSpec::new(Uplink::C),
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B),
    ];
    // Two runs: ids 1 and 2 (a, b); then ids 2 and 3 (c's id 1 forgotten).
    for (from, to) in [(&ab()[..], &ab()[..]), (&three[..], &ab()[..])] {
        let mut f = t.start_polywan(&polywan::config(from, &[fam], &HealthSpec::fast(), "", ""))?;
        f.wait_installed(&t)?;
        if from.len() == 3 {
            f.reload_with(&polywan::config(to, &[fam], &HealthSpec::fast(), "", ""))?;
            let socket = f.control_socket().display().to_string();
            polywan::succeeded(f.cli(&["forget", "uplink", "c", "--socket", &socket])?)?;
        }
        t.router().ip("rule add table 4242")?;
        let rule = t.router().ip("rule show table 4242")?;
        // The rule's priority, as the kernel gave it.
        let priority = rule.split(':').next().unwrap_or_default().trim().to_owned();
        let named = format!("priority {priority}");
        f.wait_status(&t, "the foreign rule reported", Duration::from_secs(5), |s| {
            s["findings"]["entries"].as_array().into_iter().flatten().any(|x| {
                x["code"] == Code::ForeignRuleBeforeRange.as_str()
                    && x["summary"].as_str().is_some_and(|d| d.contains(&named))
            })
        })
        .with_context(|| {
            format!(
                "{rule}: {}",
                f.status()
                    .map(|s| s["findings"]["entries"].to_string())
                    .unwrap_or_default()
            )
        })?;
        ::polywan::doc::testing::expect_code(&f.status()?, Code::ForeignRuleBeforeRange);
        f.stop()?;
        f.start(&t)?;
        f.wait_installed(&t)
            .with_context(|| format!("a second start beside {rule}"))?;
        assert!(
            f.log()
                .lines()
                .any(|l| l.contains(Code::ForeignRuleBeforeRange.as_str()) && l.contains(&named)),
            "the warning at the start: {rule}"
        );
        ::polywan::doc::testing::expect_code_in_log(&f.log(), Code::ForeignRuleBeforeRange);
        f.stop()?;
        t.router().ip("rule del table 4242")?;
        polywan::succeeded(f.cli_config(&["cleanup"])?)?;
    }
    Ok(())
}
