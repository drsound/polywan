//! Acceptance scenarios (SPEC.md §14.3): discovery, health and
//! portal login, with the daemon under test (`POLYWAN_DAEMON_BIN`) in the
//! router namespace. Gateway retention, the settling period
//! and the cold-start diagnostic (AS-83, FR-DISC-3).
//!
//! The VPN is the harness's OpenVPN: its stock client with
//! `--redirect-gateway` (no `def1`) where its own route steps are the
//! subject, otherwise a client that adds no routes (`--route-noexec`) with
//! the same steps made by the scenario, so that their timing (within the
//! settling period, or 2 s apart) is the scenario's. Its transport is
//! carried by line A over the family under test.
//!
//! Two substitutes, recorded here as the scenarios use them:
//!
//! - The router's `udhcpc` renews its lease every minute and replaces A's
//!   IPv4 default route each time; it is stopped while a scenario replaces
//!   that route ([`Topology::dhcp_pause`]).
//! - Provider A's Router Advertisement server (dnsmasq) advertises 3 to
//!   17 s apart (measured), where routers advertise minutes apart (RFC
//!   4861: 600 s at most by default), and the kernel re-adds a deleted
//!   default route at the next advertisement. Where a scenario needs the
//!   line without its default route for longer, the router stops accepting
//!   the default router from advertisements (`accept_ra_defrtr = 0`) after
//!   PolyWAN learnt it: the advertisements still arrive and still configure
//!   the addresses, as during the minutes between two of them. The
//!   kernel's own re-addition, and the advertisements' lifetimes, are the
//!   subject of a case that sends them itself, the server stopped.
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use testbed::plan::{self, Family, Node, TCP_PORT, Uplink};
use testbed::polywan::{self, HealthSpec, Polywan, UplinkSpec};
use testbed::traffic::tally;
use testbed::vpn::{OvpnClient, OvpnPki, OvpnRoutes, OvpnServer, OvpnTunnel};
use testbed::{Options, Outcome, Topology};

#[macro_use]
mod common;
use ::polywan::doc::Code;
use ::polywan::doc::testing::{expect_code, expect_code_in_log};
use common::*;

/// The settling period (FR-DISC-3).
const SETTLING: Duration = Duration::from_millis(500);

/// A's path table (T + 1).
const A_TABLE: &str = "table 1001";

/// The VPN's interface.
const VPN: &str = "vpn0";

/// The topology without line C, whose undeclared `ppp0` would be a
/// VPN-type interface (§2) with an IPv4 default route, a VPN-default
/// candidate throughout; and without the IPv6 leak sink, whose default
/// route would carry the router's own IPv6 traffic, the VPN's transport
/// among it, before the VPN's host route exists.
fn topology() -> Topology {
    build_with(Options {
        pppoe: false,
        ipv6_leak_sink: false,
        ..Options::default()
    })
}

/// The client's TCP flows to the test servers' [`TCP_PORT`] pinned to A
/// by a policy: the connections that a withdrawal of A's routes would
/// interrupt.
fn pinned() -> String {
    format!("[[policy]]\nname = \"pin-a\"\nprotocol = \"tcp\"\ndestination_port = {TCP_PORT}\nuplink = \"a\"\n")
}

fn config(fam: Family, uplinks: &[UplinkSpec], extra: &str) -> String {
    polywan::config(uplinks, &[fam], &HealthSpec::fast(), "", extra)
}

fn a_path(s: &serde_json::Value, fam: Family) -> &serde_json::Value {
    polywan::path(s, "a", fam)
}

/// The object name of A's path in events.
fn a_object(fam: Family) -> String {
    format!("a/{fam}")
}

/// The starts and ends of A's retention after `after`: `path_gateway_changed`
/// with reason `gateway_retained`.
fn edges(f: &Polywan, fam: Family, after: u64) -> Result<Vec<serde_json::Value>> {
    Ok(f.events_json(after)?
        .into_iter()
        .filter(|e| {
            e["type"] == "path_gateway_changed"
                && e["reason"] == "gateway_retained"
                && e["object"]["name"] == a_object(fam).as_str()
        })
        .collect())
}

/// A's path going down after `after` (a readiness loss is one).
fn downs(f: &Polywan, fam: Family, after: u64) -> Result<Vec<serde_json::Value>> {
    Ok(f.events_json(after)?
        .into_iter()
        .filter(|e| {
            e["type"] == "path_state_changed" && e["object"]["name"] == a_object(fam).as_str() && e["new"] == "down"
        })
        .collect())
}

/// Waits until A's path is ready with a gateway of `origin` (`discovered`,
/// `retained`, `configured`).
fn wait_ready(t: &Topology, f: &Polywan, fam: Family, origin: &str, timeout: Duration) -> Result<Duration> {
    f.wait_path_where(t, "a", fam, &format!("ready, gateway {origin}"), timeout, |p| {
        p["ready"] == true && p["gateway_origin"] == origin
    })
    .with_context(|| format!("status: {}", f.status().unwrap_or_default()))
}

/// Waits until A's path is not ready with `reason`.
fn wait_not_ready(t: &Topology, f: &Polywan, fam: Family, reason: &str, timeout: Duration) -> Result<Duration> {
    f.wait_path_where(t, "a", fam, &format!("not ready ({reason})"), timeout, |p| {
        p["ready"] == false && p["reason"] == reason
    })
    .with_context(|| format!("status: {}", f.status().unwrap_or_default()))
}

/// Waits until A's path is up: ready and its probes passing.
fn wait_up(t: &Topology, f: &Polywan, fam: Family) -> Result<()> {
    f.wait_path_where(t, "a", fam, "up", Duration::from_secs(20), |p| {
        p["ready"] == true && p["state"] == "up"
    })
    .map(|_| ())
}

/// The VPN's route steps, as `ip` arguments: OpenVPN's IPv4 default
/// through its server's tunnel address, openconnect's `vpnc-script` IPv6
/// default on the device (below the Router Advertisements' 1024: the main
/// table's choice).
struct Steps {
    fam: Family,
    /// A's gateway.
    gw: String,
    /// The host route to the VPN server through A.
    host: String,
    /// The VPN's default route.
    vpn: String,
}

impl Steps {
    fn new(t: &Topology, fam: Family) -> Result<Steps> {
        let gw = gateway(t, fam, Uplink::A)?;
        anyhow::ensure!(!gw.is_empty(), "{fam}: A has a default route");
        let len = if fam == Family::V4 { 32 } else { 128 };
        let vpn = match fam {
            Family::V4 => format!("default via {} dev {VPN}", plan::ovpn_server_addr(1, fam)),
            Family::V6 => format!("default dev {VPN} metric 50"),
        };
        Ok(Steps {
            fam,
            host: format!("{}/{len} via {gw} dev wana", plan::ovpn_endpoint(1, fam)),
            gw,
            vpn,
        })
    }

    /// The client's steps when it connects: host route, deletion of A's
    /// default, its own default.
    fn replace(&self) -> [String; 3] {
        [
            format!("route add {}", self.host),
            format!("route del default via {} dev wana", self.gw),
            format!("route add {}", self.vpn),
        ]
    }

    /// The reverse when it stops: its default deleted, A's back (at metric
    /// 0 for IPv4, as OpenVPN restores it), the host route deleted. A's
    /// default is appended, as a client adding it beside another default
    /// of the same metric (B's IPv6 one at 1024; the VPN's IPv4 one, while
    /// a scenario keeps it) does; `ip route add` would refuse it.
    fn restore(&self) -> [String; 3] {
        let metric = if self.fam == Family::V4 { " metric 0" } else { "" };
        [
            format!("route del {}", self.vpn),
            format!("route append default via {} dev wana{metric}", self.gw),
            format!("route del {}", self.host),
        ]
    }

    /// Runs `steps` in the router, `gap` apart; returns the instant each
    /// one completed.
    fn run(&self, t: &Topology, steps: &[String], gap: Duration) -> Result<Vec<Instant>> {
        let mut at = Vec::new();
        for (i, s) in steps.iter().enumerate() {
            if i > 0 && !gap.is_zero() {
                std::thread::sleep(gap);
            }
            t.router().ip(&format!("{} {s}", self.fam.flag()))?;
            at.push(Instant::now());
        }
        Ok(at)
    }

    fn ip(&self, t: &Topology, args: &str) -> Result<String> {
        t.router().ip(&format!("{} {args}", self.fam.flag()))
    }
}

/// OpenVPN server 1 and the router's client over `fam`, adding no routes
/// unless `routes` says otherwise.
fn openvpn(
    t: &Topology,
    pki: &OvpnPki,
    fam: Family,
    routes: OvpnRoutes,
    persist_tun: bool,
) -> Result<(OvpnServer, OvpnTunnel)> {
    let server = t.start_openvpn_server(1, pki)?;
    let client = t.openvpn_client(
        &server,
        pki,
        &OvpnClient {
            ifname: VPN.to_owned(),
            endpoint: fam,
            routes,
            persist_tun,
            ..OvpnClient::default()
        },
    )?;
    Ok((server, client))
}

/// The tunnel carries traffic: pings to the server's tunnel address.
fn tunnel_carries(t: &Topology, fam: Family) -> Result<bool> {
    let out = t.router().output(
        "ping",
        [
            fam.flag(),
            "-c",
            "3",
            "-i",
            "0.2",
            "-W",
            "1",
            "-I",
            VPN,
            &plan::ovpn_server_addr(1, fam).to_string(),
        ],
    )?;
    Ok(out.status.success())
}

/// The router stops (`false`) or resumes accepting the default router
/// from A's advertisements.
fn accept_defrtr(t: &Topology, accept: bool) -> Result<()> {
    t.router()
        .sysctl_set("net.ipv6.conf.wana.accept_ra_defrtr", if accept { "1" } else { "0" })
}

/// Keeps A's default route from coming back by itself while a scenario
/// replaces it (the module's substitutes).
fn hold_line(t: &Topology, fam: Family) -> Result<()> {
    match fam {
        Family::V4 => t.dhcp_pause(Uplink::A),
        Family::V6 => accept_defrtr(t, false),
    }
}

/// Checks the steps' effect on A: never down since `after`, its routes in
/// table T + 1 never deleted (`mon`), retention edges as expected.
fn never_withdrawn(f: &Polywan, fam: Family, after: u64, mon: &testbed::netns::Monitor, what: &str) -> Result<()> {
    let d = downs(f, fam, after)?;
    assert!(d.is_empty(), "{fam} {what}: A never becomes not ready: {d:?}");
    assert!(
        mon.first(&["Deleted", A_TABLE]).is_none(),
        "{fam} {what}: A's routes never withdrawn"
    );
    Ok(())
}

/// AS-83: the stock OpenVPN client with `--redirect-gateway` (no `def1`)
/// replaces A's IPv4 default route when it connects (host route to its
/// server, deletion, its own default) and restores it when it stops (the
/// reverse, A's default back at metric 0), each within the settling
/// period: A never becomes not ready, its routes are never withdrawn, the
/// pinned connections continue, the transport runs on A; the gateway is
/// retained beside vpn0 meanwhile, with the start and the end in
/// `path_gateway_changed`.
///
/// B stands by (priority 2): OpenVPN 2.7 takes the gateway of the route the
/// kernel gives for its server, and that unmarked lookup lands in the
/// balance's multipath route, whose choice follows the kernel's hash key,
/// random at each boot. With A alone in the balance the client replaces A's
/// default on every boot.
#[test]
#[ignore = "needs root and network namespaces"]
fn as83_openvpn_replaces_and_restores_the_default_within_the_settling_period() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let gw = gateway(&t, fam, Uplink::A)?;
    let pki = OvpnPki::new()?;
    let server = t.start_openvpn_server(1, &pki)?;
    let ups = [UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B).priority(Some(2))];
    let f = t.start_polywan(&config(fam, &ups, &pinned()))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    t.dhcp_pause(Uplink::A)?;
    let flows = start_flows(&t, fam, 1, 6)?;
    let mon = t.router().monitor_routing()?;
    let mut egress = t.capture_uplinks()?;
    let cursor = f.latest_event()?;
    let client = t.openvpn_client(
        &server,
        &pki,
        &OvpnClient {
            routes: OvpnRoutes::Redirect,
            ..OvpnClient::default()
        },
    )?;
    let main = t.router().ip("-4 route show table main")?;
    assert!(
        main.contains(&format!("default via {} dev {VPN}", plan::ovpn_server_addr(1, fam)))
            && !main.contains("default via 192.0.2.1 dev wana")
            && main.contains(&format!("{} via {gw} dev wana", plan::ovpn_endpoint(1, fam))),
        "OpenVPN's routes: {main}"
    );
    wait_ready(&t, &f, fam, "retained", Duration::from_secs(2))?;
    let s = f.status()?;
    assert_eq!(a_path(&s, fam)["retained_beside"], VPN, "{s}");
    assert_eq!(a_path(&s, fam)["gateway"], gw.as_str(), "{s}");
    let mark = egress.mark()?;
    assert!(tunnel_carries(&t, fam)?, "the tunnel carries traffic");
    let transport: BTreeSet<Uplink> = egress
        .since(&mark)?
        .into_iter()
        .filter(|(_, p)| p.is_udp() && p.dst == Some(plan::ovpn_endpoint(1, fam)))
        .map(|(u, _)| u)
        .collect();
    assert_eq!(transport, BTreeSet::from([Uplink::A]), "the transport on A");
    client.stop()?;
    let main = t.router().ip("-4 route show table main")?;
    assert!(
        main.contains(&format!("default via {gw} dev wana")) && !main.contains(&format!("dev {VPN}")),
        "OpenVPN's routes undone: {main}"
    );
    wait_ready(&t, &f, fam, "discovered", Duration::from_secs(2))?;
    std::thread::sleep(Duration::from_millis(700));
    never_withdrawn(&f, fam, cursor, &mon, "connect and stop")?;
    let e = edges(&f, fam, cursor)?;
    assert_eq!(e.len(), 2, "the start and the end of the retention: {e:?}");
    assert!(
        e.iter().all(|x| x["old"] == gw.as_str() && x["new"] == gw.as_str()),
        "the same gateway: {e:?}"
    );
    flows_on_continuous(flows, &[Uplink::A])?;
    t.dhcp_resume(Uplink::A)?;
    Ok(())
}

/// Where the kernel lets the multipath hash key be set per namespace
/// (Linux 6.11): its key file.
const HASH_SEED: &str = "/proc/sys/net/ipv4/fib_multipath_hash_seed";

/// Whether the router's OpenVPN client asks the kernel for the route to its
/// server (2.7 and later) rather than taking the main table's preferred
/// default (2.6).
fn openvpn_looks_up_its_server() -> Result<bool> {
    let out = std::process::Command::new("openvpn").arg("--version").output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text
        .split_whitespace()
        .nth(1)
        .with_context(|| format!("openvpn --version: {text}"))?;
    let mut parts = version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    Ok((parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (2, 7))
}

/// AS-83 over a balance: with A and B balanced, OpenVPN 2.7 takes the
/// gateway of the kernel's route to its server, an unmarked lookup that
/// lands in the balance's multipath route, so the line whose default it
/// replaces follows the kernel's hash key (random at each boot); 2.6 takes
/// the main table's preferred default (A). Where the kernel lets the key be
/// set per namespace and the client is 2.7, each line in turn is made the
/// lookup's choice; otherwise one run on the line the client takes. The
/// client replaces that line's default and restores it; the line stays
/// ready with its gateway retained beside vpn0 (start and end in
/// `path_gateway_changed`), the other line keeps its default and its
/// discovered gateway, no path goes down, the tunnel carries traffic.
#[test]
#[ignore = "needs root and network namespaces"]
fn as83_openvpn_over_a_balance_retains_the_line_it_takes() -> Result<()> {
    let fam = Family::V4;
    let lines = if std::path::Path::new(HASH_SEED).exists() && openvpn_looks_up_its_server()? {
        vec![Some(Uplink::A), Some(Uplink::B)]
    } else {
        vec![None]
    };
    for wanted in lines {
        let t = topology();
        let pki = OvpnPki::new()?;
        let server = t.start_openvpn_server(1, &pki)?;
        let f = t.start_polywan(&config(fam, &ab(), ""))?;
        f.wait_installed(&t)?;
        for u in [Uplink::A, Uplink::B] {
            f.wait_path_where(
                &t,
                &u.to_string().to_lowercase(),
                fam,
                "up",
                Duration::from_secs(20),
                |p| p["ready"] == true && p["state"] == "up",
            )?;
        }
        let endpoint = plan::ovpn_endpoint(1, fam).to_string();
        if let Some(w) = wanted {
            let lookup = || t.router().ip(&format!("-4 route get {endpoint}"));
            let seed = (1..=256)
                .find(|s| {
                    t.router()
                        .sysctl_set("net.ipv4.fib_multipath_hash_seed", &s.to_string())
                        .is_ok()
                        && lookup()
                            .is_ok_and(|r| r.contains("table 1000") && r.contains(&format!("dev {} ", w.l3_iface())))
                })
                .with_context(|| format!("no hash key takes {w} for {endpoint}: {:?}", lookup()))?;
            eprintln!("{w}: hash key {seed}");
        }
        let gws = [
            (Uplink::A, gateway(&t, fam, Uplink::A)?),
            (Uplink::B, gateway(&t, fam, Uplink::B)?),
        ];
        t.dhcp_pause(Uplink::A)?;
        t.dhcp_pause(Uplink::B)?;
        let cursor = f.latest_event()?;
        let client = t.openvpn_client(
            &server,
            &pki,
            &OvpnClient {
                routes: OvpnRoutes::Redirect,
                ..OvpnClient::default()
            },
        )?;
        let main = t.router().ip("-4 route show table main")?;
        let (line, gw) = gws
            .iter()
            .find(|(u, gw)| main.contains(&format!("{endpoint} via {gw} dev {}", u.l3_iface())))
            .cloned()
            .with_context(|| format!("the host route to the server: {main}"))?;
        if let Some(w) = wanted {
            assert_eq!(line, w, "the line of the kernel's lookup: {main}");
        }
        let (other, other_gw) = gws.iter().find(|(u, _)| *u != line).cloned().expect("two lines");
        let (name, other_name) = (line.to_string().to_lowercase(), other.to_string().to_lowercase());
        let dev = line.l3_iface();
        assert!(
            main.contains(&format!("default via {} dev {VPN}", plan::ovpn_server_addr(1, fam)))
                && !main.contains(&format!("default via {gw} dev {dev}"))
                && main.contains(&format!("default via {other_gw} dev {}", other.l3_iface())),
            "{line}: OpenVPN's routes: {main}"
        );
        f.wait_path_where(&t, &name, fam, "ready, gateway retained", Duration::from_secs(2), |p| {
            p["ready"] == true && p["gateway_origin"] == "retained"
        })?;
        let s = f.status()?;
        assert_eq!(polywan::path(&s, &name, fam)["retained_beside"], VPN, "{s}");
        assert_eq!(polywan::path(&s, &name, fam)["gateway"], gw.as_str(), "{s}");
        let o = polywan::path(&s, &other_name, fam);
        assert!(
            o["ready"] == true && o["gateway_origin"] == "discovered",
            "{other}: {s}"
        );
        assert!(tunnel_carries(&t, fam)?, "{line}: the tunnel carries traffic");
        client.stop()?;
        let main = t.router().ip("-4 route show table main")?;
        assert!(
            main.contains(&format!("default via {gw} dev {dev}")) && !main.contains(&format!("dev {VPN}")),
            "{line}: OpenVPN's routes undone: {main}"
        );
        f.wait_path_where(
            &t,
            &name,
            fam,
            "ready, gateway discovered",
            Duration::from_secs(2),
            |p| p["ready"] == true && p["gateway_origin"] == "discovered",
        )?;
        std::thread::sleep(Duration::from_millis(700));
        let object = format!("{name}/{fam}");
        let events = f.events_json(cursor)?;
        let downs: Vec<_> = events
            .iter()
            .filter(|e| e["type"] == "path_state_changed" && e["new"] == "down")
            .collect();
        assert!(downs.is_empty(), "{line}: no path goes down: {downs:?}");
        let e: Vec<_> = events
            .iter()
            .filter(|e| e["type"] == "path_gateway_changed" && e["reason"] == "gateway_retained")
            .collect();
        assert!(
            e.len() == 2 && e.iter().all(|x| x["object"]["name"] == object.as_str()),
            "{line}: the start and the end of the retention, on {object} only: {e:?}"
        );
        eprintln!("{line}: retained and restored");
        t.dhcp_resume(Uplink::A)?;
        t.dhcp_resume(Uplink::B)?;
    }
    Ok(())
}

per_family!(as83_route_steps_within_and_beyond_the_settling_period);

/// AS-83: OpenVPN-like steps through line A, its transport on A over the
/// family: within the settling period, A never becomes not ready (pinned
/// connections continue, its routes are never withdrawn), its gateway
/// retained from the VPN's default to A's return; with 2 s between the
/// steps, A is not ready (`gateway_lost`) from the end of the period after
/// the deletion until the VPN's default, then retained; at the stop, not
/// ready from the end of the period after the VPN's default goes until
/// A's default is back.
fn as83_route_steps_within_and_beyond_the_settling_period(fam: Family) -> Result<()> {
    let t = topology();
    let pki = OvpnPki::new()?;
    let (_server, _client) = openvpn(&t, &pki, fam, OvpnRoutes::None, false)?;
    let steps = Steps::new(&t, fam)?;
    let f = t.start_polywan(&config(fam, &ab(), &pinned()))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    hold_line(&t, fam)?;
    // Within the settling period.
    let flows = start_flows(&t, fam, 1, 6)?;
    let mon = t.router().monitor_routing()?;
    let cursor = f.latest_event()?;
    steps.run(&t, &steps.replace(), Duration::ZERO)?;
    wait_ready(&t, &f, fam, "retained", Duration::from_secs(1))?;
    assert_eq!(a_path(&f.status()?, fam)["retained_beside"], VPN);
    std::thread::sleep(SETTLING * 3);
    assert!(tunnel_carries(&t, fam)?, "{fam}: the transport continues");
    steps.run(&t, &steps.restore(), Duration::ZERO)?;
    wait_ready(&t, &f, fam, "discovered", Duration::from_secs(1))?;
    std::thread::sleep(SETTLING * 2);
    never_withdrawn(&f, fam, cursor, &mon, "within the period")?;
    let e = edges(&f, fam, cursor)?;
    assert_eq!(e.len(), 2, "{fam}: the start and the end: {e:?}");
    flows_on_continuous(flows, &[Uplink::A])?;
    drop(mon);
    // 2 s apart: the host route, the deletion, then the VPN's default.
    let cursor = f.latest_event()?;
    let gap = Duration::from_secs(2);
    let [host, del, vpn] = steps.replace();
    // At the period's end, and within FR-DISC-5's 1 s of the change that
    // began it, for the status and for A's route in table T + 1. The change
    // is timed by the kernel's notification: its command can return late.
    let within = |what: &str, from: Instant, at: Instant| {
        let after = at.saturating_duration_since(from);
        eprintln!("{fam}: {what} after {after:?}");
        assert!(
            after >= SETTLING - Duration::from_millis(100) && after <= Duration::from_secs(1),
            "{fam}: {what} at the end of the settling period, within 1 s: {after:?}"
        );
    };
    let mon = t.router().monitor_routing()?;
    steps.run(&t, &[host, del], Duration::from_millis(300))?;
    let deleted = mon.wait_first(&["Deleted default", "dev wana"], Duration::from_secs(2))?;
    wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(2))?;
    within("not ready", deleted, Instant::now());
    within(
        "A's route withdrawn",
        deleted,
        mon.wait_first(&["Deleted", A_TABLE], Duration::from_secs(2))?,
    );
    drop(mon);
    std::thread::sleep(gap.saturating_sub(deleted.elapsed()));
    let s = f.status()?;
    assert_eq!(
        a_path(&s, fam)["ready"],
        false,
        "{fam}: not ready until the next step: {s}"
    );
    steps.run(&t, &[vpn], Duration::ZERO)?;
    let took = wait_ready(&t, &f, fam, "retained", Duration::from_secs(2))?;
    assert!(took <= Duration::from_secs(1), "{fam}: retained in {took:?}");
    assert!(tunnel_carries(&t, fam)?, "{fam}: the transport after the VPN's default");
    // The stop, 2 s apart: the VPN's default goes first.
    let [vpn, back, host] = steps.restore();
    let mon = t.router().monitor_routing()?;
    steps.run(&t, &[vpn], Duration::ZERO)?;
    let gone = mon.wait_first(&["Deleted default", VPN], Duration::from_secs(2))?;
    wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(2))?;
    within("not ready after the VPN's default went", gone, Instant::now());
    within(
        "A's route withdrawn after the VPN's default went",
        gone,
        mon.wait_first(&["Deleted", A_TABLE], Duration::from_secs(2))?,
    );
    drop(mon);
    std::thread::sleep(gap.saturating_sub(gone.elapsed()));
    assert_eq!(a_path(&f.status()?, fam)["ready"], false);
    steps.run(&t, &[back, host], gap)?;
    wait_ready(&t, &f, fam, "discovered", Duration::from_secs(1))?;
    let e = edges(&f, fam, cursor)?;
    assert_eq!(
        e.len(),
        2,
        "{fam}: one retention, from the VPN's default to its removal: {e:?}"
    );
    assert_eq!(
        e[1]["new"],
        serde_json::Value::Null,
        "{fam}: ended without a gateway: {e:?}"
    );
    if fam == Family::V4 {
        t.dhcp_resume(Uplink::A)?;
    }
    Ok(())
}

per_family!(as83_retention_across_carrier_loss_rotation_and_restart);

/// AS-83: during a retention, A's carrier lost and back keeps it (not
/// ready meanwhile, retained again without a new start); a temporary IPv6
/// address rotating keeps it; a restart of PolyWAN keeps it (the
/// checkpoint's last gateway); A's source changing ends it at once, never
/// revived when the source comes back; A's default back is used; the VPN's
/// default going ends a new retention after the settling period.
fn as83_retention_across_carrier_loss_rotation_and_restart(fam: Family) -> Result<()> {
    let t = topology();
    let r = t.router();
    if fam == Family::V6 {
        // Temporary addresses rotating every few seconds, not preferred as
        // sources by the kernel (the transport keeps its address).
        r.sysctl(&[
            "net.ipv6.conf.wana.use_tempaddr=1",
            "net.ipv6.conf.wana.max_desync_factor=0",
            "net.ipv6.conf.wana.temp_prefered_lft=12",
            "net.ipv6.conf.wana.temp_valid_lft=30",
        ])?;
    }
    let pki = OvpnPki::new()?;
    // With --persist-tun: A's carrier loss silences the client for about
    // five seconds (the outage, then IPv6's duplicate address detection),
    // the pushed ping-restart; without it a restart deletes its device and
    // the VPN's default route with it, which ends the retention, as it
    // should (seen once in CI on Linux 6.1, 2026-11-17; reproduced with a
    // 7 s outage, which passes with --persist-tun).
    let (_server, _client) = openvpn(&t, &pki, fam, OvpnRoutes::None, true)?;
    let steps = Steps::new(&t, fam)?;
    let mut f = t.start_polywan(&config(fam, &ab(), ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    hold_line(&t, fam)?;
    let cursor = f.latest_event()?;
    steps.run(&t, &steps.replace(), Duration::ZERO)?;
    wait_ready(&t, &f, fam, "retained", Duration::from_secs(1))?;
    // The carrier lost and back.
    t.carrier_down(Uplink::A)?;
    wait_not_ready(&t, &f, fam, "carrier_lost", Duration::from_secs(2))?;
    std::thread::sleep(Duration::from_secs(2));
    t.carrier_up(Uplink::A)?;
    wait_ready(&t, &f, fam, "retained", Duration::from_secs(3))?;
    assert_eq!(edges(&f, fam, cursor)?.len(), 1, "{fam}: kept across the carrier loss");
    // A temporary address rotating.
    if fam == Family::V6 {
        let temporaries = || -> Result<BTreeSet<String>> {
            Ok(r.ip("-6 -o addr show dev wana temporary")?
                .lines()
                .filter_map(|l| l.split_whitespace().skip_while(|w| *w != "inet6").nth(1))
                .map(str::to_owned)
                .collect())
        };
        let mark = f.latest_event()?;
        let before = temporaries()?;
        t.wait_for("a new temporary address", Duration::from_secs(30), || {
            Ok(temporaries()?.difference(&before).next().is_some())
        })
        .with_context(|| format!("temporaries before: {before:?}"))?;
        std::thread::sleep(Duration::from_secs(1));
        let s = f.status()?;
        // Whether the OpenVPN client restarted meanwhile (with
        // --persist-tun a restart keeps its device and routes).
        let restarts: Vec<String> = std::fs::read_to_string(&_client.log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("restart") || l.contains("Inactivity") || l.contains("Initialization Sequence"))
            .map(str::to_owned)
            .collect();
        eprintln!("{fam}: the OpenVPN client's restarts and starts: {restarts:#?}");
        assert_eq!(
            a_path(&s, fam)["gateway_origin"],
            "retained",
            "{fam}: kept across the rotation: {s}\nthe OpenVPN client: {restarts:#?}\n{VPN}: {}",
            r.ip(&format!("{} route show dev {VPN}", fam.flag()))
                .unwrap_or_else(|e| format!("{e:#}"))
        );
        assert!(downs(&f, fam, mark)?.is_empty() && edges(&f, fam, mark)?.is_empty());
    }
    // A restart during the retention.
    let source = a_path(&f.status()?, fam)["source"].clone();
    f.stop()?;
    f.start(&t)?;
    wait_ready(&t, &f, fam, "retained", Duration::from_secs(10))?;
    let s = f.status()?;
    assert_eq!(a_path(&s, fam)["retained_beside"], VPN, "{s}");
    assert_eq!(a_path(&s, fam)["source"], source, "{s}");
    assert!(finding(&s, Code::GatewayHiddenByVpn).is_none(), "{s}");
    // The source changing: an address of the line's network, permanent,
    // becomes the source (FR-DISC-2); ended at once, never revived.
    let cursor = f.latest_event()?;
    let other = match fam {
        Family::V4 => "192.0.2.250/24",
        Family::V6 => "2001:db8:a:ffff::10/64 nodad",
    };
    steps.ip(&t, &format!("addr add {other} dev wana"))?;
    let took = wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(2))?;
    assert!(took <= Duration::from_secs(1), "{fam}: at once: {took:?}");
    let e = edges(&f, fam, cursor)?;
    assert!(e.len() == 1 && e[0]["new"].is_null(), "{fam}: ended: {e:?}");
    let other = other.trim_end_matches(" nodad");
    // The source back (the status shows it again once ready).
    steps.ip(&t, &format!("addr del {other} dev wana"))?;
    std::thread::sleep(Duration::from_secs(2));
    let s = f.status()?;
    assert_eq!(a_path(&s, fam)["ready"], false, "{fam}: never revived: {s}");
    // A's default back, then a new retention ended by the VPN's default
    // going.
    let [vpn, back, _] = steps.restore();
    steps.ip(&t, &back)?;
    wait_ready(&t, &f, fam, "discovered", Duration::from_secs(1))?;
    assert_eq!(a_path(&f.status()?, fam)["source"], source, "{fam}: the source it had");
    let cursor = f.latest_event()?;
    steps.ip(&t, &format!("route del default via {} dev wana", steps.gw))?;
    wait_ready(&t, &f, fam, "retained", Duration::from_secs(1))?;
    let mon = t.router().monitor_routing()?;
    steps.ip(&t, &vpn)?;
    let gone = mon.wait_first(&["Deleted default", VPN], Duration::from_secs(2))?;
    wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(2))?;
    assert!(
        gone.elapsed() >= SETTLING - Duration::from_millis(100),
        "{fam}: after the settling period"
    );
    let e = edges(&f, fam, cursor)?;
    assert_eq!(e.len(), 2, "{fam}: started and ended: {e:?}");
    if fam == Family::V4 {
        t.dhcp_resume(Uplink::A)?;
    }
    Ok(())
}

/// One Router Advertisement from A's provider (its link-local address,
/// the gateway) with `lifetime` and A's prefix, which keeps the router's
/// address valid while provider A's own server is stopped.
fn advertise(t: &Topology, lifetime: u16) -> Result<()> {
    t.ns(Node::IspA).run(
        &t.agent_bin().to_string_lossy(),
        [
            "agent",
            "send-ra",
            "--device",
            "wan",
            "--lifetime",
            &lifetime.to_string(),
            "--prefix",
            "2001:db8:a:ffff::",
        ],
    )?;
    Ok(())
}

/// AS-83: a gateway learnt from Router Advertisements during its
/// retention, the advertisements sent by the scenario (provider A's own
/// server, which advertises 3 to 17 s apart, stopped). The kernel re-adds
/// A's default at the next advertisement, which ends the retention (A's
/// default back). Without the kernel's default router: an advertisement
/// with 8 s shortens the validity, three more 3 s apart refresh it beyond
/// those 8 s, and the retention ends 8 s after the last one; a zero
/// lifetime ends it at once; a restart of PolyWAN after the expiry does
/// not revive it (the cold-start diagnostic instead).
#[test]
#[ignore = "needs root and network namespaces"]
fn as83_router_advertisements_refresh_shorten_revoke_and_expire() -> Result<()> {
    let fam = Family::V6;
    let t = topology();
    let pki = OvpnPki::new()?;
    let (_server, _client) = openvpn(&t, &pki, fam, OvpnRoutes::None, false)?;
    let steps = Steps::new(&t, fam)?;
    let mut f = t.start_polywan(&config(fam, &ab(), ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    t.stop_router_advertisements(Uplink::A)?;
    let mon = t.router().monitor_routing()?;
    let cursor = f.latest_event()?;
    // The kernel's re-addition at the next advertisement.
    steps.run(&t, &steps.replace(), Duration::ZERO)?;
    wait_ready(&t, &f, fam, "retained", Duration::from_secs(1))?;
    std::thread::sleep(SETTLING * 2);
    advertise(&t, 1800)?;
    wait_ready(&t, &f, fam, "discovered", Duration::from_secs(1))?;
    never_withdrawn(&f, fam, cursor, &mon, "the kernel's re-addition")?;
    assert_eq!(edges(&f, fam, cursor)?.len(), 2, "ended by A's default back");
    drop(mon);
    // Learnt again from the kernel's route with `lifetime`, then retained
    // without the kernel's default router.
    let relearn = |lifetime: u16| -> Result<()> {
        accept_defrtr(&t, true)?;
        advertise(&t, lifetime)?;
        wait_ready(&t, &f, fam, "discovered", Duration::from_secs(2))?;
        t.wait_for("A's default with the lifetime", Duration::from_secs(2), || {
            Ok(steps
                .ip(&t, "route show default dev wana")?
                .split_whitespace()
                .skip_while(|w| *w != "expires")
                .nth(1)
                .and_then(|e| e.trim_end_matches("sec").parse::<u16>().ok())
                .is_some_and(|e| e <= lifetime))
        })?;
        // The listener's report of that advertisement is in.
        std::thread::sleep(Duration::from_millis(300));
        accept_defrtr(&t, false)?;
        let cursor = f.latest_event()?;
        steps.ip(&t, &format!("route del default via {} dev wana", steps.gw))?;
        wait_ready(&t, &f, fam, "retained", Duration::from_secs(1))?;
        assert_eq!(edges(&f, fam, cursor)?.len(), 1);
        Ok(())
    };
    // Shortened from 1800 s to 8 s, refreshed 3 s apart beyond 8 s, then
    // ended 8 s after the last advertisement.
    relearn(1800)?;
    for _ in 0..4 {
        advertise(&t, 8)?;
        std::thread::sleep(Duration::from_secs(3));
    }
    let s = f.status()?;
    assert_eq!(
        a_path(&s, fam)["gateway_origin"],
        "retained",
        "refreshed beyond 8 s: {s}"
    );
    let cursor = f.latest_event()?;
    advertise(&t, 8)?;
    let last = Instant::now();
    wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(11))?;
    let after = last.elapsed();
    assert!(
        after >= Duration::from_millis(7500) && after <= Duration::from_millis(9200),
        "ended at the expiry, 8 s after the last advertisement: {after:?}"
    );
    assert_eq!(edges(&f, fam, cursor)?.len(), 1, "ended");
    // A zero lifetime ends it at once.
    relearn(1800)?;
    let cursor = f.latest_event()?;
    advertise(&t, 0)?;
    let took = wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(3))?;
    assert!(took <= Duration::from_secs(1), "revoked at once: {took:?}");
    assert_eq!(edges(&f, fam, cursor)?.len(), 1, "ended");
    // A restart after the expiry: not revived.
    relearn(15)?;
    f.stop()?;
    std::thread::sleep(Duration::from_secs(15));
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(5))?;
    std::thread::sleep(Duration::from_secs(1));
    let s = f.status()?;
    assert!(
        a_path(&s, fam)["gateway"].is_null(),
        "not revived after the expiry: {s}"
    );
    assert!(
        finding(&s, Code::GatewayHiddenByVpn).is_some(),
        "the cold-start diagnostic: {s}"
    );
    Ok(())
}

/// AS-83 with the kill switch on (a declared WireGuard overlay): the VPN's
/// default is a candidate whatever the kill switch, so its steps within
/// the settling period keep A ready, its gateway retained, the pinned
/// connections running. The kill switch blocks the undeclared VPN's
/// transport, so the client keeps its device across its restarts
/// (`--persist-tun`), and its default is a device route.
#[test]
#[ignore = "needs root and network namespaces"]
fn as83_retention_under_the_kill_switch() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let _wg = wg_quick(&t, fam, None)?;
    let pki = OvpnPki::new()?;
    let (_server, _client) = openvpn(&t, &pki, fam, OvpnRoutes::None, true)?;
    let mut steps = Steps::new(&t, fam)?;
    steps.vpn = format!("default dev {VPN}");
    let f = t.start_polywan(&overlay_config(
        &[fam],
        &["wg0"],
        "overlay_kill_switch = true",
        &pinned(),
    ))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    t.dhcp_pause(Uplink::A)?;
    let flows = start_flows(&t, fam, 1, 6)?;
    let mon = t.router().monitor_routing()?;
    let cursor = f.latest_event()?;
    steps.run(&t, &steps.replace(), Duration::ZERO)?;
    wait_ready(&t, &f, fam, "retained", Duration::from_secs(1))?;
    assert_eq!(a_path(&f.status()?, fam)["retained_beside"], VPN);
    std::thread::sleep(SETTLING * 4);
    steps.run(&t, &steps.restore(), Duration::ZERO)?;
    wait_ready(&t, &f, fam, "discovered", Duration::from_secs(1))?;
    std::thread::sleep(SETTLING * 2);
    never_withdrawn(&f, fam, cursor, &mon, "under the kill switch")?;
    assert_eq!(edges(&f, fam, cursor)?.len(), 2);
    flows_on_continuous(flows, &[Uplink::A])?;
    t.dhcp_resume(Uplink::A)?;
    Ok(())
}

per_family!(as83_a_vpn_started_before_polywan);

/// AS-83: the VPN replaced A's default before PolyWAN started: A's path is
/// not ready (`gateway_lost`) with the remedy at startup, in online
/// `check-config` and in the status, the single host-route gateway through
/// A offered; none offered with two distinct ones; ready with a static
/// `gateway`.
fn as83_a_vpn_started_before_polywan(fam: Family) -> Result<()> {
    let t = topology();
    let pki = OvpnPki::new()?;
    let (_server, _client) = openvpn(&t, &pki, fam, OvpnRoutes::None, false)?;
    let steps = Steps::new(&t, fam)?;
    hold_line(&t, fam)?;
    steps.run(&t, &steps.replace(), Duration::ZERO)?;
    let gw = &steps.gw;
    let section = format!("[uplink.{fam}]");
    let offered = format!(
        "Add gateway = \"{gw}\" under {section} of a in the PolyWAN configuration, after checking that {gw} is this line's gateway."
    );
    let none = format!("Add gateway = \"ADDRESS\" under {section} of a in the PolyWAN configuration");
    let mut f = t.prepare_polywan(&config(fam, &ab(), ""))?;
    let checked = polywan::output_text(&f.cli_config(&["check-config"])?);
    expect_code_in_log(&checked, Code::GatewayHiddenByVpn);
    assert!(checked.contains(&offered), "{fam}: check-config offers {gw}: {checked}");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(5))?;
    let detail = |s: &serde_json::Value| -> String {
        finding(s, Code::GatewayHiddenByVpn)
            .filter(|x| x["object"]["name"] == a_object(fam).as_str())
            .and_then(|x| x["detail"].as_str())
            .unwrap_or_default()
            .to_owned()
    };
    let s = f.status()?;
    assert!(detail(&s).contains(&offered), "{fam}: the status offers {gw}: {s}");
    expect_code_in_log(&f.log(), Code::GatewayHiddenByVpn);
    assert!(f.log().contains(&offered), "{fam}: the startup log offers {gw}");
    // A second host route through A with another gateway: none offered.
    let (dst, other) = match fam {
        Family::V4 => (format!("{}/32", plan::server(fam, 9)), "192.0.2.254"),
        Family::V6 => (format!("{}/128", plan::server(fam, 9)), "fe80::2"),
    };
    steps.ip(&t, &format!("route add {dst} via {other} dev wana"))?;
    f.wait_status(&t, "no gateway offered", Duration::from_secs(3), |s| {
        detail(s).contains(&none)
    })
    .with_context(|| format!("status: {}", f.status().unwrap_or_default()))?;
    let checked = polywan::output_text(&f.cli_config(&["check-config"])?);
    assert!(
        checked.contains(&none) && !checked.contains(&offered),
        "{fam}: check-config offers none: {checked}"
    );
    // A static gateway.
    let a = UplinkSpec::new(Uplink::A).path(fam, &format!("gateway = \"{gw}\""));
    f.reload_with(&config(fam, &[a, UplinkSpec::new(Uplink::B)], ""))?;
    wait_ready(&t, &f, fam, "configured", Duration::from_secs(3))?;
    let s = f.status()?;
    assert!(
        detail(&s).is_empty(),
        "{fam}: no diagnostic with the static gateway: {s}"
    );
    if fam == Family::V4 {
        t.dhcp_resume(Uplink::A)?;
    }
    Ok(())
}

// ------------------------------------------------- runtime detections

/// The `detection_changed` states of `code` for `object` after `after`, in
/// order (`active`, `ended`).
fn detection_states(f: &Polywan, code: Code, object: &str, after: u64) -> Result<Vec<String>> {
    Ok(f.events_json(after)?
        .into_iter()
        .filter(|e| e["type"] == "detection_changed" && e["code"] == code.as_str() && e["object"]["name"] == object)
        .filter_map(|e| e["new"]["state"].as_str().map(str::to_owned))
        .collect())
}

/// Whether the status shows a finding of `code` for `object`.
fn shown(s: &serde_json::Value, code: Code, object: &str) -> bool {
    s["findings"]["entries"].as_array().is_some_and(|v| {
        v.iter()
            .any(|x| x["code"] == code.as_str() && x["object"]["name"] == object)
    })
}

/// Waits at most 1 s (the detections' bound) until the status shows, or
/// no longer shows, `code` for `object`.
fn within_a_second(t: &Topology, f: &Polywan, code: Code, object: &str, present: bool, what: &str) -> Result<()> {
    let d = f
        .wait_status(t, what, Duration::from_secs(1), |s| shown(s, code, object) == present)
        .with_context(|| format!("{what}: status {}", f.status().unwrap_or_default()))?;
    eprintln!("{what}: {} ms", d.as_millis());
    Ok(())
}

/// The router's global address of `fam` on `dev`, as `ADDRESS/LEN`.
fn global_address(t: &Topology, fam: Family, dev: &str) -> Result<String> {
    let out = t
        .router()
        .ip(&format!("{} -o addr show dev {dev} scope global", fam.flag()))?;
    out.split_whitespace()
        .skip_while(|w| *w != "inet" && *w != "inet6")
        .nth(1)
        .map(str::to_owned)
        .with_context(|| format!("no {fam} address on {dev}: {out}"))
}

per_family!(as41_a_downlink_prefix_at_runtime);

/// AS-41's runtime cases (FR-DISC-8): the downlink's connected prefix
/// removed from main, then of another length, then back; the downlink
/// appearing with its prefix (nothing raised), then without it. Each
/// finding in the status within 1 s, cleared within 1 s, with
/// `detection_changed` active then ended.
fn as41_a_downlink_prefix_at_runtime(fam: Family) -> Result<()> {
    let t = topology();
    if fam == Family::V6 {
        t.router().sh("sysctl -qw net.ipv6.conf.lan.keep_addr_on_down=1")?;
    }
    let f = t.start_polywan(&config(fam, &ab(), ""))?;
    f.wait_installed(&t)?;
    let code = Code::DownlinkPrefixMissing;
    assert!(!shown(&f.status()?, code, "lan"), "nothing at startup");
    let addr = global_address(&t, fam, "lan")?;
    let (a, len) = addr.split_once('/').context("prefix")?;
    let net = ipnet::IpNet::new(a.parse()?, len.parse()?)?.trunc();
    let route = |verb: &str, net: &ipnet::IpNet| t.router().ip(&format!("{} route {verb} {net} dev lan", fam.flag()));
    let cursor = f.latest_event()?;
    route("del", &net)?;
    within_a_second(&t, &f, code, "lan", true, "prefix removed")?;
    let s = f.status()?;
    expect_code(&s, Code::DownlinkPrefixMissing);
    let detail = finding(&s, code)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(
        detail.starts_with(&format!("Configure lan's address {addr} so that")),
        "{detail}"
    );
    // Another length: the connected network is still missing.
    let other = ipnet::IpNet::new(net.addr(), net.prefix_len() + 1)?;
    route("add", &other)?;
    std::thread::sleep(Duration::from_millis(1500));
    assert!(
        shown(&f.status()?, code, "lan"),
        "a route of another length is not the prefix"
    );
    route("del", &other)?;
    route("add", &net)?;
    within_a_second(&t, &f, code, "lan", false, "prefix back")?;
    // FR-EV-4: the end, within 10 s of the appearance, is damped: reported
    // once the object's 10 s have passed, with the state reported before
    // and the number of changes (the status above showed it at once).
    t.wait_for("the damped end", Duration::from_secs(12), || {
        Ok(detection_states(&f, code, "lan", cursor)?.len() == 2)
    })?;
    assert_eq!(detection_states(&f, code, "lan", cursor)?, ["active", "ended"]);
    let damped: Vec<serde_json::Value> = f
        .events_json(cursor)?
        .into_iter()
        .filter(|e| e["type"] == "detection_changed" && e["code"] == code.as_str())
        .collect();
    assert_eq!(
        (&damped[0]["changes"], &damped[1]["old"]["state"], &damped[1]["changes"]),
        (
            &serde_json::json!(1),
            &serde_json::json!("active"),
            &serde_json::json!(1)
        ),
        "{damped:#?}"
    );
    // The downlink appearing with its prefix: nothing raised.
    let cursor = f.latest_event()?;
    t.router().ip("link set lan down")?;
    std::thread::sleep(Duration::from_millis(1500));
    assert!(!shown(&f.status()?, code, "lan"), "a downlink down is not warned about");
    let up = f.log().len();
    t.router().ip("link set lan up")?;
    std::thread::sleep(Duration::from_secs(2));
    // The report tells a transient finding (raised, then ended: the link
    // seen up with its address before its connected route) from a lasting
    // one: the events with their times, and the daemon's lines since the
    // link came up.
    let events: Vec<String> = f
        .events_json(cursor)?
        .into_iter()
        .filter(|e| e["type"] == "detection_changed" && e["code"] == code.as_str())
        .map(|e| format!("{} {}", e["time"], e["new"]))
        .collect();
    assert!(
        detection_states(&f, code, "lan", cursor)?.is_empty() && !shown(&f.status()?, code, "lan"),
        "{fam}: lan appearing with its prefix raised the warning: events {events:?}; findings {}; log since the link came up:\n{}",
        f.status()?["findings"]["entries"],
        f.log().get(up..).unwrap_or_default()
    );
    // Appearing without it (noprefixroute), then the address as before.
    t.router().ip("link set lan down")?;
    let nodad = if fam == Family::V6 { " nodad" } else { "" };
    t.router().ip(&format!("addr del {addr} dev lan"))?;
    t.router()
        .ip(&format!("addr add {addr} dev lan noprefixroute{nodad}"))?;
    t.router().ip("link set lan up")?;
    within_a_second(&t, &f, code, "lan", true, "lan appearing without its prefix")?;
    t.router().ip(&format!("addr del {addr} dev lan"))?;
    t.router().ip(&format!("addr add {addr} dev lan{nodad}"))?;
    within_a_second(&t, &f, code, "lan", false, "lan's address with its prefix")?;
    Ok(())
}

per_family!(as41_a_probe_target_becomes_local);

/// AS-41's runtime target cases (FR-PROBE-2): the first default target
/// added as an address of the router, then inside the network of an
/// address of the downlink; the warning for each path probing it within
/// 1 s, the target still probed (the paths stay up), cleared within 1 s;
/// a reload while it is local is refused.
fn as41_a_probe_target_becomes_local(fam: Family) -> Result<()> {
    let t = topology();
    let f = t.start_polywan(&config(fam, &ab(), ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    let (target, inside, host) = match fam {
        Family::V4 => ("1.1.1.1", "1.1.1.200/24", "32"),
        Family::V6 => ("2606:4700:4700::1111", "2606:4700:4700::1200/64", "128"),
    };
    let code = Code::ProbeTargetLocal;
    let (a, b) = (a_object(fam), format!("b/{fam}"));
    let nodad = if fam == Family::V6 { " nodad" } else { "" };
    let cursor = f.latest_event()?;
    t.router().ip(&format!("addr add {target}/{host} dev lo{nodad}"))?;
    within_a_second(&t, &f, code, &a, true, "a target an address of the router")?;
    assert!(shown(&f.status()?, code, &b), "B probes it too");
    let detail = finding(&f.status()?, code)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(detail.contains("is an address of this router (on lo)"), "{detail}");
    f.write_config(&config(fam, &ab(), ""))?;
    let out = f.reload_cli()?;
    assert!(!out.status.success(), "reload refused: {}", polywan::output_text(&out));
    expect_code_in_log(&polywan::output_text(&out), code);
    assert_eq!(a_path(&f.status()?, fam)["state"], "up", "still probed");
    t.router().ip(&format!("addr del {target}/{host} dev lo"))?;
    within_a_second(&t, &f, code, &a, false, "the router's address removed")?;
    t.router().ip(&format!("addr add {inside} dev lan{nodad}"))?;
    within_a_second(&t, &f, code, &a, true, "a target inside the downlink's network")?;
    let detail = finding(&f.status()?, code)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(detail.contains("the network of lan"), "{detail}");
    t.router().ip(&format!("addr del {inside} dev lan"))?;
    within_a_second(&t, &f, code, &a, false, "the downlink's address removed")?;
    // FR-EV-4: the four changes come within 10 s: the first is reported at
    // once, the other three as one event 10 s after it (old `active`, new
    // `ended`, three changes); the status showed each at once.
    t.wait_for("the damped summary", Duration::from_secs(12), || {
        Ok(detection_states(&f, code, &a, cursor)?.len() == 2)
    })?;
    assert_eq!(detection_states(&f, code, &a, cursor)?, ["active", "ended"]);
    let damped: Vec<_> = detection_events(&f, code, cursor)?
        .into_iter()
        .filter(|e| e["object"]["name"] == a.as_str())
        .collect();
    assert_eq!(
        (&damped[0]["changes"], &damped[1]["old"]["state"], &damped[1]["changes"]),
        (
            &serde_json::json!(1),
            &serde_json::json!("active"),
            &serde_json::json!(3)
        ),
        "{damped:#?}"
    );
    Ok(())
}

/// Whether the status shows a finding of `code` for uplink `name` naming
/// `family` (FR-ROUTE-11's objects).
fn of_family(s: &serde_json::Value, code: Code, name: &str, family: Family) -> bool {
    s["findings"]["entries"].as_array().is_some_and(|v| {
        v.iter().any(|x| {
            x["code"] == code.as_str() && x["object"]["name"] == name && x["object"]["family"] == family.to_string()
        })
    })
}

/// AS-98's family cases (FR-ROUTE-11), kill switch off: both lines offer
/// IPv6 (addresses and defaults), the configuration enables IPv4 only:
/// `family_not_enabled` for each, in the status and in online
/// `check-config`; IPv6 enabled on B: `line_family_unused` for A only.
#[test]
#[ignore = "needs root and network namespaces"]
fn as98_a_family_offered_but_not_enabled() -> Result<()> {
    let t = topology();
    let mut f = t.prepare_polywan(&config(Family::V4, &ab(), ""))?;
    let checked = polywan::output_text(&f.cli_config(&["check-config"])?);
    expect_code_in_log(&checked, Code::FamilyNotEnabled);
    f.start(&t)?;
    f.wait_installed(&t)?;
    let ipv6 = |s: &serde_json::Value, name: &str, code: Code| of_family(s, code, name, Family::V6);
    f.wait_status(&t, "family_not_enabled for a and b", Duration::from_secs(3), |s| {
        ipv6(s, "a", Code::FamilyNotEnabled) && ipv6(s, "b", Code::FamilyNotEnabled)
    })
    .with_context(|| format!("status: {}", f.status().unwrap_or_default()))?;
    let s = f.status()?;
    let detail = finding(&s, Code::FamilyNotEnabled)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default();
    assert!(
        detail.starts_with("To use IPv6 with PolyWAN, add an [uplink.ipv6] section to each line that offers it"),
        "{detail}"
    );
    let b = UplinkSpec::new(Uplink::B).path(Family::V6, "");
    let both = polywan::config(
        &[UplinkSpec::new(Uplink::A)],
        &[Family::V4],
        &HealthSpec::fast(),
        "",
        "",
    );
    // A with IPv4 only, B with both families.
    let b_only = polywan::config(&[b], &Family::ALL, &HealthSpec::fast(), "", "");
    let text = format!(
        "{}{}",
        both.split("[health]").next().unwrap_or_default(),
        b_only
            .split_once("[[uplink]]")
            .map(|(_, r)| format!("[[uplink]]{r}"))
            .unwrap_or_default()
    );
    f.reload_with(&text)?;
    f.wait_status(&t, "line_family_unused for a only", Duration::from_secs(3), |s| {
        ipv6(s, "a", Code::LineFamilyUnused)
            && !ipv6(s, "b", Code::LineFamilyUnused)
            && !ipv6(s, "a", Code::FamilyNotEnabled)
    })
    .with_context(|| format!("status: {}", f.status().unwrap_or_default()))?;
    Ok(())
}

/// AS-98's CLAT cases (FR-DISC-10) with NetworkManager's shape as a
/// stand-in (measured on 1.58.1: `192.0.0.5/32` on the line and `default
/// via inet6 ROUTER dev LINE metric NATIVE+1`): A's native IPv4 default
/// removed (its DHCP client paused) and the translated one added. With B's
/// IPv4 path usable the remedy names B; with B's IPv4 default gone too,
/// IPv4-only sites are unreachable through A and the remedy offers to
/// remove [uplink.ipv4]; A not ready meanwhile; IPv6 only enabled on A
/// raises no `family_not_enabled` for its IPv4. A native default back
/// clears it. The kill-switch variant of the text is a unit test's.
#[test]
#[ignore = "needs root and network namespaces"]
fn as98_ipv4_only_through_translation() -> Result<()> {
    let t = topology();
    let f = t.start_polywan(&polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, Family::V4)?;
    let router = t
        .ns(Node::IspA)
        .ip("-6 -o addr show dev wan scope link")?
        .split_whitespace()
        .skip_while(|w| *w != "inet6")
        .nth(1)
        .and_then(|a| a.split('/').next())
        .map(str::to_owned)
        .context("provider A's link-local address")?;
    let code = Code::ClatUnsupported;
    let a = a_object(Family::V4);
    let cursor = f.latest_event()?;
    t.dhcp_pause(Uplink::A)?;
    // An IPv6-only network gives no lease: its address goes too.
    let lease = global_address(&t, Family::V4, "wana")?;
    t.router().ip(&format!("addr del {lease} dev wana"))?;
    t.router().ip("addr add 192.0.0.5/32 dev wana noprefixroute")?;
    // Its default may have gone with the address.
    t.router().sh("ip -4 route del default dev wana 2>/dev/null; true")?;
    t.router().ip(&format!(
        "-4 route add default via inet6 {router} dev wana metric 101 src 192.0.0.5"
    ))?;
    within_a_second(&t, &f, code, &a, true, "IPv4 only through translation on A")?;
    let detail = |f: &Polywan| -> Result<String> {
        let s = f.status()?;
        expect_code(&s, Code::ClatUnsupported);
        Ok(finding(&s, code)
            .and_then(|x| x["detail"].as_str())
            .unwrap_or_default()
            .to_owned())
    };
    let d = detail(&f)?;
    assert!(
        d.starts_with(
            "IPv4 traffic uses b while a offers IPv4 only through translation. Why: a's network is IPv6-only"
        ),
        "{d}"
    );
    // No IPv4 path (its reason, `address_lost` here, is not the subject).
    f.wait_path_where(&t, "a", Family::V4, "not ready", Duration::from_secs(3), |p| {
        p["ready"] == false
    })?;
    // B's IPv4 path gone too.
    t.dhcp_pause(Uplink::B)?;
    t.router().ip("route del default dev wanb")?;
    f.wait_status(&t, "the other remedy", Duration::from_secs(3), |s| {
        finding(s, code)
            .and_then(|x| x["detail"].as_str())
            .is_some_and(|d| d.starts_with("IPv4-only sites are unreachable through a. To let the system route IPv4 through a's translation, remove [uplink.ipv4] from every line"))
    })
    .with_context(|| format!("status: {}", f.status().unwrap_or_default()))?;
    // IPv6 only: no family_not_enabled for A's IPv4 (B still holds its
    // IPv4 address and is reported).
    let v6 = polywan::config(&ab(), &[Family::V6], &HealthSpec::fast(), "", "");
    f.reload_with(&v6)?;
    f.wait_status(&t, "b's IPv4 reported, not a's", Duration::from_secs(3), |s| {
        let named = |n: &str| of_family(s, Code::FamilyNotEnabled, n, Family::V4);
        named("b") && !named("a") && finding(s, code).is_none()
    })
    .with_context(|| format!("status: {}", f.status().unwrap_or_default()))?;
    // Both families again, A's native default back: cleared.
    f.reload_with(&polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", ""))?;
    t.dhcp_resume(Uplink::A)?;
    t.dhcp_resume(Uplink::B)?;
    // Resumed, A's client waits for its renewal time (a minute after the
    // pause's renewal): renewed now, it puts back its address and default.
    t.dhcp_renew(Uplink::A)?;
    f.wait_status(&t, "cleared by a native default", Duration::from_secs(20), |s| {
        finding(s, code).is_none()
    })
    .with_context(|| format!("status: {}", f.status().unwrap_or_default()))?;
    // The end is damped (FR-EV-4) when it follows the appearance within
    // 10 s: reported once those have passed.
    t.wait_for("the end reported", Duration::from_secs(12), || {
        Ok(detection_states(&f, code, &a, cursor)?.last().map(String::as_str) == Some("ended"))
    })?;
    let states = detection_states(&f, code, &a, cursor)?;
    assert_eq!(states.first().map(String::as_str), Some("active"), "{states:?}");
    assert_eq!(states.last().map(String::as_str), Some("ended"), "{states:?}");
    Ok(())
}

// Probe scheduling (FR-PROBE-4, AS-80).

/// The starts of the probe rounds of `uplink` in the frames its provider
/// received: echo requests to the default targets, grouped in bursts (a
/// round sends to every target at once; a burst starts 300 ms or more
/// after the previous frame). Only rounds whose targets all reply are
/// one burst each: a lost attempt's retry is a burst too.
fn bursts(frames: &[(Uplink, testbed::capture::Packet)], uplink: Uplink, fam: Family) -> Vec<u64> {
    let targets = plan::probe_targets(fam);
    let request = if fam == Family::V4 { 8 } else { 128 };
    let mut starts: Vec<u64> = Vec::new();
    let mut last = None;
    for (_, p) in frames
        .iter()
        .filter(|(u, p)| *u == uplink && p.icmp_type == Some(request) && p.dst.is_some_and(|d| targets.contains(&d)))
    {
        if last.is_none_or(|l| p.ms >= l + 300) {
            starts.push(p.ms);
        }
        last = Some(p.ms);
    }
    starts
}

/// How much closer than their period two rounds' first frames may be. The
/// daemon counts a period from a round's start, and the first frame leaves
/// a little later: usually by less than 0.5 ms, by 9 ms at most where it was
/// measured. A longer delay in the earlier round makes the frames closer
/// than the starts: 15 ms closer than the period, once, on a saturated CPU.
/// `schedule::tests` checks the exact deadlines.
const FIRST_FRAME_LAG_MS: u64 = 50;

/// AS-80 with the default timers: B (priority 2) is standby and probed
/// every `standby_interval` (60 s) while A (priority 1) is probed every
/// `interval` (5 s); when A fails silently, A's first failed round probes
/// B at once (within ε = 100 ms of its end), A goes `down` within 9.1 s of
/// the failure and the active set follows within 1 s more; B, now in use,
/// is probed at the normal cadence. Starts measured on the frames the
/// providers received.
#[test]
#[ignore = "needs root and network namespaces"]
fn as80_standby_cadence_suspicion_and_failover() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let ups = [UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B).priority(Some(2))];
    let mut egress = t.capture_uplinks()?;
    let f = t.start_polywan(&polywan::config(&ups, &[fam], &HealthSpec::defaults(), "", ""))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana"], Duration::from_secs(10))?;
    f.wait_path_where(
        &t,
        "b",
        fam,
        "standby at the standby cadence",
        Duration::from_secs(10),
        |p| p["probing"]["role"] == "standby" && p["probing"]["cadence"] == "standby",
    )?;
    f.wait_path_where(
        &t,
        "a",
        fam,
        "in use at the normal cadence",
        Duration::from_secs(10),
        |p| p["probing"]["role"] == "in_use" && p["probing"]["cadence"] == "normal",
    )?;
    // Two standby rounds of B, 60 s apart, and A's every 5 s meanwhile.
    std::thread::sleep(Duration::from_secs(62));
    let frames = egress.packets()?;
    let (a, b) = (bursts(&frames, Uplink::A, fam), bursts(&frames, Uplink::B, fam));
    anyhow::ensure!(b.len() == 2, "B's standby rounds {b:?}");
    let gap = b[1] - b[0];
    anyhow::ensure!(
        (60_000 - FIRST_FRAME_LAG_MS..=60_150).contains(&gap),
        "B's rounds {gap} ms apart: {b:?}"
    );
    for w in a.windows(2).skip(1) {
        let gap = w[1] - w[0];
        anyhow::ensure!(
            (5_000 - FIRST_FRAME_LAG_MS..=5_150).contains(&gap),
            "A's rounds {gap} ms apart: {a:?}"
        );
    }
    let s = f.status()?;
    let probing = &polywan::path(&s, "b", fam)["probing"];
    anyhow::ensure!(probing["rounds"]["standby"] == 2, "{probing}");
    // A fails silently.
    let mark = egress.mark()?;
    let failed = Instant::now();
    t.upstream_down(Uplink::A)?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(15))?;
    let took = failed.elapsed();
    anyhow::ensure!(took <= Duration::from_millis(10_100), "active set after {took:?}");
    f.wait_path_where(&t, "b", fam, "in use", Duration::from_secs(2), |p| {
        p["probing"]["role"] == "in_use" && p["probing"]["cadence"] == "normal"
    })?;
    std::thread::sleep(Duration::from_secs(11));
    let frames = egress.since(&mark)?;
    let (a, b) = (bursts(&frames, Uplink::A, fam), bursts(&frames, Uplink::B, fam));
    // A's first failed round starts a[0]; its retries 1 s later; its fast
    // round 2 s after it (F = 2 s), then `down`.
    let first = *a.first().context("A's rounds after the failure")?;
    let immediate = *b.first().context("B's rounds after the failure")?;
    // Both captures on the kernel's clock (measured 4 to 5 ms after the
    // round's 2 s from its first frame); the round's timer starts a little
    // before that frame leaves.
    let after = immediate as i64 - (first as i64 + 2_000);
    anyhow::ensure!(
        (-20..=100).contains(&after),
        "B's immediate round {immediate} ms, A's failed round from {first} ms: {a:?} {b:?}"
    );
    // Then at the normal cadence: the round A's `down` started, and 5 s
    // apart from there.
    let normal: Vec<u64> = b.windows(2).map(|w| w[1] - w[0]).collect();
    anyhow::ensure!(
        normal
            .last()
            .is_some_and(|g| (5_000 - FIRST_FRAME_LAG_MS..=5_150).contains(g)),
        "B's rounds after the failure {b:?}"
    );
    let s = f.status()?;
    let probing = &polywan::path(&s, "b", fam)["probing"];
    anyhow::ensure!(probing["rounds"]["immediate"].as_u64() >= Some(1), "{probing}");
    t.upstream_up(Uplink::A)?;
    Ok(())
}

/// AS-80's suspend, injected (the real one runs at the vm level): a resume
/// cancels the round running (no failure, no sample), and once the view is
/// resynchronised every ready path is probed, B's standby path long before
/// its next standby round. A's rounds run their 2 s to completion (a
/// quality gate, one target dropped) so that one is running at the resume.
#[test]
#[ignore = "needs root and network namespaces"]
fn as80_injected_resume_cancels_the_running_round_and_probes_every_path() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let ups = [UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B).priority(Some(2))];
    let health = HealthSpec::defaults().with("[health.quality]\nmax_rtt = \"5s\"\n");
    let target = plan::PROBE_TARGETS_V4[0];
    t.provider_rules(Uplink::A, &[format!("ip daddr {target} icmp type echo-request drop")])?;
    let mut egress = t.capture_uplinks()?;
    let mut f = t.prepare_polywan(&polywan::config(&ups, &[fam], &health, "", ""))?;
    let suspend = t.dir().join("suspend");
    std::fs::write(&suspend, "0")?;
    f.set_env("POLYWAN_TEST_SUSPEND_FILE", &suspend.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_path_where(&t, "b", fam, "standby", Duration::from_secs(10), |p| {
        p["probing"]["role"] == "standby"
    })?;
    std::thread::sleep(Duration::from_secs(8));
    // During one of A's rounds, started at `round` (the captures' times).
    let mark = egress.mark()?;
    let mut round = 0;
    // The dropped target's request is sent again 1 s into the round: without
    // it, every burst is a round's start.
    t.wait_for("one of A's rounds", Duration::from_secs(6), || {
        let mut frames = egress.since(&mark)?;
        frames.retain(|(_, p)| p.dst != Some(target.into()));
        let a = bursts(&frames, Uplink::A, fam);
        round = a.first().copied().unwrap_or_default();
        Ok(!a.is_empty())
    })?;
    std::thread::sleep(Duration::from_millis(500));
    std::fs::write(&suspend, "10000")?;
    f.wait_log(&t, "resumed from a suspend", 1, Duration::from_secs(2))?;
    f.wait_log(&t, "uplink=1 family=ipv4 canceled=", 1, Duration::from_secs(2))?;
    f.wait_log(&t, "resume: ready paths probed waiting=0", 1, Duration::from_secs(3))?;
    std::thread::sleep(Duration::from_secs(3));
    // The resume is seen within 1 s of the injection, 500 ms into A's
    // round; B's next standby round would be about a minute later.
    let b = bursts(&egress.since(&mark)?, Uplink::B, fam);
    let at = b.iter().find(|ms| **ms > round).map(|ms| ms - round);
    anyhow::ensure!(
        at.is_some_and(|ms| (500..=2_500).contains(&ms)),
        "B probed at the resume, {at:?} ms after A's round: {b:?}"
    );
    let s = f.status()?;
    let a_path = &polywan::path(&s, "a", fam);
    anyhow::ensure!(
        a_path["state"] == "up" && a_path["probing"]["failed_rounds"] == 0,
        "the cancelled round is no failure: {a_path}"
    );
    Ok(())
}

/// The daemon log's times (milliseconds of the day, UTC) of the lines that
/// contain `needle`, in order.
fn log_times(log: &str, needle: &str) -> Vec<u64> {
    log.lines()
        .filter(|l| l.contains(needle))
        .filter_map(|l| {
            let t = l.get(11..23)?;
            let n = |r: std::ops::Range<usize>| t.get(r)?.parse::<u64>().ok();
            Some(((n(0..2)? * 60 + n(3..5)?) * 60 + n(6..8)?) * 1000 + n(9..12)?)
        })
        .collect()
}

/// AS-05's standby case and AS-80's slow cases, with the default timers:
/// B (priority 2, standby) failing silently goes `down` within
/// `standby_interval + (fall − 1) × (F + ε) + timeout × attempts` (64.1 s);
/// working again, it recovers at the standby cadence within
/// `rise × standby_interval + timeout × attempts` (182 s) of that moment,
/// plus ε per round; then, dead again right after one of its standby
/// rounds (believed `up`), it takes over at once when A fails and goes
/// `down` within ε + (fall − 1) × (F + ε) + timeout × attempts = 4.2 s of
/// the trigger (A's first failed round, which probes it at once).
#[test]
#[ignore = "needs root and network namespaces"]
fn as80_standby_line_failing_recovering_and_entering_use_dead() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let ups = [UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B).priority(Some(2))];
    let mut egress = t.capture_uplinks()?;
    let mut f = t.prepare_polywan(&polywan::config(&ups, &[fam], &HealthSpec::defaults(), "", ""))?;
    f.set_env("POLYWAN_LOG", "debug");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana"], Duration::from_secs(10))?;
    let b_up = |p: &serde_json::Value| p["state"] == "up" && p["probing"]["role"] == "standby";
    f.wait_path_where(&t, "b", fam, "standby and up", Duration::from_secs(10), b_up)?;
    // B fails silently while standby.
    let failed = Instant::now();
    t.upstream_down(Uplink::B)?;
    f.wait_path_where(&t, "b", fam, "down", Duration::from_secs(80), |p| p["state"] == "down")?;
    let took = failed.elapsed();
    anyhow::ensure!(took <= Duration::from_millis(64_100 + 300), "B down after {took:?}");
    // B works again: `rise` passed standby rounds.
    let working = Instant::now();
    t.upstream_up(Uplink::B)?;
    f.wait_path_where(&t, "b", fam, "up again", Duration::from_secs(200), |p| {
        p["state"] == "up"
    })?;
    let took = working.elapsed();
    anyhow::ensure!(
        took <= Duration::from_millis(182_000 + 300),
        "B recovered after {took:?}"
    );
    let s = f.status()?;
    anyhow::ensure!(
        polywan::path(&s, "b", fam)["probing"]["cadence"] == "standby",
        "B recovered at the standby cadence: {s}"
    );
    // B dies right after one of its standby rounds, then A fails.
    let mark = egress.mark()?;
    t.wait_for("one of B's standby rounds", Duration::from_secs(65), || {
        Ok(!bursts(&egress.since(&mark)?, Uplink::B, fam).is_empty())
    })?;
    std::thread::sleep(Duration::from_millis(500));
    t.upstream_down(Uplink::B)?;
    let cursor = f.latest_event()?;
    t.upstream_down(Uplink::A)?;
    f.wait_path_where(&t, "b", fam, "down", Duration::from_secs(15), |p| p["state"] == "down")?;
    let log = f.log();
    let a_failed = log_times(&log, "probe round uplink=1 family=ipv4 passed=false");
    let b_down = log_times(&log, "uplink=2 family=ipv4 from=Up to=Down");
    let (Some(trigger), Some(down)) = (a_failed.first(), b_down.last()) else {
        anyhow::bail!("A's failed rounds {a_failed:?}, B's down {b_down:?}");
    };
    let took = down.saturating_sub(*trigger);
    anyhow::ensure!(took <= 4_200, "B down {took} ms after A's first failed round");
    // B was used at once on A's failure: the active set never waited for
    // a fresh round of B.
    let changes = f.events_json(cursor)?;
    anyhow::ensure!(changes.iter().any(|e| e["type"] == "active_set_changed"), "{changes:?}");
    t.upstream_up(Uplink::A)?;
    t.upstream_up(Uplink::B)?;
    Ok(())
}

/// AS-80: a drained line is standby, its undrain making it in use starts
/// its round at once (within ε of the command's return here); under
/// `all_down_policy = "keep"` with every candidate `down`, every candidate
/// is in use and probed at the normal cadence.
#[test]
#[ignore = "needs root and network namespaces"]
fn as80_drain_undrain_and_every_candidate_down() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let ups = [UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B).priority(Some(2))];
    let mut egress = t.capture_uplinks()?;
    let config = polywan::config(&ups, &[fam], &HealthSpec::defaults(), "all_down_policy = \"keep\"", "");
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana"], Duration::from_secs(10))?;
    polywan::succeeded(f.drain("a", true, true)?)?;
    f.wait_path_where(&t, "a", fam, "drained: standby", Duration::from_secs(3), |p| {
        p["probing"]["role"] == "standby" && p["probing"]["cadence"] == "standby"
    })?;
    f.wait_path_where(&t, "b", fam, "in use", Duration::from_secs(3), |p| {
        p["probing"]["role"] == "in_use"
    })?;
    // Past A's last round at the normal cadence.
    std::thread::sleep(Duration::from_secs(6));
    let mark = egress.mark()?;
    let undrained = Instant::now();
    polywan::succeeded(f.drain("a", false, false)?)?;
    let returned = undrained.elapsed();
    t.wait_for("A's round after the undrain", Duration::from_secs(1), || {
        Ok(!bursts(&egress.since(&mark)?, Uplink::A, fam).is_empty())
    })?;
    let a = bursts(&egress.since(&mark)?, Uplink::A, fam);
    // Within 1 s of the command, where A's next standby round was about
    // 55 s away.
    anyhow::ensure!(a.len() == 1, "one round of A after the undrain: {a:?} ({returned:?})");
    f.wait_path_where(&t, "a", fam, "in use", Duration::from_secs(2), |p| {
        p["probing"]["role"] == "in_use" && p["probing"]["rounds"]["immediate"].as_u64() >= Some(1)
    })?;
    // Every candidate down under "keep": every one in use.
    t.upstream_down(Uplink::A)?;
    t.upstream_down(Uplink::B)?;
    for u in ["a", "b"] {
        f.wait_path_where(
            &t,
            u,
            fam,
            "down and in use, normal cadence",
            Duration::from_secs(80),
            |p| p["state"] == "down" && p["probing"]["role"] == "in_use" && p["probing"]["cadence"] == "normal",
        )?;
    }
    t.upstream_up(Uplink::A)?;
    t.upstream_up(Uplink::B)?;
    Ok(())
}

/// A's path changes of state after `after`, as `from -> to (reason)`.
fn a_changes(f: &Polywan, fam: Family, after: u64) -> Result<Vec<String>> {
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    Ok(f.events_json(after)?
        .into_iter()
        .filter(|e| e["type"] == "path_state_changed" && e["object"]["name"] == a_object(fam).as_str())
        .map(|e| format!("{} -> {} ({})", text(&e["old"]), text(&e["new"]), text(&e["reason"])))
        .collect())
}

/// Waits for A's change of state `change` (`from -> to (reason)`) after
/// `cursor`.
fn wait_a(f: &Polywan, fam: Family, cursor: u64, change: &str, timeout: Duration) -> Result<Duration> {
    f.wait_event(
        cursor,
        "path_state_changed",
        &format!("uplink a {fam}: {change}"),
        1,
        timeout,
    )
}

/// A's changes of state and the daemon's lines about readiness and the
/// roaming hold, for a failure's context.
fn hold_report(f: &Polywan, fam: Family, cursor: u64) -> String {
    let log: Vec<String> = f
        .log()
        .lines()
        .filter(|l| l.contains("roaming") || l.contains("carrier") || l.contains("path discovery changed"))
        .map(str::to_owned)
        .collect();
    format!(
        "{fam}: changes {:?}\nevents {:?}\nlog:\n{}",
        a_changes(f, fam, cursor).unwrap_or_default(),
        f.events_json(cursor).unwrap_or_default(),
        log.join("\n")
    )
}

/// One carrier loss of A for `gap`, `during` run while it lasts; returns
/// the event cursor from before the loss.
fn carrier_loss(t: &Topology, f: &Polywan, gap: Duration, during: impl FnOnce() -> Result<()>) -> Result<u64> {
    let cursor = f.latest_event()?;
    let lost = Instant::now();
    t.carrier_down(Uplink::A)?;
    during()?;
    std::thread::sleep(gap.saturating_sub(lost.elapsed()));
    t.carrier_up(Uplink::A)?;
    Ok(cursor)
}

/// Waits for A's return `up` by the roaming hold after `cursor`, A back
/// among the balancing members within 1 s of it (FR-DISC-5).
fn wait_restored(t: &Topology, f: &Polywan, fam: Family, cursor: u64) -> Result<()> {
    wait_a(f, fam, cursor, "down -> up (carrier_restored)", Duration::from_secs(3))
        .with_context(|| hold_report(f, fam, cursor))?;
    wait_members(t, fam, &["wana", "wanb"], Duration::from_secs(1))?;
    Ok(())
}

/// Waits for A `up` again by `rise` passed rounds after `cursor`, never by
/// the roaming hold.
fn wait_risen(f: &Polywan, fam: Family, cursor: u64, what: &str) -> Result<()> {
    wait_a(f, fam, cursor, "down -> up (probes_recovered)", Duration::from_secs(15))
        .with_context(|| format!("{what}: {}", hold_report(f, fam, cursor)))?;
    let changes = a_changes(f, fam, cursor)?;
    assert!(
        !changes.iter().any(|c| c.contains("carrier_restored")),
        "{fam} {what}: no roaming hold: {changes:?}"
    );
    Ok(())
}

/// How long a path that returned through the roaming hold must be `up`
/// before a loss is held again, under the test hook
/// `POLYWAN_TEST_HOLD_REPEAT_MS`: a minute for users (`hold::REPEAT_MS`,
/// covered by `hold`'s unit tests). Short enough that A's paused DHCPv4
/// lease (2 minutes) outlasts the scenarios that wait for it.
const HOLD_REPEAT: Duration = Duration::from_secs(10);

/// The daemon with `config` and the hold's [`HOLD_REPEAT`].
fn start_short_repeat(t: &Topology, config: &str) -> Result<Polywan> {
    let mut f = t.prepare_polywan(config)?;
    f.set_env("POLYWAN_TEST_HOLD_REPEAT_MS", &HOLD_REPEAT.as_millis().to_string());
    f.start(t)?;
    Ok(f)
}

per_family!(as81_short_carrier_losses_return_at_once);

/// AS-81 (FR-HEALTH-3): A's carrier dropped for 0.3 s and for 3 s with its
/// addresses and gateway untouched: A's routes withdrawn within 1 s of the
/// loss, A `up` at once with `carrier_restored` and back among the
/// balancing members within 1 s; its immediate round passes and keeps it.
/// Once A has returned through the hold, a loss before A has been `up` a
/// minute ([`HOLD_REPEAT`] here) without interruption needs `rise`: the 3 s loss runs first 5 s
/// after the 0.3 s one's return, then once A has been `up` that long since its `rise`.
fn as81_short_carrier_losses_return_at_once(fam: Family) -> Result<()> {
    let t = topology();
    if fam == Family::V4 {
        // udhcpc's renewal replaces A's default route every minute.
        t.dhcp_pause(Uplink::A)?;
    }
    let f = start_short_repeat(&t, &config(fam, &ab(), ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let mut returned = Instant::now();
    for gap in [Duration::from_millis(300), Duration::from_secs(3)] {
        if gap >= Duration::from_secs(1) {
            // Within the repeat, 5 s after the return: no hold.
            std::thread::sleep(Duration::from_secs(5).saturating_sub(returned.elapsed()));
            let cursor = carrier_loss(&t, &f, gap, || Ok(()))?;
            wait_risen(&f, fam, cursor, "within the repeat of the last return")?;
            assert!(
                f.log()
                    .contains("after less than a minute up since the line last came back")
            );
            // The repeat `up` since the `rise`, on the safe side: counted
            // from when the change was seen.
            std::thread::sleep(HOLD_REPEAT);
        }
        let cursor = carrier_loss(&t, &f, gap, || {
            if gap >= Duration::from_secs(1) {
                wait_members(&t, fam, &["wanb"], Duration::from_secs(1))?;
            }
            Ok(())
        })?;
        wait_restored(&t, &f, fam, cursor)?;
        returned = Instant::now();
        // The deciding round and the next ones pass.
        std::thread::sleep(Duration::from_secs(3));
        let changes = a_changes(&f, fam, cursor)?;
        assert_eq!(
            changes,
            ["up -> down (carrier_lost)", "down -> up (carrier_restored)"],
            "{fam} {gap:?}"
        );
        assert_eq!(a_path(&f.status()?, fam)["state"], "up");
        assert!(f.log().contains("carrier restored within the roaming hold"));
    }
    if fam == Family::V4 {
        t.dhcp_resume(Uplink::A)?;
    }
    Ok(())
}

per_family!(as81_the_deciding_round_fails);

/// AS-81: the targets dropped during the loss: A `up` at once at the
/// return, its immediate round fails and takes it `down` at once
/// (`probe_failed`, without `fall`); with the echoes to one of A's targets
/// dropped instead, a round that passes reachability but violates
/// `max_loss` (RTT needs more replies than a round gives):
/// `quality_degraded`. Between the two, with A back by
/// `rise` after its held return: a loss over a minute ([`HOLD_REPEAT`]
/// here) after that return but less than that after the `rise` needs
/// `rise`.
fn as81_the_deciding_round_fails(fam: Family) -> Result<()> {
    let t = topology();
    if fam == Family::V4 {
        t.dhcp_pause(Uplink::A)?;
    }
    // One round's samples evaluate the gates: the window starts empty at
    // the return (FR-PROBE-5).
    let health = HealthSpec::fast().with("quality_min_samples = 1\n[health.quality]\nmax_loss = 0.2\n");
    let mut f = start_short_repeat(&t, &polywan::config(&ab(), &[fam], &health, "", ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || t.upstream_down(Uplink::A))?;
    wait_restored(&t, &f, fam, cursor)?;
    let restored = Instant::now();
    wait_a(&f, fam, cursor, "up -> down (probe_failed)", Duration::from_secs(3))?;
    // One round (two attempts of 300 ms), not `fall` rounds.
    let took = restored.elapsed();
    assert!(took <= Duration::from_millis(1_500), "{fam}: down after {took:?}");
    // A `down` long enough that its `rise` ends well over the repeat after
    // the return.
    std::thread::sleep((HOLD_REPEAT * 2).saturating_sub(restored.elapsed()));
    t.upstream_up(Uplink::A)?;
    // The window of lost samples clears, then `rise`.
    f.wait_path_where(&t, "a", fam, "up", Duration::from_secs(30), |p| p["state"] == "up")?;
    let risen = Instant::now();
    // Over the repeat since the held return, under it since the `rise`.
    std::thread::sleep((HOLD_REPEAT + Duration::from_secs(1)).saturating_sub(restored.elapsed()));
    let up = risen.elapsed();
    anyhow::ensure!(up <= HOLD_REPEAT / 2, "{fam}: A up {up:?} already");
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || Ok(()))?;
    wait_risen(&f, fam, cursor, "up less than the repeat since its rise")?;
    // The repeat `up` since this `rise`, for the next hold.
    std::thread::sleep(HOLD_REPEAT);
    // The echoes to one target dropped during the loss.
    let drop = format!(
        "{} daddr {} {} type echo-request drop",
        ip(fam),
        plan::probe_targets(fam)[0],
        icmp(fam)
    );
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || t.provider_rules(Uplink::A, &[drop]))?;
    wait_restored(&t, &f, fam, cursor)?;
    wait_a(&f, fam, cursor, "up -> down (quality_degraded)", Duration::from_secs(3)).with_context(|| {
        format!(
            "{}\n{}",
            hold_report(&f, fam, cursor),
            a_path(&f.status().unwrap_or_default(), fam)
        )
    })?;
    t.provider_rules(Uplink::A, &[])?;
    f.stop()?;
    if fam == Family::V4 {
        t.dhcp_resume(Uplink::A)?;
    }
    Ok(())
}

per_family!(as81_losses_that_need_rise);

/// AS-81: every other case needs `rise` passed rounds: a carrier loss of
/// 6 s; one during which an address of A, or A's default route, is removed
/// and added again with the same value; one spanning a suspend of 10 s
/// (injected: the hold is measured on `CLOCK_BOOTTIME`); and a path `down`
/// before the loss.
fn as81_losses_that_need_rise(fam: Family) -> Result<()> {
    let t = topology();
    hold_line(&t, fam)?;
    let steps = Steps::new(&t, fam)?;
    // An address of A besides its source, removed and added again below.
    let extra = match fam {
        Family::V4 => "192.0.2.250/24",
        Family::V6 => "2001:db8:a:ffff::10/64",
    };
    let nodad = if fam == Family::V6 { " nodad" } else { "" };
    let mut f = t.prepare_polywan(&config(fam, &ab(), ""))?;
    let suspend = t.dir().join("suspend");
    std::fs::write(&suspend, "0")?;
    f.set_env("POLYWAN_TEST_SUSPEND_FILE", &suspend.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    steps.ip(&t, &format!("addr add {extra} dev wana{nodad}"))?;
    wait_up(&t, &f, fam)?;
    std::thread::sleep(Duration::from_secs(2));
    wait_up(&t, &f, fam)?;
    // 6 s.
    let cursor = carrier_loss(&t, &f, Duration::from_secs(6), || Ok(()))?;
    wait_risen(&f, fam, cursor, "6 s")?;
    // An address removed and added again.
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || {
        std::thread::sleep(Duration::from_millis(200));
        steps.ip(&t, &format!("addr del {extra} dev wana"))?;
        steps.ip(&t, &format!("addr add {extra} dev wana{nodad}"))?;
        Ok(())
    })?;
    wait_risen(&f, fam, cursor, "address removed and added again")?;
    // The same at once after the loss: one episode, no second hold.
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || {
        steps.ip(&t, &format!("addr del {extra} dev wana"))?;
        steps.ip(&t, &format!("addr add {extra} dev wana{nodad}"))?;
        Ok(())
    })?;
    wait_risen(&f, fam, cursor, "address removed and added again at once")?;
    // The default route removed and added again.
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || {
        std::thread::sleep(Duration::from_millis(200));
        steps.ip(&t, &format!("route del default via {} dev wana", steps.gw))?;
        steps.ip(&t, &format!("route append default via {} dev wana", steps.gw))?;
        Ok(())
    })?;
    wait_risen(&f, fam, cursor, "default route removed and added again")?;
    // The same at once after the loss, before any pass can run (the
    // hold starts at the loss's notification).
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || {
        steps.ip(&t, &format!("route del default via {} dev wana", steps.gw))?;
        steps.ip(&t, &format!("route append default via {} dev wana", steps.gw))?;
        Ok(())
    })?;
    wait_risen(&f, fam, cursor, "default route removed and added again at once")?;
    // A suspend of 10 s during a loss of 1 s on the monotonic clock.
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || {
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(&suspend, "10000")?;
        Ok(())
    })?;
    wait_risen(&f, fam, cursor, "suspend of 10 s")?;
    // Down before the loss.
    t.upstream_down(Uplink::A)?;
    f.wait_path_where(&t, "a", fam, "down", Duration::from_secs(10), |p| p["state"] == "down")?;
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || Ok(()))?;
    std::thread::sleep(Duration::from_secs(1));
    t.upstream_up(Uplink::A)?;
    wait_risen(&f, fam, cursor, "down before the loss")?;
    steps.ip(&t, &format!("addr del {extra} dev wana"))?;
    f.stop()?;
    if fam == Family::V4 {
        t.dhcp_resume(Uplink::A)?;
    }
    Ok(())
}

per_family!(as81_static_gateways);

/// AS-81 with a static gateway: on-link, the hold applies; with its
/// covering connected route removed during the loss (and added again),
/// `rise`.
fn as81_static_gateways(fam: Family) -> Result<()> {
    let t = topology();
    hold_line(&t, fam)?;
    let gw = gateway(&t, fam, Uplink::A)?;
    let onlink = [
        UplinkSpec::new(Uplink::A).path(fam, &format!("gateway = \"{gw}\"\ngateway_onlink = true")),
        UplinkSpec::new(Uplink::B),
    ];
    let mut f = t.start_polywan(&config(fam, &onlink, ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || Ok(()))?;
    wait_restored(&t, &f, fam, cursor)?;
    f.stop()?;
    // The connected route of A that covers the gateway (IPv6's is
    // link-local), as the kernel shows it.
    let link_local = gw.starts_with("fe80");
    let connected = t
        .router()
        .ip(&format!("{} route show dev wana proto kernel", fam.flag()))?
        .lines()
        .find(|l| l.starts_with("fe80") == link_local)
        .map(|l| format!("{} dev wana proto kernel", l.trim().trim_end_matches(" linkdown")))
        .context("A's connected route")?;
    let prefix = connected.split_whitespace().next().unwrap_or_default().to_owned();
    let covered = [
        UplinkSpec::new(Uplink::A).path(fam, &format!("gateway = \"{gw}\"")),
        UplinkSpec::new(Uplink::B),
    ];
    f.write_config(&config(fam, &covered, ""))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || {
        std::thread::sleep(Duration::from_millis(200));
        let r = t.router();
        // Every route of the prefix through A, then the kernel's again.
        while !r
            .ip(&format!("{} route show {prefix} dev wana", fam.flag()))?
            .trim()
            .is_empty()
        {
            r.ip(&format!("{} route del {prefix} dev wana", fam.flag()))?;
        }
        r.ip(&format!("{} route replace {connected}", fam.flag()))?;
        Ok(())
    })?;
    wait_risen(&f, fam, cursor, "connected route removed and added again")?;
    f.stop()?;
    if fam == Family::V4 {
        t.dhcp_resume(Uplink::A)?;
    }
    Ok(())
}

per_family!(as98_ping_unanswered);

/// AS-98's `ping_unanswered` (FR-PROBE-6): provider A drops ICMP echo but
/// completes TCP handshakes on port 443 (the internet node serves it on the
/// probe targets): A goes `down` and stays so; the diagnostic batch 30 s
/// after the `down` succeeds and the finding appears with the remedy first
/// and the family in its example; ICMP back, A `up` and the finding gone.
/// NetworkManager's portal case runs in m9.
fn as98_ping_unanswered(fam: Family) -> Result<()> {
    let t = topology();
    let f = t.start_polywan(&config(fam, &ab(), ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    let cursor = f.latest_event()?;
    t.provider_rules(Uplink::A, &[format!("{} type echo-request drop", icmp(fam))])?;
    wait_a(&f, fam, cursor, "up -> down (probe_failed)", Duration::from_secs(10))?;
    let down = Instant::now();
    let shown = |s: &serde_json::Value| of_family(s, Code::PingUnanswered, &a_object(fam), fam);
    f.wait_status(&t, "ping_unanswered for a", Duration::from_secs(35), shown)
        .with_context(|| {
            let s = f.status().unwrap_or_default();
            let codes: Vec<&serde_json::Value> = s["findings"]["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| &x["code"])
                .collect();
            let log: Vec<String> = f
                .log()
                .lines()
                .filter(|l| l.contains("batch") || l.contains("state changed"))
                .map(str::to_owned)
                .collect();
            format!("findings {codes:?}, a: {}\n{}", a_path(&s, fam), log.join("\n"))
        })?;
    let took = down.elapsed();
    assert!(
        took >= Duration::from_secs(29) && took <= Duration::from_secs(32),
        "{fam}: the first batch 30 s after down: {took:?}"
    );
    let s = f.status()?;
    expect_code(&s, Code::PingUnanswered);
    let detail = finding(&s, Code::PingUnanswered)
        .and_then(|x| x["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    let example = format!(
        "If a works for you, check it with TCP connections: add tcp: targets for a (for example [uplink.health.{fam}] targets = [\"tcp:"
    );
    assert!(detail.starts_with(&example), "{fam}: {detail}");
    assert_eq!(a_path(&s, fam)["state"], "down", "{fam}: health unchanged");
    t.provider_rules(Uplink::A, &[])?;
    wait_up(&t, &f, fam)?;
    f.wait_status(&t, "ping_unanswered cleared", Duration::from_secs(2), |s| !shown(s))?;
    Ok(())
}

per_family!(as81_beside_a_vpn_default_candidate);

/// AS-81 with a VPN-default candidate in main (FR-DISC-3's retention
/// condition) while A's own default is discovered: the carrier's return,
/// seen before the re-read that clears its routes' flags, neither starts a
/// retention nor ends the hold.
fn as81_beside_a_vpn_default_candidate(fam: Family) -> Result<()> {
    let t = topology();
    if fam == Family::V4 {
        t.dhcp_pause(Uplink::A)?;
    }
    let pki = OvpnPki::new()?;
    let (_server, _client) = openvpn(&t, &pki, fam, OvpnRoutes::None, false)?;
    // A candidate, not main's choice: a higher metric than A's default.
    let vpn = match fam {
        Family::V4 => format!("default via {} dev {VPN} metric 2000", plan::ovpn_server_addr(1, fam)),
        Family::V6 => format!("default dev {VPN} metric 2000"),
    };
    t.router().ip(&format!("{} route add {vpn}", fam.flag()))?;
    let f = t.start_polywan(&config(fam, &ab(), ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    wait_ready(&t, &f, fam, "discovered", Duration::from_secs(5))?;
    let cursor = carrier_loss(&t, &f, Duration::from_secs(1), || Ok(()))?;
    wait_restored(&t, &f, fam, cursor)?;
    let e = edges(&f, fam, cursor)?;
    assert!(e.is_empty(), "{fam}: no retention: {e:?}");
    if fam == Family::V4 {
        t.dhcp_resume(Uplink::A)?;
    }
    Ok(())
}

per_family!(as81_a_single_line_carries_traffic_without_the_hold);

/// AS-81 with A the only line (a laptop on Wi-Fi), under the default
/// `all_down_policy = "ready"`: a loss refused the hold (A `up` less than a
/// minute since its held return) leaves A `down`, yet
/// A is back among the balancing members within 1 s of its carrier's
/// return and carries new connections long before its `rise` (10 rounds
/// here) brings it `up`: the refusal costs a single line no traffic.
fn as81_a_single_line_carries_traffic_without_the_hold(fam: Family) -> Result<()> {
    let t = topology();
    if fam == Family::V4 {
        t.dhcp_pause(Uplink::A)?;
    }
    let only_a = [UplinkSpec::new(Uplink::A)];
    let health = HealthSpec::fast().with("rise = 10\n");
    let f = t.start_polywan(&polywan::config(&only_a, &[fam], &health, "", ""))?;
    f.wait_installed(&t)?;
    wait_up(&t, &f, fam)?;
    wait_members(&t, fam, &["wana"], Duration::from_secs(10))?;
    let cursor = carrier_loss(&t, &f, Duration::from_millis(300), || Ok(()))?;
    wait_a(&f, fam, cursor, "down -> up (carrier_restored)", Duration::from_secs(3))
        .with_context(|| hold_report(&f, fam, cursor))?;
    std::thread::sleep(Duration::from_secs(5));
    // Withdrawn during the loss, so that its return is seen.
    let cursor = carrier_loss(&t, &f, Duration::from_secs(2), || {
        wait_members(&t, fam, &[], Duration::from_secs(1))?;
        Ok(())
    })?;
    let back = Instant::now();
    wait_members(&t, fam, &["wana"], Duration::from_secs(1)).with_context(|| hold_report(&f, fam, cursor))?;
    let r = t.connect_many(Node::Client, fam, 5, 10, false)?;
    let took = back.elapsed();
    assert!(
        r.iter()
            .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::A)),
        "{fam}: {:?}",
        tally(&r)
    );
    assert_eq!(
        a_path(&f.status()?, fam)["state"],
        "down",
        "{fam}: still down after {took:?}"
    );
    assert_eq!(a_changes(&f, fam, cursor)?, ["up -> down (carrier_lost)"], "{fam}");
    wait_a(
        &f,
        fam,
        cursor,
        "down -> up (probes_recovered)",
        Duration::from_secs(20),
    )
    .with_context(|| hold_report(&f, fam, cursor))?;
    if fam == Family::V4 {
        t.dhcp_resume(Uplink::A)?;
    }
    Ok(())
}

/// The `detection_changed` events of `code` after `after`, in order.
fn detection_events(f: &Polywan, code: Code, after: u64) -> Result<Vec<serde_json::Value>> {
    Ok(f.events_json(after)?
        .into_iter()
        .filter(|e| e["type"] == "detection_changed" && e["code"] == code.as_str())
        .collect())
}

/// Whether the status shows a finding of `code`, for any object.
fn shown_at_all(s: &serde_json::Value, code: Code) -> bool {
    finding(s, code).is_some()
}

per_family!(as87_detection_changed_is_damped);

/// AS-87 (FR-EV-4, FR-ROUTE-10; here because this file holds the
/// detections' helpers): the finding `foreign_rule_before_range` (a foreign
/// rule at priority 50, before PolyWAN's range) toggled every 100 ms for
/// 60 s, with one recording hook for every type and the events ring
/// watching: at most one `detection_changed` per 10 s for the object,
/// identical in the log, the ring and the hook, the final state `ended`
/// within 10 s of the end, the status current; then, after 15 s of quiet,
/// the rule added (`active` at once, `changes` 1), removed and added again
/// within 3 s: 10 s after the first event exactly one event with `old` and
/// `new` both `active` and `changes` 2; then removed, its `ended` within
/// about 10 s. With the default email selection nothing of it is mailed.
fn as87_detection_changed_is_damped(fam: Family) -> Result<()> {
    let t = topology();
    let stub = testbed::sendmail::Stub::new(&t, "sendmail")?;
    let hook = RecordingHook::new(&t, "hook")?;
    let to = ["admin@example.com", "noc@example.org"];
    let extra = |email: &str| {
        format!(
            "{}{}",
            notify_email(&stub.path, "coalesce = \"1s\"\n", &to, email),
            hook.table(None)
        )
    };
    let f = t.start_polywan(&config(fam, &ab(), &extra("")))?;
    f.wait_installed(&t)?;
    wait_mailed(&t, &f, &stub, 0, &MAILED)?;
    let code = Code::ForeignRuleBeforeRange;
    let flag = fam.flag();
    let add = format!("ip {flag} rule add priority 50 lookup 1234");
    let del = format!("ip {flag} rule del priority 50");
    // The code is confirmed by the status, with the rule in place.
    t.router().sh(&add)?;
    f.wait_status(&t, "the foreign rule reported", Duration::from_secs(3), |s| {
        shown_at_all(s, code)
    })
    .with_context(|| {
        format!(
            "{:#}",
            f.status().map(|s| s["findings"]["entries"].clone()).unwrap_or_default()
        )
    })?;
    expect_code(&f.status()?["findings"]["entries"], code);
    t.router().sh(&del)?;
    f.wait_status(&t, "the foreign rule gone", Duration::from_secs(3), |s| {
        !shown_at_all(s, code)
    })?;
    // Let the object's 10 s pass after its last event (the probe's end is
    // damped, reported 10 s after its beginning): the toggling then starts
    // with a first change of its own.
    events_until_quiet(
        &f,
        0,
        |e| e["type"] == "detection_changed" && e["code"] == code.as_str(),
        Duration::from_secs(30),
    )?;
    let accepted = || -> Result<String> {
        Ok(stub
            .calls()?
            .into_iter()
            .filter(|c| c.mode == "accept")
            .filter_map(|c| Some(c.message?.body))
            .collect())
    };

    // 60 s of toggling.
    let cursor = f.latest_event()?;
    let log_from = f.log().len();
    let mut toggle = Toggle::start(&t, &add, &del, 60)?;
    toggle.wait()?;
    let ended = Instant::now();
    f.wait_status(&t, "the finding ended", Duration::from_secs(2), |s| {
        !shown_at_all(s, code)
    })
    .context("the status is current")?;
    let ring = events_until_quiet(
        &f,
        cursor,
        |e| e["type"] == "detection_changed" && e["code"] == code.as_str(),
        Duration::from_secs(40),
    )?;
    let last = ring.last().context("an event")?;
    assert_eq!(last["new"]["state"], "ended", "{ring:#?}");
    let late = event_time(last)?
        .duration_since(std::time::SystemTime::now() - ended.elapsed())
        .unwrap_or_default();
    assert!(
        late <= Duration::from_secs(11),
        "the final ended {late:?} after the end: {ring:#?}"
    );
    eprintln!(
        "toggling began after #{cursor}; events: {:?}",
        ring.iter()
            .map(|e| format!(
                "#{} {} {} -> {} x{}",
                e["seq"], e["time"], e["old"], e["new"], e["changes"]
            ))
            .collect::<Vec<_>>()
    );
    assert_damped(&ring, "detection")?;
    // One event per 10 s from the first change to 10 s after the loop's end.
    assert!(ring.len() <= 8, "{}", ring.len());
    let ours = || -> Result<Vec<Record>> {
        Ok(hook
            .of("detection_changed")?
            .into_iter()
            .filter(|r| r.event["code"] == code.as_str() && r.event["seq"].as_u64() > Some(cursor))
            .collect())
    };
    t.wait_for("the hook's runs", Duration::from_secs(15), || {
        Ok(ours()?.len() >= ring.len())
    })?;
    let records = ours()?;
    let lines: Vec<String> = damped_log_lines(&f, log_from, "detection_changed")
        .into_iter()
        .filter(|l| l.contains(code.as_str()))
        .collect();
    assert_same_everywhere(&ring, &lines, &records, "detection")?;
    for r in &records {
        assert_hook_environment(r)?;
        assert_eq!(r.env.get("POLYWAN_CODE").map(String::as_str), Some(code.as_str()));
    }
    assert!(
        ring.iter().all(|e| e["object"] == ring[0]["object"]),
        "one object: {ring:#?}"
    );

    // The return to the reported state within 10 s.
    std::thread::sleep(Duration::from_secs(15));
    let cursor = f.latest_event()?;
    t.router().sh(&add)?;
    f.wait_event(cursor, "detection_changed", "", 1, Duration::from_secs(3))?;
    let first = detection_events(&f, code, cursor)?;
    assert_eq!(first.len(), 1, "{first:#?}");
    assert_eq!(
        (&first[0]["new"]["state"], &first[0]["changes"]),
        (&serde_json::json!("active"), &serde_json::json!(1)),
        "{first:#?}"
    );
    let at = event_time(&first[0])?;
    // Each change seen by the status (detected within 1 s, FR-ROUTE-10)
    // before the next, well within the object's 10 s.
    t.router().sh(&del)?;
    f.wait_status(&t, "the rule removed", Duration::from_secs(3), |s| {
        !shown_at_all(s, code)
    })?;
    t.router().sh(&add)?;
    f.wait_status(&t, "the rule back", Duration::from_secs(3), |s| shown_at_all(s, code))?;
    let seq = first[0]["seq"].as_u64().unwrap_or(0);
    t.wait_for("the damped return", Duration::from_secs(13), || {
        Ok(detection_events(&f, code, seq)?.len() == 1)
    })?;
    let back = detection_events(&f, code, seq)?;
    assert_eq!(
        (&back[0]["old"]["state"], &back[0]["new"]["state"], &back[0]["changes"]),
        (
            &serde_json::json!("active"),
            &serde_json::json!("active"),
            &serde_json::json!(2)
        ),
        "{back:#?}"
    );
    let gap = event_time(&back[0])?.duration_since(at)?;
    assert!(
        gap >= Duration::from_millis(9950) && gap <= Duration::from_millis(11500),
        "the return reported {gap:?} after the first event"
    );
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(detection_events(&f, code, seq)?.len(), 1, "exactly one");
    t.router().sh(&del)?;
    let seq = back[0]["seq"].as_u64().unwrap_or(0);
    t.wait_for("its ended", Duration::from_secs(12), || {
        Ok(detection_events(&f, code, seq)?
            .iter()
            .any(|e| e["new"]["state"] == "ended"))
    })?;
    let ended = detection_events(&f, code, seq)?;
    assert_eq!(
        (&ended[0]["old"]["state"], &ended[0]["changes"]),
        (&serde_json::json!("active"), &serde_json::json!(1)),
        "{ended:#?}"
    );
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        !accepted()?.contains("detection_changed"),
        "the default selection mails no detection_changed"
    );

    // With both types selected, its changes are mailed in FR-MAIL-2's
    // batches, each once.
    let mut events = String::from("events = [\"offload_changed\", \"detection_changed\"");
    for kind in MAILED {
        events += &format!(", \"{kind}\"");
    }
    events += "]\n";
    f.reload_with(&config(fam, &ab(), &extra(&events)))?;
    let cursor = f.latest_event()?;
    t.router().sh(&add)?;
    std::thread::sleep(Duration::from_secs(1));
    t.router().sh(&del)?;
    let mailed = events_until_quiet(
        &f,
        cursor,
        |e| e["type"] == "detection_changed" && e["code"] == code.as_str(),
        Duration::from_secs(30),
    )?;
    assert_eq!(
        mailed.last().map(|e| &e["new"]["state"]),
        Some(&serde_json::json!("ended")),
        "{mailed:#?}"
    );
    wait_mailed(&t, &f, &stub, cursor, &["detection_changed"])?;
    assert_mailed_once(&f, &stub, cursor, &["detection_changed"])?;
    Ok(())
}
