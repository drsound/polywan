//! Package 12 acceptance scenarios (SPEC.md §14.3): discovery, health and
//! portal login, with the daemon under test (`POLYWAN_DAEMON_BIN`) in the
//! router namespace. Session 12a: gateway retention, the settling period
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
use testbed::vpn::{OvpnClient, OvpnPki, OvpnRoutes, OvpnServer, OvpnTunnel};
use testbed::{Options, Topology};

#[macro_use]
mod common;
use ::polywan::doc::Code;
use ::polywan::doc::testing::expect_code_in_log;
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
#[test]
#[ignore = "needs root and network namespaces"]
fn as83_openvpn_replaces_and_restores_the_default_within_the_settling_period() -> Result<()> {
    let fam = Family::V4;
    let t = topology();
    let gw = gateway(&t, fam, Uplink::A)?;
    let pki = OvpnPki::new()?;
    let server = t.start_openvpn_server(1, &pki)?;
    let f = t.start_polywan(&config(fam, &ab(), &pinned()))?;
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
    steps.run(&t, &[host, del], Duration::from_millis(300))?;
    let deleted = Instant::now();
    wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(2))?;
    let after = deleted.elapsed();
    assert!(
        after >= SETTLING - Duration::from_millis(100) && after <= SETTLING + Duration::from_secs(1),
        "{fam}: not ready at the end of the settling period: {after:?}"
    );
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
    steps.run(&t, &[vpn], Duration::ZERO)?;
    let gone = Instant::now();
    wait_not_ready(&t, &f, fam, "gateway_lost", Duration::from_secs(2))?;
    let after = gone.elapsed();
    assert!(
        after >= SETTLING - Duration::from_millis(100) && after <= SETTLING + Duration::from_secs(1),
        "{fam}: not ready at the end of the period after the VPN's default went: {after:?}"
    );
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
    let (_server, _client) = openvpn(&t, &pki, fam, OvpnRoutes::None, false)?;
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
        assert_eq!(
            a_path(&s, fam)["gateway_origin"],
            "retained",
            "{fam}: kept across the rotation: {s}"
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
    steps.ip(&t, &vpn)?;
    let gone = Instant::now();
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
    let out = f.reload_with(&config(fam, &[a, UplinkSpec::new(Uplink::B)], ""))?;
    anyhow::ensure!(out.status.success(), "reload: {}", polywan::output_text(&out));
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
