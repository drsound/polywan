//! Acceptance scenarios (SPEC.md §14.3), IPv4, with the daemon
//! under test (`POLYWAN_DAEMON_BIN`) in the router namespace.
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use testbed::plan::{Family, Node, TCP_PORT, Uplink};
use testbed::polywan::{self, HealthSpec, UplinkSpec};
use testbed::traffic::tally;
use testbed::{Options, Outcome, Topology};

#[macro_use]
mod common;
use common::*;

per_family!(as01_equal_weights_split_connections_evenly);

/// AS-01: two healthy uplinks with equal weights; each gets 45–55% of the
/// address pairs (§14.3). With the default address hash every connection of
/// one pair takes one uplink; with `multipath_hash = "layer4"` each uplink
/// gets 45–55% of one pair's connections (forwarded connections).
fn as01_equal_weights_split_connections_evenly(fam: Family) -> Result<()> {
    let t = build();
    let mut f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    assert_eq!(balancing_members(&t, fam)?, ["wana", "wanb"]);
    t.reset_counters()?;
    split(&t, fam, 500, 50)?;
    assert_eq!(t.leaks(fam)?, 0, "INV-3");
    let one = servers(fam, 7, 1, TCP_PORT);
    let r = t.connect_to(Node::Client, &one, 200, false, Duration::from_secs(2))?;
    let counts = tally(&r);
    assert!(
        r.iter().all(|c| c.outcome == Outcome::Ok) && counts.len() == 1,
        "one address pair, one uplink: {counts:?}"
    );
    f.stop()?;
    let layer4 = polywan::config(&ab(), &[fam], &HealthSpec::fast(), "multipath_hash = \"layer4\"", "");
    let f = t.start_polywan(&layer4)?;
    f.wait_installed(&t)?;
    split_over(&t, fam, 500, 50, true)?;
    Ok(())
}

per_family!(as04_carrier_loss_withdraws_the_uplink_within_a_second);

/// AS-04: carrier lost on A; A leaves the active set within 1 s and new
/// connections use B (FR-HEALTH-5).
fn as04_carrier_loss_withdraws_the_uplink_within_a_second(fam: Family) -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    assert_eq!(balancing_members(&t, fam)?, ["wana", "wanb"]);
    let start = Instant::now();
    t.carrier_down(Uplink::A)?;
    t.wait_for("A out of the balancing route", Duration::from_secs(3), || {
        Ok(balancing_members(&t, fam)? == ["wanb"])
    })?;
    let took = start.elapsed();
    assert!(took <= Duration::from_secs(1), "withdrawn after {took:?}");
    let r = t.connect_many(Node::Client, fam, 20, 100, false)?;
    assert_eq!(tally(&r).get(&Some(Uplink::B)), Some(&100), "{:?}", tally(&r));
    t.carrier_up(Uplink::A)?;
    Ok(())
}

/// Regression case of 2.0.0's issue #29: a Wi-Fi scan's link notification
/// queued the interface's settings again and withdrew its ready paths for
/// about 10 s. Link notifications that change neither carrier, address nor
/// index (here the queue length and the alias, in bursts) keep both paths
/// of A ready and in the active sets, with no path or active-set event: a
/// scope once applied does not take its paths out while it is pending
/// (FR-DISC-7), and only a new incarnation or a rename queues it again.
#[test]
#[ignore = "needs root and network namespaces"]
fn issue29_link_notifications_without_a_change_keep_the_paths_ready() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::dual(&ab()))?;
    // The "link changed" debug lines prove the notifications reached the
    // daemon's link branch (2.0.0's withdrawal began there).
    f.set_env("POLYWAN_LOG", "debug");
    f.start(&t)?;
    f.wait_installed(&t)?;
    for fam in Family::ALL {
        wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(15))?;
        f.wait_path_where(&t, "a", fam, "up and ready", Duration::from_secs(15), |p| {
            p["state"] == "up" && p["ready"] == true
        })?;
    }
    f.wait_settled(&t)?;
    let index = t.ifindex("wana");
    let link_lines = |log: &str| {
        let field = format!("ifindex={}", index.unwrap_or_default());
        log.lines()
            .filter(|l| l.contains("link changed") && l.split_whitespace().any(|w| w == field))
            .count()
    };
    let before = link_lines(&f.log());
    let cursor = f.latest_event()?;
    let ready = |s: &serde_json::Value| {
        Family::ALL
            .iter()
            .all(|&fam| polywan::path(s, "a", fam)["ready"] == true && polywan::path(s, "a", fam)["state"] == "up")
    };
    // Twenty notifications in four bursts over about 8 s, each burst
    // followed by a check of A's paths and the active sets: 2.0.0's
    // withdrawal lasted about 10 s, so a check falls inside any repeat.
    for burst in 0..4 {
        for i in 0..5 {
            let qlen = if (burst + i) % 2 == 0 { "500" } else { "1000" };
            t.router().run("ip", ["link", "set", "wana", "txqueuelen", qlen])?;
            let alias = format!("issue29-{burst}-{i}");
            t.router().run("ip", ["link", "set", "wana", "alias", alias.as_str()])?;
        }
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until {
            let s = f.status()?;
            assert!(ready(&s), "A's paths left ready or up after burst {burst}: {s:#}");
            for fam in Family::ALL {
                assert_eq!(
                    balancing_members(&t, fam)?,
                    ["wana", "wanb"],
                    "{fam} after burst {burst}"
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    assert_eq!(t.ifindex("wana"), index, "wana kept its index");
    let seen = link_lines(&f.log()) - before;
    assert!(seen >= 20, "{seen} link notifications of wana reached the daemon");
    let moved: Vec<serde_json::Value> = f
        .events_json(cursor)?
        .into_iter()
        .filter(|e| {
            [
                "path_state_changed",
                "path_link_changed",
                "path_address_changed",
                "path_gateway_changed",
                "active_set_changed",
            ]
            .iter()
            .any(|k| e["type"] == *k)
        })
        .collect();
    assert!(moved.is_empty(), "no path or active-set event: {moved:#?}");
    f.ensure_running()?;
    Ok(())
}

/// Regression case of the log noise of the 2.1 hardware session: with
/// every path's values unchanged, the Router Advertisements that refresh
/// the lifetime of the IPv6 default routes (every 4 s on each line here,
/// as at the bench), and the re-reads that compute it again, log no
/// `path discovery changed`: that line marks a change of what discovery
/// found (FR-DISC-7). Before the fix, all three lines logged it every
/// second or two, the expiry being the only difference.
#[test]
#[ignore = "needs root and network namespaces"]
fn refreshed_router_lifetimes_change_no_path_discovery() -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::family(&abc(), Family::V6))?;
    f.wait_installed(&t)?;
    for u in ["a", "b", "c"] {
        f.wait_path_where(&t, u, Family::V6, "up and ready", Duration::from_secs(20), |p| {
            p["state"] == "up" && p["ready"] == true
        })?;
    }
    f.wait_settled(&t)?;
    let changed = |log: &str| {
        log.lines()
            .filter(|l| l.contains("path discovery changed"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let before = changed(&f.log()).len();
    // Three advertisement periods of every line.
    std::thread::sleep(Duration::from_secs(13));
    let after = changed(&f.log());
    let new = &after[before..];
    assert!(
        new.is_empty(),
        "{} changes with nothing changed:\n{}",
        new.len(),
        new.join("\n")
    );
    f.ensure_running()?;
    Ok(())
}

per_family!(as14_no_uplink_rejects_without_leaking);

/// AS-14: every uplink loses carrier; new connections are rejected and no
/// packet leaves through a route that PolyWAN did not install (INV-3), although
/// an operating-system default route through an unmanaged interface stays
/// usable; without PolyWAN's final guard, that route carries them (control).
fn as14_no_uplink_rejects_without_leaking(fam: Family) -> Result<()> {
    let t = build();
    let mut f = t.start_polywan(&polywan::family(&abc(), fam))?;
    f.wait_installed(&t)?;
    // An escape: a default route of main through an interface PolyWAN does not
    // manage, with the realm of operating-system routes (IPv4); for IPv6,
    // the harness's `leak6` route is one.
    let r = t.router();
    if fam == Family::V4 {
        r.ip("link add esc0 type dummy")?;
        r.ip("link set esc0 up")?;
        r.ip(&format!(
            "route add default dev esc0 metric 900 realm {}",
            testbed::plan::OS_ROUTE_REALM
        ))?;
    }
    for u in Uplink::ALL {
        t.carrier_down(u)?;
    }
    t.wait_for("an empty balancing route", Duration::from_secs(5), || {
        Ok(balancing_members(&t, fam)?.is_empty())
    })?;
    t.reset_counters()?;
    let c = t.connect_many(Node::Client, fam, 10, 30, false)?;
    assert!(c.iter().all(|c| c.outcome != Outcome::Ok), "{:?}", tally(&c));
    assert_eq!(t.leaks(fam)?, 0, "INV-3");
    for u in [Uplink::A, Uplink::B] {
        assert_eq!(t.egress_packets(u, fam)?, 0, "no packet leaves through {u}");
    }
    // Control: the escape is real once the final guard is gone.
    f.kill()?;
    r.ip(&format!("{} rule del pref 1699", fam.flag()))?;
    t.connect_many(Node::Client, fam, 10, 10, false)?;
    assert!(t.leaks(fam)? > 0, "without the final guard the escape route is used");
    Ok(())
}

/// AS-45(a): an IPv4-only configuration installs no IPv6 routing or
/// nftables artifact and changes no IPv6 setting.
#[test]
#[ignore = "needs root and network namespaces"]
fn as45a_ipv4_only_leaves_ipv6_alone() -> Result<()> {
    let t = build();
    let mut keys = IPV6_SETTINGS.to_vec();
    keys.push("net/ipv6/conf/wana/forwarding");
    let before = sysctl_values(&t, &keys)?;
    let f = t.start_polywan(&polywan::ipv4(&ab()))?;
    f.wait_installed(&t)?;
    let left = ipv6_artifacts(&t)?;
    assert!(left.is_empty(), "IPv6 artifacts: {left:#?}");
    assert_eq!(before, sysctl_values(&t, &keys)?, "IPv6 settings of {keys:?}");
    Ok(())
}

// ---------------------------------------------------------------- scenarios

per_family!(as02_weights_three_to_one);

/// AS-02: weights 3:1; the first uplink gets 70–80% of new connections.
fn as02_weights_three_to_one(fam: Family) -> Result<()> {
    let t = build();
    let ups = [UplinkSpec::new(Uplink::A).weight(3), UplinkSpec::new(Uplink::B)];
    let f = t.start_polywan(&polywan::family(&ups, fam))?;
    f.wait_installed(&t)?;
    split(&t, fam, 750, 50)
}

per_family!(as03_connections_on_a_survive_failure_and_recovery_of_b);

/// AS-03: long-lived connections on A are never interrupted while B fails
/// and recovers (INV-2).
fn as03_connections_on_a_survive_failure_and_recovery_of_b(fam: Family) -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let flows = start_flows(&t, fam, 1, 20)?;
    std::thread::sleep(Duration::from_secs(1));
    t.carrier_down(Uplink::B)?;
    wait_members(&t, fam, &["wana"], Duration::from_secs(3))?;
    std::thread::sleep(Duration::from_secs(2));
    t.carrier_up(Uplink::B)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(15))?;
    std::thread::sleep(Duration::from_secs(1));
    flows_on_continuous(flows, &[Uplink::A])
}

per_family!(as05_silent_upstream_failure_within_the_detection_bound);

/// AS-05: provider A disconnected upstream with the link up, A in use; A
/// goes `down` within interval + (fall − 1) × (F + ε) + timeout × attempts
/// = 9.1 s with the default health settings (FR-HEALTH-5), reason
/// `probe_failed`, and leaves the active set within 1 s more.
fn as05_silent_upstream_failure_within_the_detection_bound(fam: Family) -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::config(&ab(), &[fam], &HealthSpec::defaults(), "", ""))?;
    f.wait_installed(&t)?;
    // Past the cold start: the first rounds have completed.
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(balancing_members(&t, fam)?, ["wana", "wanb"]);
    let start = Instant::now();
    t.upstream_down(Uplink::A)?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(25))?;
    let took = start.elapsed();
    assert!(took <= Duration::from_millis(10_100), "removed after {took:?}");
    assert!(
        f.log()
            .contains(&format!("uplink=1 family={fam} from=Up to=Down reason=probe_failed")),
        "{}",
        f.log()
    );
    t.upstream_up(Uplink::A)?;
    Ok(())
}

per_family!(as08_priority_groups_fail_over_and_back);

/// AS-08: priority groups; group 2 takes over when all of group 1 fails and
/// hands back after recovery.
fn as08_priority_groups_fail_over_and_back(fam: Family) -> Result<()> {
    let t = build();
    let ups = [
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B),
        UplinkSpec::new(Uplink::C).priority(Some(2)),
    ];
    let f = t.start_polywan(&polywan::family(&ups, fam))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(5))?;
    t.upstream_down(Uplink::A)?;
    t.upstream_down(Uplink::B)?;
    wait_members(&t, fam, &["ppp0"], Duration::from_secs(10))?;
    let r = t.connect_many(Node::Client, fam, 10, 50, false)?;
    assert_eq!(tally(&r).get(&Some(Uplink::C)), Some(&50), "{:?}", tally(&r));
    t.upstream_up(Uplink::A)?;
    t.upstream_up(Uplink::B)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(15))?;
    Ok(())
}

per_family!(as13_all_probes_failing_keeps_the_best_group);

/// AS-13: every path fails its probes but stays ready; with
/// `all_down_policy = "ready"` group 1 stays active, and recovers.
fn as13_all_probes_failing_keeps_the_best_group(fam: Family) -> Result<()> {
    let t = build();
    let ups = [
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B),
        UplinkSpec::new(Uplink::C).priority(Some(2)),
    ];
    let f = t.start_polywan(&polywan::config(
        &ups,
        &[fam],
        &HealthSpec::fast(),
        "all_down_policy = \"ready\"",
        "",
    ))?;
    f.wait_installed(&t)?;
    for u in Uplink::ALL {
        t.upstream_down(u)?;
    }
    f.wait_log(&t, "to=Down reason=probe_failed", 3, Duration::from_secs(15))?;
    // Group 1 candidates regardless of health, once the pass after the
    // third transition is applied.
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(5))?;
    for u in Uplink::ALL {
        t.upstream_up(u)?;
    }
    f.wait_log(&t, "reason=probes_recovered", 3, Duration::from_secs(20))?;
    // The third line is logged when its path changes state, before the
    // pass that installs the route: measured under load, the members were
    // still ["wana"] at B's line, the third, in about one run in ten, and
    // both were installed some 30 ms later.
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(5))?;
    Ok(())
}

per_family!(as20_invalid_reload_keeps_the_running_configuration);

/// AS-20: an invalid configuration on reload keeps the running one.
fn as20_invalid_reload_keeps_the_running_configuration(fam: Family) -> Result<()> {
    let t = build();
    let f = t.start_polywan(&stack(fam, &ab()))?;
    f.wait_installed(&t)?;
    // For IPv6, an IPv6 section without its required `nat` (FR-NAT-1).
    let (invalid, reason) = match fam {
        Family::V4 => ("[[bogus]]\n".to_owned(), "bogus"),
        Family::V6 => (
            stack(
                fam,
                &[UplinkSpec::new(Uplink::A).ipv6_nat(None), UplinkSpec::new(Uplink::B)],
            ),
            "must be set explicitly for IPv6",
        ),
    };
    f.write_config(&invalid)?;
    f.reload()?;
    f.wait_log(&t, "reload_failed", 1, Duration::from_secs(5))?;
    assert!(f.log().contains(reason), "{}", f.log());
    for g in stack_families(fam) {
        wait_members(&t, *g, &["wana", "wanb"], Duration::from_secs(5))?;
    }
    let r = t.connect_many(Node::Client, fam, 10, 20, false)?;
    assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&r));
    Ok(())
}

/// AS-20 and AS-23, `firewall.nft_path` (FR-CFG-5): an `nft` reached
/// through a symbolic link whose target directory is writable by others is
/// refused by online `check-config`, at startup and on reload, in both
/// firewall modes, and never runs; the rejected reload keeps the running
/// configuration.
#[test]
#[ignore = "needs root and network namespaces"]
fn as20_an_untrusted_nft_path_never_runs() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let open = f.dir.join("open");
    std::fs::create_dir(&open)?;
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777))?;
    let ran = f.dir.join("ran");
    let nft = open.join("nft");
    std::fs::write(&nft, format!("#!/bin/sh\ntouch {}\nexec nft \"$@\"\n", ran.display()))?;
    std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755))?;
    let link = f.dir.join("nft");
    std::os::unix::fs::symlink(&nft, &link)?;
    let untrusted = |mode: &str| {
        let firewall = format!("[firewall]\nmode = \"{mode}\"\nnft_path = \"{}\"\n", link.display());
        polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", &firewall)
    };
    let refusal = format!("{} is writable by group or others", open.display());
    for mode in ["managed", "external"] {
        f.write_config(&untrusted(mode))?;
        let out = f.cli_config(&["check-config"])?;
        let text = polywan::output_text(&out);
        assert!(!out.status.success() && text.contains(&refusal), "{mode}: {text}");
        f.start(&t)?;
        f.wait_exit(&t, Duration::from_secs(5))?;
        assert!(f.log().contains(&refusal), "{mode}: {}", f.log());
    }
    f.write_config(&polywan::ipv4(&ab()))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    f.write_config(&untrusted("managed"))?;
    f.reload()?;
    f.wait_log(&t, "reload_failed", 1, Duration::from_secs(5))?;
    assert!(f.log().contains(&refusal), "{}", f.log());
    let r = t.connect_many(Node::Client, Family::V4, 10, 20, false)?;
    assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&r));
    assert!(!ran.exists(), "the untrusted nft never ran");
    f.stop()?;
    Ok(())
}

per_family!(as24_foreign_mark_bits_are_preserved);

/// AS-24: mark bits outside `fwmark_mask` written by another table are
/// preserved end to end (INV-7).
fn as24_foreign_mark_bits_are_preserved(fam: Family) -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    t.router().nft(
        &format!(
            "table inet admin {{\n  chain pre {{\n    type filter hook prerouting priority -300; policy accept;\n    iifname \"lan\" meta mark set meta mark | {p:#010x}\n  }}\n  chain ctmark {{\n    type filter hook prerouting priority -190; policy accept;\n    iifname \"lan\" ct state new ct mark set ct mark | {c:#010x}\n  }}\n}}\n",
            p = polywan::foreign_bit(0),
            c = polywan::foreign_bit(8)
        ),
    )?;
    // Packets from the LAN to the test servers: with the foreign bits and a
    // path in both marks; or invalid ones, which PolyWAN leaves alone
    // (§4.7): foreign bit kept, no path. Nothing else. The router's own
    // packets are not the other table's: before 6.14, a retirement (the
    // tables added here cause one, the connections' neighbours another)
    // can end the conntrack entry of a connection that is closing, and the
    // server's FIN that follows, invalid and never translated back, reaches
    // the router's TCP stack, which answers with a reset that never had the
    // bits (min, 2026-11-05; m7's
    // kernel_a_deleted_flowtable_ends_closing_connections_before_6_14).
    let (nm, m) = (!polywan::mask(), polywan::mask());
    let (p, c) = (polywan::foreign_bit(0), polywan::foreign_bit(8));
    let (ipk, srv) = (ip(fam), servers_prefix(fam));
    t.router().nft(&format!(
        "table inet t_as24 {{\n  counter total {{}}\n  counter kept {{}}\n  counter skipped {{}}\n  counter other {{}}\n  chain post {{\n    type filter hook postrouting priority 300; policy accept;\n    iifname \"lan\" oifname {{ \"wana\", \"wanb\" }} {ipk} daddr {srv} jump count\n  }}\n  chain count {{\n    counter name total\n    meta mark & {nm:#010x} == {p:#010x} meta mark & {m:#010x} != 0 ct mark & {c:#010x} == {c:#010x} ct mark & {m:#010x} != 0 counter name kept return\n    ct state invalid meta mark & {nm:#010x} == {p:#010x} meta mark & {m:#010x} == 0 counter name skipped return\n    counter name other\n  }}\n}}\n"
    ))?;
    let r = t.connect_many(Node::Client, fam, 20, 100, false)?;
    assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&r));
    std::thread::sleep(Duration::from_millis(500));
    let value = |name: &str| t.router().counter("inet", "t_as24", name);
    let table = t.router().run("nft", ["list", "table", "inet", "t_as24"])?;
    let (kept, skipped, other) = (value("kept")?, value("skipped")?, value("other")?);
    assert!(kept >= 300, "{table}");
    assert_eq!(
        other, 0,
        "every packet keeps the foreign bits and carries its path:\n{table}"
    );
    assert!(skipped * 100 <= kept, "invalid packets are rare:\n{table}");
    Ok(())
}

per_family!(as26_more_specific_main_routes_take_precedence);

/// AS-26: more-specific routes in main are followed (the main bypass,
/// INV-1): a static route through B, a /2 (IPv4) or a /8 (IPv6) through a
/// VPN interface; other traffic is unaffected, and routes of /1 or shorter
/// never bypass PolyWAN.
fn as26_more_specific_main_routes_take_precedence(fam: Family) -> Result<()> {
    use testbed::plan::{Tunnel, tunnel_of, wg_endpoint};
    use testbed::vpn::WgClient;

    let t = build();
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    let (gwa, gwb) = (gateway(&t, fam, Uplink::A)?, gateway(&t, fam, Uplink::B)?);
    // Servers 128-255, and the two halves of the address space.
    let (upper, halves) = match fam {
        Family::V4 => ("198.18.100.128/25", ["0.0.0.0/1", "128.0.0.0/1"]),
        Family::V6 => ("2001:db8:ff00::80/121", ["::/1", "8000::/1"]),
    };
    let flag = fam.flag();
    t.router().ip(&format!("{flag} route add {upper} via {gwb} dev wanb"))?;
    let r = t.connect_to(
        Node::Client,
        &servers(fam, 200, 50, TCP_PORT),
        100,
        false,
        Duration::from_secs(2),
    )?;
    assert_eq!(
        tally(&r).get(&Some(Uplink::B)),
        Some(&100),
        "static route via B: {:?}",
        tally(&r)
    );
    let balanced = |what: &str| -> Result<()> {
        let r = t.connect_to(
            Node::Client,
            &servers(fam, 1, 50, TCP_PORT),
            200,
            false,
            Duration::from_secs(2),
        )?;
        let counts = tally(&r);
        assert!(
            counts.contains_key(&Some(Uplink::A)) && counts.contains_key(&Some(Uplink::B)),
            "{what}: {counts:?}"
        );
        Ok(())
    };
    balanced("others balanced")?;
    // A pair of /1 routes through A is not a bypass: traffic stays balanced.
    for half in halves {
        t.router().ip(&format!("{flag} route add {half} via {gwa} dev wana"))?;
    }
    balanced("/1 routes through an uplink are not used")?;
    for half in halves {
        t.router().ip(&format!("{flag} route del {half} via {gwa} dev wana"))?;
    }
    // A /2 (IPv4) or /8 (IPv6) through a WireGuard interface covering the
    // servers: the router's connections to them go into the tunnel. The
    // endpoint keeps a host route through A, so that the transport stays on
    // the uplink.
    let peer = t.start_wireguard_peer(1)?;
    let endpoint = wg_endpoint(1, fam);
    t.router()
        .ip(&format!("{flag} route add {endpoint} via {gwa} dev wana"))?;
    t.wireguard_client(
        &peer,
        &WgClient {
            endpoint: fam,
            keepalive: Some(1),
            ..WgClient::default()
        },
    )?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(10))?;
    let vpn = match fam {
        Family::V4 => "192.0.0.0/2",
        Family::V6 => "2000::/8",
    };
    t.router().ip(&format!("{flag} route add {vpn} dev wg0"))?;
    let r = t.connect_to(
        Node::Router,
        &servers(fam, 1, 50, TCP_PORT),
        50,
        false,
        Duration::from_secs(2),
    )?;
    assert!(
        r.iter()
            .all(|c| c.outcome == Outcome::Ok
                && c.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(1)))),
        "{vpn} through wg0: {:?}",
        r.iter().map(|c| (c.outcome, c.observed)).take(4).collect::<Vec<_>>()
    );
    Ok(())
}

per_family!(as29_probes_leave_through_their_path);

/// AS-29: probes of a path outside the active set, and of a target covered
/// by a main route through another uplink, leave through the path (INV-6).
fn as29_probes_leave_through_their_path(fam: Family) -> Result<()> {
    let t = build();
    let ups = [UplinkSpec::new(Uplink::A).priority(None), UplinkSpec::new(Uplink::B)];
    let f = t.start_polywan(&polywan::family(&ups, fam))?;
    f.wait_installed(&t)?;
    assert_eq!(balancing_members(&t, fam)?, ["wanb"]);
    let (gwb, a) = (gateway(&t, fam, Uplink::B)?, address(&t, fam, Uplink::A)?);
    let target = testbed::plan::probe_targets(fam)[0];
    let (flag, ipk, icmpk, ty) = (fam.flag(), ip(fam), icmp(fam), addr_type(fam));
    t.router()
        .ip(&format!("{flag} route add {target} via {gwb} dev wanb"))?;
    // Real interfaces only: traffic of the router to itself goes through `lo`.
    counter(
        &t,
        "wrong",
        &format!("oifname {{ \"wanb\", \"ppp0\", \"lan\" }} {ipk} saddr {a}"),
    )?;
    counter(
        &t,
        "probes",
        &format!("oifname \"wana\" {ipk} daddr {target} {icmpk} type echo-request"),
    )?;
    t.router().nft(&format!(
        "table inet t_diag {{\n  set seen {{ type ifname . {ty}; flags dynamic; }}\n  chain post {{\n    type filter hook postrouting priority 300; policy accept;\n    oifname != \"wana\" {ipk} saddr {a} add @seen {{ oifname . {ipk} daddr }}\n  }}\n}}\n"
    ))?;
    std::thread::sleep(Duration::from_secs(4));
    let seen = t.router().run("nft", ["list", "set", "inet", "t_diag", "seen"])?;
    assert!(counter_value(&t, "probes")? >= 3, "probes to {target} leave through A");
    assert_eq!(
        counter_value(&t, "wrong")?,
        0,
        "nothing with A's address leaves elsewhere: {seen}"
    );
    assert!(
        !f.log().contains(&format!("uplink=1 family={fam} from=Up to=Down")),
        "A stays healthy:\n{}",
        f.log()
    );
    Ok(())
}

/// AS-33: startup refused with a colliding foreign rule and with flowtables
/// on an uplink or a downlink, or only on a configured bridge's port or the
/// device below a configured VLAN; a flowtable created at runtime degrades the
/// status until removed; a reload whose proposed configuration matches a
/// flowtable is refused without degrading the running one (FR-CT-2).
#[test]
#[ignore = "needs root and network namespaces"]
fn as33_collisions_and_flowtables() -> Result<()> {
    let t = build();
    let only_a = polywan::config(
        &[UplinkSpec::new(Uplink::A)],
        &[Family::V4],
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        "",
    );
    let refused_with = |config: &str, setup: &str, undo: &str, needle: &str| -> Result<()> {
        t.router().run("sh", ["-c", setup])?;
        let before = foreign_objects(&t)?;
        assert_refused(&t, config, needle)?;
        assert_eq!(foreign_objects(&t)?, before, "foreign objects unchanged");
        t.router().run("sh", ["-c", undo])?;
        Ok(())
    };
    let refused = |setup: &str, undo: &str, needle: &str| refused_with(&polywan::ipv4(&ab()), setup, undo, needle);
    refused(
        "ip rule add pref 1650 lookup 5",
        "ip rule del pref 1650",
        "is inside PolyWAN's range",
    )?;
    let ft = |devs: &str| flowtable("ft", devs);
    refused(&ft("wana"), "nft delete table inet ft", "accelerates the uplink wana")?;
    refused(&ft("lan"), "nft delete table inet ft", "accelerates the downlink lan")?;
    // A flowtable that lists only a configured bridge's
    // port, or only the device below a configured VLAN.
    t.router().run(
        "sh",
        [
            "-c",
            "ip link add brx type bridge && ip link add brxp type dummy && ip link set brxp master brx \
             && ip link add dmy0 type dummy && ip link add link dmy0 name dmy0.7 type vlan id 7",
        ],
    )?;
    let stacked = polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "",
        "[[downlink]]\ninterface = \"brx\"\n[[downlink]]\ninterface = \"dmy0.7\"\n",
    );
    refused_with(
        &stacked,
        &ft("brxp"),
        "nft delete table inet ft",
        "remove brxp from flowtable inet ft f",
    )?;
    refused_with(
        &stacked,
        &ft("dmy0"),
        "nft delete table inet ft",
        "remove dmy0 from flowtable inet ft f",
    )?;
    t.router()
        .run("sh", ["-c", "ip link del brx && ip link del brxp && ip link del dmy0"])?;

    // Runtime detection and recovery.
    let mut f = t.start_polywan(&only_a)?;
    f.wait_installed(&t)?;
    t.router().run("sh", ["-c", &ft("wana")])?;
    f.wait_log(&t, "status_degraded", 1, Duration::from_secs(15))?;
    assert!(f.log().contains("flowtable inet ft f"), "{}", f.log());
    t.router().run("sh", ["-c", "nft delete table inet ft"])?;
    f.wait_log(&t, "status_recovered", 1, Duration::from_secs(15))?;
    // A flowtable on wanb matches only the proposed configuration.
    t.router().run("sh", ["-c", &ft("wanb")])?;
    f.write_config(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        "",
    ))?;
    f.reload()?;
    f.wait_log(&t, "reload_failed", 1, Duration::from_secs(5))?;
    assert_eq!(
        f.log().matches("status_degraded").count(),
        1,
        "the running configuration is not degraded"
    );
    assert_eq!(balancing_members(&t, Family::V4)?, ["wana"]);
    f.stop()?;
    Ok(())
}

/// A shell command creating table `inet <table>` with flowtable `f` on `devs`.
fn flowtable(table: &str, devs: &str) -> String {
    format!(
        r"nft add table inet {table} && nft add flowtable inet {table} f {{ hook ingress priority 0 \; devices = {{ {devs} }} \; }}"
    )
}

/// The router's rules and its nftables ruleset without PolyWAN's table and the
/// harness's counters, for checks that foreign objects stay unchanged.
fn foreign_objects(t: &Topology) -> Result<String> {
    let rules = t.router().run("ip", ["-4", "rule", "show"])?;
    let rules: Vec<&str> = rules.lines().filter(|l| !l.contains("proto 249")).collect();
    let nft = t.router().run("nft", ["list", "ruleset"])?;
    let mut tables = String::new();
    let mut keep = false;
    for l in nft.lines() {
        if l.starts_with("table ") {
            keep = !l.contains("polywan") && !l.contains(" tb_");
        }
        if keep {
            tables.push_str(l);
            tables.push('\n');
        }
    }
    Ok(format!("{}\n{tables}", rules.join("\n")))
}

/// AS-33, systemd-networkd (FR-COEX-1): a networkd in the router's namespace
/// with foreign-rule or foreign-route management enabled (both default to
/// yes) makes online `check-config` fail and startup be refused, naming each
/// setting; a networkd in another namespace is not considered, nor a
/// process of another user that takes networkd's name; a drop-in disabling
/// both lets PolyWAN start. The networkd process is a stand-in with its
/// name, run as the `systemd-network` account, and the configuration is the
/// router namespace's `/etc/systemd` (`ip netns exec` mounts it): the check
/// is by process, account and configuration.
#[test]
#[ignore = "needs root and network namespaces"]
fn as33_networkd_foreign_management() -> Result<()> {
    let t = build();
    // A script's process name is its file name. (A copy of `sleep` is not
    // enough: uutils' multicall binary picks the utility by its own name.)
    // In the executables' directory: the stand-in also runs as other users.
    let fake = t.exec_dir()?.join("systemd-networkd");
    std::fs::write(&fake, "#!/bin/sh\nwhile :; do sleep 1; done\n")?;
    std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    let fake = fake.display().to_string();
    let dropins = t.netns_etc(Node::Router).join("systemd/networkd.conf.d");
    std::fs::create_dir_all(&dropins)?;
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let check = |f: &polywan::Polywan| -> Result<(bool, String)> {
        let out = f.cli_config(&["check-config"])?;
        let text = polywan::output_text(&out);
        Ok((out.status.success(), text))
    };
    let enabled = |key: &str| format!("systemd-networkd is active with {key} enabled");

    // A networkd in another namespace manages other interfaces.
    // `ip netns exec` runs first under its own name: wait for the stand-in.
    let started = |ns: &testbed::netns::Ns| {
        t.wait_for("the networkd stand-in", Duration::from_secs(5), || {
            Ok(ns.pids()?.into_iter().any(|p| {
                std::fs::read_to_string(format!("/proc/{p}/comm")).is_ok_and(|c| c.trim() == "systemd-network")
            }))
        })
    };
    let mut other = t.client().spawn(&fake, [""; 0], &t.dir().join("networkd-client.log"))?;
    started(&t.client())?;
    let (ok, text) = check(&f)?;
    assert!(ok, "{text}");
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.stop()?;
    other.kill()?;
    other.wait()?;

    // Any user can name a process like networkd's.
    let as_user = |user: &str, group: &str| {
        [
            format!("--reuid={user}"),
            format!("--regid={group}"),
            "--clear-groups".to_owned(),
            fake.clone(),
        ]
    };
    let mut decoy = t.router().spawn(
        "setpriv",
        as_user("nobody", "65534"),
        &t.dir().join("networkd-decoy.log"),
    )?;
    started(&t.router())?;
    let (ok, text) = check(&f)?;
    assert!(ok, "{text}");
    decoy.kill()?;
    decoy.wait()?;

    if !std::fs::read_to_string("/etc/passwd")?
        .lines()
        .any(|l| l.starts_with("systemd-network:"))
    {
        eprintln!("as33: no systemd-network account on this system; networkd's own process not exercised");
        return Ok(());
    }
    let mut networkd = t.router().spawn(
        "setpriv",
        as_user("systemd-network", "systemd-network"),
        &t.dir().join("networkd-router.log"),
    )?;
    started(&t.router())?;
    // Defaults: both enabled.
    let (ok, text) = check(&f)?;
    assert!(!ok, "{text}");
    for key in ["ManageForeignRoutingPolicyRules", "ManageForeignRoutes"] {
        assert!(text.contains(&enabled(key)), "{key}: {text}");
    }
    f.start(&t)?;
    f.wait_exit(&t, Duration::from_secs(10))?;
    for key in ["ManageForeignRoutingPolicyRules", "ManageForeignRoutes"] {
        assert!(f.log().contains(&enabled(key)), "{key}: {}", f.log());
    }
    // Rules disabled, routes still enabled.
    std::fs::write(
        dropins.join("50-polywan.conf"),
        "[Network]\nManageForeignRoutingPolicyRules=no\n",
    )?;
    f.start(&t)?;
    f.wait_exit(&t, Duration::from_secs(10))?;
    assert!(f.log().contains(&enabled("ManageForeignRoutes")), "{}", f.log());
    assert!(
        !f.log().contains(&enabled("ManageForeignRoutingPolicyRules")),
        "{}",
        f.log()
    );
    // Both disabled.
    std::fs::write(
        dropins.join("50-polywan.conf"),
        "[Network]\nManageForeignRoutingPolicyRules=no\nManageForeignRoutes=no\n",
    )?;
    let (ok, text) = check(&f)?;
    assert!(ok, "{text}");
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.stop()?;
    networkd.kill()?;
    networkd.wait()?;
    Ok(())
}

/// AS-33, during active operation and in external firewall mode (FR-CT-2):
/// an unrelated flowtable alone refuses nothing; a matching flowtable with
/// several devices degrades the status, and a failed inspection keeps
/// `flow_offload` after the flowtable is gone, until an inspection succeeds;
/// in external mode a matching flowtable refuses startup and `check-config`,
/// and while `external_ruleset_missing` remains, clearing `flow_offload`
/// emits no `status_recovered`.
#[test]
#[ignore = "needs root and network namespaces"]
fn as33_flowtable_inspection_and_external_mode() -> Result<()> {
    let t = build();
    let r = t.router();
    r.ip("link add ftx type dummy")?;
    r.ip("link set ftx up")?;
    r.sh(&flowtable("unrelated", "ftx"))?;
    let only_a = |extra: &str| {
        polywan::config(
            &[UplinkSpec::new(Uplink::A)],
            &[Family::V4],
            &HealthSpec::fast(),
            "reconcile_interval = \"10s\"",
            extra,
        )
    };
    let mut f = t.prepare_polywan(&only_a(""))?;
    let (wrapper, flag) = nft_wrapper(&t, &f, &["list ruleset", "list flowtables"], NFT_FAILS)?;
    let managed = only_a(&format!("[firewall]\nnft_path = \"{}\"\n", wrapper.display()));
    f.write_config(&managed)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    std::thread::sleep(Duration::from_secs(1));
    assert!(!f.log().contains("status_degraded"), "{}", f.log());

    // A matching flowtable with several devices, then a failed inspection.
    r.sh(&flowtable("ftm", "ftx, wana"))?;
    f.wait_log(&t, "status_degraded", 1, Duration::from_secs(15))?;
    assert!(f.log().contains("flowtable inet ftm f"), "{}", f.log());
    assert!(
        f.status()?["status"]["reasons"]
            .to_string()
            .contains(::polywan::doc::Code::ForeignFlowtable.as_str()),
        "the reason is foreign_flowtable (FR-CT-2)"
    );
    ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::ForeignFlowtable);
    std::fs::write(&flag, "")?;
    r.sh("nft delete table inet ftm")?;
    f.wait_log(&t, "flowtable inspection failed", 2, Duration::from_secs(25))?;
    assert!(
        !f.log().contains("status_recovered"),
        "a failed inspection keeps foreign_flowtable"
    );
    std::fs::remove_file(&flag)?;
    f.wait_log(&t, "status_recovered", 1, Duration::from_secs(15))?;
    f.stop()?;
    r.run("nft", ["list", "table", "inet", "unrelated"])?;
    let out = f.cli_config(&["cleanup"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    // External mode: a matching flowtable refuses startup and check-config.
    let external = only_a("[firewall]\nmode = \"external\"\n");
    f.write_config(&external)?;
    r.sh(&flowtable("ftm", "lan"))?;
    let out = f.cli_config(&["check-config"])?;
    let text = polywan::output_text(&out);
    assert!(
        !out.status.success() && text.contains("accelerates the downlink lan"),
        "{text}"
    );
    f.start(&t)?;
    f.wait_exit(&t, Duration::from_secs(10))?;
    assert!(f.log().contains("accelerates the downlink lan"), "{}", f.log());
    r.sh("nft delete table inet ftm")?;

    // External mode without the administrator's ruleset, then a flowtable:
    // two reasons. A reload inspects at once (and is refused while the
    // flowtable matches).
    f.start(&t)?;
    f.wait_log(&t, "status_degraded", 1, Duration::from_secs(15))?;
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::ExternalRulesetMissing);
    r.sh(&flowtable("ftm", "wana"))?;
    f.reload()?;
    f.wait_log(&t, "reload_failed", 1, Duration::from_secs(5))?;
    assert!(f.log().contains("flowtable inet ftm f"), "{}", f.log());
    r.sh("nft delete table inet ftm")?;
    f.reload()?;
    f.wait_reloaded(&t, 1)?;
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        !f.log().contains("status_recovered"),
        "external_ruleset_missing remains: {}",
        f.log()
    );
    let out = f.cli_config(&["export-nft"])?;
    r.nft(&String::from_utf8_lossy(&out.stdout))?;
    f.wait_log(&t, "status_recovered", 1, Duration::from_secs(15))?;
    assert_eq!(f.log().matches("status_degraded").count(), 1, "{}", f.log());
    f.stop()?;
    Ok(())
}

per_family!(as40_foreign_earlier_rule_and_missing_local_rule);

/// AS-40: a foreign rule below `rule_priority_base` is listed in a warning;
/// a missing local rule refuses startup (FR-ROUTE-6).
fn as40_foreign_earlier_rule_and_missing_local_rule(fam: Family) -> Result<()> {
    let t = build();
    let flag = fam.flag();
    t.router().ip(&format!("{flag} rule add pref 500 lookup 5"))?;
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    assert!(
        f.log().contains("the rule at priority 500 precedes PolyWAN's rules"),
        "{}",
        f.log()
    );
    drop(f);
    t.router().ip(&format!("{flag} rule del pref 500"))?;
    t.router().ip(&format!("{flag} rule del pref 0"))?;
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_exit(&t, Duration::from_secs(10))?;
    assert!(
        f.log().contains("local-table rule at priority 0 is missing"),
        "{}",
        f.log()
    );
    t.router().ip(&format!("{flag} rule add pref 0 lookup local"))?;
    Ok(())
}

per_family!(as09_inbound_replies_leave_through_the_arrival_uplink);

/// AS-09: inbound connections through port forwarding on each uplink,
/// including one outside the active set, are answered through the uplink
/// they arrived on (INV-5).
fn as09_inbound_replies_leave_through_the_arrival_uplink(fam: Family) -> Result<()> {
    let t = build();
    let ups = [
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B),
        UplinkSpec::new(Uplink::C).priority(Some(2)),
    ];
    let f = t.start_polywan(&polywan::family(&ups, fam))?;
    f.wait_installed(&t)?;
    inbound_via_each_uplink(&t, fam, &[Uplink::A, Uplink::B, Uplink::C])?;
    Ok(())
}

/// Port forwarding on every uplink of `uplinks` (provider B forwards its
/// public port to the router, CGNAT): inbound connections from the internet
/// succeed and their replies leave through the uplink they arrived on, never
/// another (INV-5).
fn inbound_via_each_uplink(t: &Topology, fam: Family, uplinks: &[Uplink]) -> Result<()> {
    let _server = serve_in(t, Node::Client)?;
    t.router().nft(&format!(
        "table {} admin {{\n  chain pre {{\n    type nat hook prerouting priority -100; policy accept;\n    iifname {{ \"wana\", \"wanb\", \"ppp0\" }} tcp dport 8007 dnat to {}\n  }}\n}}\n",
        ip(fam),
        endpoint(&lan_client(fam).to_string(), testbed::plan::TCP_PORT)
    ))?;
    // Provider B (CGNAT) forwards its public IPv4 port 8007 to the router;
    // its IPv6 addresses are public.
    if fam == Family::V4 {
        let b = address(t, Family::V4, Uplink::B)?;
        t.ns(Node::IspB).nft(&format!(
            "table ip tb_in {{\n  chain pre {{\n    type nat hook prerouting priority -100; policy accept;\n    iifname \"core\" tcp dport 8007 dnat to {b}\n  }}\n}}\n"
        ))?;
    }
    for &u in uplinks {
        let iface = u.l3_iface();
        // The router's address on the uplink: the replies' source.
        let own = address(t, fam, u)?;
        let public = if u == Uplink::B && fam == Family::V4 {
            "198.18.0.6".to_owned()
        } else {
            own.clone()
        };
        // What the second counter below counts, with the times, for its
        // report.
        use testbed::capture::{Direction, now_ms};
        let mut others = t.capture(Node::Router, &[], Direction::Out)?;
        let captured = now_ms();
        counter(t, &format!("in{iface}"), &format!("oifname \"{iface}\" tcp sport 8007"))?;
        // The replies of this uplink's connections, by their source: the
        // earlier uplink's connections may still be closing through their
        // own uplink (measured under load: A's FIN on wana as B's counters
        // were installed).
        counter(
            t,
            &format!("out{iface}"),
            &format!(
                "oifname != \"{iface}\" oifname != \"lan\" {} saddr {own} tcp sport 8007",
                ip(fam)
            ),
        )?;
        let counted = now_ms();
        let r = t.connect_to(
            Node::Inet,
            &[endpoint(&public, 8007)],
            10,
            false,
            Duration::from_secs(2),
        )?;
        let connected = now_ms();
        assert!(
            r.iter().all(|c| c.outcome == Outcome::Ok),
            "{u}: {:?}",
            r.iter().map(|c| c.outcome).collect::<Vec<_>>()
        );
        assert!(
            counter_value(t, &format!("in{iface}"))? >= 20,
            "{u}: replies leave through {iface}"
        );
        let n = counter_value(t, &format!("out{iface}"))?;
        if n != 0 {
            let frames: Vec<_> = others
                .packets()?
                .into_iter()
                .filter(|p| {
                    p.sport == Some(8007)
                        && p.src.is_some_and(|a| a.to_string() == own)
                        && p.iface != iface
                        && p.iface != "lan"
                })
                .collect();
            anyhow::bail!(
                "{u}: {n} replies through another uplink; capture from {captured} ms, counters at {counted} ms, connections ended at {connected} ms; frames:{}",
                testbed::capture::listing(&frames)
            );
        }
    }
    Ok(())
}

per_family!(as17_third_party_deletions_are_repaired);

/// AS-17: rules and routes deleted by a third party come back within 1 s,
/// the nftables table at the next full reconciliation; repeated deletions
/// lead to `ownership_conflict` and later recovery (FR-COEX-3, FR-COEX-4).
fn as17_third_party_deletions_are_repaired(fam: Family) -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(
        &ab(),
        stack_families(fam),
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        "",
    ))?;
    // The conflict's report reads the held repairs and the full
    // reconciliations, logged at debug level.
    f.set_env("POLYWAN_LOG", "debug");
    f.start(&t)?;
    f.wait_installed(&t)?;
    let rules = polywan_rules(&t, fam)?;
    // In the dual-stack variant, IPv4's rules are left alone.
    let rules4 = polywan_rules(&t, Family::V4)?;
    let r = t.router();
    let flag = fam.flag();
    let start = Instant::now();
    r.ip(&format!("{flag} rule del pref 1602"))?;
    t.wait_for("the balancing rule back", Duration::from_secs(2), || {
        Ok(polywan_rules(&t, fam)? == rules)
    })?;
    assert!(
        start.elapsed() <= Duration::from_secs(1),
        "rule repaired after {:?}",
        start.elapsed()
    );
    let path = path_route(&t, fam, 1001)?;
    let start = Instant::now();
    r.ip(&format!("{flag} route del default table 1001"))?;
    t.wait_for("the path route back", Duration::from_secs(2), || {
        Ok(path_route(&t, fam, 1001)? == path)
    })?;
    assert!(
        start.elapsed() <= Duration::from_secs(1),
        "route repaired after {:?}",
        start.elapsed()
    );
    // FR-EV-1 : one `artifact_repaired` per artifact,
    // naming it.
    let word = match fam {
        Family::V4 => "ipv4",
        Family::V6 => "ipv6",
    };
    for artifact in [
        format!("{word} rule at priority 1602"),
        format!("{word} default route in table 1001"),
    ] {
        f.wait_event(0, "artifact_repaired", &artifact, 1, Duration::from_secs(5))?;
        let events = f.events()?;
        let n = events
            .iter()
            .filter(|(_, kind, line)| kind == "artifact_repaired" && line.contains(&artifact))
            .count();
        assert_eq!(n, 1, "{artifact}: {events:?}");
    }
    let table = || polywan_table(&t);
    // The repairs above retire offload in two transactions: the table is
    // taken with its objects, between retirements, settled.
    let installed = settled_polywan_table(&t, Duration::from_secs(5), |l| l.contains("flowtable ofl_ft"))?;
    assert!(installed.contains("chain"), "{installed}");
    r.run("nft", ["delete", "table", "inet", "polywan"])?;
    t.wait_for("the same nftables table back", Duration::from_secs(13), || {
        Ok(table()? == installed)
    })
    .with_context(|| {
        let now = table().unwrap_or_default();
        let lines = |s: &str| s.lines().map(str::to_owned).collect::<std::collections::BTreeSet<_>>();
        let (was, is) = (lines(&installed), lines(&now));
        // Equal sets of lines: the order or a repeated line differs.
        let (before, after): (Vec<&str>, Vec<&str>) = (installed.lines().collect(), now.lines().collect());
        let first = before.iter().zip(&after).position(|(b, a)| b != a);
        // From the first difference on, each listing's lines (a repeated
        // block shows whole).
        let from = |v: &[&str]| first.map_or_else(String::new, |i| v.get(i.saturating_sub(5)..).unwrap_or_default().join("\n"));
        format!(
            "only before:\n{}\nonly now:\n{}\n{} lines before, {} now; first difference at line {first:?}: before {:?}, now {:?}\nbefore, from 5 lines earlier:\n{}\nnow, from 5 lines earlier:\n{}",
            was.difference(&is).cloned().collect::<Vec<_>>().join("\n"),
            is.difference(&was).cloned().collect::<Vec<_>>().join("\n"),
            before.len(),
            after.len(),
            first.map(|i| before[i]),
            first.map(|i| after[i]),
            from(&before),
            from(&after),
        )
    })?;
    // A `nop` landing (B + 578, the default stage's): back within 1 s; while
    // it is missing its `goto` rules continue to the next rule, and new
    // connections meanwhile leak nothing.
    t.reset_counters()?;
    let start = Instant::now();
    std::thread::scope(|s| -> Result<()> {
        let traffic = s.spawn(|| t.connect_many(Node::Client, fam, 20, 100, false));
        r.ip(&format!("{flag} rule del pref 1578"))?;
        t.wait_for("the landing back", Duration::from_secs(2), || {
            Ok(polywan_rules(&t, fam)? == rules)
        })?;
        assert!(
            start.elapsed() <= Duration::from_secs(1),
            "landing repaired after {:?}",
            start.elapsed()
        );
        let c = traffic
            .join()
            .map_err(|_| anyhow::anyhow!("traffic thread panicked"))??;
        assert!(c.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&c));
        Ok(())
    })?;
    assert_eq!(t.leaks(fam)?, 0, "no leak while the landing was missing");
    // Repeated deletions: after the fourth rule removal in five minutes (the
    // balancing rule and the landing above count) immediate repairs stop
    // until a full reconciliation. They start just after one, so that the
    // next (10 s later) falls outside the window checked below.
    let full = "full reconciliation started";
    let logged = f.log().matches(full).count();
    f.wait_log(&t, full, logged + 1, Duration::from_secs(12))?;
    for n in 1..=2 {
        r.ip(&format!("{flag} rule del pref 1699"))?;
        if n < 2 {
            t.wait_for("the final guard back", Duration::from_secs(2), || {
                Ok(polywan_rules(&t, fam)? == rules)
            })?;
        }
    }
    f.wait_log(
        &t,
        ::polywan::doc::Code::OwnershipConflict.as_str(),
        1,
        Duration::from_secs(3),
    )?;
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::OwnershipConflict);
    let seen = std::time::SystemTime::now();
    // The guard watched for 1.5 s. A repair in the window is immediate (a
    // defect, or a repair planned before the fourth removal was seen)
    // unless a full reconciliation (the periodic one, or one after lost
    // notifications) made it: the daemon logs one before its pass, and the
    // log is read before each look at the rules.
    let window = Instant::now();
    let mut back = None;
    while window.elapsed() < Duration::from_millis(1500) {
        let log = f.log();
        if polywan_rules(&t, fam)? == rules {
            back = Some((window.elapsed(), log));
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if let Some((after, log)) = back {
        let conflict = log
            .find("immediate repairs stop")
            .context("the conflict in the daemon's log")?;
        let reconciled = log[conflict..].contains(full);
        anyhow::ensure!(
            reconciled,
            "no immediate repair during the conflict: the final guard back {after:?} after the conflict seen at {:?} (UTC, since the epoch), with no full reconciliation logged since the conflict\n{}",
            seen.duration_since(std::time::UNIX_EPOCH).unwrap_or_default(),
            f.log()
        );
        eprintln!("MEASURE as17 conflict: the guard back {after:?} after the conflict, made by a full reconciliation");
    }
    t.wait_for(
        "the final guard back at a full reconciliation",
        Duration::from_secs(12),
        || Ok(polywan_rules(&t, fam)? == rules),
    )?;
    // Cleared after two clean full reconciliations (FR-COEX-4). A round
    // counts the removals made while it lasts, and one still running at the
    // next start continues (no new round): under load, with its inspection
    // repeated, the round under way at the conflict ended only after the
    // next start, unclean, so the two clean ones ended about 30 s after the
    // conflict (min, a gate run of 2026-11-21: unclean at 31.8, clean at 40.7 and
    // about 50.7, the conflict at 20.5).
    f.wait_log(&t, "ownership conflict cleared", 1, Duration::from_secs(40))
        // The conflict's trial, repairs and reconciliations since the
        // conflict, for a failure.
        .with_context(|| {
            let log = f.log();
            let from = log.find("immediate repairs stop").unwrap_or(0);
            log[from..]
                .lines()
                .filter(|l| {
                    [
                        "conflict",
                        "trial",
                        "repair",
                        "held",
                        "full reconciliation",
                        "applied",
                        "third party",
                    ]
                    .iter()
                    .any(|k| l.contains(k))
                })
                .take(300)
                .collect::<Vec<_>>()
                .join("\n")
        })?;
    f.wait_log(&t, "status_recovered", 1, Duration::from_secs(2))?;
    // The invariants hold again: new connections are balanced without
    // leaks, a pinned connection runs uninterrupted, inbound replies leave
    // through their arrival uplink.
    t.reset_counters()?;
    let c = t.connect_many(Node::Client, fam, 20, 100, false)?;
    assert!(c.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&c));
    let flows = start_flows(&t, fam, 30, 20)?;
    std::thread::sleep(Duration::from_secs(2));
    flows_on_continuous(flows, &[Uplink::A])?;
    assert_eq!(t.leaks(fam)?, 0, "INV-3");
    inbound_via_each_uplink(&t, fam, &[Uplink::A, Uplink::B])?;
    assert_eq!(polywan_rules(&t, Family::V4)?, rules4);
    Ok(())
}

/// AS-17 (2.1): PolyWAN's table removed or altered is replaced within 1 s
/// of the nftables notification (FR-FW-1); during an
/// ownership conflict, a single deletion is repaired by the trial 5 s after
/// it, a deleted trial repair only at the next full reconciliation, a
/// deletion every second answered by one trial after 5 s of silence
/// (FR-COEX-4); an uplink's `rp_filter` reset by a third party is set again
/// at the next full reconciliation as a repair of kind `sysctl`, repeated
/// resets leading to `ownership_conflict` (FR-REC-6).
#[test]
#[ignore = "needs root and network namespaces"]
fn as17_tables_trials_and_settings_are_repaired() -> Result<()> {
    let t = build();
    let config = |interval: &str| {
        polywan::config(
            &ab(),
            &[Family::V4],
            &HealthSpec::fast(),
            &format!("reconcile_interval = \"{interval}\""),
            "",
        )
    };
    let mut f = t.prepare_polywan(&config("60s"))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let r = t.router();
    let table = || polywan_table(&t);
    let installed = settled_polywan_table(&t, Duration::from_secs(5), |_| true)?;
    for change in ["delete table inet polywan", "flush chain inet polywan postrouting"] {
        // From the notification, as a subscriber (`nft monitor`) receives
        // it, to the repaired table seen by the check, whose polling adds up
        // to its interval (FR-COEX-3).
        let monitor = r.monitor_nft()?;
        // The third party's command runs beside the check: on Linux 6.1 it
        // may spend long destroying what it removed after its commit.
        let mut third = r.command("nft").args(change.split_whitespace()).spawn()?;
        let start = monitor
            .wait_first(&["polywan"], Duration::from_secs(2))
            .context("the change's notification")?;
        drop(monitor);
        t.wait_for("the same table back", Duration::from_secs(3), || {
            Ok(table()? == installed)
        })
        .with_context(|| format!("{change}: {}\n{}", table().unwrap_or_default(), f.log()))?;
        let elapsed = start.elapsed();
        eprintln!("{change}: repaired after {elapsed:?}");
        assert!(third.wait()?.success(), "nft {change}");
        assert!(
            elapsed <= Duration::from_secs(1),
            "{change}: repaired after {elapsed:?}"
        );
    }

    // The conflict: the fourth rule removal in five minutes.
    let rules = polywan_rules(&t, Family::V4)?;
    let guard = || -> Result<bool> { Ok(polywan_rules(&t, Family::V4)? == rules) };
    for n in 1..=4 {
        r.ip("-4 rule del pref 1699")?;
        if n < 4 {
            t.wait_for("the final guard back", Duration::from_secs(2), &guard)?;
        }
    }
    f.wait_log(
        &t,
        ::polywan::doc::Code::OwnershipConflict.as_str(),
        1,
        Duration::from_secs(3),
    )?;
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::OwnershipConflict);
    let removed = Instant::now();
    std::thread::sleep(Duration::from_secs(3));
    assert!(!guard()?, "no immediate repair during the conflict");
    t.wait_for("the trial repair", Duration::from_secs(5), &guard)?;
    assert!(
        removed.elapsed() >= Duration::from_millis(4500),
        "trial after {:?}",
        removed.elapsed()
    );
    // The trial repair deleted: no further trial until the full
    // reconciliation (60 s after the start).
    r.ip("-4 rule del pref 1699")?;
    std::thread::sleep(Duration::from_secs(7));
    assert!(!guard()?, "no second trial");
    let trials = f.log().matches("trial repair during an ownership conflict").count();
    assert_eq!(trials, 1, "{}", f.log());
    t.wait_for("the full reconciliation's repair", Duration::from_secs(60), &guard)?;

    // A single deletion more than 5 s after the full reconciliation: its
    // own trial 5 s later (a trial with nothing held is not made).
    std::thread::sleep(Duration::from_secs(7));
    r.ip("-4 rule del pref 1699")?;
    let removed = Instant::now();
    t.wait_for("the single deletion's trial", Duration::from_secs(8), &guard)?;
    assert!(
        (Duration::from_millis(4500)..Duration::from_millis(7000)).contains(&removed.elapsed()),
        "trial after {:?}",
        removed.elapsed()
    );

    // A deletion of another rule every second: one trial after 5 s of
    // silence (the rule is already absent, so its deletions fail without
    // notification), removed at once, then nothing until a full
    // reconciliation.
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|sc| -> Result<()> {
        let deleter = sc.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = r.output("ip", ["-4", "rule", "del", "pref", "1602"]);
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        let before = f.log().matches("trial repair during an ownership conflict").count();
        std::thread::sleep(Duration::from_secs(12));
        let after = f.log().matches("trial repair during an ownership conflict").count();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = deleter.join();
        assert_eq!(after - before, 1, "one trial: {}", f.log());
        Ok(())
    })?;
    f.stop()?;

    // Settings: a reset found by the full reconciliation is set again;
    // repeated resets are a conflict of kind sysctl.
    f.write_config(&config("10s"))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    for n in 1..=4 {
        r.sysctl_set("net.ipv4.conf.wana.rp_filter", "1")?;
        t.wait_for("rp_filter set again", Duration::from_secs(12), || {
            Ok(r.sysctl_get("net.ipv4.conf.wana.rp_filter")? == "2")
        })?;
        // The State logs the repair when the persistence lane reports it,
        // just after the value is back.
        let again = "was changed by a third party: set again";
        f.wait_log(&t, again, n, Duration::from_secs(2))?;
        assert_eq!(f.log().matches(again).count(), n);
    }
    f.wait_log(
        &t,
        ::polywan::doc::Code::OwnershipConflict.as_str(),
        1,
        Duration::from_secs(3),
    )?;
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::OwnershipConflict);
    assert!(
        f.log()
            .lines()
            .any(|l| l.contains("more than 3 times") && l.contains("sysctl")),
        "{}",
        f.log()
    );
    f.stop()?;
    Ok(())
}

per_family!(as18_crash_and_restart_keep_state_and_connections);

/// AS-18: `kill -9` while a long-lived connection runs on healthy B and A
/// is probe-unhealthy: the connection continues, A stays out of the active
/// set after the restart, no duplicate artifacts.
fn as18_crash_and_restart_keep_state_and_connections(fam: Family) -> Result<()> {
    let t = build();
    let mut f = t.start_polywan(&stack(fam, &ab()))?;
    f.wait_installed(&t)?;
    t.upstream_down(Uplink::A)?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(10))?;
    let changed = Instant::now();
    let flow = t.start_flow(Node::Client, testbed::plan::server(fam, 9), Duration::from_millis(50))?;
    std::thread::sleep(Duration::from_millis(500));
    let all_rules = || -> Result<Vec<String>> {
        let mut v = Vec::new();
        for g in stack_families(fam) {
            v.extend(polywan_rules(&t, *g)?);
        }
        Ok(v)
    };
    let rules = all_rules()?;
    // The checkpoint is written at every transition (IMPL-5), by the
    // persistence lane: the kill comes once it records A down, so that the
    // case is the one AS-18 describes (min, a gate run of 2026-11-21: killed
    // about a second after the transition, before the write). Its delay is
    // measured; beyond 10 s the write itself is late.
    let a_down = |text: &str| {
        let json = text.split_once('\n').map_or("", |(_, j)| j);
        serde_json::from_str::<serde_json::Value>(json).is_ok_and(|v| {
            v["paths"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|p| p["uplink"] == 1 && p["family"] == fam.to_string() && p["up"] == false)
        })
    };
    t.wait_for("the checkpoint recording A down", Duration::from_secs(10), || {
        Ok(a_down(
            &std::fs::read_to_string(f.dir.join("state/health.json")).unwrap_or_default(),
        ))
    })?;
    eprintln!(
        "the checkpoint recorded A down {:?} after the active set changed",
        changed.elapsed()
    );
    let killed = std::fs::read_to_string(f.dir.join("state/health.json")).unwrap_or_default();
    f.kill()?;
    f.start(&t)?;
    f.wait_log(&t, "warm=true", 2 * stack_families(fam).len(), Duration::from_secs(10))?;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let members = balancing_members(&t, fam)?;
        if members != ["wanb"] {
            // The checkpoint the restart read, and the daemons' logs: a
            // stale checkpoint tells from a warm start that misread it.
            let checkpoint = std::fs::read_to_string(f.dir.join("state/health.json")).unwrap_or_default();
            anyhow::bail!(
                "A never re-enters the active set: {members:?}; checkpoint at the kill: {killed}; now: {checkpoint}\nlog:\n{}",
                std::fs::read_to_string(&f.log).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(all_rules()?, rules, "no duplicate or missing rule");
    let report = flow.stop()?;
    assert_eq!(report.uplink(), Some(Uplink::B));
    assert!(report.continuous(Duration::from_millis(1000)), "{report:?}");
    t.upstream_up(Uplink::A)?;
    Ok(())
}

/// AS-20 and AS-18, the state directory: a reload that moves it is
/// rejected and changes nothing; moved while the daemon is stopped with its
/// artifacts kept, it carries the bindings, a valid checkpoint and the
/// sysctl baselines to the restart: warm start, A still out, the
/// connection on B uninterrupted, the same rules, and `cleanup` restores
/// the settings (FR-CFG-4, IMPL-5).
#[test]
#[ignore = "needs root and network namespaces"]
fn as20_state_dir_moves_only_while_stopped() -> Result<()> {
    let t = build();
    let svm = || t.router().sysctl_get("net.ipv4.conf.wana.src_valid_mark");
    let before = svm()?;
    let mut f = t.start_polywan(&polywan::ipv4(&ab()))?;
    f.wait_installed(&t)?;
    assert_eq!(svm()?, "1");
    t.upstream_down(Uplink::A)?;
    wait_members(&t, Family::V4, &["wanb"], Duration::from_secs(10))?;
    let flow = t.start_flow(
        Node::Client,
        testbed::plan::server(Family::V4, 9),
        Duration::from_millis(50),
    )?;
    std::thread::sleep(Duration::from_millis(500));
    let rules = polywan_rules(&t, Family::V4)?;
    let old = f.state.clone();
    let new = f.dir.join("moved-state");
    f.state = new.clone();
    f.write_config(&polywan::ipv4(&ab()))?;
    // AS-58: online check-config refuses the change while the daemon runs,
    // as the reload does (FR-CFG-4, FR-CFG-8).
    let out = f.cli_config(&["check-config"])?;
    let text = polywan::output_text(&out);
    assert!(
        !out.status.success() && text.contains("state_dir cannot change while PolyWAN runs"),
        "{text}"
    );
    f.reload()?;
    f.wait_log(&t, "reload_failed", 1, Duration::from_secs(5))?;
    assert!(
        f.log().contains("state_dir cannot change while PolyWAN runs"),
        "{}",
        f.log()
    );
    assert!(!new.exists(), "the rejected directory is not created");
    f.stop()?;
    std::fs::rename(&old, &new)?;
    f.start(&t)?;
    f.wait_log(&t, "warm=true", 2, Duration::from_secs(10))?;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        assert_eq!(
            balancing_members(&t, Family::V4)?,
            ["wanb"],
            "A never re-enters the active set"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(polywan_rules(&t, Family::V4)?, rules, "no duplicate or missing rule");
    assert!(!old.exists(), "nothing is written to the old directory");
    let report = flow.stop()?;
    assert_eq!(report.uplink(), Some(Uplink::B));
    assert!(report.continuous(Duration::from_millis(1000)), "{report:?}");
    f.stop()?;
    let out = f.cli_config(&["cleanup"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(svm()?, before, "the baselines moved with the directory");
    t.upstream_up(Uplink::A)?;
    Ok(())
}

per_family!(as19_reload_adds_removes_reorders_and_protects_ids);

/// AS-19 (FR-MARK-4): a reload adding, removing and reordering uplinks
/// leaves the connections of unchanged uplinks alone and moves no id; a
/// removed name keeps its id reserved and gets it back when re-added, a
/// renamed uplink gets a new id; each id is persisted before any artifact
/// uses it (watched while the persistence lane is held); `status` shows
/// every binding; `forget uplink` records
/// its label clear and stays `incomplete`, the id reserved, until the
/// clear exists; a fresh state directory
/// started twice with the same file gives the same ids. Overlays among
/// the blocks reordered: m5 `as19_reordered_overlays_keep_their_ids`.
fn as19_reload_adds_removes_reorders_and_protects_ids(fam: Family) -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::family(&ab(), fam))?;
    let writes = f.dir.join("slow-writes");
    f.set_env("POLYWAN_TEST_SLOW_WRITES", &writes.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    assert_eq!(uplink_bindings(&f)?, [("a".into(), 1, true), ("b".into(), 2, true)]);
    let flows = start_flows(&t, fam, 20, 20)?;
    std::thread::sleep(Duration::from_millis(500));
    // C added first in the file, A removed, B unchanged.
    f.write_config(&polywan::family(
        &[UplinkSpec::new(Uplink::C), UplinkSpec::new(Uplink::B)],
        fam,
    ))?;
    f.reload()?;
    f.wait_reloaded(&t, 1)?;
    // A path added by reload starts down and needs `rise` passed rounds.
    wait_members(&t, fam, &["ppp0", "wanb"], Duration::from_secs(20))?;
    std::thread::sleep(Duration::from_secs(1));
    flows_on_continuous(flows, &[Uplink::B])?;
    assert_eq!(
        uplink_bindings(&f)?,
        [("a".into(), 1, false), ("b".into(), 2, true), ("c".into(), 3, true)],
        "a's id stays reserved, c takes the lowest free one"
    );

    // Persisted before use: the persistence lane holds the reload's bind
    // for 3 s; a renamed uplink is a new key with a new id, and no artifact
    // uses id 4 while the manifest does not record it (each sample reads
    // the rules first, then the manifest).
    std::fs::write(&writes, "3000")?;
    let renamed = polywan::family(&[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)], fam)
        .replace("name = \"a\"", "name = \"fiber\"");
    f.write_config(&renamed)?;
    f.reload()?;
    let pinned = format!("{} rule show pref 1204", fam.flag());
    let fiber = ("uplink".to_owned(), "fiber".to_owned(), 4);
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut held = false;
    loop {
        let installed = !t.router().ip(&pinned)?.trim().is_empty();
        let recorded = manifest_bindings(&f)?.contains(&fiber);
        assert!(!installed || recorded, "id 4 used before the manifest recorded it");
        held |= !recorded;
        if installed {
            break;
        }
        anyhow::ensure!(Instant::now() < deadline, "id 4 never installed");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::fs::remove_file(&writes)?;
    assert!(held, "the manifest was observed without id 4 while the lane held it");
    f.wait_reloaded(&t, 2)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(20))?;

    // The removed name re-added gets its id back; the others stay reserved.
    f.write_config(&polywan::family(&ab(), fam))?;
    f.reload()?;
    f.wait_reloaded(&t, 3)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(20))?;
    assert_eq!(
        uplink_bindings(&f)?,
        [
            ("a".into(), 1, true),
            ("b".into(), 2, true),
            ("c".into(), 3, false),
            ("fiber".into(), 4, false)
        ]
    );

    // forget: refused while configured; a removed uplink's label clear
    // runs (no entry carries its bit here) and its id is released.
    let socket = f.control_socket().display().to_string();
    let out = f.cli_config(&["forget", "uplink", "a", "--socket", &socket])?;
    assert!(
        !out.status.success() && polywan::output_text(&out).contains("in_use"),
        "{}",
        polywan::output_text(&out)
    );
    // `incomplete` while the clear waits for the table's application, which
    // under the gate's load takes seconds (seen on min, 2026-11-08): as
    // FR-MARK-4 says, the same command reports the outcome later.
    let forget = || -> Result<serde_json::Value> {
        let out = f.cli_config(&["forget", "uplink", "c", "--json", "--socket", &socket])?;
        match serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            Ok(v) if v["result"] == "incomplete" => Ok(v),
            _ => Ok(serde_json::from_slice(&polywan::succeeded(out)?.stdout)?),
        }
    };
    let asked = Instant::now();
    let mut answer = forget()?;
    while answer["result"] == "incomplete" {
        anyhow::ensure!(
            asked.elapsed() < Duration::from_secs(30),
            "forget uplink c still incomplete after 30 s: {answer}\n{}",
            tail(&f.log(), 120)
        );
        std::thread::sleep(Duration::from_secs(1));
        answer = forget()?;
    }
    eprintln!("forget uplink c: {} after {:?}", answer["result"], asked.elapsed());
    assert_eq!(
        (
            answer["result"].as_str(),
            answer["number"].as_u64(),
            answer["cleared"].as_u64()
        ),
        (Some("released"), Some(3), Some(0))
    );
    let status = f.status()?;
    assert!(
        status["bindings"]["pending_clears"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{status}"
    );
    assert!(!uplink_bindings(&f)?.iter().any(|(k, ..)| k == "c"), "released");

    // A fresh state directory, twice, with the same file: the same ids.
    let reordered = [UplinkSpec::new(Uplink::B), UplinkSpec::new(Uplink::A)];
    for _ in 0..2 {
        f.stop()?;
        polywan::succeeded(f.cli_config(&["cleanup"])?)?;
        f.write_config(&polywan::family(&reordered, fam))?;
        f.start(&t)?;
        f.wait_installed(&t)?;
        assert_eq!(uplink_bindings(&f)?, [("b".into(), 1, true), ("a".into(), 2, true)]);
    }
    Ok(())
}

/// AS-19, AS-76 and FR-MARK-4: `forget uplink` records its label clear in
/// the manifest before anything else; a crash right after that record (at
/// the clear's step) leaves the clear pending and the id reserved across
/// the restart, so that a new uplink never takes it; the restarted daemon
/// repeats the clear by itself and releases the id, which a repeated
/// `forget uplink` then reports; offline, the key is gone.
#[test]
#[ignore = "needs root and network namespaces"]
fn as19_forget_uplink_is_repeated_after_a_crash() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.reload_with(&polywan::ipv4(&ab()[1..]))?;
    faults.arm_crash("forget: clear labels")?;
    let socket = f.control_socket().display().to_string();
    let out = f.cli_config(&["forget", "uplink", "a", "--socket", &socket])?;
    assert!(!out.status.success(), "{}", polywan::output_text(&out));
    f.wait_exit(&t, Duration::from_secs(10))?;
    faults.disarm()?;
    let manifest = state_body(&f.state.join("manifest.json"), "manifest")?;
    assert_eq!(manifest["pending_clears"][0]["key"], "a", "recorded before the crash");
    assert!(manifest_bindings(&f)?.contains(&("uplink".into(), "a".into(), 1)));
    // Restarted with a new uplink: the id stays reserved.
    f.write_config(&polywan::ipv4(&[
        UplinkSpec::new(Uplink::B),
        UplinkSpec::new(Uplink::C),
    ]))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    // The pending clear is repeated after the crash, then the id released;
    // c was bound at the start while 1 was still reserved.
    t.wait_for("a's id released", Duration::from_secs(10), || {
        Ok(!uplink_bindings(&f)?.iter().any(|(k, ..)| k == "a"))
    })?;
    assert_eq!(uplink_bindings(&f)?, [("b".into(), 2, true), ("c".into(), 3, true)]);
    let manifest = state_body(&f.state.join("manifest.json"), "manifest")?;
    assert!(
        manifest["pending_clears"].as_array().is_none_or(Vec::is_empty),
        "{manifest}"
    );
    let out = polywan::succeeded(f.cli_config(&["forget", "uplink", "a", "--json", "--socket", &socket])?)?;
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        (answer["result"].as_str(), answer["number"].as_u64()),
        (Some("released"), Some(1)),
        "the release, reported again"
    );
    f.stop()?;
    // Offline the key is no longer recorded.
    let out = f.cli_config(&["forget", "uplink", "a", "--json", "--socket", &socket])?;
    assert!(
        !out.status.success() && polywan::output_text(&out).contains("not_found"),
        "{}",
        polywan::output_text(&out)
    );
    Ok(())
}

/// The uplink bindings `status` shows: key, number, in use.
fn uplink_bindings(f: &polywan::Polywan) -> Result<Vec<(String, u64, bool)>> {
    bindings(f, "uplink")
}

/// The bindings recorded in the manifest: kind, key, number.
fn manifest_bindings(f: &polywan::Polywan) -> Result<Vec<(String, String, u64)>> {
    let v = state_body(&f.state.join("manifest.json"), "manifest")?;
    Ok(v["bindings"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| {
            (
                b["kind"].as_str().unwrap_or_default().to_owned(),
                b["key"].as_str().unwrap_or_default().to_owned(),
                b["number"].as_u64().unwrap_or(0),
            )
        })
        .collect())
}

per_family!(as32_conntrack_flush);

/// AS-32: a conntrack flush during a long-lived connection leaves the
/// daemon unaffected (FR-CT-3).
fn as32_conntrack_flush(fam: Family) -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    let rules = polywan_rules(&t, fam)?;
    let flow = t.start_flow(Node::Client, testbed::plan::server(fam, 30), Duration::from_millis(50))?;
    std::thread::sleep(Duration::from_millis(500));
    t.router().run("conntrack", ["-F"])?;
    std::thread::sleep(Duration::from_secs(2));
    let _ = flow.stop()?;
    assert_eq!(polywan_rules(&t, fam)?, rules);
    assert_eq!(balancing_members(&t, fam)?, ["wana", "wanb"]);
    let r = t.connect_many(Node::Client, fam, 10, 50, false)?;
    assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&r));
    Ok(())
}

per_family!(as41_downlink_prefix_and_off_subnet_gateway);

/// AS-41: a downlink prefix missing from main is warned about; a static
/// off-subnet gateway makes the path ready only with `gateway_onlink`.
fn as41_downlink_prefix_and_off_subnet_gateway(fam: Family) -> Result<()> {
    let t = build();
    let (lan, restore, gw) = match fam {
        Family::V4 => (
            "198.51.100.0/24",
            "route add 198.51.100.0/24 dev lan proto kernel scope link src 198.51.100.1",
            "10.99.0.1",
        ),
        Family::V6 => (
            "2001:db8:1::/64",
            "-6 route add 2001:db8:1::/64 dev lan proto kernel metric 256",
            "2001:db8:99::1",
        ),
    };
    t.router().ip(&format!("{} route del {lan} dev lan", fam.flag()))?;
    let mut f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    assert!(
        f.log()
            .contains(&format!("its network {lan} is missing from the main routing table")),
        "{}",
        f.log()
    );
    f.stop()?;
    t.router().ip(restore)?;
    // Provider A answers on an address outside the customer subnet.
    let host = if fam == Family::V4 { "32" } else { "128 nodad" };
    t.ns(Node::IspA).ip(&format!("addr add {gw}/{host} dev wan"))?;
    let off = |onlink: bool| {
        let extra = if onlink { "gateway_onlink = true\n" } else { "" };
        let a = UplinkSpec::new(Uplink::A).path(fam, &format!("gateway = \"{gw}\"\n{extra}"));
        polywan::family(&[a, UplinkSpec::new(Uplink::B)], fam)
    };
    // One state directory throughout (IMPL-6: no manifest, no adoption).
    f.write_config(&off(false))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    assert_eq!(
        balancing_members(&t, fam)?,
        ["wanb"],
        "A not ready without gateway_onlink"
    );
    f.stop()?;
    f.write_config(&off(true))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(5))?;
    let route = path_route(&t, fam, 1001)?;
    assert!(
        route.contains(&format!("via {gw}")) && route.contains("onlink"),
        "{route}"
    );
    Ok(())
}

per_family!(as42_router_reply_from_a_secondary_address);

/// AS-42: a router service answers from a secondary address of A through A
/// while the active set is empty (INV-5).
fn as42_router_reply_from_a_secondary_address(fam: Family) -> Result<()> {
    let t = build();
    let ups = [
        UplinkSpec::new(Uplink::A).priority(None),
        UplinkSpec::new(Uplink::B).priority(None),
    ];
    let (secondary, len) = match fam {
        Family::V4 => ("192.0.2.250", 24),
        Family::V6 => ("2001:db8:a:ffff::250", 64),
    };
    let nodad = if fam == Family::V6 { " nodad" } else { "" };
    t.router().ip(&format!("addr add {secondary}/{len} dev wana{nodad}"))?;
    let f = t.start_polywan(&polywan::family(&ups, fam))?;
    f.wait_installed(&t)?;
    assert!(balancing_members(&t, fam)?.is_empty(), "empty active set");
    let _server = serve_in(&t, Node::Router)?;
    let ipk = ip(fam);
    counter(
        &t,
        "a",
        &format!("oifname \"wana\" {ipk} saddr {secondary} tcp sport 7000"),
    )?;
    counter(&t, "other", &format!("oifname != \"wana\" {ipk} saddr {secondary}"))?;
    let r = t.connect_to(
        Node::Inet,
        &[endpoint(secondary, 7000)],
        10,
        false,
        Duration::from_secs(2),
    )?;
    assert!(
        r.iter().all(|c| c.outcome == Outcome::Ok),
        "{:?}",
        r.iter().map(|c| c.outcome).collect::<Vec<_>>()
    );
    assert!(counter_value(&t, "a")? >= 20);
    assert_eq!(counter_value(&t, "other")?, 0);
    Ok(())
}

/// AS-10: the DHCP lease of A changes address and gateway; PolyWAN's artifacts
/// follow within 1 s; connections on B are unaffected.
#[test]
#[ignore = "needs root and network namespaces"]
fn as10_lease_change_updates_artifacts_within_a_second() -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::ipv4(&ab()))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let flows = start_flows(&t, Family::V4, 40, 20)?;
    std::thread::sleep(Duration::from_millis(500));
    let old = address(&t, Family::V4, Uplink::A)?;
    t.ns(Node::IspA).ip("addr add 192.0.2.254/24 dev wan")?;
    // What a DHCP client does on a new lease (the default route keeps the
    // harness realm that marks operating-system routes).
    let r = t.router();
    let realm = r.run("ip", ["-4", "route", "show", "default", "dev", "wana"])?;
    let realm = realm
        .split_whitespace()
        .skip_while(|w| *w != "realm")
        .nth(1)
        .unwrap_or("99")
        .to_owned();
    let start = Instant::now();
    r.ip(&format!("addr del {old}/24 dev wana"))?;
    r.ip("addr add 192.0.2.77/24 dev wana")?;
    r.ip(&format!(
        "route replace default via 192.0.2.254 dev wana metric 100 realm {realm}"
    ))?;
    t.wait_for(
        "A's path route with the new gateway and source",
        Duration::from_secs(3),
        || {
            let p = path_route(&t, Family::V4, 1001)?;
            Ok(p.contains("via 192.0.2.254") && p.contains("src 192.0.2.77"))
        },
    )?;
    let took = start.elapsed();
    assert!(took <= Duration::from_secs(1), "updated after {took:?}");
    let rules = polywan_rules(&t, Family::V4)?.join("\n");
    assert!(
        rules.contains("from 192.0.2.77") && !rules.contains(&format!("from {old} ")),
        "{rules}"
    );
    assert!(f.log().contains("path discovery changed uplink=1"), "{}", f.log());
    std::thread::sleep(Duration::from_secs(1));
    flows_on_continuous(flows, &[Uplink::B])?;
    Ok(())
}

/// AS-10's duplicated address (FR-DISC-2): A, declared first, is given B's
/// address while B is ready: B keeps it and stays ready, A is not ready
/// with `address_conflict`, also across B's carrier loss and a restart in
/// the same boot; A is ready again once the address leaves it. Without a
/// holder (its record removed while stopped), both lines having the
/// address at a start: A, declared first, keeps it.
#[test]
#[ignore = "needs root and network namespaces"]
fn as10_a_duplicated_address_stays_with_its_holder() -> Result<()> {
    let t = build();
    let fam = Family::V4;
    let mut f = t.start_polywan(&polywan::ipv4(&ab()))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let r = t.router();
    let b = address(&t, fam, Uplink::B)?;
    let conflicted = |f: &polywan::Polywan, line: &str, what: &str| {
        f.wait_path_where(&t, line, fam, what, Duration::from_secs(5), |p| {
            p["ready"] == false && p["readiness_reason"] == "address_conflict"
        })
    };
    let ready = |f: &polywan::Polywan, line: &str, what: &str| {
        f.wait_path_where(&t, line, fam, what, Duration::from_secs(10), |p| p["ready"] == true)
    };
    r.ip(&format!("addr add {b}/32 dev wana"))?;
    conflicted(&f, "a", "the newcomer")?;
    ready(&f, "b", "the holder")?;

    t.carrier_down(Uplink::B)?;
    f.wait_path_where(&t, "b", fam, "B's carrier lost", Duration::from_secs(5), |p| {
        p["readiness_reason"] == "carrier_lost"
    })?;
    conflicted(&f, "a", "while B is not ready")?;
    t.carrier_up(Uplink::B)?;
    ready(&f, "b", "B's carrier back")?;
    conflicted(&f, "a", "after B's carrier loss")?;

    f.stop()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    ready(&f, "b", "after a restart")?;
    conflicted(&f, "a", "after a restart")?;

    r.ip(&format!("addr del {b}/32 dev wana"))?;
    ready(&f, "a", "the address gone from A")?;

    f.stop()?;
    let record = f.lock.parent().context("the runtime directory")?.join("holders");
    std::fs::remove_file(&record).with_context(|| format!("{}", record.display()))?;
    r.ip(&format!("addr add {b}/32 dev wana"))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    ready(&f, "a", "declared first, at a start")?;
    conflicted(&f, "b", "declared second, at a start")?;
    Ok(())
}

/// AS-10, IPv6: A is renumbered (a new address, the old one removed) and a
/// better router appears on its link; PolyWAN's artifacts follow within 1 s,
/// connections on B are unaffected. Like the IPv4 variant's DHCP client,
/// the harness does what SLAAC and a second router's advertisements would,
/// with SLAAC off on A so that the old address does not come back.
#[test]
#[ignore = "needs root and network namespaces"]
fn as10_lease_change_updates_artifacts_within_a_second_ipv6() -> Result<()> {
    let t = build();
    let r = t.router();
    r.sysctl(&["net.ipv6.conf.wana.autoconf=0"])?;
    let f = t.start_polywan(&polywan::family(&ab(), Family::V6))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V6, &["wana", "wanb"], Duration::from_secs(10))?;
    let flows = start_flows(&t, Family::V6, 40, 20)?;
    std::thread::sleep(Duration::from_millis(500));
    let old = address(&t, Family::V6, Uplink::A)?;
    t.ns(Node::IspA).ip("addr add fe80::99/64 dev wan nodad")?;
    let start = Instant::now();
    r.ip("addr add 2001:db8:a:ffff::77/64 dev wana nodad")?;
    r.ip(&format!("addr del {old}/64 dev wana"))?;
    r.ip("-6 route add default via fe80::99 dev wana metric 512 proto ra")?;
    t.wait_for(
        "A's path route with the new gateway and source",
        Duration::from_secs(3),
        || {
            let p = path_route(&t, Family::V6, 1001)?;
            Ok(p.contains("via fe80::99") && p.contains("src 2001:db8:a:ffff::77"))
        },
    )?;
    let took = start.elapsed();
    assert!(took <= Duration::from_secs(1), "updated after {took:?}");
    let rules = polywan_rules(&t, Family::V6)?.join("\n");
    assert!(
        rules.contains("from 2001:db8:a:ffff::77") && !rules.contains(&format!("from {old} ")),
        "{rules}"
    );
    assert!(f.log().contains("path discovery changed uplink=1"), "{}", f.log());
    std::thread::sleep(Duration::from_secs(1));
    flows_on_continuous(flows, &[Uplink::B])?;
    Ok(())
}

/// AS-11: the PPP uplink reconnects with a new interface index and a new
/// address; as in AS-10, artifacts follow within 1 s of the new address and
/// connections on B are unaffected; per-interface settings are applied
/// again.
#[test]
#[ignore = "needs root and network namespaces"]
fn as11_ppp_reconnection_with_a_new_ifindex() -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::ipv4(&abc()))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["ppp0", "wana", "wanb"], Duration::from_secs(10))?;
    let before = t.ifindex("ppp0").expect("ppp0");
    let old = address(&t, Family::V4, Uplink::C)?;
    assert!(path_route(&t, Family::V4, 1003)?.contains("dev ppp0"));
    // Over three uplinks: 24 flows leave B without one once in 17,000 runs
    // (12 did once in 130).
    let flows = start_flows(&t, Family::V4, 50, 24)?;
    std::thread::sleep(Duration::from_millis(500));
    t.pppoe_renumber("203.0.113.20")?;
    t.wait_for(
        "ppp0 back with a new index and address",
        Duration::from_secs(30),
        || Ok(t.ifindex("ppp0").is_some_and(|i| i != before) && !address(&t, Family::V4, Uplink::C)?.is_empty()),
    )?;
    let start = Instant::now();
    let addr = address(&t, Family::V4, Uplink::C)?;
    assert_ne!(addr, old, "a new address");
    t.wait_for("C's path route on the new ppp0", Duration::from_secs(3), || {
        let route = path_route(&t, Family::V4, 1003)?;
        Ok(route.contains("dev ppp0") && route.contains(&format!("src {addr}")))
    })?;
    let took = start.elapsed();
    // The daemon's log since the renumbering explains a late update (an
    // offload objects' change or a retirement before the route, load):
    // a gate run of 2026-11-07, 1.3 s on min under three masks, not reproduced in 30
    // runs under load before or after the takeover barrier.
    assert!(
        took <= Duration::from_secs(1),
        "updated after {took:?}\n{}",
        tail(&f.log(), 80)
    );
    t.wait_for("the source rules of the new address", Duration::from_secs(1), || {
        let rules = polywan_rules(&t, Family::V4)?.join("\n");
        Ok(rules.contains(&format!("from {addr} ")) && !rules.contains(&format!("from {old} ")))
    })?;
    let svm = t.router().sysctl_get("net.ipv4.conf.ppp0.src_valid_mark")?;
    assert_eq!(svm, "1", "per-interface settings re-applied");
    std::thread::sleep(Duration::from_secs(1));
    flows_on_continuous(flows, &[Uplink::B])?;
    Ok(())
}

per_family!(as22_unanswered_and_one_way_flows_stay_on_their_uplink);

/// AS-22: retransmitted SYNs without answer and one-way UDP flows while the
/// active set changes: every packet of each flow leaves through one uplink.
fn as22_unanswered_and_one_way_flows_stay_on_their_uplink(fam: Family) -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    t.inet().nft("table inet blackhole {\n  chain in {\n    type filter hook prerouting priority 0; policy accept;\n    tcp dport 9999 drop\n  }\n}\n")?;
    // The UDP flows are told apart by their (pre-NAT) source port.
    let (ty, ipk) = (addr_type(fam), ip(fam));
    t.router().nft(&format!("table inet t_flows {{\n  set flows_tcp {{ type {ty} . inet_service . ifname; flags dynamic; size 4096; }}\n  set flows_udp {{ type inet_service . ifname; flags dynamic; size 4096; }}\n  chain post {{\n    type filter hook postrouting priority 300; policy accept;\n    oifname {{ \"wana\", \"wanb\" }} tcp dport 9999 add @flows_tcp {{ {ipk} daddr . ct original proto-src . oifname }}\n    oifname {{ \"wana\", \"wanb\" }} udp dport 7002 add @flows_udp {{ ct original proto-src . oifname }}\n  }}\n}}\n"))?;
    let dsts: Vec<String> = (60..70)
        .map(|n| std::net::SocketAddr::new(testbed::plan::server(fam, n), 9999).to_string())
        .collect();
    std::thread::scope(|s| -> Result<()> {
        let syn = s.spawn(|| t.connect_to(Node::Client, &dsts, 10, false, Duration::from_secs(7)));
        let udp: Vec<_> = (0..5u16)
            .map(|i| {
                let t = &t;
                s.spawn(move || {
                    t.udp_send(
                        Node::Client,
                        testbed::plan::server(fam, 70 + i as u8),
                        43000 + i,
                        60,
                        Duration::from_millis(100),
                    )
                })
            })
            .collect();
        for _ in 0..2 {
            std::thread::sleep(Duration::from_millis(1200));
            t.upstream_down(Uplink::B)?;
            wait_members(&t, fam, &["wana"], Duration::from_secs(5))?;
            t.upstream_up(Uplink::B)?;
            wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(8))?;
        }
        syn.join().expect("syn thread")?;
        for u in udp {
            u.join().expect("udp thread")?;
        }
        Ok(())
    })?;
    let listing = t.router().run("nft", ["-j", "list", "table", "inet", "t_flows"])?;
    let v: serde_json::Value = serde_json::from_str(&listing)?;
    let mut flows: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> = Default::default();
    for o in v["nftables"].as_array().into_iter().flatten() {
        let Some(set) = o.get("set") else { continue };
        for e in set["elem"].as_array().into_iter().flatten() {
            let parts = e["concat"]
                .as_array()
                .or_else(|| e["elem"]["val"]["concat"].as_array())
                .cloned()
                .unwrap_or_default();
            let parts: Vec<String> = parts.iter().map(|p| p.to_string()).collect();
            if let Some((ifname, key)) = parts.split_last() {
                flows
                    .entry(format!("{} {}", set["name"], key.join(" ")))
                    .or_default()
                    .insert(ifname.clone());
            }
        }
    }
    assert!(flows.len() >= 12, "flows seen: {flows:?}");
    let split: Vec<_> = flows.iter().filter(|(_, ifs)| ifs.len() > 1).collect();
    assert!(split.is_empty(), "flows that changed uplink: {split:?}");
    Ok(())
}

per_family!(as30_replies_with_an_empty_active_set);
per_family!(as30_a_slow_installation_holds_the_first_round);

/// Whether the daemon log has a path's "probing starts" line with `reason`.
fn probing_started(log: &str, uplink: u8, reason: &str) -> bool {
    let path = format!("uplink={uplink} ");
    log.lines()
        .any(|l| l.contains(&format!("probing starts: {reason}")) && l.contains(&path))
}

/// AS-30, startup: B's probe rule fails from the start. B's probing does
/// not wait for it forever: it starts without it once its wait is over
/// (FR-PROBE-4), and its rounds decide; once the rule applies, every path
/// is probed and joins.
#[test]
#[ignore = "needs root and network namespaces"]
fn as30_startup_with_a_probe_rule_failing() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&abc()))?;
    f.set_env("POLYWAN_LOG", "debug");
    let faults = Faults::new(&mut f);
    faults.arm_matching("(ProbeLookup(UplinkId(2)))")?;
    f.start(&t)?;
    f.wait_log(
        &t,
        ::polywan::doc::Code::ApplyFailed.as_str(),
        1,
        Duration::from_secs(10),
    )?;
    t.wait_for("B's probing after its wait", Duration::from_secs(15), || {
        Ok(probing_started(
            &f.log(),
            2,
            "its probe route and rules still missing after the wait",
        ))
    })
    .with_context(|| f.log())?;
    faults.disarm()?;
    let repaired = f.log().len();
    wait_members(&t, Family::V4, &["ppp0", "wana", "wanb"], Duration::from_secs(70))?;
    t.wait_for("a round of B after the repair", Duration::from_secs(15), || {
        Ok(f.log()[repaired..].contains("probe round uplink=2 family=ipv4 passed=true"))
    })?;
    f.stop()?;
    Ok(())
}

/// AS-30 and FR-PROBE-4: an installation that stays stalled does not keep
/// the paths up without probing: 10 s after they became ready each path's
/// probing starts without its probe route and rules, and its rounds
/// decide; once the installation proceeds, each passes again.
#[test]
#[ignore = "needs root and network namespaces"]
fn as30_probing_starts_after_its_wait() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    f.set_env("POLYWAN_LOG", "debug");
    let stall = Stall::new(&mut f)?;
    stall.set("reconciler-op")?;
    // Under the packaged unit (AS-34's phase) `systemctl start` waits for
    // the readiness, which the stalled installation withholds.
    f.set_unit_options(testbed::unit::UnitOptions {
        no_block: true,
        ..Default::default()
    });
    f.start(&t)?;
    f.wait_log(&t, "stalled by the test hook", 1, Duration::from_secs(10))?;
    std::thread::sleep(Duration::from_secs(7));
    let early = f.log();
    let reason = "its probe route and rules still missing after the wait";
    let started = t.wait_for(
        "both paths' probing after the wait, and a round of each while stalled",
        Duration::from_secs(20),
        || {
            let log = f.log();
            Ok([1, 2].iter().all(|u| {
                probing_started(&log, *u, reason) && log.contains(&format!("probe round uplink={u} family=ipv4"))
            }))
        },
    );
    stall.clear()?;
    started.with_context(|| f.log())?;
    assert!(
        !early.contains("probing starts"),
        "probing started before its wait was over:\n{early}"
    );
    let released = f.log().len();
    f.wait_installed(&t)?;
    for uplink in [1, 2] {
        t.wait_for(
            &format!("a passed round of uplink {uplink}"),
            Duration::from_secs(30),
            || Ok(f.log()[released..].contains(&format!("probe round uplink={uplink} family=ipv4 passed=true"))),
        )?;
    }
    f.stop()?;
    Ok(())
}

/// AS-30 and FR-PROBE-4 on a slow cold installation (seen under load on
/// min: the batch with the probe rules took 1.35 s, every first attempt was
/// lost, both paths went down and an outage was reported): with no
/// operating-system default route, the Reconciler stalled before its first
/// operation, no probe round runs while the probe route and rules are
/// missing; once they are installed, the first rounds pass on both lines,
/// and no path goes down and no outage starts.
fn as30_a_slow_installation_holds_the_first_round(fam: Family) -> Result<()> {
    let t = build();
    let (gwa, gwb) = (gateway(&t, fam, Uplink::A)?, gateway(&t, fam, Uplink::B)?);
    let ups = [
        UplinkSpec::new(Uplink::A)
            .priority(None)
            .path(fam, &format!("gateway = \"{gwa}\"")),
        UplinkSpec::new(Uplink::B)
            .priority(None)
            .path(fam, &format!("gateway = \"{gwb}\"")),
    ];
    let targets = match fam {
        Family::V4 => "\"tcp:9.9.9.9:443\", \"tcp:208.67.222.222:443\"",
        Family::V6 => "\"tcp:[2620:fe::fe]:443\", \"tcp:[2001:4860:4860::8888]:443\"",
    };
    let health = HealthSpec {
        text: format!(
            "interval = \"1s\"\nstandby_interval = \"1s\"\ntimeout = \"300ms\"\nattempts = 2\nrequired_reachable = 2\n[health.{fam}]\ntargets = [{targets}]\n"
        ),
    };
    if fam == Family::V6 {
        t.router().sysctl(&[
            "net.ipv6.conf.wana.accept_ra_defrtr=0",
            "net.ipv6.conf.wanb.accept_ra_defrtr=0",
        ])?;
    }
    for u in ["wana", "wanb"] {
        let _ = t
            .router()
            .output("ip", [fam.flag(), "route", "del", "default", "dev", u])?;
    }
    let mut f = t.prepare_polywan(&polywan::config(&ups, &[fam], &health, "", ""))?;
    f.set_env("POLYWAN_LOG", "debug");
    let stall = Stall::new(&mut f)?;
    stall.set("reconciler-op")?;
    // Under the packaged unit (AS-34's phase) `systemctl start` waits for
    // the readiness, which the stalled installation withholds.
    f.set_unit_options(testbed::unit::UnitOptions {
        no_block: true,
        ..Default::default()
    });
    f.start(&t)?;
    f.wait_log(&t, "stalled by the test hook", 1, Duration::from_secs(10))?;
    // Longer than a round (two attempts of 300 ms) and its interval.
    std::thread::sleep(Duration::from_secs(2));
    let held = f.log();
    stall.clear()?;
    for line in ["probe attempt lost", "probe round"] {
        assert!(
            !held.contains(line),
            "{line:?} while the installation was held:\n{held}"
        );
    }
    f.wait_installed(&t)?;
    for uplink in [1, 2] {
        f.wait_log(
            &t,
            &format!("probe round uplink={uplink} family={fam} passed=true"),
            1,
            Duration::from_secs(10),
        )
        .with_context(|| f.log())?;
    }
    std::thread::sleep(Duration::from_secs(3));
    let log = f.log();
    assert_eq!(
        log.matches("probing starts: its probe route and rules installed")
            .count(),
        2,
        "{log}"
    );
    for bad in ["passed=false", "to=Down", "outage_started"] {
        assert!(!log.contains(bad), "{bad:?} after a slow installation:\n{log}");
    }
    Ok(())
}

/// AS-30: with an empty active set and no operating-system default route,
/// inbound DNAT traffic, connections to router listeners and ICMP and TCP
/// probe replies are accepted; without the source rule of the probe source,
/// ICMP probe replies fail the IPv4 reverse-path check (negative control).
fn as30_replies_with_an_empty_active_set(fam: Family) -> Result<()> {
    let t = build();
    // Static gateways: the operating-system default routes go away (for
    // IPv6 also those of later Router Advertisements; the harness's leak6
    // route stays: it drops what it carries, so it masks no error).
    let (gwa, gwb) = (gateway(&t, fam, Uplink::A)?, gateway(&t, fam, Uplink::B)?);
    let ups = [
        UplinkSpec::new(Uplink::A)
            .priority(None)
            .path(fam, &format!("gateway = \"{gwa}\"")),
        UplinkSpec::new(Uplink::B)
            .priority(None)
            .path(fam, &format!("gateway = \"{gwb}\"")),
    ];
    let config = |targets: &str| {
        let health = HealthSpec {
            text: format!(
                "interval = \"1s\"\nstandby_interval = \"1s\"\ntimeout = \"300ms\"\nattempts = 2\nrequired_reachable = 2\n[health.{fam}]\ntargets = [{targets}]\n"
            ),
        };
        polywan::config(&ups, &[fam], &health, "", "")
    };
    if fam == Family::V6 {
        t.router().sysctl(&[
            "net.ipv6.conf.wana.accept_ra_defrtr=0",
            "net.ipv6.conf.wanb.accept_ra_defrtr=0",
        ])?;
    }
    for u in ["wana", "wanb"] {
        let _ = t
            .router()
            .output("ip", [fam.flag(), "route", "del", "default", "dev", u])?;
    }
    // Each kind of probe separately, both of its targets required.
    let (icmp, tcp) = match fam {
        Family::V4 => (
            "\"icmp:1.1.1.1\", \"icmp:8.8.8.8\"",
            "\"tcp:9.9.9.9:443\", \"tcp:208.67.222.222:443\"",
        ),
        Family::V6 => (
            "\"icmp:2606:4700:4700::1111\", \"icmp:2001:4860:4860::8888\"",
            "\"tcp:[2620:fe::fe]:443\", \"tcp:[2001:4860:4860::8888]:443\"",
        ),
    };
    // TCP first; the ICMP configuration stays for the rest. One state
    // directory: without its manifest the second start would refuse the
    // first one's objects (IMPL-6).
    let mut f = t.prepare_polywan(&config(tcp))?;
    // Each probe round's outcome (reachable targets, loss, RTT) is in the
    // log a failure prints (min, a gate run of 2026-11-21: a TCP round failed at
    // startup); a timeout and a local socket error both count as lost
    // there, a refusal as a reply.
    f.set_env("POLYWAN_LOG", "debug");
    for (kind, targets) in [("TCP", tcp), ("ICMP", icmp)] {
        if kind == "ICMP" {
            f.stop()?;
            f.write_config(&config(targets))?;
        }
        f.start(&t)?;
        f.wait_installed(&t)?;
        assert!(balancing_members(&t, fam)?.is_empty());
        std::thread::sleep(Duration::from_secs(5));
        assert!(
            !f.log().contains("to=Down"),
            "{kind} probe replies accepted:\n{}",
            f.log()
        );
        assert_eq!(gateway(&t, fam, Uplink::A)?, "", "no operating-system default route");
    }
    let _client = serve_in(&t, Node::Client)?;
    let _router = serve_in(&t, Node::Router)?;
    t.router().nft(&format!(
        "table {} admin {{\n  chain pre {{\n    type nat hook prerouting priority -100; policy accept;\n    iifname \"wana\" tcp dport 8007 dnat to {}\n  }}\n}}\n",
        ip(fam),
        endpoint(&lan_client(fam).to_string(), testbed::plan::TCP_PORT)
    ))?;
    let a = address(&t, fam, Uplink::A)?;
    for dst in [endpoint(&a, 8007), endpoint(&a, 7000)] {
        let r = t.connect_to(Node::Inet, std::slice::from_ref(&dst), 5, false, Duration::from_secs(2))?;
        assert!(
            r.iter().all(|c| c.outcome == Outcome::Ok),
            "{dst}: {:?}",
            r.iter().map(|c| c.outcome).collect::<Vec<_>>()
        );
    }
    if fam == Family::V6 {
        // The negative control is IPv4-only (§14.3, AS-30): IPv6 has no
        // reverse-path filter.
        f.stop()?;
        return Ok(());
    }
    // Negative control: freeze the daemon, remove the source rule of A's
    // address, and watch ICMP probe replies fail the reverse-path check.
    f.signal("STOP")?;
    t.router().ip(&format!("rule del from {a} pref 1301"))?;
    let drops = || -> Result<u64> {
        let out = t.router().run("nstat", ["-az", "TcpExtIPReversePathFilter"])?;
        Ok(out
            .lines()
            .find_map(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
            .unwrap_or(0))
    };
    let before = drops()?;
    let ping = t.router().output(
        "ping",
        [
            "-n",
            "-c",
            "3",
            "-W",
            "1",
            "-I",
            "wana",
            "-m",
            &polywan::encode(0x41).to_string(),
            "1.1.1.1",
        ],
    )?;
    assert!(
        !ping.status.success(),
        "replies must be dropped without the source rule"
    );
    assert!(drops()? > before, "reverse-path drops counted");
    f.signal("CONT")?;
    f.stop()?;
    Ok(())
}

per_family!(as37_removed_uplink_connections_are_rejected_not_moved);

/// AS-37: an uplink removed by reload with a live connection: its packets
/// are rejected by the path guard, never balanced; router traffic bound to
/// its interface never leaves through another interface (INV-2, INV-3).
fn as37_removed_uplink_connections_are_rejected_not_moved(fam: Family) -> Result<()> {
    let t = build();
    let ups = [
        UplinkSpec::new(Uplink::C),
        UplinkSpec::new(Uplink::A).priority(Some(2)),
        UplinkSpec::new(Uplink::B).priority(Some(2)),
    ];
    let mut f = t.prepare_polywan(&polywan::family(&ups, fam))?;
    // The withdrawal's report reads every nft run and its duration, logged
    // at debug level.
    f.set_env("POLYWAN_LOG", "debug");
    f.start(&t)?;
    f.wait_installed(&t)?;
    assert_eq!(balancing_members(&t, fam)?, ["ppp0"]);
    t.reset_counters()?;
    let flow = t.start_flow(Node::Client, testbed::plan::server(fam, 77), Duration::from_millis(50))?;
    std::thread::sleep(Duration::from_millis(700));
    let (ipk, s77, s78) = (ip(fam), testbed::plan::server(fam, 77), testbed::plan::server(fam, 78));
    counter(
        &t,
        "moved",
        &format!("oifname {{ \"wana\", \"wanb\" }} {ipk} daddr {{ {s77}, {s78} }}"),
    )?;
    f.write_config(&polywan::family(&ups[1..], fam))?;
    f.reload()?;
    f.wait_reloaded(&t, 1)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(5))?;
    t.wait_for("C's path route withdrawn", Duration::from_secs(5), || {
        Ok(path_route(&t, fam, 1001)?.is_empty())
    })
    // Seen on min under three masks (gate runs of 2026-11-07: the
    // daemon silent for 5 s after the reload), not reproduced in 30 runs
    // under load: the table and the daemon's log from the reload on.
    .with_context(|| {
        format!(
            "table 1001: {}\n{}",
            path_route(&t, fam, 1001).unwrap_or_default(),
            since_last(&f.log(), "config_reloaded", 600)
        )
    })?;
    // The connection keeps trying (retransmissions arrive from the LAN), and
    // none of its packets leaves, not even through C.
    counter(&t, "via_c", &format!("oifname \"ppp0\" {ipk} daddr {s77}"))?;
    t.router().nft(&format!(
        "table inet t_tries {{\n  counter c {{}}\n  chain pre {{\n    type filter hook prerouting priority -300; policy accept;\n    iifname \"lan\" {ipk} daddr {s77} counter name c\n  }}\n}}\n",
    ))?;
    // Only retransmissions arrive, their backoff doubling from 200 ms.
    t.wait_for("the connection keeps sending", Duration::from_secs(15), || {
        Ok(t.router().counter("inet", "t_tries", "c")? > 0)
    })?;
    assert_eq!(
        counter_value(&t, "via_c")?,
        0,
        "rejected by the path guard, not sent through C"
    );
    let report = flow.stop()?;
    assert_eq!(report.uplink(), Some(Uplink::C));
    assert_eq!(t.leaks(fam)?, 0, "INV-3 for the connection of the removed uplink");
    // Router traffic bound to C's interface: outside INV-3 (§4.1.1), it
    // may leave on-link through C but never through another interface.
    let _ = t
        .router()
        .output("ping", ["-n", "-c", "2", "-W", "1", "-I", "ppp0", &s78.to_string()])?;
    assert_eq!(
        counter_value(&t, "moved")?,
        0,
        "no packet of the connection or of the bound traffic left through A or B"
    );
    Ok(())
}

per_family!(as38_warm_restart_and_cold_start_after_reboot);

/// AS-38: the checkpoint stays fresh without transitions, so a restart keeps
/// a down path down (warm start); after a reboot (another boot id) the start
/// is cold.
fn as38_warm_restart_and_cold_start_after_reboot(fam: Family) -> Result<()> {
    let t = build();
    let mut f = t.start_polywan(&polywan::config(
        &ab(),
        &[fam],
        &HealthSpec::fast(),
        "all_down_policy = \"keep\"",
        "",
    ))?;
    f.wait_installed(&t)?;
    t.upstream_down(Uplink::A)?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(10))?;
    let checkpoint = f.dir.join("state/health.json");
    let stamp =
        |p: &std::path::Path| -> Result<u64> { Ok(state_body(p, "health")?["boottime_ms"].as_u64().unwrap_or(0)) };
    let first = stamp(&checkpoint)?;
    // Rewritten at least every 30 s without transitions.
    t.wait_for("the checkpoint rewritten", Duration::from_secs(32), || {
        Ok(stamp(&checkpoint).unwrap_or(0) > first)
    })?;
    f.stop()?;
    f.start(&t)?;
    f.wait_log(
        &t,
        &format!("initial path state uplink=1 family={fam} state=Down warm=true"),
        1,
        Duration::from_secs(10),
    )?;
    f.wait_installed(&t)?;
    assert_eq!(balancing_members(&t, fam)?, ["wanb"]);
    f.stop()?;
    // Reboot: another boot identifier.
    let text = std::fs::read_to_string(&checkpoint)?;
    let boot = state_body(&checkpoint, "health")?["boot_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    std::fs::write(&checkpoint, text.replace(&boot, "00000000-0000-0000-0000-000000000000"))?;
    f.start(&t)?;
    f.wait_log(
        &t,
        &format!("initial path state uplink=1 family={fam} state=Up warm=false"),
        1,
        Duration::from_secs(10),
    )?;
    f.wait_log(
        &t,
        &format!("uplink=1 family={fam} from=Up to=Down reason=probe_failed"),
        1,
        Duration::from_secs(10),
    )?;
    t.upstream_up(Uplink::A)?;
    Ok(())
}

per_family!(as50_unmanaged_interface_replies_are_not_pinned);

/// AS-50: a connection from a host behind an interface PolyWAN does not manage
/// to a LAN host, whose replies follow the balancing route: the replies are
/// never assigned a path and continue through the other uplink when theirs
/// loses readiness.
fn as50_unmanaged_interface_replies_are_not_pinned(fam: Family) -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    let _client = serve_in(&t, Node::Client)?;
    let remote = unmanaged_link(&t, fam)?;
    let ipk = ip(fam);
    counter(&t, "a", &format!("oifname \"wana\" {ipk} daddr {remote}"))?;
    counter(&t, "b", &format!("oifname \"wanb\" {ipk} daddr {remote}"))?;
    let flow = t.start_flow(Node::Inet, lan_client(fam), Duration::from_millis(50))?;
    std::thread::sleep(Duration::from_secs(1));
    let ct = t.router().run(
        "conntrack",
        [
            "-L",
            "-f",
            &fam.to_string(),
            "-s",
            &remote.to_string(),
            "-d",
            &lan_client(fam).to_string(),
        ],
    )?;
    let marks: Vec<&str> = ct.split_whitespace().filter(|w| w.starts_with("mark=")).collect();
    assert!(
        !marks.is_empty()
            && marks
                .iter()
                .all(|m| m.trim_start_matches("mark=").parse::<u32>().unwrap_or(1) & polywan::mask() == 0),
        "{ct}"
    );
    let (a, b) = (counter_value(&t, "a")?, counter_value(&t, "b")?);
    let used = if a > b { Uplink::A } else { Uplink::B };
    assert!(a.min(b) == 0 && a.max(b) > 0, "replies through one uplink: a={a} b={b}");
    t.carrier_down(used)?;
    std::thread::sleep(Duration::from_secs(3));
    let report = flow.stop()?;
    assert!(report.continuous(Duration::from_millis(2500)), "{report:?}");
    let other = if used == Uplink::A {
        counter_value(&t, "b")?
    } else {
        counter_value(&t, "a")?
    };
    assert!(other > 0, "replies continued through the other uplink");
    t.carrier_up(used)?;
    Ok(())
}

per_family!(as21_router_originated_traffic);

/// AS-21: router-originated traffic. Unbound connections are balanced;
/// connections bound to A's address use A, also outside the active set;
/// connections bound to A's interface never leave through another interface
/// and behave as §4.1.1 describes, for TCP and UDP, on the Ethernet and the
/// point-to-point uplink, with the path in and outside the active set and
/// with its path route withdrawn.
fn as21_router_originated_traffic(fam: Family) -> Result<()> {
    use testbed::agent::Binding;
    let t = build();
    let f = t.start_polywan(&polywan::family(&abc(), fam))?;
    f.wait_installed(&t)?;
    let ok = |r: &[testbed::ConnResult]| r.iter().all(|c| c.outcome == Outcome::Ok);
    // Unbound: balanced over A and B.
    let r = t.connect_to(
        Node::Router,
        &servers(fam, 1, 50, TCP_PORT),
        200,
        false,
        Duration::from_secs(2),
    )?;
    let counts = tally(&r);
    assert!(
        ok(&r) && counts.contains_key(&Some(Uplink::A)) && counts.contains_key(&Some(Uplink::B)),
        "{counts:?}"
    );
    let a: std::net::IpAddr = address(&t, fam, Uplink::A)?.parse()?;
    let by_addr = Binding {
        source: Some(a),
        device: None,
    };
    let by_dev = |d: &str| Binding {
        source: None,
        device: Some(d.to_owned()),
    };
    let check = |what: &str, b: &Binding, udp: bool, expect: Option<Uplink>| -> Result<()> {
        let port = if udp {
            testbed::plan::UDP_PORT
        } else {
            testbed::plan::TCP_PORT
        };
        let dsts = servers(fam, 120, 10, port);
        let r = t.connect_bound(Node::Router, &dsts, 20, udp, Duration::from_secs(2), b)?;
        match expect {
            Some(u) => assert!(
                ok(&r) && tally(&r).get(&Some(u)) == Some(&20),
                "{what}: {:?} {:?}",
                tally(&r),
                r.iter()
                    .map(|c| (c.outcome, c.errno, c.local, c.observed))
                    .take(4)
                    .collect::<Vec<_>>()
            ),
            None => assert!(r.iter().all(|c| c.outcome != Outcome::Ok), "{what}: {:?}", tally(&r)),
        }
        Ok(())
    };
    check("bound to A's address", &by_addr, false, Some(Uplink::A))?;
    for udp in [false, true] {
        check("bound to wana", &by_dev("wana"), udp, Some(Uplink::A))?;
        check("bound to ppp0", &by_dev("ppp0"), udp, Some(Uplink::C))?;
    }
    // A outside the active set (probes fail, path still ready).
    t.upstream_down(Uplink::A)?;
    wait_members(&t, fam, &["ppp0", "wanb"], Duration::from_secs(10))?;
    t.upstream_up(Uplink::A)?;
    // While A recovers (rise rounds), it is still outside the active set.
    check(
        "bound to A's address outside the active set",
        &by_addr,
        false,
        Some(Uplink::A),
    )?;
    // Bound to A's interface outside the active set: B + 466 answers from
    // main's route through A (§4.1.1), in both families.
    for udp in [false, true] {
        check(
            "bound to wana outside the active set",
            &by_dev("wana"),
            udp,
            Some(Uplink::A),
        )?;
    }
    // A's path route withdrawn: the gateway disappears from main (for
    // IPv6, Router Advertisements no longer install it).
    let dsts = format!(
        "{} daddr {}-{}",
        ip(fam),
        testbed::plan::server(fam, 120),
        testbed::plan::server(fam, 129)
    );
    counter(
        &t,
        "elsewhere",
        &format!("oifname != \"wana\" oifname != \"lo\" {dsts}"),
    )?;
    counter(&t, "a_out", &format!("oifname \"wana\" {dsts}"))?;
    if fam == Family::V6 {
        t.router().sysctl(&["net.ipv6.conf.wana.accept_ra_defrtr=0"])?;
    }
    t.router().ip(&format!("{} route del default dev wana", fam.flag()))?;
    t.wait_for("A's path route withdrawn", Duration::from_secs(3), || {
        Ok(path_route(&t, fam, 1001)?.is_empty())
    })?;
    let a_out = counter_value(&t, "a_out")?;
    for udp in [false, true] {
        // IPv4 sends on-link through the bound interface (§4.1.1): nothing
        // answers on Ethernet. IPv6 selects the interface's source address
        // and its source guard rejects the packets.
        check("bound to wana, path withdrawn", &by_dev("wana"), udp, None)?;
    }
    assert_eq!(counter_value(&t, "elsewhere")?, 0, "never through another interface");
    if fam == Family::V6 {
        assert_eq!(counter_value(&t, "a_out")?, a_out, "IPv6: nothing leaves at all");
    }
    // The point-to-point uplink outside the active set (its probes fail):
    // bound traffic still uses it.
    t.drop_probe_echoes(Uplink::C, 1)?;
    t.wait_for("C outside the active set", Duration::from_secs(10), || {
        Ok(!balancing_members(&t, fam)?.contains(&"ppp0".to_owned()))
    })?;
    for udp in [false, true] {
        check(
            "bound to ppp0 outside the active set",
            &by_dev("ppp0"),
            udp,
            Some(Uplink::C),
        )?;
    }
    t.clear_provider_rules(Uplink::C)?;
    // Its path route withdrawn: an IPv4 point-to-point path needs only its
    // address, so the address goes, and traffic bound to ppp0 still goes to
    // the peer, through ppp0 only (§4.1.1). An IPv6 path needs a gateway:
    // the Router Advertisement route goes, and the source guard of
    // ppp0's address rejects the bound traffic.
    if fam == Family::V4 {
        let c = address(&t, fam, Uplink::C)?;
        t.router()
            .ip(&format!("addr del {c}/32 dev ppp0"))
            .or_else(|_| t.router().ip("addr flush dev ppp0"))?;
    } else {
        t.router().sysctl(&["net.ipv6.conf.ppp0.accept_ra_defrtr=0"])?;
        t.router().ip("-6 route del default dev ppp0")?;
    }
    t.wait_for("C's path route withdrawn", Duration::from_secs(3), || {
        Ok(path_route(&t, fam, 1003)?.is_empty())
    })?;
    counter(&t, "c_out", &format!("oifname \"ppp0\" {dsts}"))?;
    counter(
        &t,
        "c_elsewhere",
        &format!("oifname != \"ppp0\" oifname != \"lo\" {dsts}"),
    )?;
    for udp in [false, true] {
        let port = if udp {
            testbed::plan::UDP_PORT
        } else {
            testbed::plan::TCP_PORT
        };
        let dsts = servers(fam, 120, 10, port);
        let before = counter_value(&t, "c_out")?;
        let r = t.connect_bound(Node::Router, &dsts, 10, udp, Duration::from_secs(1), &by_dev("ppp0"))?;
        if fam == Family::V4 {
            assert!(counter_value(&t, "c_out")? > before, "sent through ppp0 (udp: {udp})");
        } else {
            assert!(r.iter().all(|c| c.outcome != Outcome::Ok), "rejected (udp: {udp})");
            assert_eq!(counter_value(&t, "c_out")?, before, "nothing leaves (udp: {udp})");
        }
    }
    assert_eq!(counter_value(&t, "c_elsewhere")?, 0, "never through another interface");
    Ok(())
}

per_family!(as23_external_firewall_mode);

/// AS-23: external firewall mode; the administrator loads the exported
/// ruleset by hand; the results of AS-01, AS-03 and AS-09 hold.
fn as23_external_firewall_mode(fam: Family) -> Result<()> {
    let t = build();
    // C in a second priority group: inbound connections also arrive on an
    // uplink outside the active set (AS-09).
    let ups = [
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B),
        UplinkSpec::new(Uplink::C).priority(Some(2)),
    ];
    let config = polywan::config(
        &ups,
        stack_families(fam),
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        "[firewall]\nmode = \"external\"\n",
    );
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    assert!(
        f.log()
            .contains("marking and NAT are the administrator's responsibility"),
        "{}",
        f.log()
    );
    f.wait_log(
        &t,
        "reason=\"external_ruleset_missing\" status_degraded",
        1,
        Duration::from_secs(2),
    )
    .or_else(|_| {
        f.wait_log(
            &t,
            ::polywan::doc::Code::ExternalRulesetMissing.as_str(),
            1,
            Duration::from_secs(2),
        )
    })?;
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::ExternalRulesetMissing);
    assert!(
        !t.router()
            .output("nft", ["list", "table", "inet", "polywan"])?
            .status
            .success(),
        "PolyWAN performs no nftables mutation"
    );
    let out = f.cli_config(&["export-nft"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    t.router().nft(&String::from_utf8_lossy(&out.stdout))?;
    f.wait_log(&t, "status_recovered", 1, Duration::from_secs(13))?;
    // AS-01.
    split(&t, fam, 500, 50)?;
    // AS-03: connections on A survive a failure and the recovery of B.
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let flows = start_flows(&t, fam, 1, 20)?;
    std::thread::sleep(Duration::from_millis(500));
    t.carrier_down(Uplink::B)?;
    wait_members(&t, fam, &["wana"], Duration::from_secs(3))?;
    std::thread::sleep(Duration::from_secs(1));
    t.carrier_up(Uplink::B)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(15))?;
    std::thread::sleep(Duration::from_secs(1));
    flows_on_continuous(flows, &[Uplink::A])?;
    // AS-09 on every uplink, C outside the active set.
    inbound_via_each_uplink(&t, fam, &[Uplink::A, Uplink::B, Uplink::C])?;
    // FR-FW-2: a policy added by a reload after the export leaves the
    // loaded table out of date until it is exported and loaded again.
    let stale = |f: &polywan::Polywan| -> Result<Option<serde_json::Value>> {
        Ok(f.status()?["findings"]["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|x| x["code"] == ::polywan::doc::Code::ExternalRulesetMismatch.as_str())
            .cloned())
    };
    f.write_config(&format!(
        "{config}[[policy]]\nname = \"web\"\nprotocol = \"tcp\"\ndestination_port = 443\nuplink = \"b\"\n"
    ))?;
    f.reload()?;
    t.wait_for("the mismatch reported", Duration::from_secs(5), || {
        Ok(stale(&f)?.is_some())
    })?;
    let status = f.status()?;
    ::polywan::doc::testing::expect_code(&status, ::polywan::doc::Code::ExternalRulesetMismatch);
    let finding = stale(&f)?.unwrap();
    assert_eq!(
        finding["summary"],
        "firewall table out of date: load polywan export-nft again"
    );
    assert!(
        finding["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("Load the output of polywan export-nft again") && d.contains("policy web")),
        "{finding}"
    );
    let out = f.cli_config(&["export-nft"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    t.router().nft(&format!(
        "delete table inet polywan\n{}",
        String::from_utf8_lossy(&out.stdout)
    ))?;
    t.wait_for("the loaded table up to date", Duration::from_secs(13), || {
        Ok(stale(&f)?.is_none())
    })?;
    assert_eq!(f.status()?["status"]["state"], "ok");
    Ok(())
}

per_family!(as47_startup_with_existing_artifacts);

/// AS-47: startup with intact artifacts and an expired checkpoint (adoption,
/// cold start); with partial artifacts, live marks and a recent checkpoint
/// (repair, connections routed again once repaired); in external mode with
/// the administrator's ruleset already loaded (no degradation).
fn as47_startup_with_existing_artifacts(fam: Family) -> Result<()> {
    let t = build();
    let mut f = t.start_polywan(&stack(fam, &ab()))?;
    f.wait_installed(&t)?;
    assert_eq!(f.started()?, "cold");
    t.upstream_down(Uplink::A)?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(10))?;
    let rules = polywan_rules(&t, fam)?;
    let flow = |n| t.start_flow(Node::Client, testbed::plan::server(fam, n), Duration::from_millis(50));
    let intact = flow(90)?;
    std::thread::sleep(Duration::from_millis(500));

    // (1) Intact artifacts, checkpoint older than 10 minutes: adopted, cold
    // start. The daemon's boot-time clock moves 11 minutes ahead (a test
    // hook): the host may have booted less than 10 minutes ago.
    f.kill()?;
    f.set_env("POLYWAN_TEST_BOOTTIME_SHIFT_MS", &(11 * 60 * 1000).to_string());
    f.start(&t)?;
    f.wait_log(
        &t,
        &format!("initial path state uplink=1 family={fam} state=Up warm=false"),
        1,
        Duration::from_secs(10),
    )?;
    f.wait_installed(&t)?;
    assert_eq!(polywan_rules(&t, fam)?, rules, "adopted without duplicates");
    assert_eq!(f.started()?, "adopted");
    wait_members(&t, fam, &["wanb"], Duration::from_secs(5))?;
    let report = intact.stop()?;
    assert_eq!(report.uplink(), Some(Uplink::B));
    assert!(
        report.continuous(Duration::from_secs(1)),
        "a connection whose artifacts stayed intact is uninterrupted: {report:?}"
    );
    let damaged = flow(91)?;
    std::thread::sleep(Duration::from_millis(500));

    // (2) Partial artifacts with live marks and a recent checkpoint (the
    // final guard is a kind of its own: the state is partial).
    f.kill()?;
    t.router().ip(&format!("{} rule del pref 1202", fam.flag()))?;
    t.router().ip(&format!("{} rule del pref 1699", fam.flag()))?;
    t.router().ip(&format!("{} route del default table 1000", fam.flag()))?;
    std::thread::sleep(Duration::from_secs(1));
    f.start(&t)?;
    f.wait_log(
        &t,
        &format!("initial path state uplink=2 family={fam} state=Up warm=true"),
        1,
        Duration::from_secs(10),
    )?;
    f.wait_installed(&t)?;
    t.wait_for("the layout repaired", Duration::from_secs(3), || {
        Ok(polywan_rules(&t, fam)? == rules)
    })?;
    assert_eq!(f.started()?, "repaired");
    wait_members(&t, fam, &["wanb"], Duration::from_secs(3))?;
    std::thread::sleep(Duration::from_secs(1));
    let report = damaged.stop()?;
    assert_eq!(report.uplink(), Some(Uplink::B));
    assert!(
        report.error.is_none(),
        "the connection on the damaged path recovers once repaired: {report:?}"
    );
    f.stop()?;
    t.upstream_up(Uplink::A)?;

    // (3) External mode with the administrator's ruleset already loaded.
    let config = polywan::config(
        &ab(),
        stack_families(fam),
        &HealthSpec::fast(),
        "",
        "[firewall]\nmode = \"external\"\n",
    );
    let out = f.cli_config(&["cleanup"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    f.write_config(&config)?;
    let out = f.cli_config(&["export-nft"])?;
    t.router().nft(&String::from_utf8_lossy(&out.stdout))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    std::thread::sleep(Duration::from_secs(1));
    assert!(
        !f.log().contains(::polywan::doc::Code::ExternalRulesetMissing.as_str()),
        "{}",
        f.log()
    );
    Ok(())
}

per_family!(as47_warm_restart_adding_an_uplink);

/// AS-47, an uplink added while PolyWAN was stopped: at the warm restart, its
/// assignments are not in the adopted table yet, so it joins the balancing
/// route only after the replacement installs them, also while that
/// replacement fails (FR-REC-8, FR-REC-3).
fn as47_warm_restart_adding_an_uplink(fam: Family) -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&stack(fam, &ab()))?;
    let (wrapper, flag) = nft_wrapper(&t, &f, &["-f"], NFT_FAILS)?;
    let firewall = format!("[firewall]\nnft_path = \"{}\"\n", wrapper.display());
    f.write_config(&polywan::config(
        &ab(),
        stack_families(fam),
        &HealthSpec::fast(),
        "",
        &firewall,
    ))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    f.stop()?;
    f.write_config(&polywan::config(
        &abc(),
        stack_families(fam),
        &HealthSpec::fast(),
        "",
        &firewall,
    ))?;
    std::fs::write(&flag, "")?;
    f.start(&t)?;
    f.wait_log(
        &t,
        ::polywan::doc::Code::ApplyFailed.as_str(),
        1,
        Duration::from_secs(15),
    )?;
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::ApplyFailed);
    for _ in 0..3 {
        assert_eq!(
            balancing_members(&t, fam)?,
            ["wana", "wanb"],
            "C stays out while its assignments are missing"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    std::fs::remove_file(&flag)?;
    f.wait_log(&t, "desired state fully applied", 1, Duration::from_secs(70))?;
    wait_members(&t, fam, &["ppp0", "wana", "wanb"], Duration::from_secs(10))?;
    f.stop()?;
    Ok(())
}

per_family!(as31_path_mtu_discovery_through_pppoe_and_a_provider_bottleneck);

/// AS-31: RELATED ICMP errors and path MTU discovery through the PPPoE
/// uplink (MTU 1492) and through a bottleneck inside provider A while the
/// server advertises a full-size MSS: large transfers succeed (INV-2).
fn as31_path_mtu_discovery_through_pppoe_and_a_provider_bottleneck(fam: Family) -> Result<()> {
    let t = build();
    let c_first = [
        UplinkSpec::new(Uplink::C),
        UplinkSpec::new(Uplink::A).priority(Some(2)),
        UplinkSpec::new(Uplink::B).priority(Some(2)),
    ];
    let f = t.start_polywan(&polywan::family(&c_first, fam))?;
    f.wait_installed(&t)?;
    assert_eq!(balancing_members(&t, fam)?, ["ppp0"]);
    let r = t.bulk(
        Node::Client,
        testbed::plan::server(fam, 95),
        300_000,
        Duration::from_secs(10),
    )?;
    assert!(r.error.is_none() && r.received == 300_000, "through PPPoE: {r:?}");
    assert_eq!(r.uplink(), Some(Uplink::C));

    // A 1300-byte link inside provider A; the server's route towards A's
    // customers advertises a full-size MSS, so the client's segments are too
    // big and provider A answers with "fragmentation needed".
    let a_first = [
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B).priority(Some(2)),
        UplinkSpec::new(Uplink::C).priority(Some(2)),
    ];
    f.write_config(&polywan::family(&a_first, fam))?;
    f.reload()?;
    wait_members(&t, fam, &["wana"], Duration::from_secs(10))?;
    t.ns(Node::IspA).ip("link set core mtu 1300")?;
    t.inet().ip("link set isp-a mtu 1300")?;
    // A full-size MSS: 1500 bytes less the IP and TCP headers.
    let (customers, mss) = match fam {
        Family::V4 => ("192.0.2.0/24", 1460),
        Family::V6 => ("2001:db8:a::/48", 1440),
    };
    let route = t.inet().run("ip", [fam.flag(), "route", "show", customers])?;
    let route = route.lines().next().unwrap_or_default().trim().to_owned();
    t.inet()
        .ip(&format!("{} route change {route} advmss {mss}", fam.flag()))?;
    let r = t.bulk(
        Node::Client,
        testbed::plan::server(fam, 96),
        300_000,
        Duration::from_secs(10),
    )?;
    assert!(
        r.error.is_none() && r.received == 300_000,
        "through the provider bottleneck: {r:?}"
    );
    assert_eq!(r.uplink(), Some(Uplink::A));
    Ok(())
}

/// Valid lifetime in seconds of the IPv4 address of an uplink.
fn valid_lft(t: &Topology, u: Uplink) -> Result<Option<u64>> {
    Ok(t.addresses(u.l3_iface(), Family::V4, "global")?
        .into_iter()
        .find_map(|a| a.valid_lft))
}

/// AS-44 (IPv4 parts): the router boots with PolyWAN installed before any uplink
/// is configured (no lease, no global address, no default route, empty
/// active set); then DHCPv4 acquisition (A, B) and PPPoE negotiation (C)
/// succeed, the unicast renewal to the on-link server succeeds (A), and with
/// unicast renewals dropped by the provider the broadcast rebinding succeeds
/// (B), all before the 2-minute leases expire (FR-CT-5).
#[test]
#[ignore = "needs root and network namespaces"]
fn as44_boot_before_any_uplink_is_configured() -> Result<()> {
    let t = build_with(Options {
        uplink_clients: false,
        ..Options::default()
    });
    for u in Uplink::ALL {
        assert_eq!(t.uplink_address(u, Family::V4)?, None, "{u} has no address yet");
        assert_eq!(t.os_default_route(u, Family::V4)?, None, "{u} has no default route yet");
    }
    let f = t.start_polywan(&polywan::ipv4(&abc()))?;
    f.wait_installed(&t)?;
    assert!(balancing_members(&t, Family::V4)?.is_empty(), "empty active set");
    assert!(
        !polywan_rules(&t, Family::V4)?.is_empty(),
        "PolyWAN's rules are installed"
    );
    // Requests to the DHCP servers, by destination: unicast (renewals) and
    // broadcast (discovery, selection, rebinding). Provider B drops unicast
    // renewals, so its client must rebind.
    for (node, server, drop) in [(Node::IspA, "192.0.2.1", ""), (Node::IspB, "100.64.0.1", " drop")] {
        t.ns(node).nft(&format!(
            "table ip t44 {{\n  counter uni {{}}\n  counter bc {{}}\n  chain in {{\n    type filter hook input priority -10; policy accept;\n    udp dport 67 ip daddr {server} counter name uni{drop}\n    udp dport 67 ip daddr 255.255.255.255 counter name bc\n  }}\n}}\n"
        ))?;
    }

    t.start_uplink_clients()?;
    t.wait_ready()?;
    let acquired = Instant::now();
    let leased: Vec<String> = [Uplink::A, Uplink::B]
        .into_iter()
        .map(|u| address(&t, Family::V4, u))
        .collect::<Result<_>>()?;
    let bc_a = provider_counter(&t, Node::IspA, "ip", "t44", "bc")?;
    let bc_b = provider_counter(&t, Node::IspB, "ip", "t44", "bc")?;
    wait_members(&t, Family::V4, &["ppp0", "wana", "wanb"], Duration::from_secs(15))?;
    assert!(path_route(&t, Family::V4, 1003)?.contains("dev ppp0"), "C's path route");
    t.reset_counters()?;
    let r = t.connect_many(Node::Client, Family::V4, 20, 60, false)?;
    assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&r));
    assert_eq!(t.ipv4_leaks()?, 0, "INV-3");

    // Renewal at T1 (half of the 2-minute lease); rebinding once the
    // renewal goes unanswered, before the lease expires.
    let lease = Duration::from_secs(120);
    let renewed = |u: Uplink| -> Result<bool> { Ok(valid_lft(&t, u)?.is_some_and(|l| l >= 100)) };
    t.wait_for("A's unicast renewal", lease, || {
        Ok(provider_counter(&t, Node::IspA, "ip", "t44", "uni")? > 0)
    })?;
    // A client retransmits an unanswered renewal (the CI runner once took
    // longer than 5 s); still by unicast, well before rebinding at T2.
    t.wait_for("A's renewed lease", Duration::from_secs(30), || renewed(Uplink::A))
        .with_context(|| format!("A's valid lifetime {:?}\n{}", valid_lft(&t, Uplink::A), t.diagnostics()))?;
    assert_eq!(
        provider_counter(&t, Node::IspA, "ip", "t44", "bc")?,
        bc_a,
        "A renewed by unicast, without rebinding"
    );
    let left = lease.saturating_sub(acquired.elapsed());
    t.wait_for("B's broadcast rebinding", left, || {
        Ok(provider_counter(&t, Node::IspB, "ip", "t44", "bc")? > bc_b)
    })?;
    t.wait_for("B's rebound lease", Duration::from_secs(5), || renewed(Uplink::B))?;
    assert!(
        provider_counter(&t, Node::IspB, "ip", "t44", "uni")? > 0,
        "B tried a unicast renewal first"
    );
    for (u, a) in [Uplink::A, Uplink::B].into_iter().zip(&leased) {
        assert_eq!(&address(&t, Family::V4, u)?, a, "{u} kept its lease");
    }
    assert_eq!(balancing_members(&t, Family::V4)?, ["ppp0", "wana", "wanb"]);
    Ok(())
}

/// Counts, in table `inet t_wrong`, packets of connections assigned to a
/// path that leave through another uplink (INV-2, INV-5).
fn wrong_uplink_counter(t: &Topology) -> Result<()> {
    let mut rules = String::new();
    for (u, id) in [(Uplink::A, 1), (Uplink::B, 2), (Uplink::C, 3)] {
        let others: Vec<String> = Uplink::ALL
            .into_iter()
            .filter(|o| *o != u)
            .map(|o| format!("\"{}\"", o.l3_iface()))
            .collect();
        rules += &format!(
            "    ct mark & {:#x} == {:#x} oifname {{ {} }} counter name c\n",
            polywan::mask(),
            polywan::encode(id),
            others.join(", ")
        );
    }
    t.router().nft(&format!(
        "table inet t_wrong {{\n  counter c {{}}\n  chain post {{\n    type filter hook postrouting priority 300; policy accept;\n{rules}  }}\n}}\n"
    ))
}

/// State for an AS-27 failure message.
fn diagnose(t: &Topology, f: &polywan::Polywan, faults: &Faults, fam: Family, k: usize) -> String {
    let log = f.log();
    let tail: Vec<&str> = log.lines().rev().take(200).collect();
    format!(
        "after {k} steps\nsteps: {:#?}\nmembers: {:?}\nC's path route: {:?}\nrules:\n{}\nstatus: {}\ndaemon log (tail):\n{}",
        faults.steps(),
        balancing_members(t, fam),
        path_route(t, fam, 1003),
        polywan_rules(t, fam).map(|r| r.join("\n")).unwrap_or_default(),
        f.status().unwrap_or_default(),
        tail.into_iter().rev().collect::<Vec<_>>().join("\n")
    )
}

/// A change of AS-27: an uplink order of FR-REC-3 or a runtime update.
#[derive(Clone, Copy, Debug)]
enum Change {
    /// Reload removing C.
    RemoveC,
    /// Reload adding C back.
    AddC,
    /// A leaves the active set (its provider stops forwarding).
    AOut,
    /// A secondary address on C: a new source rule and guard.
    AddressOnC,
    /// C's PPP session reconnects: a new interface, whose sysctls, path
    /// route and source rules are applied again.
    ReconnectC,
}

/// The first test server from 76 on whose connections from the client leave
/// through B now. A flow started to it before the active set changes leaves
/// through B too: the default hash takes the address pair only (FR-SYS-4).
fn server_on_b(t: &Topology, fam: Family) -> Result<u8> {
    for first in (76..=236).step_by(8) {
        let r = t.connect_to(
            Node::Client,
            &servers(fam, first, 8, TCP_PORT),
            8,
            false,
            Duration::from_secs(2),
        )?;
        if let Some(i) = r.iter().position(|c| c.uplink() == Some(Uplink::B)) {
            return Ok(first + u8::try_from(i)?);
        }
    }
    anyhow::bail!("no connection to servers 76 to 243 left through B")
}

per_family!(as27_failure_after_each_step);

/// AS-27: a failure injected after each step of the uplink addition and
/// removal orders (FR-REC-3) and of runtime updates (an active-set change,
/// a new source address, a recreated interface), with continuous traffic: pinned client
/// connections, a router-originated connection, an inbound connection, and
/// connections matching a balance policy to C and a block policy to A (the
/// policy variants, whose tables and rules are steps of these orders). While
/// the failed generation is held under new connections, balanced and
/// matching the policies, and after its retry, no packet is routed by
/// an operating-system route (INV-3) and no packet of a pinned or inbound
/// connection leaves through another uplink; connections on B, which no
/// change touches, are uninterrupted.
fn as27_failure_after_each_step(fam: Family) -> Result<()> {
    let t = build();
    let health = HealthSpec::fast();
    // A path whose route failed is not ready until a discovery change or the
    // next full reconciliation (FR-DISC-7).
    let routing = "reconcile_interval = \"10s\"";
    // Test server 64 by a balance policy to C, 65 by a block policy to A.
    let policy = |name: &str, server: u8, uplink: &str, fallback: &str| {
        format!(
            "[[policy]]\nname = \"{name}\"\nfamily = \"{fam}\"\ndestination = \"{}\"\nuplink = \"{uplink}\"\nfallback = \"{fallback}\"\n",
            testbed::plan::server(fam, server)
        )
    };
    let on_c = policy("to-c", 64, "c", "balance");
    let on_a = policy("to-a", 65, "a", "block");
    let with_c = polywan::config(&abc(), stack_families(fam), &health, routing, &format!("{on_c}{on_a}"));
    let without_c = polywan::config(&ab(), stack_families(fam), &health, routing, &on_a);
    // Leaks of every managed family (the IPv6 variant is dual-stack).
    let leaks = || -> Result<u64> {
        let mut n = 0;
        for g in stack_families(fam) {
            n += t.leaks(*g)?;
        }
        Ok(n)
    };
    let mut f = t.prepare_polywan(&with_c)?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    let all = ["ppp0", "wana", "wanb"];
    wait_members(&t, fam, &all, Duration::from_secs(15))?;
    wrong_uplink_counter(&t)?;

    // Continuous traffic.
    let _server = serve_in(&t, Node::Client)?;
    let a = address(&t, fam, Uplink::A)?;
    t.router().nft(&format!(
        "table {ipk} admin {{\n  chain pre {{\n    type nat hook prerouting priority -100; policy accept;\n    iifname \"wana\" {ipk} daddr {a} tcp dport {} dnat to {}\n  }}\n}}\n",
        testbed::plan::TCP_PORT,
        lan_client(fam),
        ipk = ip(fam),
    ))?;
    // Pinned client connections, a router-originated one and an inbound one,
    // started again for each failure position: a change may legitimately end
    // those of the uplink it affects.
    let a_addr: std::net::IpAddr = a.parse()?;
    let start_traffic = || -> Result<Vec<testbed::traffic::Flow>> {
        // Servers 60 to 71: 64 and 65 are those of the policies. Balanced
        // by one hash seed, the others may all miss B at every position
        // (about once in a hundred runs): one more flow surely runs on it.
        let mut flows = start_flows(&t, fam, 60, 12)?;
        flows.extend(start_flows(&t, fam, server_on_b(&t, fam)?, 1)?);
        flows.push(t.start_flow(Node::Router, testbed::plan::server(fam, 75), Duration::from_millis(50))?);
        flows.push(t.start_flow(Node::Inet, a_addr, Duration::from_millis(50))?);
        std::thread::sleep(Duration::from_secs(1));
        Ok(flows)
    };
    t.reset_counters()?;

    let reload = |config: &str| -> Result<()> {
        f.write_config(config)?;
        f.reload()
    };
    let c_gone = || -> Result<bool> {
        Ok(path_route(&t, fam, 1003)?.is_empty() && !polywan_rules(&t, fam)?.iter().any(|r| r.contains("lookup 1003")))
    };
    // A secondary address on C.
    let (secondary, len) = match fam {
        Family::V4 => ("203.0.113.77", "32"),
        Family::V6 => ("2001:db8:c:ffff::77", "64 nodad"),
    };
    let has_source = || -> Result<bool> {
        Ok(polywan_rules(&t, fam)?
            .iter()
            .any(|r| r.contains(&format!("from {secondary} "))))
    };
    let settings = match fam {
        Family::V4 => "net.ipv4.conf.ppp0.src_valid_mark",
        Family::V6 => "net.ipv6.conf.ppp0.ignore_routes_with_linkdown",
    };
    let timeout = Duration::from_secs(20);
    let ppp_ready = |before: Option<u64>| -> Result<bool> {
        let now = t.ifindex("ppp0");
        Ok(now.is_some()
            && now != before
            && t.router().sysctl_get(settings).is_ok_and(|v| v == "1")
            && path_route(&t, fam, 1003)?.contains("dev ppp0")
            && balancing_members(&t, fam)? == all)
    };
    for change in [
        Change::RemoveC,
        Change::AddC,
        Change::AOut,
        Change::AddressOnC,
        Change::ReconnectC,
    ] {
        let mut on_b = 0;
        for k in 0.. {
            if let Change::AddC = change {
                reload(&without_c)?;
                t.wait_for("C removed", timeout, &c_gone)?;
            }
            let flows = start_traffic()?;
            let recovered = f.log().matches("desired state fully applied").count();
            let index = t.ifindex("ppp0");
            faults.arm(k)?;
            match change {
                Change::RemoveC => reload(&without_c)?,
                Change::AddC => reload(&with_c)?,
                Change::AOut => t.upstream_down(Uplink::A)?,
                Change::AddressOnC => {
                    t.router().ip(&format!("addr add {secondary}/{len} dev ppp0"))?;
                }
                Change::ReconnectC => t.pppoe_reset()?,
            }
            let done = || -> Result<bool> {
                match change {
                    Change::RemoveC => c_gone(),
                    Change::AddC => Ok(balancing_members(&t, fam)? == all),
                    Change::AOut => Ok(balancing_members(&t, fam)? == ["ppp0", "wanb"]),
                    Change::AddressOnC => has_source(),
                    Change::ReconnectC => ppp_ready(index),
                }
            };
            let timeout = if let Change::ReconnectC = change {
                Duration::from_secs(40)
            } else {
                timeout
            };
            t.wait_for(
                &format!("{change:?} applied or failed after {k} steps"),
                timeout,
                || Ok(faults.injected() || done()?),
            )
            .with_context(|| diagnose(&t, &f, &faults, fam, k))?;
            let injected = faults.injected();
            if injected {
                // Hold the partial generation under new connections (with A
                // out but still in the unchanged active set, some time out),
                // balanced and matching the policies (servers 64 and 65).
                t.connect_many(Node::Client, fam, 20, 40, false)?;
                t.connect_to(
                    Node::Client,
                    &servers(fam, 64, 2, TCP_PORT),
                    10,
                    false,
                    Duration::from_secs(2),
                )?;
                // Which family, which steps and the routes, should it fail
                // (seen once on Linux 6.1 in a slow machine, AddressOnC
                // after 3 steps, 2026-11-16).
                let leaked = leaks()?;
                anyhow::ensure!(
                    leaked == 0,
                    "INV-3, {change:?} after {k} steps: {leaked} leaked (ipv4 {}, ipv6 {}); {}\n{}",
                    t.leaks(Family::V4)?,
                    t.leaks(Family::V6)?,
                    t.router().ip("-6 route show table main").unwrap_or_default(),
                    diagnose(&t, &f, &faults, fam, k)
                );
                assert_eq!(counter_value(&t, "wrong")?, 0, "INV-2, {change:?} after {k} steps");
                // A failure injected only into an application of the
                // offload objects (a retirement, or a table carrying them)
                // is recovered by offload's own sequence (FR-OFL-9: its
                // retry, or the table without them and a suspension), without
                // a failed generation: nothing for the core to recover.
                let offload_only = faults
                    .steps()
                    .iter()
                    .filter(|l| l.ends_with(" failed"))
                    .all(|l| l.contains("the offload objects"));
                faults.disarm()?;
                if !offload_only {
                    f.wait_log(
                        &t,
                        "desired state fully applied",
                        recovered + 1,
                        Duration::from_secs(70),
                    )
                    .with_context(|| diagnose(&t, &f, &faults, fam, k))?;
                }
                t.wait_for(
                    &format!("{change:?} applied after the retry"),
                    Duration::from_secs(30),
                    &done,
                )
                .with_context(|| diagnose(&t, &f, &faults, fam, k))?;
            }
            faults.disarm()?;
            assert_eq!(leaks()?, 0, "INV-3, {change:?} after {k} steps");
            assert_eq!(counter_value(&t, "wrong")?, 0, "INV-2, {change:?} after {k} steps");
            // Back to the base state.
            match change {
                Change::RemoveC => reload(&with_c)?,
                Change::AddC => {}
                Change::AOut => t.upstream_up(Uplink::A)?,
                Change::AddressOnC => {
                    let len = len.split(' ').next().unwrap_or(len);
                    t.router().ip(&format!("addr del {secondary}/{len} dev ppp0"))?;
                    t.wait_for("the source rule removed", timeout, || Ok(!has_source()?))?;
                }
                Change::ReconnectC => {}
            }
            // Seen to time out once in the public CI, IPv6, probably with C
            // added back after RemoveC (2 to 3 s otherwise), 2026-12-30.
            wait_members(&t, fam, &all, timeout).with_context(|| {
                format!(
                    "back to the base state, {change:?} {}",
                    diagnose(&t, &f, &faults, fam, k)
                )
            })?;
            // Every kind of traffic was exchanging data at this position.
            let reports: Vec<_> = flows.into_iter().map(|f| f.stop()).collect::<Result<_>>()?;
            for r in &reports {
                assert!(
                    r.received > 0,
                    "{change:?} after {k} steps: traffic not exchanged: {r:?}"
                );
            }
            // Connections on B, which no change touches, are uninterrupted.
            for r in reports.iter().filter(|r| r.uplink() == Some(Uplink::B)) {
                on_b += 1;
                assert!(
                    r.continuous(Duration::from_secs(1)),
                    "{change:?} after {k} steps: flow on B interrupted: {r:?}"
                );
            }
            if !injected {
                eprintln!("{change:?}: {k} steps");
                break;
            }
        }
        assert!(on_b > 0, "{change:?}: no flow ran on B");
    }
    assert_eq!(counter_value(&t, "wrong")?, 0, "INV-2");
    f.stop()?;
    Ok(())
}

/// AS-27, a runtime update failing for one uplink does not hold back
/// another: while the settings of C's new interface keep failing, C is not
/// ready, and A still leaves the active set within the detection bound when
/// its provider fails (FR-REC-5, FR-HEALTH-5); C comes back once its
/// settings apply.
#[test]
#[ignore = "needs root and network namespaces"]
fn as27_a_failing_interface_setting_does_not_hold_back_failover() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&abc()))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    let all = ["ppp0", "wana", "wanb"];
    wait_members(&t, Family::V4, &all, Duration::from_secs(15))?;
    faults.arm_matching("set sysctls")?;
    let before = t.ifindex("ppp0");
    t.pppoe_reset()?;
    t.wait_for(
        "C's settings failing",
        Duration::from_secs(30),
        || Ok(faults.injected()),
    )?;
    t.wait_for("C not ready", Duration::from_secs(5), || {
        Ok(t.ifindex("ppp0") != before && balancing_members(&t, Family::V4)? == ["wana", "wanb"])
    })?;
    t.upstream_down(Uplink::A)?;
    wait_members(&t, Family::V4, &["wanb"], Duration::from_secs(10))?;
    faults.disarm()?;
    t.upstream_up(Uplink::A)?;
    wait_members(&t, Family::V4, &all, Duration::from_secs(70))?;
    f.wait_log(&t, "desired state fully applied", 1, Duration::from_secs(5))?;
    f.stop()?;
    Ok(())
}

/// AS-27, an uplink added while another interface's settings keep
/// failing gets its own settings before it carries traffic: the backoff of
/// C's settings does not hold back B's (FR-REC-3, FR-REC-5); C removed
/// while its settings fail leaves nothing to retry (FR-DISC-7).
#[test]
#[ignore = "needs root and network namespaces"]
fn as27_an_added_uplink_gets_its_settings_during_another_backoff() -> Result<()> {
    let t = build();
    let (a, b, c) = (
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B),
        UplinkSpec::new(Uplink::C),
    );
    let mut f = t.prepare_polywan(&polywan::ipv4(&[a.clone(), c.clone()]))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["ppp0", "wana"], Duration::from_secs(15))?;
    faults.arm_matching("sysctls (ppp0)")?;
    t.pppoe_reset()?;
    // Five failures: C's next retry is about 16 s away.
    t.wait_for("C's settings failing repeatedly", Duration::from_secs(40), || {
        Ok(faults.steps().iter().filter(|s| s.ends_with(" failed")).count() >= 5)
    })?;
    assert_eq!(balancing_members(&t, Family::V4)?, ["wana"], "C is not ready");
    let svm = || t.router().sysctl_get("net.ipv4.conf.wanb.src_valid_mark");
    assert_eq!(svm()?, "0", "B is not PolyWAN's yet");
    f.write_config(&polywan::ipv4(&[a.clone(), b.clone(), c]))?;
    f.reload()?;
    // Well before C's retry: a shared backoff would hold B back.
    t.wait_for("B's settings", Duration::from_secs(4), || Ok(svm()? == "1"))?;
    t.wait_for("B in the balancing route", Duration::from_secs(15), || {
        let joined = balancing_members(&t, Family::V4)?.contains(&"wanb".to_owned());
        assert!(!joined || svm()? == "1", "B carries traffic without its settings");
        Ok(joined)
    })?;
    // Before C's next retry: a kept retry would wait for it.
    f.write_config(&polywan::ipv4(&[a, b]))?;
    f.reload()?;
    f.wait_log(&t, "desired state fully applied", 1, Duration::from_secs(4))?;
    faults.disarm()?;
    f.stop()?;
    Ok(())
}

/// AS-27, management switched off by a reload while C's settings and the
/// global ones wait for long backoffs: both backoffs go, the settings are
/// only checked, and the pass completes at once (FR-DISC-7, §4.6).
#[test]
#[ignore = "needs root and network namespaces"]
fn as27_disabling_sysctl_management_drops_the_backoffs() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&abc()))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["ppp0", "wana", "wanb"], Duration::from_secs(15))?;
    faults.arm_matching("set sysctls")?;
    t.pppoe_reset()?;
    let failures = |scope: &str| {
        let step = format!("set sysctls ({scope}) failed");
        faults.steps().iter().filter(|s| **s == step).count()
    };
    // Five failures: C's next retry is about 16 s away.
    t.wait_for("C's settings failing repeatedly", Duration::from_secs(40), || {
        Ok(failures("ppp0") >= 5)
    })?;
    // A global setting changed behind PolyWAN's back, then a reload: four
    // failures put its next retry about 8 s away, and hold back the pass.
    t.router()
        .run("sh", ["-c", "echo 0 > /proc/sys/net/ipv4/fib_multipath_hash_policy"])?;
    f.reload()?;
    t.wait_for(
        "the global settings failing repeatedly",
        Duration::from_secs(20),
        || Ok(failures("global") >= 4),
    )?;
    let text = polywan::config(&abc(), &[Family::V4], &HealthSpec::fast(), "manage_sysctls = false", "");
    f.write_config(&text)?;
    f.reload()?;
    f.wait_log(&t, "desired state fully applied", 1, Duration::from_secs(4))?;
    assert!(
        f.log().contains("fib_multipath_hash_policy is 0, PolyWAN needs"),
        "only checked: {}",
        f.log()
    );
    wait_members(&t, Family::V4, &["ppp0", "wana", "wanb"], Duration::from_secs(15))?;
    faults.disarm()?;
    f.stop()?;
    Ok(())
}

/// AS-27, startup: B's settings fail from the start. The daemon starts,
/// installs A and C, and keeps B out, not probed, until its settings apply
/// (FR-DISC-7, FR-PROBE-1, FR-REC-5).
#[test]
#[ignore = "needs root and network namespaces"]
fn as27_startup_with_an_interface_setting_failing() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&abc()))?;
    let faults = Faults::new(&mut f);
    faults.arm_matching("sysctls (wanb)")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["ppp0", "wana"], Duration::from_secs(15))?;
    f.wait_log(
        &t,
        ::polywan::doc::Code::ApplyFailed.as_str(),
        1,
        Duration::from_secs(5),
    )?;
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::ApplyFailed);
    // Probes of a path that is ready send several packets a second; a DHCP
    // renewal (2-minute leases) may fall in the window.
    let probed = |what: &str| -> Result<u64> {
        t.reset_counters()?;
        std::thread::sleep(Duration::from_secs(3));
        let n = t.egress_packets(Uplink::B, Family::V4)?;
        eprintln!("{what}: {n} packets through B in 3 s");
        Ok(n)
    };
    assert!(probed("B not ready")? <= 2, "B is not probed while not ready");
    assert_eq!(balancing_members(&t, Family::V4)?, ["ppp0", "wana"]);
    faults.disarm()?;
    wait_members(&t, Family::V4, &["ppp0", "wana", "wanb"], Duration::from_secs(70))?;
    f.wait_log(&t, "desired state fully applied", 1, Duration::from_secs(5))?;
    assert!(probed("B ready")? > 2, "control: probes of a ready B are counted");
    f.stop()?;
    Ok(())
}

/// AS-27, startup: the global settings fail from the start. The daemon
/// starts, changes no route or rule until they apply, then installs
/// everything (FR-REC-3, FR-REC-5).
#[test]
#[ignore = "needs root and network namespaces"]
fn as27_startup_with_a_global_setting_failing() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let faults = Faults::new(&mut f);
    faults.arm_matching("sysctls (global)")?;
    f.start(&t)?;
    f.wait_log(
        &t,
        ::polywan::doc::Code::ApplyFailed.as_str(),
        2,
        Duration::from_secs(10),
    )?;
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::ApplyFailed);
    assert!(
        polywan_rules(&t, Family::V4)?.is_empty(),
        "no rule before the global settings"
    );
    assert!(
        balancing_members(&t, Family::V4)?.is_empty(),
        "no route before the global settings"
    );
    faults.disarm()?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(70))?;
    f.wait_log(&t, "desired state fully applied", 1, Duration::from_secs(5))?;
    f.stop()?;
    Ok(())
}

/// AS-27, an interface recreated while its settings wait for a long
/// backoff gets them at once: the backoff belonged to the old interface.
#[test]
#[ignore = "needs root and network namespaces"]
fn as27_a_recreated_interface_gets_its_settings_at_once() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&abc()))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    let all = ["ppp0", "wana", "wanb"];
    wait_members(&t, Family::V4, &all, Duration::from_secs(15))?;
    faults.arm_matching("sysctls (ppp0)")?;
    t.pppoe_reset()?;
    // Six failures: C's next retry is about 32 s away.
    t.wait_for("C's settings failing repeatedly", Duration::from_secs(60), || {
        Ok(faults.steps().iter().filter(|s| s.ends_with(" failed")).count() >= 6)
    })?;
    faults.disarm()?;
    let before = t.ifindex("ppp0");
    t.pppoe_reset()?;
    t.wait_for("a new ppp0", Duration::from_secs(20), || {
        Ok(t.ifindex("ppp0").is_some_and(|i| Some(i) != before))
    })?;
    t.wait_for("C's settings on the new ppp0", Duration::from_secs(4), || {
        Ok(t.router().sysctl_get("net.ipv4.conf.ppp0.src_valid_mark")? == "1")
    })?;
    wait_members(&t, Family::V4, &all, Duration::from_secs(15))?;
    f.stop()?;
    Ok(())
}

/// AS-27, cleanup step by step: a failure injected after each step of
/// `cleanup` leaves the artifacts not yet removed in place, a second
/// `cleanup` completes, and foreign objects are untouched; the steps follow
/// FR-REC-4: nftables table, final guard, lookup rules by increasing
/// precedence (each source guard before its source rule), class guards,
/// routes, sysctls, state files and manifest.
#[test]
#[ignore = "needs root and network namespaces"]
fn as27_cleanup_step_by_step() -> Result<()> {
    let t = build();
    t.router().ip("rule add pref 950 lookup 5")?;
    t.router().sh(&flowtable("unrelated", "lo"))?;
    let foreign = foreign_objects(&t)?;
    let config = polywan::ipv4(&abc());
    let mut f = t.prepare_polywan(&config)?;
    let faults = Faults::new(&mut f);
    let mut order = Vec::new();
    for k in 0.. {
        f.start(&t)?;
        f.wait_installed(&t)?;
        f.stop()?;
        let installed = polywan_rules(&t, Family::V4)?.len();
        faults.arm(k)?;
        let out = f.cli_config(&["cleanup"])?;
        let steps = faults.steps();
        faults.disarm()?;
        if out.status.success() {
            assert!(!steps.iter().any(|s| s.ends_with(" failed")), "{steps:?}");
            order = steps;
            assert!(polywan_rules(&t, Family::V4)?.is_empty());
            break;
        }
        assert_eq!(steps.len(), k + 1, "{steps:?}");
        let removed = steps.iter().filter(|s| s.starts_with("delete ipv4 rule")).count();
        let removed = removed - usize::from(steps[k].starts_with("delete ipv4 rule"));
        assert_eq!(
            polywan_rules(&t, Family::V4)?.len(),
            installed - removed,
            "after {k} steps: {steps:?}"
        );
        // The group pins go first, then the nftables table.
        let nft_gone = k > 1;
        assert_eq!(
            t.router()
                .output("nft", ["list", "table", "inet", "polywan"])?
                .status
                .success(),
            !nft_gone,
            "the nftables table goes right after the group pins"
        );
        let out = f.cli_config(&["cleanup"])?;
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(polywan_rules(&t, Family::V4)?.is_empty(), "a second cleanup completes");
        assert_eq!(foreign_objects(&t)?, foreign, "foreign objects untouched");
    }
    assert_eq!(foreign_objects(&t)?, foreign, "foreign objects untouched");
    // FR-REC-4 order. Rule offsets from rule_priority_base (1000), layout H:
    // final guard 699, balancing 602, the default stage's rules 579-600,
    // the rules for interface-bound lookups 466, the stop rule 465,
    // selections 4xx, source rules 301-363 each preceded by its source
    // guard 365 (source rules match disjoint addresses, so their relative
    // order is free), pinned rules 2xx, the foreign-mark pair 102-103, main
    // bypass 100, probe 1-63; then the class guards 64, 265, 464 and the
    // landings 104, 199, 578, 583, 601. The group pins come before all.
    const LAST: [u32; 8] = [64, 265, 464, 104, 199, 578, 583, 601];
    let stage = |s: &str| -> u8 {
        match s
            .strip_prefix("delete ipv4 rule ")
            .map(|p| p.parse::<u32>().unwrap_or(0) - 1000)
        {
            Some(o) if LAST.contains(&o) => 3,
            Some(_) => 2,
            None if s == "remove the group pins" => 0,
            None if s == "remove the nftables table" => 1,
            None if s.starts_with("delete ipv4 route") => 4,
            None if s == "restore sysctls" => 5,
            None => 6,
        }
    };
    let stages: Vec<u8> = order.iter().map(|s| stage(s)).collect();
    assert!(stages.windows(2).all(|w| w[0] <= w[1]), "{order:#?}");
    assert_eq!(stages.first(), Some(&0), "{order:#?}");
    let offsets: Vec<u32> = order
        .iter()
        .filter_map(|s| s.strip_prefix("delete ipv4 rule "))
        .map(|p| p.parse::<u32>().unwrap_or(0) - 1000)
        .filter(|o| !LAST.contains(o))
        .collect();
    assert_eq!(offsets.first(), Some(&699), "{order:#?}");
    for (i, o) in offsets.iter().enumerate() {
        if *o == 365 {
            assert!(
                offsets.get(i + 1).is_some_and(|n| (301..=363).contains(n)),
                "a source guard right before its source rule: {order:#?}"
            );
        }
    }
    let levels: Vec<u32> = offsets
        .iter()
        .map(|o| if (301..=365).contains(o) { 301 } else { *o })
        .collect();
    assert!(
        levels.windows(2).all(|w| w[0] >= w[1]),
        "lookup rules by increasing precedence: {order:#?}"
    );
    assert_eq!(
        order.last().map(String::as_str),
        Some("remove the state files and the manifest")
    );
    Ok(())
}

per_family!(as36_active_set_updates_under_new_connections);

/// AS-36: active-set updates under a continuous stream of new connections,
/// each first rejected by an injected failure before any mutation. A's
/// probes fail while A still forwards: until the retry new connections keep
/// using the previous set {A, B}, after it only B; then A recovers and,
/// after the rejected update is retried, rejoins. No new connection of the
/// stream fails, pinned connections are uninterrupted and the status is
/// degraded until the update is complete. (With no policies yet, an update
/// rejected before any mutation has no partial state; the IPv6 failure after
/// the first insertion is `as36_ipv6_update_failing_after_the_first_insertion`.)
fn as36_active_set_updates_under_new_connections(fam: Family) -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};

    let t = build();
    let mut f = t.prepare_polywan(&stack(fam, &ab()))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    t.reset_counters()?;
    let flows = start_flows(&t, fam, 80, 6)?;
    // Stops the stream also when an assertion below panics: the scope joins
    // the stream thread before it propagates the panic.
    struct StopOnDrop<'a>(&'a AtomicBool);
    impl Drop for StopOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| -> Result<()> {
        let stopping = StopOnDrop(&stop);
        let stream = s.spawn(|| -> Result<Vec<testbed::ConnResult>> {
            let mut all = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                all.extend(t.connect_many(Node::Client, fam, 20, 20, false)?);
            }
            Ok(all)
        });
        let result = (|| -> Result<()> {
            let phase = |expected: &[Uplink], what: &str| -> Result<()> {
                let r = t.connect_many(Node::Client, fam, 30, 60, false)?;
                let used: std::collections::BTreeSet<Option<Uplink>> = r.iter().map(|c| c.uplink()).collect();
                let expected: std::collections::BTreeSet<Option<Uplink>> = expected.iter().copied().map(Some).collect();
                assert_eq!(used, expected, "{what}: {:?}", tally(&r));
                Ok(())
            };
            for (change, before, after) in [
                ("A out", vec![Uplink::A, Uplink::B], vec![Uplink::B]),
                ("A back", vec![Uplink::B], vec![Uplink::A, Uplink::B]),
            ] {
                let recovered = f.log().matches("desired state fully applied").count();
                // Only this family's routes: in the IPv6 variant (dual-stack)
                // A's IPv4 path fails too, and a rejected IPv4 update and its
                // retry would otherwise stand for the IPv6 boundary.
                faults.arm_matching(&format!("{fam} route"))?;
                if change == "A out" {
                    t.drop_probe_echoes(Uplink::A, 1)?;
                } else {
                    t.clear_provider_rules(Uplink::A)?;
                }
                t.wait_for(
                    &format!("{change}: the update rejected"),
                    Duration::from_secs(15),
                    || Ok(faults.injected()),
                )?;
                assert!(
                    faults
                        .steps()
                        .iter()
                        .filter(|s| s.contains(&format!("{fam} route")))
                        .all(|s| s.ends_with(" failed")),
                    "rejected before any mutation: {:?}",
                    faults.steps()
                );
                phase(&before, &format!("{change}, before the boundary"))?;
                faults.disarm()?;
                f.wait_log(
                    &t,
                    "desired state fully applied",
                    recovered + 1,
                    Duration::from_secs(70),
                )?;
                phase(&after, &format!("{change}, after the boundary"))?;
            }
            Ok(())
        })();
        drop(stopping);
        let all = stream.join().expect("stream thread")?;
        result?;
        assert!(all.len() >= 40, "a continuous stream: {} connections", all.len());
        assert!(
            all.iter().all(|c| c.outcome == Outcome::Ok),
            "every new connection succeeds: {:?}",
            tally(&all)
        );
        Ok(())
    })?;
    let log = f.log();
    assert_eq!(log.matches("status_degraded").count(), 2, "{log}");
    assert_eq!(log.matches("status_recovered").count(), 2, "{log}");
    let reports: Vec<_> = flows.into_iter().map(|f| f.stop()).collect::<Result<_>>()?;
    for r in &reports {
        assert!(r.continuous(Duration::from_secs(1)), "pinned flow interrupted: {r:?}");
    }
    assert_eq!(t.leaks(fam)?, 0, "INV-3");
    Ok(())
}

per_family!(as36_strategy_table_updates_under_new_connections);

/// AS-36 for a strategy's table: two strategies over A and B, one terminal
/// (`last_resort = "block"`, table T + 65), one falling through (T + 66).
/// A's probes fail while A still forwards, the terminal strategy's update
/// first rejected before any mutation: until the retry its new connections
/// keep using {A, B}, after it only B. Then, IPv6 only, the failure after
/// the first insertion (simulated as for the balancing table) empties one
/// table at a time: the terminal strategy's new connections are rejected
/// and none leaves through an uplink, the falling-through strategy's take
/// the default stage; each retry restores the table. A continuous stream
/// of new connections of the strategy being updated runs across the
/// rejected update and the falling-through failure, with their retries,
/// and every one succeeds. The status is degraded until each update is
/// complete; pinned connections are uninterrupted and nothing leaks
/// (FR-ROUTE-2, INV-2, INV-4).
fn as36_strategy_table_updates_under_new_connections(fam: Family) -> Result<()> {
    let t = build();
    let block = |k: u8| {
        let len = if fam == Family::V4 { 27 } else { 123 };
        format!("{}/{len}", testbed::plan::server(fam, 32 * k))
    };
    let rules: String = [("s-block", "block", 5), ("s-default", "default", 6)]
        .iter()
        .map(|(name, last_resort, k)| {
            format!(
                "[[strategy]]\nname = \"{name}\"\ntiers = [[\"a\", \"b\"]]\nlast_resort = \"{last_resort}\"\n\
                 [[policy]]\nname = \"to-{name}\"\ndestination = \"{}\"\nprotocol = \"tcp\"\n\
                 destination_port = {TCP_PORT}\nstrategy = \"{name}\"\n",
                block(*k)
            )
        })
        .collect();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", &rules))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    let (terminal, falling) = (1065, 1066);
    let members = |table: u32, expected: &'static [&'static str]| {
        t.wait_for(&format!("table {table}: {expected:?}"), Duration::from_secs(70), || {
            Ok(table_members(&t, fam, table)? == expected)
        })
    };
    members(terminal, &["wana", "wanb"])?;
    members(falling, &["wana", "wanb"])?;
    t.reset_counters()?;
    // Pinned connections of the terminal strategy (block 5).
    let flows = start_flows(&t, fam, 32 * 5 + 20, 6)?;
    let on = |k: u8, n: u8| {
        t.connect_to(
            Node::Client,
            &servers(fam, 32 * k + 1, n, TCP_PORT),
            usize::from(n),
            false,
            Duration::from_secs(2),
        )
    };
    let through = |r: &[testbed::ConnResult], expected: &[Uplink], what: &str| {
        let used: std::collections::BTreeSet<Option<Uplink>> = r.iter().map(|c| c.uplink()).collect();
        let expected: std::collections::BTreeSet<Option<Uplink>> = expected.iter().copied().map(Some).collect();
        assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{what}: {:?}", tally(r));
        assert_eq!(used, expected, "{what}: {:?}", tally(r));
    };
    // A continuous stream of new connections to block `k` (servers 11 to
    // 18) while `during` runs, across the rejected or failed update and its
    // retry: every one succeeds.
    let streamed = |k: u8, during: &dyn Fn() -> Result<()>| -> Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        // Stops the stream also when an assertion of `during` panics: the
        // scope joins the stream thread before it propagates the panic.
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| -> Result<()> {
            let stopping = StopOnDrop(&stop);
            let stream = s.spawn(|| -> Result<Vec<testbed::ConnResult>> {
                let dsts = servers(fam, 32 * k + 11, 8, TCP_PORT);
                let mut all = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    all.extend(t.connect_to(Node::Client, &dsts, 8, false, Duration::from_secs(2))?);
                }
                Ok(all)
            });
            let result = during();
            drop(stopping);
            let all = stream.join().expect("stream thread")?;
            result?;
            assert!(all.len() >= 40, "a continuous stream: {} connections", all.len());
            assert!(
                all.iter().all(|c| c.outcome == Outcome::Ok),
                "every new connection of block {k} succeeds: {:?}",
                tally(&all)
            );
            Ok(())
        })
    };
    // A out, the terminal strategy's update rejected before any mutation.
    streamed(5, &|| {
        let applied = f.log().matches("desired state fully applied").count();
        faults.arm_matching(&format!("replace {fam} route of table {terminal}"))?;
        t.drop_probe_echoes(Uplink::A, 1)?;
        t.wait_for("the update rejected", Duration::from_secs(15), || Ok(faults.injected()))?;
        assert!(
            faults
                .steps()
                .iter()
                .filter(|s| s.contains(&format!("table {terminal}")))
                .all(|s| s.ends_with(" failed")),
            "rejected before any mutation: {:?}",
            faults.steps()
        );
        through(&on(5, 30)?, &[Uplink::A, Uplink::B], "before the boundary");
        faults.disarm()?;
        f.wait_log(&t, "desired state fully applied", applied + 1, Duration::from_secs(70))?;
        members(terminal, &["wanb"])?;
        through(&on(5, 30)?, &[Uplink::B], "after the boundary");
        Ok(())
    })?;
    let mut degraded = 1;
    if fam == Family::V6 {
        // New connections of the terminal strategy (servers 1 to 10 of
        // block 5; the pinned flows use 20 to 25), by their opening SYN:
        // the connections of "after the boundary" above, to the same
        // servers through B, may still be closing, and their last ACKs
        // leave through wanb by their own path (measured under load on
        // min: an ACK 41 ms after the counter, 2 s before the failure).
        let lines = format!(
            "oifname {{ \"wana\", \"wanb\" }} ip6 daddr {}-{} tcp dport {TCP_PORT} tcp flags & (syn | ack) == syn",
            testbed::plan::server(fam, 32 * 5 + 1),
            testbed::plan::server(fam, 32 * 5 + 10)
        );
        counter(&t, "terminal_left", &lines)?;
        // Every packet to those servers out of an uplink, with the steps'
        // times, for the report of a counted SYN.
        use testbed::capture::{Direction, now_ms};
        let mut left = t.capture(Node::Router, &["wana", "wanb"], Direction::Out)?;
        let counted = now_ms();
        // A back; the terminal strategy's replacement fails after its first
        // insertion: its table is empty.
        let applied = f.log().matches("desired state fully applied").count();
        faults.arm_empty(&format!("replace ipv6 route of table {terminal}"))?;
        t.clear_provider_rules(Uplink::A)?;
        t.wait_for(
            "the failure injected",
            Duration::from_secs(15),
            || Ok(faults.injected()),
        )?;
        let injected = now_ms();
        assert!(table_members(&t, fam, terminal)?.is_empty(), "the old route is gone");
        let r = on(5, 10)?;
        let tried = now_ms();
        assert!(
            r.iter().all(|c| c.outcome != Outcome::Ok),
            "terminal: rejected: {:?}",
            tally(&r)
        );
        let n = counter_value(&t, "terminal_left")?;
        if n != 0 {
            let (first, last) = (
                testbed::plan::server(fam, 32 * 5 + 1),
                testbed::plan::server(fam, 32 * 5 + 10),
            );
            let frames: Vec<_> = left
                .packets()?
                .into_iter()
                .filter(|p| p.dport == Some(TCP_PORT) && p.dst.is_some_and(|d| d >= first && d <= last))
                .collect();
            anyhow::bail!(
                "terminal: {n} SYN(s) left; counter at {counted} ms, failure injected at {injected} ms, connections tried until {tried} ms; frames:{}\n{}",
                testbed::capture::listing(&frames),
                f.log()
            );
        }
        drop(left);
        faults.disarm()?;
        f.wait_log(&t, "desired state fully applied", applied + 1, Duration::from_secs(70))?;
        members(terminal, &["wana", "wanb"])?;
        through(&on(5, 30)?, &[Uplink::A, Uplink::B], "terminal: after the retry");
        // A out again; the falling-through strategy's table is emptied: its
        // connections take the default stage, the active set {B}.
        streamed(6, &|| {
            let applied = f.log().matches("desired state fully applied").count();
            faults.arm_empty(&format!("replace ipv6 route of table {falling}"))?;
            t.drop_probe_echoes(Uplink::A, 1)?;
            t.wait_for(
                "the failure injected",
                Duration::from_secs(15),
                || Ok(faults.injected()),
            )?;
            assert!(table_members(&t, fam, falling)?.is_empty(), "the old route is gone");
            wait_members(&t, fam, &["wanb"], Duration::from_secs(5))?;
            through(&on(6, 20)?, &[Uplink::B], "falling through: the default stage");
            faults.disarm()?;
            f.wait_log(&t, "desired state fully applied", applied + 1, Duration::from_secs(70))?;
            members(falling, &["wanb"])?;
            Ok(())
        })?;
        degraded = 3;
    }
    let log = f.log();
    assert_eq!(log.matches("status_degraded").count(), degraded, "{log}");
    assert_eq!(log.matches("status_recovered").count(), degraded, "{log}");
    let reports: Vec<_> = flows.into_iter().map(|f| f.stop()).collect::<Result<_>>()?;
    for r in &reports {
        assert!(r.continuous(Duration::from_secs(1)), "pinned flow interrupted: {r:?}");
    }
    assert_eq!(t.leaks(fam)?, 0, "INV-3");
    Ok(())
}

/// AS-36 (IPv6): an update rejected before any mutation behaves as for
/// IPv4 (the previous set until the retry, then the target set); then the
/// failure after the first insertion, simulated by the test hook because
/// the kernel's needs an allocation failure: the old route is gone and the
/// new one not installed. The empty balancing table is seen, new
/// connections are rejected without leaking and without leaving through an
/// uplink, pinned connections are not affected, the status is degraded,
/// and the retry restores the target set (FR-ROUTE-2).
#[test]
#[ignore = "needs root and network namespaces"]
fn as36_ipv6_update_failing_after_the_first_insertion() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::family(&ab(), Family::V6))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V6, &["wana", "wanb"], Duration::from_secs(10))?;
    // No more advertisements (their routes last 30 minutes): the address
    // updates they cause re-read the uplinks' tables, the balancing table
    // included, which would hide whether the failed update's own re-read
    // happens.
    for p in [Node::IspA, Node::IspB] {
        t.ns(p).nft(
            "table inet tb_ra {\n  chain out {\n    type filter hook output priority 0; policy accept;\n    icmpv6 type nd-router-advert drop\n  }\n}\n",
        )?;
    }
    std::thread::sleep(Duration::from_secs(1));
    t.reset_counters()?;
    let flows = start_flows(&t, Family::V6, 80, 6)?;
    let phase = |expected: &[Uplink], what: &str| -> Result<()> {
        let r = t.connect_many(Node::Client, Family::V6, 30, 60, false)?;
        let used: std::collections::BTreeSet<Option<Uplink>> = r.iter().map(|c| c.uplink()).collect();
        let expected: std::collections::BTreeSet<Option<Uplink>> = expected.iter().copied().map(Some).collect();
        assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{what}: {:?}", tally(&r));
        assert_eq!(used, expected, "{what}: {:?}", tally(&r));
        Ok(())
    };
    // A leaves, the update first rejected before any mutation: the
    // balancing table's steps only, since other steps may fail first (an
    // offload retirement after the reset of the counters above recovers
    // on its own and would log "desired state fully applied" before A's
    // update).
    faults.arm_matching("ipv6 route of table 1000")?;
    t.drop_probe_echoes(Uplink::A, 1)?;
    t.wait_for("the update rejected", Duration::from_secs(15), || Ok(faults.injected()))?;
    phase(&[Uplink::A, Uplink::B], "before the boundary")?;
    faults.disarm()?;
    f.wait_log(&t, "desired state fully applied", 1, Duration::from_secs(70))?;
    let log = || -> String {
        f.log()
            .lines()
            .filter(|l| !l.contains("probe round") && !l.contains("pass waits"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        phase(&[Uplink::B], "after the boundary")
    }))
    .map_err(|_| anyhow::anyhow!("after the boundary failed; the daemon's log:\n{}", log()))??;
    // A comes back; the replacement fails after its first insertion. The
    // test hook hides the deletion's notification from the daemon, as a
    // kernel failure need not send one.
    faults.arm_empty("replace ipv6 route of table 1000")?;
    t.clear_provider_rules(Uplink::A)?;
    t.wait_for(
        "the failure injected",
        Duration::from_secs(15),
        || Ok(faults.injected()),
    )?;
    assert!(balancing_members(&t, Family::V6)?.is_empty(), "the old route is gone");
    let dsts = format!(
        "ip6 daddr {}-{}",
        testbed::plan::server(Family::V6, 150),
        testbed::plan::server(Family::V6, 159)
    );
    counter(&t, "left", &format!("oifname {{ \"wana\", \"wanb\" }} {dsts}"))?;
    let rejected = t.connect_to(
        Node::Client,
        &servers(Family::V6, 150, 10, TCP_PORT),
        20,
        false,
        Duration::from_secs(2),
    )?;
    assert!(
        rejected.iter().all(|c| c.outcome != Outcome::Ok),
        "new connections rejected by the final guard: {:?}",
        tally(&rejected)
    );
    assert_eq!(
        counter_value(&t, "left")?,
        0,
        "nothing of them leaves through an uplink"
    );
    assert_eq!(t.ipv6_leaks()?, 0, "INV-3, INV-4");
    assert!(f.log().contains("multipath route replace failed") || f.log().contains("failure injected"));
    // A fails again before the retry: the target is the previous set, {B},
    // which the daemon's view would still hold without the re-read of the
    // table after the failure, leaving the table empty.
    t.drop_probe_echoes(Uplink::A, 1)?;
    f.wait_log(&t, "uplink=1 family=ipv6 from=Up to=Down", 2, Duration::from_secs(15))?;
    faults.disarm()?;
    f.wait_log(&t, "desired state fully applied", 2, Duration::from_secs(70))?;
    wait_members(&t, Family::V6, &["wanb"], Duration::from_secs(5))?;
    phase(&[Uplink::B], "after the retry")?;
    t.clear_provider_rules(Uplink::A)?;
    wait_members(&t, Family::V6, &["wana", "wanb"], Duration::from_secs(15))?;
    phase(&[Uplink::A, Uplink::B], "A back")?;
    let log = f.log();
    assert_eq!(log.matches("status_degraded").count(), 2, "{log}");
    assert_eq!(log.matches("status_recovered").count(), 2, "{log}");
    let reports: Vec<_> = flows.into_iter().map(|f| f.stop()).collect::<Result<_>>()?;
    for r in &reports {
        assert!(r.continuous(Duration::from_secs(1)), "pinned flow interrupted: {r:?}");
    }
    assert_eq!(t.ipv6_leaks()?, 0, "INV-3");
    Ok(())
}

/// The conditions of AS-63 under which the first lookup of unbound IPv6
/// router traffic is rejected while a path is ready.
#[derive(Clone, Copy, Debug)]
enum As63 {
    /// `all_down_policy = "keep"`: A's probes fail while B is healthy, then
    /// B's carrier goes, so that the kept set {B} restricted to the
    /// candidates is empty while A is ready (§4.4).
    Unhealthy,
    /// A drained, B's carrier down.
    Drained,
    /// A without `priority`, B's carrier down.
    NoPriority,
    /// A and B ready, the balancing route emptied by a replacement that
    /// fails after its first insertion (FR-ROUTE-2).
    FailedUpdate,
}

/// AS-63 (INV-4's exception, §4.1.1): unbound IPv6 router traffic without
/// a source address whose first lookup is rejected. The kernel selects a
/// source among every interface's addresses and repeats the lookup; the
/// connection leaves only through the path of that address, never another
/// interface, and with the kill switch on (an absent overlay declared) it
/// is rejected. Each condition with its own daemon, the kill switch off
/// then on.
#[test]
#[ignore = "needs root and network namespaces"]
fn as63_unbound_ipv6_router_traffic_without_a_source() -> Result<()> {
    for kill_switch in [false, true] {
        for case in [As63::Unhealthy, As63::Drained, As63::NoPriority, As63::FailedUpdate] {
            as63_case(case, kill_switch).with_context(|| format!("{case:?}, kill switch {kill_switch}"))?;
        }
    }
    Ok(())
}

fn as63_case(case: As63, kill_switch: bool) -> Result<()> {
    let fam = Family::V6;
    let t = build();
    let ups = match case {
        As63::NoPriority => vec![UplinkSpec::new(Uplink::A).priority(None), UplinkSpec::new(Uplink::B)],
        _ => ab(),
    };
    let mut routing = String::new();
    let mut extra = "";
    if kill_switch {
        routing += "overlay_kill_switch = true\n";
        extra = "[[overlay]]\ninterface = \"wg0\"\n";
    }
    if matches!(case, As63::Unhealthy) {
        routing += "all_down_policy = \"keep\"\n";
    }
    let mut f = t.prepare_polywan(&polywan::config(&ups, &[fam], &HealthSpec::fast(), &routing, extra))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    let a = address(&t, fam, Uplink::A)?;
    let b = address(&t, fam, Uplink::B)?;
    match case {
        As63::FailedUpdate => {
            // {B}, then A's return replaced by a route that fails after
            // its first insertion: the table empty while A and B are ready.
            wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
            t.drop_probe_echoes(Uplink::A, 1)?;
            wait_members(&t, fam, &["wanb"], Duration::from_secs(10))?;
            faults.arm_empty("replace ipv6 route of table 1000")?;
            t.clear_provider_rules(Uplink::A)?;
            t.wait_for(
                "the failure injected",
                Duration::from_secs(15),
                || Ok(faults.injected()),
            )?;
            assert!(balancing_members(&t, fam)?.is_empty(), "the old route is gone");
        }
        As63::Unhealthy => {
            wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
            t.drop_probe_echoes(Uplink::A, 1)?;
            wait_members(&t, fam, &["wanb"], Duration::from_secs(10))?;
            t.carrier_down(Uplink::B)?;
            wait_members(&t, fam, &[], Duration::from_secs(10))?;
        }
        _ => {
            t.carrier_down(Uplink::B)?;
            if matches!(case, As63::Drained) {
                wait_members(&t, fam, &["wana"], Duration::from_secs(10))?;
                polywan::succeeded(f.drain("a", true, true)?)?;
            }
            wait_members(&t, fam, &[], Duration::from_secs(10)).with_context(|| {
                let log = f.log();
                let tail: Vec<&str> = log.lines().rev().take(40).collect();
                format!(
                    "table 1000: {:?}\nstatus: {}\nlog (last lines, newest first):\n{}",
                    path_route(&t, fam, 1000),
                    f.status().map(|s| s["uplinks"].to_string()).unwrap_or_default(),
                    tail.join("\n")
                )
            })?;
        }
    }
    // Packets to the destinations below leaving with another uplink's
    // address, or through any other interface.
    let dsts = format!(
        "ip6 daddr {}-{}",
        testbed::plan::server(fam, 160),
        testbed::plan::server(fam, 169)
    );
    counter(&t, "a_foreign", &format!("oifname \"wana\" ip6 saddr != {a} {dsts}"))?;
    counter(&t, "b_foreign", &format!("oifname \"wanb\" ip6 saddr != {b} {dsts}"))?;
    counter(
        &t,
        "elsewhere",
        &format!("oifname != {{ \"wana\", \"wanb\", \"lo\" }} {dsts}"),
    )?;
    counter(&t, "left", &format!("oifname {{ \"wana\", \"wanb\" }} {dsts}"))?;
    let mut seen = Vec::new();
    for udp in [false, true] {
        let port = if udp { testbed::plan::UDP_PORT } else { TCP_PORT };
        let r = t.connect_to(
            Node::Router,
            &servers(fam, 160, 10, port),
            20,
            udp,
            Duration::from_secs(2),
        )?;
        for c in &r {
            let source = c.local.map(|l| l.ip().to_string()).unwrap_or_default();
            let owner = if source == a {
                Some(Uplink::A)
            } else if source == b {
                Some(Uplink::B)
            } else {
                None
            };
            // Under the kill switch rejected (TCP refused, UDP `EPERM`, or
            // routing's unreachable), not dropped: a drop would time out
            // and leave nothing on the counters either.
            let rejected = c.outcome == Outcome::Unreachable
                || if udp {
                    c.errno == Some(1)
                } else {
                    c.outcome == Outcome::Refused
                };
            assert!(!kill_switch || rejected, "rejected under the kill switch: {c:?}");
            if c.outcome == Outcome::Ok {
                assert!(
                    owner.is_some() && c.uplink() == owner,
                    "through its source's path: {c:?}"
                );
            }
            seen.push((udp, source, c.outcome, c.uplink()));
        }
        // Not vacuous: without the kill switch the retry carries some
        // (on cur, Linux 7.1, all of them took A's address).
        assert!(
            kill_switch || r.iter().any(|c| c.outcome == Outcome::Ok),
            "no retry succeeded, udp {udp}: {r:?}"
        );
    }
    eprintln!("{case:?}, kill switch {kill_switch}: {seen:?}");
    assert_eq!(
        counter_value(&t, "a_foreign")?,
        0,
        "another address through wana: {seen:?}"
    );
    assert_eq!(
        counter_value(&t, "b_foreign")?,
        0,
        "another address through wanb: {seen:?}"
    );
    assert_eq!(
        counter_value(&t, "elsewhere")?,
        0,
        "through another interface: {seen:?}"
    );
    if kill_switch {
        assert_eq!(
            counter_value(&t, "left")?,
            0,
            "nothing leaves under the kill switch: {seen:?}"
        );
    }
    assert_eq!(t.ipv6_leaks()?, 0, "INV-3");
    Ok(())
}

/// AS-67 (the settings; the wrong-MAC and duplicate-address replies are
/// [`as67_paired_interfaces_answer_only_for_their_own_addresses`]'s): the ARP pair follows
/// `arp_interfaces`, a reload between its values sets the new scope before
/// it gives back the old one, turning `manage_sysctls` off gives every
/// setting back, `cleanup` restores only values still PolyWAN's and brings
/// back a stricter pre-existing value, and forwarding, turned on with a
/// downlink, is never turned off nor recorded (FR-SYS-1, FR-SYS-5, §4.6).
#[test]
#[ignore = "needs root and network namespaces"]
fn as67_system_settings_follow_the_configuration() -> Result<()> {
    let t = build();
    let r = t.router();
    let get = |k: &str| r.sysctl_get(k);
    let config = |routing: &str| polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), routing, "");
    // Before the start: forwarding off, a stricter `conf.all` value.
    r.sysctl_set("net.ipv4.ip_forward", "0")?;
    r.sysctl_set("net.ipv4.conf.all.arp_ignore", "2")?;
    let mut f = t.prepare_polywan(&config(""))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let manifest = || -> Result<String> {
        Ok(String::from_utf8_lossy(&std::fs::read(f.state.join("manifest.json"))?).into_owned())
    };
    assert_eq!(get("net.ipv4.ip_forward")?, "1", "turned on with a downlink");
    assert!(!manifest()?.contains("ip_forward"), "never recorded");
    for i in ["wana", "wanb"] {
        assert_eq!(get(&format!("net.ipv4.conf.{i}.arp_ignore"))?, "1", "{i}");
        assert_eq!(get(&format!("net.ipv4.conf.{i}.arp_announce"))?, "2", "{i}");
    }
    assert_eq!(
        get("net.ipv4.conf.all.arp_ignore")?,
        "2",
        "conf.all untouched with \"uplinks\""
    );

    // To "all": conf.all is set, the interfaces' values go back.
    f.reload_with(&config("arp_interfaces = \"all\""))?;
    t.wait_for("the interfaces' values back", Duration::from_secs(5), || {
        Ok(get("net.ipv4.conf.wana.arp_ignore")? == "0")
    })?;
    assert_eq!(get("net.ipv4.conf.all.arp_ignore")?, "1");
    assert_eq!(get("net.ipv4.conf.all.arp_announce")?, "2");
    // And back: the stricter value comes back to conf.all.
    f.reload_with(&config(""))?;
    t.wait_for("conf.all back", Duration::from_secs(5), || {
        Ok(get("net.ipv4.conf.all.arp_ignore")? == "2")
    })?;
    assert_eq!(get("net.ipv4.conf.wana.arp_ignore")?, "1");

    // An administrator's change is kept when PolyWAN gives a setting back.
    r.sysctl_set("net.ipv4.conf.wanb.arp_announce", "1")?;
    f.reload_with(&config("manage_sysctls = false"))?;
    t.wait_for("every setting back", Duration::from_secs(5), || {
        Ok(get("net.ipv4.conf.wana.src_valid_mark")? == "0" && get("net.ipv4.conf.wana.arp_ignore")? == "0")
    })
    .with_context(|| f.log())?;
    assert_eq!(
        get("net.ipv4.conf.wanb.arp_announce")?,
        "1",
        "changed since PolyWAN set it"
    );
    assert_eq!(get("net.ipv4.ip_forward")?, "1", "forwarding never given back");
    f.stop()?;
    // Without management, differences are warnings at startup, unchanged.
    f.start(&t)?;
    f.wait_installed(&t)?;
    assert!(f.log().contains("manage_sysctls = false"), "{}", f.log());
    assert_eq!(get("net.ipv4.conf.wana.arp_ignore")?, "0");

    // Managed again, then a reload removing the last downlink, a stop and
    // cleanup: forwarding stays on, the stricter conf.all value is never
    // lowered by a cleanup that did not set it.
    f.reload_with(&config("arp_interfaces = \"all\""))?;
    assert_eq!(get("net.ipv4.conf.all.arp_ignore")?, "1");
    let no_downlink = config("arp_interfaces = \"all\"").replace("[[downlink]]\ninterface = \"lan\"\n", "");
    f.reload_with(&no_downlink)?;
    assert_eq!(get("net.ipv4.ip_forward")?, "1");
    f.stop()?;
    let out = f.cli_config(&["cleanup"])?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    assert_eq!(get("net.ipv4.conf.all.arp_ignore")?, "2", "the stricter value restored");
    assert_eq!(get("net.ipv4.ip_forward")?, "1", "forwarding left on");
    Ok(())
}

/// AS-67's ARP cases (FR-SYS-1): two uplinks, `u1` and `u2`, and an
/// interface that is not one, `n1`, on one subnet (three ports of the
/// router on a bridge in a namespace of their own, the segment), and a
/// service address on `lo`. From the segment, ARP requests and
/// duplicate-address probes (`arping -D`, sender 0.0.0.0) for each
/// address, the replies counted where the router sends them, per
/// interface. With `arp_interfaces = "uplinks"` no paired interface answers
/// for an address that is not its own (`u2` never for `u1`'s, neither for
/// `lo`'s nor for `n1`'s), while `n1`, unpaired, answers for every one (the
/// positive control: the kernel's behaviour without the pair); `u2`
/// deleted and created again answers for `u1`'s address at most until
/// PolyWAN applies the pair to it. With `"all"` no interface answers for
/// another's address or for `lo`'s, and a re-created `u2` never does,
/// requests sent from before its creation on.
#[test]
#[ignore = "needs root and network namespaces"]
fn as67_paired_interfaces_answer_only_for_their_own_addresses() -> Result<()> {
    use std::collections::BTreeSet;
    use std::net::IpAddr;
    use testbed::capture::Direction;
    let t = build();
    let r = t.router();
    let seg = testbed::Ns::new(format!("{}seg", testbed::topology::prefix(t.run_id())));
    testbed::netns::host("ip", ["netns", "add", seg.name()])?;
    seg.ip("link add br0 type bridge")?;
    seg.ip("addr add 10.67.0.254/24 dev br0")?;
    seg.ip("link set br0 up")?;
    let port = |ifc: &str, addr: &str| -> Result<()> {
        r.ip(&format!(
            "link add {ifc} type veth peer name s-{ifc} netns {}",
            seg.name()
        ))?;
        seg.ip(&format!("link set s-{ifc} master br0 up"))?;
        r.ip(&format!("addr add {addr}/24 dev {ifc}"))?;
        r.ip(&format!("link set {ifc} up"))?;
        Ok(())
    };
    port("u1", "10.67.0.1")?;
    port("u2", "10.67.0.2")?;
    port("n1", "10.67.0.3")?;
    r.ip("addr add 10.67.1.1/32 dev lo")?;
    let config = |routing: &str| {
        polywan::config(
            &ab(),
            &[Family::V4],
            &HealthSpec::fast(),
            routing,
            "\n[[uplink]]\nname = \"u1\"\ninterface = \"u1\"\n[uplink.ipv4]\n\n[[uplink]]\nname = \"u2\"\ninterface = \"u2\"\n[uplink.ipv4]\n",
        )
    };
    let ifaces = ["u1", "u2", "n1"];
    // The interfaces that answered for `target`, by requests or probes.
    let replies = |target: &str, probe: bool| -> Result<BTreeSet<String>> {
        let tip: IpAddr = target.parse()?;
        let mut cap = t.capture(Node::Router, &ifaces, Direction::Out)?;
        let d = if probe { "-D " } else { "" };
        seg.sh(&format!("arping {d}-I br0 -c 2 -w 2 {target} >/dev/null 2>&1 || true"))?;
        Ok(cap
            .packets_after(Duration::from_millis(300))?
            .into_iter()
            .filter(|p| p.arp_op == Some(2) && p.src == Some(tip))
            .map(|p| p.iface)
            .collect())
    };
    let check = |scope: &str, want: &[(&str, &[&str])]| -> Result<()> {
        for (target, who) in want {
            let who: BTreeSet<String> = who.iter().map(|s| (*s).to_owned()).collect();
            for probe in [false, true] {
                let got = replies(target, probe)?;
                let what = if probe { "probes" } else { "requests" };
                assert_eq!(got, who, "{scope}: the interfaces answering {what} for {target}");
            }
        }
        Ok(())
    };
    let paired = |ifc: &str| -> Result<bool> {
        Ok(r.sysctl_get(&format!("net.ipv4.conf.{ifc}.arp_ignore"))? == "1"
            && r.sysctl_get(&format!("net.ipv4.conf.{ifc}.arp_announce"))? == "2")
    };
    let mut f = t.prepare_polywan(&config(""))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    t.wait_for("the pair on u1 and u2", Duration::from_secs(5), || {
        Ok(paired("u1")? && paired("u2")?)
    })
    .with_context(|| f.log())?;
    assert!(!paired("n1")?, "n1 is not an uplink");
    check(
        "uplinks",
        &[
            ("10.67.0.1", &["u1", "n1"]),
            ("10.67.0.2", &["u2", "n1"]),
            ("10.67.0.3", &["n1"]),
            ("10.67.1.1", &["n1"]),
        ],
    )?;
    // u2 re-created: the pair applied again, after which it answers for
    // u1's address no more.
    r.ip("link del u2")?;
    port("u2", "10.67.0.2")?;
    let created = Instant::now();
    t.wait_for("the pair on the re-created u2", Duration::from_secs(5), || paired("u2"))
        .with_context(|| f.log())?;
    eprintln!("the pair on the re-created u2 after {:?}", created.elapsed());
    check("uplinks, u2 re-created", &[("10.67.0.1", &["u1", "n1"])])?;

    // "all": conf.all covers every interface, a new one from its creation.
    f.reload_with(&config("arp_interfaces = \"all\""))?;
    t.wait_for("conf.all", Duration::from_secs(5), || {
        Ok(r.sysctl_get("net.ipv4.conf.all.arp_ignore")? == "1")
    })?;
    check(
        "all",
        &[
            ("10.67.0.1", &["u1"]),
            ("10.67.0.2", &["u2"]),
            ("10.67.0.3", &["n1"]),
            ("10.67.1.1", &[]),
        ],
    )?;
    // Every interface captured both ways, the re-created u2 from its
    // creation on.
    r.ip("link del u2")?;
    let mut cap = t.capture(Node::Router, &[], Direction::Both)?;
    std::thread::scope(|s| -> Result<()> {
        // Requests for u1's address, about ten a second for 3 s, while u2
        // comes back.
        let sender = s.spawn(|| {
            seg.sh("for i in $(seq 30); do arping -I br0 -c 1 -w 1 10.67.0.1 >/dev/null 2>&1; sleep 0.1; done; true")
        });
        std::thread::sleep(Duration::from_millis(300));
        port("u2", "10.67.0.2")?;
        sender.join().map_err(|_| anyhow::anyhow!("the sender panicked"))??;
        Ok(())
    })?;
    let tip: IpAddr = "10.67.0.1".parse()?;
    let frames = cap.packets_after(Duration::from_millis(300))?;
    let answered: BTreeSet<String> = frames
        .iter()
        .filter(|p| p.out && p.arp_op == Some(2) && p.src == Some(tip))
        .map(|p| p.iface.clone())
        .collect();
    // The requests reached the new u2: its silence is the pair's.
    let reached = frames
        .iter()
        .filter(|p| !p.out && p.iface == "u2" && p.arp_op == Some(1) && p.dst == Some(tip))
        .count();
    assert!(
        reached > 0,
        "all: no request for u1's address reached the re-created u2"
    );
    assert_eq!(
        answered,
        BTreeSet::from(["u1".to_owned()]),
        "all: u1 alone answered for its address while u2 came back ({reached} requests reached u2)"
    );
    f.stop()?;
    Ok(())
}

/// IMPL-7, FR-PORTAL-2 (AS-78's lifecycle): a start removes a portal-login
/// window that a crash left (its route in the portal-login table) after
/// the lock and the manifest's validation and before any other mutation.
#[test]
#[ignore = "needs root and network namespaces"]
fn as78_a_start_ends_a_leftover_window() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.stop()?;
    let gw = t
        .os_default_route(Uplink::A, Family::V4)?
        .context("A's default route")?;
    let via = gw.map(|g| format!("via {g} ")).unwrap_or_default();
    t.router().ip(&format!(
        "route add default {via}dev wana table 1096 proto 249 metric 100"
    ))?;
    assert_ne!(path_route(&t, Family::V4, 1096)?, "");
    f.start(&t)?;
    f.wait_installed(&t)?;
    assert_eq!(path_route(&t, Family::V4, 1096)?, "", "the window ended");
    let log = f.log();
    let ended = log.find("portal-login window ended").context("logged")?;
    let started = log.find("started").context("started")?;
    assert!(ended < started, "before any other mutation: {log}");
    f.stop()?;
    Ok(())
}

/// The last `n` lines of a daemon log, for a failure's context.
/// The log from the last line containing `from` on, at most `n` lines.
fn since_last(log: &str, from: &str, n: usize) -> String {
    let at = log.rfind(from).map_or(0, |i| log[..i].rfind('\n').map_or(0, |j| j + 1));
    let lines: Vec<&str> = log[at..].lines().take(n).collect();
    format!("log from the last {from:?}:\n{}", lines.join("\n"))
}

fn tail(log: &str, n: usize) -> String {
    let lines: Vec<&str> = log.lines().collect();
    format!("log tail:\n{}", lines[lines.len().saturating_sub(n)..].join("\n"))
}
