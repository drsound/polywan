//! Acceptance scenarios (SPEC.md §14.3): operations (API and CLI,
//! drain, policies, events, email, hooks, metrics, quality gates), with the
//! daemon under test (`POLYWAN_DAEMON_BIN`) in the router namespace.
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use testbed::agent::Held;
use testbed::netns::{self, exited};
use testbed::plan::{Family, Node, TCP_PORT, TCP_PORT_HTTPS, Uplink};
use testbed::polywan::{self, HealthSpec, succeeded};
use testbed::sendmail::{Call, Mode, Stub};
use testbed::traffic::tally;
use testbed::{Outcome, Topology};

#[macro_use]
mod common;
use common::*;

/// AS-20, email variants: the SMTP keys of earlier drafts, malformed
/// addresses and header injection attempts are refused by offline
/// `check-config`, on reload (the running configuration stays) and at
/// startup (FR-MAIL-1, FR-CFG-1, FR-CFG-3).
#[test]
#[ignore = "needs root and network namespaces"]
fn as20_invalid_email_settings_are_refused() -> Result<()> {
    let t = build();
    let mut f = t.start_polywan(&polywan::ipv4(&ab()))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let email = |from: &str, to: &str, more: &str| with(&email(from, &[to], more));
    let cases = [
        (
            email(
                "router@example.com",
                "admin@example.com",
                "host = \"smtp.example.com\"\nport = 587\n",
            ),
            "unknown key `host`",
        ),
        (
            email("Router <router@example.com>", "admin@example.com", ""),
            "notify.email.from: \"Router <router@example.com>\" is not a single address",
        ),
        (
            email(
                "router@example.com",
                "admin@example.com\\r\\nBcc: victim@example.com",
                "",
            ),
            "notify.email.to[0]",
        ),
        (
            email("router@example.com", "-oQ/tmp/x@example.com", ""),
            "must not start with '-'",
        ),
    ];
    for (i, (config, needle)) in cases.iter().enumerate() {
        f.write_config(config)?;
        let out = f.cli_config(&["check-config", "--offline"])?;
        let text = polywan::output_text(&out);
        assert!(!out.status.success() && text.contains(needle), "{needle}: {text}");
        f.reload()?;
        f.wait_log(&t, "reload_failed", i + 1, Duration::from_secs(5))?;
        assert!(f.log().contains(needle), "{needle}: {}", f.log());
    }
    let r = t.connect_many(Node::Client, Family::V4, 10, 20, false)?;
    assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&r));
    f.stop()?;
    f.start(&t)?;
    f.wait_exit(&t, Duration::from_secs(5))?;
    assert!(f.log().contains(cases[3].1), "{}", f.log());
    Ok(())
}

/// AS-20, `notify.email.sendmail` (FR-CFG-5): a sendmail reached through a
/// symbolic link whose target directory is writable by others, and one
/// that is not executable, are refused by online `check-config`, at startup
/// and on reload, and never run; the rejected reload keeps the running
/// configuration.
#[test]
#[ignore = "needs root and network namespaces"]
fn as20_an_untrusted_sendmail_never_runs() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let open = f.dir.join("open");
    std::fs::create_dir(&open)?;
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777))?;
    let ran = f.dir.join("ran");
    let sendmail = open.join("sendmail");
    std::fs::write(
        &sendmail,
        format!("#!/bin/sh\ntouch {}\ncat >/dev/null\n", ran.display()),
    )?;
    std::fs::set_permissions(&sendmail, std::fs::Permissions::from_mode(0o755))?;
    let link = f.dir.join("sendmail");
    std::os::unix::fs::symlink(&sendmail, &link)?;
    let email = |path: &std::path::Path| {
        let sendmail = format!("sendmail = \"{}\"\n", path.display());
        with(&email("router@example.com", &["admin@example.com"], &sendmail))
    };
    let refusal = format!("{} is writable by group or others", open.display());
    let plain = t.exec_dir()?.join("sendmail");
    std::fs::write(&plain, "#!/bin/sh\nexit 0\n")?;
    std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644))?;
    for (config, needle) in [
        (email(&link), refusal.clone()),
        (email(&plain), format!("{} is not executable", plain.display())),
    ] {
        f.write_config(&config)?;
        let out = f.cli_config(&["check-config"])?;
        let text = polywan::output_text(&out);
        assert!(!out.status.success() && text.contains(&needle), "{text}");
        f.start(&t)?;
        f.wait_exit(&t, Duration::from_secs(5))?;
        assert!(f.log().contains(&needle), "{}", f.log());
    }
    f.write_config(&polywan::ipv4(&ab()))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    f.write_config(&email(&link))?;
    f.reload()?;
    f.wait_log(&t, "reload_failed", 1, Duration::from_secs(5))?;
    assert!(f.log().contains(&refusal), "{}", f.log());
    let r = t.connect_many(Node::Client, Family::V4, 10, 20, false)?;
    assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&r));
    assert!(!ran.exists(), "the untrusted sendmail never ran");
    f.stop()?;
    Ok(())
}

/// IMPL-6 and FR-SEL-3: unreadable drain state refuses startup until
/// `--reset-state`; an unreadable health checkpoint is ignored (cold
/// start); the drain intent of an uplink that is no longer configured is
/// pruned at startup and on reload, and a re-added uplink is not drained.
#[test]
#[ignore = "needs root and network namespaces"]
fn impl6_unreadable_state_and_drain_pruning() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    std::fs::create_dir_all(&f.state)?;
    std::fs::set_permissions(&f.state, std::fs::Permissions::from_mode(0o700))?;
    let drain = f.state.join("drain.json");
    let checkpoint = f.state.join("health.json");
    // A corrupt drain state (this release's header, a body that does not
    // decode) refuses the start (IMPL-6).
    std::fs::write(&drain, "polywan drain 2 1\n{")?;
    std::fs::write(&checkpoint, "polywan health 2 1\n{")?;
    f.start(&t)?;
    f.wait_exit(&t, Duration::from_secs(5))?;
    assert!(
        f.log().contains("drain state:") && f.log().contains("--reset-state"),
        "{}",
        f.log()
    );
    // One of another format (2.0's, without a header) is discarded, naming
    // the uplinks that were drained (IMPL-5).
    std::fs::write(&drain, "{\"version\": 1, \"drained\": [\"b\"]}\n")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    assert!(
        f.log().contains("drain state discarded") && f.log().contains("(b were drained)"),
        "{}",
        f.log()
    );
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::HealthCheckpointIgnored);
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    f.stop()?;
    // A drained, plus a name no longer configured.
    std::fs::write(&drain, "polywan drain 2 1\n{\"drained\": [\"a\", \"gone\"]}\n")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wanb"], Duration::from_secs(10))?;
    let names = |p: &std::path::Path| -> Result<Vec<String>> {
        Ok(state_body(p, "drain")?["drained"]
            .as_array()
            .map(|a| a.iter().filter_map(|n| n.as_str().map(str::to_owned)).collect())
            .unwrap_or_default())
    };
    assert_eq!(names(&drain)?, ["a"], "pruned at startup");
    // Removing A clears its intent; re-added, it is not drained.
    f.write_config(&polywan::ipv4(&ab()[1..]))?;
    f.reload()?;
    f.wait_reloaded(&t, 1)?;
    assert!(names(&drain)?.is_empty(), "pruned on reload");
    f.write_config(&polywan::ipv4(&ab()))?;
    f.reload()?;
    f.wait_reloaded(&t, 2)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(15))?;
    f.stop()?;
    std::fs::write(&drain, "{\"version\": 7, \"drained\": []}\n")?;
    f.start_with(&t, &["--reset-state"])?;
    f.wait_installed(&t)?;
    assert!(!drain.exists() || names(&drain)?.is_empty());
    f.stop()?;
    Ok(())
}

/// `[[policy]]` tables: (name, family, uplink, fallback, extra keys).
fn policies(list: &[(&str, Family, &str, &str, &str)]) -> String {
    list.iter()
        .map(|(name, fam, uplink, fallback, extra)| {
            format!(
                "[[policy]]\nname = \"{name}\"\nfamily = \"{fam}\"\nuplink = \"{uplink}\"\nfallback = \"{fallback}\"\n{extra}"
            )
        })
        .collect()
}

/// Connections rejected by a guard: none succeeds and at least one gets
/// the ICMP error; the kernel rate-limits these errors (more strictly on
/// Linux 6.1), so later attempts time out instead.
fn assert_rejected(r: &[testbed::traffic::ConnResult]) {
    let outcomes: Vec<Outcome> = r.iter().map(|c| c.outcome).collect();
    assert!(
        outcomes.contains(&Outcome::Unreachable) && !outcomes.contains(&Outcome::Ok),
        "rejected: {outcomes:?}"
    );
}

per_family!(as15_block_and_balance_policies_across_a_failure);

/// AS-15: a block policy (TCP 443) and a balance policy (TCP 7000) to A.
/// While A is healthy both go through A; while A is down, new block-policy
/// connections are rejected and new balance-policy connections use B;
/// connections opened before the failure stay on A, and those opened on B
/// stay on B after A recovers (INV-2).
fn as15_block_and_balance_policies_across_a_failure(fam: Family) -> Result<()> {
    let t = build();
    let rules = policies(&[
        (
            "https-on-a",
            fam,
            "a",
            "block",
            &format!("protocol = \"tcp\"\ndestination_port = {TCP_PORT_HTTPS}\n"),
        ),
        (
            "flows-on-a",
            fam,
            "a",
            "balance",
            &format!("protocol = \"tcp\"\ndestination_port = {TCP_PORT}\n"),
        ),
    ]);
    let config = polywan::config(&ab(), stack_families(fam), &HealthSpec::fast(), "", &rules);
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let on = |port: u16| {
        t.connect_to(
            Node::Client,
            &servers(fam, 1, 20, port),
            20,
            false,
            Duration::from_secs(2),
        )
    };
    for port in [TCP_PORT, TCP_PORT_HTTPS] {
        let r = on(port)?;
        assert_eq!(tally(&r).get(&Some(Uplink::A)), Some(&20), "{port}: {:?}", tally(&r));
    }
    // Traffic that no policy matches is balanced.
    let r = t.connect_many(Node::Client, fam, 20, 40, true)?;
    assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{:?}", tally(&r));
    let before = start_flows(&t, fam, 30, 6)?;
    std::thread::sleep(Duration::from_millis(500));
    t.upstream_down(Uplink::A)?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(15))?;
    // The connections opened before the failure (servers 30 to 35) keep
    // sending through A, never through B: retransmissions while A is out,
    // with doubling intervals, so at least one within the rest of the
    // scenario, which lasts longer than the failure so far.
    let ipk = ip(fam);
    let before_servers: Vec<String> = (30..36).map(|n| testbed::plan::server(fam, n).to_string()).collect();
    for (name, iface) in [("before_a", "wana"), ("before_b", "wanb")] {
        counter(
            &t,
            name,
            &format!(
                "oifname \"{iface}\" ct original {ipk} daddr {{ {} }} tcp dport {TCP_PORT}",
                before_servers.join(", ")
            ),
        )?;
    }
    let r = on(TCP_PORT)?;
    assert_eq!(
        tally(&r).get(&Some(Uplink::B)),
        Some(&20),
        "balance fallback: {:?}",
        tally(&r)
    );
    // Rejected by the policy-block guard.
    counter(
        &t,
        "https",
        &format!("oifname {{ \"wana\", \"wanb\" }} tcp dport {TCP_PORT_HTTPS}"),
    )?;
    assert_rejected(&on(TCP_PORT_HTTPS)?);
    assert_eq!(counter_value(&t, "https")?, 0, "no block-policy packet leaves");
    let during = start_flows(&t, fam, 40, 6)?;
    std::thread::sleep(Duration::from_millis(500));
    t.upstream_up(Uplink::A)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(20))?;
    let r = on(TCP_PORT)?;
    assert_eq!(tally(&r).get(&Some(Uplink::A)), Some(&20), "{:?}", tally(&r));
    std::thread::sleep(Duration::from_secs(1));
    for r in before.into_iter().map(|f| f.stop()).collect::<Result<Vec<_>>>()? {
        assert!(
            r.uplink() == Some(Uplink::A) && r.received > 0,
            "opened before the failure: {r:?}"
        );
    }
    assert!(
        counter_value(&t, "before_a")? > 0 && counter_value(&t, "before_b")? == 0,
        "opened before the failure: through A, nothing through B"
    );
    for r in during.into_iter().map(|f| f.stop()).collect::<Result<Vec<_>>>()? {
        assert!(
            r.uplink() == Some(Uplink::B) && r.continuous(Duration::from_secs(1)),
            "opened on B: {r:?}"
        );
    }
    Ok(())
}

per_family!(as15_replies_of_unassigned_connections_are_not_policy_marked);

/// AS-15, §4.7 step 1.3: a block policy to A matching the LAN host's TCP
/// traffic does not catch the host's replies to a connection that arrived on
/// an interface PolyWAN does not manage (no path value): while A is down
/// they follow the balancing route through B instead of being rejected.
fn as15_replies_of_unassigned_connections_are_not_policy_marked(fam: Family) -> Result<()> {
    let t = build();
    let rules = policies(&[(
        "lan-host-on-a",
        fam,
        "a",
        "block",
        &format!("source = \"{}\"\nprotocol = \"tcp\"\n", lan_client(fam)),
    )]);
    let f = t.start_polywan(&polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", &rules))?;
    f.wait_installed(&t)?;
    let _client = serve_in(&t, Node::Client)?;
    let remote = unmanaged_link(&t, fam)?;
    t.upstream_down(Uplink::A)?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(15))?;
    // The policy applies to the host's own new connections.
    let r = t.connect_to(
        Node::Client,
        &servers(fam, 1, 5, TCP_PORT),
        5,
        false,
        Duration::from_secs(2),
    )?;
    assert_rejected(&r);
    counter(&t, "b", &format!("oifname \"wanb\" {} daddr {remote}", ip(fam)))?;
    let flow = t.start_flow(Node::Inet, lan_client(fam), Duration::from_millis(50))?;
    std::thread::sleep(Duration::from_secs(2));
    let report = flow.stop()?;
    assert!(
        report.received > 0 && report.continuous(Duration::from_secs(1)),
        "{report:?}"
    );
    assert!(counter_value(&t, "b")? > 0, "replies balanced through B");
    t.upstream_up(Uplink::A)?;
    Ok(())
}

per_family!(as98_forwarding_blocked_by_another_firewall);

/// AS-98, FR-FW-7's case: Docker's iptables backend on a router sets the
/// forward policy to drop (the FORWARD chain of `ip filter` or `ip6
/// filter`, with Docker's DOCKER-USER chain): new connections from the LAN
/// reach PolyWAN and none leaves, so `forwarding_blocked` names the
/// downlink and the family within 60 s and a reading, with the chain and
/// Docker's remedies; it clears once connections leave again for 60 s. The
/// finding changes neither routing nor health.
fn as98_forwarding_blocked_by_another_firewall(fam: Family) -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(20))?;
    let table = match fam {
        Family::V4 => "ip filter",
        Family::V6 => "ip6 filter",
    };
    t.router().sh(&format!(
        "nft add table {table} && nft add chain {table} FORWARD '{{ type filter hook forward priority 0; policy drop; }}' && nft add chain {table} DOCKER-USER"
    ))?;
    let key = match fam {
        Family::V4 => "ipv4",
        Family::V6 => "ipv6",
    };
    let finding = |status: &serde_json::Value| {
        status["findings"]["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|x| {
                x["code"] == ::polywan::doc::Code::ForwardingBlocked.as_str()
                    && x["object"]["name"] == "lan"
                    && x["object"]["family"] == key
            })
            .cloned()
    };
    let dsts = servers(fam, 1, 2, TCP_PORT);
    let started = Instant::now();
    let mut status = f.status()?;
    while finding(&status).is_none() {
        anyhow::ensure!(
            started.elapsed() < Duration::from_secs(100),
            "no forwarding_blocked: {status}"
        );
        let r = t.connect_to(Node::Client, &dsts, 2, false, Duration::from_millis(500))?;
        assert!(
            r.iter().all(|c| c.outcome == Outcome::Timeout),
            "dropped by the FORWARD chain: {r:?}"
        );
        std::thread::sleep(Duration::from_secs(2));
        status = f.status()?;
    }
    assert!(started.elapsed() >= Duration::from_secs(60), "raised after 60 s only");
    ::polywan::doc::testing::expect_code(&status, ::polywan::doc::Code::ForwardingBlocked);
    let detail = finding(&status).unwrap()["detail"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let chain = match fam {
        Family::V4 => "The FORWARD chain of table filter drops by default",
        Family::V6 => "The FORWARD chain of table ip6 filter drops by default",
    };
    assert!(
        detail.starts_with("Check the forwarding rules for lan:")
            && detail.contains(chain)
            && detail.contains("DOCKER-USER"),
        "{detail}"
    );
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(1))?;
    // Forwarding allowed again: cleared after 60 s of leaving connections.
    t.router().sh(&format!("nft delete table {table}"))?;
    let fixed = Instant::now();
    while finding(&status).is_some() {
        anyhow::ensure!(fixed.elapsed() < Duration::from_secs(100), "not cleared: {status}");
        let r = t.connect_to(Node::Client, &dsts, 2, false, Duration::from_secs(2))?;
        assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "{r:?}");
        std::thread::sleep(Duration::from_secs(2));
        status = f.status()?;
    }
    assert!(fixed.elapsed() >= Duration::from_secs(60), "cleared after 60 s only");
    Ok(())
}

per_family!(as48_policy_marked_traffic_from_a_router_address_is_balanced);

/// AS-48: a forwarded connection whose source is A's address (a constructed
/// case: the LAN host uses it) matches a falling-through policy to A while
/// A is down: it is balanced through B, neither routed by A's source rule
/// nor rejected by the source guard (INV-4), and so is the same traffic
/// without the policy. IPv4 needs `accept_local = 1` on the downlink, or the
/// kernel drops the packet as a martian.
fn as48_policy_marked_traffic_from_a_router_address_is_balanced(fam: Family) -> Result<()> {
    let t = build();
    let a = t
        .uplink_address(Uplink::A, fam)?
        .ok_or_else(|| anyhow::anyhow!("A has no {fam} address"))?;
    let rules = policies(&[(
        "from-a",
        fam,
        "a",
        "balance",
        &format!("source = \"{a}\"\nprotocol = \"tcp\"\n"),
    )]);
    let f = t.start_polywan(&polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", &rules))?;
    f.wait_installed(&t)?;
    match fam {
        Family::V4 => {
            t.router().sysctl(&["net.ipv4.conf.lan.accept_local=1"])?;
            t.client().ip(&format!("addr add {a}/32 dev lo"))?;
        }
        Family::V6 => {
            t.client().ip(&format!("addr add {a}/128 dev lo nodad"))?;
        }
    }
    t.upstream_down(Uplink::A)?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(15))?;
    // TCP only: A's probes have A's address too.
    let ipk = ip(fam);
    for (name, iface) in [("a", "wana"), ("b", "wanb")] {
        counter(
            &t,
            name,
            &format!("oifname \"{iface}\" ct original {ipk} saddr {a} tcp dport {TCP_PORT}"),
        )?;
    }
    // The replies go to A's address, which is the router's: the connections
    // cannot complete, only their first packets matter.
    let binding = testbed::agent::Binding {
        source: Some(a),
        device: None,
    };
    let connect = || {
        t.connect_bound(
            Node::Client,
            &servers(fam, 1, 5, TCP_PORT),
            5,
            false,
            Duration::from_secs(1),
            &binding,
        )
    };
    connect()?;
    let (via_a, via_b) = (counter_value(&t, "a")?, counter_value(&t, "b")?);
    assert!(via_a == 0 && via_b > 0, "balanced through B: a={via_a} b={via_b}");
    // Without the policy the same packets carry no PolyWAN value: the
    // source rules match only router-originated lookups (`iif lo`), so they
    // are balanced too, whatever their mark (FR-ROUTE-3).
    f.write_config(&polywan::family(&ab(), fam))?;
    f.reload()?;
    f.wait_reloaded(&t, 1)?;
    connect()?;
    let (after_a, after_b) = (counter_value(&t, "a")?, counter_value(&t, "b")?);
    assert!(
        after_a == 0 && after_b > via_b,
        "unmarked, still balanced through B: a={after_a} b={after_b}"
    );
    t.upstream_up(Uplink::A)?;
    Ok(())
}

/// Fast health settings with the quality gates `gates` (TOML keys of
/// `[health.quality]`).
fn with_gates(gates: &str) -> HealthSpec {
    HealthSpec::fast().with(&format!("[health.quality]\n{gates}"))
}

/// The default `health.quality_window`, in rounds.
const QUALITY_WINDOW: u64 = 6;

/// Waits until A's and B's paths of `fam` forward steadily, before quality
/// gates are enabled: the first echoes after startup can be lost while
/// neighbours are resolved. Steady: a window of samples (a round has one
/// or more) without loss.
fn wait_steady(t: &Topology, f: &polywan::Polywan, fam: Family) -> Result<()> {
    for uplink in ["a", "b"] {
        f.wait_path_where(
            t,
            uplink,
            fam,
            "a window of samples without loss",
            Duration::from_secs(30),
            |p| {
                let s = &p["statistics"];
                s["samples"].as_u64().is_some_and(|n| n >= QUALITY_WINDOW) && s["loss"].as_f64() == Some(0.0)
            },
        )?;
    }
    Ok(())
}

per_family!(as06_deterministic_loss_violates_the_loss_gate);

/// AS-06: every third probe echo on A is lost, with `max_loss = 0.2`: A goes
/// down with reason `degraded` although its rounds pass reachability, and
/// comes back once the pattern stops, within `rise` rounds plus the
/// clearing of the window (FR-PROBE-5).
fn as06_deterministic_loss_violates_the_loss_gate(fam: Family) -> Result<()> {
    let t = build();
    // The gate is enabled once the topology forwards steadily (as AS-39).
    let f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    wait_steady(&t, &f, fam)?;
    let health = with_gates("max_loss = 0.2\n");
    f.write_config(&polywan::config(&ab(), &[fam], &health, "", ""))?;
    f.reload()?;
    f.wait_reloaded(&t, 1)?;
    // Events before the gate (a startup flap) are not the scenario's.
    let gated = f.latest_event()?;
    t.drop_probe_echoes(Uplink::A, 3)?;
    let change = |change: &str| format!("uplink a {fam}: {change}");
    f.wait_event(
        gated,
        "path_state_changed",
        &change("up -> down (quality_degraded)"),
        1,
        Duration::from_secs(20),
    )?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(2))?;
    let log = f.log();
    assert!(log.contains(&format!("uplink=1 family={fam} violations=loss")), "{log}");
    let events = f.events()?;
    assert!(
        !events
            .iter()
            .any(|(seq, k, l)| *seq > gated && k == "path_state_changed" && l.contains("(probe_failed)")),
        "reachability kept passing: {events:?}"
    );
    t.clear_provider_rules(Uplink::A)?;
    let cleared = Instant::now();
    f.wait_event(
        gated,
        "path_state_changed",
        &change("down -> up (probes_recovered)"),
        1,
        Duration::from_secs(15),
    )?;
    // rise (3) plus the window (6 rounds of 1 s), and a round of margin.
    let took = cleared.elapsed();
    assert!(took <= Duration::from_secs(10), "recovered after {took:?}");
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(2))?;
    Ok(())
}

per_family!(as39_quality_gates_with_unequal_target_rtts);

/// AS-39: probe targets with unequal RTTs (one 20 ms, one 150 ms away) and
/// no loss: with `max_loss = 0` no round loses a sample, since rounds run to
/// completion; the RTT gate is evaluated on the median (a 5 ms limit takes
/// A down, 100 ms brings it back at the next rounds). The IPv6 variant uses
/// the three default targets.
fn as39_quality_gates_with_unequal_target_rtts(fam: Family) -> Result<()> {
    let t = build();
    let targets = testbed::plan::probe_targets(fam);
    t.target_delays(
        Uplink::A,
        &[
            (targets[1], Duration::from_millis(20)),
            (targets[2], Duration::from_millis(150)),
        ],
    )?;
    let config = |max_rtt: &str| {
        let health = with_gates(&format!(
            "max_loss = 0.0\nmax_rtt = \"{max_rtt}\"\nmax_jitter = \"50ms\"\n"
        ));
        polywan::config(&ab(), &[fam], &health, "", "")
    };
    // Gates are enabled once the topology forwards steadily: the first
    // echoes after startup can be lost while neighbours are resolved. The
    // reload changes the sampling mode, so the window starts empty.
    let mut f = t.start_polywan(&polywan::family(&ab(), fam))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    wait_steady(&t, &f, fam)?;
    f.write_config(&config("100ms"))?;
    f.reload()?;
    f.wait_reloaded(&t, 1)?;
    // Full windows: rounds run to completion, a sample per target, more
    // than quality_min_samples samples and five RTTs and differences.
    let full = QUALITY_WINDOW * targets.len() as u64;
    for uplink in ["a", "b"] {
        f.wait_samples(&t, uplink, fam, full, Duration::from_secs(30))?;
    }
    let log = f.log();
    let gated = log.split("config_reloaded").nth(1).unwrap_or_default();
    assert!(
        !gated.contains("quality gate violated") && !gated.contains("reason=degraded"),
        "{log}"
    );
    f.write_config(&config("5ms"))?;
    // Events before this gate (a startup flap) are not the scenario's.
    let gated = f.latest_event()?;
    f.reload()?;
    f.wait_event(
        gated,
        "path_state_changed",
        &format!("uplink a {fam}: up -> down (quality_degraded)"),
        1,
        Duration::from_secs(10),
    )?;
    assert!(
        f.log().contains(&format!("uplink=1 family={fam} violations=rtt")),
        "{}",
        f.log()
    );
    f.write_config(&config("100ms"))?;
    f.reload()?;
    f.wait_event(
        gated,
        "path_state_changed",
        &format!("uplink a {fam}: down -> up (probes_recovered)"),
        1,
        Duration::from_secs(8),
    )?;
    f.wait_path_where(&t, "a", fam, "up and ready", Duration::from_secs(2), |p| {
        p["state"] == "up" && p["ready"] == true
    })?;
    t.clear_target_delays(Uplink::A)?;
    f.stop()?;
    Ok(())
}

/// IMPL-4 and FR-HEALTH-5: while the nftables lane applies a slow
/// transaction (a reload adding a policy, 5 s), and while the persistence
/// lane writes slowly (a reload adding C, 5 s per job), a carrier loss on B
/// still withdraws B within a second; both reloads complete afterwards.
#[test]
#[ignore = "needs root and network namespaces"]
fn impl4_slow_nft_and_persistence_do_not_delay_withdrawals() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    // Each slow branch leaves a marker once entered.
    let applying = f.dir.join("nft-applying");
    let (wrapper, slow) = nft_wrapper(&t, &f, &["-f"], &format!("touch {}; sleep 5", applying.display()))?;
    let writes = f.dir.join("slow-writes");
    let waiting = f.dir.join("slow-writes.waiting");
    f.set_env("POLYWAN_TEST_SLOW_WRITES", &writes.display().to_string());
    let firewall = format!("[firewall]\nnft_path = \"{}\"\n", wrapper.display());
    let policy = policies(&[("p", Family::V4, "a", "balance", "protocol = \"udp\"\n")]);
    let config = |uplinks: &[polywan::UplinkSpec], extra: &str| {
        polywan::config(
            uplinks,
            &[Family::V4],
            &HealthSpec::fast(),
            "",
            &format!("{firewall}{extra}"),
        )
    };
    f.write_config(&config(&ab(), ""))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    // FR-HEALTH-5 counts from the kernel's notification, which the kernel
    // can delay under the load of parallel scenarios (Linux 6.1).
    let withdrawn = |f: &polywan::Polywan, what: &str| -> Result<()> {
        let monitor = t.router().monitor_links()?;
        t.carrier_down(Uplink::B)?;
        wait_members(&t, Family::V4, &["wana"], Duration::from_secs(5))?;
        let withdrawn = Instant::now();
        // The monitor's line can reach its reader after the daemon acted on
        // the same notification; a later one counts as no delay.
        let notified = monitor
            .wait_first(&["wanb", "NO-CARRIER"], Duration::from_secs(2))
            .with_context(|| format!("{what}: the carrier notification for wanb"))?;
        let took = withdrawn.saturating_duration_since(notified);
        assert!(
            took <= Duration::from_secs(1),
            "{what}: B withdrawn {took:?} after the notification\n{}",
            f.log()
        );
        t.carrier_up(Uplink::B)?;
        Ok(())
    };

    // A slow nftables application.
    std::fs::write(&slow, "")?;
    f.write_config(&config(&ab(), &policy))?;
    f.reload()?;
    // Committed: `config_reloaded` follows the application, which waits.
    let committed = "the reloaded configuration is committed";
    f.wait_log(&t, committed, 1, Duration::from_secs(5))?;
    t.wait_for("the slow nftables application", Duration::from_secs(10), || {
        Ok(applying.exists())
    })?;
    withdrawn(&f, "slow nft")?;
    std::fs::remove_file(&slow)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(20))?;
    t.wait_for("the policy rule installed", Duration::from_secs(30), || {
        // `udp`, or 17 without /etc/protocols; the policy's rule writes
        // its selection value, the unclaimed UDP rule only labels.
        Ok(t.router().sh("nft list table inet polywan")?.lines().any(|l| {
            l.contains("iifname @downlinks ct direction original meta l4proto") && l.contains("meta mark set")
        }))
    })
    .with_context(|| {
        format!(
            "ruleset:\n{}\ndaemon log:\n{}",
            t.router().sh("nft list table inet polywan").unwrap_or_default(),
            f.log()
        )
    })?;

    // Slow persistence: the reload's binding waits behind slow writes.
    std::fs::write(&writes, "5000")?;
    f.write_config(&config(&abc(), &policy))?;
    f.reload()?;
    t.wait_for("a slow persistence job", Duration::from_secs(10), || {
        Ok(waiting.exists())
    })?;
    withdrawn(&f, "slow persistence")?;
    f.wait_log(&t, committed, 2, Duration::from_secs(30))?;
    std::fs::remove_file(&writes)?;
    wait_members(&t, Family::V4, &["ppp0", "wana", "wanb"], Duration::from_secs(30))?;
    f.stop()?;
    Ok(())
}

/// FR-API-1, FR-API-2, IMPL-6: the status and control sockets exist with
/// their modes (status 0666, control 0660 with its group), the lock is a
/// 0600 file; `status` reports the paths and active sets, `events` the
/// history with sequence numbers, and a carrier loss appears in both, also
/// in the CLI's human status and JSON events; the
/// status socket refuses the control endpoints (404) and other methods
/// (405), the control socket serves the status too; the sockets are removed
/// at shutdown.
#[test]
#[ignore = "needs root and network namespaces"]
fn api_status_and_events_through_the_sockets() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let t = build();
    let mut f = t.start_polywan(&polywan::ipv4(&ab()))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let mode = |p: &std::path::Path| std::fs::metadata(p).map(|m| (m.mode() & 0o7777, m.uid(), m.gid()));
    assert_eq!(mode(&f.status_socket())?, (0o666, 0, 0));
    assert_eq!(mode(&f.control_socket())?, (0o660, 0, 0));
    assert_eq!(mode(&f.lock)?.0, 0o600);
    let s = f.status()?;
    assert_eq!(s["status"]["state"], "ok", "{s}");
    assert_eq!(s["active_sets"]["ipv4"], serde_json::json!(["a", "b"]), "{s}");
    assert_eq!(
        s["daemon"]["generation"]["desired"], s["daemon"]["generation"]["applied"],
        "{s}"
    );
    let paths = s["paths"].as_array().cloned().unwrap_or_default();
    assert!(
        paths
            .iter()
            .all(|p| p["state"] == "up" && p["ready"] == true && p["source"].is_string()),
        "{s}"
    );
    // FR-EV-1: `daemon_started` comes with readiness, after the events of
    // the initial reconciliation, and once.
    let events = f.events()?;
    assert_eq!(
        events.iter().filter(|e| e.1 == "daemon_started").count(),
        1,
        "{events:?}"
    );
    assert!(
        events.windows(2).all(|w| w[1].0 == w[0].0 + 1),
        "consecutive sequence numbers: {events:?}"
    );
    let before = f.latest_event()?;
    t.carrier_down(Uplink::B)?;
    f.wait_event(
        before,
        "path_state_changed",
        // The reason is the first readiness loss observed (carrier,
        // address), which depends on the kernel.
        "uplink b ipv4: up -> down (",
        1,
        Duration::from_secs(5),
    )?;
    f.wait_event(
        before,
        "active_set_changed",
        "ipv4 active set: [a, b] -> [a]",
        1,
        Duration::from_secs(5),
    )?;
    // A probe lost under load can report the path down before the
    // carrier loss is observed: wait for the readiness loss too.
    f.wait_path_where(&t, "b", Family::V4, "down and not ready", Duration::from_secs(5), |p| {
        p["state"] == "down" && p["ready"] == false
    })?;
    // The human status shows readiness and active-set membership, `events
    // --json` the API's event objects, one per line (§9).
    let socket = f.status_socket().display().to_string();
    let text = polywan::output_text(&succeeded(f.cli(&["status", "--socket", &socket])?)?);
    assert!(
        text.contains(", ready, active") && text.contains(", not ready (carrier lost), not active"),
        "{text}"
    );
    let out = succeeded(f.cli(&["events", "--json", "--socket", &socket])?)?;
    let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert!(
        lines
            .iter()
            .any(|e| e["type"] == "active_set_changed" && e["seq"].is_u64()),
        "{lines:?}"
    );
    t.carrier_up(Uplink::B)?;
    // Allowlists (IMPL-11).
    let code = |socket: &std::path::Path, method: &str, path: &str| t.http(socket, method, path).map(|r| r.0);
    assert_eq!(code(&f.status_socket(), "POST", "/v1/reload")?, 404);
    assert_eq!(code(&f.status_socket(), "POST", "/v1/uplinks/a/drain")?, 404);
    assert_eq!(code(&f.status_socket(), "DELETE", "/v1/status")?, 405);
    assert_eq!(code(&f.status_socket(), "GET", "/v1/nothing")?, 404);
    assert_eq!(code(&f.status_socket(), "GET", "/v1/events?verbose=1")?, 400);
    assert_eq!(code(&f.control_socket(), "GET", "/v1/status")?, 200);
    assert_eq!(code(&f.control_socket(), "GET", "/v1/reload")?, 405);
    f.stop()?;
    assert!(
        !f.status_socket().exists() && !f.control_socket().exists(),
        "sockets removed at shutdown"
    );
    Ok(())
}

/// FR-API-1: a foreign object at a socket path refuses startup (§9: exit
/// 78) and is left alone; after a crash the record of published sockets
/// identifies the stale sockets, which a restart replaces; a reload changes
/// the status socket's access (group, mode 0660) by a replacement socket,
/// in effect when it commits, disables it (removed), and is refused when it
/// would swap the roles of the existing paths, when a socket's directory
/// does not let its clients search it, and when the second of two
/// replacements fails (the first one is put back, the old access kept);
/// a crash between the two publications leaves identified sockets.
#[test]
#[ignore = "needs root and network namespaces"]
fn api_socket_lifecycle() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let (status, control) = (f.status_socket(), f.control_socket());
    std::fs::write(&status, "not a socket")?;
    let out = f.run_refused(&[])?;
    let text = polywan::output_text(&out);
    assert_eq!(out.status.code(), Some(78), "{text}");
    assert!(
        text.contains(::polywan::doc::Code::ListenerFailed.as_str())
            && text.contains("PolyWAN cannot identify as its own"),
        "{text}"
    );
    ::polywan::doc::testing::expect_code_in_log(&text, ::polywan::doc::Code::ListenerFailed);
    assert_eq!(std::fs::read_to_string(&status)?, "not a socket", "left alone");
    std::fs::remove_file(&status)?;
    let faults = f.dir.join("faults");
    f.set_env("POLYWAN_TEST_FAULTS", &faults.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    // A crash leaves the sockets; the record identifies them.
    f.kill()?;
    assert!(status.exists() && control.exists());
    f.start(&t)?;
    f.wait_installed(&t)?;
    assert_eq!(f.status()?["status"]["state"], "ok");
    let api = |extra: &str| {
        let mut c = polywan::ipv4(&ab());
        c += &format!("\n[api]\nsocket = \"{}\"\ngroup = \"root\"\n{extra}", control.display());
        c
    };
    // Restricted access: group and mode change, by a replacement socket
    // in effect when the reload commits.
    let ino = std::fs::metadata(&status)?.ino();
    let restricted = api(&format!(
        "status_socket = \"{}\"\nstatus_group = \"daemon\"\n",
        status.display()
    ));
    f.write_config(&restricted)?;
    f.reload()?;
    f.wait_reloaded(&t, 1)?;
    let daemon_gid = t
        .router()
        .sh("getent group daemon | cut -d: -f3")?
        .trim()
        .parse::<u32>()?;
    let m = std::fs::metadata(&status)?;
    assert_eq!((m.mode() & 0o7777, m.gid()), (0o660, daemon_gid));
    assert_ne!(m.ino(), ino, "a replacement socket");
    // A directory its clients cannot search is refused (FR-API-1): the
    // status socket is for every local process.
    let closed = f.dir.join("closed");
    std::fs::create_dir_all(&closed)?;
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o750))?;
    f.write_config(&api(&format!(
        "status_socket = \"{}\"\n",
        closed.join("status.sock").display()
    )))?;
    f.reload()?;
    f.wait_log(&t, "reload_failed", 1, Duration::from_secs(10))?;
    assert!(
        f.log().contains(::polywan::doc::Code::ListenerFailed.as_str()) && f.log().contains("cannot reach the socket"),
        "{}",
        f.log()
    );
    ::polywan::doc::testing::expect_code_in_log(&f.log(), ::polywan::doc::Code::ListenerFailed);
    assert!(!closed.join("status.sock").exists());
    // Two replacements, the second failing: the first goes back, its old
    // access kept, and its listener still serves.
    let before = std::fs::metadata(&control)?;
    std::fs::write(&faults, format!("match:api: publish {}", status.display()))?;
    let mut both = polywan::ipv4(&ab());
    both += &format!(
        "\n[api]\nsocket = \"{}\"\ngroup = \"daemon\"\nstatus_socket = \"{}\"\n",
        control.display(),
        status.display()
    );
    f.write_config(&both)?;
    f.reload()?;
    f.wait_log(&t, "reload_failed", 2, Duration::from_secs(10))?;
    std::fs::remove_file(&faults)?;
    let after = std::fs::metadata(&control)?;
    assert_eq!(
        (after.ino(), after.gid(), after.mode() & 0o7777),
        (before.ino(), before.gid(), before.mode() & 0o7777),
        "the control socket put back"
    );
    let m = std::fs::metadata(&status)?;
    assert_eq!(
        (m.mode() & 0o7777, m.gid()),
        (0o660, daemon_gid),
        "the status socket kept"
    );
    assert_eq!(t.http(&control, "GET", "/v1/status")?.0, 200);
    let leftovers = |dir: &std::path::Path| -> Result<Vec<String>> {
        Ok(std::fs::read_dir(dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".polywan-"))
            .collect())
    };
    assert_eq!(leftovers(&f.dir)?, Vec::<String>::new());
    // A crash between the two publications: the record lists the staged
    // sockets before they are published, so that the restart identifies
    // both paths, and the crashed process's directories are removed.
    std::fs::write(&faults, format!("crash:api: publish {}", status.display()))?;
    f.reload()?;
    // The crash comes at the reload's commit, before its application. Kept
    // at 10 s (once not met on cur in 19j's quick gate, cause not found):
    // a failure prints the log's last lines, every run the time taken.
    let exited = f.wait_exit(&t, Duration::from_secs(10))?;
    eprintln!("MEASURE crash at the reload's commit, exit after {exited:?}");
    std::fs::remove_file(&faults)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let m = std::fs::metadata(&control)?;
    assert_eq!((m.gid(), m.mode() & 0o7777), (daemon_gid, 0o660), "the new access");
    assert_eq!(leftovers(&f.dir)?, Vec::<String>::new());
    f.write_config(&restricted)?;
    // Swapping the roles of the existing paths is refused.
    let mut swapped = polywan::ipv4(&ab());
    swapped += &format!(
        "\n[api]\nsocket = \"{}\"\nstatus_socket = \"{}\"\ngroup = \"root\"\n",
        status.display(),
        control.display()
    );
    f.write_config(&swapped)?;
    f.reload()?;
    f.wait_log(&t, "reload_failed", 1, Duration::from_secs(10))?;
    assert!(f.log().contains("cannot change from the"), "{}", f.log());
    // Disabled: removed.
    f.write_config(&api("status_socket = \"\"\n"))?;
    f.reload()?;
    f.wait_reloaded(&t, 1)?;
    t.wait_for("the status socket removed", Duration::from_secs(5), || {
        Ok(!status.exists())
    })?;
    assert!(control.exists());
    // A symbolic link at a socket path is refused at startup.
    f.stop()?;
    std::os::unix::fs::symlink("/dev/null", &status)?;
    f.write_config(&polywan::ipv4(&ab()))?;
    let out = f.run_refused(&[])?;
    assert_eq!(out.status.code(), Some(78), "{}", polywan::output_text(&out));
    std::fs::remove_file(&status)?;
    Ok(())
}

per_family!(as16_drain_and_undrain);

/// AS-16 with the drain variants of AS-29 and AS-42: draining A takes it
/// out of new connections, balance-policy ones included, while its existing
/// flows continue, connections bound to its address still use it, and its
/// probes still leave through A (lost in its provider, they take its path
/// down, then back up while it stays drained); the last candidate needs
/// `force`, after which new connections are rejected; the drain survives a
/// restart (INV-2, INV-5, INV-6, FR-SEL-3, FR-SEL-4).
fn as16_drain_and_undrain(fam: Family) -> Result<()> {
    let t = build();
    let rules = policies(&[(
        "https-on-a",
        fam,
        "a",
        "balance",
        &format!("protocol = \"tcp\"\ndestination_port = {TCP_PORT_HTTPS}\n"),
    )]) + "[[strategy]]\nname = \"a-only\"\ntiers = [[\"a\"]]\nlast_resort = \"block\"\n\
           [[policy]]\nname = \"sctp-on-a\"\nprotocol = \"sctp\"\nstrategy = \"a-only\"\n";
    let mut f = t.start_polywan(&polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", &rules))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let flows = start_flows(&t, fam, 30, 20)?;
    std::thread::sleep(Duration::from_millis(500));
    // FR-SEL-4: draining a strategy's last candidate needs no force, and
    // the answer names the strategy and its last resort.
    let out = f.drain("a", true, false)?;
    let text = polywan::output_text(&out);
    assert!(
        text.contains(&format!(
            "strategy a-only has no {fam} candidate left (last_resort = \"block\")"
        )),
        "{text}"
    );
    succeeded(out)?;
    assert_eq!(
        balancing_members(&t, fam)?,
        ["wanb"],
        "applied when the command returns"
    );
    f.wait_event(0, "uplink_drained", "uplink a drained", 1, Duration::from_secs(5))?;
    for port in [TCP_PORT, TCP_PORT_HTTPS] {
        let r = t.connect_to(
            Node::Client,
            &servers(fam, 1, 20, port),
            20,
            false,
            Duration::from_secs(2),
        )?;
        assert_eq!(tally(&r).get(&Some(Uplink::B)), Some(&20), "{port}: {:?}", tally(&r));
    }
    // AS-42: bound to A's address, a router connection still uses A.
    let a = t.uplink_address(Uplink::A, fam)?.context("A's address")?;
    let binding = testbed::agent::Binding {
        source: Some(a),
        device: None,
    };
    let r = t.connect_bound(
        Node::Router,
        &servers(fam, 1, 5, TCP_PORT),
        5,
        false,
        Duration::from_secs(2),
        &binding,
    )?;
    assert_eq!(tally(&r).get(&Some(Uplink::A)), Some(&5), "{:?}", tally(&r));
    // AS-09: an inbound connection on A (port forwarding to the LAN host)
    // is answered through A (INV-5).
    let _server = serve_in(&t, Node::Client)?;
    t.router().nft(&format!(
        "table {ipk} admin {{\n  chain pre {{\n    type nat hook prerouting priority -100; policy accept;\n    iifname \"wana\" {ipk} daddr {a} tcp dport {TCP_PORT} dnat to {}\n  }}\n}}\n",
        lan_client(fam),
        ipk = ip(fam),
    ))?;
    let r = t.connect_to(
        Node::Inet,
        &[endpoint(&a.to_string(), TCP_PORT)],
        3,
        false,
        Duration::from_secs(2),
    )?;
    assert!(
        r.iter().all(|c| c.outcome == Outcome::Ok),
        "inbound on drained A: {r:?}"
    );
    flows_on_continuous(flows, &[Uplink::A, Uplink::B])?;
    // AS-29: A's probes keep running through A while it is drained: lost in
    // A's provider, they take its path down, and back up once they pass.
    t.drop_probe_echoes(Uplink::A, 1)?;
    f.wait_path_where(&t, "a", fam, "down", Duration::from_secs(10), |p| p["state"] == "down")?;
    t.clear_provider_rules(Uplink::A)?;
    wait_a_eligible(&t, &f, fam)?;
    let s = f.status()?;
    assert_eq!(s["uplinks"][0]["drained"], true, "{s}");
    assert_eq!(balancing_members(&t, fam)?, ["wanb"], "still drained");
    // FR-SEL-4: the last candidate.
    let out = f.drain("b", true, false)?;
    assert!(
        !out.status.success() && polywan::output_text(&out).contains("last"),
        "{}",
        polywan::output_text(&out)
    );
    assert_eq!(balancing_members(&t, fam)?, ["wanb"]);
    succeeded(f.drain("b", true, true)?)?;
    assert!(balancing_members(&t, fam)?.is_empty());
    assert_rejected(&t.connect_to(
        Node::Client,
        &servers(fam, 1, 5, TCP_PORT),
        5,
        false,
        Duration::from_secs(2),
    )?);
    succeeded(f.drain("b", false, false)?)?;
    assert_eq!(balancing_members(&t, fam)?, ["wanb"]);
    // The drain survives a restart.
    f.stop()?;
    f.start(&t)?;
    wait_a_eligible(&t, &f, fam)?;
    assert_eq!(balancing_members(&t, fam)?, ["wanb"], "still drained after the restart");
    assert_eq!(f.status()?["uplinks"][0]["drained"], true);
    succeeded(f.drain("a", false, false)?)?;
    assert_eq!(balancing_members(&t, fam)?, ["wana", "wanb"]);
    f.stop()?;
    Ok(())
}

/// Waits until the desired state is applied with A's path of `fam` up and
/// ready: A is then out of the balancing members only if it is drained.
fn wait_a_eligible(t: &Topology, f: &polywan::Polywan, fam: Family) -> Result<()> {
    f.wait_path_where(t, "a", fam, "up and ready", Duration::from_secs(20), |p| {
        p["state"] == "up" && p["ready"] == true
    })?;
    f.wait_settled(t)
}

/// A selection's outcome in `fam` in a status document (`Null` if absent).
fn selected<'a>(status: &'a serde_json::Value, key: &str, fam: Family) -> &'a serde_json::Value {
    static NONE: serde_json::Value = serde_json::Value::Null;
    status["selections"]
        .as_array()
        .and_then(|s| s.iter().find(|s| s["key"] == key))
        .map_or(&NONE, |s| &s["families"][fam.to_string()])
}

per_family!(as60_strategies_select_by_tier);

/// AS-60 (strategies), the cases that need no further harness: two
/// strategies ranking A and B in opposite orders; a first tier of two
/// balanced while the other strategy fails over; a line without `priority`
/// (C) used only by its strategy; with the members failed, `"block"` (rejected,
/// nothing leaves on any line), `"default"` (balanced over the active set)
/// and `"ready"` (the first tier's ready member); a connection opened
/// before the failure stays on A; the status shows each selection's tier,
/// members and reason (FR-SEL-1, FR-SEL-5, FR-CFG-14, INV-2, FR-API-6).
/// The tier move within FR-HEALTH-5's bound. A member without IPv6 in the
/// first tier is `as60b_an_ipv4_only_member_leaves_ipv6_to_the_next_tier`;
/// the failed IPv6 update of a strategy table is
/// `as36_strategy_table_updates_under_new_connections`.
fn as60_strategies_select_by_tier(fam: Family) -> Result<()> {
    let t = build();
    // Each policy has its own block of 32 test servers: block k holds
    // servers 32k to 32k + 31.
    let block = |k: u8| {
        let len = if fam == Family::V4 { 27 } else { 123 };
        format!("{}/{len}", testbed::plan::server(fam, 32 * k))
    };
    let strategies = [
        ("a-first", r#"[["a"], ["b"]]"#, "default", 1),
        ("b-first", r#"[["b"], ["a"]]"#, "default", 2),
        ("both", r#"[["a", "b"]]"#, "default", 3),
        ("c-only", r#"[["c"]]"#, "default", 4),
        ("block-a", r#"[["a"]]"#, "block", 5),
        ("default-a", r#"[["a"]]"#, "default", 6),
        ("ready-ab", r#"[["a"], ["b"]]"#, "ready", 7),
    ];
    let rules: String = strategies
        .iter()
        .map(|(name, tiers, last_resort, k)| {
            format!(
                "[[strategy]]\nname = \"{name}\"\ntiers = {tiers}\nlast_resort = \"{last_resort}\"\n\
                 [[policy]]\nname = \"to-{name}\"\ndestination = \"{}\"\nprotocol = \"tcp\"\n\
                 destination_port = {TCP_PORT}\nstrategy = \"{name}\"\n",
                block(*k)
            )
        })
        .collect();
    // C has no priority: only its strategy uses it.
    let ups = [
        polywan::UplinkSpec::new(Uplink::A),
        polywan::UplinkSpec::new(Uplink::B),
        polywan::UplinkSpec::new(Uplink::C).priority(None),
    ];
    let config = polywan::config(&ups, stack_families(fam), &HealthSpec::fast(), "", &rules);
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let on = |k: u8, first: u8, n: u8| {
        t.connect_to(
            Node::Client,
            &servers(fam, 32 * k + first, n, TCP_PORT),
            usize::from(n),
            false,
            Duration::from_secs(2),
        )
    };
    let share = |r: &[testbed::traffic::ConnResult], u: Uplink| tally(r).get(&Some(u)).copied().unwrap_or(0);
    // Waits for a selection's tier (from 1), members and reason.
    let wait_selected = |key: &str, tier: u64, members: &[&str], reason: &str| {
        t.wait_for(
            &format!("{key} {fam}: tier {tier} {members:?} {reason}"),
            Duration::from_secs(15),
            || {
                Ok(f.status().is_ok_and(|s| {
                    let sel = selected(&s, key, fam);
                    let mut m: Vec<&str> = sel["members"]
                        .as_array()
                        .map(|m| m.iter().filter_map(|m| m.as_str()).collect())
                        .unwrap_or_default();
                    m.sort_unstable();
                    sel["tier"] == tier && m == members && sel["reason"] == reason
                }))
            },
        )
    };
    let empty = |key: &str, when_empty: &str| -> Result<()> {
        let s = f.status()?;
        let sel = selected(&s, key, fam);
        assert!(
            sel["reason"] == "empty"
                && sel["tier"].is_null()
                && sel["members"].as_array().is_some_and(|m| m.is_empty())
                && sel["when_empty"]
                    .as_array()
                    .is_some_and(|w| w.iter().any(|w| w == when_empty)),
            "{key}: {sel}"
        );
        Ok(())
    };
    // (1) Everything healthy: each strategy's first tier.
    wait_selected("a-first", 1, &["a"], "healthy")?;
    wait_selected("b-first", 1, &["b"], "healthy")?;
    wait_selected("both", 1, &["a", "b"], "healthy")?;
    wait_selected("c-only", 1, &["c"], "healthy")?;
    assert_eq!(share(&on(1, 1, 20)?, Uplink::A), 20);
    assert_eq!(share(&on(2, 1, 20)?, Uplink::B), 20);
    assert_eq!(share(&on(5, 1, 5)?, Uplink::A), 5, "block-a while A is healthy");
    assert_eq!(share(&on(6, 1, 5)?, Uplink::A), 5, "default-a while A is healthy");
    // (3) A first tier of two is balanced.
    let r = on(3, 1, 30)?;
    assert!(
        share(&r, Uplink::A) > 0 && share(&r, Uplink::B) > 0 && share(&r, Uplink::A) + share(&r, Uplink::B) == 30,
        "{:?}",
        tally(&r)
    );
    // (4) C carries its strategy's traffic and nothing else.
    assert_eq!(share(&on(4, 1, 20)?, Uplink::C), 20);
    let r = t.connect_to(
        Node::Client,
        &servers(fam, 1, 20, TCP_PORT),
        20,
        false,
        Duration::from_secs(2),
    )?;
    assert!(
        share(&r, Uplink::A) > 0 && share(&r, Uplink::B) > 0 && share(&r, Uplink::A) + share(&r, Uplink::B) == 20,
        "unmatched traffic never uses C: {:?}",
        tally(&r)
    );
    // (2) A fails: a-first moves to B, b-first stays, and flows opened
    // before (servers 56 to 61 of block 1) stay on A, never on B.
    let flows = start_flows(&t, fam, 56, 6)?;
    std::thread::sleep(Duration::from_millis(500));
    let ipk = ip(fam);
    let flow_servers: Vec<String> = (56..62).map(|n| testbed::plan::server(fam, n).to_string()).collect();
    counter(
        &t,
        "flows_b",
        &format!(
            "oifname \"wanb\" {ipk} daddr {{ {} }} tcp dport {TCP_PORT}",
            flow_servers.join(", ")
        ),
    )?;
    let lines = format!(
        "\"{}\", \"{}\", \"{}\"",
        Uplink::A.l3_iface(),
        Uplink::B.l3_iface(),
        Uplink::C.l3_iface()
    );
    counter(
        &t,
        "block_any",
        &format!("oifname {{ {lines} }} {ipk} daddr {} tcp dport {TCP_PORT}", block(5)),
    )?;
    let start = Instant::now();
    t.upstream_down(Uplink::A)?;
    // FR-HEALTH-5 with these settings (interval 1 s, timeout 300 ms, 2
    // attempts, fall 2, so F = 1 s; ε = 100 ms): A down within 1 + 1.1 +
    // 0.6 = 2.7 s, a-first's table (T + 65) moved within 1 s more; the
    // polling adds up to 100 ms.
    t.wait_for("a-first's table moved to B", Duration::from_secs(15), || {
        Ok(table_members(&t, fam, 1065)? == ["wanb"])
    })?;
    let took = start.elapsed();
    assert!(took <= Duration::from_millis(3_800), "a-first moved after {took:?}");
    wait_selected("a-first", 2, &["b"], "healthy")?;
    wait_selected("b-first", 1, &["b"], "healthy")?;
    wait_selected("both", 1, &["b"], "healthy")?;
    wait_members(&t, fam, &["wanb"], Duration::from_secs(15))?;
    assert_eq!(share(&on(1, 1, 20)?, Uplink::B), 20, "a-first moved to B");
    assert_eq!(share(&on(2, 1, 20)?, Uplink::B), 20, "b-first unchanged");
    assert_eq!(share(&on(3, 1, 20)?, Uplink::B), 20, "both: only B left");
    assert_eq!(share(&on(4, 1, 20)?, Uplink::C), 20, "c-only unaffected");
    assert_eq!(counter_value(&t, "flows_b")?, 0, "pinned flows never move to B");
    // (5) The last resorts with A, the only member, failed.
    empty("block-a", "block")?;
    empty("default-a", "default")?;
    wait_selected("ready-ab", 2, &["b"], "healthy")?;
    assert_rejected(&on(5, 1, 5)?);
    assert_eq!(counter_value(&t, "block_any")?, 0, "block: no packet leaves");
    assert_eq!(share(&on(6, 1, 20)?, Uplink::B), 20, "default: the active set");
    assert_eq!(share(&on(7, 1, 5)?, Uplink::B), 5, "ready never skips a healthy tier");
    // Now B fails too: ready uses the first tier's ready candidate (A).
    counter(
        &t,
        "ready_a",
        &format!("oifname \"wana\" {ipk} daddr {} tcp dport {TCP_PORT}", block(7)),
    )?;
    counter(
        &t,
        "ready_b",
        &format!("oifname \"wanb\" {ipk} daddr {} tcp dport {TCP_PORT}", block(7)),
    )?;
    t.upstream_down(Uplink::B)?;
    // No healthy candidate: with `all_down_policy = "ready"` the active set
    // is the best priority group, healthy or not.
    wait_selected("ready-ab", 1, &["a"], "last_resort_ready")?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(15))?;
    empty("block-a", "block")?;
    empty("default-a", "default")?;
    on(7, 1, 5)?;
    assert!(
        counter_value(&t, "ready_a")? > 0,
        "ready: through the first tier's member"
    );
    assert_eq!(counter_value(&t, "ready_b")?, 0, "ready: not on the second tier");
    assert_rejected(&on(5, 1, 5)?);
    assert_eq!(counter_value(&t, "block_any")?, 0, "block: no packet leaves");
    // The flows opened before the failures never left A.
    for r in flows.into_iter().map(|f| f.stop()).collect::<Result<Vec<_>>>()? {
        assert!(r.uplink() == Some(Uplink::A), "opened before the failure: {r:?}");
    }
    assert_eq!(counter_value(&t, "flows_b")?, 0, "pinned flows never move to B");
    Ok(())
}

/// AS-46: a crash between the persistence of a drain and its routes, and
/// between the routes and the answer: after the restart the persisted
/// intent is in force. A crash before the persistence leaves A undrained,
/// and the command was never acknowledged.
#[test]
#[ignore = "needs root and network namespaces"]
fn as46_drain_survives_a_crash_at_each_step() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let faults = f.dir.join("faults");
    f.set_env("POLYWAN_TEST_FAULTS", &faults.display().to_string());
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    for (crash, drained) in [
        ("persist drain", false),
        ("replace ipv4 route of table 1000", true),
        ("respond drain", true),
    ] {
        std::fs::write(&faults, format!("crash:{crash}"))?;
        let out = f.drain("a", true, false)?;
        assert!(!out.status.success(), "{crash}: never acknowledged");
        f.wait_exit(&t, Duration::from_secs(10))?;
        std::fs::remove_file(&faults)?;
        f.start(&t)?;
        wait_a_eligible(&t, &f, Family::V4)?;
        let expected: &[&str] = if drained { &["wanb"] } else { &["wana", "wanb"] };
        wait_members(&t, Family::V4, expected, Duration::from_secs(10))?;
        assert_eq!(f.status()?["uplinks"][0]["drained"], drained, "{crash}");
        if drained {
            succeeded(f.drain("a", false, false)?)?;
            wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
        }
    }
    f.stop()?;
    Ok(())
}

/// FR-API-3: a reload through the control socket answers once the
/// generation that includes it is applied, also when the first pass after
/// the commit cannot plan yet: a reload that adds IPv6 waits for the new
/// family's global settings, which the persistence lane writes slowly here.
#[test]
#[ignore = "needs root and network namespaces"]
fn api_reload_answers_once_its_generation_is_applied() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let writes = f.dir.join("slow-writes");
    f.set_env("POLYWAN_TEST_SLOW_WRITES", &writes.display().to_string());
    f.start(&t)?;
    f.wait_settled(&t)?;
    let before = f.status()?["daemon"]["generation"]["applied"].as_u64().unwrap_or(0);
    // Each persistence job of the reload (the sysctls of each line and the
    // global ones at least) takes 300 ms: an answer before the application
    // shows. Not more: under the gate's load the application's nft runs
    // take seconds, and 1 s per job left the reload past its command wait
    // (FR-API-3; measured on min, 2026-11-08: jobs 1 s apart by this
    // injection, then an offload retirement's nft runs of 1.7 s and 0.6 s).
    std::fs::write(&writes, "300")?;
    f.reload_with(&polywan::dual(&ab()))?;
    let applied = f.status()?["daemon"]["generation"]["applied"].as_u64().unwrap_or(0);
    let forwarding = t.router().output("sysctl", ["-n", "net.ipv6.conf.all.forwarding"])?;
    std::fs::remove_file(&writes)?;
    assert!(
        applied > before,
        "answered before its generation: {before} -> {applied}"
    );
    assert_eq!(String::from_utf8_lossy(&forwarding.stdout).trim(), "1");
    f.stop()?;
    Ok(())
}

/// FR-SEL-3: a SIGHUP reload while a drain's intent is being written does
/// not undo the drain once both complete: the reload waits for the write
/// (the persistence lane writes slowly here).
#[test]
#[ignore = "needs root and network namespaces"]
fn a_reload_signal_keeps_a_drain_being_written() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let writes = f.dir.join("slow-writes");
    let waiting = f.dir.join("slow-writes.waiting");
    f.set_env("POLYWAN_TEST_SLOW_WRITES", &writes.display().to_string());
    f.start(&t)?;
    f.wait_settled(&t)?;
    let _ = std::fs::remove_file(&waiting);
    std::fs::write(&writes, "1500")?;
    let drained = std::thread::scope(|s| -> Result<std::process::Output> {
        let drain = s.spawn(|| f.drain("a", true, false));
        t.wait_for("the drain's write", Duration::from_secs(10), || Ok(waiting.exists()))?;
        f.reload()?;
        // The drain's write in flight keeps its 1.5 s (read at its start);
        // the jobs after it, the reload's, run at full speed, so that the
        // drain's answer is not pushed past its command wait (seen under
        // the gate's load, 2026-11-08).
        std::fs::remove_file(&writes)?;
        drain.join().expect("the drain")
    })?;
    succeeded(drained)?;
    f.wait_reloaded(&t, 1)?;
    f.wait_settled(&t)?;
    let status = f.status()?;
    let a = status["uplinks"]
        .as_array()
        .and_then(|u| u.iter().find(|u| u["name"] == "a"))
        .context("uplink a")?;
    assert_eq!(a["drained"], true, "{status}");
    wait_members(&t, Family::V4, &["wanb"], Duration::from_secs(5))?;
    f.stop()?;
    Ok(())
}

/// The testbed's `reload_with` follows a `busy` answer (FR-API) to the
/// reload's own `config_reloaded`: a 9 s table application (an `nft`
/// wrapper, its first `-f` only) outlasts the daemon's 8 s command wait,
/// as the gate's load on min did (AS-67, AS-88 in a gate run of 2026-11-23).
#[test]
#[ignore = "needs root and network namespaces"]
fn testbed_reload_with_follows_a_busy_answer() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let armed = f.dir.join("nft-armed");
    let (wrapper, flag) = nft_wrapper(&t, &f, &["-f"], &format!("rm -f {}; sleep 9", armed.display()))?;
    let health = HealthSpec::fast();
    let more = format!("[firewall]\nnft_path = \"{}\"\n", wrapper.display());
    f.write_config(&polywan::config(&ab(), &[Family::V4], &health, "", &more))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let applied = |s: &serde_json::Value| s["daemon"]["generation"]["applied"].as_u64().unwrap_or(0);
    let before = applied(&f.status()?);
    std::fs::write(&flag, "")?;
    let began = Instant::now();
    f.reload_with(&polywan::config(&abc(), &[Family::V4], &health, "", &more))?;
    let took = began.elapsed();
    assert!(!flag.exists(), "the slow transaction ran");
    assert!(
        took >= Duration::from_secs(9),
        "returned after {took:?}, before the application"
    );
    // Another generation may follow C's addition: the reload's
    // own application advanced the applied one, and C is configured.
    let s = f.status()?;
    assert!(applied(&s) > before, "{s}");
    assert!(
        s["uplinks"].as_array().into_iter().flatten().any(|u| u["name"] == "c"),
        "{s}"
    );
    Ok(())
}

/// FR-API-3, FR-MARK-4, FR-CFG-3: `reload` through the control socket
/// reports success with the applied generation, or the validation errors
/// (only to the client and the log: the public `reload_failed` event has a
/// fixed message); `forget KIND NAME` through the control socket for
/// each kind's refusals, a released selection and a released uplink.
#[test]
#[ignore = "needs root and network namespaces"]
fn api_reload_and_forget() -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::ipv4(&ab()))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let before = f.status()?["daemon"]["generation"]["applied"].as_u64().unwrap_or(0);
    // The CLI's own answer (its text): the raw command.
    f.write_config(&polywan::ipv4(&[
        polywan::UplinkSpec::new(Uplink::A).weight(3),
        polywan::UplinkSpec::new(Uplink::B),
    ]))?;
    let out = succeeded(f.reload_cli()?)?;
    let text = polywan::output_text(&out);
    assert!(text.contains("configuration reloaded"), "{text}");
    assert!(f.status()?["daemon"]["generation"]["applied"].as_u64().unwrap_or(0) > before);
    // Validation errors go to the client, not to the public event.
    f.write_config(&format!("bogus_key = 1\n{}", polywan::ipv4(&ab())))?;
    let out = f.reload_cli()?;
    let text = polywan::output_text(&out);
    assert!(!out.status.success() && text.contains("bogus_key"), "{text}");
    f.wait_event(0, "reload_failed", "was not reloaded", 1, Duration::from_secs(5))?;
    assert!(
        !f.events()?.iter().any(|(_, _, l)| l.contains("bogus_key")),
        "no configuration excerpt in events"
    );
    // forget KIND NAME through the control socket (FR-API-3, FR-MARK-4):
    // refused while in use, `not_found` for an unknown key, a selection
    // released once no policy names it, an uplink's clear pending.
    let socket = f.control_socket().display().to_string();
    let forget = |kind: &str, name: &str| f.cli_config(&["forget", kind, name, "--json", "--socket", &socket]);
    let policy = "[[policy]]\nname = \"p\"\ndestination = \"198.18.0.0/15\"\nuplink = \"a\"\n";
    f.reload_with(&format!("{}{policy}", polywan::ipv4(&ab())))?;
    for (kind, name, code) in [
        ("uplink", "a", "in_use"),
        ("selection", "uplink:a", "in_use"),
        ("overlay", "wg0", "not_found"),
        ("group", "unit:x.service", "not_found"),
    ] {
        let out = forget(kind, name)?;
        let text = polywan::output_text(&out);
        assert!(!out.status.success() && text.contains(code), "{kind} {name}: {text}");
    }
    f.reload_with(&polywan::ipv4(&ab()[1..]))?;
    let out = succeeded(forget("selection", "uplink:a")?)?;
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        (
            answer["result"].as_str(),
            answer["kind"].as_str(),
            answer["number"].as_u64()
        ),
        (Some("released"), Some("selection"), Some(1))
    );
    let out = succeeded(forget("uplink", "a")?)?;
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        (answer["result"].as_str(), answer["number"].as_u64()),
        (Some("released"), Some(1)),
        "{answer}"
    );
    // A renamed uplink is a new key: it takes the lowest free id, a's.
    let reuse = polywan::ipv4(&ab()).replace("name = \"a\"", "name = \"fiber\"");
    f.reload_with(&reuse)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(15))?;
    let fiber = f.status()?["uplinks"]
        .as_array()
        .and_then(|u| u.iter().find(|u| u["name"] == "fiber").map(|u| u["id"].as_u64()))
        .flatten();
    assert_eq!(fiber, Some(1), "a's id was released, 2 (b) is taken");
    Ok(())
}

/// AS-25, hooks (FR-HOOK-1 to FR-HOOK-4): a recording hook gets the event
/// as JSON on standard input and in the `POLYWAN_*` variables, runs as
/// `nobody` without supplementary groups or capabilities, with only
/// descriptors 0–2, as the leader of its own process group; a hook that
/// sleeps 60 s with a background child is killed with its child at its 2 s
/// timeout; routing is unaffected meanwhile (INV-8).
#[test]
#[ignore = "needs root and network namespaces"]
fn as25_hooks_run_bounded_and_detached() -> Result<()> {
    let t = build();
    let out = t.exec_dir()?.join("hook-out");
    std::fs::create_dir_all(&out)?;
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o777))?;
    let o = out.display();
    let record = format!(
        "ls /proc/$$/fd; f={o}/$$; echo \"event=$POLYWAN_EVENT uplink=$POLYWAN_UPLINK family=$POLYWAN_FAMILY old=$POLYWAN_OLD new=$POLYWAN_NEW reason=$POLYWAN_REASON\" > $f.env; id -u > $f.id; id -G >> $f.id; grep -E '^Cap(Eff|Prm):' /proc/self/status > $f.caps; cut -d' ' -f5 /proc/$$/stat > $f.pgid; echo $$ > $f.pid; env > $f.vars; cat > $f.stdin; mv $f.env $f.done"
    );
    let sleeper = format!("sleep 60 & echo $! > {o}/child; sleep 60");
    let hooks = format!(
        "[[notify.hook]]\ncommand = [\"/bin/sh\", \"-c\", {record:?}]\nevents = [\"path_state_changed\"]\n[[notify.hook]]\ncommand = [\"/bin/sh\", \"-c\", {sleeper:?}]\nevents = [\"path_state_changed\"]\ntimeout = \"2s\"\n"
    );
    let f = t.start_polywan(&with(&hooks))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let lost = Instant::now();
    t.carrier_down(Uplink::B)?;
    wait_members(&t, Family::V4, &["wana"], Duration::from_secs(3))?;
    assert!(
        lost.elapsed() < Duration::from_secs(2),
        "routing unaffected by the hooks"
    );
    let done = t.wait_for("the recording hook", Duration::from_secs(10), || {
        Ok(std::fs::read_dir(&out)?
            .flatten()
            .any(|e| e.file_name().to_string_lossy().ends_with(".done")))
    });
    done?;
    let base = std::fs::read_dir(&out)?
        .flatten()
        .find_map(|e| e.file_name().to_str()?.strip_suffix(".done").map(str::to_owned))
        .context("no hook record")?;
    let read = |ext: &str| std::fs::read_to_string(out.join(format!("{base}.{ext}"))).unwrap_or_default();
    assert!(
        read("done").contains("event=path_state_changed uplink=b family=ipv4 old=up new=down reason="),
        "{}",
        read("done")
    );
    assert_eq!(read("id").split_whitespace().collect::<Vec<_>>(), ["65534", "65534"]);
    assert!(
        read("caps").lines().all(|l| l.ends_with("0000000000000000")),
        "{}",
        read("caps")
    );
    // Listed first, without a redirection (the shell saves descriptors
    // around redirections), to the captured standard output, logged once
    // the hook has exited (after its record).
    f.wait_log(&t, "hook finished", 1, Duration::from_secs(5))?;
    assert!(f.log().contains("stdout=0\\n1\\n2\\n stderr="), "only 0–2: {}", f.log());
    assert_eq!(read("pgid").trim(), read("pid").trim(), "its own process group");
    let vars: Vec<String> = read("vars")
        .lines()
        .map(|l| l.split('=').next().unwrap_or("").to_owned())
        .collect();
    assert!(
        vars.iter()
            .all(|v| v.starts_with("POLYWAN_") || ["PATH", "PWD", "SHLVL", "_"].contains(&v.as_str())),
        "{vars:?}"
    );
    let stdin: serde_json::Value = serde_json::from_str(&read("stdin"))?;
    assert_eq!(
        (stdin["type"].as_str(), stdin["object"]["uplink"].as_str()),
        (Some("path_state_changed"), Some("b"))
    );
    // The sleeping hook and its child are gone after the timeout.
    let child: u32 = t
        .wait_for("the sleeping hook's child", Duration::from_secs(5), || {
            Ok(out.join("child").exists())
        })
        .and_then(|_| Ok(std::fs::read_to_string(out.join("child"))?.trim().parse()?))?;
    t.wait_for("the child killed with its group", Duration::from_secs(6), || {
        Ok(exited(child))
    })?;
    f.wait_log(&t, "hook failed", 1, Duration::from_secs(5))?;
    assert!(f.log().contains("end=timed out"), "{}", f.log());
    t.carrier_up(Uplink::B)?;
    Ok(())
}

/// AS-25, sendmail (FR-MAIL-1, FR-MAIL-3), with the minute of the retries
/// shortened to 500 ms and the deadline to 2 s: sendmail runs as
/// `-i -f FROM RECIPIENT...` in its own process group; a failing one is
/// retried 1, 5, 15 and 30 (short) minutes after the first failure with the
/// same Message-ID until it is accepted, never dropped; one that floods
/// standard error or dies by a signal fails without blocking, and the
/// retry is accepted; one that hangs with a child, and one that never
/// reads its input, are killed with their group at the deadline, while
/// routing meets its deadlines (INV-8), and the retry, combined with the
/// message that waited meanwhile, is accepted.
#[test]
#[ignore = "needs root and network namespaces"]
fn as25_sendmail_failures_are_bounded_and_retried() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let to = ["admin@example.com", "noc@example.org"];
    let mut f = t.prepare_polywan(&with(&notify_email(&stub.path, "coalesce = \"1s\"\n", &to, "")))?;
    f.set_env("POLYWAN_TEST_MAIL_TIMES", "500,2000");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    // The startup's email: `daemon_started` comes with readiness, possibly
    // after a first batch of the initial reconciliation's events (FR-EV-1).
    wait_mailed(&t, &f, &stub, 0, &MAILED)?;
    assert_mailed_once(&f, &stub, 0, &MAILED)?;
    let calls = stub.calls()?;
    let first = calls
        .iter()
        .find(|c| {
            c.message
                .as_ref()
                .is_some_and(|m| m.body.contains(" daemon_started: polywan "))
        })
        .context("the startup message")?;
    assert_eq!(
        first.args,
        ["-i", "-f", "router@example.com", "admin@example.com", "noc@example.org"]
    );
    assert_eq!(first.pgid, first.pid, "its own process group");
    let m = first.message.as_ref().context("the startup message")?;
    assert!(m.body.contains(" daemon_started: polywan "), "{}", m.body);
    assert!(
        first
            .header("Subject")
            .is_some_and(|s| s.starts_with("PolyWAN notification")),
        "{}",
        m.raw
    );
    let mut toggle = {
        let mut drained = false;
        move |f: &polywan::Polywan| -> Result<()> {
            drained = !drained;
            succeeded(f.drain("a", drained, false)?).map(|_| ())
        }
    };
    // Exit status 75 four times: retried 0.5, 2.5, 7.5 and 15 s after the
    // first failure (FR-MAIL-3), then accepted at the fifth attempt.
    stub.script(&[Mode::Exit(75); 4])?;
    let before = stub.calls()?.len();
    let submitted = f.log().matches("email submitted").count();
    toggle(&f)?;
    let calls = stub.wait_calls(&t, before + 5, Duration::from_secs(30))?;
    let tries = &calls[before..before + 5];
    let id = tries[0].header("Message-ID").context("Message-ID")?;
    assert!(tries.iter().all(|c| c.header("Message-ID") == Some(id)), "{tries:?}");
    assert!(
        tries[1..].iter().all(|c| c
            .header("Subject")
            .is_some_and(|s| s.starts_with("PolyWAN delayed notifications"))),
        "{tries:?}"
    );
    for (c, minutes) in tries[1..].iter().zip([1u64, 5, 15, 30]) {
        let since = c.at.duration_since(tries[0].at)?;
        let expected = Duration::from_millis(500 * minutes);
        assert!(
            since >= expected && since < expected + Duration::from_millis(1500),
            "{minutes}: {since:?} (the first attempt at {:?}, for the load's latency record)",
            tries[0].at
        );
    }
    f.wait_log(&t, "email submitted", submitted + 1, Duration::from_secs(5))?;
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(stub.calls()?.len(), before + 5, "no retry after the acceptance");
    // A flood of standard error, then a signal: each fails without
    // blocking, and the retry with the same Message-ID is accepted.
    for (mode, needle, n) in [
        (Mode::Flood, "exit status 1, stderr: xxxx", 1),
        (Mode::Signal, "killed by signal 9", 1),
    ] {
        stub.script(&[mode])?;
        let before = stub.calls()?.len();
        let submitted = f.log().matches("email submitted").count();
        toggle(&f)?;
        let calls = stub.wait_calls(&t, before + 2, Duration::from_secs(20))?;
        assert_eq!(
            calls[before].header("Message-ID"),
            calls[before + 1].header("Message-ID")
        );
        f.wait_log(&t, "email submitted", submitted + 1, Duration::from_secs(5))?;
        assert_eq!(f.log().matches(needle).count(), n, "{}", f.log());
    }
    assert!(f.log().contains("xxxx [truncated]"), "bounded standard error");
    // Hanging with a child (A undrained by the toggle), then never reading:
    // killed at the deadline, and routing meets its deadlines meanwhile.
    // Each phase ends with every email out, so that the next phase's mode
    // goes to its own message.
    for mode in [Mode::Hang, Mode::NoRead] {
        stub.script(&[mode])?;
        let before = stub.calls()?.len();
        let since = f.latest_event()?;
        let timeouts = f.log().matches("timed out").count();
        toggle(&f)?;
        let calls = stub.wait_calls(&t, before + 1, Duration::from_secs(10))?;
        let call = calls[before].clone();
        assert_eq!(call.mode, mode.word());
        let pid = call.pid;
        if mode == Mode::Hang {
            t.wait_for("the stub's child", Duration::from_secs(5), || {
                Ok(stub.child().is_some())
            })?;
            let lost = Instant::now();
            t.carrier_down(Uplink::B)?;
            wait_members(&t, Family::V4, &["wana"], Duration::from_secs(3))?;
            assert!(
                lost.elapsed() < Duration::from_secs(2),
                "routing unaffected by sendmail"
            );
            // The next toggle drains A, which needs B (FR-SEL-4).
            t.carrier_up(Uplink::B)?;
            wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
        }
        t.wait_for("the timeout", Duration::from_secs(5), || {
            Ok(f.log().matches("timed out").count() > timeouts)
        })
        .with_context(|| format!("{mode:?}: {}", f.log()))?;
        t.wait_for("the group killed", Duration::from_secs(5), || {
            Ok(exited(pid) && stub.child().is_none_or(exited))
        })?;
        // The retry is accepted, with the toggle's change: alone with the
        // same Message-ID, or combined with the batch of B's carrier loss
        // that waited meanwhile under a new one (FR-MAIL-3).
        let kind = if mode == Mode::Hang {
            "uplink_undrained"
        } else {
            "uplink_drained"
        };
        t.wait_for("the accepted retry", Duration::from_secs(10), || {
            Ok(stub.calls()?[before + 1..].iter().any(|c| {
                c.mode == "accept"
                    && c.message
                        .as_ref()
                        .is_some_and(|m| m.body.contains(&format!(" {kind} a")))
            }))
        })?;
        wait_mailed(&t, &f, &stub, since, &MAILED)?;
    }
    Ok(())
}

/// AS-25, reloads (FR-MAIL-1): a submission running when a reload changes
/// the sendmail path and the recipients finishes with the configuration it
/// started with; its retry uses the new path and recipients with the same
/// Message-ID; a reload that removes `[notify.email]` discards the pending
/// retry, logging the number.
#[test]
#[ignore = "needs root and network namespaces"]
fn as25_sendmail_retries_follow_reloads() -> Result<()> {
    let t = build();
    let old = Stub::new(&t, "sendmail")?;
    let new = Stub::new(&t, "sendmail2")?;
    let email = |stub: &Stub, to: &[&str]| with(&notify_email(&stub.path, "coalesce = \"1s\"\n", to, ""));
    let mut f = t.prepare_polywan(&email(&old, &["admin@example.com", "noc@example.org"]))?;
    // Retries 4 s after a failure, so that the reloads below land first on
    // a loaded machine; the deadline 2 s.
    f.set_env("POLYWAN_TEST_MAIL_TIMES", "4000,2000");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    // Every startup email out, so that the hang goes to the drain's.
    wait_mailed(&t, &f, &old, 0, &MAILED)?;
    old.script(&[Mode::Hang])?;
    let startup = old.calls()?.len();
    succeeded(f.drain("a", true, false)?)?;
    // Its message read (it hangs after reading).
    let calls = old.wait_calls(&t, startup + 1, Duration::from_secs(10))?;
    let pid = calls[startup].pid;
    let id = calls[startup].header("Message-ID").context("Message-ID")?;
    // While it runs, the path and the recipients change.
    f.reload_with(&email(&new, &["ops@example.net"]))?;
    // It ends at its deadline, with the old path; the retry takes the new
    // path and recipients, with the same Message-ID.
    t.wait_for("the old submission's deadline", Duration::from_secs(5), || {
        Ok(exited(pid))
    })?;
    t.wait_for("the retry through the new path", Duration::from_secs(15), || {
        Ok(new.calls()?.iter().any(|c| {
            c.message
                .as_ref()
                .is_some_and(|m| m.body.contains(" uplink_drained a: "))
        }))
    })?;
    let retry = new.attempts(id)?.into_iter().next().map_or_else(
        // Combined with the reload's own message, admitted while the
        // submission hung: a new Message-ID (FR-MAIL-3).
        || {
            new.calls()?
                .into_iter()
                .find(|c| {
                    c.message
                        .as_ref()
                        .is_some_and(|m| m.body.contains(" uplink_drained a: "))
                })
                .context("the drain's change through the new path")
        },
        Ok,
    )?;
    assert_eq!(retry.args, ["-i", "-f", "router@example.com", "ops@example.net"]);
    let m = retry.message.as_ref().context("message")?;
    assert_eq!(m.header("To"), Some("ops@example.net"));
    assert!(m.body.contains(" uplink_drained a: "), "{}", m.body);
    assert_eq!(old.calls()?.len(), startup + 1, "nothing more through the old path");
    // A failing submission, then email removed: the retry is discarded.
    new.script(&[Mode::Exit(75)])?;
    let before = new.calls()?.len();
    let failed = f.log().matches("email submission failed").count();
    succeeded(f.drain("a", false, false)?)?;
    new.wait_calls(&t, before + 1, Duration::from_secs(10))?;
    // The failure is handled (its retry scheduled) before the reload: a
    // submission still running when email goes is dropped at its end.
    f.wait_log(&t, "email submission failed", failed + 1, Duration::from_secs(5))?;
    f.reload_with(&polywan::ipv4(&ab()))?;
    f.wait_log(&t, "pending email discarded", 1, Duration::from_secs(5))?;
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(new.calls()?.len(), before + 1, "no retry once email is removed");
    Ok(())
}

/// AS-25, notification tests (FR-MAIL-4, FR-API-3, FR-API-4): `notify-test`
/// tries email and every hook once, bypassing their filters; a hook that
/// takes 11 s makes the test outlast the ordinary 10 s deadline, and a
/// second test meanwhile is refused (429). Hooks get the synthetic
/// `notify_test` event, which never enters the event history. A failing
/// sendmail is reported with its exit status and not retried. Offline,
/// the test is refused while the daemon holds the lock, and runs once it
/// has stopped, warning that the sandbox was not exercised.
#[test]
#[ignore = "needs root and network namespaces"]
fn as25_notification_tests() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let out = t.exec_dir()?.join("test-hook");
    std::fs::create_dir_all(&out)?;
    // Hooks run as nobody (FR-HOOK-3: never with UID 0).
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o777))?;
    let delay = out.join("delay");
    std::fs::write(&delay, "11")?;
    let record = format!("cat > {}/stdin", out.display());
    let sleeper = format!("sleep $(cat {})", delay.display());
    // Filters that the tests bypass.
    let hooks = format!(
        "[[notify.hook]]\ncommand = [\"/bin/sh\", \"-c\", {record:?}]\nevents = [\"daemon_stopping\"]\n[[notify.hook]]\ncommand = [\"/bin/sh\", \"-c\", {sleeper:?}]\nevents = [\"daemon_stopping\"]\ntimeout = \"15s\"\n"
    );
    let notify = "coalesce = \"1s\"\n";
    let config = with(&notify_email(&stub.path, notify, &["admin@example.com"], &hooks));
    let mut f = t.prepare_polywan(&config)?;
    f.set_env("POLYWAN_TEST_MAIL_TIMES", "500,5000");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_mailed(&t, &f, &stub, 0, &MAILED)?;
    // A test outlasting the ordinary deadline, and a second one meanwhile:
    // once the first runs its hooks.
    let started = Instant::now();
    let (long, second) = std::thread::scope(|s| {
        let h = s.spawn(|| f.notify_test());
        let second = t
            .wait_for("the first test's recording hook", Duration::from_secs(10), || {
                Ok(out.join("stdin").exists())
            })
            .and_then(|_| f.notify_test());
        (h.join().expect("the long test"), second)
    });
    let (long, second) = (succeeded(long?)?, second?);
    let elapsed = started.elapsed();
    let text = polywan::output_text(&long);
    assert!(
        elapsed > Duration::from_secs(10) && elapsed < Duration::from_secs(20),
        "{elapsed:?}"
    );
    assert_eq!(
        text.lines().filter(|l| l.ends_with(": succeeded")).count(),
        3,
        "email and both hooks: {text}"
    );
    let refused = polywan::output_text(&second);
    assert!(
        !second.status.success() && refused.contains("test_running"),
        "{refused}"
    );
    // The synthetic event, outside the history.
    let event: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(out.join("stdin"))?)?;
    assert_eq!(
        (event["type"].as_str(), event["test"].as_bool()),
        (Some("notify_test"), Some(true))
    );
    assert!(!f.events()?.iter().any(|(_, k, _)| k == "notify_test"));
    let calls = stub.calls()?;
    assert_eq!(calls.iter().filter(|c| kind(c) == "test").count(), 1);
    // A failing sendmail: reported, not retried.
    std::fs::write(&delay, "0")?;
    stub.script(&[Mode::Exit(75)])?;
    let before = stub.calls()?.len();
    let failed = f.notify_test()?;
    let text = polywan::output_text(&failed);
    assert!(!failed.status.success(), "{text}");
    assert!(text.contains("email: failed, exit status 75"), "{text}");
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(stub.calls()?.len(), before + 1, "tests are not retried");
    // Offline: refused while the daemon holds the lock, then run.
    let refused = f.cli_config(&["notify-test", "--offline"])?;
    let text = polywan::output_text(&refused);
    assert!(
        !refused.status.success() && text.contains("without --offline"),
        "{text}"
    );
    f.stop()?;
    let before = stub.calls()?.len();
    let offline = succeeded(f.cli_config(&["notify-test", "--offline"])?)?;
    let text = polywan::output_text(&offline);
    assert!(text.contains("sandbox was not exercised"), "{text}");
    let calls = stub.wait_calls(&t, before + 1, Duration::from_secs(5))?;
    assert_eq!(kind(&calls[before]), "test");
    Ok(())
}

/// AS-07 (FR-HEALTH-2, FR-HEALTH-3, FR-MAIL-2), with the hour of the rate
/// limit shortened to 12 s: while B's carrier flaps every 2 s for 60 s, B's
/// first loss returns through the roaming hold, the next one, with B `up`
/// less than a minute since that return, takes it down, and with `rise = 5` 2 s of carrier never
/// bring it back: up once after the flapping; the emails carry these events within the coalescing
/// window, with their headers. Then, with `max_per_hour = 3`
/// and events every second, every 12 s window holds at most three
/// notifications and one suppression notice, and a notification after the
/// window reports the suppressed ones. Notification tests, one while a
/// batch is open and two during the suppression, are sent at once, keep a
/// Unicode line and a lone-dot line, and neither flush the batch nor reset
/// the hourly allowance; two tests between admissions take none of it
/// (FR-MAIL-4).
#[test]
#[ignore = "needs root and network namespaces"]
fn as07_flapping_coalescing_and_the_hourly_limit() -> Result<()> {
    let t = build();
    let stub = Stub::new(&t, "sendmail")?;
    let health = HealthSpec::fast().with("rise = 5\n");
    let config = |max: u32| {
        let more = format!("max_per_hour = {max}\n");
        let email = notify_email(&stub.path, "coalesce = \"2s\"\n", &["admin@example.com"], &more);
        polywan::config(&ab(), &[Family::V4], &health, "", &email)
    };
    let mut f = t.prepare_polywan(&config(1000))?;
    f.set_env("POLYWAN_TEST_MAIL_TIMES", "200,5000");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    wait_mailed(&t, &f, &stub, 0, &MAILED)?;
    let start = f.latest_event()?;
    for i in 0..15 {
        t.carrier_down(Uplink::B)?;
        if i == 0 {
            // B's loss opened a batch: the test goes out at once.
            succeeded(f.notify_test()?)?;
        }
        std::thread::sleep(Duration::from_secs(2));
        t.carrier_up(Uplink::B)?;
        std::thread::sleep(Duration::from_secs(2));
    }
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let changes: Vec<String> = f
        .events()?
        .into_iter()
        .filter(|(seq, kind, _)| *seq > start && kind == "path_state_changed")
        .map(|(_, _, l)| l)
        .collect();
    let reasons: Vec<&str> = changes
        .iter()
        .map(|l| l.rsplit_once(" (").map_or("", |(_, r)| r.trim_end_matches(')')))
        .collect();
    assert_eq!(
        reasons,
        ["carrier_lost", "carrier_restored", "carrier_lost", "probes_recovered"],
        "{changes:#?}"
    );
    // Every selected event reaches an email, within the coalescing window.
    wait_mailed(&t, &f, &stub, start, &["path_state_changed", "active_set_changed"])?;
    let calls = stub.calls()?;
    let tests: Vec<&Call> = calls.iter().filter(|c| kind(c) == "test").collect();
    assert_eq!(tests.len(), 1);
    let m = tests[0].message.as_ref().context("message")?;
    assert!(
        m.body.contains("\nPolyWAN — prova ✓\n.\nEnd of the test.\n"),
        "{}",
        m.body
    );
    assert_eq!(tests[0].args, ["-i", "-f", "router@example.com", "admin@example.com"]);
    for c in calls.iter().filter(|c| kind(c) != "test") {
        let m = c.message.as_ref().context("message")?;
        for h in [
            "Date",
            "Message-ID",
            "From",
            "To",
            "Subject",
            "MIME-Version",
            "Content-Type",
        ] {
            assert!(m.header(h).is_some(), "{h}: {}", m.raw);
        }
        assert_eq!(m.header("Content-Type"), Some("text/plain; charset=UTF-8"));
        // The first change of the batch, then the call: the coalescing window.
        let first = m
            .body
            .lines()
            .nth(2)
            .and_then(|l| l.split(' ').next())
            .unwrap_or_default();
        let at = timestamp(first)?;
        let delay = c.at.duration_since(at).unwrap_or_default();
        assert!(
            delay >= Duration::from_millis(1900) && delay < Duration::from_secs(4),
            "{delay:?}: {}",
            m.body
        );
    }
    // The rate limit: the earlier admissions leave the 12 s window first.
    std::thread::sleep(Duration::from_secs(13));
    f.reload_with(&config(3))?;
    // Tests take none of the allowance: with three per window, one
    // notification, two tests and two more notifications are admitted, and
    // the next batch is suppressed with its notice; all within 10 s of the
    // first admission.
    let count = |k: &str| -> Result<usize> { Ok(stub.calls()?.iter().filter(|c| kind(c) == k).count()) };
    let (notified, tested) = (count("notification")?, count("test")?);
    for n in 1..=4 {
        succeeded(f.drain("a", n % 2 == 1, false)?)?;
        if n == 4 {
            t.wait_for("the suppression notice", Duration::from_secs(5), || {
                Ok(count("notice")? == 1)
            })?;
        } else {
            t.wait_for(&format!("notification {n}"), Duration::from_secs(5), || {
                Ok(count("notification")? == notified + n)
            })?;
        }
        if n == 1 {
            succeeded(f.notify_test()?)?;
            succeeded(f.notify_test()?)?;
            assert_eq!(count("test")?, tested + 2);
        }
    }
    assert_eq!(count("notification")?, notified + 3, "{:#?}", stub.calls()?);
    // The flood, once these admissions and the notice left the window.
    std::thread::sleep(Duration::from_secs(13));
    let from = std::time::SystemTime::now();
    let mut drained = false;
    for i in 0..30 {
        drained = !drained;
        f.drain("a", drained, false)?;
        if i == 12 || i == 22 {
            // During the suppression.
            succeeded(f.notify_test()?)?;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    std::thread::sleep(Duration::from_secs(4));
    let calls: Vec<Call> = stub
        .calls()?
        .into_iter()
        .filter(|c| c.at >= from - Duration::from_secs(1))
        .collect();
    let notices: Vec<&Call> = calls.iter().filter(|c| kind(c) == "notice").collect();
    let notes: Vec<&Call> = calls.iter().filter(|c| kind(c) == "notification").collect();
    assert_eq!(calls.iter().filter(|c| kind(c) == "test").count(), 2);
    let window = Duration::from_millis(12_000 - 300);
    for c in &notes {
        let within = notes
            .iter()
            .filter(|o| o.at <= c.at && c.at.duration_since(o.at).unwrap_or_default() < window)
            .count();
        assert!(within <= 3, "{} notifications within the window", within);
    }
    assert!(!notices.is_empty(), "a suppression notice");
    for pair in notices.windows(2) {
        assert!(pair[1].at.duration_since(pair[0].at)? >= window, "one notice per hour");
    }
    assert!(
        notes.iter().any(|c| c
            .message
            .as_ref()
            .is_some_and(|m| m.body.contains("suppressed by notify.email.max_per_hour"))),
        "a notification after the window reports the suppressed ones"
    );
    Ok(())
}

/// What a recorded message is, by its Subject.
fn kind(c: &Call) -> &'static str {
    let s = c.header("Subject").unwrap_or_default();
    if s.starts_with("PolyWAN notification test") {
        "test"
    } else if s.starts_with("PolyWAN notifications suppressed") {
        "notice"
    } else {
        "notification"
    }
}

/// An RFC 3339 UTC timestamp with milliseconds (event times).
fn timestamp(s: &str) -> Result<std::time::SystemTime> {
    let n = |r: std::ops::Range<usize>| -> Result<u64> { Ok(s.get(r).context("timestamp")?.parse()?) };
    let (y, mo, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    // Days since 1970-01-01 (Howard Hinnant's algorithm).
    let (y, m) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)?;
    Ok(std::time::UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_millis(n(20..23)?))
}

/// FR-MET-1 and FR-MET-2: `metrics.listen` serves `GET /metrics` only, with
/// the families of FR-MET-2 following the paths (B's carrier loss: down,
/// not ready, not active, a transition counted, probe samples counted); a
/// reload that moves the listener closes the old address, one whose
/// address cannot be bound is rejected and keeps the running listener, and
/// one without `metrics.listen` disables it.
#[test]
#[ignore = "needs root and network namespaces"]
fn metrics_follow_the_paths_and_reloads() -> Result<()> {
    let t = build();
    let config = |listen: &str| {
        if listen.is_empty() {
            polywan::ipv4(&ab())
        } else {
            with(&format!("[metrics]\nlisten = \"{listen}\"\n"))
        }
    };
    let get = |addr: &str, method: &str, path: &str| t.http(std::path::Path::new(&format!("tcp:{addr}")), method, path);
    let f = t.start_polywan(&config("127.0.0.1:9750"))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let metric = |text: &str, line: &str| text.lines().any(|l| l == line);
    let (code, text) = get("127.0.0.1:9750", "GET", "/metrics")?;
    assert_eq!(code, 200, "{text}");
    for line in [
        "polywan_status_degraded 0",
        "polywan_path_up{uplink=\"b\",family=\"ipv4\"} 1",
        "polywan_path_active{uplink=\"b\",family=\"ipv4\"} 1",
        "polywan_uplink_drained{uplink=\"a\"} 0",
        "polywan_notifications_failed_total{channel=\"email\"} 0",
    ] {
        assert!(metric(&text, line), "{line}\n{text}");
    }
    // Paths start up before their first probe round: the first sample can
    // come after the members are installed.
    t.wait_for("a probe sample of A in the metrics", Duration::from_secs(10), || {
        let (_, text) = get("127.0.0.1:9750", "GET", "/metrics")?;
        Ok(text.lines().any(|l| {
            l.starts_with("polywan_probe_samples_total{uplink=\"a\",family=\"ipv4\",target=")
                && l.contains("result=\"ok\"}")
        }))
    })?;
    assert_eq!(get("127.0.0.1:9750", "POST", "/metrics")?.0, 405);
    assert_eq!(get("127.0.0.1:9750", "GET", "/v1/status")?.0, 404);
    // B's transitions to down so far, read in a scrape that shows B up: a
    // probe lost under load may have added one before, and a later one is
    // the only down transition left to the carrier loss.
    let downs = |text: &str| -> u64 {
        let name = "polywan_path_transitions_total{uplink=\"b\",family=\"ipv4\",to=\"down\"} ";
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.parse().ok())
            .unwrap_or(0)
    };
    let mut before = 0;
    t.wait_for("B up in the metrics", Duration::from_secs(10), || {
        let (_, text) = get("127.0.0.1:9750", "GET", "/metrics")?;
        before = downs(&text);
        Ok(metric(&text, "polywan_path_up{uplink=\"b\",family=\"ipv4\"} 1"))
    })?;
    t.carrier_down(Uplink::B)?;
    wait_members(&t, Family::V4, &["wana"], Duration::from_secs(3))?;
    t.wait_for("B down in the metrics", Duration::from_secs(5), || {
        let (_, text) = get("127.0.0.1:9750", "GET", "/metrics")?;
        Ok([
            "polywan_path_up{uplink=\"b\",family=\"ipv4\"} 0",
            "polywan_path_ready{uplink=\"b\",family=\"ipv4\"} 0",
            "polywan_path_active{uplink=\"b\",family=\"ipv4\"} 0",
        ]
        .iter()
        .all(|l| metric(&text, l))
            && downs(&text) > before)
    })?;
    t.carrier_up(Uplink::B)?;
    // Moved: the old address closes.
    f.reload_with(&config("127.0.0.1:9751"))?;
    assert_eq!(get("127.0.0.1:9751", "GET", "/metrics")?.0, 200);
    assert!(
        get("127.0.0.1:9750", "GET", "/metrics").is_err(),
        "the old address is closed"
    );
    // An address the router does not have: rejected, the listener stays.
    f.write_config(&config("192.0.2.99:9752"))?;
    let out = f.reload_cli()?;
    let text = polywan::output_text(&out);
    assert!(
        !out.status.success() && text.contains("metrics.listen 192.0.2.99:9752"),
        "{text}"
    );
    assert_eq!(get("127.0.0.1:9751", "GET", "/metrics")?.0, 200);
    // Disabled.
    f.reload_with(&config(""))?;
    assert!(get("127.0.0.1:9751", "GET", "/metrics").is_err(), "metrics disabled");
    Ok(())
}

/// AS-51, access (FR-API-1, IMPL-6, IMPL-11): the default status socket
/// (0666) serves an unprivileged user (`nobody` without groups), its write
/// paths are 404; the control socket refuses a non-member of `api.group`
/// and serves a member; `api.status_group` restricts the status socket to
/// its members, an empty `api.status_socket` removes it, and both changes
/// close the socket's existing connections; the instance lock
/// is root's, mode 0600, unreadable by users; a dry run opens no socket.
#[test]
#[ignore = "needs root and network namespaces"]
fn as51_socket_access() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let t = build();
    let dir = t.polywan_dir();
    let (control, status) = (dir.join("api.sock"), dir.join("status.sock"));
    let config = |status_lines: &str| {
        with(&format!(
            "[api]\nsocket = \"{}\"\ngroup = \"adm\"\n{status_lines}",
            control.display()
        ))
    };
    let open = format!("status_socket = \"{}\"\n", status.display());
    let mut f = t.start_polywan(&config(&open))?;
    f.wait_installed(&t)?;
    let get = |groups: &[&str], socket: &std::path::Path, method: &str, path: &str| {
        t.http_as_nobody(groups, socket, method, path)
    };
    assert_eq!(get(&[], &status, "GET", "/v1/status")?, Some(200));
    assert_eq!(get(&[], &status, "GET", "/v1/events")?, Some(200));
    assert_eq!(get(&[], &status, "POST", "/v1/reload")?, Some(404));
    assert_eq!(get(&[], &status, "POST", "/v1/uplinks/a/drain")?, Some(404));
    assert_eq!(get(&[], &control, "GET", "/v1/status")?, None, "not a member");
    assert_eq!(get(&["adm"], &control, "GET", "/v1/status")?, Some(200));
    // A change of the status socket's access closes its connections, also
    // one whose request is still arriving: it gets no answer.
    let status_path = status.display().to_string();
    // The daemon's process: its listeners are found by it (they keep the
    // staging name they were bound to), in the router namespace or, under
    // the unit, in the host's, whatever its threads are called.
    let owner = format!("pid={},", f.pid().context("the daemon's process")?);
    let pending = || -> Result<_> {
        let held = t.agent_child(&[
            "hold",
            &status_path,
            "--count",
            "2",
            "--head",
            "GET /v1/status HTTP/1.1\\r\\n",
            "--seconds",
            "15",
        ])?;
        // Connected means queued: a connection the daemon accepts after the
        // change belongs to the new access and stays open. Recv-Q of its
        // listening stream sockets counts the queue.
        t.wait_for("the held connections accepted", Duration::from_secs(5), || {
            let out = t.router().run("ss", ["-xlnpH"])? + &netns::host("ss", ["-xlnpH"])?;
            let queues: Vec<_> = out
                .lines()
                .filter(|l| l.starts_with("u_str") && l.contains(&owner))
                .map(|l| l.split_whitespace().nth(2))
                .collect();
            Ok(!queues.is_empty() && queues.iter().all(|q| *q == Some("0")))
        })?;
        Ok(held)
    };
    let closed = |child| -> Result<()> {
        let list: Vec<Held> = t.agent_lines(child)?;
        assert!(
            list.iter()
                .all(|h| h.connected && h.received == 0 && h.closed_after.is_some_and(|s| s < 5.0)),
            "closed by the reload, before the 10 s deadline: {list:?}"
        );
        Ok(())
    };
    // Restricted to a group.
    let held = pending()?;
    f.reload_with(&config(&format!("{open}status_group = \"sys\"\n")))?;
    closed(held)?;
    let m = std::fs::metadata(&status)?;
    assert_eq!((m.mode() & 0o777, m.uid()), (0o660, 0));
    assert_eq!(get(&[], &status, "GET", "/v1/status")?, None);
    assert_eq!(get(&["sys"], &status, "GET", "/v1/status")?, Some(200));
    // Disabled.
    let held = pending()?;
    f.reload_with(&config("status_socket = \"\"\n"))?;
    closed(held)?;
    assert!(!status.exists(), "no status socket");
    assert_eq!(get(&["adm"], &control, "GET", "/v1/status")?, Some(200));
    // The lock.
    let m = std::fs::metadata(&f.lock)?;
    assert_eq!((m.mode() & 0o777, m.uid()), (0o600, 0));
    let lock = f.lock.display().to_string();
    let out = t.as_nobody(&[], "cat", &[&lock])?;
    assert!(!out.status.success(), "the lock is not readable by users");
    // A dry run serves nothing.
    f.stop()?;
    f.write_config(&config(&open))?;
    let out = succeeded(f.cli_config(&["run", "--dry-run"])?)?;
    let text = polywan::output_text(&out);
    assert!(
        !text.contains("listening") && !control.exists() && !status.exists(),
        "{text}"
    );
    Ok(())
}

/// Held connections: how many were refused at once, how many closed by the
/// 10 s deadline.
fn held(list: &[Held]) -> (usize, usize) {
    let refused = list
        .iter()
        .filter(|h| !h.connected || h.closed_after.is_some_and(|s| s < 1.0))
        .count();
    let deadline = list
        .iter()
        .filter(|h| h.closed_after.is_some_and(|s| (9.0..13.0).contains(&s)))
        .count();
    (refused, deadline)
}

/// AS-51, overload (FR-API-4, FR-MET-1, INV-8): 20 idle clients on the
/// status socket, 20 that send their head a byte a second on the metrics
/// listener and 8 that send a body a byte a second on the control socket:
/// each listener admits 16 and refuses the rest at once, the admitted ones
/// close at the 10 s deadline, and meanwhile control commands complete and
/// B's carrier loss is withdrawn within the FR-HEALTH-5 bound. Then a flood
/// of requests on the status socket and the metrics, and 16 long polls
/// that fill the status socket until an event ends them, leave routing and
/// the control socket unaffected.
#[test]
#[ignore = "needs root and network namespaces"]
fn as51_floods_and_slow_clients() -> Result<()> {
    let t = build();
    let f = t.start_polywan(&with("[metrics]\nlisten = \"127.0.0.1:9750\"\n"))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let status = f.status_socket().display().to_string();
    let control = f.control_socket().display().to_string();
    let metrics = "tcp:127.0.0.1:9750";
    let hold = |socket: &str, count: &str, head: &str, drip: &str| {
        t.agent_child(&[
            "hold",
            socket,
            "--count",
            count,
            "--head",
            head,
            "--drip",
            drip,
            "--seconds",
            "15",
        ])
    };
    let idle = hold(&status, "20", "", "")?;
    let slow_head = hold(metrics, "20", "GET /metrics HTTP/1.1\\r\\n", "XXXXXXXXXXXXXXXXXXXX")?;
    let slow_body = hold(
        &control,
        "8",
        "POST /v1/reload HTTP/1.1\\r\\nHost: x\\r\\nContent-Length: 100\\r\\n\\r\\n",
        "XXXXXXXXXXXXXXXXXXXX",
    )?;
    // The listeners accept in connection order: the held ones first.
    assert!(
        t.http(&f.status_socket(), "GET", "/v1/status").is_err(),
        "a 17th client is refused"
    );
    for drain in [true, false] {
        succeeded(f.drain("a", drain, false)?)?;
    }
    let lost = Instant::now();
    t.carrier_down(Uplink::B)?;
    wait_members(&t, Family::V4, &["wana"], Duration::from_secs(3))?;
    assert!(lost.elapsed() < Duration::from_secs(2), "routing unaffected");
    t.carrier_up(Uplink::B)?;
    for (child, admitted) in [(idle, 16), (slow_head, 16), (slow_body, 8)] {
        let list: Vec<Held> = t.agent_lines(child)?;
        assert_eq!(held(&list), (list.len() - admitted, admitted), "{list:?}");
    }
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    // Floods.
    let flood_status = t.agent_child(&["flood", &status, "/v1/status", "--count", "3000", "--parallel", "8"])?;
    let flood_metrics = t.agent_child(&["flood", metrics, "/metrics", "--count", "1000", "--parallel", "8"])?;
    let lost = Instant::now();
    t.carrier_down(Uplink::B)?;
    wait_members(&t, Family::V4, &["wana"], Duration::from_secs(3))?;
    assert!(
        lost.elapsed() < Duration::from_secs(2),
        "routing unaffected by the floods"
    );
    succeeded(f.drain("a", true, true)?)?;
    for child in [flood_status, flood_metrics] {
        let codes: Vec<BTreeMap<u16, usize>> = t.agent_lines(child)?;
        assert_eq!(codes[0].keys().collect::<Vec<_>>(), [&200], "{codes:?}");
    }
    succeeded(f.drain("a", false, false)?)?;
    t.carrier_up(Uplink::B)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    // Long polls fill the status socket until an event.
    let s = f.status()?;
    let instance = s["daemon"]["instance"].as_str().context("instance")?.to_owned();
    let latest = f.latest_event()?;
    let head = format!("GET /v1/events?instance={instance}&after={latest}&wait=30 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n");
    let polls = t.agent_child(&["hold", &status, "--count", "16", "--head", &head, "--seconds", "40"])?;
    // Pending for a while before an event answers them.
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        t.http(&f.status_socket(), "GET", "/v1/status").is_err(),
        "the status socket is full"
    );
    assert_eq!(t.http(&f.control_socket(), "GET", "/v1/status")?.0, 200);
    succeeded(f.drain("a", true, false)?)?;
    // Answered by the drain's events, long before their 30 s wait.
    let list: Vec<Held> = t.agent_lines(polls)?;
    assert!(
        list.len() == 16
            && list
                .iter()
                .all(|h| h.closed_after.is_some_and(|s| (1.5..10.0).contains(&s))),
        "{list:?}"
    );
    Ok(())
}

per_family!(as78_local_policy_rewrites_route_as_before_or_after);

/// AS-78 (local policies; the other 2.1 objects close with their packages):
/// reloads that rewrite the local policies under continuous local traffic
/// of two users. While the transition guard holds, every new connection of
/// a user leaves through the uplink the previous or the new configuration
/// gives it, or is rejected; never through C, which neither gives them
/// (FR-REC-3). A policy appended or removed at the end needs no guard. A
/// failed step keeps the guard with reason `policy_transition`; the
/// failure's end removes it.
fn as78_local_policy_rewrites_route_as_before_or_after(fam: Family) -> Result<()> {
    let t = build();
    let policy = |name: &str, uid: u32, uplink: &str| {
        format!(
            "[[policy]]\nname = \"{name}\"\nscope = \"local\"\nuser = {uid}\nuplink = \"{uplink}\"\nfallback = \"block\"\n"
        )
    };
    let config =
        |policies: &[String]| polywan::config(&abc(), stack_families(fam), &HealthSpec::fast(), "", &policies.concat());
    let before = config(&[policy("u1", 1001, "a"), policy("u2", 1002, "b")]);
    // A policy inserted first and the two others swapped: every slot changes.
    let after = config(&[
        policy("u3", 1003, "b"),
        policy("u2", 1002, "a"),
        policy("u1", 1001, "b"),
    ]);
    let mut f = t.prepare_polywan(&before)?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    let dsts: Vec<String> = testbed::plan::servers(fam, 3)
        .into_iter()
        .map(|a| std::net::SocketAddr::new(a, TCP_PORT).to_string())
        .collect();
    let user = |uid: u32| testbed::Local {
        uid,
        gid: uid,
        cgroup: None,
    };
    let local = |uid: u32| {
        t.connect_as(
            Node::Router,
            &user(uid),
            &dsts,
            3,
            false,
            Duration::from_secs(2),
            &Default::default(),
        )
    };
    assert!(
        local(1001)?.iter().all(|c| c.uplink() == Some(Uplink::A)),
        "u1 on A before"
    );
    assert!(
        local(1002)?.iter().all(|c| c.uplink() == Some(Uplink::B)),
        "u2 on B before"
    );

    // Continuous traffic of `uids` while `change` runs; every connection
    // must leave through an uplink `allowed` gives its user, or be
    // rejected: by the guard (ENETUNREACH), or an IPv6 retry through the
    // selected source's uplink by FR-POL-6's filter (TCP reset).
    let under_traffic = |uids: &[u32], change: &dyn Fn() -> Result<()>, allowed: &dyn Fn(u32) -> Vec<Uplink>| {
        let stop = std::sync::atomic::AtomicBool::new(false);
        let seen = std::thread::scope(|s| -> Result<Vec<(u32, testbed::traffic::ConnResult)>> {
            let loops: Vec<_> = uids
                .iter()
                .map(|&uid| {
                    let (stop, local) = (&stop, &local);
                    s.spawn(move || -> Result<Vec<(u32, testbed::traffic::ConnResult)>> {
                        let mut v = Vec::new();
                        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                            v.extend(local(uid)?.into_iter().map(|c| (uid, c)));
                        }
                        Ok(v)
                    })
                })
                .collect();
            std::thread::sleep(Duration::from_millis(500));
            let changed = change();
            std::thread::sleep(Duration::from_millis(500));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            changed?;
            let mut all = Vec::new();
            for l in loops {
                all.extend(l.join().map_err(|_| anyhow::anyhow!("traffic thread panicked"))??);
            }
            Ok(all)
        })?;
        assert!(!seen.is_empty());
        for (uid, c) in &seen {
            match c.outcome {
                Outcome::Ok => assert!(
                    c.uplink().is_some_and(|u| allowed(*uid).contains(&u)),
                    "uid {uid} left through {:?}: {c:?}",
                    c.uplink()
                ),
                Outcome::Unreachable | Outcome::Refused => {}
                other => panic!("uid {uid}: {other:?}: {c:?}"),
            }
        }
        anyhow::Ok(())
    };

    // The rewrite under continuous traffic of both users.
    under_traffic(&[1001, 1002], &|| f.reload_with(&after), &|_| {
        vec![Uplink::A, Uplink::B]
    })?;
    let steps = faults.steps();
    assert!(
        steps.iter().any(|s| s.contains("(TransitionGuard)")),
        "guarded: {steps:?}"
    );
    assert!(
        local(1001)?.iter().all(|c| c.uplink() == Some(Uplink::B)),
        "u1 on B after"
    );
    assert!(
        local(1002)?.iter().all(|c| c.uplink() == Some(Uplink::A)),
        "u2 on A after"
    );
    assert!(
        local(1003)?.iter().all(|c| c.uplink() == Some(Uplink::B)),
        "u3 on B after"
    );
    assert!(
        !polywan_rules(&t, fam)?
            .iter()
            .any(|r| r.starts_with(&format!("{}:", 1468))),
        "the guard is gone"
    );

    // A terminal policy appended at the end, then removed, under traffic:
    // no guard. u1 keeps B throughout; u4 leaves as the old configuration
    // (balanced) or the new one (C) routes it, or is rejected.
    let appended = config(&[
        policy("u3", 1003, "b"),
        policy("u2", 1002, "a"),
        policy("u1", 1001, "b"),
        policy("u4", 1004, "c"),
    ]);
    let kept_or_any = |uid: u32| match uid {
        1001 => vec![Uplink::B],
        _ => vec![Uplink::A, Uplink::B, Uplink::C],
    };
    faults.disarm()?;
    let _ = std::fs::remove_file(faults.steps_path());
    under_traffic(&[1001, 1004], &|| f.reload_with(&appended), &kept_or_any)?;
    assert!(local(1004)?.iter().all(|c| c.uplink() == Some(Uplink::C)), "u4 on C");
    under_traffic(&[1001, 1004], &|| f.reload_with(&after), &kept_or_any)?;
    let steps = faults.steps();
    assert!(
        !steps.iter().any(|s| s.contains("(TransitionGuard)")),
        "no guard: {steps:?}"
    );
    // A failure at the append (u4's lookup rule, slot 3): the old routing
    // stays, u1 keeps B, and the retry completes the append.
    faults.arm_matching("(LocalPolicyLookup(3))")?;
    f.write_config(&appended)?;
    f.reload()?;
    f.wait_status(
        &t,
        ::polywan::doc::Code::ApplyFailed.as_str(),
        Duration::from_secs(15),
        |s| {
            s["status"]["reasons"]
                .to_string()
                .contains(::polywan::doc::Code::ApplyFailed.as_str())
        },
    )?;
    ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::ApplyFailed);
    let r = local(1001)?;
    assert!(
        r.iter().all(|c| c.uplink() == Some(Uplink::B)),
        "u1 on B during the failure: {r:?}\n{}",
        f.log()
    );
    faults.disarm()?;
    t.wait_for("the append to complete", Duration::from_secs(30), || {
        Ok(local(1004)?.iter().all(|c| c.uplink() == Some(Uplink::C)))
    })?;
    f.reload_with(&after)?;

    // A failure during a rewrite keeps the guard, degraded with
    // `policy_transition`; its end completes the rewrite.
    faults.arm_matching("(LocalPolicyLookup(0))")?;
    f.write_config(&before)?;
    f.reload()?;
    f.wait_status(
        &t,
        ::polywan::doc::Code::PolicyTransition.as_str(),
        Duration::from_secs(15),
        |s| {
            s["status"]["reasons"]
                .to_string()
                .contains(::polywan::doc::Code::PolicyTransition.as_str())
        },
    )?;
    ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::PolicyTransition);
    assert!(
        polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1468:")),
        "guard kept"
    );
    // Rejected, or (IPv6) retried through the selected source's uplink,
    // which the new filter allows only within u1's tier, A.
    let r = local(1001)?;
    assert!(
        r.iter().all(|c| match c.outcome {
            Outcome::Unreachable | Outcome::Refused => true,
            Outcome::Ok => fam == Family::V6 && c.uplink() == Some(Uplink::A),
            _ => false,
        }),
        "rejected under the guard: {r:?}"
    );
    faults.disarm()?;
    t.wait_for("the rewrite to complete", Duration::from_secs(30), || {
        Ok(!polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1468:")))
    })?;
    assert!(
        local(1001)?.iter().all(|c| c.uplink() == Some(Uplink::A)),
        "u1 on A again"
    );
    t.wait_for("the reason to clear", Duration::from_secs(5), || {
        Ok(!f.status()?["status"]["reasons"]
            .to_string()
            .contains(::polywan::doc::Code::PolicyTransition.as_str()))
    })?;

    // A crash in the middle of a rewrite, after the guard and before the
    // last policy's rules: the restart keeps the guard and resumes the
    // rewrite (FR-REC-8).
    faults.arm_crash("(LocalPolicyLookup(1))")?;
    f.write_config(&after)?;
    f.reload()?;
    f.wait_exit(&t, Duration::from_secs(10))?;
    assert!(
        polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1468:")),
        "guard left by the crash"
    );
    faults.disarm()?;
    f.start(&t)?;
    t.wait_for("the resumed rewrite", Duration::from_secs(30), || {
        f.ensure_running()?;
        Ok(!polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1468:")))
    })?;
    assert!(
        local(1001)?.iter().all(|c| c.uplink() == Some(Uplink::B)),
        "u1 on B after the restart"
    );
    assert!(
        local(1003)?.iter().all(|c| c.uplink() == Some(Uplink::B)),
        "u3 on B after the restart"
    );

    // All 39 slots: 39 users alternating between A and B, then the same
    // policies in reverse order with their uplinks swapped (every slot
    // changes), under traffic of the first and the last user.
    let all = |reversed: bool| {
        let mut v: Vec<String> = (1..=39u32)
            .map(|k| {
                let a = (k % 2 == 1) != reversed;
                policy(&format!("p{k}"), 2000 + k, if a { "a" } else { "b" })
            })
            .collect();
        if reversed {
            v.reverse();
        }
        config(&v)
    };
    f.reload_with(&all(false))?;
    assert!(local(2001)?.iter().all(|c| c.uplink() == Some(Uplink::A)), "p1 on A");
    assert!(local(2039)?.iter().all(|c| c.uplink() == Some(Uplink::A)), "p39 on A");
    assert!(local(2038)?.iter().all(|c| c.uplink() == Some(Uplink::B)), "p38 on B");
    under_traffic(&[2001, 2038, 2039], &|| f.reload_with(&all(true)), &|_| {
        vec![Uplink::A, Uplink::B]
    })?;
    assert!(local(2001)?.iter().all(|c| c.uplink() == Some(Uplink::B)), "p1 on B");
    assert!(local(2038)?.iter().all(|c| c.uplink() == Some(Uplink::A)), "p38 on A");
    assert!(
        !polywan_rules(&t, fam)?.iter().any(|r| r.starts_with("1468:")),
        "the guard is gone"
    );
    f.stop()?;
    Ok(())
}

/// The selected members, tier and reason of selection `key` in `fam`.
fn selection_of(
    f: &polywan::Polywan,
    key: &str,
    fam: Family,
) -> Result<(Vec<String>, serde_json::Value, serde_json::Value)> {
    let s = f.status()?;
    let sel = selected(&s, key, fam);
    let mut m: Vec<String> = sel["members"]
        .as_array()
        .map(|m| m.iter().filter_map(|m| m.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    m.sort_unstable();
    Ok((m, sel["tier"].clone(), sel["reason"].clone()))
}

/// Waits until selection `key` selects `members` in tier `tier` in `fam`.
fn wait_tier(t: &Topology, f: &polywan::Polywan, key: &str, fam: Family, tier: u64, members: &[&str]) -> Result<()> {
    t.wait_for(
        &format!("{key} {fam}: tier {tier} {members:?}"),
        Duration::from_secs(15),
        || {
            let (m, tr, reason) = selection_of(f, key, fam)?;
            Ok(m == members && tr == tier && reason == "healthy")
        },
    )
    .map(drop)
    .with_context(|| format!("{key} {fam}: {:?}", selection_of(f, key, fam)))
}

/// AS-60 (FR-SEL-1, §4.4), a member without IPv6 in the first tier, both
/// families: C enables IPv4 only. Strategy `c-first` (`[["c"], ["b"]]`):
/// IPv4 selects C in the first tier, IPv6 has no candidate there and
/// selects B in the second. Strategy `ac` (`[["a", "c"], ["b"]]`): IPv4
/// balances over A and C, IPv6 selects A alone in the first tier. The
/// forwarded policies naming them carry no `family` (both families) and
/// connections of each family follow their family's selection.
#[test]
#[ignore = "needs root and network namespaces"]
fn as60b_an_ipv4_only_member_leaves_ipv6_to_the_next_tier() -> Result<()> {
    let t = build();
    let ups = [
        polywan::UplinkSpec::new(Uplink::A),
        polywan::UplinkSpec::new(Uplink::B),
        polywan::UplinkSpec::new(Uplink::C).priority(None).ipv4_only(),
    ];
    let rules = format!(
        "[[strategy]]\nname = \"c-first\"\ntiers = [[\"c\"], [\"b\"]]\n\
         [[strategy]]\nname = \"ac\"\ntiers = [[\"a\", \"c\"], [\"b\"]]\n\
         [[policy]]\nname = \"to-c-first\"\nprotocol = \"tcp\"\ndestination_port = {TCP_PORT}\nstrategy = \"c-first\"\n\
         [[policy]]\nname = \"to-ac\"\nprotocol = \"tcp\"\ndestination_port = {TCP_PORT_HTTPS}\nstrategy = \"ac\"\n"
    );
    let f = t.start_polywan(&polywan::config(&ups, &Family::ALL, &HealthSpec::fast(), "", &rules))?;
    f.wait_installed(&t)?;
    for fam in Family::ALL {
        wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    }
    wait_tier(&t, &f, "c-first", Family::V4, 1, &["c"])?;
    wait_tier(&t, &f, "c-first", Family::V6, 2, &["b"])?;
    wait_tier(&t, &f, "ac", Family::V4, 1, &["a", "c"])?;
    wait_tier(&t, &f, "ac", Family::V6, 1, &["a"])?;
    let on = |fam: Family, port: u16| {
        t.connect_to(
            Node::Client,
            &servers(fam, 1, 20, port),
            20,
            false,
            Duration::from_secs(2),
        )
    };
    let share = |r: &[testbed::traffic::ConnResult], u: Uplink| tally(r).get(&Some(u)).copied().unwrap_or(0);
    let r = on(Family::V4, TCP_PORT)?;
    assert_eq!(share(&r, Uplink::C), 20, "c-first, IPv4 on C: {:?}", tally(&r));
    let r = on(Family::V6, TCP_PORT)?;
    assert_eq!(
        share(&r, Uplink::B),
        20,
        "c-first, IPv6 on the next tier's B: {:?}",
        tally(&r)
    );
    let r = on(Family::V4, TCP_PORT_HTTPS)?;
    assert!(
        share(&r, Uplink::A) > 0 && share(&r, Uplink::C) > 0 && share(&r, Uplink::A) + share(&r, Uplink::C) == 20,
        "ac, IPv4 over A and C: {:?}",
        tally(&r)
    );
    let r = on(Family::V6, TCP_PORT_HTTPS)?;
    assert_eq!(share(&r, Uplink::A), 20, "ac, IPv6 on A alone: {:?}", tally(&r));
    Ok(())
}

/// AS-54 (FR-CFG-13, INV-3, INV-4), policy families with IPv6 managed
/// through A and B: C enables IPv4 only, and two forwarded policies without
/// `family` name it, a terminal one (TCP 443, `fallback = "block"`) and a
/// falling-through one (the echo port). IPv4 connections of both leave
/// through C. In IPv6 the selection has no member (status reason `empty`):
/// the terminal policy's connections are rejected, nothing of them
/// leaving through any uplink, and the falling-through policy's take the
/// default stage (balanced over A and B). The contradictory and unsupported
/// cases are refused by `config::tests::as54_*`.
#[test]
#[ignore = "needs root and network namespaces"]
fn as54_family_less_policies_over_an_ipv4_only_member() -> Result<()> {
    let t = build();
    let ups = [
        polywan::UplinkSpec::new(Uplink::A),
        polywan::UplinkSpec::new(Uplink::B),
        polywan::UplinkSpec::new(Uplink::C).priority(None).ipv4_only(),
    ];
    let rules = format!(
        "[[policy]]\nname = \"term\"\nprotocol = \"tcp\"\ndestination_port = {TCP_PORT_HTTPS}\nuplink = \"c\"\nfallback = \"block\"\n\
         [[policy]]\nname = \"fall\"\nprotocol = \"tcp\"\ndestination_port = {TCP_PORT}\nuplink = \"c\"\n"
    );
    let f = t.start_polywan(&polywan::config(&ups, &Family::ALL, &HealthSpec::fast(), "", &rules))?;
    f.wait_installed(&t)?;
    for fam in Family::ALL {
        wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    }
    wait_tier(&t, &f, "uplink:c", Family::V4, 1, &["c"])?;
    let (m, _, reason) = selection_of(&f, "uplink:c", Family::V6)?;
    assert!(m.is_empty() && reason == "empty", "uplink:c in IPv6: {m:?} {reason}");
    let on = |fam: Family, port: u16| {
        t.connect_to(
            Node::Client,
            &servers(fam, 1, 20, port),
            20,
            false,
            Duration::from_secs(2),
        )
    };
    let share = |r: &[testbed::traffic::ConnResult], u: Uplink| tally(r).get(&Some(u)).copied().unwrap_or(0);
    for port in [TCP_PORT_HTTPS, TCP_PORT] {
        let r = on(Family::V4, port)?;
        assert_eq!(share(&r, Uplink::C), 20, "IPv4, port {port}, on C: {:?}", tally(&r));
    }
    counter(
        &t,
        "term6",
        &format!("meta nfproto ipv6 oifname {{ \"wana\", \"wanb\", \"ppp0\" }} tcp dport {TCP_PORT_HTTPS}"),
    )?;
    assert_rejected(&on(Family::V6, TCP_PORT_HTTPS)?);
    assert_eq!(
        counter_value(&t, "term6")?,
        0,
        "nothing of the terminal policy's IPv6 leaves"
    );
    let r = on(Family::V6, TCP_PORT)?;
    assert!(
        r.iter().all(|c| c.outcome == Outcome::Ok)
            && share(&r, Uplink::A) > 0
            && share(&r, Uplink::B) > 0
            && share(&r, Uplink::A) + share(&r, Uplink::B) == 20,
        "the falling-through policy's IPv6 balanced over A and B: {:?}",
        tally(&r)
    );
    Ok(())
}

per_family!(as61a_a_user_policy_with_selectors_routes_what_it_matches);

/// AS-61 (FR-POL-5, INV-2, INV-4), a non-terminal `user` policy with
/// destination, protocol and port selectors: user 1001's TCP connections
/// to servers 160–175 on the echo port go through B, over A, B and the
/// point-to-point C; each selector left unmatched with the others kept
/// (another port, another destination, another user; UDP to the same
/// destinations and port, counted at the providers) leaves them balanced
/// over more than one member.
/// Connections bound to A's address or to wana take their binding. An
/// established connection keeps B while a reload moves the selection to
/// C, whose new connections take C; with C's probes failing (C out of the
/// active set) the selection is empty and the policy falls through to
/// balancing (A and B). The 39
/// slots are AS-78's (first and last exercised there); the 40th local
/// policy is refused by `config::tests::as55_local_policy_capacity`; the
/// group policies are m11's.
fn as61a_a_user_policy_with_selectors_routes_what_it_matches(fam: Family) -> Result<()> {
    let t = build();
    let prefix = match fam {
        Family::V4 => format!("{}/28", testbed::plan::server(fam, 160)),
        Family::V6 => format!("{}/124", testbed::plan::server(fam, 160)),
    };
    let policy = |uplink: &str| {
        format!(
            "[[policy]]\nname = \"mail\"\nscope = \"local\"\nuser = 1001\ndestination = \"{prefix}\"\nprotocol = \"tcp\"\ndestination_port = {TCP_PORT}\nuplink = \"{uplink}\"\n"
        )
    };
    let config = |uplink: &str| polywan::config(&abc(), stack_families(fam), &HealthSpec::fast(), "", &policy(uplink));
    let mut f = t.start_polywan(&config("b"))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["ppp0", "wana", "wanb"], Duration::from_secs(10))?;
    let user = |uid: u32| testbed::Local {
        uid,
        gid: uid,
        cgroup: None,
    };
    let unbound = testbed::agent::Binding::default();
    let conns = |uid: u32, dsts: &[String], udp: bool, b: &testbed::agent::Binding| {
        t.connect_as(Node::Router, &user(uid), dsts, 10, udp, Duration::from_secs(2), b)
    };
    let all_through = |r: &[testbed::traffic::ConnResult], u: Uplink| {
        r.iter().all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(u))
    };
    // Balanced: every connection succeeds through a member, and more than
    // one member carries them (ten destinations over three members: all on
    // one by chance is 3 × 3^-10).
    let spread = |r: &[testbed::traffic::ConnResult], members: &[Uplink]| {
        let used: std::collections::BTreeSet<Uplink> = r.iter().filter_map(|c| c.uplink()).collect();
        r.iter()
            .all(|c| c.outcome == Outcome::Ok && c.uplink().is_some_and(|u| members.contains(&u)))
            && used.len() > 1
    };
    let all = [Uplink::A, Uplink::B, Uplink::C];
    let matching = servers(fam, 160, 10, TCP_PORT);

    // Matching connections through the selection; each other selector
    // unmatched, the rest as the policy's.
    let r = conns(1001, &matching, false, &unbound)?;
    assert!(all_through(&r, Uplink::B), "matching through B: {:?}", tally(&r));
    let unmatched = [
        ("another port", 1001, servers(fam, 160, 10, TCP_PORT_HTTPS)),
        ("another destination", 1001, servers(fam, 180, 10, TCP_PORT)),
        ("another user", 1002, matching.clone()),
    ];
    for (what, uid, dsts) in &unmatched {
        let r = conns(*uid, dsts, false, &unbound)?;
        assert!(spread(&r, &all), "{what}: balanced: {:?}", tally(&r));
    }
    // UDP to the policy's destinations and port, where no server answers:
    // counted where each provider receives them.
    for (u, p) in [
        (Uplink::A, Node::IspA),
        (Uplink::B, Node::IspB),
        (Uplink::C, Node::IspC),
    ] {
        t.ns(p).nft(&format!(
            "table inet t_as61 {{\n  counter c {{}}\n  chain pre {{\n    type filter hook prerouting priority -500; policy accept;\n    {} daddr {prefix} udp dport {TCP_PORT} counter name c\n  }}\n}}\n",
            ip(fam)
        ))
        .with_context(|| format!("{u:?}'s counter"))?;
    }
    let _ = conns(1001, &matching, true, &unbound)?;
    let udp: Vec<u64> = [Node::IspA, Node::IspB, Node::IspC]
        .iter()
        .map(|p| t.ns(*p).counter("inet", "t_as61", "c"))
        .collect::<Result<_>>()?;
    assert!(
        udp.iter().sum::<u64>() >= 10 && udp.iter().filter(|n| **n > 0).count() > 1,
        "UDP: balanced, per provider A, B, C: {udp:?}"
    );

    // Bound connections take their binding.
    let a_addr: std::net::IpAddr = address(&t, fam, Uplink::A)?.parse()?;
    for (what, b) in [
        (
            "A's address",
            testbed::agent::Binding {
                source: Some(a_addr),
                device: None,
            },
        ),
        (
            "wana",
            testbed::agent::Binding {
                source: None,
                device: Some("wana".to_owned()),
            },
        ),
    ] {
        let r = conns(1001, &matching, false, &b)?;
        assert!(all_through(&r, Uplink::A), "bound to {what}: {:?}", tally(&r));
    }

    // An established connection keeps its path while the selection moves.
    let established = t.start_flow_as(
        Node::Router,
        &user(1001),
        std::net::SocketAddr::new(testbed::plan::server(fam, 165), TCP_PORT),
        Duration::from_millis(50),
    )?;
    f.reload_with(&config("c"))?;
    t.wait_for("new matching connections through C", Duration::from_secs(10), || {
        Ok(all_through(&conns(1001, &matching, false, &unbound)?, Uplink::C))
    })?;
    std::thread::sleep(Duration::from_secs(2));
    let report = established.stop()?;
    assert_eq!(
        report.uplink(),
        Some(Uplink::B),
        "the established connection kept B: {report:?}"
    );
    assert!(report.continuous(Duration::from_secs(1)), "{report:?}");

    // The selection empty: the policy falls through to balancing, over
    // the policy's sixteen destinations (all on one of two members by
    // chance: 2 × 2^-16).
    t.drop_probe_echoes(Uplink::C, 1)?;
    wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(10))?;
    let r = t.connect_as(
        Node::Router,
        &user(1001),
        &servers(fam, 160, 16, TCP_PORT),
        16,
        false,
        Duration::from_secs(2),
        &unbound,
    )?;
    assert!(
        spread(&r, &[Uplink::A, Uplink::B]),
        "falling through to A and B: {:?}",
        tally(&r)
    );
    f.stop()?;
    Ok(())
}

per_family!(as62a_a_terminal_user_policy_keeps_off_other_lines);

/// AS-62 (FR-POL-6, INV-4), a terminal `user` policy: user 1001 to A with
/// `fallback = "block"`, over A, B and the point-to-point C. Its unbound
/// connections leave through A; bound to B's address, to wanb or to ppp0,
/// and to a destination on B's connected network, they are rejected (TCP
/// `ECONNREFUSED`, UDP `EPERM`); with the selection empty, IPv4's are
/// rejected by routing (`ENETUNREACH`) and IPv6's take the kernel's retry,
/// which leaves only through A (a member that health excluded, the
/// limit FR-POL-6 states) or is rejected; with A's path route withdrawn
/// as well, a retry with A's address meets its source guard. Counted on
/// the providers' side: nothing of user 1001 reaches B or C. User 1002
/// is not concerned.
fn as62a_a_terminal_user_policy_keeps_off_other_lines(fam: Family) -> Result<()> {
    const EPERM: i32 = 1;
    const ENETUNREACH: i32 = 101;
    const ECONNREFUSED: i32 = 111;
    let t = build();
    let policy = "[[policy]]\nname = \"u1\"\nscope = \"local\"\nuser = 1001\nuplink = \"a\"\nfallback = \"block\"\n";
    let f = t.start_polywan(&polywan::config(&abc(), &[fam], &HealthSpec::fast(), "", policy))?;
    f.wait_installed(&t)?;
    wait_members(&t, fam, &["ppp0", "wana", "wanb"], Duration::from_secs(10))?;
    let ipk = ip(fam);
    // An address on B's connected network: provider B's own (IPv4: B's
    // gateway; IPv6: its global address, the gateway being link-local).
    let gw_b = match fam {
        Family::V4 => gateway(&t, fam, Uplink::B)?,
        Family::V6 => "2001:db8:b:ffff::1".to_owned(),
    };
    // The providers' side: anything of the policy's destinations (test
    // servers 170 to 179, and B's gateway on its connected network) that
    // reaches B or C.
    let dsts = format!(
        "{ipk} daddr {{ {}-{}, {gw_b} }}",
        testbed::plan::server(fam, 170),
        testbed::plan::server(fam, 179)
    );
    for p in [Node::IspB, Node::IspC] {
        t.ns(p).nft(&format!(
            "table inet t_as62 {{\n  counter c {{}}\n  chain pre {{\n    type filter hook prerouting priority -500; policy accept;\n    {dsts} meta l4proto {{ tcp, udp }} counter name c\n  }}\n}}\n"
        ))?;
    }
    let reached = || -> Result<u64> {
        Ok(t.ns(Node::IspB).counter("inet", "t_as62", "c")? + t.ns(Node::IspC).counter("inet", "t_as62", "c")?)
    };
    let user = |uid: u32| testbed::Local {
        uid,
        gid: uid,
        cgroup: None,
    };
    let conns = |uid: u32, dsts: &[String], udp: bool, b: &testbed::agent::Binding| {
        t.connect_as(Node::Router, &user(uid), dsts, 10, udp, Duration::from_secs(2), b)
    };
    let to_servers = |udp: bool| servers(fam, 170, 10, if udp { testbed::plan::UDP_PORT } else { TCP_PORT });
    // A rejection by FR-POL-6's filter, as programs see it.
    let filtered = |udp: bool, c: &testbed::traffic::ConnResult| {
        if udp {
            c.errno == Some(EPERM)
        } else {
            c.outcome == Outcome::Refused && c.errno == Some(ECONNREFUSED)
        }
    };
    let unbound = testbed::agent::Binding::default();

    // Member egress, and another user balanced.
    for udp in [false, true] {
        let r = conns(1001, &to_servers(udp), udp, &unbound)?;
        assert!(
            r.iter().all(|c| c.uplink() == Some(Uplink::A)),
            "user 1001 through A: {:?}",
            tally(&r)
        );
        let others = servers(fam, 180, 10, if udp { testbed::plan::UDP_PORT } else { TCP_PORT });
        let r = conns(1002, &others, udp, &unbound)?;
        assert!(r.iter().all(|c| c.outcome == Outcome::Ok), "user 1002: {:?}", tally(&r));
    }
    assert_eq!(reached()?, 0, "user 1001 through A only");

    // Bound to a non-member's address and interfaces.
    let b_addr: std::net::IpAddr = address(&t, fam, Uplink::B)?.parse()?;
    let bindings = [
        ("B's address", Some(b_addr), None),
        ("wanb", None, Some("wanb")),
        ("ppp0", None, Some("ppp0")),
    ];
    for (what, source, device) in bindings {
        let b = testbed::agent::Binding {
            source,
            device: device.map(str::to_owned),
        };
        for udp in [false, true] {
            let r = conns(1001, &to_servers(udp), udp, &b)?;
            assert!(r.iter().all(|c| filtered(udp, c)), "bound to {what}, udp {udp}: {r:?}");
        }
    }
    // A destination on B's connected network, which the main table routes
    // through wanb (FR-POL-6: the policy's who loses it).
    let on_link = |udp: bool| {
        let port = if udp { testbed::plan::UDP_PORT } else { TCP_PORT };
        vec![std::net::SocketAddr::new(gw_b.parse().expect("an address on B's network"), port).to_string()]
    };
    for udp in [false, true] {
        let r = conns(1001, &on_link(udp), udp, &unbound)?;
        assert!(
            r.iter().all(|c| filtered(udp, c)),
            "B's connected network, udp {udp}: {r:?}"
        );
    }
    assert_eq!(reached()?, 0, "nothing bound or on-link reaches B or C");

    // The selection empty: A outside the active set (its probes fail, its
    // path still ready).
    let a_addr = address(&t, fam, Uplink::A)?;
    t.drop_probe_echoes(Uplink::A, 1)?;
    wait_members(&t, fam, &["ppp0", "wanb"], Duration::from_secs(10))?;
    // `through_a`: an IPv6 retry may still leave through A, the member
    // health excluded (FR-POL-6's limit); otherwise every connection is
    // rejected at once, by routing (`ENETUNREACH`) or by the filter.
    // What each connection showed: UDP or not, its source, outcome and errno.
    type Seen = Vec<(bool, String, Outcome, Option<i32>)>;
    let empty_selection = |what: &str, through_a: bool| -> Result<Seen> {
        let mut seen = Vec::new();
        for udp in [false, true] {
            for c in conns(1001, &to_servers(udp), udp, &unbound)? {
                let source = c.local.map(|l| l.ip().to_string()).unwrap_or_default();
                let routed = c.outcome == Outcome::Unreachable && c.errno == Some(ENETUNREACH);
                match fam {
                    Family::V4 => assert!(routed, "{what}: IPv4 rejected by routing: {c:?}"),
                    Family::V6 => assert!(
                        (through_a && c.outcome == Outcome::Ok && source == a_addr && c.uplink() == Some(Uplink::A))
                            || routed
                            || filtered(udp, &c),
                        "{what}: {c:?}"
                    ),
                }
                seen.push((udp, source, c.outcome, c.errno));
            }
        }
        eprintln!("{what} ({fam}): {seen:?}");
        assert_eq!(reached()?, 0, "{what}: nothing reaches B or C: {seen:?}");
        Ok(seen)
    };
    empty_selection("selection empty", true)?;
    if fam == Family::V6 {
        // A's path route withdrawn as well: a retry with A's address meets
        // A's source guard.
        t.router().sysctl(&["net.ipv6.conf.wana.accept_ra_defrtr=0"])?;
        t.router().ip("-6 route del default dev wana")?;
        t.wait_for("A's path route withdrawn", Duration::from_secs(3), || {
            Ok(path_route(&t, fam, 1001)?.is_empty())
        })?;
        empty_selection("selection empty, A without a route", false)?;
        // A without a global address: the retry selects another
        // interface's address, a non-member's (B or C: the filter) or the
        // downlink's (no source rule: routing).
        t.router()
            .sysctl(&["net.ipv6.conf.wana.autoconf=0", "net.ipv6.conf.wana.accept_ra=0"])?;
        t.router().ip("-6 addr flush dev wana scope global")?;
        let seen = empty_selection("selection empty, A without an address", false)?;
        assert!(
            seen.iter().all(|(_, source, ..)| source != &a_addr),
            "A's address is gone: {seen:?}"
        );
        // Not vacuous: some retries took a non-member's address and met the
        // filter (on cur, Linux 7.1, all of them: TCP refused, UDP EPERM).
        assert!(
            seen.iter().any(|(udp, _, outcome, errno)| if *udp {
                *errno == Some(EPERM)
            } else {
                *outcome == Outcome::Refused && *errno == Some(ECONNREFUSED)
            }),
            "no retry met the filter: {seen:?}"
        );
    }
    Ok(())
}

/// AS-62 (FR-POL-6), a terminal policy of uid 0: root to A with
/// `fallback = "block"`, over A, B and the point-to-point C, both families.
/// Online
/// `check-config` accepts the configuration, warns that the policy also
/// classifies the kernel's traffic and lists, on the policy, the
/// destinations it loses: B's connected networks of both families through
/// b, C's peer and network through c. Root's unbound connections leave
/// through A, bound to wanb they are rejected. What the router needs
/// passes: B's and C's probes (probe values) keep passing; an inbound
/// connection from provider B to B's address is answered; after B's link
/// goes down and up, its router solicitations, neighbour solicitations and
/// multicast listener reports reach provider B and B's IPv6 returns (mostly
/// multicast, which the filter returns for, and sent by the kernel's own
/// sockets, which no `user` selector matches: an end-to-end check);
/// DHCPv4's renewal through B, which `udhcpc` sends by unicast from B's
/// address (UDP 68 to 67), reaches B's server and renews the lease (the
/// filter's DHCP exception; the kernel test
/// `terminal_local_policy_spares_other_values_and_router_plumbing` checks
/// the exceptions and the probe, path and selection values one by one).
#[test]
#[ignore = "needs root and network namespaces"]
fn as62b_a_terminal_root_policy_keeps_the_routers_plumbing() -> Result<()> {
    const ECONNREFUSED: i32 = 111;
    let families = Family::ALL;
    let t = build();
    let policy = "[[policy]]\nname = \"root\"\nscope = \"local\"\nuser = 0\nuplink = \"a\"\nfallback = \"block\"\n";
    let f = t.start_polywan(&polywan::config(&abc(), &families, &HealthSpec::fast(), "", policy))?;
    f.wait_installed(&t)?;
    let members = |what: &str| -> Result<()> {
        for fam in families {
            wait_members(&t, fam, &["ppp0", "wana", "wanb"], Duration::from_secs(20))
                .with_context(|| format!("{what}, {fam}"))?;
        }
        Ok(())
    };
    members("B's and C's probes")?;
    // B's and C's paths, each family: when the last probe round ended,
    // and whether the path is up with that round passed.
    let passed = || -> Result<Vec<(String, String, bool)>> {
        let s = f.status()?;
        Ok(s["paths"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["uplink"] == "b" || p["uplink"] == "c")
            .map(|p| {
                (
                    format!(
                        "{}/{}",
                        p["uplink"].as_str().unwrap_or_default(),
                        p["family"].as_str().unwrap_or_default()
                    ),
                    p["probing"]["last_round"].as_str().unwrap_or_default().to_owned(),
                    p["state"] == "up" && p["probing"]["last_round_passed"] == true,
                )
            })
            .collect())
    };
    let first = passed()?;
    assert_eq!(first.len(), 4, "B's and C's paths: {first:?}");

    // Online check-config: accepted, the warning, and the destinations
    // lost, each finding naming the policy, the networks and the line.
    let out = f.cli_config(&["check-config", "--json"])?;
    let check: serde_json::Value = serde_json::from_slice(&out.stdout).with_context(|| polywan::output_text(&out))?;
    assert_eq!(check["result"], "accepted", "{check}");
    ::polywan::doc::testing::expect_code(&check, ::polywan::doc::Code::Uid0Policy);
    ::polywan::doc::testing::expect_code(&check, ::polywan::doc::Code::TerminalPolicyLostDestinations);
    let lost: Vec<&str> = check["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|x| {
            x["code"] == ::polywan::doc::Code::TerminalPolicyLostDestinations.as_str() && x["object"]["name"] == "root"
        })
        .filter_map(|x| x["summary"].as_str())
        .collect();
    // One finding per family and line.
    for (line, net) in [
        ("b", "100.64.0.0/24"),
        ("b", "2001:db8:b:ffff::/64"),
        ("c", "203.0.113.1/32"),
        ("c", "2001:db8:c:ffff::/64"),
    ] {
        assert!(
            lost.iter()
                .any(|s| s.ends_with(&format!(" through {line}")) && s.contains(net)),
            "{net} through {line}: {lost:?}"
        );
    }

    // The policy holds for root.
    let root = testbed::Local {
        uid: 0,
        gid: 0,
        cgroup: None,
    };
    let timeout = Duration::from_secs(2);
    for fam in families {
        let dsts = servers(fam, 170, 5, TCP_PORT);
        let r = t.connect_as(Node::Router, &root, &dsts, 5, false, timeout, &Default::default())?;
        assert!(
            r.iter().all(|c| c.uplink() == Some(Uplink::A)),
            "{fam}: root through A: {r:?}"
        );
        let wanb = testbed::agent::Binding {
            source: None,
            device: Some("wanb".into()),
        };
        let r = t.connect_as(Node::Router, &root, &dsts, 5, false, timeout, &wanb)?;
        assert!(
            r.iter()
                .all(|c| c.outcome == Outcome::Refused && c.errno == Some(ECONNREFUSED)),
            "{fam}: root bound to wanb: {r:?}"
        );
    }

    // An inbound connection to B's address, from provider B (B's IPv4
    // address is behind the provider's address translation), is answered:
    // the router's service stays reachable through B. (Its replies are not
    // in the original direction, so this does not show the restoration of
    // B's path value, which the kernel test's marked packets cover.)
    let _router_servers = serve_in(&t, Node::Router)?;
    for fam in families {
        let b = address(&t, fam, Uplink::B)?;
        let r = t.connect_to(Node::IspB, &[endpoint(&b, TCP_PORT)], 2, false, timeout)?;
        assert!(
            r.iter().all(|c| c.outcome == Outcome::Ok),
            "{fam}: inbound through B: {r:?}"
        );
    }

    // B's link down and up: solicitations and reports reach provider B.
    t.ns(Node::IspB).nft(
        "table inet t_as62 {\n  counter rs {}\n  counter ns {}\n  counter mld {}\n  counter dhcp {}\n  chain pre {\n    type filter hook prerouting priority -500; policy accept;\n    icmpv6 type nd-router-solicit counter name rs\n    icmpv6 type nd-neighbor-solicit counter name ns\n    icmpv6 type mld2-listener-report counter name mld\n    ip daddr 100.64.0.1 udp sport 68 udp dport 67 counter name dhcp\n  }\n}\n",
    )?;
    let seen = |name| provider_counter(&t, Node::IspB, "inet", "t_as62", name);
    t.router_link(Uplink::B, false)?;
    std::thread::sleep(Duration::from_millis(500));
    t.router_link(Uplink::B, true)?;
    t.wait_for("B's solicitations and reports", Duration::from_secs(15), || {
        Ok(seen("rs")? > 0 && seen("ns")? > 0 && seen("mld")? > 0)
    })?;
    wait_members(&t, Family::V6, &["ppp0", "wana", "wanb"], Duration::from_secs(30)).context("B's IPv6 back")?;

    // DHCPv4's renewal through B (it also restores B's default route,
    // which the link's going down removed).
    let done = t.dir().join("udhcpc-wanb.done");
    let renewals = || std::fs::read_to_string(&done).map_or(0, |s| s.lines().count());
    let lines = || std::fs::read_to_string(&done).unwrap_or_default();
    let (before, unicast) = (renewals(), seen("dhcp")?);
    t.dhcp_renew(Uplink::B)?;
    t.wait_for("B's lease renewed by unicast", Duration::from_secs(10), || {
        Ok(seen("dhcp")? > unicast && renewals() > before)
    })?;
    assert!(
        lines().lines().skip(before).any(|l| l == "renew"),
        "the renewal applied: {}",
        lines()
    );
    members("after the renewal")?;
    // B's and C's probes still pass: each path completes a round after
    // the first reading, passed, and is up.
    t.wait_for("B's and C's probes passing", Duration::from_secs(10), || {
        let last = passed()?;
        Ok(first.iter().all(|(path, before, _)| {
            last.iter()
                .any(|(p, ended, ok)| p == path && ended.as_str() > before.as_str() && *ok)
        }))
    })
    .with_context(|| format!("first {first:?}, now {:?}", passed().unwrap_or_default()))?;
    Ok(())
}

// ------------------------------------------------- the core's kill switch

/// The core's kill-switch configuration: the kill
/// switch on, overlay wg0 declared and absent (FR-CFG-16, so FR-KS-1's
/// withdrawn state: nothing leaves directly but the exceptions), the local
/// network allowed, a forwarded TCP and UDP policy to A and a local policy
/// of user 1001 to B (FR-KS-4).
fn ks_core_config(families: &[Family]) -> String {
    let mut extra = String::from("[[overlay]]\ninterface = \"wg0\"\n");
    for f in families {
        for (name, protocol, port) in [
            ("web", "tcp", TCP_PORT_HTTPS),
            ("sink", "udp", testbed::plan::UDP_SINK_PORT),
        ] {
            extra += &format!(
                "[[policy]]\nname = \"{name}-a-{f}\"\nfamily = \"{f}\"\nuplink = \"a\"\nfallback = \"block\"\nprotocol = \"{protocol}\"\ndestination_port = {port}\n"
            );
        }
    }
    extra += "[[policy]]\nname = \"user-b\"\nscope = \"local\"\nuser = 1001\nuplink = \"b\"\nfallback = \"block\"\n";
    polywan::config(
        &ab(),
        families,
        &HealthSpec::fast(),
        "overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = true",
        &extra,
    )
}

/// A private network on A's link (FR-KS-12): provider A holds its first
/// address, the router only an on-link route through wana, so that the
/// uplink's own addresses and discovery stay as they are.
const KS_LOCAL: [(Family, &str, &str); 2] = [(Family::V4, "10.71.0", "24"), (Family::V6, "fd71:", "64")];

/// The provider's address on A's private network.
fn ks_local_peer(fam: Family) -> String {
    match fam {
        Family::V4 => "10.71.0.1".into(),
        Family::V6 => "fd71::1".into(),
    }
}

/// Starts the daemon with a private network on A's link, which the
/// kill switch derives as A's local network (FR-KS-12).
fn ks_core_start(t: &Topology, config: &str, families: &[Family]) -> Result<polywan::Polywan> {
    for (fam, prefix, len) in KS_LOCAL.iter().filter(|(f, ..)| families.contains(f)) {
        let (peer, net) = match fam {
            Family::V4 => (format!("{prefix}.1/{len}"), format!("{prefix}.0/{len}")),
            Family::V6 => (format!("{prefix}:1/{len}"), format!("{prefix}:/{len}")),
        };
        let nodad = if *fam == Family::V6 { " nodad" } else { "" };
        t.ns(Node::IspA).ip(&format!("addr add {peer} dev wan{nodad}"))?;
        t.router().ip(&format!("route add {net} dev wana"))?;
    }
    let mut f = t.prepare_polywan(config)?;
    f.start(t)?;
    f.wait_installed(t)?;
    Ok(f)
}

/// Every attempt failed, within 1 s (AS-68: new local TCP and UDP fail
/// within 1 s, downlink hosts receive a reset or an ICMP error).
fn assert_blocked(r: &[testbed::traffic::ConnResult], what: &str) {
    assert!(all_blocked(r), "{what}: {r:?}");
}

/// Whether every attempt failed within 1 s (AS-68's prompt failure).
fn all_blocked(r: &[testbed::traffic::ConnResult]) -> bool {
    r.iter()
        .all(|c| c.outcome != Outcome::Ok && c.outcome != Outcome::Timeout && c.millis < 1000)
}

/// The core's kill-switch subset of AS-68, AS-97
/// and AS-45(a), in the withdrawn state (wg0 declared and absent), both
/// families: unpoliced forwarded and router flows, unbound, bound to an
/// uplink's address or interface, and ICMP echo are rejected at once and
/// never reach a provider; the exceptions pass: replies of inbound
/// connections (INV-5), the ICMP error for an inbound datagram, probes
/// (the paths stay up, INV-6), neighbour discovery after a flush, policy
/// flows forwarded and local (FR-KS-4), the on-link local network but not
/// its DNS (FR-KS-12, AS-97). Negative controls: an administrator's `drop`
/// on an authorised flow stays effective, an untracked datagram of an
/// authorised flow is dropped, a foreign label bit beside PolyWAN's is
/// preserved and the flow still authorised. The other cases (overlay
/// states, transports, windows, derived local networks) are in m5.
#[test]
#[ignore = "needs root and network namespaces"]
fn ks_core_withdrawn_state_passes_only_the_exceptions() -> Result<()> {
    use testbed::agent::Binding;
    use testbed::traffic::PingOutcome;
    let t = build();
    let families = Family::ALL;
    let f = ks_core_start(&t, &ks_core_config(&families), &families)?;
    let _router_servers = serve_in(&t, Node::Router)?;
    let mut egress = t.capture_uplinks()?;
    let r = t.router();
    let timeout = Duration::from_secs(2);
    for fam in families {
        // Probes pass: both paths become and stay up.
        wait_members(&t, fam, &["wana", "wanb"], Duration::from_secs(15))?;
        let mark = egress.mark()?;
        let dsts = servers(fam, 1, 3, TCP_PORT);
        assert_blocked(&t.connect_to(Node::Client, &dsts, 3, false, timeout)?, "forwarded TCP");
        let udp = servers(fam, 1, 3, testbed::plan::UDP_PORT);
        assert_blocked(&t.connect_to(Node::Client, &udp, 3, true, timeout)?, "forwarded UDP");
        assert_blocked(&t.connect_to(Node::Router, &dsts, 3, false, timeout)?, "router TCP");
        assert_blocked(&t.connect_to(Node::Router, &udp, 3, true, timeout)?, "router UDP");
        let source = t.uplink_address(Uplink::A, fam)?.context("A's address")?;
        let bound = Binding {
            source: Some(source),
            device: None,
        };
        assert_blocked(
            &t.connect_bound(Node::Router, &dsts, 3, false, timeout, &bound)?,
            "bound to A's address",
        );
        let bound = Binding {
            source: None,
            device: Some("wanb".into()),
        };
        assert_blocked(
            &t.connect_bound(Node::Router, &dsts, 3, false, timeout, &bound)?,
            "bound to wanb",
        );
        assert_ne!(t.ping(Node::Router, testbed::plan::server(fam, 1))?, PingOutcome::Reply);
        assert_ne!(t.ping(Node::Client, testbed::plan::server(fam, 1))?, PingOutcome::Reply);
        std::thread::sleep(Duration::from_millis(300));
        // The family's packets only: the previous family's authorised flows
        // may still be closing.
        let seen: Vec<_> = egress
            .since(&mark)?
            .into_iter()
            .filter(|(_, p)| p.dst.is_some_and(|d| Family::of(d) == fam))
            .collect();
        no_server_traffic(&seen, &format!("{fam}: unpoliced flows"));
        // The forwarded flows take the uplinks the kernel's multipath hash
        // gives them (on Ubuntu 26.04's 7.0 all of them can take B): the
        // forward stage is counted on either; the router's flows include
        // one bound to each uplink.
        let forwarded = r.counter("inet", "polywan", &format!("ks_forward_1_{fam}"))?
            + r.counter("inet", "polywan", &format!("ks_forward_2_{fam}"))?;
        assert!(forwarded > 0, "{fam}: forward stage");
        for id in [1, 2] {
            let name = format!("ks_output_{id}_{fam}");
            assert!(r.counter("inet", "polywan", &name)? > 0, "{name}");
        }

        // Authorised flows: the forwarded policy through A, the local one
        // through B.
        let web = servers(fam, 4, 5, TCP_PORT_HTTPS);
        let c = t.connect_to(Node::Client, &web, 5, false, timeout)?;
        assert_eq!(
            tally(&c).get(&Some(Uplink::A)),
            Some(&5),
            "{fam}: forwarded policy {c:?}"
        );
        let user = testbed::Local {
            uid: 1001,
            gid: 1001,
            cgroup: None,
        };
        let c = t.connect_as(Node::Router, &user, &dsts, 3, false, timeout, &Default::default())?;
        assert_eq!(tally(&c).get(&Some(Uplink::B)), Some(&3), "{fam}: local policy {c:?}");

        // Replies: an inbound connection to the router completes; the ICMP
        // error for an inbound datagram to a closed port leaves.
        let inbound = [endpoint(&source.to_string(), TCP_PORT)];
        let c = t.connect_to(Node::Inet, &inbound, 2, false, timeout)?;
        assert!(c.iter().all(|c| c.outcome == Outcome::Ok), "{fam}: inbound {c:?}");
        let closed = [endpoint(&source.to_string(), 7999)];
        let c = t.connect_to(Node::Inet, &closed, 1, true, timeout)?;
        assert_eq!(
            c[0].outcome,
            Outcome::Refused,
            "{fam}: the port unreachable error {c:?}"
        );

        // Neighbour discovery (IPv6) or address resolution after a flush,
        // for an authorised flow.
        let resolution = |p: &testbed::capture::Packet| match fam {
            Family::V4 => p.kind == testbed::capture::Kind::Arp,
            Family::V6 => p.icmp_type == Some(135),
        };
        // What the provider sends right after a flush (a solicitation, a
        // Router Advertisement) tells the router the gateway's address,
        // which it then has no reason to ask for: flushed again.
        let mut seen = Vec::new();
        for _ in 0..5 {
            let mark = egress.mark()?;
            r.ip(&format!("{} neigh flush dev wana", fam.flag()))?;
            let c = t.connect_to(Node::Client, &web[..1], 1, false, timeout)?;
            assert_eq!(c[0].outcome, Outcome::Ok, "{fam}: after the flush {c:?}");
            seen = egress.since(&mark)?;
            if seen.iter().any(|(u, p)| *u == Uplink::A && resolution(p)) {
                break;
            }
        }
        assert!(
            seen.iter().any(|(u, p)| *u == Uplink::A && resolution(p)),
            "{fam}: {}",
            testbed::capture::listing(seen.iter().map(|(_, p)| p))
        );

        // The local network (AS-97): the provider's TCP ports and ICMP echo
        // on A's private on-link network pass, its DNS does not.
        let gw = ks_local_peer(fam);
        let mark = egress.mark()?;
        let local = format!("ks_local_1_{fam}");
        let before = r.counter("inet", "polywan", &local)?;
        t.connect_to(Node::Router, &[endpoint(&gw, 8080)], 1, false, timeout)?;
        let dns = t.connect_to(Node::Router, &[endpoint(&gw, 53)], 1, false, timeout)?;
        assert_eq!(
            dns[0].outcome,
            Outcome::Refused,
            "{fam}: DNS to the local network {dns:?}"
        );
        assert_eq!(
            t.ping(Node::Router, gw.parse()?)?,
            PingOutcome::Reply,
            "{fam}: echo to {gw}"
        );
        let seen = egress.since(&mark)?;
        let to_gw = |port: u16| {
            seen.iter()
                .any(|(u, p)| *u == Uplink::A && p.dst == gw.parse().ok() && p.dport == Some(port) && p.is_syn())
        };
        assert!(
            to_gw(8080) && !to_gw(53),
            "{fam}: {}",
            testbed::capture::listing(seen.iter().map(|(_, p)| p))
        );
        assert!(r.counter("inet", "polywan", &local)? > before, "{fam}: {local}");
    }

    // Negative controls (AS-68), IPv4.
    let fam = Family::V4;
    let web = servers(fam, 10, 1, TCP_PORT_HTTPS);
    // An administrator's `drop` on an authorised flow stays effective:
    // PolyWAN's exceptions return, they never accept.
    r.nft(&format!(
        "table inet admin {{\n  chain admin_forward {{\n    type filter hook forward priority 0; policy accept;\n    tcp dport {TCP_PORT_HTTPS} drop\n  }}\n}}\n"
    ))?;
    let c = t.connect_to(Node::Client, &web, 1, false, Duration::from_secs(1))?;
    assert_eq!(c[0].outcome, Outcome::Timeout, "the administrator's drop {c:?}");
    r.run("nft", ["delete", "table", "inet", "admin"])?;
    // A foreign label bit beside PolyWAN's: the flow stays authorised and
    // the bit stays.
    r.nft(
        "table inet foreign {\n  counter both {}\n  chain foreign_forward {\n    type filter hook forward priority 10; policy accept;\n    ct label set 120\n    ct label 120 ct label 65 counter name both\n  }\n}\n",
    )?;
    let c = t.connect_to(Node::Client, &web, 1, false, timeout)?;
    assert_eq!(c[0].outcome, Outcome::Ok, "beside a foreign label bit {c:?}");
    assert!(
        r.counter("inet", "foreign", "both")? > 0,
        "both label bits on the connection"
    );
    r.run("nft", ["delete", "table", "inet", "foreign"])?;
    // An untracked datagram of an authorised flow is dropped; tracked, it
    // passes.
    let sink = testbed::plan::server(fam, 11);
    let mark = egress.mark()?;
    t.udp_send(Node::Client, sink, 41000, 3, Duration::from_millis(5))?;
    std::thread::sleep(Duration::from_millis(300));
    let tracked = egress.since(&mark)?;
    assert_eq!(
        tracked
            .iter()
            .filter(|(u, p)| *u == Uplink::A && p.dst == Some(sink))
            .count(),
        3,
        "tracked: {}",
        testbed::capture::listing(tracked.iter().map(|(_, p)| p))
    );
    r.nft(&format!(
        "table inet raw {{\n  chain pre {{\n    type filter hook prerouting priority -300; policy accept;\n    udp dport {} notrack\n  }}\n}}\n",
        testbed::plan::UDP_SINK_PORT
    ))?;
    let mark = egress.mark()?;
    t.udp_send(Node::Client, sink, 41001, 3, Duration::from_millis(5))?;
    std::thread::sleep(Duration::from_millis(300));
    // Only the sink's: a late packet of an authorised flow above (a closing
    // ACK under load) may still leave meanwhile.
    let untracked = egress.since(&mark)?;
    assert!(
        !untracked.iter().any(|(_, p)| p.dst == Some(sink)),
        "untracked datagrams: {}",
        testbed::capture::listing(untracked.iter().map(|(_, p)| p))
    );
    r.run("nft", ["delete", "table", "inet", "raw"])?;
    drop(f);
    Ok(())
}

/// FR-OFL-5: a `firewall.nft_path` script that runs
/// `nft` as its child (no `exec`) commits under another process: with the
/// kill switch on, PolyWAN still recognises its own changes (no endless
/// replacement, no `kill_switch_compromised`), warns with
/// `nft_path_forks`, and still repairs a third party's deletion at once.
#[test]
#[ignore = "needs root and network namespaces"]
fn ks_core_nft_path_script_running_nft_as_a_child() -> Result<()> {
    let t = build();
    let families = [Family::V4];
    let nft = t.router().sh("command -v nft")?.trim().to_owned();
    let script = t.exec_dir()?.join("nft-child");
    std::fs::write(&script, format!("#!/bin/sh\n{nft} \"$@\"\nexit $?\n"))?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))?;
    let config = format!(
        "{}[firewall]\nnft_path = \"{}\"\n",
        ks_core_config(&families),
        script.display()
    );
    let mut f = ks_core_start(&t, &config, &families)?;
    let forks = |s: &serde_json::Value| {
        s["findings"]["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|x| x["code"] == ::polywan::doc::Code::NftPathForks.as_str())
    };
    t.wait_for(
        ::polywan::doc::Code::NftPathForks.as_str(),
        Duration::from_secs(15),
        || Ok(forks(&f.status()?)),
    )
    .with_context(|| f.log())?;
    std::thread::sleep(Duration::from_secs(3));
    let other = "changed by another process";
    assert!(!f.log().contains(other), "own changes read as another's:\n{}", f.log());
    let s = f.status()?;
    for reason in [
        ::polywan::doc::Code::KillSwitchCompromised.as_str(),
        ::polywan::doc::Code::OwnershipConflict.as_str(),
    ] {
        assert!(!s["status"]["reasons"].to_string().contains(reason), "{reason}: {s}");
    }
    ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::NftPathForks);
    // A third party's deletion is still another's, and repaired.
    let r = t.router();
    let since = f.log().len();
    r.sh("nft delete table inet polywan")?;
    // A deletion that lands while PolyWAN's own transaction runs is counted
    // as that transaction's (a forking script hides the committing
    // process); the transaction then fails on the missing table and its
    // immediate retry puts the table back (the load reproduction
    // on min, 2026-11-23: 1.2 s after its nft returned). Either way the
    // deletion is repaired.
    // An own nft transaction (not a read) failing on the missing table:
    // the offload installation's or an application's failure line, with
    // the missing object.
    let own_failed = |log: &str| {
        log.lines().any(|l| {
            l.contains("nft failed")
                && l.contains("No such file or directory")
                && (l.contains("could not be installed") || l.contains("apply_failed"))
        })
    };
    t.wait_for(
        "the deletion read as another's, or repaired by a failed own transaction",
        Duration::from_secs(5),
        || {
            let log = f.log();
            let back = r
                .output("nft", ["list", "table", "inet", "polywan"])
                .is_ok_and(|o| o.status.success());
            Ok(log.contains(other) || (back && own_failed(&log[since..])))
        },
    )
    .with_context(|| {
        let back = r
            .output("nft", ["list", "table", "inet", "polywan"])
            .is_ok_and(|o| o.status.success());
        let log = f.log();
        let tail: Vec<&str> = log.lines().rev().take(40).collect();
        format!(
            "the table back: {back}\nthe daemon's log, last lines:\n{}",
            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
        )
    })?;
    let read_as_other = f.log().contains(other);
    if !read_as_other {
        eprintln!("MEASURE the deletion landed during PolyWAN's own transaction, repaired by its retry");
    }
    t.wait_for("the table back", Duration::from_secs(3), || {
        Ok(r.output("nft", ["list", "table", "inet", "polywan"])?.status.success())
    })
    .with_context(|| f.log())?;
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        f.log().matches(other).count(),
        usize::from(read_as_other),
        "the repair itself is PolyWAN's:\n{}",
        f.log()
    );
    f.stop()?;
    Ok(())
}

/// The core's kill-switch subset of AS-45(a) (FR-KS-6): with an
/// IPv4-only configuration and global IPv6 addresses on the uplinks, IPv6
/// is blocked on them in both directions: forwarded and router flows are
/// rejected and never reach a provider, a new inbound connection to the
/// router never completes; IPv4 is unaffected. The status and
/// `check-config` messages are in m5.
#[test]
#[ignore = "needs root and network namespaces"]
fn ks_core_unmanaged_family_is_blocked() -> Result<()> {
    // The providers' Router Advertisement defaults route IPv6, forwarded
    // too: nothing of PolyWAN's routes it. Without line C: its `ppp0`,
    // not declared here, gets a default route of its own from its
    // provider's advertisements, and the kernel's choice among the equal
    // defaults sometimes sent the connections through it, outside the
    // kill switch, which covers the declared uplinks only (FR-KS-6;
    // reproduced under the gate's load, 2026-11-08).
    let t = build_with(testbed::topology::Options {
        ipv6_leak_sink: false,
        pppoe: false,
        ..Default::default()
    });
    t.router().sysctl_set("net.ipv6.conf.all.forwarding", "1")?;
    let f = ks_core_start(&t, &ks_core_config(&[Family::V4]), &[Family::V4])?;
    // Turning forwarding on purged the Router Advertisement defaults: the
    // next advertisements bring them back.
    for u in [Uplink::A, Uplink::B] {
        t.wait_for("the IPv6 default route back", Duration::from_secs(30), || {
            Ok(t.os_default_route(u, Family::V6)?.is_some())
        })?;
    }
    let _router_servers = serve_in(&t, Node::Router)?;
    let mut egress = t.capture_uplinks()?;
    let timeout = Duration::from_secs(2);
    let mark = egress.mark()?;
    let dsts = servers(Family::V6, 1, 3, TCP_PORT);
    // Where the connections' packets went, should they not be rejected:
    // the SYNs arriving from the LAN, the kill switch's forward rejects,
    // the resets sent back, the uplinks' packets.
    let r = t.router();
    r.nft(&format!(
        "table inet t_ks6 {{\n  counter syn {{}}\n  counter rst {{}}\n  chain pre {{\n    type filter hook prerouting priority -300; policy accept;\n    iifname \"lan\" ip6 daddr {} tcp flags syn counter name syn\n  }}\n  chain post {{\n    type filter hook postrouting priority 300; policy accept;\n    oifname \"lan\" ip6 saddr {} tcp flags rst counter name rst\n  }}\n}}\n",
        testbed::plan::SERVERS_V6,
        testbed::plan::SERVERS_V6,
    ))?;
    let ks6 = || -> Result<u64> {
        Ok(r.counter("inet", "polywan", "ks_forward_1_ipv6")? + r.counter("inet", "polywan", "ks_forward_2_ipv6")?)
    };
    let rejected = ks6()?;
    let forwarded = t.connect_to(Node::Client, &dsts, 3, false, timeout)?;
    if !all_blocked(&forwarded) {
        let routes = r.sh("ip -6 route show default; ip -6 rule show")?;
        anyhow::bail!(
            "forwarded IPv6: {forwarded:?}\nSYNs from the LAN {}, the kill switch's forward rejects {} (before {rejected}), resets to the LAN {}\nthe router's IPv6 default routes and rules:\n{routes}\npackets to the servers on the uplinks:\n{}",
            r.counter("inet", "t_ks6", "syn")?,
            ks6()?,
            r.counter("inet", "t_ks6", "rst")?,
            testbed::capture::listing(egress.since(&mark)?.iter().map(|(_, p)| p)),
        );
    }
    assert_blocked(&t.connect_to(Node::Router, &dsts, 3, false, timeout)?, "router IPv6");
    let web = servers(Family::V6, 4, 2, TCP_PORT_HTTPS);
    assert_blocked(
        &t.connect_to(Node::Client, &web, 2, false, timeout)?,
        "IPv6 to a policy's port",
    );
    std::thread::sleep(Duration::from_millis(300));
    no_server_traffic(&egress.since(&mark)?, "IPv6");
    let source = t.uplink_address(Uplink::A, Family::V6)?.context("A's IPv6 address")?;
    let inbound = [endpoint(&source.to_string(), TCP_PORT)];
    let c = t.connect_to(Node::Inet, &inbound, 1, false, Duration::from_secs(1))?;
    assert_eq!(c[0].outcome, Outcome::Timeout, "inbound IPv6 never completes {c:?}");
    // IPv4 unaffected: its policy flow passes.
    let c = t.connect_to(
        Node::Client,
        &servers(Family::V4, 4, 2, TCP_PORT_HTTPS),
        2,
        false,
        timeout,
    )?;
    assert_eq!(tally(&c).get(&Some(Uplink::A)), Some(&2), "IPv4 policy {c:?}");
    drop(f);
    Ok(())
}

/// AS-100 (FR-KS-6), the dedicated case: with an
/// IPv4-only configuration and the kill switch on, the undeclared PPPoE
/// line C gets an IPv6 default route of its own from its provider's
/// advertisements; the unmanaged-family tail keeps every forwarded and
/// router IPv6 connection to the internet off it (rejected at once,
/// nothing reaches any provider) and `kill_switch_unmanaged_default` names
/// ppp0. Then IPv6 is enabled on A and B by a reload: the managed family
/// has no tail and still sends nothing through ppp0 (its final guard).
/// AS-100's other cases: the metric tie, the site route, the bound socket,
/// the foreign rule after the tail, the transitions and cleanup are
/// `as100_ties_sites_bound_sockets_foreign_rules_and_transitions`, the
/// overlay transport `as100_an_overlay_with_an_ipv6_endpoint_connects_through_an_uplink`,
/// the exception sweep `as100_a_cached_exception_through_the_undeclared_line_is_deleted`;
/// the unit tests cover the transitions, the teardown and the sweep's
/// selection.
#[test]
#[ignore = "needs root and network namespaces"]
fn as100_an_unmanaged_family_is_blocked_on_undeclared_interfaces() -> Result<()> {
    let t = build_with(testbed::topology::Options {
        ipv6_leak_sink: false,
        ..Default::default()
    });
    let r = t.router();
    r.sysctl_set("net.ipv6.conf.all.forwarding", "1")?;
    let f = ks_core_start(&t, &ks_core_config(&[Family::V4]), &[Family::V4])?;
    // Turning forwarding on purged the advertisements' defaults: the next
    // advertisements bring them back, ppp0's included.
    for u in [Uplink::A, Uplink::B, Uplink::C] {
        t.wait_for("the IPv6 default route back", Duration::from_secs(30), || {
            Ok(t.os_default_route(u, Family::V6)?.is_some())
        })?;
    }
    let tail = || -> Result<Vec<String>> {
        Ok(polywan_rules(&t, Family::V6)?
            .into_iter()
            .filter(|l| l.starts_with("325"))
            .collect())
    };
    let _router_servers = serve_in(&t, Node::Router)?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let timeout = Duration::from_secs(2);
    let dsts = servers(Family::V6, 1, 3, TCP_PORT);
    // Router and forwarded IPv6 traffic runs continuously while ppp0's
    // preferred default arrives (a lower metric: the main table would then
    // choose it for every IPv6 destination), under capture.
    // The ICMPv6 counters that tell a late rejection's cause apart (an
    // error rate-limited, or dropped while the client's socket was busy):
    // a rare late rejection under two parallel suites (cur's gate, the
    // Pi) did not recur alone nor in 20 runs under CPU load (19j).
    let counters = |node: Node| {
        t.ns(node)
            .sh("nstat -az Icmp6OutDestUnreachs Icmp6InDestUnreachs Icmp6OutRateLimitHost TcpExtLockDroppedIcmps | tail -n +2 | awk '{printf \"%s=%s \", $1, $2}'")
            .unwrap_or_default()
    };
    let before = [counters(Node::Router), counters(Node::Client)];
    let start = Instant::now();
    let during = std::thread::scope(|sc| -> Result<Vec<(Node, u128, testbed::traffic::ConnResult)>> {
        let traffic = sc.spawn(|| -> Result<Vec<(Node, u128, testbed::traffic::ConnResult)>> {
            let mut seen = Vec::new();
            let end = Instant::now() + Duration::from_secs(3);
            while Instant::now() < end {
                for node in [Node::Client, Node::Router] {
                    let at = start.elapsed().as_millis();
                    let c = t.connect_to(node, &dsts, 3, false, Duration::from_millis(500))?;
                    seen.extend(c.into_iter().map(|c| (node, at, c)));
                }
            }
            Ok(seen)
        });
        std::thread::sleep(Duration::from_millis(500));
        r.ip("-6 route add default dev ppp0 metric 1")?;
        traffic.join().expect("the traffic thread")
    })?;
    let results: Vec<_> = during.iter().map(|(_, _, c)| c.clone()).collect();
    if !all_blocked(&results) {
        // Whether the late one left through a line first, then why.
        std::thread::sleep(Duration::from_millis(300));
        no_server_traffic(&egress.since(&mark)?, "while ppp0's default arrives");
        let late: Vec<_> = during
            .iter()
            .filter(|(_, _, c)| !all_blocked(std::slice::from_ref(c)))
            .collect();
        anyhow::bail!(
            "while ppp0's default arrives (route added at 500 ms), {} of {} not rejected at once: {late:?}\ncounters before: router {}, client {}\nafter: router {}, client {}",
            late.len(),
            during.len(),
            before[0],
            before[1],
            counters(Node::Router),
            counters(Node::Client)
        );
    }
    let blocked = |what: &str| -> Result<()> {
        let forwarded = t.connect_to(Node::Client, &dsts, 3, false, timeout)?;
        let router = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
        if !all_blocked(&forwarded) || !all_blocked(&router) {
            anyhow::bail!(
                "{what}: forwarded {forwarded:?}, router {router:?}\nIPv6 defaults and rules:\n{}\n{}",
                r.sh("ip -6 route show default; ip -6 rule show")?,
                f.log()
            );
        }
        Ok(())
    };
    blocked("IPv6 not managed")?;
    std::thread::sleep(Duration::from_millis(300));
    no_server_traffic(&egress.since(&mark)?, "IPv6 not managed");
    let rules = tail()?;
    assert!(
        rules.iter().any(|l| l.starts_with("32500:") && l.contains("nop"))
            && rules
                .iter()
                .any(|l| l.starts_with("32502:") && l.contains("suppress_prefixlength 7"))
            && rules
                .iter()
                .any(|l| l.starts_with("32503:") && l.contains("unreachable")),
        "the tail: {rules:?}\n{}",
        r.sh("ip -6 rule show")?
    );
    // The explanation, naming ppp0 and IPv6.
    t.wait_for(
        ::polywan::doc::Code::KillSwitchUnmanagedDefault.as_str(),
        Duration::from_secs(20),
        || {
            let s = f.status()?;
            Ok(
                finding(&s, ::polywan::doc::Code::KillSwitchUnmanagedDefault).is_some_and(|x| {
                    let x = x.to_string();
                    x.contains("ppp0") && x.contains("IPv6")
                }),
            )
        },
    )
    .with_context(|| f.status().map(|s| s.to_string()).unwrap_or_default())?;
    ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::KillSwitchUnmanagedDefault);
    // IPv6 managed: the tail goes, nothing leaves through ppp0 either.
    f.reload_with(&ks_core_config(&[Family::V4, Family::V6]))?;
    t.wait_for("the tail removed", Duration::from_secs(30), || Ok(tail()?.is_empty()))?;
    let mark = egress.mark()?;
    let forwarded = t.connect_to(Node::Client, &dsts, 3, false, timeout)?;
    let router = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    std::thread::sleep(Duration::from_millis(300));
    let seen = egress.since(&mark)?;
    // Nothing reached a provider, C (ppp0) included.
    no_server_traffic(
        &seen,
        &format!("IPv6 managed, overlay absent: forwarded {forwarded:?}, router {router:?}"),
    );
    drop(f);
    Ok(())
}

/// AS-100's exception case (FR-KS-6): an IPv6 path MTU exception cached
/// under the undeclared line's preferred default before PolyWAN starts
/// (provider C sends the router a Packet Too Big for a server) passes the
/// tail's suppressing lookup as a /128; PolyWAN deletes it once the kill
/// switch's artifacts are installed, and that destination is then blocked
/// like the others.
#[test]
#[ignore = "needs root and network namespaces"]
fn as100_a_cached_exception_through_the_undeclared_line_is_deleted() -> Result<()> {
    let t = build_with(testbed::topology::Options {
        ipv6_leak_sink: false,
        ..Default::default()
    });
    let r = t.router();
    t.wait_for("ppp0's IPv6 default route", Duration::from_secs(30), || {
        Ok(t.os_default_route(Uplink::C, Family::V6)?.is_some())
    })?;
    r.ip("-6 route add default dev ppp0 metric 1")?;
    let own = r.sh("ip -6 -o addr show dev ppp0 scope global | awk '{print $4}' | cut -d/ -f1 | head -1")?;
    let own = own.trim();
    anyhow::ensure!(!own.is_empty(), "ppp0's global IPv6 address");
    let server = servers(Family::V6, 1, 1, TCP_PORT)[0].clone();
    let dst = testbed::plan::server(Family::V6, 1).to_string();
    // A Packet Too Big about an echo from the router to the server.
    t.ns(Uplink::C.provider()).sh(&format!(
        r#"python3 - <<'EOF'
import socket, struct
src, dst = "{own}", "{dst}"
a = lambda x: socket.inet_pton(socket.AF_INET6, x)
inner = struct.pack("!IHBB", 6 << 28, 8, 58, 64) + a(src) + a(dst) + struct.pack("!BBHHH", 128, 0, 0, 1, 1)
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.sendto(struct.pack("!BBHI", 2, 0, 0, 1300) + inner, (src, 0))
EOF"#
    ))?;
    let cached = || -> Result<bool> { Ok(r.sh("ip -6 route show cache")?.contains(&dst)) };
    t.wait_for("the exception cached", Duration::from_secs(3), cached)
        .with_context(|| {
            r.sh("ip -6 route show cache; ip -6 route show default")
                .unwrap_or_default()
        })?;
    let f = ks_core_start(&t, &ks_core_config(&[Family::V4]), &[Family::V4])?;
    t.wait_for("the exception deleted", Duration::from_secs(30), || Ok(!cached()?))
        .with_context(|| format!("{}\n{}", r.sh("ip -6 route show cache").unwrap_or_default(), f.log()))?;
    f.wait_log(&t, "deleted the cached IPv6 routes to", 1, Duration::from_secs(5))?;
    let c = t.connect_to(Node::Router, &[server], 3, false, Duration::from_secs(2))?;
    assert!(all_blocked(&c), "the server once cached: {c:?}");
    drop(f);
    Ok(())
}

/// AS-103 (FR-ROUTE-4), the kill switch on, both families: provider A
/// sends the router one ICMPv6 Packet Too Big per destination, quoting a
/// foreign source, the unspecified source and the router's own address on
/// wana. The kernel caches each exception under A's path table (the rule
/// at B + 466 looks it up for IPv6), never in `main`, so the destination
/// keeps its routing: no lookup of it answers with the exception. The
/// control, the kill switch off (B + 466 back to `main`, the documented
/// limit), with A's default preferred in `main` (a lower metric, so that
/// an unbound lookup's choice is known): the exception is cached in
/// `main` and steers its destination through wana, and PolyWAN leaves it
/// (deleting it would delete legitimate path MTUs too); enabling the kill
/// switch again by reload deletes that exception once the old rule is gone.
#[test]
#[ignore = "needs root and network namespaces"]
fn as103_a_packet_too_big_on_an_uplink_steers_nothing_under_the_kill_switch() -> Result<()> {
    as103_case(As103::Preferred)
}

/// AS-103's control with the main table's equal defaults (wana's and
/// wanb's, as the providers advertise them): each line gets the exception,
/// so that the check does not depend on which default an unbound lookup
/// uses; the kill switch's return leaves no unbound lookup steered, the
/// kernel keeping only the exception under the default that is not the
/// first of its prefix (the sweep's documented limit, exceptions.rs).
#[test]
#[ignore = "needs root and network namespaces"]
fn as103_equal_defaults_each_line_caching_the_exception() -> Result<()> {
    as103_case(As103::EqualBoth)
}

/// AS-103's control exactly as it failed three times under the gate's load
/// (19j): the main table's equal defaults, the exception cached only under
/// the first listed one, through its line, which an unbound lookup is
/// expected to use; the kill switch's return deletes it. Kept for that
/// anomaly (cause not found: the kernel's choice was the first listed in
/// 12 measured runs), with every diagnostic on a failure.
#[test]
#[ignore = "needs root and network namespaces"]
fn as103_equal_defaults_the_first_listed_line_steers() -> Result<()> {
    as103_case(As103::EqualFirst)
}

/// The control's main table in AS-103's cases.
#[derive(Clone, Copy, PartialEq, Eq)]
enum As103 {
    /// wana's default preferred (a lower metric), its line caching the
    /// exception.
    Preferred,
    /// The providers' equal defaults, each line caching it.
    EqualBoth,
    /// The providers' equal defaults, only the first listed one's line
    /// caching it.
    EqualFirst,
}

/// AS-103's case, with the control's main table as `mode` says.
fn as103_case(mode: As103) -> Result<()> {
    let equal = mode == As103::EqualBoth;
    // Without C: its PPPoE link's Router Advertisement would add a third
    // equal IPv6 default to the main table, one without an exception, which
    // the kernel may choose (a gate on cur: both lines' exceptions cached,
    // the destination routed through ppp0's default, suppressed, to the
    // balancing table).
    let t = build_with(testbed::topology::Options {
        ipv6_leak_sink: false,
        pppoe: false,
        ..Default::default()
    });
    let r = t.router();
    let on = ks_core_config(&[Family::V4, Family::V6]).replace(
        "overlay_kill_switch_allow_local_network = true",
        "reconcile_interval = \"10s\"",
    );
    let f = ks_core_start(&t, &on, &[Family::V4, Family::V6])?;
    // A's path table, from its rule at B + 466.
    let path = r
        .ip("-6 rule show pref 1466")?
        .lines()
        .find(|l| l.contains("oif wana"))
        .and_then(|l| {
            let mut w = l.split_whitespace();
            w.find(|x| *x == "lookup")?;
            w.next().map(str::to_owned)
        })
        .context("the IPv6 rule at 1466 for wana")?;
    anyhow::ensure!(
        path != "main",
        "under the kill switch, 1466 looks up the path table: {path}"
    );
    t.wait_for("A's IPv6 path table", Duration::from_secs(30), || {
        Ok(r.ip(&format!("-6 route show table {path}"))?.contains("default"))
    })?;
    let own = |dev: &str| -> Result<String> {
        let a = r.sh(&format!(
            "ip -6 -o addr show dev {dev} scope global | awk '{{print $4}}' | cut -d/ -f1 | head -1"
        ))?;
        anyhow::ensure!(!a.trim().is_empty(), "{dev}'s global IPv6 address");
        Ok(a.trim().to_owned())
    };
    let send = |from: Node, to: &str, src: &str, dst: &str| {
        t.ns(from).sh(&format!(
            r#"python3 - <<'EOF'
import socket, struct
src, dst, to = "{src}", "{dst}", "{to}"
a = lambda x: socket.inet_pton(socket.AF_INET6, x)
inner = struct.pack("!IHBB", 6 << 28, 8, 58, 64) + a(src) + a(dst) + struct.pack("!BBHHH", 128, 0, 0, 1, 1)
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.sendto(struct.pack("!BBHI", 2, 0, 0, 1280) + inner, (to, 0))
EOF"#
        ))
    };
    let cached = |table: &str, dst: &str| -> Result<bool> {
        Ok(r.ip(&format!("-6 route show cache table {table}"))?.contains(dst))
    };
    let own_a = own("wana")?;
    for (i, src) in ["2001:db8:99::5", "::", own_a.as_str()].into_iter().enumerate() {
        let dst = format!("2001:db8:77::{}", i + 1);
        send(Node::IspA, &own_a, src, &dst)?;
        t.wait_for(
            &format!("{dst}'s exception under {path}"),
            Duration::from_secs(3),
            || cached(&path, &dst),
        )
        .with_context(|| r.sh("ip -6 route show cache table all").unwrap_or_default())?;
        assert!(!cached("main", &dst)?, "quoting {src}: no exception in main");
        let got = r.sh(&format!("ip -6 route get {dst} 2>&1 || true"))?;
        assert!(
            !got.contains("expires"),
            "quoting {src}: {dst}'s lookup keeps its routing: {got}"
        );
    }
    // The control: the kill switch off. An exception steers only under the
    // main table's choice of default route (one under another default is
    // not used by unbound lookups, FR-KS-6).
    f.reload_with(&on.replace("overlay_kill_switch = true", "overlay_kill_switch = false"))?;
    t.wait_for("1466 back to main", Duration::from_secs(10), || {
        Ok(r.ip("-6 rule show pref 1466")?.contains("lookup main"))
    })?;
    let dst = "2001:db8:77::9";
    // The precondition: the main table's IPv6 defaults are the two
    // providers', nothing else.
    let defaults = r.ip("-6 route show default")?;
    let mut devs: Vec<&str> = defaults
        .lines()
        .filter_map(|l| l.split_whitespace().skip_while(|w| *w != "dev").nth(1))
        .collect();
    devs.sort_unstable();
    assert_eq!(devs, ["wana", "wanb"], "the main table's IPv6 defaults: {defaults}");
    let lines: &[(Node, &str)] = match mode {
        As103::EqualBoth => &[(Node::IspA, "wana"), (Node::IspB, "wanb")],
        As103::Preferred => {
            // A's default preferred: the only one an unbound lookup uses.
            let gw = r.sh("ip -6 route show default dev wana | awk '{print $3; exit}'")?;
            r.ip(&format!("-6 route add default via {} dev wana metric 512", gw.trim()))?;
            &[(Node::IspA, "wana")]
        }
        As103::EqualFirst => {
            if r.ip("-6 route show default")?
                .lines()
                .next()
                .unwrap_or_default()
                .contains("dev wanb")
            {
                &[(Node::IspB, "wanb")]
            } else {
                &[(Node::IspA, "wana")]
            }
        }
    };
    for (node, dev) in lines {
        send(*node, &own(dev)?, "2001:db8:99::5", dst)?;
    }
    let in_main = || -> Result<usize> {
        Ok(r.ip("-6 route show cache table main")?
            .lines()
            .filter(|l| l.contains(dst))
            .count())
    };
    t.wait_for("the exceptions cached in main", Duration::from_secs(3), || {
        Ok(in_main()? == lines.len())
    })
    .with_context(|| r.sh("ip -6 route show cache table all").unwrap_or_default())?;
    let got = r.sh(&format!("ip -6 route get {dst} 2>&1"))?;
    let diagnostics = || {
        r.sh("ip -6 rule show; ip -6 route show default; ip -6 neigh show; ip -6 route show cache table all")
            .unwrap_or_default()
    };
    let steered = if equal {
        got.contains("dev wana") || got.contains("dev wanb")
    } else {
        got.contains(&format!("dev {}", lines[0].1))
    };
    assert!(
        got.contains("expires") && steered,
        "the documented limit: {dst} steered through a line: {got}\n{}",
        diagnostics()
    );
    // Left in place with the kill switch off: deleting it would delete
    // legitimate path MTUs too. One full
    // reconciliation later it still steers.
    std::thread::sleep(Duration::from_secs(12));
    assert_eq!(in_main()?, lines.len(), "with the kill switch off nothing is deleted");
    // Enabling the kill switch by reload deletes the exception unbound
    // lookups use, before the next full reconciliation, once the old rule
    // at 1466 is gone; with equal defaults the kernel keeps the one under
    // the default that is not the first of its prefix, which no unbound
    // lookup uses.
    // The destination then routed as one never cached (a lookup that fails
    // under the kill switch fails alike); with both lines' exceptions, the
    // one left may be used when the equal defaults' reachability changes
    // (FR-KS-6), so only the deletion is required there.
    let never = "2001:db8:77::99";
    let get = |d: &str| r.sh(&format!("ip -6 route get {d} 2>&1 || true"));
    // What a lookup's answer says of its routing: the route found (an
    // error is none), its table, an exception; the line may differ (table
    // 1000 balances).
    let routing = |d: &str| -> Result<Option<(Option<String>, bool)>> {
        let a = r.sh(&format!("ip -6 route get {d} 2>&1 && echo ANSWERED || true"))?;
        Ok(a.contains("ANSWERED").then(|| {
            let table = a
                .split_whitespace()
                .skip_while(|w| *w != "table")
                .nth(1)
                .map(str::to_owned);
            (table, a.contains("expires"))
        }))
    };
    f.reload_with(&on)?;
    t.wait_for(
        "the exception deleted after the kill switch's return",
        Duration::from_secs(8),
        || {
            if in_main()? > usize::from(equal) {
                return Ok(false);
            }
            if equal {
                return Ok(true);
            }
            // The control answered without an exception, the destination alike.
            let control = routing(never)?;
            Ok(control.as_ref().is_some_and(|(_, cached)| !cached) && routing(dst)? == control)
        },
    )
    .with_context(|| {
        format!(
            "{dst}: {}\n{never}: {}\n{}\n{}",
            get(dst).unwrap_or_default(),
            get(never).unwrap_or_default(),
            diagnostics(),
            f.log()
        )
    })?;
    if !equal {
        f.wait_log(&t, "deleted the cached IPv6 routes to", 1, Duration::from_secs(5))?;
    }
    assert!(
        !r.ip("-6 rule show pref 1466")?.contains("lookup main"),
        "{}",
        r.ip("-6 rule show pref 1466")?
    );
    drop(f);
    Ok(())
}

/// AS-104 (FR-KS-3), the kill switch on with no overlay usable, both
/// families: a downlink device sends UDP from port 68 to port 67 and from
/// 546 to 547 of an internet server, and a neighbour solicitation with hop
/// limit 255 to it: the forward stage rejects each (its counters grow),
/// none reaches the server's provider. The router's own DHCP renewal by
/// unicast and DHCPv6 request to provider A pass, and its neighbour
/// discovery resolves A's gateway again after the entry is flushed.
#[test]
#[ignore = "needs root and network namespaces"]
fn as104_dhcp_and_neighbour_discovery_pass_for_the_router_only() -> Result<()> {
    let t = build();
    let r = t.router();
    let f = ks_core_start(
        &t,
        &ks_core_config(&[Family::V4, Family::V6]),
        &[Family::V4, Family::V6],
    )?;
    let forwarded = || -> Result<u64> {
        let mut n = 0;
        for fam in ["ipv4", "ipv6"] {
            for id in [1, 2] {
                n += r.counter("inet", "polywan", &format!("ks_forward_{id}_{fam}"))?;
            }
        }
        Ok(n)
    };
    // What reaches provider A and the internet, counted where it arrives.
    for n in [Node::IspA, Node::Inet] {
        t.ns(n).sh(
            "nft -f - <<'EOF'\ntable inet as104 {\n chain in { type filter hook prerouting priority -300;\n  udp dport { 67, 547 } counter\n  icmpv6 type nd-neighbor-solicit ip6 daddr != { fe80::/10, ff00::/8 } counter\n }\n}\nEOF",
        )?;
    }
    let seen = |n: Node| -> Result<u64> {
        let out = t.ns(n).sh("nft list chain inet as104 in")?;
        Ok(out
            .split("packets ")
            .skip(1)
            .filter_map(|s| s.split_whitespace().next()?.parse::<u64>().ok())
            .sum())
    };
    let server4 = testbed::plan::server(Family::V4, 1).to_string();
    let server6 = testbed::plan::server(Family::V6, 1).to_string();
    let before = forwarded()?;
    t.ns(Node::Client).sh(&format!(
        r#"python3 - <<'EOF'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 68)); s.sendto(b"x" * 300, ("{server4}", 67))
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(("::", 546)); s.sendto(b"x" * 50, ("{server6}", 547))
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
s.sendto(bytes([135, 0, 0, 0, 0, 0, 0, 0]) + socket.inet_pton(socket.AF_INET6, "{server6}"), ("{server6}", 0))
EOF"#
    ))?;
    t.wait_for("the forward stage's rejections", Duration::from_secs(3), || {
        Ok(forwarded()? >= before + 3)
    })
    .with_context(|| format!("{} -> {}", before, forwarded().unwrap_or_default()))?;
    assert_eq!(seen(Node::Inet)?, 0, "nothing of the device's reached the internet");
    assert_eq!(seen(Node::IspA)?, 0, "nor provider A");
    // The router's own: a unicast renewal and a DHCPv6 request to provider A.
    let peer4 = t
        .ns(Node::IspA)
        .sh("ip -4 -o addr show dev wan scope global | awk '{print $4}' | cut -d/ -f1 | head -1")?;
    let peer6 = t
        .ns(Node::IspA)
        .sh("ip -6 -o addr show dev wan scope global | awk '{print $4}' | cut -d/ -f1 | head -1")?;
    let (peer4, peer6) = (peer4.trim().to_owned(), peer6.trim().to_owned());
    r.sh(&format!(
        r#"python3 - <<'EOF'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 68)); s.sendto(b"x" * 300, ("{peer4}", 67))
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("::", 546)); s.sendto(b"x" * 50, ("{peer6}", 547))
EOF"#
    ))?;
    t.wait_for("the router's DHCP at provider A", Duration::from_secs(3), || {
        Ok(seen(Node::IspA)? >= 2)
    })?;
    // The router's own neighbour discovery: A's gateway resolved again
    // (the probes need it) after the entry is flushed.
    r.ip("-6 neigh flush dev wana")?;
    t.wait_for("A's gateway resolved again", Duration::from_secs(15), || {
        let n = r.ip("-6 neigh show dev wana")?;
        Ok(n.lines().any(|l| l.contains("lladdr")))
    })?;
    drop(f);
    Ok(())
}

/// The metric of `dev`'s IPv6 default route in the router's main table.
fn v6_default_metric(t: &Topology, dev: &str) -> Result<Option<u32>> {
    let out = t.router().ip(&format!("-6 route show default dev {dev}"))?;
    Ok(out.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        w.find(|x| *x == "metric")?;
        w.next()?.parse().ok()
    }))
}

/// AS-100's other cases (FR-KS-6, FR-KS-7, FR-ROUTE-10), IPv4-only with the
/// kill switch on, A and B and the undeclared PPPoE line C receiving IPv6
/// defaults from their providers' advertisements. Before the first start,
/// a priority-less IPv6 rule looking up a table whose default goes through
/// ppp0: the kernel places it at 32765, reported as
/// `foreign_rule_after_guard`. ppp0's default with the uplinks' metric (a
/// tie): `kill_switch_unmanaged_default` names ppp0 and IPv6, and FR-KS-6's
/// message names lines a and b; router and forwarded IPv6 traffic fails at
/// once. A site network routed through ppp0 stays reachable and is listed
/// in `unmanaged_egress_interface`; an IPv6 socket bound to ppp0 gets
/// `ENETUNREACH`. ppp0's default withdrawn: `kill_switch_unmanaged_default`
/// clears. The tail exists exactly while the kill switch is on and IPv6 is
/// not managed: with A's and B's global IPv6 addresses removed (otherwise
/// enabling the kill switch or removing IPv6 is a reload FR-KS-6 rejects),
/// reloads turning the kill switch off and on, then enabling
/// IPv6 and removing it again, sampled every 20 ms, never leave IPv6 without
/// the tail's guard or its final guard while the kill switch stays on;
/// stopped (`on_shutdown = "keep"`) it stays, `cleanup` removes it.
#[test]
#[ignore = "needs root and network namespaces"]
fn as100_ties_sites_bound_sockets_foreign_rules_and_transitions() -> Result<()> {
    const ENETUNREACH: i32 = 101;
    let t = build_with(testbed::topology::Options {
        ipv6_leak_sink: false,
        ..Default::default()
    });
    let r = t.router();
    r.sysctl_set("net.ipv6.conf.all.forwarding", "1")?;
    for u in [Uplink::A, Uplink::B, Uplink::C] {
        t.wait_for("the IPv6 default route back", Duration::from_secs(30), || {
            Ok(t.os_default_route(u, Family::V6)?.is_some())
        })?;
    }
    // Before the first start: a rule without a priority.
    r.ip("-6 route add default dev ppp0 table 300")?;
    r.ip("-6 rule add lookup 300")?;
    assert!(
        r.ip("-6 rule show")?
            .lines()
            .any(|l| l.starts_with("32765:") && l.contains("lookup 300")),
        "the kernel's priority for it: {}",
        r.ip("-6 rule show")?
    );
    let v4 = ks_core_config(&[Family::V4]);
    let mut f = ks_core_start(&t, &v4, &[Family::V4])?;
    let finding_with = |code: ::polywan::doc::Code, needles: &[&str]| -> Result<bool> {
        let s = f.status()?;
        Ok(s["findings"]["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|x| x["code"] == code.as_str())
            .any(|x| {
                let x = x.to_string();
                needles.iter().all(|n| x.contains(n))
            }))
    };
    let wait_finding = |code: ::polywan::doc::Code, needles: &[&str]| -> Result<()> {
        t.wait_for(
            &format!("{} {needles:?}", code.as_str()),
            Duration::from_secs(20),
            || finding_with(code, needles),
        )
        .map(drop)
        .with_context(|| f.status().map(|s| format!("{:#}", s["findings"])).unwrap_or_default())
    };
    wait_finding(::polywan::doc::Code::ForeignRuleAfterGuard, &["32765"])?;

    // The tie.
    let tie = v6_default_metric(&t, "wana")?;
    assert!(
        tie.is_some() && tie == v6_default_metric(&t, "ppp0")? && tie == v6_default_metric(&t, "wanb")?,
        "a tie: {}",
        r.ip("-6 route show default")?
    );
    wait_finding(::polywan::doc::Code::KillSwitchUnmanagedDefault, &["ppp0", "IPv6"])?;
    for line in ["a/ipv6", "b/ipv6"] {
        wait_finding(::polywan::doc::Code::KillSwitchUnmanagedFamily, &[line, "IPv6"])?;
    }
    let _router_servers = serve_in(&t, Node::Router)?;
    let timeout = Duration::from_secs(2);
    let dsts = servers(Family::V6, 1, 3, TCP_PORT);
    // Rejected at routing (the router's own: `ENETUNREACH`), nothing
    // reaching any provider, C's included.
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let c = t.connect_to(Node::Client, &dsts, 3, false, timeout)?;
    assert!(all_blocked(&c), "the tie, forwarded: {c:?}");
    let c = t.connect_to(Node::Router, &dsts, 3, false, timeout)?;
    assert!(
        all_blocked(&c) && c.iter().all(|c| c.errno == Some(ENETUNREACH)),
        "the tie, the router's: {c:?}"
    );
    std::thread::sleep(Duration::from_millis(300));
    no_server_traffic(&egress.since(&mark)?, "the tie");

    // A site network through ppp0: reachable, and listed.
    let _site_server = serve_in(&t, Node::IspC)?;
    t.ns(Node::IspC).ip("-6 addr add 2001:db8:73::1/128 dev lo")?;
    r.ip("-6 route add 2001:db8:73::/64 dev ppp0")?;
    let c = t.connect_to(Node::Router, &[endpoint("2001:db8:73::1", TCP_PORT)], 2, false, timeout)?;
    assert!(c.iter().all(|c| c.outcome == Outcome::Ok), "the site network: {c:?}");
    wait_finding(
        ::polywan::doc::Code::UnmanagedEgressInterface,
        &["ppp0", "2001:db8:73::/64"],
    )?;

    // A socket bound to ppp0.
    let c = t.connect_bound(
        Node::Router,
        &dsts,
        3,
        false,
        timeout,
        &testbed::agent::Binding {
            source: None,
            device: Some("ppp0".to_owned()),
        },
    )?;
    assert!(
        c.iter()
            .all(|c| c.outcome != Outcome::Ok && c.errno == Some(ENETUNREACH)),
        "bound to ppp0: {c:?}"
    );

    // ppp0's default withdrawn (its advertisements' defaults refused).
    r.sysctl(&["net.ipv6.conf.ppp0.accept_ra_defrtr=0"])?;
    r.ip("-6 route del default dev ppp0")?;
    t.wait_for("kill_switch_unmanaged_default cleared", Duration::from_secs(20), || {
        Ok(!finding_with(
            ::polywan::doc::Code::KillSwitchUnmanagedDefault,
            &["ppp0"],
        )?)
    })
    .with_context(|| f.status().map(|s| format!("{:#}", s["findings"])).unwrap_or_default())?;

    // The tail across the transitions. A reload that introduces the
    // conflict itself (enabling the kill switch, removing IPv6) is rejected
    // while a line holds global IPv6 addresses (FR-KS-6): A's and B's
    // removed, their advertisements' defaults kept.
    for wan in ["wana", "wanb"] {
        r.sysctl(&[&format!("net.ipv6.conf.{wan}.autoconf=0")])?;
        r.ip(&format!("-6 addr flush dev {wan} scope global"))?;
    }
    let tail = || -> Result<Vec<String>> {
        Ok(polywan_rules(&t, Family::V6)?
            .into_iter()
            .filter(|l| l.starts_with("325"))
            .collect())
    };
    // The tail: its anchor, its main-table lookup and its guard.
    let has_tail = || -> Result<bool> {
        let rules = tail()?;
        Ok(rules.iter().any(|l| l.starts_with("32500:") && l.contains("nop"))
            && rules
                .iter()
                .any(|l| l.starts_with("32502:") && l.contains("lookup main") && l.contains("suppress_prefixlength 7"))
            && rules
                .iter()
                .any(|l| l.starts_with("32503:") && l.contains("unreachable")))
    };
    assert!(has_tail()?, "the tail with the kill switch on: {:?}", tail()?);
    let off = v4.replace("overlay_kill_switch = true", "overlay_kill_switch = false");
    let dual = ks_core_config(&[Family::V4, Family::V6]);
    // A reload while the IPv6 rules are sampled: with the kill switch on
    // throughout, every sample holds the tail's guard or IPv6's final guard.
    let sampled = |config: &str, guarded: bool| -> Result<()> {
        let stop = std::sync::atomic::AtomicBool::new(false);
        let bare = std::thread::scope(|sc| -> Result<Vec<String>> {
            let sampler = sc.spawn(|| -> Result<Vec<String>> {
                let mut bare = Vec::new();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    // As fast as `ip` answers: the transitions' order is
                    // `reconcile::tests::fr_ks_6_the_tail_follows_the_family_handoffs`.
                    let rules = r.ip("-6 rule show")?;
                    let guard = |l: &str| {
                        (l.starts_with("32503:") || l.starts_with("1699:"))
                            && l.contains("unreachable")
                            && l.contains("proto 249")
                    };
                    if !rules.lines().any(guard) {
                        bare.push(rules);
                    }
                }
                Ok(bare)
            });
            let reloaded = f.reload_with(config);
            std::thread::sleep(Duration::from_secs(2));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let bare = sampler.join().expect("the sampler")?;
            reloaded?;
            Ok(bare)
        })?;
        if guarded {
            assert!(
                bare.is_empty(),
                "IPv6 without a guard during the reload: {:?}",
                bare.first()
            );
        }
        Ok(())
    };
    sampled(&off, false)?;
    t.wait_for(
        "the tail removed with the kill switch off",
        Duration::from_secs(10),
        || Ok(tail()?.is_empty()),
    )?;
    sampled(&v4, false)?;
    t.wait_for(
        "the tail back with the kill switch on",
        Duration::from_secs(10),
        has_tail,
    )?;
    // The handoffs in the kernel's own order: the incoming guard added
    // before the outgoing one is deleted (IPv4's rules do not change here,
    // and only IPv6 has a tail).
    let guard_added =
        |pref: &'static str| move |l: &str| !l.contains("Deleted") && l.contains(pref) && l.contains("unreachable");
    let guard_deleted = |pref: &'static str| move |l: &str| l.contains("Deleted") && l.contains(pref);
    let ordered = |m: &testbed::netns::Monitor, added: &'static str, deleted: &'static str| -> Result<()> {
        // Both notifications read first: the monitor's reader may lag.
        t.wait_for(
            &format!("{added} added and {deleted} deleted"),
            Duration::from_secs(5),
            || Ok(m.position(guard_added(added)).is_some() && m.position(guard_deleted(deleted)).is_some()),
        )?;
        let (a, d) = (m.position(guard_added(added)), m.position(guard_deleted(deleted)));
        assert!(
            a < d,
            "{added} added (notification {a:?}) before {deleted} deleted ({d:?})"
        );
        Ok(())
    };
    let monitor = r.monitor_routing()?;
    sampled(&dual, true)?;
    t.wait_for("the tail removed with IPv6 managed", Duration::from_secs(30), || {
        Ok(tail()?.is_empty())
    })?;
    ordered(&monitor, "1699:", "32503:")?;
    let monitor = r.monitor_routing()?;
    sampled(&v4, true)?;
    t.wait_for("the tail back with IPv6 unmanaged", Duration::from_secs(30), has_tail)?;
    ordered(&monitor, "32503:", "1699:")?;

    // Stopped, it stays (`on_shutdown = "keep"`); cleanup removes it.
    f.stop()?;
    assert!(has_tail()?, "the tail stays while PolyWAN is stopped");
    polywan::succeeded(f.cli_config(&["cleanup"])?)?;
    assert!(tail()?.is_empty(), "cleanup removes the tail: {:?}", tail()?);
    Ok(())
}

/// AS-100's overlay case (FR-KS-6, FR-ROUTE-7), IPv4-only with the kill
/// switch on: wg0 (wg-quick), brought up after PolyWAN started, reaches its
/// server over IPv6, a family no line enables, the uplinks' and ppp0's
/// defaults chosen by the main table (an uplink for the endpoint). The
/// tail answers the declared transport with the main table's choice: the
/// handshake completes and the router's IPv4 traffic runs in the tunnel,
/// the transport leaving through an uplink and never through ppp0.
#[test]
#[ignore = "needs root and network namespaces"]
fn as100_an_overlay_with_an_ipv6_endpoint_connects_through_an_uplink() -> Result<()> {
    let t = build_with(testbed::topology::Options {
        ipv6_leak_sink: false,
        ..Default::default()
    });
    for u in [Uplink::A, Uplink::B, Uplink::C] {
        t.wait_for("the IPv6 default route", Duration::from_secs(30), || {
            Ok(t.os_default_route(u, Family::V6)?.is_some())
        })?;
    }
    let endpoint = testbed::plan::wg_endpoint(1, Family::V6);
    for (name, devs) in [("wg_up", "\"wana\", \"wanb\""), ("wg_ppp", "\"ppp0\"")] {
        counter(
            &t,
            name,
            &format!("oifname {{ {devs} }} ip6 daddr {endpoint} meta l4proto udp"),
        )?;
    }
    // ppp0 keeps an IPv6 default, behind the uplinks' (their metric ties
    // with its advertised one).
    let r = t.router();
    r.sysctl(&["net.ipv6.conf.ppp0.accept_ra_defrtr=0"])?;
    r.ip("-6 route del default dev ppp0")?;
    r.ip("-6 route add default dev ppp0 metric 2048")?;
    // The main table's choice for the endpoint, before the tail exists
    // (after, an unmarked lookup meets its guard).
    let route = r.ip(&format!("-6 route get {endpoint}"))?;
    assert!(
        route.contains("dev wana") || route.contains("dev wanb"),
        "the main table's choice for the endpoint is an uplink: {route}"
    );
    // PolyWAN first (wg0 declared and absent), so that every handshake of
    // the tunnel happens under the kill switch and the tail.
    let f = ks_core_start(&t, &ks_core_config(&[Family::V4]), &[Family::V4])?;
    wg_quick(&t, Family::V6, Some(1))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(20))
        .with_context(|| f.status().map(|s| format!("{:#}", s["overlays"])).unwrap_or_default())?;
    let r = t.connect_to(
        Node::Router,
        &servers(Family::V4, 1, 4, TCP_PORT),
        4,
        false,
        Duration::from_secs(3),
    )?;
    assert!(through_tunnel(&r), "the router's IPv4 traffic in wg0: {r:?}");
    assert!(counter_value(&t, "wg_up")? > 0, "the transport through an uplink");
    assert_eq!(counter_value(&t, "wg_ppp")?, 0, "nothing of the transport through ppp0");
    drop(f);
    Ok(())
}

/// AS-17 with the kill switch (FR-KS-8, FR-COEX-4), in
/// the core's withdrawn state: during an ownership conflict over rules, the
/// kill switch's artifacts (a foreign-mark pair's rule, a `nop` landing,
/// the final guard, the table) are repaired within 1 s with
/// `kill_switch_compromised`, while a local policy's rule stays held until
/// the trial; the held local policy rule installs no transition guard. The
/// final guard is among the kill switch's artifacts
/// (FR-KS-8): its removals still start the conflict.
#[test]
#[ignore = "needs root and network namespaces"]
fn ks_core_artifacts_are_repaired_during_a_conflict() -> Result<()> {
    let t = build();
    let fam = Family::V4;
    let f = ks_core_start(&t, &ks_core_config(&[fam]), &[fam])?;
    let r = t.router();
    let rules = polywan_rules(&t, fam)?;
    let present = |pref: &str| -> Result<bool> {
        Ok(polywan_rules(&t, fam)?
            .iter()
            .any(|l| l.starts_with(&format!("{pref}:"))))
    };
    for pref in ["1102", "1578", "1500", "1699"] {
        assert!(present(pref)?, "{pref} installed: {rules:?}");
    }
    // The conflict: the fourth rule removal in five minutes.
    for n in 1..=4 {
        r.ip("-4 rule del pref 1699")?;
        if n < 4 {
            t.wait_for("the final guard back", Duration::from_secs(2), || {
                Ok(polywan_rules(&t, fam)? == rules)
            })?;
        }
    }
    // The status is already degraded (the overlay is absent): the
    // conflict's own log line.
    f.wait_log(&t, "immediate repairs stop", 1, Duration::from_secs(3))?;
    // A local policy's lookup rule: held, and no guard for its repair.
    r.ip("-4 rule del pref 1500")?;
    for pref in ["1102", "1578"] {
        let start = Instant::now();
        r.ip(&format!("-4 rule del pref {pref}"))?;
        t.wait_for("the kill switch's rule back", Duration::from_secs(2), || present(pref))
            .with_context(|| f.log())?;
        assert!(
            start.elapsed() <= Duration::from_secs(1),
            "{pref} repaired after {:?}\n{}",
            start.elapsed(),
            f.log()
        );
    }
    assert!(
        present("1699")?,
        "the final guard repaired: a kill switch artifact (FR-KS-8)"
    );
    assert!(!present("1500")?, "the local policy's rule held");
    assert!(!present("1468")?, "no transition guard for a held repair");
    // The table, replaced while the rule conflict lasts, with
    // `kill_switch_compromised` (the replacement is atomic: listing the
    // table names is enough). Its 1 s bound is AS-17's tables test's (m1):
    // this larger table's replacement by `nft` 1.0.6 on the minimum VM
    // takes seconds while the gate runs three masks in parallel.
    let table = || -> Result<bool> {
        let out = r.output("nft", ["list", "tables"])?;
        Ok(String::from_utf8_lossy(&out.stdout).contains("table inet polywan"))
    };
    r.run("nft", ["delete", "table", "inet", "polywan"])?;
    t.wait_for("the table back", Duration::from_secs(15), table)
        .with_context(|| f.log())?;
    assert!(
        f.log().contains("an artifact the kill switch depends on was removed"),
        "{}",
        f.log()
    );
    t.wait_for("kill_switch_compromised cleared", Duration::from_secs(15), || {
        Ok(!f.status()?["status"]["reasons"]
            .to_string()
            .contains(::polywan::doc::Code::KillSwitchCompromised.as_str()))
    })?;
    // The trial, 5 s after the last removal, restores the held rules.
    t.wait_for("the trial repair", Duration::from_secs(20), || {
        Ok(polywan_rules(&t, fam)? == rules)
    })?;
    drop(f);
    Ok(())
}

/// AS-98 and FR-CT-4: a rule giving the downlink's traffic conntrack zone 1
/// with offload off gives `conntrack_zone_unsupported` for `lan` at the
/// next full reconciliation, in the status and in online `check-config`,
/// with FR-CT-4's remedy; it clears at the full reconciliation after the
/// rule is gone.
#[test]
#[ignore = "needs root and network namespaces"]
fn as98_a_conntrack_zone_on_a_downlink_with_offload_off() -> Result<()> {
    use ::polywan::doc::Code;
    let t = build();
    let f = t.start_polywan(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"\nflow_offload = \"off\"",
        "",
    ))?;
    f.wait_installed(&t)?;
    t.router().sh(
        "nft add table inet t && nft add chain inet t p '{ type filter hook prerouting priority -300; }' && nft add rule inet t p iifname lan ct zone set 1",
    )?;
    let finding = |s: &serde_json::Value| {
        s["findings"]["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|x| x["code"] == Code::ConntrackZoneUnsupported.as_str() && x["object"]["name"] == "lan")
            .cloned()
    };
    f.wait_status(
        &t,
        ::polywan::doc::Code::ConntrackZoneUnsupported.as_str(),
        Duration::from_secs(25),
        |s| finding(s).is_some(),
    )?;
    let s = f.status()?;
    ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::ConntrackZoneUnsupported);
    let x = finding(&s).unwrap();
    assert!(
        x["summary"]
            .as_str()
            .is_some_and(|v| v.starts_with("lan's traffic gets conntrack zone 1"))
            && x["detail"]
                .as_str()
                .is_some_and(|v| v.starts_with("Remove the rule that gives lan's traffic conntrack zone 1")),
        "{x:#}"
    );
    assert!(
        !s["findings"]["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|x| x["code"] == Code::OffloadConntrackZone.as_str()),
        "{:#}",
        s["findings"]["entries"]
    );
    let out = f.cli_config(&["check-config"])?;
    let text = polywan::output_text(&out);
    assert!(
        out.status.success()
            && text.contains(::polywan::doc::Code::ConntrackZoneUnsupported.as_str())
            && text.contains("lan's traffic gets conntrack zone 1"),
        "{text}"
    );
    ::polywan::doc::testing::expect_code_in_log(&text, ::polywan::doc::Code::ConntrackZoneUnsupported);
    t.router().sh("nft delete table inet t")?;
    f.wait_status(&t, "conntrack_zone_unsupported cleared", Duration::from_secs(25), |s| {
        finding(s).is_none()
    })?;
    Ok(())
}
