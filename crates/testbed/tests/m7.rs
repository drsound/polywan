//! Flow offload (SPEC.md §4.8.1), with the daemon under test
//! (`POLYWAN_DAEMON_BIN`) in the router namespace.

mod common;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use testbed::plan::{self, Family, Node, Uplink};
use testbed::polywan::{self, HealthSpec, Polywan, UplinkSpec};
use testbed::{Outcome, Topology};

use ::polywan::doc::Code;
use ::polywan::netlink::conntrack::{Entry, IPPROTO_TCP};
use common::*;

/// The router's TCP entry from `src` to `dst`.
fn tcp_entry(t: &Topology, src: IpAddr, dst: IpAddr) -> Result<Option<Entry>> {
    Ok(conntrack(t)?
        .into_iter()
        .find(|e| e.original.protocol == IPPROTO_TCP && e.original.dst == dst && e.original.src == src))
}

/// PolyWAN's flowtable listed (with `-a`, its handle), waiting up to 2 s
/// while it is absent: between a retirement's two phases it is (FR-OFL-5).
fn listed_flowtable(t: &Topology, handles: bool) -> Result<String> {
    let command = format!(
        "nft {}list flowtable inet polywan ofl_ft",
        if handles { "-a " } else { "" }
    );
    let mut listed = String::new();
    t.wait_for("PolyWAN's flowtable listed", Duration::from_secs(2), || {
        let out = t.router().output("sh", ["-c", command.as_str()])?;
        listed = String::from_utf8_lossy(&out.stdout).into_owned();
        Ok(out.status.success())
    })?;
    Ok(listed)
}

/// The handle of PolyWAN's flowtable: a retirement destroys it (every
/// accelerated connection with it, S11a) and creates a new one.
fn flowtable_handle(t: &Topology) -> Result<u64> {
    let listed = listed_flowtable(t, true)?;
    listed
        .split("# handle ")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .and_then(|h| h.parse().ok())
        .with_context(|| format!("no handle in {listed}"))
}

/// Starts the daemon with offload installed (and debug logs, which name
/// each retirement's cause).
fn start(t: &Topology, config: &str) -> Result<Polywan> {
    start_prepared(t, t.prepare_polywan(config)?)
}

/// [`start`] with the daemon prepared (a failure-injection file set).
fn start_prepared(t: &Topology, mut f: Polywan) -> Result<Polywan> {
    f.set_env("POLYWAN_LOG", "debug");
    f.start(t)?;
    f.wait_installed(t)?;
    f.wait_settled(t)?;
    // The objects come once the neighbour cache is seeded: their
    // first installation is the start's retirement.
    f.wait_log(
        t,
        "offload retirement completed: cause startup",
        1,
        Duration::from_secs(5),
    )?;
    Ok(f)
}

/// The daemon prepared for a case that needs what SIGKILL leaves
/// ([`kill_with_objects`]). Under the packaged unit, `ExecStopPost=` removes
/// the offload objects after any exit (`as74_the_unit_removes_offload_after_sigkill`
/// checks it), sometimes before the harness has ended the unit: here the unit
/// has none.
fn prepare_for_kill(t: &Topology, config: &str) -> Result<Polywan> {
    let mut f = t.prepare_polywan(config)?;
    f.set_unit_options(testbed::unit::UnitOptions {
        extra: "ExecStopPost=\n".into(),
        ..Default::default()
    });
    Ok(f)
}

/// The retirements begun and ended (completed or failed, a phased one
/// after its removal too), from the log.
fn retirement_counts(f: &Polywan) -> (usize, usize) {
    let log = f.log();
    let ended = log.matches("offload retirement completed").count()
        + log.matches("offload retirement failed:").count()
        + log.matches("offload retirement failed after its removal:").count();
    (log.matches("offload retirement begins").count(), ended)
}

/// Waits until no retirement is in flight and none began for a second:
/// neighbours that a loaded start learns late retire on their own.
fn wait_quiet(t: &Topology, f: &Polywan) -> Result<()> {
    let counts = || retirement_counts(f);
    let mut last = counts();
    let mut since = std::time::Instant::now();
    t.wait_for("the retirements to settle", Duration::from_secs(20), || {
        let now = counts();
        if now != last {
            last = now;
            since = std::time::Instant::now();
        }
        Ok(now.0 == now.1 && since.elapsed() >= Duration::from_secs(1))
    })
    // Seen once under the gate's kind of load (as82, 2026-11-08): whether
    // one stayed in flight or new ones kept beginning, and why.
    .with_context(|| {
        let (begun, ended) = counts();
        format!(
            "retirements begun {begun}, ended {ended}, the last change {:?} ago\n{}",
            since.elapsed(),
            log_tail(f)
        )
    })
    .map(|_| ())
}

/// An observation of `meter` during which no retirement ran (a window
/// that a retirement overlaps can show one connection returned and another
/// admitted after it, never both accelerated: seen under load, 2026-11-01);
/// repeated until one is, at most 10 times.
fn observe_without_retirement(t: &Topology, f: &Polywan, meter: &Meter) -> Result<Vec<Obs>> {
    let counts = || retirement_counts(f);
    for _ in 0..10 {
        let before = counts();
        let seen = meter.observe(t)?;
        let after = counts();
        if before == after && after.0 == after.1 {
            return Ok(seen);
        }
    }
    anyhow::bail!("a retirement during each of 10 observations\n{}", log_tail(f))
}

/// SIGKILL with the objects installed (the daemon from [`prepare_for_kill`]):
/// outside a retirement, since between its two phases there is no flowtable
/// (a kill there leaves only inert chains and sets, nothing accelerated). A
/// kill that lands in one, which the log shows begun and not ended, is
/// repeated after a restart, at most three times.
fn kill_with_objects(t: &Topology, mut f: Polywan) -> Result<Polywan> {
    for _ in 0..3 {
        wait_quiet(t, &f)?;
        f.kill()?;
        if flowtable_exists(t)? {
            return Ok(f);
        }
        let (begun, ended) = retirement_counts(&f);
        anyhow::ensure!(
            begun > ended,
            "SIGKILL outside a retirement left no flowtable\n{}",
            log_tail(&f)
        );
        eprintln!("SIGKILL landed between a retirement's phases: again");
        f = start_prepared(t, f)?;
    }
    anyhow::bail!("SIGKILL landed in a retirement three times")
}

/// The daemon log's last lines, for a failure's context.
fn log_tail(f: &Polywan) -> String {
    let log = f.log();
    let lines: Vec<&str> = log.lines().collect();
    format!("log tail:\n{}", lines[lines.len().saturating_sub(80)..].join("\n"))
}

/// The flowtable, the evidence sets and their refusal counters, for a
/// failure's context.
fn offload_objects(t: &Topology) -> String {
    let listed = t
        .router()
        .sh("nft list flowtables; nft list sets inet; nft list counters inet")
        .unwrap_or_else(|e| e.to_string());
    let kept: Vec<&str> = listed
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.contains("comment"))
        .collect();
    format!("offload objects:\n{}", kept.join("\n"))
}

/// Waits until provider C's line is eligible and returns that status. The
/// suite's parallel topologies share `/run` and `/proc`, and each names its
/// PPP device ppp0: PolyWAN reads their pppd too, and one starting or
/// ending leaves ppp0 unidentified until the next read, which an address
/// change of ppp0 brings.
fn wait_ppp_eligible(t: &Topology, f: &Polywan) -> Result<serde_json::Value> {
    let mut s = serde_json::Value::Null;
    let mut poked = std::time::Instant::now();
    t.wait_for("provider C's line eligible", Duration::from_secs(30), || {
        s = f.status()?;
        if poked.elapsed() > Duration::from_secs(3) {
            t.router()
                .sh("ip addr add 10.255.72.1/32 dev ppp0 && ip addr del 10.255.72.1/32 dev ppp0")?;
            poked = std::time::Instant::now();
        }
        Ok(line_c_identified(&s))
    })
    .with_context(|| format!("{:#}", s["uplinks"]))?;
    Ok(s)
}

/// Whether the running kernel's flowtable breaks PPPoE transmission
/// (PLAT-6: 6.19 to 7.0), where provider C's line, once identified, is not
/// eligible with the reason `kernel_pppoe`.
fn pppoe_broken() -> bool {
    ::polywan::offload::kernel::Release::running().is_some_and(|k| k.pppoe_transmission_broken())
}

/// Whether the status `s` shows provider C's line identified as PPPoE:
/// eligible, or on a kernel that breaks PPPoE transmission not eligible
/// for that reason alone (given only to identified lines).
fn line_c_identified(s: &serde_json::Value) -> bool {
    let row = status_row(s, "uplinks", "name", "c");
    if pppoe_broken() {
        row["offload"]["reason"] == "kernel_pppoe"
    } else {
        row["offload"]["eligible"] == true
    }
}

/// AS-73 (part, both families): connections accelerated between a
/// downlink and an uplink return to the slow path at each trigger and are
/// accelerated again afterwards: a route that another program inserts in a
/// table PolyWAN does not use (`foreign_routing`), another program's
/// nftables table (`ruleset`), an MTU change of a listed device (`link`,
/// or `foreign_routing` when the kernel notifies its routes first);
/// a promiscuity toggle of a listed device retires nothing. The start's
/// replacement is the start's retirement (`startup`). The neighbour,
/// forwarding-database, periodic and in-flight cases follow below; pending:
/// a Router Advertisement lifetime, a resynchronisation, a burst.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_retirement_triggers_return_accelerated_connections() -> Result<()> {
    let t = build();
    let f = start(&t, &polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", ""))?;
    let listed = listed_flowtable(&t, false)?;
    assert!(listed.contains("lan") && listed.contains("hook ingress"), "{listed}");
    let dsts = [plan::server(Family::V4, 1), plan::server(Family::V6, 1)];
    // Acceleration judged by the flows' packets ([`Path`]): after a route
    // change's retirement the flag can miss a re-accelerated connection.
    let meter = Meter::new(&t, "m7meter", &tcp_rules(&[(dsts[0], None), (dsts[1], None)]))?;
    let accelerated = |i: usize, what: &str| -> Result<()> {
        meter
            .wait(
                &t,
                &format!("the flow to {} {what}", dsts[i]),
                i,
                Path::Accelerated,
                Duration::from_secs(5),
            )
            .with_context(|| format!("{}\n{}", offload_objects(&t), log_tail(&f)))
    };
    let _flows: Vec<_> = dsts
        .iter()
        .map(|d| t.start_flow(Node::Client, *d, Duration::from_millis(100)))
        .collect::<Result<_>>()?;
    for i in 0..dsts.len() {
        accelerated(i, "at first")?;
    }
    // The events of `causes` and the retirements begun: a batch counts as
    // its first event's cause, which may be a neighbour's meanwhile.
    let events = |causes: &[&str]| {
        let log = f.log();
        causes
            .iter()
            .map(|c| log.matches(&format!("offload retirement event: cause {c}")).count())
            .sum::<usize>()
    };
    let completed = || f.log().matches("offload retirement completed").count();
    // The kernel may notify the device's routes before the link.
    let link: &[&str] = &["link", "foreign_routing"];
    let triggers: [(&[&str], &str, &str); 3] = [
        (
            &["foreign_routing"],
            "ip route add 192.0.2.0/24 dev lo table 4242",
            "ip route del 192.0.2.0/24 dev lo table 4242",
        ),
        (
            &["ruleset"],
            "nft add table inet m7foreign",
            "nft delete table inet m7foreign",
        ),
        (link, "ip link set lan mtu 1400", "ip link set lan mtu 1500"),
    ];
    for (causes, change, undo) in triggers {
        for (step, command) in [("change", change), ("undo", undo)] {
            wait_quiet(&t, &f)?;
            let (before, done) = (events(causes), completed());
            let handle = flowtable_handle(&t)?;
            t.router().sh(command)?;
            t.wait_for(&format!("{causes:?} after {command}"), Duration::from_secs(2), || {
                Ok(events(causes) > before && completed() > done)
            })
            .with_context(|| log_tail(&f))?;
            // The flowtable was destroyed and created again: every
            // accelerated connection went back to the slow path.
            assert_ne!(flowtable_handle(&t)?, handle, "after {command}");
            if step == "change" {
                // Accelerated again once both directions recorded new
                // evidence.
                for i in 0..dsts.len() {
                    accelerated(i, &format!("after {command}"))?;
                }
            }
        }
    }
    // Promiscuity is no trigger (S8b Q5): accelerated before the toggle
    // (after the last undo's retirement), still accelerated after it.
    for i in 0..dsts.len() {
        accelerated(i, "before the promiscuity toggle").with_context(|| {
            format!(
                "ruleset counters:\n{}",
                t.router()
                    .sh("nft list counters table inet polywan")
                    .unwrap_or_default()
            )
        })?;
    }
    // A neighbour new to the cache may retire meanwhile, and the flowtable
    // with it.
    let before = events(link);
    t.router()
        .sh("ip link set lan promisc on && ip link set lan promisc off")?;
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(events(link), before, "a promiscuity toggle retired:\n{}", f.log());
    for i in 0..dsts.len() {
        accelerated(i, "after the promiscuity toggle")?;
    }
    Ok(())
}

/// AS-73 (part): a neighbour's new link-layer address on a listed device
/// retires (`neighbour`), and so does its return; a state change with the
/// same address does not (FR-OFL-5); a neighbour the
/// cache does not know retires. A VXLAN device's forwarding entries,
/// which carry a remote address, a port and a VNI, are decoded: the strict
/// subscription goes on.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_a_neighbours_new_address_retires() -> Result<()> {
    let t = build();
    let dst = plan::server(Family::V4, 2);
    let flows = lan_flows(&t, &[dst])?;
    let f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    flows.wait(&t, dst, true, Duration::from_secs(5))?;
    let link: serde_json::Value = serde_json::from_str(&t.ns(Node::Client).sh("ip -j link show lan")?)?;
    let mac = link[0]["address"].as_str().context("the client's address")?.to_owned();
    let client = plan::LAN_CLIENT_V4;
    let neighbour = |lladdr: &str, nud: &str| {
        t.router()
            .sh(&format!("ip neigh replace {client} lladdr {lladdr} nud {nud} dev lan"))
    };
    // The retirements an address causes, named by the daemon's log; other
    // neighbours (a peer's link-local address new to the cache) may retire
    // meanwhile.
    let named = |address: &str| {
        let address = format!("address: {address},");
        f.log()
            .lines()
            .filter(|l| l.contains("a neighbour or forwarding entry retires") && l.contains(&address))
            .count()
    };
    let client_s = client.to_string();
    // The same address: cached, nothing retires.
    neighbour(&mac, "reachable")?;
    wait_quiet(&t, &f)?;
    let before = named(&client_s);
    neighbour(&mac, "stale")?;
    std::thread::sleep(Duration::from_millis(300));
    wait_quiet(&t, &f)?;
    assert_eq!(named(&client_s), before, "a state change retired:\n{}", log_tail(&f));
    // Another address, then the real one again: each retires.
    let handle = flowtable_handle(&t)?;
    neighbour("02:00:00:00:00:99", "reachable")?;
    t.wait_for("another address", Duration::from_secs(2), || {
        Ok(named(&client_s) > before)
    })?;
    wait_quiet(&t, &f)?;
    assert_ne!(flowtable_handle(&t)?, handle);
    neighbour(&mac, "reachable")?;
    t.wait_for("the real address again", Duration::from_secs(2), || {
        Ok(named(&client_s) > before + 1)
    })?;
    flows.wait(&t, dst, true, Duration::from_secs(10))?;
    // An address the cache does not know.
    t.router()
        .sh("ip neigh replace 198.51.100.77 lladdr 02:00:00:00:00:77 nud reachable dev lan")?;
    t.wait_for("an unknown address", Duration::from_secs(2), || {
        Ok(named("198.51.100.77") == 1)
    })?;
    // A VXLAN device's entries (on a device offload does not watch).
    t.router()
        .sh("ip link add vx0 type vxlan id 42 dstport 4789 && ip link set vx0 up \
         && bridge fdb append 00:00:00:00:00:00 dev vx0 dst 192.0.2.50 \
         && bridge fdb add 02:00:00:00:00:62 dev vx0 dst 192.0.2.51 self permanent")?;
    std::thread::sleep(Duration::from_millis(300));
    let lost = "offload suspended until the neighbours are read again";
    assert!(!f.log().contains(lost), "{}", f.log());
    t.router()
        .sh("ip neigh replace 198.51.100.78 lladdr 02:00:00:00:00:78 nud reachable dev lan")?;
    t.wait_for(
        "an unknown address after VXLAN's entries",
        Duration::from_secs(2),
        || Ok(named("198.51.100.78") == 1),
    )?;
    assert!(!f.log().contains(lost), "{}", f.log());
    Ok(())
}

/// AS-73 (part, FR-OFL-12, both families): accelerated connections go on
/// when the client's neighbour entry goes, which from Linux 6.19 the
/// flowtable does not resolve again: PolyWAN asks the kernel to. Removed
/// by hand here, as the kernel's collection removes it on a network with
/// many neighbours; then with the client silent for 4 s, past the
/// kernel's own attempts.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_a_neighbour_that_goes_is_resolved_again() -> Result<()> {
    let t = build();
    let dsts = [Family::V4, Family::V6].map(|f| plan::server(f, 2));
    let flows = lan_flows(&t, &dsts)?;
    let both = [Family::V4, Family::V6];
    let f = start(&t, &polywan::config(&ab(), &both, &HealthSpec::fast(), "", ""))?;
    let forget = || {
        both.iter().try_for_each(|family| {
            let client = lan_client(*family);
            t.router().sh(&format!("ip neigh del {client} dev lan")).map(|_| ())
        })
    };
    for (silence, gap) in [(0, 1500), (4, 8500)] {
        let mut running = Vec::new();
        for d in dsts {
            running.push((d, t.start_flow(Node::Client, d, Duration::from_millis(50))?));
            flows.wait(&t, d, true, Duration::from_secs(10))?;
        }
        wait_quiet(&t, &f)?;
        if silence > 0 {
            t.ns(Node::Client).sh("nft 'table netdev silent { \
                 chain in { type filter hook ingress device lan priority 0; policy drop; }; }'")?;
        }
        forget()?;
        std::thread::sleep(Duration::from_secs(silence));
        if silence > 0 {
            t.ns(Node::Client).sh("nft delete table netdev silent")?;
        }
        std::thread::sleep(Duration::from_secs(5));
        for (d, flow) in running {
            let r = flow.stop()?;
            assert!(
                r.continuous(Duration::from_millis(gap)),
                "{d}, the client silent for {silence} s: {r:?}\n{}",
                log_tail(&f)
            );
        }
    }
    Ok(())
}

/// AS-73 (part, FR-OFL-12): a client behind a downstream router, whose
/// route the view does not keep (private, of `main`, through a downlink):
/// the neighbour that goes is the router, at neither end of the
/// connection. Then a static entry made right after the deletion stays
/// permanent: resolving it again would make it dynamic.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_a_downstream_router_is_resolved_again_and_a_static_entry_kept() -> Result<()> {
    let t = build();
    let (client, routed) = (lan_client(Family::V4), "10.20.0.5");
    t.ns(Node::Client).sh(&format!(
        "ip addr add {routed}/32 dev lo && ip route change default via {} dev lan src {routed}",
        plan::LAN_ROUTER_V4
    ))?;
    t.router()
        .sh(&format!("ip route add 10.20.0.0/16 via {client} dev lan"))?;
    let d = plan::server(Family::V4, 2);
    let point = tcp_point("lan", "lan", routed.parse()?, d);
    let flows = Flows::new(&t, vec![(d, vec![point])])?;
    let f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let flow = t.start_flow(Node::Client, d, Duration::from_millis(50))?;
    flows.wait(&t, d, true, Duration::from_secs(10))?;
    wait_quiet(&t, &f)?;
    t.router().sh(&format!("ip neigh del {client} dev lan"))?;
    std::thread::sleep(Duration::from_secs(4));
    let link: serde_json::Value = serde_json::from_str(&t.ns(Node::Client).sh("ip -j link show lan")?)?;
    let mac = link[0]["address"].as_str().context("the client's address")?;
    t.router().sh(&format!(
        "ip neigh del {client} dev lan; ip neigh replace {client} lladdr {mac} nud permanent dev lan"
    ))?;
    std::thread::sleep(Duration::from_secs(2));
    let entry = t.router().sh(&format!("ip neigh show {client} dev lan"))?;
    assert!(entry.contains("PERMANENT"), "{entry}\n{}", log_tail(&f));
    let r = flow.stop()?;
    let went_on = r.continuous(Duration::from_millis(1500));
    assert!(went_on, "{r:?}\n{}", log_tail(&f));
    Ok(())
}

/// AS-73 (part, FR-OFL-12, both families): accelerated connections go on
/// when the kernel itself collects the client's neighbour entry. The
/// collection begins at 128 neighbours and removes an entry 60 s after its
/// last use: an idle neighbour goes and is not asked for, the client of
/// accelerated connections comes back. Only where the flowtable does not
/// resolve: elsewhere the client's entry is never collected.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_a_collected_neighbour_is_resolved_again() -> Result<()> {
    if !::polywan::offload::kernel::Release::running().is_some_and(|k| k.flowtable_skips_resolution()) {
        eprintln!("skipped: this kernel's flowtable resolves its neighbours");
        return Ok(());
    }
    let t = build();
    let both = [Family::V4, Family::V6];
    let dsts = both.map(|f| plan::server(f, 2));
    let flows = lan_flows(&t, &dsts)?;
    t.router().sh("for i in $(seq 101 250); do \
         echo neigh add 198.51.100.$i lladdr 02:00:00:00:01:01 dev lan nud permanent; \
         echo neigh add 2001:db8:77::$i lladdr 02:00:00:00:01:01 dev lan nud permanent; \
         done | ip -b - \
         && ip neigh add 198.51.100.99 lladdr 02:00:00:00:01:02 dev lan nud stale")?;
    let f = start(&t, &polywan::config(&ab(), &both, &HealthSpec::fast(), "", ""))?;
    let mut running = Vec::new();
    for d in dsts {
        running.push((d, t.start_flow(Node::Client, d, Duration::from_millis(50))?));
        flows.wait(&t, d, true, Duration::from_secs(10))?;
    }
    let asked = || -> Vec<String> {
        let log = f.log();
        log.lines()
            .filter(|l| l.contains("asked for again"))
            .map(str::to_owned)
            .collect()
    };
    t.wait_for("the client's entries collected", Duration::from_secs(150), || {
        let asked = asked();
        Ok(both.iter().all(|family| {
            let client = lan_client(*family).to_string();
            asked.iter().any(|l| l.contains(&client))
        }))
    })
    .with_context(|| log_tail(&f))?;
    std::thread::sleep(Duration::from_secs(3));
    for (d, flow) in running {
        let r = flow.stop()?;
        let went_on = r.continuous(Duration::from_millis(1500));
        assert!(went_on, "{d}: {r:?}\n{}", log_tail(&f));
    }
    let asked = asked();
    assert!(!asked.iter().any(|l| l.contains("198.51.100.99")), "{asked:#?}");
    let idle = t.router().sh("ip neigh show 198.51.100.99 dev lan")?;
    assert_eq!(idle.trim(), "", "the idle neighbour was not collected");
    Ok(())
}

/// The router's bridge downlink, with the bridge's ageing time `ageing`
/// (centiseconds) set before the daemon starts: a later change is a link
/// change of a listed stack, which retires.
fn bridge_downlink(ageing: Option<u32>) -> Result<Topology> {
    let t = build_with(testbed::Options {
        downlink: testbed::Downlink::Bridge,
        ..testbed::Options::default()
    });
    if let Some(a) = ageing {
        t.router().sh(&format!("ip link set lan type bridge ageing_time {a}"))?;
    }
    Ok(t)
}

/// Whether the bridge `lan` holds an entry for `mac`.
fn fdb_holds(t: &Topology, mac: &str) -> Result<bool> {
    Ok(t.router().sh("bridge fdb show br lan")?.contains(mac))
}

/// AS-73 (part, FR-OFL-5, FR-OFL-11): on a bridge downlink, a client's
/// forwarding entry that ages out retires nothing, nor does its return on
/// the same port (the cache keeps the last port); back on another port
/// after its ageing, it retires (`neighbour`). An entry the cache does not
/// know retires too.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_a_forwarding_move_after_ageing_retires() -> Result<()> {
    // 3 s: the bridge removes an entry within a few seconds more.
    let t = bridge_downlink(Some(300))?;
    let f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let mac = "02:00:00:00:00:51";
    // The entry named by the daemon's log when it retires; other
    // neighbours may retire meanwhile.
    let entry = "mac: [2, 0, 0, 0, 0, 81]";
    let named = || f.log().matches(entry).count();
    let learn = |port: &str| {
        t.router()
            .sh(&format!("bridge fdb replace {mac} dev {port} master dynamic"))
    };
    let aged = || {
        t.wait_for("the entry's ageing", Duration::from_secs(15), || {
            Ok(!fdb_holds(&t, mac)?)
        })
    };
    // The start's late events first: a completed retirement is logged with
    // the cause of its batch's first event (injected, 2026-12-31: a route
    // change just before the entry). One may still come with the entry, so
    // what counts is a retirement begun after the entry's own event.
    wait_quiet(&t, &f)?;
    let quiet = f.log().len();
    // Without VLAN filtering the bridge adds an entry for VLAN 0 and one
    // for the port's VLAN 1: one batch or two.
    learn("lan-client")?;
    let retired = || {
        let log = f.log();
        let mut rest = log.get(quiet..).unwrap_or_default();
        [
            entry,
            "offload retirement event: cause neighbour",
            "offload retirement begins",
            "offload retirement completed",
        ]
        .iter()
        .all(|step| {
            let at = rest.find(step);
            rest = &rest[at.unwrap_or_default()..];
            at.is_some()
        })
    };
    // Up to two retirements in a row, each of two or three nft runs.
    t.wait_for("an unknown entry's retirement", Duration::from_secs(20), || {
        Ok(retired())
    })
    .with_context(|| log_tail(&f))?;
    wait_quiet(&t, &f)?;
    let learnt = named();
    assert!(learnt >= 1, "{}", f.log());
    aged()?;
    learn("lan-client")?;
    std::thread::sleep(Duration::from_millis(500));
    wait_quiet(&t, &f)?;
    assert_eq!(
        named(),
        learnt,
        "the ageing or the return on the same port retired:\n{}",
        f.log()
    );
    aged()?;
    std::thread::sleep(Duration::from_millis(300));
    learn("lan-ctr")?;
    t.wait_for("back on another port", Duration::from_secs(2), || Ok(named() > learnt))?;
    Ok(())
}

/// AS-73 (part, FR-OFL-5): more forwarding entries on a
/// listed bridge than PolyWAN keeps report `offload_neighbour_overflow`,
/// naming the bridge, and an address it does not know still retires.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_an_overflowing_bridge_is_named_and_unknown_addresses_retire() -> Result<()> {
    let t = bridge_downlink(None)?;
    let f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let entries = ::polywan::offload::neigh::CAPACITY + 500;
    let batch = f.dir.join("fdb.batch");
    let text: String = (0..entries)
        .map(|i| {
            format!(
                "fdb add 02:aa:00:00:{:02x}:{:02x} dev lan-ctr master static\n",
                i >> 8,
                i & 0xff
            )
        })
        .collect();
    std::fs::write(&batch, text)?;
    t.router().sh(&format!("bridge -batch {}", batch.display()))?;
    f.wait_log(
        &t,
        "lan has more neighbour or forwarding entries than offload keeps",
        1,
        Duration::from_secs(60),
    )?;
    let mut finding = None;
    t.wait_for("the overflow's finding", Duration::from_secs(5), || {
        finding = common::finding(&f.status()?, Code::OffloadNeighbourOverflow).cloned();
        Ok(finding.is_some())
    })?;
    let finding = finding.context("checked")?;
    assert!(finding.to_string().contains("lan has more addresses"), "{finding}");
    // Once the flood's retirements settled, an address the cache does not
    // know still retires.
    let completed = "offload retirement completed";
    let mut last = f.log().matches(completed).count();
    t.wait_for("the flood's retirements to settle", Duration::from_secs(60), || {
        std::thread::sleep(Duration::from_millis(500));
        let now = f.log().matches(completed).count();
        Ok(std::mem::replace(&mut last, now) == now)
    })?;
    t.router()
        .sh("bridge fdb add 02:bb:00:00:00:01 dev lan-ctr master static")?;
    f.wait_log(&t, completed, last + 1, Duration::from_secs(5))?;
    Ok(())
}

/// The nftables lane's steps in the faults file from `from` on: the
/// applications of elements and the retirements.
/// The element changes and retirements among the nftables lane's steps
/// since `from`, a retirement by its first phase (or its one transaction).
fn lane_steps(faults: &Faults, from: usize) -> Vec<String> {
    faults
        .steps()
        .into_iter()
        .skip(from)
        .filter(|s| s == ELEMENTS || s == RETIRE || *s == format!("{RETIRE}: removal"))
        .map(|s| if s == ELEMENTS { s } else { RETIRE.to_owned() })
        .collect()
}

const ELEMENTS: &str = "apply the nftables elements";
const RETIRE: &str = "retire the offload objects";

/// AS-73 (part, FR-OFL-5): a batch whose 20 ms elapse
/// while one of PolyWAN's nftables applications runs (an element change of
/// the kill switch's local networks, held in flight by a test hook) starts
/// when that application completes; an application waiting when a
/// retirement completes, with another batch pending, goes first, and that
/// batch's retirement follows it.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_retirements_wait_for_an_application_in_flight() -> Result<()> {
    let t = build();
    // The kill switch keeps the local networks in sets of PolyWAN's table;
    // its overlay need not exist.
    let mut f = t.prepare_polywan(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = true",
        "[[overlay]]\ninterface = \"wg0\"\n",
    ))?;
    let faults = Faults::new(&mut f);
    let hold = f.dir.join("hold");
    f.set_env("POLYWAN_TEST_HOLD_NFT", &hold.display().to_string());
    let f = start_prepared(&t, f)?;
    let mut held = 0;
    let mut wait_held = |what: &str| {
        held += 1;
        let path = hold.with_extension("held");
        t.wait_for(what, Duration::from_secs(3), || {
            Ok(std::fs::read_to_string(&path).unwrap_or_default().lines().count() >= held)
        })
    };
    let completed = "offload retirement completed";
    // An on-link private route on A: a local network (an element change)
    // and another program's route (a retirement's event). Under load the
    // batch's 20 ms can elapse before the State dispatches the elements:
    // the retirement then runs first, as specified, and the attempt is
    // repeated.
    for attempt in 1..=3 {
        wait_quiet(&t, &f)?;
        let from = faults.steps().len();
        let before = f.log().matches(completed).count();
        std::fs::write(&hold, ELEMENTS)?;
        t.router().sh("ip route add 10.71.0.0/24 dev wana")?;
        wait_held("the elements held")?;
        std::thread::sleep(Duration::from_millis(300));
        let first = lane_steps(&faults, from).first().cloned();
        if first.as_deref() == Some(RETIRE) && attempt < 3 {
            std::fs::remove_file(&hold)?;
            t.router().sh("ip route del 10.71.0.0/24 dev wana")?;
            continue;
        }
        assert_eq!(f.log().matches(completed).count(), before, "a retirement ran meanwhile");
        std::fs::remove_file(&hold)?;
        f.wait_log(&t, completed, before + 1, Duration::from_secs(2))?;
        let steps = lane_steps(&faults, from);
        assert!(steps.starts_with(&[ELEMENTS.into(), RETIRE.into()]), "{steps:?}");
        break;
    }
    // A retirement held; meanwhile another event and an element change.
    wait_quiet(&t, &f)?;
    let from = faults.steps().len();
    std::fs::write(&hold, RETIRE)?;
    t.router().sh("ip route add 192.0.2.0/24 dev lo table 4242")?;
    wait_held("the retirement held")?;
    t.router().sh("ip route del 10.71.0.0/24 dev wana")?;
    std::thread::sleep(Duration::from_millis(300));
    std::fs::remove_file(&hold)?;
    // A neighbour that retires meanwhile joins the pending batch.
    t.wait_for(
        "the held retirement, the elements and a retirement",
        Duration::from_secs(3),
        || Ok(lane_steps(&faults, from).len() >= 3),
    )?;
    let steps = lane_steps(&faults, from);
    assert!(
        steps.starts_with(&[RETIRE.into(), ELEMENTS.into(), RETIRE.into()]),
        "{steps:?}\n{}",
        f.log()
            .lines()
            .rev()
            .take(60)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    );
    t.router().sh("ip route del 192.0.2.0/24 dev lo table 4242")?;
    Ok(())
}

/// AS-74 (part, FR-OFL-9): a failed retirement is retried once at once;
/// when the retry fails too, offload is suspended with
/// `offload_retirement_failed` and its objects are removed by name at once,
/// while the table's replacement waits for its backoff; it resumes at the next full reconciliation that finds the
/// table consistent.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_failed_retirement_suspends_until_a_full_reconciliation() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        "",
    ))?;
    let faults = Faults::new(&mut f);
    let dst = plan::server(Family::V4, 1);
    let flows = lan_flows(&t, &[dst])?;
    let f = start_prepared(&t, f)?;
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    flows.wait(&t, dst, true, Duration::from_secs(5))?;
    offload_quiet(&f)?;
    faults.arm_matching("retire the offload objects")?;
    t.router().sh("ip route add 192.0.2.0/24 dev lo table 4242")?;
    f.wait_log(&t, "offload retirement failed again", 1, Duration::from_secs(2))
        .with_context(|| format!("{:?}\n{}", faults.steps(), log_tail(&f)))?;
    f.wait_log(&t, "offload objects removed", 1, Duration::from_secs(2))?;
    let steps = faults.steps();
    assert_eq!(
        steps
            .iter()
            .filter(|s| *s == "retire the offload objects: removal failed")
            .count(),
        2,
        "retried once: {steps:?}"
    );
    assert!(steps.iter().any(|s| s == "remove the offload objects"), "{steps:?}");
    assert!(!flowtable_exists(&t)?, "removed by name");
    flows.wait(&t, dst, false, Duration::from_secs(2))?;
    f.wait_log(
        &t,
        "offload_changed: offload suspended: offload_retirement_failed",
        1,
        Duration::from_secs(2),
    )?;
    // The status (FR-API-6): the state, its reason with its finding, the
    // interfaces' rows.
    let s = f.status()?;
    assert_eq!(s["offload"]["state"], "suspended", "{}", s["offload"]);
    assert_eq!(
        s["offload"]["reasons"]["entries"][0]["code"],
        Code::OffloadRetirementFailed.as_str()
    );
    ::polywan::doc::testing::expect_code(&s, Code::OffloadRetirementFailed);
    assert!(
        common::finding(&s, Code::OffloadRetirementFailed).is_some(),
        "{}",
        s["findings"]["entries"]
    );
    assert_eq!(s["downlinks"][0]["offload"]["eligible"], true, "{}", s["downlinks"]);
    assert_eq!(s["uplinks"][0]["offload"]["eligible"], true, "{}", s["uplinks"]);
    faults.disarm()?;
    // A full reconciliation (every 10 s) that finds the table consistent
    // ends it, and the objects come back.
    f.wait_log(&t, "offload_retirement_failed ends", 1, Duration::from_secs(25))?;
    t.wait_for("the flowtable again", Duration::from_secs(4), || flowtable_exists(&t))?;
    flows.wait(&t, dst, true, Duration::from_secs(10))?;
    // The return's event is damped (FR-EV-4): logged up to 10 s after the
    // suspension's, independently of the recovery checked above.
    f.wait_log(&t, "offload_changed: offload active", 2, Duration::from_secs(12))?;
    let s = f.status()?;
    assert_eq!(s["offload"]["state"], "active", "{}", s["offload"]);
    assert!(
        s["offload"]["retirements"]["by_cause"]["startup"] == 1,
        "{}",
        s["offload"]
    );
    t.router().sh("ip route del 192.0.2.0/24 dev lo table 4242")?;
    Ok(())
}

/// AS-74 (part, FR-OFL-9, IMPL-7): `polywan remove-offload` leaves a live
/// daemon's objects alone (it holds the instance lock); after SIGKILL it
/// removes them with the transaction prepared at startup, leaving the rest
/// of the table and the inert per-slot objects, and finds nothing the
/// second time; the next start installs them again; a clean stop with
/// `"keep"` removes them and keeps the table.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_removal_after_a_kill_and_at_a_stop() -> Result<()> {
    let t = build();
    let dst = plan::server(Family::V4, 1);
    let flows = lan_flows(&t, &[dst])?;
    let f = prepare_for_kill(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let f = start_prepared(&t, f)?;
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    flows.wait(&t, dst, true, Duration::from_secs(5))?;
    let script = f.lock.parent().context("runtime directory")?.join("offload-remove.nft");
    let text = std::fs::read_to_string(&script)?;
    assert!(text.ends_with("delete flowtable inet polywan ofl_ft\n"), "{text}");
    let remove = |f: &Polywan| -> Result<String> {
        let out = f.cli(&["remove-offload"])?;
        let text = polywan::output_text(&out);
        anyhow::ensure!(out.status.success(), "remove-offload: {text}");
        Ok(text)
    };
    let out = remove(&f)?;
    assert!(out.contains("owns its offload objects"), "{out}");
    // Outside a retirement: between its two phases there is no flowtable.
    wait_quiet(&t, &f)?;
    assert!(flowtable_exists(&t)?, "a live daemon's objects stay");
    let mut f = kill_with_objects(&t, f)?;
    // A trusted script of an earlier form, without the flowtable's
    // deletion: this release's statements follow.
    let partial: String = text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("delete flowtable"))
        .take(1)
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(!partial.is_empty(), "{text}");
    std::fs::write(&script, &partial)?;
    let out = remove(&f)?;
    assert!(out.contains("offload objects removed"), "{out}");
    assert!(!flowtable_exists(&t)?);
    let table = t.router().sh("nft list table inet polywan")?;
    assert!(
        table.contains("chain ofl_a_0") && table.contains("chain prerouting"),
        "{table}"
    );
    flows.wait(&t, dst, false, Duration::from_secs(2))?;
    let out = remove(&f)?;
    assert!(out.contains("no offload objects to remove"), "{out}");
    // The next start: nothing left to remove, the objects again.
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_log(
        &t,
        "offload retirement completed: cause startup",
        1,
        Duration::from_secs(5),
    )?;
    assert!(!f.log().contains("left by an earlier run removed"), "{}", f.log());
    flows.wait(&t, dst, true, Duration::from_secs(10))?;
    let status = f.stop()?;
    assert!(status.success(), "{status:?}");
    assert!(f.log().contains("offload objects removed"), "{}", f.log());
    assert!(!flowtable_exists(&t)?);
    let table = t.router().sh("nft list table inet polywan")?;
    assert!(
        !table.contains("chain ofl_") && table.contains("chain prerouting"),
        "{table}"
    );
    Ok(())
}

/// AS-74 (part, IMPL-7): when the start cannot remove the
/// offload objects a killed run left, a pass only withdraws routes until
/// the daemon has removed them by name, which it does at once; the start's
/// installation completes after that.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_start_that_cannot_remove_leftovers_waits_for_their_removal() -> Result<()> {
    let t = build();
    let mut f = prepare_for_kill(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let faults = Faults::new(&mut f);
    let f = start_prepared(&t, f)?;
    let mut f = kill_with_objects(&t, f)?;
    faults.arm_matching("left by an earlier run")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let log = f.log();
    let warned = log
        .find("routes are only withdrawn until they are removed")
        .with_context(|| format!("the start's removal failed:\n{log}"))?;
    let removed = warned
        + log[warned..]
            .find("offload objects removed")
            .with_context(|| format!("removed by name:\n{log}"))?;
    let before: Vec<&str> = log[warned..removed]
        .lines()
        .filter(|l| ["add ipv", "replace ipv"].iter().any(|op| l.contains(op)))
        .collect();
    assert!(
        before.is_empty(),
        "routes or rules changed before the removal: {before:?}"
    );
    faults.disarm()?;
    Ok(())
}

/// AS-74 (part): on a kernel before 6.14 (min), a UDP
/// stream timeout less than 60 s above the flowtable's UDP timeout
/// suspends offload with `"auto"`, with its finding, and offload resumes at
/// the full reconciliation after the defaults are back; from 6.14 (cur) the
/// settings do not matter.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_short_udp_timeout_suspends_before_6_14() -> Result<()> {
    let t = build();
    let before = ::polywan::offload::kernel::Release::running().is_some_and(|r| r.version < (6, 14, 0));
    let mut f = t.prepare_polywan(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        "",
    ))?;
    let stream = |s: u32| {
        t.router()
            .sh(&format!("sysctl -qw net.netfilter.nf_conntrack_udp_timeout_stream={s}"))
    };
    stream(80)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    if !before {
        f.wait_log(&t, "offload_changed: offload active", 1, Duration::from_secs(5))?;
        assert_eq!(f.status()?["offload"]["reasons"]["entries"], serde_json::json!([]));
        stream(120)?;
        return Ok(());
    }
    f.wait_log(
        &t,
        "offload_changed: offload suspended: offload_udp_timeout",
        1,
        Duration::from_secs(5),
    )
    .with_context(|| log_tail(&f))?;
    assert!(!flowtable_exists(&t)?);
    let s = f.status()?;
    ::polywan::doc::testing::expect_code(&s, Code::OffloadUdpTimeout);
    let finding =
        common::finding(&s, Code::OffloadUdpTimeout).with_context(|| format!("{}", s["findings"]["entries"]))?;
    assert!(
        finding["summary"]
            .as_str()
            .is_some_and(|x| x.starts_with("flow offload is suspended: UDP connections would keep only 50 s")),
        "{finding}"
    );
    stream(120)?;
    f.wait_log(&t, "offload_changed: offload active", 1, Duration::from_secs(25))?;
    t.wait_for("the flowtable", Duration::from_secs(5), || flowtable_exists(&t))?;
    Ok(())
}

/// FR-OFL-5 as amended: retirements in two phases leave
/// no connection accelerated without its conntrack offload flag (kernel
/// defect F3b, FR-OFL-10): 64 TCP flows, 100 route retirements (another
/// program's route added, then deleted), each followed by an observation.
/// Retirements in one transaction reached that state within a few rounds
/// under the gate's load and within 1–53 rounds idle (the two cases below,
/// which still apply them that way, show it every run).
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_two_phase_retirements_leave_no_connection_without_its_flag() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let f = start(&t, &polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", ""))?;
    let dsts: Vec<IpAddr> = (1..=FLAGLESS_FLOWS).map(|n| plan::server(fam, n)).collect();
    flow_counters(&t, &dsts)?;
    let _flows = t.start_flows(Node::Client, dsts.clone(), Duration::from_millis(50))?;
    let completed = || f.log().matches("offload retirement completed").count();
    let phased = || f.log().matches("offload objects applied in two phases").count();
    let phased_before = phased();
    // Rounds in which some flow was seen accelerated: the others test
    // nothing.
    let mut tested = 0;
    for round in 0..100 {
        let before = completed();
        let change = if round % 2 == 0 { "add" } else { "del" };
        t.router()
            .ip(&format!("route {change} 192.0.2.0/24 dev lo table 4242"))?;
        t.wait_for("the retirement", Duration::from_secs(3), || Ok(completed() > before))?;
        std::thread::sleep(Duration::from_millis(500));
        let seen = observe(&t, &dsts)?;
        let flagless: Vec<String> = seen
            .iter()
            .zip(&dsts)
            .filter(|((s, _), _)| *s == Seen::Flagless)
            .map(|((_, e), d)| format!("{d}: {e:?}"))
            .collect();
        assert!(
            flagless.is_empty(),
            "round {round}: accelerated without their flag: {flagless:?}\n{}",
            log_tail(&f)
        );
        tested += usize::from(seen.iter().any(|(s, _)| *s == Seen::Flagged));
    }
    assert!(tested >= 90, "flows accelerated in only {tested} of 100 rounds");
    assert!(
        phased() >= phased_before + 100,
        "every retirement in two phases\n{}",
        log_tail(&f)
    );
    Ok(())
}

/// FR-OFL-5 as amended: the kernel behaviour
/// the two-phase retirement relies on, without PolyWAN. 32 TCP flows are
/// accelerated by a flowtable of their own table; after a route change the
/// table is deleted by `nft -f`, then, on a kernel whose flush waits only
/// for queued work, a barrier transaction is committed by a second `nft -f`
/// (PolyWAN's own sequence): once `nft` has exited no connection keeps
/// conntrack's offload flag, so the old flowtable is destroyed. A kernel
/// that drops the flush at the release of a netfilter socket fails here,
/// on every target and on the kernel canary's new kernels.
#[test]
#[ignore = "needs root and network namespaces"]
fn kernel_destroys_a_deleted_flowtable_before_nft_exits() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let r = t.router();
    let barrier = ::polywan::offload::kernel::Release::running().is_none_or(|k| k.conditional_flush());
    for u in [Uplink::A, Uplink::B] {
        t.wait_for("the line's default route", Duration::from_secs(20), || {
            Ok(t.os_default_route(u, fam)?.is_some())
        })?;
    }
    r.sysctl_set("net.ipv4.ip_forward", "1")?;
    let (a, b) = (Uplink::A.l3_iface(), Uplink::B.l3_iface());
    r.nft(&format!(
        "table inet m7knat {{\n  chain post {{\n    type nat hook postrouting priority 100; policy accept;\n    oifname {{ \"{a}\", \"{b}\" }} masquerade\n  }}\n}}\n"
    ))?;
    let table = format!(
        "table inet m7k {{\n  flowtable f {{\n    hook ingress priority 0; devices = {{ lan, {a}, {b} }};\n  }}\n  chain fw {{\n    type filter hook forward priority 0; policy accept;\n    ip protocol tcp ct state established flow add @f\n  }}\n}}\n"
    );
    r.nft(&table)?;
    let dsts: Vec<IpAddr> = (1..=32).map(|n| plan::server(fam, n)).collect();
    let _flows = t.start_flows(Node::Client, dsts.clone(), Duration::from_millis(50))?;
    let flagged = || -> Result<usize> {
        Ok(conntrack(&t)?
            .iter()
            .filter(|e| e.original.protocol == IPPROTO_TCP && dsts.contains(&e.original.dst) && e.offloaded())
            .count())
    };
    let accelerated = |what: &str| t.wait_for(what, Duration::from_secs(10), || Ok(flagged()? >= dsts.len() / 2));
    accelerated("the flows accelerated")?;
    let mut rounds = Vec::new();
    for round in 0..20 {
        let change = if round % 2 == 0 { "replace" } else { "del" };
        r.ip(&format!("route {change} 192.0.2.0/24 dev lo table 4242"))?;
        std::thread::sleep(Duration::from_millis(20));
        let before = flagged()?;
        let started = std::time::Instant::now();
        r.nft("delete table inet m7k\n")?;
        if barrier {
            r.nft(&format!(
                "table inet m7k {{\n}}\ncreate chain inet m7k {b}\ndelete chain inet m7k {b}\ndelete table inet m7k\n",
                b = ::polywan::nft::BARRIER_CHAIN
            ))?;
        }
        let took = started.elapsed();
        let left = flagged()?;
        eprintln!(
            "round {round}: flagged before {before}, after {left}; {} ms",
            took.as_millis()
        );
        rounds.push((before, left));
        r.nft(&table)?;
        accelerated("the flows accelerated again")?;
    }
    let tested = rounds.iter().filter(|(before, _)| *before > 0).count();
    assert!(
        tested >= 15,
        "flows accelerated before only {tested} of 20 removals: {rounds:?}"
    );
    assert!(
        rounds.iter().all(|(_, left)| *left == 0),
        "the flag outlived `nft` (barrier: {barrier}): {rounds:?}"
    );
    Ok(())
}

/// The kernel behaviour behind a limit of retirements (AS-24 on
/// min), without PolyWAN: the flowtable's destruction repairs the
/// conntrack timeout of each of its connections from the TCP state less
/// the flowtable's TCP timeout (30 s), down to zero for LAST_ACK. Before
/// 6.14 it does so also for a connection whose FIN already returned it to
/// the normal path and whose entry the flowtable's garbage collection has
/// not yet unlinked (up to a second; 6.1 repairs again, 6.6 and 6.12 have
/// upstream d2d31ea8cd80's single repair): a connection whose two FINs
/// passed in that second loses its conntrack entry at once, and its next
/// packets are invalid. From 6.14 (upstream fdbaf5163331, 03428ca5cee9)
/// such a connection keeps an entry, in CLOSE. Three accelerated TCP flows
/// are closed at once with the client's last acknowledgement dropped
/// (their entries stay in LAST_ACK), and the flowtable deleted 50 ms after,
/// in four rounds (before 6.6 up to twelve, until one loses its entries);
/// three more the same with the flowtable deleted 2.5 s after, once
/// collected.
/// A kernel whose behaviour disagrees (a distribution's backport) fails
/// here; 6.6 to 6.13 are only reported (not measured).
#[test]
#[ignore = "needs root and network namespaces"]
fn kernel_a_deleted_flowtable_ends_closing_connections_before_6_14() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let r = t.router();
    let version = ::polywan::offload::kernel::Release::running().map(|k| k.version);
    for u in [Uplink::A, Uplink::B] {
        t.wait_for("the line's default route", Duration::from_secs(20), || {
            Ok(t.os_default_route(u, fam)?.is_some())
        })?;
    }
    r.sysctl_set("net.ipv4.ip_forward", "1")?;
    let (a, b) = (Uplink::A.l3_iface(), Uplink::B.l3_iface());
    r.nft(&format!(
        "table inet m7knat {{\n  chain post {{\n    type nat hook postrouting priority 100; policy accept;\n    oifname {{ \"{a}\", \"{b}\" }} masquerade\n  }}\n}}\n"
    ))?;
    let table = format!(
        "table inet m7k {{\n  flowtable f {{\n    hook ingress priority 0; devices = {{ lan, {a}, {b} }};\n  }}\n  chain fw {{\n    type filter hook forward priority 0; policy accept;\n    ip protocol tcp ct state established flow add @f\n  }}\n}}\n"
    );
    // The client's pure acknowledgements: its last one, after the server's
    // FIN, never leaves.
    let client = t.ns(Node::Client);
    let drop_acks = format!(
        "table inet m7kd {{\n  chain out {{\n    type filter hook output priority 0; policy accept;\n    tcp dport {} tcp flags & (fin | syn | rst | psh | ack) == ack drop\n  }}\n}}\n",
        plan::TCP_PORT
    );
    // The flows to `dsts` closed, the flowtable deleted `after` that:
    // how many of their entries remain 200 ms later, and the milliseconds
    // from the closing's start to the deletion (the collection that saves
    // the entries runs about once a second).
    let round = |dsts: &[IpAddr], after: Duration| -> Result<(usize, u128)> {
        r.nft(&table)?;
        let flows = dsts
            .iter()
            .map(|d| t.start_flow(Node::Client, *d, Duration::from_millis(100)))
            .collect::<Result<Vec<_>>>()?;
        let entries = || -> Result<Vec<Entry>> {
            Ok(conntrack(&t)?
                .into_iter()
                .filter(|e| e.original.protocol == IPPROTO_TCP && dsts.contains(&e.original.dst))
                .collect())
        };
        t.wait_for("the flows accelerated", Duration::from_secs(10), || {
            Ok(entries()?.iter().filter(|e| e.offloaded()).count() == dsts.len())
        })?;
        client.nft(&drop_acks)?;
        // All closed at once: the collection that unlinks their flows runs
        // about once a second.
        let closing = Instant::now();
        std::thread::scope(|s| {
            let stops: Vec<_> = flows.into_iter().map(|f| s.spawn(move || f.stop())).collect();
            stops.into_iter().try_for_each(|h| {
                let report = h.join().map_err(|_| anyhow::anyhow!("a flow's stop panicked"))??;
                anyhow::ensure!(report.error.is_none(), "{report:?}");
                Ok(())
            })
        })?;
        // Both FINs crossed the router once the client's socket is in
        // TIME-WAIT.
        t.wait_for("both FINs of every flow", Duration::from_secs(3), || {
            let waiting = client.run("ss", ["-Htn", "state", "time-wait"])?;
            Ok(dsts
                .iter()
                .all(|d| waiting.lines().any(|l| l.contains(&format!(" {d}:{}", plan::TCP_PORT)))))
        })?;
        std::thread::sleep(after);
        r.nft("delete table inet m7k\n")?;
        let deleted = closing.elapsed().as_millis();
        std::thread::sleep(Duration::from_millis(200));
        let left = entries()?;
        client.nft("delete table inet m7kd\n")?;
        anyhow::ensure!(left.iter().all(|e| !e.offloaded()), "an entry kept its flag: {left:?}");
        Ok((left.len(), deleted))
    };
    // Rounds deleting soon: a collection between the closing and the
    // deletion saves that round's entries (inconclusive, not a failure).
    // Under the gate's load the deletion comes later (measured on min,
    // 2026-11-08, 80 rounds: every deletion more than a second after the
    // closing's start kept its entries, most at about 200 ms lost them),
    // so before 6.6 up to twelve rounds run, until one loses its entries;
    // otherwise four.
    let servers = |first: u8| -> Vec<IpAddr> { (first..first + 3).map(|n| plan::server(fam, n)).collect() };
    let losing = version.is_some_and(|v| v < (6, 6, 0));
    let (mut soon, mut soon_ms) = (Vec::new(), Vec::new());
    for n in 0..if losing { 12 } else { 4 } {
        let (left, ms) = round(&servers(1 + 3 * n), Duration::from_millis(50))?;
        soon.push(left);
        soon_ms.push(ms);
        if losing && left < 3 {
            break;
        }
    }
    let (late, late_ms) = round(&servers(37), Duration::from_millis(2500))?;
    let seen = format!(
        "kernel {version:?}: entries left of 3, flowtable deleted 50 ms after the closing {soon:?}, 2.5 s after {late}; milliseconds from the closing's start to the deletion {soon_ms:?}, {late_ms}"
    );
    eprintln!("{seen}");
    assert_eq!(late, 3, "{seen}");
    match version {
        Some(v) if v < (6, 6, 0) => assert!(
            soon.iter().any(|l| *l < 3),
            "no closing connection lost its entry: {seen}"
        ),
        Some(v) if v >= (6, 14, 0) => assert!(soon.iter().all(|l| *l == 3), "{seen}"),
        _ => {}
    }
    Ok(())
}

/// PLAT-6, FR-OFL-3: the kernel's PPPoE
/// transmission by a flowtable, without PolyWAN. A TCP flow from the LAN
/// leaves through provider C's PPPoE line under a flowtable listing the
/// line's whole stack; provider C counts the PPPoE frames that reach its
/// Ethernet device. From 6.19 to 7.0 the accelerated frames carry an empty
/// destination address (upstream 18d27bed0880, fixed in 7.1 by
/// 69c54f80f4a7); on every other kernel none does and the flow's frames
/// reach provider C past the router's forward chain. A kernel whose
/// behaviour disagrees with `pppoe_transmission_broken` (a distribution's
/// backport of the fix, a new regression) fails here.
#[test]
#[ignore = "needs root and network namespaces"]
fn kernel_pppoe_flowtable_frames_reach_the_session_peer() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let r = t.router();
    let broken = pppoe_broken();
    t.wait_for("provider C's default route", Duration::from_secs(30), || {
        Ok(t.os_default_route(Uplink::C, fam)?.is_some())
    })?;
    let dst = plan::server(fam, 1);
    r.sysctl_set("net.ipv4.ip_forward", "1")?;
    // Admitted after its first exchanges, which then complete on the
    // normal path on every kernel (on a broken one the flow's first
    // message, accelerated at once, never came back: u2604, 2026-11-03).
    r.sysctl_set("net.netfilter.nf_conntrack_acct", "1")?;
    r.ip(&format!("route add {dst}/32 dev ppp0"))?;
    r.nft(&format!(
        "table inet m7kp {{\n  flowtable f {{\n    hook ingress priority 0; devices = {{ lan, ppp0, wanc }};\n  }}\n  chain fw {{\n    type filter hook forward priority 0; policy accept;\n    ip daddr {dst} counter\n    ip protocol tcp ct state established ct original packets > 4 flow add @f\n  }}\n  chain post {{\n    type nat hook postrouting priority 100; policy accept;\n    oifname ppp0 masquerade\n  }}\n}}\n"
    ))?;
    // Provider C's Ethernet device: PPPoE session frames longer than LCP's
    // echoes, with an empty destination address, with the device's own
    // (the session's peer) and with any other.
    let peer = t.ns(Node::IspC).sh("cat /sys/class/net/wan/address")?;
    let peer = peer.trim();
    t.ns(Node::IspC).nft(&format!(
        "table netdev m7kc {{\n  chain in {{\n    type filter hook ingress device \"wan\" priority 0; policy accept;\n    ether type 0x8864 meta length > 60 ether daddr 00:00:00:00:00:00 counter\n    ether type 0x8864 meta length > 60 ether daddr {peer} counter\n    ether type 0x8864 meta length > 60 ether daddr != {{ 00:00:00:00:00:00, {peer} }} counter\n  }}\n}}\n"
    ))?;
    let listed = |node: Node, table: &str| -> Result<Vec<u64>> {
        Ok(counters(&t.ns(node).sh(&format!("nft list table {table}"))?))
    };
    // [empty destination, the peer's, any other], the router's forwarded.
    let read = || -> Result<(u64, u64, u64, u64)> {
        let c = listed(Node::IspC, "netdev m7kc")?;
        let fwd = listed(Node::Router, "inet m7kp")?;
        Ok((c[0], c[1], c[2], fwd[0]))
    };
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    t.wait_for("the flow accelerated", Duration::from_secs(10), || {
        Ok(conntrack(&t)?
            .iter()
            .any(|e| e.original.protocol == IPPROTO_TCP && e.original.dst == dst && e.offloaded()))
    })?;
    let (empty1, peer1, other1, fwd1) = read()?;
    std::thread::sleep(Duration::from_secs(3));
    let (empty2, peer2, other2, fwd2) = read()?;
    let seen = format!(
        "empty destination {empty1} -> {empty2}, the peer's {peer1} -> {peer2}, other {other1} -> {other2}, forwarded {fwd1} -> {fwd2} (broken by the release: {broken})"
    );
    eprintln!("{seen}");
    if broken {
        assert!(empty2 > 0, "no frame with an empty destination: {seen}");
    } else {
        assert_eq!((empty2, other2), (0, 0), "frames not sent to the peer: {seen}");
        assert!(
            peer2 - peer1 > (fwd2 - fwd1) + 4,
            "the flow's frames did not bypass the forward chain: {seen}"
        );
    }
    Ok(())
}

/// The VLANs of a VLAN-filtering bridge downlink ([`filter_vlans`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// As Incus ships it: every port and the bridge itself untagged on
    /// PVID 1.
    Untagged,
    /// On VLAN 10: the bridge itself and the client's port untagged, the
    /// container's port sending the bridge's own VLAN tagged, the
    /// container's IPv4 address on its VLAN device `eth0.10`.
    Tagged,
    /// As Proxmox VE makes a VLAN-aware bridge: every port untagged on
    /// PVID 1, the bridge's own, and trunking VLANs 2 to 4094 tagged.
    Trunk,
}

/// The bridge downlink `lan` made to filter VLANs of `protocol` in
/// `shape`. Returns `bridge vlan show`.
fn filter_vlans(t: &Topology, shape: Shape, protocol: &str) -> Result<String> {
    let r = t.router();
    r.sh(&format!(
        "ip link set lan type bridge vlan_filtering 1 vlan_protocol {protocol}"
    ))?;
    if shape == Shape::Trunk {
        r.sh("bridge vlan add vid 2-4094 dev lan-client && bridge vlan add vid 2-4094 dev lan-ctr")?;
    }
    if shape == Shape::Tagged {
        r.sh(
            "bridge vlan add vid 10 dev lan self pvid untagged && bridge vlan del vid 1 dev lan self \
         && bridge vlan add vid 10 dev lan-client pvid untagged && bridge vlan del vid 1 dev lan-client \
         && bridge vlan add vid 10 dev lan-ctr && bridge vlan del vid 1 dev lan-ctr",
        )?;
        t.container().sh(&format!(
            "ip addr flush dev eth0 && ip link add link eth0 name eth0.10 type vlan proto {protocol} id 10 \
         && ip link set eth0.10 up && ip addr add {}/24 dev eth0.10 && ip route replace default via {}",
            plan::LAN_CONTAINER_V4,
            plan::LAN_ROUTER_V4
        ))?;
    }
    let vlans = r.sh("bridge vlan show")?;
    eprintln!("{vlans}");
    for n in [Node::Client, Node::Container] {
        t.ns(n).sh("ip neigh flush all")?;
    }
    Ok(vlans)
}

/// FR-OFL-3 (Incus's bridge): a bridge that filters
/// VLANs, by the kernel's flowtable without PolyWAN. The router's bridge
/// downlink filters VLANs ([`filter_vlans`]). A TCP flow from each LAN host
/// to a server through line A, under a flowtable listing the bridge, its
/// ports and line A, is accelerated, stays continuous, and its packets
/// bypass the router's forward chain in both directions: the bridge's VLAN handling is right
/// in both directions, or the flow stalls; the bridge's own VLAN reaches
/// the container untagged where its port sends it untagged (trunk ports
/// too), tagged where it sends it tagged, except before 6.19, whose
/// flowtable leaves the tag out (PLAT-6: then only seen, the release's
/// expectation checked both ways). Then a full-speed transfer
/// from each (the bulk agent, 256 MiB echoed, TCP segmentation offload's
/// large packets through the flowtable's VLAN handling) completes with
/// nearly all its packets past the forward chain.
fn kernel_vlan_filtering_bridge(shape: Shape, protocol: &str) -> Result<()> {
    let fam = Family::V4;
    let t = bridge_downlink(None)?;
    let r = t.router();
    t.wait_for("line A's default route", Duration::from_secs(30), || {
        Ok(t.os_default_route(Uplink::A, fam)?.is_some())
    })?;
    let vlans = filter_vlans(&t, shape, protocol)?;
    let (d1, d2, d3, d4) = (
        plan::server(fam, 1),
        plan::server(fam, 2),
        plan::server(fam, 3),
        plan::server(fam, 4),
    );
    r.sysctl_set("net.ipv4.ip_forward", "1")?;
    r.sysctl_set("net.netfilter.nf_conntrack_acct", "1")?;
    r.nft(&format!(
        "table inet m7kb {{\n  flowtable f {{\n    hook ingress priority 0; devices = {{ lan, lan-client, lan-ctr, wana }};\n  }}\n  chain fw {{\n    type filter hook forward priority 0; policy accept;\n    ip daddr {d1} counter\n    ip daddr {d2} counter\n    ip daddr {d3} counter\n    ip daddr {d4} counter\n    ip saddr {d1} counter\n    ip saddr {d2} counter\n    ip saddr {d3} counter\n    ip saddr {d4} counter\n    ip protocol tcp ct state established ct original packets > 4 flow add @f\n  }}\n  chain post {{\n    type nat hook postrouting priority 100; policy accept;\n    oifname wana masquerade\n  }}\n}}\n"
    ))?;
    let forwarded = || -> Result<Vec<u64>> {
        let listed = r.sh("nft list table inet m7kb")?;
        Ok(counters(&listed))
    };
    // The frame on the wire (delivery is no proof,
    // a Linux host takes an untagged frame on the VLAN's lower device):
    // IPv4 from the container's servers arriving untagged at its eth0 (nft
    // reads a stripped tag back into the link-layer header).
    t.container().nft(&format!(
        "table netdev m7kv {{\n  chain in {{\n    type filter hook ingress device \"eth0\" priority 0; policy accept;\n    ether type ip ip saddr {{ {d2}, {d4} }} counter\n  }}\n}}\n"
    ))?;
    let untagged = || -> Result<u64> {
        let listed = t.container().sh("nft list table netdev m7kv")?;
        Ok(counters(&listed).first().copied().unwrap_or(0))
    };
    // Before 6.19 the flowtable sends a tagged port's packets untagged
    // (PLAT-6, FR-OFL-3): the container's flow is judged by its frames
    // alone, and no transfer is made from it.
    let tagged = shape == Shape::Tagged;
    let dropped = tagged && ::polywan::offload::kernel::Release::running().is_some_and(|k| k.bridge_vlan_tag_dropped());
    let flows = [
        t.start_flow(Node::Client, d1, Duration::from_millis(100))?,
        t.start_flow(Node::Container, d2, Duration::from_millis(100))?,
    ];
    t.wait_for("both flows accelerated", Duration::from_secs(10), || {
        let ct = conntrack(&t)?;
        Ok([d1, d2].iter().all(|d| {
            ct.iter()
                .any(|e| e.original.protocol == IPPROTO_TCP && e.original.dst == *d && e.offloaded())
        }))
    })
    .with_context(|| format!("{vlans}\n{:?}", forwarded().unwrap_or_default()))?;
    let (before, untagged_before) = (forwarded()?, untagged()?);
    std::thread::sleep(Duration::from_secs(4));
    let (after, untagged_after) = (forwarded()?, untagged()?);
    let reports = flows.map(|f| f.stop());
    let seen = format!(
        "forwarded {before:?} -> {after:?}, untagged at the container {untagged_before} -> {untagged_after} (dropped by the release: {dropped}), reports {reports:?}"
    );
    eprintln!("{seen}");
    // Untagged on the container's port for the bridge's own VLAN, tagged
    // on a port that sends it tagged except where the release drops the
    // tag: the counter proves itself in the untagged shapes.
    assert_eq!(
        untagged_after > untagged_before,
        !tagged || dropped,
        "the container's frames against the shape and the release: {seen}"
    );
    for (i, report) in reports.iter().enumerate().take(if dropped { 1 } else { 2 }) {
        let report = report.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
        assert!(report.continuous(Duration::from_secs(1)), "flow {i} stalled: {seen}");
        // Enough messages for the forward chain's 4 packets at most to tell
        // (about 40 on an idle host; each waits for the previous one's echo).
        assert!(report.received >= 20, "flow {i} echoed too little: {seen}");
        // Both directions: to the server, and back (counted apart).
        for c in [i, 4 + i] {
            assert!(
                after[c] - before[c] <= 4,
                "flow {i} kept taking the forward chain: {seen}"
            );
        }
    }
    let bytes = 256 << 20;
    let before = forwarded()?;
    let started = std::time::Instant::now();
    let bulks = std::thread::scope(|s| {
        let a = s.spawn(|| t.bulk(Node::Client, d3, bytes, Duration::from_secs(90)));
        let b = (!dropped).then(|| s.spawn(|| t.bulk(Node::Container, d4, bytes, Duration::from_secs(90))));
        [Some(a.join()), b.map(|b| b.join())]
    });
    let took = started.elapsed();
    let after = forwarded()?;
    let seen = format!("forwarded {before:?} -> {after:?} in {took:?}, transfers {bulks:?}");
    eprintln!("{seen}");
    for (i, bulk) in bulks.into_iter().enumerate() {
        let Some(bulk) = bulk else { continue };
        let report = bulk
            .map_err(|_| anyhow::anyhow!("transfer {i} panicked"))?
            .with_context(|| seen.clone())?;
        assert!(
            report.error.is_none() && report.received >= bytes as u64,
            "transfer {i} incomplete: {seen}"
        );
        // 256 MiB is over 180 000 full-size segments each way.
        for c in [2 + i, 6 + i] {
            assert!(
                after[c] - before[c] < 1000,
                "transfer {i} took the forward chain: {seen}"
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "needs root and network namespaces"]
fn kernel_vlan_filtering_bridge_untagged_as_incus_ships() -> Result<()> {
    kernel_vlan_filtering_bridge(Shape::Untagged, "802.1Q")
}

#[test]
#[ignore = "needs root and network namespaces"]
fn kernel_vlan_filtering_bridge_with_a_tagged_port() -> Result<()> {
    kernel_vlan_filtering_bridge(Shape::Tagged, "802.1Q")
}

#[test]
#[ignore = "needs root and network namespaces"]
fn kernel_vlan_filtering_bridge_with_trunk_ports_as_proxmox_makes_them() -> Result<()> {
    kernel_vlan_filtering_bridge(Shape::Trunk, "802.1Q")
}

#[test]
#[ignore = "needs root and network namespaces"]
fn kernel_vlan_filtering_bridge_8021ad_with_a_tagged_port() -> Result<()> {
    kernel_vlan_filtering_bridge(Shape::Tagged, "802.1ad")
}

/// AS-72 (part, ns; FR-OFL-3, PLAT-6): a bridge downlink that filters
/// VLANs as Proxmox VE makes a VLAN-aware bridge (trunk ports, the
/// bridge's own VLAN untagged) is eligible on every kernel and its flows
/// are accelerated.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_a_proxmox_vlan_aware_bridge_is_accelerated() -> Result<()> {
    let fam = Family::V4;
    let t = bridge_downlink(None)?;
    filter_vlans(&t, Shape::Trunk, "802.1Q")?;
    let (d1, d2) = (plan::server(fam, 1), plan::server(fam, 2));
    let container: IpAddr = plan::LAN_CONTAINER_V4.into();
    let flows = Flows::new(
        &t,
        vec![
            (d1, vec![tcp_point("lan-client", "lan", lan_client(fam), d1)]),
            (d2, vec![tcp_point("lan-ctr", "lan", container, d2)]),
        ],
    )?;
    let f = start(&t, &polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", ""))?;
    let row = status_row(&f.status()?, "downlinks", "interface", "lan");
    assert_eq!(row["offload"]["eligible"], true, "{row:#}");
    let running = [
        t.start_flow(Node::Client, d1, Duration::from_millis(100))?,
        t.start_flow(Node::Container, d2, Duration::from_millis(100))?,
    ];
    for d in [d1, d2] {
        flows.wait(&t, d, true, Duration::from_secs(10))?;
    }
    for (i, report) in running.map(|r| r.stop()).into_iter().enumerate() {
        let report = report?;
        assert!(report.continuous(Duration::from_secs(1)), "flow {i}: {report:?}");
    }
    Ok(())
}

/// AS-72 (part, ns; FR-OFL-3, FR-OFL-5, PLAT-6): a bridge downlink that
/// filters VLANs, with an untagged and a tagged port ([`filter_vlans`]).
/// From 6.19 it is eligible and its flows are accelerated; before, its
/// tagged port holds it back (`kernel_tagged_vlan`, naming the port) and
/// its flows take the normal path. The container's port then sends its
/// VLAN untagged (the container's address moved to eth0): from 6.19 the
/// bridge's own message about the port retires, and the container's flow
/// is accelerated again untagged, where a kept path would still tag its
/// packets; before 6.19 that message makes the bridge eligible and both
/// flows are accelerated. A change of the bridge's default VLAN (its own
/// link message) retires. Both flows stay continuous throughout.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_a_vlan_filtering_bridge_is_accelerated_and_its_vlan_changes_retire() -> Result<()> {
    let fam = Family::V4;
    let t = bridge_downlink(None)?;
    filter_vlans(&t, Shape::Tagged, "802.1Q")?;
    let held = ::polywan::offload::kernel::Release::running().is_some_and(|k| k.bridge_vlan_tag_dropped());
    let (d1, d2) = (plan::server(fam, 1), plan::server(fam, 2));
    let container: IpAddr = plan::LAN_CONTAINER_V4.into();
    let flows = Flows::new(
        &t,
        vec![
            (d1, vec![tcp_point("lan-client", "lan", lan_client(fam), d1)]),
            (d2, vec![tcp_point("lan-ctr", "lan", container, d2)]),
        ],
    )?;
    let config = polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", "");
    // Held back, the bridge leaves no pair of ends: no objects, so no
    // start's retirement to wait for.
    let f = if held {
        let mut f = t.prepare_polywan(&config)?;
        f.set_env("POLYWAN_LOG", "debug");
        f.start(&t)?;
        f.wait_installed(&t)?;
        f.wait_settled(&t)?;
        f
    } else {
        start(&t, &config)?
    };
    let lan = || -> Result<serde_json::Value> { Ok(status_row(&f.status()?, "downlinks", "interface", "lan")) };
    let row = lan()?;
    if held {
        assert_eq!(row["offload"]["reason"], "kernel_tagged_vlan", "{row:#}");
        assert!(
            row["offload"]["summary"]
                .as_str()
                .is_some_and(|x| x.starts_with("not accelerated: lan-ctr sends VLAN 10, this bridge's own, tagged")),
            "{row:#}"
        );
    } else {
        assert_eq!(row["offload"]["eligible"], true, "{row:#}");
    }
    let running = [
        t.start_flow(Node::Client, d1, Duration::from_millis(100))?,
        t.start_flow(Node::Container, d2, Duration::from_millis(100))?,
    ];
    for d in [d1, d2] {
        flows.wait(&t, d, !held, Duration::from_secs(10))?;
    }
    // A link event since `from` (a log offset) retired: a retirement begun
    // after it completed. Not by its batch's cause, which is the batch's
    // first event's: a neighbour's just before makes it `neighbour` (seen
    // under load, a gate run of 2026-11-07).
    let link = || f.log().len();
    let retired_link = |from: usize| {
        let log = f.log();
        let tail = log.get(from..).unwrap_or_default();
        tail.find("offload retirement event: cause link").is_some_and(|i| {
            tail[i..]
                .find("offload retirement begins")
                .is_some_and(|b| tail[i + b..].contains("offload retirement completed"))
        })
    };
    // The container's port untagged on VLAN 10, the container's address
    // moved from its VLAN device to eth0.
    let before = link();
    t.router().sh("bridge vlan add vid 10 dev lan-ctr pvid untagged")?;
    t.container().sh(&format!(
        "ip link del eth0.10 && ip addr add {container}/24 dev eth0 && ip route replace default via {}",
        plan::LAN_ROUTER_V4
    ))?;
    if held {
        t.wait_for("the bridge eligible", Duration::from_secs(3), || {
            Ok(lan()?["offload"]["eligible"] == true)
        })
        .with_context(|| format!("{:#}", lan().unwrap_or_default()))?;
    } else {
        t.wait_for("a retirement for the port's VLANs", Duration::from_secs(3), || {
            Ok(retired_link(before))
        })
        .with_context(|| log_tail(&f))?;
    }
    for d in [d1, d2] {
        flows.wait(&t, d, true, Duration::from_secs(10)).with_context(|| {
            format!(
                "{}\n{}",
                t.router().sh("bridge vlan show").unwrap_or_default(),
                log_tail(&f)
            )
        })?;
    }
    // The bridge's default VLAN (no port uses it: nothing else changes).
    let before = link();
    t.router().sh("ip link set lan type bridge vlan_default_pvid 30")?;
    t.wait_for("a retirement for the default VLAN", Duration::from_secs(3), || {
        Ok(retired_link(before))
    })
    .with_context(|| log_tail(&f))?;
    for d in [d1, d2] {
        flows.wait(&t, d, true, Duration::from_secs(10))?;
    }
    for (i, report) in running.map(|r| r.stop()).into_iter().enumerate() {
        let report = report?;
        assert!(report.continuous(Duration::from_secs(3)), "flow {i}: {report:?}");
    }
    Ok(())
}

/// AS-72 (part, ns; FR-OFL-3, FR-OFL-5): the
/// bridge's VLAN notifications, which no link message accompanies. A
/// bridge downlink filtering VLANs as Incus ships it, the client's flow
/// accelerated. Blocking the client's VLAN on its port (`bridge vlan set …
/// state blocking`, a VLAN option) retires, and the client then receives
/// nothing: an accelerated connection bypasses the bridge, whose path the
/// kernel builds without the VLAN's state, and the client's packets,
/// dropped on the bridge's ingress, leave no evidence to admit it again
/// (FR-OFL-4). Forwarding again, the flow is accelerated again. Then the
/// container's port also sends VLAN 30 tagged, and the bridge's default
/// VLAN moves to 30: the bridge and the client's port take it as their
/// PVID, the container's port keeps PVID 1 (it had VLAN 30 already), so
/// the routed VLAN 30 leaves tagged there; before 6.19 the bridge is held
/// back naming the port and VLAN 30, where a view keeping PVID 1 would
/// still call it eligible.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_a_bridges_vlan_notifications_retire_and_move_its_pvid() -> Result<()> {
    let fam = Family::V4;
    let t = bridge_downlink(None)?;
    filter_vlans(&t, Shape::Untagged, "802.1Q")?;
    let held = ::polywan::offload::kernel::Release::running().is_some_and(|k| k.bridge_vlan_tag_dropped());
    let d1 = plan::server(fam, 1);
    let flows = Flows::new(
        &t,
        vec![(d1, vec![tcp_point("lan-client", "lan", lan_client(fam), d1)])],
    )?;
    let f = start(&t, &polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", ""))?;
    let lan = || -> Result<serde_json::Value> { Ok(status_row(&f.status()?, "downlinks", "interface", "lan")) };
    assert_eq!(lan()?["offload"]["eligible"], true, "{:#}", lan()?);
    // The server's packets reaching the client.
    t.ns(Node::Client).nft(&format!(
        "table netdev m7kc {{\n  chain in {{\n    type filter hook ingress device \"lan\" priority 0; policy accept;\n    ip saddr {d1} counter\n  }}\n}}\n"
    ))?;
    let received = || -> Result<u64> {
        let listed = t.ns(Node::Client).sh("nft list table netdev m7kc")?;
        Ok(counters(&listed).first().copied().unwrap_or(0))
    };
    let running = t.start_flow(Node::Client, d1, Duration::from_millis(100))?;
    flows.wait(&t, d1, true, Duration::from_secs(10))?;
    // A link event since `from` (a log offset) retired: a retirement begun
    // after it completed. Not by its batch's cause, which is the batch's
    // first event's: a neighbour's just before makes it `neighbour` (seen
    // under load, a gate run of 2026-11-07).
    let link = || f.log().len();
    let retired_link = |from: usize| {
        let log = f.log();
        let tail = log.get(from..).unwrap_or_default();
        tail.find("offload retirement event: cause link").is_some_and(|i| {
            tail[i..]
                .find("offload retirement begins")
                .is_some_and(|b| tail[i + b..].contains("offload retirement completed"))
        })
    };
    let before = link();
    t.router().sh("bridge vlan set dev lan-client vid 1 state blocking")?;
    t.wait_for("a retirement for the blocked VLAN", Duration::from_secs(3), || {
        Ok(retired_link(before))
    })
    .with_context(|| log_tail(&f))?;
    std::thread::sleep(Duration::from_secs(1));
    let blocked = received()?;
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        received()?,
        blocked,
        "the server's packets reached the client through a blocked VLAN\n{}",
        t.router()
            .sh("bridge -d vlan show; conntrack -L 2>/dev/null")
            .unwrap_or_default()
    );
    let before = link();
    t.router().sh("bridge vlan set dev lan-client vid 1 state forwarding")?;
    t.wait_for(
        "a retirement for the VLAN forwarding again",
        Duration::from_secs(3),
        || Ok(retired_link(before)),
    )
    .with_context(|| log_tail(&f))?;
    flows
        .wait(&t, d1, true, Duration::from_secs(20))
        .with_context(|| log_tail(&f))?;
    let _ = running.stop();
    // The default VLAN moved to one the container's port sends tagged.
    t.router().sh("bridge vlan add vid 30 dev lan-ctr")?;
    t.router().sh("ip link set lan type bridge vlan_default_pvid 30")?;
    let vlans = t.router().sh("bridge vlan show")?;
    let pvid = |dev: &str| -> Result<Option<u64>> {
        let all: serde_json::Value = serde_json::from_str(&t.router().sh("bridge -j vlan show")?)?;
        Ok(all
            .as_array()
            .into_iter()
            .flatten()
            .filter(|d| d["ifname"] == dev)
            .flat_map(|d| d["vlans"].as_array().cloned().unwrap_or_default())
            .find(|v| v["flags"].as_array().is_some_and(|f| f.iter().any(|x| x == "PVID")))
            .and_then(|v| v["vlan"].as_u64()))
    };
    assert_eq!(
        (pvid("lan")?, pvid("lan-client")?, pvid("lan-ctr")?),
        (Some(30), Some(30), Some(1)),
        "{vlans}"
    );
    if held {
        t.wait_for("the bridge held back by its new PVID", Duration::from_secs(3), || {
            Ok(lan()?["offload"]["reason"] == "kernel_tagged_vlan")
        })
        .with_context(|| format!("{vlans}\n{:#}", lan().unwrap_or_default()))?;
        let row = lan()?;
        assert!(
            row["offload"]["summary"]
                .as_str()
                .is_some_and(|x| x.starts_with("not accelerated: lan-ctr sends VLAN 30, this bridge's own, tagged")),
            "{row:#}"
        );
    } else {
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(lan()?["offload"]["eligible"], true, "{vlans}\n{:#}", lan()?);
    }
    Ok(())
}

/// AS-74 (part, FR-OFL-9 as amended): a retirement whose
/// installation fails after its removal committed leaves no flowtable,
/// which the read-back establishes; the next application carrying the
/// objects, of the objects alone (FR-OFL-2: nothing else differs) and in
/// one transaction since nothing old remains, is its retry, and the
/// connections are accelerated again, offload never suspended.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_failed_installation_after_the_removal_is_retried_with_the_objects_alone() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let faults = Faults::new(&mut f);
    let dst = plan::server(Family::V4, 1);
    let flows = lan_flows(&t, &[dst])?;
    let f = start_prepared(&t, f)?;
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    flows.wait(&t, dst, true, Duration::from_secs(5))?;
    wait_quiet(&t, &f)?;
    let installation = format!("{RETIRE}: installation");
    faults.arm_matching(&installation)?;
    t.router().sh("ip route add 192.0.2.0/24 dev lo table 4242")?;
    f.wait_log(
        &t,
        "the offload objects could not be installed after the old ones' removal",
        1,
        Duration::from_secs(3),
    )?;
    let with_objects = "change the offload objects";
    t.wait_for("the retry", Duration::from_secs(3), || {
        Ok(faults.steps().iter().any(|s| s == with_objects))
    })
    .with_context(|| format!("{:?}\n{}", faults.steps(), log_tail(&f)))?;
    faults.disarm()?;
    let steps = faults.steps();
    let at = |what: &str| steps.iter().position(|s| s == what);
    let (removal, failed, replaced) = (
        at(&format!("{RETIRE}: removal")),
        at(&format!("{installation} failed")),
        at(with_objects),
    );
    assert!(
        removal < failed && failed < replaced && removal.is_some(),
        "the removal, the failed installation, then one transaction: {steps:?}"
    );
    assert!(
        t.wait_for("the flowtable again", Duration::from_secs(2), || flowtable_exists(&t))
            .is_ok()
    );
    flows.wait(&t, dst, true, Duration::from_secs(10))?;
    let s = f.status()?;
    assert_eq!(s["offload"]["state"], "active", "{}", s["offload"]);
    assert!(
        !f.log().contains("offload_changed: offload suspended"),
        "{}",
        log_tail(&f)
    );
    t.router().sh("ip route del 192.0.2.0/24 dev lo table 4242")?;
    Ok(())
}

/// AS-74 (part, FR-OFL-9 as amended): when the
/// application that retries a retirement whose second transaction failed
/// (the objects alone, FR-OFL-2) fails too, it counts as the retirement's
/// retry: offload is suspended
/// with `offload_retirement_failed`, the table applied without the
/// objects, and it resumes at the next full reconciliation.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_failed_retry_with_the_objects_suspends_as_the_retirement() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        "",
    ))?;
    let faults = Faults::new(&mut f);
    let hold = f.dir.join("hold");
    f.set_env("POLYWAN_TEST_HOLD_NFT", &hold.display().to_string());
    let dst = plan::server(Family::V4, 1);
    let flows = lan_flows(&t, &[dst])?;
    let f = start_prepared(&t, f)?;
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    flows.wait(&t, dst, true, Duration::from_secs(5))?;
    wait_quiet(&t, &f)?;
    offload_quiet(&f)?;
    // The retry held before it runs, so that its failure is injected too.
    let with_objects = "change the offload objects";
    std::fs::write(&hold, with_objects)?;
    faults.arm_matching(&format!("{RETIRE}: installation"))?;
    t.router().sh("ip route add 192.0.2.0/24 dev lo table 4242")?;
    let held = hold.with_extension("held");
    t.wait_for("the retry held", Duration::from_secs(3), || {
        Ok(std::fs::read_to_string(&held).is_ok_and(|h| h.contains(with_objects)))
    })
    .with_context(|| format!("{:?}\n{}", faults.steps(), log_tail(&f)))?;
    faults.arm_matching(with_objects)?;
    std::fs::remove_file(&hold)?;
    f.wait_log(
        &t,
        "offload_changed: offload suspended: offload_retirement_failed",
        1,
        Duration::from_secs(5),
    )?;
    assert!(
        !f.log().contains(Code::OffloadInstallFailed.as_str()),
        "{}",
        log_tail(&f)
    );
    faults.disarm()?;
    t.wait_for("the table without the objects", Duration::from_secs(3), || {
        Ok(!flowtable_exists(&t)? && t.router().sh("nft list table inet polywan").is_ok())
    })?;
    flows.wait(&t, dst, false, Duration::from_secs(2))?;
    f.wait_log(&t, "offload_retirement_failed ends", 1, Duration::from_secs(25))?;
    t.wait_for("the flowtable again", Duration::from_secs(5), || flowtable_exists(&t))?;
    flows.wait(&t, dst, true, Duration::from_secs(10))?;
    t.router().sh("ip route del 192.0.2.0/24 dev lo table 4242")?;
    Ok(())
}

/// A foreign forward rule queueing established traffic, which suspends
/// offload (FR-OFL-7, `offload_nfqueue`) until it is deleted.
const QUEUE_RULE: &str = "nft add table inet m7q && nft add chain inet m7q f '{ type filter hook forward priority 0; }' \
     && nft add rule inet m7q f ct state established queue num 7 bypass";

/// FR-OFL-9: a suspension removes the objects by name;
/// when that removal keeps failing, it is retried under its backoff (1 s,
/// then doubling), not at every pass, and `offload_removal_failed` is
/// reported; once it succeeds, the objects are gone and the rest of the
/// table stayed.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_failing_removal_for_a_suspension_waits_for_its_backoff() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let faults = Faults::new(&mut f);
    let f = start_prepared(&t, f)?;
    wait_quiet(&t, &f)?;
    let removal = "remove the offload objects";
    faults.arm_matching(removal)?;
    t.router().sh(QUEUE_RULE)?;
    let failed = || {
        faults
            .steps()
            .iter()
            .filter(|s| *s == &format!("{removal} failed"))
            .count()
    };
    t.wait_for("the removal failing", Duration::from_secs(5), || Ok(failed() >= 1))
        .with_context(|| format!("{:?}\n{}", faults.steps(), log_tail(&f)))?;
    let first = std::time::Instant::now();
    std::thread::sleep(Duration::from_secs(4));
    let attempts = failed();
    let elapsed = first.elapsed();
    // At 0, 1 and 3 s (and 7): at most one more for scheduling.
    assert!(
        (2..=4).contains(&attempts),
        "{attempts} attempts in {elapsed:?}: {:?}",
        faults.steps()
    );
    f.wait_status(&t, Code::OffloadRemovalFailed.as_str(), Duration::from_secs(3), |s| {
        common::finding(s, Code::OffloadRemovalFailed).is_some()
    })?;
    ::polywan::doc::testing::expect_code(&f.status()?, Code::OffloadRemovalFailed);
    faults.disarm()?;
    t.wait_for("the objects removed", Duration::from_secs(10), || {
        Ok(!flowtable_exists(&t)?)
    })
    .with_context(|| log_tail(&f))?;
    t.router().sh("nft delete table inet m7q")?;
    t.wait_for("the objects back", Duration::from_secs(15), || flowtable_exists(&t))
        .with_context(|| log_tail(&f))?;
    Ok(())
}

/// FR-OFL-9: a change of the offload objects alone that
/// commits and then reports a failure (as an `nft_path` that exits
/// non-zero after its transaction; injected by the `after:` test hook)
/// leaves the objects the kernel holds unknown: the retry replaces the
/// whole table, counted as the retirement's retry, so that offload is never
/// suspended although the injection stays armed for every change of the
/// objects alone; with it disarmed, the next suspension and resumption
/// work from what that replacement installed. Then a resumption's
/// change held before it runs, offload suspended meanwhile by a traffic-
/// control filter (read apart from nftables, so even while the change is
/// in flight), the change committing and failing: the table is repaired
/// although the planner and the record then agree, so that the committed
/// objects do not stay.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_change_of_the_objects_that_commits_and_fails_is_retried_by_a_replacement() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let faults = Faults::new(&mut f);
    let hold = f.dir.join("hold");
    f.set_env("POLYWAN_TEST_HOLD_NFT", &hold.display().to_string());
    let f = start_prepared(&t, f)?;
    wait_quiet(&t, &f)?;
    let state = |want: &'static str| move |s: &serde_json::Value| s["offload"]["state"] == want;
    let suspend = |label: &str| -> Result<()> {
        t.router().sh(QUEUE_RULE)?;
        f.wait_status(
            &t,
            &format!("{label}: suspended"),
            Duration::from_secs(10),
            state("suspended"),
        )?;
        t.wait_for(&format!("{label}: removed"), Duration::from_secs(10), || {
            Ok(!flowtable_exists(&t)?)
        })
        .with_context(|| log_tail(&f))?;
        Ok(())
    };
    let resume = |label: &str| -> Result<()> {
        t.router().sh("nft delete table inet m7q")?;
        f.wait_status(
            &t,
            &format!("{label}: active"),
            Duration::from_secs(15),
            state("active"),
        )?;
        t.wait_for(&format!("{label}: resumed"), Duration::from_secs(15), || {
            flowtable_exists(&t)
        })
        .with_context(|| format!("{:?}\n{}", faults.steps(), log_tail(&f)))?;
        wait_quiet(&t, &f)
    };
    let change = "change the offload objects";
    suspend("first")?;
    faults.arm_matching_after(change)?;
    resume("first")?;
    faults.disarm()?;
    let steps = faults.steps();
    let (failed, replaced) = (
        steps.iter().position(|s| *s == format!("{change} failed after")),
        steps
            .iter()
            .position(|s| s.starts_with("apply the nftables table with the offload objects")),
    );
    assert!(
        failed.is_some() && failed < replaced,
        "the change committed and failed, then a replacement: {steps:?}"
    );
    assert_eq!(
        steps.iter().filter(|s| *s == change).count(),
        1,
        "never a second change of the objects alone: {steps:?}"
    );
    suspend("again")?;
    resume("again")?;
    let log = f.log();
    assert!(
        !log.contains(Code::OffloadRetirementFailed.as_str()) && !log.contains(Code::OffloadInstallFailed.as_str()),
        "{}",
        log_tail(&f)
    );
    assert_eq!(f.status()?["offload"]["state"], "active");
    // The resumption's change held, offload suspended meanwhile.
    suspend("held")?;
    std::fs::write(&hold, change)?;
    faults.arm_matching_after(change)?;
    t.router().sh("nft delete table inet m7q")?;
    let held = hold.with_extension("held");
    t.wait_for("the change held", Duration::from_secs(15), || {
        Ok(std::fs::read_to_string(&held).is_ok_and(|h| h.contains(change)))
    })
    .with_context(|| log_tail(&f))?;
    t.router().sh(
        "tc qdisc add dev wana clsact && tc filter add dev wana egress protocol ip flower ct_state +trk+est action pass",
    )?;
    f.wait_status(&t, "held: suspended by the filter", Duration::from_secs(10), |s| {
        s["offload"]["state"] == "suspended" && s["offload"].to_string().contains(Code::OffloadTcMarkFilter.as_str())
    })?;
    ::polywan::doc::testing::expect_code(&f.status()?, Code::OffloadTcMarkFilter);
    std::fs::remove_file(&hold)?;
    t.wait_for("the change committed and failed", Duration::from_secs(5), || {
        Ok(faults.steps().iter().any(|s| *s == format!("{change} failed after")))
    })?;
    faults.disarm()?;
    t.wait_for("the committed objects removed", Duration::from_secs(10), || {
        Ok(!flowtable_exists(&t)?)
    })
    .with_context(|| format!("{:?}\n{}", faults.steps(), log_tail(&f)))?;
    std::thread::sleep(Duration::from_secs(2));
    assert!(!flowtable_exists(&t)?, "the objects stayed away while suspended");
    t.router().sh("tc qdisc del dev wana clsact")?;
    f.wait_status(&t, "active again", Duration::from_secs(15), state("active"))?;
    t.wait_for("the objects back", Duration::from_secs(15), || flowtable_exists(&t))?;
    Ok(())
}

/// FR-OFL-5 as amended: another program deletes
/// PolyWAN's table between a replacement's two phases; the second fails
/// instead of creating a table holding only the offload objects, and the
/// table is repaired, with the objects.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_a_table_deleted_between_the_phases_is_not_recreated_with_only_the_objects() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let hold = f.dir.join("hold");
    f.set_env("POLYWAN_TEST_HOLD_NFT", &hold.display().to_string());
    let f = start_prepared(&t, f)?;
    wait_quiet(&t, &f)?;
    let installation = "apply the nftables table with the offload objects: installation";
    std::fs::write(&hold, installation)?;
    // Another program's chain in PolyWAN's table: its repair is a
    // replacement carrying the objects, in two phases.
    t.router().sh("nft add chain inet polywan m7foreign")?;
    let held = hold.with_extension("held");
    t.wait_for("the replacement's installation held", Duration::from_secs(3), || {
        Ok(std::fs::read_to_string(&held).is_ok_and(|h| h.contains(installation)))
    })
    .with_context(|| log_tail(&f))?;
    assert!(!flowtable_exists(&t)?, "between the phases");
    t.router().sh("nft delete table inet polywan")?;
    std::fs::remove_file(&hold)?;
    // Never a table of offload objects alone, until the repair.
    let chains = || -> Result<Option<Vec<String>>> {
        let out = t.router().output("nft", ["-j", "list", "chains", "inet"])?;
        let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        let names: Vec<String> = listed["nftables"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o.get("chain"))
            .filter(|c| c["table"] == "polywan")
            .filter_map(|c| c["name"].as_str().map(str::to_owned))
            .collect();
        Ok((!names.is_empty()).then_some(names))
    };
    let until = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < until {
        if let Some(names) = chains()? {
            assert!(
                names.iter().any(|n| !n.starts_with("ofl_")),
                "a table of offload objects alone: {names:?}\n{}",
                log_tail(&f)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    t.wait_for("the table repaired with the objects", Duration::from_secs(5), || {
        Ok(flowtable_exists(&t)? && !t.router().sh("nft list table inet polywan")?.contains("m7foreign"))
    })
    .with_context(|| log_tail(&f))?;
    Ok(())
}

/// AS-73 (part, FR-OFL-5 as amended): while a
/// retirement waits between its phases (held by a test hook), another
/// program changes the ruleset (PolyWAN lists its table) and a reload
/// comes: no listing taken between the phases, which lack the objects, is
/// read as a third party's change; the reload follows the retirement; the
/// objects are installed and the connection accelerated again.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_a_reload_and_a_foreign_change_between_the_phases() -> Result<()> {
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
    let mut f = t.prepare_polywan(&config("10s"))?;
    let hold = f.dir.join("hold");
    f.set_env("POLYWAN_TEST_HOLD_NFT", &hold.display().to_string());
    let dst = plan::server(Family::V4, 1);
    let flows = lan_flows(&t, &[dst])?;
    let f = start_prepared(&t, f)?;
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    flows.wait(&t, dst, true, Duration::from_secs(5))?;
    wait_quiet(&t, &f)?;
    std::fs::write(&hold, format!("{RETIRE}: installation"))?;
    t.router().sh("ip route add 192.0.2.0/24 dev lo table 4242")?;
    let held = hold.with_extension("held");
    t.wait_for("the installation held", Duration::from_secs(3), || {
        Ok(std::fs::read_to_string(&held).is_ok_and(|h| !h.is_empty()))
    })?;
    assert!(!flowtable_exists(&t)?, "between the phases");
    t.router().sh("nft add table inet m7other")?;
    // The reload commits at once; its replacement waits for the job.
    let reloaded = f.log().matches("config_reloaded").count();
    f.write_config(&config("11s"))?;
    f.reload()?;
    std::thread::sleep(Duration::from_millis(700));
    std::fs::remove_file(&hold)?;
    f.wait_reloaded(&t, reloaded + 1)?;
    t.wait_for("the flowtable again", Duration::from_secs(3), || flowtable_exists(&t))?;
    wait_quiet(&t, &f)?;
    let log = f.log();
    for repaired in [
        "was changed by a third party; it will be replaced",
        "changed by another process",
    ] {
        assert!(!log.contains(repaired), "{repaired}\n{}", log_tail(&f));
    }
    flows.wait(&t, dst, true, Duration::from_secs(10))?;
    t.router()
        .sh("nft delete table inet m7other; ip route del 192.0.2.0/24 dev lo table 4242")?;
    Ok(())
}

/// FR-OFL-5 with two phases: a
/// `firewall.nft_path` script that runs `nft` as its child is recognised,
/// and the runs of a two-phase retirement stay PolyWAN's: the State judges
/// each run's transaction before the next starts, so none is read as
/// another process's.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_a_forking_nft_path_runs_both_phases_as_polywans() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let t = build();
    let nft = t.router().sh("command -v nft")?.trim().to_owned();
    let script = t.exec_dir()?.join("nft-child");
    std::fs::write(&script, format!("#!/bin/sh\n{nft} \"$@\"\nexit $?\n"))?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))?;
    let config = polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "",
        &format!("[firewall]\nnft_path = \"{}\"\n", script.display()),
    );
    let f = start(&t, &config)?;
    let forks = || -> Result<bool> { Ok(common::finding(&f.status()?, Code::NftPathForks).is_some()) };
    t.wait_for(Code::NftPathForks.as_str(), Duration::from_secs(15), forks)
        .with_context(|| log_tail(&f))?;
    // Until the script was recognised its changes were another's (each
    // repaired by a replacement): only what follows counts.
    wait_quiet(&t, &f)?;
    let mark = f.log().len();
    let completed = || f.log().matches("offload retirement completed").count();
    let phased = f.log().matches("offload objects applied in two phases").count();
    for change in ["add", "del", "add", "del"] {
        let before = completed();
        t.router()
            .ip(&format!("route {change} 192.0.2.0/24 dev lo table 4242"))?;
        t.wait_for("the retirement", Duration::from_secs(3), || Ok(completed() > before))?;
    }
    wait_quiet(&t, &f)?;
    let log = f.log()[mark..].to_owned();
    assert!(
        f.log().matches("offload objects applied in two phases").count() >= phased + 4,
        "{}",
        log_tail(&f)
    );
    assert!(
        !log.contains("changed by another process") && !log.contains("cause ruleset"),
        "a phase read as another process's change\n{log}"
    );
    Ok(())
}

/// AS-72 (part): with a full evidence set new connections stay on the
/// slow path and nothing is dropped; the status shows the set's occupancy
/// and failed updates, the flowtable's connections, and after sustained
/// refusals `offload_evidence_pressure`, a warning that suspends nothing
/// (FR-OFL-4, FR-API-6). The sets hold one element
/// (`POLYWAN_TEST_EVIDENCE_SIZE`): a set filled by another program would be
/// lost at the retirement its change causes.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_a_full_evidence_set_keeps_new_connections_on_the_slow_path() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    f.set_env("POLYWAN_TEST_EVIDENCE_SIZE", "1");
    let server = plan::server(Family::V4, 1);
    // The first connection's packets, counted by destination while it is
    // the only one.
    let flows = lan_flows(&t, &[server])?;
    let f = start_prepared(&t, f)?;
    // A first connection settles the neighbours (a new one retires, which
    // re-creates the sets), fills the sets and is accelerated; its elements
    // last 30 s after its last packet on the slow path.
    let _first = t.start_flow(Node::Client, server, Duration::from_millis(100))?;
    flows.wait(&t, server, true, Duration::from_secs(5))?;
    // Settled before the others start: a retirement after them can leave
    // each set of one element to another connection, and none admitted.
    wait_quiet(&t, &f)?;
    flows.wait(&t, server, true, Duration::from_secs(5))?;
    let first = tcp_entry(&t, lan_client(Family::V4), server)?.context("the first connection's entry")?;
    let port = |e: &Entry| match e.original.ports {
        ::polywan::netlink::conntrack::Ports::Ports { src, .. } => Some(src),
        _ => None,
    };
    let first_port = port(&first);
    // New connections to the same server are refused evidence: they work,
    // on the slow path.
    let _others: Vec<_> = (0..3)
        .map(|_| t.start_flow(Node::Client, server, Duration::from_millis(100)))
        .collect::<Result<_>>()?;
    let entries: Vec<Entry> = conntrack(&t)?
        .into_iter()
        .filter(|e| e.original.protocol == IPPROTO_TCP && e.original.dst == server)
        .collect();
    assert_eq!(entries.len(), 4, "{entries:?}");
    assert!(entries.iter().any(|e| port(e) == first_port), "{entries:?}");
    // Each connection's packets counted by its source port ([`Path`]):
    // the meter's table retires, which empties the sets of one element,
    // and another connection's evidence may take them; at most one
    // connection is accelerated either way.
    let flows: Vec<(IpAddr, Option<u16>)> = entries.iter().map(|e| (server, port(e))).collect();
    let meter = Meter::new(&t, "m7meter", &tcp_rules(&flows))?;
    wait_quiet(&t, &f)?;
    std::thread::sleep(Duration::from_secs(2));
    let paths = observe_without_retirement(&t, &f, &meter)?;
    let entries: Vec<Entry> = conntrack(&t)?
        .into_iter()
        .filter(|e| e.original.protocol == IPPROTO_TCP && e.original.dst == server)
        .collect();
    assert!(
        paths
            .iter()
            .filter(|o| matches!(o.path, Path::Accelerated | Path::Mixed))
            .count()
            <= 1,
        "accelerated without evidence: {paths:?} (ports {flows:?})\n{entries:?}\n{}\n{}",
        offload_objects(&t),
        log_tail(&f)
    );
    let row = |s: &serde_json::Value| {
        s["offload"]["evidence"]["sets"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| {
                r["interface"] == "lan"
                    && r["family"] == "ipv4"
                    && r["protocol"] == "tcp"
                    && r["direction"] == "original"
            })
            .cloned()
    };
    let mut last = serde_json::Value::Null;
    // The flowtable's sampled connections are checked with sets of their
    // usual size (AS-72's eligible devices): here a later retirement (a
    // neighbour new to the cache) can leave each set of one element to
    // another connection, and none is admitted then.
    f.wait_status(
        &t,
        "the full set, its failures and the warning",
        Duration::from_secs(45),
        |s| {
            last = s.clone();
            let reasons = s["offload"]["reasons"]["entries"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            row(s).is_some_and(|r| {
                r["elements"].as_u64() == Some(1)
                    && r["capacity"].as_u64() == Some(1)
                    && r["failed_updates"].as_u64().is_some_and(|n| n > 0)
            }) && s["offload"]["evidence"]["failed_updates"]
                .as_u64()
                .is_some_and(|n| n > 0)
                && reasons
                    .iter()
                    .any(|r| r["code"] == Code::OffloadEvidencePressure.as_str())
        },
    )
    .with_context(|| format!("the last status: {:#}", last["offload"]))?;
    ::polywan::doc::testing::expect_code(&last, Code::OffloadEvidencePressure);
    // A warning: offload stays active.
    assert_eq!(last["offload"]["state"], "active", "{:#}", last["offload"]);
    assert!(
        common::finding(&last, Code::OffloadEvidencePressure).is_some_and(|x| x["severity"] == "warning"),
        "{:#}",
        last["findings"]["entries"]
    );
    Ok(())
}

/// AS-72 (part, FR-OFL-4): with evidence sets of one element and four
/// connections running, every retirement (another program's table, ten
/// times) lets at most one connection be accelerated: admission needs both
/// directions' evidence, and the sets hold one connection's. A snapshot
/// after each retirement settles; two accelerated at once would be a
/// connection admitted without its evidence (seen once on min under load,
/// unexplained: the failure prints the objects and the log).
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_one_element_sets_admit_one_connection_across_retirements() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    f.set_env("POLYWAN_TEST_EVIDENCE_SIZE", "1");
    let f = start_prepared(&t, f)?;
    let server = plan::server(Family::V4, 1);
    let _flows: Vec<_> = (0..4)
        .map(|_| t.start_flow(Node::Client, server, Duration::from_millis(50)))
        .collect::<Result<_>>()?;
    let sport = |e: &Entry| match e.original.ports {
        ::polywan::netlink::conntrack::Ports::Ports { src, .. } => Some(src),
        _ => None,
    };
    let entries = || -> Result<Vec<Entry>> {
        let mut v: Vec<Entry> = conntrack(&t)?
            .into_iter()
            .filter(|e| e.original.protocol == IPPROTO_TCP && e.original.dst == server)
            .collect();
        v.sort_by_key(sport);
        Ok(v)
    };
    let flows: Vec<(IpAddr, Option<u16>)> = entries()?.iter().map(|e| (server, sport(e))).collect();
    assert_eq!(flows.len(), 4, "{flows:?}");
    // Acceleration judged by the packets ([`Path`]); each connection's
    // flag is shown beside it: a flag on the slow path, or a connection
    // accelerated without its flag, is the kernel's F3b, not an admission.
    let meter = Meter::new(&t, "m7meter", &tcp_rules(&flows))?;
    let completed = || f.log().matches("offload retirement completed").count();
    for round in 0..10 {
        let before = completed();
        let change = match round % 2 {
            0 => "nft add table inet m7storm",
            _ => "nft delete table inet m7storm",
        };
        t.router().sh(change)?;
        t.wait_for("the retirement", Duration::from_secs(3), || Ok(completed() > before))?;
        // Every connection sends again on the slow path meanwhile.
        std::thread::sleep(Duration::from_millis(500));
        let paths = observe_without_retirement(&t, &f, &meter)?;
        let now = entries()?;
        assert_eq!(now.len(), 4, "{now:?}");
        let flagged: Vec<(Obs, bool)> = flows
            .iter()
            .zip(&paths)
            .map(|((_, p), path)| (*path, now.iter().any(|e| sport(e) == *p && e.offloaded())))
            .collect();
        eprintln!("round {round}: {flagged:?}");
        let accelerated = paths
            .iter()
            .filter(|o| matches!(o.path, Path::Accelerated | Path::Mixed))
            .count();
        assert!(
            accelerated <= 1,
            "round {round}: {accelerated} accelerated (path, flag): {flagged:?} (ports {flows:?})\n{now:?}\n{}\n{}",
            offload_objects(&t),
            log_tail(&f)
        );
    }
    Ok(())
}

/// Named counters in another program's table (its creation retires), one
/// per destination, for the original direction from the downlink in
/// prerouting: the flowtable forwards from the ingress hook, so a packet it
/// forwards skips prerouting, and a counter that stays still while its
/// flow sends every 50 ms shows an accelerated connection whatever its
/// conntrack entry's OFFLOAD flag says. Under load the flag misses
/// accelerated connections; prerouting rather than
/// forward because the path guard rejects in the routing decision.
fn flow_counters(t: &Topology, dsts: &[IpAddr]) -> Result<()> {
    let mut text = String::from("table inet m7count {\n");
    for i in 0..dsts.len() {
        text += &format!("  counter c{i} {{}}\n  counter l{i} {{}}\n");
    }
    for (chain, hook, priority, prefix) in [("pre", "prerouting", -150, 'c'), ("post", "postrouting", 200, 'l')] {
        text += &format!("  chain {chain} {{\n    type filter hook {hook} priority {priority}; policy accept;\n");
        for (i, d) in dsts.iter().enumerate() {
            text += &format!(
                "    iifname \"lan\" {} daddr {d} tcp dport {} counter name \"{prefix}{i}\"\n",
                ip(Family::of(*d)),
                plan::TCP_PORT
            );
        }
        text += "  }\n";
    }
    text += "}\n";
    // Each flow's packets arriving on the LAN device, before the
    // flowtable: a flow that sends nothing is never judged.
    text += "table netdev m7count {\n";
    for i in 0..dsts.len() {
        text += &format!("  counter s{i} {{}}\n");
    }
    text += "  chain in_lan {\n    type filter hook ingress device \"lan\" priority 0; policy accept;\n";
    for (i, d) in dsts.iter().enumerate() {
        text += &format!(
            "    {} daddr {d} tcp dport {} counter name \"s{i}\"\n",
            ip(Family::of(*d)),
            plan::TCP_PORT
        );
    }
    text += "  }\n}\n";
    t.router().nft(&text)
}

fn flow_counts(t: &Topology, n: usize) -> Result<Vec<u64>> {
    named_counts(t, 'c', n)
}

/// The flows' packets that arrived on the LAN device ([`flow_counters`]).
fn arrival_counts(t: &Topology, n: usize) -> Result<Vec<u64>> {
    named_counts_in(t, "netdev", 's', n)
}

/// The flows' forwarded packets that passed the final stage (postrouting,
/// after PolyWAN's chains and the NAT): what of the flows themselves left,
/// apart from what the router's own stack sends with their ports (its
/// reset to a server's late segment answers a new inbound connection, an
/// FR-KS-3 exception: `ksrst.py`, 2026-11-01).
fn leak_counts(t: &Topology, n: usize) -> Result<Vec<u64>> {
    named_counts(t, 'l', n)
}

fn named_counts(t: &Topology, prefix: char, n: usize) -> Result<Vec<u64>> {
    named_counts_in(t, "inet", prefix, n)
}

fn named_counts_in(t: &Topology, family: &str, prefix: char, n: usize) -> Result<Vec<u64>> {
    let listed: serde_json::Value =
        serde_json::from_str(&t.router().sh(&format!("nft -j list counters table {family} m7count"))?)?;
    let mut counts = vec![None; n];
    for c in listed["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o.get("counter"))
    {
        if let Some(i) = c["name"]
            .as_str()
            .and_then(|n| n.strip_prefix(prefix))
            .and_then(|i| i.parse::<usize>().ok())
        {
            counts[i] = c["packets"].as_u64();
        }
    }
    counts
        .into_iter()
        .collect::<Option<Vec<u64>>>()
        .context("a flow counter missing")
}

/// How a flow's packets went over a window, from two counts ([`Meter`])
/// in the router: those that arrived on its input device and those of them
/// that took the slow path. The cases that retire with flows running judge
/// acceleration by this, not by the conntrack OFFLOAD flag: the flag misses
/// connections accelerated after a route change's retirement and stays on
/// returned ones until the old flowtable's destruction (kernel F3b; measured on
/// 6.1 and 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Path {
    /// Arrived, none on the slow path: accelerated.
    Accelerated,
    /// Arrived, at least two of them missing from the slow path and some
    /// on it: accelerated for part of the window (an admission or a
    /// return).
    Mixed,
    /// Arrived, all on the slow path (one tolerated, for the two tables'
    /// readings).
    Slow,
    /// Fewer than two arrived: nothing to judge.
    Silent,
}

/// A flow's [`Path`] over a window, with its counts.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Obs {
    path: Path,
    arrived: u64,
    slow: u64,
}

impl Obs {
    fn of(arrived: u64, slow: u64) -> Obs {
        let path = match () {
            () if arrived < 2 => Path::Silent,
            () if slow == 0 => Path::Accelerated,
            () if slow + 1 >= arrived => Path::Slow,
            () => Path::Mixed,
        };
        Obs { path, arrived, slow }
    }
}

/// Waits until `observe` gives `path` over a whole window.
fn wait_path(
    t: &Topology,
    what: &str,
    path: Path,
    timeout: Duration,
    mut observe: impl FnMut() -> Result<Obs>,
) -> Result<()> {
    let mut seen = Vec::new();
    t.wait_for(&format!("{what} {path:?}"), timeout, || {
        let now = observe()?;
        seen.push(now);
        Ok(now.path == path)
    })
    .with_context(|| format!("seen meanwhile: {seen:?}"))
    .map(|_| ())
}

impl std::fmt::Debug for Obs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}({}/{})", self.path, self.slow, self.arrived)
    }
}

/// The window of a [`Meter`] observation: the flows send every 100 ms or
/// faster, so at least three packets.
const WINDOW: Duration = Duration::from_millis(400);

/// Per-flow counters in the router's tables `name`: in a netdev table, on
/// the ingress hook of the flow's input device before the flowtable's
/// (which PolyWAN gives the last priority), every packet that arrived; in
/// an inet table, in prerouting, those that took the slow path (the
/// flowtable forwards from the ingress hook, so a packet it forwards skips
/// prerouting). Both are read by one listing, and a packet goes from one
/// hook to the other within one receive: no packet is in flight between
/// them (a first version counted in the sender's namespace, where the
/// queue to the router held up to 200 ms of packets under load). Creating
/// the tables is another program's nftables change: it retires.
struct Meter {
    table: String,
    n: usize,
}

impl Meter {
    /// Counts the flows `rules` select: each an input interface on the
    /// router and a match (addresses, protocol, ports) that selects the
    /// flow's packets in the direction counted (before any address
    /// translation in prerouting).
    fn new(t: &Topology, table: &str, rules: &[(&str, String)]) -> Result<Meter> {
        let rules: Vec<(&str, &str, String)> = rules.iter().map(|(iif, r)| (*iif, *iif, r.clone())).collect();
        Meter::on(t, table, &rules)
    }

    /// [`Meter::new`] with each flow's ingress device apart from the
    /// interface prerouting sees: a bridge's port (accelerated packets
    /// leave from the port's ingress, before the bridge), or a VLAN's
    /// lower device.
    fn on(t: &Topology, table: &str, rules: &[(&str, &str, String)]) -> Result<Meter> {
        let counters = |prefix: char| -> String {
            (0..rules.len())
                .map(|i| format!("  counter {prefix}{i} {{}}\n"))
                .collect()
        };
        let mut ingress = format!("table netdev {table} {{\n{}", counters('s'));
        let devices: std::collections::BTreeSet<&str> = rules.iter().map(|(dev, _, _)| *dev).collect();
        for dev in devices {
            ingress += &format!(
                "  chain in_{} {{\n    type filter hook ingress device \"{dev}\" priority 0; policy accept;\n",
                dev.replace(['-', '.'], "_")
            );
            for (i, (_, _, rule)) in rules.iter().enumerate().filter(|(_, (d, _, _))| *d == dev) {
                ingress += &format!("    {rule} counter name \"s{i}\"\n");
            }
            ingress += "  }\n";
        }
        ingress += "}\n";
        let mut pre = format!(
            "table inet {table} {{\n{}  chain pre {{\n    type filter hook prerouting priority -150; policy accept;\n",
            counters('c')
        );
        for (i, (_, iif, rule)) in rules.iter().enumerate() {
            pre += &format!("    iifname \"{iif}\" {rule} counter name \"c{i}\"\n");
        }
        pre += "  }\n}\n";
        t.router().nft(&format!("{ingress}{pre}"))?;
        Ok(Meter {
            table: table.to_owned(),
            n: rules.len(),
        })
    }

    /// The flows' counts, arrived and slow, from one listing.
    fn counts(&self, t: &Topology) -> Result<(Vec<u64>, Vec<u64>)> {
        let listed: serde_json::Value = serde_json::from_str(&t.router().sh("nft -j list counters")?)?;
        let (mut arrived, mut slow) = (vec![None; self.n], vec![None; self.n]);
        for c in listed["nftables"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o.get("counter"))
            .filter(|c| c["table"] == self.table.as_str())
        {
            let name = c["name"].as_str().unwrap_or_default();
            let (list, index) = match (c["family"].as_str(), name.get(..1)) {
                (Some("netdev"), Some("s")) => (&mut arrived, &name[1..]),
                (Some("inet"), Some("c")) => (&mut slow, &name[1..]),
                _ => continue,
            };
            if let Some(slot) = index.parse::<usize>().ok().and_then(|i| list.get_mut(i)) {
                *slot = c["packets"].as_u64();
            }
        }
        let all = |v: Vec<Option<u64>>| {
            v.into_iter()
                .collect::<Option<Vec<u64>>>()
                .context("a meter counter missing")
        };
        Ok((all(arrived)?, all(slow)?))
    }

    /// Each flow's [`Obs`] over [`WINDOW`].
    fn observe(&self, t: &Topology) -> Result<Vec<Obs>> {
        let (a1, c1) = self.counts(t)?;
        std::thread::sleep(WINDOW);
        let (a2, c2) = self.counts(t)?;
        Ok((0..self.n).map(|i| Obs::of(a2[i] - a1[i], c2[i] - c1[i])).collect())
    }

    /// Waits until flow `i` was seen taking `path` over a whole window.
    fn wait(&self, t: &Topology, what: &str, i: usize, path: Path, timeout: Duration) -> Result<()> {
        wait_path(t, what, path, timeout, || Ok(self.observe(t)?[i]))
    }

    /// Fails if flow `i` bypasses the slow path in any window over
    /// `period`.
    fn never_accelerated(&self, t: &Topology, what: &str, i: usize, period: Duration) -> Result<()> {
        let end = std::time::Instant::now() + period;
        let mut seen = Vec::new();
        while std::time::Instant::now() < end {
            let now = self.observe(t)?[i];
            seen.push(now);
            anyhow::ensure!(
                matches!(now.path, Path::Slow | Path::Silent),
                "{what} accelerated: {seen:?}"
            );
        }
        anyhow::ensure!(seen.iter().any(|o| o.path == Path::Slow), "{what} never sent: {seen:?}");
        Ok(())
    }
}

/// Flows judged by a [`Meter`] (table `m7flows`) and named by an address
/// (each flow's destination, or its server for replies), each counted on
/// one or more devices it can arrive on, summed. Created before PolyWAN
/// starts, its tables retire nothing.
struct Flows {
    meter: Meter,
    flows: Vec<(IpAddr, Vec<usize>)>,
}

/// A counting point of a [`Flows`] flow: ingress device, the interface
/// prerouting sees, and the match.
type Point = (&'static str, &'static str, String);

impl Flows {
    fn new(t: &Topology, flows: Vec<(IpAddr, Vec<Point>)>) -> Result<Flows> {
        Flows::in_table(t, "m7flows", flows)
    }

    /// [`Flows::new`] in tables of another name, beside a first [`Flows`].
    fn in_table(t: &Topology, table: &str, flows: Vec<(IpAddr, Vec<Point>)>) -> Result<Flows> {
        let mut rules = Vec::new();
        let mut named = Vec::new();
        for (key, points) in flows {
            let first = rules.len();
            rules.extend(points);
            named.push((key, (first..rules.len()).collect()));
        }
        let refs: Vec<(&str, &str, String)> = rules.iter().map(|(d, i, r)| (*d, *i, r.clone())).collect();
        Ok(Flows {
            meter: Meter::on(t, table, &refs)?,
            flows: named,
        })
    }

    /// The flow `key`'s [`Obs`] over a window.
    fn observe(&self, t: &Topology, key: IpAddr) -> Result<Obs> {
        let points = self.points(key)?;
        let (a1, c1) = self.meter.counts(t)?;
        std::thread::sleep(WINDOW);
        let (a2, c2) = self.meter.counts(t)?;
        let sum = |v: &[u64], w: &[u64]| points.iter().map(|i| w[*i] - v[*i]).sum::<u64>();
        Ok(Obs::of(sum(&a1, &a2), sum(&c1, &c2)))
    }

    /// Waits until the flow `key` is accelerated over a whole window, or
    /// (`accelerated` false) all on the slow path.
    fn wait(&self, t: &Topology, key: IpAddr, accelerated: bool, timeout: Duration) -> Result<()> {
        let path = if accelerated { Path::Accelerated } else { Path::Slow };
        wait_path(t, &format!("the flow of {key}"), path, timeout, || self.observe(t, key))
    }

    /// Fails if any two of the flow `key`'s packets over `period` bypassed
    /// the slow path, or fewer than two arrived: one count over the whole
    /// period, since a flow whose packets another chain drops sends ever
    /// more rarely (TCP's retransmission backoff).
    fn never(&self, t: &Topology, what: &str, key: IpAddr, period: Duration) -> Result<()> {
        let points = self.points(key)?;
        let (a1, c1) = self.meter.counts(t)?;
        std::thread::sleep(period);
        let (a2, c2) = self.meter.counts(t)?;
        let sum = |v: &[u64], w: &[u64]| points.iter().map(|i| w[*i] - v[*i]).sum::<u64>();
        let seen = Obs::of(sum(&a1, &a2), sum(&c1, &c2));
        anyhow::ensure!(seen.path == Path::Slow, "{what}: {seen:?}");
        Ok(())
    }

    fn points(&self, key: IpAddr) -> Result<&Vec<usize>> {
        self.flows
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, p)| p)
            .with_context(|| format!("no flow {key} metered"))
    }
}

/// A TCP flow's original direction from `src` to `dst`'s test port.
fn tcp_point(ingress: &'static str, iif: &'static str, src: IpAddr, dst: IpAddr) -> Point {
    let ip = ip(Family::of(dst));
    (
        ingress,
        iif,
        format!("{ip} saddr {src} {ip} daddr {dst} tcp dport {}", plan::TCP_PORT),
    )
}

/// [`Flows`] of TCP flows from the LAN client (device `lan`), one to each
/// of `dsts`.
fn lan_flows(t: &Topology, dsts: &[IpAddr]) -> Result<Flows> {
    Flows::new(
        t,
        dsts.iter()
            .map(|d| (*d, vec![tcp_point("lan", "lan", lan_client(Family::of(*d)), *d)]))
            .collect(),
    )
}

/// [`Meter`] rules for TCP flows from the LAN client to the test servers'
/// port, one per destination and, when given, per source port.
fn tcp_rules(flows: &[(IpAddr, Option<u16>)]) -> Vec<(&'static str, String)> {
    flows
        .iter()
        .map(|(d, sport)| {
            let sport = sport.map(|p| format!(" tcp sport {p}")).unwrap_or_default();
            (
                "lan",
                format!("{} daddr {d} tcp dport {}{sport}", ip(Family::of(*d)), plan::TCP_PORT),
            )
        })
        .collect()
}

/// How a flow's connection was seen over 300 ms: by its entry's OFFLOAD
/// flag (at both readings, at neither, or changing) and by its counters,
/// the packets that arrived on the LAN device and those of them that took
/// the slow path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Seen {
    /// Flag set, no slow-path packet: accelerated.
    Flagged,
    /// No flag, no slow-path packet while the flow sent: accelerated
    /// without the flag.
    Flagless,
    /// Flag set while packets took the slow path.
    FlagOnSlow,
    /// No flag, slow path.
    Slow,
    /// The flag changed between the readings.
    Changing,
    /// Fewer than two packets arrived: nothing to judge.
    Silent,
}

/// Each flow's [`Seen`] and its entry at the second reading.
fn observe(t: &Topology, dsts: &[IpAddr]) -> Result<Vec<(Seen, Entry)>> {
    let entries = || -> Result<Vec<Entry>> {
        dsts.iter()
            .map(|d| tcp_entry(t, lan_client(Family::of(*d)), *d)?.with_context(|| format!("the entry to {d}")))
            .collect()
    };
    let n = dsts.len();
    let (e1, c1, s1) = (entries()?, flow_counts(t, n)?, arrival_counts(t, n)?);
    std::thread::sleep(Duration::from_millis(300));
    let (e2, c2, s2) = (entries()?, flow_counts(t, n)?, arrival_counts(t, n)?);
    Ok((0..n)
        .zip(e1.into_iter().zip(e2))
        .map(|(i, (a, b))| {
            let (slow, arrived) = (c2[i] - c1[i], s2[i] - s1[i]);
            let seen = match (a.offloaded(), b.offloaded(), slow == 0) {
                _ if arrived < 2 => Seen::Silent,
                (true, true, true) => Seen::Flagged,
                (false, false, true) => Seen::Flagless,
                (true, true, false) => Seen::FlagOnSlow,
                (false, false, false) => Seen::Slow,
                _ => Seen::Changing,
            };
            (seen, b)
        })
        .collect())
}

/// How many flows were seen in each state.
fn tally(seen: &[(Seen, Entry)]) -> String {
    let mut counts = std::collections::BTreeMap::new();
    for (s, _) in seen {
        *counts.entry(*s).or_insert(0) += 1;
    }
    format!("{counts:?}")
}

/// Retires (another program's route in table 4242, added then deleted)
/// until a flow is accelerated without its flag (kernel defect F3b,
/// FR-OFL-10: the old flowtable's destruction clears the flag of a
/// connection already re-admitted into the new one), at most 200 times,
/// with the daemon applying each retirement in one transaction
/// (`POLYWAN_TEST_SINGLE_PHASE`: two phases prevent the state),
/// and returns that observation; fails when the state never came, since
/// the cases would then prove nothing about it. Measured with 32 flows,
/// idle: within 5–31 rounds on min (6.1), 1–53 on cur (7.1); under the
/// gate's load faster; after nftables changes alone it never came (the
/// defect needs a route change, 2026-11-01). On a Raspberry Pi 4 (6.18)
/// it never came in 200 rounds (2026-11-20): on ARM the case ends
/// with `None`, reported as skipped (not verified there), while the
/// x86_64 targets keep failing so that a lost reproduction is seen.
fn reach_flagless(t: &Topology, f: &Polywan, dsts: &[IpAddr]) -> Result<Option<Vec<(Seen, Entry)>>> {
    let completed = || f.log().matches("offload retirement completed").count();
    let mut seen = observe(t, dsts)?;
    for round in 0..200 {
        let flagless = seen.iter().filter(|(s, _)| *s == Seen::Flagless).count();
        if flagless > 0 {
            eprintln!("flagless after {round} rounds: {flagless} of {}", dsts.len());
            return Ok(Some(seen));
        }
        let before = completed();
        let change = if round % 2 == 0 { "add" } else { "del" };
        t.router()
            .ip(&format!("route {change} 192.0.2.0/24 dev lo table 4242"))?;
        t.wait_for("the retirement", Duration::from_secs(3), || Ok(completed() > before))?;
        std::thread::sleep(Duration::from_millis(500));
        seen = observe(t, dsts)?;
        eprintln!("round {round}: {}", tally(&seen));
    }
    // The observation after the last change counts too.
    let flagless = seen.iter().filter(|(s, _)| *s == Seen::Flagless).count();
    if flagless > 0 {
        eprintln!("flagless after 200 rounds: {flagless} of {}", dsts.len());
        return Ok(Some(seen));
    }
    if cfg!(any(target_arch = "aarch64", target_arch = "arm")) {
        notice(
            "no flow accelerated without its flag in 200 rounds: condition not reached, not verified on this machine: skipped",
        );
        return Ok(None);
    }
    anyhow::bail!("no flow accelerated without its flag in 200 rounds: the condition under test never came")
}

/// Flows of the two cases below: the more flows, the likelier one of
/// them ends up accelerated without its flag in a round.
const FLAGLESS_FLOWS: u8 = 64;

/// The packets to `dsts` (the flows' port) among `captured`.
fn flow_packets(
    captured: &[(Uplink, testbed::capture::Packet)],
    dsts: &[IpAddr],
) -> Vec<(Uplink, testbed::capture::Packet)> {
    captured
        .iter()
        .filter(|(_, p)| p.dst.is_some_and(|d| dsts.contains(&d)) && p.dport == Some(plan::TCP_PORT))
        .cloned()
        .collect()
}

/// Splits captured packets into resets and the rest: a reset with a
/// flow's ports may be the router's own answer to a server's late segment
/// ([`leak_counts`] tells the flows' forwarded packets apart).
#[allow(clippy::type_complexity)]
fn without_resets(
    captured: Vec<(Uplink, testbed::capture::Packet)>,
) -> (
    Vec<(Uplink, testbed::capture::Packet)>,
    Vec<(Uplink, testbed::capture::Packet)>,
) {
    captured
        .into_iter()
        .partition(|(_, p)| p.tcp_flags.is_some_and(|f| f & testbed::capture::TCP_RST != 0))
}

/// The leaked packets' context for a failure: each one's flow and how it
/// was seen before, what the client sent to that server on the LAN since
/// the mark, and the nftables trace lines naming its source port.
fn leak_context(
    leaked: &[(Uplink, testbed::capture::Packet)],
    dsts: &[IpAddr],
    seen: &[(Seen, Entry)],
    lan: &[testbed::capture::Packet],
    trace: &std::path::Path,
) -> String {
    let trace = std::fs::read_to_string(trace).unwrap_or_default();
    let mut out = String::new();
    for (u, p) in leaked {
        let i = dsts.iter().position(|d| Some(*d) == p.dst);
        let state = i.map(|i| seen[i].0);
        out += &format!("{u}: {p:?}\n  seen before: {state:?}\n");
        for q in lan.iter().filter(|q| q.dst == p.dst || q.src == p.dst) {
            out += &format!("  lan: {q:?}\n");
        }
        if let Some(port) = p.sport {
            // Every line of each traced packet that names the port.
            let ids: std::collections::BTreeSet<&str> = trace
                .lines()
                .filter(|l| l.contains(&format!("port {port} ")))
                .filter_map(|l| l.split_whitespace().nth(2))
                .collect();
            for l in trace
                .lines()
                .filter(|l| l.split_whitespace().nth(2).is_some_and(|id| ids.contains(id)))
            {
                out += &format!("  trace: {l}\n");
            }
        }
    }
    out
}

/// The kill switch's question: connections accelerated while
/// their entries lack the OFFLOAD flag are caught by the kill switch's
/// enablement like the others. Flows run direct (the overlay absent, the
/// kill switch off) and are accelerated; retirements under load leave some
/// accelerated without their flag; a reload enables the kill switch, whose
/// table replacement retires: every flow takes the slow path again (its
/// prerouting counter moves) and nothing of them leaves through an uplink
/// after the retirement (FR-KS-1, FR-KS-4: direct connections without an
/// authorisation are reset). The daemon retires in one transaction
/// (`POLYWAN_TEST_SINGLE_PHASE`), since two phases prevent the state: the
/// guarantee holds by construction (the old flowtable's hooks go at the
/// retirement's commit) and stays tested should prevention ever fail.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_the_kill_switch_catches_connections_accelerated_without_their_flag() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    // Both families managed: enabling the kill switch with IPv6 on the
    // lines and unmanaged is refused (FR-KS-6).
    let mut f = t.prepare_polywan(&overlay_config(&Family::ALL, &["wg0"], "", ""))?;
    f.set_env("POLYWAN_TEST_SINGLE_PHASE", "1");
    let f = start_prepared(&t, f)?;
    let dsts: Vec<IpAddr> = (1..=FLAGLESS_FLOWS).map(|n| plan::server(fam, n)).collect();
    flow_counters(&t, &dsts)?;
    let _flows = t.start_flows(Node::Client, dsts.clone(), Duration::from_millis(50))?;
    let Some(seen) = reach_flagless(&t, &f, &dsts)? else {
        return Ok(());
    };
    eprintln!("before the kill switch: {}", tally(&seen));
    // Diagnostics (two runs under the gate's load showed one reset leaving
    // after the retirement): the RSTs to the servers traced, and the LAN.
    t.router().nft(&format!(
        "table inet m7trace {{\n  chain pre {{\n    type filter hook prerouting priority -350; policy accept;\n    ip daddr {s}/24 tcp flags rst meta nftrace set 1\n  }}\n  chain out {{\n    type filter hook output priority -350; policy accept;\n    ip daddr {s}/24 tcp flags rst meta nftrace set 1\n  }}\n  chain inbound {{\n    type filter hook prerouting priority -150; policy accept;\n    ip saddr {s}/24 tcp sport {port} ct state new,invalid,untracked meta nftrace set 1\n  }}\n}}\n",
        s = plan::server(fam, 0),
        port = plan::TCP_PORT
    ))?;
    let trace = t.dir().join("m7trace.log");
    let mut tracer = t.router().spawn("nft", ["monitor", "trace"], &trace)?;
    let mut lan = t.capture(Node::Router, &["lan"], testbed::capture::Direction::Both)?;
    let mut egress = t.capture_uplinks()?;
    let start_mark = egress.mark()?;
    let before = flow_counts(&t, dsts.len())?;
    // The table's replacement is the retirement, counted by the cause of
    // any event pending at its dispatch (the trace table's `ruleset`
    // under load, 2026-11-01), `config` otherwise.
    let completed = || {
        f.log()
            .lines()
            .filter(|l| l.contains("offload retirement completed: cause") && l.contains("replace=true"))
            .count()
    };
    let done = completed();
    f.reload_with(&overlay_config(
        &Family::ALL,
        &["wg0"],
        "overlay_kill_switch = true",
        "",
    ))?;
    t.wait_for("the kill switch's retirement", Duration::from_secs(5), || {
        Ok(completed() > done)
    })
    .with_context(|| log_tail(&f))?;
    let mark = egress.mark()?;
    let lan_mark = lan.mark()?;
    let left = leak_counts(&t, dsts.len())?;
    std::thread::sleep(Duration::from_secs(2));
    let after = flow_counts(&t, dsts.len())?;
    let left_after = leak_counts(&t, dsts.len())?;
    let captured = flow_packets(&egress.since(&mark)?, &dsts);
    let during = flow_packets(&egress.since(&start_mark)?, &dsts).len() - captured.len();
    eprintln!("flow packets on the uplinks between the reload and the retirement's completion: {during}");
    std::thread::sleep(Duration::from_millis(200));
    let _ = tracer.kill();
    let _ = tracer.wait();
    let (resets, leaked) = without_resets(captured);
    eprintln!("resets with the flows' ports after the retirement: {}", resets.len());
    let forwarded: Vec<IpAddr> = (0..dsts.len())
        .filter(|i| left_after[*i] > left[*i])
        .map(|i| dsts[i])
        .collect();
    assert!(
        leaked.is_empty() && forwarded.is_empty(),
        "left directly after the retirement; forwarded past the final stage to {forwarded:?}:\n{}\n{}",
        leak_context(&[leaked, resets].concat(), &dsts, &seen, &lan.since(lan_mark)?, &trace),
        log_tail(&f)
    );
    for (i, (s, e)) in seen.iter().enumerate() {
        assert!(
            after[i] > before[i],
            "the flow to {} ({s:?}, {e:?}) never took the slow path: {before:?} {after:?}",
            dsts[i]
        );
    }
    Ok(())
}

/// The same question for a path withdrawal: flows over A and B, some
/// accelerated without their flag; the default route of the line carrying
/// one of those goes (its provider still forwarding), PolyWAN withdraws
/// the path, which retires, and the connections pinned to it take the slow
/// path, where the path guard rejects them (INV-2; a health failure keeps
/// them on their path): nothing of them leaves through any uplink after
/// the retirement. Retirements in one transaction, as above.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_a_path_withdrawal_catches_connections_accelerated_without_their_flag() -> Result<()> {
    let fam = Family::V4;
    // Without line C, whose undeclared `ppp0` is a VPN-type interface
    // with default routes: beside it A's gateway would be retained
    // (FR-DISC-3) instead of lost.
    let t = build_with(testbed::Options {
        pppoe: false,
        ..testbed::Options::default()
    });
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", ""))?;
    f.set_env("POLYWAN_TEST_SINGLE_PHASE", "1");
    let f = start_prepared(&t, f)?;
    let dsts: Vec<IpAddr> = (1..=FLAGLESS_FLOWS).map(|n| plan::server(fam, n)).collect();
    flow_counters(&t, &dsts)?;
    let _flows = t.start_flows(Node::Client, dsts.clone(), Duration::from_millis(50))?;
    let Some(seen) = reach_flagless(&t, &f, &dsts)? else {
        return Ok(());
    };
    let line = |e: &Entry| -> Result<Uplink> {
        let to = e.reply.as_ref().context("reply tuple")?.dst;
        for u in [Uplink::A, Uplink::B] {
            if t.uplink_address(u, fam)? == Some(to) {
                return Ok(u);
            }
        }
        anyhow::bail!("{e:?} on no line")
    };
    let lines: Vec<Uplink> = seen.iter().map(|(_, e)| line(e)).collect::<Result<_>>()?;
    let failing = seen
        .iter()
        .zip(&lines)
        .find(|((s, _), _)| *s == Seen::Flagless)
        .map_or(lines[0], |(_, u)| *u);
    let pinned: Vec<IpAddr> = dsts
        .iter()
        .zip(&lines)
        .filter(|(_, u)| **u == failing)
        .map(|(d, _)| *d)
        .collect();
    eprintln!(
        "before {failing}'s withdrawal: {}; on {failing}, flagless: {}",
        tally(&seen),
        seen.iter()
            .zip(&lines)
            .filter(|((s, _), u)| *s == Seen::Flagless && **u == failing)
            .count()
    );
    let mut egress = t.capture_uplinks()?;
    let start_mark = egress.mark()?;
    let before = flow_counts(&t, dsts.len())?;
    // The lines take their default route from DHCP: a renewal would put
    // it back (seen once: the path ready again 0.5 s later, the pinned
    // flows resuming as INV-2 allows), so the provider stops answering.
    t.ns(failing.provider()).nft(
        "table inet m7dhcp {\n  chain input {\n    type filter hook input priority 0; policy accept;\n    udp dport 67 drop\n  }\n}\n",
    )?;
    t.router()
        .ip(&format!("route del default dev {}", failing.carrier_iface()))?;
    let table = if failing == Uplink::A { 1001 } else { 1002 };
    t.wait_for("the path route withdrawn", Duration::from_secs(5), || {
        Ok(path_route(&t, fam, table)?.is_empty())
    })
    // Seen once on min under three masks (a gate run of 2026-11-07), with the
    // shape of AS-37's withdrawal: the table and the daemon's log (at
    // debug level: every nft run and its duration).
    .with_context(|| {
        let log = f.log();
        let lines: Vec<&str> = log.lines().collect();
        format!(
            "table {table}: {}\nlog tail:\n{}",
            path_route(&t, fam, table).unwrap_or_default(),
            lines[lines.len().saturating_sub(600)..].join("\n")
        )
    })?;
    // A retirement begun after PolyWAN deleted the path route, completed
    // (the daemon's log orders them; one in flight then began before).
    let deleted = format!("delete ipv4 route of table {table}");
    t.wait_for(
        "a retirement begun after the withdrawal",
        Duration::from_secs(10),
        || {
            let log = f.log();
            let Some(at) = log.rfind(&deleted) else {
                return Ok(false);
            };
            let after = &log[at..];
            Ok(after.find("offload retirement begins").is_some_and(|b| {
                after[b..].contains("offload retirement completed") || after[b..].contains("offload retirement failed:")
            }))
        },
    )
    .with_context(|| log_tail(&f))?;
    let mark = egress.mark()?;
    let left = leak_counts(&t, dsts.len())?;
    std::thread::sleep(Duration::from_secs(2));
    let after = flow_counts(&t, dsts.len())?;
    let left_after = leak_counts(&t, dsts.len())?;
    let captured = flow_packets(&egress.since(&mark)?, &pinned);
    let during = flow_packets(&egress.since(&start_mark)?, &pinned).len() - captured.len();
    eprintln!(
        "pinned flows' packets on the uplinks between the route's deletion and the retirement's completion: {during}"
    );
    let (resets, leaked) = without_resets(captured);
    eprintln!(
        "resets with the pinned flows' ports after the retirement: {}",
        resets.len()
    );
    let forwarded: Vec<IpAddr> = (0..dsts.len())
        .filter(|i| lines[*i] == failing && left_after[*i] > left[*i])
        .map(|i| dsts[i])
        .collect();
    assert!(
        leaked.is_empty() && forwarded.is_empty(),
        "left after the retirement; forwarded past the final stage to {forwarded:?}:\n{}\n{}",
        leaked
            .iter()
            .map(|(u, p)| format!("{u}: {p:?}"))
            .collect::<Vec<_>>()
            .join("\n"),
        log_tail(&f)
    );
    for (i, ((s, e), u)) in seen.iter().zip(&lines).enumerate() {
        if *u == failing {
            assert!(
                after[i] > before[i],
                "the flow to {} ({s:?}, {e:?}) never took the slow path: {before:?} {after:?}",
                dsts[i]
            );
        }
    }
    Ok(())
}

/// AS-72 (part, ns; FR-OFL-3): PPP devices identified by their
/// pppd. Provider C's PPPoE line, started with `call` and a peers file, is
/// eligible with its Ethernet device listed; a PPP link over a
/// pseudo-terminal (the kind of a serial line) is not PPPoE, and a PPP
/// device whose pid file is missing is unidentified, each with its reason.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_ppp_devices_are_identified_by_their_pppd() -> Result<()> {
    let t = build();
    let id = &t.run_id()[..6];
    let (serial, unknown) = (format!("tbs{id}"), format!("tbu{id}"));
    t.router().sh(&format!(
        "pppd pty 'pppd notty noauth local ifname {unknown} 10.99.0.2:10.99.0.1 nodefaultroute' \
         noauth local ifname {serial} 10.99.0.1:10.99.0.2 nodefaultroute"
    ))?;
    // pppd creates its device before it writes its pid file: under load
    // the device was seen first in 10 of 15 starts (min, 2026-11-01).
    t.wait_for("the PPP link over a pseudo-terminal", Duration::from_secs(10), || {
        Ok(t.router()
            .sh(&format!("ip link show {serial} && ip link show {unknown}"))
            .is_ok()
            && [&serial, &unknown]
                .iter()
                .all(|d| std::path::Path::new(&format!("/run/{d}.pid")).exists()))
    })?;
    std::fs::remove_file(format!("/run/{unknown}.pid"))?;
    let extra = format!("[[downlink]]\ninterface = \"{serial}\"\n[[downlink]]\ninterface = \"{unknown}\"\n");
    let f = start(
        &t,
        &polywan::config(&abc(), &[Family::V4], &HealthSpec::fast(), "", &extra),
    )?;
    let row = |s: &serde_json::Value, list: &str, key: &str, name: &str| {
        s[list]
            .as_array()
            .and_then(|v| v.iter().find(|r| r[key] == name).cloned())
            .unwrap_or_default()
    };
    // The line comes up on its own schedule: identified at its link's
    // change.
    let mut s = wait_ppp_eligible(&t, &f)?;
    // The line can leave eligibility again meanwhile when another of the
    // suite's parallel topologies starts or ends its pppd (shared `/run`,
    // `wait_ppp_eligible`): it is waited for again, at most twice.
    // On a kernel that breaks PPPoE transmission the line, identified,
    // stays out of the flowtable (PLAT-6).
    let broken = pppoe_broken();
    let stacked = || -> Result<bool> {
        let listed = listed_flowtable(&t, false)?;
        Ok(listed.contains("ppp0") && listed.contains("wanc"))
    };
    if broken {
        let listed = listed_flowtable(&t, false)?;
        assert!(
            !listed.contains("ppp0") && !listed.contains("wanc"),
            "the line's stack listed on a kernel that breaks it:\n{listed}"
        );
    }
    for attempt in 0..3 {
        if broken {
            break;
        }
        match t.wait_for("the flowtable with the line's stack", Duration::from_secs(5), stacked) {
            Ok(_) => break,
            Err(e) if attempt < 2 && !line_c_identified(&f.status()?) => {
                eprintln!("line C not eligible meanwhile, waited for again: {e:#}");
                s = wait_ppp_eligible(&t, &f)?;
            }
            Err(e) => return Err(e.context(log_tail(&f))),
        }
    }
    let serial_row = row(&s, "downlinks", "interface", &serial);
    assert_eq!(serial_row["offload"]["reason"], "ppp_not_pppoe", "{serial_row:#}");
    let unknown_row = row(&s, "downlinks", "interface", &unknown);
    assert_eq!(unknown_row["offload"]["reason"], "ppp_unidentified", "{unknown_row:#}");
    let _ = std::fs::remove_file(format!("/run/{serial}.pid"));
    Ok(())
}

/// The offload section of `s` shows offload inactive for `reason`, with its
/// note (`offload_inactive`, a finding of severity info).
fn assert_inactive(s: &serde_json::Value, reason: &str, summary: &str) {
    assert_eq!(s["offload"]["state"], "inactive", "{:#}", s["offload"]);
    assert_eq!(s["offload"]["reason"], reason, "{:#}", s["offload"]);
    let finding = common::finding(s, Code::OffloadInactive);
    assert!(
        finding.is_some_and(|x| x["severity"] == "info" && x["summary"] == summary),
        "{:#}",
        s["findings"]["entries"]
    );
}

/// AS-74 (part, FR-OFL-1): in external mode `"auto"` leaves offload off
/// with a note, in the status and in check-config, and the table the
/// administrator loads from `export-nft` has no offload object (`"on"` is
/// refused: AS-57's configuration tests).
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_external_mode_leaves_offload_off_with_a_note() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "",
        "[firewall]\nmode = \"external\"\n",
    ))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let export = f.cli_config(&["export-nft"])?;
    anyhow::ensure!(export.status.success(), "{}", polywan::output_text(&export));
    let ruleset = String::from_utf8_lossy(&export.stdout).into_owned();
    assert!(!ruleset.contains("ofl_") && !ruleset.contains("flowtable"), "{ruleset}");
    t.router().nft(&ruleset)?;
    f.wait_status(&t, "the loaded table matches", Duration::from_secs(15), |s| {
        !s["status"]["reasons"].as_array().is_some_and(|r| {
            r.iter()
                .any(|x| x == Code::ExternalRulesetMissing.as_str() || x == Code::ExternalRulesetMismatch.as_str())
        })
    })?;
    let summary = "flow offload is off in external firewall mode";
    assert_inactive(&f.status()?, "external_mode", summary);
    assert!(!flowtable_exists(&t)?);
    let out = f.cli_config(&["check-config"])?;
    let text = polywan::output_text(&out);
    assert!(out.status.success() && text.contains(summary), "{text}");
    Ok(())
}

/// AS-52 and AS-74 (part, FR-OFL-1): in host mode the status shows offload
/// inactive with its reason, and no offload object is installed.
#[test]
#[ignore = "needs root and network namespaces"]
fn as52_host_mode_shows_offload_inactive() -> Result<()> {
    let t = build_with(testbed::Options::host());
    let config = polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", "")
        .replace("[[downlink]]\ninterface = \"lan\"\n", "");
    assert!(!config.contains("[[downlink]]"), "{config}");
    let mut f = t.prepare_polywan(&config)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let s = f.status()?;
    assert_inactive(
        &s,
        "host_mode",
        "flow offload is off: it accelerates only the traffic of declared downlinks, and there are none",
    );
    assert!(!flowtable_exists(&t)?);
    let table = t.router().sh("nft list table inet polywan")?;
    assert!(!table.contains("ofl_"), "{table}");
    Ok(())
}

/// AS-74 (part, FR-OFL-5, FR-OFL-9): lost routing notifications (another
/// program's burst of routes overrunning a receive buffer the test hook
/// shrinks) suspend offload with `offload_resync`, which removes the
/// objects at once (every accelerated connection returns to the slow
/// path); offload resumes once the resynchronisation's dump completes, and
/// connections are accelerated again.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_lost_notifications_suspend_until_the_resynchronisation() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    f.set_env("POLYWAN_TEST_RECEIVE_BUFFER", "16384");
    let dst = plan::server(Family::V4, 1);
    let flows = lan_flows(&t, &[dst])?;
    let f = start_prepared(&t, f)?;
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    flows.wait(&t, dst, true, Duration::from_secs(5))?;
    offload_quiet(&f)?;
    let (suspended, active) = (
        "offload_changed: offload suspended: offload_resync",
        "offload_changed: offload active",
    );
    let count = |what: &str| f.log().matches(what).count();
    let (s0, a0) = (count(suspended), count(active));
    let batch = t.dir().join("routes.batch");
    let routes: String = (0..20_000u32)
        .map(|n| format!("route add 10.{}.{}.0/24 dev lo table 4242\n", 100 + n / 256, n % 256))
        .collect();
    std::fs::write(&batch, routes)?;
    t.router().sh(&format!("ip -batch {}", batch.display()))?;
    f.wait_log(&t, "netlink notifications were lost", 1, Duration::from_secs(5))?;
    f.wait_log(&t, suspended, s0 + 1, Duration::from_secs(5))?;
    // A whole replacement gives the objects their handles again: their
    // absence is what shows the removal.
    t.wait_for("the flowtable removed", Duration::from_secs(2), || {
        Ok(!flowtable_exists(&t)?)
    })?;
    let tail = || {
        let log = f.log();
        let lines: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("offload") || l.contains("resync"))
            .collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    };
    f.wait_status(&t, "offload active again", Duration::from_secs(20), |s| {
        s["offload"]["state"] == "active"
    })
    .with_context(tail)?;
    t.wait_for("the flowtable again", Duration::from_secs(5), || flowtable_exists(&t))?;
    flows.wait(&t, dst, true, Duration::from_secs(10))?;
    // The return's event is damped (FR-EV-4): logged up to 10 s after the
    // suspension's, independently of the recovery checked above.
    f.wait_log(&t, active, a0 + 1, Duration::from_secs(12))
        .with_context(tail)?;
    t.router().sh("ip route flush table 4242")?;
    Ok(())
}

/// FR-UDP-4 (block 3c item 5): a reset that deleted an
/// entry is followed by one retirement (cause `routing`), so that a tuple
/// re-created after the deletion no longer inherits the deleted
/// connection's evidence.
#[test]
#[ignore = "needs root and network namespaces"]
fn a_reset_that_deleted_entries_retires() -> Result<()> {
    let t = build();
    let config = |recovery: bool| {
        polywan::config(
            &ab(),
            &[Family::V4],
            &HealthSpec::fast(),
            &format!("udp_recovery = {recovery}"),
            "",
        )
    };
    let f = start(&t, &config(false))?;
    // An entry created before the label rules: the reset's candidate.
    let server = plan::server(Family::V4, 1);
    let client = lan_client(Family::V4);
    let _udp = t.udp_flows(Node::Client, None, server, 5401..5402, 2000, Duration::from_millis(500))?;
    t.wait_for("the UDP entry", Duration::from_secs(8), || {
        Ok(udp_entry(&conntrack(&t)?, client, 5401).is_some())
    })?;
    f.reload_with(&config(true))?;
    f.wait_settled(&t)?;
    // The deletions' event; its batch is counted by its first event's
    // cause (a neighbour's under load, 2026-11-01), so the completion is
    // awaited as the retirements settling.
    let routing = "offload retirement event: cause routing";
    let before = f.log().matches(routing).count();
    let socket = f.control_socket().display().to_string();
    let out = f.cli(&["reset-udp-flows", "--json", "--socket", &socket])?;
    anyhow::ensure!(out.status.success(), "{}", polywan::output_text(&out));
    let done: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert!(done["counts"]["deleted"].as_u64() >= Some(1), "{}", done["counts"]);
    f.wait_log(&t, routing, before + 1, Duration::from_secs(2))?;
    wait_quiet(&t, &f)?;
    Ok(())
}

/// AS-74 (part, FR-OFL-9): a failed replacement of the
/// table that carries the offload objects is retried once at once; when the
/// retry fails too, the same table without the objects is applied at once.
/// When that succeeds the kernel refused the objects: offload is suspended
/// with `offload_install_failed` and tries again at the next full
/// reconciliation that finds the table consistent. When it fails too, the
/// failure is the table's: `apply_failed`, under its backoff, whose retries
/// go without the objects until one applies, and offload is not suspended
/// for it.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_table_refused_with_the_objects_is_applied_without_them() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        "",
    ))?;
    let faults = Faults::new(&mut f);
    let dst = plan::server(Family::V4, 1);
    let flows = lan_flows(&t, &[dst])?;
    let f = start_prepared(&t, f)?;
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    flows.wait(&t, dst, true, Duration::from_secs(5))?;
    offload_quiet(&f)?;
    let table = || t.router().sh("nft list table inet polywan");
    let with_objects = "apply the nftables table with the offload objects";
    let (failed_with, failed_without) = (
        format!("{with_objects}: removal failed"),
        "apply the nftables table failed",
    );
    let count = |steps: &[String], what: &str| steps.iter().filter(|s| *s == what).count();
    let suspended = "offload_changed: offload suspended";

    // Only the objects refused. Another program's chain in PolyWAN's table
    // is repaired by a replacement.
    faults.arm_matching(with_objects)?;
    t.router().sh("nft add chain inet polywan m7foreign")?;
    f.wait_log(
        &t,
        &format!("{suspended}: offload_install_failed"),
        1,
        Duration::from_secs(5),
    )?;
    t.wait_for("the table repaired", Duration::from_secs(2), || {
        Ok(!table()?.contains("m7foreign"))
    })?;
    let steps = faults.steps();
    assert_eq!(count(&steps, &failed_with), 2, "retried once: {steps:?}");
    assert_eq!(count(&steps, failed_without), 0, "{steps:?}");
    assert!(!flowtable_exists(&t)?);
    flows.wait(&t, dst, false, Duration::from_secs(2))?;
    let s = f.status()?;
    ::polywan::doc::testing::expect_code(&s, Code::OffloadInstallFailed);
    let finding =
        common::finding(&s, Code::OffloadInstallFailed).with_context(|| format!("{}", s["findings"]["entries"]))?;
    assert_eq!(
        finding["summary"], "flow offload is suspended: the kernel refused PolyWAN's offload objects",
        "{finding}"
    );
    faults.disarm()?;
    f.wait_log(&t, "offload_install_failed ends", 1, Duration::from_secs(25))?;
    t.wait_for("the flowtable again", Duration::from_secs(5), || flowtable_exists(&t))?;
    flows.wait(&t, dst, true, Duration::from_secs(10))?;

    // Every replacement refused: the table's failure, no suspension.
    let suspensions = f.log().matches(suspended).count();
    let failures = f.log().matches(Code::ApplyFailed.as_str()).count();
    faults.arm_matching("apply the nftables table")?;
    t.router().sh("nft add chain inet polywan m7foreign")?;
    t.wait_for("the table's failure reported", Duration::from_secs(5), || {
        Ok(f.log().matches(Code::ApplyFailed.as_str()).count() > failures)
    })?;
    // Arming starts a new list of steps. The backoff's retries go without
    // the objects while the table fails: one transaction each.
    let mut steps = Vec::new();
    t.wait_for("a retry under the backoff", Duration::from_secs(10), || {
        steps = faults.steps();
        Ok(count(&steps, failed_without) >= 2)
    })
    .with_context(|| format!("{steps:?}"))?;
    assert_eq!(count(&steps, &failed_with), 2, "{steps:?}");
    assert_eq!(f.log().matches(suspended).count(), suspensions, "{}", f.log());
    faults.disarm()?;
    t.wait_for("the table repaired", Duration::from_secs(10), || {
        Ok(!table()?.contains("m7foreign"))
    })?;
    // Then the objects are offered again.
    t.wait_for("the flowtable again", Duration::from_secs(5), || flowtable_exists(&t))?;
    assert_eq!(f.log().matches(suspended).count(), suspensions, "{}", f.log());
    Ok(())
}

/// The seconds left on the Router Advertisement default route of `iface`.
fn ra_expiry(t: &Topology, iface: &str) -> Result<Option<u64>> {
    let text = t
        .router()
        .run("ip", ["-6", "route", "show", "default", "proto", "ra", "dev", iface])?;
    Ok(text
        .split_whitespace()
        .skip_while(|w| *w != "expires")
        .nth(1)
        .and_then(|w| w.trim_end_matches("sec").parse().ok()))
}

/// AS-73 (part): a Router Advertisement default route withdrawn by a zero
/// lifetime (notified), its return, and its expiry (collected by the kernel
/// without a notification, seen at PolyWAN's expiry check) each retire,
/// as another program's or PolyWAN's own routing change; a burst of
/// another program's routes retires as one batch, or very few.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_router_advertisement_routes_and_a_burst_retire() -> Result<()> {
    let t = build();
    let dst = plan::server(Family::V6, 1);
    let flows = lan_flows(&t, &[dst])?;
    let f = start(&t, &polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", ""))?;
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    flows.wait(&t, dst, true, Duration::from_secs(5))?;
    let routing = || {
        let log = f.log();
        log.matches("offload retirement completed: cause routing").count()
            + log
                .matches("offload retirement completed: cause foreign_routing")
                .count()
    };
    let has_default = || Ok(ra_expiry(&t, "wana")?.is_some());
    // A zero router lifetime: the kernel removes the route, and notifies.
    let before = routing();
    t.set_router_lifetime(Uplink::A, 0)?;
    t.wait_for("A's RA default route withdrawn", Duration::from_secs(15), || {
        Ok(!has_default()?)
    })?;
    t.wait_for("a retirement after the withdrawal", Duration::from_secs(3), || {
        Ok(routing() > before)
    })?;
    // Back.
    let before = routing();
    t.set_router_lifetime(Uplink::A, 1800)?;
    t.wait_for("A's RA default route again", Duration::from_secs(15), has_default)?;
    t.wait_for("a retirement after the return", Duration::from_secs(3), || {
        Ok(routing() > before)
    })?;
    // A short lifetime, then no more advertisements: the expiry.
    t.set_router_lifetime(Uplink::A, 8)?;
    t.wait_for(
        "A's default route with the short lifetime",
        Duration::from_secs(15),
        || Ok(ra_expiry(&t, "wana")?.is_some_and(|s| s <= 8)),
    )?;
    t.ns(Node::IspA).nft(
        "table inet tb_ra {\n  chain out {\n    type filter hook output priority 0; policy accept;\n    icmpv6 type nd-router-advert drop\n  }\n}\n",
    )?;
    std::thread::sleep(Duration::from_millis(500));
    let before = routing();
    let left = ra_expiry(&t, "wana")?.context("A's default route")?;
    t.wait_for("A's path route withdrawn", Duration::from_secs(left + 5), || {
        Ok(path_route(&t, Family::V6, 1001)?.is_empty())
    })?;
    t.wait_for("a retirement after the expiry", Duration::from_secs(3), || {
        Ok(routing() > before)
    })?;
    // A burst of another program's routes: a few batches, never one per
    // route (a batch counts as its first event's cause; under load the
    // burst outlasts a retirement, and the events meanwhile form the next
    // batch).
    let all = || f.log().matches("offload retirement completed").count();
    let before = all();
    let batch = t.dir().join("burst.batch");
    let routes: String = (0..200u32)
        .map(|n| format!("route add 10.200.{n}.0/24 dev lo table 4242\n"))
        .collect();
    std::fs::write(&batch, routes)?;
    t.router().sh(&format!("ip -batch {}", batch.display()))?;
    t.wait_for("a retirement after the burst", Duration::from_secs(2), || {
        Ok(all() > before)
    })?;
    std::thread::sleep(Duration::from_millis(500));
    let n = all() - before;
    assert!(n <= 10, "200 routes retired {n} times");
    t.router().sh("ip route flush table 4242")?;
    Ok(())
}

/// AS-78 (offload's part, FR-REC-4, IMPL-7): a crash at the step that
/// installs the offload objects leaves none (they come in one transaction
/// with the table), and the next start installs them; after SIGKILL a
/// `cleanup` failing at the table's removal (the step after the group
/// pins, FR-REC-4's first) leaves the table and its objects in place, and
/// a second `cleanup` removes both.
/// (The stop with `"keep"` and the start's removal of leftovers: AS-74's
/// cases above.)
#[test]
#[ignore = "needs root and network namespaces"]
fn as78_offload_objects_through_a_crash_and_a_failed_cleanup() -> Result<()> {
    let t = build();
    let mut f = prepare_for_kill(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let faults = Faults::new(&mut f);
    f.set_env("POLYWAN_LOG", "debug");
    let with_objects = "apply the nftables table with the offload objects";
    faults.arm_crash(with_objects)?;
    f.start(&t)?;
    f.wait_exit(&t, Duration::from_secs(15))?;
    assert!(
        faults.steps().iter().any(|s| *s == format!("{with_objects} crashed")),
        "{:?}",
        faults.steps()
    );
    assert!(!flowtable_exists(&t)?, "no objects before their transaction");
    faults.disarm()?;
    let f = start_prepared(&t, f)?;
    let f = kill_with_objects(&t, f)?;
    faults.arm(1)?;
    let out = f.cli_config(&["cleanup"])?;
    assert!(!out.status.success(), "{}", polywan::output_text(&out));
    assert_eq!(
        faults.steps(),
        ["remove the group pins", "remove the nftables table failed"]
    );
    assert!(flowtable_exists(&t)?, "left in place");
    faults.disarm()?;
    polywan::succeeded(f.cli_config(&["cleanup"])?)?;
    assert!(
        t.router().sh("nft list table inet polywan").is_err(),
        "the table removed"
    );
    assert!(!flowtable_exists(&t)?);
    Ok(())
}

/// A row of `list` (`uplinks` by `name`, `downlinks` by `interface`) in
/// the status `s`.
fn status_row(s: &serde_json::Value, list: &str, key: &str, name: &str) -> serde_json::Value {
    s[list]
        .as_array()
        .and_then(|v| v.iter().find(|r| r[key] == name).cloned())
        .unwrap_or_default()
}

/// AS-72 (part, ns; FR-OFL-2, FR-OFL-3): connections through each eligible
/// kind are accelerated: a bridge with its ports as a downlink, a plain
/// Ethernet downlink, an 802.1Q VLAN over it, PPPoE over Ethernet as an
/// uplink, and traffic between two downlinks; the flowtable lists every
/// device of their stacks and the status shows them eligible. On 6.19 to
/// 7.0 (PLAT-6) the PPPoE line is not eligible, with the reason
/// `kernel_pppoe` and its texts, its stack is not listed and its flow is
/// carried on the normal path.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_eligible_devices_are_accelerated() -> Result<()> {
    let t = bridge_downlink(None)?;
    // The container's port leaves the bridge: a downlink of its own, with a
    // VLAN over it.
    t.router()
        .sh("ip link set lan-ctr nomaster && ip addr add 10.72.20.1/24 dev lan-ctr \
         && ip link add link lan-ctr name ctr.72 type vlan id 72 && ip addr add 10.72.72.1/24 dev ctr.72 \
         && ip link set ctr.72 up")?;
    // The bridge may take another port's address when one leaves: the
    // client learns it again.
    t.client().sh("ip neigh flush dev lan")?;
    let (over_vlan, over_c) = (plan::server(Family::V4, 3), plan::server(Family::V4, 4));
    t.container().sh(&format!(
        "ip addr flush dev eth0 && ip addr add 10.72.20.2/24 dev eth0 && ip route replace default via 10.72.20.1 \
         && ip link add link eth0 name eth0.72 type vlan id 72 && ip addr add 10.72.72.2/24 dev eth0.72 \
         && ip link set eth0.72 up && ip route add {over_vlan}/32 via 10.72.72.1 dev eth0.72"
    ))?;
    let server = plan::server(Family::V4, 1);
    // Each flow to the internet pinned to its line: PPPoE's to C, the
    // others to A, so that only the PPPoE flow depends on the kernel's
    // PPPoE transmission (PLAT-6).
    let pin = |name: &str, dst: IpAddr, uplink: &str| {
        format!(
            "[[policy]]\nname = \"{name}\"\nfamily = \"ipv4\"\ndestination = \"{dst}/32\"\nuplink = \"{uplink}\"\nfallback = \"balance\"\n"
        )
    };
    let pins = pin("to-c", over_c, "c") + &pin("server-a", server, "a") + &pin("vlan-a", over_vlan, "a");
    let extra = format!("[[downlink]]\ninterface = \"lan-ctr\"\n[[downlink]]\ninterface = \"ctr.72\"\n{pins}");
    let container: IpAddr = "10.72.20.2".parse()?;
    let vlan_client: IpAddr = "10.72.72.2".parse()?;
    let client = lan_client(Family::V4);
    // Counted where each arrives: the client's bridge port, the VLAN's
    // lower device, the container's own downlink.
    let flows = Flows::new(
        &t,
        vec![
            (server, vec![tcp_point("lan-client", "lan", client, server)]),
            (over_c, vec![tcp_point("lan-client", "lan", client, over_c)]),
            (over_vlan, vec![tcp_point("lan-ctr", "ctr.72", vlan_client, over_vlan)]),
            (client, vec![tcp_point("lan-ctr", "lan-ctr", container, client)]),
        ],
    )?;
    // Diagnostics for the PPPoE flows, for a failure's context (they were
    // slow on cur, 2026-11-01, until the topology's provider C computed
    // checksums before transmission): each flow's packets counted where
    // it is sent, on the router's slow path in and out, at provider C and
    // at the server, both directions, and each stack's error counters.
    let count = |node: Node, hooks: &[(&str, Vec<String>)]| -> Result<()> {
        let mut text = String::from("table inet m7diag {\n");
        for (hook, rules) in hooks {
            text += &format!("  chain {hook}_c {{\n    type filter hook {hook} priority 400; policy accept;\n");
            for r in rules {
                text += &format!("    {r} counter comment \"{}\"\n", r.replace('"', ""));
            }
            text += "  }\n";
        }
        t.ns(node).nft(&(text + "}\n"))
    };
    let port = plan::TCP_PORT;
    for (node, src, dst) in [
        (Node::Client, client, over_c),
        (Node::Container, vlan_client, over_vlan),
    ] {
        count(
            node,
            &[
                (
                    "output",
                    vec![format!("ip saddr {src} ip daddr {dst} tcp dport {port}")],
                ),
                ("input", vec![format!("ip saddr {dst} ip daddr {src} tcp sport {port}")]),
            ],
        )?;
    }
    let both = |hook: &str| -> Vec<String> {
        [over_c, over_vlan]
            .iter()
            .flat_map(|d| {
                [
                    format!("ip daddr {d} tcp dport {port}"),
                    format!("ip saddr {d} tcp sport {port}"),
                ]
            })
            .map(|r| {
                format!(
                    "{} {r}",
                    if hook == "postrouting" {
                        "oifname != lo"
                    } else {
                        "iifname != lo"
                    }
                )
            })
            .collect()
    };
    count(
        Node::Router,
        &[("prerouting", both("prerouting")), ("postrouting", both("postrouting"))],
    )?;
    count(Node::IspC, &[("forward", both("forward"))])?;
    count(
        Node::Inet,
        &[("prerouting", both("prerouting")), ("output", both("output"))],
    )?;
    let diag = || {
        [Node::Client, Node::Container, Node::Router, Node::IspC, Node::Inet]
            .iter()
            .map(|n| {
                let listed = t
                    .ns(*n)
                    .sh("nft list table inet m7diag")
                    .unwrap_or_else(|e| e.to_string());
                let kept: Vec<&str> = listed.lines().filter(|l| l.contains("counter packets")).collect();
                // The receiving stacks' TCP and IP error counters.
                let errors = t
                    .ns(*n)
                    .sh("nstat -az 2>/dev/null | grep -E 'Csum|InErrs|HdrErrors|AddrErrors|PAWS|AckSkipped|RetransSegs|OutOfWindow|TCPDrop|Backlog' | awk '$2 != 0'")
                    .unwrap_or_else(|e| e.to_string());
                format!("{n:?}:\n{}\n{errors}", kept.join("\n"))
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let f = start(
        &t,
        &polywan::config(&abc(), &[Family::V4], &HealthSpec::fast(), "", &extra),
    )?;
    let s = wait_ppp_eligible(&t, &f)?;
    for ifc in ["lan", "lan-ctr", "ctr.72"] {
        let row = status_row(&s, "downlinks", "interface", ifc);
        assert_eq!(row["offload"]["eligible"], true, "{ifc}: {row:#}");
    }
    // On 6.19 to 7.0 the PPPoE line is not eligible, with its reason and
    // texts, and its stack stays out of the flowtable (PLAT-6).
    let broken = pppoe_broken();
    if broken {
        let row = status_row(&s, "uplinks", "name", "c");
        assert_eq!(row["offload"]["eligible"], false, "{row:#}");
        assert_eq!(row["offload"]["reason"], "kernel_pppoe", "{row:#}");
        let text = row["offload"].to_string();
        assert!(
            text.contains("sends accelerated PPPoE packets without the provider's hardware address")
                && text.contains("Update the kernel to 7.1 or later"),
            "{row:#}"
        );
    }
    let listed_device = |listed: &str, d: &str| {
        listed.contains(&format!("\"{d}\"")) || listed.contains(&format!(" {d},")) || listed.contains(&format!(" {d} "))
    };
    t.wait_for("the flowtable with every stack", Duration::from_secs(5), || {
        let listed = listed_flowtable(&t, false)?;
        Ok(
            ["lan", "lan-client", "lan-ctr", "ctr.72", "ppp0", "wanc", "wana", "wanb"]
                .iter()
                .all(|d| listed_device(&listed, d) != (broken && ["ppp0", "wanc"].contains(d))),
        )
    })
    .with_context(|| listed_flowtable(&t, false).unwrap_or_default())?;
    let _server = serve_in(&t, Node::Client)?;
    let _flows = [
        t.start_flow(Node::Client, server, Duration::from_millis(100))?,
        t.start_flow(Node::Client, over_c, Duration::from_millis(100))?,
        t.start_flow(Node::Container, over_vlan, Duration::from_millis(100))?,
        t.start_flow(Node::Container, client, Duration::from_millis(100))?,
    ];
    for (what, dst) in [
        ("through the bridge's port", server),
        ("over PPPoE", over_c),
        ("over the VLAN", over_vlan),
        ("between two downlinks", client),
    ] {
        // Line C can leave the flowtable while the flow waits: the suite's
        // parallel topologies share `/run`, where another one's pppd for
        // its own ppp0 leaves this ppp0 unidentified until the next read
        // (`wait_ppp_eligible`; seen in the gate, 2026-11-01). The flow is
        // then judged again once the line is eligible, at most twice.
        let mut attempts = 0;
        loop {
            // Over PPPoE on 6.19 to 7.0: carried on the normal path.
            let accelerated = !(broken && dst == over_c);
            let waited = flows.wait(&t, dst, accelerated, Duration::from_secs(5));
            let line_left = waited.is_err() && dst == over_c && !line_c_identified(&f.status()?);
            if line_left && attempts < 2 {
                attempts += 1;
                eprintln!("{what}: line C not eligible meanwhile, judged again");
                wait_ppp_eligible(&t, &f)?;
                continue;
            }
            waited.with_context(|| format!("{what}\n{}\n{}\n{}", diag(), offload_objects(&t), log_tail(&f)))?;
            break;
        }
    }
    // The status samples the flowtable's connections (FR-API-6, every
    // 30 s): a retirement meanwhile can catch a sample between two
    // admissions, so any sample with some will do.
    f.wait_status(
        &t,
        "the flowtable's connections sampled",
        Duration::from_secs(70),
        |s| {
            s["offload"]["flowtable"]["connections"]
                .as_u64()
                .is_some_and(|n| n >= 1)
        },
    )?;
    Ok(())
}

/// AS-72 (part, ns; FR-OFL-2, FR-OFL-3): line B as an 802.1Q VLAN over
/// Ethernet, as a bridge with its port, and as a VLAN-aware bridge as
/// Proxmox VE makes one (a trunk port, the line on the bridge's own VLAN
/// untagged), each in a topology of its own ([`testbed::LineB`]). The
/// uplink is eligible on every kernel, the flowtable lists `wanb` and the
/// device under it, and a client's flow to a server through line B is
/// accelerated in each family and both directions: towards the server
/// counted at the LAN, the replies at the device under `wanb`. Frames on
/// the wire, counted where provider B receives them, carry the line's
/// framing (delivery is no proof, since provider B
/// forwards a frame that arrives untagged on its VLAN's lower device):
/// tagged with the line's VLAN over the VLAN, untagged over the bridges,
/// the counter of the expected framing growing.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_bridge_and_vlan_uplinks_are_accelerated() -> Result<()> {
    use testbed::LineB;
    for kind in [LineB::Vlan, LineB::Bridge, LineB::VlanAwareBridge] {
        line_b_accelerated(kind).with_context(|| format!("line B as {kind:?}"))?;
    }
    Ok(())
}

fn line_b_accelerated(kind: testbed::LineB) -> Result<()> {
    use testbed::LineB;
    use testbed::topology::{LINE_B_PORT, LINE_B_VLAN};
    let t = build_with(testbed::Options {
        line_b: kind,
        pppoe: false,
        ..testbed::Options::default()
    });
    let port = plan::TCP_PORT;
    let servers = Family::ALL.map(|fam| plan::server(fam, 1));
    let pins: String = servers
        .iter()
        .map(|d| {
            let (family, len) = if Family::of(*d) == Family::V4 {
                ("ipv4", 32)
            } else {
                ("ipv6", 128)
            };
            format!(
                "[[policy]]\nname = \"to-b-{family}\"\nfamily = \"{family}\"\ndestination = \"{d}/{len}\"\nuplink = \"b\"\nfallback = \"balance\"\n"
            )
        })
        .collect();
    let towards = lan_flows(&t, &servers)?;
    let replies = Flows::in_table(
        &t,
        "m7replies",
        servers
            .iter()
            .map(|d| {
                let ip = ip(Family::of(*d));
                (
                    *d,
                    vec![(LINE_B_PORT, "wanb", format!("{ip} saddr {d} tcp sport {port}"))],
                )
            })
            .collect(),
    )?;
    // Provider B's side of the line: the VLAN's lower device, or the
    // bridge port's peer.
    let wire = if kind == LineB::Vlan { "trunk" } else { "wan" };
    let [s4, s6] = servers;
    t.ns(Node::IspB).nft(&format!(
        "table netdev m7wire {{\n  chain in {{\n    type filter hook ingress device \"{wire}\" priority 0; policy accept;\n\
         ether type ip ip daddr {s4} tcp dport {port} counter\n\
         ether type ip6 ip6 daddr {s6} tcp dport {port} counter\n\
         vlan id {LINE_B_VLAN} ip daddr {s4} tcp dport {port} counter\n\
         vlan id {LINE_B_VLAN} ip6 daddr {s6} tcp dport {port} counter\n\
         ether type vlan counter\n  }}\n}}\n"
    ))?;
    let framed = || -> Result<Vec<u64>> {
        let listed = t.ns(Node::IspB).sh("nft list table netdev m7wire")?;
        Ok(counters(&listed))
    };
    let f = start(
        &t,
        &polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", &pins),
    )?;
    let row = status_row(&f.status()?, "uplinks", "name", "b");
    assert_eq!(row["offload"]["eligible"], true, "{row:#}");
    let listed = listed_flowtable(&t, false)?;
    for d in ["wanb", LINE_B_PORT, "lan"] {
        assert!(
            listed.contains(&format!("\"{d}\""))
                || listed.contains(&format!(" {d},"))
                || listed.contains(&format!(" {d} ")),
            "{d}: {listed}"
        );
    }
    let running = t.start_flows(Node::Client, servers, Duration::from_millis(100))?;
    for d in servers {
        towards
            .wait(&t, d, true, Duration::from_secs(10))
            .with_context(|| format!("towards {d}\n{}", log_tail(&f)))?;
        replies
            .wait(&t, d, true, Duration::from_secs(10))
            .with_context(|| format!("replies of {d}\n{}", log_tail(&f)))?;
    }
    // A window the meter sees accelerated in both families, between two
    // readings of the wire.
    let before = framed()?;
    for d in servers {
        towards.wait(&t, d, true, Duration::from_secs(10))?;
    }
    let after = framed()?;
    let grew: Vec<u64> = after.iter().zip(&before).map(|(a, b)| a - b).collect();
    let seen = format!("provider B's {wire}: untagged v4 v6, tagged v4 v6, any tagged: {before:?} -> {after:?}");
    eprintln!("{kind:?}: {seen}");
    let (untagged, tagged) = (grew[0] + grew[1], grew[2] + grew[3]);
    if kind == LineB::Vlan {
        assert!(grew[2] >= 10 && grew[3] >= 10, "the VLAN's frames: {seen}");
        assert_eq!(untagged, 0, "untagged frames over the VLAN: {seen}");
    } else {
        assert!(grew[0] >= 10 && grew[1] >= 10, "the bridge's frames: {seen}");
        assert_eq!(tagged + grew[4], 0, "tagged frames over the bridge: {seen}");
    }
    for (i, flow) in running.into_iter().enumerate() {
        let report = flow.stop()?;
        assert!(report.continuous(Duration::from_secs(1)), "flow {i}: {report:?}");
    }
    Ok(())
}

/// AS-72 (part, ns; FR-OFL-3): a bond, a VLAN over a bridge, a tunnel, a
/// VPN-type (TUN) device, an overlay (a WireGuard server's device as a
/// downlink) and an interface with `offload = false` are never in the
/// flowtable, and the status names each one's reason.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_ineligible_interfaces_are_named_in_the_status() -> Result<()> {
    let t = build();
    t.router().sh("ip link add bond72 type bond && ip link set bond72 up \
         && ip link add br72 type bridge && ip link set br72 up \
         && ip link add link br72 name br72.5 type vlan id 5 && ip link set br72.5 up \
         && ip link add gre72 type gre remote 192.0.2.72 local 192.0.2.73 && ip link set gre72 up \
         && ip tuntap add tun72 mode tun && ip link set tun72 up \
         && ip link add link lan name lan.9 type vlan id 9 && ip link set lan.9 up \
         && ip link add wg72 type wireguard && ip link set wg72 up")?;
    let mut extra = String::new();
    for ifc in ["bond72", "br72.5", "gre72", "tun72", "wg72"] {
        extra += &format!("[[downlink]]\ninterface = \"{ifc}\"\n");
    }
    extra += "[[downlink]]\ninterface = \"lan.9\"\noffload = false\n";
    let f = start(
        &t,
        &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", &extra),
    )?;
    let s = f.status()?;
    for (ifc, reason, says) in [
        ("bond72", "unsupported_device", "a device of kind bond"),
        ("br72.5", "unsupported_device", "br72"),
        ("gre72", "unsupported_device", "gre"),
        ("tun72", "unsupported_device", "a device of kind tun"),
        ("wg72", "unsupported_device", "a device of kind wireguard"),
        ("lan.9", "opt_out", "offload = false"),
    ] {
        let row = status_row(&s, "downlinks", "interface", ifc);
        assert_eq!(row["offload"]["eligible"], false, "{ifc}: {row:#}");
        assert_eq!(row["offload"]["reason"], reason, "{ifc}: {row:#}");
        assert!(
            row["offload"]["summary"].as_str().is_some_and(|x| x.contains(says)),
            "{ifc}: {row:#}"
        );
    }
    let listed = listed_flowtable(&t, false)?;
    for ifc in ["bond72", "br72", "gre72", "tun72", "wg72", "lan.9"] {
        assert!(!listed.contains(ifc), "{ifc} listed: {listed}");
    }
    assert!(listed.contains("lan"), "{listed}");
    Ok(())
}

/// AS-72 (part, FR-OFL-4): the router's own connection (it stands for the
/// probes too: neither reaches the forward hook) and a connection another
/// program gives a helper (`ct helper`) are never accelerated, beside a
/// client's connection that is.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_local_traffic_and_a_helper_are_never_accelerated() -> Result<()> {
    let t = build();
    let (plain, local, helped) = (
        plan::server(Family::V4, 1),
        plan::server(Family::V4, 2),
        plan::server(Family::V4, 3),
    );
    t.router().sh("modprobe nf_conntrack_ftp")?;
    t.router().nft(&format!(
        "table inet m7helper {{\n  ct helper ftp72 {{\n    type \"ftp\" protocol tcp\n  }}\n  chain pre {{\n    type filter hook prerouting priority 0; policy accept;\n    ip daddr {helped} tcp dport {} ct helper set \"ftp72\"\n  }}\n}}\n",
        plan::TCP_PORT
    ))?;
    let client = lan_client(Family::V4);
    // The router's own connection counted by its replies, on either line.
    let replies = |u: &'static str| (u, u, format!("ip saddr {local} tcp sport {}", plan::TCP_PORT));
    let flows = Flows::new(
        &t,
        vec![
            (plain, vec![tcp_point("lan", "lan", client, plain)]),
            (helped, vec![tcp_point("lan", "lan", client, helped)]),
            (local, vec![replies("wana"), replies("wanb")]),
        ],
    )?;
    let _f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let [_plain, local_flow, helped_flow] = [
        t.start_flow(Node::Client, plain, Duration::from_millis(100))?,
        t.start_flow(Node::Router, local, Duration::from_millis(100))?,
        t.start_flow(Node::Client, helped, Duration::from_millis(100))?,
    ];
    flows.wait(&t, plain, true, Duration::from_secs(5))?;
    let period = Duration::from_secs(3);
    flows.never(&t, "the router's own connection", local, period)?;
    flows.never(&t, "the connection with a helper", helped, period)?;
    let e = tcp_entry(&t, client, helped)?.context("the helped connection's entry")?;
    assert!(e.helper.is_some(), "no helper: {e:?}");
    flows.wait(&t, plain, true, Duration::from_secs(2))?;
    // Both kept exchanging in both directions meanwhile.
    for (what, flow) in [("the router's own", local_flow), ("the helped", helped_flow)] {
        let report = flow.stop()?;
        assert!(report.continuous(Duration::from_secs(1)), "{what} flow: {report:?}");
    }
    Ok(())
}

/// AS-72 (part, ns; FR-OFL-4, FR-OFL-5): connections an IPsec tunnel on
/// uplink A protects are never accelerated, beside a client's connection
/// that is. Static ESP tunnel-mode associations between the router's
/// uplink address and provider A's, policies out, in and fwd on both ends
/// as IKE daemons install them; provider A decrypts and forwards to the
/// internet node. IPv4 is NAT before IPsec (the policies select the
/// uplink's address, which the masquerade gives the client's packets, so
/// that they match only after the translation); IPv6 is routed (`nat =
/// "none"`), the policies selecting the LAN's prefix. A tunnel that comes up
/// while connections are accelerated retires with the cause `ipsec`, after
/// which they are not admitted again and leave protected; a rekey and a
/// policy's expiry retire too. The wire is read at provider A's ingress, its own decryptions
/// (which re-enter it with a secpath) apart.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_ipsec_connections_are_never_accelerated() -> Result<()> {
    let t = build();
    let isp = t.ns(Node::IspA);
    // The LAN's IPv6 prefix routed by provider A and the internet node.
    let wana6 = address(&t, Family::V6, Uplink::A)?;
    let wana4 = address(&t, Family::V4, Uplink::A)?;
    anyhow::ensure!(
        !wana4.is_empty() && !wana6.is_empty(),
        "uplink A's addresses: {wana4:?} {wana6:?}"
    );
    t.ns(Node::Inet)
        .ip("-6 route add 2001:db8:1::/64 via 2001:db8:fff0:a::2")?;
    isp.ip(&format!("-6 route add 2001:db8:1::/64 via {wana6}"))?;
    let control = Family::ALL.map(|f| plan::server(f, 1));
    let early = Family::ALL.map(|f| plan::server(f, 2));
    let late = Family::ALL.map(|f| plan::server(f, 3));
    let all: Vec<IpAddr> = control.iter().chain(&early).chain(&late).copied().collect();
    let pins: String = all
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let (family, len) = if Family::of(*d) == Family::V4 {
                ("ipv4", 32)
            } else {
                ("ipv6", 128)
            };
            format!(
                "[[policy]]\nname = \"to-a-{i}\"\nfamily = \"{family}\"\ndestination = \"{d}/{len}\"\nuplink = \"a\"\nfallback = \"balance\"\n"
            )
        })
        .collect();
    // The associations of both families, the same on both ends.
    let key = |n: u8| format!("0x{}", format!("{n:02x}").repeat(32));
    let (gw4, gw6) = ("192.0.2.1", "2001:db8:a:ffff::1");
    let states = |spi_out: u32, spi_in: u32| -> String {
        let mut c = String::from("set -e\n");
        for (local, remote) in [(wana4.as_str(), gw4), (wana6.as_str(), gw6)] {
            c += &format!(
                "ip xfrm state add src {local} dst {remote} proto esp spi {spi_out:#x} mode tunnel enc 'cbc(aes)' {} auth 'hmac(sha256)' {}\n\
                 ip xfrm state add src {remote} dst {local} proto esp spi {spi_in:#x} mode tunnel enc 'cbc(aes)' {} auth 'hmac(sha256)' {}\n",
                key(1),
                key(3),
                key(2),
                key(4)
            );
        }
        c
    };
    // The policies protecting `server`: the router's (`router`) or
    // provider A's side.
    let policies = |server: IpAddr, router: bool| -> String {
        let (inner, local, remote, len) = if Family::of(server) == Family::V4 {
            (wana4.clone() + "/32", wana4.as_str(), gw4, 32)
        } else {
            ("2001:db8:1::/64".to_owned(), wana6.as_str(), gw6, 128)
        };
        let (mine, peer, out_src, out_dst) = if router {
            (inner.clone(), format!("{server}/{len}"), local, remote)
        } else {
            (format!("{server}/{len}"), inner.clone(), remote, local)
        };
        format!(
            "set -e\nip xfrm policy add src {mine} dst {peer} dir out tmpl src {out_src} dst {out_dst} proto esp mode tunnel\n\
             ip xfrm policy add src {peer} dst {mine} dir in tmpl src {out_dst} dst {out_src} proto esp mode tunnel\n\
             ip xfrm policy add src {peer} dst {mine} dir fwd tmpl src {out_dst} dst {out_src} proto esp mode tunnel\n"
        )
    };
    let tunnel = |servers: &[IpAddr]| -> Result<()> {
        for d in servers {
            isp.sh(&policies(*d, false))?;
            t.router().sh(&policies(*d, true))?;
        }
        Ok(())
    };
    isp.sh(&states(0x100, 0x200))?;
    t.router().sh(&states(0x100, 0x200))?;
    tunnel(&early)?;
    // Provider A's ingress: ESP from the router, and cleartext towards each
    // protected server that provider A did not decrypt.
    let mut wire = String::from(
        "table netdev m7ipsec {\n  chain in {\n    type filter hook ingress device \"wan\" priority 0; policy accept;\n    meta l4proto esp counter\n",
    );
    for d in early.iter().chain(&late) {
        wire += &format!(
            "    {} daddr {d} tcp dport {} meta ipsec missing counter\n",
            ip(Family::of(*d)),
            plan::TCP_PORT
        );
    }
    wire += "  }\n}\n";
    isp.nft(&wire)?;
    let counts = || -> Result<Vec<u64>> { Ok(counters(&isp.sh("nft list table netdev m7ipsec")?)) };
    let flows = lan_flows(&t, &all)?;
    let mut a = UplinkSpec::new(Uplink::A);
    a.ipv6_nat = Some("none");
    let f = start(
        &t,
        &polywan::config(
            &[a, UplinkSpec::new(Uplink::B)],
            &Family::ALL,
            &HealthSpec::fast(),
            "",
            &pins,
        ),
    )?;
    let running = t.start_flows(Node::Client, all.clone(), Duration::from_millis(100))?;
    for d in control.iter().chain(&late) {
        flows
            .wait(&t, *d, true, Duration::from_secs(10))
            .with_context(|| format!("{d} not accelerated\n{}", log_tail(&f)))?;
    }
    let period = Duration::from_secs(3);
    for d in early {
        flows.never(&t, &format!("the protected connection to {d}"), d, period)?;
    }
    let seen = counts()?;
    eprintln!("provider A's ingress (esp, cleartext early v4 v6, late v4 v6): {seen:?}");
    assert!(seen[0] >= 20, "ESP: {seen:?}");
    assert_eq!(seen[1..3], [0, 0], "cleartext towards the protected servers: {seen:?}");
    assert!(
        seen[3] >= 10 && seen[4] >= 10,
        "the late servers before their tunnel: {seen:?}"
    );

    // The late tunnel: the policies retire, the connections come back to
    // the slow path, leave protected and are not admitted again.
    let cause = "offload retirement completed: cause ipsec";
    let before = f.log().matches(cause).count();
    tunnel(&late)?;
    f.wait_log(&t, cause, before + 1, Duration::from_secs(5))?;
    for d in late {
        flows.wait(&t, d, false, Duration::from_secs(5))?;
    }
    let after = counts()?;
    for d in late {
        flows.never(&t, &format!("the late tunnel's connection to {d}"), d, period)?;
    }
    let last = counts()?;
    eprintln!("after the late tunnel's retirement: {after:?} -> {last:?}");
    assert_eq!(
        last[1..],
        after[1..],
        "cleartext after the late tunnel's retirement: {after:?} -> {last:?}"
    );
    assert!(
        last[0] >= after[0] + 20,
        "ESP after the late tunnel: {after:?} -> {last:?}"
    );
    for d in control {
        flows.wait(&t, d, true, Duration::from_secs(10))?;
    }

    // A rekey: new associations, then the old ones deleted.
    let before = f.log().matches(cause).count();
    for ns in [t.router(), isp.clone()] {
        ns.sh(&states(0x101, 0x201))?;
    }
    for ns in [t.router(), isp.clone()] {
        for (local, remote) in [(wana4.as_str(), gw4), (wana6.as_str(), gw6)] {
            ns.sh(&format!(
                "set -e\nip xfrm state delete src {local} dst {remote} proto esp spi 0x100\n\
                 ip xfrm state delete src {remote} dst {local} proto esp spi 0x200\n"
            ))?;
        }
    }
    f.wait_log(&t, cause, before + 1, Duration::from_secs(5))?;
    for d in early.iter().chain(&late) {
        flows.never(
            &t,
            &format!("the protected connection to {d} after the rekey"),
            *d,
            Duration::from_secs(2),
        )?;
    }
    let rekeyed = counts()?;
    assert_eq!(
        rekeyed[1..],
        last[1..],
        "cleartext after the rekey: {last:?} -> {rekeyed:?}"
    );

    // A policy that expires: the kernel deletes it with a message to the
    // expiry group only, which retires as well.
    let before = f.log().matches(cause).count();
    t.router().sh(&format!(
        "ip xfrm policy add src {wana4}/32 dst 203.0.113.250/32 dir out limit time-hard 2 tmpl src {wana4} dst {gw4} proto esp mode tunnel"
    ))?;
    f.wait_log(&t, cause, before + 1, Duration::from_secs(5))?;
    f.wait_log(&t, cause, before + 2, Duration::from_secs(6))
        .context("no retirement at the policy's expiry")?;
    assert!(
        t.router()
            .sh("ip xfrm policy list dst 203.0.113.250/32")?
            .trim()
            .is_empty(),
        "the policy expired"
    );
    for (i, flow) in running.into_iter().enumerate() {
        let report = flow.stop()?;
        assert!(report.continuous(Duration::from_secs(1)), "flow {i}: {report:?}");
    }
    Ok(())
}

/// AS-72 (part, FR-OFL-4, FR-OFL-11): UDP that flows only in the reply
/// direction after its first exchange is never accelerated; once the
/// original direction sends too, it is. A connection that reuses that
/// exact tuple within 30 s of its end inherits its evidence: the same
/// pattern is accelerated at its second datagram, before it could leave
/// evidence of its own; after a retirement it is not. Provider A's
/// namespace sends the replies from the port the client sends to: the
/// gateway answers nothing there, and the inet node's sink, bound to that
/// port, stays out of the way.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_reply_only_udp_and_a_reused_tuple() -> Result<()> {
    use ::polywan::netlink::conntrack::Ports;
    let t = build();
    let gw: IpAddr = gateway(&t, Family::V4, Uplink::A)?.parse()?;
    let wana: IpAddr = address(&t, Family::V4, Uplink::A)?.parse()?;
    let pin = format!(
        "[[policy]]\nname = \"to-gw\"\nfamily = \"ipv4\"\ndestination = \"{gw}/32\"\nuplink = \"a\"\nfallback = \"balance\"\n"
    );
    let f = start(
        &t,
        &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", &pin),
    )?;
    let (client, port) = (lan_client(Family::V4), plan::UDP_SINK_PORT);
    // Acceleration judged by the datagrams ([`Path`]) in each direction:
    // the client's, and the provider's replies (to the masquerade's
    // address, before the reverse translation in prerouting).
    let ports = format!("udp sport {port} udp dport {port}");
    let original = Meter::new(&t, "m7orig", &[("lan", format!("ip daddr {gw} {ports}"))])?;
    let reply = Meter::new(&t, "m7reply", &[("wana", format!("ip saddr {gw} {ports}"))])?;
    // Diagnostics for a reused tuple left on the slow path (seen under
    // load, 2026-11-01): the client's datagrams traced, and the evidence
    // for the tuple just before the second datagram.
    t.router().nft(&format!(
        "table inet m7trace {{\n  chain pre {{\n    type filter hook prerouting priority -350; policy accept;\n    iifname \"lan\" ip daddr {gw} {ports} meta nftrace set 1\n  }}\n}}\n"
    ))?;
    let trace = t.dir().join("m7trace.log");
    let mut tracer = t.router().spawn("nft", ["monitor", "trace"], &trace)?;
    let evidence = || -> String {
        let listed = t.router().sh("nft list sets inet").unwrap_or_else(|e| e.to_string());
        let (mut set, mut out) = ("", String::new());
        for l in listed.lines() {
            if let Some(name) = l.trim().strip_prefix("set ") {
                set = name;
            } else if l.contains(&format!(". {port} . {port}")) {
                out += &format!("  {set}{}\n", l.trim());
            }
        }
        out
    };
    // A TCP flow settles the neighbours (one new to the cache retires).
    let server = plan::server(Family::V4, 1);
    let flows = lan_flows(&t, &[server])?;
    let _tcp = t.start_flow(Node::Client, server, Duration::from_millis(100))?;
    flows.wait(&t, server, true, Duration::from_secs(5))?;
    let entry = || -> Result<Option<Entry>> { Ok(udp_entry(&conntrack(&t)?, client, port).cloned()) };
    let interval = Duration::from_millis(100);
    // The client's first datagram, the provider's replies, the client's
    // second datagram: reply-only from there on.
    let reply_only = || -> Result<(testbed::traffic::UdpFlows, String)> {
        t.udp_send(Node::Client, gw, port, 1, interval)?;
        t.wait_for("the client's entry", Duration::from_secs(2), || Ok(entry()?.is_some()))?;
        let replies = t.udp_flows(Node::IspA, None, wana, port..port + 1, 600, interval)?;
        // The second datagram is the only original packet of an established
        // entry, admission's one chance: after the first reply, which a
        // loaded machine can delay.
        t.wait_for("the provider's first reply", Duration::from_secs(3), || {
            Ok(entry()?.is_some_and(|e| e.status & IPS_SEEN_REPLY != 0))
        })?;
        std::thread::sleep(Duration::from_millis(200));
        let seen = evidence();
        t.udp_send(Node::Client, gw, port, 1, interval)?;
        Ok((replies, seen))
    };
    let delete = || -> Result<()> {
        std::thread::sleep(Duration::from_millis(300));
        t.router()
            .run("conntrack", ["-D", "-p", "udp", "--orig-port-src", &port.to_string()])?;
        anyhow::ensure!(entry()?.is_none(), "the entry is still there");
        Ok(())
    };
    let period = Duration::from_secs(3);

    let (replies, _) = reply_only()?;
    reply.never_accelerated(&t, "reply-only UDP", 0, period)?;
    let e = entry()?.context("the reply-only entry")?;
    // The masquerade kept the port: the provider's datagrams are replies.
    assert!(
        matches!(e.reply.as_ref().map(|r| r.ports), Some(Ports::Ports { dst, .. }) if dst == port),
        "{e:?}"
    );
    // Both directions, then the tuple again within 30 s: accelerated with
    // the evidence it inherited. A retirement meanwhile (a neighbour's
    // change under load) empties the sets: that attempt proves nothing and
    // is repeated.
    let retirements = || f.log().matches("offload retirement completed").count();
    let mut replies = Some(replies);
    for attempt in 1..=3 {
        let replies_now = match replies.take() {
            Some(r) => r,
            None => reply_only()?.0,
        };
        let sends = t.udp_flows(Node::Client, None, gw, port..port + 1, 600, interval)?;
        original.wait(
            &t,
            "UDP in both directions",
            0,
            Path::Accelerated,
            Duration::from_secs(5),
        )?;
        // A retirement from here on empties the sets.
        let before = retirements();
        drop((sends, replies_now));
        delete()?;
        let (again, seen) = reply_only()?;
        let inherited = reply.wait(&t, "the reused tuple", 0, Path::Accelerated, Duration::from_secs(3));
        let retired = retirements() - before;
        // The exact tuple: a masquerade that took another port (one still
        // held under load) leaves nothing to inherit either.
        let last = entry()?;
        let same = last.as_ref().is_some_and(
            |e| matches!(e.reply.as_ref().map(|r| r.ports), Some(Ports::Ports { dst, .. }) if dst == port),
        );
        drop(again);
        delete()?;
        match inherited {
            Ok(_) => break,
            Err(_) if (retired > 0 || !same) && attempt < 3 => continue,
            Err(e) => {
                let _ = tracer.kill();
                let _ = tracer.wait();
                return Err(e.context(format!(
                    "retirements meanwhile: {retired}; the entry: {last:?}\nevidence for the tuple before the second datagram:\n{seen}{}\n{}\n{}",
                    last_trace(&trace, "iif \"lan\""),
                    offload_objects(&t),
                    log_tail(&f)
                )));
            }
        }
    }

    // After a retirement, nothing to inherit.
    let ruleset = "offload retirement completed: cause ruleset";
    let before = f.log().matches(ruleset).count();
    t.router().sh("nft add table inet m7retire")?;
    retired_by_ruleset(&t, &f, before)?;
    let _replies = reply_only()?;
    reply.never_accelerated(&t, "the reused tuple after a retirement", 0, period)?;
    let _ = tracer.kill();
    let _ = tracer.wait();
    Ok(())
}

/// Waits for the retirement a foreign ruleset change starts to complete
/// (the `before`+1-th "cause ruleset" completion). Its two nft runs took
/// over 2 s under the load reproduction on u2604 (2026-11-23,
/// `as72_reply_only_udp_and_a_reused_tuple`); no bound of the SPEC is
/// tested here, so the wait is 10 s, the delay printed, the log's tail
/// given on a timeout.
fn retired_by_ruleset(t: &Topology, f: &Polywan, before: usize) -> Result<()> {
    let ruleset = "offload retirement completed: cause ruleset";
    let took = f
        .wait_log(t, ruleset, before + 1, Duration::from_secs(10))
        .with_context(|| log_tail(f))?;
    eprintln!("MEASURE ruleset retirement completed after {took:?}");
    Ok(())
}

/// The lines of the last packet in an `nft monitor trace` log that has a
/// line containing `marker`.
fn last_trace(trace: &std::path::Path, marker: &str) -> String {
    let text = std::fs::read_to_string(trace).unwrap_or_default();
    let id = |l: &str| l.split_whitespace().nth(2).map(str::to_owned);
    let Some(last) = text.lines().filter(|l| l.contains(marker)).filter_map(id).next_back() else {
        return "trace: nothing".into();
    };
    let lines: Vec<&str> = text.lines().filter(|l| id(l).as_deref() == Some(&last)).collect();
    format!("trace of the last datagram:\n{}", lines.join("\n"))
}

/// AS-72 (part, FR-OFL-4, FR-OFL-11): a connection whose replies another
/// program's forward chain drops is never admitted: the chain's
/// installation retires (the connection, accelerated before, returns to
/// the slow path), and its replies, dropped before the evidence chain,
/// leave no evidence; a connection the chain leaves alone is accelerated
/// again.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_a_connection_another_forward_chain_drops_is_never_admitted() -> Result<()> {
    let t = build();
    let (dropped, other) = (plan::server(Family::V4, 1), plan::server(Family::V4, 2));
    // The dropped connection counted in both directions: its replies too
    // (on either line), which the other chain drops after prerouting.
    let client = lan_client(Family::V4);
    let replies = |u: &'static str| (u, u, format!("ip saddr {dropped} tcp sport {}", plan::TCP_PORT));
    let flows = Flows::new(
        &t,
        vec![
            (
                dropped,
                vec![
                    tcp_point("lan", "lan", client, dropped),
                    replies("wana"),
                    replies("wanb"),
                ],
            ),
            (other, vec![tcp_point("lan", "lan", client, other)]),
        ],
    )?;
    let f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let _flows = t.start_flows(Node::Client, [dropped, other], Duration::from_millis(100))?;
    for d in [dropped, other] {
        flows.wait(&t, d, true, Duration::from_secs(5))?;
    }
    let ruleset = "offload retirement completed: cause ruleset";
    let before = f.log().matches(ruleset).count();
    t.router().nft(&format!(
        "table inet m7drop {{\n  counter c {{}}\n  chain drop_replies {{\n    type filter hook forward priority 0; policy accept;\n    ip saddr {dropped} tcp sport {} counter name c drop\n  }}\n}}\n",
        plan::TCP_PORT
    ))?;
    retired_by_ruleset(&t, &f, before)?;
    flows.wait(&t, other, true, Duration::from_secs(5))?;
    flows.never(&t, "the dropped connection", dropped, Duration::from_secs(3))?;
    assert!(t.router().counter("inet", "m7drop", "c")? > 0, "nothing dropped");
    Ok(())
}

/// The packets the kill switch's final stage dropped, over every uplink
/// and family.
fn final_stage_drops(t: &Topology) -> Result<u64> {
    let listed: serde_json::Value = serde_json::from_str(&t.router().sh("nft -j list counters table inet polywan")?)?;
    Ok(listed["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o.get("counter"))
        .filter(|c| c["name"].as_str().is_some_and(|n| n.starts_with("ks_post_")))
        .filter_map(|c| c["packets"].as_u64())
        .sum())
}

/// AS-72 (part, ns; FR-OFL-3, FR-OFL-4, FR-KS-2): under a WireGuard VPN
/// default with the kill switch, a downlink flow routed through the tunnel
/// is never accelerated (the overlay is no eligible device, its path value
/// no uplink's), while one a policy authorises on uplink A is. With the
/// overlay's default withdrawn, a connection whose original direction only
/// the final stage drops is never admitted: the evidence chain comes after
/// it. For forwarded packets the forward stage decides like the final one;
/// such a packet reaches the final stage when other programs' forward
/// chains give it the tunnel's transport mark before the forward stage
/// and take it from the connection's established packets after it.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_vpn_default_flows_and_the_kill_switchs_final_stage() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    wg_quick(&t, fam, Some(1))?;
    let (tunnelled, pinned, dropped) = (plan::server(fam, 1), plan::server(fam, 2), plan::server(fam, 3));
    let pin = format!(
        "[[policy]]\nname = \"pin\"\nfamily = \"ipv4\"\ndestination = \"{pinned}/32\"\nuplink = \"a\"\nfallback = \"block\"\n"
    );
    let metered = lan_flows(&t, &[tunnelled, pinned])?;
    let f = start(
        &t,
        &overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", &pin),
    )?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    let mut flows = t.start_flows(Node::Client, [tunnelled, pinned], Duration::from_millis(100))?;
    metered.wait(&t, pinned, true, Duration::from_secs(5))?;
    let client = lan_client(fam);
    metered.never(&t, "the flow through the tunnel", tunnelled, Duration::from_secs(2))?;
    // It kept exchanging through the tunnel meanwhile.
    let report = flows.remove(0).stop()?;
    assert!(report.continuous(Duration::from_secs(1)), "{report:?}");
    assert_eq!(
        report.observed.map(|o| plan::tunnel_of(o.ip()).is_some()),
        Some(true),
        "not through the tunnel: {report:?}"
    );

    t.router().ip(&format!("route del default dev wg0 table {TABLE}"))?;
    f.wait_status(&t, "withdrawn", Duration::from_secs(2), |s| {
        s["overlays"][0]["families"]["ipv4"]["default_route"] == "withdrawn"
    })?;
    let port = plan::TCP_PORT;
    t.router().nft(&format!(
        "table inet m7mark {{\n  chain early {{\n    type filter hook forward priority -10; policy accept;\n    ip daddr {dropped} tcp dport {port} meta mark set {:#x}\n  }}\n  chain late {{\n    type filter hook forward priority 10; policy accept;\n    ip daddr {dropped} tcp dport {port} ct state established meta mark set 0\n  }}\n}}\n",
        transport_mark()
    ))?;
    let drops = final_stage_drops(&t)?;
    let r = t.connect_to(
        Node::Client,
        &[endpoint(&dropped.to_string(), port)],
        1,
        false,
        Duration::from_secs(3),
    )?;
    assert!(r.iter().all(|c| c.outcome != Outcome::Ok), "{r:?}");
    let e = tcp_entry(&t, client, dropped)?.context("the dropped connection's entry")?;
    // The server's answer came back: the client's established packets
    // reached the admission rule, then the final stage.
    assert!(e.status & IPS_SEEN_REPLY != 0, "{e:?}");
    assert!(!e.offloaded(), "{e:?}");
    assert!(final_stage_drops(&t)? > drops, "the final stage dropped nothing");
    Ok(())
}

/// The connection saw a reply (`IPS_SEEN_REPLY`).
const IPS_SEEN_REPLY: u32 = 1 << 1;

/// AS-72 (part, FR-OFL-11): on a bridge downlink, a client whose
/// forwarding-database entry ages out while its flow is accelerated keeps
/// receiving through its last port (the flow stays continuous), and
/// another host's frames to it are flooded until the bridge learns it
/// again: the container, which knows the client's address, reaches it
/// while the bridge holds no entry, and the reply teaches the bridge.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_an_aged_out_bridge_client_keeps_receiving_and_is_flooded_to() -> Result<()> {
    // 3 s.
    let t = bridge_downlink(Some(300))?;
    let (client, server) = (lan_client(Family::V4), plan::server(Family::V4, 1));
    // Counted on the client's bridge port.
    let flows = Flows::new(&t, vec![(server, vec![tcp_point("lan-client", "lan", client, server)])])?;
    let _f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let link: serde_json::Value = serde_json::from_str(&t.client().sh("ip -j link show lan")?)?;
    let mac = link[0]["address"].as_str().context("the client's address")?.to_owned();
    let flow = t.start_flow(Node::Client, server, Duration::from_millis(100))?;
    flows.wait(&t, server, true, Duration::from_secs(5))?;
    t.container().sh(&format!(
        "ip neigh replace {client} lladdr {mac} dev eth0 nud permanent"
    ))?;
    // Accelerated frames skip the bridge's learning; the client's own
    // neighbour traffic can teach it again meanwhile.
    t.wait_for("the client's entry aged out", Duration::from_secs(30), || {
        Ok(!fdb_holds(&t, &mac)?)
    })?;
    flows.wait(&t, server, true, Duration::from_secs(2))?;
    assert_eq!(t.ping(Node::Container, client)?, testbed::traffic::PingOutcome::Reply);
    t.wait_for("the client learnt again", Duration::from_secs(2), || {
        fdb_holds(&t, &mac)
    })?;
    let report = flow.stop()?;
    assert!(report.continuous(Duration::from_secs(1)), "{report:?}");
    Ok(())
}

/// AS-72 (part, FR-OFL-11): path MTU signalling for an accelerated
/// connection takes the slow path and reaches the sender. With the links
/// between the providers and the internet lowered to 1300 bytes under an
/// accelerated bulk transfer, the client's route to the server learns the
/// smaller MTU and the transfer completes, in each family.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_path_mtu_signalling_reaches_the_sender() -> Result<()> {
    let t = build();
    let flows = lan_flows(&t, &Family::ALL.map(|fam| plan::server(fam, 1)))?;
    let _f = start(&t, &polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", ""))?;
    let mtu = |m: u32| -> Result<()> {
        for (inet, isp) in [("isp-a", Node::IspA), ("isp-b", Node::IspB)] {
            t.inet().sh(&format!("ip link set {inet} mtu {m}"))?;
            t.ns(isp).sh(&format!("ip link set core mtu {m}"))?;
        }
        Ok(())
    };
    for fam in Family::ALL {
        let dst = plan::server(fam, 1);
        std::thread::scope(|s| -> Result<()> {
            let bulk = s.spawn(|| t.bulk(Node::Client, dst, 2 << 30, Duration::from_secs(120)));
            flows.wait(&t, dst, true, Duration::from_secs(10))?;
            mtu(1300)?;
            anyhow::ensure!(!bulk.is_finished(), "the transfer ended before the MTU change");
            let report = bulk.join().map_err(|_| anyhow::anyhow!("the transfer panicked"))??;
            anyhow::ensure!(report.error.is_none(), "{fam}: {report:?}");
            Ok(())
        })?;
        let route = t.client().sh(&format!("ip {} route get {dst}", fam.flag()))?;
        assert!(route.contains("mtu 1300"), "{fam}: {route}");
        mtu(1500)?;
    }
    Ok(())
}

/// One suspension cause of FR-OFL-7 for [`as74_each_cause_suspends_and_resumes`]:
/// the commands that create and remove it in the router namespace, the
/// code it gives, and whether it suspends with `"auto"` and with `"on"`.
struct Cause {
    name: &'static str,
    add: &'static str,
    remove: &'static str,
    code: Code,
    auto: bool,
    on: bool,
}

/// The causes of the router namespace's topology (`lan` the downlink,
/// `wana` and `wanb` the lines); the bridge's is a case of its own.
fn causes() -> Vec<Cause> {
    let nft = "nft delete table inet t";
    let tc = "tc qdisc del dev wana root";
    vec![
        Cause {
            name: "a DSCP rewrite of established traffic",
            add: "nft add table inet t && nft add chain inet t f '{ type filter hook forward priority 0; }' && nft add rule inet t f oifname wana ip dscp set cs1",
            remove: nft,
            code: Code::OffloadEstablishedRule,
            auto: true,
            on: false,
        },
        Cause {
            name: "NFQUEUE",
            add: "nft add table inet t && nft add chain inet t f '{ type filter hook forward priority 0; }' && nft add rule inet t f iifname lan queue num 3 bypass",
            remove: nft,
            code: Code::OffloadNfqueue,
            auto: true,
            on: true,
        },
        Cause {
            name: "a chain at the offload chains' priority",
            add: "nft add table inet t && nft add chain inet t late '{ type filter hook forward priority 2147483647; }'",
            remove: nft,
            code: Code::OffloadChainPriority,
            auto: true,
            on: false,
        },
        Cause {
            name: "a conntrack zone",
            add: "nft add table inet t && nft add chain inet t p '{ type filter hook prerouting priority -300; }' && nft add rule inet t p iifname lan ct zone set 1",
            remove: nft,
            code: Code::OffloadConntrackZone,
            auto: true,
            on: true,
        },
        Cause {
            name: "an iptables-legacy rule",
            add: "iptables-legacy -A FORWARD -i lan -m length --length 1400:65535 -j DROP",
            remove: "iptables-legacy -F FORWARD",
            code: Code::OffloadIptablesLegacy,
            auto: true,
            on: false,
        },
        Cause {
            name: "a fw filter",
            add: "tc qdisc add dev wana root handle 1: htb default 1 && tc class add dev wana parent 1: classid 1:1 htb rate 1gbit && tc filter add dev wana parent 1: protocol ip prio 1 handle 0x10 fw classid 1:1",
            remove: tc,
            code: Code::OffloadTcMarkFilter,
            auto: true,
            on: false,
        },
        Cause {
            name: "CAKE with fwmark",
            add: "tc qdisc add dev wana root cake fwmark 0xff",
            remove: tc,
            code: Code::OffloadTcMarkFilter,
            auto: true,
            on: false,
        },
        Cause {
            name: "CAKE with nat and a per-host isolation",
            add: "tc qdisc add dev wana root cake dual-srchost nat",
            remove: tc,
            code: Code::OffloadTcMarkFilter,
            auto: true,
            on: false,
        },
        Cause {
            name: "flower's conntrack keys",
            add: "tc qdisc add dev wana clsact && tc filter add dev wana egress protocol ip flower ct_state +trk+est action pass",
            remove: "tc qdisc del dev wana clsact",
            code: Code::OffloadTcMarkFilter,
            auto: true,
            on: false,
        },
        Cause {
            name: "a rule by input interface",
            add: "ip rule add pref 32700 iif lan lookup main",
            remove: "ip rule del pref 32700",
            code: Code::OffloadForeignRouting,
            auto: true,
            on: false,
        },
        Cause {
            name: "a route with a TOS",
            add: "ip route add 192.0.2.0/24 tos 0x10 dev wana table 4243",
            remove: "ip route flush table 4243",
            code: Code::OffloadForeignRouting,
            auto: true,
            on: false,
        },
        Cause {
            name: "a fwmark rule",
            add: "ip rule add pref 32700 fwmark 0x10/0xff lookup main",
            remove: "ip rule del pref 32700",
            code: Code::OffloadFwmarkRule,
            auto: false,
            on: false,
        },
        Cause {
            name: "a mark write on established traffic",
            add: "nft add table inet t && nft add chain inet t f '{ type filter hook forward priority 0; }' && nft add rule inet t f iifname lan meta mark set meta mark or 0x10",
            remove: nft,
            code: Code::OffloadMarkWrite,
            auto: false,
            on: false,
        },
        Cause {
            name: "a rule the scanner cannot classify",
            add: "nft add table inet t && nft add chain inet t f '{ type filter hook forward priority 0; }' && nft add rule inet t f iifname lan ct label set 5",
            remove: nft,
            code: Code::OffloadInspectionIncomplete,
            auto: false,
            on: false,
        },
    ]
}

/// Creates `c`, waits for its reason with the state it calls for in
/// `mode`, and with `check` its finding in online `check-config`; then
/// removes it and waits until offload is active again with its flowtable.
/// iptables-legacy's rules are read at the full reconciliations.
fn suspends_and_resumes(t: &Topology, f: &Polywan, c: &Cause, on: bool, check: bool) -> Result<()> {
    let suspends = if on { c.on } else { c.auto };
    let state = if suspends { "suspended" } else { "active" };
    let timeout = Duration::from_secs(if c.code == Code::OffloadIptablesLegacy { 25 } else { 5 });
    t.router().sh(c.add).with_context(|| c.name)?;
    let mut last = serde_json::Value::Null;
    let reached = f.wait_status(t, c.name, timeout, |s| {
        last = s["offload"].clone();
        s["offload"]["state"] == state
            && s["offload"]["reasons"]["entries"]
                .as_array()
                .is_some_and(|r| r.iter().any(|x| x["code"] == c.code.as_str()))
    });
    if let Err(e) = reached {
        let _ = t.router().sh(c.remove);
        return Err(e.context(format!("{} (on: {on}): {last:#}\n{}", c.name, log_tail(f))));
    }
    let s = f.status()?;
    let finding = common::finding(&s, c.code).with_context(|| format!("{}: {:#}", c.name, s["findings"]["entries"]))?;
    let summary = finding["summary"].as_str().unwrap_or("");
    assert_eq!(
        summary.starts_with("flow offload is suspended"),
        suspends,
        "{}: {finding:#}",
        c.name
    );
    if c.code == Code::OffloadConntrackZone {
        assert!(
            common::finding(&s, Code::ConntrackZoneUnsupported).is_some(),
            "{:#}",
            s["findings"]["entries"]
        );
    }
    // The objects leave with a suspension and stay with a warning.
    t.wait_for("the flowtable as the state says", Duration::from_secs(3), || {
        Ok(flowtable_exists(t)? != suspends)
    })
    .with_context(|| c.name)?;
    if check {
        // A candidate's texts say what would happen.
        let out = f.cli_config(&["check-config"])?;
        let text = polywan::output_text(&out);
        let expected = summary.replacen("flow offload is suspended", "flow offload would be suspended", 1);
        assert!(
            out.status.success() && text.contains(c.code.as_str()) && text.contains(&expected),
            "{}: check-config\n{text}",
            c.name
        );
    }
    t.router().sh(c.remove).with_context(|| c.name)?;
    f.wait_status(t, &format!("{} gone", c.name), timeout, |s| {
        last = s["offload"].clone();
        s["offload"]["state"] == "active" && s["offload"]["reasons"]["entries"] == serde_json::json!([])
    })
    .with_context(|| format!("{} (on: {on}): {last:#}", c.name))?;
    t.wait_for("the flowtable", Duration::from_secs(5), || flowtable_exists(t))?;
    Ok(())
}

/// AS-74 (part, FR-OFL-7, FR-OFL-8, FR-CT-4, FR-CFG-8): each suspension
/// cause of another program's ruleset, traffic control and routing, with
/// `"auto"` and with `"on"`: the reason in the status, offload suspended
/// (or active with the warning) as the mode calls for, the finding also in
/// online `check-config` (`"auto"`), and offload active again once the
/// cause is gone.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_each_cause_suspends_and_resumes() -> Result<()> {
    let t = build();
    let config = |mode: &str| {
        polywan::config(
            &ab(),
            &[Family::V4],
            &HealthSpec::fast(),
            &format!("reconcile_interval = \"10s\"\nflow_offload = \"{mode}\""),
            "",
        )
    };
    let f = start(&t, &config("auto"))?;
    // iptables-legacy needs the ip_tables module, which some kernels do
    // not build (Raspberry Pi OS): that cause is left out there, said so;
    // a module that loads (or is built in) keeps it, whatever else fails.
    let legacy = std::process::Command::new("modprobe")
        .args(["-q", "ip_tables"])
        .status()
        .context("modprobe ip_tables")?
        .success();
    let causes: Vec<Cause> = causes()
        .into_iter()
        .filter(|c| {
            let keep = legacy || !c.add.starts_with("iptables-legacy");
            if !keep {
                notice(&format!("{} left out: modprobe ip_tables failed", c.name));
            }
            keep
        })
        .collect();
    for c in &causes {
        suspends_and_resumes(&t, &f, c, false, true)?;
    }
    f.reload_with(&config("on"))?;
    for c in &causes {
        suspends_and_resumes(&t, &f, c, true, false)?;
    }
    Ok(())
}

/// AS-74 (part, FR-OFL-7): bridge filtering on a bridge declared as a
/// downlink suspends offload for that bridge, with `"auto"` and with
/// `"on"`: the bridge's row names the reason, the finding is in the status
/// and in online `check-config`, the flowtable leaves (the bridge is the
/// only downlink, so no pair remains), and all of it clears once the
/// filtering is gone.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_bridge_filtering_suspends_its_bridge() -> Result<()> {
    let t = bridge_downlink(None)?;
    let config = |mode: &str| {
        polywan::config(
            &ab(),
            &[Family::V4],
            &HealthSpec::fast(),
            &format!("flow_offload = \"{mode}\""),
            "",
        )
    };
    let f = start(&t, &config("auto"))?;
    let code = Code::OffloadBridgeFilter.as_str();
    let row = |s: &serde_json::Value| status_row(s, "downlinks", "interface", "lan")["offload"].clone();
    for mode in ["auto", "on"] {
        if mode == "on" {
            f.reload_with(&config("on"))?;
        }
        t.router().sh("nft add table bridge t && nft add chain bridge t f '{ type filter hook forward priority 0; }' && nft add rule bridge t f ether type ip udp dport 9 drop")?;
        let mut last = serde_json::Value::Null;
        f.wait_status(&t, "the bridge's reason", Duration::from_secs(5), |s| {
            last = row(s);
            last["eligible"] == true
                && last["suspended"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|x| x["code"] == code))
        })
        .with_context(|| format!("{mode}: {last:#}"))?;
        let s = f.status()?;
        let finding = common::finding(&s, Code::OffloadBridgeFilter)
            .with_context(|| format!("{:#}", s["findings"]["entries"]))?;
        assert!(
            finding["summary"]
                .as_str()
                .is_some_and(|x| x.starts_with("flow offload is suspended for lan")),
            "{finding:#}"
        );
        t.wait_for("no flowtable", Duration::from_secs(3), || Ok(!flowtable_exists(&t)?))?;
        if mode == "auto" {
            let out = f.cli_config(&["check-config"])?;
            let text = polywan::output_text(&out);
            assert!(
                out.status.success() && text.contains(code) && text.contains("flow offload would be suspended for lan"),
                "{text}"
            );
        }
        t.router().sh("nft delete table bridge t")?;
        f.wait_status(&t, "the bridge's reason cleared", Duration::from_secs(5), |s| {
            last = row(s);
            last["suspended"].as_array().is_none_or(Vec::is_empty)
                && s["offload"]["reasons"]["entries"] == serde_json::json!([])
        })
        .with_context(|| format!("{mode}: {last:#}"))?;
        t.wait_for("the flowtable again", Duration::from_secs(5), || flowtable_exists(&t))?;
    }
    Ok(())
}

/// AS-74 (part, FR-OFL-7): another program changing
/// nftables ten times a second suspends offload with
/// `offload_retirement_storm` once more than 60 retirements began within
/// 30 s; the changes go on while suspended (counted as the retirements
/// they would have begun), and offload resumes a minute after they stop.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_retirement_storm_suspends_until_a_quiet_minute() -> Result<()> {
    let t = build();
    let f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    wait_quiet(&t, &f)?;
    t.router()
        .sh("nft add table inet storm && nft add chain inet storm c")?;
    let churn = |seconds: u32| {
        t.router().sh(&format!(
            "for i in $(seq 1 {}); do nft add rule inet storm c counter; sleep 0.1; done",
            seconds * 10
        ))
    };
    let started = std::time::Instant::now();
    churn(9)?;
    let mut last = serde_json::Value::Null;
    f.wait_status(&t, "a storm", Duration::from_secs(5), |s| {
        last = s["offload"].clone();
        s["offload"]["state"] == "suspended"
            && s["offload"]["reasons"]["entries"]
                .as_array()
                .is_some_and(|r| r.iter().any(|x| x["code"] == Code::OffloadRetirementStorm.as_str()))
    })
    .with_context(|| format!("{last:#}\n{}", log_tail(&f)))?;
    ::polywan::doc::testing::expect_code(&last, Code::OffloadRetirementStorm);
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(!flowtable_exists(&t)?);
    // Changes while suspended keep it: 10 s more.
    churn(10)?;
    let stopped = std::time::Instant::now();
    assert_eq!(f.status()?["offload"]["state"], "suspended");
    f.wait_status(&t, "the storm's end", Duration::from_secs(75), |s| {
        last = s["offload"].clone();
        s["offload"]["state"] == "active"
    })
    .with_context(|| format!("{last:#}"))?;
    assert!(
        stopped.elapsed() >= Duration::from_secs(55),
        "resumed {:?} after the changes stopped",
        stopped.elapsed()
    );
    t.wait_for("the flowtable again", Duration::from_secs(5), || flowtable_exists(&t))?;
    t.router().sh("nft delete table inet storm")?;
    Ok(())
}

/// FR-CFG-8 and FR-OFL-8: online `check-config`
/// whose `nft list ruleset` fails while the other listings work says that
/// it cannot tell whether the ruleset suits offload, and still accepts.
#[test]
#[ignore = "needs root and network namespaces"]
fn check_config_says_when_the_ruleset_cannot_be_listed() -> Result<()> {
    let t = build();
    let f = t.prepare_polywan("")?;
    let (wrapper, flag) = nft_wrapper(&t, &f, &["list ruleset"], NFT_FAILS)?;
    let firewall = format!("[firewall]\nnft_path = \"{}\"\n", wrapper.display());
    f.write_config(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "",
        &firewall,
    ))?;
    let f = start_prepared(&t, f)?;
    std::fs::write(&flag, "")?;
    let out = f.cli_config(&["check-config"]);
    std::fs::remove_file(&flag)?;
    let out = out?;
    let text = polywan::output_text(&out);
    assert!(
        out.status.success()
            && text.contains(Code::OffloadInspectionIncomplete.as_str())
            && text.contains("PolyWAN cannot tell whether the nftables ruleset suits flow offload: cannot list it (")
            && text.contains("injected nft failure"),
        "{text}"
    );
    ::polywan::doc::testing::expect_code_in_log(&text, Code::OffloadInspectionIncomplete);
    Ok(())
}

/// AS-33 (ns; FR-CT-2): another
/// program's flowtable listing only the Ethernet device of provider C's
/// PPPoE line, there before the line was ever identified (PolyWAN started
/// before the line's pppd), degrades the status with `foreign_flowtable` as
/// soon as the line comes up and is identified, not at the next full
/// reconciliation (300 s here), also with offload off: the check is about
/// other programs' offload.
#[test]
#[ignore = "needs root and network namespaces"]
fn as33_a_pppoe_line_identified_later_is_compared_at_once() -> Result<()> {
    let t = build();
    let r = t.router();
    // The router's own pppd only: the suite's topologies share /proc.
    for pid in r.pids()? {
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if comm.trim() == "pppd" {
            let _ = r.sh(&format!("kill -TERM {pid}"));
        }
    }
    t.wait_for("provider C's line down", Duration::from_secs(20), || {
        Ok(r.sh("ip link show ppp0").is_err())
    })?;
    // With offload off the line's identification changes no scanner scope
    // (which would inspect the ruleset by itself): the comparison must
    // follow the identification alone.
    let mut f = t.prepare_polywan(&polywan::config(
        &abc(),
        &[Family::V4],
        &HealthSpec::fast(),
        "reconcile_interval = \"300s\"\nflow_offload = \"off\"",
        "",
    ))?;
    f.set_env("POLYWAN_LOG", "debug");
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let foreign = |s: &serde_json::Value| {
        s["status"]["reasons"]
            .to_string()
            .contains(Code::ForeignFlowtable.as_str())
    };
    r.nft("table inet m7ft {\n  flowtable f {\n    hook ingress priority 0; devices = { wanc };\n  }\n}\n")?;
    // The ruleset's change is inspected with nothing below the line that
    // was never identified.
    std::thread::sleep(Duration::from_secs(2));
    let down = f.status()?;
    let back = (|| -> Result<()> {
        r.run("pppd", ["call", &format!("tb-{}-c", t.run_id())])?;
        t.wait_for("provider C's line up", Duration::from_secs(30), || {
            Ok(r.sh("ip link show ppp0").is_ok())
        })?;
        // As `wait_ppp_eligible`: an address change of ppp0 brings a read
        // when another topology's pppd left it unidentified.
        let mut poked = std::time::Instant::now();
        let mut s = serde_json::Value::Null;
        t.wait_for(Code::ForeignFlowtable.as_str(), Duration::from_secs(30), || {
            s = f.status()?;
            if poked.elapsed() > Duration::from_secs(3) {
                let _ = r.sh("ip addr add 10.255.72.1/32 dev ppp0 && ip addr del 10.255.72.1/32 dev ppp0");
                poked = std::time::Instant::now();
            }
            Ok(foreign(&s))
        })
        .with_context(|| format!("{:#}", s["uplinks"]))?;
        ::polywan::doc::testing::expect_code(&s, Code::ForeignFlowtable);
        Ok(())
    })();
    r.sh("nft delete table inet m7ft")?;
    assert!(!foreign(&down), "nothing below the line never identified: {down:#}");
    back.with_context(|| f.log())?;
    assert!(
        f.log().contains("remove wanc from flowtable inet m7ft f"),
        "{}",
        f.log()
    );
    Ok(())
}

/// Line A's IPv4 configuration on the router: its address with its prefix
/// and its default routes, as `ip` prints them, so that another device can
/// carry them (AS-82's takeover).
fn line_a_ipv4(t: &Topology, dev: &str) -> Result<(String, Vec<String>)> {
    let r = t.router();
    let address = r
        .sh(&format!(
            "ip -4 -o addr show dev {dev} scope global | awk '{{print $4; exit}}'"
        ))?
        .trim()
        .to_owned();
    let routes: Vec<String> = r
        .sh(&format!("ip -4 route show default dev {dev}"))?
        .lines()
        .map(str::to_owned)
        .collect();
    anyhow::ensure!(!address.is_empty() && !routes.is_empty(), "{dev}'s IPv4 line");
    Ok((address, routes))
}

/// `from` renamed away to `away` (its IPv4 configuration removed) and
/// `to` renamed to `from` carrying `line` (AS-82's name taken over), in
/// one shell run: the daemon sees both renames together.
fn take_over(t: &Topology, from: &str, away: &str, to: &str, (address, routes): &(String, Vec<String>)) -> Result<()> {
    let mut script = format!(
        "ip link set {from} down && ip link set {from} name {away} && ip addr flush dev {away} && \
         ip link set {to} down && ip link set {to} name {from} && ip link set {from} up && \
         ip addr add {address} dev {from}"
    );
    for r in routes {
        script += &format!(" && ip route add {r} dev {from}");
    }
    t.router().sh(&script).map(|_| ())
}

/// Waits for the next logged full reconciliation and one second more, so
/// that its inspection's listing is done before a takeover's renames and
/// the next one comes 10 s later (names read around a
/// listing that a rename overlaps disagree, and the listing is then judged
/// as any change).
fn after_an_inspection(t: &Topology, f: &Polywan) -> Result<()> {
    let n = f.log().matches("full reconciliation started").count();
    f.wait_log(t, "full reconciliation started", n + 1, Duration::from_secs(15))?;
    std::thread::sleep(Duration::from_secs(1));
    Ok(())
}

/// PolyWAN's table's handle: a whole replacement deletes and creates the
/// table, a change of the offload objects alone keeps it.
fn table_handle(t: &Topology) -> Result<String> {
    Ok(t.router()
        .sh("nft -a list tables | sed -n 's/^table inet polywan # handle //p'")?
        .trim()
        .to_owned())
}

/// Whether a's IPv4 path is ready (FR-DISC-1's barrier).
fn a4_ready(f: &Polywan) -> Result<bool> {
    Ok(polywan::path(&f.status()?, "a", Family::V4)["ready"] == true)
}

/// AS-82's "an uplink identified by `interface` whose device is renamed
/// away while another device is renamed to its name" with offload active
/// (FR-DISC-1, FR-OFL-2), a namespace stand-in for the vm case on the
/// suite's kernels: a veth takes wana's name. The offload objects alone
/// are re-created for it (the table's handle kept: no whole replacement,
/// no counter reset), the flowtable then lists the new wana and not the
/// renamed-away device (Linux 6.1 and 6.12 keep a flowtable on the device
/// it hooked; 6.18 and 7.x follow the name), a's path becomes ready, and
/// nothing is reported as a third party's change. Then, with every
/// application failing (`firewall.nft_path`), the real device takes the
/// name back: a's path stays not ready while the objects still hook the
/// veth (renamed away, still present), and nothing is reported as a third
/// party's change by the inspections meanwhile (every 10 s; on 6.1 the
/// listing shows the veth under its new name: the kernel's own doing);
/// once the applications pass, a is balanced again on its own device.
/// The retirements are printed.
#[test]
#[ignore = "needs root and network namespaces"]
fn as82_a_listed_name_taken_over_moves_the_offload_objects() -> Result<()> {
    let t = build();
    let f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let (wrapper, flag) = nft_wrapper(&t, &f, &["-f"], NFT_FAILS)?;
    f.write_config(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        &format!("[firewall]\nnft_path = \"{}\"\n", wrapper.display()),
    ))?;
    let f = start_prepared(&t, f)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    wait_quiet(&t, &f)?;
    let r = t.router();
    let line = line_a_ipv4(&t, "wana")?;
    let handle = table_handle(&t)?;
    let flowtable = flowtable_handle(&t)?;
    let begun = retirement_counts(&f).0;
    let third = |f: &Polywan| f.log().matches("changed by a third party").count();
    r.sh("ip link add wnew type veth peer name wnewp && ip link set wnewp up")?;
    after_an_inspection(&t, &f)?;
    take_over(&t, "wana", "wanq", "wnew", &line)?;
    t.wait_for(
        "the flowtable re-created for the new wana",
        Duration::from_secs(5),
        || {
            let listed = listed_flowtable(&t, false)?;
            Ok(flowtable_handle(&t)? != flowtable && listed.contains("wana") && !listed.contains("wanq"))
        },
    )
    .with_context(|| format!("{}\n{}", offload_objects(&t), log_tail(&f)))?;
    t.wait_for("a's path ready on the new wana", Duration::from_secs(10), || {
        a4_ready(&f)
    })
    .with_context(|| log_tail(&f))?;
    assert_eq!(table_handle(&t)?, handle, "no whole replacement\n{}", log_tail(&f));
    assert_eq!(third(&f), 0, "{}", log_tail(&f));
    wait_quiet(&t, &f)?;
    eprintln!("takeover: {} retirements begun", retirement_counts(&f).0 - begun);

    // The real device takes its name back while every application fails.
    std::fs::write(&flag, "")?;
    after_an_inspection(&t, &f)?;
    let failing_since = f.log().len();
    take_over(&t, "wana", "wnew", "wanq", &line)?;
    // The veth's path ends once the daemon sees the renames.
    t.wait_for("a's path on the veth ended", Duration::from_secs(3), || {
        Ok(!a4_ready(&f)?)
    })
    .with_context(|| log_tail(&f))?;
    let until = Instant::now() + Duration::from_secs(12);
    while Instant::now() < until {
        assert!(
            !a4_ready(&f)?,
            "a ready while the objects hook the renamed-away veth\n{}\n{}",
            offload_objects(&t),
            log_tail(&f)
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    // On a kernel that keeps a flowtable on the device it hooked, an
    // inspection meanwhile saw the veth under its new name and judged it
    // the kernel's doing; later kernels list the name.
    // Read from the listing, not the version: 6.1 and 6.12 keep the
    // device, 6.18 and 7.x follow the name (measured; the release between
    // is not established). An inspection overlapping an application (here
    // every failing retry) is repeated: under load on min the only one in
    // the first 12 s was repeated (2026-11-23), so the judgement is awaited
    // up to 30 s more, a's path still not ready meanwhile.
    let judged = "the flowtable lists the devices it hooked under their current names";
    if listed_flowtable(&t, false)?.contains("wnew") {
        let until = Instant::now() + Duration::from_secs(30);
        while !f.log()[failing_since..].contains(judged) {
            assert!(
                Instant::now() < until,
                "an inspection judged the renamed-away veth\n{}\n{}",
                offload_objects(&t),
                &f.log()[failing_since..]
            );
            assert!(
                !a4_ready(&f)?,
                "a ready while the objects hook the renamed-away veth\n{}\n{}",
                offload_objects(&t),
                log_tail(&f)
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    let failing = f.log()[failing_since..].to_owned();
    assert!(
        failing.contains("injected nft failure"),
        "the applications failed\n{failing}"
    );
    assert!(
        !failing.contains("changed by a third party"),
        "the kernel's rename attributed to a third party\n{}\n{failing}",
        offload_objects(&t)
    );
    std::fs::remove_file(&flag)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(20)).with_context(|| log_tail(&f))?;
    // The failed retirements suspended offload until a full
    // reconciliation finds the table consistent (FR-OFL-9): the flowtable
    // comes back then, on the real device.
    t.wait_for("the flowtable back", Duration::from_secs(25), || flowtable_exists(&t))
        .with_context(|| log_tail(&f))?;
    let listed = listed_flowtable(&t, false)?;
    assert!(listed.contains("wana") && !listed.contains("wnew"), "{listed}");
    Ok(())
}

/// AS-82's takeover with no offload object (`flow_offload = "off"`): the
/// table matches the new device by name alone, so with every application
/// failing a's path becomes ready on it at once, as FR-DISC-1 reads: nothing in
/// the table waits to be changed.
#[test]
#[ignore = "needs root and network namespaces"]
fn as82_a_name_taken_over_without_offload_objects() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::ipv4(&ab()))?;
    let (wrapper, flag) = nft_wrapper(&t, &f, &["-f"], NFT_FAILS)?;
    f.write_config(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "flow_offload = \"off\"",
        &format!("[firewall]\nnft_path = \"{}\"\n", wrapper.display()),
    ))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    assert!(!flowtable_exists(&t)?, "no offload object");
    let line = line_a_ipv4(&t, "wana")?;
    t.router()
        .sh("ip link add wnew type veth peer name wnewp && ip link set wnewp up")?;
    std::fs::write(&flag, "")?;
    let since = f.log().len();
    take_over(&t, "wana", "wanq", "wnew", &line)?;
    // Ready again once the daemon matched the veth: not
    // the status from before the renames. The table needs no change, so
    // no application is even attempted.
    t.wait_for(
        "a matched to the veth and its path ready",
        Duration::from_secs(10),
        || {
            let log = f.log()[since..].to_owned();
            let matched = log.find("the uplink matches a device");
            let ready = matched.and_then(|m| log[m..].find("path discovery changed uplink=1 family=ipv4 ready=Ok"));
            Ok(ready.is_some() && a4_ready(&f)?)
        },
    )
    .with_context(|| f.log())?;
    std::fs::remove_file(&flag)?;
    Ok(())
}

/// The state and reasons of a status's offload, for comparison with an
/// event's `new`.
fn offload_view(state: &serde_json::Value, reasons: &serde_json::Value) -> String {
    let reasons = if reasons.is_null() {
        &serde_json::json!([])
    } else {
        reasons
    };
    format!("{state} {reasons}")
}

/// Samples the status every 200 ms while `toggle` runs and after it, until
/// offload is `active` and has been unchanged for 2 s (the retirement
/// storm of FR-OFL-5 may keep it suspended for a quiet minute: up to 90 s
/// after the loop). Returns when the final state was reached, by the
/// samples, and that status.
fn settle_after(f: &Polywan, toggle: &mut Toggle, secs: u64) -> Result<(Instant, serde_json::Value)> {
    let deadline = toggle.started() + Duration::from_secs(secs + 90);
    let mut since = (Instant::now(), String::new());
    loop {
        let s = f.status()?;
        let view = offload_view(&s["offload"]["state"], &s["offload"]["reasons"]["entries"]);
        if view != since.1 {
            since = (Instant::now(), view);
        }
        if toggle.finished()? && s["offload"]["state"] == "active" && since.0.elapsed() >= Duration::from_secs(2) {
            return Ok((since.0, s));
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "offload did not settle on active: {:#}\n{}",
            s["offload"],
            log_tail(f)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Waits until offload's last event is 11 s old (FR-EV-4: nothing of it
/// held, so its next change is emitted at once with `changes` 1).
fn offload_quiet(f: &Polywan) -> Result<()> {
    events_until_quiet(f, 0, |e| e["type"] == "offload_changed", Duration::from_secs(30)).map(|_| ())
}

/// The ring's `offload_changed` events after `cursor`.
fn offload_events(f: &Polywan, cursor: u64) -> Result<Vec<serde_json::Value>> {
    Ok(f.events_json(cursor)?
        .into_iter()
        .filter(|e| e["type"] == "offload_changed")
        .collect())
}

/// AS-87 (FR-EV-4, offload): a foreign rule that suspends offload (an
/// NFQUEUE rule, with `"auto"`) added and removed every 100 ms for 60 s,
/// one recording hook for every type and the events ring watching: at most
/// one `offload_changed` per 10 s, identical in the log, the ring and the
/// hook, each with `old`, `new` and `changes` (the first 1); the last one
/// equals the status's final state and arrives within 10 s (1 s detection,
/// 1 s slack) of it; the status is current at once (within 1 s, before a
/// damped event, which then arrives with its count); with the default
/// email selection nothing is mailed, and with `offload_changed` selected
/// the changes are mailed in FR-MAIL-2's batches. The storm of retirements
/// that the toggling may raise (`offload_retirement_storm`) is expected.
#[test]
#[ignore = "needs root and network namespaces"]
fn as87_offload_changed_is_damped() -> Result<()> {
    let t = build();
    let stub = testbed::sendmail::Stub::new(&t, "sendmail")?;
    let hook = RecordingHook::new(&t, "hook")?;
    let to = ["admin@example.com", "noc@example.org"];
    let config = |email: &str| {
        polywan::config(
            &ab(),
            &[Family::V4],
            &HealthSpec::fast(),
            "flow_offload = \"auto\"",
            &format!(
                "{}{}",
                notify_email(&stub.path, "coalesce = \"1s\"\n", &to, email),
                hook.table(None)
            ),
        )
    };
    let f = start(&t, &config(""))?;
    wait_mailed(&t, &f, &stub, 0, &MAILED)?;
    wait_quiet(&t, &f)?;
    offload_quiet(&f)?;
    let cause = causes()
        .into_iter()
        .find(|c| c.code == Code::OffloadNfqueue)
        .context("the NFQUEUE cause")?;
    let accepted_bodies = || -> Result<String> {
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
    let mut toggle = Toggle::start(&t, cause.add, cause.remove, 60)?;
    let (reached, status) = settle_after(&f, &mut toggle, 60)?;
    toggle.wait()?;
    let state = offload_view(&status["offload"]["state"], &status["offload"]["reasons"]["entries"]);
    // The events once nothing is held any more: the last one is the final
    // state, emitted at most 12 s after the status reached it.
    let reached_wall = std::time::SystemTime::now() - reached.elapsed();
    let ring = events_until_quiet(&f, cursor, |e| e["type"] == "offload_changed", Duration::from_secs(45))
        .with_context(|| log_tail(&f))?;
    let last = ring.last().context("an event")?;
    assert_eq!(
        offload_view(&last["new"]["state"], &last["new"]["reasons"]),
        state,
        "the last event is the status's final state: {ring:#?}"
    );
    let late = event_time(last)?.duration_since(reached_wall).unwrap_or_default();
    assert!(
        late <= Duration::from_secs(12),
        "the last event {late:?} after the final state: {ring:#?}"
    );
    assert_damped(&ring, "offload")?;
    t.wait_for("the hook's runs", Duration::from_secs(15), || {
        Ok(hook
            .of("offload_changed")?
            .iter()
            .filter(|r| r.event["seq"].as_u64() > Some(cursor))
            .count()
            >= ring.len())
    })?;
    let records: Vec<Record> = hook
        .of("offload_changed")?
        .into_iter()
        .filter(|r| r.event["seq"].as_u64() > Some(cursor))
        .collect();
    let lines = damped_log_lines(&f, log_from, "offload_changed");
    assert_same_everywhere(&ring, &lines, &records, "offload")?;
    for r in &records {
        assert_eq!(
            r.env.get("POLYWAN_OBJECT").map(String::as_str),
            Some("offload:offload"),
            "{:?}",
            r.env
        );
    }
    assert!(
        accepted_bodies()?.matches("offload_changed").count() == 0,
        "the default selection mails no offload_changed"
    );

    // The status is current at once while the event is held: the rule
    // added once the object is quiet is emitted at once (`changes` 1); its
    // removal, within 10 s, is shown by the status at once and emitted 10 s
    // after the first event, with its count.
    let has_cause = |s: &serde_json::Value| {
        s["offload"]["state"] == "suspended"
            && s["offload"]["reasons"]["entries"]
                .as_array()
                .is_some_and(|r| r.iter().any(|x| x["code"] == cause.code.as_str()))
    };
    let cursor = f.latest_event()?;
    t.router().sh(cause.add)?;
    f.wait_status(&t, "suspended by NFQUEUE", Duration::from_secs(2), has_cause)?;
    f.wait_event(cursor, "offload_changed", "", 1, Duration::from_secs(2))?;
    let first = offload_events(&f, cursor)?;
    assert_eq!(
        (
            &first[0]["old"]["state"],
            &first[0]["new"]["state"],
            &first[0]["changes"]
        ),
        (
            &serde_json::json!("active"),
            &serde_json::json!("suspended"),
            &serde_json::json!(1)
        ),
        "{first:#?}"
    );
    let first_seq = first[0]["seq"].as_u64().context("seq")?;
    t.router().sh(cause.remove)?;
    f.wait_status(&t, "active again", Duration::from_secs(2), |s| {
        s["offload"]["state"] == "active" && s["offload"]["reasons"]["entries"] == serde_json::json!([])
    })?;
    let shown = std::time::SystemTime::now().duration_since(event_time(&first[0])?)?;
    assert!(
        shown < Duration::from_secs(8),
        "the status took {shown:?} after the first event"
    );
    assert!(
        offload_events(&f, first_seq)?.is_empty(),
        "the status shows the return before its damped event"
    );
    f.wait_event(first_seq, "offload_changed", "", 1, Duration::from_secs(12))?;
    let held = offload_events(&f, first_seq)?;
    assert_eq!(
        (&held[0]["old"]["state"], &held[0]["new"]["state"], &held[0]["changes"]),
        (
            &serde_json::json!("suspended"),
            &serde_json::json!("active"),
            &serde_json::json!(1)
        ),
        "{held:#?}"
    );
    assert_damped(&[first[0].clone(), held[0].clone()], "the held return")?;

    // The default selection mailed nothing of it; with the type selected
    // the changes are mailed.
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        accepted_bodies()?.matches("offload_changed").count() == 0,
        "the default selection mails no offload_changed"
    );
    let mut events = String::from("events = [\"offload_changed\", \"detection_changed\"");
    for kind in MAILED {
        events += &format!(", \"{kind}\"");
    }
    events += "]\n";
    f.reload_with(&config(&events))?;
    let cursor = f.latest_event()?;
    let mut toggle = Toggle::start(&t, cause.add, cause.remove, 15)?;
    settle_after(&f, &mut toggle, 15)?;
    toggle.wait()?;
    events_until_quiet(&f, cursor, |e| e["type"] == "offload_changed", Duration::from_secs(45))?;
    let mailed = offload_events(&f, cursor)?;
    assert!(mailed.len() >= 2, "{mailed:#?}");
    wait_mailed(&t, &f, &stub, cursor, &["offload_changed"])?;
    assert_mailed_once(&f, &stub, cursor, &["offload_changed"])?;
    Ok(())
}
