//! Flow offload (package 11, SPEC.md §4.8.1), with the daemon under test
//! (`POLYWAN_DAEMON_BIN`) in the router namespace. The offload objects are
//! installed only with the internal gate `POLYWAN_TEST_OFFLOAD=1` until
//! PolyWAN's own-failure path and the scanner exist (design note 11,
//! night block 3b).

mod common;

use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use testbed::plan::{self, Family, Node, Uplink};
use testbed::polywan::{self, HealthSpec, Polywan};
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

/// Waits until the entry from the LAN client to `dst` is accelerated
/// (`offloaded`) or not.
fn wait_offloaded(t: &Topology, dst: IpAddr, offloaded: bool, timeout: Duration) -> Result<Entry> {
    wait_offloaded_from(t, lan_client(Family::of(dst)), dst, offloaded, timeout)
}

/// [`wait_offloaded`] for the entry from `src`.
fn wait_offloaded_from(t: &Topology, src: IpAddr, dst: IpAddr, offloaded: bool, timeout: Duration) -> Result<Entry> {
    let mut last = None;
    t.wait_for(
        &format!("the connection from {src} to {dst} offloaded = {offloaded}"),
        timeout,
        || {
            last = tcp_entry(t, src, dst)?;
            Ok(last.as_ref().is_some_and(|e| e.offloaded() == offloaded))
        },
    )
    .with_context(|| format!("the last entry seen: {last:?}"))?;
    last.context("checked")
}

/// The handle of PolyWAN's flowtable: a retirement destroys it (every
/// accelerated connection with it, S11a) and creates a new one.
fn flowtable_handle(t: &Topology) -> Result<u64> {
    let listed = t.router().sh("nft -a list flowtable inet polywan ofl_ft")?;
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
    f.set_env("POLYWAN_TEST_OFFLOAD", "1");
    f.set_env("POLYWAN_LOG", "debug");
    f.start(t)?;
    f.wait_installed(t)?;
    f.wait_settled(t)?;
    // The objects come once the neighbour cache is seeded (Codex
    // PK11A-R19): their first installation is the start's retirement.
    f.wait_log(
        t,
        "offload retirement completed: cause startup",
        1,
        Duration::from_secs(5),
    )?;
    Ok(f)
}

/// Waits until no retirement is in flight and none began for a second:
/// neighbours that a loaded start learns late retire on their own.
fn wait_quiet(t: &Topology, f: &Polywan) -> Result<()> {
    let counts = || {
        let log = f.log();
        let ended =
            log.matches("offload retirement completed").count() + log.matches("offload retirement failed:").count();
        (log.matches("offload retirement begins").count(), ended)
    };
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
    .map(|_| ())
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
        Ok(status_row(&s, "uplinks", "name", "c")["offload"]["eligible"] == true)
    })
    .with_context(|| format!("{:#}", s["uplinks"]))?;
    Ok(s)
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
    let listed = t.router().sh("nft list flowtable inet polywan ofl_ft")?;
    assert!(listed.contains("lan") && listed.contains("hook ingress"), "{listed}");
    let dsts = [plan::server(Family::V4, 1), plan::server(Family::V6, 1)];
    let _flows: Vec<_> = dsts
        .iter()
        .map(|d| t.start_flow(Node::Client, *d, Duration::from_millis(100)))
        .collect::<Result<_>>()?;
    for d in dsts {
        wait_offloaded(&t, d, true, Duration::from_secs(5))?;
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
                for d in dsts {
                    wait_offloaded(&t, d, true, Duration::from_secs(5))
                        .with_context(|| format!("after {command}\n{}\n{}", offload_objects(&t), log_tail(&f)))?;
                }
            }
        }
    }
    // Promiscuity is no trigger (S8b Q5): accelerated before the toggle
    // (after the last undo's retirement), still accelerated after it.
    for d in dsts {
        wait_offloaded(&t, d, true, Duration::from_secs(5)).with_context(|| {
            format!(
                "before the promiscuity toggle; ruleset counters:\n{}\n{}",
                t.router()
                    .sh("nft list counters table inet polywan")
                    .unwrap_or_default(),
                log_tail(&f)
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
    for d in dsts {
        wait_offloaded(&t, d, true, Duration::from_secs(5)).context("after the promiscuity toggle")?;
    }
    Ok(())
}

/// AS-73 (part): a neighbour's new link-layer address on a listed device
/// retires (`neighbour`), and so does its return; a state change with the
/// same address does not (FR-OFL-5, design note 11 D6); a neighbour the
/// cache does not know retires (O2). A VXLAN device's forwarding entries,
/// which carry a remote address, a port and a VNI, are decoded: the strict
/// subscription goes on (security review 11a 3b2, I-b).
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_a_neighbours_new_address_retires() -> Result<()> {
    let t = build();
    let f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let dst = plan::server(Family::V4, 2);
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    wait_offloaded(&t, dst, true, Duration::from_secs(5))?;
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
    wait_offloaded(&t, dst, true, Duration::from_secs(10))?;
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
    let completed = "offload retirement completed: cause neighbour";
    let mac = "02:00:00:00:00:51";
    // The entry named by the daemon's log when it retires; other
    // neighbours may retire meanwhile.
    let named = || f.log().matches("mac: [2, 0, 0, 0, 0, 81]").count();
    let learn = |port: &str| {
        t.router()
            .sh(&format!("bridge fdb replace {mac} dev {port} master dynamic"))
    };
    let aged = || {
        t.wait_for("the entry's ageing", Duration::from_secs(15), || {
            Ok(!fdb_holds(&t, mac)?)
        })
    };
    let before = f.log().matches(completed).count();
    // Without VLAN filtering the bridge adds an entry for VLAN 0 and one
    // for the port's VLAN 1: one batch or two.
    learn("lan-client")?;
    f.wait_log(&t, completed, before + 1, Duration::from_secs(2))
        .context("an unknown entry")?;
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

/// AS-73 (part, FR-OFL-5, owner 2026-10-30): more forwarding entries on a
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
fn lane_steps(faults: &Faults, from: usize) -> Vec<String> {
    faults
        .steps()
        .into_iter()
        .skip(from)
        .filter(|s| s == ELEMENTS || s == RETIRE)
        .collect()
}

const ELEMENTS: &str = "apply the nftables elements";
const RETIRE: &str = "retire the offload objects";

/// AS-73 (part, FR-OFL-5, night decision 25): a batch whose 20 ms elapse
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
/// while the table's replacement waits for its backoff (security review
/// 11a 3b1, M2); it resumes at the next full reconciliation that finds the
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
    let f = start_prepared(&t, f)?;
    let dst = plan::server(Family::V4, 1);
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    wait_offloaded(&t, dst, true, Duration::from_secs(5))?;
    faults.arm_matching("retire the offload objects")?;
    t.router().sh("ip route add 192.0.2.0/24 dev lo table 4242")?;
    f.wait_log(&t, "offload retirement failed again", 1, Duration::from_secs(2))?;
    f.wait_log(&t, "offload objects removed", 1, Duration::from_secs(2))?;
    let steps = faults.steps();
    assert_eq!(
        steps
            .iter()
            .filter(|s| *s == "retire the offload objects failed")
            .count(),
        2,
        "retried once: {steps:?}"
    );
    assert!(steps.iter().any(|s| s == "remove the offload objects"), "{steps:?}");
    assert!(!flowtable_exists(&t)?, "removed by name");
    wait_offloaded(&t, dst, false, Duration::from_secs(2))?;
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
    assert_eq!(s["offload"]["reasons"][0]["code"], "offload_retirement_failed");
    assert!(
        common::finding(&s, Code::OffloadRetirementFailed).is_some(),
        "{}",
        s["findings"]
    );
    assert_eq!(s["downlinks"][0]["offload"]["eligible"], true, "{}", s["downlinks"]);
    assert_eq!(s["uplinks"][0]["offload"]["eligible"], true, "{}", s["uplinks"]);
    faults.disarm()?;
    // A full reconciliation (every 10 s) that finds the table consistent
    // ends it, and the objects come back.
    f.wait_log(&t, "offload_retirement_failed ends", 1, Duration::from_secs(25))?;
    f.wait_log(&t, "offload_changed: offload active", 2, Duration::from_secs(2))?;
    t.wait_for("the flowtable again", Duration::from_secs(2), || flowtable_exists(&t))?;
    wait_offloaded(&t, dst, true, Duration::from_secs(10))?;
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
    let mut f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let dst = plan::server(Family::V4, 1);
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    wait_offloaded(&t, dst, true, Duration::from_secs(5))?;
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
    assert!(flowtable_exists(&t)?, "a live daemon's objects stay");
    f.kill()?;
    assert!(flowtable_exists(&t)?, "SIGKILL leaves them");
    // A trusted script of an earlier form, without the flowtable's
    // deletion: this release's statements follow (Codex PK11A-R39).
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
    wait_offloaded(&t, dst, false, Duration::from_secs(2))?;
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
    wait_offloaded(&t, dst, true, Duration::from_secs(10))?;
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

/// AS-74 (part, IMPL-7, owner 2026-10-30): when the start cannot remove the
/// offload objects a killed run left, a pass only withdraws routes until
/// the daemon has removed them by name, which it does at once; the start's
/// installation completes after that.
#[test]
#[ignore = "needs root and network namespaces"]
fn as74_a_start_that_cannot_remove_leftovers_waits_for_their_removal() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let faults = Faults::new(&mut f);
    let mut f = start_prepared(&t, f)?;
    f.kill()?;
    assert!(flowtable_exists(&t)?, "SIGKILL leaves them");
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

/// AS-74 (part, night decision 22): on a kernel before 6.14 (min), a UDP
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
    f.set_env("POLYWAN_TEST_OFFLOAD", "1");
    let stream = |s: u32| {
        t.router()
            .sh(&format!("sysctl -qw net.netfilter.nf_conntrack_udp_timeout_stream={s}"))
    };
    stream(80)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    if !before {
        f.wait_log(&t, "offload_changed: offload active", 1, Duration::from_secs(5))?;
        assert_eq!(f.status()?["offload"]["reasons"], serde_json::json!([]));
        stream(120)?;
        return Ok(());
    }
    f.wait_log(
        &t,
        "offload_changed: offload suspended: offload_udp_timeout",
        1,
        Duration::from_secs(5),
    )?;
    assert!(!flowtable_exists(&t)?);
    let s = f.status()?;
    let finding = common::finding(&s, Code::OffloadUdpTimeout).with_context(|| format!("{}", s["findings"]))?;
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

/// AS-73 (part, FR-OFL-10, design note 11 D14): the periodic retirement
/// comes its interval after the last successful one (6 hours, shortened
/// by the test hook), and again after itself.
#[test]
#[ignore = "needs root and network namespaces"]
fn as73_the_periodic_retirement_follows_the_last_success() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    f.set_env("POLYWAN_TEST_OFFLOAD_PERIODIC_MS", "2000");
    let f = start_prepared(&t, f)?;
    let periodic = "offload retirement completed: cause periodic";
    // Another retirement (a neighbour new to the cache) postpones the next.
    f.wait_log(&t, periodic, 2, Duration::from_secs(12))?;
    let log = f.log();
    // The time of day of a log line (`2026-10-31T10:03:11.800527Z …`).
    let at = |l: &str| -> Option<f64> {
        let time = l.split_whitespace().next()?.split('T').nth(1)?.trim_end_matches('Z');
        let mut parts = time.split(':').map(str::parse::<f64>);
        Some(parts.next()?.ok()? * 3600.0 + parts.next()?.ok()? * 60.0 + parts.next()?.ok()?)
    };
    let completions: Vec<(f64, bool)> = log
        .lines()
        .filter(|l| l.contains("offload retirement completed"))
        .map(|l| Ok((at(l).with_context(|| format!("no time in {l}"))?, l.contains(periodic))))
        .collect::<Result<_>>()?;
    // Each periodic retirement 2 s after the previous success of any cause
    // (a run across midnight would wrap).
    for w in completions.windows(2).filter(|w| w[1].1) {
        let gap = (w[1].0 - w[0].0).rem_euclid(86_400.0);
        assert!(gap >= 1.9, "{gap} s\n{log}");
    }
    Ok(())
}

/// AS-72 (part): with a full evidence set new connections stay on the
/// slow path and nothing is dropped; the status shows the set's occupancy
/// and failed updates, the flowtable's connections, and after sustained
/// refusals `offload_evidence_pressure`, a warning that suspends nothing
/// (FR-OFL-4, FR-API-6, design note 11 D12). The sets hold one element
/// (`POLYWAN_TEST_EVIDENCE_SIZE`): a set filled by another program would be
/// lost at the retirement its change causes.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_a_full_evidence_set_keeps_new_connections_on_the_slow_path() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    f.set_env("POLYWAN_TEST_EVIDENCE_SIZE", "1");
    let f = start_prepared(&t, f)?;
    // A first connection settles the neighbours (a new one retires, which
    // re-creates the sets), fills the sets and is accelerated; its elements
    // last 30 s after its last packet on the slow path.
    let server = plan::server(Family::V4, 1);
    let _first = t.start_flow(Node::Client, server, Duration::from_millis(100))?;
    wait_offloaded(&t, server, true, Duration::from_secs(5))?;
    // Settled before the others start: a retirement after them can leave
    // each set of one element to another connection, and none admitted.
    wait_quiet(&t, &f)?;
    let first = wait_offloaded(&t, server, true, Duration::from_secs(5))?;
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
    std::thread::sleep(Duration::from_secs(2));
    // A retirement meanwhile (a neighbour new to the cache) empties the
    // sets of one element, which another connection's evidence may take:
    // at most one connection is accelerated. A retirement clears the flag
    // of the connections it returns before its transaction returns
    // (measured on 6.1 and 7.1).
    let entries: Vec<Entry> = conntrack(&t)?
        .into_iter()
        .filter(|e| e.original.protocol == IPPROTO_TCP && e.original.dst == server)
        .collect();
    assert!(
        entries.iter().filter(|e| e.offloaded()).count() <= 1,
        "accelerated without evidence: {entries:?}\n{}\n{}",
        offload_objects(&t),
        log_tail(&f)
    );
    assert_eq!(entries.len(), 4, "{entries:?}");
    assert!(entries.iter().any(|e| port(e) == first_port), "{entries:?}");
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
            let reasons = s["offload"]["reasons"].as_array().cloned().unwrap_or_default();
            row(s).is_some_and(|r| {
                r["elements"].as_u64() == Some(1)
                    && r["capacity"].as_u64() == Some(1)
                    && r["failed_updates"].as_u64().is_some_and(|n| n > 0)
            }) && s["offload"]["evidence"]["failed_updates"]
                .as_u64()
                .is_some_and(|n| n > 0)
                && reasons.iter().any(|r| r["code"] == "offload_evidence_pressure")
        },
    )
    .with_context(|| format!("the last status: {:#}", last["offload"]))?;
    // A warning: offload stays active.
    assert_eq!(last["offload"]["state"], "active", "{:#}", last["offload"]);
    assert!(
        common::finding(&last, Code::OffloadEvidencePressure).is_some_and(|x| x["severity"] == "warning"),
        "{:#}",
        last["findings"]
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
        let entries: Vec<Entry> = conntrack(&t)?
            .into_iter()
            .filter(|e| e.original.protocol == IPPROTO_TCP && e.original.dst == server)
            .collect();
        assert_eq!(entries.len(), 4, "{entries:?}");
        let accelerated = entries.iter().filter(|e| e.offloaded()).count();
        assert!(
            accelerated <= 1,
            "round {round}: {accelerated} accelerated: {entries:?}\n{}\n{}",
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
/// accelerated connections (design note 11b); prerouting rather than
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
    t.router().nft(&text)
}

fn flow_counts(t: &Topology, n: usize) -> Result<Vec<u64>> {
    named_counts(t, 'c', n)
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
    let listed: serde_json::Value = serde_json::from_str(&t.router().sh("nft -j list counters table inet m7count")?)?;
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

/// How a flow's connection was seen over 300 ms: by its entry's OFFLOAD
/// flag (at both readings, at neither, or changing) and by its counter.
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
}

/// Each flow's [`Seen`] and its entry at the second reading.
fn observe(t: &Topology, dsts: &[IpAddr]) -> Result<Vec<(Seen, Entry)>> {
    let entries = || -> Result<Vec<Entry>> {
        dsts.iter()
            .map(|d| tcp_entry(t, lan_client(Family::of(*d)), *d)?.with_context(|| format!("the entry to {d}")))
            .collect()
    };
    let (e1, c1) = (entries()?, flow_counts(t, dsts.len())?);
    std::thread::sleep(Duration::from_millis(300));
    let (e2, c2) = (entries()?, flow_counts(t, dsts.len())?);
    Ok(e1
        .into_iter()
        .zip(e2)
        .zip(c1.into_iter().zip(c2))
        .map(|((a, b), (x, y))| {
            let seen = match (a.offloaded(), b.offloaded(), x == y) {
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
/// and returns that observation; fails when the state never came, since
/// the cases would then prove nothing about it. Measured with 32 flows,
/// idle: within 5–31 rounds on min (6.1), 1–53 on cur (7.1); under the
/// gate's load faster; after nftables changes alone it never came (the
/// defect needs a route change, 2026-11-01).
fn reach_flagless(t: &Topology, f: &Polywan, dsts: &[IpAddr]) -> Result<Vec<(Seen, Entry)>> {
    let completed = || f.log().matches("offload retirement completed").count();
    let mut seen = observe(t, dsts)?;
    for round in 0..200 {
        let flagless = seen.iter().filter(|(s, _)| *s == Seen::Flagless).count();
        if flagless > 0 {
            eprintln!("flagless after {round} rounds: {flagless} of {}", dsts.len());
            return Ok(seen);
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

/// The kill switch's question (owner, 11b): connections accelerated while
/// their entries lack the OFFLOAD flag are caught by the kill switch's
/// enablement like the others. Flows run direct (the overlay absent, the
/// kill switch off) and are accelerated; retirements under load leave some
/// accelerated without their flag; a reload enables the kill switch, whose
/// table replacement retires: every flow takes the slow path again (its
/// prerouting counter moves) and nothing of them leaves through an uplink
/// after the retirement (FR-KS-1, FR-KS-4: direct connections without an
/// authorisation are reset).
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_the_kill_switch_catches_connections_accelerated_without_their_flag() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    // Both families managed: enabling the kill switch with IPv6 on the
    // lines and unmanaged is refused (FR-KS-6).
    let f = start(&t, &overlay_config(&Family::ALL, &["wg0"], "", ""))?;
    let dsts: Vec<IpAddr> = (1..=FLAGLESS_FLOWS).map(|n| plan::server(fam, n)).collect();
    flow_counters(&t, &dsts)?;
    let _flows = t.start_flows(Node::Client, dsts.clone(), Duration::from_millis(50))?;
    let seen = reach_flagless(&t, &f, &dsts)?;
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
    // The table's replacement is the retirement: no event line before it.
    let completed = || f.log().matches("offload retirement completed: cause config").count();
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
/// the retirement.
#[test]
#[ignore = "needs root and network namespaces"]
fn as72_a_path_withdrawal_catches_connections_accelerated_without_their_flag() -> Result<()> {
    let fam = Family::V4;
    let t = build();
    let f = start(&t, &polywan::config(&ab(), &[fam], &HealthSpec::fast(), "", ""))?;
    let dsts: Vec<IpAddr> = (1..=FLAGLESS_FLOWS).map(|n| plan::server(fam, n)).collect();
    flow_counters(&t, &dsts)?;
    let _flows = t.start_flows(Node::Client, dsts.clone(), Duration::from_millis(50))?;
    let seen = reach_flagless(&t, &f, &dsts)?;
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

/// AS-72 (part, ns; FR-OFL-3, owner O6): PPP devices identified by their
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
    t.wait_for("the PPP link over a pseudo-terminal", Duration::from_secs(10), || {
        Ok(t.router()
            .sh(&format!("ip link show {serial} && ip link show {unknown}"))
            .is_ok())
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
    let s = wait_ppp_eligible(&t, &f)?;
    t.wait_for("the flowtable with the line's stack", Duration::from_secs(5), || {
        let listed = t.router().sh("nft list flowtable inet polywan ofl_ft")?;
        Ok(listed.contains("ppp0") && listed.contains("wanc"))
    })?;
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
        s["findings"]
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
    f.set_env("POLYWAN_TEST_OFFLOAD", "1");
    f.start(&t)?;
    f.wait_installed(&t)?;
    let export = f.cli_config(&["export-nft"])?;
    anyhow::ensure!(export.status.success(), "{}", polywan::output_text(&export));
    let ruleset = String::from_utf8_lossy(&export.stdout).into_owned();
    assert!(!ruleset.contains("ofl_") && !ruleset.contains("flowtable"), "{ruleset}");
    t.router().nft(&ruleset)?;
    f.wait_status(&t, "the loaded table matches", Duration::from_secs(15), |s| {
        !s["reasons"].as_array().is_some_and(|r| {
            r.iter()
                .any(|x| x == "external_ruleset_missing" || x == "external_ruleset_mismatch")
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
    f.set_env("POLYWAN_TEST_OFFLOAD", "1");
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let s = f.status()?;
    assert_inactive(
        &s,
        "host_mode",
        "flow offload is off: without downlinks nothing is forwarded",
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
    let f = start_prepared(&t, f)?;
    let dst = plan::server(Family::V4, 1);
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    wait_offloaded(&t, dst, true, Duration::from_secs(5))?;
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
    f.wait_log(&t, active, a0 + 1, Duration::from_secs(20))
        .with_context(tail)?;
    t.wait_for("the flowtable again", Duration::from_secs(5), || flowtable_exists(&t))?;
    wait_offloaded(&t, dst, true, Duration::from_secs(10))?;
    t.router().sh("ip route flush table 4242")?;
    Ok(())
}

/// FR-UDP-4 (design note 11, block 3c item 5): a reset that deleted an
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
    let routing = "offload retirement completed: cause routing";
    let before = f.log().matches(routing).count();
    let socket = f.control_socket().display().to_string();
    let out = f.cli(&["reset-udp-flows", "--json", "--socket", &socket])?;
    anyhow::ensure!(out.status.success(), "{}", polywan::output_text(&out));
    let done: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert!(done["counts"]["deleted"].as_u64() >= Some(1), "{}", done["counts"]);
    f.wait_log(&t, routing, before + 1, Duration::from_secs(2))?;
    Ok(())
}

/// AS-74 (part, FR-OFL-9; owner 2026-10-31): a failed replacement of the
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
    let f = start_prepared(&t, f)?;
    let dst = plan::server(Family::V4, 1);
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    wait_offloaded(&t, dst, true, Duration::from_secs(5))?;
    let table = || t.router().sh("nft list table inet polywan");
    let with_objects = "apply the nftables table with the offload objects";
    let (failed_with, failed_without) = (format!("{with_objects} failed"), "apply the nftables table failed");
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
    wait_offloaded(&t, dst, false, Duration::from_secs(2))?;
    let s = f.status()?;
    let finding = common::finding(&s, Code::OffloadInstallFailed).with_context(|| format!("{}", s["findings"]))?;
    assert_eq!(
        finding["summary"], "flow offload is suspended: the kernel refused PolyWAN's offload objects",
        "{finding}"
    );
    faults.disarm()?;
    f.wait_log(&t, "offload_install_failed ends", 1, Duration::from_secs(25))?;
    t.wait_for("the flowtable again", Duration::from_secs(5), || flowtable_exists(&t))?;
    wait_offloaded(&t, dst, true, Duration::from_secs(10))?;

    // Every replacement refused: the table's failure, no suspension.
    let suspensions = f.log().matches(suspended).count();
    let failures = f.log().matches("apply_failed").count();
    faults.arm_matching("apply the nftables table")?;
    t.router().sh("nft add chain inet polywan m7foreign")?;
    t.wait_for("the table's failure reported", Duration::from_secs(5), || {
        Ok(f.log().matches("apply_failed").count() > failures)
    })?;
    // Arming starts a new list of steps. The backoff's retries go without
    // the objects while the table fails: one transaction each (Fable
    // PK11A-F41).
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
    let f = start(&t, &polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", ""))?;
    let dst = plan::server(Family::V6, 1);
    let _flow = t.start_flow(Node::Client, dst, Duration::from_millis(100))?;
    wait_offloaded(&t, dst, true, Duration::from_secs(5))?;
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
/// `cleanup` failing at its first step, the table's removal, leaves the
/// table and its objects in place, and a second `cleanup` removes both.
/// (The stop with `"keep"` and the start's removal of leftovers: AS-74's
/// cases above.)
#[test]
#[ignore = "needs root and network namespaces"]
fn as78_offload_objects_through_a_crash_and_a_failed_cleanup() -> Result<()> {
    let t = build();
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let faults = Faults::new(&mut f);
    f.set_env("POLYWAN_TEST_OFFLOAD", "1");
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
    let mut f = start_prepared(&t, f)?;
    assert!(flowtable_exists(&t)?);
    f.kill()?;
    assert!(flowtable_exists(&t)?, "SIGKILL leaves them");
    faults.arm(0)?;
    let out = f.cli_config(&["cleanup"])?;
    assert!(!out.status.success(), "{}", polywan::output_text(&out));
    assert_eq!(faults.steps(), ["remove the nftables table failed"]);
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
/// device of their stacks and the status shows them eligible.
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
    let pin = format!(
        "[[policy]]\nname = \"to-c\"\nfamily = \"ipv4\"\ndestination = \"{over_c}/32\"\nuplink = \"c\"\nfallback = \"balance\"\n"
    );
    let extra = format!("[[downlink]]\ninterface = \"lan-ctr\"\n[[downlink]]\ninterface = \"ctr.72\"\n{pin}");
    let f = start(
        &t,
        &polywan::config(&abc(), &[Family::V4], &HealthSpec::fast(), "", &extra),
    )?;
    let s = wait_ppp_eligible(&t, &f)?;
    for ifc in ["lan", "lan-ctr", "ctr.72"] {
        let row = status_row(&s, "downlinks", "interface", ifc);
        assert_eq!(row["offload"]["eligible"], true, "{ifc}: {row:#}");
    }
    t.wait_for("the flowtable with every stack", Duration::from_secs(5), || {
        let listed = t.router().sh("nft list flowtable inet polywan ofl_ft")?;
        Ok(
            ["lan", "lan-client", "lan-ctr", "ctr.72", "ppp0", "wanc", "wana", "wanb"]
                .iter()
                .all(|d| {
                    listed.contains(&format!("\"{d}\""))
                        || listed.contains(&format!(" {d},"))
                        || listed.contains(&format!(" {d} "))
                }),
        )
    })
    .with_context(|| {
        t.router()
            .sh("nft list flowtable inet polywan ofl_ft")
            .unwrap_or_default()
    })?;
    let _server = serve_in(&t, Node::Client)?;
    let container: IpAddr = "10.72.20.2".parse()?;
    let vlan_client: IpAddr = "10.72.72.2".parse()?;
    let client = lan_client(Family::V4);
    let _flows = [
        t.start_flow(Node::Client, plan::server(Family::V4, 1), Duration::from_millis(100))?,
        t.start_flow(Node::Client, over_c, Duration::from_millis(100))?,
        t.start_flow(Node::Container, over_vlan, Duration::from_millis(100))?,
        t.start_flow(Node::Container, client, Duration::from_millis(100))?,
    ];
    for (what, src, dst) in [
        ("through the bridge's port", client, plan::server(Family::V4, 1)),
        ("over PPPoE", client, over_c),
        ("over the VLAN", vlan_client, over_vlan),
        ("between two downlinks", container, client),
    ] {
        wait_offloaded_from(&t, src, dst, true, Duration::from_secs(5)).context(what)?;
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
        ("lan.9", "disabled", "offload = false"),
    ] {
        let row = status_row(&s, "downlinks", "interface", ifc);
        assert_eq!(row["offload"]["eligible"], false, "{ifc}: {row:#}");
        assert_eq!(row["offload"]["reason"], reason, "{ifc}: {row:#}");
        assert!(
            row["offload"]["summary"].as_str().is_some_and(|x| x.contains(says)),
            "{ifc}: {row:#}"
        );
    }
    let listed = t.router().sh("nft list flowtable inet polywan ofl_ft")?;
    for ifc in ["bond72", "br72", "gre72", "tun72", "wg72", "lan.9"] {
        assert!(!listed.contains(ifc), "{ifc} listed: {listed}");
    }
    assert!(listed.contains("lan"), "{listed}");
    Ok(())
}

/// Samples `entry` every 250 ms for `period` and fails as soon as the
/// connection it returns is accelerated (or gone).
fn never_offloaded(what: &str, period: Duration, mut entry: impl FnMut() -> Result<Option<Entry>>) -> Result<Entry> {
    let end = std::time::Instant::now() + period;
    loop {
        let e = entry()?.with_context(|| format!("{what}: no entry"))?;
        anyhow::ensure!(!e.offloaded(), "{what} accelerated: {e:?}");
        if std::time::Instant::now() >= end {
            return Ok(e);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The router's TCP entry to `dst`, from any source.
fn tcp_entry_to(t: &Topology, dst: IpAddr) -> Result<Option<Entry>> {
    Ok(conntrack(t)?
        .into_iter()
        .find(|e| e.original.protocol == IPPROTO_TCP && e.original.dst == dst))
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
    let _f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let [_plain, local_flow, helped_flow] = [
        t.start_flow(Node::Client, plain, Duration::from_millis(100))?,
        t.start_flow(Node::Router, local, Duration::from_millis(100))?,
        t.start_flow(Node::Client, helped, Duration::from_millis(100))?,
    ];
    wait_offloaded(&t, plain, true, Duration::from_secs(5))?;
    let client = lan_client(Family::V4);
    let period = Duration::from_secs(3);
    never_offloaded("the router's own connection", period, || tcp_entry_to(&t, local))?;
    let e = never_offloaded("the connection with a helper", period, || tcp_entry(&t, client, helped))?;
    assert!(e.helper.is_some(), "no helper: {e:?}");
    wait_offloaded(&t, plain, true, Duration::from_secs(1))?;
    // Both kept exchanging in both directions meanwhile (Codex PK11A-R49).
    for (what, flow) in [("the router's own", local_flow), ("the helped", helped_flow)] {
        let report = flow.stop()?;
        assert!(report.continuous(Duration::from_secs(1)), "{what} flow: {report:?}");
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
    // A TCP flow settles the neighbours (one new to the cache retires).
    let server = plan::server(Family::V4, 1);
    let _tcp = t.start_flow(Node::Client, server, Duration::from_millis(100))?;
    wait_offloaded(&t, server, true, Duration::from_secs(5))?;
    let (client, port) = (lan_client(Family::V4), plan::UDP_SINK_PORT);
    let entry = || Ok(udp_entry(&conntrack(&t)?, client, port).cloned());
    let interval = Duration::from_millis(100);
    // The client's first datagram, the provider's replies, the client's
    // second datagram: reply-only from there on.
    let reply_only = || -> Result<testbed::traffic::UdpFlows> {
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
        t.udp_send(Node::Client, gw, port, 1, interval)?;
        Ok(replies)
    };
    let delete = || -> Result<()> {
        std::thread::sleep(Duration::from_millis(300));
        t.router()
            .run("conntrack", ["-D", "-p", "udp", "--orig-port-src", &port.to_string()])?;
        anyhow::ensure!(entry()?.is_none(), "the entry is still there");
        Ok(())
    };
    let period = Duration::from_secs(3);

    let replies = reply_only()?;
    let e = never_offloaded("reply-only UDP", period, entry)?;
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
            None => reply_only()?,
        };
        let sends = t.udp_flows(Node::Client, None, gw, port..port + 1, 600, interval)?;
        t.wait_for("UDP in both directions accelerated", Duration::from_secs(5), || {
            Ok(entry()?.is_some_and(|e| e.offloaded()))
        })?;
        drop((sends, replies_now));
        delete()?;
        let before = retirements();
        let again = reply_only()?;
        let inherited = t.wait_for("the reused tuple accelerated", Duration::from_secs(3), || {
            Ok(entry()?.is_some_and(|e| e.offloaded()))
        });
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
                return Err(e.context(format!(
                    "retirements meanwhile: {retired}; the entry: {last:?}\n{}",
                    log_tail(&f)
                )));
            }
        }
    }

    // After a retirement, nothing to inherit.
    let ruleset = "offload retirement completed: cause ruleset";
    let before = f.log().matches(ruleset).count();
    t.router().sh("nft add table inet m7retire")?;
    f.wait_log(&t, ruleset, before + 1, Duration::from_secs(2))?;
    let _replies = reply_only()?;
    never_offloaded("the reused tuple after a retirement", period, entry)?;
    Ok(())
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
    let f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let (dropped, other) = (plan::server(Family::V4, 1), plan::server(Family::V4, 2));
    let _flows = t.start_flows(Node::Client, [dropped, other], Duration::from_millis(100))?;
    for d in [dropped, other] {
        wait_offloaded(&t, d, true, Duration::from_secs(5))?;
    }
    let ruleset = "offload retirement completed: cause ruleset";
    let before = f.log().matches(ruleset).count();
    t.router().nft(&format!(
        "table inet m7drop {{\n  counter c {{}}\n  chain drop_replies {{\n    type filter hook forward priority 0; policy accept;\n    ip saddr {dropped} tcp sport {} counter name c drop\n  }}\n}}\n",
        plan::TCP_PORT
    ))?;
    f.wait_log(&t, ruleset, before + 1, Duration::from_secs(2))?;
    wait_offloaded(&t, other, true, Duration::from_secs(5))?;
    let client = lan_client(Family::V4);
    never_offloaded("the dropped connection", Duration::from_secs(3), || {
        tcp_entry(&t, client, dropped)
    })?;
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
    let f = start(
        &t,
        &overlay_config(&[fam], &["wg0"], "overlay_kill_switch = true", &pin),
    )?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    let mut flows = t.start_flows(Node::Client, [tunnelled, pinned], Duration::from_millis(100))?;
    wait_offloaded(&t, pinned, true, Duration::from_secs(5))?;
    let client = lan_client(fam);
    never_offloaded("the flow through the tunnel", Duration::from_secs(2), || {
        tcp_entry(&t, client, tunnelled)
    })?;
    // It kept exchanging through the tunnel meanwhile (Codex PK11A-R49).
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
    let _f = start(&t, &polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    let link: serde_json::Value = serde_json::from_str(&t.client().sh("ip -j link show lan")?)?;
    let mac = link[0]["address"].as_str().context("the client's address")?.to_owned();
    let (client, server) = (lan_client(Family::V4), plan::server(Family::V4, 1));
    let flow = t.start_flow(Node::Client, server, Duration::from_millis(100))?;
    wait_offloaded(&t, server, true, Duration::from_secs(5))?;
    t.container().sh(&format!(
        "ip neigh replace {client} lladdr {mac} dev eth0 nud permanent"
    ))?;
    // Accelerated frames skip the bridge's learning; the client's own
    // neighbour traffic can teach it again meanwhile.
    t.wait_for("the client's entry aged out", Duration::from_secs(30), || {
        Ok(!fdb_holds(&t, &mac)?)
    })?;
    wait_offloaded(&t, server, true, Duration::from_secs(1))?;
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
            wait_offloaded(&t, dst, true, Duration::from_secs(10))?;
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
