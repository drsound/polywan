//! Package 10 acceptance scenarios (SPEC.md §14.3): conntrack labels and
//! UDP recovery, with the daemon under test (`POLYWAN_DAEMON_BIN`) in the
//! router namespace. Session 10a: the labels' lifecycle and `forget
//! uplink`'s clear (AS-76), `reset-udp-flows` (AS-77, and AS-75's reset
//! after a removal and a restart); 10b: UDP recovery (AS-75). The router's entries are read with
//! PolyWAN's own ctnetlink dump ([`common::conntrack`]).
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use testbed::Topology;
use testbed::plan::{self, Family, Node, Uplink};
use testbed::polywan::{self, HealthSpec, Polywan, UplinkSpec};
use testbed::traffic::UdpFlows;

#[macro_use]
mod common;
use ::polywan::doc::Code;
use ::polywan::netlink::conntrack::{BIT_F, BIT_R, BIT_W, Entry};
use common::*;

/// A datagram every 500 ms keeps each entry well within UDP's 30 s
/// timeout for unreplied flows.
const EVERY: Duration = Duration::from_millis(500);
/// Rounds of the background flows: longer than any scenario.
const ROUNDS: u32 = 2000;

/// A one-way UDP flow from `node` to the sink at `dst`, from `src` when
/// given, from source port `port`.
fn flow(t: &Topology, node: Node, src: Option<IpAddr>, dst: IpAddr, port: u16) -> Result<UdpFlows> {
    t.udp_flows(node, src, dst, port..port + 1, ROUNDS, EVERY)
}

/// The router's UDP entry from `src` port `port` once `cond` holds.
fn wait_entry(t: &Topology, src: IpAddr, port: u16, what: &str, cond: impl Fn(&Entry) -> bool) -> Result<Entry> {
    let mut last = None;
    let waited = t.wait_for(
        &format!("{what}: udp {src} port {port}"),
        Duration::from_secs(8),
        || {
            last = udp_entry(&conntrack(t)?, src, port).cloned();
            Ok(last.as_ref().is_some_and(&cond))
        },
    );
    waited.with_context(|| format!("the last entry seen: {last:?}"))?;
    last.context("checked")
}

/// The label bits of an entry, `[]` without labels.
fn bits(e: &Entry) -> Vec<u8> {
    e.labels
        .map(|l| (0..128).filter(|n| l.has(*n)).collect())
        .unwrap_or_default()
}

/// `reset-udp-flows ARGS --json` on the control socket: its answer, which
/// must succeed.
fn reset(f: &polywan::Polywan, args: &[&str]) -> Result<serde_json::Value> {
    let out = reset_cli(f, args)?;
    anyhow::ensure!(
        out.status.success(),
        "reset-udp-flows {args:?}: {}",
        polywan::output_text(&out)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn reset_cli(f: &polywan::Polywan, args: &[&str]) -> Result<std::process::Output> {
    let socket = f.control_socket().display().to_string();
    let mut v = vec!["reset-udp-flows", "--json", "--socket", &socket];
    v.extend(args);
    f.cli(&v)
}

/// The part of a reset's answer for `uplink`.
fn part<'a>(answer: &'a serde_json::Value, uplink: &str) -> Option<&'a serde_json::Value> {
    answer["uplinks"].as_array()?.iter().find(|u| u["uplink"] == uplink)
}

/// A dry run's candidates of `uplink`, as (source, source port).
fn listed(answer: &serde_json::Value, uplink: &str) -> BTreeSet<(IpAddr, u16)> {
    part(answer, uplink)
        .and_then(|u| u["candidates"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|c| {
            Some((
                c["source"].as_str()?.parse().ok()?,
                u16::try_from(c["source_port"].as_u64()?).ok()?,
            ))
        })
        .collect()
}

/// `[[policy]]` sending forwarded traffic to `destination` (one address)
/// through `uplink`.
fn pin(name: &str, destination: IpAddr, uplink: &str) -> String {
    let fam = Family::of(destination);
    let len = if destination.is_ipv4() { 32 } else { 128 };
    format!(
        "[[policy]]\nname = \"{name}\"\nfamily = \"{fam}\"\ndestination = \"{destination}/{len}\"\nuplink = \"{uplink}\"\nfallback = \"balance\"\n"
    )
}

/// The LAN's addresses of the router, which PolyWAN must never take for a
/// downlink host's (FR-UDP-6).
fn lan_router(fam: Family) -> IpAddr {
    match fam {
        Family::V4 => plan::LAN_ROUTER_V4.into(),
        Family::V6 => plan::LAN_ROUTER_V6.into(),
    }
}

/// AS-77: entries created before the label rules from a downlink host,
/// from a network behind a downlink router (a main-table route through the
/// LAN) and with only a foreign label are the candidates, in both
/// families; excluded are an unrouted source behind the LAN (the main
/// table's longest match is an uplink's default route), entries carrying
/// one of PolyWAN's bits without R, a DNAT hairpin and the router's own
/// masqueraded UDP from its LAN addresses. Refused while recovery is off;
/// the dry run lists the candidates per uplink and changes nothing, and
/// above 10 000 candidates on an uplink lists 10 000 with the complete
/// counts; the reset deletes exactly the candidates, whose next packet is
/// labelled as a new connection, and reports its counts in the answer and
/// the event.
#[test]
#[ignore = "needs root and network namespaces"]
fn as77_reset_ends_only_the_flows_recovery_cannot_judge() -> Result<()> {
    let t = build();
    let behind = |f: Family| -> IpAddr {
        match f {
            Family::V4 => "10.77.0.1".parse().unwrap(),
            Family::V6 => "fd77::1".parse().unwrap(),
        }
    };
    let unrouted = |f: Family| -> IpAddr {
        match f {
            Family::V4 => "10.78.0.1".parse().unwrap(),
            Family::V6 => "fd78::1".parse().unwrap(),
        }
    };
    // The client stands for a router on the LAN with two networks behind
    // it, of which the router routes one.
    t.ns(Node::Client).sh(
        "ip link add r7 type dummy && ip link set r7 up && ip addr add 10.77.0.1/24 dev r7 && ip addr add 10.78.0.1/24 dev r7 && ip -6 addr add fd77::1/64 dev r7 nodad && ip -6 addr add fd78::1/64 dev r7 nodad",
    )?;
    t.router().sh(&format!(
        "ip route add 10.77.0.0/24 via {} dev lan && ip -6 route add fd77::/64 via {} dev lan",
        plan::LAN_CLIENT_V4,
        plan::LAN_CLIENT_V6
    ))?;
    let wan4 = address(&t, Family::V4, Uplink::A)?;
    let wan6 = address(&t, Family::V6, Uplink::A)?;
    t.router().nft(&format!(
        "table inet m6foreign {{
  chain pre {{
    type filter hook prerouting priority -160; policy accept;
    iifname \"lan\" udp sport 5303 ct state new ct label set 5
    iifname \"lan\" udp sport 5305 ct state new ct label set 66
  }}
  chain hairpin {{
    type nat hook prerouting priority -100; policy accept;
    iifname \"lan\" ip daddr {wan4} udp dport {sink} dnat ip to {c4}:7
    iifname \"lan\" ip6 daddr {wan6} udp dport {sink} dnat ip6 to [{c6}]:7
  }}
  chain post {{
    type nat hook postrouting priority 90; policy accept;
    oifname \"lan\" ct status dnat iifname \"lan\" masquerade
    oifname != \"lan\" ip saddr {r4} masquerade
    oifname != \"lan\" ip6 saddr {r6} masquerade
  }}
}}
",
        sink = plan::UDP_SINK_PORT,
        c4 = plan::LAN_CLIENT_V4,
        c6 = plan::LAN_CLIENT_V6,
        r4 = plan::LAN_ROUTER_V4,
        r6 = plan::LAN_ROUTER_V6,
    ))?;
    // The flows under test go through b, the 10 001 of the large dry run
    // through a.
    let spray_to = plan::server(Family::V4, 9);
    let policies = [
        pin("pin4", plan::server(Family::V4, 1), "b"),
        pin("pin6", plan::server(Family::V6, 1), "b"),
        pin("spray", spray_to, "a"),
    ]
    .concat();
    let config = |recovery: bool| {
        polywan::config(
            &ab(),
            &Family::ALL,
            &HealthSpec::fast(),
            &format!("udp_recovery = {recovery}"),
            &policies,
        )
    };
    let mut f = t.start_polywan(&config(false))?;
    f.wait_installed(&t)?;
    let out = reset_cli(&f, &["--dry-run"])?;
    refused(&out, 1, "udp_recovery_off")?;

    // Before the label rules: (source, port, candidate).
    let mut flows = Vec::new();
    let mut cases: Vec<(IpAddr, u16, bool)> = Vec::new();
    for fam in Family::ALL {
        let server = plan::server(fam, 1);
        let host = lan_client(fam);
        for (src, port, candidate) in [
            (None, 5301, true),
            (Some(behind(fam)), 5302, true),
            (None, 5303, true),
            (Some(unrouted(fam)), 5304, false),
            (None, 5305, false),
        ] {
            flows.push(flow(&t, Node::Client, src, server, port)?);
            cases.push((src.unwrap_or(host), port, candidate));
        }
        let wan: IpAddr = match fam {
            Family::V4 => wan4.parse()?,
            Family::V6 => wan6.parse()?,
        };
        flows.push(flow(&t, Node::Client, None, wan, 5306)?);
        cases.push((host, 5306, false));
        flows.push(flow(&t, Node::Router, Some(lan_router(fam)), server, 5307)?);
        cases.push((lan_router(fam), 5307, false));
    }
    let mut before = Vec::new();
    for (src, port, _) in &cases {
        before.push(wait_entry(&t, *src, *port, "a flow before the label rules", |_| true)?);
    }
    for (e, (src, port, _)) in before.iter().zip(&cases) {
        let foreign = match port {
            5303 => vec![5],
            5305 => vec![66],
            _ => vec![],
        };
        assert_eq!(bits(e), foreign, "{src} {port}: no label of PolyWAN's yet");
    }
    let spray = t.udp_flows(Node::Client, None, spray_to, 20_000..30_001, 3, Duration::from_secs(10))?;
    t.wait_for("the 10 001 entries to a", Duration::from_secs(10), || {
        Ok(conntrack(&t)?.iter().filter(|e| e.original.dst == spray_to).count() >= 10_001)
    })?;
    f.reload_with(&config(true))?;
    f.wait_settled(&t)?;

    let dry = reset(&f, &["--dry-run"])?;
    let expected: BTreeSet<(IpAddr, u16)> = cases.iter().filter(|c| c.2).map(|c| (c.0, c.1)).collect();
    assert_eq!(listed(&dry, "b"), expected, "b's candidates: {dry}");
    let b = part(&dry, "b").context("b's part")?;
    assert_eq!(
        (b["counts"]["selected"].as_u64(), b["not_listed"].as_u64()),
        (Some(6), Some(0))
    );
    assert!(b["counts"]["excluded"].as_u64() >= Some(4), "{b}");
    let a = part(&dry, "a").context("a's part")?;
    assert_eq!(
        (
            a["counts"]["selected"].as_u64(),
            a["candidates"].as_array().map(Vec::len),
            a["not_listed"].as_u64()
        ),
        (Some(10_001), Some(10_000), Some(1)),
        "the list stops at 10 000, the counts do not"
    );
    assert_eq!(dry["counts"]["selected"].as_u64(), Some(10_007));
    assert_eq!(dry["counts"]["deleted"].as_u64(), Some(0));
    let ids = |entries: &[Entry]| -> Vec<Option<u32>> {
        cases
            .iter()
            .map(|(s, p, _)| udp_entry(entries, *s, *p).map(|e| e.id))
            .collect()
    };
    assert_eq!(
        ids(&conntrack(&t)?),
        before.iter().map(|e| Some(e.id)).collect::<Vec<_>>(),
        "the dry run changes nothing"
    );
    let only_b = reset(&f, &["b", "--dry-run"])?;
    assert_eq!(only_b["uplinks"].as_array().map(Vec::len), Some(1), "{only_b}");
    assert_eq!(listed(&only_b, "b"), expected);
    let out = reset_cli(&f, &["zz"])?;
    refused(&out, 1, "not_found")?;

    let cursor = f.latest_event()?;
    let done = reset(&f, &[])?;
    assert_eq!(
        (
            done["counts"]["selected"].as_u64(),
            done["counts"]["deleted"].as_u64(),
            done["counts"]["failed"].as_u64(),
            done["counts"]["refused"].as_u64()
        ),
        (Some(10_007), Some(10_007), Some(0), Some(0)),
        "{}",
        done["counts"]
    );
    f.wait_event(cursor, "udp_flows_reset", "10007 deleted", 1, Duration::from_secs(5))?;
    for (e, (src, port, candidate)) in before.iter().zip(&cases) {
        if *candidate {
            // Recreated by its next packet, labelled as a new connection
            // (the label tells it: a new entry with the same original tuple
            // may reuse the old one's memory, hence its id).
            let new = wait_entry(&t, *src, *port, "recreated and labelled", |n| {
                n.labels.is_some_and(|l| l.has(BIT_R))
            })?;
            assert_eq!(new.labels.is_some_and(|l| l.has(5)), *port == 5303, "{src} {port}");
        } else {
            let kept = wait_entry(&t, *src, *port, "kept", |_| true)?;
            assert_eq!(kept.id, e.id, "{src} {port} was excluded");
        }
    }
    drop(spray);
    drop(flows);
    f.stop()?;
    Ok(())
}

/// FR-UDP-6's `labels_missing`: in external firewall mode, refused while
/// PolyWAN's table is not loaded, accepted once `export-nft`'s output is;
/// then UDP recovery evaluates a failed line in that mode too (PK10-F1).
#[test]
#[ignore = "needs root and network namespaces"]
fn reset_is_refused_without_the_label_rules() -> Result<()> {
    let t = build();
    let config = polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "",
        "[firewall]\nmode = \"external\"\n",
    );
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    let out = reset_cli(&f, &["--dry-run"])?;
    refused(&out, 1, "labels_missing")?;
    let export = f.cli_config(&["export-nft"])?;
    anyhow::ensure!(export.status.success(), "{}", polywan::output_text(&export));
    t.router().nft(&String::from_utf8_lossy(&export.stdout))?;
    f.wait_status(&t, "the loaded table matches", Duration::from_secs(15), |s| {
        !s["status"]["reasons"].as_array().is_some_and(|r| {
            r.iter()
                .any(|x| x == Code::ExternalRulesetMissing.as_str() || x == Code::ExternalRulesetMismatch.as_str())
        })
    })?;
    let dry = reset(&f, &["--dry-run"])?;
    assert_eq!(dry["dry_run"], true, "{dry}");
    let cursor = f.latest_event()?;
    t.upstream_down(Uplink::A)?;
    f.wait_event(cursor, "udp_flows_recovered", "on a/ipv4", 1, Duration::from_secs(40))
        .with_context(|| f.log())?;
    f.stop()?;
    Ok(())
}

/// AS-75's resets after a removal and a restart: entries created before
/// the label rules on b, IPv4 translated and IPv6 not. A family disabled
/// on b, then a restart: the reset without UPLINK judges b's IPv6 entry by
/// its retained `nat` (none) and deletes both. b removed, then a restart:
/// the reset covers b's reserved id, its families by their retained
/// `nat`.
#[test]
#[ignore = "needs root and network namespaces"]
fn as75_reset_judges_removed_paths_by_their_retained_nat() -> Result<()> {
    let t = build();
    let to = |fam| plan::server(fam, 2);
    let uplinks = [
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B).ipv6_nat(Some("none")),
    ];
    // b without IPv6: its section, and the IPv6 policy through it, removed.
    let without_b6 = |text: String| {
        let at = text.find("name = \"b\"").expect("b");
        let (head, tail) = text.split_at(at);
        format!("{head}{}", tail.replacen("[uplink.ipv6]\nnat = \"none\"\n", "", 1))
    };
    let config = |recovery: bool, b: &str| {
        let pins = match b {
            "dual" => [pin("pin4", to(Family::V4), "b"), pin("pin6", to(Family::V6), "b")].concat(),
            "ipv4" => pin("pin4", to(Family::V4), "b"),
            _ => String::new(),
        };
        let list: &[UplinkSpec] = if b == "none" { &uplinks[..1] } else { &uplinks };
        let text = polywan::config(
            list,
            &Family::ALL,
            &HealthSpec::fast(),
            &format!("udp_recovery = {recovery}"),
            &pins,
        );
        if b == "ipv4" { without_b6(text) } else { text }
    };
    let mut f = t.start_polywan(&config(false, "dual"))?;
    f.wait_installed(&t)?;
    let mut flows = Vec::new();
    for fam in Family::ALL {
        flows.push(flow(&t, Node::Client, None, to(fam), 5401)?);
        wait_entry(&t, lan_client(fam), 5401, "on b before the label rules", |e| {
            e.labels.is_none()
        })?;
    }
    // A family disabled on b, then a restart.
    f.reload_with(&config(true, "ipv4"))?;
    f.stop()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let done = reset(&f, &[])?;
    let b = part(&done, "b").context("b's part")?;
    assert_eq!(b["counts"]["deleted"].as_u64(), Some(2), "both families of b: {done}");
    // Their next packets start labelled entries before recovery goes off.
    for fam in Family::ALL {
        wait_entry(&t, lan_client(fam), 5401, "labelled again", |e| {
            e.labels.is_some_and(|l| l.has(BIT_R))
        })?;
    }

    // b removed, then a restart: entries made on b while recovery is off,
    // once b's IPv6 path, added again, is up.
    f.reload_with(&config(false, "dual"))?;
    f.wait_settled(&t)?;
    f.wait_path_where(&t, "b", Family::V6, "up", Duration::from_secs(15), |p| {
        p["state"] == "up"
    })?;
    for fam in Family::ALL {
        flows.push(flow(&t, Node::Client, None, to(fam), 5402)?);
        wait_entry(&t, lan_client(fam), 5402, "on b before the label rules", |e| {
            e.labels.is_none()
        })?;
    }
    f.reload_with(&config(true, "none"))?;
    f.stop()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let only_a = reset(&f, &["a", "--dry-run"])?;
    assert!(
        part(&only_a, "b").is_none(),
        "a reserved id only without UPLINK: {only_a}"
    );
    let done = reset(&f, &[])?;
    let b = part(&done, "b").context("the reserved id's part")?;
    assert_eq!(b["counts"]["deleted"].as_u64(), Some(2), "{done}");
    drop(flows);
    f.stop()?;
    Ok(())
}

/// AS-76: PolyWAN's label writes keep foreign bits written before them;
/// an entry created before the first label rule is never labelled, and a
/// labelled entry keeps its labels across an atomic replacement, a restart
/// with `on_shutdown = "keep"` and `cleanup`; a foreign rule setting a bit
/// in PolyWAN's range is reported (`foreign_label_writer`); `forget
/// uplink` interrupted by a crash at its clear repeats the clear after the
/// restart: the forgotten uplink's bit is cleared on the entry carrying
/// it, the other bits kept, then its id released.
#[test]
#[ignore = "needs root and network namespaces"]
fn as76_labels_survive_replacements_and_forget_clears_its_bit() -> Result<()> {
    let t = build();
    let fam = Family::V4;
    let host = lan_client(fam);
    t.router().nft(
        "table inet m6foreign {
  chain pre {
    type filter hook prerouting priority -160; policy accept;
    iifname \"lan\" udp sport 5501 ct state new ct label set 5
    iifname \"lan\" udp sport 5599 ct state new ct label set 70
  }
}
",
    )?;
    // Terminal (no F): recovery keeps its entry when a is removed (its
    // member has no healthy alternative), so that forget finds it.
    let pinned = pin("pina", plan::server(fam, 5), "a").replace("fallback = \"balance\"", "fallback = \"block\"");
    let config = |recovery: bool, extra: &str, uplinks: &[UplinkSpec]| {
        polywan::config(
            uplinks,
            &[fam],
            &HealthSpec::fast(),
            &format!("udp_recovery = {recovery}\non_shutdown = \"keep\""),
            extra,
        )
    };
    let mut f = t.prepare_polywan(&config(false, &pinned, &ab()))?;
    let faults = Faults::new(&mut f);
    f.start(&t)?;
    f.wait_installed(&t)?;
    let _early = flow(&t, Node::Client, None, plan::server(fam, 6), 5500)?;
    let early = wait_entry(&t, host, 5500, "before the label rules", |_| true)?;
    f.reload_with(&config(true, &pinned, &ab()))?;
    f.wait_settled(&t)?;
    let _labelled = flow(&t, Node::Client, None, plan::server(fam, 5), 5501)?;
    let a = 64 + 1;
    let labelled = wait_entry(&t, host, 5501, "labelled", |e| e.labels.is_some())?;
    assert_eq!(
        bits(&labelled),
        [5, BIT_R, a],
        "the foreign bit kept by PolyWAN's writes"
    );
    let unchanged = |what: &str, labels: &[u8]| -> Result<()> {
        let entries = conntrack(&t)?;
        let e = udp_entry(&entries, host, 5500).context("the early entry")?;
        assert_eq!((e.id, bits(e)), (early.id, vec![]), "{what}: never labelled");
        let l = udp_entry(&entries, host, 5501).context("the labelled entry")?;
        assert_eq!((l.id, bits(l)), (labelled.id, labels.to_vec()), "{what}");
        Ok(())
    };
    // An atomic replacement (a new policy), a restart keeping the table.
    let more = format!("{pinned}{}", pin("pinb", plan::server(fam, 7), "b"));
    f.reload_with(&config(true, &more, &ab()))?;
    f.wait_settled(&t)?;
    unchanged("after the replacement", &[5, BIT_R, a])?;
    f.stop()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    unchanged("after a restart with keep", &[5, BIT_R, a])?;

    // The foreign rule writing a bit of PolyWAN's, found by the startup's
    // inspection.
    f.wait_status(&t, Code::ForeignLabelWriter.as_str(), Duration::from_secs(10), |s| {
        finding(s, Code::ForeignLabelWriter).is_some()
    })?;
    ::polywan::doc::testing::expect_code(&f.status()?, Code::ForeignLabelWriter);

    // forget a, crashed at its clear, repeated after the restart.
    f.reload_with(&config(true, "", &ab()[1..]))?;
    f.wait_settled(&t)?;
    faults.arm_crash("forget: clear labels")?;
    let socket = f.control_socket().display().to_string();
    let out = f.cli_config(&["forget", "uplink", "a", "--socket", &socket])?;
    assert!(!out.status.success(), "{}", polywan::output_text(&out));
    f.wait_exit(&t, Duration::from_secs(10))?;
    faults.disarm()?;
    unchanged("after the crash", &[5, BIT_R, a])?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_entry(&t, host, 5501, "a's bit cleared", |e| bits(e) == [5, BIT_R])?;
    unchanged("the same entry, only a's bit cleared", &[5, BIT_R])?;
    // The restart retries the pending clear by itself: the repeated
    // forget reports the release, or finds a already released (the
    // receipts do not survive a restart, PK10-D10).
    let out = f.cli_config(&["forget", "uplink", "a", "--json", "--socket", &socket])?;
    if out.status.success() {
        let answer: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(answer["result"], "released", "{answer}");
    } else {
        refused(&out, 1, "not_found")?;
    }
    let s = f.status()?;
    let recorded = s["bindings"]["kinds"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|k| k["keys"].as_array().into_iter().flatten())
        .any(|k| k["key"] == "a");
    assert!(!recorded, "a released: {}", s["bindings"]);
    f.stop()?;
    polywan::succeeded(f.cli_config(&["cleanup"])?)?;
    unchanged("after cleanup", &[5, BIT_R])?;
    Ok(())
}

/// A strategy and, per family, a policy sending UDP to server `n` through
/// it.
fn through(name: &str, tiers: &str, last_resort: &str, n: u8) -> String {
    through_in(&Family::ALL, name, tiers, last_resort, n)
}

/// [`through`] for `families` only.
fn through_in(families: &[Family], name: &str, tiers: &str, last_resort: &str, n: u8) -> String {
    let mut out = format!("[[strategy]]\nname = \"{name}\"\ntiers = {tiers}\nlast_resort = \"{last_resort}\"\n");
    for &fam in families {
        let d = plan::server(fam, n);
        let len = if d.is_ipv4() { 32 } else { 128 };
        out += &format!(
            "[[policy]]\nname = \"{name}-{fam}\"\nfamily = \"{fam}\"\nprotocol = \"udp\"\ndestination = \"{d}/{len}\"\nstrategy = \"{name}\"\n"
        );
    }
    out
}

/// a preferred, b and c behind it: the default stage uses a alone while
/// it is up.
fn preferred_a() -> Vec<UplinkSpec> {
    vec![
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B).priority(Some(2)),
        UplinkSpec::new(Uplink::C).priority(Some(2)),
    ]
}

/// AS-75's core, both families: a failure that recovers within 15 s
/// deletes nothing; a sustained failure of a deletes, 15 s after it, the
/// entries FR-UDP-3's formula selects, judged by their original
/// classification: a strategy `[a], [b]` (a healthy member, b), `[a]`
/// with `"default"` and unmatched UDP (F, and the default stage has b and
/// c), and keeps `[a]` with `"block"` (no healthy member, no F) and an
/// unmatched flow with the kernel's SIP helper, which an nftables rule
/// assigns (`sip_helper` reported, as for an iptables-nft rule). The
/// deleted flows' next packets start new entries through another line;
/// the evaluation's event carries the counts.
#[test]
#[ignore = "needs root and network namespaces"]
fn as75_recovery_ends_the_flows_the_formula_selects() -> Result<()> {
    let t = build();
    let policies = [
        through("ab", "[[\"a\"], [\"b\"]]", "block", 1),
        through("ablock", "[[\"a\"]]", "block", 2),
        through("adefault", "[[\"a\"]]", "default", 3),
    ]
    .concat();
    // The status reads other tables' rules at full reconciliations.
    let config = polywan::config(
        &preferred_a(),
        &Family::ALL,
        &HealthSpec::fast(),
        "reconcile_interval = \"10s\"",
        &policies,
    );
    t.router().nft(
        "table inet m6sip {
  ct helper sip-udp { type \"sip\" protocol udp; l3proto inet; }
  chain pre {
    type filter hook prerouting priority -150; policy accept;
    iifname \"lan\" udp sport 5605 ct helper set \"sip-udp\"
  }
}
",
    )?;
    let iptables = t
        .router()
        .sh("iptables-nft -t raw -A PREROUTING -i lan -p udp --sport 5606 -j CT --helper sip")
        .is_ok();
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    f.wait_status(&t, "the SIP helper reported", Duration::from_secs(15), |s| {
        let rules: Vec<&str> = s["findings"]["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|x| x["code"] == Code::SipHelper.as_str())
            .filter_map(|x| x["object"]["name"].as_str())
            .collect();
        rules.iter().any(|r| r.starts_with("inet m6sip pre handle"))
            && (!iptables || rules.iter().any(|r| r.contains("--sport 5606")))
    })
    .with_context(|| f.log())?;
    ::polywan::doc::testing::expect_code(&f.status()?, Code::SipHelper);
    // (port, server, deleted)
    let cases = [
        (5601, 1, true),
        (5602, 2, false),
        (5603, 3, true),
        (5604, 4, true),
        (5605, 5, false),
    ];
    let mut flows = Vec::new();
    let mut before = Vec::new();
    for fam in Family::ALL {
        let (more, entries) = labelled_flows(&t, fam, &cases.map(|(port, n, _)| (port, n)))?;
        flows.extend(more);
        before.extend(entries);
    }
    let entry = |port| before.iter().find(|e| port_of(e) == port).context("an entry");
    let a = 64 + 1;
    assert_eq!(bits(entry(5601)?), [BIT_R, a, a + 1], "[a], [b]: M, R");
    assert_eq!(bits(entry(5602)?), [BIT_R, a], "[a] block: M, R");
    assert_eq!(bits(entry(5603)?), [BIT_F, BIT_R, a], "[a] default: F, M, R");
    assert_eq!(bits(entry(5604)?), [BIT_F, BIT_R], "unmatched: F, no member");
    assert_eq!(entry(5605)?.helper.as_deref(), Some("sip"), "the SIP helper's entry");

    // A failure that recovers within the delay.
    let quick = f.latest_event()?;
    t.upstream_down(Uplink::A)?;
    wait_state(&f, &t, "a", &Family::ALL, "down", Duration::from_secs(10))?;
    let down = std::time::Instant::now();
    t.upstream_up(Uplink::A)?;
    wait_state(&f, &t, "a", &Family::ALL, "up", Duration::from_secs(12))?;
    std::thread::sleep((down + Duration::from_secs(17)).saturating_duration_since(std::time::Instant::now()));
    assert!(all_kept(&t, &before)?, "a recovered within 15 s: nothing deleted");
    assert_deleted(&f, quick, 0, "a recovered within 15 s")?;

    // A sustained failure.
    let cursor = f.latest_event()?;
    t.upstream_down(Uplink::A)?;
    wait_state(&f, &t, "a", &Family::ALL, "down", Duration::from_secs(10))?;
    let down = std::time::Instant::now();
    std::thread::sleep(Duration::from_secs(12));
    assert!(all_kept(&t, &before)?, "within the delay");
    assert_deleted(&f, cursor, 0, "within the delay")?;
    // One evaluation per family; a's probes may be examined too.
    f.wait_event(
        cursor,
        "udp_flows_recovered",
        "3 deleted, 0 ended meanwhile, 0 refused, 0 failed",
        2,
        Duration::from_secs(15),
    )
    .with_context(|| f.log())?;
    let after = down.elapsed();
    assert!(
        after >= Duration::from_secs(14),
        "evaluated {after:?} after the failure"
    );
    for (e, (port, _, deleted)) in before.iter().zip(cases.iter().chain(&cases)) {
        if *deleted {
            // The path tells it: a new entry with the same original tuple
            // may reuse the old one's memory, hence its id.
            wait_entry(&t, e.original.src, *port, "recreated through another line", |n| {
                n.mark != e.mark
            })?;
        } else {
            let kept = wait_entry(&t, e.original.src, *port, "kept", |_| true)?;
            assert_eq!(kept.id, e.id, "{port} kept");
        }
    }
    assert_deleted(&f, cursor, 6, "the sustained failure: 3 per family")?;
    let status = f.status()?;
    assert_eq!(status["udp_recovery"]["state"], "active", "{}", status["udp_recovery"]);
    drop(flows);
    f.stop()?;
    Ok(())
}

fn port_of(e: &Entry) -> u16 {
    match e.original.ports {
        ::polywan::netlink::conntrack::Ports::Ports { src, .. } => src,
        _ => 0,
    }
}

/// Asserts that recovery's events after `after` deleted `n` entries in all:
/// an entry deleted and recreated can reuse its old id (`nf_ct_get_id`
/// hashes the entry's address and original tuple), so the ids alone can
/// show a deleted flow as kept.
fn assert_deleted(f: &polywan::Polywan, after: u64, n: u64, what: &str) -> Result<()> {
    let deleted: u64 = f
        .events()?
        .iter()
        .filter(|(seq, kind, _)| *seq > after && kind == "udp_flows_recovered")
        .flat_map(|(_, _, line)| {
            line.split(", ")
                .filter_map(|p| p.strip_suffix(" deleted")?.parse::<u64>().ok())
        })
        .sum();
    anyhow::ensure!(deleted == n, "{what}: {deleted} deleted, {n} expected\n{}", f.log());
    Ok(())
}

/// FR-UDP-1's delay kept: the evaluation after `after` of `uplink`'s
/// failure ends 15 s after the failure's `path_state_changed` to down, by
/// the daemon's own event times (the dump takes milliseconds). A delay that
/// ended while the loop handled another item once waited for the next
/// unrelated pass: the failed path's probe rounds come every second from the
/// failure, so one of them meets the delay's end.
fn evaluated_on_time(f: &Polywan, after: u64, uplink: &str) -> Result<()> {
    // Seconds of the day of an event line (`TIMESTAMP #SEQ TYPE MESSAGE`).
    let secs = |line: &str| -> Option<f64> {
        let t = line.split_whitespace().next()?.split('T').nth(1)?.strip_suffix('Z')?;
        let mut p = t.split(':').map(|x| x.parse::<f64>());
        Some(p.next()?.ok()? * 3600.0 + p.next()?.ok()? * 60.0 + p.next()?.ok()?)
    };
    let events = f.events()?;
    let down = events
        .iter()
        .find(|(seq, kind, line)| {
            *seq > after
                && kind == "path_state_changed"
                && line.contains(&format!("uplink {uplink} "))
                && line.contains("-> down")
        })
        .context("the failure's event")?;
    let done = events
        .iter()
        .find(|(seq, kind, line)| {
            *seq > down.0 && kind == "udp_flows_recovered" && line.contains(&format!("on {uplink}/"))
        })
        .context("the evaluation's event")?;
    let d = (secs(&done.2).context("a time")? - secs(&down.2).context("a time")?).rem_euclid(86_400.0);
    anyhow::ensure!(
        (14.9..16.0).contains(&d),
        "the evaluation ended {d:.3} s after {uplink}'s failure\n{}",
        f.log()
    );
    Ok(())
}

/// Whether every flow of `entries` still has its entry (`true`), none
/// replaced, from one dump.
fn all_kept(t: &Topology, entries: &[Entry]) -> Result<bool> {
    let now = conntrack(t)?;
    // The id and the reply tuple: the kernel derives the id from the
    // entry's memory and original tuple, so an entry deleted and created
    // again by the flow's next packet on the same processor gets the same
    // id (measured on 7.1: 40 of 40 pinned to one processor, 0 of 40
    // unpinned; a first sighting in CI, AS-75's total outage); one moved to
    // another line differs in its reply tuple's translated address. One
    // created again through the same line can match both, so a case whose
    // flow returns to its line proves the deletion with the sender paused
    // (the main-route case), and `true` here is evidence, never proof, of
    // an uninterrupted entry (the deletion counts complete it).
    Ok(entries
        .iter()
        .all(|e| udp_entry(&now, e.original.src, port_of(e)).is_some_and(|n| n.id == e.id && n.reply == e.reply)))
}

/// Waits until `uplink`'s path is in `state` in each of `families`.
fn wait_state(
    f: &Polywan,
    t: &Topology,
    uplink: &str,
    families: &[Family],
    state: &str,
    timeout: Duration,
) -> Result<()> {
    for fam in families {
        f.wait_path_where(t, uplink, *fam, state, timeout, |p| p["state"] == state)?;
    }
    Ok(())
}

/// Starts one flow per `(port, server)` from the LAN client in `fam` and
/// waits for each labelled entry.
fn labelled_flows(t: &Topology, fam: Family, cases: &[(u16, u8)]) -> Result<(Vec<UdpFlows>, Vec<Entry>)> {
    let mut flows = Vec::new();
    for (port, n) in cases {
        flows.push(flow(t, Node::Client, None, plan::server(fam, *n), *port)?);
    }
    let mut entries = Vec::new();
    for (port, _) in cases {
        entries.push(wait_entry(t, lan_client(fam), *port, "labelled", |e| {
            e.labels.is_some_and(|l| l.has(BIT_R))
        })?);
    }
    Ok((flows, entries))
}

/// Whether the entry of `e`'s flow is still `e` (`true`) or was replaced.
fn kept(t: &Topology, e: &Entry) -> Result<bool> {
    all_kept(t, std::slice::from_ref(e))
}

/// FR-UDP-5 as amended (the owner's decision after the home-lab inventory):
/// a Docker-like bridge left undeclared (its own masquerade, as Docker
/// installs it), whose UDP flow PolyWAN routes and pins to a without
/// labels: when a fails, the evaluation keeps it and reports it on a's
/// path, naming the interface to declare (`udp_undeclared_flows`), until a
/// recovers; the LAN's labelled flow is moved.
#[test]
#[ignore = "needs root and network namespaces"]
fn as75_flows_from_an_undeclared_bridge_are_reported() -> Result<()> {
    let t = build();
    let fam = Family::V4;
    let config = polywan::config(&preferred_a(), &[fam], &HealthSpec::fast(), "", "");
    // The engine's bridge: dock0 on the router, a container namespace
    // behind it, and the engine's masquerade (Docker's `-s 10.77.0.0/24 !
    // -o dock0 -j MASQUERADE`).
    let ctr = testbed::netns::Ns::new(format!("{}dk", testbed::topology::prefix(t.run_id())));
    testbed::netns::host("ip", ["netns", "add", ctr.name()])?;
    let r = t.router();
    r.ip(&format!("link add dock0 type veth peer name eth0 netns {}", ctr.name()))?;
    r.ip("addr add 10.77.0.1/24 dev dock0")?;
    r.ip("link set dock0 up")?;
    ctr.ip("addr add 10.77.0.2/24 dev eth0")?;
    ctr.ip("link set eth0 up")?;
    ctr.ip("link set lo up")?;
    ctr.ip("route add default via 10.77.0.1")?;
    r.nft(
        "table ip engine {\n chain post {\n  type nat hook postrouting priority srcnat;\n  ip saddr 10.77.0.0/24 oifname != \"dock0\" masquerade\n }\n}\n",
    )?;
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let _engine = t.udp_flows_in(&ctr, None, plan::server(fam, 5), 5911..5912, ROUNDS, EVERY)?;
    let engine = wait_entry(&t, "10.77.0.2".parse()?, 5911, "the engine's flow on a", |e| {
        e.labels.is_none_or(|l| !l.any_polywan())
    })?;
    let (flows, lan) = labelled_flows(&t, fam, &[(5912, 6)])?;
    let cursor = f.latest_event()?;
    t.upstream_down(Uplink::A)?;
    f.wait_event(cursor, "udp_flows_recovered", "1 deleted", 1, Duration::from_secs(25))
        .with_context(|| f.log())?;
    evaluated_on_time(&f, cursor, "a")?;
    // A first sighting on min under the suite's load (package 17's gate):
    // the LAN's entry still had its id after "1 deleted". The entries and
    // the event say which was deleted, or whether a re-created entry got
    // the same id (a hypothesis, not measured).
    let now = conntrack(&t)?;
    let diagnosis = || {
        format!(
            "LAN before {:?}\nLAN now {:?}\nengine before {:?}\nengine now {:?}\nevents {:?}",
            lan[0],
            udp_entry(&now, lan[0].original.src, port_of(&lan[0])),
            engine,
            udp_entry(&now, engine.original.src, port_of(&engine)),
            f.events_json(cursor).ok()
        )
    };
    assert!(!kept(&t, &lan[0])?, "the LAN's flow is moved\n{}", diagnosis());
    assert!(
        kept(&t, &engine)?,
        "the engine's flow is never deleted\n{}",
        diagnosis()
    );
    let s = f.status()?;
    let w = finding(&s, Code::UdpUndeclaredFlows).context("the undeclared flows reported")?;
    assert_eq!(w["object"]["name"], "a/ipv4", "{w}");
    assert!(
        w["summary"]
            .as_str()
            .is_some_and(|d| d.starts_with("1 UDP flows from dock0 stay on the failed line a")),
        "{w}"
    );
    assert!(
        w["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("Declare dock0 as a [[downlink]]")),
        "{w}"
    );
    ::polywan::doc::testing::expect_code(&s, Code::UdpUndeclaredFlows);
    assert!(
        finding(&s, Code::UdpUnlabelledFlows).is_none(),
        "not a reset's candidate: {s}"
    );
    assert!(
        f.log().contains("udp_undeclared_flows 1 UDP flows from dock0"),
        "the trigger's log line: {}",
        f.log()
    );
    t.upstream_up(Uplink::A)?;
    f.wait_status(&t, "the finding ends with a's recovery", Duration::from_secs(15), |s| {
        finding(s, Code::UdpUndeclaredFlows).is_none()
    })?;
    drop(flows);
    f.stop()?;
    Ok(())
}

/// AS-75 with the kill switch on (an absent overlay declared) and a total
/// outage: D is false, so `[a]` with `"default"` is kept while `[a], [b]`
/// waits for a healthy member; with every line down nothing is deleted;
/// when b recovers while a stays failed, the evaluation runs again at once,
/// without a new delay, and deletes `[a], [b]`'s entry.
#[test]
#[ignore = "needs root and network namespaces"]
fn as75_kill_switch_and_a_total_outage() -> Result<()> {
    let t = build();
    let fam = Family::V4;
    let policies = [
        "[[overlay]]\ninterface = \"wg9\"\n".to_owned(),
        through_in(&[fam], "ab", "[[\"a\"], [\"b\"]]", "block", 1),
        through_in(&[fam], "adefault", "[[\"a\"]]", "default", 3),
    ]
    .concat();
    let config = polywan::config(
        &preferred_a(),
        &[fam],
        &HealthSpec::fast(),
        "overlay_kill_switch = true",
        &policies,
    );
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let (flows, before) = labelled_flows(&t, fam, &[(5701, 1), (5702, 3)])?;
    let cursor = f.latest_event()?;
    for u in [Uplink::A, Uplink::B, Uplink::C] {
        t.upstream_down(u)?;
    }
    for u in ["a", "b", "c"] {
        wait_state(&f, &t, u, &[fam], "down", Duration::from_secs(10))?;
    }
    f.wait_event(cursor, "udp_flows_recovered", "0 deleted", 1, Duration::from_secs(20))
        .with_context(|| f.log())?;
    assert!(all_kept(&t, &before)?, "every line down: nothing deleted");
    assert_deleted(&f, cursor, 0, "every line down")?;
    let cursor = f.latest_event()?;
    t.upstream_up(Uplink::B)?;
    wait_state(&f, &t, "b", &[fam], "up", Duration::from_secs(12))?;
    let up = std::time::Instant::now();
    f.wait_event(cursor, "udp_flows_recovered", "1 deleted", 1, Duration::from_secs(5))
        .with_context(|| f.log())?;
    assert!(up.elapsed() < Duration::from_secs(5), "no new delay");
    // The entries before and now, and the recovery's lines, on a failure.
    let report = || -> String {
        let now = conntrack(&t).map(|now| {
            before
                .iter()
                .map(|e| format!("{:?}", udp_entry(&now, e.original.src, port_of(e))))
                .collect::<Vec<_>>()
        });
        let log = f.log();
        let lines: Vec<&str> = log.lines().filter(|l| l.contains("udp")).collect();
        format!(
            "before: {before:#?}\nnow: {now:#?}\nthe daemon's UDP lines:\n{}",
            lines.join("\n")
        )
    };
    assert!(!kept(&t, &before[0])?, "[a], [b]: b is healthy\n{}", report());
    assert!(
        kept(&t, &before[1])?,
        "[a] default: D is false with the kill switch\n{}",
        report()
    );
    assert_deleted(&f, cursor, 1, "b recovered: [a], [b] only")?;
    drop(flows);
    f.stop()?;
    Ok(())
}

/// AS-75's successive portal-login windows on two uplinks with the kill
/// switch on (FR-UDP-3, FR-KS-4): an unclaimed flow opened during a's
/// window carries F, R and W (no member bit); the end of a's window deletes
/// its entry, and once b's window is open the flow's next datagram opens a
/// new connection through b, authorised by b's window; a's failure then
/// deletes nothing.
#[test]
#[ignore = "needs root and network namespaces"]
fn as75_successive_portal_windows_under_the_kill_switch() -> Result<()> {
    let t = build();
    let fam = Family::V4;
    let config = polywan::config(
        &preferred_a(),
        &[fam],
        &HealthSpec::fast(),
        "overlay_kill_switch = true",
        "[[overlay]]\ninterface = \"wg9\"\n",
    );
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let window = |uplink: &str, args: &[&str]| -> Result<()> {
        polywan::succeeded(f.portal_login(uplink, args)?)
            .map(|_| ())
            .with_context(|| f.log())
    };
    window("a", &[])?;
    let (flows, before) = labelled_flows(&t, fam, &[(5711, 4)])?;
    assert_eq!(
        bits(&before[0]),
        [BIT_F, BIT_R, BIT_W],
        "unclaimed, authorised by a's window"
    );
    window("a", &["--end"])?;
    t.wait_for("the entry of a's window deleted", Duration::from_secs(10), || {
        Ok(!kept(&t, &before[0])?)
    })
    .with_context(|| f.log())?;
    window("b", &[])?;
    let b_value = 2 << polywan::mask().trailing_zeros();
    let through_b = wait_entry(&t, lan_client(fam), 5711, "authorised by b's window", |e| {
        e.labels.is_some_and(|l| l.has(BIT_W)) && e.mark & polywan::mask() == b_value
    })?;
    let cursor = f.latest_event()?;
    t.upstream_down(Uplink::A)?;
    wait_state(&f, &t, "a", &[fam], "down", Duration::from_secs(10))?;
    f.wait_event(cursor, "udp_flows_recovered", "deleted", 1, Duration::from_secs(25))
        .with_context(|| f.log())?;
    assert!(kept(&t, &through_b)?, "b's window's entry");
    assert_deleted(&f, cursor, 0, "nothing of a's left")?;
    drop(flows);
    t.upstream_up(Uplink::A)?;
    f.stop()?;
    Ok(())
}

/// AS-75's quality gate: a down for `max_loss` alone deletes nothing; a
/// failed reachability check while it is down starts the delay, kept when
/// the line answers again while still down (owner's decision O1).
#[test]
#[ignore = "needs root and network namespaces"]
fn as75_a_quality_gate_alone_never_triggers() -> Result<()> {
    let t = build();
    let fam = Family::V4;
    let policies = through_in(&[fam], "ab", "[[\"a\"], [\"b\"]]", "block", 1);
    let health = HealthSpec::fast().with("[health.quality]\nmax_loss = 0.2\n");
    let config = polywan::config(&preferred_a(), &[fam], &health, "", &policies);
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let (flows, before) = labelled_flows(&t, fam, &[(5751, 1)])?;
    let start = f.latest_event()?;
    t.drop_probe_echoes(Uplink::A, 3)?;
    f.wait_path_where(&t, "a", fam, "down for quality", Duration::from_secs(20), |p| {
        p["state"] == "down" && p["reason"] == "quality_degraded"
    })?;
    std::thread::sleep(Duration::from_secs(18));
    assert!(kept(&t, &before[0])?, "a quality gate alone");
    assert_deleted(&f, start, 0, "a quality gate alone")?;
    let cursor = f.latest_event()?;
    t.drop_probe_echoes(Uplink::A, 1)?;
    let failed = std::time::Instant::now();
    std::thread::sleep(Duration::from_secs(5));
    // Answering again, still down for quality.
    t.drop_probe_echoes(Uplink::A, 3)?;
    std::thread::sleep(Duration::from_secs(5));
    assert!(kept(&t, &before[0])?, "within the delay");
    assert_deleted(&f, cursor, 0, "within the delay")?;
    f.wait_event(cursor, "udp_flows_recovered", "1 deleted", 1, Duration::from_secs(12))
        .with_context(|| f.log())?;
    let after = failed.elapsed();
    assert!(
        after >= Duration::from_secs(15),
        "the delay from the failed check: {after:?}"
    );
    assert!(!kept(&t, &before[0])?);
    drop(flows);
    f.stop()?;
    Ok(())
}

/// AS-75's removals and `udp_recovery = false`: with recovery turned off
/// nothing is deleted during a failure; an uplink removed by a reload is
/// evaluated at once (`[a], [b]` moved by its healthy member, unmatched UDP
/// by F and D, `[a]` with `"block"` kept), and so is a family disabled on
/// an uplink (`[b], [c]`'s IPv6 entry when b loses IPv6).
#[test]
#[ignore = "needs root and network namespaces"]
fn as75_removed_paths_are_evaluated_at_once() -> Result<()> {
    let t = build();
    let uplinks = preferred_a();
    let policies = |with_a: bool| {
        let mut p = through("bc", "[[\"b\"], [\"c\"]]", "block", 4);
        if with_a {
            p += &through("ab", "[[\"a\"], [\"b\"]]", "block", 1);
            p += &through("ablock", "[[\"a\"]]", "block", 2);
        }
        p
    };
    // b without IPv6: its section removed.
    let without_b6 = |text: String| {
        let at = text.find("name = \"b\"").expect("b");
        let (head, tail) = text.split_at(at);
        let tail = tail.replacen("[uplink.ipv6]\nnat = \"masquerade\"\n", "", 1);
        format!("{head}{tail}")
    };
    let config = |recovery: bool, with_a: bool, b6: bool| {
        let list: &[UplinkSpec] = if with_a { &uplinks } else { &uplinks[1..] };
        let text = polywan::config(
            list,
            &Family::ALL,
            &HealthSpec::fast(),
            &format!("udp_recovery = {recovery}"),
            &policies(with_a),
        );
        if b6 { text } else { without_b6(text) }
    };
    let mut f = t.start_polywan(&config(true, true, true))?;
    f.wait_installed(&t)?;
    f.wait_settled(&t)?;
    let (mut flows, on_a) = labelled_flows(&t, Family::V4, &[(5801, 1), (5802, 6), (5803, 2)])?;
    let (more, on_b) = labelled_flows(&t, Family::V6, &[(5804, 4)])?;
    flows.extend(more);
    // Recovery off: nothing during a failure.
    let off = f.latest_event()?;
    f.reload_with(&config(false, true, true))?;
    f.wait_settled(&t)?;
    t.upstream_down(Uplink::A)?;
    wait_state(&f, &t, "a", &[Family::V4], "down", Duration::from_secs(10))?;
    std::thread::sleep(Duration::from_secs(18));
    assert!(all_kept(&t, &on_a)?, "recovery off");
    assert_deleted(&f, off, 0, "recovery off")?;
    assert_eq!(f.status()?["udp_recovery"]["reason"], "off");
    t.upstream_up(Uplink::A)?;
    wait_state(&f, &t, "a", &[Family::V4], "up", Duration::from_secs(12))?;
    f.reload_with(&config(true, true, true))?;
    f.wait_settled(&t)?;
    // a removed: at once, judged by the entries' labels.
    let cursor = f.latest_event()?;
    let removed = std::time::Instant::now();
    f.reload_with(&config(true, false, true))?;
    f.wait_event(cursor, "udp_flows_recovered", "on a/ipv4", 1, Duration::from_secs(10))
        .with_context(|| f.log())?;
    assert!(removed.elapsed() < Duration::from_secs(10), "no delay");
    assert!(!kept(&t, &on_a[0])?, "[a], [b]: b healthy");
    assert!(!kept(&t, &on_a[1])?, "unmatched: F and D");
    assert!(kept(&t, &on_a[2])?, "[a] block");
    assert_deleted(&f, cursor, 2, "a removed: [a], [b] and unmatched")?;
    // b's IPv6 disabled.
    let cursor = f.latest_event()?;
    f.reload_with(&config(true, false, false))?;
    f.wait_event(cursor, "udp_flows_recovered", "on b/ipv6", 1, Duration::from_secs(10))
        .with_context(|| f.log())?;
    assert!(!kept(&t, &on_b[0])?, "[b], [c]: c healthy");
    drop(flows);
    f.stop()?;
    Ok(())
}

/// AS-75's destination routed by main through a, entries made before the
/// label rules, and a VPN default: the main-routed unmatched flow is
/// deleted and counted as returning to a; the unlabelled flow is reported
/// on a's path with the reset command (`udp_unlabelled_flows`), until a
/// recovers; with a VPN default present when a fails, unmatched entries
/// (M ∩ H = ∅) are kept.
#[test]
#[ignore = "needs root and network namespaces"]
fn as75_main_routes_unlabelled_flows_and_a_vpn_default() -> Result<()> {
    let t = build();
    let fam = Family::V4;
    let config = |recovery: bool| {
        polywan::config(
            &preferred_a(),
            &[fam],
            &HealthSpec::fast(),
            &format!("udp_recovery = {recovery}"),
            "",
        )
    };
    let mut f = t.start_polywan(&config(false))?;
    f.wait_installed(&t)?;
    let _early = flow(&t, Node::Client, None, plan::server(fam, 5), 5901)?;
    let early = wait_entry(&t, lan_client(fam), 5901, "before the label rules", |_| true)?;
    f.reload_with(&config(true))?;
    f.wait_settled(&t)?;
    let gw = gateway(&t, fam, Uplink::A)?;
    t.router()
        .sh(&format!("ip route add {}/32 via {gw} dev wana", plan::server(fam, 6)))?;
    let (flows, main) = labelled_flows(&t, fam, &[(5902, 6)])?;
    let cursor = f.latest_event()?;
    // The flow paused across the evaluation: main routes it through a
    // again, so an entry created again by its next packet could keep the
    // deleted one's id and translation (Codex PKC-1); its absence is the
    // deletion's proof. Its last packet is at most about 16 s old at the
    // evaluation, within UDP's 30 s timeout.
    flows[0].pause()?;
    t.upstream_down(Uplink::A)?;
    f.wait_event(
        cursor,
        "udp_flows_recovered",
        "1 deleted, 0 ended meanwhile, 0 refused, 0 failed; 1 of the deleted would return to the failed line",
        1,
        Duration::from_secs(25),
    )
    .with_context(|| f.log())?;
    evaluated_on_time(&f, cursor, "a")?;
    let now = conntrack(&t)?;
    let gone = udp_entry(&now, main[0].original.src, port_of(&main[0]));
    assert!(gone.is_none(), "the main-routed entry deleted: {gone:?}");
    flows[0].resume()?;
    let s = f.status()?;
    let w = finding(&s, Code::UdpUnlabelledFlows).context("the unlabelled flows reported")?;
    assert_eq!(w["object"]["name"], "a/ipv4", "{w}");
    assert!(
        w["detail"]
            .as_str()
            .is_some_and(|d| d.contains("polywan reset-udp-flows a")),
        "{w}"
    );
    ::polywan::doc::testing::expect_code(&s, Code::UdpUnlabelledFlows);
    assert!(kept(&t, &early)?, "an unlabelled entry is never deleted");
    assert_deleted(&f, cursor, 1, "a failed: the main-routed flow only")?;
    t.upstream_up(Uplink::A)?;
    f.wait_status(&t, "the finding ends with a's recovery", Duration::from_secs(15), |s| {
        finding(s, Code::UdpUnlabelledFlows).is_none()
    })?;
    // A VPN default appears while unmatched UDP is pinned to a.
    t.router().sh(&format!("ip route del {}/32", plan::server(fam, 6)))?;
    let (more, unmatched) = labelled_flows(&t, fam, &[(5903, 7)])?;
    // An OpenVPN full tunnel (`--redirect-gateway def1`) carried through b,
    // so that a's failure leaves it up: `local`, else the client's own host
    // route to the server through the main table's preferred default (a)
    // would carry it, and a's failure would restart it, its default routes
    // gone meanwhile.
    let gw_b = gateway(&t, fam, Uplink::B)?;
    t.router().sh(&format!(
        "ip route add {}/32 via {gw_b} dev wanb",
        plan::ovpn_endpoint(1, fam)
    ))?;
    let pki = testbed::vpn::OvpnPki::new()?;
    let server = t.start_openvpn_server(1, &pki)?;
    let vpn = t.openvpn_client(
        &server,
        &pki,
        &testbed::vpn::OvpnClient {
            routes: testbed::vpn::OvpnRoutes::Def1Local,
            ..testbed::vpn::OvpnClient::default()
        },
    )?;
    f.wait_status(&t, "the VPN default in use", Duration::from_secs(10), |s| {
        s["vpn_default"]["ipv4"]["state"] == "in_use"
    })?;
    let cursor = f.latest_event()?;
    t.upstream_down(Uplink::A)?;
    f.wait_event(cursor, "udp_flows_recovered", "0 deleted", 1, Duration::from_secs(25))
        .with_context(|| f.log())?;
    evaluated_on_time(&f, cursor, "a")?;
    // The case's premise: the tunnel stayed up through the evaluation.
    let changed: Vec<u64> = f
        .events()?
        .into_iter()
        .filter(|(_, kind, _)| kind == "vpn_default_changed")
        .map(|(seq, ..)| seq)
        .collect();
    anyhow::ensure!(!changed.is_empty(), "the VPN default's arrival was reported");
    anyhow::ensure!(
        changed.iter().all(|s| *s <= cursor),
        "the VPN default changed after a failed\n{}",
        f.log()
    );
    assert!(kept(&t, &unmatched[0])?, "D is false with the VPN default: {}", f.log());
    assert_deleted(&f, cursor, 0, "a failed under the VPN default")?;
    drop(vpn);
    drop(server);
    drop(more);
    drop(flows);
    f.stop()?;
    Ok(())
}
