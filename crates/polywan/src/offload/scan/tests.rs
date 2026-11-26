use serde_json::{Value, json};

use super::*;

const DL_117: &str = include_str!("../../../tests/scan/docker-libvirt-1.1.7.json");
const DL_106: &str = include_str!("../../../tests/scan/docker-libvirt-1.0.6.json");
const DL_V4: &str = include_str!("../../../tests/scan/docker-libvirt.v4.save");
const DL_V6: &str = include_str!("../../../tests/scan/docker-libvirt.v6.save");
const SHAPES_117: &str = include_str!("../../../tests/scan/shapes-1.1.7.json");
const SHAPES_106: &str = include_str!("../../../tests/scan/shapes-1.0.6.json");
const SHAPES_SETS_117: &str = include_str!("../../../tests/scan/shapes-1.1.7.sets.json");
const SHAPES_SETS_106: &str = include_str!("../../../tests/scan/shapes-1.0.6.sets.json");

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

/// A scope with `uplinks` and `downlinks`, every downlink pair admitted.
fn scope(uplinks: &[&str], downlinks: &[&str]) -> Scope {
    let ends: Vec<String> = uplinks.iter().chain(downlinks).map(|s| (*s).to_owned()).collect();
    let down = |i: usize| i >= uplinks.len();
    let mut pairs = Vec::new();
    for i in 0..ends.len() {
        for o in 0..ends.len() {
            if i != o && (down(i) || down(o)) {
                pairs.push((i, o));
            }
        }
    }
    Scope {
        devices: ends.iter().cloned().collect(),
        configured: ends.clone(),
        ends,
        pairs,
        field: 0x0000_ff00,
        ..Scope::default()
    }
}

fn codes(found: &[Found]) -> Vec<(Code, String, String)> {
    found
        .iter()
        .map(|f| (f.code, f.place.clone(), f.what.clone()))
        .collect()
}

fn saves() -> Vec<(String, String, Result<String, String>)> {
    let mut v = Vec::new();
    for (family, text) in [("ip", DL_V4), ("ip6", DL_V6)] {
        for t in ["filter", "mangle", "raw", "nat"] {
            v.push((family.to_owned(), t.to_owned(), Ok(text.to_owned())));
        }
    }
    v
}

/// The home-lab inventory's Docker 29 and libvirt rules (iptables-nft,
/// both nftables versions) leave offload active without warnings once the
/// `xt` options are read (FR-OFL-8).
#[test]
fn docker_and_libvirt_are_clean() {
    let mut sc = scope(&["eth0"], &["lan0", "docker0", "virbr0", "br-0a1b2c3d4e5f"]);
    // The test field and the default one (FR-MARK-1, Codex PK11B-T74).
    for (text, field) in [DL_117, DL_106]
        .into_iter()
        .flat_map(|t| [(t, 0x0000_ff00), (t, 0xff00_0000)])
    {
        sc.field = field;
        let r = parse(text);
        let w = json::wanted(&r);
        assert!(w.saves.contains(&("ip".to_owned(), "filter".to_owned())), "{w:?}");
        let saved = saves();
        let found = scan(
            &Inputs {
                ruleset: Some(&r),
                nft_saved: &saved,
                ..Inputs::default()
            },
            &sc,
        );
        assert_eq!(codes(&found), [], "{found:#?}");
        // Without iptables-nft-save, Docker's established accept is opaque.
        let found = scan(
            &Inputs {
                ruleset: Some(&r),
                ..Inputs::default()
            },
            &sc,
        );
        assert!(
            found
                .iter()
                .all(|f| f.code == Code::OffloadInspectionIncomplete && f.what.contains("conntrack")),
            "{found:#?}"
        );
        assert!(!found.is_empty());
    }
}

/// Every construct of the shapes fixture, on both nftables versions: what
/// the forward chain's rules give once an earlier rule no longer accepts
/// established traffic.
#[test]
fn shapes_classify_as_designed() {
    let sc = scope(&["eth0"], &["lan0"]);
    for (text, sets) in [(SHAPES_117, SHAPES_SETS_117), (SHAPES_106, SHAPES_SETS_106)] {
        let mut r = parse(text);
        // Drop the established accepts and the vmaps (which end every
        // path) so that every rule is reached.
        for o in r["nftables"].as_array_mut().unwrap() {
            if let Some(e) = o.get_mut("rule").and_then(|r| r.get_mut("expr"))
                && (e.to_string().contains("established") || e.to_string().contains("vmap"))
            {
                *e = json!([{"counter": {"packets": 0, "bytes": 0}}]);
            }
        }
        let sets: Vec<Value> = sets.lines().map(parse).collect();
        let found = scan(
            &Inputs {
                ruleset: Some(&r),
                sets: &sets,
                ..Inputs::default()
            },
            &sc,
        );
        let has = |code: Code, what: &str| found.iter().any(|f| f.code == code && f.what.contains(what));
        crate::doc::testing::expect_code(&found, Code::OffloadNfqueue);
        crate::doc::testing::expect_code(&found, Code::OffloadEstablishedRule);
        crate::doc::testing::expect_code(&found, Code::OffloadMarkWrite);
        crate::doc::testing::expect_code(&found, Code::OffloadConntrackZone);
        assert!(has(Code::OffloadNfqueue, "NFQUEUE"), "{found:#?}");
        assert!(has(Code::OffloadEstablishedRule, "DSCP"));
        assert!(has(Code::OffloadEstablishedRule, "priority"));
        assert!(has(Code::OffloadEstablishedRule, "TTL"));
        assert!(has(Code::OffloadEstablishedRule, "drops some packets"));
        assert!(has(Code::OffloadEstablishedRule, "updates a set"));
        assert!(has(Code::OffloadMarkWrite, "packet mark"));
        assert!(has(Code::OffloadMarkWrite, "connection mark"));
        assert!(has(Code::OffloadInspectionIncomplete, "ct label set"));
        assert!(has(Code::ConntrackZoneUnsupported, "zone 1"));
        assert!(has(Code::OffloadConntrackZone, "computed"));
        assert!(!has(Code::OffloadChainPriority, ""));
        // The netdev chain at the flowtable's priority on `lo`: not listed
        // (1.1.7 shows its device; 1.0.6 does not, and it counts).
        let ingress = found.iter().any(|f| f.place == "netdev ing c");
        assert_eq!(ingress, text == SHAPES_106, "{found:#?}");
    }
}

/// O5: SYN-only rules with verdicts, MSS clamping or an anonymous limit
/// are no cause; a named limit or another effect is.
#[test]
fn syn_rules_follow_the_exception() {
    let sc = scope(&["eth0"], &["lan0"]);
    let rules = |exprs: Vec<Value>| -> Value {
        let mut objs = vec![
            json!({"table": {"family": "inet", "name": "t", "handle": 1}}),
            json!({"chain": {"family": "inet", "table": "t", "name": "f", "handle": 1, "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}),
            json!({"chain": {"family": "inet", "table": "t", "name": "synf", "handle": 2}}),
        ];
        for (i, e) in exprs.into_iter().enumerate() {
            let chain = if e.to_string().contains("\"in-synf\"") {
                "synf"
            } else {
                "f"
            };
            let e = serde_json::from_str::<Value>(&e.to_string().replace("\"in-synf\",", "")).unwrap();
            objs.push(json!({"rule": {"family": "inet", "table": "t", "chain": chain, "handle": i + 10, "expr": e}}));
        }
        json!({"nftables": objs})
    };
    let syn = json!({"match": {"op": "==", "left": {"&": [{"payload": {"protocol": "tcp", "field": "flags"}}, ["syn", "rst"]]}, "right": "syn"}});
    let r = rules(vec![
        json!([syn.clone(), {"mangle": {"key": {"tcp option": {"name": "maxseg", "field": "size"}}, "value": {"rt": {"key": "mtu"}}}}]),
        json!([syn.clone(), {"limit": {"rate": 10, "per": "second"}}, {"accept": null}]),
        json!([syn.clone(), {"drop": null}]),
        json!([syn.clone(), {"jump": {"target": "synf"}}]),
        json!(["in-synf", {"limit": {"rate": 25, "per": "second"}}, {"return": null}]),
        json!(["in-synf", {"drop": null}]),
    ]);
    let found = scan(
        &Inputs {
            ruleset: Some(&r),
            ..Inputs::default()
        },
        &sc,
    );
    assert_eq!(codes(&found), [], "{found:#?}");
    let r = rules(vec![
        json!([syn.clone(), {"limit": "named"}, {"drop": null}]),
        json!([syn.clone(), {"queue": {"num": 1}}]),
    ]);
    let found = scan(
        &Inputs {
            ruleset: Some(&r),
            ..Inputs::default()
        },
        &sc,
    );
    assert!(found.iter().any(|f| f.code == Code::OffloadNfqueue), "{found:#?}");
    assert!(
        found.iter().any(|f| f.code == Code::OffloadEstablishedRule),
        "{found:#?}"
    );
    // MSS clamping on every packet is a rewrite.
    let r = rules(vec![
        json!([{"mangle": {"key": {"tcp option": {"name": "maxseg", "field": "size"}}, "value": 1400}}]),
    ]);
    let found = scan(
        &Inputs {
            ruleset: Some(&r),
            ..Inputs::default()
        },
        &sc,
    );
    assert!(found.iter().any(|f| f.what.contains("MSS")), "{found:#?}");
}

/// Verdict maps split exactly by interface and state: after the shapes'
/// two interface maps nothing established is left (eth0's classes leave
/// through `goto c1`, lan0's are accepted or dropped).
#[test]
fn vmaps_split_exactly() {
    let sc = scope(&["eth0"], &["lan0"]);
    for (text, sets) in [(SHAPES_117, SHAPES_SETS_117), (SHAPES_106, SHAPES_SETS_106)] {
        let mut r = parse(text);
        let rules = r["nftables"].as_array_mut().unwrap();
        // Keep the forward chain's rules up to its second vmap, then a queue.
        let mut seen = 0;
        rules.retain(|o| {
            let Some(rule) = o.get("rule") else { return true };
            if rule["chain"] != "forw" {
                return true;
            }
            let keep = seen < 2;
            if rule["expr"].to_string().contains("vmap") && !rule["expr"].to_string().contains("state") {
                seen += 1;
            }
            keep
        });
        rules.push(json!({"rule": {"family": "inet", "table": "shapes", "chain": "forw", "handle": 99, "expr": [{"queue": {"num": 0}}]}}));
        let sets: Vec<Value> = sets.lines().map(parse).collect();
        let found = scan(
            &Inputs {
                ruleset: Some(&r),
                sets: &sets,
                ..Inputs::default()
            },
            &sc,
        );
        assert!(!found.iter().any(|f| f.code == Code::OffloadNfqueue), "{found:#?}");
        // Without the named map's elements the map is unreadable.
        let found = scan(
            &Inputs {
                ruleset: Some(&r),
                ..Inputs::default()
            },
            &sc,
        );
        assert!(
            found
                .iter()
                .any(|f| f.code == Code::OffloadInspectionIncomplete && f.what.contains("verdict map")),
            "{found:#?}"
        );
    }
}

/// A rate-limited accept before a drop, a limit only throttling a log, a
/// per-packet jump into a dropping chain (the taint of a path).
#[test]
fn per_packet_splits_taint_later_drops() {
    let sc = scope(&["eth0"], &["lan0"]);
    let chain = |policy: &str, rules: Vec<Value>| -> Value {
        let mut objs = vec![
            json!({"chain": {"family": "ip", "table": "t", "name": "f", "handle": 1, "type": "filter", "hook": "forward", "prio": 0, "policy": policy}}),
        ];
        objs.push(json!({"chain": {"family": "ip", "table": "t", "name": "x", "handle": 2}}));
        for (i, (c, e)) in rules
            .into_iter()
            .map(|r| (r[0].as_str().unwrap().to_owned(), r[1].clone()))
            .enumerate()
        {
            objs.push(json!({"rule": {"family": "ip", "table": "t", "chain": c, "handle": i + 10, "expr": e}}));
        }
        json!({"nftables": objs})
    };
    let run = |r: &Value| {
        scan(
            &Inputs {
                ruleset: Some(r),
                ..Inputs::default()
            },
            &sc,
        )
    };
    let limit = json!({"limit": {"rate": 10, "per": "second"}});
    // Throttled logging: nothing.
    assert_eq!(
        codes(&run(&chain("accept", vec![json!(["f", [limit, {"log": null}]])]))),
        []
    );
    // A limited accept, then the policy drop.
    let f = run(&chain("drop", vec![json!(["f", [limit, {"accept": null}]])]));
    assert!(f.iter().any(|f| f.rule == "policy drop"), "{f:#?}");
    // ... with the policy accept: nothing.
    assert_eq!(
        codes(&run(&chain("accept", vec![json!(["f", [limit, {"accept": null}]])]))),
        []
    );
    // A per-packet jump into a dropping chain.
    let len = json!({"match": {"op": ">", "left": {"meta": {"key": "length"}}, "right": 1000}});
    let f = run(&chain(
        "accept",
        vec![
            json!(["f", [len, {"jump": {"target": "x"}}]]),
            json!(["x", [{"drop": null}]]),
        ],
    ));
    assert!(f.iter().any(|f| f.place == "ip t x"), "{f:#?}");
    // An exact established accept first hides everything after it.
    let est = json!({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}});
    let f = run(&chain(
        "drop",
        vec![
            json!(["f", [est, {"accept": null}]]),
            json!(["f", [limit, {"accept": null}]]),
            json!(["f", [{"queue": {"num": 0}}]]),
        ],
    ));
    assert_eq!(codes(&f), []);
}

/// wg-quick's mangle rules: the overlay's own mark is exempt; with a
/// writer of that mark it is not.
#[test]
fn overlay_mark_is_exempt_without_writers() {
    let mut sc = scope(&["eth0"], &["lan0"]);
    sc.overlay_marks = vec![0xca6c];
    sc.field = 0x0000_0f00;
    let r = |extra: Option<Value>| -> Value {
        let mut objs = vec![
            json!({"chain": {"family": "ip", "table": "wg-quick-wg0", "name": "premangle", "handle": 1, "type": "filter", "hook": "prerouting", "prio": -150, "policy": "accept"}}),
            json!({"chain": {"family": "ip", "table": "wg-quick-wg0", "name": "postmangle", "handle": 2, "type": "filter", "hook": "postrouting", "prio": -150, "policy": "accept"}}),
            json!({"rule": {"family": "ip", "table": "wg-quick-wg0", "chain": "premangle", "handle": 3, "expr": [
                {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "udp"}},
                {"mangle": {"key": {"meta": {"key": "mark"}}, "value": {"ct": {"key": "mark"}}}}]}}),
            json!({"rule": {"family": "ip", "table": "wg-quick-wg0", "chain": "postmangle", "handle": 4, "expr": [
                {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "udp"}},
                {"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": 51820}},
                {"mangle": {"key": {"ct": {"key": "mark"}}, "value": {"meta": {"key": "mark"}}}}]}}),
        ];
        objs.extend(extra);
        json!({"nftables": objs})
    };
    let run = |r: &Value| {
        scan(
            &Inputs {
                ruleset: Some(r),
                ..Inputs::default()
            },
            &sc,
        )
    };
    assert_eq!(codes(&run(&r(None))), []);
    let writer = json!({"rule": {"family": "ip", "table": "wg-quick-wg0", "chain": "premangle", "handle": 5, "expr": [
        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}},
        {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 51820}}]}});
    let f = run(&r(Some(writer)));
    assert!(
        f.iter()
            .any(|f| f.code == Code::OffloadMarkWrite && f.place.ends_with("postmangle")),
        "{f:#?}"
    );
}

/// A nat chain and an output chain are never reached by established
/// forwarded traffic; a foreign chain at the offload chains' priority is
/// reported.
#[test]
fn skipped_chains_and_priority() {
    let sc = scope(&["eth0"], &["lan0"]);
    let r = json!({"nftables": [
        {"chain": {"family": "inet", "table": "t", "name": "n", "handle": 1, "type": "nat", "hook": "postrouting", "prio": 100, "policy": "accept"}},
        {"rule": {"family": "inet", "table": "t", "chain": "n", "handle": 2, "expr": [{"queue": {"num": 0}}]}},
        {"chain": {"family": "inet", "table": "t", "name": "o", "handle": 3, "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}},
        {"rule": {"family": "inet", "table": "t", "chain": "o", "handle": 4, "expr": [{"queue": {"num": 0}}]}},
        {"chain": {"family": "inet", "table": "t", "name": "late", "handle": 5, "type": "filter", "hook": "forward", "prio": 2147483647, "policy": "accept"}},
    ]});
    let f = scan(
        &Inputs {
            ruleset: Some(&r),
            ..Inputs::default()
        },
        &sc,
    );
    crate::doc::testing::expect_code(&f, Code::OffloadChainPriority);
    assert_eq!(
        f.iter().map(|f| f.code).collect::<Vec<_>>(),
        [Code::OffloadChainPriority],
        "{f:#?}"
    );
}

/// Owner O9: iptables-legacy's rules analysed like nftables', with their
/// own code.
#[test]
fn legacy_rules_are_analysed() {
    let sc = scope(&["eth0"], &["lan0", "docker0", "virbr0", "br-0a1b2c3d4e5f"]);
    let legacy: Vec<(String, String, Result<String, String>)> = ["filter", "mangle", "raw", "nat"]
        .iter()
        .map(|t| ("ip".to_owned(), (*t).to_owned(), Ok(DL_V4.to_owned())))
        .collect();
    let f = scan(
        &Inputs {
            legacy: &legacy,
            ..Inputs::default()
        },
        &sc,
    );
    assert_eq!(codes(&f), [], "{f:#?}");
    let text = "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -m conntrack --ctstate NEW -m limit --limit 3/min -j ACCEPT\n-A FORWARD -i lan0 -m limit --limit 3/min -j ACCEPT\n-A FORWARD -i lan0 -j NFQUEUE --queue-num 1\nCOMMIT\n";
    let legacy = vec![("ip".to_owned(), "filter".to_owned(), Ok(text.to_owned()))];
    let f = scan(
        &Inputs {
            legacy: &legacy,
            ..Inputs::default()
        },
        &sc,
    );
    crate::doc::testing::expect_code(&f, Code::OffloadIptablesLegacy);
    assert!(
        f.iter()
            .any(|f| f.code == Code::OffloadIptablesLegacy && f.rule == "policy drop"),
        "{f:#?}"
    );
    assert!(f.iter().any(|f| f.code == Code::OffloadNfqueue), "{f:#?}");
    let legacy = vec![(
        "ip".to_owned(),
        "filter".to_owned(),
        Err("permission denied".to_owned()),
    )];
    let f = scan(
        &Inputs {
            legacy: &legacy,
            ..Inputs::default()
        },
        &sc,
    );
    assert_eq!(
        f.iter().map(|f| f.code).collect::<Vec<_>>(),
        [Code::OffloadInspectionIncomplete]
    );
}

/// Mythos L12: a comment's text never hides a rule: an unquoted comment
/// that looks like an option, a quoted one, one holding a line break.
#[test]
fn comments_never_hide_a_legacy_rule() {
    let sc = scope(&["eth0"], &["lan0"]);
    for line in [
        "-A FORWARD -m comment --comment -i -m limit --limit 1/sec -j DROP",
        "-A FORWARD -m comment --comment \"-i\" -m limit --limit 1/sec -j DROP",
        "-A FORWARD -m comment --comment \"a\nb -A x\" -m limit --limit 1/sec -j DROP",
        "-A FORWARD -i -m limit --limit 1/sec -j DROP",
    ] {
        let text = format!("*filter\n:FORWARD ACCEPT [0:0]\n{line}\nCOMMIT\n");
        let legacy = vec![("ip".to_owned(), "filter".to_owned(), Ok(text))];
        let f = scan(
            &Inputs {
                legacy: &legacy,
                ..Inputs::default()
            },
            &sc,
        );
        assert!(
            f.iter().any(|f| f.code == Code::OffloadIptablesLegacy),
            "{line:?}: {f:#?}"
        );
    }
}

/// Owner O8 and FR-OFL-7: bridge filtering on a listed bridge, by ebtables
/// or an nftables bridge table, suspends that bridge only.
#[test]
fn bridge_filtering_names_its_bridge() {
    let mut sc = scope(&["eth0"], &["br0", "br1"]);
    sc.bridges
        .insert("br0".into(), ["veth0".to_owned(), "veth1".to_owned()].into());
    sc.bridges.insert("br1".into(), ["tap0".to_owned()].into());
    let listing = "Bridge table: filter\n\nBridge chain: INPUT, entries: 0, policy: ACCEPT\n\nBridge chain: FORWARD, entries: 1, policy: ACCEPT\n-i veth+ -j DROP \n\nBridge chain: OUTPUT, entries: 0, policy: ACCEPT\n";
    let eb = vec![("filter".to_owned(), Ok(listing.to_owned()))];
    let f = scan(
        &Inputs {
            ebtables: &eb,
            ..Inputs::default()
        },
        &sc,
    );
    assert_eq!(
        f.iter().map(|f| (f.code, f.interface.clone())).collect::<Vec<_>>(),
        [(Code::OffloadBridgeFilter, Some("br0".to_owned()))],
        "{f:#?}"
    );
    let r = json!({"nftables": [
        {"chain": {"family": "bridge", "table": "b", "name": "i", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
        {"rule": {"family": "bridge", "table": "b", "chain": "i", "handle": 2, "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "ibrname"}}, "right": "br1"}}, {"drop": null}]}},
    ]});
    let f = scan(
        &Inputs {
            ruleset: Some(&r),
            ..Inputs::default()
        },
        &sc,
    );
    assert_eq!(
        f.iter().map(|f| (f.code, f.interface.clone())).collect::<Vec<_>>(),
        [(Code::OffloadBridgeFilter, Some("br1".to_owned()))],
        "{f:#?}"
    );
}

/// Misaligned iptables-nft-save lines leave the options unread.
#[test]
fn misaligned_saves_are_not_used() {
    let sc = scope(&["eth0"], &["docker0"]);
    let r = parse(DL_117);
    // A line missing in the save: counts differ.
    let short = DL_V4.replacen("-A DOCKER-CT -o docker0", "-A DOCKER-XX -o docker0", 1);
    let saved = vec![("ip".to_owned(), "filter".to_owned(), Ok(short))];
    let f = scan(
        &Inputs {
            ruleset: Some(&r),
            nft_saved: &saved,
            ..Inputs::default()
        },
        &sc,
    );
    assert!(f.iter().any(|f| f.code == Code::OffloadInspectionIncomplete), "{f:#?}");
}

/// Codex PK11B-T33: before conntrack's prerouting hook an established
/// connection's packet reads `invalid`, so an established accept there
/// hides nothing.
#[test]
fn state_before_conntrack_reads_invalid() {
    let sc = scope(&["eth0"], &["lan0"]);
    let est = json!({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}});
    for (prio, queued) in [(-300, true), (-150, false)] {
        let r = json!({"nftables": [
            {"chain": {"family": "inet", "table": "t", "name": "raw", "handle": 1, "type": "filter", "hook": "prerouting", "prio": prio, "policy": "accept"}},
            {"rule": {"family": "inet", "table": "t", "chain": "raw", "handle": 2, "expr": [est.clone(), {"accept": null}]}},
            {"rule": {"family": "inet", "table": "t", "chain": "raw", "handle": 3, "expr": [{"queue": {"num": 0}}]}},
        ]});
        let f = scan(
            &Inputs {
                ruleset: Some(&r),
                ..Inputs::default()
            },
            &sc,
        );
        assert_eq!(
            f.iter().any(|f| f.code == Code::OffloadNfqueue),
            queued,
            "{prio}: {f:#?}"
        );
    }
}

/// Codex PK11B-T36: an ingress chain on an accelerated device at the
/// flowtable's priority suspends whatever its rules; one on another
/// device or earlier does not.
#[test]
fn ingress_chains_at_the_flowtable_priority() {
    let sc = scope(&["eth0"], &["lan0"]);
    for (dev, prio, found) in [
        ("eth0", 2147483647, true),
        ("eth9", 2147483647, false),
        ("eth0", 0, false),
    ] {
        let r = json!({"nftables": [
            {"chain": {"family": "netdev", "table": "n", "name": "i", "handle": 1, "dev": dev, "type": "filter", "hook": "ingress", "prio": prio, "policy": "accept"}},
        ]});
        let f = scan(
            &Inputs {
                ruleset: Some(&r),
                ..Inputs::default()
            },
            &sc,
        );
        assert_eq!(
            f.iter().any(|f| f.code == Code::OffloadEstablishedRule),
            found,
            "{dev} {prio}: {f:#?}"
        );
    }
}

/// Codex PK11B-T35: CHECKSUM fills checksums; only libvirt's DHCP rule is
/// exempt.
#[test]
fn checksum_is_a_rewrite_except_for_dhcp_replies() {
    let sc = scope(&["eth0"], &["virbr0"]);
    for (port, found) in [(68, false), (53, true)] {
        let r = json!({"nftables": [
            {"chain": {"family": "ip", "table": "mangle", "name": "POSTROUTING", "handle": 1, "type": "filter", "hook": "postrouting", "prio": -150, "policy": "accept"}},
            {"rule": {"family": "ip", "table": "mangle", "chain": "POSTROUTING", "handle": 2, "expr": [
                {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "virbr0"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": port}},
                {"xt": {"type": "target", "name": "CHECKSUM"}}]}},
        ]});
        let f = scan(
            &Inputs {
                ruleset: Some(&r),
                ..Inputs::default()
            },
            &sc,
        );
        assert_eq!(f.iter().any(|f| f.what.contains("checksums")), found, "{port}: {f:#?}");
    }
}

/// Codex PK11B-T37: an interface vmap's misses continue.
#[test]
fn vmap_misses_continue() {
    let sc = scope(&["eth0"], &["lan0"]);
    let r = json!({"nftables": [
        {"chain": {"family": "inet", "table": "t", "name": "f", "handle": 1, "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}},
        {"rule": {"family": "inet", "table": "t", "chain": "f", "handle": 2, "expr": [
            {"vmap": {"key": {"meta": {"key": "oifname"}}, "data": {"set": [["eth0", {"accept": null}]]}}}]}},
        {"rule": {"family": "inet", "table": "t", "chain": "f", "handle": 3, "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "lan0"}}, {"queue": {"num": 0}}]}},
        {"rule": {"family": "inet", "table": "t", "chain": "f", "handle": 4, "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "eth0"}},
            {"mangle": {"key": {"payload": {"protocol": "ip", "field": "dscp"}}, "value": 8}}]}},
    ]});
    let f = scan(
        &Inputs {
            ruleset: Some(&r),
            ..Inputs::default()
        },
        &sc,
    );
    assert_eq!(
        f.iter().map(|f| f.code).collect::<Vec<_>>(),
        [Code::OffloadNfqueue],
        "{f:#?}"
    );
}

/// A throttled log before a dropping policy splits nothing (Codex
/// PK11B-T38's "logging only").
#[test]
fn throttled_log_before_a_drop_policy() {
    let sc = scope(&["eth0"], &["lan0"]);
    let r = json!({"nftables": [
        {"chain": {"family": "inet", "table": "t", "name": "f", "handle": 1, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
        {"rule": {"family": "inet", "table": "t", "chain": "f", "handle": 2, "expr": [
            {"limit": {"rate": 3, "per": "minute"}}, {"log": {"prefix": "x"}}]}},
    ]});
    let f = scan(
        &Inputs {
            ruleset: Some(&r),
            ..Inputs::default()
        },
        &sc,
    );
    assert_eq!(codes(&f), [], "{f:#?}");
}

/// One forward chain of an `inet` table with `rules`, policy `policy`,
/// and `extra` objects (sets, chains).
fn forward(policy: &str, rules: Vec<Value>, extra: Vec<Value>) -> Value {
    let mut objs = vec![
        json!({"chain": {"family": "inet", "table": "t", "name": "f", "handle": 1, "type": "filter", "hook": "forward", "prio": 0, "policy": policy}}),
    ];
    objs.extend(extra);
    for (i, e) in rules.into_iter().enumerate() {
        objs.push(json!({"rule": {"family": "inet", "table": "t", "chain": "f", "handle": i + 10, "expr": e}}));
    }
    json!({"nftables": objs})
}

fn run(r: &Value, sc: &Scope) -> Vec<Found> {
    scan(
        &Inputs {
            ruleset: Some(r),
            ..Inputs::default()
        },
        sc,
    )
}

/// Codex PK11B-T39 to T44: per-packet maps, base-chain returns, named sets
/// of other types, compound expressions, IPv6 zones, unread mark writers.
#[test]
fn codex_round_two_cases() {
    let sc = scope(&["eth0"], &["lan0"]);
    let limit = json!({"limit": {"rate": 1, "per": "second"}});
    // T39: a limited interface map, then a drop.
    let r = forward(
        "accept",
        vec![
            json!([limit, {"vmap": {"key": {"meta": {"key": "oifname"}}, "data": {"set": [["eth0", {"accept": null}]]}}}]),
            json!([{"drop": null}]),
        ],
        vec![],
    );
    assert!(
        run(&r, &sc).iter().any(|f| f.code == Code::OffloadEstablishedRule),
        "T39"
    );
    // T39: a map that changes with traffic.
    let r = forward(
        "accept",
        vec![json!([{"vmap": {"key": {"payload": {"protocol": "ip", "field": "saddr"}}, "data": "@dyn"}}])],
        vec![
            json!({"map": {"family": "inet", "table": "t", "name": "dyn", "type": "ipv4_addr", "map": "verdict", "flags": ["timeout"]}}),
        ],
    );
    let sets = vec![
        json!({"nftables": [{"map": {"family": "inet", "table": "t", "name": "dyn", "elem": [["10.0.0.1", {"drop": null}]]}}]}),
    ];
    let f = scan(
        &Inputs {
            ruleset: Some(&r),
            sets: &sets,
            ..Inputs::default()
        },
        &sc,
    );
    assert!(
        f.iter().any(|f| f.code == Code::OffloadEstablishedRule),
        "T39 map: {f:#?}"
    );
    // T40: a limited return from a base chain whose policy drops.
    let r = forward(
        "drop",
        vec![json!([limit, {"return": null}]), json!([{"accept": null}])],
        vec![],
    );
    assert!(run(&r, &sc).iter().any(|f| f.rule == "policy drop"), "T40");
    // T41: a protocol set compared by name.
    let r = forward(
        "accept",
        vec![
            json!([{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "@protos"}}, {"queue": {"num": 0}}]),
        ],
        vec![json!({"set": {"family": "inet", "table": "t", "name": "protos", "type": "inet_proto"}})],
    );
    assert!(run(&r, &sc).iter().any(|f| f.code == Code::OffloadNfqueue), "T41");
    // T42: a masked TTL.
    let r = forward(
        "accept",
        vec![
            json!([{"match": {"op": "==", "left": {"&": [{"payload": {"protocol": "ip", "field": "ttl"}}, 1]}, "right": 0}}, {"drop": null}]),
        ],
        vec![],
    );
    assert!(
        run(&r, &sc).iter().any(|f| f.code == Code::OffloadEstablishedRule),
        "T42"
    );
    // T43: an IPv6 zone.
    let r = forward(
        "accept",
        vec![
            json!([{"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv6"}}, {"mangle": {"key": {"ct": {"key": "zone"}}, "value": 1}}]),
        ],
        vec![],
    );
    assert!(
        run(&r, &sc).iter().any(|f| f.code == Code::ConntrackZoneUnsupported),
        "T43"
    );
}

/// Codex PK11B-T44: an unread MARK target and a partial MARK update are
/// possible writers of an overlay's mark.
#[test]
fn unread_and_partial_writers_end_the_exemption() {
    let mut sc = scope(&["eth0"], &["lan0"]);
    sc.overlay_marks = vec![0xca6c];
    sc.field = 0x0000_0f00;
    let post = json!({"rule": {"family": "ip", "table": "w", "chain": "post", "handle": 4, "expr": [
        {"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": 51820}}, {"queue": {"num": 0}}]}});
    let base = |extra: Value| {
        json!({"nftables": [
            {"chain": {"family": "ip", "table": "w", "name": "post", "handle": 1, "type": "filter", "hook": "postrouting", "prio": 0, "policy": "accept"}},
            {"chain": {"family": "ip", "table": "w", "name": "o", "handle": 2, "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}},
            post.clone(),
            extra,
        ]})
    };
    let quiet =
        base(json!({"rule": {"family": "ip", "table": "w", "chain": "o", "handle": 5, "expr": [{"counter": null}]}}));
    assert!(!run(&quiet, &sc).iter().any(|f| f.code == Code::OffloadNfqueue));
    let unread = base(
        json!({"rule": {"family": "ip", "table": "w", "chain": "o", "handle": 5, "expr": [{"xt": {"type": "target", "name": "MARK"}}]}}),
    );
    assert!(
        run(&unread, &sc).iter().any(|f| f.code == Code::OffloadNfqueue),
        "unread MARK"
    );
    let text = "*mangle\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT -j MARK --set-xmark 0xca6c/0xffff\nCOMMIT\n";
    let legacy = vec![("ip".to_owned(), "mangle".to_owned(), Ok(text.to_owned()))];
    let r =
        base(json!({"rule": {"family": "ip", "table": "w", "chain": "o", "handle": 5, "expr": [{"counter": null}]}}));
    let f = scan(
        &Inputs {
            ruleset: Some(&r),
            legacy: &legacy,
            ..Inputs::default()
        },
        &sc,
    );
    assert!(f.iter().any(|f| f.code == Code::OffloadNfqueue), "partial MARK: {f:#?}");
}

/// Codex PK11B-T51, T52: index-keyed maps split nothing; a drop entry
/// counts only when the reached classes select it.
#[test]
fn codex_round_three_cases() {
    let sc = scope(&["eth0"], &["lan0"]);
    let limit = json!({"limit": {"rate": 1, "per": "second"}});
    let r = forward(
        "accept",
        vec![
            json!([limit, {"vmap": {"key": {"meta": {"key": "oifname"}}, "data": {"set": [["unconfigured", {"drop": null}], ["eth0", {"accept": null}]]}}}]),
        ],
        vec![],
    );
    assert_eq!(codes(&run(&r, &sc)), [], "T52");
    let r = forward(
        "accept",
        vec![json!([{"vmap": {"key": {"meta": {"key": "oif"}}, "data": {"set": [[3, {"jump": {"target": "q"}}]]}}}])],
        vec![
            json!({"chain": {"family": "inet", "table": "t", "name": "q", "handle": 2}}),
            json!({"rule": {"family": "inet", "table": "t", "chain": "q", "handle": 3, "expr": [{"queue": {"num": 0}}]}}),
        ],
    );
    assert!(run(&r, &sc).iter().any(|f| f.code == Code::OffloadNfqueue), "T51");
}

/// Codex PK11B-T54: a SYN rule's map drop is exempt after an anonymous
/// limit, not after a named one.
#[test]
fn syn_map_drops_follow_the_exception() {
    let sc = scope(&["eth0"], &["lan0"]);
    let syn = json!({"match": {"op": "==", "left": {"&": [{"payload": {"protocol": "tcp", "field": "flags"}}, ["syn", "rst"]]}, "right": "syn"}});
    let vmap = json!({"vmap": {"key": {"meta": {"key": "oifname"}}, "data": {"set": [["eth0", {"drop": null}]]}}});
    for (limit, found) in [
        (json!({"limit": {"rate": 1, "per": "second"}}), false),
        (json!({"limit": "named"}), true),
    ] {
        let r = forward("accept", vec![json!([syn.clone(), limit, vmap.clone()])], vec![]);
        assert_eq!(
            run(&r, &sc).iter().any(|f| f.code == Code::OffloadEstablishedRule),
            found,
            "{r}"
        );
    }
}

/// FR-OFL-8's validation corpus (design note 11 D15): what each common
/// product's rules give, as the daemon reads them (`nft -j -t list ruleset`,
/// the named sets and maps `json::wanted` asks for, the iptables-nft tables
/// one by one), on both nftables versions. Fixtures from
/// `tests/scan/d15/`, each with its source.
mod d15 {
    use super::*;

    pub(super) struct Fixture {
        pub source: String,
        pub ruleset: Value,
        sets: Vec<Value>,
        saves: Vec<(String, String, Result<String, String>)>,
        /// The kernel's dumps of iptables-nft's tables and the generation
        /// read before the listings, where captured.
        pub dumps: Option<(u32, Vec<Dump>)>,
    }

    /// One table's dump: (family, table, datagrams).
    pub(super) type Dump = (String, String, Vec<Vec<u8>>);

    pub(super) fn load(text: &str) -> Fixture {
        let mut v = parse(text);
        let sets = v["sets"].as_array().cloned().unwrap_or_default();
        let saves = v["saves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                let text = s[3].as_str().unwrap().to_owned();
                (
                    s[0].as_str().unwrap().to_owned(),
                    s[1].as_str().unwrap().to_owned(),
                    if s[2].as_bool().unwrap() { Ok(text) } else { Err(text) },
                )
            })
            .collect();
        let dumps = v["dumps"].as_array().map(|d| {
            let hex = |h: &str| {
                (0..h.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                    .collect()
            };
            let generation = u32::try_from(v["generation"].as_u64().unwrap()).unwrap();
            let tables = d
                .iter()
                .map(|x| {
                    let datagrams = x[2]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|h| hex(h.as_str().unwrap()))
                        .collect();
                    (
                        x[0].as_str().unwrap().to_owned(),
                        x[1].as_str().unwrap().to_owned(),
                        datagrams,
                    )
                })
                .collect();
            (generation, tables)
        });
        Fixture {
            source: v["source"].as_str().unwrap().to_owned(),
            ruleset: v["ruleset"].take(),
            sets,
            saves,
            dumps,
        }
    }

    /// Without the kernel's dumps: the scan before PolyWAN read them.
    pub(super) fn without_dumps(mut f: Fixture) -> Fixture {
        f.dumps = None;
        f
    }

    /// The scan as the daemon runs it: only what `json::wanted` asks for.
    pub(super) fn run(f: &Fixture, sc: &Scope) -> Vec<Found> {
        let w = json::wanted(&f.ruleset);
        let sets: Vec<Value> = f
            .sets
            .iter()
            .filter(|l| {
                l["nftables"].as_array().unwrap().iter().any(|o| {
                    ["set", "map"].iter().any(|k| {
                        let s = &o[*k];
                        w.sets
                            .iter()
                            .any(|(fam, t, n, _)| s["family"] == *fam && s["table"] == *t && s["name"] == *n)
                    })
                })
            })
            .cloned()
            .collect();
        let saves: Vec<_> = f
            .saves
            .iter()
            .filter(|(fam, t, _)| w.saves.contains(&(fam.clone(), t.clone())))
            .cloned()
            .collect();
        // The kernel's reading of each table the save did not list, as
        // `nftctl::scan_sources` does it.
        let kernel: Vec<_> = saves
            .iter()
            .filter(|(_, t, r)| !r.as_ref().is_ok_and(|text| save::parse(text).contains_key(t)))
            .filter_map(|(fam, t, _)| {
                let (generation, dumps) = f.dumps.as_ref()?;
                let (_, _, d) = dumps.iter().find(|(f2, t2, _)| f2 == fam && t2 == t)?;
                let read = crate::netlink::nftables::table_xt(d, *generation).map_err(|e| e.to_string());
                Some((fam.clone(), t.clone(), read))
            })
            .collect();
        scan(
            &Inputs {
                ruleset: Some(&f.ruleset),
                sets: &sets,
                nft_saved: &saves,
                nft_kernel: &kernel,
                ..Inputs::default()
            },
            sc,
        )
    }

    /// `scope` with declared overlays, as `offload::scan_scope` builds it:
    /// their transport marks only (an overlay is no configured interface of
    /// the scan, Codex PK11B-T74).
    pub(super) fn with_overlays(mut sc: Scope, marks: &[u32]) -> Scope {
        sc.overlay_marks = marks.to_vec();
        sc
    }

    macro_rules! fixture {
        ($name:literal) => {
            [
                include_str!(concat!("../../../tests/scan/d15/", $name, "-1.0.6.json")),
                include_str!(concat!("../../../tests/scan/d15/", $name, "-1.1.7.json")),
            ]
        };
    }
    pub(super) use fixture;
}

/// FR-OFL-8's validation: the default rulesets of firewalld (its default
/// zone, and a router's external and internal zones with a forwarding
/// policy), ufw (enabled, and with routed traffic allowed), the default of
/// nftables.service, OpenWrt's fw4, Tailscale (both firewall modes, its
/// overlay declared) and a declared wg-quick full tunnel leave offload
/// active without warnings, on both nftables versions; Docker's is
/// `docker_and_libvirt_are_clean`.
#[test]
fn common_rulesets_are_clean() {
    use d15::*;
    let routerish = |up: &[&str], down: &[&str]| scope(up, down);
    let tailscale = || with_overlays(routerish(&["wana", "wanb", "ppp0"], &["lan"]), &[0x8_0000]);
    let mut owrt = routerish(&["eth1"], &["br-lan"]);
    owrt.bridges.insert("br-lan".into(), ["eth0".to_owned()].into());
    owrt.devices.insert("eth0".into());
    let cases: Vec<([&str; 2], Scope)> = vec![
        (fixture!("nftables-service"), routerish(&["eth0"], &["lan0"])),
        (
            fixture!("wg-quick"),
            with_overlays(routerish(&["eth0"], &["lan0"]), &[0xca6c]),
        ),
        (fixture!("tailscale-nftables"), tailscale()),
        (fixture!("tailscale-iptables"), tailscale()),
        (fixture!("fwd-default"), routerish(&["eth0"], &["eth1"])),
        (fixture!("fwd-router"), routerish(&["eth0"], &["eth1"])),
        (fixture!("ufw-default"), routerish(&["eth0"], &["eth1"])),
        (fixture!("ufw-router"), routerish(&["eth0"], &["eth1"])),
        (fixture!("owrt"), owrt),
    ];
    for (texts, mut sc) in cases {
        // The default field (FR-MARK-1).
        sc.field = 0xff00_0000;
        for text in texts {
            let f = load(text);
            let found = run(&f, &sc);
            assert_eq!(codes(&found), [], "{}: {found:#?}", f.source);
        }
    }
}

/// Owner (2026-11-03): a drop or reject of RH0 packets alone is no cause,
/// natively (`rt type 0`) and through iptables (`-m rt --rt-type 0`); any
/// other routing-header match, or another effect, still is.
#[test]
fn rh0_drops_are_no_cause() {
    let sc = scope(&["eth0"], &["lan0"]);
    let rt = |op: &str, v: u64| json!({"match": {"op": op, "left": {"exthdr": {"name": "rt", "field": "type"}}, "right": v}});
    let est = json!({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}});
    let rules = |first: Vec<Value>| {
        forward(
            "accept",
            vec![
                Value::Array(first),
                Value::Array(vec![est.clone(), json!({"accept": null})]),
            ],
            vec![],
        )
    };
    let established = |found: &[Found]| found.iter().filter(|f| f.code == Code::OffloadEstablishedRule).count();
    for exempt in [
        vec![rt("==", 0), json!({"drop": null})],
        vec![
            rt("==", 0),
            json!({"counter": {"packets": 0, "bytes": 0}}),
            json!({"reject": null}),
        ],
    ] {
        let found = run(&rules(exempt.clone()), &sc);
        assert_eq!(codes(&found), [], "{exempt:?}: {found:#?}");
    }
    for cause in [
        vec![rt("==", 2), json!({"drop": null})],
        vec![rt("!=", 0), json!({"drop": null})],
        vec![
            rt("==", 0),
            json!({"match": {"op": "==", "left": {"meta": {"key": "length"}}, "right": 100}}),
            json!({"drop": null}),
        ],
    ] {
        let found = run(&rules(cause.clone()), &sc);
        assert_eq!(established(&found), 1, "{cause:?}: {found:#?}");
    }
    // Codex PK11B-T72: a path only some packets take stays a cause.
    let length = json!({"match": {"op": "==", "left": {"meta": {"key": "length"}}, "right": 100}});
    let tainted = forward(
        "accept",
        vec![
            Value::Array(vec![length, json!({"jump": {"target": "rh"}})]),
            Value::Array(vec![est.clone(), json!({"accept": null})]),
        ],
        vec![
            json!({"chain": {"family": "inet", "table": "t", "name": "rh", "handle": 2}}),
            json!({"rule": {"family": "inet", "table": "t", "chain": "rh", "handle": 30, "expr": [rt("==", 0), {"drop": null}]}}),
        ],
    );
    assert!(established(&run(&tainted, &sc)) >= 1, "{:#?}", run(&tainted, &sc));
    // Codex PK11B-T73: effects other than observation are no exemption.
    let notrack = rules(vec![rt("==", 0), json!({"notrack": null}), json!({"drop": null})]);
    assert_eq!(established(&run(&notrack, &sc)), 1, "{:#?}", run(&notrack, &sc));
    // iptables, as ufw writes it, then variants.
    let legacy = |rule: &str| {
        let text = format!(
            "*filter\n:FORWARD ACCEPT [0:0]\n{rule}\n-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\nCOMMIT\n"
        );
        let legacy = vec![("ip6".to_owned(), "filter".to_owned(), Ok(text))];
        scan(
            &Inputs {
                legacy: &legacy,
                ..Inputs::default()
            },
            &sc,
        )
    };
    for rule in [
        "-A FORWARD -m rt --rt-type 0 -j DROP",
        "-A FORWARD -i lan0 -m rt --rt-type 0 -j REJECT",
    ] {
        assert_eq!(codes(&legacy(rule)), [], "{rule}");
    }
    for rule in [
        "-A FORWARD -m rt ! --rt-type 0 -j DROP",
        "-A FORWARD -m rt --rt-type 0 --rt-segsleft 0 -j DROP",
        "-A FORWARD -m rt --rt-type 2 -j DROP",
        "-A FORWARD -m rt --rt-type 0 -j MARK --set-xmark 0x1/0xff",
    ] {
        assert!(!legacy(rule).is_empty(), "{rule}");
    }
}

/// Docker beside Tailscale (Tailscale 1.104.1, Docker 29): in its `auto`
/// mode, the default, tailscaled chooses nftables although Docker's
/// iptables-nft rules are there, and writes native rules into their `ip
/// filter` table, which `iptables-nft-save` then cannot list; the options
/// of Docker's conntrack match are not in its output. In its iptables mode
/// the host is clean. Owner (2026-11-03): PolyWAN reads the options it needs
/// from the kernel when the listing fails: clean in every mode; without the
/// kernel's dumps, the warning it gave before (`offload_inspection_incomplete`).
#[test]
fn docker_beside_tailscale() {
    use d15::*;
    let mut sc = with_overlays(scope(&["wana", "wanb", "ppp0"], &["lan", "docker0"]), &[0x8_0000]);
    sc.field = 0xff00_0000;
    for (texts, listed) in [
        (fixture!("tailscale-nftables-docker-after"), false),
        (fixture!("tailscale-auto-docker-before"), false),
        (fixture!("tailscale-iptables-docker-before"), true),
    ] {
        for text in texts {
            let f = load(text);
            assert!(f.dumps.is_some(), "{}", f.source);
            let found = run(&f, &sc);
            assert_eq!(codes(&found), [], "{}: {found:#?}", f.source);
            let f = without_dumps(f);
            let found = run(&f, &sc);
            if listed {
                assert_eq!(codes(&found), [], "{}: {found:#?}", f.source);
            } else {
                assert!(
                    !found.is_empty()
                        && found
                            .iter()
                            .all(|x| x.code == Code::OffloadInspectionIncomplete && x.place == "ip filter DOCKER-CT"),
                    "{}: {found:#?}",
                    f.source
                );
            }
        }
    }
}

/// The kernel's structures of iptables-nft's `xt` expressions (owner,
/// 2026-11-03), built field by field at the offsets measured with clang for
/// x86_64, aarch64 and armv7: each means what `iptables-save`'s options for
/// it mean (iptables 1.8.11's `*_save` functions).
mod xt_options {
    use super::*;
    use crate::netlink::nftables::Xt;

    fn xt(target: bool, name: &str, revision: u32, len: usize, fields: &[(usize, Vec<u8>)]) -> Xt {
        let mut info = vec![0u8; len];
        for (at, bytes) in fields {
            info[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
        Xt {
            target,
            name: name.to_owned(),
            revision,
            info,
        }
    }

    fn b16(v: u16) -> Vec<u8> {
        v.to_ne_bytes().to_vec()
    }

    fn b32(v: u32) -> Vec<u8> {
        v.to_ne_bytes().to_vec()
    }

    /// The meaning of the first module or target `name` of a saved line.
    fn saved(target: bool, name: &str, line: &str) -> Vec<json::Item> {
        let text = format!("*filter\n:FORWARD ACCEPT [0:0]\n-A FORWARD {line}\nCOMMIT\n");
        let tables = save::parse(&text);
        tables["filter"].chains["FORWARD"][0]
            .module(target, name, 0)
            .unwrap_or_else(|| panic!("{line}: no {name}"))
    }

    const ESTABLISHED: u16 = 1 << 1;
    const RELATED: u16 = 1 << 2;
    const INVALID: u16 = 1;
    const NEW: u16 = 1 << 3;

    /// (kernel expression, saved line, module name in the line).
    fn cases() -> Vec<(Xt, &'static str, &'static str)> {
        let ct3 = |flags: u16, inv: u16, state: u16| {
            xt(
                false,
                "conntrack",
                3,
                168,
                &[(146, b16(flags)), (148, b16(inv)), (150, b16(state))],
            )
        };
        vec![
            (
                ct3(1, 0, RELATED | ESTABLISHED),
                "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                "conntrack",
            ),
            (
                ct3(1 | 1 << 7, 1, INVALID),
                "-m conntrack ! --ctstate INVALID --ctexpire 10:20 -j ACCEPT",
                "conntrack",
            ),
            (
                ct3(1 | 1 << 9, 0, NEW),
                "-m conntrack --ctstate NEW --ctorigdstport 1000:2000 -j ACCEPT",
                "conntrack",
            ),
            (
                ct3(1 | 1 << 13, 0, ESTABLISHED),
                "-m state --state ESTABLISHED -j ACCEPT",
                "state",
            ),
            (
                ct3(1 << 12, 1 << 12, 0),
                "-m conntrack --ctdir REPLY -j ACCEPT",
                "conntrack",
            ),
            (
                xt(false, "conntrack", 2, 160, &[(146, b16(1)), (150, b16(ESTABLISHED))]),
                "-m conntrack --ctstate ESTABLISHED -j ACCEPT",
                "conntrack",
            ),
            (
                xt(
                    false,
                    "conntrack",
                    1,
                    152,
                    &[(146, b16(1)), (148, b16(1)), (150, vec![INVALID as u8])],
                ),
                "-m conntrack ! --ctstate INVALID -j ACCEPT",
                "conntrack",
            ),
            (
                xt(false, "state", 0, 8, &[(0, b32(u32::from(INVALID | ESTABLISHED)))]),
                "-m state --state INVALID,ESTABLISHED -j ACCEPT",
                "state",
            ),
            (
                xt(false, "mark", 1, 16, &[(0, b32(0x10)), (4, b32(0xff))]),
                "-m mark --mark 0x10/0xff -j ACCEPT",
                "mark",
            ),
            (
                xt(
                    false,
                    "mark",
                    1,
                    16,
                    &[(0, b32(0x10)), (4, b32(u32::MAX)), (8, vec![1])],
                ),
                "-m mark ! --mark 0x10 -j ACCEPT",
                "mark",
            ),
            (
                xt(false, "tcp", 0, 16, &[(2, b16(u16::MAX)), (4, b16(22)), (6, b16(22))]),
                "-p tcp -m tcp --dport 22 -j ACCEPT",
                "tcp",
            ),
            (
                xt(
                    false,
                    "tcp",
                    0,
                    16,
                    &[(2, b16(u16::MAX)), (6, b16(u16::MAX)), (9, vec![0x17, 0x02])],
                ),
                "-p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT",
                "tcp",
            ),
            (
                xt(
                    false,
                    "tcp",
                    0,
                    16,
                    &[(2, b16(u16::MAX)), (6, b16(u16::MAX)), (9, vec![0x06, 0x02, 0x04])],
                ),
                "-p tcp -m tcp ! --tcp-flags SYN,RST SYN -j ACCEPT",
                "tcp",
            ),
            (
                xt(
                    false,
                    "tcp",
                    0,
                    16,
                    &[(2, b16(u16::MAX)), (4, b16(22)), (6, b16(22)), (8, vec![2])],
                ),
                "-p tcp -m tcp --dport 22 --tcp-option 2 -j ACCEPT",
                "tcp",
            ),
            (
                xt(false, "rt", 0, 280, &[(8, b32(u32::MAX)), (16, vec![1])]),
                "-m rt --rt-type 0 -j DROP",
                "rt",
            ),
            (
                xt(false, "rt", 0, 280, &[(4, b32(1)), (8, b32(1)), (16, vec![1])]),
                "-m rt --rt-type 0 --rt-segsleft 1 -j DROP",
                "rt",
            ),
            (
                xt(false, "rt", 0, 280, &[(8, b32(u32::MAX)), (16, vec![1, 1])]),
                "-m rt ! --rt-type 0 -j DROP",
                "rt",
            ),
            (
                xt(
                    false,
                    "rt",
                    0,
                    280,
                    &[(8, b32(u32::MAX)), (16, vec![1]), (276, vec![1])],
                ),
                "-m rt --rt-type 0 --rt-0-addrs ::1 -j DROP",
                "rt",
            ),
            (
                xt(true, "MARK", 2, 8, &[(0, b32(1)), (4, b32(u32::MAX))]),
                "-j MARK --set-xmark 0x1/0xffffffff",
                "MARK",
            ),
            (
                xt(true, "MARK", 2, 8, &[(0, b32(1)), (4, b32(0xf))]),
                "-j MARK --set-xmark 0x1/0xf",
                "MARK",
            ),
            (
                xt(
                    true,
                    "CONNMARK",
                    2,
                    16,
                    &[(4, b32(u32::MAX)), (8, b32(u32::MAX)), (14, vec![1])],
                ),
                "-j CONNMARK --save-mark --nfmask 0xffffffff --ctmask 0xffffffff",
                "CONNMARK",
            ),
            (
                xt(
                    true,
                    "CONNMARK",
                    2,
                    16,
                    &[(4, b32(0xff)), (8, b32(0xff)), (14, vec![2])],
                ),
                "-j CONNMARK --restore-mark --nfmask 0xff --ctmask 0xff",
                "CONNMARK",
            ),
            (
                xt(true, "CONNMARK", 2, 16, &[(0, b32(5)), (4, b32(u32::MAX))]),
                "-j CONNMARK --set-xmark 0x5/0xffffffff",
                "CONNMARK",
            ),
            (
                xt(
                    true,
                    "CONNMARK",
                    2,
                    16,
                    &[(0, b32(5)), (4, b32(u32::MAX)), (13, vec![4])],
                ),
                "-j CONNMARK --set-xmark 0x5/0xffffffff --left-shift-mark 4",
                "CONNMARK",
            ),
            (
                xt(true, "CONNMARK", 1, 16, &[(0, b32(5)), (4, b32(u32::MAX))]),
                "-j CONNMARK --set-xmark 0x5/0xffffffff",
                "CONNMARK",
            ),
            (xt(true, "CT", 2, 72, &[(2, b16(5))]), "-j CT --zone 5", "CT"),
            (
                xt(true, "CT", 2, 72, &[(0, b16(1 << 2 | 1 << 4))]),
                "-j CT --zone-orig mark",
                "CT",
            ),
            (xt(true, "CT", 2, 72, &[(0, b16(1))]), "-j CT --notrack", "CT"),
            (xt(true, "CT", 2, 72, &[(0, b16(1 | 1 << 1))]), "-j NOTRACK", "NOTRACK"),
            (
                xt(true, "CT", 2, 72, &[(12, b"tftp".to_vec())]),
                "-p udp -j CT --helper tftp",
                "CT",
            ),
            (
                xt(true, "CT", 2, 72, &[(4, b32(1 | 1 << 3))]),
                "-j CT --ctevents new,destroy",
                "CT",
            ),
            (xt(true, "CT", 1, 72, &[(28, b"x".to_vec())]), "-j CT --timeout x", "CT"),
            (xt(true, "CT", 0, 40, &[(2, b16(5))]), "-j CT --zone 5", "CT"),
        ]
    }

    #[test]
    fn kernel_structures_mean_what_their_saved_options_mean() {
        for (x, line, name) in cases() {
            let kernel = save::kernel_module(&x).unwrap_or_else(|| panic!("{line}: unread"));
            assert_eq!(kernel, saved(x.target, name, line), "{line}");
        }
    }

    /// A length other than the expected one, an unknown revision or name:
    /// unread, never guessed.
    #[test]
    fn unknown_structures_stay_unread() {
        for (mut x, line, _) in cases() {
            x.info.push(0);
            assert_eq!(save::kernel_module(&x), None, "{line}: longer");
            x.info.truncate(x.info.len() - 9);
            assert_eq!(save::kernel_module(&x), None, "{line}: shorter");
        }
        let mut x = cases().remove(0).0;
        x.revision = 4;
        assert_eq!(save::kernel_module(&x), None);
        x.revision = 3;
        x.name = "connlabel".into();
        assert_eq!(save::kernel_module(&x), None);
        // i686's layout of conntrack revision 3 (alignment 4).
        let mut x = cases().remove(0).0;
        x.info.truncate(164);
        assert_eq!(save::kernel_module(&x), None);
    }

    /// iptables-nft writes `-m state` as the `conntrack` match and `-j
    /// NOTRACK` as the `CT` target, which `iptables-nft-save` prints under
    /// their alias: the saved line's options are found under either name.
    #[test]
    fn saved_aliases_are_read() {
        let sc = scope(&["eth0"], &["lan0"]);
        let mut failed = Vec::new();
        for (table, chain, prio, xt, line) in [
            (
                "filter",
                "FORWARD",
                0,
                json!({"xt": {"type": "match", "name": "conntrack"}}),
                "-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT",
            ),
            (
                "raw",
                "PREROUTING",
                -300,
                json!({"xt": {"type": "target", "name": "CT"}}),
                "-A PREROUTING -j NOTRACK",
            ),
        ] {
            // As iptables-nft writes them (nft 1.0.6 and 1.1.7 alike).
            let counter = json!({"counter": {"packets": 0, "bytes": 0}});
            let expr = if table == "filter" {
                vec![xt, counter, json!({"accept": null})]
            } else {
                vec![counter, xt]
            };
            let hook = if table == "filter" { "forward" } else { "prerouting" };
            let r = json!({"nftables": [
                {"table": {"family": "ip", "name": table, "handle": 1}},
                {"chain": {"family": "ip", "table": table, "name": chain, "handle": 1, "type": "filter", "hook": hook, "prio": prio, "policy": "accept"}},
                {"rule": {"family": "ip", "table": table, "chain": chain, "handle": 2, "expr": expr}},
            ]});
            let text = format!("*{table}\n:{chain} ACCEPT [0:0]\n{line}\nCOMMIT\n");
            let saved = vec![("ip".to_owned(), table.to_owned(), Ok(text))];
            let found = scan(
                &Inputs {
                    ruleset: Some(&r),
                    nft_saved: &saved,
                    ..Inputs::default()
                },
                &sc,
            );
            failed.push((line, codes(&found)));
        }
        assert!(failed.iter().all(|(_, c)| c.is_empty()), "{failed:#?}");
    }
}

/// The kernel's dumps of the kernel test's rules (`XT_RULES` in
/// `tests/kernel_ruleset.rs`), captured on each architecture PolyWAN is
/// built for (x86_64 on 6.1, 7.0 and 7.1; armv7's 32-bit kernel; aarch64,
/// whose dump is the same for an armv7 process): decoded here, every rule
/// means what its saved line says.
mod xt_fixtures {
    use super::*;
    use crate::netlink::nftables::table_xt;

    const FIXTURES: [&str; 5] = [
        include_str!("../../../tests/scan/xt/x86_64-6.1.json"),
        include_str!("../../../tests/scan/xt/x86_64-7.0.json"),
        include_str!("../../../tests/scan/xt/x86_64-7.1.json"),
        include_str!("../../../tests/scan/xt/armv7-6.12.json"),
        include_str!("../../../tests/scan/xt/aarch64-6.18.json"),
    ];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn meanings(chains: &[Chain]) -> Vec<(String, Vec<Cond>, Vec<Stmt>)> {
        chains
            .iter()
            .flat_map(|c| {
                c.rules
                    .iter()
                    .map(|r| (c.place.clone(), r.conds.clone(), r.stmts.clone()))
            })
            .collect()
    }

    #[test]
    fn dumps_of_every_architecture_mean_what_the_saved_lines_say() {
        for text in FIXTURES {
            let f = parse(text);
            let source = f["source"].as_str().unwrap();
            let generation = u32::try_from(f["generation"].as_u64().unwrap()).unwrap();
            let s = |v: &Value| v.as_str().unwrap().to_owned();
            let saved: Vec<_> = f["saves"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| (s(&x[0]), s(&x[1]), Ok(s(&x[2]))))
                .collect();
            let kernel: Vec<_> = f["dumps"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| {
                    let datagrams: Vec<Vec<u8>> = x[2]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|d| unhex(d.as_str().unwrap()))
                        .collect();
                    (
                        s(&x[0]),
                        s(&x[1]),
                        table_xt(&datagrams, generation).map_err(|e| e.to_string()),
                    )
                })
                .collect();
            assert!(kernel.iter().all(|k| k.2.is_ok()), "{source}: {kernel:?}");
            let lines = json::chains(&f["ruleset"], &[], &saved, &[]);
            let dumped = json::chains(&f["ruleset"], &[], &[], &kernel);
            let (lines, dumped) = (meanings(&lines), meanings(&dumped));
            assert_eq!(lines.len(), 23, "{source}");
            let unread = |m: &(String, Vec<Cond>, Vec<Stmt>)| format!("{m:?}").contains("could not read");
            assert!(!lines.iter().any(unread), "{source}: {lines:#?}");
            assert_eq!(lines, dumped, "{source}");
            // Another generation: not read.
            let datagrams: Vec<Vec<u8>> = f["dumps"][0][2]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| unhex(d.as_str().unwrap()))
                .collect();
            assert!(table_xt(&datagrams, generation.wrapping_add(1)).is_err(), "{source}");
        }
    }
}
