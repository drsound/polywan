use std::collections::BTreeSet;
use std::net::IpAddr;

use super::*;
use crate::config::{self, LocalWho, ResolvedLocalPolicy};
use crate::model::{FieldValue, FwMask, Number};

/// The goldens' `CLOCK_BOOTTIME` (milliseconds).
const NOW: u64 = 1_000_000;

fn golden_path(name: &str) -> String {
    format!("{}/tests/golden/{name}.nft", env!("CARGO_MANIFEST_DIR"))
}

/// Compares with `tests/golden/NAME.nft`; `POLYWAN_BLESS=1` rewrites it.
fn golden(name: &str, text: &str) {
    let path = golden_path(name);
    if std::env::var_os("POLYWAN_BLESS").is_some() {
        std::fs::write(&path, text).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_default();
    if text != expected {
        // Print the generated text to make updating the golden file easy.
        eprintln!("{text}");
    }
    assert_eq!(text, expected, "{name} differs from its golden file");
}

fn config_text(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/golden/{name}.toml", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn table(cfg: &Resolved) -> Table {
    generate(cfg, &Snapshot::from_config(cfg))
}

/// The golden configuration lists uplink `c` before `b` and expects the ids
/// 1, 3, 2: resolve it against an earlier configuration that holds the
/// three names in id order.
fn golden_ipv4() -> Resolved {
    let before = config::resolved(
        "[[downlink]]\ninterface = \"lan\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"c\"\ninterface = \"ppp0\"\n[uplink.ipv4]\n",
    );
    config::resolved_after(&config_text("ipv4"), &before)
}

fn uplink(cfg: &Resolved, name: &str) -> UplinkId {
    cfg.uplinks.iter().find(|u| u.name == name).unwrap().id
}

/// Every golden configuration with its snapshot.
fn goldens() -> Vec<(&'static str, Resolved, Snapshot)> {
    let mut v = Vec::new();
    let ipv4 = golden_ipv4();
    v.push(("ipv4", ipv4.clone(), Snapshot::from_config(&ipv4)));
    for name in ["dual", "policies"] {
        let cfg = config::resolved(&config_text(name));
        let snap = Snapshot::from_config(&cfg);
        v.push((name, cfg, snap));
    }
    let router = config::resolved(&config_text("ks-router"));
    let mut snap = Snapshot::from_config(&router);
    let mask = router.routing.fwmark_mask;
    let [wireguard, tailscale] = transport_masks(mask)[..] else {
        panic!("both transport masks with the default field");
    };
    snap.transports.insert(wireguard, BTreeSet::from([0xca6c]));
    snap.transports.insert(tailscale, BTreeSet::from([0x0008_0000]));
    let a = uplink(&router, "a");
    snap.local_networks.insert(
        (a, Family::V4),
        vec!["192.168.1.0/24".parse().unwrap(), "10.0.0.0/8".parse().unwrap()],
    );
    snap.local_networks
        .insert((a, Family::V6), vec!["fe80::/10".parse().unwrap()]);
    snap.windows.push(Window {
        kind: WindowKind::Portal(uplink(&router, "b")),
        timeout_ms: 120_000,
        deadline_ms: NOW + 95_000,
    });
    v.push(("ks-router", router, snap));
    let laptop = config::resolved(&config_text("ks-laptop"));
    let mut snap = Snapshot::from_config(&laptop);
    snap.windows.push(Window {
        kind: WindowKind::Bootstrap(laptop.overlays[0].id),
        timeout_ms: 120_000,
        deadline_ms: NOW + 30_500,
    });
    v.push(("ks-laptop", laptop, snap));
    let ipv4_only = config::resolved(&config_text("ks-ipv4"));
    let snap = Snapshot::from_config(&ipv4_only);
    v.push(("ks-ipv4", ipv4_only, snap));
    let external = config::resolved(&config_text("external"));
    let mut snap = Snapshot::from_config(&external);
    snap.transports
        .insert(!external.routing.fwmark_mask.mask(), BTreeSet::from([0xca6c]));
    v.push(("external", external, snap));
    let (offload, snap) = offload_golden();
    v.push(("offload", offload, snap));
    v
}

#[test]
fn golden_rulesets() {
    for (name, cfg, snap) in goldens() {
        golden(name, &generate(&cfg, &snap).render(NOW));
    }
}

/// Every `user` policy's filter rules test one named set of the field
/// values, never an anonymous interval set each: Linux 6.1 destroys each
/// interval set of a replaced table after an RCU barrier that every `nft`
/// of the host waits for, which made a 39-policy table's replacement take
/// seconds under namespace churn.
#[test]
fn user_policies_share_one_field_set() {
    let mut text = String::from(
        "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n\
         [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\n[uplink.ipv4]\n",
    );
    for k in 1..=39 {
        text.push_str(&format!(
            "[[policy]]\nname = \"p{k}\"\nscope = \"local\"\nuser = {}\nuplink = \"{}\"\nfallback = \"block\"\n",
            2000 + k,
            if k % 2 == 1 { "a" } else { "b" }
        ));
    }
    let t = table(&config::resolved(&text));
    let set = t.set(generate::USER_FIELDS).expect("declared");
    assert_eq!(set.kind, SetKind::MarkIntervals);
    assert_eq!(
        set.elements_text(NOW).as_deref(),
        Some("{ 0x00000000, 0xa0000000-0xbf000000 }")
    );
    let rendered = t.render(NOW);
    let local = rendered.split("chain local_policies").nth(1).unwrap();
    let users = local.matches("meta skuid").count();
    assert!(users >= 39 * 4, "{users}");
    assert_eq!(local.matches("meta mark & 0xff000000 @user_fields").count(), users);
    assert!(!local.contains("{ 0x"), "{local}");
    // Without a user policy, no set.
    let none = config::resolved(text.split("[[policy]]").next().unwrap());
    assert!(table(&none).set(generate::USER_FIELDS).is_none());
}

#[test]
fn dual_stack_skips_no_family() {
    let cfg = config::resolved(&config_text("dual"));
    // Both families are managed: no family is skipped (§4.3).
    assert!(!table(&cfg).render(NOW).contains("meta nfproto != "));
}

#[test]
fn mark_operations_use_the_configured_mask() {
    let text = config_text("ipv4").replace("fwmark_mask = 0x00ff0000", "fwmark_mask = 0xff");
    let cfg = config::resolved(&text);
    let text = table(&cfg).render(NOW);
    assert!(
        text.contains("ct mark & 0x000000ff == 0x0000003f meta mark set meta mark & 0xffffff00 | 0x0000003f return")
    );
    assert!(text.contains("meta mark & 0x000000c0 == 0x00000040 return"));
}

#[test]
fn comments_fit_an_nftables_quoted_string() {
    assert_eq!(comment("a \"b\"\nc"), "comment \"a 'b' c\"");
    // 200 bytes of two-byte characters: cut at 128, on a boundary.
    let c = comment(&"é".repeat(100));
    let inner = &c["comment \"".len()..c.len() - 1];
    assert_eq!((inner.len(), inner.chars().all(|ch| ch == 'é')), (128, true));
}

#[test]
fn durations_are_written_as_nft_lists_them() {
    assert_eq!(duration(120_000), "2m");
    assert_eq!(duration(95_092), "1m35s92ms");
    assert_eq!(duration(90_061_001), "1d1h1m1s1ms");
    assert_eq!(duration(0), "0ms");
}

#[test]
fn label_bits_stay_in_polywan_range() {
    assert_eq!(Label::new(62), None);
    assert_eq!(Label::new(128), None);
    assert_eq!(Label::new(63), Some(Label::F));
    assert_eq!(Label::member(UplinkId::new(62).unwrap()).bit(), 126);
    assert_eq!(Label::W.bit(), 127);
}

#[test]
fn transaction_replaces_the_table() {
    let t = table(&golden_ipv4()).transaction(NOW);
    assert!(t.starts_with("add table inet polywan\ndelete table inet polywan\ntable inet polywan {\n"));
}

/// FR-KS-7: the remaining time is the deadline's, at the time of rendering;
/// an element past its deadline is not written again.
#[test]
fn windows_keep_their_deadline_across_renderings() {
    let (_, cfg, snap) = goldens().into_iter().find(|(n, ..)| *n == "ks-router").unwrap();
    let t = generate(&cfg, &snap);
    let portal = format!("portal_{}", uplink(&cfg, "b"));
    let at = |now| t.set(&portal).unwrap().elements_text(now);
    assert_eq!(
        at(NOW).as_deref(),
        Some("{ ipv4 timeout 2m expires 1m35s, ipv6 timeout 2m expires 1m35s }")
    );
    assert_eq!(
        at(NOW + 60_000).as_deref(),
        Some("{ ipv4 timeout 2m expires 35s, ipv6 timeout 2m expires 35s }")
    );
    assert_eq!(at(NOW + 95_000), None);
    assert!(!t.transaction(NOW + 96_000).contains("expires"));
    // An element transaction never depends on the elements present.
    let e = t
        .elements_transaction(std::slice::from_ref(&portal), NOW + 60_000)
        .unwrap();
    assert_eq!(
        e,
        format!(
            "flush set inet polywan {portal}\nadd element inet polywan {portal} {{ ipv4 timeout 2m expires 35s, ipv6 timeout 2m expires 35s }}\n"
        )
    );
    let e = t
        .elements_transaction(std::slice::from_ref(&portal), NOW + 95_000)
        .unwrap();
    assert_eq!(e, format!("flush set inet polywan {portal}\n"));
    assert!(
        t.elements_transaction(&["uplinks".into()], NOW).is_err(),
        "not a runtime set"
    );
    for s in &t.sets {
        assert_eq!(s.kind.runtime(), runtime_set(&s.name), "{}", s.name);
    }
}

/// FR-FW-5, FR-REC-2 (CG-R7): a change of runtime elements only leaves the
/// structure equal and names the drifted sets; a structural change does
/// not; the transport elements read back as the selectors the escapes use.
#[test]
fn element_changes_keep_the_structure() {
    let (_, cfg, snap) = goldens().into_iter().find(|(n, ..)| *n == "ks-router").unwrap();
    let t = generate(&cfg, &snap);
    let [wireguard, tailscale] = transport_masks(cfg.routing.fwmark_mask)[..] else {
        panic!("both transport masks with the default field");
    };
    assert_eq!(
        t.transport_elements(),
        BTreeSet::from([(0xca6c, wireguard), (0x0008_0000, tailscale)])
    );
    let mut derived = snap.clone();
    derived.transports.get_mut(&wireguard).unwrap().insert(0xca6d);
    derived.windows.clear();
    let u = generate(&cfg, &derived);
    assert!(t.same_structure(&u) && u.same_structure(&t));
    let portal = format!("portal_{}", uplink(&cfg, "b"));
    assert_eq!(
        t.drifted_sets(&u),
        [format!("transport_{wireguard:08x}"), portal.clone()]
    );
    assert!(u.transport_elements().contains(&(0xca6d, wireguard)));
    assert!(t.drifted_sets(&t).is_empty());
    // Another configuration changes the structure.
    let (_, laptop, laptop_snap) = goldens().into_iter().find(|(n, ..)| *n == "ks-laptop").unwrap();
    assert!(!t.same_structure(&generate(&laptop, &laptop_snap)));
    // A constant set's values (interface names) are structure, not runtime
    // elements.
    let mut q = t.clone();
    let constant = q
        .sets
        .iter_mut()
        .find(|s| !s.kind.runtime() && !s.elements.is_empty())
        .unwrap();
    constant.elements.pop();
    assert!(!t.same_structure(&q));
    // The change deletes and adds only the elements that differ; a window
    // set is flushed and filled again (Linux 6.1's interval sets miss an
    // element flushed and added again while the kernel commits).
    let wg = format!("transport_{wireguard:08x}");
    let change = Change::between(Some(&t), &Arc::new(u.clone()), false);
    assert_eq!(
        change.render(NOW).unwrap(),
        format!("add element inet polywan {wg} {{ 0x0000ca6d }}\nflush set inet polywan {portal}\n")
    );
    let back = Change::between(Some(&u), &Arc::new(t.clone()), false);
    assert!(
        back.render(NOW)
            .unwrap()
            .starts_with(&format!("delete element inet polywan {wg} {{ 0x0000ca6d }}\n")),
        "{back:?}"
    );
}

// ---------------------------------------------------------------- properties

/// A small deterministic generator (xorshift64*), so that failures replay.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len() as u64) as usize]
    }
}

/// A random configuration's text: uplinks with random families, downlinks
/// or host mode, strategies, forwarded and local policies, overlays and the
/// kill switch's keys.
fn random_config(r: &mut Rng) -> String {
    let mut t = String::from("[routing]\n");
    let mask = *r.pick(&["0xff000000", "0x00ff0000", "0x0000ff00", "0xff"]);
    t += &format!("fwmark_mask = {mask}\n");
    let downlinks = r.below(3);
    t += &format!("udp_recovery = {}\n", r.chance(70));
    let overlays = r.below(3);
    let kill_switch = overlays > 0 && r.chance(60);
    t += &format!("overlay_kill_switch = {kill_switch}\n");
    if kill_switch && r.chance(50) {
        t += "overlay_kill_switch_allow_local_network = true\n";
    }
    for k in 0..downlinks {
        t += &format!("[[downlink]]\ninterface = \"lan{k}\"\n");
    }
    let uplinks = 1 + r.below(4);
    for i in 0..uplinks {
        t += &format!("[[uplink]]\nname = \"u{i}\"\ninterface = \"wan{i}\"\npriority = 1\n");
        let (v4, v6) = match r.below(3) {
            0 => (true, false),
            1 => (false, true),
            _ => (true, true),
        };
        if v4 {
            t += "[uplink.ipv4]\n";
        }
        if v6 {
            t += "[uplink.ipv6]\n";
            if downlinks > 0 {
                t += "nat = \"masquerade\"\n";
            }
        }
    }
    for o in 0..overlays {
        t += &format!("[[overlay]]\ninterface = \"wg{o}\"\n");
        if kill_switch && r.chance(50) {
            t += "bootstrap_dns = true\n";
        }
    }
    let strategies = r.below(3);
    for s in 0..strategies {
        let a = r.below(uplinks);
        let b = (a + 1) % uplinks;
        let tiers = if uplinks > 1 && r.chance(50) {
            format!("[[\"u{a}\"], [\"u{b}\"]]")
        } else {
            format!("[[\"u{a}\"]]")
        };
        let last = *r.pick(&["default", "block", "ready"]);
        t += &format!("[[strategy]]\nname = \"s{s}\"\ntiers = {tiers}\nlast_resort = \"{last}\"\n");
    }
    for p in 0..r.below(6) {
        let local = downlinks == 0 || r.chance(40);
        t += &format!("[[policy]]\nname = \"p{p}\"\n");
        if local {
            t += "scope = \"local\"\n";
            if r.chance(70) {
                t += &format!("user = {}\n", r.below(3) * 500);
            } else {
                t += &format!("unit = \"g{}.service\"\n", r.below(3));
            }
        } else if r.chance(50) {
            t += &format!("source = \"10.{}.0.0/16\"\n", r.below(4));
        }
        if r.chance(40) {
            let v6 = r.chance(30);
            if v6 {
                t += &format!("destination = \"2001:db8:{}::/48\"\n", r.below(4));
            } else {
                t += &format!("destination = \"198.51.{}.0/24\"\n", r.below(4));
            }
        } else if r.chance(30) {
            t += &format!("family = \"{}\"\n", r.pick(&["ipv4", "ipv6"]));
        }
        match r.below(4) {
            0 => {}
            1 => t += &format!("protocol = \"tcp\"\ndestination_port = {}\n", 1 + r.below(1000)),
            2 => t += "protocol = \"udp\"\ndestination_port = \"5000-5100\"\n",
            _ => t += "protocol = \"udp\"\n",
        }
        if strategies > 0 && r.chance(50) {
            t += &format!("strategy = \"s{}\"\n", r.below(strategies));
        } else {
            t += &format!("uplink = \"u{}\"\n", r.below(uplinks));
            if r.chance(50) {
                t += "fallback = \"block\"\n";
            }
        }
    }
    t
}

fn random_configs(count: usize) -> Vec<Resolved> {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::new();
    let mut tried = 0;
    while out.len() < count {
        tried += 1;
        assert!(tried < count * 20, "too few random configurations validate");
        if let Some(cfg) = config::try_resolved(&random_config(&mut r)) {
            out.push(cfg);
        }
    }
    out
}

fn written(t: &Table) -> Vec<(&str, &Statement)> {
    t.rules()
        .flat_map(|(c, r)| r.statements.iter().map(move |s| (c.name.as_str(), s)))
        .collect()
}

/// The chains a rule's verdict jumps to.
fn targets(r: &Rule) -> Vec<&str> {
    match &r.verdict {
        Some(Verdict::Jump(t)) => vec![t.as_str()],
        Some(Verdict::Vmap { to, .. }) => to.iter().map(|(_, c)| c.as_str()).collect(),
        _ => Vec::new(),
    }
}

/// An offload plan over every configured interface of `cfg`, as if each
/// were eligible, with a lower device; `None` when it pairs none (the plan
/// builder installs nothing then).
fn every_end(cfg: &Resolved) -> Option<OffloadPlan> {
    let mut plan = OffloadPlan::default();
    for u in &cfg.uplinks {
        match plan
            .ends
            .entry(u.identity.to_string())
            .or_insert_with(|| End::Uplink(BTreeSet::new()))
        {
            End::Uplink(ids) => {
                ids.insert(u.id);
            }
            End::Downlink => {}
        }
    }
    for d in &cfg.downlinks {
        plan.ends.insert(d.identity.to_string(), End::Downlink);
    }
    plan.devices = plan.ends.keys().cloned().collect();
    plan.devices.insert("lower0".into());
    (!plan.pairs().is_empty()).then_some(plan)
}

#[test]
fn ruleset_properties_hold_for_random_configurations() {
    for (k, cfg) in random_configs(300).into_iter().enumerate() {
        // Every other table with offload over every configured interface.
        let mut snap = Snapshot::from_config(&cfg);
        if k % 2 == 1 {
            snap.offload = every_end(&cfg);
        }
        let t = generate(&cfg, &snap);
        let text = t.render(NOW);
        let mask = cfg.routing.fwmark_mask;
        // INV-7, FR-FW-4: no accept; verdicts other than return only in the
        // kill switch's and the local policies' chains.
        for line in text.lines().filter(|l| !l.contains("policy accept;")) {
            let code = line.split(" comment \"").next().unwrap();
            assert!(!code.split_whitespace().any(|w| w == "accept"), "{line}");
        }
        for (c, r) in t.rules() {
            if matches!(r.verdict, Some(Verdict::Drop | Verdict::Reject(_))) {
                assert!(
                    c.name.starts_with("ks_") || c.name == "local_policies",
                    "{} in {}",
                    r.render(mask),
                    c.name
                );
            }
            for target in targets(r) {
                assert!(t.chain(target).is_some_and(|c| c.base.is_none()), "{target}");
            }
            for m in &r.matches {
                if let Match::CtLabel(l) = m {
                    assert!((63..=127).contains(&l.bit()));
                }
            }
        }
        // Every regular chain is reached.
        for c in t.chains.iter().filter(|c| c.base.is_none()) {
            assert!(
                t.rules().any(|(_, r)| targets(r).contains(&c.name.as_str())),
                "{}",
                c.name
            );
        }
        // FR-MARK-3: every mark write is the constant write of the field;
        // assignments only for configured paths (uplinks and overlays).
        let paths: BTreeSet<u8> = cfg
            .uplinks
            .iter()
            .map(|u| u.id.get())
            .chain(cfg.overlays.iter().map(|o| o.id.get()))
            .collect();
        for (chain, s) in written(&t) {
            match s {
                Statement::SetLabel(l) => assert!((63..=127).contains(&l.bit())),
                Statement::SetField {
                    what: Field::Conntrack,
                    value,
                } => {
                    assert!(paths.contains(&value.get()), "{chain}: {value:?}");
                    assert!(["prerouting", "postrouting"].contains(&chain));
                }
                _ => {}
            }
        }
        for line in text.lines().filter(|l| l.contains(" mark set ")) {
            let w: Vec<&str> = line.split_whitespace().collect();
            let i = w.iter().position(|x| *x == "set").unwrap();
            // X mark set X mark & NOT | VALUE
            assert_eq!(w[i - 2..i], w[i + 1..i + 3], "{line}");
            assert_eq!(w[i + 4], format!("{:#010x}", !mask.mask()), "{line}");
            let v = u32::from_str_radix(w[i + 6].trim_start_matches("0x"), 16).unwrap();
            assert_eq!(v & !mask.mask(), 0, "{line}");
        }
        // FR-MARK-3: the 63 restorations in prerouting and output.
        for chain in ["prerouting", "output"] {
            let c = t.chain(chain).unwrap();
            let restores = c
                .lines
                .iter()
                .filter(|l| {
                    matches!(l, Line::Rule(r) if r.statements.len() == 1
                        && matches!(r.statements[0], Statement::SetField { what: Field::Packet, value } if value.get() >= 1 && value.get() <= 63))
                })
                .count();
            assert_eq!(restores, 63, "{chain}");
        }
        // FR-FW-3: comments fit.
        for line in text.lines() {
            if let Some(i) = line.find("comment \"") {
                assert!(line.len() - i - "comment \"\"".len() <= 128, "{line}");
            }
        }
        // FR-KS-9: the record's updates are rules of their own, without a
        // verdict, after every exception of their stage: only rejects
        // follow them, so a full set never lets a packet through.
        for c in &t.chains {
            let rules: Vec<&Rule> = c
                .lines
                .iter()
                .filter_map(|l| match l {
                    Line::Rule(r) => Some(r),
                    Line::Note(_) => None,
                })
                .collect();
            let update = |r: &Rule| r.statements.iter().any(|s| matches!(s, Statement::Update { .. }));
            let Some(first) = rules.iter().position(|r| update(r)) else {
                continue;
            };
            assert!(
                ["ks_forward", "ks_output", "ks_conflict_forward", "ks_conflict_output"].contains(&c.name.as_str()),
                "{}",
                c.name
            );
            for r in &rules[first..] {
                if update(r) {
                    assert_eq!((r.statements.len(), &r.verdict), (1, &None), "{}", r.render(mask));
                } else {
                    assert!(matches!(r.verdict, Some(Verdict::Reject(_))), "{}", r.render(mask));
                }
            }
        }
        if let Some(plan) = &snap.offload {
            offload_properties(&t, plan);
            // FR-KS-4: a portal-login window's connections are never
            // admitted while the kill switch is on.
            let first = t.rules().find(|(c, _)| c.name == "ofl_admit").map(|(_, r)| r).unwrap();
            let refuses = first.matches == [Match::CtLabel(Label::W)] && first.verdict == Some(Verdict::Return);
            assert_eq!(refuses, cfg.routing.overlay_kill_switch, "{}", first.render(mask));
        } else {
            assert!(t.flowtable.is_none() && !t.chains.iter().any(|c| offload_chain(&c.name)));
        }
        // Labels only in managed families: an unmanaged family's local
        // policies label nothing (§4.7).
        for p in cfg.local_policies.iter().filter(|p| !p.managed) {
            for (_, r) in t.rules().filter(|(c, _)| c.name == "local_policies") {
                if r.matches.first() == Some(&Match::NfProto(p.family)) {
                    assert!(!r.statements.iter().any(|s| matches!(s, Statement::SetLabel(_))));
                }
            }
        }
    }
}

/// FR-OFL-4's properties of the offload objects (design note 11 D2): the
/// only `flow add` is `ofl_add`'s; every rule that reaches it holds the
/// evidence of both directions for its pair, of its family and protocol,
/// and a test of the field; only the admission chain's established
/// original-direction default-zone packets reach the pairs; uplinks are
/// never paired; every evidence update is followed by its failure
/// counter.
fn offload_properties(t: &Table, plan: &OffloadPlan) {
    let mask = t.mask;
    let ends: Vec<&End> = plan.ends.values().collect();
    let ft = t.flowtable.as_ref().expect("the flowtable");
    assert_eq!(ft.devices, plan.devices.iter().cloned().collect::<Vec<_>>());
    let adds: Vec<&str> = t
        .rules()
        .filter(|(_, r)| r.statements.contains(&Statement::FlowAdd))
        .map(|(c, _)| c.name.as_str())
        .collect();
    assert_eq!(adds, ["ofl_add"]);
    assert_eq!(t.render(NOW).matches("flow add @").count(), 1);
    // Who jumps where: ofl_add only from the pair chains, a pair chain only
    // from its input's chain, an input's chain only from the admission.
    for (c, r) in t.rules() {
        for target in targets(r) {
            let from = c.name.as_str();
            if target == "ofl_add" {
                let (i, o) = slots(from.strip_prefix("ofl_a_").unwrap()).unwrap();
                assert!(i != o && plan.pairs().contains(&(i, o)), "{from}");
                assert!(
                    !matches!((ends[i], ends[o]), (End::Uplink(_), End::Uplink(_))),
                    "{from}"
                );
                let rendered = r.render(mask);
                let [
                    Match::L4(l4),
                    Match::CtMark(_),
                    Match::Evidence {
                        set: orig,
                        family: f1,
                        on: Side::Output,
                    },
                    Match::Evidence {
                        set: reply,
                        family: f2,
                        on: Side::Input,
                    },
                ] = r.matches.as_slice()
                else {
                    panic!("{rendered}");
                };
                let [p] = l4.as_slice() else { panic!("{rendered}") };
                assert_eq!(f1, f2, "{rendered}");
                assert_eq!(*orig, evidence_set_name(i, *f1, *p, Direction::Original), "{rendered}");
                assert_eq!(*reply, evidence_set_name(o, *f1, *p, Direction::Reply), "{rendered}");
                for set in [orig, reply] {
                    assert_eq!(t.set(set).map(|s| s.kind), Some(SetKind::Evidence(*f1)), "{set}");
                }
            } else if let Some(rest) = target.strip_prefix("ofl_a_") {
                if let Some((i, _)) = slots(rest) {
                    assert_eq!(from, format!("ofl_a_{i}"), "{target}");
                } else {
                    assert_eq!(from, "ofl_admit", "{target}");
                    assert_eq!(
                        r.matches,
                        [
                            Match::CtState(CtState::Established),
                            Match::Direction(Direction::Original),
                            Match::L4(vec![L4::Tcp, L4::Udp]),
                            Match::CtZone(0),
                            Match::NoIpsecRoute,
                        ]
                    );
                }
            }
        }
    }
    for base in ["ofl_admit", "ofl_evidence"] {
        let b = t.chain(base).unwrap().base.unwrap();
        assert_eq!(b.priority, i32::MAX, "{base}");
    }
    // Packets routed into IPsec leave no evidence (FR-OFL-4): the evidence
    // chain's only rule tests it.
    let evidence: Vec<&Rule> = t
        .rules()
        .filter(|(c, _)| c.name == "ofl_evidence")
        .map(|(_, r)| r)
        .collect();
    // With the kill switch, a portal-login window's connections (W) are
    // left out first (FR-KS-4).
    let evidence: Vec<&Rule> = evidence
        .into_iter()
        .filter(|r| !(r.matches == [Match::CtLabel(Label::W)] && r.verdict == Some(Verdict::Return)))
        .collect();
    assert!(
        matches!(evidence[..], [r] if r.matches.contains(&Match::NoIpsecRoute)),
        "{evidence:?}"
    );
    // The evidence: an update in a leaf of its own that returns, then the
    // set's failure counter.
    for c in t.chains.iter().filter(|c| c.name.starts_with("ofl_e_")) {
        let rules: Vec<&Rule> = c
            .lines
            .iter()
            .filter_map(|l| match l {
                Line::Rule(r) => Some(r),
                Line::Note(_) => None,
            })
            .collect();
        let Some(Statement::Evidence { set, family }) = rules[0].statements.first() else {
            continue;
        };
        assert_eq!(t.set(set).map(|s| s.kind), Some(SetKind::Evidence(*family)));
        assert_eq!(rules[0].verdict, Some(Verdict::Return));
        assert_eq!(rules.len(), 2, "{}", c.name);
        let Some(Statement::Count(counter)) = rules[1].statements.first() else {
            panic!("{}", c.name)
        };
        assert_eq!(*counter, format!("ofl_f_{}", set.strip_prefix("ofl_").unwrap()));
        assert!(t.counters.iter().any(|x| x.name == *counter), "{counter}");
    }
    // Every evidence set is written and read.
    let text = t.render(NOW);
    for s in t.sets.iter().filter(|s| matches!(s.kind, SetKind::Evidence(_))) {
        assert!(evidence_set(&s.name));
        assert!(text.contains(&format!("update @{} ", s.name)), "{}", s.name);
    }
}

/// The input and output slots of a pair chain's suffix (`0_1`).
fn slots(rest: &str) -> Option<(usize, usize)> {
    let (i, o) = rest.split_once('_')?;
    Some((i.parse().ok()?, o.parse().ok()?))
}

// ---------------------------------------------------------------- offload

/// The offload golden's configuration and plan: a bridge downlink with two
/// ports, a second downlink, an Ethernet uplink of both families and a
/// PPPoE uplink over its Ethernet device.
fn offload_golden() -> (Resolved, Snapshot) {
    let cfg = config::resolved(&config_text("offload"));
    let mut snap = Snapshot::from_config(&cfg);
    let id = |name| End::Uplink(BTreeSet::from([uplink(&cfg, name)]));
    snap.offload = Some(OffloadPlan {
        devices: ["br-lan", "eth1", "eth2", "guest", "ppp0", "eth0", "wana"]
            .into_iter()
            .map(String::from)
            .collect(),
        ends: [
            ("br-lan".to_owned(), End::Downlink),
            ("guest".to_owned(), End::Downlink),
            ("ppp0".to_owned(), id("b")),
            ("wana".to_owned(), id("a")),
        ]
        .into(),
        ..Default::default()
    });
    (cfg, snap)
}

/// AS-45a: an IPv4-only configuration's offload objects cover IPv4 alone,
/// so that IPv6 forwarding meets no offload rule, set or counter of
/// PolyWAN's.
#[test]
fn an_ipv4_only_plan_has_no_ipv6_offload_object() {
    let (_, dual) = offload_golden();
    let text = config_text("offload").replace("[uplink.ipv6]\nnat = \"none\"\n", "");
    let cfg = config::resolved(&text);
    let mut snap = Snapshot::from_config(&cfg);
    snap.offload = dual.offload;
    let t = generate(&cfg, &snap);
    assert_eq!(t.flowtable.as_ref().unwrap().families, [Family::V4]);
    let evidence: Vec<&Set> = t.sets.iter().filter(|s| evidence_set(&s.name)).collect();
    assert_eq!(evidence.len(), 4 * 4, "four slots, two protocols, two directions");
    assert!(evidence.iter().all(|s| s.kind == SetKind::Evidence(Family::V4)));
    assert!(
        !t.counters
            .iter()
            .any(|c| c.name.starts_with("ofl_f_") && c.name.contains("_6"))
    );
    for (_, r) in t.rules().filter(|(c, _)| offload_chain(&c.name)) {
        let rendered = r.render(t.mask);
        assert!(!rendered.contains("ip6") && !rendered.contains("ipv6"), "{rendered}");
        assert!(!rendered.contains("_6tcp") && !rendered.contains("_6udp"), "{rendered}");
    }
}

/// FR-OFL-5 (design note 11 D4): the retirement flushes and deletes every
/// offload chain, deletes every evidence set and the flowtable, then
/// creates exactly the table's offload objects again; never the failure
/// counters, never another object.
#[test]
fn retirement_recreates_only_the_offload_objects() {
    let (cfg, snap) = offload_golden();
    let t = Arc::new(generate(&cfg, &snap));
    let text = t.retirement().unwrap();
    let chains: Vec<&str> = t
        .chains
        .iter()
        .map(|c| c.name.as_str())
        .filter(|c| offload_chain(c))
        .collect();
    let sets: Vec<&str> = t
        .sets
        .iter()
        .map(|s| s.name.as_str())
        .filter(|s| evidence_set(s))
        .collect();
    assert_eq!(
        chains.len(),
        1 + 4 + 10 + 1 + 1 + 4 + 4 * 8,
        "admission, inputs, pairs, add, evidence, slots, leaves"
    );
    assert_eq!(sets.len(), 4 * 8);
    let mut expected = String::new();
    for c in &chains {
        expected += &format!("flush chain inet polywan {c}\n");
    }
    for c in &chains {
        expected += &format!("delete chain inet polywan {c}\n");
    }
    for s in &sets {
        expected += &format!("delete set inet polywan {s}\n");
    }
    expected += "delete flowtable inet polywan ofl_ft\n";
    assert!(text.starts_with(&expected), "{text}");
    let block = &text[expected.len()..];
    // The objects again, as the whole table renders them.
    let whole = t.render(NOW);
    assert!(block.starts_with("table inet polywan {\n"));
    for c in &chains {
        let def = whole
            .split("\n\n")
            .find(|b| b.trim_start().starts_with(&format!("chain {c} {{")))
            .unwrap();
        assert!(block.contains(def.trim_end_matches('\n')), "{c}");
    }
    assert!(block.contains("flowtable ofl_ft {"));
    assert_eq!(block.matches("\tset ").count(), sets.len());
    assert_eq!(block.matches("\tchain ").count(), chains.len());
    assert!(!block.contains("counter ofl_f_"), "the failure counters stay");
    assert!(!block.contains("chain prerouting") && !block.contains("chain nat"));
    // The change: a retirement only on the same installed structure.
    let applied = generate(&cfg, &snap);
    assert_eq!(
        Change::retirement(Some(&applied), &t, false),
        Some(Change::Retire(Arc::clone(&t)))
    );
    assert_eq!(Change::Retire(Arc::clone(&t)).render(NOW).unwrap(), text);
    let mut other = snap.clone();
    other.offload.as_mut().unwrap().devices.insert("eth3".into());
    let moved = generate(&cfg, &other);
    assert!(!moved.same_structure(&t), "the device list is structure");
    assert_eq!(
        Change::retirement(Some(&moved), &t, false),
        Some(Change::Replace(Arc::clone(&t)))
    );
    assert_eq!(
        Change::retirement(None, &t, false),
        Some(Change::Replace(Arc::clone(&t)))
    );
    assert_eq!(
        Change::retirement(Some(&applied), &t, true),
        Some(Change::Replace(Arc::clone(&t))),
        "a repair replaces the table (PK11A-F16)"
    );
    let plain = Arc::new(table(&cfg));
    assert_eq!(Change::retirement(Some(&applied), &plain, false), None);
    assert!(plain.retirement().is_err());
    // Offload objects present or absent are a structure change.
    assert!(!plain.same_structure(&t));
    assert!(matches!(Change::between(Some(&plain), &t, false), Change::Replace(_)));
    // Two phases (FR-OFL-5 as amended): a retirement's removal by fixed
    // names, then its transaction without the flowtable's deletion.
    let retire = Change::Retire(Arc::clone(&t));
    assert!(retire.carries_offload());
    assert_eq!(retire.render_phase(Phase::Removal, NOW).unwrap(), offload_removal());
    assert_eq!(
        retire.render_phase(Phase::Installation, NOW).unwrap(),
        text.replace("delete flowtable inet polywan ofl_ft\n", "")
    );
    assert_eq!(
        retire.render_phase(Phase::Barrier, NOW).unwrap(),
        "create chain inet polywan ofl_barrier\ndelete chain inet polywan ofl_barrier\n"
    );
    // A replacement's: the whole table without the objects, then the
    // objects with their failure counters; together the whole table.
    let replace = Change::Replace(Arc::clone(&t));
    assert!(replace.carries_offload());
    assert_eq!(
        replace.render_phase(Phase::Removal, NOW).unwrap(),
        t.without_offload().transaction(NOW)
    );
    let added = replace.render_phase(Phase::Installation, NOW).unwrap();
    // A table deleted meanwhile fails it: `create chain` needs the table.
    let added = added
        .strip_prefix(barrier().as_str())
        .expect("the guard first")
        .to_owned();
    assert!(added.starts_with("table inet polywan {\n"));
    assert!(added.contains("flowtable ofl_ft {") && added.contains("counter ofl_f_"));
    assert!(!added.contains("chain prerouting") && !added.contains("delete "));
    assert_eq!(added.matches("\tchain ").count(), chains.len());
    let whole = t.render(NOW);
    let blocks = |text: &str| -> std::collections::BTreeSet<String> {
        let inner = text.strip_prefix("table inet polywan {\n").unwrap();
        inner
            .strip_suffix("}\n")
            .unwrap()
            .split("\n\n")
            .map(|b| b.trim_end_matches('\n').to_owned())
            .collect()
    };
    let mut both = blocks(&t.without_offload().render(NOW));
    both.extend(blocks(&added));
    assert_eq!(both, blocks(&whole), "the two phases make the whole table");
    let plain_replace = Change::Replace(Arc::clone(&plain));
    assert!(!plain_replace.carries_offload());
    assert!(plain_replace.render_phase(Phase::Installation, NOW).is_err());
    assert!(!Change::RemoveOffload.carries_offload());
}

/// The removal by fixed names (FR-OFL-9, design note 11 D10): the
/// admission and evidence base chains and `ofl_add` flushed, the flowtable
/// deleted, whatever the configuration; the table record keeps the rest of
/// the table after it.
#[test]
fn the_removal_names_only_fixed_offload_objects() {
    let (cfg, snap) = offload_golden();
    let t = generate(&cfg, &snap);
    assert_eq!(
        offload_removal(),
        "add chain inet polywan ofl_admit\n\
         add chain inet polywan ofl_add\n\
         add chain inet polywan ofl_evidence\n\
         flush chain inet polywan ofl_admit\n\
         flush chain inet polywan ofl_add\n\
         flush chain inet polywan ofl_evidence\n\
         delete flowtable inet polywan ofl_ft\n"
    );
    assert_eq!(Change::RemoveOffload.render(NOW).unwrap(), offload_removal());
    for c in OFFLOAD_REMOVAL_CHAINS {
        assert!(t.chains.iter().any(|x| x.name == c), "{c}");
    }
    let stripped = t.without_offload();
    assert!(stripped.flowtable.is_none());
    assert!(stripped.chains.iter().all(|c| !offload_chain(&c.name)));
    assert!(stripped.same_structure(&table(&cfg)), "the table without offload");
}

/// A plan the kernel would refuse (more devices than a flowtable lists, a
/// name nftables cannot write) installs no offload object, so that offload
/// never fails the rest of the table (security review M2 of 11a-3a).
#[test]
fn an_uninstallable_plan_installs_nothing() {
    let (cfg, snap) = offload_golden();
    let plain = table(&cfg);
    let mut many = snap.clone();
    let plan = many.offload.as_mut().unwrap();
    plan.devices
        .extend((0..FLOWTABLE_DEVICES_MAX).map(|i| format!("vm{i}")));
    assert!(!plan.installable());
    assert_eq!(generate(&cfg, &many), plain);
    let mut odd = snap.clone();
    odd.offload.as_mut().unwrap().devices.insert("x\"y".into());
    assert_eq!(generate(&cfg, &odd), plain);
    assert!(snap.offload.as_ref().unwrap().installable());
}

/// The listing's evidence sets are left out of the comparison like the
/// kill switch's records (FR-REC-6): their definitions stay.
#[test]
fn evidence_sets_are_no_runtime_sets() {
    assert!(evidence_set("ofl_o_0_4tcp") && evidence_set("ofl_r_12_6udp"));
    assert!(!evidence_set("ofl_f_o_0_4tcp") && !runtime_set("ofl_o_0_4tcp"));
    assert!(offload_chain("ofl_e_0_4tcpo") && !offload_chain("forward_count"));
    let (cfg, snap) = offload_golden();
    let t = generate(&cfg, &snap);
    assert!(
        t.sets
            .iter()
            .filter(|s| evidence_set(&s.name))
            .all(|s| !s.kind.runtime())
    );
}

// ---------------------------------------------------------------- FR-MARK-5

/// Forwarded policies: one rule writes both the selection value and the
/// labels, and a policy split for UDP keeps its selectors in both rules.
#[test]
fn fr_mark_5_forwarded_policies_label_what_they_route() {
    for cfg in random_configs(300).into_iter().filter(|c| !c.policies.is_empty()) {
        let t = table(&cfg);
        let labels = cfg.routing.overlay_kill_switch || (!cfg.downlinks.is_empty() && cfg.routing.udp_recovery);
        for p in &cfg.policies {
            let value = FieldValue::selection(p.selection, p.terminal);
            let rules: Vec<&Rule> = t
                .rules()
                .filter(|(c, r)| {
                    c.name == "prerouting"
                        && r.statements.contains(&Statement::SetField {
                            what: Field::Packet,
                            value,
                        })
                        && r.comment
                            .as_deref()
                            .is_some_and(|c| c.starts_with(&format!("policy {}:", p.name)))
                        && r.matches[0] == Match::NfProto(p.family)
                })
                .map(|(_, r)| r)
                .collect();
            assert!(!rules.is_empty() && rules.len() <= 2, "{}", p.name);
            let members: BTreeSet<Label> = cfg
                .selection(p.selection)
                .unwrap()
                .tiers
                .iter()
                .flatten()
                .map(|id| Label::member(*id))
                .collect();
            let last = rules.last().unwrap();
            for r in &rules {
                let got: BTreeSet<Label> = r
                    .statements
                    .iter()
                    .filter_map(|s| match s {
                        Statement::SetLabel(l) => Some(*l),
                        _ => None,
                    })
                    .collect();
                if labels {
                    assert!(got.is_superset(&members), "{}", p.name);
                } else {
                    assert!(got.is_empty());
                }
                assert_eq!(r.verdict, Some(Verdict::Return));
            }
            if let [udp, all] = rules[..] {
                let mut m = udp.matches.clone();
                m.retain(|x| *x != Match::L4(vec![L4::Udp]));
                assert_eq!(m, all.matches, "{}", p.name);
            }
            assert!(
                last.matches
                    .iter()
                    .all(|m| !matches!(m, Match::L4(l) if *l == [L4::Udp]))
                    || p.protocol == Some(crate::config::Protocol::Udp)
            );
        }
    }
}

/// A router-originated first packet, as both the routing rules and the
/// filter see it.
#[derive(Debug)]
struct Packet {
    family: Family,
    uid: u32,
    mark: u32,
    destination: IpAddr,
    protocol: u8,
    port: u16,
}

fn l4_number(l: L4) -> u8 {
    match l {
        L4::Tcp => 6,
        L4::Udp => 17,
        L4::Sctp => 132,
        L4::Icmp => 1,
        L4::Icmpv6 => 58,
    }
}

/// The filter's evaluation of the matches a local policy uses.
fn filter_matches(matches: &[Match], p: &Packet) -> bool {
    matches.iter().all(|m| match m {
        Match::NfProto(f) => *f == p.family,
        Match::Skuid(u) => *u == p.uid,
        Match::Mark(MarkTest { mask, op }) => {
            let v = p.mark & mask;
            match op {
                MarkOp::Eq(x) => v == *x,
                MarkOp::In(ranges) => ranges.iter().any(|(a, b)| (*a..=*b).contains(&v)),
                _ => panic!("{m:?}"),
            }
        }
        Match::Daddr(nets) => nets.iter().any(|n| n.contains(&p.destination)),
        Match::L4(l) => l.iter().any(|x| l4_number(*x) == p.protocol),
        Match::Dport(Ports::Range(a, b)) => (*a..=*b).contains(&p.port),
        _ => panic!("not a local policy's selector: {m:?}"),
    })
}

/// The routing rule's evaluation (FR-ROUTE-3's selectors).
fn rule_matches(s: &crate::plan::Selector, p: &Packet) -> bool {
    s.iif_lo
        && s.uid.is_none_or(|(a, b)| (a..=b).contains(&p.uid))
        && s.fwmark.is_none_or(|(v, m)| p.mark & m == v)
        && s.destination.is_none_or(|d| d.contains(&p.destination))
        && s.ipproto.is_none_or(|x| x == p.protocol)
        && s.dport.is_none_or(|(a, b)| (a..=b).contains(&p.port))
}

/// Local policies: the filter and the routing rules (B + 500 + 2k) give the
/// same first matching policy for every packet that reaches them; layout
/// H's earlier rules consume the probe, path and selection values, which
/// therefore never reach B + 500 + 2k, and the filter never matches them
/// either (FR-POL-6).
#[test]
fn fr_mark_5_local_policies_filter_what_they_route() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    let mut compared = 0;
    for cfg in random_configs(300).into_iter().filter(|c| !c.local_policies.is_empty()) {
        let mask = cfg.routing.fwmark_mask;
        let layout = crate::plan::Layout {
            table_base: 1000,
            priority_base: 1000,
            mask,
        };
        let groups: Vec<Number> = cfg
            .local_policies
            .iter()
            .filter_map(|p| match p.who {
                LocalWho::Group(g) => Some(g),
                LocalWho::Uid(_) => None,
            })
            .collect();
        for _ in 0..300 {
            let family = *r.pick(&Family::ALL);
            let field = match r.below(6) {
                0 => FieldValue::NONE,
                1 if !groups.is_empty() => FieldValue::group(*r.pick(&groups)),
                1 => FieldValue::raw(0xa0 + r.below(32) as u8),
                2 => FieldValue::probe(UplinkId::new(1 + r.below(63) as u8).unwrap()),
                3 => FieldValue::path(UplinkId::new(1 + r.below(63) as u8).unwrap()),
                4 => FieldValue::selection(Number::new(1 + r.below(31) as u8).unwrap(), r.chance(50)),
                _ => FieldValue::raw(0xa0 + r.below(32) as u8),
            };
            let destination: IpAddr = match (family, r.below(2)) {
                (Family::V4, 0) => format!("198.51.{}.{}", r.below(4), 1 + r.below(250)).parse().unwrap(),
                (Family::V4, _) => format!("203.0.113.{}", 1 + r.below(250)).parse().unwrap(),
                (Family::V6, 0) => format!("2001:db8:{}::{}", r.below(4), 1 + r.below(250))
                    .parse()
                    .unwrap(),
                (Family::V6, _) => format!("2001:db8:ff::{}", 1 + r.below(250)).parse().unwrap(),
            };
            let protocol = *r.pick(&[6, 17, 132]);
            let p = Packet {
                family,
                uid: *r.pick(&[0, 500, 1000, 7]),
                // Foreign bits beside the field never change either side.
                mark: mask.encode(field) | (r.next() as u32 & !mask.mask()),
                destination,
                protocol,
                port: *r.pick(&[1, 443, 5000, 5050, 5100, 5101, 999]),
            };
            // Path, probe and selection values; groups and zero reach.
            let consumed = (1..=0x9f).contains(&field.get()) || (0xc0..=0xdf).contains(&field.get());
            let policies: Vec<&ResolvedLocalPolicy> =
                cfg.local_policies.iter().filter(|q| q.family == family).collect();
            let routed = if consumed {
                None
            } else {
                policies
                    .iter()
                    .filter(|q| q.managed)
                    .find(|q| rule_matches(&layout.local_policy_rules(q)[0].selector, &p))
                    .map(|q| q.index)
            };
            let filtered = policies
                .iter()
                .find(|q| filter_matches(&generate::local_selectors(&cfg, q), &p))
                .map(|q| q.index);
            if policies.iter().all(|q| q.managed) {
                assert_eq!(routed, filtered, "{p:?}");
                compared += 1;
            } else if consumed {
                assert_eq!(filtered, None, "{p:?}");
            }
        }
    }
    assert!(compared > 1000, "{compared}");
}

#[test]
fn transport_masks_are_fixed_per_overlay_type() {
    let m = |v| transport_masks(FwMask::new(v).unwrap());
    assert_eq!(m(0xff00_0000), [0x00ff_ffff, 0x00ff_0000]);
    // Tailscale's mask inside the field: no Tailscale overlay can exist.
    assert_eq!(m(0x00ff_0000), [0xff00_ffff]);
    assert_eq!(m(0xff), [0xffff_ff00, 0x00ff_0000]);
}

/// FR-OFL-7 (design note 11 D7): a table that differs only in its offload
/// objects (suspended, resumed, another device list) is told apart from
/// any other difference.
#[test]
fn offload_only_differences_are_recognised() {
    let (cfg, snap) = offload_golden();
    let with = generate(&cfg, &snap);
    let without = generate(
        &cfg,
        &Snapshot {
            offload: None,
            ..snap.clone()
        },
    );
    assert!(with.same_except_offload(&without) && without.same_except_offload(&with));
    assert!(!with.same_structure(&without));
    let mut fewer = snap.clone();
    fewer.offload.as_mut().unwrap().ends.remove("guest");
    assert!(with.same_except_offload(&generate(&cfg, &fewer)));
    let mut renamed = snap;
    renamed.downlinks.insert(0, "lan0".into());
    assert!(!with.same_except_offload(&generate(&cfg, &renamed)));
}

/// FR-OFL-5's own element changes (security I2 of 11a-3a): the local
/// networks' and the transports' sets are met by forwarded packets; the
/// windows' are not, nor any set the ruleset writes.
#[test]
fn forwarded_sets_are_derived_from_the_rules() {
    let goldens = goldens();
    let (_, cfg, snap) = goldens.iter().find(|(n, ..)| *n == "ks-router").unwrap();
    let sets = generate(cfg, snap).forwarded_sets();
    assert!(sets.iter().any(|s| s.starts_with("local_")), "{sets:?}");
    assert!(sets.iter().any(|s| transport_set(s)), "{sets:?}");
    assert!(sets.iter().all(|s| runtime_set(s) && !window_set(s)), "{sets:?}");
    let (cfg, snap) = offload_golden();
    assert!(
        generate(&cfg, &snap).forwarded_sets().iter().all(|s| !evidence_set(s)),
        "evidence sets are written by the ruleset"
    );
}

/// A difference of the offload objects alone (FR-OFL-7; Codex
/// PK11B-T81..T85): the table without its objects is the table generated
/// without offload, so that their removal by name leaves the record the
/// planner wants; their change deletes every offload chain and evidence
/// set of the inventory and of the new objects (added or declared first,
/// so that a missing one changes nothing), never the flowtable (the
/// removal's first phase deletes it), and creates the new objects with
/// only the failure counters the inventory lacks; nothing else of the
/// table appears in it.
#[test]
fn a_change_of_the_offload_objects_alone_touches_only_them() {
    let (cfg, snap) = offload_golden();
    let t = Arc::new(generate(&cfg, &snap));
    let plain = Arc::new(table(&cfg));
    assert_eq!(t.without_offload(), *plain, "the record after a removal by name");
    assert!(t.same_except_offload(&plain));
    // One downlink fewer, then one more: other slots, chains and sets.
    let mut fewer = snap.clone();
    fewer.offload.as_mut().unwrap().ends.remove("guest");
    let fewer = Arc::new(generate(&cfg, &fewer));
    assert!(fewer.same_except_offload(&t) && !fewer.same_structure(&t));
    let inventory = t.offload_inventory(None);
    assert!(inventory.flowtable.is_some() && inventory.chains.iter().all(|c| offload_chain(&c.name)));
    assert_eq!(
        inventory
            .counters
            .iter()
            .filter(|c| c.name.starts_with("ofl_f_"))
            .count(),
        t.counters.iter().filter(|c| c.name.starts_with("ofl_f_")).count()
    );
    let change = Change::Offload {
        from: Arc::new(inventory.clone()),
        to: Arc::clone(&fewer),
        held: true,
    };
    assert!(change.carries_offload());
    assert_eq!(change.render_phase(Phase::Removal, NOW).unwrap(), offload_removal());
    let text = change.render_phase(Phase::Installation, NOW).unwrap();
    assert_eq!(change.render(NOW).unwrap(), text);
    let chains: Vec<&str> = t
        .chains
        .iter()
        .map(|c| c.name.as_str())
        .filter(|c| offload_chain(c))
        .collect();
    let mut expected = String::new();
    for verb in ["add", "flush", "delete"] {
        for c in &chains {
            expected += &format!("{verb} chain inet polywan {c}\n");
        }
    }
    assert!(text.starts_with(&expected), "{text}");
    let sets: Vec<&str> = t
        .sets
        .iter()
        .map(|s| s.name.as_str())
        .filter(|s| evidence_set(s))
        .collect();
    for s in &sets {
        assert!(text.contains(&format!("\tset {s} {{\n")), "{s} declared");
        assert!(text.contains(&format!("delete set inet polywan {s}\n")), "{s} deleted");
    }
    assert!(
        !text.contains("flowtable inet polywan ofl_ft"),
        "the removal deletes it"
    );
    assert!(text.contains("flowtable ofl_ft {"), "created again");
    // Slot 0 (br-lan) keeps its counters; slots 1 and 2 now name ppp0
    // and wana: theirs are deleted and declared again.
    let kept = |text: &str, c: &str| {
        !text.contains(&format!("\tcounter {c} {{")) && !text.contains(&format!("delete counter inet polywan {c}\n"))
    };
    assert!(kept(&text, "ofl_f_o_0_4tcp"), "{text}");
    for slot in [1, 2] {
        let c = format!("ofl_f_o_{slot}_4tcp");
        assert!(
            text.contains(&format!("delete counter inet polywan {c}\n")) && text.contains(&format!("\tcounter {c} {{")),
            "{c}"
        );
    }
    for other in ["chain prerouting", "rejected_", "chain forward ", "delete table"] {
        assert!(!text.contains(other), "{other}");
    }
    // The inventory keeps every failure counter declared since the last
    // replacement, each with its last definition: back to the four ends,
    // slot 3 (wana's) is kept as it is, the slots that name another
    // interface now are deleted and declared again; from an inventory
    // without slot 3, it is declared.
    let next = fewer.offload_inventory(Some(&inventory));
    let names = |t: &Table| t.counters.iter().map(|c| c.name.clone()).collect::<BTreeSet<_>>();
    assert_eq!(names(&next), names(&inventory));
    let back = Change::Offload {
        from: Arc::new(next.clone()),
        to: Arc::clone(&t),
        held: false,
    };
    // No flowtable held: the first phase, if any, removes nothing.
    assert_eq!(back.render_phase(Phase::Removal, NOW).unwrap(), barrier());
    let text = back.render(NOW).unwrap();
    assert!(
        text.contains("delete counter inet polywan ofl_f_o_1_4tcp\n") && text.contains("\tcounter ofl_f_o_1_4tcp {")
    );
    assert!(kept(&text, "ofl_f_o_3_4tcp") && kept(&text, "ofl_f_o_0_4tcp"), "{text}");
    let fresh = Change::Offload {
        from: Arc::new(fewer.offload_inventory(None)),
        to: Arc::clone(&t),
        held: false,
    };
    let text = fresh.render(NOW).unwrap();
    assert!(
        text.contains("\tcounter ofl_f_o_3_4tcp {") && !text.contains("delete counter inet polywan ofl_f_o_3_4tcp")
    );
    // No objects to create: never this change.
    let none = Change::Offload {
        from: Arc::new(inventory),
        to: Arc::clone(&plain),
        held: true,
    };
    assert!(!none.carries_offload() && none.render(NOW).is_err());
    // The core's elements first, the objects as installed.
    let hybrid = t.with_elements_of(&plain);
    assert!(hybrid.same_structure(&t));
}

/// FR-FW-5, AS-82: a downlink identified by `permanent_mac` without a
/// device has no interface match, and a policy naming it has no rule until
/// the device appears, under the name it has then; the downlinks' set and
/// counters exist in router mode whatever is present.
#[test]
fn a_downlink_without_its_device_matches_nothing() {
    let cfg = config::resolved(
        "[[downlink]]\npermanent_mac = \"02:00:00:00:00:0b\"\n\
         [[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n\
         [[policy]]\nname = \"from-lab\"\ninput_interface = \"02:00:00:00:00:0b\"\nuplink = \"a\"\n",
    );
    assert_eq!(cfg.policies[0].input_interface, Some(0));
    let absent = table(&cfg).render(NOW);
    assert!(!absent.contains("policy from-lab"), "{absent}");
    assert!(absent.contains("set downlinks"), "the set exists, empty: {absent}");
    assert!(
        absent.contains("downlink 02:00:00:00:00:0b"),
        "its counters are named by its identity"
    );
    let mut snap = Snapshot::from_config(&cfg);
    snap.downlinks.insert(0, "lab0".into());
    let present = generate(&cfg, &snap).render(NOW);
    assert!(present.contains("iifname \"lab0\""), "{present}");
    assert!(present.contains("policy from-lab"));
}

/// FR-DISC-1, AS-82: another device under a listed name changes the
/// objects' incarnations only: the structure differs (the objects alone are
/// re-created, never by an elements transaction, Codex PK12T-C5) while
/// what the kernel lists does not (the kill switch's repair priority and
/// the retirement see none, Fable PK12T-F1).
#[test]
fn an_incarnation_changes_the_objects_not_the_structure() {
    let (cfg, mut snap) = offload_golden();
    let plan = snap.offload.as_mut().unwrap();
    plan.incarnations = plan.devices.iter().cloned().zip(1..).collect();
    let before = Arc::new(generate(&cfg, &snap));
    snap.offload.as_mut().unwrap().incarnations.insert("wana".into(), 99);
    let after = Arc::new(generate(&cfg, &snap));
    assert_ne!(*before, *after);
    assert!(
        !before.same_structure(&after),
        "an elements transaction cannot follow it"
    );
    assert!(before.same_listing(&after), "what the kernel lists is the same");
    assert!(before.same_except_offload(&after));
    assert_eq!(before.render(0), after.render(0));
    assert_eq!(after.flowtable.as_ref().unwrap().incarnations.get("wana"), Some(&99));
    assert!(matches!(
        Change::retirement(Some(&before), &after, false),
        Some(Change::Retire(_))
    ));
    // Never an elements transaction, which would record the new device as
    // hooked without re-creating the flowtable (Codex PK12T-C5).
    assert!(matches!(
        Change::between(Some(&before), &after, false),
        Change::Replace(_)
    ));
}
