//! External firewall mode's comparisons (SPEC.md FR-FW-2, FR-KS-8, design
//! D11): the table the administrator loaded against the current
//! derivation, where it carries PolyWAN's numbers and nowhere else, since
//! the administrator may merge or adjust the rest. Each rule of both sides
//! is read into one canonical form, so that what `nft` normalises when it
//! lists a table (dependencies left out, `th dport` shown as `udp dport`,
//! masked comparisons shown as prefixes by nftables 1.0) compares equal.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::Value;

use crate::config::Resolved;
use crate::model::{Family, FieldValue, FwMask};
use crate::nft::{
    self, Chain, CtState, Direction, Field, Hook, Ifaces, Line, MarkOp, MarkTest, Match, Ports, Reject, Rule,
    Statement, Table, Verdict,
};

/// The status line of `external_ruleset_mismatch` (owner's text).
pub const SUMMARY: &str = "firewall table out of date: load polywan export-nft again";

/// A difference between the loaded table and the derivation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mismatch {
    /// An interface's rules carry another path id than the configuration
    /// gives it: `line` is the uplink's name or the overlay's interface.
    StaleId {
        line: String,
        interface: String,
        listed: u8,
        id: u8,
    },
    /// Rules give a path id to an interface the configuration does not
    /// have.
    UnknownInterface { interface: String, listed: u8 },
    /// A configured path without its inbound or outgoing assignment.
    Missing { line: String },
    /// The forwarded or local policies' rules differ, in order, selectors
    /// or label bits; `policy` names the first that differs, if a comment
    /// names it.
    Policies { policy: Option<String> },
    /// The kill switch is configured and its stages are absent.
    Stages,
    /// The transport sets differ from the derivation (FR-KS-8).
    Transports,
    /// The set of devices in an identity conflict differs from the
    /// identification (FR-KS-1).
    Conflicted,
}

impl Mismatch {
    fn why(&self) -> String {
        match self {
            Mismatch::StaleId { line, listed, id, .. } => format!(
                "the loaded table inet polywan marks {line}'s connections with number {listed}, but PolyWAN now uses {id} for {line} (renamed, forgotten and added again, or a reset state directory); until then {line}'s connections can be kept on the wrong line or rejected."
            ),
            Mismatch::UnknownInterface { interface, listed } => format!(
                "the loaded table inet polywan marks connections through {interface} with number {listed}, but {interface} is no longer a line or a VPN of the PolyWAN configuration; until then those connections can be kept on the wrong line or rejected."
            ),
            Mismatch::Missing { line } => format!(
                "the loaded table has no rules for {line}, added to the configuration after the table was exported; {line}'s connections are not kept on their line."
            ),
            Mismatch::Policies { policy } => format!(
                "the loaded table's rules for {} differ from the configuration (edited, reordered or added after the table was exported); until then their connections can take the wrong lines.",
                policy.as_ref().map_or("the policies".to_owned(), |p| format!("policy {p}"))
            ),
            Mismatch::Stages => "the loaded table has no kill switch, which the configuration turns on; until then traffic can leave the lines outside the VPN.".into(),
            Mismatch::Transports => "the loaded table's sets of VPN transports differ from what PolyWAN derives now; until then a VPN can fail to connect, or traffic with an old transport mark can leave outside it.".into(),
            Mismatch::Conflicted => "the loaded table's set of devices in an identity conflict with a line differs from what PolyWAN sees now; until then traffic can leave such a device outside the VPN, or a device no longer in a conflict stays blocked.".into(),
        }
    }

    /// The difference in a few words, for the list of the detail.
    fn short(&self) -> String {
        match self {
            Mismatch::StaleId {
                line,
                interface,
                listed,
                id,
            } => format!("{line} ({interface}): number {listed} in the table, {id} now"),
            Mismatch::UnknownInterface { interface, listed } => {
                format!("{interface}: number {listed} in the table, not configured")
            }
            Mismatch::Missing { line } => format!("{line}: no assignment rules"),
            Mismatch::Policies { policy } => match policy {
                Some(p) => format!("policy {p}: rules differ"),
                None => "the policies' rules differ".into(),
            },
            Mismatch::Stages => "kill switch stages missing".into(),
            Mismatch::Transports => "transport sets differ".into(),
            Mismatch::Conflicted => "the set of devices in an identity conflict differs".into(),
        }
    }
}

/// The detail of `external_ruleset_mismatch`, remedy first (owner's
/// text), naming every difference.
pub fn detail(mismatches: &[Mismatch]) -> String {
    let mut d = "Load the output of polywan export-nft again, then reload your firewall.".to_owned();
    if let Some(first) = mismatches.first() {
        d.push_str(" Why: ");
        d.push_str(&first.why());
    }
    if mismatches.len() > 1 {
        let all: Vec<String> = mismatches.iter().map(Mismatch::short).collect();
        d.push_str(&format!(" Differences: {}.", all.join("; ")));
    }
    d
}

/// A mark comparison: mask, values as inclusive ranges, or a set.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Test {
    mask: u32,
    negated: bool,
    values: Vec<(u32, u32)>,
    set: Option<String>,
}

impl Test {
    fn new(mask: u32, negated: bool, mut values: Vec<(u32, u32)>, set: Option<String>) -> Test {
        values.sort_unstable();
        Test {
            mask,
            negated,
            values,
            set,
        }
    }

    /// Whether it compares the field with one value of its class, `v` the
    /// field value.
    fn single(&self, mask: FwMask) -> Option<u8> {
        match self.values.as_slice() {
            [(a, b)] if a == b && self.mask == mask.mask() && !self.negated && self.set.is_none() => {
                Some(mask.field(*a).get())
            }
            _ => None,
        }
    }
}

/// A rule in the form both sides compare in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Canon {
    nfproto: Option<Family>,
    iif: Option<BTreeSet<String>>,
    oif: Option<BTreeSet<String>>,
    direction: Option<&'static str>,
    new: bool,
    saddr: BTreeSet<(IpAddr, u8)>,
    daddr: BTreeSet<(IpAddr, u8)>,
    l4: Option<BTreeSet<String>>,
    dport: Option<(u16, u16)>,
    skuid: Option<u64>,
    mark: Option<Test>,
    ct_mark: Option<Test>,
    ct_label: Option<u8>,
    labels: BTreeSet<u8>,
    /// Field values written, `true` for the conntrack mark.
    writes: BTreeSet<(bool, u8)>,
    verdict: Option<String>,
    /// `tcp flags & rst == rst`: the stages' reject of TCP resets
    /// (FR-KS-9), which is no evidence of a stage.
    tcp_rst: bool,
    /// Anything else, as text: never equal to the other side's.
    other: Vec<String>,
    comment: Option<String>,
}

impl Canon {
    /// Equal but for the comment. nft lists `reject with tcp reset`
    /// without its rule's `meta nfproto`, which the kernel still compares:
    /// for that verdict only, a family the listing leaves out counts as the
    /// same (an edit that removed it cannot be told apart).
    fn same(&self, listed: &Canon) -> bool {
        let mut a = self.clone();
        let mut b = listed.clone();
        if b.nfproto.is_none() && a.verdict.as_deref() == Some("reject tcp") {
            a.nfproto = None;
        }
        a.comment = None;
        b.comment = None;
        a == b
    }

    /// The family that addresses or an ICMP protocol imply: nft leaves
    /// out an explicit `meta nfproto` they make a dependency of.
    fn imply_family(&mut self) {
        if let Some((a, _)) = self.saddr.iter().chain(&self.daddr).next() {
            self.nfproto = Some(Family::of(*a));
        }
        let only = |p: &str| self.l4.as_ref().is_some_and(|l| l.len() == 1 && l.contains(p));
        if self.nfproto.is_none() {
            if only("icmp") {
                self.nfproto = Some(Family::V4);
            } else if only("ipv6-icmp") {
                self.nfproto = Some(Family::V6);
            }
        }
    }

    /// The one interface a match names, never a set.
    fn one(names: Option<&BTreeSet<String>>) -> Option<&str> {
        match names {
            Some(n) if n.len() == 1 => n.first().map(String::as_str).filter(|n| !n.starts_with('@')),
            _ => None,
        }
    }

    /// A forwarded policy's rule: it writes a selection value.
    fn forwarded_policy(&self) -> bool {
        self.writes
            .iter()
            .any(|(ct, v)| !ct && matches!(v, 0x81..=0x9f | 0xc1..=0xdf))
    }

    /// A local policy's filter rule: it matches the field with the values a
    /// `user` policy (with its uid) or a group policy sees, and labels or
    /// ends with a verdict (an administrator's rule on a uid alone is
    /// none).
    fn local_policy(&self, mask: FwMask) -> bool {
        let groups = (mask.encode(FieldValue::raw(0xa0)), mask.encode(FieldValue::raw(0xbf)));
        let acts = self.verdict.is_some() || !self.labels.is_empty();
        acts && (self.mark.as_ref().is_some_and(|t| {
            t.mask == mask.mask()
                && !t.negated
                && t.set.is_none()
                && !t.values.is_empty()
                && t.values
                    .iter()
                    .all(|(a, b)| (*a == 0 && *b == 0) || (groups.0 <= *a && *b <= groups.1))
        }))
    }
}

/// The prefix of the identity conflicts' chains (FR-KS-1).
const CONFLICT_CHAIN: &str = "ks_conflict_";

fn path_id(v: u8) -> Option<u8> {
    (1..=63).contains(&v).then_some(v)
}

/// What a rule says about an interface's path id (design D11 (a)).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Fact {
    interface: String,
    kind: Kind,
    family: Option<Family>,
    id: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Inbound,
    Outgoing,
    Reply,
    Label,
}

impl Canon {
    /// The identity fact of an assignment or of the reply and label
    /// exceptions, by their exact shapes; a policy's label writes and an
    /// administrator's rule that only compares a path value are none.
    fn fact(&self, mask: FwMask) -> Option<Fact> {
        let fact = |interface: &str, kind, id| {
            Some(Fact {
                interface: interface.to_owned(),
                kind,
                family: self.nfproto,
                id,
            })
        };
        if let Some(id) = self
            .writes
            .iter()
            .find_map(|(ct, v)| if *ct { path_id(*v) } else { None })
        {
            return match (Canon::one(self.iif.as_ref()), Canon::one(self.oif.as_ref())) {
                (Some(i), None) => fact(i, Kind::Inbound, id),
                (None, Some(o)) => fact(o, Kind::Outgoing, id),
                _ => None,
            };
        }
        if !self.writes.is_empty() || !self.labels.is_empty() || self.verdict.as_deref() != Some("return") {
            return None;
        }
        let o = Canon::one(self.oif.as_ref())?;
        if self.direction == Some("reply") {
            let id = self.ct_mark.as_ref().and_then(|t| t.single(mask)).and_then(path_id)?;
            return fact(o, Kind::Reply, id);
        }
        let bare = Canon {
            oif: self.oif.clone(),
            ct_label: self.ct_label,
            verdict: self.verdict.clone(),
            comment: self.comment.clone(),
            ..Canon::default()
        };
        match self.ct_label {
            Some(b) if b > 64 && *self == bare => fact(o, Kind::Label, b - 64),
            _ => None,
        }
    }
}

// The expected side: the generator's rules.

fn ifaces(i: &Ifaces) -> BTreeSet<String> {
    match i {
        Ifaces::One(n) => BTreeSet::from([n.clone()]),
        Ifaces::Any(v) => v.iter().cloned().collect(),
        Ifaces::In(s) => BTreeSet::from([format!("@{s}")]),
    }
}

fn test(t: &MarkTest) -> Test {
    match &t.op {
        MarkOp::Eq(v) => Test::new(t.mask, false, vec![(*v, *v)], None),
        MarkOp::Ne(v) => Test::new(t.mask, true, vec![(*v, *v)], None),
        MarkOp::In(r) => Test::new(t.mask, false, r.clone(), None),
        MarkOp::InSet(s) => Test::new(t.mask, false, Vec::new(), Some(s.clone())),
    }
}

fn net(n: &ipnet::IpNet) -> (IpAddr, u8) {
    (n.trunc().addr(), n.prefix_len())
}

fn expected(r: &Rule) -> Canon {
    let mut c = Canon {
        comment: r.comment.clone(),
        ..Canon::default()
    };
    for m in &r.matches {
        match m {
            Match::NfProto(f) => c.nfproto = Some(*f),
            Match::Iif(i) => c.iif = Some(ifaces(i)),
            Match::Oif(i) => c.oif = Some(ifaces(i)),
            Match::Direction(Direction::Original) => c.direction = Some("original"),
            Match::Direction(Direction::Reply) => c.direction = Some("reply"),
            Match::CtState(CtState::New) => c.new = true,
            Match::Saddr(n) => {
                c.saddr.insert(net(n));
            }
            Match::Daddr(v) => c.daddr.extend(v.iter().map(net)),
            Match::L4(v) => c.l4 = Some(v.iter().map(|p| p.word().to_owned()).collect()),
            Match::Dport(Ports::Range(a, b)) => c.dport = Some((*a, *b)),
            Match::Skuid(u) => c.skuid = Some(u64::from(*u)),
            Match::Mark(t) => c.mark = Some(test(t)),
            Match::CtMark(t) => c.ct_mark = Some(test(t)),
            Match::CtLabel(l) => c.ct_label = Some(l.bit()),
            Match::TcpRst => c.tcp_rst = true,
            other => c.other.push(format!("{other:?}")),
        }
    }
    for s in &r.statements {
        match s {
            Statement::SetField { what, value } => {
                c.writes.insert((*what == Field::Conntrack, value.get()));
            }
            Statement::SetLabel(l) => {
                c.labels.insert(l.bit());
            }
            Statement::Count(_) => {}
            other => c.other.push(format!("{other:?}")),
        }
    }
    c.verdict = r.verdict.as_ref().map(|v| match v {
        Verdict::Return => "return".to_owned(),
        Verdict::Jump(t) => format!("jump {t}"),
        Verdict::Vmap { .. } => format!("{v:?}"),
        Verdict::Reject(Reject::TcpReset) => "reject tcp".to_owned(),
        Verdict::Reject(Reject::AdminProhibited) => "reject icmpx".to_owned(),
        Verdict::Drop => "drop".to_owned(),
    });
    c.imply_family();
    c
}

fn hook_order(h: &str) -> u8 {
    match h {
        "ingress" => 0,
        "prerouting" => 1,
        "input" => 2,
        "forward" => 3,
        "output" => 4,
        _ => 5,
    }
}

/// The constant sets a table's rules refer to, by name: interface names,
/// and mark values and ranges ([`nft::SetKind::MarkIntervals`]).
#[derive(Default)]
struct Sets {
    names: BTreeMap<String, BTreeSet<String>>,
    marks: BTreeMap<String, Vec<(u32, u32)>>,
}

/// Replaces each named interface set in `c`'s interface matches with its
/// members, so that a set holding other names than the derivation's
/// differs (a downlink renamed after the export), and each constant mark
/// set with its values, so that a rule testing it compares as the values
/// would.
fn expand(c: &mut Canon, sets: &Sets) {
    for t in [c.mark.as_mut(), c.ct_mark.as_mut()].into_iter().flatten() {
        if let Some(values) = t.set.as_ref().and_then(|s| sets.marks.get(s)) {
            *t = Test::new(t.mask, t.negated, values.clone(), None);
        }
    }
    let sets = &sets.names;
    for names in [c.iif.as_mut(), c.oif.as_mut()].into_iter().flatten() {
        *names = names
            .iter()
            .map(
                |n| match n.strip_prefix('@').and_then(|s| sets.get(s).map(|m| (s, m))) {
                    Some((s, members)) => format!("@{s}={}", members.iter().cloned().collect::<Vec<_>>().join(",")),
                    None => n.clone(),
                },
            )
            .collect();
    }
}

/// A table's chains as the comparisons read them: base chains with their
/// hook, priority and type, and every chain's rules.
struct Chains {
    base: Vec<(String, u8, i64, String)>,
    rules: BTreeMap<String, Vec<Canon>>,
    /// The devices of the identity conflicts' set (FR-KS-1), `None` when
    /// the table has no such set or its elements cannot be read.
    conflicted: Option<BTreeSet<String>>,
}

impl Chains {
    fn of_table(t: &Table) -> Chains {
        let mut sets = Sets::default();
        for s in &t.sets {
            match s.kind {
                nft::SetKind::Ifname => {
                    let names = s
                        .elements
                        .iter()
                        .filter_map(|e| match e {
                            nft::Element::Name(n) => Some(n.clone()),
                            _ => None,
                        })
                        .collect();
                    sets.names.insert(s.name.clone(), names);
                }
                nft::SetKind::MarkIntervals => {
                    let values = s
                        .elements
                        .iter()
                        .filter_map(|e| match e {
                            nft::Element::MarkRange(a, b) => Some((*a, *b)),
                            nft::Element::Mark(v) => Some((*v, *v)),
                            _ => None,
                        })
                        .collect();
                    sets.marks.insert(s.name.clone(), values);
                }
                _ => {}
            }
        }
        let rules = |c: &Chain| {
            c.lines
                .iter()
                .filter_map(|l| match l {
                    Line::Rule(r) => {
                        let mut c = expected(r);
                        expand(&mut c, &sets);
                        Some(c)
                    }
                    Line::Note(_) => None,
                })
                .collect()
        };
        Chains {
            base: t
                .chains
                .iter()
                .filter_map(|c| {
                    let b = c.base?;
                    Some((
                        c.name.to_owned(),
                        hook_order(b.hook.word()),
                        i64::from(b.priority),
                        b.kind.word().to_owned(),
                    ))
                })
                .collect(),
            rules: t.chains.iter().map(|c| (c.name.to_owned(), rules(c))).collect(),
            conflicted: sets.names.get(nft::CONFLICTED).cloned(),
        }
    }

    fn of_listing(structure: &Value, mask: FwMask) -> Chains {
        let objects = || crate::nftctl::objects(structure);
        let mut sets = Sets::default();
        for s in objects().filter_map(|o| o.get("set")) {
            let Some(name) = s["name"].as_str().map(str::to_owned) else {
                continue;
            };
            let elem = s.get("elem");
            if s["type"] == "ifname" {
                let names = match elem {
                    None => Some(BTreeSet::new()),
                    Some(e) => strings(&serde_json::json!({ "set": e })).or_else(|| strings(e)),
                };
                sets.names.extend(names.map(|n| (name, n)));
            } else if s["type"] == "mark" && !nft::runtime_set(&name) {
                // Unreadable elements leave the reference: it then differs.
                let values = match elem {
                    None => Some(Vec::new()),
                    Some(e) => ranges(&serde_json::json!({ "set": e })).or_else(|| ranges(e)),
                };
                sets.marks.extend(values.map(|v| (name, v)));
            }
        }
        let mut base = Vec::new();
        let mut rules: BTreeMap<String, Vec<Canon>> = BTreeMap::new();
        for o in objects() {
            if let Some(c) = o.get("chain") {
                let name = c["name"].as_str().unwrap_or_default().to_owned();
                if let (Some(h), Some(p)) = (c["hook"].as_str(), c["prio"].as_i64()) {
                    base.push((
                        name.clone(),
                        hook_order(h),
                        p,
                        c["type"].as_str().unwrap_or_default().to_owned(),
                    ));
                }
                rules.entry(name).or_default();
            } else if let Some(r) = o.get("rule") {
                let expr = r["expr"].as_array().map_or(&[][..], Vec::as_slice);
                let mut canon = listed(expr, mask);
                canon.comment = r["comment"].as_str().map(str::to_owned);
                expand(&mut canon, &sets);
                rules
                    .entry(r["chain"].as_str().unwrap_or_default().to_owned())
                    .or_default()
                    .push(canon);
            }
        }
        let conflicted = sets.names.get(nft::CONFLICTED).cloned();
        Chains {
            base,
            rules,
            conflicted,
        }
    }

    /// The rules in evaluation order: the base chains by hook and
    /// priority, each followed through its jumps (each chain once).
    fn evaluation(&self) -> Vec<&Canon> {
        let mut base = self.base.clone();
        base.sort_by_key(|(n, h, p, _)| (*h, *p, n.clone()));
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for (name, ..) in &base {
            self.visit(name, &mut seen, &mut out);
        }
        out
    }

    fn visit<'a>(&'a self, chain: &str, seen: &mut BTreeSet<String>, out: &mut Vec<&'a Canon>) {
        if !seen.insert(chain.to_owned()) {
            return;
        }
        for r in self.rules.get(chain).into_iter().flatten() {
            out.push(r);
            let target = r
                .verdict
                .as_deref()
                .and_then(|v| v.strip_prefix("jump ").or_else(|| v.strip_prefix("goto ")));
            if let Some(t) = target {
                self.visit(t, seen, out);
            }
        }
    }

    /// Whether a filter base chain on `hook` at priority 0 reaches a
    /// verdict starting with `verdict` (FR-KS-8's stages), the reject of
    /// TCP resets alone (FR-KS-9) not counting: it lets every other packet
    /// through.
    fn stage(&self, hook: Hook, verdict: &str) -> bool {
        self.base
            .iter()
            .filter(|(_, h, p, kind)| *h == hook_order(hook.word()) && *p == 0 && kind == "filter")
            .any(|(name, ..)| {
                // The identity conflicts' chains apart: their verdicts guard
                // only the devices of their set (FR-KS-1).
                let mut seen: BTreeSet<String> = self
                    .rules
                    .keys()
                    .filter(|n| n.starts_with(CONFLICT_CHAIN))
                    .cloned()
                    .collect();
                let mut out = Vec::new();
                self.visit(name, &mut seen, &mut out);
                out.iter()
                    .any(|r| !r.tcp_rst && r.verdict.as_deref().is_some_and(|v| v.starts_with(verdict)))
            })
    }

    /// Whether a filter base chain on `hook` at priority 0 jumps to an
    /// identity conflicts' chain that reaches a verdict starting with
    /// `verdict` (FR-KS-1).
    fn conflict_stage(&self, hook: Hook, verdict: &str) -> bool {
        let target = format!(
            "{CONFLICT_CHAIN}{}",
            match hook {
                Hook::Forward => "forward",
                Hook::Output => "output",
                _ => "post",
            }
        );
        // The jump selects exactly the set's devices: `oifname @conflicted`
        // and nothing else (Codex: a jump with another selector leaves the
        // set unused).
        let selects = |r: &Canon| {
            let bare = Canon {
                oif: r.oif.clone(),
                verdict: r.verdict.clone(),
                comment: r.comment.clone(),
                ..Canon::default()
            };
            *r == bare
                && r.verdict.as_deref() == Some(format!("jump {target}").as_str())
                && r.oif.as_ref().is_some_and(|o| {
                    o.len() == 1 && o.iter().all(|n| n == "@conflicted" || n.starts_with("@conflicted="))
                })
        };
        self.base
            .iter()
            .filter(|(_, h, p, kind)| *h == hook_order(hook.word()) && *p == 0 && kind == "filter")
            .any(|(name, ..)| {
                let mut out = Vec::new();
                self.visit(name, &mut BTreeSet::new(), &mut out);
                out.iter().any(|r| selects(r))
                    && self
                        .rules
                        .get(&target)
                        .into_iter()
                        .flatten()
                        .any(|r| !r.tcp_rst && r.verdict.as_deref().is_some_and(|v| v.starts_with(verdict)))
            })
    }
}

// The listed side: `nft -j` expressions.

fn strings(v: &Value) -> Option<BTreeSet<String>> {
    match v {
        Value::String(s) => Some(BTreeSet::from([s.clone()])),
        Value::Array(a) => a.iter().map(|x| x.as_str().map(str::to_owned)).collect(),
        Value::Object(o) => o
            .get("set")?
            .as_array()?
            .iter()
            .map(|x| x.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

fn number(v: &Value) -> Option<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok())
}

fn ranges(v: &Value) -> Option<Vec<(u32, u32)>> {
    let one = |x: &Value| match x.get("range").and_then(Value::as_array).map(Vec::as_slice) {
        Some([a, b]) => Some((number(a)?, number(b)?)),
        _ => number(x).map(|n| (n, n)),
    };
    match v.get("set").and_then(Value::as_array) {
        Some(items) => items.iter().map(one).collect(),
        None => one(v).map(|r| vec![r]),
    }
}

fn mark_test(mask: u32, negated: bool, right: &Value) -> Option<Test> {
    if let Some(s) = right.as_str().and_then(|s| s.strip_prefix('@')) {
        return Some(Test::new(mask, negated, Vec::new(), Some(s.to_owned())));
    }
    Some(Test::new(mask, negated, ranges(right)?, None))
}

/// `X & MASK OP V`, or nftables 1.0's prefix form of the same comparison.
fn masked(left: &Value, right: &Value, negated: bool, key: &str) -> Option<Test> {
    let is_key = |v: &Value| v["meta"]["key"] == key || v["ct"]["key"] == key;
    if let Some([x, m]) = left.get("&").and_then(Value::as_array).map(Vec::as_slice)
        && is_key(x)
    {
        return mark_test(number(m)?, negated, right);
    }
    let p = right.get("prefix")?;
    let len = p["len"].as_u64()?;
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len.min(32)) };
    Some(Test::new(
        mask,
        negated,
        vec![(number(&p["addr"])?, number(&p["addr"])?)],
        None,
    ))
}

fn address(v: &Value) -> Option<Vec<(IpAddr, u8)>> {
    if let Some(s) = v.as_str() {
        let a: IpAddr = s.parse().ok()?;
        return Some(vec![(a, if a.is_ipv4() { 32 } else { 128 })]);
    }
    if let Some(p) = v.get("prefix") {
        let a: IpAddr = p["addr"].as_str()?.parse().ok()?;
        return Some(vec![(a, u8::try_from(p["len"].as_u64()?).ok()?)]);
    }
    let items = v.get("set")?.as_array()?;
    let mut out = Vec::new();
    for x in items {
        out.extend(address(x)?);
    }
    Some(out)
}

fn port(v: &Value) -> Option<(u16, u16)> {
    let p = |x: &Value| x.as_u64().and_then(|n| u16::try_from(n).ok());
    match v.get("range").and_then(Value::as_array).map(Vec::as_slice) {
        Some([a, b]) => Some((p(a)?, p(b)?)),
        _ => p(v).map(|n| (n, n)),
    }
}

/// A match into `c`; `false` when it is not one the canonical form knows.
fn listed_match(m: &Value, c: &mut Canon) -> bool {
    let (op, left, right) = (m["op"].as_str().unwrap_or(""), &m["left"], &m["right"]);
    let eq = matches!(op, "==" | "in");
    let negated = op == "!=";
    if let Some(key) = left["meta"]["key"].as_str() {
        return match (key, eq) {
            ("nfproto", true) => match right.as_str() {
                Some("ipv4") => c.nfproto.replace(Family::V4).is_none(),
                Some("ipv6") => c.nfproto.replace(Family::V6).is_none(),
                _ => false,
            },
            ("iifname", true) => strings(right).is_some_and(|s| c.iif.replace(s).is_none()),
            ("oifname", true) => strings(right).is_some_and(|s| c.oif.replace(s).is_none()),
            ("l4proto", true) => strings(right).is_some_and(|s| c.l4.replace(s).is_none()),
            ("skuid", true) => right.as_u64().is_some_and(|u| c.skuid.replace(u).is_none()),
            ("mark", _) => masked(left, right, negated, "mark").is_some_and(|t| c.mark.replace(t).is_none()),
            _ => false,
        };
    }
    if let Some(key) = left["ct"]["key"].as_str() {
        return match (key, eq) {
            ("direction", true) => match right.as_str() {
                Some("original") => c.direction.replace("original").is_none(),
                Some("reply") => c.direction.replace("reply").is_none(),
                _ => false,
            },
            ("state", true) => {
                strings(right).is_some_and(|s| s == BTreeSet::from(["new".to_owned()])) && {
                    c.new = true;
                    true
                }
            }
            ("label", true) => right
                .as_u64()
                .and_then(|b| u8::try_from(b).ok())
                .is_some_and(|b| c.ct_label.replace(b).is_none()),
            ("mark", _) => masked(left, right, negated, "mark").is_some_and(|t| c.ct_mark.replace(t).is_none()),
            _ => false,
        };
    }
    if let Some(inner) = left.get("&").and_then(Value::as_array).and_then(|a| a.first()) {
        if inner["payload"]["protocol"] == "tcp" && inner["payload"]["field"] == "flags" {
            return eq && left["&"][1] == "rst" && *right == "rst" && !std::mem::replace(&mut c.tcp_rst, true);
        }
        let test = masked(left, right, negated, "mark");
        return match (inner["meta"]["key"].as_str(), inner["ct"]["key"].as_str(), test) {
            (Some("mark"), _, Some(t)) => c.mark.replace(t).is_none(),
            (_, Some("mark"), Some(t)) => c.ct_mark.replace(t).is_none(),
            _ => false,
        };
    }
    if let Some(p) = left.get("payload")
        && eq
    {
        let (proto, field) = (p["protocol"].as_str().unwrap_or(""), p["field"].as_str().unwrap_or(""));
        return match (proto, field) {
            ("ip" | "ip6", "saddr") => address(right).is_some_and(|a| {
                c.saddr.extend(a);
                true
            }),
            ("ip" | "ip6", "daddr") => address(right).is_some_and(|a| {
                c.daddr.extend(a);
                true
            }),
            ("tcp" | "udp" | "sctp" | "th", "dport") => {
                if proto != "th" {
                    let l4 = BTreeSet::from([proto.to_owned()]);
                    if c.l4.as_ref().is_some_and(|x| *x != l4) {
                        return false;
                    }
                    c.l4 = Some(l4);
                }
                port(right).is_some_and(|p| c.dport.replace(p).is_none())
            }
            _ => false,
        };
    }
    false
}

/// A mark write into `c`: only the constant write of the field, the bits
/// outside it kept (FR-MARK-3); `false` otherwise.
fn listed_write(m: &Value, mask: FwMask, c: &mut Canon) -> bool {
    let (key, ct) = if m["key"]["meta"]["key"] == "mark" {
        (&m["key"], false)
    } else if m["key"]["ct"]["key"] == "mark" {
        (&m["key"], true)
    } else if m["key"]["ct"]["key"] == "label" {
        return m["value"]
            .as_u64()
            .and_then(|b| u8::try_from(b).ok())
            .is_some_and(|b| c.labels.insert(b));
    } else {
        return false;
    };
    let Some([and, v]) = m["value"].get("|").and_then(Value::as_array).map(Vec::as_slice) else {
        return false;
    };
    let Some([x, k]) = and.get("&").and_then(Value::as_array).map(Vec::as_slice) else {
        return false;
    };
    let (Some(k), Some(v)) = (number(k), number(v)) else {
        return false;
    };
    let outside = !mask.mask();
    // nft folds the value into the AND operand when it lists the rule.
    x == key && k & outside == outside && v & outside == 0 && c.writes.insert((ct, mask.field(v).get()))
}

fn listed(expr: &[Value], mask: FwMask) -> Canon {
    let mut c = Canon::default();
    for e in expr {
        let known = if let Some(m) = e.get("match") {
            listed_match(m, &mut c)
        } else if let Some(m) = e.get("mangle") {
            listed_write(m, mask, &mut c)
        } else if e.get("counter").is_some() {
            true
        } else {
            let verdict = if e.get("return").is_some() {
                Some("return".to_owned())
            } else if let Some(t) = e["jump"]["target"].as_str() {
                Some(format!("jump {t}"))
            } else if let Some(t) = e["goto"]["target"].as_str() {
                Some(format!("goto {t}"))
            } else if e.get("drop").is_some() {
                Some("drop".to_owned())
            } else if e.get("accept").is_some() {
                Some("accept".to_owned())
            } else if let Some(r) = e.get("reject") {
                match (r["type"].as_str(), r["expr"].as_str()) {
                    (Some("tcp reset"), _) => Some("reject tcp".to_owned()),
                    (Some("icmpx"), Some("admin-prohibited")) => Some("reject icmpx".to_owned()),
                    _ => None,
                }
            } else {
                None
            };
            verdict.is_some_and(|v| c.verdict.replace(v).is_none())
        };
        if !known {
            c.other.push(e.to_string());
        }
    }
    c.imply_family();
    c
}

/// The identity of each configured interface: its line's name and id.
fn identities(cfg: &Resolved, snapshot: &nft::Snapshot) -> BTreeMap<String, (String, u8)> {
    let mut m = BTreeMap::new();
    for u in &cfg.uplinks {
        if let Some(i) = snapshot.uplinks.get(&u.id) {
            m.insert(i.clone(), (u.name.clone(), u.id.get()));
        }
    }
    for o in &cfg.overlays {
        if let Some(i) = snapshot.overlays.get(&o.id) {
            m.insert(i.clone(), (i.clone(), o.id.get()));
        }
    }
    m
}

/// The rules for which `f` holds.
fn only<'a>(rules: &[&'a Canon], f: &dyn Fn(&Canon) -> bool) -> Vec<&'a Canon> {
    rules.iter().copied().filter(|c| f(c)).collect()
}

/// The policies' rules in evaluation order, with the first difference.
fn policies(expected: &[&Canon], listed: &[&Canon]) -> Option<Mismatch> {
    let n = expected.len().max(listed.len());
    let i = (0..n).find(|&i| match (expected.get(i), listed.get(i)) {
        (Some(a), Some(b)) => !a.same(b),
        _ => true,
    })?;
    let name = |c: Option<&&Canon>| {
        c.and_then(|c| c.comment.as_deref()).and_then(|t| {
            let rest = t.strip_prefix("local policy ").or_else(|| t.strip_prefix("policy "))?;
            rest.split_once(": selection").map(|(n, _)| n.to_owned())
        })
    };
    Some(Mismatch::Policies {
        policy: name(expected.get(i)).or_else(|| name(listed.get(i))),
    })
}

/// Whether the loaded table's transport sets hold other elements than
/// `expected`'s (FR-KS-8), for [`compare`].
pub fn transports_differ(expected: &Table, listing: &crate::nftctl::Listing, now_ms: u64) -> bool {
    crate::nftctl::element_drift(expected, &listing.elements, now_ms)
        .iter()
        .any(|s| nft::transport_set(s))
}

/// The comparisons of design D11 between `expected` (the generator's table
/// for `cfg` on `snapshot`) and the loaded table's normalised listing
/// `structure`; `transports_differ`, whether its transport sets' elements
/// differ from the derivation (`nftctl::element_drift`). Sorted, each
/// difference once.
/// An uplink id a loaded table assigns, with the family its rule is
/// restricted to (`None`: both).
pub type Assigned = (u8, Option<Family>);

/// The paths the loaded table assigns, from its listing's structure: each
/// uplink id with the family its rule is restricted to (`None`: both)
/// (UDP recovery's removal artifacts, PK10-R14).
pub fn assigned(structure: &Value, mask: FwMask) -> Vec<Assigned> {
    let have = Chains::of_listing(structure, mask);
    have.evaluation()
        .iter()
        .filter_map(|c| c.fact(mask))
        .filter(|f| matches!(f.kind, Kind::Inbound | Kind::Outgoing))
        .map(|f| (f.id, f.family))
        .collect()
}

pub fn compare(
    cfg: &Resolved,
    snapshot: &nft::Snapshot,
    expected: &Table,
    structure: &Value,
    transports_differ: bool,
) -> Vec<Mismatch> {
    let mask = cfg.routing.fwmark_mask;
    let want = Chains::of_table(expected);
    let have = Chains::of_listing(structure, mask);
    let (want_rules, have_rules) = (want.evaluation(), have.evaluation());
    let mut out: BTreeSet<Mismatch> = BTreeSet::new();
    // (a) Identities of interfaces.
    let ids = identities(cfg, snapshot);
    let have_facts: Vec<Fact> = have_rules.iter().filter_map(|c| c.fact(mask)).collect();
    for f in &have_facts {
        match ids.get(&f.interface) {
            Some((line, id)) if *id != f.id => {
                out.insert(Mismatch::StaleId {
                    line: line.clone(),
                    interface: f.interface.clone(),
                    listed: f.id,
                    id: *id,
                });
            }
            Some(_) => {}
            None => {
                out.insert(Mismatch::UnknownInterface {
                    interface: f.interface.clone(),
                    listed: f.id,
                });
            }
        }
    }
    // (c) Configured paths without their assignments.
    for f in want_rules.iter().filter_map(|c| c.fact(mask)) {
        if !matches!(f.kind, Kind::Inbound | Kind::Outgoing) {
            continue;
        }
        let present = have_facts.iter().any(|h| {
            h.interface == f.interface
                && h.kind == f.kind
                && (h.family.is_none() || f.family.is_none() || h.family == f.family)
        });
        if !present && let Some((line, _)) = ids.get(&f.interface) {
            out.insert(Mismatch::Missing { line: line.clone() });
        }
    }
    // (b) The policies, in evaluation order.
    for f in [&Canon::forwarded_policy as &dyn Fn(&Canon) -> bool, &|c: &Canon| {
        c.local_policy(mask)
    }] {
        out.extend(policies(&only(&want_rules, f), &only(&have_rules, f)));
    }
    // FR-KS-8: the stages and the transports.
    if cfg.routing.overlay_kill_switch
        && !(have.stage(Hook::Forward, "reject")
            && have.stage(Hook::Output, "reject")
            && have.stage(Hook::Postrouting, "drop")
            && have.conflict_stage(Hook::Forward, "reject")
            && have.conflict_stage(Hook::Output, "reject")
            && have.conflict_stage(Hook::Postrouting, "drop"))
    {
        out.insert(Mismatch::Stages);
    }
    if !cfg.overlays.is_empty() && transports_differ {
        out.insert(Mismatch::Transports);
    }
    if cfg.routing.overlay_kill_switch && want.conflicted != have.conflicted {
        out.insert(Mismatch::Conflicted);
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(expr: &str) -> Canon {
        listed(&serde_json::from_str::<Vec<Value>>(expr).unwrap(), FwMask::DEFAULT)
    }

    /// The exception and assignment shapes as nftables 1.1 and 1.0 list
    /// them give the same facts; a policy's label writes give none.
    #[test]
    fn facts_from_both_listing_forms() {
        let m = FwMask::DEFAULT;
        let reply_11 = rule(
            r#"[{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wana"}},{"match":{"op":"==","left":{"&":[{"ct":{"key":"mark"}},4278190080]},"right":16777216}},{"return":null}]"#,
        );
        let reply_10 = rule(
            r#"[{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wana"}},{"match":{"op":"==","left":{"ct":{"key":"mark"}},"right":{"prefix":{"addr":16777216,"len":8}}}},{"return":null}]"#,
        );
        assert_eq!(reply_11, reply_10);
        let f = reply_11.fact(m).unwrap();
        assert_eq!((f.interface.as_str(), f.kind, f.id), ("wana", Kind::Reply, 1));
        let label = rule(
            r#"[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wanb"}},{"match":{"op":"in","left":{"ct":{"key":"label"}},"right":66}},{"return":null}]"#,
        );
        assert_eq!(label.fact(m).map(|f| (f.kind, f.id)), Some((Kind::Label, 2)));
        let inbound = rule(
            r#"[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv6"}},{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wana"}},{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"original"}},{"mangle":{"key":{"ct":{"key":"mark"}},"value":{"|":[{"&":[{"ct":{"key":"mark"}},50331647]},33554432]}}},{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"&":[{"meta":{"key":"mark"}},50331647]},33554432]}}},{"return":null}]"#,
        );
        let f = inbound.fact(m).unwrap();
        assert_eq!((f.kind, f.family, f.id), (Kind::Inbound, Some(Family::V6), 2));
        // A policy writing a selection value and labels, an accounting rule
        // comparing a path value: no facts.
        let policy = rule(
            r#"[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"@downlinks"}},{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"&":[{"meta":{"key":"mark"}},3271557119]},3254779904]}}},{"mangle":{"key":{"ct":{"key":"label"}},"value":65}},{"return":null}]"#,
        );
        assert!(policy.fact(m).is_none());
        assert!(policy.forwarded_policy());
        let counting = rule(
            r#"[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wana"}},{"match":{"op":"==","left":{"&":[{"ct":{"key":"mark"}},4278190080]},"right":16777216}},{"counter":{"packets":0,"bytes":0}}]"#,
        );
        assert!(counting.fact(m).is_none());
        // A write that does not keep the bits outside the field is not
        // PolyWAN's: it does not parse.
        let foreign = rule(
            r#"[{"mangle":{"key":{"ct":{"key":"mark"}},"value":{"|":[{"&":[{"ct":{"key":"mark"}},255]},16777216]}}}]"#,
        );
        assert!(foreign.writes.is_empty() && !foreign.other.is_empty());
    }

    /// FR-KS-8: a rejecting stage is evidenced by its ordinary rejects (with
    /// statements the canonical form does not read, such as an
    /// administrator's `log`), not by the reject of TCP resets alone
    /// (FR-KS-9), which lets every other packet through.
    #[test]
    fn a_stage_needs_more_than_its_reset_reject() {
        let resets = rule(
            r#"[{"match":{"op":"==","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"rst"]},"right":"rst"}},{"reject":{"type":"tcp reset"}}]"#,
        );
        let ordinary = rule(
            r#"[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wana"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},{"counter":"ks_output_1_ipv4"},{"reject":{"type":"tcp reset"}}]"#,
        );
        let chains = |rules: Vec<Canon>| Chains {
            base: vec![("ks_output".into(), hook_order("output"), 0, "filter".into())],
            rules: BTreeMap::from([("ks_output".to_owned(), rules)]),
            conflicted: None,
        };
        let logged = rule(
            r#"[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wana"}},{"log":{"prefix":"ks "}},{"reject":{"type":"tcp reset"}}]"#,
        );
        assert!(resets.tcp_rst && resets.other.is_empty(), "{resets:?}");
        assert!(!chains(vec![resets.clone()]).stage(Hook::Output, "reject"));
        assert!(chains(vec![resets.clone(), ordinary]).stage(Hook::Output, "reject"));
        assert!(chains(vec![resets, logged]).stage(Hook::Output, "reject"));
    }

    /// What nft leaves out or rewrites when it lists a rule compares equal
    /// to the generator's rule.
    #[test]
    fn listed_rules_compare_with_the_generated_ones() {
        let generated = Rule::new(vec![
            Match::NfProto(Family::V4),
            Match::Iif(Ifaces::In("downlinks")),
            Match::Direction(Direction::Original),
            Match::Daddr(vec!["203.0.113.9/24".parse().unwrap()]),
            Match::L4(vec![nft::L4::Udp]),
            Match::Dport(Ports::Range(5060, 5070)),
        ])
        .set(Statement::SetField {
            what: Field::Packet,
            value: FieldValue::raw(0xc2),
        })
        .set(Statement::SetLabel(nft::Label::R))
        .returns()
        .comment("policy bank: selection uplink:a (2), ipv4, terminal");
        let have = rule(
            r#"[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"@downlinks"}},{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"original"}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"203.0.113.0","len":24}}}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":{"range":[5060,5070]}}},{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"&":[{"meta":{"key":"mark"}},3271557119]},3254779904]}}},{"mangle":{"key":{"ct":{"key":"label"}},"value":64}},{"return":null}]"#,
        );
        let want = expected(&generated);
        assert!(want.same(&have), "{want:?}\n{have:?}");
        // Another port, label or direction differs.
        let other = rule(&serde_json::to_string(&have_expr_with("5060,5071")).unwrap());
        assert!(!want.same(&other));
    }

    fn have_expr_with(range: &str) -> Value {
        serde_json::from_str(&format!(
            r#"[{{"match":{{"op":"==","left":{{"meta":{{"key":"iifname"}}}},"right":"@downlinks"}}}},{{"match":{{"op":"==","left":{{"ct":{{"key":"direction"}}}},"right":"original"}}}},{{"match":{{"op":"==","left":{{"payload":{{"protocol":"ip","field":"daddr"}}}},"right":{{"prefix":{{"addr":"203.0.113.0","len":24}}}}}}}},{{"match":{{"op":"==","left":{{"payload":{{"protocol":"udp","field":"dport"}}}},"right":{{"range":[{range}]}}}}}},{{"mangle":{{"key":{{"meta":{{"key":"mark"}}}},"value":{{"|":[{{"&":[{{"meta":{{"key":"mark"}}}},3271557119]}},3254779904]}}}}}},{{"mangle":{{"key":{{"ct":{{"key":"label"}}}},"value":64}}}},{{"return":null}}]"#
        ))
        .unwrap()
    }

    /// The owner's texts (FR-FW-2), the first difference explained and
    /// every difference named.
    #[test]
    fn detail_is_remedy_first() {
        let stale = Mismatch::StaleId {
            line: "wana".into(),
            interface: "eth1".into(),
            listed: 3,
            id: 1,
        };
        assert_eq!(
            detail(std::slice::from_ref(&stale)),
            "Load the output of polywan export-nft again, then reload your firewall. Why: the loaded table inet polywan marks wana's connections with number 3, but PolyWAN now uses 1 for wana (renamed, forgotten and added again, or a reset state directory); until then wana's connections can be kept on the wrong line or rejected."
        );
        let missing = Mismatch::Missing { line: "wanc".into() };
        assert_eq!(
            detail(std::slice::from_ref(&missing)),
            "Load the output of polywan export-nft again, then reload your firewall. Why: the loaded table has no rules for wanc, added to the configuration after the table was exported; wanc's connections are not kept on their line."
        );
        assert!(
            detail(&[stale, missing])
                .ends_with(" Differences: wana (eth1): number 3 in the table, 1 now; wanc: no assignment rules.")
        );
    }
}
