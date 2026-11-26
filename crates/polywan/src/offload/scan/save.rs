//! The lines of `iptables-save` (iptables-nft's, for the options of its
//! opaque `xt` expressions; iptables-legacy's, analysed like nftables
//! rules, owner O9) and the listing of `ebtables-legacy -L` (owner O8),
//! translated into the scanner's conditions and statements.

use std::collections::BTreeMap;

use super::json::{Item, xt_by_name};
use super::{Base, Chain, Cond, Families, Hook, Kind, Names, Protos, Rule, Source, Stmt, Verdict};

/// The longest rule text a finding shows.
const RULE_TEXT: usize = 512;

/// A saved rule: its text and its arguments after `-A CHAIN`, parsed
/// once into their parts.
#[derive(Clone, Debug)]
pub struct Line {
    pub text: String,
    parts: Vec<Part>,
}

/// A saved table: its chains in order, with their policies.
#[derive(Clone, Debug, Default)]
pub struct Table {
    pub order: Vec<String>,
    pub policies: BTreeMap<String, String>,
    pub chains: BTreeMap<String, Vec<Line>>,
}

/// The tables of an `iptables-save` output.
pub fn parse(text: &str) -> BTreeMap<String, Table> {
    let mut out: BTreeMap<String, Table> = BTreeMap::new();
    let mut current: Option<String> = None;
    for l in crate::nftscan::logical_lines(text) {
        let l = l.trim_end();
        if let Some(t) = l.strip_prefix('*') {
            current = Some(t.to_owned());
            out.entry(t.to_owned()).or_default();
        } else if let Some(c) = l.strip_prefix(':') {
            let mut w = c.split_whitespace();
            if let (Some(t), Some(name)) = (current.as_ref().and_then(|t| out.get_mut(t)), w.next()) {
                t.order.push(name.to_owned());
                t.policies.insert(name.to_owned(), w.next().unwrap_or("-").to_owned());
                t.chains.entry(name.to_owned()).or_default();
            }
        } else if l.starts_with("-A ") {
            let args = crate::nftscan::quoted_arguments(l);
            if let (Some(t), Some((chain, _))) = (current.as_ref().and_then(|t| out.get_mut(t)), args.get(1)) {
                let chain = chain.clone();
                if !t.order.contains(&chain) {
                    t.order.push(chain.clone());
                }
                t.chains.entry(chain).or_default().push(Line {
                    text: crate::doc::printable(l, RULE_TEXT),
                    parts: parts(&args[2..]),
                });
            }
        }
    }
    out
}

/// One option with its values and whether `!` preceded it.
#[derive(Clone, Debug)]
pub(super) struct Opt {
    pub(super) neg: bool,
    pub(super) name: String,
    pub(super) values: Vec<String>,
}

/// The parts of a line: the core options, then each `-m` module and the
/// target with their options.
#[derive(Clone, Debug)]
enum Part {
    Core(Opt),
    Module(String, Vec<Opt>),
    Target(String, Vec<Opt>),
    Goto(String),
}

/// Options whose value is free text, taken whatever it looks like
/// (Mythos L12: `--comment -i` is saved unquoted).
const FREE_TEXT: [&str; 5] = [
    "--comment",
    "--log-prefix",
    "--nflog-prefix",
    "--string",
    "--hex-string",
];

const CORE: [&str; 14] = [
    "-s",
    "--source",
    "-d",
    "--destination",
    "-i",
    "--in-interface",
    "-o",
    "--out-interface",
    "-p",
    "--protocol",
    "-f",
    "--fragment",
    "-c",
    "--set-counters",
];

/// The parts of a rule's arguments, each with whether it was quoted: a
/// quoted argument is never an option.
fn parts(args: &[(String, bool)]) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::new();
    let mut i = 0;
    let mut neg = false;
    while i < args.len() {
        let (a, quoted) = (args[i].0.as_str(), args[i].1);
        i += 1;
        if a == "!" && !quoted {
            neg = true;
            continue;
        }
        let free = FREE_TEXT.contains(&a);
        let mut values = || {
            let mut v = Vec::new();
            if free {
                if let Some((x, _)) = args.get(i) {
                    v.push(x.clone());
                    i += 1;
                }
                return v;
            }
            while i < args.len() {
                let (x, q) = (&args[i].0, args[i].1);
                if !q && (x == "!" || (x.starts_with('-') && x.len() > 1)) {
                    break;
                }
                v.push(x.clone());
                i += 1;
            }
            v
        };
        match a {
            "-m" | "--match" => {
                let v = values();
                out.push(Part::Module(v.into_iter().next().unwrap_or_default(), Vec::new()));
            }
            "-j" | "--jump" => {
                let v = values();
                out.push(Part::Target(v.into_iter().next().unwrap_or_default(), Vec::new()));
            }
            "-g" | "--goto" => {
                let v = values();
                out.push(Part::Goto(v.into_iter().next().unwrap_or_default()));
            }
            a if CORE.contains(&a) => {
                let values = values();
                out.push(Part::Core(Opt {
                    neg,
                    name: a.to_owned(),
                    values,
                }));
            }
            a => {
                let values = values();
                let o = Opt {
                    neg,
                    name: a.to_owned(),
                    values,
                };
                match out.last_mut() {
                    Some(Part::Module(_, opts) | Part::Target(_, opts)) => opts.push(o),
                    _ => out.push(Part::Core(o)),
                }
            }
        }
        neg = false;
    }
    out
}

fn interface(name: &str) -> String {
    match name.strip_suffix('+') {
        Some(p) => format!("{p}*"),
        None => name.to_owned(),
    }
}

impl Line {
    /// The literal interface matches: (`i` or `o`, name with `+`, negated).
    pub fn interfaces(&self) -> Vec<(char, String, bool)> {
        self.parts
            .iter()
            .filter_map(|p| match p {
                Part::Core(o) => {
                    let side = match o.name.as_str() {
                        "-i" | "--in-interface" => 'i',
                        "-o" | "--out-interface" => 'o',
                        _ => return None,
                    };
                    Some((side, o.values.first().cloned().unwrap_or_default(), o.neg))
                }
                _ => None,
            })
            .collect()
    }

    /// The verdict: (`-j` or `-g`, target), empty without one.
    pub fn verdict(&self) -> (String, String) {
        self.parts
            .iter()
            .rev()
            .find_map(|p| match p {
                Part::Target(t, _) => Some(("-j".to_owned(), t.clone())),
                Part::Goto(t) => Some(("-g".to_owned(), t.clone())),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// The meaning of the `n`-th module (or target) named `name`, which
    /// the line may show under its alias (owner, 2026-11-03).
    pub(super) fn module(&self, target: bool, name: &str, n: usize) -> Option<Vec<Item>> {
        self.parts
            .iter()
            .filter_map(|p| match p {
                Part::Module(m, opts) if !target && (m == name || real_name(false, m) == name) => Some(opts),
                Part::Target(t, opts) if target && (t == name || real_name(true, t) == name) => Some(opts),
                _ => None,
            })
            .nth(n)
            .map(|opts| meaning(target, name, opts))
    }

    /// The whole line as a rule (iptables-legacy, owner O9); `chains` are
    /// the table's chains, which a target can name.
    fn rule(&self, chains: &[String]) -> Rule {
        let mut rule = Rule {
            text: self.text.clone(),
            ..Rule::default()
        };
        let mut push = |items: Vec<Item>| {
            for i in items {
                match i {
                    Item::C(c) => rule.conds.push(c),
                    Item::S(s) => rule.stmts.push(s),
                }
            }
        };
        for p in &self.parts {
            match p {
                Part::Core(o) => push(core(o)),
                Part::Module(m, opts) => push(meaning(false, m, opts)),
                Part::Target(t, opts) => push(match t.as_str() {
                    "ACCEPT" => vec![Item::S(Stmt::Verdict(Verdict::Accept))],
                    "DROP" => vec![Item::S(Stmt::Verdict(Verdict::Drop))],
                    "RETURN" => vec![Item::S(Stmt::Verdict(Verdict::Return))],
                    _ if chains.contains(t) => vec![Item::S(Stmt::Verdict(Verdict::Jump(t.clone())))],
                    _ => meaning(true, t, opts),
                }),
                Part::Goto(t) => push(vec![Item::S(Stmt::Verdict(Verdict::Goto(t.clone())))]),
            }
        }
        rule
    }
}

/// The kernel's name of an iptables module or target that iptables-nft
/// writes under another (libxt_conntrack's `state`, libxt_CT's `NOTRACK`,
/// the only `real_name`s of iptables 1.8.11), as the listing's `xt`
/// expressions show it (`state` is also the kernel's own older match).
pub(super) fn real_name(target: bool, name: &str) -> &str {
    match (target, name) {
        (false, "state") => "conntrack",
        (true, "NOTRACK") => "CT",
        _ => name,
    }
}

fn core(o: &Opt) -> Vec<Item> {
    let v = o.values.first().map(String::as_str).unwrap_or("");
    if v.is_empty() && matches!(o.name.as_str(), "-i" | "--in-interface" | "-o" | "--out-interface") {
        // No interface named: not read as one that matches nothing
        // (Mythos L12).
        return vec![Item::C(Cond::Unknown(format!("{} without an interface", o.name)))];
    }
    vec![Item::C(match o.name.as_str() {
        "-i" | "--in-interface" => Cond::Iif(Names::of(vec![interface(v)], o.neg)),
        "-o" | "--out-interface" => Cond::Oif(Names::of(vec![interface(v)], o.neg)),
        "-p" | "--protocol" => {
            let tcp = matches!(v, "tcp" | "6");
            let udp = matches!(v, "udp" | "17");
            let all = matches!(v, "all" | "0");
            Cond::Proto(Protos {
                tcp: (tcp || all) != o.neg,
                udp: (udp || all) != o.neg,
            })
        }
        "-f" | "--fragment" => Cond::PerPacket("fragments"),
        "-c" | "--set-counters" => return Vec::new(),
        _ => Cond::Selector,
    })]
}

fn values(opts: &[Opt], name: &str) -> Option<(bool, Vec<String>)> {
    opts.iter().find(|o| o.name == name).map(|o| {
        (
            o.neg,
            o.values.iter().flat_map(|v| v.split(',')).map(str::to_owned).collect(),
        )
    })
}

fn number(v: &str) -> Option<u32> {
    match v.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

/// The value a MARK or CONNMARK target writes into the whole mark; `None`
/// for a partial update (a mask, `--and-mark`, `--or-mark`, …), whose
/// result depends on the mark already there (PK11B-T44).
fn full_write(opts: &[Opt]) -> Option<u32> {
    if opts.len() != 1 {
        return None;
    }
    let (_, v) = ["--set-xmark", "--set-mark"].iter().find_map(|n| values(opts, n))?;
    let (value, mask) = match v.first()?.split_once('/') {
        Some((a, b)) => (number(a)?, number(b)?),
        None => (number(v.first()?)?, u32::MAX),
    };
    (mask == u32::MAX).then_some(value)
}

/// The meaning of an `xt` expression read from the kernel, `None` when its
/// structure is not known ([`super::xt`]).
pub(super) fn kernel_module(x: &crate::netlink::nftables::Xt) -> Option<Vec<Item>> {
    super::xt::options(x).map(|opts| meaning(x.target, &x.name, &opts))
}

/// The meaning of a module or target with its options.
fn meaning(target: bool, name: &str, opts: &[Opt]) -> Vec<Item> {
    use Item::{C, S};
    // libvirt's CHECKSUM rule needs the UDP port (`-m udp --dport 68`).
    if !target && name == "udp" {
        let mut v = vec![C(Cond::Proto(Protos { tcp: false, udp: true }))];
        for o in opts {
            let dhcp = matches!(o.name.as_str(), "--dport" | "--destination-port") && !o.neg && o.values == ["68"];
            v.push(C(if dhcp { Cond::DhcpClient } else { Cond::Selector }));
        }
        return v;
    }
    if let Some(i) = xt_by_name(target, name) {
        return vec![i];
    }
    match (target, name) {
        (false, "conntrack" | "state") => {
            let mut v = Vec::new();
            for o in opts {
                v.push(C(match o.name.as_str() {
                    "--ctstate" | "--state" => {
                        let has = |s: &str| o.values.iter().flat_map(|v| v.split(',')).any(|x| x == s);
                        Cond::State {
                            established: has("ESTABLISHED") != o.neg,
                            invalid: has("INVALID") != o.neg,
                        }
                    }
                    "--ctexpire" => Cond::PerPacket("a connection's remaining lifetime"),
                    _ => Cond::Selector,
                }));
            }
            v
        }
        (false, "mark") => match values(opts, "--mark") {
            Some((neg, v)) => {
                let (value, mask) = v.first().map_or((None, None), |m| match m.split_once('/') {
                    Some((a, b)) => (number(a), number(b)),
                    None => (number(m), Some(u32::MAX)),
                });
                match (value, mask) {
                    (Some(value), Some(mask)) => vec![C(Cond::Mark {
                        value,
                        mask,
                        negated: neg,
                    })],
                    _ => vec![C(Cond::Selector)],
                }
            }
            None => vec![C(Cond::Selector)],
        },
        // `-m rt --rt-type 0` alone: RH0 only (owner, 2026-11-03).
        (false, "rt") => {
            let rh0 = matches!(opts, [o] if o.name == "--rt-type" && !o.neg && o.values == ["0"]);
            vec![
                C(Cond::Family { v4: false, v6: true }),
                C(if rh0 {
                    Cond::Rh0
                } else {
                    Cond::PerPacket("IPv6 extension headers")
                }),
            ]
        }
        (false, "tcp") => {
            let mut v = vec![C(Cond::Proto(Protos { tcp: true, udp: false }))];
            for o in opts {
                v.push(C(match o.name.as_str() {
                    "--sport" | "--source-port" | "--dport" | "--destination-port" => Cond::Selector,
                    "--syn" if !o.neg => Cond::Syn,
                    "--tcp-flags" if !o.neg => {
                        let mask = o.values.first().map(String::as_str).unwrap_or("");
                        let comp = o.values.get(1).map(String::as_str).unwrap_or("");
                        if mask.split(',').any(|f| f == "SYN" || f == "ALL") && comp.split(',').any(|f| f == "SYN") {
                            Cond::Syn
                        } else {
                            Cond::PerPacket("TCP flags")
                        }
                    }
                    "--tcp-option" => Cond::PerPacket("TCP options"),
                    _ => Cond::PerPacket("TCP flags"),
                }));
            }
            v
        }
        (true, "MARK") => vec![S(Stmt::MarkWrite {
            copy: false,
            value: full_write(opts),
        })],
        (true, "CONNMARK") => {
            if values(opts, "--restore-mark").is_some() {
                vec![S(Stmt::MarkWrite {
                    copy: true,
                    value: None,
                })]
            } else if values(opts, "--save-mark").is_some() {
                vec![S(Stmt::CtMarkWrite {
                    copy: true,
                    value: None,
                })]
            } else {
                vec![S(Stmt::CtMarkWrite {
                    copy: false,
                    value: full_write(opts),
                })]
            }
        }
        (true, "CT") => {
            let zone = ["--zone", "--zone-orig", "--zone-reply"]
                .iter()
                .find_map(|n| values(opts, n));
            match zone {
                // `mark` (the zone from the packet mark) is computed.
                Some((_, v)) => vec![S(Stmt::Zone(v.first().and_then(|z| number(z))))],
                None if opts
                    .iter()
                    .all(|o| matches!(o.name.as_str(), "--notrack" | "--helper" | "--ctevents" | "--expevents")) =>
                {
                    vec![S(Stmt::Harmless)]
                }
                None => vec![S(Stmt::Unknown("the iptables target CT".into()))],
            }
        }
        (t, n) => vec![if t {
            S(Stmt::Unknown(format!("the iptables target {n}")))
        } else {
            C(Cond::Unknown(format!("the iptables match {n}")))
        }],
    }
}

/// The hooks and priorities of iptables' built-in chains, per table.
fn builtin(table: &str, chain: &str) -> Option<(Hook, i32, Kind)> {
    let hook = match chain {
        "PREROUTING" => Hook::Prerouting,
        "INPUT" => Hook::Input,
        "FORWARD" => Hook::Forward,
        "OUTPUT" => Hook::Output,
        "POSTROUTING" => Hook::Postrouting,
        _ => return None,
    };
    let (priority, kind) = match table {
        "raw" => (-300, Kind::Filter),
        "mangle" => (-150, Kind::Filter),
        "filter" => (0, Kind::Filter),
        "security" => (50, Kind::Filter),
        "nat" => (
            if hook == Hook::Postrouting || hook == Hook::Input {
                100
            } else {
                -100
            },
            Kind::Nat,
        ),
        _ => return None,
    };
    Some((hook, priority, kind))
}

/// How findings name a legacy family's rules.
pub fn legacy_program(family: &str) -> &'static str {
    if family == "ip6" {
        "ip6tables-legacy"
    } else {
        "iptables-legacy"
    }
}

/// The chains of an `iptables-legacy-save -t TABLE` output (family `ip` or
/// `ip6`).
pub fn legacy_chains(family: &str, table: &str, text: &str) -> Vec<Chain> {
    let program = legacy_program(family);
    let Some(t) = parse(text).remove(table) else {
        return Vec::new();
    };
    t.order
        .iter()
        .map(|name| Chain {
            place: format!("{program} {table} {name}"),
            table: (format!("legacy-{family}"), table.to_owned()),
            name: name.clone(),
            families: if family == "ip6" { Families::V6 } else { Families::V4 },
            base: builtin(table, name).map(|(hook, priority, kind)| Base {
                hook,
                priority,
                kind,
                devices: None,
                policy_drop: t.policies.get(name).is_some_and(|p| p == "DROP"),
            }),
            rules: t
                .chains
                .get(name)
                .into_iter()
                .flatten()
                .map(|l| l.rule(&t.order))
                .collect(),
            source: Source::IptablesLegacy,
        })
        .collect()
}

/// The chains of an `ebtables-legacy -t TABLE -L` listing (owner O8).
pub fn ebtables_chains(table: &str, text: &str) -> Vec<Chain> {
    let mut out: Vec<Chain> = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if let Some(rest) = l.strip_prefix("Bridge chain: ") {
            let mut fields = rest.split(", ");
            let name = fields.next().unwrap_or("").to_owned();
            let policy = fields
                .find_map(|f| f.strip_prefix("policy: "))
                .unwrap_or("ACCEPT")
                .to_owned();
            let hook = match name.as_str() {
                "PREROUTING" | "BROUTING" => Some(Hook::Prerouting),
                "INPUT" => Some(Hook::Input),
                "FORWARD" => Some(Hook::Forward),
                "OUTPUT" => Some(Hook::Output),
                "POSTROUTING" => Some(Hook::Postrouting),
                _ => None,
            };
            out.push(Chain {
                place: format!("ebtables-legacy {table} {name}"),
                table: ("legacy-bridge".to_owned(), table.to_owned()),
                name,
                families: Families::Bridge,
                base: hook.map(|hook| Base {
                    hook,
                    priority: 0,
                    kind: Kind::Filter,
                    devices: None,
                    policy_drop: policy == "DROP",
                }),
                rules: Vec::new(),
                source: Source::EbtablesLegacy,
            });
        } else if l.starts_with('-')
            && let Some(c) = out.last_mut()
        {
            c.rules.push(ebtables_rule(l));
        }
    }
    out
}

fn ebtables_rule(l: &str) -> Rule {
    let args = crate::nftscan::arguments(l);
    let mut rule = Rule {
        text: crate::doc::printable(l, RULE_TEXT),
        ..Rule::default()
    };
    let mut i = 0;
    let mut neg = false;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if a == "!" {
            neg = true;
            continue;
        }
        let mut value = || {
            // The old syntax puts `!` after the option.
            if args.get(i).is_some_and(|v| v == "!") {
                i += 1;
                neg = !neg;
            }
            let v = args.get(i).cloned().unwrap_or_default();
            i += 1;
            v
        };
        match a {
            "-i" | "--in-interface" | "--in-if" => {
                let v = value();
                rule.conds.push(Cond::Iif(Names::of(vec![interface(&v)], neg)));
            }
            "-o" | "--out-interface" | "--out-if" => {
                let v = value();
                rule.conds.push(Cond::Oif(Names::of(vec![interface(&v)], neg)));
            }
            "--logical-in" => {
                let v = value();
                rule.conds.push(Cond::BrIn(Names::of(vec![interface(&v)], neg)));
            }
            "--logical-out" => {
                let v = value();
                rule.conds.push(Cond::BrOut(Names::of(vec![interface(&v)], neg)));
            }
            "-j" | "--jump" => {
                let v = value();
                rule.stmts.push(match v.as_str() {
                    "ACCEPT" => Stmt::Verdict(Verdict::Accept),
                    "DROP" => Stmt::Verdict(Verdict::Drop),
                    "CONTINUE" => Stmt::Verdict(Verdict::Continue),
                    "RETURN" => Stmt::Verdict(Verdict::Return),
                    t if t.chars().all(|c| c.is_ascii_lowercase()) => Stmt::Rewrite("changes frames"),
                    t => Stmt::Verdict(Verdict::Jump(t.to_owned())),
                });
            }
            a if a.starts_with("--log") || a.starts_with("--nflog") || a.starts_with("--ulog") => {
                rule.stmts.push(Stmt::Observe);
                if args.get(i).is_some_and(|v| !v.starts_with('-')) {
                    i += 1;
                }
            }
            "-c" | "--set-counters" => i += 2,
            _ => {
                rule.conds.push(Cond::Selector);
                while args.get(i).is_some_and(|v| !v.starts_with('-') || v == "!") {
                    i += 1;
                }
            }
        }
        neg = false;
    }
    rule
}
